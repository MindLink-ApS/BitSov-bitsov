//! Owner-run test/dev helper; run outside the paired client's sandbox.
//! Usage: local_pair --api http://127.0.0.1:PORT --data-dir NODE_DIR --output-dir CLIENT_DIR
//! Regtest or signet only. Reads NODE_DIR/konsensus.toml, or the node's explicit
//! --config PATH, whose parent must resolve to NODE_DIR.
//! Both directories must already exist. Give the client only the resulting file,
//! never access to NODE_DIR. The JSON file contains a short-lived read+receive
//! token and the Ed25519 seed needed for subsequent signed token refreshes.
//! On an already paired node, the owner must first open its pairing window.

// Reuse the binary's config loader without changing the product library API.
#[cfg(unix)]
#[allow(dead_code)]
#[path = "../src/config.rs"]
mod config;
#[cfg(unix)]
#[allow(dead_code)]
#[path = "../src/onboarding/mod.rs"]
mod onboarding;

#[cfg(unix)]
mod unix {
    use ed25519_dalek::{Signer, SigningKey};
    use rand::RngExt;
    use serde::{Deserialize, Serialize};
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::net::IpAddr;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use zeroize::{Zeroize, Zeroizing};

    // Errors are fixed strings: never display HTTP bodies, headers, key material,
    // challenges, or library errors which could contain any of those values.
    type Result<T> = std::result::Result<T, &'static str>;

    #[derive(Debug, thiserror::Error)]
    pub enum PairError {
        #[error("{0}")]
        Fixed(&'static str),
        #[error("{} client id: {client_id}", if *.confirmed {
            "pairing failed; owner must revoke"
        } else {
            "pairing may exist; owner should check and revoke"
        })]
        OwnerRevoke { client_id: String, confirmed: bool },
    }

    impl From<&'static str> for PairError {
        fn from(message: &'static str) -> Self {
            Self::Fixed(message)
        }
    }

    #[derive(clap::Parser)]
    #[command(about = "Owner-run local pairing helper (test/dev only)")]
    pub struct Args {
        #[arg(long)]
        api: String,
        #[arg(long)]
        data_dir: PathBuf,
        /// Same config path passed to the node; defaults to DATA_DIR/konsensus.toml.
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        output_dir: PathBuf,
    }

    #[derive(Deserialize)]
    struct Pending {
        pair_id: String,
        challenge_path: PathBuf,
    }

    #[derive(Deserialize)]
    struct Confirmed {
        client_id: String,
        scopes: Vec<String>,
    }

    #[derive(Deserialize, Serialize)]
    struct Token {
        #[serde(
            deserialize_with = "deserialize_token",
            serialize_with = "serialize_token"
        )]
        token: Zeroizing<String>,
        expires_at: i64,
        scopes: Vec<String>,
    }

    fn deserialize_token<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Zeroizing<String>, D::Error> {
        // Guard the field before Serde parses any later, possibly invalid fields.
        String::deserialize(deserializer).map(Zeroizing::new)
    }

    fn serialize_token<S: serde::Serializer>(
        token: &Zeroizing<String>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(token.as_str())
    }

    #[derive(Serialize)]
    struct Credentials<'a> {
        client_id: &'a str,
        client_secret_key_hex: &'a str,
        #[serde(flatten)]
        token: &'a Token,
    }

    #[derive(Serialize)]
    pub struct Report {
        client_id: String,
        pair_id: String,
        file_path: PathBuf,
    }

    fn api_url(value: &str) -> Result<reqwest::Url> {
        let url = reqwest::Url::parse(value).map_err(|_| "invalid API URL")?;
        let loopback = url
            .host_str()
            .and_then(|host| {
                host.trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>()
                    .ok()
            })
            .is_some_and(|ip| ip.is_loopback());
        if !loopback
            || url.scheme() != "http"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("API must be an http loopback IP origin");
        }
        Ok(url)
    }

    fn directories(data: &Path, output: &Path) -> Result<(PathBuf, PathBuf)> {
        let data = data
            .canonicalize()
            .map_err(|_| "cannot resolve data directory")?;
        let output = output
            .canonicalize()
            .map_err(|_| "cannot resolve output directory")?;
        if !data.is_dir() || !output.is_dir() || output.starts_with(&data) {
            return Err("output directory must exist outside the node data directory");
        }
        Ok((data, output))
    }

    async fn response<T: serde::de::DeserializeOwned>(
        request: reqwest::RequestBuilder,
    ) -> Result<T> {
        let mut response = request
            .send()
            .await
            .map_err(|_| "pairing API request failed")?
            .error_for_status()
            .map_err(|_| "pairing API refused request")?;
        // Own and wipe the JSON body, including token responses and parse errors.
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "invalid pairing API response")?
        {
            // Vec's ordinary growth would free the previous allocation unwiped.
            if bytes.len() + chunk.len() > bytes.capacity() {
                let capacity = (bytes.len() + chunk.len()).max(bytes.capacity().saturating_mul(2));
                let mut replacement = Zeroizing::new(Vec::with_capacity(capacity));
                replacement.extend_from_slice(&bytes);
                bytes = replacement; // Drop wipes the previous allocation.
            }
            bytes.extend_from_slice(&chunk);
            // Wipe transport chunks too when uniquely owned; shared immutable
            // buffers and HTTP authorization headers remain library-managed.
            if let Ok(mut chunk) = chunk.try_into_mut() {
                chunk.as_mut().zeroize();
            }
        }
        serde_json::from_slice(&bytes).map_err(|_| "invalid pairing API response")
    }

    fn read_receive(scopes: &[String]) -> bool {
        scopes.len() == 2
            && scopes.iter().any(|s| s == "read")
            && scopes.iter().any(|s| s == "receive")
    }

    fn require_test_network(data: &Path, config: Option<&Path>) -> Result<bitcoin::Network> {
        const REFUSAL: &str = "local pairing requires a readable regtest or signet node config";
        if let Some(path) = config {
            const LOCATION_REFUSAL: &str =
                "config parent directory must resolve to the node data directory";
            let parent = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            if parent.canonicalize().map_err(|_| LOCATION_REFUSAL)? != data {
                return Err(LOCATION_REFUSAL);
            }
        }
        let default_path = data.join("konsensus.toml");
        let config = crate::config::NodeConfig::load(config.unwrap_or(&default_path))
            .map_err(|_| REFUSAL)?;
        match config.lightning.chain_source_network() {
            Some(network @ (bitcoin::Network::Regtest | bitcoin::Network::Signet)) => Ok(network),
            _ => Err(REFUSAL),
        }
    }

    async fn issue_token(
        http: &reqwest::Client,
        api: &reqwest::Url,
        client_id: &str,
        key: &SigningKey,
    ) -> Result<Token> {
        let timestamp = chrono::Utc::now().timestamp();
        let message = format!("bitsov-pair-challenge-v1:{client_id}:{timestamp}");
        let signature = hex::encode(key.sign(message.as_bytes()).to_bytes());
        let mut url = api.join("api/v1/pair/challenge").unwrap();
        url.query_pairs_mut().append_pair("client_id", client_id);
        #[derive(Deserialize)]
        struct Challenge {
            challenge: String,
        }
        let nonce: Challenge = response(http.get(url).header(
            reqwest::header::AUTHORIZATION,
            format!("PairChallenge {timestamp}:{signature}"),
        ))
        .await?;
        response(
            http.post(api.join("api/v1/pair/token").unwrap())
                .json(&serde_json::json!({
                    "client_id": client_id,
                    "challenge": nonce.challenge,
                    "signature": hex::encode(key.sign(nonce.challenge.as_bytes()).to_bytes()),
                })),
        )
        .await
    }

    fn write_credentials(output: &Path, bytes: &[u8]) -> Result<PathBuf> {
        let path = output.join(format!("paired-client-{}.json", uuid::Uuid::new_v4()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| "cannot create new credential file")?;
        let result = (|| {
            // Restore owner permissions even under a restrictive caller umask.
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::File::open(output)?.sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(&path);
            return Err("cannot write credential file");
        }
        Ok(path)
    }

    pub async fn pair(args: Args) -> std::result::Result<Report, PairError> {
        let api = api_url(&args.api)?;
        let (data, output) = directories(&args.data_dir, &args.output_dir)?;
        let network = require_test_network(&data, args.config.as_deref())?;
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| "cannot initialize HTTP client")?;
        let seed = Zeroizing::new(rand::rng().random::<[u8; 32]>());
        let key = SigningKey::from_bytes(&seed);
        let public = hex::encode(key.verifying_key().to_bytes());
        let pending: Pending = response(http.post(api.join("api/v1/pair/request").unwrap()).json(
            &serde_json::json!({"client_name": "AI peer (test/dev)", "client_pubkey": public}),
        ))
        .await?;
        uuid::Uuid::parse_str(&pending.pair_id).map_err(|_| "invalid pair id")?;
        let expected_name = format!("challenge-{}", pending.pair_id);
        let challenge_path = pending
            .challenge_path
            .canonicalize()
            .map_err(|_| "cannot resolve pairing challenge path")?;
        if !challenge_path.starts_with(&data)
            || challenge_path.file_name() != Some(std::ffi::OsStr::new(&expected_name))
        {
            return Err("challenge path does not match the node data directory".into());
        }
        let challenge =
            Zeroizing::new(fs::read(&challenge_path).map_err(|_| "cannot read pairing challenge")?);
        if challenge.len() != 32 {
            return Err("invalid pairing challenge length".into());
        }
        let proof = Zeroizing::new(konsensus_api::pairing::PairingService::proof_message(
            &pending.pair_id,
            &public,
            &challenge,
        ));
        // Neither the live nor bootstrap API accepts requested scopes or
        // previews them before confirm. In particular /pair/request returns
        // only a ceremony id, expiry and challenge path; scopes first appear
        // in /pair/confirm (bootstrap also grants identity).
        let client_id = konsensus_api::pairing::client_id_from_pubkey(&public);
        let mut pairing_confirmed = false;
        let mut issued = None;
        let result: Result<Report> = async {
            let request =
                http.post(api.join("api/v1/pair/confirm").unwrap())
                    .json(&serde_json::json!({
                        "pair_id": pending.pair_id,
                        "signature": hex::encode(key.sign(&proof).to_bytes()),
                    }));
            let confirmed: Confirmed = response(request).await?;
            if confirmed.client_id != client_id {
                return Err("client id does not match the fresh client key");
            }
            pairing_confirmed = true;
            if !read_receive(&confirmed.scopes) {
                return Err("pairing did not return read+receive scopes");
            }
            issued = Some(issue_token(&http, &api, &client_id, &key).await?);
            let token = issued.as_ref().unwrap();
            if !read_receive(&token.scopes) || token.token.is_empty() {
                return Err("token did not return read+receive scopes");
            }
            #[derive(Deserialize)]
            struct Status {
                network: Option<bitcoin::Network>,
            }
            let status: Status = response(
                http.get(api.join("api/v1/status").unwrap())
                    .bearer_auth(token.token.as_str()),
            )
            .await?;
            if !matches!(
                status.network,
                Some(bitcoin::Network::Regtest | bitcoin::Network::Signet)
            ) || status.network != Some(network)
            {
                return Err("API network does not match the test/dev node config");
            }
            let secret = Zeroizing::new(hex::encode(key.to_bytes()));
            let credentials = Credentials {
                client_id: &confirmed.client_id,
                client_secret_key_hex: &secret,
                token,
            };
            let bytes = Zeroizing::new(
                serde_json::to_vec(&credentials).map_err(|_| "cannot encode credentials")?,
            );
            // Recheck resolved destinations immediately before creating a new file.
            let (_, output) = directories(&data, &output)?;
            let file_path = write_credentials(&output, &bytes)?;
            Ok(Report {
                client_id: confirmed.client_id,
                pair_id: pending.pair_id,
                file_path,
            })
        }
        .await;
        match result {
            Ok(report) => Ok(report),
            Err(_) => {
                // /pair/revoke requires admin, even for self-revocation; the
                // bootstrap API has no revoke route. Never borrow owner auth
                // or edit pairing files. Authenticate only with this fresh key.
                let token = match issued {
                    Some(token) => Ok(token),
                    None => issue_token(&http, &api, &client_id, &key).await,
                };
                if let Ok(token) = token {
                    if token.scopes.iter().any(|scope| scope == "admin")
                        && !token.token.is_empty()
                        && http
                            .post(api.join("api/v1/pair/revoke").unwrap())
                            .bearer_auth(token.token.as_str())
                            .json(
                                &serde_json::json!({"client_id": client_id, "keep_pairing": false}),
                            )
                            .send()
                            .await
                            .is_ok_and(|response| response.status().is_success())
                    {
                        return Err("pairing rejected; newly created pairing revoked".into());
                    }
                }
                // Locally derived id only: never echo API-controlled text.
                Err(PairError::OwnerRevoke {
                    client_id,
                    confirmed: pairing_confirmed,
                })
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn write_config(data: &Path, network: &str) {
            let mut config = crate::config::NodeConfig::default_for_tier(
                crate::config::NodeTier::Full,
                PathBuf::from("/dev/null"),
                data,
            );
            if let crate::config::LightningConfig::Ldk { network: net, .. } = &mut config.lightning
            {
                *net = network.to_owned();
            }
            config.save(&data.join("konsensus.toml")).unwrap();
        }

        async fn assert_config_refusal(data: &Path, config: Option<PathBuf>, expected: &str) {
            use std::sync::{
                atomic::{AtomicUsize, Ordering},
                Arc,
            };
            let requests = Arc::new(AtomicUsize::new(0));
            let captured = requests.clone();
            let router = axum::Router::new().fallback(move || {
                captured.fetch_add(1, Ordering::SeqCst);
                async { axum::http::StatusCode::BAD_REQUEST }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let api = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            let output = tempfile::tempdir().unwrap();
            let error = pair(Args {
                api,
                data_dir: data.to_owned(),
                config,
                output_dir: output.path().to_owned(),
            })
            .await
            .err()
            .expect("config must be refused");
            server.abort();
            let _ = server.await;
            assert_eq!(error.to_string(), expected);
            assert_eq!(
                requests.load(Ordering::SeqCst),
                0,
                "refusal must precede all HTTP requests"
            );
            assert_eq!(fs::read_dir(output.path()).unwrap().count(), 0);
        }

        #[tokio::test]
        async fn refuses_mainnet_before_contacting_api() {
            let data = tempfile::tempdir().unwrap();
            write_config(data.path(), "bitcoin");
            assert_config_refusal(
                data.path(),
                None,
                "local pairing requires a readable regtest or signet node config",
            )
            .await;
        }

        #[tokio::test]
        async fn refuses_testnet_before_contacting_api() {
            let data = tempfile::tempdir().unwrap();
            write_config(data.path(), "testnet");
            assert_config_refusal(
                data.path(),
                None,
                "local pairing requires a readable regtest or signet node config",
            )
            .await;
        }

        #[tokio::test]
        async fn refuses_testnet4_before_contacting_api() {
            let data = tempfile::tempdir().unwrap();
            write_config(data.path(), "testnet4");
            assert_config_refusal(
                data.path(),
                None,
                "local pairing requires a readable regtest or signet node config",
            )
            .await;
        }

        #[tokio::test]
        async fn refuses_unknown_network_before_contacting_api() {
            let data = tempfile::tempdir().unwrap();
            write_config(data.path(), "unknown");
            assert_config_refusal(
                data.path(),
                None,
                "local pairing requires a readable regtest or signet node config",
            )
            .await;
        }

        #[tokio::test]
        async fn refuses_config_outside_data_before_contacting_api() {
            let data = tempfile::tempdir().unwrap();
            let other = tempfile::tempdir().unwrap();
            write_config(other.path(), "regtest");
            assert_config_refusal(
                data.path(),
                Some(other.path().join("konsensus.toml")),
                "config parent directory must resolve to the node data directory",
            )
            .await;
        }

        #[tokio::test]
        async fn refuses_missing_config_before_contacting_api() {
            let data = tempfile::tempdir().unwrap();
            assert_config_refusal(
                data.path(),
                None,
                "local pairing requires a readable regtest or signet node config",
            )
            .await;
        }

        #[tokio::test]
        async fn refuses_missing_explicit_config_without_falling_back() {
            let data = tempfile::tempdir().unwrap();
            write_config(data.path(), "regtest");
            assert_config_refusal(
                data.path(),
                Some(data.path().join("missing.toml")),
                "local pairing requires a readable regtest or signet node config",
            )
            .await;
        }

        #[tokio::test]
        async fn refuses_unreadable_or_invalid_config_before_contacting_api() {
            let data = tempfile::tempdir().unwrap();
            let path = data.path().join("konsensus.toml");
            // A directory cannot be read as a config, even by privileged tests.
            fs::create_dir(&path).unwrap();
            assert_config_refusal(
                data.path(),
                None,
                "local pairing requires a readable regtest or signet node config",
            )
            .await;
            fs::remove_dir(&path).unwrap();
            fs::write(&path, "invalid config with secret material").unwrap();
            assert_config_refusal(
                data.path(),
                None,
                "local pairing requires a readable regtest or signet node config",
            )
            .await;
        }

        #[test]
        fn refuses_network_hosts_and_non_origin_urls() {
            for url in [
                "http://localhost:80",
                "http://203.0.113.1",
                "https://127.0.0.1",
                "http://127.0.0.1/api",
                "http://user:pass@127.0.0.1",
                "http://127.0.0.1/?q=1",
                "http://127.0.0.1/#x",
            ] {
                assert!(api_url(url).is_err());
            }
            for url in ["http://127.0.0.1:8080", "http://[::1]:8080"] {
                assert!(api_url(url).is_ok());
            }
        }

        #[test]
        fn refuses_output_inside_data_including_symlink_aliases() {
            let root = tempfile::tempdir().unwrap();
            let data = root.path().join("node");
            fs::create_dir(&data).unwrap();
            let nested = data.join("client");
            fs::create_dir(&nested).unwrap();
            let alias = root.path().join("alias");
            std::os::unix::fs::symlink(&nested, &alias).unwrap();
            for path in [&data, &nested, &alias] {
                assert!(directories(&data, path).is_err());
            }
            assert!(directories(&data, root.path()).is_ok());
        }

        // A lightweight API backed by the real pairing service exercises the
        // ceremony without Bitcoin Core/electrs or the ignored regtest.
        #[tokio::test]
        async fn accepts_regtest_and_saves_refresh_keys() {
            exercise_pairing(
                konsensus_api::pairing::default_pairing_scopes(),
                false,
                true,
                Scenario::default(),
            )
            .await;
        }

        #[tokio::test]
        async fn unexpected_scopes_report_only_client_id_without_admin() {
            use konsensus_api::auth::Scope::*;
            exercise_pairing(
                vec![Read, Receive, Identity],
                false,
                true,
                Scenario::default(),
            )
            .await;
        }

        #[tokio::test]
        async fn unexpected_admin_scopes_revoke_with_own_credentials() {
            use konsensus_api::auth::Scope::*;
            exercise_pairing(vec![Read, Receive, Admin], false, true, Scenario::default()).await;
        }

        #[tokio::test]
        async fn failed_revocation_reports_only_client_id() {
            use konsensus_api::auth::Scope::*;
            exercise_pairing(
                vec![Read, Receive, Admin],
                false,
                false,
                Scenario::default(),
            )
            .await;
        }

        #[tokio::test]
        async fn unexpected_token_scopes_report_only_client_id() {
            exercise_pairing(
                konsensus_api::pairing::default_pairing_scopes(),
                true,
                true,
                Scenario::default(),
            )
            .await;
        }

        #[tokio::test]
        async fn accepts_signet_and_saves_refresh_keys() {
            exercise_pairing(
                konsensus_api::pairing::default_pairing_scopes(),
                false,
                true,
                Scenario {
                    config_network: "signet",
                    status_network: Some("signet"),
                    ..Scenario::default()
                },
            )
            .await;
        }

        #[tokio::test]
        async fn mainnet_status_reports_only_client_id_and_writes_no_file() {
            exercise_pairing(
                konsensus_api::pairing::default_pairing_scopes(),
                false,
                true,
                Scenario {
                    status_network: Some("bitcoin"),
                    ..Scenario::default()
                },
            )
            .await;
        }

        #[tokio::test]
        async fn mismatched_allowed_status_writes_no_file() {
            exercise_pairing(
                konsensus_api::pairing::default_pairing_scopes(),
                false,
                true,
                Scenario {
                    status_network: Some("signet"),
                    ..Scenario::default()
                },
            )
            .await;
        }

        #[tokio::test]
        async fn missing_status_network_writes_no_file() {
            exercise_pairing(
                konsensus_api::pairing::default_pairing_scopes(),
                false,
                true,
                Scenario {
                    status_network: None,
                    ..Scenario::default()
                },
            )
            .await;
        }

        #[tokio::test]
        async fn failed_confirm_only_claims_pairing_may_exist() {
            exercise_pairing(
                konsensus_api::pairing::default_pairing_scopes(),
                false,
                true,
                Scenario {
                    confirm: ConfirmOutcome::Refused,
                    ..Scenario::default()
                },
            )
            .await;
        }

        #[tokio::test]
        async fn unknown_confirm_outcome_only_claims_pairing_may_exist() {
            exercise_pairing(
                konsensus_api::pairing::default_pairing_scopes(),
                false,
                true,
                Scenario {
                    confirm: ConfirmOutcome::LostResponse,
                    ..Scenario::default()
                },
            )
            .await;
        }

        #[derive(Clone, Copy, PartialEq)]
        enum ConfirmOutcome {
            Confirmed,
            Refused,
            LostResponse,
        }

        struct Scenario {
            config_network: &'static str,
            status_network: Option<&'static str>,
            confirm: ConfirmOutcome,
        }

        impl Default for Scenario {
            fn default() -> Self {
                Self {
                    config_network: "regtest",
                    status_network: Some("regtest"),
                    confirm: ConfirmOutcome::Confirmed,
                }
            }
        }

        async fn exercise_pairing(
            scopes: Vec<konsensus_api::auth::Scope>,
            corrupt_token: bool,
            revoke_ok: bool,
            scenario: Scenario,
        ) {
            use axum::{
                extract::{Query, State},
                http::HeaderMap,
                response::IntoResponse,
                routing::{get, post},
                Json,
            };
            use konsensus_api::pairing::{self, PairingService};
            use serde_json::{json, Value};
            use std::{collections::HashMap, sync::Arc};

            let accepted = scopes == pairing::default_pairing_scopes()
                && !corrupt_token
                && scenario.status_network == Some(scenario.config_network)
                && scenario.confirm == ConfirmOutcome::Confirmed;
            let should_read_status = scopes == pairing::default_pairing_scopes()
                && !corrupt_token
                && scenario.confirm == ConfirmOutcome::Confirmed;
            let status_reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let captured_reads = status_reads.clone();
            let can_revoke = scopes.contains(&konsensus_api::auth::Scope::Admin) && revoke_ok;
            let data = tempfile::tempdir().unwrap();
            let output = tempfile::tempdir().unwrap();
            write_config(data.path(), scenario.config_network);
            // Deliberately use a nested layout: read the API-named file rather
            // than assume a particular pairing-directory depth.
            let service = Arc::new(
                PairingService::open(&data.path().join("nested"), String::new(), false)
                    .unwrap()
                    .without_stdout_code(),
            );
            let router = axum::Router::new()
                .route("/api/v1/pair/request", post(|State(svc): State<Arc<PairingService>>, Json(body): Json<Value>| async move {
                    let pending = svc.request_pairing("test", body["client_pubkey"].as_str().unwrap()).unwrap();
                    Json(json!({"challenge_path": svc.dir().join(format!("challenge-{}", pending.pair_id)), "pair_id": pending.pair_id}))
                }))
                .route("/api/v1/pair/confirm", post(move |State(svc): State<Arc<PairingService>>, Json(body): Json<Value>| {
                    let scopes = scopes.clone();
                    async move {
                    if scenario.confirm == ConfirmOutcome::Refused {
                        return axum::http::StatusCode::FORBIDDEN.into_response();
                    }
                    let paired = svc.confirm_pairing(body["pair_id"].as_str().unwrap(), body["signature"].as_str().unwrap(), scopes).unwrap();
                    if scenario.confirm == ConfirmOutcome::LostResponse {
                        return (axum::http::StatusCode::OK, "lost confirm response").into_response();
                    }
                    Json(json!({"client_id": paired.client_id, "scopes": paired.scopes})).into_response()
                }}))
                .route("/api/v1/pair/challenge", get(|State(svc): State<Arc<PairingService>>, Query(query): Query<HashMap<String, String>>, headers: HeaderMap| async move {
                    let proof = headers["authorization"].to_str().unwrap().strip_prefix("PairChallenge ").unwrap();
                    let (timestamp, signature) = proof.split_once(':').unwrap();
                    let Ok(challenge) = svc.issue_local_token_challenge(&query["client_id"], timestamp.parse().unwrap(), signature) else {
                        return axum::http::StatusCode::UNAUTHORIZED.into_response();
                    };
                    Json(json!({"challenge": challenge})).into_response()
                }))
                .route("/api/v1/pair/token", post(move |State(svc): State<Arc<PairingService>>, Json(body): Json<Value>| async move {
                    let token = svc.issue_token("test-node", "test-jwt-secret", body["client_id"].as_str().unwrap(), body["challenge"].as_str().unwrap(), body["signature"].as_str().unwrap()).unwrap();
                    let mut scopes = token.scopes;
                    if corrupt_token { scopes.push(konsensus_api::auth::Scope::Spend); }
                    Json(json!({"token": token.token, "expires_at": token.expires_at, "scopes": scopes}))
                }))
                .route("/api/v1/status", get(move |State(svc): State<Arc<PairingService>>, headers: HeaderMap| {
                    let captured_reads = captured_reads.clone();
                    async move {
                        let token = headers["authorization"].to_str().unwrap().strip_prefix("Bearer ").unwrap();
                        let claims = konsensus_api::auth::validate_token(token, "test-jwt-secret").unwrap();
                        assert!(claims.scp.contains(&konsensus_api::auth::Scope::Read));
                        assert!(svc.list_clients().iter().any(|client| Some(client.client_id.as_str()) == claims.cid.as_deref()));
                        captured_reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Json(json!({"network": scenario.status_network}))
                    }
                }))
                .route("/api/v1/pair/revoke", post(move |State(svc): State<Arc<PairingService>>, headers: HeaderMap, Json(body): Json<Value>| async move {
                    // Enforce the live route's admin gate, and prove that the
                    // credential belongs to the exact pairing being removed.
                    let token = headers["authorization"].to_str().unwrap().strip_prefix("Bearer ").unwrap();
                    let claims = konsensus_api::auth::validate_token(token, "test-jwt-secret").unwrap();
                    assert_eq!(claims.cid.as_deref(), body["client_id"].as_str());
                    assert!(claims.scp.contains(&konsensus_api::auth::Scope::Admin));
                    if !revoke_ok { return axum::http::StatusCode::FORBIDDEN; }
                    svc.revoke(body["client_id"].as_str().unwrap()).unwrap();
                    axum::http::StatusCode::NO_CONTENT
                }))
                .with_state(service.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let api = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap();
            });
            let mut ids = Vec::new();
            for run in 0..2 {
                service.open_pairing_window(Duration::from_secs(60));
                // An explicit node config must override the default path.
                let config = (run == 1).then(|| {
                    let explicit = data.path().join("custom.toml");
                    fs::rename(data.path().join("konsensus.toml"), &explicit).unwrap();
                    write_config(data.path(), "bitcoin");
                    // A symlink alias is accepted when its parent resolves to data.
                    let alias = output.path().join("node-alias");
                    std::os::unix::fs::symlink(data.path(), &alias).unwrap();
                    alias.join(explicit.file_name().unwrap())
                });
                let result = pair(Args {
                    api: api.clone(),
                    data_dir: data.path().to_owned(),
                    config,
                    output_dir: output.path().to_owned(),
                })
                .await;
                if !accepted {
                    let error = result
                        .err()
                        .expect("unsafe or uncertain pairing must be refused")
                        .to_string();
                    assert_eq!(fs::read_dir(output.path()).unwrap().count(), 0);
                    let clients = service.list_clients();
                    if can_revoke {
                        assert!(clients.is_empty(), "the failed pairing must be revoked");
                        assert_eq!(error, "pairing rejected; newly created pairing revoked");
                    } else {
                        if scenario.confirm == ConfirmOutcome::Refused {
                            assert!(clients.is_empty());
                        } else {
                            assert_eq!(clients.len(), 1);
                        }
                        let prefix = if scenario.confirm == ConfirmOutcome::Confirmed {
                            "pairing failed; owner must revoke client id: "
                        } else {
                            "pairing may exist; owner should check and revoke client id: "
                        };
                        let id = error.strip_prefix(prefix).expect("must report only the known pairing state and locally derived client id");
                        assert_eq!(id.len(), 32);
                        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
                        if let Some(client) = clients.first() {
                            assert_eq!(id, client.client_id);
                        }
                    }
                    assert_eq!(
                        status_reads.load(std::sync::atomic::Ordering::SeqCst),
                        usize::from(should_read_status)
                    );
                    break;
                }
                assert_eq!(
                    status_reads.load(std::sync::atomic::Ordering::SeqCst),
                    run + 1
                );
                let report = result.unwrap();
                let credentials: Value =
                    serde_json::from_slice(&fs::read(&report.file_path).unwrap()).unwrap();
                assert_eq!(credentials["scopes"], json!(["read", "receive"]));
                assert!(!credentials["token"].as_str().unwrap().is_empty());
                let seed: [u8; 32] =
                    hex::decode(credentials["client_secret_key_hex"].as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap();
                let key = SigningKey::from_bytes(&seed);
                assert!(
                    report.client_id
                        == pairing::client_id_from_pubkey(&hex::encode(
                            key.verifying_key().to_bytes()
                        ))
                );
                // The saved key actually authenticates a later refresh request.
                let timestamp = chrono::Utc::now().timestamp() + 1;
                let message = format!("bitsov-pair-challenge-v1:{}:{timestamp}", report.client_id);
                let nonce = service
                    .issue_local_token_challenge(
                        &report.client_id,
                        timestamp,
                        &hex::encode(key.sign(message.as_bytes()).to_bytes()),
                    )
                    .unwrap();
                assert!(service
                    .issue_token(
                        "test-node",
                        "test-jwt-secret",
                        &report.client_id,
                        &nonce,
                        &hex::encode(key.sign(nonce.as_bytes()).to_bytes())
                    )
                    .is_ok());
                ids.push(report.client_id);
            }
            if accepted {
                assert_ne!(ids[0], ids[1], "each run uses a fresh client key");
            }
            server.abort();
            let _ = server.await;
        }

        #[test]
        fn creates_private_new_files_without_overwriting() {
            let output = tempfile::tempdir().unwrap();
            let first = write_credentials(output.path(), b"first secret").unwrap();
            let second = write_credentials(output.path(), b"second secret").unwrap();
            assert_ne!(first, second);
            assert_eq!(fs::read(&first).unwrap(), b"first secret");
            for path in [first, second] {
                assert_eq!(
                    fs::metadata(path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
    }
}

#[cfg(unix)]
#[tokio::main]
async fn main() {
    use clap::Parser;
    match unix::pair(unix::Args::parse()).await {
        Ok(report) => println!(
            "{}",
            serde_json::to_string(&report).expect("serialize safe report")
        ),
        Err(message) => {
            eprintln!("local_pair: {message}");
            std::process::exit(1);
        }
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("local_pair requires macOS or Linux");
    std::process::exit(1);
}
