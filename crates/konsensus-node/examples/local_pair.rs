//! Owner-run test/dev helper; run outside the paired client's sandbox.
//! Usage: local_pair --api http://127.0.0.1:PORT --data-dir NODE_DIR --output-dir CLIENT_DIR
//! Both directories must already exist. Give the client only the resulting file,
//! never access to NODE_DIR. The JSON file contains a short-lived read+receive
//! token and the Ed25519 seed needed for subsequent signed token refreshes.
//! On an already paired node, the owner must first open its pairing window.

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
    use zeroize::Zeroizing;

    // Errors are fixed strings: never display HTTP bodies, headers, key material,
    // challenges, or library errors which could contain any of those values.
    type Result<T> = std::result::Result<T, &'static str>;

    #[derive(clap::Parser)]
    #[command(about = "Owner-run local pairing helper (test/dev only)")]
    pub struct Args {
        #[arg(long)]
        api: String,
        #[arg(long)]
        data_dir: PathBuf,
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
        token: String,
        expires_at: i64,
        scopes: Vec<String>,
    }

    #[derive(Serialize)]
    struct Credentials<'a> {
        client_id: &'a str,
        client_secret_key_hex: &'a str,
        #[serde(flatten)]
        token: Token,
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
        request
            .send()
            .await
            .map_err(|_| "pairing API request failed")?
            .error_for_status()
            .map_err(|_| "pairing API refused request")?
            .json()
            .await
            .map_err(|_| "invalid pairing API response")
    }

    fn read_receive(scopes: &[String]) -> bool {
        scopes.len() == 2
            && scopes.iter().any(|s| s == "read")
            && scopes.iter().any(|s| s == "receive")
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
            file.sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(&path);
            return Err("cannot write credential file");
        }
        Ok(path)
    }

    pub async fn pair(args: Args) -> Result<Report> {
        let api = api_url(&args.api)?;
        let (data, output) = directories(&args.data_dir, &args.output_dir)?;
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
            return Err("challenge path does not match the node data directory");
        }
        let challenge =
            Zeroizing::new(fs::read(&challenge_path).map_err(|_| "cannot read pairing challenge")?);
        if challenge.len() != 32 {
            return Err("invalid pairing challenge length");
        }
        let proof = Zeroizing::new(konsensus_api::pairing::PairingService::proof_message(
            &pending.pair_id,
            &public,
            &challenge,
        ));
        let confirmed: Confirmed = response(http.post(api.join("api/v1/pair/confirm").unwrap()).json(
            &serde_json::json!({"pair_id": pending.pair_id, "signature": hex::encode(key.sign(&proof).to_bytes())}),
        ))
        .await?;
        if confirmed.client_id != konsensus_api::pairing::client_id_from_pubkey(&public) {
            return Err("client id does not match the fresh client key");
        }
        if !read_receive(&confirmed.scopes) {
            return Err("pairing did not return read+receive scopes");
        }
        let timestamp = chrono::Utc::now().timestamp();
        let message = format!(
            "bitsov-pair-challenge-v1:{}:{timestamp}",
            confirmed.client_id
        );
        let signature = hex::encode(key.sign(message.as_bytes()).to_bytes());
        let mut url = api.join("api/v1/pair/challenge").unwrap();
        url.query_pairs_mut()
            .append_pair("client_id", &confirmed.client_id);
        #[derive(Deserialize)]
        struct Challenge {
            challenge: String,
        }
        let nonce: Challenge = response(http.get(url).header(
            reqwest::header::AUTHORIZATION,
            format!("PairChallenge {timestamp}:{signature}"),
        ))
        .await?;
        let token: Token = response(http.post(api.join("api/v1/pair/token").unwrap()).json(
            &serde_json::json!({
                "client_id": confirmed.client_id,
                "challenge": nonce.challenge,
                "signature": hex::encode(key.sign(nonce.challenge.as_bytes()).to_bytes()),
            }),
        ))
        .await?;
        if !read_receive(&token.scopes) || token.token.is_empty() {
            return Err("token did not return read+receive scopes");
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

    #[cfg(test)]
    mod tests {
        use super::*;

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
        async fn pairs_fresh_clients_and_saves_refresh_keys() {
            use axum::{
                extract::{Query, State},
                http::HeaderMap,
                routing::{get, post},
                Json,
            };
            use konsensus_api::pairing::{self, PairingService};
            use serde_json::{json, Value};
            use std::{collections::HashMap, sync::Arc};

            let data = tempfile::tempdir().unwrap();
            let output = tempfile::tempdir().unwrap();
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
                .route("/api/v1/pair/confirm", post(|State(svc): State<Arc<PairingService>>, Json(body): Json<Value>| async move {
                    let paired = svc.confirm_pairing(body["pair_id"].as_str().unwrap(), body["signature"].as_str().unwrap(), pairing::default_pairing_scopes()).unwrap();
                    Json(json!({"client_id": paired.client_id, "scopes": paired.scopes}))
                }))
                .route("/api/v1/pair/challenge", get(|State(svc): State<Arc<PairingService>>, Query(query): Query<HashMap<String, String>>, headers: HeaderMap| async move {
                    let proof = headers["authorization"].to_str().unwrap().strip_prefix("PairChallenge ").unwrap();
                    let (timestamp, signature) = proof.split_once(':').unwrap();
                    let challenge = svc.issue_local_token_challenge(&query["client_id"], timestamp.parse().unwrap(), signature).unwrap();
                    Json(json!({"challenge": challenge}))
                }))
                .route("/api/v1/pair/token", post(|State(svc): State<Arc<PairingService>>, Json(body): Json<Value>| async move {
                    let token = svc.issue_token("test-node", "test-jwt-secret", body["client_id"].as_str().unwrap(), body["challenge"].as_str().unwrap(), body["signature"].as_str().unwrap()).unwrap();
                    Json(json!({"token": token.token, "expires_at": token.expires_at, "scopes": token.scopes}))
                }))
                .with_state(service.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let api = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap();
            });
            let mut ids = Vec::new();
            for _ in 0..2 {
                service.open_pairing_window(Duration::from_secs(60));
                let report = pair(Args {
                    api: api.clone(),
                    data_dir: data.path().to_owned(),
                    output_dir: output.path().to_owned(),
                })
                .await
                .unwrap();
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
            assert_ne!(ids[0], ids[1], "each run uses a fresh client key");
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
