use super::*;
use std::os::unix::fs::PermissionsExt;

fn credentials(mode: u32, contents: &str) -> tempfile::NamedTempFile {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), contents).unwrap();
    std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    file
}
const CONFIG: &str = "token_url = 'https://login.invalid/token'\nclient_id = 'private-id'\nclient_secret = 'private-secret'\n";

#[test]
fn bearer_permissions_and_redaction() {
    for mode in [0o644, 0o640, 0o400, 0o660, 0o700] {
        let file = credentials(mode, CONFIG);
        let error = BearerAuth::from_file(file.path()).unwrap_err();
        assert!(error.to_string().contains("0600"));
        assert!(!format!("{error:?}").contains("private-secret"));
    }
    let file = credentials(0o600, CONFIG);
    let auth = BearerAuth::from_file(file.path()).unwrap();
    let debug = format!("{auth:?}");
    for private in ["private-secret", "private-id", "login.invalid"] {
        assert!(!debug.contains(private));
    }
    let file = credentials(0o600, "client_secret = 'private-secret'\nbad toml");
    let error = BearerAuth::from_file(file.path()).unwrap_err();
    assert!(!format!("{error:?} {error}").contains("private-secret"));
}

#[test]
fn bearer_rejects_unsafe_token_urls() {
    for url in [
        "http://login.invalid/token",
        "https://user:private-secret@login.invalid/token",
        "https://login.invalid/token?secret=private-secret",
        "https://login.invalid/#private-secret",
    ] {
        let file = credentials(0o600, &CONFIG.replace("https://login.invalid/token", url));
        let error = BearerAuth::from_file(file.path()).unwrap_err();
        assert!(!format!("{error:?} {error}").contains("private-secret"));
    }
}

#[derive(Debug)]
struct Wire {
    replies: std::sync::Mutex<std::collections::VecDeque<(u16, &'static str)>>,
    token_calls: std::sync::atomic::AtomicUsize,
    api_calls: std::sync::atomic::AtomicUsize,
}
impl HttpTransport for Wire {
    fn execute(
        &self,
        request: RequestBuilder,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Response, esplora_client::Error>> + Send + '_>,
    > {
        Box::pin(async move {
            use std::sync::atomic::Ordering::SeqCst;
            let request = request.build().unwrap();
            for secret in ["private-id", "private-secret", "private-token"] {
                assert!(!request.url().as_str().contains(secret));
            }
            if request.url().host_str() == Some("login.invalid") {
                self.token_calls.fetch_add(1, SeqCst);
                assert_eq!(request.method(), reqwest::Method::POST);
                assert!(!request.headers().contains_key(AUTHORIZATION));
                let body =
                    std::str::from_utf8(request.body().unwrap().as_bytes().unwrap()).unwrap();
                for field in [
                    "client_id=private-id",
                    "client_secret=private-secret",
                    "grant_type=client_credentials",
                    "scope=openid",
                ] {
                    assert!(body.contains(field));
                }
            } else {
                self.api_calls.fetch_add(1, SeqCst);
                if request
                    .url()
                    .host_str()
                    .is_some_and(|host| host.starts_with("fallback"))
                {
                    assert!(!request.headers().contains_key(AUTHORIZATION));
                } else {
                    let header = &request.headers()[AUTHORIZATION];
                    assert!(header.is_sensitive());
                    assert_eq!(header, "Bearer private-token");
                    assert!(!format!("{request:?}").contains("private-token"));
                }
            }
            let (status, body) = self
                .replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected extra request");
            Ok(http::Response::builder()
                .status(status)
                .body(body)
                .unwrap()
                .into())
        })
    }
}
const TOKEN: &str = r#"{"access_token":"private-token","expires_in":300}"#;
pub(crate) fn auth_with_wire(wire: Arc<dyn HttpTransport>) -> Arc<BearerAuth> {
    let file = credentials(0o600, CONFIG);
    let mut auth = BearerAuth::from_file(file.path()).unwrap();
    Arc::get_mut(&mut auth).unwrap().wire = Some(wire);
    auth
}
fn fixture(replies: Vec<(u16, &'static str)>) -> (Arc<BearerAuth>, Arc<Wire>) {
    let wire = Arc::new(Wire {
        replies: std::sync::Mutex::new(replies.into()),
        token_calls: 0.into(),
        api_calls: 0.into(),
    });
    (auth_with_wire(wire.clone()), wire)
}
async fn get(transport: &BearerTransport) -> Response {
    transport
        .execute(Client::new().get("https://api.invalid/api/blocks/tip/height"))
        .await
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn bearer_refreshes_before_expiry_and_client_clones_use_live_headers() {
    let (auth, wire) = fixture(vec![
        (200, TOKEN),
        (200, "900000"),
        (200, "900001"),
        (200, TOKEN),
        (200, "900002"),
    ]);
    let transport = auth.transport("https://api.invalid/api").unwrap();
    let client: esplora_client::AsyncClient =
        esplora_client::AsyncClient::from_client("https://api.invalid/api".into(), Client::new())
            .with_transport(transport);
    assert_eq!(client.get_height().await.unwrap(), 900000);
    tokio::time::advance(Duration::from_secs(269)).await;
    assert_eq!(client.clone().get_height().await.unwrap(), 900001);
    assert_eq!(
        wire.token_calls.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(client.clone().get_height().await.unwrap(), 900002);
    assert_eq!(
        wire.token_calls.load(std::sync::atomic::Ordering::SeqCst),
        2
    );
}

#[tokio::test]
async fn bearer_401_refreshes_once_and_redacts_error_response() {
    let (auth, wire) = fixture(vec![
        (200, TOKEN),
        (401, "private-token"),
        (200, TOKEN),
        (401, "private-secret private-token"),
    ]);
    let transport = auth.transport("https://api.invalid/api").unwrap();
    let client: esplora_client::AsyncClient =
        esplora_client::AsyncClient::from_client("https://api.invalid/api".into(), Client::new())
            .with_transport(transport);
    let error = client.get_height().await.unwrap_err();
    assert!(!format!("{error:?} {error}").contains("private-"));
    assert_eq!(
        wire.token_calls.load(std::sync::atomic::Ordering::SeqCst),
        2
    );
    assert_eq!(wire.api_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
async fn bearer_401_recovers_and_concurrent_rejections_reuse_new_generation() {
    let (auth, wire) = fixture(vec![(200, TOKEN), (401, ""), (200, TOKEN), (200, "900000")]);
    let transport = auth.transport("https://api.invalid/api").unwrap();
    assert_eq!(get(&transport).await.text().await.unwrap(), "900000");
    // An in-flight request using generation 1 need not fetch generation 3.
    auth.header(Some(1)).await.unwrap();
    assert_eq!(
        wire.token_calls.load(std::sync::atomic::Ordering::SeqCst),
        2
    );
}

#[tokio::test]
async fn bearer_token_errors_are_redacted_and_never_send_api_request() {
    for reply in [
        (401, "private-secret"),
        (200, "private-token"),
        (
            200,
            r#"{"access_token":"private-token\n","expires_in":300}"#,
        ),
        (200, r#"{"access_token":"private-token","expires_in":0}"#),
    ] {
        let (auth, wire) = fixture(vec![reply]);
        let transport = auth.transport("https://api.invalid/api").unwrap();
        let error = transport
            .execute(Client::new().get("https://api.invalid/api/blocks/tip/height"))
            .await
            .unwrap_err();
        assert!(!format!("{error:?} {error} {auth:?} {transport:?}").contains("private-"));
        assert_eq!(wire.api_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn bearer_never_sends_credentials_to_other_endpoints() {
    let (auth, wire) = fixture(vec![]);
    let transport = auth.transport("https://api.invalid/api").unwrap();
    for url in [
        "https://fallback.invalid/api/blocks/tip/height",
        "https://api.invalid/api-evil/blocks/tip/height",
    ] {
        assert!(transport.execute(Client::new().get(url)).await.is_err());
    }
    assert_eq!(
        wire.token_calls.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[test]
fn bearer_refuses_symlinks_and_directories() {
    let file = credentials(0o600, CONFIG);
    let dir = tempfile::tempdir().unwrap();
    let link = dir.path().join("credentials");
    std::os::unix::fs::symlink(file.path(), &link).unwrap();
    assert!(BearerAuth::from_file(&link).is_err());
    assert!(BearerAuth::from_file(dir.path()).is_err());
}

/// Run explicitly outside the sandbox: cargo test -p konsensus-chain bearer_mock_server -- --ignored
#[tokio::test]
#[ignore = "requires loopback sockets"]
async fn bearer_mock_server_receives_form_and_authorization_header() {
    use axum::{
        extract::{Form, State},
        http::HeaderMap,
        routing::{get, post},
        Router,
    };
    use std::{
        collections::HashMap,
        sync::atomic::{AtomicUsize, Ordering::SeqCst},
    };
    async fn token(Form(form): Form<HashMap<String, String>>) -> &'static str {
        assert_eq!(
            form.get("client_id").map(String::as_str),
            Some("private-id")
        );
        assert_eq!(
            form.get("client_secret").map(String::as_str),
            Some("private-secret")
        );
        assert_eq!(
            form.get("grant_type").map(String::as_str),
            Some("client_credentials")
        );
        assert_eq!(form.get("scope").map(String::as_str), Some("openid"));
        TOKEN
    }
    async fn height(
        State(calls): State<Arc<AtomicUsize>>,
        headers: HeaderMap,
    ) -> (axum::http::StatusCode, &'static str) {
        assert_eq!(
            headers.get("authorization").unwrap(),
            "Bearer private-token"
        );
        if calls.fetch_add(1, SeqCst) == 0 {
            (axum::http::StatusCode::UNAUTHORIZED, "private-token")
        } else {
            (axum::http::StatusCode::OK, "900000")
        }
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let app = Router::new()
        .route("/token", post(token))
        .route("/api/blocks/tip/height", get(height))
        .with_state(calls.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let file = credentials(0o600, CONFIG);
    let mut auth = BearerAuth::from_file(file.path()).unwrap();
    // Test-only loopback transport; production loader requires HTTPS.
    Arc::get_mut(&mut auth).unwrap().credentials.token_url = format!("{base}/token");
    let transport = Arc::new(BearerTransport {
        auth,
        endpoint: format!("{base}/api"),
    });
    let client: esplora_client::AsyncClient =
        esplora_client::AsyncClient::from_client(format!("{base}/api"), Client::new())
            .with_transport(transport);
    assert_eq!(client.get_height().await.unwrap(), 900000);
    assert_eq!(calls.load(SeqCst), 2);
    server.abort();
}

#[tokio::test]
async fn bearer_success_body_decode_errors_do_not_echo_token() {
    let (auth, _) = fixture(vec![(200, TOKEN), (200, r#"{"1":"private-token"}"#)]);
    let client: esplora_client::AsyncClient =
        esplora_client::AsyncClient::from_client("https://api.invalid/api".into(), Client::new())
            .with_transport(auth.transport("https://api.invalid/api").unwrap());
    let error = client.get_fee_estimates().await.unwrap_err();
    assert!(!format!("{error:?} {error}").contains("private-token"));
}

#[tokio::test]
async fn bearer_canonicalizes_endpoint_url() {
    let (auth, _) = fixture(vec![(200, TOKEN), (200, "900000")]);
    let transport = auth.transport("https://API.INVALID:443/api").unwrap();
    assert_eq!(get(&transport).await.status(), 200);
}

#[tokio::test(start_paused = true)]
async fn bearer_ldk_live_refresh_failure_falls_back_without_auth() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    #[derive(Debug)]
    struct FailoverWire {
        tokens: AtomicUsize,
        primary: AtomicUsize,
        fallback: AtomicUsize,
    }
    impl HttpTransport for FailoverWire {
        fn execute(
            &self,
            request: RequestBuilder,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Response, esplora_client::Error>>
                    + Send
                    + '_,
            >,
        > {
            Box::pin(async move {
                let request = request.build().unwrap();
                let (status, body) = match request.url().host_str().unwrap() {
                    "login.invalid" => {
                        if self.tokens.fetch_add(1, SeqCst) == 0 {
                            (200, TOKEN)
                        } else {
                            (503, "private-secret private-token")
                        }
                    }
                    "live.invalid" => {
                        self.primary.fetch_add(1, SeqCst);
                        assert_eq!(request.headers()[AUTHORIZATION], "Bearer private-token");
                        (200, "900000")
                    }
                    "fallback.invalid" => {
                        self.fallback.fetch_add(1, SeqCst);
                        assert!(!request.headers().contains_key(AUTHORIZATION));
                        assert_eq!(request.url().path(), "/api/blocks/tip/height");
                        (200, "900001")
                    }
                    _ => panic!("unexpected endpoint"),
                };
                Ok(http::Response::builder()
                    .status(status)
                    .body(body)
                    .unwrap()
                    .into())
            })
        }
    }
    let wire = Arc::new(FailoverWire {
        tokens: 0.into(),
        primary: 0.into(),
        fallback: 0.into(),
    });
    let auth = auth_with_wire(wire.clone());
    let failover = BearerFailover::new(
        auth,
        "https://live.invalid/api",
        vec!["https://fallback.invalid/api".into()],
    )
    .unwrap();
    let client: esplora_client::AsyncClient =
        esplora_client::AsyncClient::from_client("https://live.invalid/api".into(), Client::new())
            .with_transport(failover.clone());
    assert_eq!(client.get_height().await.unwrap(), 900000);
    tokio::time::advance(Duration::from_secs(270)).await;
    assert_eq!(client.clone().get_height().await.unwrap(), 900001);
    let started = Instant::now();
    for _ in 0..8 {
        assert_eq!(client.clone().get_height().await.unwrap(), 900001);
    }
    assert_eq!(started.elapsed(), Duration::ZERO);
    assert_eq!(wire.tokens.load(SeqCst), 2);
    assert_eq!(wire.primary.load(SeqCst), 1);
    assert_eq!(wire.fallback.load(SeqCst), 9);
    assert_eq!(failover.active_host().as_deref(), Some("fallback.invalid"));
}

#[tokio::test(start_paused = true)]
async fn bearer_broadcast_preserves_429_and_bounded_retry_delay() {
    let (auth, _) = fixture(vec![(200, TOKEN), (429, "private-token")]);
    let transport = BearerFailover::new(auth, "https://only429.invalid/api", vec![]).unwrap();
    let error = transport
        .execute(
            Client::new()
                .post("https://only429.invalid/api/tx")
                .body("transaction"),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        esplora_client::Error::HttpResponse { status: 429, .. }
    ));
    assert!(transport.rate_limit_failure().is_some());
    assert_eq!(transport.retry_delay(), Duration::from_secs(10));
}

#[tokio::test(start_paused = true)]
async fn bearer_primary_429_healthy_fallback_clears_health_and_broadcast_delay() {
    let (auth, wire) = fixture(vec![
        (200, TOKEN),
        (429, "private-token"),
        (200, "900000"),
        (200, "ok"),
    ]);
    let transport = BearerFailover::new(
        auth,
        "https://primary429.invalid/api",
        vec!["https://fallback.invalid/api".into()],
    )
    .unwrap();
    assert_eq!(
        transport
            .execute(Client::new().get("https://primary429.invalid/api/blocks/tip/height"))
            .await
            .unwrap()
            .status(),
        200
    );
    assert!(transport.rate_limit_failure().is_none());
    assert_eq!(transport.retry_delay(), Duration::ZERO);
    assert_eq!(transport.active_host().as_deref(), Some("fallback.invalid"));
    // A broadcast must not wait for the primary cooldown before trying fallback.
    // Current primary cooldown remains, so skip it for this broadcast as well.
    assert_eq!(
        transport
            .execute(
                Client::new()
                    .post("https://primary429.invalid/api/tx")
                    .body("transaction")
            )
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(wire.api_calls.load(std::sync::atomic::Ordering::SeqCst), 3);
}

#[tokio::test(start_paused = true)]
async fn bearer_token_failure_and_fallback_429_preserve_broadcast_retry() {
    let (auth, _) = fixture(vec![(503, "private-secret"), (429, "private-token")]);
    let transport = BearerFailover::new(
        auth,
        "https://oauth-down.invalid/api",
        vec!["https://fallback429.invalid/api".into()],
    )
    .unwrap();
    let error = transport
        .execute(
            Client::new()
                .post("https://oauth-down.invalid/api/tx")
                .body("transaction"),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        esplora_client::Error::HttpResponse { status: 429, .. }
    ));
    assert!(transport.rate_limit_failure().is_some());
    assert_eq!(transport.retry_delay(), Duration::from_secs(10));
}

#[tokio::test]
async fn bearer_fallback_logs_host_only_without_secrets() {
    #[derive(Clone)]
    struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let output = Capture(Arc::default());
    let sink = output.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || sink.clone())
        .finish();
    // This test binary has one capture subscriber. A global dispatcher keeps
    // callsite interest stable while other Tokio tests exercise the same site.
    tracing::subscriber::set_global_default(subscriber).unwrap();
    let (auth, _) = fixture(vec![(503, "private-secret"), (200, "900000")]);
    let transport = BearerFailover::new(
        auth,
        "https://logs.invalid/api",
        vec!["https://fallback-logs.invalid/private-path".into()],
    )
    .unwrap();
    transport
        .execute(Client::new().get("https://logs.invalid/api/blocks/tip/height"))
        .await
        .unwrap();
    // Without credentials a source may be a private address: only its role.
    let (transport, wire) = plain("logs-1.invalid", "logs-2.invalid", [true, true]);
    wire.set("logs-1.invalid", 503);
    ask(&transport, "logs-1.invalid").await.unwrap();
    let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("source=\"fallback\""));
    assert!(!logs.contains("logs-1.invalid") && !logs.contains("logs-2.invalid"));
    assert!(!logs.contains("remote words"));
    assert!(logs.contains("fallback-logs.invalid"));
    assert!(logs.contains("third_party"));
    for private in [
        "private-secret",
        "private-token",
        "private-id",
        "private-path",
        "login.invalid",
    ] {
        assert!(!logs.contains(private));
    }
}

#[tokio::test]
async fn bearer_chain_provider_sends_header_and_reports_third_party_host() {
    use konsensus_core::traits::chain::{ChainProvider, TrustLevel};
    let (auth, wire) = fixture(vec![(200, TOKEN), (200, "900000")]);
    let provider = crate::EsploraProvider::new(crate::EsploraConfig::custom(
        "https://api.invalid/api".into(),
        TrustLevel::ServerTrust,
    ))
    .unwrap()
    .with_bearer(auth)
    .unwrap();
    assert_eq!(provider.get_block_height().await.unwrap(), 900000);
    assert_eq!(wire.api_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(provider.chain_view().host.as_deref(), Some("api.invalid"));
    assert_eq!(provider.chain_view().trust_level, "third_party");
}

#[tokio::test]
async fn bearer_provider_preserves_configured_request_budgets() {
    use konsensus_core::traits::chain::{ChainProvider, TrustLevel};
    #[derive(Debug)]
    struct Budgets(u64);
    impl HttpTransport for Budgets {
        fn execute(
            &self,
            request: RequestBuilder,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Response, esplora_client::Error>>
                    + Send
                    + '_,
            >,
        > {
            Box::pin(async move {
                let request = request.build().unwrap();
                let (seconds, body) = match request.url().path() {
                    "/token" => (4, TOKEN),
                    "/api/blocks/tip/height" => (4, "900000"),
                    "/api/fee-estimates" => (self.0, r#"{"6":2.0}"#),
                    _ => panic!("unexpected request"),
                };
                assert_eq!(request.timeout(), Some(&Duration::from_secs(seconds)));
                Ok(http::Response::builder().body(body).unwrap().into())
            })
        }
    }
    for seconds in [30, 17] {
        let mut config = crate::EsploraConfig::custom(
            "https://budgets.invalid/api".into(),
            TrustLevel::ServerTrust,
        );
        config.timeout_secs = seconds;
        let provider = crate::EsploraProvider::new(config)
            .unwrap()
            .with_bearer(auth_with_wire(Arc::new(Budgets(seconds))))
            .unwrap();
        assert_eq!(provider.get_block_height().await.unwrap(), 900000);
        provider.estimate_fee(6).await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn bearer_failed_token_posts_are_coalesced_during_backoff() {
    use std::sync::atomic::Ordering::SeqCst;
    for reply in [(503, "private-secret"), (200, "private-token")] {
        let (auth, wire) = fixture(vec![reply; 9]);
        let started = Instant::now();
        assert!(auth.header(None).await.is_err());
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let auth = auth.clone();
            tasks.spawn(async move {
                assert!(auth.header(None).await.is_err());
            });
        }
        while let Some(task) = tasks.join_next().await {
            task.unwrap();
        }
        assert_eq!(wire.token_calls.load(SeqCst), 1);
        assert_eq!(started.elapsed(), Duration::ZERO, "cooldown must not sleep");
        // The retry window is short and bounded, even after repeated failures.
        for expected in 2..=5 {
            tokio::time::advance(Duration::from_secs(3)).await;
            assert!(auth.header(None).await.is_err());
            assert_eq!(wire.token_calls.load(SeqCst), expected);
        }
    }
}

#[tokio::test]
async fn bearer_failover_preserves_upstream_status_without_error_body() {
    for status in [400, 401, 403, 500, 502] {
        for fallback in [false, true] {
            let mut replies = vec![(200, TOKEN), (status, "private-token")];
            if status == 401 {
                replies.extend([(200, TOKEN), (401, "private-secret")]);
            }
            if fallback {
                replies.push((504, "private-token private-secret"));
            }
            let (auth, _) = fixture(replies);
            let transport = BearerFailover::new(
                auth,
                "https://status.invalid/api",
                if fallback {
                    vec!["https://fallback-status.invalid/api".into()]
                } else {
                    vec![]
                },
            )
            .unwrap();
            let error = transport
                .execute(
                    Client::new()
                        .post("https://status.invalid/api/tx")
                        .body("transaction"),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(error, esplora_client::Error::HttpResponse { status: actual, .. } if actual == status)
            );
            assert!(!format!("{error:?} {error}").contains("private-"));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn bearer_backoff_expires_and_success_restores_cached_token() {
    use std::sync::atomic::Ordering::SeqCst;
    let (auth, wire) = fixture(vec![(503, "private-secret"), (200, TOKEN), (200, "900000")]);
    assert!(auth.header(None).await.is_err());
    let delay = auth.token.lock().await.retry_at.unwrap() - Instant::now();
    assert!((Duration::from_secs(1)..=Duration::from_secs(3)).contains(&delay));
    tokio::time::advance(delay - Duration::from_nanos(1)).await;
    assert!(auth.header(None).await.is_err());
    assert_eq!(wire.token_calls.load(SeqCst), 1);
    tokio::time::advance(Duration::from_nanos(1)).await;
    auth.header(None).await.unwrap();
    assert!(auth.token.lock().await.retry_at.is_none());
    let transport = auth.transport("https://api.invalid/api").unwrap();
    assert_eq!(get(&transport).await.status(), 200);
    assert_eq!(wire.token_calls.load(SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn bearer_failed_or_cancelled_token_post_backs_off_then_retries() {
    #[derive(Debug)]
    struct BrokenWire(std::sync::atomic::AtomicUsize);
    impl HttpTransport for BrokenWire {
        fn execute(
            &self,
            request: RequestBuilder,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Response, esplora_client::Error>>
                    + Send
                    + '_,
            >,
        > {
            Box::pin(async move {
                let request = request.build().unwrap();
                if request.url().host_str() == Some("fallback-cancel.invalid") {
                    assert!(!request.headers().contains_key(AUTHORIZATION));
                    return Ok(http::Response::builder().body("900000").unwrap().into());
                }
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(Duration::from_secs(4)).await;
                Err(unavailable())
            })
        }
    }
    for cancel in [false, true] {
        let wire = Arc::new(BrokenWire(0.into()));
        let auth = auth_with_wire(wire.clone());
        if cancel {
            assert!(
                tokio::time::timeout(Duration::from_secs(1), auth.header(None))
                    .await
                    .is_err()
            );
        } else {
            assert!(auth.header(None).await.is_err());
        }
        let failed = Instant::now();
        assert!(auth.header(None).await.is_err());
        let transport = BearerFailover::new(
            auth.clone(),
            "https://cancel.invalid/api",
            vec!["https://fallback-cancel.invalid/api".into()],
        )
        .unwrap();
        assert_eq!(
            transport
                .execute(Client::new().get("https://cancel.invalid/api/blocks/tip/height"))
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(failed.elapsed(), Duration::ZERO);
        assert_eq!(wire.0.load(std::sync::atomic::Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_secs(if cancel { 7 } else { 3 })).await;
        assert!(auth.header(None).await.is_err());
        assert_eq!(wire.0.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn bearer_request_timeout_survives_401_retry_and_fallback() {
    #[derive(Debug)]
    struct Budgets(Arc<Wire>);
    impl HttpTransport for Budgets {
        fn execute(
            &self,
            request: RequestBuilder,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Response, esplora_client::Error>>
                    + Send
                    + '_,
            >,
        > {
            Box::pin(async move {
                let (client, request) = request.build_split();
                let request = request.unwrap();
                let seconds = if request.url().host_str() == Some("login.invalid") {
                    4
                } else {
                    10
                };
                assert_eq!(request.timeout(), Some(&Duration::from_secs(seconds)));
                self.0
                    .execute(RequestBuilder::from_parts(client, request))
                    .await
            })
        }
    }
    let (_, wire) = fixture(vec![
        (200, TOKEN),
        (401, "private-token"),
        (200, TOKEN),
        (403, "private-secret"),
        (200, "900000"),
    ]);
    let auth = auth_with_wire(Arc::new(Budgets(wire.clone())));
    let transport = BearerFailover::new(
        auth,
        "https://budgets-retry.invalid/api",
        vec!["https://fallback-budgets.invalid/api".into()],
    )
    .unwrap();
    let client: esplora_client::AsyncClient =
        esplora_client::Builder::new("https://budgets-retry.invalid/api")
            .timeout(10)
            .build_async()
            .unwrap()
            .with_transport(transport.clone());
    assert_eq!(client.clone().get_height().await.unwrap(), 900000);
    assert_eq!(
        transport.active_host().as_deref(),
        Some("fallback-budgets.invalid")
    );
    assert_eq!(
        wire.token_calls.load(std::sync::atomic::Ordering::SeqCst),
        2
    );
    assert_eq!(wire.api_calls.load(std::sync::atomic::Ordering::SeqCst), 3);
}

#[tokio::test]
async fn bearer_request_without_its_own_timeout_is_bounded() {
    #[derive(Debug, Default)]
    struct Timeouts(std::sync::Mutex<Vec<(String, Option<Duration>)>>);
    impl HttpTransport for Timeouts {
        fn execute(
            &self,
            request: RequestBuilder,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Response, esplora_client::Error>>
                    + Send
                    + '_,
            >,
        > {
            Box::pin(async move {
                let request = request.build().unwrap();
                let path = request.url().path().to_owned();
                self.0
                    .lock()
                    .unwrap()
                    .push((path.clone(), request.timeout().copied()));
                let body = if path == "/token" { TOKEN } else { "900000" };
                Ok(http::Response::builder().body(body).unwrap().into())
            })
        }
    }
    let wire = Arc::new(Timeouts::default());
    let transport = auth_with_wire(wire.clone())
        .transport("https://unbounded.invalid/api")
        .unwrap();
    // Built with no timeout of its own, like a client without one.
    let response = transport
        .execute(Client::new().get("https://unbounded.invalid/api/blocks/tip/height"))
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "900000");
    // A request's own timeout is kept; one without gets the default bound.
    assert_eq!(
        wire.0.lock().unwrap().as_slice(),
        [
            ("/token".to_owned(), Some(TOKEN_TIMEOUT)),
            (
                "/api/blocks/tip/height".to_owned(),
                Some(DEFAULT_REQUEST_TIMEOUT)
            ),
        ]
    );
}

/// A recovery broadcast keeps the provider's configured budget through the
/// authenticated transport: with 60 seconds configured, an answer after 35
/// seconds arrives.
#[tokio::test(start_paused = true)]
async fn bearer_recovery_broadcast_keeps_the_configured_timeout() {
    use konsensus_core::traits::chain::TrustLevel;
    const ANSWER_AFTER: Duration = Duration::from_secs(35);
    /// Answers the broadcast after `ANSWER_AFTER`, unless the request's own
    /// timeout ends first, as the HTTP client would.
    #[derive(Debug, Default)]
    struct SlowBroadcast(std::sync::Mutex<Vec<Option<Duration>>>);
    impl HttpTransport for SlowBroadcast {
        fn execute(
            &self,
            request: RequestBuilder,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Response, esplora_client::Error>>
                    + Send
                    + '_,
            >,
        > {
            Box::pin(async move {
                let request = request.build().unwrap();
                if request.url().path() == "/token" {
                    return Ok(http::Response::builder().body(TOKEN).unwrap().into());
                }
                assert_eq!(request.url().path(), "/api/tx");
                assert_eq!(request.method(), reqwest::Method::POST);
                let timeout = request.timeout().copied();
                self.0.lock().unwrap().push(timeout);
                if timeout.is_some_and(|timeout| timeout < ANSWER_AFTER) {
                    tokio::time::sleep(timeout.unwrap()).await;
                    return Err(unavailable());
                }
                tokio::time::sleep(ANSWER_AFTER).await;
                Ok(http::Response::builder().body("txid").unwrap().into())
            })
        }
    }
    let wire = Arc::new(SlowBroadcast::default());
    let mut config = crate::EsploraConfig::custom(
        "https://slow-broadcast.invalid/api".into(),
        TrustLevel::ServerTrust,
    );
    config.timeout_secs = 60;
    let provider = crate::EsploraProvider::new(config)
        .unwrap()
        .with_bearer(auth_with_wire(wire.clone()))
        .unwrap();
    assert_eq!(provider.recovery_broadcast("00").await.unwrap(), "txid");
    assert_eq!(
        wire.0.lock().unwrap().as_slice(),
        [Some(Duration::from_secs(60))]
    );
}

/// Two plain sources. `down` maps a host to the status it answers, 0 for no
/// connection; any other host answers.
#[derive(Debug, Default)]
struct Plain {
    down: std::sync::Mutex<std::collections::HashMap<&'static str, u16>>,
    asked: std::sync::Mutex<Vec<String>>,
}
impl Plain {
    fn set(&self, host: &'static str, status: u16) {
        self.down.lock().unwrap().insert(host, status);
    }
    fn up(&self, host: &'static str) {
        self.down.lock().unwrap().remove(host);
    }
    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut self.asked.lock().unwrap())
    }
}
impl HttpTransport for Plain {
    fn execute(
        &self,
        request: RequestBuilder,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Response, esplora_client::Error>> + Send + '_>,
    > {
        Box::pin(async move {
            let request = request.build().unwrap();
            assert!(!request.headers().contains_key(AUTHORIZATION));
            let host = request.url().host_str().unwrap().to_owned();
            self.asked.lock().unwrap().push(host.clone());
            match self.down.lock().unwrap().get(host.as_str()) {
                Some(0) => Err(unavailable()),
                Some(status) => Ok(http::Response::builder()
                    .status(*status)
                    .body("remote words")
                    .unwrap()
                    .into()),
                None => Ok(http::Response::builder().body("900000").unwrap().into()),
            }
        })
    }
}
/// Host names are per test: the 429 cooldown is shared by URL.
fn plain(
    first: &'static str,
    second: &'static str,
    verified: [bool; 2],
) -> (Arc<BearerFailover>, Arc<Plain>) {
    let wire = Arc::new(Plain::default());
    let mut transport = BearerFailover::without_credentials(
        &format!("https://{first}/api"),
        &format!("https://{second}/api"),
        verified,
    )
    .unwrap();
    Arc::get_mut(&mut transport).unwrap().wire = Some(wire.clone());
    (transport, wire)
}
async fn ask(transport: &BearerFailover, host: &str) -> Result<Response, esplora_client::Error> {
    transport
        .execute(Client::new().get(format!("https://{host}/api/blocks/tip/height")))
        .await
}
async fn post(transport: &BearerFailover, host: &str) -> Result<Response, esplora_client::Error> {
    transport
        .execute(
            Client::new()
                .post(format!("https://{host}/api/tx"))
                .body("transaction"),
        )
        .await
}

#[tokio::test(start_paused = true)]
async fn plain_source_that_fails_is_tried_last_until_its_pause_ends() {
    let (one, two) = ("pause-1.invalid", "pause-2.invalid");
    for status in [0, 403, 500, 503] {
        let (transport, wire) = plain(one, two, [true, true]);
        wire.set(one, status);
        assert!(ask(&transport, one).await.unwrap().status().is_success());
        assert_eq!(wire.asked(), [one, two]);
        // Each pause is longer than the last, and one request ends it.
        for pause in [10, 20, 40, 80, 160, 300, 300] {
            tokio::time::advance(Duration::from_secs(pause - 1)).await;
            ask(&transport, one).await.unwrap();
            assert_eq!(wire.asked(), [two], "still paused at {pause} s");
            tokio::time::advance(Duration::from_secs(1)).await;
            ask(&transport, one).await.unwrap();
            assert_eq!(wire.asked(), [one, two]);
        }
        // It serves again: used after its pause, and it stays in use.
        wire.up(one);
        ask(&transport, one).await.unwrap();
        assert_eq!(wire.asked(), [two]);
        tokio::time::advance(Duration::from_secs(300)).await;
        for _ in 0..3 {
            ask(&transport, one).await.unwrap();
            assert_eq!(wire.asked(), [one]);
        }
        // Failing again soon does not start from the shortest pause.
        wire.set(one, status);
        ask(&transport, one).await.unwrap();
        tokio::time::advance(Duration::from_secs(200)).await;
        wire.asked();
        ask(&transport, one).await.unwrap();
        assert_eq!(wire.asked(), [two]);
        // After ten minutes of service it does.
        wire.up(one);
        tokio::time::advance(Duration::from_secs(601)).await;
        ask(&transport, one).await.unwrap();
        transport.finished(0, true);
        wire.set(one, status);
        ask(&transport, one).await.unwrap();
        tokio::time::advance(Duration::from_secs(10)).await;
        wire.asked();
        ask(&transport, one).await.unwrap();
        assert_eq!(wire.asked(), [one, two]);
    }
}

#[tokio::test(start_paused = true)]
async fn plain_sources_both_unreachable_are_still_asked() {
    // A computer that comes back from being offline must not wait for a pause.
    let (one, two) = ("offline-1.invalid", "offline-2.invalid");
    let (transport, wire) = plain(one, two, [true, true]);
    wire.set(one, 0);
    wire.set(two, 0);
    assert!(ask(&transport, one).await.is_err());
    assert!(ask(&transport, one).await.is_err());
    assert_eq!(wire.asked().len(), 4);
    assert!(transport.rate_limit_failure().is_none());
    wire.up(two);
    assert!(ask(&transport, one).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn plain_sources_both_limited_admit_one_probe_per_cooldown() {
    let (one, two) = ("limit-1.invalid", "limit-2.invalid");
    let (transport, wire) = plain(one, two, [true, true]);
    wire.set(one, 429);
    wire.set(two, 429);
    for _ in 0..10 * 60 {
        assert!(matches!(
            ask(&transport, one).await,
            Err(esplora_client::Error::HttpResponse { status: 429, .. })
        ));
        assert!(transport.rate_limit_failure().is_some());
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    // 0, 10, 30, 70, 150 and 310 seconds; the next would be at 610.
    let asked = wire.asked();
    for host in [one, two] {
        assert_eq!(asked.iter().filter(|h| *h == host).count(), 6);
    }
    wire.up(two);
    tokio::time::advance(Duration::from_secs(300)).await;
    assert!(ask(&transport, one).await.is_ok());
    assert!(transport.rate_limit_failure().is_none());
}

#[tokio::test(start_paused = true)]
async fn plain_work_bound_to_a_source_never_asks_the_other() {
    let (one, two) = ("bound-1.invalid", "bound-2.invalid");
    let (transport, wire) = plain(one, two, [true, true]);
    wire.set(one, 0);
    for _ in 0..3 {
        let result = esplora_client::source::within(0, ask(&transport, one)).await;
        assert!(result.is_err());
    }
    assert_eq!(wire.asked(), [one, one, one]);
    // Only the end of the work changes the order.
    assert_eq!(transport.sources(), [0, 1]);
    transport.finished(0, false);
    assert_eq!(transport.sources(), [1, 0]);
    esplora_client::source::within(1, ask(&transport, one))
        .await
        .unwrap();
    assert_eq!(wire.asked(), [two]);
}

#[tokio::test(start_paused = true)]
async fn plain_source_serves_nothing_before_its_network_is_verified() {
    let (one, two) = ("unseen-1.invalid", "unseen-2.invalid");
    let (transport, wire) = plain(one, two, [true, false]);
    wire.set(one, 0);
    assert!(ask(&transport, one).await.is_err());
    assert!(post(&transport, one).await.is_err());
    assert_eq!(wire.asked(), [one, one]);
    transport.verified(&format!("https://{two}/api/"));
    assert!(ask(&transport, one).await.is_ok());
    assert_eq!(wire.asked(), [two]);
    let (transport, wire) = plain(one, two, [false, true]);
    assert!(ask(&transport, one).await.is_ok());
    assert_eq!(wire.asked(), [two]);
    assert_eq!(transport.active_host().as_deref(), Some(two));
}

#[tokio::test(start_paused = true)]
async fn plain_broadcast_refused_by_one_source_goes_to_the_other() {
    let (one, two) = ("post-1.invalid", "post-2.invalid");
    // Limited, unreachable, and one that may have taken it without an answer.
    for status in [429, 0, 504] {
        let (transport, wire) = plain(one, two, [true, true]);
        wire.set(one, status);
        assert!(post(&transport, one).await.unwrap().status().is_success());
        assert_eq!(wire.asked(), [one, two]);
        assert_eq!(transport.retry_delay(), Duration::ZERO);
        // The next one goes straight to the source that serves.
        post(&transport, one).await.unwrap();
        assert_eq!(wire.asked(), [two]);
        tokio::time::advance(Duration::from_secs(700)).await;
    }
    // Refused as invalid by both: that answer is kept, and no source is blamed.
    let (transport, wire) = plain(one, two, [true, true]);
    wire.set(one, 400);
    wire.set(two, 400);
    assert!(matches!(
        post(&transport, one).await,
        Err(esplora_client::Error::HttpResponse { status: 400, .. })
    ));
    assert_eq!(transport.sources(), [0, 1]);
}

#[test]
fn plain_sources_refuse_urls_with_a_login_and_two_equal_ones() {
    for (one, two) in [
        ("https://user:pw@one.invalid/api", "https://two.invalid/api"),
        ("https://one.invalid/api", "https://two.invalid/api?key=pw"),
        ("https://one.invalid/api", "https://one.invalid/api/"),
        ("ftp://one.invalid/api", "https://two.invalid/api"),
    ] {
        let error = BearerFailover::without_credentials(one, two, [true, true]).unwrap_err();
        assert!(!format!("{error:?} {error}").contains("pw"));
    }
}

#[tokio::test(start_paused = true)]
async fn plain_source_on_another_network_is_never_asked_again() {
    let (one, two) = ("banned-1.invalid", "banned-2.invalid");
    for (banned, left) in [(0, two), (1, one)] {
        let (transport, wire) = plain(one, two, [true, true]);
        transport.wrong_network(banned);
        assert_eq!(transport.sources(), [1 - banned]);
        // Neither a later good answer nor time brings it back.
        for host in [one, two] {
            transport.verified(&format!("https://{host}/api"));
        }
        tokio::time::advance(Duration::from_secs(3600)).await;
        ask(&transport, one).await.unwrap();
        post(&transport, one).await.unwrap();
        assert_eq!(wire.asked(), [left, left]);
        // Work that was already bound to it gets no further answer.
        let bound = esplora_client::source::within(banned, ask(&transport, one)).await;
        assert!(bound.is_err());
        assert!(wire.asked().is_empty());
        // With the other one down too, nothing else is tried.
        wire.set(left, 0);
        assert!(ask(&transport, one).await.is_err());
        assert_eq!(wire.asked(), [left]);
        // Both on another network: nothing is read at all.
        transport.mismatched(&format!("https://{left}/api"));
        assert!(transport.sources().is_empty());
        assert!(ask(&transport, one).await.is_err());
        assert!(post(&transport, one).await.is_err());
        assert!(wire.asked().is_empty());
        // The count that "absent everywhere" needs does not shrink with them.
        assert_eq!(transport.configured(), 2);
    }
}

/// A broadcast waits for the cooldown of a source it may use, not of another.
#[tokio::test(start_paused = true)]
async fn plain_broadcast_does_not_wait_for_a_source_on_another_network() {
    let (one, two) = ("cool-1.invalid", "cool-2.invalid");
    let (transport, wire) = plain(one, two, [true, true]);
    wire.set(one, 429);
    wire.set(two, 429);
    assert!(ask(&transport, one).await.is_err());
    tokio::time::advance(Duration::from_secs(4)).await;
    assert_eq!(transport.retry_delay(), Duration::from_secs(6));
    transport.wrong_network(0);
    assert_eq!(transport.retry_delay(), Duration::from_secs(6));
    transport.wrong_network(1);
    assert_eq!(transport.retry_delay(), Duration::ZERO);
    // And it ends at once with an error that is not tried again.
    assert!(matches!(
        post(&transport, one).await,
        Err(esplora_client::Error::HttpResponse { status: 503, .. })
    ));
}

/// A source banned while it is answering.
#[tokio::test(start_paused = true)]
async fn plain_answer_that_arrives_after_the_ban_is_not_used() {
    #[derive(Debug)]
    struct Slow;
    impl HttpTransport for Slow {
        fn execute(
            &self,
            _: RequestBuilder,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Response, esplora_client::Error>>
                    + Send
                    + '_,
            >,
        > {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Ok(http::Response::builder().body("900000").unwrap().into())
            })
        }
    }
    let (mut transport, _) = plain("late-1.invalid", "late-2.invalid", [true, true]);
    Arc::get_mut(&mut transport).unwrap().wire = Some(Arc::new(Slow));
    let (answer, ()) = tokio::join!(
        esplora_client::source::within(0, ask(&transport, "late-1.invalid")),
        async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            transport.wrong_network(0);
        }
    );
    assert!(answer.is_err());
}

#[tokio::test(start_paused = true)]
async fn plain_broadcast_a_source_already_has_counts_as_taken() {
    #[derive(Debug)]
    struct Refuses(&'static str, std::sync::atomic::AtomicUsize);
    impl HttpTransport for Refuses {
        fn execute(
            &self,
            _: RequestBuilder,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Response, esplora_client::Error>>
                    + Send
                    + '_,
            >,
        > {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async {
                Ok(http::Response::builder()
                    .status(400)
                    .body(self.0)
                    .unwrap()
                    .into())
            })
        }
    }
    let (one, two) = ("known-1.invalid", "known-2.invalid");
    for (text, taken) in [
        (
            r#"RPC error: {"code":-27,"message":"already in block chain"}"#,
            true,
        ),
        ("txn-already-in-mempool", true),
        ("txn-already-known", true),
        (
            r#"RPC error: {"code":-26,"message":"min relay fee not met"}"#,
            false,
        ),
        (
            r#"RPC error: {"code":-25,"message":"missing inputs"}"#,
            false,
        ),
    ] {
        let (mut transport, _) = plain(one, two, [true, true]);
        let wire = Arc::new(Refuses(text, 0.into()));
        Arc::get_mut(&mut transport).unwrap().wire = Some(wire.clone());
        let result = post(&transport, one).await;
        assert_eq!(result.is_ok(), taken, "{text}");
        let asked = wire.1.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(asked, if taken { 1 } else { 2 }, "{text}");
        // Only for a broadcast: a refused read says nothing of the kind.
        assert!(ask(&transport, one).await.is_err());
    }
}
