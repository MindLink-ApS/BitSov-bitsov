//! genome #72 — negative tests: what a loopback token is REFUSED.
//!
//! The claim these tests support is narrow and deliberate: *a token minted by
//! `POST /auth/local` cannot pay, open channels, restore an identity, reveal a mnemonic, or
//! export the full data bundle.* They do not show that local malware "can only read the
//! balance" — any process may still call `/auth/local` and obtain `read` + `receive`, which
//! includes reading message history and generating addresses. The blast radius is smaller;
//! it is not gone, and nothing here should be quoted as saying otherwise.
//!
//! Routes are declared once in the tables below and reused by both the scope assertions and
//! `every_asserted_route_actually_exists`, so a mistyped path or method fails loudly instead
//! of passing vacuously as a 404.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{test_router as build_router, test_state};
use konsensus_api::auth::{self, Scope};
use konsensus_api::pairing::ClientKind;
use tower::ServiceExt;

type Route = (&'static str, &'static str, &'static str); // method, uri, body

/// Moving value. Must be refused a loopback token.
const SPEND_ROUTES: &[Route] = &[
    ("POST", "/api/v1/payments/release-local-spend", r#"{"txid":"abababababababababababababababababababababababababababababababab"}"#),
    ("POST", "/api/v1/payments/pay", r#"{"invoice":"lnbc1"}"#),
    ("POST", "/api/v1/payments/keysend", r#"{"node_id":"ab","amount_msat":1000}"#),
    ("POST", "/api/v1/payments/send-onchain", r#"{"address":"bc1q","amount_sat":1000}"#),
    ("POST", "/api/v1/payments/open-channel", r#"{"node_id":"ab","amount_sat":20000}"#),
    ("POST", "/api/v1/payments/close-channel", r#"{"channel_id":"ab"}"#),
];

/// Paid messaging is spending: under "payment IS the connection" a send settles a payment,
/// so it must not be reachable with a token that cannot spend.
const PAID_MESSAGE_ROUTES: &[Route] = &[
    ("POST", "/api/v1/browse/fetch", "{}"),
    ("POST", "/api/v1/catalogue/buy", "{}"),
    ("POST", "/api/v1/messages", r#"{"recipient":"ab","content":"hi"}"#),
    ("POST", "/api/v1/messages/compose", r#"{"recipient":"ab","subject":"s","body":"b"}"#),
];

/// Key material and identity replacement — the operations that must never follow from
/// merely being a process on the machine.
/// `/api/v1/identity/restore` is deliberately NOT in this list: #76 removed it
/// from the HTTP router entirely. Replacing a live identity executes only over
/// the owner control socket, so there is no route here to scope-check —
/// `pairing_tests::http_elevation_write_paths_absent` and
/// `http_restore_after_owner_approval_has_no_effect` assert its absence instead.
const IDENTITY_ROUTES: &[Route] = &[
    ("POST", "/api/v1/identity/mnemonic", "{}"),
    (
        "POST",
        "/api/v1/identity/verify-mnemonic",
        r#"{"mnemonic":"x"}"#,
    ),
];

/// Full data bundle export and node reconfiguration.
const ADMIN_ROUTES: &[Route] = &[
    ("POST", "/api/v1/catalogue/offers", "{}"),
    ("GET", "/api/v1/export/bundle", ""),
    ("POST", "/api/v1/peers/import", r#"{"peers":[]}"#),
    ("POST", "/api/v1/gossip/publish", "{}"),
];

/// What a loopback (`read` + `receive`) token still reaches: identity and
/// status. The app's funding flow runs on its paired token.
const FUNDING_FLOW_ROUTES: &[Route] = &[
    ("GET", "/api/v1/identity", ""),
    ("GET", "/api/v1/status", ""),
];

/// Wallet routes of the funding flow: a paired or key-proof caller's, never a
/// loopback token's. A funding address is one: each call reveals a fresh
/// on-chain address, and a loop could pass a phrase restore's gap limit.
const FUNDING_WALLET_ROUTES: &[Route] = &[
    ("GET", "/api/v1/payments/balance", ""),
    ("GET", "/api/v1/payments/funding-address", ""),
];

/// Exactly what `POST /auth/local` mints.
fn loopback_token(secret: &str, node_id: &str) -> String {
    auth::create_token(node_id, secret, Scope::loopback_only()).unwrap()
}

/// Exactly what the key-proof issuer `POST /auth/token` mints.
fn full_token(secret: &str, node_id: &str) -> String {
    auth::create_token(node_id, secret, Scope::all()).unwrap()
}

fn creds() -> (String, String) {
    let state = test_state();
    (state.jwt_secret.clone(), state.identity.node_id().to_hex())
}

async fn call(method: &str, uri: &str, token: &str, body: &str) -> StatusCode {
    let state = test_state();
    let app = build_router(state);
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    app.oneshot(req).await.unwrap().status()
}

async fn assert_all_forbidden(routes: &[Route], token: &str, why: &str) {
    for (method, uri, body) in routes {
        let status = call(method, uri, token, body).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {uri} must be 403 for a loopback token ({why}), got {status}"
        );
    }
}

#[tokio::test]
async fn loopback_token_cannot_spend() {
    let (secret, node_id) = creds();
    assert_all_forbidden(SPEND_ROUTES, &loopback_token(&secret, &node_id), "moves value").await;
}

#[tokio::test]
async fn loopback_token_cannot_send_paid_messages() {
    let (secret, node_id) = creds();
    assert_all_forbidden(
        PAID_MESSAGE_ROUTES,
        &loopback_token(&secret, &node_id),
        "a send settles a payment",
    )
    .await;
}

#[tokio::test]
async fn loopback_token_cannot_touch_identity() {
    let (secret, node_id) = creds();
    assert_all_forbidden(
        IDENTITY_ROUTES,
        &loopback_token(&secret, &node_id),
        "key material and identity replacement",
    )
    .await;
}

#[tokio::test]
async fn loopback_token_cannot_administer() {
    let (secret, node_id) = creds();
    assert_all_forbidden(
        ADMIN_ROUTES,
        &loopback_token(&secret, &node_id),
        "full data bundle export and reconfiguration",
    )
    .await;
}

/// What stays reachable is asserted as explicitly as the refusals: identity
/// and status (the local smoke path), but no balance or funding address.
#[tokio::test]
async fn loopback_token_reads_identity_and_status_but_no_wallet() {
    let (secret, node_id) = creds();
    let token = loopback_token(&secret, &node_id);

    for (method, uri, body) in FUNDING_FLOW_ROUTES {
        let status = call(method, uri, &token, body).await;
        assert_eq!(status, StatusCode::OK, "{uri} must remain reachable on read, got {status}");
    }
    for (method, uri, body) in FUNDING_WALLET_ROUTES {
        let status = call(method, uri, &token, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri} needs wallet_read, got {status}");
    }
    let full = full_token(&secret, &node_id);
    for (method, uri, body) in FUNDING_WALLET_ROUTES {
        let status = call(method, uri, &full, body).await;
        assert_eq!(status, StatusCode::OK, "{uri} with the owner's key-proof token, got {status}");
    }
}

/// Both issuers once shared a single `create_token`. This guards against the loopback
/// constraint silently narrowing the key-proof path too.
#[tokio::test]
async fn key_proof_token_retains_full_authority() {
    let (secret, node_id) = creds();
    let token = full_token(&secret, &node_id);

    for (method, uri, body) in SPEND_ROUTES
        .iter()
        .chain(IDENTITY_ROUTES)
        .chain(ADMIN_ROUTES)
        .chain(PAID_MESSAGE_ROUTES)
    {
        let status = call(method, uri, &token, body).await;
        assert_ne!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {uri}: a token proving possession of the node key must retain authority"
        );
    }
}

/// Migration: a token minted before scopes existed is REJECTED — not silently granted full
/// authority, and not silently downgraded to `read` to keep a screen green.
#[tokio::test]
async fn pre_scope_tokens_are_rejected_not_upgraded() {
    let (secret, node_id) = creds();

    // A token in the old shape: {sub, iat, exp} with no `scp` claim, correctly signed.
    let header = base64_url(br#"{"alg":"HS256","typ":"JWT"}"#);
    let now = chrono::Utc::now().timestamp();
    let payload =
        base64_url(format!(r#"{{"sub":"{node_id}","iat":{now},"exp":{}}}"#, now + 3600).as_bytes());
    let sig = hmac_sha256_b64(&format!("{header}.{payload}"), &secret);
    let legacy = format!("{header}.{payload}.{sig}");

    // Not 403 — that would mean the claims parsed and only the scope was missing. The token
    // must fail validation outright, on read routes as much as on spend routes.
    for (method, uri, body) in FUNDING_FLOW_ROUTES.iter().chain(FUNDING_WALLET_ROUTES).chain(SPEND_ROUTES) {
        let status = call(method, uri, &legacy, body).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {uri}: a pre-scope token must be rejected outright, got {status}"
        );
    }
}

/// Guard against a vacuous suite: every route asserted above must actually exist with the
/// method used. A typo would otherwise return 404 and quietly satisfy the `assert_ne!`s.
#[tokio::test]
async fn every_asserted_route_actually_exists() {
    let (secret, node_id) = creds();
    let token = full_token(&secret, &node_id);

    for (method, uri, body) in SPEND_ROUTES
        .iter()
        .chain(PAID_MESSAGE_ROUTES)
        .chain(IDENTITY_ROUTES)
        .chain(ADMIN_ROUTES)
        .chain(FUNDING_FLOW_ROUTES)
        .chain(FUNDING_WALLET_ROUTES)
    {
        let status = call(method, uri, &token, body).await;
        assert_ne!(
            status,
            StatusCode::NOT_FOUND,
            "{method} {uri} is asserted by these tests but is not a route — assertion is vacuous"
        );
        assert_ne!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} {uri} is asserted with a method the router rejects — assertion is vacuous"
        );
    }
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    URL_SAFE_NO_PAD.encode(bytes)
}

fn hmac_sha256_b64(signing_input: &str, secret: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = <Hmac<Sha256>>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(signing_input.as_bytes());
    base64_url(&mac.finalize().into_bytes())
}

// ─── The read split: `wallet_read`, `messages_read`, and side-effect routes ───

/// Money reads. A caller without `wallet_read` gets 403 `missing_scope`.
///
/// Not listed: `/api/v1/hosting/contracts*` (mounted only behind an
/// environment flag) and `/api/v1/energy` (refused before the scope check to
/// any request without the local Host/Origin policy, as this router sends;
/// `organism_tests::energy_needs_wallet_read_and_membrane_messages_read`
/// pins it and `/api/v1/membrane`).
const WALLET_READ_ROUTES: &[Route] = &[
    ("GET", "/api/v1/payments", ""),
    ("GET", "/api/v1/payments/balance", ""),
    ("GET", "/api/v1/payments/channels", ""),
    ("GET", "/api/v1/payments/abababababababababababababababababababababababababababababababab", ""),
    ("GET", "/api/v1/payments/liquidity", ""),
    ("GET", "/api/v1/tower/status", ""),
    ("GET", "/api/v1/onboarding/state", ""),
    ("GET", "/api/v1/sponsor", ""),
    ("GET", "/api/v1/sponsor/request/abababababababababababababababababababababababababababababababab", ""),
    ("GET", "/api/v1/onboarding/starter-channel", ""),
    ("GET", "/api/v1/onboarding/starter-channel/no-such-request", ""),
    ("GET", "/api/v1/pair/grant", ""),
    ("GET", "/api/v1/pair/first-contact-grant/no-such-op?recipient=abababababababababababababababababababababababababababababababab", ""),
];

/// Conversation reads. A caller without `messages_read` gets 403
/// `missing_scope`. `/api/v1/membrane` is not listed, for the same locality
/// reason as `/api/v1/energy`.
const MESSAGES_READ_ROUTES: &[Route] = &[
    ("GET", "/api/v1/messages", ""),
    ("GET", "/api/v1/messages/search?q=hello", ""),
    ("GET", "/api/v1/messages/abababababababababababababababababababababababababababababababab", ""),
    ("GET", "/api/v1/messages/abababababababababababababababababababababababababababababababab/plaintext", ""),
    ("GET", "/api/v1/messages/operations/no-such-operation", ""),
    ("GET", "/api/v1/files", ""),
    ("GET", "/api/v1/files/no-such-file", ""),
    ("GET", "/api/v1/calls?peer=abababababababababababababababababababababababababababababababab", ""),
    ("GET", "/api/v1/rooms", ""),
    ("GET", "/api/v1/rooms/no-such-room", ""),
    ("GET", "/api/v1/rooms/no-such-room/members", ""),
    ("GET", "/api/v1/calendar/events", ""),
];

/// Which router a side-effect route is mounted on.
#[derive(Clone, Copy, Debug)]
enum Mount {
    Local,
    Remote,
}

/// P1-B: `read` routes with side effects. Each takes the `NotAgent` guard
/// (pinned in `scope_coverage_tests.rs`), which refuses an agent-kind pairing
/// with 403 `agent_refused` once pairings have kinds. Every entry is shown to
/// be a mounted route that demands `read`.
const SIDE_EFFECT_READ_ROUTES: &[(Mount, &str, &str, &str)] = &[
    (Mount::Local, "POST", "/api/v1/front-door/open", "{}"),
    (Mount::Local, "POST", "/api/v1/introduction/open", "{}"),
    (Mount::Local, "POST", "/api/v1/messages/first-contact/quote", "{}"),
    (Mount::Local, "POST", "/api/v1/browse/quote", "{}"),
    (Mount::Local, "POST", "/api/v1/sponsor/kits/no-such-kit/reconcile", "{}"),
    (Mount::Local, "POST", "/api/v1/pair/elevation-request", "{}"),
    (Mount::Local, "POST", "/api/v1/identity/replacement-request", "{}"),
    (Mount::Local, "POST", "/api/v1/pair/approval-request", "{}"),
    (Mount::Local, "POST", "/api/v1/pair/device-key/no-such-op/delegate", "{}"),
    (Mount::Local, "POST", "/api/v1/pair/relation-intent", "{}"),
    (Mount::Local, "DELETE", "/api/v1/pair/elevation/no-such-op", ""),
    (Mount::Local, "DELETE", "/api/v1/pair/device-keys/no-such-key", ""),
    (Mount::Remote, "POST", "/api/v1/pair/approval/no-such-op/approve", "{}"),
    (Mount::Remote, "GET", "/api/v1/pair/ticket?approver_key_id=none", ""),
    (Mount::Remote, "POST", "/api/v1/pair/ticket", "{}"),
    (Mount::Remote, "POST", "/api/v1/pair/device-key/no-such-op/delegate", "{}"),
    (Mount::Remote, "POST", "/api/v1/pair/relation-intent", "{}"),
    (Mount::Remote, "POST", "/api/v1/pair/device-key/no-such-op/second-device/approve", "{}"),
    (Mount::Remote, "POST", "/api/v1/pair/device-key/no-such-op/second-device/reject", "{}"),
];

/// A node with a pairing service (second-device enrollment on, so its
/// routes are mounted) and one live paired client.
struct Paired {
    _dir: tempfile::TempDir,
    state: std::sync::Arc<konsensus_api::state::AppState>,
    client_id: String,
    epoch: u64,
}

fn paired_node() -> Paired {
    let dir = tempfile::tempdir().unwrap();
    let base = test_state();
    let node_hex = base.identity.node_id().to_hex();
    let service = konsensus_api::pairing::PairingService::open(
        dir.path(),
        konsensus_api::pairing::identity_fingerprint(&node_hex),
        false,
    )
    .unwrap()
    .without_stdout_code()
    .with_local_owner_device()
    .with_second_device_enrollment(true);
    let key = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
    let client = service
        .create_ticket_remote_pairing("Phone", &hex::encode(key.verifying_key().to_bytes()), &[41; 32])
        .unwrap();
    let state = std::sync::Arc::new(konsensus_api::state::AppState {
        pairing: Some(std::sync::Arc::new(service)),
        ..(*base).clone()
    });
    Paired { _dir: dir, state, client_id: client.client_id, epoch: client.epoch }
}

impl Paired {
    fn token(&self, scopes: Vec<Scope>) -> String {
        self.token_at(self.epoch, scopes)
    }

    fn token_at(&self, epoch: u64, scopes: Vec<Scope>) -> String {
        let node_hex = self.state.identity.node_id().to_hex();
        auth::create_paired_token(
            &node_hex,
            &self.state.jwt_secret,
            scopes,
            &self.client_id,
            epoch,
            &konsensus_api::pairing::identity_fingerprint(&node_hex),
        )
        .unwrap()
    }

    fn unpaired_token(&self, scopes: Vec<Scope>) -> String {
        auth::create_token(&self.state.identity.node_id().to_hex(), &self.state.jwt_secret, scopes).unwrap()
    }

    async fn call(&self, mount: Mount, method: &str, uri: &str, token: &str, body: &str) -> (StatusCode, String) {
        let router = match mount {
            Mount::Local => build_router(self.state.clone()),
            Mount::Remote => konsensus_api::build_remote_router_with_limiter(
                self.state.clone(),
                std::sync::Arc::new(konsensus_api::rate_limit::RateLimiter::new(10_000)),
            )
            .layer(axum::extract::connect_info::MockConnectInfo(
                "127.0.0.1:40001".parse::<std::net::SocketAddr>().unwrap(),
            )),
        };
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = router.oneshot(req).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// A caller lacking `needed` gets 403 `missing_scope` naming it on every
/// route of `routes` (which also shows each is a mounted route: an unknown
/// path is 404 before any extractor runs). A caller holding `needed` and not
/// `read` gets past the scope check on each.
async fn assert_narrow_scope(routes: &[Route], needed: Scope, other: Scope) {
    let node = paired_node();
    let lacking = node.token(vec![other, Scope::Receive]);
    let holding = node.token(vec![needed]);
    for (method, uri, body) in routes {
        let (status, text) = node.call(Mount::Local, method, uri, &lacking, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri} without {}: {text}", needed.as_str());
        let json: serde_json::Value = serde_json::from_str(&text)
            .unwrap_or_else(|_| panic!("{method} {uri}: refusal is not JSON: {text}"));
        assert_eq!(json["code"], "missing_scope", "{method} {uri}: {json}");
        assert_eq!(json["scope"], needed.as_str(), "{method} {uri}: {json}");

        let (status, text) = node.call(Mount::Local, method, uri, &holding, body).await;
        assert_ne!(status, StatusCode::FORBIDDEN, "{method} {uri} with {}: {text}", needed.as_str());
        assert_ne!(status, StatusCode::UNAUTHORIZED, "{method} {uri} with {}: {text}", needed.as_str());
    }
}

#[tokio::test]
async fn wallet_routes_demand_wallet_read() {
    assert_narrow_scope(WALLET_READ_ROUTES, Scope::WalletRead, Scope::MessagesRead).await;
}

#[tokio::test]
async fn message_routes_demand_messages_read() {
    assert_narrow_scope(MESSAGES_READ_ROUTES, Scope::MessagesRead, Scope::WalletRead).await;
}

/// C4: an unpaired `[read, receive]` token (what `/auth/local` mints, and
/// what any process that can reach loopback can get) is never expanded: 403
/// `missing_scope` on every wallet and message route. The owner's key-proof
/// token names the narrow scopes itself and keeps them.
#[tokio::test]
async fn an_unpaired_read_token_gets_no_wallet_or_message_route() {
    let node = paired_node();
    let loopback = node.unpaired_token(Scope::loopback_only());
    let owner = node.unpaired_token(Scope::all());
    for (method, uri, body) in WALLET_READ_ROUTES.iter().chain(MESSAGES_READ_ROUTES) {
        if uri.starts_with("/api/v1/pair/") {
            continue; // paired-only routes: an unpaired caller is refused by the handler
        }
        let (status, text) = node.call(Mount::Local, method, uri, &loopback, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {text}");
        let json: serde_json::Value = serde_json::from_str(&text)
            .unwrap_or_else(|_| panic!("{method} {uri}: refusal is not JSON: {text}"));
        assert_eq!(json["code"], "missing_scope", "{method} {uri}: {json}");
        let (status, text) = node.call(Mount::Local, method, uri, &owner, body).await;
        assert_ne!(status, StatusCode::FORBIDDEN, "{method} {uri} with key-proof: {text}");
    }
}

// ─── Store v10: the one-way upgrade of a v9 store, and the owner review ───

const STORE: &str = "pairing/clients.json";
const SPENDER: &str = "v9-spender";

/// Rewrite the paired node's store as a version-9 node left it: version 9,
/// no `kind`, `read` not split. The paired client holds `[read, receive]`
/// and a second record (`SPENDER`) holds `[read, receive, spend]`. Returns
/// the exact bytes on disk.
fn write_v9_store(dir: &std::path::Path) -> Vec<u8> {
    let path = dir.join(STORE);
    let mut file: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    file["version"] = 9.into();
    let mut spender = file["clients"][0].clone();
    spender["client_id"] = SPENDER.into();
    spender["client_pubkey"] = "00".repeat(32).into();
    spender.as_object_mut().unwrap().remove("remote_transport_pubkey");
    spender["scopes"] = serde_json::json!(["read", "receive", "spend"]);
    let clients = file["clients"].as_array_mut().unwrap();
    clients[0]["scopes"] = serde_json::json!(["read", "receive"]);
    clients.push(spender);
    for client in clients.iter_mut() {
        client.as_object_mut().unwrap().remove("kind");
    }
    let bytes = serde_json::to_vec_pretty(&file).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    bytes
}

/// Open the store in `dir` as a starting node does.
fn open_store(
    dir: &std::path::Path,
) -> Result<konsensus_api::pairing::PairingService, konsensus_api::pairing::PairingError> {
    let node_hex = test_state().identity.node_id().to_hex();
    konsensus_api::pairing::PairingService::open(
        dir,
        konsensus_api::pairing::identity_fingerprint(&node_hex),
        false,
    )
    .map(|service| service.without_stdout_code())
}

/// A node serving `service`, for the pairing `client_id` at `epoch`.
fn serve(
    dir: tempfile::TempDir,
    service: konsensus_api::pairing::PairingService,
    client_id: String,
    epoch: u64,
) -> Paired {
    let base = test_state();
    Paired {
        _dir: dir,
        state: std::sync::Arc::new(konsensus_api::state::AppState {
            pairing: Some(std::sync::Arc::new(service)),
            ..(*base).clone()
        }),
        client_id,
        epoch,
    }
}

/// The paired node, closed, with its store rewritten as v9 and then opened
/// (and so upgraded). Returns the node and the v9 bytes.
fn upgraded_node() -> (Paired, Vec<u8>) {
    let Paired { _dir: dir, state, client_id, epoch } = paired_node();
    drop(state);
    let v9 = write_v9_store(dir.path());
    let service = open_store(dir.path()).unwrap();
    (serve(dir, service, client_id, epoch), v9)
}

/// Every backup the upgrade wrote, by file name, with its bytes.
fn backups(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir.join("pairing"))
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            (name.starts_with("clients.v9.") && name.ends_with(".json.bak"))
                .then(|| (name, std::fs::read(entry.path()).unwrap()))
        })
        .collect();
    found.sort();
    found
}

fn record(node: &Paired, client_id: &str) -> konsensus_api::pairing::PairedClient {
    node.state
        .pairing
        .as_ref()
        .unwrap()
        .list_clients()
        .into_iter()
        .find(|c| c.client_id == client_id)
        .unwrap()
}

fn control_ctx(node: &Paired) -> konsensus_api::control::ControlContext {
    let service = node.state.pairing.clone().unwrap();
    let dir = node._dir.path();
    konsensus_api::control::ControlContext {
        identity_fingerprint: service.bound_fingerprint(),
        service,
        data_dir: dir.to_path_buf(),
        mnemonic_path: dir.join("mnemonic.txt"),
        replacement_guard: konsensus_api::control::ReplacementGuard {
            layout: konsensus_api::bootstrap::DataDirLayout::new(dir),
            uses_identity_derived_keys: false,
            has_identity_passphrase: false,
        },
    }
}

/// P1-A and the v10 upgrade: a v9 store whose pairing holds only
/// `[read, receive]` loads as version 10 with every record `legacy` and
/// `read` split in place, keeps a byte-exact `0600` backup, and a token
/// minted as `[read, receive]` still reaches a wallet route and a message
/// route.
#[tokio::test]
async fn a_v9_read_receive_pairing_keeps_wallet_and_message_routes() {
    let (node, v9) = upgraded_node();
    let durable = node.state.pairing.as_ref().unwrap().reload_from_disk().unwrap();
    assert_eq!(durable.version, 10);
    assert_eq!(konsensus_api::pairing::PAIRING_FILE_VERSION, 10);
    let upgraded: Vec<_> = durable
        .clients
        .iter()
        .map(|c| (c.client_id.as_str(), c.kind, c.scopes.clone()))
        .collect();
    assert_eq!(
        upgraded,
        vec![
            (
                node.client_id.as_str(),
                ClientKind::Legacy,
                vec![Scope::Read, Scope::WalletRead, Scope::MessagesRead, Scope::Receive]
            ),
            (
                SPENDER,
                ClientKind::Legacy,
                vec![Scope::Read, Scope::WalletRead, Scope::MessagesRead, Scope::Receive, Scope::Spend]
            ),
        ]
    );
    let on_disk: serde_json::Value =
        serde_json::from_slice(&std::fs::read(node._dir.path().join(STORE)).unwrap()).unwrap();
    assert_eq!(on_disk["clients"][0]["kind"], "legacy", "the kind is written: {on_disk}");
    assert_eq!(
        backups(node._dir.path()),
        vec![(konsensus_api::pairing::V9_BACKUP_FILE.to_string(), v9)],
        "one backup, byte for byte the v9 store"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let backup = node._dir.path().join("pairing").join(konsensus_api::pairing::V9_BACKUP_FILE);
        assert_eq!(std::fs::metadata(backup).unwrap().permissions().mode() & 0o777, 0o600);
    }

    let token = node.token(vec![Scope::Read, Scope::Receive]);
    for uri in ["/api/v1/payments/balance", "/api/v1/messages", "/api/v1/pair/grant"] {
        let (status, text) = node.call(Mount::Local, "GET", uri, &token, "").await;
        assert_eq!(status, StatusCode::OK, "{uri}: {text}");
    }
}

/// A backup that cannot be written refuses the start, and the v9 store is
/// left exactly as it was.
#[tokio::test]
async fn a_backup_that_cannot_be_written_refuses_the_start_and_leaves_the_v9_store() {
    let Paired { _dir: dir, state, .. } = paired_node();
    drop(state);
    let v9 = write_v9_store(dir.path());
    // Something that is not a backup sits where the backup goes.
    std::fs::create_dir(dir.path().join("pairing").join(konsensus_api::pairing::V9_BACKUP_FILE)).unwrap();

    let error = open_store(dir.path()).err().expect("the start is refused").to_string();
    assert!(error.contains("could not be kept first"), "{error}");
    assert!(error.contains("Nothing was changed"), "{error}");
    let after = std::fs::read(dir.path().join(STORE)).unwrap();
    assert_eq!(after, v9, "the v9 store is untouched");
    let after: serde_json::Value = serde_json::from_slice(&after).unwrap();
    assert_eq!(after["version"], 9);
}

/// A backup already there with other bytes is never overwritten: the copy
/// goes to a time-suffixed name instead.
#[tokio::test]
async fn an_existing_backup_with_other_bytes_is_never_overwritten() {
    let Paired { _dir: dir, state, .. } = paired_node();
    drop(state);
    let v9 = write_v9_store(dir.path());
    let first = dir.path().join("pairing").join(konsensus_api::pairing::V9_BACKUP_FILE);
    std::fs::write(&first, b"an older copy the owner kept").unwrap();

    let service = open_store(dir.path()).unwrap();
    assert_eq!(service.reload_from_disk().unwrap().version, 10);
    let found = backups(dir.path());
    assert_eq!(found.len(), 2, "{:?}", found.iter().map(|(name, _)| name).collect::<Vec<_>>());
    assert_eq!(std::fs::read(&first).unwrap(), b"an older copy the owner kept");
    let (name, bytes) = found
        .iter()
        .find(|(name, _)| name != konsensus_api::pairing::V9_BACKUP_FILE)
        .unwrap();
    let secs = name
        .strip_prefix("clients.v9.")
        .and_then(|rest| rest.strip_suffix(".json.bak"))
        .unwrap();
    assert!(secs.parse::<i64>().is_ok(), "time-suffixed: {name}");
    assert_eq!(bytes, &v9);
}

/// A start that stopped after the backup and before the upgraded store was
/// renamed into place leaves the v9 store and its backup. The next start
/// repeats the upgrade: one backup, the same result.
#[tokio::test]
async fn a_crash_after_the_backup_repeats_the_upgrade_safely() {
    let Paired { _dir: dir, state, .. } = paired_node();
    drop(state);
    let v9 = write_v9_store(dir.path());
    let first = open_store(dir.path()).unwrap().reload_from_disk().unwrap();

    std::fs::write(dir.path().join(STORE), &v9).unwrap();
    let second = open_store(dir.path()).unwrap().reload_from_disk().unwrap();

    assert_eq!(backups(dir.path()), vec![(konsensus_api::pairing::V9_BACKUP_FILE.to_string(), v9)]);
    assert_eq!(second.version, 10);
    assert_eq!(second.clients, first.clients);
}

/// A version-9 node refuses a version-10 store with this message; the same
/// check refuses a store from a node newer than this one, and keeps no
/// backup of it.
#[tokio::test]
async fn a_store_from_a_newer_node_is_refused() {
    let Paired { _dir: dir, state, .. } = paired_node();
    drop(state);
    let path = dir.path().join(STORE);
    let mut file: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    file["version"] = 11.into();
    let bytes = serde_json::to_vec(&file).unwrap();
    std::fs::write(&path, &bytes).unwrap();

    let error = open_store(dir.path()).err().expect("the start is refused").to_string();
    assert!(error.contains("written by a newer node (version 11 > 10)"), "{error}");
    assert!(error.contains("upgrade the node"), "{error}");
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert!(backups(dir.path()).is_empty());
}

/// C2, the documented effect of a restore: the backup is the store as it was
/// before the upgrade, so writing it back brings back a pairing revoked since
/// then, with its old reach. Nothing refuses it.
#[tokio::test]
async fn restoring_the_v9_backup_brings_back_what_was_revoked_since_the_upgrade() {
    let (node, _) = upgraded_node();
    let token = node.token(vec![Scope::Read, Scope::Receive]);
    let service = node.state.pairing.clone().unwrap();
    service.revoke(&node.client_id).unwrap();
    let (status, text) = node.call(Mount::Local, "GET", "/api/v1/payments/balance", &token, "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "revoked: {text}");
    drop(service);

    // The owner restores the backup by hand.
    let Paired { _dir: dir, state, client_id, epoch } = node;
    drop(state);
    let pairing = dir.path().join("pairing");
    std::fs::copy(pairing.join(konsensus_api::pairing::V9_BACKUP_FILE), pairing.join("clients.json")).unwrap();
    let service = open_store(dir.path()).unwrap();
    assert!(service.validate_remote_transport(&[41; 32]).is_ok(), "the revoked pairing is back");
    let restored = serve(dir, service, client_id, epoch);
    for uri in ["/api/v1/payments/balance", "/api/v1/messages"] {
        let (status, text) = restored.call(Mount::Local, "GET", uri, &token, "").await;
        assert_eq!(status, StatusCode::OK, "the old token reaches {uri} again: {text}");
    }
}

/// Owner review: the legacy list, then narrowing. Narrowing takes the two
/// narrow read scopes, bumps the epoch (an old token is refused), and the
/// pairing stays legacy with `read` and `receive`.
#[tokio::test]
async fn pairing_narrow_bumps_the_epoch_and_an_old_token_is_refused() {
    use konsensus_api::control::{self, ControlRequest, ControlResponse};
    let (node, _) = upgraded_node();
    let ctx = control_ctx(&node);
    let old = node.token(vec![Scope::Read, Scope::Receive]);
    let (status, text) = node.call(Mount::Local, "GET", "/api/v1/payments/balance", &old, "").await;
    assert_eq!(status, StatusCode::OK, "{text}");

    let ControlResponse::PairingsReview { pairings } = control::handle(&ctx, ControlRequest::PairingsReview) else {
        panic!("a review list")
    };
    let ids: Vec<_> = pairings.iter().map(|p| p.client_id.as_str()).collect();
    assert_eq!(ids, vec![node.client_id.as_str(), SPENDER]);
    assert_eq!(pairings[0].name, "Phone");
    assert_eq!(pairings[0].scopes, vec!["read", "wallet_read", "messages_read", "receive"]);
    let listed = serde_json::to_string(&pairings).unwrap();
    assert!(!listed.contains("pubkey"), "no key material: {listed}");

    let response = control::handle(&ctx, ControlRequest::PairingNarrow { client_id: node.client_id.clone() });
    assert!(matches!(response, ControlResponse::Ok { .. }), "{response:?}");
    let narrowed = record(&node, &node.client_id);
    assert_eq!(narrowed.epoch, node.epoch + 1);
    assert_eq!(narrowed.scopes, vec![Scope::Read, Scope::Receive]);
    assert_eq!(narrowed.kind, ClientKind::Legacy);
    let durable = node.state.pairing.as_ref().unwrap().reload_from_disk().unwrap();
    assert!(durable.clients.iter().any(|c| c == &narrowed), "written to disk");

    let (status, text) = node.call(Mount::Local, "GET", "/api/v1/payments/balance", &old, "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the old token died: {text}");
    // A new token reaches `read` routes, and is refused the wallet and messages.
    let fresh = node.token_at(node.epoch + 1, vec![Scope::Read, Scope::Receive]);
    let (status, text) = node.call(Mount::Local, "GET", "/api/v1/status", &fresh, "").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    for (uri, scope) in [("/api/v1/payments/balance", "wallet_read"), ("/api/v1/messages", "messages_read")] {
        let (status, text) = node.call(Mount::Local, "GET", uri, &fresh, "").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}: {text}");
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!((json["code"].as_str(), json["scope"].as_str()), (Some("missing_scope"), Some(scope)), "{uri}");
    }
    // Still legacy, so still listed for review.
    let ControlResponse::PairingsReview { pairings } = control::handle(&ctx, ControlRequest::PairingsReview) else {
        panic!("a review list")
    };
    assert!(pairings.iter().any(|p| p.client_id == node.client_id));
}

/// Owner review: marking keeps the scopes and the epoch (live tokens keep
/// working), takes the pairing off the review list, and happens once.
#[tokio::test]
async fn pairing_mark_keeps_scopes() {
    use konsensus_api::control::{self, ControlRequest, ControlResponse};
    let (node, _) = upgraded_node();
    let ctx = control_ctx(&node);
    let token = node.token(vec![Scope::Read, Scope::Receive]);
    let before = record(&node, &node.client_id);

    let response = control::handle(
        &ctx,
        ControlRequest::PairingMark { client_id: node.client_id.clone(), kind: ClientKind::App },
    );
    assert!(matches!(response, ControlResponse::Ok { .. }), "{response:?}");
    let after = record(&node, &node.client_id);
    assert_eq!(after.kind, ClientKind::App);
    assert_eq!((after.scopes.clone(), after.epoch), (before.scopes, before.epoch));
    let durable = node.state.pairing.as_ref().unwrap().reload_from_disk().unwrap();
    assert!(durable.clients.iter().any(|c| c == &after), "written to disk");
    let (status, text) = node.call(Mount::Local, "GET", "/api/v1/payments/balance", &token, "").await;
    assert_eq!(status, StatusCode::OK, "a live token keeps working: {text}");

    let ControlResponse::PairingsReview { pairings } = control::handle(&ctx, ControlRequest::PairingsReview) else {
        panic!("a review list")
    };
    assert_eq!(pairings.iter().map(|p| p.client_id.as_str()).collect::<Vec<_>>(), vec![SPENDER]);

    // Once only, and only as an app or an owner device.
    for (client_id, kind) in [
        (node.client_id.as_str(), ClientKind::OwnerDevice),
        (SPENDER, ClientKind::Agent),
        (SPENDER, ClientKind::Legacy),
    ] {
        let response = control::handle(&ctx, ControlRequest::PairingMark { client_id: client_id.into(), kind });
        assert!(matches!(response, ControlResponse::Error { .. }), "{client_id} {kind:?}: {response:?}");
    }
    let response = control::handle(
        &ctx,
        ControlRequest::PairingMark { client_id: SPENDER.into(), kind: ClientKind::OwnerDevice },
    );
    assert!(matches!(response, ControlResponse::Ok { .. }), "{response:?}");
    assert_eq!(record(&node, SPENDER).kind, ClientKind::OwnerDevice);
}

/// §3.1: a new pairing records what it is. Remote and ceremony pairings are
/// apps; the first-run pairing, by ceremony or by bootstrap ticket, is the
/// owner's device. (Second-device enrollment: `second_device_tests`.)
#[tokio::test]
async fn new_pairings_record_their_kind() {
    fn ceremony(
        service: &konsensus_api::pairing::PairingService,
        seed: u8,
        scopes: Vec<Scope>,
    ) -> konsensus_api::pairing::PairedClient {
        use ed25519_dalek::Signer;
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let pubkey = hex::encode(key.verifying_key().to_bytes());
        let outcome = service.request_pairing("Phone", &pubkey).unwrap();
        let challenge = std::fs::read(service.dir().join(format!("challenge-{}", outcome.pair_id))).unwrap();
        let message = konsensus_api::pairing::PairingService::proof_message(&outcome.pair_id, &pubkey, &challenge);
        let signature = hex::encode(key.sign(&message).to_bytes());
        service.confirm_pairing(&outcome.pair_id, &signature, scopes).unwrap()
    }
    fn first_run_service(dir: &std::path::Path) -> konsensus_api::pairing::PairingService {
        konsensus_api::pairing::PairingService::open(dir, String::new(), false)
            .unwrap()
            .without_stdout_code()
    }

    let node = paired_node();
    assert_eq!(record(&node, &node.client_id).kind, ClientKind::App, "remote ticket pairing");
    let disk: serde_json::Value =
        serde_json::from_slice(&std::fs::read(node._dir.path().join(STORE)).unwrap()).unwrap();
    assert_eq!((disk["version"].as_u64(), disk["clients"][0]["kind"].as_str()), (Some(10), Some("app")));

    let dir = tempfile::tempdir().unwrap();
    let live = open_store(dir.path()).unwrap();
    let app = ceremony(&live, 51, konsensus_api::pairing::default_pairing_scopes());
    assert_eq!(app.kind, ClientKind::App, "pairing ceremony");

    let dir = tempfile::tempdir().unwrap();
    let first_run = first_run_service(dir.path());
    let owner = ceremony(&first_run, 52, konsensus_api::pairing::bootstrap_pairing_scopes());
    assert_eq!(owner.kind, ClientKind::OwnerDevice, "first-run ceremony");

    let dir = tempfile::tempdir().unwrap();
    let first_run = first_run_service(dir.path());
    let key = ed25519_dalek::SigningKey::from_bytes(&[53; 32]);
    let owner = first_run
        .create_bootstrap_ticket_pairing("Phone", &hex::encode(key.verifying_key().to_bytes()), &[53; 32])
        .unwrap();
    assert_eq!(owner.kind, ClientKind::OwnerDevice, "bootstrap ticket");
}

/// Every side-effect read route is mounted and demands `read`: a token
/// without it is refused by the scope check (an unknown path would be 404).
#[tokio::test]
async fn every_side_effect_read_route_exists_and_demands_read() {
    let node = paired_node();
    let token = node.unpaired_token(vec![Scope::Receive]);
    for (mount, method, uri, body) in SIDE_EFFECT_READ_ROUTES {
        let (status, text) = node.call(*mount, method, uri, &token, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{mount:?} {method} {uri}: {text}");
        assert_eq!(text, "token lacks required scope: read", "{mount:?} {method} {uri}");
    }
}

// ─── Mixed responses: fields of the other class are omitted, not zeroed ───

/// `/status` keys that need `wallet_read` and are present for a full caller
/// on the test node (`lightning_balance_msat`, `recovery` and
/// `lightning_node_pubkey` are omitted there when the node has none, so they
/// are only checked for absence).
const STATUS_WALLET_KEYS: &[&str] = &[
    "local_spends",
    "money_ready",
    "lightning_payment_capable",
    "channel_safety",
    "offline_safety",
    "custody_mode",
];
const STATUS_WALLET_OPTIONAL_KEYS: &[&str] = &["lightning_balance_msat", "recovery", "lightning_node_pubkey"];
const STATUS_MESSAGE_KEYS: &[&str] = &["e2ee_sessions", "pending_deliveries"];

async fn status_as(scopes: Vec<Scope>) -> serde_json::Value {
    let state = test_state();
    let user = auth::AuthUser { node_id: state.identity.node_id().to_hex(), scopes, pairing: None };
    let response = konsensus_api::handlers::health::status_for(&user, &state).await.unwrap();
    serde_json::to_value(&response.0).unwrap()
}

#[tokio::test]
async fn status_omits_money_and_message_fields_by_scope() {
    let full = status_as(Scope::all()).await;
    for key in STATUS_WALLET_KEYS.iter().chain(STATUS_MESSAGE_KEYS) {
        assert!(full.get(key).is_some(), "a full caller's /status keeps `{key}`: {full}");
    }

    let read_only = status_as(vec![Scope::Read]).await;
    for key in STATUS_WALLET_KEYS.iter().chain(STATUS_WALLET_OPTIONAL_KEYS).chain(STATUS_MESSAGE_KEYS) {
        assert!(read_only.get(key).is_none(), "read alone must not see `{key}`: {read_only}");
    }
    // The rest of the response is still served.
    assert_eq!(read_only["status"], "ok");
    assert_eq!(read_only["node_id"], full["node_id"]);

    let wallet = status_as(vec![Scope::Read, Scope::WalletRead]).await;
    for key in STATUS_WALLET_KEYS {
        assert!(wallet.get(key).is_some(), "wallet_read sees `{key}`");
    }
    for key in STATUS_MESSAGE_KEYS {
        assert!(wallet.get(key).is_none(), "wallet_read alone must not see `{key}`");
    }

    let messages = status_as(vec![Scope::Read, Scope::MessagesRead]).await;
    for key in STATUS_MESSAGE_KEYS {
        assert!(messages.get(key).is_some(), "messages_read sees `{key}`");
    }
    for key in STATUS_WALLET_KEYS.iter().chain(STATUS_WALLET_OPTIONAL_KEYS) {
        assert!(messages.get(key).is_none(), "messages_read alone must not see `{key}`");
    }
}

fn message_response() -> konsensus_api::handlers::messages::MessageResponse {
    konsensus_api::handlers::messages::MessageResponse {
        id: "11".repeat(32),
        kind: 100,
        sender: "22".repeat(32),
        recipient: "33".repeat(32),
        timestamp: 1,
        ciphertext: "00".into(),
        payment_amount_msat: Some(5_000),
        payment_hash: Some("44".repeat(32)),
        plaintext: Some("hello".into()),
        references: Vec::new(),
        room: None,
        room_msg: None,
        copies: vec![konsensus_api::handlers::messages::RoomCopy {
            recipient: "33".repeat(32),
            id: "11".repeat(32),
            payment_amount_msat: Some(5_000),
        }],
    }
}

#[test]
fn message_response_omits_money_fields_without_wallet_read() {
    let mut full = message_response();
    full.redact_for(&Scope::all());
    let full = serde_json::to_value(&full).unwrap();
    assert_eq!(full["payment_amount_msat"], 5_000);
    assert_eq!(full["payment_hash"], "44".repeat(32));
    assert_eq!(full["copies"][0]["payment_amount_msat"], 5_000);

    for scopes in [vec![Scope::Read], vec![Scope::MessagesRead], vec![Scope::Read, Scope::MessagesRead]] {
        let mut redacted = message_response();
        redacted.redact_for(&scopes);
        let json = serde_json::to_value(&redacted).unwrap();
        assert!(json.get("payment_amount_msat").is_none(), "{scopes:?}: {json}");
        assert!(json.get("payment_hash").is_none(), "{scopes:?}: {json}");
        assert!(json["copies"][0].get("payment_amount_msat").is_none(), "{scopes:?}: {json}");
        // The message itself is unchanged.
        assert_eq!(json["plaintext"], "hello");
        assert_eq!(json["copies"][0]["recipient"], full["copies"][0]["recipient"]);
        assert_eq!(json["id"], full["id"]);
    }
}
