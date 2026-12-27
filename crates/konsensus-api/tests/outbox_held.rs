//! Sender-held delivery ("deliver when reachable"): `deliver_when_reachable`
//! compose to an offline contact, the `held` state, abandon, bounds, expiry,
//! restart recovery, and exactly one payment when the contact is back.
#![allow(dead_code)]
mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use konsensus_core::{traits::lightning::LightningProvider, NodeId, NodeIdentity};
use konsensus_storage::{OutboxOperation, SqliteStorage, Storage};
use std::sync::Arc;
use tower::ServiceExt;

const CAPABILITY: &str = "message_held_delivery_v1";

use konsensus_core::traits::lightning::{ChannelInfo, Invoice, LightningError, PaymentDetails, PaymentDirection, PaymentStatus};
use std::sync::atomic::{AtomicBool, Ordering};

/// A test wallet over another: it can report a fixed routing fee on every
/// outgoing payment and list a fixed set of channels.
struct Wrapped {
    inner: Arc<dyn LightningProvider>,
    fee_msat: Option<u64>,
    channels: Option<Vec<ChannelInfo>>,
    /// While set, a settled outgoing payment is reported in flight without its
    /// preimage: the sender has dispatched it but has not seen the proof yet.
    hold_settlement: Option<Arc<AtomicBool>>,
}

impl Wrapped {
    fn fee(&self, mut details: PaymentDetails) -> PaymentDetails {
        if let (Some(fee), PaymentDirection::Outgoing) = (self.fee_msat, details.direction) {
            details.fee_msat = Some(fee);
        }
        if self.hold_settlement.as_ref().is_some_and(|hold| hold.load(Ordering::SeqCst))
            && details.direction == PaymentDirection::Outgoing
        {
            details.status = PaymentStatus::InFlight;
            details.preimage = None;
        }
        details
    }
}

#[async_trait::async_trait]
impl LightningProvider for Wrapped {
    async fn create_invoice(&self, amount_msat: u64, description: &str, expiry_secs: u32) -> Result<Invoice, LightningError> {
        self.inner.create_invoice(amount_msat, description, expiry_secs).await
    }
    async fn forget_pending_invoice(&self, payment_hash: &str) -> Result<bool, LightningError> {
        self.inner.forget_pending_invoice(payment_hash).await
    }
    async fn purge_expired_pending_invoices(&self, now_unix: u64) -> Result<u32, LightningError> {
        self.inner.purge_expired_pending_invoices(now_unix).await
    }
    async fn pending_invoice_expiries(&self) -> Result<Vec<(String, u64)>, LightningError> {
        self.inner.pending_invoice_expiries().await
    }
    async fn create_stateless_invoice(&self, amount_msat: u64, description: &str, expiry_secs: u32) -> Result<Invoice, LightningError> {
        self.inner.create_stateless_invoice(amount_msat, description, expiry_secs).await
    }
    async fn pay_invoice(&self, bolt11: &str) -> Result<PaymentDetails, LightningError> {
        self.inner.pay_invoice(bolt11).await.map(|d| self.fee(d))
    }
    async fn pay_invoice_with_fee_limit(&self, bolt11: &str, max_fee_msat: u64) -> Result<PaymentDetails, LightningError> {
        self.inner.pay_invoice_with_fee_limit(bolt11, max_fee_msat).await.map(|d| self.fee(d))
    }
    async fn get_payment_status(&self, payment_hash: &str) -> Result<PaymentDetails, LightningError> {
        self.inner.get_payment_status(payment_hash).await.map(|d| self.fee(d))
    }
    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        self.inner.get_balance_msat().await
    }
    async fn list_payments(&self, limit: u32) -> Result<Vec<PaymentDetails>, LightningError> {
        self.inner.list_payments(limit).await.map(|all| all.into_iter().map(|d| self.fee(d)).collect())
    }
    async fn is_available(&self) -> bool {
        self.inner.is_available().await
    }
    fn outgoing_payment_updates(&self) -> Option<futures::stream::BoxStream<'static, String>> {
        self.inner.outgoing_payment_updates()
    }
    async fn keysend(&self, dest: &str, amount_msat: u64, memo: Option<&str>) -> Result<PaymentDetails, LightningError> {
        self.inner.keysend(dest, amount_msat, memo).await.map(|d| self.fee(d))
    }
    async fn keysend_with_fee_limit(&self, dest: &str, amount: u64, memo: Option<&str>, max_fee_msat: u64) -> Result<PaymentDetails, LightningError> {
        self.inner.keysend_with_fee_limit(dest, amount, memo, max_fee_msat).await.map(|d| self.fee(d))
    }
    async fn get_node_pubkey(&self) -> Option<String> {
        self.inner.get_node_pubkey().await
    }
    async fn money_ready(&self) -> bool {
        self.inner.money_ready().await
    }
    fn routing_fee_policy(&self) -> konsensus_core::traits::lightning::RoutingFeePolicy {
        self.inner.routing_fee_policy()
    }
    async fn list_channels(&self) -> Result<Vec<ChannelInfo>, LightningError> {
        match &self.channels {
            Some(channels) => Ok(channels.clone()),
            None => self.inner.list_channels().await,
        }
    }
}

fn channel(peer_pubkey: &str, active: bool, outbound_msat: u64) -> ChannelInfo {
    ChannelInfo {
        is_outbound: Some(true), is_announced: Some(false), is_channel_ready: Some(true),
        local_reserve_msat: None, initial_push_msat: None, channel_id: format!("{peer_pubkey}-{active}"),
        user_channel_id: None, funding_txo: None, peer_pubkey: peer_pubkey.into(),
        capacity_msat: outbound_msat, local_balance_msat: outbound_msat,
        outbound_capacity_msat: Some(outbound_msat), remote_balance_msat: 0, active, short_channel_id: None,
    }
}
const HELD_TTL_MS: i64 = 72 * 3600 * 1000;

struct Fixture {
    state: Arc<konsensus_api::state::AppState>,
    db: Arc<SqliteStorage>,
    wallet: Arc<konsensus_lightning::MockLightningProvider>,
    transport: Arc<common::ConnectedStubTransport>,
    peer: NodeId,
    token: String,
    app: axum::Router,
    _dir: Option<tempfile::TempDir>,
}

struct Options {
    network: &'static str,
    session: bool,
    ln_key: bool,
    /// The contact's Lightning key is known but carries no identity binding.
    unsigned_ln_key: bool,
    prior_admission: bool,
    /// Channels the wallet lists; `None` lists none (the wallet decides).
    channels: Option<Vec<ChannelInfo>>,
    /// The node keeps an encrypted plaintext cache of its messages.
    plaintext_cache: bool,
    /// See [`Wrapped::hold_settlement`].
    hold_settlement: Option<Arc<AtomicBool>>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            network: "regtest", session: true, ln_key: true, unsigned_ln_key: false, prior_admission: true,
            channels: None, plaintext_cache: false, hold_settlement: None,
        }
    }
}

/// A new contact and the sender's ratchet state, with a session to that
/// contact unless `session` is false.
async fn contact(session: bool) -> (NodeId, Arc<konsensus_crypto::SessionManager>) {
    let (_, identity) = NodeIdentity::generate().unwrap();
    let peer = *identity.node_id();
    let target = konsensus_crypto::SessionManager::new(Arc::new(identity));
    let sessions = Arc::new(konsensus_crypto::SessionManager::new(Arc::new(common::test_identity())));
    if session {
        sessions.initiate_session(&peer, &target.prekey_bundle().await).await.unwrap();
    }
    (peer, sessions)
}

async fn fixture(options: Options) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("held.db");
    let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
    let (peer, sessions) = contact(options.session).await;
    let mut fx = fixture_on(db, options, peer, sessions).await;
    fx._dir = Some(dir);
    fx
}

async fn fixture_on(
    db: Arc<SqliteStorage>,
    options: Options,
    peer: NodeId,
    sessions: Arc<konsensus_crypto::SessionManager>,
) -> Fixture {
    let wallet = Arc::new(konsensus_lightning::MockLightningProvider::new());
    let mut state = if options.channels.is_some() || options.hold_settlement.is_some() {
        common::test_state_with_lightning(Arc::new(Wrapped {
            inner: wallet.clone(), fee_msat: None, channels: options.channels.clone(),
            hold_settlement: options.hold_settlement.clone(),
        }))
    } else {
        common::test_state_with_lightning(wallet.clone())
    };
    Arc::get_mut(&mut state).unwrap().session_manager = sessions;
    if options.unsigned_ln_key {
        state.peer_ln_pubkeys.lock().await.insert(peer, konsensus_api::state::PeerLightningKey::Unsigned);
    } else if options.ln_key {
        state.peer_ln_pubkeys.lock().await.insert(
            peer,
            konsensus_api::state::PeerLightningKey::Verified(format!("02{}", "ab".repeat(32))),
        );
    }
    let transport = Arc::new(common::ConnectedStubTransport::answering(vec![], &state));
    let mutable = Arc::get_mut(&mut state).unwrap();
    mutable.storage = db.clone();
    mutable.transport = transport.clone();
    mutable.introduction.network = Some(options.network.into());
    if options.plaintext_cache {
        mutable.plaintext_cipher = Some(Arc::new(common::test_plaintext_cipher()));
    }
    if options.prior_admission {
        let mut earlier = OutboxOperation::prepared(uuid::Uuid::new_v4().to_string(), peer.to_hex(), 0, "earlier".into());
        earlier.state = "acked".into();
        earlier.settled_msat = 1_000;
        earlier.payment_hash = Some("ee".repeat(32));
        earlier.accounting_pending = false;
        earlier.recovery = b"{}".to_vec();
        assert!(db.insert_outbox_operation(&earlier).await.unwrap());
    }
    let token = common::auth_header(&state);
    let app = common::test_router(state.clone());
    Fixture { state, db, wallet, transport, peer, token, app, _dir: None }
}

async fn json(response: axum::response::Response) -> (StatusCode, serde_json::Value) {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
}

impl Fixture {
    async fn call(&self, method: &str, uri: &str, body: Option<serde_json::Value>) -> (StatusCode, serde_json::Value) {
        let builder = Request::builder().method(method).uri(uri).header("authorization", &self.token);
        let request = match body {
            Some(body) => builder.header("content-type", "application/json").body(Body::from(body.to_string())).unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        json(self.app.clone().oneshot(request).await.unwrap()).await
    }
    fn body(&self, id: &str, text: &str, held: bool, max_total: u64) -> serde_json::Value {
        let mut body = serde_json::json!({"operation_id": id, "recipient": self.peer.to_hex(), "kind": 0,
            "plaintext": text, "max_total_msat": max_total, "wait_ack_ms": 0});
        if held {
            body["deliver_when_reachable"] = true.into();
        }
        body
    }
    async fn compose(&self, id: &str, text: &str, held: bool, max_total: u64) -> (StatusCode, serde_json::Value) {
        self.call("POST", "/api/v1/messages/compose", Some(self.body(id, text, held, max_total))).await
    }
    async fn view(&self, id: &str) -> (StatusCode, serde_json::Value) {
        self.call("GET", &format!("/api/v1/messages/operations/{id}"), None).await
    }
    async fn payments(&self) -> usize {
        self.wallet.list_payments(1000).await.unwrap().len()
    }
    fn connect(&self) {
        self.transport.connected.lock().unwrap().insert(self.peer);
    }
    async fn price(&self, msat: u64) {
        self.state.peer_prices.update_kind_price(self.peer, 0, msat, 850_000).await;
    }
    async fn sweep(&self) {
        konsensus_api::handlers::messages::reconcile_operations(&self.state).await.unwrap();
    }
    async fn row(&self, id: &str) -> Option<OutboxOperation> {
        self.db.get_outbox_operation(id).await.unwrap()
    }
    fn sent(&self) -> Vec<konsensus_core::UkmEnvelope> {
        self.transport.sent_envelopes.lock().unwrap().iter().map(|(_, env)| env.clone()).collect()
    }
}

fn id() -> String {
    uuid::Uuid::new_v4().to_string()
}

#[tokio::test]
async fn capability_is_advertised_off_mainnet_only() {
    let fx = fixture(Options::default()).await;
    let (status, body) = fx.call("GET", "/api/v1/status", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["api_capabilities"].as_array().unwrap().contains(&CAPABILITY.into()), "{body}");
    let main = fixture(Options { network: "bitcoin", ..Default::default() }).await;
    let (_, body) = main.call("GET", "/api/v1/status", None).await;
    assert!(!body["api_capabilities"].as_array().unwrap().contains(&CAPABILITY.into()), "{body}");
}

#[tokio::test]
async fn offline_compose_with_opt_in_is_held_with_zero_lightning_calls() {
    let fx = fixture(Options::default()).await;
    let op = id();
    let before = chrono::Utc::now().timestamp_millis();
    let (status, held) = fx.compose(&op, "hello later", true, 50_000).await;
    assert_eq!(status, StatusCode::OK, "{held}");
    assert_eq!(held["state"], "held");
    assert_eq!(held["accepted"], false);
    assert!(held["payment_hash"].is_null());
    assert_eq!(held["retry_allowed"], false);
    assert_eq!(held["delivered"], false);
    let until = held["held_until"].as_i64().expect("held_until");
    assert!(until >= before + HELD_TTL_MS && until <= chrono::Utc::now().timestamp_millis() + HELD_TTL_MS, "{held}");
    assert!(!held["message_id"].as_str().unwrap().is_empty());
    assert_eq!(fx.payments().await, 0, "zero Lightning calls while held");
    assert!(fx.sent().is_empty(), "no unpaid envelope leaves the sender");
    // GET and a retry of the same POST return the held view and never pay.
    let (status, view) = fx.view(&op).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["state"], "held");
    assert_eq!(view["held_until"], until);
    assert_eq!(view["message_id"], held["message_id"]);
    let (status, retry) = fx.compose(&op, "hello later", true, 50_000).await;
    assert_eq!(status, StatusCode::OK, "{retry}");
    assert_eq!(retry["state"], "held");
    assert_eq!(retry["retry_allowed"], false);
    assert_eq!(retry["message_id"], held["message_id"], "the ratchet advanced once");
    // A different request under the same id is refused, unpaid.
    let (status, mismatch) = fx.compose(&op, "something else", true, 50_000).await;
    assert_eq!(status, StatusCode::CONFLICT, "{mismatch}");
    // Offline sweeps never pay.
    fx.sweep().await;
    assert_eq!(fx.row(&op).await.unwrap().state, "held");
    assert_eq!(fx.payments().await, 0);
}

#[tokio::test]
async fn offline_compose_without_opt_in_is_refused_and_not_held() {
    let fx = fixture(Options::default()).await;
    let op = id();
    let (status, body) = fx.compose(&op, "plain", false, 50_000).await;
    assert!(status.is_client_error(), "{status} {body}");
    assert_ne!(body["state"], "held");
    assert_ne!(fx.row(&op).await.map(|r| r.state), Some("held".into()));
    fx.connect();
    fx.price(2_000).await;
    fx.sweep().await;
    assert_eq!(fx.payments().await, 0, "a refused plain send is never queued or paid");
}

#[tokio::test]
async fn held_delivery_requires_prior_settled_admission_session_and_bound_lightning_key() {
    for (options, why) in [
        (Options { prior_admission: false, ..Default::default() }, "no prior settled admission"),
        (Options { session: false, ..Default::default() }, "no ratchet session"),
        (Options { unsigned_ln_key: true, ..Default::default() }, "an unbound Lightning key"),
    ] {
        let fx = fixture(options).await;
        let op = id();
        let (status, body) = fx.compose(&op, "to a stranger", true, 50_000).await;
        assert!(status.is_client_error(), "{why}: {status} {body}");
        assert_eq!(body["reason"], "held_needs_prior_admission", "{why}: {body}");
        assert!(body["error"].as_str().unwrap().contains("first-contact quote needs a connected node"), "{why}: {body}");
        assert!(fx.row(&op).await.is_none(), "{why}: no held row");
        assert_eq!(fx.payments().await, 0, "{why}");
    }
}

#[tokio::test]
async fn opt_in_is_refused_for_rooms_calls_and_without_a_total_cap() {
    let fx = fixture(Options::default()).await;
    let op = id();
    let mut body = fx.body(&op, "{}", true, 50_000);
    body["kind"] = konsensus_core::kind::KIND_CALL_INVITE.into();
    let (status, refused) = fx.call("POST", "/api/v1/messages/compose", Some(body)).await;
    assert!(status.is_client_error(), "{refused}");
    assert_eq!(refused["reason"], "held_kind_unsupported", "{refused}");
    let mut body = fx.body(&id(), "hi", true, 50_000);
    body.as_object_mut().unwrap().remove("max_total_msat");
    let (status, refused) = fx.call("POST", "/api/v1/messages/compose", Some(body)).await;
    assert!(status.is_client_error(), "{refused}");
    assert_eq!(refused["reason"], "total_cap_required", "{refused}");
    let mut body = fx.body(&id(), "hi", true, 50_000);
    body["is_room"] = true.into();
    body["recipient"] = uuid::Uuid::new_v4().to_string().into();
    let (status, refused) = fx.call("POST", "/api/v1/messages/compose", Some(body)).await;
    assert!(status.is_client_error(), "{refused}");
    assert_eq!(fx.db.count_held_operations(None).await.unwrap(), 0);
    assert_eq!(fx.payments().await, 0);
}

#[tokio::test]
async fn compose_time_price_over_the_cap_is_refused_before_any_row() {
    let fx = fixture(Options::default()).await;
    fx.price(20_000).await;
    let op = id();
    let (status, body) = fx.compose(&op, "too dear", true, 5_000).await;
    assert!(status.is_client_error(), "{body}");
    assert!(fx.row(&op).await.is_none());
    assert_eq!(fx.payments().await, 0);
}

#[tokio::test]
async fn abandon_from_held_is_terminal_and_unpaid_after_reconnect() {
    let fx = fixture(Options::default()).await;
    let op = id();
    let (_, held) = fx.compose(&op, "never mind", true, 50_000).await;
    assert_eq!(held["state"], "held");
    let (status, abandoned) = fx.call("POST", &format!("/api/v1/messages/operations/{op}/abandon"), Some(serde_json::json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{abandoned}");
    assert_eq!(abandoned["state"], "abandoned");
    assert_eq!(abandoned["retry_allowed"], false);
    let (status, _) = fx.compose(&op, "never mind", true, 50_000).await;
    assert_eq!(status, StatusCode::CONFLICT, "an abandoned id cannot be revived");
    fx.connect();
    fx.price(2_000).await;
    fx.sweep().await;
    assert_eq!(fx.row(&op).await.unwrap().state, "abandoned");
    assert_eq!(fx.payments().await, 0);
    assert!(fx.sent().is_empty());
}

#[tokio::test]
async fn the_101st_held_message_for_a_peer_is_refused_before_any_row() {
    let fx = fixture(Options::default()).await;
    // 99 held rows already queued for this contact (the API test router's
    // rate limit allows 100 requests), then the 100th through the API.
    for n in 0..99 {
        let mut row = OutboxOperation::prepared(id(), fx.peer.to_hex(), 0, format!("fill {n}"));
        row.state = "held".into();
        row.held_until = Some(chrono::Utc::now().timestamp_millis() + HELD_TTL_MS);
        row.accounting_pending = false;
        row.recovery = b"{}".to_vec();
        assert!(fx.db.insert_outbox_operation(&row).await.unwrap());
    }
    let (status, body) = fx.compose(&id(), "fill 100", true, 50_000).await;
    assert_eq!(body["state"], "held", "100th: {status} {body}");
    let op = id();
    let (status, body) = fx.compose(&op, "one too many", true, 50_000).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "held_queue_full", "{body}");
    assert!(fx.row(&op).await.is_none());
    assert_eq!(fx.db.count_held_operations(Some(&fx.peer.to_hex())).await.unwrap(), 100);
    assert_eq!(fx.payments().await, 0);
}

#[tokio::test]
async fn concurrent_new_holds_never_exceed_the_per_peer_queue() {
    let fx = fixture(Options::default()).await;
    // 99 held rows queued for this contact; two new holds race for the
    // last place. Exactly one is held and the other is refused.
    for n in 0..99 {
        let mut row = OutboxOperation::prepared(id(), fx.peer.to_hex(), 0, format!("fill {n}"));
        row.state = "held".into();
        row.held_until = Some(chrono::Utc::now().timestamp_millis() + HELD_TTL_MS);
        row.accounting_pending = false;
        row.recovery = b"{}".to_vec();
        assert!(fx.db.insert_outbox_operation(&row).await.unwrap());
    }
    let (a, b) = (id(), id());
    let ((status_a, body_a), (status_b, body_b)) = tokio::join!(
        fx.compose(&a, "race a", true, 50_000),
        fx.compose(&b, "race b", true, 50_000),
    );
    let held = [&body_a, &body_b].iter().filter(|body| body["state"] == "held").count();
    assert_eq!(held, 1, "a: {status_a} {body_a}; b: {status_b} {body_b}");
    let (status, body) = if body_a["state"] == "held" { (status_b, body_b) } else { (status_a, body_a) };
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "held_queue_full", "{body}");
    assert_eq!(fx.db.count_held_operations(Some(&fx.peer.to_hex())).await.unwrap(), 100);
    assert_eq!(fx.payments().await, 0);
}

#[tokio::test]
async fn reconnect_pays_exactly_once_under_concurrent_triggers() {
    let fx = fixture(Options::default()).await;
    let op = id();
    let (_, held) = fx.compose(&op, "deliver me", true, 50_000).await;
    assert_eq!(held["state"], "held");
    fx.connect();
    fx.price(20_000).await;
    let (a, b, retry) = tokio::join!(fx.sweep(), fx.sweep(), fx.compose(&op, "deliver me", true, 50_000));
    let _ = (a, b);
    assert!(retry.0.is_success() || retry.0 == StatusCode::CONFLICT, "{retry:?}");
    fx.sweep().await;
    let payments = fx.wallet.list_payments(100).await.unwrap();
    assert_eq!(payments.len(), 1, "exactly one payment: {payments:?}");
    assert_eq!(payments[0].amount_msat, 20_000, "paid at the re-quoted price");
    let row = fx.row(&op).await.unwrap();
    assert!(matches!(row.state.as_str(), "paid" | "sent"), "{}", row.state);
    assert_eq!(row.message_id.as_deref(), held["message_id"].as_str(), "same message id as at hold");
    let sent = fx.sent();
    assert!(!sent.is_empty());
    assert!(sent.iter().all(|env| env.id.to_hex() == held["message_id"].as_str().unwrap()));
    assert_eq!(sent[0].payment_proof.amount_msat, 20_000);
    // The recipient's ACK completes it; later sweeps never pay again.
    let sender = *fx.state.identity.node_id();
    assert!(fx.db.acknowledge_pending(&sent[0].id, &fx.peer, &sender).await.unwrap());
    fx.sweep().await;
    fx.sweep().await;
    let (_, view) = fx.view(&op).await;
    assert_eq!(view["state"], "acked", "{view}");
    assert_eq!(view["message_id"], held["message_id"]);
    assert_eq!(fx.payments().await, 1);
}

#[tokio::test]
async fn price_over_the_consented_caps_at_reconnect_abandons_unpaid() {
    let fx = fixture(Options::default()).await;
    let total = id();
    // The compose-time check covers the principal (1,000 msat) only; the
    // routing-fee ceiling is enforced against the all-in cap at delivery.
    let (_, held) = fx.compose(&total, "all-in cap", true, 5_000).await;
    assert_eq!(held["state"], "held", "{held}");
    let per = id();
    let mut body = fx.body(&per, "recipient cap", true, 50_000);
    body["max_recipient_msat"] = serde_json::json!({ fx.peer.to_hex(): 1_500 });
    let (_, held) = fx.call("POST", "/api/v1/messages/compose", Some(body)).await;
    assert_eq!(held["state"], "held", "{held}");
    fx.connect();
    fx.price(20_000).await;
    fx.sweep().await;
    fx.sweep().await;
    for op in [&total, &per] {
        let (_, view) = fx.view(op).await;
        assert_eq!(view["state"], "abandoned", "{view}");
        assert!(view["payment_hash"].is_null());
        assert_eq!(view["retry_allowed"], false);
    }
    assert_eq!(fx.payments().await, 0);
    assert!(fx.sent().is_empty());
}

#[tokio::test]
async fn no_fresh_price_keeps_the_operation_held_and_unpaid() {
    let fx = fixture(Options::default()).await;
    let op = id();
    let (_, held) = fx.compose(&op, "wait for a price", true, 50_000).await;
    assert_eq!(held["state"], "held");
    fx.connect();
    fx.sweep().await;
    fx.sweep().await;
    assert_eq!(fx.row(&op).await.unwrap().state, "held");
    assert_eq!(fx.payments().await, 0);
    // A fresh quote later still delivers within the original deadline.
    fx.price(2_000).await;
    fx.sweep().await;
    assert_eq!(fx.payments().await, 1);
}

#[tokio::test]
async fn expiry_moves_held_to_expired_unpaid() {
    let fx = fixture(Options::default()).await;
    let op = id();
    let (_, held) = fx.compose(&op, "too late", true, 50_000).await;
    assert_eq!(held["state"], "held");
    sqlx::query("UPDATE outbox_operations SET held_until = 1 WHERE operation_id = ?")
        .bind(&op).execute(fx.db.pool()).await.unwrap();
    fx.sweep().await;
    let (_, view) = fx.view(&op).await;
    assert_eq!(view["state"], "expired_unpaid", "{view}");
    assert_eq!(view["retry_allowed"], false);
    assert_eq!(fx.payments().await, 0);
    assert!(fx.sent().is_empty());
    // Reconnecting after expiry must not revive the unpaid operation.
    fx.connect();
    fx.price(2_000).await;
    for _ in 0..2 {
        fx.sweep().await;
        let (_, view) = fx.view(&op).await;
        assert_eq!(view["state"], "expired_unpaid", "{view}");
        assert_eq!(view["retry_allowed"], false);
        assert!(view["payment_hash"].is_null(), "{view}");
        assert_eq!(fx.payments().await, 0);
        assert!(fx.sent().is_empty());
    }
    let (status, _) = fx.compose(&op, "too late", true, 50_000).await;
    assert_eq!(status, StatusCode::CONFLICT, "an expired id cannot be revived");
    assert_eq!(fx.payments().await, 0);
}

#[tokio::test]
async fn restart_keeps_held_and_its_deadline_then_delivers() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("restart.db");
    let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
    let (peer, sessions) = contact(true).await;
    let fx = fixture_on(db, Options::default(), peer, sessions).await;
    let op = id();
    let (_, held) = fx.compose(&op, "survive a restart", true, 50_000).await;
    assert_eq!(held["state"], "held");
    let sessions = fx.state.session_manager.clone();
    drop(fx);
    let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
    let fx = fixture_on(db, Options { prior_admission: false, ..Default::default() }, peer, sessions).await;
    let (_, view) = fx.view(&op).await;
    assert_eq!(view["state"], "held");
    assert_eq!(view["held_until"], held["held_until"]);
    fx.sweep().await;
    assert_eq!(fx.payments().await, 0, "still offline after the restart");
    fx.connect();
    fx.price(2_000).await;
    fx.sweep().await;
    assert_eq!(fx.payments().await, 1);
    assert_eq!(fx.row(&op).await.unwrap().message_id.as_deref(), held["message_id"].as_str());
}

#[tokio::test]
async fn mainnet_refuses_the_opt_in_and_never_pays_a_carried_over_held_row() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mainnet.db");
    let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
    let (peer, sessions) = contact(true).await;
    let fx = fixture_on(db, Options::default(), peer, sessions).await;
    let op = id();
    let (_, held) = fx.compose(&op, "carried over", true, 50_000).await;
    assert_eq!(held["state"], "held");
    let sessions = fx.state.session_manager.clone();
    drop(fx);
    let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
    let fx = fixture_on(db, Options { network: "bitcoin", prior_admission: false, ..Default::default() }, peer, sessions).await;
    let fresh = id();
    let (status, body) = fx.compose(&fresh, "on mainnet", true, 50_000).await;
    assert!(status.is_client_error(), "{body}");
    assert_eq!(body["reason"], "held_delivery_unavailable", "{body}");
    assert!(fx.row(&fresh).await.is_none());
    fx.connect();
    fx.price(2_000).await;
    fx.sweep().await;
    fx.sweep().await;
    assert_eq!(fx.payments().await, 0, "recovery never spends a held row on mainnet");
    assert!(fx.sent().is_empty());
    assert_ne!(fx.row(&op).await.unwrap().state, "paid");
}

#[tokio::test]
async fn delivery_waits_for_the_contacts_verified_lightning_key() {
    // Offline contacts are dropped from the in-memory key map, so a held
    // compose accepts a missing key; delivery pays only a verified one.
    let fx = fixture(Options { ln_key: false, ..Default::default() }).await;
    let op = id();
    let (_, held) = fx.compose(&op, "key comes later", true, 50_000).await;
    assert_eq!(held["state"], "held", "{held}");
    fx.connect();
    fx.price(2_000).await;
    fx.sweep().await;
    assert_eq!(fx.row(&op).await.unwrap().state, "held");
    assert_eq!(fx.payments().await, 0, "no key, no payment");
    fx.state.peer_ln_pubkeys.lock().await.insert(fx.peer,
        konsensus_api::state::PeerLightningKey::Unsigned);
    fx.sweep().await;
    assert_eq!(fx.row(&op).await.unwrap().state, "held");
    assert_eq!(fx.payments().await, 0, "an unbound key is never paid");
    fx.state.peer_ln_pubkeys.lock().await.insert(fx.peer,
        konsensus_api::state::PeerLightningKey::Verified(format!("02{}", "ab".repeat(32))));
    fx.sweep().await;
    assert_eq!(fx.payments().await, 1);
}

#[tokio::test]
async fn routing_fee_ceiling_counts_against_the_all_in_cap_at_delivery() {
    // Price 2,000 fits a 5,000 cap alone, but not with the node's default
    // routing-fee ceiling (no direct channel here): abandoned, unpaid.
    let fx = fixture(Options::default()).await;
    let op = id();
    let (_, held) = fx.compose(&op, "fee counts", true, 5_000).await;
    assert_eq!(held["state"], "held", "{held}");
    fx.connect();
    fx.price(2_000).await;
    fx.sweep().await;
    let (_, view) = fx.view(&op).await;
    assert_eq!(view["state"], "abandoned", "{view}");
    assert_eq!(fx.payments().await, 0);
    // With a zero fee ceiling consented at compose the same price fits.
    let ok = id();
    let mut body = fx.body(&ok, "no fee", true, 5_000);
    body["max_routing_fee_msat"] = 0.into();
    fx.transport.connected.lock().unwrap().clear();
    let (_, held) = fx.call("POST", "/api/v1/messages/compose", Some(body)).await;
    assert_eq!(held["state"], "held", "{held}");
    fx.connect();
    fx.sweep().await;
    assert_eq!(fx.payments().await, 1);
}

#[tokio::test]
async fn restart_between_the_paying_claim_and_dispatch_returns_to_held_and_pays_once() {
    // A stop after `held → paying` was saved but before any dispatch was
    // recorded: nothing was paid, so recovery must put the message back on
    // hold, and the sweep then delivers it exactly once.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("claimed.db");
    let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
    let (peer, sessions) = contact(true).await;
    let fx = fixture_on(db, Options::default(), peer, sessions).await;
    let op = id();
    let (_, held) = fx.compose(&op, "claimed then stopped", true, 50_000).await;
    assert_eq!(held["state"], "held");
    sqlx::query("UPDATE outbox_operations SET state = 'paying', version = version + 1 WHERE operation_id = ?")
        .bind(&op).execute(fx.db.pool()).await.unwrap();
    let sessions = fx.state.session_manager.clone();
    drop(fx);
    let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
    let fx = fixture_on(db, Options { prior_admission: false, ..Default::default() }, peer, sessions).await;
    fx.connect();
    fx.price(2_000).await;
    fx.sweep().await;
    fx.sweep().await;
    fx.sweep().await;
    let row = fx.row(&op).await.unwrap();
    assert!(matches!(row.state.as_str(), "paid" | "sent"), "state {}", row.state);
    assert_eq!(row.message_id.as_deref(), held["message_id"].as_str(), "same sealed message");
    assert_eq!(row.held_until, held["held_until"].as_i64(), "deadline kept");
    assert_eq!(fx.payments().await, 1, "exactly one payment");
}

#[tokio::test]
async fn recovered_claim_past_the_deadline_expires_unpaid() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("claimed-late.db");
    let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
    let (peer, sessions) = contact(true).await;
    let fx = fixture_on(db, Options::default(), peer, sessions).await;
    let op = id();
    let (_, held) = fx.compose(&op, "claimed, then too late", true, 50_000).await;
    assert_eq!(held["state"], "held");
    sqlx::query("UPDATE outbox_operations SET state = 'paying', held_until = 1, version = version + 1 WHERE operation_id = ?")
        .bind(&op).execute(fx.db.pool()).await.unwrap();
    fx.sweep().await;
    fx.sweep().await;
    assert_eq!(fx.row(&op).await.unwrap().state, "expired_unpaid");
    assert_eq!(fx.payments().await, 0);
}

mod readmission_ceiling {
    //! A reconnect that asks for admission again can carry the recipient's
    //! signed message price. That price must stay within the per-message
    //! ceiling consented at compose, or the held message ends unpaid.
    use super::*;
    use konsensus_api::state::{InvoiceRequestOutcome, InvoiceResponseData, InvoiceResponseError};
    use konsensus_core::{traits::transport::{MessageTransport, TransportError}, UkmEnvelope};
    use konsensus_lightning::shared_mock::SharedMockProvider;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    struct Transport {
        peer: NodeId,
        payee: Arc<SharedMockProvider>,
        pending: Arc<tokio::sync::Mutex<HashMap<String, tokio::sync::oneshot::Sender<InvoiceRequestOutcome>>>>,
        online: AtomicBool,
        admitted: AtomicBool,
        messages: AtomicUsize,
        /// The message price the contact signs into its admission quote.
        signed_message_msat: AtomicU64,
        /// The entry fee it asks (0: the amount hinted in our request).
        admission_msat: AtomicU64,
        /// Admission proofs received.
        proofs: AtomicUsize,
        /// Refuse the next message invoice after admission, once.
        refuse_after_admission: AtomicBool,
        /// The live connection's generation; a reconnect is a new one.
        since: std::sync::Mutex<std::time::Instant>,
        /// The payment proof amount of every message envelope sent.
        message_amounts: std::sync::Mutex<Vec<u64>>,
    }

    impl Transport {
        /// The contact reconnects: a new connection that starts unadmitted.
        fn reconnect(&self) {
            *self.since.lock().unwrap() = std::time::Instant::now();
            self.admitted.store(false, Ordering::SeqCst);
        }
    }

    #[async_trait::async_trait]
    impl MessageTransport for Transport {
        async fn send(&self, _: &NodeId, env: &UkmEnvelope) -> Result<(), TransportError> {
            if env.ciphertext == b"konsensus:admission:v1" {
                self.proofs.fetch_add(1, Ordering::SeqCst);
                self.admitted.store(true, Ordering::SeqCst);
            } else {
                self.messages.fetch_add(1, Ordering::SeqCst);
                self.message_amounts.lock().unwrap().push(env.payment_proof.amount_msat);
            }
            Ok(())
        }
        async fn recv(&self) -> Result<UkmEnvelope, TransportError> {
            futures::future::pending().await
        }
        async fn connect(&self, _: &NodeId, _: &str) -> Result<(), TransportError> { Ok(()) }
        async fn disconnect(&self, _: &NodeId) -> Result<(), TransportError> { Ok(()) }
        async fn is_connected(&self, peer: &NodeId) -> bool {
            *peer == self.peer && self.online.load(Ordering::SeqCst)
        }
        async fn connected_since(&self, peer: &NodeId) -> Option<std::time::Instant> {
            let since = *self.since.lock().unwrap();
            self.is_connected(peer).await.then_some(since)
        }
        async fn connected_peers(&self) -> Vec<NodeId> {
            if self.online.load(Ordering::SeqCst) { vec![self.peer] } else { vec![] }
        }
        async fn send_raw_frame(&self, peer: &NodeId, bytes: &[u8]) -> Result<(), TransportError> {
            let konsensus_message::wire::Frame::RequestInvoice { request_id, amount_msat, purpose } =
                konsensus_message::wire::Frame::from_bytes(bytes).unwrap() else { return Ok(()) };
            let admission = purpose.starts_with("konsensus:admission:");
            let result = if !admission && !self.admitted.load(Ordering::SeqCst) {
                Err(InvoiceResponseError { recipient: *peer, reason: konsensus_api::invoice_refusal::ADMISSION_REQUIRED.into() })
            } else if !admission && self.refuse_after_admission.swap(false, Ordering::SeqCst) {
                Err(InvoiceResponseError { recipient: *peer, reason: "message invoice unavailable".into() })
            } else {
                let description = if admission {
                    format!("konsensus:{request_id}:message={}", self.signed_message_msat.load(Ordering::SeqCst))
                } else { "message".into() };
                let amount_msat = match self.admission_msat.load(Ordering::SeqCst) {
                    asked if admission && asked > 0 => asked,
                    _ => amount_msat,
                };
                let invoice = self.payee.create_invoice(amount_msat, &description, 55).await.unwrap();
                Ok(InvoiceResponseData { payee_binding: None, recipient: *peer, bolt11: invoice.bolt11, payment_hash: invoice.payment_hash })
            };
            if let Some(tx) = self.pending.lock().await.remove(&request_id) {
                let _ = tx.send(result);
            }
            Ok(())
        }
    }

    struct Setup {
        state: Arc<konsensus_api::state::AppState>,
        db: Arc<SqliteStorage>,
        payer: Arc<SharedMockProvider>,
        transport: Arc<Transport>,
        peer: NodeId,
        _dir: tempfile::TempDir,
    }

    async fn setup(signed_message_msat: u64, refuse_after_admission: bool) -> Setup {
        setup_with(signed_message_msat, refuse_after_admission, "mock", None).await
    }

    /// `backend` labels the wallet (`ldk` reports actual fees; others never
    /// do), and `fee_msat` is the routing fee the wallet reports per payment.
    async fn setup_with(signed_message_msat: u64, refuse_after_admission: bool, backend: &str, fee_msat: Option<u64>) -> Setup {
        setup_full(signed_message_msat, refuse_after_admission, backend, fee_msat, None).await
    }

    /// As [`setup_with`]; with `direct_outbound_msat`, the wallet lists one
    /// active direct channel to the contact with that outbound capacity.
    async fn setup_full(
        signed_message_msat: u64, refuse_after_admission: bool, backend: &str, fee_msat: Option<u64>,
        direct_outbound_msat: Option<u64>,
    ) -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(SqliteStorage::open(dir.path().join("readmit.db").to_str().unwrap()).await.unwrap());
        let ledger = dir.path().join("payments.sqlite");
        let payer = Arc::new(SharedMockProvider::new(&ledger, "payer", 100_000).unwrap());
        let payee = Arc::new(SharedMockProvider::new(&ledger, "payee", 0).unwrap());
        let (peer, sessions) = contact(true).await;
        let payee_key = payee.get_node_pubkey().await.unwrap();
        let channels = direct_outbound_msat.map(|outbound| vec![channel(&payee_key, true, outbound)]);
        let mut state = common::test_state_with_lightning(Arc::new(Wrapped {
            inner: payer.clone(), fee_msat, channels, hold_settlement: None,
        }));
        state.peer_ln_pubkeys.lock().await.insert(peer, konsensus_api::state::PeerLightningKey::Verified(payee_key));
        let transport = Arc::new(Transport {
            peer, payee, pending: state.invoice_requests.clone(), online: AtomicBool::new(false),
            admitted: AtomicBool::new(false), messages: AtomicUsize::new(0),
            signed_message_msat: AtomicU64::new(signed_message_msat),
            admission_msat: AtomicU64::new(0),
            proofs: AtomicUsize::new(0), refuse_after_admission: AtomicBool::new(refuse_after_admission),
            since: std::sync::Mutex::new(std::time::Instant::now()),
            message_amounts: std::sync::Mutex::new(Vec::new()),
        });
        let mutable = Arc::get_mut(&mut state).unwrap();
        mutable.session_manager = sessions;
        mutable.storage = db.clone();
        mutable.transport = transport.clone();
        mutable.introduction.network = Some("regtest".into());
        mutable.data_dir = Some(dir.path().to_path_buf());
        mutable.lightning_backend = backend.into();
        let mut earlier = OutboxOperation::prepared(id(), peer.to_hex(), 0, "earlier".into());
        earlier.state = "acked".into();
        earlier.settled_msat = 1_000;
        earlier.payment_hash = Some("ee".repeat(32));
        earlier.accounting_pending = false;
        earlier.recovery = b"{}".to_vec();
        assert!(db.insert_outbox_operation(&earlier).await.unwrap());
        Setup { state, db, payer, transport, peer, _dir: dir }
    }

    async fn hold(setup: &Setup, op: &str, text: &str, ceiling: Option<u64>) -> serde_json::Value {
        let mut body = serde_json::json!({"operation_id": op, "recipient": setup.peer.to_hex(), "kind": 0,
            "plaintext": text, "max_total_msat": 50_000, "wait_ack_ms": 0, "deliver_when_reachable": true});
        if let Some(ceiling) = ceiling {
            body["max_recipient_msat"] = serde_json::json!({ setup.peer.to_hex(): ceiling });
        }
        let response = common::test_router(setup.state.clone()).oneshot(Request::builder().method("POST")
            .uri("/api/v1/messages/compose").header("authorization", common::auth_header(&setup.state))
            .header("content-type", "application/json").body(Body::from(body.to_string())).unwrap()).await.unwrap();
        json(response).await.1
    }

    #[tokio::test]
    async fn interruption_after_settled_readmission_pays_only_the_message_later() {
        // The contact asks for admission again; it settles, then the message
        // invoice is refused. Later a stop leaves the claim `paying`. The held
        // message must still be delivered, paying the message only.
        let fx = setup(1_000, true).await;
        let op = id();
        let held = hold(&fx, &op, "after a paid readmission", None).await;
        assert_eq!(held["state"], "held", "{held}");
        let before = fx.payer.get_balance_msat().await.unwrap();
        fx.transport.online.store(true, Ordering::SeqCst);
        fx.state.peer_prices.update_kind_price(fx.peer, 0, 1_000, 850_000).await;
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        let row = fx.db.get_outbox_operation(&op).await.unwrap().unwrap();
        assert_eq!(row.state, "held", "admission settled, message unpaid: back on hold: {row:?}");
        assert_eq!(row.readmission_msat, 1_000);
        assert_eq!(fx.transport.proofs.load(Ordering::SeqCst), 1);
        assert_eq!(fx.payer.get_balance_msat().await.unwrap(), before - 1_000);
        // A stop right after the next claim, before anything is dispatched.
        sqlx::query("UPDATE outbox_operations SET state = 'paying', version = version + 1 WHERE operation_id = ?")
            .bind(&op).execute(fx.db.pool()).await.unwrap();
        for _ in 0..3 {
            konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        }
        let row = fx.db.get_outbox_operation(&op).await.unwrap().unwrap();
        assert!(matches!(row.state.as_str(), "paid" | "sent"), "{row:?}");
        assert_eq!(row.message_id.as_deref(), held["message_id"].as_str(), "same sealed message");
        assert_eq!(row.readmission_msat, 1_000, "the admission is recorded once");
        assert_eq!(fx.transport.proofs.load(Ordering::SeqCst), 1, "admission never paid again");
        assert_eq!(fx.transport.messages.load(Ordering::SeqCst), 1);
        assert_eq!(fx.payer.get_balance_msat().await.unwrap(), before - 2_000, "admission once, message once");
    }

    /// An entry fee above what this node ever pays is their setting, not the
    /// person's cap: the message waits for a better one until its deadline.
    #[tokio::test]
    async fn an_entry_fee_above_the_node_limit_keeps_the_message_held() {
        let fx = setup(1_000, false).await;
        let op = id();
        assert_eq!(hold(&fx, &op, "wait for a better price", None).await["state"], "held");
        let before = fx.payer.get_balance_msat().await.unwrap();
        fx.transport.online.store(true, Ordering::SeqCst);
        fx.transport.admission_msat.store(100_001, Ordering::SeqCst);
        fx.state.peer_prices.update_kind_price(fx.peer, 0, 1_000, 850_000).await;
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        let row = fx.db.get_outbox_operation(&op).await.unwrap().unwrap();
        assert_eq!(row.state, "held", "{row:?}");
        assert!(row.last_error.as_deref().is_some_and(|e| e.contains("100001 msat for admission")), "{row:?}");
        assert_eq!(fx.payer.get_balance_msat().await.unwrap(), before, "nothing paid");

        fx.transport.admission_msat.store(1_000, Ordering::SeqCst);
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        let row = fx.db.get_outbox_operation(&op).await.unwrap().unwrap();
        assert!(matches!(row.state.as_str(), "paid" | "sent"), "{row:?}");
        assert_eq!(fx.payer.get_balance_msat().await.unwrap(), before - 2_000, "admission and message once");
    }

    #[tokio::test]
    async fn held_message_with_settled_readmission_still_expires_unpaid() {
        let fx = setup(1_000, true).await;
        let op = id();
        assert_eq!(hold(&fx, &op, "then too late", None).await["state"], "held");
        fx.transport.online.store(true, Ordering::SeqCst);
        fx.state.peer_prices.update_kind_price(fx.peer, 0, 1_000, 850_000).await;
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        let before = fx.payer.get_balance_msat().await.unwrap();
        sqlx::query("UPDATE outbox_operations SET state = 'paying', held_until = 1, version = version + 1 WHERE operation_id = ?")
            .bind(&op).execute(fx.db.pool()).await.unwrap();
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        let row = fx.db.get_outbox_operation(&op).await.unwrap().unwrap();
        assert_eq!(row.state, "expired_unpaid", "{row:?}");
        assert_eq!(row.readmission_msat, 1_000, "the settled admission stays recorded");
        assert_eq!(fx.payer.get_balance_msat().await.unwrap(), before, "the message was never paid");
        assert_eq!(fx.transport.messages.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn another_send_clearing_an_undispatched_readmission_journal_keeps_the_held_message() {
        // A stop during the held message's re-admission, after its journal was
        // written (`dispatch_started: false`) but before any dispatch. Another
        // send to the same contact then clears that journal; the held message
        // must stay recoverable and be delivered once by the sweep.
        let fx = setup(1_000, false).await;
        let op = id();
        let held = hold(&fx, &op, "survives a journal cleanup", None).await;
        assert_eq!(held["state"], "held", "{held}");
        let execution = uuid::Uuid::new_v4().to_string();
        sqlx::query("UPDATE outbox_operations SET state = 'paying', version = version + 1, \
                     recovery = CAST(json_set(CAST(recovery AS TEXT), '$.execution_id', ?) AS BLOB) WHERE operation_id = ?")
            .bind(&execution).bind(&op).execute(fx.db.pool()).await.unwrap();
        let journal = serde_json::json!({
            "dispatch_started": false,
            "operation": {"operation_id": op, "execution_id": execution, "readmission": true},
            "payment_hash": "ab".repeat(32), "amount_msat": 1_000, "quote": null, "envelope": null,
            "proof_delivered": false,
        });
        let dir = fx.state.data_dir.as_ref().unwrap().join("admission-attempts");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(fx.peer.to_hex()), serde_json::to_vec(&journal).unwrap()).unwrap();
        fx.transport.online.store(true, Ordering::SeqCst);
        fx.state.peer_prices.update_kind_price(fx.peer, 0, 1_000, 850_000).await;
        // Another send to the same contact, while the held row still waits.
        let other = id();
        let body = serde_json::json!({"operation_id": other, "recipient": fx.peer.to_hex(), "kind": 0,
            "plaintext": "a later message", "max_total_msat": 50_000, "wait_ack_ms": 0});
        let response = common::test_router(fx.state.clone()).oneshot(Request::builder().method("POST")
            .uri("/api/v1/messages/compose").header("authorization", common::auth_header(&fx.state))
            .header("content-type", "application/json").body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let (status, sent) = json(response).await;
        assert!(status.is_success(), "{status} {sent}");
        let row = fx.db.get_outbox_operation(&op).await.unwrap().unwrap();
        assert!(matches!(row.state.as_str(), "held" | "paying"), "not stranded after the cleanup: {}", row.state);
        for _ in 0..3 {
            konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        }
        let row = fx.db.get_outbox_operation(&op).await.unwrap().unwrap();
        assert!(matches!(row.state.as_str(), "paid" | "sent"), "{row:?}");
        assert_eq!(row.message_id.as_deref(), held["message_id"].as_str(), "same sealed message");
        assert_eq!(fx.transport.messages.load(Ordering::SeqCst), 2, "both messages delivered once");
    }

    /// Two reconnects each settle a 1,000 msat re-admission and then lose the
    /// message invoice. The consented total then shrinks (`held.max_total_msat`
    /// is rewritten) so that only an exact per-payment account decides it.
    async fn two_interrupted_readmissions(fx: &Setup, op: &str, total_after: u64) -> serde_json::Value {
        let held = hold(fx, op, "after two paid readmissions", None).await;
        assert_eq!(held["state"], "held", "{held}");
        fx.transport.online.store(true, Ordering::SeqCst);
        fx.state.peer_prices.update_kind_price(fx.peer, 0, 1_000, 850_000).await;
        for round in 1..=2 {
            if round == 2 {
                fx.transport.reconnect();
                fx.transport.refuse_after_admission.store(true, Ordering::SeqCst);
            }
            konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
            let row = fx.db.get_outbox_operation(op).await.unwrap().unwrap();
            assert_eq!(row.state, "held", "round {round}: {row:?}");
            assert_eq!(row.readmission_msat, 1_000 * round, "round {round}");
        }
        assert_eq!(fx.transport.proofs.load(Ordering::SeqCst), 2);
        sqlx::query("UPDATE outbox_operations SET version = version + 1, recovery = CAST(json_set(CAST(recovery AS TEXT), '$.held.max_total_msat', ?) AS BLOB) WHERE operation_id = ?")
            .bind(total_after as i64).bind(op).execute(fx.db.pool()).await.unwrap();
        held
    }

    #[tokio::test]
    async fn unknown_readmission_fees_count_at_each_payments_ceiling() {
        // This backend never reports fees, so each 1,000 msat re-admission
        // counts at its own 5,000 msat routing ceiling: 12,000 spent, not the
        // 7,000 one aggregate ceiling gives. Under a 15,000 total, the 6,000
        // msat message all-in no longer fits.
        let fx = setup_with(1_000, true, "mock", None).await;
        let op = id();
        two_interrupted_readmissions(&fx, &op, 15_000).await;
        let before = fx.payer.get_balance_msat().await.unwrap();
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        let row = fx.db.get_outbox_operation(&op).await.unwrap().unwrap();
        assert_eq!(row.state, "abandoned", "{row:?}");
        assert_eq!(row.readmission_msat, 2_000, "both admissions stay recorded");
        assert_eq!(fx.payer.get_balance_msat().await.unwrap(), before, "the message was not paid");
        assert_eq!(fx.transport.messages.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn known_readmission_fees_count_exactly() {
        // A backend that reports each fee (4,000 msat here): 2 x (1,000 +
        // 4,000) = 10,000 spent. A 16,000 total leaves exactly the 6,000 msat
        // message all-in, so it is paid; at 15,999 it would not be.
        let fx = setup_with(1_000, true, "ldk", Some(4_000)).await;
        let op = id();
        let held = two_interrupted_readmissions(&fx, &op, 16_000).await;
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        let row = fx.db.get_outbox_operation(&op).await.unwrap().unwrap();
        assert!(matches!(row.state.as_str(), "paid" | "sent"), "{row:?}");
        assert_eq!(row.message_id.as_deref(), held["message_id"].as_str());
        assert_eq!(fx.transport.proofs.load(Ordering::SeqCst), 2, "no third admission");
        assert_eq!(fx.transport.messages.load(Ordering::SeqCst), 1);

        let fx = setup_with(1_000, true, "ldk", Some(4_000)).await;
        let op = id();
        two_interrupted_readmissions(&fx, &op, 15_999).await;
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        assert_eq!(fx.db.get_outbox_operation(&op).await.unwrap().unwrap().state, "abandoned");
        assert_eq!(fx.transport.messages.load(Ordering::SeqCst), 0);
    }

    /// Hold a file reference (kind 200) under `total` msat.
    async fn hold_file(setup: &Setup, op: &str, total: u64) -> serde_json::Value {
        let body = serde_json::json!({"operation_id": op, "recipient": setup.peer.to_hex(),
            "kind": konsensus_core::kind::KIND_FILE_REF, "plaintext": "held file reference",
            "max_total_msat": total, "wait_ack_ms": 0, "deliver_when_reachable": true});
        let response = common::test_router(setup.state.clone()).oneshot(Request::builder().method("POST")
            .uri("/api/v1/messages/compose").header("authorization", common::auth_header(&setup.state))
            .header("content-type", "application/json").body(Body::from(body.to_string())).unwrap()).await.unwrap();
        json(response).await.1
    }

    #[tokio::test]
    async fn held_file_is_readmitted_within_its_caps_and_delivered_once() {
        // The contact comes back on a new connection and asks for admission
        // again. A held file pays that admission within its consented total,
        // like a held chat message, and is delivered once.
        let fx = setup(1_000, false).await;
        let op = id();
        let held = hold_file(&fx, &op, 50_000).await;
        assert_eq!(held["state"], "held", "{held}");
        let before = fx.payer.get_balance_msat().await.unwrap();
        fx.transport.online.store(true, Ordering::SeqCst);
        fx.state.peer_prices.update_kind_price(fx.peer, konsensus_core::kind::KIND_FILE_REF, 1_000, 850_000).await;
        for _ in 0..2 {
            konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        }
        let row = fx.db.get_outbox_operation(&op).await.unwrap().unwrap();
        assert!(matches!(row.state.as_str(), "paid" | "sent"), "{row:?}");
        assert_eq!(row.message_id.as_deref(), held["message_id"].as_str(), "same sealed file reference");
        assert_eq!(row.readmission_msat, 1_000);
        assert_eq!(fx.transport.proofs.load(Ordering::SeqCst), 1, "one admission");
        assert_eq!(fx.transport.messages.load(Ordering::SeqCst), 1, "delivered once");
        assert_eq!(fx.payer.get_balance_msat().await.unwrap(), before - 2_000, "admission once, file once");
    }

    #[tokio::test]
    async fn held_file_whose_caps_cannot_cover_readmission_is_abandoned_unpaid() {
        // 8,000 msat covers the file alone (1,000 + 5,000 fee ceiling) but not
        // admission plus file (12,000): refused before admission, unpaid.
        let fx = setup(1_000, false).await;
        let op = id();
        assert_eq!(hold_file(&fx, &op, 8_000).await["state"], "held");
        let before = fx.payer.get_balance_msat().await.unwrap();
        fx.transport.online.store(true, Ordering::SeqCst);
        fx.state.peer_prices.update_kind_price(fx.peer, konsensus_core::kind::KIND_FILE_REF, 1_000, 850_000).await;
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        let row = fx.db.get_outbox_operation(&op).await.unwrap().unwrap();
        assert_eq!(row.state, "abandoned", "{row:?}");
        assert!(row.last_error.as_deref().is_some_and(|e| e.starts_with("price_above_consent") && e.contains("cap")),
            "abandoned for the cap, not for being a file: {:?}", row.last_error);
        assert_eq!(row.readmission_msat, 0);
        assert_eq!(fx.transport.proofs.load(Ordering::SeqCst), 0, "no admission paid");
        assert_eq!(fx.payer.get_balance_msat().await.unwrap(), before, "nothing paid");
        assert_eq!(fx.transport.messages.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_zero_message_price_in_the_readmission_quote_never_sends_unpaid() {
        // The contact's signed re-admission quote prices the message at 0. A
        // held message is never sent without a payment, so that quote is
        // refused before its admission is paid: nothing is paid or sent, the
        // message stays held, and it is sent only once a real price is paid.
        let fx = setup(0, false).await;
        let op = id();
        assert_eq!(hold(&fx, &op, "never free", None).await["state"], "held");
        let before = fx.payer.get_balance_msat().await.unwrap();
        fx.transport.online.store(true, Ordering::SeqCst);
        fx.state.peer_prices.update_kind_price(fx.peer, 0, 1_000, 850_000).await;
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        let amounts = fx.transport.message_amounts.lock().unwrap().clone();
        assert!(amounts.is_empty(), "no envelope on the zero quote, sent: {amounts:?}");
        let row = fx.db.get_outbox_operation(&op).await.unwrap().unwrap();
        assert_eq!(row.state, "held", "{row:?}");
        assert_eq!(row.settled_msat, 0);
        assert_eq!(row.readmission_msat, 0, "no admission settled for a zero quote: {row:?}");
        assert_eq!(fx.transport.proofs.load(Ordering::SeqCst), 0, "no admission paid");
        assert_eq!(fx.payer.get_balance_msat().await.unwrap(), before, "nothing paid on the zero quote");
        // The contact keeps quoting zero across several reconnects, each a new
        // connection that asks for admission again: none of them pays it.
        for reconnect in 1..=3 {
            fx.transport.reconnect();
            konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
            let row = fx.db.get_outbox_operation(&op).await.unwrap().unwrap();
            assert_eq!(row.state, "held", "reconnect {reconnect}: {row:?}");
            assert_eq!(row.readmission_msat, 0, "reconnect {reconnect}: no admission settled");
            assert_eq!(fx.transport.proofs.load(Ordering::SeqCst), 0, "reconnect {reconnect}: no admission paid");
            assert!(fx.transport.message_amounts.lock().unwrap().is_empty(), "reconnect {reconnect}: nothing sent");
            assert_eq!(fx.payer.get_balance_msat().await.unwrap(), before, "reconnect {reconnect}: wallet untouched");
        }
        // The contact quotes a real price: the next sweep pays admission and
        // the message once each and sends the sealed message once.
        fx.transport.signed_message_msat.store(1_000, Ordering::SeqCst);
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        let amounts = fx.transport.message_amounts.lock().unwrap().clone();
        assert_eq!(amounts, vec![1_000], "sent once, paid");
        let row = fx.db.get_outbox_operation(&op).await.unwrap().unwrap();
        assert!(matches!(row.state.as_str(), "paid" | "sent"), "{row:?}");
        assert_eq!(row.settled_msat, 1_000);
        assert_eq!(row.readmission_msat, 1_000);
        assert_eq!(fx.transport.proofs.load(Ordering::SeqCst), 1, "one admission");
        assert_eq!(fx.payer.get_balance_msat().await.unwrap(), before - 2_000, "admission once, message once");
    }

    #[tokio::test]
    async fn held_chat_whose_readmission_overflows_the_direct_channel_is_routed_and_paid_once() {
        // The direct channel carries the 1,000 msat message alone, not the
        // 1,000 msat admission the contact asks again plus the message. The
        // held sweep classifies by that quote, as compose does, and pays both
        // over a routed path within the consented caps, once; it never keeps
        // refusing on the direct channel until the deadline.
        let fx = setup_full(1_000, false, "mock", None, Some(1_500)).await;
        let op = id();
        let held = hold(&fx, &op, "routed after the quote", None).await;
        assert_eq!(held["state"], "held", "{held}");
        let before = fx.payer.get_balance_msat().await.unwrap();
        fx.transport.online.store(true, Ordering::SeqCst);
        fx.state.peer_prices.update_kind_price(fx.peer, 0, 1_000, 850_000).await;
        for _ in 0..3 {
            konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        }
        let row = fx.db.get_outbox_operation(&op).await.unwrap().unwrap();
        assert!(matches!(row.state.as_str(), "paid" | "sent"), "{row:?}");
        assert_eq!(row.message_id.as_deref(), held["message_id"].as_str(), "same sealed message");
        assert_eq!(row.readmission_msat, 1_000);
        assert_eq!(fx.transport.proofs.load(Ordering::SeqCst), 1, "one admission");
        assert_eq!(fx.transport.message_amounts.lock().unwrap().clone(), vec![1_000], "delivered once, paid");
        assert_eq!(fx.payer.get_balance_msat().await.unwrap(), before - 2_000, "admission once, message once");
    }

    #[tokio::test]
    async fn held_file_readmission_is_checked_against_the_direct_channel_with_the_file_price() {
        // The contact's admission quote prices chat at 2,000 msat, but the
        // held file reference costs 1,000. Admission (1,000) plus the file fit
        // the 2,500 msat direct channel; the chat quote is not what is paid
        // and must not decide it. Delivered once, admission and file paid once.
        let fx = setup_full(2_000, false, "mock", None, Some(2_500)).await;
        let op = id();
        let held = hold_file(&fx, &op, 50_000).await;
        assert_eq!(held["state"], "held", "{held}");
        let before = fx.payer.get_balance_msat().await.unwrap();
        fx.transport.online.store(true, Ordering::SeqCst);
        fx.state.peer_prices.update_kind_price(fx.peer, konsensus_core::kind::KIND_FILE_REF, 1_000, 850_000).await;
        for _ in 0..3 {
            konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        }
        let row = fx.db.get_outbox_operation(&op).await.unwrap().unwrap();
        assert!(matches!(row.state.as_str(), "paid" | "sent"), "{row:?}");
        assert_eq!(row.message_id.as_deref(), held["message_id"].as_str(), "same sealed file reference");
        assert_eq!(row.readmission_msat, 1_000);
        assert_eq!(fx.transport.proofs.load(Ordering::SeqCst), 1, "one admission");
        assert_eq!(fx.transport.message_amounts.lock().unwrap().clone(), vec![1_000], "delivered once, paid");
        assert_eq!(fx.payer.get_balance_msat().await.unwrap(), before - 2_000, "admission once, file once");
    }

    #[tokio::test]
    async fn signed_message_price_above_the_recipient_ceiling_abandons_unpaid() {
        let fx = setup(2_000, false).await;
        let op = id();
        let held = hold(&fx, &op, "ceiling holds", Some(1_500)).await;
        assert_eq!(held["state"], "held", "{held}");
        let before = fx.payer.get_balance_msat().await.unwrap();
        // Back online: the announced price fits the ceiling, the signed one does not.
        fx.transport.online.store(true, Ordering::SeqCst);
        fx.state.peer_prices.update_kind_price(fx.peer, 0, 1_000, 850_000).await;
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        let row = fx.db.get_outbox_operation(&op).await.unwrap().unwrap();
        assert_eq!(row.state, "abandoned", "{row:?}");
        assert!(row.last_error.as_deref().is_some_and(|e| e.contains("per-message ceiling")), "{:?}", row.last_error);
        assert!(row.payment_hash.is_none());
        assert_eq!(fx.payer.get_balance_msat().await.unwrap(), before, "neither admission nor message was paid");
        assert_eq!(fx.transport.messages.load(Ordering::SeqCst), 0, "nothing was delivered");
    }
}

#[tokio::test]
async fn expired_unpaid_payloads_are_compacted_after_retention() {
    let fx = fixture(Options::default()).await;
    let op = id();
    assert_eq!(fx.compose(&op, "expire and compact", true, 50_000).await.1["state"], "held");
    sqlx::query("UPDATE outbox_operations SET held_until = 1 WHERE operation_id = ?")
        .bind(&op).execute(fx.db.pool()).await.unwrap();
    fx.sweep().await;
    let row = fx.row(&op).await.unwrap();
    assert_eq!(row.state, "expired_unpaid");
    assert!(!row.recovery_compacted, "recent terminal rows keep their evidence");
    // Past the 30-day retention the sealed draft is dropped; the id stays fenced.
    sqlx::query("UPDATE outbox_operations SET updated_at = 1 WHERE operation_id = ?")
        .bind(&op).execute(fx.db.pool()).await.unwrap();
    fx.sweep().await;
    let row = fx.row(&op).await.unwrap();
    assert_eq!(row.state, "expired_unpaid");
    assert!(row.recovery_compacted, "expired payload compacted: {row:?}");
    assert!(!String::from_utf8_lossy(&row.recovery).contains(r#""draft":{"#), "draft gone");
    let (status, _) = fx.compose(&op, "expire and compact", true, 50_000).await;
    assert_eq!(status, StatusCode::CONFLICT, "a compacted expired id cannot be revived");
    assert_eq!(fx.payments().await, 0);
}

/// Every transition a held-origin row can take while its message is unpaid
/// must leave it where the held sweep (or payment recovery) still owns it.
#[tokio::test]
async fn no_transition_strands_a_held_origin_row() {
    const OWNED: &[&str] = &["held", "paying", "paid", "sent", "acked", "abandoned", "expired_unpaid", "payment_unknown"];
    let failed = |hash: &str| serde_json::json!({"payment_hash": hash, "preimage": null, "amount_msat": 2_000,
        "status": "Failed", "direction": "Outgoing", "timestamp": 0, "memo": null, "fee_msat": null}).to_string();
    // (name, SQL that puts the row in the state the transition starts from, deadline passed?, expected end states)
    let hash = "cd".repeat(32);
    let cases: Vec<(&str, String, bool, &[&str])> = vec![
        ("claim interrupted before dispatch", "UPDATE outbox_operations SET state = 'paying' WHERE operation_id = ?1".into(), false, &["paid", "sent"]),
        ("claim interrupted, deadline passed", "UPDATE outbox_operations SET state = 'paying', held_until = 1 WHERE operation_id = ?1".into(), true, &["expired_unpaid"]),
        ("message payment definitively failed", format!(
            "UPDATE outbox_operations SET state = 'paying', payment_hash = '{hash}', recovery = CAST(json_set(json_set(json_set(\
             CAST(recovery AS TEXT), '$.dispatched', json('true')), '$.expected_msat', 2000), '$.settlement', json('{}')) AS BLOB) \
             WHERE operation_id = ?1", failed(&hash)), false, &["paid", "sent"]),
        ("stranded prepared row from an earlier build", "UPDATE outbox_operations SET state = 'prepared', last_error = 'stopped' WHERE operation_id = ?1".into(), false, &["paid", "sent"]),
        ("stranded released row from an earlier build", "UPDATE outbox_operations SET state = 'released' WHERE operation_id = ?1".into(), false, &["held", "paid", "sent"]),
    ];
    for (name, sql, late, expected) in cases {
        let fx = fixture(Options::default()).await;
        let op = id();
        let (_, held) = fx.compose(&op, "table", true, 50_000).await;
        assert_eq!(held["state"], "held", "{name}");
        sqlx::query(&sql.replace("?1", "?")).bind(&op).execute(fx.db.pool()).await.unwrap();
        sqlx::query("UPDATE outbox_operations SET version = version + 1 WHERE operation_id = ?").bind(&op).execute(fx.db.pool()).await.unwrap();
        fx.connect();
        fx.price(2_000).await;
        // A client retry of the same operation never re-seals or bypasses the hold.
        let (status, retry) = fx.compose(&op, "table", true, 50_000).await;
        assert!(status.is_success(), "{name}: {status} {retry}");
        assert_eq!(retry["message_id"], held["message_id"], "{name}: never re-sealed: {retry}");
        assert_eq!(retry["state"], "held", "{name}: a retry reads the hold: {retry}");
        assert_eq!(fx.payments().await, 0, "{name}: a retry never pays");
        for _ in 0..3 {
            fx.sweep().await;
        }
        let row = fx.row(&op).await.unwrap();
        assert!(OWNED.contains(&row.state.as_str()), "{name}: stranded in {}", row.state);
        assert!(expected.contains(&row.state.as_str()), "{name}: {} not in {expected:?}", row.state);
        if !late && row.state != "held" {
            assert_eq!(row.message_id.as_deref(), held["message_id"].as_str(), "{name}: same sealed message");
            assert_eq!(fx.payments().await, 1, "{name}: exactly one message payment");
        } else {
            assert_eq!(fx.payments().await, 0, "{name}: nothing paid");
        }
    }
}

#[tokio::test]
async fn an_inactive_direct_channel_does_not_block_a_routed_delivery() {
    let contact_key = format!("02{}", "ab".repeat(32));
    // Only the direct channel, still re-establishing: wait, nothing recorded.
    let fx = fixture(Options { channels: Some(vec![channel(&contact_key, false, 1_000_000)]), ..Default::default() }).await;
    let op = id();
    assert_eq!(fx.compose(&op, "waits for a channel", true, 50_000).await.1["state"], "held");
    fx.connect();
    fx.price(2_000).await;
    fx.sweep().await;
    assert_eq!(fx.row(&op).await.unwrap().state, "held");
    assert_eq!(fx.payments().await, 0, "no attempt without a usable channel");
    // The direct channel is down but another usable channel can route: deliver.
    let fx = fixture(Options { channels: Some(vec![
        channel(&contact_key, false, 1_000_000),
        channel(&format!("03{}", "cd".repeat(32)), true, 1_000_000),
    ]), ..Default::default() }).await;
    let op = id();
    let (_, held) = fx.compose(&op, "routed meanwhile", true, 50_000).await;
    assert_eq!(held["state"], "held");
    fx.connect();
    fx.price(2_000).await;
    fx.sweep().await;
    let row = fx.row(&op).await.unwrap();
    assert!(matches!(row.state.as_str(), "paid" | "sent"), "{row:?}");
    assert_eq!(row.message_id.as_deref(), held["message_id"].as_str());
    assert_eq!(fx.payments().await, 1);
}

#[tokio::test]
async fn a_zero_fresh_quote_is_never_sent_unpaid() {
    // A contact that announces 0 for the kind: the price table floors every
    // payable price (1,000 msat), so the message is paid at the floor. Every
    // envelope that leaves carries a settled payment of that amount.
    let fx = fixture(Options::default()).await;
    let op = id();
    let (_, held) = fx.compose(&op, "never free", true, 50_000).await;
    assert_eq!(held["state"], "held");
    fx.connect();
    fx.price(0).await;
    fx.sweep().await;
    fx.sweep().await;
    let sent = fx.sent();
    let payments = fx.wallet.list_payments(100).await.unwrap();
    assert!(sent.iter().all(|env| env.payment_proof.amount_msat >= 1_000), "no zero-proof envelope");
    for env in &sent {
        let hash = hex::encode(env.payment_proof.payment_hash);
        assert!(payments.iter().any(|p| p.payment_hash == hash && p.amount_msat == env.payment_proof.amount_msat),
            "every sent envelope has its own settled payment");
    }
    assert!(payments.len() <= 1, "paid at most once: {payments:?}");
}

#[tokio::test]
async fn a_failed_write_after_sealing_leaves_a_row_a_retry_completes() {
    // The ratchet advances when the message is sealed. The operation's row is
    // written before that, so a failed write (or a stop) after sealing never
    // leaves a sealed message this node has no record of; a retry of the same
    // request finishes the hold. Nothing is paid or sent meanwhile.
    let fx = fixture(Options::default()).await;
    for trigger in [
        "CREATE TRIGGER refuse_held_insert BEFORE INSERT ON outbox_operations WHEN NEW.state = 'held' \
         BEGIN SELECT RAISE(ABORT, 'storage full'); END",
        "CREATE TRIGGER refuse_held_update BEFORE UPDATE ON outbox_operations WHEN NEW.state = 'held' \
         BEGIN SELECT RAISE(ABORT, 'storage full'); END",
    ] {
        sqlx::query(trigger).execute(fx.db.pool()).await.unwrap();
    }
    let op = id();
    let (status, body) = fx.compose(&op, "written first", true, 50_000).await;
    assert!(!status.is_success(), "the hold could not be recorded: {status} {body}");
    let row = fx.row(&op).await.expect("a row exists for a message whose ratchet step was taken");
    assert_eq!(row.state, "prepared", "{row:?}");
    assert!(row.payment_hash.is_none() && row.settled_msat == 0, "{row:?}");
    assert_eq!(fx.payments().await, 0);
    assert!(fx.sent().is_empty());
    // The sweep never pays or sends it, even with the contact reachable.
    fx.connect();
    fx.price(2_000).await;
    fx.sweep().await;
    assert_eq!(fx.payments().await, 0, "an unsealed row is never paid");
    assert!(fx.sent().is_empty());
    fx.transport.connected.lock().unwrap().clear();
    for trigger in ["refuse_held_insert", "refuse_held_update"] {
        sqlx::query(&format!("DROP TRIGGER {trigger}")).execute(fx.db.pool()).await.unwrap();
    }
    let (status, held) = fx.compose(&op, "written first", true, 50_000).await;
    assert_eq!(status, StatusCode::OK, "{held}");
    assert_eq!(held["state"], "held", "{held}");
    assert!(!held["message_id"].as_str().unwrap_or_default().is_empty(), "{held}");
    assert_eq!(held["held_until"].as_i64(), Some(row.created_at + HELD_TTL_MS), "deadline from the first request");
    let (status, again) = fx.compose(&op, "written first", true, 50_000).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["message_id"], held["message_id"], "sealed once");
    fx.connect();
    fx.sweep().await;
    let row = fx.row(&op).await.unwrap();
    assert!(matches!(row.state.as_str(), "paid" | "sent"), "{row:?}");
    assert_eq!(row.message_id.as_deref(), held["message_id"].as_str());
    assert_eq!(fx.payments().await, 1, "exactly one payment");
}

/// Leaves `op` as a hold whose row was written but whose message was never
/// sealed: every write of a `held` row fails once, then works again.
async fn unsealed_hold(fx: &Fixture, op: &str, text: &str, max_total: u64) -> OutboxOperation {
    // Diagnostics for a rare CI failure (the row ended `held` with a message
    // id although compose reported failure): every committed update of a row
    // is logged with the time and whether the refusals were installed, and
    // markers record when compose returned and when the refusals were removed.
    for audit in [
        "CREATE TABLE IF NOT EXISTS held_audit (seq INTEGER PRIMARY KEY, at TEXT NOT NULL, event TEXT NOT NULL, \
         operation_id TEXT, old_state TEXT, new_state TEXT, new_version INTEGER, refusals INTEGER)",
        "CREATE TRIGGER IF NOT EXISTS held_audit_update AFTER UPDATE ON outbox_operations BEGIN \
         INSERT INTO held_audit (at, event, operation_id, old_state, new_state, new_version, refusals) VALUES \
         (strftime('%Y-%m-%d %H:%M:%f', 'now'), 'update', NEW.operation_id, OLD.state, NEW.state, NEW.version, \
         (SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'refuse_held_%')); END",
    ] {
        sqlx::query(audit).execute(fx.db.pool()).await.unwrap();
    }
    for trigger in [
        "CREATE TRIGGER refuse_held_insert BEFORE INSERT ON outbox_operations WHEN NEW.state = 'held' \
         BEGIN SELECT RAISE(ABORT, 'storage full'); END",
        "CREATE TRIGGER refuse_held_update BEFORE UPDATE ON outbox_operations WHEN NEW.state = 'held' \
         BEGIN SELECT RAISE(ABORT, 'storage full'); END",
    ] {
        sqlx::query(trigger).execute(fx.db.pool()).await.unwrap();
    }
    let (status, body) = fx.compose(op, text, true, max_total).await;
    audit_mark(fx, "compose_returned").await;
    assert!(!status.is_success(), "the hold could not be recorded: {status} {body}");
    // The row as the caller is told about it, read while the refusal is
    // still in force: a write that lands after the caller's error would
    // show up as a later change of this row.
    let before = fx.row(op).await.expect("the row is written before the ratchet step");
    assert_eq!(before.state, "prepared",
        "compose {status} {body}; row before the triggers are dropped: {before:?}; audit {}", audit_log(fx).await);
    assert!(before.message_id.is_none(), "compose {status} {body}; {before:?}; audit {}", audit_log(fx).await);
    for trigger in ["refuse_held_insert", "refuse_held_update"] {
        sqlx::query(&format!("DROP TRIGGER {trigger}")).execute(fx.db.pool()).await.unwrap();
    }
    audit_mark(fx, "refusals_dropped").await;
    let row = fx.row(op).await.expect("the row is written before the ratchet step");
    assert_eq!(
        (row.state.as_str(), row.version, row.updated_at),
        (before.state.as_str(), before.version, before.updated_at),
        "the row changed after compose returned {status} {body}: before {before:?}, after {row:?}; audit {}",
        audit_log(fx).await
    );
    assert_eq!(row.state, "prepared", "{row:?}");
    assert!(row.message_id.is_none() && row.payment_hash.is_none(), "{row:?}");
    row
}

async fn audit_mark(fx: &Fixture, event: &str) {
    sqlx::query("INSERT INTO held_audit (at, event, refusals) VALUES (strftime('%Y-%m-%d %H:%M:%f', 'now'), ?, \
        (SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'refuse_held_%'))")
        .bind(event).execute(fx.db.pool()).await.unwrap();
}

/// One `held_audit` row: seq, at, event, old state, new state, new version,
/// refusal triggers present.
type AuditRow = (i64, String, String, Option<String>, Option<String>, Option<i64>, i64);

/// This operation's audited updates and the markers, one line each.
async fn audit_rows(fx: &Fixture, op: &str) -> String {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT seq || ' ' || at || ' ' || event || ' ' || coalesce(old_state, '-') || '->' || \
         coalesce(new_state, '-') || ' v' || coalesce(new_version, '-') || ' refusals=' || refusals \
         FROM held_audit WHERE operation_id = ? OR operation_id IS NULL ORDER BY seq",
    ).bind(op).fetch_all(fx.db.pool()).await.unwrap();
    rows.into_iter().map(|(row,)| row).collect::<Vec<_>>().join("; ")
}

async fn audit_log(fx: &Fixture) -> String {
    let rows: Vec<AuditRow> = sqlx::query_as(
        "SELECT seq, at, event, old_state, new_state, new_version, refusals FROM held_audit ORDER BY seq",
    ).fetch_all(fx.db.pool()).await.unwrap();
    format!("{rows:?}")
}

/// A retry that only finishes an unsealed hold is not a new hold. The gates
/// a new hold passes before its row exists (the held queue, the last known
/// price) were passed when the row was written; failing them now would leave
/// a row no retry can finish and no sweep can pay or expire. The consented
/// caps still apply at delivery, and the message is paid once.
#[tokio::test]
async fn a_retry_finishes_an_unsealed_hold_after_the_queue_fills_or_the_price_rises() {
    for change in ["price_above_cap", "queue_full"] {
        let fx = fixture(Options::default()).await;
        let op = id();
        let row = unsealed_hold(&fx, &op, "finish me", 50_000).await;
        match change {
            "queue_full" => {
                for n in 0..100 {
                    let mut held = OutboxOperation::prepared(id(), fx.peer.to_hex(), 0, format!("fill {n}"));
                    held.state = "held".into();
                    held.held_until = Some(chrono::Utc::now().timestamp_millis() + HELD_TTL_MS);
                    held.accounting_pending = false;
                    held.recovery = b"{}".to_vec();
                    assert!(fx.db.insert_outbox_operation(&held).await.unwrap());
                }
                let (status, body) = fx.compose(&id(), "a new hold", true, 50_000).await;
                assert_eq!(body["code"], "held_queue_full", "{change}: a new hold is refused: {status} {body}");
            }
            _ => {
                fx.price(80_000).await;
                let (status, body) = fx.compose(&id(), "a new hold", true, 50_000).await;
                assert!(status.is_client_error(), "{change}: a new hold is refused: {status} {body}");
            }
        }
        let (status, held) = fx.compose(&op, "finish me", true, 50_000).await;
        assert_eq!(status, StatusCode::OK, "{change}: {held}");
        assert_eq!(held["state"], "held", "{change}: {held}");
        assert_eq!(held["held_until"].as_i64(), Some(row.created_at + HELD_TTL_MS), "{change}");
        assert_eq!(fx.payments().await, 0, "{change}: holding pays nothing");
        let (status, again) = fx.compose(&op, "finish me", true, 50_000).await;
        assert_eq!(status, StatusCode::OK, "{change}: {again}");
        assert_eq!(again["message_id"], held["message_id"], "{change}: sealed once");
        // Delivery re-quotes and enforces the consented caps.
        fx.connect();
        fx.price(20_000).await;
        fx.sweep().await;
        fx.sweep().await;
        let row = fx.row(&op).await.unwrap();
        assert!(matches!(row.state.as_str(), "paid" | "sent"), "{change}: {row:?}");
        assert_eq!(row.message_id.as_deref(), held["message_id"].as_str(), "{change}");
        let paid: Vec<_> = fx.wallet.list_payments(1000).await.unwrap();
        assert_eq!(paid.len(), 1, "{change}: paid exactly once: {paid:?}");
        assert_eq!(paid[0].amount_msat, 20_000, "{change}");
        let (status, _) = fx.compose(&op, "finish me", true, 50_000).await;
        assert!(status.is_success(), "{change}: a later retry resends, it does not pay");
        fx.sweep().await;
        assert_eq!(fx.payments().await, 1, "{change}: never paid twice");
    }
}

/// The session to the contact is gone between the first attempt and the
/// retry, so the hold can never be sealed. The retry ends it, terminal and
/// unpaid, instead of leaving a row that nothing finishes; later retries and
/// sweeps never pay or send it.
#[tokio::test]
async fn a_retry_ends_an_unsealed_hold_unpaid_when_the_session_is_gone() {
    let fx = fixture(Options::default()).await;
    let op = id();
    unsealed_hold(&fx, &op, "no session", 50_000).await;
    assert!(fx.state.session_manager.remove_session(&fx.peer).await);
    let (status, body) = fx.compose(&op, "no session", true, 50_000).await;
    // On failure, the audit names every write to this row, so a late writer
    // (one that updated the row while the retry was ending it) shows up.
    assert!(status.is_client_error(), "{status} {body}; audit {}", audit_rows(&fx, &op).await);
    assert_eq!(body["reason"], "held_session_lost", "{body}; audit {}", audit_rows(&fx, &op).await);
    let row = fx.row(&op).await.unwrap();
    assert_eq!(row.state, "abandoned", "{row:?}");
    assert!(row.message_id.is_none() && row.payment_hash.is_none() && row.settled_msat == 0, "{row:?}");
    let (status, body) = fx.compose(&op, "no session", true, 50_000).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "operation_abandoned", "{body}");
    fx.connect();
    fx.price(2_000).await;
    fx.sweep().await;
    assert_eq!(fx.row(&op).await.unwrap().state, "abandoned");
    assert_eq!(fx.payments().await, 0, "never paid");
    assert!(fx.sent().is_empty(), "never sent");
}

#[tokio::test]
async fn a_settlement_recovered_after_a_stop_reports_the_routing_fee_ceiling() {
    // The message payment settles, but the node stops before it sees the
    // proof. Recovery finds the settlement and sends the message; the
    // routing-fee ceiling that payment was authorized under is reported.
    let hold = Arc::new(AtomicBool::new(true));
    let routed = channel(&format!("03{}", "cd".repeat(32)), true, 1_000_000);
    let fx = fixture(Options {
        hold_settlement: Some(hold.clone()), channels: Some(vec![routed]), ..Default::default()
    }).await;
    let op = id();
    let (_, held) = fx.compose(&op, "fee ceiling survives", true, 50_000).await;
    assert_eq!(held["state"], "held", "{held}");
    fx.connect();
    fx.price(20_000).await;
    // The wallet keeps the payment by its hash, so its status can be read later.
    fx.wallet.defer_next_keysend_settlement(0).await;
    let state = fx.state.clone();
    let sweep = tokio::spawn(async move { konsensus_api::handlers::messages::reconcile_operations(&state).await });
    let started = std::time::Instant::now();
    while fx.row(&op).await.unwrap().payment_hash.is_none() {
        assert!(started.elapsed() < std::time::Duration::from_secs(10), "payment never dispatched");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    // The stop: the delivery is cut off while it waits for the proof.
    sweep.abort();
    let _ = sweep.await;
    assert_eq!(fx.row(&op).await.unwrap().state, "paying");
    hold.store(false, Ordering::SeqCst);
    fx.sweep().await;
    fx.sweep().await;
    let (_, view) = fx.view(&op).await;
    assert!(matches!(view["state"].as_str(), Some("paid" | "sent")), "{view}");
    assert_eq!(view["message_id"], held["message_id"]);
    let ceiling = fx.state.lightning.routing_fee_policy().ceiling(20_000, None);
    assert!(ceiling > 0);
    assert_eq!(view["max_routing_fee_msat"], ceiling, "{view}");
    assert_eq!(fx.payments().await, 1, "exactly one payment");
}

#[tokio::test]
async fn restart_before_the_plaintext_cache_write_restores_it_for_a_handover() {
    // The paid envelope is committed, but the node stops before the held
    // message's plaintext cache entry is written. Recovery restores it from
    // the copy kept with the hold, so the message stays readable here and a
    // recipient's session-handover deferral can be re-encrypted and resent
    // under the same payment.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.db");
    let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
    let (peer, sessions) = contact(true).await;
    let fx = fixture_on(db, Options { plaintext_cache: true, ..Default::default() }, peer, sessions).await;
    let op = id();
    let (_, held) = fx.compose(&op, "cached for later", true, 50_000).await;
    assert_eq!(held["state"], "held");
    fx.connect();
    fx.price(2_000).await;
    fx.sweep().await;
    let row = fx.row(&op).await.unwrap();
    assert!(matches!(row.state.as_str(), "paid" | "sent"), "{row:?}");
    let first = row.message_id.clone().unwrap();
    assert_eq!(fx.payments().await, 1);
    // The stop: the paid commit landed, the cache write did not.
    sqlx::query("UPDATE messages SET plaintext_enc = NULL WHERE id = ?").bind(&first).execute(fx.db.pool()).await.unwrap();
    let sessions = fx.state.session_manager.clone();
    drop(fx);
    let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
    let fx = fixture_on(db, Options { plaintext_cache: true, prior_admission: false, ..Default::default() }, peer, sessions).await;
    fx.connect();
    fx.sweep().await;
    let (status, body) = fx.call("GET", &format!("/api/v1/messages/{first}/plaintext"), None).await;
    assert_eq!(status, StatusCode::OK, "cache restored: {body}");
    assert!(body.to_string().contains("cached for later"), "{body}");
    // Restoring is idempotent.
    fx.sweep().await;
    assert_eq!(fx.call("GET", &format!("/api/v1/messages/{first}/plaintext"), None).await.0, StatusCode::OK);
    // The recipient defers the paid message for a session handover.
    let sender = *fx.state.identity.node_id();
    let first_id = konsensus_core::MessageId::from_hex(&first).unwrap();
    assert!(fx.db.reject_pending(&first_id, &fx.peer, &sender, "session_handover: session recovering", false).await.unwrap());
    for _ in 0..3 {
        fx.sweep().await;
    }
    let row = fx.row(&op).await.unwrap();
    let second = row.message_id.clone().unwrap();
    assert_ne!(second, first, "re-encrypted for the new session: {row:?}");
    assert!(matches!(row.state.as_str(), "paid" | "sent"), "{row:?}");
    let resent: Vec<_> = fx.sent().into_iter().filter(|env| env.id.to_hex() == second).collect();
    assert!(!resent.is_empty(), "the re-encrypted envelope left");
    assert_eq!(hex::encode(resent[0].payment_proof.payment_hash), row.payment_hash.clone().unwrap(), "same payment");
    assert_eq!(fx.payments().await, 0, "nothing paid again after the restart");
}

#[tokio::test]
async fn a_recorded_payment_hash_without_the_dispatched_flag_is_never_paid_twice() {
    // A held message's payment went out and its hash was recorded, but the
    // row was left `prepared` without the dispatched flag (a stop, or a row
    // from an older build). The hash is payment evidence: the wallet is asked
    // before anything goes back on hold. While the payment is in flight the
    // row is kept for payment recovery; once it settles the sealed message is
    // sent with that same payment. It is never paid a second time.
    let hold = Arc::new(AtomicBool::new(true));
    let routed = channel(&format!("03{}", "cd".repeat(32)), true, 1_000_000);
    let fx = fixture(Options {
        hold_settlement: Some(hold.clone()), channels: Some(vec![routed]), ..Default::default()
    }).await;
    let op = id();
    let (_, held) = fx.compose(&op, "paid once", true, 50_000).await;
    assert_eq!(held["state"], "held", "{held}");
    fx.connect();
    fx.price(2_000).await;
    let before = fx.wallet.get_balance_msat().await.unwrap();
    fx.wallet.defer_next_keysend_settlement(0).await;
    let state = fx.state.clone();
    let sweep = tokio::spawn(async move { konsensus_api::handlers::messages::reconcile_operations(&state).await });
    let started = std::time::Instant::now();
    while fx.row(&op).await.unwrap().payment_hash.is_none() {
        assert!(started.elapsed() < std::time::Duration::from_secs(10), "payment never dispatched");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    sweep.abort();
    let _ = sweep.await;
    assert_eq!(fx.payments().await, 1);
    let paid = before - fx.wallet.get_balance_msat().await.unwrap();
    assert!(paid >= 2_000, "the first payment left the wallet: {paid}");
    // The row as an older build could leave it: `prepared`, the hash kept, no
    // dispatched flag.
    sqlx::query("UPDATE outbox_operations SET state = 'prepared', last_error = 'stopped', version = version + 1, \
                 recovery = CAST(json_set(CAST(recovery AS TEXT), '$.dispatched', json('false')) AS BLOB) WHERE operation_id = ?")
        .bind(&op).execute(fx.db.pool()).await.unwrap();
    let hash = fx.row(&op).await.unwrap().payment_hash.unwrap();
    // In flight: a retry and the sweep keep it for recovery, unpaid again.
    let (status, retry) = fx.compose(&op, "paid once", true, 50_000).await;
    assert_ne!(retry["state"], "held", "never back on hold with a payment in flight: {status} {retry}");
    for _ in 0..2 {
        fx.sweep().await;
    }
    let row = fx.row(&op).await.unwrap();
    assert_eq!(row.state, "payment_unknown", "{row:?}");
    assert_eq!(row.payment_hash.as_deref(), Some(hash.as_str()), "the evidence is kept");
    assert_eq!(fx.payments().await, 1, "in flight: never paid again");
    // Settled: recovery sends the sealed message with that payment.
    hold.store(false, Ordering::SeqCst);
    for _ in 0..3 {
        fx.sweep().await;
    }
    let row = fx.row(&op).await.unwrap();
    assert!(matches!(row.state.as_str(), "paid" | "sent"), "{row:?}");
    assert_eq!(row.message_id.as_deref(), held["message_id"].as_str(), "same sealed message");
    assert_eq!(row.payment_hash.as_deref(), Some(hash.as_str()), "the same payment");
    assert_eq!(fx.payments().await, 1, "exactly one payment");
    assert_eq!(before - fx.wallet.get_balance_msat().await.unwrap(), paid, "the wallet paid once");
    let sent = fx.sent();
    assert!(!sent.is_empty() && sent.iter().all(|env| hex::encode(env.payment_proof.payment_hash) == hash),
        "only the one payment's proof leaves");
}
