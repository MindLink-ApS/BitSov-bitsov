//! A paid send is priced by its recipient, never by this node's own tariff.
//!
//! A payment below the recipient's price is refused by the recipient's gate,
//! and a keysend settles before that gate runs: the money would be lost. With
//! no fresh price from the recipient, compose asks it (`PriceQuery`) and pays
//! its answer; with no answer it refuses `409 peer_price_unknown`, paying
//! nothing.
mod common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use axum::{body::Body, http::Request};
use konsensus_api::state::AppState;
use konsensus_core::traits::lightning::*;
use konsensus_core::NodeId;
use konsensus_message::wire::Frame;
use tower::ServiceExt;

/// The recipient's chat price; this node's own (`StubPricing`) is 10 msat,
/// paid as the 1,000 msat invoice minimum.
const PEER_PRICE_MSAT: u64 = 2_001;
/// `StubChain`'s tip.
const TIP: u64 = 850_000;

/// Records the principal of every keysend; counts every money call.
#[derive(Default)]
struct Wallet {
    inner: common::CountingLightning,
    keysent_msat: AtomicU64,
    /// A keysend to this Lightning key ends this way instead of settling.
    outcome_to: std::sync::Mutex<Option<(String, Outcome)>>,
}

/// How a keysend to the chosen key ends.
#[derive(Clone, Copy)]
enum Outcome {
    /// Dispatched, then reported failed: nothing moved (`refused`).
    Failed,
    /// The backend gives no answer that proves either way (`unknown`).
    Unresolved,
    /// Settled, but no preimage came back (`settled`, no proof).
    NoPreimage,
}

#[async_trait]
impl LightningProvider for Wallet {
    async fn pay_invoice_with_fee_limit(&self, invoice: &str, cap: u64) -> Result<PaymentDetails, LightningError> {
        self.inner.pay_invoice_with_fee_limit(invoice, cap).await
    }
    async fn money_ready(&self) -> bool {
        true
    }
    async fn is_available(&self) -> bool {
        true
    }
    async fn create_invoice(&self, amount: u64, description: &str, expiry: u32) -> Result<Invoice, LightningError> {
        self.inner.create_invoice(amount, description, expiry).await
    }
    async fn pay_invoice(&self, invoice: &str) -> Result<PaymentDetails, LightningError> {
        self.inner.pay_invoice(invoice).await
    }
    async fn get_payment_status(&self, hash: &str) -> Result<PaymentDetails, LightningError> {
        self.inner.get_payment_status(hash).await
    }
    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        self.inner.get_balance_msat().await
    }
    async fn keysend_with_fee_limit(&self, dest: &str, amount: u64, memo: Option<&str>, cap: u64) -> Result<PaymentDetails, LightningError> {
        let outcome = self.outcome_to.lock().unwrap().clone().filter(|(key, _)| key == dest).map(|(_, o)| o);
        if let Some(Outcome::Unresolved) = outcome {
            return Err(LightningError::PaymentFailed("connection reset reading the payment result".into()));
        }
        let mut details = self.inner.keysend_with_fee_limit(dest, amount, memo, cap).await?;
        match outcome {
            Some(Outcome::Failed) => {
                details.status = PaymentStatus::Failed;
                details.preimage = None;
            }
            Some(Outcome::NoPreimage) => {
                self.keysent_msat.fetch_add(amount, Ordering::SeqCst);
                details.preimage = None;
            }
            _ => {
                self.keysent_msat.fetch_add(amount, Ordering::SeqCst);
            }
        }
        Ok(details)
    }
}

/// A contact with an open session and a verified Lightning key, whose price
/// table this node does not hold.
async fn contact() -> (Arc<AppState>, Arc<common::ConnectedStubTransport>, Arc<Wallet>, NodeId) {
    let wallet = Arc::new(Wallet::default());
    let base = common::test_state_with_lightning(wallet.clone());
    let peer = common::setup_e2ee_session(&base.session_manager).await;
    let stub = Arc::new(common::ConnectedStubTransport::new(vec![peer], base.invoice_requests.clone()));
    let state = Arc::new(AppState { transport: stub.clone(), ..(*base).clone() });
    state.peer_ln_pubkeys.lock().await.insert(peer, konsensus_api::state::PeerLightningKey::Verified("02aaaa".repeat(5)));
    assert!(state.peer_prices.get_peer_entry(&peer).await.is_none());
    (state, stub, wallet, peer)
}

async fn compose(state: &Arc<AppState>, peer: &NodeId) -> (u16, serde_json::Value) {
    compose_kind(state, peer, 1).await
}

async fn compose_kind(state: &Arc<AppState>, peer: &NodeId, kind: u16) -> (u16, serde_json::Value) {
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/messages/compose")
        .header("authorization", common::auth_header(state))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "recipient": peer.to_hex(), "kind": kind, "plaintext": "priced by the recipient", "wait_ack_ms": 0,
            })
            .to_string(),
        ))
        .unwrap();
    let response = common::test_router(state.clone()).oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 65_536).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn price_queries(stub: &common::ConnectedStubTransport) -> usize {
    stub.raw_frames
        .lock()
        .unwrap()
        .iter()
        .filter(|f| matches!(Frame::from_bytes(f), Ok(Frame::PriceQuery { kind: 1 })))
        .count()
}

#[tokio::test]
async fn no_price_from_the_recipient_pays_nothing() {
    let (state, stub, wallet, peer) = contact().await;
    let (status, body) = compose(&state, &peer).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["reason"], "peer_price_unknown", "{body}");
    assert_eq!(price_queries(&stub), 1, "the recipient was asked once");
    assert_eq!(wallet.inner.money(), 0, "no payment was dispatched");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), 0);
    assert_eq!(wallet.inner.invoices(), 0);
    assert!(stub.sent_envelopes.lock().unwrap().is_empty(), "nothing was sent");
}

/// A capped chat to a contact that answers no price query (it has not
/// admitted this link): never a keysend to its verified key, and never an
/// invoice for an amount this node chose. Only its admission quote is asked.
#[tokio::test]
async fn a_capped_chat_with_no_price_answer_never_keysends() {
    let (state, stub, wallet, peer) = contact().await;
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/messages/compose")
        .header("authorization", common::auth_header(&state))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "recipient": peer.to_hex(), "kind": 0, "plaintext": "priced by the recipient",
                "wait_ack_ms": 0, "max_total_msat": 10_000, "max_routing_fee_msat": 0,
            })
            .to_string(),
        ))
        .unwrap();
    let response = common::test_router(state.clone()).oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 65_536).await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_ne!(status, 200, "a stub that answers no quote cannot be paid: {body}");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), 0, "no keysend: {body}");
    let invoices: Vec<String> = stub.raw_frames.lock().unwrap().iter().filter_map(|f| match Frame::from_bytes(f) {
        Ok(Frame::RequestInvoice { purpose, .. }) => Some(purpose),
        _ => None,
    }).collect();
    assert!(invoices.iter().all(|p| p.starts_with("konsensus:admission")), "only an admission quote was asked: {invoices:?}");
    assert_eq!(wallet.inner.money(), 0, "nothing was paid: {body}");
}

#[tokio::test]
async fn the_recipients_answer_is_the_price_paid() {
    let (state, stub, wallet, peer) = contact().await;
    // The recipient answers the query with its own price, as a node does.
    let (prices, answering) = (state.peer_prices.clone(), stub.clone());
    tokio::spawn(async move {
        while price_queries(&answering) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        prices.update_kind_price(peer, 1, PEER_PRICE_MSAT, TIP).await;
    });
    let (status, body) = compose(&state, &peer).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(price_queries(&stub), 1);
    assert_eq!(wallet.inner.money(), 1, "one payment");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), PEER_PRICE_MSAT, "the recipient's price, not this node's");
}

#[tokio::test]
async fn a_fresh_price_table_is_paid_without_asking() {
    let (state, stub, wallet, peer) = contact().await;
    // As a node publishes it: long-form under its own key.
    state
        .peer_prices
        .update(peer, std::collections::HashMap::from([
            ("communication".to_string(), 1_500),
            ("kind:1".to_string(), PEER_PRICE_MSAT),
        ]), TIP, 0, 0.0)
        .await;
    let (status, body) = compose(&state, &peer).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(price_queries(&stub), 0, "a fresh table needs no query");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), PEER_PRICE_MSAT, "its own key, never the category");
}

/// Long-form's tariff at an older contact, above its chat price.
const OLD_CONTACT_LONGFORM_MSAT: u64 = 3_001;

/// A fresh table as an older contact publishes it: categories only, no key
/// for long-form or a call offer, which have tariffs of their own.
async fn categories_only(state: &AppState, peer: NodeId) {
    state
        .peer_prices
        .update(peer, std::collections::HashMap::from([
            ("communication".to_string(), PEER_PRICE_MSAT),
            ("realtime_signaling".to_string(), 50),
        ]), TIP, 0, 0.0)
        .await;
}

fn queries_for(stub: &common::ConnectedStubTransport, kind: u16) -> usize {
    stub.raw_frames
        .lock()
        .unwrap()
        .iter()
        .filter(|f| matches!(Frame::from_bytes(f), Ok(Frame::PriceQuery { kind: k }) if k == kind))
        .count()
}

/// Paying the chat price for long-form to such a contact is paid and then
/// refused by its gate when long-form costs more (money lost per send); it
/// is asked for long-form's own price instead, and paid that.
#[tokio::test]
async fn longform_to_a_categories_only_contact_is_paid_its_own_tariff() {
    let (state, stub, wallet, peer) = contact().await;
    categories_only(&state, peer).await;
    let (prices, answering) = (state.peer_prices.clone(), stub.clone());
    tokio::spawn(async move {
        while price_queries(&answering) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        prices.update_kind_price(peer, 1, OLD_CONTACT_LONGFORM_MSAT, TIP).await;
    });
    let (status, body) = compose(&state, &peer).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(price_queries(&stub), 1, "asked for long-form's own price");
    assert_eq!(wallet.inner.money(), 1, "one payment");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), OLD_CONTACT_LONGFORM_MSAT, "never the chat price");
    assert_eq!(body["amount_msat"], OLD_CONTACT_LONGFORM_MSAT, "{body}");
    assert_eq!(stub.sent_envelopes.lock().unwrap().len(), 1, "sent once");
}

#[tokio::test]
async fn longform_to_a_categories_only_contact_that_does_not_answer_pays_nothing() {
    let (state, stub, wallet, peer) = contact().await;
    categories_only(&state, peer).await;
    let (status, body) = compose(&state, &peer).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["reason"], "peer_price_unknown", "{body}");
    assert_eq!(price_queries(&stub), 1, "asked once");
    assert_eq!(wallet.inner.money(), 0, "nothing was paid");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), 0);
    assert_eq!(wallet.inner.invoices(), 0);
    assert!(stub.sent_envelopes.lock().unwrap().is_empty(), "nothing was sent");
}

#[tokio::test]
async fn a_call_offer_to_a_categories_only_contact_is_never_priced_at_the_realtime_rate() {
    let (state, stub, wallet, peer) = contact().await;
    categories_only(&state, peer).await;
    let offer = serde_json::json!({"v": 1, "call_id": "0123456789abcdef0123456789abcdef", "media": "audio", "sdp": "v=0 offer"});
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/messages/compose")
        .header("authorization", common::auth_header(&state))
        .header("content-type", "application/json")
        .body(Body::from(serde_json::json!({
            "recipient": peer.to_hex(), "kind": konsensus_core::kind::KIND_CALL_INVITE,
            "plaintext": offer.to_string(), "wait_ack_ms": 0, "max_total_msat": 20_000,
        }).to_string()))
        .unwrap();
    let response = common::test_router(state.clone()).oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 65_536).await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_ne!(status, 200, "{body}");
    assert_eq!(queries_for(&stub, konsensus_core::kind::KIND_CALL_INVITE), 1, "asked for the call offer's own price: {body}");
    assert_eq!(wallet.inner.money(), 0, "nothing was paid: {body}");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), 0);
    assert!(stub.sent_envelopes.lock().unwrap().is_empty(), "nothing was sent");
}

/// Only the shared lookup (`PeerPriceEntry::get_price_for_kind`) reads a
/// contact's table: no send path takes a category's price itself.
#[test]
fn no_send_path_reads_a_contacts_category_price_directly() {
    // This node's own table is built in these two (never a contact's).
    let own_table = ["konsensus-api/src/handlers/pricing.rs", "konsensus-node/src/session_handler.rs"];
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut found = Vec::new();
    let mut dirs = vec![crates.join("konsensus-api/src"), crates.join("konsensus-node/src")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n != "tests") {
                    dirs.push(path);
                }
                continue;
            }
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let name = path.strip_prefix(crates).unwrap().to_string_lossy().replace('\\', "/");
            let text = std::fs::read_to_string(&path).unwrap();
            for (n, line) in text.lines().enumerate() {
                let reads = line.contains(".prices.get(") || line.contains(".prices[") || line.contains("category_to_string(");
                if reads && !own_table.contains(&name.as_str()) {
                    found.push(format!("{name}:{}: {}", n + 1, line.trim()));
                }
            }
        }
    }
    assert!(found.is_empty(), "a contact's price must come from the shared lookup: {found:#?}");
}

/// A recipient whose tariff for everything is [`PEER_PRICE_MSAT`].
struct RecipientTariff;

#[async_trait]
impl konsensus_core::traits::pricing::PricingEngine for RecipientTariff {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    async fn get_price_msat(&self, _kind: u16) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        Ok(PEER_PRICE_MSAT)
    }
    async fn get_category_price_msat(
        &self,
        _category: konsensus_core::kind::KindCategory,
    ) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        Ok(PEER_PRICE_MSAT)
    }
}

#[tokio::test]
async fn a_contact_answering_above_our_own_price_is_paid_its_price() {
    let wallet = Arc::new(Wallet::default());
    let base = common::test_state_with_lightning(wallet.clone());
    let peer = common::setup_e2ee_session(&base.session_manager).await;
    // The connected contact answers the query itself, with its own tariff
    // (2,001 msat, above this node's 1,000 msat payable minimum).
    let stub = Arc::new(
        common::ConnectedStubTransport::new(vec![peer], base.invoice_requests.clone()).with_price_answers(
            common::PriceAnswers {
                cache: base.peer_prices.clone(),
                pricing: Arc::new(RecipientTariff),
                chain: base.chain.clone(),
            },
        ),
    );
    let state = Arc::new(AppState { transport: stub.clone(), ..(*base).clone() });
    state.peer_ln_pubkeys.lock().await.insert(peer, konsensus_api::state::PeerLightningKey::Verified("02aaaa".repeat(5)));
    let (status, body) = compose(&state, &peer).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(price_queries(&stub), 1, "asked once");
    assert_eq!(wallet.inner.money(), 1, "one payment");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), PEER_PRICE_MSAT, "the contact's price, not this node's");
    assert_eq!(body["amount_msat"], PEER_PRICE_MSAT, "{body}");
}

/// This node's tariff (10 msat), whose lookup lets the stranger's session
/// open: the handshake completes while the send is being priced.
struct SessionOpensWhilePricing {
    sessions: Arc<konsensus_crypto::SessionManager>,
    opened: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl konsensus_core::traits::pricing::PricingEngine for SessionOpensWhilePricing {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    async fn get_price_msat(&self, _kind: u16) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        if !self.opened.swap(true, Ordering::SeqCst) {
            common::setup_e2ee_session(&self.sessions).await;
        }
        Ok(10)
    }
    async fn get_category_price_msat(
        &self,
        _category: konsensus_core::kind::KindCategory,
    ) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        Ok(10)
    }
}

#[tokio::test]
async fn a_session_opening_while_a_first_contact_is_priced_pays_nothing() {
    let wallet = Arc::new(Wallet::default());
    let base = common::test_state_with_lightning(wallet.clone());
    // The stranger's id, without a session here yet.
    let peer = common::setup_e2ee_session(&konsensus_crypto::SessionManager::new(Arc::new(common::test_identity()))).await;
    assert!(!base.session_manager.has_session(&peer).await);
    let stub = Arc::new(common::ConnectedStubTransport::new(vec![peer], base.invoice_requests.clone()));
    let pricing = Arc::new(SessionOpensWhilePricing { sessions: base.session_manager.clone(), opened: Default::default() });
    let state = Arc::new(AppState { transport: stub.clone(), pricing, ..(*base).clone() });
    state.peer_ln_pubkeys.lock().await.insert(peer, konsensus_api::state::PeerLightningKey::Verified("02aaaa".repeat(5)));
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/messages/compose")
        .header("authorization", common::auth_header(&state))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "recipient": peer.to_hex(), "kind": 1, "plaintext": "priced as a stranger",
                "wait_ack_ms": 0, "max_total_msat": 100_000,
            })
            .to_string(),
        ))
        .unwrap();
    let response = common::test_router(state.clone()).oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 65_536).await.unwrap()).unwrap();
    assert!(state.session_manager.has_session(&peer).await, "the session opened during pricing");
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["reason"], "peer_price_unknown", "{body}");
    assert!(body["error"].as_str().unwrap().contains("connected while"), "the placeholder guard refused it: {body}");
    assert_eq!(price_queries(&stub), 0, "priced as a first contact, not asked");
    assert_eq!(wallet.inner.money(), 0, "the placeholder was not paid");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), 0);
    assert!(stub.sent_envelopes.lock().unwrap().is_empty());
}

/// A recipient whose long-form tariff differs from its chat tariff, both in
/// the communication category.
const LONGFORM_MSAT: u64 = 9_000;
const CHAT_MSAT: u64 = 2_001;
struct PerKindTariff;

#[async_trait]
impl konsensus_core::traits::pricing::PricingEngine for PerKindTariff {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    async fn get_price_msat(&self, kind: u16) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        Ok(if kind == konsensus_core::kind::KIND_LONGFORM { LONGFORM_MSAT } else { CHAT_MSAT })
    }
    async fn get_category_price_msat(
        &self,
        _category: konsensus_core::kind::KindCategory,
    ) -> Result<u64, konsensus_core::traits::pricing::PricingError> {
        Ok(CHAT_MSAT)
    }
}

/// Each send pays exactly its own kind's tariff, whichever kind is asked
/// first: an answer for one kind never prices a sibling in its category.
async fn consecutive_kinds_pay_their_own_tariffs(first: (u16, u64), second: (u16, u64)) {
    let wallet = Arc::new(Wallet::default());
    let base = common::test_state_with_lightning(wallet.clone());
    let peer = common::setup_e2ee_session(&base.session_manager).await;
    let stub = Arc::new(
        common::ConnectedStubTransport::new(vec![peer], base.invoice_requests.clone()).with_price_answers(
            common::PriceAnswers { cache: base.peer_prices.clone(), pricing: Arc::new(PerKindTariff), chain: base.chain.clone() },
        ),
    );
    let state = Arc::new(AppState { transport: stub.clone(), ..(*base).clone() });
    state.peer_ln_pubkeys.lock().await.insert(peer, konsensus_api::state::PeerLightningKey::Verified("02aaaa".repeat(5)));
    let mut paid = 0;
    for (kind, tariff) in [first, second] {
        let (status, body) = compose_kind(&state, &peer, kind).await;
        assert_eq!(status, 200, "kind {kind}: {body}");
        assert_eq!(body["amount_msat"], tariff, "kind {kind}: {body}");
        paid += tariff;
        assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), paid, "kind {kind} paid its own tariff");
    }
    assert_eq!(wallet.inner.money(), 2, "one payment each");
}

#[tokio::test]
async fn longform_then_chat_each_pay_their_own_tariff() {
    use konsensus_core::kind::{KIND_CHAT, KIND_LONGFORM};
    consecutive_kinds_pay_their_own_tariffs((KIND_LONGFORM, LONGFORM_MSAT), (KIND_CHAT, CHAT_MSAT)).await;
}

#[tokio::test]
async fn chat_then_longform_each_pay_their_own_tariff() {
    use konsensus_core::kind::{KIND_CHAT, KIND_LONGFORM};
    consecutive_kinds_pay_their_own_tariffs((KIND_CHAT, CHAT_MSAT), (KIND_LONGFORM, LONGFORM_MSAT)).await;
}

// Files and calendar items go only over an existing session, and are priced
// by their recipient the same way.

async fn call(state: &Arc<AppState>, method: &str, uri: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", common::auth_header(state))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = common::test_router(state.clone()).oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 65_536).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
}

/// The recipient answers its first query for `kind` with `PEER_PRICE_MSAT`.
fn answer(state: &Arc<AppState>, stub: &Arc<common::ConnectedStubTransport>, peer: NodeId, kind: u16) {
    let (prices, answering) = (state.peer_prices.clone(), stub.clone());
    tokio::spawn(async move {
        while queries_for(&answering, kind) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        prices.update_kind_price(peer, kind, PEER_PRICE_MSAT, TIP).await;
    });
}

async fn stored_file(state: &Arc<AppState>) -> String {
    let (status, file) = call(
        state,
        "POST",
        "/api/v1/files",
        serde_json::json!({"filename": "hi.txt", "mime_type": "text/plain", "data_b64": "aGk="}),
    )
    .await;
    assert_eq!(status, 200, "{file}");
    file["file_id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn a_file_pays_the_recipients_price() {
    let (state, stub, wallet, peer) = contact().await;
    let id = stored_file(&state).await;
    answer(&state, &stub, peer, konsensus_core::kind::KIND_FILE_REF);
    let (status, body) =
        call(&state, "POST", &format!("/api/v1/files/{id}/send"), serde_json::json!({"recipient": peer.to_hex()})).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(wallet.inner.money(), 1, "one payment");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), PEER_PRICE_MSAT, "the recipient's price, not this node's");
}

#[tokio::test]
async fn a_file_to_a_silent_recipient_pays_nothing() {
    let (state, stub, wallet, peer) = contact().await;
    let id = stored_file(&state).await;
    let (status, body) =
        call(&state, "POST", &format!("/api/v1/files/{id}/send"), serde_json::json!({"recipient": peer.to_hex()})).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["reason"], "peer_price_unknown", "{body}");
    assert!(queries_for(&stub, konsensus_core::kind::KIND_FILE_REF) >= 1, "the recipient was asked");
    assert_eq!(wallet.inner.money(), 0);
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), 0);
    assert!(stub.sent_envelopes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_rsvp_pays_the_organizers_price() {
    let (state, stub, wallet, organizer) = contact().await;
    answer(&state, &stub, organizer, konsensus_core::kind::KIND_RSVP);
    let (status, body) = call(
        &state,
        "POST",
        "/api/v1/calendar/events/evt-1/rsvp",
        serde_json::json!({"response": "accepted", "organizer": organizer.to_hex()}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), PEER_PRICE_MSAT);
}

#[tokio::test]
async fn an_rsvp_to_a_silent_organizer_pays_nothing() {
    let (state, stub, wallet, organizer) = contact().await;
    let (status, body) = call(
        &state,
        "POST",
        "/api/v1/calendar/events/evt-1/rsvp",
        serde_json::json!({"response": "accepted", "organizer": organizer.to_hex()}),
    )
    .await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["reason"], "peer_price_unknown", "{body}");
    assert_eq!(wallet.inner.money(), 0);
    assert!(stub.sent_envelopes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_invite_pays_the_attendees_price() {
    let (state, stub, wallet, peer) = contact().await;
    answer(&state, &stub, peer, konsensus_core::kind::KIND_CALENDAR_EVENT);
    let (status, body) = call(
        &state,
        "POST",
        "/api/v1/calendar/events",
        serde_json::json!({
            "title": "Standup", "start": 1_700_000_000_000u64, "end": 1_700_003_600_000u64,
            "tz": "UTC", "attendees": [peer.to_hex()],
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["failed_for"], serde_json::json!([]), "{body}");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), PEER_PRICE_MSAT);
}

/// A silent attendee fails alone: no payment, no envelope, and the event is
/// still created.
#[tokio::test]
async fn an_invite_to_a_silent_attendee_fails_that_attendee_unpaid() {
    let (state, stub, wallet, peer) = contact().await;
    let (status, body) = call(
        &state,
        "POST",
        "/api/v1/calendar/events",
        serde_json::json!({
            "title": "Standup", "start": 1_700_000_000_000u64, "end": 1_700_003_600_000u64,
            "tz": "UTC", "attendees": [peer.to_hex()],
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["failed_for"], serde_json::json!([peer.to_hex()]), "{body}");
    assert_eq!(body["amount_msat"], 0, "{body}");
    assert_eq!(wallet.inner.money(), 0);
    assert!(stub.sent_envelopes.lock().unwrap().is_empty());
}

/// Three attendees, the middle one offline with no price held. An invite and
/// then an update each pay the two reachable attendees their own price
/// (2,001, not this node's), list the middle one in `failed_for` unpaid, and
/// return 200 with both receipts: never an error after a payment, which a
/// retry would pay again.
#[tokio::test]
async fn an_offline_attendee_fails_alone_in_an_invite_and_an_update() {
    let wallet = Arc::new(Wallet::default());
    let base = common::test_state_with_lightning(wallet.clone());
    let mut attendees = Vec::new();
    for n in 0..3 {
        let identity = konsensus_core::NodeIdentity::from_mnemonic(
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
            &format!("attendee-{n}"),
        )
        .unwrap();
        let peer = *identity.node_id();
        let peer_sm = konsensus_crypto::SessionManager::new(Arc::new(identity));
        base.session_manager.initiate_session(&peer, &peer_sm.prekey_bundle().await).await.unwrap();
        base.peer_ln_pubkeys
            .lock()
            .await
            .insert(peer, konsensus_api::state::PeerLightningKey::Verified("02aaaa".repeat(5)));
        attendees.push(peer);
    }
    let (first, offline, last) = (attendees[0], attendees[1], attendees[2]);
    let stub = Arc::new(common::ConnectedStubTransport::new(vec![first, last], base.invoice_requests.clone()));
    let state = Arc::new(AppState { transport: stub.clone(), ..(*base).clone() });
    let hex: Vec<String> = attendees.iter().map(NodeId::to_hex).collect();

    let invite_kind = konsensus_core::kind::KIND_CALENDAR_EVENT;
    let update_kind = konsensus_core::kind::KIND_CALENDAR_UPDATE;
    for peer in [first, last] {
        for kind in [invite_kind, update_kind] {
            state.peer_prices.update_kind_price(peer, kind, PEER_PRICE_MSAT, TIP).await;
        }
    }

    let (status, invite) = call(
        &state,
        "POST",
        "/api/v1/calendar/events",
        serde_json::json!({
            "title": "Standup", "start": 1_700_000_000_000u64, "end": 1_700_003_600_000u64,
            "tz": "UTC", "attendees": hex,
        }),
    )
    .await;
    assert_eq!(status, 200, "{invite}");
    assert_eq!(invite["delivered_to"], serde_json::json!([first.to_hex(), last.to_hex()]), "{invite}");
    assert_eq!(invite["failed_for"], serde_json::json!([offline.to_hex()]), "{invite}");
    assert_eq!(wallet.inner.money(), 2, "exactly two payments");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), 2 * PEER_PRICE_MSAT, "each at the attendee's price");

    let id = invite["event_id"].as_str().unwrap();
    let (status, update) =
        call(&state, "PUT", &format!("/api/v1/calendar/events/{id}"), serde_json::json!({"title": "Moved"})).await;
    assert_eq!(status, 200, "{update}");
    assert_eq!(update["delivered_to"], serde_json::json!([first.to_hex(), last.to_hex()]), "{update}");
    assert_eq!(update["failed_for"], serde_json::json!([offline.to_hex()]), "{update}");
    assert_eq!(wallet.inner.money(), 4, "exactly two more payments");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), 4 * PEER_PRICE_MSAT);
}

/// Three attendees with sessions, verified keys and fresh calendar prices.
async fn paid_trio() -> (Arc<AppState>, Arc<common::ConnectedStubTransport>, Arc<Wallet>, [NodeId; 3]) {
    let wallet = Arc::new(Wallet::default());
    let base = common::test_state_with_lightning(wallet.clone());
    let mut attendees = Vec::new();
    for n in 0..3 {
        let identity = konsensus_core::NodeIdentity::from_mnemonic(
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
            &format!("paid-attendee-{n}"),
        )
        .unwrap();
        let peer = *identity.node_id();
        let peer_sm = konsensus_crypto::SessionManager::new(Arc::new(identity));
        base.session_manager.initiate_session(&peer, &peer_sm.prekey_bundle().await).await.unwrap();
        let key = format!("02{}", format!("{:02x}", 0xa0 + n).repeat(32));
        base.peer_ln_pubkeys.lock().await.insert(peer, konsensus_api::state::PeerLightningKey::Verified(key));
        attendees.push(peer);
    }
    let stub = Arc::new(common::ConnectedStubTransport::new(attendees.clone(), base.invoice_requests.clone()));
    let state = Arc::new(AppState { transport: stub.clone(), ..(*base).clone() });
    for peer in &attendees {
        for kind in [konsensus_core::kind::KIND_CALENDAR_EVENT, konsensus_core::kind::KIND_CALENDAR_UPDATE] {
            state.peer_prices.update_kind_price(*peer, kind, PEER_PRICE_MSAT, TIP).await;
        }
    }
    (state, stub, wallet, [attendees[0], attendees[1], attendees[2]])
}

/// The middle attendee's keysend ends with `outcome` from now on.
fn middle_ends(wallet: &Wallet, outcome: Outcome) {
    *wallet.outcome_to.lock().unwrap() = Some((format!("02{}", "a1".repeat(32)), outcome));
}

async fn invite_trio(state: &Arc<AppState>, attendees: &[NodeId; 3]) -> (u16, serde_json::Value) {
    let hex: Vec<String> = attendees.iter().map(NodeId::to_hex).collect();
    call(
        state,
        "POST",
        "/api/v1/calendar/events",
        serde_json::json!({
            "title": "Standup", "start": 1_700_000_000_000u64, "end": 1_700_003_600_000u64,
            "tz": "UTC", "attendees": hex,
        }),
    )
    .await
}

async fn update_event(state: &Arc<AppState>, invite: &serde_json::Value) -> (u16, serde_json::Value) {
    let id = invite["event_id"].as_str().unwrap();
    call(state, "PUT", &format!("/api/v1/calendar/events/{id}"), serde_json::json!({"title": "Moved"})).await
}

/// The middle attendee alone failed with `payment` and `amount_msat`; the
/// other two were paid and sent; the action's total counts what moved.
fn middle_failed_alone(body: &serde_json::Value, attendees: &[NodeId; 3], payment: &str, amount_msat: u64, total_msat: u64) {
    let [first, middle, last] = attendees;
    assert_eq!(body["delivered_to"], serde_json::json!([first.to_hex(), last.to_hex()]), "{body}");
    assert_eq!(body["failed_for"], serde_json::json!([middle.to_hex()]), "{body}");
    assert_eq!(body["failures"].as_array().map(Vec::len), Some(1), "{body}");
    assert_eq!(body["failures"][0]["recipient"], middle.to_hex(), "{body}");
    assert_eq!(body["failures"][0]["payment"], payment, "{body}");
    assert_eq!(body["failures"][0]["amount_msat"], amount_msat, "{body}");
    assert_eq!(body["amount_msat"], total_msat, "{body}");
}

/// A payment to the middle attendee is reported failed: that attendee fails
/// alone, `refused` with nothing paid, and the other two are paid and sent.
/// The request returns 200 with both receipts, never an error after a payment.
#[tokio::test]
async fn a_failed_payment_to_one_attendee_fails_it_alone() {
    let (state, stub, wallet, attendees) = paid_trio().await;
    middle_ends(&wallet, Outcome::Failed);
    let (status, invite) = invite_trio(&state, &attendees).await;
    assert_eq!(status, 200, "{invite}");
    middle_failed_alone(&invite, &attendees, "refused", 0, 2 * PEER_PRICE_MSAT);
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), 2 * PEER_PRICE_MSAT);
    assert_eq!(stub.sent_envelopes.lock().unwrap().len(), 2, "no envelope for the unpaid attendee");
}

/// Every calendar payment error carries the routing-fee ceiling. A payment
/// that settled without a proof is still `settled` under it, with what was
/// paid, and that amount is in the action's total: a retry must not pay it
/// again.
#[tokio::test]
async fn an_invite_reports_a_settled_attendee_without_proof_as_settled() {
    let (state, stub, wallet, attendees) = paid_trio().await;
    middle_ends(&wallet, Outcome::NoPreimage);
    let (status, invite) = invite_trio(&state, &attendees).await;
    assert_eq!(status, 200, "{invite}");
    middle_failed_alone(&invite, &attendees, "settled", PEER_PRICE_MSAT, 3 * PEER_PRICE_MSAT);
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), 3 * PEER_PRICE_MSAT);
    assert_eq!(stub.sent_envelopes.lock().unwrap().len(), 2);
}

/// An unresolved payment under the routing-fee wrapper is `unknown` (do not
/// retry), with its price, not `refused` with nothing paid.
#[tokio::test]
async fn an_invite_reports_an_unresolved_attendee_as_unknown() {
    let (state, stub, wallet, attendees) = paid_trio().await;
    middle_ends(&wallet, Outcome::Unresolved);
    let (status, invite) = invite_trio(&state, &attendees).await;
    assert_eq!(status, 200, "{invite}");
    middle_failed_alone(&invite, &attendees, "unknown", PEER_PRICE_MSAT, 2 * PEER_PRICE_MSAT);
    assert_eq!(stub.sent_envelopes.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn an_update_reports_a_settled_attendee_without_proof_as_settled() {
    let (state, stub, wallet, attendees) = paid_trio().await;
    let (status, invite) = invite_trio(&state, &attendees).await;
    assert_eq!(status, 200, "{invite}");
    middle_ends(&wallet, Outcome::NoPreimage);
    let (status, update) = update_event(&state, &invite).await;
    assert_eq!(status, 200, "{update}");
    middle_failed_alone(&update, &attendees, "settled", PEER_PRICE_MSAT, 3 * PEER_PRICE_MSAT);
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), 6 * PEER_PRICE_MSAT);
    assert_eq!(stub.sent_envelopes.lock().unwrap().len(), 5);
}

#[tokio::test]
async fn an_update_reports_an_unresolved_attendee_as_unknown() {
    let (state, stub, wallet, attendees) = paid_trio().await;
    let (status, invite) = invite_trio(&state, &attendees).await;
    assert_eq!(status, 200, "{invite}");
    middle_ends(&wallet, Outcome::Unresolved);
    let (status, update) = update_event(&state, &invite).await;
    assert_eq!(status, 200, "{update}");
    middle_failed_alone(&update, &attendees, "unknown", PEER_PRICE_MSAT, 2 * PEER_PRICE_MSAT);
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), 5 * PEER_PRICE_MSAT);
    assert_eq!(stub.sent_envelopes.lock().unwrap().len(), 5);
}

/// An attendee with no E2EE session fails at the session check, before any
/// pricing: no price query goes out, nothing is paid or sent, and the reason
/// is the encrypt step's own, for an invite and then an update.
#[tokio::test]
async fn an_attendee_without_a_session_is_never_priced() {
    let wallet = Arc::new(Wallet::default());
    let base = common::test_state_with_lightning(wallet.clone());
    let (_, stranger) = konsensus_core::NodeIdentity::generate().unwrap();
    let peer = *stranger.node_id();
    let stub = Arc::new(common::ConnectedStubTransport::new(vec![peer], base.invoice_requests.clone()));
    let state = Arc::new(AppState { transport: stub.clone(), ..(*base).clone() });
    assert!(!state.session_manager.has_session(&peer).await);
    let (status, body) = call(
        &state,
        "POST",
        "/api/v1/calendar/events",
        serde_json::json!({
            "title": "Standup", "start": 1_700_000_000_000u64, "end": 1_700_003_600_000u64,
            "tz": "UTC", "attendees": [peer.to_hex()],
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let id = body["event_id"].as_str().unwrap().to_string();
    let (update_status, update) =
        call(&state, "PUT", &format!("/api/v1/calendar/events/{id}"), serde_json::json!({"title": "Moved"})).await;
    assert_eq!(update_status, 200, "{update}");
    for (what, body) in [("invite", &body), ("update", &update)] {
        assert_eq!(body["failed_for"], serde_json::json!([peer.to_hex()]), "{what}: {body}");
        assert_eq!(body["failures"][0]["payment"], "refused", "{what}: {body}");
        assert_eq!(body["failures"][0]["amount_msat"], 0, "{what}: {body}");
        assert!(
            body["failures"][0]["reason"].as_str().is_some_and(|r| r.starts_with("not encrypted: ")),
            "{what}: refused at the session check, not by pricing: {body}"
        );
        assert_eq!(body["amount_msat"], 0, "{what}: {body}");
    }
    assert_eq!(queries_for(&stub, konsensus_core::kind::KIND_CALENDAR_EVENT), 0, "no price query for the invite");
    assert_eq!(queries_for(&stub, konsensus_core::kind::KIND_CALENDAR_UPDATE), 0, "no price query for the update");
    assert_eq!(wallet.inner.money(), 0);
    assert!(stub.sent_envelopes.lock().unwrap().is_empty());
}

/// 40,000 sats: what the other node asks for one RSVP, invite, update, message or file.
const ABSURD_MSAT: u64 = 40_000_000;

async fn asks(state: &Arc<AppState>, peer: NodeId, kinds: &[u16], price_msat: u64) {
    for kind in kinds {
        state
            .peer_prices
            .update_kind_price(peer, *kind, price_msat, TIP)
            .await;
    }
}

/// The organizer's node names the price of an RSVP. Without a cap the owner's
/// click paid whatever it said; with one, a price above it is refused unpaid.
#[tokio::test]
async fn an_rsvp_never_pays_40000_sats_unless_the_owner_says_so() {
    use konsensus_core::kind::KIND_RSVP;
    let (state, stub, wallet, organizer) = contact().await;
    asks(&state, organizer, &[KIND_RSVP], ABSURD_MSAT).await;
    let rsvp = |cap: Option<u64>| {
        let mut body = serde_json::json!({"response": "accepted", "organizer": organizer.to_hex()});
        if let Some(cap) = cap {
            body["max_total_msat"] = cap.into();
        }
        body
    };
    for cap in [None, Some(ABSURD_MSAT - 1), Some(0)] {
        let (status, body) = call(
            &state,
            "POST",
            "/api/v1/calendar/events/evt-1/rsvp",
            rsvp(cap),
        )
        .await;
        assert_eq!(
            wallet.keysent_msat.load(Ordering::SeqCst),
            0,
            "cap {cap:?}: {body}"
        );
        assert_eq!(status, 409, "cap {cap:?}: {body}");
        assert_eq!(body["code"], "price_cap_exceeded", "cap {cap:?}: {body}");
    }
    assert!(stub.sent_envelopes.lock().unwrap().is_empty());
    let (status, body) = call(
        &state,
        "POST",
        "/api/v1/calendar/events/evt-1/rsvp",
        rsvp(Some(2 * ABSURD_MSAT)),
    )
    .await;
    assert_eq!(status, 200, "the owner named a cap above it: {body}");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), ABSURD_MSAT);
}

/// Without a cap an attendee who asks too much fails alone, unpaid. With a cap
/// for the whole action nothing is stored or paid when the prices do not fit.
#[tokio::test]
async fn an_invite_and_an_update_hold_the_attendees_prices() {
    use konsensus_core::kind::{KIND_CALENDAR_EVENT, KIND_CALENDAR_UPDATE};
    let (state, _stub, wallet, [first, greedy, last]) = paid_trio().await;
    let kinds = [KIND_CALENDAR_EVENT, KIND_CALENDAR_UPDATE];
    asks(&state, greedy, &kinds, ABSURD_MSAT).await;
    let hex = [first.to_hex(), greedy.to_hex(), last.to_hex()];
    let event = |cap: Option<u64>| {
        let mut body = serde_json::json!({
            "title": "Standup", "start": 1_700_000_000_000u64, "end": 1_700_003_600_000u64,
            "tz": "UTC", "attendees": hex,
        });
        if let Some(cap) = cap {
            body["max_total_msat"] = cap.into();
        }
        body
    };
    let paid = || wallet.keysent_msat.load(Ordering::SeqCst);

    let (status, invite) = call(&state, "POST", "/api/v1/calendar/events", event(None)).await;
    assert_eq!(status, 200, "{invite}");
    assert_eq!(paid(), 2 * PEER_PRICE_MSAT, "{invite}");
    assert_eq!(
        invite["failed_for"],
        serde_json::json!([greedy.to_hex()]),
        "{invite}"
    );
    assert_eq!(invite["failures"][0]["payment"], "refused", "{invite}");
    assert!(
        invite["failures"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("max_total_msat"),
        "{invite}"
    );

    let (status, body) = call(
        &state,
        "POST",
        "/api/v1/calendar/events",
        event(Some(ABSURD_MSAT)),
    )
    .await;
    assert_eq!((status, paid()), (409, 2 * PEER_PRICE_MSAT), "{body}");
    let stored = || {
        state
            .storage
            .list_calendar_events_in_range(1, 2_000_000_000_000, 10)
    };
    assert_eq!(
        stored().await.unwrap().len(),
        1,
        "a refused invite is not stored"
    );

    let id = invite["event_id"].as_str().unwrap();
    let uri = format!("/api/v1/calendar/events/{id}");
    let (status, body) = call(
        &state,
        "PUT",
        &uri,
        serde_json::json!({"title": "Moved", "max_total_msat": ABSURD_MSAT}),
    )
    .await;
    assert_eq!((status, paid()), (409, 2 * PEER_PRICE_MSAT), "{body}");
    assert_eq!(
        stored().await.unwrap()[0].title,
        "Standup",
        "a refused update is not stored"
    );
    let (status, update) = call(&state, "PUT", &uri, serde_json::json!({"title": "Moved"})).await;
    assert_eq!(status, 200, "{update}");
    assert_eq!(
        update["failed_for"],
        serde_json::json!([greedy.to_hex()]),
        "{update}"
    );
    assert_eq!(paid(), 4 * PEER_PRICE_MSAT, "{update}");
}

/// The same bound for a message and a file sent with the owner's key and no cap.
#[tokio::test]
async fn a_message_and_a_file_without_a_cap_never_pay_40000_sats() {
    use konsensus_core::kind::{KIND_CHAT, KIND_FILE_REF};
    let (state, stub, wallet, peer) = contact().await;
    let id = stored_file(&state).await;
    asks(&state, peer, &[KIND_CHAT], ABSURD_MSAT).await;
    let message = compose_kind(&state, &peer, KIND_CHAT).await;
    asks(&state, peer, &[KIND_FILE_REF], ABSURD_MSAT).await;
    let file = call(
        &state,
        "POST",
        &format!("/api/v1/files/{id}/send"),
        serde_json::json!({"recipient": peer.to_hex()}),
    )
    .await;
    assert_eq!(
        wallet.keysent_msat.load(Ordering::SeqCst),
        0,
        "{message:?} {file:?}"
    );
    for (what, (status, body)) in [("message", message), ("file", file)] {
        assert_eq!(status, 409, "{what}: {body}");
        assert_eq!(body["reason"], "total_cap_required", "{what}: {body}");
    }
    assert!(stub.sent_envelopes.lock().unwrap().is_empty());
}

/// A call offer and the first minute of a call are priced by the other node too. The
/// owner's key without a cap pays neither at 40,000 sats, whatever consent it leaves out.
#[tokio::test]
async fn an_owner_call_without_a_cap_never_pays_40000_sats() {
    use konsensus_core::kind::{KIND_CALL_BLOCK, KIND_CALL_INVITE};
    let id = "0123456789abcdef0123456789abcdef";
    let offer = serde_json::json!({"v": 1, "call_id": id, "media": "audio", "sdp": "v=0 offer"});
    let block = serde_json::json!({"call_id": id, "seq": 0});
    for (kind, signal) in [(KIND_CALL_INVITE, offer), (KIND_CALL_BLOCK, block)] {
        let (state, stub, wallet, peer) = contact().await;
        if kind == KIND_CALL_BLOCK {
            use konsensus_core::payloads::call as rules;
            let now = chrono::Utc::now().timestamp_millis() as u64;
            let ringing = rules::reserve(None, 400, "offer", "hash", now).unwrap();
            let offered = rules::commit(ringing, "offer", now).unwrap();
            let live = rules::receive(Some(offered), 401, None, now).unwrap();
            state.storage.call_put(&peer, id, &live).await.unwrap();
        }
        // Every query is answered, also a second one for the offer's minutes.
        let (prices, answering) = (state.peer_prices.clone(), stub.clone());
        let answers = tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                for kind in [KIND_CALL_INVITE, KIND_CALL_BLOCK] {
                    if queries_for(&answering, kind) > 0 {
                        prices.update_kind_price(peer, kind, ABSURD_MSAT, TIP).await;
                    }
                }
            }
        });
        let (status, body) = compose_signal(&state, &peer, kind, &signal.to_string()).await;
        answers.abort();
        assert_eq!(wallet.inner.money(), 0, "kind {kind}: {body}");
        assert_eq!(status, 409, "kind {kind}: {body}");
        assert_eq!(body["reason"], "total_cap_required", "kind {kind}: {body}");
        assert!(stub.sent_envelopes.lock().unwrap().is_empty());
    }
}

async fn compose_signal(
    state: &Arc<AppState>,
    peer: &NodeId,
    kind: u16,
    signal: &str,
) -> (u16, serde_json::Value) {
    let body = serde_json::json!({
        "recipient": peer.to_hex(), "kind": kind, "plaintext": signal, "wait_ack_ms": 0,
    });
    call(state, "POST", "/api/v1/messages/compose", body).await
}

/// One greedy member of a room must not set what the owner pays: without a cap the room
/// message is refused as a whole, before anyone is paid.
#[tokio::test]
async fn a_room_message_without_a_cap_never_pays_one_member_40000_sats() {
    use konsensus_core::kind::KIND_CHAT;
    let (state, stub, wallet, [first, greedy, last]) = paid_trio().await;
    let room = konsensus_storage::models::Room::new("team".into(), *state.identity.node_id());
    state.storage.create_room(&room).await.unwrap();
    for member in [first, greedy, last] {
        state
            .storage
            .add_room_member(&room.id, &member)
            .await
            .unwrap();
        asks(&state, member, &[KIND_CHAT], PEER_PRICE_MSAT).await;
    }
    let send = |cap: Option<u64>| {
        let mut body = serde_json::json!({
            "recipient": room.id.to_string(), "is_room": true, "kind": KIND_CHAT,
            "plaintext": "hello", "wait_ack_ms": 0,
        });
        if let Some(cap) = cap {
            body["max_total_msat"] = cap.into();
        }
        call(&state, "POST", "/api/v1/messages/compose", body)
    };
    asks(&state, greedy, &[KIND_CHAT], ABSURD_MSAT).await;
    let (status, body) = send(None).await;
    assert_eq!(wallet.inner.money(), 0, "{body}");
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["reason"], "total_cap_required", "{body}");
    assert!(stub.sent_envelopes.lock().unwrap().is_empty());
    // The owner who names a cap above it is asked nothing more.
    let (status, body) = send(Some(2 * ABSURD_MSAT)).await;
    assert_eq!(status, 200, "{body}");
    let paid = wallet.keysent_msat.load(Ordering::SeqCst);
    assert_eq!(paid, ABSURD_MSAT + 2 * PEER_PRICE_MSAT, "{body}");
}

/// Named twice, also in capital letters, one attendee is still paid once: in the invite,
/// and in the update of an event that was stored with both.
#[tokio::test]
async fn an_attendee_named_twice_is_paid_once() {
    use konsensus_core::kind::{KIND_CALENDAR_EVENT, KIND_CALENDAR_UPDATE};
    let (state, stub, wallet, peer) = contact().await;
    let kinds = [KIND_CALENDAR_EVENT, KIND_CALENDAR_UPDATE];
    asks(&state, peer, &kinds, PEER_PRICE_MSAT).await;
    let hex = peer.to_hex();
    let event = serde_json::json!({
        "title": "Standup", "start": 1_700_000_000_000u64, "end": 1_700_003_600_000u64,
        "tz": "UTC", "attendees": [hex, hex.to_uppercase(), hex],
    });
    let (status, invite) = call(&state, "POST", "/api/v1/calendar/events", event).await;
    let paid = || wallet.keysent_msat.load(Ordering::SeqCst);
    assert_eq!((status, paid()), (200, PEER_PRICE_MSAT), "{invite}");
    assert_eq!(stub.sent_envelopes.lock().unwrap().len(), 1);
    let (status, update) = update_event(&state, &invite).await;
    assert_eq!((status, paid()), (200, 2 * PEER_PRICE_MSAT), "{update}");
    assert_eq!(stub.sent_envelopes.lock().unwrap().len(), 2);
}
