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
        self.keysent_msat.fetch_add(amount, Ordering::SeqCst);
        self.inner.keysend_with_fee_limit(dest, amount, memo, cap).await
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
    assert_eq!(price_queries(&stub), 2, "the recipient was asked, then once more");
    assert_eq!(wallet.inner.money(), 0, "no payment was dispatched");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), 0);
    assert_eq!(wallet.inner.invoices(), 0);
    assert!(stub.sent_envelopes.lock().unwrap().is_empty(), "nothing was sent");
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

/// A recipient that drops the first query (over its answer limit, or the
/// frame was lost) is asked once more at half the wait, and that answer is
/// paid.
#[tokio::test]
async fn a_dropped_first_query_is_asked_again_and_paid() {
    let (state, stub, wallet, peer) = contact().await;
    let (prices, answering) = (state.peer_prices.clone(), stub.clone());
    tokio::spawn(async move {
        while price_queries(&answering) < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        prices.update_kind_price(peer, 1, PEER_PRICE_MSAT, TIP).await;
    });
    let (status, body) = compose(&state, &peer).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(price_queries(&stub), 2, "one re-send, no more");
    assert_eq!(wallet.inner.money(), 1, "one payment");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), PEER_PRICE_MSAT);
}

#[tokio::test]
async fn a_fresh_price_table_is_paid_without_asking() {
    let (state, stub, wallet, peer) = contact().await;
    state
        .peer_prices
        .update(peer, std::collections::HashMap::from([("communication".to_string(), PEER_PRICE_MSAT)]), TIP, 0, 0.0)
        .await;
    let (status, body) = compose(&state, &peer).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(price_queries(&stub), 0, "a fresh table needs no query");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), PEER_PRICE_MSAT);
}

/// An expired answer for one kind stays expired when the recipient answers
/// for another kind: it is not a price. Compose asks again and, with no
/// answer, refuses, paying nothing, instead of paying the old answer.
#[tokio::test]
async fn an_expired_kind_answer_is_not_made_fresh_by_another_kinds_answer() {
    let (state, stub, wallet, peer) = contact().await;
    // Long-form answered long ago (valid until 849,144), below today's price.
    state.peer_prices.update_kind_price(peer, 1, 1_000, TIP - 1_000).await;
    // Chat answered now.
    state.peer_prices.update_kind_price(peer, 0, PEER_PRICE_MSAT, TIP).await;
    let (status, body) = compose(&state, &peer).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["reason"], "peer_price_unknown", "{body}");
    assert_eq!(price_queries(&stub), 2, "long-form was asked, then once more");
    assert_eq!(wallet.inner.money(), 0, "no payment was dispatched");
    assert_eq!(wallet.keysent_msat.load(Ordering::SeqCst), 0);
    assert_eq!(wallet.inner.invoices(), 0);
    assert!(stub.sent_envelopes.lock().unwrap().is_empty(), "nothing was sent");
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
