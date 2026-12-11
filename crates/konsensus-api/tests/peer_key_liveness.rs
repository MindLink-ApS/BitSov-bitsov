//! A contact's Lightning key is paid directly (keysend) only while the link
//! that delivered it is live. The contact sends its key only to a connection
//! it privileges, so a key kept from an earlier link says nothing about
//! whether it still admits us: that send asks for an invoice instead, and the
//! contact's admission check decides.
mod common;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use common::*;
use konsensus_api::state::{AppState, PeerLightningKey};
use konsensus_core::traits::lightning::LightningProvider;
use konsensus_core::types::NodeId;
use konsensus_lightning::MockLightningProvider;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

async fn fixture() -> (Arc<AppState>, Arc<MockLightningProvider>, Arc<ConnectedStubTransport>, NodeId) {
    let wallet = Arc::new(MockLightningProvider::new());
    let mut state = test_state_with_lightning(wallet.clone());
    let peer = setup_e2ee_session(&state.session_manager).await;
    let transport = Arc::new(
        ConnectedStubTransport::new(vec![peer], state.invoice_requests.clone()).with_invoice_refuser(|_| {
            Some(Some(konsensus_api::invoice_refusal::ADMISSION_REQUIRED.to_string()))
        }),
    );
    Arc::get_mut(&mut state).unwrap().transport = transport.clone();
    // The contact quotes its own price, as a connected contact does: compose
    // never pays a peer at this node's own tariff.
    transport.answer_for(&state);
    state
        .peer_ln_pubkeys
        .lock()
        .await
        .insert(peer, PeerLightningKey::Verified(key()));
    (state, wallet, transport, peer)
}

fn key() -> String {
    format!("02{}", "aa".repeat(32))
}

async fn compose(state: &Arc<AppState>, peer: &NodeId) -> (StatusCode, Value) {
    let body = json!({
        "recipient": peer.to_hex(), "plaintext": "hello", "kind": 1,
        "max_total_msat": 2000, "max_routing_fee_msat": 1000, "wait_ack_ms": 0,
    });
    let response = test_router(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/messages/compose")
                .header("authorization", auth_header(state))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 100_000).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn a_key_delivered_on_the_live_link_is_paid_directly() {
    let (state, wallet, transport, peer) = fixture().await;
    let before = wallet.get_balance_msat().await.unwrap();
    let (status, body) = compose(&state, &peer).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["delivered"], true, "{body}");
    assert!(
        transport.invoice_purposes.lock().unwrap().is_empty(),
        "a live key is paid by keysend, without an invoice request"
    );
    assert!(wallet.get_balance_msat().await.unwrap() < before, "the message was paid");
}

#[tokio::test]
async fn after_a_reconnect_without_fresh_lightning_info_the_send_asks_for_an_invoice() {
    let (state, wallet, transport, peer) = fixture().await;
    transport.reconnect_without_lightning_info(peer);
    let before = wallet.get_balance_msat().await.unwrap();
    let (status, body) = compose(&state, &peer).await;
    let purposes = transport.invoice_purposes.lock().unwrap().clone();
    assert!(
        !purposes.is_empty(),
        "the key from the earlier link is not paid directly; the contact is asked for an invoice: {status} {body}"
    );
    assert_ne!(status, StatusCode::OK, "the contact refused admission: {body}");
    assert_eq!(
        wallet.get_balance_msat().await.unwrap(),
        before,
        "nothing is paid before the contact admits us: {body}"
    );

    // The contact sends its Lightning info on the new link: its key is live
    // again and is paid directly.
    transport.deliver_lightning_info(peer, &key());
    let asked = purposes.len();
    let (status, body) = compose(&state, &peer).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(transport.invoice_purposes.lock().unwrap().len(), asked, "no further invoice request");
    assert!(wallet.get_balance_msat().await.unwrap() < before, "the message was paid");
}

#[tokio::test]
async fn a_link_that_drops_between_entry_and_dispatch_sends_the_payment_to_the_invoice_path() {
    let (state, wallet, transport, peer) = fixture().await;
    // Compose checks liveness when it picks keysend and again on entering it;
    // the link drops after those two, before the payment reaches the wallet.
    transport.drop_links_after_liveness_checks(2);
    let before = wallet.get_balance_msat().await.unwrap();
    let (status, body) = compose(&state, &peer).await;
    assert!(
        transport.liveness_checks.load(std::sync::atomic::Ordering::SeqCst) >= 3,
        "liveness was read again at dispatch"
    );
    assert!(
        !transport.invoice_purposes.lock().unwrap().is_empty(),
        "not dispatched by keysend; the contact is asked for an invoice: {status} {body}"
    );
    assert_ne!(status, StatusCode::OK, "the contact refused admission: {body}");
    assert_eq!(wallet.get_balance_msat().await.unwrap(), before, "nothing paid: {body}");
}

#[tokio::test]
async fn after_a_reconnect_with_a_new_key_the_old_key_is_not_paid() {
    let (state, wallet, transport, peer) = fixture().await;
    // The contact announced a new key on the new link; A still holds the old
    // one while the announcement is being processed.
    transport.deliver_lightning_info(peer, &format!("03{}", "bb".repeat(32)));
    let before = wallet.get_balance_msat().await.unwrap();
    let (status, body) = compose(&state, &peer).await;
    assert!(
        !transport.invoice_purposes.lock().unwrap().is_empty(),
        "the old key is not paid directly: {status} {body}"
    );
    assert_eq!(wallet.get_balance_msat().await.unwrap(), before, "nothing paid: {body}");
}
