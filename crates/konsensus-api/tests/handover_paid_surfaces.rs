//! While a recipient's session is in recovery handover, no paid surface pays it.
//! Each handler encrypts before it pays, so the handover refusal comes first;
//! these tests pin that order per handler instead of leaving it to code layout.
#![allow(dead_code)]
mod common;
use axum::{body::Body, http::{Request, StatusCode}};
use common::*;
use konsensus_api::state::AppState;
use konsensus_core::{types::NodeId, NodeIdentity};
use konsensus_crypto::SessionManager;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

const OTHER: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";

struct Fx {
    state: Arc<AppState>,
    /// Our session with this peer is in recovery handover.
    peer: NodeId,
    /// A peer with an ordinary session.
    other: NodeId,
    lightning: Arc<CountingLightning>,
    transport: Arc<ConnectedStubTransport>,
    _dir: tempfile::TempDir,
}

/// Leave `ours` mid-handover with a new peer: the peer re-initiated after
/// losing its session and its RatchetInit has not reached us yet.
async fn handover_peer(ours: &SessionManager, our_id: NodeId) -> NodeId {
    let (peer, theirs) = loop {
        let (_, identity) = NodeIdentity::generate().unwrap();
        if identity.node_id().as_bytes() < our_id.as_bytes() {
            break (*identity.node_id(), SessionManager::new(Arc::new(identity)));
        }
    };
    let init = theirs.initiate_session(&our_id, &ours.prekey_bundle().await).await.unwrap();
    ours.accept_session(&peer, &init).await.unwrap();
    assert!(theirs.confirm_session(&our_id).await);
    ours.decrypt(&peer, &theirs.encrypt(&our_id, b"ratchet-init").await.unwrap()).await.unwrap();
    theirs.decrypt(&our_id, &ours.encrypt(&peer, b"reply").await.unwrap()).await.unwrap();
    assert!(theirs.remove_session(&our_id).await);
    let init = theirs.reinitiate_session(&our_id, &ours.prekey_bundle().await).await.unwrap();
    ours.reaccept_session(&peer, &init).await.unwrap();
    peer
}

async fn fixture() -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(konsensus_storage::SqliteStorage::open(dir.path().join("node.sqlite").to_str().unwrap()).await.unwrap());
    let lightning = Arc::new(CountingLightning::default());
    let mut state = test_state_with_lightning(lightning.clone());
    let sessions = Arc::new(SessionManager::new(state.identity.clone()));
    let peer = handover_peer(&sessions, *state.identity.node_id()).await;
    let other = setup_e2ee_session_with_mnemonic(&sessions, OTHER).await;
    let transport = Arc::new(ConnectedStubTransport::new(vec![peer, other], state.invoice_requests.clone()));
    let inner = Arc::get_mut(&mut state).unwrap();
    inner.session_manager = sessions;
    inner.transport = transport.clone();
    inner.storage = db;
    inner.pricing = Arc::new(konsensus_pricing::StaticPricingEngine::new(konsensus_pricing::StaticPricingConfig {
        calendar_msat: 1000,
        ..Default::default()
    }));
    for (node, key) in [(peer, "02aaaa"), (other, "02bbbb")] {
        state.peer_ln_pubkeys.lock().await.insert(node, konsensus_api::state::PeerLightningKey::Verified(key.repeat(5)));
        // Both announced their prices: only the handover may stop a payment.
        for kind in [0, 100] {
            state.peer_prices.update_kind_price(node, kind, 1000, 850_000).await;
        }
    }
    Fx { state, peer, other, lightning, transport, _dir: dir }
}

impl Fx {
    async fn call(&self, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let response = test_router(self.state.clone())
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", auth_header(&self.state))
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 100_000).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(json!({"raw": String::from_utf8_lossy(&bytes)})))
    }

    fn nothing_paid_or_sent(&self) {
        assert_eq!((self.lightning.money(), self.lightning.invoices()), (0, 0), "no payment started");
        assert!(self.transport.sent_envelopes.lock().unwrap().is_empty(), "no envelope left");
    }

    fn nothing_sent_to_peer(&self) {
        assert!(
            self.transport.sent_envelopes.lock().unwrap().iter().all(|(to, _)| *to != self.peer),
            "nothing left for the peer in handover"
        );
    }
}

fn assert_refused_unpaid(status: StatusCode, body: &Value) {
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "not_dispatched", "{body}");
    assert_eq!(body["reason"], "session_handover", "{body}");
}

async fn stored_event(fx: &Fx, attendees: &[NodeId]) {
    fx.state.storage.store_calendar_event(&konsensus_storage::CalendarEventRecord {
        id: "event".into(),
        message_id: None,
        organizer: fx.state.identity.node_id().to_hex(),
        title: "before".into(),
        description: None,
        start_ms: 1000,
        end_ms: 2000,
        tz: "UTC".into(),
        location: None,
        attendees_json: serde_json::to_string(&attendees.iter().map(|a| a.to_hex()).collect::<Vec<_>>()).unwrap(),
        recurrence_json: None,
        color: None,
        created_at: String::new(),
        parent_id: None,
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn file_send_in_handover_is_refused_unpaid() {
    let fx = fixture().await;
    let (_, file) = fx.call("POST", "/api/v1/files", json!({"filename": "hi.txt", "mime_type": "text/plain", "data_b64": "aGk="})).await;
    let path = format!("/api/v1/files/{}/send", file["file_id"].as_str().unwrap());
    let (status, body) = fx.call("POST", &path, json!({"recipient": fx.peer.to_hex(), "max_total_msat": 2000, "max_routing_fee_msat": 1000})).await;
    assert_refused_unpaid(status, &body);
    fx.nothing_paid_or_sent();
}

#[tokio::test]
async fn calendar_rsvp_in_handover_is_refused_unpaid() {
    let fx = fixture().await;
    stored_event(&fx, &[]).await;
    let (status, body) = fx.call("POST", "/api/v1/calendar/events/event/rsvp", json!({"organizer": fx.peer.to_hex(), "response": "accepted"})).await;
    assert_refused_unpaid(status, &body);
    fx.nothing_paid_or_sent();
}

/// A fan-out reports per attendee: the one in handover is not paid, the other is.
#[tokio::test]
async fn calendar_invite_does_not_pay_the_attendee_in_handover() {
    let fx = fixture().await;
    let (status, body) = fx.call("POST", "/api/v1/calendar/events", json!({
        "title": "handover", "start": 1000, "end": 2000, "attendees": [fx.peer.to_hex(), fx.other.to_hex()],
    })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["failed_for"], json!([fx.peer.to_hex()]), "{body}");
    assert_eq!(fx.lightning.money(), 1, "only the other attendee was paid");
    fx.nothing_sent_to_peer();
}

#[tokio::test]
async fn calendar_update_does_not_pay_the_attendee_in_handover() {
    let fx = fixture().await;
    stored_event(&fx, &[fx.peer, fx.other]).await;
    let (status, body) = fx.call("PUT", "/api/v1/calendar/events/event", json!({"title": "after"})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["failed_for"], json!([fx.peer.to_hex()]), "{body}");
    assert_eq!(fx.lightning.money(), 1, "only the other attendee was paid");
    fx.nothing_sent_to_peer();
}

#[tokio::test]
async fn room_does_not_pay_the_member_in_handover() {
    let fx = fixture().await;
    let (_, room) = fx.call("POST", "/api/v1/rooms", json!({"name": "handover"})).await;
    let id = room["id"].as_str().unwrap();
    for member in [fx.peer, fx.other] {
        assert_eq!(fx.call("POST", &format!("/api/v1/rooms/{id}/members"), json!({"node_id": member.to_hex()})).await.0, StatusCode::OK);
    }
    let (status, receipt) = fx.call("POST", "/api/v1/messages/compose", json!({
        "recipient": id, "is_room": true, "kind": 100, "plaintext": "room", "max_total_msat": 4000, "max_routing_fee_msat": 1000,
        "max_recipient_msat": {fx.peer.to_hex(): 2000, fx.other.to_hex(): 2000},
    })).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    let rows = receipt["member_outcomes"].as_array().unwrap();
    let row = |member: NodeId| rows.iter().find(|r| r["recipient"] == member.to_hex()).unwrap();
    assert_ne!(row(fx.peer)["status"], "settled", "{receipt}");
    assert_eq!(row(fx.peer)["amount_msat"], 0, "{receipt}");
    assert_eq!(row(fx.other)["status"], "settled", "{receipt}");
    assert_eq!(fx.lightning.money(), 1, "only the other member was paid");
    fx.nothing_sent_to_peer();
}
