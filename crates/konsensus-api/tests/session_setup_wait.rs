//! A contact started a session with us and its first message under it is still
//! on the way: we hold the session and cannot send on it yet. Every send a
//! person makes waits for it briefly, and is refused unpaid if it never comes.
#![allow(dead_code)]
mod common;
use axum::{body::Body, http::{Request, StatusCode}};
use common::*;
use konsensus_api::state::AppState;
use konsensus_core::{types::NodeId, NodeIdentity};
use konsensus_crypto::SessionManager;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tower::ServiceExt;

const CALL: &str = "0123456789abcdef0123456789abcdef";
/// The first message lands this long after the send began.
const LATE: Duration = Duration::from_millis(400);

struct Fx {
    state: Arc<AppState>,
    /// Started the session; its first message has not arrived.
    peer: NodeId,
    peer_sessions: Arc<SessionManager>,
    /// An ordinary contact.
    other: NodeId,
    lightning: Arc<CountingLightning>,
    transport: Arc<ConnectedStubTransport>,
    _dir: tempfile::TempDir,
}

async fn fixture() -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(konsensus_storage::SqliteStorage::open(dir.path().join("node.sqlite").to_str().unwrap()).await.unwrap());
    let lightning = Arc::new(CountingLightning::default());
    let mut state = test_state_with_lightning(lightning.clone());
    let sessions = Arc::new(SessionManager::new(state.identity.clone()));
    let other = setup_e2ee_session(&sessions).await;
    let identity = Arc::new(NodeIdentity::generate().unwrap().1);
    let peer = *identity.node_id();
    let peer_sessions = Arc::new(SessionManager::new(identity));
    let init = peer_sessions.initiate_session(state.identity.node_id(), &sessions.prekey_bundle().await).await.unwrap();
    sessions.accept_session(&peer, &init).await.unwrap();
    assert!(sessions.has_session(&peer).await && !sessions.can_send(&peer).await, "the gap under test");
    let transport = Arc::new(ConnectedStubTransport::answering(vec![peer, other], &state));
    let inner = Arc::get_mut(&mut state).unwrap();
    inner.session_manager = sessions;
    inner.transport = transport.clone();
    inner.storage = db;
    inner.pricing = Arc::new(konsensus_pricing::StaticPricingEngine::new(konsensus_pricing::StaticPricingConfig {
        calendar_msat: 1000,
        ..Default::default()
    }));
    for (id, key) in [(peer, "02aaaa"), (other, "02bbbb")] {
        state.peer_ln_pubkeys.lock().await.insert(id, konsensus_api::state::PeerLightningKey::Verified(key.repeat(5)));
    }
    Fx { state, peer, peer_sessions, other, lightning, transport, _dir: dir }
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

    /// The peer's first message arrives, `after` from now, on the receive path.
    fn first_message_lands(&self, after: Duration) -> tokio::task::JoinHandle<()> {
        let (peer, ours) = (self.peer, *self.state.identity.node_id());
        let (theirs, sessions) = (self.peer_sessions.clone(), self.state.session_manager.clone());
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            theirs.confirm_session(&ours).await;
            let first = theirs.encrypt(&ours, b"ratchet-init").await.unwrap();
            sessions.decrypt(&peer, &first).await.unwrap();
        })
    }

    fn nothing_paid_or_sent(&self) {
        assert_eq!((self.lightning.money(), self.lightning.invoices()), (0, 0), "no payment started");
        assert!(self.transport.sent_envelopes.lock().unwrap().is_empty(), "no envelope left");
    }

    fn sent_to(&self, peer: &NodeId) -> usize {
        self.transport.sent_envelopes.lock().unwrap().iter().filter(|(to, _)| to == peer).count()
    }

    fn chat(&self, to: &NodeId, id: &str, text: &str) -> Value {
        json!({"operation_id": id, "recipient": to.to_hex(), "kind": 0, "plaintext": text,
            "max_total_msat": 2000, "max_routing_fee_msat": 1000, "wait_ack_ms": 0})
    }

    async fn file(&self) -> String {
        let (_, file) = self.call("POST", "/api/v1/files", json!({"filename": "hi.txt", "mime_type": "text/plain", "data_b64": "aGk="})).await;
        format!("/api/v1/files/{}/send", file["file_id"].as_str().unwrap())
    }

    async fn room(&self) -> Value {
        let (_, room) = self.call("POST", "/api/v1/rooms", json!({"name": "setup"})).await;
        let id = room["id"].as_str().unwrap();
        for member in [self.peer, self.other] {
            let (status, _) = self.call("POST", &format!("/api/v1/rooms/{id}/members"), json!({"node_id": member.to_hex()})).await;
            assert_eq!(status, StatusCode::OK);
        }
        json!({"recipient": id, "is_room": true, "kind": 100, "plaintext": "room", "max_total_msat": 4000,
            "max_routing_fee_msat": 1000, "max_recipient_msat": {self.peer.to_hex(): 2000, self.other.to_hex(): 2000}})
    }

    async fn stored_event(&self, attendees: &[NodeId]) {
        self.state.storage.store_calendar_event(&konsensus_storage::CalendarEventRecord {
            id: "event".into(),
            message_id: None,
            organizer: self.state.identity.node_id().to_hex(),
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
        }).await.unwrap();
    }

    fn rsvp(&self) -> Value {
        json!({"organizer": self.peer.to_hex(), "response": "accepted"})
    }
}

/// The class the app already treats as proven unpaid, safe to try again.
fn assert_refused_unpaid(status: StatusCode, body: &Value) {
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "not_dispatched", "{body}");
    assert_eq!(body["reason"], "session_handover", "{body}");
    assert_eq!(body["retry_allowed"], true, "{body}");
}

#[tokio::test]
async fn a_chat_waits_for_the_first_message_and_is_paid_once() {
    let fx = fixture().await;
    let landing = fx.first_message_lands(LATE);
    let (status, body) = fx.call("POST", "/api/v1/messages/compose", fx.chat(&fx.peer, &uuid::Uuid::new_v4().to_string(), "hello")).await;
    landing.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((fx.lightning.money(), fx.sent_to(&fx.peer)), (1, 1), "{body}");
}

/// Meanwhile another contact's send is not held up, and nothing is on record or
/// paid for the waiting one. The same operation then works once the session does.
#[tokio::test]
async fn a_chat_whose_session_never_completes_is_refused_unpaid_and_retryable() {
    let fx = fixture().await;
    let id = uuid::Uuid::new_v4().to_string();
    let started = Instant::now();
    let refused = fx.call("POST", "/api/v1/messages/compose", fx.chat(&fx.peer, &id, "hello"));
    let meanwhile = async {
        tokio::time::sleep(LATE).await;
        assert!(fx.state.storage.get_outbox_operation(&id).await.unwrap().is_none(), "the wait comes before the operation");
        fx.nothing_paid_or_sent();
        let (status, body) = fx.call("POST", "/api/v1/messages/compose", fx.chat(&fx.other, &uuid::Uuid::new_v4().to_string(), "hi")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        started.elapsed()
    };
    let ((status, body), other_done) = tokio::join!(refused, meanwhile);
    let waited = started.elapsed();
    // Counted from when the session was accepted, just before.
    assert!(waited >= Duration::from_secs(4), "waited only {waited:?}");
    assert!(other_done < waited, "another contact's send went through during the wait");
    assert_refused_unpaid(status, &body);
    assert_eq!(body["state"], "released", "{body}");
    assert_eq!(body["paid"], false, "{body}");
    assert_eq!(body["settled_msat"], 0, "{body}");
    assert_eq!(body["payment_hash"], Value::Null, "{body}");
    assert_eq!(body["retry_allowed"], true, "{body}");
    assert_eq!((fx.lightning.money(), fx.sent_to(&fx.peer)), (1, 0), "only the other contact was paid");

    fx.first_message_lands(Duration::ZERO).await.unwrap();
    let (status, body) = fx.call("POST", "/api/v1/messages/compose", fx.chat(&fx.peer, &id, "hello")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((fx.lightning.money(), fx.sent_to(&fx.peer)), (2, 1), "{body}");
}

/// The app closed the request during the wait: nothing goes out later.
#[tokio::test]
async fn a_client_that_leaves_during_the_wait_sends_and_pays_nothing() {
    let fx = fixture().await;
    let id = uuid::Uuid::new_v4().to_string();
    let left = tokio::time::timeout(LATE, fx.call("POST", "/api/v1/messages/compose", fx.chat(&fx.peer, &id, "gone"))).await;
    assert!(left.is_err(), "still waiting when the client left: {left:?}");
    fx.first_message_lands(Duration::ZERO).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    fx.nothing_paid_or_sent();
    assert!(fx.state.storage.get_outbox_operation(&id).await.unwrap().is_none(), "no operation left behind");
    // It left no lock behind either.
    let (status, body) = fx.call("POST", "/api/v1/messages/compose", fx.chat(&fx.peer, &uuid::Uuid::new_v4().to_string(), "next")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((fx.lightning.money(), fx.sent_to(&fx.peer)), (1, 1));
}

#[tokio::test]
async fn a_peer_that_is_gone_is_not_waited_for() {
    let fx = fixture().await;
    fx.transport.connected.lock().unwrap().clear();
    let started = Instant::now();
    let (status, body) = fx.call("POST", "/api/v1/messages/compose", fx.chat(&fx.peer, &uuid::Uuid::new_v4().to_string(), "hello")).await;
    assert!(started.elapsed() < Duration::from_secs(4), "{:?}", started.elapsed());
    assert_refused_unpaid(status, &body);
    fx.nothing_paid_or_sent();
}

/// A call gives up sooner, unpaid, and leaves no call reserved.
#[tokio::test]
async fn a_call_waits_less_and_is_refused_unpaid() {
    let fx = fixture().await;
    let offer = json!({"v": 1, "call_id": CALL, "media": "audio", "sdp": "v=0"}).to_string();
    let started = Instant::now();
    let (status, body) = fx.call("POST", "/api/v1/messages/compose", json!({
        "recipient": fx.peer.to_hex(), "kind": 400, "plaintext": offer, "wait_ack_ms": 0,
    })).await;
    let waited = started.elapsed();
    assert_refused_unpaid(status, &body);
    assert_eq!(body["paid"], false, "{body}");
    assert!(waited >= Duration::from_secs(1) && waited < Duration::from_secs(5), "{waited:?}");
    assert!(fx.state.storage.call_pending().await.unwrap().is_empty(), "no reservation left");
    fx.nothing_paid_or_sent();
}

#[tokio::test]
async fn a_file_waits_for_the_first_message() {
    let fx = fixture().await;
    let path = fx.file().await;
    let landing = fx.first_message_lands(LATE);
    let (status, body) = fx.call("POST", &path, json!({"recipient": fx.peer.to_hex(), "max_total_msat": 2000, "max_routing_fee_msat": 1000})).await;
    landing.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((fx.lightning.money(), fx.sent_to(&fx.peer)), (1, 1));
}

#[tokio::test]
async fn a_file_whose_session_never_completes_is_refused_unpaid_and_kept() {
    let fx = fixture().await;
    let path = fx.file().await;
    let send = json!({"recipient": fx.peer.to_hex(), "max_total_msat": 2000, "max_routing_fee_msat": 1000});
    let (status, body) = fx.call("POST", &path, send.clone()).await;
    assert_refused_unpaid(status, &body);
    fx.nothing_paid_or_sent();
    fx.first_message_lands(Duration::ZERO).await.unwrap();
    let (status, body) = fx.call("POST", &path, send).await;
    assert_eq!(status, StatusCode::OK, "the same file can be sent again: {body}");
}

#[tokio::test]
async fn an_rsvp_waits_for_the_first_message() {
    let fx = fixture().await;
    let landing = fx.first_message_lands(LATE);
    let (status, body) = fx.call("POST", "/api/v1/calendar/events/event/rsvp", fx.rsvp()).await;
    landing.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((fx.lightning.money(), fx.sent_to(&fx.peer)), (1, 1));
}

#[tokio::test]
async fn an_rsvp_whose_session_never_completes_is_refused_unpaid() {
    let fx = fixture().await;
    let (status, body) = fx.call("POST", "/api/v1/calendar/events/event/rsvp", fx.rsvp()).await;
    assert_refused_unpaid(status, &body);
    fx.nothing_paid_or_sent();
}

#[tokio::test]
async fn calendar_attendees_are_waited_for_before_any_is_paid() {
    for update in [false, true] {
        let fx = fixture().await;
        fx.stored_event(&[fx.other, fx.peer]).await;
        let landing = fx.first_message_lands(LATE);
        let unpaid_during_the_wait = async {
            tokio::time::sleep(LATE / 2).await;
            fx.lightning.money()
        };
        let (method, path, body) = if update {
            ("PUT", "/api/v1/calendar/events/event", json!({"title": "after"}))
        } else {
            ("POST", "/api/v1/calendar/events", json!({"title": "new", "start": 1000, "end": 2000, "attendees": [fx.other.to_hex(), fx.peer.to_hex()]}))
        };
        let ((status, body), paid_early) = tokio::join!(fx.call(method, path, body), unpaid_during_the_wait);
        landing.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(paid_early, 0, "update={update}: no attendee is paid before the wait ends");
        assert_eq!(body["failed_for"], json!([]), "update={update}: {body}");
        assert_eq!((fx.lightning.money(), fx.sent_to(&fx.peer), fx.sent_to(&fx.other)), (2, 1, 1), "update={update}");
    }
}

#[tokio::test]
async fn an_attendee_whose_session_never_completes_fails_alone_unpaid() {
    let fx = fixture().await;
    let (status, body) = fx.call("POST", "/api/v1/calendar/events", json!({
        "title": "new", "start": 1000, "end": 2000, "attendees": [fx.peer.to_hex(), fx.other.to_hex()],
    })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["failed_for"], json!([fx.peer.to_hex()]), "{body}");
    assert!(body["failures"].to_string().contains("still being set up"), "{body}");
    assert_eq!((fx.lightning.money(), fx.sent_to(&fx.peer), fx.sent_to(&fx.other)), (1, 0, 1));
}

#[tokio::test]
async fn a_room_member_is_waited_for() {
    let fx = fixture().await;
    let room = fx.room().await;
    let landing = fx.first_message_lands(LATE);
    let (status, body) = fx.call("POST", "/api/v1/messages/compose", room).await;
    landing.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((fx.lightning.money(), fx.sent_to(&fx.peer), fx.sent_to(&fx.other)), (2, 1, 1), "{body}");
}

/// One contact whose session stays pending costs the wait once. Later room
/// messages and events go straight to the others.
#[tokio::test]
async fn a_session_that_stays_pending_delays_others_only_once() {
    let fx = fixture().await;
    let room = fx.room().await;
    let (status, body) = fx.call("POST", "/api/v1/messages/compose", room.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let row = body["member_outcomes"].as_array().unwrap().iter().find(|r| r["recipient"] == fx.peer.to_hex()).unwrap();
    assert_eq!((row["status"].as_str(), row["code"].as_str(), row["amount_msat"].as_u64()), (Some("refused"), Some("session_handover"), Some(0)), "{body}");
    assert_eq!((fx.sent_to(&fx.peer), fx.sent_to(&fx.other)), (0, 1), "{body}");
    fx.stored_event(&[fx.other, fx.peer]).await;
    let event = json!({"title": "new", "start": 1000, "end": 2000, "attendees": [fx.other.to_hex(), fx.peer.to_hex()]});
    let mut sent = 1;
    for (method, path, body) in [
        ("POST", "/api/v1/messages/compose", room),
        ("POST", "/api/v1/calendar/events", event),
        ("PUT", "/api/v1/calendar/events/event", json!({"title": "after"})),
    ] {
        let started = Instant::now();
        let (status, body) = fx.call(method, path, body).await;
        sent += 1;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        assert!(started.elapsed() < Duration::from_secs(3), "{method} {path} waited again: {:?}", started.elapsed());
        assert_eq!((fx.sent_to(&fx.peer), fx.sent_to(&fx.other)), (0, sent), "{path}: {body}");
    }
    assert_eq!(fx.lightning.money(), sent, "only the ready contact was paid");
}

#[tokio::test]
async fn a_missing_file_is_not_found_at_once() {
    let fx = fixture().await;
    let started = Instant::now();
    let (status, body) = fx.call("POST", "/api/v1/files/no-such-file/send", json!({"recipient": fx.peer.to_hex()})).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
}

/// Eight sends may wait for one contact. The ninth is refused at once, unpaid,
/// and another contact is not affected. A place is given back when its client leaves.
#[tokio::test]
async fn waiting_sends_to_one_contact_are_bounded() {
    let fx = fixture().await;
    let id = || uuid::Uuid::new_v4().to_string();
    let waiting = futures::future::join_all((0..8).map(|n| {
        fx.call("POST", "/api/v1/messages/compose", fx.chat(&fx.peer, &id(), &format!("waiting {n}")))
    }));
    let ninth = async {
        tokio::time::sleep(LATE).await;
        let started = Instant::now();
        let (status, body) = fx.call("POST", "/api/v1/messages/compose", fx.chat(&fx.peer, &id(), "ninth")).await;
        assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
        assert_refused_unpaid(status, &body);
        assert_eq!(body["paid"], false, "{body}");
        fx.nothing_paid_or_sent();
        let (status, body) = fx.call("POST", "/api/v1/messages/compose", fx.chat(&fx.other, &id(), "hi")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    };
    // The eight clients leave with the ninth's answer.
    tokio::select! {
        done = waiting => panic!("the eight were still waiting: {done:?}"),
        () = ninth => {}
    }
    let landing = fx.first_message_lands(LATE);
    let (status, body) = fx.call("POST", "/api/v1/messages/compose", fx.chat(&fx.peer, &id(), "a place again")).await;
    landing.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((fx.lightning.money(), fx.sent_to(&fx.peer)), (2, 1));
}

/// A file or RSVP keeps no operation, so its refusal speaks for that send
/// only: an earlier admission payment to the contact is named, not denied.
#[tokio::test]
async fn a_file_or_rsvp_refusal_does_not_deny_an_earlier_admission() {
    let paid = json!({"dispatch_started": true, "payment_hash": "ab".repeat(32), "amount_msat": 2000,
        "quote": [0, 2000], "envelope": null, "proof_delivered": true}).to_string();
    for (record, expected) in [(None, None), (Some(paid.as_str()), Some("is on record and is not affected")), (Some("unreadable"), Some("cannot be read"))] {
        let mut fx = fixture().await;
        let dir = fx._dir.path().join("admission-attempts");
        std::fs::create_dir_all(&dir).unwrap();
        if let Some(record) = record { std::fs::write(dir.join(fx.peer.to_hex()), record).unwrap(); }
        fx.state = Arc::new(AppState { data_dir: Some(fx._dir.path().to_path_buf()), ..(*fx.state).clone() });
        let path = fx.file().await;
        let (file, rsvp) = tokio::join!(
            fx.call("POST", &path, json!({"recipient": fx.peer.to_hex(), "max_total_msat": 2000, "max_routing_fee_msat": 1000})),
            fx.call("POST", "/api/v1/calendar/events/event/rsvp", fx.rsvp()),
        );
        for (status, body) in [file, rsvp] {
            assert_refused_unpaid(status, &body);
            let error = body["error"].as_str().unwrap();
            match expected {
                Some(words) => assert!(error.contains("This send paid nothing") && error.contains(words), "{body}"),
                None => assert!(!error.contains("admission"), "{body}"),
            }
        }
        fx.nothing_paid_or_sent();
    }
}

#[tokio::test]
async fn a_node_without_a_data_directory_does_not_start() {
    let fx = fixture().await;
    let with = |data_dir| AppState { data_dir, ..(*fx.state).clone() };
    assert!(with(None).require_data_dir().is_err());
    assert!(with(Some(fx._dir.path().to_path_buf())).require_data_dir().is_ok());
}
