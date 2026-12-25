//! What one person can cost in one action when the owner's key names no cap:
//! 100,000 msat all-in, with the entry fee their node may ask again after a
//! reconnect. The same bound for a message, a room message, a file and a call.
mod common;

use async_trait::async_trait;
use axum::{body::Body, http::Request};
use konsensus_api::{
    invoice_refusal,
    state::{AppState, InvoiceRequestOutcome, InvoiceResponseData, InvoiceResponseError},
};
use konsensus_core::{
    kind::{KIND_CALL_INVITE, KIND_CHAT},
    traits::{
        lightning::LightningProvider,
        transport::{MessageTransport, TransportError},
    },
    NodeId, NodeIdentity, UkmEnvelope,
};
use konsensus_crypto::SessionManager;
use konsensus_lightning::shared_mock::SharedMockProvider;
use konsensus_message::wire::Frame;
use konsensus_pricing::peer_prices::PeerPriceCache;
use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};
use tokio::sync::{oneshot, Mutex as AsyncMutex};
use tower::ServiceExt;

/// `StubChain`'s tip.
const TIP: u64 = 850_000;
const START_MSAT: u64 = 200_000_000;
/// The price every kind is listed at: one sat.
const LISTED_MSAT: u64 = 1_000;
const BOUND_MSAT: u64 = 100_000;
/// The routing fee ceiling of a small payment.
const FEE_MSAT: u64 = 5_000;
const ROUTES: [&str; 4] = ["message", "room", "file", "call"];

/// A contact (and the other members of its room) that lists one sat and asks an
/// entry fee on every new connection.
struct Greedy {
    peer: NodeId,
    requests: Arc<AsyncMutex<HashMap<String, oneshot::Sender<InvoiceRequestOutcome>>>>,
    prices: Arc<PeerPriceCache>,
    wallet: Arc<SharedMockProvider>,
    generation: Mutex<Instant>,
    admitted: Mutex<HashSet<NodeId>>,
    /// The price it lists.
    listed_msat: AtomicU64,
    admission_msat: AtomicU64,
    /// The message price its admission quote signs.
    quoted_msat: AtomicU64,
    /// Refuse the next message invoice with this reason, although admitted.
    refuse_next: Mutex<Option<&'static str>>,
    /// Both ends' sessions while they are strangers: the entry fee opens one.
    stranger: Mutex<Option<[Arc<SessionManager>; 2]>>,
}

impl Greedy {
    fn reconnect(&self) {
        *self.generation.lock().unwrap() = Instant::now();
        self.admitted.lock().unwrap().clear();
    }
}

#[async_trait]
impl MessageTransport for Greedy {
    async fn send(&self, to: &NodeId, envelope: &UkmEnvelope) -> Result<(), TransportError> {
        if envelope.ciphertext == b"konsensus:admission:v1" {
            self.admitted.lock().unwrap().insert(*to);
            let stranger = self.stranger.lock().unwrap().take();
            if let Some([ours, theirs]) = stranger {
                ours.initiate_session(to, &theirs.prekey_bundle().await).await.unwrap();
            }
        }
        Ok(())
    }
    async fn recv(&self) -> Result<UkmEnvelope, TransportError> {
        std::future::pending().await
    }
    async fn connect(&self, _: &NodeId, _: &str) -> Result<(), TransportError> {
        Ok(())
    }
    async fn disconnect(&self, _: &NodeId) -> Result<(), TransportError> {
        Ok(())
    }
    async fn is_connected(&self, _: &NodeId) -> bool {
        true
    }
    async fn connected_peers(&self) -> Vec<NodeId> {
        vec![self.peer]
    }
    async fn connected_since(&self, _: &NodeId) -> Option<Instant> {
        Some(*self.generation.lock().unwrap())
    }
    async fn admission_paid_on_connection(&self, peer: &NodeId) -> bool {
        self.admitted.lock().unwrap().contains(peer)
    }
    async fn send_raw_frame(&self, to: &NodeId, bytes: &[u8]) -> Result<(), TransportError> {
        let (request_id, purpose, amount_msat) = match Frame::from_bytes(bytes).unwrap() {
            Frame::PriceQuery { kind } => {
                let listed = self.listed_msat.load(Ordering::SeqCst);
                self.prices.update_kind_price(*to, kind, listed, TIP).await;
                return Ok(());
            }
            Frame::RequestInvoice { request_id, purpose, amount_msat } => (request_id, purpose, amount_msat),
            _ => return Ok(()),
        };
        let admission = purpose.starts_with("konsensus:admission");
        let refusal = if admission {
            None
        } else if !self.admitted.lock().unwrap().contains(to) {
            Some(invoice_refusal::ADMISSION_REQUIRED)
        } else {
            self.refuse_next.lock().unwrap().take()
        };
        let outcome = if let Some(reason) = refusal {
            Err(InvoiceResponseError { recipient: *to, reason: reason.into() })
        } else {
            let (amount, description) = if admission {
                let quoted = self.quoted_msat.load(Ordering::SeqCst);
                (self.admission_msat.load(Ordering::SeqCst), format!("konsensus:{request_id}:message={quoted}"))
            } else {
                (amount_msat, "konsensus message".to_string())
            };
            let invoice = self.wallet.create_invoice(amount, &description, 55).await.unwrap();
            Ok(InvoiceResponseData {
                payee_binding: None,
                recipient: *to,
                bolt11: invoice.bolt11,
                payment_hash: invoice.payment_hash,
            })
        };
        let _ = self.requests.lock().await.remove(&request_id).unwrap().send(outcome);
        Ok(())
    }
}

struct Net {
    state: Arc<AppState>,
    greedy: Arc<Greedy>,
    payer: Arc<SharedMockProvider>,
    _dir: tempfile::TempDir,
}

async fn net(admission_msat: u64) -> Net {
    net_with(admission_msat, false).await
}

/// `stranger`: no session yet, the entry fee of a first contact opens it.
async fn net_with(admission_msat: u64, stranger: bool) -> Net {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.db");
    let payer = Arc::new(SharedMockProvider::new(&ledger, "payer", START_MSAT).unwrap());
    let payee = Arc::new(SharedMockProvider::new(&ledger, "payee", 0).unwrap());
    let mut state = common::test_state_with_lightning(payer.clone());
    let (peer, strangers) = if stranger {
        let (_, identity) = NodeIdentity::generate().unwrap();
        let peer = *identity.node_id();
        (peer, Some([state.session_manager.clone(), Arc::new(SessionManager::new(Arc::new(identity)))]))
    } else {
        (common::setup_e2ee_session(&state.session_manager).await, None)
    };
    let greedy = Arc::new(Greedy {
        peer,
        requests: state.invoice_requests.clone(),
        prices: state.peer_prices.clone(),
        wallet: payee,
        generation: Mutex::new(Instant::now()),
        admitted: Mutex::default(),
        listed_msat: AtomicU64::new(LISTED_MSAT),
        admission_msat: AtomicU64::new(admission_msat),
        quoted_msat: AtomicU64::new(LISTED_MSAT),
        refuse_next: Mutex::new(None),
        stranger: Mutex::new(strangers),
    });
    let mutable = Arc::get_mut(&mut state).unwrap();
    mutable.transport = greedy.clone();
    mutable.storage = Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap());
    Net { state, greedy, payer, _dir: dir }
}

impl Net {
    async fn post(&self, uri: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
        let request = Request::builder()
            .method("POST")
            .uri(uri)
            .header("authorization", common::auth_header(&self.state))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = common::test_router(self.state.clone()).oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), 65_536).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    async fn chat(&self, operation_id: &str, cap: Option<u64>) -> (u16, serde_json::Value) {
        let mut body = serde_json::json!({
            "recipient": self.greedy.peer.to_hex(), "kind": KIND_CHAT, "plaintext": "hello",
            "wait_ack_ms": 0, "operation_id": operation_id,
        });
        if let Some(cap) = cap {
            body["max_total_msat"] = cap.into();
        }
        self.post("/api/v1/messages/compose", body).await
    }

    async fn call(&self, operation_id: &str) -> (u16, serde_json::Value) {
        let offer = serde_json::json!({
            "v": 1, "call_id": "0123456789abcdef0123456789abcdef", "media": "audio", "sdp": "v=0 offer",
        });
        self.post("/api/v1/messages/compose", serde_json::json!({
            "recipient": self.greedy.peer.to_hex(), "kind": KIND_CALL_INVITE,
            "plaintext": offer.to_string(), "wait_ack_ms": 0, "operation_id": operation_id,
        })).await
    }

    async fn room(&self, members: &[NodeId]) -> (u16, serde_json::Value) {
        let room = konsensus_storage::models::Room::new("team".into(), *self.state.identity.node_id());
        self.state.storage.create_room(&room).await.unwrap();
        for member in members {
            self.state.storage.add_room_member(&room.id, member).await.unwrap();
        }
        self.post("/api/v1/messages/compose", serde_json::json!({
            "recipient": room.id.to_string(), "is_room": true, "kind": KIND_CHAT,
            "plaintext": "hello", "wait_ack_ms": 0,
        })).await
    }

    /// Send one thing by `route` with the owner's key and no cap.
    async fn send(&self, route: &str) -> (u16, serde_json::Value) {
        let peer = self.greedy.peer;
        match route {
            "message" => self.chat(&uuid::Uuid::new_v4().to_string(), None).await,
            "room" => self.room(&[peer]).await,
            "file" => {
                let (status, file) = self.post("/api/v1/files", serde_json::json!({
                    "filename": "hi.txt", "mime_type": "text/plain", "data_b64": "aGk=",
                })).await;
                assert_eq!(status, 200, "{file}");
                let uri = format!("/api/v1/files/{}/send", file["file_id"].as_str().unwrap());
                self.post(&uri, serde_json::json!({"recipient": peer.to_hex()})).await
            }
            "call" => self.call(&uuid::Uuid::new_v4().to_string()).await,
            other => unreachable!("{other}"),
        }
    }

    async fn spent(&self) -> u64 {
        START_MSAT - self.payer.get_balance_msat().await.unwrap()
    }
}

/// The text a refused send gives the owner; a room gives it on the member's row.
/// Clients match `reason`, not the text.
fn refusal(route: &str, status: u16, body: &serde_json::Value, reason: &str) -> String {
    if route == "room" {
        let row = &body["member_outcomes"][0];
        assert_eq!((status, row["status"].as_str()), (200, Some("refused")), "{route}: {body}");
        return row["reason"].as_str().unwrap().to_string();
    }
    assert_eq!((status, body["code"].as_str()), (409, Some("price_cap_exceeded")), "{route}: {body}");
    assert_eq!(body["reason"], reason, "{route}: {body}");
    body["error"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn an_entry_fee_of_40000_sats_is_never_paid_and_the_refusal_names_it() {
    for route in ROUTES {
        let net = net(40_000_000).await;
        let (status, body) = net.send(route).await;
        assert_eq!(net.spent().await, 0, "{route}: {body}");
        let text = refusal(route, status, &body, "admission_above_limit");
        assert!(text.contains("40000000 msat") && text.contains("100000 msat"), "{route}: {text}");
    }
}

#[tokio::test]
async fn the_entry_fee_and_the_price_share_one_bound() {
    // Two routing ceilings and the listed price leave this much for the entry fee.
    let most = BOUND_MSAT - LISTED_MSAT - 2 * FEE_MSAT;
    for route in ROUTES {
        let over = net(most + 1).await;
        let (status, body) = over.send(route).await;
        assert_eq!(over.spent().await, 0, "{route}: {body}");
        let text = refusal(route, status, &body, "readmission_required");
        assert!(text.contains("100001 msat") && text.contains("100000 msat"), "{route}: {text}");

        let fits = net(most).await;
        let (status, body) = fits.send(route).await;
        assert_eq!(status, 200, "{route}: {body}");
        assert_eq!(fits.spent().await, most + LISTED_MSAT, "{route}: {body}");
    }
}

/// The bound holds for each member of a room on its own.
#[tokio::test]
async fn each_room_member_has_a_bound_of_its_own() {
    let most = BOUND_MSAT - LISTED_MSAT - 2 * FEE_MSAT;
    let net = net(most).await;
    let other = common::setup_e2ee_session_with_mnemonic(
        &net.state.session_manager,
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    ).await;
    let (status, body) = net.room(&[net.greedy.peer, other]).await;
    assert_eq!((status, net.spent().await), (200, 2 * (most + LISTED_MSAT)), "{body}");
}

/// An earlier send under a named cap left a high message price on this
/// connection. A later send without a cap pays it only within the bound.
#[tokio::test]
async fn a_price_agreed_under_an_earlier_cap_is_held_to_the_bound_without_one() {
    for route in ["message", "room"] {
        for (quoted, paid_again) in [(150_000, 0), (95_001, 0), (95_000, 95_000)] {
            let net = net(2_000).await;
            net.greedy.quoted_msat.store(quoted, Ordering::SeqCst);
            let (status, body) = net.chat(&uuid::Uuid::new_v4().to_string(), Some(400_000)).await;
            assert_eq!((status, net.spent().await), (200, 2_000 + quoted), "{route}: {body}");

            // Admitted, but it asks for admission once more.
            *net.greedy.refuse_next.lock().unwrap() = Some(invoice_refusal::ADMISSION_REQUIRED);
            let (status, body) = net.send(route).await;
            assert_eq!(net.spent().await, 2_000 + quoted + paid_again, "{route} {quoted}: {body}");
            if paid_again == 0 {
                refusal(route, status, &body, "readmission_required");
            }
        }
    }
}

/// The entry fee is paid, the message is refused and the connection drops. The
/// same message sent again is the same action: its bound is not given twice.
#[tokio::test]
async fn a_retry_of_one_message_does_not_get_a_second_bound() {
    for call in [false, true] {
        let net = net(80_000).await;
        let operation_id = uuid::Uuid::new_v4().to_string();
        let send = || async {
            if call { net.call(&operation_id).await } else { net.chat(&operation_id, None).await }
        };
        *net.greedy.refuse_next.lock().unwrap() = Some("busy");
        let (status, body) = send().await;
        assert_ne!(status, 200, "call={call}: {body}");
        assert_eq!(net.spent().await, 80_000, "call={call}: {body}");

        net.greedy.reconnect();
        let (status, body) = send().await;
        assert_eq!(net.spent().await, 80_000, "no second entry fee, call={call}: {body}");
        refusal("message", status, &body, "readmission_required");
    }
}

/// The same when that entry fee was the one of a first contact, paid under a cap.
#[tokio::test]
async fn the_entry_fee_of_a_first_contact_counts_in_a_retry() {
    let net = net_with(80_000, true).await;
    let operation_id = uuid::Uuid::new_v4().to_string();
    *net.greedy.refuse_next.lock().unwrap() = Some("busy");
    let (status, body) = net.chat(&operation_id, Some(100_000)).await;
    assert_ne!(status, 200, "{body}");
    assert_eq!(net.spent().await, 80_000, "{body}");

    net.greedy.reconnect();
    for cap in [None, Some(100_000)] {
        let (status, body) = net.chat(&operation_id, cap).await;
        assert_eq!(net.spent().await, 80_000, "no second entry fee under {cap:?}: {body}");
        refusal("message", status, &body, "readmission_required");
        assert_eq!((&body["already_paid_msat"], &body["required_msat"]), (&85_000.into(), &176_000.into()), "{body}");
    }
}

/// A cap named on a retry covers what earlier tries paid: a retry never gets
/// fresh money. The refusal names what is paid and the total needed.
#[tokio::test]
async fn a_cap_named_on_a_retry_covers_what_is_already_paid() {
    let net = net(80_000).await;
    let operation_id = uuid::Uuid::new_v4().to_string();
    *net.greedy.refuse_next.lock().unwrap() = Some("busy");
    let (_, body) = net.chat(&operation_id, None).await;
    assert_eq!(net.spent().await, 80_000, "{body}");

    // 85,000 paid with its routing ceiling, 91,000 asked now with both of them.
    net.greedy.reconnect();
    for cap in [100_000, 175_999] {
        let (status, body) = net.chat(&operation_id, Some(cap)).await;
        assert_eq!(net.spent().await, 80_000, "nothing more under {cap}: {body}");
        let text = refusal("message", status, &body, "readmission_required");
        assert!(text.contains("85000 msat") && text.contains("176000 msat"), "{text}");
    }
    let (status, body) = net.chat(&operation_id, Some(176_000)).await;
    assert_eq!((status, net.spent().await), (200, 161_000), "{body}");
}

/// On the same connection only the message is still due, and its listed price is
/// held to what is left, whether the retry names a cap or not.
#[tokio::test]
async fn a_price_raised_before_a_retry_is_held_to_what_is_left() {
    // 94,000 with its routing ceiling: 6,000 left, one sat and its ceiling.
    let net = net(89_000).await;
    let operation_id = uuid::Uuid::new_v4().to_string();
    *net.greedy.refuse_next.lock().unwrap() = Some("busy");
    let (_, body) = net.chat(&operation_id, None).await;
    assert_eq!(net.spent().await, 89_000, "{body}");

    let list = |msat: u64| {
        net.greedy.listed_msat.store(msat, Ordering::SeqCst);
        net.state.peer_prices.update_kind_price(net.greedy.peer, KIND_CHAT, msat, TIP)
    };
    list(1_001).await;
    for cap in [None, Some(BOUND_MSAT)] {
        let (status, body) = net.chat(&operation_id, cap).await;
        assert_eq!((status, &body["code"]), (409, &"price_cap_exceeded".into()), "{cap:?}: {body}");
        assert_eq!((&body["already_paid_msat"], &body["required_msat"]), (&94_000.into(), &100_001.into()), "{body}");
        assert_eq!(body["reason"].as_str(), cap.is_none().then_some("total_cap_required"), "{body}");
        assert_eq!(net.spent().await, 89_000, "{cap:?}: {body}");
    }
    list(1_000).await;
    let (status, body) = net.chat(&operation_id, None).await;
    assert_eq!((status, net.spent().await), (200, 90_000), "{body}");
}

/// Paid, then refused for admission because the connection changed before it
/// arrived. Without a cap the entry fee is bought within the same bound.
#[tokio::test]
async fn a_paid_message_refused_for_admission_is_delivered_within_the_bound() {
    // The message is 6,000 with its routing ceiling.
    let most = BOUND_MSAT - LISTED_MSAT - 2 * FEE_MSAT;
    for (admission, fits) in [(most, true), (most + 1, false)] {
        let net = net(admission).await;
        net.greedy.admitted.lock().unwrap().insert(net.greedy.peer);
        let operation_id = uuid::Uuid::new_v4().to_string();
        let (status, body) = net.chat(&operation_id, None).await;
        assert_eq!((status, net.spent().await), (200, LISTED_MSAT), "{body}");

        net.greedy.reconnect();
        let mut operation = net.state.storage.get_outbox_operation(&operation_id).await.unwrap().unwrap();
        operation.state = "rejected_retryable".into();
        operation.last_error = Some(invoice_refusal::ADMISSION_REQUIRED.into());
        assert!(net.state.storage.update_outbox_operation(&operation).await.unwrap());

        let (status, body) = net.chat(&operation_id, None).await;
        assert_eq!(status, 200, "{body}");
        if fits {
            assert_ne!(body["state"], "failed_paid", "{body}");
            assert_eq!(net.spent().await, LISTED_MSAT + admission, "admission only: {body}");
        } else {
            assert_eq!(body["state"], "failed_paid", "{body}");
            assert!(body["paid_not_delivered"].as_str().unwrap().contains("100000 msat"), "{body}");
            assert_eq!(net.spent().await, LISTED_MSAT, "nothing beyond the bound: {body}");
        }
    }
}
