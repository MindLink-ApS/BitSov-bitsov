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
    kind::{
        is_porch_kind, KIND_CALL_ANSWER, KIND_CALL_BLOCK, KIND_CALL_HANGUP, KIND_CALL_INVITE, KIND_CHAT,
        KIND_PAGE_REQUEST, KIND_PAGE_RESPONSE, KIND_WEB_MANIFEST,
    },
    payloads::{call, content::{PageStatus, PORCH_QUOTE_CAPABILITY}},
    traits::{
        lightning::LightningProvider,
        transport::{ConnectedPeerInfo, MessageTransport, TransportError},
    },
    MessageId, NodeId, NodeIdentity, UkmEnvelope,
};
use konsensus_crypto::SessionManager;
use konsensus_lightning::shared_mock::SharedMockProvider;
use konsensus_message::wire::Frame;
use konsensus_pricing::peer_prices::PeerPriceCache;
use konsensus_storage::{SqliteStorage, Storage};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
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
const CALL: &str = "0123456789abcdef0123456789abcdef";
const ROUTES: [&str; 4] = ["message", "room", "file", "call"];

/// A contact (and the other members of its room) that lists one sat and asks an
/// entry fee on every new connection.
struct Greedy {
    ours: NodeId,
    peer: NodeId,
    storage: Arc<SqliteStorage>,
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
    /// The connection changes as the next paid envelopes arrive, this many of
    /// them: each is refused for admission, unredeemed.
    refuse_paid: AtomicU64,
    /// The connection is admitted again right after such a refusal.
    admit_after_refusal: AtomicBool,
    /// The next proof of a paid entry fee does not get there.
    lose_proof: AtomicBool,
    /// Every paid envelope that arrived, in order.
    arrived: Mutex<Vec<MessageId>>,
    /// Both ends' sessions while they are strangers: the entry fee opens one.
    stranger: Mutex<Option<[Arc<SessionManager>; 2]>>,
    /// Every invoice asked of it, admission or message.
    invoices: AtomicU64,
    /// Our session with it is gone once it gets the frame named here.
    drop_session: Mutex<Option<(DropAt, Arc<SessionManager>)>>,
}

/// The frame a session goes away with.
#[derive(Clone, Copy, Debug, PartialEq)]
enum DropAt {
    PriceQuery,
    Invoice,
}

impl Greedy {
    fn reconnect(&self) {
        *self.generation.lock().unwrap() = Instant::now();
        self.admitted.lock().unwrap().clear();
    }

    async fn lose_session(&self, to: &NodeId, at: DropAt) {
        let lost = self.drop_session.lock().unwrap().take_if(|(when, _)| *when == at);
        if let Some((_, sessions)) = lost {
            assert!(sessions.remove_session(to).await, "a session to lose at {at:?}");
        }
    }
}

#[async_trait]
impl MessageTransport for Greedy {
    async fn send(&self, to: &NodeId, envelope: &UkmEnvelope) -> Result<(), TransportError> {
        if envelope.ciphertext != b"konsensus:admission:v1" {
            self.arrived.lock().unwrap().push(envelope.id);
            if self.refuse_paid.load(Ordering::SeqCst) > 0 {
                self.refuse_paid.fetch_sub(1, Ordering::SeqCst);
                // What the refusal receipt of a node does.
                self.reconnect();
                let reason = invoice_refusal::ADMISSION_REQUIRED;
                assert!(self.storage.reject_pending(&envelope.id, to, &self.ours, reason, false).await.unwrap());
                self.storage.set_pending_retry_after(to, Some(&envelope.id), reason, i64::MAX).await.unwrap();
                if self.admit_after_refusal.load(Ordering::SeqCst) {
                    self.admitted.lock().unwrap().insert(*to);
                }
            }
        } else if self.lose_proof.swap(false, Ordering::SeqCst) {
            return Err(TransportError::NotConnected("proof lost".into()));
        } else {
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
    async fn peer_info(&self, _: &NodeId) -> Option<ConnectedPeerInfo> {
        let capabilities = [PORCH_QUOTE_CAPABILITY, call::FREE_REPLY_CAPABILITY]
            .map(|name| format!("Custom(\"{name}\")")).to_vec();
        Some(ConnectedPeerInfo { tier: "T1".into(), capabilities })
    }
    async fn admission_paid_on_connection(&self, peer: &NodeId) -> bool {
        self.admitted.lock().unwrap().contains(peer)
    }
    async fn send_raw_frame(&self, to: &NodeId, bytes: &[u8]) -> Result<(), TransportError> {
        let (request_id, purpose, amount_msat) = match Frame::from_bytes(bytes).unwrap() {
            Frame::PriceQuery { kind } => {
                self.lose_session(to, DropAt::PriceQuery).await;
                let listed = self.listed_msat.load(Ordering::SeqCst);
                self.prices.update_kind_price(*to, kind, listed, TIP).await;
                return Ok(());
            }
            Frame::PorchQuoteRequest { request_id, path } => {
                let listed = self.listed_msat.load(Ordering::SeqCst);
                konsensus_api::handlers::browse::receive_quote(
                    self.ours, *to, request_id, path, PageStatus::Ok, Some(listed), false);
                return Ok(());
            }
            Frame::RequestInvoice { request_id, purpose, amount_msat } => (request_id, purpose, amount_msat),
            _ => return Ok(()),
        };
        self.invoices.fetch_add(1, Ordering::SeqCst);
        self.lose_session(to, DropAt::Invoice).await;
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

fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Its connection is already admitted.
async fn admitted(admission_msat: u64) -> Net {
    let net = net(admission_msat).await;
    net.greedy.admitted.lock().unwrap().insert(net.greedy.peer);
    net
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
    let storage = Arc::new(SqliteStorage::in_memory().await.unwrap());
    let greedy = Arc::new(Greedy {
        ours: *state.identity.node_id(),
        peer,
        storage: storage.clone(),
        requests: state.invoice_requests.clone(),
        prices: state.peer_prices.clone(),
        wallet: payee,
        generation: Mutex::new(Instant::now()),
        admitted: Mutex::default(),
        listed_msat: AtomicU64::new(LISTED_MSAT),
        admission_msat: AtomicU64::new(admission_msat),
        quoted_msat: AtomicU64::new(LISTED_MSAT),
        refuse_next: Mutex::new(None),
        refuse_paid: AtomicU64::new(0),
        admit_after_refusal: AtomicBool::new(false),
        lose_proof: AtomicBool::new(false),
        arrived: Mutex::default(),
        stranger: Mutex::new(strangers),
        invoices: AtomicU64::new(0),
        drop_session: Mutex::new(None),
    });
    let mutable = Arc::get_mut(&mut state).unwrap();
    mutable.transport = greedy.clone();
    mutable.storage = storage;
    Net { state, greedy, payer, _dir: dir }
}

impl Net {
    async fn post(&self, uri: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
        self.request("POST", uri, body).await
    }

    async fn request(&self, method: &str, uri: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
        let request = Request::builder()
            .method(method)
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
        self.chat_under(operation_id, serde_json::json!({ "max_total_msat": cap })).await
    }

    async fn chat_under(&self, operation_id: &str, caps: serde_json::Value) -> (u16, serde_json::Value) {
        self.compose(operation_id, KIND_CHAT, "hello", caps).await
    }

    async fn compose(&self, operation_id: &str, kind: u16, plaintext: &str, caps: serde_json::Value)
        -> (u16, serde_json::Value) {
        let mut body = serde_json::json!({
            "recipient": self.greedy.peer.to_hex(), "kind": kind, "plaintext": plaintext,
            "wait_ack_ms": 0, "operation_id": operation_id,
        });
        body.as_object_mut().unwrap().extend(caps.as_object().unwrap().clone());
        self.post("/api/v1/messages/compose", body).await
    }

    async fn call(&self, operation_id: &str, cap: Option<u64>) -> (u16, serde_json::Value) {
        let offer = serde_json::json!({
            "v": 1, "call_id": CALL, "media": "audio", "sdp": "v=0 offer",
        });
        let caps = serde_json::json!({ "max_total_msat": cap });
        self.compose(operation_id, KIND_CALL_INVITE, &offer.to_string(), caps).await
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
            "call" => self.call(&uuid::Uuid::new_v4().to_string(), None).await,
            other => unreachable!("{other}"),
        }
    }

    /// The one paid envelope arrived twice: refused, then sent again.
    fn assert_resent(&self, body: &serde_json::Value) {
        let arrived = self.greedy.arrived.lock().unwrap().clone();
        assert!(arrived.len() == 2 && arrived[0] == arrived[1], "sent again: {arrived:?} {body}");
        assert_eq!(body["state"], "sent", "{body}");
    }

    /// It arrived once, was refused and is never sent again.
    async fn assert_paid_not_delivered(&self, body: &serde_json::Value, why: &str) {
        assert_eq!(body["state"], "failed_paid", "{body}");
        assert!(body["paid_not_delivered"].as_str().is_some_and(|text| text.contains(why)), "{body}");
        assert_eq!(self.greedy.arrived.lock().unwrap().len(), 1, "{body}");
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
            if call { net.call(&operation_id, None).await } else { net.chat(&operation_id, None).await }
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
/// arrived. Without a cap the entry fee is bought within the same bound, and the
/// same paid envelope is sent again.
#[tokio::test]
async fn a_paid_message_refused_for_admission_is_delivered_within_the_bound() {
    // The message is 6,000 with its routing ceiling.
    let most = BOUND_MSAT - LISTED_MSAT - 2 * FEE_MSAT;
    for (admission, fits) in [(most, true), (most + 1, false)] {
        let net = admitted(admission).await;
        net.greedy.refuse_paid.store(1, Ordering::SeqCst);
        let (status, body) = net.chat(&new_id(), None).await;
        assert_eq!(status, 200, "{body}");
        if fits {
            assert_eq!(net.spent().await, LISTED_MSAT + admission, "admission only: {body}");
            net.assert_resent(&body);
        } else {
            net.assert_paid_not_delivered(&body, "100000 msat paid without max_total_msat").await;
        }
    }
}

/// The kinds that never buy an entry fee: all porch traffic and a call block.
const NEVER_READMITTED: [u16; 4] = [KIND_PAGE_REQUEST, KIND_PAGE_RESPONSE, KIND_WEB_MANIFEST, KIND_CALL_BLOCK];

/// What `kind` of [`NEVER_READMITTED`] sends; a call block needs its live call.
async fn plaintext_of(net: &Net, kind: u16) -> String {
    if is_porch_kind(kind) {
        return serde_json::json!({
            "request_id": new_id(), "path": "/front-door.json", "method": "GET", "accept": ["text/plain"],
        }).to_string();
    }
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let offered = call::reserve(None, KIND_CALL_INVITE, "offer", "hash", now).unwrap();
    let live = call::receive(Some(call::commit(offered, "offer", now).unwrap()), 401, None, now).unwrap();
    net.state.storage.call_put(&net.greedy.peer, CALL, &live).await.unwrap();
    serde_json::json!({ "call_id": CALL, "seq": 0 }).to_string()
}

/// Porch traffic and a call block never buy an entry fee: the send forbids it, so
/// the recovery of the paid envelope does too, whatever cap was named. On a
/// connection that is admitted already it is sent again for free.
#[tokio::test]
async fn a_paid_porch_read_or_call_block_never_buys_an_entry_fee() {
    for (kind, cap, admitted_again) in NEVER_READMITTED.into_iter()
        .flat_map(|kind| [(kind, None, false), (kind, Some(BOUND_MSAT), false), (kind, None, true)])
    {
        let net = admitted(40_000).await;
        let plaintext = plaintext_of(&net, kind).await;
        net.greedy.refuse_paid.store(1, Ordering::SeqCst);
        net.greedy.admit_after_refusal.store(admitted_again, Ordering::SeqCst);
        let caps = serde_json::json!({ "max_total_msat": cap });
        let (status, body) = net.compose(&new_id(), kind, &plaintext, caps).await;
        assert_eq!(net.spent().await, LISTED_MSAT, "kind {kind} under {cap:?} pays its price only: {body}");
        assert_eq!(status, 200, "kind {kind} under {cap:?}: {body}");
        if admitted_again {
            net.assert_resent(&body);
        } else {
            net.assert_paid_not_delivered(&body, "never pays admission again").await;
        }
    }
}

/// Nor before it is paid, neither to a contact after a reconnect nor to a stranger.
#[tokio::test]
async fn porch_traffic_buys_no_entry_fee_before_it_is_paid() {
    for kind in [KIND_PAGE_REQUEST, KIND_PAGE_RESPONSE, KIND_WEB_MANIFEST] {
        for (stranger, reason) in [(false, "readmission_required"), (true, "porch_knock_first")] {
            for cap in [None, Some(BOUND_MSAT)] {
                let net = net_with(40_000, stranger).await;
                let plaintext = plaintext_of(&net, kind).await;
                let caps = serde_json::json!({ "max_total_msat": cap });
                let (status, body) = net.compose(&new_id(), kind, &plaintext, caps).await;
                assert_eq!(net.spent().await, 0, "kind {kind}, stranger {stranger}, {cap:?}: {body}");
                assert_eq!((status, &body["reason"]), (409, &reason.into()), "kind {kind}, {cap:?}: {body}");
            }
        }
    }
}

/// A call block to a node there is no session with is refused before anything is
/// asked or paid, whatever total it names: a call never pays a first contact.
#[tokio::test]
async fn a_capped_call_block_without_a_session_is_refused_before_any_payment() {
    for cap in [None, Some(BOUND_MSAT), Some(1_000_000)] {
        let net = net_with(40_000, true).await;
        let block = plaintext_of(&net, KIND_CALL_BLOCK).await;
        let id = new_id();
        let caps = serde_json::json!({ "max_total_msat": cap });
        let (status, body) = net.compose(&id, KIND_CALL_BLOCK, &block, caps).await;
        assert_eq!((status, &body["reason"]), (400, &"call_needs_contact".into()), "{cap:?}: {body}");
        assert_eq!(net.greedy.invoices.load(Ordering::SeqCst), 0, "{cap:?}: no invoice is asked: {body}");
        assert!(net.payer.list_payments(10).await.unwrap().is_empty(), "{cap:?}: nothing is paid: {body}");
        assert!(net.greedy.arrived.lock().unwrap().is_empty(), "{cap:?}: {body}");
        let op = net.state.storage.get_outbox_operation(&id).await.unwrap().expect("journaled");
        assert_eq!((op.settled_msat, op.payment_hash, op.admission_payment_hash), (0, None, None), "{cap:?}: {body}");
    }
}

/// The session goes away while the block is being sent: the block costs its own
/// price or nothing, never an entry fee.
#[tokio::test]
async fn a_call_block_whose_session_drops_mid_send_buys_no_entry_fee() {
    for (at, is_admitted, invoices, spent, status) in [
        // Before it is encrypted: nothing is asked.
        (DropAt::PriceQuery, true, 0, 0, 400),
        (DropAt::PriceQuery, false, 0, 0, 400),
        // As its invoice is asked: refused where the connection is not admitted.
        (DropAt::Invoice, false, 1, 0, 409),
        (DropAt::Invoice, true, 1, LISTED_MSAT, 200),
    ] {
        for cap in [None, Some(BOUND_MSAT)] {
            let net = if is_admitted { admitted(40_000).await } else { net(40_000).await };
            let block = plaintext_of(&net, KIND_CALL_BLOCK).await;
            *net.greedy.drop_session.lock().unwrap() = Some((at, net.state.session_manager.clone()));
            let caps = serde_json::json!({ "max_total_msat": cap });
            let (code, body) = net.compose(&new_id(), KIND_CALL_BLOCK, &block, caps).await;
            let case = format!("{at:?}, admitted {is_admitted}, {cap:?}: {body}");
            assert!(net.greedy.drop_session.lock().unwrap().is_none(), "the session was lost, {case}");
            assert!(!net.state.session_manager.has_session(&net.greedy.peer).await, "{case}");
            assert_eq!(net.spent().await, spent, "{case}");
            assert_eq!((code, net.greedy.invoices.load(Ordering::SeqCst)), (status, invoices), "{case}");
        }
    }
}

/// One total covers an event for all its attendees. What is left after each falls by
/// the entry fee, the message and the routing ceilings of both: 12,000 here, not 7,000.
#[tokio::test]
async fn the_total_of_a_calendar_event_counts_entry_fees_and_their_routing_ceilings() {
    let one = LISTED_MSAT + 1_000 + 2 * FEE_MSAT;
    let message = LISTED_MSAT + FEE_MSAT;
    // Which attendees are admitted already (the others ask an entry fee), the total,
    // how many are paid, and what is spent.
    let cases: [(&[bool], u64, usize, u64); 7] = [
        // 5,000 is left after the first, and a message is 6,000.
        (&[false, true], 17_000, 1, 2_000),
        (&[false, true], one + message - 1, 1, 2_000),
        (&[false, true], one + message, 2, 3_000),
        (&[false, false], 2 * one - 1, 1, 2_000),
        (&[false, false], 2 * one, 2, 4_000),
        (&[false, false, true], 2 * one + message - 1, 2, 4_000),
        (&[false, false, true], 2 * one + message, 3, 5_000),
    ];
    for method in ["POST", "PUT"] {
        for (admitted, cap, paid, spent) in cases {
            let net = net(1_000).await;
            net.greedy.quoted_msat.store(LISTED_MSAT, Ordering::SeqCst);
            let mut attendees = vec![net.greedy.peer];
            for words in [
                "legal winner thank year wave sausage worth useful legal winner thank yellow",
                "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
            ] {
                attendees.push(common::setup_e2ee_session_with_mnemonic(&net.state.session_manager, words).await);
            }
            attendees.truncate(admitted.len());
            for (attendee, _) in attendees.iter().zip(admitted).filter(|(_, admitted)| **admitted) {
                net.greedy.admitted.lock().unwrap().insert(*attendee);
            }
            let names: Vec<_> = attendees.iter().map(NodeId::to_hex).collect();
            let (uri, body) = if method == "POST" {
                ("/api/v1/calendar/events", serde_json::json!({
                    "title": "Standup", "start": 1_700_000_000_000_u64, "end": 1_700_003_600_000_u64,
                    "tz": "UTC", "attendees": names, "max_total_msat": cap,
                }))
            } else {
                net.state.storage.store_calendar_event(&konsensus_storage::calendar::CalendarEventRecord {
                    id: "standup".into(), message_id: None, organizer: net.greedy.ours.to_hex(),
                    title: "Standup".into(), description: None,
                    start_ms: 1_700_000_000_000, end_ms: 1_700_003_600_000, tz: "UTC".into(), location: None,
                    attendees_json: serde_json::to_string(&names).unwrap(), recurrence_json: None,
                    color: None, created_at: String::new(), parent_id: None,
                }).await.unwrap();
                ("/api/v1/calendar/events/standup", serde_json::json!({ "title": "Later", "max_total_msat": cap }))
            };
            let (status, body) = net.request(method, uri, body).await;
            let case = format!("{method}, admitted {admitted:?}, {cap}: {body}");
            assert_eq!(status, 200, "{case}");
            assert_eq!(net.spent().await, spent, "{case}");
            assert_eq!(body["amount_msat"], spent, "{case}");
            assert_eq!(body["delivered_to"].as_array().unwrap().len(), paid, "{case}");
            assert_eq!(net.greedy.arrived.lock().unwrap().len(), paid, "{case}");
            assert_eq!(body["failures"].as_array().unwrap().len(), attendees.len() - paid, "{case}");
            for failure in body["failures"].as_array().unwrap() {
                assert_eq!((&failure["payment"], &failure["amount_msat"]), (&"refused".into(), &0.into()), "{case}");
            }
            // What was authorized, routing ceilings included, stays within the total.
            let ceilings = body["max_routing_fee_msat"].as_u64().unwrap();
            assert!(spent + ceilings <= cap, "{case}");
        }
    }
}

/// The answer or decline of a call that both nodes send for free costs nothing, also
/// when the caller refuses it and asks for an entry fee.
#[tokio::test]
async fn a_free_call_reply_never_buys_an_entry_fee() {
    for (kind, cap, admitted_again) in [KIND_CALL_ANSWER, KIND_CALL_HANGUP].into_iter()
        .flat_map(|kind| [(kind, None, false), (kind, Some(BOUND_MSAT), false), (kind, None, true)])
    {
        let mut net = admitted(40_000).await;
        net.state = Arc::new(AppState { call_reply_free: true, ..(*net.state).clone() });
        let (store, peer) = (net.state.storage.clone(), net.greedy.peer);
        let offer = serde_json::json!({ "v": 1, "call_id": CALL, "sdp": "offer", "media": "audio" }).to_string();
        konsensus_api::calls::admit_incoming(
            store.as_ref(), net.state.identity.node_id(), &peer, KIND_CALL_INVITE, Some(&offer),
        ).await.unwrap();
        let ringing = store.call_get(&peer, CALL).await.unwrap().unwrap()
            .device_fetched(konsensus_api::calls::now_ms()).unwrap();
        store.call_put(&peer, CALL, &ringing).await.unwrap();
        let reply = if kind == KIND_CALL_ANSWER {
            serde_json::json!({ "v": 1, "call_id": CALL, "sdp": "answer" })
        } else {
            serde_json::json!({ "v": 1, "call_id": CALL, "reason": "declined" })
        };
        net.greedy.refuse_paid.store(1, Ordering::SeqCst);
        net.greedy.admit_after_refusal.store(admitted_again, Ordering::SeqCst);
        let caps = serde_json::json!({ "max_total_msat": cap });
        let (status, body) = net.compose(&new_id(), kind, &reply.to_string(), caps).await;
        assert_eq!(net.spent().await, 0, "a free reply, kind {kind} under {cap:?}: {body}");
        assert_eq!(status, 200, "kind {kind} under {cap:?}: {body}");
        if admitted_again {
            net.assert_resent(&body);
        } else {
            assert_eq!((&body["state"], &body["paid"]), (&"failed_paid".into(), &false.into()), "{body}");
            assert_eq!(net.greedy.arrived.lock().unwrap().len(), 1, "never sent again: {body}");
        }
    }
}

/// The first try names no cap and pays nothing. The retry that pays names 30,000
/// for everything, and its recovery is held to that, not to the bound of a send
/// without a cap. Its routing ceiling holds there too.
#[tokio::test]
async fn the_recovery_of_a_paid_message_is_held_to_the_cap_of_the_try_that_paid() {
    for (routing, admission, fits) in [
        (None, 19_000, true),
        (None, 19_001, false),
        (None, 40_000, false),
        (Some(0), 29_000, true),
        (Some(0), 29_001, false),
    ] {
        let net = admitted(admission).await;
        let operation_id = new_id();
        *net.greedy.refuse_next.lock().unwrap() = Some("busy");
        let (_, body) = net.chat(&operation_id, None).await;
        assert_eq!((net.spent().await, &body["state"]), (0, &"released".into()), "{body}");

        net.greedy.refuse_paid.store(1, Ordering::SeqCst);
        let caps = serde_json::json!({ "max_total_msat": 30_000, "max_routing_fee_msat": routing });
        let (status, body) = net.chat_under(&operation_id, caps).await;
        assert_eq!(status, 200, "{body}");
        if fits {
            assert_eq!(net.spent().await, LISTED_MSAT + admission, "{routing:?} {admission}: {body}");
            net.assert_resent(&body);
        } else {
            assert_eq!(net.spent().await, LISTED_MSAT, "nothing above 30000, {routing:?} {admission}: {body}");
            net.assert_paid_not_delivered(&body, "cap of 30000 msat").await;
        }
    }
}

/// The other way round: the retry names the larger total the refusal asked for, so
/// a message it paid is not left undelivered on the bound of the first try.
#[tokio::test]
async fn a_message_paid_under_the_larger_cap_of_a_retry_is_delivered() {
    // Two entry fees and the message are 176,000 with their routing ceilings, and
    // the third entry fee is 85,000.
    for (cap, fits) in [(261_000, true), (260_999, false)] {
        let net = net(80_000).await;
        let operation_id = new_id();
        *net.greedy.refuse_next.lock().unwrap() = Some("busy");
        let (_, body) = net.chat(&operation_id, None).await;
        assert_eq!(net.spent().await, 80_000, "{body}");

        net.greedy.reconnect();
        net.greedy.refuse_paid.store(1, Ordering::SeqCst);
        let (status, body) = net.chat(&operation_id, Some(cap)).await;
        assert_eq!(status, 200, "{body}");
        if fits {
            net.assert_resent(&body);
            assert_eq!(net.spent().await, 241_000, "{body}");
        } else {
            assert_eq!(net.spent().await, 161_000, "{body}");
            net.assert_paid_not_delivered(&body, "cap of 260999 msat").await;
        }
    }
}

/// A connection that is admitted already costs nothing, also when the cap the
/// message was paid under is used up.
#[tokio::test]
async fn a_paid_message_is_sent_again_on_an_admitted_connection_for_free() {
    let net = admitted(40_000).await;
    net.greedy.refuse_paid.store(1, Ordering::SeqCst);
    net.greedy.admit_after_refusal.store(true, Ordering::SeqCst);
    let (status, body) = net.chat(&new_id(), Some(LISTED_MSAT + FEE_MSAT)).await;
    assert_eq!((status, net.spent().await), (200, LISTED_MSAT), "{body}");
    net.assert_resent(&body);
}

/// The routing fee of an earlier entry fee counts at the ceiling it was paid
/// under, also after a retry that names a lower one.
#[tokio::test]
async fn a_lower_routing_ceiling_on_a_retry_does_not_lower_what_is_already_paid() {
    let net = net_with(80_000, true).await;
    let operation_id = new_id();
    *net.greedy.refuse_next.lock().unwrap() = Some("busy");
    let (_, body) = net.chat(&operation_id, Some(100_000)).await;
    assert_eq!(net.spent().await, 80_000, "{body}");
    for attempt in 1..=2 {
        let caps = serde_json::json!({ "max_total_msat": 85_999, "max_routing_fee_msat": 0 });
        let (status, body) = net.chat_under(&operation_id, caps).await;
        assert_eq!((status, net.spent().await), (409, 80_000), "retry {attempt}: {body}");
        assert_eq!((&body["already_paid_msat"], &body["required_msat"]), (&85_000.into(), &86_000.into()), "{body}");
    }
}

/// The entry fee of a first contact is paid, but its proof does not get there, so
/// no session opens. The retry's refusals say what is paid and what is needed.
#[tokio::test]
async fn a_first_contact_retry_is_told_what_is_already_paid() {
    let net = net_with(80_000, true).await;
    let operation_id = new_id();
    net.greedy.lose_proof.store(true, Ordering::SeqCst);
    let (status, body) = net.chat(&operation_id, Some(100_000)).await;
    assert_ne!(status, 200, "{body}");
    assert_eq!(net.spent().await, 80_000, "{body}");
    net.state.peer_prices.update_kind_price(net.greedy.peer, KIND_CHAT, LISTED_MSAT, TIP).await;

    let (status, body) = net.chat(&operation_id, None).await;
    refusal("message", status, &body, "total_cap_required");
    assert_eq!((&body["already_paid_msat"], &body["required_msat"]), (&85_000.into(), &serde_json::Value::Null), "{body}");

    // This retry sends the proof again, and the session opens.
    let (status, body) = net.chat(&operation_id, Some(50_000)).await;
    assert_eq!((status, &body["code"]), (409, &"price_cap_exceeded".into()), "{body}");
    assert_eq!((&body["already_paid_msat"], &body["required_msat"]), (&85_000.into(), &91_000.into()), "{body}");
    let text = body["error"].as_str().unwrap();
    assert!(text.contains("max_total_msat=50000") && text.contains("91000 msat"), "{text}");
    assert_eq!(net.spent().await, 80_000, "{body}");

    let (status, body) = net.chat(&operation_id, Some(91_000)).await;
    assert_eq!((status, net.spent().await), (200, 81_000), "{body}");
}

/// A cap named on the retry of a call offer covers the entry fee paid before.
#[tokio::test]
async fn a_cap_named_on_a_call_retry_covers_what_is_already_paid() {
    let net = net(80_000).await;
    let operation_id = new_id();
    *net.greedy.refuse_next.lock().unwrap() = Some("busy");
    let (_, body) = net.call(&operation_id, None).await;
    assert_eq!(net.spent().await, 80_000, "{body}");
    let (status, body) = net.call(&operation_id, Some(90_999)).await;
    assert_eq!((status, net.spent().await), (409, 80_000), "{body}");
    assert_eq!((&body["already_paid_msat"], &body["required_msat"]), (&85_000.into(), &91_000.into()), "{body}");
    let (status, body) = net.call(&operation_id, Some(91_000)).await;
    assert_eq!((status, net.spent().await), (200, 81_000), "{body}");
}
