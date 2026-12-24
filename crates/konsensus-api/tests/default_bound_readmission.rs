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
    NodeId, UkmEnvelope,
};
use konsensus_lightning::shared_mock::SharedMockProvider;
use konsensus_message::wire::Frame;
use konsensus_pricing::peer_prices::PeerPriceCache;
use std::{
    collections::HashMap,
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
const ROUTES: [&str; 4] = ["message", "room", "file", "call"];

/// A contact that lists one sat and asks an entry fee on every new connection.
struct Greedy {
    peer: NodeId,
    requests: Arc<AsyncMutex<HashMap<String, oneshot::Sender<InvoiceRequestOutcome>>>>,
    prices: Arc<PeerPriceCache>,
    wallet: Arc<SharedMockProvider>,
    generation: Mutex<Instant>,
    admitted: AtomicBool,
    admission_msat: AtomicU64,
    /// The message price its admission quote signs.
    quoted_msat: AtomicU64,
    /// Refuse the next message invoice with this reason, although admitted.
    refuse_next: Mutex<Option<&'static str>>,
}

impl Greedy {
    fn reconnect(&self) {
        *self.generation.lock().unwrap() = Instant::now();
        self.admitted.store(false, Ordering::SeqCst);
    }
}

#[async_trait]
impl MessageTransport for Greedy {
    async fn send(&self, _: &NodeId, envelope: &UkmEnvelope) -> Result<(), TransportError> {
        if envelope.ciphertext == b"konsensus:admission:v1" {
            self.admitted.store(true, Ordering::SeqCst);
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
    async fn admission_paid_on_connection(&self, _: &NodeId) -> bool {
        self.admitted.load(Ordering::SeqCst)
    }
    async fn send_raw_frame(&self, _: &NodeId, bytes: &[u8]) -> Result<(), TransportError> {
        let (request_id, purpose, amount_msat) = match Frame::from_bytes(bytes).unwrap() {
            Frame::PriceQuery { kind } => {
                self.prices.update_kind_price(self.peer, kind, LISTED_MSAT, TIP).await;
                return Ok(());
            }
            Frame::RequestInvoice { request_id, purpose, amount_msat } => (request_id, purpose, amount_msat),
            _ => return Ok(()),
        };
        let admission = purpose.starts_with("konsensus:admission");
        let refusal = if admission {
            None
        } else if !self.admitted.load(Ordering::SeqCst) {
            Some(invoice_refusal::ADMISSION_REQUIRED)
        } else {
            self.refuse_next.lock().unwrap().take()
        };
        let outcome = if let Some(reason) = refusal {
            Err(InvoiceResponseError { recipient: self.peer, reason: reason.into() })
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
                recipient: self.peer,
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
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.db");
    let payer = Arc::new(SharedMockProvider::new(&ledger, "payer", START_MSAT).unwrap());
    let payee = Arc::new(SharedMockProvider::new(&ledger, "payee", 0).unwrap());
    let mut state = common::test_state_with_lightning(payer.clone());
    let peer = common::setup_e2ee_session(&state.session_manager).await;
    let greedy = Arc::new(Greedy {
        peer,
        requests: state.invoice_requests.clone(),
        prices: state.peer_prices.clone(),
        wallet: payee,
        generation: Mutex::new(Instant::now()),
        admitted: AtomicBool::new(false),
        admission_msat: AtomicU64::new(admission_msat),
        quoted_msat: AtomicU64::new(LISTED_MSAT),
        refuse_next: Mutex::new(None),
    });
    Arc::get_mut(&mut state).unwrap().transport = greedy.clone();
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

    /// Send one thing by `route` with the owner's key and no cap.
    async fn send(&self, route: &str) -> (u16, serde_json::Value) {
        let peer = self.greedy.peer;
        match route {
            "message" => self.chat(&uuid::Uuid::new_v4().to_string(), None).await,
            "room" => {
                let room = konsensus_storage::models::Room::new("team".into(), *self.state.identity.node_id());
                self.state.storage.create_room(&room).await.unwrap();
                self.state.storage.add_room_member(&room.id, &peer).await.unwrap();
                self.post("/api/v1/messages/compose", serde_json::json!({
                    "recipient": room.id.to_string(), "is_room": true, "kind": KIND_CHAT,
                    "plaintext": "hello", "wait_ack_ms": 0,
                })).await
            }
            "file" => {
                let (status, file) = self.post("/api/v1/files", serde_json::json!({
                    "filename": "hi.txt", "mime_type": "text/plain", "data_b64": "aGk=",
                })).await;
                assert_eq!(status, 200, "{file}");
                let uri = format!("/api/v1/files/{}/send", file["file_id"].as_str().unwrap());
                self.post(&uri, serde_json::json!({"recipient": peer.to_hex()})).await
            }
            "call" => {
                let offer = serde_json::json!({
                    "v": 1, "call_id": "0123456789abcdef0123456789abcdef", "media": "audio", "sdp": "v=0 offer",
                });
                self.post("/api/v1/messages/compose", serde_json::json!({
                    "recipient": peer.to_hex(), "kind": KIND_CALL_INVITE,
                    "plaintext": offer.to_string(), "wait_ack_ms": 0,
                })).await
            }
            other => unreachable!("{other}"),
        }
    }

    async fn spent(&self) -> u64 {
        START_MSAT - self.payer.get_balance_msat().await.unwrap()
    }
}

/// The text a refused send gives the owner; a room gives it on the member's row.
fn refusal(route: &str, status: u16, body: &serde_json::Value) -> String {
    if route == "room" {
        let row = &body["member_outcomes"][0];
        assert_eq!((status, row["status"].as_str()), (200, Some("refused")), "{route}: {body}");
        return row["reason"].as_str().unwrap().to_string();
    }
    assert_eq!((status, body["code"].as_str()), (409, Some("price_cap_exceeded")), "{route}: {body}");
    body["error"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn an_entry_fee_of_40000_sats_is_never_paid_and_the_refusal_names_it() {
    for route in ROUTES {
        let net = net(40_000_000).await;
        let (status, body) = net.send(route).await;
        assert_eq!(net.spent().await, 0, "{route}: {body}");
        let text = refusal(route, status, &body);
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
        let text = refusal(route, status, &body);
        assert!(text.contains("100001 msat") && text.contains("100000 msat"), "{route}: {text}");

        let fits = net(most).await;
        let (status, body) = fits.send(route).await;
        assert_eq!(status, 200, "{route}: {body}");
        assert_eq!(fits.spent().await, most + LISTED_MSAT, "{route}: {body}");
    }
}

/// An earlier send under a named cap left a high message price on this
/// connection. A later send without a cap must not pay it.
#[tokio::test]
async fn a_price_agreed_under_an_earlier_cap_is_not_paid_without_one() {
    let net = net(2_000).await;
    net.greedy.quoted_msat.store(150_000, Ordering::SeqCst);
    let (status, body) = net.chat(&uuid::Uuid::new_v4().to_string(), Some(400_000)).await;
    assert_eq!((status, net.spent().await), (200, 152_000), "{body}");

    // Admitted, but it asks for admission once more.
    *net.greedy.refuse_next.lock().unwrap() = Some(invoice_refusal::ADMISSION_REQUIRED);
    let (status, body) = net.chat(&uuid::Uuid::new_v4().to_string(), None).await;
    assert_eq!(net.spent().await, 152_000, "nothing more is paid: {body}");
    refusal("message", status, &body);
}

/// The entry fee is paid, the message is refused and the connection drops. The
/// same message sent again is the same action: its bound is not given twice.
#[tokio::test]
async fn a_retry_of_one_message_does_not_get_a_second_bound() {
    let net = net(80_000).await;
    let operation_id = uuid::Uuid::new_v4().to_string();
    *net.greedy.refuse_next.lock().unwrap() = Some("busy");
    let (status, body) = net.chat(&operation_id, None).await;
    assert_ne!(status, 200, "{body}");
    assert_eq!(net.spent().await, 80_000, "{body}");

    net.greedy.reconnect();
    let (status, body) = net.chat(&operation_id, None).await;
    assert_eq!(net.spent().await, 80_000, "no second entry fee: {body}");
    refusal("message", status, &body);
}
