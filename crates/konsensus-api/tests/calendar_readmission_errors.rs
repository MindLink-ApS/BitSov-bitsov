#![allow(dead_code)]
#[path = "common/mod.rs"]
mod common;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use konsensus_api::state::{InvoiceRequestOutcome, InvoiceResponseData, InvoiceResponseError};
use konsensus_core::{
    traits::{
        lightning::LightningProvider,
        transport::{MessageTransport, TransportError},
    },
    NodeId, NodeIdentity, Recipient, UkmEnvelope,
};
use konsensus_lightning::shared_mock::SharedMockProvider;
use konsensus_storage::{SqliteStorage, Storage};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
};
use tower::ServiceExt;

// Authenticated-peer transport fixture. Only the invoice exchange/admission delivery
// is stubbed: the real API, real settlement ledger, and SQLite failures are exercised.
struct ReadmitTransport {
    peer: NodeId,
    earlier_peer: NodeId,
    payee: Arc<SharedMockProvider>,
    pending: Arc<
        tokio::sync::Mutex<HashMap<String, tokio::sync::oneshot::Sender<InvoiceRequestOutcome>>>,
    >,
    admitted: AtomicBool,
    proofs: AtomicUsize,
    refusals: AtomicUsize,
    /// Amounts of the admission invoices asked for.
    admission_msat: std::sync::Mutex<Vec<u64>>,
    /// Refuse every admission proof (the payment settles; the proof is lost).
    refuse_proofs: AtomicBool,
}
#[async_trait::async_trait]
impl MessageTransport for ReadmitTransport {
    async fn send(&self, peer: &NodeId, env: &UkmEnvelope) -> Result<(), TransportError> {
        if *peer == self.earlier_peer {
            return Ok(());
        }
        assert_eq!(*peer, self.peer);
        assert_eq!(env.ciphertext, b"konsensus:admission:v1");
        if self.refuse_proofs.load(Ordering::SeqCst) {
            return Err(TransportError::ConnectionFailed("admission proof lost".into()));
        }
        self.proofs.fetch_add(1, Ordering::SeqCst);
        self.admitted.store(true, Ordering::SeqCst);
        Ok(())
    }
    async fn recv(&self) -> Result<UkmEnvelope, TransportError> {
        futures::future::pending().await
    }
    async fn connect(&self, _: &NodeId, _: &str) -> Result<(), TransportError> {
        Ok(())
    }
    async fn disconnect(&self, _: &NodeId) -> Result<(), TransportError> {
        Ok(())
    }
    async fn is_connected(&self, peer: &NodeId) -> bool {
        *peer == self.peer || *peer == self.earlier_peer
    }
    async fn connected_since(&self, peer: &NodeId) -> Option<std::time::Instant> {
        // One live connection, established before this test's first payment.
        static SINCE: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        self.is_connected(peer).await.then(|| *SINCE.get_or_init(std::time::Instant::now))
    }
    async fn connected_peers(&self) -> Vec<NodeId> {
        vec![self.peer, self.earlier_peer]
    }
    async fn send_raw_frame(&self, peer: &NodeId, bytes: &[u8]) -> Result<(), TransportError> {
        let konsensus_message::wire::Frame::RequestInvoice {
            request_id,
            amount_msat,
            purpose,
        } = konsensus_message::wire::Frame::from_bytes(bytes).unwrap()
        else {
            panic!("unexpected frame");
        };
        assert!(*peer == self.peer || *peer == self.earlier_peer);
        let admission = purpose.starts_with("konsensus:admission:");
        if admission {
            self.admission_msat.lock().unwrap().push(amount_msat);
        }
        let result = if *peer == self.peer && !admission && !self.admitted.load(Ordering::SeqCst) {
            self.refusals.fetch_add(1, Ordering::SeqCst);
            Err(InvoiceResponseError {
                recipient: self.peer,
                reason: konsensus_api::invoice_refusal::ADMISSION_REQUIRED.into(),
            })
        } else {
            let description = if admission {
                format!("konsensus:{request_id}:message=1000")
            } else {
                "calendar".into()
            };
            // Shorter TTL stays inside request-bound 60s admission lifetime.
            let invoice = self
                .payee
                .create_invoice(amount_msat, &description, 55)
                .await
                .unwrap();
            Ok(InvoiceResponseData {
                payee_binding: None,
                recipient: *peer,
                bolt11: invoice.bolt11,
                payment_hash: invoice.payment_hash,
            })
        };
        self.pending
            .lock()
            .await
            .remove(&request_id)
            .unwrap()
            .send(result)
            .unwrap();
        Ok(())
    }
}

#[tokio::test]
async fn calendar_readmission_queue_error_reports_all_settled_principal() {
    for action in ["create", "update", "rsvp", "create_fanout", "update_fanout"] {
        for fault in ["INSERT", "UPDATE"] {
            let fanout = action.ends_with("fanout");
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("sender.sqlite");
            let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
            sqlx::raw_sql("CREATE TABLE IF NOT EXISTS calendar_events (id TEXT PRIMARY KEY, message_id TEXT, organizer TEXT NOT NULL, title TEXT NOT NULL, description TEXT, start_ms BIGINT, end_ms BIGINT, tz TEXT, location TEXT, attendees_json TEXT, recurrence_json TEXT, color TEXT, created_at TEXT NOT NULL DEFAULT '', parent_id TEXT)").execute(db.pool()).await.unwrap();
            let ledger = dir.path().join("payments.sqlite");
            let payer = Arc::new(SharedMockProvider::new(&ledger, "payer", 10000).unwrap());
            let payee = Arc::new(SharedMockProvider::new(&ledger, "payee", 0).unwrap());
            let mut state = common::test_state_with_lightning(payer.clone());
            let (_, identity) = NodeIdentity::generate().unwrap();
            let peer = *identity.node_id();
            let (_, earlier_identity) = NodeIdentity::generate().unwrap();
            let earlier_peer = *earlier_identity.node_id();
            let transport = Arc::new(ReadmitTransport {
                peer,
                earlier_peer,
                payee,
                pending: state.invoice_requests.clone(),
                admitted: AtomicBool::new(false),
                proofs: AtomicUsize::new(0),
                refusals: AtomicUsize::new(0),
            admission_msat: std::sync::Mutex::new(Vec::new()),
            refuse_proofs: AtomicBool::new(false),
            });
            let mutable = Arc::get_mut(&mut state).unwrap();
            mutable.storage = db.clone();
            mutable.transport = transport.clone();
            mutable.pricing = Arc::new(konsensus_pricing::StaticPricingEngine::new(
                konsensus_pricing::StaticPricingConfig {
                    calendar_msat: 1000,
                    ..Default::default()
                },
            ));
            let target = konsensus_crypto::SessionManager::new(Arc::new(identity));
            state
                .session_manager
                .initiate_session(&peer, &target.prekey_bundle().await)
                .await
                .unwrap();
            let earlier_target = konsensus_crypto::SessionManager::new(Arc::new(earlier_identity));
            state
                .session_manager
                .initiate_session(&earlier_peer, &earlier_target.prekey_bundle().await)
                .await
                .unwrap();
            // The attendees' prices, as their tables on connect give them.
            common::contact_price_table(&state, peer).await;
            common::contact_price_table(&state, earlier_peer).await;
            let attendees = if fanout {
                vec![earlier_peer.to_hex(), peer.to_hex()]
            } else {
                vec![peer.to_hex()]
            };
            db.store_calendar_event(&konsensus_storage::CalendarEventRecord {
                id: "event".into(),
                message_id: None,
                organizer: state.identity.node_id().to_hex(),
                title: "before".into(),
                description: None,
                start_ms: 1000,
                end_ms: 2000,
                tz: "UTC".into(),
                location: None,
                attendees_json: serde_json::to_string(&attendees).unwrap(),
                recurrence_json: None,
                color: None,
                created_at: String::new(),
                parent_id: None,
            })
            .await
            .unwrap();
            sqlx::raw_sql(&format!("CREATE TRIGGER fail_prepare BEFORE {fault} ON pending_deliveries WHEN NEW.recipient_id = '{}' BEGIN SELECT RAISE(ABORT, 'review queue failure'); END", peer.to_hex())).execute(db.pool()).await.unwrap();
            let (method, uri, body) = match action {
                "update" | "update_fanout" => (
                    "PUT",
                    "/api/v1/calendar/events/event",
                    serde_json::json!({"title":"after"}),
                ),
                "rsvp" => (
                    "POST",
                    "/api/v1/calendar/events/event/rsvp",
                    serde_json::json!({"organizer":peer.to_hex(),"response":"accepted"}),
                ),
                _ => (
                    "POST",
                    "/api/v1/calendar/events",
                    serde_json::json!({"title":"admission accounting","start":1000,"end":2000,"attendees":attendees}),
                ),
            };
            let response = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                common::test_router(state.clone()).oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("authorization", common::auth_header(&state))
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                ),
            )
            .await
            .unwrap()
            .unwrap();
            let status = response.status();
            let json: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(response.into_body(), 4096)
                    .await
                    .unwrap(),
            )
            .unwrap();
            let spent = if fanout { 3000 } else { 2000 };
            let actual_principal = 10000 - payer.get_balance_msat().await.unwrap();
            eprintln!("review calendar re-admission: actual_principal={actual_principal}, HTTP={status}, response={json}");
            assert_eq!(transport.refusals.load(Ordering::SeqCst), 1);
            assert_eq!(transport.proofs.load(Ordering::SeqCst), 1);
            assert_eq!(
                actual_principal, spent,
                "admission plus calendar payment settled"
            );
            let envelope_reason = if action == "rsvp" {
                // A single send: the settled-but-incomplete error.
                assert_eq!(status, StatusCode::BAD_GATEWAY, "{json}");
                assert_eq!(json["code"], "payment_settled_send_incomplete");
                json["error"].as_str().unwrap().to_string()
            } else {
                // An invite or update: this attendee fails alone, settled, and
                // the action returns every receipt instead of an error a retry
                // would pay again.
                assert_eq!(status, StatusCode::OK, "{json}");
                assert_eq!(json["failed_for"], serde_json::json!([peer.to_hex()]), "{json}");
                assert_eq!(json["failures"][0]["payment"], "settled", "{json}");
                assert_eq!(json["failures"][0]["amount_msat"], 2000, "admission plus message: {json}");
                json["failures"][0]["reason"].as_str().unwrap().to_string()
            };
            // Accounting includes both settled payments, without inflating the message proof.
            assert_eq!(
                json["amount_msat"], spent,
                "calendar result includes paid admission: {json}"
            );
            if let Some(fee) = json.get("max_routing_fee_msat") {
                assert_eq!(
                    fee,
                    if fanout { 15000 } else { 10000 },
                    "merged response includes both fee ceilings"
                );
            }
            let envelopes = db
                .get_messages_for_recipient(&Recipient::Node(peer), 10, None)
                .await
                .unwrap();
            assert_eq!(envelopes.len(), 1);
            assert_eq!(
                envelopes[0].payment_proof.amount_msat, 1000,
                "admission cannot inflate the message proof"
            );
            assert!(envelope_reason.contains(&envelopes[0].id.to_hex()), "{envelope_reason}");
            sqlx::raw_sql("DROP TRIGGER fail_prepare")
                .execute(db.pool())
                .await
                .unwrap();
            let reopened = SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
            reopened
                .prepare_delivery(&envelopes[0].id, &peer)
                .await
                .unwrap();
            assert_eq!(
                reopened.count_pending_deliveries().await.unwrap(),
                if fanout { 2 } else { 1 }
            );
            assert_eq!(payer.get_balance_msat().await.unwrap(), 10000 - spent);
        }
    }
}

/// The payer's wallet: the first payment (re-admission) settles; the second
/// (the calendar message) is dispatched and comes back pending with no hash
/// to track, so its outcome stays unresolved and nothing more moves.
struct MessagePaymentUnresolved {
    inner: Arc<SharedMockProvider>,
    pays: AtomicUsize,
    /// The payment (0-based) that comes back pending; earlier ones settle.
    pending_at: usize,
}

impl MessagePaymentUnresolved {
    async fn pay(&self, bolt11: &str) -> Result<konsensus_core::traits::lightning::PaymentDetails, konsensus_core::traits::lightning::LightningError> {
        if self.pays.fetch_add(1, Ordering::SeqCst) < self.pending_at {
            return self.inner.pay_invoice(bolt11).await;
        }
        Ok(konsensus_core::traits::lightning::PaymentDetails {
            payment_hash: String::new(),
            preimage: None,
            amount_msat: 1000,
            status: konsensus_core::traits::lightning::PaymentStatus::Pending,
            direction: konsensus_core::traits::lightning::PaymentDirection::Outgoing,
            timestamp: 0,
            memo: None,
            fee_msat: None,
        })
    }
}

#[async_trait::async_trait]
impl LightningProvider for MessagePaymentUnresolved {
    async fn is_available(&self) -> bool {
        self.inner.is_available().await
    }
    async fn create_invoice(&self, amount: u64, description: &str, expiry: u32) -> Result<konsensus_core::traits::lightning::Invoice, konsensus_core::traits::lightning::LightningError> {
        self.inner.create_invoice(amount, description, expiry).await
    }
    async fn pay_invoice(&self, bolt11: &str) -> Result<konsensus_core::traits::lightning::PaymentDetails, konsensus_core::traits::lightning::LightningError> {
        self.pay(bolt11).await
    }
    async fn pay_invoice_with_fee_limit(&self, bolt11: &str, _cap: u64) -> Result<konsensus_core::traits::lightning::PaymentDetails, konsensus_core::traits::lightning::LightningError> {
        self.pay(bolt11).await
    }
    async fn get_payment_status(&self, hash: &str) -> Result<konsensus_core::traits::lightning::PaymentDetails, konsensus_core::traits::lightning::LightningError> {
        self.inner.get_payment_status(hash).await
    }
    async fn get_balance_msat(&self) -> Result<u64, konsensus_core::traits::lightning::LightningError> {
        self.inner.get_balance_msat().await
    }
    async fn list_payments(&self, limit: u32) -> Result<Vec<konsensus_core::traits::lightning::PaymentDetails>, konsensus_core::traits::lightning::LightningError> {
        self.inner.list_payments(limit).await
    }
    async fn get_node_pubkey(&self) -> Option<String> {
        self.inner.get_node_pubkey().await
    }
}

/// An invite or update whose re-admission settles and whose message payment
/// is then unresolved: the attendee fails alone as `unknown`, its unresolved
/// message principal apart from the admission that did settle, and the
/// action's total counts that settled admission instead of reporting 0.
#[tokio::test]
async fn calendar_settled_readmission_counts_when_the_message_payment_is_unresolved() {
    for action in ["create", "update"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sender.sqlite");
        let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
        sqlx::raw_sql("CREATE TABLE IF NOT EXISTS calendar_events (id TEXT PRIMARY KEY, message_id TEXT, organizer TEXT NOT NULL, title TEXT NOT NULL, description TEXT, start_ms BIGINT, end_ms BIGINT, tz TEXT, location TEXT, attendees_json TEXT, recurrence_json TEXT, color TEXT, created_at TEXT NOT NULL DEFAULT '', parent_id TEXT)").execute(db.pool()).await.unwrap();
        let ledger = dir.path().join("payments.sqlite");
        let payer = Arc::new(SharedMockProvider::new(&ledger, "payer", 10000).unwrap());
        let payee = Arc::new(SharedMockProvider::new(&ledger, "payee", 0).unwrap());
        let wallet = Arc::new(MessagePaymentUnresolved { inner: payer.clone(), pays: AtomicUsize::new(0), pending_at: 1 });
        let mut state = common::test_state_with_lightning(wallet.clone());
        let (_, identity) = NodeIdentity::generate().unwrap();
        let peer = *identity.node_id();
        let (_, earlier_identity) = NodeIdentity::generate().unwrap();
        let transport = Arc::new(ReadmitTransport {
            peer,
            earlier_peer: *earlier_identity.node_id(),
            payee,
            pending: state.invoice_requests.clone(),
            admitted: AtomicBool::new(false),
            proofs: AtomicUsize::new(0),
            refusals: AtomicUsize::new(0),
            admission_msat: std::sync::Mutex::new(Vec::new()),
            refuse_proofs: AtomicBool::new(false),
        });
        let mutable = Arc::get_mut(&mut state).unwrap();
        mutable.storage = db.clone();
        mutable.transport = transport.clone();
        mutable.pricing = Arc::new(konsensus_pricing::StaticPricingEngine::new(konsensus_pricing::StaticPricingConfig {
            calendar_msat: 1000,
            ..Default::default()
        }));
        let target = konsensus_crypto::SessionManager::new(Arc::new(identity));
        state.session_manager.initiate_session(&peer, &target.prekey_bundle().await).await.unwrap();
        common::contact_price_table(&state, peer).await;
        let attendees = vec![peer.to_hex()];
        db.store_calendar_event(&konsensus_storage::CalendarEventRecord {
            id: "event".into(),
            message_id: None,
            organizer: state.identity.node_id().to_hex(),
            title: "before".into(),
            description: None,
            start_ms: 1000,
            end_ms: 2000,
            tz: "UTC".into(),
            location: None,
            attendees_json: serde_json::to_string(&attendees).unwrap(),
            recurrence_json: None,
            color: None,
            created_at: String::new(),
            parent_id: None,
        })
        .await
        .unwrap();
        let (method, uri, body) = if action == "update" {
            ("PUT", "/api/v1/calendar/events/event", serde_json::json!({"title":"after"}))
        } else {
            ("POST", "/api/v1/calendar/events", serde_json::json!({"title":"unresolved message","start":1000,"end":2000,"attendees":attendees}))
        };
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            common::test_router(state.clone()).oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("authorization", common::auth_header(&state))
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        let status = response.status();
        let json: serde_json::Value = serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(status, StatusCode::OK, "{action}: {json}");
        assert_eq!(transport.refusals.load(Ordering::SeqCst), 1, "{action}: the message was refused once, unadmitted");
        assert_eq!(transport.proofs.load(Ordering::SeqCst), 1, "{action}: admission delivered once");
        assert_eq!(wallet.pays.load(Ordering::SeqCst), 2, "{action}: admission, then the message");
        assert_eq!(10000 - payer.get_balance_msat().await.unwrap(), 1000, "{action}: only admission moved");
        assert_eq!(json["failed_for"], serde_json::json!([peer.to_hex()]), "{action}: {json}");
        let failure = &json["failures"][0];
        assert_eq!(failure["payment"], "unknown", "{action}: {json}");
        assert_eq!(failure["amount_msat"], 1000, "{action}: the unresolved message principal alone: {json}");
        assert_eq!(failure["settled_admission_msat"], 1000, "{action}: the admission that settled: {json}");
        assert_eq!(failure["unresolved"], "message", "{action}: {json}");
        assert_eq!(json["amount_msat"], 1000, "{action}: the total counts the settled admission, not the unresolved message: {json}");
        assert!(db.get_messages_for_recipient(&Recipient::Node(peer), 10, None).await.unwrap().is_empty(), "{action}: no envelope without a proof");
    }
}

/// An invite or update whose re-admission payment itself is unresolved: the
/// event is never sent, so the attendee is `unknown` for the admission at the
/// admission's own amount (not the event's price, which differs here and was
/// never paid), and nothing counts toward the total.
#[tokio::test]
async fn calendar_unresolved_readmission_reports_the_admission_not_the_event_price() {
    const EVENT_MSAT: u64 = 3000;
    for action in ["create", "update"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sender.sqlite");
        let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
        sqlx::raw_sql("CREATE TABLE IF NOT EXISTS calendar_events (id TEXT PRIMARY KEY, message_id TEXT, organizer TEXT NOT NULL, title TEXT NOT NULL, description TEXT, start_ms BIGINT, end_ms BIGINT, tz TEXT, location TEXT, attendees_json TEXT, recurrence_json TEXT, color TEXT, created_at TEXT NOT NULL DEFAULT '', parent_id TEXT)").execute(db.pool()).await.unwrap();
        let ledger = dir.path().join("payments.sqlite");
        let payer = Arc::new(SharedMockProvider::new(&ledger, "payer", 10000).unwrap());
        let payee = Arc::new(SharedMockProvider::new(&ledger, "payee", 0).unwrap());
        let wallet = Arc::new(MessagePaymentUnresolved { inner: payer.clone(), pays: AtomicUsize::new(0), pending_at: 0 });
        let mut state = common::test_state_with_lightning(wallet.clone());
        let (_, identity) = NodeIdentity::generate().unwrap();
        let peer = *identity.node_id();
        let (_, earlier_identity) = NodeIdentity::generate().unwrap();
        let transport = Arc::new(ReadmitTransport {
            peer,
            earlier_peer: *earlier_identity.node_id(),
            payee,
            pending: state.invoice_requests.clone(),
            admitted: AtomicBool::new(false),
            proofs: AtomicUsize::new(0),
            refusals: AtomicUsize::new(0),
            admission_msat: std::sync::Mutex::new(Vec::new()),
            refuse_proofs: AtomicBool::new(false),
        });
        let mutable = Arc::get_mut(&mut state).unwrap();
        mutable.storage = db.clone();
        mutable.transport = transport.clone();
        mutable.pricing = Arc::new(konsensus_pricing::StaticPricingEngine::new(konsensus_pricing::StaticPricingConfig {
            calendar_msat: EVENT_MSAT,
            ..Default::default()
        }));
        let target = konsensus_crypto::SessionManager::new(Arc::new(identity));
        state.session_manager.initiate_session(&peer, &target.prekey_bundle().await).await.unwrap();
        common::contact_price_table(&state, peer).await;
        let attendees = vec![peer.to_hex()];
        db.store_calendar_event(&konsensus_storage::CalendarEventRecord {
            id: "event".into(),
            message_id: None,
            organizer: state.identity.node_id().to_hex(),
            title: "before".into(),
            description: None,
            start_ms: 1000,
            end_ms: 2000,
            tz: "UTC".into(),
            location: None,
            attendees_json: serde_json::to_string(&attendees).unwrap(),
            recurrence_json: None,
            color: None,
            created_at: String::new(),
            parent_id: None,
        })
        .await
        .unwrap();
        let (method, uri, body) = if action == "update" {
            ("PUT", "/api/v1/calendar/events/event", serde_json::json!({"title":"after"}))
        } else {
            ("POST", "/api/v1/calendar/events", serde_json::json!({"title":"unresolved admission","start":1000,"end":2000,"attendees":attendees}))
        };
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            common::test_router(state.clone()).oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("authorization", common::auth_header(&state))
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        let status = response.status();
        let json: serde_json::Value = serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(status, StatusCode::OK, "{action}: {json}");
        let asked = transport.admission_msat.lock().unwrap().clone();
        assert_eq!(asked.len(), 1, "{action}: one admission asked for: {asked:?}");
        let admission = asked[0];
        assert_ne!(admission, EVENT_MSAT, "{action}: the test needs unequal admission and event prices");
        assert_eq!(wallet.pays.load(Ordering::SeqCst), 1, "{action}: only the admission was dispatched");
        assert_eq!(transport.proofs.load(Ordering::SeqCst), 0, "{action}: no admission proof delivered");
        assert_eq!(payer.get_balance_msat().await.unwrap(), 10000, "{action}: nothing settled");
        assert_eq!(json["failed_for"], serde_json::json!([peer.to_hex()]), "{action}: {json}");
        let failure = &json["failures"][0];
        assert_eq!(failure["payment"], "unknown", "{action}: {json}");
        assert_eq!(failure["unresolved"], "admission", "{action}: {json}");
        assert_eq!(failure["amount_msat"], admission, "{action}: the unresolved admission, not the event price: {json}");
        assert_eq!(failure["settled_admission_msat"], 0, "{action}: {json}");
        assert_eq!(json["amount_msat"], 0, "{action}: nothing known to have moved: {json}");
        assert!(db.get_messages_for_recipient(&Recipient::Node(peer), 10, None).await.unwrap().is_empty(), "{action}: the event was not sent");
    }
}

/// A paid re-admission whose proof was never delivered: the next invite finds
/// that admission already paid, re-sends its proof, and the re-send fails.
/// Nothing was reserved or paid in that call, and the event was never sent,
/// so the attendee is `unknown` for the admission: never an unresolved
/// `message` at the event's price, which was never paid.
#[tokio::test]
async fn calendar_lost_readmission_proof_is_not_an_unresolved_message() {
    const EVENT_MSAT: u64 = 3000;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sender.sqlite");
    let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
    sqlx::raw_sql("CREATE TABLE IF NOT EXISTS calendar_events (id TEXT PRIMARY KEY, message_id TEXT, organizer TEXT NOT NULL, title TEXT NOT NULL, description TEXT, start_ms BIGINT, end_ms BIGINT, tz TEXT, location TEXT, attendees_json TEXT, recurrence_json TEXT, color TEXT, created_at TEXT NOT NULL DEFAULT '', parent_id TEXT)").execute(db.pool()).await.unwrap();
    let ledger = dir.path().join("payments.sqlite");
    let payer = Arc::new(SharedMockProvider::new(&ledger, "payer", 10000).unwrap());
    let payee = Arc::new(SharedMockProvider::new(&ledger, "payee", 0).unwrap());
    let mut state = common::test_state_with_lightning(payer.clone());
    let (_, identity) = NodeIdentity::generate().unwrap();
    let peer = *identity.node_id();
    let (_, earlier_identity) = NodeIdentity::generate().unwrap();
    let transport = Arc::new(ReadmitTransport {
        peer,
        earlier_peer: *earlier_identity.node_id(),
        payee,
        pending: state.invoice_requests.clone(),
        admitted: AtomicBool::new(false),
        proofs: AtomicUsize::new(0),
        refusals: AtomicUsize::new(0),
        admission_msat: std::sync::Mutex::new(Vec::new()),
        refuse_proofs: AtomicBool::new(true),
    });
    let mutable = Arc::get_mut(&mut state).unwrap();
    mutable.storage = db.clone();
    mutable.transport = transport.clone();
    mutable.pricing = Arc::new(konsensus_pricing::StaticPricingEngine::new(konsensus_pricing::StaticPricingConfig {
        calendar_msat: EVENT_MSAT,
        ..Default::default()
    }));
    let target = konsensus_crypto::SessionManager::new(Arc::new(identity));
    state.session_manager.initiate_session(&peer, &target.prekey_bundle().await).await.unwrap();
    common::contact_price_table(&state, peer).await;
    let attendees = vec![peer.to_hex()];
    let invite = |title: &str| {
        let body = serde_json::json!({"title":title,"start":1000,"end":2000,"attendees":attendees});
        let state = state.clone();
        async move {
            let response = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                common::test_router(state.clone()).oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/calendar/events")
                        .header("authorization", common::auth_header(&state))
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                ),
            )
            .await
            .unwrap()
            .unwrap();
            let status = response.status();
            let json: serde_json::Value = serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
            assert_eq!(status, StatusCode::OK, "{json}");
            json
        }
    };

    // First invite: the re-admission settles, its proof is lost.
    let first = invite("first").await;
    let asked = transport.admission_msat.lock().unwrap().clone();
    assert_eq!(asked.len(), 1, "one admission paid: {asked:?} {first}");
    let admission = asked[0];
    assert_ne!(admission, EVENT_MSAT, "the test needs unequal admission and event prices");
    let after_first = payer.get_balance_msat().await.unwrap();
    assert_eq!(after_first, 10000 - admission, "the admission settled once: {first}");

    // Second invite: the paid proof is re-sent, not paid again, and the re-send fails.
    let json = invite("second").await;
    assert_eq!(transport.admission_msat.lock().unwrap().len(), 1, "no second admission: {json}");
    assert_eq!(payer.get_balance_msat().await.unwrap(), after_first, "nothing more moved: {json}");
    assert_eq!(transport.proofs.load(Ordering::SeqCst), 0, "no proof delivered: {json}");
    assert_eq!(json["failed_for"], serde_json::json!([peer.to_hex()]), "{json}");
    let failure = &json["failures"][0];
    assert_eq!(failure["payment"], "unknown", "{json}");
    assert_ne!(failure["unresolved"], "message", "the event was never sent, so no message is unresolved: {json}");
    assert_eq!(failure["unresolved"], "admission", "{json}");
    assert_ne!(failure["amount_msat"], EVENT_MSAT, "never the event price, which was never paid: {json}");
    assert_eq!(failure["amount_msat"], 0, "nothing of the admission is in flight: {json}");
    let reason = failure["reason"].as_str().unwrap_or_default();
    assert!(!reason.contains("do not retry"), "a lost proof must not strand the event: {json}");
    assert!(reason.contains("pays nothing again"), "the attendee is told a retry is safe: {json}");
    assert!(db.get_messages_for_recipient(&Recipient::Node(peer), 10, None).await.unwrap().is_empty(), "the event was not sent");
}
