mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use konsensus_api::state::AppState;
use konsensus_core::{traits::lightning::LightningProvider, NodeId, NodeIdentity, Recipient};
use konsensus_lightning::MockLightningProvider;
use konsensus_storage::{SqliteStorage, Storage};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

struct Fixture {
    state: Arc<AppState>,
    db: Arc<SqliteStorage>,
    wallet: Arc<MockLightningProvider>,
    transport: Arc<common::ConnectedStubTransport>,
    peers: Vec<NodeId>,
}

impl Fixture {
    async fn new() -> Self {
        let db = Arc::new(SqliteStorage::in_memory().await.unwrap());
        Self::with_db(db).await
    }

    async fn with_db(db: Arc<SqliteStorage>) -> Self {
        let wallet = Arc::new(MockLightningProvider::new());
        let mut state = common::test_state_with_lightning(wallet.clone());
        let mut peers = Vec::new();
        for _ in 0..2 {
            let (_, identity) = NodeIdentity::generate().unwrap();
            let peer = *identity.node_id();
            let recipient = konsensus_crypto::SessionManager::new(Arc::new(identity));
            state
                .session_manager
                .initiate_session(&peer, &recipient.prekey_bundle().await)
                .await
                .unwrap();
            state.peer_ln_pubkeys.lock().await.insert(
                peer,
                konsensus_api::state::PeerLightningKey::Verified(format!("02{}", "aa".repeat(32))),
            );
            peers.push(peer);
        }
        let transport = Arc::new(common::ConnectedStubTransport::answering(
            peers.clone(),
            &state,
        ));
        let mutable = Arc::get_mut(&mut state).unwrap();
        mutable.storage = db.clone();
        mutable.transport = transport.clone();
        Self {
            state,
            db,
            wallet,
            transport,
            peers,
        }
    }

    async fn request(&self, method: &str, uri: &str, payload: Value) -> Value {
        let response = common::test_router(self.state.clone())
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("authorization", common::auth_header(&self.state))
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 16384)
            .await
            .unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn create(&self) -> Value {
        self.request(
            "POST",
            "/api/v1/calendar/events",
            json!({
                "title":"recover", "start":1000, "end":2000,
                "attendees":self.peers.iter().map(NodeId::to_hex).collect::<Vec<_>>()
            }),
        )
        .await
    }

    async fn redeliver(&self, id: &str) -> Value {
        self.request(
            "POST",
            &format!("/api/v1/calendar/events/{id}/redeliver"),
            Value::Null,
        )
        .await
    }
}

#[tokio::test]
async fn calendar_redelivery_reuses_paid_envelope_after_prepare_fault_and_is_idempotent() {
    for fault in ["INSERT", "UPDATE"] {
        let fx = Fixture::new().await;
        let peer = fx.peers[0];
        sqlx::raw_sql(&format!("CREATE TRIGGER fail_prepare BEFORE {fault} ON pending_deliveries WHEN NEW.recipient_id = '{}' BEGIN SELECT RAISE(ABORT, 'prepare fault'); END", peer.to_hex())).execute(fx.db.pool()).await.unwrap();
        let created = fx.create().await;
        assert_eq!(created["failures"][0]["payment"], "settled");
        let saved = fx
            .db
            .get_messages_for_recipient(&Recipient::Node(peer), 10, None)
            .await
            .unwrap()
            .pop()
            .unwrap();
        sqlx::raw_sql("DROP TRIGGER fail_prepare")
            .execute(fx.db.pool())
            .await
            .unwrap();
        let balance = fx.wallet.get_balance_msat().await.unwrap();
        let payments = fx.wallet.list_payments(100).await.unwrap().len();
        let sent = fx.transport.sent_envelopes.lock().unwrap().len();
        let recovered = fx.redeliver(created["event_id"].as_str().unwrap()).await;
        assert_eq!(recovered["delivered_to"], json!([peer.to_hex()]));
        assert_eq!(recovered["amount_msat"], 0);
        assert_eq!(recovered["original_paid_msat"], 1000);
        let actual = fx.transport.sent_envelopes.lock().unwrap()[sent].1.clone();
        assert_eq!(
            serde_json::to_value(actual).unwrap(),
            serde_json::to_value(saved).unwrap(),
            "entire saved envelope, including original proof"
        );
        let second = fx.redeliver(created["event_id"].as_str().unwrap()).await;
        assert_eq!(second["delivered_to"], json!([]));
        assert_eq!(fx.transport.sent_envelopes.lock().unwrap().len(), sent + 1);
        assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), payments);
        assert_eq!(fx.wallet.get_balance_msat().await.unwrap(), balance);
    }
}

#[tokio::test]
async fn calendar_redelivery_reports_paid_without_saved_envelope_without_paying() {
    let fx = Fixture::new().await;
    let peer = fx.peers[0];
    sqlx::raw_sql(&format!("CREATE TRIGGER fail_store BEFORE INSERT ON messages WHEN NEW.recipient_id = '{}' BEGIN SELECT RAISE(ABORT, 'store fault'); END", peer.to_hex())).execute(fx.db.pool()).await.unwrap();
    let created = fx.create().await;
    assert_eq!(created["failures"][0]["payment"], "settled");
    sqlx::raw_sql("DROP TRIGGER fail_store")
        .execute(fx.db.pool())
        .await
        .unwrap();
    let payments = fx.wallet.list_payments(100).await.unwrap().len();
    let balance = fx.wallet.get_balance_msat().await.unwrap();
    let sent = fx.transport.sent_envelopes.lock().unwrap().len();
    for _ in 0..2 {
        let result = fx.redeliver(created["event_id"].as_str().unwrap()).await;
        assert_eq!(result["delivered_to"], json!([]));
        assert_eq!(result["failed_for"], json!([peer.to_hex()]));
        assert_eq!(result["failures"][0]["payment"], "settled");
        assert_eq!(result["failures"][0]["amount_msat"], 0);
        assert_eq!(result["failures"][0]["original_paid_msat"], 1000);
        assert_eq!(result["original_paid_msat"], 1000);
        let reason = result["failures"][0]["reason"].as_str().unwrap();
        assert!(
            reason.contains("no saved envelope") && reason.contains("owner reconciliation"),
            "{result}"
        );
        assert_eq!(result["amount_msat"], 0);
    }
    assert_eq!(fx.transport.sent_envelopes.lock().unwrap().len(), sent);
    assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), payments);
    assert_eq!(fx.wallet.get_balance_msat().await.unwrap(), balance);
}

#[tokio::test]
async fn calendar_update_skips_unknown_payment_but_continues_other_attendees() {
    let fx = Fixture::new().await;
    let created = fx.create().await;
    let id = created["event_id"].as_str().unwrap();
    let peer = fx.peers[0];
    // An unresolved payment from the last attempt, retained across requests.
    sqlx::query("INSERT INTO calendar_deliveries (id, event_id, recipient, payment, amount_msat, delivered, dispatching) VALUES ('unknown', ?, ?, 'unknown', 1000, FALSE, TRUE)")
        .bind(id).bind(peer.to_hex()).execute(fx.db.pool()).await.unwrap();
    let payments = fx.wallet.list_payments(100).await.unwrap().len();
    let sent = fx.transport.sent_envelopes.lock().unwrap().len();
    for _ in 0..2 {
        let result = fx
            .request(
                "PUT",
                &format!("/api/v1/calendar/events/{id}"),
                json!({"title":"edited"}),
            )
            .await;
        assert_eq!(result["failed_for"], json!([peer.to_hex()]));
        assert_eq!(result["failures"][0]["payment"], "refused");
        assert_eq!(result["failures"][0]["amount_msat"], 0);
        assert!(result["failures"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("unknown"));
        assert_eq!(result["delivered_to"], json!([fx.peers[1].to_hex()]));
    }
    assert_eq!(
        fx.wallet.list_payments(100).await.unwrap().len(),
        payments + 2
    );
    assert!(fx.transport.sent_envelopes.lock().unwrap()[sent..]
        .iter()
        .all(|(recipient, _)| *recipient != peer));
}

#[tokio::test]
async fn calendar_update_blocks_unknown_admission_with_terminal_message_payment() {
    for payment in ["refused", "settled"] {
        let fx = Fixture::new().await;
        let created = fx.create().await;
        let id = created["event_id"].as_str().unwrap();
        let peer = fx.peers[0];
        sqlx::query("UPDATE calendar_deliveries SET payment = ?, admission_state = 'unknown', admission_hash = 'unanswerable-admission', admission_msat = 1000 WHERE event_id = ? AND recipient = ?")
            .bind(payment).bind(id).bind(peer.to_hex()).execute(fx.db.pool()).await.unwrap();
        let payments = fx.wallet.list_payments(100).await.unwrap().len();
        let sent = fx.transport.sent_envelopes.lock().unwrap().len();
        for _ in 0..2 {
            let result = fx
                .request(
                    "PUT",
                    &format!("/api/v1/calendar/events/{id}"),
                    json!({"title":"admission fenced"}),
                )
                .await;
            assert_eq!(result["failed_for"], json!([peer.to_hex()]));
            assert_eq!(result["delivered_to"], json!([fx.peers[1].to_hex()]));
        }
        assert_eq!(
            fx.wallet.list_payments(100).await.unwrap().len(),
            payments + 2
        );
        assert!(fx.transport.sent_envelopes.lock().unwrap()[sent..]
            .iter()
            .all(|(recipient, _)| *recipient != peer));
        let rows = fx.db.list_calendar_deliveries(id).await.unwrap();
        let blocked: Vec<_> = rows
            .iter()
            .filter(|row| row.recipient == peer.to_hex())
            .collect();
        assert_eq!(
            blocked.len(),
            1,
            "blocked attendee must not gain a new intent"
        );
        assert_eq!(blocked[0].payment, payment);
        assert_eq!(blocked[0].admission_state, "unknown");
    }
}

#[tokio::test]
async fn calendar_redelivery_reuses_paid_envelope_after_send_fault() {
    let fx = Fixture::new().await;
    let peer = fx.peers[0];
    fx.transport.fail_envelope_for.lock().unwrap().push(peer);
    let created = fx.create().await;
    assert_eq!(created["queued_for"], json!([peer.to_hex()]));
    let saved = fx
        .db
        .get_messages_for_recipient(&Recipient::Node(peer), 10, None)
        .await
        .unwrap()
        .pop()
        .unwrap();
    let balance = fx.wallet.get_balance_msat().await.unwrap();
    let payments = fx.wallet.list_payments(100).await.unwrap().len();
    fx.transport.fail_envelope_for.lock().unwrap().clear();
    let result = fx.redeliver(created["event_id"].as_str().unwrap()).await;
    assert_eq!(result["delivered_to"], json!([peer.to_hex()]));
    {
        let envelopes = fx.transport.sent_envelopes.lock().unwrap();
        assert_eq!(envelopes.len(), 2);
        assert_eq!(
            serde_json::to_value(&envelopes[1].1).unwrap(),
            serde_json::to_value(&saved).unwrap()
        );
    }
    fx.redeliver(created["event_id"].as_str().unwrap()).await;
    assert_eq!(fx.transport.sent_envelopes.lock().unwrap().len(), 2);
    assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), payments);
    assert_eq!(fx.wallet.get_balance_msat().await.unwrap(), balance);
}

#[tokio::test]
async fn calendar_redelivery_remembers_queued_delivery_acknowledgements() {
    for legacy in [false, true] {
        let fx = Fixture::new().await;
        let peer = fx.peers[0];
        fx.transport.fail_envelope_for.lock().unwrap().push(peer);
        let created = fx.create().await;
        let saved = fx
            .db
            .get_messages_for_recipient(&Recipient::Node(peer), 10, None)
            .await
            .unwrap()
            .pop()
            .unwrap();
        let sender = fx.state.identity.node_id();
        let acked = if legacy {
            fx.db
                .acknowledge_pending_payment(
                    &saved.id,
                    &peer,
                    sender,
                    &saved.payment_proof.payment_hash,
                )
                .await
                .unwrap()
        } else {
            fx.db
                .acknowledge_pending(&saved.id, &peer, sender)
                .await
                .unwrap()
        };
        assert!(acked);
        fx.transport.fail_envelope_for.lock().unwrap().clear();
        let result = fx.redeliver(created["event_id"].as_str().unwrap()).await;
        assert_eq!(result["delivered_to"], json!([]));
        assert_eq!(fx.transport.sent_envelopes.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn calendar_redelivery_retains_failures_from_updates() {
    let fx = Fixture::new().await;
    let created = fx.create().await;
    let id = created["event_id"].as_str().unwrap();
    let peer = fx.peers[0];
    sqlx::raw_sql(&format!("CREATE TRIGGER fail_prepare BEFORE INSERT ON pending_deliveries WHEN NEW.recipient_id = '{}' BEGIN SELECT RAISE(ABORT, 'prepare fault'); END", peer.to_hex())).execute(fx.db.pool()).await.unwrap();
    let updated = fx
        .request(
            "PUT",
            &format!("/api/v1/calendar/events/{id}"),
            json!({"title":"updated"}),
        )
        .await;
    assert_eq!(updated["failures"][0]["payment"], "settled");
    sqlx::raw_sql("DROP TRIGGER fail_prepare")
        .execute(fx.db.pool())
        .await
        .unwrap();
    let payments = fx.wallet.list_payments(100).await.unwrap().len();
    let result = fx.redeliver(id).await;
    assert_eq!(result["delivered_to"], json!([peer.to_hex()]));
    assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), payments);
}

#[tokio::test]
async fn calendar_redelivery_serializes_concurrent_retries() {
    let fx = Fixture::new().await;
    fx.transport
        .fail_envelope_for
        .lock()
        .unwrap()
        .push(fx.peers[0]);
    let created = fx.create().await;
    fx.transport.fail_envelope_for.lock().unwrap().clear();
    let id = created["event_id"].as_str().unwrap();
    let (a, b) = tokio::join!(fx.redeliver(id), fx.redeliver(id));
    assert_eq!(
        a["delivered_to"].as_array().unwrap().len() + b["delivered_to"].as_array().unwrap().len(),
        1
    );
    assert_eq!(fx.transport.sent_envelopes.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn calendar_redelivery_survives_storage_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("calendar.sqlite");
    let db = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
    let mut fx = Fixture::with_db(db).await;
    fx.transport
        .fail_envelope_for
        .lock()
        .unwrap()
        .push(fx.peers[0]);
    let created = fx.create().await;
    fx.transport.fail_envelope_for.lock().unwrap().clear();
    let reopened = Arc::new(SqliteStorage::open(path.to_str().unwrap()).await.unwrap());
    Arc::get_mut(&mut fx.state).unwrap().storage = reopened;
    let payments = fx.wallet.list_payments(100).await.unwrap().len();
    let result = fx.redeliver(created["event_id"].as_str().unwrap()).await;
    assert_eq!(result["delivered_to"], json!([fx.peers[0].to_hex()]));
    assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), payments);
}

#[tokio::test]
async fn calendar_redelivery_requires_write_scopes_and_event_owner() {
    use konsensus_api::auth::{create_token, Scope};
    let fx = Fixture::new().await;
    let created = fx.create().await;
    let uri = format!(
        "/api/v1/calendar/events/{}/redeliver",
        created["event_id"].as_str().unwrap()
    );
    let (_, other) = NodeIdentity::generate().unwrap();
    for (actor, scopes) in [
        (fx.state.identity.node_id().to_hex(), vec![Scope::Admin]),
        (fx.state.identity.node_id().to_hex(), vec![Scope::Spend]),
        (other.node_id().to_hex(), Scope::all()),
    ] {
        let token = create_token(&actor, &fx.state.jwt_secret, scopes).unwrap();
        let response = common::test_router(fx.state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&uri)
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            matches!(
                response.status(),
                StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED
            ),
            "{}",
            response.status()
        );
    }
}

#[tokio::test]
async fn calendar_interrupted_payment_blocks_another_edit() {
    let fx = Fixture::new().await;
    let created = fx.create().await;
    let id = created["event_id"].as_str().unwrap();
    let payments = fx.wallet.list_payments(100).await.unwrap().len();
    fx.wallet.defer_next_keysend_settlement(u32::MAX).await;
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/calendar/events/{id}"))
        .header("authorization", common::auth_header(&fx.state))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"title":"interrupted"}"#))
        .unwrap();
    let router = common::test_router(fx.state.clone());
    let task = tokio::spawn(router.oneshot(request));
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let saved: Option<String> = sqlx::query_scalar("SELECT payment_hash FROM calendar_deliveries WHERE event_id = ? AND payment = 'unknown'")
                .bind(id).fetch_optional(fx.db.pool()).await.unwrap().flatten();
            if saved.is_some() { break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let result = fx
        .request(
            "PUT",
            &format!("/api/v1/calendar/events/{id}"),
            json!({"title":"next edit"}),
        )
        .await;
    assert_eq!(result["failed_for"], json!([fx.peers[0].to_hex()]));
    assert_eq!(result["failures"][0]["payment"], "refused");
    assert_eq!(result["failures"][0]["amount_msat"], 0);
    assert!(result["failures"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("unknown"));
    assert_eq!(
        fx.wallet.list_payments(100).await.unwrap().len(),
        payments + 2,
        "one interrupted payment and one to the healthy attendee"
    );
}

/// The backend settles the payment but loses its dispatch response. The API
/// cannot know the outcome and must retain that uncertainty across edits.
struct LostReplyWallet {
    inner: Arc<MockLightningProvider>,
    lose_next: std::sync::atomic::AtomicBool,
    status: Option<(String, konsensus_core::traits::lightning::PaymentStatus)>,
}

#[async_trait::async_trait]
impl LightningProvider for LostReplyWallet {
    async fn create_invoice(
        &self,
        amount: u64,
        description: &str,
        expiry: u32,
    ) -> Result<
        konsensus_core::traits::lightning::Invoice,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.inner.create_invoice(amount, description, expiry).await
    }
    async fn pay_invoice(
        &self,
        invoice: &str,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.inner.pay_invoice(invoice).await
    }
    async fn get_payment_status(
        &self,
        hash: &str,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        if let Some((expected, status)) = &self.status {
            if expected == hash {
                // The mock indexes synchronous keysend records with a prefix;
                // script the status using its complete recorded payment details.
                let mut details = self
                    .inner
                    .list_payments(100)
                    .await?
                    .into_iter()
                    .find(|payment| payment.payment_hash == hash)
                    .ok_or_else(|| {
                        konsensus_core::traits::lightning::LightningError::PaymentNotFound(
                            hash.into(),
                        )
                    })?;
                details.status = *status;
                return Ok(details);
            }
        }
        self.inner.get_payment_status(hash).await
    }
    async fn get_balance_msat(
        &self,
    ) -> Result<u64, konsensus_core::traits::lightning::LightningError> {
        self.inner.get_balance_msat().await
    }
    async fn is_available(&self) -> bool {
        true
    }
    async fn keysend_with_fee_limit(
        &self,
        dest: &str,
        amount: u64,
        memo: Option<&str>,
        cap: u64,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        let paid = self
            .inner
            .keysend_with_fee_limit(dest, amount, memo, cap)
            .await?;
        if self
            .lose_next
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            Err(
                konsensus_core::traits::lightning::LightningError::Connection(
                    "dispatch response lost".into(),
                ),
            )
        } else {
            Ok(paid)
        }
    }
}

#[tokio::test]
async fn calendar_unknown_payment_response_is_retained_and_never_repaid_by_edit() {
    let mut fx = Fixture::new().await;
    Arc::get_mut(&mut fx.state).unwrap().lightning = Arc::new(LostReplyWallet {
        inner: fx.wallet.clone(),
        lose_next: true.into(),
        status: None,
    });
    let created = fx.create().await;
    assert_eq!(created["failures"][0]["payment"], "unknown", "{created}");
    let id = created["event_id"].as_str().unwrap();
    let payments = fx.wallet.list_payments(100).await.unwrap().len();
    let result = fx
        .request(
            "PUT",
            &format!("/api/v1/calendar/events/{id}"),
            json!({"title":"edited"}),
        )
        .await;
    assert_eq!(result["failed_for"], json!([fx.peers[0].to_hex()]));
    assert_eq!(result["failures"][0]["payment"], "refused");
    assert_eq!(result["failures"][0]["amount_msat"], 0);
    assert_eq!(
        fx.wallet.list_payments(100).await.unwrap().len(),
        payments + 1
    );
}

#[tokio::test]
async fn calendar_redelivery_does_not_resend_fresh_dispatch_after_status_write_failure() {
    for action in ["create", "update", "redeliver"] {
        let fx = Fixture::new().await;
        let peer = fx.peers[0];
        let previous = if action == "create" {
            None
        } else {
            if action == "redeliver" {
                fx.transport.fail_envelope_for.lock().unwrap().push(peer);
            }
            let created = fx.create().await;
            fx.transport.fail_envelope_for.lock().unwrap().clear();
            Some(created["event_id"].as_str().unwrap().to_owned())
        };
        sqlx::raw_sql(&format!("CREATE TRIGGER fail_delivered BEFORE UPDATE ON calendar_deliveries WHEN NEW.delivered = TRUE AND NEW.recipient = '{}' BEGIN SELECT RAISE(ABORT, 'sent status fault'); END", peer.to_hex())).execute(fx.db.pool()).await.unwrap();
        let failed = match action {
            "create" => fx.create().await,
            "update" => {
                fx.request(
                    "PUT",
                    &format!("/api/v1/calendar/events/{}", previous.as_ref().unwrap()),
                    json!({"title":"changed"}),
                )
                .await
            }
            _ => fx.redeliver(previous.as_ref().unwrap()).await,
        };
        assert_eq!(failed["failures"][0]["payment"], "settled", "{failed}");
        sqlx::raw_sql("DROP TRIGGER fail_delivered")
            .execute(fx.db.pool())
            .await
            .unwrap();
        let sent = fx.transport.sent_envelopes.lock().unwrap().len();
        let payments = fx.wallet.list_payments(100).await.unwrap().len();
        let result = fx.redeliver(failed["event_id"].as_str().unwrap()).await;
        assert_eq!(result["delivered_to"], json!([]), "{action}: {result}");
        assert_eq!(result["failures"][0]["payment"], "settled");
        assert_eq!(result["failures"][0]["amount_msat"], 0);
        assert_eq!(result["failures"][0]["original_paid_msat"], 1000);
        assert_eq!(result["amount_msat"], 0);
        assert_eq!(result["original_paid_msat"], 1000);
        assert!(result["failures"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("owner reconciliation"));
        assert_eq!(fx.transport.sent_envelopes.lock().unwrap().len(), sent);
        assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), payments);
    }
}

#[tokio::test]
async fn calendar_redelivery_does_not_resend_fresh_cancelled_dispatch() {
    let fx = Fixture::new().await;
    fx.transport
        .fail_envelope_for
        .lock()
        .unwrap()
        .push(fx.peers[0]);
    let created = fx.create().await;
    fx.transport.fail_envelope_for.lock().unwrap().clear();
    sqlx::query(
        "UPDATE calendar_deliveries SET created_at_ms = ? WHERE event_id = ? AND recipient = ?",
    )
    .bind(chrono::Utc::now().timestamp_millis() - 61_000)
    .bind(created["event_id"].as_str().unwrap())
    .bind(fx.peers[0].to_hex())
    .execute(fx.db.pool())
    .await
    .unwrap();
    let gate = Arc::new(common::PeerWriteGate::default());
    *fx.transport.envelope_sent_gate.lock().unwrap() = Some(gate.clone());
    let request = Request::builder()
        .method("POST")
        .uri(format!(
            "/api/v1/calendar/events/{}/redeliver",
            created["event_id"].as_str().unwrap()
        ))
        .header("authorization", common::auth_header(&fx.state))
        .body(Body::empty())
        .unwrap();
    let task = tokio::spawn(common::test_router(fx.state.clone()).oneshot(request));
    tokio::time::timeout(std::time::Duration::from_secs(10), gate.entered.notified())
        .await
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let payments = fx.wallet.list_payments(100).await.unwrap().len();
    let result = fx.redeliver(created["event_id"].as_str().unwrap()).await;
    assert_eq!(result["delivered_to"], json!([]));
    assert_eq!(result["failures"][0]["payment"], "settled");
    assert!(result["failures"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("owner reconciliation"));
    assert_eq!(fx.transport.sent_envelopes.lock().unwrap().len(), 2);
    assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), payments);
}

#[tokio::test]
async fn calendar_cancel_before_payment_dispatch_allows_one_payment_on_update() {
    for redeliver_first in [false, true] {
        let mut fx = Fixture::new().await;
        let created = fx.create().await;
        let id = created["event_id"].as_str().unwrap();
        // Stop before the wallet is called, while awaiting an invoice from the peer.
        fx.state.peer_ln_pubkeys.lock().await.clear();
        let temporary = Arc::new(common::ConnectedStubTransport::new(
            Vec::new(),
            fx.state.invoice_requests.clone(),
        ));
        Arc::get_mut(&mut fx.state).unwrap().transport = temporary;
        Arc::get_mut(&mut fx.transport).unwrap().invoice_refuser = Some(Box::new(|_| Some(None)));
        Arc::get_mut(&mut fx.state).unwrap().transport = fx.transport.clone();
        let payments = fx.wallet.list_payments(100).await.unwrap().len();
        let request = Request::builder()
            .method("PUT")
            .uri(format!("/api/v1/calendar/events/{id}"))
            .header("authorization", common::auth_header(&fx.state))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"title":"cancel before dispatch"}"#))
            .unwrap();
        let task = tokio::spawn(common::test_router(fx.state.clone()).oneshot(request));
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while fx.transport.invoice_purposes.lock().unwrap().is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), payments);
        if redeliver_first {
            fx.redeliver(id).await;
            let rows = fx.db.list_calendar_deliveries(id).await.unwrap();
            assert_eq!(
                rows.iter().filter(|row| row.payment == "refused").count(),
                1
            );
            assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), payments);
        }
        for peer in &fx.peers {
            fx.state.peer_ln_pubkeys.lock().await.insert(
                *peer,
                konsensus_api::state::PeerLightningKey::Verified(format!("02{}", "aa".repeat(32))),
            );
        }
        let result = fx
            .request(
                "PUT",
                &format!("/api/v1/calendar/events/{id}"),
                json!({"title":"retry"}),
            )
            .await;
        assert_eq!(result["failed_for"], json!([]));
        assert_eq!(
            fx.wallet.list_payments(100).await.unwrap().len(),
            payments + 2
        );
        let rows = fx.db.list_calendar_deliveries(id).await.unwrap();
        assert_eq!(
            rows.iter().filter(|row| row.payment == "refused").count(),
            1
        );
    }
}

async fn reconcile_stored_payment(
    status: konsensus_core::traits::lightning::PaymentStatus,
    redeliver_first: bool,
) {
    use konsensus_core::traits::lightning::PaymentStatus;
    let mut fx = Fixture::new().await;
    let created = fx.create().await;
    let id = created["event_id"].as_str().unwrap();
    let peer = fx.peers[0];
    let (delivery_id, hash): (String, String) = sqlx::query_as(
        "SELECT id, payment_hash FROM calendar_deliveries WHERE event_id = ? AND recipient = ?",
    )
    .bind(id)
    .bind(peer.to_hex())
    .fetch_one(fx.db.pool())
    .await
    .unwrap();
    sqlx::query("UPDATE calendar_events SET attendees_json = ? WHERE id = ?")
        .bind(json!([peer.to_hex()]).to_string())
        .bind(id)
        .execute(fx.db.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE calendar_deliveries SET payment = 'unknown', dispatching = TRUE WHERE event_id = ? AND recipient = ?")
        .bind(id).bind(peer.to_hex()).execute(fx.db.pool()).await.unwrap();
    Arc::get_mut(&mut fx.state).unwrap().lightning = Arc::new(LostReplyWallet {
        inner: fx.wallet.clone(),
        lose_next: false.into(),
        status: Some((hash, status)),
    });
    let payments = fx.wallet.list_payments(100).await.unwrap().len();
    if redeliver_first {
        fx.redeliver(id).await;
    } else {
        fx.request(
            "PUT",
            &format!("/api/v1/calendar/events/{id}"),
            json!({"title":"reconcile"}),
        )
        .await;
    }
    let row = fx
        .db
        .list_calendar_deliveries(id)
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.id == delivery_id)
        .unwrap();
    let expected = match status {
        PaymentStatus::Settled => "settled",
        PaymentStatus::Failed | PaymentStatus::Expired => "refused",
        _ => "unknown",
    };
    assert_eq!(row.payment, expected);
    assert_eq!(
        row.amount_msat,
        if expected == "refused" { 0 } else { 1000 }
    );
    if expected == "refused" {
        if redeliver_first {
            fx.request(
                "PUT",
                &format!("/api/v1/calendar/events/{id}"),
                json!({"title":"retry"}),
            )
            .await;
        }
        assert_eq!(
            fx.wallet.list_payments(100).await.unwrap().len(),
            payments + 1
        );
    } else {
        assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), payments);
    }
}

#[tokio::test]
async fn calendar_reconciles_succeeded_hash_without_new_payment() {
    for redeliver in [false, true] {
        reconcile_stored_payment(
            konsensus_core::traits::lightning::PaymentStatus::Settled,
            redeliver,
        )
        .await;
    }
}

#[tokio::test]
async fn calendar_reconciles_final_failed_hash_and_update_pays_once() {
    for redeliver in [false, true] {
        reconcile_stored_payment(
            konsensus_core::traits::lightning::PaymentStatus::Failed,
            redeliver,
        )
        .await;
    }
}

#[tokio::test]
async fn calendar_reconciles_expired_hash_and_update_pays_once() {
    for redeliver in [false, true] {
        reconcile_stored_payment(
            konsensus_core::traits::lightning::PaymentStatus::Expired,
            redeliver,
        )
        .await;
    }
}

#[tokio::test]
async fn calendar_pending_hash_stays_unknown_without_new_payment() {
    for status in [
        konsensus_core::traits::lightning::PaymentStatus::Pending,
        konsensus_core::traits::lightning::PaymentStatus::InFlight,
    ] {
        for redeliver in [false, true] {
            reconcile_stored_payment(status, redeliver).await;
        }
    }
}

#[tokio::test]
async fn calendar_redelivery_resends_stale_dispatch_with_original_envelope_without_payment() {
    let fx = Fixture::new().await;
    let peer = fx.peers[0];
    fx.transport.fail_envelope_for.lock().unwrap().push(peer);
    let created = fx.create().await;
    let id = created["event_id"].as_str().unwrap();
    let saved = fx
        .db
        .get_messages_for_recipient(&Recipient::Node(peer), 10, None)
        .await
        .unwrap()
        .pop()
        .unwrap();
    sqlx::query("UPDATE calendar_deliveries SET dispatching = TRUE, created_at_ms = ? WHERE event_id = ? AND recipient = ?")
        .bind(chrono::Utc::now().timestamp_millis() - 61_000).bind(id).bind(peer.to_hex()).execute(fx.db.pool()).await.unwrap();
    fx.transport.fail_envelope_for.lock().unwrap().clear();
    let payments = fx.wallet.list_payments(100).await.unwrap().len();
    let result = fx.redeliver(id).await;
    assert_eq!(result["delivered_to"], json!([peer.to_hex()]));
    let actual = fx
        .transport
        .sent_envelopes
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .1
        .clone();
    assert_eq!(
        serde_json::to_value(actual).unwrap(),
        serde_json::to_value(saved).unwrap()
    );
    assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), payments);
    assert_eq!(fx.redeliver(id).await["delivered_to"], json!([]));
}

#[tokio::test]
async fn calendar_unanswerable_hash_stays_unknown_without_new_payment() {
    for redeliver in [false, true] {
        let fx = Fixture::new().await;
        let created = fx.create().await;
        let id = created["event_id"].as_str().unwrap();
        let peer = fx.peers[0];
        sqlx::query("UPDATE calendar_events SET attendees_json = ? WHERE id = ?")
            .bind(json!([peer.to_hex()]).to_string())
            .bind(id)
            .execute(fx.db.pool())
            .await
            .unwrap();
        sqlx::query("UPDATE calendar_deliveries SET payment = 'unknown', payment_hash = 'unanswerable', dispatching = FALSE WHERE event_id = ? AND recipient = ?")
            .bind(id).bind(peer.to_hex()).execute(fx.db.pool()).await.unwrap();
        let payments = fx.wallet.list_payments(100).await.unwrap().len();
        if redeliver {
            fx.redeliver(id).await;
        } else {
            fx.request(
                "PUT",
                &format!("/api/v1/calendar/events/{id}"),
                json!({"title":"reconcile"}),
            )
            .await;
        }
        let rows = fx.db.list_calendar_deliveries(id).await.unwrap();
        assert_eq!(
            rows.iter()
                .find(|row| row.recipient == peer.to_hex())
                .unwrap()
                .payment,
            "unknown"
        );
        assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), payments);
    }
}

#[tokio::test]
async fn calendar_cancel_during_tip_recheck_before_wallet_allows_one_payment_on_update() {
    let mut fx = Fixture::new().await;
    let created = fx.create().await;
    let id = created["event_id"].as_str().unwrap();
    let chain = Arc::new(common::TipDownChain::after(usize::MAX));
    Arc::get_mut(&mut fx.state).unwrap().chain = chain.clone();
    let keys = fx.state.peer_ln_pubkeys.lock().await;
    let payments = fx.wallet.list_payments(100).await.unwrap().len();
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/calendar/events/{id}"))
        .header("authorization", common::auth_header(&fx.state))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"title":"cancel before wallet poll"}"#))
        .unwrap();
    let task = tokio::spawn(common::test_router(fx.state.clone()).oneshot(request));
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while chain.reads() < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    // The payment tip has been observed, but the verified-key read is parked.
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    tokio::time::resume();
    let gate = Arc::new(common::PeerWriteGate::default());
    *chain.read_gate.lock().unwrap() = Some(gate.clone());
    drop(keys);
    tokio::time::timeout(std::time::Duration::from_secs(10), gate.entered.notified())
        .await
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), payments);
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let rows = fx.db.list_calendar_deliveries(id).await.unwrap();
            if rows
                .iter()
                .all(|row| row.payment != "unknown" || !row.dispatching)
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("never-polled wallet intent must be released after cancellation");
    let result = fx
        .request(
            "PUT",
            &format!("/api/v1/calendar/events/{id}"),
            json!({"title":"retry"}),
        )
        .await;
    assert_eq!(result["failed_for"], json!([]));
    assert_eq!(
        fx.wallet.list_payments(100).await.unwrap().len(),
        payments + 2
    );
}

#[tokio::test]
async fn calendar_redelivery_sends_only_latest_saved_envelope_per_attendee() {
    for latest_delivered in [false, true] {
        let fx = Fixture::new().await;
        let peer = fx.peers[1];
        fx.transport.fail_envelope_for.lock().unwrap().push(peer);
        let created = fx.create().await;
        let id = created["event_id"].as_str().unwrap();
        // Both the invite and an intermediate update remain paid and undelivered.
        fx.request(
            "PUT",
            &format!("/api/v1/calendar/events/{id}"),
            json!({"title":"intermediate"}),
        )
        .await;
        if latest_delivered {
            fx.transport.fail_envelope_for.lock().unwrap().clear();
        }
        let updated = fx
            .request(
                "PUT",
                &format!("/api/v1/calendar/events/{id}"),
                json!({"title":"latest"}),
            )
            .await;
        assert_eq!(updated["amount_msat"], 2000);
        let latest_id = updated["message_id"].as_str().unwrap().to_owned();
        let saved = fx
            .db
            .get_message(&konsensus_core::MessageId::from_hex(&latest_id).unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(saved.kind, konsensus_core::kind::KIND_CALENDAR_UPDATE);
        // Retry timestamps can move backwards or tie; neither changes save order.
        sqlx::query("UPDATE calendar_deliveries SET created_at_ms = CASE WHEN message_id = ? THEN 0 ELSE 1 END WHERE event_id = ?")
            .bind(&latest_id).bind(id).execute(fx.db.pool()).await.unwrap();
        fx.transport.fail_envelope_for.lock().unwrap().clear();
        let payments = fx.wallet.list_payments(100).await.unwrap().len();
        let balance = fx.wallet.get_balance_msat().await.unwrap();
        let sent = fx.transport.sent_envelopes.lock().unwrap().len();
        let result = fx.redeliver(id).await;
        assert_eq!(result["amount_msat"], 0);
        assert_eq!(result["failed_for"], json!([]));
        if latest_delivered {
            assert_eq!(result["delivered_to"], json!([]));
            assert_eq!(result["original_paid_msat"], 0);
            assert_eq!(fx.transport.sent_envelopes.lock().unwrap().len(), sent);
        } else {
            assert_eq!(result["delivered_to"], json!([peer.to_hex()]));
            assert_eq!(result["original_paid_msat"], 1000);
            let envelopes = fx.transport.sent_envelopes.lock().unwrap();
            assert_eq!(envelopes.len(), sent + 1);
            assert_eq!(
                serde_json::to_value(&envelopes[sent].1).unwrap(),
                serde_json::to_value(&saved).unwrap()
            );
        }
        assert_eq!(fx.redeliver(id).await["delivered_to"], json!([]));
        assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), payments);
        assert_eq!(fx.wallet.get_balance_msat().await.unwrap(), balance);
        let rows = fx.db.list_calendar_deliveries(id).await.unwrap();
        assert_eq!(
            rows.iter()
                .filter(|row| row.recipient == peer.to_hex() && !row.delivered)
                .count(),
            2
        );
    }
}

#[tokio::test]
async fn calendar_refused_attendee_is_paid_once_on_next_update() {
    let fx = Fixture::new().await;
    let peer = fx.peers[0];
    // No verified key: the invoice request fails before wallet dispatch.
    fx.state.peer_ln_pubkeys.lock().await.remove(&peer);
    fx.transport
        .fail_send_for
        .lock()
        .unwrap()
        .push(String::new());
    let created = fx.create().await;
    let id = created["event_id"].as_str().unwrap();
    assert_eq!(created["failures"][0]["payment"], "refused");
    assert_eq!(created["failures"][0]["amount_msat"], 0);
    assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), 1);
    assert!(fx
        .db
        .list_calendar_deliveries(id)
        .await
        .unwrap()
        .iter()
        .any(|row| row.recipient == peer.to_hex() && row.payment == "refused"));
    fx.state.peer_ln_pubkeys.lock().await.insert(
        peer,
        konsensus_api::state::PeerLightningKey::Verified(format!("02{}", "aa".repeat(32))),
    );
    fx.transport.fail_send_for.lock().unwrap().clear();
    let updated = fx
        .request(
            "PUT",
            &format!("/api/v1/calendar/events/{id}"),
            json!({"title":"retry refused"}),
        )
        .await;
    assert_eq!(updated["failed_for"], json!([]));
    assert_eq!(updated["amount_msat"], 2000);
    let rows = fx.db.list_calendar_deliveries(id).await.unwrap();
    let settled: Vec<_> = rows
        .iter()
        .filter(|row| row.recipient == peer.to_hex() && row.payment == "settled")
        .collect();
    assert_eq!(settled.len(), 1);
    assert!(settled[0].delivered);
    assert_eq!(settled[0].amount_msat, 1000);
    assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), 3);
    assert_eq!(fx.redeliver(id).await["delivered_to"], json!([]));
    assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), 3);
}

#[tokio::test]
async fn calendar_redelivery_and_update_race_never_duplicate_payments_or_deliveries() {
    for update_first in [false, true] {
        let fx = Fixture::new().await;
        fx.transport
            .fail_envelope_for
            .lock()
            .unwrap()
            .push(fx.peers[0]);
        let created = fx.create().await;
        let id = created["event_id"].as_str().unwrap();
        fx.transport.fail_envelope_for.lock().unwrap().clear();
        let gate = Arc::new(common::PeerWriteGate::default());
        *fx.transport.envelope_sent_gate.lock().unwrap() = Some(gate.clone());
        let fixture = &fx;
        let run = |update| async move {
            if update {
                fixture
                    .request(
                        "PUT",
                        &format!("/api/v1/calendar/events/{id}"),
                        json!({"title":"racing update"}),
                    )
                    .await
            } else {
                fixture.redeliver(id).await
            }
        };
        let first = run(update_first);
        let competing = async {
            tokio::time::timeout(std::time::Duration::from_secs(10), gate.entered.notified())
                .await
                .unwrap();
            let rival = run(!update_first);
            tokio::pin!(rival);
            let premature =
                tokio::time::timeout(std::time::Duration::from_millis(50), &mut rival).await;
            gate.release.notify_one();
            assert!(
                premature.is_err(),
                "same-event request must wait for active delivery"
            );
            rival.await
        };
        let (a, b) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(first, competing)
        })
        .await
        .unwrap();
        assert_eq!(a["failed_for"], json!([]));
        assert_eq!(b["failed_for"], json!([]));
        assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), 4);
        let rows = fx.db.list_calendar_deliveries(id).await.unwrap();
        let hashes: std::collections::HashSet<_> = rows
            .iter()
            .filter_map(|row| row.payment_hash.as_ref())
            .collect();
        assert_eq!(hashes.len(), 4);
        for peer in &fx.peers {
            assert_eq!(
                rows.iter()
                    .filter(|row| row.recipient == peer.to_hex() && row.payment == "settled")
                    .count(),
                2
            );
        }
        {
            let sent = fx.transport.sent_envelopes.lock().unwrap();
            let ids: std::collections::HashSet<_> = sent
                .iter()
                .map(|(peer, envelope)| (*peer, envelope.id))
                .collect();
            assert_eq!(
                ids.len(),
                sent.len(),
                "no delivery sends the same envelope twice"
            );
            for peer in &fx.peers {
                assert_eq!(
                    sent.iter()
                        .filter(|(recipient, envelope)| recipient == peer
                            && envelope.kind == konsensus_core::kind::KIND_CALENDAR_UPDATE)
                        .count(),
                    1
                );
            }
        }
        assert_eq!(fx.redeliver(id).await["delivered_to"], json!([]));
        assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), 4);
    }
}

// Exercise the real readmission ledger and two distinct invoice payments.
mod admission_split {
    use super::*;
    use konsensus_api::state::{InvoiceRequestOutcome, InvoiceResponseData, InvoiceResponseError};
    use konsensus_core::{
        traits::{
            lightning::{Invoice, LightningError, PaymentDetails},
            transport::{MessageTransport, TransportError},
        },
        UkmEnvelope,
    };
    use konsensus_lightning::shared_mock::SharedMockProvider;
    use std::{
        collections::HashMap,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    // Authenticated-peer transport fixture. Only the invoice exchange/admission delivery
    // is stubbed: the real API, real settlement ledger, and SQLite failures are exercised.
    struct ReadmitTransport {
        peer: NodeId,
        payee: Arc<SharedMockProvider>,
        pending: Arc<
            tokio::sync::Mutex<
                HashMap<String, tokio::sync::oneshot::Sender<InvoiceRequestOutcome>>,
            >,
        >,
        admitted: AtomicBool,
        proofs: AtomicUsize,
        refusals: AtomicUsize,
        before_admission_dispatch:
            Option<(Arc<SqliteStorage>, Arc<common::PeerWriteGate>, AtomicBool)>,
    }
    #[async_trait::async_trait]
    impl MessageTransport for ReadmitTransport {
        async fn send(&self, peer: &NodeId, env: &UkmEnvelope) -> Result<(), TransportError> {
            assert_eq!(*peer, self.peer);
            assert_eq!(env.ciphertext, b"konsensus:admission:v1");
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
            *peer == self.peer
        }
        async fn connected_since(&self, peer: &NodeId) -> Option<std::time::Instant> {
            if let Some((db, gate, armed)) = &self.before_admission_dispatch {
                if armed.load(Ordering::SeqCst) {
                    let unknown: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM calendar_deliveries WHERE admission_state = 'unknown'")
                        .fetch_one(db.pool()).await.unwrap();
                    if unknown > 0 && armed.swap(false, Ordering::SeqCst) {
                        gate.entered.notify_one();
                        gate.release.notified().await;
                    }
                }
            }
            // One live connection, established before this test's first payment.
            static SINCE: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
            self.is_connected(peer)
                .await
                .then(|| *SINCE.get_or_init(std::time::Instant::now))
        }
        async fn connected_peers(&self) -> Vec<NodeId> {
            vec![self.peer]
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
            assert!(*peer == self.peer);
            let admission = purpose.starts_with("konsensus:admission:");
            let result =
                if *peer == self.peer && !admission && !self.admitted.load(Ordering::SeqCst) {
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

    struct AdmissionWallet {
        inner: Arc<SharedMockProvider>,
        calls: AtomicUsize,
        lose_admission: bool,
        status_fee_msat: u64,
    }

    #[async_trait::async_trait]
    impl LightningProvider for AdmissionWallet {
        async fn create_invoice(
            &self,
            amount: u64,
            description: &str,
            expiry: u32,
        ) -> Result<Invoice, LightningError> {
            self.inner.create_invoice(amount, description, expiry).await
        }
        async fn pay_invoice_with_fee_limit(
            &self,
            invoice: &str,
            _: u64,
        ) -> Result<PaymentDetails, LightningError> {
            self.pay_invoice(invoice).await
        }
        async fn pay_invoice(&self, invoice: &str) -> Result<PaymentDetails, LightningError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) != 0 {
                return Err(LightningError::PaymentNotDispatched(
                    "message not dispatched".into(),
                ));
            }
            let paid = self.inner.pay_invoice(invoice).await?;
            if self.lose_admission {
                Err(LightningError::Connection("admission response lost".into()))
            } else {
                Ok(paid)
            }
        }
        async fn get_payment_status(&self, hash: &str) -> Result<PaymentDetails, LightningError> {
            let mut details = self.inner.get_payment_status(hash).await?;
            details.amount_msat += self.status_fee_msat;
            Ok(details)
        }
        async fn get_balance_msat(&self) -> Result<u64, LightningError> {
            self.inner.get_balance_msat().await
        }
        async fn is_available(&self) -> bool {
            true
        }
    }

    async fn exercise(lose_admission: bool, cancel_admission: bool, status_fee_msat: u64) {
        let dir = tempfile::tempdir().unwrap();
        let ledger = dir.path().join("payments.sqlite");
        let payer = Arc::new(SharedMockProvider::new(&ledger, "payer", 10000).unwrap());
        let payee = Arc::new(SharedMockProvider::new(&ledger, "payee", 0).unwrap());
        let wallet = Arc::new(AdmissionWallet {
            inner: payer.clone(),
            calls: AtomicUsize::new(0),
            lose_admission,
            status_fee_msat,
        });
        let db = Arc::new(SqliteStorage::in_memory().await.unwrap());
        let mut state = common::test_state_with_lightning(wallet.clone());
        let (_, identity) = NodeIdentity::generate().unwrap();
        let peer = *identity.node_id();
        let gate = Arc::new(common::PeerWriteGate::default());
        let transport = Arc::new(ReadmitTransport {
            peer,
            payee,
            pending: state.invoice_requests.clone(),
            admitted: AtomicBool::new(false),
            proofs: AtomicUsize::new(0),
            refusals: AtomicUsize::new(0),
            before_admission_dispatch: cancel_admission
                .then(|| (db.clone(), gate.clone(), AtomicBool::new(true))),
        });
        let mutable = Arc::get_mut(&mut state).unwrap();
        mutable.storage = db.clone();
        mutable.transport = transport;
        let target = konsensus_crypto::SessionManager::new(Arc::new(identity));
        state
            .session_manager
            .initiate_session(&peer, &target.prekey_bundle().await)
            .await
            .unwrap();
        common::contact_price_table(&state, peer).await;
        let request = common::test_router(state.clone()).oneshot(Request::builder()
            .method("POST").uri("/api/v1/calendar/events")
            .header("authorization", common::auth_header(&state)).header("content-type", "application/json")
            .body(Body::from(json!({"title":"split admission", "start":1000, "end":2000, "attendees":[peer.to_hex()]}).to_string())).unwrap());
        let task = tokio::spawn(request);
        if cancel_admission {
            tokio::time::timeout(std::time::Duration::from_secs(5), gate.entered.notified())
                .await
                .unwrap();
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            let id: String = sqlx::query_scalar("SELECT event_id FROM calendar_deliveries")
                .fetch_one(db.pool())
                .await
                .unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                loop {
                    let row = db
                        .list_calendar_deliveries(&id)
                        .await
                        .unwrap()
                        .pop()
                        .unwrap();
                    if row.admission_state == "refused" {
                        assert_eq!(row.admission_msat, 0);
                        assert_eq!(row.payment, "unknown", "admission rollback must not change the message intent");
                        assert_eq!(row.amount_msat, 0);
                        assert!(row.payment_hash.is_none());
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("never-polled admission must be refused after cancellation");
            assert_eq!(wallet.calls.load(Ordering::SeqCst), 0);
            assert_eq!(payer.get_balance_msat().await.unwrap(), 10000);
            return;
        }
        let response = task.await.unwrap().unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let created: Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 16384)
                .await
                .unwrap(),
        )
        .unwrap();
        let id = created["event_id"].as_str().unwrap();
        assert_eq!(payer.get_balance_msat().await.unwrap(), 9000);
        let row = db
            .list_calendar_deliveries(id)
            .await
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(
            row.payment, "refused",
            "admission settlement must not settle the message"
        );
        assert_eq!(row.amount_msat, 0);
        assert_eq!(
            row.admission_state,
            if lose_admission { "unknown" } else { "settled" }
        );
        assert_eq!(row.admission_msat, 1000);
        assert!(row.admission_hash.is_some());
        for _ in 0..2 {
            let response = common::test_router(state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/api/v1/calendar/events/{id}/redeliver"))
                        .header("authorization", common::auth_header(&state))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let redelivered: Value = serde_json::from_slice(
                &axum::body::to_bytes(response.into_body(), 16384)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(redelivered["original_paid_msat"], 1000);
            assert_eq!(redelivered["amount_msat"], 0);
            assert_eq!(redelivered["failed_for"], json!([peer.to_hex()]));
            assert_eq!(redelivered["failures"][0]["original_paid_msat"], 1000);
            let row = db
                .list_calendar_deliveries(id)
                .await
                .unwrap()
                .pop()
                .unwrap();
            assert_eq!(
                row.payment, "refused",
                "a settled admission hash cannot settle an unpaid message"
            );
            assert_eq!(row.amount_msat, 0);
            assert!(row.payment_hash.is_none());
            assert!(row.message_id.is_none());
            assert_eq!(row.admission_state, "settled");
            assert_eq!(row.admission_msat, 1000);
            assert!(
                db.list_calendar_deliveries(id).await.unwrap().iter().all(
                    |row| row.payment != "unknown" && row.admission_state != "unknown"
                ),
                "reconciled admission must leave no payment fence"
            );
            assert_eq!(
                payer
                    .get_payment_status(row.admission_hash.as_deref().unwrap())
                    .await
                    .unwrap()
                    .status,
                konsensus_core::traits::lightning::PaymentStatus::Settled
            );
        }
        assert_eq!(
            wallet.calls.load(Ordering::SeqCst),
            if lose_admission { 1 } else { 2 }
        );
        assert_eq!(payer.get_balance_msat().await.unwrap(), 9000);
    }

    #[tokio::test]
    async fn calendar_admission_settled_message_not_dispatched_keeps_separate_states() {
        exercise(false, false, 0).await;
    }

    #[tokio::test]
    async fn calendar_lost_admission_response_reconciles_without_settling_unpaid_message() {
        exercise(true, false, 0).await;
    }

    #[tokio::test]
    async fn calendar_reconciles_admission_amount_plus_fee_without_new_payment_or_fence() {
        exercise(true, false, 25).await;
    }
    #[tokio::test]
    async fn calendar_cancel_before_admission_wallet_poll_refuses_only_admission_intent() {
        exercise(false, true, 0).await;
    }
}
