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
        assert_eq!(result["failures"][0]["amount_msat"], 1000);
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
    sqlx::query("INSERT INTO calendar_deliveries (id, event_id, recipient, payment, amount_msat, delivered) VALUES ('unknown', ?, ?, 'unknown', 1000, FALSE)")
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
        while fx.wallet.list_payments(100).await.unwrap().len() == payments {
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
async fn calendar_redelivery_never_resends_after_sent_status_write_failure() {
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
        assert!(result["failures"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("owner reconciliation"));
        assert_eq!(fx.transport.sent_envelopes.lock().unwrap().len(), sent);
        assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), payments);
    }
}

#[tokio::test]
async fn calendar_redelivery_never_resends_after_cancelled_dispatch() {
    let fx = Fixture::new().await;
    fx.transport
        .fail_envelope_for
        .lock()
        .unwrap()
        .push(fx.peers[0]);
    let created = fx.create().await;
    fx.transport.fail_envelope_for.lock().unwrap().clear();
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
