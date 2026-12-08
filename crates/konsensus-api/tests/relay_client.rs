//! Offline relay fallback guards, journal recovery and bounded paid deposits.
mod common;
use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use konsensus_core::{
    kind,
    relay_client::{BindingStatus, RelayClient, RelayPointer, RelayReply},
    traits::{
        lightning::LightningProvider,
        transport::{ConnectedPeerInfo, MessageTransport, TransportError},
    },
    NodeId, NodeIdentity, UkmEnvelope,
};
use konsensus_storage::{OutboxOperation, SqliteStorage, Storage};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};
use tower::ServiceExt;

struct RelayTransport {
    relay: NodeId,
    client: Arc<RelayClient>,
    status: Mutex<BindingStatus>,
    capability: AtomicBool,
    connects: AtomicUsize,
    sends: AtomicUsize,
    deposits: Mutex<Vec<UkmEnvelope>>,
    reject_deposits: AtomicBool,
    generation: Instant,
}
#[async_trait]
impl MessageTransport for RelayTransport {
    async fn send(&self, peer: &NodeId, envelope: &UkmEnvelope) -> Result<(), TransportError> {
        if *peer != self.relay {
            return Err(TransportError::NotConnected(peer.to_hex()));
        }
        self.sends.fetch_add(1, Ordering::SeqCst);
        let reply = match envelope.kind {
            kind::KIND_RELAY_STATUS => Ok(RelayReply {
                status: Some(self.status.lock().unwrap().clone()),
                ..Default::default()
            }),
            kind::KIND_RELAY_DEPOSIT => {
                let body: serde_json::Value = serde_json::from_slice(&envelope.ciphertext).unwrap();
                let bytes: Vec<u8> =
                    serde_json::from_value(body["inner_envelope_bytes"].clone()).unwrap();
                self.deposits
                    .lock()
                    .unwrap()
                    .push(konsensus_message::wire::envelope_from_bytes(&bytes).unwrap());
                if self.reject_deposits.load(Ordering::SeqCst) {
                    Err("relay deposit: QuotaExceeded".into())
                } else {
                    Ok(RelayReply::default())
                }
            }
            kind::KIND_RELAY_REGISTER | kind::KIND_RELAY_DRAIN | kind::KIND_RELAY_ACK => {
                Ok(RelayReply::default())
            }
            _ => panic!("unexpected control kind"),
        };
        self.client
            .complete(peer, &envelope.id, reply, konsensus_api::calls::now_ms());
        Ok(())
    }
    async fn recv(&self) -> Result<UkmEnvelope, TransportError> {
        std::future::pending().await
    }
    async fn connect(&self, peer: &NodeId, _: &str) -> Result<(), TransportError> {
        self.connects.fetch_add(1, Ordering::SeqCst);
        Err(TransportError::NotConnected(peer.to_hex()))
    }
    async fn disconnect(&self, _: &NodeId) -> Result<(), TransportError> {
        Ok(())
    }
    async fn is_connected(&self, peer: &NodeId) -> bool {
        *peer == self.relay
    }
    async fn connected_peers(&self) -> Vec<NodeId> {
        vec![self.relay]
    }
    async fn connected_since(&self, peer: &NodeId) -> Option<Instant> {
        (*peer == self.relay).then_some(self.generation)
    }
    async fn peer_info(&self, peer: &NodeId) -> Option<ConnectedPeerInfo> {
        (*peer == self.relay).then(|| ConnectedPeerInfo {
            tier: "T2".into(),
            capabilities: if self.capability.load(Ordering::SeqCst) {
                vec!["Custom(\"relay_status_v1\")".into()]
            } else {
                Vec::new()
            },
        })
    }
}
struct Fixture {
    state: Arc<konsensus_api::AppState>,
    db: Arc<SqliteStorage>,
    wallet: Arc<konsensus_lightning::MockLightningProvider>,
    transport: Arc<RelayTransport>,
    owner: NodeIdentity,
    pointer: RelayPointer,
    _dir: tempfile::TempDir,
}
async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(
        SqliteStorage::open(dir.path().join("relay.db").to_str().unwrap())
            .await
            .unwrap(),
    );
    db.init_relay_client().await.unwrap();
    let wallet = Arc::new(konsensus_lightning::MockLightningProvider::new());
    let mut state = common::test_state_with_lightning(wallet.clone());
    let owner =
        NodeIdentity::from_mnemonic("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong", "")
            .unwrap();
    let peer = common::setup_e2ee_session(&state.session_manager).await;
    assert_eq!(peer, *owner.node_id());
    let relay = NodeId::from_bytes([41; 32]);
    let pointer = RelayPointer::sign(&owner, relay, [4; 16]);
    let status = BindingStatus::sign(
        &owner,
        &pointer,
        3600,
        100_000,
        0,
        konsensus_api::calls::now_ms() / 1000,
    );
    state.session_manager.relay_client.with_state(|s| {
        s.enabled = true;
        s.pointers.insert(peer, pointer.clone());
    });
    let transport = Arc::new(RelayTransport {
        relay,
        client: state.session_manager.relay_client.clone(),
        status: Mutex::new(status),
        capability: AtomicBool::new(true),
        connects: AtomicUsize::new(0),
        sends: AtomicUsize::new(0),
        deposits: Mutex::new(Vec::new()),
        reject_deposits: AtomicBool::new(false),
        generation: Instant::now(),
    });
    let mutable = Arc::get_mut(&mut state).unwrap();
    mutable.storage = db.clone();
    mutable.transport = transport.clone();
    mutable.introduction.network = Some("regtest".into());
    for node in [peer, relay] {
        state
            .peer_registry
            .write()
            .await
            .add(konsensus_message::PeerEntry {
                node_id: node,
                addr: "127.0.0.1:1".parse().unwrap(),
                label: None,
                auto_connect: false,
            });
        state.peer_ln_pubkeys.lock().await.insert(
            node,
            konsensus_api::state::PeerLightningKey::Verified(format!("02{}", "ab".repeat(32))),
        );
    }
    state
        .peer_prices
        .update_kind_price(peer, kind::KIND_CHAT, 2000, 850_000)
        .await;
    state
        .peer_prices
        .update_kind_price(relay, kind::KIND_RELAY_STATUS, 1000, 850_000)
        .await;
    state
        .peer_prices
        .update_kind_price(relay, kind::KIND_RELAY_DEPOSIT, 1000, 850_000)
        .await;
    Fixture {
        state,
        db,
        wallet,
        transport,
        owner,
        pointer,
        _dir: dir,
    }
}
async fn compose(fx: &Fixture, id: &str, held: bool, cap: u64) -> (StatusCode, serde_json::Value) {
    let request = Request::builder().method("POST").uri("/api/v1/messages/compose")
        .header("authorization", common::auth_header(&fx.state)).header("content-type","application/json")
        .body(Body::from(serde_json::to_vec(&serde_json::json!({"operation_id":id,"recipient":fx.pointer.recipient.to_hex(),
            "kind":kind::KIND_CHAT,"plaintext":"relay payload","max_total_msat":cap,"wait_ack_ms":0,"deliver_when_reachable":held})).unwrap())).unwrap();
    let response = common::test_router(fx.state.clone())
        .oneshot(request)
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}
fn id() -> String {
    uuid::Uuid::new_v4().to_string()
}

#[tokio::test]
async fn relay_uses_announced_storage_price_with_offline_recipient() {
    let fx = fixture().await;
    let pricing =
        konsensus_pricing::StaticPricingEngine::new(konsensus_pricing::StaticPricingConfig {
            relay_storage_msat: 4000,
            ..Default::default()
        });
    // Replace the fixture's hand-seeded relay prices with a real announcement.
    let table =
        konsensus_pricing::peer_prices::build_full_price_table(&pricing, fx.state.chain.as_ref())
            .await
            .unwrap();
    fx.state
        .peer_prices
        .update(
            fx.pointer.relay,
            table.prices,
            table.block_height,
            table.valid_blocks,
            0.25,
        )
        .await;
    assert!(!fx.transport.is_connected(&fx.pointer.recipient).await);
    assert_eq!(
        fx.state
            .peer_prices
            .get_discounted_peer_price(&fx.pointer.recipient, kind::KIND_CHAT)
            .await,
        Some(2000)
    );
    let (http, body) = compose(&fx, &id(), false, 30_000).await;
    assert!(http.is_success(), "{body}");
    assert_eq!(body["state"], "deposited");
    let payments = fx.wallet.list_payments(100).await.unwrap();
    assert_eq!(payments.len(), 3);
    assert_eq!(payments.iter().filter(|p| p.amount_msat == 2000).count(), 1);
    assert_eq!(payments.iter().filter(|p| p.amount_msat == 3000).count(), 2);
    assert_eq!(fx.transport.deposits.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn relay_missing_or_expired_prices_refuse_before_any_payment() {
    for peer_is_relay in [false, true] {
        for unavailable in ["missing", "expired", "missing_category"] {
            let fx = fixture().await;
            let peer = if peer_is_relay {
                fx.pointer.relay
            } else {
                fx.pointer.recipient
            };
            let mut entry = fx.state.peer_prices.get_peer_entry(&peer).await.unwrap();
            fx.state.peer_prices.remove(&peer).await;
            if unavailable != "missing" {
                if unavailable == "missing_category" {
                    entry.prices.remove(if peer_is_relay {
                        "relay_storage"
                    } else {
                        "communication"
                    });
                }
                let height = if unavailable == "expired" {
                    849_855
                } else {
                    850_000
                };
                fx.state
                    .peer_prices
                    .update(peer, entry.prices, height, 144, 0.0)
                    .await;
            }
            let (http, body) = compose(&fx, &id(), false, 20_000).await;
            assert_eq!(
                http,
                StatusCode::BAD_REQUEST,
                "relay={peer_is_relay}, unavailable={unavailable}: {body}"
            );
            assert_eq!(body["error"], "relay_requires_cached_price");
            assert_eq!(body["state"], "released");
            assert!(body["payment_hash"].is_null());
            assert!(fx.wallet.list_payments(100).await.unwrap().is_empty());
            assert_eq!(fx.transport.sends.load(Ordering::SeqCst), 0);
        }
    }
}

#[tokio::test]
async fn relay_refuses_each_invalid_status_before_recipient_payment() {
    for case in [
        "signature",
        "relay",
        "binding",
        "stale",
        "future",
        "ttl",
        "quota",
        "recipient",
    ] {
        let fx = fixture().await;
        let mut status = fx.transport.status.lock().unwrap().clone();
        match case {
            "signature" => status.signature[0] ^= 1,
            "relay" => status.relay = NodeId::from_bytes([42; 32]),
            "binding" => status.binding_id = [8; 16],
            "stale" => status.issued_at -= 1801,
            "future" => status.issued_at += 600,
            "ttl" => status.ttl_max_secs = 1799,
            "quota" => status.held_bytes = status.quota_bytes,
            "recipient" => {
                let other = NodeIdentity::from_seed(&[8; 64]).unwrap();
                let pointer = RelayPointer::sign(&other, fx.pointer.relay, fx.pointer.binding_id);
                status = BindingStatus::sign(
                    &other,
                    &pointer,
                    3600,
                    100_000,
                    0,
                    konsensus_api::calls::now_ms() / 1000,
                );
            }
            _ => unreachable!(),
        }
        if case != "signature" && case != "recipient" {
            status.signature = fx.owner.sign(&status.signing_bytes()).to_bytes().to_vec();
        }
        *fx.transport.status.lock().unwrap() = status;
        let (http, body) = compose(&fx, &id(), false, 20_000).await;
        assert!(!http.is_success(), "{case}: {body}");
        let payments = fx.wallet.list_payments(100).await.unwrap();
        assert_eq!(
            payments.len(),
            1,
            "only the status request may be paid: {case}"
        );
        assert_eq!(payments[0].amount_msat, 1000);
        assert!(fx.transport.deposits.lock().unwrap().is_empty());
        assert_eq!(fx.transport.connects.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn relay_flag_pointer_capability_and_total_cap_refuse_before_any_payment() {
    for case in ["flag", "pointer", "capability", "cap"] {
        let fx = fixture().await;
        match case {
            "flag" => fx
                .state
                .session_manager
                .relay_client
                .with_state(|s| s.enabled = false),
            "pointer" => fx
                .state
                .session_manager
                .relay_client
                .with_state(|s| s.pointers.clear()),
            "capability" => fx.transport.capability.store(false, Ordering::SeqCst),
            _ => {}
        }
        let (http, body) = compose(&fx, &id(), false, if case == "cap" { 1 } else { 20_000 }).await;
        assert!(!http.is_success(), "{case}: {body}");
        assert!(
            fx.wallet.list_payments(100).await.unwrap().is_empty(),
            "{case}"
        );
        assert!(fx.transport.deposits.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn relay_deposits_once_and_retry_never_pays_recipient_again() {
    let fx = fixture().await;
    let operation = id();
    let (http, body) = compose(&fx, &operation, false, 20_000).await;
    assert!(http.is_success(), "{body}");
    assert_eq!(body["state"], "deposited");
    assert_eq!(body["delivered"], false);
    assert_eq!(body["accepted"], false);
    assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), 3);
    let (_, retry) = compose(&fx, &operation, false, 20_000).await;
    assert_eq!(retry["message_id"], body["message_id"]);
    assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), 3);
    assert_eq!(fx.transport.deposits.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn relay_sender_held_has_priority_and_pays_nothing() {
    let fx = fixture().await;
    let mut prior = OutboxOperation::prepared(
        id(),
        fx.pointer.recipient.to_hex(),
        kind::KIND_CHAT,
        "prior".into(),
    );
    prior.state = "acked".into();
    prior.settled_msat = 1000;
    prior.payment_hash = Some("ab".repeat(32));
    prior.recovery = b"{}".to_vec();
    prior.accounting_pending = false;
    fx.db.insert_outbox_operation(&prior).await.unwrap();
    let (http, body) = compose(&fx, &id(), true, 20_000).await;
    assert!(http.is_success(), "{body}");
    assert_eq!(body["state"], "held");
    assert!(fx.wallet.list_payments(100).await.unwrap().is_empty());
    assert!(fx.transport.deposits.lock().unwrap().is_empty());
}

#[tokio::test]
async fn relay_expiry_is_unconfirmed_and_counted_once_without_repayment() {
    let fx = fixture().await;
    let operation = id();
    let (_, body) = compose(&fx, &operation, false, 20_000).await;
    assert_eq!(body["state"], "deposited");
    let mut op = fx
        .db
        .get_outbox_operation(&operation)
        .await
        .unwrap()
        .unwrap();
    let mut recovery: serde_json::Value = serde_json::from_slice(&op.recovery).unwrap();
    recovery["relay"]["deposited_until"] =
        serde_json::json!(konsensus_api::calls::now_ms().saturating_sub(1));
    op.recovery = serde_json::to_vec(&recovery).unwrap();
    fx.db.update_outbox_operation(&op).await.unwrap();
    for _ in 0..2 {
        konsensus_api::handlers::messages::reconcile_operations(&fx.state)
            .await
            .unwrap();
    }
    assert_eq!(
        fx.db
            .get_outbox_operation(&operation)
            .await
            .unwrap()
            .unwrap()
            .state,
        "paid_not_confirmed"
    );
    assert_eq!(fx.db.relay_paid_not_confirmed_count().await.unwrap(), 1);
    assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), 3);
}

#[tokio::test]
async fn relay_quota_refusal_retries_twice_on_the_same_paid_envelope() {
    let fx = fixture().await;
    fx.transport.reject_deposits.store(true, Ordering::SeqCst);
    let operation = id();
    let (http, body) = compose(&fx, &operation, false, 100_000).await;
    assert!(http.is_success(), "{body}");
    let deposits = fx.transport.deposits.lock().unwrap().clone();
    assert_eq!(deposits.len(), 3);
    assert!(deposits.iter().all(|env| env.id == deposits[0].id
        && env.signature == deposits[0].signature
        && env.payment_proof == deposits[0].payment_proof));
    let payments = fx.wallet.list_payments(100).await.unwrap();
    assert_eq!(payments.iter().filter(|p| p.amount_msat == 2000).count(), 1);
    assert_eq!(payments.len(), 5);
    let (_, retry) = compose(&fx, &operation, false, 100_000).await;
    assert_eq!(retry["delivered"], false);
    assert_eq!(fx.transport.deposits.lock().unwrap().len(), 3);
    assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), 5);
}

#[tokio::test]
async fn relay_unsettled_recipient_never_expires_as_a_paid_delivery() {
    let fx = fixture().await;
    let balance = fx.wallet.get_balance_msat().await.unwrap();
    fx.wallet
        .keysend(&format!("02{}", "cd".repeat(32)), balance - 1000, None)
        .await
        .unwrap();
    let operation = id();
    let (http, _) = compose(&fx, &operation, false, 20_000).await;
    assert!(!http.is_success());
    let mut op = fx
        .db
        .get_outbox_operation(&operation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(op.settled_msat, 0);
    let mut data: serde_json::Value = serde_json::from_slice(&op.recovery).unwrap();
    data["relay"]["deposited_until"] =
        serde_json::json!(konsensus_api::calls::now_ms().saturating_sub(1));
    op.recovery = serde_json::to_vec(&data).unwrap();
    fx.db.update_outbox_operation(&op).await.unwrap();
    konsensus_api::handlers::messages::reconcile_operations(&fx.state)
        .await
        .unwrap();
    assert_ne!(
        fx.db
            .get_outbox_operation(&operation)
            .await
            .unwrap()
            .unwrap()
            .state,
        "paid_not_confirmed"
    );
    assert_eq!(fx.db.relay_paid_not_confirmed_count().await.unwrap(), 0);
    assert!(fx.transport.deposits.lock().unwrap().is_empty());
}

#[tokio::test]
async fn relay_late_control_settlement_is_reported_even_after_delivery_ack() {
    let fx = fixture().await;
    let operation = id();
    let (_, composed) = compose(&fx, &operation, false, 20_000).await;
    assert_eq!(composed["state"], "deposited");
    assert_eq!(composed["delivered"], false);
    let child_id = format!("{operation}:relay-deposit:0");
    let mut child = fx
        .db
        .get_outbox_operation(&child_id)
        .await
        .unwrap()
        .unwrap();
    child.settled_msat = 0;
    assert!(fx.db.update_outbox_operation(&child).await.unwrap());
    child = fx
        .db
        .get_outbox_operation(&child_id)
        .await
        .unwrap()
        .unwrap();
    let message =
        konsensus_core::MessageId::from_hex(composed["message_id"].as_str().unwrap()).unwrap();
    assert!(fx
        .db
        .acknowledge_pending(&message, &fx.pointer.recipient, fx.state.identity.node_id())
        .await
        .unwrap());
    child.settled_msat = 1000;
    assert!(fx.db.update_outbox_operation(&child).await.unwrap());
    konsensus_api::handlers::messages::reconcile_operations(&fx.state)
        .await
        .unwrap();
    sqlx::query("UPDATE relay_client_operations SET updated_at = 0")
        .execute(fx.db.pool())
        .await
        .unwrap();
    konsensus_api::handlers::messages::reconcile_operations(&fx.state)
        .await
        .unwrap();
    assert!(
        fx.db
            .get_outbox_operation(&operation)
            .await
            .unwrap()
            .unwrap()
            .recovery_compacted
    );
    let request = Request::builder()
        .uri(format!("/api/v1/messages/operations/{operation}"))
        .header("authorization", common::auth_header(&fx.state))
        .body(Body::empty())
        .unwrap();
    let response = common::test_router(fx.state.clone())
        .oneshot(request)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let receipt: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(receipt["state"], "acked");
    assert_eq!(receipt["accepted"], true);
    assert_eq!(receipt["amount_msat"], 4000);
}

#[tokio::test]
async fn relay_control_terminal_recovery_never_requeues_or_repays() {
    for confirmed in [true, false] {
        let fx = fixture().await;
        let operation = id();
        let body = serde_json::to_vec(&serde_json::json!({
            "binding_recipient": fx.pointer.recipient.to_hex(),
            "binding_id": fx.pointer.binding_id
        }))
        .unwrap();
        konsensus_api::handlers::messages::relay_control(
            &fx.state,
            fx.pointer.relay,
            kind::KIND_RELAY_STATUS,
            body.clone(),
            1000,
            None,
            operation.clone(),
        )
        .await
        .unwrap();
        if !confirmed {
            let mut op = fx
                .db
                .get_outbox_operation(&operation)
                .await
                .unwrap()
                .unwrap();
            let mut data: serde_json::Value = serde_json::from_slice(&op.recovery).unwrap();
            data.as_object_mut().unwrap().remove("relay_reply");
            op.state = "failed_paid".into();
            op.recovery = serde_json::to_vec(&data).unwrap();
            assert!(fx.db.update_outbox_operation(&op).await.unwrap());
        }
        let result = konsensus_api::handlers::messages::relay_control(
            &fx.state,
            fx.pointer.relay,
            kind::KIND_RELAY_STATUS,
            body.clone(),
            1000,
            None,
            operation.clone(),
        )
        .await;
        assert_eq!(result.is_ok(), confirmed);
        assert_eq!(fx.transport.sends.load(Ordering::SeqCst), 1);
        assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), 1);
        assert!(fx
            .db
            .get_pending_for_peer(&fx.pointer.relay)
            .await
            .unwrap()
            .is_empty());
        sqlx::query("UPDATE relay_client_operations SET updated_at = 0")
            .execute(fx.db.pool())
            .await
            .unwrap();
        konsensus_api::handlers::messages::reconcile_operations(&fx.state)
            .await
            .unwrap();
        assert!(
            fx.db
                .get_outbox_operation(&operation)
                .await
                .unwrap()
                .unwrap()
                .recovery_compacted
        );
        let result = konsensus_api::handlers::messages::relay_control(
            &fx.state,
            fx.pointer.relay,
            kind::KIND_RELAY_STATUS,
            body,
            1000,
            None,
            operation,
        )
        .await;
        assert_eq!(result.is_ok(), confirmed);
        assert_eq!(fx.transport.sends.load(Ordering::SeqCst), 1);
        assert_eq!(fx.wallet.list_payments(100).await.unwrap().len(), 1);
        assert!(fx
            .db
            .get_pending_for_peer(&fx.pointer.relay)
            .await
            .unwrap()
            .is_empty());
    }
}

async fn automatic_control(
    fx: &Fixture,
    kind: u16,
    price: u64,
) -> Result<RelayReply, konsensus_api::error::ApiError> {
    konsensus_api::handlers::messages::relay_control(
        &fx.state,
        fx.pointer.relay,
        kind,
        b"{}".to_vec(),
        price,
        Some(0),
        format!("control-test:{}", id()),
    )
    .await
}

#[tokio::test]
async fn relay_control_above_fixed_cap_pays_nothing() {
    for (price, fee) in [(100_001, Some(0)), (6000, None), (u64::MAX, None)] {
        let fx = fixture().await;
        fx.state
            .peer_prices
            .update_kind_price(fx.pointer.relay, kind::KIND_RELAY_STATUS, price, 850_000)
            .await;
        let result = konsensus_api::handlers::messages::relay_control(
            &fx.state,
            fx.pointer.relay,
            kind::KIND_RELAY_STATUS,
            b"{}".to_vec(),
            price,
            fee,
            format!("expensive-control:{}", id()),
        )
        .await;
        assert!(result.is_err());
        assert!(fx.wallet.list_payments(100).await.unwrap().is_empty());
        assert_eq!(fx.transport.sends.load(Ordering::SeqCst), 0);
        assert_eq!(
            relay_health(&fx).await["relay_control_refused_over_cap_count"],
            1
        );
    }
}

#[tokio::test]
async fn relay_controls_share_one_rolling_day_cap() {
    let fx = fixture().await;
    for i in 0..100 {
        let kind = [
            kind::KIND_RELAY_REGISTER,
            kind::KIND_RELAY_DRAIN,
            kind::KIND_RELAY_ACK,
            kind::KIND_RELAY_STATUS,
        ][i % 4];
        automatic_control(&fx, kind, 1000).await.unwrap();
    }
    assert!(automatic_control(&fx, kind::KIND_RELAY_STATUS, 1000)
        .await
        .is_err());
    let payments = fx.wallet.list_payments(1000).await.unwrap();
    assert_eq!(payments.iter().map(|p| p.amount_msat).sum::<u64>(), 100_000);
    assert_eq!(fx.transport.sends.load(Ordering::SeqCst), 100);
    assert_eq!(
        relay_health(&fx).await["relay_control_refused_over_cap_count"],
        1
    );
}

#[tokio::test]
async fn relay_control_missing_or_stale_price_pays_nothing() {
    for stale in [false, true] {
        let fx = fixture().await;
        let entry = fx
            .state
            .peer_prices
            .get_peer_entry(&fx.pointer.relay)
            .await
            .unwrap();
        fx.state.peer_prices.remove(&fx.pointer.relay).await;
        if stale {
            fx.state
                .peer_prices
                .update(fx.pointer.relay, entry.prices, 849_855, 144, 0.0)
                .await;
        }
        assert!(automatic_control(&fx, kind::KIND_RELAY_STATUS, 1000)
            .await
            .is_err());
        assert!(fx.wallet.list_payments(100).await.unwrap().is_empty());
        assert_eq!(fx.transport.sends.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn relay_unconfirmed_recovery_is_compacted_without_losing_its_count() {
    let fx = fixture().await;
    let operation = id();
    let (_, body) = compose(&fx, &operation, false, 20_000).await;
    assert_eq!(body["state"], "deposited");
    let mut op = fx
        .db
        .get_outbox_operation(&operation)
        .await
        .unwrap()
        .unwrap();
    let mut recovery: serde_json::Value = serde_json::from_slice(&op.recovery).unwrap();
    recovery["relay"]["deposited_until"] =
        serde_json::json!(konsensus_api::calls::now_ms().saturating_sub(1));
    op.recovery = serde_json::to_vec(&recovery).unwrap();
    fx.db.update_outbox_operation(&op).await.unwrap();
    konsensus_api::handlers::messages::reconcile_operations(&fx.state)
        .await
        .unwrap();
    sqlx::query("UPDATE relay_client_operations SET updated_at = 0 WHERE operation_id = ?")
        .bind(&operation)
        .execute(fx.db.pool())
        .await
        .unwrap();
    konsensus_api::handlers::messages::reconcile_operations(&fx.state)
        .await
        .unwrap();
    let op = fx
        .db
        .get_outbox_operation(&operation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(op.state, "paid_not_confirmed");
    assert!(op.recovery_compacted);
    assert_eq!(fx.db.relay_paid_not_confirmed_count().await.unwrap(), 1);
}

async fn relay_health(fx: &Fixture) -> serde_json::Value {
    let request = Request::builder()
        .uri("/api/v1/health")
        .header("authorization", common::auth_header(&fx.state))
        .body(Body::empty())
        .unwrap();
    let response = common::test_router(fx.state.clone())
        .oneshot(request)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}
