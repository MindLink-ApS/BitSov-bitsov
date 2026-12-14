use super::*;
use konsensus_core::payloads::call::{HangupReason, Phase};
use konsensus_storage::{EncryptedStorage, SqliteStorage};

const CALL: &str = "11111111222243338444555555555555";

fn invoice_payee() -> String {
    create_test_bolt11(1_000)
        .parse::<lightning_invoice::Bolt11Invoice>()
        .unwrap()
        .recover_payee_pub_key()
        .to_string()
}

async fn send(fx: &Fx, token: &str, kind: u16, price: u64, seq: u32) -> (StatusCode, Value) {
    send_id(fx, token, kind, price, seq, CALL).await
}

async fn send_id(fx: &Fx, token: &str, kind: u16, price: u64, seq: u32, call_id: &str) -> (StatusCode, Value) {
    send_operation(fx, token, kind, price, seq, call_id, &uuid::Uuid::new_v4().to_string()).await
}

async fn send_operation(fx: &Fx, token: &str, kind: u16, price: u64, seq: u32, call_id: &str, operation_id: &str) -> (StatusCode, Value) {
    let body = if kind == 400 {
        json!({"v": 1, "call_id": call_id, "sdp": "offer", "media": "audio"})
    } else {
        json!({"v": 1, "call_id": call_id, "seq": seq})
    };
    send_request(fx, token, price, json!({
        "operation_id": operation_id, "recipient": fx.peer.to_hex(),
        "kind": kind, "plaintext": body.to_string(), "max_routing_fee_msat": 0, "wait_ack_ms": 0,
    })).await
}

async fn send_request(fx: &Fx, token: &str, price: u64, request: Value) -> (StatusCode, Value) {
    send_priced(fx, token, 1_000, price, request).await
}

async fn send_priced(fx: &Fx, token: &str, offer: u64, price: u64, request: Value) -> (StatusCode, Value) {
    send_priced_with_closing(fx, token, offer, price, 0, request).await
}

async fn send_priced_with_closing(fx: &Fx, token: &str, offer: u64, price: u64, closing: u64, request: Value) -> (StatusCode, Value) {
    let prices = fx.state.peer_prices.clone();
    let peer = fx.peer;
    let quotes = tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            prices.update_kind_price(peer, 400, offer, 850_000).await;
            prices.update_kind_price(peer, 404, price, 850_000).await;
            prices.update_kind_price(peer, 403, closing, 850_000).await;
        }
    });
    let result = fx.call("POST", "/api/v1/messages/compose", Some(request), Some(token)).await;
    quotes.abort();
    result
}

async fn prepared() -> (Fx, String) {
    let fx = call_ready(fixture().await).await;
    let mut terms = GrantTerms::new(5_000_000);
    terms.breakers.max_msat_per_10_minutes = 5_000_000;
    let token = fx.grant(None, terms).await;
    (fx, token)
}

/// A callable contact under an owner-approved grant of `budget` with this
/// per-payment value (or none); also returns the text the owner signed.
async fn approved_call_with(budget: u64, per_call: Option<u64>, minutes: u16) -> (Fx, String, String) {
    let fx = call_ready(fixture().await).await;
    let (mut fx, token, signed) = super::messaging_cap::approved_grant(fx, false, budget, per_call).await;
    fx.state = Arc::new(AppState { max_call_minutes: minutes, ..(*fx.state).clone() });
    (fx, token, signed)
}

/// A chat message priced at `price` with no routing fee.
async fn message(fx: &Fx, token: &str, price: u64) -> (StatusCode, Value) {
    fx.state.peer_prices.update_kind_price(fx.peer, 100, price, 850_000).await;
    fx.call("POST", "/api/v1/messages/compose", Some(json!({
        "recipient": fx.peer.to_hex(), "kind": 100, "plaintext": "hi",
        "max_routing_fee_msat": 0, "wait_ack_ms": 0,
    })), Some(token)).await
}

/// A fixture with a callable contact and call storage; grants are left as they are.
async fn call_ready(mut fx: Fx) -> Fx {
    // Admission locks and price-query throttles are process-wide and peer keyed.
    // Independent node fixtures therefore need independent peers.
    let (_, identity) = konsensus_core::NodeIdentity::generate().unwrap();
    fx.peer = *identity.node_id();
    let target = konsensus_crypto::SessionManager::new(Arc::new(identity));
    fx.state
        .session_manager
        .initiate_session(&fx.peer, &target.prekey_bundle().await)
        .await
        .unwrap();
    fx.state.peer_ln_pubkeys.lock().await.insert(
        fx.peer,
        konsensus_api::state::PeerLightningKey::Verified(invoice_payee()),
    );
    // Exercise the production encrypted call storage as well as the pairing file.
    let store = SqliteStorage::open(fx.tmp.path().join("calls.sqlite").to_str().unwrap())
        .await
        .unwrap();
    let peer = fx.peer;
    fx.state = Arc::new(AppState {
        storage: Arc::new(EncryptedStorage::new(store, &[7; 32])),
        transport: Arc::new(ConnectedStubTransport::answering(vec![fx.peer], &fx.state).with_invoice_responder(move |_, amount| {
            let bolt11 = create_test_bolt11(amount);
            let invoice: lightning_invoice::Bolt11Invoice = bolt11.parse().unwrap();
            Some(konsensus_api::state::InvoiceResponseData {
                payee_binding: None,
                payment_hash: invoice.payment_hash().to_string(), recipient: peer, bolt11,
            })
        })),
        ..(*fx.state).clone()
    });
    fx.wallet.call_capacity.store(10_000_000, Ordering::SeqCst);
    fx
}

/// A paired app under an owner-approved grant, whose per-payment cap is the
/// 6 sat messaging cap, calling a contact that charges 10 sat per block.
async fn approved_call(minutes: u16) -> (Fx, String) {
    approved_call_capped(false, 20_000, minutes).await
}

/// [`approved_call`] with the owner's requested per-payment cap, or with a
/// relation envelope whose per-act maximum is `cap`.
async fn approved_call_capped(relation: bool, cap: u64, minutes: u16) -> (Fx, String) {
    let fx = call_ready(fixture().await).await;
    let (mut fx, token) = super::messaging_cap::messaging_grant(fx, relation, cap).await;
    fx.state = Arc::new(AppState { max_call_minutes: minutes, ..(*fx.state).clone() });
    (fx, token)
}

/// A call signal under the node's ordinary routing ceiling (no explicit fee limit).
fn ordinary(fx: &Fx, kind: u16, seq: u32, consent: Option<u64>) -> Value {
    let plaintext = if kind == 400 {
        json!({"v": 1, "call_id": CALL, "sdp": "offer", "media": "audio"})
    } else {
        json!({"v": 1, "call_id": CALL, "seq": seq})
    };
    json!({
        "operation_id": uuid::Uuid::new_v4().to_string(), "recipient": fx.peer.to_hex(),
        "kind": kind, "plaintext": plaintext.to_string(), "max_routing_fee_msat": null,
        "max_block_msat": consent, "wait_ack_ms": 0,
    })
}

async fn answer(fx: &Fx) {
    konsensus_api::calls::admit_incoming(
        fx.state.storage.as_ref(),
        fx.state.identity.node_id(),
        &fx.peer,
        401,
        Some(&json!({"v":1,"call_id":CALL,"sdp":"answer"}).to_string()),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn call_reserves_before_offer_draws_above_message_cap_and_releases_each_end_path() {
    for reason in [
        HangupReason::Hangup,
        HangupReason::Unpaid,
        HangupReason::Failed,
        HangupReason::Timeout,
    ] {
        let (fx, token) = prepared().await;
        let (status, body) = send(&fx, &token, 400, 7_000, 0).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let hold = fx
            .service
            .call_spend_status(&fx.peer.to_hex(), CALL)
            .unwrap();
        assert_eq!((hold.reserved_msat, hold.spent_msat), (421_000, 0));
        assert_eq!(fx.used(), 422_000); // offer plus the complete block hold
        answer(&fx).await;
        let (status, body) = send(&fx, &token, 404, 7_000, 0).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // This end-path case has received its block ACK; delayed grants are
        // exercised separately and must retain their still-usable reservation.
        let block_id = konsensus_core::MessageId::from_hex(body["message_id"].as_str().unwrap()).unwrap();
        fx.state.storage.remove_pending_delivery(&block_id, &fx.peer).await.unwrap();
        let view = fx
            .service
            .call_spend_status(&fx.peer.to_hex(), CALL)
            .unwrap();
        assert_eq!((view.spent_msat, view.remaining_msat), (7_000, 414_000));
        assert_eq!(fx.used(), 422_000);
        let request = Request::builder()
            .uri(format!("/api/v1/calls?peer={}", fx.peer))
            .header("authorization", common::auth_header(&fx.state))
            .body(Body::empty())
            .unwrap();
        let response = common::test_router(fx.state.clone())
            .oneshot(request)
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let calls: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(calls[0]["reservation"]["spent_msat"], 7_000);
        assert_eq!(calls[0]["reservation"]["per_block_msat"], 7_000);
        assert_eq!(calls[0]["reservation"]["max_call_minutes"], 60);
        if reason == HangupReason::Timeout {
            let deadline = fx
                .state
                .storage
                .call_get(&fx.peer, CALL)
                .await
                .unwrap()
                .unwrap()
                .deadline_ms;
            konsensus_api::calls::maintain_calls(&fx.state, deadline + 1)
                .await
                .unwrap();
        } else {
            if reason == HangupReason::Unpaid {
                // A stale Unpaid notice cannot revoke a paid media interval.
                let now = chrono::Utc::now().timestamp_millis() as u64;
                let mut entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
                entry.deadline_ms = now - 1;
                entry.paid_until_ms = Some(now - konsensus_core::payloads::call::CALL_BLOCK_GRACE_MS - 1);
                fx.state.storage.call_put(&fx.peer, CALL, &entry).await.unwrap();
            }
            let hangup = json!({"v":1,"call_id":CALL,"reason":reason.as_str()}).to_string();
            konsensus_api::calls::admit_incoming(
                fx.state.storage.as_ref(),
                fx.state.identity.node_id(),
                &fx.peer,
                403,
                Some(&hangup),
            )
            .await
            .unwrap();
        }
        for _ in 0..2 {
            konsensus_api::calls::reconcile_call_spend(
                &fx.state,
                chrono::Utc::now().timestamp_millis() as u64,
            )
            .await
            .unwrap();
        }
        assert_eq!(fx.used(), 8_000);
        let budget = fx.service.reload_from_disk().unwrap().grants[0]
            .budget
            .clone()
            .unwrap();
        assert_eq!(
            budget
                .breaker_status(chrono::Utc::now().timestamp())
                .payments_last_hour,
            2
        ); // offer + ONE call hold
        assert!(budget.pending.is_empty());
    }
}

#[tokio::test]
async fn call_liquidity_and_grant_cap_refuse_before_any_offer_payment() {
    for liquidity in [true, false] {
        let (fx, token) = prepared().await;
        let token = if liquidity {
            fx.wallet.call_capacity.store(419_999, Ordering::SeqCst);
            token
        } else {
            let mut terms = GrantTerms::new(100_000);
            terms.breakers.max_msat_per_10_minutes = 5_000_000;
            fx.grant(None, terms).await
        };
        let (status, body) = send(&fx, &token, 400, 7_000, 0).await;
        assert_ne!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["reason"],
            if liquidity {
                "call_liquidity_insufficient"
            } else {
                "total"
            }
        );
        assert_eq!(fx.wallet.money(), 0);
        assert_eq!(fx.used(), 0);
        assert!(fx
            .service
            .call_spend_status(&fx.peer.to_hex(), CALL)
            .is_none());
    }
}

#[tokio::test]
async fn call_price_increase_and_payment_failure_end_without_extra_spend() {
    for price_change in [true, false] {
        let (fx, token) = prepared().await;
        assert_eq!(send(&fx, &token, 400, 7_000, 0).await.0, StatusCode::OK);
        answer(&fx).await;
        assert_eq!(send(&fx, &token, 404, 7_000, 0).await.0, StatusCode::OK);
        // Advance the real call's paid interval to its renewal window.
        let now = chrono::Utc::now().timestamp_millis() as u64;
        let mut entry = fx
            .state
            .storage
            .call_get(&fx.peer, CALL)
            .await
            .unwrap()
            .unwrap();
        entry.paid_until_ms = Some(now + 10_000);
        entry.deadline_ms = now + 20_000;
        fx.state
            .storage
            .call_put(&fx.peer, CALL, &entry)
            .await
            .unwrap();
        if !price_change {
            fx.wallet.set(FAILED);
        }
        // Replace the cached kind price before the next query can reuse it.
        let price = if price_change { 8_000 } else { 7_000 };
        fx.state
            .peer_prices
            .update_kind_price(fx.peer, 404, price, 850_000)
            .await;
        let (status, body) = send(&fx, &token, 404, price, 1).await;
        assert_ne!(status, StatusCode::OK, "{body}");
        if price_change {
            assert_eq!(body["reason"], "call_price_changed");
        }
        assert_eq!(fx.wallet.left(), 8_000);
        assert_eq!(fx.used(), 8_000);
        assert_eq!(
            fx.state
                .storage
                .call_get(&fx.peer, CALL)
                .await
                .unwrap()
                .unwrap()
                .phase,
            Phase::Ended
        );
    }
}

#[tokio::test]
async fn call_restart_recovers_release_after_durable_hangup() {
    let (mut fx, token) = prepared().await;
    assert_eq!(send(&fx, &token, 400, 7_000, 0).await.0, StatusCode::OK);
    answer(&fx).await;
    assert_eq!(send(&fx, &token, 404, 7_000, 0).await.0, StatusCode::OK);
    let hangup = json!({"v":1,"call_id":CALL,"reason":"hangup"}).to_string();
    konsensus_api::calls::admit_incoming(
        fx.state.storage.as_ref(),
        fx.state.identity.node_id(),
        &fx.peer,
        403,
        Some(&hangup),
    )
    .await
    .unwrap();
    // Simulate a crash between durable hangup and releasing the unused hold.
    let fingerprint = pairing::identity_fingerprint(&fx.state.identity.node_id().to_hex());
    let service = open_owner_service(fx.tmp.path(), &fingerprint, &fx.console);
    let store = SqliteStorage::open(fx.tmp.path().join("calls.sqlite").to_str().unwrap())
        .await
        .unwrap();
    fx.state = Arc::new(AppState {
        pairing: Some(service.clone()),
        storage: Arc::new(EncryptedStorage::new(store, &[7; 32])),
        ..(*fx.state).clone()
    });
    fx.service = service;
    konsensus_api::calls::recover(fx.state.storage.as_ref())
        .await
        .unwrap();
    konsensus_api::calls::maintain_calls(&fx.state, chrono::Utc::now().timestamp_millis() as u64)
        .await
        .unwrap();
    assert_eq!(fx.used(), 8_000);
    assert!(
        fx.service
            .call_spend_status(&fx.peer.to_hex(), CALL)
            .unwrap()
            .closed
    );
}

#[tokio::test]
async fn failed_offer_cannot_retry_with_a_closed_reservation() {
    let (fx, token) = prepared().await;
    fx.wallet.set(FAILED);
    assert_ne!(send(&fx, &token, 400, 7_000, 0).await.0, StatusCode::OK);
    assert_eq!(fx.used(), 0);
    assert!(
        fx.service
            .call_spend_status(&fx.peer.to_hex(), CALL)
            .unwrap()
            .closed
    );
    fx.wallet.set(SETTLE);
    // Call-row cleanup must not make a permanently closed hold reusable.
    fx.state.storage.call_delete(&fx.peer, CALL).await.unwrap();
    let attempts = fx.wallet.money();
    let (status, body) = send(&fx, &token, 400, 7_000, 0).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(body["reason"], "call_reservation_closed");
    assert_eq!(fx.wallet.money(), attempts);
    assert_eq!(fx.used(), 0);
}

#[tokio::test]
async fn expired_offer_cannot_dispatch_after_journal_wait() {
    for release_hold in [false, true] {
        let (mut fx, token) = prepared().await;
        let store = Arc::new(common::MemStorage::new());
        let gate = Arc::new(common::PeerWriteGate::default());
        *store.call_offer_dispatch_gate.lock().unwrap() = Some(gate.clone());
        let peer = fx.peer;
        let transport = ConnectedStubTransport::answering(vec![peer], &fx.state)
            .with_invoice_responder(move |_, amount| {
                let bolt11 = create_test_bolt11(amount);
                let invoice: lightning_invoice::Bolt11Invoice = bolt11.parse().unwrap();
                Some(konsensus_api::state::InvoiceResponseData {
                    payee_binding: None,
                    payment_hash: invoice.payment_hash().to_string(),
                    recipient: peer,
                    bolt11,
                })
            });
        fx.state.peer_ln_pubkeys.lock().await.remove(&peer);
        fx.state = Arc::new(AppState {
            storage: store,
            transport: Arc::new(transport),
            ..(*fx.state).clone()
        });
        let expire = async {
            if tokio::time::timeout(std::time::Duration::from_secs(5), gate.entered.notified())
                .await
                .is_err()
            {
                return false;
            }
            let deadline = fx
                .state
                .storage
                .call_get(&fx.peer, CALL)
                .await
                .unwrap()
                .unwrap()
                .deadline_ms;
            if release_hold {
                konsensus_api::calls::maintain_calls(&fx.state, deadline + 1)
                    .await
                    .unwrap();
            } else {
                konsensus_api::calls::expire_calls(fx.state.storage.as_ref(), deadline + 1)
                    .await
                    .unwrap();
            }
            gate.release.notify_one();
            true
        };
        let ((status, body), reached) = tokio::join!(send(&fx, &token, 400, 7000, 0), expire);
        assert!(
            reached,
            "offer never reached dispatch journal: {status} {body}"
        );
        assert_ne!(status, StatusCode::OK, "{body}");
        assert_eq!(fx.wallet.money(), 0);
        assert_eq!(fx.used(), 0);
        assert!(
            fx.service
                .call_spend_status(&fx.peer.to_hex(), CALL)
                .unwrap()
                .closed
        );
    }
}

#[tokio::test]
async fn slow_liquidity_query_does_not_block_another_calls_transitions() {
    use konsensus_core::payloads::call as rules;
    let (fx, token) = prepared().await;
    fx.wallet.pause_capacity.store(true, Ordering::SeqCst);
    let peer = NodeId::from_bytes([8; 32]);
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let entry = rules::receive(None, 400, None, now).unwrap().device_fetched(now).unwrap();
    let entry = rules::commit(
        rules::reserve(Some(entry), 401, "answer", "hash", now).unwrap(),
        "answer",
        now,
    ).unwrap();
    fx.state
        .storage
        .call_put(&peer, CALL, &entry)
        .await
        .unwrap();
    fx.state.storage.record_call_block_invoice(&peer, CALL, 0, &[1; 32],
        entry.deadline_ms + rules::CALL_BLOCK_RESUME_MS).await.unwrap();
    let accept_block = async {
        // The offer first asks whether the contact is a direct channel peer;
        // release that query, then hold the call's own liquidity query.
        for query in 0..2 {
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                fx.wallet.capacity_entered.notified(),
            )
            .await
            .unwrap();
            if query == 0 {
                fx.wallet.capacity_resume.notify_one();
            }
        }
        let plaintext = json!({"call_id": CALL, "seq": 0}).to_string();
        let accepted = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            async {
                konsensus_api::calls::prepare_incoming_block(
                    fx.state.storage.as_ref(), &peer, Some(&plaintext), &[1; 32],
                ).await.unwrap().commit(&konsensus_core::MessageId::from_bytes([0; 32])).await
            },
        )
        .await;
        fx.wallet.capacity_resume.notify_one();
        accepted
            .expect("liquidity RPC blocked unrelated call transitions")
            .unwrap();
    };
    let ((status, body), ()) = tokio::join!(send(&fx, &token, 400, 7000, 0), accept_block);
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(fx
        .state
        .storage
        .call_get(&peer, CALL)
        .await
        .unwrap()
        .unwrap()
        .media_admitted(now));
}

#[tokio::test]
async fn harmless_block_refusal_preserves_live_call_and_hold() {
    let (fx, token) = prepared().await;
    assert_eq!(send(&fx, &token, 400, 7_000, 0).await.0, StatusCode::OK);
    answer(&fx).await;
    let (status, body) = fx.call("POST", "/api/v1/messages/compose", Some(json!({
        "operation_id": uuid::Uuid::new_v4().to_string(), "recipient": fx.peer.to_hex(),
        "kind": 404, "plaintext": json!({"v":1,"call_id":CALL,"seq":0}).to_string(),
        "max_total_msat": 1, "max_routing_fee_msat": 0, "wait_ack_ms": 0,
    })), Some(&token)).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap().phase, Phase::Live);
    assert!(!fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap().closed);
    assert_eq!(send(&fx, &token, 404, 7_000, 0).await.0, StatusCode::OK);
}

#[tokio::test]
async fn default_duration_cap_ends_at_paid_boundary_and_releases_hold() {
    let (fx, token) = prepared().await;
    assert_eq!(send(&fx, &token, 400, 7_000, 0).await.0, StatusCode::OK);
    let status = serde_json::to_value(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap()).unwrap();
    assert_eq!(status["max_call_minutes"], 60);
    assert_eq!(status["reserved_msat"], 421_000);
    answer(&fx).await;
    assert_eq!(send(&fx, &token, 404, 7_000, 0).await.0, StatusCode::OK);
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let mut entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    entry.next_block_seq = 60;
    entry.paid_until_ms = Some(now + 10_000);
    entry.deadline_ms = now + 20_000;
    fx.state.storage.call_put(&fx.peer, CALL, &entry).await.unwrap();
    let (status, body) = send(&fx, &token, 404, 7_000, 60).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(body["reason"], "call_duration_cap");
    assert_eq!(fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap().phase, Phase::Live);
    finish_at_cap(&fx).await;
    let ended = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    assert_eq!(ended.phase, Phase::Ended);
    assert_eq!(ended.end_reason.unwrap().as_str(), "duration_cap");
    assert!(!ended.media_admitted(now + 10_000));
    assert!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap().closed);
    assert_eq!(fx.used(), 9_000);
}

#[tokio::test]
async fn broken_hold_cleanup_preserves_paid_response_and_other_expiry_notifications() {
    use konsensus_core::payloads::call as rules;
    let (mut fx, token) = prepared().await;
    let store = Arc::new(common::MemStorage::new());
    fx.state = Arc::new(AppState { storage: store.clone(), ..(*fx.state).clone() });
    assert_eq!(send(&fx, &token, 400, 7_000, 0).await.0, StatusCode::OK);
    *store.fail_call_get_for.lock().unwrap() = Some(CALL.into());
    let other = "aaaaaaaa222243338444555555555555";
    let (status, body) = send_id(&fx, &token, 400, 7_000, 0, other).await;
    assert_eq!(status, StatusCode::OK, "paid response must survive cleanup failure: {body}");
    assert_eq!(fx.wallet.left(), 2_000);
    // The other hold must still release, even when the first hold cannot be read.
    let mut ended = fx.state.storage.call_get(&fx.peer, other).await.unwrap().unwrap();
    ended.phase = Phase::Ended;
    fx.state.storage.call_put(&fx.peer, other, &ended).await.unwrap();
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let notification_id = "bbbbbbbb222243338444555555555555";
    let ringing = rules::receive(None, 400, None, now - 31_000).unwrap().device_fetched(now - 31_000).unwrap();
    let pending = rules::reserve(Some(ringing), 401, "answer", "hash", now - 31_000).unwrap();
    let live = rules::commit(pending, "answer", now - 31_000).unwrap();
    fx.state.storage.call_put(&fx.peer, notification_id, &live).await.unwrap();
    konsensus_api::calls::maintain_calls(&fx.state, now).await.unwrap();
    assert!(fx.service.call_spend_status(&fx.peer.to_hex(), other).unwrap().closed);
    assert!(!fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap().closed);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let entry = fx.state.storage.call_get(&fx.peer, notification_id).await.unwrap().unwrap();
            if entry.unpaid_notice_used { break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }).await.expect("broken hold stalled the expiry notification");
}

#[tokio::test]
async fn configured_duration_sizes_and_pins_the_hold() {
    for (minutes, reserved) in [(1, 8_000), (240, 1_681_000)] {
    let (mut fx, token) = prepared().await;
    fx.state = Arc::new(AppState { max_call_minutes: minutes, ..(*fx.state).clone() });
    assert_eq!(send(&fx, &token, 400, 7_000, 0).await.0, StatusCode::OK);
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert_eq!((hold.max_call_minutes, hold.reserved_msat), (minutes, reserved));
    answer(&fx).await;
    assert_eq!(send(&fx, &token, 404, 7_000, 0).await.0, StatusCode::OK);
    fx.state = Arc::new(AppState { max_call_minutes: 240, ..(*fx.state).clone() });
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let mut entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    entry.next_block_seq = u32::from(minutes);
    entry.paid_until_ms = Some(now + 10_000);
    entry.deadline_ms = now + 20_000;
    fx.state.storage.call_put(&fx.peer, CALL, &entry).await.unwrap();
    let (status, body) = send(&fx, &token, 404, 7_000, u32::from(minutes)).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(body["reason"], "call_duration_cap");
    konsensus_api::calls::maintain_calls(&fx.state, now + 10_000).await.unwrap();
    assert_eq!(fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap().end_reason.unwrap().as_str(), "duration_cap");
}
}

#[tokio::test]
async fn recovered_failed_block_ends_the_call_and_releases_the_hold() {
    for close_before_failure in [false, true] {
    let (mut fx, token) = prepared().await;
    assert_eq!(send(&fx, &token, 400, 7_000, 0).await.0, StatusCode::OK);
    answer(&fx).await;
    let peer = fx.peer;
    let transport = ConnectedStubTransport::answering(vec![peer], &fx.state)
        .with_invoice_responder(move |_, amount| {
            let bolt11 = create_test_bolt11(amount);
            let invoice: lightning_invoice::Bolt11Invoice = bolt11.parse().unwrap();
            Some(konsensus_api::state::InvoiceResponseData {
                payee_binding: None,
                payment_hash: invoice.payment_hash().to_string(), recipient: peer, bolt11,
            })
        });
    fx.state.peer_ln_pubkeys.lock().await.remove(&peer);
    fx.state = Arc::new(AppState { transport: Arc::new(transport), ..(*fx.state).clone() });
    fx.wallet.set(UNKNOWN);
    let (status, body) = send(&fx, &token, 404, 7_000, 0).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.state.storage.call_get(&peer, CALL).await.unwrap().unwrap().phase, Phase::Live);
    if close_before_failure {
        let hangup = json!({"v":1,"call_id":CALL,"reason":"hangup"}).to_string();
        konsensus_api::calls::admit_incoming(fx.state.storage.as_ref(), fx.state.identity.node_id(), &peer, 403, Some(&hangup)).await.unwrap();
        konsensus_api::calls::reconcile_call_spend(&fx.state, chrono::Utc::now().timestamp_millis() as u64).await.unwrap();
    }
    fx.wallet.set(FAILED);
    konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
    konsensus_api::calls::maintain_calls(&fx.state, chrono::Utc::now().timestamp_millis() as u64).await.unwrap();
    assert_eq!(fx.state.storage.call_get(&peer, CALL).await.unwrap().unwrap().phase, Phase::Ended);
    assert!(fx.service.call_spend_status(&peer.to_hex(), CALL).unwrap().closed);
    assert_eq!(fx.used(), 1_000);
    let budget = fx.service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
    assert_eq!(budget.breaker_status(chrono::Utc::now().timestamp()).consecutive_failures, 1);
    }
}

#[tokio::test]
async fn confirmed_failed_first_block_counts_as_one_payment_failure() {
    let (fx, token) = prepared().await;
    assert_eq!(send(&fx, &token, 400, 7_000, 0).await.0, StatusCode::OK);
    answer(&fx).await;
    fx.wallet.set(FAILED);
    assert_ne!(send(&fx, &token, 404, 7_000, 0).await.0, StatusCode::OK);
    let budget = fx.service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
    assert_eq!(budget.breaker_status(chrono::Utc::now().timestamp()).consecutive_failures, 1);
    assert_eq!(fx.used(), 1_000);
}


#[tokio::test]
async fn recovered_failure_cannot_repay_when_call_cleanup_write_fails() {
    let (mut fx, token) = prepared().await;
    let store = Arc::new(common::MemStorage::new());
    fx.state = Arc::new(AppState { storage: store.clone(), ..(*fx.state).clone() });
    assert_eq!(send(&fx, &token, 400, 7_000, 0).await.0, StatusCode::OK);
    answer(&fx).await;
    let peer = fx.peer;
    let transport = ConnectedStubTransport::answering(vec![peer], &fx.state)
        .with_invoice_responder(move |_, amount| {
            let bolt11 = create_test_bolt11(amount);
            let invoice: lightning_invoice::Bolt11Invoice = bolt11.parse().unwrap();
            Some(konsensus_api::state::InvoiceResponseData {
                payee_binding: None,
                payment_hash: invoice.payment_hash().to_string(), recipient: peer, bolt11,
            })
        });
    fx.state.peer_ln_pubkeys.lock().await.remove(&peer);
    fx.state = Arc::new(AppState { transport: Arc::new(transport), ..(*fx.state).clone() });
    fx.wallet.set(UNKNOWN);
    let operation_id = uuid::Uuid::new_v4().to_string();
    assert_ne!(send_operation(&fx, &token, 404, 7_000, 0, CALL, &operation_id).await.0, StatusCode::OK);
    fx.wallet.set(FAILED);
    *store.fail_call_put_for.lock().unwrap() = Some(CALL.into());
    let attempts = fx.wallet.money();
    assert_ne!(send_operation(&fx, &token, 404, 7_000, 0, CALL, &operation_id).await.0, StatusCode::OK);
    assert_eq!(fx.wallet.money(), attempts, "cleanup failure must never authorize another payment");
    *store.fail_call_put_for.lock().unwrap() = None;
    konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
    konsensus_api::calls::maintain_calls(&fx.state, chrono::Utc::now().timestamp_millis() as u64).await.unwrap();
    assert_eq!(fx.state.storage.call_get(&peer, CALL).await.unwrap().unwrap().phase, Phase::Ended);
    assert!(fx.service.call_spend_status(&peer.to_hex(), CALL).unwrap().closed);
}

#[path = "calls_consent.rs"]
mod consent;
#[path = "calls_settlement.rs"]
mod settlement;
#[path = "calls_continuity.rs"]
mod continuity;
#[path = "calls_renew.rs"]
mod renew;
#[path = "calls_free_reply.rs"]
mod free_reply;
#[path = "calls_free_reply_receipts.rs"]
mod free_reply_receipts;
#[path = "calls_hangup_invoice.rs"]
mod hangup_invoice;

#[tokio::test]
async fn an_answer_recovered_after_an_ambiguous_payment_keeps_its_media_client() {
    let (mut fx, token) = prepared().await;
    fx.state.peer_ln_pubkeys.lock().await.remove(&fx.peer);
    fx.state = Arc::new(AppState { plaintext_cipher: Some(Arc::new(
        konsensus_crypto::PlaintextCacheCipher::new(&[7; 32]))), ..(*fx.state).clone() });
    konsensus_api::calls::admit_incoming(fx.state.storage.as_ref(), fx.state.identity.node_id(), &fx.peer, 400,
        Some(&json!({"v":1,"call_id":CALL,"sdp":"offer","media":"audio"}).to_string())).await.unwrap();
    // A paired device fetched the invite: it rings.
    let fetched = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap()
        .device_fetched(konsensus_api::calls::now_ms()).unwrap();
    fx.state.storage.call_put(&fx.peer, CALL, &fetched).await.unwrap();
    fx.wallet.set(UNKNOWN);
    let (status, body) = send_request(&fx, &token, 7000, json!({
        "operation_id": uuid::Uuid::new_v4().to_string(), "recipient": fx.peer.to_hex(), "kind": 401,
        "plaintext": json!({"v":1,"call_id":CALL,"sdp":"answer"}).to_string(),
        "max_routing_fee_msat": 0, "wait_ack_ms": 0,
    })).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.wallet.money(), 1, "{body}");
    let claims = konsensus_api::auth::validate_token(&token, &fx.state.jwt_secret).unwrap();
    let binding = konsensus_api::auth::PairingBinding::from_claims(&claims).unwrap().unwrap();
    assert!(!fx.service.owns_call_media(&binding, &fx.peer.to_hex(), CALL));
    fx.wallet.set(SETTLE);
    fx.wallet.recover_preimage.store(true, Ordering::SeqCst);
    konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
    assert_eq!(fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap().phase, Phase::Live);
    assert!(fx.service.owns_call_media(&binding, &fx.peer.to_hex(), CALL), "settlement lost the original answerer's binding");
}

#[tokio::test]
async fn approved_messaging_grant_pays_a_call_within_its_pinned_block_ceiling() {
    let (fx, token) = approved_call(10).await;
    let (status, body) = send_request(&fx, &token, 10_000, ordinary(&fx, 400, 0, Some(10_000))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    // 10 sat per block plus the 5 sat routing ceiling, for ten minutes.
    assert_eq!((hold.per_block_msat, hold.per_block_fee_msat), (10_000, 5_000));
    assert_eq!(hold.reserved_msat, 156_000); // 150,000 minutes + 1,000 signal + 5,000 routing
    answer(&fx).await;
    let (status, body) = send_request(&fx, &token, 10_000, ordinary(&fx, 404, 0, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert_eq!(hold.spent_msat, 10_000);
    assert_eq!(fx.wallet.money(), 2);
    assert_eq!(fx.wallet.left(), 11_000);
    // Messaging under the same grant keeps the 6 sat per-payment cap.
    fx.state.peer_prices.update_kind_price(fx.peer, 100, 7_000, 850_000).await;
    let (status, body) = fx.compose(&token).await;
    assert_budget_exceeded(status, &body, "per_call");
    assert_eq!(fx.wallet.money(), 2);
    let (status, body) = fx.call("GET", "/api/v1/pair/grant", None, Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["grant"]["per_call_max_msat"], 20_000);
    assert_eq!(body["grant"]["message_per_payment_max_msat"], 6_000);
    assert_eq!(body["grant"]["call_per_payment_max_msat"], 20_000);
}

#[tokio::test]
async fn approved_messaging_grant_refuses_calls_above_their_ceiling_or_budget() {
    // Above the caller's consented block price: no hold, nothing paid.
    let (fx, token) = approved_call(10).await;
    let (status, body) = send_request(&fx, &token, 10_000, ordinary(&fx, 400, 0, Some(9_999))).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(body["reason"], "call_price_above_consent");
    assert!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).is_none());
    assert_eq!((fx.wallet.money(), fx.used()), (0, 0));
    // Without a cap of its own, an offer is bounded by the call's pinned
    // per-block ceiling: refused before any hold or payment.
    let (fx, token) = approved_call(10).await;
    let (status, body) =
        send_priced(&fx, &token, 11_000, 10_000, ordinary(&fx, 400, 0, None)).await;
    assert_budget_exceeded(status, &body, "per_call");
    assert!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).is_none());
    assert_eq!((fx.wallet.money(), fx.used(), breaker_payments(&fx)), (0, 0, 0));
    // Above the caller's cap for the offer: refused before any hold or payment.
    let (fx, token) = approved_call(10).await;
    let (status, body) = send_priced(&fx, &token, 11_000, 10_000, capped_offer(&fx, 10_999)).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::CONFLICT, Some("price_cap_exceeded")), "{body}");
    assert!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).is_none());
    assert_eq!((fx.wallet.money(), fx.used(), breaker_payments(&fx)), (0, 0, 0));
    // A hold larger than the grant's remaining budget (60 minutes x 15 sat).
    let (fx, token) = approved_call(60).await;
    let (status, body) = send_request(&fx, &token, 10_000, ordinary(&fx, 400, 0, None)).await;
    assert_budget_exceeded(status, &body, "total");
    assert!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).is_none());
    assert_eq!((fx.wallet.money(), fx.used()), (0, 0));
}

/// Payments the grant's breakers counted in the last hour.
fn breaker_payments(fx: &Fx) -> u64 {
    fx.service.reload_from_disk().unwrap().grants[0]
        .budget
        .as_ref()
        .map(|b| b.breaker_status(chrono::Utc::now().timestamp()).payments_last_hour)
        .unwrap_or(0)
}

/// A call offer under a zero routing fee and the caller's all-in cap for it.
fn capped_offer(fx: &Fx, cap: u64) -> Value {
    let mut request = ordinary(fx, 400, 0, None);
    request["max_routing_fee_msat"] = json!(0);
    request["max_total_msat"] = json!(cap);
    request
}

/// The grant's recorded usage for `fx.peer`, msat.
fn recipient_used(fx: &Fx) -> u64 {
    fx.service.reload_from_disk().unwrap().grants[0]
        .budget
        .as_ref()
        .and_then(|b| b.used_by_recipient.get(&fx.peer.to_hex()).copied())
        .unwrap_or(0)
}

/// Answer the next price queries with these prices at once. A query within
/// the throttle window reads the latest answer, which may be the last send's.
async fn reprice(fx: &Fx, offer: u64, block: u64) {
    fx.state.peer_prices.update_kind_price(fx.peer, 400, offer, 850_000).await;
    fx.state.peer_prices.update_kind_price(fx.peer, 404, block, 850_000).await;
}

/// A call with a 1 sat offer and a 10 sat block, under a zero routing fee.
async fn ten_sat_call(fx: &Fx, token: &str) -> (StatusCode, Value) {
    send(fx, token, 400, 10_000, 0).await
}

#[tokio::test]
async fn approved_per_payment_value_is_signed_shown_and_binds_calls_and_messages() {
    // (owner's per_call, budget, signed per_call, message cap, block paid)
    for (per_call, budget, signed, message_cap, block_paid) in [
        (Some(1_000), 200_000, 1_000, 1_000, false),
        (Some(6_000), 200_000, 6_000, 6_000, false),
        (None, 500_000, 500_000, 6_000, true),
    ] {
        let (fx, token, text) = approved_call_with(budget, per_call, 10).await;
        assert!(text.contains(&format!("\nper_call_max_msat:{signed}\n")), "{text}");
        let (status, body) = fx.call("GET", "/api/v1/pair/grant", None, Some(&token)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["grant"]["per_call_max_msat"], signed, "{body}");
        assert_eq!(body["grant"]["message_per_payment_max_msat"], message_cap, "{body}");
        assert_eq!(body["grant"]["call_per_payment_max_msat"], signed, "{body}");
        // A 10 sat block: above 1 sat or 6 sat, within the whole budget.
        let (status, body) = ten_sat_call(&fx, &token).await;
        if block_paid {
            assert_eq!(status, StatusCode::OK, "{body}");
            let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
            assert_eq!((hold.per_block_msat, hold.per_block_fee_msat, hold.reserved_msat), (10_000, 0, 101_000));
            assert_eq!(fx.wallet.money(), 1);
        } else {
            assert_budget_exceeded(status, &body, "per_call");
            assert!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).is_none());
            assert_eq!((fx.wallet.money(), fx.used(), breaker_payments(&fx)), (0, 0, 0));
        }
        // Messages are held to the message cap: one more msat is refused.
        let paid = fx.wallet.money();
        let (status, body) = message(&fx, &token, message_cap + 1_000).await;
        assert_budget_exceeded(status, &body, "per_call");
        assert_eq!(fx.wallet.money(), paid);
        let (status, body) = message(&fx, &token, message_cap).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(fx.wallet.money(), paid + 1);
    }
}

#[tokio::test]
async fn offer_is_paid_under_its_own_cap_and_the_owners_limit() {
    // An 11 sat offer with a 10 sat block, under the caller's cap for it.
    let (fx, token) = approved_call(10).await;
    let (status, body) = send_priced(&fx, &token, 11_000, 10_000, capped_offer(&fx, 11_000)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert_eq!((hold.per_block_msat, hold.per_block_fee_msat, hold.reserved_msat), (10_000, 0, 101_000));
    assert_eq!((fx.wallet.money(), fx.wallet.left(), fx.used()), (1, 11_000, 112_000));
    // A 10 sat offer above the owner's 1 sat limit, though its 1 sat block
    // fits: refused with nothing paid, no hold and no breaker count.
    let (fx, token) = approved_call_capped(false, 1_000, 10).await;
    let (status, body) = send_priced(&fx, &token, 10_000, 1_000, capped_offer(&fx, 20_000)).await;
    assert_budget_exceeded(status, &body, "per_call");
    assert!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).is_none());
    assert_eq!((fx.wallet.money(), fx.used(), breaker_payments(&fx)), (0, 0, 0));
    // Its control: a 1 sat offer and block under the same limit are paid.
    reprice(&fx, 1_000, 1_000).await;
    let (status, body) = send_priced(&fx, &token, 1_000, 1_000, capped_offer(&fx, 20_000)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.wallet.money(), 1);
}

#[tokio::test]
async fn a_drained_direct_channel_ends_the_call_instead_of_routing_a_block_with_a_fee() {
    let (fx, token) = approved_call(10).await;
    *fx.wallet.channel_peer.lock().unwrap() = Some(invoice_payee());
    fx.wallet.call_capacity.store(1_000_000, Ordering::SeqCst);
    let (status, body) = send_request(&fx, &token, 10_000, ordinary(&fx, 400, 0, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert_eq!((hold.per_block_fee_msat, hold.direct), (0, true));
    answer(&fx).await;
    let (status, body) = send_request(&fx, &token, 10_000, ordinary(&fx, 404, 0, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((fx.wallet.money(), fx.used()), (2, 102_000));
    // The direct channel is drained before block 1 is due.
    fx.wallet.call_capacity.store(0, Ordering::SeqCst);
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    assert_eq!(entry.next_block_seq, 1);
    let due = konsensus_core::payloads::call::CallEntry {
        paid_until_ms: Some(now + 10_000), deadline_ms: now + 20_000, ..entry
    };
    fx.state.storage.call_put(&fx.peer, CALL, &due).await.unwrap();
    let (status, body) = send_request(&fx, &token, 10_000, ordinary(&fx, 404, 1, None)).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(body["reason"], "call_direct_channel_lost", "{body}");
    // Nothing more was paid, nothing ever with a fee, and the hold is released.
    assert_eq!((fx.wallet.money(), fx.wallet.left()), (2, 11_000));
    let limits = fx.wallet.fee_limits.lock().unwrap().clone();
    assert!(limits.iter().all(|limit| *limit == 0), "{limits:?}");
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert!(hold.closed);
    assert_eq!((hold.spent_msat, hold.remaining_msat), (10_000, 0));
    assert_eq!(fx.used(), 11_000);
    let entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    assert_eq!(entry.phase, Phase::Ended);
}

#[tokio::test]
async fn console_per_call_limit_binds_a_calls_block_ceiling() {
    let console = |fx: Fx| async move {
        let mut terms = GrantTerms::new(1_000_000).per_call(8_000);
        terms.breakers.max_msat_per_10_minutes = 5_000_000;
        let token = fx.grant(None, terms).await;
        (fx, token)
    };
    let (fx, token) = console(call_ready(fixture().await).await).await;
    let (status, body) = ten_sat_call(&fx, &token).await;
    assert_budget_exceeded(status, &body, "per_call");
    assert!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).is_none());
    assert_eq!((fx.wallet.money(), fx.used()), (0, 0));
    // An 8 sat block fits the owner's 8 sat limit.
    reprice(&fx, 1_000, 8_000).await;
    let (status, body) = send(&fx, &token, 400, 8_000, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert_eq!((hold.per_block_msat, hold.reserved_msat), (8_000, 481_000));
    assert_eq!((fx.wallet.money(), fx.used()), (1, 482_000));
}

#[tokio::test]
async fn relation_envelope_per_act_maximum_still_bounds_each_call_payment() {
    let (fx, token) = approved_call_capped(true, 8_000, 10).await;
    let (status, body) = ten_sat_call(&fx, &token).await;
    assert_budget_exceeded(status, &body, "per_call");
    assert!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).is_none());
    assert_eq!((fx.wallet.money(), fx.used()), (0, 0));
    // An envelope whose per-act maximum covers the block pays the call.
    let (fx, token) = approved_call_capped(true, 10_000, 10).await;
    let (status, body) = ten_sat_call(&fx, &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap().reserved_msat, 101_000);
    assert_eq!(fx.wallet.money(), 1);
}

#[tokio::test]
async fn offer_refused_against_its_ceiling_leaves_no_hold_and_the_next_call_pays() {
    let (fx, token) = approved_call(10).await;
    // An 11 sat offer under a 10 sat block ceiling (zero routing fee).
    let request = json!({
        "operation_id": uuid::Uuid::new_v4().to_string(), "recipient": fx.peer.to_hex(), "kind": 400,
        "plaintext": json!({"v": 1, "call_id": CALL, "sdp": "offer", "media": "audio"}).to_string(),
        "max_routing_fee_msat": 0, "wait_ack_ms": 0,
    });
    let (status, body) = send_priced(&fx, &token, 11_000, 10_000, request).await;
    assert_budget_exceeded(status, &body, "per_call");
    assert_eq!(fx.wallet.money(), 0);
    assert_eq!((fx.used(), recipient_used(&fx)), (0, 0), "no hold remains");
    assert_eq!(breaker_payments(&fx), 0, "refused before any hold");
    assert!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).is_none_or(|hold| hold.closed));
    let budget = fx.service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
    assert!(budget.pending.is_empty(), "{:?}", budget.pending);
    assert!(budget.call_reservations.values().all(|call| call.closed));
    // A legitimate call afterwards is paid in full.
    const NEXT: &str = "22222222333344448555666666666666";
    reprice(&fx, 1_000, 10_000).await;
    let (status, body) = send_id(&fx, &token, 400, 10_000, 0, NEXT).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), NEXT).unwrap();
    assert!(!hold.closed);
    assert_eq!(hold.reserved_msat, 101_000);
    assert_eq!((fx.wallet.money(), fx.used(), recipient_used(&fx)), (1, 102_000, 102_000));
}

#[tokio::test]
async fn a_second_offer_for_the_same_call_is_refused_before_payment() {
    let (fx, token) = prepared().await;
    let (status, body) = send(&fx, &token, 400, 7_000, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Another operation offering the same call is refused by the call's own
    // state before any debit, so no second offer can be paid under its hold.
    let (status, body) = send(&fx, &token, 400, 7_000, 0).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(body["reason"], "call_id_used", "{body}");
    assert_eq!(fx.wallet.money(), 1, "one offer payment: {body}");
    let budget = fx.service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
    assert_eq!(budget.call_reservations.len(), 1, "one hold");
    assert_eq!(fx.used(), 422_000, "one offer plus one hold");
    assert_eq!(budget.breaker_status(chrono::Utc::now().timestamp()).payments_last_hour, 2);
}

#[tokio::test]
async fn direct_offer_whose_block_cannot_go_direct_is_refused_before_payment() {
    let (fx, token) = approved_call(10).await;
    // The direct channel carries the 1 sat offer, not a 10 sat block after it.
    *fx.wallet.channel_peer.lock().unwrap() = Some(invoice_payee());
    fx.wallet.call_capacity.store(1_000, Ordering::SeqCst);
    let (status, body) = send_request(&fx, &token, 10_000, ordinary(&fx, 400, 0, None)).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(body["reason"], "call_block_not_direct", "{body}");
    assert!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).is_none());
    assert_eq!((fx.wallet.money(), fx.used()), (0, 0));
    assert!(fx.wallet.fee_limits.lock().unwrap().is_empty());
    // A channel that carries the whole call: offer and blocks at a zero fee.
    fx.wallet.call_capacity.store(1_000_000, Ordering::SeqCst);
    let (status, body) = send_request(&fx, &token, 10_000, ordinary(&fx, 400, 0, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert_eq!((hold.per_block_msat, hold.per_block_fee_msat), (10_000, 0));
    answer(&fx).await;
    let (status, body) = send_request(&fx, &token, 10_000, ordinary(&fx, 404, 0, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.wallet.money(), 2);
    let limits = fx.wallet.fee_limits.lock().unwrap().clone();
    assert!(!limits.is_empty() && limits.iter().all(|limit| *limit == 0), "{limits:?}");
}

/// A console grant on a callable contact, for ten-minute calls.
async fn console_call(terms: GrantTerms) -> (Fx, String) {
    let mut fx = call_ready(fixture().await).await;
    fx.state = Arc::new(AppState { max_call_minutes: 10, ..(*fx.state).clone() });
    let token = fx.grant(None, terms).await;
    (fx, token)
}

/// An offer refused in the ledger keeps no hold and no breaker count.
fn assert_nothing_held(fx: &Fx) {
    assert!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).is_none());
    let budget = fx.service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
    assert!(budget.call_reservations.is_empty() && budget.pending.is_empty(), "{budget:?}");
    assert_eq!((fx.wallet.money(), fx.used(), breaker_payments(fx)), (0, 0, 0));
}

#[tokio::test]
async fn offer_over_the_remaining_budget_leaves_no_hold_or_breaker_count() {
    // The 101 sat hold, including closure, fits 106 sat; the hold plus a 10 sat offer does not.
    let mut terms = GrantTerms::new(106_000);
    terms.breakers.max_msat_per_10_minutes = 5_000_000;
    let (fx, token) = console_call(terms).await;
    let (status, body) = send_priced(&fx, &token, 10_000, 10_000, capped_offer(&fx, 10_000)).await;
    assert_budget_exceeded(status, &body, "total");
    assert_nothing_held(&fx);
    // A cheaper offer fits beside the same hold.
    reprice(&fx, 5_000, 10_000).await;
    let (status, body) = send_priced(&fx, &token, 5_000, 10_000, capped_offer(&fx, 5_000)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((fx.wallet.money(), fx.used(), breaker_payments(&fx)), (1, 106_000, 2));
}

#[tokio::test]
async fn offer_above_a_relation_per_act_maximum_leaves_no_hold_or_breaker_count() {
    // The 1 sat block fits the 8 sat per-act maximum; the 10 sat offer does not.
    let (fx, token) = approved_call_capped(true, 8_000, 10).await;
    let (status, body) = send_priced(&fx, &token, 10_000, 1_000, capped_offer(&fx, 20_000)).await;
    assert_budget_exceeded(status, &body, "per_call");
    assert_nothing_held(&fx);
}

#[tokio::test]
async fn offer_refused_by_the_rate_breaker_leaves_no_hold_or_breaker_count() {
    // One payment a minute: the hold would use it, so the offer is refused.
    let mut terms = GrantTerms::new(1_000_000);
    terms.breakers.max_msat_per_10_minutes = 5_000_000;
    terms.breakers.max_payments_per_minute = 1;
    let (fx, token) = console_call(terms).await;
    let (status, body) = send(&fx, &token, 400, 10_000, 0).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::CONFLICT, Some("budget_exceeded")), "{body}");
    assert_eq!(body["reason"], "rate_limit_minute", "{body}");
    assert_nothing_held(&fx);
}

/// Rewrite the stored grant's per-payment value and restart the node, as an
/// upgraded node loads a grant stored under an earlier rule.
fn restart_with_signed_value(fx: &mut Fx, max_msat: u64) {
    let path = fx.service.dir().join("clients.json");
    let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    file["grants"][0]["budget"]["per_call_max_msat"] = json!(max_msat);
    std::fs::write(&path, serde_json::to_vec_pretty(&file).unwrap()).unwrap();
    fx.restart();
}

#[tokio::test]
async fn a_kept_hold_above_the_grants_per_payment_value_ends_the_call() {
    // (stored per-payment value after the restart, block 1 paid)
    for (signed, block_paid) in [(6_000, false), (10_000, true)] {
        let mut terms = GrantTerms::new(1_000_000);
        terms.breakers.max_msat_per_10_minutes = 5_000_000;
        let (mut fx, token) = console_call(terms).await;
        let (status, body) = send(&fx, &token, 400, 10_000, 0).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        answer(&fx).await;
        let (status, body) = send(&fx, &token, 404, 10_000, 0).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!((fx.wallet.money(), fx.used()), (2, 102_000));
        restart_with_signed_value(&mut fx, signed);
        let now = chrono::Utc::now().timestamp_millis() as u64;
        let entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
        let due = konsensus_core::payloads::call::CallEntry {
            paid_until_ms: Some(now + 10_000), deadline_ms: now + 20_000, ..entry
        };
        fx.state.storage.call_put(&fx.peer, CALL, &due).await.unwrap();
        let (status, body) = send(&fx, &token, 404, 10_000, 1).await;
        let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
        if block_paid {
            // A hold within the stored value keeps paying.
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!((fx.wallet.money(), hold.spent_msat, hold.closed), (3, 20_000, false));
        } else {
            assert_budget_exceeded(status, &body, "call_above_payment_limit");
            assert_eq!(fx.wallet.money(), 2, "nothing more paid: {body}");
            assert!(hold.closed);
            assert_eq!((hold.spent_msat, hold.remaining_msat), (10_000, 0));
            assert_eq!(fx.used(), 11_000, "the unused hold is released");
            let entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
            assert_eq!(entry.phase, Phase::Ended);
        }
    }
}

/// Finish the one paid block at the configured cap, then wait for the
/// best-effort notification's operation to resolve (including nonpayment).
async fn finish_at_cap(fx: &Fx) {
    finish_at_cap_priced(fx, 1_000).await;
}

async fn finish_at_cap_priced(fx: &Fx, price: u64) {
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let mut entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    entry.paid_until_ms = Some(now);
    entry.deadline_ms = now + 20_000;
    fx.state.storage.call_put(&fx.peer, CALL, &entry).await.unwrap();
    fx.state.peer_prices.update_kind_price(fx.peer, 403, price, 850_000).await;
    konsensus_api::calls::maintain_calls(&fx.state, now).await.unwrap();
    let pool = sqlx::SqlitePool::connect(fx.tmp.path().join("calls.sqlite").to_str().unwrap()).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(7), async {
        loop {
            let entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
            let notification: Option<String> = sqlx::query_scalar("SELECT operation_id FROM outbox_operations WHERE kind = 403")
                .fetch_optional(&pool).await.unwrap();
            if let Some(id) = notification {
                let op = fx.state.storage.get_outbox_operation(&id).await.unwrap().unwrap();
                let closed = fx.service.call_spend_status(&fx.peer.to_hex(), CALL)
                    .is_none_or(|hold| hold.closed && hold.remaining_msat == 0);
                if closed && entry.pending.is_none() && matches!(op.state.as_str(), "released" | "paid" | "sent" | "acked") { break; }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }).await.expect("closing notification did not resolve");
    let entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    assert_eq!((entry.phase, entry.end_reason), (Phase::Ended, Some(HangupReason::DurationCap)));
    assert!(!entry.media_admitted(now));
}

async fn one_block_call(budget: u64) -> (Fx, String) {
    one_block_call_for(budget, 1).await
}

async fn one_block_call_for(budget: u64, minutes: u16) -> (Fx, String) {
    let mut fx = call_ready(fixture().await).await;
    fx.state = Arc::new(AppState { max_call_minutes: minutes, ..(*fx.state).clone() });
    let mut terms = GrantTerms::new(budget).per_call(1_000);
    terms.breakers.max_msat_per_10_minutes = budget;
    let token = fx.grant(None, terms).await;
    let (status, body) = send(&fx, &token, 400, 1_000, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    answer(&fx).await;
    let (status, body) = send(&fx, &token, 404, 1_000, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    (fx, token)
}

#[tokio::test]
async fn cap_hangup_is_reserved_at_admission_and_paid_by_the_calls_grant() {
    // The original 2,000-msat repro cannot admit an offer, a block and closure.
    let (fx, token, _) = approved_call_with(2_000, Some(1_000), 1).await;
    let (status, body) = send(&fx, &token, 400, 1_000, 0).await;
    assert_budget_exceeded(status, &body, "total");
    assert_eq!((fx.wallet.left(), fx.used()), (0, 0));
    assert_nothing_held(&fx);

    let (mut fx, _) = one_block_call(3_000).await;
    assert_eq!(fx.used(), 3_000, "the closing allowance is already held");
    fx.restart();
    finish_at_cap(&fx).await;
    assert_eq!((fx.wallet.money(), fx.wallet.left(), fx.used()), (3, 3_000, 3_000));
    assert_eq!(recipient_used(&fx), 3_000);
    assert_eq!(breaker_payments(&fx), 2, "closing draws on the prepaid hold");
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert!(hold.closed);
    assert_eq!((hold.spent_msat, hold.remaining_msat), (2_000, 0));
    let budget = fx.service.reload_from_disk().unwrap().grants[0].budget.clone().unwrap();
    assert!(budget.pending.is_empty());
    let hangups = fx.state.storage.get_node_messages_of_kind(&fx.state.identity.node_id().to_hex(), 403, 10, None).await.unwrap();
    assert_eq!(hangups.len(), 1);
    assert_eq!(hangups[0].payment_proof.amount_msat, 1_000);
}

#[tokio::test]
async fn cap_hangup_uses_its_quoted_allowance_and_refuses_a_price_above_it() {
    for closing_price in [2_000, 3_000] {
        let (mut fx, token) = prepared().await;
        fx.state = Arc::new(AppState { max_call_minutes: 1, ..(*fx.state).clone() });
        let request = json!({
            "operation_id": uuid::Uuid::new_v4().to_string(), "recipient": fx.peer.to_hex(),
            "kind": 400, "wait_ack_ms": 0, "max_routing_fee_msat": 500,
            "plaintext": json!({"v": 1, "call_id": CALL, "sdp": "offer", "media": "audio"}).to_string(),
        });
        let (status, body) = send_priced_with_closing(&fx, &token, 1_000, 7_000, 2_000, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
        assert_eq!(hold.reserved_msat, 10_000); // 7,500 minute + 2,500 closure
        assert_eq!(fx.used(), 11_000);
        answer(&fx).await;
        let (status, body) = send(&fx, &token, 404, 7_000, 0).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        fx.restart();
        finish_at_cap_priced(&fx, closing_price).await;
        let expected = if closing_price == 2_000 { (3, 10_000, 9_000) } else { (2, 8_000, 7_000) };
        let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
        assert_eq!((fx.wallet.money(), fx.wallet.left(), hold.spent_msat), expected);
        assert_eq!(fx.used(), expected.1);
        assert!(hold.closed);
        assert_eq!(hold.remaining_msat, 0);
    }
}

#[tokio::test]
async fn cap_hangup_keeps_routing_allowance_when_only_the_offer_and_block_fit_directly() {
    let (mut fx, token) = prepared().await;
    fx.state = Arc::new(AppState { max_call_minutes: 1, ..(*fx.state).clone() });
    *fx.wallet.channel_peer.lock().unwrap() = Some(invoice_payee());
    fx.wallet.call_capacity.store(2_000, Ordering::SeqCst);
    fx.wallet.other_channel_capacity.store(10_000, Ordering::SeqCst);
    let request = json!({
        "operation_id": uuid::Uuid::new_v4().to_string(), "recipient": fx.peer.to_hex(),
        "kind": 400, "wait_ack_ms": 0, "max_routing_fee_msat": 500, "max_hold_msat": 1_000,
        "plaintext": json!({"v": 1, "call_id": CALL, "sdp": "offer", "media": "audio"}).to_string(),
    });
    let (status, body) = send_priced_with_closing(&fx, &token, 1_000, 1_000, 3_000, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert_eq!((hold.reserved_msat, hold.per_block_fee_msat), (4_500, 0));
    answer(&fx).await;
    assert_eq!(send(&fx, &token, 404, 1_000, 0).await.0, StatusCode::OK);
    fx.restart();
    finish_at_cap_priced(&fx, 3_000).await;
    assert_eq!((fx.wallet.money(), fx.wallet.left(), fx.used()), (3, 5_000, 5_000));
    assert_eq!(fx.wallet.fee_limits.lock().unwrap().last(), Some(&500));
}

#[tokio::test]
async fn cap_hangup_never_falls_back_to_owner_when_the_grant_cannot_pay() {
    for invalidation in ["revoked", "legacy_revoked", "legacy_already_revoked", "exhausted", "breaker", "replaced"] {
        let (mut fx, _) = one_block_call(3_000).await;
        if invalidation == "legacy_revoked" {
            let path = fx.service.dir().join("clients.json");
            let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            file.as_object_mut().unwrap().remove("call_spend_grants");
            std::fs::write(&path, serde_json::to_vec_pretty(&file).unwrap()).unwrap();
            fx.restart();
        }
        if matches!(invalidation, "revoked" | "legacy_revoked" | "legacy_already_revoked" | "replaced") {
            fx.service.revoke_grants(Some(&fx.client_id)).unwrap();
            if invalidation == "replaced" {
                fx.grant(None, GrantTerms::new(10_000)).await;
            }
        } else {
            let path = fx.service.dir().join("clients.json");
            let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            if invalidation == "exhausted" {
                // Models a legacy call with no closing allowance left.
                let budget = &mut file["grants"][0]["budget"];
                budget["budget_msat"] = json!(2_000);
                budget["used_msat"] = json!(2_000);
                budget["used_by_recipient"][fx.peer.to_hex()] = json!(2_000);
                let hold_id = budget["call_reservations"].as_object().unwrap().keys().next().unwrap().clone();
                budget["call_reservations"][&hold_id]["terms"]["reserved_msat"] = json!(1_000);
                budget["pending"][&hold_id][fx.peer.to_hex()] = json!(0);
            } else {
                file["grants"][0]["budget"]["breaker_state"]["paused"] = json!(true);
            }
            std::fs::write(&path, serde_json::to_vec_pretty(&file).unwrap()).unwrap();
        }
        if invalidation == "legacy_already_revoked" {
            let path = fx.service.dir().join("clients.json");
            let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            file.as_object_mut().unwrap().remove("call_spend_grants");
            std::fs::write(&path, serde_json::to_vec_pretty(&file).unwrap()).unwrap();
        }
        fx.restart();
        finish_at_cap(&fx).await;
        assert_eq!((fx.wallet.money(), fx.wallet.left()), (2, 2_000), "{invalidation}");
        assert!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).is_none_or(|hold| hold.closed && hold.remaining_msat == 0));
        if invalidation == "exhausted" || invalidation == "breaker" {
            assert_eq!(fx.used(), 2_000, "{invalidation}");
            assert!(fx.service.reload_from_disk().unwrap().grants[0].budget.as_ref().unwrap().pending.is_empty());
        }
        if invalidation == "replaced" { assert_eq!(fx.used(), 0); }
    }
}

#[tokio::test]
async fn owner_cap_hangup_keeps_its_existing_payment_behavior() {
    let mut fx = call_ready(fixture().await).await;
    fx.state = Arc::new(AppState { max_call_minutes: 1, ..(*fx.state).clone() });
    let token = konsensus_api::auth::create_token(&fx.state.identity.node_id().to_hex(), &fx.state.jwt_secret, Scope::all()).unwrap();
    assert_eq!(send(&fx, &token, 400, 1_000, 0).await.0, StatusCode::OK);
    answer(&fx).await;
    assert_eq!(send(&fx, &token, 404, 1_000, 0).await.0, StatusCode::OK);
    finish_at_cap(&fx).await;
    assert_eq!((fx.wallet.money(), fx.wallet.left(), fx.used()), (3, 3_000, 0));
    assert!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).is_none());
}

#[tokio::test]
async fn cap_hangup_of_a_legacy_grant_call_cannot_inherit_an_owner_renewal() {
    let (mut fx, _) = one_block_call_for(4_000, 2).await;
    let token = konsensus_api::auth::create_token(&fx.state.identity.node_id().to_hex(), &fx.state.jwt_secret, Scope::all()).unwrap();
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let mut entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    entry.paid_until_ms = Some(now + 10_000);
    entry.deadline_ms = now + 20_000;
    fx.state.storage.call_put(&fx.peer, CALL, &entry).await.unwrap();
    let (status, body) = send(&fx, &token, 404, 1_000, 1).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.wallet.left(), 3_000);
    fx.service.revoke_grants(Some(&fx.client_id)).unwrap();
    // Simulate revocation on an older node, which had no funding marker.
    let path = fx.service.dir().join("clients.json");
    let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    file.as_object_mut().unwrap().remove("call_spend_grants");
    std::fs::write(&path, serde_json::to_vec_pretty(&file).unwrap()).unwrap();
    fx.restart();
    finish_at_cap(&fx).await;
    assert_eq!((fx.wallet.money(), fx.wallet.left()), (3, 3_000));
}

#[tokio::test]
async fn an_unpayable_closing_quote_refuses_the_call_before_any_hold() {
    // Signed 1 sat per payment; 1 sat offer and block; a 99 sat closing quote.
    for relation in [false, true] {
        let (fx, token) = if relation {
            approved_call_capped(true, 1_000, 1).await
        } else {
            let (fx, token, _) = approved_call_with(200_000, Some(1_000), 1).await;
            (fx, token)
        };
        let mut request = capped_offer(&fx, 1_000);
        request["max_hold_msat"] = json!(1_000);
        let (status, body) = send_priced_with_closing(&fx, &token, 1_000, 1_000, 99_000, request.clone()).await;
        assert_budget_exceeded(status, &body, "call_closing_above_limit");
        assert_nothing_held(&fx);
        // A payable closing quote admits the same call.
        fx.state.peer_prices.update_kind_price(fx.peer, 403, 1_000, 850_000).await;
        request["operation_id"] = json!(uuid::Uuid::new_v4().to_string());
        let (status, body) = send_priced_with_closing(&fx, &token, 1_000, 1_000, 1_000, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
        assert_eq!(hold.reserved_msat, 2_000, "one block and the closing allowance");
        assert_eq!((fx.wallet.money(), fx.used(), breaker_payments(&fx)), (1, 3_000, 2));
    }
}

/// Holds the next invoice request, so a test can act before it is answered.
#[derive(Default)]
struct HeldInvoice {
    armed: AtomicBool,
    request: std::sync::Mutex<Option<(String, u64)>>,
}

fn invoice_for(peer: NodeId, amount: u64) -> konsensus_api::state::InvoiceResponseData {
    let bolt11 = create_test_bolt11(amount);
    let invoice: lightning_invoice::Bolt11Invoice = bolt11.parse().unwrap();
    konsensus_api::state::InvoiceResponseData { payee_binding: None, payment_hash: invoice.payment_hash().to_string(), recipient: peer, bolt11 }
}

/// A one-minute call admitted under a relation envelope of `per_act` msat,
/// every payment over an invoice whose response the test may hold.
async fn relation_call_with_held_invoice(per_act: u64)
    -> (Fx, String, super::messaging_cap::Renewal, Arc<HeldInvoice>, u64) {
    let mut fx = call_ready(fixture().await).await;
    fx.state.peer_ln_pubkeys.lock().await.remove(&fx.peer);
    let held = Arc::new(HeldInvoice::default());
    let (peer, gate) = (fx.peer, held.clone());
    fx.state = Arc::new(AppState {
        transport: Arc::new(ConnectedStubTransport::answering(vec![peer], &fx.state)
            .with_invoice_responder(move |id, amount| {
                if gate.armed.swap(false, Ordering::SeqCst) {
                    *gate.request.lock().unwrap() = Some((id, amount));
                    return None;
                }
                Some(invoice_for(peer, amount))
            })),
        max_call_minutes: 1,
        call_reply_free: false,
        call_hangup_invoice: false,
        allow_unbound_invoice_payee: true,
        ..(*fx.state).clone()
    });
    let (fx, token, _, renewal) =
        super::messaging_cap::approved_grant_renewable(fx, true, 200_000, Some(per_act)).await;
    let (status, body) = send_priced_with_closing(&fx, &token, 1_000, 1_000, 1_000, capped_offer(&fx, 1_000)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    answer(&fx).await;
    let used = fx.used();
    assert_eq!((fx.wallet.money(), used), (1, 3_000), "the offer, one block and the closing allowance");
    (fx, token, renewal, held, used)
}

/// Start an ordinary paid hangup priced at `price`, in the background.
async fn hangup(fx: &Fx, token: &str, price: u64) -> tokio::task::JoinHandle<(StatusCode, Value)> {
    fx.state.peer_prices.update_kind_price(fx.peer, 403, price, 850_000).await;
    let request = json!({
        "operation_id": uuid::Uuid::new_v4().to_string(), "recipient": fx.peer.to_hex(), "kind": 403,
        "plaintext": json!({"v": 1, "call_id": CALL, "reason": "hangup"}).to_string(),
        "max_routing_fee_msat": 0, "wait_ack_ms": 0,
    });
    let (state, token) = (fx.state.clone(), token.to_string());
    tokio::spawn(async move { call(&state, "POST", "/api/v1/messages/compose", Some(request), Some(&token)).await })
}

#[tokio::test]
async fn a_hangup_never_pays_above_an_envelope_renewed_lower_before_dispatch() {
    let (fx, token, renewal, held, used) = relation_call_with_held_invoice(3_000).await;
    // A 3 sat hangup is reserved under the 3 sat envelope; its invoice waits.
    held.armed.store(true, Ordering::SeqCst);
    let pending = hangup(&fx, &token, 3_000).await;
    let (id, amount) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Some(request) = held.request.lock().unwrap().clone() { break request; }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }).await.expect("hangup invoice requested");
    assert_eq!(amount, 3_000);
    assert_eq!(fx.used(), used + 3_000, "the hangup is reserved");
    // The envelope is renewed at 1 sat per act, then the invoice arrives.
    renewal.renew(1_000);
    let reply = fx.state.invoice_requests.lock().await.remove(&id).unwrap();
    reply.send(Ok(invoice_for(fx.peer, amount))).unwrap();
    let (status, body) = pending.await.unwrap();
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.wallet.money(), 1, "the hangup never reached the wallet: {body}");
    assert_eq!(fx.used(), used, "its reservation is released: {body}");
}

#[tokio::test]
async fn a_hangup_pending_in_the_wallet_keeps_its_liability_after_a_lower_renewal() {
    let (fx, token, renewal, _, used) = relation_call_with_held_invoice(3_000).await;
    fx.wallet.pause_dispatch.store(true, Ordering::SeqCst);
    let pending = hangup(&fx, &token, 3_000).await;
    tokio::time::timeout(std::time::Duration::from_secs(5), fx.wallet.entered.notified())
        .await.expect("hangup payment polled");
    fx.wallet.pause_dispatch.store(false, Ordering::SeqCst);
    renewal.renew(1_000);
    fx.wallet.resume.notify_one();
    let (status, body) = pending.await.unwrap();
    assert!(status.is_server_error(), "{status} {body}");
    // Polled once: the payment may be in flight, so it stays reserved.
    assert_eq!(fx.used(), used + 3_000, "{body}");
}

async fn recover_refused_call_without_pending_reservation(restart: bool) {
    let (mut fx, token) = prepared().await;
    assert_eq!(send(&fx, &token, 400, 7_000, 0).await.0, StatusCode::OK);
    answer(&fx).await;
    let requests = fx.state.invoice_requests.clone();
    let peer = fx.peer;
    fx.state = Arc::new(AppState {
        transport: Arc::new(ConnectedStubTransport::new(vec![peer], requests.clone())
            .with_invoice_responder(move |id, _| {
                let requests = requests.clone();
                tokio::spawn(async move {
                    if let Some(tx) = requests.lock().await.remove(&id) {
                        let _ = tx.send(Err(konsensus_api::state::InvoiceResponseError {
                            recipient: peer, reason: "konsensus:call_price_changed".into(),
                        }));
                    }
                });
                None
            })),
        ..(*fx.state).clone()
    });
    let pool = sqlx::SqlitePool::connect(fx.tmp.path().join("calls.sqlite").to_str().unwrap()).await.unwrap();
    sqlx::query("CREATE TRIGGER refuse_call_end BEFORE UPDATE ON call_state WHEN NEW.phase = 'ended' BEGIN SELECT RAISE(FAIL, 'test call write failure'); END")
        .execute(&pool).await.unwrap();
    let op_id = uuid::Uuid::new_v4().to_string();
    let (status, body) = send_operation(&fx, &token, 404, 7_000, 0, CALL, &op_id).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "call_price_changed", "{body}");
    assert_eq!(body["retry_allowed"], false);
    let mut stranded = fx.state.storage.call_get(&peer, CALL).await.unwrap().unwrap();
    assert_eq!(stranded.phase, Phase::Live);
    // Reproduce the old crash window even if the new implementation keeps pending.
    stranded.pending = None;
    fx.state.storage.call_put(&peer, CALL, &stranded).await.unwrap();
    assert!(!fx.service.call_spend_status(&peer.to_hex(), CALL).unwrap().closed);
    sqlx::query("DROP TRIGGER refuse_call_end").execute(&pool).await.unwrap();
    if restart {
        let fingerprint = pairing::identity_fingerprint(&fx.state.identity.node_id().to_hex());
        let service = open_owner_service(fx.tmp.path(), &fingerprint, &fx.console);
        let store = SqliteStorage::open(fx.tmp.path().join("calls.sqlite").to_str().unwrap()).await.unwrap();
        fx.state = Arc::new(AppState { pairing: Some(service.clone()),
            storage: Arc::new(EncryptedStorage::new(store, &[7; 32])), ..(*fx.state).clone() });
        fx.service = service;
        konsensus_api::calls::recover(fx.state.storage.as_ref()).await.unwrap();
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
        konsensus_api::calls::maintain_calls(&fx.state, chrono::Utc::now().timestamp_millis() as u64).await.unwrap();
    } else {
        let (_, duplicate) = send_operation(&fx, &token, 404, 7_000, 0, CALL, &op_id).await;
        assert_eq!(duplicate["reason"], "call_price_changed");
    }
    let ended = fx.state.storage.call_get(&peer, CALL).await.unwrap().unwrap();
    assert_eq!(ended.phase, Phase::Ended, "terminal refusal must finish cleanup without a pending reservation");
    assert_eq!(ended.end_reason, Some(HangupReason::Failed));
    assert!(ended.pending.is_none());
    let hold = fx.service.call_spend_status(&peer.to_hex(), CALL).unwrap();
    assert!(hold.closed);
    assert_eq!(hold.remaining_msat, 0);
    assert_eq!((fx.wallet.money(), fx.used()), (1, 1_000));
    // Cleanup remains idempotent, and a fresh operation cannot pay another block.
    for _ in 0..2 {
        let (_, duplicate) = send_operation(&fx, &token, 404, 7_000, 0, CALL, &op_id).await;
        assert_eq!(duplicate["reason"], "call_price_changed");
        assert_eq!(duplicate["retry_allowed"], false);
        konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
    }
    assert_ne!(send(&fx, &token, 404, 7_000, 0).await.0, StatusCode::OK);
    assert_eq!((fx.wallet.money(), fx.used()), (1, 1_000));
}

#[tokio::test]
async fn call_price_refusal_duplicate_finishes_failed_cleanup_without_pending() {
    recover_refused_call_without_pending_reservation(false).await;
}

#[tokio::test]
async fn call_price_refusal_restart_finishes_failed_cleanup_without_pending() {
    recover_refused_call_without_pending_reservation(true).await;
}

#[tokio::test]
async fn existing_call_is_unchanged_by_another_clients_block_request() {
    let (fx, token) = prepared().await;
    assert_eq!(send(&fx, &token, 400, 7_000, 0).await.0, StatusCode::OK);
    answer(&fx).await;
    let before = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert!(!before.closed);
    let paid_before = fx.wallet.money();
    let (other_id, other_key) = fx.pair_another(99);
    let other_token = fx.grant_as(&other_id, &other_key, None, GrantTerms::new(5_000_000)).await;
    fx.state.peer_prices.update_kind_price(fx.peer, 404, 8_000, 850_000).await;
    let (status, body) = send(&fx, &other_token, 404, 8_000, 0).await;
    assert_eq!(fx.wallet.money(), paid_before);
    let entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    let after = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert_eq!(
        (entry.phase, after.closed, after.remaining_msat),
        (Phase::Live, false, before.remaining_msat), "{body}",
    );
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

#[tokio::test]
async fn refused_call_cleanup_finishes_after_its_grant_is_revoked() {
    let (mut fx, token) = prepared().await;
    assert_eq!(send(&fx, &token, 400, 7_000, 0).await.0, StatusCode::OK);
    answer(&fx).await;
    let requests = fx.state.invoice_requests.clone();
    let peer = fx.peer;
    fx.state = Arc::new(AppState {
        transport: Arc::new(ConnectedStubTransport::new(vec![peer], requests.clone())
            .with_invoice_responder(move |id, _| {
                let requests = requests.clone();
                tokio::spawn(async move {
                    if let Some(tx) = requests.lock().await.remove(&id) {
                        let _ = tx.send(Err(konsensus_api::state::InvoiceResponseError {
                            recipient: peer, reason: "konsensus:call_price_changed".into(),
                        }));
                    }
                });
                None
            })),
        ..(*fx.state).clone()
    });
    let pool = sqlx::SqlitePool::connect(fx.tmp.path().join("calls.sqlite").to_str().unwrap()).await.unwrap();
    sqlx::query("CREATE TRIGGER refuse_call_end BEFORE UPDATE ON call_state WHEN NEW.phase = 'ended' BEGIN SELECT RAISE(FAIL, 'test call write failure'); END")
        .execute(&pool).await.unwrap();
    let (status, body) = send(&fx, &token, 404, 7_000, 0).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "call_price_changed", "{body}");
    // The cleanup is interrupted, then the owner revokes the caller's grant.
    assert_eq!(fx.state.storage.call_get(&peer, CALL).await.unwrap().unwrap().phase, Phase::Live);
    let resp = control::handle(&fx.control(), ControlRequest::RevokeGrant { client_id: Some(fx.client_id.clone()) });
    assert!(matches!(resp, ControlResponse::Ok { .. }), "{resp:?}");
    sqlx::query("DROP TRIGGER refuse_call_end").execute(&pool).await.unwrap();
    fx.restart();
    konsensus_api::calls::recover(fx.state.storage.as_ref()).await.unwrap();
    konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
    konsensus_api::calls::maintain_calls(&fx.state, chrono::Utc::now().timestamp_millis() as u64).await.unwrap();
    let ended = fx.state.storage.call_get(&peer, CALL).await.unwrap().unwrap();
    assert_eq!((ended.phase, ended.end_reason), (Phase::Ended, Some(HangupReason::Failed)));
    assert!(ended.pending.is_none());
    assert!(fx.service.call_spend_status(&peer.to_hex(), CALL).is_none_or(|hold| hold.closed && hold.remaining_msat == 0));
    assert_eq!(fx.wallet.money(), 1);
}

/// A `call_not_reachable` refusal ends the caller's ringing
/// call so its unused whole-call hold is released at once, not at the ringing
/// deadline. The offer itself stays paid (unchanged admission rule).
#[tokio::test]
async fn unreachable_invite_ends_the_call_and_releases_its_hold() {
    let (fx, token) = prepared().await;
    let (status, body) = send(&fx, &token, 400, 7_000, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.used(), 422_000, "one offer plus one hold");
    let offer = konsensus_core::MessageId::from_hex(body["message_id"].as_str().unwrap()).unwrap();
    let ringing = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    assert_eq!(ringing.phase, Phase::Ringing);
    assert!(konsensus_api::calls::end_unreachable_invite(
        fx.state.storage.as_ref(), fx.state.identity.node_id(), &fx.peer, &offer,
    ).await.unwrap());
    let ended = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    assert_eq!((ended.phase, ended.end_reason), (Phase::Ended, Some(HangupReason::Timeout)));
    konsensus_api::calls::reconcile_call_spend(&fx.state, chrono::Utc::now().timestamp_millis() as u64)
        .await
        .unwrap();
    assert_eq!(fx.used(), 1_000, "only the paid offer remains");
    // Another peer, or a second refusal, cannot end anything else.
    assert!(!konsensus_api::calls::end_unreachable_invite(
        fx.state.storage.as_ref(), fx.state.identity.node_id(), &fx.peer, &offer,
    ).await.unwrap());
}


/// A pending cancellation must not keep an
/// unreachable call ringing with its hold.
#[tokio::test]
async fn unreachable_invite_ends_the_call_even_with_a_pending_cancellation() {
    let (fx, token) = prepared().await;
    let (status, body) = send(&fx, &token, 400, 7_000, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let offer = konsensus_core::MessageId::from_hex(body["message_id"].as_str().unwrap()).unwrap();
    let mut ringing = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    ringing.pending = Some(konsensus_core::payloads::call::Pending {
        operation_id: "cancel".into(), kind: konsensus_core::kind::KIND_CALL_HANGUP, request_hash: "h".into(),
    });
    fx.state.storage.call_put(&fx.peer, CALL, &ringing).await.unwrap();
    assert!(konsensus_api::calls::end_unreachable_invite(
        fx.state.storage.as_ref(), fx.state.identity.node_id(), &fx.peer, &offer,
    ).await.unwrap());
    let ended = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    assert_eq!(ended.phase, Phase::Ended);
    assert!(ended.pending.is_some(), "the cancellation's own mark is kept for its commit/release");
}

/// A stale refusal for an old offer never ends a newer call: the offer must be
/// recent enough to be the one now ringing.
#[tokio::test]
async fn stale_unreachable_refusal_cannot_end_a_newer_call() {
    let (fx, token) = prepared().await;
    let (status, body) = send(&fx, &token, 400, 7_000, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let offer = konsensus_core::MessageId::from_hex(body["message_id"].as_str().unwrap()).unwrap();
    let db = sqlx::SqlitePool::connect(&format!("sqlite://{}", fx.tmp.path().join("calls.sqlite").display()))
        .await
        .unwrap();
    // A newer draft of the operation replaced this offer: its refusal is stale.
    let newer = konsensus_core::MessageId::from_hex(&"ab".repeat(32)).unwrap();
    sqlx::query("UPDATE outbox_operations SET message_id = ? WHERE message_id = ?")
        .bind(newer.to_hex()).bind(offer.to_hex()).execute(&db).await.unwrap();
    assert!(!konsensus_api::calls::end_unreachable_invite(
        fx.state.storage.as_ref(), fx.state.identity.node_id(), &fx.peer, &offer,
    ).await.unwrap());
    assert_eq!(fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap().phase, Phase::Ringing);
}

#[tokio::test]
async fn delayed_operation_refusal_still_ends_its_current_call() {
    let (fx, token) = prepared().await;
    let (status, body) = send(&fx, &token, 400, 7_000, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let offer = konsensus_core::MessageId::from_hex(body["message_id"].as_str().unwrap()).unwrap();
    let db = sqlx::SqlitePool::connect(&format!("sqlite://{}", fx.tmp.path().join("calls.sqlite").display()))
        .await
        .unwrap();
    // A retry or late settlement long after the operation was created still
    // dispatches this offer; operation age never voids its refusal.
    sqlx::query("UPDATE outbox_operations SET created_at = 0 WHERE message_id = ?")
        .bind(offer.to_hex()).execute(&db).await.unwrap();
    assert!(konsensus_api::calls::end_unreachable_invite(
        fx.state.storage.as_ref(), fx.state.identity.node_id(), &fx.peer, &offer,
    ).await.unwrap());
    let ended = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    assert_eq!((ended.phase, ended.end_reason), (Phase::Ended, Some(HangupReason::Timeout)));
}

#[tokio::test]
async fn refusal_of_an_intact_older_operation_cannot_end_a_newer_offer() {
    let (fx, token) = prepared().await;
    let (status, body) = send(&fx, &token, 400, 7_000, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let offer = konsensus_core::MessageId::from_hex(body["message_id"].as_str().unwrap()).unwrap();
    assert_eq!(fx.state.storage.call_offer(&fx.peer, CALL).await.unwrap(), Some(offer));
    // A distinct, newer operation reuses the call id and binds its own offer;
    // the older operation stays intact and still names its own offer.
    let newer = konsensus_core::MessageId::from_hex(&"cd".repeat(32)).unwrap();
    fx.state.storage.call_offer_bind(&fx.peer, CALL, &newer).await.unwrap();
    assert!(!konsensus_api::calls::end_unreachable_invite(
        fx.state.storage.as_ref(), fx.state.identity.node_id(), &fx.peer, &offer,
    ).await.unwrap());
    assert_eq!(fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap().phase, Phase::Ringing);
}

/// A call signal that settled nothing books nothing: a free invite commits
/// the call (its reservation is held) but no spend is drawn beyond that hold,
/// and its reply says nothing about money (`paid` null, amount 0).
#[tokio::test]
async fn a_committed_call_signal_that_settled_nothing_books_no_spend() {
    use konsensus_core::payloads::call as rules;
    let (fx, token) = prepared().await;
    let operation = uuid::Uuid::new_v4().to_string();
    let body = json!({"v": 1, "call_id": CALL, "sdp": "offer", "media": "audio"});
    let (status, reply) = send_priced(&fx, &token, 0, 7_000, json!({
        "operation_id": operation, "recipient": fx.peer.to_hex(),
        "kind": 400, "plaintext": body.to_string(), "max_routing_fee_msat": 0, "wait_ack_ms": 0,
    })).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["amount_msat"], 0, "{reply}");
    assert!(reply["paid"].is_null(), "a free signal proves nothing about money: {reply}");
    let op = fx.state.storage.get_outbox_operation(&operation).await.unwrap().unwrap();
    assert_eq!(op.settled_msat, 0);
    // `Settlement::Paid` names the call-signal commit (the send went out and
    // its call transition applies), not money: this one settled 0.
    assert_eq!(rules::settlement(Some(&op.state)), rules::Settlement::Paid, "the invite was committed: {}", op.state);
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert_eq!(hold.spent_msat, 0, "nothing spent from the call hold");
    assert_eq!(fx.used(), hold.reserved_msat, "only the block hold is drawn, no offer");
}
