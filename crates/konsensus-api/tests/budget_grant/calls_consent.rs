use super::*;

fn offer(fx: &Fx) -> Value {
    json!({
        "operation_id": uuid::Uuid::new_v4().to_string(), "recipient": fx.peer.to_hex(),
        "kind": 400, "wait_ack_ms": 0, "max_routing_fee_msat": 0,
        "plaintext": json!({"v": 1, "call_id": CALL, "sdp": "offer", "media": "audio"}).to_string(),
    })
}

#[tokio::test]
async fn offer_above_consent_creates_no_hold_and_sends_or_spends_nothing() {
    for (ceilings, reason) in [
        (json!({"max_block_msat": 6999}), "call_price_above_consent"),
        (json!({"max_hold_msat": 419999}), "call_hold_above_consent"),
        (
            json!({"max_block_msat": 7000, "max_hold_msat": 449999, "max_routing_fee_msat": 500}),
            "call_hold_above_consent",
        ),
        (json!({"max_block_msat": 0}), "call_price_above_consent"),
        (json!({"max_hold_msat": 0}), "call_hold_above_consent"),
    ] {
        let (mut fx, token) = prepared().await;
        let transport = Arc::new(ConnectedStubTransport::answering(vec![fx.peer], &fx.state));
        fx.state = Arc::new(AppState {
            transport: transport.clone(),
            ..(*fx.state).clone()
        });
        let mut request = offer(&fx);
        request
            .as_object_mut()
            .unwrap()
            .extend(ceilings.as_object().unwrap().clone());
        let (status, body) = send_request(&fx, &token, 7000, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], "not_dispatched", "{body}");
        assert_eq!(body["reason"], reason, "{body}");
        assert_eq!((fx.wallet.money(), fx.wallet.left(), fx.used()), (0, 0, 0));
        assert!(fx
            .service
            .call_spend_status(&fx.peer.to_hex(), CALL)
            .is_none());
        assert!(fx
            .state
            .storage
            .call_get(&fx.peer, CALL)
            .await
            .unwrap()
            .is_none());
        assert!(transport.sent_envelopes.lock().unwrap().is_empty());
        let budget = fx.service.reload_from_disk().unwrap().grants[0]
            .budget
            .clone()
            .unwrap();
        assert!(budget.pending.is_empty());
        assert_eq!(
            budget
                .breaker_status(chrono::Utc::now().timestamp())
                .payments_last_hour,
            0
        );
    }
}

#[tokio::test]
async fn overflowing_offer_quote_still_returns_typed_consent_refusal() {
    for (ceilings, reason) in [
        (json!({"max_block_msat": 7000}), "call_price_above_consent"),
        (
            json!({"max_hold_msat": u64::MAX}),
            "call_hold_above_consent",
        ),
    ] {
        let (fx, token) = prepared().await;
        let mut request = offer(&fx);
        request
            .as_object_mut()
            .unwrap()
            .extend(ceilings.as_object().unwrap().clone());
        let (status, body) = send_request(&fx, &token, u64::MAX, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["reason"], reason, "{body}");
        assert_eq!((fx.wallet.money(), fx.used()), (0, 0));
        assert!(fx
            .service
            .call_spend_status(&fx.peer.to_hex(), CALL)
            .is_none());
    }
}

#[tokio::test]
async fn offer_within_consent_accepts_equal_boundaries_and_absent_ceilings() {
    for ceilings in [
        json!({}),
        json!({"max_block_msat": 7000}),
        json!({"max_hold_msat": 420000}),
        json!({"max_block_msat": 7000, "max_hold_msat": 450000, "max_routing_fee_msat": 500}),
    ] {
        let (fx, token) = prepared().await;
        let mut request = offer(&fx);
        request
            .as_object_mut()
            .unwrap()
            .extend(ceilings.as_object().unwrap().clone());
        let expected_hold = if ceilings.get("max_routing_fee_msat").is_some() {
            451_500 // 450,000 minute hold + 1,000 signal + 500 routing
        } else {
            421_000
        };
        let (status, body) = send_request(&fx, &token, 7000, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let hold = fx
            .service
            .call_spend_status(&fx.peer.to_hex(), CALL)
            .unwrap();
        assert_eq!(
            (hold.reserved_msat, hold.spent_msat, hold.closed),
            (expected_hold, 0, false)
        );
        assert_eq!(
            (fx.wallet.money(), fx.wallet.left(), fx.used()),
            (1, 1000, expected_hold + 1000)
        );
    }
}

#[tokio::test]
async fn exact_minute_hold_consent_accepts_a_separately_reserved_closing_quote() {
    let (mut fx, token) = prepared().await;
    fx.state = Arc::new(AppState { max_call_minutes: 3, ..(*fx.state).clone() });
    let mut request = offer(&fx);
    request["max_routing_fee_msat"] = json!(500);
    // Three minutes at 7,000 + 500; the caller need not know the closing price.
    request["max_hold_msat"] = json!(22_500);
    let (status, body) = send_priced_with_closing(&fx, &token, 1_000, 7_000, 2_000, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert_eq!((hold.reserved_msat, hold.spent_msat, hold.closed), (25_000, 0, false));
    assert_eq!(fx.used(), 26_000);
}

#[tokio::test]
async fn offer_consent_applies_to_owner_and_the_payable_minimum() {
    for owner in [false, true] {
        let (fx, token) = prepared().await;
        let token = if owner {
            konsensus_api::auth::create_token(
                &fx.state.identity.node_id().to_hex(),
                &fx.state.jwt_secret,
                Scope::all(),
            )
            .unwrap()
        } else {
            token
        };
        let mut request = offer(&fx);
        request["max_block_msat"] = json!(999);
        let (status, body) = send_request(&fx, &token, 1, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["reason"], "call_price_above_consent", "{body}");
        assert_eq!((fx.wallet.money(), fx.used()), (0, 0));
        assert!(fx
            .service
            .call_spend_status(&fx.peer.to_hex(), CALL)
            .is_none());
    }
}

#[tokio::test]
async fn offer_total_hold_above_consent_refuses_before_any_payment() {
    for (closing, fee, cap) in [
        (2_000, 500, 24_999),
        (2_000, 500, 22_500),
        (0, 0, 21_999),
        (500, 1_500, 26_999),
        (2_000, 500, 0),
    ] {
        let (mut fx, token) = prepared().await;
        fx.state = Arc::new(AppState {
            max_call_minutes: 3,
            ..(*fx.state).clone()
        });
        let transport = Arc::new(ConnectedStubTransport::answering(vec![fx.peer], &fx.state));
        fx.state = Arc::new(AppState {
            transport: transport.clone(),
            ..(*fx.state).clone()
        });
        let mut request = offer(&fx);
        request["max_routing_fee_msat"] = json!(fee);
        request["max_total_hold_msat"] = json!(cap);
        let (status, body) =
            send_priced_with_closing(&fx, &token, 1_000, 7_000, closing, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], "not_dispatched", "{body}");
        assert_eq!(body["reason"], "call_hold_above_consent", "{body}");
        assert_eq!(body["paid"], false, "{body}");
        assert_eq!(body["settled_msat"], 0, "{body}");
        assert_nothing_held(&fx);
        assert_eq!(fx.wallet.left(), 0);
        assert!(fx
            .state
            .storage
            .call_get(&fx.peer, CALL)
            .await
            .unwrap()
            .is_none());
        assert!(transport.sent_envelopes.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn offer_total_hold_accepts_equality_and_preserves_legacy_minute_consent() {
    for total_cap in [Some(json!(25_000)), Some(Value::Null), None] {
        let (mut fx, token) = prepared().await;
        fx.state = Arc::new(AppState {
            max_call_minutes: 3,
            ..(*fx.state).clone()
        });
        let mut request = offer(&fx);
        request["max_routing_fee_msat"] = json!(500);
        request["max_hold_msat"] = json!(22_500);
        if let Some(cap) = total_cap {
            request["max_total_hold_msat"] = cap;
        }
        let (status, body) =
            send_priced_with_closing(&fx, &token, 1_000, 7_000, 2_000, request.clone()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let hold = fx
            .service
            .call_spend_status(&fx.peer.to_hex(), CALL)
            .unwrap();
        assert_eq!(
            (hold.reserved_msat, hold.spent_msat, hold.closed),
            (25_000, 0, false)
        );
        assert_eq!(
            (fx.wallet.money(), fx.wallet.left(), fx.used()),
            (1, 1_000, 26_000)
        );
        // A paid operation replays its receipt even if a later request lowers consent.
        request["max_total_hold_msat"] = json!(0);
        let (status, replay) =
            send_priced_with_closing(&fx, &token, 1_000, 7_000, 2_000, request).await;
        assert_eq!(status, StatusCode::OK, "{replay}");
        assert_eq!(replay["payment_hash"], body["payment_hash"]);
        assert_eq!(
            (fx.wallet.money(), fx.wallet.left(), fx.used()),
            (1, 1_000, 26_000)
        );
    }
}

#[tokio::test]
async fn overflowing_total_hold_returns_typed_consent_refusal() {
    for (block, closing) in [(u64::MAX, 0), (7_000, u64::MAX)] {
        let (fx, token) = prepared().await;
        let mut request = offer(&fx);
        request["max_total_hold_msat"] = json!(u64::MAX);
        let (status, body) =
            send_priced_with_closing(&fx, &token, 1_000, block, closing, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["reason"], "call_hold_above_consent", "{body}");
        assert_eq!(body["paid"], false, "{body}");
        assert_nothing_held(&fx);
    }
}

#[tokio::test]
async fn offer_total_hold_includes_routing_for_a_closure_that_cannot_go_direct() {
    for (cap, accepted) in [(4_499, false), (4_500, true)] {
        let (mut fx, token) = prepared().await;
        fx.state = Arc::new(AppState {
            max_call_minutes: 1,
            ..(*fx.state).clone()
        });
        *fx.wallet.channel_peer.lock().unwrap() = Some(invoice_payee());
        fx.wallet.call_capacity.store(2_000, Ordering::SeqCst);
        fx.wallet
            .other_channel_capacity
            .store(10_000, Ordering::SeqCst);
        let mut request = offer(&fx);
        request["max_routing_fee_msat"] = json!(500);
        request["max_total_hold_msat"] = json!(cap);
        let (status, body) =
            send_priced_with_closing(&fx, &token, 1_000, 1_000, 3_000, request).await;
        if accepted {
            assert_eq!(status, StatusCode::OK, "{body}");
            let hold = fx
                .service
                .call_spend_status(&fx.peer.to_hex(), CALL)
                .unwrap();
            assert_eq!((hold.reserved_msat, hold.per_block_fee_msat), (4_500, 0));
            assert_eq!(
                (fx.wallet.money(), fx.wallet.left(), fx.used()),
                (1, 1_000, 5_500)
            );
        } else {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(body["reason"], "call_hold_above_consent", "{body}");
            assert_eq!(body["paid"], false, "{body}");
            assert_nothing_held(&fx);
        }
    }
}

#[tokio::test]
async fn offer_total_hold_consent_covers_a_persisted_hold_when_live_quotes_fall() {
    let (mut fx, token) = prepared().await;
    fx.state = Arc::new(AppState {
        max_call_minutes: 3,
        ..(*fx.state).clone()
    });
    let mut request = offer(&fx);
    request["max_routing_fee_msat"] = json!(500);
    let (status, body) = send_priced_with_closing(&fx, &token, 1_000, 7_000, 2_000, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        fx.service
            .call_spend_status(&fx.peer.to_hex(), CALL)
            .unwrap()
            .reserved_msat,
        25_000
    );
    // Keep the durable hold while recovering missing call state after restart.
    fx.state.storage.call_delete(&fx.peer, CALL).await.unwrap();
    fx.restart();
    let mut request = offer(&fx);
    request["max_total_hold_msat"] = json!(24_999);
    let (status, body) = send_priced_with_closing(&fx, &token, 1_000, 1_000, 0, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["reason"], "call_hold_above_consent", "{body}");
    assert_eq!(body["paid"], false, "{body}");
    let hold = fx
        .service
        .call_spend_status(&fx.peer.to_hex(), CALL)
        .unwrap();
    // The existing sweep releases an orphaned hold after this unpaid refusal.
    assert_eq!(
        (hold.reserved_msat, hold.spent_msat, hold.closed),
        (25_000, 0, true)
    );
    assert_eq!((hold.released_msat, hold.remaining_msat), (25_000, 0));
    assert_eq!(
        (
            fx.wallet.money(),
            fx.wallet.left(),
            fx.used(),
            breaker_payments(&fx)
        ),
        (1, 1_000, 1_000, 2)
    );
}
