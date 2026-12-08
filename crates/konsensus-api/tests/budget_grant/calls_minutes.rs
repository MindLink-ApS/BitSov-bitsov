//! A paired offer may ask for fewer paid minutes than the node's call limit
//! (`max_call_minutes`, `call_minutes_request_v1`). Contact and grant budgets,
//! breakers and the closing reserve are unchanged; only the hold shrinks.
use super::*;

/// A 10,000-msat minute with no routing fee, a 1,000-msat offer and the
/// 1,000-msat closing floor: N minutes hold N × 10,000 + 1,000.
const MINUTE: u64 = 10_000;

fn offer_asking(fx: &Fx, minutes: Option<Value>) -> Value {
    let mut request = json!({
        "operation_id": uuid::Uuid::new_v4().to_string(), "recipient": fx.peer.to_hex(),
        "kind": 400, "wait_ack_ms": 0, "max_routing_fee_msat": 0,
        "plaintext": json!({"v": 1, "call_id": CALL, "sdp": "offer", "media": "audio"}).to_string(),
    });
    if let Some(minutes) = minutes {
        request["max_call_minutes"] = minutes;
    }
    request
}

/// A paired app whose grant gives this contact `contact_msat`, on a node whose
/// own call limit is `node_minutes`. Grant total and breakers are not the limit.
async fn contact_call(contact_msat: u64, node_minutes: u16) -> (Fx, String) {
    let mut fx = call_ready(fixture().await).await;
    fx.state = Arc::new(AppState { max_call_minutes: node_minutes, ..(*fx.state).clone() });
    let mut terms = GrantTerms::new(5_000_000).recipient(&fx.peer.to_hex(), contact_msat);
    terms.breakers.max_msat_per_10_minutes = 5_000_000;
    let token = fx.grant(None, terms).await;
    (fx, token)
}

fn assert_refused_unpaid(fx: &Fx, status: StatusCode, body: &Value, reason: &str) {
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["reason"], reason, "{body}");
    assert_nothing_held(fx);
}

#[tokio::test]
async fn a_first_contact_sized_budget_cannot_hold_the_node_limit_but_fits_asked_minutes() {
    // Old caller: the field is absent, so the node's 60 minutes are held, as
    // before, and a 100,000-msat contact budget refuses the call.
    let (fx, token) = contact_call(100_000, 60).await;
    let (status, body) = send_request(&fx, &token, MINUTE, offer_asking(&fx, None)).await;
    assert_budget_exceeded(status, &body, "recipient");
    assert_nothing_held(&fx);

    // New caller: nine minutes hold 91,000 and the offer 1,000, inside 100,000.
    let (fx, token) = contact_call(100_000, 60).await;
    let (status, body) = send_request(&fx, &token, MINUTE, offer_asking(&fx, Some(json!(9)))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert_eq!((hold.max_call_minutes, hold.reserved_msat, hold.spent_msat), (9, 91_000, 0));
    assert_eq!((fx.used(), recipient_used(&fx)), (92_000, 92_000));

    // Ten minutes would need 101,000 + 1,000: the contact budget still refuses.
    let (fx, token) = contact_call(100_000, 60).await;
    let (status, body) = send_request(&fx, &token, MINUTE, offer_asking(&fx, Some(json!(10)))).await;
    assert_budget_exceeded(status, &body, "recipient");
    assert_nothing_held(&fx);
}

#[tokio::test]
async fn asked_minutes_are_pinned_across_restart_and_end_the_call_like_the_node_limit() {
    let (mut fx, token) = contact_call(100_000, 60).await;
    let (status, body) = send_request(&fx, &token, MINUTE, offer_asking(&fx, Some(json!(2)))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    answer(&fx).await;
    assert_eq!(send(&fx, &token, 404, MINUTE, 0).await.0, StatusCode::OK);
    fx.restart();
    // A later node setting does not widen the pinned hold.
    fx.state = Arc::new(AppState { max_call_minutes: 240, ..(*fx.state).clone() });
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert_eq!((hold.max_call_minutes, hold.reserved_msat), (2, 21_000));
    // Block N+1 (seq 2) is refused before anything is paid.
    let paid = fx.wallet.money();
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let mut entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    entry.next_block_seq = 2;
    entry.paid_until_ms = Some(now + 10_000);
    entry.deadline_ms = now + 20_000;
    fx.state.storage.call_put(&fx.peer, CALL, &entry).await.unwrap();
    let (status, body) = send(&fx, &token, 404, MINUTE, 2).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(body["reason"], "call_duration_cap", "{body}");
    assert_eq!(fx.wallet.money(), paid);
    // The ordinary cutoff ends it with the closing hangup, paid from the hold.
    finish_at_cap(&fx).await;
    let entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    assert_eq!(entry.end_reason.unwrap().as_str(), "duration_cap");
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert!(hold.closed);
    // One minute and the closing were paid; the unused minute went back.
    assert_eq!((hold.spent_msat, hold.remaining_msat), (11_000, 0));
    assert!(hold.spent_msat <= hold.reserved_msat);
    // Offer + one minute + closing, each once, within the contact budget.
    assert_eq!((fx.used(), recipient_used(&fx)), (12_000, 12_000));
    let blocks = fx.state.storage.get_node_messages_of_kind(&fx.state.identity.node_id().to_hex(), 404, 10, None).await.unwrap();
    assert_eq!(blocks.len(), 1);
    let hangups = fx.state.storage.get_node_messages_of_kind(&fx.state.identity.node_id().to_hex(), 403, 10, None).await.unwrap();
    assert_eq!(hangups.len(), 1);
}

#[tokio::test]
async fn asked_minutes_outside_one_to_the_node_limit_hold_and_pay_nothing() {
    for asked in [json!(0), json!(61), json!(240)] {
        let (fx, token) = contact_call(5_000_000, 60).await;
        let (status, body) = send_request(&fx, &token, MINUTE, offer_asking(&fx, Some(asked.clone()))).await;
        assert_eq!(body["code"], "not_dispatched", "{asked}: {body}");
        assert_refused_unpaid(&fx, status, &body, "call_minutes_out_of_range");
    }
    // Not a u16 at all: the request is malformed, nothing happens.
    for asked in [json!(-1), json!(65_536), json!("9")] {
        let (fx, token) = contact_call(5_000_000, 60).await;
        let (status, _) = send_request(&fx, &token, MINUTE, offer_asking(&fx, Some(asked))).await;
        assert!(status.is_client_error());
        assert_nothing_held(&fx);
    }
}

#[tokio::test]
async fn asked_minutes_still_meet_the_callers_hold_consent() {
    let (fx, token) = contact_call(5_000_000, 60).await;
    let mut request = offer_asking(&fx, Some(json!(3)));
    request["max_hold_msat"] = json!(3 * MINUTE - 1);
    let (status, body) = send_request(&fx, &token, MINUTE, request).await;
    assert_refused_unpaid(&fx, status, &body, "call_hold_above_consent");

    let (fx, token) = contact_call(5_000_000, 60).await;
    let mut request = offer_asking(&fx, Some(json!(3)));
    request["max_hold_msat"] = json!(3 * MINUTE);
    let (status, body) = send_request(&fx, &token, MINUTE, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap().max_call_minutes, 3);
}

#[tokio::test]
async fn asked_minutes_are_refused_off_an_offer_and_for_an_owner_call() {
    let (fx, token) = contact_call(5_000_000, 60).await;
    let mut request = offer_asking(&fx, Some(json!(3)));
    request["kind"] = json!(404);
    request["plaintext"] = json!(json!({"v": 1, "call_id": CALL, "seq": 0}).to_string());
    let (status, body) = send_request(&fx, &token, MINUTE, request).await;
    assert_refused_unpaid(&fx, status, &body, "call_minutes_offer_only");

    let (fx, _) = contact_call(5_000_000, 60).await;
    let owner = konsensus_api::auth::create_token(&fx.state.identity.node_id().to_hex(), &fx.state.jwt_secret, Scope::all()).unwrap();
    let (status, body) = send_request(&fx, &owner, MINUTE, offer_asking(&fx, Some(json!(3)))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["reason"], "call_minutes_need_grant", "{body}");
    assert_eq!(fx.wallet.money(), 0);
    assert!(fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().is_none());
}

#[tokio::test]
async fn a_retry_with_other_minutes_pays_nothing_more_and_keeps_the_pinned_hold() {
    let (fx, token) = contact_call(5_000_000, 60).await;
    let first = offer_asking(&fx, Some(json!(5)));
    let (status, body) = send_request(&fx, &token, MINUTE, first.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (used, paid) = (fx.used(), fx.wallet.money());
    // The same paid operation asking fewer (or more) minutes is answered from
    // its journal: no new hold, no second payment, the pinned minutes stay.
    for asked in [4, 6] {
        let mut retry = first.clone();
        retry["max_call_minutes"] = json!(asked);
        let (status, body) = send_request(&fx, &token, MINUTE, retry).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!((fx.used(), fx.wallet.money()), (used, paid));
        assert_eq!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap().max_call_minutes, 5);
    }
    // A new operation for the same call cannot open a second hold or pay again.
    let mut again = offer_asking(&fx, Some(json!(4)));
    again["plaintext"] = first["plaintext"].clone();
    let (status, body) = send_request(&fx, &token, MINUTE, again).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!((fx.used(), fx.wallet.money()), (used, paid));
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert_eq!((hold.max_call_minutes, hold.reserved_msat), (5, 51_000));
}

#[tokio::test]
async fn a_paid_offer_retried_after_the_node_limit_was_lowered_replays_from_its_journal() {
    let (mut fx, token) = contact_call(5_000_000, 60).await;
    let first = offer_asking(&fx, Some(json!(5)));
    let (status, body) = send_request(&fx, &token, MINUTE, first.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (used, paid) = (fx.used(), fx.wallet.money());
    // The owner lowers the call limit below the asked minutes and restarts.
    fx.restart();
    fx.state = Arc::new(AppState { max_call_minutes: 4, ..(*fx.state).clone() });
    // The same operation is answered from its journal: no refusal, no second
    // payment, and the pinned five-minute hold stays as it was.
    let (status, again) = send_request(&fx, &token, MINUTE, first).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["operation_id"], body["operation_id"], "{again}");
    assert_eq!((fx.used(), fx.wallet.money()), (used, paid));
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert_eq!((hold.max_call_minutes, hold.reserved_msat), (5, 51_000));
    // A new offer asking above the lowered limit is still refused unpaid.
    let mut fresh = offer_asking(&fx, Some(json!(5)));
    fresh["plaintext"] = json!(json!({"v": 1, "call_id": "f".repeat(32), "sdp": "offer", "media": "audio"}).to_string());
    let (status, body) = send_request(&fx, &token, MINUTE, fresh).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["reason"], "call_minutes_out_of_range", "{body}");
    assert_eq!((fx.used(), fx.wallet.money()), (used, paid));
}

#[tokio::test]
async fn an_unpaid_attempt_retried_after_the_node_limit_was_lowered_is_refused_before_any_hold() {
    let (mut fx, token) = contact_call(5_000_000, 60).await;
    let first = offer_asking(&fx, Some(json!(5)));
    // The first attempt is refused before any hold or payment: no liquidity.
    fx.wallet.call_capacity.store(0, Ordering::SeqCst);
    let (status, body) = send_request(&fx, &token, MINUTE, first.clone()).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_nothing_held(&fx);
    assert_eq!((fx.used(), fx.wallet.money()), (0, 0));
    // The owner lowers the call limit below the asked minutes and restarts.
    fx.restart();
    fx.state = Arc::new(AppState { max_call_minutes: 4, ..(*fx.state).clone() });
    fx.wallet.call_capacity.store(10_000_000, Ordering::SeqCst);
    // The same operation found nothing paid: it is a new hold, so the lowered
    // limit applies and it is refused before anything is held or paid.
    let (status, body) = send_request(&fx, &token, MINUTE, first).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["reason"], "call_minutes_out_of_range", "{body}");
    assert_nothing_held(&fx);
    assert_eq!((fx.used(), fx.wallet.money()), (0, 0));
}

#[tokio::test]
async fn status_lists_the_call_minutes_capability() {
    let (fx, _) = contact_call(5_000_000, 60).await;
    let owner = konsensus_api::auth::create_token(&fx.state.identity.node_id().to_hex(), &fx.state.jwt_secret, Scope::all()).unwrap();
    let (status, body) = fx.call("GET", "/api/v1/status", None, Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["api_capabilities"].as_array().unwrap().contains(&json!("call_minutes_request_v1")), "{body}");
}

/// Make block `seq` due now, as the clock would, and pay it.
async fn pay(fx: &Fx, token: &str, seq: u32) {
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let mut entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    if entry.paid_until_ms.is_some() {
        entry.paid_until_ms = Some(now + 1_000);
        entry.deadline_ms = now + 20_000;
        fx.state.storage.call_put(&fx.peer, CALL, &entry).await.unwrap();
    }
    let (status, body) = send(fx, token, 404, MINUTE, seq).await;
    assert_eq!(status, StatusCode::OK, "minute {seq}: {body}");
    let id = konsensus_core::MessageId::from_hex(body["message_id"].as_str().unwrap()).unwrap();
    fx.state.storage.remove_pending_delivery(&id, &fx.peer).await.unwrap();
}

async fn renew(fx: &Fx, token: &str, from: u16, add: u16) -> (StatusCode, Value) {
    fx.call("POST", "/api/v1/calls/renew", Some(json!({
        "peer": fx.peer.to_hex(), "call_id": CALL, "from_minutes": from, "add_minutes": add,
        "max_hold_msat": u64::MAX,
    })), Some(token)).await
}

#[tokio::test]
async fn a_call_that_asked_for_fewer_minutes_is_never_renewed() {
    let (fx, token) = contact_call(5_000_000, 60).await;
    let (status, body) = send_request(&fx, &token, MINUTE, offer_asking(&fx, Some(json!(3)))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    answer(&fx).await;
    pay(&fx, &token, 0).await;
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert!(hold.minutes_asked);
    // Two minutes unpaid: an ordinary hold would renew now. This one ends at
    // the three minutes the app asked for, and nothing more is reserved.
    let (used, paid) = (fx.used(), fx.wallet.money());
    let (status, body) = renew(&fx, &token, 3, 3).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "call_minutes_asked", "{body}");
    assert_eq!((fx.used(), fx.wallet.money()), (used, paid));
    let hold = fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap();
    assert_eq!((hold.max_call_minutes, hold.reserved_msat), (3, 31_000));
}

#[tokio::test]
async fn asking_for_the_node_limit_itself_keeps_the_hold_renewable() {
    let (fx, token) = contact_call(5_000_000, 4).await;
    let (status, body) = send_request(&fx, &token, MINUTE, offer_asking(&fx, Some(json!(4)))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    answer(&fx).await;
    pay(&fx, &token, 0).await;
    pay(&fx, &token, 1).await;
    assert!(!fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap().minutes_asked);
    let (status, body) = renew(&fx, &token, 4, 4).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["max_call_minutes"], 8, "{body}");
    assert!(body.get("minutes_asked").is_none(), "{body}");
}
