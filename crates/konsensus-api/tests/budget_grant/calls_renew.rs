//! `call_hold_renew_v1`: an outgoing call's hold is renewed by more minutes
//! once at most two of its minutes are unpaid, so the call runs past its
//! first hold. Each renewal is a new reservation under every grant bound
//! (budget, recipient budget, breakers, per-payment limit, a live grant,
//! liquidity and the caller's consent). A refused renewal leaves the hold as
//! it was: the call ends at its paid boundary (`duration_cap`), and every
//! minute is paid exactly once either way.
use super::*;

const MINUTES: u16 = 4;
const BLOCK: u64 = 7_000;
/// Four minutes at 7 sat, plus the 1 sat closing reserve.
const HOLD: u64 = 4 * BLOCK + 1_000;
/// The offer (1 sat) and the first hold.
const ADMITTED: u64 = 1_000 + HOLD;

/// A paired app on a node whose call limit is [`MINUTES`], under a grant of
/// `terms`, in a live call it placed, with block 0 paid.
async fn live_call(terms: GrantTerms) -> (Fx, String) {
    let mut fx = call_ready(fixture().await).await;
    fx.state = Arc::new(AppState { max_call_minutes: MINUTES, ..(*fx.state).clone() });
    let token = fx.grant(None, terms).await;
    let (status, body) = send(&fx, &token, 400, BLOCK, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    answer(&fx).await;
    pay(&fx, &token, 0).await;
    assert_eq!(fx.used(), ADMITTED);
    (fx, token)
}

fn roomy() -> GrantTerms {
    let mut terms = GrantTerms::new(5_000_000);
    terms.breakers.max_msat_per_10_minutes = 5_000_000;
    terms
}

/// Make block `seq` due now, as the clock would, and pay it.
async fn pay(fx: &Fx, token: &str, seq: u32) {
    let (status, body) = pay_due(fx, token, seq).await;
    assert_eq!(status, StatusCode::OK, "minute {seq}: {body}");
}

async fn pay_due(fx: &Fx, token: &str, seq: u32) -> (StatusCode, Value) {
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let mut entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    if entry.paid_until_ms.is_some() {
        entry.paid_until_ms = Some(now + 1_000);
        entry.deadline_ms = now + 20_000;
        fx.state.storage.call_put(&fx.peer, CALL, &entry).await.unwrap();
    }
    let (status, body) = send(fx, token, 404, BLOCK, seq).await;
    if status == StatusCode::OK {
        // The block's ACK arrived.
        let id = konsensus_core::MessageId::from_hex(body["message_id"].as_str().unwrap()).unwrap();
        fx.state.storage.remove_pending_delivery(&id, &fx.peer).await.unwrap();
    }
    (status, body)
}

async fn renew(fx: &Fx, token: &str, from: u16, add: u16, max_hold_msat: u64) -> (StatusCode, Value) {
    fx.call("POST", "/api/v1/calls/renew", Some(json!({
        "peer": fx.peer.to_hex(), "call_id": CALL, "from_minutes": from, "add_minutes": add,
        "max_hold_msat": max_hold_msat,
    })), Some(token)).await
}

fn hold(fx: &Fx) -> konsensus_api::spend_budget::CallSpendStatus {
    fx.service.call_spend_status(&fx.peer.to_hex(), CALL).unwrap()
}

#[tokio::test]
async fn a_renewed_hold_carries_the_call_past_its_first_hold_and_settles_exactly() {
    let (fx, token) = live_call(roomy()).await;
    // Three minutes still unpaid: not yet.
    let (status, body) = renew(&fx, &token, MINUTES, MINUTES, u64::MAX).await;
    assert_eq!((status, body["reason"].as_str()), (StatusCode::CONFLICT, Some("call_renew_not_due")), "{body}");
    assert_eq!(fx.used(), ADMITTED);
    pay(&fx, &token, 1).await;
    // Two minutes unpaid: the hold grows by four minutes at its pinned price.
    let renewed = HOLD + 4 * BLOCK;
    let (status, body) = renew(&fx, &token, MINUTES, MINUTES, renewed).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((body["max_call_minutes"].as_u64(), body["reserved_msat"].as_u64()), (Some(8), Some(renewed)));
    assert_eq!((body["spent_msat"].as_u64(), body["remaining_msat"].as_u64()), (Some(2 * BLOCK), Some(renewed - 2 * BLOCK)));
    assert_eq!(fx.used(), ADMITTED + 4 * BLOCK);
    // The same renewal again is answered as it is, and reserves nothing more.
    let (status, again) = renew(&fx, &token, MINUTES, MINUTES, renewed).await;
    assert_eq!((status, &again), (StatusCode::OK, &body));
    assert_eq!(fx.used(), ADMITTED + 4 * BLOCK);
    // Six minutes unpaid now: no stacking renewals ahead of the call.
    let (status, body) = renew(&fx, &token, 8, MINUTES, u64::MAX).await;
    assert_eq!(body["reason"], "call_renew_not_due", "{status} {body}");
    let money = fx.wallet.money();
    for seq in 2..8 {
        pay(&fx, &token, seq).await;
    }
    assert_eq!(fx.wallet.money(), money + 6, "one payment per minute");
    let (status, body) = pay_due(&fx, &token, 8).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(body["reason"], "call_duration_cap", "{body}");
    assert_eq!(fx.wallet.money(), money + 6, "the minute past the renewed hold is not paid");
    let paid = hold(&fx);
    assert_eq!((paid.max_call_minutes, paid.spent_msat), (8, 8 * BLOCK));
    finish_at_cap(&fx).await;
    let closed = hold(&fx);
    assert!(closed.closed);
    // Offer, eight minutes and the closing signal; the rest is released.
    assert_eq!(fx.used(), 1_000 + 8 * BLOCK + 1_000);
    assert_eq!(closed.spent_msat + closed.released_msat, renewed);
}

#[tokio::test]
async fn a_refused_renewal_reserves_nothing_and_the_call_ends_at_its_hold() {
    // Each limit leaves one msat less than the renewal needs.
    for (case, reason) in [("velocity", "velocity_limit"), ("recipient", "recipient"), ("total", "total")] {
        let mut fx = call_ready(fixture().await).await;
        fx.state = Arc::new(AppState { max_call_minutes: MINUTES, ..(*fx.state).clone() });
        let terms = match case {
            // The offer and first hold count toward the 10-minute velocity limit; a renewal would pass it.
            "velocity" => { let mut t = GrantTerms::new(5_000_000); t.breakers.max_msat_per_10_minutes = ADMITTED + 4 * BLOCK - 1; t }
            "recipient" => roomy().recipient(&fx.peer.to_hex(), ADMITTED + 4 * BLOCK - 1),
            _ => { let mut t = GrantTerms::new(ADMITTED + 4 * BLOCK - 1); t.breakers.max_msat_per_10_minutes = 5_000_000; t }
        };
        let token = fx.grant(None, terms).await;
        assert_eq!(send(&fx, &token, 400, BLOCK, 0).await.0, StatusCode::OK, "{case}");
        answer(&fx).await;
        pay(&fx, &token, 0).await;
        pay(&fx, &token, 1).await;
        let (status, body) = renew(&fx, &token, MINUTES, MINUTES, u64::MAX).await;
        assert_budget_exceeded(status, &body, reason);
        assert_eq!(fx.used(), ADMITTED, "{case}: nothing reserved");
        assert_eq!(hold(&fx).max_call_minutes, MINUTES, "{case}");
        // The call keeps its paid hold to the end, then stops there.
        pay(&fx, &token, 2).await;
        pay(&fx, &token, 3).await;
        let (status, body) = pay_due(&fx, &token, 4).await;
        assert_eq!(body["reason"], "call_duration_cap", "{case}: {status} {body}");
        finish_at_cap(&fx).await;
        assert!(hold(&fx).closed, "{case}");
        assert_eq!(fx.used(), 1_000 + 4 * BLOCK + 1_000, "{case}: offer, four minutes and closing");
    }
}

#[tokio::test]
async fn a_renewal_outside_consent_terms_or_authority_is_refused_before_anything_is_reserved() {
    let (fx, token) = live_call(roomy()).await;
    pay(&fx, &token, 1).await;
    let renewed = HOLD + 4 * BLOCK;
    let refused = |status: StatusCode, body: &Value, reason: &str| {
        assert_eq!(body["reason"], reason, "{status} {body}");
        assert_ne!(status, StatusCode::OK);
    };
    let (status, body) = renew(&fx, &token, MINUTES, MINUTES, renewed - 1).await;
    refused(status, &body, "call_hold_above_consent");
    let (status, body) = renew(&fx, &token, MINUTES + 1, MINUTES, u64::MAX).await;
    refused(status, &body, "call_hold_changed");
    for (from, add) in [(MINUTES, 0), (MINUTES, MINUTES + 1), (0, 1), (238, 3)] {
        let (status, body) = renew(&fx, &token, from, add, u64::MAX).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{from}+{add}: {body}");
        assert_eq!(body["reason"], "call_minutes_out_of_range", "{from}+{add}");
    }
    let (status, body) = fx.call("POST", "/api/v1/calls/renew", Some(json!({
        "peer": fx.peer.to_hex(), "call_id": "NOT-A-CALL", "from_minutes": MINUTES, "add_minutes": MINUTES, "max_hold_msat": 1,
    })), Some(&token)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    // The owner's own session keeps no hold.
    let owner = common::auth_header(&fx.state).trim_start_matches("Bearer ").to_string();
    let (status, body) = renew(&fx, &owner, MINUTES, MINUTES, u64::MAX).await;
    refused(status, &body, "call_renew_need_grant");
    // A grant whose window ended pays the hold it has, but holds nothing new.
    fx.service.end_spend_windows_for_test(&fx.client_id);
    let (status, body) = renew(&fx, &token, MINUTES, MINUTES, u64::MAX).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert!(fx.service.call_spend_status(&fx.peer.to_hex(), CALL).is_none_or(|h| h.max_call_minutes == MINUTES), "nothing renewed");
}

#[tokio::test]
async fn only_a_live_outgoing_call_is_renewed() {
    let mut fx = call_ready(fixture().await).await;
    fx.state = Arc::new(AppState { max_call_minutes: 2, ..(*fx.state).clone() });
    let token = fx.grant(None, roomy()).await;
    // No call at all.
    let (status, body) = renew(&fx, &token, 2, 2, u64::MAX).await;
    assert_eq!(body["reason"], "call_not_live", "{status} {body}");
    // Ringing: offered, not answered.
    assert_eq!(send(&fx, &token, 400, BLOCK, 0).await.0, StatusCode::OK);
    let used = fx.used();
    let (status, body) = renew(&fx, &token, 2, 2, u64::MAX).await;
    assert_eq!(body["reason"], "call_not_live", "{status} {body}");
    assert_eq!(fx.used(), used);
    // Ended.
    answer(&fx).await;
    let mut entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    entry.phase = konsensus_core::payloads::call::Phase::Ended;
    fx.state.storage.call_put(&fx.peer, CALL, &entry).await.unwrap();
    let (status, body) = renew(&fx, &token, 2, 2, u64::MAX).await;
    assert_eq!(body["reason"], "call_not_live", "{status} {body}");
    assert_eq!(fx.used(), used);
}

/// A hold whose minutes are all paid and whose paid time has run out is past
/// its duration cap, even while the call still shows live in the ten seconds
/// before maintenance ends it: it is not renewed, nothing more is reserved,
/// and maintenance still ends it `duration_cap`.
#[tokio::test]
async fn a_hold_past_its_paid_boundary_is_not_renewed_before_maintenance_ends_it() {
    let (fx, token) = live_call(roomy()).await;
    for seq in 1..u32::from(MINUTES) {
        pay(&fx, &token, seq).await;
    }
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let mut entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    entry.paid_until_ms = Some(now - 1_000);
    fx.state.storage.call_put(&fx.peer, CALL, &entry).await.unwrap();
    assert_eq!(fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap().phase,
        konsensus_core::payloads::call::Phase::Live, "still inside the unpaid grace");
    let used = fx.used();
    let (status, body) = renew(&fx, &token, MINUTES, MINUTES, u64::MAX).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(body["reason"], "call_duration_cap", "{body}");
    assert_eq!(fx.used(), used, "nothing reserved");
    assert_eq!(hold(&fx).max_call_minutes, MINUTES);
    finish_at_cap(&fx).await;
}

/// Make the call's next unpaid minute `seq`, with paid time still left, as if
/// every earlier minute had been paid.
async fn at_minute(fx: &Fx, seq: u32) {
    let now = chrono::Utc::now().timestamp_millis() as u64;
    let mut entry = fx.state.storage.call_get(&fx.peer, CALL).await.unwrap().unwrap();
    entry.next_block_seq = seq;
    entry.paid_until_ms = Some(now + 30_000);
    entry.deadline_ms = now + 40_000;
    fx.state.storage.call_put(&fx.peer, CALL, &entry).await.unwrap();
}

/// `[calls] max_renewed_call_minutes` (default 120): a call is renewed up to
/// exactly that many minutes in all; a renewal past it is refused with
/// `call_total_cap` and nothing is reserved.
#[tokio::test]
async fn renewals_stop_at_the_owners_total_call_cap() {
    let mut fx = call_ready(fixture().await).await;
    fx.state = Arc::new(AppState { max_call_minutes: 60, ..(*fx.state).clone() });
    let token = fx.grant(None, roomy()).await;
    assert_eq!(send(&fx, &token, 400, BLOCK, 0).await.0, StatusCode::OK);
    answer(&fx).await;
    pay(&fx, &token, 0).await;
    at_minute(&fx, 58).await;
    let (status, body) = renew(&fx, &token, 60, 60, u64::MAX).await;
    assert_eq!(status, StatusCode::OK, "up to exactly 120: {body}");
    assert_eq!(body["max_call_minutes"], 120);
    at_minute(&fx, 118).await;
    let used = fx.used();
    for add in [1, 2, 60] {
        let (status, body) = renew(&fx, &token, 120, add, u64::MAX).await;
        assert_eq!((status, body["reason"].as_str()), (StatusCode::CONFLICT, Some("call_total_cap")), "120+{add}: {body}");
        assert!(body["error"].as_str().unwrap().contains("120"), "{body}");
    }
    assert_eq!(fx.used(), used, "nothing reserved past the cap");
    assert_eq!(hold(&fx).max_call_minutes, 120);
}

/// An owner who sets a lower `[calls] max_renewed_call_minutes` gets that cap.
#[tokio::test]
async fn a_lower_configured_total_call_cap_binds_renewals() {
    let mut fx = fixture().await;
    let fingerprint = fx.service.bound_fingerprint();
    fx.service = Arc::new(
        PairingService::open(fx.tmp.path(), fingerprint, true).unwrap()
            .with_owner_console(Box::new(fx.console.clone()))
            .without_stdout_code()
            .with_max_renewed_call_minutes(6),
    );
    fx.state = Arc::new(AppState { pairing: Some(Arc::clone(&fx.service)), ..(*fx.state).clone() });
    let mut fx = call_ready(fx).await;
    fx.state = Arc::new(AppState { max_call_minutes: MINUTES, ..(*fx.state).clone() });
    let token = fx.grant(None, roomy()).await;
    assert_eq!(send(&fx, &token, 400, BLOCK, 0).await.0, StatusCode::OK);
    answer(&fx).await;
    pay(&fx, &token, 0).await;
    pay(&fx, &token, 1).await;
    let (status, body) = renew(&fx, &token, MINUTES, MINUTES, u64::MAX).await;
    assert_eq!((status, body["reason"].as_str()), (StatusCode::CONFLICT, Some("call_total_cap")), "4+4 past 6: {body}");
    let (status, body) = renew(&fx, &token, MINUTES, 2, u64::MAX).await;
    assert_eq!(status, StatusCode::OK, "up to exactly 6: {body}");
    assert_eq!(body["max_call_minutes"], 6);
    at_minute(&fx, 4).await;
    let used = fx.used();
    let (status, body) = renew(&fx, &token, 6, 1, u64::MAX).await;
    assert_eq!(body["reason"], "call_total_cap", "{status} {body}");
    assert_eq!(fx.used(), used);
}
