//! One total for the box, over HTTP: two paired apps, and the owner's own key.

use super::*;

/// A paired app's own reading of what the box has left.
async fn box_room(fx: &Fx, token: &str) -> Value {
    let (status, body) = fx.call("GET", "/api/v1/pair/grant", None, Some(token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["box_room"].clone()
}

fn room(ten_minutes: u64, day: u64, week: u64) -> Value {
    room_held(ten_minutes, day, week, 0)
}

fn room_held(ten_minutes: u64, day: u64, week: u64, held: u64) -> Value {
    json!({
        "held_msat": held,
        "ten_minutes_remaining_msat": ten_minutes,
        "daily_remaining_msat": day,
        "weekly_remaining_msat": week,
    })
}

/// Each app has 10,000 sats of its own. The box lets 1,000 out in ten minutes,
/// whoever spends them, says which limit it is, and tells both apps what is
/// left. The owner's own key at the terminal is outside of it.
#[tokio::test]
async fn two_apps_are_told_and_held_to_one_total() {
    let fx = fixture().await;
    let (second, key) = fx.pair_another(0x42);
    let mac = fx.grant(None, GrantTerms::new(10_000_000)).await;
    let phone = fx.grant_as(&second, &key, None, GrantTerms::new(10_000_000)).await;
    let (_, status) = fx.call("GET", "/api/v1/status", None, Some(&mac)).await;
    assert!(status["api_capabilities"].as_array().unwrap().contains(&json!("box_spend_total_v1")));
    assert_eq!(box_room(&fx, &mac).await, room(1_000_000, 2_500_000, 17_500_000));

    let (status, body) = fx.keysend(&mac, OTHER_LN, 700_000).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for token in [&mac, &phone] {
        assert_eq!(box_room(&fx, token).await, room(300_000, 1_800_000, 16_800_000));
    }
    let (status, body) = fx.keysend(&phone, OTHER_LN, 300_001).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!((&body["code"], &body["reason"]), (&json!("budget_exceeded"), &json!("box_limit_10_minutes")));
    assert!(body["error"].as_str().unwrap().contains("for all its apps together"), "{body}");
    assert_eq!(fx.wallet.money(), 1, "nothing was sent");
    let (status, body) = fx.keysend(&phone, OTHER_LN, 300_000).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(box_room(&fx, &mac).await, room(0, 1_500_000, 16_500_000));
    let (_, body) = fx.keysend(&mac, OTHER_LN, 1_000).await;
    assert_eq!(body["reason"], "box_limit_10_minutes", "{body}");

    // The device list says it beside what each app has left of its own.
    let (_, list) = fx.call("GET", "/api/v1/pair", None, Some(&mac)).await;
    let row = list.as_array().unwrap().iter().find(|row| row["client_id"] == fx.client_id.as_str()).unwrap();
    assert_eq!(row["spend"]["box_room"], room(0, 1_500_000, 16_500_000), "{row}");
    assert_eq!(row["spend"]["remaining_msat"], 9_300_000, "{row}");

    // The owner's key is not an app: neither held to the total nor counted.
    let owner = auth_header(&fx.state);
    let owner = owner.trim_start_matches("Bearer ");
    let (status, body) = fx.keysend(owner, OTHER_LN, 900_000).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.wallet.money(), 3);
    assert_eq!(box_room(&fx, &mac).await, room(0, 1_500_000, 16_500_000));
}

/// A payment with a lost answer may have left: it counts for both apps. One
/// that failed is given back to the day and the week.
#[tokio::test]
async fn an_unknown_payment_counts_and_a_failed_one_does_not() {
    let fx = fixture().await;
    let app = fx.grant(None, GrantTerms::new(10_000_000)).await;
    fx.wallet.set(UNKNOWN);
    fx.keysend(&app, OTHER_LN, 200_000).await;
    fx.wallet.set(FAILED);
    fx.keysend(&app, OTHER_LN, 100_000).await;
    assert_eq!(fx.wallet.money(), 2);
    // Ten minutes count what was started, whatever became of it.
    // The lost one is on its way still, as far as anybody knows.
    assert_eq!(box_room(&fx, &app).await, room_held(700_000, 2_300_000, 17_300_000, 200_000));
}

const FEE: u64 = 1_000;

fn slow_invoice(n: u8) -> Value {
    json!({
        "request_id": format!("slow-{n}"),
        "bolt11": create_test_bolt11_with_hash(700_000, [n; 32]),
        "max_routing_fee_msat": FEE,
    })
}

/// A box that lets 2,500 out in ten minutes too, and an app that paid three
/// invoices none of which was over when it was answered: 2,103 sats held.
async fn three_slow_payments() -> (Fx, String, Vec<Value>) {
    let mut fx = fixture().await;
    let bounds = konsensus_api::spend_budget::SpendBounds::from_sats(None, None, None, Some(2_500)).unwrap();
    super::spend_bounds::restart_with(&mut fx, bounds);
    let mut terms = GrantTerms::new(10_000_000);
    terms.breakers.max_msat_per_10_minutes = 10_000_000;
    let app = fx.grant(None, terms).await;
    fx.wallet.set(UNKNOWN);
    let requests: Vec<Value> = (1..=3).map(slow_invoice).collect();
    for request in &requests {
        fx.call("POST", "/api/v1/payments/pay", Some(request.clone()), Some(&app)).await;
    }
    assert_eq!(fx.wallet.money(), 3);
    assert_eq!(day_used(&fx), 3 * (700_000 + FEE));
    assert_eq!(held(&fx), 3);
    (fx, app, requests)
}

pub(super) fn day_used(fx: &Fx) -> u64 {
    2_500_000 - fx.service.box_room().daily_remaining_msat
}

/// Reservations nobody has resolved, in every budget on record.
pub(super) fn held(fx: &Fx) -> usize {
    let file = fx.service.reload_from_disk().unwrap();
    file.grants.iter().filter_map(|g| g.budget.as_ref()).map(|b| b.pending.len()).sum()
}

pub(super) async fn sweep(fx: &Fx) {
    konsensus_api::handlers::messages::reconcile_operations(&fx.state).await.unwrap();
}

/// What the box learns later of a slow payment reaches the budget and the box's
/// total in the same step, by itself or when the app asks again, over a restart
/// and after the budget was revoked; and once.
#[tokio::test]
async fn a_late_outcome_frees_the_budget_and_the_box() {
    for (how, asks, restarts, revokes) in [
        ("by itself", false, false, false),
        ("asked again", true, false, false),
        ("after a restart", false, true, false),
        ("after the budget was revoked", false, true, true),
    ] {
        for (outcome, cost) in [(FAILED, 0), (SETTLE, 3 * 700_000)] {
            let (mut fx, app, requests) = three_slow_payments().await;
            if revokes {
                fx.service.revoke_grants(None).unwrap();
            }
            if restarts {
                let bounds =
                    konsensus_api::spend_budget::SpendBounds::from_sats(None, None, None, Some(2_500)).unwrap();
                super::spend_bounds::restart_with(&mut fx, bounds);
            }
            sweep(&fx).await;
            assert_eq!((day_used(&fx), held(&fx)), (3 * (700_000 + FEE), 3), "{how}: not over yet");
            fx.wallet.set(outcome);
            if asks {
                for request in &requests {
                    fx.call("POST", "/api/v1/payments/pay", Some(request.clone()), Some(&app)).await;
                }
            } else {
                sweep(&fx).await;
            }
            assert_eq!((day_used(&fx), held(&fx)), (cost, 0), "{how}, outcome {outcome}");
            // Told twice, it counts once.
            sweep(&fx).await;
            assert_eq!((day_used(&fx), held(&fx)), (cost, 0), "{how}, outcome {outcome}, again");
            assert_eq!(fx.wallet.money(), 3, "nothing is sent again");
        }
    }
}

/// The ledger learned the end, and the box stopped before the budget did.
#[tokio::test]
async fn a_final_ledger_row_reaches_the_budget_after_a_stop() {
    let (mut fx, ..) = three_slow_payments().await;
    let before = std::fs::read(fx.service.dir().join("clients.json")).unwrap();
    fx.wallet.set(SETTLE);
    sweep(&fx).await;
    assert_eq!(held(&fx), 0);
    std::fs::write(fx.service.dir().join("clients.json"), before).unwrap();
    let bounds = konsensus_api::spend_budget::SpendBounds::from_sats(None, None, None, Some(2_500)).unwrap();
    super::spend_bounds::restart_with(&mut fx, bounds);
    assert_eq!(held(&fx), 3);
    // Even if the wallet has forgotten them since.
    fx.wallet.outgoing.lock().unwrap().clear();
    sweep(&fx).await;
    assert_eq!(held(&fx), 0);
    assert!(day_used(&fx) >= 3 * 700_000 && day_used(&fx) <= 3 * (700_000 + FEE), "{}", day_used(&fx));
}

/// A payment nobody can tell the end of stays reserved, however often it is
/// looked up: a keysend whose answer was lost names no hash to ask for.
#[tokio::test]
async fn a_payment_nobody_can_tell_the_end_of_stays_reserved() {
    let fx = fixture().await;
    let app = fx.grant(None, GrantTerms::new(10_000_000)).await;
    fx.wallet.set(UNKNOWN);
    fx.keysend(&app, OTHER_LN, 200_000).await;
    fx.call("POST", "/api/v1/payments/pay", Some(slow_invoice(1)), Some(&app)).await;
    fx.wallet.outgoing.lock().unwrap().clear();
    fx.wallet.set(SETTLE);
    for _ in 0..2 {
        sweep(&fx).await;
        assert_eq!((day_used(&fx), held(&fx)), (200_000 + 700_000 + FEE, 2));
    }
}

/// Blocks 700 seconds apart, up to a height the test sets.
#[derive(Clone)]
pub(super) struct Blocks(pub(super) Arc<AtomicU64>);

pub(super) const TIP: u64 = 900_000;

#[async_trait]
impl konsensus_core::traits::chain::ChainProvider for Blocks {
    fn trust_level(&self) -> konsensus_core::traits::chain::TrustLevel {
        konsensus_core::traits::chain::TrustLevel::FullValidation
    }
    async fn get_block_height(&self) -> Result<u64, konsensus_core::traits::chain::ChainError> {
        Ok(self.0.load(Ordering::SeqCst))
    }
    async fn get_block_header(
        &self,
        height: u64,
    ) -> Result<konsensus_core::traits::chain::BlockHeader, konsensus_core::traits::chain::ChainError> {
        Ok(konsensus_core::traits::chain::BlockHeader {
            height,
            hash: format!("{height:064x}"),
            timestamp: 1_700_000_000 + (height - TIP) * 700,
            bits: 0,
        })
    }
    async fn estimate_fee(
        &self,
        _: u32,
    ) -> Result<konsensus_core::traits::chain::FeeEstimate, konsensus_core::traits::chain::ChainError> {
        Err(konsensus_core::traits::chain::ChainError::Connection("not here".into()))
    }
    async fn is_tx_confirmed(&self, _: &str, _: u32) -> Result<bool, konsensus_core::traits::chain::ChainError> {
        Err(konsensus_core::traits::chain::ChainError::Connection("not here".into()))
    }
    async fn is_synced(&self) -> bool {
        true
    }
}

/// A second try of a failed invoice whose answer is lost takes room in the box
/// until it can no longer be on its way, and no longer: by itself, when the app
/// asks again, after a stop before the budget learned it, and after the budget
/// was revoked. The app's own budget keeps it as spent, for it may have been.
#[tokio::test]
async fn a_stuck_payment_frees_the_box_when_it_is_over() {
    const HELD: u64 = 700_000 + FEE;
    for how in ["by itself", "asked again", "after a stop", "after the budget was revoked"] {
        let mut fx = fixture().await;
        let blocks = Blocks(Arc::new(AtomicU64::new(TIP)));
        fx.state = Arc::new(AppState { chain: Arc::new(blocks.clone()), ..(*fx.state).clone() });
        let bounds = konsensus_api::spend_budget::SpendBounds::from_sats(None, None, None, Some(2_500)).unwrap();
        super::spend_bounds::restart_with(&mut fx, bounds);
        let mut terms = GrantTerms::new(10_000_000);
        terms.breakers.max_msat_per_10_minutes = 10_000_000;
        let app = fx.grant(None, terms).await;
        let mut request = slow_invoice(1);
        // The first try is the owner's: one budget never pays an invoice twice.
        fx.wallet.set(FAILED);
        let owner = auth_header(&fx.state);
        let owner = owner.trim_start_matches("Bearer ");
        fx.call("POST", "/api/v1/payments/pay", Some(request.clone()), Some(owner)).await;
        request["request_id"] = json!("slow-again");
        fx.wallet.set(UNKNOWN);
        fx.call("POST", "/api/v1/payments/pay", Some(request.clone()), Some(&app)).await;
        // The wallet goes on naming the first failure.
        fx.wallet.set(FAILED);
        assert_eq!(fx.wallet.money(), 2);
        for passed in [0, 2_015] {
            blocks.0.store(TIP + passed, Ordering::SeqCst);
            sweep(&fx).await;
            let said = fx.call("POST", "/api/v1/payments/pay", Some(request.clone()), Some(&app)).await.1;
            assert_eq!(said["status"], "in_flight", "{how}, {passed} blocks: {said}");
            assert_eq!((day_used(&fx), held(&fx)), (HELD, 1), "{how}, {passed} blocks");
            assert_eq!(fx.service.box_room().held_msat, HELD);
        }
        blocks.0.store(TIP + 2_016, Ordering::SeqCst);
        match how {
            "asked again" => {
                let said = fx.call("POST", "/api/v1/payments/pay", Some(request.clone()), Some(&app)).await.1;
                assert_eq!(said["status"], "unknown", "{said}");
            }
            "after a stop" => {
                let before = std::fs::read(fx.service.dir().join("clients.json")).unwrap();
                sweep(&fx).await;
                std::fs::write(fx.service.dir().join("clients.json"), before).unwrap();
                super::spend_bounds::restart_with(&mut fx, bounds);
                assert_eq!((day_used(&fx), held(&fx)), (HELD, 1));
                // The ledger has it by now, so no height is needed.
                blocks.0.store(0, Ordering::SeqCst);
                sweep(&fx).await;
            }
            "after the budget was revoked" => {
                fx.service.revoke_grants(None).unwrap();
                sweep(&fx).await;
            }
            _ => sweep(&fx).await,
        }
        // Found over again, it is let go of once.
        for _ in 0..2 {
            assert_eq!((day_used(&fx), held(&fx)), (0, 0), "{how}");
            assert_eq!(fx.service.box_room().held_msat, 0, "{how}");
            sweep(&fx).await;
        }
        let file = fx.service.reload_from_disk().unwrap();
        let used: u64 = file.grants.iter().filter_map(|g| g.budget.as_ref()).map(|b| b.used_msat).sum();
        assert!(used == HELD || how == "after the budget was revoked", "{how}: {used}");
        // And over a restart the box does not count it anew.
        super::spend_bounds::restart_with(&mut fx, bounds);
        assert_eq!(day_used(&fx), 0, "{how}");
        assert_eq!(fx.wallet.money(), 2, "nothing is sent again");
    }
}

/// Put the pairing store back to what an earlier version wrote: it did not say which
/// record a slow payment was for, and kept no total for the box.
fn as_an_earlier_version_wrote(fx: &mut Fx, mut store: Value, forget_ids: bool) {
    store.as_object_mut().unwrap().remove("box_spend");
    for grant in store["grants"].as_array_mut().unwrap() {
        let budget = grant["budget"].as_object_mut().unwrap();
        budget.remove("operation_links").expect("written since");
        if forget_ids {
            budget.remove("payment_ids").unwrap();
        }
    }
    std::fs::write(fx.service.dir().join("clients.json"), store.to_string()).unwrap();
    let bounds = konsensus_api::spend_budget::SpendBounds::from_sats(None, None, None, Some(2_500)).unwrap();
    super::spend_bounds::restart_with(fx, bounds);
    fx.state = Arc::new(AppState { message_runtime: Default::default(), ..(*fx.state).clone() });
}

fn store(fx: &Fx) -> Value {
    serde_json::from_slice(&std::fs::read(fx.service.dir().join("clients.json")).unwrap()).unwrap()
}

/// Three slow payments an earlier version left reserved without saying what for
/// find their records after the update, and end like any other: when the wallet
/// knows, or at once if the record already does. A box they had locked is free.
#[tokio::test]
async fn slow_payments_of_an_earlier_version_end_after_the_update() {
    for (outcome, cost) in [(FAILED, 0), (SETTLE, 3 * 700_000)] {
        for known in [false, true] {
            let (mut fx, app, requests) = three_slow_payments().await;
            let before = store(&fx);
            if known {
                fx.wallet.set(outcome);
                for request in &requests {
                    fx.call("POST", "/api/v1/payments/pay", Some(request.clone()), Some(&app)).await;
                }
                assert_eq!(held(&fx), 0);
            }
            as_an_earlier_version_wrote(&mut fx, before, false);
            assert_eq!((day_used(&fx), held(&fx)), (3 * (700_000 + FEE), 3));
            if !known {
                sweep(&fx).await;
                assert_eq!((day_used(&fx), held(&fx)), (3 * (700_000 + FEE), 3), "not over yet");
                fx.wallet.set(outcome);
            }
            for _ in 0..2 {
                sweep(&fx).await;
                // The record of one that is paid may not say its fee: then all of it.
                let used = day_used(&fx) - cost;
                assert!(used == 0 || (known && cost > 0 && used <= 3 * FEE), "outcome {outcome}, known {known}: {used}");
                assert_eq!(held(&fx), 0, "outcome {outcome}, known {known}");
            }
            assert_eq!(fx.wallet.money(), 3, "nothing is sent again");
        }
    }
}

/// Of two like payments of an earlier version one failed and one is on its way: just
/// that much stays held, also if only the second was still reserved. If nobody can read
/// the record of the second, the failure of the first frees nothing.
#[tokio::test]
async fn a_failed_payment_does_not_free_a_like_one_that_is_on_its_way() {
    for (both_reserved, damaged) in [(true, false), (false, false), (true, true), (false, true)] {
        let case = format!("both reserved: {both_reserved}, second damaged: {damaged}");
        let sqlite = konsensus_storage::SqliteStorage::in_memory().await.unwrap();
        let pool = sqlite.pool().clone();
        let sealed = konsensus_storage::EncryptedStorage::new(sqlite, &[7; 32]);
        let mut fx = fixture().await;
        fx.state = Arc::new(AppState { storage: Arc::new(sealed), ..(*fx.state).clone() });
        let bounds = konsensus_api::spend_budget::SpendBounds::from_sats(None, None, None, Some(2_500)).unwrap();
        super::spend_bounds::restart_with(&mut fx, bounds);
        let mut terms = GrantTerms::new(10_000_000);
        terms.breakers.max_msat_per_10_minutes = 10_000_000;
        let app = fx.grant(None, terms).await;
        fx.wallet.set(UNKNOWN);
        // Made once: an invoice names the second it was made in.
        let requests = [slow_invoice(1), slow_invoice(2)];
        for request in &requests {
            fx.call("POST", "/api/v1/payments/pay", Some(request.clone()), Some(&app)).await;
        }
        assert_eq!((fx.wallet.money(), held(&fx)), (2, 2), "{case}");
        let both = store(&fx);
        fx.wallet.set(FAILED);
        let told = fx.call("POST", "/api/v1/payments/pay", Some(requests[0].clone()), Some(&app)).await;
        fx.wallet.set(UNKNOWN);
        assert_eq!(held(&fx), 1, "{case}: {told:?}");
        let before = if both_reserved { both } else { store(&fx) };
        if damaged {
            let changed = sqlx::query("UPDATE channel_open_operations SET request = X'00' WHERE operation_id LIKE 'pay:%:slow-2'")
                .execute(&pool).await.unwrap().rows_affected();
            assert_eq!(changed, 1, "{case}");
        }
        as_an_earlier_version_wrote(&mut fx, before, false);
        let left = if both_reserved && damaged { 2 } else { 1 };
        for _ in 0..2 {
            sweep(&fx).await;
            assert_eq!((day_used(&fx), held(&fx)), (left as u64 * (700_000 + FEE), left), "{case}");
        }
        if !damaged {
            fx.wallet.set(SETTLE);
            sweep(&fx).await;
            assert_eq!((day_used(&fx), held(&fx)), (700_000, 0), "{case}");
        }
        assert_eq!(fx.wallet.money(), 2, "{case}: nothing is sent again");
    }
}

/// What no record names, and a keysend whose answer an earlier version lost, take
/// room in the box until they can no longer be on their way. Their budget keeps
/// them as spent. A like payment that failed says nothing about a lost one.
#[tokio::test]
async fn a_payment_no_record_names_frees_the_box_when_it_is_over() {
    for keysend in [false, true] {
        let mut fx = fixture().await;
        let blocks = Blocks(Arc::new(AtomicU64::new(TIP)));
        fx.state = Arc::new(AppState { chain: Arc::new(blocks.clone()), ..(*fx.state).clone() });
        let app = fx.grant(None, GrantTerms::new(10_000_000)).await;
        if keysend {
            fx.wallet.set(FAILED);
            fx.keysend(&app, OTHER_LN, 200_000).await;
            fx.wallet.set(UNKNOWN);
            fx.keysend(&app, OTHER_LN, 200_000).await;
        } else {
            fx.wallet.set(UNKNOWN);
            fx.call("POST", "/api/v1/payments/pay", Some(slow_invoice(1)), Some(&app)).await;
        }
        let holds = day_used(&fx);
        assert_eq!(held(&fx), 1);
        let before = store(&fx);
        as_an_earlier_version_wrote(&mut fx, before, !keysend);
        for passed in [0, 2_015] {
            blocks.0.store(TIP + passed, Ordering::SeqCst);
            sweep(&fx).await;
            assert_eq!((day_used(&fx), held(&fx)), (holds, 1), "keysend {keysend}, {passed} blocks");
        }
        let bounds = konsensus_api::spend_budget::SpendBounds::from_sats(None, None, None, Some(2_500)).unwrap();
        super::spend_bounds::restart_with(&mut fx, bounds);
        blocks.0.store(TIP + 2_016, Ordering::SeqCst);
        for _ in 0..2 {
            sweep(&fx).await;
            assert_eq!((day_used(&fx), held(&fx)), (0, 0), "keysend {keysend}");
        }
        let file = fx.service.reload_from_disk().unwrap();
        let used: u64 = file.grants.iter().filter_map(|g| g.budget.as_ref()).map(|b| b.used_msat).sum();
        assert_eq!(used, holds, "the budget keeps it as spent");
    }
}

/// A box that unfinished payments fill says so: their room does not come back with
/// time, and the app is told how much it is.
#[tokio::test]
async fn a_box_full_of_unfinished_payments_says_so() {
    let (mut fx, app, _) = three_slow_payments().await;
    let bounds = konsensus_api::spend_budget::SpendBounds::from_sats(None, None, None, Some(5_000)).unwrap();
    super::spend_bounds::restart_with(&mut fx, bounds);
    let (status, body) = fx.keysend(&app, OTHER_LN, 500_000).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!((body["reason"].as_str(), body["held_msat"].as_u64()), (Some("box_limit_daily"), Some(3 * (700_000 + FEE))));
    let said = body["error"].as_str().unwrap();
    assert!(said.contains("have not finished hold 2103 sats") && said.contains("not with time"), "{said}");
}
