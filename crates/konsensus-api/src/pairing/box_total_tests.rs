//! One total for the box: every paired app, every kind of spending, counted
//! once, against the `[spend]` bounds.
use super::approved_payment::PaymentState;
use super::*;
use crate::spend_budget::{BoxPeriod, BreakerLimits, CallSpendTerms, OperationReservationLink, SpendBounds};

const HOUR: i64 = 3_600;
const DAY: i64 = 24 * HOUR;
/// The most the box may spend here, msat: in ten minutes, a day and a week.
const TEN: u64 = 300_000;
const DAILY: u64 = 500_000;
const WEEKLY: u64 = 800_000;

fn bounds() -> SpendBounds {
    SpendBounds::from_sats(Some(100), Some(500), Some(800), Some(300)).unwrap()
}

fn peer() -> String {
    "aa".repeat(32)
}

fn full(period: BoxPeriod) -> BudgetRefusal {
    BudgetRefusal::BoxLimit { period, held_msat: 0 }
}

/// A box with a Mac and a phone paired, each with a console budget far above
/// what the box may spend, and no limit of its own in the way.
struct Pair {
    dir: tempfile::TempDir,
    svc: PairingService,
    mac: PairedClient,
    phone: PairedClient,
}

fn open(dir: &Path, bounds: SpendBounds) -> PairingService {
    PairingService::open(dir, "identity".into(), true)
        .unwrap()
        .with_call_continuity(true)
        .with_spend_bounds(bounds)
}

fn signer(n: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[n; 32])
}

fn public(n: u8) -> String {
    hex::encode(signer(n).verifying_key().to_bytes())
}

fn pair(svc: &PairingService, name: &str, n: u8) -> PairedClient {
    svc.create_ticket_remote_pairing(name, &public(n), &[n + 1; 32]).unwrap()
}

impl Pair {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let svc = open(dir.path(), bounds());
        let (mac, phone) = (pair(&svc, "Mac", 10), pair(&svc, "Phone", 20));
        let this = Self { dir, svc, mac, phone };
        this.budget(&this.mac);
        this.budget(&this.phone);
        this
    }

    /// A fresh console budget of 10,000 sats, in place of the last one.
    fn budget(&self, client: &PairedClient) {
        let mut terms = GrantTerms::new(10_000_000);
        terms.breakers = BreakerLimits::legacy();
        terms.allow_liquidity_fees = true;
        let mut inner = self.svc.lock();
        let now = chrono::Utc::now().timestamp();
        let mut grant = SpendGrant {
            op_id: uuid::Uuid::new_v4().to_string(),
            client_id: client.client_id.clone(),
            scopes: vec![Scope::Spend],
            granted_at: now,
            expires_at: now + DAY,
            identity_fingerprint: inner.identity_fingerprint.clone(),
            epoch: client.epoch,
            granted_by: "cli".into(),
            budget: Some(GrantBudget::from_terms(&terms)),
            owner_approval: None,
            ended: None,
        };
        inner.file.replace_grants(&mut grant, false);
        inner.file.grants.push(grant);
        self.svc.persist(&mut inner.file).unwrap();
    }

    fn restart(self, bounds: SpendBounds) -> Self {
        let Self { dir, svc, mac, phone } = self;
        drop(svc);
        let svc = open(dir.path(), bounds);
        Self { dir, svc, mac, phone }
    }

    /// Reserve a payment, as `/payments/pay` and `/payments/keysend` do.
    fn hold(&self, client: &PairedClient, msat: u64) -> Result<Reservation, BudgetRefusal> {
        self.svc.reserve_payment(&client.client_id, client.epoch, charge(msat), vec![])
    }

    /// Reserve a payment and settle it for all of it.
    fn pay(&self, client: &PairedClient, msat: u64) -> Result<(), BudgetRefusal> {
        let reservation = self.hold(client, msat)?;
        self.svc.try_resolve_spend(&reservation, &peer(), msat).unwrap();
        Ok(())
    }

    /// Everything spent so far was `secs` earlier.
    fn age(&self, secs: i64) {
        let mut inner = self.svc.lock_without_cleanup();
        let mut stored = serde_json::to_value(&inner.file.box_spend).unwrap();
        if let Some(recent) = stored.get_mut("recent").and_then(|r| r.as_array_mut()) {
            for one in recent {
                one["at"] = (one["at"].as_i64().unwrap() - secs).into();
            }
        }
        if let Some(spent) = stored.get_mut("spent").and_then(|s| s.as_object_mut()) {
            *spent = std::mem::take(spent)
                .into_iter()
                .map(|(step, msat)| ((step.parse::<i64>().unwrap() - secs).to_string(), msat))
                .collect();
        }
        inner.file.box_spend = serde_json::from_value(stored).unwrap();
        // A start with nothing recent on record would take it from here.
        for budget in inner.file.grants.iter_mut().filter_map(|g| g.budget.as_mut()) {
            budget.breaker_state = Default::default();
        }
        for payment in &mut inner.file.approved_payments {
            payment.approved_at -= secs;
            if let PaymentState::Settled { at, .. } = &mut payment.outcome {
                *at -= secs;
            }
        }
        self.svc.persist(&mut inner.file).unwrap();
    }

    /// The most the box lets `client` start now, found by asking.
    fn room(&self, client: &PairedClient) -> u64 {
        let before = self.svc.lock().file.clone();
        let fits = |msat: u64| {
            let ok = msat == 0 || self.hold(client, msat).is_ok();
            self.svc.lock_without_cleanup().file = before.clone();
            ok
        };
        let (mut low, mut high) = (0, 2 * WEEKLY);
        while low < high {
            let middle = (low + high).div_ceil(2);
            if fits(middle) {
                low = middle;
            } else {
                high = middle - 1;
            }
        }
        let mut inner = self.svc.lock_without_cleanup();
        self.svc.persist(&mut inner.file).unwrap();
        low
    }
}

fn charge(msat: u64) -> Vec<Charge> {
    vec![Charge { recipient: peer(), amount_msat: msat }]
}

fn link(id: &str) -> OperationReservationLink {
    OperationReservationLink { operation_id: id.into(), execution_id: "attempt".into(), readmission: false }
}

/// A Mac and a phone on one box spend from one total, per ten minutes, day
/// and week. No invoice was ever approved here.
#[test]
fn two_apps_share_one_total_in_every_period() {
    let b = Pair::new();
    b.pay(&b.mac, 200_000).unwrap();
    assert_eq!(b.pay(&b.phone, 100_001).unwrap_err(), full(BoxPeriod::TenMinutes));
    b.pay(&b.phone, 100_000).unwrap();
    assert_eq!(b.pay(&b.mac, 1).unwrap_err(), full(BoxPeriod::TenMinutes));
    // Later the same day.
    b.age(HOUR);
    assert_eq!(b.pay(&b.phone, 200_001).unwrap_err(), full(BoxPeriod::Day));
    b.pay(&b.phone, 200_000).unwrap();
    for client in [&b.mac, &b.phone] {
        assert_eq!(b.pay(client, 1).unwrap_err(), full(BoxPeriod::Day));
    }
    // Two days later: 500 of the week's 800 are gone.
    b.age(2 * DAY);
    assert_eq!(b.pay(&b.mac, 300_001).unwrap_err(), full(BoxPeriod::TenMinutes));
    b.pay(&b.mac, 250_000).unwrap();
    b.age(HOUR);
    assert_eq!(b.pay(&b.phone, 50_001).unwrap_err(), full(BoxPeriod::Week));
    b.pay(&b.phone, 50_000).unwrap();
    assert_eq!(b.pay(&b.mac, 1).unwrap_err(), full(BoxPeriod::Week));
    // A week on there is room again.
    b.age(8 * DAY);
    b.pay(&b.mac, TEN).unwrap();
}

/// What costs nothing is never refused by the total.
#[test]
fn a_full_box_still_does_what_is_free() {
    let b = Pair::new();
    b.pay(&b.mac, TEN).unwrap();
    assert_eq!(b.hold(&b.phone, 1).unwrap_err(), full(BoxPeriod::TenMinutes));
    b.svc.reserve_spend(&b.phone.client_id, b.phone.epoch, charge(0)).unwrap();
    b.svc.reserve_spend(&b.phone.client_id, b.phone.epoch, vec![]).unwrap();
}

/// Both apps at the same instant: together never more than the total.
#[test]
fn apps_at_the_same_instant_cannot_pass_the_total() {
    let b = Pair::new();
    let start = std::sync::Barrier::new(8);
    let paid: u64 = std::thread::scope(|scope| {
        let runs: Vec<_> = (0..8)
            .map(|n| {
                let (b, start) = (&b, &start);
                scope.spawn(move || {
                    let client = if n % 2 == 0 { &b.mac } else { &b.phone };
                    start.wait();
                    (0..5).filter(|_| b.pay(client, 40_000).is_ok()).count() as u64 * 40_000
                })
            })
            .collect();
        runs.into_iter().map(|run| run.join().unwrap()).sum()
    });
    assert_eq!(paid, 280_000, "seven of 40 fit in 300");
}

/// What is held counts, for as long as it is held; what is released is given
/// back to the day and the week.
#[test]
fn a_hold_counts_until_it_ends_and_gives_back_what_it_did_not_use() {
    let b = Pair::new();
    let held = b.hold(&b.mac, 250_000).unwrap();
    // Two midnights later it can still leave.
    b.age(2 * DAY);
    assert_eq!(b.room(&b.phone), 250_000);
    let b = b.restart(bounds());
    assert_eq!(b.room(&b.phone), 250_000);
    // It cost 100: that counts from now on, and 150 are free again.
    b.svc.try_resolve_spend(&held, &peer(), 100_000).unwrap();
    assert_eq!(b.room(&b.phone), TEN);
    b.pay(&b.phone, TEN).unwrap();
    b.age(HOUR);
    assert_eq!(b.room(&b.mac), DAILY - 400_000);
    // Refused before anything was sent: the day gets it back.
    let refused = b.hold(&b.mac, 100_000).unwrap();
    assert_eq!(b.room(&b.phone), 0);
    b.svc.try_resolve_spend(&refused, &peer(), 0).unwrap();
    assert_eq!(b.room(&b.phone), DAILY - 400_000);
    // More than was reserved left the wallet: all of it counts.
    let held = b.hold(&b.mac, 50_000).unwrap();
    b.svc.try_resolve_spend(&held, &peer(), 60_000).unwrap();
    assert_eq!(b.room(&b.phone), DAILY - 460_000);
}

/// No way to a fresh limit: a new budget, a revoked one, a pairing removed and
/// made again, a new key, or a restart.
#[test]
fn nothing_an_app_does_gives_the_box_a_fresh_limit() {
    let b = Pair::new();
    b.pay(&b.mac, 200_000).unwrap();
    let _unknown = b.hold(&b.mac, 100_000).unwrap();
    b.age(HOUR);
    let left = DAILY - TEN;
    assert_eq!(b.room(&b.phone), left);

    b.budget(&b.mac);
    assert_eq!(b.room(&b.mac), left, "a new budget");
    b.svc.revoke_grants(Some(&b.mac.client_id)).unwrap();
    assert_eq!(b.room(&b.phone), left, "a revoked budget");
    b.svc.revoke(&b.mac.client_id).unwrap();
    assert_eq!(b.room(&b.phone), left, "a removed pairing");
    // The same key again, then another one.
    for n in [10, 40] {
        let again = pair(&b.svc, "Mac again", n);
        b.budget(&again);
        assert_eq!(b.room(&again), left, "paired again");
    }
    use ed25519_dalek::Signer;
    let (old_id, new) = (client_id_from_pubkey(&public(40)), public(50));
    let proof = signer(40).sign(format!("bitsov-pair-rotate-v1:{old_id}:{new}").as_bytes());
    let rotated = b.svc.rotate_client_key(&old_id, &new, &hex::encode(proof.to_bytes())).unwrap();
    b.budget(&rotated);
    assert_eq!(b.room(&rotated), left, "a new key");
    let b = b.restart(bounds());
    assert_eq!(b.room(&b.phone), left, "a restart");
}

/// Lowered bounds bind at the next start, for what was spent before too;
/// raised ones give back only what they allow.
#[test]
fn the_bounds_in_effect_hold_for_the_whole_box() {
    let b = Pair::new();
    b.pay(&b.mac, 200_000).unwrap();
    b.age(HOUR);
    let b = b.restart(SpendBounds::from_sats(Some(100), Some(250), Some(300), Some(240)).unwrap());
    assert_eq!(b.room(&b.phone), 50_000);
    let b = b.restart(SpendBounds::from_sats(Some(100), Some(150), Some(300), Some(240)).unwrap());
    assert_eq!(b.room(&b.phone), 0, "already past the new day");
    let b = b.restart(bounds());
    assert_eq!(b.room(&b.phone), DAILY - 200_000);
}

/// A clock that went ahead and came back, or was set back, gives no new day.
#[test]
fn a_moved_clock_gives_no_new_day() {
    let b = Pair::new();
    let now = chrono::Utc::now().timestamp();
    b.pay(&b.mac, 290_000).unwrap();
    b.age(HOUR);
    // Two hours ahead and back again, then two hours back.
    for moved in [now + 2 * HOUR, now, now - 2 * HOUR] {
        b.svc.reserve_spend_with_clock(&b.mac.client_id, b.mac.epoch, charge(5_000), || moved).unwrap();
    }
    b.age(HOUR);
    assert_eq!(b.room(&b.phone), DAILY - 290_000 - 15_000);
}

/// A store from before the box kept its own record: what its budgets have
/// used, and what is held, counts from the first start on.
#[test]
fn an_older_store_brings_what_its_budgets_used() {
    let b = Pair::new();
    b.pay(&b.mac, 100_000).unwrap();
    let _held = b.hold(&b.phone, 50_000).unwrap();
    let path = b.svc.file_path.clone();
    let mut store: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(store["version"], 9, "no new version for this");
    store.as_object_mut().unwrap().remove("box_spend").unwrap();
    std::fs::write(&path, store.to_string()).unwrap();
    let b = b.restart(bounds());
    assert_eq!(b.room(&b.mac), TEN - 150_000);
    b.age(HOUR);
    assert_eq!(b.room(&b.mac), TEN);
    b.pay(&b.mac, 200_000).unwrap();
    b.age(HOUR);
    assert_eq!(b.room(&b.phone), DAILY - 350_000);
}

/// An app's own limit is named first: the box is named only where it alone is
/// in the way, and then nothing about the app changes.
#[test]
fn an_apps_own_limit_is_named_before_the_boxs() {
    let b = Pair::new();
    b.pay(&b.phone, 250_000).unwrap();
    let own = |msat: u64| {
        let mut inner = b.svc.lock();
        let grant = inner.file.grants.iter_mut().find(|g| g.client_id == b.mac.client_id).unwrap();
        grant.budget.as_mut().unwrap().budget_msat = msat;
        grant.budget.clone()
    };
    own(40_000);
    assert_eq!(b.hold(&b.mac, 60_000).unwrap_err(), BudgetRefusal::Total { remaining_msat: 40_000 });
    let before = own(60_000);
    assert_eq!(b.hold(&b.mac, 60_000).unwrap_err(), full(BoxPeriod::TenMinutes));
    assert_eq!(own(60_000), before, "a refusal changes nothing");
}

/// Every way an app can spend: refused a msat above what the box has left,
/// and otherwise counted for exactly what it may cost.
#[test]
fn every_kind_of_spending_draws_on_the_one_total() {
    type Spend = fn(&Pair, u64) -> Result<(), BudgetRefusal>;
    let kinds: [(&str, Spend); 7] = [
        ("message", |b, msat| b.svc.reserve_spend(&b.mac.client_id, b.mac.epoch, charge(msat)).map(drop)),
        ("invoice or keysend", |b, msat| b.hold(&b.mac, msat).map(drop)),
        ("channel fee", |b, msat| b.svc.reserve_liquidity_fee(&b.mac.client_id, b.mac.epoch, charge(msat)).map(drop)),
        ("first contact", |b, msat| {
            let op = b.svc.grant_view_for(&b.mac.client_id).unwrap().op_id;
            b.svc.grant_first_contact(&b.mac.client_id, &op, &peer(), 6_000, None).unwrap();
            let approval = b.svc.take_first_contact(&b.mac.client_id, b.mac.epoch, &peer()).unwrap();
            b.svc.reserve_first_contact(approval, Some(msat)).map(drop)
        }),
        ("call", |b, msat| {
            let terms = CallSpendTerms::new(&peer(), "call", msat, 0, 1).unwrap();
            b.svc.reserve_call_spend(&b.mac.client_id, b.mac.epoch, terms, 1_000_000).map(drop)
        }),
        ("call and its offer", |b, msat| {
            let terms = CallSpendTerms::new(&peer(), "call", 1_000, 0, 1).unwrap();
            let offer = charge(msat - 1_000);
            b.svc
                .reserve_call_with_offer(&b.mac.client_id, b.mac.epoch, terms, 1_000_000, offer, Some(msat), link("offer"))
                .map(drop)
        }),
        ("sponsor gift", |b, msat| {
            b.svc.reserve_spend_linked(&b.mac.client_id, b.mac.epoch, charge(msat), |_| Ok(())).map(drop)
        }),
    ];
    for (kind, spend) in kinds {
        for (period, limit) in [(BoxPeriod::TenMinutes, TEN), (BoxPeriod::Day, DAILY), (BoxPeriod::Week, WEEKLY)] {
            let b = Pair::new();
            // The phone leaves 5,000 msat of the period.
            let mut left = limit - 5_000;
            while left > 0 {
                let part = left.min(TEN);
                b.pay(&b.phone, part).unwrap();
                left -= part;
                b.age(match period {
                    BoxPeriod::TenMinutes => 0,
                    BoxPeriod::Day => HOUR,
                    BoxPeriod::Week => 2 * DAY,
                });
            }
            let before = b.svc.lock().file.box_spend.clone();
            assert_eq!(spend(&b, 5_001), Err(full(period)), "{kind}");
            assert_eq!(b.svc.lock().file.box_spend, before, "{kind}: a refusal counts nothing");
            spend(&b, 5_000).unwrap_or_else(|e| panic!("{kind}: {e:?}"));
            // Held, it says so where that is what the room waits for.
            let held_msat = if period == BoxPeriod::TenMinutes { 0 } else { b.svc.box_room().held_msat };
            assert_eq!(held_msat > 0, period != BoxPeriod::TenMinutes, "{kind}");
            let refusal = b.hold(&b.phone, 1).unwrap_err();
            assert_eq!(refusal, BudgetRefusal::BoxLimit { period, held_msat }, "{kind}: counted in full");
        }
    }
}

/// More minutes for a running call draw on the total. What its blocks then
/// cost comes out of the hold, and does not count again.
#[test]
fn a_renewed_call_draws_on_the_total_once() {
    let b = Pair::new();
    let terms = CallSpendTerms::new(&peer(), "call", 10_000, 0, 10).unwrap();
    let hold = b.svc.reserve_call_spend(&b.mac.client_id, b.mac.epoch, terms, 1_000_000).unwrap();
    assert_eq!(b.room(&b.phone), TEN - 100_000);
    b.pay(&b.phone, 150_000).unwrap();
    let renew = |from, add| {
        b.svc.renew_call_spend(&b.mac.client_id, b.mac.epoch, &peer(), "call", from, add, 1_000_000, 1_000_000)
    };
    assert_eq!(renew(10, 6).unwrap_err(), CallRenewRefusal::Budget(full(BoxPeriod::TenMinutes)));
    renew(10, 5).unwrap();
    assert_eq!(b.room(&b.phone), 0);
    b.age(HOUR);
    assert_eq!(b.room(&b.phone), DAILY - TEN);
    // The box is full now. The call goes on: its minutes are paid from its hold.
    b.pay(&b.phone, DAILY - TEN).unwrap();
    for seq in 0..3 {
        let block = b
            .svc
            .draw_call_spend(&b.mac.client_id, b.mac.epoch, &peer(), "call", seq, 10_000, 0, link(&format!("{seq}")))
            .unwrap();
        b.svc.try_resolve_spend(&block, &peer(), 10_000).unwrap();
        assert_eq!(b.room(&b.phone), 0);
    }
    b.age(HOUR);
    // 30 of 150 were used: the rest is given back when the call ends.
    b.svc.close_call_spend(&hold).unwrap();
    assert_eq!(b.room(&b.phone), 120_000);
}

/// A call's minute nobody can tell the end of, long over: the box lets go of it as of
/// any other payment, while the call runs and after it ended.
#[test]
fn a_calls_lost_minute_leaves_the_total_when_it_is_over() {
    for ended in [false, true] {
        let b = Pair::new();
        let terms = CallSpendTerms::new(&peer(), "call", 10_000, 0, 10).unwrap();
        let hold = b.svc.reserve_call_spend(&b.mac.client_id, b.mac.epoch, terms, 1_000_000).unwrap();
        let block = b
            .svc
            .draw_call_spend(&b.mac.client_id, b.mac.epoch, &peer(), "call", 0, 10_000, 0, link("0"))
            .unwrap();
        if ended {
            b.svc.close_call_spend(&hold).unwrap();
        }
        b.age(HOUR);
        b.svc.resolve_spend_long_over(&block).unwrap();
        assert_eq!(b.svc.box_room().daily_remaining_msat, if ended { DAILY } else { DAILY - 90_000 }, "ended {ended}");
    }
}

/// A call that goes on in its app's next budget counts once.
#[test]
fn a_call_carried_to_the_next_budget_counts_once() {
    let b = Pair::new();
    let terms = CallSpendTerms::new(&peer(), "call", 10_000, 0, 20).unwrap();
    b.svc.reserve_call_spend(&b.mac.client_id, b.mac.epoch, terms, 1_000_000).unwrap();
    let block = b
        .svc
        .draw_call_spend(&b.mac.client_id, b.mac.epoch, &peer(), "call", 0, 10_000, 0, link("0"))
        .unwrap();
    b.svc.try_resolve_spend(&block, &peer(), 10_000).unwrap();
    b.age(HOUR);
    {
        let mut inner = b.svc.lock();
        let mut next = inner.file.grants.iter().find(|g| g.client_id == b.mac.client_id).unwrap().clone();
        next.op_id = "next".into();
        next.budget = Some(GrantBudget::from_terms(&GrantTerms::new(10_000_000)));
        inner.file.replace_grants(&mut next, true);
        inner.file.grants.push(next);
        b.svc.persist(&mut inner.file).unwrap();
        assert_eq!(inner.file.grants.iter().filter(|g| g.client_id == b.mac.client_id).count(), 1);
    }
    assert_eq!(b.room(&b.phone), TEN);
    b.pay(&b.phone, 250_000).unwrap();
    b.age(HOUR);
    assert_eq!(b.room(&b.phone), DAILY - 200_000 - 250_000);
}

/// A message that turns out dearer and needs admission again: both the extra
/// price and the admission count, in the ten minutes too, also when admission
/// costs nothing.
#[test]
fn a_repriced_message_and_its_admission_draw_on_the_total() {
    for (admission, spare, fits) in [(3_000, 4_999, false), (3_000, 5_000, true), (0, 1_999, false), (0, 2_000, true)] {
        let b = Pair::new();
        for grant in &mut b.svc.lock().file.grants {
            grant.budget.as_mut().unwrap().per_recipient_msat.insert(peer(), 1_000_000);
        }
        let message = b.svc.reserve_spend(&b.mac.client_id, b.mac.epoch, charge(1_000)).unwrap();
        b.pay(&b.phone, TEN - 1_000 - spare).unwrap();
        let before = b.svc.lock().file.clone();
        // The message now costs 3,000 instead of 1,000.
        let again =
            b.svc.reserve_quoted_readmission(&message, &peer(), 3_000, admission, 0, None, ReadmissionBasis::Send);
        if fits {
            again.unwrap();
            assert_eq!(b.hold(&b.phone, 1).unwrap_err(), full(BoxPeriod::TenMinutes));
        } else {
            assert_eq!(again.unwrap_err(), full(BoxPeriod::TenMinutes));
            assert_eq!(b.svc.lock().file, before, "nothing is kept");
        }
    }
}

/// A payment that cost more than was reserved: the difference counts in every
/// period, once, also when writing it down fails at first. Nothing is ever
/// taken off the ten minutes.
#[test]
fn a_payment_dearer_than_reserved_counts_in_every_period() {
    let b = Pair::new();
    let left = |b: &Pair| {
        let room = b.svc.box_room();
        (TEN - room.ten_minutes_remaining_msat, DAILY - room.daily_remaining_msat, WEEKLY - room.weekly_remaining_msat)
    };
    let payment = b.hold(&b.mac, 50_000).unwrap();
    PERSIST_FAULT.with(|fault| fault.set(Some(PersistFault::BeforeWrite)));
    b.svc.try_resolve_spend(&payment, &peer(), 80_000).unwrap_err();
    assert_eq!(left(&b), (50_000, 50_000, 50_000), "not written, not counted");
    for _ in 0..2 {
        b.svc.try_resolve_spend(&payment, &peer(), 80_000).unwrap();
        assert_eq!(left(&b), (80_000, 80_000, 80_000));
    }
    // A cheaper one gives back to the day and the week only.
    let payment = b.hold(&b.phone, 20_000).unwrap();
    b.svc.try_resolve_spend(&payment, &peer(), 5_000).unwrap();
    assert_eq!(left(&b), (100_000, 85_000, 85_000));
    // A call's minute dearer than its share of the hold.
    let terms = CallSpendTerms::new(&peer(), "call", 10_000, 0, 5).unwrap();
    let hold = b.svc.reserve_call_spend(&b.mac.client_id, b.mac.epoch, terms, 1_000_000).unwrap();
    let block = b
        .svc
        .draw_call_spend(&b.mac.client_id, b.mac.epoch, &peer(), "call", 0, 10_000, 0, link("0"))
        .unwrap();
    b.svc.try_resolve_spend(&block, &peer(), 25_000).unwrap();
    assert_eq!(left(&b), (165_000, 150_000, 150_000));
    b.svc.close_call_spend(&hold).unwrap();
    let b = b.restart(bounds());
    assert_eq!(left(&b), (165_000, 110_000, 110_000));
}
