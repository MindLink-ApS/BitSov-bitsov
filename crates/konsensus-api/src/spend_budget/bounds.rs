//! Node-wide spend bounds the owner may raise in the node config (`[spend]`).
//!
//! Unset, every bound is this version's fixed number and nothing changes. Set,
//! each is held under a hard maximum the node will not go above, whatever the
//! config says: these are the limits of a small mainnet beta, not a dial.
use super::BreakerLimits;
use serde::Serialize;

/// `GET /api/v1/status` advertises this when `GET /api/v1/pair/grant` carries
/// `spend_bounds`: the bounds in effect on this box.
pub const SPEND_BOUNDS_CAPABILITY: &str = "spend_bounds_v1";

/// `GET /api/v1/status` advertises this when the bounds hold for the whole box,
/// over all its paired apps, and `GET /api/v1/pair/grant` carries `box_room`:
/// what is left of them.
pub const BOX_TOTAL_CAPABILITY: &str = "box_spend_total_v1";

/// What the box may still spend, over all its paired apps, as a paired client
/// reads it beside what it has left of its own. The lowest of them all is what
/// it can spend now. Same for every client; the owner's own key is outside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BoxRoom {
    /// Left of the most that may be started in any ten minutes, msat.
    pub ten_minutes_remaining_msat: u64,
    /// Left of the most that may leave in any 24 hours, msat.
    pub daily_remaining_msat: u64,
    /// Left of the most that may leave in any seven days, msat.
    pub weekly_remaining_msat: u64,
    /// Held by payments and calls that are not finished, msat: already taken off
    /// the day and the week above, and free again once it is known that it was
    /// not spent.
    pub held_msat: u64,
}

/// The spend bounds in effect, as `GET /api/v1/pair/grant` reports them to a
/// paired client: effective values only, the same for every client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SpendBoundsView {
    /// Most one payment may cost all-in in a weekly budget, msat.
    pub per_payment_max_msat: u64,
    /// Most a weekly budget may spend in any rolling 24 hours, msat.
    pub daily_max_msat: u64,
    /// Most a weekly budget may spend in its 7 days, msat.
    pub weekly_max_msat: u64,
    /// Most the breaker lets out in any rolling 10 minutes under an approval
    /// an owner device gives, msat.
    pub max_msat_per_10_minutes: u64,
}

/// Highest per-payment bound a weekly budget may carry: 6,010 sats, a
/// 6,000-sat payment plus its 10-sat routing allowance.
pub const HARD_MAX_PER_PAYMENT_MSAT: u64 = 6_010_000;
/// Highest daily cap a weekly budget may carry: 25,000 sats.
pub const HARD_MAX_DAILY_MSAT: u64 = 25_000_000;
/// Highest weekly total a weekly budget may carry: 25,000 sats.
pub const HARD_MAX_WEEKLY_MSAT: u64 = 25_000_000;
/// Highest amount the breaker lets out in any rolling 10 minutes: 12,100
/// sats, two payments at the per-payment maximum.
pub const HARD_MAX_BREAKER_MSAT_PER_10_MINUTES: u64 = 12_100_000;

/// Default per-payment bound of a weekly budget: 2,500 sats, the default
/// daily cap.
const DEFAULT_PER_PAYMENT_MSAT: u64 = crate::pairing::allowance::WEEKLY_MAX_DAILY_MSAT;
/// Default daily cap bound of a weekly budget: 2,500 sats.
const DEFAULT_DAILY_MSAT: u64 = crate::pairing::allowance::WEEKLY_MAX_DAILY_MSAT;
/// Default weekly total bound: 17,500 sats, the default daily cap times the
/// longest weekly budget.
const DEFAULT_WEEKLY_MSAT: u64 =
    DEFAULT_DAILY_MSAT * crate::pairing::allowance::WEEKLY_MAX_DAYS as u64;

/// The part of an approved weekly budget the bounds in effect let through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpendLimit {
    /// Most all its windows may spend in any rolling 24 hours, msat.
    pub daily_msat: u64,
    /// Most one payment (or one call in all) may cost, msat.
    pub per_payment_msat: u64,
    /// Most it may spend in all, msat, if it has a weekly total.
    pub weekly_msat: Option<u64>,
}

/// The bounds this node enforces on what an owner device may approve and on
/// the breaker of the spend windows it approves.
///
/// Each key stands alone: one left unset keeps its default and never grows
/// with another key. Every reader clamps to the hard maximum, so no caller
/// can see a number above it whatever was stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpendBounds {
    /// Highest per-payment cap of a weekly budget, msat.
    per_payment_msat: u64,
    /// Highest daily cap of a weekly budget, msat.
    daily_msat: u64,
    /// Highest weekly total, msat.
    weekly_msat: u64,
    /// Breaker amount per rolling 10 minutes for device-approved spending.
    breaker_msat_per_10_minutes: u64,
}

impl Default for SpendBounds {
    fn default() -> Self {
        Self {
            per_payment_msat: DEFAULT_PER_PAYMENT_MSAT,
            daily_msat: DEFAULT_DAILY_MSAT,
            weekly_msat: DEFAULT_WEEKLY_MSAT,
            breaker_msat_per_10_minutes: BreakerLimits::default().max_msat_per_10_minutes,
        }
    }
}

fn sats_to_msat(name: &str, sats: u64, hard_max_msat: u64) -> Result<u64, String> {
    let max_sats = hard_max_msat / 1_000;
    match sats.checked_mul(1_000) {
        Some(msat) if sats > 0 && msat <= hard_max_msat => Ok(msat),
        _ => Err(format!(
            "spend.{name} must be between 1 and {max_sats} sats, not {sats}"
        )),
    }
}

impl SpendBounds {
    /// Bounds from the config's sats values; `None` keeps that key's default
    /// (per payment 2,500, daily 2,500, weekly 17,500, breaker 1,000).
    /// Refuses zero and anything above a hard maximum, then checks the
    /// values in effect: per payment ≤ daily ≤ weekly.
    pub fn from_sats(
        per_payment_sats: Option<u64>,
        daily_sats: Option<u64>,
        weekly_sats: Option<u64>,
        breaker_sats_per_10_minutes: Option<u64>,
    ) -> Result<Self, String> {
        let mut bounds = Self::default();
        if let Some(sats) = per_payment_sats {
            bounds.per_payment_msat =
                sats_to_msat("max_per_payment_sats", sats, HARD_MAX_PER_PAYMENT_MSAT)?;
        }
        if let Some(sats) = daily_sats {
            bounds.daily_msat = sats_to_msat("max_daily_sats", sats, HARD_MAX_DAILY_MSAT)?;
        }
        if let Some(sats) = weekly_sats {
            bounds.weekly_msat = sats_to_msat("max_weekly_sats", sats, HARD_MAX_WEEKLY_MSAT)?;
        }
        if let Some(sats) = breaker_sats_per_10_minutes {
            bounds.breaker_msat_per_10_minutes = sats_to_msat(
                "breaker_sats_per_10_minutes",
                sats,
                HARD_MAX_BREAKER_MSAT_PER_10_MINUTES,
            )?;
        }
        let (per_payment, daily, weekly) =
            (bounds.per_payment(), bounds.daily_msat(), bounds.weekly());
        if per_payment > daily {
            return Err(format!(
                "spend.max_per_payment_sats ({} sats) is above spend.max_daily_sats ({} sats; \
                 2,500 when unset): set both",
                per_payment / 1_000,
                daily / 1_000
            ));
        }
        // A raised per-payment bound the breaker could never let through
        // would approve payments only to stop them. The defaults (2,500 per
        // payment against 1,000 per 10 minutes) predate this rule and stay.
        let breaker = bounds.breakers().max_msat_per_10_minutes;
        if per_payment > DEFAULT_PER_PAYMENT_MSAT && breaker < per_payment {
            return Err(format!(
                "spend.breaker_sats_per_10_minutes ({} sats; 1,000 when unset) is below \
                 spend.max_per_payment_sats ({} sats): raise the breaker to at least the \
                 per-payment bound",
                breaker / 1_000,
                per_payment / 1_000
            ));
        }
        if daily > weekly {
            return Err(format!(
                "spend.max_daily_sats ({} sats) is above spend.max_weekly_sats ({} sats; \
                 17,500 when unset): set both",
                daily / 1_000,
                weekly / 1_000
            ));
        }
        Ok(bounds)
    }

    /// Whether any bound is above its default. A bound set below its default
    /// only narrows what an approval may spend and is not a raise.
    pub fn raised(&self) -> bool {
        let default = Self::default();
        self.per_payment_msat > default.per_payment_msat
            || self.daily_msat > default.daily_msat
            || self.weekly_msat > default.weekly_msat
            || self.breaker_msat_per_10_minutes > default.breaker_msat_per_10_minutes
    }

    /// The per-payment bound, clamped to its hard maximum.
    fn per_payment(&self) -> u64 {
        self.per_payment_msat.min(HARD_MAX_PER_PAYMENT_MSAT)
    }

    /// The weekly bound, clamped to its hard maximum.
    fn weekly(&self) -> u64 {
        self.weekly_msat.min(HARD_MAX_WEEKLY_MSAT)
    }

    /// Highest daily cap of a weekly budget, msat.
    pub fn daily_msat(&self) -> u64 {
        self.daily_msat.min(HARD_MAX_DAILY_MSAT)
    }

    /// Highest per-payment cap of a weekly budget whose daily cap is `daily`.
    pub fn per_payment_msat(&self, daily: u64) -> u64 {
        self.per_payment().min(daily)
    }

    /// Highest weekly total of a budget with `daily` over `days`.
    pub fn weekly_msat(&self, daily: u64, days: u32) -> u64 {
        self.weekly().min(daily.saturating_mul(u64::from(days)))
    }

    /// The highest bounds any `[spend]` section can set. A stored approval is
    /// checked against these for what it says; the bounds in effect decide
    /// what it may still spend (see [`Self::limit`]).
    pub fn hard_maximums() -> Self {
        Self {
            per_payment_msat: HARD_MAX_PER_PAYMENT_MSAT,
            daily_msat: HARD_MAX_DAILY_MSAT,
            weekly_msat: HARD_MAX_WEEKLY_MSAT,
            breaker_msat_per_10_minutes: HARD_MAX_BREAKER_MSAT_PER_10_MINUTES,
        }
    }

    /// What an approved weekly budget of `daily` a day, `per_payment` a
    /// payment and `weekly` in all over `days` may spend under these bounds:
    /// each the lower of the approval and the bound, never more than approved.
    pub fn limit(
        &self,
        daily: u64,
        per_payment: u64,
        weekly: Option<u64>,
        days: u32,
    ) -> SpendLimit {
        let daily = daily.min(self.daily_msat());
        SpendLimit {
            daily_msat: daily,
            per_payment_msat: per_payment.min(self.per_payment_msat(daily)),
            weekly_msat: weekly.map(|weekly| weekly.min(self.weekly_msat(daily, days))),
        }
    }

    /// Whether the ten-minute breaker is below the per-payment maximum in
    /// effect, so a payment of that size is approved and then always stopped.
    pub fn breaker_below_per_payment(&self) -> bool {
        self.breakers().max_msat_per_10_minutes < self.per_payment_msat(self.daily_msat())
    }

    /// The bounds in effect, for a paired client to read.
    pub fn view(&self) -> SpendBoundsView {
        let daily = self.daily_msat();
        SpendBoundsView {
            per_payment_max_msat: self.per_payment_msat(daily),
            daily_max_msat: daily,
            weekly_max_msat: self.weekly_msat(daily, crate::pairing::allowance::WEEKLY_MAX_DAYS),
            max_msat_per_10_minutes: self.breakers().max_msat_per_10_minutes,
        }
    }

    /// Breakers for the spend windows and grants an owner device approves:
    /// the defaults, with the configured amount per 10 minutes. Count limits
    /// never change.
    pub fn breakers(&self) -> BreakerLimits {
        BreakerLimits {
            max_msat_per_10_minutes: self
                .breaker_msat_per_10_minutes
                .min(HARD_MAX_BREAKER_MSAT_PER_10_MINUTES),
            ..BreakerLimits::default()
        }
    }

    /// The most any stored breaker may allow and still verify: the default,
    /// or the configured amount where that is higher. Count limits are the
    /// defaults.
    fn ceiling(&self) -> BreakerLimits {
        let defaults = BreakerLimits::default();
        BreakerLimits {
            max_msat_per_10_minutes: defaults
                .max_msat_per_10_minutes
                .max(self.breakers().max_msat_per_10_minutes),
            ..defaults
        }
    }

    /// Whether stored breakers verify: every limit is positive and at or
    /// below what this node allows now. A breaker stored under an earlier,
    /// lower raise stays valid; one above what the config now allows (the
    /// section removed or lowered past it) does not verify until it is
    /// tightened, which every start does ([`Self::tightened`]).
    pub fn breakers_allowed(&self, breakers: &BreakerLimits) -> bool {
        let c = self.ceiling();
        breakers.valid()
            && breakers.max_payments_per_minute <= c.max_payments_per_minute
            && breakers.max_payments_per_hour <= c.max_payments_per_hour
            && breakers.max_consecutive_failures <= c.max_consecutive_failures
            && breakers.max_msat_per_10_minutes <= c.max_msat_per_10_minutes
    }

    /// A stored breaker tightened to the configured one where the config is
    /// stricter, also one stored above what the config allows now (the
    /// result is then within it); `None` when nothing changes or a limit is
    /// zero. Never lifts a limit.
    pub fn tightened(&self, breakers: &BreakerLimits) -> Option<BreakerLimits> {
        if !breakers.valid() {
            return None;
        }
        let now = self.breakers();
        let tight = BreakerLimits {
            max_payments_per_minute: breakers
                .max_payments_per_minute
                .min(now.max_payments_per_minute),
            max_payments_per_hour: breakers
                .max_payments_per_hour
                .min(now.max_payments_per_hour),
            max_consecutive_failures: breakers
                .max_consecutive_failures
                .min(now.max_consecutive_failures),
            max_msat_per_10_minutes: breakers
                .max_msat_per_10_minutes
                .min(now.max_msat_per_10_minutes),
        };
        (tight != *breakers).then_some(tight)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Charge, GrantBudget, GrantTerms};
    use super::*;

    fn beta() -> SpendBounds {
        SpendBounds::from_sats(Some(6_010), Some(25_000), Some(25_000), Some(12_100)).unwrap()
    }

    #[test]
    fn default_bounds_are_unchanged() {
        let unset = SpendBounds::from_sats(None, None, None, None).unwrap();
        assert_eq!(unset, SpendBounds::default());
        assert!(!unset.raised());
        assert_eq!(unset.daily_msat(), 2_500_000);
        assert_eq!(unset.per_payment_msat(2_500_000), 2_500_000);
        assert_eq!(unset.weekly_msat(2_500_000, 7), 17_500_000);
        // Read against a larger daily cap, the defaults still hold.
        assert_eq!(unset.per_payment_msat(u64::MAX), 2_500_000);
        assert_eq!(unset.weekly_msat(u64::MAX, 7), 17_500_000);
        assert_eq!(unset.breakers(), BreakerLimits::default());
        assert_eq!(BreakerLimits::default().max_msat_per_10_minutes, 1_000_000);
        assert!(unset.breakers_allowed(&BreakerLimits::default()));
        assert!(!unset.breakers_allowed(&beta().breakers()));
    }

    #[test]
    fn beta_bounds_hold_the_owners_numbers() {
        let b = beta();
        assert!(b.raised());
        assert_eq!(b.per_payment_msat(b.daily_msat()), 6_010_000);
        assert_eq!(b.weekly_msat(b.daily_msat(), 7), 25_000_000);
        let breakers = b.breakers();
        assert_eq!(breakers.max_msat_per_10_minutes, 12_100_000);
        // Count limits never change.
        let defaults = BreakerLimits::default();
        assert_eq!(
            breakers.max_payments_per_minute,
            defaults.max_payments_per_minute
        );
        assert_eq!(
            breakers.max_payments_per_hour,
            defaults.max_payments_per_hour
        );
        assert_eq!(
            breakers.max_consecutive_failures,
            defaults.max_consecutive_failures
        );
        assert!(b.breakers_allowed(&defaults) && b.breakers_allowed(&breakers));
    }

    #[test]
    fn values_above_the_hard_maximums_are_refused() {
        for (case, result) in [
            (
                "per payment 6,011",
                SpendBounds::from_sats(Some(6_011), Some(25_000), None, None),
            ),
            (
                "daily 25,001",
                SpendBounds::from_sats(None, Some(25_001), None, None),
            ),
            (
                "weekly 25,001",
                SpendBounds::from_sats(None, None, Some(25_001), None),
            ),
            (
                "breaker 12,101",
                SpendBounds::from_sats(None, None, None, Some(12_101)),
            ),
            (
                "zero breaker",
                SpendBounds::from_sats(None, None, None, Some(0)),
            ),
            (
                "zero daily",
                SpendBounds::from_sats(None, Some(0), None, None),
            ),
            (
                "overflow",
                SpendBounds::from_sats(None, None, Some(u64::MAX), None),
            ),
            (
                "per payment above daily",
                SpendBounds::from_sats(Some(6_010), None, None, None),
            ),
            (
                "per payment above weekly",
                SpendBounds::from_sats(Some(6_010), Some(25_000), Some(6_000), None),
            ),
        ] {
            let error = result.expect_err(case);
            assert!(error.starts_with("spend."), "{case}: {error}");
        }
        assert!(SpendBounds::from_sats(None, None, None, Some(12_100)).is_ok());
    }

    /// Every subset of the four keys, each unset or at its minimum, default,
    /// maximum or maximum + 1: what loads stays inside every hard maximum,
    /// keeps per payment ≤ daily ≤ weekly, and an unset key keeps its default.
    #[test]
    fn every_subset_of_keys_stays_within_the_hard_maximums() {
        // (default, hard maximum) in sats: per payment, daily, weekly, breaker.
        const KEYS: [(u64, u64); 4] = [
            (2_500, 6_010),
            (2_500, 25_000),
            (17_500, 25_000),
            (1_000, 12_100),
        ];
        let mut loaded = 0;
        for case in 0..5u32.pow(4) {
            let values: Vec<Option<u64>> = (0..4)
                .map(|i| {
                    let (default, max) = KEYS[i];
                    match case / 5u32.pow(i as u32) % 5 {
                        0 => None,
                        1 => Some(1),
                        2 => Some(default),
                        3 => Some(max),
                        _ => Some(max + 1),
                    }
                })
                .collect();
            let result = SpendBounds::from_sats(values[0], values[1], values[2], values[3]);
            let over = values
                .iter()
                .zip(KEYS)
                .any(|(v, (_, max))| *v == Some(max + 1));
            let Ok(b) = result else {
                continue;
            };
            assert!(!over, "{values:?} is above a hard maximum but loaded");
            loaded += 1;
            // The bounds themselves: read against an unlimited request.
            let effective = [
                b.per_payment_msat(u64::MAX),
                b.daily_msat(),
                b.weekly_msat(u64::MAX, 7),
                b.breakers().max_msat_per_10_minutes,
            ];
            for (i, (default, max)) in KEYS.iter().enumerate() {
                assert!(
                    effective[i] <= max * 1_000,
                    "{values:?}: key {i} reads {}",
                    effective[i]
                );
                if values[i].is_none() {
                    assert_eq!(
                        effective[i],
                        default * 1_000,
                        "{values:?}: unset key {i} moved"
                    );
                }
            }
            if effective[0] > 2_500_000 {
                assert!(
                    effective[3] >= effective[0],
                    "{values:?}: breaker below a raised per payment"
                );
            }
            assert!(
                effective[0] <= effective[1] && effective[1] <= effective[2],
                "{values:?}: per payment {} daily {} weekly {}",
                effective[0],
                effective[1],
                effective[2]
            );
        }
        assert!(loaded > 1, "only {loaded} configs loaded");
    }

    /// A raised per-payment bound needs a breaker at least as large; the
    /// defaults, and a per-payment bound not above them, are untouched.
    #[test]
    fn a_raised_per_payment_bound_needs_a_breaker_that_lets_it_through() {
        let error =
            SpendBounds::from_sats(Some(6_000), Some(25_000), Some(25_000), None).unwrap_err();
        assert!(
            error.contains("spend.breaker_sats_per_10_minutes")
                && error.contains("spend.max_per_payment_sats"),
            "{error}"
        );
        assert!(
            SpendBounds::from_sats(Some(6_000), Some(25_000), Some(25_000), Some(5_999)).is_err()
        );
        assert!(
            SpendBounds::from_sats(Some(6_000), Some(25_000), Some(25_000), Some(6_000)).is_ok()
        );
        assert!(SpendBounds::from_sats(Some(2_500), None, None, None).is_ok());
        assert!(SpendBounds::from_sats(Some(2_000), None, None, Some(500)).is_ok());
        assert!(SpendBounds::from_sats(None, None, None, None).is_ok());
    }

    /// Whatever is stored, every reader stays under the hard maximums.
    #[test]
    fn reading_bounds_clamps_to_the_hard_maximums() {
        let stored = SpendBounds {
            per_payment_msat: u64::MAX,
            daily_msat: u64::MAX,
            weekly_msat: u64::MAX,
            breaker_msat_per_10_minutes: u64::MAX,
        };
        assert_eq!(stored.daily_msat(), HARD_MAX_DAILY_MSAT);
        assert_eq!(stored.per_payment_msat(u64::MAX), HARD_MAX_PER_PAYMENT_MSAT);
        assert_eq!(stored.weekly_msat(u64::MAX, 7), HARD_MAX_WEEKLY_MSAT);
        assert_eq!(
            stored.breakers().max_msat_per_10_minutes,
            HARD_MAX_BREAKER_MSAT_PER_10_MINUTES
        );
    }

    fn pay(msat: u64) -> [Charge; 1] {
        [Charge {
            recipient: "aa".into(),
            amount_msat: msat,
        }]
    }

    fn budget(breakers: BreakerLimits) -> GrantBudget {
        let mut terms = GrantTerms::new(25_000_000).per_call(6_010_000);
        terms.breakers = breakers;
        GrantBudget::from_terms(&terms)
    }

    /// Three 5,000-sat payments (5,010 all-in) in one hour: two inside one
    /// 10-minute window and a third later.
    #[test]
    fn three_5000_payments_in_an_hour_pass_the_beta_breaker_only() {
        let mut beta_budget = budget(beta().breakers());
        for at in [0, 300, 1_200] {
            beta_budget
                .reserve_at(&pay(5_010_000), at)
                .unwrap_or_else(|e| panic!("at {at}: {e:?}"));
        }
        let mut default_budget = budget(BreakerLimits::default());
        assert_eq!(
            default_budget
                .reserve_at(&pay(5_010_000), 0)
                .unwrap_err()
                .reason(),
            "velocity_limit"
        );
        // A third inside the same 10 minutes is still too fast under beta.
        let mut burst = budget(beta().breakers());
        burst.reserve_at(&pay(5_010_000), 0).unwrap();
        burst.reserve_at(&pay(5_010_000), 60).unwrap();
        assert_eq!(
            burst.reserve_at(&pay(5_010_000), 120).unwrap_err().reason(),
            "velocity_limit"
        );
    }

    /// What a stored weekly budget may spend is the lower of the approval and
    /// the bounds, per payment, day and week; never more than approved.
    #[test]
    fn a_limit_is_the_lower_of_the_approval_and_the_bounds() {
        let lowered = SpendBounds::from_sats(Some(2_000), None, Some(5_000), None).unwrap();
        assert_eq!(
            lowered.limit(25_000_000, 6_000_000, Some(25_000_000), 7),
            SpendLimit {
                daily_msat: 2_500_000,
                per_payment_msat: 2_000_000,
                weekly_msat: Some(5_000_000)
            }
        );
        // Below the bounds the approval's own numbers stay.
        assert_eq!(
            beta().limit(1_000_000, 300_000, Some(3_000_000), 3),
            SpendLimit {
                daily_msat: 1_000_000,
                per_payment_msat: 300_000,
                weekly_msat: Some(3_000_000)
            }
        );
        // A lowered day lowers the week it can reach over its days.
        assert_eq!(
            lowered
                .limit(25_000_000, 6_000_000, Some(25_000_000), 1)
                .weekly_msat,
            Some(2_500_000)
        );
        assert_eq!(
            beta().limit(25_000_000, 6_000_000, None, 7).weekly_msat,
            None
        );
    }

    /// A stored breaker above what is allowed now is tightened into it, not
    /// left to void the approval; a zero limit is never "tightened".
    #[test]
    fn a_breaker_above_the_ceiling_is_tightened_into_it() {
        let lowered = SpendBounds::default();
        let tight = lowered.tightened(&beta().breakers()).expect("tightened");
        assert_eq!(tight.max_msat_per_10_minutes, 1_000_000);
        assert!(lowered.breakers_allowed(&tight));
        let zero = BreakerLimits {
            max_msat_per_10_minutes: 0,
            ..BreakerLimits::default()
        };
        assert_eq!(lowered.tightened(&zero), None);
    }

    /// The start warns when the breaker is below the per-payment maximum.
    #[test]
    fn a_breaker_below_the_per_payment_maximum_is_flagged() {
        assert!(SpendBounds::default().breaker_below_per_payment());
        assert!(SpendBounds::from_sats(Some(2_000), None, None, Some(500))
            .unwrap()
            .breaker_below_per_payment());
        assert!(!beta().breaker_below_per_payment());
        assert!(
            !SpendBounds::from_sats(Some(2_000), None, None, Some(2_000))
                .unwrap()
                .breaker_below_per_payment()
        );
    }
}
