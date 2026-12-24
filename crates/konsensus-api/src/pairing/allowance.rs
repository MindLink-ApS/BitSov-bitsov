//! Standing allowance: owner-set terms, attached to one pairing, inside which
//! the node opens that pairing's spend windows by itself.
//!
//! A spend grant is a short window (at most 24 h) the owner approves one at a
//! time. A standing allowance is the owner's approval of a *series* of such
//! windows, bounded by:
//!
//! - a daily cap, counted over any rolling 24 hours, never per window or per
//!   calendar day, so back-to-back windows cannot add up to more than the cap;
//! - a per-call cap;
//! - an end date (`until`), after which no new window opens;
//! - circuit breakers, which carry over from one window to the next.
//!
//! Only an owner channel writes an allowance, never a client request body.
//! There are two such channels:
//!
//! - `konsensus pair-ticket --allow` on an owner-run node: the terms are bound
//!   node-side to that one ticket and copied onto the pairing it creates. This
//!   sits behind `[pairing] standing_allowance_v1`, off by default. With it off,
//!   such an allowance is never written, never opens a window, and a window
//!   opened earlier authorizes nothing.
//! - a **weekly budget** a different enrolled owner device approved with its
//!   biometric key (`weekly_budget` in owner approval v1). It lasts at most
//!   [`WEEKLY_MAX_DAYS`] days, adds a total over its whole life (`weekly_msat`)
//!   to the daily cap, and its windows are messaging-only. It is honoured
//!   only while device approvals are on, its signed receipt verifies and the
//!   approving key is still enrolled; revoking that key ends it.
//!
//! The allowance records who set it and a receipt.
//!
//! # The rolling ledger
//!
//! Every window the allowance opens is recorded with the most it could spend:
//! its whole budget while it can still spend, and what it actually used
//! (settled, reserved or of unknown outcome) once it has ended. An ended
//! window keeps counting until 24 hours after the last moment it could have
//! spent, plus the longest call, because a call admitted before the end may
//! still pay its minutes. A new window opens only if its budget fits what is
//! left. Counting this way is conservative: it may hold back sats that were
//! not spent, never let more than the cap be spent in any 24 hours.
//!
//! The ledger is stored with the pairing, so a restart cannot reset it. A
//! clock moving backward only keeps entries counting longer. Entries are
//! merged, never dropped, so a clock that jumps forward and comes back still
//! counts them. Every evaluation records the time it saw, refusals included,
//! and `until` is compared against the highest such time, so a clock moving
//! backward cannot reopen an allowance that ended.
//!
//! Lowering the cap applies from the moment it is written: spending already
//! recorded stays counted against the new, lower cap, and is never undone.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::spend_budget::{
    BreakerLimits, BreakerState, DeviceBreakerReset, GrantBudget, GrantTerms, MAX_GRANT_BUDGET_MSAT,
    MAX_SPEND_GRANT_TTL_SECS, MIN_SPEND_GRANT_TTL_SECS, SpendBounds, SpendLimit,
};

/// Advertised on `/api/v1/status` while `[pairing] standing_allowance_v1` is on.
pub const STANDING_ALLOWANCE_CAPABILITY: &str = "standing_allowance_v1";

/// `granted_by` on a spend window the node opened from an allowance.
pub const ALLOWANCE_GRANTED_BY: &str = "allowance";

/// `set_by` of an allowance written by `konsensus pair-ticket --allow`.
pub const SET_BY_CLI: &str = "cli";

/// Daily cap when the owner names none: 2,500 sats.
pub const DEFAULT_DAILY_SATS: u64 = 2_500;
/// Per-call cap when the owner names none: 700 sats.
pub const DEFAULT_PER_CALL_SATS: u64 = 700;
/// Lifetime when the owner names none: 30 days.
pub const DEFAULT_DAYS: u32 = 30;
/// Longest allowance the node accepts.
pub const MAX_DAYS: u32 = 365;
/// Longest a pairing ticket carrying an allowance may stay usable. The link is
/// a bearer secret, and with an allowance attached it is worth up to the daily
/// cap, so it must be used soon.
pub const MAX_TICKET_TTL_SECS: u64 = 3600;

/// The window over which the daily cap is counted.
pub const ROLLING_SECS: i64 = 24 * 3600;

/// How long after its window ends a call admitted inside it may still pay:
/// the longest call, plus a minute.
pub const CALL_TAIL_SECS: i64 = 240 * 60 + 60;

/// Most counting windows per pairing. Windows stop counting after at most
/// two days, and ended ones are then merged into one entry. Reaching this
/// means windows are being opened far faster than any app needs, and the
/// node stops opening more until older ones stop counting.
pub const MAX_LEDGER_WINDOWS: usize = 512;

/// `op_id` of the entry that merges ended windows (never a grant's id).
const AGGREGATE_WINDOW: &str = "earlier-windows";

/// Domain of a device-approved budget's seal.
const WEEKLY_SEAL_DOMAIN: &str = "device-weekly-budget";

/// Longest weekly budget an owner device may approve, and its default.
pub const WEEKLY_MAX_DAYS: u32 = 7;
/// Highest daily cap an owner device may approve inside a weekly budget by
/// default: 2,500 sats, the owner's daily ceiling. `[spend] max_daily_sats`
/// may raise it (see `SpendBounds`). The console sets its own terms.
pub const WEEKLY_MAX_DAILY_MSAT: u64 = DEFAULT_DAILY_SATS * 1_000;

/// File, next to the pairing link, that binds owner terms to one ticket.
const TICKET_ALLOWANCE_FILE: &str = "remote-access-allowance";

/// The numbers the owner approves.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AllowanceTerms {
    /// Most all windows together may spend in any rolling 24 hours, msat.
    pub daily_msat: u64,
    /// Most one call may reserve in all (hold, closing signal and offers) in
    /// a window the allowance opens, msat.
    pub per_call_max_msat: u64,
    /// Unix seconds after which no new window opens.
    pub until: i64,
    /// Breakers for every window the allowance opens.
    #[serde(default)]
    pub breakers: BreakerLimits,
}

impl AllowanceTerms {
    /// Terms in sats and days, from `now`. Refuses what the node cannot
    /// enforce as written.
    pub fn from_sats(daily_sats: u64, per_call_sats: u64, days: u32, now: i64) -> Result<Self, String> {
        if !(1..=MAX_DAYS).contains(&days) {
            return Err(format!("an allowance lasts between 1 and {MAX_DAYS} days"));
        }
        let daily_msat = daily_sats
            .checked_mul(1000)
            .ok_or_else(|| "the daily cap is too large".to_string())?;
        let per_call_max_msat = per_call_sats
            .checked_mul(1000)
            .ok_or_else(|| "the per-call cap is too large".to_string())?;
        let terms = Self {
            daily_msat,
            per_call_max_msat,
            until: now.saturating_add(i64::from(days) * 86_400),
            breakers: BreakerLimits::default(),
        };
        terms.validate(now)?;
        Ok(terms)
    }

    /// The owner-approved defaults: 2,500 sats a day, 700 sats a call, 30 days.
    pub fn owner_defaults(now: i64) -> Self {
        Self::from_sats(DEFAULT_DAILY_SATS, DEFAULT_PER_CALL_SATS, DEFAULT_DAYS, now)
            .expect("default allowance terms are valid")
    }

    /// Every bound, checked.
    pub fn validate(&self, now: i64) -> Result<(), String> {
        if self.daily_msat == 0 || self.daily_msat > MAX_GRANT_BUDGET_MSAT {
            return Err(format!(
                "the daily cap must be between 1 msat and {MAX_GRANT_BUDGET_MSAT} msat"
            ));
        }
        if self.per_call_max_msat == 0 || self.per_call_max_msat > self.daily_msat {
            return Err("the per-call cap must be between 1 msat and the daily cap".into());
        }
        if self.until <= now || self.until > now.saturating_add(i64::from(MAX_DAYS) * 86_400) {
            return Err(format!("an allowance ends between now and {MAX_DAYS} days from now"));
        }
        if !self.breakers.valid() {
            return Err("all circuit breaker limits must be greater than zero".into());
        }
        Ok(())
    }
}

/// One window the allowance opened, as the rolling ledger counts it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AllowanceWindow {
    /// The spend grant's operation id.
    pub op_id: String,
    /// Unix seconds when it opened.
    pub opened_at: i64,
    /// Most it can still have spent: the whole budget while it can spend,
    /// what it used once it has ended.
    pub committed_msat: u64,
    /// Unix seconds when it stopped being able to open new spending; absent
    /// while it still can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<i64>,
    /// Opened under the current weekly approval, so it counts against the
    /// weekly total. Bound at opening, never by the clock; new terms clear it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub weekly: bool,
}

impl AllowanceWindow {
    /// Whether this window still counts against the daily cap at `now`.
    pub fn counts(&self, now: i64) -> bool {
        match self.ended_at {
            None => true,
            Some(end) => now < end.saturating_add(CALL_TAIL_SECS).saturating_add(ROLLING_SECS),
        }
    }
}

/// Breaker history carried from one window to the next, so a new window
/// never starts from a clean slate the owner did not approve.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CarriedBreakers {
    #[serde(default)]
    pub(crate) state: BreakerState,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) device_resets: Vec<DeviceBreakerReset>,
    #[serde(default)]
    pub(crate) reset_generation: u64,
}

impl CarriedBreakers {
    fn from_budget(budget: &GrantBudget) -> Self {
        Self {
            state: budget.breaker_state.clone(),
            device_resets: budget.device_breaker_resets.clone(),
            reset_generation: budget.breaker_reset_generation,
        }
    }

    fn apply_to(&self, budget: &mut GrantBudget) {
        budget.breaker_state = self.state.clone();
        budget.device_breaker_resets = self.device_resets.clone();
        budget.breaker_reset_generation = self.reset_generation;
    }
}

/// An owner-set allowance on one pairing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StandingAllowance {
    pub terms: AllowanceTerms,
    /// Which owner channel wrote it (see [`SET_BY_CLI`]).
    pub set_by: String,
    /// Evidence of that channel, where it has one: for a pairing ticket, the
    /// ticket's hash. Never the ticket itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<String>,
    /// Unix seconds when it was written.
    pub set_at: i64,
    /// The pairing epoch it was written against; a bump removes it.
    pub epoch: u64,
    /// The node identity it was written against.
    pub identity_fingerprint: String,
    /// The rolling ledger.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows: Vec<AllowanceWindow>,
    /// Highest wall-clock time the allowance has seen, unix seconds.
    #[serde(default)]
    pub observed_at: i64,
    /// Breaker history of the last window that ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carried_breakers: Option<CarriedBreakers>,
    /// Offers reserved for each call (`peer:call_id`) in this allowance's
    /// windows, msat, so the per-call cap bounds the whole call. Dropped
    /// once no window holds that call any more.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub call_offers_msat: std::collections::BTreeMap<String, u64>,
    /// Payment identities of each payment still in flight in this
    /// allowance's windows, by reservation id, so the next window refuses
    /// paying them again. Dropped once the payment settles.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub payment_ids_in_flight: std::collections::BTreeMap<String, Vec<String>>,
    /// Every payment identity paid from this allowance's windows, settled
    /// or not, with the window that paid it, so no later window pays the
    /// same one again. Kept while that window is still recorded in the
    /// ledger (until a day after it can last have spent, plus the longest
    /// call).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub consumed_payment_ids: std::collections::BTreeMap<String, String>,
    /// Weekly budget: most all windows opened since `set_at` may spend
    /// together, msat. Absent on allowances without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weekly_msat: Option<u64>,
    /// Signed evidence of the owner device approval that set a weekly
    /// budget. Absent on allowances set at the console.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_approval: Option<super::approval::ApprovalReceipt>,
    /// Seal over a device-approved budget's whole record and the windows it
    /// opened (see [`super::state_seal`]). Absent on console allowances.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<String>,
}

/// Why an allowance did not open a window. The request then takes the usual
/// owner path, unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoWindow {
    /// The node does not run with the switch on.
    Off,
    /// The pairing has no allowance.
    None,
    /// The allowance was written by a channel this start does not honour, or
    /// for another epoch or identity.
    Provenance,
    /// Its end date has passed.
    Ended,
    /// The request is outside the allowance's terms.
    OutsideTerms(&'static str),
    /// The rolling 24-hour cap has no room for this budget.
    OverDailyCap { remaining_msat: u64 },
    /// The weekly budget has no room left for this budget.
    OverWeeklyCap { remaining_msat: u64 },
    /// A live window the owner wrote governs this pairing; the allowance
    /// does not replace it.
    OwnerWindow,
}

impl StandingAllowance {
    /// A fresh allowance written by `set_by` at `now`.
    pub fn new(
        terms: AllowanceTerms,
        set_by: &str,
        receipt: Option<String>,
        epoch: u64,
        identity_fingerprint: &str,
        now: i64,
    ) -> Self {
        Self {
            terms,
            set_by: set_by.to_string(),
            receipt,
            set_at: now,
            epoch,
            identity_fingerprint: identity_fingerprint.to_string(),
            windows: Vec::new(),
            observed_at: now,
            carried_breakers: None,
            call_offers_msat: Default::default(),
            payment_ids_in_flight: Default::default(),
            consumed_payment_ids: Default::default(),
            weekly_msat: None,
            owner_approval: None,
            seal: None,
        }
    }

    /// New terms from the owner on a pairing that already has an allowance.
    /// The ledger and breaker history stay: a lower cap applies from now and
    /// counts what was already spent, and nothing restarts from zero.
    pub fn replace_terms(&mut self, next: StandingAllowance) {
        let windows = std::mem::take(&mut self.windows);
        let carried = self.carried_breakers.take();
        let offers = std::mem::take(&mut self.call_offers_msat);
        let in_flight = std::mem::take(&mut self.payment_ids_in_flight);
        let consumed = std::mem::take(&mut self.consumed_payment_ids);
        let observed = self.observed_at;
        *self = next;
        // Windows of earlier terms keep counting against the daily cap; they
        // never count against the new approval's weekly total.
        self.windows = windows
            .into_iter()
            .map(|w| AllowanceWindow { weekly: false, ..w })
            .collect();
        self.carried_breakers = carried;
        self.call_offers_msat = offers;
        self.payment_ids_in_flight = in_flight;
        self.consumed_payment_ids = consumed;
        self.observed_at = self.observed_at.max(observed);
    }

    /// The time `until` is compared against: never earlier than a time the
    /// allowance has already seen.
    pub fn effective_now(&self, now: i64) -> i64 {
        now.max(self.observed_at)
    }

    /// Whether the allowance can still open windows at `now`.
    pub fn is_live(&self, now: i64) -> bool {
        self.effective_now(now) < self.terms.until
    }

    /// What all counted windows may have spent, msat.
    pub fn committed_msat(&self, now: i64) -> u64 {
        self.windows
            .iter()
            .filter(|w| w.counts(now))
            .fold(0u64, |sum, w| sum.saturating_add(w.committed_msat))
    }

    /// Room left under the daily cap at `now`, msat.
    pub fn remaining_msat(&self, now: i64) -> u64 {
        self.terms.daily_msat.saturating_sub(self.committed_msat(now))
    }

    /// The numbers as approved, before any bound.
    fn approved_limit(&self) -> SpendLimit {
        SpendLimit {
            daily_msat: self.terms.daily_msat,
            per_payment_msat: self.terms.per_call_max_msat,
            weekly_msat: self.weekly_msat,
        }
    }

    /// What this allowance may spend under `bounds`. A weekly budget an owner
    /// device approved is held to the lower of its own numbers and the bounds
    /// in effect, so lowering the `[spend]` section reaches it at once; it is
    /// never raised and never voided. A console allowance keeps its own terms.
    pub fn limit(&self, bounds: &SpendBounds) -> SpendLimit {
        if self.owner_approval.is_none() {
            return self.approved_limit();
        }
        let days = u32::try_from((self.terms.until - self.set_at) / 86_400)
            .unwrap_or(WEEKLY_MAX_DAYS)
            .clamp(1, WEEKLY_MAX_DAYS);
        bounds.limit(
            self.terms.daily_msat,
            self.terms.per_call_max_msat,
            self.weekly_msat,
            days,
        )
    }

    /// What the windows counted in the rolling day have committed, with the
    /// windows named in `counted` counting those amounts instead.
    fn daily_committed(&self, counted: &std::collections::BTreeMap<String, u64>, now: i64) -> u64 {
        self.windows
            .iter()
            .filter(|w| w.counts(now))
            .fold(0u64, |sum, w| {
                sum.saturating_add(counted.get(&w.op_id).copied().unwrap_or(w.committed_msat))
            })
    }

    /// What the windows of the weekly budget have committed, with the windows
    /// named in `counted` counting those amounts instead.
    fn weekly_committed(&self, counted: &std::collections::BTreeMap<String, u64>) -> u64 {
        self.windows
            .iter()
            .filter(|w| self.in_week(w))
            .fold(0u64, |sum, w| {
                sum.saturating_add(counted.get(&w.op_id).copied().unwrap_or(w.committed_msat))
            })
    }

    /// Room an open window `op_id` that has used `used_msat` still has under
    /// `limit`: the daily and weekly totals counted with what the window has
    /// actually used, not the budget it opened with.
    pub(super) fn window_room(
        &self,
        op_id: &str,
        used_msat: u64,
        limit: &SpendLimit,
        now: i64,
    ) -> u64 {
        let counted: std::collections::BTreeMap<String, u64> =
            [(op_id.to_string(), used_msat)].into_iter().collect();
        let daily = limit
            .daily_msat
            .saturating_sub(self.daily_committed(&counted, now));
        match limit.weekly_msat {
            Some(weekly) => daily.min(weekly.saturating_sub(self.weekly_committed(&counted))),
            None => daily,
        }
    }

    /// Whether `window` was opened under the current weekly approval, and so
    /// counts against its total. Recorded when it opened, so a clock moved
    /// backward or forward cannot take a window out of the week.
    fn in_week(&self, window: &AllowanceWindow) -> bool {
        self.weekly_msat.is_some() && window.weekly
    }

    /// Room left in the weekly budget if the windows named in `counted`
    /// counted those amounts instead of what they record; `None` without a
    /// weekly budget. Every window opened since the budget was set counts,
    /// ended or not: it is a total, not a rolling cap.
    pub fn weekly_room(&self, counted: &std::collections::BTreeMap<String, u64>) -> Option<u64> {
        self.weekly_room_within(counted, self.weekly_msat)
    }

    /// [`Self::weekly_room`] under a weekly total of `weekly`.
    pub fn weekly_room_within(
        &self,
        counted: &std::collections::BTreeMap<String, u64>,
        weekly: Option<u64>,
    ) -> Option<u64> {
        let weekly = weekly?;
        self.weekly_msat?;
        Some(weekly.saturating_sub(self.weekly_committed(counted)))
    }

    /// Whether the ledger stands behind `grant` as a window of this weekly
    /// budget: exactly one recorded window of that id, opened under the
    /// current approval, that still counts at least the grant's budget if it
    /// is open, and every window opened under the approval together within
    /// the weekly total. Checked at every use of the window, not only when it
    /// opens, so a ledger that does not add up refuses spend.
    pub(super) fn admits_weekly_window(&self, grant: &super::SpendGrant) -> bool {
        let (Some(weekly), Some(budget)) = (self.weekly_msat, grant.budget.as_ref()) else {
            return false;
        };
        let mut rows = self.windows.iter().filter(|w| w.op_id == grant.op_id);
        let (Some(row), None) = (rows.next(), rows.next()) else {
            return false;
        };
        if !self.in_week(row)
            || self.epoch != grant.epoch
            || (row.ended_at.is_none() && row.committed_msat < budget.budget_msat)
        {
            return false;
        }
        self.windows
            .iter()
            .filter(|w| self.in_week(w))
            .try_fold(0u64, |sum, w| sum.checked_add(w.committed_msat))
            .is_some_and(|total| total <= weekly)
    }

    /// Record that the allowance has seen `now`; returns whether that moved
    /// its clock forward. Every evaluation records it, refusals included, so
    /// a clock set back later cannot reopen what an earlier time closed.
    pub fn observe(&mut self, now: i64) -> bool {
        let before = self.observed_at;
        self.observed_at = self.observed_at.max(now);
        self.observed_at != before
    }

    /// Keep the ledger small without forgetting anything. Ended windows that
    /// do not count at `now` are merged into one entry: the sum of what they
    /// used, ending at the latest of their ends. A clock that jumped forward
    /// and comes back finds that entry counting whenever any of them would,
    /// so no spending is ever dropped on the word of the clock.
    pub fn forget_old_windows(&mut self, now: i64) {
        // A weekly budget counts every window opened under it, so those stay
        // on their own until new terms replace it.
        let (old, mut kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.windows)
            .into_iter()
            .partition(|w| w.ended_at.is_some() && !w.counts(now) && !w.weekly);
        if let Some(first) = old.first() {
            let merged = old.iter().skip(1).fold(first.clone(), |acc, w| AllowanceWindow {
                op_id: AGGREGATE_WINDOW.to_string(),
                opened_at: acc.opened_at.min(w.opened_at),
                committed_msat: acc.committed_msat.saturating_add(w.committed_msat),
                ended_at: acc.ended_at.max(w.ended_at),
                weekly: false,
            });
            kept.insert(0, AllowanceWindow { weekly: false, ..merged });
        }
        self.windows = kept;
    }

    /// Every check of a proposal except room under the daily cap, at `now`
    /// (recorded as seen). Returns the window length to grant.
    pub fn admit_terms(&mut self, terms: &GrantTerms, now: i64) -> Result<i64, NoWindow> {
        let limit = self.approved_limit();
        self.admit_terms_within(terms, now, &limit)
    }

    /// [`Self::admit_terms`] against `limit`, what the bounds in effect let
    /// the allowance spend.
    pub fn admit_terms_within(
        &mut self,
        terms: &GrantTerms,
        now: i64,
        limit: &SpendLimit,
    ) -> Result<i64, NoWindow> {
        self.observe(now);
        let effective = self.effective_now(now);
        if effective >= self.terms.until {
            return Err(NoWindow::Ended);
        }
        if terms.allow_liquidity_fees {
            return Err(NoWindow::OutsideTerms("liquidity fees need the owner"));
        }
        if terms.per_call_max_msat > limit.per_payment_msat {
            return Err(NoWindow::OutsideTerms("per-call amount above the allowance"));
        }
        if terms.budget_msat > limit.daily_msat {
            return Err(NoWindow::OutsideTerms("budget above the daily cap"));
        }
        let ttl = terms.ttl_secs.min(self.terms.until - effective);
        if !(MIN_SPEND_GRANT_TTL_SECS..=MAX_SPEND_GRANT_TTL_SECS).contains(&ttl) {
            return Err(NoWindow::Ended);
        }
        let live_windows = self.windows.iter().filter(|w| w.counts(now)).count();
        if live_windows >= MAX_LEDGER_WINDOWS {
            return Err(NoWindow::OutsideTerms("too many windows in the last day"));
        }
        if self.weekly_msat.is_some()
            && self.windows.iter().filter(|w| self.in_week(w)).count() >= MAX_LEDGER_WINDOWS
        {
            return Err(NoWindow::OutsideTerms("too many windows this week"));
        }
        Ok(ttl)
    }

    /// Room left under the daily cap at `now` if the windows named in
    /// `counted` counted those amounts instead of what they record.
    pub fn room(&self, counted: &std::collections::BTreeMap<String, u64>, now: i64) -> u64 {
        self.room_within(counted, now, self.terms.daily_msat)
    }

    /// [`Self::room`] under a daily cap of `daily`.
    pub fn room_within(
        &self,
        counted: &std::collections::BTreeMap<String, u64>,
        now: i64,
        daily: u64,
    ) -> u64 {
        daily.saturating_sub(self.daily_committed(counted, now))
    }

    /// Record a donor of a published renewal: its window ends (if still
    /// open) and counts `counted`, what stayed with it.
    fn settle_donor(&mut self, donor: &Donor, counted: Option<u64>) {
        let Some(counted) = counted else {
            return;
        };
        let Some(window) = self.windows.iter_mut().find(|w| w.op_id == donor.op_id) else {
            return;
        };
        if window.ended_at.is_none() {
            window.ended_at = Some(donor.ended_at);
            self.carried_breakers = Some(CarriedBreakers::from_budget(&donor.budget));
        }
        window.committed_msat = counted;
    }

    /// Record that the open window `op_id` has ended at `ended_at` having
    /// used `used_msat`, if `budget` is known; with no budget (the grant was
    /// revoked or replaced elsewhere) the whole window stays counted.
    pub(crate) fn end_window(&mut self, op_id: &str, ended_at: i64, budget: Option<&GrantBudget>) {
        let Some(window) = self
            .windows
            .iter_mut()
            .find(|w| w.op_id == op_id && w.ended_at.is_none())
        else {
            return;
        };
        window.ended_at = Some(ended_at);
        if let Some(budget) = budget {
            window.committed_msat = window.committed_msat.min(budget.used_msat);
            self.carried_breakers = Some(CarriedBreakers::from_budget(budget));
        }
    }

    /// A fresh meter for a new window: the proposal's numbers with the
    /// allowance's breakers and the breaker history carried forward.
    pub(crate) fn window_budget(&self, terms: &GrantTerms, previous: Option<&GrantBudget>) -> GrantBudget {
        let mut terms = terms.clone();
        terms.breakers = self.terms.breakers.clone();
        let mut budget = GrantBudget::from_terms(&terms);
        match previous {
            Some(previous) => CarriedBreakers::from_budget(previous).apply_to(&mut budget),
            None => {
                if let Some(carried) = &self.carried_breakers {
                    carried.apply_to(&mut budget);
                }
            }
        }
        budget
    }

    /// Record a window that just opened.
    pub(crate) fn open_window(&mut self, op_id: &str, budget_msat: u64, now: i64) {
        self.observed_at = self.observed_at.max(now);
        self.windows.push(AllowanceWindow {
            op_id: op_id.to_string(),
            opened_at: now,
            committed_msat: budget_msat,
            ended_at: None,
            weekly: self.weekly_msat.is_some(),
        });
    }
}

/// What the owner and the app may read about an allowance. Terms and
/// provenance only, never the receipt.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AllowanceView {
    pub daily_msat: u64,
    pub per_call_max_msat: u64,
    pub until: i64,
    pub set_by: String,
    pub set_at: i64,
    pub remaining_msat: u64,
    /// The weekly budget, if one is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weekly_msat: Option<u64>,
    /// Room left in the weekly budget, if one is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weekly_remaining_msat: Option<u64>,
}

impl AllowanceView {
    /// The allowance as it applies under `limit` (see [`StandingAllowance::limit`]).
    pub(crate) fn of(allowance: &StandingAllowance, now: i64, limit: &SpendLimit) -> Self {
        Self {
            daily_msat: limit.daily_msat,
            per_call_max_msat: limit.per_payment_msat,
            until: allowance.terms.until,
            set_by: allowance.set_by.clone(),
            set_at: allowance.set_at,
            remaining_msat: allowance.room_within(&Default::default(), now, limit.daily_msat),
            weekly_msat: limit.weekly_msat,
            weekly_remaining_msat: allowance
                .weekly_room_within(&Default::default(), limit.weekly_msat),
        }
    }
}

/// Owner terms bound to one pairing ticket, kept in a protected file next to
/// the ticket and never in the link itself.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct TicketAllowance {
    /// Hash of the ticket code these terms belong to.
    ticket_hash: String,
    terms: AllowanceTerms,
}

/// Hash that binds terms to one ticket code.
pub fn ticket_hash(code: &str) -> String {
    blake3::hash(code.as_bytes()).to_hex().to_string()
}

/// Bind `terms` to the ticket whose code is `code`. Owner CLI only; written
/// before the ticket itself, so a node never sees the ticket without them.
pub fn write_ticket_allowance(
    pairing_dir: &Path,
    code: &str,
    terms: &AllowanceTerms,
) -> std::io::Result<()> {
    let staged = stage_ticket_allowance(pairing_dir, code, terms)?;
    commit_ticket_allowance(pairing_dir, &staged)
}

/// Write terms bound to `code` to a staged file next to the published ones,
/// without replacing the published terms. Publish it with
/// [`commit_ticket_allowance`], or delete it.
pub fn stage_ticket_allowance(
    pairing_dir: &Path,
    code: &str,
    terms: &AllowanceTerms,
) -> std::io::Result<std::path::PathBuf> {
    let record = TicketAllowance {
        ticket_hash: ticket_hash(code),
        terms: terms.clone(),
    };
    let bytes = serde_json::to_vec(&record).map_err(std::io::Error::other)?;
    let temporary = pairing_dir.join(format!(".remote-access-allowance-{}.tmp", uuid::Uuid::new_v4()));
    if let Err(error) = super::write_protected(&temporary, &bytes) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(temporary)
}

/// Replace the published terms with staged ones in one rename. On failure
/// the published terms are unchanged and the staged file is removed.
pub fn commit_ticket_allowance(pairing_dir: &Path, staged: &Path) -> std::io::Result<()> {
    let result = std::fs::rename(staged, pairing_dir.join(TICKET_ALLOWANCE_FILE))
        .and_then(|()| super::fsync_dir_strict(pairing_dir));
    let _ = std::fs::remove_file(staged);
    result
}

/// Where the terms bound to the published ticket live.
pub fn ticket_allowance_path(pairing_dir: &Path) -> std::path::PathBuf {
    pairing_dir.join(TICKET_ALLOWANCE_FILE)
}

/// Put back exactly the terms that were published before (`None`: none were).
pub fn restore_ticket_allowance(pairing_dir: &Path, previous: Option<&[u8]>) -> std::io::Result<()> {
    let Some(bytes) = previous else {
        return remove_ticket_allowance(pairing_dir);
    };
    let temporary = pairing_dir.join(format!(".remote-access-allowance-{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| {
        super::write_protected(&temporary, bytes)?;
        std::fs::rename(&temporary, pairing_dir.join(TICKET_ALLOWANCE_FILE))?;
        super::fsync_dir_strict(pairing_dir)
    })();
    let _ = std::fs::remove_file(temporary);
    result
}

/// Remove any terms bound to a ticket.
pub fn remove_ticket_allowance(pairing_dir: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(pairing_dir.join(TICKET_ALLOWANCE_FILE)) {
        Ok(()) => super::fsync_dir_strict(pairing_dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// The terms bound to exactly this ticket code, if any. Terms bound to
/// another code, an unreadable file or invalid terms all read as none.
pub fn read_ticket_allowance(pairing_dir: &Path, code: &str, now: i64) -> Option<AllowanceTerms> {
    let path = pairing_dir.join(TICKET_ALLOWANCE_FILE);
    let metadata = std::fs::symlink_metadata(&path).ok()?;
    if !metadata.is_file() || metadata.len() > 4096 {
        return None;
    }
    let record: TicketAllowance = serde_json::from_slice(&std::fs::read(&path).ok()?).ok()?;
    let expected = ticket_hash(code);
    let matches: bool = record.ticket_hash.len() == expected.len()
        && record
            .ticket_hash
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;
    (matches && record.terms.validate(now).is_ok()).then_some(record.terms)
}

impl super::PairingFile {
    /// What the seal of the device-approved budget on `client_id` covers:
    /// its whole record, and every window grant on that pairing that carries
    /// an owner device receipt, in store order.
    fn weekly_ledger_sealed(&self, client_id: &str, allowance: &StandingAllowance) -> serde_json::Value {
        let record = StandingAllowance { seal: None, ..allowance.clone() };
        let grants: Vec<&super::SpendGrant> = self
            .grants
            .iter()
            .filter(|g| {
                g.client_id == client_id
                    && g.granted_by == ALLOWANCE_GRANTED_BY
                    && g.owner_approval.is_some()
            })
            .collect();
        serde_json::json!({"client_id": client_id, "allowance": record, "grants": grants})
    }

    /// Seal every device-approved budget and the owner key history with `key`.
    pub(super) fn seal_state(&mut self, key: &[u8; 32]) {
        let seals: Vec<(String, String)> = self
            .allowances
            .iter()
            .filter(|(_, a)| a.owner_approval.is_some())
            .map(|(client, a)| {
                let sealed = self.weekly_ledger_sealed(client, a);
                (client.clone(), super::state_seal::seal(key, WEEKLY_SEAL_DOMAIN, &sealed))
            })
            .collect();
        for (client, seal) in seals {
            if let Some(a) = self.allowances.get_mut(&client) {
                a.seal = Some(seal);
            }
        }
        if let Some(history) = self.owner_keys.as_mut() {
            history.seal_with(key);
        }
    }

    /// Drop every device-approved budget whose seal does not hold for `key`:
    /// its ledger or its windows were changed outside the node, so nothing
    /// it would open or pay can be trusted to stay within what the owner
    /// device approved. The owner approves a new one. Returns the pairings
    /// whose budget was dropped.
    pub(super) fn drop_unsealed_device_allowances(&mut self, key: &[u8; 32]) -> Vec<String> {
        let broken: Vec<String> = self
            .allowances
            .iter()
            .filter(|(client, a)| {
                a.owner_approval.is_some()
                    && !super::state_seal::holds(
                        key,
                        WEEKLY_SEAL_DOMAIN,
                        &self.weekly_ledger_sealed(client, a),
                        a.seal.as_deref(),
                    )
            })
            .map(|(client, _)| client.clone())
            .collect();
        for client in &broken {
            self.allowances.remove(client);
        }
        broken
    }

    /// A weekly budget ends with the owner device that approved it: once that
    /// key is no longer enrolled at the epoch it approved with (revoked, or
    /// its pairing revoked, rotated or moved to a new epoch), the budget is
    /// removed, and its open windows authorize nothing more (see
    /// `settle_allowance_windows`). Returns whether anything was removed.
    pub(super) fn end_orphan_device_allowances(&mut self) -> bool {
        let keys = &self.device_keys;
        let clients = &self.clients;
        let before = self.allowances.len();
        self.allowances.retain(|_, allowance| {
            allowance.owner_approval.as_ref().is_none_or(|receipt| {
                let approver = receipt.approver();
                keys.iter().any(|k| {
                    k.key_id == approver.key_id
                        && k.client_id == approver.client_id
                        && k.epoch == approver.epoch
                        && k.public_key == approver.public_key
                }) && clients.iter().any(|c| {
                    c.client_id == approver.client_id
                        && c.epoch == approver.epoch
                        && c.client_pubkey == approver.client_pubkey
                })
            })
        });
        self.allowances.len() != before
    }

    /// Record, for every allowance window still holding a budget, the
    /// payment identities it has paid that the allowance does not yet
    /// remember: a store written before that record existed keeps them only
    /// on its grants, which a renewal replaces. Only grants the allowance
    /// opened, for its own epoch and identity; existing entries are kept.
    /// Returns whether anything was added.
    pub(super) fn backfill_consumed_payment_ids(&mut self) -> bool {
        let mut found: Vec<(String, String, String)> = Vec::new();
        for grant in self.grants.iter().filter(|g| g.granted_by == ALLOWANCE_GRANTED_BY) {
            let (Some(budget), Some(allowance)) = (grant.budget.as_ref(), self.allowances.get(&grant.client_id)) else {
                continue;
            };
            if allowance.epoch != grant.epoch || allowance.identity_fingerprint != grant.identity_fingerprint {
                continue;
            }
            for id in &budget.payment_ids {
                found.push((grant.client_id.clone(), id.clone(), grant.op_id.clone()));
            }
            for (reservation, ids) in &allowance.payment_ids_in_flight {
                if budget.pending.contains_key(reservation) {
                    for id in ids {
                        found.push((grant.client_id.clone(), id.clone(), grant.op_id.clone()));
                    }
                }
            }
        }
        let mut added = false;
        for (client_id, id, op_id) in found {
            if let Some(allowance) = self.allowances.get_mut(&client_id) {
                if let std::collections::btree_map::Entry::Vacant(entry) = allowance.consumed_payment_ids.entry(id) {
                    entry.insert(op_id);
                    added = true;
                }
            }
        }
        added
    }

    /// Whether the allowance behind `grant` still records its window, open
    /// or ended. An ended window's grant may still be kept to finish an
    /// admitted call or settle a payment in flight.
    fn has_open_window(
        allowances: &std::collections::BTreeMap<String, StandingAllowance>,
        grant: &super::SpendGrant,
    ) -> bool {
        allowances.get(&grant.client_id).is_some_and(|a| {
            a.epoch == grant.epoch && a.windows.iter().any(|w| w.op_id == grant.op_id)
        })
    }

    /// A window opened from an allowance that no longer has it on record.
    pub(super) fn has_orphan_allowance_window(&self) -> bool {
        self.grants.iter().any(|g| {
            g.granted_by == ALLOWANCE_GRANTED_BY
                && g.budget.is_some()
                && !Self::only_settles(g)
                && !Self::has_open_window(&self.allowances, g)
        })
    }

    /// Already ended as an orphan and kept only to settle a payment already
    /// sent: it authorizes nothing more. Decided by the end it was given, not
    /// by its budget's shape: a live window with no calls and a payment in
    /// flight looks the same and must still be ended.
    fn only_settles(grant: &super::SpendGrant) -> bool {
        grant.ended == Some(super::GrantEnd::Revoked)
            && grant.budget.as_ref().is_some_and(|b| b.has_payment_in_flight())
    }

    /// Bring every allowance's ledger up to date with its grants: an open
    /// window whose grant expired is ended at its expiry with what it used;
    /// one whose grant was revoked, replaced elsewhere or is gone stays
    /// counted in full. Windows past counting are merged, never dropped.
    pub(super) fn settle_allowance_windows(&mut self, now: i64) {
        // A window whose allowance is gone (revoked, or dropped by a node
        // that did not know it) authorizes nothing more.
        for grant in &mut self.grants {
            if grant.granted_by == ALLOWANCE_GRANTED_BY
                && grant.budget.is_some()
                && !Self::only_settles(grant)
                && !Self::has_open_window(&self.allowances, grant)
            {
                // A block already sent still settles here, once. Its
                // allowance is gone: the window is revoked, so it never
                // reads as still funding a call, and never donates.
                grant.end_keeping_in_flight(now, &mut self.box_spend);
                grant.ended = Some(super::GrantEnd::Revoked);
            }
        }
        let Self { allowances, grants, .. } = self;
        for allowance in allowances.values_mut() {
            let open: Vec<String> = allowance
                .windows
                .iter()
                .filter(|w| w.ended_at.is_none())
                .map(|w| w.op_id.clone())
                .collect();
            for op_id in open {
                match grants.iter().find(|g| g.op_id == op_id) {
                    Some(grant) if grant.budget.is_some() && grant.is_live(now) => {}
                    Some(grant) if grant.budget.is_some() => {
                        allowance.end_window(&op_id, grant.expires_at.min(now), grant.budget.as_ref())
                    }
                    _ => allowance.end_window(&op_id, now, None),
                }
            }
            // An ended window whose grant is still kept, to finish an admitted
            // call or settle a payment in flight, can still record what that
            // call pays. What it used is counted at its highest: a settlement
            // above the reservation raises it, a release never lowers it.
            for window in allowance.windows.iter_mut().filter(|w| w.ended_at.is_some()) {
                if let Some(budget) = grants.iter().find(|g| g.op_id == window.op_id).and_then(|g| g.budget.as_ref()) {
                    window.committed_msat = window.committed_msat.max(budget.used_msat);
                }
            }
            // Identities of payments that settled are no longer carried.
            allowance.payment_ids_in_flight.retain(|id, _| {
                grants.iter().filter_map(|g| g.budget.as_ref()).any(|b| b.pending.contains_key(id))
            });
            // A paid identity is remembered while the window it now belongs
            // to is recorded, and always while its payment is in flight.
            let recorded: std::collections::BTreeSet<&str> =
                allowance.windows.iter().map(|w| w.op_id.as_str()).collect();
            let in_flight: std::collections::BTreeSet<&str> =
                allowance.payment_ids_in_flight.values().flatten().map(String::as_str).collect();
            allowance
                .consumed_payment_ids
                .retain(|id, op| recorded.contains(op.as_str()) || in_flight.contains(id.as_str()));
            // Offer counts only matter while a window still holds the call.
            allowance.call_offers_msat.retain(|key, _| {
                grants.iter().filter_map(|g| g.budget.as_ref()).any(|b| {
                    b.call_reservations.values().any(|c| format!("{}:{}", c.terms.peer, c.terms.call_id) == *key)
                })
            });
            // Every write records the time it saw (see `observe`).
            allowance.observe(now);
            allowance.forget_old_windows(now);
        }
    }
}

impl super::PairingService {
    /// Turn `[pairing] standing_allowance_v1` on. Off by default.
    pub fn with_standing_allowance(mut self, enabled: bool) -> Self {
        self.standing_allowance = enabled;
        self
    }

    /// Whether standing allowances are on (and advertised).
    pub fn standing_allowance_enabled(&self) -> bool {
        self.standing_allowance
    }

    /// Whether this start honours an allowance written by `set_by`. The only
    /// writer so far is the owner's `pair-ticket` command, which is owner
    /// provenance only on a node the owner runs with its control socket.
    fn allowance_set_by_honoured(&self, set_by: &str) -> bool {
        self.standing_allowance && set_by == SET_BY_CLI && self.owner_control_enabled
    }

    /// Whether windows opened from a console allowance authorize anything on
    /// this start. Every allowance writer this start honours is checked again
    /// when a window opens; this is the gate for windows already open.
    pub(super) fn allowance_windows_honoured(&self) -> bool {
        self.allowance_set_by_honoured(SET_BY_CLI)
    }

    /// Whether this start honours `allowance` on `client`: a console one as
    /// before, a weekly budget only by a receipt that still verifies, from an
    /// approving key that is still enrolled, outside a key-change cooldown.
    fn allowance_honoured(
        &self,
        inner: &super::Inner,
        client: &super::PairedClient,
        allowance: &StandingAllowance,
        now: i64,
    ) -> bool {
        match &allowance.owner_approval {
            None => allowance.weekly_msat.is_none() && self.allowance_set_by_honoured(&allowance.set_by),
            Some(receipt) => {
                self.device_allowances_honoured()
                    && self.owner_root_ready(inner, now).is_ok()
                    && receipt.verifies_weekly(self, inner, client, allowance, now)
            }
        }
    }

    /// Whether this start honours budgets that owner devices approved. Only
    /// a start that checked their seals when it read the store does.
    pub(super) fn device_allowances_honoured(&self) -> bool {
        (self.owner_control_enabled || self.local_owner_device)
            && self.device_authority_off().is_none()
            && self.state_seal.is_some()
    }

    /// The spend gate for a window a weekly budget opened, at every use: its
    /// receipt verifies for the grant, the budget on its pairing is still
    /// the one that receipt approved and is honoured now (approving key
    /// enrolled, no owner key pause), the ledger stands behind exactly this
    /// window within the weekly total, and no other grant claims its id.
    pub(super) fn weekly_window_admitted(
        &self,
        inner: &super::Inner,
        grant: &super::SpendGrant,
        receipt: &super::approval::ApprovalReceipt,
    ) -> bool {
        if !self.device_allowances_honoured() || !receipt.verifies_weekly_window(self, grant) {
            return false;
        }
        let now = chrono::Utc::now().timestamp();
        let file = &inner.file;
        let (Some(allowance), Some(client)) = (
            file.allowances.get(&grant.client_id),
            file.clients.iter().find(|c| c.client_id == grant.client_id),
        ) else {
            return false;
        };
        allowance.owner_approval.as_ref() == Some(receipt)
            && self.allowance_honoured(inner, client, allowance, now)
            && allowance.admits_weekly_window(grant)
            && file.grants.iter().filter(|g| g.op_id == grant.op_id).count() == 1
    }

    /// Whether `allowance` can open spend windows for `client` on this start:
    /// a console allowance only with `standing_allowance_v1` on, a weekly
    /// budget an owner device approved with the switch on or off, and either
    /// only while honoured and bound to this pairing and this node. The spend
    /// view shows an allowance exactly when this holds.
    pub(super) fn allowance_opens_windows(
        &self,
        inner: &super::Inner,
        client: &super::PairedClient,
        allowance: &StandingAllowance,
        now: i64,
    ) -> bool {
        (self.standing_allowance || allowance.owner_approval.is_some())
            && self.allowance_honoured(inner, client, allowance, now)
            && allowance.epoch == client.epoch
            && allowance.identity_fingerprint == inner.identity_fingerprint
            && client.identity_fingerprint == inner.identity_fingerprint
    }

    /// The allowance on a pairing, as the owner set it.
    pub fn allowance_view(&self, client_id: &str) -> Option<AllowanceView> {
        let now = chrono::Utc::now().timestamp();
        let inner = self.lock();
        let client = inner.file.clients.iter().find(|c| c.client_id == client_id)?;
        let allowance = inner.file.allowances.get(client_id)?;
        let limit = allowance.limit(&self.spend_bounds());
        (allowance.epoch == client.epoch).then(|| AllowanceView::of(allowance, now, &limit))
    }

    /// Open a spend window from the client's allowance, if the request fits
    /// it. `Ok(Err(_))` means it does not fit and nothing was written.
    pub(super) fn open_allowance_window(
        &self,
        inner: &mut super::Inner,
        client: &super::PairedClient,
        scopes: &[crate::auth::Scope],
        terms: &GrantTerms,
        now: i64,
    ) -> Result<Result<super::PendingElevation, NoWindow>, super::PairingError> {
        use rand::Rng;
        let Some(allowance) = inner.file.allowances.get(&client.client_id) else {
            return Ok(Err(if self.standing_allowance { NoWindow::None } else { NoWindow::Off }));
        };
        if !self.standing_allowance && allowance.owner_approval.is_none() {
            return Ok(Err(NoWindow::Off));
        }
        if scopes != [crate::auth::Scope::Spend] {
            return Ok(Err(NoWindow::OutsideTerms("only spend opens from an allowance")));
        }
        let observed_before = allowance.observed_at;
        if !self.allowance_opens_windows(inner, client, allowance, now) {
            return Ok(Err(NoWindow::Provenance));
        }
        // A live window the owner wrote (at the console, by device approval
        // or a relation envelope) is the owner's decision: the allowance
        // never replaces or ends it. The request takes the owner path.
        if inner.file.grants.iter().any(|g| {
            g.client_id == client.client_id
                && g.granted_by != ALLOWANCE_GRANTED_BY
                && g.budget.is_some()
                && g.is_live(now)
        }) {
            return Ok(Err(NoWindow::OwnerWindow));
        }
        let previous: Option<(String, GrantBudget)> = inner
            .file
            .grants
            .iter()
            .filter(|g| {
                g.client_id == client.client_id
                    && g.granted_by == ALLOWANCE_GRANTED_BY
                    && g.is_live(now)
            })
            .max_by_key(|g| g.granted_at)
            .and_then(|g| Some((g.op_id.clone(), g.budget.clone()?)));
        // What a failed write restores: everything as it was before this
        // request, the allowance's clock included.
        let before = inner.file.clone();
        let allowance = inner
            .file
            .allowances
            .get_mut(&client.client_id)
            .expect("checked above under the same lock");
        let limit = allowance.limit(&self.spend_bounds());
        let ttl = match allowance.admit_terms_within(terms, now, &limit) {
            Ok(ttl) => ttl,
            Err(why) => return self.refuse_window(inner, &client.client_id, observed_before, why),
        };
        let allowance = &inner.file.allowances[&client.client_id];
        let budget = allowance.window_budget(terms, previous.as_ref().map(|(_, budget)| budget));
        // A weekly budget's windows carry its receipt: they are checked
        // against it whenever they are used, and they pay messages and calls
        // only, never an invoice or a keysend.
        let window_receipt = allowance.owner_approval.clone();
        // Stamped with the allowance's own clock, never earlier than a time it
        // has seen (so never before its approval), the time every later check
        // compares against. The end stays `now + ttl`: a clock set back never
        // lengthens a window.
        let granted_at = allowance.effective_now(now);
        let mut op_bytes = [0u8; 12];
        rand::rng().fill_bytes(&mut op_bytes);
        let op_id = hex::encode(op_bytes);
        let grant = super::SpendGrant {
            op_id: op_id.clone(),
            client_id: client.client_id.clone(),
            scopes: vec![crate::auth::Scope::Spend],
            granted_at,
            expires_at: now + ttl,
            identity_fingerprint: inner.identity_fingerprint.clone(),
            epoch: client.epoch,
            granted_by: ALLOWANCE_GRANTED_BY.to_string(),
            budget: Some(budget),
            owner_approval: window_receipt,
            ended: None,
        };
        // Prepare the whole renewal on a copy: what actually moves decides
        // both whether the window fits under the daily cap and what the
        // ledger records, so admission and publication use one result.
        let mut prepared = inner.file.clone();
        prepared.backfill_consumed_payment_ids();
        let renewal = Self::prepare_renewal(&mut prepared, grant, self.call_continuity_enabled(), now);
        let allowance = prepared
            .allowances
            .get_mut(&client.client_id)
            .expect("checked above under the same lock");
        if renewal.counted > allowance.room_within(&renewal.donors_counted, now, limit.daily_msat) {
            let remaining = allowance.room_within(&renewal.donors_counted, now, limit.daily_msat);
            return self.refuse_window(inner, &client.client_id, observed_before, NoWindow::OverDailyCap { remaining_msat: remaining });
        }
        if let Some(remaining) =
            allowance.weekly_room_within(&renewal.donors_counted, limit.weekly_msat)
        {
            if renewal.counted > remaining {
                return self.refuse_window(inner, &client.client_id, observed_before, NoWindow::OverWeeklyCap { remaining_msat: remaining });
            }
        }
        // Publish: each donor window counts what stayed with it, the new
        // window its budget or what it carries if that is more.
        for donor in &renewal.donors {
            allowance.settle_donor(donor, renewal.donors_counted.get(&donor.op_id).copied());
        }
        allowance.open_window(&op_id, renewal.counted, now);
        prepared.grants.push(renewal.grant);
        inner.file = prepared;
        if let Err(error) = self.persist(&mut inner.file) {
            if !matches!(error, super::PairingError::MaybeSaved(_)) {
                inner.file = before;
            }
            return Err(error);
        }
        Ok(Ok(super::PendingElevation {
            op_id,
            client_id: client.client_id.clone(),
            client_name: client.name.clone(),
            scopes: vec![crate::auth::Scope::Spend],
            created_at: now,
            expires_at: now + super::ELEVATION_TTL_SECS,
            proposed_terms: Some(terms.clone()),
        }))
    }

    /// A request the allowance does not open a window for. It still records
    /// the time it saw; nothing else changes.
    fn refuse_window(
        &self,
        inner: &mut super::Inner,
        client_id: &str,
        observed_before: i64,
        why: NoWindow,
    ) -> Result<Result<super::PendingElevation, NoWindow>, super::PairingError> {
        let Some(allowance) = inner.file.allowances.get(client_id) else {
            return Ok(Err(why));
        };
        if allowance.observed_at != observed_before {
            if let Err(error) = self.persist(&mut inner.file) {
                if let Some(a) = inner.file.allowances.get_mut(client_id) {
                    a.observed_at = observed_before;
                }
                return Err(error);
            }
        }
        Ok(Err(why))
    }

    /// Move what the allowance's earlier windows still owe into `grant`, in
    /// `file`: payments in flight are taken out first, admitted calls then
    /// move if `grant` can fund them on its own (continuity on), and the
    /// payments move in after them, past its budget if need be, with their
    /// payment identities. Only windows the allowance opened, of the same
    /// pairing epoch and identity and never revoked, give anything.
    /// Returns what each donor window keeps and what the new one carries.
    fn prepare_renewal(
        file: &mut super::PairingFile,
        mut grant: super::SpendGrant,
        continuity: bool,
        now: i64,
    ) -> Renewal {
        let donor_of = |old: &super::SpendGrant| {
            old.client_id == grant.client_id
                && old.granted_by == ALLOWANCE_GRANTED_BY
                && old.epoch == grant.epoch
                && old.identity_fingerprint == grant.identity_fingerprint
                && old.ended != Some(super::GrantEnd::Revoked)
                && old.budget.is_some()
        };
        let mut donors: Vec<Donor> = file
            .grants
            .iter()
            .filter(|old| donor_of(old))
            .map(|old| {
                let budget = old.budget.clone().expect("filtered");
                let calls = budget.call_reservations.keys().map(|id| (id.clone(), budget.call_outstanding(id))).collect();
                Donor {
                    op_id: old.op_id.clone(),
                    ended_at: old.expires_at.min(now),
                    used_msat: budget.used_msat,
                    moved_msat: 0,
                    calls,
                    budget,
                }
            })
            .collect();
        let mut payments = Vec::new();
        for old in file.grants.iter_mut().filter(|old| donor_of(old)) {
            let taken = old.budget.as_mut().expect("filtered").take_open_payments();
            let moved = taken.iter().fold(0u64, |sum, p| sum.saturating_add(p.amount_msat()));
            if let Some(donor) = donors.iter_mut().find(|d| d.op_id == old.op_id) {
                donor.moved_msat = donor.moved_msat.saturating_add(moved);
            }
            payments.extend(taken);
        }
        let carried_ids: Vec<String> = file
            .allowances
            .get(&grant.client_id)
            .map(|a| {
                payments
                    .iter()
                    .filter_map(|p| a.payment_ids_in_flight.get(p.id()))
                    .flatten()
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        // A carried payment's identity now belongs to the new window: it
        // stays paid for as long as that window is recorded.
        if let Some(allowance) = file.allowances.get_mut(&grant.client_id) {
            for id in &carried_ids {
                allowance.consumed_payment_ids.insert(id.clone(), grant.op_id.clone());
            }
        }
        file.replace_grants_where(&mut grant, continuity, |old| old.granted_by == ALLOWANCE_GRANTED_BY);
        if let Some(next) = grant.budget.as_mut() {
            next.accept_open_payments(payments);
            next.payment_ids.extend(carried_ids);
        }
        // A call counts as moved only if the new window now holds it; one
        // released because it did not fit stays on its donor.
        let carried: std::collections::BTreeSet<String> =
            grant.budget.iter().flat_map(|b| b.call_reservations.keys().cloned()).collect();
        for donor in &mut donors {
            let calls = donor
                .calls
                .iter()
                .filter(|(id, _)| carried.contains(id))
                .fold(0u64, |sum, (_, amount)| sum.saturating_add(*amount));
            donor.moved_msat = donor.moved_msat.saturating_add(calls);
        }
        let allowance = file.allowances.get(&grant.client_id);
        let donors_counted = donors
            .iter()
            .filter_map(|donor| {
                let window = allowance?.windows.iter().find(|w| w.op_id == donor.op_id)?;
                let kept = match window.ended_at {
                    None => window.committed_msat.min(donor.used_msat.saturating_sub(donor.moved_msat)),
                    Some(_) => window.committed_msat.saturating_sub(donor.moved_msat),
                };
                Some((donor.op_id.clone(), kept))
            })
            .collect();
        let counted = grant.budget.as_ref().map_or(0, |b| b.budget_msat.max(b.used_msat));
        Renewal { grant, donors, donors_counted, counted }
    }

    /// Pair through a consumed pairing ticket, attaching the owner's terms
    /// bound to that ticket. The terms attach only to a pairing this ticket
    /// creates, only with the switch on and only on a start that honours the
    /// owner's command; otherwise the pairing is made without them.
    pub fn create_ticket_remote_pairing_with_allowance(
        &self,
        name: &str,
        client_pubkey_hex: &str,
        remote_transport_pubkey: &[u8; 32],
        code: &str,
        terms: Option<&AllowanceTerms>,
    ) -> Result<super::PairedClient, super::PairingError> {
        let mut inner = self.lock();
        let client_id = super::client_id_from_pubkey(&client_pubkey_hex.to_ascii_lowercase());
        let existed = inner.file.clients.iter().any(|c| c.client_id == client_id);
        let record = self.create_remote_pairing_locked(
            &mut inner,
            name,
            client_pubkey_hex,
            remote_transport_pubkey,
            false,
        )?;
        let Some(terms) = terms else {
            return Ok(record);
        };
        let now = chrono::Utc::now().timestamp();
        if existed || !self.allowance_set_by_honoured(SET_BY_CLI) || terms.validate(now).is_err() {
            tracing::warn!("pairing ticket carried allowance terms this node does not honour; paired without them");
            return Ok(record);
        }
        let before = inner.file.clone();
        let allowance = StandingAllowance::new(
            terms.clone(),
            SET_BY_CLI,
            Some(format!("ticket:{}", ticket_hash(code))),
            record.epoch,
            &record.identity_fingerprint,
            now,
        );
        inner.file.allowances.insert(record.client_id.clone(), allowance);
        if let Err(error) = self.persist(&mut inner.file) {
            if matches!(error, super::PairingError::MaybeSaved(_)) {
                // On disk already: keep it, so a restart does not differ.
                tracing::warn!(%error, "the allowance from a pairing ticket may have been saved; kept");
            } else {
                inner.file = before;
                tracing::warn!(%error, "could not store the allowance from a pairing ticket; paired without it");
            }
        }
        Ok(record)
    }
}

/// A window of the allowance that gives what it still owes to the next one.
struct Donor {
    op_id: String,
    ended_at: i64,
    /// What it had used before anything moved.
    used_msat: u64,
    /// What moved out of it into the new window: payments in flight and
    /// what the calls the new window now holds still had.
    moved_msat: u64,
    calls: Vec<(String, u64)>,
    budget: GrantBudget,
}

/// A renewal prepared under the pairing lock.
struct Renewal {
    grant: super::SpendGrant,
    donors: Vec<Donor>,
    /// What each donor window counts once this renewal is published; a
    /// donor without a recorded window gets nothing back.
    donors_counted: std::collections::BTreeMap<String, u64>,
    /// What the new window counts: its budget, or what it carries if more.
    counted: u64,
}

/// An offer counted against an allowance's whole-call cap, recorded once its
/// reservation is kept.
pub(super) struct AllowanceOffer {
    client_id: String,
    key: String,
    msat: u64,
}

impl super::PairingService {
    /// A window opened from an allowance bounds each whole call by the
    /// allowance's per-call cap: the hold (minutes and closing signal) plus
    /// every offer for that call. An owner-written window keeps its
    /// per-payment meaning; this check does not apply to it.
    pub(super) fn check_allowance_call(
        file: &super::PairingFile,
        bounds: &SpendBounds,
        grant: &super::SpendGrant,
        hold: Option<&crate::spend_budget::CallSpendTerms>,
        offer: Option<&str>,
        charges: &[crate::spend_budget::Charge],
    ) -> Result<Option<AllowanceOffer>, crate::spend_budget::BudgetRefusal> {
        use crate::spend_budget::BudgetRefusal;
        if grant.granted_by != ALLOWANCE_GRANTED_BY || (hold.is_none() && offer.is_none()) {
            return Ok(None);
        }
        let allowance = file.allowances.get(&grant.client_id).ok_or(BudgetRefusal::NoGrant)?;
        let max_msat = allowance.limit(bounds).per_payment_msat;
        let offered = |key: &str| allowance.call_offers_msat.get(key).copied().unwrap_or(0);
        if let Some(terms) = hold {
            let key = format!("{}:{}", terms.peer, terms.call_id);
            if terms.reserved_msat.saturating_add(offered(&key)) > max_msat {
                return Err(BudgetRefusal::PerCall { max_msat });
            }
            return Ok(None);
        }
        let call_id = offer.expect("checked above");
        let Some(held) = grant.budget.as_ref().and_then(|b| {
            b.call_reservations.values().find(|c| {
                !c.closed && c.terms.call_id == call_id && charges.iter().all(|charge| charge.recipient == c.terms.peer)
            })
        }) else {
            // No hold in this window: the messaging cap bounds it, as before.
            return Ok(None);
        };
        let key = format!("{}:{}", held.terms.peer, held.terms.call_id);
        let msat = charges.iter().fold(0u64, |sum, c| sum.saturating_add(c.amount_msat));
        if held.terms.reserved_msat.saturating_add(offered(&key)).saturating_add(msat) > max_msat {
            return Err(BudgetRefusal::PerCall { max_msat });
        }
        Ok(Some(AllowanceOffer { client_id: grant.client_id.clone(), key, msat }))
    }

    /// The `[spend]` bounds in effect at every debit of a weekly budget's
    /// window, whatever it was approved with: one payment (`payment_msat`;
    /// zero when a call's whole hold was already checked) at most the
    /// per-payment limit, and what the window has used, counted with every
    /// other window, within the daily and weekly limits. Called after the
    /// debit; the caller restores the budget on a refusal. Money already
    /// spent counts as before. Every other grant is not affected.
    pub(super) fn check_window_bounds(
        &self,
        file: &super::PairingFile,
        grant: &super::SpendGrant,
        payment_msat: u64,
        added_msat: u64,
        now: i64,
    ) -> Result<(), crate::spend_budget::BudgetRefusal> {
        use crate::spend_budget::BudgetRefusal;
        if grant.granted_by != ALLOWANCE_GRANTED_BY || grant.owner_approval.is_none() {
            return Ok(());
        }
        let (Some(allowance), Some(budget)) =
            (file.allowances.get(&grant.client_id), grant.budget.as_ref())
        else {
            return Ok(());
        };
        let limit = allowance.limit(&self.spend_bounds());
        if payment_msat > limit.per_payment_msat {
            return Err(BudgetRefusal::PerCall {
                max_msat: limit.per_payment_msat,
            });
        }
        let used_before = budget.used_msat.saturating_sub(added_msat);
        let room = allowance.window_room(&grant.op_id, used_before, &limit, now);
        if added_msat > room {
            return Err(BudgetRefusal::Total {
                remaining_msat: room,
            });
        }
        Ok(())
    }

    /// What a weekly budget's window may still spend under the bounds in
    /// effect, if `grant` is one: the least of its own budget and the daily
    /// and weekly room. `None` for every other grant.
    pub(super) fn bounded_window_remaining(
        &self,
        file: &super::PairingFile,
        grant: &super::SpendGrant,
        now: i64,
    ) -> Option<(u64, SpendLimit)> {
        if grant.granted_by != ALLOWANCE_GRANTED_BY || grant.owner_approval.is_none() {
            return None;
        }
        let allowance = file.allowances.get(&grant.client_id)?;
        let budget = grant.budget.as_ref()?;
        let limit = allowance.limit(&self.spend_bounds());
        let room = allowance.window_room(&grant.op_id, budget.used_msat, &limit, now);
        Some((budget.remaining_msat().min(room), limit))
    }

    /// Count a kept offer; returns what to restore if the write fails.
    pub(super) fn record_allowance_offer(file: &mut super::PairingFile, offer: &AllowanceOffer) -> Option<u64> {
        let allowance = file.allowances.get_mut(&offer.client_id)?;
        let entry = allowance.call_offers_msat.entry(offer.key.clone()).or_insert(0);
        let previous = *entry;
        *entry = entry.saturating_add(offer.msat);
        Some(previous)
    }

    /// Remember the payment identities of a payment reserved in an
    /// allowance window, by its reservation; returns whether it did.
    pub(super) fn record_allowance_payment_ids(
        file: &mut super::PairingFile,
        client_id: &str,
        window_op_id: &str,
        reservation_id: &str,
        ids: Vec<String>,
    ) -> bool {
        file.allowances
            .get_mut(client_id)
            .map(|a| {
                for id in &ids {
                    a.consumed_payment_ids.insert(id.clone(), window_op_id.to_string());
                }
                a.payment_ids_in_flight.insert(reservation_id.to_string(), ids)
            })
            .is_some()
    }

    /// Undo [`Self::record_allowance_payment_ids`].
    pub(super) fn unrecord_allowance_payment_ids(file: &mut super::PairingFile, client_id: &str, reservation_id: &str) {
        if let Some(a) = file.allowances.get_mut(client_id) {
            for id in a.payment_ids_in_flight.remove(reservation_id).unwrap_or_default() {
                a.consumed_payment_ids.remove(&id);
            }
        }
    }

    /// Whether any of `ids` was already paid from the allowance's windows.
    pub(super) fn allowance_payment_consumed(file: &super::PairingFile, client_id: &str, ids: &[String]) -> bool {
        file.allowances
            .get(client_id)
            .is_some_and(|a| ids.iter().any(|id| a.consumed_payment_ids.contains_key(id)))
    }

    /// Undo [`Self::record_allowance_offer`].
    pub(super) fn unrecord_allowance_offer(file: &mut super::PairingFile, offer: &AllowanceOffer, previous: Option<u64>) {
        if let (Some(allowance), Some(previous)) = (file.allowances.get_mut(&offer.client_id), previous) {
            if previous == 0 {
                allowance.call_offers_msat.remove(&offer.key);
            } else {
                allowance.call_offers_msat.insert(offer.key.clone(), previous);
            }
        }
    }
}
