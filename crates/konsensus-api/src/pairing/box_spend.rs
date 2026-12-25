//! What messages and calls have cost the box, whichever budget paid them.
//!
//! Budgets keep their own ledgers, and a budget can be replaced, revoked or
//! removed. The box's limits outlive them, so what left the box is also counted
//! here, once per msat, in the same write as the change that moved it:
//!
//! - what a budget has paid is added when it is known, under the time it was
//!   noted, and `counted` remembers how much of each budget that covers;
//! - what a budget still holds (a payment on its way, a call's hold) counts for
//!   as long as it is held, and is read from the budget itself;
//! - a budget that is dropped while something is unknown leaves that amount
//!   here as spent.
//!
//! Moving a held amount from one budget to its successor changes neither.
use super::allowance::ALLOWANCE_GRANTED_BY;
use super::{PairingFile, SpendGrant};
use crate::spend_budget::GrantBudget;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Spending is stored in steps of this many seconds, under the step's end: it
/// may count a little longer than its limit's period, never shorter.
const STEP_SECS: i64 = 600;
/// Kept well past the longest period, a week, so that a clock that jumped
/// ahead and came back finds it again.
const KEEP_SECS: i64 = 30 * 86_400;
const TEN_MINUTES: i64 = 600;

/// One reservation, for the ten-minute limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Recent {
    id: String,
    at: i64,
    msat: u64,
}

/// The box's own record of what messages and calls have cost.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxSpend {
    /// Paid, by the end of the step it was noted in.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    spent: BTreeMap<i64, u64>,
    /// How much of each budget (grant operation id) `spent` covers.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    counted: BTreeMap<String, u64>,
    /// Reservations of the last ten minutes, released or not, as the circuit
    /// breaker counts them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    recent: Vec<Recent>,
    /// Payments that no record names, by reservation: the block height at which each
    /// was first seen. It was not sent after that.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) unnamed: BTreeMap<String, u64>,
}

impl BoxSpend {
    pub(super) fn is_empty(&self) -> bool {
        self.spent.is_empty() && self.counted.is_empty() && self.recent.is_empty() && self.unnamed.is_empty()
    }

    fn add(&mut self, msat: u64, now: i64) {
        if msat > 0 {
            let step = (now.div_euclid(STEP_SECS) + 1) * STEP_SECS;
            let sum = self.spent.entry(step).or_default();
            *sum = sum.saturating_add(msat);
        }
    }

    /// Count this budget up to `paid`. Never counts anything twice, and never
    /// takes anything back.
    fn count_to(&mut self, op_id: &str, paid: u64, now: i64) {
        let before = self.counted.get(op_id).copied().unwrap_or(0);
        if paid > before {
            self.add(paid - before, now);
            self.counted.insert(op_id.into(), paid);
        }
    }

    /// `msat` of this budget, held until now, belong to a payment that is over and
    /// whose outcome nobody can tell. If they left, it was so long ago that they
    /// are out of every period: covered, and in none.
    pub(super) fn long_over(&mut self, op_id: &str, msat: u64) {
        let covered = self.counted.entry(op_id.into()).or_default();
        *covered = covered.saturating_add(msat);
    }

    /// Take [`Self::long_over`] back: it was not written down.
    pub(super) fn not_over(&mut self, op_id: &str, msat: u64) {
        if let Some(covered) = self.counted.get_mut(op_id) {
            *covered = covered.saturating_sub(msat);
        }
    }

    /// `budget` is about to be dropped. Its open calls release what they did
    /// not use; everything else it still held has an unknown outcome and is
    /// counted as spent.
    pub(super) fn close(&mut self, op_id: &str, budget: &GrantBudget, now: i64) {
        let mut last = budget.clone();
        super::close_open_calls(&mut last);
        self.count_to(op_id, last.used_msat, now);
    }

    /// A reservation was made.
    pub(super) fn reserved(&mut self, id: &str, msat: u64, now: i64) {
        self.recent.retain(|r| r.at > now - TEN_MINUTES);
        if msat > 0 {
            self.recent.push(Recent { id: id.into(), at: now, msat });
        }
    }

    /// That reservation was undone before anything could be paid with it.
    pub(super) fn unreserved(&mut self, id: &str) {
        self.recent.retain(|r| r.id != id);
    }

    /// Reserved after `from`.
    pub(super) fn reserved_since(&self, from: i64) -> u64 {
        self.recent
            .iter()
            .filter(|r| r.at > from)
            .fold(0, |sum, r| sum.saturating_add(r.msat))
    }
}

fn held_msat(budget: &GrantBudget) -> u64 {
    budget
        .pending
        .values()
        .flat_map(|recipients| recipients.values())
        .fold(0, |sum, msat| sum.saturating_add(*msat))
}

impl PairingFile {
    /// Bring the record up to date with every budget, before a write.
    pub(super) fn note_box_spend(&mut self, now: i64) {
        let Self { box_spend, grants, .. } = self;
        for grant in grants.iter() {
            if let Some(budget) = &grant.budget {
                box_spend.count_to(&grant.op_id, budget.used_msat.saturating_sub(held_msat(budget)), now);
            }
        }
        box_spend.counted.retain(|op_id, _| grants.iter().any(|g| g.op_id == *op_id));
        box_spend.spent.retain(|step, _| *step > now - KEEP_SECS);
        box_spend.recent.retain(|r| r.at > now - TEN_MINUTES);
        box_spend.unnamed.retain(|id, _| grants.iter().filter_map(|g| g.budget.as_ref()).any(|b| b.pending.contains_key(id)));
    }

    /// A store from before this record existed: take over what its weekly
    /// budgets have written down about windows that ended, and the recent
    /// reservations its breakers remember.
    pub(super) fn seed_box_spend(&mut self) {
        if !self.box_spend.is_empty() {
            return;
        }
        let holds_budget = |grants: &[SpendGrant], op_id: &str| {
            grants.iter().any(|g| g.op_id == op_id && g.budget.is_some())
        };
        for window in self.allowances.values().flat_map(|a| &a.windows) {
            if let Some(ended) = window.ended_at {
                if !holds_budget(&self.grants, &window.op_id) {
                    self.box_spend.add(window.committed_msat, ended);
                }
            }
        }
        // The windows of one weekly budget hand their history on, so the same
        // reservation can stand in several of them: per pairing and second the
        // largest counts. Every other budget has a history of its own.
        let mut handed_on = BTreeMap::<(&str, i64), u64>::new();
        let mut recent = Vec::new();
        let histories = self.allowances.iter().filter_map(|(client, allowance)| {
            Some((client.as_str(), &allowance.carried_breakers.as_ref()?.state))
        });
        let windows = self.grants.iter().filter_map(|grant| {
            let own = grant.granted_by == ALLOWANCE_GRANTED_BY;
            own.then_some((grant.client_id.as_str(), &grant.budget.as_ref()?.breaker_state))
        });
        for (client, history) in histories.chain(windows) {
            for (at, msat) in history.reservations() {
                let most = handed_on.entry((client, at)).or_default();
                *most = msat.max(*most);
            }
        }
        for ((client, at), msat) in handed_on {
            recent.push(Recent { id: format!("before:{client}:{at}"), at, msat });
        }
        for grant in self.grants.iter().filter(|g| g.granted_by != ALLOWANCE_GRANTED_BY) {
            for (at, msat) in grant.budget.iter().flat_map(|b| b.breaker_state.reservations()) {
                recent.push(Recent { id: format!("before:{}:{at}", grant.op_id), at, msat });
            }
        }
        recent.retain(|r| r.msat > 0);
        self.box_spend.recent = recent;
    }

    /// What messages and calls cost after `from`, with all that is still held.
    pub(super) fn messages_since(&self, from: i64) -> u64 {
        let spent = self
            .box_spend
            .spent
            .range(from.saturating_add(1)..)
            .fold(0u64, |sum, (_, msat)| sum.saturating_add(*msat));
        self.grants
            .iter()
            .filter_map(|g| Some((g, g.budget.as_ref()?)))
            .fold(spent, |sum, (grant, budget)| {
                let counted = self.box_spend.counted.get(&grant.op_id).copied().unwrap_or(0);
                sum.saturating_add(budget.used_msat.saturating_sub(counted))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spend_budget::{Charge, GrantTerms};

    const NOW: i64 = 1_800_000_000;

    fn grant(op_id: &str) -> SpendGrant {
        SpendGrant {
            op_id: op_id.into(),
            client_id: "app".into(),
            scopes: vec![crate::auth::Scope::Spend],
            granted_at: NOW,
            expires_at: NOW + 3_600,
            identity_fingerprint: "node".into(),
            epoch: 1,
            granted_by: "test".into(),
            budget: Some(GrantBudget::from_terms(&GrantTerms::new(1_000_000))),
            owner_approval: None,
            ended: None,
        }
    }

    /// Reserve `msat` under `id`, and settle it at `paid` if that is known.
    fn spend(file: &mut PairingFile, grant: usize, id: &str, msat: u64, paid: Option<u64>) {
        let budget = file.grants[grant].budget.as_mut().unwrap();
        let charge = Charge { recipient: "peer".into(), amount_msat: msat };
        budget.reserve_at(&[charge], NOW).unwrap();
        match paid {
            Some(paid) => budget.resolve("peer", msat, paid),
            None => {
                budget.pending.insert(id.into(), [("peer".to_string(), msat)].into());
            }
        }
    }

    fn day(file: &PairingFile, now: i64) -> u64 {
        file.messages_since(now - 86_400)
    }

    #[test]
    fn every_msat_counts_once_while_a_budget_lives_and_after() {
        // Ending a budget reads the real clock.
        let now = chrono::Utc::now().timestamp();
        let mut file = PairingFile { grants: vec![grant("one")], ..Default::default() };
        spend(&mut file, 0, "a", 1_000, Some(700));
        spend(&mut file, 0, "b", 2_000, None);
        for _ in 0..3 {
            assert_eq!(day(&file, now), 2_700, "noted or not, written or not");
            file.note_box_spend(now);
        }
        // Read back, as after a restart.
        let mut file: PairingFile = serde_json::from_str(&serde_json::to_string(&file).unwrap()).unwrap();
        file.seed_box_spend();
        assert_eq!(day(&file, now), 2_700);
        // The open payment turns out cheaper.
        let budget = file.grants[0].budget.as_mut().unwrap();
        budget.pending.clear();
        budget.resolve("peer", 2_000, 300);
        file.note_box_spend(now);
        assert_eq!(day(&file, now), 1_000);
        // Dropped with something still open: that counts as spent.
        spend(&mut file, 0, "c", 500, None);
        file.revoke_grants(None);
        assert_eq!(day(&file, now), 1_500, "kept until it settles");
        let budget = file.grants[0].budget.take().unwrap();
        file.box_spend.close("one", &budget, now);
        assert_eq!(day(&file, now), 1_500);
        file.grants.clear();
        file.note_box_spend(now);
        assert_eq!(day(&file, now), 1_500);
        // It ages out of the day, and stays for the week.
        assert_eq!(day(&file, now + 86_400 + STEP_SECS), 0);
        assert_eq!(file.messages_since(now + 86_400 + STEP_SECS - 7 * 86_400), 1_500);
        // A clock that jumps ahead and comes back finds it again.
        file.note_box_spend(now + 20 * 86_400);
        assert_eq!(day(&file, now), 1_500);
    }

    /// A held amount that moves to the next budget is not counted again.
    #[test]
    fn a_moved_payment_counts_once() {
        let mut file = PairingFile { grants: vec![grant("old"), grant("new")], ..Default::default() };
        spend(&mut file, 0, "a", 1_000, Some(1_000));
        spend(&mut file, 0, "b", 2_000, None);
        file.note_box_spend(NOW);
        let moved = file.grants[0].budget.as_mut().unwrap().take_open_payments();
        file.grants[1].budget.as_mut().unwrap().accept_open_payments(moved);
        assert_eq!(day(&file, NOW), 3_000);
        let old = file.grants[0].budget.take().unwrap();
        file.box_spend.close("old", &old, NOW);
        file.grants.remove(0);
        file.note_box_spend(NOW);
        assert_eq!(day(&file, NOW), 3_000);
    }

    /// A store from before this record: its breakers' history is taken over
    /// with its own times. A window starts from the last one's history, so the
    /// same reservation can stand there twice; it counts once.
    #[test]
    fn an_older_store_brings_its_recent_reservations() {
        let mut file = PairingFile { grants: vec![grant("old"), grant("new"), grant("other")], ..Default::default() };
        let reserve = |file: &mut PairingFile, n: usize, msat: u64, at: i64| {
            let charge = Charge { recipient: "peer".into(), amount_msat: msat };
            file.grants[n].budget.as_mut().unwrap().reserve_at(&[charge], at).unwrap();
        };
        for n in [0, 1] {
            file.grants[n].granted_by = crate::pairing::allowance::ALLOWANCE_GRANTED_BY.into();
        }
        reserve(&mut file, 0, 700, NOW - 500);
        let history = file.grants[0].budget.as_ref().unwrap().breaker_state.clone();
        file.grants[1].budget.as_mut().unwrap().breaker_state = history;
        reserve(&mut file, 1, 200, NOW - 100);
        reserve(&mut file, 2, 50, NOW - 100);
        file.seed_box_spend();
        assert_eq!(file.box_spend.reserved_since(NOW - TEN_MINUTES), 950);
        assert_eq!(file.box_spend.reserved_since(NOW - 200), 250, "with their own times");
        file.seed_box_spend();
        assert_eq!(file.box_spend.reserved_since(NOW - TEN_MINUTES), 950, "once");
    }

    #[test]
    fn a_reservation_counts_for_ten_minutes_unless_it_was_refused() {
        let mut spend = BoxSpend::default();
        spend.reserved("a", 700, NOW);
        // Refused in the same step, before anything could be paid with it. What
        // a budget gives back later never comes here.
        spend.reserved("b", 300, NOW + 60);
        spend.unreserved("b");
        assert_eq!(spend.reserved_since(NOW + 599 - TEN_MINUTES), 700);
        assert_eq!(spend.reserved_since(NOW + 600 - TEN_MINUTES), 0);
    }
}
