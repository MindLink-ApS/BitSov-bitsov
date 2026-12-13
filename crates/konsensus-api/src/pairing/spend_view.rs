//! What a paired client can still pay, for its row in the device list
//! (`GET /pair`): "Can still pay up to {amount} until {time}".
//!
//! Every number is an upper bound on what can still leave through that
//! pairing, as of `as_of`: what is reserved or held counts as able to leave,
//! and nothing is rounded here (the app rounds up). A spend after the read can
//! only lower what is left; a refusal only moves money back from held to
//! remaining, so the sum never rises without an owner action.

use serde::Serialize;

use super::{Inner, ListViewer, PairingService, SpendGrant, CALL_CONTINUITY_MAX_SECS};
use crate::spend_budget::GrantBudget;

const DAY_SECS: i64 = 24 * 60 * 60;

/// The `spend` object of one device-list row.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SpendView {
    /// Node unix seconds when this was read.
    pub as_of: i64,
    /// The grant's budget not yet reserved, msat. `0` once only a call
    /// continuing past the grant's end is left.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_msat: Option<u64>,
    /// Reserved or held and not yet settled or released, msat: open payment
    /// reservations (unknown outcomes included) and what open call holds
    /// still hold, each counted once.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub held_msat: Option<u64>,
    /// When the grant ends (unix seconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// While a call hold is open: the last moment that call can still pay.
    pub continues_call_until: Option<i64>,
    /// The standing allowance, when the node can open windows from one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowance: Option<AllowanceRoom>,
}

/// What a standing allowance can still open, at most, until it ends.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct AllowanceRoom {
    /// msat: a full day's cap for each started day the allowance still runs
    /// (a rolling daily cap can be used again every day), and with a weekly
    /// budget no more than the room left in it.
    pub room_msat: u64,
    /// When the allowance ends (unix seconds).
    pub ends_at: i64,
}

/// Reserved or held in `budget` and not yet settled or released, msat. A call
/// block in flight is both an open reservation and part of its hold's
/// remainder, so it is taken out of the hold. Never more than `used_msat`.
pub(crate) fn held_msat(budget: &GrantBudget) -> u64 {
    let reserved = |id: &str| -> u64 {
        budget
            .pending
            .get(id)
            .map_or(0, |by_recipient| by_recipient.values().fold(0u64, |s, m| s.saturating_add(*m)))
    };
    let pending = budget.pending.keys().fold(0u64, |s, id| s.saturating_add(reserved(id)));
    let holds = budget
        .call_reservations
        .values()
        .filter(|call| !call.closed)
        .fold(0u64, |s, call| {
            let in_flight = call.draws.keys().fold(0u64, |d, id| d.saturating_add(reserved(id)));
            s.saturating_add(call.status().remaining_msat.saturating_sub(in_flight))
        });
    pending.saturating_add(holds).min(budget.used_msat)
}

impl PairingService {
    /// The `spend` of `client_id`'s row for `viewer`: `None` = not shown
    /// (absent), `Some(None)` = known nothing (`null`), `Some(Some(_))` = the
    /// view. Shown on a viewer's own row, and on every row to the owner and
    /// to a pairing holding a verified owner device key. Never on other rows
    /// of a box without one, where the list itself stays open to every caller.
    pub fn spend_for_row(&self, viewer: ListViewer<'_>, client_id: &str) -> Option<Option<SpendView>> {
        let now = chrono::Utc::now().timestamp();
        let inner = self.lock();
        let own = matches!(viewer, ListViewer::Pairing(id) if id == client_id);
        let owner = match viewer {
            ListViewer::Owner => true,
            ListViewer::Pairing(id) => self.owner_device_keys(&inner).any(|k| k.client_id == id),
            ListViewer::Unbound => false,
        };
        if !own && !owner {
            return None;
        }
        Some(self.spend_view_in(&inner, client_id, now))
    }

    fn spend_view_in(&self, inner: &Inner, client_id: &str, now: i64) -> Option<SpendView> {
        let continuity = self.call_continuity_enabled();
        let ends = |g: &SpendGrant| g.expires_at.saturating_add(CALL_CONTINUITY_MAX_SECS);
        let mine = || inner.file.grants.iter().filter(|g| g.client_id == client_id);
        let live = mine().find(|g| g.is_live(now) && self.permits_spend_grant(inner, g));
        let kept = live.or_else(|| mine().find(|g| continuity && g.continues_call(now)));
        let allowance = self.allowance_room_in(inner, client_id, now);
        let (remaining, held, expires, until) = match kept {
            Some(grant) => {
                let budget = grant.budget.as_ref()?;
                let open = continuity && budget.has_open_call();
                let remaining = if live.is_some() { budget.remaining_msat() } else { 0 };
                (Some(remaining), Some(held_msat(budget)), Some(grant.expires_at), open.then(|| ends(grant)))
            }
            None if allowance.is_none() => return None,
            None => (None, None, None, None),
        };
        Some(SpendView {
            as_of: now,
            remaining_msat: remaining,
            held_msat: held,
            expires_at: expires,
            continues_call_until: until,
            allowance,
        })
    }

    fn allowance_room_in(&self, inner: &Inner, client_id: &str, now: i64) -> Option<AllowanceRoom> {
        if !self.standing_allowance_enabled() {
            return None;
        }
        let client = inner.file.clients.iter().find(|c| c.client_id == client_id)?;
        let allowance = inner.file.allowances.get(client_id)?;
        if allowance.epoch != client.epoch || allowance.terms.until <= now {
            return None;
        }
        // A rolling daily cap admits at most `daily_msat` in any 24 hours, and
        // windows committed before now roll off within the first of them, so
        // each started day left can open a full day's cap.
        let days = u64::try_from((allowance.terms.until - now + DAY_SECS - 1) / DAY_SECS).unwrap_or(0);
        let rolling = allowance.terms.daily_msat.saturating_mul(days);
        let room_msat = match allowance.weekly_room(&Default::default()) {
            Some(weekly) => weekly.min(rolling),
            None => rolling,
        };
        Some(AllowanceRoom { room_msat, ends_at: allowance.terms.until })
    }
}
