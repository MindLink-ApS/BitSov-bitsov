//! What a paired client can still pay, for its row in the device list
//! (`GET /pair`): "Can still pay up to {amount} until {time}".
//!
//! Every number is an upper bound on what can still leave through that
//! pairing, as of `as_of`: what is reserved or held counts as able to leave,
//! and nothing is rounded here (the app rounds up). A spend after the read can
//! only lower what is left; a refusal only moves money back from held to
//! remaining, so the sum never rises without an owner action.

use serde::Serialize;

use super::{Inner, ListViewer, PairingService, CALL_CONTINUITY_MAX_SECS};
use crate::spend_budget::{BoxRoom, GrantBudget};

const DAY_SECS: i64 = 24 * 60 * 60;

/// The `spend` object of one device-list row.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SpendView {
    /// Node unix seconds when this was read.
    pub as_of: i64,
    /// Budget not yet reserved, msat, summed over the pairing's live grants.
    /// `0` once only a call continuing past its grant's end is left.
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
    /// Each grant behind the sums, so the app can say when each part ends:
    /// `remaining_msat` and `held_msat` are exactly the sums of these.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<SpendPart>,
    /// What the whole box may still spend, over all its paired apps. Where it
    /// is less than `remaining_msat`, it is what holds this pairing back.
    pub box_room: BoxRoom,
}

/// Where a part of the spend comes from.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SpendSource {
    /// A grant the owner approved.
    Grant,
    /// A window opened from the standing allowance.
    Allowance,
}

/// One grant that can still pay.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct SpendPart {
    pub source: SpendSource,
    /// Budget not yet reserved, msat; `0` when only a continuing call is left.
    pub remaining_msat: u64,
    /// Reserved or held, msat, as in [`SpendView::held_msat`].
    pub held_msat: u64,
    /// When this grant ends (unix seconds).
    pub expires_at: i64,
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

/// Reserved or held in `budget` and not yet settled or released, msat: the
/// sum of its open reservations. An open call hold is itself one (under the
/// call's id), and a block drawn from it moves its amount out of the hold
/// into its own reservation, so every msat is counted once. Never more than
/// `used_msat`.
pub(crate) fn held_msat(budget: &GrantBudget) -> u64 {
    budget
        .pending
        .values()
        .flat_map(|by_recipient| by_recipient.values())
        .fold(0u64, |s, m| s.saturating_add(*m))
        .min(budget.used_msat)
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

    /// Sums every grant of the pairing that can still pay: a standing
    /// allowance window replaces only earlier windows, so an owner-approved
    /// grant and a window can both be live. Each sum is an upper bound.
    fn spend_view_in(&self, inner: &Inner, client_id: &str, now: i64) -> Option<SpendView> {
        let continuity = self.call_continuity_enabled();
        let mut seen = false;
        let (mut remaining, mut held) = (0u64, 0u64);
        let (mut expires, mut until) = (None::<i64>, None::<i64>);
        let mut parts = Vec::new();
        for grant in inner.file.grants.iter().filter(|g| g.client_id == client_id) {
            let live = grant.is_live(now) && self.permits_spend_grant(inner, grant);
            // A grant replaced or revoked while a block was in flight is
            // kept, inert, only until that block settles: what it still has
            // reserved can still leave, so it is held until then.
            let continuing = continuity && grant.continues_call(now);
            let settling = !continuing && grant.settles_in_flight_block(now);
            if !live && !settling && !continuing {
                continue;
            }
            // `is_live`, `continues_call` and `settles_in_flight_block` all
            // require a budget.
            let Some(budget) = grant.budget.as_ref() else { continue };
            seen = true;
            // A weekly budget's window counts what the bounds in effect let it spend.
            let bounded = self
                .bounded_window_remaining(&inner.file, grant, now)
                .map(|(room, _)| room);
            let part_remaining = if live {
                bounded.unwrap_or_else(|| budget.remaining_msat())
            } else {
                0
            };
            let part_held = held_msat(budget);
            if live {
                expires = expires.max(Some(grant.expires_at));
            }
            remaining = remaining.saturating_add(part_remaining);
            held = held.saturating_add(part_held);
            parts.push(SpendPart {
                source: if grant.granted_by == super::allowance::ALLOWANCE_GRANTED_BY {
                    SpendSource::Allowance
                } else {
                    SpendSource::Grant
                },
                remaining_msat: part_remaining,
                held_msat: part_held,
                expires_at: grant.expires_at,
            });
            // A settling grant's call was closed or moved on: only its block
            // in flight remains, which `held` already counts.
            if continuity && !settling && budget.has_open_call() {
                until = until.max(Some(grant.expires_at.saturating_add(CALL_CONTINUITY_MAX_SECS)));
            }
        }
        let allowance = self.allowance_room_in(inner, client_id, now);
        if !seen && allowance.is_none() {
            return None;
        }
        Some(SpendView {
            as_of: now,
            remaining_msat: seen.then_some(remaining),
            held_msat: seen.then_some(held),
            expires_at: expires,
            continues_call_until: until,
            allowance,
            parts,
            box_room: self.box_room_in(&inner.file, now),
        })
    }

    fn allowance_room_in(&self, inner: &Inner, client_id: &str, now: i64) -> Option<AllowanceRoom> {
        let client = inner.file.clients.iter().find(|c| c.client_id == client_id)?;
        let allowance = inner.file.allowances.get(client_id)?;
        // Shown exactly when it can open a window: a weekly budget an owner
        // device approved does so with the standing-allowance switch off too.
        if allowance.terms.until <= now
            || !self.allowance_opens_windows(inner, client, allowance, now)
        {
            return None;
        }
        // A rolling daily cap admits at most `daily_msat` in any 24 hours, and
        // windows committed before now roll off within the first of them, so
        // each started day left can open a full day's cap.
        let days = u64::try_from((allowance.terms.until - now + DAY_SECS - 1) / DAY_SECS).unwrap_or(0);
        let limit = allowance.limit(&self.spend_bounds());
        let rolling = limit.daily_msat.saturating_mul(days);
        let room_msat = match allowance.weekly_room_within(&Default::default(), limit.weekly_msat) {
            Some(weekly) => weekly.min(rolling),
            None => rolling,
        };
        Some(AllowanceRoom { room_msat, ends_at: allowance.terms.until })
    }
}
