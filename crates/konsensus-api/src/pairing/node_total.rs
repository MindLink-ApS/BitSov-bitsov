//! One daily total for the whole node: 2,500 sats over any rolling 24 hours,
//! shared by every spend window the owner did not type at the console.
//!
//! Each standing allowance has its own daily cap, and each pairing its own
//! ledger. Without a shared total, two apps (or an app and an AI client, or
//! a pairing that was revoked and paired again) could each spend their own
//! cap on the same day. This ledger adds them up, node-wide.
//!
//! # What draws from it
//!
//! - every window a standing allowance opens: a console allowance
//!   (`konsensus pair-ticket --allow`, which is also how an AI client is
//!   given one) and a weekly budget an owner device approved;
//! - any other grant whose writer calls [`super::PairingFile::draw_node_total`]
//!   under the pairing lock before it publishes the grant (the owner-present
//!   self grant is meant to).
//!
//! What does not: spend grants the owner confirms at the console
//! (`konsensus grant`). The owner typed those at the box, and they stay
//! outside the total.
//!
//! # Counting
//!
//! The rule is the allowance ledger's: an entry counts its whole budget while
//! it can still spend, what it actually used once it has ended, and keeps
//! counting until 24 hours after the last moment it could have spent, plus
//! the longest call. A new window opens only if its budget fits what is left.
//! This may hold back sats that were not spent; it never lets more than the
//! total be spent in any 24 hours.
//!
//! # Durability and the clock
//!
//! The ledger is stored in the pairing file, so a restart cannot reset it. An
//! entry joins the ledger when its window opens and counts from then on, by
//! its own record, never by comparing when it opened with the clock: a window
//! opened while the clock was set back still counts. A clock moving backward
//! only keeps entries counting longer. Entries are merged, never dropped, and
//! a merged entry ends at the latest of its parts, so a clock that jumps
//! forward and comes back finds it counting again. Revoking a pairing, or
//! replacing an allowance, never removes what its windows spent.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::allowance::{CALL_TAIL_SECS, ROLLING_SECS};

/// The node-wide total over any rolling 24 hours: 2,500 sats.
pub const NODE_DAILY_TOTAL_MSAT: u64 = 2_500_000;

/// Advertised on `/api/v1/status`: this node enforces the shared total.
pub const CAPABILITY: &str = "node_daily_total_v1";

/// Stable reason code for a window refused because the total has no room.
pub const REASON: &str = "node_daily_total";

/// Most entries that may count at once. Windows stop counting after at most
/// two days and are then merged; reaching this means windows are being
/// opened far faster than any app needs, and no more open until older ones
/// stop counting.
pub const MAX_COUNTING_ENTRIES: usize = 2_048;

/// `op_id` of the entry that merges ended entries.
const AGGREGATE: &str = "earlier-spending";

/// `op_id` of the entry a start adds when the ledger on disk does not carry
/// this node's seal: the whole total, counted as spent at that start.
const UNSEALED: &str = "unsealed-ledger";

/// Domain of the ledger's seal.
const SEAL_DOMAIN: &str = "node-daily-total";

/// First store version that always holds the ledger once written.
const LEDGER_VERSION: u32 = 10;

/// Prefix for entries carried over from an allowance ledger that already
/// merged them, on the first write after an upgrade. Kept whether or not they
/// count then; one that does not is merged at once, at its own end.
const CARRIED: &str = "carried";

/// One window or grant, as the node-wide total counts it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TotalEntry {
    /// The spend grant's operation id.
    pub op_id: String,
    /// The pairing it was opened for (empty on a merged entry).
    pub client_id: String,
    /// Unix seconds when it opened. Recorded only; never used to decide
    /// whether it counts.
    pub opened_at: i64,
    /// Most it can still have spent, msat.
    pub committed_msat: u64,
    /// Unix seconds when it stopped being able to open new spending; absent
    /// while it still can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<i64>,
}

impl TotalEntry {
    /// Whether this entry still counts against the total at `now`.
    pub fn counts(&self, now: i64) -> bool {
        match self.ended_at {
            None => true,
            Some(end) => now < end.saturating_add(CALL_TAIL_SECS).saturating_add(ROLLING_SECS),
        }
    }
}

/// The node-wide ledger.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NodeDailyTotal {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<TotalEntry>,
    /// Seal over the entries (see [`super::state_seal`]), written by a start
    /// that holds the sealing key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<String>,
}

impl NodeDailyTotal {
    /// What all counting entries may have spent at `now`, with the entries
    /// named in `counted` counted at those amounts instead.
    pub fn committed_msat(&self, counted: &BTreeMap<String, u64>, now: i64) -> u64 {
        self.entries.iter().filter(|e| e.counts(now)).fold(0u64, |sum, e| {
            sum.saturating_add(counted.get(&e.op_id).copied().unwrap_or(e.committed_msat))
        })
    }

    /// Room left under the total at `now`, msat.
    pub fn room(&self, counted: &BTreeMap<String, u64>, now: i64) -> u64 {
        NODE_DAILY_TOTAL_MSAT.saturating_sub(self.committed_msat(counted, now))
    }

    /// Whether another entry may join at `now`.
    pub fn has_slot(&self, now: i64) -> bool {
        self.entries.iter().filter(|e| e.counts(now)).count() < MAX_COUNTING_ENTRIES
    }

    /// Merge ended entries that no longer count at `now` into one, unless
    /// `keep` still names them. Nothing is dropped.
    fn merge_old(&mut self, now: i64, keep: &BTreeSet<String>) {
        let (old, mut kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.entries)
            .into_iter()
            .partition(|e| e.ended_at.is_some() && !e.counts(now) && !keep.contains(&e.op_id));
        if let Some(first) = old.first() {
            let merged = old.iter().skip(1).fold(first.clone(), |acc, e| TotalEntry {
                op_id: AGGREGATE.to_string(),
                client_id: String::new(),
                opened_at: acc.opened_at.min(e.opened_at),
                committed_msat: acc.committed_msat.saturating_add(e.committed_msat),
                ended_at: acc.ended_at.max(e.ended_at),
            });
            kept.insert(
                0,
                TotalEntry {
                    op_id: AGGREGATE.to_string(),
                    client_id: String::new(),
                    ..merged
                },
            );
        }
        self.entries = kept;
    }
}

/// Why the node-wide total refused a draw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TotalRefusal {
    /// The total has less room than the draw.
    Full { remaining_msat: u64 },
    /// Too many entries count at once (see [`MAX_COUNTING_ENTRIES`]).
    TooMany,
}

impl super::PairingFile {
    /// The spend gate's check on an allowance window, at every use: the
    /// ledger holds exactly one entry for it, on its pairing, counting at
    /// least its budget while it can still open spending, and everything that
    /// counts at `now` adds up to no more than the total. The ledger is the
    /// one every write settles (see [`Self::settle_node_total`]); between
    /// writes it can only count more than the settled one, never less.
    pub(super) fn node_total_admits(&self, grant: &super::SpendGrant, now: i64) -> bool {
        let (Some(total), Some(budget)) = (self.daily_total.as_ref(), grant.budget.as_ref()) else {
            return false;
        };
        let mut rows = total.entries.iter().filter(|e| e.op_id == grant.op_id);
        let (Some(row), None) = (rows.next(), rows.next()) else {
            return false;
        };
        if row.client_id != grant.client_id || (row.ended_at.is_none() && row.committed_msat < budget.budget_msat) {
            return false;
        }
        total
            .entries
            .iter()
            .filter(|e| e.counts(now))
            .try_fold(0u64, |sum, e| sum.checked_add(e.committed_msat))
            .is_some_and(|sum| sum <= NODE_DAILY_TOTAL_MSAT)
    }

    /// Seal the ledger with `key`.
    pub(super) fn seal_node_total(&mut self, key: &[u8; 32]) {
        if let Some(total) = self.daily_total.as_mut() {
            total.seal = None;
            total.seal = Some(super::state_seal::seal(key, SEAL_DOMAIN, &*total));
        }
    }

    /// Check the ledger read from disk (written as `version`) against `key`.
    /// A ledger whose seal does not hold, or one missing from a store that
    /// holds it once written, was changed outside the node. A store holds it
    /// once written if its version says so, or if `marked`: its owner key
    /// history records that a keyed start sealed a ledger, or that history's
    /// own seal does not hold (so the record cannot be read as absent). On a
    /// failure the whole total is counted as spent from `now`, so no allowance window opens
    /// or pays until that has passed. What the ledger held is kept. Grants
    /// the owner confirms stay outside the total. Returns whether it failed.
    pub(super) fn verify_node_total(&mut self, key: &[u8; 32], version: u32, marked: bool, now: i64) -> bool {
        let failed = match self.daily_total.as_ref() {
            Some(total) => {
                let unsealed = NodeDailyTotal { seal: None, ..total.clone() };
                !super::state_seal::holds(key, SEAL_DOMAIN, &unsealed, total.seal.as_deref())
            }
            // A store from before the ledger (any version below it, the
            // owner key history's included) starts it from the allowances.
            // Setting the version back does not make a ledger a keyed start
            // sealed into an upgrade.
            None => version >= LEDGER_VERSION || marked,
        };
        if failed {
            if self.daily_total.is_none() {
                self.settle_node_total(now);
            }
            let total = self.daily_total.get_or_insert_with(Default::default);
            total.seal = None;
            total.entries.push(TotalEntry {
                op_id: UNSEALED.to_string(),
                client_id: String::new(),
                opened_at: now,
                committed_msat: NODE_DAILY_TOTAL_MSAT,
                ended_at: Some(now),
            });
        }
        failed
    }

    /// The node-wide ledger, brought up to date at `now` (see
    /// [`Self::settle_node_total`]) on a copy, for reads.
    pub fn node_total_at(&self, now: i64) -> NodeDailyTotal {
        let mut copy = self.clone();
        copy.settle_node_total(now);
        copy.daily_total.unwrap_or_default()
    }

    /// Room left under the node-wide total at `now`, msat.
    pub fn node_total_room(&self, now: i64) -> u64 {
        self.node_total_at(now).room(&BTreeMap::new(), now)
    }

    /// Draw `msat` from the node-wide total for the grant `op_id` of
    /// `client_id`, which the caller is about to publish under the same
    /// pairing lock. Refuses, writing nothing, if it does not fit. The entry
    /// then follows the grant: it counts the whole draw while the grant is
    /// live, what the grant used once it has ended, and the whole draw if the
    /// grant is revoked or gone. Not for allowance windows, which join by
    /// themselves.
    pub fn draw_node_total(
        &mut self,
        op_id: &str,
        client_id: &str,
        msat: u64,
        now: i64,
    ) -> Result<(), TotalRefusal> {
        self.settle_node_total(now);
        let total = self.daily_total.get_or_insert_with(Default::default);
        if !total.has_slot(now) {
            return Err(TotalRefusal::TooMany);
        }
        let remaining = total.room(&BTreeMap::new(), now);
        if msat > remaining {
            return Err(TotalRefusal::Full { remaining_msat: remaining });
        }
        total.entries.retain(|e| e.op_id != op_id);
        total.entries.push(TotalEntry {
            op_id: op_id.to_string(),
            client_id: client_id.to_string(),
            opened_at: now,
            committed_msat: msat,
            ended_at: None,
        });
        Ok(())
    }

    /// Bring the node-wide ledger up to date with the allowance ledgers and
    /// the grants, at `now`:
    ///
    /// - a store from before the total existed starts from every allowance
    ///   window, merged ones included, whether or not it counts at `now`: a
    ///   clock that is ahead at the upgrade and then corrected must find the
    ///   merged spending counting here as it does in its allowance;
    /// - every allowance window is recorded, and follows its allowance's
    ///   ledger (which already settles renewals, ends and late settlements);
    /// - any other entry follows its grant: ended at the grant's end with
    ///   what it used, or, if the grant was revoked or is gone, ended now
    ///   with everything it could have spent;
    /// - ended entries that no longer count, and that no allowance still
    ///   records, are merged.
    pub(super) fn settle_node_total(&mut self, now: i64) {
        let first_run = self.daily_total.is_none();
        let Self {
            allowances,
            grants,
            daily_total,
            ..
        } = self;
        let total = daily_total.get_or_insert_with(Default::default);
        if first_run {
            for (client_id, allowance) in allowances.iter() {
                for window in &allowance.windows {
                    if window.op_id == super::allowance::AGGREGATE_WINDOW {
                        total.entries.push(TotalEntry {
                            op_id: format!("{CARRIED}:{client_id}"),
                            client_id: client_id.clone(),
                            opened_at: window.opened_at,
                            committed_msat: window.committed_msat,
                            ended_at: window.ended_at,
                        });
                    }
                }
            }
        }
        let mut recorded = BTreeSet::new();
        for (client_id, allowance) in allowances.iter() {
            for window in &allowance.windows {
                if window.op_id == super::allowance::AGGREGATE_WINDOW {
                    continue;
                }
                recorded.insert(window.op_id.clone());
                // A provider can settle a payment above its reservation: a
                // window counts at least what its grant has used, never less.
                let used = grants
                    .iter()
                    .find(|g| g.op_id == window.op_id)
                    .and_then(|g| g.budget.as_ref())
                    .map_or(0, |b| b.used_msat);
                let committed_msat = window.committed_msat.max(used);
                match total.entries.iter_mut().find(|e| e.op_id == window.op_id) {
                    Some(entry) => {
                        entry.committed_msat = committed_msat;
                        entry.ended_at = window.ended_at;
                    }
                    None => total.entries.push(TotalEntry {
                        op_id: window.op_id.clone(),
                        client_id: client_id.clone(),
                        opened_at: window.opened_at,
                        committed_msat,
                        ended_at: window.ended_at,
                    }),
                }
            }
        }
        for entry in total
            .entries
            .iter_mut()
            .filter(|e| {
                !recorded.contains(&e.op_id) && e.op_id != AGGREGATE && e.op_id != UNSEALED && !e.op_id.starts_with(CARRIED)
            })
        {
            let grant = grants.iter().find(|g| g.op_id == entry.op_id && g.client_id == entry.client_id);
            match grant.and_then(|g| g.budget.as_ref().map(|b| (g, b))) {
                // A live grant counts at least what it has used: a settlement
                // above its reservation raises the draw.
                Some((grant, budget)) if grant.is_live(now) => {
                    entry.committed_msat = entry.committed_msat.max(budget.used_msat);
                }
                Some((grant, budget)) => {
                    if entry.ended_at.is_none() {
                        entry.ended_at = Some(grant.expires_at.min(now));
                        entry.committed_msat = entry.committed_msat.min(budget.used_msat);
                    }
                    // A settlement above the reservation raises it; a
                    // release never lowers it again.
                    entry.committed_msat = entry.committed_msat.max(budget.used_msat);
                }
                None => {
                    if entry.ended_at.is_none() {
                        entry.ended_at = Some(now);
                    }
                }
            }
        }
        total.merge_old(now, &recorded);
    }
}
