//! Budget-scoped, short-lived spend grants (G1).
//!
//! # Why a grant carries a budget and a clock, not just a scope
//!
//! A grant that says only "this client may spend for 30 days" is a durable
//! admission object: something that can be seized, sold or administered, and
//! whose worth grows with the wallet behind it. Doctrine says there is no such
//! object. So a spend grant is now a **metered allowance**:
//!
//! - an absolute expiry the owner chose, never more than
//!   [`MAX_SPEND_GRANT_TTL_SECS`] (24 hours) after it was written;
//! - a total budget in millisatoshis;
//! - optional per-recipient budgets;
//! - a per-call maximum.
//!
//! The node debits the budget **before** it creates or pays any invoice, under
//! the same mutex that guards the pairing store, so two concurrent calls can
//! never both spend the last sats. A refusal is `budget_exceeded` and nothing
//! was dispatched.
//!
//! # Reserve, then resolve (the #80 rule)
//!
//! A debit is a reservation of the full amount the call may pay. It resolves
//! only when the outcome is known:
//!
//! - **settled** — the reservation shrinks (or grows) to the amount the
//!   provider reported;
//! - **refused before dispatch, or confirmed failed** — released;
//! - **unknown** (transport loss, in-flight at timeout, a crash in between) —
//!   kept. The tally can over-count, never under-count.
//!
//! # Persistence without extension
//!
//! Budget numbers live in the pairing store so a restart cannot reset the
//! tally. The expiry is absolute Unix time, so a restart cannot extend it
//! either, and an expired grant is removed on every write and by a periodic
//! sweep rather than lingering on disk.

use std::collections::{BTreeMap, BTreeSet};

use rand::Rng;
use serde::{Deserialize, Serialize};

mod bounds;
mod calls;
pub use bounds::{BoxRoom, SpendBounds, SpendBoundsView, SpendLimit, BOX_TOTAL_CAPABILITY, SPEND_BOUNDS_CAPABILITY};
pub use calls::{CallSpend, CallSpendStatus, CallSpendTerms, CALL_MAX_MINUTES};
pub(crate) use calls::{CallPayment, CALL_CLOSING_MSAT};

/// Capability advertised on `/api/v1/status` once this node meters grants.
pub const CAPABILITY: &str = "spend_budget_grant_v1";

/// Per-approval identity in relation-intent responses and recipient grant views.
pub const RELATION_ENVELOPE_ID_CAPABILITY: &str = "relation_envelope_id_v1";

/// `GET /api/v1/status` advertises this when a paired client can pay a first
/// contact through a one-time first-contact grant (see [`FirstContactGrant`]).
pub const FIRST_CONTACT_CAPABILITY: &str = "first_contact_grant_v1";

/// How long the owner's one-time first-contact confirmation stays usable.
/// Long enough to send right after confirming, short enough that an
/// unused confirmation does not linger as standing authority.
pub const FIRST_CONTACT_APPROVAL_WINDOW_SECS: i64 = 5 * 60;
pub const FIRST_CONTACT_GRANT_TTL_SECS: i64 = FIRST_CONTACT_APPROVAL_WINDOW_SECS;

/// Largest first contact (admission + first message) a grant may cover:
/// F1's aggregate safety ceiling for first contact, 100 sats.
pub const FIRST_CONTACT_MAX_MSAT: u64 = 100_000;

/// The owner's one-time OK to pay a first contact to exactly one recipient,
/// for at most `max_total_msat` (admission, first message, and both routing fees).
///
/// First contact is never paid from a budget on its own: every new contact
/// needs one of these, issued only while the client holds a live budget grant
/// and only within that budget. It is single-use, expires after
/// [`FIRST_CONTACT_GRANT_TTL_SECS`] (or with the budget grant, if sooner),
/// lives in memory only and is never persisted, so a restart drops it.
/// Paying it still debits the budget grant, once, for what actually settled.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirstContactGrant {
    /// Provenance of a device approval; absent on the unchanged console path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted_by: Option<String>,
    /// Canonical recipient key (lowercase hex node id).
    pub recipient: String,
    /// Admission plus first message and approved routing fees, msat.
    pub max_total_msat: u64,
    /// Absolute expiry, unix seconds.
    pub expires_at: i64,
}

/// Read-only observation, never a credential or authority to dispatch a payment.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FirstContactApprovalState {
    Pending,
    Approved,
    Consumed,
    Expired,
}

#[derive(Debug, Serialize)]
pub struct FirstContactApprovalStatus {
    /// The exact budget operation passed to `konsensus approve ... --op`.
    pub grant_op_id: String,
    pub recipient: String,
    pub state: FirstContactApprovalState,
    /// Suggested maximum app wait for the owner, independent of quote expiry.
    pub approval_window_secs: i64,
    /// Reviewed terms, present after approval (also for consumed/expired states).
    pub approval: Option<FirstContactGrant>,
}

/// Who set a grant's per-call term ([`GrantBudget::per_call_source`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PerCallSource {
    /// The owner approved it (console or allowance grant).
    Owner,
    /// The node wrote it (relation grant).
    System,
}

/// Ceiling for every non-payment call (including fan-out and routing fees),
/// except a first contact the owner confirmed: that call is bounded by its
/// approved total instead ([`GrantBudget::first_contact_per_call_max_msat`]).
pub const MESSAGING_PER_CALL_MAX_MSAT: u64 = 6_000;

/// Longest a spend grant may live: 24 hours. Also the default.
pub const MAX_SPEND_GRANT_TTL_SECS: i64 = 24 * 3600;

/// Shortest a spend grant may live. Below a minute the owner's command would
/// race the grant's own expiry.
pub const MIN_SPEND_GRANT_TTL_SECS: i64 = 60;

/// Sanity ceiling on a budget: 1 BTC, the same bound keysend applies.
pub const MAX_GRANT_BUDGET_MSAT: u64 = 100_000_000_000;

/// Most per-recipient budgets one grant may carry.
pub const MAX_RECIPIENT_BUDGETS: usize = 256;

/// Owner-selected circuit breakers. Zero is invalid, never an off switch.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BreakerLimits {
    pub max_payments_per_minute: u64,
    pub max_payments_per_hour: u64,
    pub max_consecutive_failures: u64,
    pub max_msat_per_10_minutes: u64,
}

impl Default for BreakerLimits {
    fn default() -> Self {
        Self {
            max_payments_per_minute: 10,
            max_payments_per_hour: 60,
            max_consecutive_failures: 5,
            max_msat_per_10_minutes: 1_000_000,
        }
    }
}

impl BreakerLimits {
    /// Existing grants must retain the allowance the owner already approved.
    pub fn legacy() -> Self {
        Self {
            max_payments_per_minute: u64::MAX,
            max_payments_per_hour: u64::MAX,
            max_consecutive_failures: u64::MAX,
            max_msat_per_10_minutes: u64::MAX,
        }
    }

    pub(crate) fn valid(&self) -> bool {
        self.max_payments_per_minute > 0
            && self.max_payments_per_hour > 0
            && self.max_consecutive_failures > 0
            && self.max_msat_per_10_minutes > 0
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BreakerBucket {
    payments: u64,
    msat: u64,
}

/// Durable rolling history, at most 3600 one-second buckets. Future buckets
/// are retained on clock rollback; advancing time never resurrects capacity.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BreakerState {
    buckets: BTreeMap<i64, BreakerBucket>,
    last_at: Option<i64>,
    consecutive_failures: u64,
    paused: bool,
    /// Last observed rolling refusal; no payment authority is created by recording it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_refusal: Option<(String, i64)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BreakerStatus {
    pub limits: BreakerLimits,
    pub payments_last_minute: u64,
    pub payments_last_hour: u64,
    pub reserved_msat_last_10_minutes: u64,
    pub consecutive_failures: u64,
    pub unresolved_payments: u64,
    pub paused: bool,
}

impl BreakerState {
    /// Every reservation the rolling history holds: when, and how much.
    pub(crate) fn reservations(&self) -> impl Iterator<Item = (i64, u64)> + '_ {
        self.buckets.iter().map(|(at, bucket)| (*at, bucket.msat))
    }
}

/// What the owner approves: the numbers that bound one budget window.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GrantTerms {
    #[serde(default)]
    pub breakers: BreakerLimits,
    /// Exclusive payee set. None preserves legacy behavior; Some(empty) denies all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payee_allowlist: Option<BTreeSet<String>>,

    /// Explicit authority for LSP deductions, charged to this SAME budget.
    /// Ordinary message grants never imply liquidity-purchase authority.
    #[serde(default)]
    pub allow_liquidity_fees: bool,
    /// Total the client may spend inside the window, in millisatoshis.
    pub budget_msat: u64,
    /// Most one API call may reserve, in millisatoshis. A room message is one
    /// call, so this bounds the whole fan-out, not each member.
    pub per_call_max_msat: u64,
    /// Optional per-recipient budgets, keyed by lowercase hex: a node id for
    /// messages and files, a Lightning pubkey for pay and keysend. A recipient
    /// without an entry is bounded by the total only.
    #[serde(default)]
    pub per_recipient_msat: BTreeMap<String, u64>,
    /// Lifetime in seconds, counted from the moment the owner grants it.
    pub ttl_secs: i64,
}

impl GrantTerms {
    /// A budget for the default (and maximum) window: 24 hours, per-call max
    /// equal to the whole budget, no per-recipient budgets.
    pub fn new(budget_msat: u64) -> Self {
        Self {
            breakers: BreakerLimits::default(),
            payee_allowlist: None,
            allow_liquidity_fees: false,
            budget_msat,
            per_call_max_msat: budget_msat,
            per_recipient_msat: BTreeMap::new(),
            ttl_secs: MAX_SPEND_GRANT_TTL_SECS,
        }
    }

    /// Narrow the window.
    pub fn for_secs(mut self, ttl_secs: i64) -> Self {
        self.ttl_secs = ttl_secs;
        self
    }

    /// Narrow the per-call maximum.
    pub fn per_call(mut self, max_msat: u64) -> Self {
        self.per_call_max_msat = max_msat;
        self
    }

    /// Add a per-recipient budget.
    pub fn recipient(mut self, key: &str, budget_msat: u64) -> Self {
        self.per_recipient_msat.insert(key.to_string(), budget_msat);
        self
    }

    /// Check every bound and canonicalise recipient keys. A term the node
    /// cannot enforce as written is refused, never silently widened.
    pub fn normalized(self) -> Result<Self, String> {
        if !self.breakers.valid() {
            return Err("all circuit breaker limits must be greater than zero".into());
        }
        if self.budget_msat == 0 {
            return Err("the budget must be greater than zero".into());
        }
        if self.budget_msat > MAX_GRANT_BUDGET_MSAT {
            return Err(format!(
                "the budget exceeds the {MAX_GRANT_BUDGET_MSAT} msat ceiling"
            ));
        }
        if !(MIN_SPEND_GRANT_TTL_SECS..=MAX_SPEND_GRANT_TTL_SECS).contains(&self.ttl_secs) {
            return Err(format!(
                "a spend grant lasts between {MIN_SPEND_GRANT_TTL_SECS} s and \
                 {MAX_SPEND_GRANT_TTL_SECS} s (24 h)"
            ));
        }
        if self.per_call_max_msat == 0 || self.per_call_max_msat > self.budget_msat {
            return Err("the per-call maximum must be between 1 msat and the budget".into());
        }
        if self.per_recipient_msat.len() > MAX_RECIPIENT_BUDGETS {
            return Err(format!(
                "at most {MAX_RECIPIENT_BUDGETS} per-recipient budgets"
            ));
        }
        let payee_allowlist = self
            .payee_allowlist
            .as_ref()
            .map(|payees| {
                if payees.len() > MAX_RECIPIENT_BUDGETS {
                    return Err(format!("at most {MAX_RECIPIENT_BUDGETS} allowed payees"));
                }
                payees
                    .iter()
                    .map(|key| {
                        canonical_recipient(key).ok_or_else(|| {
                            format!("payee {key:?} is not a node id or Lightning pubkey")
                        })
                    })
                    .collect::<Result<BTreeSet<_>, String>>()
            })
            .transpose()?;
        let mut per_recipient = BTreeMap::new();
        for (key, cap) in self.per_recipient_msat {
            let key = canonical_recipient(&key)
                .ok_or_else(|| format!("recipient {key:?} is not a node id or Lightning pubkey"))?;
            if cap == 0 || cap > self.budget_msat {
                return Err(format!(
                    "the budget for {key} must be between 1 msat and the total budget"
                ));
            }
            if per_recipient.insert(key.clone(), cap).is_some() {
                return Err(format!("recipient {key} is listed twice"));
            }
        }
        Ok(Self {
            payee_allowlist,
            per_recipient_msat: per_recipient,
            ..self
        })
    }
}

/// A recipient key as the ledger stores it: lowercase hex of a 32-byte node id
/// or a 33-byte compressed Lightning pubkey.
pub fn canonical_recipient(key: &str) -> Option<String> {
    let key = key.trim().to_ascii_lowercase();
    let ok = matches!(key.len(), 64 | 66) && key.bytes().all(|b| b.is_ascii_hexdigit());
    ok.then_some(key)
}

/// The live meter on a grant: its terms plus what has been reserved or spent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GrantBudget {
    #[serde(default = "BreakerLimits::legacy")]
    pub breakers: BreakerLimits,
    #[serde(default)]
    pub breaker_state: BreakerState,
    /// Successful device resets in the rolling day. Console resets never clear this.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) device_breaker_resets: Vec<DeviceBreakerReset>,
    /// Changes on every owner reset, even when later counters repeat exactly.
    #[serde(default)]
    pub(crate) breaker_reset_generation: u64,
    /// Payment identities consumed for this grant's entire lifetime, including failures.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub payment_ids: BTreeSet<String>,
    /// Exclusive payee set. None preserves legacy behavior; Some(empty) denies all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payee_allowlist: Option<BTreeSet<String>>,

    #[serde(default)]
    pub allow_liquidity_fees: bool,
    /// Total budget, msat.
    pub budget_msat: u64,
    /// Stored owner-approved per-payment maximum, msat: the value the owner
    /// saw and approved. Calls are bounded by it; every other payment is
    /// also held to the messaging cap ([`Self::messaging_per_call_max_msat`]).
    pub per_call_max_msat: u64,
    /// Accepted and ignored: an earlier development format recorded a
    /// separate per-payment choice here. Dropped on the next write.
    #[serde(default, skip_serializing, rename = "owner_per_payment")]
    ignored_owner_per_payment: Option<serde_json::Value>,
    /// Per-recipient budgets, msat.
    #[serde(default)]
    pub per_recipient_msat: BTreeMap<String, u64>,
    /// Settled plus still-reserved (including unknown outcomes), msat.
    pub used_msat: u64,
    /// The same, per recipient.
    #[serde(default)]
    pub used_by_recipient: BTreeMap<String, u64>,
    /// Outstanding reservations; terminal resolution consumes each recipient once.
    #[serde(default)]
    pub pending: BTreeMap<String, BTreeMap<String, u64>>,
    /// Written atomically with the debit, before async operation attachment.
    #[serde(default)]
    pub operation_links: BTreeMap<String, OperationReservationLink>,
    /// Call-sized holds and child payment identities, committed with the debit.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub call_reservations: BTreeMap<String, CallSpend>,
    /// A relation grant (device-signed `RelationIntent`s): only recipients
    /// with a live envelope may be paid. Everyone else is refused, rather than
    /// falling through to the total as in an owner console grant.
    #[serde(default)]
    pub recipients_only: bool,
    /// Relation grants: the most one act may pay each recipient, msat.
    #[serde(default)]
    pub per_act_max_by_recipient: BTreeMap<String, u64>,
    /// Relation grants: when each recipient's envelope ends, unix seconds.
    #[serde(default)]
    pub recipient_expires_at: BTreeMap<String, i64>,
    /// Latest accepted envelope identity per recipient. Missing legacy IDs stay unknown.
    #[serde(default)]
    pub envelope_id_by_recipient: BTreeMap<String, String>,
}

/// Durable, bounded reset audit metadata. Signed terms stay in the approval operation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeviceBreakerReset {
    pub at: i64,
    pub approver_key_id: String,
    pub approval_op_id: String,
}

impl GrantBudget {
    /// A fresh meter for approved terms.
    pub fn from_terms(terms: &GrantTerms) -> Self {
        Self {
            breakers: terms.breakers.clone(),
            breaker_state: BreakerState::default(),
            device_breaker_resets: Vec::new(),
            breaker_reset_generation: 0,
            payment_ids: BTreeSet::new(),
            payee_allowlist: terms.payee_allowlist.clone(),
            allow_liquidity_fees: terms.allow_liquidity_fees,
            budget_msat: terms.budget_msat,
            per_call_max_msat: terms.per_call_max_msat,
            ignored_owner_per_payment: None,
            per_recipient_msat: terms.per_recipient_msat.clone(),
            used_msat: 0,
            used_by_recipient: BTreeMap::new(),
            pending: BTreeMap::new(),
            operation_links: BTreeMap::new(),
            call_reservations: BTreeMap::new(),
            recipients_only: false,
            per_act_max_by_recipient: BTreeMap::new(),
            recipient_expires_at: BTreeMap::new(),
            envelope_id_by_recipient: BTreeMap::new(),
        }
    }

    /// Lower the budget and the per-payment maximum to these, where they are
    /// higher. What was used stays used.
    pub(crate) fn lower_to(&mut self, budget_msat: u64, per_payment_msat: u64) {
        self.budget_msat = self.budget_msat.min(budget_msat);
        self.per_call_max_msat = self.per_call_max_msat.min(per_payment_msat);
    }

    /// An empty relation grant; envelopes are added by [`Self::open_envelope`].
    pub fn relations() -> Self {
        Self {
            recipients_only: true,
            ..Self::from_terms(&GrantTerms::new(0))
        }
    }

    /// Open (or renew) one recipient's envelope: `budget_msat` more than it has
    /// already used, at most `per_act_max_msat` per act, until `expires_at`.
    /// Never lowers what another recipient may still spend. Returns a fresh random
    /// approval identity, replacing only this recipient's previous identity.
    pub fn open_envelope(
        &mut self,
        recipient: &str,
        budget_msat: u64,
        per_act_max_msat: u64,
        expires_at: i64,
    ) -> String {
        let mut random_id = [0u8; 16];
        rand::rng().fill_bytes(&mut random_id);
        let envelope_id = hex::encode(random_id);
        self.envelope_id_by_recipient
            .insert(recipient.to_string(), envelope_id.clone());
        let used = self.used_by_recipient.get(recipient).copied().unwrap_or(0);
        let old_left = self
            .per_recipient_msat
            .get(recipient)
            .map(|cap| cap.saturating_sub(used))
            .unwrap_or(0);
        self.per_recipient_msat
            .insert(recipient.to_string(), used.saturating_add(budget_msat));
        self.per_act_max_by_recipient
            .insert(recipient.to_string(), per_act_max_msat);
        self.recipient_expires_at
            .insert(recipient.to_string(), expires_at);
        // The total is what was used plus what every envelope has left.
        self.budget_msat = self
            .budget_msat
            .saturating_sub(old_left)
            .saturating_add(budget_msat);
        self.per_call_max_msat = self.budget_msat.min(MESSAGING_PER_CALL_MAX_MSAT);
        envelope_id
    }

    /// Relation grants: refuse any charge outside a live envelope, or above
    /// its per-act maximum. A no-op for owner console grants.
    fn check_envelopes(
        &self,
        per_recipient: &BTreeMap<&str, u64>,
        now: i64,
    ) -> Result<(), BudgetRefusal> {
        if !self.recipients_only {
            return Ok(());
        }
        for (recipient, amount) in per_recipient {
            let live = self
                .recipient_expires_at
                .get(*recipient)
                .is_some_and(|expires| *expires > now);
            if !live {
                return Err(BudgetRefusal::Recipient {
                    recipient: recipient.to_string(),
                    remaining_msat: 0,
                });
            }
            let per_act = self
                .per_act_max_by_recipient
                .get(*recipient)
                .copied()
                .unwrap_or(0);
            if *amount > per_act {
                return Err(BudgetRefusal::PerCall { max_msat: per_act });
            }
        }
        Ok(())
    }

    /// [`Self::check_envelopes`] for one whole act of `act_msat` to
    /// `recipient`: a repriced message is held to the envelope's per-act
    /// maximum at its full amount, not at its top-up.
    pub(crate) fn check_envelope_act(
        &self,
        recipient: &str,
        act_msat: u64,
        now: i64,
    ) -> Result<(), BudgetRefusal> {
        self.check_envelopes(&BTreeMap::from([(recipient, act_msat)]), now)
    }

    /// Whether every recipient still has a live envelope at `now`. Always
    /// true for an owner console grant, whose only deadline is the grant's.
    pub fn envelopes_live<'a>(
        &self,
        mut recipients: impl Iterator<Item = &'a String>,
        now: i64,
    ) -> bool {
        !self.recipients_only
            || recipients.all(|r| self.recipient_expires_at.get(r).is_some_and(|at| *at > now))
    }

    /// [`Self::reserve`], first holding a relation grant to its envelopes.
    pub fn reserve_at(&mut self, charges: &[Charge], now: i64) -> Result<(), BudgetRefusal> {
        self.reserve_bounded(charges, None, true, now)
    }

    /// [`Self::reserve_at`] for part of a first contact the owner confirmed,
    /// already held to [`Self::first_contact_per_call_max_msat`] by the
    /// caller. The stored per-call term binds only where the owner set it;
    /// every other bound applies as for any reservation.
    pub(crate) fn reserve_first_contact_at(
        &mut self,
        charges: &[Charge],
        now: i64,
    ) -> Result<(), BudgetRefusal> {
        let owner_per_call = self.per_call_source() == PerCallSource::Owner;
        self.reserve_bounded(charges, None, owner_per_call, now)
    }

    /// [`Self::reserve_at`] for a call's hold or offer. `per_payment_msat` is
    /// the most any single payment the reservation funds may carry: a hold's
    /// pinned per-block ceiling (block price plus routing fee), or an offer's
    /// own all-in amount. It replaces the messaging cap, never the owner's
    /// per-payment maximum (see [`Self::call_per_payment_max_msat`]), and a
    /// relation envelope's per-act maximum is checked against it. Budget,
    /// recipient budgets and breakers apply as for any other reservation.
    pub(crate) fn reserve_call_at(
        &mut self,
        charges: &[Charge],
        per_payment_msat: u64,
        now: i64,
    ) -> Result<(), BudgetRefusal> {
        self.reserve_bounded(charges, Some(per_payment_msat), false, now)
    }

    /// The most one call payment (a hold's block or an offer) may carry, msat:
    /// the stored per-payment maximum the owner approved. The messaging cap
    /// does not bind a call; the call's pinned per-block ceiling (and an
    /// offer's own cap) bound it as well. A grant stored before approvals
    /// kept the real value holds the clamped messaging cap, so it binds calls
    /// at that cap until it is issued again. A relation grant answers `None`:
    /// each envelope's per-act maximum bounds it instead
    /// (see [`Self::check_envelopes`]).
    pub fn call_per_payment_max_msat(&self) -> Option<u64> {
        (!self.recipients_only).then_some(self.per_call_max_msat)
    }

    /// Keep `other`'s latest refusal observation, never its counters.
    pub(crate) fn keep_refusal_observation(&mut self, other: &Self) {
        self.breaker_state.last_refusal = other.breaker_state.last_refusal.clone();
    }

    /// One call payment must fit the owner's per-payment limit.
    fn check_call_payment(&self, per_payment_msat: u64) -> Result<(), BudgetRefusal> {
        match self.call_per_payment_max_msat() {
            Some(max_msat) if per_payment_msat > max_msat => {
                Err(BudgetRefusal::PerCall { max_msat })
            }
            _ => Ok(()),
        }
    }

    fn reserve_bounded(
        &mut self,
        charges: &[Charge],
        per_payment_msat: Option<u64>,
        per_call_bound: bool,
        now: i64,
    ) -> Result<(), BudgetRefusal> {
        if let Some(largest) = per_payment_msat {
            self.check_call_payment(largest)?;
        }
        let mut per_recipient: BTreeMap<&str, u64> = BTreeMap::new();
        for charge in charges {
            let entry = per_recipient.entry(charge.recipient.as_str()).or_insert(0);
            *entry = per_payment_msat.unwrap_or(entry.saturating_add(charge.amount_msat));
        }
        self.check_envelopes(&per_recipient, now)?;
        let now = self.breaker_state.last_at.map_or(now, |last| now.max(last));
        let count = charges.iter().filter(|c| c.amount_msat > 0).count() as u64;
        let total = charges
            .iter()
            .try_fold(0u64, |n, c| n.checked_add(c.amount_msat))
            .ok_or(BudgetRefusal::VelocityLimit)?;
        let status = self.breaker_status(now);
        if !self.breakers.valid() {
            return Err(BudgetRefusal::Ledger(
                "invalid circuit breaker limits".into(),
            ));
        }
        if status.paused {
            return Err(BudgetRefusal::GrantPaused);
        }
        // Unknown outcomes still consume a possible failure slot. This closes
        // the crash gap between backend failure and durable resolution.
        if count
            > self.breakers.max_consecutive_failures.saturating_sub(
                status
                    .consecutive_failures
                    .saturating_add(status.unresolved_payments),
            )
        {
            return Err(BudgetRefusal::FailuresPending);
        }
        if count
            > self
                .breakers
                .max_payments_per_minute
                .saturating_sub(status.payments_last_minute)
        {
            return Err(BudgetRefusal::RateLimitMinute);
        }
        if count
            > self
                .breakers
                .max_payments_per_hour
                .saturating_sub(status.payments_last_hour)
        {
            return Err(BudgetRefusal::RateLimitHour);
        }
        if total
            > self
                .breakers
                .max_msat_per_10_minutes
                .saturating_sub(status.reserved_msat_last_10_minutes)
        {
            return Err(BudgetRefusal::VelocityLimit);
        }
        match per_payment_msat {
            None if per_call_bound => self.reserve(charges)?,
            _ => self.reserve_within(charges, false)?,
        }
        if count > 0 {
            self.breaker_state
                .buckets
                .retain(|at, _| *at > now.saturating_sub(3600));
            let bucket = self.breaker_state.buckets.entry(now).or_default();
            bucket.payments = bucket.payments.saturating_add(count);
            bucket.msat = bucket.msat.saturating_add(total);
            self.breaker_state.last_at = Some(now);
        }
        Ok(())
    }

    pub(crate) fn is_paused(&self) -> bool {
        self.breaker_state.paused
    }

    pub fn breaker_status(&self, now: i64) -> BreakerStatus {
        let now = self.breaker_state.last_at.map_or(now, |last| now.max(last));
        let mut status = BreakerStatus {
            limits: self.breakers.clone(),
            payments_last_minute: 0,
            payments_last_hour: 0,
            reserved_msat_last_10_minutes: 0,
            consecutive_failures: self.breaker_state.consecutive_failures,
            unresolved_payments: self
                .pending
                .iter()
                .filter(|(id, _)| !self.call_reservations.contains_key(*id)
                    && !self.call_reservations.values().any(|call| call.draws.contains_key(*id)))
                .map(|(_, recipients)| recipients)
                .flat_map(|r| r.values())
                .filter(|v| **v > 0)
                .count() as u64 + self.call_reservations.values()
                    .filter(|call| !call.outcome_recorded && call.terms.reserved_msat > 0).count() as u64,
            paused: self.breaker_state.paused,
        };
        for (at, bucket) in &self.breaker_state.buckets {
            if *at > now.saturating_sub(60) {
                status.payments_last_minute =
                    status.payments_last_minute.saturating_add(bucket.payments);
            }
            if *at > now.saturating_sub(600) {
                status.reserved_msat_last_10_minutes = status
                    .reserved_msat_last_10_minutes
                    .saturating_add(bucket.msat);
            }
            if *at > now.saturating_sub(3600) {
                status.payments_last_hour =
                    status.payments_last_hour.saturating_add(bucket.payments);
            }
        }
        status
    }

    /// Called only after consuming a durable pending recipient, exactly once.
    pub(crate) fn record_outcome(&mut self, reserved: u64, actual: u64, now: i64) {
        self.record_resolution(reserved, actual, now, false);
    }

    /// [`Self::record_outcome`], told whether the release was a refusal
    /// proven to have paid nothing (refused before dispatch, no payment hash).
    /// Such a refusal is not a failed payment: it neither counts toward the
    /// consecutive-failure pause nor resets it. A retry after "retry shortly"
    /// must not pause the grant. Failed and unknown payments still count.
    pub(crate) fn record_resolution(&mut self, reserved: u64, actual: u64, now: i64, refused_unpaid: bool) {
        if reserved == 0 && actual == 0 {
            return;
        }
        if actual == 0 && refused_unpaid {
            return;
        }
        if actual == 0 {
            self.breaker_state.consecutive_failures =
                self.breaker_state.consecutive_failures.saturating_add(1);
            if self.breaker_state.consecutive_failures >= self.breakers.max_consecutive_failures {
                self.breaker_state.paused = true;
            }
        } else {
            self.breaker_state.consecutive_failures = 0;
        }
        if actual > reserved {
            let now = self.breaker_state.last_at.map_or(now, |last| now.max(last));
            self.breaker_state
                .buckets
                .retain(|at, _| *at > now.saturating_sub(3600));
            let bucket = self.breaker_state.buckets.entry(now).or_default();
            bucket.msat = bucket.msat.saturating_add(actual - reserved);
            if reserved == 0 {
                bucket.payments = bucket.payments.saturating_add(1);
            }
            self.breaker_state.last_at = Some(now);
        }
    }

    /// Remember actual rolling refusals, including a batch that crosses a limit
    /// before its counter is full. The caller persists this before returning.
    pub(crate) fn record_breaker_refusal(&mut self, refusal: &BudgetRefusal, now: i64) -> bool {
        let window = match refusal {
            BudgetRefusal::RateLimitMinute => 60,
            BudgetRefusal::RateLimitHour => 3600,
            BudgetRefusal::VelocityLimit => 600,
            _ => return false,
        };
        let now = self.breaker_state.last_at.map_or(now, |last| now.max(last));
        // Retries change no spending state. Keep the original observation so
        // they neither invalidate an owner's pending review nor cause disk churn.
        if self
            .breaker_state
            .last_refusal
            .as_ref()
            .is_some_and(|(reason, at)| {
                reason == refusal.reason() && *at > now.saturating_sub(window)
            })
        {
            return false;
        }
        self.breaker_state.last_refusal = Some((refusal.reason().into(), now));
        true
    }

    pub(crate) fn reset_reasons(&self, now: i64) -> Vec<String> {
        let status = self.breaker_status(now);
        let mut reasons = Vec::new();
        if status.paused {
            reasons.push("grant_paused".into());
        }
        for (reason, saturated, window) in [
            (
                "rate_limit_minute",
                status.payments_last_minute >= self.breakers.max_payments_per_minute,
                60,
            ),
            (
                "rate_limit_hour",
                status.payments_last_hour >= self.breakers.max_payments_per_hour,
                3600,
            ),
            (
                "velocity_limit",
                status.reserved_msat_last_10_minutes >= self.breakers.max_msat_per_10_minutes,
                600,
            ),
        ] {
            let refused = self
                .breaker_state
                .last_refusal
                .as_ref()
                .is_some_and(|(r, at)| r == reason && *at > now.saturating_sub(window));
            if saturated || refused {
                reasons.push(reason.into());
            }
        }
        reasons
    }

    /// Independent owner reset. Budget, pending reservations and dedupe survive.
    pub(crate) fn reset_breakers(&mut self) {
        self.breaker_reset_generation = self.breaker_reset_generation.saturating_add(1);
        self.breaker_state = BreakerState::default();
    }

    /// Effective non-payment limit, including grants issued before this cap.
    /// Keep stored terms intact: payment authority and signed receipts use them.
    pub(crate) fn messaging_per_call_max_msat(&self) -> u64 {
        self.per_call_max_msat.min(MESSAGING_PER_CALL_MAX_MSAT)
    }

    /// Who set [`Self::per_call_max_msat`]. Derived from the grant's kind,
    /// never from the value: an owner console or allowance grant carries the
    /// per-call term the owner approved; a relation grant's is written by the
    /// node ([`Self::open_envelope`] sets it to the messaging cap), and its
    /// envelopes' per-act maxima are what the owner's device signed.
    pub(crate) fn per_call_source(&self) -> PerCallSource {
        if self.recipients_only {
            PerCallSource::System
        } else {
            PerCallSource::Owner
        }
    }

    /// Ceiling for a first-contact call to `recipient` (admission, first
    /// message and their routing fees) the owner confirmed at
    /// `approved_total_msat`: that total, never above
    /// [`FIRST_CONTACT_MAX_MSAT`], and the per-call term where the owner set it
    /// ([`Self::per_call_source`]). On a relation grant, whose per-call term
    /// the node wrote, the recipient's envelope per-act maximum the owner's
    /// device signed bounds it instead (none: nothing). It replaces
    /// [`MESSAGING_PER_CALL_MAX_MSAT`] for that call only. What is left of the
    /// budget, recipient budgets, envelopes and breakers still apply when the
    /// call is reserved.
    pub(crate) fn first_contact_per_call_max_msat(
        &self,
        recipient: &str,
        approved_total_msat: u64,
    ) -> u64 {
        let ceiling = approved_total_msat.min(FIRST_CONTACT_MAX_MSAT);
        match self.per_call_source() {
            PerCallSource::Owner => ceiling.min(self.per_call_max_msat),
            PerCallSource::System => ceiling.min(
                self.per_act_max_by_recipient
                    .get(recipient)
                    .copied()
                    .unwrap_or(0),
            ),
        }
    }

    /// Budget left, msat.
    pub fn remaining_msat(&self) -> u64 {
        self.budget_msat.saturating_sub(self.used_msat)
    }

    /// Check a call's charges against every bound and, only if all pass,
    /// reserve them. Either every charge is reserved or none is.
    fn reserve(&mut self, charges: &[Charge]) -> Result<(), BudgetRefusal> {
        self.reserve_within(charges, true)
    }

    fn reserve_within(&mut self, charges: &[Charge], per_call_bound: bool) -> Result<(), BudgetRefusal> {
        let mut call_total: u64 = 0;
        let mut per_recipient: BTreeMap<&str, u64> = BTreeMap::new();
        for charge in charges {
            if self
                .payee_allowlist
                .as_ref()
                .is_some_and(|payees| !payees.contains(&charge.recipient))
            {
                return Err(BudgetRefusal::PayeeNotAllowed {
                    recipient: charge.recipient.clone(),
                });
            }
            call_total =
                call_total
                    .checked_add(charge.amount_msat)
                    .ok_or(BudgetRefusal::PerCall {
                        max_msat: self.per_call_max_msat,
                    })?;
            let entry = per_recipient.entry(charge.recipient.as_str()).or_insert(0);
            *entry = entry
                .checked_add(charge.amount_msat)
                .ok_or(BudgetRefusal::PerCall {
                    max_msat: self.per_call_max_msat,
                })?;
        }
        if per_call_bound && call_total > self.per_call_max_msat {
            return Err(BudgetRefusal::PerCall {
                max_msat: self.per_call_max_msat,
            });
        }
        if call_total > self.remaining_msat() {
            return Err(BudgetRefusal::Total {
                remaining_msat: self.remaining_msat(),
            });
        }
        for (recipient, amount) in &per_recipient {
            if let Some(cap) = self.per_recipient_msat.get(*recipient) {
                let used = self.used_by_recipient.get(*recipient).copied().unwrap_or(0);
                let left = cap.saturating_sub(used);
                if *amount > left {
                    return Err(BudgetRefusal::Recipient {
                        recipient: recipient.to_string(),
                        remaining_msat: left,
                    });
                }
            }
        }
        self.used_msat += call_total;
        for (recipient, amount) in per_recipient {
            if amount > 0 {
                *self
                    .used_by_recipient
                    .entry(recipient.to_string())
                    .or_insert(0) += amount;
            }
        }
        Ok(())
    }

    /// Move one reserved charge to its known outcome: `actual_msat` is what
    /// was paid (zero for a refusal before dispatch or a confirmed failure).
    pub fn resolve(&mut self, recipient: &str, reserved_msat: u64, actual_msat: u64) {
        if actual_msat == reserved_msat {
            return;
        }
        let used = self
            .used_by_recipient
            .entry(recipient.to_string())
            .or_insert(0);
        if actual_msat < reserved_msat {
            let released = reserved_msat - actual_msat;
            self.used_msat = self.used_msat.saturating_sub(released);
            *used = used.saturating_sub(released);
        } else {
            // The provider reported more than was reserved. Record it: the
            // tally must never under-count what actually left the wallet.
            let extra = actual_msat - reserved_msat;
            self.used_msat = self.used_msat.saturating_add(extra);
            *used = used.saturating_add(extra);
        }
        if *used == 0 {
            self.used_by_recipient.remove(recipient);
        }
    }
}

/// One payment a call intends to make.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Charge {
    /// Canonical recipient key (see [`canonical_recipient`]).
    pub recipient: String,
    /// All-in maximum wallet debit, including approved routing fees, msat.
    pub amount_msat: u64,
}

/// Charges reserved against one grant. Carries no authority: resolving it
/// against a grant that has since been revoked or replaced does nothing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Reservation {
    /// Unique durable reservation, distinct from the grant id.
    pub id: String,
    /// Client the grant belongs to.
    pub client_id: String,
    /// The grant's operation id — identifies which grant was debited.
    pub op_id: String,
    /// What was reserved.
    pub charges: Vec<Charge>,
}

impl Reservation {
    /// Amount reserved for `recipient` in this call.
    pub fn reserved_for(&self, recipient: &str) -> u64 {
        self.charges
            .iter()
            .filter(|c| c.recipient == recipient)
            .map(|c| c.amount_msat)
            .sum()
    }
}

/// When a full box has room again.
fn room_again(held_msat: u64) -> String {
    if held_msat == 0 {
        return "There is room again as earlier spending gets older than that.".into();
    }
    format!(
        "Payments and calls that have not finished hold {} sats of it. That room comes back when they end, \
         not with time; the rest as earlier spending gets older than that.",
        held_msat.div_ceil(1_000)
    )
}

/// Why a debit was refused. Nothing was reserved and nothing was dispatched.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BudgetRefusal {
    #[error("call reservation requires {required_msat} msat but outbound liquidity has {available_msat} msat available; nothing was dispatched")]
    CallLiquidity { required_msat: u64, available_msat: u64 },
    #[error("call block price changed or routing fee exceeds the reserved ceiling; nothing was dispatched")]
    CallPriceChanged,
    /// The callee's quoted closing signal, with its routing allowance, is
    /// above what one payment of this call may carry.
    #[error("the call's closing signal would cost {closing_msat} msat, more than the {max_msat} msat one call payment may carry; nothing was reserved or paid")]
    CallClosingAboveLimit { closing_msat: u64, max_msat: u64 },
    #[error("grant paused after consecutive failures; owner console reset required")]
    GrantPaused,
    #[error(
        "unresolved payments exhaust the failure allowance; await resolution or ask the owner"
    )]
    FailuresPending,
    #[error("grant payment rate exceeds the rolling minute limit")]
    RateLimitMinute,
    #[error("grant payment rate exceeds the rolling hour limit")]
    RateLimitHour,
    #[error("grant spend velocity exceeds the rolling 10 minute limit")]
    VelocityLimit,
    /// What every paired app spent or still holds, together, has reached the
    /// most that may leave the box. The owner's limit, not a fault.
    #[error("This box has reached its own limit for {}, for all its apps together. Nothing was sent or paid. {}", .period.text(), room_again(*.held_msat))]
    BoxLimit {
        /// Which limit.
        period: BoxPeriod,
        /// How much of it payments and calls hold that have not finished. That does
        /// not get older: it counts until they end.
        held_msat: u64,
    },
    #[error(
        "payment hash or request ID already used within this grant — no new payment dispatched"
    )]
    DuplicatePayment,
    #[error("payee {recipient} is not on the grant's allowlist — nothing was dispatched")]
    PayeeNotAllowed { recipient: String },
    /// Messaging authority cannot authorize an explicit payment.
    #[error("Messaging grants cannot fund payments. Approve a payment separately.")]
    MessagingGrant,
    /// No live, metered grant for this client (expired, revoked, rotated).
    #[error("no live spend grant for this client — ask the owner for a new budget")]
    NoGrant,
    /// The call is larger than the per-call maximum.
    #[error("This call exceeds the per-call spending limit. Nothing was paid.")]
    PerCall {
        /// The per-call maximum.
        max_msat: u64,
    },
    /// Not enough budget left.
    #[error("the grant's budget has {remaining_msat} msat left")]
    Total {
        /// What is left.
        remaining_msat: u64,
    },
    /// Not enough left for one recipient.
    #[error("the grant's budget for {recipient} has {remaining_msat} msat left")]
    Recipient {
        /// The recipient.
        recipient: String,
        /// What is left for them.
        remaining_msat: u64,
    },
    /// The amount cannot be known before paying, so it cannot be debited.
    #[error("{0}")]
    Unpriced(String),
    /// The ledger could not be written; refusing is the only safe answer.
    #[error("the spend ledger could not be written: {0}")]
    Ledger(String),
    /// A first contact without the owner's one-time confirmation for this
    /// recipient (no live, matching first-contact grant).
    #[error("{0}")]
    FirstContact(String),
}

/// The periods the box's own limits are counted over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoxPeriod {
    /// Any ten minutes.
    TenMinutes,
    /// Any 24 hours.
    Day,
    /// Any seven days.
    Week,
}

impl BoxPeriod {
    fn text(self) -> &'static str {
        match self {
            Self::TenMinutes => "ten minutes",
            Self::Day => "24 hours",
            Self::Week => "seven days",
        }
    }
}

impl BudgetRefusal {
    /// Stable machine-readable reason, returned alongside `budget_exceeded`.
    pub fn reason(&self) -> &'static str {
        match self {
            BudgetRefusal::CallLiquidity { .. } => "call_liquidity_insufficient",
            BudgetRefusal::CallPriceChanged => "call_price_changed",
            BudgetRefusal::CallClosingAboveLimit { .. } => "call_closing_above_limit",
            BudgetRefusal::GrantPaused => "grant_paused",
            BudgetRefusal::FailuresPending => "failure_limit_pending",
            BudgetRefusal::RateLimitMinute => "rate_limit_minute",
            BudgetRefusal::RateLimitHour => "rate_limit_hour",
            BudgetRefusal::VelocityLimit => "velocity_limit",
            BudgetRefusal::BoxLimit { period, .. } => match period {
                BoxPeriod::TenMinutes => "box_limit_10_minutes",
                BoxPeriod::Day => "box_limit_daily",
                BoxPeriod::Week => "box_limit_weekly",
            },
            BudgetRefusal::DuplicatePayment => "duplicate_payment",
            BudgetRefusal::PayeeNotAllowed { .. } => "payee_not_allowed",
            BudgetRefusal::MessagingGrant => "messaging_grant",
            BudgetRefusal::NoGrant => "no_grant",
            BudgetRefusal::PerCall { .. } => "per_call",
            BudgetRefusal::Total { .. } => "total",
            BudgetRefusal::Recipient { .. } => "recipient",
            BudgetRefusal::Unpriced(_) => "unpriced",
            BudgetRefusal::Ledger(_) => "ledger",
            BudgetRefusal::FirstContact(_) => "first_contact",
        }
    }
}

/// A grant as reported to the client that holds it and to the owner.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrantView {
    pub breakers: BreakerStatus,
    /// Exclusive payee set. None preserves legacy behavior; Some(empty) denies all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payee_allowlist: Option<BTreeSet<String>>,

    #[serde(default)]
    pub allow_liquidity_fees: bool,
    /// The grant's operation id.
    pub op_id: String,
    /// Client it belongs to.
    pub client_id: String,
    /// Unix seconds it was written.
    pub granted_at: i64,
    /// Unix seconds it stops working.
    pub expires_at: i64,
    /// Total budget, msat.
    pub budget_msat: u64,
    /// Reserved or spent, msat.
    pub used_msat: u64,
    /// Left, msat.
    pub remaining_msat: u64,
    /// The stored per-payment maximum the owner approved, msat.
    pub per_call_max_msat: u64,
    /// The most one message, file, room send, first-contact admission or
    /// other non-call payment may carry, msat: the stored maximum held to the
    /// messaging cap.
    #[serde(default)]
    pub message_per_payment_max_msat: u64,
    /// The most one call payment (a block, or an offer) may carry, msat: the
    /// stored maximum. The call's pinned per-block ceiling, and an offer's
    /// own cap, also apply. Null for relation grants, whose envelopes' per-act
    /// maxima apply instead.
    #[serde(default)]
    pub call_per_payment_max_msat: Option<u64>,
    /// Per-recipient budgets, msat.
    pub per_recipient_msat: BTreeMap<String, u64>,
    /// Per-recipient usage, msat.
    pub used_by_recipient: BTreeMap<String, u64>,
    /// A relation grant: only recipients with a live envelope may be paid.
    #[serde(default)]
    pub recipients_only: bool,
    /// Relation grants: the most one act may pay each recipient, msat.
    #[serde(default)]
    pub per_act_max_by_recipient: BTreeMap<String, u64>,
    /// Relation grants: when each recipient's envelope ends, unix seconds.
    #[serde(default)]
    pub recipient_expires_at: BTreeMap<String, i64>,
    /// Current envelope identity for each recipient cap, or null if unknown.
    /// The aggregate `op_id` is not an envelope identity.
    #[serde(default)]
    pub envelope_id_by_recipient: BTreeMap<String, Option<String>>,
}

/// Render terms for a human before they approve them.
pub fn describe_terms(terms: &GrantTerms) -> String {
    let mut out = format!(
        "  budget:        {} sats in total\n  per call:      at most {} sats\n  window:        {}",
        sats(terms.budget_msat),
        sats(terms.per_call_max_msat),
        human_duration(terms.ttl_secs)
    );
    out.push_str(&format!("\n  breakers:      {} payments/min, {} payments/hour; pause after {} failures; {} sats/10 min",
        terms.breakers.max_payments_per_minute, terms.breakers.max_payments_per_hour,
        terms.breakers.max_consecutive_failures, sats(terms.breakers.max_msat_per_10_minutes)));
    out.push_str(if terms.allow_liquidity_fees {
        "\n  LSP fees:      allowed, within this same budget"
    } else {
        "\n  LSP fees:      not authorized"
    });
    if let Some(payees) = &terms.payee_allowlist {
        out.push_str("\n  allowed payees: only the following (empty means deny all)");
        for key in payees {
            out.push_str(&format!("\n                  {key}"));
        }
    }
    if terms.per_recipient_msat.is_empty() && terms.payee_allowlist.is_none() {
        out.push_str("\n  recipients:    any, within the total");
    } else {
        for (key, cap) in &terms.per_recipient_msat {
            out.push_str(&format!(
                "\n  recipient:     {key} — at most {} sats",
                sats(*cap)
            ));
        }
        out.push_str(if terms.payee_allowlist.is_some() {
            "\n  others:        refused unless allowlisted; all budget caps still apply"
        } else {
            "\n  others:        any, within the total"
        });
    }
    out
}

/// Millisatoshis as sats for display, keeping a fraction only when present.
pub fn sats(msat: u64) -> String {
    if msat.is_multiple_of(1000) {
        format!("{}", msat / 1000)
    } else {
        format!("{}.{:03}", msat / 1000, msat % 1000)
    }
}

/// `3600` → `1 h`, `5400` → `1 h 30 min`, `90` → `1 min 30 s`.
pub fn human_duration(secs: i64) -> String {
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let mut parts = Vec::new();
    if h > 0 {
        parts.push(format!("{h} h"));
    }
    if m > 0 {
        parts.push(format!("{m} min"));
    }
    if s > 0 || parts.is_empty() {
        parts.push(format!("{s} s"));
    }
    parts.join(" ")
}

/// Parse `24h`, `90m`, `3600s`, `1h30m` or a bare number of seconds.
pub fn parse_duration(input: &str) -> Result<i64, String> {
    let input = input.trim().to_ascii_lowercase();
    if input.is_empty() {
        return Err("empty duration".into());
    }
    if let Ok(secs) = input.parse::<i64>() {
        return Ok(secs);
    }
    let mut total: i64 = 0;
    let mut digits = String::new();
    for c in input.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let unit = match c {
            'h' => 3600,
            'm' => 60,
            's' => 1,
            _ => return Err(format!("unknown duration unit {c:?} in {input:?}")),
        };
        let n: i64 = digits
            .parse()
            .map_err(|_| format!("malformed duration {input:?}"))?;
        total = n
            .checked_mul(unit)
            .and_then(|v| total.checked_add(v))
            .ok_or_else(|| format!("duration {input:?} is too long"))?;
        digits.clear();
    }
    if !digits.is_empty() {
        return Err(format!("duration {input:?} ends without a unit"));
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn charge(r: &str, amount_msat: u64) -> Charge {
        Charge {
            recipient: r.repeat(32),
            amount_msat,
        }
    }

    #[test]
    fn allowlist_validation_and_mixed_fanout_are_atomic() {
        let mut terms = GrantTerms::new(1000);
        terms.payee_allowlist = Some(["invalid".into()].into());
        assert!(terms.clone().normalized().is_err());
        terms.payee_allowlist = Some((0..257).map(|i| format!("{i:064x}")).collect());
        assert!(terms.clone().normalized().is_err());
        terms.payee_allowlist = Some(["aa".repeat(32)].into());
        let mut budget = GrantBudget::from_terms(&terms.normalized().unwrap());
        let before = budget.clone();
        assert_eq!(
            budget
                .reserve_at(&[charge("aa", 100), charge("bb", 100)], 0)
                .unwrap_err()
                .reason(),
            "payee_not_allowed"
        );
        assert_eq!(budget, before);
    }

    #[test]
    fn optional_payee_allowlist_is_fail_closed_and_legacy_is_unchanged() {
        let legacy = GrantTerms::new(10_000)
            .per_call(4_000)
            .recipient(&"aa".repeat(32), 3_000);
        let legacy_json = serde_json::to_value(&legacy).unwrap();
        assert!(legacy_json.get("payee_allowlist").is_none());
        let mut json = legacy_json.clone();
        json["payee_allowlist"] = serde_json::json!(["AA".repeat(32)]);
        let terms = serde_json::from_value::<GrantTerms>(json)
            .expect("optional allowlist accepted")
            .normalized()
            .unwrap();
        let mut budget = GrantBudget::from_terms(&terms);
        let before = budget.clone();
        assert_eq!(
            budget.reserve(&[charge("bb", 1)]).unwrap_err().reason(),
            "payee_not_allowed"
        );
        assert_eq!(budget, before);
        budget.reserve(&[charge("aa", 3_000)]).unwrap();
        assert_eq!(
            budget.reserve(&[charge("aa", 1)]).unwrap_err().reason(),
            "recipient"
        );
        let mut old =
            GrantBudget::from_terms(&serde_json::from_value(legacy_json.clone()).unwrap());
        old.reserve(&[charge("bb", 4_000)]).unwrap();
        let mut empty = legacy_json;
        empty["payee_allowlist"] = serde_json::json!([]);
        let terms = serde_json::from_value::<GrantTerms>(empty)
            .unwrap()
            .normalized()
            .unwrap();
        assert_eq!(
            GrantBudget::from_terms(&terms)
                .reserve(&[charge("aa", 0)])
                .unwrap_err()
                .reason(),
            "payee_not_allowed"
        );
    }

    #[test]
    fn terms_refuse_what_cannot_be_enforced() {
        assert!(GrantTerms::new(0).normalized().is_err());
        assert!(GrantTerms::new(MAX_GRANT_BUDGET_MSAT + 1)
            .normalized()
            .is_err());
        assert!(GrantTerms::new(1000)
            .for_secs(MAX_SPEND_GRANT_TTL_SECS + 1)
            .normalized()
            .is_err());
        assert!(GrantTerms::new(1000).for_secs(30).normalized().is_err());
        assert!(GrantTerms::new(1000).per_call(1001).normalized().is_err());
        assert!(GrantTerms::new(1000)
            .recipient("zz", 10)
            .normalized()
            .is_err());
        assert!(GrantTerms::new(1000)
            .recipient(&"aa".repeat(32), 1001)
            .normalized()
            .is_err());
        let ok = GrantTerms::new(1000)
            .recipient(&"AA".repeat(32), 500)
            .normalized()
            .unwrap();
        assert!(ok.per_recipient_msat.contains_key(&"aa".repeat(32)));
    }

    #[test]
    fn reserve_is_all_or_nothing_across_every_bound() {
        let terms = GrantTerms::new(10_000)
            .per_call(4_000)
            .recipient(&"aa".repeat(32), 3_000)
            .normalized()
            .unwrap();
        let mut b = GrantBudget::from_terms(&terms);
        assert_eq!(
            b.reserve(&[charge("bb", 4_001)]),
            Err(BudgetRefusal::PerCall { max_msat: 4_000 })
        );
        assert!(matches!(
            b.reserve(&[charge("aa", 2_000), charge("aa", 1_001)]),
            Err(BudgetRefusal::Recipient { .. })
        ));
        assert_eq!(b.used_msat, 0, "a refused call reserves nothing");
        b.reserve(&[charge("aa", 3_000)]).unwrap();
        b.reserve(&[charge("bb", 4_000)]).unwrap();
        assert!(matches!(
            b.reserve(&[charge("aa", 1)]),
            Err(BudgetRefusal::Recipient {
                remaining_msat: 0,
                ..
            })
        ));
        assert_eq!(
            b.reserve(&[charge("cc", 3_001)]),
            Err(BudgetRefusal::Total {
                remaining_msat: 3_000
            })
        );
        b.reserve(&[charge("cc", 3_000)]).unwrap();
        assert_eq!(b.remaining_msat(), 0);
    }

    #[test]
    fn resolve_releases_settles_or_records_more() {
        let mut b = GrantBudget::from_terms(&GrantTerms::new(10_000).normalized().unwrap());
        let r = "aa".repeat(32);
        b.reserve(&[charge("aa", 5_000)]).unwrap();
        b.resolve(&r, 5_000, 4_000);
        assert_eq!(b.used_msat, 4_000);
        b.resolve(&r, 4_000, 0);
        assert_eq!(b.used_msat, 0);
        assert!(b.used_by_recipient.is_empty());
        b.reserve(&[charge("aa", 1_000)]).unwrap();
        b.resolve(&r, 1_000, 1_500);
        assert_eq!(b.used_msat, 1_500, "never under-count what left the wallet");
    }

    #[test]
    fn durations_parse_and_render() {
        assert_eq!(parse_duration("24h"), Ok(86_400));
        assert_eq!(parse_duration("1h30m"), Ok(5_400));
        assert_eq!(parse_duration("90"), Ok(90));
        assert!(parse_duration("2d").is_err());
        assert!(parse_duration("5").is_ok());
        assert!(parse_duration("1h5").is_err());
        assert_eq!(human_duration(5_400), "1 h 30 min");
        assert_eq!(sats(1_500), "1.500");
    }
}

/// Reconciliation identity only; never restores dispatch authority.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OperationReservationLink {
    pub operation_id: String,
    pub execution_id: String,
    pub readmission: bool,
}

#[cfg(test)]
mod envelope_tests {
    use super::*;

    fn charge(recipient: &str, amount_msat: u64) -> Charge {
        Charge {
            recipient: recipient.to_string(),
            amount_msat,
        }
    }

    #[test]
    fn a_relation_envelope_binds_recipient_per_act_and_time() {
        let mut b = GrantBudget::relations();
        b.open_envelope("aa", 10_000, 4_000, 100);
        // Unlisted recipients are refused even with budget left.
        assert!(matches!(
            b.reserve_at(&[charge("bb", 1)], 50),
            Err(BudgetRefusal::Recipient { .. })
        ));
        assert!(matches!(
            b.reserve_at(&[charge("aa", 4_001)], 50),
            Err(BudgetRefusal::PerCall { .. })
        ));
        b.reserve_at(&[charge("aa", 4_000)], 50).unwrap();
        // At and after the envelope's end: refused, nothing debited.
        let used = b.used_msat;
        assert!(matches!(
            b.reserve_at(&[charge("aa", 1)], 100),
            Err(BudgetRefusal::Recipient { .. })
        ));
        assert_eq!(b.used_msat, used);
        // Renewal adds on top of what was used; other envelopes keep theirs.
        b.open_envelope("bb", 5_000, 5_000, 200);
        b.open_envelope("aa", 10_000, 4_000, 200);
        assert_eq!(b.per_recipient_msat["aa"], 14_000);
        assert_eq!(b.budget_msat, 4_000 + 10_000 + 5_000);
        assert_eq!(b.per_call_max_msat, 6_000);
        let used = b.used_msat;
        assert!(matches!(
            b.reserve_at(&[charge("aa", 4_000), charge("bb", 5_000)], 150),
            Err(BudgetRefusal::PerCall { max_msat: 6_000 })
        ));
        assert_eq!(b.used_msat, used);
        b.reserve_at(&[charge("aa", 3_000), charge("bb", 3_000)], 150)
            .unwrap();
        // An owner console grant is unaffected by envelopes.
        let mut console = GrantBudget::from_terms(&GrantTerms::new(10_000));
        console.reserve_at(&[charge("zz", 1_000)], 0).unwrap();
    }

    #[test]
    fn a_call_is_bounded_per_payment_by_its_pinned_block_ceiling() {
        // A grant whose owner approved 20 sat per payment: other payments are
        // held to the 6 sat messaging cap, calls are not.
        let terms = GrantTerms::new(200_000).per_call(20_000);
        let mut b = GrantBudget::from_terms(&terms);
        assert_eq!(b.messaging_per_call_max_msat(), 6_000);
        assert_eq!(b.call_per_payment_max_msat(), Some(20_000));
        b.reserve_call_at(&[charge("aa", 150_000)], 15_000, 0).unwrap();
        assert_eq!(b.used_msat, 150_000);
        // The total budget still applies, and refusal reserves nothing.
        assert!(matches!(
            b.reserve_call_at(&[charge("aa", 50_001)], 15_000, 0),
            Err(BudgetRefusal::Total { remaining_msat: 50_000 })
        ));
        assert_eq!(b.used_msat, 150_000);
        // A relation envelope's per-act maximum bounds each call payment.
        let mut r = GrantBudget::relations();
        r.open_envelope("aa", 200_000, 10_000, 100);
        assert!(matches!(
            r.reserve_call_at(&[charge("aa", 100_000)], 15_000, 50),
            Err(BudgetRefusal::PerCall { max_msat: 10_000 })
        ));
        r.reserve_call_at(&[charge("aa", 100_000)], 10_000, 50).unwrap();
        assert_eq!(r.used_msat, 100_000);
    }

    #[test]
    fn the_stored_per_payment_maximum_binds_each_call_payment() {
        // 1 sat per payment: a 10 sat block is refused, reserving nothing and
        // counting no breaker payment.
        let mut tight = GrantBudget::from_terms(&GrantTerms::new(200_000).per_call(1_000));
        assert_eq!(tight.call_per_payment_max_msat(), Some(1_000));
        assert_eq!(tight.messaging_per_call_max_msat(), 1_000);
        assert!(matches!(
            tight.reserve_call_at(&[charge("aa", 100_000)], 10_000, 0),
            Err(BudgetRefusal::PerCall { max_msat: 1_000 })
        ));
        assert_eq!(tight.used_msat, 0);
        assert_eq!(tight.breaker_status(0).payments_last_hour, 0);
        tight.reserve_call_at(&[charge("aa", 10_000)], 1_000, 0).unwrap();
        // Exactly the messaging cap binds calls too.
        let mut six = GrantBudget::from_terms(
            &GrantTerms::new(200_000).per_call(MESSAGING_PER_CALL_MAX_MSAT),
        );
        assert!(matches!(
            six.reserve_call_at(&[charge("aa", 100_000)], 10_000, 0),
            Err(BudgetRefusal::PerCall { max_msat: 6_000 })
        ));
        assert_eq!(six.used_msat, 0);
        // The whole budget per payment: calls up to the budget, other
        // payments still at the messaging cap.
        let mut open = GrantBudget::from_terms(&GrantTerms::new(500_000));
        assert_eq!(open.call_per_payment_max_msat(), Some(500_000));
        assert_eq!(open.messaging_per_call_max_msat(), 6_000);
        open.reserve_call_at(&[charge("aa", 100_000)], 10_000, 0).unwrap();
        // An offer is bounded by its own amount.
        open.reserve_call_at(&[charge("aa", 11_000)], 11_000, 0).unwrap();
        // A relation grant is bounded by its envelope's per-act maximum.
        let mut r = GrantBudget::relations();
        r.open_envelope("aa", 5_000, 4_000, 100);
        assert_eq!(r.call_per_payment_max_msat(), None);
        assert!(matches!(
            r.reserve_call_at(&[charge("aa", 4_001)], 4_001, 50),
            Err(BudgetRefusal::PerCall { max_msat: 4_000 })
        ));
        assert_eq!(r.used_msat, 0);
        r.reserve_call_at(&[charge("aa", 4_000)], 4_000, 50).unwrap();
        assert_eq!(r.used_msat, 4_000);
    }

    #[test]
    fn a_grant_stored_with_the_clamped_cap_loads_and_binds_calls_at_it() {
        // An approval stored before the real value was kept: 6 sat per call.
        let mut stored = serde_json::to_value(GrantBudget::from_terms(
            &GrantTerms::new(200_000).per_call(MESSAGING_PER_CALL_MAX_MSAT),
        ))
        .unwrap();
        // A development format's extra key is accepted and dropped.
        stored["owner_per_payment"] = serde_json::json!({"max_msat": 20_000});
        let mut legacy: GrantBudget = serde_json::from_value(stored).unwrap();
        assert_eq!(legacy.call_per_payment_max_msat(), Some(6_000));
        assert!(matches!(
            legacy.reserve_call_at(&[charge("aa", 100_000)], 10_000, 0),
            Err(BudgetRefusal::PerCall { max_msat: 6_000 })
        ));
        assert_eq!(legacy.used_msat, 0);
        legacy.reserve_call_at(&[charge("aa", 60_000)], 6_000, 0).unwrap();
        let json = serde_json::to_string(&legacy).unwrap();
        assert!(!json.contains("owner_per_payment"), "{json}");
        assert_eq!(serde_json::from_str::<GrantBudget>(&json).unwrap().per_call_max_msat, 6_000);
    }
}

#[cfg(test)]
mod breaker_tests {
    use super::*;

    #[test]
    fn default_breakers_stop_a_burst_without_debiting_the_refusal() {
        let mut budget = GrantBudget::from_terms(&GrantTerms::new(1_000_000));
        let charges = [Charge {
            recipient: "aa".into(),
            amount_msat: 1,
        }];
        for _ in 0..10 {
            budget.reserve_at(&charges, 100).unwrap();
        }
        let before = budget.clone();
        assert_eq!(
            budget.reserve_at(&charges, 100).unwrap_err().reason(),
            "rate_limit_minute"
        );
        assert_eq!(budget, before);
        budget.reserve_at(&charges, 160).unwrap();
    }
}

#[cfg(test)]
mod breaker_boundaries {
    use super::*;
    fn budget() -> GrantBudget {
        let mut terms = GrantTerms::new(10_000_000);
        terms.breakers = BreakerLimits {
            max_payments_per_minute: 2,
            max_payments_per_hour: 3,
            max_consecutive_failures: 2,
            max_msat_per_10_minutes: 100,
        };
        GrantBudget::from_terms(&terms)
    }
    fn pay(msat: u64) -> Vec<Charge> {
        vec![Charge {
            recipient: "aa".into(),
            amount_msat: msat,
        }]
    }
    fn default_budget() -> GrantBudget {
        GrantBudget::from_terms(&GrantTerms::new(10_000_000))
    }

    #[test]
    fn refusals_that_paid_nothing_never_pause_the_grant() {
        let mut b = default_budget();
        for _ in 0..10 {
            b.record_resolution(1_000, 0, 100, true);
        }
        assert!(!b.breaker_state.paused, "ten handover refusals do not pause");
        assert_eq!(b.breaker_status(100).consecutive_failures, 0);
    }

    #[test]
    fn a_refusal_between_failures_neither_counts_nor_resets() {
        let mut b = default_budget();
        b.record_outcome(1_000, 0, 100);
        b.record_resolution(1_000, 0, 101, true);
        b.record_outcome(1_000, 0, 102);
        assert_eq!(b.breaker_status(102).consecutive_failures, 2);
        // Real failures still pause at the limit.
        for now in 103..106 {
            b.record_outcome(1_000, 0, now);
        }
        assert!(b.breaker_state.paused, "five real failures pause");
    }

    #[test]
    fn rolling_limits_count_fanout_and_do_not_refund_failed_attempts() {
        let mut b = budget();
        b.reserve_at(&[pay(20)[0].clone(), pay(20)[0].clone()], 100)
            .unwrap();
        assert_eq!(
            b.reserve_at(&pay(1), 159).unwrap_err().reason(),
            "rate_limit_minute"
        );
        b.resolve("aa", 40, 0);
        b.reserve_at(&pay(60), 160).unwrap();
        assert_eq!(
            b.reserve_at(&pay(1), 220).unwrap_err().reason(),
            "rate_limit_hour"
        );
        b.breakers.max_payments_per_hour = 100;
        assert_eq!(
            b.reserve_at(&pay(1), 220).unwrap_err().reason(),
            "velocity_limit"
        );
        b.reserve_at(&pay(40), 700).unwrap();
        assert_eq!(
            b.reserve_at(&pay(1), 699).unwrap_err().reason(),
            "velocity_limit"
        );
        b.reserve_at(&pay(60), 760).unwrap();
    }
    #[test]
    fn hour_boundary_and_provider_overruns_remain_conservative() {
        let mut b = budget();
        b.breakers.max_payments_per_minute = 10;
        b.breakers.max_msat_per_10_minutes = 10_000;
        for _ in 0..3 {
            b.reserve_at(&pay(1), 100).unwrap();
        }
        assert_eq!(
            b.reserve_at(&pay(1), 3699).unwrap_err().reason(),
            "rate_limit_hour"
        );
        b.reserve_at(&pay(1), 3700).unwrap();
        b.record_outcome(1, 10_001, 3701);
        assert_eq!(
            b.reserve_at(&pay(1), 3701).unwrap_err().reason(),
            "velocity_limit"
        );
        // Clock rollback and serialization cannot erase that overrun.
        let mut reopened: GrantBudget =
            serde_json::from_str(&serde_json::to_string(&b).unwrap()).unwrap();
        assert_eq!(
            reopened.reserve_at(&pay(1), 100).unwrap_err().reason(),
            "velocity_limit"
        );
        reopened.reserve_at(&pay(1), 4301).unwrap();
        reopened.breakers.max_payments_per_hour = 10;
        reopened.record_outcome(0, 10_001, 4400);
        assert_eq!(reopened.breaker_status(4400).payments_last_minute, 1);
        assert_eq!(
            reopened.reserve_at(&pay(1), 4400).unwrap_err().reason(),
            "velocity_limit"
        );
    }

    #[test]
    fn refusals_are_atomic_and_overflow_cannot_bypass_breakers() {
        let mut b = budget();
        let before = b.clone();
        assert!(b.reserve_at(&pay(101), 100).is_err());
        assert_eq!(b, before);
        assert!(b
            .reserve_at(&[pay(u64::MAX)[0].clone(), pay(1)[0].clone()], 100)
            .is_err());
        assert_eq!(b, before);
        b.reserve_at(&[], 100).unwrap();
        b.reserve_at(&pay(0), 100).unwrap();
        assert_eq!(b.breaker_status(100).payments_last_minute, 0);
    }
    #[test]
    fn old_grants_keep_legacy_limits_but_new_terms_default_to_breakers() {
        let mut value = serde_json::to_value(budget()).unwrap();
        value.as_object_mut().unwrap().remove("breakers");
        value.as_object_mut().unwrap().remove("breaker_state");
        let mut legacy: GrantBudget = serde_json::from_value(value).unwrap();
        for _ in 0..100 {
            legacy.reserve_at(&pay(10_000), 100).unwrap();
        }
        assert_eq!(legacy.used_msat, 1_000_000);
        let mut terms = GrantTerms::new(1_000);
        terms.breakers.max_payments_per_minute = 0;
        assert!(terms.normalized().is_err());
    }

    #[test]
    fn a_system_written_per_call_term_does_not_bound_a_first_contact() {
        // A relation grant's per-call term is the node's messaging cap, not
        // the owner's: a confirmed first contact is bounded by its total.
        let mut relation = GrantBudget::relations();
        relation.open_envelope("aa", 200_000, 10_000, i64::MAX);
        assert_eq!(relation.per_call_max_msat, MESSAGING_PER_CALL_MAX_MSAT);
        assert_eq!(relation.per_call_source(), PerCallSource::System);
        assert_eq!(relation.first_contact_per_call_max_msat("aa", 9_000), 9_000);
        let first_contact = [Charge { recipient: "aa".into(), amount_msat: 9_000 }];
        assert!(matches!(
            relation.reserve_at(&first_contact, 1),
            Err(BudgetRefusal::PerCall { max_msat: 6_000 })
        ));
        relation.reserve_first_contact_at(&first_contact, 1).unwrap();
        // The envelope's per-act maximum bounds the ceiling and the act.
        assert_eq!(relation.first_contact_per_call_max_msat("aa", 11_000), 10_000);
        assert_eq!(relation.first_contact_per_call_max_msat("bb", 9_000), 0);
        let over_act = [Charge { recipient: "aa".into(), amount_msat: 10_001 }];
        assert!(relation.reserve_first_contact_at(&over_act, 1).is_err());
        // An owner-set per-call term does bound it, and so does the maximum.
        let owner = GrantBudget::from_terms(&GrantTerms::new(1_000_000).per_call(5_000));
        assert_eq!(owner.per_call_source(), PerCallSource::Owner);
        assert_eq!(owner.first_contact_per_call_max_msat("aa", 9_000), 5_000);
        let open = GrantBudget::from_terms(&GrantTerms::new(1_000_000));
        assert_eq!(open.first_contact_per_call_max_msat("aa", 500_000), FIRST_CONTACT_MAX_MSAT);
    }
}
