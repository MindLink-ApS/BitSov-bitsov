//! Durable accounting for one call and its recoverable block payments.
use super::*;
/// What a paid call signal is, for its per-payment limit at wallet dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallPayment {
    /// An offer (400) or a media block (404): the grant's call limit.
    Media,
    /// An answer, ICE candidate or hangup (401 to 403), including a call's
    /// closing signal: also held to the messaging cap, as when reserved.
    Signal,
}

impl CallPayment {
    pub(crate) fn of_kind(kind: u16) -> Option<Self> {
        use konsensus_core::kind::{KIND_CALL_ANSWER, KIND_CALL_BLOCK, KIND_CALL_HANGUP, KIND_CALL_INVITE, KIND_ICE_CANDIDATE};
        match kind {
            KIND_CALL_INVITE | KIND_CALL_BLOCK => Some(Self::Media),
            KIND_CALL_ANSWER | KIND_ICE_CANDIDATE | KIND_CALL_HANGUP => Some(Self::Signal),
            _ => None,
        }
    }
}

/// Minimum closing reserve; also the legacy owner notification cap.
pub(crate) const CALL_CLOSING_MSAT: u64 = 1_000;
/// The most minutes one call's hold may cover, renewals included: the
/// protocol's four-hour call limit.
pub const CALL_MAX_MINUTES: u16 = 240;
// Missing on pre-cap holds: preserve their original four-hour reservation.
fn legacy_max_call_minutes() -> u16 { 240 }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CallSpendTerms {
    pub peer: String,
    pub call_id: String,
    pub per_block_msat: u64,
    pub per_block_fee_msat: u64,
    #[serde(default = "legacy_max_call_minutes")]
    pub max_call_minutes: u16,
    pub reserved_msat: u64,
    /// Routing ceiling for the closing signal, pinned at admission.
    #[serde(default)]
    pub(crate) closing_fee_msat: u64,
    /// The zero per-block fee was pinned for a direct channel to the payee:
    /// each block is paid only while that channel still carries it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub direct: bool,
    /// The paired app asked for fewer minutes than the node's call limit
    /// (`call_minutes_request_v1`): the call ends at them and the hold is
    /// never renewed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub minutes_asked: bool,
}

impl CallSpendTerms {
    /// Keep the closing signal in the same budget/liquidity reservation as
    /// the blocks. Owner calls do not create this grant reservation.
    pub(crate) fn with_closing_signal(mut self, price: u64, fee: u64) -> Result<Self, BudgetRefusal> {
        let closing = price.checked_add(fee)
            .ok_or_else(|| BudgetRefusal::Unpriced("call reservation overflow".into()))?
            .max(CALL_CLOSING_MSAT);
        self.reserved_msat = self.reserved_msat.checked_add(closing)
            .ok_or_else(|| BudgetRefusal::Unpriced("call reservation overflow".into()))?;
        self.closing_fee_msat = fee;
        Ok(self)
    }

    pub(crate) fn closing_allowance_msat(&self) -> u64 {
        let minutes = self.per_block_msat.saturating_add(self.per_block_fee_msat)
            .saturating_mul(u64::from(self.max_call_minutes));
        self.reserved_msat.saturating_sub(minutes)
    }

    pub fn new(peer: &str, call_id: &str, price: u64, fee: u64, max_call_minutes: u16) -> Result<Self, BudgetRefusal> {
        if !(1..=CALL_MAX_MINUTES).contains(&max_call_minutes) {
            return Err(BudgetRefusal::Unpriced("call duration must be between 1 and 240 minutes".into()));
        }
        let reserved_msat = price
            .checked_add(fee)
            .and_then(|amount| amount.checked_mul(u64::from(max_call_minutes)))
            .ok_or_else(|| BudgetRefusal::Unpriced("call reservation overflow".into()))?;
        Ok(Self {
            peer: peer.into(),
            call_id: call_id.into(),
            per_block_msat: price,
            per_block_fee_msat: fee,
            max_call_minutes,
            reserved_msat,
            closing_fee_msat: 0,
            direct: false,
            minutes_asked: false,
        })
    }

    /// Mark the zero per-block fee as pinned for a direct channel.
    pub fn over_direct_channel(mut self, direct: bool) -> Self {
        self.direct = direct;
        self
    }

    /// Mark the minutes as asked below the node's limit: never renewed.
    pub fn with_minutes_asked(mut self, asked: bool) -> Self {
        self.minutes_asked = asked;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CallSpend {
    pub terms: CallSpendTerms,
    pub spent_msat: u64,
    pub released_msat: u64,
    pub closed: bool,
    pub(crate) outcome_recorded: bool,
    #[serde(default)]
    pub(crate) payment_failed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) finished_at: Option<i64>,
    /// Child reservation ID -> block sequence (u32::MAX for closure); each
    /// child also has an outbox link.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) draws: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) paid_sequences: BTreeSet<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallSpendStatus {
    pub max_call_minutes: u16,
    pub reserved_msat: u64,
    pub spent_msat: u64,
    /// Still held, including unresolved payments. Released funds are excluded.
    pub remaining_msat: u64,
    pub per_block_msat: u64,
    pub per_block_fee_msat: u64,
    pub released_msat: u64,
    pub closed: bool,
    /// Blocks are paid only over the direct channel their zero fee relies on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub direct: bool,
    /// The app asked for these minutes below the node's limit: the call ends
    /// at them, and `POST /api/v1/calls/renew` refuses it (`call_minutes_asked`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub minutes_asked: bool,
}

impl CallSpend {
    pub(crate) fn new(terms: CallSpendTerms) -> Self {
        Self {
            terms,
            spent_msat: 0,
            released_msat: 0,
            closed: false,
            outcome_recorded: false,
            payment_failed: false,
            finished_at: None,
            draws: BTreeMap::new(),
            paid_sequences: BTreeSet::new(),
        }
    }

    pub fn status(&self) -> CallSpendStatus {
        CallSpendStatus {
            max_call_minutes: self.terms.max_call_minutes,
            reserved_msat: self.terms.reserved_msat,
            spent_msat: self.spent_msat,
            remaining_msat: self
                .terms
                .reserved_msat
                .saturating_sub(self.spent_msat)
                .saturating_sub(self.released_msat),
            per_block_msat: self.terms.per_block_msat,
            per_block_fee_msat: self.terms.per_block_fee_msat,
            released_msat: self.released_msat,
            closed: self.closed,
            direct: self.terms.direct,
            minutes_asked: self.terms.minutes_asked,
        }
    }
}

impl GrantBudget {
    /// The most one call payment to `peer` may carry under this grant now,
    /// msat: the signed per-payment value, or on a relation grant the peer's
    /// envelope per-act maximum (none: nothing).
    pub(crate) fn call_payment_limit(&self, peer: &str) -> u64 {
        if self.recipients_only {
            self.per_act_max_by_recipient.get(peer).copied().unwrap_or(0)
        } else {
            self.per_call_max_msat
        }
    }

    /// Every draw from a hold (a block, its retry or its recovery) is bounded
    /// by the grant as it is now: the hold's pinned per-block ceiling must fit
    /// [`Self::call_payment_limit`]. A hold persisted under an earlier rule
    /// can exceed it; such a hold never pays again.
    pub(crate) fn check_call_hold(&self, terms: &CallSpendTerms) -> Result<(), BudgetRefusal> {
        let max_msat = self.call_payment_limit(&terms.peer);
        if terms.per_block_msat.saturating_add(terms.per_block_fee_msat) > max_msat {
            return Err(BudgetRefusal::PerCall { max_msat });
        }
        Ok(())
    }

    /// The most one paid call signal of this purpose to `peer` may carry
    /// now, msat. A signal is a message-sized payment: the call limit held
    /// to the messaging cap.
    pub(crate) fn call_debit_limit(&self, peer: &str, purpose: CallPayment) -> u64 {
        match purpose {
            CallPayment::Media => self.call_payment_limit(peer),
            CallPayment::Signal => self.call_payment_limit(peer).min(self.messaging_per_call_max_msat()),
        }
    }

    /// A new hold also funds its closing signal, outside the caller's hold
    /// consent. Its reserved allowance (the quoted price plus routing
    /// allowance, at least the minimum closing reserve) must fit the limit
    /// that signal is paid under ([`Self::call_debit_limit`]), so an
    /// unpayable or outsized quote never holds the budget. It is refused
    /// before anything is reserved.
    pub(crate) fn check_call_closing(&self, terms: &CallSpendTerms) -> Result<(), BudgetRefusal> {
        let closing_msat = terms.closing_allowance_msat();
        let max_msat = self.call_debit_limit(&terms.peer, CallPayment::Signal);
        if closing_msat > max_msat {
            return Err(BudgetRefusal::CallClosingAboveLimit { closing_msat, max_msat });
        }
        Ok(())
    }

    /// A paid call signal at wallet dispatch, on every guarded poll: each of
    /// its whole charges (routing allowance included) must fit
    /// [`Self::call_debit_limit`] as the grant is now, after any renewal.
    pub(crate) fn check_call_debit(&self, charges: &[Charge], purpose: CallPayment) -> Result<(), BudgetRefusal> {
        for charge in charges {
            let max_msat = self.call_debit_limit(&charge.recipient, purpose);
            if charge.amount_msat > max_msat {
                return Err(BudgetRefusal::PerCall { max_msat });
            }
        }
        Ok(())
    }

    /// Close each open hold that fails [`Self::check_call_hold`], releasing
    /// what it has not paid. With `only`, just that call (peer, call id).
    /// Returns the refusal for the last hold closed, if any.
    pub(crate) fn close_holds_over_limit(&mut self, only: Option<(&str, &str)>) -> Option<BudgetRefusal> {
        let over: Vec<(String, BudgetRefusal)> = self
            .call_reservations
            .iter()
            .filter(|(_, call)| !call.closed)
            .filter(|(_, call)| only.is_none_or(|(peer, id)| call.terms.peer == peer && call.terms.call_id == id))
            .filter_map(|(id, call)| self.check_call_hold(&call.terms).err().map(|refusal| (id.clone(), refusal)))
            .collect();
        let mut refused = None;
        for (id, refusal) in over {
            self.close_call(&id);
            refused = Some(refusal);
        }
        refused
    }

    /// Keep only small, recent finished receipts. Open holds and unresolved
    /// children are never evicted, even under count pressure.
    pub(crate) fn prune_call_tombstones(&mut self, now: i64) {
        const RETAIN_SECS: i64 = 24 * 60 * 60;
        const MAX_TOMBSTONES: usize = 256;
        let mut finished = Vec::new();
        for (id, call) in &mut self.call_reservations {
            if call.closed && call.draws.is_empty() && call.outcome_recorded {
                // Upgrade receipts written before compaction existed.
                call.paid_sequences.clear();
                let at = *call.finished_at.get_or_insert(now);
                finished.push((at, id.clone()));
            }
        }
        finished.sort();
        let excess = finished.len().saturating_sub(MAX_TOMBSTONES);
        for (index, (at, id)) in finished.into_iter().enumerate() {
            if index < excess || now.saturating_sub(at) >= RETAIN_SECS {
                self.call_reservations.remove(&id);
            }
        }
    }

    /// A child was consumed by try_resolve_spend. Return unused funds to an
    /// open hold; after close, return them to the grant. Never count a block
    /// as another breaker payment/outcome.
    pub(crate) fn resolve_call_draw(
        &mut self,
        id: &str,
        peer: &str,
        reserved: u64,
        actual: u64,
        payment_failed: bool,
    ) -> bool {
        let Some(parent) = self
            .call_reservations
            .iter()
            .find(|(_, call)| call.terms.peer == peer && call.draws.contains_key(id))
            .map(|(id, _)| id.clone())
        else {
            return false;
        };
        let call = self
            .call_reservations
            .get_mut(&parent)
            .expect("located call");
        let seq = call.draws.remove(id).expect("located draw");
        call.payment_failed |= payment_failed && actual == 0;
        if actual > 0 {
            call.paid_sequences.insert(seq);
        }
        call.spent_msat = call.spent_msat.saturating_add(actual);
        let closed = call.closed;
        let unused = reserved.saturating_sub(actual);
        if closed {
            call.released_msat = call.released_msat.saturating_add(unused);
            self.resolve(peer, reserved, actual);
        } else {
            // Never recreate a missing parent: keep its liability held if the
            // ledger is inconsistent, rather than making funds spendable twice.
            if let Some(remaining) = self.pending.get_mut(&parent).and_then(|r| r.get_mut(peer)) {
                *remaining = remaining.saturating_add(unused);
            }
            if actual > reserved {
                self.resolve(peer, 0, actual - reserved);
            }
        }
        self.record_call_outcome(&parent);
        true
    }

    /// Whether any call this grant funds is still open or still paying.
    pub(crate) fn has_open_call(&self) -> bool {
        self.call_reservations.values().any(|call| !call.closed || !call.draws.is_empty())
    }

    /// Take out every ordinary payment whose outcome is still unknown (not
    /// a call hold or one of its blocks), with its operation link, and
    /// release its amount here. Give them to the successor with
    /// [`Self::accept_open_payments`]: they are already sent, so they move
    /// whatever the successor has left, keep their failure slots there and
    /// settle there once.
    pub(crate) fn take_open_payments(&mut self) -> Vec<OpenPayment> {
        let ids: Vec<String> = self
            .pending
            .keys()
            .filter(|id| !self.call_reservations.contains_key(*id) && !self.holds_draw(id))
            .cloned()
            .collect();
        ids.into_iter()
            .map(|id| {
                let recipients = self.pending.remove(&id).expect("listed payment");
                for (recipient, amount) in &recipients {
                    self.resolve(recipient, *amount, 0);
                }
                let link = self.operation_links.remove(&id);
                OpenPayment { id, recipients, link }
            })
            .collect()
    }

    /// Take over payments from [`Self::take_open_payments`]. Their amounts
    /// count here even past the budget, which only leaves less for new ones.
    pub(crate) fn accept_open_payments(&mut self, payments: Vec<OpenPayment>) {
        for payment in payments {
            if self.pending.contains_key(&payment.id) {
                continue;
            }
            for (recipient, amount) in &payment.recipients {
                self.used_msat = self.used_msat.saturating_add(*amount);
                let used = self.used_by_recipient.entry(recipient.clone()).or_insert(0);
                *used = used.saturating_add(*amount);
            }
            if let Some(link) = payment.link {
                self.operation_links.insert(payment.id.clone(), link);
            }
            self.pending.insert(payment.id, payment.recipients);
        }
    }

    /// What call `id` still holds here, msat: its unpaid remainder and its
    /// blocks in flight, which is what a carry to the next window moves.
    pub(crate) fn call_outstanding(&self, id: &str) -> u64 {
        let Some(call) = self.call_reservations.get(id) else {
            return 0;
        };
        std::iter::once(id.to_string())
            .chain(call.draws.keys().cloned())
            .filter_map(|key| self.pending.get(&key))
            .flat_map(|recipients| recipients.values())
            .fold(0u64, |sum, amount| sum.saturating_add(*amount))
    }

    /// Whether reservation `id` is a block drawn from one of this grant's calls.
    pub(crate) fn holds_draw(&self, id: &str) -> bool {
        self.call_reservations.values().any(|call| call.draws.contains_key(id))
    }

    /// Whether any call this grant funds still has a block whose outcome is
    /// not settled.
    pub(crate) fn has_unsettled_draw(&self) -> bool {
        self.call_reservations.values().any(|call| !call.draws.is_empty())
    }

    /// Whether `successor` could fund what a carried hold still has
    /// (`outstanding`) under every restriction a new reservation meets: not
    /// paused, payee allowed, the hold's per-block ceiling and closing signal
    /// within its per-payment limits (and a live envelope on a relation
    /// grant), and room in its recipient budget and its total.
    fn fits_carried_hold(&self, terms: &CallSpendTerms, outstanding: u64, now: i64) -> bool {
        let peer = &terms.peer;
        let recipient_room = self.per_recipient_msat.get(peer).is_none_or(|cap| {
            cap.saturating_sub(self.used_by_recipient.get(peer).copied().unwrap_or(0)) >= outstanding
        });
        !self.is_paused()
            && self.payee_allowlist.as_ref().is_none_or(|payees| payees.contains(peer))
            && self.check_call_hold(terms).is_ok()
            && self.check_call_closing(terms).is_ok()
            && self.envelopes_live(std::iter::once(peer), now)
            && recipient_room
            && self.remaining_msat() >= outstanding
    }

    /// Move every call still open or still paying to `successor`, once, with
    /// what its hold has left and its blocks in flight, when the successor
    /// can fund it ([`Self::fits_carried_hold`]). The successor is charged
    /// exactly that remainder, which the call's own settlement and release
    /// then resolve; minutes already paid stay with this grant, and no
    /// breaker count is made again. A call that does not fit is closed here
    /// instead: its unpaid remainder is released at once and any block in
    /// flight settles on this grant. Returns each moved call's `peer:call_id`.
    pub(crate) fn move_open_calls_to(&mut self, successor: &mut GrantBudget, now: i64) -> Vec<String> {
        let ids: Vec<String> = self
            .call_reservations
            .iter()
            .filter(|(id, call)| (!call.closed || !call.draws.is_empty()) && !successor.call_reservations.contains_key(*id))
            .map(|(id, _)| id.clone())
            .collect();
        let mut moved = Vec::with_capacity(ids.len());
        for id in ids {
            let call = &self.call_reservations[&id];
            let keys: Vec<String> = std::iter::once(id.clone()).chain(call.draws.keys().cloned()).collect();
            let outstanding = keys.iter().filter_map(|key| self.pending.get(key))
                .flat_map(|recipients| recipients.values())
                .fold(0u64, |sum, amount| sum.saturating_add(*amount));
            if call.closed || !successor.fits_carried_hold(&call.terms, outstanding, now) {
                self.close_call(&id);
                continue;
            }
            let call = self.call_reservations.remove(&id).expect("listed call");
            let peer = call.terms.peer.clone();
            for key in keys {
                if let Some(recipients) = self.pending.remove(&key) {
                    successor.pending.insert(key.clone(), recipients);
                }
                if let Some(link) = self.operation_links.remove(&key) {
                    successor.operation_links.insert(key, link);
                }
            }
            successor.used_msat = successor.used_msat.saturating_add(outstanding);
            if outstanding > 0 {
                let used = successor.used_by_recipient.entry(peer.clone()).or_insert(0);
                *used = used.saturating_add(outstanding);
            }
            self.resolve(&peer, outstanding, 0);
            moved.push(format!("{peer}:{}", call.terms.call_id));
            successor.call_reservations.insert(id, call);
        }
        moved
    }

    /// Extend open call `id`'s hold by `add_minutes` more minutes at its
    /// pinned per-block ceiling. The extra amount is a new reservation for
    /// the call's peer and meets every bound one does here: the owner's
    /// per-payment limit, a relation envelope, the circuit breakers (it
    /// counts as one more payment and its amount counts toward the 10-minute
    /// velocity limit), the budget left and the peer's recipient budget.
    /// Either all of it is held and the call's minute limit and total grow
    /// together, or nothing changes. The closing reserve is unchanged.
    pub(crate) fn renew_call(&mut self, id: &str, add_minutes: u16, now: i64) -> Result<(), BudgetRefusal> {
        let call = self.call_reservations.get(id)
            .ok_or_else(|| BudgetRefusal::Unpriced("call has no spend reservation".into()))?;
        if call.closed {
            return Err(BudgetRefusal::Unpriced("call reservation is closed".into()));
        }
        let minutes = call.terms.max_call_minutes.checked_add(add_minutes)
            .filter(|minutes| add_minutes > 0 && *minutes <= CALL_MAX_MINUTES)
            .ok_or_else(|| BudgetRefusal::Unpriced("call duration must be between 1 and 240 minutes".into()))?;
        let ceiling = call.terms.per_block_msat.saturating_add(call.terms.per_block_fee_msat);
        let amount = ceiling.checked_mul(u64::from(add_minutes))
            .ok_or_else(|| BudgetRefusal::Unpriced("call reservation overflow".into()))?;
        let reserved = call.terms.reserved_msat.checked_add(amount)
            .ok_or_else(|| BudgetRefusal::Unpriced("call reservation overflow".into()))?;
        let peer = call.terms.peer.clone();
        self.check_call_hold(&call.terms)?;
        // Never recreate a missing parent (see `resolve_call_draw`).
        if self.pending.get(id).and_then(|r| r.get(&peer)).is_none() {
            return Err(BudgetRefusal::Unpriced("call reservation is not available".into()));
        }
        self.reserve_call_at(&[Charge { recipient: peer.clone(), amount_msat: amount }], ceiling, now)?;
        let held = self.pending.get_mut(id).and_then(|r| r.get_mut(&peer)).expect("checked above");
        *held = held.saturating_add(amount);
        let call = self.call_reservations.get_mut(id).expect("located call");
        call.terms.max_call_minutes = minutes;
        call.terms.reserved_msat = reserved;
        Ok(())
    }

    pub(crate) fn close_call(&mut self, id: &str) {
        let Some(call) = self.call_reservations.get_mut(id) else {
            return;
        };
        if call.closed {
            return;
        }
        call.closed = true;
        let peer = call.terms.peer.clone();
        let unused = self
            .pending
            .remove(id)
            .and_then(|r| r.get(&peer).copied())
            .unwrap_or(0);
        call.released_msat = call.released_msat.saturating_add(unused);
        self.resolve(&peer, unused, 0);
        self.record_call_outcome(id);
    }

    fn record_call_outcome(&mut self, id: &str) {
        let call = self.call_reservations.get_mut(id).expect("located call");
        if call.closed && call.draws.is_empty() && !call.outcome_recorded {
            call.outcome_recorded = true;
            call.finished_at = Some(chrono::Utc::now().timestamp());
            call.paid_sequences.clear();
            let (reserved, spent, failed) = (call.terms.reserved_msat, call.spent_msat, call.payment_failed);
            // A declined/unanswered call did not fail a payment.
            if spent > 0 || failed {
                self.record_outcome(reserved, spent, chrono::Utc::now().timestamp());
            }
            self.prune_call_tombstones(chrono::Utc::now().timestamp());
        }
    }
}

/// An ordinary payment in flight, moving between windows.
pub(crate) struct OpenPayment {
    id: String,
    recipients: BTreeMap<String, u64>,
    link: Option<OperationReservationLink>,
}

impl OpenPayment {
    /// Its reservation id.
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    /// What it reserved, msat.
    pub(crate) fn amount_msat(&self) -> u64 {
        self.recipients.values().fold(0u64, |sum, amount| sum.saturating_add(*amount))
    }
}
