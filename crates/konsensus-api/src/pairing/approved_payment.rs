//! One invoice, approved once by an owner device, paid once.
//!
//! Every budget an owner device can approve pays messages and calls only. This
//! is the narrow way to pay an invoice on a box without an owner console: the
//! app on the box's own machine hands over the invoice, the node reads it and
//! states what it would pay, the owner device signs exactly that, and the node
//! pays it at once. Nothing stands afterwards.
//!
//! The approval and the record of the payment are one write under the pairing
//! lock. The record is what makes the hash unrepeatable and what the box's
//! limits count. It has no part in any spend grant: a payment neither opens,
//! draws on, replaces nor pauses the messaging window, whatever becomes of it.
//!
//! The box has one total per ten minutes, day and week for everything its
//! paired apps spend: messages, calls, console budgets and these payments,
//! whichever app starts them ([`PairingService::check_box_total`]). A payment
//! that is not settled yet can still leave, so its whole amount counts for the
//! day and the week for as long as that is so. For the ten minutes it counts
//! from its approval and again from when it settles, never longer: whoever
//! holds it could otherwise stop every message for as long as they like.
//!
//! At most one approved payment is unresolved at a time. A payment whose
//! outcome is unknown keeps its hash and its whole amount, however long that
//! takes: only the durable payment ledger and the wallet decide it, never the
//! clock alone.
//!
//! One case would never end: the node stopped around the moment it handed the
//! payment to the wallet, and the wallet has no record of it. The embedded wallet
//! now writes its record before it sends, but it did not in earlier versions, and
//! an approval does not say which version it was tried with. So it is no proof
//! that nothing was sent, and it is never called failed. Once the wallet is ready, still does
//! not know the payment, and the money could not leave any more and would be out
//! of every limit if it had ([`HELD_AT_MOST_BLOCKS`], [`COUNTS_AT_MOST_SECS`]),
//! the payment ends as
//! unknown and stops holding back others. Its invoice may still be payable, as
//! an invoice can live longer than that, and it may have been paid: it is not
//! approved again ([`INVOICE_USED`]).
use super::approval::{ApprovalReceipt, ApprovalView};
use super::{PairingError, PairingFile, PairingService};
use crate::spend_budget::{BoxPeriod, BoxRoom, BudgetRefusal};
use serde::{Deserialize, Serialize};

/// Additive feature detection for `pay_invoice` requests.
pub const PAY_INVOICE_CAPABILITY: &str = "owner_device_approval_pay_invoice_v1";

/// The invoice has expired.
pub const INVOICE_EXPIRED: &str = "payment_invoice_expired";
/// An earlier approved payment is not settled or failed yet.
pub const UNRESOLVED: &str = "payment_unresolved";
/// This invoice was paid already.
pub const ALREADY_MADE: &str = "payment_already_made";
/// This invoice was tried before: the wallet takes each payment hash once, or
/// nobody can tell whether it was paid.
pub const INVOICE_USED: &str = "payment_invoice_used";
/// The most one payment may cost, routing fee included.
pub const LIMIT_PER_PAYMENT: &str = "payment_limit_per_payment";
/// The most that may leave the box in ten minutes.
pub const LIMIT_TEN_MINUTES: &str = "payment_limit_10_minutes";
/// The most that may leave the box in 24 hours.
pub const LIMIT_DAILY: &str = "payment_limit_daily";
/// The most that may leave the box in seven days.
pub const LIMIT_WEEKLY: &str = "payment_limit_weekly";

const TEN_MINUTES: i64 = 600;
const DAY: i64 = 86_400;
const WEEK: i64 = 7 * DAY;
/// The wallet allows at most this many blocks for a whole route: after them
/// nothing of a payment can still be held, and it can no longer settle.
const ROUTE_AT_MOST_BLOCKS: u64 = 1_008;
/// How many blocks after it was handed to the wallet a payment that the wallet
/// does not know holds back others at least: its route, and as many again.
/// Blocks, not the box's clock: a clock that jumps must not end a payment that
/// is still on its way.
pub(crate) const HELD_AT_MOST_BLOCKS: u64 = 2 * ROUTE_AT_MOST_BLOCKS;
/// And how long after the last block of its route, by the timestamps of the
/// blocks. Blocks can come fast, and a payment that settled in that last block
/// counts for a full week. A week, and a day more than the few hours a block's
/// timestamp may be off: then it is out of every limit, and no clock of this
/// box had a part in it.
pub(crate) const COUNTS_AT_MOST_SECS: i64 = WEEK + DAY;
/// Final records are kept well past the week they count for, so that a clock
/// that jumped ahead and came back finds them again.
const KEEP: i64 = 30 * DAY;

pub(super) fn refusal_message(reason: &str) -> &'static str {
    match reason {
        INVOICE_EXPIRED => "this invoice has expired; ask for a new one",
        UNRESOLVED => "an earlier payment has no final outcome yet; wait for it",
        ALREADY_MADE => "this invoice was paid already",
        INVOICE_USED => {
            "this invoice was tried before and nobody can tell whether it was paid; ask the recipient before you pay again"
        }
        LIMIT_PER_PAYMENT => "this is more than one payment may cost on this box",
        LIMIT_TEN_MINUTES => "this is more than may leave this box within ten minutes",
        LIMIT_DAILY => "this is more than may leave this box within a day",
        _ => "this is more than may leave this box within a week",
    }
}

/// What the node read from the invoice, stated and signed. Never supplied by
/// the caller, except that it may ask for a lower fee ceiling.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PaymentTerms {
    /// The invoice's payment hash, hex.
    pub payment_hash: String,
    /// The Lightning key the invoice pays, hex.
    pub payee: String,
    /// The invoice's amount.
    pub amount_msat: u64,
    /// The most routing may cost on top.
    pub max_fee_msat: u64,
    /// The most the payment can cost in all: amount and fee ceiling.
    pub max_total_msat: u64,
    /// When the invoice stops being payable, Unix seconds.
    pub invoice_expires_at: i64,
}

impl PaymentTerms {
    /// Lines signed after the base fields, whose `recipient` is the payee and
    /// whose `max_total_msat` is the most the payment can cost.
    pub(super) fn message(&self) -> String {
        format!(
            "\npayment_amount_msat:{}\npayment_max_fee_msat:{}\npayment_hash:{}\npayment_expires_at:{}",
            self.amount_msat, self.max_fee_msat, self.payment_hash, self.invoice_expires_at
        )
    }
}

/// What is known about an approved payment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PaymentState {
    /// Approved; paid, being paid, or of unknown outcome. Counts in full.
    Unresolved,
    /// Settled at this cost, routing fee included.
    Settled {
        /// What left the wallet.
        spent_msat: u64,
        /// When the node learned that it settled, Unix seconds. It counts from
        /// here, for payments and for messages.
        at: i64,
    },
    /// Proven not to have left the wallet. Counts nothing.
    Failed,
    /// Never learned, and too old to matter for any limit. Not paid as far as
    /// the wallet knows, which is no proof.
    Unknown {
        /// When the node stopped waiting, Unix seconds.
        at: i64,
    },
}

impl PaymentState {
    /// Whether the wallet's final word is known.
    pub(crate) fn is_proven(&self) -> bool {
        matches!(self, Self::Settled { .. } | Self::Failed)
    }
}

/// One approved payment, kept while it is unresolved or counts for a limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedPayment {
    /// The operation the owner device signed, with the signature: what is paid,
    /// for whom, and on whose word.
    pub(super) approval: ApprovalReceipt,
    /// Unix seconds of the approval.
    pub approved_at: i64,
    /// Whether the wallet may have been asked to pay. Saved before it is
    /// asked, so `false` proves that nothing was sent. A record that does not
    /// say counts as asked.
    #[serde(default = "assume_asked")]
    pub started: bool,
    /// The block height when the wallet was asked, or the first one seen
    /// after that if there was none. Nothing of the payment can be older.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_height: Option<u64>,
    /// Its outcome.
    pub outcome: PaymentState,
}

/// How many more blocks must pass after `height` before a payment that was sent
/// at `sent_height` can end as unknown.
pub(crate) fn blocks_left(sent_height: u64, height: u64) -> u64 {
    sent_height.saturating_add(HELD_AT_MOST_BLOCKS).saturating_sub(height)
}

/// The last block in which a payment that was sent at `sent_height` can settle.
pub(crate) fn route_ends_at(sent_height: u64) -> u64 {
    sent_height.saturating_add(ROUTE_AT_MOST_BLOCKS)
}

fn assume_asked() -> bool {
    true
}

impl ApprovedPayment {
    /// How many more blocks must pass after `height` before this payment can
    /// end as unknown, if the wallet turns out not to know it.
    pub(crate) fn blocks_left(&self, height: u64) -> u64 {
        blocks_left(self.sent_height.unwrap_or(height), height)
    }

    /// The last block in which this payment could still settle; `height` stands
    /// in for the height it was sent at while that is not known.
    pub(crate) fn route_ends_at(&self, height: u64) -> u64 {
        route_ends_at(self.sent_height.unwrap_or(height))
    }
    /// The approval operation; it pays nothing else.
    pub fn op_id(&self) -> &str {
        &self.approval.operation().op_id
    }
    /// The pairing that asked.
    pub fn client_id(&self) -> &str {
        &self.approval.operation().client_id
    }
    /// The pairing whose key approved.
    pub fn approver_client_id(&self) -> &str {
        &self.approval.approver().client_id
    }
    /// The operation as its reader sees it.
    pub fn view(&self) -> ApprovalView {
        ApprovalView::used(self.approval.operation().clone())
    }
    /// The signed terms. A record without them (an edited file) pays nothing.
    pub fn terms(&self) -> Option<&PaymentTerms> {
        self.approval.operation().payment.as_ref()
    }
    fn hash(&self) -> &str {
        self.terms().map_or("", |t| &t.payment_hash)
    }

    fn is_kept(&self, now: i64) -> bool {
        let payable_until = self.terms().map_or(0, |t| t.invoice_expires_at);
        match self.outcome {
            PaymentState::Unresolved => true,
            PaymentState::Settled { at, .. } | PaymentState::Unknown { at } => {
                at > now - KEEP || payable_until > now
            }
            PaymentState::Failed => self.approved_at > now - DAY,
        }
    }
}

/// What may leave the box, whatever it is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bounds {
    per_payment_msat: u64,
    ten_minutes_msat: u64,
    daily_msat: u64,
    weekly_msat: u64,
}

impl Bounds {
    /// Each period with its start and its limit.
    fn periods(&self, now: i64) -> [(BoxPeriod, i64, u64); 3] {
        [
            (BoxPeriod::TenMinutes, now - TEN_MINUTES, self.ten_minutes_msat),
            (BoxPeriod::Day, now - DAY, self.daily_msat),
            (BoxPeriod::Week, now - WEEK, self.weekly_msat),
        ]
    }
}

impl PairingFile {
    /// What payments that settled after `from` cost.
    fn settled_since(&self, from: i64) -> u64 {
        self.approved_payments.iter().fold(0, |sum, p| match p.outcome {
            PaymentState::Settled { spent_msat, at } if at > from => sum.saturating_add(spent_msat),
            _ => sum,
        })
    }

    /// What approved payments count for `period`, which began at `from`: those
    /// that settled in it, and the one that can still leave. The day and the
    /// week count that one however old it is, the ten minutes only if it was
    /// approved in them.
    fn payments_in(&self, period: BoxPeriod, from: i64) -> u64 {
        self.approved_payments
            .iter()
            .filter(|p| p.outcome == PaymentState::Unresolved)
            .filter(|p| period != BoxPeriod::TenMinutes || p.approved_at > from)
            // A record without terms (an edited file) pays nothing.
            .filter_map(|p| p.terms())
            .fold(self.settled_since(from), |sum, terms| sum.saturating_add(terms.max_total_msat))
    }

    /// What the box has spent or may still spend in `period`, which began at
    /// `from`: everything, each msat once.
    fn spent_in(&self, period: BoxPeriod, from: i64) -> u64 {
        self.messages_in(period, from).saturating_add(self.payments_in(period, from))
    }

    /// What payments and calls that are not finished hold: it is taken from the
    /// day and the week for as long as they are not.
    pub(super) fn unfinished(&self) -> u64 {
        let budgets = self.grants.iter().filter_map(|g| g.budget.as_ref()).map(super::spend_view::held_msat);
        let approved = self
            .approved_payments
            .iter()
            .filter(|p| p.outcome == PaymentState::Unresolved)
            .filter_map(|p| p.terms())
            .map(|terms| terms.max_total_msat);
        budgets.chain(approved).fold(0, u64::saturating_add)
    }

    /// What messages, calls and console budgets count for `period`, which began
    /// at `from`.
    fn messages_in(&self, period: BoxPeriod, from: i64) -> u64 {
        match period {
            BoxPeriod::TenMinutes => self.box_spend.reserved_since(from),
            BoxPeriod::Day | BoxPeriod::Week => self.messages_since(from),
        }
    }
}

impl PairingService {
    /// The limits in effect on this box: its `[spend]` bounds, or the defaults
    /// without them. The one place that reads them here, for approved payments
    /// and for everything else alike.
    fn payment_bounds(&self) -> Bounds {
        let bounds = self.spend_bounds().view();
        Bounds {
            per_payment_msat: bounds.per_payment_max_msat,
            ten_minutes_msat: bounds.max_msat_per_10_minutes,
            daily_msat: bounds.daily_max_msat,
            weekly_msat: bounds.weekly_max_msat,
        }
    }

    /// Everything that can refuse a payment before it is sent, checked when it
    /// is asked for and again, under the same lock as the record, when it is
    /// signed: a person is never asked to sign what is refused a moment later.
    pub(super) fn check_payment(
        &self,
        file: &PairingFile,
        terms: &PaymentTerms,
        now: i64,
    ) -> Result<(), PairingError> {
        let refuse = |reason| Err(PairingError::PaymentRefused(reason));
        if terms.invoice_expires_at <= now {
            return refuse(INVOICE_EXPIRED);
        }
        // One at a time, this invoice or another: a payee can hold a payment
        // for days, and what it holds is unknown until it lets go.
        if file.approved_payments.iter().any(|p| p.outcome == PaymentState::Unresolved) {
            return refuse(UNRESOLVED);
        }
        if file.approved_payments.iter().any(|p| {
            p.hash() == terms.payment_hash && matches!(p.outcome, PaymentState::Settled { .. })
        }) {
            return refuse(ALREADY_MADE);
        }
        // It may have been paid, and the wallet may not know: it lost the record
        // once. The record here is kept for as long as the invoice is payable.
        if file.approved_payments.iter().any(|p| {
            p.hash() == terms.payment_hash && matches!(p.outcome, PaymentState::Unknown { .. })
        }) {
            return refuse(INVOICE_USED);
        }
        let bounds = self.payment_bounds();
        if terms.max_total_msat > bounds.per_payment_msat {
            return refuse(LIMIT_PER_PAYMENT);
        }
        match self.box_period_over(file, terms.max_total_msat, now) {
            None => Ok(()),
            Some(BoxPeriod::TenMinutes) => refuse(LIMIT_TEN_MINUTES),
            Some(BoxPeriod::Day) => refuse(LIMIT_DAILY),
            Some(BoxPeriod::Week) => refuse(LIMIT_WEEKLY),
        }
    }

    /// The first period whose total `msat` more would pass, if any.
    fn box_period_over(&self, file: &PairingFile, msat: u64, now: i64) -> Option<BoxPeriod> {
        self.payment_bounds()
            .periods(now)
            .into_iter()
            .find(|(period, from, limit)| file.spent_in(*period, *from).saturating_add(msat) > *limit)
            .map(|(period, ..)| period)
    }

    /// The most one payment may cost on this box, amount and fee together.
    pub(crate) fn payment_max_total_msat(&self) -> u64 {
        self.payment_bounds().per_payment_msat
    }

    /// Whether `msat` more, for whatever and from whichever app, still fits in
    /// what the box may spend. Called under the pairing lock, in the write that
    /// reserves it: two apps at the same instant cannot both have the last of
    /// it. What costs nothing always fits. The owner's own key never comes here.
    pub(super) fn check_box_total(
        &self,
        file: &PairingFile,
        msat: u64,
        now: i64,
    ) -> Result<(), BudgetRefusal> {
        match self.box_period_over(file, msat, now) {
            Some(period) if msat > 0 => {
                let held_msat = if period == BoxPeriod::TenMinutes { 0 } else { file.unfinished() };
                Err(BudgetRefusal::BoxLimit { period, held_msat })
            }
            _ => Ok(()),
        }
    }

    /// What the box may still spend, over all its paired apps.
    pub fn box_room(&self) -> BoxRoom {
        self.box_room_in(&self.lock().file, chrono::Utc::now().timestamp())
    }

    pub(super) fn box_room_in(&self, file: &PairingFile, now: i64) -> BoxRoom {
        let [ten_minutes, day, week] = self
            .payment_bounds()
            .periods(now)
            .map(|(period, from, limit)| limit.saturating_sub(file.spent_in(period, from)));
        BoxRoom {
            ten_minutes_remaining_msat: ten_minutes,
            daily_remaining_msat: day,
            weekly_remaining_msat: week,
            held_msat: file.unfinished(),
        }
    }

    /// Record a payment its owner device just signed, in the write that uses
    /// the approval up. From here its hash is taken and its amount counts.
    pub(super) fn record_payment(file: &mut PairingFile, payment: ApprovedPayment, now: i64) {
        file.approved_payments.retain(|p| p.is_kept(now));
        file.approved_payments.push(payment);
    }

    /// The approved payment `op_id` stands for, if there is one.
    pub fn approved_payment(&self, op_id: &str) -> Option<ApprovedPayment> {
        self.lock()
            .file
            .approved_payments
            .iter()
            .find(|p| p.op_id() == op_id)
            .cloned()
    }

    /// The payment without a final outcome that holds back others, if any.
    pub(crate) fn open_payment(&self) -> Option<ApprovedPayment> {
        self.lock()
            .file
            .approved_payments
            .iter()
            .find(|p| p.outcome == PaymentState::Unresolved)
            .cloned()
    }

    /// Approved payments without a proven outcome that this run is not paying
    /// right now: their outcome can be looked up. Also those that ended as
    /// unknown: one that settled after all has to count for the limits.
    pub(crate) fn payments_to_look_up(&self) -> Vec<String> {
        let inner = self.lock();
        inner
            .file
            .approved_payments
            .iter()
            .filter(|p| !p.outcome.is_proven() && !inner.payments_running.contains(p.op_id()))
            .map(|p| p.op_id().to_owned())
            .collect()
    }

    /// What the approvals say of a payment of `payment_hash` that has not failed.
    pub(crate) fn approved_sent(&self, payment_hash: &str) -> Option<crate::handlers::payments::once::Sent> {
        use crate::handlers::payments::once::Sent;
        let inner = self.lock();
        let said = |p: &ApprovedPayment| match p.outcome {
            PaymentState::Settled { .. } => Some(Sent::Settled),
            PaymentState::Unresolved | PaymentState::Unknown { .. } => Some(Sent::Open),
            PaymentState::Failed => None,
        };
        let mut said = inner.file.approved_payments.iter().filter(|p| p.hash() == payment_hash).filter_map(said);
        let first = said.next()?;
        Some(if said.any(|sent| sent == Sent::Settled) { Sent::Settled } else { first })
    }

    /// Whether the grant `client_id` holds now has already paid this invoice, or
    /// tried.
    pub(crate) fn grant_paid_invoice(&self, client_id: &str, payment_hash: &str) -> bool {
        let id = format!("hash:{payment_hash}");
        let inner = self.lock();
        inner.file.grants.iter().any(|g| {
            g.client_id == client_id && g.is_live(chrono::Utc::now().timestamp()) && g.budget.as_ref().is_some_and(|b| b.payment_ids.contains(&id))
        }) || Self::allowance_payment_consumed(&inner.file, client_id, &[id])
    }

    /// Whether this run is paying `op_id` now.
    pub(crate) fn payment_running(&self, op_id: &str) -> bool {
        self.lock().payments_running.contains(op_id)
    }

    /// The attempt to pay `op_id` is over, whatever came of it.
    pub(crate) fn payment_attempt_over(&self, op_id: &str) {
        self.lock().payments_running.remove(op_id);
    }

    /// Save that the wallet is about to be asked. If that cannot be saved, it
    /// must not be asked.
    pub(crate) fn mark_payment_started(&self, op_id: &str, height: Option<u64>) -> Result<(), PairingError> {
        let mut inner = self.lock();
        let payment = inner
            .file
            .approved_payments
            .iter_mut()
            .find(|p| p.op_id() == op_id && p.outcome == PaymentState::Unresolved)
            .ok_or(PairingError::UnknownOperation)?;
        payment.started = true;
        payment.sent_height = height;
        self.persist(&mut inner.file)
    }

    /// The first height seen after a payment was handed to the wallet without
    /// one. Never replaces an earlier one.
    pub(crate) fn note_sent_height(&self, op_id: &str, height: u64) -> Result<(), PairingError> {
        let mut inner = self.lock();
        let Some(payment) = inner
            .file
            .approved_payments
            .iter_mut()
            .find(|p| p.op_id() == op_id && p.sent_height.is_none())
        else {
            return Ok(());
        };
        payment.sent_height = Some(height);
        self.persist(&mut inner.file)
    }

    /// Write down an outcome. A proven one is never changed; one that ended as
    /// unknown still can become proven.
    pub(crate) fn resolve_payment_record(&self, op_id: &str, outcome: PaymentState) -> Result<(), PairingError> {
        let mut inner = self.lock();
        let Some(payment) = inner
            .file
            .approved_payments
            .iter_mut()
            .find(|p| p.op_id() == op_id && !p.outcome.is_proven())
        else {
            return Ok(());
        };
        let before = std::mem::replace(&mut payment.outcome, outcome);
        match self.persist(&mut inner.file) {
            Err(e) if !matches!(e, PairingError::MaybeSaved(_)) => {
                // Not written: it still counts in full, and is looked up again.
                if let Some(p) = inner.file.approved_payments.iter_mut().find(|p| p.op_id() == op_id) {
                    p.outcome = before;
                }
                Err(e)
            }
            _ => Ok(()),
        }
    }
}
