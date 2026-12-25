//! One invoice, one payment, whoever asks and by whichever route.
//!
//! The wallet refuses an invoice it knows. But a wallet can lose the record of a
//! payment, and then the box's own records are all there is: a payment one of
//! them holds as settled, on its way or unknown may have been paid. The rule is
//! the same for every payer, messages and admissions too, and has two halves:
//!
//! - **A claim.** Before an invoice is handed to the wallet its payment hash is
//!   written down, once, by whoever hands it over ([`take`]). It is taken back
//!   only when it is proven that nothing was sent ([`Claim::release`]). Looking
//!   for one is one read by key, however many payments the box has made.
//! - **Everything from before there were claims**: the ledger of direct payments,
//!   messages and admissions with their journal, and sponsor gifts. Their hashes
//!   are read once and kept in memory, 32 bytes each. Only a hash found among
//!   them, or claimed, is looked for in the records themselves.
//!
//! A payment that is proven to have failed is no reason to refuse. The wallet
//! goes on saying "failed" until it has been asked again, and longer if its answer
//! is lost. So its "failed" ends only a payment it can be about: the first one of
//! an invoice, or one it has answered about since ([`Phase`], [`status`]).
//!
//! An earlier
//! request under the same id is not asked here: it answers from its record. A
//! record that cannot be read refuses every payment until it can be: nobody
//! knows what it says. For what is older than the claims that ends once all of
//! it was read (`before_claims`).
//!
//! One database serves one box: that two payments do not take over a claim at the
//! same moment is held in memory.
use super::{approved, direct};
use crate::error::ApiError;
use crate::pairing::approved_payment::{ALREADY_MADE, INVOICE_USED, UNRESOLVED};
use crate::state::AppState;
use konsensus_core::traits::lightning::{LightningError, PaymentDetails, PaymentDirection, PaymentStatus};
use konsensus_storage::channel_open::CHANNEL_OPEN_PENDING;
use konsensus_storage::ChannelOpenOperation;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Why nothing is paid while a record of earlier payments cannot be read.
const RECORDS_UNREADABLE: &str = "payment_records_unreadable";

/// Who is about to pay. What it has just written about this very payment is no
/// earlier one.
#[derive(Clone, Copy)]
pub(crate) enum Payer<'a> {
    /// A direct payment, or an approved one, under this ledger key.
    Direct(&'a str),
    /// A message.
    Message,
    /// An admission, for the operation that names it if there is one.
    Admission(Option<&'a str>),
    /// The sponsor kit with this id.
    Sponsor(&'a str),
}

impl Payer<'_> {
    /// How a claim names its payer.
    fn name(&self) -> &str {
        match self {
            Self::Direct(key) => key,
            Self::Message => "message",
            Self::Admission(_) => "admission",
            Self::Sponsor(_) => "sponsor",
        }
    }
}

/// What a record says of an earlier payment that has not failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Sent {
    Settled,
    /// Not final as far as the record knows.
    Open,
}

/// The right to be the only one claiming.
pub(crate) type Turn<'a> = tokio::sync::MutexGuard<'a, ()>;

/// Payment hashes on record from before the box claimed them.
pub(crate) type OldHashes = HashSet<[u8; 32]>;

/// `what` cannot be read, so nobody knows whether the invoice was paid before.
/// Asked again at the next payment: it heals when the record can be read.
fn unreadable(what: &'static str) -> impl Fn(&dyn std::fmt::Display) -> ApiError {
    move |error| {
        tracing::warn!(what, %error, "no invoice is paid: a record of earlier payments cannot be read");
        let way_out = match what {
            ADMISSIONS | GIFTS => {
                " Only if it cannot be repaired: keep a copy, and move that one file out of its \
                 folder to go on. It is the only record of the invoices it names, and the box could \
                 then pay one of them again."
            }
            ROWS => " Restore the database from a backup. docs/v2/OWNER-APPROVALS.md says what is left without one.",
            _ => "",
        };
        ApiError::Conflict(format!(
            "This box cannot read {what}, so it does not know whether this invoice was paid before. \
             Nothing was sent. It pays no invoice until it can read it, and tries again at the next \
             payment; a restart is not needed.{way_out} The reason: {error}"
        ))
        .with_reason(RECORDS_UNREADABLE)
    }
}
/// The records, as the owner is told of them.
const LEDGER: &str = "its payment ledger (in its database)";
const ROWS: &str = "some rows of its payment ledger (in its database)";
const MESSAGES: &str = "its sent messages (in its database)";
const ADMISSIONS: &str = "its record of paid admissions (the files in admission-attempts)";
const GIFTS: &str = "its record of sponsor gifts (sponsor/kits.json)";

fn bytes(hash: &str) -> Option<[u8; 32]> {
    hex::decode(hash).ok()?.try_into().ok()
}

fn claim_key(hash: &str) -> String {
    format!("invoice:{}", hash.to_ascii_lowercase())
}

/// How far the payment that holds a claim has come.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    /// The first payment of this invoice: a failure the wallet knows is its own.
    First,
    /// An earlier one failed. This one was not handed to the wallet yet, whose
    /// "failed" is about the earlier one.
    Again,
    /// As before, and it was handed over, or the box stopped while it was. The
    /// wallet has not answered.
    AgainSent,
    /// The wallet has answered about this payment: what it says now is of it.
    Answered,
    /// Proven that nothing was sent.
    Over,
}

/// Who holds a claim, and how far they are. Kept with the claim.
#[derive(Clone, Serialize, Deserialize)]
struct Holder {
    attempt: String,
    by: String,
    phase: Phase,
    /// The block height when a second try was handed over, or the first one seen
    /// after that. Nothing of it can be older.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    height: Option<u64>,
    /// Who tried before. Their tries were proven to be over, with nothing paid,
    /// when this one took the claim: what the wallet says now is not of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    failed: Vec<String>,
}

impl Holder {
    /// Whether `payer` tried before the one who holds the claim, and failed.
    fn has_failed(&self, payer: Payer<'_>) -> bool {
        self.by != payer.name() && self.failed.iter().any(|by| by == payer.name())
    }

    fn of(claim: &ChannelOpenOperation) -> Result<Self, ApiError> {
        let Some(kept) = claim.result.as_deref() else {
            let by = String::from_utf8_lossy(&claim.request).into_owned();
            return Ok(Self { attempt: String::new(), by, phase: Phase::First, height: None, failed: Vec::new() });
        };
        serde_json::from_slice(kept).map_err(|e| unreadable(LEDGER)(&e))
    }
}

/// An invoice claimed for one payment. While this lives the payment is under way
/// and nobody else can claim the invoice, whatever the wallet says.
#[must_use]
pub(crate) struct Claim {
    hash: String,
    holder: Holder,
    runtime: Arc<crate::state::MessageRuntime>,
    asked: Option<Asked>,
}

/// Whether the wallet was asked, for a payment that something can still refuse
/// between [`Claim::hand_over`] and that moment.
#[derive(Clone, Default)]
pub(crate) struct Asked(Arc<AtomicBool>);

impl Asked {
    /// The wallet is asked now, with nothing to wait for in between.
    pub(crate) fn now(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        under_way(&self.runtime).remove(&self.holder.attempt);
    }
}

fn under_way(runtime: &crate::state::MessageRuntime) -> std::sync::MutexGuard<'_, HashSet<String>> {
    runtime.invoices_under_way.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Claim {
    /// From here the payer says itself when it asks the wallet. A payer that does
    /// not call this counts as having asked.
    pub(crate) fn asking(&mut self) -> Asked {
        self.asked.get_or_insert_with(Asked::default).clone()
    }

    /// Whether it is proven that the wallet was not asked.
    pub(crate) fn never_asked(&self) -> bool {
        self.asked.as_ref().is_some_and(|asked| !asked.0.load(Ordering::SeqCst))
    }

    /// The wallet is asked next. Only a payment of an invoice that has failed
    /// before needs this written down, and is not sent if it cannot be.
    pub(crate) async fn hand_over(&mut self, state: &AppState) -> Result<(), ApiError> {
        if self.holder.phase != Phase::Again {
            return Ok(());
        }
        self.holder.height = approved::height(state).await;
        if self.write(state, Phase::AgainSent).await.map_err(|e| unreadable(LEDGER)(&e))? {
            return Ok(());
        }
        Err(refused(Sent::Open, false))
    }

    /// What the wallet answered. No answer that says leaves the claim as it is.
    pub(crate) async fn answered(&mut self, state: &AppState, answer: &Result<PaymentDetails, LightningError>) {
        match answer {
            Ok(_) if self.holder.phase == Phase::AgainSent => {
                if let Err(error) = self.write(state, Phase::Answered).await {
                    tracing::warn!(%error, "an invoice whose payment may fail stays claimed");
                }
            }
            Err(LightningError::PaymentNotDispatched(_) | LightningError::NotReady) => self.refused(state).await,
            Ok(_) | Err(_) => {}
        }
    }

    /// Nothing was sent. If the wallet was asked it can have written down a failure
    /// all the same, so the next payment of the invoice is a second one. If it was
    /// not, what it says of the next one is of that one.
    pub(crate) async fn refused(&mut self, state: &AppState) {
        if self.never_asked() {
            return self.release(state).await;
        }
        if let Err(error) = self.write(state, Phase::Over).await {
            tracing::warn!(%error, "an invoice that was not paid stays claimed");
        }
    }

    /// The wallet was never asked: the invoice may be paid another time. That an
    /// earlier payment of it failed stays known.
    pub(crate) async fn release(&mut self, state: &AppState) {
        let released = if self.holder.phase == Phase::First {
            let _turn = state.message_runtime.invoice_claims.lock().await;
            match state.storage.get_channel_open_operation(&claim_key(&self.hash)).await {
                Ok(Some(claim)) if self.holds(&claim) => {
                    state.storage.delete_pending_channel_open_operation(&claim.operation_id).await
                }
                Ok(_) => Ok(false),
                Err(error) => Err(error),
            }
        } else {
            self.write(state, Phase::Over).await
        };
        if let Err(error) = released {
            tracing::warn!(%error, "an invoice that was not paid stays claimed");
        }
    }

    fn holds(&self, claim: &ChannelOpenOperation) -> bool {
        Holder::of(claim).is_ok_and(|holder| holder.attempt == self.holder.attempt)
    }

    /// Only while the claim is still this payment's.
    async fn write(&mut self, state: &AppState, phase: Phase) -> Result<bool, konsensus_storage::StorageError> {
        let _turn = state.message_runtime.invoice_claims.lock().await;
        let Some(claim) = state.storage.get_channel_open_operation(&claim_key(&self.hash)).await? else {
            return Ok(false);
        };
        if !self.holds(&claim) {
            return Ok(false);
        }
        let holder = Holder { phase, ..self.holder.clone() };
        // What ends a payment is worth a second and a third try.
        let mut written = keep(state, &claim, &holder).await;
        for _ in 0..2 {
            if written.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            written = keep(state, &claim, &holder).await;
        }
        let written = written?;
        if written {
            self.holder = holder;
        }
        Ok(written)
    }
}

/// Change who holds a claim in one write: it is never gone in between.
async fn keep(state: &AppState, claim: &ChannelOpenOperation, holder: &Holder) -> Result<bool, konsensus_storage::StorageError> {
    let kept = serde_json::to_vec(holder).map_err(|e| konsensus_storage::StorageError::Serialization(e.to_string()))?;
    state.storage.record_channel_open_outcome(claim, CHANNEL_OPEN_PENDING, Some(&kept), None).await
}

/// Claim `hash` for a payment that is about to be sent, or refuse it because any
/// record says that it was paid, is being paid or may have been paid.
///
/// Nobody else can claim until the turn is dropped, and the claim itself waits for
/// it too. A direct payment keeps it until its row is written: a claim of one
/// without a row was never sent. All others use [`claim`].
pub(super) async fn take<'a>(state: &'a AppState, hash: &str, payer: Payer<'_>) -> Result<(Claim, Turn<'a>), ApiError> {
    // Two for one invoice: the second finds the first one's claim.
    let turn = state.message_runtime.invoice_claims.lock().await;
    let before = look(state, hash, payer, false).await?;
    let by = payer.name();
    let holder = Holder {
        attempt: uuid::Uuid::new_v4().to_string(),
        by: by.into(),
        phase: if before.again { Phase::Again } else { Phase::First },
        height: None,
        failed: before.failed,
    };
    under_way(&state.message_runtime).insert(holder.attempt.clone());
    let claim = Claim { hash: hash.into(), holder, runtime: Arc::clone(&state.message_runtime), asked: None };
    let claimed = match &before.claim {
        // It is of a payment that failed or was never sent.
        Some(theirs) => keep(state, theirs, &claim.holder).await,
        None => {
            let mut new = ChannelOpenOperation::pending(claim_key(hash), String::new(), by.as_bytes().to_vec());
            new.result = Some(serde_json::to_vec(&claim.holder).map_err(|e| unreadable(LEDGER)(&e))?);
            state.storage.insert_channel_open_operation(&new).await
        }
    };
    if claimed.map_err(|e| unreadable(LEDGER)(&e))? {
        return Ok((claim, turn));
    }
    Err(refused(Sent::Open, false))
}

/// What the wallet says of a payment of `hash`, for whoever keeps a record of it.
/// A failure that can be the one of an earlier payment is not told as this one's,
/// and what became of a later payment is not told to one that failed before it.
pub(crate) async fn status(state: &AppState, hash: &str, payer: Payer<'_>) -> Result<PaymentDetails, LightningError> {
    status_or_unclear(state, hash, Some(payer)).await.map(|(details, _)| details)
}

/// [`status`], and whether nobody can tell any more how the last payment ended:
/// its answer is lost, nobody is making it, and the wallet names an earlier one.
/// Without a `payer` it is the last payment that is asked for, whoever made it.
pub(crate) async fn status_or_unclear(state: &AppState, hash: &str, payer: Option<Payer<'_>>) -> Result<(PaymentDetails, bool), LightningError> {
    // Read first: a payment that was answered before the wallet is asked is the
    // one the wallet speaks of.
    let claim = state.storage.get_channel_open_operation(&claim_key(hash)).await
        .map_err(|e| LightningError::Backend(format!("payment records unavailable: {e}")))?;
    let holder = claim.as_ref().map(Holder::of).transpose().map_err(|e| LightningError::Backend(e.to_string()))?;
    let answer = state.lightning.get_payment_status(hash).await;
    if payer.is_some_and(|payer| holder.as_ref().is_some_and(|holder| holder.has_failed(payer))) {
        return Ok((failed(hash, answer.ok()), false));
    }
    let mut details = answer?;
    let mut unclear = false;
    if details.direction == PaymentDirection::Outgoing
        && matches!(details.status, PaymentStatus::Failed | PaymentStatus::Expired)
    {
        if let Some(holder) = holder {
            let running = under_way(&state.message_runtime).contains(&holder.attempt);
            // While it is under way a wallet can write a failure and try on.
            if holder.phase == Phase::AgainSent || running {
                details.status = PaymentStatus::InFlight;
                unclear = !running;
            }
        }
    }
    Ok((details, unclear))
}

/// The failure of a payment that another one of the same invoice came after, which
/// the wallet names now if it still knows either.
fn failed(hash: &str, later: Option<PaymentDetails>) -> PaymentDetails {
    PaymentDetails {
        payment_hash: hash.into(),
        preimage: None,
        amount_msat: later.as_ref().map_or(0, |later| later.amount_msat),
        status: PaymentStatus::Failed,
        direction: PaymentDirection::Outgoing,
        timestamp: 0,
        memo: None,
        fee_msat: None,
    }
}

/// Whether the last payment of `hash` is a second try whose answer is lost and
/// which is over all the same: nobody can tell any more how it ended, by the rule
/// and the blocks an approved payment ends by. The invoice stays used. Never for a
/// `payer` who failed before that try.
pub(crate) async fn is_lost(state: &AppState, hash: &str, payer: Option<Payer<'_>>) -> bool {
    let Some((claim, holder)) = lost_answer(state, hash).await else { return false };
    if payer.is_some_and(|payer| holder.has_failed(payer)) {
        return false;
    }
    let Some(height) = approved::height(state).await else { return false };
    let Some(sent_height) = holder.height else {
        // It counts from now. Nobody changes the claim meanwhile.
        let _turn = state.message_runtime.invoice_claims.lock().await;
        let unchanged = lost_answer(state, hash).await.is_some_and(|(_, now)| now.attempt == holder.attempt);
        if unchanged {
            if let Err(error) = keep(state, &claim, &Holder { height: Some(height), ..holder }).await {
                tracing::warn!(%error, "block height of a payment not written");
            }
        }
        return false;
    };
    if !approved::is_over(state, sent_height, height).await {
        return false;
    }
    // Only a payment the wallet does not speak of. It is asked last, now that
    // nothing can change any more.
    match state.lightning.get_payment_status(hash).await {
        Ok(d) => d.direction == PaymentDirection::Outgoing && matches!(d.status, PaymentStatus::Failed | PaymentStatus::Expired),
        Err(error) => matches!(error, LightningError::PaymentNotFound(_)),
    }
}

/// The claim of a second try that was handed over, is not under way any more and
/// has no answer.
async fn lost_answer(state: &AppState, hash: &str) -> Option<(ChannelOpenOperation, Holder)> {
    let claim = state.storage.get_channel_open_operation(&claim_key(hash)).await.ok()??;
    let holder = Holder::of(&claim).ok()?;
    let lost = holder.phase == Phase::AgainSent && !under_way(&state.message_runtime).contains(&holder.attempt);
    lost.then_some((claim, holder))
}

/// As [`take`], without claiming: for an invoice that is only asked about. The
/// approvals themselves have been asked already, under their own lock.
pub(crate) async fn check(state: &AppState, hash: &str) -> Result<(), ApiError> {
    look(state, hash, Payer::Direct(""), true).await.map(drop)
}

/// [`take`] for whoever has nothing left to write before others may look.
pub(crate) async fn claim(state: &AppState, hash: &str, payer: Payer<'_>) -> Result<Claim, ApiError> {
    let (claim, turn) = take(state, hash, payer).await?;
    drop(turn);
    Ok(claim)
}

/// [`claim`] for a message or an admission: its sender is told what any other
/// message is told that was not sent and not paid, with the reason beside it.
pub(crate) async fn take_for_message(state: &AppState, hash: &str, payer: Payer<'_>) -> Result<Claim, ApiError> {
    claim(state, hash, payer).await.map_err(not_sent)
}

/// Read what the box paid before, ahead of a payment that is about to be written
/// among those records itself: it is no earlier one.
pub(crate) async fn read_records(state: &AppState) -> Result<(), ApiError> {
    read_old(state).await.map(drop)
}

pub(crate) fn not_sent(error: ApiError) -> ApiError {
    match error {
        ApiError::Reasoned { source, reason } => match *source {
            ApiError::Conflict(text) => ApiError::NotDispatched(text).with_reason(reason),
            other => other.with_reason(reason),
        },
        other => other,
    }
}

/// What was there of an invoice that may be paid.
struct Before {
    /// A claim whose payment failed or was never sent.
    claim: Option<ChannelOpenOperation>,
    /// The invoice was claimed or paid before, so the wallet may know a failure.
    again: bool,
    /// Who tried before, all of them without paying: see [`Holder::failed`].
    failed: Vec<String>,
}

/// `Ok` if nothing stands in the way.
async fn look(state: &AppState, hash: &str, payer: Payer<'_>, approvals_asked: bool) -> Result<Before, ApiError> {
    let mut found = Vec::new();
    let approving = approvals_asked || matches!(payer, Payer::Direct(key) if key.starts_with("pay_approved:"));
    if !approving {
        found.extend(state.pairing.as_ref().and_then(|service| service.approved_sent(hash)));
    }
    let claim = state.storage.get_channel_open_operation(&claim_key(hash)).await.map_err(|e| unreadable(LEDGER)(&e))?;
    let holder = claim.as_ref().map(Holder::of).transpose()?;
    // An approval on record is an earlier payment too.
    let again = claim.is_some() || !found.is_empty() || is_old(state, hash).await?;
    let mut open_rows = Vec::new();
    if again {
        found.extend(records(state, hash, payer, holder.as_ref(), &mut open_rows).await?);
    }
    if found.contains(&Sent::Settled) {
        return Err(refused(Sent::Settled, false));
    }
    // Wherever this ends well, everyone who tried before is proven to have failed.
    let mut failed = holder.as_ref().map(|holder| holder.failed.clone()).unwrap_or_default();
    failed.extend(holder.as_ref().map(|holder| holder.by.clone()));
    failed.extend(open_rows);
    failed.sort();
    failed.dedup();
    let before = Before { claim, again, failed };
    let phase = holder.as_ref().map(|holder| holder.phase);
    if holder.is_some_and(|holder| under_way(&state.message_runtime).contains(&holder.attempt)) {
        return Err(refused(Sent::Open, true));
    }
    if found.is_empty() {
        return Ok(before);
    }
    let answer = tokio::time::timeout(direct::STATUS_READ_TIMEOUT, state.lightning.get_payment_status(hash)).await;
    match answer {
        Ok(Ok(d)) if d.direction == PaymentDirection::Outgoing => match d.status {
            // Of this payment or of the one before it: nobody can tell.
            PaymentStatus::Failed | PaymentStatus::Expired if phase == Some(Phase::AgainSent) => {
                Err(refused(Sent::Open, false))
            }
            // Proven: it may be tried again.
            PaymentStatus::Failed | PaymentStatus::Expired => Ok(before),
            PaymentStatus::Settled => Err(refused(Sent::Settled, false)),
            PaymentStatus::Pending | PaymentStatus::InFlight => Err(refused(Sent::Open, true)),
        },
        Ok(Ok(_) | Err(LightningError::PaymentNotFound(_))) => Err(refused(Sent::Open, false)),
        // It knows perhaps, but not now: that is no reason to ask for a new one.
        Ok(Err(_)) | Err(_) => Err(ApiError::Conflict(
            "This invoice is on record as being paid already, and the wallet did not say how that went. \
             Nothing was sent now. Try again in a moment."
                .into(),
        )
        .with_reason(UNRESOLVED)),
    }
}

fn refused(sent: Sent, on_its_way: bool) -> ApiError {
    let (reason, text) = match (sent, on_its_way) {
        (Sent::Settled, _) => (ALREADY_MADE, "This invoice was paid already. Nothing was sent now."),
        (Sent::Open, true) => (UNRESOLVED, "This invoice is being paid already. Nothing was sent now."),
        (Sent::Open, false) => (
            INVOICE_USED,
            "This invoice may have been paid already: an earlier payment of it ended without an answer. \
             Nothing was sent now, because it could be paid twice. Ask the recipient whether the money \
             arrived; if it did not, they can make a new invoice.",
        ),
    };
    ApiError::Conflict(text.into()).with_reason(reason)
}

/// Whether `hash` is on a record that was there before this run first asked.
async fn is_old(state: &AppState, hash: &str) -> Result<bool, ApiError> {
    let old = read_old(state).await?;
    Ok(bytes(hash).is_some_and(|hash| old.as_ref().is_some_and(|old| old.contains(&hash))))
}

/// Read what was on record before, if this run has not yet. Nothing is kept of a
/// reading that failed: the next payment reads again.
async fn read_old(state: &AppState) -> Result<tokio::sync::MutexGuard<'_, Option<OldHashes>>, ApiError> {
    let mut old = state.message_runtime.old_payment_hashes.lock().await;
    if old.is_none() {
        let mut read = OldHashes::new();
        let me = state.identity.node_id().to_hex();
        read.extend(state.storage.list_sent_payment_hashes(&me).await.map_err(|e| unreadable(MESSAGES)(&e))?.iter().filter_map(|h| bytes(h)));
        read.extend(before_claims(state).await?.iter().filter_map(|h| bytes(h)));
        *old = Some(read);
    }
    Ok(old)
}

/// The one row that says that every earlier record was read, and which invoices
/// they named.
const ALL_READ: &str = "invoices:read-from-before";

/// The invoices that earlier payments name in the ledger, and admissions and gifts
/// in their files.
///
/// From the first time all of them could be read, every payment has a claim of its
/// own, and what was there before is written down here. So a row or a file that
/// cannot be read later stops nobody: only one that never could be. It may be the
/// one, so until then no invoice is paid.
async fn before_claims(state: &AppState) -> Result<Vec<String>, ApiError> {
    let kept = state.storage.get_channel_open_operation(ALL_READ).await.map_err(|e| unreadable(LEDGER)(&e))?;
    let mut hashes: Vec<String> = match &kept {
        Some(kept) => serde_json::from_slice(&kept.request).map_err(|e| unreadable(LEDGER)(&e))?,
        None => Vec::new(),
    };
    let payments = named_by_payments(state).await?;
    hashes.extend(payments.hashes.into_iter().map(|(hash, _)| hash));
    if !payments.damaged.is_empty() {
        let damaged = payments.damaged.join(", ");
        if kept.is_none() {
            return Err(unreadable(ROWS)(&damaged));
        }
        tracing::warn!(rows = %damaged, "payment records cannot be read; the invoices they named are known");
    }
    let files = [
        (ADMISSIONS, crate::handlers::messages::journaled_admissions(state)),
        (GIFTS, crate::handlers::sponsor::gift_hashes(state)),
    ];
    for (what, read) in files {
        match read {
            Ok(read) => hashes.extend(read),
            Err(error) if kept.is_some() => tracing::warn!(what, %error, "a file cannot be read; the invoices it named are known"),
            Err(error) => return Err(unreadable(what)(&error)),
        }
    }
    if kept.is_none() {
        let request = serde_json::to_vec(&hashes).map_err(|e| unreadable(LEDGER)(&e))?;
        let row = ChannelOpenOperation::pending(ALL_READ.into(), String::new(), request);
        if let Err(error) = state.storage.insert_channel_open_operation(&row).await {
            tracing::warn!(%error, "not written down that every record was read; read again after the next start");
        }
    }
    Ok(hashes)
}

/// The invoice payments in the ledger: the invoice each names, with its row, and
/// the ids of the damaged rows, which name none.
struct Payments {
    hashes: Vec<(String, ChannelOpenOperation)>,
    damaged: Vec<String>,
}

async fn named_by_payments(state: &AppState) -> Result<Payments, ApiError> {
    let found = state.storage.list_direct_payment_operations().await.map_err(|e| unreadable(LEDGER)(&e))?;
    let mut payments = Payments { hashes: Vec::new(), damaged: found.unreadable };
    for row in found.rows {
        match direct::invoice_hash(&row).filter(|hash| bytes(hash).is_some()) {
            Some(hash) => payments.hashes.push((hash, row)),
            None => payments.damaged.push(row.operation_id),
        }
    }
    Ok(payments)
}

/// What the records say of payments of `hash` that have not failed. `open_rows` are
/// the direct payments among them that have no outcome yet.
async fn records(
    state: &AppState,
    hash: &str,
    payer: Payer<'_>,
    holder: Option<&Holder>,
    open_rows: &mut Vec<String>,
) -> Result<Vec<Sent>, ApiError> {
    let mut found = Vec::new();
    if let Some(Holder { by: claimed_by, phase, .. }) = holder {
        if matches!(phase, Phase::Again | Phase::Over) {
            // Nothing was sent: its payer has let go of it, or the box stopped
            // before. What was sent before it is on record elsewhere.
        } else if direct::is_key(claimed_by) {
            // Its row is written after the claim and before the wallet is asked:
            // it knows better, and without one nothing was sent.
            let row = state.storage.get_channel_open_operation(claimed_by).await.map_err(|e| unreadable(LEDGER)(&e))?;
            // The id can have been used again since, for another invoice.
            let of_this = |row: &&ChannelOpenOperation| direct::invoice_hash(row).is_none_or(|named| named == hash);
            found.extend(row.as_ref().filter(of_this).and_then(direct::sent));
        } else {
            found.push(Sent::Open);
        }
    }
    let own = match payer {
        Payer::Direct(key) => key,
        _ => "",
    };
    let payments = named_by_payments(state).await?;
    for (named, row) in &payments.hashes {
        if row.operation_id != own && named == hash {
            let sent = direct::sent(row);
            if sent == Some(Sent::Open) {
                open_rows.push(row.operation_id.clone());
            }
            found.extend(sent);
        }
    }
    // This invoice is on record. A row that cannot be read may be the one.
    if payments.damaged.iter().any(|id| id != own) {
        found.push(Sent::Open);
    }
    let kit = match payer {
        Payer::Sponsor(id) => Some(id),
        _ => None,
    };
    // This invoice is on record. If a file cannot be read it may be the one.
    match crate::handlers::sponsor::sent(state, hash, kit) {
        Ok(sent) => found.extend(sent),
        Err(_) => found.push(Sent::Open),
    }
    let admitting = match payer {
        Payer::Admission(operation) => operation,
        _ => None,
    };
    found.extend(crate::handlers::messages::sent_invoice(state, hash, admitting).await.map_err(|e| unreadable(MESSAGES)(&e))?);
    match crate::handlers::messages::sent_admission(state, hash) {
        Ok(sent) => found.extend(sent),
        Err(_) => found.push(Sent::Open),
    }
    Ok(found)
}
