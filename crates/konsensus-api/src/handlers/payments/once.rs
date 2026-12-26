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
//! it was read (`before_claims`), and the owner can end it (`super::damaged`). A
//! claim that cannot be read holds back its own invoice only ([`read_claim`]).
//!
//! One database serves one box: that two payments do not take over a claim at the
//! same moment is held in memory.
use super::damaged::NewInvoices;
use super::{approved, direct};
use crate::error::ApiError;
use crate::pairing::approved_payment::{ALREADY_MADE, INVOICE_USED, UNRESOLVED};
use crate::state::AppState;
use konsensus_core::traits::lightning::{LightningError, PaymentDetails, PaymentDirection, PaymentStatus};
use konsensus_storage::channel_open::CHANNEL_OPEN_PENDING;
use konsensus_storage::{ChannelOpenOperation, DamagedRow, StorageError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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
            ROWS => {
                " On the box, `konsensus repair payment-records` shows its owner each of them, and retires \
                 one that cannot be repaired. docs/v2/OWNER-APPROVALS.md says what that costs."
            }
            _ => {
                " If it stays so after a restart, the database itself is damaged: \
                 docs/v2/OWNER-APPROVALS.md says what is left to do."
            }
        };
        ApiError::Conflict(format!(
            "This box cannot read {what}, so it does not know whether this invoice was paid before. \
             Nothing was sent now. It pays no invoice until it can read it, and tries again at the next \
             payment.{way_out} The reason: {error}"
        ))
        .with_reason(RECORDS_UNREADABLE)
    }
}
/// The records, as the owner is told of them.
const LEDGER: &str = "its payment ledger (in its database)";
const ROWS: &str = "some of its payment records (in its database)";
const MESSAGES: &str = "its sent messages (in its database)";
const ADMISSIONS: &str = "its record of paid admissions (the files in admission-attempts)";
const GIFTS: &str = "its record of sponsor gifts (sponsor/kits.json)";

fn bytes(hash: &str) -> Option<[u8; 32]> {
    hex::decode(hash).ok()?.try_into().ok()
}

pub(super) fn claim_key(hash: &str) -> String {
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
    /// The wallet has not answered about it and never will: no answer came until it
    /// could no longer be on its way ([`is_lost`]).
    Lost,
    /// Proven that nothing was sent.
    Over,
    /// Nothing was sent, because the wallet already held a payment of this invoice
    /// that had not failed, or did not say whether it did. Whose that is the box does
    /// not know. The invoice is free again once the wallet names a failure.
    WalletHasOne,
}

impl Phase {
    /// Whether a failure the wallet names can be the one of an earlier payment.
    fn no_answer(self) -> bool {
        matches!(self, Self::AgainSent | Self::Lost)
    }
}

/// Who holds a claim, and how far they are. Kept with the claim.
#[derive(Clone, Serialize, Deserialize)]
struct Holder {
    attempt: String,
    by: String,
    phase: Phase,
    /// The block height when a second try was handed over, or the first one seen
    /// after its answer was lost. Nothing of it can be newer.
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

    fn of(claim: &ChannelOpenOperation) -> Result<Self, StorageError> {
        let Some(kept) = claim.result.as_deref() else {
            let by = String::from_utf8_lossy(&claim.request).into_owned();
            return Ok(Self { attempt: String::new(), by, phase: Phase::First, height: None, failed: Vec::new() });
        };
        serde_json::from_slice(kept).map_err(|e| StorageError::Serialization(e.to_string()))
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
    /// not, or it knows of none, what it says of the next one is of that one.
    pub(crate) async fn refused(&mut self, state: &AppState) {
        if self.never_asked() {
            return self.release(state).await;
        }
        let known = tokio::time::timeout(direct::STATUS_READ_TIMEOUT, state.lightning.get_payment_status(&self.hash));
        let phase = match known.await {
            Ok(Err(LightningError::PaymentNotFound(_))) if self.holder.phase == Phase::First => {
                return self.release(state).await;
            }
            Ok(Ok(d))
                if d.direction == PaymentDirection::Outgoing
                    && !matches!(d.status, PaymentStatus::Failed | PaymentStatus::Expired) =>
            {
                Phase::WalletHasOne
            }
            // Refused perhaps because it holds one, which it can forget later.
            Err(_) => Phase::WalletHasOne,
            Ok(Err(error)) if !matches!(error, LightningError::PaymentNotFound(_)) => Phase::WalletHasOne,
            Ok(_) => Phase::Over,
        };
        if let Err(error) = self.write(state, phase).await {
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
    async fn write(&mut self, state: &AppState, phase: Phase) -> Result<bool, StorageError> {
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
async fn keep(state: &AppState, claim: &ChannelOpenOperation, holder: &Holder) -> Result<bool, StorageError> {
    let kept = serde_json::to_vec(holder).map_err(|e| StorageError::Serialization(e.to_string()))?;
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
    match claimed {
        Ok(true) => Ok((claim, turn)),
        Ok(false) => Err(refused(Sent::Open, false)),
        Err(error) => Err(no_record(state, hash, error).await),
    }
}

/// How a payment stands.
pub(crate) enum Told {
    Is(PaymentDetails),
    /// Over, and nobody can tell any more how it ended ([`is_lost`]). It may have
    /// been paid: whoever holds money for it counts that as spent. Were the wallet
    /// to learn of it after all, it is told as settled from then on.
    Unknown,
}

/// What the wallet says of a payment of `hash`, for whoever keeps a record of it.
/// A failure that can be the one of an earlier payment is not told as this one's,
/// and what became of a later payment is not told to one that failed before it.
pub(crate) async fn status(state: &AppState, hash: &str, payer: Payer<'_>) -> Result<Told, LightningError> {
    let answer = status_or_unclear(state, hash, Some(payer)).await;
    let unclear = match &answer {
        Ok((_, unclear)) => *unclear,
        Err(error) => matches!(error, LightningError::PaymentNotFound(_)),
    };
    if unclear {
        claim_from_before(state, hash, payer).await;
        if is_lost(state, hash, Some(payer)).await {
            return Ok(Told::Unknown);
        }
    }
    answer.map(|(details, _)| Told::Is(details))
}

/// A message, an admission or a gift that this box sent before it claimed invoices, and
/// that the wallet has no record of, gets a claim now: it ends as unknown like one that
/// is sent today, by the blocks from now on.
async fn claim_from_before(state: &AppState, hash: &str, payer: Payer<'_>) {
    if matches!(payer, Payer::Direct(_)) || !matches!(read_claim(state, hash).await, Ok(None)) {
        return;
    }
    if !matches!(state.lightning.get_payment_status(hash).await, Err(LightningError::PaymentNotFound(_))) {
        return;
    }
    let height = approved::height(state).await;
    let _turn = state.message_runtime.invoice_claims.lock().await;
    if !is_old(state, hash, false).await.unwrap_or(false) {
        return;
    }
    let holder = Holder {
        attempt: uuid::Uuid::new_v4().to_string(),
        by: payer.name().into(),
        phase: Phase::First,
        height,
        failed: Vec::new(),
    };
    let mut claim = ChannelOpenOperation::pending(claim_key(hash), String::new(), payer.name().as_bytes().to_vec());
    claim.result = serde_json::to_vec(&holder).ok();
    if let Err(error) = state.storage.insert_channel_open_operation(&claim).await {
        tracing::warn!(%error, "a payment from before is not written down yet as one whose answer is lost");
    }
}

/// Whose a claim is when its note cannot be read.
const DAMAGED: &str = "damaged";

/// The claim of `hash`, and who holds it.
///
/// One that cannot be read gets another in its place that says the least: somebody
/// asked the wallet to pay, and nobody knows the answer. So this invoice is not paid
/// again. That it arrived is still told; a failure is not, because it can be the one of
/// an earlier try. It ends by the blocks like any other whose answer is lost.
async fn read_claim(state: &AppState, hash: &str) -> Result<Option<(ChannelOpenOperation, Holder)>, StorageError> {
    let key = claim_key(hash);
    let found = match get_row(state, &key).await {
        Ok(None) => return Ok(None),
        Ok(Some(claim)) => Holder::of(&claim).map(|holder| (claim, holder)),
        Err(error) => Err(error),
    };
    let error = match found {
        Ok(found) => return Ok(Some(found)),
        Err(error) if error.is_damaged_row() || error.is_damaged_page() => error,
        Err(error) => return Err(error),
    };
    let on_page = error.is_damaged_page();
    let holder = Holder {
        attempt: DAMAGED.into(),
        by: DAMAGED.into(),
        phase: Phase::AgainSent,
        height: None,
        failed: Vec::new(),
    };
    let mut claim = ChannelOpenOperation::pending(key, String::new(), holder.by.clone().into_bytes());
    claim.result = Some(serde_json::to_vec(&holder).map_err(|e| StorageError::Serialization(e.to_string()))?);
    tracing::warn!(row = %claim.operation_id, %error, "the record of one invoice cannot be read; that invoice is not paid again");
    if !on_page {
        let moved = state.storage.retire_channel_open_operation(&super::damaged::kept_as(&claim), &claim).await?;
        return if moved { Ok(Some((claim, holder))) } else { Err(error) };
    }
    // The disk may read it again: it stays where it is, and counts again from then on.
    claim.operation_id = format!("{BESIDE}{}", claim.operation_id);
    if state.storage.insert_channel_open_operation(&claim).await? {
        return Ok(Some((claim, holder)));
    }
    match state.storage.get_channel_open_operation(&claim.operation_id).await? {
        Some(claim) => Holder::of(&claim).map(|holder| Some((claim, holder))),
        None => Err(error),
    }
}

/// What the id of a claim begins with that stands for one on a part of the disk that
/// cannot be read.
const BESIDE: &str = "beside:";

/// A row of the ledger, asked for again if the disk fails at it: only what stays so is
/// damage.
async fn get_row(state: &AppState, id: &str) -> Result<Option<ChannelOpenOperation>, StorageError> {
    let mut row = state.storage.get_channel_open_operation(id).await;
    for _ in 0..2 {
        if !row.as_ref().is_err_and(StorageError::is_damaged_page) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        row = state.storage.get_channel_open_operation(id).await;
    }
    row
}

/// Whether a payment of `hash` by somebody else than `payer` holds the claim, as far
/// as its note says whose it is.
pub(super) async fn is_claimed_by_another(state: &AppState, hash: &str, payer: Payer<'_>) -> bool {
    let claim = read_claim(state, hash).await;
    claim.is_ok_and(|claim| claim.is_some_and(|(_, holder)| holder.by != payer.name() && holder.by != DAMAGED))
}

/// The refusal of an invoice that nothing speaks against, and whose record cannot be
/// written. A new one is advised only if the box could write that one down.
async fn no_record(state: &AppState, hash: &str, error: StorageError) -> ApiError {
    if !error.is_damaged_page() {
        return unreadable(LEDGER)(&error);
    }
    let others = if error.is_corrupt_page() {
        match super::damaged::new_invoices(state.storage.as_ref()).await {
            Ok(NewInvoices::All) => "Other invoices can still be paid; the recipient can make a new one.",
            Ok(NewInvoices::Some) => "A new invoice can be refused too until the database is repaired.",
            Ok(NewInvoices::None) => "No invoice can be paid until the database is repaired, so a new one does not help.",
            Err(error) => return unreadable(LEDGER)(&error),
        }
    } else {
        "The disk may not take writes, so a new invoice can be refused too."
    };
    tracing::warn!(row = %claim_key(hash), %error, others, "an invoice is not paid: its record cannot be written");
    ApiError::Conflict(format!(
        "This box cannot write down that it pays this invoice, because its database is damaged there or its \
         disk fails. Nothing was sent. {others} {REPAIR} The reason: {error}"
    ))
    .with_reason(RECORDS_UNREADABLE)
}

const REPAIR: &str = "On the box, `konsensus repair payment-records` shows its owner what is damaged, and \
                      docs/v2/OWNER-APPROVALS.md says what can be done.";

/// The refusal of an invoice whose claim cannot be read, and so may be paid already.
/// `found` is what is known of it so far. A failure that the wallet names can be the one
/// of an earlier try, and is not told.
async fn unread_claim(state: &AppState, hash: &str, payer: Payer<'_>, mut found: Vec<Sent>, error: StorageError) -> ApiError {
    if !found.contains(&Sent::Settled) {
        found.extend(records(state, hash, payer, None, &mut Vec::new()).await);
    }
    if found.contains(&Sent::Settled) {
        return refused(Sent::Settled, false);
    }
    let answer = tokio::time::timeout(direct::STATUS_READ_TIMEOUT, state.lightning.get_payment_status(hash)).await;
    if let Ok(Ok(d)) = answer {
        match d.status {
            _ if d.direction != PaymentDirection::Outgoing => {}
            PaymentStatus::Settled => return refused(Sent::Settled, false),
            PaymentStatus::Pending | PaymentStatus::InFlight => return refused(Sent::Open, true),
            PaymentStatus::Failed | PaymentStatus::Expired => {}
        }
    }
    let (why, then) = if error.is_damaged_row() || error.is_damaged_page() {
        ("its database is damaged there", REPAIR)
    } else {
        ("its database did not answer", "It tries again at the next payment.")
    };
    tracing::warn!(row = %claim_key(hash), %error, "an invoice is not paid: its record can be neither read nor replaced");
    ApiError::Conflict(format!(
        "This box cannot read its record of this invoice, because {why}. It may already be paid: do not pay \
         it again in another way without asking the recipient. Nothing was sent now. {then} The reason: {error}"
    ))
    .with_reason(RECORDS_UNREADABLE)
}

/// [`status`], and whether nobody can tell any more how the last payment ended:
/// its answer is lost, nobody is making it, and the wallet names an earlier one.
/// Without a `payer` it is the last payment that is asked for, whoever made it.
pub(crate) async fn status_or_unclear(state: &AppState, hash: &str, payer: Option<Payer<'_>>) -> Result<(PaymentDetails, bool), LightningError> {
    // Read first: a payment that was answered before the wallet is asked is the
    // one the wallet speaks of.
    let claim = read_claim(state, hash).await;
    if let Err(error) = &claim {
        tracing::warn!(row = %claim_key(hash), %error, "the record of an invoice cannot be read; the wallet is asked all the same");
    }
    let cannot_read = claim.is_err();
    let holder = claim.ok().flatten().map(|(_, holder)| holder);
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
            if holder.phase.no_answer() || running {
                details.status = PaymentStatus::InFlight;
                unclear = !running;
            }
        } else if cannot_read {
            // Of this payment or of the one before it: nobody can tell.
            details.status = PaymentStatus::InFlight;
            unclear = true;
        }
    }
    Ok((details, unclear))
}

/// Whether any record from before the claims still names `hash`. One that does, and says
/// nothing against a payment, says that it failed. If none does, the record is lost.
async fn is_named(state: &AppState, hash: &str) -> bool {
    let named = |hashes: Result<Vec<String>, ApiError>| hashes.is_ok_and(|hashes| hashes.iter().any(|named| named == hash));
    named_by_payments(state).await.is_ok_and(|payments| payments.hashes.iter().any(|(named, _)| named == hash))
        || state.storage.list_outbox_operations_by_payment(hash).await.is_ok_and(|operations| !operations.is_empty())
        || named(crate::handlers::messages::journaled_admissions(state))
        || named(crate::handlers::sponsor::gift_hashes(state))
}

/// What the box itself knows of a payment that the wallet has no record of, or `None` if
/// it knows of none, or that nothing was paid.
pub(crate) async fn forgotten(state: &AppState, hash: &str) -> Option<Forgotten> {
    let holder = match read_claim(state, hash).await {
        Ok(claim) => claim.map(|(_, holder)| holder),
        Err(_) => return Some(Forgotten { settled: false, amount_msat: 0 }),
    };
    if holder.is_none() && !is_old(state, hash, false).await.unwrap_or(false) {
        return None;
    }
    let mut found = records(state, hash, Payer::Direct(""), holder.as_ref(), &mut Vec::new()).await;
    if found.is_empty() && holder.is_none() && !is_named(state, hash).await {
        found.push(Sent::Open);
    }
    // One that nobody can tell the end of is on record as spent, which is not paid.
    let lost = holder.as_ref().is_some_and(|holder| holder.phase == Phase::Lost);
    let settled = !lost && found.contains(&Sent::Settled);
    let rows = named_by_payments(state).await.map(|payments| payments.hashes).unwrap_or_default();
    let amount_msat = rows.iter().filter(|(named, _)| named == hash).find_map(|(_, row)| direct::invoice_amount(row));
    (!found.is_empty()).then_some(Forgotten { settled, amount_msat: amount_msat.unwrap_or(0) })
}

/// See [`forgotten`].
pub(crate) struct Forgotten {
    pub(crate) settled: bool,
    /// 0 if no record says.
    pub(crate) amount_msat: u64,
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

/// Whether the answer to the last payment of `hash` is lost and it is over all the
/// same: a second try, or a first one of a message, an admission or a gift that the
/// wallet has no record of. Nobody can tell any more how it ended, by the rule and the
/// blocks an approved payment ends by. The invoice stays used. Never for a
/// `payer` who failed before that try. Written down when it is first found: from then
/// on it takes no block to know it.
pub(crate) async fn is_lost(state: &AppState, hash: &str, payer: Option<Payer<'_>>) -> bool {
    let Some((claim, holder)) = lost_answer(state, hash).await else { return false };
    if payer.is_some_and(|payer| holder.has_failed(payer)) {
        return false;
    }
    let known_better = |answer: &Result<PaymentDetails, LightningError>| {
        answer.as_ref().is_ok_and(|d| {
            d.direction == PaymentDirection::Outgoing && !matches!(d.status, PaymentStatus::Failed | PaymentStatus::Expired)
        })
    };
    if holder.phase == Phase::Lost {
        return !known_better(&state.lightning.get_payment_status(hash).await);
    }
    let first = holder.phase == Phase::First;
    let not_known = |answer: &Result<PaymentDetails, LightningError>| matches!(answer, Err(LightningError::PaymentNotFound(_)));
    if first && !not_known(&state.lightning.get_payment_status(hash).await) {
        return false;
    }
    let Some(height) = approved::height(state).await else { return false };
    let Some(sent_height) = holder.height else {
        // It counts from now.
        note(state, hash, &claim, Holder { height: Some(height), ..holder }).await;
        return false;
    };
    if !approved::is_over(state, sent_height, height).await {
        return false;
    }
    // Only a payment the wallet does not speak of. It is asked last, now that
    // nothing can change any more.
    let answer = state.lightning.get_payment_status(hash).await;
    let lost = match &answer {
        // The failure of a first try is its own.
        Ok(d) => !first && d.direction == PaymentDirection::Outgoing && matches!(d.status, PaymentStatus::Failed | PaymentStatus::Expired),
        Err(_) => not_known(&answer),
    };
    if lost {
        note(state, hash, &claim, Holder { phase: Phase::Lost, ..holder }).await;
    }
    lost
}

/// Write down what was learned about a payment whose answer is lost, if its claim
/// is still what it was. Not written: found again.
async fn note(state: &AppState, hash: &str, claim: &ChannelOpenOperation, holder: Holder) {
    // Nobody changes the claim meanwhile.
    let _turn = state.message_runtime.invoice_claims.lock().await;
    let was = Holder::of(claim).ok().map(|was| was.phase);
    if lost_answer(state, hash).await.is_some_and(|(_, now)| now.attempt == holder.attempt && Some(now.phase) == was) {
        if let Err(error) = keep(state, claim, &holder).await {
            tracing::warn!(%error, "what became of an invoice is not written down yet");
        }
    }
}

/// The claim of a payment that is not under way any more and whose answer can be
/// lost: a second try that was handed over, or a first one. How a first direct payment
/// went its own row says.
async fn lost_answer(state: &AppState, hash: &str) -> Option<(ChannelOpenOperation, Holder)> {
    let (claim, holder) = read_claim(state, hash).await.ok()??;
    let first = holder.phase == Phase::First && !direct::is_key(&holder.by);
    let lost = (first || holder.phase.no_answer()) && !under_way(&state.message_runtime).contains(&holder.attempt);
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
    read_old(state, false).await.map(drop)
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
    let owner = matches!(payer, Payer::Direct(key) if key.starts_with("pay:owner:"));
    let (claim, holder) = match read_claim(state, hash).await {
        Ok(found) => found.unzip(),
        Err(error) => return Err(unread_claim(state, hash, payer, found, error).await),
    };
    // An approval on record is an earlier payment too.
    let again = claim.is_some() || !found.is_empty() || is_old(state, hash, owner).await?;
    let unclaimed = claim.is_none();
    let mut open_rows = Vec::new();
    if again {
        found.extend(records(state, hash, payer, holder.as_ref(), &mut open_rows).await);
        if found.is_empty() && unclaimed && !is_named(state, hash).await {
            found.push(Sent::Open);
        }
    }
    let phase = holder.as_ref().map(|holder| holder.phase);
    // One that nobody can tell the end of is on record as spent, which is not paid.
    if found.contains(&Sent::Settled) && phase != Some(Phase::Lost) {
        return Err(refused(Sent::Settled, false));
    }
    // Wherever this ends well, everyone who tried before is proven to have failed.
    let mut failed = holder.as_ref().map(|holder| holder.failed.clone()).unwrap_or_default();
    failed.extend(holder.as_ref().map(|holder| holder.by.clone()));
    failed.extend(open_rows);
    failed.sort();
    failed.dedup();
    let before = Before { claim, again, failed };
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
            PaymentStatus::Failed | PaymentStatus::Expired if phase.is_some_and(Phase::no_answer) => {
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

/// Whether `error` says that the invoice was paid before, or may have been: asking
/// again will not help.
pub(crate) fn is_used(error: &ApiError) -> bool {
    matches!(error, ApiError::Reasoned { reason, .. } if *reason == ALREADY_MADE || *reason == INVOICE_USED)
}

/// Whether `hash` is on a record that was there before this run first asked.
async fn is_old(state: &AppState, hash: &str, owner: bool) -> Result<bool, ApiError> {
    let old = read_old(state, owner).await?;
    Ok(bytes(hash).is_some_and(|hash| old.as_ref().is_some_and(|old| old.contains(&hash))))
}

/// Read what was on record before, if this run has not yet. Nothing is kept of a
/// reading that failed: the next payment reads again. Only the `owner` is told which
/// rows are damaged: their names say which app paid, and under what id.
async fn read_old(state: &AppState, owner: bool) -> Result<tokio::sync::MutexGuard<'_, Option<OldHashes>>, ApiError> {
    let mut old = state.message_runtime.old_payment_hashes.lock().await;
    if old.is_none() {
        *old = Some(before_claims(state, owner).await?.iter().filter_map(|h| bytes(h)).collect());
    }
    Ok(old)
}

/// The row that says that every earlier record was read, and which invoices they
/// named. A file in the data folder says the same: what spoils a part of the database
/// leaves it whole.
const ALL_READ: &str = "invoices:read-from-before";
const ALL_READ_FILE: &str = "invoices-read-from-before.json";

/// The list as the file keeps it.
#[derive(Serialize, Deserialize)]
struct ListFile {
    /// The box it is of.
    node: String,
    digest: String,
    hashes: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kept {
    Whole,
    Missing,
    Damaged,
}

/// What the list says, if the row or the file can be read, and how each of them is.
struct AllRead {
    hashes: Option<Vec<String>>,
    /// What only the file says, of a database without the row.
    more: Vec<String>,
    row: Kept,
    file: Kept,
}

impl ListFile {
    fn new(state: &AppState, hashes: &[String]) -> Result<Self, serde_json::Error> {
        let node = state.identity.node_id().to_hex();
        let digest = digest(&serde_json::to_vec(&(&node, hashes))?);
        Ok(Self { node, digest, hashes: hashes.to_vec() })
    }
}

fn digest(request: &[u8]) -> String {
    hex::encode(Sha256::digest(request))
}

fn all_read_file(state: &AppState) -> (Option<Vec<String>>, Kept) {
    let Some(dir) = &state.data_dir else { return (None, Kept::Whole) };
    let kept = match std::fs::read(dir.join(ALL_READ_FILE)) {
        Ok(kept) => kept,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (None, Kept::Missing),
        Err(_) => return (None, Kept::Damaged),
    };
    match serde_json::from_slice::<ListFile>(&kept) {
        Ok(list) if ListFile::new(state, &list.hashes).is_ok_and(|whole| whole.node == list.node && whole.digest == list.digest) => {
            (Some(list.hashes), Kept::Whole)
        }
        _ => (None, Kept::Damaged),
    }
}

async fn all_read(state: &AppState) -> Result<AllRead, ApiError> {
    let (in_file, mut file) = all_read_file(state);
    let (in_row, row) = match get_row(state, ALL_READ).await {
        Ok(None) => (None, Kept::Missing),
        Ok(Some(row)) => {
            // Unsealed stores do not notice a changed byte themselves.
            let whole = row.request_hash.is_empty() || row.request_hash == digest(&row.request);
            match serde_json::from_slice(&row.request) {
                Ok(hashes) if whole => (Some(hashes), Kept::Whole),
                _ => (None, Kept::Damaged),
            }
        }
        Err(error) if error.is_damaged_row() || error.is_damaged_page() => (None, Kept::Damaged),
        // The database did not answer: it is not known that nothing was written.
        Err(error) if in_file.is_none() => return Err(unreadable(LEDGER)(&error)),
        Err(_) => (None, Kept::Whole),
    };
    if row == Kept::Missing {
        // This database was never read as a whole, whatever another one was.
        return Ok(AllRead { hashes: None, more: in_file.unwrap_or_default(), row, file: Kept::Missing });
    }
    if in_row.is_some() && in_file.is_some() && in_row != in_file {
        file = Kept::Damaged;
    }
    Ok(AllRead { hashes: in_row.or(in_file), more: Vec::new(), row, file })
}

/// Write down what every earlier record named, where that is not said. What cannot be
/// written is tried again after the next start.
async fn write_all_read(state: &AppState, hashes: &[String], found: &AllRead) -> Result<(), String> {
    // Each of them whatever becomes of the other.
    let file = match &state.data_dir {
        Some(dir) if found.file != Kept::Whole => ListFile::new(state, hashes)
            .and_then(|list| serde_json::to_vec(&list))
            .map_err(|e| e.to_string())
            .and_then(|list| crate::handlers::messages::write_whole(dir, ALL_READ_FILE, &list).map_err(|e| e.to_string())),
        _ => Ok(()),
    };
    let request = serde_json::to_vec(hashes).map_err(|e| e.to_string())?;
    let row = ChannelOpenOperation::pending(ALL_READ.into(), digest(&request), request);
    match found.row {
        Kept::Whole => Ok(true),
        Kept::Missing => state.storage.insert_channel_open_operation(&row).await,
        Kept::Damaged => {
            tracing::warn!(row = ALL_READ, "the list of the invoices paid before cannot be read, and is written again");
            state.storage.retire_channel_open_operation(&super::damaged::kept_as(&row), &row).await
        }
    }
    .map_err(|e| e.to_string())
    .and(file)
}

/// The invoices that earlier payments name in the ledger and in the messages, and
/// admissions and gifts in their files.
///
/// From the first time all of them could be read, every payment has a claim of its
/// own, and what was there before is written down here. So a row or a file that
/// cannot be read later stops nobody: only one that never could be. It may be the
/// one, so until then no invoice is paid, unless the owner retires it
/// (`super::damaged`). Were the list itself lost, it is made again from the records.
async fn before_claims(state: &AppState, owner: bool) -> Result<Vec<String>, ApiError> {
    let rows = all_read(state).await?;
    let kept = rows.hashes.is_some();
    let mut hashes = rows.hashes.clone().unwrap_or_default();
    hashes.extend(rows.more.iter().cloned());
    let me = state.identity.node_id().to_hex();
    // Asked for together: the same rule holds for a damaged row of either.
    let mut payments = named_by_payments(state).await;
    let sent = state.storage.list_sent_payment_hashes(&me).await.map(|sent| {
        if let Ok(payments) = &mut payments {
            payments.damaged = payments.waiting(sent.unreadable);
        }
        sent.hashes
    });
    match payments {
        Ok(payments) => {
            hashes.extend(payments.hashes.into_iter().map(|(hash, _)| hash));
            let ids: Vec<_> = payments.damaged.iter().map(|row| row.operation_id.as_str()).collect();
            if !ids.is_empty() {
                tracing::warn!(rows = %ids.join(", "), kept, "payment records cannot be read");
                if !kept {
                    let named = if owner && ids.len() <= 3 { ids.join(", ") } else { format!("{} damaged", ids.len()) };
                    return Err(unreadable(ROWS)(&named));
                }
            }
        }
        Err(error) if kept => tracing::warn!(%error, "payment records cannot be read; the invoices they named are known"),
        Err(error) => return Err(unreadable(LEDGER)(&error)),
    }
    let others = [
        (MESSAGES, sent.map_err(|e| e.to_string())),
        (ADMISSIONS, crate::handlers::messages::journaled_admissions(state).map_err(|e| e.to_string())),
        (GIFTS, crate::handlers::sponsor::gift_hashes(state).map_err(|e| e.to_string())),
    ];
    for (what, read) in others {
        match read {
            Ok(read) => hashes.extend(read),
            Err(error) if kept => tracing::warn!(what, %error, "a record cannot be read; the invoices it named are known"),
            Err(error) => return Err(unreadable(what)(&error)),
        }
    }
    hashes.sort();
    hashes.dedup();
    if let Err(error) = write_all_read(state, rows.hashes.as_deref().unwrap_or(&hashes), &rows).await {
        tracing::warn!(%error, "not written down that every record was read; tried again after the next start");
    }
    Ok(hashes)
}

/// The invoice payments in the ledger: the invoice each names, with its row, and
/// the damaged rows, which name none.
pub(super) struct Payments {
    hashes: Vec<(String, ChannelOpenOperation)>,
    damaged: Vec<DamagedRow>,
    /// The damaged ones that were retired and not moved.
    left: Vec<String>,
    /// A row was retired that did not say which invoice it was of.
    nameless: bool,
}

impl Payments {
    /// The damaged rows that nobody has retired, with those of the messages, `sent`.
    pub(super) fn waiting(&self, sent: Vec<DamagedRow>) -> Vec<DamagedRow> {
        let all = self.damaged.iter().cloned().chain(sent);
        all.filter(|row| !self.left.contains(&row.operation_id)).collect()
    }

    /// Whether a payment without a row under `key` proves that there was none.
    fn proves_none(&self, key: &str) -> bool {
        self.damaged.is_empty() && !self.nameless && !self.hashes.iter().any(|(_, row)| row.operation_id == key)
    }
}

async fn named_by_payments(state: &AppState) -> Result<Payments, StorageError> {
    payments_in(state.storage.as_ref()).await
}

pub(super) async fn payments_in(storage: &dyn konsensus_storage::Storage) -> Result<Payments, StorageError> {
    let mut found = storage.list_direct_payment_operations().await?;
    // Rows whose id has lost its start: what they say of a payment is no proof of one.
    let lost_id = found.others.into_iter().filter(|row| direct::invoice_hash(row).is_some());
    found.unreadable.extend(lost_id.map(|row| DamagedRow {
        operation_id: row.operation_id,
        created_at: Some(row.created_at),
        request: Some(row.request),
    }));
    let left = found.rows.iter().filter_map(super::damaged::left_in_place).map(str::to_owned).collect();
    let mut payments = Payments { hashes: Vec::new(), damaged: found.unreadable, left, nameless: false };
    for row in found.rows {
        match direct::invoice_hash(&row).filter(|hash| bytes(hash).is_some()) {
            Some(hash) => payments.hashes.push((hash, row)),
            None if super::damaged::is_retired(&row) => payments.nameless = true,
            None => payments.damaged.push(DamagedRow {
                operation_id: row.operation_id,
                created_at: Some(row.created_at),
                request: Some(row.request),
            }),
        }
    }
    payments.damaged = payments.waiting(Vec::new());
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
) -> Vec<Sent> {
    let mut found = Vec::new();
    let payments = named_by_payments(state).await;
    if let Some(Holder { by: claimed_by, phase, .. }) = holder {
        if matches!(phase, Phase::Again | Phase::Over) {
            // Nothing was sent: its payer has let go of it, or the box stopped
            // before. What was sent before it is on record elsewhere.
        } else if *phase == Phase::WalletHasOne {
            found.push(Sent::Open);
        } else if direct::is_key(claimed_by) {
            // Its row is written after the claim and before the wallet is asked:
            // it knows better, and without one nothing was sent. That is, if no row of
            // the ledger was ever lost: this one could be it.
            match state.storage.get_channel_open_operation(claimed_by).await {
                Ok(None) if !payments.as_ref().is_ok_and(|payments| payments.proves_none(claimed_by)) => found.push(Sent::Open),
                // The id can have been used again since, for another invoice.
                Ok(row) => found.extend(
                    row.filter(|row| direct::invoice_hash(row).is_none_or(|named| named == hash))
                        .as_ref()
                        .and_then(direct::sent),
                ),
                Err(error) => {
                    tracing::warn!(row = %claimed_by, %error, "a payment record cannot be read; the wallet is asked");
                    found.push(Sent::Open);
                }
            }
        } else {
            found.push(Sent::Open);
        }
    }
    let own = match payer {
        Payer::Direct(key) => key,
        _ => "",
    };
    // An invoice without a claim is only known from before, and a record that cannot
    // be read may be the one that names it. One with a claim was looked for in all of
    // them when it was claimed, and its claim says what became of it since.
    let unread = |what: &str, error: &dyn std::fmt::Display| {
        tracing::warn!(what, %error, "a record cannot be read while an invoice is looked for");
        holder.is_none().then_some(Sent::Open)
    };
    let payments = match payments {
        Ok(payments) => payments,
        Err(error) => {
            found.extend(unread(LEDGER, &error));
            Payments { hashes: Vec::new(), damaged: Vec::new(), left: Vec::new(), nameless: false }
        }
    };
    if payments.nameless {
        found.extend(unread(ROWS, &"one was retired that did not say of which invoice it was"));
    }
    for row in payments.damaged.iter().filter(|row| row.operation_id != own) {
        found.extend(unread(ROWS, &row.operation_id));
    }
    for (named, row) in &payments.hashes {
        if row.operation_id != own && named == hash {
            let sent = direct::sent(row);
            if sent == Some(Sent::Open) {
                open_rows.push(row.operation_id.clone());
            }
            found.extend(sent);
        }
    }
    let kit = match payer {
        Payer::Sponsor(id) => Some(id),
        _ => None,
    };
    match crate::handlers::sponsor::sent(state, hash, kit) {
        Ok(sent) => found.extend(sent),
        Err(error) => found.extend(unread(GIFTS, &error)),
    }
    let admitting = match payer {
        Payer::Admission(operation) => operation,
        _ => None,
    };
    match crate::handlers::messages::sent_invoice(state, hash, admitting).await {
        Ok(sent) => found.extend(sent),
        Err(error) => found.extend(unread(MESSAGES, &error)),
    }
    match crate::handlers::messages::sent_admission(state, hash) {
        Ok(sent) => found.extend(sent),
        Err(error) => found.extend(unread(ADMISSIONS, &error)),
    }
    found
}
