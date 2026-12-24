//! One invoice, one payment, whoever asks and by whichever route.
//!
//! The wallet refuses an invoice it knows. But a wallet can lose the record of a
//! payment, and then the box's own records are all there is: a payment one of
//! them holds as settled, on its way or unknown may have been paid. The rule is
//! the same for every payer, messages and admissions too, and has two halves:
//!
//! - **A claim.** Before an invoice is handed to the wallet its payment hash is
//!   written down, once, by whoever hands it over ([`take`]). It is taken back
//!   only when it is proven that nothing was sent ([`release`]). Looking for one
//!   is one read by key, however many payments the box has made.
//! - **Everything from before there were claims**: the ledger of direct payments,
//!   messages and admissions with their journal, and sponsor gifts. Their hashes
//!   are read once and kept in memory, 32 bytes each. Only a hash found among
//!   them, or claimed, is looked for in the records themselves.
//!
//! A payment that is proven to have failed is no reason to refuse. An earlier
//! request under the same id is not asked here: it answers from its record. A
//! record that cannot be read refuses every payment until it can be: nobody
//! knows what it says.
use super::direct;
use crate::error::ApiError;
use crate::pairing::approved_payment::{ALREADY_MADE, INVOICE_USED, UNRESOLVED};
use crate::state::AppState;
use konsensus_core::traits::lightning::{PaymentDirection, PaymentStatus};
use konsensus_storage::ChannelOpenOperation;
use std::collections::HashSet;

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
        ApiError::Conflict(format!(
            "This box cannot read {what}, so it does not know whether this invoice was paid before. \
             Nothing was sent. It pays no invoice until it can read it, and tries again at the next \
             payment; a restart is not needed. The reason: {error}"
        ))
        .with_reason(RECORDS_UNREADABLE)
    }
}
/// The records, as the owner is told of them.
const LEDGER: &str = "its payment ledger (in its database)";
const MESSAGES: &str = "its sent messages (in its database)";
const ADMISSIONS: &str = "its record of paid admissions (the files in admission-attempts)";
const GIFTS: &str = "its record of sponsor gifts (sponsor/kits.json)";

fn bytes(hash: &str) -> Option<[u8; 32]> {
    hex::decode(hash).ok()?.try_into().ok()
}

fn claim_key(hash: &str) -> String {
    format!("invoice:{hash}")
}

/// Claim `hash` for a payment that is about to be sent, or refuse it because any
/// record says that it was paid, is being paid or may have been paid.
///
/// Nobody else can claim until the answer is dropped. A direct payment keeps it
/// until its row is written: a claim of one without a row was never sent.
pub(crate) async fn take<'a>(state: &'a AppState, hash: &str, payer: Payer<'_>) -> Result<Turn<'a>, ApiError> {
    // Two for one invoice: the second finds the first one's claim.
    let turn = state.message_runtime.invoice_claims.lock().await;
    let failed_since = look(state, hash, payer, false).await?;
    let claimed_by = match payer {
        Payer::Direct(key) => key,
        Payer::Message => "message",
        Payer::Admission(_) => "admission",
        Payer::Sponsor(_) => "sponsor",
    };
    let claim = ChannelOpenOperation::pending(claim_key(hash), String::new(), claimed_by.as_bytes().to_vec());
    if state.storage.insert_channel_open_operation(&claim).await.map_err(|e| unreadable(LEDGER)(&e))? {
        return Ok(turn);
    }
    // The claim that was there is of a payment that failed or was never sent: the
    // invoice is this payment's now. One that has come since is somebody else's.
    if failed_since {
        release(state, hash).await;
    }
    if failed_since && state.storage.insert_channel_open_operation(&claim).await.map_err(|e| unreadable(LEDGER)(&e))? {
        return Ok(turn);
    }
    Err(refused(Sent::Open, false))
}

/// It is proven that nothing was sent: the invoice may be paid another time.
pub(crate) async fn release(state: &AppState, hash: &str) {
    if let Err(error) = state.storage.delete_pending_channel_open_operation(&claim_key(hash)).await {
        tracing::warn!(%error, "an invoice that was not paid stays claimed");
    }
}

/// As [`take`], without claiming: for an invoice that is only asked about. The
/// approvals themselves have been asked already, under their own lock.
pub(crate) async fn check(state: &AppState, hash: &str) -> Result<(), ApiError> {
    look(state, hash, Payer::Direct(""), true).await.map(drop)
}

/// [`take`] for a message or an admission: its sender is told what any other
/// message is told that was not sent and not paid, with the reason beside it.
pub(crate) async fn take_for_message(state: &AppState, hash: &str, payer: Payer<'_>) -> Result<(), ApiError> {
    take(state, hash, payer).await.map(drop).map_err(not_sent)
}

/// Read what the box paid before, ahead of an admission that is about to be
/// written among those records itself.
pub(crate) async fn read_for_admission(state: &AppState) -> Result<(), ApiError> {
    read_old(state).await.map(drop).map_err(not_sent)
}

fn not_sent(error: ApiError) -> ApiError {
    match error {
        ApiError::Reasoned { source, reason } => match *source {
            ApiError::Conflict(text) => ApiError::NotDispatched(text).with_reason(reason),
            other => other.with_reason(reason),
        },
        other => other,
    }
}

/// `Ok` if nothing stands in the way, and whether there is a claim that has none
/// of the money behind it any more.
async fn look(state: &AppState, hash: &str, payer: Payer<'_>, approvals_asked: bool) -> Result<bool, ApiError> {
    let mut found = Vec::new();
    let approving = approvals_asked || matches!(payer, Payer::Direct(key) if key.starts_with("pay_approved:"));
    if !approving {
        found.extend(state.pairing.as_ref().and_then(|service| service.approved_sent(hash)));
    }
    let claim = state.storage.get_channel_open_operation(&claim_key(hash)).await.map_err(|e| unreadable(LEDGER)(&e))?;
    let claimed = claim.is_some();
    if claimed || is_old(state, hash).await? {
        found.extend(records(state, hash, payer, claim).await?);
    }
    if found.contains(&Sent::Settled) {
        return Err(refused(Sent::Settled, false));
    }
    if found.is_empty() {
        return Ok(claimed);
    }
    let answer = tokio::time::timeout(direct::STATUS_READ_TIMEOUT, state.lightning.get_payment_status(hash)).await;
    match answer {
        Ok(Ok(d)) if d.direction == PaymentDirection::Outgoing => match d.status {
            // Proven: it may be tried again.
            PaymentStatus::Failed | PaymentStatus::Expired => Ok(claimed),
            PaymentStatus::Settled => Err(refused(Sent::Settled, false)),
            PaymentStatus::Pending | PaymentStatus::InFlight => Err(refused(Sent::Open, true)),
        },
        _ => Err(refused(Sent::Open, false)),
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
        for row in state.storage.list_direct_payment_operations().await.map_err(|e| unreadable(LEDGER)(&e))? {
            match direct::invoice_hash(&row).as_deref().and_then(bytes) {
                Some(hash) => _ = read.insert(hash),
                // Its hash is lost with it. Its claim, if it has one, is not.
                None => tracing::warn!(operation_id = %row.operation_id, "a payment record does not say which invoice it paid"),
            }
        }
        read.extend(crate::handlers::messages::journaled_admissions(state).map_err(|e| unreadable(ADMISSIONS)(&e))?.iter().filter_map(|h| bytes(h)));
        read.extend(crate::handlers::sponsor::gift_hashes(state).map_err(|e| unreadable(GIFTS)(&e))?.iter().filter_map(|h| bytes(h)));
        *old = Some(read);
    }
    Ok(old)
}

/// What the records say of payments of `hash` that have not failed.
async fn records(
    state: &AppState,
    hash: &str,
    payer: Payer<'_>,
    claim: Option<ChannelOpenOperation>,
) -> Result<Vec<Sent>, ApiError> {
    let mut found = Vec::new();
    if let Some(claim) = claim {
        let claimed_by = String::from_utf8_lossy(&claim.request).into_owned();
        if direct::is_key(&claimed_by) {
            // Its row is written after the claim and before the wallet is asked:
            // it knows better, and without one nothing was sent.
            let row = state.storage.get_channel_open_operation(&claimed_by).await.map_err(|e| unreadable(LEDGER)(&e))?;
            found.extend(row.as_ref().and_then(direct::sent));
        } else {
            found.push(Sent::Open);
        }
    }
    let own = match payer {
        Payer::Direct(key) => key,
        _ => "",
    };
    for row in state.storage.list_direct_payment_operations().await.map_err(|e| unreadable(LEDGER)(&e))? {
        if row.operation_id != own && direct::invoice_hash(&row).as_deref() == Some(hash) {
            found.extend(direct::sent(&row));
        }
    }
    let kit = match payer {
        Payer::Sponsor(id) => Some(id),
        _ => None,
    };
    found.extend(crate::handlers::sponsor::sent(state, hash, kit).map_err(|e| unreadable(GIFTS)(&e))?);
    let admitting = match payer {
        Payer::Admission(operation) => operation,
        _ => None,
    };
    found.extend(crate::handlers::messages::sent_invoice(state, hash, admitting).await.map_err(|e| unreadable(MESSAGES)(&e))?);
    found.extend(crate::handlers::messages::sent_admission(state, hash).map_err(|e| unreadable(ADMISSIONS)(&e))?);
    Ok(found)
}
