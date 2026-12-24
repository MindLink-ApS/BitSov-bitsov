//! One invoice, one payment, whoever asks and by whichever route.
//!
//! The wallet refuses an invoice it knows. But a wallet can lose the record of a
//! payment, and then the box's own records are all there is: a payment one of
//! them holds as settled, on its way or unknown may have been paid. So before an
//! invoice is handed to the wallet its payment hash is looked for in all of them:
//!
//! - invoices an owner device approved (the pairing store);
//! - `POST /payments/pay` and those approved ones as they were sent (the
//!   operation ledger, whose rows are never pruned, only freed when nothing was
//!   sent);
//! - messages and admissions (their operations and the admission journal);
//! - sponsor gifts (their ledger).
//!
//! A payment that is proven to have failed is no reason to refuse. An earlier
//! request under the same id is not asked here: it answers from its record.
use super::direct;
use crate::error::ApiError;
use crate::pairing::approved_payment::{ALREADY_MADE, INVOICE_USED, UNRESOLVED};
use crate::state::AppState;
use konsensus_core::traits::lightning::{PaymentDirection, PaymentStatus};
use std::collections::HashMap;

/// Who is about to pay. Its own record of this very payment is no earlier one.
pub(crate) enum Payer<'a> {
    /// A direct payment, under this ledger key.
    Direct(&'a str),
    /// An invoice an owner device approves. The pairing store has been asked
    /// already, under the lock that records the approval.
    Approved(Option<&'a str>),
    /// A message or an admission, under this operation if it has one.
    Message(Option<&'a str>),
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

/// Where the direct payments of each hash are recorded: ledger keys by payment
/// hash. Their hashes are stored encrypted, so they are read once and kept up to
/// date from there; what a row says is read again every time.
pub(crate) type DirectKeys = HashMap<String, Vec<String>>;

fn unreadable(error: impl std::fmt::Display) -> ApiError {
    tracing::warn!(%error, "payment records unreadable");
    ApiError::Storage("payment records unavailable; nothing was paid".into())
}

async fn with_keys<T>(state: &AppState, act: impl FnOnce(&mut DirectKeys) -> T) -> Result<T, ApiError> {
    let mut keys = state.message_runtime.direct_payment_keys.lock().await;
    if keys.is_none() {
        let mut read = DirectKeys::new();
        for row in state.storage.list_direct_payment_operations().await.map_err(unreadable)? {
            // A row that does not say what it paid is one of an older format or
            // a damaged one; its own id still answers for it.
            match direct::invoice_hash(&row) {
                Some(hash) => read.entry(hash).or_default().push(row.operation_id),
                None => tracing::warn!(operation_id = %row.operation_id, "a payment record does not say which invoice it paid"),
            }
        }
        *keys = Some(read);
    }
    Ok(act(keys.get_or_insert_with(DirectKeys::new)))
}

/// Remember that `key` is about to pay `hash`.
pub(super) async fn note(state: &AppState, hash: &str, key: &str) -> Result<(), ApiError> {
    with_keys(state, |keys| {
        let known = keys.entry(hash.into()).or_default();
        if !known.iter().any(|k| k == key) {
            known.push(key.into());
        }
    })
    .await
}

/// [`check`] for a message or an admission: its sender is told what any other
/// message is told that was not sent and not paid, with the reason beside it.
pub(crate) async fn check_message(state: &AppState, hash: &str, operation: Option<&str>) -> Result<(), ApiError> {
    check(state, hash, Payer::Message(operation)).await.map_err(|error| match error {
        ApiError::Reasoned { source, reason } => match *source {
            ApiError::Conflict(text) => ApiError::NotDispatched(text).with_reason(reason),
            other => other.with_reason(reason),
        },
        other => other,
    })
}

/// Refuse a payment hash that any record says may have been paid.
pub(crate) async fn check(state: &AppState, hash: &str, payer: Payer<'_>) -> Result<(), ApiError> {
    match earlier(state, hash, payer).await? {
        None => Ok(()),
        Some(Sent::Settled) => Err(refused(Sent::Settled, false)),
        Some(Sent::Open) => {
            let answer = tokio::time::timeout(
                direct::STATUS_READ_TIMEOUT,
                state.lightning.get_payment_status(hash),
            )
            .await;
            match answer {
                Ok(Ok(d)) if d.direction == PaymentDirection::Outgoing => match d.status {
                    // Proven: it may be tried again.
                    PaymentStatus::Failed | PaymentStatus::Expired => Ok(()),
                    PaymentStatus::Settled => Err(refused(Sent::Settled, false)),
                    PaymentStatus::Pending | PaymentStatus::InFlight => Err(refused(Sent::Open, true)),
                },
                _ => Err(refused(Sent::Open, false)),
            }
        }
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

/// What the records say, a settled payment before an open one.
async fn earlier(state: &AppState, hash: &str, payer: Payer<'_>) -> Result<Option<Sent>, ApiError> {
    let mut found = Vec::new();
    if !matches!(payer, Payer::Approved(_)) {
        found.extend(state.pairing.as_ref().and_then(|service| service.approved_sent(hash)));
    }
    let own = match &payer {
        Payer::Direct(key) => Some(*key),
        Payer::Approved(key) => *key,
        Payer::Message(_) | Payer::Sponsor(_) => None,
    };
    let keys = with_keys(state, |keys| keys.get(hash).cloned().unwrap_or_default()).await?;
    for key in keys.iter().filter(|key| own != Some(key.as_str())) {
        if let Some(row) = state.storage.get_channel_open_operation(key).await.map_err(unreadable)? {
            found.extend(direct::sent(&row));
        }
    }
    let kit = match &payer {
        Payer::Sponsor(id) => Some(*id),
        _ => None,
    };
    match crate::handlers::sponsor::sent(state, hash, kit) {
        Ok(sent) => found.extend(sent),
        // Gifts nobody can read must not stop every message.
        Err(error) if matches!(payer, Payer::Message(_)) => tracing::warn!(%error, "sponsor gifts not looked at"),
        Err(error) => return Err(error),
    }
    // A message looks for open ones only, which is one indexed read for each
    // message; the settled ones the wallet and its own operation answer for.
    let (message, own_operation) = match &payer {
        Payer::Message(id) => (true, *id),
        _ => (false, None),
    };
    found.extend(crate::handlers::messages::sent_invoice(state, hash, message, own_operation).await?);
    Ok(if found.contains(&Sent::Settled) {
        Some(Sent::Settled)
    } else {
        found.first().copied()
    })
}
