//! Payment records that cannot be read, and what the owner can do about them.
//!
//! Before the box had read all of its records once, a damaged one stops every
//! invoice payment: it may be the one that says that the invoice was paid. Nothing in
//! the box can repair it. So its owner is shown what is left of it, and can retire it
//! after asking the recipient. Nothing is deleted: the row stays under another id, and
//! a note takes its place, so that a repeat of that request is not a new payment. A row
//! that cannot be moved stays where it is, with a note of its own.
use super::once;
use konsensus_storage::channel_open::CHANNEL_OPEN_OPENED;
use konsensus_storage::{ChannelOpenOperation, Storage, StorageError};

/// What is left of a damaged payment record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DamagedPayment {
    /// Its id: how it was paid, by whom and under which request.
    pub operation_id: String,
    /// Unix milliseconds.
    pub created_at: Option<i64>,
    pub amount_msat: Option<u64>,
    pub payment_hash: Option<String>,
}

/// The id a row is kept under once another one has its place.
pub(super) fn kept_as(row: &ChannelOpenOperation) -> String {
    format!("retired:{}:{}", chrono::Utc::now().timestamp_micros(), row.operation_id)
}

/// How many new invoices the box can write down, and so pay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewInvoices {
    All,
    Some,
    None,
}

/// Tried with ids from all over the range of payment hashes, none of which a payment can
/// have. Nothing is written, so a disk that takes no writes is not noticed: see
/// [`write_down`].
pub async fn new_invoices(storage: &dyn Storage) -> Result<NewInvoices, StorageError> {
    let mut refused = 0;
    for first in ["0", "4", "8", "c"] {
        match storage.try_channel_open_operation(&once::claim_key(&format!("{first:0<64}~"))).await {
            Err(error) if error.is_damaged_page() => refused += 1,
            tried => tried?,
        }
    }
    Ok(match refused {
        0 => NewInvoices::All,
        4 => NewInvoices::None,
        _ => NewInvoices::Some,
    })
}

/// Write a row down that stands for no payment, and delete it again.
pub async fn write_down(storage: &dyn Storage) -> Result<(), StorageError> {
    let row = ChannelOpenOperation::pending("try:payment-records".into(), String::new(), Vec::new());
    // One is there if an earlier try was stopped: deleting it is a write too.
    storage.insert_channel_open_operation(&row).await?;
    storage.delete_pending_channel_open_operation(&row.operation_id).await.map(drop)
}

const RETIRED: &str = "retired";

/// Whether `row` stands where the owner retired one.
pub(super) fn is_retired(row: &ChannelOpenOperation) -> bool {
    row.request_hash == RETIRED
}

/// The payment records of the box `me` that cannot be read, those of its messages too.
pub async fn list(storage: &dyn Storage, me: &str) -> Result<Vec<DamagedPayment>, StorageError> {
    let payments = once::payments_in(storage).await?;
    let sent = storage.list_sent_payment_hashes(me).await?;
    let damaged = payments.waiting(sent.unreadable);
    Ok(damaged
        .into_iter()
        .map(|row| {
            let request: serde_json::Value =
                row.request.and_then(|request| serde_json::from_slice(&request).ok()).unwrap_or_default();
            let invoice = request["bolt11"].as_str().and_then(|text| text.parse::<lightning_invoice::Bolt11Invoice>().ok());
            DamagedPayment {
                operation_id: row.operation_id,
                created_at: row.created_at,
                amount_msat: invoice.as_ref().and_then(lightning_invoice::Bolt11Invoice::amount_milli_satoshis),
                payment_hash: request["payment_hash"].as_str().map(str::to_owned)
                    .or_else(|| invoice.map(|invoice| invoice.payment_hash().to_string())),
            }
        })
        .collect())
}

/// Stop waiting for the damaged record `operation_id`. The box then no longer knows
/// which invoice it was of, and could pay that one again. `false` if there is no
/// damaged record with that id: one that can be read is never retired.
pub async fn retire(storage: &dyn Storage, me: &str, operation_id: &str) -> Result<bool, StorageError> {
    let Some(mut damaged) = list(storage, me).await?.into_iter().find(|row| row.operation_id == operation_id) else {
        return Ok(false);
    };
    if damaged.payment_hash.is_none() {
        // A disk can fail at one time and not at the next.
        if let Ok(Some(row)) = storage.get_channel_open_operation(operation_id).await {
            damaged.payment_hash = super::direct::invoice_hash(&row);
        }
    }
    let mut note = ChannelOpenOperation::pending(operation_id.into(), RETIRED.into(), Vec::new());
    // If the invoice can still be read it stays used.
    note.request = serde_json::json!({"retired_at": note.updated_at, "payment_hash": damaged.payment_hash}).to_string().into_bytes();
    note.state = CHANNEL_OPEN_OPENED.into();
    note.last_error = Some("the record could not be read; retired by the owner".into());
    note.created_at = damaged.created_at.unwrap_or(note.created_at);
    // A row whose id is damaged itself, or not known, cannot be found by it, and is left
    // where it is.
    // Nor would a note under an id that is no payment's be found.
    if super::direct::is_key(operation_id) {
        match storage.retire_channel_open_operation(&kept_as(&note), &note).await {
            // It lies on a part of the disk that cannot be changed either.
            Err(error) if error.is_damaged_page() => {}
            done => return done,
        }
    }
    note.operation_id = format!("{LEFT_IN_PLACE}{operation_id}");
    storage.insert_channel_open_operation(&note).await
}

/// The id of the note about a damaged row that was retired and not moved.
const LEFT_IN_PLACE: &str = "pay:left-in-place:";

/// The damaged row that `row` is the note about, if that one was not moved.
pub(super) fn left_in_place(row: &ChannelOpenOperation) -> Option<&str> {
    row.operation_id.strip_prefix(LEFT_IN_PLACE).filter(|_| is_retired(row))
}
