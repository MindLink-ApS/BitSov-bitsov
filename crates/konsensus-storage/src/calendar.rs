//! Calendar storage models — CalendarEventRecord and RsvpRecord.
//!
//! These types are populated by the message handler after decrypting
//! incoming KIND_CALENDAR_EVENT / KIND_RSVP envelopes, and by the API
//! handler when the local user creates events.

use serde::{Deserialize, Serialize};

/// A stored calendar event, populated from a decrypted `CalendarEventPayload`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalendarEventRecord {
    /// Unique event identifier (UUID). Matches the wire `event_id`.
    pub id: String,
    /// Associated UKM message ID (hex), if received via P2P. `None` for local events.
    pub message_id: Option<String>,
    /// Organizer node ID (hex).
    pub organizer: String,
    /// Event title.
    pub title: String,
    /// Optional description / agenda.
    pub description: Option<String>,
    /// Start time (Unix ms).
    pub start_ms: u64,
    /// End time (Unix ms).
    pub end_ms: u64,
    /// IANA timezone (e.g. "UTC").
    pub tz: String,
    /// Optional location string.
    pub location: Option<String>,
    /// JSON array of attendee node IDs (hex).
    pub attendees_json: String,
    /// JSON-serialized `WireRRule`, or `None` for non-recurring events.
    pub recurrence_json: Option<String>,
    /// Optional CSS hex color.
    pub color: Option<String>,
    /// ISO 8601 creation timestamp (set by DB default on first insert).
    pub created_at: String,
    pub parent_id: Option<String>,
}

/// A stored RSVP response from an attendee.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RsvpRecord {
    /// Unique RSVP identifier (UUID).
    pub id: String,
    /// The event this RSVP belongs to.
    pub event_id: String,
    /// Responder node ID (hex).
    pub responder: String,
    /// Response string: `"accepted"`, `"declined"`, or `"tentative"`.
    pub response: String,
    /// Optional free-text comment from the attendee.
    pub comment: Option<String>,
    /// ISO 8601 creation timestamp.
    pub created_at: String,
}

/// The application mutation an admitted inbound calendar envelope carries:
/// committed together with the release of the envelope's admission hold, so an
/// accepted, unheld envelope always has its mutation and a held one never does.
#[derive(Debug, Clone)]
pub enum CalendarAdmission {
    /// An invite or update (`KIND_CALENDAR_EVENT`, `KIND_CALENDAR_UPDATE`).
    Event(CalendarEventRecord),
    /// An attendee's answer (`KIND_RSVP`).
    Rsvp(RsvpRecord),
    /// No calendar mutation: the envelope could not be decrypted (no session or
    /// an unreadable ciphertext) and is admitted as an opaque message. The
    /// commit still requires the live hold and the stored sender-bound
    /// envelope and consumes exactly one hold, so an envelope the sweep
    /// withdrew meanwhile is never acknowledged.
    Opaque,
}

/// One outgoing calendar delivery attempt with separate admission and message payments. Envelopes and their original proofs
/// live in the message store; this binding survives a failed message write.
#[derive(Debug, Clone)]
pub struct CalendarDeliveryRecord {
    pub id: String,
    pub event_id: String,
    pub recipient: String,
    /// `unknown` is persisted BEFORE dispatch and blocks subsequent payments.
    pub payment: String,
    /// Wallet payment hash or operation reference, saved before settlement polling.
    pub payment_hash: Option<String>,
    /// Message principal only; admission is recorded separately.
    pub amount_msat: u64,
    pub admission_hash: Option<String>,
    /// `none`, `unknown`, `refused`, or `settled`, independently of the message.
    pub admission_state: String,
    pub admission_msat: u64,
    pub message_id: Option<String>,
    pub delivered: bool,
    /// While payment is unknown, the wallet may have been called. Once settled,
    /// the saved envelope may have been sent without a durable result.
    pub dispatching: bool,
    /// Intent creation or most recent envelope dispatch, Unix milliseconds.
    pub created_at_ms: i64,
    /// Storage-assigned immutable, strictly increasing insertion order within
    /// the event. Ignored on writes.
    pub attempt_order: i64,
}

macro_rules! calendar_delivery_from_row {
    ($row:ty) => {
        impl sqlx::FromRow<'_, $row> for CalendarDeliveryRecord {
            fn from_row(row: &$row) -> Result<Self, sqlx::Error> {
                use sqlx::Row;
                let amount: i64 = row.try_get("amount_msat")?;
                let admission: i64 = row.try_get("admission_msat")?;
                Ok(Self {
                    id: row.try_get("id")?,
                    event_id: row.try_get("event_id")?,
                    recipient: row.try_get("recipient")?,
                    payment: row.try_get("payment")?,
                    payment_hash: row.try_get("payment_hash")?,
                    amount_msat: u64::try_from(amount).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
                    admission_hash: row.try_get("admission_hash")?,
                    admission_state: row.try_get("admission_state")?,
                    admission_msat: u64::try_from(admission).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
                    message_id: row.try_get("message_id")?,
                    delivered: row.try_get("delivered")?,
                    dispatching: row.try_get("dispatching")?,
                    created_at_ms: row.try_get("created_at_ms")?,
                    attempt_order: row.try_get("attempt_order")?,
                })
            }
        }
    };
}
calendar_delivery_from_row!(sqlx::sqlite::SqliteRow);
calendar_delivery_from_row!(sqlx::postgres::PgRow);
