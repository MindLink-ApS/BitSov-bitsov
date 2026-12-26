//! Durable `open-channel` idempotency records (#331). One row per caller
//! `operation_id`; a retry with the same id never dispatches a second open.
//! `request` and `result` are opaque bytes, encrypted by EncryptedStorage.
//! The send-onchain API also uses this ledger with `send-onchain:<UUID>` keys.
//! For those isolated records, `opened` holds a returned txid and `uncertain`
//! holds ambiguous outcomes (or legacy refusals); only that API interprets their blobs.
//! Direct Lightning payments use `pay:<caller>:<request_id>` and
//! `keysend:<caller>:<request_id>`
//! keys: `opened` holds a final receipt (settled or failed), `uncertain` holds
//! an in-flight snapshot or an ambiguous error until a later backend read
//! finalizes it through the fenced `record_channel_open_outcome`.

/// Dispatch is in flight, or the process stopped before the outcome was recorded.
pub const CHANNEL_OPEN_PENDING: &str = "pending";
/// The backend returned an ambiguous error (timeout, connection, backend):
/// the channel may exist. Never re-dispatched under the same id.
pub const CHANNEL_OPEN_UNCERTAIN: &str = "uncertain";
/// The backend returned a channel; `result` holds the response.
pub const CHANNEL_OPEN_OPENED: &str = "opened";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelOpenOperation {
    pub operation_id: String,
    /// Digest of the canonical request parameters; a mismatch is a 409.
    pub request_hash: String,
    pub state: String,
    /// Canonical request parameters (JSON).
    pub request: Vec<u8>,
    /// The original response body (JSON) once opened.
    pub result: Option<Vec<u8>>,
    pub last_error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ChannelOpenOperation {
    pub fn pending(operation_id: String, request_hash: String, request: Vec<u8>) -> Self {
        let now = chrono::Utc::now().timestamp_millis();
        Self {
            operation_id,
            request_hash,
            state: CHANNEL_OPEN_PENDING.into(),
            request,
            result: None,
            last_error: None,
            created_at: now,
            updated_at: now,
        }
    }
}

macro_rules! channel_open_from_row {
    ($row:ty) => {
        impl sqlx::FromRow<'_, $row> for ChannelOpenOperation {
            fn from_row(row: &$row) -> Result<Self, sqlx::Error> {
                use sqlx::Row;
                Ok(Self {
                    operation_id: row.try_get("operation_id")?,
                    request_hash: row.try_get("request_hash")?,
                    state: row.try_get("state")?,
                    request: row.try_get("request")?,
                    result: row.try_get("result")?,
                    last_error: row.try_get("last_error")?,
                    created_at: row.try_get("created_at")?,
                    updated_at: row.try_get("updated_at")?,
                })
            }
        }
    };
}
channel_open_from_row!(sqlx::sqlite::SqliteRow);
channel_open_from_row!(sqlx::postgres::PgRow);

/// The invoice payments on record, and those that cannot be read.
#[derive(Debug, Default)]
pub struct DirectPayments {
    pub rows: Vec<ChannelOpenOperation>,
    pub unreadable: Vec<DamagedRow>,
    /// Rows whose id begins like nothing the box writes itself: channels opened under an
    /// id of the caller's own, and payments whose id is damaged at its start.
    pub others: Vec<ChannelOpenOperation>,
}

/// What the ids begin with that the box itself gives, in the order of the index. Each ends
/// with a colon, and what follows it is before the same with a semicolon.
pub(crate) const KINDS: [&str; 9] =
    ["beside:", "invoice:", "invoices:", "keysend:", "pay:", "pay_approved:", "retired:", "send-onchain:", "try:"];

/// The condition for [`DirectPayments::others`]: the gaps between the kinds, so that no
/// row of a kind is read for it.
pub(crate) fn other_ids() -> String {
    let after = |kind: &str| kind.replace(':', ";");
    let mut gaps = vec![format!("operation_id < '{}'", KINDS[0])];
    gaps.extend(KINDS.windows(2).map(|two| format!("(operation_id >= '{}' AND operation_id < '{}')", after(two[0]), two[1])));
    gaps.push(format!("operation_id >= '{}'", after(KINDS[KINDS.len() - 1])));
    gaps.join(" OR ")
}

/// The payment hashes that sent messages name, and the rows that cannot be read.
#[derive(Debug, Default)]
pub struct SentPayments {
    /// One can be there more than once.
    pub hashes: Vec<String>,
    pub unreadable: Vec<DamagedRow>,
}

/// What can still be read of a damaged row, for its owner to know it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DamagedRow {
    /// As it is stored, [`DamagedRow::name`] if that is no text, or
    /// [`DamagedRow::place`] if it is not known.
    pub operation_id: String,
    /// Unix milliseconds.
    pub created_at: Option<i64>,
    pub request: Option<Vec<u8>>,
}

/// What the name of a row begins with whose id is no text.
pub const NOT_TEXT: &str = "hex:";
/// What the name of rows begins with of which only their place in a table is known.
pub const PLACE: &str = "rows:";

/// How the index over the ids of the ledger stands to its rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerIndex {
    Whole,
    /// The rows can be read without it.
    Damaged,
    /// Both can be read, and they do not name the same ids. Either can be wrong.
    Disagrees,
}

impl DamagedRow {
    /// The rows of `table` from `first` on, up to and with `last`: nothing of them can
    /// be read, not even whether there is one.
    pub fn place(table: &str, first: i64, last: Option<i64>) -> Self {
        let last = last.map_or("end".into(), |last| last.to_string());
        Self { operation_id: format!("{PLACE}{table}:{first}-{last}"), created_at: None, request: None }
    }

    /// How a row is named whose id is stored as `id`: one that is not text any more by
    /// its bytes, so that it can be typed.
    pub fn name(id: Vec<u8>) -> String {
        String::from_utf8(id).unwrap_or_else(|e| format!("{NOT_TEXT}{}", hex::encode(e.as_bytes())))
    }
}

macro_rules! direct_payments_from_rows {
    ($row:ty) => {
        impl From<Vec<$row>> for DirectPayments {
            /// Row by row: a damaged cell spoils its own row and no other.
            fn from(rows: Vec<$row>) -> Self {
                use sqlx::{FromRow, Row};
                let mut found = Self::default();
                for row in rows {
                    match ChannelOpenOperation::from_row(&row) {
                        Ok(op) => found.rows.push(op),
                        Err(_) => found.unreadable.push(DamagedRow {
                            operation_id: row.try_get("operation_id").unwrap_or_else(|_| {
                                DamagedRow::name(row.try_get_unchecked("operation_id").unwrap_or_default())
                            }),
                            created_at: row.try_get("created_at").ok(),
                            request: row.try_get("request").ok(),
                        }),
                    }
                }
                found
            }
        }
    };
}
direct_payments_from_rows!(sqlx::sqlite::SqliteRow);
direct_payments_from_rows!(sqlx::postgres::PgRow);
