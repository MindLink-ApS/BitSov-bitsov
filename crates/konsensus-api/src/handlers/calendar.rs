//! Calendar endpoints — create, list, update, delete events, and RSVP.
//!
//! Calendar events are sent as UKM envelopes with KIND_CALENDAR_EVENT (100).
//! RSVPs use KIND_RSVP (101) and updates use KIND_CALENDAR_UPDATE (104).
//! All messages pass through the payment gate (Principle 2).

use crate::auth::scoped::{ScopedAuth, Admin, Read, Spend};
use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use konsensus_core::calendar::{CalendarEvent, Freq, RRule};
use konsensus_core::calendar::expand_occurrences as core_expand_occurrences;
use konsensus_core::kind::{KIND_CALENDAR_EVENT, KIND_CALENDAR_UPDATE, KIND_RSVP};
use konsensus_core::payloads::calendar::{
    CalendarEventPayload, CalendarPayloadError, RsvpPayload, RsvpResponse, WireRRule, MAX_ATTENDEES,
};
use konsensus_core::types::{NodeId, Recipient};
use konsensus_crypto::ratchet_message_to_bytes;
use konsensus_storage::{CalendarDeliveryRecord, CalendarEventRecord, RsvpRecord};

use crate::audit::events;
use crate::error::ApiError;
use crate::handlers::messages::create_payment_proof_with_fee_report;
use crate::state::AppState;

const MAX_CALENDAR_LIST_RECURRING_MASTERS: usize = 512;
const MIN_CALENDAR_LIST_RECURRING_MASTER_BUDGET: usize = 256;
const MAX_CALENDAR_LIST_EXPANDED_OCCURRENCES: usize = 10_000;
const MIN_CALENDAR_LIST_EXPANDED_OCCURRENCE_BUDGET: usize = 1_024;
const CALENDAR_DISPATCH_RETRY_AFTER_MS: i64 = 60_000;
const DEFAULT_CALENDAR_LIST_WINDOW_MS: u64 = 30 * 24 * 3600 * 1000;

// ── Request / Response types ────────────────────────────────────────────

/// Query parameters for `GET /api/v1/calendar/events`.
#[derive(Deserialize)]
pub struct ListEventsQuery {
    /// Start of the time window (Unix ms). Defaults to now.
    #[serde(default)]
    pub from: Option<u64>,
    /// End of the time window (Unix ms). Defaults to 30 days from now.
    #[serde(default)]
    pub to: Option<u64>,
    /// Maximum number of events to return (capped at 500).
    #[serde(default = "default_limit")]
    pub limit: u32,
}

fn default_limit() -> u32 {
    100
}

fn recurring_master_budget(limit: usize) -> usize {
    limit
        .saturating_mul(8)
        .clamp(
            MIN_CALENDAR_LIST_RECURRING_MASTER_BUDGET,
            MAX_CALENDAR_LIST_RECURRING_MASTERS,
        )
}

fn expanded_occurrence_budget(limit: usize) -> usize {
    limit
        .saturating_mul(64)
        .clamp(
            MIN_CALENDAR_LIST_EXPANDED_OCCURRENCE_BUDGET,
            MAX_CALENDAR_LIST_EXPANDED_OCCURRENCES,
        )
}

fn reject_if_recurring_master_budget_exceeded(
    fetched: usize,
    budget: usize,
) -> Result<(), ApiError> {
    if fetched <= budget {
        return Ok(());
    }

    Err(ApiError::TooManyRequests(format!(
        "calendar recurrence expansion would scan more than {budget} recurring series; narrow the time range"
    )))
}

fn add_expanded_occurrences(
    expanded: &mut usize,
    added: usize,
    budget: usize,
) -> Result<(), ApiError> {
    *expanded = expanded.saturating_add(added);
    if *expanded <= budget {
        return Ok(());
    }

    Err(ApiError::TooManyRequests(format!(
        "calendar recurrence expansion would produce more than {budget} candidate occurrences; narrow the time range"
    )))
}

fn reject_if_calendar_time_bounds_exceeded(from_ms: u64, to_ms: u64) -> Result<(), ApiError> {
    if from_ms <= i64::MAX as u64 && to_ms <= i64::MAX as u64 {
        return Ok(());
    }

    Err(ApiError::BadRequest(
        "calendar time range exceeds supported timestamp bounds".into(),
    ))
}

fn default_calendar_to_ms(from_ms: u64) -> Result<u64, ApiError> {
    from_ms
        .checked_add(DEFAULT_CALENDAR_LIST_WINDOW_MS)
        .ok_or_else(|| {
            ApiError::BadRequest(
                "calendar default time range exceeds supported timestamp bounds".into(),
            )
        })
}

/// An owner request that peers would refuse at their inbound calendar caps.
fn calendar_cap_rejected(e: CalendarPayloadError) -> ApiError {
    ApiError::BadRequest(format!("{}: {e}", e.code()))
}

/// Optional recurrence rule in API requests.
#[derive(Debug, Deserialize)]
pub struct ApiRRule {
    pub freq: String,
    #[serde(default = "default_interval")]
    pub interval: u32,
    pub until: Option<u64>,
    pub count: Option<u32>,
    #[serde(default)]
    pub byday: Vec<String>,
}

fn default_interval() -> u32 {
    1
}

/// Request body for `POST /api/v1/calendar/events`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateEventRequest {
    pub title: String,
    pub description: Option<String>,
    /// Start time (Unix ms).
    pub start: u64,
    /// End time (Unix ms).
    pub end: u64,
    /// IANA timezone (e.g. "UTC").
    #[serde(default = "default_tz")]
    pub tz: String,
    pub location: Option<String>,
    /// Recipient node IDs (hex) to invite. At least one required.
    pub attendees: Vec<String>,
    pub recurrence: Option<ApiRRule>,
    pub color: Option<String>,
}

fn default_tz() -> String {
    "UTC".to_string()
}

/// Request body for `PUT /api/v1/calendar/events/:id`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateEventRequest {
    pub title: Option<String>,
    pub description: Option<String>,
    pub start: Option<u64>,
    pub end: Option<u64>,
    pub tz: Option<String>,
    pub location: Option<String>,
    pub recurrence: Option<ApiRRule>,
    pub color: Option<String>,
}

/// Request body for `POST /api/v1/calendar/events/:id/rsvp`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRsvpRequest {
    /// "accepted", "declined", or "tentative".
    pub response: String,
    pub comment: Option<String>,
    /// Organizer node ID (hex) — needed to route the RSVP back.
    pub organizer: String,
}

/// Event data in API responses.
#[derive(Serialize)]
pub struct EventResponse {
    pub id: String,
    pub message_id: Option<String>,
    pub organizer: String,
    pub title: String,
    pub description: Option<String>,
    pub start: u64,
    pub end: u64,
    pub tz: String,
    pub location: Option<String>,
    pub attendees: Vec<String>,
    pub recurrence: Option<serde_json::Value>,
    pub color: Option<String>,
    pub created_at: String,
}

impl TryFrom<CalendarEventRecord> for EventResponse {
    type Error = ApiError;

    fn try_from(r: CalendarEventRecord) -> Result<Self, Self::Error> {
        let attendees: Vec<String> = serde_json::from_str(&r.attendees_json)
            .map_err(|e| ApiError::Internal(format!("attendees deserialization: {e}")))?;
        let recurrence = r
            .recurrence_json
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|e| ApiError::Internal(format!("recurrence deserialization: {e}")))?;
        Ok(Self {
            id: r.id,
            message_id: r.message_id,
            organizer: r.organizer,
            title: r.title,
            description: r.description,
            start: r.start_ms,
            end: r.end_ms,
            tz: r.tz,
            location: r.location,
            attendees,
            recurrence,
            color: r.color,
            created_at: r.created_at,
        })
    }
}

/// Why one attendee of an invite, update, or redelivery was not reached.
///
/// An attendee fails alone: earlier attendees may already be paid, so the
/// action returns their receipts rather than an error a retry would pay again.
#[derive(Debug, Serialize)]
pub struct AttendeeFailure {
    pub recipient: String,
    /// `refused`: nothing was paid. `settled`: paid, nothing delivered.
    /// `unknown`: the payment outcome is unresolved; do not retry.
    pub payment: &'static str,
    /// Amount attributed to this action; always zero on redelivery.
    pub amount_msat: u64,
    /// Previously paid principal reused by redelivery; no new spend.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_paid_msat: Option<u64>,
    pub reason: String,
}

impl AttendeeFailure {
    fn refused(peer: &NodeId, reason: impl Into<String>) -> Self {
        Self { recipient: peer.to_hex(), payment: "refused", amount_msat: 0, original_paid_msat: None, reason: reason.into() }
    }

    fn settled(peer: &NodeId, amount_msat: u64, reason: impl Into<String>) -> Self {
        Self { recipient: peer.to_hex(), payment: "settled", amount_msat, original_paid_msat: None, reason: reason.into() }
    }

    fn previously_paid(peer: &NodeId, original_paid_msat: u64, reason: impl Into<String>) -> Self {
        Self {
            original_paid_msat: Some(original_paid_msat),
            ..Self::settled(peer, 0, reason)
        }
    }

    /// The room path's classification of a payment error (`compose_room_member`),
    /// read under the routing-fee wrapper every calendar payment error has.
    fn from_payment_error(peer: &NodeId, price_msat: u64, error: &ApiError) -> Self {
        match error.payment_state() {
            ApiError::PaymentUnresolved(_) => Self {
                recipient: peer.to_hex(),
                payment: "unknown",
                amount_msat: price_msat,
                original_paid_msat: None,
                reason: "Payment outcome unresolved; do not retry".into(),
            },
            ApiError::PaymentProofUnavailable { amount_msat, reason } => Self::settled(peer, *amount_msat, reason.clone()),
            _ => Self::refused(peer, format!("Payment was not dispatched or was confirmed failed: {error}")),
        }
    }
}

/// Response for create / update / redelivery operations.
#[derive(Serialize)]
pub struct EventActionResponse {
    pub max_routing_fee_msat: u64,
    pub event_id: String,
    pub message_id: Option<String>,
    pub delivered_to: Vec<String>,
    pub queued_for: Vec<String>,
    /// Attendees this action did not reach: not priced (no answer to a price
    /// query, or offline with no price held), not encrypted, or not paid.
    /// `failures` records payment state and distinguishes this action's spend
    /// from earlier spend reused by redelivery.
    pub failed_for: Vec<String>,
    /// One entry per `failed_for` attendee, in the same order.
    pub failures: Vec<AttendeeFailure>,
    /// Principal spent by this action; always zero on redelivery.
    pub amount_msat: u64,
    /// Earlier principal for the latest deliveries retried or reported as failed.
    /// Present only on redelivery; excludes unambiguously acknowledged deliveries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_paid_msat: Option<u64>,
}

/// Response for RSVP.
#[derive(Serialize)]
pub struct RsvpActionResponse {
    pub max_routing_fee_msat: u64,
    pub event_id: String,
    pub response: String,
    pub message_id: String,
    pub delivered: bool,
    pub amount_msat: u64,
}

// Serialize writes/retries of one event, without holding locks for unrelated
// events. Weak entries let the lock map shrink after requests finish.
type CalendarWriteLocks =
    std::sync::Mutex<HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>>;
// TODO: Move into the per-node message runtime once it lands.
static CALENDAR_WRITE_LOCKS: std::sync::OnceLock<CalendarWriteLocks> = std::sync::OnceLock::new();

pub(crate) fn calendar_write_lock(event_id: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = CALENDAR_WRITE_LOCKS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    locks.retain(|_, lock| lock.strong_count() > 0);
    if let Some(lock) = locks.get(event_id).and_then(std::sync::Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(event_id.to_owned(), Arc::downgrade(&lock));
    lock
}

/// Resolve only definitive wallet outcomes. Missing or pending answers retain
/// the payment fence. Return newly settled IDs so this update cannot pay them again.
async fn reconcile_calendar_deliveries(
    state: &AppState,
    event_id: &str,
) -> Result<(Vec<CalendarDeliveryRecord>, HashSet<String>), ApiError> {
    use konsensus_core::traits::lightning::PaymentStatus;
    let mut deliveries = state.storage.list_calendar_deliveries(event_id).await
        .map_err(|e| ApiError::Storage(e.to_string()))?;
    let mut settled = HashSet::new();
    for delivery in &mut deliveries {
        if delivery.admission_state == "unknown" {
            if let Some(hash) = delivery.admission_hash.as_deref() {
                if let Ok(details) = state.lightning.get_payment_status(hash).await {
                    // Hash and direction identify this admission; status amounts may include fees.
                    if details.payment_hash == hash
                        && details.direction == konsensus_core::traits::lightning::PaymentDirection::Outgoing
                    {
                        if details.amount_msat != delivery.admission_msat {
                            tracing::warn!(
                                admission_msat = delivery.admission_msat,
                                reported_msat = details.amount_msat,
                                "calendar admission status amount differs from recorded principal"
                            );
                        }
                        match details.status {
                            PaymentStatus::Settled => delivery.admission_state = "settled".into(),
                            PaymentStatus::Failed | PaymentStatus::Expired => {
                                delivery.admission_state = "refused".into();
                                delivery.admission_msat = 0;
                            }
                            _ => {}
                        }
                    }
                }
            }
            state.storage.store_calendar_delivery(delivery).await
                .map_err(|e| ApiError::Storage(e.to_string()))?;
        }
        if delivery.payment != "unknown" { continue; }
        let outcome = match delivery.payment_hash.as_deref() {
            Some(hash) => match state.lightning.get_payment_status(hash).await {
                Ok(details) => match details.status {
                    PaymentStatus::Settled => Some("settled"),
                    PaymentStatus::Failed | PaymentStatus::Expired => Some("refused"),
                    _ => None,
                },
                Err(_) => None,
            },
            None if !delivery.dispatching => Some("refused"),
            None => None,
        };
        if let Some(outcome) = outcome {
            delivery.payment = outcome.into();
            delivery.dispatching = false;
            if outcome == "refused" { delivery.amount_msat = 0; }
            else { settled.insert(delivery.id.clone()); }
            state.storage.store_calendar_delivery(delivery).await
                .map_err(|e| ApiError::Storage(e.to_string()))?;
        }
    }
    Ok((deliveries, settled))
}

/// The message store owns the envelope/proof. This small, separate payment
/// journal survives a store_message failure and fences interrupted payments.
async fn prepare_calendar_delivery(
    state: &AppState,
    event_id: &str,
    peer: &NodeId,
    kind: u16,
    ciphertext: Vec<u8>,
    price_msat: u64,
    max_routing_fee_msat: &mut u64,
) -> Result<(konsensus_core::UkmEnvelope, CalendarDeliveryRecord), AttendeeFailure> {
    let delivery = CalendarDeliveryRecord {
        id: Uuid::new_v4().to_string(),
        event_id: event_id.to_owned(),
        recipient: peer.to_hex(),
        payment: "unknown".into(),
        payment_hash: None,
        admission_hash: None,
        admission_state: "none".into(),
        admission_msat: 0,
        amount_msat: 0,
        message_id: None,
        delivered: false,
        dispatching: false,
        created_at_ms: chrono::Utc::now().timestamp_millis(),
        attempt_order: 0, // Assigned by storage when the intent is first saved.
    };
    // Fail closed before money can move. A cancelled request leaves unknown.
    state
        .storage
        .store_calendar_delivery(&delivery)
        .await
        .map_err(|e| {
            AttendeeFailure::refused(
                peer,
                format!("payment not dispatched; cannot save calendar payment intent: {e}"),
            )
        })?;

    let debit = crate::metered::Debit::unmetered().with_calendar_delivery(delivery);
    let paid = crate::handlers::messages::create_payment_proof_with_debit(state, price_msat, peer, &debit).await;
    let mut delivery = debit.calendar_delivery().await.expect("calendar journal attached");
    let fee = match &paid {
        Ok((_, fee, _)) => *fee,
        Err(ApiError::RoutingFee {
            max_routing_fee_msat,
            ..
        }) => *max_routing_fee_msat,
        Err(_) => 0,
    };
    *max_routing_fee_msat = max_routing_fee_msat.saturating_add(fee);
    let ((payment_hash, preimage, amount_msat), _, settled_msat) = match paid {
        Ok(paid) => paid,
        Err(error) => {
            let mut failure = AttendeeFailure::from_payment_error(peer, price_msat, &error);
            // The public error reports all principal (including admission).
            // The journal's message state comes only from message dispatch.
            if delivery.payment == "unknown" && !delivery.dispatching && delivery.payment_hash.is_none() {
                delivery.payment = "refused".into();
                delivery.amount_msat = 0;
            }
            if let Err(e) = state.storage.store_calendar_delivery(&delivery).await {
                // The original unknown intent remains and prevents another charge.
                failure.reason.push_str(&format!(
                    "; payment journal requires owner reconciliation: {e}"
                ));
            }
            return Err(failure);
        }
    };
    let proof = konsensus_core::PaymentProof::new(payment_hash, preimage, amount_msat);
    let mut envelope = konsensus_core::UkmEnvelopeBuilder::new(
        kind,
        *state.identity.node_id(),
        Recipient::Node(*peer),
        ciphertext,
        proof,
    )
    .build();
    envelope.signature =
        konsensus_core::Signature::from_ed25519(&state.identity.sign(&envelope.signable_bytes()));
    delivery.payment = "settled".into();
    delivery.dispatching = false;
    delivery.amount_msat = amount_msat;
    delivery.message_id = Some(envelope.id.to_hex());
    // Save the binding BEFORE the message write: recovery can distinguish a
    // missing envelope from a paid, saved one without ever asking the wallet.
    state
        .storage
        .store_calendar_delivery(&delivery)
        .await
        .map_err(|e| {
            AttendeeFailure::settled(
                peer,
                settled_msat,
                format!("payment settled but the payment journal needs owner reconciliation: {e}"),
            )
        })?;
    state.storage.store_message(&envelope).await.map_err(|e| {
        AttendeeFailure::settled(
            peer,
            settled_msat,
            format!("payment settled but the envelope was not stored: {e}"),
        )
    })?;
    state
        .storage
        .prepare_delivery(&envelope.id, peer)
        .await
        .map_err(|e| {
            AttendeeFailure::settled(
                peer,
                settled_msat,
                format!(
                    "payment settled; saved envelope {} requires delivery reconciliation: {e}",
                    envelope.id.to_hex()
                ),
            )
        })?;
    Ok((envelope, delivery))
}

/// Persist transport dispatch intent and its timestamp before sending. A stale
/// attempt can resend this same envelope and proof without another payment.
async fn dispatch_calendar_delivery(
    state: &AppState,
    peer: &NodeId,
    envelope: &konsensus_core::UkmEnvelope,
    mut delivery: CalendarDeliveryRecord,
) -> Result<bool, ApiError> {
    if !state.transport.is_connected(peer).await {
        return Ok(false);
    }
    delivery.dispatching = true;
    delivery.created_at_ms = chrono::Utc::now().timestamp_millis();
    state
        .storage
        .store_calendar_delivery(&delivery)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?;
    let sent = state.transport.send(peer, envelope).await;
    delivery.dispatching = false;
    delivery.delivered = sent.is_ok();
    state
        .storage
        .store_calendar_delivery(&delivery)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?;
    match sent {
        Ok(()) => Ok(true),
        Err(error) => {
            tracing::warn!(%peer, %error, "calendar delivery failed, retaining saved envelope");
            Ok(false)
        }
    }
}

// ── Recurrence bridge ────────────────────────────────────────────────────

/// Expand a recurring [`CalendarEventRecord`] into occurrence start timestamps
/// within the half-open window `[from, to)` (Unix ms, signed for API compat).
///
/// Converts the storage record to the core domain type, maps the wire `RRule`,
/// and delegates to [`core_expand_occurrences`] which is DST-safe via
/// `chrono-tz` (wall-clock arithmetic). Exception suppression is the caller's
/// responsibility — handled in [`list_events`], not here.
///
/// Returns an empty `Vec` when:
/// - `recurrence_json` is absent or unparseable
/// - the frequency string is unrecognised
/// - `to <= 0`
fn expand_occurrences(event: &CalendarEventRecord, from: i64, to: i64) -> Vec<i64> {
    // Parse stored WireRRule.
    let wire: WireRRule = match event.recurrence_json.as_deref() {
        Some(json) => match serde_json::from_str(json) {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        },
        None => return Vec::new(),
    };

    // Map frequency string to domain enum.
    let freq = match wire.freq.as_str() {
        "DAILY" => Freq::Daily,
        "WEEKLY" => Freq::Weekly,
        "MONTHLY" => Freq::Monthly,
        "YEARLY" => Freq::Yearly,
        _ => return Vec::new(),
    };

    let rule = RRule {
        freq,
        interval: wire.interval,
        until: wire.until,
        count: wire.count,
        byday: wire.byday,
        bymonthday: Vec::new(), // WireRRule does not carry BYMONTHDAY
    };

    let attendees: Vec<String> =
        serde_json::from_str(&event.attendees_json).unwrap_or_default();

    let domain = CalendarEvent {
        id: event.id.clone(),
        organizer: event.organizer.clone(),
        title: event.title.clone(),
        description: event.description.clone(),
        start: event.start_ms,
        end: event.end_ms,
        tz: event.tz.clone(),
        location: event.location.clone(),
        attendees,
        recurrence: Some(rule),
        color: event.color.clone(),
        created_at: event.created_at.clone(),
        parent_id: event.parent_id.clone(),
    };

    let from_u64 = if from < 0 { 0u64 } else { from as u64 };
    let to_u64 = if to <= 0 {
        return Vec::new();
    } else {
        to as u64
    };

    // Exceptions are suppressed at the list_events level; pass none here.
    core_expand_occurrences(&domain, from_u64, to_u64, &[])
        .into_iter()
        .map(|occ| occ.start as i64)
        .collect()
}

// ── Handlers ────────────────────────────────────────────────────────────

/// `GET /api/v1/calendar/events` — list events in a time range.
///
/// Returns one-off events plus expanded occurrences of any recurring master
/// events that overlap `[from_ms, to_ms)`. Exception/override records (those
/// with a `parent_id`) suppress the matching computed occurrence and are
/// included verbatim in the response instead.
async fn list_events(
    _auth: ScopedAuth<Read>,
    State(state): State<Arc<AppState>>,
    Query(params): Query<ListEventsQuery>,
) -> Result<Json<Vec<EventResponse>>, ApiError> {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let from_ms = params.from.unwrap_or(now_ms);
    let to_ms = match params.to {
        Some(to_ms) => to_ms,
        None => default_calendar_to_ms(from_ms)?,
    };
    let limit = params.limit.min(500) as usize;
    if limit == 0 || from_ms >= to_ms {
        return Ok(Json(Vec::new()));
    }
    reject_if_calendar_time_bounds_exceeded(from_ms, to_ms)?;

    // 1. One-off (non-recurring) events in range.
    let one_off = state
        .storage
        .list_calendar_events_in_range(from_ms, to_ms, limit as u32)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?;

    // 2. Recurring master events that can affect this window. Fetch `budget + 1`
    // so the handler can fail closed instead of returning a silent partial view.
    let master_budget = recurring_master_budget(limit);
    let masters = state
        .storage
        .list_recurring_master_events_before(to_ms, (master_budget + 1) as u32)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?;
    reject_if_recurring_master_budget_exceeded(masters.len(), master_budget)?;

    // 3. Exception/override records in range (parent_id IS NOT NULL).
    let exceptions = state
        .storage
        .list_calendar_exceptions_in_range(from_ms, to_ms)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?;

    // Index exception start times by parent_id for O(1) suppression lookup.
    let mut exc_by_parent: HashMap<String, HashSet<u64>> = HashMap::new();
    for exc in &exceptions {
        if let Some(pid) = &exc.parent_id {
            exc_by_parent.entry(pid.clone()).or_default().insert(exc.start_ms);
        }
    }

    let mut all_events: Vec<EventResponse> = Vec::new();

    // Add one-off events.
    for rec in one_off {
        all_events.push(EventResponse::try_from(rec)?);
    }

    // Expand each recurring master into individual occurrences.
    let occurrence_budget = expanded_occurrence_budget(limit);
    let mut expanded_occurrences = 0usize;
    for master in &masters {
        let suppressed = exc_by_parent.get(&master.id);
        let occ_starts = expand_occurrences(master, from_ms as i64, to_ms as i64);
        add_expanded_occurrences(
            &mut expanded_occurrences,
            occ_starts.len(),
            occurrence_budget,
        )?;
        let duration_ms = master.end_ms.saturating_sub(master.start_ms);
        let attendees: Vec<String> =
            serde_json::from_str(&master.attendees_json).unwrap_or_default();
        let recurrence: Option<serde_json::Value> = master
            .recurrence_json
            .as_deref()
            .and_then(|j| serde_json::from_str(j).ok());

        for start_i64 in occ_starts {
            if start_i64 < 0 {
                continue;
            }
            let start = start_i64 as u64;
            // Skip if an exception record overrides this occurrence.
            if suppressed.map(|s| s.contains(&start)).unwrap_or(false) {
                continue;
            }
            all_events.push(EventResponse {
                id: format!("{}-{}", master.id, start),
                message_id: master.message_id.clone(),
                organizer: master.organizer.clone(),
                title: master.title.clone(),
                description: master.description.clone(),
                start,
                end: start + duration_ms,
                tz: master.tz.clone(),
                location: master.location.clone(),
                attendees: attendees.clone(),
                recurrence: recurrence.clone(),
                color: master.color.clone(),
                created_at: master.created_at.clone(),
            });
        }
    }

    // Include exception/override records themselves (the override data).
    for exc in exceptions {
        all_events.push(EventResponse::try_from(exc)?);
    }

    // Sort by start time, then apply the client limit.
    all_events.sort_unstable_by_key(|e| e.start);
    all_events.truncate(limit);

    Ok(Json(all_events))
}

/// `POST /api/v1/calendar/events` — create an event and send to attendees.
async fn create_event(
    // Admin for the mutation, Spend because the fanout below calls
    // `create_payment_proof`: at a nonzero price this dispatches a keysend or an
    // invoice payment. Admin alone would let a token that cannot spend move value.
    auth: ScopedAuth<Admin>,
    _spend: ScopedAuth<Spend>,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateEventRequest>,
) -> Result<Json<EventActionResponse>, ApiError> {
    // Even attendees without a session must not leave a locally saved invitation
    // when the money route is unavailable. Check before storage and pricing.
    crate::error::require_money_ready(&state).await?;
    // Validate
    if req.title.is_empty() {
        return Err(ApiError::BadRequest("title cannot be empty".into()));
    }
    if req.start >= req.end {
        return Err(ApiError::BadRequest("start must be before end".into()));
    }
    if req.attendees.is_empty() {
        return Err(ApiError::BadRequest("at least one attendee required".into()));
    }
    if req.attendees.len() > MAX_ATTENDEES {
        return Err(ApiError::BadRequest(format!(
            "too many attendees (max {MAX_ATTENDEES})"
        )));
    }

    let event_id = Uuid::new_v4().to_string();
    let write_lock = calendar_write_lock(&event_id);
    let _write_guard = write_lock.lock().await;
    let organizer = auth.node_id.clone();

    // Parse attendee node IDs
    let peer_ids: Vec<NodeId> = req
        .attendees
        .iter()
        .map(|a| {
            NodeId::from_hex(a)
                .map_err(|e| ApiError::BadRequest(format!("invalid attendee node ID '{a}': {e}")))
        })
        .collect::<Result<_, _>>()?;

    // Build wire recurrence
    let wire_rrule = req.recurrence.as_ref().map(|r| WireRRule {
        freq: r.freq.clone(),
        interval: r.interval,
        until: r.until,
        count: r.count,
        byday: r.byday.clone(),
    });

    // Refuse here what every attendee's node would refuse at its inbound caps,
    // before the event is stored locally or any delivery is paid for.
    CalendarEventPayload {
        event_id: event_id.clone(),
        title: req.title.clone(),
        description: req.description.clone(),
        start_ms: req.start,
        end_ms: req.end,
        tz: req.tz.clone(),
        location: req.location.clone(),
        organizer: organizer.clone(),
        attendees: req.attendees.clone(),
        recurrence: wire_rrule.clone(),
        color: req.color.clone(),
    }
    .validate()
    .map_err(calendar_cap_rejected)?;

    let attendees_json = serde_json::to_string(&req.attendees)
        .map_err(|e| ApiError::Internal(format!("attendees serialization: {e}")))?;
    let recurrence_json = wire_rrule
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| ApiError::Internal(format!("recurrence serialization: {e}")))?;

    // Store event locally first
    let record = CalendarEventRecord {
        id: event_id.clone(),
        message_id: None,
        organizer: organizer.clone(),
        title: req.title.clone(),
        description: req.description.clone(),
        start_ms: req.start,
        end_ms: req.end,
        tz: req.tz.clone(),
        location: req.location.clone(),
        attendees_json: attendees_json.clone(),
        recurrence_json: recurrence_json.clone(),
        color: req.color.clone(),
        created_at: String::new(), // set by DB default
        parent_id: None,
    };
    state
        .storage
        .store_calendar_event(&record)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?;

    // Send to each attendee
    let mut max_routing_fee_msat: u64 = 0;
    let result = async {
    let mut delivered_to = Vec::new();
    let mut queued_for = Vec::new();
    let mut failed_for = Vec::new();
    let mut failures: Vec<AttendeeFailure> = Vec::new();
    let mut total_msat: u64 = 0;
    let mut last_message_id: Option<String> = None;

    for peer_id in &peer_ids {
        let payload = CalendarEventPayload {
            event_id: event_id.clone(),
            title: req.title.clone(),
            description: req.description.clone(),
            start_ms: req.start,
            end_ms: req.end,
            tz: req.tz.clone(),
            location: req.location.clone(),
            organizer: organizer.clone(),
            attendees: req.attendees.clone(),
            recurrence: wire_rrule.clone(),
            color: req.color.clone(),
        };
        let payload_bytes = serde_json::to_vec(&payload)
            .map_err(|e| ApiError::Internal(format!("payload serialization: {e}")))?;

        // The attendee's price, asked before the ratchet advances. With no
        // session the encrypt below skips it. Any pricing failure (no answer,
        // offline, no tip) fails only this attendee, unpaid: earlier
        // attendees may already be paid, so the request must still return
        // their receipts rather than an error a retry would pay again.
        let price_msat = if state.session_manager.has_session(peer_id).await {
            match super::messages::session_peer_price(&state, peer_id, KIND_CALENDAR_EVENT).await {
                Ok(price) => price,
                Err(error) => {
                    tracing::warn!(peer = %peer_id, %error, "attendee not priced, skipping");
                    failed_for.push(peer_id.to_hex());
                    failures.push(AttendeeFailure::refused(peer_id, error.to_string()));
                    continue;
                }
            }
        } else {
            0
        };
        let ratchet_msg = match state.session_manager.encrypt(peer_id, &payload_bytes).await {
            Ok(msg) => msg,
            Err(e) => {
                tracing::warn!(
                    peer = %peer_id,
                    error = %e,
                    "attendee invite not encrypted, skipping"
                );
                // Earlier attendees keep their receipts. This attendee was not
                // charged and has no envelope queued for delivery.
                failed_for.push(peer_id.to_hex());
                failures.push(AttendeeFailure::refused(peer_id, format!("not encrypted: {e}")));
                continue;
            }
        };
        let ciphertext = ratchet_message_to_bytes(&ratchet_msg);

        let (envelope, delivery) = match prepare_calendar_delivery(
            &state, &event_id, peer_id, KIND_CALENDAR_EVENT, ciphertext, price_msat, &mut max_routing_fee_msat,
        ).await {
            Ok(prepared) => prepared,
            Err(failure) => {
                if failure.payment == "settled" {
                    total_msat = total_msat.saturating_add(failure.amount_msat);
                }
                failed_for.push(peer_id.to_hex());
                failures.push(failure);
                continue;
            }
        };
        let settled_msat = delivery.amount_msat.saturating_add(delivery.admission_msat);
        let msg_id_hex = envelope.id.to_hex();

        match dispatch_calendar_delivery(&state, peer_id, &envelope, delivery).await {
            Ok(true) => delivered_to.push(peer_id.to_hex()),
            Ok(false) => queued_for.push(peer_id.to_hex()),
            Err(error) => {
                total_msat = total_msat.saturating_add(settled_msat);
                failed_for.push(peer_id.to_hex());
                failures.push(AttendeeFailure::settled(peer_id, settled_msat, format!(
                    "envelope dispatch status needs owner reconciliation: {error}")));
                continue;
            }
        }

        total_msat = total_msat.saturating_add(settled_msat);
        last_message_id = Some(msg_id_hex);
    }

    state.audit_log.record(
        events::MESSAGE_SENT,
        &organizer,
        Some(serde_json::json!({
            "kind": KIND_CALENDAR_EVENT,
            "event_id": event_id,
            "title": req.title,
            "delivered_to": delivered_to,
            "queued_for": queued_for,
            "failed_for": failed_for,
            "failures": failures,
            "amount_msat": total_msat,
        })),
    );

    Ok(Json(EventActionResponse {
        max_routing_fee_msat,
        event_id,
        message_id: last_message_id,
        delivered_to,
        queued_for,
        failed_for,
        failures,
        amount_msat: total_msat,
        original_paid_msat: None,
    }))
    }.await;
    result.map_err(|error: ApiError| error.with_routing_fee(max_routing_fee_msat))
}

/// `PUT /api/v1/calendar/events/:id` — update an event and notify attendees.
async fn update_event(
    // Admin for the mutation, Spend because the fanout below calls
    // `create_payment_proof`: at a nonzero price this dispatches a keysend or an
    // invoice payment. Admin alone would let a token that cannot spend move value.
    auth: ScopedAuth<Admin>,
    _spend: ScopedAuth<Spend>,
    State(state): State<Arc<AppState>>,
    Path(event_id): Path<String>,
    Json(req): Json<UpdateEventRequest>,
) -> Result<Json<EventActionResponse>, ApiError> {
    // Refuse before persisting an unsent update or advancing attendee ratchets.
    crate::error::require_money_ready(&state).await?;
    let write_lock = calendar_write_lock(&event_id);
    let _write_guard = write_lock.lock().await;
    let existing = state
        .storage
        .get_calendar_event(&event_id)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("event {event_id} not found")))?;

    if existing.organizer != auth.node_id {
        return Err(ApiError::Unauthorized("only the organizer can update an event".into()));
    }

    let (previous_deliveries, reconciled_settled) = reconcile_calendar_deliveries(&state, &event_id).await?;

    // Apply updates
    let title = req.title.unwrap_or(existing.title.clone());
    let description = req.description.or(existing.description.clone());
    let start_ms = req.start.unwrap_or(existing.start_ms);
    let end_ms = req.end.unwrap_or(existing.end_ms);
    let tz = req.tz.unwrap_or(existing.tz.clone());
    let location = req.location.or(existing.location.clone());
    let color = req.color.or(existing.color.clone());

    if start_ms >= end_ms {
        return Err(ApiError::BadRequest("start must be before end".into()));
    }

    let wire_rrule = req.recurrence.as_ref().map(|r| WireRRule {
        freq: r.freq.clone(),
        interval: r.interval,
        until: r.until,
        count: r.count,
        byday: r.byday.clone(),
    });
    let recurrence_json = wire_rrule
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| ApiError::Internal(format!("recurrence serialization: {e}")))?
        .or(existing.recurrence_json.clone());

    // Parse attendees; refuse an update the attendees' nodes would refuse at
    // their inbound caps before it is stored or paid for. A partial update that
    // keeps the stored recurrence is checked with that rule against the new
    // start, since the retained series is what the record will imply.
    let attendees: Vec<String> = serde_json::from_str(&existing.attendees_json)
        .map_err(|e| ApiError::Internal(format!("attendees deserialization: {e}")))?;
    let effective_rrule: Option<WireRRule> = match &wire_rrule {
        Some(rule) => Some(rule.clone()),
        None => recurrence_json
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|_| {
                calendar_cap_rejected(CalendarPayloadError::RecurrenceInvalid(
                    "the stored recurrence cannot be decoded; supply a replacement",
                ))
            })?,
    };
    CalendarEventPayload {
        event_id: event_id.clone(),
        title: title.clone(),
        description: description.clone(),
        start_ms,
        end_ms,
        tz: tz.clone(),
        location: location.clone(),
        organizer: existing.organizer.clone(),
        attendees: attendees.clone(),
        recurrence: effective_rrule,
        color: color.clone(),
    }
    .validate()
    .map_err(calendar_cap_rejected)?;

    let updated = CalendarEventRecord {
        id: existing.id.clone(),
        message_id: existing.message_id.clone(),
        organizer: existing.organizer.clone(),
        title: title.clone(),
        description: description.clone(),
        start_ms,
        end_ms,
        tz: tz.clone(),
        location: location.clone(),
        attendees_json: existing.attendees_json.clone(),
        recurrence_json,
        color: color.clone(),
        created_at: existing.created_at.clone(),
        parent_id: existing.parent_id.clone(),
    };
    state
        .storage
        .store_calendar_event(&updated)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?;

    // Send update
    let peer_ids: Vec<NodeId> = attendees
        .iter()
        .filter_map(|a| NodeId::from_hex(a).ok())
        .collect();

    let blocked: HashMap<_, _> = previous_deliveries.iter()
        .filter(|delivery| delivery.payment == "unknown" || delivery.admission_state == "unknown" || reconciled_settled.contains(&delivery.id))
        .map(|delivery| (delivery.recipient.as_str(), delivery)).collect();

    let mut max_routing_fee_msat: u64 = 0;
    let result = async {
    let mut delivered_to = Vec::new();
    let mut queued_for = Vec::new();
    let mut failed_for = Vec::new();
    let mut failures: Vec<AttendeeFailure> = Vec::new();
    let mut total_msat: u64 = 0;
    let mut last_message_id: Option<String> = None;

    for peer_id in &peer_ids {
        if let Some(previous) = blocked.get(peer_id.to_hex().as_str()) {
            failed_for.push(peer_id.to_hex());
            failures.push(if previous.payment == "settled" {
                AttendeeFailure::settled(peer_id, previous.amount_msat.saturating_add(previous.admission_msat),
                    "Previous payment reconciled as settled; use redelivery for its saved envelope; no new payment dispatched")
            } else {
                AttendeeFailure::refused(peer_id,
                    "Previous payment outcome for this event is unknown; no new payment dispatched; owner reconciliation required")
            });
            continue;
        }

        let payload = CalendarEventPayload {
            event_id: event_id.clone(),
            title: title.clone(),
            description: description.clone(),
            start_ms,
            end_ms,
            tz: tz.clone(),
            location: location.clone(),
            organizer: existing.organizer.clone(),
            attendees: attendees.clone(),
            recurrence: wire_rrule.clone(),
            color: color.clone(),
        };
        let payload_bytes = serde_json::to_vec(&payload)
            .map_err(|e| ApiError::Internal(format!("payload serialization: {e}")))?;

        // The attendee's price, asked before the ratchet advances. With no
        // session the encrypt below skips it. Any pricing failure (no answer,
        // offline, no tip) fails only this attendee, unpaid: earlier
        // attendees may already be paid, so the request must still return
        // their receipts rather than an error a retry would pay again.
        let price_msat = if state.session_manager.has_session(peer_id).await {
            match super::messages::session_peer_price(&state, peer_id, KIND_CALENDAR_UPDATE).await {
                Ok(price) => price,
                Err(error) => {
                    tracing::warn!(peer = %peer_id, %error, "attendee not priced, skipping");
                    failed_for.push(peer_id.to_hex());
                    failures.push(AttendeeFailure::refused(peer_id, error.to_string()));
                    continue;
                }
            }
        } else {
            0
        };
        let ratchet_msg = match state.session_manager.encrypt(peer_id, &payload_bytes).await {
            Ok(msg) => msg,
            Err(e) => {
                tracing::warn!(peer = %peer_id, error = %e, "attendee update not encrypted, skipping");
                // Earlier attendees keep their receipts. This attendee was not
                // charged and has no envelope queued for delivery.
                failed_for.push(peer_id.to_hex());
                failures.push(AttendeeFailure::refused(peer_id, format!("not encrypted: {e}")));
                continue;
            }
        };
        let ciphertext = ratchet_message_to_bytes(&ratchet_msg);

        let (envelope, delivery) = match prepare_calendar_delivery(
            &state, &event_id, peer_id, KIND_CALENDAR_UPDATE, ciphertext, price_msat, &mut max_routing_fee_msat,
        ).await {
            Ok(prepared) => prepared,
            Err(failure) => {
                if failure.payment == "settled" {
                    total_msat = total_msat.saturating_add(failure.amount_msat);
                }
                failed_for.push(peer_id.to_hex());
                failures.push(failure);
                continue;
            }
        };
        let settled_msat = delivery.amount_msat.saturating_add(delivery.admission_msat);
        let msg_id_hex = envelope.id.to_hex();

        match dispatch_calendar_delivery(&state, peer_id, &envelope, delivery).await {
            Ok(true) => delivered_to.push(peer_id.to_hex()),
            Ok(false) => queued_for.push(peer_id.to_hex()),
            Err(error) => {
                total_msat = total_msat.saturating_add(settled_msat);
                failed_for.push(peer_id.to_hex());
                failures.push(AttendeeFailure::settled(peer_id, settled_msat, format!(
                    "envelope dispatch status needs owner reconciliation: {error}")));
                continue;
            }
        }

        total_msat = total_msat.saturating_add(settled_msat);
        last_message_id = Some(msg_id_hex);
    }

    Ok(Json(EventActionResponse {
        max_routing_fee_msat,
        event_id,
        message_id: last_message_id,
        delivered_to,
        queued_for,
        failed_for,
        failures,
        amount_msat: total_msat,
        original_paid_msat: None,
    }))
    }.await;
    result.map_err(|error: ApiError| error.with_routing_fee(max_routing_fee_msat))
}

/// `POST /api/v1/calendar/events/:id/redeliver` — retry saved, paid envelopes.
/// Reconcile payment status, then reuse each attendee's latest saved envelope.
/// `amount_msat` is zero throughout; `original_paid_msat` reports earlier spend.
async fn redeliver_event(
    auth: ScopedAuth<Admin>,
    _spend: ScopedAuth<Spend>,
    State(state): State<Arc<AppState>>,
    Path(event_id): Path<String>,
) -> Result<Json<EventActionResponse>, ApiError> {
    let write_lock = calendar_write_lock(&event_id);
    let _write_guard = write_lock.lock().await;
    let existing = state
        .storage
        .get_calendar_event(&event_id)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("event {event_id} not found")))?;
    if existing.organizer != auth.node_id {
        return Err(ApiError::Unauthorized(
            "only the organizer can redeliver an event".into(),
        ));
    }
    let (deliveries, _) = reconcile_calendar_deliveries(&state, &event_id).await?;
    let mut response = EventActionResponse {
        max_routing_fee_msat: 0,
        event_id,
        message_id: None,
        delivered_to: Vec::new(),
        queued_for: Vec::new(),
        failed_for: Vec::new(),
        failures: Vec::new(),
        amount_msat: 0, // This action never moves money.
        original_paid_msat: Some(0),
    };
    // Select before checking delivered/dispatching: a newer acknowledged update
    // also supersedes any older undelivered invite or update. Storage preserves
    // attempt order even when a retry renews its dispatch timestamp.
    let mut latest_recipients = HashSet::new();
    for delivery in deliveries.into_iter().rev() {
        if (delivery.payment != "settled" && delivery.admission_state != "settled")
            || !latest_recipients.insert(delivery.recipient.clone())
        {
            continue;
        }
        if delivery.delivered {
            continue;
        }
        let peer = NodeId::from_hex(&delivery.recipient)
            .map_err(|e| ApiError::Internal(format!("saved calendar recipient: {e}")))?;
        let previously_paid = delivery.admission_msat.saturating_add(
            if delivery.payment == "settled" { delivery.amount_msat } else { 0 });
        response.original_paid_msat = Some(response.original_paid_msat.unwrap_or(0).saturating_add(previously_paid));
        if delivery.payment != "settled" {
            response.failed_for.push(peer.to_hex());
            response.failures.push(AttendeeFailure::previously_paid(&peer, previously_paid,
                "Admission settled but the message payment is not settled; no saved message was redelivered and no new payment made"));
            continue;
        }
        if delivery.dispatching
            && chrono::Utc::now().timestamp_millis().saturating_sub(delivery.created_at_ms)
                < CALENDAR_DISPATCH_RETRY_AFTER_MS
        {
            response.failed_for.push(peer.to_hex());
            response.failures.push(AttendeeFailure::previously_paid(&peer, delivery.amount_msat.saturating_add(delivery.admission_msat),
                "Saved envelope dispatch outcome is unknown; needs owner reconciliation; no new payment made"));
            continue;
        }
        let result = async {
            let envelope = match delivery.message_id.as_deref() {
                Some(id) => {
                    let id = konsensus_core::MessageId::from_hex(id)
                        .map_err(|e| ApiError::Internal(format!("saved calendar message ID: {e}")))?;
                    state.storage.get_message(&id).await
                        .map_err(|e| ApiError::Storage(e.to_string()))?
                }
                None => None,
            };
            let Some(envelope) = envelope else {
                return Err(ApiError::BadRequest(
                    "Paid with no saved envelope or proof; needs owner reconciliation; no new payment made".into()));
            };
            // Fail closed on a corrupt binding, rather than send another peer's
            // saved message or an envelope from a different sender/kind.
            if envelope.sender != *state.identity.node_id()
                || envelope.recipient != Recipient::Node(peer)
                || !matches!(envelope.kind, KIND_CALENDAR_EVENT | KIND_CALENDAR_UPDATE)
            {
                return Err(ApiError::Internal("saved calendar envelope binding needs owner reconciliation".into()));
            }
            state.storage.prepare_delivery(&envelope.id, &peer).await
                .map_err(|e| ApiError::Storage(e.to_string()))?;
            response.message_id = Some(envelope.id.to_hex());
            if dispatch_calendar_delivery(&state, &peer, &envelope, delivery.clone()).await? {
                response.delivered_to.push(peer.to_hex());
            } else {
                response.queued_for.push(peer.to_hex());
            }
            Ok::<_, ApiError>(())
        }.await;
        if let Err(error) = result {
            response.failed_for.push(peer.to_hex());
            response.failures.push(AttendeeFailure::previously_paid(
                &peer,
                delivery.amount_msat.saturating_add(delivery.admission_msat),
                error.to_string(),
            ));
        }
    }
    Ok(Json(response))
}

/// `DELETE /api/v1/calendar/events/:id` — delete a local event record.
async fn delete_event(
    auth: ScopedAuth<Admin>,
    State(state): State<Arc<AppState>>,
    Path(event_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let write_lock = calendar_write_lock(&event_id);
    let _write_guard = write_lock.lock().await;
    let existing = state
        .storage
        .get_calendar_event(&event_id)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("event {event_id} not found")))?;

    if existing.organizer != auth.node_id {
        return Err(ApiError::Unauthorized("only the organizer can delete an event".into()));
    }

    let deleted = state
        .storage
        .delete_calendar_event(&event_id)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?;

    Ok(Json(serde_json::json!({ "deleted": deleted })))
}

/// `POST /api/v1/calendar/events/:id/rsvp` — RSVP to an event.
async fn create_rsvp(
    // Admin for the mutation, Spend because the fanout below calls
    // `create_payment_proof`: at a nonzero price this dispatches a keysend or an
    // invoice payment. Admin alone would let a token that cannot spend move value.
    auth: ScopedAuth<Admin>,
    _spend: ScopedAuth<Spend>,
    State(state): State<Arc<AppState>>,
    Path(event_id): Path<String>,
    Json(req): Json<CreateRsvpRequest>,
) -> Result<Json<RsvpActionResponse>, ApiError> {
    // Encryption advances the ratchet, so readiness must precede it and pricing.
    crate::error::require_money_ready(&state).await?;
    // Validate response string
    let response_str = req.response.to_lowercase();
    if !["accepted", "declined", "tentative"].contains(&response_str.as_str()) {
        return Err(ApiError::BadRequest(
            "response must be 'accepted', 'declined', or 'tentative'".into(),
        ));
    }

    let organizer_id = NodeId::from_hex(&req.organizer)
        .map_err(|e| ApiError::BadRequest(format!("invalid organizer node ID: {e}")))?;

    // Build RSVP payload
    let rsvp_response = match response_str.as_str() {
        "accepted" => RsvpResponse::Accepted,
        "declined" => RsvpResponse::Declined,
        _ => RsvpResponse::Tentative,
    };
    let payload = RsvpPayload {
        event_id: event_id.clone(),
        response: rsvp_response,
        comment: req.comment.clone(),
    };
    // The organizer's node refuses an RSVP over its inbound caps; say so here
    // before the ratchet advances or a delivery is paid for.
    payload.validate().map_err(calendar_cap_rejected)?;
    let payload_bytes = serde_json::to_vec(&payload)
        .map_err(|e| ApiError::Internal(format!("payload serialization: {e}")))?;

    // The organizer's price, asked before the ratchet advances.
    let price_msat = super::messages::session_peer_price(&state, &organizer_id, KIND_RSVP).await?;

    // E2EE encrypt
    let ratchet_msg = state
        .session_manager
        .encrypt(&organizer_id, &payload_bytes)
        .await
        .map_err(|e| {
            ApiError::from_encrypt_failure(e, |e| ApiError::BadRequest(format!(
                "E2EE encryption failed (session may not be established): {e}"
            )))
        })?;
    let ciphertext = ratchet_message_to_bytes(&ratchet_msg);

    let ((payment_hash, preimage, amount_msat), max_routing_fee_msat, settled_msat) =
        create_payment_proof_with_fee_report(&state, price_msat, &organizer_id).await?;
    let result = async {
    let proof = konsensus_core::PaymentProof::new(payment_hash, preimage, amount_msat);

    let sender = *state.identity.node_id();
    let recipient = Recipient::Node(organizer_id);
    let mut envelope = konsensus_core::UkmEnvelopeBuilder::new(
        KIND_RSVP,
        sender,
        recipient,
        ciphertext,
        proof,
    )
    .build();
    let sig = state.identity.sign(&envelope.signable_bytes());
    envelope.signature = konsensus_core::Signature::from_ed25519(&sig);

    state
        .storage
        .store_message(&envelope)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?;

    let msg_id_hex = envelope.id.to_hex();

    // Store RSVP locally
    let rsvp_record = RsvpRecord {
        id: Uuid::new_v4().to_string(),
        event_id: event_id.clone(),
        responder: auth.node_id.clone(),
        response: response_str.clone(),
        comment: req.comment.clone(),
        created_at: String::new(),
    };
    // Best effort — the event may not be stored locally if this node is an attendee
    let _ = state.storage.store_rsvp(&rsvp_record).await;

    state.storage.prepare_delivery(&envelope.id, &organizer_id).await.map_err(|e| ApiError::PaymentProofUnavailable {
            amount_msat: settled_msat,
            reason: format!("calendar payment settled; saved envelope {} requires delivery reconciliation: {e}", envelope.id.to_hex()),
        })?;
    let delivered = if state.transport.is_connected(&organizer_id).await {
        match state.transport.send(&organizer_id, &envelope).await {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(peer = %organizer_id, error = %e, "RSVP delivery failed, queuing");
                false
            }
        }
    } else {
        false
    };

    state.audit_log.record(
        events::MESSAGE_SENT,
        &auth.node_id,
        Some(serde_json::json!({
            "kind": KIND_RSVP,
            "event_id": event_id,
            "response": response_str,
            "organizer": req.organizer,
            "delivered": delivered,
            "amount_msat": settled_msat,
        })),
    );

    Ok(Json(RsvpActionResponse {
        max_routing_fee_msat,
        event_id,
        response: response_str,
        message_id: msg_id_hex,
        delivered,
        amount_msat: settled_msat,
    }))
    }.await;
    result.map_err(|error: ApiError| error.with_routing_fee(max_routing_fee_msat))
}

/// Register calendar routes.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/calendar/events",
            get(list_events).post(create_event),
        )
        .route(
            "/api/v1/calendar/events/:id",
            put(update_event).delete(delete_event),
        )
        .route("/api/v1/calendar/events/:id/redeliver", post(redeliver_event))
        .route("/api/v1/calendar/events/:id/rsvp", post(create_rsvp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsvp_response_validation() {
        for valid in ["accepted", "declined", "tentative"] {
            assert!(["accepted", "declined", "tentative"].contains(&valid));
        }
        assert!(!["accepted", "declined", "tentative"].contains(&"maybe"));
    }

    fn make_recurring_record(start_ms: u64, freq: &str, count: u32) -> CalendarEventRecord {
        let rrule = serde_json::json!({
            "freq": freq,
            "interval": 1,
            "count": count,
        });
        CalendarEventRecord {
            id: "master-001".to_string(),
            message_id: None,
            organizer: "aabb".to_string(),
            title: "Recurring".to_string(),
            description: None,
            start_ms,
            end_ms: start_ms + 3_600_000,
            tz: "UTC".to_string(),
            location: None,
            attendees_json: r#"[]"#.to_string(),
            recurrence_json: Some(rrule.to_string()),
            color: None,
            created_at: "2026-01-01T00:00:00.000Z".to_string(),
            parent_id: None,
        }
    }

    #[test]
    fn event_response_from_record() {
        let record = CalendarEventRecord {
            id: "evt-001".to_string(),
            message_id: None,
            organizer: "aabb".to_string(),
            title: "Test".to_string(),
            description: None,
            start_ms: 1_000,
            end_ms: 2_000,
            tz: "UTC".to_string(),
            location: None,
            attendees_json: r#"["ccdd"]"#.to_string(),
            recurrence_json: None,
            color: None,
            created_at: "2026-04-16T00:00:00.000Z".to_string(),
            parent_id: None,
        };
        let resp = EventResponse::try_from(record).unwrap();
        assert_eq!(resp.id, "evt-001");
        assert_eq!(resp.attendees, vec!["ccdd"]);
        assert_eq!(resp.start, 1_000);
    }

    #[test]
    fn expand_occurrences_daily_count_3() {
        // 2026-01-01 09:00 UTC in ms
        let start_ms: u64 = 1_735_722_000_000;
        let record = make_recurring_record(start_ms, "DAILY", 3);
        let to = (start_ms + 10 * 86_400_000) as i64;
        let starts = expand_occurrences(&record, start_ms as i64, to);
        assert_eq!(starts.len(), 3);
        assert_eq!(starts[0], start_ms as i64);
        assert_eq!(starts[1], (start_ms + 86_400_000) as i64);
        assert_eq!(starts[2], (start_ms + 2 * 86_400_000) as i64);
    }

    #[test]
    fn expand_occurrences_weekly_count_2() {
        let start_ms: u64 = 1_735_722_000_000;
        let record = make_recurring_record(start_ms, "WEEKLY", 2);
        let to = (start_ms + 20 * 86_400_000) as i64;
        let starts = expand_occurrences(&record, start_ms as i64, to);
        assert_eq!(starts.len(), 2);
        assert_eq!(starts[1], (start_ms + 7 * 86_400_000) as i64);
    }

    #[test]
    fn expand_occurrences_no_recurrence_returns_empty() {
        let record = CalendarEventRecord {
            id: "evt".to_string(),
            message_id: None,
            organizer: "aa".to_string(),
            title: "One-off".to_string(),
            description: None,
            start_ms: 1_000_000,
            end_ms: 2_000_000,
            tz: "UTC".to_string(),
            location: None,
            attendees_json: r#"[]"#.to_string(),
            recurrence_json: None,
            color: None,
            created_at: "2026-01-01T00:00:00.000Z".to_string(),
            parent_id: None,
        };
        let starts = expand_occurrences(&record, 0, i64::MAX / 2);
        assert!(starts.is_empty());
    }

    #[test]
    fn expand_occurrences_unknown_freq_returns_empty() {
        let rrule = serde_json::json!({"freq": "HOURLY", "interval": 1});
        let mut record = make_recurring_record(1_000_000, "DAILY", 1);
        record.recurrence_json = Some(rrule.to_string());
        let starts = expand_occurrences(&record, 0, i64::MAX / 2);
        assert!(starts.is_empty());
    }

    #[test]
    fn expand_occurrences_monthly_count_3() {
        let start_ms: u64 = 1_735_722_000_000;
        let record = make_recurring_record(start_ms, "MONTHLY", 3);
        let to = (start_ms + 120 * 86_400_000) as i64;
        let starts = expand_occurrences(&record, start_ms as i64, to);
        assert_eq!(starts.len(), 3);
        assert!(starts.windows(2).all(|w| w[1] > w[0]));
    }

    #[test]
    fn calendar_list_recurring_master_budget_fails_closed_on_cap_plus_one() {
        let budget = recurring_master_budget(1);
        assert_eq!(budget, MIN_CALENDAR_LIST_RECURRING_MASTER_BUDGET);
        assert!(reject_if_recurring_master_budget_exceeded(budget, budget).is_ok());

        let err = reject_if_recurring_master_budget_exceeded(budget + 1, budget).unwrap_err();
        assert!(matches!(err, ApiError::TooManyRequests(_)));
    }

    #[test]
    fn calendar_list_expanded_occurrence_budget_fails_closed_before_truncate() {
        let budget = expanded_occurrence_budget(1);
        assert_eq!(budget, MIN_CALENDAR_LIST_EXPANDED_OCCURRENCE_BUDGET);

        let mut expanded = 0usize;
        assert!(add_expanded_occurrences(&mut expanded, budget, budget).is_ok());

        let err = add_expanded_occurrences(&mut expanded, 1, budget).unwrap_err();
        assert!(matches!(err, ApiError::TooManyRequests(_)));
    }

    #[test]
    fn calendar_list_rejects_timestamps_that_would_wrap_i64() {
        assert!(reject_if_calendar_time_bounds_exceeded(0, i64::MAX as u64).is_ok());

        let err =
            reject_if_calendar_time_bounds_exceeded(0, i64::MAX as u64 + 1).unwrap_err();
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[test]
    fn calendar_list_default_window_rejects_u64_overflow() {
        assert_eq!(
            default_calendar_to_ms(0).unwrap(),
            DEFAULT_CALENDAR_LIST_WINDOW_MS
        );

        let err = default_calendar_to_ms(u64::MAX).unwrap_err();
        assert!(matches!(err, ApiError::BadRequest(_)));
    }
}
