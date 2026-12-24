//! Calendar endpoints — create, list, update, delete events, and RSVP.
//!
//! Calendar events are sent as UKM envelopes with KIND_CALENDAR_EVENT (100).
//! RSVPs use KIND_RSVP (101) and updates use KIND_CALENDAR_UPDATE (104).
//! All messages pass through the payment gate (Principle 2).

use crate::auth::scoped::{ScopedAuth, Admin, MessagesRead, Spend};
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
use konsensus_storage::{CalendarEventRecord, RsvpRecord};

use crate::audit::events;
use crate::error::ApiError;
use crate::handlers::messages::{
    caps, create_payment_proof_reporting_settled, create_payment_proof_with_fee_report,
    FailedPaymentMoved,
};
use crate::state::AppState;

const MAX_CALENDAR_LIST_RECURRING_MASTERS: usize = 512;
const MIN_CALENDAR_LIST_RECURRING_MASTER_BUDGET: usize = 256;
const MAX_CALENDAR_LIST_EXPANDED_OCCURRENCES: usize = 10_000;
const MIN_CALENDAR_LIST_EXPANDED_OCCURRENCE_BUDGET: usize = 1_024;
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
    /// The most this whole action may pay, all-in (prices, routing fees and any
    /// admission). Without it each attendee may cost at most 100,000 msat.
    #[serde(default)]
    pub max_total_msat: Option<u64>,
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
    /// The most this whole action may pay, all-in (prices, routing fees and any
    /// admission). Without it each attendee may cost at most 100,000 msat.
    #[serde(default)]
    pub max_total_msat: Option<u64>,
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
    /// The most the RSVP may cost, all-in (price, routing fee and any admission).
    /// Without it at most 100,000 msat.
    #[serde(default)]
    pub max_total_msat: Option<u64>,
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

/// Why one attendee of an invite or update was not reached, and what was paid.
///
/// An attendee fails alone: earlier attendees may already be paid, so the
/// action returns their receipts rather than an error a retry would pay again.
#[derive(Debug, Serialize)]
pub struct AttendeeFailure {
    pub recipient: String,
    /// `refused`: nothing was paid. `settled`: paid, nothing delivered.
    /// `unknown`: the payment outcome is unresolved; do not retry.
    pub payment: &'static str,
    pub amount_msat: u64,
    /// `unknown` only: admission this action settled for the attendee before
    /// a payment became unresolved. Known to have moved, so it is in the
    /// action's `amount_msat`; `amount_msat` here is the unresolved principal
    /// alone. 0 for `refused` and `settled`, whose `amount_msat` already
    /// holds everything that moved.
    pub settled_admission_msat: u64,
    /// `unknown` only: which payment is unresolved. `admission`: a
    /// re-admission, and the event was never sent to this attendee;
    /// `message`: the event's own payment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unresolved: Option<&'static str>,
    pub reason: String,
}

impl AttendeeFailure {
    fn refused(peer: &NodeId, reason: impl Into<String>) -> Self {
        Self { recipient: peer.to_hex(), payment: "refused", amount_msat: 0, settled_admission_msat: 0, unresolved: None, reason: reason.into() }
    }

    fn settled(peer: &NodeId, amount_msat: u64, reason: impl Into<String>) -> Self {
        Self { recipient: peer.to_hex(), payment: "settled", amount_msat, settled_admission_msat: 0, unresolved: None, reason: reason.into() }
    }

    /// What this failure adds to the action's total: everything known to
    /// have settled, never the unresolved principal.
    fn settled_total_msat(&self) -> u64 {
        match self.payment {
            "settled" => self.amount_msat,
            _ => self.settled_admission_msat,
        }
    }

    /// The room path's classification of a payment error (`compose_room_member`),
    /// read under the routing-fee wrapper every calendar payment error has.
    /// `moved` is what the call moved before the error
    /// ([`create_payment_proof_reporting_settled`]). An unresolved
    /// re-admission is reported at its own amount, with the event unsent:
    /// never at the event's price, which was never paid. An admission paid
    /// earlier and confirmed settled, whose proof was not delivered, has
    /// nothing in flight (amount 0), so that attendee may be retried; any other
    /// unresolved admission may not.
    fn from_payment_error(peer: &NodeId, price_msat: u64, moved: FailedPaymentMoved, error: &ApiError) -> Self {
        match error.payment_state() {
            ApiError::PaymentUnresolved(_) => match moved.unresolved_admission_msat {
                // The admission was confirmed settled earlier and only its
                // proof did not arrive. A retry re-sends that proof without
                // paying the admission again (the event is paid as usual).
                // Any other unresolved admission keeps "do not retry".
                Some(0) if moved.admission_paid_earlier => Self {
                    recipient: peer.to_hex(),
                    payment: "unknown",
                    amount_msat: 0,
                    settled_admission_msat: moved.settled_admission_msat,
                    unresolved: Some("admission"),
                    reason: "Admission already paid but its proof did not reach this attendee; the event was not sent; retry re-sends the proof without paying the admission again".into(),
                },
                Some(admission_msat) => Self {
                    recipient: peer.to_hex(),
                    payment: "unknown",
                    amount_msat: admission_msat,
                    settled_admission_msat: moved.settled_admission_msat,
                    unresolved: Some("admission"),
                    reason: "Admission payment outcome unresolved; the event was not sent to this attendee; do not retry".into(),
                },
                None => Self {
                    recipient: peer.to_hex(),
                    payment: "unknown",
                    amount_msat: price_msat,
                    settled_admission_msat: moved.settled_admission_msat,
                    unresolved: Some("message"),
                    reason: "Payment outcome unresolved; do not retry".into(),
                },
            },
            ApiError::PaymentProofUnavailable { amount_msat, reason } => Self::settled(peer, *amount_msat, reason.clone()),
            _ => Self::refused(peer, format!("Payment was not dispatched or was confirmed failed: {error}")),
        }
    }
}

/// An attendee is priced and paid only on a session held at the price step.
/// Without one the attendee fails here, unpaid, and is never priced at 0 for
/// the encrypt to skip: a session made in between would carry an unpaid
/// envelope the recipient refuses, while the response listed it as sent.
async fn require_session(sessions: &konsensus_crypto::SessionManager, peer: &NodeId) -> Result<(), AttendeeFailure> {
    if sessions.can_send(peer).await {
        return Ok(());
    }
    if sessions.has_session(peer).await {
        return Err(AttendeeFailure::refused(peer, format!("not encrypted: {}", crate::session_setup::refusal())));
    }
    Err(AttendeeFailure::refused(peer, format!("not encrypted: {}", konsensus_crypto::SessionError::NoSession(*peer))))
}

/// An attendee's price: only on a session held now, and only as the attendee's
/// own node gives it.
async fn attendee_price(
    state: &AppState,
    peer: &NodeId,
    kind: u16,
) -> Result<u64, AttendeeFailure> {
    require_session(&state.session_manager, peer).await?;
    super::messages::session_peer_price(state, peer, kind)
        .await
        .map_err(|error| AttendeeFailure::refused(peer, error.to_string()))
}

/// [`attendee_price`], refused above what is left of the action's cap.
async fn attendee_price_within(
    state: &AppState,
    peer: &NodeId,
    kind: u16,
    cap_left: Option<u64>,
) -> Result<u64, AttendeeFailure> {
    let price = attendee_price(state, peer, kind).await?;
    caps::check_owner_payment(state, price, None, cap_left)
        .map_err(|error| AttendeeFailure::refused(peer, error.to_string()))?;
    Ok(price)
}

/// What one attendee may cost, with any admission their node asks for first.
fn recipient_cap(cap_left: Option<u64>) -> Option<u64> {
    Some(cap_left.unwrap_or(caps::UNCAPPED_RECIPIENT_MAX_MSAT))
}

/// Each attendee once, in order: a name given twice must not be paid twice.
fn once_each(mut peers: Vec<NodeId>) -> Vec<NodeId> {
    let mut seen = std::collections::HashSet::new();
    peers.retain(|peer| seen.insert(*peer));
    peers
}

/// Refuse the whole action before it is stored or anyone is paid when the
/// attendees together ask more than its cap. An attendee without a price is not
/// paid; the fan-out reports it.
async fn check_fanout_total(
    state: &AppState,
    peers: &[NodeId],
    kind: u16,
    cap: Option<u64>,
) -> Result<(), ApiError> {
    if cap.is_none() {
        return Ok(());
    }
    let mut total = 0u64;
    for price in
        futures::future::join_all(peers.iter().map(|peer| attendee_price(state, peer, kind)))
            .await
            .into_iter()
            .flatten()
    {
        total = total.saturating_add(caps::all_in(state, price, None)?);
    }
    caps::check(total, cap)
}

/// Response for create / update operations.
#[derive(Serialize)]
pub struct EventActionResponse {
    pub max_routing_fee_msat: u64,
    pub event_id: String,
    pub message_id: Option<String>,
    pub delivered_to: Vec<String>,
    pub queued_for: Vec<String>,
    /// Attendees this action did not reach: not priced (no answer to a price
    /// query, or offline with no price held), not encrypted, or not paid.
    /// `failures` says, for each, whether money moved.
    pub failed_for: Vec<String>,
    /// One entry per `failed_for` attendee, in the same order.
    pub failures: Vec<AttendeeFailure>,
    pub amount_msat: u64,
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
    _auth: ScopedAuth<MessagesRead>,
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
    let peer_ids = once_each(peer_ids);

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

    // Before the event is stored and before the first attendee is paid.
    crate::session_setup::wait_for_all(&state, &peer_ids, crate::session_setup::SEND_WAIT).await;
    check_fanout_total(&state, &peer_ids, KIND_CALENDAR_EVENT, req.max_total_msat).await?;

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
    let mut cap_left = req.max_total_msat;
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

        // The attendee's price, asked before the ratchet advances. Any
        // pricing failure (no answer, offline, no tip) fails only this
        // attendee, unpaid: earlier attendees may already be paid, so the
        // request must still return their receipts rather than an error a
        // retry would pay again.
        //
        // No session here fails the attendee now, unpaid. It is never priced
        // at 0 and left to the encrypt below: a session made in between
        // would then carry an unpaid envelope the recipient refuses, while
        // the response listed it as sent.
        //
        // A price above what is left of the cap fails the attendee the same way.
        let price_msat = match attendee_price_within(&state, peer_id, KIND_CALENDAR_EVENT, cap_left).await {
            Ok(price) => price,
            Err(failure) => {
                tracing::warn!(peer = %peer_id, reason = %failure.reason, "attendee not priced, skipping");
                failed_for.push(peer_id.to_hex());
                failures.push(failure);
                continue;
            }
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

        let paid = create_payment_proof_reporting_settled(&state, price_msat, peer_id, recipient_cap(cap_left)).await;
        let fee_ceiling = match &paid {
            Ok((_, fee, _)) => *fee,
            Err((ApiError::RoutingFee { max_routing_fee_msat, .. }, _)) => *max_routing_fee_msat,
            Err(_) => 0,
        };
        max_routing_fee_msat = max_routing_fee_msat.saturating_add(fee_ceiling);
        // A payment error fails this attendee alone, with what moved: earlier
        // attendees are paid, and an error here would make a retry pay them
        // again.
        let ((payment_hash, preimage, amount_msat), _, settled_msat) = match paid {
            Ok(paid) => paid,
            Err((error, moved)) => {
                tracing::warn!(peer = %peer_id, %error, "attendee not paid, skipping");
                let failure = AttendeeFailure::from_payment_error(peer_id, price_msat, moved, &error);
                if failure.payment != "refused" {
                    let maybe_moved = failure.amount_msat.saturating_add(failure.settled_admission_msat);
                    cap_left = cap_left.map(|left| left.saturating_sub(maybe_moved.saturating_add(fee_ceiling)));
                }
                total_msat = total_msat.saturating_add(failure.settled_total_msat());
                failed_for.push(peer_id.to_hex());
                failures.push(failure);
                continue;
            }
        };
        cap_left = cap_left.map(|left| left.saturating_sub(settled_msat.saturating_add(fee_ceiling)));
        let proof = konsensus_core::PaymentProof::new(payment_hash, preimage, amount_msat);

        let sender = *state.identity.node_id();
        let recipient = Recipient::Node(*peer_id);
        let mut envelope = konsensus_core::UkmEnvelopeBuilder::new(
            KIND_CALENDAR_EVENT,
            sender,
            recipient,
            ciphertext,
            proof,
        )
        .build();
        let sig = state.identity.sign(&envelope.signable_bytes());
        envelope.signature = konsensus_core::Signature::from_ed25519(&sig);

        // Paid from here on: a failure is this attendee's, settled.
        if let Err(e) = state.storage.store_message(&envelope).await {
            tracing::warn!(peer = %peer_id, error = %e, "paid calendar envelope not stored");
            total_msat = total_msat.saturating_add(settled_msat);
            failed_for.push(peer_id.to_hex());
            failures.push(AttendeeFailure::settled(peer_id, settled_msat, format!("payment settled but the envelope was not stored: {e}")));
            continue;
        }

        let msg_id_hex = envelope.id.to_hex();

        if let Err(e) = state.storage.prepare_delivery(&envelope.id, peer_id).await {
            tracing::warn!(peer = %peer_id, error = %e, "paid calendar envelope not prepared for delivery");
            total_msat = total_msat.saturating_add(settled_msat);
            failed_for.push(peer_id.to_hex());
            failures.push(AttendeeFailure::settled(peer_id, settled_msat, format!(
                "payment settled; saved envelope {msg_id_hex} requires delivery reconciliation: {e}"
            )));
            continue;
        }
        if state.transport.is_connected(peer_id).await {
            if let Err(e) = state.transport.send(peer_id, &envelope).await {
                tracing::warn!(peer = %peer_id, error = %e, "calendar event delivery failed, queuing");
                queued_for.push(peer_id.to_hex());
            } else {
                delivered_to.push(peer_id.to_hex());
            }
        } else {
            queued_for.push(peer_id.to_hex());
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
    // The wait comes before the event is read for the change: what is written
    // back below must not be a copy that aged during it.
    if let Ok(Some(event)) = state.storage.get_calendar_event(&event_id).await {
        if event.organizer == auth.node_id {
            let attendees: Vec<NodeId> = konsensus_core::wire_json::from_str::<Vec<String>>(&event.attendees_json)
                .unwrap_or_default()
                .iter()
                .filter_map(|a| NodeId::from_hex(a).ok())
                .collect();
            crate::session_setup::wait_for_all(&state, &attendees, crate::session_setup::SEND_WAIT).await;
        }
    }
    let existing = state
        .storage
        .get_calendar_event(&event_id)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("event {event_id} not found")))?;

    if existing.organizer != auth.node_id {
        return Err(ApiError::Unauthorized("only the organizer can update an event".into()));
    }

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

    let peer_ids: Vec<NodeId> = attendees
        .iter()
        .filter_map(|a| NodeId::from_hex(a).ok())
        .collect();
    let peer_ids = once_each(peer_ids);
    check_fanout_total(&state, &peer_ids, KIND_CALENDAR_UPDATE, req.max_total_msat).await?;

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
    let mut max_routing_fee_msat: u64 = 0;
    let result = async {
    let mut delivered_to = Vec::new();
    let mut queued_for = Vec::new();
    let mut failed_for = Vec::new();
    let mut failures: Vec<AttendeeFailure> = Vec::new();
    let mut total_msat: u64 = 0;
    let mut cap_left = req.max_total_msat;
    let mut last_message_id: Option<String> = None;

    for peer_id in &peer_ids {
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

        // The attendee's price, asked before the ratchet advances. Any
        // pricing failure (no answer, offline, no tip) fails only this
        // attendee, unpaid: earlier attendees may already be paid, so the
        // request must still return their receipts rather than an error a
        // retry would pay again.
        //
        // No session here fails the attendee now, unpaid. It is never priced
        // at 0 and left to the encrypt below: a session made in between
        // would then carry an unpaid envelope the recipient refuses, while
        // the response listed it as sent.
        //
        // A price above what is left of the cap fails the attendee the same way.
        let price_msat = match attendee_price_within(&state, peer_id, KIND_CALENDAR_UPDATE, cap_left).await {
            Ok(price) => price,
            Err(failure) => {
                tracing::warn!(peer = %peer_id, reason = %failure.reason, "attendee not priced, skipping");
                failed_for.push(peer_id.to_hex());
                failures.push(failure);
                continue;
            }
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

        let paid = create_payment_proof_reporting_settled(&state, price_msat, peer_id, recipient_cap(cap_left)).await;
        let fee_ceiling = match &paid {
            Ok((_, fee, _)) => *fee,
            Err((ApiError::RoutingFee { max_routing_fee_msat, .. }, _)) => *max_routing_fee_msat,
            Err(_) => 0,
        };
        max_routing_fee_msat = max_routing_fee_msat.saturating_add(fee_ceiling);
        // A payment error fails this attendee alone, with what moved: earlier
        // attendees are paid, and an error here would make a retry pay them
        // again.
        let ((payment_hash, preimage, amount_msat), _, settled_msat) = match paid {
            Ok(paid) => paid,
            Err((error, moved)) => {
                tracing::warn!(peer = %peer_id, %error, "attendee not paid, skipping");
                let failure = AttendeeFailure::from_payment_error(peer_id, price_msat, moved, &error);
                if failure.payment != "refused" {
                    let maybe_moved = failure.amount_msat.saturating_add(failure.settled_admission_msat);
                    cap_left = cap_left.map(|left| left.saturating_sub(maybe_moved.saturating_add(fee_ceiling)));
                }
                total_msat = total_msat.saturating_add(failure.settled_total_msat());
                failed_for.push(peer_id.to_hex());
                failures.push(failure);
                continue;
            }
        };
        cap_left = cap_left.map(|left| left.saturating_sub(settled_msat.saturating_add(fee_ceiling)));
        let proof = konsensus_core::PaymentProof::new(payment_hash, preimage, amount_msat);

        let sender = *state.identity.node_id();
        let recipient = Recipient::Node(*peer_id);
        let mut envelope = konsensus_core::UkmEnvelopeBuilder::new(
            KIND_CALENDAR_UPDATE,
            sender,
            recipient,
            ciphertext,
            proof,
        )
        .build();
        let sig = state.identity.sign(&envelope.signable_bytes());
        envelope.signature = konsensus_core::Signature::from_ed25519(&sig);

        // Paid from here on: a failure is this attendee's, settled.
        if let Err(e) = state.storage.store_message(&envelope).await {
            tracing::warn!(peer = %peer_id, error = %e, "paid calendar envelope not stored");
            total_msat = total_msat.saturating_add(settled_msat);
            failed_for.push(peer_id.to_hex());
            failures.push(AttendeeFailure::settled(peer_id, settled_msat, format!("payment settled but the envelope was not stored: {e}")));
            continue;
        }

        let msg_id_hex = envelope.id.to_hex();

        if let Err(e) = state.storage.prepare_delivery(&envelope.id, peer_id).await {
            tracing::warn!(peer = %peer_id, error = %e, "paid calendar envelope not prepared for delivery");
            total_msat = total_msat.saturating_add(settled_msat);
            failed_for.push(peer_id.to_hex());
            failures.push(AttendeeFailure::settled(peer_id, settled_msat, format!(
                "payment settled; saved envelope {msg_id_hex} requires delivery reconciliation: {e}"
            )));
            continue;
        }
        if state.transport.is_connected(peer_id).await {
            if let Err(e) = state.transport.send(peer_id, &envelope).await {
                tracing::warn!(peer = %peer_id, error = %e, "update delivery failed, queuing");
                queued_for.push(peer_id.to_hex());
            } else {
                delivered_to.push(peer_id.to_hex());
            }
        } else {
            queued_for.push(peer_id.to_hex());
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
    }))
    }.await;
    result.map_err(|error: ApiError| error.with_routing_fee(max_routing_fee_msat))
}

/// `DELETE /api/v1/calendar/events/:id` — delete a local event record.
async fn delete_event(
    auth: ScopedAuth<Admin>,
    State(state): State<Arc<AppState>>,
    Path(event_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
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

    crate::session_setup::wait(&state, &organizer_id, crate::session_setup::SEND_WAIT).await?;
    // The organizer's price, asked before the ratchet advances.
    let price_msat = super::messages::session_peer_price(&state, &organizer_id, KIND_RSVP).await?;
    caps::check_owner_payment(&state, price_msat, None, req.max_total_msat)?;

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
        create_payment_proof_with_fee_report(
            &state,
            price_msat,
            &organizer_id,
            recipient_cap(req.max_total_msat),
        )
        .await?;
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
        .route("/api/v1/calendar/events/:id/rsvp", post(create_rsvp))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #742 thread: a re-admission that blocked the event is reported as the
    /// admission's outcome, never as an unresolved message at the event price.
    /// Only an admission confirmed paid earlier is told a retry is safe.
    #[test]
    fn a_blocked_event_is_never_an_unresolved_message_at_its_price() {
        const EVENT_MSAT: u64 = 3000;
        let (_, theirs) = konsensus_core::NodeIdentity::generate().unwrap();
        let peer = *theirs.node_id();
        let unresolved = || ApiError::PaymentUnresolved("re-delivery failed".into()).with_routing_fee(10);
        let cases = [
            ("paid earlier", FailedPaymentMoved { unresolved_admission_msat: Some(0), admission_paid_earlier: true, ..Default::default() }, 0, true),
            ("cached proof expired", FailedPaymentMoved { unresolved_admission_msat: Some(0), admission_paid_earlier: false, ..Default::default() }, 0, false),
            ("admission in flight", FailedPaymentMoved { unresolved_admission_msat: Some(7000), admission_paid_earlier: false, ..Default::default() }, 7000, false),
        ];
        for (name, moved, amount, retry_safe) in cases {
            let failure = AttendeeFailure::from_payment_error(&peer, EVENT_MSAT, moved, &unresolved());
            assert_eq!(failure.unresolved, Some("admission"), "{name}: the event was never sent, so no message is unresolved: {}", failure.reason);
            assert_ne!(failure.amount_msat, EVENT_MSAT, "{name}: never the event price, which was never paid");
            assert_eq!(failure.amount_msat, amount, "{name}");
            assert_eq!(failure.payment, "unknown", "{name}");
            if retry_safe {
                assert!(!failure.reason.contains("do not retry"), "{name}: a paid admission's lost proof must not strand the event: {}", failure.reason);
                assert!(failure.reason.contains("without paying the admission again"), "{name}: {}", failure.reason);
            } else {
                assert!(failure.reason.contains("do not retry"), "{name}: an unconfirmed admission must keep do not retry: {}", failure.reason);
                assert!(!failure.reason.contains("without paying the admission again"), "{name}: an unconfirmed admission is never told the admission is not paid again: {}", failure.reason);
            }
        }
        // Control: a re-admission that did not block leaves the message's own outcome.
        let message = AttendeeFailure::from_payment_error(&peer, EVENT_MSAT, FailedPaymentMoved::default(), &unresolved());
        assert_eq!((message.unresolved, message.amount_msat), (Some("message"), EVENT_MSAT));
    }

    /// No session at the price step: the attendee fails, refused with
    /// nothing paid, and is never let through to be priced at 0. Once a
    /// session exists it is let through to pricing.
    #[tokio::test]
    async fn an_attendee_without_a_session_fails_before_pricing() {
        let (_, ours) = konsensus_core::NodeIdentity::generate().unwrap();
        let (_, theirs) = konsensus_core::NodeIdentity::generate().unwrap();
        let peer = *theirs.node_id();
        let sessions = konsensus_crypto::SessionManager::new(Arc::new(ours));
        let failure = require_session(&sessions, &peer).await.unwrap_err();
        assert_eq!(failure.payment, "refused");
        assert_eq!(failure.amount_msat, 0);
        assert_eq!(failure.settled_admission_msat, 0);
        assert_eq!(failure.recipient, peer.to_hex());
        assert!(failure.reason.starts_with("not encrypted: "), "{}", failure.reason);
        let target = konsensus_crypto::SessionManager::new(Arc::new(theirs));
        sessions.initiate_session(&peer, &target.prekey_bundle().await).await.unwrap();
        assert!(require_session(&sessions, &peer).await.is_ok(), "a held session goes on to pricing");
    }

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
