//! Message endpoints — send, receive, query, and compose messages.
//!
//! The `compose` endpoint is the key integration point: the frontend sends
//! plaintext + recipient, and the node handles E2EE encryption, Lightning
//! payment, envelope construction, signing, and delivery. This keeps
//! crypto and payment logic out of the frontend (Principle 4: plaintext
//! only exists in the user's own node RAM).
//!
//! ## Submodules
//!
//! - [`send`] — `POST /api/v1/messages` (pre-encrypted message send)
//! - [`compose`] — `POST /api/v1/messages/compose` (node-side E2EE + payment)
//! - [`query`] — `GET /api/v1/messages`, `GET /api/v1/messages/:id`
//! - [`receive`] — incoming message processing types and helpers

use std::sync::Arc;

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};

use crate::metered::MeteredSpend;
use crate::error::ApiError;
use crate::state::AppState;

pub(crate) mod caps;
mod admission_journal;
mod compose;
pub(crate) mod operations;
pub use operations::reconcile_operations;
mod query;
mod receive;
mod resync;
mod send;

pub use compose::{create_payment_proof, ComposeRequest, ComposeResponse, REASON_PEER_PRICE_UNKNOWN};
pub(crate) use compose::{AdmissionLedger, CachedQuote};
pub(crate) use compose::{
    create_metered_payment_proof, create_payment_proof_reporting_settled, create_payment_proof_with_fee_report, FailedPaymentMoved, session_peer_price, FirstContactCharge,
    Readmission, SettlementPoll, SettlementUpdates,
};
pub use query::{ListMessagesQuery, MessageResponse, RoomCopy};
pub use send::{SendMessageRequest, SendMessageResponse};

/// A session refusal of a send that keeps no operation (a file, an RSVP). It
/// speaks for this send only: where the contact's admission record holds an
/// earlier payment, or cannot be read, it says so instead of leaving "nothing
/// was paid" to stand for the contact.
pub(crate) fn keep_earlier_admission(state: &AppState, peer: &konsensus_core::NodeId, error: ApiError) -> ApiError {
    let Some(reason) = error.session_refusal() else { return error };
    let ApiError::NotDispatched(text) = error.payment_state() else { return error };
    let note = match admission_journal::load(state, peer) {
        Ok(Some(attempt)) if attempt.dispatch_started =>
            "an earlier admission payment to this contact is on record and is not affected",
        Ok(_) => return error,
        Err(_) => "whether admission to this contact was paid earlier is not known: its record cannot be read",
    };
    ApiError::NotDispatched(format!("{text}. This send paid nothing; {note}")).with_reason(reason)
}

// Membrane (N2), outbound side: a paid send this node refused before any
// payment left (price above the confirmed cap, budget grant exhausted) is a
// decision at the other node's door, recorded for the owner's own client.
// Observed here, around the handlers, so the send paths stay untouched.

async fn compose_observed(
    auth: crate::metered::ComposeSpend,
    State(state): State<Arc<AppState>>,
    Json(req): Json<ComposeRequest>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    // Only this route accepts the minute-block-only authority; every other
    // request without `spend` gets the extractor's refusal unchanged.
    let auth = match auth.for_request(&state, &req) {
        Ok(auth) => auth,
        Err(refusal) => return *refusal,
    };
    let (recipient, kind, cap) = (
        crate::membrane::parse_recipient(&req.recipient, req.is_room),
        req.kind,
        req.max_total_msat,
    );
    let out = compose::compose_message(auth, State(Arc::clone(&state)), Json(req)).await;
    if let Err(e) = &out {
        state
            .audit_log
            .membrane()
            .outbound_refused(e, recipient.as_ref(), Some(kind), cap);
    }
    out.into_response()
}

async fn compose_with_policy_observed(
    auth: MeteredSpend,
    state: Arc<AppState>,
    req: ComposeRequest,
    policy: compose::ComposePolicy,
) -> Result<Json<ComposeResponse>, ApiError> {
    let (recipient, kind, cap) = (
        crate::membrane::parse_recipient(&req.recipient, req.is_room),
        req.kind,
        req.max_total_msat,
    );
    let out = compose::compose_message_with_policy(auth, Arc::clone(&state), req, policy).await;
    if let Err(e) = &out {
        state
            .audit_log
            .membrane()
            .outbound_refused(e, recipient.as_ref(), Some(kind), cap);
    }
    out
}

/// Compose for another handler (browse), with the route's spend authority,
/// caps and membrane observation.
pub(crate) async fn compose_for(
    auth: MeteredSpend,
    state: Arc<AppState>,
    req: ComposeRequest,
) -> Result<Json<ComposeResponse>, ApiError> {
    compose_with_policy_observed(
        auth,
        state,
        req,
        compose::ComposePolicy {
            allow_initial_admission: false,
            allow_readmission: false,
        },
    )
    .await
}

async fn send_observed(
    auth: MeteredSpend,
    State(state): State<Arc<AppState>>,
    Json(req): Json<SendMessageRequest>,
) -> Result<Json<SendMessageResponse>, ApiError> {
    let (recipient, kind, cap) = (
        crate::membrane::parse_recipient(&req.recipient, req.is_room),
        req.kind,
        req.max_total_msat,
    );
    let out = send::send_message(auth, State(Arc::clone(&state)), Json(req)).await;
    if let Err(e) = &out {
        state
            .audit_log
            .membrane()
            .outbound_refused(e, recipient.as_ref(), Some(kind), cap);
    }
    out
}

/// Registers message routes for sending, composing, listing, reading, and deleting messages.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/messages", post(send_observed).get(query::list_messages))
        .route("/api/v1/messages/search", get(query::search_messages))
        .route("/api/v1/messages/compose", post(compose_observed))
        .route("/api/v1/messages/operations/:id", get(operations::get_operation))
        .route("/api/v1/messages/operations/:id/abandon", post(operations::abandon_operation))
        .route("/api/v1/messages/resync", post(resync::resync_messages))
        .route("/api/v1/messages/first-contact/quote", post(compose::first_contact_quote))
        .route(
            "/api/v1/messages/:id",
            get(query::get_message).delete(query::delete_message),
        )
        .route(
            "/api/v1/messages/:id/plaintext",
            get(query::get_message_plaintext),
        )
}
