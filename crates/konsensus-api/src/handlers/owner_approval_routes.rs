//! Proposal-only paired requests, owner approval over the approver's tunnel,
//! and, on a `--local-owner-device` start, self approval on the local API.
use super::{
    device_routes::{binding, map_err, service},
    owner_device_routes::tunnel,
};
use crate::{
    auth::scoped::{Read, ScopedAuth},
    error::ApiError,
    handlers::payments::{approved, once},
    pairing::approval::{ApprovalError, ApprovalRequest, ApprovalView, APPROVAL_USED},
    pairing::approved_payment::{ApprovedPayment, PaymentState, UNRESOLVED},
    pairing::{PairingError, PairingService},
    rate_limit::AuthenticatedNoise,
    state::AppState,
};
use axum::{
    extract::{Path, Query, State},
    http::{header::CACHE_CONTROL, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

pub(super) fn request_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/pair/approval-request", post(request))
        .route("/api/v1/pair/approval/:op_id", get(status))
        .route("/api/v1/pair/approval/:op_id/approve", post(approve_local))
}
pub(crate) async fn request(
    auth: ScopedAuth<Read>,
    _not_agent: crate::auth::NotAgent,
    State(state): State<Arc<AppState>>,
    Json(body): Json<ApprovalRequest>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let binding = binding(&auth)?;
    let service = service(&state)?;
    let view = if body.is_payment() {
        service.may_ask_for_payment(&binding.client_id, binding.epoch).map_err(map_err)?;
        crate::error::require_money_ready(&state).await?;
        // An earlier payment may be over by now.
        approved::settle_before_asking(&state).await;
        let (body, terms) = approved::read_invoice(&state, service, body).await?;
        let asked = service.request_payment_approval(&binding.client_id, binding.epoch, body, terms);
        if matches!(asked, Err(PairingError::PaymentRefused(UNRESOLVED))) {
            return Ok(held_back(&state, service, &binding.client_id).await);
        }
        asked
    } else if body.is_invite() {
        let terms = super::invites::signed_terms(&state, &body).await?;
        service.request_invite_approval(&binding.client_id, binding.epoch, body, terms)
    } else {
        service.request_owner_approval(&binding.client_id, binding.epoch, body)
    }
    .map_err(map_err)?;
    Ok(([(CACHE_CONTROL, "no-store")], Json(view)).into_response())
}
/// Refused because an earlier payment is open: which one, if it is the
/// caller's own, and about when it can end as unknown.
async fn held_back(state: &AppState, service: &PairingService, client_id: &str) -> Response {
    let open = service.open_payment();
    let unknown_from = match &open {
        Some(payment) => approved::unknown_from(state, payment).await,
        None => None,
    };
    let own = open.as_ref().filter(|p| p.client_id() == client_id);
    let body = json!({
        "error": PairingError::PaymentRefused(UNRESOLVED).to_string(),
        "code": 409,
        "reason": UNRESOLVED,
        "open_op_id": own.map(|p| p.op_id()),
        "unknown_from": unknown_from,
    });
    (StatusCode::CONFLICT, [(CACHE_CONTROL, "no-store")], Json(body)).into_response()
}
pub(crate) async fn status(
    auth: ScopedAuth<Read>,
    State(state): State<Arc<AppState>>,
    Path(op): Path<String>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let binding = binding(&auth)?;
    // A payment that was approved outlives its operation, also a restart.
    approved::settle(&state, &op).await;
    if let Some(payment) = own_payment(service(&state)?, &op, &binding.client_id) {
        let (_, result) = approved::result(&state, &payment).await;
        return Ok(paid_answer(StatusCode::OK, &payment.view(), result));
    }
    let view = service(&state)?
        .owner_approval_status(&binding.client_id, binding.epoch, &op)
        .map_err(map_err)?;
    Ok(([(CACHE_CONTROL, "no-store")], Json(view)).into_response())
}
/// An approved payment, for the pairing that asked for it and the one that
/// approved it. For anyone else it does not exist.
fn own_payment(service: &PairingService, op: &str, client_id: &str) -> Option<ApprovedPayment> {
    service
        .approved_payment(op)
        .filter(|p| p.client_id() == client_id || p.approver_client_id() == client_id)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerQuery {
    approver_key_id: String,
}
pub(crate) async fn pending(
    auth: ScopedAuth<Read>,
    State(state): State<Arc<AppState>>,
    noise: Option<Extension<AuthenticatedNoise>>,
    Query(query): Query<OwnerQuery>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let binding = tunnel(&auth, &state, noise)?;
    let views = service(&state)?
        .owner_pending_approvals(&binding.client_id, binding.epoch, &query.approver_key_id)
        .map_err(map_err)?;
    Ok((
        [(CACHE_CONTROL, "no-store")],
        Json(json!({"pending":views})),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approval {
    approver_key_id: String,
    signature: String,
}
pub(crate) async fn approve(
    auth: ScopedAuth<Read>,
    _not_agent: crate::auth::NotAgent,
    State(state): State<Arc<AppState>>,
    Path(op): Path<String>,
    noise: Option<Extension<AuthenticatedNoise>>,
    Json(body): Json<Approval>,
) -> Result<Response, ApiError> {
    if tunnel(&auth, &state, noise.clone()).is_ok() {
        if let Some(answer) = already_paid(&auth, &state, &op).await? {
            return Ok(answer);
        }
    }
    ready_to_pay(&state, &op).await?;
    // Include transport failures in refusal audits.
    let result = (|| {
        let binding = tunnel(&auth, &state, noise)?;
        service(&state)?
            .approve_owner_request(
                &binding.client_id,
                binding.epoch,
                &op,
                &body.approver_key_id,
                &body.signature,
            )
            .map_err(approval_error)
    })();
    answer(&auth, &state, &op, &body, result).await
}

/// The same approval on the box's local API, for an app on the same machine
/// as its box. Local reach and a paired token authorize nothing: the enrolled
/// owner key must have signed this exact operation, and only an operation the
/// node marked `self_approval` for that key is taken here (see
/// `PairingService::approve_own_request_locally`). An invite operation is
/// carried out here, once, right after its signature used it up, and the
/// answer adds what the owner's own invite route returns as `result`.
pub(crate) async fn approve_local(
    auth: ScopedAuth<Read>,
    _not_agent: crate::auth::NotAgent,
    State(state): State<Arc<AppState>>,
    Path(op): Path<String>,
    Json(body): Json<Approval>,
) -> Result<Response, ApiError> {
    if let Some(answer) = already_paid(&auth, &state, &op).await? {
        return Ok(answer);
    }
    ready_to_pay(&state, &op).await?;
    let result = (|| {
        let binding = binding(&auth)?;
        service(&state)?
            .approve_own_request_locally(
                &binding.client_id,
                binding.epoch,
                &op,
                &body.approver_key_id,
                &body.signature,
            )
            .map_err(approval_error)
    })();
    let approved = result.as_ref().ok().cloned();
    let response = answer(&auth, &state, &op, &body, result).await?;
    match approved {
        Some(view) if view.operation.request.is_invite() => {
            let done = super::invites::carry_out(&state, &auth.node_id, &view.operation.request)
                .await
                .map_err(|e| e.with_reason(APPROVAL_USED))?;
            let mut body = serde_json::to_value(view)
                .map_err(|e| ApiError::Internal(format!("approval encoding failed: {e}")))?;
            body["result"] = done;
            Ok(([(CACHE_CONTROL, "no-store")], Json(body)).into_response())
        }
        _ => Ok(response),
    }
}

fn approval_error(e: ApprovalError) -> ApiError {
    match e {
        ApprovalError::Pairing(e) => map_err(e),
        ApprovalError::Budget(e) => ApiError::BudgetExceeded(e),
    }
}

/// A wallet that cannot pay now must not use up a signature, nor must an
/// invoice that was paid by another way since it was asked for.
async fn ready_to_pay(state: &Arc<AppState>, op: &str) -> Result<(), ApiError> {
    if service(state)?.approval_kind_for_audit(op) == Some("pay_invoice") {
        crate::error::require_money_ready(state).await?;
        if let Some(hash) = service(state)?.approval_payment_hash(op) {
            once::check(state, &hash, once::Payer::Approved(None)).await?;
        }
    }
    Ok(())
}

/// The operation with what became of its payment. Only ever for the pairing
/// that asked for the payment and the one that approved it: it is their own
/// payment, so it needs no `wallet_read`.
fn paid_answer(
    status: StatusCode,
    view: &ApprovalView,
    result: serde_json::Value,
) -> Response {
    let mut body = json!(view);
    body["result"] = result;
    (status, [(CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

/// An approval of a payment that is approved already pays nothing: it answers
/// what became of the payment. Only for the pairing that asked for it and the
/// one that approved it.
async fn already_paid(
    auth: &ScopedAuth<Read>,
    state: &Arc<AppState>,
    op: &str,
) -> Result<Option<Response>, ApiError> {
    let binding = binding(auth)?;
    approved::settle(state, op).await;
    let Some(payment) = own_payment(service(state)?, op, &binding.client_id) else {
        return Ok(None);
    };
    if payment.outcome == PaymentState::Failed {
        return Err(payment_failed());
    }
    let (status, result) = approved::result(state, &payment).await;
    Ok(Some(paid_answer(status, &payment.view(), result)))
}

fn payment_failed() -> ApiError {
    ApiError::Conflict("the payment failed and nothing was paid; this approval is used up, ask for a new one".into())
        .with_reason(APPROVAL_USED)
}

/// Audit the outcome, then answer it. Never log submitted signatures. An
/// approved payment is made here, before the answer.
async fn answer(
    auth: &ScopedAuth<Read>,
    state: &Arc<AppState>,
    op: &str,
    body: &Approval,
    result: Result<ApprovalView, ApiError>,
) -> Result<Response, ApiError> {
    let client = auth
        .pairing
        .as_ref()
        .map_or("unpaired", |b| b.client_id.as_str());
    let kind = service(state)?.approval_kind_for_audit(op);
    // Bound untrusted audit strings even on malformed key/op identifiers.
    state.audit_log.record(if result.is_ok(){"pair.owner_approved"}else{"pair.owner_approval_refused"},client,Some(json!({"key_id":body.approver_key_id.chars().take(64).collect::<String>(),"op_id":op.chars().take(64).collect::<String>(),"kind":kind})));
    let view = result?;
    if view.operation.request.is_payment() {
        let paid = approved::pay(state, &view).await;
        super::payments::audit_paired_payment(state, auth.pairing.as_ref(), "pay_approved", &paid);
        return match paid {
            Ok((status, Json(result))) => Ok(paid_answer(status, &view, result)),
            // Failed for certain, or unknown: the record says which.
            Err(error) => match already_paid(auth, state, op).await? {
                Some(answer) => Ok(answer),
                None => Err(error.with_reason(APPROVAL_USED)),
            },
        };
    }
    Ok(([(CACHE_CONTROL, "no-store")], Json(view)).into_response())
}
