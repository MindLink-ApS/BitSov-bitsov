//! Proposal-only paired requests, owner approval over the approver's tunnel,
//! and, on a `--local-owner-device` start, self approval on the local API.
use super::{
    device_routes::{binding, map_err, service},
    owner_device_routes::tunnel,
};
use crate::{
    auth::scoped::{Read, ScopedAuth},
    error::ApiError,
    pairing::approval::{ApprovalError, ApprovalRequest, ApprovalView, APPROVAL_USED},
    rate_limit::AuthenticatedNoise,
    state::AppState,
};
use axum::{
    extract::{Path, Query, State},
    http::header::CACHE_CONTROL,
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
    let svc = service(&state)?;
    let view = if body.is_invite() {
        let terms = super::invites::signed_terms(&state, &body).await?;
        svc.request_invite_approval(&binding.client_id, binding.epoch, body, terms)
    } else {
        svc.request_owner_approval(&binding.client_id, binding.epoch, body)
    }
    .map_err(map_err)?;
    Ok(([(CACHE_CONTROL, "no-store")], Json(view)))
}
pub(crate) async fn status(
    auth: ScopedAuth<Read>,
    State(state): State<Arc<AppState>>,
    Path(op): Path<String>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let binding = binding(&auth)?;
    let view = service(&state)?
        .owner_approval_status(&binding.client_id, binding.epoch, &op)
        .map_err(map_err)?;
    Ok(([(CACHE_CONTROL, "no-store")], Json(view)))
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
    answer(&auth, &state, &op, &body, result)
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
    let response = answer(&auth, &state, &op, &body, result)?;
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

/// Audit the outcome, then answer it. Never log submitted signatures.
fn answer(
    auth: &ScopedAuth<Read>,
    state: &AppState,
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
    Ok(([(CACHE_CONTROL, "no-store")], Json(result?)).into_response())
}
