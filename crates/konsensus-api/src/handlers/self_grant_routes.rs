//! Owner-present self grants for the box's own app (local API only).
//!
//! A paired token can read eligibility and ask; only a signature by the
//! pairing's single enrolled owner device key over the node's message writes a
//! grant. These routes are not mounted on the remote (Noise) listener.
use super::device_routes::{binding, service};
use crate::{
    auth::scoped::{Read, ScopedAuth},
    error::ApiError,
    pairing::self_grant::{SelfGrantRefusal, SelfGrantTerms},
    state::AppState,
};
use axum::{
    extract::{Path, State},
    http::header::CACHE_CONTROL,
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

pub(super) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/pair/self-grant", get(status))
        .route("/api/v1/pair/self-grant-request", post(request))
        .route("/api/v1/pair/self-grant/:op_id", get(view))
        .route("/api/v1/pair/self-grant/:op_id/approve", post(approve))
}

fn refusal(e: SelfGrantRefusal) -> ApiError {
    let code = e.code();
    let message = e.to_string();
    let error = match e {
        SelfGrantRefusal::Invalid => ApiError::BadRequest(message),
        SelfGrantRefusal::Expired => ApiError::Conflict(message),
        SelfGrantRefusal::OverCeiling | SelfGrantRefusal::Live => ApiError::Conflict(message),
        SelfGrantRefusal::Pairing(crate::pairing::PairingError::TooManyPending) => {
            ApiError::TooManyRequests(message)
        }
        SelfGrantRefusal::Pairing(crate::pairing::PairingError::Io(_)) => {
            ApiError::Internal(message)
        }
        _ => ApiError::Forbidden(message),
    };
    error.with_reason(code)
}

async fn status(
    auth: ScopedAuth<Read>,
    State(state): State<Arc<AppState>>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let binding = binding(&auth)?;
    let status = service(&state)?
        .self_grant_status(&binding.client_id, binding.epoch)
        .map_err(refusal)?;
    Ok(([(CACHE_CONTROL, "no-store")], Json(status)))
}

async fn request(
    auth: ScopedAuth<Read>,
    State(state): State<Arc<AppState>>,
    Json(body): Json<SelfGrantTerms>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let binding = binding(&auth)?;
    let view = service(&state)?
        .request_self_grant(&binding.client_id, binding.epoch, body)
        .map_err(refusal)?;
    Ok(([(CACHE_CONTROL, "no-store")], Json(view)))
}

async fn view(
    auth: ScopedAuth<Read>,
    State(state): State<Arc<AppState>>,
    Path(op): Path<String>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let binding = binding(&auth)?;
    let view = service(&state)?
        .self_grant_view(&binding.client_id, binding.epoch, &op)
        .map_err(refusal)?;
    Ok(([(CACHE_CONTROL, "no-store")], Json(view)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    approver_key_id: String,
    signature: String,
}

async fn approve(
    auth: ScopedAuth<Read>,
    State(state): State<Arc<AppState>>,
    Path(op): Path<String>,
    Json(body): Json<Approval>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    // Never log the submitted signature; terms are public and bounded.
    let mut reason = "approval_forbidden";
    let result = (|| {
        let binding = binding(&auth)?;
        service(&state)?
            .approve_self_grant(
                &binding.client_id,
                binding.epoch,
                &op,
                &body.approver_key_id,
                &body.signature,
            )
            .map_err(|e| {
                reason = e.code();
                refusal(e)
            })
    })();
    let client = auth
        .pairing
        .as_ref()
        .map_or("unpaired", |b| b.client_id.as_str());
    let details = match &result {
        Ok(view) => json!({
            "op_id": view.operation.op_id,
            "key_id": view.operation.key_id,
            "budget_msat": view.operation.budget_msat,
            "per_call_max_msat": view.operation.per_call_max_msat,
            "window_secs": view.operation.window_secs,
        }),
        Err(_) => json!({
            "op_id": op.chars().take(64).collect::<String>(),
            "key_id": body.approver_key_id.chars().take(64).collect::<String>(),
            "reason": reason,
        }),
    };
    state.audit_log.record(
        if result.is_ok() {
            "pair.self_granted"
        } else {
            "pair.self_grant_refused"
        },
        client,
        Some(details),
    );
    if let Ok(view) = &result {
        tracing::info!(
            op_id = %view.operation.op_id,
            budget_msat = view.operation.budget_msat,
            per_call_max_msat = view.operation.per_call_max_msat,
            window_secs = view.operation.window_secs,
            "owner approved a daily amount on this box's own app"
        );
    }
    Ok(([(CACHE_CONTROL, "no-store")], Json(result?)))
}
