//! Owner-scoped view of durable open calls, and the renewal of an outgoing
//! call's hold. See docs/v2/API_CALLS.md.
use std::sync::Arc;

use axum::{
    extract::{rejection::QueryRejection, Query, State},
    routing::{get, post},
    Json, Router,
};
use konsensus_core::{payloads::call::Side, NodeId};
use serde::{Deserialize, Serialize};

use crate::{
    auth::scoped::{MessagesRead, ScopedAuth},
    error::ApiError,
    AppState,
};

#[derive(Deserialize)]
struct CallsQuery {
    peer: String,
}

#[derive(Serialize)]
struct OpenCall {
    id: String,
    state: &'static str,
    direction: &'static str,
    unresolved_paid_admission: bool,
    created: Option<i64>,
    op_id: Option<String>,
    paid_until_ms: Option<u64>,
    next_block_seq: u32,
    next_block_due_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reservation: Option<crate::spend_budget::CallSpendStatus>,
}

async fn open_calls(
    auth: ScopedAuth<MessagesRead>,
    State(state): State<Arc<AppState>>,
    query: Result<Query<CallsQuery>, QueryRejection>,
) -> Result<Json<Vec<OpenCall>>, ApiError> {
    if auth.node_id != state.identity.node_id().to_hex() {
        return Err(ApiError::Forbidden("owner read required".into()));
    }
    let invalid_peer = || ApiError::BadRequest("invalid peer id".into());
    let Query(query) = query.map_err(|_| invalid_peer())?;
    let peer = NodeId::from_hex(&query.peer).map_err(|_| invalid_peer())?;
    let now = u64::try_from(chrono::Utc::now().timestamp_millis())
        .map_err(|_| ApiError::Internal("call time unavailable".into()))?;
    let storage_error = |error: konsensus_storage::StorageError| {
        tracing::warn!(%error, "open calls: storage read failed");
        ApiError::Internal("call state unavailable".into())
    };
    let entries = state
        .storage
        .call_open_by_peer(&peer, now)
        .await
        .map_err(storage_error)?;
    let mut calls = Vec::with_capacity(entries.len());
    for (id, entry) in entries {
        let mut created = None;
        if let Some(pending) = &entry.pending {
            // Only an exactly bound offer operation supplies creation metadata.
            // An answer/hangup's timestamp must not become a call creation time.
            if pending.kind == konsensus_core::kind::KIND_CALL_INVITE {
                if let Some(op) = state
                    .storage
                    .get_outbox_operation(&pending.operation_id)
                    .await
                    .map_err(storage_error)?
                {
                    if op.recipient == peer.to_hex()
                        && op.kind == i64::from(pending.kind)
                        && op.request_hash == pending.request_hash
                    {
                        created = Some(op.created_at);
                    }
                }
            }
        }
        // Age a copy only: pending payment evidence must never be discarded by GET.
        if let Some(entry) = entry.at(now) {
            calls.push(OpenCall {
                reservation: state.pairing.as_ref().and_then(|s| s.call_spend_status(&peer.to_hex(), &id)),
                id: id.clone(),
                state: entry.phase.as_str(),
                direction: match entry.side {
                    Side::Caller => "outgoing",
                    Side::Callee => "incoming",
                },
                unresolved_paid_admission: entry.pending.is_some(),
                created,
                paid_until_ms: entry.paid_until_ms,
                next_block_seq: entry.next_block_seq,
                next_block_due_ms: if entry.side == Side::Caller && entry.next_block_seq >= u32::from(crate::calls::call_max_minutes(&state, &peer, &id)) {
                    None
                } else { entry.next_block_due_ms() },
                op_id: entry.pending.map(|p| p.operation_id),
            });
        }
    }
    Ok(Json(calls))
}

/// `POST /api/v1/calls/renew`: reserve `add_minutes` more minutes for an
/// open outgoing call whose hold covers `from_minutes`, at that hold's pinned
/// per-minute ceiling, with the renewed total at most `max_hold_msat`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenewCallRequest {
    peer: String,
    call_id: String,
    from_minutes: u16,
    add_minutes: u16,
    max_hold_msat: u64,
}

async fn renew_call(
    auth: crate::metered::MeteredSpend,
    State(state): State<Arc<AppState>>,
    Json(req): Json<RenewCallRequest>,
) -> Result<Json<crate::spend_budget::CallSpendStatus>, ApiError> {
    let peer = NodeId::from_hex(&req.peer).map_err(|_| ApiError::BadRequest("invalid peer id".into()))?;
    if req.call_id.len() != 32 || !req.call_id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(ApiError::BadRequest("invalid call id".into()));
    }
    let total = req.from_minutes.saturating_add(req.add_minutes);
    if !(1..=state.max_call_minutes).contains(&req.add_minutes) || req.from_minutes == 0
        || total > crate::spend_budget::CALL_MAX_MINUTES {
        return Err(ApiError::BadRequest(format!(
            "add_minutes must be 1 to {} and the renewed call at most {} minutes; nothing was reserved",
            state.max_call_minutes, crate::spend_budget::CALL_MAX_MINUTES)).with_reason("call_minutes_out_of_range"));
    }
    let status = crate::calls::renew_call_hold(&state, &peer, &req.call_id, total, |capacity| {
        auth.renew_call(&state, &peer.to_hex(), &req.call_id, req.from_minutes, req.add_minutes, req.max_hold_msat, capacity)
    }).await?;
    Ok(Json(status))
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/calls", get(open_calls))
        .route("/api/v1/calls/renew", post(renew_call))
}
