//! `POST /api/v1/messages/resync` — two-phase message history restoration.
//!
//! Two phases: discover (returns manifest of message_ids + estimated fees in
//! a time window at 50% `RESYNC_DISCOUNT`) and fulfill (broadcasts stored
//! messages via WebSocket so the frontend can restore conversation history).

use crate::auth::scoped::{ScopedAuth, Admin};
use std::sync::Arc;
use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use konsensus_core::types::{MessageId, NodeId};
use crate::audit::events;
use crate::error::ApiError;
use crate::state::AppState;
use crate::handlers::list_diagnostics::ListDiagnostics;

const MAX_FULFILL_IDS: usize = 500;
const MAX_DISCOVERY_LIMIT: u32 = 1000;

#[derive(Deserialize)]
#[serde(tag = "phase", rename_all = "lowercase")]
pub enum ResyncRequest {
    Discover { peer_id: String, from_ms: u64, to_ms: u64, before: Option<u64>, before_id: Option<String> },
    Fulfill  { peer_id: String, message_ids: Vec<String> },
}

#[derive(Serialize)]
pub struct ResyncEntry {
    pub id: String,
    pub kind: u16,
    pub timestamp: u64,
    pub estimated_fee_msat: u64,
    pub plaintext_available: bool,
}

#[derive(Serialize)]
pub struct ResyncDiscoverResponse {
    pub phase: &'static str,
    pub peer_id: String,
    pub messages: Vec<ResyncEntry>,
    pub total_count: usize,
    pub estimated_total_msat: u64,
    pub from_ms: u64,
    pub to_ms: u64,
}

#[derive(Serialize)]
pub struct ResyncFulfillResponse {
    pub phase: &'static str,
    pub resynced_count: usize,
    pub failed_count: usize,
    pub plaintext_count: usize,
    pub total_msat: u64,
}

pub(super) async fn resync_messages(
    _auth: ScopedAuth<Admin>,
    State(state): State<Arc<AppState>>,
    Json(req): Json<ResyncRequest>,
) -> Result<(ListDiagnostics, Json<serde_json::Value>), ApiError> {
    match req {
        ResyncRequest::Discover { peer_id, from_ms, to_ms, before, before_id } => {
            let (diagnostics, r) = discover(&state, peer_id, from_ms, to_ms, before, before_id).await?;
            Ok((diagnostics, Json(serde_json::to_value(r)
                .map_err(|e| ApiError::Internal(format!("serialization error: {e}")))?)))
        }
        ResyncRequest::Fulfill { peer_id, message_ids } => {
            let r = fulfill(&state, peer_id, message_ids).await?;
            Ok((ListDiagnostics::default(), Json(serde_json::to_value(r)
                .map_err(|e| ApiError::Internal(format!("serialization error: {e}")))?)))
        }
    }
}

async fn discover(
    state: &AppState,
    peer_id: String,
    from_ms: u64,
    to_ms: u64,
    before: Option<u64>,
    before_id: Option<String>,
) -> Result<(ListDiagnostics, ResyncDiscoverResponse), ApiError> {
    if from_ms > to_ms {
        return Err(ApiError::BadRequest("from_ms must be <= to_ms".into()));
    }
    NodeId::from_hex(&peer_id)
        .map_err(|e| ApiError::BadRequest(format!("invalid peer_id: {e}")))?;

    let mut cursor = crate::handlers::list_diagnostics::message_cursor(before, before_id.as_deref())?;
    let upper = to_ms.saturating_add(1);
    let upper = if cursor.is_some() { upper } else { before.map_or(upper, |b| b.min(upper)) };
    let my_node_hex = state.identity.node_id().to_hex();
    let query = konsensus_storage::MessageListQuery::Conversation { me: &my_node_hex, peer: &peer_id, is_room: false };
    // Proofs decrypt as readable rows and fill a raw page with no storage
    // continuation. Keep reading until a full visible discover page, end of
    // data, or MAX_LIST_SCAN — never return empty/short while chats remain.
    let budget = konsensus_storage::MAX_LIST_SCAN;
    let mut scanned = 0u32;
    let mut in_window = Vec::new();
    let mut diagnostics = ListDiagnostics::default();
    let mut last_scanned: Option<konsensus_storage::ListCursor<u64>> = None;
    let mut more = false;

    while in_window.len() < MAX_DISCOVERY_LIMIT as usize && scanned < budget {
        let remaining_visible = MAX_DISCOVERY_LIMIT.saturating_sub(in_window.len() as u32);
        let remaining_scan = budget.saturating_sub(scanned);
        let batch = remaining_visible.min(remaining_scan);
        if batch == 0 {
            break;
        }
        let page = state
            .storage
            .message_page_with_diagnostics(&query, batch, Some(upper), cursor.as_ref())
            .await
            .map_err(|e| ApiError::Storage(e.to_string()))?;
        diagnostics.unreadable_count = diagnostics.unreadable_count.saturating_add(page.unreadable_count);
        diagnostics.storage_key_mismatch |= page.storage_key_mismatch();
        let unread = u32::try_from(page.unreadable_count).unwrap_or(u32::MAX);
        scanned = scanned.saturating_add(unread);
        if let Some(cont) = page.continuation.clone() {
            diagnostics.continuation = Some(cont.clone());
            if let Ok(timestamp) = cont.timestamp.parse::<u64>() {
                last_scanned = Some(konsensus_storage::ListCursor { timestamp, id: cont.id.clone() });
            }
        }
        let fetched = page.items.len() as u32;
        let mut passed_window = false;
        for env in page.items {
            last_scanned = Some(konsensus_storage::ListCursor { timestamp: env.timestamp, id: env.id.to_hex() });
            scanned = scanned.saturating_add(1);
            if env.timestamp < from_ms {
                passed_window = true;
                break;
            }
            if env.is_admission_proof() {
                continue;
            }
            in_window.push(env);
            if in_window.len() == MAX_DISCOVERY_LIMIT as usize {
                break;
            }
        }
        if passed_window {
            more = false;
            break;
        }
        if in_window.len() == MAX_DISCOVERY_LIMIT as usize {
            more = true;
            break;
        }
        if let Some(cont) = page.continuation {
            if scanned >= budget {
                more = true;
                break;
            }
            let Ok(timestamp) = cont.timestamp.parse::<u64>() else {
                more = true;
                break;
            };
            let next = konsensus_storage::ListCursor { timestamp, id: cont.id };
            if cursor.as_ref() == Some(&next) {
                more = true;
                break;
            }
            cursor = Some(next);
            continue;
        }
        if fetched < batch {
            more = false;
            break;
        }
        let Some(at) = last_scanned.clone() else {
            break;
        };
        cursor = Some(at);
    }

    if let Some(at) = &last_scanned {
        if diagnostics.unreadable_count > 0 || scanned >= budget {
            diagnostics.continuation = Some(konsensus_storage::ListCursor {
                timestamp: at.timestamp.to_string(),
                id: at.id.clone(),
            });
        }
    }
    if in_window.len() == MAX_DISCOVERY_LIMIT as usize {
        if let Some(last) = in_window.last() {
            diagnostics.next_before = Some(konsensus_storage::ListCursor {
                timestamp: last.timestamp.to_string(),
                id: last.id.to_hex(),
            });
        }
    } else if more || scanned >= budget {
        if let Some(at) = last_scanned {
            diagnostics.next_before = Some(konsensus_storage::ListCursor {
                timestamp: at.timestamp.to_string(),
                id: at.id,
            });
        }
    } else {
        diagnostics.next_before = None;
    }

    let mut entries = Vec::with_capacity(in_window.len());
    let mut estimated_total: u64 = 0;
    for env in &in_window {
        let base_msat = state.pricing.get_price_msat(env.kind).await.unwrap_or(1);
        let fee_msat = konsensus_pricing::apply_resync_discount(base_msat);
        let plaintext_available = state.storage.get_message_plaintext(&env.id).await.unwrap_or(None).is_some();
        entries.push(ResyncEntry {
            id: env.id.to_hex(),
            kind: env.kind,
            timestamp: env.timestamp,
            estimated_fee_msat: fee_msat,
            plaintext_available,
        });
        estimated_total = estimated_total.saturating_add(fee_msat);
    }
    entries.sort_by_key(|e| e.timestamp);
    let total_count = entries.len();

    state.audit_log.record(events::MESSAGE_COMPOSED, &state.identity.node_id().to_hex(),
        Some(serde_json::json!({"action":"resync_discover","peer_id":peer_id,"from_ms":from_ms,"to_ms":to_ms,"found":total_count})));
    tracing::info!(peer = %peer_id, from_ms, to_ms, found = total_count, estimated_msat = estimated_total, "resync discovery complete");

    Ok((diagnostics, ResyncDiscoverResponse { phase: "discover", peer_id, messages: entries, total_count, estimated_total_msat: estimated_total, from_ms, to_ms }))
}

async fn fulfill(
    state: &AppState,
    peer_id: String,
    message_id_strs: Vec<String>,
) -> Result<ResyncFulfillResponse, ApiError> {
    if message_id_strs.is_empty() {
        return Err(ApiError::BadRequest("message_ids must not be empty".into()));
    }
    if message_id_strs.len() > MAX_FULFILL_IDS {
        return Err(ApiError::BadRequest(format!("too many message_ids: {} (max {MAX_FULFILL_IDS})", message_id_strs.len())));
    }
    NodeId::from_hex(&peer_id)
        .map_err(|e| ApiError::BadRequest(format!("invalid peer_id: {e}")))?;

    let mut ids: Vec<MessageId> = Vec::with_capacity(message_id_strs.len());
    for id_str in &message_id_strs {
        ids.push(MessageId::from_hex(id_str)
            .map_err(|e| ApiError::BadRequest(format!("invalid message_id {id_str}: {e}")))?);
    }

    let cipher = state.plaintext_cipher.as_deref();
    let (mut resynced, mut failed, mut plaintext_count, mut total_msat) = (0usize, 0usize, 0usize, 0u64);

    for id in &ids {
        let envelope = match state.storage.get_message(id).await {
            Ok(Some(env)) if env.is_admission_proof() => {
                tracing::debug!(msg_id = %id.to_hex(), "resync: skipping admission proof");
                failed += 1;
                continue;
            }
            Ok(Some(env)) => env,
            Ok(None) => { tracing::warn!(msg_id = %id.to_hex(), "resync: message not found"); failed += 1; continue; }
            Err(e)    => { tracing::warn!(msg_id = %id.to_hex(), error = %e, "resync: storage error"); failed += 1; continue; }
        };

        let plaintext = if let Some(c) = cipher {
            match state.storage.get_message_plaintext(id).await {
                Ok(Some(enc)) => match c.decrypt(&id.to_hex(), &enc) {
                    Ok(bytes) => match String::from_utf8(bytes) {
                        Ok(text) => { plaintext_count += 1; Some(text) }
                        Err(_)   => None,
                    },
                    Err(_) => None,
                },
                _ => None,
            }
        } else { None };

        let ws_msg = Arc::new(crate::state::WsMessage { envelope: envelope.clone(), plaintext });
        if let Err(e) = state.ws_broadcast.send(ws_msg) {
            tracing::debug!(msg_id = %id.to_hex(), error = %e, "resync: no WS clients connected");
        }

        let base_msat = state.pricing.get_price_msat(envelope.kind).await.unwrap_or(1);
        total_msat = total_msat.saturating_add(konsensus_pricing::apply_resync_discount(base_msat));
        resynced += 1;
    }

    state.audit_log.record(events::MESSAGE_COMPOSED, &state.identity.node_id().to_hex(),
        Some(serde_json::json!({"action":"resync_fulfill","peer_id":peer_id,"requested":ids.len(),"resynced":resynced,"failed":failed})));
    tracing::info!(peer = %peer_id, resynced, failed, plaintext_count, total_msat, "resync fulfillment complete");

    Ok(ResyncFulfillResponse { phase: "fulfill", resynced_count: resynced, failed_count: failed, plaintext_count, total_msat })
}

#[cfg(test)]
mod tests {
    #[test]
    fn resync_discount_is_half_price()        { assert_eq!(konsensus_pricing::apply_resync_discount(10), 5); }
    #[test]
    fn resync_discount_minimum_one_msat()     { assert_eq!(konsensus_pricing::apply_resync_discount(1),  1); }
    #[test]
    fn resync_discount_rounds_up()            { assert_eq!(konsensus_pricing::apply_resync_discount(3),  2); }
    #[test]
    fn resync_discount_zero_clamps_to_one()   { assert_eq!(konsensus_pricing::apply_resync_discount(0),  1); }
}
