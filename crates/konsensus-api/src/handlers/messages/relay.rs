//! Experimental fallback after one failed direct transport attempt.
use super::{
    compose::{ComposeRequest, ComposeResponse, FirstContactCharge, Readmission},
    operations::{
        relay::{control_for, RelayDelivery},
        Operation,
    },
};
use crate::{
    auth::scoped::{Read, ScopedAuth},
    error::ApiError,
    metered::MeteredSpend,
    state::AppState,
};
use axum::{extract::State, Json};
use konsensus_core::{
    kind,
    relay_client::{BindingStatus, RelayPointer},
    MessageId, NodeId, PaymentProof, Recipient,
};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};

fn refuse(reason: &str) -> ApiError {
    ApiError::BadRequest(reason.to_owned()).with_reason("relay_unavailable")
}

pub(crate) async fn pointer(state: &AppState, peer: &NodeId) -> Result<RelayPointer, ApiError> {
    if !state.session_manager.relay_client.enabled() {
        return Err(refuse("relay_client_disabled"));
    }
    let pointer = state
        .session_manager
        .relay_client
        .with_state(|s| s.pointers.get(peer).cloned())
        .ok_or_else(|| refuse("relay_no_pointer"))?;
    if !pointer.verify(peer) {
        return Err(refuse("relay_bad_pointer"));
    }
    let info = state
        .transport
        .peer_info(&pointer.relay)
        .await
        .ok_or_else(|| refuse("relay_disconnected"))?;
    if !konsensus_core::relay_client::supports_status(&info.capabilities) {
        return Err(refuse("relay_missing_capability"));
    }
    Ok(pointer)
}

/// Selection never pays or quotes. A successful direct reconnect keeps the usual path.
pub(crate) async fn select(
    state: &AppState,
    req: &ComposeRequest,
    peer: &NodeId,
) -> Result<Option<RelayPointer>, ApiError> {
    if !state.session_manager.relay_client.enabled() || state.transport.is_connected(peer).await {
        return Ok(None);
    }
    if !matches!(req.kind, kind::KIND_CHAT | kind::KIND_FILE_REF) {
        return Ok(None);
    }
    if crate::room_binding::outgoing(state.identity.node_id(), req.kind, &req.plaintext)?.is_some()
    {
        return Ok(None);
    }
    let address = state
        .peer_registry
        .read()
        .await
        .get(peer)
        .map(|p| p.addr.to_string());
    if let Some(address) = address {
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            state.transport.connect(peer, &address),
        )
        .await;
        if state.transport.is_connected(peer).await {
            return Ok(None);
        }
    } else {
        return Err(refuse("relay_no_direct_address"));
    }
    if !state.session_manager.can_send(peer).await {
        return Err(refuse("relay_requires_settled_session"));
    }
    Ok(Some(pointer(state, peer).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct QuoteRequest {
    recipient: String,
    kind: u16,
    size_bytes: u64,
    max_routing_fee_msat: Option<u64>,
}
#[derive(Serialize)]
pub struct RelayQuote {
    pub relay: String,
    pub message_price_msat: u64,
    pub status_price_msat: u64,
    pub deposit_price_msat: u64,
    pub total_msat: u64,
    pub max_with_retries_msat: u64,
}

async fn price(state: &AppState, peer: &NodeId, kind: u16, height: u64) -> Result<u64, ApiError> {
    state
        .peer_prices
        .get_fresh_discounted_peer_price(peer, kind, height, super::compose::MAX_PRICE_AGE)
        .await
        .map(super::caps::payable)
        .ok_or_else(|| refuse("relay_requires_cached_price"))
}

pub(super) async fn quote(
    _auth: ScopedAuth<Read>,
    State(state): State<Arc<AppState>>,
    Json(req): Json<QuoteRequest>,
) -> Result<Json<RelayQuote>, ApiError> {
    let peer = NodeId::from_hex(&req.recipient).map_err(|_| refuse("invalid recipient"))?;
    let pointer = pointer(&state, &peer).await?;
    if !matches!(req.kind, kind::KIND_CHAT | kind::KIND_FILE_REF) || req.size_bytes > 1024 * 1024 {
        return Err(refuse("relay_kind_or_size"));
    }
    let tip = crate::error::observe_tip(&state).await?;
    let message = price(&state, &peer, req.kind, tip.height()).await?;
    let status = price(
        &state,
        &pointer.relay,
        kind::KIND_RELAY_STATUS,
        tip.height(),
    )
    .await?;
    // The pointer has no TTL. Quote a conservative full-day storage ceiling;
    // compose narrows it using the recipient-signed status before paying D.
    let deposit = price(
        &state,
        &pointer.relay,
        kind::KIND_RELAY_DEPOSIT,
        tip.height(),
    )
    .await?
    .max(req.size_bytes.saturating_add(2048));
    let all = |amount| super::caps::all_in(&state, amount, req.max_routing_fee_msat);
    let total = all(message)?
        .saturating_add(all(status)?)
        .saturating_add(all(deposit)?);
    Ok(Json(RelayQuote {
        relay: pointer.relay.to_hex(),
        message_price_msat: message,
        status_price_msat: status,
        deposit_price_msat: deposit,
        total_msat: total,
        max_with_retries_msat: total.saturating_add(all(deposit)?.saturating_mul(2)),
    }))
}

pub(crate) fn validate_status(
    status: &BindingStatus,
    pointer: &RelayPointer,
    size: u64,
    now: u64,
) -> Result<(), ApiError> {
    status.validate(pointer, size, now).map_err(refuse)
}

fn validate_deposit_size(
    draft: &konsensus_core::UkmEnvelope,
    pointer: &RelayPointer,
    ttl_secs: u32,
    rent: u64,
) -> Result<(), ApiError> {
    // Bound the bytes that become unknown only after recipient settlement.
    let mut bound = draft.clone();
    bound.payment_proof.payment_hash = [255; 32];
    bound.payment_proof.preimage = [255; 32];
    bound.signature = konsensus_core::Signature::from_bytes([255; 64]);
    let bytes = serde_json::to_vec(&bound).map_err(|e| ApiError::Internal(e.to_string()))?;
    if bytes.len() > konsensus_core::envelope::MAX_CIPHERTEXT_BYTES {
        return Err(refuse("relay_envelope_too_large"));
    }
    let body = serde_json::to_vec(
        &serde_json::json!({"binding_recipient":pointer.recipient.as_bytes(),
        "inner_envelope_bytes":bytes,"inner_kind":draft.kind,"ttl_secs":ttl_secs}),
    )
    .map_err(|e| ApiError::Internal(e.to_string()))?;
    if body.len() > konsensus_core::envelope::MAX_CIPHERTEXT_BYTES {
        return Err(refuse("relay_deposit_too_large"));
    }
    let outer = konsensus_core::UkmEnvelopeBuilder::new(
        kind::KIND_RELAY_DEPOSIT,
        draft.sender,
        Recipient::Node(pointer.relay),
        body,
        PaymentProof::new([255; 32], [255; 32], rent),
    )
    .build();
    let frame = konsensus_message::wire::Frame::Message(Box::new(outer))
        .to_bytes()
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    if frame.len().saturating_add(1024) > konsensus_message::wire::MAX_FRAME_BYTES {
        return Err(refuse("relay_deposit_too_large"));
    }
    Ok(())
}

pub(crate) async fn compose(
    auth: MeteredSpend,
    state: Arc<AppState>,
    req: ComposeRequest,
    references: Vec<MessageId>,
    operation: Operation,
    pointer: RelayPointer,
) -> Result<Json<ComposeResponse>, ApiError> {
    let peer = pointer.recipient;
    let tip = crate::error::observe_tip(&state).await?;
    let message_price = price(&state, &peer, req.kind, tip.height()).await?;
    let status_price = price(
        &state,
        &pointer.relay,
        kind::KIND_RELAY_STATUS,
        tip.height(),
    )
    .await?;
    let base_deposit_price = price(
        &state,
        &pointer.relay,
        kind::KIND_RELAY_DEPOSIT,
        tip.height(),
    )
    .await?;
    let cap = req.max_total_msat.ok_or_else(|| {
        ApiError::PriceCapExceeded(
            "relay delivery needs max_total_msat covering the message, status and storage".into(),
        )
    })?;
    let recipient_cap = req
        .max_recipient_msat
        .as_ref()
        .map(|caps| {
            caps.get(&peer.to_hex())
                .copied()
                .ok_or_else(|| ApiError::PriceCapExceeded("recipient cap missing".into()))
        })
        .transpose()?
        .unwrap_or(cap);
    let ceiling = cap.min(recipient_cap);
    let all = |amount| super::caps::all_in(&state, amount, req.max_routing_fee_msat);
    // Cover the complete operation before its first small status payment.
    auth.check_relay_total(
        &state,
        all(message_price)?
            .saturating_add(all(status_price)?)
            .saturating_add(all(base_deposit_price)?),
    )?;
    super::caps::first_contact_total(
        0,
        all(message_price)?
            .saturating_add(all(status_price)?)
            .saturating_add(all(base_deposit_price)?),
        Some(ceiling),
    )?;
    let ratchet = state
        .session_manager
        .encrypt(&peer, req.plaintext.as_bytes())
        .await
        .map_err(|e| ApiError::BadRequest(format!("relay encryption: {e}")))?;
    let mut draft = konsensus_core::UkmEnvelopeBuilder::new(
        req.kind,
        *state.identity.node_id(),
        Recipient::Node(peer),
        konsensus_crypto::ratchet_message_to_bytes(&ratchet),
        PaymentProof::new([0; 32], [0; 32], message_price),
    )
    .references(references)
    .build();
    let size = serde_json::to_vec(&draft)
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .len() as u64;
    let reply = control_for(
        &state,
        Some(&auth),
        pointer.relay,
        kind::KIND_RELAY_STATUS,
        serde_json::to_vec(
            &serde_json::json!({"binding_recipient":peer,"binding_id":pointer.binding_id}),
        )
        .map_err(|e| ApiError::Internal(e.to_string()))?,
        status_price,
        req.max_routing_fee_msat,
        format!("{}:relay-status", operation.id),
    )
    .await?;
    let status = reply.status.ok_or_else(|| refuse("relay_no_status"))?;
    #[cfg(feature = "test-support")]
    let minimum = state
        .session_manager
        .relay_client
        .with_state(|s| s.test_min_ttl_secs);
    #[cfg(feature = "test-support")]
    if let Some(minimum) = minimum {
        status
            .validate_for_test(&pointer, size, crate::calls::now_ms() / 1000, minimum)
            .map_err(refuse)?;
    } else {
        validate_status(&status, &pointer, size, crate::calls::now_ms() / 1000)?;
    }
    #[cfg(not(feature = "test-support"))]
    validate_status(&status, &pointer, size, crate::calls::now_ms() / 1000)?;
    // The relay's default byte-day rent is one msat per serialized byte-day.
    let storage_floor = (u128::from(size) * u128::from(status.ttl_max_secs))
        .div_ceil(86_400)
        .min(u128::from(u64::MAX)) as u64;
    let deposit_price = base_deposit_price.max(storage_floor);
    validate_deposit_size(&draft, &pointer, status.ttl_max_secs, deposit_price)?;
    let status_cost = all(status_price)?;
    let message_cost = all(message_price)?;
    let deposit_cost = all(deposit_price)?;
    super::caps::first_contact_total(
        0,
        message_cost
            .saturating_add(status_cost)
            .saturating_add(deposit_cost),
        Some(ceiling),
    )?;
    auth.check_relay_total(
        &state,
        message_cost
            .saturating_add(status_cost)
            .saturating_add(deposit_cost),
    )?;
    let debit = auth
        .debit_operation(
            &state,
            vec![crate::spend_budget::Charge {
                recipient: peer.to_hex(),
                amount_msat: message_cost,
            }],
            None,
            Some(
                ceiling
                    .saturating_sub(status_cost)
                    .saturating_sub(deposit_cost),
            ),
            &operation,
        )?
        .with_fee_limit(req.max_routing_fee_msat)
        .with_operation(operation.clone());
    operation.attach_debit(&debit).await?;
    let delivery = RelayDelivery {
        pointer,
        ttl_secs: status.ttl_max_secs,
        deposit_price_msat: deposit_price,
        fee_limit_msat: req.max_routing_fee_msat,
        max_total_msat: ceiling,
        relay_spent_msat: status_cost.saturating_add(message_cost.saturating_sub(message_price)),
        relay_paid_msat: status_price,
        relay_fee_ceiling_msat: status_cost.saturating_sub(status_price),
        attempts: 0,
        deposited_until: chrono::Utc::now()
            .timestamp_millis()
            .saturating_add(i64::from(status.ttl_max_secs) * 1000),
    };
    operation.relay_plan(delivery).await?;
    draft.payment_proof = PaymentProof::new([0; 32], [0; 32], 0);
    operation
        .draft(
            draft,
            message_price,
            debit.fee_limit(&state, message_price),
            0,
            None,
        )
        .await?;
    let result = super::compose::create_metered_payment_proof(
        &state,
        message_price,
        &peer,
        &debit,
        &Readmission::for_relay(),
        Some(req.kind),
        &mut FirstContactCharge::default(),
        Some(&tip),
    )
    .await;
    debit.resolve_proof(&peer.to_hex(), &result);
    let (hash, preimage, amount) = result?;
    let envelope = operation
        .settled_envelope(
            PaymentProof::new(hash, preimage, amount),
            debit.fee_limit(&state, amount),
        )
        .await?;
    if let Some(cipher) = &state.plaintext_cipher {
        if let Ok(cache) = cipher.encrypt(&envelope.id.to_hex(), req.plaintext.as_bytes()) {
            state
                .storage
                .store_message_plaintext(&envelope.id, &cache)
                .await
                .map_err(|e| ApiError::Storage(e.to_string()))?;
        }
    }
    let mut op = state
        .storage
        .get_outbox_operation(&operation.id)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?
        .ok_or_else(|| ApiError::Internal("missing relay operation".into()))?;
    super::operations::relay::resume(&state, &mut op, Some(&auth)).await?;
    let _ = state.ws_broadcast.send(Arc::new(crate::state::WsMessage {
        envelope: envelope.clone(),
        plaintext: Some(req.plaintext.clone()),
    }));
    state.audit_log.record(
        crate::audit::events::MESSAGE_COMPOSED,
        &state.identity.node_id().to_hex(),
        Some(serde_json::json!({
            "message_id": envelope.id.to_hex(), "kind": req.kind, "recipient": peer.to_hex(),
            "delivered": op.state == "acked", "state": op.state, "amount_msat": amount,
        })),
    );
    super::operations::relay_response(&state, &op).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn relay_preflights_nested_wire_size_before_recipient_payment() {
        let owner = konsensus_core::NodeIdentity::from_seed(&[9; 64]).unwrap();
        let pointer = RelayPointer::sign(&owner, NodeId::from_bytes([8; 32]), [1; 16]);
        let envelope = |size| {
            konsensus_core::UkmEnvelopeBuilder::new(
                0,
                *owner.node_id(),
                Recipient::Node(pointer.recipient),
                vec![255; size],
                PaymentProof::new([0; 32], [0; 32], 1000),
            )
            .build()
        };
        assert!(validate_deposit_size(&envelope(20), &pointer, 3600, 1000).is_ok());
        assert!(validate_deposit_size(&envelope(1_000_000), &pointer, 3600, 1000).is_err());
    }
}
