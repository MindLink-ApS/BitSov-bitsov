//! Durable relay deposits. Recovery never creates a second recipient payment.
use super::*;
use konsensus_core::{
    kind,
    relay_client::{RelayPointer, RelayReply},
};

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct RelayDelivery {
    pub pointer: RelayPointer,
    pub ttl_secs: u32,
    pub deposit_price_msat: u64,
    pub fee_limit_msat: Option<u64>,
    pub max_total_msat: u64,
    pub relay_spent_msat: u64,
    #[serde(default)]
    pub relay_paid_msat: u64,
    #[serde(default)]
    pub relay_fee_ceiling_msat: u64,
    pub attempts: u8,
    pub deposited_until: i64,
}

/// Require the same height and wall-clock freshness rule as sender fallback.
pub async fn control_price(state: &AppState, peer: &NodeId, kind: u16) -> Result<u64, ApiError> {
    let tip = crate::error::observe_tip(state).await?;
    state.peer_prices.get_fresh_discounted_peer_price(peer, kind, tip.height(), super::super::compose::MAX_PRICE_AGE)
        .await.map(super::super::caps::payable).ok_or_else(|| {
            tracing::warn!(relay = %peer, control = kind, "relay control price missing or stale; nothing paid; retry next cycle");
            ApiError::BadRequest("relay_control_requires_fresh_price".into())
        })
}

/// Send a paid control body using the ordinary payment/outbox journal.
/// The caller supplies an id so an unknown payment is always resumed, never repeated.
#[allow(clippy::too_many_arguments)]
pub async fn control(
    state: &Arc<AppState>,
    peer: NodeId,
    kind: u16,
    body: Vec<u8>,
    price_msat: u64,
    fee_limit: Option<u64>,
    id: String,
) -> Result<RelayReply, ApiError> {
    control_for(state, None, peer, kind, body, price_msat, fee_limit, id).await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn control_for(
    state: &Arc<AppState>,
    auth: Option<&MeteredSpend>,
    peer: NodeId,
    kind: u16,
    body: Vec<u8>,
    price_msat: u64,
    fee_limit: Option<u64>,
    id: String,
) -> Result<RelayReply, ApiError> {
    if !state.session_manager.relay_client.enabled() {
        return Err(ApiError::BadRequest("relay_client_disabled".into()));
    }
    let _guard = lock(state, &id).await?;
    // Existing controls can only recover their original payment. New control
    // intents must reserve a durable all-in ceiling before any money is sent.
    if matches!(
        kind,
        kind::KIND_RELAY_REGISTER
            | kind::KIND_RELAY_DRAIN
            | kind::KIND_RELAY_ACK
            | kind::KIND_RELAY_STATUS
    ) && state
        .storage
        .get_outbox_operation(&id)
        .await
        .map_err(storage)?
        .is_none()
    {
        let fresh = control_price(state, &peer, kind).await?;
        if fresh != price_msat {
            tracing::warn!(relay = %peer, control = kind, price_msat, fresh_price_msat = fresh, "relay control price changed; nothing paid; retry next cycle");
            return Err(ApiError::PriceCapExceeded(
                "relay control price changed; retry with a fresh price".into(),
            ));
        }
        let total = super::super::caps::all_in(state, price_msat, fee_limit).unwrap_or(u64::MAX);
        let limits = state
            .session_manager
            .relay_client
            .with_state(|s| s.control_limits);
        let reserved = state
            .storage
            .reserve_relay_control(
                &id,
                total,
                limits.per_control_msat,
                limits.daily_msat,
                chrono::Utc::now().timestamp_millis(),
            )
            .await
            .map_err(storage)?;
        use konsensus_storage::RelayControlReservation;
        let cap = match reserved {
            RelayControlReservation::Accepted => None,
            RelayControlReservation::PerControlCap => Some(limits.per_control_msat),
            RelayControlReservation::DailyCap => Some(limits.daily_msat),
        };
        if let Some(cap) = cap {
            tracing::warn!(relay = %peer, control = kind, price_msat, total_msat = total, cap_msat = cap, limit = ?reserved, "relay control payment refused: configured cap exceeded; nothing paid");
            return Err(ApiError::PriceCapExceeded(
                "relay control payment exceeds configured cap".into(),
            ));
        }
    }
    let digest = blake3::hash(&body).to_hex().to_string();
    let mut op = OutboxOperation::prepared(id.clone(), peer.to_hex(), kind, digest.clone());
    let execution_id = uuid::Uuid::new_v4().to_string();
    let data = Recovery {
        relay_control: true,
        execution_id: Some(execution_id.clone()),
        caller: auth.and_then(caller),
        ..Default::default()
    };
    op.state = "paying".into();
    encode(&mut op, &data)?;
    let inserted = state
        .storage
        .insert_outbox_operation(&op)
        .await
        .map_err(storage)?;
    let operation = if inserted {
        Operation {
            state: state.clone(),
            id: id.clone(),
            execution_id,
        }
    } else {
        op = state
            .storage
            .get_outbox_operation(&id)
            .await
            .map_err(storage)?
            .ok_or_else(|| storage("missing relay control"))?;
        if op.request_hash != digest {
            return Err(mismatch(&op));
        }
        if let Some(auth) = auth {
            if caller(auth).is_some() && caller(auth) != recovery(&op)?.caller {
                return Err(ApiError::Forbidden(
                    "relay control belongs to another caller".into(),
                ));
            }
        }
        let data = recovery(&op)?;
        if let Some(reply) = data.relay_reply {
            return Ok(reply);
        }
        if matches!(op.state.as_str(), "acked" | "failed_paid") {
            return Err(ApiError::PaymentUnresolved(
                "relay control reply was not confirmed; no automatic replay".into(),
            ));
        }
        reconcile(state, &mut op).await?;
        let data = recovery(&op)?;
        if !data.envelope_ready {
            return Err(ApiError::PaymentUnresolved(
                "relay control outcome unresolved".into(),
            ));
        }
        Operation {
            state: state.clone(),
            id: id.clone(),
            execution_id: data
                .execution_id
                .ok_or_else(|| storage("missing relay execution"))?,
        }
    };
    let mut debit = None;
    if inserted {
        let total = super::super::caps::all_in(state, price_msat, fee_limit)?;
        let charge = vec![crate::spend_budget::Charge {
            recipient: peer.to_hex(),
            amount_msat: total,
        }];
        let paid = match auth {
            Some(auth) => auth.debit_operation(state, charge, None, Some(total), &operation)?,
            None => Debit::unmetered(),
        }
        .with_fee_limit(fee_limit)
        .with_operation(operation.clone());
        operation.attach_debit(&paid).await?;
        let draft = konsensus_core::UkmEnvelopeBuilder::new(
            kind,
            *state.identity.node_id(),
            konsensus_core::Recipient::Node(peer),
            body,
            PaymentProof::new([0; 32], [0; 32], 0),
        )
        .build();
        operation
            .draft(
                draft,
                price_msat,
                paid.fee_limit(state, price_msat),
                0,
                None,
            )
            .await?;
        let mut charge = super::super::compose::FirstContactCharge::default();
        let result = super::super::compose::create_metered_payment_proof(
            state,
            price_msat,
            &peer,
            &paid,
            &super::super::compose::Readmission::for_cap(Some(total)),
            Some(kind),
            &mut charge,
            None,
        )
        .await;
        paid.resolve_proof(&peer.to_hex(), &result);
        let (hash, preimage, amount) = result?;
        operation
            .seal(
                PaymentProof::new(hash, preimage, amount),
                paid.fee_limit(state, amount),
                None,
            )
            .await?;
        debit = Some(paid);
    }
    let op = operation.load().await?;
    let message = MessageId::from_hex(
        op.message_id
            .as_deref()
            .ok_or_else(|| storage("missing control id"))?,
    )
    .map_err(storage)?;
    let client = &state.session_manager.relay_client;
    let response = client
        .request(peer, message)
        .map_err(|e| ApiError::Conflict(e.into()))?;
    struct Pending(Arc<konsensus_core::relay_client::RelayClient>, MessageId);
    impl Drop for Pending {
        fn drop(&mut self) {
            self.0.cancel(&self.1);
        }
    }
    let _pending = Pending(client.clone(), message);
    if kind == kind::KIND_RELAY_DRAIN {
        let generation = state
            .transport
            .connected_since(&peer)
            .await
            .ok_or_else(|| ApiError::BadRequest("relay_disconnected".into()))?;
        client.with_state(|s| s.begin_drain(message, generation, crate::calls::now_ms()));
    }
    let _paid = debit;
    let outcome: Result<RelayReply, ApiError> = async {
        if inserted {
            let mut op = operation.load().await?;
            let envelope = recovery(&op)?
                .draft
                .ok_or_else(|| storage("missing sealed control"))?;
            materialize(state, &mut op, &envelope).await?;
        }
        operation.resend().await?;
        let reply = tokio::time::timeout(Duration::from_secs(60), response)
            .await
            .map_err(|_| ApiError::PaymentUnresolved("relay reply timed out".into()))?
            .map_err(|_| ApiError::PaymentUnresolved("relay reply closed".into()))?
            .map_err(ApiError::BadRequest)?;
        Ok(reply)
    }
    .await;
    client.cancel(&message);
    state
        .storage
        .remove_pending_delivery(&message, &peer)
        .await
        .map_err(storage)?;
    let mut op = operation.load().await?;
    let mut data = recovery(&op)?;
    if let Ok(reply) = &outcome {
        data.relay_reply = Some(reply.clone());
    }
    op.state = if outcome.is_ok() {
        "acked"
    } else {
        "failed_paid"
    }
    .into();
    op.last_error = outcome.as_ref().err().map(ToString::to_string);
    encode(&mut op, &data)?;
    save(state, &mut op).await?;
    outcome
}

pub(crate) async fn stop_control(
    state: &AppState,
    op: &mut OutboxOperation,
) -> Result<(), ApiError> {
    if !matches!(op.state.as_str(), "paid" | "sent" | "rejected_retryable") {
        return Ok(());
    }
    if let Some(id) = op.message_id.as_deref() {
        let id = MessageId::from_hex(id).map_err(storage)?;
        let peer = NodeId::from_hex(&op.recipient).map_err(storage)?;
        state
            .storage
            .remove_pending_delivery(&id, &peer)
            .await
            .map_err(storage)?;
    }
    let data = recovery(op)?;
    op.state = "failed_paid".into();
    op.last_error = Some("relay control outcome unconfirmed; automatic replay disabled".into());
    encode(op, &data)?;
    save(state, op).await
}

impl Operation {
    pub(crate) async fn relay_plan(&self, delivery: RelayDelivery) -> Result<(), ApiError> {
        let mut op = self.load().await?;
        let mut data = recovery(&op)?;
        if !self
            .state
            .storage
            .move_outbox_to_relay(&op)
            .await
            .map_err(storage)?
        {
            return Err(ApiError::Conflict(
                "relay operation changed concurrently".into(),
            ));
        }
        data.relay = Some(delivery);
        encode(&mut op, &data)?;
        save(&self.state, &mut op).await
    }
}

pub(crate) async fn resume(
    state: &Arc<AppState>,
    op: &mut OutboxOperation,
    auth: Option<&MeteredSpend>,
) -> Result<(), ApiError> {
    let mut data = recovery(op)?;
    let Some(mut relay) = data.relay.clone() else {
        return Ok(());
    };
    if op.state == "acked" || op.state == "paid_not_confirmed" {
        return Ok(());
    }
    // A prepared plan is not evidence that D received money. Unknown payments
    // must keep reconciliation authority even after the intended storage TTL.
    if !data.envelope_ready
        || !matches!(
            op.state.as_str(),
            "paid" | "sent" | "rejected_retryable" | "deposited"
        )
    {
        return Ok(());
    }
    let now = chrono::Utc::now().timestamp_millis();
    if now >= relay.deposited_until {
        op.state = "paid_not_confirmed".into();
        op.last_error = Some("paid, delivery not confirmed".into());
        encode(op, &data)?;
        save(state, op).await?;
        return Ok(());
    }
    if op.state == "deposited" || auth.is_none() || !data.envelope_ready {
        return Ok(());
    }
    let env = data
        .draft
        .clone()
        .ok_or_else(|| storage("missing sealed relay envelope"))?;
    while relay.attempts < 3 {
        let attempt = relay.attempts;
        let cost =
            super::super::caps::all_in(state, relay.deposit_price_msat, relay.fee_limit_msat)?;
        if (op.settled_msat.max(0) as u64)
            .saturating_add(relay.relay_spent_msat)
            .saturating_add(cost)
            > relay.max_total_msat
        {
            break;
        }
        if let Some(auth) = auth {
            auth.check_relay_total(
                state,
                (op.settled_msat.max(0) as u64)
                    .saturating_add(relay.relay_spent_msat)
                    .saturating_add(cost),
            )?;
        }
        relay.attempts += 1;
        relay.relay_fee_ceiling_msat = relay
            .relay_fee_ceiling_msat
            .saturating_add(cost.saturating_sub(relay.deposit_price_msat));
        relay.relay_spent_msat = relay.relay_spent_msat.saturating_add(cost);
        data.relay = Some(relay.clone());
        encode(op, &data)?;
        save(state, op).await?;
        let body = serde_json::to_vec(&serde_json::json!({
            "binding_recipient": relay.pointer.recipient.as_bytes(),
            "inner_envelope_bytes": serde_json::to_vec(&env).map_err(storage)?,
            "inner_kind": env.kind, "ttl_secs": relay.ttl_secs
        }))
        .map_err(storage)?;
        // Mark dispatch before handing the envelope to a relay: only D's ack
        // for this exact id may complete the recipient's outbox operation.
        state
            .storage
            .mark_pending_sent(&env.id, &relay.pointer.recipient)
            .await
            .map_err(storage)?;
        let child_id = format!("{}:relay-deposit:{attempt}", op.operation_id);
        let result = control_for(
            state,
            auth,
            relay.pointer.relay,
            kind::KIND_RELAY_DEPOSIT,
            body,
            relay.deposit_price_msat,
            relay.fee_limit_msat,
            child_id.clone(),
        )
        .await;
        if let Some(child) = state
            .storage
            .get_outbox_operation(&child_id)
            .await
            .map_err(storage)?
        {
            relay.relay_paid_msat = relay
                .relay_paid_msat
                .saturating_add(child.settled_msat.max(0) as u64);
        }
        // A direct delivery acknowledgment may have raced the relay request.
        *op = state
            .storage
            .get_outbox_operation(&op.operation_id)
            .await
            .map_err(storage)?
            .ok_or_else(|| storage("missing relay operation"))?;
        if op.state == "acked" {
            return Ok(());
        }
        data = recovery(op)?;
        data.relay = Some(relay.clone());
        if result.is_ok() {
            op.state = "deposited".into();
            op.last_error = None;
            data.relay = Some(relay);
            encode(op, &data)?;
            save(state, op).await?;
            return Ok(());
        }
        op.last_error = result.err().map(|e| e.to_string());
        // Both a withheld reply and a quota refusal retain the paid envelope.
        encode(op, &data)?;
        save(state, op).await?;
    }
    Ok(())
}
