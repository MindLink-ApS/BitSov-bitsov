//! One-hop relay client (`[relay] client_relay`), experimental and off unless
//! the owner names a relay. See `docs/v2/RELAY-ONE-HOP.md`.
//!
//! A chat to a contact the owner listed, whose direct connection is down, is
//! paid to the contact over Lightning as usual and then given, sealed, to the
//! one relay the owner chose. The deposit is an ordinary paid operation of its
//! own (kind 601), so a crash, a retry or a lost reply resumes it and never
//! pays it twice; one message buys at most one deposit.
//!
//! The relay's word is never a delivery. The message keeps the state `paid`
//! until the contact's own receipt arrives on a direct connection, and the same
//! paid envelope is resent there for free once one exists.
use super::*;
use crate::handlers::messages::{caps, compose as send};
use konsensus_core::kind::{KIND_CHAT, KIND_RELAY_DEPOSIT, KIND_RELAY_REGISTER};
use std::collections::HashSet;

/// How long the relay may keep a deposit. The contact's payment gate refuses an
/// envelope older than five minutes, so a longer hold would buy nothing.
const DEPOSIT_TTL_SECS: u32 = 300;
/// What a register asks for: room for the contacts' deposits of five minutes.
const BINDING_TTL_SECS: u32 = 3_600;
const BINDING_QUOTA_BYTES: u64 = 1024 * 1024;
/// Longest text sent through a relay. Its deposit stays well inside the relay's
/// quota and below the smallest Lightning payment in storage rent.
const MAX_RELAYED_TEXT: usize = 16 * 1024;
/// One attempt to reach the contact directly before a relay is used.
const DIRECT_ATTEMPT: Duration = Duration::from_secs(3);

/// The owner's relay settings.
#[derive(Clone, Debug)]
pub struct RelayClient {
    relay: NodeId,
    contacts: HashSet<NodeId>,
}

impl RelayClient {
    pub fn new(relay: NodeId, contacts: HashSet<NodeId>) -> Self {
        Self { relay, contacts }
    }
    pub fn contacts(&self) -> &HashSet<NodeId> {
        &self.contacts
    }
}

/// What this node knows about a message it gave to a relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RelayCarriage {
    pub node: String,
    /// `not_sent` (nothing was paid to the relay), `unconfirmed` (paid or
    /// possibly paid, no answer yet), `held` (the relay says it has the
    /// message) or `refused` (the relay was paid and refused it). None of them
    /// says that the contact has the message.
    pub state: &'static str,
    /// Paid to the relay for this message, msat.
    pub paid_msat: u64,
}

fn refuse(reason: &'static str, text: &str) -> ApiError {
    ApiError::BadRequest(format!("{text}; nothing was paid or sent")).with_reason(reason)
}

fn deposit_id(message_operation: &str) -> String {
    format!("relay-deposit:{message_operation}")
}

/// The owner's relay settings, on a node known to be on a test network. Every
/// use of the relay, to send or to register, starts here.
fn client(state: &AppState) -> Option<&RelayClient> {
    state.message_runtime.relay_client.get().filter(|_| held::network_allows(state))
}

/// The relay for a chat to `peer`, or `None` for the ordinary direct path. A
/// contact that is connected, or that answers one direct attempt now, never
/// goes through a relay. Nor does a paired app's message: only the owner's key
/// pays a relay, and for an app the setting changes nothing.
pub(super) async fn route(state: &AppState, auth: &MeteredSpend, peer: &NodeId, kind: u16, plaintext: &str) -> Option<NodeId> {
    let client = client(state)?;
    if auth.is_metered()
        || kind != KIND_CHAT
        || !client.contacts.contains(peer)
        || state.transport.is_connected(peer).await
        || state.transport.refuses_to_dial(peer).await
        || !matches!(crate::room_binding::outgoing(state.identity.node_id(), kind, plaintext), Ok(None))
    {
        return None;
    }
    let addr = state.peer_registry.read().await.get(peer).map(|entry| entry.addr.to_string());
    if let Some(addr) = addr {
        let _ = tokio::time::timeout(DIRECT_ATTEMPT, state.transport.connect(peer, &addr)).await;
    }
    (!state.transport.is_connected(peer).await).then_some(client.relay)
}

/// The relay's price for `kind`, asked of it now. A relay answers only a
/// connection it admitted, so an answer also proves that it is up and will take
/// our payment, before anything is paid to anyone.
async fn relay_price(state: &AppState, relay: &NodeId, kind: u16) -> Result<u64, ApiError> {
    let offers = state.transport.peer_info(relay).await
        .is_some_and(|info| info.capabilities.iter().any(|c| c == "Relay"));
    if !offers {
        return Err(refuse("relay_unavailable", "your relay is not connected, or does not offer relaying"));
    }
    let tip = crate::error::observe_tip(state).await?;
    let unknown = || refuse("relay_unavailable", "your relay did not state its price");
    let price = crate::calls::ask_peer_price(state, relay, kind, Some(tip.height()), &unknown).await?;
    Ok(price.max(1_000))
}

fn owner_only(auth: &MeteredSpend) -> Result<(), ApiError> {
    if auth.is_metered() {
        return Err(ApiError::Forbidden(
            "the relay needs the owner's key in this version; nothing was paid or sent".into(),
        ).with_reason("relay_owner_only"));
    }
    Ok(())
}

/// Pay the contact and give the sealed message to the relay. Everything that
/// can refuse for free does so before the contact is paid. The caller holds the
/// operation lock and has claimed the operation.
pub(super) async fn compose(
    auth: MeteredSpend,
    req: ComposeRequest,
    references: Vec<MessageId>,
    operation: Operation,
    peer: NodeId,
    relay: NodeId,
) -> Result<Json<ComposeResponse>, ApiError> {
    let state = operation.state.clone();
    owner_only(&auth)?;
    if req.plaintext.len() > MAX_RELAYED_TEXT {
        return Err(refuse("relay_message_too_long", "this message is too long to go through a relay"));
    }
    let cap = req.max_total_msat.ok_or_else(|| ApiError::PriceCapExceeded(
        "this contact is only reachable through your relay, which costs extra: state max_total_msat, \
         the most the message and the relay may cost together; nothing was paid or sent".into(),
    ).with_reason("total_cap_required"))?;
    let recipient_cap = match &req.max_recipient_msat {
        Some(per) => Some(*per.get(&peer.to_hex())
            .ok_or_else(|| ApiError::PriceCapExceeded("recipient cap missing".into()))?),
        None => None,
    };
    if !state.session_manager.can_send(&peer).await {
        return Err(refuse("relay_needs_session", "a contact you never connected to directly cannot be reached through a relay"));
    }
    crate::error::require_money_ready(&state).await?;
    let tip = crate::error::observe_tip(&state).await?;
    // The contact cannot be asked. Its own price from the last hour is one its
    // gate still honours; this node's tariff is never paid instead.
    let price = state.peer_prices
        .get_fresh_discounted_peer_price(&peer, req.kind, tip.height(), send::MAX_PRICE_AGE).await
        .map(caps::payable)
        .ok_or_else(|| refuse("relay_price_unknown", "the contact's price is not known from the last hour"))?;
    let deposit = relay_price(&state, &relay, KIND_RELAY_DEPOSIT).await?;
    let fee_cap = req.max_routing_fee_msat;
    let message_total = caps::check_payment(&state, price, fee_cap, recipient_cap)?;
    caps::first_contact_total(message_total, caps::all_in(&state, deposit, fee_cap)?, Some(cap))?;

    let message = state.session_manager.encrypt(&peer, req.plaintext.as_bytes()).await.map_err(|e| {
        ApiError::from_encrypt_failure(e, |e| ApiError::BadRequest(format!("E2EE encryption failed: {e}")))
    })?;
    let draft = konsensus_core::UkmEnvelopeBuilder::new(
        req.kind, *state.identity.node_id(), konsensus_core::Recipient::Node(peer),
        konsensus_crypto::ratchet_message_to_bytes(&message),
        PaymentProof::new([0; 32], [0; 32], 0),
    ).references(references).build();
    let envelope = pay_and_seal(&operation, draft, &peer, price, fee_cap, &send::Readmission::via_relay()).await?;

    if let Some(cipher) = &state.plaintext_cipher {
        let kept = match cipher.encrypt(&envelope.id.to_hex(), req.plaintext.as_bytes()) {
            Ok(cached) => state.storage.store_message_plaintext(&envelope.id, &cached).await.map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        if let Err(error) = kept {
            tracing::warn!(msg_id = %envelope.id, %error, "failed to cache compose plaintext");
        }
    }
    let _ = state.ws_broadcast.send(Arc::new(crate::state::WsMessage {
        envelope: envelope.clone(),
        plaintext: Some(req.plaintext.clone()),
    }));
    state.audit_log.record(
        crate::audit::events::MESSAGE_COMPOSED,
        &state.identity.node_id().to_hex(),
        Some(serde_json::json!({
            "message_id": envelope.id.to_hex(), "kind": req.kind, "recipient": req.recipient,
            "delivered": false, "relay": relay.to_hex(), "amount_msat": envelope.payment_proof.amount_msat,
        })),
    );
    let op = operation.load().await?;
    give_to_relay(&state, &op, &relay, Some(deposit), fee_cap, req.wait_ack_ms).await
}

/// A message that is already paid and still cannot be delivered directly: a
/// retry gives the same envelope to the relay, within the first send's caps.
pub(super) async fn carry_paid(
    state: &Arc<AppState>,
    auth: &MeteredSpend,
    op: OutboxOperation,
    relay: NodeId,
    wait: Option<u64>,
) -> Result<Json<ComposeResponse>, ApiError> {
    owner_only(auth)?;
    let data = recovery(&op)?;
    let started = carriage(state, &op.operation_id).await?.is_some_and(|c| c.state != "not_sent");
    let (left, fee_cap) = recovery_spend_left(state, &op, &data).unwrap_or((0, None));
    // `None`: only an existing deposit is resumed, nothing new is paid.
    let price = if started { None } else {
        match relay_price(state, &relay, KIND_RELAY_DEPOSIT).await {
            Ok(price) if caps::all_in(state, price, fee_cap)? <= left => Some(price),
            _ => None,
        }
    };
    give_to_relay(state, &op, &relay, price, fee_cap, wait).await
}

/// Deposit `op`'s paid envelope and answer with the message's own state. A
/// deposit that fails leaves the message paid and undelivered, never an error
/// that could read as "send it again".
async fn give_to_relay(
    state: &Arc<AppState>,
    op: &OutboxOperation,
    relay: &NodeId,
    price: Option<u64>,
    fee_cap: Option<u64>,
    wait: Option<u64>,
) -> Result<Json<ComposeResponse>, ApiError> {
    let id = MessageId::from_hex(op.message_id.as_deref().ok_or_else(|| storage("missing message id"))?)
        .map_err(storage)?;
    let mut envelope = state.storage.get_message(&id).await.map_err(storage)?
        .ok_or_else(|| storage("paid envelope missing"))?;
    if envelope.refresh_for_resend(&state.identity, chrono::Utc::now().timestamp_millis() as u64).map_err(storage)? {
        state.storage.update_message_wrapper(&envelope).await.map_err(storage)?;
    }
    let body = serde_json::json!({
        "binding_recipient": NodeId::from_hex(&op.recipient).map_err(storage)?.as_bytes(),
        "inner_envelope_bytes": serde_json::to_vec(&envelope).map_err(storage)?,
        "inner_kind": envelope.kind,
        "ttl_secs": DEPOSIT_TTL_SECS,
    });
    let outcome = control(state, &deposit_id(&op.operation_id), relay, KIND_RELAY_DEPOSIT, &op.operation_id, body, price, fee_cap, wait).await;
    if let Err(error) = outcome {
        tracing::warn!(operation_id = %op.operation_id, %error, "message is paid; its relay deposit did not complete");
    }
    let op = state.storage.get_outbox_operation(&op.operation_id).await.map_err(storage)?
        .ok_or_else(|| storage("missing operation"))?;
    let mut view = response(&state.lightning_backend, &op, op.state == "acked")?;
    view.relay = carriage(state, &op.operation_id).await?.or_else(|| Some(RelayCarriage {
        node: relay.to_hex(), state: "not_sent", paid_msat: 0,
    }));
    Ok(Json(view))
}

/// What became of the relay deposit of a message operation, if it had one.
pub(super) async fn carriage(state: &AppState, message_operation: &str) -> Result<Option<RelayCarriage>, ApiError> {
    if state.message_runtime.relay_client.get().is_none() {
        return Ok(None);
    }
    let child = state.storage.get_outbox_operation(&deposit_id(message_operation)).await.map_err(storage)?;
    Ok(child.map(|child| RelayCarriage {
        state: match child.state.as_str() {
            "prepared" | "released" | "abandoned" => "not_sent",
            "acked" => "held",
            "failed_paid" => "refused",
            _ => "unconfirmed",
        },
        paid_msat: child.settled_msat.max(0) as u64,
        node: child.recipient,
    }))
}

/// Pay `price` to `peer` for `draft` and commit the signed, paid envelope.
async fn pay_and_seal(
    operation: &Operation,
    draft: UkmEnvelope,
    peer: &NodeId,
    price: u64,
    fee_cap: Option<u64>,
    readmission: &send::Readmission,
) -> Result<UkmEnvelope, ApiError> {
    let state = &operation.state;
    let kind = draft.kind;
    let debit = Debit::unmetered().with_fee_limit(fee_cap).with_operation(operation.clone());
    let fee = debit.fee_limit(state, price);
    operation.draft(draft, price, fee, 0, None).await?;
    let (hash, preimage, amount) = send::create_metered_payment_proof(
        state, price, peer, &debit, readmission, Some(kind), &mut send::FirstContactCharge::default(), None,
    ).await?;
    operation.settled_envelope(PaymentProof::new(hash, preimage, amount), fee).await
}

/// One paid request to the relay as a durable operation `id`. A repeat resumes
/// it: a payment whose outcome is open is reconciled, a paid request is resent
/// as it is, and only one proven unpaid is paid again. `price: None` pays
/// nothing.
#[allow(clippy::too_many_arguments)]
async fn control(
    state: &Arc<AppState>,
    id: &str,
    relay: &NodeId,
    kind: u16,
    subject: &str,
    body: serde_json::Value,
    price: Option<u64>,
    fee_cap: Option<u64>,
    wait: Option<u64>,
) -> Result<Json<ComposeResponse>, ApiError> {
    let _guard = lock(state, id).await?;
    let digest = blake3::hash(format!("relay:{kind}:{subject}:{relay}").as_bytes()).to_hex().to_string();
    let mut op = match state.storage.get_outbox_operation(id).await.map_err(storage)? {
        Some(op) => op,
        None if price.is_none() => return Err(ApiError::NotDispatched("no relay price within the caps".into())),
        None => {
            let mut op = OutboxOperation::prepared(id.into(), relay.to_hex(), kind, digest.clone());
            encode(&mut op, &Recovery { admission_fee_msat: Some(0), ..Default::default() })?;
            if !state.storage.insert_outbox_operation(&op).await.map_err(storage)? {
                return Err(ApiError::Conflict("operation changed concurrently; read its current state".into()));
            }
            op
        }
    };
    if op.request_hash != digest {
        return Err(mismatch(&op));
    }
    if matches!(op.state.as_str(), "paying" | "payment_unknown") {
        reconcile(state, &mut op).await?;
    }
    let sent = match op.state.as_str() {
        "paid" | "sent" | "rejected_retryable" => resend(state, &op, None).await?,
        "prepared" | "released" if proven_unpaid(state, &op, &recovery(&op)?).await => {
            let price = price.ok_or_else(|| ApiError::NotDispatched("no relay price within the caps".into()))?;
            let execution_id = uuid::Uuid::new_v4().to_string();
            op.state = "paying".into();
            op.payment_hash = None;
            encode(&mut op, &Recovery {
                execution_id: Some(execution_id.clone()), admission_fee_msat: Some(0), ..Default::default()
            })?;
            save(state, &mut op).await?;
            let operation = Operation { state: state.clone(), id: id.into(), execution_id };
            let draft = konsensus_core::UkmEnvelopeBuilder::new(
                kind, *state.identity.node_id(), konsensus_core::Recipient::Node(*relay),
                serde_json::to_vec(&body).map_err(storage)?, PaymentProof::new([0; 32], [0; 32], 0),
            ).build();
            // A cap of zero for admission: a relay that no longer admits this
            // connection is refused, never paid for admission.
            let readmission = send::Readmission::for_cap(Some(0));
            if let Err(error) = pay_and_seal(&operation, draft, relay, price, fee_cap, &readmission).await {
                attempt_failed(&operation, &error).await?;
                return Err(error);
            }
            operation.resend().await?
        }
        _ => false,
    };
    wait_response(state, id, wait, sent).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::handlers::messages) struct RegisterRequest {
    /// Client-generated UUIDv4; a repeat with the same id never pays again.
    operation_id: String,
    /// The most registering may cost, routing fee included.
    max_total_msat: u64,
}

/// `POST /api/v1/relay/register`: ask the configured relay, once, to take
/// messages for this node. The owner's own act: nothing registers by itself.
pub(in crate::handlers::messages) async fn register(
    auth: MeteredSpend,
    State(state): State<Arc<AppState>>,
    Json(req): Json<RegisterRequest>,
) -> Result<Json<ComposeResponse>, ApiError> {
    owner_only(&auth)?;
    let relay = client(&state)
        .map(|client| client.relay)
        .ok_or_else(|| refuse("relay_not_configured", "no relay is set in [relay] client_relay"))?;
    let id = operation_id(Some(&req.operation_id))?;
    let price = relay_price(&state, &relay, KIND_RELAY_REGISTER).await?;
    caps::check_payment(&state, price, None, Some(req.max_total_msat))?;
    let binding_id: [u8; 16] = rand::random();
    // No contact is sponsored: every sender pays the relay for its own deposit.
    let sponsored_root = [0u8; 32];
    let body = serde_json::json!({
        "binding_id": binding_id,
        "quota_bytes": BINDING_QUOTA_BYTES,
        "ttl_max_secs": BINDING_TTL_SECS,
        "depositor_whitelist_root": sponsored_root,
        "created_at": chrono::Utc::now().timestamp(),
    });
    control(&state, &id, &relay, KIND_RELAY_REGISTER, "register", body, Some(price), None, None).await
}
