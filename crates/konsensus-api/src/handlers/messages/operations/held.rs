//! Sender-held delivery ("deliver when reachable", `message_held_delivery_v1`).
//!
//! A compose with `deliver_when_reachable: true` to an offline contact seals
//! the message once (the ratchet advances at hold time and the message id is
//! fixed), keeps it unpaid in this node's outbox as `held`, and makes no
//! Lightning call. The recovery sweep leaves `held` only in three ways:
//!
//! - the deadline passes: terminal, unpaid `expired_unpaid`;
//! - the contact is connected and its fresh price breaks a cap consented at
//!   compose: terminal, unpaid `abandoned`;
//! - the contact is connected and its fresh price fits every cap: `held →
//!   paying` under the operation lock and version CAS, then the ordinary paid
//!   path (one payment, the sealed envelope, ACK-bound completion).
//!
//! No unpaid envelope leaves this node. A missing fresh price keeps the
//! operation `held`; a payment that was positively not dispatched returns it
//! to `held`. Mainnet never advertises, accepts or spends held delivery.
use super::*;
use crate::state::PeerLightningKey;

pub const CAPABILITY: &str = "message_held_delivery_v1";
/// Sender `held` lifetime (design §4: 72 h, then `expired_unpaid`).
pub(crate) const HELD_TTL_MS: i64 = 72 * 60 * 60 * 1000;
/// `held` operations per (sender, recipient); the next one is refused.
pub(crate) const HELD_PER_PEER: u64 = 100;
/// `held` operations per sender node.
pub(crate) const HELD_PER_NODE: u64 = 1_000;

/// The first-contact refusal held delivery reuses: without a prior settled
/// admission (and a session and verified Lightning key) the contact must be
/// online to quote.
const F1_REFUSAL: &str = "Recipient is offline. A first-contact quote needs a connected node.";

/// Caps consented at compose, enforced again at `held → paying`.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct HeldTerms {
    /// All-in ceiling: message price plus the enforced routing-fee ceiling.
    pub(super) max_total_msat: u64,
    /// Recipient amount ceiling, when the caller gave one.
    #[serde(default)]
    pub(super) max_recipient_msat: Option<u64>,
    /// Routing-fee ceiling the caller asked for (None: the node's policy).
    #[serde(default)]
    pub(super) max_routing_fee_msat: Option<u64>,
    /// The plaintext cache entry, already encrypted under the cache key, kept
    /// until the paid envelope exists so this node can still show it.
    #[serde(default)]
    pub(super) plaintext_cache: Option<Vec<u8>>,
}

/// Held delivery is offered on the test networks only; an unknown network
/// fails closed.
pub(crate) fn network_allows(state: &AppState) -> bool {
    matches!(state.introduction.network.as_deref(), Some("signet" | "regtest" | "testnet"))
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Refusals that need no lookup, made before anything else in compose.
pub(crate) fn check_opt_in(state: &AppState, req: &ComposeRequest) -> Result<(), ApiError> {
    if !network_allows(state) {
        return Err(ApiError::BadRequest(
            "deliver_when_reachable is not available on this network; nothing was held or paid".into(),
        ).with_reason("held_delivery_unavailable"));
    }
    if req.is_room
        || !matches!(req.kind, konsensus_core::kind::KIND_CHAT | konsensus_core::kind::KIND_FILE_REF)
    {
        return Err(ApiError::BadRequest(
            "deliver_when_reachable covers one contact's chat and file messages only; nothing was held or paid".into(),
        ).with_reason("held_kind_unsupported"));
    }
    Ok(())
}

fn admission_lock(state: &AppState) -> &tokio::sync::Mutex<()> {
    &state.message_runtime.held_admission
}

/// A hold whose row was written but whose message was never sealed (a write
/// failed, or the node stopped, after the row and before the sealed draft
/// was saved). It is `prepared` with its deadline but without a draft or any
/// payment evidence: it is not held-origin ([`origin`]), nothing pays or
/// sends it, and a retry of the same request finishes the hold.
pub(super) fn unsealed(op: &OutboxOperation, digest: &str) -> bool {
    op.state == "prepared"
        && op.request_hash == digest
        && op.held_until.is_some()
        && op.message_id.is_none()
        && op.payment_hash.is_none()
        && op.admission_payment_hash.is_none()
        && op.settled_msat == 0
        && op.readmission_msat == 0
        && recovery(op).is_ok_and(|data| {
            data.held.is_some()
                && data.draft.is_none()
                && !data.dispatched
                && !data.admission_pending
                && !data.envelope_ready
                && data.settlement.is_none()
        })
}

/// Hold a new operation for an offline contact. Caller holds the operation
/// lock; `existing` is this id's row, which is either absent or
/// [`unsealed`].
#[allow(clippy::too_many_arguments)]
pub(super) async fn compose(
    auth: MeteredSpend,
    state: Arc<AppState>,
    req: ComposeRequest,
    references: Vec<MessageId>,
    peer: NodeId,
    id: String,
    digest: String,
    existing: Option<OutboxOperation>,
) -> Result<Json<ComposeResponse>, ApiError> {
    check_opt_in(&state, &req)?;
    if auth.is_metered() {
        // A paired caller's budget reservation cannot yet be carried across
        // a delayed spend; refuse before any row, reservation or payment.
        return Err(ApiError::Forbidden(
            "deliver_when_reachable needs the owner's key in this version; nothing was held or paid".into(),
        ).with_reason("held_delivery_owner_only"));
    }
    let max_total_msat = req.max_total_msat.ok_or_else(|| ApiError::PriceCapExceeded(
        "deliver_when_reachable needs max_total_msat, the most this message may cost when it is sent; \
         nothing was held or paid".into(),
    ).with_reason("total_cap_required"))?;
    let max_recipient_msat = match &req.max_recipient_msat {
        Some(per) => Some(*per.get(&peer.to_hex())
            .ok_or_else(|| ApiError::PriceCapExceeded("recipient cap missing".into()))?),
        None => None,
    };
    let terms = HeldTerms {
        max_total_msat,
        max_recipient_msat,
        max_routing_fee_msat: req.max_routing_fee_msat,
        plaintext_cache: None,
    };
    // A new hold keeps the admission guard until its row is saved `held`:
    // the queue counts `held` rows only, so a concurrent new hold must not
    // pass the queue gate while this one is still `prepared`.
    let (mut op, _admitted) = match existing {
        // A retry that finishes a hold whose row exists but whose message was
        // never sealed. That hold passed the gates in [`admit`] when its row was
        // written, and the ratchet may already have advanced for it, so they
        // are not run again: a fuller queue or a higher last known price must
        // not leave a row that no retry can finish and no sweep can pay or
        // expire. Delivery re-quotes and enforces the consented caps, and
        // nothing has been paid. Only a missing session ends it, unpaid.
        Some(op) if unsealed(&op, &digest) => {
            if !state.session_manager.can_send(&peer).await {
                return abandon_unsealed(&state, &peer, op).await;
            }
            (op, None)
        }
        Some(op) => return Err(mismatch(&op)),
        None => {
            let (op, guard) = admit(&auth, &state, &req, peer, id, digest, &terms).await?;
            (op, Some(guard))
        }
    };
    // Seal once: the ratchet advances here and the message id never changes.
    let message = state.session_manager.encrypt(&peer, req.plaintext.as_bytes()).await.map_err(|e| {
        ApiError::from_encrypt_failure(e, |e| ApiError::BadRequest(format!(
            "E2EE encryption failed (session may not be established): {e}"
        )))
    })?;
    let draft = konsensus_core::UkmEnvelopeBuilder::new(
        req.kind, *state.identity.node_id(), konsensus_core::Recipient::Node(peer),
        konsensus_crypto::ratchet_message_to_bytes(&message),
        PaymentProof::new([0; 32], [0; 32], 0),
    ).references(references).build();
    let plaintext_cache = state.plaintext_cipher.as_ref()
        .and_then(|cipher| cipher.encrypt(&draft.id.to_hex(), req.plaintext.as_bytes()).ok());
    op.state = "held".into();
    op.message_id = Some(draft.id.to_hex());
    encode(&mut op, &Recovery {
        caller: caller(&auth),
        admission_fee_msat: Some(0),
        draft: Some(draft),
        held: Some(HeldTerms { plaintext_cache, ..terms }),
        ..Default::default()
    })?;
    save(&state, &mut op).await?;
    tracing::info!(operation_id = %op.operation_id, peer = %peer, "message held until the contact is reachable");
    Ok(Json(response(&state.lightning_backend, &op, false)?))
}

/// The gates of a new hold, then its row. Contacts only: a prior settled,
/// recipient-bound admission and a ratchet session that can send. The
/// contact's Lightning key is learned again on every connection and dropped
/// from memory while it is offline, so an offline contact has none here; a
/// key known to be unbound (unsigned) refuses now, and delivery waits for a
/// verified key (see `deliver`). Then the last price this node knows against
/// the consented caps, and the held queue, before any row exists. The
/// returned guard is the admission lock; the caller keeps it until the row
/// is saved `held`, so the queue it checked cannot be overfilled.
async fn admit<'a>(
    auth: &MeteredSpend,
    state: &'a AppState,
    req: &ComposeRequest,
    peer: NodeId,
    id: String,
    digest: String,
    terms: &HeldTerms,
) -> Result<(OutboxOperation, tokio::sync::MutexGuard<'a, ()>), ApiError> {
    let f1 = || ApiError::BadRequest(F1_REFUSAL.into()).with_reason("held_needs_prior_admission");
    if !state.storage.has_settled_delivery_to(&peer.to_hex()).await.map_err(storage)?
        || !state.session_manager.can_send(&peer).await
        || matches!(state.peer_ln_pubkeys.lock().await.get(&peer), Some(PeerLightningKey::Unsigned))
    {
        return Err(f1());
    }
    // Only the principal is checked here: the routing-fee ceiling depends on
    // the channel at delivery (a direct channel to an offline contact is
    // inactive now), and delivery enforces the full all-in cap.
    let known = match state.peer_prices.get_discounted_peer_price(&peer, req.kind).await {
        Some(price) => price,
        None => state.pricing.get_price_msat(req.kind).await.map_err(crate::error::pricing_error)?,
    };
    let price = super::super::caps::payable(known);
    if terms.max_recipient_msat.is_some_and(|cap| price > cap) || price > terms.max_total_msat {
        return Err(ApiError::PriceCapExceeded(format!(
            "the contact's last known price {price} msat exceeds the consented cap; nothing was held or paid"
        )));
    }
    let admitted = admission_lock(state).lock().await;
    if state.storage.count_held_operations(Some(&peer.to_hex())).await.map_err(storage)? >= HELD_PER_PEER
        || state.storage.count_held_operations(None).await.map_err(storage)? >= HELD_PER_NODE
    {
        return Err(ApiError::OperationConflict("held_queue_full"));
    }
    // The row is written before the ratchet advances, so a failed write or a
    // stop after sealing never leaves a sealed message without its operation.
    // Until the sealed draft is saved it is `prepared` with no draft: nothing
    // pays or sends it, and a retry of this request finishes the hold.
    let mut op = OutboxOperation::prepared(id, peer.to_hex(), req.kind, digest);
    // The deadline is fixed when the row is first written.
    op.held_until = Some(op.created_at.saturating_add(HELD_TTL_MS));
    encode(&mut op, &Recovery {
        caller: caller(auth),
        admission_fee_msat: Some(0),
        held: Some(terms.clone()),
        ..Default::default()
    })?;
    if !state.storage.insert_outbox_operation(&op).await.map_err(storage)? {
        return Err(ApiError::Conflict("operation changed concurrently; read its current state".into()));
    }
    Ok((op, admitted))
}

/// An [`unsealed`] hold whose session is gone can never be sealed. It ends
/// terminal and unpaid (`abandoned`), so a later retry is refused rather
/// than paid as an ordinary send, and the sweep never sees it. It carries no
/// payment evidence and no budget reservation by construction.
///
/// Another writer may update the row between our read and this save. The row
/// is then read again, at most [`ABANDON_ATTEMPTS`] times in all: a row that
/// is still unsealed with no session is ended on its fresh version, one
/// already ended reports the same refusal, and any other row is reported in
/// its current state.
async fn abandon_unsealed(state: &AppState, peer: &NodeId, mut op: OutboxOperation) -> Result<Json<ComposeResponse>, ApiError> {
    let digest = op.request_hash.clone();
    for _ in 0..ABANDON_ATTEMPTS {
        let mut ended = op.clone();
        let mut data = recovery(&ended)?;
        queue_message_resolution(&mut data, 0, Some(0));
        data.execution_id = None;
        ended.state = "abandoned".into();
        ended.last_error = Some("held_session_lost: the session to the contact is gone; the message was never sealed".into());
        encode(&mut ended, &data)?;
        match save(state, &mut ended).await {
            Ok(()) => {
                drain_resolutions(state, &mut ended).await?;
                tracing::warn!(operation_id = %ended.operation_id, "unsealed hold ended unpaid: no session to the contact");
                return Err(session_lost());
            }
            Err(ApiError::Conflict(_)) => {}
            Err(e) => return Err(e),
        }
        let Some(fresh) = state.storage.get_outbox_operation(&op.operation_id).await.map_err(storage)? else {
            return Err(concurrent());
        };
        let can_send = state.session_manager.can_send(peer).await;
        match after_abandon_conflict(&fresh, &digest, can_send) {
            AbandonRetry::Abandon => op = fresh,
            AbandonRetry::AlreadyAbandoned => return Err(session_lost()),
            AbandonRetry::Current => return Err(contextual(concurrent(), &fresh)),
        }
    }
    let fresh = state.storage.get_outbox_operation(&op.operation_id).await.map_err(storage)?;
    Err(match fresh {
        Some(fresh) => contextual(concurrent(), &fresh),
        None => concurrent(),
    })
}

/// Saves [`abandon_unsealed`] tries before it reports the row as it is.
const ABANDON_ATTEMPTS: usize = 3;

/// What [`abandon_unsealed`] does with a row re-read after a lost save.
#[derive(Debug, PartialEq, Eq)]
enum AbandonRetry {
    /// Still unsealed and no session: end it on this version.
    Abandon,
    /// Another writer already ended it.
    AlreadyAbandoned,
    /// Anything else: report the row as it is now.
    Current,
}

fn after_abandon_conflict(fresh: &OutboxOperation, digest: &str, can_send: bool) -> AbandonRetry {
    if fresh.state == "abandoned" {
        AbandonRetry::AlreadyAbandoned
    } else if unsealed(fresh, digest) && !can_send {
        AbandonRetry::Abandon
    } else {
        AbandonRetry::Current
    }
}

fn session_lost() -> ApiError {
    ApiError::BadRequest(
        "The session to this contact is gone, so the held message was never sealed; it was ended and nothing was paid".into(),
    ).with_reason("held_session_lost")
}

fn concurrent() -> ApiError {
    ApiError::Conflict("operation changed concurrently; read its current state".into())
}

/// Where an execution whose message payment provably never dispatched returns
/// to: a held message goes back on hold, keeping its sealed draft, consented
/// caps, deadline and any re-admission it already settled, so the sweep
/// delivers it (paying the message only) or expires it, exactly once; any
/// other send returns to `prepared`.
pub(super) fn undispatched_state(op: &OutboxOperation, data: &Recovery) -> &'static str {
    if origin(op, data) && op.settled_msat == 0 {
        "held"
    } else {
        "prepared"
    }
}

/// A row that was held: it keeps its consented caps and its deadline for
/// life, whatever state an attempt to pay it left behind. Only a sealed hold
/// counts; an [`unsealed`] row is never put on hold without its draft.
pub(super) fn origin(op: &OutboxOperation, data: &Recovery) -> bool {
    data.held.is_some() && op.held_until.is_some() && data.draft.is_some()
}

/// The message payment is provably not made, from the row alone: never
/// dispatched and no payment hash recorded, or dispatched and definitively
/// failed at the wallet (the same hash and amount). A recorded payment hash
/// is payment evidence even without the dispatched flag; only the wallet can
/// clear it ([`rehold_if_unpaid`]). A settled re-admission does not count; it
/// stays recorded on the row.
pub(super) fn message_unpaid(op: &OutboxOperation, data: &Recovery) -> bool {
    op.settled_msat == 0
        && !data.admission_pending
        && !data.envelope_ready
        && ((!data.dispatched && op.payment_hash.is_none())
            || data.settlement.as_ref().is_some_and(|p| {
                p.direction == PaymentDirection::Outgoing
                    && matches!(p.status, PaymentStatus::Failed | PaymentStatus::Expired)
                    && op.payment_hash.as_deref() == Some(p.payment_hash.as_str())
                    && p.amount_msat == data.expected_msat
            }))
}

/// Put a held-origin row whose message is provably unpaid back on hold: its
/// sealed draft, caps, deadline and any recorded re-admission are kept, the
/// failed attempt's evidence is cleared, and the sweep owns it again.
pub(super) fn rehold(op: &mut OutboxOperation, data: &mut Recovery) {
    data.fee_ceiling_msat = 0;
    data.dispatched = false;
    data.settlement = None;
    data.envelope_ready = false;
    data.execution_id = None;
    op.payment_hash = None;
    op.state = "held".into();
}

/// A held-origin row an earlier attempt left `prepared` or `released`: put it
/// back on hold only when its message is proven unpaid. The row alone proves
/// it when it carries no payment evidence ([`message_unpaid`]). A recorded
/// payment hash is evidence, so the wallet is asked, as payment recovery asks
/// it: a matching failed or expired payment, or (with no dispatch recorded)
/// no such payment at all, is proof, and the row goes back on hold. A payment
/// the wallet holds settled or in flight is marked dispatched and left to
/// payment recovery, which completes it with the sealed message; any other
/// answer also leaves it to recovery. It is never paid again. Returns whether
/// the row changed (and was saved).
pub(super) async fn rehold_if_unpaid(state: &AppState, op: &mut OutboxOperation) -> Result<bool, ApiError> {
    let mut data = recovery(op)?;
    if !origin(op, &data) {
        return Ok(false);
    }
    if !message_unpaid(op, &data) {
        let Some(hash) = op.payment_hash.clone() else { return Ok(false) };
        let unpaid = if op.settled_msat != 0 || data.admission_pending || data.envelope_ready {
            false
        } else {
            match once::status(state, &hash, once::Payer::Message).await {
                Ok(once::Told::Is(details)) if details.payment_hash == hash
                    && details.amount_msat == data.expected_msat
                    && details.direction == PaymentDirection::Outgoing =>
                {
                    match details.status {
                        PaymentStatus::Failed | PaymentStatus::Expired => true,
                        PaymentStatus::Settled | PaymentStatus::Pending | PaymentStatus::InFlight => {
                            // The wallet holds this payment: recovery owns it.
                            data.dispatched = true;
                            false
                        }
                    }
                }
                Err(LightningError::PaymentNotFound(_)) => !data.dispatched,
                _ => false,
            }
        };
        if !unpaid {
            op.state = "payment_unknown".into();
            encode(op, &data)?;
            save(state, op).await?;
            return Ok(true);
        }
    }
    rehold(op, &mut data);
    encode(op, &data)?;
    save(state, op).await?;
    Ok(true)
}

/// A refusal on the consented caps, made before anything was dispatched. An
/// entry fee above what this node ever pays is not one: the contact may lower it
/// before the deadline, so the message stays held.
fn cap_refusal(error: &ApiError) -> bool {
    match error {
        ApiError::Reasoned { reason, .. } if *reason == super::super::compose::ADMISSION_ABOVE_LIMIT => false,
        ApiError::PriceCapExceeded(_) => true,
        ApiError::Reasoned { source, .. } | ApiError::RoutingFee { source, .. }
            | ApiError::AlreadyPaid { source, .. } => cap_refusal(source),
        _ => false,
    }
}

/// A held row carries no message payment evidence by construction. A
/// re-admission settled on an earlier attempt stays recorded on the row
/// (`readmission_msat`); it is a separate, finished act.
pub(super) fn unpaid(op: &OutboxOperation, data: &Recovery) -> bool {
    op.state == "held"
        && !data.dispatched
        && !data.admission_pending
        && data.settlement.is_none()
        && op.payment_hash.is_none()
        && op.settled_msat == 0
}

/// What earlier attempts already spent on re-admission, all-in, summed per
/// payment (`Recovery::readmission_spent_msat`). A row written before that
/// ledger existed falls back to the aggregate estimate; the larger of the two
/// is used, so the remaining budget is never overstated.
pub(super) fn readmission_spent(state: &AppState, op: &OutboxOperation, data: &Recovery) -> u64 {
    let principal = u64::try_from(op.readmission_msat).unwrap_or(u64::MAX);
    if principal == 0 {
        return 0;
    }
    let fee = data.readmission_fee_paid_msat
        .unwrap_or_else(|| state.lightning.routing_fee_policy().ceiling(principal, None));
    principal.saturating_add(fee).max(data.readmission_spent_msat)
}

/// Expire, refuse or deliver every held operation. Called by the recovery
/// sweep; an operation another task holds is left for the next sweep.
pub(super) async fn sweep(state: &Arc<AppState>) -> Result<(), ApiError> {
    for candidate in state.storage.list_held_operations().await.map_err(storage)? {
        let Ok(_guard) = operation_lock(state, &candidate.operation_id)?.try_lock_owned() else {
            continue;
        };
        if let Err(error) = advance(state, &candidate.operation_id).await {
            tracing::warn!(operation_id = %candidate.operation_id, %error, "held operation deferred");
        }
    }
    Ok(())
}

async fn advance(state: &Arc<AppState>, id: &str) -> Result<(), ApiError> {
    let Some(mut op) = state.storage.get_outbox_operation(id).await.map_err(storage)? else {
        return Ok(());
    };
    if op.state != "held" {
        return Ok(());
    }
    if op.held_until.is_none_or(|until| now_ms() >= until) {
        return finish_unpaid(state, &mut op, "expired_unpaid", "held_expired: the contact was not reachable before the deadline".into()).await;
    }
    // Mainnet (or an unknown network): a carried-over row is never spent.
    if !network_allows(state) {
        return Ok(());
    }
    let peer = NodeId::from_hex(&op.recipient).map_err(storage)?;
    if !state.transport.is_connected(&peer).await {
        return Ok(());
    }
    deliver(state, op, peer).await
}

/// Terminal and unpaid: `expired_unpaid` or `abandoned`. Any reservation is
/// released through the accounting queue.
async fn finish_unpaid(state: &AppState, op: &mut OutboxOperation, to: &str, reason: String) -> Result<(), ApiError> {
    let mut data = recovery(op)?;
    if !unpaid(op, &data) {
        return Err(storage("held operation carries payment evidence"));
    }
    queue_message_resolution(&mut data, 0, Some(0));
    data.execution_id = None;
    op.state = to.into();
    op.last_error = Some(reason);
    encode(op, &data)?;
    save(state, op).await?;
    drain_resolutions(state, op).await
}

async fn deliver(state: &Arc<AppState>, mut op: OutboxOperation, peer: NodeId) -> Result<(), ApiError> {
    let mut data = recovery(&op)?;
    let terms = data.held.clone().ok_or_else(|| storage("held operation without consented caps"))?;
    if data.draft.is_none() {
        return Err(storage("held operation without its sealed message"));
    }
    let kind = u16::try_from(op.kind).map_err(storage)?;
    // Pay only the contact's identity-bound key, learned on this connection.
    if !matches!(state.peer_ln_pubkeys.lock().await.get(&peer), Some(PeerLightningKey::Verified(_))) {
        return Ok(());
    }
    if !state.lightning.money_ready().await {
        return Ok(());
    }
    let Ok(tip) = crate::error::observe_tip(state).await else { return Ok(()) };
    // Re-quote: only R's fresh authenticated price; never the compose-time one.
    let Some(quoted) = state.peer_prices
        .get_fresh_discounted_peer_price(&peer, kind, tip.height(), super::super::compose::MAX_PRICE_AGE).await
    else {
        return Ok(());
    };
    let price = super::super::caps::payable(quoted);
    // A held message is never sent without its payment (D-1): a zero price is
    // no valid price. Stay held and re-quote; the deadline still applies.
    if price == 0 {
        return Ok(());
    }
    if !lightning_path_ready(state, price).await {
        return Ok(());
    }
    // A direct channel pins a zero routing fee only if it also carries any
    // admission this connection already quoted, as compose decides it
    // (`direct_admission_fits`); a held file is checked at its own price. If
    // it does not, the message is routed within the consented caps instead of
    // being refused on the direct channel at every sweep until the deadline.
    let direct = super::super::caps::direct_channel(state, &peer, &[price]).await
        && super::super::compose::held_admission_fits_direct(state, &peer, kind, price).await;
    let fee_cap = if direct { Some(0) } else { terms.max_routing_fee_msat };
    if terms.max_recipient_msat.is_some_and(|cap| price > cap) {
        return finish_unpaid(state, &mut op, "abandoned",
            format!("price_above_consent: the contact now asks {price} msat, above the recipient cap")).await;
    }
    // A re-admission settled on an earlier attempt already used part of the
    // consented total; only the rest is left for this message.
    let total_left = terms.max_total_msat.saturating_sub(readmission_spent(state, &op, &data));
    if super::super::caps::check_payment(state, price, fee_cap, Some(total_left)).is_err() {
        return finish_unpaid(state, &mut op, "abandoned",
            format!("price_above_consent: {price} msat plus the routing-fee ceiling exceeds the {total_left} msat left of max_total_msat {}", terms.max_total_msat)).await;
    }
    // held → paying: the only way to money, under the lock and version CAS.
    let execution_id = uuid::Uuid::new_v4().to_string();
    let operation = Operation { state: state.clone(), id: op.operation_id.clone(), execution_id: execution_id.clone() };
    let debit = Debit::unmetered()
        .with_fee_limit(fee_cap)
        .with_direct_channel(direct)
        .with_operation(operation.clone());
    data.execution_id = Some(execution_id);
    data.dispatched = false;
    data.settlement = None;
    data.reservation = None;
    data.envelope_ready = false;
    // The routing-fee ceiling this payment is authorized under, recorded
    // before dispatch (as an ordinary send records it with its draft), so
    // recovery of a settlement whose proof never returned still reports it.
    data.fee_ceiling_msat = debit.fee_limit(state, price);
    op.state = "paying".into();
    op.payment_hash = None;
    op.last_error = None;
    encode(&mut op, &data)?;
    save(state, &mut op).await?;
    // A re-admission may reprice a chat message from R's signed quote: that
    // price is held to the same per-message ceiling, before admission is paid.
    // A held file reference pays re-admission within the same consented total;
    // its own price counts against that total before admission is paid.
    // A re-admission quote that prices the message at zero is refused before
    // admission is paid: no admission is settled for a message left unsent.
    let confirmed_first_contact = data.spend_limits.as_ref().is_some_and(|l| l.confirmed_first_contact);
    let readmission = held_readmission(kind, total_left, terms.max_recipient_msat, confirmed_first_contact);
    let mut charge = super::super::compose::FirstContactCharge::for_operation(operation.clone());
    let paid = super::super::compose::create_metered_payment_proof(
        state, price, &peer, &debit, &readmission, Some(kind), &mut charge, Some(&tip),
    ).await;
    let (hash, preimage, amount) = match paid {
        // A re-admission quote can re-price the message to zero; a zero proof
        // is no payment, so the message is not sealed or sent and stays held.
        Ok((_, _, 0)) => return payment_failed(state, &operation, ApiError::NotDispatched(
            "the contact priced this held message at zero; it is sent only with a payment".into(),
        )).await,
        Ok(proof) => proof,
        Err(error) => return payment_failed(state, &operation, error).await,
    };
    let fee_ceiling = debit.fee_limit(state, amount).saturating_add(readmission.fee_ceiling_msat());
    // The paid commit also restores the plaintext cache entry kept with the
    // hold (see `restore_plaintext`).
    operation.settled_envelope(PaymentProof::new(hash, preimage, amount), fee_ceiling).await?;
    let delivered = operation.resend().await?;
    tracing::info!(operation_id = %operation.id, peer = %peer, amount_msat = amount, delivered,
        "held message paid on reconnect");
    Ok(())
}

/// Put a held message's plaintext cache entry on its paid envelope. The entry
/// was encrypted for the sealed message at hold time and kept with the hold,
/// because the envelope does not exist until the message is paid. It is
/// written whenever the paid envelope `id` has none, so a stop between the
/// paid commit and this write is repaired by recovery, and writing it again
/// changes nothing. Only an entry made for `id` is written: a handover
/// re-encryption gives the message a new id, saved with its own entry.
/// Best effort: a failure here never holds up the paid message.
pub(super) async fn restore_plaintext(state: &AppState, op: &OutboxOperation, data: &Recovery, id: &MessageId) {
    let Some(cache) = data.held.as_ref().and_then(|terms| terms.plaintext_cache.as_deref()) else { return };
    let Some(cipher) = state.plaintext_cipher.as_ref() else { return };
    if !origin(op, data) || op.message_id.as_deref() != Some(id.to_hex().as_str())
        || cipher.decrypt(&id.to_hex(), cache).is_err()
    {
        return;
    }
    let restored = match state.storage.get_message_plaintext(id).await {
        Ok(Some(_)) => Ok(()),
        Ok(None) => state.storage.store_message_plaintext(id, cache).await,
        Err(error) => Err(error),
    };
    if let Err(error) = restored {
        tracing::warn!(msg_id = %id, %error, "held message plaintext cache not restored; retried by recovery");
    }
}

/// Whether a payment of `amount` can leave now. Right after the contact
/// reconnects its direct channel is still being re-established; trying with
/// no usable channel at all fails at the wallet (an unpaid attempt, but a
/// recorded one), so wait for one. An inactive direct channel does not block
/// a routed payment over another usable channel. A backend that lists no
/// channels leaves it to the wallet.
async fn lightning_path_ready(state: &AppState, amount: u64) -> bool {
    let Ok(channels) = state.lightning.list_channels().await else { return false };
    if channels.is_empty() {
        return true;
    }
    let usable = |c: &&konsensus_core::traits::lightning::ChannelInfo| {
        c.active && c.is_channel_ready != Some(false) && c.outbound_capacity_msat.is_some_and(|cap| cap >= amount)
    };
    // Any usable channel can carry the payment: the direct one once it is
    // re-established, or another that routes to the contact meanwhile.
    channels.iter().any(|c| usable(&c))
}

/// The payment did not settle. Positive evidence of non-dispatch returns the
/// operation to `held`; anything else stays unresolved for payment recovery
/// and is never paid again.
async fn payment_failed(state: &AppState, operation: &Operation, error: ApiError) -> Result<(), ApiError> {
    let mut op = operation.load().await?;
    if op.state != "paying" {
        return Ok(());
    }
    let mut data = recovery(&op)?;
    // The message payment was never dispatched. A re-admission this attempt
    // settled stays recorded on the row and is never paid again.
    if !data.dispatched && !data.admission_pending && data.settlement.is_none() && op.settled_msat == 0 {
        data.execution_id = None;
        data.fee_ceiling_msat = 0;
        op.payment_hash = None;
        if cap_refusal(&error) {
            // A fresh quote (or re-admission quote) above a consented cap is
            // terminal and unpaid, as at the sweep's own re-quote.
            op.state = "held".into();
            encode(&mut op, &data)?;
            return finish_unpaid(state, &mut op, "abandoned", format!("price_above_consent: {error}")).await;
        }
        op.state = "held".into();
    } else {
        op.state = "payment_unknown".into();
    }
    op.last_error = Some(error.to_string());
    encode(&mut op, &data)?;
    save(state, &mut op).await
}

/// How a held message pays admission again at delivery. Delivery is a
/// background sweep of a message consented at compose, so its spend is
/// authorized by the operation, never by an open first-contact approval
/// (which only the owner's next send may use).
fn held_readmission(
    kind: u16,
    total_left: u64,
    message_ceiling: Option<u64>,
    confirmed_first_contact: bool,
) -> super::super::compose::Readmission {
    let readmission = super::super::compose::Readmission::for_cap(Some(total_left))
        .with_message_ceiling(message_ceiling)
        .requiring_paid_message()
        .with_basis(crate::pairing::ReadmissionBasis::Operation { confirmed_first_contact });
    if kind == konsensus_core::kind::KIND_CHAT { readmission } else { readmission.allow_non_chat_within_cap() }
}

#[cfg(test)]
mod readmission_basis_tests {
    use super::*;
    use crate::pairing::ReadmissionBasis;

    #[test]
    fn held_delivery_readmits_as_its_operation_never_as_a_send() {
        for kind in [konsensus_core::kind::KIND_CHAT, konsensus_core::kind::KIND_FILE_REF] {
            assert_eq!(
                held_readmission(kind, 10_000, Some(2_000), false).basis(),
                ReadmissionBasis::Operation { confirmed_first_contact: false },
                "kind {kind}"
            );
        }
        assert_eq!(
            held_readmission(konsensus_core::kind::KIND_CHAT, 10_000, None, true).basis(),
            ReadmissionBasis::Operation { confirmed_first_contact: true },
        );
    }
}

#[cfg(test)]
mod node_state_isolation_tests {
    use super::*;
    use crate::test_common::independent_test_state as test_state;

    #[tokio::test]
    async fn held_queue_admission_is_isolated_between_app_states() {
        let a = test_state();
        let b = test_state();
        let _held = admission_lock(&a).lock().await;
        let a_clone = (*a).clone();
        assert!(admission_lock(&a_clone).try_lock().is_err());
        assert!(
            admission_lock(&b).try_lock().is_ok(),
            "A's held queue admission must not block B's queue"
        );
    }
}

#[cfg(test)]
mod abandon_conflict_tests {
    use super::*;
    use crate::test_common::independent_test_state as test_state;

    fn peer() -> NodeId {
        NodeId::from_hex(&"11".repeat(32)).unwrap()
    }

    /// An unsealed hold's row, saved, and the copy a retry read before it.
    async fn unsealed_row(state: &AppState) -> OutboxOperation {
        let mut op = OutboxOperation::prepared(
            uuid::Uuid::new_v4().to_string(),
            peer().to_hex(),
            konsensus_core::kind::KIND_CHAT,
            "digest".into(),
        );
        op.held_until = Some(op.created_at.saturating_add(HELD_TTL_MS));
        encode(&mut op, &Recovery {
            admission_fee_msat: Some(0),
            held: Some(HeldTerms {
                max_total_msat: 50_000,
                max_recipient_msat: None,
                max_routing_fee_msat: None,
                plaintext_cache: None,
            }),
            ..Default::default()
        }).unwrap();
        assert!(state.storage.insert_outbox_operation(&op).await.unwrap());
        assert!(unsealed(&op, "digest"));
        op
    }

    /// Another writer updates the row after the retry read it.
    async fn late_write(state: &AppState, read: &OutboxOperation, change: impl FnOnce(&mut OutboxOperation)) {
        let mut row = read.clone();
        change(&mut row);
        save(state, &mut row).await.unwrap();
    }

    fn reason(e: &ApiError) -> Option<&'static str> {
        match e { ApiError::Reasoned { reason, .. } => Some(reason), _ => None }
    }

    #[tokio::test]
    async fn a_lost_save_on_a_row_still_unsealed_ends_it_on_the_fresh_version() {
        let state = test_state();
        let read = unsealed_row(&state).await;
        late_write(&state, &read, |_| {}).await;
        let Err(e) = abandon_unsealed(&state, &peer(), read.clone()).await else { panic!("the retry must refuse") };
        assert_eq!(reason(&e), Some("held_session_lost"), "{e:?}");
        let row = state.storage.get_outbox_operation(&read.operation_id).await.unwrap().unwrap();
        assert_eq!(row.state, "abandoned", "{row:?}");
        assert_eq!(row.version, read.version + 2, "one late write, then ours: {row:?}");
    }

    #[tokio::test]
    async fn a_lost_save_on_a_row_another_writer_ended_reports_the_session_lost() {
        let state = test_state();
        let read = unsealed_row(&state).await;
        late_write(&state, &read, |op| op.state = "abandoned".into()).await;
        let Err(e) = abandon_unsealed(&state, &peer(), read.clone()).await else { panic!("the retry must refuse") };
        assert_eq!(reason(&e), Some("held_session_lost"), "{e:?}");
        let row = state.storage.get_outbox_operation(&read.operation_id).await.unwrap().unwrap();
        assert_eq!(row.version, read.version + 1, "not written again: {row:?}");
    }

    #[tokio::test]
    async fn a_lost_save_on_a_row_that_moved_on_reports_its_current_state() {
        let state = test_state();
        let read = unsealed_row(&state).await;
        late_write(&state, &read, |op| op.state = "released".into()).await;
        let Err(e) = abandon_unsealed(&state, &peer(), read.clone()).await else { panic!("the retry must refuse") };
        match &e {
            ApiError::Operation { state, .. } => assert_eq!(state, "released", "{e:?}"),
            other => panic!("expected the row's current state, got {other:?}"),
        }
        let row = state.storage.get_outbox_operation(&read.operation_id).await.unwrap().unwrap();
        assert_eq!(row.state, "released", "left as the other writer saved it: {row:?}");
    }

    #[test]
    fn the_re_read_row_decides_what_follows() {
        let mut op = OutboxOperation::prepared("id".into(), peer().to_hex(), konsensus_core::kind::KIND_CHAT, "digest".into());
        op.held_until = Some(1);
        encode(&mut op, &Recovery {
            held: Some(HeldTerms { max_total_msat: 1, max_recipient_msat: None, max_routing_fee_msat: None, plaintext_cache: None }),
            ..Default::default()
        }).unwrap();
        assert_eq!(after_abandon_conflict(&op, "digest", false), AbandonRetry::Abandon);
        assert_eq!(after_abandon_conflict(&op, "digest", true), AbandonRetry::Current, "the session is back");
        assert_eq!(after_abandon_conflict(&op, "other", false), AbandonRetry::Current);
        op.state = "abandoned".into();
        assert_eq!(after_abandon_conflict(&op, "digest", false), AbandonRetry::AlreadyAbandoned);
        op.state = "held".into();
        assert_eq!(after_abandon_conflict(&op, "digest", false), AbandonRetry::Current);
    }
}
