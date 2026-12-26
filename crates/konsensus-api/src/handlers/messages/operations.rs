//! Durable single-recipient compose operations. Recovery never dispatches money,
//! except a held message (deliver when reachable) whose recipient is back: that
//! is paid once, at the re-quoted price and within the sender's caps.
use super::compose::{ComposeRequest, ComposeResponse};
use crate::handlers::payments::once;
use crate::{
    error::ApiError,
    metered::{Debit, MeteredSpend},
    spend_budget::Reservation,
    state::AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use konsensus_core::{
    traits::lightning::{LightningError, PaymentDetails, PaymentDirection, PaymentStatus},
    MessageId, NodeId, PaymentProof, UkmEnvelope,
};
use konsensus_storage::OutboxOperation;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{atomic::{AtomicBool, Ordering}, Arc, Weak},
    time::Duration,
};

pub(crate) mod held;

/// The caller's caps of the try that paid (or may still pay) an operation, kept
/// for every later spend on it. A request made after it is paid may carry other
/// caps: they change nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct SpendLimits {
    /// All-in ceiling: every payment of this operation plus its fee.
    max_total_msat: Option<u64>,
    /// This recipient's ceiling, when the caller gave one.
    max_recipient_msat: Option<u64>,
    /// Routing-fee ceiling per payment (None: the node's policy).
    max_routing_fee_msat: Option<u64>,
    /// A try was a confirmed first contact: it consumed the owner's
    /// one-time approval for this recipient, whose total is `max_total_msat`.
    /// A recovery re-admission is inside that approved act (never a new
    /// approval's). Saved by the node, never read from a request.
    #[serde(default)]
    confirmed_first_contact: bool,
}

impl SpendLimits {
    /// The caps of a new try, which is the consent it pays under. An approved
    /// first contact stays within the total the owner approved for it.
    fn of_try(before: Option<&Self>, req: &ComposeRequest, peer: &NodeId) -> Self {
        let mut limits = Self::of(req, peer);
        if let Some(approved) = before.filter(|limits| limits.confirmed_first_contact) {
            limits.confirmed_first_contact = true;
            limits.max_total_msat = limits.max_total_msat.into_iter().chain(approved.max_total_msat).min();
        }
        limits
    }
    /// The cap of an operation, all-in, over everything it pays. `None` when
    /// neither a total nor one for the recipient was named.
    fn cap(&self) -> Option<u64> {
        self.max_total_msat.into_iter().chain(self.max_recipient_msat).min()
    }
    fn of(req: &ComposeRequest, peer: &NodeId) -> Self {
        Self {
            max_total_msat: req.max_total_msat,
            max_recipient_msat: req.max_recipient_msat.as_ref().and_then(|caps| caps.get(&peer.to_hex()).copied()),
            max_routing_fee_msat: req.max_routing_fee_msat,
            confirmed_first_contact: false,
        }
    }
}

/// Envelope counters before one re-admission attempt (see
/// `Recovery::readmission_attempt`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct ReadmissionAttempt {
    readmissions: u8,
    link: Option<u64>,
    readmitted: usize,
    dispatches: u32,
}

impl ReadmissionAttempt {
    fn of(data: &Recovery) -> Self {
        Self {
            readmissions: data.envelope_readmissions,
            link: data.envelope_readmission_link,
            readmitted: data.envelope_readmitted_at_ms.len(),
            dispatches: data.readmission_dispatches,
        }
    }
    /// Give the attempt back when it bought nothing: no dispatch since.
    fn settle(&self, data: &mut Recovery) {
        if data.readmission_dispatches <= self.dispatches {
            data.envelope_readmissions = self.readmissions;
            data.envelope_readmission_link = self.link;
            data.envelope_readmitted_at_ms.truncate(self.readmitted);
        }
        data.readmission_attempt = None;
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Recovery {
    /// Admissions bought again for this already-paid envelope after the
    /// recipient refused it with `admission_required`, whatever became of
    /// them (at most [`MAX_ENVELOPE_READMISSIONS`]).
    #[serde(default)]
    envelope_readmissions: u8,
    /// Of those, the ones the recipient answered by refusing the same
    /// envelope again on the same link (at most
    /// [`MAX_UNPRODUCTIVE_READMISSIONS`]). One lost to a link drop is not.
    #[serde(default)]
    envelope_unproductive_readmissions: u8,
    /// The id ([`link_ids`]) of the link the last such admission was bought
    /// on: one re-admission per link.
    #[serde(default)]
    envelope_readmission_link: Option<u64>,
    /// When each of those admissions was bought (unix ms): counted per peer
    /// against [`MAX_PEER_READMISSIONS_PER_HOUR`].
    #[serde(default)]
    envelope_readmitted_at_ms: Vec<u64>,
    /// The link (as `envelope_readmission_link`) whose refusal after its
    /// re-admission was already counted unproductive: counted once per link.
    #[serde(default)]
    envelope_unproductive_link: Option<u64>,
    /// Re-admission payments for this envelope that reached the wallet
    /// (started, not proven undispatched). An attempt that leaves it unchanged
    /// bought nothing and is not counted against any limit.
    #[serde(default)]
    readmission_dispatches: u32,
    /// The counters as they were before the re-admission attempt now
    /// counted, saved with the count. Cleared once that attempt's outcome is
    /// known; one still set on entry was cut off (a crash), and is rolled
    /// back unless it dispatched.
    #[serde(default)]
    readmission_attempt: Option<ReadmissionAttempt>,
    /// The caps of the last try that could pay: the one that paid, once the
    /// message is paid. Every later spend recovering this envelope is held to
    /// them; an operation without them spends nothing more.
    #[serde(default)]
    spend_limits: Option<SpendLimits>,
    /// The send may not buy admission again (`ComposePolicy::may_readmit`), so
    /// neither may the recovery of its paid envelope.
    #[serde(default)]
    readmission_forbidden: bool,
    /// Caps consented to by a `deliver_when_reachable` compose (`held`).
    #[serde(default)]
    held: Option<held::HeldTerms>,
    /// Routing-fee ceiling authorized for the admission now in flight.
    #[serde(default)]
    admission_fee_ceiling_msat: u64,
    /// Every settled re-admission, all-in, summed per payment: its principal
    /// plus its actual fee, or the fee ceiling authorized for it when the
    /// backend does not report the fee.
    #[serde(default)]
    readmission_spent_msat: u64,
    /// Original offer binding, retained with caller provenance for closing.
    #[serde(default)]
    call_offer: Option<String>,
    /// Call/sequence binding survives missing plaintext caches and recovery.
    #[serde(default)]
    call_block: Option<(String, u32)>,
    /// A terminal pre-payment refusal, retained for polling and duplicate POSTs.
    #[serde(default)]
    call_price_changed: bool,
    /// Clear only after durable termination and hold release both succeeded.
    #[serde(default)]
    call_cleanup_done: bool,
    caller: Option<String>,
    #[serde(default)]
    execution_id: Option<String>,
    #[serde(default)]
    budget_admission_msat: u64,
    draft: Option<UkmEnvelope>,
    #[serde(default)]
    envelope_ready: bool,
    /// The sealed envelope is a free call reply, saved before its call
    /// transition: recovery sends it, a failure never resets it to unsent.
    #[serde(default)]
    free_reply: bool,
    /// The call a sealed free reply answers, saved with it so recovery checks
    /// that exact call. Absent on replies saved before it was recorded.
    #[serde(default)]
    free_reply_call: Option<String>,
    /// The saved free reply's call moved on without it: withdrawn for good,
    /// never queued. The operation is abandoned; the envelope is kept.
    #[serde(default)]
    free_reply_withdrawn: bool,
    /// Whether the saved free reply's transition happened cannot be
    /// established: kept, never queued, reported unresolved.
    #[serde(default)]
    free_reply_unresolved: bool,
    dispatched: bool,
    expected_msat: u64,
    settlement: Option<PaymentDetails>,
    /// Provenance of the stored message fee; legacy/backend-switched records are unknown.
    #[serde(default)]
    ldk_fee_evidence: bool,
    reservation: Option<Reservation>,
    fee_ceiling_msat: u64,
    admission_msat: u64,
    admission_fee_msat: Option<u64>,
    /// Reporting only; independent of per-attempt budget fee reconciliation.
    #[serde(default)]
    admission_fee_paid_msat: Option<u64>,
    /// Every settled first-contact admission, all-in, summed per payment as
    /// `readmission_spent_msat` is.
    #[serde(default)]
    admission_spent_msat: u64,
    /// Reporting only; old records with re-admission have unknown fees.
    #[serde(default)]
    readmission_fee_paid_msat: Option<u64>,
    /// Retained receipt after recovery evidence is compacted.
    #[serde(default)]
    compacted_fee_paid_msat: Option<u64>,
    #[serde(default)]
    admission_pending: bool,
    #[serde(default)]
    admission_expected_msat: u64,
    #[serde(default)]
    admission_is_readmission: bool,
    #[serde(default)]
    admission_reservation: Option<Reservation>,
    #[serde(default)]
    budget_resolutions: Vec<BudgetResolution>,
}

#[derive(Clone, Serialize, Deserialize)]
struct BudgetResolution {
    reservation: Reservation,
    #[serde(default)]
    payment_failed: bool,
    // None keeps the full liability when any fee is unknown.
    actual_msat: Option<u64>,
}

fn storage(e: impl std::fmt::Display) -> ApiError {
    ApiError::Storage(format!("outbox operation: {e}"))
}
fn recovery(op: &OutboxOperation) -> Result<Recovery, ApiError> {
    if op.recovery.is_empty() && op.operation_id.starts_with("legacy:") {
        return Ok(Recovery::default());
    }
    serde_json::from_slice(&op.recovery).map_err(storage)
}
fn encode(op: &mut OutboxOperation, data: &Recovery) -> Result<(), ApiError> {
    op.accounting_pending = data.reservation.is_some()
        || data.admission_reservation.is_some()
        || data.admission_pending
        || !data.budget_resolutions.is_empty()
        || (op.kind == i64::from(konsensus_core::kind::KIND_CALL_BLOCK)
            && data.call_price_changed && !data.call_cleanup_done);
    op.recovery = serde_json::to_vec(data).map_err(storage)?;
    Ok(())
}
async fn save(state: &AppState, op: &mut OutboxOperation) -> Result<(), ApiError> {
    op.updated_at = chrono::Utc::now().timestamp_millis();
    if !state
        .storage
        .update_outbox_operation(op)
        .await
        .map_err(storage)?
    {
        return Err(ApiError::Conflict(
            "operation changed concurrently; read its current state".into(),
        ));
    }
    op.version += 1;
    Ok(())
}
fn caller(auth: &MeteredSpend) -> Option<String> {
    auth.user
        .pairing
        .as_ref()
        .map(|p| format!("{}:{}", p.client_id, p.epoch))
}
pub(crate) fn operation_id(id: Option<&str>) -> Result<String, ApiError> {
    let id = match id {
        Some(s) => uuid::Uuid::parse_str(s)
            .map_err(|_| ApiError::BadRequest("operation_id must be a UUIDv4".into()))?,
        None => uuid::Uuid::new_v4(),
    };
    if id.get_version_num() != 4 || id.get_variant() != uuid::Variant::RFC4122 {
        return Err(ApiError::BadRequest("operation_id must be a UUIDv4".into()));
    }
    Ok(id.to_string())
}
// Weak entries are pruned and the live map is bounded; no permanent UUID lock leak.
fn operation_lock(state: &AppState, id: &str) -> Result<Arc<tokio::sync::Mutex<()>>, ApiError> {
    let key = id.to_owned();
    let mutex = {
        let mut locks = state
            .message_runtime
            .operation_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        locks.retain(|_, v| v.strong_count() > 0);
        if let Some(existing) = locks.get(&key).and_then(Weak::upgrade) {
            existing
        } else {
            if locks.len() >= 1024 {
                return Err(ApiError::TooManyRequests(
                    "too many active operations".into(),
                ));
            }
            let mutex = Arc::new(tokio::sync::Mutex::new(()));
            locks.insert(key, Arc::downgrade(&mutex));
            mutex
        }
    };
    Ok(mutex)
}
async fn lock(state: &AppState, id: &str) -> Result<tokio::sync::OwnedMutexGuard<()>, ApiError> {
    Ok(operation_lock(state, id)?.lock_owned().await)
}

/// Durable handle for one execution. Message and admission attempts keep separate identities.
#[derive(Clone)]
pub(crate) struct Operation {
    state: Arc<AppState>,
    pub(crate) id: String,
    execution_id: String,
}
// Cancellation before the first wallet poll proves non-dispatch. Complete
// that rollback under the operation lock, fenced to the same execution.
struct DispatchRollback {
    operation: Operation,
    polled: Arc<AtomicBool>,
    armed: bool,
}

impl Drop for DispatchRollback {
    fn drop(&mut self) {
        if !self.armed || self.polled.load(Ordering::Acquire) {
            return;
        }
        let operation = self.operation.clone();
        tokio::spawn(async move {
            let result: Result<(), ApiError> = async {
                let _guard = lock(&operation.state, &operation.id).await?;
                let mut op = operation.load().await?;
                let mut data = recovery(&op)?;
                if !data.dispatched {
                    return Ok(());
                }
                data.dispatched = false;
                op.payment_hash = None;
                encode(&mut op, &data)?;
                save(&operation.state, &mut op).await
            }.await;
            if let Err(error) = result {
                tracing::warn!(%error, "unsubmitted payment rollback failed");
            }
        });
    }
}

/// The re-admission counters' drop guard, as [`DispatchRollback`] is the
/// dispatch flag's: a re-admission call dropped after counting its attempt
/// gives it back under the same lock, unless it dispatched. An admission still
/// pending on the operation is left for the next call, which resolves it
/// first and then settles the attempt.
struct ReadmissionRollback {
    state: Arc<AppState>,
    id: String,
    attempt: Option<ReadmissionAttempt>,
}

impl Drop for ReadmissionRollback {
    fn drop(&mut self) {
        let Some(attempt) = self.attempt.take() else { return };
        let (state, id) = (Arc::clone(&self.state), self.id.clone());
        tokio::spawn(async move {
            let result: Result<(), ApiError> = async {
                let _guard = lock(&state, &format!("admission-resend:{id}")).await?;
                let Some(mut op) = state.storage.get_outbox_operation(&id).await.map_err(storage)? else { return Ok(()) };
                let mut data = recovery(&op)?;
                if data.readmission_attempt.as_ref() != Some(&attempt) || data.admission_pending {
                    return Ok(());
                }
                attempt.settle(&mut data);
                encode(&mut op, &data)?;
                save(&state, &mut op).await
            }.await;
            if let Err(error) = result {
                tracing::warn!(%error, "re-admission attempt rollback failed");
            }
        });
    }
}

impl Operation {
    pub(crate) fn reservation_link(&self, readmission: bool) -> crate::spend_budget::OperationReservationLink {
        crate::spend_budget::OperationReservationLink {
            operation_id: self.id.clone(), execution_id: self.execution_id.clone(), readmission,
        }
    }
    async fn load(&self) -> Result<OutboxOperation, ApiError> {
        let op = self
            .state
            .storage
            .get_outbox_operation(&self.id)
            .await
            .map_err(storage)?
            .ok_or_else(|| storage("missing operation"))?;
        if recovery(&op)?.execution_id.as_deref() != Some(self.execution_id.as_str()) {
            return Err(ApiError::PaymentUnresolved(
                "operation execution was superseded; recovery owns its reservation".into(),
            ));
        }
        Ok(op)
    }
    pub(crate) async fn resend(&self) -> Result<bool, ApiError> {
        let op = self.load().await?;
        if op.state == "acked" {
            return Ok(true);
        }
        resend(&self.state, &op, None).await
    }
    /// `first_contact_cap`: the send consumed the owner's first-contact
    /// approval and is held to this total, which covers earlier tries
    /// too; saved with this try's caps.
    pub(crate) async fn attach_debit(&self, debit: &Debit, first_contact_cap: Option<u64>) -> Result<(), ApiError> {
        let mut op = self.load().await?;
        let mut data = recovery(&op)?;
        if let (Some(cap), Some(limits)) = (first_contact_cap, data.spend_limits.as_mut()) {
            limits.confirmed_first_contact = true;
            limits.max_total_msat = Some(cap);
        }
        data.reservation = debit.reservation();
        data.budget_admission_msat = 0;
        data.admission_fee_msat = Some(0);
        encode(&mut op, &data)?;
        save(&self.state, &mut op).await
    }
    pub(crate) async fn admission_started(
        &self,
        hash: String,
        amount: u64,
        readmission: bool,
        debit: &Debit,
    ) -> Result<(), ApiError> {
        let mut op = self.load().await?;
        let mut data = recovery(&op)?;
        op.admission_payment_hash = Some(hash);
        data.admission_pending = true;
        data.admission_expected_msat = amount;
        data.admission_fee_ceiling_msat = debit.fee_limit(&self.state, amount);
        data.admission_is_readmission = readmission;
        if readmission {
            data.readmission_dispatches = data.readmission_dispatches.saturating_add(1);
        }
        data.admission_reservation = debit.reservation();
        encode(&mut op, &data)?;
        save(&self.state, &mut op).await
    }
    pub(crate) async fn admission_not_dispatched(&self) -> Result<(), ApiError> {
        let mut op = self.load().await?;
        let mut data = recovery(&op)?;
        if data.admission_is_readmission {
            data.readmission_dispatches = data.readmission_dispatches.saturating_sub(1);
            if let Some(reservation) = data.admission_reservation.clone() {
                queue_resolution(&mut data, reservation, Some(0));
            }
        } else {
            queue_message_resolution(&mut data, 0, Some(0));
        }
        data.admission_pending = false;
        encode(&mut op, &data)?;
        save(&self.state, &mut op).await
    }
    pub(crate) async fn admission_settled(&self, details: &PaymentDetails) -> Result<(), ApiError> {
        let mut op = self.load().await?;
        let mut data = recovery(&op)?;
        if op.admission_payment_hash.as_deref() != Some(details.payment_hash.as_str())
            || details.amount_msat != data.admission_expected_msat
            || details.direction != PaymentDirection::Outgoing
            || details.status != PaymentStatus::Settled
        {
            return Err(ApiError::PaymentUnresolved(
                "admission operation identity mismatch".into(),
            ));
        }
        record_admission_outcome(&self.state, &mut op, &mut data, details);
        encode(&mut op, &data)?;
        save(&self.state, &mut op).await
    }
    pub(crate) async fn draft(
        &self,
        draft: UkmEnvelope,
        expected_msat: u64,
        fee_ceiling: u64,
        admission_msat: u64,
        call_binding: Option<(String, u32)>,
    ) -> Result<(), ApiError> {
        let mut op = self.load().await?;
        let mut data = recovery(&op)?;
        if op.kind == i64::from(konsensus_core::kind::KIND_CALL_INVITE) {
            if let Some((call_id, _)) = call_binding.as_ref() {
                // Bind the call row to this exact offer before the operation names
                // it, so only a refusal of the current offer can end the call. A
                // failed bind leaves the draft unrecorded.
                let peer = NodeId::from_hex(&op.recipient).map_err(storage)?;
                self.state.storage.call_offer_bind(&peer, call_id, &draft.id).await.map_err(storage)?;
            }
            data.call_offer = call_binding.map(|(id, _)| id);
        } else { data.call_block = call_binding; }
        op.message_id = Some(draft.id.to_hex());
        data.draft = Some(draft);
        data.expected_msat = expected_msat;
        data.fee_ceiling_msat = fee_ceiling;
        if data.admission_msat < admission_msat {
            data.admission_msat = admission_msat;
            data.budget_admission_msat = admission_msat;
            data.admission_fee_msat = None; // absent historical evidence is never a zero fee
            data.admission_fee_paid_msat = None;
        }
        if let Some(attempt) = super::admission_journal::load(
            &self.state,
            &NodeId::from_hex(&op.recipient).map_err(storage)?,
        )? {
            op.admission_payment_hash = Some(attempt.payment_hash);
        }
        encode(&mut op, &data)?;
        save(&self.state, &mut op).await
    }
    pub(crate) async fn dispatch<F>(
        &self,
        debit: &Debit,
        hash: Option<String>,
        amount: u64,
        tip: &crate::error::ObservedTip,
        future: F,
    ) -> Result<Result<PaymentDetails, LightningError>, ApiError>
    where
        F: std::future::Future<Output = Result<PaymentDetails, LightningError>>,
    {
        let mut op = self.load().await?;
        let mut data = recovery(&op)?;
        if data.dispatched {
            return Err(ApiError::PaymentUnresolved(
                "operation already dispatched".into(),
            ));
        }
        data.dispatched = true;
        data.expected_msat = amount;
        data.settlement = None;
        op.payment_hash = hash;
        op.state = "paying".into();
        encode(&mut op, &data)?;
        save(&self.state, &mut op).await?;
        let mut rollback = DispatchRollback {
            operation: self.clone(), polled: Arc::new(AtomicBool::new(false)), armed: true,
        };
        let polled = rollback.polled.clone();
        let wallet = async move {
            polled.store(true, Ordering::Release);
            future.await
        };
        let mut result = debit.dispatch_message_payment(&self.state, tip, wallet).await;
        match &mut result {
            Ok(Ok(details)) => {
                if details.payment_hash.is_empty() {
                    details.payment_hash = op.payment_hash.clone().unwrap_or_default();
                }
                self.record(details).await.map_err(|e| {
                    ApiError::PaymentUnresolved(format!(
                        "dispatch completed but journal failed: {e}"
                    ))
                })?;
            }
            Ok(Err(LightningError::NotReady | LightningError::PaymentNotDispatched(_)))
            | Err(ApiError::BudgetExceeded(_) | ApiError::ChainNotReady) => {
                let mut op = self.load().await?;
                let mut data = recovery(&op)?;
                data.dispatched = false;
                op.payment_hash = None;
                encode(&mut op, &data)?;
                save(&self.state, &mut op).await?;
            }
            _ => {} // durable dispatch intent remains unresolved
        }
        rollback.armed = false;
        result
    }
    pub(crate) async fn release_call_debit(&self, debit: &Debit, recipient: &str) {
        match self.load().await {
            Ok(op) => debit.released_with_outcome(recipient, definite_call_payment_failure(&op)),
            Err(error) => tracing::warn!(%error, "call debit release deferred; journal unavailable"),
        }
    }

    pub(crate) async fn record(&self, details: &PaymentDetails) -> Result<(), ApiError> {
        let mut op = self.load().await?;
        let mut data = recovery(&op)?;
        if op
            .payment_hash
            .as_ref()
            .is_some_and(|hash| !details.payment_hash.is_empty() && hash != &details.payment_hash)
            || details.amount_msat != data.expected_msat
            || details.direction != PaymentDirection::Outgoing
        {
            return Err(ApiError::PaymentUnresolved(
                "operation payment identity mismatch".into(),
            ));
        }
        if !details.payment_hash.is_empty() {
            op.payment_hash = Some(details.payment_hash.clone());
        }
        let mut details = details.clone();
        if details.payment_hash.is_empty() {
            details.payment_hash = op.payment_hash.clone().unwrap_or_default();
        }
        data.ldk_fee_evidence = self.state.lightning_backend == "ldk";
        data.settlement = Some(details);
        encode(&mut op, &data)?;
        save(&self.state, &mut op).await
    }
    pub(crate) async fn settled_envelope(
        &self,
        proof: PaymentProof,
        fee_ceiling_msat: u64,
    ) -> Result<UkmEnvelope, ApiError> {
        let (mut op, env) = self.seal(proof, fee_ceiling_msat, None).await?;
        materialize(&self.state, &mut op, &env).await?;
        Ok(env)
    }
    /// A free call reply's evidence: its signed envelope is saved before the
    /// call transition, but not yet queued, so a stop or a failed write at
    /// any point leaves either an unsent reply on a still-ringing call, or a
    /// recorded one that recovery queues ([`reconcile`]) after the transition.
    pub(crate) async fn sealed_envelope(&self, proof: PaymentProof, fee_ceiling_msat: u64, call_id: &str) -> Result<UkmEnvelope, ApiError> {
        self.seal(proof, fee_ceiling_msat, Some(call_id)).await.map(|(_, env)| env)
    }
    /// The checked call transition of this operation's sealed free reply
    /// (see [`free_reply_gate`]); the caller holds the operation lock.
    pub(crate) async fn free_reply_transition(&self, binding: Option<&crate::auth::PairingBinding>) -> Result<FreeReplyGate, ApiError> {
        let mut op = self.load().await?;
        free_reply_gate(&self.state, &mut op, binding).await
    }
    /// Queue a sealed free reply, once its call transition on `call_id` is
    /// published, then release that transition's receipt.
    pub(crate) async fn publish_sealed(&self, env: &UkmEnvelope, call_id: &str) -> Result<(), ApiError> {
        let mut op = self.load().await?;
        materialize(&self.state, &mut op, env).await?;
        release_reply_receipt(&self.state, &op, call_id).await;
        Ok(())
    }
    /// The call transition of a sealed free reply did not happen: take its
    /// evidence back, so the operation is plainly unsent and can be retried.
    /// If this write fails too, the reply stays sealed and recovery sends it.
    pub(crate) async fn unseal(&self) -> Result<(), ApiError> {
        let mut op = self.load().await?;
        let mut data = recovery(&op)?;
        if !data.free_reply || data.dispatched || data.expected_msat > 0 {
            return Err(storage("only a sealed free reply can be unsealed"));
        }
        data.envelope_ready = false;
        data.free_reply = false;
        data.free_reply_call = None;
        op.payment_hash = None;
        op.settled_msat = 0;
        encode(&mut op, &data)?;
        save(&self.state, &mut op).await
    }
    /// `free_reply`: the call a free reply answers; `None` for a paid send.
    async fn seal(&self, proof: PaymentProof, fee_ceiling_msat: u64, free_reply: Option<&str>) -> Result<(OutboxOperation, UkmEnvelope), ApiError> {
        let mut op = self.load().await?;
        let mut data = recovery(&op)?;
        if free_reply.is_some() && (data.dispatched || data.expected_msat > 0 || proof.amount_msat > 0) {
            return Err(storage("a free reply carries no payment"));
        }
        data.free_reply = free_reply.is_some();
        data.free_reply_call = free_reply.map(str::to_string);
        data.fee_ceiling_msat = fee_ceiling_msat;
        let mut env = data
            .draft
            .clone()
            .ok_or_else(|| storage("missing encrypted draft"))?;
        if data.expected_msat > 0
            && (op.payment_hash.as_deref() != Some(hex::encode(proof.payment_hash).as_str())
                || !data.settlement.as_ref().is_some_and(|p| {
                    p.status == PaymentStatus::Settled && p.amount_msat == proof.amount_msat
                }))
        {
            return Err(ApiError::PaymentProofUnavailable {
                amount_msat: data.expected_msat,
                reason: "settled operation proof identity mismatch".into(),
            });
        }
        env.payment_proof = proof;
        env.signature = konsensus_core::Signature::from_ed25519(
            &self.state.identity.sign(&env.signable_bytes()),
        );
        // Save the proof before either messages or pending_deliveries is written.
        data.draft = Some(env.clone());
        data.envelope_ready = true;
        op.payment_hash = Some(hex::encode(env.payment_proof.payment_hash));
        op.settled_msat = i64::try_from(env.payment_proof.amount_msat).map_err(storage)?;
        encode(&mut op, &data)?;
        save(&self.state, &mut op).await?;
        Ok((op, env))
    }
}

async fn materialize(
    state: &AppState,
    op: &mut OutboxOperation,
    env: &UkmEnvelope,
) -> Result<(), ApiError> {
    op.state = "paid".into();
    op.updated_at = chrono::Utc::now().timestamp_millis();
    if !state
        .storage
        .commit_outbox_envelope(op, env)
        .await
        .map_err(storage)?
    {
        return Err(ApiError::Conflict(
            "operation changed during paid commit".into(),
        ));
    }
    op.version += 1;
    if let Ok(data) = recovery(op) {
        held::restore_plaintext(state, op, &data, &env.id).await;
    }
    Ok(())
}

/// Sum only proven component fees. This is independent of budget reconciliation.
fn reported_fee_paid_msat(backend: &str, op: &OutboxOperation, data: &Recovery) -> Option<u64> {
    if backend != "ldk" || !data.ldk_fee_evidence || data.admission_pending { return None; }
    if op.recovery_compacted { return data.compacted_fee_paid_msat; }
    let details = data.settlement.as_ref()?;
    if !settlement_matches(op, data, details)
        || u64::try_from(op.settled_msat).ok() != Some(details.amount_msat)
    { return None; }
    let message_fee = crate::handlers::payments::fee_paid_msat(backend, details)?;
    let admission_fee = if data.admission_msat > 0 { data.admission_fee_paid_msat? } else { 0 };
    let readmission_fee = if op.readmission_msat > 0 { data.readmission_fee_paid_msat? } else { 0 };
    message_fee.checked_add(admission_fee)?.checked_add(readmission_fee)
}

fn response(backend: &str, op: &OutboxOperation, delivered: bool) -> Result<ComposeResponse, ApiError> {
    let data = recovery(op)?;
    Ok(ComposeResponse {
        operation_id: Some(op.operation_id.clone()),
        // A paid envelope the recipient refused for admission waits for its
        // sender's retry, which buys admission only; `amount_msat` is paid.
        state: if admission_refused(op) { WAITING_FOR_ADMISSION.into() } else { op.state.clone() },
        accepted: op.state == "acked",
        payment_hash: op.payment_hash.clone(),
        retry_allowed: !data.call_price_changed && matches!(
            op.state.as_str(),
            "prepared" | "released" | "paid" | "sent" | "rejected_retryable"
        ),
        max_routing_fee_msat: data.fee_ceiling_msat,
        fee_paid_msat: reported_fee_paid_msat(backend, op, &data),
        member_outcomes: None,
        message_id: op.message_id.clone().unwrap_or_default(),
        delivered,
        // A negative stored amount (no writer makes one) is shown as 0, never
        // wrapped into a huge one; `paid` is then null.
        amount_msat: (op.settled_msat.max(0) as u64).saturating_add(data.admission_msat),
        paid: paid_proven(op, data.admission_msat),
        readmission_msat: (op.readmission_msat > 0).then_some(op.readmission_msat as u64),
        held_until: op.held_until,
        paid_not_delivered: (op.state == "failed_paid")
            .then(|| op.last_error.as_deref()?.strip_prefix(PAID_NOT_DELIVERED))
            .flatten()
            .map(|why| why.trim().to_string())
            .or_else(|| handover_deferral_expired(op, chrono::Utc::now().timestamp_millis()).then(|| format!(
                "deferral_expired; {} msat paid for this message; a retry delivers it with the same payment",
                op.settled_msat.max(0)))),
    })
}

/// The recipient held this paid envelope for session recovery and its
/// deferral has run out: shown as paid and not delivered, but not final. The
/// proof was never burned, so a retry re-encrypts and delivers it once.
fn handover_deferral_expired(op: &OutboxOperation, now_ms: i64) -> bool {
    handover_deferred(op)
        && now_ms.saturating_sub(op.updated_at) >= konsensus_storage::ENVELOPE_DEFERRAL_TTL_MS
}
/// Whether money left this node for `op`. `true` whenever an amount was
/// settled (message, admission or readmission). `false` only where that is
/// proven: a never-attempted state (`prepared`, `released`, `abandoned`,
/// `expired_unpaid`, the unpaid side of `konsensus_core::payloads::call::settlement`)
/// or a final refusal (`failed_paid`) whose own amounts are 0. Everything else,
/// `paying` and `payment_unknown` above all, and a negative stored amount,
/// which no writer produces, prove nothing: `None`.
pub(crate) fn paid_proven(op: &OutboxOperation, admission_msat: u64) -> Option<bool> {
    if op.settled_msat < 0 || op.readmission_msat < 0 {
        tracing::warn!(operation_id = %op.operation_id, settled_msat = op.settled_msat, readmission_msat = op.readmission_msat, "operation stores a negative amount; paid is unknown");
        return None;
    }
    let settled = op.settled_msat > 0 || admission_msat > 0 || op.readmission_msat > 0;
    if settled {
        // A settled amount on a never-paid state contradicts it: prove nothing,
        // and say so, so the inconsistency is seen rather than hidden.
        let never_paid = matches!(op.state.as_str(), "prepared" | "released" | "abandoned" | "expired_unpaid");
        if never_paid {
            tracing::warn!(operation_id = %op.operation_id, state = %op.state, "operation settled an amount in a state that never pays; paid is unknown");
        }
        return (!never_paid).then_some(true);
    }
    // A failed attempt proven unpaid is `released`. One left `prepared` with its
    // error was not proven: an admission record that cannot be read, or that
    // does not say which message it paid for.
    if op.state == "prepared" && op.last_error.is_some() {
        return None;
    }
    matches!(op.state.as_str(), "prepared" | "released" | "abandoned" | "expired_unpaid" | "failed_paid").then_some(false)
}

fn contextual(error: ApiError, op: &OutboxOperation) -> ApiError {
    let retry_allowed = !call_price_changed(&error) && !unpaid_hangup_ended(&error) && matches!(
        op.state.as_str(),
        "prepared" | "released" | "paid" | "sent" | "rejected_retryable"
    );
    ApiError::Operation {
        source: Box::new(error),
        operation_id: op.operation_id.clone(),
        state: op.state.clone(),
        payment_hash: op.payment_hash.clone(),
        retry_allowed,
        settled_msat: op.settled_msat,
        // An undecodable recovery record proves nothing about its admission.
        paid: recovery(op).ok().and_then(|data| paid_proven(op, data.admission_msat)),
    }
}

/// The request an operation id is bound to (`OutboxOperation::request_hash`).
pub(super) fn request_digest(peer: &NodeId, req: &ComposeRequest) -> Result<String, ApiError> {
    // Length-delimited canonical representation prevents ambiguous concatenation.
    let request = serde_json::to_vec(&(peer.to_hex(), req.kind, &req.plaintext, &req.references))
        .map_err(storage)?;
    Ok(blake3::hash(&request).to_hex().to_string())
}

/// The refusal for an operation id reused with a different request.
pub(super) fn mismatch(op: &OutboxOperation) -> ApiError {
    contextual(ApiError::OperationConflict("operation_mismatch"), op)
}

pub(super) async fn compose(
    auth: MeteredSpend,
    state: Arc<AppState>,
    req: ComposeRequest,
    references: Vec<MessageId>,
    policy: super::compose::ComposePolicy,
) -> Result<Json<ComposeResponse>, ApiError> {
    let peer = NodeId::from_hex(&req.recipient)
        .map_err(|e| ApiError::BadRequest(format!("invalid recipient: {e}")))?;
    let id = operation_id(req.operation_id.as_deref())?;
    let _guard = lock(&state, &id).await?;
    compose_locked(auth, state, req, references, peer, id, policy).await
}

/// A 1:1 call signal (kinds 400-403). Its reservation is made, the operation
/// run, and the reservation resolved all under the one per-operation lock
/// (review delta3 #1), so concurrent requests for the same operation (same
/// payload, different caps) run one after another: a refused one resolves
/// only its own reservation before the next reserves, and can never release
/// a reservation another request is paying under.
pub(super) async fn compose_call(
    auth: MeteredSpend,
    state: Arc<AppState>,
    mut req: ComposeRequest,
    references: Vec<MessageId>,
    policy: super::compose::ComposePolicy,
) -> Result<Json<ComposeResponse>, ApiError> {
    let peer = NodeId::from_hex(&req.recipient)
        .map_err(|e| ApiError::BadRequest(format!("invalid recipient: {e}")))?;
    // The journal's canonical key, for the reservation too (review delta2 #1).
    let id = operation_id(req.operation_id.as_deref())?;
    req.operation_id = Some(id.clone());
    let _guard = lock(&state, &id).await?;
    // One operation id, one request (review N2): an id reused for another
    // signal is refused before any reservation. A retry of an operation that
    // already paid is answered from the journal, without reserving.
    let request_hash = request_digest(&peer, &req)?;
    let mut journal = state.storage.get_outbox_operation(&id).await.map_err(storage)?;
    if let Some(op) = journal.as_ref().filter(|op| op.state == "abandoned") {
        return Err(contextual(ApiError::OperationConflict("operation_abandoned"), op));
    }
    if let Some(op) = journal.as_ref().filter(|op| op.request_hash != request_hash) {
        return Err(mismatch(op));
    }
    // A paired client acts only on a call it holds: a block for a call held
    // under another client's grant is refused before anything is reserved or
    // recorded for this operation.
    if req.kind == konsensus_core::kind::KIND_CALL_BLOCK {
        if let (Some(binding), Some(service), Ok(signal)) = (auth.user.pairing.as_ref(), state.pairing.as_ref(),
            konsensus_core::payloads::call::CallSignal::parse(req.kind, &req.plaintext)) {
            if service.call_spend_status(&peer.to_hex(), &signal.call_id).is_some()
                && !service.owns_call_spend(binding, &peer.to_hex(), &signal.call_id) {
                return Err(ApiError::Forbidden("call belongs to another caller".into()));
            }
        }
    }
    if let Some(op) = journal.as_mut().filter(|op| recovery(op).is_ok_and(|data| data.call_price_changed)) {
        if caller(&auth).is_some() && caller(&auth) != recovery(op)?.caller {
            return Err(ApiError::Forbidden("operation belongs to another caller".into()));
        }
        if let Err(error) = finish_refused_call(&state, op).await {
            tracing::warn!(%error, "call refusal cleanup deferred");
        }
        return Err(contextual(ApiError::BudgetExceeded(crate::spend_budget::BudgetRefusal::CallPriceChanged), op));
    }
    // A sealed free reply still in `paying` (stopped after its evidence was
    // saved) is completed by the reconcile below, not reserved again: its
    // call may already have moved on.
    let paid = journal.as_ref().is_some_and(|op| {
        konsensus_core::payloads::call::settlement(Some(&op.state)) == konsensus_core::payloads::call::Settlement::Paid
            || (matches!(op.state.as_str(), "paying" | "payment_unknown")
                && recovery(op).is_ok_and(|data| data.free_reply && data.envelope_ready))
    });
    let plaintext = req.plaintext.clone();
    let spend_client = auth.user.pairing.clone();
    let hangup = req.kind == konsensus_core::kind::KIND_CALL_HANGUP;
    let ends_on_failure = matches!(req.kind, konsensus_core::kind::KIND_CALL_INVITE | konsensus_core::kind::KIND_CALL_BLOCK);
    if !paid {
        if req.kind == konsensus_core::kind::KIND_CALL_BLOCK {
            let signal = konsensus_core::payloads::call::CallSignal::parse(req.kind, &plaintext)
                .map_err(|e| ApiError::BadRequest(e.to_string()))?;
            if signal.seq.is_some_and(|seq| seq >= u32::from(crate::calls::call_max_minutes(&state, &peer, &signal.call_id))) {
                return Err(ApiError::BadRequest("call duration cap reached".into()).with_reason("call_duration_cap"));
            }
        }
        crate::calls::reserve_outgoing(state.storage.as_ref(), state.identity.node_id(), &peer, req.kind, &plaintext, &id, &request_hash).await?;
    }
    let result = compose_locked(
        auth,
        Arc::clone(&state),
        req,
        references,
        peer,
        id.clone(),
        policy,
    ).await;
    if let Ok(Some(mut op)) = state.storage.get_outbox_operation(&id).await {
        if let Err(error) = finish_refused_call(&state, &mut op).await {
            tracing::warn!(%error, "call refusal cleanup deferred");
        }
    }
    crate::calls::resolve_outgoing(&state, &peer, &plaintext, &id, &request_hash).await;
    // Only a hangup's own refusal can end its call here; the reason is set
    // only for a call-bound hangup's invoice request.
    if hangup && result.as_ref().err().is_some_and(unpaid_hangup_ended) {
        if let Err(error) = crate::calls::end_after_unpaid_hangup(&state, &peer, &plaintext).await {
            tracing::warn!(%error, "unpaid hangup: ending the call deferred");
        }
    }
    if ends_on_failure && call_payment_failed(&state, &id, result.as_ref().err()).await {
        let owner_price_change = spend_client.is_none() && result.as_ref().err().is_some_and(call_price_changed);
        let owns_call_spend = match (spend_client.as_ref(), state.pairing.as_ref(),
            konsensus_core::wire_json::from_str::<konsensus_core::payloads::call::CallSignal>(&plaintext)) {
            (Some(client), Some(service), Ok(signal)) => service.owns_call_spend(client, &peer.to_hex(), &signal.call_id),
            _ => false,
        };
        if owner_price_change || owns_call_spend {
            if let Err(error) = crate::calls::fail_outgoing(&state, &peer, &plaintext).await {
                tracing::warn!(%error, "call failure cleanup deferred");
            }
        }
    }
    if let Err(error) = crate::calls::reconcile_call_spend(&state, chrono::Utc::now().timestamp_millis() as u64).await {
        tracing::warn!(%error, "call spend cleanup deferred");
    }
    result
}

// Validation and other invoice refusals leave a live call retryable. Only terminal
// payment evidence, a price change, or a direct-channel/payment-limit refusal
// ends it here; ambiguous
// outcomes retain their journal and are bounded by ordinary call expiry.
async fn call_payment_failed(state: &AppState, id: &str, error: Option<&ApiError>) -> bool {
    fn price_changed(error: &ApiError) -> bool {
        match error {
            ApiError::Reasoned { reason, .. } if *reason == super::caps::CALL_DIRECT_CHANNEL_LOST
                || *reason == super::caps::CALL_ABOVE_PAYMENT_LIMIT => true,
            ApiError::Operation { source, .. } | ApiError::RoutingFee { source, .. }
                | ApiError::Reasoned { source, .. } | ApiError::AlreadyPaid { source, .. } => price_changed(source),
            ApiError::BudgetExceeded(crate::spend_budget::BudgetRefusal::CallPriceChanged) => true,
            _ => false,
        }
    }
    let Some(error) = error else { return false };
    if price_changed(error) { return true; }
    let Ok(Some(op)) = state.storage.get_outbox_operation(id).await else { return false };
    definite_call_payment_failure(&op)
}

/// A call-bound hangup refused before payment because the call is over on
/// the other side, or unanswered there: the call ended here, nothing was paid,
/// and sending it again cannot change that.
fn unpaid_hangup_ended(error: &ApiError) -> bool {
    match error {
        ApiError::Reasoned { reason, .. }
            if *reason == super::caps::CALL_ENDED || *reason == super::caps::CALL_HANGUP_UNANSWERED => true,
        ApiError::Operation { source, .. } | ApiError::RoutingFee { source, .. }
            | ApiError::Reasoned { source, .. } | ApiError::AlreadyPaid { source, .. } => unpaid_hangup_ended(source),
        _ => false,
    }
}

fn call_price_changed(error: &ApiError) -> bool {
    match error {
        ApiError::Operation { source, .. } | ApiError::RoutingFee { source, .. }
            | ApiError::Reasoned { source, .. } | ApiError::AlreadyPaid { source, .. } => call_price_changed(source),
        ApiError::BudgetExceeded(crate::spend_budget::BudgetRefusal::CallPriceChanged) => true,
        _ => false,
    }
}

pub(crate) fn definite_call_payment_failure(op: &OutboxOperation) -> bool {
    if !matches!(op.kind, 400 | 404) || op.settled_msat > 0 { return false; }
    recovery(op).is_ok_and(|data| data.settlement.as_ref().is_some_and(|payment| {
        payment.direction == PaymentDirection::Outgoing
            && Some(&payment.payment_hash) == op.payment_hash.as_ref()
            && payment.amount_msat == data.expected_msat
            && matches!(payment.status, PaymentStatus::Failed | PaymentStatus::Expired)
    }))
}

/// The operation itself; the caller holds its per-operation lock.
async fn compose_locked(
    auth: MeteredSpend,
    state: Arc<AppState>,
    req: ComposeRequest,
    references: Vec<MessageId>,
    peer: NodeId,
    id: String,
    policy: super::compose::ComposePolicy,
) -> Result<Json<ComposeResponse>, ApiError> {
    let digest = request_digest(&peer, &req)?;
    // Sender-held delivery applies only to a new operation for an offline
    // contact; a connected contact is paid now, as without the opt-in.
    // A row whose hold was recorded but never sealed is only ever finished
    // as a hold, whatever this retry asks or the contact's link.
    let existing = state.storage.get_outbox_operation(&id).await.map_err(storage)?;
    if existing.as_ref().is_some_and(|op| held::unsealed(op, &digest))
        || (existing.is_none() && req.deliver_when_reachable && !state.transport.is_connected(&peer).await)
    {
        return held::compose(auth, state, req, references, peer, id, digest, existing).await;
    }
    let mut op = OutboxOperation::prepared(id.clone(), peer.to_hex(), req.kind, digest.clone());
    encode(
        &mut op,
        &Recovery {
            caller: caller(&auth),
            admission_fee_msat: Some(0),
            spend_limits: Some(SpendLimits::of(&req, &peer)),
            ..Default::default()
        },
    )?;
    let inserted = state
        .storage
        .insert_outbox_operation(&op)
        .await
        .map_err(storage)?;
    if !inserted {
        op = state
            .storage
            .get_outbox_operation(&id)
            .await
            .map_err(storage)?
            .ok_or_else(|| storage("missing operation"))?;
        if caller(&auth).is_some() && caller(&auth) != recovery(&op)?.caller {
            return Err(ApiError::Forbidden(
                "operation belongs to another caller".into(),
            ));
        }
        // Missing-row tombstones intentionally have no request hash. Refuse
        // them before mismatch checks or any recovery/re-payment work.
        if op.state == "abandoned" {
            return Err(contextual(ApiError::OperationConflict("operation_abandoned"), &op));
        }
        if op.request_hash != digest {
            return Err(mismatch(&op));
        }
        // A held message is never paid or re-sealed from a POST. One that an
        // earlier attempt left `prepared` or `released` goes back on hold if
        // its message is proven unpaid, or to payment recovery if not.
        if matches!(op.state.as_str(), "prepared" | "released") {
            held::rehold_if_unpaid(&state, &mut op).await?;
        }
        if op.state == "held" {
            return Ok(Json(response(&state.lightning_backend, &op, false)?));
        }
        if op.state == "expired_unpaid" {
            return Err(contextual(ApiError::OperationConflict("operation_expired_unpaid"), &op));
        }
        recover_budget(&state, &mut op).await?;
        // Pre-fix rows may have terminalized incomplete settlement as failed_paid.
        // Reopen those only; genuine terminal rejects stay failed_paid.
        // Compaction strips recovery evidence (dispatched/envelope_ready) but is
        // payload retention, not re-payment authorization — never reopen compacted.
        if op.state == "failed_paid"
            && !op.recovery_compacted
            && incomplete_settled_recovery(&op)
        {
            op.state = "payment_unknown".into();
            save(&state, &mut op).await?;
        }
        if matches!(op.state.as_str(), "paying" | "payment_unknown") {
            reconcile(&state, &mut op).await?;
        }
        // A call signal this retry found paid is committed before the resend,
        // so the callee's immediate answer finds a ringing call (review
        // delta2 #3). Never a release here: an unpaid one is paid again below.
        crate::calls::settle_operation(&state, &op, false).await;
        // Call-state cleanup is best effort. Its storage failure must never
        // turn a confirmed failed call payment into permission to pay again.
        if definite_call_payment_failure(&op) {
            return Err(contextual(ApiError::Lightning("call payment failed; start a new call".into()), &op));
        }
        match op.state.as_str() {
            "acked" => return Ok(Json(response(&state.lightning_backend, &op, true)?)),
            // Recovery above may have put a held message back on hold.
            "held" => return Ok(Json(response(&state.lightning_backend, &op, false)?)),
            "paid" | "sent" | "rejected_retryable" => {
                if admission_refused(&op) {
                    return readmit_and_resend(&state, &auth, &id, &peer, req.kind, req.wait_ack_ms, req.readmit_after_cap).await;
                }
                let delivered = resend(&state, &op, Some(req.plaintext.as_bytes())).await?;
                let response = wait_response(&state, &id, req.wait_ack_ms, delivered).await?;
                return after_admission_refusal(&state, &auth, &id, &peer, req.kind, req.wait_ack_ms, req.readmit_after_cap, response).await;
            }
            "prepared" | "released" => {}
            "failed_paid" => {
                return Err(contextual(ApiError::OperationConflict("failed_paid"), &op))
            }
            _ => {
                return Err(contextual(
                    ApiError::OperationConflict("payment_unresolved"),
                    &op,
                ))
            }
        }
    }
    if req.kind == konsensus_core::kind::KIND_CALL_BLOCK {
        crate::calls::revalidate_outgoing_block(&state, &peer, &req.plaintext).await?;
    }
    // The CAS also serializes processes sharing a database. A claimed operation
    // never re-enters the paying handler without positive nonpayment evidence.
    op.state = "paying".into();
    // A compacted released receipt may start a new execution. Its accounting
    // links and fee evidence now belong to that execution, not the old receipt.
    op.recovery_compacted = false;
    let mut data = recovery(&op)?;
    // A retry never gets fresh money: its cap, or the default bound without
    // one, covers what earlier tries paid too.
    let paid_before = spent_all_in(&state, &op, &data,
        data.spend_limits.as_ref().and_then(|limits| limits.max_routing_fee_msat));
    // This try's caps are the consent it pays under, so its recovery is held to
    // them: never to an earlier try's larger or smaller ones, nor to the bound
    // for a send without a cap when this one names a cap.
    data.spend_limits = Some(SpendLimits::of_try(data.spend_limits.as_ref(), &req, &peer));
    if req.kind == konsensus_core::kind::KIND_CALL_BLOCK {
        let signal = konsensus_core::payloads::call::CallSignal::parse(req.kind, &req.plaintext)
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
        data.call_block = signal.seq.map(|seq| (signal.call_id, seq));
    }
    data.readmission_forbidden = !policy.may_readmit(req.kind);
    data.compacted_fee_paid_msat = None;
    data.dispatched = false;
    data.settlement = None;
    let execution_id = uuid::Uuid::new_v4().to_string();
    data.execution_id = Some(execution_id.clone());
    data.reservation = None;
    data.admission_reservation = None;
    data.budget_admission_msat = 0;
    data.admission_fee_msat = Some(0);
    data.envelope_ready = false;
    data.free_reply = false;
    data.draft = None;
    op.payment_hash = None;
    encode(&mut op, &data)?;
    save(&state, &mut op).await?;
    let operation = Operation {
        state: state.clone(),
        id: id.clone(),
        execution_id,
    };
    let wait = req.wait_ack_ms;
    let kind = req.kind;
    let after_cap = req.readmit_after_cap;
    let readmit_auth = auth.clone();
    let result =
        super::compose::compose_peer(auth, state.clone(), req, references, operation.clone(), policy, paid_before).await;
    match result {
        Ok(result) => {
            let response = wait_response(&state, &id, wait, result.0.delivered).await?;
            after_admission_refusal(&state, &readmit_auth, &id, &peer, kind, wait, after_cap, response).await
        }
        Err(error) => {
            op = operation.load().await?;
            if op.state == "paying" || call_price_changed(&error) {
                let mut data = recovery(&op)?;
                if op.state == "paying" {
                    op.state = if proven_unpaid(&state, &op, &data).await {
                        "released"
                    } else if !data.dispatched && !data.admission_pending && !(data.free_reply && data.envelope_ready) {
                        // A sealed free call reply is recorded evidence:
                        // recovery sends it, never a reset to unsent.
                        "prepared"
                    } else {
                        "payment_unknown"
                    }
                    .into();
                }
                data.call_price_changed |= call_price_changed(&error);
                encode(&mut op, &data)?;
                op.last_error = Some(error.to_string());
                save(&state, &mut op).await?;
            }
            let error = keep_paid_outcome(error, &op);
            Err(contextual(error, &op))
        }
    }
}

/// A session that cannot send yet refuses this attempt before it pays, as
/// `not_dispatched`, which a client reads as "nothing was paid". That is true
/// of the operation only once it is `released` (proven unpaid). An earlier
/// attempt may have paid its admission: then the answer states that, and never
/// says unpaid while a payment is not ruled out, such as an admission record
/// for this contact that does not say which message it belongs to.
fn keep_paid_outcome(error: ApiError, op: &OutboxOperation) -> ApiError {
    if !error.is_session_refusal() || op.state == "released" {
        return error;
    }
    let fee = match &error { ApiError::RoutingFee { max_routing_fee_msat, .. } => Some(*max_routing_fee_msat), _ => None };
    let paid = recovery(op).map(|data| data.admission_msat).unwrap_or(0)
        .saturating_add(op.readmission_msat.max(0) as u64)
        .saturating_add(op.settled_msat.max(0) as u64);
    let answer = if paid == 0 {
        ApiError::PaymentUnresolved(format!(
            "an earlier payment is not ruled out; this attempt paid nothing: {error}"
        ))
    } else {
        ApiError::PaymentProofUnavailable {
            amount_msat: 0,
            reason: format!(
                "payment settled but send did not complete (prior admission: {paid} msat; current call: 0 msat): {error}; \
                 on this connection the retry will not pay admission again (after a reconnect a new admission is paid \
                 only within the request's max_total_msat)"
            ),
        }
    }.with_reason(crate::error::SESSION_HANDOVER);
    match fee { Some(fee) => answer.with_routing_fee(fee), None => answer }
}

/// Most admissions bought again for one already-paid envelope refused with
/// `admission_required`, for any reason (a recipient that drops the link after
/// every admission cannot drain the sender). Past it, or past
/// [`MAX_UNPRODUCTIVE_READMISSIONS`], the envelope is left paid and not
/// delivered: its message is never paid again.
pub(crate) const MAX_ENVELOPE_READMISSIONS: u8 = 4;
/// Most re-admissions after which the recipient refused the same envelope
/// again on the same link.
pub(crate) const MAX_UNPRODUCTIVE_READMISSIONS: u8 = 2;
/// Most re-admissions to one peer in any hour, over all its envelopes. Past
/// it, sends wait for admission; only a request with `readmit_after_cap` (the
/// user's own click) buys another.
pub(crate) const MAX_PEER_READMISSIONS_PER_HOUR: usize = 3;
const HOUR_MS: u64 = 60 * 60 * 1000;

/// The caps a recovery spend on this operation is held to: the paying try's, or
/// those a held message was consented under.
fn recovery_limits(data: &Recovery) -> Option<SpendLimits> {
    data.spend_limits.clone().or_else(|| data.held.as_ref().map(|terms| SpendLimits {
        max_total_msat: Some(terms.max_total_msat),
        max_recipient_msat: terms.max_recipient_msat,
        max_routing_fee_msat: terms.max_routing_fee_msat,
        confirmed_first_contact: false,
    }))
}

/// What a recovery spend on this paid envelope may still use: the all-in cap
/// of the try that paid minus everything this operation already paid (message,
/// admission and re-admissions, each with its fee, the ceiling where the
/// actual fee is unknown), and that try's routing-fee ceiling. A try of the
/// owner's key (`owner`) without a cap has the default bound, as before the
/// message was paid. `None` when no cap was saved, or a budget grant's try had
/// none: nothing more is spent.
fn recovery_spend_left(state: &AppState, op: &OutboxOperation, data: &Recovery, owner: bool) -> Option<(u64, Option<u64>)> {
    let limits = recovery_limits(data)?;
    let cap = match limits.cap() {
        None if owner && data.caller.is_none() => super::caps::UNCAPPED_RECIPIENT_MAX_MSAT,
        None => return None,
        Some(cap) => cap,
    };
    Some((cap.saturating_sub(spent_all_in(state, op, data, limits.max_routing_fee_msat)), limits.max_routing_fee_msat))
}

/// Everything this operation paid, all-in. A fee the backend did not report
/// is taken at the ceiling it was paid under: the node's policy, never above
/// the caller's routing-fee ceiling, which every payment of it was held to.
fn spent_all_in(state: &AppState, op: &OutboxOperation, data: &Recovery, max_routing_fee_msat: Option<u64>) -> u64 {
    let ceiling = |principal: u64| state.lightning.routing_fee_policy().ceiling(principal, max_routing_fee_msat);
    let message = u64::try_from(op.settled_msat).unwrap_or(u64::MAX);
    // The ceiling of a message that was only drafted was never spent. The saved one
    // holds that of an admission paid with the message too, which counts below.
    let message_fee = if message == 0 { 0 } else {
        data.settlement.as_ref()
            .and_then(|details| crate::handlers::payments::fee_paid_msat(&state.lightning_backend, details))
            .unwrap_or_else(|| data.fee_ceiling_msat.min(ceiling(message)))
    };
    message
        .saturating_add(message_fee)
        .saturating_add(admission_spent(state, data, max_routing_fee_msat))
        .saturating_add(readmission_spent(state, op, data))
        // An admission still in flight counts at its most: amount and ceiling.
        .saturating_add(if data.admission_pending {
            data.admission_expected_msat.saturating_add(data.admission_fee_ceiling_msat)
        } else {
            0
        })
}

/// What this operation paid for first-contact admission, all-in, as
/// [`readmission_spent`].
fn admission_spent(state: &AppState, data: &Recovery, max_routing_fee_msat: Option<u64>) -> u64 {
    if data.admission_spent_msat >= data.admission_msat {
        return data.admission_spent_msat;
    }
    data.admission_msat.saturating_add(data.admission_fee_paid_msat.unwrap_or_else(||
        state.lightning.routing_fee_policy().ceiling(data.admission_msat, max_routing_fee_msat)))
}

/// What this operation paid for re-admission, all-in: summed per payment, at the
/// fee ceiling each was authorized under where its fee is unknown. Rows from
/// before that sum are estimated.
fn readmission_spent(state: &AppState, op: &OutboxOperation, data: &Recovery) -> u64 {
    if data.readmission_spent_msat > 0 && data.readmission_spent_msat >= op.readmission_msat.max(0) as u64 {
        return data.readmission_spent_msat;
    }
    held::readmission_spent(state, op, data)
}

/// Past the per-contact limit, only the owner's own session asking for it
/// explicitly (`readmit_after_cap`) buys another re-admission. A metered
/// caller (a paired app, an AI peer, any grant) never passes it, flag or not:
/// it buys nothing and the send waits for admission.
fn may_pass_contact_limit(auth: &MeteredSpend, readmit_after_cap: bool) -> bool {
    readmit_after_cap && !auth.is_metered()
}

/// Re-admissions bought for paid envelopes to `peer` in the last hour, read
/// from the operations themselves (survives a restart).
async fn peer_readmissions_last_hour(state: &AppState, peer: &NodeId, now_ms: u64) -> Result<usize, ApiError> {
    let since = now_ms.saturating_sub(HOUR_MS);
    let ops = state.storage.list_outbox_operations_changed_since(&peer.to_hex(), since as i64).await.map_err(storage)?;
    Ok(ops.iter()
        .filter_map(|op| recovery(op).ok())
        .map(|data| data.envelope_readmitted_at_ms.iter().filter(|at| **at >= since).count())
        .sum())
}
/// Reported state of a paid envelope refused for admission, until the
/// sender's retry buys admission (never sent again on that link before).
pub(crate) const WAITING_FOR_ADMISSION: &str = "waiting_for_admission";
/// `last_error` prefix of an envelope paid for but never delivered.
pub(crate) const PAID_NOT_DELIVERED: &str = "paid_not_delivered:";

/// The recipient refused this paid envelope, before accepting or redeeming
/// it, because the link it arrived on was not admitted.
fn admission_refused(op: &OutboxOperation) -> bool {
    op.state == "rejected_retryable"
        && op.last_error.as_deref() == Some(crate::invoice_refusal::ADMISSION_REQUIRED)
}

/// The recipient refused this already-paid envelope at its gate because its
/// price rose after the payment (D7 option iii): the message is never paid
/// again or topped up.
fn price_changed_after_payment(op: &OutboxOperation) -> bool {
    op.state == "failed_paid"
        && op.last_error.as_deref().is_some_and(|e| e.starts_with("insufficient payment:"))
}

/// After a wait, continue a send whose envelope was refused for admission.
#[allow(clippy::too_many_arguments)]
async fn after_admission_refusal(
    state: &Arc<AppState>,
    auth: &MeteredSpend,
    id: &str,
    peer: &NodeId,
    kind: u16,
    wait: Option<u64>,
    after_cap: bool,
    response: Json<ComposeResponse>,
) -> Result<Json<ComposeResponse>, ApiError> {
    let op = state.storage.get_outbox_operation(id).await.map_err(storage)?
        .ok_or_else(|| storage("missing operation"))?;
    if price_changed_after_payment(&op) {
        return paid_not_delivered(state, op, "price_changed").await;
    }
    if !admission_refused(&op) { return Ok(response); }
    readmit_and_resend(state, auth, id, peer, kind, wait, after_cap).await
}

/// What to do with an envelope refused for admission.
#[derive(Debug, PartialEq, Eq)]
enum ReadmissionStep {
    /// Buy admission on this link and resend the same envelope.
    Readmit,
    /// Leave it waiting: no link, or this link already had its re-admission.
    Wait,
    /// The per-envelope cap is spent: paid, not delivered.
    GiveUp,
}

/// One re-admission per link; at most [`MAX_UNPRODUCTIVE_READMISSIONS`] the
/// recipient answered with the same refusal on the same link, and
/// [`MAX_ENVELOPE_READMISSIONS`] in all. `refused_again`: this link already had
/// its re-admission and was refused again (counted by the caller).
fn readmission_step(data: &Recovery, link: Option<u64>, refused_again: bool) -> ReadmissionStep {
    if data.envelope_unproductive_readmissions >= MAX_UNPRODUCTIVE_READMISSIONS
        || data.envelope_readmissions >= MAX_ENVELOPE_READMISSIONS
    {
        return ReadmissionStep::GiveUp;
    }
    if link.is_none() || refused_again { return ReadmissionStep::Wait; }
    ReadmissionStep::Readmit
}

/// The id of the current link to `peer`, the key of "one re-admission per
/// link". Fixed for the life of the connection: see [`link_ids::id`].
async fn link_id(state: &AppState, peer: &NodeId) -> Option<u64> {
    let since = state.transport.connected_since(peer).await?;
    Some(link_ids::id(peer, since))
}

/// Link ids. A link is known by the instant the transport recorded when it
/// connected, which never changes for that connection. Its id is COMPUTED
/// from that key, never stored: no clock is read (a millisecond boundary,
/// NTP slewing or a clock step cannot change it), and there is no table to
/// fill, so no live link can ever lose its id and be issued a new one.
///
/// The id is HMAC-SHA256 under a 32-byte key drawn once per process from
/// the OS RNG, truncated to 64 bits. It is never sent anywhere, and the key
/// is unknown outside the process, so no peer can aim a collision. A
/// restart draws a new key, so an id stored before it names a link after
/// it only by a 2^-64 chance. Two links sharing an id would make a new link
/// look like the old one, which waits instead of buying, so a collision
/// fails closed.
pub(crate) mod link_ids {
    use std::sync::OnceLock;
    use std::time::Instant;

    use hmac::{Hmac, Mac};
    use konsensus_core::NodeId;
    use sha2::Sha256;

    struct Keys {
        key: zeroize::Zeroizing<[u8; 32]>,
        base: Instant,
    }

    fn keys() -> &'static Keys {
        static KEYS: OnceLock<Keys> = OnceLock::new();
        KEYS.get_or_init(|| {
            let mut key = zeroize::Zeroizing::new([0u8; 32]);
            rand::TryRng::try_fill_bytes(&mut rand::rngs::SysRng, key.as_mut()).expect("OS randomness unavailable");
            Keys { key, base: Instant::now() }
        })
    }

    /// The id of `peer`'s link that connected at `since`.
    pub(crate) fn id(peer: &NodeId, since: Instant) -> u64 {
        let k = keys();
        // Exact signed offset from a fixed process instant: an `Instant` has
        // no public value of its own, and an offset either side of `base`
        // keeps distinct instants distinct.
        let offset: i128 = match since.checked_duration_since(k.base) {
            Some(after) => after.as_nanos() as i128,
            None => -(k.base.duration_since(since).as_nanos() as i128),
        };
        keyed(&k.key, peer, offset)
    }

    /// The PRF itself, under an explicit key.
    pub(super) fn keyed(key: &[u8; 32], peer: &NodeId, offset: i128) -> u64 {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
        mac.update(b"konsensus link id v1");
        mac.update(peer.as_bytes());
        mac.update(&offset.to_be_bytes());
        let out = mac.finalize().into_bytes();
        u64::from_be_bytes(out[..8].try_into().expect("32-byte tag"))
    }
}

/// The recipient refused this already-paid envelope with
/// `admission_required` before accepting it, so its proof is unredeemed.
/// Buy admission ONLY (never the message again, never a top-up), then resend
/// the SAME envelope and proof. One admission per link and at most
/// [`MAX_ENVELOPE_READMISSIONS`] per envelope; past that, or when the
/// recipient's price rose meanwhile, the envelope stays paid and undelivered
/// with its amount shown to the owner.
pub(crate) async fn readmit_and_resend(
    state: &Arc<AppState>,
    auth: &MeteredSpend,
    id: &str,
    peer: &NodeId,
    kind: u16,
    wait: Option<u64>,
    after_cap: bool,
) -> Result<Json<ComposeResponse>, ApiError> {
    let _guard = lock(state, &format!("admission-resend:{id}")).await?;
    let mut op = state.storage.get_outbox_operation(id).await.map_err(storage)?
        .ok_or_else(|| storage("missing operation"))?;
    if !admission_refused(&op) {
        return Ok(Json(response(&state.lightning_backend, &op, op.state == "acked")?));
    }
    // An earlier re-admission whose outcome was never recorded is resolved
    // before anything is counted or what is left of the cap is worked out.
    // While it is unresolved nothing more is bought.
    if resolve_pending_readmission(state, &mut op).await? {
        return Ok(Json(response(&state.lightning_backend, &op, false)?));
    }
    let mut data = recovery(&op)?;
    // An attempt counted by a run that was cut off (a crash): given back
    // unless it dispatched.
    if let Some(attempt) = data.readmission_attempt.take() {
        attempt.settle(&mut data);
        encode(&mut op, &data)?;
        save(state, &mut op).await?;
    }
    let link = link_id(state, peer).await;
    // This link already had its re-admission: the envelope waits for the
    // next link. The marker stays until then, so the same link never buys
    // again, and its refusal counts unproductive once, however many retries.
    let refused_again = link.is_some() && data.envelope_readmission_link == link;
    if refused_again && data.envelope_unproductive_link != link {
        data.envelope_unproductive_readmissions = data.envelope_unproductive_readmissions.saturating_add(1);
        data.envelope_unproductive_link = link;
        encode(&mut op, &data)?;
        save(state, &mut op).await?;
    }
    match readmission_step(&data, link, refused_again) {
        // No link, or this link already had its re-admission: wait (parked;
        // a new link or the next retry tries again).
        ReadmissionStep::Wait => return Ok(Json(response(&state.lightning_backend, &op, false)?)),
        ReadmissionStep::GiveUp => {
            return paid_not_delivered(state, op, "admission refused after re-admission").await;
        }
        ReadmissionStep::Readmit => {}
    }
    // Every recovery spend is held to the caps of the try that paid, never to
    // those of a request made since: what they leave after everything this
    // operation already paid, and their routing-fee ceiling. What the send
    // itself may not buy, its recovery may not buy either, and a call reply that
    // went out free never costs anything.
    let never = data.readmission_forbidden || data.free_reply
        || !super::compose::ComposePolicy::default().may_readmit(kind);
    let left = if never { None } else { recovery_spend_left(state, &op, &data, !auth.is_metered()) };
    let Some((cap_left, fee_limit)) = left else {
        // Nothing may be bought. A connection that is admitted already costs nothing.
        if super::compose::connection_admitted(state, peer).await.map_err(|error| contextual(error, &op))? {
            return resend_admitted(state, id, peer, wait).await;
        }
        return paid_not_delivered(state, op, if never {
            "this send never pays admission again"
        } else {
            "no confirmed cap for paying admission again"
        }).await;
    };
    // One peer's budget for re-admissions, shared by all its envelopes and
    // serialized so concurrent sends cannot overrun it.
    let _peer_guard = lock(state, &format!("admission-resend-peer:{}", peer.to_hex())).await?;
    let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
    if !may_pass_contact_limit(auth, after_cap)
        && peer_readmissions_last_hour(state, peer, now_ms).await? >= MAX_PEER_READMISSIONS_PER_HOUR
    {
        return Ok(Json(response(&state.lightning_backend, &op, false)?));
    }
    // Count the attempt before anything is paid, so a crash never re-buys;
    // the counters before it are saved with it.
    let before = ReadmissionAttempt::of(&data);
    data.readmission_attempt = Some(before.clone());
    data.envelope_readmissions += 1;
    data.envelope_readmission_link = link;
    data.envelope_readmitted_at_ms.push(now_ms);
    encode(&mut op, &data)?;
    save(state, &mut op).await?;
    // A request dropped from here on gives the attempt back (unless it
    // dispatched) as soon as this call's lock is free.
    let mut rollback = ReadmissionRollback { state: Arc::clone(state), id: id.to_owned(), attempt: Some(before.clone()) };
    let execution_id = data.execution_id.clone().ok_or_else(|| storage("missing execution"))?;
    let operation = Operation { state: Arc::clone(state), id: id.to_string(), execution_id };
    // Authorized by this operation's own record, never by an open approval.
    let basis = crate::pairing::ReadmissionBasis::Operation {
        confirmed_first_contact: data.spend_limits.as_ref().is_some_and(|l| l.confirmed_first_contact),
    };
    let admission = super::compose::readmit_for_paid_envelope(state, auth, operation, peer, kind, cap_left, fee_limit, basis).await;
    let mut op = state.storage.get_outbox_operation(id).await.map_err(storage)?
        .ok_or_else(|| storage("missing operation"))?;
    let mut data = recovery(&op)?;
    // Only a payment that reached the wallet counts. A refusal before
    // dispatch, or a link already covered (nothing bought), gives the
    // attempt back: no limit is spent and this link may try again.
    let bought = data.readmission_dispatches > before.dispatches;
    before.settle(&mut data);
    rollback.attempt = None;
    if let Err(error) = admission {
        encode(&mut op, &data)?;
        // The caps the message was paid under cannot cover admission again, and
        // they never grow: waiting would never deliver it. Paid, not delivered.
        if matches!(&error, ApiError::Reasoned { reason, .. } if *reason == super::compose::READMISSION_REQUIRED)
            && !bought
        {
            return paid_not_delivered(state, op, &match recovery_limits(&data).and_then(|limits| limits.cap()) {
                Some(cap) => format!("admission again does not fit the confirmed cap of {cap} msat"),
                None => format!(
                    "admission again does not fit the {} msat paid without max_total_msat",
                    super::caps::UNCAPPED_RECIPIENT_MAX_MSAT,
                ),
            }).await;
        }
        op.last_error = Some(crate::invoice_refusal::ADMISSION_REQUIRED.into());
        save(state, &mut op).await?;
        return Err(contextual(error, &op));
    }
    encode(&mut op, &data)?;
    save(state, &mut op).await?;
    resend_admitted(state, id, peer, wait).await
}

/// Send an envelope that was refused for admission again, now that its connection
/// is admitted.
async fn resend_admitted(state: &Arc<AppState>, id: &str, peer: &NodeId, wait: Option<u64>)
    -> Result<Json<ComposeResponse>, ApiError> {
    let op = state.storage.get_outbox_operation(id).await.map_err(storage)?
        .ok_or_else(|| storage("missing operation"))?;
    // The pending row was put on backoff by the refusal; resend now.
    let message_id = MessageId::from_hex(op.message_id.as_deref().ok_or_else(|| storage("missing message id"))?)
        .map_err(storage)?;
    state.storage.set_pending_retry_after(peer, Some(&message_id), crate::invoice_refusal::ADMISSION_REQUIRED, 0).await.map_err(storage)?;
    let delivered = resend(state, &op, None).await?;
    let response = wait_response(state, id, wait, delivered).await?;
    let op = state.storage.get_outbox_operation(id).await.map_err(storage)?
        .ok_or_else(|| storage("missing operation"))?;
    if price_changed_after_payment(&op) {
        // D7 (iii): the price rose between the refusal and the resend. The
        // message is never paid again or topped up.
        return paid_not_delivered(state, op, "price_changed").await;
    }
    Ok(response)
}

/// Why the store refused a `failed_paid` write. Its guard refuses one over a
/// payment still in flight or unresolved: that is `payment_in_flight`, with
/// the operation's context (`paid` null, no retry), so a client never reads
/// it as the session-handover 409. Anything else is a plain concurrent change.
async fn refused_final_write(state: &AppState, operation_id: &str) -> ApiError {
    match state.storage.get_outbox_operation(operation_id).await {
        Ok(Some(stored)) if matches!(stored.state.as_str(), "paying" | "payment_unknown") => contextual(
            ApiError::OperationConflict(crate::error::PAYMENT_IN_FLIGHT).with_reason(crate::error::PAYMENT_IN_FLIGHT),
            &stored,
        ),
        _ => ApiError::Conflict("operation changed concurrently; read its current state".into()),
    }
}

/// [`save`] for a `failed_paid` write, naming a guarded refusal.
async fn save_final_refusal(state: &AppState, op: &mut OutboxOperation) -> Result<(), ApiError> {
    match save(state, op).await {
        Err(ApiError::Conflict(_)) => Err(refused_final_write(state, &op.operation_id).await),
        other => other,
    }
}

/// Leave the envelope paid and undelivered, its amount shown to the owner.
/// Its pending delivery is removed in the same write: a later link never
/// sends an envelope whose operation already says it was not delivered.
async fn paid_not_delivered(state: &AppState, mut op: OutboxOperation, why: &str) -> Result<Json<ComposeResponse>, ApiError> {
    op.state = "failed_paid".into();
    op.last_error = Some(format!("{PAID_NOT_DELIVERED} {why}; {} msat paid for this message", op.settled_msat));
    match op.message_id.as_deref() {
        Some(message_id) => {
            let message_id = MessageId::from_hex(message_id).map_err(storage)?;
            let recipient = NodeId::from_hex(&op.recipient).map_err(storage)?;
            op.updated_at = chrono::Utc::now().timestamp_millis();
            if !state.storage.update_outbox_operation_dropping_pending(&op, &message_id, &recipient).await.map_err(storage)? {
                return Err(refused_final_write(state, &op.operation_id).await);
            }
            op.version += 1;
        }
        None => save_final_refusal(state, &mut op).await?,
    }
    state.audit_log.record(
        "message.paid_not_delivered",
        &op.recipient,
        Some(serde_json::json!({"operation_id": op.operation_id, "message_id": op.message_id, "amount_msat": op.settled_msat, "reason": why})),
    );
    Ok(Json(response(&state.lightning_backend, &op, false)?))
}

/// Upsert the outstanding-reply row of a paid web request (kind 500/510)
/// before it is (re)sent. Other kinds are untouched.
pub(crate) async fn restore_outstanding_web_request(
    state: &AppState,
    env: &UkmEnvelope,
) -> Result<(), ApiError> {
    let Some(expected) = konsensus_core::expected_reply_kind(env.kind) else {
        return Ok(());
    };
    let konsensus_core::Recipient::Node(peer) = env.recipient else {
        return Err(storage("web request recipient must be a node"));
    };
    let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
    state
        .storage
        .record_outgoing_web_request(
            &env.payment_proof.payment_hash,
            konsensus_core::OutstandingWebRequest {
                request_id: env.id,
                peer,
                expected_reply_kind: expected,
                expires_at_ms: now_ms.saturating_add(konsensus_core::OUTSTANDING_TTL_MS),
            },
        )
        .await
        .map_err(storage)
}

fn handover_deferred(op: &OutboxOperation) -> bool {
    matches!(op.state.as_str(), "paid" | "sent" | "rejected_retryable")
        && op.last_error.as_deref().is_some_and(|reason| reason.starts_with("session_handover:"))
}

async fn reencrypt_paid_envelope(
    sessions: &konsensus_crypto::SessionManager,
    identity: &konsensus_core::NodeIdentity,
    env: &UkmEnvelope,
    plaintext: &[u8],
) -> Result<UkmEnvelope, ApiError> {
    let konsensus_core::Recipient::Node(peer) = env.recipient else {
        return Err(storage("deferred envelope is not a direct message"));
    };
    let message = sessions.encrypt(&peer, plaintext).await.map_err(|error| {
        ApiError::Conflict(format!("the existing payment is retained while the E2EE session recovers; retry this operation: {error}"))
            .with_reason("session_handover")
    })?;
    let mut replacement = env.clone();
    replacement.ciphertext = konsensus_crypto::ratchet_message_to_bytes(&message);
    replacement.id = MessageId::compute(&replacement.ciphertext, &replacement.nonce);
    replacement.timestamp = chrono::Utc::now().timestamp_millis() as u64;
    replacement.signature = konsensus_core::Signature::from_ed25519(&identity.sign(&replacement.signable_bytes()));
    Ok(replacement)
}

async fn resend(state: &AppState, op: &OutboxOperation, retry_plaintext: Option<&[u8]>) -> Result<bool, ApiError> {
    let mut op = op.clone();
    let mut id = MessageId::from_hex(
        op.message_id
            .as_deref()
            .ok_or_else(|| storage("missing message id"))?,
    )
    .map_err(storage)?;
    let peer = NodeId::from_hex(&op.recipient).map_err(storage)?;
    let mut env = state
        .storage
        .get_message(&id)
        .await
        .map_err(storage)?
        .ok_or_else(|| storage("paid envelope missing"))?;
    if env.sender == *state.identity.node_id()
        && env.kind == konsensus_core::kind::KIND_CHAT
        && env.ciphertext == b"konsensus:admission:v1"
    {
        let mut terminal = op.clone();
        terminal.state = "failed_paid".into();
        terminal.last_error =
            Some("legacy admission proof belongs to its original connection".into());
        save_final_refusal(state, &mut terminal).await?;
        state.storage.delete_message(&id).await.map_err(storage)?;
        return Ok(false);
    }
    // Only the recipient's explicit pre-acceptance deferral permits a new
    // ciphertext under the same proof. Legacy refusals keep their original ID.
    if handover_deferred(&op) {
        let cached = match (&state.plaintext_cipher, state.storage.get_message_plaintext(&id).await.map_err(storage)?) {
            (Some(cipher), Some(cached)) => Some(cipher.decrypt(&id.to_hex(), &cached).map_err(storage)?),
            _ => None,
        };
        let plaintext = match cached {
            Some(bytes) => Some(bytes),
            // Explicit compose retries already matched the original request digest.
            // The direct compose path encrypts these exact bytes for every kind.
            None => retry_plaintext.map(<[u8]>::to_vec),
        };
        let Some(plaintext) = plaintext else { return Ok(false); };
        let replacement = reencrypt_paid_envelope(&state.session_manager, &state.identity, &env, &plaintext)
            .await.map_err(|error| contextual(error, &op))?;
        let cached = state.plaintext_cipher.as_ref()
            .map(|cipher| cipher.encrypt(&replacement.id.to_hex(), &plaintext))
            .transpose().map_err(storage)?;
        let mut data = recovery(&op)?;
        data.draft = Some(replacement.clone());
        data.envelope_ready = true;
        op.message_id = Some(replacement.id.to_hex());
        op.state = "paid".into();
        op.last_error = None;
        op.last_sent_at = None;
        op.updated_at = chrono::Utc::now().timestamp_millis();
        encode(&mut op, &data)?;
        if !state.storage.replace_outbox_envelope(&op, &id, &replacement, cached.as_deref()).await.map_err(storage)? {
            return Err(contextual(ApiError::Conflict("operation changed during session recovery; retry this operation".into()), &op));
        }
        op.version += 1;
        id = replacement.id;
        env = replacement;
    }
    if env
        .refresh_for_resend(
            &state.identity,
            chrono::Utc::now().timestamp_millis() as u64,
        )
        .map_err(storage)?
    {
        state
            .storage
            .update_message_wrapper(&env)
            .await
            .map_err(storage)?;
    }
    // Respect slice 1 rejection backoff and terminal gating.
    if op.state == "rejected_retryable"
        && !state
            .storage
            .get_pending_for_peer(&peer)
            .await
            .map_err(storage)?
            .iter()
            .any(|(pending, _)| pending == &id)
    {
        return Ok(false);
    }
    if let Err(error) = state.storage.mark_pending_sent(&id, &peer).await {
        if state
            .storage
            .get_outbox_operation(&op.operation_id)
            .await
            .map_err(storage)?
            .is_some_and(|current| current.state == "acked")
        {
            return Ok(true);
        }
        return Err(storage(error));
    }
    // A paid web request is only worth sending while its reply can be bound.
    // The row was committed with the envelope; a resend restores it if it was
    // consumed or lost, and extends the reply window from this attempt.
    restore_outstanding_web_request(state, &env).await?;
    let delivered = state.transport.send(&peer, &env).await.is_ok();
    if delivered {
        state
            .storage
            .record_outbox_sent(&id, &peer)
            .await
            .map_err(storage)?;
    }
    Ok(delivered)
}

async fn wait_response(
    state: &AppState,
    id: &str,
    wait: Option<u64>,
    delivered: bool,
) -> Result<Json<ComposeResponse>, ApiError> {
    let deadline =
        tokio::time::Instant::now() + Duration::from_millis(wait.unwrap_or(5000).min(30_000));
    loop {
        let op = state
            .storage
            .get_outbox_operation(id)
            .await
            .map_err(storage)?
            .ok_or_else(|| storage("missing operation"))?;
        if !delivered
            || matches!(
                op.state.as_str(),
                "acked" | "failed_paid" | "rejected_retryable"
            )
            || tokio::time::Instant::now() >= deadline
        {
            return Ok(Json(response(&state.lightning_backend, &op, delivered)?));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Permanently fence an unused ID, serialized with compose. A conflict is a
/// current operation view, not evidence that nothing was paid.
pub(super) async fn abandon_operation(
    auth: MeteredSpend,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<ComposeResponse>), ApiError> {
    let id = operation_id(Some(&id))?;
    let _guard = lock(&state, &id).await?;
    let mut op = OutboxOperation::prepared(id.clone(), String::new(), 0, String::new());
    op.state = "abandoned".into();
    encode(&mut op, &Recovery { caller: caller(&auth), ..Default::default() })?;
    if state.storage.insert_outbox_operation(&op).await.map_err(storage)? {
        crate::calls::release_abandoned(state.storage.as_ref(), &id).await.map_err(storage)?;
        return Ok((StatusCode::OK, Json(response(&state.lightning_backend, &op, false)?)));
    }
    op = state.storage.get_outbox_operation(&id).await.map_err(storage)?
        .ok_or_else(|| storage("missing operation"))?;
    let mut data = recovery(&op)?;
    if caller(&auth).is_some() && caller(&auth) != data.caller {
        return Err(ApiError::Forbidden("operation belongs to another caller".into()));
    }
    if op.state == "abandoned" {
        crate::calls::release_abandoned(state.storage.as_ref(), &id).await.map_err(storage)?;
    }
    if (op.state == "held" && held::unpaid(&op, &data))
        || (matches!(op.state.as_str(), "prepared" | "released") && proven_unpaid(&state, &op, &data).await)
    {
        recover_budget(&state, &mut op).await?;
        data = recovery(&op)?;
        data.execution_id = None;
        op.state = "abandoned".into();
        encode(&mut op, &data)?;
        op.updated_at = chrono::Utc::now().timestamp_millis();
        if state.storage.update_outbox_operation(&op).await.map_err(storage)? {
            crate::calls::release_abandoned(state.storage.as_ref(), &id).await.map_err(storage)?;
            return Ok((StatusCode::OK, Json(response(&state.lightning_backend, &op, false)?)));
        }
        // A different process may have claimed the row. Its current receipt
        // must keep the caller's spending fence in place.
        op = state.storage.get_outbox_operation(&id).await.map_err(storage)?
            .ok_or_else(|| storage("missing operation"))?;
    }
    Ok((StatusCode::CONFLICT, Json(response(
        &state.lightning_backend, &op, op.last_sent_at.is_some() || op.state == "acked",
    )?)))
}

pub(super) async fn get_operation(
    auth: crate::auth::scoped::ScopedAuth<crate::auth::scoped::MessagesRead>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let id = if id.starts_with("legacy:") {
        id
    } else {
        operation_id(Some(&id))?
    };
    let op = state
        .storage
        .get_outbox_operation(&id)
        .await
        .map_err(storage)?
        .ok_or_else(|| ApiError::NotFound("operation not found".into()))?;
    Ok(Json(response(
        &state.lightning_backend,
        &op,
        op.last_sent_at.is_some() || op.state == "acked",
    )?.view_for(&auth.scopes)))
}

/// Checkpoint the original operation before another compose clears its peer
/// journal. A failed/ambiguous SQL write leaves the false dispatch marker intact.
pub(super) async fn record_undispatched_admission(
    state: &AppState, peer: &NodeId, link: &crate::spend_budget::OperationReservationLink,
    reservation: Option<&Reservation>, hash: &str,
) -> Result<(), ApiError> {
    let Some(mut op) = state.storage.get_outbox_operation(&link.operation_id).await.map_err(storage)? else { return Ok(()); };
    let mut data = recovery(&op)?;
    if op.recipient != peer.to_hex() || data.execution_id.as_deref() != Some(&link.execution_id) {
        return Ok(());
    }
    if data.dispatched && link.readmission {
        // A paid envelope's re-admission cut off before its dispatch marker:
        // only the admission is undone. The paid message, its execution and
        // its state stay as they are.
        if let Some(reservation) = reservation {
            queue_resolution(&mut data, reservation.clone(), Some(0));
        }
        if data.admission_pending && data.admission_is_readmission && op.admission_payment_hash.as_deref() == Some(hash) {
            data.readmission_dispatches = data.readmission_dispatches.saturating_sub(1);
            data.admission_pending = false;
        }
        encode(&mut op, &data)?;
        save(state, &mut op).await?;
        return drain_resolutions(state, &mut op).await;
    }
    if data.dispatched {
        return Err(ApiError::PaymentUnresolved("cannot undo admission after message dispatch".into()));
    }
    // Fence even an admission_started UPDATE still queued in the SQL worker.
    // Its fields may not be visible yet, but its old version must never commit
    // after we remove the only durable proof of nondispatch.
    if link.readmission {
        if let Some(reservation) = reservation {
            queue_resolution(&mut data, reservation.clone(), Some(0));
        }
    }
    queue_message_resolution(&mut data, 0, Some(0));
    data.admission_pending = false;
    data.execution_id = None;
    // A held message goes back on hold, never to an unswept `prepared`.
    op.state = held::undispatched_state(&op, &data).into();
    encode(&mut op, &data)?;
    save(state, &mut op).await?;
    drain_resolutions(state, &mut op).await
}

/// What a sealed free reply may do after its checked call transition.
pub(crate) enum FreeReplyGate {
    /// Its transition happened (now or before): queue it, on this call.
    Queue(String),
    /// Its call moved on without it: durably withdrawn, never sent.
    Withdrawn,
    /// Its transition definitely did not happen and its own reservation
    /// still stands (a failed call write): not queued, retryable.
    NotApplied,
    /// Not established either way: not queued. `held` once it is kept
    /// unresolved for good, with its evidence.
    Unresolved { why: &'static str, held: bool },
}

/// The one gate between a sealed free reply and the outbox, for the send path
/// and recovery alike; the caller holds the operation lock. Only a transition
/// this operation applied, now or provably before, lets the reply be queued.
/// A definite invalid reply is withdrawn for good (the operation is abandoned,
/// releasing only its own reservation) before it is called unsent; a reply
/// saved before receipts existed with no evidence either way is held
/// unresolved, never inferred as sent or unsent.
async fn free_reply_gate(state: &AppState, op: &mut OutboxOperation, binding: Option<&crate::auth::PairingBinding>)
    -> Result<FreeReplyGate, ApiError> {
    use crate::calls::{FreeReply, Unresolved};
    let mut data = recovery(op)?;
    if data.free_reply_unresolved {
        return Ok(FreeReplyGate::Unresolved { why: "held", held: true });
    }
    let outcome = match data.free_reply_call.clone() {
        Some(call_id) => Ok(call_id),
        // Saved before its call was recorded with it: record the call its own
        // reservation names first, so the transition below is never left
        // without a way back to its receipt.
        None => match crate::calls::locate_saved_reply(state.storage.as_ref(), op).await {
            Ok(call_id) => {
                let mut located = op.clone();
                data.free_reply_call = Some(call_id.clone());
                encode(&mut located, &data)?;
                match save(state, &mut located).await {
                    Ok(()) => { *op = located; Ok(call_id) }
                    Err(_) => Err(Unresolved::Unreadable),
                }
            }
            Err(why) => Err(why),
        },
    };
    let outcome = match outcome {
        Ok(call_id) => {
            let owner = state.pairing.as_deref().map(|service| (service, binding));
            let outcome = crate::calls::free_reply_transition(state, op, &call_id, owner).await;
            (outcome, call_id)
        }
        Err(why) => (FreeReply::Unknown(why), String::new()),
    };
    match outcome {
        (FreeReply::Applied | FreeReply::AlreadyApplied, call_id) => Ok(FreeReplyGate::Queue(call_id)),
        (FreeReply::Invalid, _) => {
            let mut withdrawn = op.clone();
            let mut next = data;
            next.envelope_ready = false;
            next.free_reply_withdrawn = true;
            withdrawn.state = "abandoned".into();
            withdrawn.last_error = Some("free call reply withdrawn: its call moved on without it".into());
            encode(&mut withdrawn, &next)?;
            if let Err(error) = save(state, &mut withdrawn).await {
                tracing::warn!(operation_id = %op.operation_id, %error, "free call reply withdrawal deferred");
                return Ok(FreeReplyGate::Unresolved { why: "withdrawal_failed", held: false });
            }
            *op = withdrawn;
            if let Err(error) = crate::calls::release_abandoned(state.storage.as_ref(), &op.operation_id).await {
                tracing::warn!(operation_id = %op.operation_id, %error, "withdrawn free call reply: reservation release deferred");
            }
            Ok(FreeReplyGate::Withdrawn)
        }
        (FreeReply::Unknown(Unresolved::NotApplied), _) => Ok(FreeReplyGate::NotApplied),
        (FreeReply::Unknown(why @ (Unresolved::NoEvidence | Unresolved::Corrupt)), _) => {
            // Permanent: keep the evidence, report it once, never queue it.
            let mut held = op.clone();
            let mut next = data;
            next.free_reply_unresolved = true;
            held.state = "payment_unknown".into();
            held.last_error = Some(format!("free call reply unresolved: {}", why.as_str()));
            encode(&mut held, &next)?;
            match save(state, &mut held).await {
                Ok(()) => {
                    *op = held;
                    tracing::warn!(operation_id = %op.operation_id, reason = why.as_str(), "saved free call reply held unresolved; it is not sent");
                    Ok(FreeReplyGate::Unresolved { why: why.as_str(), held: true })
                }
                Err(error) => {
                    tracing::warn!(operation_id = %op.operation_id, %error, "free call reply hold deferred");
                    Ok(FreeReplyGate::Unresolved { why: why.as_str(), held: false })
                }
            }
        }
        (FreeReply::Unknown(why), _) => Ok(FreeReplyGate::Unresolved { why: why.as_str(), held: false }),
    }
}

/// Best effort after a free reply was queued; a later sweep prunes it.
async fn release_reply_receipt(state: &AppState, op: &OutboxOperation, call_id: &str) {
    let Ok(peer) = NodeId::from_hex(&op.recipient) else { return };
    if let Err(error) = crate::calls::release_free_reply_receipt(state.storage.as_ref(), &peer, call_id, &op.operation_id).await {
        tracing::debug!(%error, "free call reply receipt kept; a later sweep releases it");
    }
}

/// Whether this operation may still be recovered as a sealed, unqueued free
/// reply, so its call transition receipt must be kept. Unreadable: kept.
pub(crate) fn free_reply_recoverable(op: &OutboxOperation) -> bool {
    match recovery(op) {
        Err(_) => true,
        Ok(data) => data.free_reply && data.envelope_ready
            && !matches!(op.state.as_str(), "paid" | "sent" | "acked" | "abandoned" | "rejected_retryable" | "failed_paid"),
    }
}

async fn reconcile(state: &AppState, op: &mut OutboxOperation) -> Result<(), ApiError> {
    recover_budget(state, op).await?;
    // A re-admission of an already-dispatched message is resolved too.
    resolve_pending_readmission(state, op).await?;
    let mut data = recovery(op)?;
    // Settlement evidence is monotonic even while proof retrieval is incomplete.
    if let Some(details) = data.settlement.as_ref().filter(|d| settlement_matches(op, &data, d)) {
        op.settled_msat = i64::try_from(details.amount_msat).map_err(storage)?;
    }
    if data.admission_pending && !data.dispatched {
        let peer = NodeId::from_hex(&op.recipient).map_err(storage)?;
        if let Some(hash) = op.admission_payment_hash.clone() {
            if super::admission_journal::load(state, &peer)?.is_some_and(|a| a.payment_hash == hash && !a.dispatch_started) {
                data.admission_pending = false;
                if let Some(reservation) = data.admission_reservation.take() {
                    queue_resolution(&mut data, reservation, Some(0));
                }
                queue_message_resolution(&mut data, 0, Some(0));
                data.execution_id = None;
                op.state = held::undispatched_state(op, &data).into();
                encode(op, &data)?;
                save(state, op).await?;
                drain_resolutions(state, op).await?;
                super::compose::clear_undispatched_admission(state, &peer, &hash).await?;
                return Ok(());
            }
        }
        let details = match op.admission_payment_hash.clone() {
            Some(hash) => match once::status(state, &hash, once::Payer::Admission(None)).await {
                Ok(once::Told::Is(details)) => Some(details),
                Ok(once::Told::Unknown) => Some(end_admission_as_unknown(state, op, &data, hash)),
                Err(_) => None,
            },
            None => None,
        };
        if let Some(details) = details.filter(|d| {
            Some(&d.payment_hash) == op.admission_payment_hash.as_ref()
                && d.amount_msat == data.admission_expected_msat
                && d.direction == PaymentDirection::Outgoing
        }) {
            if matches!(
                details.status,
                PaymentStatus::Settled | PaymentStatus::Failed | PaymentStatus::Expired
            ) {
                record_admission_outcome(state, op, &mut data, &details);
                queue_message_resolution(&mut data, 0, Some(0));
                // Invalidate the old worker before resolving its admission-only
                // liability. A new POST must pass today's caps and grant checks.
                data.reservation = None;
                data.execution_id = None;
                op.state = held::undispatched_state(op, &data).into();
                encode(op, &data)?;
                save(state, op).await?;
                drain_resolutions(state, op).await?;
                return Ok(());
            }
        }
        op.state = "payment_unknown".into();
        save(state, op).await?;
        return Ok(());
    }
    if !data.dispatched && !data.envelope_ready {
        // Defense in depth: a prior settlement (or recorded payment_hash) means
        // this is not a fresh attempt — never authorize another payment by
        // resetting to prepared (e.g. after recovery compaction stripped flags).
        if op.settled_msat > 0 || op.payment_hash.is_some() {
            op.state = "payment_unknown".into();
            save(state, op).await?;
            return Ok(());
        }
        queue_message_resolution(&mut data, 0, Some(0));
        data.reservation = None;
        data.execution_id = None;
        op.state = held::undispatched_state(op, &data).into();
        encode(op, &data)?;
        save(state, op).await?;
        drain_resolutions(state, op).await?;
        return Ok(());
    }
    if data.envelope_ready {
        let Some(env) = data.draft.as_ref() else {
            op.state = "payment_unknown".into();
            op.last_error = Some("settled payment missing encrypted draft".into());
            save(state, op).await?;
            return Ok(());
        };
        let mut queued_reply = None;
        if data.free_reply {
            // A saved free reply: its checked call transition comes before
            // the reply becomes visible to the outbox, as on the send path.
            match free_reply_gate(state, op, None).await? {
                FreeReplyGate::Queue(call_id) => queued_reply = Some(call_id),
                FreeReplyGate::Withdrawn | FreeReplyGate::Unresolved { held: true, .. } => return Ok(()),
                FreeReplyGate::NotApplied => return Err(storage("free call reply transition not applied; retried later")),
                FreeReplyGate::Unresolved { why, .. } => return Err(storage(format!("free call reply unresolved: {why}"))),
            }
        }
        materialize(state, op, env).await?;
        if let Some(call_id) = queued_reply {
            release_reply_receipt(state, op, &call_id).await;
        }
        recover_budget(state, op).await?;
        return Ok(());
    }
    let mut ldk_fee_evidence = data.ldk_fee_evidence;
    let details = match &data.settlement {
        Some(p)
            if matches!(p.status, PaymentStatus::Failed | PaymentStatus::Expired)
                || (p.status == PaymentStatus::Settled && settlement_preimage(p).is_some()) =>
        {
            Some(p.clone())
        }
        _ => match &op.payment_hash {
            Some(hash) => {
                ldk_fee_evidence = state.lightning_backend == "ldk";
                match once::status(state, hash, once::Payer::Message).await {
                    Ok(once::Told::Is(details)) => Some(details),
                    // It stays unknown, and is never paid again.
                    Ok(once::Told::Unknown) => {
                        end_as_unknown(state, op, false);
                        None
                    }
                    Err(_) => None,
                }
            },
            None => None,
        },
    };
    let Some(details) = details else {
        op.state = "payment_unknown".into();
        save(state, op).await?;
        return Ok(());
    };
    if Some(&details.payment_hash) != op.payment_hash.as_ref()
        || details.amount_msat != data.expected_msat
        || details.direction != PaymentDirection::Outgoing
    {
        op.state = "payment_unknown".into();
        op.last_error = Some("payment identity mismatch".into());
        save(state, op).await?;
        return Ok(());
    }
    match details.status {
        PaymentStatus::Failed | PaymentStatus::Expired if op.settled_msat > 0 => {
            op.state = "payment_unknown".into();
            op.last_error = Some("backend failure contradicts recorded settlement".into());
            save(state, op).await?;
        }
        PaymentStatus::Failed | PaymentStatus::Expired => {
            data.settlement = Some(details.clone());
            queue_message_resolution(&mut data, 0, Some(0));
            op.state = "released".into();
            // A held message whose payment definitively failed is unpaid: it
            // goes back on hold and is re-quoted, never left `released`.
            if held::origin(op, &data) && held::message_unpaid(op, &data) {
                held::rehold(op, &mut data);
            }
            encode(op, &data)?;
            save(state, op).await?;
            drain_resolutions(state, op).await?;
        }
        PaymentStatus::Pending | PaymentStatus::InFlight => {
            op.state = "payment_unknown".into();
            save(state, op).await?;
        }
        PaymentStatus::Settled => {
            op.settled_msat = i64::try_from(details.amount_msat).map_err(storage)?;
            data.ldk_fee_evidence = ldk_fee_evidence;
            data.settlement = Some(details.clone());
            queue_message_resolution(&mut data, details.amount_msat, details.fee_msat);
            let Some(preimage) = settlement_preimage(&details) else {
                op.state = "payment_unknown".into();
                op.last_error = Some("settled payment has no valid proof".into());
                encode(op, &data)?;
                save(state, op).await?;
                drain_resolutions(state, op).await?;
                return Ok(());
            };
            let Some(mut env) = data.draft.clone() else {
                op.state = "payment_unknown".into();
                op.last_error = Some("settled payment missing encrypted draft".into());
                encode(op, &data)?;
                save(state, op).await?;
                drain_resolutions(state, op).await?;
                return Ok(());
            };
            let hash: [u8; 32] = Sha256::digest(preimage).into();
            env.payment_proof = PaymentProof::new(hash, preimage, details.amount_msat);
            env.signature = konsensus_core::Signature::from_ed25519(
                &state.identity.sign(&env.signable_bytes()),
            );
            op.settled_msat = i64::try_from(details.amount_msat).map_err(storage)?;
            // Carry the recovered evidence through the paid transaction so a
            // second crash can still resolve the original pairing reservation.
            data.settlement = Some(details.clone());
            data.draft = Some(env.clone());
            data.envelope_ready = true;
            encode(op, &data)?;
            materialize(state, op, &env).await?;
            drain_resolutions(state, op).await?;
        }
    }
    Ok(())
}
/// What an operation says of a payment that is over and nobody can tell how.
const NOBODY_CAN_TELL: &str = "nobody can tell any more whether this payment arrived; it counts as spent";

/// The payment of `op`'s message, or of its re-admission, is over and nobody can tell
/// how ([`once::Told::Unknown`]). It may have been paid: the budget that holds money
/// for it counts all of that as spent, and the box's total lets go of it.
fn end_as_unknown(state: &AppState, op: &mut OutboxOperation, readmission: bool) {
    op.last_error = Some(NOBODY_CAN_TELL.into());
    let Some(service) = &state.pairing else { return };
    for (link, reservation) in service.pending_operation_reservations() {
        if link.operation_id == op.operation_id && link.readmission == readmission {
            if let Err(error) = service.resolve_spend_long_over(&reservation) {
                tracing::warn!(operation_id = %op.operation_id, %error, "a payment nobody can tell the end of is still held; tried again");
            }
        }
    }
}

/// [`end_as_unknown`] for an admission, and what is recorded for it: a payment at the
/// most it could cost. No proof of it exists, so the next send pays a new one.
fn end_admission_as_unknown(state: &AppState, op: &mut OutboxOperation, data: &Recovery, payment_hash: String) -> PaymentDetails {
    end_as_unknown(state, op, data.admission_is_readmission);
    PaymentDetails {
        payment_hash,
        preimage: None,
        amount_msat: data.admission_expected_msat,
        status: PaymentStatus::Settled,
        direction: PaymentDirection::Outgoing,
        timestamp: 0,
        memo: None,
        fee_msat: Some(data.admission_fee_ceiling_msat),
    }
}

/// Add one settled re-admission to the per-payment spend: its actual fee when
/// the backend reports it, else the ceiling authorized for that payment.
/// The one recorder of an admission payment's outcome on its operation,
/// keyed by its payment hash: the inline result, `reconcile` and the
/// admission-journal recovery all record through it. Only the admission now
/// pending on the operation, and only a final outcome, is recorded, once:
/// any later call for it does nothing and returns false.
fn record_admission_outcome(state: &AppState, op: &mut OutboxOperation, data: &mut Recovery, details: &PaymentDetails) -> bool {
    if !data.admission_pending
        || op.admission_payment_hash.as_deref() != Some(details.payment_hash.as_str())
        || details.amount_msat != data.admission_expected_msat
        || details.direction != PaymentDirection::Outgoing
        || !matches!(details.status, PaymentStatus::Settled | PaymentStatus::Failed | PaymentStatus::Expired)
    {
        return false;
    }
    let principal = if details.status == PaymentStatus::Settled { details.amount_msat } else { 0 };
    let fee = if principal > 0 { details.fee_msat } else { Some(0) };
    let backend = &state.lightning_backend;
    if data.admission_is_readmission {
        if principal > 0 {
            let prior = if op.readmission_msat == 0 { Some(0) } else { data.readmission_fee_paid_msat };
            data.readmission_fee_paid_msat = prior.and_then(|a| crate::handlers::payments::fee_paid_msat(backend, details).and_then(|b| a.checked_add(b)));
            record_readmission_spend(data, backend, details);
        }
        op.readmission_msat = op.readmission_msat.saturating_add(principal as i64);
        if let Some(reservation) = data.admission_reservation.clone() {
            queue_resolution(data, reservation, fee.and_then(|f| principal.checked_add(f)));
        }
    } else {
        if principal > 0 {
            data.admission_spent_msat = admission_spent(state, data, None)
                .saturating_add(principal)
                .saturating_add(crate::handlers::payments::fee_paid_msat(backend, details).unwrap_or(data.admission_fee_ceiling_msat));
            let prior = if data.admission_msat == 0 { Some(0) } else { data.admission_fee_paid_msat };
            data.admission_fee_paid_msat = prior.and_then(|a| crate::handlers::payments::fee_paid_msat(backend, details).and_then(|b| a.checked_add(b)));
        }
        data.admission_msat = data.admission_msat.saturating_add(principal);
        data.budget_admission_msat = data.budget_admission_msat.saturating_add(principal);
        data.admission_fee_msat = data.admission_fee_msat.and_then(|prior| fee.and_then(|f| prior.checked_add(f)));
    }
    data.admission_pending = false;
    true
}

/// A re-admission of this already-dispatched envelope whose outcome was never
/// recorded (its call was cut off after the admission was written): resolve
/// it before anything else is decided. Written but never dispatched: undone.
/// Final in the wallet: recorded through [`record_admission_outcome`].
/// Returns true while it is still unresolved.
async fn resolve_pending_readmission(state: &AppState, op: &mut OutboxOperation) -> Result<bool, ApiError> {
    let mut data = recovery(op)?;
    if !(data.admission_pending && data.admission_is_readmission && data.dispatched) {
        return Ok(false);
    }
    let Some(hash) = op.admission_payment_hash.clone() else { return Ok(true) };
    let peer = NodeId::from_hex(&op.recipient).map_err(storage)?;
    if super::admission_journal::load(state, &peer)?.is_some_and(|a| a.payment_hash == hash && !a.dispatch_started) {
        super::compose::clear_undispatched_admission(state, &peer, &hash).await?;
        *op = state.storage.get_outbox_operation(&op.operation_id).await.map_err(storage)?
            .ok_or_else(|| storage("missing operation"))?;
        return Ok(recovery(op)?.admission_pending);
    }
    let details = match once::status(state, &hash, once::Payer::Admission(None)).await {
        Ok(once::Told::Is(details)) => details,
        Ok(once::Told::Unknown) => end_admission_as_unknown(state, op, &data, hash),
        Err(_) => return Ok(true),
    };
    if !record_admission_outcome(state, op, &mut data, &details) {
        return Ok(true);
    }
    encode(op, &data)?;
    save(state, op).await?;
    drain_resolutions(state, op).await?;
    Ok(false)
}

/// The admission journal found a dispatched re-admission of `link`'s
/// operation final in the wallet: record its cost there (once).
pub(super) async fn record_linked_readmission(state: &AppState, link: &crate::spend_budget::OperationReservationLink) -> Result<(), ApiError> {
    if !link.readmission {
        return Ok(());
    }
    // A re-admission in progress on it resolves its own pending admission
    // first (`readmit_and_resend`): never wait for it from inside its call.
    let Ok(_guard) = operation_lock(state, &format!("admission-resend:{}", link.operation_id))?.try_lock_owned() else {
        return Ok(());
    };
    let Some(mut op) = state.storage.get_outbox_operation(&link.operation_id).await.map_err(storage)? else { return Ok(()) };
    resolve_pending_readmission(state, &mut op).await.map(|_| ())
}

fn record_readmission_spend(data: &mut Recovery, backend: &str, details: &PaymentDetails) {
    let fee = crate::handlers::payments::fee_paid_msat(backend, details).unwrap_or(data.admission_fee_ceiling_msat);
    data.readmission_spent_msat = data.readmission_spent_msat
        .saturating_add(details.amount_msat)
        .saturating_add(fee);
}

fn settlement_preimage(details: &PaymentDetails) -> Option<[u8; 32]> {
    details
        .preimage
        .as_ref()
        .and_then(|p| hex::decode(p).ok())
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .filter(|p| hex::encode(Sha256::digest(p)) == details.payment_hash)
}

fn queue_resolution(data: &mut Recovery, reservation: Reservation, actual_msat: Option<u64>) {
    let payment_failed = actual_msat == Some(0) && data.settlement.as_ref().is_some_and(|payment| {
        payment.direction == PaymentDirection::Outgoing && payment.amount_msat == data.expected_msat
            && matches!(payment.status, PaymentStatus::Failed | PaymentStatus::Expired)
    });
    if let Some(existing) = data.budget_resolutions.iter_mut().find(|r| r.reservation.id == reservation.id && r.reservation.op_id == reservation.op_id) {
        if existing.actual_msat.is_none() { existing.actual_msat = actual_msat; }
        existing.payment_failed |= payment_failed;
    } else {
        data.budget_resolutions.push(BudgetResolution { reservation, actual_msat, payment_failed });
    }
}

fn queue_message_resolution(data: &mut Recovery, principal: u64, fee: Option<u64>) {
    if let Some(reservation) = data.reservation.clone() {
        let total = fee.and_then(|fee| principal.checked_add(fee))
            .and_then(|v| v.checked_add(data.budget_admission_msat))
            .and_then(|v| data.admission_fee_msat.and_then(|fee| v.checked_add(fee)));
        queue_resolution(data, reservation, total);
    }
}

async fn drain_resolutions(state: &AppState, op: &mut OutboxOperation) -> Result<(), ApiError> {
    let Some(service) = &state.pairing else { return Ok(()); };
    let mut data = recovery(op)?;
    let before = data.budget_resolutions.len();
    for resolution in &data.budget_resolutions {
        if let Some(actual) = resolution.actual_msat {
            service.try_resolve_spend_outcome(&resolution.reservation, &op.recipient, actual, resolution.payment_failed).map_err(storage)?;
            if data.reservation.as_ref().is_some_and(|r| r.id == resolution.reservation.id && r.op_id == resolution.reservation.op_id) {
                data.reservation = None;
            }
            if data.admission_reservation.as_ref().is_some_and(|r| r.id == resolution.reservation.id && r.op_id == resolution.reservation.op_id) {
                data.admission_reservation = None;
            }
        }
    }
    data.budget_resolutions.retain(|r| r.actual_msat.is_none());
    if before != data.budget_resolutions.len() {
        encode(op, &data)?;
        save(state, op).await?;
    }
    Ok(())
}

type LinkedReservation = (crate::spend_budget::OperationReservationLink, Reservation);

/// What messages and their operations say of payments of `payment_hash` that have
/// not failed. `admitting` has just named it for an admission it is about to send.
pub(crate) async fn sent_invoice(
    state: &AppState,
    payment_hash: &str,
    admitting: Option<&str>,
) -> Result<Vec<crate::handlers::payments::once::Sent>, ApiError> {
    use crate::handlers::payments::once::Sent;
    let mut sent = Vec::new();
    for op in state.storage.list_outbox_operations_by_payment(payment_hash).await.map_err(storage)? {
        if op.payment_hash.as_deref() == Some(payment_hash) {
            // Cleared again when nothing was sent.
            sent.push(if op.settled_msat > 0 { Sent::Settled } else { Sent::Open });
        }
        if op.admission_payment_hash.as_deref() == Some(payment_hash) {
            // Named before the admission is sent, and kept when it is not.
            let data = recovery(&op).ok();
            let settled = op.settled_msat > 0
                || op.readmission_msat > 0
                || data.as_ref().is_some_and(|data| data.admission_msat > 0);
            if settled {
                sent.push(Sent::Settled);
            } else if admitting != Some(op.operation_id.as_str()) && data.is_none_or(|data| data.admission_pending) {
                sent.push(Sent::Open);
            }
        }
    }
    let me = state.identity.node_id().to_hex();
    if state.storage.sent_message_paid_with(&me, payment_hash).await.map_err(storage)? {
        sent.push(Sent::Settled);
    }
    Ok(sent)
}

/// What the admission journal says of payments of `payment_hash`.
pub(crate) fn sent_admission(state: &AppState, payment_hash: &str) -> Result<Vec<crate::handlers::payments::once::Sent>, ApiError> {
    super::admission_journal::sent(state, payment_hash)
}

/// The payment hash of every admission in the journal.
pub(crate) fn journaled_admissions(state: &AppState) -> Result<Vec<String>, ApiError> {
    super::admission_journal::hashes(state)
}

/// Run at startup and periodically. It only queries payment status and repairs
/// delivery state; neither grants nor invoice/keysend dispatch are recreated.
pub async fn reconcile_operations(state: &Arc<AppState>) -> Result<(), ApiError> {
    // One ledger lock per sweep, proportional to unresolved links rather than
    // all-time SQL history. Union the IDs: a late debit from an execution fenced
    // by another process can appear after its operation left the SQL predicate.
    let mut links: HashMap<String, Vec<LinkedReservation>> = HashMap::new();
    if let Some(service) = &state.pairing {
        for (link, reservation) in service.pending_operation_reservations() {
            links
                .entry(link.operation_id.clone())
                .or_default()
                .push((link, reservation));
        }
    }
    let mut ids: std::collections::BTreeSet<String> = state
        .storage
        .list_recoverable_operations()
        .await
        .map_err(storage)?
        .into_iter()
        .map(|op| op.operation_id)
        .collect();
    ids.extend(links.keys().cloned());
    // A cancelled call POST can leave a reservation before its operation row
    // exists. Its later tombstone is outside list_recoverable_operations, so
    // use pending reservations as durable cleanup intents too.
    match state.storage.call_pending().await {
        Ok(pending) => ids.extend(pending.into_iter().filter_map(|(_, _, entry)| {
            entry.pending.map(|p| p.operation_id)
        })),
        Err(error) => tracing::warn!(%error, "call reservation cleanup deferred"),
    }
    // Never let this listing hold up recovery of paid or unresolved rows.
    if let Err(error) = release_failed_prepared(state).await {
        tracing::warn!(%error, "failed operation release deferred");
    }
    for id in ids.clone() {
        let Ok(_guard) = operation_lock(state, &id)?.try_lock_owned() else {
            continue;
        };
        let result = async {
            let Some(mut op) = state
                .storage
                .get_outbox_operation(&id)
                .await
                .map_err(storage)?
            else {
                return Ok::<(), ApiError>(());
            };
            // Ledger links can union abandoned IDs back in after the SQL
            // exclusion. A cancelled debit may never have reached the row.
            if op.state == "abandoned" {
                crate::calls::release_abandoned(state.storage.as_ref(), &id).await.map_err(storage)?;
                if let Some(linked) = links.get(&id) {
                    let mut data = recovery(&op)?;
                    if proven_unpaid(state, &op, &data).await {
                        for (_, reservation) in linked {
                            queue_resolution(&mut data, reservation.clone(), Some(0));
                        }
                        encode(&mut op, &data)?;
                        save(state, &mut op).await?;
                    }
                }
                // Persist the intents before touching the ledger so a crash
                // can replay them without reopening the abandoned operation.
                drain_resolutions(state, &mut op).await?;
                return Ok(());
            }
            if let Some(linked) = links.get(&id) {
                attach_recovered_reservations(state, &mut op, linked).await?;
            }
            // No sweep-side failed_paid→payment_unknown reopen: list_recoverable
            // never selects failed_paid unless accounting_pending. Compose owns
            // mistagged reopen (with recovery_compacted guard).
            if matches!(op.state.as_str(), "paying" | "payment_unknown") {
                reconcile(state, &mut op).await?;
            }
            recover_budget(state, &mut op).await?;
            // A call signal's reservation follows its operation here too, and
            // before any resend (review N1).
            crate::calls::settle_operation(state, &op, true).await;
            // A paid held message whose cache entry a stop lost gets it back,
            // whether or not it is due for a resend.
            if matches!(op.state.as_str(), "paid" | "sent" | "rejected_retryable") {
                if let (Ok(data), Some(Ok(id))) = (recovery(&op), op.message_id.as_deref().map(MessageId::from_hex)) {
                    held::restore_plaintext(state, &op, &data, &id).await;
                }
            }
            if op.state == "paid" || handover_deferred(&op) {
                recover_paid(state, &mut op).await?;
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(operation_id = %id, %error, "operation recovery deferred");
        }
    }
    prune_paces(state, &ids);
    crate::handlers::payments::approved::settle_all(state).await;
    if let Err(error) = held::sweep(state).await {
        tracing::warn!(%error, "held operation sweep deferred");
    }
    if let Err(error) = crate::calls::prune_free_reply_receipts(state).await {
        tracing::warn!(%error, "free call reply receipt cleanup deferred");
    }
    compact_terminal_operations(state, &links).await
}

/// Positive evidence that an operation holds no payment: nothing was
/// dispatched or left pending, no settlement, proof or admission was recorded,
/// no retained attempt of this operation or of none in the peer's admission
/// journal shows a dispatch or settlement, and the wallet knows no payment for
/// any admission hash involved. An attempt linked to another operation is that
/// operation's payment, carried on its own row: a contact admitted last week
/// says nothing about this send. Any doubt (an unreadable journal, an attempt
/// with no link, a hash that does not match, a wallet that cannot answer) is
/// not evidence.
async fn proven_unpaid(state: &AppState, op: &OutboxOperation, data: &Recovery) -> bool {
    if data.dispatched
        || data.admission_pending
        || data.envelope_ready
        || data.settlement.is_some()
        || data.admission_msat != 0
        || op.payment_hash.is_some()
        || op.settled_msat != 0
        || op.readmission_msat != 0
    {
        return false;
    }
    let Ok(peer) = NodeId::from_hex(&op.recipient) else {
        return false;
    };
    // The journal is written before an admission reaches this row, and a
    // recovered attempt may never reach it: wallet absence alone proves nothing.
    let Ok(journal) = super::admission_journal::load(state, &peer) else {
        return false;
    };
    let mut hashes = Vec::new();
    let mut others = Vec::new();
    let mut attempt = journal.as_ref();
    while let Some(a) = attempt {
        if a.operation.as_ref().is_some_and(|l| l.operation_id != op.operation_id) {
            others.push(a.payment_hash.as_str());
        } else {
            if a.dispatch_started
                || a.message_may_have_dispatched
                || a.envelope.is_some()
                || a.settled_at_unix.is_some()
                || a.readmission.as_ref().is_some_and(|r| r.reported)
            {
                return false;
            }
            hashes.push(a.payment_hash.clone());
        }
        attempt = a.previous_attempt.as_deref();
    }
    // `draft` copies the peer's latest attempt onto the row, whoever made it.
    if let Some(hash) = op.admission_payment_hash.as_ref().filter(|hash| !others.contains(&hash.as_str())) {
        if journal.is_some() && !hashes.contains(hash) {
            return false;
        }
        hashes.push(hash.clone());
    }
    for hash in hashes {
        if !matches!(
            state.lightning.get_payment_status(&hash).await,
            Err(LightningError::PaymentNotFound(_))
        ) {
            return false;
        }
    }
    true
}

/// Rows left `prepared` with a `last_error` by builds before the failure path
/// released them: a compose that failed before paying. Release each one proven
/// unpaid; anything else stays as it is.
async fn release_failed_prepared(state: &AppState) -> Result<(), ApiError> {
    for candidate in state
        .storage
        .list_failed_prepared_operations()
        .await
        .map_err(storage)?
    {
        let Ok(_guard) = operation_lock(state, &candidate.operation_id)?.try_lock_owned() else {
            continue;
        };
        let result = async {
            let Some(mut op) = state
                .storage
                .get_outbox_operation(&candidate.operation_id)
                .await
                .map_err(storage)?
            else {
                return Ok::<(), ApiError>(());
            };
            if op.state != "prepared" || op.last_error.is_none() {
                return Ok(());
            }
            // A held message left `prepared` by an earlier build: back on hold
            // when proven unpaid, else to payment recovery.
            if held::rehold_if_unpaid(state, &mut op).await? {
                return Ok(());
            }
            let data = recovery(&op)?;
            if !proven_unpaid(state, &op, &data).await {
                return Ok(());
            }
            op.state = "released".into();
            save(state, &mut op).await?;
            recover_budget(state, &mut op).await
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(operation_id = %candidate.operation_id, %error, "failed operation release deferred");
        }
    }
    Ok(())
}

async fn attach_recovered_reservations(
    state: &AppState,
    op: &mut OutboxOperation,
    linked: &[LinkedReservation],
) -> Result<(), ApiError> {
    let mut data = recovery(op)?;
    let before = op.recovery.clone();
    let was_pending = op.accounting_pending;
    for (link, reservation) in linked {
        if data
            .budget_resolutions
            .iter()
            .any(|r| r.reservation.id == reservation.id && r.reservation.op_id == reservation.op_id)
        {
            continue;
        }
        if op.recovery_compacted {
            // Compaction required empty accounting and no linked liabilities.
            // A link appearing afterwards is a late, unattached debit from a
            // fenced worker; do not infer its fee from the compacted receipt.
            queue_resolution(&mut data, reservation.clone(), Some(0));
        } else if data.execution_id.as_deref() != Some(&link.execution_id)
            && data.execution_id.is_some()
        {
            // A superseded execution cannot dispatch: attach_debit/load checks
            // execution identity before admission or message wallet calls.
            queue_resolution(&mut data, reservation.clone(), Some(0));
        } else if link.readmission {
            if data
                .admission_reservation
                .as_ref()
                .is_none_or(|r| r.id != reservation.id)
            {
                queue_resolution(&mut data, reservation.clone(), Some(0));
            }
        } else if data.reservation.is_none() {
            data.reservation = Some(reservation.clone());
        }
    }
    encode(op, &data)?;
    if op.recovery != before || op.accounting_pending != was_pending {
        save(state, op).await?;
    }
    Ok(())
}

// Retain full recovery evidence for 30 days after the last terminal/accounting
// change, then compact at most 100 rows per sweep. Never expire operation IDs:
// deleting the tombstone would authorize another payment on duplicate POST.
const TERMINAL_RECOVERY_RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1000;
async fn compact_terminal_operations(
    state: &AppState,
    links: &HashMap<String, Vec<LinkedReservation>>,
) -> Result<(), ApiError> {
    let cutoff = chrono::Utc::now().timestamp_millis() - TERMINAL_RECOVERY_RETENTION_MS;
    for candidate in state
        .storage
        .list_compactable_operations(cutoff, 100)
        .await
        .map_err(storage)?
    {
        if links.contains_key(&candidate.operation_id) {
            continue;
        }
        let Ok(_guard) = operation_lock(state, &candidate.operation_id)?.try_lock_owned() else {
            continue;
        };
        let result = async {
            let Some(mut op) = state
                .storage
                .get_outbox_operation(&candidate.operation_id)
                .await
                .map_err(storage)?
            else {
                return Ok::<(), ApiError>(());
            };
            if op.accounting_pending
                || op.recovery_compacted
                || op.updated_at >= cutoff
                || !matches!(op.state.as_str(), "acked" | "failed_paid" | "released" | "abandoned" | "expired_unpaid")
            {
                return Ok(());
            }
            let data = recovery(&op)?;
            // Defense in depth: retain any liabilities even if metadata came
            // from an older/inconsistent writer. CAS protects concurrent ACKs.
            encode(&mut op, &data)?;
            if op.accounting_pending {
                return save(state, &mut op).await;
            }
            let compacted_fee_paid_msat = reported_fee_paid_msat(&state.lightning_backend, &op, &data);
            let receipt = Recovery {
                call_price_changed: data.call_price_changed,
                call_cleanup_done: data.call_cleanup_done,
                ldk_fee_evidence: data.ldk_fee_evidence,
                compacted_fee_paid_msat,
                caller: data.caller,
                call_offer: data.call_offer,
                call_block: data.call_block,
                fee_ceiling_msat: data.fee_ceiling_msat,
                admission_msat: data.admission_msat,
                ..Default::default()
            };
            encode(&mut op, &receipt)?;
            op.recovery_compacted = true;
            save(state, &mut op).await
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(operation_id = %candidate.operation_id, %error, "operation retention deferred");
        }
    }
    Ok(())
}


fn settlement_matches(op: &OutboxOperation, data: &Recovery, details: &PaymentDetails) -> bool {
    details.status == PaymentStatus::Settled
        && details.direction == PaymentDirection::Outgoing
        && Some(&details.payment_hash) == op.payment_hash.as_ref()
        && details.amount_msat == data.expected_msat
}

/// The refusal receipt is also a durable cleanup intent. `accounting_pending`
/// keeps it in recovery and out of compaction until every side effect succeeds.
async fn finish_refused_call(state: &AppState, op: &mut OutboxOperation) -> Result<(), ApiError> {
    let mut data = recovery(op)?;
    if op.kind != i64::from(konsensus_core::kind::KIND_CALL_BLOCK)
        || !data.call_price_changed || data.call_cleanup_done { return Ok(()); }
    let call_id = data.call_block.as_ref().map(|(id, _)| id)
        .ok_or_else(|| storage("refused call binding unavailable"))?;
    let peer = NodeId::from_hex(&op.recipient).map_err(storage)?;
    crate::calls::fail_call(state, &peer, call_id, Some((&op.operation_id, &op.request_hash)))
        .await.map_err(storage)?;
    crate::calls::reconcile_call_spend(state, chrono::Utc::now().timestamp_millis() as u64)
        .await.map_err(storage)?;
    data.call_cleanup_done = true;
    encode(op, &data)?;
    save(state, op).await
}

async fn recover_budget(state: &AppState, op: &mut OutboxOperation) -> Result<(), ApiError> {
    finish_refused_call(state, op).await?;
    if !op.accounting_pending { return Ok(()); }
    let mut data = recovery(op)?;
    let before = op.recovery.clone();
    let was_pending = op.accounting_pending;
    if let Some(details) = data.settlement.clone().filter(|d| settlement_matches(op, &data, d)) {
        queue_message_resolution(&mut data, details.amount_msat, details.fee_msat);
    } else if op.state == "released"
        || (!data.dispatched && !data.admission_pending && !data.envelope_ready)
        || (data.envelope_ready && !data.dispatched && data.expected_msat == 0
            && data.draft.as_ref().is_some_and(|env| env.payment_proof.amount_msat == 0))
    {
        queue_message_resolution(&mut data, 0, Some(0));
    }
    encode(op, &data)?;
    if op.recovery != before || op.accounting_pending != was_pending { save(state, op).await?; }
    drain_resolutions(state, op).await
}

/// First retry delay after a failed resend; doubles per consecutive failure.
const RESEND_BASE: Duration = Duration::from_secs(15);
/// Upper bound on the resend delay while a peer stays unreachable.
const RESEND_CAP: Duration = Duration::from_secs(600);

/// What the sweep last saw of the peer's connection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Link {
    Offline,
    /// Connection generation, when the transport tracks one.
    Online(Option<std::time::Instant>),
}

/// Volatile resend pacing for one paid operation. It never touches the row:
/// payment state, the paid envelope and its pending delivery are unchanged,
/// and a restart simply retries once before backing off again.
pub(crate) struct Pace {
    failures: u32,
    due: tokio::time::Instant,
    link: Link,
}

/// A new node state starts afresh like a restart; clones share resend pacing.
fn paces(state: &AppState) -> std::sync::MutexGuard<'_, HashMap<String, Pace>> {
    state
        .message_runtime
        .resend_paces
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}
/// Drop pacing for operations that are no longer recoverable.
fn prune_paces(state: &AppState, live: &std::collections::BTreeSet<String>) {
    paces(state).retain(|id, _| live.contains(id));
}

/// Exponential delay capped at [`RESEND_CAP`], with deterministic
/// per-operation jitter in `[base/2, base]` so one peer's backlog does not
/// retry in lockstep.
fn resend_delay(operation_id: &str, failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(16);
    let base = RESEND_BASE.saturating_mul(1 << doublings).min(RESEND_CAP);
    let hash = blake3::hash(format!("{operation_id}:{failures}").as_bytes());
    let jitter = u32::from(u16::from_le_bytes([hash.as_bytes()[0], hash.as_bytes()[1]]));
    base / 2 + base / 2 * jitter / u32::from(u16::MAX)
}

async fn recover_paid(state: &AppState, op: &mut OutboxOperation) -> Result<(), ApiError> {
    // Paid without a durable envelope cannot be resent and must never re-pay.
    // Fail closed before pacing so a missing envelope cannot linger as paid.
    let message_id = match op.message_id.as_deref() {
        Some(hex) => MessageId::from_hex(hex).map_err(storage)?,
        None => {
            op.state = "payment_unknown".into();
            op.last_error = Some("paid operation missing message id".into());
            save(state, op).await?;
            return Ok(());
        }
    };
    if state
        .storage
        .get_message(&message_id)
        .await
        .map_err(storage)?
        .is_none()
    {
        op.state = "payment_unknown".into();
        op.last_error = Some("paid envelope missing".into());
        save(state, op).await?;
        return Ok(());
    }
    let peer = NodeId::from_hex(&op.recipient).map_err(storage)?;
    let link = if state.transport.is_connected(&peer).await {
        Link::Online(state.transport.connected_since(&peer).await)
    } else {
        Link::Offline
    };
    let key = op.operation_id.clone();
    let now = tokio::time::Instant::now();
    {
        let mut paces = paces(state);
        if let Some(pace) = paces.get_mut(&key) {
            let reconnected = link != Link::Offline && link != pace.link;
            pace.link = link;
            if reconnected {
                // A fresh connection deserves a prompt delivery attempt.
                paces.remove(&key);
            } else if link == Link::Offline || now < pace.due {
                return Ok(());
            }
        } else if link == Link::Offline {
            // Nothing is sent while offline; remember it so the next
            // connection counts as a reconnect.
            paces.insert(key, Pace { failures: 0, due: now, link });
            return Ok(());
        }
    }
    let result = resend(state, op, None).await;
    let mut paces = paces(state);
    if matches!(result, Ok(true)) {
        paces.remove(&key);
    } else {
        let pace = paces.entry(key).or_insert(Pace { failures: 0, due: now, link });
        pace.failures = pace.failures.saturating_add(1);
        pace.due = now + resend_delay(&op.operation_id, pace.failures);
        pace.link = link;
    }
    result.map(|_| ())

}

/// Early #113 builds terminalized settled-without-proof / missing-draft as
/// `failed_paid`. Those must reopen to `payment_unknown` so later backend proof
/// can still complete delivery — without authorizing another payment.
fn incomplete_settled_recovery(op: &OutboxOperation) -> bool {
    matches!(
        op.last_error.as_deref(),
        Some("settled payment has no valid proof")
            | Some("settled payment missing encrypted draft")
    )
}


pub(crate) fn call_block_binding(op: &OutboxOperation) -> Result<Option<(String, u32)>, konsensus_storage::StorageError> {
    recovery(op).map(|r| r.call_block).map_err(|e| konsensus_storage::StorageError::Conversion(e.to_string()))
}

pub(crate) fn call_offer_binding(op: &OutboxOperation) -> Result<Option<String>, konsensus_storage::StorageError> {
    recovery(op).map(|r| r.call_offer).map_err(|e| konsensus_storage::StorageError::Conversion(e.to_string()))
}

/// Caller provenance is retained even when payment recovery is compacted.
pub(crate) fn owner_funded_call_operation(op: &OutboxOperation) -> Result<bool, konsensus_storage::StorageError> {
    recovery(op).map(|r| r.caller.is_none() && !op.operation_id.starts_with("legacy:"))
        .map_err(|e| konsensus_storage::StorageError::Conversion(e.to_string()))
}

pub(crate) fn settled_call_block(op: &OutboxOperation) -> Result<bool, konsensus_storage::StorageError> {
    if op.kind != i64::from(konsensus_core::kind::KIND_CALL_BLOCK) { return Ok(false); }
    let data = recovery(op).map_err(|e| konsensus_storage::StorageError::Conversion(e.to_string()))?;
    Ok(data.settlement.as_ref().is_some_and(|details| settlement_matches(op, &data, details)))
}

pub(crate) fn bind_legacy_call_block(op: &mut OutboxOperation, binding: (String, u32)) -> Result<(), konsensus_storage::StorageError> {
    let mut data = recovery(op).map_err(|e| konsensus_storage::StorageError::Conversion(e.to_string()))?;
    data.call_block = Some(binding);
    encode(op, &data).map_err(|e| konsensus_storage::StorageError::Conversion(e.to_string()))
}

#[cfg(test)]
mod actual_fee_tests {
    use super::*;
    use serde_json::{json, Value};

    fn receipt(fee: Option<u64>) -> (OutboxOperation, Recovery) {
        let mut op = OutboxOperation::prepared("fee-test".into(), "peer".into(), 1, "request".into());
        op.payment_hash = Some("ab".repeat(32));
        op.settled_msat = 1000;
        op.state = "paid".into();
        let data = Recovery {
            expected_msat: 1000,
            ldk_fee_evidence: true,
            settlement: Some(PaymentDetails {
                payment_hash: "ab".repeat(32), preimage: Some("cd".repeat(32)),
                amount_msat: 1000, status: PaymentStatus::Settled,
                direction: PaymentDirection::Outgoing, timestamp: 0, memo: None, fee_msat: fee,
            }),
            fee_ceiling_msat: 5000,
            ..Default::default()
        };
        (op, data)
    }

    fn wire(backend: &str, mut op: OutboxOperation, data: Recovery) -> Value {
        encode(&mut op, &data).unwrap();
        serde_json::to_value(response(backend, &op, false).unwrap()).unwrap()
    }

    #[test]
    fn aggregate_fee_requires_all_settled_components_and_preserves_zero() {
        for fee in [0, 400] {
            let (op, data) = receipt(Some(fee));
            let result = wire("ldk", op, data);
            assert_eq!(result["fee_paid_msat"], fee);
            assert_eq!(result["max_routing_fee_msat"], 5000);
            assert_eq!(result["amount_msat"], 1000);
        }
        let (mut op, mut data) = receipt(Some(400));
        data.admission_msat = 2000;
        data.admission_fee_paid_msat = Some(30);
        op.readmission_msat = 3000;
        data.readmission_fee_paid_msat = Some(20);
        // A retry resets budgeting fees, but must retain all reporting evidence.
        data.admission_fee_msat = Some(0);
        assert_eq!(wire("ldk", op.clone(), data.clone())["fee_paid_msat"], 450);
        data.readmission_fee_paid_msat = None;
        assert!(wire("ldk", op.clone(), data.clone()).get("fee_paid_msat").is_none());
        op.readmission_msat = 0;
        data.admission_fee_paid_msat = None;
        assert!(wire("ldk", op.clone(), data.clone()).get("fee_paid_msat").is_none());
        data.admission_fee_paid_msat = Some(u64::MAX);
        assert!(wire("ldk", op, data).get("fee_paid_msat").is_none());
    }

    #[test]
    fn unknown_pending_or_mismatched_evidence_omits_fee_and_preserves_existing_result() {
        let (op, data) = receipt(None);
        let old_result = json!({"operation_id":"fee-test", "state":"paid", "accepted":false,
            "payment_hash":"ab".repeat(32), "retry_allowed":true, "max_routing_fee_msat":5000,
            "message_id":"", "delivered":false, "amount_msat":1000, "paid":true});
        assert_eq!(wire("ldk", op, data), old_result);
        let (mut checkpoint, data) = receipt(Some(400));
        checkpoint.settled_msat = 0;
        assert!(wire("ldk", checkpoint, data).get("fee_paid_msat").is_none());
        for status in [PaymentStatus::Pending, PaymentStatus::InFlight, PaymentStatus::Failed, PaymentStatus::Expired] {
            let (op, mut data) = receipt(Some(0));
            data.settlement.as_mut().unwrap().status = status;
            assert!(wire("ldk", op, data).get("fee_paid_msat").is_none());
        }
        for mutation in 0..5 {
            let (op, mut data) = receipt(Some(400));
            match mutation {
                0 => data.settlement.as_mut().unwrap().direction = PaymentDirection::Incoming,
                1 => data.settlement.as_mut().unwrap().payment_hash = "ef".repeat(32),
                2 => data.settlement.as_mut().unwrap().amount_msat = 2000,
                3 => data.admission_pending = true,
                _ => data.ldk_fee_evidence = false,
            }
            assert!(wire("ldk", op, data).get("fee_paid_msat").is_none());
        }
        for backend in ["lnd", "lnbits", "mock"] {
            let (op, data) = receipt(Some(400));
            assert!(wire(backend, op, data).get("fee_paid_msat").is_none());
        }
    }

    #[test]
    fn compacted_receipt_preserves_known_fee_but_legacy_receipts_stay_unknown() {
        let (mut op, data) = receipt(Some(400));
        let fee = reported_fee_paid_msat("ldk", &op, &data);
        op.recovery_compacted = true;
        let compacted = Recovery { ldk_fee_evidence: true, compacted_fee_paid_msat: fee, fee_ceiling_msat: 5000, ..Default::default() };
        assert_eq!(wire("ldk", op.clone(), compacted)["fee_paid_msat"], 400);
        assert!(wire("ldk", op, Recovery::default()).get("fee_paid_msat").is_none());
    }
}

#[cfg(test)]
mod handover_retry_tests {
    use super::*;
    use konsensus_core::{NodeIdentity, Recipient, UkmEnvelopeBuilder};
    use konsensus_crypto::{ratchet_message_from_bytes, ratchet_message_to_bytes, SessionManager};

    #[test]
    fn only_live_preacceptance_handover_deferrals_allow_reencryption() {
        let mut op = OutboxOperation::prepared("operation".into(), "peer".into(), 0, "request".into());
        for (state, reason, allowed) in [
            ("rejected_retryable", "session_handover: unavailable", true),
            ("paid", "session_handover: unavailable", true),
            ("sent", "session_handover: unavailable", true),
            ("rejected_retryable", "undecryptable: unavailable", false),
            ("rejected_retryable", "session_pending: unavailable", false),
            ("acked", "session_handover: unavailable", false),
            ("failed_paid", "session_handover: unavailable", false),
        ] {
            op.state = state.into();
            op.last_error = Some(reason.into());
            assert_eq!(handover_deferred(&op), allowed, "{state}: {reason}");
        }
    }

    #[tokio::test]
    async fn handover_retry_reencrypts_with_the_same_paid_proof() {
        let (_, a_identity) = NodeIdentity::generate().unwrap();
        let (_, b_identity) = NodeIdentity::generate().unwrap();
        let a_identity = Arc::new(a_identity);
        let b_identity = Arc::new(b_identity);
        let (aid, bid) = (*a_identity.node_id(), *b_identity.node_id());
        let a = SessionManager::new(a_identity);
        let b = SessionManager::new(Arc::clone(&b_identity));
        let init = a.initiate_session(&bid, &b.prekey_bundle().await).await.unwrap();
        b.accept_session(&aid, &init).await.unwrap();
        a.confirm_session(&bid).await;
        let init = a.encrypt(&bid, b"ready").await.unwrap();
        b.decrypt(&aid, &init).await.unwrap();
        let old = b.encrypt(&aid, b"first user message").await.unwrap();
        let mut env = UkmEnvelopeBuilder::new(1, bid, Recipient::Node(aid), ratchet_message_to_bytes(&old),
            PaymentProof::new(Sha256::digest([4; 32]).into(), [4; 32], 10)).build();
        env.signature = konsensus_core::Signature::from_ed25519(&b_identity.sign(&env.signable_bytes()));
        a.remove_session(&bid).await;
        let init = a.reinitiate_session(&bid, &b.prekey_bundle().await).await.unwrap();
        b.reaccept_session(&aid, &init).await.unwrap();
        a.confirm_session(&bid).await;
        let init = a.encrypt(&bid, b"recovered").await.unwrap();
        b.decrypt(&aid, &init).await.unwrap();
        assert!(a.preview_decrypt(&bid, &old).await.is_err());

        let retry = reencrypt_paid_envelope(&b, &b_identity, &env, b"first user message").await.unwrap();
        assert_eq!(a.decrypt(&bid, &ratchet_message_from_bytes(&retry.ciphertext).unwrap()).await.unwrap(), b"first user message");
        assert_ne!(retry.id, env.id);
        assert_eq!(retry.payment_proof.payment_hash, env.payment_proof.payment_hash);
        assert_eq!(retry.payment_proof.preimage, env.payment_proof.preimage);
        assert_eq!(retry.payment_proof.amount_msat, 10);
        assert_eq!(retry.nonce, env.nonce);
        retry.validate().unwrap();
        b_identity.verify(&retry.signable_bytes(), &retry.signature.to_ed25519()).unwrap();
    }
}

#[cfg(test)]
mod node_state_isolation_tests {
    use super::*;
    use crate::test_common::independent_test_state as test_state;

    #[test]
    fn a_counted_readmission_that_bought_nothing_is_given_back() {
        let mut data = Recovery { envelope_readmissions: 1, envelope_readmission_link: Some(5), envelope_readmitted_at_ms: vec![10], readmission_dispatches: 1, ..Default::default() };
        let before = ReadmissionAttempt::of(&data);
        data.readmission_attempt = Some(before.clone());
        data.envelope_readmissions += 1;
        data.envelope_readmission_link = Some(9);
        data.envelope_readmitted_at_ms.push(20);
        // Cut off before dispatch (a crash): the next entry gives it back.
        let mut cut = data.clone();
        cut.readmission_attempt.take().unwrap().settle(&mut cut);
        assert_eq!((cut.envelope_readmissions, cut.envelope_readmission_link, cut.envelope_readmitted_at_ms.clone()), (1, Some(5), vec![10]));
        assert!(cut.readmission_attempt.is_none());
        // It dispatched: it stays counted.
        data.readmission_dispatches += 1;
        data.readmission_attempt.take().unwrap().settle(&mut data);
        assert_eq!((data.envelope_readmissions, data.envelope_readmission_link, data.envelope_readmitted_at_ms), (2, Some(9), vec![10, 20]));
    }

    #[test]
    fn an_operation_saved_before_attempt_marks_reads_none() {
        let mut saved = serde_json::to_value(Recovery::default()).unwrap();
        assert!(saved.as_object_mut().unwrap().remove("readmission_attempt").is_some());
        let data: Recovery = serde_json::from_value(saved).unwrap();
        assert!(data.readmission_attempt.is_none());
    }

    #[test]
    fn operation_lock_capacity_is_isolated_between_app_states() {
        let a = test_state();
        let b = test_state();
        let held: Vec<_> = (0..1024)
            .map(|i| operation_lock(&a, &format!("operation-{i}")).unwrap())
            .collect();
        let a_clone = (*a).clone();
        assert!(Arc::ptr_eq(
            &held[0],
            &operation_lock(&a_clone, "operation-0").unwrap()
        ));
        assert!(operation_lock(&a_clone, "over-capacity").is_err());
        assert!(
            operation_lock(&b, "operation-0").is_ok(),
            "A's operations must not exhaust B's capacity"
        );
        drop(held);
    }

    /// A refused final-refusal write over a payment in flight is a plain
    /// conflict: the caller gets `ApiError::Conflict` (HTTP 409, "read its
    /// current state") once, with no retry loop here, and the operation stays
    /// in flight for recovery to settle. Both write paths of `paid_not_delivered`.
    #[tokio::test]
    async fn a_final_refusal_over_a_payment_in_flight_is_a_conflict_not_a_loop() {
        // The real SQLite store: both write paths, including the one that
        // drops the pending delivery, which the in-memory store lacks.
        let state = crate::test_common::test_state_with_storage(Arc::new(
            konsensus_storage::SqliteStorage::in_memory().await.unwrap()));
        for (i, (in_flight, with_message)) in [("paying", false), ("payment_unknown", false), ("paying", true), ("payment_unknown", true)].into_iter().enumerate() {
            let id = format!("guarded-{i}");
            let mut op = OutboxOperation::prepared(id.clone(), konsensus_core::NodeId::from_bytes([3; 32]).to_hex(), 0, "request".into());
            assert!(state.storage.insert_outbox_operation(&op).await.unwrap());
            op.state = in_flight.into();
            if with_message { op.message_id = Some(konsensus_core::MessageId::from_bytes([4; 32]).to_hex()); }
            assert!(state.storage.update_outbox_operation(&op).await.unwrap());
            op.version += 1;
            let Err(refused) = super::paid_not_delivered(&state, op.clone(), "test").await else {
                panic!("{in_flight}, message {with_message}: a final refusal over a payment in flight was written");
            };
            let (status, body) = refused.response_parts();
            assert_eq!(status, axum::http::StatusCode::CONFLICT, "{in_flight}, message {with_message}");
            assert_eq!((body["code"].as_str(), body["reason"].as_str()), (Some("payment_in_flight"), Some("payment_in_flight")), "{body}");
            assert_eq!((body["state"].as_str(), body["retry_allowed"].as_bool()), (Some(in_flight), Some(false)), "{body}");
            assert!(body["paid"].is_null(), "money in flight is not proven either way: {body}");
            let stored = state.storage.get_outbox_operation(&id).await.unwrap().unwrap();
            assert_eq!((stored.state.as_str(), stored.version), (in_flight, op.version), "{in_flight} stays in flight");
        }
    }

    /// A price that rose after payment leaves the operation `failed_paid`
    /// with an "insufficient payment:" reason. That row never reopens to a
    /// payment in flight (only the two legacy reasons do), so the in-flight
    /// guard can never refuse its paid-not-delivered write: the pending
    /// delivery is dropped and nothing is paid again.
    #[tokio::test]
    async fn a_price_changed_refusal_keeps_its_pending_drop() {
        use konsensus_core::{NodeIdentity, PaymentProof, Recipient, UkmEnvelopeBuilder};
        let state = crate::test_common::test_state_with_storage(Arc::new(
            konsensus_storage::SqliteStorage::in_memory().await.unwrap()));
        let (_, peer) = NodeIdentity::generate().unwrap();
        let envelope = UkmEnvelopeBuilder::new(1, *state.identity.node_id(), Recipient::Node(*peer.node_id()), vec![1], PaymentProof::new([0; 32], [0; 32], 1000)).build();
        state.storage.store_message(&envelope).await.unwrap();
        state.storage.prepare_delivery(&envelope.id, peer.node_id()).await.unwrap();
        let mut op = OutboxOperation::prepared("price".into(), peer.node_id().to_hex(), 1, "request".into());
        op.message_id = Some(envelope.id.to_hex());
        super::encode(&mut op, &Recovery::default()).unwrap();
        op.settled_msat = 1000;
        assert!(state.storage.insert_outbox_operation(&op).await.unwrap());
        op.state = "failed_paid".into();
        op.last_error = Some("insufficient payment: price rose to 2000 msat".into());
        assert!(state.storage.update_outbox_operation(&op).await.unwrap());
        op.version += 1;
        assert!(super::price_changed_after_payment(&op));
        assert!(!super::incomplete_settled_recovery(&op), "a price change never reopens to payment_unknown");
        assert_eq!(state.storage.count_pending_deliveries().await.unwrap(), 1);
        let Ok(reply) = super::paid_not_delivered(&state, op, "price_changed").await else {
            panic!("the price-changed refusal must be written");
        };
        assert_eq!(reply.0.paid, Some(true), "the 1000 msat paid stays reported");
        assert_eq!(state.storage.count_pending_deliveries().await.unwrap(), 0, "the paid envelope is never sent later");
        let stored = state.storage.get_outbox_operation("price").await.unwrap().unwrap();
        assert_eq!(stored.state, "failed_paid");
        assert_eq!(stored.settled_msat, 1000, "nothing paid again or topped up");
    }

    /// D7's in-flight variant. No production path reaches it: a price-changed
    /// refusal is only written after the operation was read as `failed_paid`,
    /// and that row never reopens. Forced here anyway: over a payment still in
    /// flight the refusal is the `payment_in_flight` 409, the row and its
    /// pending delivery are untouched and nothing is settled or paid by it.
    #[tokio::test]
    async fn a_price_changed_refusal_over_a_payment_in_flight_changes_nothing() {
        use konsensus_core::{NodeIdentity, PaymentProof, Recipient, UkmEnvelopeBuilder};
        let state = crate::test_common::test_state_with_storage(Arc::new(
            konsensus_storage::SqliteStorage::in_memory().await.unwrap()));
        let (_, peer) = NodeIdentity::generate().unwrap();
        let envelope = UkmEnvelopeBuilder::new(1, *state.identity.node_id(), Recipient::Node(*peer.node_id()), vec![1], PaymentProof::new([0; 32], [0; 32], 1000)).build();
        state.storage.store_message(&envelope).await.unwrap();
        state.storage.prepare_delivery(&envelope.id, peer.node_id()).await.unwrap();
        for (i, in_flight) in ["paying", "payment_unknown"].into_iter().enumerate() {
            let id = format!("price-in-flight-{i}");
            let mut op = OutboxOperation::prepared(id.clone(), peer.node_id().to_hex(), 1, "request".into());
            op.message_id = Some(envelope.id.to_hex());
            assert!(state.storage.insert_outbox_operation(&op).await.unwrap());
            op.state = in_flight.into();
            assert!(state.storage.update_outbox_operation(&op).await.unwrap());
            op.version += 1;
            let Err(refused) = super::paid_not_delivered(&state, op.clone(), "price_changed").await else {
                panic!("{in_flight}: a price-changed refusal over a payment in flight was written");
            };
            let (status, body) = refused.response_parts();
            assert_eq!((status, body["code"].as_str()), (axum::http::StatusCode::CONFLICT, Some("payment_in_flight")), "{body}");
            assert_eq!(state.storage.count_pending_deliveries().await.unwrap(), 1, "{in_flight}: the pending delivery is kept for recovery");
            let stored = state.storage.get_outbox_operation(&id).await.unwrap().unwrap();
            assert_eq!((stored.state.as_str(), stored.version, stored.settled_msat), (in_flight, op.version, 0), "{in_flight}: unchanged, nothing settled");
        }
    }

    #[tokio::test]
    async fn resend_pacing_is_isolated_between_app_states() {
        let a = test_state();
        let b = test_state();
        let key = "same-operation".to_owned();
        paces(&a).insert(
            key.clone(),
            Pace {
                failures: 1,
                due: tokio::time::Instant::now() + RESEND_BASE,
                link: Link::Offline,
            },
        );
        let a_clone = (*a).clone();
        assert!(paces(&a_clone).contains_key(&key));
        assert!(
            !paces(&b).contains_key(&key),
            "A's resend delay must not suppress B's operation"
        );
        prune_paces(&b, &Default::default());
        assert!(
            paces(&a).contains_key(&key),
            "B's sweep must not prune A's pacing"
        );
        prune_paces(&a, &Default::default());
        assert!(!paces(&a_clone).contains_key(&key));
    }

    /// A final refusal is stored as `failed_paid` whatever was paid. The reply
    /// says paid only when money was settled: a free or privileged send that
    /// was refused reports `paid: false` and no paid-not-delivered reason.
    #[test]
    fn a_failed_paid_state_reports_paid_only_when_money_settled() {
        for (settled, paid) in [(0i64, Some(false)), (1_000, Some(true))] {
            let mut op = konsensus_storage::OutboxOperation::prepared("op".into(), "peer".into(), 0, "h".into());
            op.state = "failed_paid".into();
            op.settled_msat = settled;
            op.recovery = serde_json::to_vec(&super::Recovery::default()).unwrap();
            op.last_error = Some("invalid signature: refused at the gate".into());
            let shown = super::response("mock", &op, false).unwrap();
            assert_eq!(shown.state, "failed_paid");
            assert_eq!((shown.paid, shown.amount_msat), (paid, settled as u64), "settled {settled}");
            assert!(!shown.retry_allowed);
            assert_eq!(shown.paid_not_delivered, None, "a peer reason is never shown as paid-not-delivered");
            let json = serde_json::to_value(&shown).unwrap();
            assert_eq!(json["paid"], serde_json::json!(paid));
        }
    }

    /// `paid` is a proof, not an absence: unresolved states and impossible
    /// amounts say nothing, a readmission alone counts as paid, and a
    /// never-paid state is unpaid only while nothing was settled.
    #[test]
    fn paid_is_proven_only_where_settlement_is_over() {
        let op = |state: &str, settled: i64, readmission: i64| {
            let mut op = konsensus_storage::OutboxOperation::prepared("op".into(), "peer".into(), 0, "h".into());
            op.state = state.into();
            op.settled_msat = settled;
            op.readmission_msat = readmission;
            op
        };
        for state in ["paying", "payment_unknown", "held", "paid", "sent", "acked", "rejected_retryable"] {
            assert_eq!(super::paid_proven(&op(state, 0, 0), 0), None, "{state} with 0 is not proof of no payment");
            assert_eq!(super::paid_proven(&op(state, 1000, 0), 0), Some(true), "{state}");
        }
        for state in ["prepared", "released", "abandoned", "expired_unpaid"] {
            assert_eq!(super::paid_proven(&op(state, 0, 0), 0), Some(false), "{state}");
            assert_eq!(super::paid_proven(&op(state, 5, 0), 0), None, "{state} contradicting a settled amount");
        }
        assert_eq!(super::paid_proven(&op("failed_paid", 0, 0), 0), Some(false), "a final refusal with nothing settled");
        for state in ["paid", "sent", "acked", "rejected_retryable", "failed_paid"] {
            assert_eq!(super::paid_proven(&op(state, 0, 0), 1), Some(true), "{state}: admission alone");
            assert_eq!(super::paid_proven(&op(state, 0, 300), 0), Some(true), "{state}: readmission alone");
            assert_eq!(super::paid_proven(&op(state, 1, 0), 0), Some(true), "{state}");
            assert_eq!(super::paid_proven(&op(state, -1, 0), 0), None, "{state}: a negative amount is not unpaid");
        }
        let mut negative = op("failed_paid", -5, 0);
        negative.recovery = serde_json::to_vec(&super::Recovery::default()).unwrap();
        let shown = super::response("mock", &negative, false).unwrap();
        assert_eq!((shown.amount_msat, shown.paid), (0, None), "a negative amount is neither huge nor unpaid");
        let mut undecodable = op("failed_paid", 0, 0);
        undecodable.recovery = b"not a recovery record".to_vec();
        let ApiError::Operation { paid, .. } = super::contextual(ApiError::OperationConflict("failed_paid"), &undecodable) else { panic!() };
        assert_eq!(paid, None, "an undecodable recovery record proves nothing");
    }

    /// An operation error reports `paid` from the settled amount, so a final
    /// refusal of a free send never reads as paid in the error body either.
    #[tokio::test]
    async fn an_operation_error_reports_paid_from_the_settled_amount() {
        use axum::response::IntoResponse;
        for (settled, paid) in [(0i64, serde_json::json!(false)), (1_000, serde_json::json!(true)), (-5, serde_json::Value::Null)] {
            let mut op = konsensus_storage::OutboxOperation::prepared("op".into(), "peer".into(), 0, "h".into());
            op.state = "failed_paid".into();
            op.settled_msat = settled;
            op.recovery = serde_json::to_vec(&super::Recovery::default()).unwrap();
            let response = super::contextual(ApiError::OperationConflict("failed_paid"), &op).into_response();
            let body = axum::body::to_bytes(response.into_body(), 4096).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["code"], "failed_paid");
            assert_eq!(body["paid"], paid, "settled {settled}");
            assert_eq!(body["settled_msat"], settled.max(0), "a negative amount is shown as 0");
        }
    }

    /// A paid envelope held for session recovery past its deferral reads as
    /// paid and not delivered, yet stays retryable: its proof was never burned.
    #[test]
    fn an_expired_handover_deferral_is_shown_but_not_final() {
        let mut op = konsensus_storage::OutboxOperation::prepared("op".into(), "peer".into(), 0, "h".into());
        op.state = "rejected_retryable".into();
        op.settled_msat = 2_001;
        op.recovery = serde_json::to_vec(&super::Recovery::default()).unwrap();
        op.last_error = Some("session_handover: session recovery is pending; retry the existing operation".into());
        let ttl = konsensus_storage::ENVELOPE_DEFERRAL_TTL_MS;
        assert!(!super::handover_deferral_expired(&op, op.updated_at + ttl - 1));
        op.updated_at -= ttl;
        let shown = super::response("mock", &op, false).unwrap();
        assert!(shown.paid_not_delivered.as_deref().is_some_and(|why| why.starts_with("deferral_expired") && why.contains("2001 msat")), "{:?}", shown.paid_not_delivered);
        assert!(shown.retry_allowed, "not final: a retry delivers it with the same payment");
        assert_eq!(shown.state, "rejected_retryable");
    }

    /// Past the per-contact limit only the owner's own session with the
    /// explicit flag buys another; a metered caller with the flag buys
    /// nothing (the cap and the envelope ceiling apply to both).
    #[test]
    fn only_the_owner_passes_the_contact_limit_and_only_when_asked() {
        let owner = crate::metered::MeteredSpend::for_test(None);
        let paired = crate::metered::MeteredSpend::for_test(Some("app"));
        assert!(super::may_pass_contact_limit(&owner, true), "the owner's explicit request");
        assert!(!super::may_pass_contact_limit(&owner, false), "the owner without asking");
        assert!(!super::may_pass_contact_limit(&paired, true), "a metered caller with the flag buys nothing");
        assert!(!super::may_pass_contact_limit(&paired, false));
    }

    /// One re-admission per link; two unproductive or four in all, then
    /// paid, not delivered. A re-admission lost to a link drop is not
    /// unproductive.
    #[test]
    fn readmission_is_once_per_link_and_capped_per_envelope() {
        use super::{readmission_step, ReadmissionStep::*, Recovery};
        let data = |done, unproductive| Recovery {
            envelope_readmissions: done, envelope_unproductive_readmissions: unproductive, ..Default::default()
        };
        assert_eq!(readmission_step(&data(0, 0), None, false), Wait, "no link: wait for one");
        assert_eq!(readmission_step(&data(0, 0), Some(1), false), Readmit);
        assert_eq!(readmission_step(&data(1, 1), Some(1), true), Wait, "refused again on its link: no second one there");
        assert_eq!(readmission_step(&data(1, 0), Some(2), false), Readmit, "lost to a drop: a new link tries again");
        assert_eq!(readmission_step(&data(3, 0), Some(4), false), Readmit, "three drops still deliver");
        assert_eq!(readmission_step(&data(2, 2), Some(3), false), GiveUp, "two unproductive");
        assert_eq!(readmission_step(&data(4, 0), Some(5), false), GiveUp, "the hard ceiling, whatever the reason");
        assert_eq!(readmission_step(&data(4, 0), None, false), GiveUp);
    }
}

#[cfg(test)]
mod link_id_tests {
    use super::link_ids;
    use konsensus_core::NodeId;
    use std::time::{Duration, Instant};

    /// The key of "one re-admission per link" is fixed for the connection:
    /// it is read from the instant the transport recorded at connect and no
    /// clock is read for it, so a millisecond boundary, NTP slewing or a
    /// wall-clock step (+1 ms, +2 s, -1 h) cannot change it.
    #[test]
    fn a_link_keeps_one_id_for_the_life_of_its_connection() {
        let peer = NodeId::from_bytes([71; 32]);
        let since = Instant::now();
        let id = link_ids::id(&peer, since);
        for wait in [Duration::from_millis(1), Duration::from_millis(2), Duration::from_millis(5)] {
            std::thread::sleep(wait);
            assert_eq!(link_ids::id(&peer, since), id, "the same connection, the same id");
        }
        let reconnect = since + Duration::from_millis(1);
        assert_ne!(link_ids::id(&peer, reconnect), id, "a reconnect is a new link");
        assert_ne!(link_ids::id(&NodeId::from_bytes([72; 32]), since), id, "another peer's link is another link");
        assert_eq!(link_ids::id(&peer, since), id);
    }

    /// The id is a PRF of a per-process random key: two key draws give
    /// different ids for the same (peer, instant), so an id from another
    /// process (or before a restart) does not name this link.
    #[test]
    fn two_key_draws_give_different_ids_for_the_same_link() {
        let peer = NodeId::from_bytes([75; 32]);
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        rand::TryRng::try_fill_bytes(&mut rand::rngs::SysRng, &mut a).expect("OS randomness");
        rand::TryRng::try_fill_bytes(&mut rand::rngs::SysRng, &mut b).expect("OS randomness");
        assert_ne!(a, b);
        assert_ne!(link_ids::keyed(&a, &peer, 12_345), link_ids::keyed(&b, &peer, 12_345));
        assert_eq!(link_ids::keyed(&a, &peer, 12_345), link_ids::keyed(&a, &peer, 12_345), "one key, one id");
    }

    /// Owner-closed review thread (#781): a full table used to evict the
    /// EARLIEST-connected link, which is the longest-lived live one (a hub).
    /// Its next lookup then issued a new id, so a second admission could be
    /// bought on the same link. Ids are now computed, not stored: after any
    /// number of other links, a live link keeps its id.
    #[test]
    fn a_live_link_keeps_its_id_after_any_number_of_other_links() {
        let hub = NodeId::from_bytes([73; 32]);
        let hub_since = Instant::now();
        let id = link_ids::id(&hub, hub_since);
        for i in 0..10_000u32 {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&i.to_be_bytes());
            b[31] = 0xee;
            link_ids::id(&NodeId::from_bytes(b), hub_since + Duration::from_nanos(u64::from(i) + 1));
        }
        assert_eq!(link_ids::id(&hub, hub_since), id, "the hub's live link keeps its id past 4,096 other links");
    }

    /// An instant before the first lookup (a connection the transport
    /// recorded earlier) gets a distinct, stable id too.
    #[test]
    fn links_connected_before_the_first_lookup_keep_distinct_ids() {
        let peer = NodeId::from_bytes([74; 32]);
        let now = Instant::now();
        let Some(early) = now.checked_sub(Duration::from_secs(3600)) else { return };
        let earlier = early - Duration::from_nanos(1);
        let (a, b) = (link_ids::id(&peer, early), link_ids::id(&peer, earlier));
        assert_ne!(a, b, "one nanosecond apart is another link");
        assert_eq!(link_ids::id(&peer, early), a);
        assert_eq!(link_ids::id(&peer, earlier), b);
    }
}
