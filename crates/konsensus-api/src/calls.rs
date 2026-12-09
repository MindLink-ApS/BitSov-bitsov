//! This node's 1:1 call state (kinds 400-404), shared by the compose path
//! (outgoing) and the receive path (incoming). The rules are the pure
//! transitions in [`konsensus_core::payloads::call`]; the state is stored
//! durably (`call_state`), so a restart keeps used ids, live calls and our
//! reserved signals.
//!
//! Outgoing: `reserve` (before any quote or payment, bound to the operation
//! id) → `commit` (once the payment settled, before dispatch) → `resolve`
//! (after compose returns: release a definite nonpayment, keep an ambiguous
//! one for a same-operation retry). `recover` settles or releases what a crash
//! left, before the receive and outbox workers start.
//!
//! Read-modify-write is serialised by one process-wide async lock; the
//! backing store is one node's database.

pub mod devices;

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use konsensus_core::payloads::call::{self as rules, CallEntry, CallRefusal, CallSignal, Settlement};
use konsensus_core::types::NodeId;
use konsensus_storage::Storage;

use crate::error::ApiError;
use crate::state::AppState;

/// How long to wait for the callee's own answer to a call price query.
const PRICE_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// A call price answer older than this is not a quote.
const PRICE_ANSWER_MAX_AGE: Duration = Duration::from_secs(60);
/// At most one `PriceQuery` per peer this often; callers inside the window
/// wait for that query's answer instead of sending another (review follow-up).
const PRICE_QUERY_MIN_INTERVAL: Duration = Duration::from_secs(2);

fn lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

type ClosingKey = (usize, NodeId, String);
fn closing_notices() -> &'static Mutex<std::collections::HashSet<ClosingKey>> {
    static NOTICES: OnceLock<Mutex<std::collections::HashSet<ClosingKey>>> = OnceLock::new();
    NOTICES.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}
fn closing_key(state: &AppState, peer: NodeId, id: &str) -> ClosingKey {
    (std::sync::Arc::as_ptr(&state.storage) as *const () as usize, peer, id.into())
}

/// At most eight maintenance notifications keep their holds available until
/// compose can journal a child draw. Cancellation/restart leaves ordinary
/// reconciliation responsible for releasing the hold.
struct ClosingNotice(ClosingKey);
type ClosingNotification = (NodeId, String, tokio::sync::OwnedSemaphorePermit, ClosingNotice);
impl ClosingNotice {
    fn new(state: &AppState, peer: NodeId, id: &str) -> Self {
        let key = closing_key(state, peer, id);
        closing_notices().lock().unwrap_or_else(|e| e.into_inner()).insert(key.clone());
        Self(key)
    }
}
impl Drop for ClosingNotice {
    fn drop(&mut self) {
        closing_notices().lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Whether `kind` is 1:1 call signalling (400-404).
pub fn is_call_kind(kind: u16) -> bool {
    (konsensus_core::kind::KIND_CALL_INVITE..=konsensus_core::kind::KIND_CALL_BLOCK).contains(&kind)
}

type Store<'a> = &'a dyn Storage;

/// Media-path admission for exactly this peer and call. Storage errors and
/// calls without a settled block fail closed. Time is Unix milliseconds.
pub async fn call_media_admitted(store: Store<'_>, peer: &NodeId, call_id: &str, now: u64) -> bool {
    store.call_get(peer, call_id).await.ok().flatten().is_some_and(|entry| entry.media_admitted(now))
}

mod media_detach;
pub use media_detach::{detach_callee_media, publish_media_attachment, replay_media_detaches, stop_media_attachment, MediaDetach, MediaDetachOutcome};

/// End expired calls durably, retaining pending evidence and tombstones.
/// Only callee entries are returned for a best-effort 403 Unpaid notification.
pub async fn expire_calls(store: Store<'_>, now: u64) -> Result<Vec<(NodeId, String)>, konsensus_storage::StorageError> {
    // Replay failures must not prevent ordinary unpaid expiry.
    if let Err(error) = replay_media_detaches(store, now, false).await {
        tracing::warn!(%error, "call media replay deferred");
    }
    let _g = lock().lock().await;
    let mut expired = Vec::new();
    for (peer, call_id, entry) in store.call_live().await? {
        if now <= entry.deadline_ms { continue; }
        // at() may discard a very old row; keep a tombstone until the next
        // ordinary replay sweep so a notification never opens a fresh call.
        let mut next = entry.clone().at(now).unwrap_or(rules::CallEntry {
            phase: rules::Phase::Ended,
            end_reason: Some(rules::HangupReason::Unpaid),
            deadline_ms: entry.deadline_ms.saturating_add(rules::TOMBSTONE_MS),
            ..entry
        });
        if next.side == rules::Side::Callee {
            match media_detach::media_attachment_stopped(store, &peer, &call_id).await {
                Ok(true) => next.paid_until_ms = Some(0),
                Ok(false) => {},
                Err(error) => {
                    tracing::warn!(%error, "call media expiry state unavailable; resume closed");
                    next.paid_until_ms = Some(0);
                }
            }
        }
        if let Err(error) = store.call_put(&peer, &call_id, &next).await {
            tracing::warn!(%error, "call expiry deferred");
            continue;
        }
        if next.side == rules::Side::Callee {
            expired.push((peer, call_id));
        }
    }
    Ok(expired)
}


/// A hold pins the owner's setting for that call, including across restart.
/// Owner-authorized calls without a grant use the current node setting.
pub(crate) fn call_max_minutes(state: &AppState, peer: &NodeId, id: &str) -> u16 {
    state.pairing.as_ref().and_then(|s| s.call_spend_status(&peer.to_hex(), id))
        .map_or(state.max_call_minutes, |s| s.max_call_minutes)
}

/// End of a caller's paid time once every minute its hold allows is paid:
/// the call's duration-cap boundary. `None` while minutes remain.
fn duration_cap_until(entry: &CallEntry, minutes: u32) -> Option<u64> {
    let until = entry.paid_until_ms.filter(|_| entry.next_block_seq >= minutes)?;
    Some(until.saturating_sub(u64::from(entry.next_block_seq - minutes) * rules::CALL_BLOCK_MS))
}

fn duration_cap_reached(entry: &CallEntry, minutes: u32, now: u64) -> bool {
    duration_cap_until(entry, minutes).is_some_and(|until| now >= until)
}

async fn expire_call_caps(state: &AppState, now: u64, slots: &std::sync::Arc<tokio::sync::Semaphore>)
    -> Result<Vec<ClosingNotification>, konsensus_storage::StorageError> {
    let _guard = lock().lock().await;
    let mut expired = Vec::new();
    for (peer, id, mut entry) in state.storage.call_live().await? {
        if entry.side != rules::Side::Caller || entry.phase != rules::Phase::Live { continue; }
        let minutes = u32::from(call_max_minutes(state, &peer, &id));
        let Some(until) = duration_cap_until(&entry, minutes) else { continue };
        if now < until { continue; }
        entry.phase = rules::Phase::Ended;
        entry.end_reason = Some(rules::HangupReason::DurationCap);
        entry.deadline_ms = until.saturating_add(rules::TOMBSTONE_MS);
        match state.storage.call_put(&peer, &id, &entry).await {
            Ok(()) => {
                // Register while the call lock still orders us with every
                // reconciler: Ended must never expose an unprotected hold.
                if let Ok(permit) = slots.clone().try_acquire_owned() {
                    let closing = ClosingNotice::new(state, peer, &id);
                    expired.push((peer, id, permit, closing));
                }
            },
            Err(error) => tracing::warn!(%error, "call duration expiry deferred"),
        }
    }
    Ok(expired)
}

/// Timer maintenance: expiry is committed before any network operation.
/// Hangups use the ordinary paid compose path, never re-admit a disconnected
/// peer, and cannot restore media. A failed notification cannot prolong a call.
pub async fn maintain_calls(state: &std::sync::Arc<AppState>, now: u64) -> Result<(), konsensus_storage::StorageError> {
    use crate::handlers::messages::{compose_for, ComposeRequest};
    // No network wait in the expiry loop and no unbounded task/queue growth.
    static NOTIFICATIONS: OnceLock<std::sync::Arc<tokio::sync::Semaphore>> = OnceLock::new();
    let slots = NOTIFICATIONS.get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(8)));
    let mut expired: Vec<_> = expire_call_caps(state, now, slots).await?.into_iter()
        .map(|(peer, id, permit, closing)| (peer, id, rules::HangupReason::DurationCap, permit, closing)).collect();
    match expire_calls(state.storage.as_ref(), now).await {
        Ok(calls) => expired.extend(calls.into_iter().filter_map(|(peer, id)| {
            let permit = slots.clone().try_acquire_owned().ok()?;
            let closing = ClosingNotice::new(state, peer, &id);
            Some((peer, id, rules::HangupReason::Unpaid, permit, closing))
        })),
        Err(error) => tracing::warn!(%error, "call expiry sweep deferred"),
    }
    for (peer, call_id, reason, permit, closing) in expired {
        let state = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let plaintext = serde_json::json!({"v": 1, "call_id": call_id, "reason": reason.as_str()}).to_string();
            let mut request = ComposeRequest {
                operation_id: Some(uuid::Uuid::new_v4().to_string()), wait_ack_ms: Some(0),
                max_routing_fee_msat: Some(0), max_total_msat: Some(crate::spend_budget::CALL_CLOSING_MSAT), max_recipient_msat: None,
                max_block_msat: None, max_hold_msat: None,
                recipient: peer.to_hex(), is_room: false, kind: konsensus_core::kind::KIND_CALL_HANGUP,
                plaintext, references: Vec::new(), deliver_when_reachable: false,
            };
            // Keep the call's original funding authority, even when the grant
            // is gone. A refusal leaves the call ended without an owner debit.
            let result = tokio::time::timeout(Duration::from_secs(5), async {
                let auth = crate::metered::MeteredSpend::call_timeout(&state, &peer, &call_id, reason).await;
                if auth.is_metered() {
                    let (allowance, fee) = state.pairing.as_ref()
                        .and_then(|s| s.call_closing_limits(&peer.to_hex(), &call_id)).unwrap_or((0, 0));
                    request.max_total_msat = Some(allowance);
                    request.max_routing_fee_msat = Some(fee);
                }
                compose_for(auth, state.clone(), request).await
            }).await;
            if !matches!(result, Ok(Ok(_))) {
                tracing::debug!(%peer, "call ended; best-effort hangup notification failed");
            }
            drop(closing);
            if let Err(error) = reconcile_call_spend(&state, now_ms()).await {
                tracing::warn!(%error, "call closing hold cleanup deferred");
            }
        });
    }
    if let Err(error) = reconcile_call_spend(state, now).await {
        tracing::warn!(%error, "call spend maintenance deferred");
    }
    Ok(())
}

/// Before this version a revoked grant left no hold to identify its calls.
/// Both the originating offer and block zero must prove owner authority;
/// later owner-paid blocks cannot change a grant-funded call's provenance.
/// Missing/unreadable evidence fails closed.
pub(crate) async fn owner_funded_call(state: &AppState, peer: &NodeId, call_id: &str) -> Result<bool, konsensus_storage::StorageError> {
    use crate::handlers::messages::operations;
    let own = state.identity.node_id();
    let own_hex = own.to_hex();
    for kind in [konsensus_core::kind::KIND_CALL_INVITE, konsensus_core::kind::KIND_CALL_BLOCK] {
        let query = konsensus_storage::MessageListQuery::NodeKind { me: &own_hex, kind };
        let mut cursor = None;
        let mut owner = false;
        // Bound legacy history work as well as the enclosing notification timeout.
        'pages: for _ in 0..64 {
            let page = state.storage.message_page_with_diagnostics(&query, 64, None, cursor.as_ref()).await?;
            if page.unreadable_count > 0 { return Ok(false); }
            let Some(last) = page.items.last() else { return Ok(false) };
            cursor = Some(konsensus_storage::ListCursor { timestamp: last.timestamp, id: last.id.to_hex() });
            for envelope in page.items {
                if envelope.sender != *own || envelope.recipient != konsensus_core::Recipient::Node(*peer) { continue; }
                let Some(op) = state.storage.get_outbox_operation_by_message(&envelope.id).await? else { return Ok(false) };
                let binding = if kind == konsensus_core::kind::KIND_CALL_BLOCK { operations::call_block_binding(&op)? }
                    else { operations::call_offer_binding(&op)?.map(|id| (id, 0)) };
                let (id, seq) = match binding {
                    Some(binding) => binding,
                    None => {
                        let Some(cipher) = &state.plaintext_cipher else { return Ok(false) };
                        let Some(cached) = state.storage.get_message_plaintext(&envelope.id).await? else { return Ok(false) };
                        let plaintext = cipher.decrypt(&envelope.id.to_hex(), &cached).map_err(|e| konsensus_storage::StorageError::Conversion(e.to_string()))?;
                        let signal = CallSignal::parse(kind, std::str::from_utf8(&plaintext)
                            .map_err(|e| konsensus_storage::StorageError::Conversion(e.to_string()))?)
                            .map_err(|e| konsensus_storage::StorageError::Conversion(e.to_string()))?;
                        (signal.call_id, signal.seq.unwrap_or_default())
                    },
                };
                if id == call_id && seq == 0 {
                    owner = operations::owner_funded_call_operation(&op)?;
                    break 'pages;
                }
            }
        }
        if !owner { return Ok(false); }
    }
    Ok(true)
}

/// End-path and restart cleanup. Missing, ended and expired call rows release
/// the unallocated hold. Child debits stay in the existing outbox recovery
/// journal until settlement is known. Errors retain liability for the sweep.
pub async fn reconcile_call_spend(state: &AppState, now: u64) -> Result<(), konsensus_storage::StorageError> {
    let Some(service) = &state.pairing else { return Ok(()) };
    let _guard = lock().lock().await;
    let mut first_error = None;
    for (reservation, terms) in service.call_spend_holds() {
        let result = async {
            let peer = NodeId::from_hex(&terms.peer).map_err(|e| konsensus_storage::StorageError::Serialization(e.to_string()))?;
            if closing_notices().lock().unwrap_or_else(|e| e.into_inner())
                .contains(&closing_key(state, peer, &terms.call_id)) { return Ok(()); }
            let entry = state.storage.call_get(&peer, &terms.call_id).await?.and_then(|e| e.at(now));
            // A pending block can still reopen an Unpaid call. Keep the unused
            // bundle through that bounded window; never recreate a closed hold
            // after settlement. Outside it only the child liability stays held.
            let can_resume = match entry.as_ref().filter(|e| e.side == rules::Side::Caller
                && e.phase == rules::Phase::Ended && e.end_reason == Some(rules::HangupReason::Unpaid)) {
                Some(e) => {
                    let resume_until = e.deadline_ms.saturating_sub(rules::TOMBSTONE_MS).saturating_add(rules::CALL_BLOCK_RESUME_MS);
                    if now <= resume_until && e.pending.as_ref().is_some_and(|p| p.kind == konsensus_core::kind::KIND_CALL_BLOCK) {
                        true
                    } else if e.next_block_seq > 0 && now <= resume_until.saturating_add(rules::CALL_BLOCK_MS).saturating_add(rules::CALL_BLOCK_GRACE_MS) {
                        // Settlement clears pending before delivery. A callee
                        // can grant a fresh interval near its resume boundary;
                        // allow that still-usable receipt to arrive, bounded by
                        // one interval plus grace and backed by the actual queue.
                        awaiting_block_grant(state, &peer, &terms.call_id, e.next_block_seq - 1).await?
                    } else { false }
                },
                None => false,
            };
            if !can_resume && entry.is_none_or(|e| e.phase == rules::Phase::Ended) {
                service.close_call_spend(&reservation).map_err(|e| konsensus_storage::StorageError::Serialization(e.to_string()))?;
            }
            Ok::<_, konsensus_storage::StorageError>(())
        }.await;
        if let Err(error) = result {
            tracing::warn!(%error, "call hold cleanup deferred");
            first_error.get_or_insert(error);
        }
    }
    for (peer, call_id) in service.call_media_clients() {
        let result = async {
            let node = NodeId::from_hex(&peer).map_err(|e| konsensus_storage::StorageError::Conversion(e.to_string()))?;
            let entry = state.storage.call_get(&node, &call_id).await?.and_then(|e| e.at(now));
            if entry.is_none_or(|e| e.phase == rules::Phase::Ended
                && !(e.end_reason == Some(rules::HangupReason::Unpaid)
                    && now <= e.deadline_ms.saturating_sub(rules::TOMBSTONE_MS)
                        .saturating_add(rules::CALL_BLOCK_RESUME_MS).saturating_add(rules::CALL_BLOCK_MS)
                        .saturating_add(rules::CALL_BLOCK_GRACE_MS))) {
                service.forget_call_client(&peer, &call_id);
            }
            Ok::<_, konsensus_storage::StorageError>(())
        }.await;
        if let Err(error) = result { first_error.get_or_insert(error); }
    }
    if let Err(error) = service.prune_call_spend((now / 1000).min(i64::MAX as u64) as i64) {
        first_error.get_or_insert(konsensus_storage::StorageError::Serialization(error.to_string()));
    }
    // Revocation removes budgets, but must not erase the funding provenance
    // of calls that can still expire. Retain it through each replay tombstone.
    let mut forgotten = Vec::new();
    for key in service.call_spend_grant_keys() {
        let Some((peer, id)) = key.split_once(':') else { continue };
        let result = async {
            let peer = NodeId::from_hex(peer).map_err(|e| konsensus_storage::StorageError::Serialization(e.to_string()))?;
            state.storage.call_get(&peer, id).await.map(|entry| entry.is_none())
        }.await;
        match result {
            Ok(true) => forgotten.push(key),
            Ok(false) => {},
            Err(error) => { first_error.get_or_insert(error); },
        }
    }
    if let Err(error) = service.forget_call_spend_grants(&forgotten) {
        first_error.get_or_insert(konsensus_storage::StorageError::Serialization(error.to_string()));
    }
    if let Some(error) = first_error { return Err(error); }
    Ok(())
}

async fn awaiting_block_grant(state: &AppState, peer: &NodeId, call_id: &str, seq: u32) -> Result<bool, konsensus_storage::StorageError> {
    // A crash can also follow the local call commit but precede atomic queue
    // materialization. Its settled payment evidence is already in the journal.
    for op in state.storage.list_recoverable_operations().await? {
        if op.recipient == peer.to_hex() && matches!(op.state.as_str(), "paying" | "payment_unknown")
            && crate::handlers::messages::operations::settled_call_block(&op)? {
            match crate::handlers::messages::operations::call_block_binding(&op)? {
                Some((call, block)) if call == call_id && block == seq => return Ok(true),
                // Older unmaterialized rows cannot yet supply their cache. Keep
                // this peer's bounded allowance until recovery identifies them.
                None => return Ok(true),
                _ => {},
            }
        }
    }
    // Read the journal before the queue: materialization moves evidence
    // atomically from paying to paid+queued. The reverse order can miss both.
    for (id, _) in state.storage.get_pending_for_peer(peer).await? {
        let Some(op) = state.storage.get_outbox_operation_by_message(&id).await? else { continue };
        if op.kind != i64::from(konsensus_core::kind::KIND_CALL_BLOCK)
            || op.recipient != peer.to_hex() || !matches!(op.state.as_str(), "paid" | "sent") { continue; }
        let Some(envelope) = state.storage.get_message(&id).await? else { continue };
        if envelope.kind != konsensus_core::kind::KIND_CALL_BLOCK || envelope.sender != *state.identity.node_id()
            || envelope.recipient != konsensus_core::Recipient::Node(*peer) { continue; }
        // A paid queue row is sufficient even if a crash preceded first send.
        let (call, block) = match crate::handlers::messages::operations::call_block_binding(&op)? {
            Some(binding) => binding,
            None => {
                let cipher = state.plaintext_cipher.as_ref().ok_or_else(||
                    konsensus_storage::StorageError::Conversion("legacy paid block cipher unavailable".into()))?;
                cached_call_block_binding(state.storage.as_ref(), cipher, &id).await?
            },
        };
        if call == call_id && block == seq {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) async fn fail_outgoing(state: &AppState, peer: &NodeId, plaintext: &str) -> Result<(), konsensus_storage::StorageError> {
    let Ok(signal) = konsensus_core::wire_json::from_str::<CallSignal>(plaintext) else { return Ok(()) };
    fail_call(state, peer, &signal.call_id, None).await
}

/// Idempotent terminal cleanup uses the durable call binding, even when its
/// pending reservation has already been released by an earlier attempt.
pub(crate) async fn fail_call(state: &AppState, peer: &NodeId, call_id: &str,
    refused_request: Option<(&str, &str)>) -> Result<(), konsensus_storage::StorageError> {
    let _guard = lock().lock().await;
    if let Some(mut entry) = state.storage.call_get(peer, call_id).await? {
        let previous = entry.clone();
        if entry.phase != rules::Phase::Ended
            || (refused_request.is_some() && entry.end_reason == Some(rules::HangupReason::Unpaid)) {
            entry.phase = rules::Phase::Ended;
            entry.end_reason = Some(rules::HangupReason::Failed);
            entry.deadline_ms = now_ms().saturating_add(rules::TOMBSTONE_MS);
        }
        if refused_request.is_some_and(|(id, hash)| entry.pending.as_ref().is_some_and(|p| p.is(id, hash))) {
            entry.pending = None;
        }
        if entry != previous {
            state.storage.call_put(peer, call_id, &entry).await?;
        }
    }
    Ok(())
}

/// Reserve before sending the offer; block zero also supports already-answered
/// calls created before this slice. The call lock orders reservation with expiry.
pub(crate) async fn ensure_call_spend(auth: &crate::metered::MeteredSpend, state: &AppState,
    peer: &NodeId, signal: &CallSignal, terms: crate::spend_budget::CallSpendTerms) -> Result<(), ApiError> {
    if !auth.is_metered() { return Ok(()) }
    with_new_call_spend(state, peer, signal, |capacity| auth.reserve_call(state, terms, capacity)).await?;
    Ok(())
}

/// Run `reserve` with the observed call capacity once the call is checked to
/// be an open outgoing call without a hold. `None` if it already has one.
/// The call lock orders the reservation with expiry.
pub(crate) async fn with_new_call_spend<T>(state: &AppState, peer: &NodeId, signal: &CallSignal,
    reserve: impl FnOnce(u64) -> Result<T, ApiError>) -> Result<Option<T>, ApiError> {
    // Serialize capacity observations only with other new holds. A remote
    // wallet RPC must never stall block renewal, incoming media or hangup.
    let _reservation_guard = hold_reservations().lock().await;
    let channels = state.lightning.list_channels().await.map_err(|_| {
        ApiError::NotDispatched("call outbound liquidity unavailable".into()).with_reason("call_liquidity_unavailable")
    })?;
    let _guard = lock().lock().await;
    let entry = current(state.storage.as_ref(), peer, &signal.call_id, now_ms()).await
        .map_err(|e| ApiError::Storage(e.to_string()))?
        .ok_or_else(|| ApiError::BadRequest("call is not live".into()))?;
    if entry.side != rules::Side::Caller || entry.phase == rules::Phase::Ended {
        return Err(ApiError::BadRequest("caller reservation requires an open outgoing call".into()));
    }
    if state.pairing.as_ref().and_then(|s| s.call_spend_status(&peer.to_hex(), &signal.call_id)).is_some() {
        return Ok(None);
    }
    if entry.next_block_seq != 0 {
        return Err(ApiError::BadRequest("call reservation missing after block zero; start a new call".into()));
    }
    reserve(hold_capacity(&channels)).map(Some)
}

/// New holds and hold renewals observe outbound capacity one at a time.
fn hold_reservations() -> &'static tokio::sync::Mutex<()> {
    static RESERVATIONS: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    RESERVATIONS.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// One active outbound channel must cover a hold. Do not infer spendable
/// capacity from wallet balance, channel size, or an unknown provider field.
fn hold_capacity(channels: &[konsensus_core::traits::lightning::ChannelInfo]) -> u64 {
    channels.iter().filter(|c| c.active).filter_map(|c| c.outbound_capacity_msat).max().unwrap_or(0)
}

/// A call's hold may be renewed once at most this many of its minutes are
/// still unpaid (the next block included), so a renewal never runs ahead of
/// the call by more than one renewal.
pub const CALL_RENEW_WITHIN_MINUTES: u32 = 2;

/// Advertised: `POST /api/v1/calls/renew` renews an open outgoing call's
/// hold (see [`renew_call_hold`]).
pub const CALL_HOLD_RENEW_CAPABILITY: &str = "call_hold_renew_v1";

/// `call_hold_renew_v1`: renew open outgoing call `call_id`'s hold to
/// `renewed_minutes` with `renew` (given the observed outbound capacity) once
/// its unpaid minutes are at most [`CALL_RENEW_WITHIN_MINUTES`]. The call lock orders it with
/// duration expiry: a call that ended, or is not this node's live outgoing
/// call, is never renewed.
pub(crate) async fn renew_call_hold<T>(state: &AppState, peer: &NodeId, call_id: &str, renewed_minutes: u16,
    renew: impl FnOnce(u64) -> Result<T, ApiError>) -> Result<T, ApiError> {
    let _reservation_guard = hold_reservations().lock().await;
    let channels = state.lightning.list_channels().await.map_err(|_| {
        ApiError::NotDispatched("call outbound liquidity unavailable".into()).with_reason("call_liquidity_unavailable")
    })?;
    let _guard = lock().lock().await;
    let entry = current(state.storage.as_ref(), peer, call_id, now_ms()).await
        .map_err(|e| ApiError::Storage(e.to_string()))?;
    let Some(entry) = entry.filter(|e| e.side == rules::Side::Caller && e.phase == rules::Phase::Live) else {
        return Err(ApiError::Conflict("only a live outgoing call's hold can be renewed".into()).with_reason("call_not_live"));
    };
    // The same renewal asked again (its answer was lost) is answered by the ledger as it is.
    let minutes = call_max_minutes(state, peer, call_id);
    // A call at its cap whose paid time has run out is over, though it shows
    // live until maintenance records `duration_cap` (`expire_call_caps`).
    if duration_cap_reached(&entry, u32::from(minutes), now_ms()) {
        return Err(ApiError::BadRequest("call duration cap reached; nothing was reserved".into()).with_reason("call_duration_cap"));
    }
    if minutes != renewed_minutes && u32::from(minutes).saturating_sub(entry.next_block_seq) > CALL_RENEW_WITHIN_MINUTES {
        return Err(ApiError::Conflict("this call's hold still covers more than two unpaid minutes; nothing was reserved".into())
            .with_reason("call_renew_not_due"));
    }
    renew(hold_capacity(&channels))
}

/// Recovery may resend settled blocks, but a new charge needs a still-payable
/// interval. Recheck after reconciliation and after asking the callee's price.
pub(crate) async fn revalidate_outgoing_block(state: &AppState, peer: &NodeId, plaintext: &str) -> Result<u64, ApiError> {
    let (_guard, deadline) = block_dispatch_guard(state, peer, plaintext).await?;
    Ok(deadline)
}

/// Keep call transitions serialized until the wallet's first poll. The caller
/// must release this guard after that poll, including when it returns Pending.
pub(crate) async fn block_dispatch_guard(state: &AppState, peer: &NodeId, plaintext: &str) -> Result<(tokio::sync::MutexGuard<'static, ()>, u64), ApiError> {
    let signal = CallSignal::parse(konsensus_core::kind::KIND_CALL_BLOCK, plaintext).map_err(|e| refused(e, false))?;
    let guard = lock().lock().await;
    let entry = state.storage.call_get(peer, &signal.call_id).await
        .map_err(|_| ApiError::Internal("call state unavailable".into()))?
        .ok_or_else(|| refused(CallRefusal::UnknownCall, false))?;
    if signal.seq.is_some_and(|seq| seq >= u32::from(call_max_minutes(state, peer, &signal.call_id))) {
        return Err(ApiError::BadRequest("call duration cap reached".into()).with_reason("call_duration_cap"));
    }
    rules::validate_outgoing_block(&entry, signal.seq.ok_or_else(|| refused(CallRefusal::Sequence, false))?, now_ms())
        .map_err(|e| refused(e, false))?;
    Ok((guard, entry.deadline_ms))
}

pub(crate) async fn offer_dispatch_guard(store: Store<'_>, peer: &NodeId, plaintext: &str) -> Result<(tokio::sync::MutexGuard<'static, ()>, u64), ApiError> {
    let signal = CallSignal::parse(konsensus_core::kind::KIND_CALL_INVITE, plaintext).map_err(|e| refused(e, false))?;
    let guard = lock().lock().await;
    let entry = current(store, peer, &signal.call_id, now_ms()).await
        .map_err(|_| ApiError::Internal("call state unavailable".into()))?
        .ok_or_else(|| refused(CallRefusal::UnknownCall, false))?;
    if entry.side != rules::Side::Caller || !matches!(entry.phase, rules::Phase::Reserved | rules::Phase::Ringing) {
        return Err(refused(CallRefusal::UnknownCall, false));
    }
    Ok((guard, entry.deadline_ms))
}

async fn current(store: Store<'_>, peer: &NodeId, call_id: &str, now: u64) -> Result<Option<CallEntry>, konsensus_storage::StorageError> {
    let aged = store.call_get(peer, call_id).await?.and_then(|e| e.at(now));
    if aged.is_none() && store.call_media_has_pending(peer, call_id).await? {
        return Err(konsensus_storage::StorageError::Conversion("call media recovery pending".into()));
    }
    Ok(aged)
}

async fn write(store: Store<'_>, peer: &NodeId, call_id: &str, entry: Option<&CallEntry>) -> Result<(), konsensus_storage::StorageError> {
    match entry {
        Some(e) => store.call_put(peer, call_id, e).await,
        None => store.call_delete(peer, call_id).await,
    }
}

/// Room for a new call id. Open calls must fit their bounds and are never
/// evicted. Burned ids have their own bounds: past one, the oldest ids burned
/// for at least `BURN_MIN_MS` make room, so ended calls cannot block a pair or
/// the node for the whole tombstone (review N3); younger ones are never
/// dropped, and if they alone fill a bound the call is refused.
async fn room(store: Store<'_>, peer: &NodeId, now: u64) -> Result<(), CallRefusal> {
    let unavailable = |_: konsensus_storage::StorageError| CallRefusal::Invalid("call state unavailable");
    let counts = store.call_counts(peer, now).await.map_err(unavailable)?;
    rules::has_room(&counts)?;
    let until = rules::evictable_until(now);
    let excess = rules::burned_excess(counts.burned_peer, rules::MAX_BURNED_PER_PEER);
    let mut freed = 0;
    if excess > 0 {
        freed = store.call_evict_burned(Some(peer), until, now, excess).await.map_err(unavailable)?;
        if freed < excess {
            return Err(CallRefusal::Full);
        }
    }
    let excess = rules::burned_excess(counts.burned_total.saturating_sub(freed), rules::MAX_BURNED_CALLS);
    if excess > 0 && store.call_evict_burned(None, until, now, excess).await.map_err(unavailable)? < excess {
        return Err(CallRefusal::Full);
    }
    Ok(())
}

/// A validated incoming block, holding the call lock through paid acceptance.
/// Dropping it without committing grants no media and changes no call state.
pub struct IncomingBlock<'a> {
    _guard: tokio::sync::MutexGuard<'static, ()>,
    store: Store<'a>,
    peer: NodeId,
    signal: CallSignal,
    next: Result<CallEntry, CallRefusal>,
}

impl IncomingBlock<'_> {
    /// Validated block identity for reconciliation if its paid commit fails.
    pub fn signal(&self) -> &CallSignal {
        &self.signal
    }

    pub fn refusal(&self) -> Option<&CallRefusal> { self.next.as_ref().err() }

    /// Publish only after the envelope's payment proof is accepted. Do not
    /// recheck time: expiry cannot race the admission decision under this lock.
    ///
    /// The grant and the release of the admission hold on `message` are one
    /// storage transaction: once this returns `Ok`, the block is admitted and
    /// no sweep or retry can withdraw it; on `Err` nothing was granted.
    /// Returns the granted boundary, the `paid_until_ms` the grant ACK carries.
    pub async fn commit(self, message: &konsensus_core::MessageId) -> Result<(CallSignal, Option<u64>), konsensus_storage::StorageError> {
        let next = self.next.map_err(|e| konsensus_storage::StorageError::Conversion(e.to_string()))?;
        self.store.call_commit_admitted(&self.peer, &self.signal.call_id, &next, message).await?;
        Ok((self.signal, next.paid_until_ms))
    }
}

/// Read invoice eligibility and media ownership under one lifecycle lock.
/// Wallet operations run after this returns; callers repeat it before publishing.
/// The result is the retention deadline for the invoice's call binding.
pub async fn validate_call_block_invoice(store: Store<'_>, peer: &NodeId, call_id: &str, seq: u32) -> Result<u64, CallRefusal> {
    let _guard = lock().lock().await;
    let unavailable = |_| CallRefusal::Invalid("call state unavailable");
    let entry = store.call_get(peer, call_id).await.map_err(unavailable)?.ok_or(CallRefusal::UnknownCall)?;
    if media_detach::media_attachment_stopped(store, peer, call_id).await.map_err(unavailable)? {
        return Err(CallRefusal::UnknownCall);
    }
    rules::validate_block_invoice(&entry, seq, now_ms())?;
    Ok(entry.deadline_ms.saturating_add(rules::CALL_BLOCK_RESUME_MS))
}

/// The recipient's check before it issues a call-bound hangup invoice, under
/// the call lock: its own row for this call is live, on the other side from
/// the `sender`, and (as callee) its media is still attached. Wallet work runs
/// after this returns; the caller repeats it before publishing the invoice.
/// `UnknownCall` or `WrongSide` means the call is over here; `Invalid` means
/// its state could not be read. The result is the binding's retention deadline.
pub async fn validate_call_hangup_invoice(store: Store<'_>, peer: &NodeId, call_id: &str, sender: rules::Side) -> Result<u64, CallRefusal> {
    let _guard = lock().lock().await;
    let unavailable = |_| CallRefusal::Invalid("call state unavailable");
    let now = now_ms();
    let entry = store.call_get(peer, call_id).await.map_err(unavailable)?.and_then(|e| e.at(now));
    rules::validate_hangup_invoice(entry.as_ref(), sender)?;
    if sender == rules::Side::Caller
        && media_detach::media_attachment_stopped(store, peer, call_id).await.map_err(unavailable)? {
        return Err(CallRefusal::UnknownCall);
    }
    // Long enough for a paid hangup still being resent to find its binding.
    Ok(now.saturating_add(rules::TOMBSTONE_MS))
}

/// Sending side: the invoice purpose this hangup goes out under, or `None`
/// for the existing path. Only with `[calls] call_hangup_invoice_v1` on, to a
/// connected peer that advertised
/// [`konsensus_core::payloads::call::HANGUP_INVOICE_CAPABILITY`], and for an
/// ordinary hangup of a call this node holds live. Such a hangup is paid only
/// through the invoice the peer issues for this call; never by keysend.
pub(crate) async fn hangup_invoice_purpose(state: &AppState, peer: &NodeId, kind: u16, plaintext: &str)
    -> Result<Option<String>, ApiError> {
    if !state.call_hangup_invoice || kind != konsensus_core::kind::KIND_CALL_HANGUP {
        return Ok(None);
    }
    let Ok(signal) = CallSignal::parse(kind, plaintext) else { return Ok(None) };
    let wanted = format!("Custom({:?})", rules::HANGUP_INVOICE_CAPABILITY);
    if !state.transport.peer_info(peer).await.is_some_and(|info| info.capabilities.contains(&wanted)) {
        return Ok(None);
    }
    let entry = state.storage.call_get(peer, &signal.call_id).await
        .map_err(|e| ApiError::Storage(e.to_string()))?
        .and_then(|e| e.at(now_ms()));
    Ok(entry.filter(|e| rules::hangup_uses_invoice(Some(e), signal.reason))
        .map(|e| rules::hangup_invoice_purpose(&signal.call_id, e.side)))
}

/// The peer answered a call-bound hangup's invoice request with "call ended",
/// or did not answer it: nothing was paid. End the call here too, so it holds
/// no media and no hold, and a retry is refused before any payment.
pub(crate) async fn end_after_unpaid_hangup(state: &AppState, peer: &NodeId, plaintext: &str)
    -> Result<(), konsensus_storage::StorageError> {
    let Ok(signal) = CallSignal::parse(konsensus_core::kind::KIND_CALL_HANGUP, plaintext) else { return Ok(()) };
    let _guard = lock().lock().await;
    let Some(entry) = state.storage.call_get(peer, &signal.call_id).await? else { return Ok(()) };
    if entry.phase == rules::Phase::Ended {
        return Ok(());
    }
    let next = CallEntry {
        phase: rules::Phase::Ended,
        end_reason: Some(signal.reason.unwrap_or(rules::HangupReason::Hangup)),
        deadline_ms: now_ms().saturating_add(rules::TOMBSTONE_MS),
        // Only this hangup can be reserved here, and it was refused unpaid.
        pending: entry.pending.clone().filter(|p| p.kind != konsensus_core::kind::KIND_CALL_HANGUP),
        ..entry
    };
    state.storage.call_put(peer, &signal.call_id, &next).await
}

/// Check a payment-validated block before consuming its nonce/payment proof.
/// Retain the guard through acceptance and commit. An unserviceable settled
/// block still consumes its proof and becomes an audited overpayment.
pub async fn prepare_incoming_block<'a>(store: Store<'a>, peer: &NodeId, plaintext: Option<&str>, payment_hash: &[u8; 32]) -> Result<IncomingBlock<'a>, CallRefusal> {
    let signal = CallSignal::parse(konsensus_core::kind::KIND_CALL_BLOCK, plaintext.ok_or(CallRefusal::Invalid("undecryptable"))?)?;
    let guard = lock().lock().await;
    let now = now_ms();
    let entry = current(store, peer, &signal.call_id, now).await.map_err(|_| CallRefusal::Invalid("call state unavailable"))?;
    let seq = signal.seq.ok_or(CallRefusal::Invalid("missing seq"))?;
    let issued = store.has_call_block_invoice(peer, &signal.call_id, seq, payment_hash).await
        .map_err(|_| CallRefusal::Invalid("call invoice provenance unavailable"))?;
    let next = if !issued {
        Err(CallRefusal::Invalid("call block paid through a non-block invoice"))
    } else if entry.as_ref().is_some_and(|e| e.side == rules::Side::Callee
        && (e.phase == rules::Phase::Live || (e.phase == rules::Phase::Ended && e.end_reason == Some(rules::HangupReason::Unpaid)))) {
        // A socket can stop while expiry's durable write is in flight. The
        // final ownership snapshot orders this admission after that stop.
        // A protected Live row keeps its paid interval but cannot renew it.
        if media_detach::media_attachment_stopped(store, peer, &signal.call_id).await
            .map_err(|_| CallRefusal::Invalid("call media state unavailable"))? {
            Err(CallRefusal::UnknownCall)
        } else {
            rules::receive_block(entry, seq, now)
        }
    } else { rules::receive_block(entry, seq, now) };
    Ok(IncomingBlock { _guard: guard, store, peer: *peer, signal, next })
}

/// Receiving side of free call replies, at the payment gate: whether a
/// free-reply-shaped envelope from `sender` names, by its reference, a call
/// this node placed to `sender`, whose paid offer is bound and which is still
/// ringing at `now`. Always false while `[calls] call_reply_free_v1` is off.
pub async fn free_reply_bound(enabled: bool, store: Store<'_>, envelope: &konsensus_core::UkmEnvelope,
    now: u64) -> Result<bool, konsensus_storage::StorageError> {
    if !enabled || !rules::is_free_reply_shape(envelope) {
        return Ok(false);
    }
    for (call_id, entry) in store.call_open_by_peer(&envelope.sender, now).await? {
        let ringing = entry.at(now).is_some_and(|e| e.side == rules::Side::Caller && e.phase == rules::Phase::Ringing);
        if ringing && [rules::free_reply_reference(&call_id)] == envelope.references.as_slice()
            && store.call_offer(&envelope.sender, &call_id).await?.is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Receiving side, after decryption: a zero-amount answer or hangup was
/// accepted only as a free reply, so its payload must be exactly that reply,
/// to the call its reference names: an answer, or a hangup whose reason is
/// `declined`, to this node's own ringing offer. Anything else is refused and
/// withdrawn; it was never paid, so the refusal costs the sender nothing more.
pub async fn check_free_reply(store: Store<'_>, envelope: &konsensus_core::UkmEnvelope,
    plaintext: Option<&str>) -> Result<(), CallRefusal> {
    if !rules::is_free_reply_shape(envelope) {
        return Ok(());
    }
    let signal = CallSignal::parse(envelope.kind, plaintext.ok_or(CallRefusal::Invalid("undecryptable"))?)?;
    if [rules::free_reply_reference(&signal.call_id)] != envelope.references.as_slice() {
        return Err(CallRefusal::Invalid("a free reply names another call"));
    }
    if envelope.kind == konsensus_core::kind::KIND_CALL_HANGUP && signal.reason != Some(rules::HangupReason::Declined) {
        return Err(CallRefusal::Invalid("only a declined hangup is a free reply"));
    }
    let entry = store.call_get(&envelope.sender, &signal.call_id).await
        .map_err(|_| CallRefusal::Invalid("call state unavailable"))?
        .and_then(|e| e.at(now_ms()));
    match entry {
        Some(e) if e.side == rules::Side::Caller && e.phase == rules::Phase::Ringing => Ok(()),
        Some(_) => Err(CallRefusal::NotRinging),
        None => Err(CallRefusal::UnknownCall),
    }
}

/// Sending side: whether this answer or declined hangup goes out free. Only
/// with the switch on, to a connected peer that advertised
/// [`konsensus_core::payloads::call::FREE_REPLY_CAPABILITY`], for a call this
/// node is ringing for as callee (a decline also while the call waits for a
/// device), and with no other reference. The legacy paid path is used only
/// for compatibility: switch off, a peer that does not advertise it, or a
/// signal that is not an answer or decline. Once both nodes offer the free
/// reply, a call that cannot be read or is no longer ringing refuses the
/// reply unsent; it is never paid instead.
pub(crate) async fn free_reply_allowed(state: &AppState, peer: &NodeId, kind: u16, plaintext: &str,
    references: &[konsensus_core::MessageId]) -> Result<bool, ApiError> {
    if !state.call_reply_free || !references.is_empty() {
        return Ok(false);
    }
    let Ok(signal) = CallSignal::parse(kind, plaintext) else { return Ok(false) };
    let answer = kind == konsensus_core::kind::KIND_CALL_ANSWER;
    let decline = kind == konsensus_core::kind::KIND_CALL_HANGUP && signal.reason == Some(rules::HangupReason::Declined);
    if !answer && !decline {
        return Ok(false);
    }
    let wanted = format!("Custom({:?})", rules::FREE_REPLY_CAPABILITY);
    if !state.transport.peer_info(peer).await.is_some_and(|info| info.capabilities.contains(&wanted)) {
        return Ok(false);
    }
    // Both nodes offer the free reply: from here on it is free or not sent.
    // Never fall back to paying it because the call could not be read, or
    // because its ring window closed after the reply was reserved.
    free_reply_still_eligible(state, peer, &signal.call_id, decline).await?;
    Ok(true)
}

/// The call this free reply answers is still ours to answer: this node is
/// its callee and it is ringing (a decline also while it waits for a
/// device). Otherwise the reply is refused unsent, with nothing paid. Read
/// when deciding and again right before the reply is dispatched.
pub(crate) async fn free_reply_still_eligible(state: &AppState, peer: &NodeId, call_id: &str, decline: bool)
    -> Result<(), ApiError> {
    let entry = state.storage.call_get(peer, call_id).await
        .map_err(|_| ApiError::NotDispatched(
            "the call could not be read; the reply was not sent and nothing was paid".into(),
        ).with_reason("call_reply_unavailable"))?
        .and_then(|e| e.at(now_ms()));
    let eligible = entry.is_some_and(|e| e.side == rules::Side::Callee
        && (e.phase == rules::Phase::Ringing || (decline && e.phase == rules::Phase::AwaitingDevice)));
    if !eligible {
        return Err(ApiError::NotDispatched(
            "the call is no longer ringing; the reply was not sent and nothing was paid".into(),
        ).with_reason("call_reply_expired"));
    }
    Ok(())
}

/// Admit a signal this node (`own`) received from `peer` (after the payment
/// gate). A refusal means it must not reach the app (the caller also
/// withdraws the stored message). A meeting leg must come from the earlier
/// participant of its roster.
pub async fn admit_incoming(store: Store<'_>, own: &NodeId, peer: &NodeId, kind: u16, plaintext: Option<&str>) -> Result<CallSignal, CallRefusal> {
    let signal = CallSignal::parse(kind, plaintext.ok_or(CallRefusal::Invalid("undecryptable"))?)?;
    signal.check_leg(peer, own)?;
    let _g = lock().lock().await;
    let now = now_ms();
    admit_locked(store, peer, kind, &signal, now, now, None).await?;
    Ok(signal)
}

/// `payment_hash` is the paid envelope's: a hangup paid through an invoice
/// this node bound to the call is delivered even if the call ended here
/// between issuing that invoice and the hangup arriving, since this node
/// already accepted it by issuing the invoice. Nothing about the call changes.
async fn admit_locked(store: Store<'_>, peer: &NodeId, kind: u16, signal: &CallSignal, now: u64, arrived: u64,
    payment_hash: Option<&[u8; 32]>) -> Result<(), CallRefusal> {
    let unavailable = |_| CallRefusal::Invalid("call state unavailable");
    let raw = store.call_get(peer, &signal.call_id).await.map_err(unavailable)?;
    let entry = raw.clone().and_then(|e| e.at(now));
    // As `current`: an aged-out call id whose media teardown is still pending
    // cannot be reused until that teardown is resolved.
    if entry.is_none() && store.call_media_has_pending(peer, &signal.call_id).await.map_err(unavailable)? {
        return Err(CallRefusal::Invalid("call state unavailable"));
    }
    if kind == konsensus_core::kind::KIND_CALL_HANGUP {
        // A device wait past its deadline can still be rung by a stream write
        // armed before it, or by retained delivery evidence. A cancellation
        // must end that wait durably first, even when the hangup itself is
        // refused as late.
        if let (Some(raw), Some(aged)) = (&raw, &entry) {
            if raw.side == rules::Side::Callee && raw.phase == rules::Phase::AwaitingDevice && aged.phase == rules::Phase::Ended {
                write(store, peer, &signal.call_id, Some(aged)).await.map_err(unavailable)?;
            }
        }
    }
    // Only an offer opens a new call id; an unknown-id answer/ICE/hangup is
    // refused below and must never make room by evicting a burned id (review R2).
    if entry.is_none() && kind == konsensus_core::kind::KIND_CALL_INVITE {
        room(store, peer, now).await?;
    }
    let next = if kind == konsensus_core::kind::KIND_CALL_BLOCK {
        return Err(CallRefusal::Invalid("call blocks require invoice-bound admission"));
    } else {
        // The device wait runs from arrival, not from when admission got the lock.
        let transition_time = if kind == konsensus_core::kind::KIND_CALL_INVITE { arrived } else { now };
        let ended = entry.as_ref().is_some_and(|e| e.phase == rules::Phase::Ended);
        match rules::receive(entry, kind, signal.reason, transition_time) {
            Err(CallRefusal::UnknownCall) if kind == konsensus_core::kind::KIND_CALL_HANGUP && ended => {
                let bound = match payment_hash {
                    Some(hash) => store.has_call_block_invoice(peer, &signal.call_id, rules::HANGUP_INVOICE_SEQ, hash)
                        .await.map_err(unavailable)?,
                    None => false,
                };
                if bound { return Ok(()); }
                return Err(CallRefusal::UnknownCall);
            }
            other => other?,
        }
    };
    write(store, peer, &signal.call_id, Some(&next)).await.map_err(unavailable)?;
    Ok(())
}

fn refused(e: CallRefusal, new_operation: bool) -> ApiError {
    let reason = match e {
        CallRefusal::Replayed => "call_id_used",
        CallRefusal::Full => "call_busy",
        CallRefusal::NotReachable => "call_not_reachable",
        CallRefusal::InFlight => "call_signal_in_flight",
        CallRefusal::Invalid(_) | CallRefusal::NotCallKind => "call_signal_invalid",
        _ => "call_not_live",
    };
    let error = if new_operation {
        ApiError::NotDispatched(e.to_string())
    } else {
        ApiError::BadRequest(e.to_string())
    };
    error.with_reason(reason)
}

/// Reserve one of our signals under `operation_id` and the exact request
/// (`request_hash`), before any quote or payment. The operation id must be the
/// canonical one the journal uses. One operation reserves one signal of one
/// call for one request: the same id reserving another call (review N2) or the
/// same call with another payload (review delta2 #2) is refused without
/// touching the existing reservation. A meeting leg we (`own`) place must go
/// to a later participant of its roster.
pub async fn reserve_outgoing(
    store: Store<'_>,
    own: &NodeId,
    peer: &NodeId,
    kind: u16,
    plaintext: &str,
    operation_id: &str,
    request_hash: &str,
) -> Result<(), ApiError> {
    let storage =
        |e: konsensus_storage::StorageError| ApiError::Internal(format!("call state: {e}"));
    // Compose holds the operation lock through reservation and journal insertion.
    // Only a missing journal proves no earlier attempt dispatched: even an
    // expired offer can be retried while its previous payment is unresolved.
    let new_operation = store
        .get_outbox_operation(operation_id)
        .await
        .map_err(storage)?
        .is_none();
    let refused = |e| refused(e, new_operation);
    let signal = CallSignal::parse(kind, plaintext).map_err(refused)?;
    signal.check_leg(own, peer).map_err(refused)?;
    let _g = lock().lock().await;
    let now = now_ms();
    let taken = store
        .call_pending()
        .await
        .map_err(storage)?
        .into_iter()
        .any(|(p, call_id, e)| {
            e.pending.is_some_and(|x| {
                x.operation_id == operation_id
                    && (p != *peer
                        || call_id != signal.call_id
                        || !x.is(operation_id, request_hash))
            })
        });
    if taken {
        return Err(ApiError::OperationConflict("operation_mismatch"));
    }
    let entry = current(store, peer, &signal.call_id, now)
        .await
        .map_err(storage)?;
    if entry.is_none() && kind == konsensus_core::kind::KIND_CALL_INVITE {
        room(store, peer, now).await.map_err(refused)?;
    }
    let next = if kind == konsensus_core::kind::KIND_CALL_BLOCK {
        rules::reserve_block(entry.clone(), signal.seq.ok_or_else(|| refused(CallRefusal::Invalid("missing seq")))?, operation_id, request_hash, now)
    } else if kind == konsensus_core::kind::KIND_CALL_HANGUP && signal.reason == Some(rules::HangupReason::Unpaid) {
        rules::reserve_unpaid_hangup(entry.clone(), operation_id, request_hash)
    } else if kind == konsensus_core::kind::KIND_CALL_HANGUP && signal.reason == Some(rules::HangupReason::DurationCap) {
        rules::reserve_duration_hangup(entry.clone(), operation_id, request_hash)
    } else {
        rules::reserve(entry.clone(), kind, operation_id, request_hash, now)
    }.map_err(refused)?;
    if entry.as_ref() != Some(&next) {
        write(store, peer, &signal.call_id, Some(&next))
            .await
            .map_err(storage)?;
    }
    Ok(())
}

/// Commit or release the reservation of exactly this request; anything else
/// (another request's reservation, none at all) is left alone.
async fn settle(store: Store<'_>, peer: &NodeId, call_id: &str, operation_id: &str, request_hash: &str, how: Settlement, media_owner: Option<(&crate::pairing::PairingService, Option<&crate::auth::PairingBinding>)>) -> Result<(), konsensus_storage::StorageError> {
    let _g = lock().lock().await;
    let now = now_ms();
    let Some(entry) = store.call_get(peer, call_id).await? else { return Ok(()) };
    if !entry.pending.as_ref().is_some_and(|p| p.is(operation_id, request_hash)) {
        return Ok(());
    }
    if how == Settlement::Paid && entry.pending.as_ref().is_some_and(|p|
        matches!(p.kind, konsensus_core::kind::KIND_CALL_INVITE | konsensus_core::kind::KIND_CALL_ANSWER))
    {
        if let Some((service, binding)) = media_owner {
            // Record before publishing: an admitted call must never be visible
            // with a different client's binding. Recovery without this proof fails closed.
            service.commit_call_client(binding, &peer.to_hex(), call_id, operation_id, request_hash)?;
        }
    }
    // Preserve terminal failure across restart and same-operation retries. A
    // mere pre-dispatch release has no failed payment evidence and stays live.
    let failed = if how == Settlement::Unpaid {
        store.get_outbox_operation(operation_id).await?.is_some_and(|op| {
            op.recipient == peer.to_hex()
                && entry.pending.as_ref().is_some_and(|p| i64::from(p.kind) == op.kind)
                && (request_hash.is_empty() || op.request_hash == request_hash)
                && crate::handlers::messages::operations::definite_call_payment_failure(&op)
        })
    } else { false };
    let next = if failed && entry.phase != rules::Phase::Ended {
        Some(CallEntry { phase: rules::Phase::Ended, end_reason: Some(rules::HangupReason::Failed),
            pending: None, deadline_ms: now.saturating_add(rules::TOMBSTONE_MS), ..entry })
    } else { match how {
        Settlement::Paid => Some(rules::commit(entry, operation_id, now)
            .map_err(|e| konsensus_storage::StorageError::Conversion(format!("paid call transition refused: {e}")))?),
        Settlement::Unpaid => rules::release(entry, operation_id),
        Settlement::Ambiguous => return Ok(()),
    }};
    write(store, peer, call_id, next.as_ref()).await?;
    if let Some((service, _)) = media_owner {
        service.finish_call_client(&peer.to_hex(), call_id, operation_id, request_hash);
    }
    Ok(())
}

/// Publish a paid call transition before queuing its envelope. A refused
/// transition on the callee or a failed write fails the send. Ended caller
/// reservations clear so the paid envelope can reach the callee's audit path.
pub async fn commit_outgoing(store: Store<'_>, peer: &NodeId, plaintext: &str, operation_id: &str, request_hash: &str) -> Result<(), konsensus_storage::StorageError> {
    let signal = konsensus_core::wire_json::from_str::<CallSignal>(plaintext)
        .map_err(|e| konsensus_storage::StorageError::Conversion(e.to_string()))?;
    settle(store, peer, &signal.call_id, operation_id, request_hash, Settlement::Paid, None).await
}

/// Publish an authenticated invite/answer and its media ownership together.
/// Recovery can promote only an exact pending binding retained in this process.
pub async fn commit_outgoing_for(state: &AppState, user: &crate::auth::AuthUser, peer: &NodeId,
    plaintext: &str, operation_id: &str, request_hash: &str) -> Result<(), konsensus_storage::StorageError> {
    let signal = konsensus_core::wire_json::from_str::<CallSignal>(plaintext)
        .map_err(|e| konsensus_storage::StorageError::Conversion(e.to_string()))?;
    let owner = state.pairing.as_deref().map(|service| (service, user.pairing.as_ref()));
    settle(state.storage.as_ref(), peer, &signal.call_id, operation_id, request_hash, Settlement::Paid, owner).await
}

/// How the journal says this request's reservation ends. A journal entry of
/// another request (other payload, kind or recipient) never paid for it
/// (review N2 / R1): unpaid, and since `settle` only touches this request's own
/// reservation, never the winner's.
fn journal_settlement(op: Option<&konsensus_storage::OutboxOperation>, peer: &NodeId, kind: u16, request_hash: &str) -> Settlement {
    match op {
        Some(op) if op.request_hash != request_hash || op.kind != i64::from(kind) || op.recipient != peer.to_hex() => Settlement::Unpaid,
        op => rules::settlement(op.map(|o| o.state.as_str())),
    }
}

/// After compose returned (either way): read the operation journal and commit,
/// release (definite nonpayment) or keep (ambiguous) this request's reservation.
pub async fn resolve_outgoing(state: &AppState, peer: &NodeId, plaintext: &str, operation_id: &str, request_hash: &str) {
    let store = state.storage.as_ref();
    let Ok(signal) = konsensus_core::wire_json::from_str::<CallSignal>(plaintext) else { return };
    // The reservation's own kind (an ICE reserves nothing; then this is moot).
    let kind = match store.call_get(peer, &signal.call_id).await {
        Ok(Some(CallEntry { pending: Some(p), .. })) => p.kind,
        _ => return,
    };
    let how = match store.get_outbox_operation(operation_id).await {
        Ok(op) => journal_settlement(op.as_ref(), peer, kind, request_hash),
        Err(e) => {
            tracing::warn!(error = %e, "call reservation kept: operation state unreadable");
            return;
        }
    };
    if let Err(e) = settle(store, peer, &signal.call_id, operation_id, request_hash, how,
        state.pairing.as_deref().map(|service| (service, None))).await {
        tracing::warn!(peer = %peer, error = %e, "call reservation not resolved; recovery will retry");
    }
}

/// The journal moved call operation `op` without the compose request that
/// reserved it: the background reconciler (review N1) or a same-operation
/// retry that reconciled an ambiguous payment (review delta2 #3). Commit (or,
/// with `release`, also release) that request's reservation, before the paid
/// envelope is (re)sent, so the callee's answer finds a ringing call. A retry
/// passes `release = false`: an unpaid operation it is about to pay again
/// keeps its reservation. Ambiguous stays reserved. Never fails the caller; a
/// store error leaves it for the next sweep or the compose resolve.
pub async fn settle_operation(state: &AppState, op: &konsensus_storage::OutboxOperation, release: bool) {
    let store = state.storage.as_ref();
    if !u16::try_from(op.kind).is_ok_and(is_call_kind) {
        return;
    }
    let Ok(peer) = NodeId::from_hex(&op.recipient) else { return };
    let how = rules::settlement(Some(&op.state));
    if how == Settlement::Ambiguous || (how == Settlement::Unpaid && !release
        && !crate::handlers::messages::operations::definite_call_payment_failure(op)) {
        return;
    }
    let pending = match store.call_pending().await {
        Ok(pending) => pending,
        Err(e) => {
            tracing::warn!(operation_id = %op.operation_id, error = %e, "call reservation not settled; next sweep retries");
            return;
        }
    };
    for (p, call_id, entry) in pending {
        if p == peer && entry.pending.is_some_and(|x| x.is(&op.operation_id, &op.request_hash) && i64::from(x.kind) == op.kind) {
            if let Err(e) = settle(store, &peer, &call_id, &op.operation_id, &op.request_hash, how,
                state.pairing.as_deref().map(|service| (service, None))).await {
                tracing::warn!(operation_id = %op.operation_id, error = %e, "call reservation not settled; next sweep retries");
            }
        }
    }
}

/// Where a saved free call reply stands after its checked call transition.
/// Only [`FreeReply::Applied`] and [`FreeReply::AlreadyApplied`] let it be
/// queued; nothing here ever pays for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FreeReply {
    /// Its transition and receipt were written now, in one call-row write.
    Applied,
    /// Its receipt was already on the call row: the transition happened.
    AlreadyApplied,
    /// Definitely not applied, and its call can no longer take it: no receipt,
    /// and its reservation is gone, belongs to another request, or the call
    /// left the phase the reply may move.
    Invalid,
    /// Not established either way; never queued.
    Unknown(Unresolved),
}

/// Why a saved free reply is [`FreeReply::Unknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unresolved {
    /// The transition definitely did not happen: its write failed and a
    /// reread shows this reply's reservation still in place, with no receipt.
    NotApplied,
    /// The call row could not be read, or a failed write could not be reread.
    Unreadable,
    /// Saved before receipts existed, with no receipt and no reservation of
    /// its own left: whether its transition happened was never recorded.
    NoEvidence,
    /// Contradictory evidence: an empty digest, several candidate calls, or a
    /// receipt for this operation naming another request, peer or call.
    Corrupt,
}

impl Unresolved {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Unresolved::NotApplied => "not_applied",
            Unresolved::Unreadable => "call_unreadable",
            Unresolved::NoEvidence => "no_transition_evidence",
            Unresolved::Corrupt => "evidence_mismatch",
        }
    }
}

/// The call of a free reply saved before its call was recorded with it: only
/// its own remaining reservation can name it. None left is no evidence
/// either way; more than one is contradictory.
pub(crate) async fn locate_saved_reply(store: Store<'_>, op: &konsensus_storage::OutboxOperation) -> Result<String, Unresolved> {
    let peer = NodeId::from_hex(&op.recipient).map_err(|_| Unresolved::Corrupt)?;
    let pending = store.call_pending().await.map_err(|_| Unresolved::Unreadable)?;
    let mut mine = pending.into_iter().filter(|(p, _, e)| *p == peer
        && e.pending.as_ref().is_some_and(|x| x.operation_id == op.operation_id));
    match (mine.next(), mine.next()) {
        (Some((_, id, _)), None) => Ok(id),
        (None, _) => Err(Unresolved::NoEvidence),
        _ => Err(Unresolved::Corrupt),
    }
}

/// The checked call transition of a saved free reply on `call_id`, the call
/// recorded with it, shared by the send path and recovery: under the call
/// lock, reread the call and either find this operation's receipt (already
/// applied), or apply the transition of its own exact reservation together
/// with its receipt in one write. `media_owner` is checked and promoted for
/// an answer exactly as for a paid one.
pub(crate) async fn free_reply_transition(state: &AppState, op: &konsensus_storage::OutboxOperation, call_id: &str,
    media_owner: Option<(&crate::pairing::PairingService, Option<&crate::auth::PairingBinding>)>) -> FreeReply {
    let store = state.storage.as_ref();
    let (Ok(peer), Ok(kind)) = (NodeId::from_hex(&op.recipient), u16::try_from(op.kind)) else {
        return FreeReply::Unknown(Unresolved::Corrupt);
    };
    let _g = lock().lock().await;
    let now = now_ms();
    let receipt = rules::FreeReplyReceipt {
        peer: peer.to_hex(), call_id: call_id.to_string(), kind, operation_id: op.operation_id.clone(),
        request_hash: op.request_hash.clone(), phase: String::new(), applied_ms: 0,
    };
    let Ok(raw) = store.call_get(&peer, call_id).await else {
        return FreeReply::Unknown(Unresolved::Unreadable);
    };
    let next = match rules::free_reply_transition(raw, &receipt, now) {
        rules::FreeReplyCheck::Apply(next) => next,
        rules::FreeReplyCheck::AlreadyApplied => return FreeReply::AlreadyApplied,
        rules::FreeReplyCheck::Invalid => return FreeReply::Invalid,
        rules::FreeReplyCheck::Corrupt => return FreeReply::Unknown(Unresolved::Corrupt),
        rules::FreeReplyCheck::Full => return FreeReply::Unknown(Unresolved::NotApplied),
    };
    if kind == konsensus_core::kind::KIND_CALL_ANSWER {
        if let Some((service, binding)) = media_owner {
            // As for a paid answer: an admitted call is never visible with
            // another client's binding. Without this proof nothing moves.
            if service.commit_call_client(binding, &peer.to_hex(), call_id, &op.operation_id, &op.request_hash).is_err() {
                return FreeReply::Unknown(Unresolved::NotApplied);
            }
        }
    }
    if let Err(error) = store.call_put(&peer, call_id, &next).await {
        // A failed acknowledgement may still have committed: reread.
        let outcome = match store.call_get(&peer, call_id).await {
            Ok(Some(row)) if row.free_reply_receipts.iter().any(|r| r.binds(&receipt)) => FreeReply::AlreadyApplied,
            Ok(Some(row)) if row.pending.as_ref().is_some_and(|p| p.operation_id == receipt.operation_id
                && p.kind == kind && p.request_hash == receipt.request_hash) => FreeReply::Unknown(Unresolved::NotApplied),
            _ => FreeReply::Unknown(Unresolved::Unreadable),
        };
        tracing::warn!(%error, outcome = ?outcome, "free call reply transition write failed");
        return outcome;
    }
    if let Some((service, _)) = media_owner {
        service.finish_call_client(&peer.to_hex(), call_id, &op.operation_id, &op.request_hash);
    }
    FreeReply::Applied
}

/// A saved free reply was queued: its operation can no longer be recovered
/// as a saved reply, so its receipt is released and its call row may age out
/// again. A failure leaves the receipt for [`prune_free_reply_receipts`].
pub(crate) async fn release_free_reply_receipt(store: Store<'_>, peer: &NodeId, call_id: &str, operation_id: &str)
    -> Result<(), konsensus_storage::StorageError> {
    let _g = lock().lock().await;
    let Some(mut entry) = store.call_get(peer, call_id).await? else { return Ok(()) };
    let before = entry.free_reply_receipts.len();
    entry.free_reply_receipts.retain(|r| r.operation_id != operation_id);
    if entry.free_reply_receipts.len() != before {
        store.call_put(peer, call_id, &entry).await?;
    }
    Ok(())
}

/// Rows visited per receipt cleanup sweep.
const RECEIPT_SWEEP_ROWS: u32 = 256;

/// Where the next receipt cleanup sweep of each store resumes: the raw key
/// of the last row the previous sweep covered. Entries are keyed by the
/// store's address and hold a weak reference to it, which keeps that address
/// from being reused by another store while the entry exists; entries of
/// dropped stores are discarded.
type ReceiptCursor = (std::sync::Weak<dyn Storage>, (Vec<u8>, Vec<u8>));
fn receipt_sweep_cursor() -> &'static Mutex<HashMap<usize, ReceiptCursor>> {
    static CURSOR: OnceLock<Mutex<HashMap<usize, ReceiptCursor>>> = OnceLock::new();
    CURSOR.get_or_init(Default::default)
}

/// Release receipts whose saved reply can no longer be recovered (it was
/// queued, withdrawn, or its operation is gone). A receipt whose operation
/// may still be recovered is always kept; a read error keeps that row's, and
/// a row that cannot be decoded is passed over untouched (it stays held).
/// Each sweep covers at most [`RECEIPT_SWEEP_ROWS`] stored rows, resuming
/// after the last row the previous sweep covered and starting over once a
/// page comes back short (at once, if nothing is left after the cursor), so
/// rows whose receipts must be kept never keep a later row from being reached.
pub(crate) async fn prune_free_reply_receipts(state: &AppState) -> Result<usize, konsensus_storage::StorageError> {
    let store = state.storage.as_ref();
    let key = std::sync::Arc::as_ptr(&state.storage) as *const () as usize;
    let after = {
        let mut cursors = receipt_sweep_cursor().lock().unwrap_or_else(|e| e.into_inner());
        cursors.retain(|_, (weak, _)| weak.strong_count() > 0);
        cursors.get(&key).map(|(_, at)| at.clone())
    };
    let mut page = store.call_with_free_reply_receipts(after.as_ref().map(|(p, c)| (p.as_slice(), c.as_slice())), RECEIPT_SWEEP_ROWS).await?;
    if after.is_some() && page.scanned == 0 {
        // The previous page ended exactly at the last row: start over now.
        page = store.call_with_free_reply_receipts(None, RECEIPT_SWEEP_ROWS).await?;
    }
    {
        let mut cursors = receipt_sweep_cursor().lock().unwrap_or_else(|e| e.into_inner());
        match page.last_key.take() {
            Some(last) if page.scanned >= RECEIPT_SWEEP_ROWS as usize => {
                cursors.insert(key, (std::sync::Arc::downgrade(&state.storage), last));
            }
            _ => { cursors.remove(&key); }
        }
    }
    // A store that lists more rows than it says it covered is not trusted to
    // count: never underflow on it.
    let unkeyed = page.scanned.saturating_sub(page.rows.len());
    let (mut released, mut undecodable, mut unread) = (0, 0usize, 0usize);
    for (_, call_id, entry) in page.rows {
        let Some((peer, _)) = entry else { undecodable += 1; continue };
        match prune_row(store, &peer, &call_id).await {
            Ok(n) => released += n,
            Err(_) => unread += 1,
        }
    }
    if undecodable + unread + unkeyed > 0 {
        // One line per sweep, however many rows were passed over.
        tracing::warn!(undecodable, unread, unkeyed, "free call reply receipt cleanup passed over rows it could not read; they keep their receipts");
    }
    Ok(released)
}

async fn prune_row(store: Store<'_>, peer: &NodeId, call_id: &str) -> Result<usize, konsensus_storage::StorageError> {
    let _g = lock().lock().await;
    let Some(mut entry) = store.call_get(peer, call_id).await? else { return Ok(0) };
    let mut keep = Vec::with_capacity(entry.free_reply_receipts.len());
    for receipt in &entry.free_reply_receipts {
        let op = store.get_outbox_operation(&receipt.operation_id).await?;
        if op.as_ref().is_some_and(crate::handlers::messages::operations::free_reply_recoverable) {
            keep.push(receipt.clone());
        }
    }
    let released = entry.free_reply_receipts.len() - keep.len();
    // A row listed as holding receipts that decodes to none (a stored empty
    // list, which writes never produce) is rewritten once as holding none, so
    // later sweeps stop listing it and it can age out like any other row.
    if released > 0 || entry.free_reply_receipts.is_empty() {
        entry.free_reply_receipts = keep;
        store.call_put(peer, call_id, &entry).await?;
    }
    Ok(released)
}

/// Release every reservation of a durably abandoned operation. The caller
/// holds its operation lock and has already persisted the tombstone: a
/// cancelled POST may have reserved a signal before inserting any operation
/// metadata. Keep the pending row on write failure so a retry/sweep finds it.
pub(crate) async fn release_abandoned(store: Store<'_>, operation_id: &str) -> Result<(), konsensus_storage::StorageError> {
    let _g = lock().lock().await;
    for (peer, call_id, entry) in store.call_pending().await? {
        if entry.pending.as_ref().is_some_and(|p| p.operation_id == operation_id) {
            let next = rules::release(entry, operation_id);
            write(store, &peer, &call_id, next.as_ref()).await?;
        }
    }
    Ok(())
}

/// Startup: settle or release every reservation a crash left, from the
/// operation journal. Ambiguous ones stay for a same-operation retry. Run
/// before the receive loop and the outbox resend start.
pub async fn recover(store: Store<'_>) -> Result<(usize, usize), konsensus_storage::StorageError> {
    // Normally a no-op: the node recovers devices first and queues these.
    recover_devices(store).await?;
    let (mut committed, mut released) = (0, 0);
    for (peer, call_id, entry) in store.call_pending().await? {
        let Some(p) = entry.pending.clone() else { continue };
        let op = store.get_outbox_operation(&p.operation_id).await?;
        // A legacy reservation without a request hash follows its operation.
        let hash = if p.request_hash.is_empty() { op.as_ref().map(|o| o.request_hash.clone()).unwrap_or_default() } else { p.request_hash.clone() };
        // Startup commits only if the journal row is this request: same
        // payload hash, kind and recipient (review R1).
        let how = journal_settlement(op.as_ref(), &peer, p.kind, &hash);
        settle(store, &peer, &call_id, &p.operation_id, &p.request_hash, how, None).await?;
        match how {
            Settlement::Paid => committed += 1,
            Settlement::Unpaid => released += 1,
            Settlement::Ambiguous => {}
        }
    }
    Ok((committed, released))
}

/// Startup prerequisite before serving devices or receiving peer messages.
/// A failure must prevent startup: volatile bindings cannot recover pending
/// receipt outcomes by an ordinary same-operation retry. Returns a
/// not-reachable refusal for each invite whose wait the restart ended, for
/// [`devices::Devices::queue_notices`], so its caller stops ringing now.
pub async fn recover_devices(store: Store<'_>) -> Result<Vec<(NodeId, konsensus_message::Frame)>, konsensus_storage::StorageError> {
    let mut notices = Vec::new();
    loop {
        let withdrawn = store.call_invite_recover(10_000).await?;
        if withdrawn.is_empty() { break; }
        notices.extend(withdrawn.into_iter().map(|(id, caller)| {
            (caller, konsensus_message::Frame::MessageReject { id, reason: devices::NOT_REACHABLE.into() })
        }));
    }
    // Device bindings are intentionally volatile. On restart, fail closed
    // rather than attach a historical envelope to an awaiting call id.
    let _guard = lock().lock().await;
    loop {
        let rows = store.call_awaiting().await?;
        if rows.is_empty() { break; }
        for (peer, id, row) in rows {
            let ended = CallEntry { phase: rules::Phase::Ended, deadline_ms: row.deadline_ms.saturating_add(rules::TOMBSTONE_MS), ..row };
            store.call_put(&peer, &id, &ended).await?;
        }
    }
    Ok(notices)
}

/// How long an incoming signal may stay held by a live handler before the
/// periodic sweep treats it as abandoned and withdraws it.
pub const HOLD_MAX_MS: u64 = 5 * 60 * 1000;

/// Hold an incoming call signal before its paid acceptance (review delta2 #4):
/// until released, it is invisible to history, resync and duplicate ACKs.
pub async fn hold_incoming(store: Store<'_>, envelope: &konsensus_core::UkmEnvelope) -> Result<bool, konsensus_storage::StorageError> {
    store.call_admission_hold(envelope, now_ms()).await
}

/// Withdraw held signals whose admission never finished (a refusal whose
/// cleanup failed, or a crash): message and plaintext deleted, receipt marked
/// application-rejected. `all` at startup, before the receive loop runs;
/// otherwise only holds older than [`HOLD_MAX_MS`].
pub async fn withdraw_held(store: Store<'_>, all: bool) -> Result<u64, konsensus_storage::StorageError> {
    let before = if all { u64::MAX } else { now_ms().saturating_sub(HOLD_MAX_MS) };
    store.call_admission_withdraw(before).await
}

/// When each node last asked `(peer, kind)`. A node is told apart by its
/// price cache, where the answer lands (`PeerPriceCache::id`): two nodes in one
/// process (tests) never share a query, since one node's answer would never
/// reach the other's cache.
type QueryKey = (u64, NodeId, u16);

fn last_query() -> &'static Mutex<HashMap<QueryKey, Instant>> {
    static LAST: OnceLock<Mutex<HashMap<QueryKey, Instant>>> = OnceLock::new();
    LAST.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The callee's current call-offer price (trust discount applied), answered
/// by the callee itself to a `PriceQuery` for kind 400. Only an answer *for
/// kind 400* that arrived after the query counts (review P2): another kind's
/// response refreshing the peer entry never satisfies it. Queries to one peer
/// are sent at most every 2 s; callers in between wait for that answer. The
/// sender never falls back to its own tariff: with no fresh answer, nothing
/// is paid.
pub async fn peer_call_price(state: &AppState, peer: &NodeId) -> Result<u64, ApiError> {
    peer_call_kind_price(state, peer, konsensus_core::kind::KIND_CALL_INVITE).await
}

pub async fn peer_call_kind_price(state: &AppState, peer: &NodeId, kind: u16) -> Result<u64, ApiError> {
    if !matches!(kind, konsensus_core::kind::KIND_CALL_INVITE | konsensus_core::kind::KIND_CALL_BLOCK) {
        return Err(ApiError::BadRequest("not a call tariff kind".into()));
    }
    let unknown = || {
        ApiError::BadRequest(
            "their node did not answer with a call price (not connected, or this connection is not admitted yet: \
             send them a message first); nothing was paid"
                .into(),
        )
        .with_reason("call_price_unknown")
    };
    ask_peer_price(state, peer, kind, None, &unknown).await
}

/// `peer`'s own current price for `kind`, answered to a `PriceQuery` sent
/// now (or shared with one sent in the last 2 s). Only an answer for this
/// kind that arrived after the query counts. With no answer in time the
/// result is `unknown()`: the caller never substitutes its own tariff.
pub(crate) async fn ask_peer_price(
    state: &AppState,
    peer: &NodeId,
    kind: u16,
    observed: Option<u64>,
    unknown: &(dyn Fn() -> ApiError + Sync),
) -> Result<u64, ApiError> {
    // No query is claimed or sent without a tip to check the answer against:
    // the caller's observation (a send pays against the tip it quoted at), or
    // one read here.
    if observed.is_none() {
        crate::error::chain_tip(state).await?;
    }
    let key: QueryKey = (state.peer_prices.id(), *peer, kind);
    let now = Instant::now();
    // A query counts as asked only once it was sent (review N4): the slot is
    // claimed so concurrent callers share one frame, and given back if the
    // send fails, so nobody waits for an answer to a query never sent.
    let (asked, send) = {
        let mut last = last_query().lock().unwrap_or_else(|e| e.into_inner());
        match last.get(&key).copied().filter(|t| now.duration_since(*t) < PRICE_QUERY_MIN_INTERVAL) {
            Some(recent) => (recent, false),
            None => {
                if last.len() >= 4096 {
                    last.retain(|_, t| now.duration_since(*t) < PRICE_QUERY_MIN_INTERVAL);
                }
                if last.len() >= 4096 { return Err(unknown()); }
                last.insert(key, now);
                (now, true)
            }
        }
    };
    let still_asked = || last_query().lock().unwrap_or_else(|e| e.into_inner()).get(&key).is_some_and(|t| *t >= asked);
    if send {
        let sent = match (konsensus_message::Frame::PriceQuery { kind }).to_bytes() {
            Ok(frame) => state.transport.send_raw_frame(peer, &frame).await.map_err(|_| unknown()),
            Err(e) => Err(ApiError::Internal(format!("frame serialization error: {e}"))),
        };
        if let Err(e) = sent {
            let mut last = last_query().lock().unwrap_or_else(|e| e.into_inner());
            if last.get(&key) == Some(&asked) {
                last.remove(&key);
            }
            return Err(e);
        }
    }
    tokio::time::timeout(PRICE_QUERY_TIMEOUT, async {
        // The sender asks once more at half the wait: an answerer may drop a
        // query over its answer limit, or the frame may be lost. Any answer at
        // or after the first ask counts.
        let mut resend = send.then(|| now + PRICE_QUERY_TIMEOUT / 2);
        loop {
            if state.peer_prices.kind_answered_at(peer, kind).await.is_some_and(|at| at >= asked) {
                return Ok(());
            }
            if resend.is_some_and(|at| Instant::now() >= at) {
                resend = None;
                if let Ok(frame) = (konsensus_message::Frame::PriceQuery { kind }).to_bytes() {
                    let _ = state.transport.send_raw_frame(peer, &frame).await;
                }
            }
            if !send && !still_asked() {
                // The query we were sharing was never sent (and no newer one was).
                return Err(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .map_err(|_| unknown())?
    .map_err(|()| unknown())?;
    let height = match observed {
        Some(height) => height,
        None => crate::error::chain_tip(state).await?,
    };
    // A minute quote is the callee's payable price: the cache applies the same
    // floors the callee mints with, and no trust discount for kind 404. A full
    // table may have replaced the floored answer with a raw tariff.
    state.peer_prices.get_fresh_discounted_peer_price(peer, kind, height, PRICE_ANSWER_MAX_AGE).await.ok_or_else(unknown)
}

/// Repeat the latest grant on duplicate delivery without extending it again.
/// Older blocks cannot change the already more advanced caller state.
pub async fn block_grant(store: Store<'_>, cipher: &konsensus_crypto::PlaintextCacheCipher, peer: &NodeId, id: &konsensus_core::MessageId) -> Result<Option<u64>, konsensus_storage::StorageError> {
    let unavailable = || konsensus_storage::StorageError::Conversion("paid call grant metadata unavailable".into());
    let cached = store.get_message_plaintext(id).await?.ok_or_else(unavailable)?;
    let plaintext = cipher.decrypt(&id.to_hex(), &cached).map_err(|_| unavailable())?;
    let signal = CallSignal::parse(konsensus_core::kind::KIND_CALL_BLOCK, std::str::from_utf8(&plaintext).map_err(|_| unavailable())?).map_err(|_| unavailable())?;
    let entry = store.call_get(peer, &signal.call_id).await?.ok_or_else(unavailable)?;
    if entry.side != rules::Side::Callee || entry.next_block_seq != signal.seq.ok_or_else(unavailable)?.saturating_add(1)
        || (entry.phase == rules::Phase::Ended && entry.end_reason != Some(rules::HangupReason::Unpaid)) { return Ok(None); }
    Ok(entry.paid_until_ms)
}

/// Only a grant from the recipient of our stored, paid block can adjust its
/// interval. It cannot open a new call or undo an explicit local/remote hangup.
pub async fn receive_block_grant(store: Store<'_>, cipher: &konsensus_crypto::PlaintextCacheCipher, own: &NodeId, peer: &NodeId,
    id: &konsensus_core::MessageId, paid_until_ms: u64,
) -> Result<(), konsensus_storage::StorageError> {
    if paid_until_ms == 0 { return Ok(()); }
    if !store.is_pending_dispatched(id, peer, own).await? { return Ok(()); }
    let Some(envelope) = store.get_message(id).await? else { return Ok(()) };
    if envelope.kind != konsensus_core::kind::KIND_CALL_BLOCK || envelope.sender != *own
        || envelope.recipient != konsensus_core::Recipient::Node(*peer) { return Ok(()); }
    let mut op = store.get_outbox_operation_by_message(id).await?
        .ok_or_else(|| konsensus_storage::StorageError::Conversion("paid block operation unavailable".into()))?;
    let (call_id, seq) = match crate::handlers::messages::operations::call_block_binding(&op)? {
        Some(binding) => binding,
        None => {
            // Pending blocks drafted by an earlier build can recover from their
            // encrypted cache. Persist the binding before completing this ACK.
            let unavailable = || konsensus_storage::StorageError::Conversion("legacy paid block binding unavailable".into());
            let binding = cached_call_block_binding(store, cipher, id).await?;
            crate::handlers::messages::operations::bind_legacy_call_block(&mut op, binding.clone())?;
            if !store.update_outbox_operation(&op).await? { return Err(unavailable()); }
            binding
        },
    };
    let _guard = lock().lock().await;
    let Some(entry) = store.call_get(peer, &call_id).await? else { return Ok(()) };
    if entry.side != rules::Side::Caller || (entry.next_block_seq != seq && entry.next_block_seq != seq.saturating_add(1))
        || !(entry.phase == rules::Phase::Live || (entry.phase == rules::Phase::Ended && entry.end_reason == Some(rules::HangupReason::Unpaid))) {
        return Ok(());
    }
    // The callee can receive at the last millisecond of the pre-block resume
    // window and grant a full block from there. Reconstruct that deadline if
    // our local commit has already advanced the paid boundary by one block.
    let deadline = if entry.phase == rules::Phase::Ended {
        entry.deadline_ms.saturating_sub(rules::TOMBSTONE_MS)
    } else { entry.deadline_ms };
    let pre_block_end = if entry.next_block_seq == seq {
        deadline
    } else {
        entry.paid_until_ms.unwrap_or_else(|| deadline.saturating_sub(rules::CALL_BLOCK_GRACE_MS))
            .saturating_sub(rules::CALL_BLOCK_MS)
            .saturating_add(if seq == 0 { rules::CALL_BLOCK_INITIAL_MS } else { rules::CALL_BLOCK_GRACE_MS })
    };
    let maximum = pre_block_end.saturating_add(rules::CALL_BLOCK_RESUME_MS)
        .saturating_add(rules::CALL_BLOCK_MS)
        .min(now_ms().saturating_add(2 * rules::CALL_BLOCK_MS));
    if paid_until_ms > maximum { return Ok(()); }
    // A repeated receipt is idempotent and cannot move a boundary backwards.
    if entry.paid_until_ms.is_some_and(|until| until > paid_until_ms) { return Ok(()); }
    // Recovery may deliver a paid block whose local commit was NotDue. Its
    // grant completes that reservation; retaining it could apply the next
    // sequence again. An older ACK must leave a pending renewal untouched.
    let pending = entry.pending.filter(|p| !(p.kind == konsensus_core::kind::KIND_CALL_BLOCK
        && p.is(&op.operation_id, &op.request_hash)));
    let next = CallEntry { phase: rules::Phase::Live, paid_until_ms: Some(paid_until_ms),
        next_block_seq: seq.saturating_add(1), deadline_ms: paid_until_ms.saturating_add(rules::CALL_BLOCK_GRACE_MS),
        pending, end_reason: None, unpaid_notice_used: false, ..entry };
    store.call_put(peer, &call_id, &next).await
}

/// The callee answered our dispatched invite `id` with `call_not_reachable`:
/// no paired device took it, so the call can never ring. End our still-ringing
/// caller row, so the reservation sweep releases the call's unused hold now
/// rather than at the ringing deadline. Returns whether a call was ended.
pub async fn end_unreachable_invite(store: Store<'_>, own: &NodeId, peer: &NodeId,
    id: &konsensus_core::MessageId,
) -> Result<bool, konsensus_storage::StorageError> {
    let Some(envelope) = store.get_message(id).await? else { return Ok(false) };
    if envelope.kind != konsensus_core::kind::KIND_CALL_INVITE || envelope.sender != *own
        || envelope.recipient != konsensus_core::Recipient::Node(*peer) { return Ok(false); }
    // Our own offer is ratchet-encrypted to the peer; its call id comes from
    // the binding recorded when it was drafted.
    let Some(op) = store.get_outbox_operation_by_message(id).await? else { return Ok(false) };
    let Some(call_id) = crate::handlers::messages::operations::call_offer_binding(&op)? else { return Ok(false) };
    // Bind to this offer's generation, not the operation's age: every draft
    // replaces the operation's message id, so only a refusal of its current
    // offer finds it. A delayed retry or settlement keeps the generation; a
    // refusal of an earlier draft can never end the call a newer one rings.
    if op.message_id.as_deref() != Some(id.to_hex().as_str()) { return Ok(false); }
    let _guard = lock().lock().await;
    let now = now_ms();
    let Some(entry) = current(store, peer, &call_id, now).await? else { return Ok(false) };
    // A pending cancellation keeps its reservation mark (its own commit or
    // release still resolves it) but cannot keep an unreachable call ringing.
    if entry.side != rules::Side::Caller || entry.phase != rules::Phase::Ringing {
        return Ok(false);
    }
    // The ringing lifecycle must be this offer's: a reused call id rebinds
    // its row to the newer offer, so an older offer's refusal stops here.
    if store.call_offer(peer, &call_id).await? != Some(*id) {
        return Ok(false);
    }
    let ended = CallEntry { phase: rules::Phase::Ended, end_reason: Some(rules::HangupReason::Timeout),
        deadline_ms: now.saturating_add(rules::TOMBSTONE_MS), ..entry };
    write(store, peer, &call_id, Some(&ended)).await?;
    Ok(true)
}

async fn cached_call_block_binding(store: Store<'_>, cipher: &konsensus_crypto::PlaintextCacheCipher,
    id: &konsensus_core::MessageId,
) -> Result<(String, u32), konsensus_storage::StorageError> {
    let unavailable = || konsensus_storage::StorageError::Conversion("legacy paid block binding unavailable".into());
    let cached = store.get_message_plaintext(id).await?.ok_or_else(unavailable)?;
    let plaintext = cipher.decrypt(&id.to_hex(), &cached).map_err(|_| unavailable())?;
    let signal = CallSignal::parse(konsensus_core::kind::KIND_CALL_BLOCK,
        std::str::from_utf8(&plaintext).map_err(|_| unavailable())?).map_err(|_| unavailable())?;
    Ok((signal.call_id, signal.seq.ok_or_else(unavailable)?))
}
