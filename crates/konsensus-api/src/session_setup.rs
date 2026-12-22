//! A session the peer started cannot send at once.
//!
//! The node with the lower id starts an E2EE session (`SessionInit`). The other
//! side holds the session from then on, but its sending chain exists only when
//! the starter's first message under it (`RatchetInit`) arrives, normally one
//! round trip later. A person who opens a chat right after adding a contact can
//! send inside that gap.
//!
//! [`wait`] covers it. Callers run it before they price, reserve, record or pay
//! anything, and before they take a lock. It holds nothing itself: each poll
//! reads the session map for a moment, so the receive path that ends the wait
//! is never blocked, and a client that goes away drops the wait with its
//! request.

use std::time::Duration;

use konsensus_core::NodeId;

use crate::error::ApiError;
use crate::state::AppState;

/// Age up to which a session is waited for: a message, a file, a calendar item.
pub(crate) const SEND_WAIT: Duration = Duration::from_secs(5);
/// The same for a call signal: a call must not look dead.
pub(crate) const CALL_WAIT: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(50);
/// Sends that may wait at the same time, for one contact and in all. One more
/// is refused at once, with the same unpaid answer.
const WAITS_PER_PEER: usize = 8;
const WAITS_IN_ALL: usize = 64;

/// One waiting send's place; given back when the wait ends or is dropped.
struct Slot<'a>(&'a AppState, NodeId);

impl<'a> Slot<'a> {
    fn take(state: &'a AppState, peer: &NodeId) -> Option<Self> {
        let mut waits = state.message_runtime.session_waits.lock().unwrap_or_else(|e| e.into_inner());
        if waits.values().sum::<usize>() >= WAITS_IN_ALL || waits.get(peer).is_some_and(|n| *n >= WAITS_PER_PEER) {
            return None;
        }
        *waits.entry(*peer).or_default() += 1;
        Some(Self(state, *peer))
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut waits = self.0.message_runtime.session_waits.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = waits.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 { waits.remove(&self.1); }
        }
    }
}

/// The peer started a session with us that we cannot send on yet.
pub(crate) async fn pending(state: &AppState, peer: &NodeId) -> bool {
    state.session_manager.cannot_send_since(peer).await.is_some()
}

/// This attempt sent and paid nothing, and the same send can be tried again. An
/// operation that already paid answers with that instead: see
/// `operations::keep_paid_outcome`.
pub(crate) fn refusal() -> ApiError {
    ApiError::NotDispatched(
        "the secure session with this contact is still being set up; try again in a moment".into(),
    )
    .with_reason(crate::error::SESSION_HANDOVER)
}

/// Wait while the session with `peer` is [`pending`], until it is `limit` old.
/// The age counts from when we accepted the session, not from this send: a
/// first message that is not here by then was lost, and only the next
/// self-heal brings it. So a session that stays pending delays the sends made
/// in its first `limit`, never each later one. Returns at once when the
/// session can send, or when the peer is not connected (nothing can arrive).
/// A session read back after a restart counts from the restart.
pub(crate) async fn wait(state: &AppState, peer: &NodeId, limit: Duration) -> Result<(), ApiError> {
    let started = std::time::Instant::now();
    if !pending(state, peer).await {
        return Ok(());
    }
    let Some(_slot) = Slot::take(state, peer) else {
        return Err(refusal());
    };
    while let Some(since) = state.session_manager.cannot_send_since(peer).await {
        if since.elapsed() >= limit || !state.transport.is_connected(peer).await {
            tracing::info!(peer = %peer, waited_ms = started.elapsed().as_millis() as u64,
                session_age_ms = since.elapsed().as_millis() as u64, "session still cannot send; the send is refused unpaid");
            return Err(refusal());
        }
        tokio::time::sleep(POLL).await;
    }
    let waited = started.elapsed();
    if waited >= POLL {
        tracing::info!(peer = %peer, waited_ms = waited.as_millis() as u64, "a send waited for its session");
    }
    Ok(())
}

/// [`wait`] for several recipients at once, inside one `limit`. The caller
/// refuses the ones still pending one by one, unpaid.
pub(crate) async fn wait_for_all(state: &AppState, peers: &[NodeId], limit: Duration) {
    futures::future::join_all(peers.iter().map(|peer| wait(state, peer, limit))).await;
}
