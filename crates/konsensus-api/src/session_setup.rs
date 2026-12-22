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

/// Longest wait for a message, a file or a calendar item.
pub(crate) const SEND_WAIT: Duration = Duration::from_secs(5);
/// Longest wait for a call signal: a call must not look dead.
pub(crate) const CALL_WAIT: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(50);

/// The peer started a session with us that we cannot send on yet.
pub(crate) async fn pending(state: &AppState, peer: &NodeId) -> bool {
    state.session_manager.has_session(peer).await && !state.session_manager.can_send(peer).await
}

/// Nothing was sent or paid, and the same send can be tried again.
pub(crate) fn refusal() -> ApiError {
    ApiError::NotDispatched(
        "the secure session with this contact is still being set up; try again in a moment".into(),
    )
    .with_reason("session_handover")
}

/// Wait, at most `limit`, while the session with `peer` is [`pending`]. Returns
/// at once when it is not, or when the peer is not connected (nothing can
/// arrive then).
pub(crate) async fn wait(state: &AppState, peer: &NodeId, limit: Duration) -> Result<(), ApiError> {
    let deadline = tokio::time::Instant::now() + limit;
    while pending(state, peer).await {
        if tokio::time::Instant::now() >= deadline || !state.transport.is_connected(peer).await {
            return Err(refusal());
        }
        tokio::time::sleep(POLL).await;
    }
    Ok(())
}

/// [`wait`] for several recipients at once, inside one `limit`. The caller
/// refuses the ones still pending one by one, unpaid.
pub(crate) async fn wait_for_all(state: &AppState, peers: &[NodeId], limit: Duration) {
    futures::future::join_all(peers.iter().map(|peer| wait(state, peer, limit))).await;
}
