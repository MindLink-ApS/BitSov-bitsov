//! Pending delivery flusher — delivers queued messages when peers reconnect.
//!
//! This runs as a separate task that receives peer_id notifications via
//! an mpsc channel. When a peer connects (or reconnects), the session
//! handler sends their NodeId to this channel, and the flusher loads
//! all pending messages from storage and attempts to deliver them.

use std::sync::Arc;

use tokio::sync::watch;
use tracing::{info, warn};

use konsensus_api::audit::AuditLog;
use konsensus_core::traits::transport::MessageTransport;
use konsensus_core::types::NodeId;

/// All dependencies needed by the pending delivery flusher task.
pub(crate) struct PendingHandlerDeps {
    pub identity: Arc<konsensus_core::identity::NodeIdentity>,
    pub storage: Arc<dyn konsensus_storage::Storage>,
    pub transport: Arc<dyn MessageTransport>,
    pub audit_log: Arc<AuditLog>,
    pub send_timestamps: Arc<tokio::sync::Mutex<std::collections::HashMap<konsensus_core::types::MessageId, std::time::Instant>>>,
    pub pending_rx: tokio::sync::mpsc::Receiver<NodeId>,
    pub shutdown_rx: watch::Receiver<bool>,
}

/// Runs the pending delivery flusher loop.
pub(crate) async fn run(deps: PendingHandlerDeps) {
    let PendingHandlerDeps {
        identity,
        storage,
        transport,
        audit_log: audit,
        send_timestamps,
        mut pending_rx,
        mut shutdown_rx,
    } = deps;

    // Periodic scan interval — safety net for missed channel notifications.
    // If a PeerConnected send to the channel fails (capacity 64), the periodic
    // scan picks up any connected peers with pending deliveries.
    let mut periodic_scan = tokio::time::interval(tokio::time::Duration::from_secs(60));
    periodic_scan.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            Some(peer_id) = pending_rx.recv() => {
                flush_peer(&peer_id, storage.as_ref(), transport.as_ref(), &audit, &send_timestamps, &identity, false).await;
            }
            _ = periodic_scan.tick() => {
                // Check all connected peers for pending deliveries
                let connected = transport.connected_peers().await;
                for peer_id in &connected {
                    flush_peer(peer_id, storage.as_ref(), transport.as_ref(), &audit, &send_timestamps, &identity, true).await;
                }
            }
            _ = shutdown_rx.changed() => {
                info!("pending delivery flusher shutting down");
                break;
            }
        }
    }
}

/// Flush all pending deliveries for a single peer.
#[allow(clippy::too_many_arguments)]
async fn flush_peer(
    peer_id: &NodeId,
    storage: &dyn konsensus_storage::Storage,
    transport: &dyn MessageTransport,
    audit: &AuditLog,
    send_timestamps: &tokio::sync::Mutex<std::collections::HashMap<konsensus_core::types::MessageId, std::time::Instant>>,
    identity: &konsensus_core::identity::NodeIdentity,
    include_stalled: bool,
) {
    let pending = match storage.get_pending_for_peer(peer_id).await {
        Ok(p) => p,
        Err(e) => {
            warn!(peer = %peer_id, error = %e, "failed to load pending deliveries");
            return;
        }
    };

    if pending.is_empty() {
        return;
    }

    info!(
        peer = %peer_id,
        count = pending.len(),
        "flushing pending deliveries"
    );

    for (message_id, attempts) in &pending {
        // Stalled deliveries only retry on the 60-second scan, avoiding reconnect storms.
        if *attempts >= 10 && !include_stalled { continue; }
        // Load the full envelope from storage
        let mut envelope = match storage.get_message(message_id).await {
            Ok(Some(env)) => env,
            Ok(None) => {
                warn!(peer = %peer_id, msg_id = %message_id, "pending envelope missing; retaining unresolved delivery");
                continue;
            }
            Err(e) => {
                warn!(
                    peer = %peer_id,
                    msg_id = %message_id,
                    error = %e,
                    "failed to load pending envelope"
                );
                if let Err(e) = storage.increment_pending_attempts(message_id, peer_id).await {
                    warn!(error = %e, "failed to increment pending attempts");
                }
                continue;
            }
        };

        if matches!(envelope.kind, 600..=605) {
            if !transport.relay_client_enabled() {
                continue;
            }
            match storage.get_outbox_operation_by_message(message_id).await {
                Ok(Some(op)) => {
                    match konsensus_api::handlers::messages::relay_control_owns_retry(&op) {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(error) => {
                            warn!(%error, "relay retry marker unavailable; retaining control");
                            continue;
                        }
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    warn!(%error, "relay control journal unavailable; retaining delivery");
                    continue;
                }
            }
        }

        // Pre-rework slice-one databases may contain admission sentinels.
        // They belong exclusively to the generation-bound admission journal;
        // never renew/send one on this generic reconnect path.
        if envelope.sender == *identity.node_id()
            && envelope.kind == konsensus_core::kind::KIND_CHAT
            && envelope.ciphertext == b"konsensus:admission:v1"
        {
            if let Err(e) = storage.delete_message(message_id).await {
                warn!(error = %e, "cannot remove legacy admission outbox entry");
            }
            continue;
        }

        let now_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default().as_millis().min(u64::MAX as u128) as u64;
        match envelope.refresh_for_resend(identity, now_ms) {
            Ok(true) => {
                if let Err(e) = storage.update_message_wrapper(&envelope).await {
                    warn!(error = %e, "cannot persist renewed paid envelope");
                    continue;
                }
            }
            Ok(false) => {}
            Err(e) => { warn!(error = %e, "cannot rewrap paid envelope"); continue; }
        }
        if let Err(e) = storage.mark_pending_sent(message_id, peer_id).await {
            warn!(error = %e, "cannot persist dispatch intent");
            continue;
        }
        // A paid web request (500/510) is only sent while its reply can be
        // bound: restore the outstanding row a crash or reply consumed.
        if let Some(expected) = konsensus_core::expected_reply_kind(envelope.kind) {
            let outstanding = konsensus_core::OutstandingWebRequest {
                request_id: envelope.id,
                peer: *peer_id,
                expected_reply_kind: expected,
                expires_at_ms: now_ms.saturating_add(konsensus_core::OUTSTANDING_TTL_MS),
            };
            if let Err(e) = storage
                .record_outgoing_web_request(&envelope.payment_proof.payment_hash, outstanding)
                .await
            {
                warn!(error = %e, msg_id = %message_id, "cannot restore web request reply binding; not sending");
                continue;
            }
        }
        // Record before send: ACK can arrive before the write returns.
        send_timestamps.lock().await.insert(*message_id, std::time::Instant::now());
        match transport.send(peer_id, &envelope).await {
            Ok(()) => {
                if let Err(error) = storage.record_outbox_sent(message_id, peer_id).await {
                    warn!(%error, "cannot record operation transport write; paid queue retained");
                }
                info!(
                    peer = %peer_id,
                    msg_id = %message_id,
                    "dispatched pending message; awaiting ACK"
                );
                audit.record(
                    "pending_dispatched",
                    &peer_id.to_hex(),
                    Some(serde_json::json!({
                        "message_id": message_id.to_hex(),
                    })),
                );
            }
            Err(e) => {
                warn!(
                    peer = %peer_id,
                    msg_id = %message_id,
                    error = %e,
                    "failed to deliver pending message"
                );
                if let Err(inc_err) = storage.increment_pending_attempts(message_id, peer_id).await {
                    warn!(error = %inc_err, "failed to increment pending attempts");
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "tests/pending_handler.rs"]
mod tests;
