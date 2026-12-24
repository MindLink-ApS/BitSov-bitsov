//! Periodic housekeeping tasks — nonce cleanup, expired web-request sweep, pending delivery cleanup,
//! send timestamp cleanup, message retention, and price table re-announcement.

use std::sync::Arc;

use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use konsensus_core::traits::chain::ChainProvider;
use konsensus_core::traits::transport::MessageTransport;
use konsensus_message::{Frame, NoiseTransport};

use crate::node::KonsensusNode;

/// Most expired web requests removed per sweep, so one sweep is a bounded
/// statement even after a long outage. Leftovers go on the next tick.
pub(crate) const WEB_REQUEST_SWEEP_MAX: u32 = 10_000;

/// Remove paid web requests whose reply window has closed (#129 R2). An
/// expired entry can never bind a reply, so this only reclaims space.
pub(crate) async fn sweep_outstanding_web_requests(storage: &dyn konsensus_storage::Storage) -> u64 {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    match storage.sweep_outstanding_web_requests(now_ms, WEB_REQUEST_SWEEP_MAX).await {
        Ok(removed) => {
            if removed > 0 {
                debug!(removed, "swept expired outstanding web requests");
            }
            removed
        }
        Err(e) => {
            warn!(error = %e, "outstanding web request sweep failed");
            0
        }
    }
}

/// Reclaim a bounded batch; permission expires independently of this sweep.
/// Each expired paid deferral is recorded once (id, hash, amount, reason;
/// never a preimage): its proof was never burned, the sender's retry with
/// the same proof is still accepted once.
pub(crate) async fn sweep_envelope_deferrals(storage: &dyn konsensus_storage::Storage, audit: Option<&konsensus_api::AuditLog>) -> u64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64).unwrap_or(0);
    match storage.take_expired_deferrals(now, konsensus_storage::DEFERRAL_CLEANUP_BATCH).await {
        Ok(expired) => {
            for row in &expired {
                let detail = serde_json::json!({
                    "message_id": row.message_id, "payment_hash": row.payment_hash,
                    "amount_msat": row.amount_msat, "reason": "deferral_expired",
                });
                if let Some(audit) = audit {
                    if let Err(e) = audit.record_durable(konsensus_api::audit::events::MESSAGE_DEFERRAL_EXPIRED, "node", detail) {
                        error!(error = %e, message_id = %row.message_id, "cannot record an expired paid deferral");
                    }
                }
            }
            if !expired.is_empty() {
                info!(removed = expired.len(), "paid envelope deferrals expired; their proofs stay unredeemed for the sender's retry");
            }
            expired.len() as u64
        }
        Err(e) => { warn!(error = %e, "envelope deferral sweep failed"); 0 }
    }
}

/// Spawns the nonce cleanup task — periodically removes expired replay-protection nonces.
///
/// Without this, the nonces table grows unbounded as every incoming message
/// stores a nonce. Nonces older than 1 hour are safe to remove because the
/// UKM envelope timestamp check already rejects messages older than 5 minutes.
pub(crate) async fn run_nonce_cleanup(
    storage: Arc<dyn konsensus_storage::Storage>,
    audit: Option<Arc<konsensus_api::AuditLog>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let cleanup_interval = std::time::Duration::from_secs(300); // every 5 minutes
    let max_nonce_age_secs: u64 = 3600; // 1 hour
    // Expired paid web requests (#129 R2): once at startup, then every tick.
    sweep_outstanding_web_requests(storage.as_ref()).await;
    sweep_envelope_deferrals(storage.as_ref(), audit.as_deref()).await;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(cleanup_interval) => {
                sweep_outstanding_web_requests(storage.as_ref()).await;
                sweep_envelope_deferrals(storage.as_ref(), audit.as_deref()).await;
                // Held call signals whose handler never finished: fail closed.
                if let Err(e) = konsensus_api::calls::withdraw_held(storage.as_ref(), false).await {
                    warn!(error = %e, "held call signal sweep failed; they stay invisible");
                }
                match storage.cleanup_expired_nonces(max_nonce_age_secs).await {
                    Ok(removed) if removed > 0 => {
                        debug!(removed, "cleaned up expired nonces");
                    }
                    Ok(_) => {} // nothing to clean
                    Err(e) => {
                        warn!(error = %e, "nonce cleanup failed");
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                debug!("nonce cleanup task shutting down");
                break;
            }
        }
    }
}

/// Sweep device waits and call replay tombstones together. Control replies use
/// the transport's bounded writer, independently of inbox requests.
pub(crate) async fn run_call_cleanup(
    storage: Arc<dyn konsensus_storage::Storage>,
    devices: Arc<konsensus_api::calls::devices::Devices>,
    transport: Arc<NoiseTransport>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut next_tombstone_sweep = tokio::time::Instant::now();
    loop {
        tokio::select! {
            _ = tick.tick() => {
                let now_ms = konsensus_api::calls::now_ms();
                match devices.sweep(storage.as_ref(), now_ms).await {
                    Ok(notices) => for (peer, frame) in notices {
                        if let Err(e) = transport.enqueue_control_frame(&peer, &frame).await {
                            debug!(peer = %peer, error = %e, "call refusal could not be queued");
                        }
                    },
                    Err(e) => warn!(error = %e, "call device sweep failed"),
                }
                // Startup refusals wait for their caller's connection: one
                // that cannot be handed over yet is kept for the next tick.
                for (peer, frame, until_ms) in devices.take_queued(now_ms) {
                    if transport.enqueue_control_frame(&peer, &frame).await.is_err() {
                        devices.requeue(peer, frame, until_ms);
                    }
                }
                if tokio::time::Instant::now() >= next_tombstone_sweep {
                    next_tombstone_sweep = tokio::time::Instant::now() + std::time::Duration::from_secs(300);
                    if let Err(e) = storage.call_sweep(now_ms, 10_000).await {
                        warn!(error = %e, "call state sweep failed");
                    }
                }
            }
            _ = shutdown_rx.changed() => break,
        }
    }
}

/// Spawns the whitelist-backup task (RV-RESTORE producer) — periodically writes
/// the encrypted `whitelist-latest.aes` sidecar (the `peers` + `accepted_invites`
/// rows) next to `scb-latest.aes`. The SCB carries only LDK channel-monitor state;
/// this sidecar carries the gate whitelist, so a mnemonic+SCB restore onto fresh
/// hardware can recover relationships, not just channels (`project_scb_restore_scope`).
///
/// Each individual write stays best-effort (never crashes the node), but a
/// *persistent* failure is a recovery-drill blocker — a node whose sidecar has
/// gone stale will NOT re-admit invite-onboarded peers after a mnemonic+SCB
/// restore (review #208). So a one-off failure is a `warn!`, while
/// [`WHITELIST_BACKUP_FAILURE_ALERT_THRESHOLD`] consecutive failures escalate to
/// a loud `error!` (alertable) that names the recovery impact. Writes once at
/// startup (so a node that never reaches a tick still has a current sidecar) and
/// then on the SCB-rotation cadence (300s).
pub(crate) async fn run_whitelist_backup(
    storage: Arc<dyn konsensus_storage::Storage>,
    identity: Arc<konsensus_core::NodeIdentity>,
    backup_path: std::path::PathBuf,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let backup_interval = std::time::Duration::from_secs(300); // every 5 minutes, matches SCB cadence

    let mut consecutive_failures: u32 = 0;
    consecutive_failures = record_sidecar_outcome(
        write_whitelist_sidecar(storage.as_ref(), identity.aes_key(), &backup_path).await,
        consecutive_failures,
        &backup_path,
    );

    loop {
        tokio::select! {
            _ = tokio::time::sleep(backup_interval) => {
                consecutive_failures = record_sidecar_outcome(
                    write_whitelist_sidecar(storage.as_ref(), identity.aes_key(), &backup_path).await,
                    consecutive_failures,
                    &backup_path,
                );
            }
            _ = shutdown_rx.changed() => {
                debug!("whitelist backup task shutting down");
                break;
            }
        }
    }
}

/// Consecutive whitelist-sidecar write failures at which a transient `warn!`
/// becomes a loud, alertable `error!`. Each write remains non-fatal; this only
/// changes the log level once failures look persistent (≈ this many × the 300s
/// cadence), which is the signal that recovery is silently degrading.
const WHITELIST_BACKUP_FAILURE_ALERT_THRESHOLD: u32 = 3;

/// Fold one write outcome into the consecutive-failure counter, escalating the
/// log level once failures persist. Returns the updated counter.
fn record_sidecar_outcome(ok: bool, consecutive_failures: u32, out_path: &std::path::Path) -> u32 {
    if ok {
        return 0;
    }
    let consecutive = consecutive_failures.saturating_add(1);
    if consecutive >= WHITELIST_BACKUP_FAILURE_ALERT_THRESHOLD {
        error!(
            consecutive,
            path = %out_path.display(),
            "whitelist backup sidecar has failed {consecutive}× consecutively — a mnemonic+SCB \
             restore will NOT recover invite-onboarded peers until this clears (recovery-drill \
             blocker). Check free disk space and write permissions on the backup directory."
        );
    }
    consecutive
}

/// One best-effort whitelist-sidecar write. Reuses the shipped
/// `write_whitelist_backup` producer (collect → seal → atomic rename) so the
/// periodic path and the `konsensus whitelist backup` CLI stay byte-identical.
/// Returns `true` on success, `false` on a (logged, non-fatal) failure.
async fn write_whitelist_sidecar(
    storage: &dyn konsensus_storage::Storage,
    key: &[u8; 32],
    out_path: &std::path::Path,
) -> bool {
    match crate::whitelist_cmd::write_whitelist_backup(storage, key, out_path).await {
        Ok(bytes) => {
            debug!(bytes, path = %out_path.display(), "wrote whitelist backup sidecar");
            true
        }
        Err(e) => {
            warn!(error = %e, path = %out_path.display(), "whitelist backup sidecar write failed (will retry next cadence)");
            false
        }
    }
}

/// Marks paid deliveries stalled after repeated failures, retaining their rows
/// and envelopes for periodic retry until the recipient acknowledges them.
pub(crate) async fn run_pending_cleanup(
    storage: Arc<dyn konsensus_storage::Storage>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let cleanup_interval = std::time::Duration::from_secs(600); // every 10 minutes
    const MAX_DELIVERY_ATTEMPTS: u32 = 10;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(cleanup_interval) => {
                match storage.cleanup_stale_pending(MAX_DELIVERY_ATTEMPTS).await {
                    Ok(stalled) if stalled > 0 => {
                        info!(stalled, "marked paid deliveries stalled; retaining for retry");
                    }
                    Ok(_) => {} // nothing to clean
                    Err(e) => {
                        warn!(error = %e, "pending deliveries cleanup failed");
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                debug!("pending deliveries cleanup task shutting down");
                break;
            }
        }
    }
}

/// Spawns the send_timestamps cleanup task — periodically removes stale entries
/// for messages that were never acked.
pub(crate) async fn run_timestamps_cleanup(
    send_timestamps: Arc<tokio::sync::Mutex<std::collections::HashMap<konsensus_core::types::MessageId, std::time::Instant>>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let cleanup_interval = std::time::Duration::from_secs(60);
    let max_age = std::time::Duration::from_secs(300); // 5 minutes
    loop {
        tokio::select! {
            _ = tokio::time::sleep(cleanup_interval) => {
                let mut timestamps = send_timestamps.lock().await;
                let before = timestamps.len();
                if before > 0 {
                    let cutoff = std::time::Instant::now() - max_age;
                    timestamps.retain(|_, sent_at| *sent_at > cutoff);
                    let removed = before - timestamps.len();
                    if removed > 0 {
                        debug!(removed, remaining = timestamps.len(), "cleaned up stale send timestamps");
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                debug!("send_timestamps cleanup task shutting down");
                break;
            }
        }
    }
}

/// Spawns the message retention cleanup task — deletes messages older than
/// the configured retention period. Only active when retention_days > 0.
pub(crate) async fn run_retention_cleanup(
    storage: Arc<dyn konsensus_storage::Storage>,
    retention_days: u32,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if retention_days == 0 {
        // Retention disabled (keep forever) — park this task until shutdown
        let _ = shutdown_rx.changed().await;
        return;
    }

    let cleanup_interval = std::time::Duration::from_secs(3600); // every hour
    info!(retention_days, "message retention cleanup task started");
    loop {
        tokio::select! {
            _ = tokio::time::sleep(cleanup_interval) => {
                let cutoff_ms = {
                    let now_millis = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis();
                    let now = u64::try_from(now_millis).unwrap_or(u64::MAX);
                    let retention_ms = u64::from(retention_days) * 24 * 3600 * 1000;
                    now.saturating_sub(retention_ms)
                };
                match storage.delete_messages_older_than(cutoff_ms).await {
                    Ok(removed) if removed > 0 => {
                        info!(removed, retention_days, "cleaned up expired messages");
                    }
                    Ok(_) => {} // nothing to clean
                    Err(e) => {
                        warn!(error = %e, "message retention cleanup failed");
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                debug!("message retention cleanup task shutting down");
                break;
            }
        }
    }
}

/// Spawns the gossip store eviction task — periodically removes expired
/// deduplication entries to bound memory usage.
///
/// Without this, the gossip dedup store grows unbounded over time.
/// At 60 messages/sender/hour with 100 senders and 2-hour TTL, worst case
/// is ~12K entries (~864 KB) — but eviction ensures we stay near actual
/// active gossip volume.
pub(crate) async fn run_gossip_eviction(
    gossip_validator: Arc<konsensus_gossip::GossipValidator>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let eviction_interval = std::time::Duration::from_secs(300); // every 5 minutes
    loop {
        tokio::select! {
            _ = tokio::time::sleep(eviction_interval) => {
                gossip_validator.evict_expired();
                let remaining = gossip_validator.store().len();
                let tracked_senders = gossip_validator.tracked_senders();
                if remaining > 0 || tracked_senders > 0 {
                    debug!(
                        dedup_entries = remaining,
                        tracked_senders,
                        "gossip store eviction complete"
                    );
                }
            }
            _ = shutdown_rx.changed() => {
                debug!("gossip eviction task shutting down");
                break;
            }
        }
    }
}

/// Spawns the periodic price table re-announcement task.
///
/// When using chain-aware pricing, fee rates change over time, so prices
/// change. Connected peers need updated price tables to avoid mismatch
/// rejections. Re-announces every 10 minutes. Only sends if prices have
/// actually changed since last announcement.
pub(crate) async fn run_price_refresh(
    storage: Arc<dyn konsensus_storage::Storage>,
    transport: Arc<NoiseTransport>,
    pricing: Arc<dyn konsensus_core::traits::pricing::PricingEngine>,
    chain: Arc<dyn ChainProvider>,
    routing: Arc<konsensus_routing::RoutingTable>,
    config: crate::config::NodeConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let refresh_interval = std::time::Duration::from_secs(600); // 10 minutes
    let mut last_prices: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut last_sent: Option<SentPriceTable> = None;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(refresh_interval) => {
                let meta = match konsensus_pricing::peer_prices::build_full_price_table(
                    pricing.as_ref(),
                    chain.as_ref(),
                ).await {
                    Ok(meta) => meta,
                    Err(_) => {
                        warn!("not_ready: chain unavailable for price refresh");
                        continue;
                    }
                };

                // Persist fee rate EMA snapshot for restart continuity.
                if let Some(chain_engine) = pricing
                    .as_any()
                    .downcast_ref::<konsensus_pricing::ChainAwarePricingEngine>()
                {
                    if let Some(snapshot) = chain_engine.snapshot().await {
                        KonsensusNode::save_fee_rate_snapshot(&config, &snapshot);
                    }
                }

                // Re-announce when prices changed, and also before an
                // unchanged table ages into stale at the receiver.
                let changed = meta.prices != last_prices;
                if !reannounce_due(changed, last_sent, meta.block_height) {
                    debug!("price table unchanged and fresh, skipping re-announcement");
                    continue;
                }

                let peers = transport.connected_peers().await;
                if peers.is_empty() {
                    last_prices = meta.prices;
                    continue;
                }

                info!(
                    peer_count = peers.len(),
                    block_height = meta.block_height,
                    valid_blocks = meta.valid_blocks,
                    trust_level = ?meta.trust_level,
                    difficulty_epoch_position = meta.block_height % 2016,
                    categories_changed = meta.prices.iter()
                        .filter(|(k, v)| last_prices.get(*k) != Some(v))
                        .count(),
                    changed,
                    "re-announcing price table to connected peers"
                );

                let mut delivered = 0usize;
                for peer_id in &peers {
                    let peer_discount = routing
                        .get_peer_weight(peer_id)
                        .await
                        .map(konsensus_pricing::compute_trust_discount)
                        .unwrap_or(0.0);
                    let frame = Frame::PriceTable {
                        prices: meta.prices.clone(),
                        block_height: meta.block_height,
                        valid_blocks: meta.valid_blocks,
                        trust_discount: peer_discount,
                    };
                    if let Err(e) = crate::delivery_prices::send_price_frame(&transport, storage.as_ref(), peer_id, &frame, pricing.as_ref(), config.payment_gate_runtime_config().min_admission_cost_msat).await {
                        warn!(peer = %peer_id, error = %e, "failed to send updated price table");
                    } else {
                        delivered += 1;
                    }
                }
                // Only a table that reached at least one peer counts as sent;
                // otherwise the next tick retries instead of waiting half an hour.
                if let Some(sent) = record_price_send(delivered, meta.block_height, meta.valid_blocks) {
                    last_prices = meta.prices;
                    last_sent = Some(sent);
                }
            }
            _ = shutdown_rx.changed() => {
                debug!("price refresh task shutting down");
                break;
            }
        }
    }
}

/// Receivers treat a price table as stale after one hour (compose
/// `MAX_PRICE_AGE`) or once its block validity runs out. An unchanged table is
/// therefore re-sent after half of each limit, so a quiet peer never ages out.
pub(crate) const PRICE_REANNOUNCE_AFTER: std::time::Duration = std::time::Duration::from_secs(1800);

/// The price table the refresh task last delivered to at least one peer.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SentPriceTable {
    pub(crate) at: std::time::Instant,
    pub(crate) block_height: u64,
    /// Block validity of the table that was sent, not of the current one.
    pub(crate) valid_blocks: u32,
}

/// The new "last sent" record after a send round, or `None` when no peer
/// received the table (the caller then keeps its previous record).
pub(crate) fn record_price_send(delivered: usize, block_height: u64, valid_blocks: u32) -> Option<SentPriceTable> {
    (delivered > 0).then(|| SentPriceTable { at: std::time::Instant::now(), block_height, valid_blocks })
}

/// Whether the price refresh tick should (re-)announce the table now.
pub(crate) fn reannounce_due(changed: bool, last_sent: Option<SentPriceTable>, block_height: u64) -> bool {
    let Some(sent) = last_sent else { return true };
    if changed || sent.at.elapsed() >= PRICE_REANNOUNCE_AFTER {
        return true;
    }
    sent.valid_blocks > 0
        && block_height >= sent.block_height.saturating_add(u64::from(sent.valid_blocks / 2))
}

/// Spawns the `peer_ln_pubkeys` cleanup task — removes entries for peers
/// that are no longer connected. Without this, the map grows unbounded over
/// the node's lifetime as unique peers connect and disconnect.
///
/// `keep`: the owner's `[relay] client_contacts`. Their last proven key stays,
/// because a contact behind a relay is paid while it is not connected here.
pub(crate) async fn run_peer_ln_pubkeys_cleanup(
    peer_ln_pubkeys: Arc<
        tokio::sync::Mutex<
            std::collections::HashMap<
                konsensus_core::types::NodeId,
                konsensus_core::lightning_binding::PeerLightningKey,
            >,
        >,
    >,
    peer_ln_key_proofs: Arc<
        tokio::sync::Mutex<std::collections::HashMap<konsensus_core::types::NodeId, String>>,
    >,
    transport: Arc<NoiseTransport>,
    keep: std::collections::HashSet<konsensus_core::types::NodeId>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let cleanup_interval = std::time::Duration::from_secs(300); // every 5 minutes
    loop {
        tokio::select! {
            _ = tokio::time::sleep(cleanup_interval) => {
                let connected: std::collections::HashSet<_> =
                    transport.connected_peers().await.into_iter().collect();
                let mut map = peer_ln_pubkeys.lock().await;
                let before = map.len();
                if before > 0 {
                    map.retain(|peer_id, _| connected.contains(peer_id) || keep.contains(peer_id));
                    let removed = before - map.len();
                    if removed > 0 {
                        debug!(removed, remaining = map.len(), "cleaned up stale peer_ln_pubkeys entries");
                    }
                }
                // A proof lives only beside its key: same lock order as writers.
                peer_ln_key_proofs.lock().await.retain(|peer_id, _| map.contains_key(peer_id));
            }
            _ = shutdown_rx.changed() => {
                debug!("peer_ln_pubkeys cleanup task shutting down");
                break;
            }
        }
    }
}

/// Spawns the `invoice_requests` cleanup task — removes entries whose oneshot
/// senders have been closed (receiver dropped) or that have been pending
/// longer than the configured TTL. Prevents unbounded map growth from leaked
/// entries when the normal success/timeout cleanup paths are bypassed.
pub(crate) async fn run_invoice_requests_cleanup(
    invoice_requests: Arc<tokio::sync::Mutex<std::collections::HashMap<String, tokio::sync::oneshot::Sender<konsensus_api::state::InvoiceRequestOutcome>>>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let cleanup_interval = std::time::Duration::from_secs(60); // every 60 seconds
    loop {
        tokio::select! {
            _ = tokio::time::sleep(cleanup_interval) => {
                let mut map = invoice_requests.lock().await;
                let before = map.len();
                if before > 0 {
                    // Remove entries where the oneshot sender is closed (receiver dropped).
                    map.retain(|_, sender| !sender.is_closed());
                    let removed = before - map.len();
                    if removed > 0 {
                        debug!(removed, remaining = map.len(), "cleaned up stale invoice_requests entries");
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                debug!("invoice_requests cleanup task shutting down");
                break;
            }
        }
    }
}


/// Write one snapshot row per supported currency for the given UTC date.
///
/// Returns "(ok, failed)" counts for observability.
async fn take_fiat_snapshot(
    storage: &dyn konsensus_storage::Storage,
    provider: &dyn konsensus_fiat::FiatRateProvider,
    date: &str,
) -> (usize, usize) {
    let currencies = provider.supported_currencies().to_vec();
    let mut ok = 0usize;
    let mut failed = 0usize;

    for currency in &currencies {
        match provider.fetch_rate(*currency).await {
            Ok(quote) => {
                let snapshot = konsensus_storage::FiatRateSnapshot {
                    date: date.to_string(),
                    currency: currency.to_string(),
                    rate: quote.rate,
                    source: quote.source.to_string(),
                    created_at: String::new(), // filled by DB default
                };
                match storage.store_fiat_rate_snapshot(&snapshot).await {
                    Ok(()) => ok += 1,
                    Err(e) => {
                        warn!(
                            date,
                            currency = %currency,
                            error = %e,
                            "failed to persist fiat rate snapshot"
                        );
                        failed += 1;
                    }
                }
            }
            Err(e) => {
                warn!(
                    date,
                    currency = %currency,
                    error = %e,
                    "failed to fetch fiat rate for snapshot"
                );
                failed += 1;
            }
        }
    }

    (ok, failed)
}

/// Spawns the daily fiat rate snapshot task.
///
/// At 00:00 UTC each day, fetches the current BTC/fiat rate for every currency
/// the configured provider supports and writes one row per currency to the
/// "fiat_rate_snapshots" table.  The snapshots are consumed by the tax-export
/// handler to denominate Lightning payments in local currency on the transaction
/// date.
///
/// The task first sleeps until the next midnight UTC so it aligns to a calendar
/// day boundary regardless of when the node starts.  Upsert semantics in the DB
/// make restarts within the same day safe.
pub(crate) async fn run_fiat_rate_snapshot(
    storage: Arc<dyn konsensus_storage::Storage>,
    provider: Arc<dyn konsensus_fiat::FiatRateProvider>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    use chrono::Timelike;

    // Seconds remaining in the current UTC day.
    fn secs_until_midnight() -> u64 {
        let now = chrono::Utc::now();
        let elapsed = u64::from(now.hour()) * 3600
            + u64::from(now.minute()) * 60
            + u64::from(now.second());
        86_400u64.saturating_sub(elapsed)
    }

    let delay = secs_until_midnight();
    info!(
        secs_until_midnight = delay,
        provider = provider.name(),
        "fiat rate snapshot task started; first snapshot fires in {delay}s"
    );

    // Wait for the first midnight.
    tokio::select! {
        _ = tokio::time::sleep(std::time::Duration::from_secs(delay)) => {}
        _ = shutdown_rx.changed() => {
            debug!("fiat rate snapshot task shutting down before first snapshot");
            return;
        }
    }

    // 24-hour loop.
    loop {
        let date = chrono::Utc::now().format("%Y-%m-%d").to_string();
        let (ok, failed) = take_fiat_snapshot(
            storage.as_ref(),
            provider.as_ref(),
            &date,
        )
        .await;

        info!(
            date = %date,
            currencies_ok = ok,
            currencies_failed = failed,
            "daily fiat rate snapshot complete"
        );

        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(86_400)) => {}
            _ = shutdown_rx.changed() => {
                debug!("fiat rate snapshot task shutting down");
                break;
            }
        }
    }
}
#[cfg(test)]
#[path = "tests/housekeeping.rs"]
mod tests;
