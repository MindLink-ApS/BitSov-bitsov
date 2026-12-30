//! Session and control event handler — orchestrates E2EE session establishment,
//! delivery confirmations, pricing exchange, invoice requests, and peer discovery.
//!
//! Flow (after federation handshake succeeds):
//! 1. PeerConnected → send our PrekeyOffer to peer
//! 2. Receive PrekeyOffer → if our NodeId < peer NodeId: initiate X3DH, send SessionInit;
//!    if our NodeId > peer NodeId: ignore (wait for SessionInit)
//! 3. Receive SessionInit → accept session, send SessionAck
//! 4. Receive SessionAck → send RatchetInit to finalize bidirectional E2EE
//!
//! The NodeId tiebreaker deterministically resolves the race where both sides
//! receive PrekeyOffer simultaneously. Lower NodeId always initiates.

use std::sync::Arc;

use ed25519_dalek::Verifier;
use tokio::sync::{broadcast, mpsc, watch};
use tracing::{debug, error, info, warn};

use konsensus_core::admission_quote;
use konsensus_core::identity::NodeIdentity;
use konsensus_core::lightning_binding::{self, PeerLightningKey};
use konsensus_lightning::key_proof;
use konsensus_core::kind::KindCategory;
use konsensus_core::payloads::call as calls;
use konsensus_core::traits::chain::ChainProvider;
use konsensus_core::traits::lightning::{LightningError, LightningProvider};
use konsensus_core::traits::pricing::PricingEngine;
use konsensus_core::traits::transport::MessageTransport;
use konsensus_core::types::NodeId;
use konsensus_crypto::SessionManager;
use konsensus_message::peer::PeerRegistry;
use konsensus_message::wire::InvoicePayeeBinding;
use konsensus_message::{ControlEvent, Frame, NoiseTransport};
use konsensus_pricing::PeerPriceCache;

use konsensus_api::audit::AuditLog;
use konsensus_api::membrane::{Membrane, PrePaymentReason};
use konsensus_api::state::WsDeliveryStatus;
use konsensus_api::state::{InvoiceRequestOutcome, InvoiceResponseError};
use konsensus_api::InvoiceResponseData;

use crate::onboarding::auto_channel::AutoChannelEvent;
use crate::onboarding::funding_poll;

/// All dependencies needed by the session/control event handler task.
pub(crate) struct SessionHandlerDeps {
    pub content_server: Option<Arc<crate::content_server::ContentServer>>,
    pub front_door: konsensus_api::handlers::front_door::FrontDoorStore,
    pub privacy: crate::config::PrivacyConfig,
    pub peer_exchange_floor: u64,
    pub transport: Arc<NoiseTransport>,
    pub session_manager: Arc<SessionManager>,
    pub storage: Arc<dyn konsensus_storage::Storage>,
    pub our_node_id: NodeId,
    pub identity: Arc<NodeIdentity>,
    pub audit_log: Arc<AuditLog>,
    pub min_admission_cost_msat: u64,
    /// `[calls] call_hangup_invoice_v1`: issue call-bound hangup invoices.
    pub call_hangup_invoice: bool,
    pub pricing: Arc<dyn konsensus_core::traits::pricing::PricingEngine>,
    pub chain: Arc<dyn ChainProvider>,
    pub peer_prices: Arc<PeerPriceCache>,
    pub peer_registry: Arc<tokio::sync::RwLock<PeerRegistry>>,
    pub routing: Arc<konsensus_routing::RoutingTable>,
    pub gossip_validator: Arc<konsensus_gossip::GossipValidator>,
    pub send_timestamps: Arc<
        tokio::sync::Mutex<
            std::collections::HashMap<konsensus_core::types::MessageId, std::time::Instant>,
        >,
    >,
    pub lightning: Arc<dyn LightningProvider>,
    pub lightning_addr: Option<String>,
    /// True only for Mock/SharedMock Lightning. Gates the connect-time
    /// profile envelope, which carries a mock payment proof.
    pub mock_lightning: bool,
    pub invoice_requests: Arc<
        tokio::sync::Mutex<
            std::collections::HashMap<String, tokio::sync::oneshot::Sender<InvoiceRequestOutcome>>,
        >,
    >,
    pub peer_ln_pubkeys:
        Arc<tokio::sync::Mutex<std::collections::HashMap<NodeId, PeerLightningKey>>>,
    /// Proven Lightning keys by peer (`AppState::peer_ln_key_proofs`).
    pub peer_ln_key_proofs: Arc<tokio::sync::Mutex<std::collections::HashMap<NodeId, String>>>,
    pub ws_broadcast: broadcast::Sender<Arc<konsensus_api::state::WsMessage>>,
    pub ws_delivery_tx: broadcast::Sender<Arc<WsDeliveryStatus>>,
    pub pending_tx: tokio::sync::mpsc::Sender<NodeId>,
    pub starter_newcomer_tx: Option<mpsc::Sender<(NodeId, Frame)>>,
    pub starter_hub_tx: Option<crate::onboarding::starter_hub::StarterDoor>,
    pub auto_channel_tx: mpsc::Sender<AutoChannelEvent>,
    pub shutdown_rx: watch::Receiver<bool>,
}

/// Per-peer session negotiation cooldown to prevent DoS via rapid
/// PrekeyOffer/SessionInit flooding. A whitelisted peer could otherwise
/// force expensive X3DH computations + storage churn with no rate limit.
pub(crate) const SESSION_NEGOTIATION_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(10);

#[path = "route_hop_share.rs"]
mod route_hop_share;

/// Periodic self-heal cadence for connected peers that have Noise transport
/// but no bidirectional E2EE sending chain yet.
const SESSION_SELF_HEAL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);

/// An offer that counts towards replacing a healthy session expires after this,
/// so stale frames far apart never add up. Long enough for a jittered tick to miss
/// the spacing once and the next one to qualify.
const OFFER_WITNESS_WINDOW: std::time::Duration = std::time::Duration::from_secs(3 * SESSION_SELF_HEAL_INTERVAL.as_secs());

/// Maximum entries in cooldown maps before forced eviction. A burst of distinct
/// peer identities must not grow these maps without a bound.
const MAX_COOLDOWN_ENTRIES: usize = 10_000;

/// While set, the higher id does not answer prekey offers: a test's barrier, so a
/// lost session cannot recover before the test has seen what it is checking.
#[cfg(test)]
pub(crate) static HOLD_PREKEY_ANSWERS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
pub(crate) static HOLD_RECOVERY_RATCHET_INIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Test hook: hold the periodic session loops after they listed `peer`'s
/// connection and before they write to it, so a test can replace the
/// connection in between. Scoped to one peer so parallel tests are untouched.
#[cfg(test)]
pub(crate) static HOLD_LISTED_SESSION_SEND: std::sync::Mutex<Option<(NodeId, bool)>> = std::sync::Mutex::new(None);

#[cfg(test)]
async fn hold_listed_session_send(peer: &NodeId) {
    loop {
        {
            let mut held = HOLD_LISTED_SESSION_SEND.lock().unwrap_or_else(|e| e.into_inner());
            match held.as_mut() {
                Some((p, reached)) if p == peer => *reached = true,
                _ => return,
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// Per-peer PeerExchange cooldown — prevents a peer from spamming
/// PeerExchange requests/responses to trigger expensive registry writes.
const PEER_EXCHANGE_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(60);

/// Maximum number of peer exchange entries we process from a single response.
const MAX_PEER_EXCHANGE_ENTRIES: usize = 50;

/// M1b bootstrap carve-out — the reserved purpose string that an UNPRIVILEGED
/// (PriceOpen stranger) peer must use to obtain the single admission invoice that
/// lets the promote-on-paid pay-loop start. Any other purpose from an
/// unprivileged peer is dropped (P2: no free invoice on our wallet). The amount is
/// NOT taken from the requester — it is re-derived from our [`PricingEngine`] at
/// [`ADMISSION_INVOICE_KIND`], so a stranger cannot mint a zero-value invoice.
const ADMISSION_INVOICE_PURPOSE: &str = "konsensus:admission";

/// The message kind whose price is the admission floor. A stranger's first paid
/// message is a chat (`KIND_CHAT`), so the admission invoice is priced at the
/// chat floor — the minimum energy required to be admitted and promoted.
const ADMISSION_INVOICE_KIND: u16 = konsensus_core::kind::KIND_CHAT;

/// Revalidate the durable basis and carry its remaining lifetime onto the
/// captured connection. Lookup failures and elapsed deadlines grant nothing.
pub(crate) async fn allow_paid_session_repair(
    storage: &dyn konsensus_storage::Storage,
    own: &NodeId,
    peer: &NodeId,
    transport: &NoiseTransport,
    since: std::time::Instant,
) -> bool {
    let Ok(Some(until)) = paid_session_repair_deadline(storage, own, peer).await else { return false; };
    transport.allow_session_repair(peer, since, until).await
}

async fn paid_session_repair_deadline(
    storage: &dyn konsensus_storage::Storage,
    own: &NodeId,
    peer: &NodeId,
) -> Result<Option<std::time::Instant>, konsensus_storage::StorageError> {
    let Some(expires) = storage.session_repair_expires_at(own, peer).await? else { return Ok(None); };
    let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else { return Ok(None); };
    let remaining = i128::from(expires) - now.as_millis() as i128;
    if remaining <= 0 { return Ok(None); }
    let ttl = remaining.min(i128::from(konsensus_storage::ENVELOPE_DEFERRAL_TTL_MS)) as u64;
    Ok(Some(std::time::Instant::now() + std::time::Duration::from_millis(ttl)))
}

/// One owned worker handles reconnect repair. Notifications coalesce instead of
/// allocating a task or queue entry for each unpaid connection. Only eight
/// pipelines run at once, and storage, session locks and socket writes never
/// run on the control dispatcher. Failed lookups retry on the maintenance tick.
async fn restore_paid_session_repairs(
    storage: Arc<dyn konsensus_storage::Storage>,
    own: NodeId,
    sessions: Arc<SessionManager>,
    transport: Arc<NoiseTransport>,
    wake: Arc<tokio::sync::Notify>,
) {
    use futures::{stream, StreamExt};
    const CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
    let mut checked = std::collections::HashMap::new();
    let mut retry = tokio::time::interval(SESSION_SELF_HEAL_INTERVAL);
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! { _ = wake.notified() => {}, _ = retry.tick() => {} }
        let peers = transport.connected_peers().await;
        let live: std::collections::HashSet<_> = peers.iter().copied().collect();
        // Retain at most one generation for each currently connected peer.
        checked.retain(|peer, _| live.contains(peer));
        let checks = stream::iter(peers).map(|peer| {
            let (storage, sessions, transport, checked) = (&storage, &sessions, &transport, &checked);
            async move {
                let since = transport.connected_since(&peer).await?;
                if checked.get(&peer) == Some(&since) { return None; }
                let until = tokio::time::timeout(CHECK_TIMEOUT,
                    paid_session_repair_deadline(storage.as_ref(), &own, &peer)).await.ok()?.ok()?;
                if let Some(until) = until {
                    let _ = tokio::time::timeout(CHECK_TIMEOUT, async {
                        if transport.allow_session_repair(&peer, since, until).await {
                            let _ = send_repair_prekey_offer(sessions, transport, &peer, since).await;
                        }
                    }).await;
                }
                // A completed lookup, including no obligation, is checked once
                // per generation. A timed-out offer must not refresh standing.
                Some((peer, since))
            }
        }).buffer_unordered(8);
        let results: Vec<_> = checks.filter_map(|result| async move { result }).collect().await;
        checked.extend(results);
    }
}

/// Price frames from a peer we already hold an E2EE session with count as
/// from a paid contact, even on a fresh, unpaid connection. Such a session is
/// only ever built after a paid admission (session frames before payment are
/// refused below), and the Noise handshake authenticates the peer's node id.
/// Without this, a contact that has not listed us could not learn our price
/// after a reconnect, and its paid sends would be refused as
/// `peer_price_unknown`. Answering reveals only our own tariff, to a node
/// that already paid first contact. Every other frame keeps its gate.
async fn admit_session_peer_prices(event: ControlEvent, sessions: &SessionManager) -> ControlEvent {
    use ControlEvent::*;
    let peer = match &event {
        PriceQueryReceived { peer_id, privileged: false, .. }
        | PriceResponseReceived { peer_id, privileged: false, .. }
        | PriceTableReceived { peer_id, privileged: false, .. } => *peer_id,
        _ => return event,
    };
    if !sessions.has_session(&peer).await {
        return event;
    }
    match event {
        PriceQueryReceived { peer_id, kind, .. } => PriceQueryReceived { peer_id, kind, privileged: true },
        PriceResponseReceived { peer_id, kind, price_msat, block_height, .. } => {
            PriceResponseReceived { peer_id, kind, price_msat, block_height, privileged: true }
        }
        PriceTableReceived { peer_id, prices, block_height, valid_blocks, trust_discount, .. } => {
            PriceTableReceived { peer_id, prices, block_height, valid_blocks, trust_discount, privileged: true }
        }
        other => other,
    }
}

/// Refuse state-changing control frames before dispatch. This consumes no
/// identity or payload into telemetry: only a fixed reason counter is updated.
fn refuse_unpaid_control(event: &ControlEvent, membrane: &Membrane) -> bool {
    use ControlEvent::*;
    let (privileged, reason) = match event {
        PrekeyOffer { privileged, .. }
        | SessionInit { privileged, .. }
        | SessionAck { privileged, .. }
        | RatchetInit { privileged, .. } => (privileged, PrePaymentReason::SessionBeforePayment),
        // These carry no admission authority: the handler requires a durable
        // outbox match; only a bought reply may change routing weights.
        MessageAcked { .. } | MessageRejected { .. } => return false,
        PriceTableReceived { privileged, .. }
        | PriceQueryReceived { privileged, .. }
        | PriceResponseReceived { privileged, .. } => {
            (privileged, PrePaymentReason::PriceBeforePayment)
        }
        PeerExchangeReceived { privileged, .. } => {
            (privileged, PrePaymentReason::PeerExchangeBeforePayment)
        }
        StarterRequestReceived { privileged, .. } | StarterStatusReceived { privileged, .. } => {
            (privileged, PrePaymentReason::StarterBeforeInvite)
        }
        LightningInfoReceived { privileged, .. } => {
            (privileged, PrePaymentReason::LightningInfoBeforePayment)
        }
        GossipReceived { privileged, .. } => (privileged, PrePaymentReason::GossipBeforePayment),
        // Connecting is not a refused frame. Invoice requests and responses
        // have binding/bootstrap exceptions and are counted at their decision.
        _ => return false,
    };
    if *privileged {
        return false;
    }
    membrane.pre_payment_refused(reason);
    true
}

struct DeliveryControl {
    peer: NodeId,
    id: konsensus_core::MessageId,
    rejection: Option<String>,
    privileged: bool,
    paid_until_ms: Option<u64>,
    generation: Option<std::time::Instant>,
    queued_at: std::time::Instant,
}

/// Runs the session/control event handler loop.
pub(crate) async fn run(deps: SessionHandlerDeps) {
    run_inner(deps, route_hop_share::RESHARE_INTERVAL).await;
}

/// [`run`] for real-LDK regtests; `Some` replaces the route-hop re-share
/// interval.
#[cfg(all(test, feature = "regtest-e2e"))]
pub(crate) async fn run_with_route_hop_reshare(
    deps: SessionHandlerDeps,
    reshare: Option<std::time::Duration>,
) {
    run_inner(deps, reshare.unwrap_or(route_hop_share::RESHARE_INTERVAL)).await;
}

async fn run_inner(deps: SessionHandlerDeps, route_hop_reshare: std::time::Duration) {
    let SessionHandlerDeps {
        content_server,
        front_door,
        privacy,
        peer_exchange_floor,
        transport,
        session_manager,
        storage,
        our_node_id,
        identity,
        audit_log,
        pricing,
        min_admission_cost_msat,
        call_hangup_invoice,
        chain,
        peer_prices,
        peer_registry,
        routing,
        gossip_validator,
        send_timestamps,
        lightning,
        lightning_addr,
        mock_lightning,
        invoice_requests,
        peer_ln_pubkeys,
        peer_ln_key_proofs,
        ws_broadcast,
        ws_delivery_tx,
        pending_tx,
        auto_channel_tx,
        starter_hub_tx,
        starter_newcomer_tx,
        mut shutdown_rx,
    } = deps;

    transport.set_reconnect_sessions(&session_manager);

    let repair_wake = Arc::new(tokio::sync::Notify::new());
    // Dropping the JoinSet on shutdown cancels even a blocked storage/lock wait.
    let mut control_workers = tokio::task::JoinSet::new();
    control_workers.spawn(restore_paid_session_repairs(
        storage.clone(), our_node_id, session_manager.clone(), transport.clone(), repair_wake.clone(),
    ));
    // Unmatched confirmations are unpaid input too. Keep their durable match,
    // session locks and recovery writes off the dispatcher. One FIFO worker
    // preserves confirmation order; overflow leaves the durable delivery
    // pending for its ordinary same-proof retry, just like a lost wire reply.
    let (delivery_tx, mut delivery_rx) = mpsc::channel::<DeliveryControl>(128);
    {
        let (storage, transport, session_manager, identity) =
            (storage.clone(), transport.clone(), session_manager.clone(), identity.clone());
        let (send_timestamps, routing, ws_delivery_tx, audit_log) =
            (send_timestamps.clone(), routing.clone(), ws_delivery_tx.clone(), audit_log.clone());
        control_workers.spawn(async move {
            let mut budget = DeliveryConfirmationBudget::default();
            while let Some(delivery) = delivery_rx.recv().await {
                let cipher = konsensus_crypto::PlaintextCacheCipher::with_policy(identity.aes_key(), session_manager.record_policy());
                let recover = handle_delivery_confirmation(&delivery.peer, &delivery.id,
                    delivery.rejection.as_deref(), delivery.privileged, identity.node_id(),
                    &storage, &send_timestamps, &routing, &ws_delivery_tx, &audit_log, &mut budget,
                    delivery.paid_until_ms.map(|until| (until, &cipher))).await;
                if recover {
                    if !session_manager.mark_needs_renegotiation_before(&delivery.peer, delivery.queued_at).await {
                        continue;
                    }
                    let repair_generation = if let Some(since) = delivery.generation {
                        // A matched live rejection also covers cached deliveries
                        // without an outbox journal. Reconnects require storage.
                        let until = std::time::Instant::now() + std::time::Duration::from_millis(konsensus_storage::ENVELOPE_DEFERRAL_TTL_MS as u64);
                        transport.allow_session_repair(&delivery.peer, since, until).await.then_some(since)
                    } else { None };
                    if let Some(since) = repair_generation {
                        let _ = tokio::time::timeout(std::time::Duration::from_secs(5),
                            send_repair_prekey_offer(&session_manager, &transport, &delivery.peer, since)).await;
                    }
                }
            }
        });
    }

    let mut last_negotiation: std::collections::HashMap<NodeId, tokio::time::Instant> =
        std::collections::HashMap::new();
    let mut offer_witness = OfferWitness::default();
    let mut connections_checked = ConnectionsChecked::new();
    let mut last_peer_exchange: std::collections::HashMap<NodeId, tokio::time::Instant> =
        std::collections::HashMap::new();
    let mut last_admission_refusal = crate::invoice_refusals::RefusalLimits::default();
    let mut porch_refusals = crate::invoice_refusals::RefusalLimits::default();
    let mut porch_quotes = std::collections::HashMap::<NodeId, (tokio::time::Instant, u32)>::new();
    let mut exchange_quotes = std::collections::HashMap::<NodeId, tokio::time::Instant>::new();
    let exchange_nonces = konsensus_storage::StorageNonceAdapter::new(storage.clone());
    let mut admission_quotes = crate::admission_quotes::AdmissionQuotes::default();
    let mut peer_invoices = crate::peer_invoices::PeerInvoiceBook::default();
    let mut invoice_maintenance = tokio::task::JoinSet::new();
    let readiness_height = ReadinessHeightCache::new(chain.clone());
    let price_ceiling = ConfiguredPriceCeilingCache::new();
    // PSI-SPEED: bounds our prekey replies to a paid payee's offer, and our
    // answers to a peer recovering a lost session. Separate from the other two
    // eager limiters on purpose; see `eager_offers` in the compose handler.
    let mut eager_offers = konsensus_message::EagerOfferLimiter::new();

    // Periodic cleanup interval for the cooldown maps to prevent unbounded growth.
    let mut cooldown_cleanup_interval = tokio::time::interval(std::time::Duration::from_secs(300));
    cooldown_cleanup_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Periodic E2EE self-heal. Transport supervision can reconnect peers after
    // restart/flap without a fresh application message; this loop makes the
    // session membrane repair itself without operator intervention.
    let hops_sent_elsewhere = route_hop_share::SentElsewhere::default();
    let _route_hop_watch = route_hop_share::spawn(
        identity.clone(),
        transport.clone(),
        lightning.clone(),
        lightning_addr.clone(),
        route_hop_reshare,
        hops_sent_elsewhere.clone(),
        shutdown_rx.clone(),
    );
    let mut lightning_was_ready = lightning.money_ready().await;
    let mut session_self_heal_interval = tokio::time::interval(SESSION_SELF_HEAL_INTERVAL);
    session_self_heal_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut session_maintenance = tokio::task::JoinSet::new();
    let mut invoice_cleanup_interval =
        tokio::time::interval(crate::peer_invoices::CLEANUP_INTERVAL);
    invoice_cleanup_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            event = transport.recv_control() => {
                let Some(event) = event else {
                    info!("control channel closed, session handler exiting");
                    break;
                };

                let event = admit_session_peer_prices(event, &session_manager).await;
                // Unprivileged frames refused here never reach the per-arm
                // `!privileged` guards below; those stay as defense in depth.
                // The one exception: a starter request, when this hub's operator serves
                // boxes without an invite. The hub worker holds their limits.
                let uninvited_starter = matches!(&event, ControlEvent::StarterRequestReceived { privileged: false, .. })
                    && starter_hub_tx.as_ref().is_some_and(|door| door.uninvited);
                if !uninvited_starter && refuse_unpaid_control(&event, audit_log.membrane()) {
                    if let ControlEvent::StarterRequestReceived { peer_id, .. } = &event {
                        let _ = transport.disconnect(peer_id).await;
                    }
                    continue;
                }

                match event {
                    // M1b: PeerConnected for an UNPRIVILEGED (PriceOpen stranger)
                    // connection must NOT make us volunteer X3DH / price table /
                    // Lightning info / durable onboarding. We accept the connection
                    // (ciphertext is up, P4) but stay silent until the peer pays and
                    // is promoted. In Whitelist mode `privileged` is always true, so
                    // this is byte-identical to pre-M1b.
                    ControlEvent::PeerConnected { peer_id, privileged } => {
                        if !privileged {
                            repair_wake.notify_one();
                            debug!(peer = %peer_id, "PriceOpen: unprivileged peer connected — withholding prekey/onboarding until payment");
                            continue;
                        }
                        tokio::spawn(record_first_handshake(
                            storage.clone(), peer_registry.clone(), peer_id,
                        ));
                        handle_peer_connected(
                            &peer_id, &identity, &session_manager, &transport, &pricing,
                            &chain, &pending_tx, &lightning, &routing,
                            &lightning_addr,
                            &storage,
                            &ws_delivery_tx,
                            our_node_id,
                            mock_lightning,
                            min_admission_cost_msat,
                            &hops_sent_elsewhere,
                        ).await;
                    }

                    ControlEvent::PrekeyOffer { peer_id, bundle, privileged, connection, received_at } => {
                        if !privileged {
                            continue;
                        }
                        reply_prekey_offer_to_paid_payee(
                            &peer_id, our_node_id, &session_manager, &transport, &mut eager_offers,
                        ).await;
                        answer_prekey_offer_for_recovery(
                            &peer_id, our_node_id, &session_manager, &transport, &mut eager_offers, &last_negotiation,
                        ).await;
                        handle_prekey_offer(
                            &peer_id, bundle, our_node_id, &session_manager, &storage,
                            &transport, &audit_log, &mut last_negotiation, &mut offer_witness, &connection, received_at,
                        ).await;
                    }

                    ControlEvent::SessionInit { peer_id, init_data, privileged, connection } => {
                        if !privileged {
                            continue;
                        }
                        handle_session_init(
                            &peer_id, init_data, &session_manager, &storage,
                            &transport, &audit_log, &mut last_negotiation, &connection,
                        ).await;
                    }

                    ControlEvent::SessionAck { peer_id, privileged, .. } => {
                        if !privileged {
                            continue;
                        }
                        handle_session_ack(
                            &peer_id, &session_manager, &transport, &audit_log,
                        ).await;
                    }

                    ControlEvent::RatchetInit { peer_id, payload, privileged, .. } => {
                        if !privileged {
                            continue;
                        }
                        handle_ratchet_init(
                            &peer_id, &payload, &session_manager, &storage, &transport,
                        ).await;
                    }

                    ControlEvent::MessageAcked { peer_id, message_id, privileged, paid_until_ms, .. } => {
                        let _ = delivery_tx.try_send(DeliveryControl { peer: peer_id, id: message_id,
                            rejection: None, privileged, paid_until_ms, generation: None, queued_at: std::time::Instant::now() });
                    }
                    ControlEvent::MessageRejected { peer_id, message_id, reason, privileged } => {
                        let generation = transport.connected_since(&peer_id).await;
                        let _ = delivery_tx.try_send(DeliveryControl { peer: peer_id, id: message_id,
                            rejection: Some(reason), privileged, paid_until_ms: None, generation, queued_at: std::time::Instant::now() });
                    }

                    ControlEvent::PriceTableReceived { peer_id, prices, block_height, valid_blocks, trust_discount, privileged } => {
                        handle_price_table_received(
                            peer_id, prices, block_height, valid_blocks, trust_discount, privileged,
                            &peer_prices,
                        ).await;
                    }

                    ControlEvent::PorchQuote { peer_id, frame, privileged, source_ip } => {
                        match *frame {
                            Frame::PorchQuoteRequest { request_id, path } => {
                                use konsensus_core::payloads::content::{is_porch_path, PageStatus, PORCH_CARD_PATH, SURF_BUNDLE_PATH};
                                if request_id.len() > 64 || !is_porch_path(&path) { continue; }
                                if !privileged {
                                    if porch_refusals.permit(source_ip, tokio::time::Instant::now()) {
                                        let refusal = Frame::PorchQuoteResponse {
                                            request_id, path, status: PageStatus::Forbidden,
                                            amount_msat: None, admission_required: true,
                                        };
                                        let _ = transport.enqueue_control_frame(&peer_id, &refusal).await;
                                    }
                                    continue;
                                }
                                // Bound work and memory, including for admitted peers.
                                let now = tokio::time::Instant::now();
                                porch_quotes.retain(|_, (start, _)| now.duration_since(*start).as_secs() < 1);
                                if !porch_quotes.contains_key(&peer_id) && porch_quotes.len() >= 256 { continue; }
                                let entry = porch_quotes.entry(peer_id).or_insert((now, 0));
                                if entry.1 >= 16 { continue; }
                                entry.1 += 1;
                                let mut status = if path == PORCH_CARD_PATH {
                                    if front_door.card.lock().await.is_some() { PageStatus::Ok } else { PageStatus::NotFound }
                                } else if path == SURF_BUNDLE_PATH {
                                    // Mesh surf v0: contacts only (the owner's peer list).
                                    let is_contact = peer_registry.read().await.contains(&peer_id);
                                    content_server.as_ref().map_or(PageStatus::NotFound, |cs| cs.surf_status(is_contact))
                                } else {
                                    content_server.as_ref().map_or(PageStatus::NotFound, |cs| cs.page_status(&path))
                                };
                                let amount_msat = if status == PageStatus::Ok {
                                    let kind = konsensus_core::kind::KIND_PAGE_REQUEST;
                                    match pricing.get_price_msat(kind).await {
                                        Ok(base) => {
                                            let price = konsensus_core::gate::price_with_floor_msat(base, min_admission_cost_msat);
                                            // Persist the offered price before replying so a price change
                                            // during payment cannot invalidate the paid request.
                                            // V1 cannot supersede this on a tariff raise without
                                            // also invalidating already-settled reads: offers lack
                                            // tariff revisions and request/payment bindings.
                                            // Custom clients can pay the old offer until expiry;
                                            // see BROWSE.md's tariff-raise limitation.
                                            let unix = crate::peer_exchange::now();
                                            if storage.record_delivery_prices(&peer_id, &[(format!("kind:{kind}"), price)], &[], unix, unix.saturating_add(300)).await.is_ok() {
                                                Some(price)
                                            } else { status = PageStatus::InternalError; None }
                                        }
                                        Err(_) => { status = PageStatus::InternalError; None }
                                    }
                                } else { None };
                                let response = Frame::PorchQuoteResponse { request_id, path, status, amount_msat, admission_required: false };
                                let _ = transport.enqueue_control_frame(&peer_id, &response).await;
                            }
                            Frame::PorchQuoteResponse { request_id, path, status, amount_msat, admission_required } => {
                                konsensus_api::handlers::browse::receive_quote(our_node_id, peer_id, request_id, path, status, amount_msat, admission_required);
                            }
                            _ => {}
                        }
                    }

                    ControlEvent::PriceQueryReceived { peer_id, kind, privileged } => {
                        if !privileged {
                            continue;
                        }
                        handle_price_query(&peer_id, kind, &pricing, &chain, &transport, storage.as_ref(), min_admission_cost_msat).await;
                    }

                    ControlEvent::PriceResponseReceived { peer_id, kind, price_msat, block_height, privileged } => {
                        handle_price_response_received(
                            peer_id, kind, price_msat, block_height, privileged, &peer_prices,
                        ).await;
                    }

                    ControlEvent::InvoiceRequested { source_ip, peer_id, request_id, amount_msat, purpose, privileged } => {
                        if purpose.starts_with(konsensus_core::payloads::call::CALL_HANGUP_INVOICE_PREFIX) {
                            handle_call_hangup_invoice_requested(
                                &peer_id,
                                &request_id,
                                amount_msat,
                                &purpose,
                                privileged,
                                call_hangup_invoice,
                                storage.as_ref(),
                                pricing.as_ref(),
                                &session_manager,
                                lightning.as_ref(),
                                min_admission_cost_msat,
                                &transport,
                                source_ip,
                                &mut last_admission_refusal,
                                &mut peer_invoices,
                                &identity,
                            )
                            .await;
                            continue;
                        }
                        if purpose.starts_with(konsensus_core::payloads::call::CALL_BLOCK_INVOICE_PREFIX) {
                            handle_call_block_invoice_requested(
                                &peer_id,
                                &request_id,
                                amount_msat,
                                &purpose,
                                privileged,
                                storage.as_ref(),
                                pricing.as_ref(),
                                &session_manager,
                                lightning.as_ref(),
                                min_admission_cost_msat,
                                &transport,
                                source_ip,
                                &mut last_admission_refusal,
                                &mut peer_invoices,
                                &identity,
                            )
                            .await;
                            continue;
                        }
                        handle_invoice_requested_gated(
                            &peer_id, &request_id, amount_msat, &purpose, privileged,
                            &pricing, &readiness_height, &price_ceiling, &lightning, &transport, &our_node_id, source_ip, &mut admission_quotes,
                            audit_log.membrane(), &mut last_admission_refusal, min_admission_cost_msat,
                            &mut peer_invoices,
                            &session_manager,
                            &identity,
                        ).await;
                    }

                    ControlEvent::InvoiceResponseReceived { peer_id, request_id, bolt11, payment_hash, payee_binding } => {
                        handle_invoice_response(
                            &peer_id, &request_id, bolt11, payment_hash, payee_binding, &invoice_requests,
                        ).await;
                    }

                    ControlEvent::InvoiceErrorReceived { peer_id, request_id, reason, privileged } => {
                        if handle_invoice_error_received(
                            &peer_id, &request_id, &reason, privileged, &invoice_requests,
                        ).await {
                            audit_log.membrane().pre_payment_refused(PrePaymentReason::InvoiceErrorBeforePayment);
                        }
                    }

                    ControlEvent::PeerExchangeRequested { peer_id, .. } => {
                        audit_log.membrane().pre_payment_refused(PrePaymentReason::PeerExchangeBeforePayment);
                        handle_peer_exchange_request(&peer_id, &transport).await;
                    }
                    ControlEvent::PeerExchangeAct { peer_id, frame } => {
                        let response = match *frame {
                            Frame::PeerExchangeQuoteRequest => {
                                let now = tokio::time::Instant::now();
                                exchange_quotes.retain(|_, issued| now.duration_since(*issued) < PEER_EXCHANGE_COOLDOWN);
                                if exchange_quotes.contains_key(&peer_id) || exchange_quotes.len() >= 256 {
                                    Frame::PeerExchangeRefused { reason: "quote_rate_limited".into() }
                                } else {
                                    exchange_quotes.insert(peer_id, now);
                                    match crate::peer_exchange::issue_quote(&privacy, &peer_registry,
                                        peer_id, &identity, pricing.as_ref(), peer_exchange_floor, lightning.as_ref()).await {
                                        Ok(quote) => Frame::PeerExchangeQuote { quote: Box::new(quote) },
                                        Err(reason) => Frame::PeerExchangeRefused { reason },
                                    }
                                }
                            }
                            Frame::PeerExchangePaidRequest { quote, envelope } => {
                                match crate::peer_exchange::redeem(&quote, &envelope, &peer_id,
                                    &identity, &exchange_nonces, lightning.as_ref()).await {
                                    Ok(peers) => Frame::PeerExchangeResponse { peers },
                                    Err(reason) => Frame::PeerExchangeRefused { reason },
                                }
                            }
                            // The node never auto-buys discovery. A caller requesting
                            // a quote must explicitly authorize its own payment.
                            _ => continue,
                        };
                        // The bounded writer allows these larger replies and closes
                        // this connection on a partial write/deadline, preserving
                        // Noise framing and nonce synchronization.
                        let _ = transport.enqueue_control_frame(&peer_id, &response).await;
                    }

                    ControlEvent::PeerExchangeReceived { peer_id, peers, privileged } => {
                        if !privileged {
                            continue;
                        }
                        handle_peer_exchange_received(
                            &peer_id, peers, our_node_id, &peer_registry,
                            &mut last_peer_exchange,
                        ).await;
                    }

                    ControlEvent::StarterRequestReceived {peer_id,frame,privileged} => {
                        if privileged || uninvited_starter {
                            if let Some(door) = &starter_hub_tx {
                                if let Err(reason) = door.offer(peer_id, frame, privileged) {
                                    metrics::counter!("konsensus_starter_requests_total", "result"=>"refused").increment(1);
                                    metrics::counter!("konsensus_starter_refusals_total", "reason"=>reason).increment(1);
                                    // Do not silently drop or await space behind a
                                    // potentially slow Lightning operation. A lost
                                    // reply remains safe to replay after reconnect.
                                    let _ = transport.disconnect(&peer_id).await;
                                }
                            }
                            else if let Frame::StarterRequest{request_id,..}=frame {
                                let reply=Frame::StarterStatus{request_id,state:"refused".into(),reason:Some("starter_disabled".into()),retry_after_unix:None,original_request_id:None,capacity_sats:None,push_sats:None,channel_id:None,funding_txid:None};
                                let _=transport.enqueue_control_frame(&peer_id,&reply).await;
                            }
                        }
                    }
                    ControlEvent::StarterStatusReceived { peer_id, frame, privileged } => {
                        if privileged {
                            if let Some(tx) = &starter_newcomer_tx {
                                let _ = tx.try_send((peer_id, frame));
                            }
                        }
                    }
                    ControlEvent::LightningInfoReceived { peer_id, ln_pubkey, ln_addr, identity_sig, ln_key_sig, route_hops, privileged, generation } => {
                        if !privileged {
                            continue;
                        }
                        // Only a key the peer's identity signed is acted on.
                        // An unsigned, malformed or rejected key is recorded as
                        // unsigned, replacing any earlier key, so the payer
                        // refuses it out loud; it never reaches the inviter
                        // record or the auto-channel opener.
                        let verified = handle_lightning_info_received(
                            &peer_id, &ln_pubkey, &identity_sig, &ln_key_sig, &peer_ln_pubkeys, &peer_ln_key_proofs,
                        ).await;
                        learn_announced_route_hops(
                            &peer_id, verified.as_deref(), &ln_key_sig, &route_hops, &peer_ln_pubkeys, &peer_ln_key_proofs, &lightning,
                        ).await;
                        // Only now, with the binding installed, may the key be
                        // paid directly, and only while the connection that
                        // delivered it lives. A key that did not verify clears
                        // what that connection had confirmed.
                        transport.confirm_lightning_key(&peer_id, generation, verified.as_deref()).await;
                        if let Some(ln_pubkey) = verified {
                            match funding_poll::record_inviter_lightning_info(
                                storage.as_ref(),
                                &ws_delivery_tx,
                                &peer_id,
                                &ln_pubkey,
                            ).await {
                                Ok(true) => {
                                    funding_poll::ensure_poll_task(
                                        our_node_id.to_hex(),
                                        Arc::clone(&storage),
                                        Arc::clone(&lightning),
                                        ws_delivery_tx.clone(),
                                    ).await;
                                }
                                Ok(false) => {}
                                Err(e) => warn!(peer = %peer_id, error = %e, "failed to persist onboarding inviter Lightning info"),
                            }
                            let event = AutoChannelEvent::PeerLightningInfo {
                                peer_id,
                                ln_pubkey,
                                ln_addr,
                            };
                            if let Err(e) = auto_channel_tx.send(event).await {
                                warn!(peer = %peer_id, error = %e, "failed to queue auto-channel event");
                            }
                        }
                    }

                    ControlEvent::GossipReceived { from_peer, envelope, privileged } => {
                        if !privileged {
                            continue;
                        }
                        handle_gossip_received(
                            from_peer, *envelope, &gossip_validator,
                            &transport, &audit_log, &ws_broadcast,
                        ).await;
                    }

                    ControlEvent::CallOfferReceived { peer_id, session_id, sdp } => {
                        warn!(
                            peer = %peer_id,
                            %session_id,
                            sdp_len = sdp.len(),
                            "rejected legacy unpaid call offer; use paid UKM realtime kind"
                        );
                    }

                    ControlEvent::CallAnswerReceived { peer_id, session_id, sdp } => {
                        warn!(
                            peer = %peer_id,
                            %session_id,
                            sdp_len = sdp.len(),
                            "rejected legacy unpaid call answer; use paid UKM realtime kind"
                        );
                    }

                    ControlEvent::IceCandidateReceived { peer_id, session_id, candidate } => {
                        warn!(
                            peer = %peer_id,
                            %session_id,
                            candidate_len = candidate.len(),
                            "rejected legacy unpaid ICE candidate; use paid UKM realtime kind"
                        );
                    }

                    ControlEvent::CallEndReceived { peer_id, session_id, reason } => {
                        warn!(
                            peer = %peer_id,
                            %session_id,
                            reason = %konsensus_message::wire::sanitized_peer_reason(&reason),
                            "rejected legacy unpaid call end; use paid UKM realtime kind"
                        );
                    }
                }
            }
            // Periodically prune stale entries from cooldown maps.
            _ = cooldown_cleanup_interval.tick() => {
                let now = tokio::time::Instant::now();
                let before_neg = last_negotiation.len();
                last_negotiation.retain(|_, ts| now.duration_since(*ts) < SESSION_NEGOTIATION_COOLDOWN * 6);
                let before_pex = last_peer_exchange.len();
                last_peer_exchange.retain(|_, ts| now.duration_since(*ts) < PEER_EXCHANGE_COOLDOWN * 6);
                // Defense-in-depth: if maps still exceed cap after TTL eviction,
                // force-clear to prevent unbounded growth from a burst of unique peer IDs.
                if last_negotiation.len() > MAX_COOLDOWN_ENTRIES {
                    warn!(len = last_negotiation.len(), cap = MAX_COOLDOWN_ENTRIES, "negotiation cooldown map exceeded cap, clearing");
                    last_negotiation.clear();
                }
                offer_witness.prune(std::time::Instant::now());
                if offer_witness.len() > MAX_COOLDOWN_ENTRIES {
                    warn!(len = offer_witness.len(), cap = MAX_COOLDOWN_ENTRIES, "offer witness exceeded cap, clearing");
                    offer_witness.clear();
                }
                if connections_checked.len() > MAX_COOLDOWN_ENTRIES {
                    connections_checked.clear();
                }
                if last_peer_exchange.len() > MAX_COOLDOWN_ENTRIES {
                    warn!(len = last_peer_exchange.len(), cap = MAX_COOLDOWN_ENTRIES, "peer exchange cooldown map exceeded cap, clearing");
                    last_peer_exchange.clear();
                }
                let removed_neg = before_neg - last_negotiation.len();
                let removed_pex = before_pex - last_peer_exchange.len();
                if removed_neg > 0 || removed_pex > 0 {
                    debug!(
                        removed_negotiation = removed_neg,
                        removed_peer_exchange = removed_pex,
                        "pruned stale cooldown map entries"
                    );
                }
            }
            Some(result) = invoice_maintenance.join_next(), if !invoice_maintenance.is_empty() => {
                if let Ok(result) = result { peer_invoices.apply_reconciliation(result); }
            }
            _ = invoice_cleanup_interval.tick(), if invoice_maintenance.is_empty() => {
                let now_unix = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
                invoice_maintenance.spawn(crate::peer_invoices::reconcile(
                    peer_invoices.clone(), lightning.clone(), now_unix,
                ));
            }
            Some(result) = session_maintenance.join_next(), if !session_maintenance.is_empty() => {
                match result {
                    Ok((ready, checked)) => { lightning_was_ready = ready; connections_checked = checked; }
                    Err(error) => warn!(%error, "session maintenance task failed"),
                }
            }
            _ = session_self_heal_interval.tick(), if session_maintenance.is_empty() => {
                // Even enumerating session-eligible peers can wait for an unpaid
                // connection's write lock. Maintenance owns that wait, never the
                // dispatcher, and only one pass can be outstanding.
                let (transport, session_manager, storage, lightning) =
                    (transport.clone(), session_manager.clone(), storage.clone(), lightning.clone());
                let (lightning_addr, ws_delivery_tx, negotiation) =
                    (lightning_addr.clone(), ws_delivery_tx.clone(), last_negotiation.clone());
                let mut checked = std::mem::take(&mut connections_checked);
                let mut ready = lightning_was_ready;
                let identity = identity.clone();
                let hops_sent_elsewhere = hops_sent_elsewhere.clone();
                session_maintenance.spawn(async move {
                    refresh_recovered_lightning(&mut ready, &identity, &transport, &lightning, &lightning_addr,
                        &storage, &ws_delivery_tx, our_node_id, &hops_sent_elsewhere).await;
                    heal_connected_e2ee_sessions(&session_manager, &transport).await;
                    check_connected_e2ee_sessions(&session_manager, &transport, &negotiation, &mut checked).await;
                    (ready, checked)
                });
            }
            _ = shutdown_rx.changed() => {
                info!("session handler shutting down");
                break;
            }
        }
    }
}

/// Recovery reuses the existing session maintenance task, and only shares
/// identity with already privileged connections. No reconnect or re-admission.
#[allow(clippy::too_many_arguments)]
async fn refresh_recovered_lightning(
    was_ready: &mut bool,
    identity: &NodeIdentity,
    transport: &Arc<NoiseTransport>,
    lightning: &Arc<dyn LightningProvider>,
    lightning_addr: &Option<String>,
    storage: &Arc<dyn konsensus_storage::Storage>,
    ws_delivery_tx: &broadcast::Sender<Arc<WsDeliveryStatus>>,
    our_node_id: NodeId,
    hops_sent_elsewhere: &route_hop_share::SentElsewhere,
) {
    let ready = lightning.money_ready().await;
    if ready && !*was_ready {
        for peer in transport.connected_privileged_peers().await {
            send_lightning_info(
                &peer,
                identity,
                transport,
                lightning,
                lightning_addr,
                storage,
                ws_delivery_tx,
                our_node_id,
                hops_sent_elsewhere,
            )
            .await;
        }
    }
    *was_ready = ready;
}

/// Sign our Lightning pubkey with our identity key so the peer can bind it to
/// us before paying by keysend (`konsensus_core::lightning_binding`).
fn sign_lightning_info(identity: &NodeIdentity, ln_pubkey: &str) -> Vec<u8> {
    match lightning_binding::sign(identity, ln_pubkey) {
        Ok(sig) => sig,
        Err(e) => {
            // Our own backend returned a key we cannot vouch for. Advertise it
            // unsigned: peers will refuse to pay it rather than pay blindly.
            warn!(error = %e, "Lightning pubkey could not be bound to our identity");
            Vec::new()
        }
    }
}

/// Have our Lightning node key name our identity
/// (`konsensus_lightning::key_proof`). Empty when the backend cannot sign or
/// signs with another key than the one we advertise: peers then record our
/// key as bound but not proven, exactly as for a node that predates proofs.
async fn prove_lightning_key(node_id: &NodeId, ln_pubkey: &str, lightning: &Arc<dyn LightningProvider>) -> String {
    let Ok(message) = key_proof::signable_bytes(node_id, ln_pubkey) else { return String::new() };
    checked_key_proof(node_id, ln_pubkey, lightning.sign_message(&message).await.ok())
}

/// The backend's signature as our key proof, only if it verifies for the key
/// we advertise; else none.
fn checked_key_proof(node_id: &NodeId, ln_pubkey: &str, signed: Option<String>) -> String {
    match signed {
        Some(proof) if key_proof::verify(node_id, ln_pubkey, &proof) => proof,
        Some(_) => {
            warn!("Lightning backend signed with another key than the one it advertises; sending no key proof");
            String::new()
        }
        None => String::new(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_lightning_info(
    peer_id: &NodeId,
    identity: &NodeIdentity,
    transport: &Arc<NoiseTransport>,
    lightning: &Arc<dyn LightningProvider>,
    lightning_addr: &Option<String>,
    storage: &Arc<dyn konsensus_storage::Storage>,
    ws_delivery_tx: &broadcast::Sender<Arc<WsDeliveryStatus>>,
    our_node_id: NodeId,
    hops_sent_elsewhere: &route_hop_share::SentElsewhere,
) {
    // Send our Lightning pubkey if available (enables keysend payments from peer).
    if let Some(ln_pubkey) = lightning.get_node_pubkey().await {
        let identity_sig = sign_lightning_info(identity, &ln_pubkey);
        let ln_key_sig = prove_lightning_key(identity.node_id(), &ln_pubkey, lightning).await;
        // Route hops only ever go out with our key proof.
        let route_hops = if ln_key_sig.is_empty() {
            vec![]
        } else {
            lightning.inbound_route_hops().await
        };
        let ln_frame = Frame::LightningInfo {
            ln_pubkey,
            ln_addr: lightning_addr.clone(),
            identity_sig,
            ln_key_sig,
            route_hops: route_hops.clone(),
        };
        let Some((_, generation)) = transport
            .privileged_connections()
            .await
            .into_iter()
            .find(|(peer, _)| peer == peer_id)
        else {
            debug!(peer = %peer_id, "Lightning info not sent: no privileged connection to this peer");
            return;
        };
        if let Err(e) = transport
            .share_lightning_info_within(
                peer_id,
                generation,
                &ln_frame,
                std::time::Duration::from_secs(2),
            )
            .await
        {
            warn!(peer = %peer_id, error = %e, "failed to send Lightning info");
        } else {
            // The peer now holds exactly these hops from us (none without a proof).
            hops_sent_elsewhere.record(*peer_id, generation, route_hops);
            if let Err(e) = funding_poll::emit_progress_step(
                storage.as_ref(),
                ws_delivery_tx,
                peer_id,
                "lightning_info_sent",
                "Lightning details shared",
            )
            .await
            {
                warn!(error = %e, "failed to persist onboarding lightning_info_sent step");
            }
            funding_poll::ensure_poll_task(
                our_node_id.to_hex(),
                Arc::clone(storage),
                Arc::clone(lightning),
                ws_delivery_tx.clone(),
            )
            .await;
        }
    }
}

// ── Individual event handlers ─────────────────────────────────────────────

/// A contact keeps its first completed handshake: cancelling the invite that
/// admitted it then no longer removes a node that has connected, also while it
/// is offline. Written under the contacts lock, so a contact that a cancel or a
/// removal has just deleted is never written back.
async fn record_first_handshake(
    storage: Arc<dyn konsensus_storage::Storage>,
    peer_registry: Arc<tokio::sync::RwLock<PeerRegistry>>,
    peer: NodeId,
) {
    let unseen = |found: Result<Option<konsensus_storage::Peer>, konsensus_storage::StorageError>| {
        found.ok().flatten().filter(|contact| contact.last_seen.is_none())
    };
    if unseen(storage.get_peer(&peer).await).is_none() {
        return;
    }
    let _contacts = peer_registry.write().await;
    let Some(mut contact) = unseen(storage.get_peer(&peer).await) else {
        return;
    };
    contact.last_seen = Some(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true));
    if let Err(e) = storage.upsert_peer(&contact).await {
        warn!(peer = %peer, error = %e, "failed to record the first handshake");
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_peer_connected(
    peer_id: &NodeId,
    identity: &NodeIdentity,
    session_manager: &SessionManager,
    transport: &Arc<NoiseTransport>,
    pricing: &Arc<dyn konsensus_core::traits::pricing::PricingEngine>,
    chain: &Arc<dyn ChainProvider>,
    pending_tx: &tokio::sync::mpsc::Sender<NodeId>,
    lightning: &Arc<dyn LightningProvider>,
    routing: &konsensus_routing::RoutingTable,
    lightning_addr: &Option<String>,
    storage: &Arc<dyn konsensus_storage::Storage>,
    ws_delivery_tx: &broadcast::Sender<Arc<WsDeliveryStatus>>,
    our_node_id: NodeId,
    mock_lightning: bool,
    min_admission_cost_msat: u64,
    hops_sent_elsewhere: &route_hop_share::SentElsewhere,
) {
    info!(peer = %peer_id, "peer connected, sending prekey offer + price table");

    // Notify pending delivery flusher about reconnected peer.
    match tokio::time::timeout(std::time::Duration::from_secs(5), pending_tx.send(*peer_id)).await {
        Ok(Err(e)) => warn!(error = %e, "pending delivery channel closed"),
        Err(_) => warn!(peer = %peer_id, "pending delivery notification timed out (5s)"),
        Ok(Ok(())) => {}
    }

    if let Err(e) = send_prekey_offer(session_manager, transport, peer_id).await {
        warn!(peer = %peer_id, error = %e, "failed to send prekey offer");
    }
    check_session_on_connect(session_manager, transport, peer_id, our_node_id).await;
    if let Err(e) = funding_poll::emit_progress_step(
        storage.as_ref(),
        ws_delivery_tx,
        peer_id,
        "noise_connected",
        "Secure transport connected",
    )
    .await
    {
        warn!(error = %e, "failed to persist onboarding noise_connected step");
    }

    // Send our price table so the peer knows what we charge.
    // Compute the trust discount we offer this peer based on their synaptic weight
    // in our routing table — stronger relationships get lower prices.
    let meta =
        konsensus_pricing::peer_prices::build_full_price_table(pricing.as_ref(), chain.as_ref())
            .await;
    match meta {
        Ok(meta) => {
            let peer_discount = routing
                .get_peer_weight(peer_id)
                .await
                .map(konsensus_pricing::compute_trust_discount)
                .unwrap_or(0.0);
            let price_frame = Frame::PriceTable {
                prices: meta.prices,
                block_height: meta.block_height,
                valid_blocks: meta.valid_blocks,
                trust_discount: peer_discount,
            };
            if let Err(e) = crate::delivery_prices::send_price_frame(
                transport,
                storage.as_ref(),
                peer_id,
                &price_frame,
                pricing.as_ref(),
                min_admission_cost_msat,
            )
            .await
            {
                warn!(peer = %peer_id, error = %e, "failed to send price table");
            }
        }
        Err(_) => {
            warn!(peer = %peer_id, "not_ready: chain unavailable for price table");
        }
    }

    send_lightning_info(
        peer_id,
        identity,
        transport,
        lightning,
        lightning_addr,
        storage,
        ws_delivery_tx,
        our_node_id,
        hops_sent_elsewhere,
    )
    .await;

    // Send our KIND_PROFILE (103) so the peer can display our identity.
    // Mock backends only: a real backend never sends a mock payment proof.
    crate::profile_handler::send_profile_to(identity, transport, peer_id, mock_lightning).await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_prekey_offer(
    peer_id: &NodeId,
    bundle: serde_json::Value,
    our_node_id: NodeId,
    session_manager: &SessionManager,
    _storage: &Arc<dyn konsensus_storage::Storage>,
    transport: &Arc<NoiseTransport>,
    audit: &Arc<AuditLog>,
    last_negotiation: &mut std::collections::HashMap<NodeId, tokio::time::Instant>,
    offer_witness: &mut OfferWitness,
    connection: &konsensus_message::ConnectionContext,
    received_at: std::time::Instant,
) {
    // Rate-limit session re-negotiation per peer.
    if let Some(last) = last_negotiation.get(peer_id) {
        if last.elapsed() < SESSION_NEGOTIATION_COOLDOWN {
            warn!(
                peer = %peer_id,
                "session re-negotiation throttled (cooldown {}s)",
                SESSION_NEGOTIATION_COOLDOWN.as_secs()
            );
            return;
        }
    }

    // Deterministic tiebreaker: lower NodeId initiates X3DH
    if our_node_id.as_bytes() >= peer_id.as_bytes() {
        debug!(
            peer = %peer_id,
            "received prekey offer but we are not the initiator, waiting for SessionInit"
        );
        return;
    }

    // We are the initiator — perform X3DH with peer's bundle. Any session we
    // already have with this peer stays in place and usable until the peer
    // confirms the new one with SessionAck (`reinitiate_session`): a valid
    // bundle does not prove the peer will accept the init, since it can be
    // stale. A malformed or forged offer changes nothing. Paid ciphertext
    // remains queued until its recipient ACKs, even across a session replacement.
    let peer_bundle: konsensus_crypto::SerializablePrekeyBundle =
        match serde_json::from_value(bundle).map_err(|_| konsensus_core::wire_json::DecodeError) {
            Ok(b) => b,
            Err(e) => {
                warn!(peer = %peer_id, error = %e, "invalid prekey bundle");
                return;
            }
        };
    // The bundle must be the offering peer's own: its signed pre-key is
    // verified against the node id it names, so a bundle naming another node
    // would bind the session to keys that are not this peer's.
    if NodeId::from_hex(&peer_bundle.node_id).ok().as_ref() != Some(peer_id) {
        warn!(peer = %peer_id, "prekey bundle names another node; offer ignored");
        return;
    }
    if !key_is_the_hello_key(&peer_bundle.identity_key, connection) {
        warn!(peer = %peer_id, "prekey bundle identity key is not this connection's; offer ignored");
        return;
    }
    if konsensus_crypto::same_x25519_point(&peer_bundle.signed_prekey, &peer_bundle.identity_key) {
        warn!(peer = %peer_id, "prekey bundle reuses its identity key as signed prekey; offer ignored");
        return;
    }

    // A bundle says nothing about whether it is fresh, and a healthy session must
    // not be put at risk by one stale frame. So act at once only with no session, or
    // one marked or still unconfirmed. Otherwise ask for a second offer on this
    // connection: a peer that needs a new session offers on every self-heal tick.
    let healthy = session_manager.has_session(peer_id).await
        && !session_manager.needs_renegotiation(peer_id).await
        && !session_manager.awaiting_confirmation(peer_id).await;
    // Both ages count from when the frame came off its connection: an offer that sat in
    // the queue while the connection grew old is still the offer it was.
    if healthy && !offer_witness.second_spaced_offer(peer_id, connection.generation, received_at) {
        debug!(peer = %peer_id, "prekey offer not acted on; the session is healthy");
        return;
    }
    offer_witness.forget(peer_id);

    let had_session = session_manager.has_session(peer_id).await;
    match session_manager
        .reinitiate_session(peer_id, &peer_bundle)
        .await
    {
        Ok(init_data) => {
            last_negotiation.insert(*peer_id, tokio::time::Instant::now());
            if had_session {
                info!(peer = %peer_id, "peer re-offered its prekey; previous session stays until the peer confirms the new one");
            }
            info!(peer = %peer_id, "X3DH initiated, sending SessionInit");
            let init_json = match serde_json::to_value(&init_data) {
                Ok(v) => v,
                Err(e) => {
                    error!(error = %e, "failed to serialize session init");
                    return;
                }
            };
            let frame = Frame::SessionInit {
                init_data: init_json,
            };
            if let Err(e) = transport.send_frame(peer_id, &frame).await {
                warn!(peer = %peer_id, error = %e, "failed to send SessionInit");
            }
        }
        Err(e) => {
            warn!(
                peer = %peer_id, error = %e, session_kept = had_session,
                "X3DH initiation failed; the prekey offer changed nothing"
            );
        }
    }

    let _ = audit;
}

/// Whether a hex identity key from a bundle or init is the key this connection's
/// Hello presented. An honest peer puts its own identity key in both places. This
/// binds the key to the connection only: it does not show the NodeId has used this
/// key before.
fn key_is_the_hello_key(hex_key: &str, connection: &konsensus_message::ConnectionContext) -> bool {
    match (hex::decode(hex_key), connection.hello_key) {
        (Ok(key), Some(hello_key)) => key == hello_key,
        _ => false,
    }
}


/// Offers seen for peers whose session looks healthy. See [`Self::second_spaced_offer`].
#[derive(Default)]
struct OfferWitness {
    /// peer -> (the connection the offer came on, when it was counted)
    first: std::collections::HashMap<NodeId, (std::time::Instant, std::time::Instant)>,
}

impl OfferWitness {
    /// Whether this offer is the second on `connection`, at least one self-heal tick
    /// after the first and within [`OFFER_WITNESS_WINDOW`] of it. An offer on a
    /// connection younger than the negotiation cooldown does not count: both sides
    /// offer on connect, and that offer plus one stale frame must not add up.
    fn second_spaced_offer(&mut self, peer: &NodeId, connection: std::time::Instant, now: std::time::Instant) -> bool {
        if now.saturating_duration_since(connection) < SESSION_NEGOTIATION_COOLDOWN {
            return false;
        }
        match self.first.get(peer) {
            Some((seen_on, first)) if *seen_on == connection => {
                let spacing = now.saturating_duration_since(*first);
                if spacing < SESSION_SELF_HEAL_INTERVAL {
                    return false;
                }
                if spacing <= OFFER_WITNESS_WINDOW {
                    self.first.remove(peer);
                    return true;
                }
            }
            _ => {}
        }
        // A peer that is not already recorded does not get a slot once the map is
        // full, so the burst cannot grow it. Missing a slot only keeps a healthy
        // session in place.
        if self.first.len() >= MAX_COOLDOWN_ENTRIES && !self.first.contains_key(peer) {
            return false;
        }
        self.first.insert(*peer, (connection, now));
        false
    }

    fn len(&self) -> usize {
        self.first.len()
    }

    fn clear(&mut self) {
        self.first.clear();
    }

    fn forget(&mut self, peer: &NodeId) {
        self.first.remove(peer);
    }

    fn prune(&mut self, now: std::time::Instant) {
        self.first.retain(|_, (_, first)| now.saturating_duration_since(*first) <= OFFER_WITNESS_WINDOW);
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_session_init(
    peer_id: &NodeId,
    init_data: serde_json::Value,
    session_manager: &SessionManager,
    _storage: &Arc<dyn konsensus_storage::Storage>,
    transport: &Arc<NoiseTransport>,
    audit: &Arc<AuditLog>,
    last_negotiation: &mut std::collections::HashMap<NodeId, tokio::time::Instant>,
    connection: &konsensus_message::ConnectionContext,
) {
    // Rate-limit session re-negotiation per peer.
    if let Some(last) = last_negotiation.get(peer_id) {
        if last.elapsed() < SESSION_NEGOTIATION_COOLDOWN {
            warn!(
                peer = %peer_id,
                "session re-negotiation throttled (cooldown {}s)",
                SESSION_NEGOTIATION_COOLDOWN.as_secs()
            );
            return;
        }
    }

    // Any session we already have with this peer stays in place and usable
    // until a message decrypts under the new one (`reaccept_session`), which
    // proves the peer derived the same keys. A malformed init, or one naming a
    // one-time pre-key we do not hold, changes nothing. Paid ciphertext remains
    // queued until its recipient ACKs, even across a session replacement.
    let init: konsensus_crypto::SerializableSessionInit =
        match serde_json::from_value(init_data).map_err(|_| konsensus_core::wire_json::DecodeError) {
            Ok(d) => d,
            Err(e) => {
                warn!(peer = %peer_id, error = %e, "invalid session init data");
                return;
            }
        };
    // Before anything changes: no session replaced, no one-time pre-key consumed.
    if !key_is_the_hello_key(&init.identity_key, connection) {
        warn!(peer = %peer_id, "session init identity key is not this connection's; init refused");
        return;
    }

    let had_session = session_manager.has_session(peer_id).await;
    match session_manager.reaccept_session(peer_id, &init).await {
        Ok(()) => {
            last_negotiation.insert(*peer_id, tokio::time::Instant::now());
            if had_session {
                info!(peer = %peer_id, "peer re-initiated; previous session stays until the new one is proven");
            }
            info!(peer = %peer_id, "E2EE session accepted, sending SessionAck");
            let frame = Frame::SessionAck;
            if let Err(e) = transport.send_frame(peer_id, &frame).await {
                warn!(peer = %peer_id, error = %e, "failed to send SessionAck");
            }
            audit.record(
                "e2ee_session_established",
                &peer_id.to_hex(),
                Some(serde_json::json!({ "role": "responder" })),
            );
        }
        Err(e) => {
            warn!(
                peer = %peer_id, error = %e, session_kept = had_session,
                "session accept failed; the SessionInit changed nothing"
            );
        }
    }
}

async fn handle_session_ack(
    peer_id: &NodeId,
    session_manager: &SessionManager,
    transport: &Arc<NoiseTransport>,
    audit: &Arc<AuditLog>,
) {
    // A confirmation is the only thing that retires the previous session, and one
    // we did not ask for changes nothing.
    if !session_manager.confirm_session(peer_id).await {
        debug!(peer = %peer_id, "unexpected SessionAck ignored");
        return;
    }
    info!(peer = %peer_id, "E2EE session established (initiator), sending ratchet init");
    audit.record(
        "e2ee_session_established",
        &peer_id.to_hex(),
        Some(serde_json::json!({ "role": "initiator" })),
    );

    // Send a ratchet init message so the acceptor can initialize their sending chain.
    if send_ratchet_init(session_manager, transport, peer_id).await {
        debug!(peer = %peer_id, "ratchet init after the acknowledgement written");
    }
}

/// Send a message under the session in use. Each one takes its own send chain
/// position, saved before it leaves. The peer moves to this session if it was still
/// on the one before, gets a sending chain if it had none, and finds out if the two
/// sides disagree: it cannot read this, so it marks its session and offers.
///
/// Nothing acknowledges this frame. It can only go missing with its connection, so
/// the lower id sends it again on each new one, and a failure here is owed to the
/// next self-heal tick.
async fn send_ratchet_init(session_manager: &SessionManager, transport: &Arc<NoiseTransport>, peer_id: &NodeId) -> bool {
    send_ratchet_init_on(session_manager, transport, peer_id, None).await
}

/// `on`: the connection generation a periodic loop listed; the frame is
/// written only to that connection, never to a replacement.
async fn send_ratchet_init_on(
    session_manager: &SessionManager,
    transport: &Arc<NoiseTransport>,
    peer_id: &NodeId,
    on: Option<std::time::Instant>,
) -> bool {
    #[cfg(test)]
    while HOLD_RECOVERY_RATCHET_INIT.load(std::sync::atomic::Ordering::SeqCst) {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    match session_manager.encrypt_recovery_probe(peer_id).await {
        Ok(ratchet_msg) => {
            let payload = konsensus_crypto::ratchet_message_to_bytes(&ratchet_msg);
            let frame = Frame::RatchetInit { payload };
            let sent = match on {
                Some(generation) => transport.send_session_frame_on(peer_id, generation, &frame).await,
                None => transport.send_frame(peer_id, &frame).await,
            };
            if let Err(e) = sent {
                warn!(peer = %peer_id, error = %e, "failed to send RatchetInit");
                session_manager.owe_ratchet_init(peer_id).await;
                return false;
            }
            true
        }
        // A disk failure says nothing about the session. It stays.
        Err(konsensus_crypto::SessionError::NotPersisted) => {
            warn!(peer = %peer_id, "ratchet init not sent: session state could not be saved");
            session_manager.owe_ratchet_init(peer_id).await;
            false
        }
        Err(e) => {
            warn!(peer = %peer_id, error = %e, "failed to encrypt ratchet init; asking to renegotiate");
            session_manager.mark_needs_renegotiation(peer_id).await;
            false
        }
    }
}

/// A new connection may mean a frame was lost with the old one, and a reconnect no
/// longer replaces a session, so this is what shows the two sides still agree. The
/// lower id says so at once, unless it is waiting for the answer to a replacement.
/// Both sides also check once on the self-heal tick, see [`check_connected_e2ee_sessions`].
async fn check_session_on_connect(session_manager: &SessionManager, transport: &Arc<NoiseTransport>, peer_id: &NodeId, our_node_id: NodeId) {
    if our_node_id.as_bytes() < peer_id.as_bytes()
        && session_manager.can_send(peer_id).await
        && !session_manager.replacement_pending(peer_id).await
    {
        let _ = send_ratchet_init(session_manager, transport, peer_id).await;
    }
}

/// Which connection each peer's session was last checked on, as its `generation`.
type ConnectionsChecked = std::collections::HashMap<NodeId, std::time::Instant>;

/// On the self-heal tick: send what is owed, and check the session once per connection.
/// Both wait out the negotiation cooldown, from the connection and from the last
/// negotiation. A lower id on an earlier version runs X3DH on every connect and replaces
/// its session at once, so until that has settled a message under the session in use
/// would look to it like a failure, and it would drop the new session. For the same
/// reason nothing is sent while a replacement is held aside on either side, or while
/// this side is asking for a new session: the peer may already be on the new one.
async fn check_connected_e2ee_sessions(
    session_manager: &SessionManager,
    transport: &Arc<NoiseTransport>,
    last_negotiation: &std::collections::HashMap<NodeId, tokio::time::Instant>,
    checked: &mut ConnectionsChecked,
) {
    session_manager.expire_retired_sessions().await;
    for (peer_id, since) in transport.connected_session_generations().await {
        if since.elapsed() < SESSION_NEGOTIATION_COOLDOWN
            || last_negotiation.get(&peer_id).is_some_and(|last| last.elapsed() < SESSION_NEGOTIATION_COOLDOWN)
            || session_manager.replacement_pending(&peer_id).await
            || e2ee_needs_self_heal(session_manager, &peer_id).await
        {
            continue;
        }
        let owed = session_manager.take_ratchet_init_owed(&peer_id).await;
        if owed || checked.get(&peer_id) != Some(&since) {
            checked.insert(peer_id, since);
            #[cfg(test)]
            hold_listed_session_send(&peer_id).await;
            let _ = send_ratchet_init_on(session_manager, transport, &peer_id, Some(since)).await;
        }
    }
}

async fn handle_ratchet_init(
    peer_id: &NodeId,
    payload: &[u8],
    session_manager: &SessionManager,
    _storage: &Arc<dyn konsensus_storage::Storage>,
    transport: &Arc<NoiseTransport>,
) {
    match konsensus_crypto::ratchet_message_from_bytes(payload) {
        Ok(ratchet_msg) => {
            match session_manager.decrypt(peer_id, &ratchet_msg).await {
                Ok(_) => {
                    info!(peer = %peer_id, "ratchet init received, bidirectional E2EE ready");
                }
                Err(e) => {
                    // A failed decrypt changes no ratchet state, so the session stays
                    // until a new one is confirmed. One failure asks for a replacement.
                    // The self-heal tick keeps asking; further failures must not each
                    // send another bundle or another warning.
                    if session_manager.needs_renegotiation(peer_id).await {
                        debug!(peer = %peer_id, "ratchet init still unreadable; replacement already requested");
                        return;
                    }
                    warn!(
                        peer = %peer_id, error = %e,
                        "failed to decrypt ratchet init; session kept, re-negotiating"
                    );
                    session_manager.mark_needs_renegotiation(peer_id).await;
                    // Preserve paid envelopes across ratchet recovery; acceptance ACKs do not require decryption.
                    // Send fresh PrekeyOffer to trigger re-negotiation
                    if let Err(send_err) =
                        send_prekey_offer(session_manager, transport, peer_id).await
                    {
                        warn!(peer = %peer_id, error = %send_err, "failed to send PrekeyOffer after ratchet init failure");
                    }
                }
            }
        }
        Err(e) => {
            warn!(peer = %peer_id, error = %e, "invalid ratchet init payload");
        }
    }
}

pub(crate) async fn heal_connected_e2ee_sessions(
    session_manager: &SessionManager,
    transport: &Arc<NoiseTransport>,
) {
    // P2 (no prekey before settlement): self-heal sessions ONLY to PRIVILEGED
    // peers. An unprivileged PriceOpen stranger completes Noise transport but must
    // NOT receive our X3DH prekey bundle until a settled payment promotes them.
    // This mirrors the `PeerConnected` withholding above (line ~166); without it,
    // the periodic self-heal would re-offer the prekey to every connected peer
    // regardless of privilege, leaking free X3DH to an unpaid peer.
    //
    // BUG-PSI: this includes a payee whose admission WE settled on the live
    // connection (`connected_session_peers`, never `connected_privileged_peers`,
    // which stays strictly privileged for security callers). Offering it our
    // prekey is part of the act we bought, and it is how the session forms when
    // the payee is the X3DH initiator.
    // Each connection is listed with its generation and the offer is written
    // only to that connection: a replacement that connected meanwhile has not
    // earned the standing this one had (D7 12 Dec, the payee side of #102).
    let connected = transport.connected_session_generations().await;
    for (peer_id, generation) in connected {
        if !e2ee_needs_self_heal(session_manager, &peer_id).await {
            continue;
        }
        #[cfg(test)]
        hold_listed_session_send(&peer_id).await;

        match send_prekey_offer_on(session_manager, transport, &peer_id, Some(generation)).await {
            Ok(()) => {
                debug!(
                    peer = %peer_id,
                    "sent E2EE self-heal PrekeyOffer to connected peer without ready sending chain"
                );
            }
            Err(e) => {
                warn!(
                    peer = %peer_id,
                    error = %e,
                    "failed to send E2EE self-heal PrekeyOffer"
                );
            }
        }
    }
}

/// PSI-SPEED: the payee offers its prekey the moment our paid admission
/// promotes us, but when the payee has the LOWER NodeId it is the X3DH
/// initiator and needs OUR bundle, and the offer we sent right after our proof
/// usually reached it before its promotion and was dropped. So when the node
/// whose admission WE settled on this live connection offers, and we are not
/// the initiator and have no sending chain, answer with our offer at once
/// instead of on the next self-heal tick. Only a connection we paid on
/// (`admission_paid`) qualifies, never a stranger, and replies are
/// rate-limited; self-heal remains the fallback.
async fn reply_prekey_offer_to_paid_payee(
    peer_id: &NodeId,
    our_node_id: NodeId,
    session_manager: &SessionManager,
    transport: &Arc<NoiseTransport>,
    limiter: &mut konsensus_message::EagerOfferLimiter,
) {
    // The generation is captured once; the reply goes on that connection only,
    // and only if it is still the one we paid on (checked under its lock by
    // `send_raw_frame_on`), never on an unpaid replacement.
    let Some(since) = transport.connected_since(peer_id).await else {
        return;
    };
    if our_node_id.as_bytes() < peer_id.as_bytes()
        || !transport.admission_paid_on_connection(peer_id).await
        || !e2ee_needs_self_heal(session_manager, peer_id).await
    {
        return;
    }
    if !limiter.allow(peer_id, std::time::Instant::now()) {
        debug!(peer = %peer_id, "prekey reply to paid payee rate-limited; self-heal will offer");
        return;
    }
    let sent = match serde_json::to_value(session_manager.prekey_bundle().await)
        .map_err(|e| format!("serialize prekey bundle: {e}"))
        .and_then(|bundle| {
            Frame::PrekeyOffer { bundle }
                .to_bytes()
                .map_err(|e| e.to_string())
        }) {
        Ok(frame) => transport
            .send_raw_frame_on(
                peer_id,
                since,
                konsensus_message::Standing::AdmissionPaid,
                &frame,
            )
            .await
            .map_err(|e| e.to_string()),
        Err(e) => Err(e),
    };
    match sent {
        Ok(()) => {
            info!(peer = %peer_id, "answered the paid payee's PrekeyOffer with ours (PSI-SPEED)")
        }
        Err(e) => {
            warn!(peer = %peer_id, error = %e, "failed to answer the paid payee's PrekeyOffer")
        }
    }
}

/// Only the lower NodeId runs X3DH, and it needs the higher id's bundle. The
/// higher id offers its bundle on a new connection and while it has no sending
/// chain, so a lower id that loses its session while the higher id still has
/// one would otherwise stay without a session until the next connection: it
/// offers every self-heal tick and nothing answers.
///
/// So the higher id answers an offer with its own. Connection setup needs no
/// answer: both sides offer on connect, and an offer that arrives while the
/// connection is younger than the negotiation cooldown is such a connect offer
/// (an answer would at best be throttled, at worst replace a healthy session
/// when delayed). Nor does an offer right after a negotiation: the peer's
/// cooldown would throttle the answer and our own its SessionInit. Either way
/// the peer's next self-heal tick asks again if it still has no session, so a
/// lost session recovers within the cooldown plus one tick, on this connection.
///
/// The peer's offers are in its hands, so answers pass [`EagerOfferLimiter`]
/// (one per peer per cooldown, a node-wide cap). The answer is bound to the
/// connection and standing read here, never a fresh NodeId lookup, so an
/// unprivileged replacement gets no prekey.
///
/// [`EagerOfferLimiter`]: konsensus_message::EagerOfferLimiter
async fn answer_prekey_offer_for_recovery(
    peer_id: &NodeId,
    our_node_id: NodeId,
    session_manager: &SessionManager,
    transport: &Arc<NoiseTransport>,
    limiter: &mut konsensus_message::EagerOfferLimiter,
    last_negotiation: &std::collections::HashMap<NodeId, tokio::time::Instant>,
) {
    if our_node_id.as_bytes() < peer_id.as_bytes() {
        return;
    }
    #[cfg(test)]
    if HOLD_PREKEY_ANSWERS.load(std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let Some(since) = transport.connected_since(peer_id).await else { return };
    if since.elapsed() < SESSION_NEGOTIATION_COOLDOWN
        || last_negotiation.get(peer_id).is_some_and(|last| last.elapsed() < SESSION_NEGOTIATION_COOLDOWN)
    {
        return;
    }
    if !limiter.allow(peer_id, std::time::Instant::now()) {
        debug!(peer = %peer_id, "prekey answer rate-limited; the peer's next offer asks again");
        return;
    }
    let standing = if transport.admission_paid_on_connection(peer_id).await {
        konsensus_message::Standing::AdmissionPaid
    } else if transport.session_repair_on_connection(peer_id).await {
        konsensus_message::Standing::SessionRepair
    } else {
        konsensus_message::Standing::Privileged
    };
    let sent = match serde_json::to_value(session_manager.prekey_bundle().await)
        .map_err(|e| format!("serialize prekey bundle: {e}"))
        .and_then(|bundle| Frame::PrekeyOffer { bundle }.to_bytes().map_err(|e| e.to_string()))
    {
        Ok(frame) => transport
            .send_raw_frame_on(peer_id, since, standing, &frame)
            .await
            .map_err(|e| e.to_string()),
        Err(e) => Err(e),
    };
    match sent {
        Ok(()) => info!(peer = %peer_id, "answered the peer's PrekeyOffer with ours"),
        Err(e) => warn!(peer = %peer_id, error = %e, "failed to answer the peer's PrekeyOffer"),
    }
}

async fn e2ee_needs_self_heal(session_manager: &SessionManager, peer_id: &NodeId) -> bool {
    !session_manager.can_send(peer_id).await
        || session_manager.needs_renegotiation(peer_id).await
        || session_manager.awaiting_confirmation(peer_id).await
        // An accepted session nothing has moved us to since the cooldown: its
        // `RatchetInit` is gone, and the peer may be using it already.
        || session_manager.accepted_replacement_older_than(peer_id, SESSION_NEGOTIATION_COOLDOWN).await
}

/// A matched paid refusal opens repair on one generation only.
async fn send_repair_prekey_offer(
    sessions: &SessionManager,
    transport: &Arc<NoiseTransport>,
    peer: &NodeId,
    since: std::time::Instant,
) -> Result<(), String> {
    let bundle = serde_json::to_value(sessions.prekey_bundle().await).map_err(|e| e.to_string())?;
    let bytes = Frame::PrekeyOffer { bundle }.to_bytes().map_err(|e| e.to_string())?;
    transport.send_raw_frame_on(peer, since, konsensus_message::Standing::SessionRepair, &bytes)
        .await.map_err(|e| e.to_string())
}

async fn send_prekey_offer(
    session_manager: &SessionManager,
    transport: &Arc<NoiseTransport>,
    peer_id: &NodeId,
) -> Result<(), String> {
    send_prekey_offer_on(session_manager, transport, peer_id, None).await
}

/// `on`: as for [`send_ratchet_init_on`].
async fn send_prekey_offer_on(
    session_manager: &SessionManager,
    transport: &Arc<NoiseTransport>,
    peer_id: &NodeId,
    on: Option<std::time::Instant>,
) -> Result<(), String> {
    let bundle = session_manager.prekey_bundle().await;
    let bundle_json =
        serde_json::to_value(&bundle).map_err(|e| format!("serialize prekey bundle: {e}"))?;
    let frame = Frame::PrekeyOffer {
        bundle: bundle_json,
    };
    match on {
        Some(generation) => transport.send_session_frame_on(peer_id, generation, &frame).await,
        None => transport.send_frame(peer_id, &frame).await,
    }
    .map_err(|e| e.to_string())
}

/// Wire reasons are the gate's stable Display prefixes; unknown reasons stay
/// retryable so older peers and temporary gate failures cannot burn delivery.
/// Room and calendar refusals are application rejections of a paid, withdrawn
/// envelope: the proof is consumed, so they are terminal too.
pub(crate) fn terminal_paid_rejection(reason: &str) -> bool {
    if matches!(reason, "call_block_overpayment" | konsensus_api::calls::devices::NOT_REACHABLE) { return true; }
    [
        "payment proof already used:", "insufficient payment:", "recipient mismatch:", "invalid signature:",
        "room_binding_invalid:", "room_sender_not_member:", "room_recipient_not_member:",
        crate::msg_handler::APPLICATION_REJECTED_PREFIX,
        // The recipient's gate kept the payment but withdrew the envelope
        // (`crate::msg_handler::ReceiptRefusal`, a refused call or room chat):
        // a resend of the same bytes can never be accepted, and is answered
        // with the withdrawal again, so a lost refusal is not a delivery.
        "not_persisted:",
        "file_corrupted:",
        "message withdrawn",
        "call signal withdrawn",
    ]
    .iter()
    .any(|prefix| reason.starts_with(prefix))
        || konsensus_core::payloads::calendar::CalendarPayloadError::CODES
            .iter()
            .any(|code| reason.strip_prefix(code).is_some_and(|rest| rest.starts_with(':')))
}

/// Bound storage work before looking up an unprivileged confirmation. A
/// process-wide window caps identity churn; per-peer windows survive reconnects.
/// Only budgeted frames allocate entries, so the map has at most 128 keys.
#[derive(Default)]
struct DeliveryConfirmationBudget {
    window: Option<tokio::time::Instant>,
    used: u32,
    peers: std::collections::HashMap<NodeId, u32>,
}

impl DeliveryConfirmationBudget {
    fn allow(&mut self, peer: &NodeId, privileged: bool, now: tokio::time::Instant) -> bool {
        if privileged {
            return true;
        }
        if self
            .window
            .is_none_or(|start| now.duration_since(start) >= std::time::Duration::from_secs(1))
        {
            self.window = Some(now);
            self.used = 0;
            self.peers.clear();
        }
        if self.used >= 128 {
            return false;
        }
        let used = self.peers.entry(*peer).or_default();
        if *used >= 32 {
            return false;
        }
        *used += 1;
        self.used += 1;
        true
    }
}

/// Delivery confirmations cannot grant admission or mutate unrelated deliveries.
#[allow(clippy::too_many_arguments)]
async fn handle_delivery_confirmation(
    peer: &NodeId,
    id: &konsensus_core::MessageId,
    rejection: Option<&str>,
    privileged: bool,
    own_id: &NodeId,
    storage: &Arc<dyn konsensus_storage::Storage>,
    timestamps: &tokio::sync::Mutex<
        std::collections::HashMap<konsensus_core::MessageId, std::time::Instant>,
    >,
    routing: &konsensus_routing::RoutingTable,
    ws: &broadcast::Sender<Arc<WsDeliveryStatus>>,
    audit: &konsensus_api::audit::AuditLog,
    budget: &mut DeliveryConfirmationBudget,
    paid_until_ms: Option<(u64, &konsensus_crypto::PlaintextCacheCipher)>,
) -> bool {
    if !budget.allow(peer, privileged, tokio::time::Instant::now()) {
        audit
            .membrane()
            .pre_payment_refused(PrePaymentReason::DeliveryBeforePayment);
        return false;
    }
    if let Some((until, cipher)) = paid_until_ms.filter(|_| rejection.is_none()) {
        if let Err(e) = konsensus_api::calls::receive_block_grant(storage.as_ref(), cipher, own_id, peer, id, until).await {
            warn!(error = %e, "call grant not durable; withholding ACK completion for retry");
            return false;
        }
    }
    // An older recipient may have consumed the proof without producing the
    // plaintext. Its later withdrawal or replay reply is not delivery evidence.
    // Keep this provenance through every rejection; only an actual ACK resolves
    // the old paid act. The original latest peer reason remains visible.
    let unresolved_legacy = if let Some(reason) = rejection {
        match storage.pending_was_undecryptable(id, peer, own_id).await {
            Ok(true) => Some(format!("undecryptable: paid delivery remains unresolved; recipient reported: {reason}")),
            Ok(false) => None,
            Err(error) => {
                warn!(peer = %peer, msg_id = %id, error = %error, "delivery provenance unavailable; retaining paid state");
                return false;
            }
        }
    } else { None };
    let rejection = unresolved_legacy.as_deref().or(rejection);
    let nonce_replay = rejection == Some("replay detected: nonce already used");
    let hash_replay = rejection
        .and_then(|reason| reason.strip_prefix("payment proof already used: "))
        .filter(|hash| hash.len() == 64)
        .and_then(|hash| hex::decode(hash).ok())
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
    // The hash compatibility exception must consume the row atomically with
    // the exact payment binding; unrelated PaymentReused remains terminal.
    let hash_acked = if let Some(hash) = hash_replay {
        match storage
            .acknowledge_pending_payment(id, peer, own_id, &hash)
            .await
        {
            Ok(acked) => acked,
            Err(_) => return false,
        }
    } else {
        false
    };
    let legacy = nonce_replay || hash_acked;
    if rejection.is_none() || legacy {
        if !hash_acked
            && !matches!(
                storage.acknowledge_pending(id, peer, own_id).await,
                Ok(true)
            )
        {
            if !privileged {
                audit
                    .membrane()
                    .pre_payment_refused(PrePaymentReason::DeliveryBeforePayment);
            }
            return false;
        }
        if legacy {
            audit.record(
                "acked_legacy",
                &peer.to_hex(),
                Some(serde_json::json!({"message_id": id.to_hex()})),
            );
        }
        handle_message_acked(
            peer,
            id,
            timestamps,
            storage,
            routing,
            ws,
            privileged && !legacy,
        )
        .await;
    } else {
        let reason = rejection.unwrap_or_default();
        let terminal = terminal_paid_rejection(reason);
        if !matches!(
            storage
                .reject_pending(id, peer, own_id, reason, terminal)
                .await,
            Ok(true)
        ) {
            if !privileged {
                audit
                    .membrane()
                    .pre_payment_refused(PrePaymentReason::DeliveryBeforePayment);
            }
            return false;
        }
        if reason == konsensus_api::invoice_refusal::ADMISSION_REQUIRED {
            // Refused before redemption: park it on this link. The sender's
            // retry (which buys admission) or a new link releases it, so the
            // background flush never loops refuse/resend (D7 P2).
            if let Err(e) = storage.set_pending_retry_after(peer, Some(id), reason, i64::MAX).await {
                warn!(peer = %peer, msg_id = %id, error = %e, "cannot park delivery refused for admission; normal backoff applies");
            }
        }
        if reason == konsensus_api::calls::devices::NOT_REACHABLE {
            // Validated refusal of our pending offer: the call can never ring.
            // End it so its spend hold is released now, not at the deadline.
            if let Err(e) = konsensus_api::calls::end_unreachable_invite(storage.as_ref(), own_id, peer, id).await {
                warn!(error = %e, "unreachable call not ended; it expires at its ringing deadline");
            }
        }
        timestamps.lock().await.remove(id);
        handle_message_rejected(peer, id, reason, routing, ws, privileged).await;
        return reason.starts_with("session_handover:");
    }
    false
}

async fn handle_message_acked(
    peer_id: &NodeId,
    message_id: &konsensus_core::types::MessageId,
    send_timestamps: &tokio::sync::Mutex<
        std::collections::HashMap<konsensus_core::types::MessageId, std::time::Instant>,
    >,
    storage: &Arc<dyn konsensus_storage::Storage>,
    routing: &konsensus_routing::RoutingTable,
    ws_delivery_tx: &broadcast::Sender<Arc<WsDeliveryStatus>>,
    update_weights: bool,
) {
    // Compute STDP latency from send timestamp.
    let latency_ms = {
        let mut timestamps = send_timestamps.lock().await;
        let latency = timestamps
            .remove(message_id)
            .map(|sent_at| sent_at.elapsed().as_secs_f64() * 1000.0)
            .unwrap_or(0.0);
        // Prune stale entries (>5 min) to prevent unbounded growth
        if timestamps.len() > 1000 {
            let cutoff = std::time::Instant::now() - std::time::Duration::from_secs(300);
            timestamps.retain(|_, sent_at| *sent_at > cutoff);
        }
        latency
    };

    // Look up payment amount from stored envelope for routing weight.
    let payment_msat = match storage.get_message(message_id).await {
        Ok(Some(env)) => env.payment_proof.amount_msat,
        _ => 0,
    };

    debug!(
        peer = %peer_id,
        msg_id = %message_id,
        latency_ms = format!("{latency_ms:.1}"),
        payment_msat,
        "message delivery confirmed"
    );

    // Hebbian learning: successful delivery strengthens routing weight.
    if update_weights {
        routing
            .record_success(peer_id, latency_ms, payment_msat)
            .await;
    }

    // Broadcast delivery confirmation to WebSocket clients.
    if let Err(e) = ws_delivery_tx.send(Arc::new(WsDeliveryStatus {
        event_type: "delivery_status",
        message_id: message_id.to_hex(),
        status: "delivered".to_string(),
        reason: None,
    })) {
        tracing::debug!(error = %e, "no WebSocket clients for delivery status");
    }
}

async fn handle_message_rejected(
    peer_id: &NodeId,
    message_id: &konsensus_core::types::MessageId,
    reason: &str,
    routing: &konsensus_routing::RoutingTable,
    ws_delivery_tx: &broadcast::Sender<Arc<WsDeliveryStatus>>,
    update_weights: bool,
) {
    warn!(peer = %peer_id, msg_id = %message_id, reason = %konsensus_message::wire::sanitized_peer_reason(reason), "message rejected by peer");
    if update_weights {
        routing.record_failure(peer_id).await;
    }

    if let Err(e) = ws_delivery_tx.send(Arc::new(WsDeliveryStatus {
        event_type: "delivery_status",
        message_id: message_id.to_hex(),
        status: if terminal_paid_rejection(reason) {
            "failed_paid"
        } else {
            "rejected"
        }
        .to_string(),
        reason: Some(reason.to_string()),
    })) {
        tracing::debug!(error = %e, "no WebSocket clients for delivery rejection");
    }
}

async fn handle_price_query(
    peer_id: &NodeId,
    kind: u16,
    pricing: &Arc<dyn konsensus_core::traits::pricing::PricingEngine>,
    chain: &Arc<dyn ChainProvider>,
    transport: &Arc<NoiseTransport>,
    storage: &dyn konsensus_storage::Storage,
    min_admission_cost_msat: u64,
) {
    match pricing.get_price_msat(kind).await {
        Ok(price_msat) => {
            let block_height: u64 = match chain.get_block_height().await {
                Ok(h) if h > 0 => h,
                _ => {
                    warn!(peer = %peer_id, "not_ready: chain unavailable for price response");
                    return;
                }
            };
            // A minute quote is the current payable tariff, without a trust discount.
            let price_msat = if kind == konsensus_core::kind::KIND_CALL_BLOCK {
                konsensus_core::gate::call_minute_price_msat(price_msat, min_admission_cost_msat)
            } else {
                price_msat
            };
            let frame = Frame::PriceResponse {
                kind,
                price_msat,
                block_height,
            };
            if let Err(e) = crate::delivery_prices::send_price_frame(
                transport,
                storage,
                peer_id,
                &frame,
                pricing.as_ref(),
                min_admission_cost_msat,
            )
            .await
            {
                warn!(peer = %peer_id, error = %e, "failed to send price response");
            }
        }
        Err(e) => {
            debug!(peer = %peer_id, kind, error = %e, "cannot price kind for peer query");
        }
    }
}

async fn handle_price_table_received(
    peer_id: NodeId,
    prices: std::collections::HashMap<String, u64>,
    block_height: u64,
    valid_blocks: u32,
    trust_discount: f64,
    privileged: bool,
    peer_prices: &PeerPriceCache,
) {
    if !privileged {
        warn!(peer = %peer_id, "DROP PriceTable from unprivileged peer (P2: no price-cache poisoning before payment)");
        return;
    }
    info!(
        peer = %peer_id,
        categories = prices.len(),
        block_height,
        valid_blocks,
        trust_discount,
        "received peer price table"
    );
    peer_prices
        .update(peer_id, prices, block_height, valid_blocks, trust_discount)
        .await;
}

async fn handle_price_response_received(
    peer_id: NodeId,
    kind: u16,
    price_msat: u64,
    block_height: u64,
    privileged: bool,
    peer_prices: &PeerPriceCache,
) {
    if !privileged {
        warn!(peer = %peer_id, kind, "DROP PriceResponse from unprivileged peer (P2: no price-cache poisoning before payment)");
        return;
    }
    debug!(
        peer = %peer_id, kind, price_msat, block_height,
        "received price response, updating peer cache"
    );
    peer_prices
        .update_kind_price(peer_id, kind, price_msat, block_height)
        .await;
}

/// Privilege-gated invoice dispatch. Strangers get only the bounded,
/// recipient-bound first-contact chat quote. Its amount comes from our pricing
/// engine; the requester cannot choose a price or a different kind. All other
/// invoice services require an already privileged connection. Legacy admission
/// requests are refused even on a paid connection. Service invoices are capped
/// per peer and for the node, cannot exceed this node's highest configured
/// price, must meet the admission floor, and expire quickly.
#[allow(clippy::too_many_arguments)]
async fn handle_invoice_requested_gated(
    peer_id: &NodeId,
    request_id: &str,
    amount_msat: u64,
    purpose: &str,
    privileged: bool,
    pricing: &Arc<dyn PricingEngine>,
    readiness_height: &ReadinessHeightCache,
    price_ceiling: &ConfiguredPriceCeilingCache,
    lightning: &Arc<dyn LightningProvider>,
    transport: &Arc<NoiseTransport>,
    recipient: &NodeId,
    source_ip: std::net::IpAddr,
    quotes: &mut crate::admission_quotes::AdmissionQuotes,
    membrane: &konsensus_api::membrane::Membrane,
    last_admission_refusal: &mut crate::invoice_refusals::RefusalLimits,
    min_admission_cost_msat: u64,
    invoices: &mut crate::peer_invoices::PeerInvoiceBook,
    session_manager: &SessionManager,
    identity: &NodeIdentity,
) {
    if lightning.disk_status().is_some_and(|s| s.disk_low) {
        if last_admission_refusal.permit(source_ip, tokio::time::Instant::now()) {
            send_invoice_refusal(transport, peer_id, request_id, "disk_low").await;
        }
        return;
    }
    if purpose == admission_quote::PURPOSE {
        let unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if !quotes.permit(
            source_ip,
            recipient,
            peer_id,
            request_id,
            tokio::time::Instant::now(),
            unix,
        ) {
            if last_admission_refusal.permit(source_ip, tokio::time::Instant::now()) {
                send_invoice_refusal(
                    transport,
                    peer_id,
                    request_id,
                    konsensus_api::invoice_refusal::ADMISSION_RATE_LIMITED,
                )
                .await;
            }
            return;
        }
        let Some(attempt_end) = admission_quote::expires_at(request_id, recipient, peer_id, unix)
        else {
            return;
        };
        let (invoice, admission, description) = match prepare_admission_invoice(
            pricing.as_ref(),
            readiness_height,
            lightning.as_ref(),
            request_id,
            attempt_end,
            min_admission_cost_msat,
        )
        .await
        {
            Ok(invoice) => invoice,
            Err(reason) => {
                if last_admission_refusal.permit(source_ip, tokio::time::Instant::now()) {
                    send_invoice_refusal(transport, peer_id, request_id, reason).await;
                }
                return;
            }
        };
        let Ok(signed) = invoice.bolt11.parse::<lightning_invoice::Bolt11Invoice>() else {
            return;
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        if signed.duration_since_epoch() > now
            || signed.is_expired()
            || signed
                .expires_at()
                .is_none_or(|end| end.as_secs() > attempt_end)
            || signed.amount_milli_satoshis() != Some(admission)
            || signed.description().to_string() != description
            || signed.payment_hash().to_string() != invoice.payment_hash
        {
            return;
        }
        // The only response is the recipient's price (inside BOLT11) and
        // invoice. An unpaid quote never promotes the connection.
        let payee_binding = invoice_payee_binding(identity, &invoice.bolt11);
        let response = Frame::InvoiceResponse {
            request_id: request_id.into(),
            bolt11: invoice.bolt11,
            payment_hash: invoice.payment_hash,
            payee_binding,
        };
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            transport.send_frame(peer_id, &response),
        )
        .await;
        return;
    }
    if !privileged {
        membrane.pre_payment_refused(PrePaymentReason::AdmissionRequired);
        let now = tokio::time::Instant::now();
        if last_admission_refusal.permit(source_ip, now) {
            send_invoice_refusal(
                transport,
                peer_id,
                request_id,
                konsensus_api::invoice_refusal::ADMISSION_REQUIRED,
            )
            .await;
        }
        return;
    }
    // Legacy admission purposes never mint a stored invoice, including after
    // the peer has paid. The first-contact quote returned above.
    if purpose.starts_with(ADMISSION_INVOICE_PURPOSE) {
        if last_admission_refusal.permit(source_ip, tokio::time::Instant::now()) {
            send_invoice_refusal(
                transport,
                peer_id,
                request_id,
                konsensus_api::invoice_refusal::INVOICE_UNAVAILABLE,
            )
            .await;
        }
        return;
    }
    handle_invoice_requested(
        peer_id,
        request_id,
        amount_msat,
        purpose,
        pricing,
        price_ceiling,
        lightning,
        transport,
        source_ip,
        last_admission_refusal,
        min_admission_cost_msat,
        invoices,
        session_manager,
        identity,
    )
    .await;
}

/// Service invoices wait for the receiver's recovery acknowledgement. Admission
/// quotes use their separate path and do not require a session yet.
async fn service_session_ready(sessions: &SessionManager, peer: &NodeId) -> bool {
    sessions.has_session(peer).await
        && !sessions.awaiting_confirmation(peer).await
        && !sessions.needs_renegotiation(peer).await
}

#[allow(clippy::too_many_arguments)]
async fn handle_invoice_requested(
    peer_id: &NodeId,
    request_id: &str,
    amount_msat: u64,
    purpose: &str,
    pricing: &Arc<dyn PricingEngine>,
    price_ceiling: &ConfiguredPriceCeilingCache,
    lightning: &Arc<dyn LightningProvider>,
    transport: &Arc<NoiseTransport>,
    source_ip: std::net::IpAddr,
    refusals: &mut crate::invoice_refusals::RefusalLimits,
    min_admission_cost_msat: u64,
    invoices: &mut crate::peer_invoices::PeerInvoiceBook,
    session_manager: &SessionManager,
    identity: &NodeIdentity,
) {
    // Only the dedicated path may issue call-block-purpose invoices.
    if purpose.starts_with(konsensus_core::payloads::call::CALL_BLOCK_INVOICE_PREFIX) {
        send_invoice_refusal(transport, peer_id, request_id, konsensus_api::invoice_refusal::CALL_BLOCK_UNPAYABLE).await;
        return;
    }
    // Nor a generic invoice for a call-bound hangup: it must be bound.
    if purpose.starts_with(konsensus_core::payloads::call::CALL_HANGUP_INVOICE_PREFIX) {
        send_invoice_refusal(transport, peer_id, request_id, konsensus_api::invoice_refusal::INVOICE_UNAVAILABLE).await;
        return;
    }
    if !service_session_ready(session_manager, peer_id).await {
        if refusals.permit(source_ip, tokio::time::Instant::now()) {
            send_invoice_refusal(transport, peer_id, request_id, konsensus_api::invoice_refusal::SESSION_HANDOVER).await;
        }
        return;
    }
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut issued = invoices.try_issue(peer_id, std::time::Instant::now(), now_unix);
    // At its cap, a peer whose earlier sends failed would wait for expiry.
    // Free a paid slot or replace a stale unpaid invoice first.
    if issued == Err(crate::peer_invoices::InvoiceLimit::PeerOutstanding)
        && crate::peer_invoices::make_room_for_peer(
            invoices,
            lightning.as_ref(),
            peer_id,
            std::time::Instant::now(),
            now_unix,
        )
        .await
    {
        // Making room took this request's rate slot; do not charge it twice.
        issued = invoices.try_issue_reserved(peer_id, now_unix);
    }
    if let Err(limit) = issued {
        debug!(peer = %peer_id, %request_id, ?limit, "refusing peer invoice request");
        if refusals.permit(source_ip, tokio::time::Instant::now()) {
            send_invoice_refusal(transport, peer_id, request_id, limit.reason()).await;
        }
        return;
    }
    // Empty and below-floor requests are refused before pricing or the wallet.
    // A price-ceiling miss or a failed create_invoice keeps the rate slot.
    let mut rollback_rate = || invoices.rollback_issue(peer_id);
    if amount_msat == 0 {
        rollback_rate();
        if refusals.permit(source_ip, tokio::time::Instant::now()) {
            send_invoice_refusal(
                transport,
                peer_id,
                request_id,
                konsensus_api::invoice_refusal::INVOICE_UNAVAILABLE,
            )
            .await;
        }
        return;
    }
    // Refuse sub-floor requests before any pricing or wallet work.
    let floor = konsensus_core::gate::price_with_floor_msat(0, min_admission_cost_msat);
    if amount_msat < floor {
        rollback_rate();
        if refusals.permit(source_ip, tokio::time::Instant::now()) {
            send_invoice_refusal(
                transport,
                peer_id,
                request_id,
                konsensus_api::invoice_refusal::BELOW_ADMISSION_FLOOR,
            )
            .await;
        }
        return;
    }
    // A request naming its service is priced locally for that kind; only a
    // legacy request falls back to this node's highest configured price.
    let service_kind = konsensus_core::gate::parse_service_invoice_purpose(purpose);
    let lookup = async {
        match service_kind {
            Some(kind) => pricing.get_price_msat(kind).await.map_err(|_| "konsensus:price_unavailable"),
            None => price_ceiling.get(pricing.clone()).await,
        }
    };
    let ceiling = match tokio::time::timeout(std::time::Duration::from_secs(5), lookup).await {
        Ok(Ok(ceiling)) => ceiling,
        _ => {
            if refusals.permit(source_ip, tokio::time::Instant::now()) {
                send_invoice_refusal(
                    transport,
                    peer_id,
                    request_id,
                    "konsensus:price_unavailable",
                )
                .await;
            }
            return;
        }
    };
    // Match the prices advertised to payers and enforced by the payment gate.
    let ceiling = konsensus_core::gate::price_with_floor_msat(ceiling, min_admission_cost_msat);
    // Never return a silently reduced invoice: the sender rejects any amount
    // other than the one it asked for. Tell it to re-quote instead.
    if amount_msat > ceiling {
        if refusals.permit(source_ip, tokio::time::Instant::now()) {
            send_invoice_refusal(transport, peer_id, request_id, konsensus_api::invoice_refusal::PRICE_CHANGED).await;
        }
        return;
    }
    info!(
        peer = %peer_id, %request_id, amount_msat, %purpose,
        "peer requested invoice — creating on our wallet"
    );
    let description = format!("konsensus:{request_id}");
    match lightning
        .create_invoice(
            amount_msat,
            &description,
            crate::peer_invoices::INVOICE_EXPIRY_SECS,
        )
        .await
    {
        Ok(invoice) => {
            let expires_at = invoice
                .created_at
                .saturating_add(u64::from(crate::peer_invoices::INVOICE_EXPIRY_SECS));
            invoices.commit_message(
                *peer_id,
                invoice.payment_hash.clone(),
                invoice.created_at,
                expires_at,
            );
            // Creation can await the wallet while the session changes. Keep its
            // inventory slot, but withhold the invoice until a fresh request.
            if !service_session_ready(session_manager, peer_id).await {
                send_invoice_refusal(transport, peer_id, request_id, konsensus_api::invoice_refusal::SESSION_HANDOVER).await;
                return;
            }
            let payee_binding = invoice_payee_binding(identity, &invoice.bolt11);
            let response = Frame::InvoiceResponse {
                request_id: request_id.to_string(),
                bolt11: invoice.bolt11,
                payment_hash: invoice.payment_hash,
                payee_binding,
            };
            if let Err(e) = transport.send_frame(peer_id, &response).await {
                warn!(peer = %peer_id, %request_id, error = %e, "failed to send invoice response");
            } else {
                info!(peer = %peer_id, %request_id, amount_msat, "sent invoice response — awaiting payment");
            }
        }
        Err(e) => {
            // Only a definite creation failure proves no invoice exists. Any
            // other error may have left one in the wallet: keep its slot.
            if !matches!(e, konsensus_core::traits::lightning::LightningError::InvoiceCreation(_)) {
                invoices.hold_unconfirmed(
                    *peer_id,
                    request_id,
                    now_unix.saturating_add(u64::from(crate::peer_invoices::INVOICE_EXPIRY_SECS)),
                );
            }
            warn!(
                peer = %peer_id, %request_id, error = %e,
                "failed to create invoice for peer request — sending error to peer"
            );
            if !refusals.permit(source_ip, tokio::time::Instant::now()) {
                return;
            }
            let error_frame = invoice_error_frame(request_id, e);
            if let Err(send_err) = transport.enqueue_control_frame(peer_id, &error_frame).await {
                warn!(peer = %peer_id, %request_id, error = %send_err, "failed to send invoice error frame");
            }
        }
    }
}

/// Highest price this node will currently quote. A peer invoice cannot exceed it.
async fn configured_price_ceiling(pricing: &dyn PricingEngine) -> Result<u64, &'static str> {
    const CATEGORIES: [KindCategory; 9] = [
        KindCategory::Communication,
        KindCategory::StructuredData,
        KindCategory::FilesMedia,
        KindCategory::Collaboration,
        KindCategory::RealTimeSignaling,
        KindCategory::WebContent,
        KindCategory::Storage,
        KindCategory::Control,
        KindCategory::AppExtension,
    ];
    const OVERRIDES: [u16; 2] = [
        konsensus_core::kind::KIND_LONGFORM,
        konsensus_core::kind::KIND_CALL_INVITE,
    ];
    let mut ceiling = 0u64;
    let mut priced = false;
    for category in CATEGORIES {
        if let Ok(price) = pricing.get_category_price_msat(category).await {
            priced = true;
            ceiling = ceiling.max(price);
        }
    }
    for kind in OVERRIDES {
        if let Ok(price) = pricing.get_price_msat(kind).await {
            priced = true;
            ceiling = ceiling.max(price);
        }
    }
    if !priced {
        return Err("konsensus:price_unavailable");
    }
    Ok(ceiling)
}

const MAX_CONCURRENT_PRICE_CEILING_LOOKUPS: usize = 8;

/// Releases a lookup slot on success, error, timeout, or abandonment. Construct
/// before the async block so even an unpolled shared future owns its slot.
struct PriceCeilingLookupPermit(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for PriceCeilingLookupPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

type PriceCeilingLookup =
    futures::future::Shared<futures::future::BoxFuture<'static, Result<u64, &'static str>>>;

/// Coalesces in-flight price-ceiling reads so slow pricing cannot stall the
/// control loop. Completed results are refreshed on the next request: pricing
/// engines own their freshness policy, and a stale cap can truncate a valid
/// newly advertised price. At most [`MAX_CONCURRENT_PRICE_CEILING_LOOKUPS`] lookups run at
/// once; additional callers fail fast with `konsensus:price_unavailable`.
pub(crate) struct ConfiguredPriceCeilingCache {
    lookup: tokio::sync::Mutex<Option<PriceCeilingLookup>>,
    active: Arc<std::sync::atomic::AtomicUsize>,
}

impl ConfiguredPriceCeilingCache {
    pub(crate) fn new() -> Self {
        Self {
            lookup: tokio::sync::Mutex::new(None),
            active: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    async fn get(&self, pricing: Arc<dyn PricingEngine>) -> Result<u64, &'static str> {
        use futures::FutureExt;
        use std::sync::atomic::Ordering;
        use std::time::Duration;

        let lookup = {
            let mut slot = self.lookup.lock().await;
            let refresh = match slot.as_ref() {
                None => true,
                Some(lookup) => match lookup.peek() {
                    Some(_) => true,
                    None => lookup.strong_count() == Some(1),
                },
            };
            if refresh {
                // Drop an abandoned lookup before reserving its replacement.
                *slot = None;
                if self.active.fetch_add(1, Ordering::SeqCst)
                    >= MAX_CONCURRENT_PRICE_CEILING_LOOKUPS
                {
                    self.active.fetch_sub(1, Ordering::SeqCst);
                    return Err("konsensus:price_unavailable");
                }
                let permit = PriceCeilingLookupPermit(self.active.clone());
                *slot = Some(
                    async move {
                        let _permit = permit;
                        let ceiling = tokio::time::timeout(
                            Duration::from_secs(5),
                            configured_price_ceiling(pricing.as_ref()),
                        )
                        .await
                        .map_err(|_| "konsensus:price_unavailable")??;
                        Ok(ceiling)
                    }
                    .boxed()
                    .shared(),
                );
            }
            slot.as_ref()
                .expect("price ceiling lookup initialized")
                .clone()
        };
        lookup.await
    }
}

fn invoice_error_frame(
    request_id: &str,
    error: konsensus_core::traits::lightning::LightningError,
) -> Frame {
    Frame::InvoiceError {
        request_id: request_id.into(),
        reason: invoice_refusal_reason(error).into(),
    }
}

/// Only fixed protocol codes may leave the node; backend details stay local.
fn invoice_refusal_reason(
    error: konsensus_core::traits::lightning::LightningError,
) -> &'static str {
    use konsensus_api::invoice_refusal::{CHAIN_UNAVAILABLE, NOT_SYNCED};
    use konsensus_core::traits::lightning::LightningError;
    match error {
        LightningError::NotReady => NOT_SYNCED,
        LightningError::StatelessQuoteUnsupported => "stateless_quote_unsupported",
        LightningError::PaymentNotDispatched(reason) if reason == "disk_low" => "disk_low",
        LightningError::ChainSourceUnavailable { .. } => CHAIN_UNAVAILABLE,
        _ => konsensus_api::invoice_refusal::INVOICE_UNAVAILABLE,
    }
}

/// One entry shared by every admission request, independent of pricing mode.
/// The future coalesces in-flight reads (including failures); only successful
/// heights are reused for 60 seconds. The next caller retries a failed read.
/// Pending reads abandoned by all callers are discarded, as are overdue results.
type HeightLookup = futures::future::Shared<
    futures::future::BoxFuture<
        'static,
        Result<(u64, tokio::time::Instant, std::time::Instant), &'static str>,
    >,
>;

struct ReadinessHeightCache {
    chain: Arc<dyn ChainProvider>,
    lookup: tokio::sync::Mutex<Option<HeightLookup>>,
}

impl ReadinessHeightCache {
    fn new(chain: Arc<dyn ChainProvider>) -> Self {
        Self {
            chain,
            lookup: tokio::sync::Mutex::new(None),
        }
    }

    async fn get(&self) -> Result<(u64, std::time::Instant), &'static str> {
        use futures::FutureExt;
        use konsensus_api::invoice_refusal::CHAIN_UNAVAILABLE;
        use std::time::Duration;

        let lookup = {
            let mut slot = self.lookup.lock().await;
            let refresh = match slot.as_ref() {
                None => true,
                Some(lookup) => match lookup.peek() {
                    Some(Err(_)) => true,
                    Some(Ok((_, fetched_at, _))) => fetched_at.elapsed() >= Duration::from_secs(60),
                    // The slot owns one handle; callers clone only under this
                    // lock. With no other handle, every waiter has cancelled.
                    None => lookup.strong_count() == Some(1),
                },
            };
            if refresh {
                let chain = self.chain.clone();
                *slot = Some(
                    async move {
                        let observed_at = std::time::Instant::now();
                        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                        let height = tokio::time::timeout_at(deadline, chain.get_block_height())
                            .await
                            .map_err(|_| CHAIN_UNAVAILABLE)?
                            .map_err(|_| CHAIN_UNAVAILABLE)?;
                        let fetched_at = tokio::time::Instant::now();
                        // Timeout polls the response first. A delayed poll can
                        // therefore return success even after its deadline.
                        if height == 0 || fetched_at >= deadline {
                            return Err(CHAIN_UNAVAILABLE);
                        }
                        Ok((height, fetched_at, observed_at))
                    }
                    .boxed()
                    .shared(),
                );
            }
            slot.as_ref().expect("height lookup initialized").clone()
        };
        let (height, _, observed_at) = lookup.await?;
        // A reused height is only as good as its tip: past the source's age
        // bound it is dropped, and the next caller reads the tip again.
        if !self.chain.tip_is_fresh().await {
            *self.lookup.lock().await = None;
            return Err(CHAIN_UNAVAILABLE);
        }
        Ok((height, observed_at))
    }
}

/// Bounded payment preparation only: no invoice is issued until chain data is
/// usable. Fixed refusal codes never expose backend URLs, credentials or errors.
async fn prepare_admission_invoice(
    pricing: &dyn konsensus_core::traits::pricing::PricingEngine,
    readiness_height: &ReadinessHeightCache,
    lightning: &dyn LightningProvider,
    request_id: &str,
    attempt_end: u64,
    min_admission_cost_msat: u64,
) -> Result<(konsensus_core::traits::lightning::Invoice, u64, String), &'static str> {
    use konsensus_api::invoice_refusal::{CHAIN_UNAVAILABLE, NOT_SYNCED};
    let price = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (height, observed_at) = readiness_height.get().await?;
        if !readiness_height.chain.is_synced_with_height(height).await {
            return Err(NOT_SYNCED);
        }
        pricing
            .get_price_msat_with_chain_height(ADMISSION_INVOICE_KIND, height, observed_at)
            .await
            .map_err(|error| match error {
                konsensus_core::traits::pricing::PricingError::ChainUnavailable(_) => {
                    CHAIN_UNAVAILABLE
                }
                _ => "konsensus:price_unavailable",
            })
    })
    .await
    .map_err(|_| CHAIN_UNAVAILABLE)??;
    let (admission, message) =
        konsensus_core::introduction::first_contact_prices(price, min_admission_cost_msat);
    let description = format!("konsensus:{request_id}:message={message}");
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let expiry = attempt_end
        .saturating_sub(unix)
        .saturating_sub(5)
        .min(u32::MAX as u64) as u32;
    if expiry == 0 {
        return Err("konsensus:quote_expired");
    }
    let invoice = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        lightning.create_stateless_invoice(admission, &description, expiry),
    )
    .await
    .map_err(|_| "konsensus:invoice_unavailable")?
    .map_err(invoice_refusal_reason)?;
    Ok((invoice, admission, description))
}

/// Refuse a peer's invoice request out loud: nothing is created on our wallet,
/// and the peer learns why at once instead of waiting out its request timeout.
async fn send_invoice_refusal(
    transport: &Arc<NoiseTransport>,
    peer_id: &NodeId,
    request_id: &str,
    reason: &str,
) {
    let refusal = Frame::InvoiceError {
        request_id: request_id.to_string(),
        reason: reason.to_string(),
    };
    if let Err(e) = transport.enqueue_control_frame(peer_id, &refusal).await {
        warn!(peer = %peer_id, %request_id, error = %e, "failed to send invoice refusal");
    }
}

/// A peer answered one of our invoice requests with `InvoiceError`.
///
/// A peer we have not been paid by is still heard when the request was sent to
/// that same peer (the binding in [`konsensus_api::invoice_refusal`]): it can
/// only end our own request early, which it could do anyway by never answering.
/// That is how a sender learns that a recipient now requires admission again.
/// Returns true only for a pre-payment drop, for anonymous aggregate counting.
async fn handle_invoice_error_received(
    peer_id: &NodeId,
    request_id: &str,
    reason: &str,
    privileged: bool,
    invoice_requests: &tokio::sync::Mutex<
        std::collections::HashMap<String, tokio::sync::oneshot::Sender<InvoiceRequestOutcome>>,
    >,
) -> bool {
    let bound_quote = request_id.starts_with(&format!("v1:{peer_id}:"))
        && reason == "stateless_quote_unsupported";
    let bound = konsensus_api::invoice_refusal::record(request_id, peer_id, reason);
    if !privileged && !bound_quote && !bound {
        return true;
    }
    warn!(
        peer = %peer_id, %request_id, reason = %konsensus_message::wire::sanitized_peer_reason(reason),
        "peer reported invoice creation error — failing compose"
    );
    let mut requests = invoice_requests.lock().await;
    // First-contact IDs embed the intended recipient. A different connected
    // peer cannot cancel that request, even if it knows the correlation ID.
    if request_id.starts_with("v1:") && !request_id.starts_with(&format!("v1:{peer_id}:")) {
        return false;
    }
    if let Some(sender) = requests.remove(request_id) {
        let _ = sender.send(Err(InvoiceResponseError {
            recipient: *peer_id,
            reason: reason.into(),
        }));
    }
    false
}

/// Our identity's binding of the Lightning key `bolt11` pays, carried with the
/// invoice so the payer can check the payee is ours. `None` (logged) when it
/// cannot be made; a payer then refuses the invoice unless its owner allows
/// unbound payees.
fn invoice_payee_binding(identity: &NodeIdentity, bolt11: &str) -> Option<InvoicePayeeBinding> {
    let ln_pubkey = match bolt11.parse::<lightning_invoice::Bolt11Invoice>() {
        Ok(invoice) => invoice.recover_payee_pub_key().to_string(),
        Err(e) => {
            warn!(error = %e, "own invoice does not parse; sending it without a payee binding");
            return None;
        }
    };
    match lightning_binding::sign(identity, &ln_pubkey) {
        Ok(sig) => Some(InvoicePayeeBinding { ln_pubkey, sig_hex: hex::encode(sig) }),
        Err(e) => {
            warn!(error = %e, "cannot sign own invoice payee; sending it without a payee binding");
            None
        }
    }
}

async fn handle_invoice_response(
    peer_id: &NodeId,
    request_id: &str,
    bolt11: String,
    payment_hash: String,
    payee_binding: Option<InvoicePayeeBinding>,
    invoice_requests: &tokio::sync::Mutex<
        std::collections::HashMap<String, tokio::sync::oneshot::Sender<InvoiceRequestOutcome>>,
    >,
) {
    info!(peer = %peer_id, %request_id, "received invoice response from peer");
    let mut requests = invoice_requests.lock().await;
    if let Some(sender) = requests.remove(request_id) {
        let data = InvoiceResponseData {
            payee_binding,
            recipient: *peer_id,
            bolt11,
            payment_hash,
        };
        if sender.send(Ok(data)).is_err() {
            warn!(%request_id, "invoice response receiver already dropped (timeout?)");
        }
    } else {
        warn!(peer = %peer_id, %request_id, "received invoice response for unknown request_id");
    }
}

async fn handle_peer_exchange_request(peer_id: &NodeId, transport: &Arc<NoiseTransport>) {
    let _ = transport
        .enqueue_control_frame(
            peer_id,
            &Frame::PeerExchangeRefused {
                reason: "peer_exchange_requires_quote_and_payment".into(),
            },
        )
        .await;
}

async fn handle_peer_exchange_received(
    peer_id: &NodeId,
    peers: Vec<konsensus_message::wire::PeerExchangeEntry>,
    our_node_id: NodeId,
    peer_registry: &tokio::sync::RwLock<PeerRegistry>,
    last_peer_exchange: &mut std::collections::HashMap<NodeId, tokio::time::Instant>,
) {
    if let Some(last) = last_peer_exchange.get(peer_id) {
        if last.elapsed() < PEER_EXCHANGE_COOLDOWN {
            warn!(
                peer = %peer_id,
                "peer exchange response throttled (cooldown {}s)",
                PEER_EXCHANGE_COOLDOWN.as_secs()
            );
            return;
        }
    }
    last_peer_exchange.insert(*peer_id, tokio::time::Instant::now());

    if peers.len() > MAX_PEER_EXCHANGE_ENTRIES {
        warn!(
            peer = %peer_id,
            count = peers.len(),
            max = MAX_PEER_EXCHANGE_ENTRIES,
            "peer exchange too large — truncating"
        );
    }
    let peers_to_process = &peers[..peers.len().min(MAX_PEER_EXCHANGE_ENTRIES)];
    info!(
        peer = %peer_id,
        count = peers_to_process.len(),
        "received peer exchange — storing discovered peers"
    );

    let mut registry = peer_registry.write().await;
    let mut added = 0u32;
    for entry in peers_to_process {
        if entry.node_id == our_node_id {
            continue;
        }
        if !is_routable_peer_addr(&entry.addr) {
            warn!(
                peer = %peer_id,
                addr = %entry.addr,
                "skipping peer-exchange entry with non-routable address"
            );
            continue;
        }
        // B2 (PEX authority): a PeerExchange suggestion is DISCOVERY, not
        // admission. Store the endpoint in the registry's `discovered` set — it
        // holds NO gate authority and never enters the whitelist. A privileged
        // peer can no longer inject admitted NodeIds via PEX; promotion to
        // admitted requires a settled payment or an explicit operator action.
        if !registry.is_known(&entry.node_id) {
            registry.add_discovered(konsensus_message::peer::PeerEntry {
                node_id: entry.node_id,
                addr: entry.addr,
                label: entry.label.clone(),
                auto_connect: false,
            });
            added += 1;
        }
    }
    if added > 0 {
        info!(added, "stored discovered (not admitted) peers");
    }
}

/// Returns `true` if `addr` is a publicly-routable peer address worth storing
/// from a peer-exchange entry.
///
/// Rejects a zero port, loopback, unspecified, multicast and broadcast, plus
/// RFC1918 private / link-local / documentation IPv4 and ULA (`fc00::/7`) /
/// link-local (`fe80::/10`) IPv6. A hostile peer must not be able to poison our
/// registry with non-routable addresses that we would then re-serve to others.
fn is_routable_peer_addr(addr: &std::net::SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr.ip() {
        std::net::IpAddr::V4(ip) => {
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_documentation())
        }
        std::net::IpAddr::V6(ip) => {
            let seg0 = ip.segments()[0];
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || is_unique_local
                || is_link_local)
        }
    }
}

/// Handle a peer's Lightning pubkey announcement.
///
/// Returns the canonical key when the peer's identity signed it; that key is
/// stored as [`PeerLightningKey::Verified`] and replaces any earlier binding
/// (a rotation). A well-formed key without a signature comes from a peer that
/// predates signed bindings: it is recorded as [`PeerLightningKey::Unsigned`],
/// replacing any earlier entry, so the payer refuses it with a fixed reason.
/// A malformed key or a signature that does not verify is recorded as
/// [`PeerLightningKey::Unsigned`] too, replacing any earlier entry, a verified
/// one included: the announcement comes from the peer's own authenticated
/// session, so it means the peer no longer stands behind the earlier key.
///
/// The key is recorded as proven (`peer_ln_key_proofs`) only when its binding
/// verified and `ln_key_sig` is that key's proof naming this peer
/// (`konsensus_lightning::key_proof`). A bound announcement of another key
/// without its proof removes the earlier proof, and so does an unpayable one.
/// A bound announcement of the SAME, already proven key without a (valid)
/// proof keeps it: the holder's wallet may fail one signature (the 1 s route
/// hop refresh signs again), and that must not unprove a key it proved. The
/// proof does not change what is paid.
async fn handle_lightning_info_received(
    peer_id: &NodeId,
    ln_pubkey: &str,
    identity_sig: &[u8],
    ln_key_sig: &str,
    peer_ln_pubkeys: &Arc<tokio::sync::Mutex<std::collections::HashMap<NodeId, PeerLightningKey>>>,
    peer_ln_key_proofs: &Arc<tokio::sync::Mutex<std::collections::HashMap<NodeId, String>>>,
) -> Option<String> {
    // Validate compressed pubkey format: 66 hex chars, starts with 02 or 03.
    if let Err(e) = lightning_binding::canonical_ln_pubkey(ln_pubkey) {
        warn!(
            peer = %peer_id,
            len = ln_pubkey.len(),
            error = %e,
            "received invalid Lightning pubkey; it will not be paid until the peer advertises a valid one"
        );
        record_unpayable(peer_id, peer_ln_pubkeys, peer_ln_key_proofs).await;
        return None;
    }

    if identity_sig.is_empty() {
        warn!(
            peer = %peer_id,
            "peer advertised a Lightning key without an identity signature; it will not be paid until the peer updates"
        );
        record_unpayable(peer_id, peer_ln_pubkeys, peer_ln_key_proofs).await;
        return None;
    }

    match lightning_binding::verify(peer_id, ln_pubkey, identity_sig) {
        Ok(key) => {
            let proven = key_proof::verify(peer_id, &key, ln_key_sig);
            if !proven && !ln_key_sig.is_empty() {
                warn!(peer = %peer_id, "Lightning key proof does not verify; the key is not recorded as proven");
            }
            // Both maps under the key map's lock, then the proof map's, so a
            // reader never sees a proof for another key than the verified one.
            let mut keys = peer_ln_pubkeys.lock().await;
            let mut proofs = peer_ln_key_proofs.lock().await;
            keys.insert(*peer_id, PeerLightningKey::Verified(key.clone()));
            if proven {
                proofs.insert(*peer_id, key.clone());
            } else if proofs.get(peer_id).is_some_and(|held| *held != key) {
                // A proof covers only the key it was made for.
                proofs.remove(peer_id);
            }
            debug!(
                peer = %peer_id,
                proven,
                "stored identity-bound peer Lightning key for keysend"
            );
            Some(key)
        }
        Err(e) => {
            warn!(
                peer = %peer_id,
                error = %e,
                "rejected Lightning key binding; refusing to pay this peer until it advertises a valid one"
            );
            record_unpayable(peer_id, peer_ln_pubkeys, peer_ln_key_proofs).await;
            None
        }
    }
}

/// A peer whose latest Lightning announcement we could not accept is not paid.
/// Record `Unsigned` (every payment path refuses it), replacing any earlier
/// entry, and drop any proof. A verified key is not kept: only the peer's own
/// authenticated session sends these frames, and its latest one says it no
/// longer stands behind that key. Leaving the entry absent would mean the
/// unbound invoice path, which is only for peers that never advertise a key.
async fn record_unpayable(
    peer_id: &NodeId,
    peer_ln_pubkeys: &Arc<tokio::sync::Mutex<std::collections::HashMap<NodeId, PeerLightningKey>>>,
    peer_ln_key_proofs: &Arc<tokio::sync::Mutex<std::collections::HashMap<NodeId, String>>>,
) {
    let mut keys = peer_ln_pubkeys.lock().await;
    let mut proofs = peer_ln_key_proofs.lock().await;
    keys.insert(*peer_id, PeerLightningKey::Unsigned);
    proofs.remove(peer_id);
}

/// Allowed legacy free-gossip kinds.
///
/// Empty by design: free gossip is disabled until paid broadcast semantics
/// land on the normal UKM payment-gated path.
const GOSSIP_ALLOWED_KINDS: &[u16] = &[];

/// Handle an incoming legacy gossip message: validate policy, then re-broadcast.
///
/// Free gossip is currently disabled. If legacy kinds are explicitly re-enabled
/// for a closed deployment, they are:
/// 1. Recipient-checked (must be Broadcast)
/// 2. Kind-restricted (only allowed gossip types)
/// 3. Deduplicated, rate-limited, and time-bounded (GossipValidator)
/// 4. Structurally validated (message ID, ciphertext, payment proof)
/// 5. Ed25519 signature-verified (sender's public key)
/// 6. Re-broadcast to all peers except sender
async fn handle_gossip_received(
    from_peer: NodeId,
    envelope: konsensus_core::UkmEnvelope,
    gossip_validator: &konsensus_gossip::GossipValidator,
    transport: &Arc<NoiseTransport>,
    audit_log: &Arc<AuditLog>,
    ws_broadcast: &broadcast::Sender<Arc<konsensus_api::state::WsMessage>>,
) {
    let sender = envelope.sender;
    let msg_id = envelope.id;
    let kind = envelope.kind;

    // 1. Check recipient is Broadcast
    if !matches!(
        envelope.recipient,
        konsensus_core::types::Recipient::Broadcast
    ) {
        warn!(
            from = %from_peer,
            sender = %sender,
            msg_id = %msg_id,
            "gossip message has non-broadcast recipient — rejecting"
        );
        return;
    }

    // 2. Check kind is allowed for gossip
    if !GOSSIP_ALLOWED_KINDS.contains(&kind) {
        warn!(
            from = %from_peer,
            sender = %sender,
            kind,
            "gossip message has disallowed kind — rejecting"
        );
        return;
    }

    // 2b. Reject oversized gossip payloads — the API enforces 64 KB but a
    //     malicious peer could send up to MAX_FRAME_SIZE (16 MiB) via direct
    //     Noise connection.  Without this check every connected peer would
    //     re-broadcast the oversized frame, amplifying bandwidth consumption.
    const MAX_GOSSIP_RELAY_PAYLOAD: usize = 65_536;
    if envelope.ciphertext.len() > MAX_GOSSIP_RELAY_PAYLOAD {
        warn!(
            from = %from_peer,
            sender = %sender,
            msg_id = %msg_id,
            payload_len = envelope.ciphertext.len(),
            max = MAX_GOSSIP_RELAY_PAYLOAD,
            "gossip payload too large — rejecting"
        );
        return;
    }

    // 3. Verify envelope integrity (message ID, ciphertext, payment proof)
    if let Err(e) = envelope.validate() {
        warn!(
            from = %from_peer,
            sender = %sender,
            msg_id = %msg_id,
            error = %e,
            "gossip envelope validation failed"
        );
        return;
    }

    // 4. Verify Ed25519 signature BEFORE dedup/rate-limit — forged messages
    //    must not consume dedup store space or rate-limit quota, as a
    //    malicious peer could otherwise poison the dedup store with invalid
    //    signatures and exhaust the legitimate sender's rate-limit budget.
    {
        let verifying_key = match sender.to_verifying_key() {
            Ok(k) => k,
            Err(e) => {
                warn!(
                    from = %from_peer,
                    sender = %sender,
                    msg_id = %msg_id,
                    error = %e,
                    "gossip sender has invalid Ed25519 key — rejecting"
                );
                return;
            }
        };
        let signable = envelope.signable_bytes();
        let ed_sig = envelope.signature.to_ed25519();
        if let Err(e) = verifying_key.verify(&signable, &ed_sig) {
            warn!(
                from = %from_peer,
                sender = %sender,
                msg_id = %msg_id,
                error = %e,
                "gossip Ed25519 signature verification failed — rejecting"
            );
            return;
        }
    }

    // 5. Validate deduplication, freshness, rate limit — only after
    //    signature is verified to prevent dedup store poisoning.
    if let Err(e) = gossip_validator.validate(&msg_id, &sender, envelope.timestamp) {
        debug!(
            from = %from_peer,
            sender = %sender,
            msg_id = %msg_id,
            error = %e,
            "gossip validation failed"
        );
        return;
    }

    info!(
        from = %from_peer,
        sender = %sender,
        msg_id = %msg_id,
        kind,
        "accepted gossip message — re-broadcasting"
    );

    audit_log.record(
        "gossip_received",
        &sender.to_hex(),
        Some(serde_json::json!({
            "from_peer": from_peer.to_hex(),
            "kind": kind,
            "message_id": msg_id.to_hex(),
        })),
    );

    // 6. Broadcast to WebSocket clients — gossip payload is public data, so
    //    we pass the ciphertext as plaintext (it's unencrypted JSON).
    let plaintext = String::from_utf8(envelope.ciphertext.clone()).ok();
    if let Err(e) = ws_broadcast.send(Arc::new(konsensus_api::state::WsMessage {
        envelope: envelope.clone(),
        plaintext,
    })) {
        debug!(error = %e, "no WebSocket clients connected for gossip broadcast");
    }

    // 7. Re-broadcast to all connected peers EXCEPT the one we received from.
    //    Serialize the frame once and use send_raw_frame to avoid redundant
    //    JSON serialization per peer (N peers = 1 serialize, not N).
    let gossip_frame = Frame::Gossip(Box::new(envelope));
    let frame_bytes = match gossip_frame.to_bytes() {
        Ok(b) => b,
        Err(e) => {
            warn!(msg_id = %msg_id, error = %e, "failed to serialize gossip frame for re-broadcast");
            return;
        }
    };
    let connected_peers = transport.connected_peers().await;
    let mut forwarded = 0u32;
    for peer_id in &connected_peers {
        if *peer_id == from_peer {
            continue; // Don't echo back to sender
        }
        if let Err(e) = transport.send_raw_frame(peer_id, &frame_bytes).await {
            debug!(
                peer = %peer_id,
                error = %e,
                "failed to forward gossip to peer"
            );
        } else {
            forwarded = forwarded.saturating_add(1);
        }
    }

    debug!(
        msg_id = %msg_id,
        forwarded,
        total_peers = connected_peers.len(),
        "gossip re-broadcast complete"
    );
}


/// Call-block requests share the service-invoice book with every other
/// admitted peer request. Strangers still get only the admission refusal.
#[allow(clippy::too_many_arguments)]
async fn handle_call_block_invoice_requested(
    peer_id: &NodeId,
    request_id: &str,
    amount_msat: u64,
    purpose: &str,
    privileged: bool,
    storage: &dyn konsensus_storage::Storage,
    pricing: &dyn konsensus_core::traits::pricing::PricingEngine,
    session_manager: &SessionManager,
    lightning: &dyn LightningProvider,
    min_admission_cost_msat: u64,
    transport: &Arc<NoiseTransport>,
    source_ip: std::net::IpAddr,
    refusals: &mut crate::invoice_refusals::RefusalLimits,
    invoices: &mut crate::peer_invoices::PeerInvoiceBook,
    identity: &NodeIdentity,
) {
    if !privileged {
        if refusals.permit(source_ip, tokio::time::Instant::now()) {
            send_invoice_refusal(
                transport,
                peer_id,
                request_id,
                konsensus_api::invoice_refusal::ADMISSION_REQUIRED,
            )
            .await;
        }
        return;
    }
    match prepare_call_block_invoice(
        storage,
        pricing,
        session_manager,
        peer_id,
        purpose,
        amount_msat,
        request_id,
        lightning,
        min_admission_cost_msat,
        invoices,
    )
    .await
    {
        Ok(invoice) => {
            let payee_binding = invoice_payee_binding(identity, &invoice.bolt11);
            let response = Frame::InvoiceResponse {
                request_id: request_id.to_string(),
                bolt11: invoice.bolt11,
                payment_hash: invoice.payment_hash,
                payee_binding,
            };
            let _ = transport.send_frame(peer_id, &response).await;
        }
        Err(reason) => {
            if refusals.permit(source_ip, tokio::time::Instant::now()) {
                send_invoice_refusal(transport, peer_id, request_id, reason).await;
            }
        }
    }
}

/// Refuse before touching the wallet and again after asynchronous creation.
/// No invoice is returned to the caller when the safety margin is exhausted,
/// or while this node has no E2EE session with the caller, or one it is waiting
/// to renegotiate: the block could not be read, so the minute would be paid and
/// not served. The caller pays nothing and may ask again once the session is back.
///
/// The shared invoice book admits the request after those call checks and
/// before the wallet. A successful create is committed with that invoice's own
/// expiry even when a later recheck or binding fails. An ambiguous create keeps
/// a hold for the call-invoice window; only a definite creation failure leaves
/// no outstanding row.
#[allow(clippy::too_many_arguments)]
async fn prepare_call_block_invoice(
    storage: &dyn konsensus_storage::Storage,
    pricing: &dyn konsensus_core::traits::pricing::PricingEngine,
    session_manager: &SessionManager,
    peer: &NodeId,
    purpose: &str,
    amount_msat: u64,
    request_id: &str,
    lightning: &dyn LightningProvider,
    min_admission_cost_msat: u64,
    invoices: &mut crate::peer_invoices::PeerInvoiceBook,
) -> Result<konsensus_core::traits::lightning::Invoice, &'static str> {
    const REFUSED: &str = konsensus_api::invoice_refusal::CALL_BLOCK_UNPAYABLE;
    if lightning
        .disk_status()
        .is_some_and(|status| status.disk_low)
    {
        return Err("disk_low");
    }
    let (call_id, seq) = purpose
        .strip_prefix(calls::CALL_BLOCK_INVOICE_PREFIX)
        .and_then(|s| s.split_once(':'))
        .ok_or(REFUSED)?;
    let seq: u32 = seq.parse().map_err(|_| REFUSED)?;
    // Parse the bounded schema as well as the numeric sequence.
    calls::CallSignal::parse(
        konsensus_core::kind::KIND_CALL_BLOCK,
        &serde_json::json!({"call_id": call_id, "seq": seq}).to_string(),
    )
    .map_err(|_| REFUSED)?;
    // The peer names the amount. Refuse an empty or absurd one before the
    // wallet sees it. A block is still only admitted later, at this node's price.
    if amount_msat == 0 || amount_msat > calls::MAX_CALL_BLOCK_INVOICE_MSAT {
        return Err(REFUSED);
    }
    let validate = async || {
        if !service_session_ready(session_manager, peer).await {
            warn!(
                peer = %peer,
                "no readable E2EE session with the caller; call block invoice refused"
            );
            return Err(REFUSED);
        }
        konsensus_api::calls::validate_call_block_invoice(storage, peer, call_id, seq)
            .await.map_err(|_| REFUSED)
    };
    validate().await?;
    // A delivery quote may honour an earlier settled payment, but cannot
    // authorize a new minute invoice at an old (or caller-selected) price.
    // Checked before the binding cap and the invoice book, so a stale price uses no quota.
    let current_price = pricing
        .get_price_msat(konsensus_core::kind::KIND_CALL_BLOCK)
        .await
        .map_err(|_| REFUSED)?;
    let current_price =
        konsensus_core::gate::call_minute_price_msat(current_price, min_admission_cost_msat);
    if amount_msat != current_price {
        return Err(konsensus_api::invoice_refusal::CALL_PRICE_CHANGED);
    }
    // The binding cap is what stops a repeat from filling the wallet. Check it
    // before create_invoice: recording the hash afterwards cannot un-mint one.
    let outstanding = storage
        .call_block_invoice_count(peer, call_id, seq)
        .await
        .map_err(|_| REFUSED)?;
    if outstanding >= calls::MAX_CALL_BLOCK_INVOICES {
        return Err(REFUSED);
    }
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if let Err(limit) = invoices.try_issue(peer, std::time::Instant::now(), now_unix) {
        debug!(
            peer = %peer,
            %request_id,
            ?limit,
            "refusing call-block invoice request"
        );
        return Err(limit.reason());
    }
    let invoice = match lightning
        .create_invoice(
            amount_msat,
            &format!("konsensus:{request_id}"),
            calls::CALL_BLOCK_INVOICE_EXPIRY_SECS,
        )
        .await
    {
        Ok(invoice) => {
            // Account before binding. A later validation or storage failure
            // must not drop a wallet invoice that already exists.
            let expires_at = invoice
                .created_at
                .saturating_add(u64::from(invoice.expiry_secs));
            invoices.commit(*peer, invoice.payment_hash.clone(), expires_at);
            invoice
        }
        Err(error) => {
            // Only InvoiceCreation proves the wallet stored nothing.
            if !matches!(error, LightningError::InvoiceCreation(_)) {
                invoices.hold_unconfirmed(
                    *peer,
                    request_id,
                    now_unix.saturating_add(u64::from(calls::CALL_BLOCK_INVOICE_EXPIRY_SECS)),
                );
            }
            return Err(invoice_refusal_reason(error));
        }
    };
    let retain_until = validate().await?;
    let hash: [u8; 32] = hex::decode(&invoice.payment_hash)
        .map_err(|_| REFUSED)?
        .try_into()
        .map_err(|_| REFUSED)?;
    storage
        .record_call_block_invoice(peer, call_id, seq, &hash, retain_until)
        .await
        .map_err(|_| REFUSED)?;
    // Storage can take time too. Never publish after the stop-early margin.
    validate().await?;
    Ok(invoice)
}

/// A call-bound hangup invoice: issued only while the call is live here for
/// this pair, so a hangup for a call this node already ended is never paid.
/// With the switch off nothing is issued (this node does not advertise it).
#[allow(clippy::too_many_arguments)]
async fn handle_call_hangup_invoice_requested(
    peer_id: &NodeId,
    request_id: &str,
    amount_msat: u64,
    purpose: &str,
    privileged: bool,
    enabled: bool,
    storage: &dyn konsensus_storage::Storage,
    pricing: &dyn konsensus_core::traits::pricing::PricingEngine,
    session_manager: &SessionManager,
    lightning: &dyn LightningProvider,
    min_admission_cost_msat: u64,
    transport: &Arc<NoiseTransport>,
    source_ip: std::net::IpAddr,
    refusals: &mut crate::invoice_refusals::RefusalLimits,
    invoices: &mut crate::peer_invoices::PeerInvoiceBook,
    identity: &NodeIdentity,
) {
    let result = if !enabled {
        Err(konsensus_api::invoice_refusal::INVOICE_UNAVAILABLE)
    } else if !privileged {
        Err(konsensus_api::invoice_refusal::ADMISSION_REQUIRED)
    } else {
        prepare_call_hangup_invoice(
            storage, pricing, session_manager, peer_id, purpose, amount_msat, request_id,
            lightning, min_admission_cost_msat, invoices,
        )
        .await
    };
    match result {
        Ok(invoice) => {
            let payee_binding = invoice_payee_binding(identity, &invoice.bolt11);
            let response = Frame::InvoiceResponse {
                request_id: request_id.to_string(),
                bolt11: invoice.bolt11,
                payment_hash: invoice.payment_hash,
                payee_binding,
            };
            let _ = transport.send_frame(peer_id, &response).await;
        }
        Err(reason) => {
            if refusals.permit(source_ip, tokio::time::Instant::now()) {
                send_invoice_refusal(transport, peer_id, request_id, reason).await;
            }
        }
    }
}

/// Check the call before the wallet and again before publishing. The amount
/// must be above zero, at least the admission floor, and exactly this node's
/// current kind-403 price: a caller-chosen lower amount is never invoiced. A call that is not live here
/// for this pair is answered `call_hangup_ended`: the sender pays nothing.
/// The invoice is bound to the peer and call in the call invoice bindings
/// (slot [`calls::HANGUP_INVOICE_SEQ`]) before it is returned, and carries
/// the short call-invoice expiry.
#[allow(clippy::too_many_arguments)]
async fn prepare_call_hangup_invoice(
    storage: &dyn konsensus_storage::Storage,
    pricing: &dyn konsensus_core::traits::pricing::PricingEngine,
    session_manager: &SessionManager,
    peer: &NodeId,
    purpose: &str,
    amount_msat: u64,
    request_id: &str,
    lightning: &dyn LightningProvider,
    min_admission_cost_msat: u64,
    invoices: &mut crate::peer_invoices::PeerInvoiceBook,
) -> Result<konsensus_core::traits::lightning::Invoice, &'static str> {
    use konsensus_api::invoice_refusal as refusal;
    if lightning.disk_status().is_some_and(|status| status.disk_low) {
        return Err("disk_low");
    }
    let (call_id, sender) = calls::parse_hangup_invoice_purpose(purpose).ok_or(refusal::INVOICE_UNAVAILABLE)?;
    let validate = async || {
        match konsensus_api::calls::validate_call_hangup_invoice(storage, peer, &call_id, sender).await {
            Ok(retain_until) => Ok(retain_until),
            Err(calls::CallRefusal::Invalid(_)) => Err(refusal::INVOICE_UNAVAILABLE),
            Err(_) => Err(refusal::CALL_HANGUP_ENDED),
        }
    };
    validate().await?;
    // The hangup could not be read without a session: the sender keeps its
    // money and may ask again once the session is back.
    if !service_session_ready(session_manager, peer).await {
        return Err(refusal::SESSION_HANDOVER);
    }
    let floor = konsensus_core::gate::price_with_floor_msat(0, min_admission_cost_msat);
    if amount_msat == 0 || amount_msat < floor {
        return Err(refusal::BELOW_ADMISSION_FLOOR);
    }
    let price = pricing
        .get_price_msat(konsensus_core::kind::KIND_CALL_HANGUP)
        .await
        .map_err(|_| "konsensus:price_unavailable")?;
    if amount_msat != konsensus_core::gate::price_with_floor_msat(price, min_admission_cost_msat) {
        return Err(refusal::PRICE_CHANGED);
    }
    // The binding cap bounds how many invoices one call's hangup may hold, so
    // retries and repeated requests for that hangup cannot fill the wallet.
    // It reuses the limit each call block has; at most one hangup is admitted.
    // This count is only an early refusal before the wallet: the cap itself is
    // enforced atomically by `record_call_block_invoice` (one conditional
    // insert; an advisory lock on Postgres), and an invoice that loses that
    // race is never returned to the peer.
    let outstanding = storage
        .call_block_invoice_count(peer, &call_id, calls::HANGUP_INVOICE_SEQ)
        .await
        .map_err(|_| refusal::INVOICE_UNAVAILABLE)?;
    if outstanding >= calls::MAX_CALL_BLOCK_INVOICES {
        return Err(refusal::INVOICE_LIMITED);
    }
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if let Err(limit) = invoices.try_issue(peer, std::time::Instant::now(), now_unix) {
        debug!(peer = %peer, %request_id, ?limit, "refusing call hangup invoice request");
        return Err(limit.reason());
    }
    let invoice = match lightning
        .create_invoice(amount_msat, &format!("konsensus:{request_id}"), calls::CALL_BLOCK_INVOICE_EXPIRY_SECS)
        .await
    {
        Ok(invoice) => {
            let expires_at = invoice.created_at.saturating_add(u64::from(invoice.expiry_secs));
            invoices.commit(*peer, invoice.payment_hash.clone(), expires_at);
            invoice
        }
        Err(error) => {
            if !matches!(error, LightningError::InvoiceCreation(_)) {
                invoices.hold_unconfirmed(
                    *peer,
                    request_id,
                    now_unix.saturating_add(u64::from(calls::CALL_BLOCK_INVOICE_EXPIRY_SECS)),
                );
            }
            return Err(invoice_refusal_reason(error));
        }
    };
    let retain_until = validate().await?;
    let hash: [u8; 32] = hex::decode(&invoice.payment_hash)
        .map_err(|_| refusal::INVOICE_UNAVAILABLE)?
        .try_into()
        .map_err(|_| refusal::INVOICE_UNAVAILABLE)?;
    storage
        .record_call_block_invoice(peer, &call_id, calls::HANGUP_INVOICE_SEQ, &hash, retain_until)
        .await
        .map_err(|_| refusal::INVOICE_UNAVAILABLE)?;
    // The call may have ended while the wallet and storage worked.
    validate().await?;
    Ok(invoice)
}

#[cfg(test)]
#[path = "tests/session_handler.rs"]
mod tests;

/// Two-node fixtures start "after a first admission": the sender then holds
/// the contact's price table from that exchange. Compose never quotes its
/// own price for a peer, so a reconnect scenario seeds the table it would
/// have learned.
#[cfg(test)]
pub(crate) async fn seed_contact_prices(
    cache: &konsensus_pricing::PeerPriceCache,
    peer: NodeId,
    contact_pricing: &dyn konsensus_core::traits::pricing::PricingEngine,
    height: u64,
) {
    // Exactly the table the contact publishes (`build_price_table`): every
    // own-tariff kind under its key, or, for a contact on an older release,
    // a call kind only when it differs and never long-form, so a sender
    // still asks such a contact for long-form.
    let mut prices = konsensus_pricing::peer_prices::build_price_table(contact_pricing).await;
    // The fixtures also held the storage category's price; keep it.
    let storage = konsensus_core::kind::KindCategory::Storage;
    let price = contact_pricing.get_category_price_msat(storage).await.unwrap();
    prices.insert(konsensus_pricing::peer_prices::category_to_string(storage), price);
    cache.update(peer, prices, height, 0, 0.0).await;
}

#[cfg(test)]
#[path = "tests/reconnect_two_node.rs"]
mod reconnect_two_node;

#[cfg(test)]
#[path = "tests/budgeted_reconnect_two_node.rs"]
mod budgeted_reconnect_two_node;

#[cfg(test)]
#[path = "tests/paid_first_contact_two_node.rs"]
mod paid_first_contact_two_node;


#[cfg(test)]
#[path = "tests/session_race_two_node.rs"]
mod session_race_two_node;

#[cfg(test)]
#[path = "tests/sim_many_nodes.rs"]
mod sim_many_nodes;

/// Hops travel only with the announcing frame's own key proof. A frame that
/// keeps an earlier proof (same key, no valid proof this time) withdraws the
/// peer's hops and never adds any: its list is taken as empty.
async fn learn_announced_route_hops(
    peer: &NodeId,
    verified: Option<&str>,
    ln_key_sig: &str,
    hops: &[konsensus_core::traits::lightning::RouteHop],
    keys: &tokio::sync::Mutex<std::collections::HashMap<NodeId, PeerLightningKey>>,
    proofs: &tokio::sync::Mutex<std::collections::HashMap<NodeId, String>>,
    lightning: &Arc<dyn LightningProvider>,
) {
    let carried = verified.is_some_and(|key| key_proof::verify(peer, key, ln_key_sig));
    let hops = if carried { hops } else { &[] };
    learn_contact_route_hops(peer, hops, keys, proofs, lightning).await;
}

/// Every hop ends implicitly at this peer's proven key. Without a proven key
/// (never proven, or proven for another key) this identity's old share is
/// cleared even when its identity binding still verifies.
async fn learn_contact_route_hops(
    peer: &NodeId,
    hops: &[konsensus_core::traits::lightning::RouteHop],
    keys: &tokio::sync::Mutex<std::collections::HashMap<NodeId, PeerLightningKey>>,
    proofs: &tokio::sync::Mutex<std::collections::HashMap<NodeId, String>>,
    lightning: &Arc<dyn LightningProvider>,
) {
    let proven = konsensus_api::state::proven_ln_key(peer, keys, proofs).await;
    lightning
        .learn_contact_route_hops(peer, proven.as_deref(), hops)
        .await;
}
