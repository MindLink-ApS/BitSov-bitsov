//! Shared application state — passed to all handlers via Axum's state extractor.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

use serde::Serialize;
use tokio::sync::{broadcast, oneshot, RwLock};

use konsensus_core::gate::PaymentGate;
use konsensus_core::identity::NodeIdentity;
pub use konsensus_core::lightning_binding::PeerLightningKey;
use konsensus_core::traits::chain::ChainProvider;
use konsensus_core::traits::lightning::LightningProvider;
use konsensus_core::traits::pricing::PricingEngine;
use konsensus_core::traits::transport::MessageTransport;
use konsensus_core::types::{MessageId, NodeId};
use konsensus_core::UkmEnvelope;
use konsensus_crypto::{PlaintextCacheCipher, SessionManager};
use konsensus_message::PeerRegistry;
use konsensus_pricing::PeerPriceCache;
use konsensus_routing::RoutingTable;
use konsensus_storage::Storage;

use crate::audit::AuditLog;
use crate::rate_limit::RateLimiter;

/// A message broadcast to WebSocket clients.
///
/// Contains the full UKM envelope (for verification/metadata) plus the
/// decrypted plaintext when available. The node decrypts incoming messages
/// using the Double Ratchet session — plaintext is only delivered over the
/// local (127.0.0.1) WebSocket connection.
#[derive(Debug, Clone, Serialize)]
pub struct WsMessage {
    /// The full UKM envelope (ciphertext, signature, payment proof, etc.).
    #[serde(flatten)]
    pub envelope: UkmEnvelope,

    /// Decrypted plaintext (UTF-8 content). `None` if the message could
    /// not be decrypted (e.g., no E2EE session established yet).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plaintext: Option<String>,
}

/// Delivery status update broadcast to WebSocket clients.
///
/// Sent when a `MessageAck` or `MessageReject` is received from a peer,
/// allowing the frontend to update message delivery indicators in real time
/// instead of showing static/decorative checkmarks.
#[derive(Debug, Clone, Serialize)]
pub struct WsDeliveryStatus {
    /// Discriminator field so the frontend can distinguish this from messages.
    #[serde(rename = "type")]
    pub event_type: &'static str,
    /// The message ID this status update applies to (hex-encoded).
    pub message_id: String,
    /// Delivery status: `"delivered"`, transient `"rejected"`, or terminal `"failed_paid"`.
    pub status: String,
    /// Reason for a transient rejection or terminal paid failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Volatile message and status state owned by one node. AppState clones share this state;
/// independently constructed nodes and restarted nodes start with empty caches.
#[derive(Default)]
pub struct MessageRuntime {
    pub(crate) admission_ledger: Mutex<crate::handlers::messages::AdmissionLedger>,
    pub(crate) admission_locks: Mutex<HashMap<NodeId, Arc<tokio::sync::Mutex<()>>>>,
    pub(crate) eager_offers: Mutex<konsensus_message::EagerOfferLimiter>,
    pub(crate) admission_quotes: Mutex<HashMap<NodeId, crate::handlers::messages::CachedQuote>>,
    pub(crate) operation_locks: Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
    pub(crate) resend_paces: Mutex<HashMap<String, crate::handlers::messages::operations::Pace>>,
    pub(crate) held_admission: tokio::sync::Mutex<()>,
    /// Sends waiting now for a session that cannot send yet, per contact.
    pub(crate) session_waits: Mutex<HashMap<NodeId, usize>>,
    /// The one block height read the status polls share.
    pub(crate) shown_height: crate::shown_height::ShownHeight,
    /// When the blocks an open approved payment waits for were made.
    pub(crate) block_times: crate::block_times::BlockTimes,
    /// Held while approved payments are looked up one after the other: the
    /// operation whose turn was last.
    pub(crate) payment_look_ups: Arc<tokio::sync::Mutex<Option<String>>>,
    /// Whether this run has looked for the ledger rows of payments that an earlier
    /// version reserved money for without naming them.
    pub(crate) old_payments_linked: std::sync::atomic::AtomicBool,
    /// Direct payments this run is making now, by ledger key, and how many requests
    /// for each: only the task that makes one says how it ended.
    pub(crate) direct_running: Mutex<HashMap<String, usize>>,
    /// Held while an invoice is looked for in the box's records and claimed, so
    /// two payments of one invoice cannot both pass (`payments::once`).
    pub(crate) invoice_claims: tokio::sync::Mutex<()>,
    /// The payments of invoices this run is making now, by the id of their claim.
    pub(crate) invoices_under_way: Mutex<std::collections::HashSet<String>>,
    /// The payment hashes on record when this run first paid an invoice.
    pub(crate) old_payment_hashes: tokio::sync::Mutex<Option<crate::handlers::payments::once::OldHashes>>,
}

/// Shared state for the API server.
///
/// All fields are `Arc`-wrapped so cloning is cheap (required by Axum).
#[derive(Clone)]
pub struct AppState {
    /// Per-node admission, quote, operation and held-delivery coordination.
    pub message_runtime: Arc<MessageRuntime>,
    pub starter: crate::handlers::starter_channel::StarterSettings,
    /// The node's cryptographic identity.
    pub identity: Arc<NodeIdentity>,

    /// Storage backend.
    pub storage: Arc<dyn Storage>,

    /// Lightning provider.
    pub lightning: Arc<dyn LightningProvider>,

    /// Chain data provider.
    pub chain: Arc<dyn ChainProvider>,

    /// Pricing engine.
    pub pricing: Arc<dyn PricingEngine>,

    /// Payment gate.
    pub gate: Arc<PaymentGate>,

    /// Peer registry.
    pub peer_registry: Arc<RwLock<PeerRegistry>>,

    /// P2P transport (type-erased for testability).
    pub transport: Arc<dyn MessageTransport>,

    /// E2EE session manager (X3DH + Double Ratchet per peer).
    pub session_manager: Arc<SessionManager>,

    /// JWT signing secret.
    pub jwt_secret: String,

    /// Volatile, quota-limited uploads; never persisted before send.
    pub file_staging: Arc<std::sync::Mutex<crate::file_staging::FileStaging>>,

    /// Single-use authentication challenges.
    ///
    /// `/api/v1/auth/token` must not verify a replayable static string. The
    /// challenge endpoint writes short-lived challenge strings here and token
    /// issuance consumes them exactly once. Each source has a rate limit and a
    /// cap; at the cap that source's oldest challenge is replaced.
    pub auth_challenges: Arc<crate::auth_challenge::AuthChallenges>,

    /// Client pairing and owner-approved elevation (#76).
    ///
    /// `None` on a node with no data directory (and in tests that do not
    /// exercise pairing): the `/pair/*` routes are then **absent** from the
    /// router rather than mounted-and-failing, and a token carrying a pairing
    /// binding is refused because nothing can verify it. Never a fallback to
    /// "binding not checked".
    pub pairing: Option<Arc<crate::pairing::PairingService>>,

    /// Whether CORS is enabled.
    pub cors_enabled: bool,

    /// Whether unauthenticated operator liveness probes are enabled.
    ///
    /// This gates cheap probe-only routes such as `/api/v1/preflight`.
    /// Full health, user state, payments, peers, and chain data remain behind
    /// their existing handlers and auth/network controls.
    pub operator_probes_enabled: bool,

    /// Whether mnemonic restore/reveal routes are mounted.
    ///
    /// These routes are valid only when the API is controlled by the same user
    /// who owns the mnemonic. Operator/relay contexts must leave them absent
    /// from the router, not merely protected by auth.
    pub sensitive_identity_routes_enabled: bool,

    /// Whether the running identity was derived with a non-empty BIP-39 passphrase.
    /// Only this flag is shared with the API, never the configured secret.
    pub has_identity_passphrase: bool,

    /// Broadcast channel for real-time WebSocket notifications.
    /// Messages include decrypted plaintext when E2EE session is available.
    pub ws_broadcast: broadcast::Sender<Arc<WsMessage>>,

    /// Callee invite waits, shared by receive, paired fetch and stream delivery.
    pub call_devices: Arc<crate::calls::devices::Devices>,

    /// Broadcast channel for delivery status updates (ack/reject).
    ///
    /// Separate from `ws_broadcast` to avoid changing the existing message
    /// format. The frontend distinguishes these events by the `type` field.
    pub ws_delivery_broadcast: broadcast::Sender<Arc<WsDeliveryStatus>>,

    /// Per-IP rate limiter.
    pub rate_limiter: Arc<RateLimiter>,

    /// Dedicated strict rate limiter for mnemonic (seed) read-back.
    ///
    /// The global `rate_limiter` is tuned for ordinary API traffic (hundreds
    /// of requests per second) and is keyed per source IP. That is far too
    /// loose to throttle attempts to exfiltrate the recovery seed. This
    /// limiter is keyed per authenticated actor and allows only a handful of
    /// reveal attempts per minute, bounding brute-force of the re-auth gate
    /// even when the caller already holds a valid JWT (HARD-9).
    pub mnemonic_reveal_limiter: Arc<RateLimiter>,

    /// Audit log for security-relevant events.
    pub audit_log: Arc<AuditLog>,

    /// Node startup time (for uptime calculation).
    pub started_at: Instant,

    /// Content directory for sovereign browser pages.
    /// `None` if the web content server is disabled.
    pub content_dir: Option<PathBuf>,

    /// Default price per page in millisatoshi for the web content server.
    /// `None` if the web content server is disabled.
    pub web_page_price_msat: Option<u64>,

    /// Cached pricing tables from connected peers.
    ///
    /// Used by the compose endpoint to pay the exact price a recipient
    /// requires, preventing pricing mismatch rejections in heterogeneous
    /// networks (Principle 5: chain-aware message pricing — see ADR-027).
    pub peer_prices: Arc<PeerPriceCache>,

    /// Synaptic routing table for adaptive routing metrics.
    pub routing: Arc<RoutingTable>,

    /// Node data directory (e.g. `~/.konsensus/`).
    ///
    /// Used by identity endpoints that need to write config/mnemonic files
    /// (e.g. the recovery/restore flow).
    pub data_dir: Option<PathBuf>,

    /// Embedded LDK storage directory beside the configured mnemonic, which can
    /// differ from `data_dir`. Read-only owner journal diagnostics; never a
    /// request-supplied path. `None` for backends without local recovery.
    pub recovery_dir: Option<PathBuf>,

    /// Durable-backup directory (`backup.scb_dir`) holding the rotated
    /// `scb-latest.aes` channel-state snapshot and the `whitelist-latest.aes`
    /// sidecar. Read by the one-click exit-bundle endpoint (X1) to attach the
    /// node's encrypted channel-state recovery artifact. `None` disables SCB
    /// attachment (the bundle still carries a freshly-sealed whitelist).
    pub backup_dir: Option<PathBuf>,

    /// Cipher for decrypting cached message plaintext at rest.
    ///
    /// Used by the message plaintext API endpoint to decrypt cached
    /// content that was stored by the message receive handler.
    pub plaintext_cipher: Option<Arc<PlaintextCacheCipher>>,

    /// Tracks send timestamps for outgoing messages.
    ///
    /// Used for STDP (Spike-Timing-Dependent Plasticity) latency measurement
    /// in the synaptic routing protocol. When a message is sent, its ID and
    /// the current `Instant` are recorded. When the ack arrives, the elapsed
    /// time is computed and fed into `RoutingTable::record_success()` for
    /// Hebbian learning with latency bonus.
    pub send_timestamps: Arc<tokio::sync::Mutex<HashMap<MessageId, Instant>>>,

    /// Lightning keys of connected peers (for keysend payments).
    ///
    /// Populated when a peer sends a `Frame::LightningInfo` after the
    /// federation handshake. Only a key whose identity-key signature verified
    /// is stored as [`PeerLightningKey::Verified`]; a key advertised without
    /// one (an older peer) is recorded as [`PeerLightningKey::Unsigned`] so
    /// `create_payment_proof()` refuses to pay that contact with a fixed
    /// reason instead of paying an unbound destination. Keysend only ever
    /// targets a verified key; a peer with no entry is paid via the
    /// invoice-request round-trip.
    pub peer_ln_pubkeys: Arc<tokio::sync::Mutex<HashMap<NodeId, PeerLightningKey>>>,

    /// Lightning keys whose holder proved it names the peer's identity
    /// (`konsensus_lightning::key_proof`), by peer identity.
    ///
    /// Written only together with `peer_ln_pubkeys`, under its lock and
    /// then this one (always in that order): an entry is the key of the
    /// peer's latest announcement whose identity binding and key proof both
    /// verified, and every other announcement removes it. Paying a contact
    /// does not read it. Read through [`AppState::proven_ln_key`], which
    /// returns a key only while it is also the peer's verified key.
    pub peer_ln_key_proofs: Arc<tokio::sync::Mutex<HashMap<NodeId, String>>>,

    /// Lightning backend name (e.g. "lnbits", "mock", "void").
    ///
    /// Used by the health endpoint to communicate the active Lightning
    /// backend to the frontend so it can show appropriate warnings for
    /// simulated wallets.
    pub lightning_backend: String,

    /// Chain backend name (e.g. "esplora", "mock").
    ///
    /// Used by the health endpoint to verify that the real Esplora chain
    /// backend is active (not mock). Critical for E7 verification.
    pub chain_backend: String,

    /// Gossip protocol validator for status/metrics queries.
    ///
    /// `None` if the gossip protocol is not initialized (e.g., in tests).
    pub gossip_validator: Option<Arc<konsensus_gossip::GossipValidator>>,

    /// Pending invoice requests — maps request_id to a oneshot sender.
    ///
    /// When the compose handler needs to pay a recipient, it:
    /// 1. Generates a unique request_id
    /// 2. Inserts a oneshot::Sender here
    /// 3. Sends Frame::RequestInvoice to the peer
    /// 4. Awaits the oneshot::Receiver (with timeout)
    ///
    /// When the node receives Frame::InvoiceResponse via ControlEvent, it
    /// removes the matching entry and sends the bolt11 string through the
    /// oneshot channel, unblocking the compose handler.
    pub invoice_requests:
        Arc<tokio::sync::Mutex<HashMap<String, oneshot::Sender<InvoiceRequestOutcome>>>>,

    /// K1: the network and peer endpoint this node signs into its
    /// introduction (`GET /api/v1/introduction`). Default: none offered.
    pub introduction: crate::handlers::introduction::IntroductionSettings,

    /// Front-door card store (owner-published signed card).
    pub front_door: crate::handlers::front_door::FrontDoorStore,

    /// K1 slice 2: the owner's sponsoring policy (`[sponsor]`). Off by default.
    pub sponsor: crate::handlers::sponsor::SponsorPolicy,

    /// UDP port of this node's STUN binding responder (`[calls] stun_listen`),
    /// reported to the owner in `/status`. `None`: not running (default).
    pub stun_port: Option<u16>,

    /// Owner-configured cap for outgoing calls (1..=240, default 60).
    pub max_call_minutes: u16,

    /// `[calls] call_reply_free_v1`, off by default. When on, this node sends
    /// an answer or a declined hangup at no charge to a peer that advertises
    /// it, and accepts those replies at no charge to its own ringing offers.
    pub call_reply_free: bool,

    /// `[calls] call_hangup_invoice_v1`, off by default. When on, this node
    /// pays a hangup of a live call only through an invoice the peer issues
    /// for that call (to a peer that advertises it), and issues such invoices.
    pub call_hangup_invoice: bool,

    /// `[payments] allow_unbound_invoice_payee`, off by default. When on, a
    /// contact's invoice that carries no identity-signed payee binding is
    /// paid (logged and counted) instead of refused. Nothing else is relaxed.
    /// A compatibility switch: the owner decides when it is removed.
    pub allow_unbound_invoice_payee: bool,

    /// Validated `[network] stun_server` as `host:port` (no `stun:` prefix),
    /// used for `/status` `stun_url` when the node's own responder has no
    /// dialable public host. `None` when unset or invalid at config load.
    pub configured_stun_server: Option<String>,

    /// Where the seed lives, reported to the owner in `/status`
    /// (`docs/protocol/REMOTE-SIGNER.md` §2).
    pub custody_mode: crate::custody::CustodyMode,

    /// The node's call media router (M6 N2), behind the owner media socket
    /// `GET /api/v1/calls/:call_id/media`. `None` (tests, or a node without
    /// a router) makes the socket answer 503 rather than route nothing.
    pub call_media: Option<Arc<dyn crate::call_media::CallMediaPort>>,
}

/// Authenticated terminal result of an invoice request.
pub type InvoiceRequestOutcome = Result<InvoiceResponseData, InvoiceResponseError>;
#[derive(Debug)]
pub struct InvoiceResponseError {
    pub recipient: NodeId,
    pub reason: String,
}

/// Data returned via the invoice request oneshot channel.
#[derive(Debug, Clone)]
pub struct InvoiceResponseData {
    /// Authenticated Noise peer that supplied this invoice.
    pub recipient: NodeId,
    /// BOLT11 payment request string from the recipient's wallet.
    pub bolt11: String,
    /// Payment hash (hex) from the recipient's invoice.
    pub payment_hash: String,
    /// The recipient's identity-signed binding of the invoice's payee key,
    /// when it sent one. Checked against the contact being paid, never
    /// against `recipient`.
    pub payee_binding: Option<konsensus_message::wire::InvoicePayeeBinding>,
}

impl AppState {
    /// The peer's Lightning key, only if it is the peer's verified key and
    /// its holder proved it names this peer's identity. `None` for a peer
    /// that sent no proof, a proof that did not verify, or no verified key.
    pub async fn proven_ln_key(&self, peer: &NodeId) -> Option<String> {
        proven_ln_key(peer, &self.peer_ln_pubkeys, &self.peer_ln_key_proofs).await
    }

    /// [`Self::proven_ln_key`] for every peer at once, read under one hold of
    /// both locks (verified keys, then proofs).
    pub async fn proven_ln_keys(&self) -> HashMap<NodeId, String> {
        let keys = self.peer_ln_pubkeys.lock().await;
        let proofs = self.peer_ln_key_proofs.lock().await;
        proofs
            .iter()
            .filter(|(peer, proven)| {
                keys.get(*peer).and_then(PeerLightningKey::verified) == Some(proven.as_str())
            })
            .map(|(peer, proven)| (*peer, proven.clone()))
            .collect()
    }

    /// Build the whitelist as a HashSet for the payment gate.
    ///
    /// Clones the registry's internally cached whitelist set (kept in sync on
    /// every peer add/remove) rather than rebuilding it from scratch. Callers on
    /// the per-message hot path should instead borrow the cached set directly via
    /// `PeerRegistry::whitelist_set` to avoid even this clone (see HARD-11).
    pub async fn whitelist_set(&self) -> HashSet<NodeId> {
        self.peer_registry.read().await.whitelist_set().clone()
    }
}

/// Shared proof check for the session dispatcher and AppState. Lock order is
/// always verified keys, then proofs, matching announcement updates.
pub async fn proven_ln_key(
    peer: &NodeId,
    keys: &tokio::sync::Mutex<HashMap<NodeId, PeerLightningKey>>,
    proofs: &tokio::sync::Mutex<HashMap<NodeId, String>>,
) -> Option<String> {
    let keys = keys.lock().await;
    let proofs = proofs.lock().await;
    match (
        keys.get(peer).and_then(PeerLightningKey::verified),
        proofs.get(peer),
    ) {
        (Some(verified), Some(proven)) if verified == proven => Some(proven.clone()),
        _ => None,
    }
}
