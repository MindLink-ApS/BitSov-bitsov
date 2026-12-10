//! NoiseTransport — Noise_XX encrypted TCP transport implementing [`MessageTransport`].
//!
//! This is the primary transport for the BitSov network. Each peer connection
//! is a Noise_XX-encrypted TCP stream with federation handshake authentication.
//!
//! # Connection lifecycle
//!
//! 1. TCP connect
//! 2. Noise_XX three-message handshake (mutual X25519 authentication)
//! 3. Federation handshake (Hello/HelloAck — Ed25519 identity binding + whitelist check)
//! 4. Bidirectional encrypted message exchange
//! 5. Graceful disconnect or TCP drop

mod connection;
mod control_reply;
use control_reply::Connection;
mod cookie;
mod edge;
mod handshake;
mod media_ingress;
mod messaging;
mod supervisor;

pub use cookie::CookieMode;
pub use edge::DosEdgeConfig;

/// A fresh ingress-cookie secret, for integration tests that check where it
/// comes from. Not part of the API; built only with the `test-support` feature.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn __fresh_cookie_secret() -> [u8; 32] {
    *cookie::fresh_secret()
}
pub use messaging::Standing;

// Re-export internal helpers that sibling submodules access via `super::`.
// handshake::connect_to_peer does `use super::{PeerConnection, spawn_reader_task}` —
// spawn_reader_task lives in messaging but must be findable via the parent module.
use messaging::spawn_reader_task;

// Only needed by the test module (use super::* brings in items from this namespace).
#[cfg(test)]
use handshake::verify_identity_binding;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use konsensus_core::envelope::UkmEnvelope;
use konsensus_core::identity::NodeIdentity;
use konsensus_core::traits::transport::{ConnectedPeerInfo, MessageTransport, TransportError};
use konsensus_core::types::NodeId;
use konsensus_crypto::noise::NoiseSession;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(test)]
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex, RwLock};
use tracing::{debug, info, instrument, warn};

use crate::wire::{Capability, Frame, SovereigntyTier, WireError, MAX_FRAME_SIZE};

/// What a connection established at its handshake, stamped on the session frames it
/// carries. It is captured when the reader starts, so an event keeps describing the
/// connection its frame arrived on, whatever has replaced that connection since.
///
/// This records what the peer presented. It says nothing about whether the key is
/// the one this NodeId has used before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionContext {
    /// When the connection finished its handshake; see `connected_since`.
    pub generation: Instant,
    /// The X25519 key from the peer's Hello, already checked to be the Noise remote
    /// static key and signed by the NodeId. `None` if it was not available, which
    /// callers must treat as a failed check.
    pub hello_key: Option<[u8; 32]>,
    /// What the peer advertised in its Hello.
    pub capabilities: Vec<Capability>,
}

/// Control events from the transport layer to the application layer.
///
/// These carry session management frames and connection lifecycle notifications
/// that the transport can't handle alone — it doesn't have access to the
/// `SessionManager` (which lives in `konsensus-crypto`).
///
/// The application layer spawns a handler task that receives these events and
/// orchestrates E2EE session establishment (X3DH → Double Ratchet) automatically.
#[derive(Debug)]
pub enum ControlEvent {
    /// A new peer connection was established (federation handshake complete).
    /// Triggers automatic prekey bundle exchange for E2EE session setup.
    PeerConnected {
        /// The authenticated peer's NodeId.
        peer_id: NodeId,
        /// M1b: whether this connection is whitelist-privileged. In `Whitelist`
        /// mode this is always `true` (byte-identical to pre-M1b). In `PriceOpen`
        /// a stranger connects `false`; the session handler then refrains from
        /// volunteering X3DH/onboarding until the peer pays (promote-on-paid).
        privileged: bool,
        /// When the announced connection finished its handshake. A privileged
        /// announcement onboards only that connection: the session handler
        /// ignores it once `connected_since` names a newer one.
        connected_at: Instant,
    },

    /// Peer offered their prekey bundle for X3DH session establishment.
    PrekeyOffer {
        /// The peer who sent the bundle.
        peer_id: NodeId,
        /// Serialized `SerializablePrekeyBundle` (JSON value).
        bundle: serde_json::Value,
        /// M1b: privileged tag stamped from `conn.privileged` by the reader.
        /// `false` => the session handler DROPS this state-mutating frame.
        privileged: bool,
        /// The connection this frame arrived on.
        connection: Arc<ConnectionContext>,
        /// When the reader took the frame off that connection, before any queueing.
        received_at: Instant,
    },

    /// Peer initiated an E2EE session (X3DH initiator → responder).
    SessionInit {
        /// The peer who initiated.
        peer_id: NodeId,
        /// Serialized `SerializableSessionInit` (JSON value).
        init_data: serde_json::Value,
        /// M1b: privileged tag stamped from `conn.privileged` by the reader.
        /// `false` => the session handler DROPS this durable-session frame.
        privileged: bool,
        /// The connection this frame arrived on.
        connection: Arc<ConnectionContext>,
    },

    /// Peer acknowledged E2EE session establishment.
    SessionAck {
        /// The peer who acknowledged.
        peer_id: NodeId,
        /// M1b: privileged tag stamped from `conn.privileged` by the reader.
        /// `false` => the session handler DROPS this session-state frame.
        privileged: bool,
        /// The connection this frame arrived on.
        connection: Arc<ConnectionContext>,
    },

    /// Peer sent a ratchet initialization message (initiator → acceptor).
    ///
    /// The acceptor must decrypt this to initialize their sending chain.
    RatchetInit {
        /// The peer who sent the ratchet init.
        peer_id: NodeId,
        /// Ratchet-encrypted payload.
        payload: Vec<u8>,
        /// M1b: privileged tag stamped from `conn.privileged` by the reader.
        /// `false` => the session handler DROPS this ratchet-state frame.
        privileged: bool,
        /// The connection this frame arrived on.
        connection: Arc<ConnectionContext>,
    },

    /// Peer acknowledged receipt of a message.
    MessageAcked {
        paid_until_ms: Option<u64>,
        /// Recipient had already durably accepted the paid envelope.
        duplicate: bool,
        /// The peer who acknowledged.
        peer_id: NodeId,
        /// The acknowledged message ID.
        message_id: konsensus_core::types::MessageId,
        /// Bought on this receiving connection: `privileged || admission_paid`.
        /// Completion requires a matching dispatched outbox entry. Only bought
        /// replies may update routing weight; unmatched unbought replies are refused.
        privileged: bool,
    },

    /// Peer rejected a message (e.g., payment gate failure).
    MessageRejected {
        /// The peer who rejected.
        peer_id: NodeId,
        /// The rejected message ID.
        message_id: konsensus_core::types::MessageId,
        /// Reason for rejection.
        reason: String,
        /// Bought on this receiving connection: `privileged || admission_paid`.
        /// Completion requires a matching dispatched outbox entry. Only bought
        /// replies may update routing weight; unmatched unbought replies are refused.
        privileged: bool,
    },

    /// Peer announced their pricing table.
    ///
    /// Sent after federation handshake completes, and whenever pricing changes.
    /// The receiver should cache this and use it when composing messages to
    /// this peer, to avoid pricing mismatch rejections.
    PriceTableReceived {
        /// The peer who announced.
        peer_id: NodeId,
        /// Prices per kind category in millisatoshis.
        prices: std::collections::HashMap<String, u64>,
        /// Block height at which prices were computed.
        block_height: u64,
        /// How many blocks this table is valid for (0 = until replaced).
        valid_blocks: u32,
        /// Plasticity trust discount offered to us by this peer (0.0 to 0.5).
        trust_discount: f64,
        /// M1b: privileged tag stamped from `conn.privileged` by the reader.
        /// `false` => the session handler DROPS this so an unprivileged stranger
        /// cannot poison our cached view of a peer's price surface before paying.
        privileged: bool,
    },

    /// Peer queried our price for a specific message kind.
    PriceQueryReceived {
        /// The peer who queried.
        peer_id: NodeId,
        /// The kind they want to price.
        kind: u16,
        /// M1b: privileged tag stamped from `conn.privileged` by the reader.
        /// `false` => the session handler DROPS the query so a stranger learns
        /// nothing about our price surface before paying (info-disclosure floor).
        privileged: bool,
    },

    /// Peer responded with a price for a queried kind.
    PriceResponseReceived {
        /// The peer who responded.
        peer_id: NodeId,
        /// The kind that was priced.
        kind: u16,
        /// Required price in millisatoshis.
        price_msat: u64,
        /// Block height at which price was computed.
        block_height: u64,
        /// M1b: privileged tag stamped from `conn.privileged` by the reader.
        /// `false` => the session handler DROPS this so a stranger cannot seed our
        /// price cache with a fabricated quote before paying.
        privileged: bool,
    },

    /// Peer requested our known peer list for discovery.
    ///
    /// The application layer should respond with a curated list of peers
    /// that have opted in to discovery (respecting Principle 3: closed mesh).
    PeerExchangeRequested {
        /// The peer who requested.
        peer_id: NodeId,
        /// M1b: privileged tag stamped from `conn.privileged` by the reader.
        /// `false` => the session handler DROPS the request so we never leak the
        /// peer registry (mesh topology / social graph) to an unpaid stranger.
        privileged: bool,
    },

    /// Porch metadata requests require admission; replies require correlation.
    PorchQuote { peer_id: NodeId, frame: Box<Frame>, privileged: bool, source_ip: std::net::IpAddr },

    /// Quote negotiation and paid redemption have their own per-act gate.
    PeerExchangeAct { peer_id: NodeId, frame: Box<Frame> },

    /// Peer shared their known peer list.
    ///
    /// These entries are suggestions only — the node operator or application
    /// must explicitly whitelist them before they can connect (Principle 3).
    PeerExchangeReceived {
        /// The peer who shared.
        peer_id: NodeId,
        /// List of peer entries.
        peers: Vec<crate::wire::PeerExchangeEntry>,
        /// M1b: privileged tag stamped from `conn.privileged` by the reader.
        /// `false` => the session handler DROPS the list so a stranger cannot
        /// inject fabricated peers into our registry before paying.
        privileged: bool,
    },

    /// Peer requested a Lightning invoice (they want to pay us).
    ///
    /// The application layer should create an invoice on the local Lightning
    /// wallet and respond with `Frame::InvoiceResponse`.
    InvoiceRequested {
        /// TCP source, supplied by the transport (never caller-controlled metadata).
        source_ip: std::net::IpAddr,
        /// The peer who requested.
        peer_id: NodeId,
        /// Correlation ID for matching request to response.
        request_id: String,
        /// Requested amount in millisatoshis.
        amount_msat: u64,
        /// Purpose description from the requester.
        purpose: String,
        /// M1b: privileged tag stamped from `conn.privileged` by the reader.
        /// `false` => the session handler issues an invoice ONLY for the single
        /// reserved admission purpose (re-priced from the PricingEngine, caller
        /// `amount_msat` ignored); every other unprivileged invoice is DROPPED.
        privileged: bool,
    },

    /// Peer responded with a Lightning invoice we requested.
    ///
    /// The application layer should fulfill the pending oneshot channel
    /// so the compose handler can pay the invoice and attach the proof.
    InvoiceResponseReceived {
        /// The peer who responded.
        peer_id: NodeId,
        /// Correlation ID matching our original request.
        request_id: String,
        /// BOLT11 payment request string.
        bolt11: String,
        /// Payment hash (hex).
        payment_hash: String,
    },

    /// Peer reported an error creating the invoice we requested.
    ///
    /// The application layer should fail the pending compose request
    /// immediately instead of waiting for the 30-second timeout.
    InvoiceErrorReceived {
        /// The peer who reported the error.
        peer_id: NodeId,
        /// Correlation ID matching our original request.
        request_id: String,
        /// Human-readable error reason.
        reason: String,
        /// M1b: privileged tag stamped from `conn.privileged` by the reader.
        /// `false` => the session handler DROPS this so an unprivileged stranger
        /// cannot drive our pending-invoice bookkeeping before paying.
        privileged: bool,
    },

    /// Received a gossip message from a peer.
    ///
    /// Legacy gossip message from a peer.
    ///
    /// Launch-facing nodes reject free gossip until paid broadcast semantics
    /// land on the normal UKM payment-gated path.
    GossipReceived {
        /// The peer who relayed this gossip message to us.
        from_peer: NodeId,
        /// The gossip envelope (sender is the original author, not the relayer).
        envelope: Box<konsensus_core::UkmEnvelope>,
        /// M1b: privileged tag stamped from `conn.privileged` by the reader.
        /// `false` => the session handler DROPS the gossip so an unprivileged
        /// stranger cannot use us for free relay/amplification before paying
        /// (P2). Dead today via empty `GOSSIP_ALLOWED_KINDS`, but M3 re-opens it.
        privileged: bool,
    },

    /// Peer shared their Lightning node pubkey (for keysend payments).
    ///
    /// Sent after federation handshake when the peer advertises
    /// `Capability::Keysend`. Enables the compose flow to use keysend
    /// (spontaneous payment) instead of the invoice-request round-trip,
    /// reducing message compose latency by ~100-200ms.
    StarterRequestReceived {
        peer_id: NodeId,
        frame: Frame,
        privileged: bool,
    },
    StarterStatusReceived {
        peer_id: NodeId,
        frame: Frame,
        privileged: bool,
    },

    LightningInfoReceived {
        /// The peer who shared their Lightning pubkey.
        peer_id: NodeId,
        /// Compressed Lightning node public key (hex, 66 chars).
        ln_pubkey: String,
        /// Dialable Lightning P2P address (`host:port`) for channel opens.
        ln_addr: Option<String>,
        /// Identity-key signature binding `ln_pubkey` to `peer_id`
        /// (`konsensus_core::lightning_binding`). Empty from older peers;
        /// the session handler then records the key as unsigned and the
        /// payer refuses keysend to it.
        identity_sig: Vec<u8>,
        /// M1b: privileged tag stamped from `conn.privileged` by the reader.
        /// `false` => the session handler DROPS this frame so a stranger cannot
        /// drive the durable onboarding write or queue an auto-channel open
        /// (spends our sats) before paying.
        privileged: bool,
    },

    // ── Real-time Signaling (KIND range 400–499) ──────────────────────────

    /// Peer sent a WebRTC call offer (SDP offer).
    CallOfferReceived {
        /// The peer initiating the call.
        peer_id: NodeId,
        /// Unique session identifier.
        session_id: String,
        /// SDP offer string.
        sdp: String,
    },

    /// Peer accepted the call with an SDP answer.
    CallAnswerReceived {
        /// The peer answering the call.
        peer_id: NodeId,
        /// Session ID matching the original `CallOfferReceived`.
        session_id: String,
        /// SDP answer string.
        sdp: String,
    },

    /// Peer sent a trickle ICE candidate.
    IceCandidateReceived {
        /// The peer who sent the candidate.
        peer_id: NodeId,
        /// Session ID of the in-progress call.
        session_id: String,
        /// Serialized ICE candidate.
        candidate: String,
    },

    /// Peer terminated the call.
    CallEndReceived {
        /// The peer who ended the call.
        peer_id: NodeId,
        /// Session ID of the terminated call.
        session_id: String,
        /// Human-readable termination reason.
        reason: String,
    },
}

/// One [`Frame::CallMedia`] a peer sent us (M6 N2). Media has its own
/// channel ([`NoiseTransport::recv_call_media`]) so audio never queues
/// behind control events the session handler is slow to work through.
#[derive(Debug)]
pub struct CallMediaEvent {
    /// The authenticated peer the frame came from.
    pub peer_id: NodeId,
    pub call_id: String,
    pub seq: u32,
    pub data: Vec<u8>,
    /// `privileged || admission_paid` on the receiving connection: a
    /// whitelisted or promoted peer, or one whose admission we settled.
    pub privileged: bool,
}

/// Hold the authenticated identity's queue slot until the router dequeues the
/// frame, including across disconnects and replacement connections.
struct QueuedCallMedia {
    event: CallMediaEvent,
    _slot: tokio::sync::OwnedSemaphorePermit,
}

/// Media frames a reader may hold for the router before dropping the
/// newest: at 50 packets per second per direction this is a few hundred
/// milliseconds across every live call. The reader never blocks on it.
const CALL_MEDIA_CHANNEL_CAPACITY: usize = 512;

/// Longest a media frame waits for the connection's writer (a bulk frame
/// in flight holds it): past this the packet is dropped, never queued.
pub const CALL_MEDIA_WRITE_DEADLINE: Duration = Duration::from_millis(200);

/// Each connection sends a Ping every ten seconds, on both ends, independent
/// of reconnect eligibility. Sending never resets the 30-second read deadline.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Minimum reconnection delay (exponential backoff base).
const RECONNECT_MIN_DELAY: Duration = Duration::from_secs(1);

/// Maximum reconnection delay (exponential backoff cap).
const RECONNECT_MAX_DELAY: Duration = Duration::from_secs(60);

/// Timeout for a single TCP read operation (length prefix + payload).
/// Prevents slowloris attacks where an attacker sends partial data to hold connections.
const READ_TIMEOUT: Duration = Duration::from_secs(30);

// Allow multiple keepalive round trips inside the unchanged dead-read deadline.
const _: () = assert!(KEEPALIVE_INTERVAL.as_secs() * 2 < READ_TIMEOUT.as_secs());

/// Timeout for the entire Noise_XX + federation handshake.
/// Prevents attackers from holding inbound connection slots indefinitely.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum sustained level of the per-peer invalid-frame leaky bucket before the
/// peer is disconnected and temporarily banned.
///
/// This defends against whitelisted peers sending garbage frames to consume parsing
/// resources. The payment gate doesn't activate until a valid UKM envelope arrives,
/// so garbage frames bypass economic rate-limiting.
///
/// The budget is enforced as a **decay-only leaky bucket** (see
/// [`PeerConnection::invalid_frame_level`]): each invalid frame adds one token, and
/// the bucket leaks continuously at [`INVALID_FRAME_BUDGET`] tokens per
/// [`INVALID_FRAME_WINDOW`]. Crucially, a *valid* frame does NOT drain the bucket —
/// otherwise an attacker could interleave one cheap valid frame between bursts of
/// garbage to keep the allowance topped up indefinitely (the classic
/// reset-on-valid bypass). The level is sticky: it only falls as real time passes.
const INVALID_FRAME_BUDGET: u32 = 10;

/// Time window over which the invalid-frame leaky bucket drains a full
/// [`INVALID_FRAME_BUDGET`] worth of tokens. Defines the leak rate
/// (`INVALID_FRAME_BUDGET / INVALID_FRAME_WINDOW` tokens per second).
const INVALID_FRAME_WINDOW: Duration = Duration::from_secs(60);

/// Duration to ban a peer after exhausting their frame validation budget.
const FRAME_BAN_DURATION: Duration = Duration::from_secs(60);

/// Per-connection memory budget: maximum bytes a single peer can send within
/// [`MEMORY_BUDGET_WINDOW`]. Prevents a malicious whitelisted peer from
/// exhausting node memory by sending many large frames. 64 MiB per peer per
/// minute is generous for legitimate use (even file transfers) while preventing abuse.
const PEER_MEMORY_BUDGET: u64 = 64 * 1024 * 1024;

/// Time window for the per-peer memory budget.
const MEMORY_BUDGET_WINDOW: Duration = Duration::from_secs(60);

/// Interval for periodic eviction of expired entries from the ban map.
/// Prevents unbounded growth when many peers are banned and never reconnect.
const BAN_EVICTION_INTERVAL: Duration = Duration::from_secs(300);

/// Operator-selectable **reachability** mode (Principle 3 scaffolding).
///
/// This enum decides who may *reach* the node at the transport layer — i.e. open
/// a Noise session or be dialed — NOT who is *admitted*. Admission is settled by
/// the per-message [`PaymentGate`], the sole admission authority in every mode.
/// The type was renamed from `AdmissionMode` to `ReachabilityMode` (R1/A3)
/// precisely because the old name implied the whitelist *was* the admission
/// authority, contradicting the gate's role (doctrine: "PaymentGate is the sole
/// admission authority").
///
/// `Whitelist` (default): only explicitly whitelisted peers may handshake or be
/// dialed; empty whitelist rejects all (closed mesh, byte-identical to pre-M1).
/// `PriceOpen`: a non-whitelisted peer may complete the Noise handshake and be
/// dialed, but the session is UNPRIVILEGED — the per-message PaymentGate remains
/// the sole admission authority (P2 fail-closed, no free lane; P4 ciphertext-only).
///
/// ## Wire tokens are pinned (doctrine: renames fail loud, never silent-default)
/// Each variant's serde token is locked with an explicit `#[serde(rename = …)]`
/// instead of a derived `rename_all`, so a future *identifier* rename cannot
/// silently change the on-the-wire/config token for the live-mesh nodes (their
/// `konsensus.toml` carries `admission_mode = "whitelist" | "price_open"`). There
/// is deliberately **no** `#[serde(other)]` catch-all: an unknown or stale token
/// fails loud (errors) instead of falling back to `Whitelist`, which would
/// otherwise re-install membership-as-admission invisibly (renames fail loud).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum ReachabilityMode {
    /// Closed mesh — whitelist gates handshake + connect (default). Token: `"whitelist"`.
    #[default]
    #[serde(rename = "whitelist")]
    Whitelist,
    /// Operator-selectable price-admission — strangers handshake unprivileged;
    /// per-message payment is the sole gate. Token: `"price_open"`.
    #[serde(rename = "price_open")]
    PriceOpen,
}

#[cfg(test)]
mod reachability_mode_serde {
    use super::ReachabilityMode;

    #[test]
    fn tokens_are_pinned_and_round_trip() {
        // Wire/config tokens are locked to these exact strings. Changing either is a
        // breaking change for every live-mesh konsensus.toml; this guards against a
        // future identifier rename silently shifting the token.
        assert_eq!(
            serde_json::to_string(&ReachabilityMode::Whitelist).unwrap(),
            "\"whitelist\""
        );
        assert_eq!(
            serde_json::to_string(&ReachabilityMode::PriceOpen).unwrap(),
            "\"price_open\""
        );
        assert_eq!(
            serde_json::from_str::<ReachabilityMode>("\"whitelist\"").unwrap(),
            ReachabilityMode::Whitelist
        );
        assert_eq!(
            serde_json::from_str::<ReachabilityMode>("\"price_open\"").unwrap(),
            ReachabilityMode::PriceOpen
        );
    }

    #[test]
    fn unknown_token_errors_never_silent_default() {
        // Doctrine (renames fail loud): an unknown/stale/typo token must
        // FAIL LOUD, never fall back to the Whitelist default — a silent default
        // would re-install membership-as-admission invisibly. This includes the old
        // type name, the CLI hyphen spelling, and case variants.
        for bad in [
            "\"admission\"",
            "\"open\"",
            "\"price-open\"",
            "\"Whitelist\"",
            "\"PriceOpen\"",
            "\"\"",
        ] {
            assert!(
                serde_json::from_str::<ReachabilityMode>(bad).is_err(),
                "token {bad} must error, not silently default to Whitelist"
            );
        }
    }

    #[test]
    fn default_is_fail_closed_whitelist() {
        // The fail-closed default is the closed mesh, never PriceOpen.
        assert_eq!(ReachabilityMode::default(), ReachabilityMode::Whitelist);
    }
}

/// Configuration for the Noise transport.
#[derive(Debug, Clone)]
pub struct TransportConfig {
    /// Address to listen on for incoming connections.
    pub listen_addr: SocketAddr,
    /// Sovereignty tier to advertise.
    pub tier: SovereigntyTier,
    /// Capabilities to advertise.
    pub capabilities: Vec<Capability>,
    /// Whitelisted peer NodeIds. Only these peers can connect (Principle 3).
    pub whitelist: Vec<NodeId>,
    /// Protocol version (always 2).
    pub version: u16,
    /// Operator-selectable admission mode. In `Whitelist` (default) the handshake
    /// and connect walls enforce the whitelist byte-identically to pre-M1; in
    /// `PriceOpen` a non-whitelisted peer may handshake/be-dialed unprivileged and
    /// the per-message PaymentGate is the sole admission authority.
    pub admission_mode: ReachabilityMode,
    /// Adaptive by default: require a cookie when optimistic capacity is full.
    pub cookie_mode: CookieMode,
    /// Resource limits before payment can be checked.
    pub dos_edge: DosEdgeConfig,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([0, 0, 0, 0], 9735)),
            tier: SovereigntyTier::T1,
            capabilities: vec![Capability::X3dh],
            whitelist: Vec::new(),
            version: 2,
            admission_mode: ReachabilityMode::default(),
            cookie_mode: CookieMode::default(),
            dos_edge: Default::default(),
        }
    }
}

/// Shared, dynamically updatable whitelist (Principle 3: Closed Mesh).
///
/// An empty whitelist rejects ALL connections — a freshly initialized node with
/// no peers is fully isolated by default. Seeded from `TransportConfig::whitelist`
/// at construction, then updated at runtime via [`MessageTransport::add_to_whitelist`]
/// and [`MessageTransport::remove_from_whitelist`].
pub type SharedWhitelist = Arc<RwLock<HashSet<NodeId>>>;

/// State of an active peer connection.
struct PeerConnection {
    source_ip: std::net::IpAddr,
    /// Whether this session is whitelist-privileged. In PriceOpen, a non-
    /// whitelisted peer is admitted UNPRIVILEGED (ciphertext established; per-message
    /// payment is the gate). Informational — the PaymentGate is the auth authority.
    ///
    /// M1a PLUMBS this tag (set at both construction sites). M1b READS it: the
    /// reader stamps it onto the dangerous `ControlEvent` variants per frame so
    /// the session handler can drop state-mutating frames from unprivileged peers,
    /// and `NoiseTransport::promote_to_privileged` flips it to `true` once the
    /// message-plane PaymentGate accepts a settled payment from this peer.
    privileged: bool,
    /// Whether a privileged `PeerConnected` was sent for this connection. Set
    /// by whoever announces it (the handshake or a live admission) under this
    /// lock, so onboarding is announced once per connection.
    admission_announced: bool,
    /// Last price-table discount successfully published on this connection.
    advertised_trust_discount: Option<f64>,
    /// The Noise session for encrypt/decrypt.
    noise: NoiseSession,
    /// TCP write half — protected by mutex for send serialization.
    writer: tokio::net::tcp::OwnedWriteHalf,
    /// The peer's advertised sovereignty tier.
    tier: SovereigntyTier,
    /// The peer's advertised capabilities.
    capabilities: Vec<Capability>,
    /// When this connection finished its handshake. A reconnect is a new
    /// connection: it starts unprivileged, and this lets a sender tell an
    /// admission paid on an older connection from one paid on this one.
    connected_at: Instant,
    /// Last time we received any frame from this peer (monotonic).
    last_recv: Instant,
    /// Latest connection-local ping awaiting its matching pong.
    pending_ping: Option<u64>,
    /// Leaky-bucket level for invalid (unparseable) frames.
    ///
    /// Each invalid frame adds one token; the bucket drains continuously at
    /// [`INVALID_FRAME_BUDGET`] tokens per [`INVALID_FRAME_WINDOW`]. When the level
    /// exceeds [`INVALID_FRAME_BUDGET`], the peer is disconnected and banned.
    ///
    /// This is **decay-only**: valid frames never reset or reduce the level. The
    /// bucket only falls as real time elapses (see [`Self::invalid_frame_last_leak`]),
    /// which closes the interleave-a-valid-frame bypass where a single cheap valid
    /// frame would otherwise refill the entire bad-frame allowance.
    invalid_frame_level: f64,
    /// Timestamp the leaky bucket was last drained, used to compute elapsed leak.
    invalid_frame_last_leak: Instant,
    /// Bytes received from this peer within the current memory budget window.
    /// If this exceeds [`PEER_MEMORY_BUDGET`], the peer is disconnected and banned.
    bytes_received: u64,
    /// Start of the current memory budget window.
    memory_budget_window_start: Instant,
}

/// Shared map of active peer connections.
type PeerMap = Arc<RwLock<HashMap<NodeId, Arc<Connection>>>>;

/// Shared map of temporarily banned peers. Value is the ban expiry time (monotonic).
type BanMap = Arc<RwLock<HashMap<NodeId, Instant>>>;

/// Serialize outbound handshakes per identity; unused entries hold no strong references.
type DialLocks = Arc<std::sync::Mutex<HashMap<NodeId, std::sync::Weak<Mutex<()>>>>>;

/// Shared context passed to connection, reader and supervisor tasks.
#[derive(Clone)]
struct TransportCtx {
    shutdown: tokio::sync::watch::Receiver<bool>,
    dial_locks: DialLocks,
    identity: Arc<NodeIdentity>,
    config: TransportConfig,
    whitelist: SharedWhitelist,
    peers: PeerMap,
    banned_peers: BanMap,
    incoming_tx: mpsc::Sender<UkmEnvelope>,
    control_tx: mpsc::Sender<ControlEvent>,
    call_media_tx: mpsc::Sender<QueuedCallMedia>,
    media_ingress: Arc<media_ingress::MediaIngress>,
    /// Shared pre-Noise cookie secret, consulted when admission requires a cookie.
    cookie_keyring: Arc<cookie::CookieKeyring>,
    /// Test-only pause between a handshake's registration and its privilege
    /// recheck, to run an admission in that gap.
    #[cfg(test)]
    after_register: Arc<tokio::sync::Mutex<()>>,
}

/// Noise_XX encrypted TCP transport.
///
/// Implements [`MessageTransport`] for reliable, encrypted, direct node-to-node
/// message delivery. Enforces Principle 3 (Closed Mesh) via whitelist checks
/// during the federation handshake.
pub struct NoiseTransport {
    /// Our node identity (provides X25519 + Ed25519 keys).
    identity: Arc<NodeIdentity>,
    /// Transport configuration.
    config: TransportConfig,
    /// Dynamic whitelist — seeded from config, updated at runtime.
    whitelist: SharedWhitelist,
    /// Active peer connections, keyed by NodeId.
    peers: PeerMap,
    /// Temporarily banned peers (exceeded frame validation budget).
    banned_peers: BanMap,
    /// Channel for incoming envelopes from all peer reader tasks.
    incoming_tx: mpsc::Sender<UkmEnvelope>,
    /// Receiver for incoming envelopes (consumed by `recv()`).
    incoming_rx: Mutex<mpsc::Receiver<UkmEnvelope>>,
    /// Channel for control events (session frames, connection lifecycle).
    control_tx: mpsc::Sender<ControlEvent>,
    /// Receiver for control events (consumed by `recv_control()`).
    control_rx: Mutex<mpsc::Receiver<ControlEvent>>,
    /// Call media frames from every reader (consumed by `recv_call_media()`).
    call_media_tx: mpsc::Sender<QueuedCallMedia>,
    call_media_rx: Mutex<mpsc::Receiver<QueuedCallMedia>>,
    /// Per-identity rate and queue budgets survive all connection generations.
    media_ingress: Arc<media_ingress::MediaIngress>,
    /// Listener shutdown signal.
    shutdown: tokio::sync::watch::Sender<bool>,
    /// Local reconnect reasons and one worker per known dial endpoint.
    supervision: supervisor::SupervisionMap,
    dial_locks: DialLocks,
    /// Only session existence is consulted; this confers no admission authority.
    reconnect_sessions: Arc<std::sync::RwLock<Option<std::sync::Weak<konsensus_crypto::SessionManager>>>>,
    /// Actual bound address after `start_listener()` (may differ from config if port 0 was used).
    actual_listen_addr: tokio::sync::watch::Sender<Option<SocketAddr>>,
    /// Receiver for the actual listen address.
    actual_listen_addr_rx: tokio::sync::watch::Receiver<Option<SocketAddr>>,
    /// Per-node secret for the pre-Noise anti-DoS cookie (doorway hardening #2).
    /// Random at start, never persisted; used in adaptive and required modes.
    cookie_keyring: Arc<cookie::CookieKeyring>,
    #[cfg(test)]
    after_register: Arc<tokio::sync::Mutex<()>>,
}

impl NoiseTransport {
    /// Create a new transport (does not start listening yet — call `start_listener`).
    ///
    /// The whitelist is seeded from `config.whitelist` and can be updated at
    /// runtime via [`add_to_whitelist`](MessageTransport::add_to_whitelist) /
    /// [`remove_from_whitelist`](MessageTransport::remove_from_whitelist).
    pub fn new(identity: Arc<NodeIdentity>, config: TransportConfig) -> Self {
        let initial_whitelist: HashSet<NodeId> = config.whitelist.iter().copied().collect();
        let (incoming_tx, incoming_rx) = mpsc::channel(1024);
        let (control_tx, control_rx) = mpsc::channel(256);
        let (call_media_tx, call_media_rx) = mpsc::channel(CALL_MEDIA_CHANNEL_CAPACITY);
        let (shutdown, _) = tokio::sync::watch::channel(false);
        let (actual_listen_addr, actual_listen_addr_rx) = tokio::sync::watch::channel(None);

        Self {
            identity,
            config,
            whitelist: Arc::new(RwLock::new(initial_whitelist)),
            peers: Arc::new(RwLock::new(HashMap::new())),
            banned_peers: Arc::new(RwLock::new(HashMap::new())),
            incoming_tx,
            incoming_rx: Mutex::new(incoming_rx),
            control_tx,
            control_rx: Mutex::new(control_rx),
            call_media_tx,
            call_media_rx: Mutex::new(call_media_rx),
            media_ingress: Arc::new(media_ingress::MediaIngress::default()),
            shutdown,
            supervision: Arc::new(std::sync::Mutex::new(HashMap::new())),
            dial_locks: Arc::new(std::sync::Mutex::new(HashMap::new())),
            reconnect_sessions: Arc::new(std::sync::RwLock::new(None)),
            actual_listen_addr,
            actual_listen_addr_rx,
            cookie_keyring: Arc::new(cookie::CookieKeyring::random()),
            #[cfg(test)]
            after_register: Arc::default(),
        }
    }
}

// ─── Internal helpers ────────────────────────────────────────────────────────

/// Write a length-prefixed Noise message to a TCP stream.
async fn write_noise_message(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    data: &[u8],
) -> Result<(), WireError> {
    let len = u32::try_from(data.len()).map_err(|_| {
        WireError::FrameTooLarge {
            size: data.len(),
            max: u32::MAX as usize,
        }
    })?;
    // Dropping a partially written Noise frame must permanently close the
    // socket: encryption has already consumed a nonce, so reuse is invalid.
    let mut guard = NoiseWriteGuard { writer, complete: false };
    guard.writer.write_all(&len.to_be_bytes()).await?;
    guard.writer.write_all(data).await?;
    guard.writer.flush().await?;
    guard.complete = true;
    Ok(())
}

struct NoiseWriteGuard<'a> {
    writer: &'a mut tokio::net::tcp::OwnedWriteHalf,
    complete: bool,
}
impl Drop for NoiseWriteGuard<'_> {
    fn drop(&mut self) {
        if !self.complete {
            // Synchronous shutdown in Drop works even when the runtime is
            // cancelling tasks. The reader observes EOF and removes the peer.
            let _ = socket2::SockRef::from(self.writer.as_ref()).shutdown(std::net::Shutdown::Both);
        }
    }
}

/// Read a length-prefixed frame, refusing — **without allocating** — any frame
/// whose declared length exceeds `max_len`. Used for the pre-Noise cookie
/// exchange (doorway hardening #2) so a source that has not yet proven
/// return-routability cannot make this node allocate a large buffer; the normal
/// [`read_noise_message`] cap applies only once the cookie has passed.
async fn read_bounded_message(
    reader: &mut tokio::net::tcp::OwnedReadHalf,
    max_len: usize,
) -> Result<Vec<u8>, WireError> {
    tokio::time::timeout(READ_TIMEOUT, async {
        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len > max_len {
            return Err(WireError::FrameTooLarge {
                size: len,
                max: max_len,
            });
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;
        Ok(buf)
    })
    .await
    .map_err(|_| {
        WireError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "read timed out (slowloris protection)",
        ))
    })?
}

/// Read a length-prefixed Noise message from a TCP stream with timeout.
///
/// Applies [`READ_TIMEOUT`] to prevent slowloris attacks where an attacker
/// sends partial data to hold connections open indefinitely.
async fn read_noise_message(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
) -> Result<Vec<u8>, WireError> {
    // Wrap the entire read (length prefix + payload) in a timeout
    tokio::time::timeout(READ_TIMEOUT, async {
        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;

        if len > MAX_FRAME_SIZE + 1024 {
            // Allow some overhead for Noise tag
            return Err(WireError::FrameTooLarge {
                size: len,
                max: MAX_FRAME_SIZE + 1024,
            });
        }

        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;
        Ok(buf)
    })
    .await
    .map_err(|_| WireError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "read timed out (slowloris protection)",
    )))?
}
/// Encrypt and write one envelope on an already captured connection.
async fn write_envelope(conn: &Connection, envelope: &UkmEnvelope) -> Result<(), TransportError> {
    let frame = Frame::Message(Box::new(envelope.clone()));
    let frame_bytes = frame
        .to_bytes()
        .map_err(|e| TransportError::WireProtocol(e.to_string()))?;

    let mut state = conn.lock().await;
    // Checked under the connection lock: a connection closed (replaced or gone)
    // before we got here fails as NotConnected, so nothing was written and the
    // caller may treat the envelope as unsent.
    if conn.is_closed() {
        return Err(TransportError::NotConnected("connection closed".into()));
    }
    let encrypted = state
        .noise
        .encrypt(&frame_bytes)
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;

    write_noise_message(&mut state.writer, &encrypted)
        .await
        .map_err(|e| TransportError::Other(e.to_string()))?;

    debug!(msg_id = %envelope.id, "sent envelope to peer");
    Ok(())
}

#[async_trait]
impl MessageTransport for NoiseTransport {
    #[instrument(skip(self, envelope), fields(peer = %peer))]
    async fn send(&self, peer: &NodeId, envelope: &UkmEnvelope) -> Result<(), TransportError> {
        // L0d (2026-04-30): clone the `Arc<Mutex<PeerConnection>>` inside a
        // scoped block, drop the `peers` read guard, then lock the connection
        // and do network IO. The previous pattern held `peers.read()` across
        // both `conn.lock().await` and `write_noise_message().await`, blocking
        // every concurrent peer registration / disconnect / handshake on the
        // RwLock for as long as any send was in flight. Mirrors the safe
        // pattern already in use in `send_raw_frame` below.
        let conn = {
            let peers = self.peers.read().await;
            Arc::clone(
                peers
                    .get(peer)
                    .ok_or_else(|| TransportError::NotConnected(peer.to_hex()))?,
            )
        };

        write_envelope(&conn, envelope).await
    }

    async fn recv(&self) -> Result<UkmEnvelope, TransportError> {
        let mut rx = self.incoming_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| TransportError::Other("transport shut down".into()))
    }

    #[instrument(skip(self), fields(peer = %peer, addr = %addr))]
    async fn connect(&self, peer: &NodeId, addr: &str) -> Result<(), TransportError> {
        if *self.shutdown.borrow() {
            return Err(TransportError::Other("transport shut down".into()));
        }
        // Check whitelist (Principle 3). In PriceOpen mode the outbound wall is
        // skipped so a stranger can be dialed UNPRIVILEGED; the per-message
        // PaymentGate remains the sole admission authority.
        if self.config.admission_mode == ReachabilityMode::Whitelist && !self.is_whitelisted(peer).await
        {
            return Err(TransportError::Rejected(format!(
                "peer {} not in whitelist",
                peer.to_hex()
            )));
        }

        let socket_addr: SocketAddr = addr
            .parse()
            .map_err(|e| TransportError::ConnectionFailed(format!("invalid address: {e}")))?;

        if self.is_connected(peer).await {
            self.track_peer(*peer, socket_addr, self.is_whitelisted(peer).await);
            return Ok(());
        }

        let ctx = TransportCtx {
            shutdown: self.shutdown.subscribe(),
            dial_locks: Arc::clone(&self.dial_locks),
            identity: Arc::clone(&self.identity),
            config: self.config.clone(),
            whitelist: Arc::clone(&self.whitelist),
            peers: Arc::clone(&self.peers),
            banned_peers: Arc::clone(&self.banned_peers),
            incoming_tx: self.incoming_tx.clone(),
            control_tx: self.control_tx.clone(),
            call_media_tx: self.call_media_tx.clone(),
            media_ingress: Arc::clone(&self.media_ingress),
            cookie_keyring: Arc::clone(&self.cookie_keyring),
            #[cfg(test)]
            after_register: Arc::clone(&self.after_register),
        };
        handshake::connect_to_peer(peer, &socket_addr, &ctx).await?;
        // Remember only an owner-supplied, successfully authenticated dial target.
        // An inbound source port is never treated as a listening endpoint.
        self.track_peer(*peer, socket_addr, self.is_whitelisted(peer).await);
        Ok(())
    }

    async fn disconnect(&self, peer: &NodeId) -> Result<(), TransportError> {
        let conn = self.peers.write().await.remove(peer);
        if let Some(conn) = conn {
            // The reader owns another Arc: removal alone does not close it.
            // Close on cancellation too, even while waiting for a busy writer.
            struct CloseOnDrop(Arc<Connection>);
            impl Drop for CloseOnDrop {
                fn drop(&mut self) { self.0.close(); }
            }
            let _close = CloseOnDrop(Arc::clone(&conn));
            let _ = tokio::time::timeout(Duration::from_secs(1), async {
                let disconnect = Frame::Disconnect { reason: "requested".into() };
                let mut state = conn.lock().await;
                if let Ok(bytes) = disconnect.to_bytes() {
                    if let Ok(encrypted) = state.noise.encrypt(&bytes) {
                        if let Err(e) = write_noise_message(&mut state.writer, &encrypted).await {
                            debug!(error = %e, "failed to send disconnect frame (peer may already be gone)");
                        }
                    }
                }
            }).await;
        }
        Ok(())
    }

    async fn is_connected(&self, peer: &NodeId) -> bool {
        self.peers.read().await.get(peer).is_some_and(|conn| !conn.is_closed())
    }

    async fn connected_peers(&self) -> Vec<NodeId> {
        self.peers.read().await.iter().filter_map(|(peer, conn)| (!conn.is_closed()).then_some(*peer)).collect()
    }

    async fn request_peer_exchange(&self, peer: &NodeId) -> Result<(), TransportError> {
        let _ = peer;
        Err(TransportError::Other("peer exchange requires a signed quote and per-request payment".into()))
    }

    async fn send_raw_frame(&self, peer: &NodeId, frame_bytes: &[u8]) -> Result<(), TransportError> {
        let conn = {
            let peers = self.peers.read().await;
            Arc::clone(
                peers
                    .get(peer)
                    .ok_or_else(|| TransportError::NotConnected(peer.to_hex()))?,
            )
        };

        let mut conn = conn.lock().await;
        let encrypted = conn
            .noise
            .encrypt(frame_bytes)
            .map_err(|e| TransportError::NoiseError(e.to_string()))?;

        write_noise_message(&mut conn.writer, &encrypted)
            .await
            .map_err(|e| TransportError::Other(e.to_string()))?;

        Ok(())
    }

    async fn peer_info(&self, peer: &NodeId) -> Option<ConnectedPeerInfo> {
        // L0d (2026-04-30): same scoped-clone pattern as `send`. Held the
        // `peers` read guard across `conn.lock().await` previously.
        let conn = {
            let peers = self.peers.read().await;
            Arc::clone(peers.get(peer)?)
        };
        let conn = conn.lock().await;
        Some(ConnectedPeerInfo {
            tier: format!("{:?}", conn.tier),
            capabilities: conn.capabilities.iter().map(|c| format!("{:?}", c)).collect(),
        })
    }

    async fn connected_since(&self, peer: &NodeId) -> Option<Instant> {
        let conn = {
            let peers = self.peers.read().await;
            Arc::clone(peers.get(peer)?)
        };
        Some(conn.connected_at)
    }

    async fn admission_paid_on_connection(&self, peer: &NodeId) -> bool {
        self.peers.read().await.get(peer).is_some_and(|conn| conn.admission_paid.load(std::sync::atomic::Ordering::Acquire))
    }

    async fn mark_admission_paid(&self, peer: &NodeId, since: Instant) {
        if let Some(conn) = self.peers.read().await.get(peer) {
            if conn.connected_at == since { conn.admission_paid.store(true, std::sync::atomic::Ordering::Release); }
        }
    }

    async fn send_on_connection(
        &self,
        peer: &NodeId,
        since: Option<Instant>,
        envelope: &UkmEnvelope,
    ) -> Result<(), TransportError> {
        // One lookup: the connection captured here is the one written to. A
        // replacement registered after this point never receives the envelope.
        let conn = {
            let peers = self.peers.read().await;
            peers
                .get(peer)
                .filter(|conn| Some(conn.connected_at) == since)
                .map(Arc::clone)
                .ok_or_else(|| TransportError::NotConnected(format!(
                    "{}: connection generation replaced or gone",
                    peer.to_hex()
                )))?
        };
        write_envelope(&conn, envelope).await
    }

    async fn send_raw_frame_on_paid_connection(
        &self,
        peer: &NodeId,
        since: Instant,
        frame_bytes: &[u8],
    ) -> Result<(), TransportError> {
        self.send_raw_frame_on(peer, since, messaging::Standing::AdmissionPaid, frame_bytes).await
    }

    /// Adding a peer is the owner's explicit admission of that NodeId, so it
    /// also applies to a live connection that authenticated as that NodeId:
    /// the connection is privileged at once, exactly as it would be after a
    /// reconnect, instead of only at the next handshake. Removal does not
    /// demote a live connection: its privilege may have been paid for.
    async fn add_to_whitelist(&self, peer: &NodeId) {
        let mut wl = self.whitelist.write().await;
        if wl.insert(*peer) {
            info!(peer = %peer.to_hex(), "added peer to transport whitelist");
        }
        drop(wl);
        let conn = self.peers.read().await.get(peer).map(Arc::clone);
        if let Some(conn) = conn {
            let mut state = conn.lock().await;
            if !conn.is_closed() && !state.privileged {
                state.privileged = true;
                state.admission_announced = true;
                info!(peer = %peer, "whitelisted a live connection: privileged without a reconnect");
                // The unprivileged PeerConnected withheld onboarding. Announce
                // admission after releasing the transport locks, without making
                // the caller wait for a dispatcher that may need its registry lock.
                drop(state);
                let control_tx = self.control_tx.clone();
                let peer_id = *peer;
                let connected_at = conn.connected_at;
                tokio::spawn(async move {
                    if let Err(error) = control_tx
                        .send(ControlEvent::PeerConnected {
                            peer_id,
                            privileged: true,
                            connected_at,
                        })
                        .await
                    {
                        warn!(peer = %peer_id, %error, "failed to announce live peer admission");
                    }
                });
            }
        }
    }

    async fn remove_from_whitelist(&self, peer: &NodeId) {
        self.stop_supervising(peer);
        let mut wl = self.whitelist.write().await;
        if wl.remove(peer) {
            info!(peer = %peer.to_hex(), "removed peer from transport whitelist");
        }
    }

    async fn retain_peer(&self, peer: &NodeId) -> Option<Arc<()>> {
        self.retain_reconnect(peer)
    }

    async fn reconnect_for(&self, peer: &NodeId, duration: Duration) {
        self.extend_reconnect(peer, duration);
    }

    async fn supervise_peer(&self, peer: &NodeId, addr: &str) {
        match addr.parse::<SocketAddr>() {
            Ok(socket_addr) => {
                info!(
                    peer = %peer.to_hex(),
                    addr = %socket_addr,
                    "starting dynamic supervision for redeemed peer"
                );
                self.supervise_single_peer(*peer, socket_addr);
            }
            Err(e) => {
                warn!(
                    peer = %peer.to_hex(),
                    addr = %addr,
                    error = %e,
                    "cannot supervise peer: invalid address"
                );
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use konsensus_core::identity::NodeIdentity;
    use konsensus_core::types::{Nonce, PaymentProof, Recipient, Signature};

    pub(super) const TEST_MNEMONIC_A: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon \
         abandon abandon abandon abandon abandon abandon abandon abandon \
         abandon abandon abandon abandon abandon abandon abandon art";

    pub(super) const TEST_MNEMONIC_B: &str =
        "zoo zoo zoo zoo zoo zoo zoo zoo \
         zoo zoo zoo zoo zoo zoo zoo zoo \
         zoo zoo zoo zoo zoo zoo zoo vote";

    pub(super) const TEST_MNEMONIC_C: &str =
        "letter advice cage absurd amount doctor acoustic avoid letter advice \
         cage absurd amount doctor acoustic avoid letter advice cage absurd \
         amount doctor acoustic bless";

    pub(super) fn make_identity(mnemonic: &str) -> Arc<NodeIdentity> {
        Arc::new(NodeIdentity::from_mnemonic(mnemonic, "").unwrap())
    }

    fn make_test_envelope(sender: &NodeIdentity, recipient: &NodeId) -> UkmEnvelope {
        use sha2::{Digest, Sha256};
        let preimage = [42u8; 32];
        let hash: [u8; 32] = Sha256::digest(preimage).into();
        let proof = PaymentProof::new(hash, preimage, 10);

        let nonce = Nonce::generate();
        let ciphertext = b"encrypted test content".to_vec();

        let mut envelope = konsensus_core::UkmEnvelopeBuilder::new(
            0, // KIND_CHAT
            *sender.node_id(),
            Recipient::Node(*recipient),
            ciphertext,
            proof,
        )
        .nonce(nonce)
        .timestamp(1_700_000_000_000)
        .build();

        // Sign the envelope
        let sig = sender.sign(&envelope.signable_bytes());
        envelope.signature = Signature::from_ed25519(&sig);
        envelope
    }

    #[tokio::test]
    async fn two_nodes_connect_and_exchange_messages() -> Result<(), Box<dyn std::error::Error>> {
        // Create two node identities
        let identity_a = make_identity(TEST_MNEMONIC_A);
        let identity_b = make_identity(TEST_MNEMONIC_B);

        let node_a_id = *identity_a.node_id();
        let node_b_id = *identity_b.node_id();

        // Configure transports with each other in whitelist
        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(), // OS-assigned port
            tier: SovereigntyTier::T2,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_b_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };

        let config_b_fixed = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T1,
            capabilities: vec![Capability::X3dh, Capability::Mls],
            whitelist: vec![node_a_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };

        let transport_b = Arc::new(NoiseTransport::new(Arc::clone(&identity_b), config_b_fixed));
        transport_b.start_listener().await?;
        let listen_addr = transport_b.listen_addr().expect("should have actual listen addr");

        // Give the listener a moment to start
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        let transport_a = Arc::new(NoiseTransport::new(Arc::clone(&identity_a), config_a));

        // A connects to B
        transport_a
            .connect(&node_b_id, &listen_addr.to_string())
            .await?;

        assert!(transport_a.is_connected(&node_b_id).await);

        // Wait for B to register A's connection
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
        assert!(transport_b.is_connected(&node_a_id).await);

        // A sends a message to B
        let envelope = make_test_envelope(&identity_a, &node_b_id);
        transport_a.send(&node_b_id, &envelope).await?;

        // B receives the message
        let received = tokio::time::timeout(
            tokio::time::Duration::from_secs(2),
            transport_b.recv(),
        )
        .await
        .expect("recv timed out")
        .expect("channel closed");

        assert_eq!(received.id, envelope.id);
        assert_eq!(received.sender, node_a_id);
        assert_eq!(received.ciphertext, envelope.ciphertext);

        // B sends a message to A
        let reply = make_test_envelope(&identity_b, &node_a_id);
        transport_b.send(&node_a_id, &reply).await?;

        // A receives the reply
        let received_reply = tokio::time::timeout(
            tokio::time::Duration::from_secs(2),
            transport_a.recv(),
        )
        .await
        .expect("recv timed out")
        .expect("channel closed");

        assert_eq!(received_reply.id, reply.id);
        assert_eq!(received_reply.sender, node_b_id);

        // Clean up
        transport_a.disconnect(&node_b_id).await?;
        transport_b.shutdown();
        Ok(())
    }

    #[tokio::test]
    async fn reject_non_whitelisted_peer() {
        let identity_a = make_identity(TEST_MNEMONIC_A);
        let identity_b = make_identity(TEST_MNEMONIC_B);

        let node_b_id = *identity_b.node_id();

        // A's whitelist does NOT include B
        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T1,
            capabilities: vec![],
            whitelist: vec![NodeId::from_bytes([99u8; 32])], // some other node
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };

        let transport_a = NoiseTransport::new(Arc::clone(&identity_a), config_a);

        // Trying to connect should be rejected by our own whitelist check
        let result = transport_a
            .connect(&node_b_id, "127.0.0.1:19999")
            .await;

        assert!(result.is_err());
        match result.unwrap_err() {
            TransportError::Rejected(msg) => assert!(msg.contains("whitelist")),
            e => panic!("expected Rejected, got {e:?}"),
        }
    }

    #[test]
    fn verify_identity_binding_valid() {
        let identity = NodeIdentity::from_mnemonic(TEST_MNEMONIC_A, "").unwrap();
        let x25519_public = identity.x25519_public().as_bytes().to_vec();

        use ed25519_dalek::Signer;
        let sig = identity.ed25519_signing_key().sign(&x25519_public);

        let result = verify_identity_binding(
            identity.node_id(),
            &x25519_public,
            &sig.to_bytes(),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn verify_identity_binding_wrong_key() {
        let identity_a = NodeIdentity::from_mnemonic(TEST_MNEMONIC_A, "").unwrap();
        let identity_b = NodeIdentity::from_mnemonic(TEST_MNEMONIC_B, "").unwrap();

        let x25519_public = identity_a.x25519_public().as_bytes().to_vec();

        use ed25519_dalek::Signer;
        // Sign with A's key but claim to be B
        let sig = identity_a.ed25519_signing_key().sign(&x25519_public);

        let result = verify_identity_binding(
            identity_b.node_id(), // Wrong node ID
            &x25519_public,
            &sig.to_bytes(),
        );
        assert!(result.is_err());
    }

    /// Multi-node integration test: two nodes connect, establish E2EE sessions,
    /// and exchange encrypted, payment-gated messages end-to-end.
    ///
    /// This validates the full Phase 1-5 stack:
    /// 1. Identity generation (BIP-39 → blake3 KDF)
    /// 2. Transport encryption (Noise_XX)
    /// 3. Federation handshake (Ed25519 identity binding)
    /// 4. E2EE session establishment (X3DH → Double Ratchet)
    /// 5. Message encryption + valid payment proof
    /// 6. Envelope construction, signing, delivery
    /// 7. Decryption on the receiving end
    #[tokio::test]
    async fn e2e_encrypted_message_exchange() -> Result<(), Box<dyn std::error::Error>> {
        use konsensus_crypto::SessionManager;
        use konsensus_crypto::ratchet_message_to_bytes;
        use sha2::{Digest, Sha256};

        // Create two node identities
        let identity_a = make_identity(TEST_MNEMONIC_A);
        let identity_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *identity_a.node_id();
        let node_b_id = *identity_b.node_id();

        // Create session managers for E2EE
        let session_mgr_a = SessionManager::new(Arc::clone(&identity_a));
        let session_mgr_b = SessionManager::new(Arc::clone(&identity_b));

        // Step 1: Establish X3DH session
        // B publishes prekey bundle
        let bundle_b = session_mgr_b.prekey_bundle().await;

        // A initiates session with B using B's prekey bundle
        let init_data = session_mgr_a
            .initiate_session(&node_b_id, &bundle_b)
            .await
            .expect("A should initiate session with B");

        // B accepts session from A
        session_mgr_b
            .accept_session(&node_a_id, &init_data)
            .await
            .expect("B should accept session from A");

        assert!(session_mgr_a.has_session(&node_b_id).await);
        assert!(session_mgr_b.has_session(&node_a_id).await);

        // Step 2: Set up Noise transport connections (port 0 = OS-assigned ephemeral port)
        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T2,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_b_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };
        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T2,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_a_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };

        let transport_b = Arc::new(NoiseTransport::new(Arc::clone(&identity_b), config_b));
        transport_b.start_listener().await?;
        let listen_addr = transport_b.listen_addr().expect("should have actual listen addr");
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        let transport_a = Arc::new(NoiseTransport::new(Arc::clone(&identity_a), config_a));
        transport_a
            .connect(&node_b_id, &listen_addr.to_string())
            .await?;
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        assert!(transport_a.is_connected(&node_b_id).await);
        assert!(transport_b.is_connected(&node_a_id).await);

        // Step 3: A encrypts and sends a message to B
        let plaintext = b"Hello B! This is an E2E encrypted message.";

        // Encrypt via Double Ratchet
        let ratchet_msg = session_mgr_a
            .encrypt(&node_b_id, plaintext)
            .await
            .expect("A should encrypt for B");
        let ciphertext = ratchet_message_to_bytes(&ratchet_msg);

        // Verify ciphertext is NOT plaintext (Principle 4)
        assert_ne!(&ciphertext, plaintext.as_slice());
        assert!(!ciphertext.windows(plaintext.len()).any(|w| w == plaintext));

        // Generate valid payment proof (Principle 2)
        let preimage = rand::random::<[u8; 32]>();
        let payment_hash: [u8; 32] = Sha256::digest(preimage).into();
        let proof = PaymentProof::new(payment_hash, preimage, 100);

        // Build UKM envelope
        let mut envelope = konsensus_core::UkmEnvelopeBuilder::new(
            0, // KIND_CHAT
            node_a_id,
            Recipient::Node(node_b_id),
            ciphertext,
            proof,
        )
        .timestamp(1_700_000_000_000)
        .build();

        // Sign the envelope
        let sig = identity_a.sign(&envelope.signable_bytes());
        envelope.signature = Signature::from_ed25519(&sig);

        // Validate envelope integrity
        envelope.validate().expect("envelope should be valid");

        // Send via transport
        transport_a.send(&node_b_id, &envelope).await?;

        // Step 4: B receives and decrypts the message
        let received = tokio::time::timeout(
            tokio::time::Duration::from_secs(2),
            transport_b.recv(),
        )
        .await
        .expect("recv timed out")
        .expect("channel closed");

        assert_eq!(received.id, envelope.id);
        assert_eq!(received.sender, node_a_id);

        // Verify envelope integrity on receiving end
        received.validate().expect("received envelope should be valid");

        // Decrypt the ciphertext via Double Ratchet
        let ratchet_msg_received = konsensus_crypto::ratchet_message_from_bytes(&received.ciphertext)
            .expect("should deserialize ratchet message");
        let decrypted = session_mgr_b
            .decrypt(&node_a_id, &ratchet_msg_received)
            .await
            .expect("B should decrypt A's message");

        assert_eq!(decrypted, plaintext);

        // Step 5: B sends an encrypted reply to A
        let reply_plaintext = b"Got it! Replying with E2E encryption.";
        let reply_ratchet = session_mgr_b
            .encrypt(&node_a_id, reply_plaintext)
            .await
            .expect("B should encrypt for A");
        let reply_ciphertext = ratchet_message_to_bytes(&reply_ratchet);

        let reply_preimage = rand::random::<[u8; 32]>();
        let reply_hash: [u8; 32] = Sha256::digest(reply_preimage).into();
        let reply_proof = PaymentProof::new(reply_hash, reply_preimage, 100);

        let mut reply_envelope = konsensus_core::UkmEnvelopeBuilder::new(
            0,
            node_b_id,
            Recipient::Node(node_a_id),
            reply_ciphertext,
            reply_proof,
        )
        .timestamp(1_700_000_001_000)
        .build();

        let reply_sig = identity_b.sign(&reply_envelope.signable_bytes());
        reply_envelope.signature = Signature::from_ed25519(&reply_sig);

        transport_b.send(&node_a_id, &reply_envelope).await?;

        let received_reply = tokio::time::timeout(
            tokio::time::Duration::from_secs(2),
            transport_a.recv(),
        )
        .await
        .expect("recv timed out")
        .expect("channel closed");

        let reply_ratchet_msg = konsensus_crypto::ratchet_message_from_bytes(&received_reply.ciphertext)
            .expect("should deserialize reply ratchet message");
        let decrypted_reply = session_mgr_a
            .decrypt(&node_b_id, &reply_ratchet_msg)
            .await
            .expect("A should decrypt B's reply");

        assert_eq!(decrypted_reply, reply_plaintext);

        // Clean up
        transport_a.disconnect(&node_b_id).await?;
        transport_b.shutdown();
        Ok(())
    }

    /// Test that a message with invalid payment proof is detected.
    #[tokio::test]
    async fn e2e_invalid_payment_proof_detected() -> Result<(), Box<dyn std::error::Error>> {
        use konsensus_crypto::SessionManager;
        use konsensus_crypto::ratchet_message_to_bytes;

        let identity_a = make_identity(TEST_MNEMONIC_A);
        let identity_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *identity_a.node_id();
        let node_b_id = *identity_b.node_id();

        let session_mgr_a = SessionManager::new(Arc::clone(&identity_a));
        let session_mgr_b = SessionManager::new(Arc::clone(&identity_b));

        // Establish session
        let bundle_b = session_mgr_b.prekey_bundle().await;
        let init_data = session_mgr_a
            .initiate_session(&node_b_id, &bundle_b)
            .await?;
        session_mgr_b.accept_session(&node_a_id, &init_data).await?;

        // Encrypt a message
        let ratchet_msg = session_mgr_a
            .encrypt(&node_b_id, b"test message")
            .await?;
        let ciphertext = ratchet_message_to_bytes(&ratchet_msg);

        // Create an INVALID payment proof (preimage doesn't match hash)
        let bad_proof = PaymentProof::new([0u8; 32], [1u8; 32], 100);

        let envelope = konsensus_core::UkmEnvelopeBuilder::new(
            0,
            node_a_id,
            Recipient::Node(node_b_id),
            ciphertext,
            bad_proof,
        )
        .build();

        // Envelope validation should catch the bad proof
        let result = envelope.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("preimage"));
        Ok(())
    }

    /// Test that the connection supervisor automatically reconnects after disconnect.
    ///
    /// This validates Phase 6 stability: nodes recover from connection drops.
    #[tokio::test]
    async fn supervisor_reconnects_after_disconnect() -> Result<(), Box<dyn std::error::Error>> {
        let identity_a = make_identity(TEST_MNEMONIC_A);
        let identity_b = make_identity(TEST_MNEMONIC_B);

        let node_a_id = *identity_a.node_id();
        let node_b_id = *identity_b.node_id();

        // B uses port 0; supervisor needs the actual address for reconnection.
        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T1,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_b_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };
        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T1,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_a_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };

        // Start B's listener
        let transport_b = Arc::new(NoiseTransport::new(Arc::clone(&identity_b), config_b));
        transport_b.start_listener().await?;
        let listen_addr = transport_b.listen_addr().expect("should have actual listen addr");
        tokio::time::sleep(Duration::from_millis(50)).await;

        // A starts with supervisor for B
        let transport_a = Arc::new(NoiseTransport::new(Arc::clone(&identity_a), config_a));
        transport_a.start_supervisor(vec![(node_b_id, listen_addr)]);

        // Wait for initial connection
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            transport_a.is_connected(&node_b_id).await,
            "A should be connected to B initially"
        );

        // Exchange a message to verify connection works
        let envelope = make_test_envelope(&identity_a, &node_b_id);
        transport_a.send(&node_b_id, &envelope).await?;
        let received = tokio::time::timeout(Duration::from_secs(2), transport_b.recv())
            .await
            .expect("recv timed out")
            .expect("channel closed");
        assert_eq!(received.id, envelope.id);

        // Disconnect A from B (simulating a network drop)
        transport_a.disconnect(&node_b_id).await?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !transport_a.is_connected(&node_b_id).await,
            "A should be disconnected from B"
        );

        // Wait for supervisor to reconnect (backoff starts at 1s, plus handshake time)
        // Use a polling loop instead of a fixed sleep to avoid flakiness under load
        let reconnected = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if transport_a.is_connected(&node_b_id).await {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        assert!(
            reconnected.is_ok(),
            "A should have reconnected to B via supervisor within 5s"
        );

        // Verify the reconnected connection works — send another message
        let envelope2 = make_test_envelope(&identity_a, &node_b_id);
        transport_a.send(&node_b_id, &envelope2).await?;
        let received2 = tokio::time::timeout(Duration::from_secs(2), transport_b.recv())
            .await
            .expect("recv timed out after reconnect")
            .expect("channel closed");
        assert_eq!(received2.id, envelope2.id);

        // Clean up
        transport_a.shutdown();
        transport_b.shutdown();
        Ok(())
    }

    /// Test that keepalive pings are responded to with pongs.
    #[tokio::test]
    async fn keepalive_ping_pong() -> Result<(), Box<dyn std::error::Error>> {
        let identity_a = make_identity(TEST_MNEMONIC_A);
        let identity_b = make_identity(TEST_MNEMONIC_B);

        let node_a_id = *identity_a.node_id();
        let node_b_id = *identity_b.node_id();

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T1,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_b_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };
        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T1,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_a_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };

        let transport_b = Arc::new(NoiseTransport::new(Arc::clone(&identity_b), config_b));
        transport_b.start_listener().await?;
        let listen_addr = transport_b.listen_addr().expect("should have actual listen addr");
        tokio::time::sleep(Duration::from_millis(50)).await;

        let transport_a = Arc::new(NoiseTransport::new(Arc::clone(&identity_a), config_a));
        transport_a
            .connect(&node_b_id, &listen_addr.to_string())
            .await?;

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(transport_a.is_connected(&node_b_id).await);

        // Manually send a ping from A to B
        let nonce = 42u64;
        {
            let peers = transport_a.peers.read().await;
            let conn = peers.get(&node_b_id).ok_or("peer not found")?;
            let mut conn = conn.lock().await;
            conn.pending_ping = Some(nonce);
            let ping = Frame::Ping { nonce };
            let bytes = ping.to_bytes()?;
            let encrypted = conn.noise.encrypt(&bytes)?;
            write_noise_message(&mut conn.writer, &encrypted)
                .await?;
        }

        // Wait for B to respond with Pong (reader task handles it)
        tokio::time::sleep(Duration::from_millis(200)).await;

        // After pong, pending_ping should be cleared by reader task
        {
            let peers = transport_a.peers.read().await;
            let conn = peers.get(&node_b_id).ok_or("peer not found")?;
            let conn = conn.lock().await;
            assert_eq!(
                conn.pending_ping, None,
                "pending_ping should be cleared by Pong"
            );
        }

        transport_a.shutdown();
        transport_b.shutdown();
        Ok(())
    }

    #[tokio::test]
    async fn control_events_emitted_on_connect() -> Result<(), Box<dyn std::error::Error>> {
        // Verify that PeerConnected control events are emitted when
        // two nodes complete the federation handshake.

        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };
        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_a_id],
            ..Default::default()
        };

        let transport_a = NoiseTransport::new(id_a, config_a);
        let transport_b = NoiseTransport::new(id_b, config_b);

        transport_b.start_listener().await?;
        let addr_b = transport_b.listen_addr().expect("should have actual listen addr");
        tokio::time::sleep(Duration::from_millis(50)).await;

        // A connects to B
        transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await?;

        // Both sides should receive PeerConnected events
        let event_a = tokio::time::timeout(
            Duration::from_secs(2),
            transport_a.recv_control(),
        )
        .await
        .expect("timeout waiting for control event A")
        .expect("control channel closed");

        let event_b = tokio::time::timeout(
            Duration::from_secs(2),
            transport_b.recv_control(),
        )
        .await
        .expect("timeout waiting for control event B")
        .expect("control channel closed");

        // Verify PeerConnected events
        match event_a {
            ControlEvent::PeerConnected { peer_id, .. } => {
                assert_eq!(peer_id, node_b_id, "A should see B connected");
            }
            other => panic!("expected PeerConnected, got {:?}", other),
        }

        match event_b {
            ControlEvent::PeerConnected { peer_id, .. } => {
                assert_eq!(peer_id, node_a_id, "B should see A connected");
            }
            other => panic!("expected PeerConnected, got {:?}", other),
        }

        transport_a.shutdown();
        transport_b.shutdown();
        Ok(())
    }

    #[tokio::test]
    async fn prekey_offer_routed_through_control_channel() {
        // Verify that a PrekeyOffer frame sent by one node arrives as a
        // ControlEvent::PrekeyOffer on the other node.

        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };
        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_a_id],
            ..Default::default()
        };

        let transport_a = NoiseTransport::new(id_a, config_a);
        let transport_b = NoiseTransport::new(id_b, config_b);

        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().expect("should have actual listen addr");
        tokio::time::sleep(Duration::from_millis(50)).await;

        transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await
            .unwrap();

        // Drain the PeerConnected events
        let _ = transport_a.recv_control().await;
        let _ = transport_b.recv_control().await;

        // A sends a PrekeyOffer to B
        let test_bundle = serde_json::json!({
            "identity_key": "aa".repeat(32),
            "signed_prekey": "bb".repeat(32),
        });
        let frame = Frame::PrekeyOffer {
            bundle: test_bundle.clone(),
        };
        transport_a.send_frame(&node_b_id, &frame).await.unwrap();

        // B should receive the PrekeyOffer as a control event
        let event = tokio::time::timeout(
            Duration::from_secs(2),
            transport_b.recv_control(),
        )
        .await
        .expect("timeout")
        .expect("channel closed");

        match event {
            ControlEvent::PrekeyOffer { peer_id, bundle, .. } => {
                assert_eq!(peer_id, node_a_id);
                assert_eq!(bundle, test_bundle);
            }
            other => panic!("expected PrekeyOffer, got {:?}", other),
        }

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn session_init_and_ack_routed() {
        // Verify SessionInit and SessionAck frames are routed through control channel.

        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        let port_b = 20035 + (rand::random::<u16>() % 100);
        let addr_b: SocketAddr = format!("127.0.0.1:{port_b}").parse().unwrap();

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };
        let config_b = TransportConfig {
            listen_addr: addr_b,
            whitelist: vec![node_a_id],
            ..Default::default()
        };

        let transport_a = NoiseTransport::new(id_a, config_a);
        let transport_b = NoiseTransport::new(id_b, config_b);

        transport_b.start_listener().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await
            .unwrap();

        // Drain PeerConnected
        let _ = transport_a.recv_control().await;
        let _ = transport_b.recv_control().await;

        // A sends SessionInit to B
        let init_data = serde_json::json!({
            "identity_key": "cc".repeat(32),
            "ephemeral_key": "dd".repeat(32),
            "ratchet_key": "ee".repeat(32),
        });
        let frame = Frame::SessionInit {
            init_data: init_data.clone(),
        };
        transport_a.send_frame(&node_b_id, &frame).await.unwrap();

        let event = tokio::time::timeout(
            Duration::from_secs(2),
            transport_b.recv_control(),
        )
        .await
        .expect("timeout")
        .expect("channel closed");

        match event {
            ControlEvent::SessionInit {
                peer_id,
                init_data: received,
                ..
            } => {
                assert_eq!(peer_id, node_a_id);
                assert_eq!(received, init_data);
            }
            other => panic!("expected SessionInit, got {:?}", other),
        }

        // B sends SessionAck to A
        transport_b
            .send_frame(&node_a_id, &Frame::SessionAck)
            .await
            .unwrap();

        let event = tokio::time::timeout(
            Duration::from_secs(2),
            transport_a.recv_control(),
        )
        .await
        .expect("timeout")
        .expect("channel closed");

        match event {
            ControlEvent::SessionAck { peer_id, .. } => {
                assert_eq!(peer_id, node_b_id);
            }
            other => panic!("expected SessionAck, got {:?}", other),
        }

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn message_ack_and_reject_routed() {
        // Verify MessageAck and MessageReject frames are routed through control channel.

        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        let port_b = 20135 + (rand::random::<u16>() % 100);
        let addr_b: SocketAddr = format!("127.0.0.1:{port_b}").parse().unwrap();

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };
        let config_b = TransportConfig {
            listen_addr: addr_b,
            whitelist: vec![node_a_id],
            ..Default::default()
        };

        let transport_a = NoiseTransport::new(id_a, config_a);
        let transport_b = NoiseTransport::new(id_b, config_b);

        transport_b.start_listener().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await
            .unwrap();

        // Drain PeerConnected
        let _ = transport_a.recv_control().await;
        let _ = transport_b.recv_control().await;

        // B sends MessageAck to A
        let test_id = konsensus_core::types::MessageId::compute(
            b"test",
            &konsensus_core::types::Nonce::generate(),
        );
        let ack = Frame::MessageAck { id: test_id, duplicate: false, paid_until_ms: None };
        transport_b.send_frame(&node_a_id, &ack).await.unwrap();

        let event = tokio::time::timeout(
            Duration::from_secs(2),
            transport_a.recv_control(),
        )
        .await
        .expect("timeout")
        .expect("channel closed");

        match event {
            ControlEvent::MessageAcked {
                duplicate: false,                peer_id,
                message_id,
                ..
            } => {
                assert_eq!(peer_id, node_b_id);
                assert_eq!(message_id, test_id);
            }
            other => panic!("expected MessageAcked, got {:?}", other),
        }

        // B sends MessageReject to A
        let reject = Frame::MessageReject {
            id: test_id,
            reason: "insufficient payment".into(),
        };
        transport_b.send_frame(&node_a_id, &reject).await.unwrap();

        let event = tokio::time::timeout(
            Duration::from_secs(2),
            transport_a.recv_control(),
        )
        .await
        .expect("timeout")
        .expect("channel closed");

        match event {
            ControlEvent::MessageRejected {
                peer_id,
                message_id,
                reason,
                ..
            } => {
                assert_eq!(peer_id, node_b_id);
                assert_eq!(message_id, test_id);
                assert_eq!(reason, "insufficient payment");
            }
            other => panic!("expected MessageRejected, got {:?}", other),
        }

        transport_a.shutdown();
        transport_b.shutdown();
    }

    /// Helper to set up two connected transports and drain PeerConnected events.
    async fn setup_connected_pair() -> (
        NoiseTransport,
        NoiseTransport,
        Arc<NodeIdentity>,
        Arc<NodeIdentity>,
        NodeId,
        NodeId,
    ) {
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };
        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_a_id],
            ..Default::default()
        };

        let transport_a = NoiseTransport::new(Arc::clone(&id_a), config_a);
        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);

        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().expect("should have actual listen addr");
        tokio::time::sleep(Duration::from_millis(50)).await;

        transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await
            .unwrap();

        // Drain PeerConnected events from both sides
        let _ = transport_a.recv_control().await;
        let _ = transport_b.recv_control().await;

        (transport_a, transport_b, id_a, id_b, node_a_id, node_b_id)
    }

    #[tokio::test]
    async fn price_table_routed_through_control_channel() {
        let (transport_a, transport_b, _id_a, _id_b, node_a_id, node_b_id) =
            setup_connected_pair().await;

        // A sends a PriceTable to B
        let mut prices = std::collections::HashMap::new();
        prices.insert("communication".to_string(), 25u64);
        prices.insert("files_media".to_string(), 100u64);

        let frame = Frame::PriceTable {
            prices: prices.clone(),
            block_height: 850_000,
            valid_blocks: 144,
            trust_discount: 0.0,
        };
        transport_a.send_frame(&node_b_id, &frame).await.unwrap();

        // B should receive PriceTableReceived control event
        let event = tokio::time::timeout(
            Duration::from_secs(2),
            transport_b.recv_control(),
        )
        .await
        .expect("timeout")
        .expect("channel closed");

        match event {
            ControlEvent::PriceTableReceived {
                peer_id,
                prices: recv_prices,
                block_height,
                valid_blocks,
                trust_discount,
                privileged,
            } => {
                assert_eq!(peer_id, node_a_id);
                assert_eq!(recv_prices, prices);
                assert_eq!(block_height, 850_000);
                assert_eq!(valid_blocks, 144);
                assert!((trust_discount - 0.0).abs() < f64::EPSILON);
                // setup_connected_pair federates both ends, so the reader stamps
                // privileged=true; this asserts the tag is wired end-to-end.
                assert!(privileged);
            }
            other => panic!("expected PriceTableReceived, got {:?}", other),
        }

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn price_query_and_response_routed() {
        let (transport_a, transport_b, _id_a, _id_b, node_a_id, node_b_id) =
            setup_connected_pair().await;

        // A sends a PriceQuery to B
        let query = Frame::PriceQuery { kind: 100 }; // KIND_CHAT
        transport_a.send_frame(&node_b_id, &query).await.unwrap();

        // B receives PriceQueryReceived
        let event = tokio::time::timeout(
            Duration::from_secs(2),
            transport_b.recv_control(),
        )
        .await
        .expect("timeout")
        .expect("channel closed");

        match event {
            ControlEvent::PriceQueryReceived { peer_id, kind, .. } => {
                assert_eq!(peer_id, node_a_id);
                assert_eq!(kind, 100);
            }
            other => panic!("expected PriceQueryReceived, got {:?}", other),
        }

        // B responds with PriceResponse
        let response = Frame::PriceResponse {
            kind: 100,
            price_msat: 50,
            block_height: 850_001,
        };
        transport_b.send_frame(&node_a_id, &response).await.unwrap();

        // A receives PriceResponseReceived
        let event = tokio::time::timeout(
            Duration::from_secs(2),
            transport_a.recv_control(),
        )
        .await
        .expect("timeout")
        .expect("channel closed");

        match event {
            ControlEvent::PriceResponseReceived {
                peer_id,
                kind,
                price_msat,
                block_height,
                privileged,
            } => {
                assert_eq!(peer_id, node_b_id);
                assert_eq!(kind, 100);
                assert_eq!(price_msat, 50);
                assert_eq!(block_height, 850_001);
                // Both ends federated by setup_connected_pair => privileged tag set.
                assert!(privileged);
            }
            other => panic!("expected PriceResponseReceived, got {:?}", other),
        }

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn peer_exchange_request_and_response_routed() {
        let (transport_a, transport_b, _id_a, _id_b, node_a_id, node_b_id) =
            setup_connected_pair().await;

        // A sends PeerExchangeRequest to B
        transport_a
            .send_frame(&node_b_id, &Frame::PeerExchangeRequest)
            .await
            .unwrap();

        // B receives PeerExchangeRequested
        let event = tokio::time::timeout(
            Duration::from_secs(2),
            transport_b.recv_control(),
        )
        .await
        .expect("timeout")
        .expect("channel closed");

        match event {
            ControlEvent::PeerExchangeRequested { peer_id, .. } => {
                assert_eq!(peer_id, node_a_id);
            }
            other => panic!("expected PeerExchangeRequested, got {:?}", other),
        }

        // B responds with a peer list
        let gamma_id = NodeId::from_bytes([42u8; 32]);
        let peer_entry = crate::wire::PeerExchangeEntry {
            node_id: gamma_id,
            addr: "10.0.0.3:9735".parse().unwrap(),
            label: Some("gamma".into()),
            tier: SovereigntyTier::T2,
        };
        let response = Frame::PeerExchangeResponse {
            peers: vec![peer_entry.clone()],
        };
        transport_b.send_frame(&node_a_id, &response).await.unwrap();

        // A receives PeerExchangeReceived
        let event = tokio::time::timeout(
            Duration::from_secs(2),
            transport_a.recv_control(),
        )
        .await
        .expect("timeout")
        .expect("channel closed");

        match event {
            ControlEvent::PeerExchangeReceived { peer_id, peers, .. } => {
                assert_eq!(peer_id, node_b_id);
                assert_eq!(peers.len(), 1);
                assert_eq!(peers[0].node_id, gamma_id);
                assert_eq!(peers[0].label.as_deref(), Some("gamma"));
                assert_eq!(peers[0].tier, SovereigntyTier::T2);
            }
            other => panic!("expected PeerExchangeReceived, got {:?}", other),
        }

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn ratchet_init_routed_through_control_channel() {
        let (transport_a, transport_b, _id_a, _id_b, node_a_id, node_b_id) =
            setup_connected_pair().await;

        // A sends RatchetInit to B
        let payload = b"ratchet-encrypted-init-payload".to_vec();
        let frame = Frame::RatchetInit {
            payload: payload.clone(),
        };
        transport_a.send_frame(&node_b_id, &frame).await.unwrap();

        // B should receive RatchetInit control event
        let event = tokio::time::timeout(
            Duration::from_secs(2),
            transport_b.recv_control(),
        )
        .await
        .expect("timeout")
        .expect("channel closed");

        match event {
            ControlEvent::RatchetInit {
                peer_id,
                payload: recv_payload,
                ..
            } => {
                assert_eq!(peer_id, node_a_id);
                assert_eq!(recv_payload, payload);
            }
            other => panic!("expected RatchetInit, got {:?}", other),
        }

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn graceful_disconnect_cleans_up_peer() {
        let (transport_a, transport_b, _id_a, _id_b, _node_a_id, node_b_id) =
            setup_connected_pair().await;

        assert!(transport_a.is_connected(&node_b_id).await);

        // A disconnects from B
        transport_a.disconnect(&node_b_id).await.unwrap();

        assert!(!transport_a.is_connected(&node_b_id).await);

        // Give B's reader task time to notice the disconnection
        tokio::time::sleep(Duration::from_millis(200)).await;

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn connected_peers_returns_correct_list() {
        let (transport_a, transport_b, _id_a, _id_b, _node_a_id, node_b_id) =
            setup_connected_pair().await;

        let peers_a = transport_a.connected_peers().await;
        assert_eq!(peers_a.len(), 1);
        assert_eq!(peers_a[0], node_b_id);

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn send_to_disconnected_peer_fails() {
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_b_id = *id_b.node_id();

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };

        let transport_a = NoiseTransport::new(id_a, config_a);
        let envelope = make_test_envelope(
            &NodeIdentity::from_mnemonic(TEST_MNEMONIC_A, "").unwrap(),
            &node_b_id,
        );

        // Send to a peer we're not connected to
        let result = transport_a.send(&node_b_id, &envelope).await;
        assert!(result.is_err());

        transport_a.shutdown();
    }

    #[tokio::test]
    async fn connect_to_unreachable_address_fails() {
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_b_id = *id_b.node_id();

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };

        let transport_a = NoiseTransport::new(id_a, config_a);

        // Try connecting to an address where nothing is listening
        let result = transport_a
            .connect(&node_b_id, "127.0.0.1:1")
            .await;

        assert!(result.is_err());
        transport_a.shutdown();
    }

    #[tokio::test]
    async fn empty_whitelist_rejects_outbound() {
        // A node with an empty whitelist cannot initiate connections
        // (Principle 3: closed mesh — empty whitelist = isolated node)
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        // A has empty whitelist — should fail to connect
        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![], // Empty = reject all
            ..Default::default()
        };

        // B whitelists A
        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_a_id],
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let transport_a = NoiseTransport::new(Arc::clone(&id_a), config_a);

        // Should fail — A's empty whitelist rejects all outbound
        let result = transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await;

        assert!(result.is_err(), "empty whitelist must reject all connections");
        assert!(!transport_a.is_connected(&node_b_id).await);

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn empty_whitelist_rejects_inbound() {
        // A node with an empty whitelist also rejects inbound connections
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        // B has empty whitelist — should reject inbound from A
        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![], // Empty = reject all
            ..Default::default()
        };

        // A whitelists B
        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let transport_a = NoiseTransport::new(Arc::clone(&id_a), config_a);

        // A can connect (A whitelists B), but B will reject the inbound
        // connection after the federation handshake. A may or may not get
        // an error from connect(), but B should not register A as a peer.
        let _ = transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await;

        // Give B time to process and reject
        tokio::time::sleep(Duration::from_millis(200)).await;

        // B should NOT see A as connected (empty whitelist rejects all inbound)
        assert!(
            !transport_b.is_connected(&node_a_id).await,
            "empty whitelist node must not accept inbound peers"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }

    // ─── M1a price-admission transport (ReachabilityMode::PriceOpen) ────────────

    #[tokio::test]
    async fn priceopen_responder_admits_unprivileged_stranger() {
        // M1a wall-2 inversion: a responder in PriceOpen mode with an EMPTY
        // whitelist completes the Noise handshake with a NON-whitelisted initiator,
        // registers it as a peer, and tags the session privileged == false.
        // Ciphertext transport is established (P4) — the per-message PaymentGate,
        // not the transport, is the admission authority (P2).
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        // B is the responder: PriceOpen + EMPTY whitelist (a true stranger inbound).
        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![],
            admission_mode: ReachabilityMode::PriceOpen,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
            ..Default::default()
        };

        // A is the initiator. A whitelists B so A's own outbound wall passes; A's
        // session toward B is privileged, but that is independent of B's view of A.
        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let transport_a = NoiseTransport::new(Arc::clone(&id_a), config_a);

        transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await
            .expect("PriceOpen responder must admit a non-whitelisted initiator");

        // Give B time to register the inbound peer.
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert!(
            transport_b.is_connected(&node_a_id).await,
            "PriceOpen responder must register the stranger as a connected peer"
        );

        // The stranger's session on B must be UNPRIVILEGED.
        {
            let peers = transport_b.peers.read().await;
            let conn = peers.get(&node_a_id).expect("stranger peer present on B");
            let conn = conn.lock().await;
            assert!(
                !conn.privileged,
                "non-whitelisted PriceOpen peer must be tagged privileged == false"
            );
        }

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn priceopen_connect_dials_stranger() {
        // M1a wall-3 inversion: an initiator in PriceOpen mode with an EMPTY
        // whitelist may dial a non-whitelisted peer; the outbound wall is skipped.
        // The resulting initiator-side session is tagged privileged == false.
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        // A: PriceOpen + EMPTY whitelist — must still be able to dial a stranger.
        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![],
            admission_mode: ReachabilityMode::PriceOpen,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
            ..Default::default()
        };

        // B: PriceOpen so it admits the inbound stranger (A is not in B's whitelist).
        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![],
            admission_mode: ReachabilityMode::PriceOpen,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let transport_a = NoiseTransport::new(Arc::clone(&id_a), config_a);

        transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await
            .expect("PriceOpen initiator must dial a non-whitelisted peer");

        assert!(
            transport_a.is_connected(&node_b_id).await,
            "PriceOpen initiator must register the dialed stranger"
        );

        // A's session toward the stranger B is UNPRIVILEGED (B not in A's whitelist).
        {
            let peers = transport_a.peers.read().await;
            let conn = peers.get(&node_b_id).expect("dialed peer present on A");
            let conn = conn.lock().await;
            assert!(
                !conn.privileged,
                "initiator-side session to a non-whitelisted peer must be privileged == false"
            );
        }

        // Sanity: B saw A connect too (the responder also admitted the stranger).
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(transport_b.is_connected(&node_a_id).await);

        transport_a.shutdown();
        transport_b.shutdown();
    }

    // ─── M1b promote-on-paid + reader stamping ───────────────────────────────

    #[tokio::test]
    async fn promote_to_privileged_flips_unprivileged_connection() {
        // M1b step 4: after the message-plane gate accepts a settled payment, the
        // handler calls promote_to_privileged(sender). It must flip the in-memory
        // flag on the connection keyed by that sender, and subsequent reader frame
        // stamps must read `true`.
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        // B: PriceOpen responder with empty whitelist → admits A unprivileged.
        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![],
            admission_mode: ReachabilityMode::PriceOpen,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
            ..Default::default()
        };
        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let transport_a = NoiseTransport::new(Arc::clone(&id_a), config_a);
        transport_a.connect(&node_b_id, &addr_b.to_string()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;

        // A starts UNPRIVILEGED on B.
        {
            let peers = transport_b.peers.read().await;
            let conn = peers.get(&node_a_id).expect("stranger present").lock().await;
            assert!(!conn.privileged, "stranger must start unprivileged");
        }

        // Promote returns true and flips the flag.
        assert!(
            transport_b.promote_to_privileged(&node_a_id).await,
            "promote must find and flip the live stranger connection"
        );
        {
            let peers = transport_b.peers.read().await;
            let conn = peers.get(&node_a_id).expect("stranger present").lock().await;
            assert!(conn.privileged, "promote_to_privileged must flip the flag to true");
        }

        // Promoting an unknown sender returns false (no connection to promote).
        let stranger = NodeId::from_bytes([7u8; 32]);
        assert!(
            !transport_b.promote_to_privileged(&stranger).await,
            "promote on a sender with no live connection must return false"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }

    /// Each frame B can send A, and whether it completes an act A paid for.
    fn frames_from_payee(payee: &NodeIdentity, payer: &NodeId) -> Vec<(Frame, bool)> {
        vec![
            (Frame::PrekeyOffer { bundle: serde_json::json!({}) }, true),
            (Frame::SessionInit { init_data: serde_json::json!({}) }, true),
            (Frame::SessionAck, true),
            (Frame::RatchetInit { payload: vec![1, 2, 3] }, true),
            (Frame::MessageAck { id: konsensus_core::types::MessageId::from_bytes([1u8; 32]), duplicate: false, paid_until_ms: None }, true),
            (Frame::MessageReject { id: konsensus_core::types::MessageId::from_bytes([2u8; 32]), reason: "r".into() }, true),
            (
                Frame::PriceTable {
                    prices: HashMap::from([("chat".to_string(), 2_000)]),
                    block_height: 1,
                    valid_blocks: 10,
                    trust_discount: 0.0,
                },
                true,
            ),
            (Frame::PriceResponse { kind: 0, price_msat: 2_000, block_height: 1 }, true),
            (Frame::PriceQuery { kind: 0 }, false),
            (Frame::RequestInvoice { request_id: "r".into(), amount_msat: 1_000, purpose: "konsensus message".into() }, false),
            (Frame::PeerExchangeRequest, false),
            (Frame::PeerExchangeResponse { peers: vec![] }, false),
            (
                Frame::LightningInfo {
                    ln_pubkey: "02".repeat(33),
                    ln_addr: None,
                    identity_sig: vec![],
                },
                false,
            ),
            (
                Frame::Gossip(Box::new(make_test_envelope(payee, payer))),
                false,
            ),
        ]
    }

    /// The next control event on `transport` that carries a privilege stamp.
    async fn next_stamp(transport: &NoiseTransport) -> bool {
        loop {
            let event = tokio::time::timeout(Duration::from_secs(5), transport.recv_control())
                .await
                .expect("control event")
                .expect("control channel open");
            let stamp = match event {
                ControlEvent::PeerConnected { .. } => continue,
                ControlEvent::PrekeyOffer { privileged, .. }
                | ControlEvent::SessionInit { privileged, .. }
                | ControlEvent::SessionAck { privileged, .. }
                | ControlEvent::RatchetInit { privileged, .. }
                | ControlEvent::MessageAcked { privileged, .. }
                | ControlEvent::MessageRejected { privileged, .. }
                | ControlEvent::PriceTableReceived { privileged, .. }
                | ControlEvent::PriceQueryReceived { privileged, .. }
                | ControlEvent::PriceResponseReceived { privileged, .. }
                | ControlEvent::InvoiceRequested { privileged, .. }
                | ControlEvent::PeerExchangeRequested { privileged, .. }
                | ControlEvent::PeerExchangeReceived { privileged, .. }
                | ControlEvent::LightningInfoReceived { privileged, .. }
                | ControlEvent::GossipReceived { privileged, .. } => privileged,
                other => panic!("unexpected control event {other:?}"),
            };
            return stamp;
        }
    }

    #[tokio::test]
    async fn admission_paid_connection_accepts_only_the_bought_frames() {
        // BUG-PSI: A (payer) dials B (payee) as a stranger; nobody lists anybody.
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let (node_a_id, node_b_id) = (*id_a.node_id(), *id_b.node_id());
        let open = || TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            admission_mode: ReachabilityMode::PriceOpen,
            ..Default::default()
        };
        let transport_b = NoiseTransport::new(Arc::clone(&id_b), open());
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap().to_string();
        let transport_a = NoiseTransport::new(Arc::clone(&id_a), open());
        transport_a.connect(&node_b_id, &addr_b).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let frames = frames_from_payee(&id_b, &node_a_id);

        // Before A pays: every frame from B is stamped unprivileged.
        for (frame, _) in &frames {
            transport_b.send_frame(&node_a_id, frame).await.unwrap();
            assert!(!next_stamp(&transport_a).await, "unpaid: {frame:?}");
        }

        // A settles B's admission on this connection: exactly the frames that
        // complete the paid act pass; peer exchange, Lightning info, gossip,
        // price queries and invoice requests stay privileged-only.
        let since = transport_a.connected_since(&node_b_id).await.unwrap();
        transport_a.mark_admission_paid(&node_b_id, since).await;
        for (frame, bought) in &frames {
            transport_b.send_frame(&node_a_id, frame).await.unwrap();
            assert_eq!(next_stamp(&transport_a).await, *bought, "paid: {frame:?}");
        }
        // Self-heal offers our prekey to the node we paid; `privileged` itself
        // is untouched (the privileged list stays strict for security
        // callers), and the payee gets nothing from our payment.
        assert_eq!(transport_a.connected_session_peers().await, vec![node_b_id]);
        assert!(transport_a.connected_privileged_peers().await.is_empty());
        assert!(!transport_a.peers.read().await.get(&node_b_id).unwrap().lock().await.privileged);
        assert!(transport_b.connected_privileged_peers().await.is_empty());
        assert!(!transport_b.admission_paid_on_connection(&node_a_id).await);

        // A reconnect is a new connection: nothing carries over (no durable
        // admission object), and a mark for the old generation is ignored.
        transport_a.disconnect(&node_b_id).await.unwrap();
        transport_a.connect(&node_b_id, &addr_b).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        transport_a.mark_admission_paid(&node_b_id, since).await;
        assert!(!transport_a.admission_paid_on_connection(&node_b_id).await);
        assert!(transport_a.connected_session_peers().await.is_empty());
        transport_b.send_frame(&node_a_id, &Frame::PrekeyOffer { bundle: serde_json::json!({}) }).await.unwrap();
        assert!(!next_stamp(&transport_a).await, "a new connection starts unpaid");

        // Review P1: a proof bound to the old generation is never written to
        // its replacement; `NotConnected` proves nothing went out.
        let proof = make_test_envelope(&id_a, &node_b_id);
        let replaced = transport_a.send_on_connection(&node_b_id, Some(since), &proof).await;
        assert!(matches!(replaced, Err(TransportError::NotConnected(_))), "{replaced:?}");
        assert!(matches!(
            transport_a.send_on_connection(&node_b_id, None, &proof).await,
            Err(TransportError::NotConnected(_))
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(300), transport_b.recv()).await.is_err(),
            "the proof reached the replacement connection"
        );
        let live = transport_a.connected_since(&node_b_id).await;
        transport_a.send_on_connection(&node_b_id, live, &proof).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), transport_b.recv()).await.unwrap().unwrap();
        assert_eq!(got.id, proof.id, "sent on the live generation");

        // A connection captured before it was replaced (closed) is refused
        // under its lock as NotConnected: nothing is written to it.
        let captured = Arc::clone(transport_a.peers.read().await.get(&node_b_id).unwrap());
        captured.close();
        let closed = write_envelope(&captured, &make_test_envelope(&id_a, &node_b_id)).await;
        assert!(matches!(closed, Err(TransportError::NotConnected(_))), "{closed:?}");

        transport_a.shutdown();
        transport_b.shutdown();
    }

    /// #102 review: an eager PrekeyOffer is written only on the exact
    /// generation that holds the standing it was sent for. A replacement
    /// (new generation), a connection without the standing, or a closed one
    /// gets nothing, and the caller sees NotConnected.
    #[tokio::test]
    async fn eager_frames_go_only_to_the_exact_paid_or_promoted_generation() {
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let (node_a_id, node_b_id) = (*id_a.node_id(), *id_b.node_id());
        let open = || TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            admission_mode: ReachabilityMode::PriceOpen,
            ..Default::default()
        };
        let transport_b = NoiseTransport::new(Arc::clone(&id_b), open());
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap().to_string();
        let transport_a = NoiseTransport::new(Arc::clone(&id_a), open());
        transport_a.connect(&node_b_id, &addr_b).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let offer = Frame::PrekeyOffer { bundle: serde_json::json!({}) }.to_bytes().unwrap();
        // Whether `t` receives a PrekeyOffer within a short window.
        async fn offered(t: &NoiseTransport) -> bool {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
            while let Ok(Some(event)) = tokio::time::timeout_at(deadline, t.recv_control()).await {
                if matches!(event, ControlEvent::PrekeyOffer { .. }) { return true; }
            }
            false
        }

        // Payer side: A paid B's admission on generation g1.
        let g1 = transport_a.connected_since(&node_b_id).await.unwrap();
        let unpaid = transport_a.send_raw_frame_on(&node_b_id, g1, Standing::AdmissionPaid, &offer).await;
        assert!(matches!(unpaid, Err(TransportError::NotConnected(_))), "not paid yet: {unpaid:?}");
        assert!(!offered(&transport_b).await, "an unpaid connection got the offer");
        transport_a.mark_admission_paid(&node_b_id, g1).await;

        // Payee side: B promotes A's connection after A's payment.
        let promoted = transport_b.promote_to_privileged_at(&node_a_id).await.expect("live connection");

        // Both connections are replaced by a reconnect: the checks passed for
        // g1 / `promoted`; the replacement is unpaid and unprivileged.
        transport_a.disconnect(&node_b_id).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        transport_a.connect(&node_b_id, &addr_b).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let g2 = transport_a.connected_since(&node_b_id).await.unwrap();
        assert_ne!(g1, g2);
        let stale = transport_a.send_raw_frame_on(&node_b_id, g1, Standing::AdmissionPaid, &offer).await;
        assert!(matches!(stale, Err(TransportError::NotConnected(_))), "{stale:?}");
        assert!(!offered(&transport_b).await, "the payer's offer reached the unpaid replacement");
        let stale = transport_b.send_raw_frame_on(&node_a_id, promoted, Standing::Privileged, &offer).await;
        assert!(matches!(stale, Err(TransportError::NotConnected(_))), "{stale:?}");
        assert!(!offered(&transport_a).await, "the payee's offer reached the unpromoted replacement");
        // The live replacement without the standing gets nothing either.
        let live_b = transport_b.connected_since(&node_a_id).await.unwrap();
        let unpromoted = transport_b.send_raw_frame_on(&node_a_id, live_b, Standing::Privileged, &offer).await;
        assert!(matches!(unpromoted, Err(TransportError::NotConnected(_))), "{unpromoted:?}");
        let unpaid = transport_a.send_raw_frame_on(&node_b_id, g2, Standing::AdmissionPaid, &offer).await;
        assert!(matches!(unpaid, Err(TransportError::NotConnected(_))), "{unpaid:?}");
        assert!(!offered(&transport_b).await && !offered(&transport_a).await);

        // Once g2 is paid for, the offer goes on it.
        transport_a.mark_admission_paid(&node_b_id, g2).await;
        transport_a.send_raw_frame_on(&node_b_id, g2, Standing::AdmissionPaid, &offer).await.unwrap();
        assert!(offered(&transport_b).await, "sent on the paid generation");

        // A captured connection that is closed before the write gets nothing.
        transport_a.peers.read().await.get(&node_b_id).unwrap().close();
        let closed = transport_a.send_raw_frame_on(&node_b_id, g2, Standing::AdmissionPaid, &offer).await;
        assert!(matches!(closed, Err(TransportError::NotConnected(_))), "{closed:?}");

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn whitelisting_a_live_peer_privileges_its_connection() {
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let (node_a_id, node_b_id) = (*id_a.node_id(), *id_b.node_id());
        let open = || TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            admission_mode: ReachabilityMode::PriceOpen,
            ..Default::default()
        };
        let transport_b = NoiseTransport::new(Arc::clone(&id_b), open());
        transport_b.start_listener().await.unwrap();
        let transport_a = NoiseTransport::new(Arc::clone(&id_a), open());
        transport_a.connect(&node_b_id, &transport_b.listen_addr().unwrap().to_string()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(transport_b.connected_privileged_peers().await.is_empty());

        // The owner adds A: B's live connection to A is privileged at once.
        transport_b.add_to_whitelist(&node_a_id).await;
        assert_eq!(transport_b.connected_privileged_peers().await, vec![node_a_id]);
        // Only on B's side, and removal does not demote a live connection.
        assert!(transport_a.connected_privileged_peers().await.is_empty());
        transport_b.remove_from_whitelist(&node_a_id).await;
        assert_eq!(transport_b.connected_privileged_peers().await, vec![node_a_id]);

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn whitelisting_a_live_peer_announces_admission_once() {
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let (node_a_id, node_b_id) = (*id_a.node_id(), *id_b.node_id());
        let open = || TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            admission_mode: ReachabilityMode::PriceOpen,
            ..Default::default()
        };
        let transport_b = NoiseTransport::new(id_b, open());
        transport_b.start_listener().await.unwrap();
        let transport_a = NoiseTransport::new(id_a, open());
        transport_a
            .connect(&node_b_id, &transport_b.listen_addr().unwrap().to_string())
            .await
            .unwrap();
        let initial = tokio::time::timeout(Duration::from_secs(5), transport_b.recv_control())
            .await
            .expect("initial connection event")
            .unwrap();
        assert!(matches!(
            initial,
            ControlEvent::PeerConnected { peer_id, privileged: false, .. } if peer_id == node_a_id
        ));
        let conn = Arc::clone(transport_b.peers.read().await.get(&node_a_id).unwrap());

        // A full dispatcher queue must not block admission or retain its locks.
        let queued = transport_b.control_tx.capacity();
        for _ in 0..queued {
            transport_b
                .control_tx
                .try_send(ControlEvent::PeerConnected {
                    peer_id: node_b_id,
                    privileged: false,
                    connected_at: Instant::now(),
                })
                .unwrap();
        }
        tokio::time::timeout(
            Duration::from_secs(1),
            transport_b.add_to_whitelist(&node_a_id),
        )
        .await
        .expect("admission must return while the control queue is full");
        tokio::task::yield_now().await;
        tokio::time::timeout(Duration::from_secs(1), async {
            let _whitelist = transport_b.whitelist.write().await;
            let _peers = transport_b.peers.write().await;
            assert!(conn.lock().await.privileged);
        })
        .await
        .expect("queued admission must release whitelist, peers and connection locks");

        // Repeated admission, even after whitelist removal, must not reannounce
        // a connection that is already privileged.
        transport_b.add_to_whitelist(&node_a_id).await;
        transport_b.remove_from_whitelist(&node_a_id).await;
        transport_b.add_to_whitelist(&node_a_id).await;
        for _ in 0..queued {
            let filler = tokio::time::timeout(Duration::from_secs(1), transport_b.recv_control())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                filler,
                ControlEvent::PeerConnected { peer_id, privileged: false, .. } if peer_id == node_b_id
            ));
        }
        let admitted = tokio::time::timeout(Duration::from_secs(1), transport_b.recv_control())
            .await
            .expect("live admission must announce privileged PeerConnected")
            .unwrap();
        assert!(matches!(
            admitted,
            ControlEvent::PeerConnected { peer_id, privileged: true, connected_at }
                if peer_id == node_a_id && connected_at == conn.connected_at
        ), "the admission names the live connection it promoted");
        assert_eq!(
            transport_b.connected_since(&node_a_id).await,
            Some(conn.connected_at)
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), transport_b.recv_control())
                .await
                .is_err(),
            "an already privileged connection must not announce admission again"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn connected_privileged_peers_excludes_unprivileged_until_promoted() {
        // P2 regression (no prekey before settlement): the E2EE self-heal loop must
        // iterate `connected_privileged_peers`, NOT `connected_peers`, so an unpaid
        // PriceOpen stranger never receives a proactively self-healed X3DH prekey
        // bundle. An unprivileged connection is EXCLUDED from
        // `connected_privileged_peers` while still present in `connected_peers`;
        // a settled-payment promotion moves it into the privileged self-heal set.
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        // B: PriceOpen responder, empty whitelist → admits A UNPRIVILEGED.
        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![],
            admission_mode: ReachabilityMode::PriceOpen,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
            ..Default::default()
        };
        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let transport_a = NoiseTransport::new(Arc::clone(&id_a), config_a);
        transport_a.connect(&node_b_id, &addr_b.to_string()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;

        // A is CONNECTED to B but UNPRIVILEGED: present in connected_peers,
        // ABSENT from connected_privileged_peers (the self-heal set).
        assert!(
            transport_b.connected_peers().await.contains(&node_a_id),
            "stranger must be connected"
        );
        assert!(
            !transport_b
                .connected_privileged_peers()
                .await
                .contains(&node_a_id),
            "unprivileged stranger must NOT be in the privileged self-heal set — \
             no prekey before settlement (P2)"
        );

        // Settled-payment promotion moves A into the privileged self-heal set.
        assert!(transport_b.promote_to_privileged(&node_a_id).await);
        assert!(
            transport_b
                .connected_privileged_peers()
                .await
                .contains(&node_a_id),
            "after promotion the paid peer is eligible for E2EE self-heal"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn promote_binds_sender_to_its_own_connection() {
        // M1b step 4 anti-relay binding: the peer map is keyed by the AUTHENTICATED
        // federation NodeId. Promoting `sender` flips ONLY the connection that
        // authenticated as `sender` — a different live connection (a would-be
        // relayer forwarding sender's proof) is NEVER promoted.
        let id_a = make_identity(TEST_MNEMONIC_A); // the payer (sender)
        let id_b = make_identity(TEST_MNEMONIC_B); // our node (the promoter)
        let id_c = make_identity(TEST_MNEMONIC_C); // an unrelated relayer connection
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();
        let node_c_id = *id_c.node_id();

        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![],
            admission_mode: ReachabilityMode::PriceOpen,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
            ..Default::default()
        };
        let open = |wl: Vec<NodeId>| TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: wl,
            admission_mode: ReachabilityMode::PriceOpen,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let transport_a = NoiseTransport::new(Arc::clone(&id_a), open(vec![]));
        let transport_c = NoiseTransport::new(Arc::clone(&id_c), open(vec![]));
        transport_a.connect(&node_b_id, &addr_b.to_string()).await.unwrap();
        transport_c.connect(&node_b_id, &addr_b.to_string()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;

        // Both strangers are connected and unprivileged on B.
        assert!(transport_b.is_connected(&node_a_id).await);
        assert!(transport_b.is_connected(&node_c_id).await);

        // A pays → we promote by A's sender id. C (the relayer) must stay UNPRIVILEGED.
        assert!(transport_b.promote_to_privileged(&node_a_id).await);
        {
            let peers = transport_b.peers.read().await;
            let a = peers.get(&node_a_id).unwrap().lock().await;
            assert!(a.privileged, "the paying sender's own connection is promoted");
        }
        {
            let peers = transport_b.peers.read().await;
            let c = peers.get(&node_c_id).unwrap().lock().await;
            assert!(
                !c.privileged,
                "a relayer's connection must NOT be promoted by someone else's proof"
            );
        }

        transport_a.shutdown();
        transport_b.shutdown();
        transport_c.shutdown();
    }

    #[tokio::test]
    async fn reader_stamps_current_privilege_onto_control_events() {
        // M1b step 1: the reader stamps `conn.privileged` onto dangerous control
        // events per frame. Before promotion the stamp is false; after promotion
        // the NEXT frame is stamped true. Drive a PriceQuery frame across the wire.
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![],
            admission_mode: ReachabilityMode::PriceOpen,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
            ..Default::default()
        };
        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            admission_mode: ReachabilityMode::PriceOpen,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let transport_a = NoiseTransport::new(Arc::clone(&id_a), config_a);
        transport_a.connect(&node_b_id, &addr_b.to_string()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Drain B's PeerConnected for A.
        let _ = tokio::time::timeout(Duration::from_secs(1), transport_b.recv_control()).await;

        // A → B PriceQuery; B's reader stamps privileged == false (stranger).
        transport_a.send_frame(&node_b_id, &Frame::PriceQuery { kind: 0 }).await.unwrap();
        let ev = loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), transport_b.recv_control())
                .await
                .expect("timeout")
                .expect("closed");
            if let ControlEvent::PriceQueryReceived { privileged, peer_id, .. } = ev {
                assert_eq!(peer_id, node_a_id);
                break privileged;
            }
        };
        assert!(!ev, "unprivileged stranger's PriceQuery must be stamped privileged == false");

        // Promote A, then a SECOND PriceQuery must be stamped privileged == true.
        assert!(transport_b.promote_to_privileged(&node_a_id).await);
        transport_a.send_frame(&node_b_id, &Frame::PriceQuery { kind: 0 }).await.unwrap();
        let ev2 = loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), transport_b.recv_control())
                .await
                .expect("timeout")
                .expect("closed");
            if let ControlEvent::PriceQueryReceived { privileged, .. } = ev {
                break privileged;
            }
        };
        assert!(ev2, "after promotion the next frame must be stamped privileged == true");

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn whitelist_responder_still_rejects_empty() {
        // M1a regression: the wall-2 inversion is MODE-GATED. A responder in the
        // DEFAULT Whitelist mode with an empty whitelist still rejects a stranger
        // inbound (byte-identical to pre-M1) — the default closed-mesh path is
        // untouched.
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        // B: Whitelist mode (explicit), EMPTY whitelist — must reject inbound.
        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![],
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
            ..Default::default()
        };

        // A whitelists B so A's outbound wall passes and it actually dials B.
        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let transport_a = NoiseTransport::new(Arc::clone(&id_a), config_a);

        let _ = transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await;

        tokio::time::sleep(Duration::from_millis(200)).await;

        assert!(
            !transport_b.is_connected(&node_a_id).await,
            "Whitelist-mode responder with empty whitelist must still reject inbound"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn disconnect_non_connected_peer_is_noop() {
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_b_id = *id_b.node_id();

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };

        let transport_a = NoiseTransport::new(id_a, config_a);

        // Disconnecting a peer we never connected to should succeed (noop)
        let result = transport_a.disconnect(&node_b_id).await;
        assert!(result.is_ok());

        transport_a.shutdown();
    }

    #[tokio::test]
    async fn connected_peers_empty_by_default() {
        let id_a = make_identity(TEST_MNEMONIC_A);

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![],
            ..Default::default()
        };

        let transport_a = NoiseTransport::new(id_a, config_a);

        let peers = transport_a.connected_peers().await;
        assert!(peers.is_empty());

        transport_a.shutdown();
    }

    #[tokio::test]
    async fn listen_addr_none_before_start() {
        let id_a = make_identity(TEST_MNEMONIC_A);

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![],
            ..Default::default()
        };

        let transport_a = NoiseTransport::new(id_a, config_a);

        // Before start_listener, listen_addr should be None
        assert!(transport_a.listen_addr().is_none());

        transport_a.shutdown();
    }

    #[tokio::test]
    async fn listen_addr_set_after_start() {
        let id_a = make_identity(TEST_MNEMONIC_A);

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![],
            ..Default::default()
        };

        let transport_a = NoiseTransport::new(id_a, config_a);
        transport_a.start_listener().await.unwrap();

        let addr = transport_a.listen_addr();
        assert!(addr.is_some());
        // OS should have assigned a real port
        assert_ne!(addr.unwrap().port(), 0);

        transport_a.shutdown();
    }

    #[tokio::test]
    async fn version_mismatch_rejects_connection() {
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        // A uses version 2, B uses version 99
        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            version: 2,
            ..Default::default()
        };

        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_a_id],
            version: 99, // mismatched version
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let transport_a = NoiseTransport::new(Arc::clone(&id_a), config_a);

        // A tries to connect to B. The federation handshake should fail
        // because A sends Hello with version=2, B expects version=99
        // and responds with HelloAck version=99, which A rejects.
        let result = transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await;

        assert!(result.is_err());
        let err_msg = format!("{:?}", result.unwrap_err());
        assert!(
            err_msg.contains("version") || err_msg.contains("mismatch") || err_msg.contains("Rejected"),
            "expected version mismatch error, got: {err_msg}"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[test]
    fn verify_identity_binding_empty_signature() {
        let identity = NodeIdentity::from_mnemonic(TEST_MNEMONIC_A, "").unwrap();
        let x25519_public = identity.x25519_public().as_bytes().to_vec();

        // Empty signature should fail
        let result = verify_identity_binding(
            identity.node_id(),
            &x25519_public,
            &[],
        );
        assert!(result.is_err());
    }

    #[test]
    fn verify_identity_binding_truncated_signature() {
        let identity = NodeIdentity::from_mnemonic(TEST_MNEMONIC_A, "").unwrap();
        let x25519_public = identity.x25519_public().as_bytes().to_vec();

        use ed25519_dalek::Signer;
        let sig = identity.ed25519_signing_key().sign(&x25519_public);
        let sig_bytes = sig.to_bytes();

        // Truncate to 32 bytes (Ed25519 sig is 64 bytes)
        let result = verify_identity_binding(
            identity.node_id(),
            &x25519_public,
            &sig_bytes[..32],
        );
        assert!(result.is_err());
    }

    #[test]
    fn verify_identity_binding_wrong_message() {
        let identity = NodeIdentity::from_mnemonic(TEST_MNEMONIC_A, "").unwrap();
        let x25519_public = identity.x25519_public().as_bytes().to_vec();

        use ed25519_dalek::Signer;
        // Sign a different message (not the x25519 public key)
        let sig = identity.ed25519_signing_key().sign(b"wrong message");

        let result = verify_identity_binding(
            identity.node_id(),
            &x25519_public,
            &sig.to_bytes(),
        );
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn bidirectional_message_exchange() {
        let (transport_a, transport_b, id_a, id_b, node_a_id, node_b_id) =
            setup_connected_pair().await;

        // A sends to B
        let envelope_a = make_test_envelope(&id_a, &node_b_id);
        transport_a.send(&node_b_id, &envelope_a).await.unwrap();

        let received_by_b = transport_b.recv().await.unwrap();
        assert_eq!(received_by_b.sender, envelope_a.sender);

        // B sends to A
        let envelope_b = make_test_envelope(&id_b, &node_a_id);
        transport_b.send(&node_a_id, &envelope_b).await.unwrap();

        let received_by_a = transport_a.recv().await.unwrap();
        assert_eq!(received_by_a.sender, envelope_b.sender);

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn multiple_messages_in_sequence() {
        let (transport_a, transport_b, id_a, _id_b, _node_a_id, node_b_id) =
            setup_connected_pair().await;

        // Send 5 messages from A to B
        for _ in 0..5 {
            let envelope = make_test_envelope(&id_a, &node_b_id);
            transport_a.send(&node_b_id, &envelope).await.unwrap();
        }

        // B should receive all 5
        for _ in 0..5 {
            let received = transport_b.recv().await.unwrap();
            assert_eq!(received.sender, *id_a.node_id());
        }

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[test]
    fn transport_config_default_values() {
        let config = TransportConfig::default();
        assert_eq!(config.version, 2);
        assert_eq!(config.tier, SovereigntyTier::T1);
        assert!(config.capabilities.contains(&Capability::X3dh));
        assert!(config.whitelist.is_empty());
    }

    /// Peer sending 11 garbage frames within 60 seconds gets disconnected and banned.
    #[tokio::test]
    async fn frame_validation_budget_exceeded_disconnects_peer() {
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };

        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_a_id],
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let transport_a = NoiseTransport::new(Arc::clone(&id_a), config_a);
        transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await
            .unwrap();

        assert!(transport_a.is_connected(&node_b_id).await);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(transport_b.is_connected(&node_a_id).await);

        // Send 11 garbage frames from A to B (exceeds budget of 10)
        for i in 0..11 {
            let garbage = format!("{{invalid json garbage frame {i}");
            let result = transport_a
                .send_raw_bytes(&node_b_id, garbage.as_bytes())
                .await;
            if result.is_err() {
                // Connection may have been torn down from B's side
                break;
            }
            // Small delay to let B's reader task process each frame
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Wait for B to process all frames and disconnect A
        tokio::time::sleep(Duration::from_millis(200)).await;

        // B should have disconnected A
        assert!(
            !transport_b.is_connected(&node_a_id).await,
            "peer A should be disconnected after exceeding frame validation budget"
        );

        // B should have banned A
        let bans = transport_b.banned_peers.read().await;
        assert!(
            bans.contains_key(&node_a_id),
            "peer A should be in B's ban list"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn oversized_control_fields_count_toward_invalid_frame_ban() {
        let oversized = Frame::InvoiceError {
            request_id: "cap-ban".into(),
            reason: "x".repeat(crate::wire::MAX_CONTROL_REASON_BYTES + 1),
        }.to_bytes().unwrap();
        assert_invalid_frames_ban_peer(&oversized).await;
    }

    #[tokio::test]
    async fn global_string_tokens_count_toward_invalid_frame_ban() {
        let value = "x".repeat(crate::wire::MAX_BOLT11_BYTES * 6);
        // The ignored escaped key used to be accepted, so it never charged
        // the invalid-frame budget. Keep the connection open with a Ping.
        for json in [
            format!(r#"{{"Ping":{{"nonce":1,"\n{value}":1}}}}"#),
            format!(r#"{{"Ping":{{"nonce":"\n{value}"}}}}"#),
        ] {
            assert_invalid_frames_ban_peer(json.as_bytes()).await;
        }
    }

    async fn assert_invalid_frames_ban_peer(oversized: &[u8]) {
        let (transport_a, transport_b, _id_a, _id_b, node_a_id, node_b_id) =
            setup_connected_pair().await;
        // Valid JSON and a known variant must still consume the invalid budget.
        for _ in 0..20 {
            if transport_a.send_raw_bytes(&node_b_id, oversized).await.is_err() {
                break;
            }
        }
        let banned = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if transport_b.banned_peers.read().await.contains_key(&node_a_id) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }).await;
        transport_a.shutdown();
        transport_b.shutdown();
        assert!(banned.is_ok(), "oversized fields must exhaust the invalid-frame budget");
        assert!(!transport_b.is_connected(&node_a_id).await);
    }

    /// A few garbage frames well under budget, even with a valid frame mixed in,
    /// leave the peer connected. This is the legitimate-but-noisy peer case: the
    /// leaky bucket tolerates occasional bad frames.
    #[tokio::test]
    async fn frame_validation_budget_tolerates_occasional_garbage() {
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };

        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_a_id],
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let transport_a = NoiseTransport::new(Arc::clone(&id_a), config_a);
        transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(transport_b.is_connected(&node_a_id).await);

        // Send 5 garbage frames (well below budget of 10)
        for i in 0..5 {
            let garbage = format!("not valid json {i}");
            transport_a
                .send_raw_bytes(&node_b_id, garbage.as_bytes())
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Send a valid frame (Ping) interleaved — connection is healthy.
        let ping = Frame::Ping { nonce: 42 };
        transport_a.send_frame(&node_b_id, &ping).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        // B should still be connected to A — bucket level (~5) is under budget.
        assert!(
            transport_b.is_connected(&node_a_id).await,
            "peer A should still be connected after 5 garbage + 1 valid frame"
        );

        // Ban list should be empty
        let bans = transport_b.banned_peers.read().await;
        assert!(
            !bans.contains_key(&node_a_id),
            "peer A should NOT be banned"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }

    /// Regression test for the reset-on-valid-frame bypass (MEDIUM finding).
    ///
    /// Previously, every valid frame reset `invalid_frame_count` to zero, so an
    /// attacker could send 9 garbage frames, then 1 cheap valid frame to refill the
    /// allowance, and repeat forever — never tripping the ban. With the decay-only
    /// leaky bucket, valid frames do NOT drain the bad-frame level, so the same
    /// interleaved pattern accumulates and the peer is disconnected and banned.
    ///
    /// The frames are sent fast enough that real-time leak (10 tokens / 60s) is
    /// negligible over the test's lifetime, so only the no-reset property is under
    /// test, not the leak rate.
    #[tokio::test]
    async fn frame_validation_budget_not_refilled_by_interleaved_valid_frames() {
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };

        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_a_id],
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let transport_a = NoiseTransport::new(Arc::clone(&id_a), config_a);
        transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(transport_b.is_connected(&node_a_id).await);

        // Attack pattern: alternate one garbage frame with one valid Ping. Under the
        // old reset-on-valid logic this would keep the count pinned at 1 forever and
        // the peer would never be banned.
        //
        // We send the frames as a tight back-to-back burst (no inter-frame sleeps) so
        // the elapsed wall-clock time — and therefore the real-time leak (10 tokens /
        // 60s) — is negligible even under a heavily loaded test scheduler. This keeps
        // the test deterministic: it exercises only the no-reset (sticky) property,
        // not the leak rate. 20 garbage frames is double the budget of 10, so even a
        // generous leak margin cannot prevent the ban.
        for i in 0..20 {
            let garbage = format!("{{garbage interleaved frame {i}");
            // Connection may be torn down mid-loop once the budget trips; an error
            // here means B already disconnected A, which is the behavior we want.
            if transport_a
                .send_raw_bytes(&node_b_id, garbage.as_bytes())
                .await
                .is_err()
            {
                break;
            }

            let ping = Frame::Ping { nonce: i as u64 };
            if transport_a.send_frame(&node_b_id, &ping).await.is_err() {
                break;
            }
        }

        // Poll (instead of a single fixed sleep) for B to process the frames and ban
        // A. Polling avoids flakiness from reader-task scheduling jitter.
        let disconnected = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if !transport_b.is_connected(&node_a_id).await {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;

        // B must have disconnected A despite the interleaved valid frames.
        assert!(
            disconnected.is_ok(),
            "peer A should be disconnected: interleaved valid frames must NOT refill \
             the bad-frame budget"
        );

        // And A must be banned.
        let bans = transport_b.banned_peers.read().await;
        assert!(
            bans.contains_key(&node_a_id),
            "peer A should be banned after exceeding the sticky bad-frame budget"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }

    /// After ban expires, peer can reconnect.
    #[tokio::test]
    async fn banned_peer_can_reconnect_after_expiry() {
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_a_id],
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Manually add A to B's ban list with an already-expired ban
        {
            let mut bans = transport_b.banned_peers.write().await;
            bans.insert(node_a_id, Instant::now() - Duration::from_secs(1));
        }

        // A should be able to connect despite being in the ban map (ban expired)
        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };

        let transport_a = NoiseTransport::new(Arc::clone(&id_a), config_a);
        transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            transport_b.is_connected(&node_a_id).await,
            "peer A should connect after ban expiry"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }

    /// Actively banned peer is rejected on connection attempt.
    #[tokio::test]
    async fn actively_banned_peer_rejected() {
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_a_id],
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Manually add A to B's ban list with a future expiry
        {
            let mut bans = transport_b.banned_peers.write().await;
            bans.insert(node_a_id, Instant::now() + Duration::from_secs(60));
        }

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };

        let transport_a = NoiseTransport::new(Arc::clone(&id_a), config_a);

        // A tries to connect — the TCP + Noise handshake succeeds (B can't check
        // ban until federation handshake reveals A's identity), but the federation
        // handshake responder rejects A after identifying them.
        let _result = transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await;

        // The connection may fail with a rejection error, or the TCP might succeed
        // but B drops A immediately after. Either way, A should not end up connected.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !transport_b.is_connected(&node_a_id).await,
            "banned peer A should not be connected to B"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn peer_info_returns_tier_and_capabilities() {
        let (transport_a, transport_b, _id_a, _id_b, _node_a_id, node_b_id) =
            setup_connected_pair().await;

        // A should see B's tier and capabilities
        let info = transport_a.peer_info(&node_b_id).await;
        assert!(info.is_some(), "peer_info should return Some for connected peer");
        let info = info.unwrap();
        // Default TransportConfig uses T1 tier
        assert_eq!(info.tier, "T1");
        // Default capabilities include X3dh and FileTransfer
        assert!(!info.capabilities.is_empty(), "should have at least one capability");

        // Disconnected peer returns None
        let unknown = NodeId::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000000",
        )
        .unwrap();
        assert!(
            transport_a.peer_info(&unknown).await.is_none(),
            "peer_info should return None for unknown peer"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn dynamic_whitelist_add_enables_connection() {
        // A starts with B NOT in whitelist — connection should fail
        let identity_a = make_identity(TEST_MNEMONIC_A);
        let identity_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *identity_a.node_id();
        let node_b_id = *identity_b.node_id();

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T1,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![], // Empty — B not whitelisted
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };
        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T1,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_a_id], // A is whitelisted by B
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };

        let transport_a = Arc::new(NoiseTransport::new(Arc::clone(&identity_a), config_a));
        let transport_b = Arc::new(NoiseTransport::new(Arc::clone(&identity_b), config_b));
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;

        // Attempt to connect — should fail (B not in A's whitelist)
        let result = transport_a.connect(&node_b_id, &addr_b.to_string()).await;
        assert!(result.is_err(), "connection should fail with empty whitelist");

        // Dynamically add B to A's whitelist
        transport_a.add_to_whitelist(&node_b_id).await;

        // Now connection should succeed
        transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await
            .unwrap();
        assert!(transport_a.is_connected(&node_b_id).await);

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn dynamic_whitelist_remove_blocks_new_connections() {
        // Setup: both nodes whitelist each other
        let identity_a = make_identity(TEST_MNEMONIC_A);
        let identity_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *identity_a.node_id();
        let node_b_id = *identity_b.node_id();

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T1,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_b_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };
        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T1,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_a_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };

        let transport_a = Arc::new(NoiseTransport::new(Arc::clone(&identity_a), config_a));
        let transport_b = Arc::new(NoiseTransport::new(Arc::clone(&identity_b), config_b));
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Connect successfully
        transport_a
            .connect(&node_b_id, &addr_b.to_string())
            .await
            .unwrap();
        assert!(transport_a.is_connected(&node_b_id).await);

        // Disconnect and remove B from whitelist
        transport_a.disconnect(&node_b_id).await.unwrap();
        transport_a.remove_from_whitelist(&node_b_id).await;

        tokio::time::sleep(Duration::from_millis(50)).await;

        // Attempting to reconnect should now fail
        let result = transport_a.connect(&node_b_id, &addr_b.to_string()).await;
        assert!(result.is_err(), "connection should fail after whitelist removal");

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn supervise_peer_connects_dynamically() {
        // Test that supervise_peer() (via the trait) connects to a peer
        // that was added after startup — simulating invite redemption.
        let identity_a = make_identity(TEST_MNEMONIC_A);
        let identity_b = make_identity(TEST_MNEMONIC_B);

        let node_a_id = *identity_a.node_id();
        let node_b_id = *identity_b.node_id();

        // A starts with B whitelisted but NOT in supervised list
        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T2,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_b_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };

        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T1,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_a_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };

        let transport_a = Arc::new(NoiseTransport::new(Arc::clone(&identity_a), config_a));
        let transport_b = Arc::new(NoiseTransport::new(Arc::clone(&identity_b), config_b));
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // A is not connected to B yet
        assert!(!transport_a.is_connected(&node_b_id).await);

        // Dynamically supervise B (simulates invite redemption path)
        transport_a.supervise_peer(&node_b_id, &addr_b.to_string()).await;

        // Wait for supervisor to establish connection
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            transport_a.is_connected(&node_b_id).await,
            "supervisor should have connected to peer"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }

    #[tokio::test]
    async fn supervise_peer_reconnects_after_disconnect() {
        // Test that a dynamically supervised peer reconnects after disconnection.
        let identity_a = make_identity(TEST_MNEMONIC_A);
        let identity_b = make_identity(TEST_MNEMONIC_B);

        let node_a_id = *identity_a.node_id();
        let node_b_id = *identity_b.node_id();

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T2,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_b_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };

        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T1,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_a_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };

        let transport_a = Arc::new(NoiseTransport::new(Arc::clone(&identity_a), config_a));
        let transport_b = Arc::new(NoiseTransport::new(Arc::clone(&identity_b), config_b));
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Start dynamic supervision
        transport_a.supervise_peer(&node_b_id, &addr_b.to_string()).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(transport_a.is_connected(&node_b_id).await);

        // Force disconnect — supervisor should reconnect
        transport_a.disconnect(&node_b_id).await.unwrap();
        assert!(!transport_a.is_connected(&node_b_id).await);

        // Wait for supervisor to notice and reconnect (backoff starts at 1s)
        tokio::time::sleep(Duration::from_millis(3000)).await;
        assert!(
            transport_a.is_connected(&node_b_id).await,
            "supervisor should have reconnected after disconnect"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }

    /// Expired bans are removed from the ban map during connection check,
    /// preventing unbounded growth of the ban map (memory leak fix).
    #[tokio::test]
    async fn expired_bans_evicted_on_connection() {
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_a_id],
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Insert an expired ban for peer A
        {
            let mut bans = transport_b.banned_peers.write().await;
            bans.insert(node_a_id, Instant::now() - Duration::from_secs(10));
        }

        // Verify the ban entry exists before connection
        assert_eq!(transport_b.banned_peers.read().await.len(), 1);

        // A connects — the expired ban should be removed during connection check
        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };
        let transport_a = NoiseTransport::new(Arc::clone(&id_a), config_a);
        transport_a.connect(&node_b_id, &addr_b.to_string()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;

        // The expired ban entry should have been removed
        assert_eq!(
            transport_b.banned_peers.read().await.len(),
            0,
            "expired ban should be evicted on connection"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }

    /// Active bans are NOT removed from the ban map during connection check.
    #[tokio::test]
    async fn active_bans_preserved_on_connection() {
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *id_a.node_id();
        let node_b_id = *id_b.node_id();

        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_a_id],
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Insert an active (future) ban for peer A
        {
            let mut bans = transport_b.banned_peers.write().await;
            bans.insert(node_a_id, Instant::now() + Duration::from_secs(60));
        }

        // A tries to connect — should be rejected
        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b_id],
            ..Default::default()
        };
        let transport_a = NoiseTransport::new(Arc::clone(&id_a), config_a);
        let _result = transport_a.connect(&node_b_id, &addr_b.to_string()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Active ban entry should still be in the map
        assert_eq!(
            transport_b.banned_peers.read().await.len(),
            1,
            "active ban should be preserved"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }

    /// Mixed expired and active bans: only expired entries are removed.
    #[tokio::test]
    async fn mixed_bans_only_expired_evicted() {
        let id_a = make_identity(TEST_MNEMONIC_A);
        let id_b = make_identity(TEST_MNEMONIC_B);
        let id_c = make_identity(TEST_MNEMONIC_C);
        let node_a_id = *id_a.node_id();
        let node_c_id = *id_c.node_id();

        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_a_id],
            ..Default::default()
        };

        let transport_b = NoiseTransport::new(Arc::clone(&id_b), config_b);

        // Insert one expired and one active ban
        {
            let mut bans = transport_b.banned_peers.write().await;
            bans.insert(node_a_id, Instant::now() - Duration::from_secs(5));
            bans.insert(node_c_id, Instant::now() + Duration::from_secs(60));
        }

        assert_eq!(transport_b.banned_peers.read().await.len(), 2);

        // Simulate periodic eviction (same logic as the eviction task)
        {
            let now = Instant::now();
            let mut bans = transport_b.banned_peers.write().await;
            bans.retain(|_, expiry| *expiry > now);
        }

        // Only the active ban should remain
        let bans = transport_b.banned_peers.read().await;
        assert_eq!(bans.len(), 1, "only active ban should remain");
        assert!(bans.contains_key(&node_c_id), "C's active ban should persist");
        assert!(!bans.contains_key(&node_a_id), "A's expired ban should be evicted");

        transport_b.shutdown();
    }

    /// Verify that `send_frame` releases the peers RwLock before doing I/O,
    /// allowing concurrent peer-map writes (connect/disconnect).
    #[tokio::test]
    async fn send_frame_does_not_hold_peers_rwlock_during_io() {
        let identity_a = make_identity(TEST_MNEMONIC_A);
        let identity_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *identity_a.node_id();
        let node_b_id = *identity_b.node_id();

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T2,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_b_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };
        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T2,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_a_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };

        let transport_a = NoiseTransport::new(Arc::clone(&identity_a), config_a);
        let transport_b = NoiseTransport::new(Arc::clone(&identity_b), config_b);

        transport_b.start_listener().await.unwrap();
        let listen_addr = transport_b.listen_addr().expect("should have listen addr");
        transport_a.connect(&node_b_id, &listen_addr.to_string()).await.unwrap();

        tokio::time::sleep(Duration::from_millis(100)).await;

        // Concurrently: send a frame AND try to write-lock the peers map.
        // Before the lock-narrowing fix, send_frame held the RwLock read
        // guard across the TCP write, which would block write-lock
        // acquisition (connect/disconnect) for the duration of the I/O.
        let peers_for_write: PeerMap = Arc::clone(&transport_a.peers);

        let send_result = transport_a
            .send_frame(&node_b_id, &Frame::Ping { nonce: 999 })
            .await;
        assert!(send_result.is_ok(), "send_frame should succeed");

        // If the read lock were still held, this write lock would hang.
        // With lock-narrowing, it completes instantly.
        let write_ok = tokio::time::timeout(Duration::from_secs(2), async {
            let _guard = peers_for_write.write().await;
        })
        .await;
        assert!(
            write_ok.is_ok(),
            "peers write lock should be acquirable after send_frame completes"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }

    /// Verify that `send_raw_frame` also releases the peers RwLock before I/O.
    #[tokio::test]
    async fn send_raw_frame_does_not_hold_peers_rwlock_during_io() {
        let identity_a = make_identity(TEST_MNEMONIC_A);
        let identity_b = make_identity(TEST_MNEMONIC_B);
        let node_a_id = *identity_a.node_id();
        let node_b_id = *identity_b.node_id();

        let config_a = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T2,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_b_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };
        let config_b = TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tier: SovereigntyTier::T2,
            capabilities: vec![Capability::X3dh],
            whitelist: vec![node_a_id],
            version: 2,
            admission_mode: ReachabilityMode::Whitelist,
            cookie_mode: Default::default(),
            dos_edge: Default::default(),
        };

        let transport_a = NoiseTransport::new(Arc::clone(&identity_a), config_a);
        let transport_b = NoiseTransport::new(Arc::clone(&identity_b), config_b);

        transport_b.start_listener().await.unwrap();
        let listen_addr = transport_b.listen_addr().expect("should have listen addr");
        transport_a.connect(&node_b_id, &listen_addr.to_string()).await.unwrap();

        tokio::time::sleep(Duration::from_millis(100)).await;

        let peers_for_write: PeerMap = Arc::clone(&transport_a.peers);

        let ping = Frame::Ping { nonce: 42 };
        let bytes = ping.to_bytes().unwrap();
        let send_result = transport_a.send_raw_frame(&node_b_id, &bytes).await;
        assert!(send_result.is_ok(), "send_raw_frame should succeed");

        let write_ok = tokio::time::timeout(Duration::from_secs(2), async {
            let _guard = peers_for_write.write().await;
        })
        .await;
        assert!(
            write_ok.is_ok(),
            "peers write lock should be acquirable after send_raw_frame completes"
        );

        transport_a.shutdown();
        transport_b.shutdown();
    }
}

#[cfg(test)]
mod media_tests;

#[cfg(test)]
mod cancelled_noise_write_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn cancelled_media_send_invalidates_connection_before_signalling_reuse() {
        let mut sender = NoiseSession::initiator(&[11; 32]).unwrap();
        let mut receiver = NoiseSession::responder(&[22; 32]).unwrap();
        receiver.read_handshake(&sender.write_handshake(&[]).unwrap()).unwrap();
        sender.read_handshake(&receiver.write_handshake(&[]).unwrap()).unwrap();
        receiver.read_handshake(&sender.write_handshake(&[]).unwrap()).unwrap();
        assert!(sender.try_finish_handshake().unwrap());
        assert!(receiver.try_finish_handshake().unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
        let (_reader, writer) = client.unwrap().into_split();
        let (mut server, addr) = accepted.unwrap();
        let identity = Arc::new(NodeIdentity::generate().unwrap().1);
        let transport = NoiseTransport::new(identity, TransportConfig::default());
        let peer = NodeId::from_bytes([44; 32]);
        let now = Instant::now();
        let conn = Connection::new(PeerConnection {
            advertised_trust_discount: None, admission_announced: false, source_ip: addr.ip(), privileged: true,
            noise: sender, writer, tier: SovereigntyTier::T1, capabilities: vec![],
            connected_at: now, last_recv: now, pending_ping: None,
            invalid_frame_level: 0.0, invalid_frame_last_leak: now,
            bytes_received: 0, memory_budget_window_start: now,
        }, peer, transport.peers.clone(), true).unwrap();
        transport.peers.write().await.insert(peer, conn.clone());
        // Cancellation before encryption must leave the connection usable.
        let held = conn.lock().await;
        assert!(tokio::time::timeout(Duration::from_millis(10), transport.send_call_media(&peer, b"waiting"))
            .await.is_err());
        assert!(!conn.is_closed());
        drop(held);
        // Synthetic large record forces a partial write even on hosts with
        // large TCP buffers; exercise the actual media-send cancellation path.
        let bytes = vec![0x5a; 4 * 1024 * 1024];
        assert!(tokio::time::timeout(Duration::from_millis(30), transport.send_call_media(&peer, &bytes))
            .await.is_err(), "record must be backpressured");
        assert!(conn.is_closed(), "cancelled media write must immediately invalidate its connection");
        assert!(!transport.is_connected(&peer).await);
        assert!(!transport.connected_peers().await.contains(&peer));
        let draining = tokio::spawn(async move {
            let mut wire = Vec::new();
            server.read_to_end(&mut wire).await.unwrap();
            wire
        });
        assert!(transport.send_frame(&peer, &Frame::SessionAck).await.is_err());
        let wire = tokio::time::timeout(Duration::from_secs(2), draining).await.unwrap().unwrap();
        let advertised = u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
        assert!(wire.len() > 4 && wire.len() < advertised + 4, "interrupted record must be partial");
        transport.shutdown();
    }

    #[tokio::test]
    async fn cancelled_partial_frame_closes_socket_before_next_send() {
        let mut sender = NoiseSession::initiator(&[11; 32]).unwrap();
        let mut receiver = NoiseSession::responder(&[22; 32]).unwrap();
        receiver.read_handshake(&sender.write_handshake(&[]).unwrap()).unwrap();
        sender.read_handshake(&receiver.write_handshake(&[]).unwrap()).unwrap();
        receiver.read_handshake(&sender.write_handshake(&[]).unwrap()).unwrap();
        assert!(sender.try_finish_handshake().unwrap());
        assert!(receiver.try_finish_handshake().unwrap());
        let encrypted = sender.encrypt(&vec![0x5a; 4 * 1024 * 1024]).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()), listener.accept()
        );
        let (_reader, mut writer) = client.unwrap().into_split();
        let (mut server, _) = accepted.unwrap();
        // Same outer cancellation as files.rs timeout_at; the peer deliberately
        // does not read until the deadline, ensuring TCP backpressure.
        assert!(tokio::time::timeout(
            Duration::from_millis(30), write_noise_message(&mut writer, &encrypted)
        ).await.is_err(), "large frame must be backpressured");
        let next = sender.encrypt(b"next unrelated message").unwrap();
        let next_for_send = next.clone();
        let draining = tokio::spawn(async move {
            let mut bytes = Vec::new();
            server.read_to_end(&mut bytes).await.unwrap();
            bytes
        });
        assert!(write_noise_message(&mut writer, &next_for_send).await.is_err(), "abandoned Noise write must close the connection");
        let _ = writer.shutdown().await;
        let wire = tokio::time::timeout(Duration::from_secs(2), draining).await.unwrap().unwrap();
        let advertised = u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
        assert_eq!(advertised, encrypted.len());
        assert!(wire.len() > 4 + next.len(), "first frame was partially written");
        assert!(wire.len() < 4 + advertised, "the cancelled frame must remain incomplete");
        assert!(!wire.ends_with(&next));
        assert!(receiver.decrypt(&next).is_err(), "even recovering the next frame cannot recover skipped Noise nonce");
    }
}

#[cfg(test)]
mod reply_tests;

#[cfg(test)]
mod idle_regressions;
#[cfg(test)]
mod whitelist_race;

#[cfg(test)]
mod connection_context_tests {
    use super::*;

    /// A session frame carries the connection it arrived on: the peer's Hello key and
    /// capabilities, and that connection's generation even if it has been replaced by
    /// the time the event is read.
    #[tokio::test]
    async fn session_frames_carry_the_connection_they_arrived_on() {
        let id_a = Arc::new(NodeIdentity::generate().unwrap().1);
        let id_b = Arc::new(NodeIdentity::generate().unwrap().1);
        let (node_a, node_b) = (*id_a.node_id(), *id_b.node_id());
        let hello_key = *id_a.x25519_public().as_bytes();
        let capabilities = vec![Capability::Custom("test_capability".into())];
        let transport_a = NoiseTransport::new(id_a, TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_b],
            capabilities: capabilities.clone(),
            ..Default::default()
        });
        let transport_b = NoiseTransport::new(id_b, TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            whitelist: vec![node_a],
            ..Default::default()
        });
        transport_b.start_listener().await.unwrap();
        let addr_b = transport_b.listen_addr().unwrap().to_string();
        transport_a.connect(&node_b, &addr_b).await.unwrap();
        let _ = transport_b.recv_control().await;
        let first = transport_b.connected_since(&node_a).await.unwrap();

        let frames = [
            Frame::PrekeyOffer { bundle: serde_json::json!({}) },
            Frame::SessionInit { init_data: serde_json::json!({}) },
            Frame::SessionAck,
            Frame::RatchetInit { payload: vec![1] },
        ];
        for frame in &frames {
            transport_a.send_frame(&node_b, frame).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Replace the connection before reading any of those events.
        transport_a.disconnect(&node_b).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        transport_a.connect(&node_b, &addr_b).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let second = transport_b.connected_since(&node_a).await.unwrap();
        assert_ne!(first, second, "a new connection");

        let mut stamped = 0;
        while stamped < frames.len() {
            let event = tokio::time::timeout(Duration::from_secs(5), transport_b.recv_control()).await.unwrap().unwrap();
            let connection = match event {
                ControlEvent::PrekeyOffer { connection, .. }
                | ControlEvent::SessionInit { connection, .. }
                | ControlEvent::SessionAck { connection, .. }
                | ControlEvent::RatchetInit { connection, .. } => connection,
                _ => continue,
            };
            assert_eq!(connection.generation, first, "stamped when the frame arrived");
            assert_eq!(connection.hello_key, Some(hello_key));
            assert_eq!(connection.capabilities, capabilities);
            stamped += 1;
        }
    }
}
