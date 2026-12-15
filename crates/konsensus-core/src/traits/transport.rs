//! MessageTransport trait — reliable UKM delivery over Noise_XX/TCP.
//!
//! Handles peer connections, message sending/receiving, and delivery confirmation.

use async_trait::async_trait;
use thiserror::Error;

use serde::{Deserialize, Serialize};

use crate::envelope::UkmEnvelope;
use crate::types::NodeId;

/// Information about a connected peer obtained during federation handshake.
///
/// Exposes the peer's advertised sovereignty tier and capabilities as strings,
/// keeping the core trait independent of `konsensus-message` wire types.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectedPeerInfo {
    /// Sovereignty tier as a string (e.g. "T1", "T2", "T3", "T4").
    pub tier: String,
    /// Capabilities advertised during handshake (e.g. "X3dh", "FileTransfer").
    pub capabilities: Vec<String>,
}

/// Errors from message transport operations.
#[derive(Debug, Error)]
pub enum TransportError {
    /// Not connected to the target peer.
    #[error("not connected to peer: {0}")]
    NotConnected(String),

    /// Connection failed (handshake, network, etc.).
    #[error("connection failed: {0}")]
    ConnectionFailed(String),

    /// Message serialization/deserialization error.
    #[error("wire protocol error: {0}")]
    WireProtocol(String),

    /// Noise protocol handshake or encryption error.
    #[error("noise error: {0}")]
    NoiseError(String),

    /// Peer rejected the message (invalid payment, etc.).
    #[error("message rejected by peer: {0}")]
    Rejected(String),

    /// Timeout waiting for delivery or response.
    #[error("transport timeout: {0}")]
    Timeout(String),

    /// General transport error.
    #[error("transport error: {0}")]
    Other(String),
}

/// Reliable UKM transport over Noise_XX encrypted TCP connections.
///
/// Implements Principle 3 (Closed Mesh): every hop is direct node-to-node,
/// zero third-party relays.
#[async_trait]
pub trait MessageTransport: Send + Sync {
    /// Send a UKM envelope to the specified peer.
    ///
    /// Establishes a connection if one doesn't exist. The envelope's
    /// `recipient` field determines the target.
    async fn send(&self, peer: &NodeId, envelope: &UkmEnvelope) -> Result<(), TransportError>;

    /// Receive the next incoming UKM envelope.
    ///
    /// Blocks until a message is available or the transport is shut down.
    async fn recv(&self) -> Result<UkmEnvelope, TransportError>;

    /// Connect to a peer by node ID and address.
    async fn connect(&self, peer: &NodeId, addr: &str) -> Result<(), TransportError>;

    /// Disconnect from a peer.
    async fn disconnect(&self, peer: &NodeId) -> Result<(), TransportError>;

    /// Check whether we have an active connection to a peer.
    async fn is_connected(&self, peer: &NodeId) -> bool;

    /// List all currently connected peers.
    async fn connected_peers(&self) -> Vec<NodeId>;

    /// Legacy discovery entry point. Paid exchange requires an explicit signed
    /// quote and a per-act payment; transports must not send unpaid discovery.
    async fn request_peer_exchange(&self, peer: &NodeId) -> Result<(), TransportError> {
        let _ = peer;
        Err(TransportError::Other("peer exchange not supported by this transport".into()))
    }

    /// Send pre-serialized frame bytes to a connected peer.
    ///
    /// Used by the API layer to send wire protocol frames (e.g., invoice
    /// request/response) without the transport trait depending on the Frame
    /// type (which lives in `konsensus-message`). The caller is responsible
    /// for serializing the frame to bytes.
    async fn send_raw_frame(&self, peer: &NodeId, frame_bytes: &[u8]) -> Result<(), TransportError> {
        let _ = (peer, frame_bytes);
        Err(TransportError::Other("send_raw_frame not supported by this transport".into()))
    }

    /// Get federation handshake info for a connected peer.
    ///
    /// Returns the peer's sovereignty tier and capabilities as advertised
    /// during the federation handshake. Returns `None` if the peer is not
    /// connected or the transport doesn't track this information.
    async fn peer_info(&self, peer: &NodeId) -> Option<ConnectedPeerInfo> {
        let _ = peer;
        None
    }

    /// When the current connection to `peer` was established, or `None` if the
    /// peer is not connected or the transport does not track it.
    ///
    /// Every connection is admitted afresh: a reconnect is a new connection, so
    /// a sender uses this to tell whether a recipient's refusal follows a
    /// reconnect (pay admission again) or races an admission it already paid
    /// on this same connection (wait, never pay twice).
    async fn connected_since(&self, peer: &NodeId) -> Option<std::time::Instant> {
        let _ = peer;
        None
    }

    /// Whether we settled an admission payment on this live connection. This
    /// volatile guard lasts until disconnect, independently of proof-cache TTLs.
    async fn admission_paid_on_connection(&self, _peer: &NodeId) -> bool { false }

    /// Mark settlement only if the connection generation still matches.
    async fn mark_admission_paid(&self, _peer: &NodeId, _since: std::time::Instant) {}

    /// Send `envelope` on the connection generation `since` (as returned by
    /// [`connected_since`](Self::connected_since)) and on no other: the peer is
    /// looked up once, and if that connection is gone or was replaced, nothing
    /// is written and `NotConnected` is returned. `NotConnected` therefore
    /// means the envelope certainly did not go out; any other error means it
    /// may have.
    ///
    /// Used for the admission proof, so the connection marked paid and the
    /// connection the proof admits are the same one. The default, for
    /// transports that track no generations, is a plain [`send`](Self::send).
    async fn send_on_connection(
        &self,
        peer: &NodeId,
        since: Option<std::time::Instant>,
        envelope: &UkmEnvelope,
    ) -> Result<(), TransportError> {
        let _ = since;
        self.send(peer, envelope).await
    }

    /// Write raw frame bytes on connection generation `since` only, and only
    /// while that very connection is marked [`admission_paid`] — the one we
    /// settled an admission on. The connection is looked up once; if it is
    /// gone, replaced, closed or not marked paid, nothing is written and an
    /// error is returned. Used for eager, best-effort session setup after a
    /// paid admission, which must never reach an unpaid replacement.
    ///
    /// The default, for transports that track no generations, writes nothing:
    /// callers fall back to the periodic self-heal.
    ///
    /// [`admission_paid`]: Self::admission_paid_on_connection
    async fn send_raw_frame_on_paid_connection(
        &self,
        peer: &NodeId,
        since: std::time::Instant,
        frame_bytes: &[u8],
    ) -> Result<(), TransportError> {
        let _ = (peer, since, frame_bytes);
        Err(TransportError::NotConnected("connection generations not tracked by this transport".into()))
    }

    /// Add a peer to the transport whitelist (Principle 3: Closed Mesh).
    ///
    /// Called when a peer is added via invite redemption or manual peer add.
    /// After this call, the peer can connect inbound and the node can connect
    /// outbound to them. No-op for transports that don't enforce whitelists.
    async fn add_to_whitelist(&self, _peer: &NodeId) {}

    /// Whether this node's own wall refuses to dial `peer`: a closed mesh
    /// (whitelist admission) that has not added it. Known here before any
    /// dial, so a caller can tell this node's refusal from the peer's.
    /// `false` for transports that don't enforce whitelists.
    async fn refuses_to_dial(&self, _peer: &NodeId) -> bool {
        false
    }

    /// Remove a peer from the transport whitelist (Principle 3: Closed Mesh).
    ///
    /// Called when a peer is removed. After this call, the peer cannot initiate
    /// new connections and the node will not connect outbound to them.
    /// Existing connections are NOT terminated — call `disconnect()` separately.
    /// No-op for transports that don't enforce whitelists.
    async fn remove_from_whitelist(&self, _peer: &NodeId) {}

    /// Whether `key` is the Lightning key the current, open, privileged
    /// connection to `peer` delivered and that was verified. A peer sends its
    /// key only to a connection it privileges, so only such a key may be paid
    /// directly (keysend); otherwise the payer asks for an invoice and the
    /// peer checks admission first. Does not wait, so it can be checked at
    /// the moment a payment is handed to the wallet. A transport that cannot
    /// tell answers false.
    fn peer_lightning_key_live(&self, _peer: &NodeId, _key: &str) -> bool { false }

    /// Hold a local reconnect reason while a quote/payment operation is running.
    /// Dropping the last handle releases it. Does not admit, pay or replay work.
    /// Only a previously validated local dial endpoint can be retained.
    async fn retain_peer(&self, _peer: &NodeId) -> Option<std::sync::Arc<()>> { None }

    /// Retain reconnect interest until a displayed quote expires.
    async fn reconnect_for(&self, _peer: &NodeId, _duration: std::time::Duration) {}

    /// Start connection supervision for a single peer.
    ///
    /// Spawns a background task that monitors the connection to `peer` and
    /// automatically reconnects with exponential backoff if the connection
    /// drops. Connection liveness is independent of supervision.
    /// The inbound-only sentinel `0.0.0.0:0` cancels existing retry tracking
    /// without changing whitelist admission or terminating a live connection.
    ///
    /// Called when a peer is added dynamically (e.g. via invite redemption)
    /// so that the peer gets the same reconnection resilience as peers
    /// configured at startup. No-op for transports without supervision.
    async fn supervise_peer(&self, _peer: &NodeId, _addr: &str) {}
}
