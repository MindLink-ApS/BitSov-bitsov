//! Frame send/receive, reader task.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::{debug, info, warn};

use konsensus_core::traits::transport::TransportError;
use konsensus_core::types::NodeId;

use crate::wire::{sanitized_peer_reason, Frame, WireError};

use super::{
    write_noise_message, read_noise_message,
    CallMediaEvent, ControlEvent, Connection,
    FRAME_BAN_DURATION, INVALID_FRAME_BUDGET, INVALID_FRAME_WINDOW,
    MEMORY_BUDGET_WINDOW, PEER_MEMORY_BUDGET,
};
use super::NoiseTransport;

/// What a connection must hold for [`NoiseTransport::send_raw_frame_on`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// We settled an admission on this connection (`admission_paid`).
    AdmissionPaid,
    /// A verified paid envelope needs E2EE repair on this connection.
    SessionRepair,
    /// The peer is privileged on this connection (whitelisted or promoted by its payment).
    Privileged,
}

/// Encryption consumes a nonce before the first socket await. If the caller
/// abandons a record, invalidate this exact connection synchronously, while
/// its write lock is still held, even if the reader has not observed EOF yet.
struct MediaWriteGuard<'a> {
    conn: &'a Connection,
    peer: &'a NodeId,
    complete: bool,
}

impl Drop for MediaWriteGuard<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.conn.close();
            info!(peer = %self.peer, "unfinished media record closed peer connection");
        }
    }
}

// ─── impl NoiseTransport — send_frame ────────────────────────────────────────

impl NoiseTransport {
    /// Send an arbitrary wire protocol frame to a connected peer.
    ///
    /// Used by the session handler to send PrekeyOffer, SessionInit,
    /// SessionAck, MessageAck, and MessageReject frames.
    pub async fn send_frame(
        &self,
        peer: &NodeId,
        frame: &Frame,
    ) -> Result<(), TransportError> {
        // Clone the Arc so we can drop the RwLock read guard before doing
        // network I/O.  Holding the read guard across write_noise_message()
        // would block peer-map mutations (connect / disconnect) for the
        // duration of the TCP write.
        let conn = {
            let peers = self.peers.read().await;
            Arc::clone(
                peers
                    .get(peer)
                    .ok_or_else(|| TransportError::NotConnected(peer.to_hex()))?,
            )
        };

        let frame_bytes = frame
            .to_bytes()
            .map_err(|e| TransportError::WireProtocol(e.to_string()))?;

        let mut conn = conn.lock().await;
        let encrypted = conn
            .noise
            .encrypt(&frame_bytes)
            .map_err(|e| TransportError::NoiseError(e.to_string()))?;

        write_noise_message(&mut conn.writer, &encrypted)
            .await
            .map_err(|e| TransportError::Other(e.to_string()))?;

        if let Frame::PriceTable { trust_discount, .. } = frame {
            conn.advertised_trust_discount = Some(*trust_discount);
        }
        Ok(())
    }

    /// Share only on this privileged connection. Bounded lock/write waits;
    /// cancellation after encryption closes the connection before nonce reuse.
    pub async fn share_lightning_info_within(
        &self,
        peer: &NodeId,
        generation: Instant,
        frame: &Frame,
        timeout: Duration,
    ) -> Result<(), TransportError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let conn = self
            .peers
            .read()
            .await
            .get(peer)
            .filter(|c| c.connected_at == generation)
            .cloned()
            .ok_or_else(|| TransportError::NotConnected(peer.to_hex()))?;
        let bytes = frame
            .to_bytes()
            .map_err(|e| TransportError::WireProtocol(e.to_string()))?;
        let mut state = tokio::time::timeout_at(deadline, conn.lock())
            .await
            .map_err(|_| TransportError::Timeout("peer writer busy".into()))?;
        if conn.is_closed() || !state.privileged {
            return Err(TransportError::NotConnected(peer.to_hex()));
        }
        tokio::time::timeout_at(deadline, state.writer.writable())
            .await
            .map_err(|_| TransportError::Timeout("peer socket busy".into()))?
            .map_err(|e| TransportError::Other(e.to_string()))?;
        let mut guard = MediaWriteGuard {
            conn: &conn,
            peer,
            complete: false,
        };
        let encrypted = state
            .noise
            .encrypt(&bytes)
            .map_err(|e| TransportError::NoiseError(e.to_string()))?;
        tokio::time::timeout_at(deadline, write_noise_message(&mut state.writer, &encrypted))
            .await
            .map_err(|_| TransportError::Timeout("peer write stalled".into()))?
            .map_err(|e| TransportError::Other(e.to_string()))?;
        guard.complete = true;
        Ok(())
    }

    /// Persist a price offer with the exact discount advertised on this connection,
    /// then publish it. The send lock covers persistence and publication so a
    /// concurrent table cannot change the discount between those operations.
    /// On a new connection, publish `initial_table` before a kind response: the
    /// remote cache may still retain a discount from an older connection.
    /// `persist` receives the effective discount and whether that table is needed.
    pub async fn send_price_frame_with<F, Fut>(
        &self,
        peer: &NodeId,
        frame: &Frame,
        initial_table: &Frame,
        persist: F,
    ) -> Result<(), TransportError>
    where
        F: FnOnce(f64, bool) -> Fut,
        Fut: std::future::Future<Output = Result<(), TransportError>>,
    {
        let Frame::PriceTable {
            trust_discount: initial_discount,
            ..
        } = initial_table
        else {
            return Err(TransportError::Other("expected initial price table".into()));
        };
        if !matches!(
            frame,
            Frame::PriceTable { .. } | Frame::PriceResponse { .. }
        ) {
            return Err(TransportError::Other("expected a price frame".into()));
        }
        let conn = {
            let peers = self.peers.read().await;
            Arc::clone(
                peers
                    .get(peer)
                    .ok_or_else(|| TransportError::NotConnected(peer.to_hex()))?,
            )
        };
        let mut conn = conn.lock().await;
        let needs_table = matches!(frame, Frame::PriceResponse { .. })
            && conn.advertised_trust_discount.is_none();
        let discount = match frame {
            Frame::PriceTable { trust_discount, .. } => *trust_discount,
            _ => conn.advertised_trust_discount.unwrap_or(*initial_discount),
        };
        persist(discount, needs_table).await?;
        // Retain this same connection for both frames, even if the peer reconnects.
        for outgoing in needs_table
            .then_some(initial_table)
            .into_iter()
            .chain(std::iter::once(frame))
        {
            let bytes = outgoing
                .to_bytes()
                .map_err(|e| TransportError::WireProtocol(e.to_string()))?;
            let encrypted = conn
                .noise
                .encrypt(&bytes)
                .map_err(|e| TransportError::NoiseError(e.to_string()))?;
            write_noise_message(&mut conn.writer, &encrypted)
                .await
                .map_err(|e| TransportError::Other(e.to_string()))?;
            if let Frame::PriceTable { trust_discount, .. } = outgoing {
                conn.advertised_trust_discount = Some(*trust_discount);
            }
        }
        Ok(())
    }

    /// Send `frame_bytes` on connection generation `since` of `peer` only, and
    /// only while that connection holds `standing`. The connection is looked
    /// up once and everything is checked under its lock right before the
    /// write: a replacement (a new generation), a closed connection or one
    /// without the standing gets nothing. `NotConnected` means nothing was
    /// written.
    ///
    /// For eager session setup after a paid admission (PSI-SPEED): the prekey
    /// goes only to the exact connection that was paid for or promoted, never
    /// through a fresh NodeId lookup that could land on an unpaid replacement.
    pub async fn send_raw_frame_on(
        &self,
        peer: &NodeId,
        since: Instant,
        standing: Standing,
        frame_bytes: &[u8],
    ) -> Result<(), TransportError> {
        let conn = {
            let peers = self.peers.read().await;
            peers
                .get(peer)
                .filter(|conn| conn.connected_at == since)
                .map(Arc::clone)
                .ok_or_else(|| TransportError::NotConnected(format!(
                    "{}: connection generation replaced or gone", peer.to_hex()
                )))?
        };
        if standing == Standing::SessionRepair && !matches!(Frame::from_bytes(frame_bytes),
            Ok(Frame::PrekeyOffer { .. } | Frame::SessionInit { .. } | Frame::SessionAck | Frame::RatchetInit { .. })) {
            return Err(TransportError::Other("session repair standing permits only E2EE control frames".into()));
        }
        let mut state = conn.lock().await;
        let holds = match standing {
            Standing::AdmissionPaid => conn.admission_paid.load(std::sync::atomic::Ordering::Acquire),
            Standing::SessionRepair => conn.session_repair_active(),
            Standing::Privileged => state.privileged,
        };
        if conn.is_closed() || !holds {
            return Err(TransportError::NotConnected(format!(
                "{}: connection closed or not {standing:?}", peer.to_hex()
            )));
        }
        let encrypted = state
            .noise
            .encrypt(frame_bytes)
            .map_err(|e| TransportError::NoiseError(e.to_string()))?;
        write_noise_message(&mut state.writer, &encrypted)
            .await
            .map_err(|e| TransportError::Other(e.to_string()))
    }

    /// Write one encoded [`Frame::CallMedia`] to `peer`, waiting at most
    /// [`CALL_MEDIA_WRITE_DEADLINE`] for the connection's writer (M6 N2).
    ///
    /// Every frame on a connection shares one writer, so a bulk frame in
    /// flight would otherwise queue audio behind it for as long as it takes.
    /// Media is instead bounded: a packet that cannot start within the
    /// deadline is dropped and `Timeout` returned, never written late. Wait
    /// for socket readiness within that deadline before consuming a nonce;
    /// congestion or cancellation here leaves the connection usable. Once
    /// encrypted, the write has its own deadline: cancellation, failure or
    /// timeout closes this connection before releasing the write lock.
    ///
    /// [`CALL_MEDIA_WRITE_DEADLINE`]: super::CALL_MEDIA_WRITE_DEADLINE
    pub async fn send_call_media(&self, peer: &NodeId, frame_bytes: &[u8]) -> Result<(), TransportError> {
        let conn = {
            let peers = self.peers.read().await;
            Arc::clone(
                peers
                    .get(peer)
                    .ok_or_else(|| TransportError::NotConnected(peer.to_hex()))?,
            )
        };
        let deadline = tokio::time::Instant::now() + super::CALL_MEDIA_WRITE_DEADLINE;
        let mut state = tokio::time::timeout_at(deadline, conn.lock())
            .await
            .map_err(|_| TransportError::Timeout("call media writer busy".into()))?;
        if conn.is_closed() {
            return Err(TransportError::NotConnected(peer.to_hex()));
        }
        tokio::time::timeout_at(deadline, state.writer.writable())
            .await
            .map_err(|_| TransportError::Timeout("call media socket not writable".into()))?
            .map_err(|e| TransportError::Other(e.to_string()))?;
        // Readiness can race or be a false positive. After encrypting we
        // must still close on an incomplete record; never reuse its nonce.
        let mut guard = MediaWriteGuard { conn: &conn, peer, complete: false };
        let encrypted = state
            .noise
            .encrypt(frame_bytes)
            .map_err(|e| TransportError::NoiseError(e.to_string()))?;
        tokio::time::timeout(
            super::CALL_MEDIA_WRITE_DEADLINE,
            write_noise_message(&mut state.writer, &encrypted),
        )
        .await
        .map_err(|_| TransportError::Timeout("call media record write stalled; connection closed".into()))?
        .map_err(|e| TransportError::Other(e.to_string()))?;
        guard.complete = true;
        Ok(())
    }

    /// M1b promote-on-paid: flip a connection's `privileged` flag to `true`.
    ///
    /// Called by the message-plane handler AFTER the PaymentGate accepts a PAID,
    /// M2-recipient-bound UKM from `peer`. The peer map is keyed by the
    /// AUTHENTICATED federation NodeId, so passing `envelope.sender` here promotes
    /// ONLY the connection that authenticated as that sender — a relayer that
    /// forwards someone else's payment proof cannot promote its own connection
    /// (the binding `envelope.sender == connection.peer_id`).
    ///
    /// Returns `true` if a connection keyed by `peer` existed and was flipped (or
    /// was already privileged), `false` if no such connection is live. The flip is
    /// in-memory and effective on the NEXT frame the reader stamps for that
    /// connection. It is never persisted (no durable admission object): a
    /// reconnect starts unprivileged, the node refuses its paid invoice requests
    /// with `admission_required`, and the sender pays admission again.
    pub async fn promote_to_privileged(&self, peer: &NodeId) -> bool {
        self.promote_to_privileged_at(peer).await.is_some()
    }

    /// [`promote_to_privileged`](Self::promote_to_privileged), returning the
    /// generation (`connected_at`) of the exact connection promoted, so a
    /// follow-up send can be bound to it ([`send_raw_frame_on`](Self::send_raw_frame_on)).
    pub async fn promote_to_privileged_at(&self, peer: &NodeId) -> Option<Instant> {
        let conn = {
            let peers = self.peers.read().await;
            Arc::clone(peers.get(peer)?)
        };
        if conn.promote(peer, &self.control_tx).await {
            info!(peer = %peer, "promoted connection to privileged after settled payment (M1b)");
        }
        Some(conn.connected_at)
    }

    /// Connected peers that are currently **privileged** — whitelisted in
    /// `Whitelist` mode, or promoted by a settled, recipient-bound payment in
    /// `PriceOpen` (the same `conn.privileged` flag [`promote_to_privileged`]
    /// flips and the reader stamps onto control events).
    ///
    /// The E2EE self-heal loop iterates THIS — never `connected_peers` — so the
    /// node never proactively ships its X3DH prekey bundle to an unpaid PriceOpen
    /// stranger. The `PeerConnected` path already withholds the prekey from
    /// unprivileged peers, but the periodic self-heal would otherwise re-offer it
    /// to every connected peer regardless of privilege (P2: no free X3DH before
    /// payment — no prekey before settlement).
    ///
    /// Strictly `conn.privileged`: security callers (the rejection/corrective
    /// price-table gate in the message handler) rely on it. A peer whose
    /// admission WE paid is NOT in this list; see [`connected_session_peers`].
    ///
    /// [`promote_to_privileged`]: NoiseTransport::promote_to_privileged
    /// [`connected_session_peers`]: NoiseTransport::connected_session_peers
    pub async fn connected_privileged_peers(&self) -> Vec<NodeId> {
        // Scoped-clone the Arcs first so the `peers` read guard is not held across
        // each `conn.lock().await` (same lock-ordering discipline as `send_frame`
        // and `promote_to_privileged`).
        let conns: Vec<(NodeId, Arc<Connection>)> = {
            let peers = self.peers.read().await;
            peers.iter().map(|(id, c)| (*id, Arc::clone(c))).collect()
        };
        let mut privileged = Vec::with_capacity(conns.len());
        for (id, conn) in conns {
            if conn.lock().await.privileged {
                privileged.push(id);
            }
        }
        privileged
    }

    /// The Lightning key the current connection to `peer` delivered and the
    /// session handler verified, while that connection is open and
    /// privileged. The peer sends its key only to a connection it
    /// privileges, so a key from an earlier connection says nothing about
    /// whether it still admits us. Does not wait: when the peer table is
    /// being written, answers none, so a caller asks for an invoice instead.
    pub fn live_lightning_key(&self, peer: &NodeId) -> Option<String> {
        self.peers.try_read().ok()?.get(peer)?.live_lightning_key()
    }

    /// After verifying the key in a Lightning info frame from the connection
    /// of `generation`, confirm it (or, for a key that did not verify, clear
    /// it) as that connection's live key. Ignored if that connection is no
    /// longer the current one. Returns whether it was recorded.
    pub async fn confirm_lightning_key(&self, peer: &NodeId, generation: Instant, key: Option<&str>) -> bool {
        let peers = self.peers.read().await;
        let Some(conn) = peers.get(peer).filter(|c| c.connected_at == generation && !c.is_closed()) else {
            return false;
        };
        conn.set_live_lightning_key(key);
        true
    }

    /// Receive the next envelope together with the connection it arrived on.
    pub async fn recv_arrival(&self) -> Result<super::Arrival, TransportError> {
        let mut rx = self.incoming_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| TransportError::Other("transport shut down".into()))
    }

    /// Whether the current, open connection to `peer` is privileged.
    pub async fn is_privileged_now(&self, peer: &NodeId) -> bool {
        self.peers
            .read()
            .await
            .get(peer)
            .is_some_and(|c| c.is_privileged() && !c.is_closed())
    }

    /// Settled peers and their connection generation, without waiting on any
    /// writer. Reconnects and newly privileged contacts need the current share.
    pub async fn privileged_connections(&self) -> Vec<(NodeId, Instant)> {
        self.peers
            .read()
            .await
            .iter()
            .filter(|(_, c)| c.is_privileged() && !c.is_closed())
            .map(|(id, c)| (*id, c.connected_at))
            .collect()
    }

    /// Permit only E2EE repair on this exact live connection until its deadline. Callers must
    /// have durably deferred a verified paid envelope, or matched a paid
    /// outbound delivery to an authenticated recovery refusal.
    pub async fn allow_session_repair(&self, peer: &NodeId, since: Instant, until: Instant) -> bool {
        let peers = self.peers.read().await;
        let Some(conn) = peers.get(peer).filter(|conn| conn.connected_at == since && !conn.is_closed()) else {
            return false;
        };
        conn.allow_session_repair_until(until)
    }

    pub async fn session_repair_on_connection(&self, peer: &NodeId) -> bool {
        self.peers.read().await.get(peer).is_some_and(|conn|
            !conn.is_closed() && conn.session_repair_active())
    }

    /// Connected peers eligible for E2EE session setup: privileged ones, plus
    /// a peer with a paid deferral needing repair, or whose admission WE settled
    /// on this live connection
    /// (`Connection::admission_paid`, BUG-PSI). Offering our prekey to the node
    /// we paid is our own choice and completes the act we bought; it is how
    /// the session forms when the payee is the X3DH initiator.
    ///
    /// Use this ONLY for self-heal / prekey offers. It confers no other
    /// authority: anything gated on privilege uses
    /// [`connected_privileged_peers`](NoiseTransport::connected_privileged_peers).
    /// It never adds an unpaid stranger.
    pub async fn connected_session_peers(&self) -> Vec<NodeId> {
        self.connected_session_generations().await.into_iter().map(|(id, _)| id).collect()
    }

    /// [`connected_session_peers`] with each connection's generation. A caller
    /// that lists now and sends later must send with
    /// [`send_session_frame_on`]: the connection may be replaced in between,
    /// and its replacement has not earned the standing this one had.
    ///
    /// [`connected_session_peers`]: NoiseTransport::connected_session_peers
    /// [`send_session_frame_on`]: NoiseTransport::send_session_frame_on
    pub async fn connected_session_generations(&self) -> Vec<(NodeId, Instant)> {
        let conns: Vec<(NodeId, Arc<Connection>)> = {
            let peers = self.peers.read().await;
            peers.iter().map(|(id, c)| (*id, Arc::clone(c))).collect()
        };
        let mut eligible = Vec::with_capacity(conns.len());
        for (id, conn) in conns {
            if conn.admission_paid.load(std::sync::atomic::Ordering::Acquire)
                || conn.session_repair_active()
                || conn.lock().await.privileged {
                eligible.push((id, conn.connected_at));
            }
        }
        eligible
    }

    /// Send an E2EE session frame on exactly the connection `generation`, and
    /// only if that connection still has session standing when it is written
    /// (privileged, admission paid, or session repair; repair carries only
    /// E2EE control frames). A replacement is never written to.
    pub async fn send_session_frame_on(
        &self,
        peer: &NodeId,
        generation: Instant,
        frame: &Frame,
    ) -> Result<(), TransportError> {
        let conn = {
            let peers = self.peers.read().await;
            peers
                .get(peer)
                .filter(|conn| conn.connected_at == generation)
                .map(Arc::clone)
                .ok_or_else(|| TransportError::NotConnected(format!(
                    "{}: connection generation replaced or gone", peer.to_hex()
                )))?
        };
        let e2ee_control = matches!(
            frame,
            Frame::PrekeyOffer { .. } | Frame::SessionInit { .. } | Frame::SessionAck | Frame::RatchetInit { .. }
        );
        let frame_bytes = frame
            .to_bytes()
            .map_err(|e| TransportError::WireProtocol(e.to_string()))?;
        let mut state = conn.lock().await;
        let standing = state.privileged
            || conn.admission_paid.load(std::sync::atomic::Ordering::Acquire)
            || (e2ee_control && conn.session_repair_active());
        if conn.is_closed() || !standing {
            return Err(TransportError::NotConnected(format!(
                "{}: connection closed or without session standing", peer.to_hex()
            )));
        }
        let encrypted = state
            .noise
            .encrypt(&frame_bytes)
            .map_err(|e| TransportError::NoiseError(e.to_string()))?;
        write_noise_message(&mut state.writer, &encrypted)
            .await
            .map_err(|e| TransportError::Other(e.to_string()))
    }

    /// Send raw bytes to a peer (for testing frame validation budget).
    ///
    /// Encrypts arbitrary bytes through the Noise channel without frame validation.
    /// This allows testing how the receiver handles garbage frames.
    #[cfg(test)]
    pub(crate) async fn send_raw_bytes(
        &self,
        peer: &NodeId,
        raw: &[u8],
    ) -> Result<(), TransportError> {
        let peers = self.peers.read().await;
        let conn = peers
            .get(peer)
            .ok_or_else(|| TransportError::NotConnected(peer.to_hex()))?;

        let mut conn = conn.lock().await;
        let encrypted = conn
            .noise
            .encrypt(raw)
            .map_err(|e| TransportError::NoiseError(e.to_string()))?;

        write_noise_message(&mut conn.writer, &encrypted)
            .await
            .map_err(|e| TransportError::Other(e.to_string()))?;

        Ok(())
    }
}

// ─── spawn_reader_task ───────────────────────────────────────────────────────

/// Spawn a background task that reads frames from a peer's TCP stream.
pub(super) fn spawn_reader_task(
    peer_id: NodeId,
    mut reader: tokio::net::tcp::OwnedReadHalf,
    conn: Arc<Connection>,
    ctx: super::TransportCtx,
) {
    tokio::spawn(async move {
        let super::TransportCtx { peers, banned_peers, incoming_tx, control_tx, call_media_tx, media_ingress, mut shutdown, .. } = ctx;
        if *shutdown.borrow() { conn.remove(&peer_id, &peers).await; return; }
        // Keep the read future alive across ping ticks: cancelling/restarting a
        // partial length-prefixed read would corrupt framing and reset its deadline.
        // Fixed for this connection's life, and stamped on its session frames.
        let connection = {
            let state = conn.lock().await;
            Arc::new(super::ConnectionContext {
                generation: conn.connected_at,
                hello_key: state.noise.remote_static_key().copied(),
                capabilities: state.capabilities.clone(),
            })
        };
        let read_frames = async {
        loop {
            // Read the next encrypted message
            let encrypted = match read_noise_message(&mut reader).await {
                Ok(data) => data,
                Err(e) => {
                    debug!(peer = %peer_id, error = %e, "peer reader error, disconnecting");
                    break;
                }
            };

            // Decrypt
            let decrypted = {
                let mut conn = conn.lock().await;
                match conn.noise.decrypt(&encrypted) {
                    Ok(data) => data,
                    Err(e) => {
                        warn!(peer = %peer_id, error = %e, "decryption failed, disconnecting");
                        break;
                    }
                }
            };

            // Track per-peer memory usage — prevents a single peer from
            // exhausting node memory by sending many large frames.
            {
                let mut conn = conn.lock().await;
                let now = Instant::now();
                if now.duration_since(conn.memory_budget_window_start) >= MEMORY_BUDGET_WINDOW {
                    conn.bytes_received = 0;
                    conn.memory_budget_window_start = now;
                }
                conn.bytes_received += encrypted.len() as u64;
                if conn.bytes_received > PEER_MEMORY_BUDGET {
                    warn!(
                        peer = %peer_id,
                        bytes = conn.bytes_received,
                        budget = PEER_MEMORY_BUDGET,
                        "per-connection memory budget exceeded — disconnecting and banning peer"
                    );
                    drop(conn);
                    banned_peers.write().await.insert(
                        peer_id,
                        Instant::now() + FRAME_BAN_DURATION,
                    );
                    break;
                }
            }

            // Parse frame — track invalid frames for validation budget
            let frame = match Frame::from_bytes(&decrypted) {
                Ok(f) => f,
                Err(e) => {
                    let should_ban = {
                        let mut conn = conn.lock().await;
                        let now = Instant::now();

                        // Decay-only leaky bucket. Drain tokens for the real time
                        // elapsed since the last update, then add one for this bad
                        // frame. The level is sticky — valid frames never touch it —
                        // so interleaving cheap valid frames cannot refill the
                        // bad-frame allowance (the reset-on-valid bypass).
                        let leak_per_sec =
                            INVALID_FRAME_BUDGET as f64 / INVALID_FRAME_WINDOW.as_secs_f64();
                        let elapsed = now
                            .duration_since(conn.invalid_frame_last_leak)
                            .as_secs_f64();
                        conn.invalid_frame_level =
                            (conn.invalid_frame_level - leak_per_sec * elapsed).max(0.0);
                        conn.invalid_frame_last_leak = now;

                        conn.invalid_frame_level += 1.0;
                        let level = conn.invalid_frame_level;

                        let should_ban = level > INVALID_FRAME_BUDGET as f64;
                        warn_invalid_frame(&peer_id, level, should_ban, &e);
                        should_ban
                    };

                    if should_ban {
                        // Add to ban list
                        banned_peers.write().await.insert(
                            peer_id,
                            Instant::now() + FRAME_BAN_DURATION,
                        );
                        break;
                    }
                    continue;
                }
            };

            // Valid frame received — record liveness for keepalive. We deliberately
            // do NOT drain the invalid-frame leaky bucket here: that bucket is
            // decay-only and falls solely with elapsed real time. Resetting it on a
            // valid frame would let an attacker interleave one cheap valid frame
            // between bursts of garbage to keep the bad-frame allowance topped up
            // forever (the reset-on-valid bypass this fix closes).
            //
            // M1b: snapshot `privileged` under the SAME lock so the dangerous
            // ControlEvent variants below carry the connection's CURRENT privilege.
            // promote_to_privileged flips this flag; reading it per frame means a
            // promotion is honoured on the very next frame. In Whitelist mode this
            // is always `true`, so every stamped arm behaves byte-identically.
            //
            // BUG-PSI: `bought` also admits the frames of a peer whose admission
            // WE settled on this connection (`admission_paid`, set before our
            // proof goes out): the replies that complete the act we paid for —
            // its session handshake, acks/rejects of our messages and its prices.
            // Every other frame (peer exchange, Lightning info, gossip, price
            // queries, invoice requests) keeps plain `privileged`.
            // A deferred paid envelope opens only the E2EE repair controls.
            // Prices, invoices, media and other services keep their own standing.
            let (privileged, bought, session_control, source_ip) = {
                let mut state = conn.lock().await;
                state.last_recv = Instant::now();
                debug_assert_eq!(
                    state.privileged,
                    conn.is_privileged(),
                    "privilege is only set through Connection::mark_privileged"
                );
                let paid = conn.admission_paid.load(std::sync::atomic::Ordering::Acquire);
                let bought = state.privileged || paid;
                let session_control = bought || conn.session_repair_active();
                (state.privileged, bought, session_control, state.source_ip)
            };

            // Handle frame
            match frame {
                Frame::Message(envelope) => {
                    debug!(peer = %peer_id, msg_id = %envelope.id, "received envelope");
                    let arrival = super::Arrival { envelope: *envelope, from_peer: peer_id, privileged };
                    if incoming_tx.send(arrival).await.is_err() {
                        debug!(peer = %peer_id, "incoming channel closed, stopping reader");
                        break;
                    }
                }
                Frame::Ping { nonce } => {
                    debug!(peer = %peer_id, "received ping, sending pong");
                    let pong = Frame::Pong { nonce };
                    let mut conn = conn.lock().await;
                    if let Ok(bytes) = pong.to_bytes() {
                        if let Ok(encrypted) = conn.noise.encrypt(&bytes) {
                            if let Err(e) = write_noise_message(&mut conn.writer, &encrypted).await {
                                warn!(peer = %peer_id, error = %e, "failed to send pong reply");
                            }
                        }
                    }
                }
                Frame::Pong { nonce } => {
                    debug!(peer = %peer_id, %nonce, "received pong");
                    // Valid inbound traffic satisfies the connection read deadline.
                    let mut state = conn.lock().await;
                    if state.pending_ping == Some(nonce) { state.pending_ping = None; }
                }
                Frame::Disconnect { reason } => {
                    info!(peer = %peer_id, reason = %sanitized_peer_reason(&reason), "peer disconnected gracefully");
                    break;
                }
                Frame::MessageAck { id, duplicate, paid_until_ms } => {
                    debug!(peer = %peer_id, msg_id = %id, "received message ack");
                    if let Err(e) = control_tx
                        .send(ControlEvent::MessageAcked {
                            paid_until_ms,
                            duplicate,
                            peer_id,
                            message_id: id,
                            privileged: bought,
                        })
                        .await
                    {
                        warn!(peer = %peer_id, error = %e, "failed to send MessageAcked control event");
                    }
                }
                Frame::MessageReject { id, reason } => {
                    warn!(peer = %peer_id, msg_id = %id, reason = %sanitized_peer_reason(&reason), "message rejected by peer");
                    if let Err(e) = control_tx
                        .send(ControlEvent::MessageRejected {
                            peer_id,
                            message_id: id,
                            reason,
                            privileged: bought,
                        })
                        .await
                    {
                        warn!(peer = %peer_id, error = %e, "failed to send MessageRejected control event");
                    }
                }
                Frame::PrekeyOffer { bundle } => {
                    debug!(peer = %peer_id, "received prekey offer");
                    if let Err(e) = control_tx
                        .send(ControlEvent::PrekeyOffer {
                            peer_id,
                            bundle,
                            privileged: session_control,
                            connection: Arc::clone(&connection),
                            received_at: std::time::Instant::now(),
                        })
                        .await
                    {
                        warn!(peer = %peer_id, error = %e, "failed to send PrekeyOffer control event");
                    }
                }
                Frame::SessionInit { init_data } => {
                    debug!(peer = %peer_id, "received session init");
                    if let Err(e) = control_tx
                        .send(ControlEvent::SessionInit {
                            peer_id,
                            init_data,
                            privileged: session_control,
                            connection: Arc::clone(&connection),
                        })
                        .await
                    {
                        warn!(peer = %peer_id, error = %e, "failed to send SessionInit control event");
                    }
                }
                Frame::SessionAck => {
                    debug!(peer = %peer_id, "received session ack");
                    if let Err(e) = control_tx
                        .send(ControlEvent::SessionAck { peer_id, privileged: session_control, connection: Arc::clone(&connection) })
                        .await
                    {
                        warn!(peer = %peer_id, error = %e, "failed to send SessionAck control event");
                    }
                }
                Frame::RatchetInit { payload } => {
                    debug!(peer = %peer_id, "received ratchet init");
                    if let Err(e) = control_tx
                        .send(ControlEvent::RatchetInit {
                            peer_id,
                            payload,
                            privileged: session_control,
                            connection: Arc::clone(&connection),
                        })
                        .await
                    {
                        warn!(peer = %peer_id, error = %e, "failed to send RatchetInit control event");
                    }
                }
                Frame::RequestInvoice { request_id, amount_msat, purpose } => {
                    debug!(
                        peer = %peer_id,
                        %request_id,
                        amount_msat,
                        %purpose,
                        "received invoice request"
                    );
                    if let Err(e) = control_tx
                        .send(ControlEvent::InvoiceRequested {
                            source_ip,
                            peer_id,
                            request_id,
                            amount_msat,
                            purpose,
                            privileged,
                        })
                        .await
                    {
                        warn!(peer = %peer_id, error = %e, "failed to send InvoiceRequested control event");
                    }
                }
                Frame::InvoiceResponse { request_id, bolt11, payment_hash, payee_binding } => {
                    debug!(
                        peer = %peer_id,
                        %request_id,
                        "received invoice response"
                    );
                    if let Err(e) = control_tx
                        .send(ControlEvent::InvoiceResponseReceived {
                            peer_id,
                            request_id,
                            bolt11,
                            payment_hash,
                            payee_binding,
                        })
                        .await
                    {
                        warn!(peer = %peer_id, error = %e, "failed to send InvoiceResponseReceived control event");
                    }
                }
                Frame::InvoiceError { request_id, reason } => {
                    debug!(
                        peer = %peer_id,
                        %request_id,
                        reason = %sanitized_peer_reason(&reason),
                        "received invoice error"
                    );
                    if let Err(e) = control_tx
                        .send(ControlEvent::InvoiceErrorReceived {
                            peer_id,
                            request_id,
                            reason,
                            privileged,
                        })
                        .await
                    {
                        warn!(peer = %peer_id, error = %e, "failed to send InvoiceErrorReceived control event");
                    }
                }
                frame @ Frame::StarterRequest { .. } => {
                    let _ = control_tx.send(ControlEvent::StarterRequestReceived { peer_id, frame, privileged }).await;
                }
                frame @ Frame::StarterStatus { .. } => {
                    let _ = control_tx.send(ControlEvent::StarterStatusReceived { peer_id, frame, privileged }).await;
                }
                frame @ Frame::LightningInfo { .. } => {
                    // Stamped with the privilege read under the held-frame lock
                    // (see `Connection::lightning_info_read`), not the snapshot.
                    if !conn.lightning_info_read(&peer_id, frame, decrypted.len(), &control_tx).await {
                        warn!(peer = %peer_id, "failed to send LightningInfoReceived control event");
                    }
                }
                Frame::PriceTable { prices, block_height, valid_blocks, trust_discount } => {
                    debug!(
                        peer = %peer_id,
                        categories = prices.len(),
                        block_height,
                        trust_discount,
                        "received price table"
                    );
                    if let Err(e) = control_tx
                        .send(ControlEvent::PriceTableReceived {
                            peer_id,
                            prices,
                            block_height,
                            valid_blocks,
                            trust_discount,
                            privileged: bought,
                        })
                        .await
                    {
                        warn!(peer = %peer_id, error = %e, "failed to send PriceTableReceived control event");
                    }
                }
                Frame::PriceQuery { kind } => {
                    debug!(peer = %peer_id, kind, "received price query");
                    if let Err(e) = control_tx
                        .send(ControlEvent::PriceQueryReceived {
                            peer_id,
                            kind,
                            privileged,
                        })
                        .await
                    {
                        warn!(peer = %peer_id, error = %e, "failed to send PriceQueryReceived control event");
                    }
                }
                Frame::PriceResponse { kind, price_msat, block_height } => {
                    debug!(
                        peer = %peer_id,
                        kind,
                        price_msat,
                        block_height,
                        "received price response"
                    );
                    if let Err(e) = control_tx
                        .send(ControlEvent::PriceResponseReceived {
                            peer_id,
                            kind,
                            price_msat,
                            block_height,
                            privileged: bought,
                        })
                        .await
                    {
                        warn!(peer = %peer_id, error = %e, "failed to send PriceResponseReceived control event");
                    }
                }
                frame @ (Frame::PorchQuoteRequest { .. } | Frame::PorchQuoteResponse { .. }) => {
                    let _ = control_tx.send(ControlEvent::PorchQuote {
                        peer_id, frame: Box::new(frame), privileged, source_ip,
                    }).await;
                }
                frame @ (Frame::PeerExchangeQuoteRequest
                    | Frame::PeerExchangeQuote { .. }
                    | Frame::PeerExchangePaidRequest { .. }
                    | Frame::PeerExchangeRefused { .. }) => {
                    if let Err(e) = control_tx.send(ControlEvent::PeerExchangeAct {
                        peer_id, frame: Box::new(frame),
                    }).await {
                        warn!(peer = %peer_id, error = %e, "failed to route peer exchange act");
                    }
                }
                Frame::PeerExchangeRequest => {
                    debug!(peer = %peer_id, "received peer exchange request");
                    if let Err(e) = control_tx
                        .send(ControlEvent::PeerExchangeRequested { peer_id, privileged })
                        .await
                    {
                        warn!(peer = %peer_id, error = %e, "failed to send PeerExchangeRequested control event");
                    }
                }
                Frame::PeerExchangeResponse { peers } => {
                    let count = peers.len();
                    // Cap at 50 entries to prevent abuse
                    let peers: Vec<_> = peers.into_iter().take(50).collect();
                    debug!(peer = %peer_id, count, "received peer exchange response");
                    if let Err(e) = control_tx
                        .send(ControlEvent::PeerExchangeReceived { peer_id, peers, privileged })
                        .await
                    {
                        warn!(peer = %peer_id, error = %e, "failed to send PeerExchangeReceived control event");
                    }
                }
                Frame::Gossip(envelope) => {
                    debug!(
                        peer = %peer_id,
                        sender = %envelope.sender,
                        msg_id = %envelope.id,
                        kind = envelope.kind,
                        "received gossip message"
                    );
                    if let Err(e) = control_tx
                        .send(ControlEvent::GossipReceived {
                            from_peer: peer_id,
                            envelope,
                            privileged,
                        })
                        .await
                    {
                        warn!(peer = %peer_id, error = %e, "failed to send GossipReceived control event");
                    }
                }
                Frame::CallMedia { call_id, seq, data } => {
                    // Reject strangers and excess traffic before it can
                    // compete with other peers in the shared media channel.
                    if !bought {
                        continue;
                    }
                    let Some(slot) = media_ingress.try_acquire(peer_id, Instant::now()) else {
                        continue;
                    };
                    // Never block the reader on media: the router drains its
                    // own channel; a full one drops the newest packet.
                    if call_media_tx
                        .try_send(super::QueuedCallMedia {
                            event: CallMediaEvent { peer_id, call_id, seq, data, privileged: bought },
                            _slot: slot,
                        })
                        .is_err()
                    {
                        debug!(peer = %peer_id, "call media channel full; packet dropped");
                    }
                }
                Frame::CallOffer { session_id, .. } => {
                    warn!(peer = %peer_id, %session_id, "rejected legacy unpaid call offer frame; use paid UKM realtime kind");
                }
                Frame::CallAnswer { session_id, .. } => {
                    warn!(peer = %peer_id, %session_id, "rejected legacy unpaid call answer frame; use paid UKM realtime kind");
                }
                Frame::IceCandidate { session_id, .. } => {
                    warn!(peer = %peer_id, %session_id, "rejected legacy unpaid ICE candidate frame; use paid UKM realtime kind");
                }
                Frame::CallEnd { session_id, .. } => {
                    warn!(peer = %peer_id, %session_id, "rejected legacy unpaid call end frame; use paid UKM realtime kind");
                }
                _ => {
                    warn!(peer = %peer_id, "unexpected frame type in reader loop");
                }
            }
        }

        };
        tokio::select! {
            _ = read_frames => {},
            _ = connection_keepalive(&conn) => {},
            _ = shutdown.changed() => {},
        }

        // Clean up: remove only this generation from the connection map
        conn.remove(&peer_id, &peers).await;
        debug!(peer = %peer_id, "peer connection cleaned up");
    });
}

/// Liveness belongs to a connection, including an unsupervised acceptor.
/// A silent peer still hits READ_TIMEOUT; outgoing pings never extend that read.
async fn connection_keepalive(conn: &Connection) {
    let mut nonce = 0u64;
    loop {
        tokio::time::sleep(super::KEEPALIVE_INTERVAL).await;
        nonce = nonce.wrapping_add(1);
        // Local writer contention is not evidence that the peer is dead. The
        // reader still owns its independent 30-second inbound deadline.
        let mut state = conn.lock().await;
        if conn.is_closed() { return; }
        state.pending_ping = Some(nonce);
        let sent = tokio::time::timeout(super::READ_TIMEOUT, async {
            let bytes = Frame::Ping { nonce }.to_bytes().ok()?;
            let encrypted = state.noise.encrypt(&bytes).ok()?;
            write_noise_message(&mut state.writer, &encrypted).await.ok()
        }).await;
        if !matches!(sent, Ok(Some(()))) { return; }
    }
}

// Keep both warning paths together so neither can accidentally log raw peer data.
fn warn_invalid_frame(peer_id: &NodeId, level: f64, should_ban: bool, error: &WireError) {
    if should_ban {
        warn!(peer = %peer_id, invalid_level = level, error = error.log_category(),
            "frame validation budget exceeded — disconnecting and banning peer");
    } else {
        warn!(peer = %peer_id, invalid_level = level, budget = INVALID_FRAME_BUDGET,
            error = error.log_category(), "invalid frame (budget warning)");
    }
}

#[cfg(test)]
mod warning_tests {
    use super::*;
    use std::sync::Mutex;
    use tracing::{span, Event, Metadata, Subscriber};

    struct Capture(Arc<Mutex<Vec<String>>>);
    impl Subscriber for Capture {
        fn enabled(&self, _: &Metadata<'_>) -> bool { true }
        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id { span::Id::from_u64(1) }
        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}
        fn event(&self, event: &Event<'_>) {
            struct Fields<'a>(&'a mut Vec<String>);
            impl tracing::field::Visit for Fields<'_> {
                fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                    if field.name() == "error" { self.0.push(format!("{value:?}")); }
                }
            }
            event.record(&mut Fields(&mut self.0.lock().unwrap()));
        }
    }

    #[test]
    fn peer_log_reasons_strip_controls_and_truncate_on_utf8_boundaries() {
        assert_eq!(sanitized_peer_reason("bye\n\r\t\0\x1b[31m\u{85}\u{2028}\u{2029}ok"), "bye[31mok");
        assert_eq!(sanitized_peer_reason("normal reason"), "normal reason");
        let safe = sanitized_peer_reason(&format!("x{}", "💥".repeat(1024)));
        assert_eq!(safe.len(), 1021);
        assert!(!safe.chars().any(char::is_control));
    }

    #[test]
    fn invalid_frame_warnings_never_echo_peer_bytes() {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let hostile = "PEER_SECRET\n\r\x1b[31m💥".repeat(1024 * 1024);
        let errors = [
            WireError::Serialization(hostile.clone()),
            WireError::InvalidFrame(hostile.clone()),
            WireError::Io(std::io::Error::other(hostile)),
            WireError::FrameTooLarge { size: usize::MAX, max: 0 },
            WireError::IncompleteFrame { expected: usize::MAX, got: 0 },
        ];
        tracing::subscriber::with_default(Capture(captured.clone()), || {
            for error in &errors {
                for should_ban in [false, true] {
                    warn_invalid_frame(&NodeId::from_bytes([0; 32]), 11.0, should_ban, error);
                }
            }
        });
        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 10, "both warning paths must be captured");
        for error in captured.iter() {
            assert!(error.len() <= 256, "logged {} error bytes", error.len());
            assert!(!error.contains("PEER_SECRET"));
            assert!(error.is_ascii() && !error.chars().any(char::is_control));
        }
    }
}
