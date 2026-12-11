//! Bounded, connection-local replies. The dispatcher never waits for socket I/O.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

const REPLY_CAPACITY: usize = 8;
const REPLY_DEADLINE: Duration = Duration::from_secs(1);
const MAX_REPLY_BYTES: usize = 4096;
// Only the quote-first discovery service uses larger replies. The signed,
// hex-encoded snapshot (24 KiB decoded) plus an 8 KiB invoice fits in one Noise
// record. The same queue capacity, write deadline and close-on-failure apply.
const MAX_PEER_EXCHANGE_REPLY_BYTES: usize = 60_000;
/// A Lightning info frame larger than this is never held (a real one, with
/// the most route hops a frame may carry, is about 3 KiB).
pub(super) const MAX_HELD_LIGHTNING_INFO_BYTES: usize = 8 * 1024;
/// A held Lightning info frame older than this is not delivered on promotion.
pub(super) const HELD_LIGHTNING_INFO_MAX_AGE: Duration = Duration::from_secs(120);

/// The last Lightning info frame a connection sent while it was not yet
/// privileged on our side. Each side decides privilege on its own: the peer
/// may send its key proof as soon as it lists us, before we list it or settle
/// its payment, and that frame is refused here. Without this, the proof stays
/// lost until the peer happens to send again. Held, it is delivered once, at
/// the moment this same connection is promoted, through the normal privileged
/// path that verifies it. Nothing acts on it while held.
pub(super) struct HeldLightningInfo {
    received: Instant,
    frame: Frame,
}

/// The control event for a Lightning info frame; `None` for any other frame.
fn lightning_info_event(peer_id: NodeId, frame: Frame, privileged: bool, generation: Instant) -> Option<ControlEvent> {
    let Frame::LightningInfo { ln_pubkey, ln_addr, identity_sig, ln_key_sig, route_hops } = frame else {
        return None;
    };
    debug!(
        peer = %peer_id,
        signed = !identity_sig.is_empty(),
        key_proof = !ln_key_sig.is_empty(),
        privileged,
        "received Lightning info for keysend"
    );
    Some(ControlEvent::LightningInfoReceived { peer_id, ln_pubkey, ln_addr, identity_sig, ln_key_sig, route_hops, privileged, generation })
}

pub(super) struct Connection {
    outbound: bool,
    state: Mutex<PeerConnection>,
    replies: mpsc::Sender<Vec<u8>>,
    socket: socket2::Socket,
    closed: AtomicBool,
    privileged: AtomicBool,
    /// Lock order: this before `state`. The reader and every promotion take it
    /// first, so a held frame is delivered before any frame read after the
    /// promotion, and never after one.
    held_lightning_info: Mutex<Option<HeldLightningInfo>>,
    /// The peer's Lightning key that this connection delivered as privileged
    /// and the session handler verified and installed. The peer sends its key
    /// only to a connection it privileges, so only this key, and only while
    /// this connection lives, may be paid directly.
    live_lightning_key: std::sync::Mutex<Option<String>>,
    pub(super) admission_paid: AtomicBool,
    /// Only E2EE repair after a verified paid deferral on this connection.
    session_repair: std::sync::Mutex<Option<Instant>>,
    pub(super) connected_at: Instant,
}

impl Connection {
    pub(super) fn is_privileged(&self) -> bool {
        self.privileged.load(Ordering::Acquire)
    }
    /// The only write of `state.privileged`: it and the flag
    /// [`NoiseTransport::privileged_connections`] reads always move together.
    pub(super) fn mark_privileged(&self, state: &mut PeerConnection) -> bool {
        let changed = !state.privileged;
        state.privileged = true;
        self.privileged.store(true, Ordering::Release);
        changed
    }

    /// Promote this connection, and deliver the Lightning info frame it sent
    /// while unprivileged, if it is still fresh, as a privileged control event.
    /// Returns whether the connection was newly promoted. The held frame is
    /// sent while its slot is locked, so the reader cannot deliver a newer
    /// frame from this connection ahead of it.
    pub(super) async fn promote(&self, peer: &NodeId, control_tx: &mpsc::Sender<ControlEvent>) -> bool {
        let mut held = self.held_lightning_info.lock().await;
        let changed = {
            let mut state = self.lock().await;
            self.mark_privileged(&mut state)
        };
        if let Some(event) = held
            .take()
            .filter(|h| changed && !self.is_closed() && h.received.elapsed() <= HELD_LIGHTNING_INFO_MAX_AGE)
            .and_then(|h| lightning_info_event(*peer, h.frame, true, self.connected_at))
        {
            debug!(peer = %peer, "delivering the Lightning info this connection sent before its promotion");
            if control_tx.send(event).await.is_err() {
                debug!(peer = %peer, "control channel closed; held Lightning info dropped");
            }
        }
        changed
    }

    /// Forget any held Lightning info frame (the peer is no longer listed).
    pub(super) async fn drop_held_lightning_info(&self) {
        *self.held_lightning_info.lock().await = None;
    }

    /// A Lightning info frame read from this connection. On a privileged
    /// connection it replaces anything held and is delivered as privileged.
    /// Otherwise it is delivered as unprivileged, which nothing acts on, and the
    /// last one of at most [`MAX_HELD_LIGHTNING_INFO_BYTES`] is held for
    /// [`Self::promote`]. Privilege is read under the slot lock, so a promotion
    /// either sees this frame held or happened before it was read.
    pub(super) async fn lightning_info_read(
        &self,
        peer: &NodeId,
        frame: Frame,
        size: usize,
        control_tx: &mpsc::Sender<ControlEvent>,
    ) -> bool {
        let mut held = self.held_lightning_info.lock().await;
        let privileged = self.lock().await.privileged;
        if privileged {
            *held = None;
        } else if size <= MAX_HELD_LIGHTNING_INFO_BYTES {
            *held = Some(HeldLightningInfo { received: Instant::now(), frame: frame.clone() });
        } else {
            *held = None;
        }
        let Some(event) = lightning_info_event(*peer, frame, privileged, self.connected_at) else { return true };
        control_tx.send(event).await.is_ok()
    }

    /// The key this open, privileged connection delivered and that was
    /// verified; none for a key from an earlier connection.
    pub(super) fn live_lightning_key(&self) -> Option<String> {
        if !self.is_privileged() || self.is_closed() {
            return None;
        }
        self.live_lightning_key.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Record the key verified from a frame this connection delivered, or
    /// none when that frame's key was not verified.
    pub(super) fn set_live_lightning_key(&self, key: Option<&str>) {
        *self.live_lightning_key.lock().unwrap_or_else(|e| e.into_inner()) = key.map(str::to_owned);
    }

    pub(super) fn session_repair_active(&self) -> bool {
        self.session_repair.lock().unwrap_or_else(|e| e.into_inner())
            .is_some_and(|until| Instant::now() < until)
    }

    pub(super) fn allow_session_repair_until(&self, until: Instant) -> bool {
        if until <= Instant::now() { return false; }
        *self.session_repair.lock().unwrap_or_else(|e| e.into_inner()) = Some(until);
        true
    }

    pub(super) fn new(
        state: PeerConnection,
        peer: NodeId,
        peers: PeerMap,
        outbound: bool,
    ) -> Result<Arc<Self>, TransportError> {
        let socket = socket2::SockRef::from(state.writer.as_ref())
            .try_clone()
            .map_err(|e| TransportError::Other(e.to_string()))?;
        let (replies, mut rx) = mpsc::channel::<Vec<u8>>(REPLY_CAPACITY);
        let connected_at = state.connected_at;
        let conn = Arc::new(Self {
            outbound,
            admission_paid: AtomicBool::new(false),
            session_repair: std::sync::Mutex::new(None),
            connected_at,
            privileged: AtomicBool::new(state.privileged),
            held_lightning_info: Mutex::new(None),
            live_lightning_key: std::sync::Mutex::new(None),
            state: Mutex::new(state),
            replies,
            socket,
            closed: AtomicBool::new(false),
        });
        let weak = Arc::downgrade(&conn);
        let peers = Arc::downgrade(&peers);
        tokio::spawn(async move {
            while let Some(bytes) = rx.recv().await {
                let Some(conn) = weak.upgrade() else { break };
                let result = tokio::time::timeout(REPLY_DEADLINE, async {
                    let mut state = conn.lock().await;
                    if conn.closed.load(Ordering::Acquire) {
                        return Err(TransportError::NotConnected(peer.to_hex()));
                    }
                    let encrypted = state
                        .noise
                        .encrypt(&bytes)
                        .map_err(|e| TransportError::NoiseError(e.to_string()))?;
                    write_noise_message(&mut state.writer, &encrypted)
                        .await
                        .map_err(|e| TransportError::Other(e.to_string()))
                })
                .await;
                if !matches!(result, Ok(Ok(()))) {
                    if let Some(peers) = peers.upgrade() {
                        conn.remove(&peer, &peers).await;
                    } else {
                        conn.close();
                    }
                    break;
                }
            }
        });
        Ok(conn)
    }

    /// Both endpoints select the lower NodeId as initiator when opposite
    /// directions collide. A sole connection is accepted in either direction.
    /// Rejected candidates never publish a reader or PeerConnected event.
    pub(super) async fn register(self: &Arc<Self>, local: &NodeId, peer: &NodeId, peers: &PeerMap) -> bool {
        let mut peers = peers.write().await;
        if let Some(old) = peers.get(peer) {
            if !old.is_closed() && prefer_existing_direction(local, peer, old.outbound, self.outbound) {
                self.close();
                return false;
            }
        }
        if let Some(old) = peers.insert(*peer, Arc::clone(self)) { old.close(); }
        true
    }

    /// Privilege is decided from the whitelist during the handshake, before
    /// registration, and `add_to_whitelist` promotes only a registered
    /// connection. A peer whitelisted in that gap stayed unprivileged on this
    /// side while the other side held a privileged, live link and never
    /// redialed. Call right after a successful [`Self::register`]:
    /// `add_to_whitelist` writes the whitelist before it looks up `peers`, and
    /// this reads the whitelist after the connection is in `peers`, so one of
    /// the two always sees the other. `peer` is the handshake-authenticated node
    /// id; only the owner's whitelist can promote it.
    pub(super) async fn privileged_after_register(&self, peer: &NodeId, whitelist: &SharedWhitelist) -> bool {
        let listed = whitelist.read().await.contains(peer);
        let mut state = self.lock().await;
        // Through `mark_privileged`, so the flag `privileged_connections`
        // reads (and with it our Lightning info and route-hop shares to this
        // peer) agrees with `state`. Setting only `state` left a link both
        // sides held as privileged that we never shared our key proof on.
        if listed && self.mark_privileged(&mut state) {
            info!(peer = %peer, "peer whitelisted during its handshake: registered privileged");
        }
        state.privileged
    }

    pub(super) async fn lock(&self) -> tokio::sync::MutexGuard<'_, PeerConnection> {
        self.state.lock().await
    }

    /// Closed (replaced, removed or failed). Read under [`Self::lock`] so a
    /// writer never writes to a connection closed before it got the lock.
    pub(super) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(super) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
    }

    pub(super) async fn remove(self: &Arc<Self>, peer: &NodeId, peers: &PeerMap) {
        self.close();
        let mut peers = peers.write().await;
        if peers
            .get(peer)
            .is_some_and(|current| Arc::ptr_eq(current, self))
        {
            peers.remove(peer);
        }
    }
}

impl NoiseTransport {
    /// Queue a bounded control reply without waiting for the peer's write lock or
    /// socket. Backpressure closes this connection; every write has a deadline.
    pub async fn enqueue_control_frame(
        &self,
        peer: &NodeId,
        frame: &Frame,
    ) -> Result<(), TransportError> {
        let conn = self
            .peers
            .read()
            .await
            .get(peer)
            .cloned()
            .ok_or_else(|| TransportError::NotConnected(peer.to_hex()))?;
        let bytes = frame
            .to_bytes()
            .map_err(|e| TransportError::WireProtocol(e.to_string()))?;
        let max_bytes = match frame {
            Frame::PeerExchangeQuote { .. } | Frame::PeerExchangeResponse { .. } => MAX_PEER_EXCHANGE_REPLY_BYTES,
            _ => MAX_REPLY_BYTES,
        };
        if bytes.len() > max_bytes
            || conn.closed.load(Ordering::Acquire)
            || conn.replies.try_send(bytes).is_err()
        {
            conn.remove(peer, &self.peers).await;
            return Err(TransportError::Other(
                "control reply backpressure: connection closed".into(),
            ));
        }
        Ok(())
    }
}


// Only opposite-direction duplicates are arbitrated. A fresh handshake in the
// same direction can replace a stale socket after a remote restart.
fn prefer_existing_direction(local: &NodeId, peer: &NodeId, old_outbound: bool, new_outbound: bool) -> bool {
    old_outbound != new_outbound && old_outbound == (local.as_bytes() < peer.as_bytes())
}

#[cfg(test)]
mod duplicate_direction_tests {
    use super::*;

    #[test]
    fn crossed_registrations_choose_the_same_socket_in_either_order() {
        let a = super::super::tests::make_identity(super::super::tests::TEST_MNEMONIC_A);
        let b = super::super::tests::make_identity(super::super::tests::TEST_MNEMONIC_B);
        let (low, high) = if a.node_id().as_bytes() < b.node_id().as_bytes() { (a.node_id(), b.node_id()) } else { (b.node_id(), a.node_id()) };
        // Low keeps its outbound; High keeps the matching inbound, regardless
        // of which socket completed registration first on each side.
        assert!(prefer_existing_direction(low, high, true, false));
        assert!(!prefer_existing_direction(low, high, false, true));
        assert!(prefer_existing_direction(high, low, false, true));
        assert!(!prefer_existing_direction(high, low, true, false));
        assert!(!prefer_existing_direction(low, high, true, true));
        assert!(!prefer_existing_direction(high, low, false, false));
    }
}

