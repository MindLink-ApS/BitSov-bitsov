//! Noise_XX + federation handshake functions.
//!
//! These are pure free functions — they own their arguments and return the
//! upgraded state.  No `NoiseTransport` methods live here.

use std::net::SocketAddr;

use konsensus_core::identity::NodeIdentity;
use konsensus_crypto::noise::NoiseSession;
use tracing::{info, warn};

use konsensus_core::traits::transport::TransportError;
use konsensus_core::types::NodeId;

use crate::wire::{Capability, Frame, SovereigntyTier};

use super::{
    write_noise_message, read_noise_message,
    ReachabilityMode, TransportConfig, SharedWhitelist,
    HANDSHAKE_TIMEOUT,
};

// ─── Noise_XX handshake ─────────────────────────────────────────────────────

/// Perform Noise_XX handshake as initiator.
///
/// Owns Noise session creation (from `x25519_secret`) so it can transparently
/// satisfy a peer's pre-Noise anti-DoS cookie (doorway hardening #2): the
/// initiator speaks an optimistic Noise message-1 first, and if the responder
/// answers with a self-describing cookie challenge (recognizable *without* any
/// prior capability negotiation), it echoes the cookie and restarts the Noise
/// handshake with a fresh session. A responder that does not require a cookie
/// replies with message-2 and the path is byte-identical to pre-cookie.
pub(super) async fn noise_handshake_initiator(
    mut reader: tokio::net::tcp::OwnedReadHalf,
    mut writer: tokio::net::tcp::OwnedWriteHalf,
    x25519_secret: [u8; 32],
) -> Result<
    (
        tokio::net::tcp::OwnedReadHalf,
        tokio::net::tcp::OwnedWriteHalf,
        NoiseSession,
    ),
    TransportError,
> {
    // Message 1: → e (optimistic; no cookie assumed).
    let mut noise = NoiseSession::initiator(&x25519_secret)
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;
    let msg1 = noise
        .write_handshake(&[])
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;
    write_noise_message(&mut writer, &msg1)
        .await
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;

    // The reply is either Noise message-2 or a self-describing cookie challenge.
    let reply = read_noise_message(&mut reader)
        .await
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;

    let msg2 = if let Some(challenge) = super::cookie::parse_challenge(&reply) {
        // Peer requires a cookie. Echo it, then restart Noise with a FRESH
        // session — the responder never consumed our optimistic message-1, so a
        // clean ephemeral is sent for the real DH.
        super::cookie::answer_challenge(&mut writer, &challenge).await?;
        noise = NoiseSession::initiator(&x25519_secret)
            .map_err(|e| TransportError::NoiseError(e.to_string()))?;
        let fresh_msg1 = noise
            .write_handshake(&[])
            .map_err(|e| TransportError::NoiseError(e.to_string()))?;
        write_noise_message(&mut writer, &fresh_msg1)
            .await
            .map_err(|e| TransportError::NoiseError(e.to_string()))?;
        read_noise_message(&mut reader)
            .await
            .map_err(|e| TransportError::NoiseError(e.to_string()))?
    } else {
        reply
    };

    // Message 2: ← e, ee, s, es
    noise
        .read_handshake(&msg2)
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;

    // Message 3: → s, se
    let msg3 = noise
        .write_handshake(&[])
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;
    write_noise_message(&mut writer, &msg3)
        .await
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;

    // Transition to transport mode
    noise
        .try_finish_handshake()
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;

    Ok((reader, writer, noise))
}

/// Perform Noise_XX handshake as responder (owns the NoiseSession).
pub(super) async fn noise_handshake_responder(
    mut reader: tokio::net::tcp::OwnedReadHalf,
    mut writer: tokio::net::tcp::OwnedWriteHalf,
    mut noise: NoiseSession,
) -> Result<
    (
        tokio::net::tcp::OwnedReadHalf,
        tokio::net::tcp::OwnedWriteHalf,
        NoiseSession,
    ),
    TransportError,
> {
    // Message 1: ← e
    let msg1 = super::read_bounded_message(&mut reader, 32)
        .await
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;
    noise
        .read_handshake(&msg1)
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;

    // Message 2: → e, ee, s, es
    let msg2 = noise
        .write_handshake(&[])
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;
    write_noise_message(&mut writer, &msg2)
        .await
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;

    // Message 3: ← s, se
    let msg3 = super::read_bounded_message(&mut reader, 64)
        .await
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;
    noise
        .read_handshake(&msg3)
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;

    // Transition to transport mode
    noise
        .try_finish_handshake()
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;

    Ok((reader, writer, noise))
}

// ─── Frame-level helpers ────────────────────────────────────────────────────

/// Build a Hello frame for the federation handshake.
pub(super) fn build_hello_frame(
    identity: &NodeIdentity,
    config: &TransportConfig,
    noise: &NoiseSession,
) -> Frame {
    // Get the X25519 public key that was used in the Noise handshake
    let x25519_public = identity.x25519_public().as_bytes().to_vec();

    // Sign the X25519 public key with Ed25519 to prove we own both keys
    let sig = identity.sign(&x25519_public);

    let _ = noise; // noise session reference reserved for future extensions

    Frame::Hello {
        version: config.version,
        node_id: *identity.node_id(),
        x25519_sig: sig.to_bytes().to_vec(),
        x25519_public,
        tier: config.tier,
        capabilities: config.capabilities.clone(),
    }
}

/// Build a HelloAck frame for the federation handshake.
pub(super) fn build_hello_ack_frame(
    identity: &NodeIdentity,
    config: &TransportConfig,
    noise: &NoiseSession,
) -> Frame {
    let x25519_public = identity.x25519_public().as_bytes().to_vec();
    let sig = identity.sign(&x25519_public);

    let _ = noise;

    Frame::HelloAck {
        version: config.version,
        node_id: *identity.node_id(),
        x25519_sig: sig.to_bytes().to_vec(),
        x25519_public,
        tier: config.tier,
        capabilities: config.capabilities.clone(),
    }
}

/// Verify a Hello or HelloAck frame's identity binding.
///
/// Checks that the Ed25519 signature over the X25519 public key is valid,
/// proving the sender owns both keys.
pub(crate) fn verify_identity_binding(
    node_id: &NodeId,
    x25519_public: &[u8],
    x25519_sig: &[u8],
) -> Result<(), TransportError> {
    let verifying_key = node_id
        .to_verifying_key()
        .map_err(|e| TransportError::Rejected(format!("invalid node ID: {e}")))?;

    let sig = ed25519_dalek::Signature::from_slice(x25519_sig)
        .map_err(|e| TransportError::Rejected(format!("invalid signature: {e}")))?;

    ed25519_dalek::Verifier::verify(&verifying_key, x25519_public, &sig)
        .map_err(|e| TransportError::Rejected(format!("identity binding failed: {e}")))?;

    Ok(())
}

/// Send an encrypted frame over a Noise session (used during handshake only).
pub(super) async fn send_encrypted_frame(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    noise: &mut NoiseSession,
    frame: &Frame,
) -> Result<(), TransportError> {
    let frame_bytes = frame
        .to_bytes()
        .map_err(|e| TransportError::WireProtocol(e.to_string()))?;
    let encrypted = noise
        .encrypt(&frame_bytes)
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;
    write_noise_message(writer, &encrypted)
        .await
        .map_err(|e| TransportError::Other(e.to_string()))?;
    Ok(())
}

/// Receive and decrypt a frame over a Noise session (used during handshake only).
pub(super) async fn recv_encrypted_frame(
    reader: &mut tokio::net::tcp::OwnedReadHalf,
    noise: &mut NoiseSession,
) -> Result<Frame, TransportError> {
    let encrypted = super::read_bounded_message(reader, 4096)
        .await
        .map_err(|e| TransportError::Other(e.to_string()))?;
    let decrypted = noise
        .decrypt(&encrypted)
        .map_err(|e| TransportError::NoiseError(e.to_string()))?;
    Frame::from_bytes(&decrypted).map_err(|e| TransportError::WireProtocol(e.log_category().into()))
}

// ─── Federation handshake ───────────────────────────────────────────────────

/// Perform federation handshake as initiator.
///
/// After the Noise_XX handshake, exchange Hello/HelloAck to bind Ed25519
/// identities to the X25519 keys used in Noise, and negotiate capabilities.
pub(super) async fn perform_federation_handshake_initiator(
    mut reader: tokio::net::tcp::OwnedReadHalf,
    mut writer: tokio::net::tcp::OwnedWriteHalf,
    mut noise: NoiseSession,
    identity: &NodeIdentity,
    config: &TransportConfig,
) -> Result<
    (
        NodeId,
        SovereigntyTier,
        Vec<Capability>,
        tokio::net::tcp::OwnedReadHalf,
        tokio::net::tcp::OwnedWriteHalf,
        NoiseSession,
    ),
    TransportError,
> {
    // Send Hello
    let hello = build_hello_frame(identity, config, &noise);
    send_encrypted_frame(&mut writer, &mut noise, &hello).await?;

    // Receive HelloAck
    let frame = recv_encrypted_frame(&mut reader, &mut noise).await?;
    match frame {
        Frame::HelloAck {
            version,
            node_id,
            x25519_sig,
            x25519_public,
            tier,
            capabilities,
        } => {
            // Verify protocol version
            if version != config.version {
                let disconnect = Frame::Disconnect {
                    reason: format!("version mismatch: expected {}, got {version}", config.version),
                };
                if let Err(e) = send_encrypted_frame(&mut writer, &mut noise, &disconnect).await {
                    warn!(error = %e, "failed to send disconnect frame on version mismatch");
                }
                return Err(TransportError::Rejected(format!(
                    "protocol version mismatch: local={}, remote={version}",
                    config.version
                )));
            }

            // Verify identity binding (Ed25519 sig over X25519 public key)
            verify_identity_binding(&node_id, &x25519_public, &x25519_sig)?;

            // Verify the claimed X25519 key matches the Noise session's remote
            // static key — prevents MITM forwarding a stolen HelloAck.
            if let Some(noise_remote) = noise.remote_static_key() {
                if x25519_public.as_slice() != noise_remote.as_slice() {
                    return Err(TransportError::Rejected(
                        "HelloAck x25519_public does not match Noise remote static key".into(),
                    ));
                }
            } else {
                return Err(TransportError::NoiseError(
                    "remote static key not available after handshake".into(),
                ));
            }

            info!(peer = %node_id, tier = ?tier, "federation handshake complete (initiator)");
            Ok((node_id, tier, capabilities, reader, writer, noise))
        }
        Frame::Disconnect { reason } => {
            Err(TransportError::Rejected(format!("peer disconnected: {}", crate::wire::sanitized_peer_reason(&reason))))
        }
        other => Err(TransportError::WireProtocol(format!(
            "expected HelloAck, got {:?}",
            std::mem::discriminant(&other)
        ))),
    }
}

/// Perform federation handshake as responder.
pub(super) async fn perform_federation_handshake_responder(
    mut reader: tokio::net::tcp::OwnedReadHalf,
    mut writer: tokio::net::tcp::OwnedWriteHalf,
    mut noise: NoiseSession,
    identity: &NodeIdentity,
    config: &TransportConfig,
    whitelist: &SharedWhitelist,
) -> Result<
    (
        NodeId,
        SovereigntyTier,
        Vec<Capability>,
        tokio::net::tcp::OwnedReadHalf,
        tokio::net::tcp::OwnedWriteHalf,
        NoiseSession,
        bool,
    ),
    TransportError,
> {
    // Receive Hello
    let frame = recv_encrypted_frame(&mut reader, &mut noise).await?;
    match frame {
        Frame::Hello {
            version,
            node_id,
            x25519_sig,
            x25519_public,
            tier,
            capabilities,
        } => {
            // Verify protocol version
            if version != config.version {
                let disconnect = Frame::Disconnect {
                    reason: format!("version mismatch: {version}"),
                };
                if let Err(e) = send_encrypted_frame(&mut writer, &mut noise, &disconnect).await {
                    warn!(error = %e, "failed to send disconnect frame on version mismatch");
                }
                return Err(TransportError::Rejected(format!(
                    "protocol version mismatch: local={}, remote={version}",
                    config.version
                )));
            }

            // Verify identity binding (Ed25519 signed X25519 key)
            verify_identity_binding(&node_id, &x25519_public, &x25519_sig)?;

            // Verify the claimed X25519 key matches the Noise session's remote
            // static key. Without this check, a MITM who completes a Noise
            // handshake with their own key could forward someone else's Hello.
            if let Some(noise_remote) = noise.remote_static_key() {
                if x25519_public.as_slice() != noise_remote.as_slice() {
                    return Err(TransportError::Rejected(
                        "Hello x25519_public does not match Noise remote static key".into(),
                    ));
                }
            } else {
                return Err(TransportError::NoiseError(
                    "remote static key not available after handshake".into(),
                ));
            }

            // Whitelist check BEFORE sending HelloAck (QA-M5: prevents identity leak
            // to unauthorized peers). Empty whitelist = reject all (Principle 3).
            //
            // M1a: in PriceOpen mode this wall INVERTS — a non-whitelisted peer is not
            // rejected here but completes the handshake TAGGED UNPRIVILEGED. The three
            // prior security checks (version, identity-binding, X25519==Noise-static
            // MITM) above are intact and run BEFORE HelloAck regardless of mode. The
            // per-message PaymentGate remains the sole admission authority.
            let wl = whitelist.read().await;
            let privileged = !wl.is_empty() && wl.contains(&node_id);
            drop(wl);
            if config.admission_mode == ReachabilityMode::Whitelist && !privileged {
                let disconnect = Frame::Disconnect {
                    reason: "not in whitelist".to_string(),
                };
                if let Err(e) = send_encrypted_frame(&mut writer, &mut noise, &disconnect).await {
                    warn!(error = %e, "failed to send disconnect frame on whitelist rejection");
                }
                return Err(TransportError::Rejected(format!(
                    "peer {} not in whitelist (checked before HelloAck)",
                    node_id.to_hex()
                )));
            }

            // Send HelloAck (in PriceOpen, also sent to the unprivileged stranger).
            let ack = build_hello_ack_frame(identity, config, &noise);
            send_encrypted_frame(&mut writer, &mut noise, &ack).await?;

            info!(peer = %node_id, tier = ?tier, privileged, "federation handshake complete (responder)");
            Ok((node_id, tier, capabilities, reader, writer, noise, privileged))
        }
        Frame::Disconnect { reason } => {
            Err(TransportError::Rejected(format!("peer disconnected: {}", crate::wire::sanitized_peer_reason(&reason))))
        }
        other => Err(TransportError::WireProtocol(format!(
            "expected Hello, got {:?}",
            std::mem::discriminant(&other)
        ))),
    }
}

// ─── connect_to_peer ────────────────────────────────────────────────────────

/// Connect to a peer (used by both `MessageTransport::connect` and supervisor).
///
/// Performs TCP connect → Noise handshake → federation handshake → registration.
pub(super) async fn connect_to_peer(
    peer: &NodeId,
    addr: &SocketAddr,
    ctx: &super::TransportCtx,
) -> Result<(), TransportError> {
    use std::sync::Arc;
    use std::time::Instant;


    use super::{PeerConnection, spawn_reader_task};
    use super::ControlEvent;

    // Explicit dials and reconnect tasks share a single in-flight handshake per
    // NodeId. Recheck after acquiring the lock so the losing caller reuses it.
    let dial = {
        let mut locks = ctx.dial_locks.lock().unwrap();
        locks.retain(|_, lock| lock.strong_count() > 0);
        let dial = locks.get(peer).and_then(std::sync::Weak::upgrade)
            .unwrap_or_else(|| Arc::new(tokio::sync::Mutex::new(())));
        locks.insert(*peer, Arc::downgrade(&dial));
        dial
    };
    let _dial = dial.lock().await;
    if *ctx.shutdown.borrow() {
        return Err(TransportError::Other("transport shut down".into()));
    }
    // Teardown closes the socket before asynchronously removing its map entry.
    // A caller can already observe is_connected == false in that interval;
    // only a live generation can satisfy this dial. Registration replaces a
    // closed entry, and the old reader's cleanup cannot remove the replacement.
    if ctx.peers.read().await.get(peer).is_some_and(|conn| !conn.is_closed()) {
        return Ok(());
    }

    let stream = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| TransportError::ConnectionFailed(e.to_string()))?;

    info!(%addr, "TCP connected, starting Noise handshake");

    let (reader, writer) = stream.into_split();

    // The initiator builds its own Noise session(s) inside the handshake so it can
    // restart cleanly if the responder requires a pre-Noise cookie (#2).
    let (reader, writer, noise) = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        noise_handshake_initiator(reader, writer, *ctx.identity.x25519_secret_bytes()),
    )
    .await
    .map_err(|_| {
        TransportError::NoiseError(format!(
            "initiator Noise handshake timed out after {}s to {addr}",
            HANDSHAKE_TIMEOUT.as_secs()
        ))
    })??;

    let (peer_node_id, tier, capabilities, reader, mut writer, mut noise) =
        tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            perform_federation_handshake_initiator(
                reader, writer, noise, &ctx.identity, &ctx.config,
            ),
        )
        .await
        .map_err(|_| {
            TransportError::NoiseError(format!(
                "initiator federation handshake timed out after {}s to {addr}",
                HANDSHAKE_TIMEOUT.as_secs()
            ))
        })??;

    // Verify the peer is who we expect
    if &peer_node_id != peer {
        let disconnect = Frame::Disconnect {
            reason: "node ID mismatch".into(),
        };
        if let Ok(bytes) = disconnect.to_bytes() {
            if let Ok(encrypted) = noise.encrypt(&bytes) {
                if let Err(e) = write_noise_message(&mut writer, &encrypted).await {
                    warn!(error = %e, "failed to send disconnect frame on node ID mismatch");
                }
            }
        }
        return Err(TransportError::Rejected(format!(
            "expected peer {}, got {}",
            peer.to_hex(),
            peer_node_id.to_hex()
        )));
    }

    // M1a: capture our privilege toward this peer from our own whitelist at connect
    // time. In Whitelist mode the outbound wall in `MessageTransport::connect`
    // already guarantees this is true; in PriceOpen it may be false for a stranger
    // we dialed. Per-message payment still gates every message on an unprivileged
    // session.
    let privileged = {
        let wl = ctx.whitelist.read().await;
        !wl.is_empty() && wl.contains(peer)
    };

    let now = Instant::now();
    let conn = super::Connection::new(PeerConnection {
        advertised_trust_discount: None, admission_announced: false,
        source_ip: addr.ip(),
        privileged,
        noise,
        writer,
        tier,
        capabilities,
        connected_at: now,
        last_recv: now,
        pending_ping: None,
        invalid_frame_level: 0.0,
        invalid_frame_last_leak: now,
        bytes_received: 0,
        memory_budget_window_start: now,
    }, peer_node_id, Arc::clone(&ctx.peers), true)?;

    if !conn.register(ctx.identity.node_id(), &peer_node_id, &ctx.peers).await {
        return Ok(());
    }
    #[cfg(test)]
    drop(ctx.after_register.lock().await);
    let announce = conn.privileged_after_register(&peer_node_id, &ctx.whitelist).await;
    let connected_at = conn.connected_at;

    spawn_reader_task(
        peer_node_id,
        reader,
        Arc::clone(&conn),
        ctx.clone(),
    );

    // Notify application layer of new peer connection. M1b: carry the privilege
    // tag (our own whitelist, re-read after registration) so the session handler does NOT
    // volunteer X3DH/onboarding to a stranger we dialed in PriceOpen until they pay.
    // A live admission that already announced this connection is not repeated.
    if let super::control_reply::Announce::Connected { privileged } = announce {
        if let Err(e) = ctx
            .control_tx
            .send(ControlEvent::PeerConnected {
                peer_id: peer_node_id,
                privileged,
                connected_at,
            })
            .await
        {
            warn!(peer = %peer_node_id, error = %e, "failed to send PeerConnected control event");
        }
    }

    info!(peer = %peer_node_id, "peer connected and authenticated");
    Ok(())
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;

    #[tokio::test]
    async fn handshake_decode_errors_use_fixed_categories() {
        let mut sender = NoiseSession::initiator(&[11; 32]).unwrap();
        let mut receiver = NoiseSession::responder(&[22; 32]).unwrap();
        receiver.read_handshake(&sender.write_handshake(&[]).unwrap()).unwrap();
        sender.read_handshake(&receiver.write_handshake(&[]).unwrap()).unwrap();
        receiver.read_handshake(&sender.write_handshake(&[]).unwrap()).unwrap();
        assert!(sender.try_finish_handshake().unwrap());
        assert!(receiver.try_finish_handshake().unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, accepted) = tokio::join!(
            tokio::net::TcpStream::connect(listener.local_addr().unwrap()), listener.accept()
        );
        let (_reader, mut writer) = client.unwrap().into_split();
        let (mut reader, _writer) = accepted.unwrap().0.into_split();
        let encrypted = sender.encrypt(br#"{"Ping":{"nonce":"PEER_SECRET\n\u001b"}}"#).unwrap();
        write_noise_message(&mut writer, &encrypted).await.unwrap();
        let error = recv_encrypted_frame(&mut reader, &mut receiver).await.unwrap_err();
        assert!(matches!(error, TransportError::WireProtocol(ref text) if text == "serialization error"));
    }
}
