//! E2EE Session Manager — manages X3DH key agreement and Double Ratchet sessions per peer.
//!
//! The SessionManager is the bridge between the identity layer and the message layer.
//! It handles the full lifecycle of encrypted sessions:
//!
//! 1. **Prekey generation** — creates our prekey bundle for distribution to peers
//! 2. **Session initiation** — performs X3DH with a peer's prekey bundle (sender side)
//! 3. **Session acceptance** — responds to an X3DH initiation (receiver side)
//! 4. **Encrypt/Decrypt** — uses Double Ratchet for per-message keys
//!
//! # Thread Safety
//!
//! The SessionManager uses `RwLock` for concurrent access. Multiple readers can
//! query session status simultaneously, while encrypt/decrypt operations take
//! write locks on individual sessions.
//!
//! # Scale Implications
//!
//! Each peer session stores ~500 bytes of ratchet state plus skipped message keys.
//! At 10K peers, this is ~5MB. At 1M peers, ~500MB — acceptable for a node that
//! actually has 1M active conversations, but in practice most nodes will have
//! far fewer active sessions.

use std::collections::HashMap;
use std::sync::Arc;

use crate::record_cipher::{RecordCipher, LegacyReadPolicy, SESSION_KEY_CONTEXT};
use async_trait::async_trait;
use ed25519_dalek::Signer;
use rand::Rng;
use thiserror::Error;
use tokio::sync::RwLock;
use tracing::{debug, warn};
use x25519_dalek::PublicKey as X25519Public;

use konsensus_core::identity::NodeIdentity;
use konsensus_core::types::NodeId;

use crate::double_ratchet::{DoubleRatchet, MessageHeader, RatchetError, RatchetMessage, RatchetState};
use crate::x3dh::{self, OneTimePreKey, PrekeyBundle, SignedPreKey, X3dhError};

/// Errors from session management.
#[derive(Debug, Error)]
pub enum SessionError {
    /// No active session exists with this peer.
    #[error("no session with peer {0}")]
    NoSession(NodeId),

    /// Session already exists with this peer.
    #[error("session already exists with peer {0}")]
    SessionExists(NodeId),

    /// An accepted replacement needs the initiator's ratchet frame before sending.
    #[error("session recovery handover is pending; retry after confirmation")]
    HandoverPending,

    /// X3DH key agreement failed.
    #[error("key agreement failed: {0}")]
    KeyAgreement(#[from] X3dhError),

    /// Double Ratchet error.
    #[error("ratchet error: {0}")]
    Ratchet(#[from] RatchetError),

    /// Invalid peer data.
    #[error("invalid peer data: {0}")]
    InvalidPeerData(String),

    /// The advanced send chain could not be saved, so its ciphertext was withheld
    /// and the chain put back. Nothing left this node for that plaintext.
    #[error("session state could not be saved; the ciphertext was withheld")]
    NotPersisted,
}

/// Data sent from initiator to responder to establish an E2EE session.
///
/// After performing X3DH, the initiator sends this to the responder so
/// they can derive the same shared secret.
#[derive(Debug, Clone)]
pub struct SessionInitData {
    /// Initiator's X25519 identity public key.
    pub identity_key: [u8; 32],
    /// Initiator's ephemeral X25519 public key (generated during X3DH).
    pub ephemeral_key: [u8; 32],
    /// ID of the one-time pre-key that was consumed (if any).
    pub one_time_prekey_id: Option<u32>,
    /// Initiator's initial Double Ratchet public key.
    pub ratchet_key: [u8; 32],
}

/// Serializable prekey bundle for wire protocol exchange.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SerializablePrekeyBundle {
    /// X25519 identity public key (32 bytes, hex).
    pub identity_key: String,
    /// Signed pre-key (32 bytes, hex).
    pub signed_prekey: String,
    /// Ed25519 signature over signed_prekey (64 bytes, hex).
    pub signed_prekey_sig: String,
    /// Ed25519 verifying key / NodeId (32 bytes, hex).
    pub node_id: String,
    /// Optional one-time pre-key (32 bytes, hex).
    pub one_time_prekey: Option<String>,
    /// ID of the one-time pre-key.
    pub one_time_prekey_id: Option<u32>,
}

/// Serializable session init data for wire protocol.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SerializableSessionInit {
    /// Initiator's X25519 identity key (hex).
    pub identity_key: String,
    /// Initiator's ephemeral key (hex).
    pub ephemeral_key: String,
    /// Consumed one-time pre-key ID.
    pub one_time_prekey_id: Option<u32>,
    /// Initiator's ratchet public key (hex).
    pub ratchet_key: String,
}

/// Minimal async trait for persisting E2EE session state.
///
/// This trait is implemented by the node layer to bridge `SessionManager`
/// (in `konsensus-crypto`) with `Storage` (in `konsensus-storage`), avoiding
/// a circular dependency between crates.
#[async_trait]
pub trait SessionStore: Send + Sync {
    /// Persist serialized session state for a peer.
    async fn save_session(
        &self,
        peer_id: &NodeId,
        state_json: &[u8],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;

    /// Load serialized session state for a peer.
    async fn load_session(
        &self,
        peer_id: &NodeId,
    ) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>>;

    /// Delete stored session state for a peer.
    async fn delete_session(
        &self,
        peer_id: &NodeId,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;

    /// List all peer IDs with stored sessions.
    async fn list_sessions(
        &self,
    ) -> Result<Vec<NodeId>, Box<dyn std::error::Error + Send + Sync>>;
}

/// What to do with a session that already exists when a new one is derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionReplacement {
    /// Fail with [`SessionError::SessionExists`]; the existing session stays.
    Keep,
    /// Hold the new session aside; the existing one stays in use until the peer
    /// answers for the new one: a SessionAck to the initiator, which names no session
    /// ([`SessionManager::confirm_session`]) or a message that decrypts under it.
    AfterConfirmation,
}

/// An active E2EE session with a peer.
struct PeerSession {
    /// The Double Ratchet for this session.
    ratchet: DoubleRatchet,
    /// When this node derived the session, ms since the epoch. Held in memory
    /// only: `None` for a session restored from storage.
    established_at_ms: Option<u64>,
    /// Local installation or proven session progress. Never persisted.
    progressed_at: std::time::Instant,
    /// A newer session the peer has not yet proven it holds. Replaces `ratchet`
    /// only on that proof; held in memory only, and overwritten by the next one.
    unconfirmed: Option<DoubleRatchet>,
    /// `unconfirmed` is one we initiated, so a SessionAck can confirm it. One we
    /// accepted is proven only by a message that decrypts under it.
    unconfirmed_initiated: bool,
    /// When `unconfirmed` was set.
    unconfirmed_since: Option<std::time::Instant>,
    /// We initiated this session and the peer has not yet confirmed it.
    awaiting_confirmation: bool,
    /// The peer sent something this session could not read, so the two sides may
    /// disagree. Cleared when a new session is installed or a message decrypts.
    needs_renegotiation: bool,
    /// The session this one replaced. It only ever reads, see [`RETIRED_SESSION_READS_FOR`].
    retired: Option<RetiredSession>,
    /// The peer may still be on the session before this one, so it should get a
    /// `RatchetInit` under this one: it moves over on the first message that decrypts.
    ratchet_init_owed: bool,
}

/// A replaced session, kept in memory only. Never encrypted with and never saved, so
/// it cannot put a send chain position back in use.
struct RetiredSession {
    ratchet: DoubleRatchet,
    since: std::time::Instant,
}

/// How long a replaced session can still read. The acceptor moves to a new session
/// only when a message under it arrives, so until then what it sends is under the
/// previous one, and a paid envelope is resent as it was encrypted, on a backoff that
/// grows to an hour. Replacing a session must not make those unreadable.
const RETIRED_SESSION_READS_FOR: std::time::Duration = std::time::Duration::from_secs(60 * 60);

impl PeerSession {
    fn new(ratchet: DoubleRatchet, established_at_ms: Option<u64>, awaiting_confirmation: bool) -> Self {
        Self {
            ratchet,
            established_at_ms,
            progressed_at: std::time::Instant::now(),
            unconfirmed: None,
            unconfirmed_initiated: false,
            unconfirmed_since: None,
            awaiting_confirmation,
            needs_renegotiation: false,
            retired: None,
            ratchet_init_owed: false,
        }
    }

    /// A new session the peer has proven takes over; the one in use only reads now.
    fn switch_to(&mut self, ratchet: DoubleRatchet) {
        let previous = std::mem::replace(self, Self::new(ratchet, now_ms(), false));
        self.retired = Some(RetiredSession { ratchet: previous.ratchet, since: std::time::Instant::now() });
    }

    fn retired_can_read(&self) -> bool {
        self.retired.as_ref().is_some_and(|retired| retired.since.elapsed() <= RETIRED_SESSION_READS_FOR)
    }
}

fn now_ms() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|since| since.as_millis() as u64)
}

/// Domain-separation context for deriving the session-encryption key from the
/// node's AES master key. This ensures the session-at-rest key is independent
/// of the key used for `EncryptedStorage` envelope encryption.
const SESSION_ENCRYPTION_CTX: &str = SESSION_KEY_CONTEXT;

/// Manages E2EE sessions with all peers.
///
/// Handles prekey bundle generation, X3DH key agreement, and Double Ratchet
/// session lifecycle. Thread-safe via `RwLock`.
///
/// When a `SessionStore` is provided, sessions are automatically persisted
/// to storage after every encrypt/decrypt operation, enabling session
/// resumption across node restarts. Persisted session state is encrypted
/// with AES-256-GCM using a key derived from the node identity (Principle 4).
pub struct SessionManager {
    /// Our node identity.
    identity: Arc<NodeIdentity>,
    /// Our current signed pre-key (rotated periodically).
    signed_prekey: RwLock<SignedPreKey>,
    /// Our one-time pre-keys (consumed on use), in offer order: keys never
    /// offered first, then offered keys from the longest ago to the latest.
    one_time_prekeys: RwLock<Vec<OneTimePreKey>>,
    /// Next OPK ID counter.
    next_opk_id: RwLock<u32>,
    /// Active sessions keyed by peer NodeId. Shared with the detached tasks that save
    /// them; see [`Self::encrypt`].
    sessions: Arc<RwLock<HashMap<NodeId, PeerSession>>>,
    /// Optional persistent session store.
    store: Option<Arc<dyn SessionStore>>,
    /// AES-256-GCM cipher for encrypting session state at rest.
    /// Derived from the node's AES key with domain separation.
    session_cipher: Arc<RecordCipher>,
}

impl SessionManager {
    /// Derive the AES-256-GCM cipher for session-at-rest encryption from
    /// the node's AES master key using domain separation.
    fn derive_session_cipher(identity: &NodeIdentity) -> Arc<RecordCipher> {
        Arc::new(RecordCipher::derived(identity.aes_key(), SESSION_ENCRYPTION_CTX, LegacyReadPolicy::default()))
    }

    pub fn record_policy(&self) -> LegacyReadPolicy { self.session_cipher.policy() }

    pub fn with_record_policy(mut self, policy: LegacyReadPolicy) -> Self {
        self.session_cipher = Arc::new(RecordCipher::derived(self.identity.aes_key(), SESSION_ENCRYPTION_CTX, policy.for_crypto()));
        self
    }

    /// Create a v2-only session manager for the given identity.
    /// Use with_record_policy with a local data directory for a v1 upgrade.
    ///
    /// Generates an initial signed pre-key and a batch of one-time pre-keys.
    pub fn new(identity: Arc<NodeIdentity>) -> Self {
        Self::with_optional_store(identity, None)
    }

    /// One-time pre-keys live in memory, so each boot makes new ones. Their ids start
    /// at a random point per boot, so an init naming an id not held this boot is refused
    /// instead of deriving a secret the initiator does not share. This reduces collisions:
    /// an id can still repeat across boots, and an init naming no id is unaffected. It
    /// does not show that a bundle is fresh.
    fn with_optional_store(identity: Arc<NodeIdentity>, store: Option<Arc<dyn SessionStore>>) -> Self {
        let spk = SignedPreKey::generate();
        let session_cipher = Self::derive_session_cipher(&identity);

        // Half the id space stays above the base, far more than a boot can use.
        let base = rand::rng().next_u32() / 2;
        let otpks = (base..base + 10).map(OneTimePreKey::generate).collect();

        Self {
            identity,
            signed_prekey: RwLock::new(spk),
            one_time_prekeys: RwLock::new(otpks),
            next_opk_id: RwLock::new(base + 10),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            store,
            session_cipher,
        }
    }

    /// Create a session manager with persistent storage.
    ///
    /// Sessions are persisted after every ratchet operation (encrypt/decrypt)
    /// and loaded from storage on startup via `restore_sessions()`.
    /// Session state is encrypted at rest using AES-256-GCM with a key
    /// derived from the node identity (Principle 4: no plaintext at any layer).
    pub fn with_store(identity: Arc<NodeIdentity>, store: Arc<dyn SessionStore>) -> Self {
        Self::with_optional_store(identity, Some(store))
    }

    /// Restore sessions from persistent storage.
    ///
    /// Called at node startup to resume E2EE sessions from the previous run.
    /// Errors from individual session loads are logged and skipped (best-effort).
    pub async fn restore_sessions(&self) -> usize {
        let store = match &self.store {
            Some(s) => s,
            None => return 0,
        };

        let peer_ids = match store.list_sessions().await {
            Ok(ids) => ids,
            Err(e) => {
                warn!(error = %e, "failed to list stored sessions");
                return 0;
            }
        };

        // Plaintext session imports retain the existing build and runtime gates.
        let allow_legacy_plaintext_migration = legacy_plaintext_migration_enabled()
            && self.session_cipher.allows_v1();

        let mut restored = 0;
        for peer_id in &peer_ids {
            match store.load_session(peer_id).await {
                Ok(Some(blob)) => {
                    // Read persisted session state using its peer location.
                    // `decrypt_or_migrate_blob` returns the JSON bytes on success, or
                    // `None` to skip the session. In a default (production) build it ONLY
                    // ever returns `Some` for a blob that authenticated under AES-256-GCM;
                    // the plaintext-accepting branches are compiled out.
                    let json_bytes = match self.decrypt_or_migrate_blob(
                        peer_id,
                        &blob,
                        allow_legacy_plaintext_migration,
                    ) {
                        Some(bytes) => bytes,
                        None => continue,
                    };

                    match serde_json::from_slice::<RatchetState>(&json_bytes) {
                        Ok(state) => {
                            let ratchet = DoubleRatchet::from_state(&state);
                            self.sessions
                                .write()
                                .await
                                .insert(*peer_id, PeerSession::new(ratchet, None, false));
                            restored += 1;
                            debug!(peer = %peer_id, "restored E2EE session from storage");

                            // Re-persist with encryption only when we just imported a
                            // legacy-plaintext blob under the migration flag. The feature
                            // gate keeps this branch out of default builds entirely.
                            #[cfg(feature = "legacy-session-migration")]
                            if allow_legacy_plaintext_migration
                                && self.decrypt_session_blob(peer_id, &blob).is_err()
                            {
                                debug!(peer = %peer_id, "re-encrypting legacy plaintext session");
                                self.persist_session(peer_id).await;
                            }
                        }
                        Err(e) => {
                            warn!(peer = %peer_id, error = %e, "failed to deserialize stored session, will re-establish");
                        }
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    warn!(peer = %peer_id, error = %e, "failed to load stored session");
                }
            }
        }

        debug!(count = restored, total = peer_ids.len(), "session restore complete");
        restored
    }

    /// Resolve stored session data, retaining the optional plaintext import gates.
    fn decrypt_or_migrate_blob(
        &self,
        peer_id: &NodeId,
        blob: &[u8],
        allow_legacy: bool,
    ) -> Option<Vec<u8>> {
        if RecordCipher::is_v2(blob) || !self.session_cipher.allows_v1() {
            return self.decrypt_session_blob(peer_id, blob).ok();
        }
        // Authenticated path: a valid AES-GCM blob is `nonce(12) || ciphertext`.
        if blob.len() > 12 {
            match self.decrypt_session_blob(peer_id, blob) {
                Ok(decrypted) => return Some(decrypted),
                Err(e) => {
                    // Decryption failed. In a default build the only safe action
                    // is to skip. The plaintext fallback below is compiled in
                    // ONLY for the migration build, and even then requires the
                    // per-boot env var.
                    if !allow_legacy {
                        warn!(
                            peer = %peer_id,
                            error = %e,
                            "decryption failed; legacy-migration disabled — skipping session, \
                             will re-establish via X3DH on next contact"
                        );
                        return None;
                    }
                    #[cfg(feature = "legacy-session-migration")]
                    {
                        warn!(
                            peer = %peer_id,
                            error = %e,
                            "decryption failed; legacy-migration build + env flag active, \
                             attempting plaintext fallback ONCE"
                        );
                        return Some(blob.to_vec());
                    }
                    // Defensive: unreachable in a default build because
                    // `allow_legacy` is compile-time false there. Kept so the
                    // function still type-checks without the feature.
                    #[cfg(not(feature = "legacy-session-migration"))]
                    {
                        let _ = e;
                        return None;
                    }
                }
            }
        }

        // Blob below the AES-GCM minimum (12-byte nonce + >=1-byte ciphertext).
        // This can only be a legacy plaintext blob from before ADR-019.
        if !allow_legacy {
            warn!(
                peer = %peer_id,
                len = blob.len(),
                "blob below AES-GCM minimum; legacy-migration disabled — skipping"
            );
            return None;
        }
        #[cfg(feature = "legacy-session-migration")]
        {
            warn!(
                peer = %peer_id,
                len = blob.len(),
                "blob below AES-GCM minimum; legacy-migration build + env flag active, \
                 treating as plaintext ONCE"
            );
            Some(blob.to_vec())
        }
        #[cfg(not(feature = "legacy-session-migration"))]
        {
            None
        }
    }

    fn decrypt_session_blob(&self, peer: &NodeId, data: &[u8]) -> Result<Vec<u8>, String> {
        self.session_cipher.decrypt("sessions", "state_blob", &peer.to_hex(), data)
    }

    /// Persist the current session state for a peer.
    ///
    /// Session state is serialized to JSON and then encrypted with AES-256-GCM
    /// before being written to the store (Principle 4: no plaintext at rest).
    /// Errors are logged but don't fail the operation (session state is still
    /// in memory). Sending does not use this: see [`Self::encrypt`].
    ///
    /// Runs like a send: detached, with the session lock held until the store answers.
    async fn persist_session(&self, peer_id: &NodeId) {
        let Some(store) = self.store.clone() else { return };
        let (sessions, cipher, peer) = (Arc::clone(&self.sessions), self.session_cipher.clone(), *peer_id);
        let saved = tokio::spawn(async move {
            let sessions = sessions.write().await;
            let Some(session) = sessions.get(&peer) else { return };
            match session_blob(&cipher, &peer, session) {
                Ok(encrypted_blob) => {
                    if let Err(e) = store.save_session(&peer, &encrypted_blob).await {
                        warn!(peer = %peer, error = %e, "failed to persist session state");
                    }
                }
                Err(e) => {
                    warn!(peer = %peer, error = %e, "failed to prepare session state for storage");
                }
            }
        })
        .await;
        if let Err(e) = saved {
            warn!(peer = %peer_id, error = %e, "session save task ended early");
        }
    }

    /// Get our prekey bundle for distribution to peers.
    ///
    /// This is what we send to peers so they can initiate X3DH with us.
    ///
    /// Each bundle offers the key at the front of the pool and moves it to
    /// the back. The pool stays in offer order (never-offered keys first, and
    /// replenished keys join at the front), so a key still waiting for its
    /// SessionInit is offered again only when every held key is outstanding.
    /// Concurrent first contacts therefore name different keys up to the
    /// pool's size, whatever consumes or replenishes happen in between. An
    /// offered key stays usable until a SessionInit consumes it; a consumed
    /// key is gone from the pool and is never offered again.
    pub async fn prekey_bundle(&self) -> SerializablePrekeyBundle {
        let spk = self.signed_prekey.read().await;

        // Sign the signed pre-key with Ed25519 before taking the pool lock,
        // so an accept waiting for the pool never waits on a signature.
        let sig = self
            .identity
            .ed25519_signing_key()
            .sign(spk.public.as_bytes());

        let mut otpks = self.one_time_prekeys.write().await;
        let (otpk, otpk_id) = if let Some(otpk) = otpks.first() {
            (Some(hex::encode(otpk.public.as_bytes())), Some(otpk.id))
        } else {
            (None, None)
        };
        if !otpks.is_empty() {
            otpks.rotate_left(1);
        }
        drop(otpks);

        SerializablePrekeyBundle {
            identity_key: hex::encode(self.identity.x25519_public().as_bytes()),
            signed_prekey: hex::encode(spk.public.as_bytes()),
            signed_prekey_sig: hex::encode(sig.to_bytes()),
            node_id: self.identity.node_id().to_hex(),
            one_time_prekey: otpk,
            one_time_prekey_id: otpk_id,
        }
    }

    /// Initiate an E2EE session with a peer using their prekey bundle.
    ///
    /// Performs X3DH key agreement and initializes a Double Ratchet session
    /// as the sender. Returns the session init data that must be sent to
    /// the peer so they can derive the same shared secret.
    ///
    /// Fails with [`SessionError::SessionExists`] while a session with the
    /// peer exists; [`Self::reinitiate_session`] replaces one.
    pub async fn initiate_session(
        &self,
        peer_id: &NodeId,
        peer_bundle: &SerializablePrekeyBundle,
    ) -> Result<SerializableSessionInit, SessionError> {
        // Check for existing session
        if self.sessions.read().await.contains_key(peer_id) {
            return Err(SessionError::SessionExists(*peer_id));
        }
        self.initiate_with(peer_id, peer_bundle, SessionReplacement::Keep)
            .await
    }

    /// Initiate an E2EE session with a peer that may already have one.
    ///
    /// The existing session stays in place and usable until the peer confirms
    /// it holds the new one ([`Self::confirm_session`]): a bundle, even a valid
    /// one, does not prove the peer will accept the init, since it can be stale.
    /// With no existing session the new one is installed at once. A malformed or
    /// forged offer changes nothing either way.
    pub async fn reinitiate_session(
        &self,
        peer_id: &NodeId,
        peer_bundle: &SerializablePrekeyBundle,
    ) -> Result<SerializableSessionInit, SessionError> {
        self.initiate_with(peer_id, peer_bundle, SessionReplacement::AfterConfirmation)
            .await
    }

    async fn initiate_with(
        &self,
        peer_id: &NodeId,
        peer_bundle: &SerializablePrekeyBundle,
        replacement: SessionReplacement,
    ) -> Result<SerializableSessionInit, SessionError> {
        // Validate the peer's bundle and derive the whole session before the
        // session map is touched: nothing below can fail once it is.
        let bundle = deserialize_prekey_bundle(peer_bundle)?;

        // Perform X3DH as initiator (Alice); this verifies the signed pre-key.
        let alice_secret = self.identity.x25519_secret();
        let alice_public = self.identity.x25519_public();

        let initiation = x3dh::initiate(alice_secret, alice_public, &bundle)?;

        // Initialize Double Ratchet as sender
        let ratchet = DoubleRatchet::init_sender(
            initiation.shared_secret.as_bytes(),
            &bundle.signed_prekey,
            initiation.shared_secret.associated_data.clone(),
        )?;

        let ratchet_key = *ratchet.public_key().as_bytes();

        // Store the session, or hold it aside until the peer confirms it.
        self.install_session(peer_id, ratchet, replacement, true).await?;

        // Persist to storage
        self.persist_session(peer_id).await;

        Ok(SerializableSessionInit {
            identity_key: hex::encode(initiation.identity_key.as_bytes()),
            ephemeral_key: hex::encode(initiation.ephemeral_key.as_bytes()),
            one_time_prekey_id: initiation.one_time_prekey_id,
            ratchet_key: hex::encode(ratchet_key),
        })
    }

    /// Accept an E2EE session initiated by a peer.
    ///
    /// Performs X3DH key agreement as the responder and initializes a
    /// Double Ratchet session as the receiver.
    ///
    /// Fails with [`SessionError::SessionExists`] while a session with the
    /// peer exists; [`Self::reaccept_session`] replaces one. An init that
    /// names a one-time pre-key this node does not hold is invalid: it could
    /// only derive a secret the initiator does not share.
    pub async fn accept_session(
        &self,
        peer_id: &NodeId,
        init_data: &SerializableSessionInit,
    ) -> Result<(), SessionError> {
        // Check for existing session
        if self.sessions.read().await.contains_key(peer_id) {
            return Err(SessionError::SessionExists(*peer_id));
        }
        self.accept_with(peer_id, init_data, SessionReplacement::Keep)
            .await
    }

    /// Accept an E2EE session initiated by a peer, replacing any session that
    /// already exists with it.
    ///
    /// The existing session is replaced only after the init has been fully
    /// validated (key formats, a one-time pre-key id this node holds) and
    /// X3DH has succeeded, in one write of the session map. Until then, and
    /// after any failure, the existing session stays in place and usable, and
    /// no one-time pre-key is consumed.
    pub async fn reaccept_session(
        &self,
        peer_id: &NodeId,
        init_data: &SerializableSessionInit,
    ) -> Result<(), SessionError> {
        self.accept_with(peer_id, init_data, SessionReplacement::AfterConfirmation)
            .await
    }

    async fn accept_with(
        &self,
        peer_id: &NodeId,
        init_data: &SerializableSessionInit,
        replacement: SessionReplacement,
    ) -> Result<(), SessionError> {
        // Parse init data. The ratchet key is read from message headers, but
        // an init whose key is malformed is not one a conforming peer sends.
        let alice_identity_key = parse_x25519_key(&init_data.identity_key)?;
        let alice_ephemeral_key = parse_x25519_key(&init_data.ephemeral_key)?;
        parse_x25519_key(&init_data.ratchet_key)?;

        // Look up our signed pre-key
        let spk = self.signed_prekey.read().await.clone();

        // Look up the one-time pre-key if one is named. The pool stays locked
        // across the key agreement so the key is consumed only once the
        // agreement has succeeded; a failed init consumes nothing.
        let mut otpks = self.one_time_prekeys.write().await;
        let otpk_idx = match init_data.one_time_prekey_id {
            Some(opk_id) => Some(otpks.iter().position(|k| k.id == opk_id).ok_or_else(|| {
                SessionError::InvalidPeerData(format!("unknown one-time prekey id {opk_id}"))
            })?),
            None => None,
        };

        // Perform X3DH as responder (Bob)
        let bob_identity_secret = self.identity.x25519_secret();
        let bob_identity_public = self.identity.x25519_public();

        let shared_secret = x3dh::respond(
            bob_identity_secret,
            bob_identity_public,
            &spk,
            otpk_idx.map(|i| &otpks[i]),
            &alice_identity_key,
            &alice_ephemeral_key,
        )?;

        // Initialize Double Ratchet as receiver
        let ratchet = DoubleRatchet::init_receiver(
            shared_secret.as_bytes(),
            spk.secret(),
            &spk.public,
            shared_secret.associated_data.clone(),
        );

        // Store (or atomically replace) the session, then consume the key.
        self.install_session(peer_id, ratchet, replacement, false).await?;
        if let Some(i) = otpk_idx {
            otpks.remove(i);
        }
        drop(otpks);

        // Persist to storage
        self.persist_session(peer_id).await;

        // Replenish one-time pre-keys if running low
        self.replenish_prekeys().await;

        Ok(())
    }

    /// Install a fully derived session under one write of the session map.
    /// With [`SessionReplacement::Keep`] an existing session is left as it is
    /// and the new one is dropped. With [`SessionReplacement::AfterConfirmation`]
    /// an existing session stays in use and the new one is held aside.
    async fn install_session(
        &self,
        peer_id: &NodeId,
        ratchet: DoubleRatchet,
        replacement: SessionReplacement,
        initiator: bool,
    ) -> Result<(), SessionError> {
        let mut sessions = self.sessions.write().await;
        match (replacement, sessions.get_mut(peer_id)) {
            (SessionReplacement::Keep, Some(_)) => return Err(SessionError::SessionExists(*peer_id)),
            (SessionReplacement::AfterConfirmation, Some(existing)) => {
                existing.unconfirmed = Some(ratchet);
                existing.unconfirmed_initiated = initiator;
                existing.unconfirmed_since = Some(std::time::Instant::now());
                return Ok(());
            }
            _ => {}
        }
        sessions.insert(*peer_id, PeerSession::new(ratchet, now_ms(), initiator));
        Ok(())
    }

    /// The peer acknowledged the session we initiated. A session held aside replaces
    /// the current one now. `true` if one was awaited; an unexpected acknowledgement
    /// changes nothing.
    pub async fn confirm_session(&self, peer_id: &NodeId) -> bool {
        {
            let mut sessions = self.sessions.write().await;
            let Some(session) = sessions.get_mut(peer_id) else { return false };
            match session.unconfirmed.take() {
                Some(ratchet) if session.unconfirmed_initiated => session.switch_to(ratchet),
                held => {
                    session.unconfirmed = held;
                    if !session.awaiting_confirmation {
                        return false;
                    }
                    session.awaiting_confirmation = false;
                }
            }
            session.progressed_at = std::time::Instant::now();
        }
        self.persist_session(peer_id).await;
        true
    }

    /// Record that the peer sent something the session could not read. The
    /// session stays; the caller's recovery negotiates a replacement.
    pub async fn mark_needs_renegotiation(&self, peer_id: &NodeId) {
        if let Some(session) = self.sessions.write().await.get_mut(peer_id) {
            session.needs_renegotiation = true;
        }
    }

    /// Whether the session with `peer_id` was installed, confirmed, or read a
    /// message from the peer at or after `since`: something after that point
    /// shows the peer holds it. A session loaded from storage counts from the
    /// load. `false` with no session.
    pub async fn progressed_since(&self, peer_id: &NodeId, since: std::time::Instant) -> bool {
        self.sessions.read().await.get(peer_id).is_some_and(|session| session.progressed_at >= since)
    }

    /// Mark recovery requested before `boundary` without invalidating a session
    /// installed, confirmed or proven readable since then. The comparison and
    /// mark share one write lock, so a queued rejection cannot race recovery. No session
    /// also needs repair. A newer session returns false and stays usable.
    pub async fn mark_needs_renegotiation_before(&self, peer_id: &NodeId, boundary: std::time::Instant) -> bool {
        let mut sessions = self.sessions.write().await;
        let Some(session) = sessions.get_mut(peer_id) else { return true; };
        if session.progressed_at > boundary { return false; }
        session.needs_renegotiation = true;
        true
    }

    /// Whether we started a replacement of the session with a peer and are waiting for
    /// its answer. Until then the peer may already be on the replacement, so a message
    /// under the session in use would tell it nothing.
    pub async fn replacement_in_flight(&self, peer_id: &NodeId) -> bool {
        self.sessions.read().await.get(peer_id).is_some_and(|session| session.unconfirmed.is_some() && session.unconfirmed_initiated)
    }

    /// Whether a newer session with a peer is held aside, either side's, until the
    /// peer proves it holds it. Until then the two sides can each send, and what the
    /// acceptor would otherwise send is under the session before; application
    /// encryption is deferred until the replacement is proven.
    pub async fn replacement_pending(&self, peer_id: &NodeId) -> bool {
        self.sessions.read().await.get(peer_id).is_some_and(|session| session.unconfirmed.is_some())
    }

    /// Whether we accepted a newer session from a peer at least `age` ago and no
    /// message under it has arrived since.
    pub async fn accepted_replacement_older_than(&self, peer_id: &NodeId, age: std::time::Duration) -> bool {
        self.sessions.read().await.get(peer_id).is_some_and(|session| {
            session.unconfirmed.is_some()
                && !session.unconfirmed_initiated
                && session.unconfirmed_since.is_some_and(|since| since.elapsed() >= age)
        })
    }

    /// Record that the peer still needs a `RatchetInit`.
    pub async fn owe_ratchet_init(&self, peer_id: &NodeId) {
        if let Some(session) = self.sessions.write().await.get_mut(peer_id) {
            session.ratchet_init_owed = true;
        }
    }

    /// Whether the peer needs a `RatchetInit`; asking clears it.
    pub async fn take_ratchet_init_owed(&self, peer_id: &NodeId) -> bool {
        self.sessions.write().await.get_mut(peer_id).is_some_and(|session| std::mem::take(&mut session.ratchet_init_owed))
    }

    /// Drop replaced sessions that have read for as long as they may.
    pub async fn expire_retired_sessions(&self) {
        for session in self.sessions.write().await.values_mut() {
            if !session.retired_can_read() {
                session.retired = None;
            }
        }
    }

    /// Whether we initiated the session with a peer and it has not confirmed it.
    pub async fn awaiting_confirmation(&self, peer_id: &NodeId) -> bool {
        self.sessions.read().await.get(peer_id).is_some_and(|session| session.awaiting_confirmation)
    }

    /// Whether the session with a peer is waiting to be renegotiated.
    pub async fn needs_renegotiation(&self, peer_id: &NodeId) -> bool {
        self.sessions.read().await.get(peer_id).is_some_and(|session| session.needs_renegotiation)
    }

    /// Encrypt a plaintext message for a peer.
    ///
    /// Uses the Double Ratchet to derive a per-message key and encrypt.
    /// Returns the ratchet message (header + ciphertext) which should be
    /// placed in the UKM envelope's `ciphertext` field. An accepted replacement
    /// withholds application ciphertext until the initiator proves its new session,
    /// so callers cannot start payment for a send under the previous session.
    ///
    /// The advanced send chain is saved before the ciphertext is returned, so a
    /// restart can never derive the key of a message that already left. If the save
    /// fails this returns [`SessionError::NotPersisted`], withholds the ciphertext
    /// and puts the chain back.
    ///
    /// The advance, the save and any roll back run in a detached task that holds the
    /// session lock until the store answers. A store write can still complete after
    /// the future that asked for it is dropped, so if this ran in the caller's future,
    /// a dropped send would free the lock with its write outstanding, and that write
    /// could land on top of a newer chain. Only one save is ever outstanding this way,
    /// so saves reach the store in order. If the caller goes away, the chain still
    /// advances and is saved, its ciphertext is dropped, and the peer sees a gap.
    pub async fn encrypt(
        &self,
        peer_id: &NodeId,
        plaintext: &[u8],
    ) -> Result<RatchetMessage, SessionError> {
        self.encrypt_for(peer_id, plaintext, false).await
    }

    /// Recovery probes may test the active session while renegotiation is marked.
    /// Application sends use `encrypt` and wait for that mark to clear.
    pub async fn encrypt_recovery_probe(
        &self, peer_id: &NodeId,
    ) -> Result<RatchetMessage, SessionError> {
        self.encrypt_for(peer_id, b"ratchet-init", true).await
    }

    async fn encrypt_for(
        &self, peer_id: &NodeId, plaintext: &[u8], recovery_probe: bool,
    ) -> Result<RatchetMessage, SessionError> {
        let Some(store) = self.store.clone() else {
            let mut sessions = self.sessions.write().await;
            let session = sessions.get_mut(peer_id).ok_or(SessionError::NoSession(*peer_id))?;
            if (!recovery_probe && session.needs_renegotiation)
                || (session.unconfirmed.is_some() && !session.unconfirmed_initiated) {
                return Err(SessionError::HandoverPending);
            }
            return Ok(session.ratchet.encrypt(plaintext)?);
        };
        let (sessions, cipher, peer, plaintext) =
            (Arc::clone(&self.sessions), self.session_cipher.clone(), *peer_id, plaintext.to_vec());
        tokio::spawn(async move {
            let mut sessions = sessions.write().await;
            let session = sessions.get_mut(&peer).ok_or(SessionError::NoSession(peer))?;
            if (!recovery_probe && session.needs_renegotiation)
                || (session.unconfirmed.is_some() && !session.unconfirmed_initiated) {
                return Err(SessionError::HandoverPending);
            }
            let before = session.ratchet.export_state();
            let msg = session.ratchet.encrypt(&plaintext)?;
            let saved = match session_blob(&cipher, &peer, session) {
                Ok(blob) => store.save_session(&peer, &blob).await.map_err(|e| e.to_string()),
                Err(e) => Err(e),
            };
            if let Err(e) = saved {
                warn!(peer = %peer, error = %e, "send chain not saved; ciphertext withheld");
                session.ratchet = DoubleRatchet::from_state(&before);
                return Err(SessionError::NotPersisted);
            }
            Ok(msg)
        })
        .await
        .map_err(|e| {
            warn!(peer = %peer_id, error = %e, "session save task ended early");
            SessionError::NotPersisted
        })?
    }

    /// Inspect a payment-validated payload before application admission without
    /// consuming ratchet keys or persisting session changes. Once accepted, the
    /// caller must use `decrypt` to advance the real session normally.
    pub async fn preview_decrypt(
        &self,
        peer_id: &NodeId,
        message: &RatchetMessage,
    ) -> Result<Vec<u8>, SessionError> {
        let (mut preview, others) = {
            let sessions = self.sessions.read().await;
            let session = sessions.get(peer_id).ok_or(SessionError::NoSession(*peer_id))?;
            let retired = session.retired.as_ref().filter(|_| session.retired_can_read()).map(|retired| &retired.ratchet);
            let others: Vec<_> = session.unconfirmed.iter().chain(retired).map(DoubleRatchet::export_state).collect();
            (DoubleRatchet::from_state(&session.ratchet.export_state()), others)
        };
        // Both the snapshots and disposable ratchets zeroize their secrets on drop.
        match preview.decrypt(message) {
            Ok(plaintext) => Ok(plaintext),
            Err(error) => others
                .iter()
                .find_map(|state| DoubleRatchet::from_state(state).decrypt(message).ok())
                .ok_or_else(|| error.into()),
        }
    }

    /// Decrypt a ciphertext message from a peer.
    ///
    /// Uses the Double Ratchet to derive the message key and decrypt.
    /// Handles out-of-order delivery transparently.
    pub async fn decrypt(
        &self,
        peer_id: &NodeId,
        message: &RatchetMessage,
    ) -> Result<Vec<u8>, SessionError> {
        let plaintext = {
            let mut sessions = self.sessions.write().await;
            let session = sessions
                .get_mut(peer_id)
                .ok_or(SessionError::NoSession(*peer_id))?;
            match session.ratchet.decrypt(message) {
                Ok(plaintext) => {
                    // The peer and this session agree, whatever was unreadable before.
                    session.needs_renegotiation = false;
                    session.progressed_at = std::time::Instant::now();
                    plaintext
                }
                Err(error) => {
                    // A message under the newer session proves the peer holds it.
                    let promoted = session.unconfirmed.as_mut().map(|ratchet| ratchet.decrypt(message));
                    match promoted {
                        Some(Ok(plaintext)) => {
                            if let Some(ratchet) = session.unconfirmed.take() {
                                session.switch_to(ratchet);
                            }
                            plaintext
                        }
                        // The peer has not moved to this session yet. Nothing here proves
                        // the two sides agree, so a mark stays.
                        _ => {
                            let can_read = session.retired_can_read();
                            match session.retired.as_mut().filter(|_| can_read).map(|retired| retired.ratchet.decrypt(message)) {
                                Some(Ok(plaintext)) => {
                                    session.ratchet_init_owed = true;
                                    plaintext
                                }
                                _ => return Err(error.into()),
                            }
                        }
                    }
                }
            }
        };

        // Persist updated ratchet state after chain advancement
        self.persist_session(peer_id).await;
        Ok(plaintext)
    }

    /// Check if we have an active session with a peer.
    pub async fn has_session(&self, peer_id: &NodeId) -> bool {
        self.sessions.read().await.contains_key(peer_id)
    }

    /// Check if the session with a peer is ready for bidirectional messaging.
    ///
    /// Returns `true` only if the session exists AND the sending chain is
    /// initialized. An acceptor's session won't be ready until they've
    /// received the initiator's `RatchetInit` message.
    pub async fn can_send(&self, peer_id: &NodeId) -> bool {
        let sessions = self.sessions.read().await;
        sessions
            .get(peer_id)
            .map(|s| s.ratchet.can_send())
            .unwrap_or(false)
    }

    /// Whether the session we hold with a peer was derived after `timestamp_ms`.
    /// `false` when there is no session, or none whose age this node knows.
    pub async fn session_newer_than(&self, peer_id: &NodeId, timestamp_ms: u64) -> bool {
        self.sessions
            .read()
            .await
            .get(peer_id)
            .and_then(|session| session.established_at_ms)
            .is_some_and(|established| timestamp_ms < established)
    }

    /// Count active E2EE sessions.
    pub async fn session_count(&self) -> usize {
        self.sessions.read().await.len()
    }

    /// List all peers with active sessions.
    pub async fn active_sessions(&self) -> Vec<NodeId> {
        self.sessions.read().await.keys().copied().collect()
    }

    /// Remove a session with a peer (e.g., on disconnect or key rotation).
    ///
    /// Runs like a send: detached, with the session lock held until the store answers,
    /// so a delete can never land on top of a newer session.
    pub async fn remove_session(&self, peer_id: &NodeId) -> bool {
        let (sessions, store, peer) = (Arc::clone(&self.sessions), self.store.clone(), *peer_id);
        tokio::spawn(async move {
            let mut sessions = sessions.write().await;
            let removed = sessions.remove(&peer).is_some();
            if let (true, Some(store)) = (removed, store) {
                if let Err(e) = store.delete_session(&peer).await {
                    warn!(peer = %peer, error = %e, "failed to delete stored session");
                }
            }
            removed
        })
        .await
        .unwrap_or(false)
    }

    /// How many one-time pre-keys this node holds (offered or not, none
    /// consumed). Offers rotate, so a bundle does not show which key is next.
    pub async fn one_time_prekey_count(&self) -> usize {
        self.one_time_prekeys.read().await.len()
    }

    /// Whether the one-time pre-key `id` is still held, that is, not consumed.
    pub async fn holds_one_time_prekey(&self, id: u32) -> bool {
        self.one_time_prekeys.read().await.iter().any(|k| k.id == id)
    }

    /// Replenish one-time pre-keys when running low.
    async fn replenish_prekeys(&self) {
        let mut otpks = self.one_time_prekeys.write().await;
        if otpks.len() < 5 {
            let mut next_id = self.next_opk_id.write().await;
            let batch_size = 10 - otpks.len();
            // New keys were never offered: they go to the front of the pool.
            let fresh: Vec<_> = (0..batch_size)
                .map(|_| {
                    let key = OneTimePreKey::generate(*next_id);
                    *next_id += 1;
                    key
                })
                .collect();
            otpks.splice(0..0, fresh);
        }
    }
}

/// The encrypted blob that stores a session's current state.
fn session_blob(cipher: &RecordCipher, peer: &NodeId, session: &PeerSession) -> Result<Vec<u8>, String> {
    let state = session.ratchet.export_state();
    let json_blob = serde_json::to_vec(&state).map_err(|e| format!("serialize session state: {e}"))?;
    // Encrypt the JSON before persisting (Principle 4)
    cipher.encrypt("sessions", "state_blob", &peer.to_hex(), &json_blob)
        .map_err(|e| format!("encrypt session state: {e}"))
}

/// Serialize a RatchetMessage to bytes for embedding in a UKM envelope's ciphertext field.
///
/// Format: [40 bytes header] [N bytes ciphertext]
pub fn ratchet_message_to_bytes(msg: &RatchetMessage) -> Vec<u8> {
    let header_bytes = msg.header.to_bytes();
    let mut out = Vec::with_capacity(40 + msg.ciphertext.len());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&msg.ciphertext);
    out
}

/// Deserialize a RatchetMessage from bytes (reverse of `ratchet_message_to_bytes`).
pub fn ratchet_message_from_bytes(data: &[u8]) -> Result<RatchetMessage, SessionError> {
    if data.len() < 40 {
        return Err(SessionError::InvalidPeerData(format!(
            "ratchet message too short: {} bytes, need at least 40",
            data.len()
        )));
    }

    let mut header_bytes = [0u8; 40];
    header_bytes.copy_from_slice(&data[..40]);
    let header = MessageHeader::from_bytes(&header_bytes);
    let ciphertext = data[40..].to_vec();

    Ok(RatchetMessage { header, ciphertext })
}

/// Whether two hex-encoded X25519 public keys are the same curve point. Comparing the
/// bytes is not enough: X25519 ignores the top bit, so different bytes can be one point.
/// `false` if either does not parse.
pub fn same_x25519_point(first: &str, second: &str) -> bool {
    match (parse_x25519_key(first), parse_x25519_key(second)) {
        (Ok(first), Ok(second)) => first == second,
        _ => false,
    }
}

/// Parse an X25519 public key from hex.
fn parse_x25519_key(hex_str: &str) -> Result<X25519Public, SessionError> {
    let bytes = hex::decode(hex_str)
        .map_err(|e| SessionError::InvalidPeerData(format!("invalid hex: {e}")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        SessionError::InvalidPeerData("expected 32-byte X25519 key".into())
    })?;
    Ok(X25519Public::from(arr))
}

/// Deserialize a wire-format prekey bundle into the X3DH bundle type.
fn deserialize_prekey_bundle(
    bundle: &SerializablePrekeyBundle,
) -> Result<PrekeyBundle, SessionError> {
    let identity_key = parse_x25519_key(&bundle.identity_key)?;
    let signed_prekey = parse_x25519_key(&bundle.signed_prekey)?;

    let sig_bytes = hex::decode(&bundle.signed_prekey_sig)
        .map_err(|e| SessionError::InvalidPeerData(format!("invalid sig hex: {e}")))?;
    let sig = ed25519_dalek::Signature::from_slice(&sig_bytes)
        .map_err(|e| SessionError::InvalidPeerData(format!("invalid signature: {e}")))?;

    let node_id = NodeId::from_hex(&bundle.node_id)
        .map_err(|e| SessionError::InvalidPeerData(format!("invalid node_id: {e}")))?;
    let verifying_key = node_id
        .to_verifying_key()
        .map_err(|e| SessionError::InvalidPeerData(format!("invalid verifying key: {e}")))?;

    let one_time_prekey = if let Some(ref otpk_hex) = bundle.one_time_prekey {
        Some(parse_x25519_key(otpk_hex)?)
    } else {
        None
    };

    Ok(PrekeyBundle {
        identity_key,
        signed_prekey,
        signed_prekey_sig: sig,
        identity_verifying_key: verifying_key,
        one_time_prekey,
        one_time_prekey_id: bundle.one_time_prekey_id,
    })
}

/// Whether the legacy plaintext-session migration path is active for this boot.
///
/// This is the AND of two independent gates:
///
///   1. **Build gate** — the `legacy-session-migration` cargo feature must be
///      compiled in. A default/production build returns a compile-time `false`
///      here, which lets the optimizer drop every plaintext-handling branch in
///      [`SessionManager::restore_sessions`]. The plaintext-accepting code does
///      not exist in a production binary.
///   2. **Runtime gate** — even in a migration build, the operator must set
///      `KONSENSUS_LEGACY_SESSION_MIGRATION=1` for the single migration boot.
///
/// Both must be true to ingest a non-encrypted session blob. This is
/// defense-in-depth: an attacker who can only influence the process
/// environment (set the env var) cannot re-enable the downgrade path against a
/// default build, because the code to do so was never compiled.
#[inline]
fn legacy_plaintext_migration_enabled() -> bool {
    #[cfg(feature = "legacy-session-migration")]
    {
        std::env::var("KONSENSUS_LEGACY_SESSION_MIGRATION").as_deref() == Ok("1")
    }
    #[cfg(not(feature = "legacy-session-migration"))]
    {
        false
    }
}

#[cfg(test)]
#[path = "tests/session.rs"]
mod tests;
