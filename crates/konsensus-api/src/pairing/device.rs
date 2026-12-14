//! Paired device keys and signed relation intents (relation ladder, steps 1–2).
//!
//! A paired app generates a P-256 key in the device's secure hardware (on
//! macOS the Secure Enclave, unlocked by Touch ID for each signature). The
//! owner registers its public key with the node **once**, over the owner
//! console (the short code of `konsensus device approve`), local first run, or
//! delegation by an enrolled owner device in local mode. After that the app
//! opens a per-peer spend envelope by signing a [`RelationIntent`]; the node
//! verifies the signature against the registered key and enforces the exact
//! terms per recipient. There is no "biometric passed" flag anywhere: the node
//! accepts a signature over exact bytes, or nothing.
//!
//! What the node can and cannot know is stated in `docs/security/device-keys.md`:
//! it verifies possession of a registered key, not that the key lives in
//! hardware (macOS offers no attestation to an app outside the App Store). The
//! owner's one-time console approval is the root of that trust.

use rand::{Rng, TryRng};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use super::{GrantEnd, Inner, PairingError, PairingRefusal, PairingService, SpendGrant, ELEVATION_TTL_SECS};
use crate::auth::Scope;
use crate::spend_budget::{GrantBudget, GrantView, MAX_SPEND_GRANT_TTL_SECS};

/// Reason code: the node runs from a plaintext recovery phrase.
pub const SEED_NOT_ENCRYPTED: &str = "seed_not_encrypted";
/// Reason code: the encrypted phrase's password came from a flag or file, not
/// typed at start, so a same-user program could have it, and the owner has not
/// chosen `[pairing] unattended_device_approvals` or it was refused for this start.
pub const SEED_PASSWORD_NOT_TYPED: &str = "seed_password_not_typed";
/// Reason code: no owner-approval key was configured at start.
pub const OWNER_KEY_UNAVAILABLE: &str = "owner_key_unavailable";

/// What the owner is told for a reason code.
pub fn device_approvals_off_message(reason: &str) -> &'static str {
    match reason {
        SEED_NOT_ENCRYPTED => {
            "Touch ID approvals are off on this node: its recovery phrase is not encrypted. Encrypt \
             your recovery phrase to enable Touch ID approvals (`konsensus seed encrypt`, then \
             restart the node)."
        }
        SEED_PASSWORD_NOT_TYPED => {
            "Touch ID approvals are off on this node: it was started with the recovery-phrase \
             password from a flag or file. Restart it and type the password at start to enable \
             Touch ID approvals, or choose `[pairing] unattended_device_approvals` for an \
             unattended box and accept its trade (docs/operations/password-input.md)."
        }
        _ => "Touch ID approvals are off on this node: it has no owner-approval key.",
    }
}

/// Unexpired device-key registrations across all clients and both routers.
pub const MAX_PENDING_DEVICE_KEYS: usize = 8;

/// Registered device keys per paired client.
pub const MAX_DEVICE_KEYS_PER_CLIENT: usize = 4;

/// How far a relation intent's `issued_at` may be from the node's clock.
pub const INTENT_MAX_SKEW_SECS: i64 = 300;

/// Shortest and longest envelope window a relation intent may ask for.
pub const RELATION_MIN_WINDOW_SECS: i64 = 60;
/// See [`RELATION_MIN_WINDOW_SECS`]; the 24-hour grant cap.
pub const RELATION_MAX_WINDOW_SECS: i64 = MAX_SPEND_GRANT_TTL_SECS;

/// Most one envelope may hold: 100,000 sats, the app's own daily ceiling.
pub const RELATION_MAX_BUDGET_MSAT: u64 = 100_000_000;

/// Relation intents one client may apply per hour (new or renewed envelopes).
pub const RELATION_INTENTS_PER_HOUR: usize = 30;

/// Advertised on `GET /api/v1/status` once relation intents sign the pairing epoch.
pub const RELATION_INTENT_V2_CAPABILITY: &str = "relation_intent_v2";

/// `level` values. Only Contact is accepted before step 4 (first contact).
pub const LEVEL_CONTACT: u8 = 1;

/// Who is reading the device list, as the token says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListViewer<'a> {
    /// No pairing binding and the node's full authority (its own key proof).
    Owner,
    /// A paired client, by client id.
    Pairing(&'a str),
    /// No pairing binding and less than the owner's authority (`/auth/local`).
    Unbound,
}

/// Whether the caller `user` reads `state` as its owner does (see
/// [`PairingService::is_owner_view`]). A node without pairing has no owner
/// device key, so every caller does there, as before pairing existed.
pub fn owner_view(state: &crate::state::AppState, user: &crate::auth::AuthUser) -> bool {
    state
        .pairing
        .as_ref()
        .is_none_or(|p| p.is_owner_view(ListViewer::of(user)))
}

impl<'a> ListViewer<'a> {
    /// The viewer a verified token names. Only the node's own key proof is
    /// unbound with Admin; `/auth/local` is unbound with read + receive.
    pub fn of(user: &'a crate::auth::AuthUser) -> Self {
        match &user.pairing {
            Some(p) => ListViewer::Pairing(&p.client_id),
            None if user.has(Scope::Admin) => ListViewer::Owner,
            None => ListViewer::Unbound,
        }
    }
}

/// A registered device key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceKey {
    /// `blake3(public key)[..16]`, hex. Names the key in intents.
    pub key_id: String,
    /// Paired client the key belongs to.
    pub client_id: String,
    /// SEC1 uncompressed P-256 public key, hex (65 bytes).
    pub public_key: String,
    /// Device name the client gave, as the owner approved it.
    pub name: String,
    /// Unix seconds the owner approved it.
    pub registered_at: i64,
    /// Pairing epoch at approval: a revocation or rotation retires the key.
    pub epoch: u64,
    /// The pairing's client public key the owner approved this device for.
    #[serde(default)]
    pub client_pubkey: String,
    /// The owner-approval key's Ed25519 signature over
    /// [`owner_approval_message`], hex. Re-verified on every use: a record
    /// written into `data_dir` by anyone but the owner authorizes nothing.
    #[serde(default)]
    pub owner_approval: String,
    /// Informational provenance only; the owner signature remains the authority.
    #[serde(default = "console_enrollment")]
    pub enrolled_by: String,
}

fn console_enrollment() -> String {
    "console".into()
}

/// A device key awaiting the owner's one-time approval. Durable: a node
/// restart re-prints a fresh code for it instead of losing it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingDeviceKey {
    /// Operation id the owner names.
    pub op_id: String,
    /// Requesting client.
    pub client_id: String,
    /// Requesting client's name.
    pub client_name: String,
    /// Pairing epoch at request time.
    pub epoch: u64,
    /// The pairing's client public key at request time.
    #[serde(default)]
    pub client_pubkey: String,
    /// Key id of the key to register.
    pub key_id: String,
    /// The public key, hex.
    pub public_key: String,
    /// Device name.
    pub name: String,
    /// Unix seconds after which it can no longer be approved.
    pub expires_at: i64,
    /// Unix seconds at request creation; zero for legacy records.
    #[serde(default)]
    pub created_at: i64,
    /// Server-issued, single-use delegation challenge (16 random bytes, hex).
    /// Older pending console requests have no nonce and cannot be delegated.
    #[serde(default)]
    pub delegation_nonce: String,
    /// Version marker persists so a restart cannot downgrade SAS to console-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sas_version: Option<u8>,
    #[serde(skip)]
    pub(crate) sas: Option<DeviceSas>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DeviceSas {
    pub nonce: [u8; 16],
    pub digest: blake3::Hash,
    pub binding: crate::sas::NoiseBinding,
    pub confirmed: bool,
    pub created_at: std::time::Instant,
}
impl std::fmt::Debug for DeviceSas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceSas([REDACTED])")
    }
}
/// What an owner-authenticated claim-code display may show. Carries no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimWindow {
    /// A claim-bound enrollment awaits the code until `expires_at` (Unix seconds).
    Open {
        expires_at: i64,
        device_name: String,
    },
    /// The box is claimed and no claim-bound enrollment is pending.
    Claimed,
    /// Three SAS mismatches closed claim-bound enrollment until restart.
    Closed,
}

impl PendingDeviceKey {
    pub(super) fn sas_ttl_secs(&self) -> i64 {
        if self.sas_version == Some(2) {
            super::second_device::SECOND_DEVICE_SAS_TTL_SECS
        } else {
            ELEVATION_TTL_SECS
        }
    }
    /// Public nonce only, never the computed words or digest.
    pub fn sas_confirmed(&self) -> bool {
        self.sas_version.is_none() || self.sas.as_ref().is_some_and(|s| s.confirmed)
    }
    /// Public nonce used by the enrolling client.
    pub fn box_nonce(&self) -> Option<String> {
        self.sas.as_ref().map(|s| hex::encode(s.nonce))
    }
    pub(super) fn require_sas_confirmed(&self) -> Result<(), PairingError> {
        if self.sas_version.is_some()
            && !self.sas.as_ref().is_some_and(|s| {
                s.confirmed && s.created_at.elapsed().as_secs() < self.sas_ttl_secs() as u64
            })
        {
            return Err(PairingError::NotGrantable(
                "SAS confirmation required; restart requires a new ceremony".into(),
            ));
        }
        Ok(())
    }
}

/// Status of a device-key registration, as the requesting client reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceKeyStatus {
    /// Awaiting the owner.
    Pending,
    /// The owner approved it; the key is registered.
    Registered,
    /// The window closed.
    Expired,
    /// Cancelled by wrong codes; ask again.
    Lost,
    /// No such operation.
    Absent,
}

/// One accepted approval and its aggregate grant snapshot, captured under the
/// same lock and returned only after the identity, terms and nonce are durable.
#[derive(Debug, Clone, Serialize)]
pub struct RelationIntentOutcome {
    pub envelope_id: String,
    pub grant: GrantView,
}

/// The terms a device signs to open or renew one peer's envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RelationIntent {
    /// Registered key that signed it.
    pub device_key_id: String,
    /// The peer's node id, 64 hex.
    pub peer: String,
    /// Relation level (1 = Contact).
    pub level: u8,
    /// Budget for this peer in this window, msat.
    pub budget_msat: u64,
    /// Most one act may pay this peer, msat.
    pub per_act_max_msat: u64,
    /// Envelope window, seconds.
    pub window_secs: i64,
    /// Unix seconds the device signed it.
    pub issued_at: i64,
    /// 16 random bytes, hex. Single use.
    pub nonce: String,
}

/// Public label and command for a pending device registration.
pub fn device_confirmation_phrase(op: &PendingDeviceKey) -> String {
    format!("REGISTER DEVICE {} TO {}", op.key_id, op.op_id)
}

/// The key id of a public key: `blake3(pubkey)[..16]`, hex.
pub fn key_id_for(public_key: &[u8]) -> String {
    hex::encode(&blake3::hash(public_key).as_bytes()[..16])
}

/// A short, groupable fingerprint the owner compares with the app's screen.
pub fn key_fingerprint(key_id: &str) -> String {
    key_id
        .as_bytes()
        .chunks(4)
        .take(4)
        .map(|c| String::from_utf8_lossy(c).to_uppercase())
        .collect::<Vec<_>>()
        .join("-")
}

/// Exact bytes the **owner-approval key** signs to register a device key:
/// the pairing's `client_pubkey` and `epoch` (the root of the pairing chain),
/// bound to this node and to the one device key being approved.
pub fn owner_approval_message(
    node: &str,
    client_pubkey: &str,
    epoch: u64,
    device_public_key: &str,
) -> String {
    format!(
        "bitsov-owner-approval-v1\npurpose:device-key\nnode:{node}\nclient_pubkey:{client_pubkey}\n\
         epoch:{epoch}\ndevice_key:{device_public_key}"
    )
}

/// Exact UTF-8 bytes an enrolled P-256 device signs to approve a pending key.
/// All fields come from node state; there is no trailing newline.
pub fn delegation_message(node: &str, op: &PendingDeviceKey) -> String {
    if let Some(sas) = &op.sas {
        return format!("bitsov-owner-delegation-v2\nnode:{node}\nclient_pubkey:{}\nepoch:{}\ndevice_key:{}\nop_id:{}\nnonce:{}\nsas_digest:{}",
            op.client_pubkey, op.epoch, op.public_key, op.op_id, op.delegation_nonce, sas.digest.to_hex());
    }
    format!(
        "bitsov-owner-delegation-v1\nnode:{node}\nclient_pubkey:{}\nepoch:{}\ndevice_key:{}\nop_id:{}\nnonce:{}",
        op.client_pubkey, op.epoch, op.public_key, op.op_id, op.delegation_nonce
    )
}

/// Verify an owner-approval signature (Ed25519, hex).
pub fn verify_owner_approval(
    owner: &ed25519_dalek::VerifyingKey,
    message: &str,
    signature_hex: &str,
) -> Result<(), PairingError> {
    let raw = hex::decode(signature_hex).map_err(|_| PairingError::BadProof)?;
    let sig = ed25519_dalek::Signature::from_slice(&raw).map_err(|_| PairingError::BadProof)?;
    owner
        .verify_strict(message.as_bytes(), &sig)
        .map_err(|_| PairingError::BadProof)
}

/// Exact bytes the device signs to prove possession at registration.
/// SAS possession proof: the registration tuple and full digest, versioned together.
pub fn sas_registration_message(
    node: &str,
    client_id: &str,
    public_key_hex: &str,
    digest: &blake3::Hash,
) -> String {
    format!(
        "{}\nsas_digest:{}",
        registration_message(node, client_id, public_key_hex).replacen("-v1", "-v2", 1),
        digest.to_hex()
    )
}

pub fn registration_message(node: &str, client_id: &str, public_key_hex: &str) -> String {
    format!(
        "bitsov-device-register-v1\nnode:{node}\nclient:{client_id}\npublic_key:{public_key_hex}"
    )
}

/// Exact bytes a device signs for a relation intent.
///
/// `node`, `client_id` and `epoch` come from the node's own state and the
/// caller's token, never the body. The pairing epoch is that pairing's
/// version of state. V1 (`bitsov-relation-intent-v1`) left it out, so after
/// an epoch bump, re-approving the same public key could still verify an
/// unused intent inside the clock window.
///
/// V1 is not accepted. Owner-delegation v1/v2 and ticket v1/v2 keep an older
/// domain only when that domain is a different operation whose own bytes are
/// fully bound. Accepting v1 here would leave the cross-epoch replay open for
/// the whole transition. An in-flight v1 intent fails closed and the device
/// signs these v2 bytes again; the acceptance window is ±300 seconds.
///
/// Re-approving the same public key without an epoch bump does not change
/// this string. That case is outside the epoch binding.
pub fn intent_message(node: &str, client_id: &str, epoch: u64, intent: &RelationIntent) -> String {
    format!(
        "bitsov-relation-intent-v2\nnode:{node}\nclient:{client_id}\nepoch:{epoch}\ndevice:{}\n\
         peer:{}\nlevel:{}\nbudget_msat:{}\nper_act_max_msat:{}\nwindow_secs:{}\nissued_at:{}\n\
         nonce:{}",
        intent.device_key_id,
        intent.peer,
        intent.level,
        intent.budget_msat,
        intent.per_act_max_msat,
        intent.window_secs,
        intent.issued_at,
        intent.nonce
    )
}

pub(super) fn parse_public_key(public_key_hex: &str) -> Result<Vec<u8>, PairingError> {
    let raw = hex::decode(public_key_hex)
        .map_err(|_| PairingError::Malformed("device key is not hex".into()))?;
    if raw.len() != 65 || raw[0] != 0x04 {
        return Err(PairingError::Malformed(
            "device key must be an uncompressed P-256 point (65 bytes, 0x04…)".into(),
        ));
    }
    Ok(raw)
}

/// ECDSA P-256 / SHA-256, DER signature (what CryptoKit's
/// `derRepresentation` produces). `ring` rejects points off the curve.
pub(super) fn verify_p256(
    public_key: &[u8],
    message: &[u8],
    signature_hex: &str,
) -> Result<(), PairingError> {
    let sig = hex::decode(signature_hex).map_err(|_| PairingError::BadProof)?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, public_key)
        .verify(message, &sig)
        .map_err(|_| PairingError::BadProof)
}

fn clean_name(name: &str) -> Result<String, PairingError> {
    let name = name.trim();
    if name.is_empty()
        || name.chars().count() > 64
        || name
            .chars()
            .any(|c| c.is_control() || super::invisible_format(c))
    {
        return Err(PairingError::Malformed(
            "device name must be 1–64 visible characters".into(),
        ));
    }
    Ok(name.to_string())
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl PairingService {
    /// Bootstrap-only preparation. Validate possession before any identity
    /// write; the node supplies owner approval separately.
    pub(crate) fn prepare_first_run_device_key(
        &self,
        client_id: &str,
        fingerprint: &str,
        public_key: &str,
        name: &str,
        proof: &str,
        sas_digest: Option<&blake3::Hash>,
    ) -> Result<DeviceKey, PairingError> {
        let public_key = public_key.to_ascii_lowercase();
        let raw = parse_public_key(&public_key)?;
        let name = clean_name(name)?;
        verify_p256(
            &raw,
            sas_digest
                .map(|d| sas_registration_message(fingerprint, client_id, &public_key, d))
                .unwrap_or_else(|| registration_message(fingerprint, client_id, &public_key))
                .as_bytes(),
            proof,
        )?;
        let inner = self.lock();
        if !inner.identity_fingerprint.is_empty() || inner.file.clients.len() != 1 {
            return Err(PairingError::OwnerChannelUnavailable);
        }
        let client = &inner.file.clients[0];
        if client.client_id != client_id || !client.scopes.contains(&Scope::Identity) {
            return Err(PairingError::OwnerChannelUnavailable);
        }
        Ok(DeviceKey {
            key_id: key_id_for(&raw),
            client_id: client_id.into(),
            public_key,
            name,
            registered_at: chrono::Utc::now().timestamp(),
            epoch: client.epoch,
            client_pubkey: client.client_pubkey.clone(),
            owner_approval: String::new(),
            enrolled_by: "local_first_run".into(),
        })
    }

    /// Called only by the bootstrap commit, after rebind (which clears keys).
    /// Repeat the client/epoch checks under the persistence lock.
    pub(crate) fn install_first_run_device_key(
        &self,
        record: DeviceKey,
    ) -> Result<(), PairingError> {
        let mut inner = self.lock();
        if inner.identity_fingerprint.is_empty()
            || inner.file.clients.len() != 1
            || !inner.file.device_keys.is_empty()
            || record.owner_approval.is_empty()
        {
            return Err(PairingError::OwnerChannelUnavailable);
        }
        let client = &inner.file.clients[0];
        if client.client_id != record.client_id
            || client.epoch != record.epoch
            || client.client_pubkey != record.client_pubkey
        {
            return Err(PairingError::OwnerChannelUnavailable);
        }
        inner.file.mark_owner_device(&record);
        inner.file.device_keys.push(record);
        self.persist(&mut inner.file)?;
        Ok(())
    }

    /// A paired client asks the owner to register a device key. Writes **no**
    /// authority. `proof_hex` must be the key's signature over
    /// [`registration_message`], so a client cannot register a key it does
    /// not hold. The console approves with `konsensus device approve`, or an
    /// enrolled owner device delegates approval in local-owner mode.
    pub fn request_device_key(
        &self,
        client_id: &str,
        public_key_hex: &str,
        name: &str,
        proof_hex: &str,
    ) -> Result<PendingDeviceKey, PairingError> {
        self.request_device_key_with_sas(client_id, public_key_hex, name, proof_hex, None)
    }

    /// Versioned enrolment; binding must come from the authenticated Noise bridge.
    pub fn request_device_key_with_sas(
        &self,
        client_id: &str,
        public_key_hex: &str,
        name: &str,
        proof_hex: &str,
        binding: Option<crate::sas::NoiseBinding>,
    ) -> Result<PendingDeviceKey, PairingError> {
        self.request_device_key_versioned(
            client_id,
            public_key_hex,
            name,
            proof_hex,
            binding.as_ref().map(|_| 1),
            binding,
        )
    }

    /// Explicit SAS negotiation. Provisional callers can only use v2; normal callers never can.
    pub fn request_device_key_versioned(
        &self,
        client_id: &str,
        public_key_hex: &str,
        name: &str,
        proof_hex: &str,
        version: Option<u8>,
        binding: Option<crate::sas::NoiseBinding>,
    ) -> Result<PendingDeviceKey, PairingError> {
        let v2 = version == Some(2);
        if !matches!(version, None | Some(1) | Some(2)) || version.is_some() != binding.is_some() {
            return Err(PairingError::BadProof);
        }
        if v2 {
            self.second_device_available()?;
        }
        if version == Some(1) && !self.second_device_claim_v1 {
            return Err(PairingError::BadProof);
        }
        if !self.owner_control_enabled && !self.local_owner_device {
            return Err(PairingError::OwnerChannelUnavailable);
        }
        self.device_authority()?;
        if binding.is_none() && crate::sas::required(self.dir().parent().unwrap_or(self.dir())) {
            return Err(PairingError::PairingInvalid(
                "SAS required on a claimed box".into(),
            ));
        }
        let public_key_hex = public_key_hex.to_ascii_lowercase();
        let raw = parse_public_key(&public_key_hex)?;
        let name = clean_name(name)?;
        let mut op_bytes = [0u8; 12];
        rand::rng().fill_bytes(&mut op_bytes);

        // Verify before taking the pairing lock: a flood of bad proofs must not
        // hold up every token check on the node.
        let node = self.bound_fingerprint();
        verify_p256(
            &raw,
            registration_message(&node, client_id, &public_key_hex).as_bytes(),
            proof_hex,
        )?;
        let mut inner = self.lock();
        if inner.identity_fingerprint != node {
            return Err(PairingError::PairingInvalid(
                "the node identity changed; ask again".into(),
            ));
        }
        let client = inner
            .file
            .clients
            .iter()
            .find(|c| c.client_id == client_id)
            .cloned()
            .ok_or(PairingError::UnknownClient)?;
        let key_id = key_id_for(&raw);
        if v2 {
            self.provisional_locked(&inner, client_id)?;
            Self::second_request_rate(&mut inner)?;
        } else {
            if client.scopes.is_empty() {
                return Err(PairingError::BadProof);
            }
            if inner.sas_failures >= 3 {
                return Err(PairingError::Closed);
            }
        }
        let now = chrono::Utc::now().timestamp();
        if inner.file.pending_device_keys.iter().any(|p| {
            p.expires_at > now
                && (binding.is_some() || p.sas_version.is_some())
                && !(v2 && p.sas_version == Some(1) && p.sas.as_ref().is_none_or(|s| !s.confirmed))
        }) {
            return Err(PairingError::TooManyPending);
        }
        // At most one new registration request per client every 30 s: each
        // one prints to the owner's terminal and replaces the previous one.
        if inner
            .file
            .pending_device_keys
            .iter()
            .any(|p| p.client_id == client_id && p.created_at != 0 && now - p.created_at < 30)
        {
            return Err(PairingError::TooManyPending);
        }
        // Replacement by this client does not consume another slot. Expired
        // requests are pruned below. Check under the same lock as insertion,
        // before printing/writing any owner challenge, on both HTTP routers.
        if inner
            .file
            .pending_device_keys
            .iter()
            .filter(|p| p.expires_at > now && p.client_id != client_id)
            .count()
            >= MAX_PENDING_DEVICE_KEYS
        {
            return Err(PairingError::TooManyPending);
        }
        // Keys retired by a rotation or epoch bump no longer block the device.
        let live: Vec<(String, u64)> = inner
            .file
            .clients
            .iter()
            .map(|c| (c.client_id.clone(), c.epoch))
            .collect();
        inner
            .file
            .device_keys
            .retain(|k| live.iter().any(|(c, e)| *c == k.client_id && *e == k.epoch));
        if inner.file.device_keys.iter().any(|k| k.key_id == key_id) {
            return Err(PairingError::Malformed(
                "this device key is already registered".into(),
            ));
        }
        let live = inner
            .file
            .device_keys
            .iter()
            .filter(|k| k.client_id == client_id && k.epoch == client.epoch)
            .count();
        if live >= MAX_DEVICE_KEYS_PER_CLIENT {
            return Err(PairingError::NotGrantable(format!(
                "this pairing already has {MAX_DEVICE_KEYS_PER_CLIENT} device keys; revoke one first"
            )));
        }
        let sas = if let Some(binding) = binding {
            if client.remote_transport_pubkey.as_deref()
                != Some(&hex::encode(binding.client_static))
            {
                return Err(PairingError::BadProof);
            }
            let commitment =
                if v2 {
                    if binding.box_public_key != self.box_transport_pubkey() {
                        return Err(PairingError::BadProof);
                    }
                    self.provisional_locked(&inner, client_id)?
                        .ticket_commitment
                } else {
                    crate::sas::load(self.dir.parent().ok_or_else(|| {
                        PairingError::Io("claim code directory unavailable".into())
                    })?)?
                    .commitment()
                };
            let device = crate::sas::device_key(&public_key_hex)
                .map_err(|e| PairingError::Malformed(e.into()))?;
            let mut nonce = [0; 16];
            rand::rngs::SysRng
                .try_fill_bytes(&mut nonce)
                .expect("OS randomness unavailable");
            Some(DeviceSas {
                nonce,
                digest: if v2 {
                    crate::sas::digest_v2(&binding, &device, &nonce, &commitment)
                } else {
                    crate::sas::digest(&binding, &device, &nonce, &commitment)
                },
                binding,
                confirmed: false,
                created_at: std::time::Instant::now(),
            })
        } else {
            None
        };
        let mut nonce = [0u8; 16];
        rand::rng().fill_bytes(&mut nonce);
        let op = PendingDeviceKey {
            op_id: hex::encode(op_bytes),
            client_id: client_id.to_string(),
            client_name: client.name.clone(),
            epoch: client.epoch,
            client_pubkey: client.client_pubkey.clone(),
            key_id,
            public_key: public_key_hex,
            name,
            expires_at: if v2 {
                (now + super::second_device::SECOND_DEVICE_SAS_TTL_SECS)
                    .min(self.provisional_locked(&inner, client_id)?.expires_at)
            } else {
                now + ELEVATION_TTL_SECS
            },
            created_at: now,
            delegation_nonce: hex::encode(nonce),
            sas_version: version,
            sas,
        };
        if self.owner_control_enabled {
            self.console_challenge(
                &mut inner,
                &op.op_id,
                &device_confirmation_phrase(&op),
                op.expires_at,
                Some(self.owner_device_command(&op.op_id)),
            )?;
        }
        let before = inner.file.clone();
        let cancelled_before = inner.cancelled_ops.clone();
        // Takeover is not a user cancellation: never charge v1 sas_failures.
        if v2 {
            let preempted: Vec<_> = inner
                .file
                .pending_device_keys
                .iter()
                .filter(|p| p.sas_version == Some(1) && p.sas.as_ref().is_none_or(|s| !s.confirmed))
                .map(|p| p.op_id.clone())
                .collect();
            for id in preempted {
                Self::drop_second_op(&mut inner, &id);
            }
        }
        // One registration in flight per client: a new request replaces it.
        let replaced: Vec<String> = inner
            .file
            .pending_device_keys
            .iter()
            .filter(|p| p.client_id == client_id || p.expires_at <= now)
            .map(|p| p.op_id.clone())
            .collect();
        inner
            .file
            .pending_device_keys
            .retain(|p| !replaced.contains(&p.op_id));
        inner.file.pending_device_keys.push(op.clone());
        if let Err(e) = self.persist(&mut inner.file) {
            // A request already on disk is kept, as the disk has it.
            if !matches!(e, PairingError::MaybeSaved(_)) {
                inner.file = before;
                inner.cancelled_ops = cancelled_before;
                inner.owner_confirmations.remove(&op.op_id);
            }
            return Err(e);
        }
        for id in &replaced {
            inner.owner_confirmations.remove(id);
        }
        Self::commit_enrollment_cleanup(&mut inner);
        if v2 {
            self.enrollment_event(
                "pair.second_device_requested",
                client_id,
                serde_json::json!({"op_id":op.op_id,"epoch":op.epoch}),
            );
        }
        Ok(op)
    }

    /// Confirm knowledge of the locally compared SAS. This grants no owner authority.
    pub fn confirm_device_sas(
        &self,
        client_id: &str,
        op_id: &str,
        binding: &crate::sas::NoiseBinding,
        digest: &str,
        proof: &str,
    ) -> Result<(), PairingError> {
        let mut inner = self.lock();
        let op = inner
            .file
            .pending_device_keys
            .iter()
            .find(|p| p.op_id == op_id && p.client_id == client_id)
            .cloned();
        let v2 = op.as_ref().is_some_and(|op| op.sas_version == Some(2));
        // Preserve v1's failure-gate precedence even for an unknown op. A live
        // v2 operation never reads the v1 counter.
        if !v2 && inner.sas_failures >= 3 {
            return Err(PairingError::Closed);
        }
        let op = op.ok_or(PairingError::UnknownOperation)?;
        if v2 {
            self.provisional_locked(&inner, client_id)?;
        }
        let sas = op.sas.as_ref().ok_or(PairingError::UnknownOperation)?;
        if op.expires_at <= chrono::Utc::now().timestamp()
            || sas.created_at.elapsed().as_secs() >= op.sas_ttl_secs() as u64
        {
            return Err(PairingError::Expired);
        }
        if &sas.binding != binding {
            return Err(PairingError::BadProof);
        }
        let matches = blake3::Hash::from_hex(digest)
            .ok()
            .is_some_and(|digest| bool::from(digest.as_bytes().ct_eq(sas.digest.as_bytes())));
        if !matches {
            if v2 {
                self.charge_second_failure(&mut inner, &op, true)?;
                return Err(PairingError::BadProof);
            }
            inner.sas_failures = inner.sas_failures.saturating_add(1);
            inner.file.pending_device_keys.retain(|p| p.op_id != op_id);
            inner.owner_confirmations.remove(op_id);
            self.persist(&mut inner.file)?;
            return Err(PairingError::BadProof);
        }
        verify_p256(
            &parse_public_key(&op.public_key)?,
            sas_registration_message(
                &inner.identity_fingerprint,
                client_id,
                &op.public_key,
                &sas.digest,
            )
            .as_bytes(),
            proof,
        )?;
        inner
            .file
            .pending_device_keys
            .iter_mut()
            .find(|p| p.op_id == op_id)
            .unwrap()
            .sas
            .as_mut()
            .unwrap()
            .confirmed = true;
        Ok(())
    }

    /// Read a registration's status. A read, never a consumption.
    pub fn device_key_status(&self, client_id: &str, op_id: &str) -> DeviceKeyStatus {
        let inner = self.lock();
        let now = chrono::Utc::now().timestamp();
        if let Some(p) = inner
            .file
            .pending_device_keys
            .iter()
            .find(|p| p.op_id == op_id && p.client_id == client_id)
        {
            if p.expires_at <= now {
                return DeviceKeyStatus::Expired;
            }
            if p.sas_version.is_some() && p.sas.is_none() {
                return DeviceKeyStatus::Lost;
            }
            if !(Self::confirmable(&inner, op_id)
                || self.local_owner_device && is_hex(&p.delegation_nonce, 32))
            {
                return DeviceKeyStatus::Lost;
            }
            return DeviceKeyStatus::Pending;
        }
        if inner.file.registered_ops.get(op_id).is_some_and(|key_id| {
            inner
                .file
                .device_keys
                .iter()
                .any(|k| &k.key_id == key_id && k.client_id == client_id)
        }) {
            return DeviceKeyStatus::Registered;
        }
        if inner
            .cancelled_ops
            .get(op_id)
            .is_some_and(|owner| owner == client_id)
        {
            return DeviceKeyStatus::Lost;
        }
        DeviceKeyStatus::Absent
    }

    /// The pending registration `op_id`, for the owner console.
    pub fn pending_device_key(&self, op_id: &str) -> Option<PendingDeviceKey> {
        self.lock()
            .file
            .pending_device_keys
            .iter()
            .find(|p| p.op_id == op_id)
            .cloned()
    }

    /// **Owner console only.** Register a device key after the owner typed the
    /// code the node printed for this request.
    pub fn approve_device_key(
        &self,
        op_id: &str,
        confirmation: &str,
        owner_signature: &str,
    ) -> Result<DeviceKey, PairingError> {
        if !self.owner_control_enabled {
            return Err(PairingError::OwnerChannelUnavailable);
        }
        let owner = self.device_authority()?;
        let mut inner = self.lock();
        let now = chrono::Utc::now().timestamp();
        let op = inner
            .file
            .pending_device_keys
            .iter()
            .find(|p| p.op_id == op_id)
            .cloned()
            .ok_or(PairingError::UnknownOperation)?;
        if op.expires_at <= now {
            inner.file.pending_device_keys.retain(|p| p.op_id != op_id);
            self.persist(&mut inner.file)?;
            return Err(PairingError::Expired);
        }
        if op.sas_version.is_none()
            && crate::sas::required(self.dir().parent().unwrap_or(self.dir()))
        {
            return Err(PairingError::PairingInvalid(
                "SAS required on a claimed box".into(),
            ));
        }
        op.require_sas_confirmed()?;
        if op.sas_version == Some(2) {
            self.validate_second_op(&inner, &op)?;
        }
        // The owner key signs first: a wrong signature spends no code attempt.
        let client_pubkey = inner
            .file
            .clients
            .iter()
            .find(|c| c.client_id == op.client_id)
            .map(|c| c.client_pubkey.clone())
            .ok_or(PairingError::UnknownClient)?;
        let node = inner.identity_fingerprint.clone();
        verify_owner_approval(
            &owner,
            &owner_approval_message(&node, &client_pubkey, op.epoch, &op.public_key),
            owner_signature,
        )?;
        self.verify_grant_confirmation(
            &mut inner,
            &device_confirmation_phrase(&op),
            op_id,
            confirmation,
        )?;
        let epoch = inner
            .file
            .clients
            .iter()
            .find(|c| c.client_id == op.client_id)
            .map(|c| c.epoch)
            .ok_or(PairingError::UnknownClient)?;
        if epoch != op.epoch {
            return Err(PairingError::PairingInvalid(
                "the pairing changed since this key was requested; ask again".into(),
            ));
        }
        if op.sas_version == Some(2) {
            let key = self.complete_second_locked(
                &mut inner,
                &op,
                owner_signature.to_ascii_lowercase(),
                console_enrollment(),
            )?;
            self.enrollment_event(
                "pair.second_device_enrolled",
                "console",
                serde_json::json!({"client_id":op.client_id,"epoch":op.epoch,"op_id":op.op_id}),
            );
            return Ok(key);
        }
        let key = DeviceKey {
            key_id: op.key_id.clone(),
            client_id: op.client_id.clone(),
            public_key: op.public_key.clone(),
            name: op.name.clone(),
            registered_at: now,
            epoch,
            client_pubkey,
            owner_approval: owner_signature.to_ascii_lowercase(),
            enrolled_by: console_enrollment(),
        };
        let before = inner.file.clone();
        inner.file.pending_device_keys.retain(|p| p.op_id != op_id);
        inner.file.device_keys.retain(|k| k.key_id != key.key_id);
        inner.file.mark_owner_device(&key);
        inner.file.device_keys.push(key.clone());
        inner
            .file
            .registered_ops
            .insert(op_id.to_string(), key.key_id.clone());
        if let Err(e) = self.persist(&mut inner.file) {
            // A device key already on disk is kept: undoing it here would let
            // a restart pair a device the owner was told failed.
            if !matches!(e, PairingError::MaybeSaved(_)) {
                inner.file = before;
            }
            return Err(e);
        }
        inner.owner_confirmations.remove(op_id);
        Ok(key)
    }

    /// An authenticated, enrolled device approves a pending key, possibly for
    /// another paired client. Verification, revocation checks, signing and
    /// consumption share the pairing lock so no stale authority can race in.
    pub fn delegate_device_key(
        &self,
        approver_client_id: &str,
        approver_epoch: u64,
        op_id: &str,
        approver_key_id: &str,
        signature: &str,
    ) -> Result<DeviceKey, PairingError> {
        self.delegate_device_key_inner(
            approver_client_id,
            approver_epoch,
            op_id,
            approver_key_id,
            signature,
            false,
        )
    }

    /// Tunnel delegation always requires the claim-bound SAS v2 ceremony.
    pub fn delegate_device_key_over_tunnel(
        &self,
        approver_client_id: &str,
        approver_epoch: u64,
        op_id: &str,
        approver_key_id: &str,
        signature: &str,
    ) -> Result<DeviceKey, PairingError> {
        self.delegate_device_key_inner(
            approver_client_id,
            approver_epoch,
            op_id,
            approver_key_id,
            signature,
            true,
        )
    }

    fn delegate_device_key_inner(
        &self,
        approver_client_id: &str,
        approver_epoch: u64,
        op_id: &str,
        approver_key_id: &str,
        signature: &str,
        require_sas: bool,
    ) -> Result<DeviceKey, PairingError> {
        if !self.local_owner_device {
            return Err(PairingError::OwnerChannelUnavailable);
        }
        self.device_authority()?;
        let signer = self
            .owner_signing_key
            .as_ref()
            .ok_or(PairingError::DeviceApprovalsDisabled(OWNER_KEY_UNAVAILABLE))?;
        let mut inner = self.lock();
        let approver =
            self.intent_key(&inner, approver_client_id, approver_epoch, approver_key_id)?;
        let op = inner
            .file
            .pending_device_keys
            .iter()
            .find(|p| p.op_id == op_id)
            .cloned()
            .ok_or(PairingError::UnknownOperation)?;
        if !matches!(op.sas_version, None | Some(1)) {
            return Err(PairingError::BadProof);
        }
        if require_sas && (op.sas_version != Some(1) || op.sas.is_none()) {
            return Err(PairingError::BadProof);
        }
        let now = chrono::Utc::now().timestamp();
        if op.expires_at <= now {
            return Err(PairingError::Expired);
        }
        if op.sas_version.is_none()
            && crate::sas::required(self.dir().parent().unwrap_or(self.dir()))
        {
            return Err(PairingError::PairingInvalid(
                "SAS required on a claimed box".into(),
            ));
        }
        op.require_sas_confirmed()?;
        if !is_hex(&op.delegation_nonce, 32) {
            return Err(PairingError::BadProof);
        }
        let client = inner
            .file
            .clients
            .iter()
            .find(|c| c.client_id == op.client_id)
            .ok_or(PairingError::UnknownClient)?;
        if client.epoch != op.epoch || client.client_pubkey != op.client_pubkey {
            return Err(PairingError::PairingInvalid(
                "the pairing changed; ask again".into(),
            ));
        }
        let raw = parse_public_key(&op.public_key)?;
        if key_id_for(&raw) != op.key_id
            || inner.file.device_keys.iter().any(|k| k.key_id == op.key_id)
            || inner
                .file
                .device_keys
                .iter()
                .filter(|k| k.client_id == op.client_id && k.epoch == op.epoch)
                .count()
                >= MAX_DEVICE_KEYS_PER_CLIENT
        {
            return Err(PairingError::NotGrantable(
                "device key already enrolled or pairing full".into(),
            ));
        }
        verify_p256(
            &parse_public_key(&approver.public_key)?,
            delegation_message(&inner.identity_fingerprint, &op).as_bytes(),
            signature,
        )?;
        let owner_approval = hex::encode(
            signer
                .sign(
                    owner_approval_message(
                        &inner.identity_fingerprint,
                        &op.client_pubkey,
                        op.epoch,
                        &op.public_key,
                    )
                    .as_bytes(),
                )
                .to_bytes(),
        );
        let key = DeviceKey {
            key_id: op.key_id.clone(),
            client_id: op.client_id,
            public_key: op.public_key,
            name: op.name,
            registered_at: now,
            epoch: op.epoch,
            client_pubkey: op.client_pubkey,
            owner_approval,
            enrolled_by: format!("device:{approver_key_id}"),
        };
        let before = inner.file.clone();
        inner.file.pending_device_keys.retain(|p| p.op_id != op_id);
        inner.file.mark_owner_device(&key);
        inner.file.device_keys.push(key.clone());
        inner
            .file
            .registered_ops
            .insert(op_id.into(), key.key_id.clone());
        if let Err(e) = self.persist(&mut inner.file) {
            // As for an owner-approved key: kept once it may be on disk.
            if !matches!(e, PairingError::MaybeSaved(_)) {
                inner.file = before;
            }
            return Err(e);
        }
        inner.owner_confirmations.remove(op_id);
        Ok(key)
    }

    /// Node-wide count of owner-approved keys at their pairing's current
    /// epoch. Unverified, tampered and retired records do not count.
    pub fn owner_device_count(&self) -> usize {
        let inner = self.lock();
        self.owner_device_keys(&inner)
            .map(|k| &k.key_id)
            .collect::<std::collections::HashSet<_>>()
            .len()
    }

    /// Owner-approved keys that verify at their pairing's current epoch.
    pub(super) fn owner_device_keys<'a>(&'a self, inner: &'a Inner) -> impl Iterator<Item = &'a DeviceKey> {
        inner.file.device_keys.iter().filter(move |k| {
            parse_public_key(&k.public_key).is_ok_and(|raw| key_id_for(&raw) == k.key_id)
                && self
                    .intent_key(inner, &k.client_id, k.epoch, &k.key_id)
                    .is_ok()
        })
    }

    /// The pairings `viewer` may see in the device list (`GET /pair`).
    ///
    /// The owner (the node's own key proof) sees every pairing. A pairing
    /// holding a verified owner device key sees every pairing too; any other
    /// pairing sees only its own, and a loopback token bound to no pairing
    /// sees none. On a box with no verified owner device key at all the node
    /// cannot tell the owner's app from any other caller, so every caller
    /// keeps the whole list there.
    pub fn clients_visible_to(&self, viewer: ListViewer<'_>) -> Vec<super::PairedClient> {
        let inner = self.lock();
        if self.owner_view_in(&inner, viewer) {
            return inner.file.clients.clone();
        }
        let caller = match viewer {
            ListViewer::Pairing(id) => Some(id),
            ListViewer::Owner | ListViewer::Unbound => None,
        };
        inner
            .file
            .clients
            .iter()
            .filter(|c| Some(c.client_id.as_str()) == caller)
            .cloned()
            .collect()
    }

    /// Whether `viewer` reads the box as its owner does: every pairing in the
    /// device list, and the money and peer fields of `/status`, `/calls` and
    /// call receipts. The owner (the node's own key proof) and a pairing
    /// holding a verified owner device key do. On a box with no verified owner
    /// device key at all the node cannot tell the owner's app from any other
    /// caller, so every caller does there. Anyone else does not.
    pub fn is_owner_view(&self, viewer: ListViewer<'_>) -> bool {
        let inner = self.lock();
        self.owner_view_in(&inner, viewer)
    }

    /// [`Self::is_owner_view`] under a lock the caller already holds.
    fn owner_view_in(&self, inner: &Inner, viewer: ListViewer<'_>) -> bool {
        let caller = match viewer {
            ListViewer::Owner => return true,
            ListViewer::Pairing(id) => Some(id),
            ListViewer::Unbound => None,
        };
        let mut owners = self.owner_device_keys(inner).peekable();
        owners.peek().is_none() || owners.any(|k| Some(k.client_id.as_str()) == caller)
    }

    /// Registered device keys (all clients), for the owner.
    pub fn device_keys(&self) -> Vec<DeviceKey> {
        self.lock().file.device_keys.clone()
    }

    /// Pending device-key registrations (all clients), for the owner.
    pub fn pending_device_keys(&self) -> Vec<PendingDeviceKey> {
        self.lock().file.pending_device_keys.clone()
    }

    /// This client's usable device keys.
    pub fn device_keys_for(&self, client_id: &str) -> Vec<DeviceKey> {
        let inner = self.lock();
        let epoch = inner
            .file
            .clients
            .iter()
            .find(|c| c.client_id == client_id)
            .map(|c| c.epoch);
        inner
            .file
            .device_keys
            .iter()
            .filter(|k| k.client_id == client_id && Some(k.epoch) == epoch)
            .cloned()
            .collect()
    }

    /// Revoke a device key (owner, or the client revoking its own). The
    /// relation grant it may have opened ends with it: every envelope of that
    /// client stops on its next request.
    pub fn revoke_device_key(
        &self,
        key_id: &str,
        only_client: Option<&str>,
    ) -> Result<(), PairingError> {
        let mut inner = self.lock();
        let Some(key) = inner
            .file
            .device_keys
            .iter()
            .find(|k| k.key_id == key_id && only_client.is_none_or(|c| k.client_id == c))
            .cloned()
        else {
            return Err(PairingError::UnknownOperation);
        };
        self.guard_device_removal(&inner, |k| k.key_id == key_id)?;
        inner.file.device_keys.retain(|k| k.key_id != key_id);
        inner.file.registered_ops.retain(|_, k| k != key_id);
        Self::end_relation_grants(&mut inner, &key.client_id);
        self.persist_ending(&mut inner.file)?;
        Ok(())
    }

    pub(super) fn end_relation_grants(inner: &mut Inner, client_id: &str) {
        let now = chrono::Utc::now().timestamp();
        for grant in &mut inner.file.grants {
            if grant.client_id == client_id
                && grant.budget.as_ref().is_some_and(|b| b.recipients_only)
            {
                // A block already sent still settles here, once.
                grant.end_keeping_in_flight(now);
                grant.ended = Some(GrantEnd::Revoked);
            }
        }
    }

    /// A paired client withdraws its own pending request (an elevation or a
    /// device registration). Removes no authority; the owner's code stops
    /// working.
    pub fn cancel_pending(&self, client_id: &str, op_id: &str) -> Result<(), PairingError> {
        let mut inner = self.lock();
        if let Some(op) = inner
            .file
            .pending_device_keys
            .iter()
            .find(|p| p.op_id == op_id && p.client_id == client_id && p.sas_version == Some(2))
            .cloned()
        {
            return self.charge_second_failure(&mut inner, &op, false);
        }
        if inner
            .file
            .pending_device_keys
            .iter()
            .any(|p| p.op_id == op_id && p.client_id == client_id && p.sas_version.is_some())
        {
            inner.sas_failures = inner.sas_failures.saturating_add(1);
        }
        let before = inner.file.pending_elevations.len() + inner.file.pending_device_keys.len();
        inner
            .file
            .pending_elevations
            .retain(|e| !(e.op_id == op_id && e.client_id == client_id));
        inner
            .file
            .pending_device_keys
            .retain(|p| !(p.op_id == op_id && p.client_id == client_id));
        if inner.file.pending_elevations.len() + inner.file.pending_device_keys.len() == before {
            return Err(PairingError::UnknownOperation);
        }
        inner.owner_confirmations.remove(op_id);
        self.persist(&mut inner.file)?;
        Ok(())
    }

    /// Open or renew one peer's spend envelope from a device-signed intent.
    ///
    /// Checked, in order, before anything is written: owner-run node; the key
    /// is registered to this client at its current epoch; the signature is
    /// over [`intent_message`] with this node, this client and this epoch; `issued_at` is
    /// within [`INTENT_MAX_SKEW_SECS`]; the nonce is unused; the terms are in
    /// bounds; the client is under [`RELATION_INTENTS_PER_HOUR`]. The nonce
    /// is recorded durably with the envelope, so neither a replay nor a
    /// restart can apply it twice.
    pub fn apply_relation_intent(
        &self,
        client_id: &str,
        epoch: u64,
        intent: &RelationIntent,
        signature_hex: &str,
    ) -> Result<RelationIntentOutcome, PairingError> {
        self.apply_relation_intent_with_reason(client_id, epoch, intent, signature_hex)
            .map_err(|refusal| refusal.error)
    }

    pub(crate) fn apply_relation_intent_with_reason(
        &self,
        client_id: &str,
        epoch: u64,
        intent: &RelationIntent,
        signature_hex: &str,
    ) -> Result<RelationIntentOutcome, PairingRefusal> {
        if !self.owner_control_enabled && !self.local_owner_device {
            return Err(PairingError::OwnerChannelUnavailable.into());
        }
        self.device_authority()?;
        let peer = intent.peer.to_ascii_lowercase();
        if !is_hex(&peer, 64) || peer != intent.peer {
            return Err(
                PairingError::Malformed("peer must be a lowercase 64-hex node id".into()).into(),
            );
        }
        if !is_hex(&intent.nonce, 32) {
            return Err(PairingError::Malformed(
                "nonce must be 16 random bytes, lowercase hex".into(),
            )
            .into());
        }
        if intent.level != LEVEL_CONTACT {
            return Err(PairingRefusal::new(
                PairingError::NotGrantable(
                    "only Contact (level 1) envelopes are signed yet".into(),
                ),
                "cap_exceeded",
            ));
        }
        if !(RELATION_MIN_WINDOW_SECS..=RELATION_MAX_WINDOW_SECS).contains(&intent.window_secs) {
            return Err(PairingRefusal::new(
                PairingError::Malformed("window must be between 1 minute and 24 hours".into()),
                "cap_exceeded",
            ));
        }
        if intent.budget_msat == 0
            || intent.budget_msat > RELATION_MAX_BUDGET_MSAT
            || intent.per_act_max_msat == 0
            || intent.per_act_max_msat > intent.budget_msat
        {
            return Err(PairingRefusal::new(
                PairingError::Malformed(
                    "budget must be 1 msat to 100,000 sats, and per act at most the budget".into(),
                ),
                "cap_exceeded",
            ));
        }

        // Phase 1, under the lock: find the key. Phase 2, outside it: the
        // signature check. Phase 3, under the lock again: re-check and write.
        let (node, key) = {
            let inner = self.lock();
            let key = self
                .intent_key(&inner, client_id, epoch, &intent.device_key_id)
                .map_err(|error| match error {
                    PairingError::PairingInvalid(_) => PairingRefusal::new(error, "wrong_epoch"),
                    _ => error.into(),
                })?;
            (inner.identity_fingerprint.clone(), key)
        };
        let raw = parse_public_key(&key.public_key)?;
        verify_p256(
            &raw,
            intent_message(&node, client_id, epoch, intent).as_bytes(),
            signature_hex,
        )?;

        let mut inner = self.lock();
        let now = chrono::Utc::now().timestamp();
        if (i128::from(now) - i128::from(intent.issued_at)).abs() > i128::from(INTENT_MAX_SKEW_SECS)
        {
            return Err(PairingError::Expired.into());
        }
        if inner.identity_fingerprint != node
            || self
                .intent_key(&inner, client_id, epoch, &intent.device_key_id)
                .map_err(|error| match error {
                    PairingError::PairingInvalid(_) => PairingRefusal::new(error, "wrong_epoch"),
                    _ => error.into(),
                })?
                != key
        {
            return Err(PairingRefusal::new(
                PairingError::NotGrantable(
                    "the device key changed while checking; sign again".into(),
                ),
                "key_changed",
            ));
        }
        // On a box whose approval root is its owner devices, a recent owner
        // key change pauses relation envelopes too.
        self.owner_root_ready(&inner, now)?;
        // A device intent must not reset a console grant's breakers, including
        // unresolved failure slots. The owner must revoke that grant first.
        if inner.file.grants.iter().any(|g| {
            g.client_id == client_id
                && g.epoch == epoch
                && g.identity_fingerprint == node
                && g.is_live(now)
                && g.budget.as_ref().is_some_and(|b| !b.recipients_only)
        }) {
            return Err(PairingRefusal::new(PairingError::Malformed(
                "a live console grant must be revoked through the owner console before opening a relation grant".into(),
            ), "console_grant_live"));
        }
        // The whole file: a new relation window can also move call funding.
        let before = inner.file.clone();

        let nonce_key = format!("{}:{}", key.key_id, intent.nonce);
        inner
            .file
            .intent_nonces
            .retain(|_, (_, at)| *at > now - 3600 - INTENT_MAX_SKEW_SECS);
        if inner.file.intent_nonces.contains_key(&nonce_key) {
            return Err(PairingRefusal::new(
                PairingError::BadProof,
                "replayed_nonce",
            ));
        }
        let recent = inner
            .file
            .intent_nonces
            .values()
            .filter(|(c, at)| c == client_id && *at > now - 3600)
            .count();
        if recent >= RELATION_INTENTS_PER_HOUR {
            return Err(PairingError::TooManyPending.into());
        }

        let expires = now + intent.window_secs;
        let live_idx = inner.file.grants.iter().position(|g| {
            g.client_id == client_id
                && g.epoch == epoch
                && g.identity_fingerprint == node
                && g.is_live(now)
                && g.budget.as_ref().is_some_and(|b| b.recipients_only)
        });
        let idx = match live_idx {
            Some(idx) => idx,
            None => {
                // Retire expired grants before opening a new relation window.
                // A live console budget was refused above.
                let mut op = [0u8; 12];
                rand::rng().fill_bytes(&mut op);
                let mut grant = SpendGrant {
                    owner_approval: None,
                    op_id: format!("rel-{}", hex::encode(op)),
                    client_id: client_id.to_string(),
                    scopes: vec![Scope::Spend],
                    granted_at: now,
                    expires_at: expires,
                    identity_fingerprint: node.clone(),
                    epoch,
                    granted_by: format!("device:{}", key.key_id),
                    budget: Some(GrantBudget::relations()),
                    ended: None,
                };
                if !self.call_continuity {
                    inner.file.replace_grants(&mut grant, false);
                }
                inner.file.grants.push(grant);
                inner.file.grants.len() - 1
            }
        };
        let fresh = live_idx.is_none();
        let grant = &mut inner.file.grants[idx];
        let budget = grant
            .budget
            .as_mut()
            .ok_or(PairingError::Io("grant vanished".into()))?;
        let envelope_id =
            budget.open_envelope(&peer, intent.budget_msat, intent.per_act_max_msat, expires);
        // A fresh signature renews the grant: it lives until its last envelope,
        // which is never more than 24 h from now.
        let last = budget
            .recipient_expires_at
            .values()
            .copied()
            .filter(|at| *at > now)
            .max()
            .unwrap_or(expires);
        grant.granted_at = now;
        grant.expires_at = last;
        grant.granted_by = format!("device:{}", key.key_id);
        // With continuity, retire the earlier grants only now that the new
        // window's envelope is open, so a call to this peer can be checked
        // against it before its hold is carried over.
        let idx = if fresh && self.call_continuity {
            let mut grant = inner.file.grants.remove(idx);
            inner.file.replace_grants(&mut grant, true);
            inner.file.grants.push(grant);
            inner.file.grants.len() - 1
        } else { idx };
        let grant = &inner.file.grants[idx];
        let view = super::grant_view(grant).ok_or(PairingError::Io("grant vanished".into()))?;
        inner.file.intent_nonces.insert(
            nonce_key,
            (client_id.to_string(), intent.issued_at.max(now)),
        );
        if let Err(e) = self.persist(&mut inner.file) {
            // Never leave authority live in memory that the disk did not take,
            // nor call funding pointing at a grant that was not written. A
            // write that stopped after its rename did take it: keep it.
            if !matches!(e, PairingError::MaybeSaved(_)) {
                inner.file = before;
            }
            return Err(e.into());
        }
        tracing::info!(
            client_id,
            device_key = %key.key_id,
            peer = %peer,
            budget_msat = intent.budget_msat,
            per_act_max_msat = intent.per_act_max_msat,
            window_secs = intent.window_secs,
            "device-signed relation envelope opened"
        );
        Ok(RelationIntentOutcome {
            envelope_id,
            grant: view,
        })
    }

    /// An enrolled owner device: any registered key of this pairing at its
    /// current epoch whose owner approval still verifies. A plain read/receive
    /// pairing, a provisional enrollment or a retired key has no such key.
    pub fn owner_device_for(&self, client_id: &str, epoch: u64) -> Result<DeviceKey, PairingError> {
        let inner = self.lock();
        let key_ids: Vec<String> = inner
            .file
            .device_keys
            .iter()
            .filter(|k| k.client_id == client_id && k.epoch == epoch)
            .map(|k| k.key_id.clone())
            .collect();
        let mut refusal =
            PairingError::NotGrantable("no enrolled owner device for this pairing".into());
        for key_id in key_ids {
            match self.intent_key(&inner, client_id, epoch, &key_id) {
                Ok(key) => return Ok(key),
                Err(e) => refusal = e,
            }
        }
        Err(refusal)
    }

    /// Whether a claim-bound (SAS v1) enrollment is waiting for the box claim
    /// code. Owner-only callers use this to decide whether to display the code;
    /// it never returns the code, its commitment, the nonce or the digest.
    pub fn claim_window(&self) -> ClaimWindow {
        let inner = self.lock();
        if inner.sas_failures >= 3 {
            return ClaimWindow::Closed;
        }
        let now = chrono::Utc::now().timestamp();
        inner
            .file
            .pending_device_keys
            .iter()
            .filter(|op| op.sas_version == Some(1) && op.expires_at > now)
            .find_map(|op| {
                let sas = op.sas.as_ref().filter(|s| !s.confirmed)?;
                let remaining = op.sas_ttl_secs().saturating_sub(
                    i64::try_from(sas.created_at.elapsed().as_secs()).unwrap_or(i64::MAX),
                );
                let expires_at = op.expires_at.min(now.saturating_add(remaining));
                (expires_at > now).then(|| ClaimWindow::Open {
                    expires_at,
                    device_name: op.name.clone(),
                })
            })
            .unwrap_or(ClaimWindow::Claimed)
    }

    /// The registered key an intent names, for this client at its current
    /// epoch, or why not.
    /// Fail closed while device authority is off node-wide.
    fn device_authority(&self) -> Result<ed25519_dalek::VerifyingKey, PairingError> {
        if let Some(reason) = self.device_authority_off {
            return Err(PairingError::DeviceApprovalsDisabled(reason));
        }
        self.owner_approval_key
            .ok_or(PairingError::DeviceApprovalsDisabled(OWNER_KEY_UNAVAILABLE))
    }

    pub(super) fn intent_key(
        &self,
        inner: &Inner,
        client_id: &str,
        epoch: u64,
        key_id: &str,
    ) -> Result<DeviceKey, PairingError> {
        self.intent_key_in(&inner.file, &inner.identity_fingerprint, client_id, epoch, key_id)
    }

    /// [`Self::intent_key`] against `file` and the node `identity`.
    pub(super) fn intent_key_in(
        &self,
        file: &super::PairingFile,
        identity: &str,
        client_id: &str,
        epoch: u64,
        key_id: &str,
    ) -> Result<DeviceKey, PairingError> {
        let client = file
            .clients
            .iter()
            .find(|c| c.client_id == client_id)
            .ok_or(PairingError::UnknownClient)?;
        if client.epoch != epoch {
            return Err(PairingError::PairingInvalid("stale token epoch".into()));
        }
        let key = file
            .device_keys
            .iter()
            .find(|k| k.key_id == key_id && k.client_id == client_id && k.epoch == epoch)
            .cloned()
            .ok_or_else(|| PairingError::NotGrantable("unknown or revoked device key".into()))?;
        // The root of the chain: the owner-approval key signed exactly this
        // pairing key, epoch and device key for this node.
        let owner = self.device_authority()?;
        let unsigned =
            || PairingError::NotGrantable("device key has no valid owner approval".into());
        if key.client_pubkey != client.client_pubkey {
            return Err(unsigned());
        }
        verify_owner_approval(
            &owner,
            &owner_approval_message(identity, &key.client_pubkey, key.epoch, &key.public_key),
            &key.owner_approval,
        )
        .map_err(|_| unsigned())?;
        Ok(key)
    }

    /// Owner-run startup: print a fresh code for every approval that
    /// survived the restart. The records are durable; only the codes were
    /// memory, so a restart renews them instead of killing the request.
    pub fn reissue_owner_challenges(&self) -> Result<usize, PairingError> {
        if !self.owner_control_enabled {
            return Ok(0);
        }
        let mut inner = self.lock();
        let now = chrono::Utc::now().timestamp();
        type Todo = (String, String, i64, Option<String>);
        let mut todo: Vec<Todo> = Vec::new();
        for e in inner
            .file
            .pending_elevations
            .iter()
            .filter(|e| e.expires_at > now)
        {
            let command = Some(self.owner_grant_command(&e.op_id));
            todo.push((
                e.op_id.clone(),
                super::grant_confirmation_phrase(e),
                e.expires_at,
                command,
            ));
        }
        for p in inner
            .file
            .pending_device_keys
            .iter()
            .filter(|p| p.expires_at > now)
        {
            let command = Some(self.owner_device_command(&p.op_id));
            todo.push((
                p.op_id.clone(),
                device_confirmation_phrase(p),
                p.expires_at,
                command,
            ));
        }
        for a in inner
            .file
            .replacement_approvals
            .iter()
            .filter(|a| a.expires_at > now && !a.approved)
        {
            todo.push((
                a.op_id.clone(),
                super::replacement_confirmation_phrase(a),
                a.expires_at,
                None,
            ));
        }
        let mut issued = 0;
        for (op_id, label, expires_at, command) in todo {
            if Self::confirmable(&inner, &op_id) {
                continue;
            }
            match self.console_challenge(&mut inner, &op_id, &label, expires_at, command) {
                Ok(()) => issued += 1,
                Err(PairingError::OwnerApprovalUnavailable) => {
                    tracing::warn!(%op_id,
                        "owner approval delivery unavailable; skipping this pending operation and continuing startup reissue");
                }
                Err(error) => return Err(error),
            }
        }
        Ok(issued)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spend_budget::{BudgetRefusal, Charge};
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    /// Review #146 P1: A has a 60 s envelope, B a 3600 s one. A payment to A
    /// reserved inside A's window must not dispatch after it, even though B
    /// keeps the shared grant alive.
    #[test]
    fn an_expired_peer_envelope_cannot_dispatch_on_a_live_peers_time() {
        let tmp = tempfile::tempdir().unwrap();
        let owner = konsensus_core::OwnerApprovalKey::from_seed(&[7u8; 64], &[9u8; 32]).unwrap();
        let service = PairingService::open(tmp.path(), "f".repeat(32), true)
            .unwrap()
            .with_owner_console(Box::new(std::io::sink()))
            .without_stdout_code()
            .with_owner_approval_key(owner.verifying_key());
        // Pair a client.
        let ck = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
        let cpub = hex::encode(ck.verifying_key().to_bytes());
        let pending = service.request_pairing("app", &cpub).unwrap();
        let challenge =
            std::fs::read(service.dir().join(format!("challenge-{}", pending.pair_id))).unwrap();
        use ed25519_dalek::Signer;
        let sig = hex::encode(
            ck.sign(&PairingService::proof_message(
                &pending.pair_id,
                &cpub,
                &challenge,
            ))
            .to_bytes(),
        );
        let client = service
            .confirm_pairing(
                &pending.pair_id,
                &sig,
                super::super::default_pairing_scopes(),
            )
            .unwrap();
        // A registered device key (approval tested elsewhere; the record is the effect).
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let device =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap();
        let public = device.public_key().as_ref().to_vec();
        let key_id = key_id_for(&public);
        {
            let mut inner = service.lock();
            inner.file.device_keys.push(DeviceKey {
                key_id: key_id.clone(),
                client_id: client.client_id.clone(),
                public_key: hex::encode(&public),
                name: "mac".into(),
                registered_at: 0,
                enrolled_by: console_enrollment(),
                epoch: client.epoch,
                client_pubkey: cpub.clone(),
                owner_approval: hex::encode(
                    owner
                        .sign(
                            owner_approval_message(
                                &"f".repeat(32),
                                &cpub,
                                client.epoch,
                                &hex::encode(&public),
                            )
                            .as_bytes(),
                        )
                        .to_bytes(),
                ),
            });
        }
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let now = chrono::Utc::now().timestamp();
        for (peer, window) in [(&a, 60), (&b, 3600)] {
            let mut nonce = [0u8; 16];
            rand::rng().fill_bytes(&mut nonce);
            let intent = RelationIntent {
                device_key_id: key_id.clone(),
                peer: peer.clone(),
                level: LEVEL_CONTACT,
                budget_msat: 10_000,
                per_act_max_msat: 10_000,
                window_secs: window,
                issued_at: now,
                nonce: hex::encode(nonce),
            };
            let msg = intent_message(&"f".repeat(32), &client.client_id, client.epoch, &intent);
            let sig = hex::encode(device.sign(&rng, msg.as_bytes()).unwrap().as_ref());
            service
                .apply_relation_intent(&client.client_id, client.epoch, &intent, &sig)
                .unwrap();
        }
        // Reserved at second ~0, inside A's window.
        let to_a = service
            .reserve_spend(
                &client.client_id,
                client.epoch,
                vec![Charge {
                    recipient: a.clone(),
                    amount_msat: 1_000,
                }],
            )
            .unwrap();
        let to_b = service
            .reserve_spend(
                &client.client_id,
                client.epoch,
                vec![Charge {
                    recipient: b.clone(),
                    amount_msat: 1_000,
                }],
            )
            .unwrap();
        // Second 59: both may dispatch.
        assert!(service
            .with_spend_authority_at(&to_a, || now + 59, || ())
            .is_ok());
        // Second 61: A's envelope is over; B's grant time does not carry A.
        assert!(matches!(
            service.with_spend_authority_at(&to_a, || now + 61, || ()),
            Err(BudgetRefusal::NoGrant)
        ));
        assert!(service
            .with_spend_authority_at(&to_b, || now + 61, || ())
            .is_ok());
        // And past B's deadline, B stops too.
        assert!(matches!(
            service.with_spend_authority_at(&to_b, || now + 3601, || ()),
            Err(BudgetRefusal::NoGrant)
        ));
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;
    use crate::spend_budget::{BudgetRefusal, Charge};

    /// Review #146 delta: the dispatch deadline is judged at the moment the
    /// lock is held, not when the caller arrived. The clock runs only after
    /// the lock is acquired (it would deadlock re-locking otherwise), and a
    /// clock read then that is past the deadline refuses.
    #[test]
    fn the_dispatch_clock_is_read_under_the_pairing_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let service = PairingService::open(tmp.path(), "f".repeat(32), true)
            .unwrap()
            .with_owner_console(Box::new(std::io::sink()))
            .without_stdout_code();
        let reservation = crate::spend_budget::Reservation {
            id: "r".into(),
            client_id: "c".into(),
            op_id: "op".into(),
            charges: vec![Charge {
                recipient: "a".repeat(64),
                amount_msat: 1,
            }],
        };
        let held = std::cell::Cell::new(false);
        let out = service.with_spend_authority_at(
            &reservation,
            || {
                // The pairing mutex is held while the clock is read.
                held.set(service.inner.try_lock().is_err());
                0
            },
            || (),
        );
        assert!(
            held.get(),
            "the clock must be sampled while holding the lock"
        );
        assert!(matches!(out, Err(BudgetRefusal::NoGrant)));
    }
}

#[cfg(test)]
mod refusal_reason_tests {
    use super::super::{PairingError, PairingRefusal};

    #[test]
    fn every_pairing_error_has_its_own_refusal_reason() {
        let samples = [
            PairingError::Closed,
            PairingError::TooManyPending,
            PairingError::UnknownPending,
            PairingError::BadProof,
            PairingError::Malformed("x".into()),
            PairingError::UnknownClient,
            PairingError::PairingInvalid("x".into()),
            PairingError::NotGrantable("x".into()),
            PairingError::UnknownOperation,
            PairingError::ConfirmationMismatch,
            PairingError::WrongOwnerCode(1),
            PairingError::ConfirmationLost,
            PairingError::DeviceApprovalsDisabled(super::SEED_NOT_ENCRYPTED),
            PairingError::ShortCodesOff,
            PairingError::Expired,
            PairingError::NotApproved,
            PairingError::BindingMismatch,
            PairingError::OwnerChannelUnavailable,
            PairingError::OwnerApprovalUnavailable,
            PairingError::Io("x".into()),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for error in samples {
            let reason = PairingRefusal::from(error).reason;
            assert!(seen.insert(reason), "duplicate refusal reason {reason}");
            assert_ne!(reason, "pairing_refused");
        }
        assert_eq!(seen.len(), 20);
    }
}
