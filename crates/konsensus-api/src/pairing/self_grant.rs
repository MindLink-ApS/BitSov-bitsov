//! Owner-present self grant: on a box with exactly one owner device, that
//! device approves its own daily spend budget with its biometric key, inside a
//! node-enforced ceiling.
//!
//! This is a separate, narrow request kind. It never lifts the "approve on a
//! different device" rule of owner approval v1 ([`super::approval`]): the
//! message has its own domain, pending requests live in their own map, and the
//! grant carries its own receipt.
//!
//! Offered only when the node runs with explicit local owner authority
//! (`--local-owner-device`, the box's own app on the same computer) and device
//! approvals are on. The token alone can only ask; the grant needs a signature
//! by the pairing's single enrolled owner device key over the node's own
//! message bytes. Eligibility is checked again when the signature arrives.
use super::{device, DeviceKey, Inner, PairingError, PairingService, SpendGrant};
use crate::auth::Scope;
use crate::spend_budget::{GrantBudget, GrantTerms};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::time::Instant;

/// Advertised in `/api/v1/status` `api_capabilities` while self grants can be
/// offered on this node run.
pub const CAPABILITY: &str = "owner_present_spend_grant_v1";
/// Most all self grants of any 24 hours may add up to, in millisatoshis.
pub const DEFAULT_CEILING_MSAT: u64 = 2_500_000;
/// Most one payment under a self grant may carry, in millisatoshis. Messages
/// still keep the node's own messaging cap.
pub const DEFAULT_PER_PAYMENT_MSAT: u64 = 50_000;
/// No self grant within this long of any owner device key change.
pub const COOLDOWN_SECS: i64 = 3 * 86_400;
/// The rolling window the ceiling counts over.
pub const CEILING_WINDOW_SECS: i64 = 86_400;
/// How long a request can be approved.
const TTL: i64 = 300;
/// Ledger records are kept this long (the window plus a margin).
const LEDGER_KEEP_SECS: i64 = 2 * CEILING_WINDOW_SECS;
/// Most self grants inside one ceiling window. At this many the node refuses
/// new ones until older ones leave the window: a record that still counts
/// toward the ceiling is never dropped to make room.
const LEDGER_MAX: usize = 256;
const DOMAIN: &str = "bitsov-owner-present-grant-v1";

/// The node's limits for self grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelfGrantLimits {
    /// Total over any 24 hours, msat.
    pub ceiling_msat: u64,
    /// Per payment, msat.
    pub per_payment_max_msat: u64,
}

impl Default for SelfGrantLimits {
    fn default() -> Self {
        Self {
            ceiling_msat: DEFAULT_CEILING_MSAT,
            per_payment_max_msat: DEFAULT_PER_PAYMENT_MSAT,
        }
    }
}

/// The set of owner device keys the node last saw, and when it last changed.
/// `None` in the pairing file means "written before this was tracked".
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OwnerKeyHistory {
    /// Key ids of the enrolled owner device keys.
    pub keys: BTreeSet<String>,
    /// Unix seconds of the last change, if any since the identity was made.
    pub changed_at: Option<i64>,
}

/// Provenance the bootstrap commit writes for the key enrolled together with a
/// new identity (see `install_first_run_device_key`).
const FIRST_RUN_ENROLLMENT: &str = "local_first_run";

/// Record a change in the owner key set. The key enrolled together with a brand
/// new identity is the starting point, not a change; any other addition or
/// removal is. A store from before this existed counts as changed now when it
/// holds keys, so an upgraded box starts with a cooldown rather than without.
pub(super) fn note_owner_keys(file: &mut super::PairingFile, now: i64) -> bool {
    let current: BTreeSet<String> = file.device_keys.iter().map(|k| k.key_id.clone()).collect();
    match &mut file.owner_keys {
        None => {
            let changed_at = (!current.is_empty()).then_some(now);
            file.owner_keys = Some(OwnerKeyHistory {
                keys: current,
                changed_at,
            });
            true
        }
        Some(history) if history.keys != current => {
            let first_run = history.keys.is_empty()
                && file.device_keys.len() == 1
                && file.device_keys[0].enrolled_by == FIRST_RUN_ENROLLMENT;
            if !first_run {
                history.changed_at = Some(now);
            }
            history.keys = current;
            true
        }
        Some(_) => false,
    }
}

/// One self grant in the last two days: the ceiling's ledger and the
/// requester's audit list. Public data only.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelfGrantRecord {
    /// The request it approved.
    pub op_id: String,
    /// Requesting pairing.
    pub client_id: String,
    /// The owner device key that signed.
    pub key_id: String,
    /// Unix seconds it was approved.
    pub granted_at: i64,
    /// Unix seconds its window ends.
    pub expires_at: i64,
    /// Total budget, msat.
    pub budget_msat: u64,
    /// Per payment, msat.
    pub per_call_max_msat: u64,
}

/// What the app asks for. No recipient: a self grant is for any contact,
/// bounded by its budget, the per-payment limit and the ceiling.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SelfGrantTerms {
    /// Total budget, msat.
    pub budget_msat: u64,
    /// Per payment, msat.
    pub per_call_max_msat: u64,
    /// Window from approval, seconds (at most 24 h).
    pub window_secs: i64,
}

impl SelfGrantTerms {
    fn grant_terms(&self) -> Result<GrantTerms, SelfGrantRefusal> {
        GrantTerms::new(self.budget_msat)
            .per_call(self.per_call_max_msat)
            .for_secs(self.window_secs)
            .normalized()
            .map_err(|_| SelfGrantRefusal::Invalid)
    }
}

/// Node-issued exact terms. Every binding field comes from the node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelfGrantOperation {
    /// Server-issued operation id.
    pub op_id: String,
    /// Node fingerprint at creation.
    pub node: String,
    /// Requesting pairing.
    pub client_id: String,
    /// The pairing's single owner device key, which must sign.
    pub key_id: String,
    /// Pairing epoch.
    pub epoch: u64,
    /// Total budget, msat.
    pub budget_msat: u64,
    /// Per payment, msat.
    pub per_call_max_msat: u64,
    /// Window from approval, seconds.
    pub window_secs: i64,
    /// Server-generated 16-byte nonce, hex.
    pub nonce: String,
    /// Approval deadline, unix seconds.
    pub expires_at: i64,
}

impl SelfGrantOperation {
    /// UTF-8 bytes the owner is shown and signs, without a trailing newline.
    pub fn message(&self) -> String {
        format!(
            "{DOMAIN}\nkind:spend_grant\nmessage_version:1\nnode:{}\nclient:{}\ndevice:{}\nepoch:{}\nop:{}\nbudget_msat:{}\nper_call_max_msat:{}\nwindow_secs:{}\nrecipient:-\nexpires_at:{}\nnonce:{}",
            self.node,
            self.client_id,
            self.key_id,
            self.epoch,
            self.op_id,
            self.budget_msat,
            self.per_call_max_msat,
            self.window_secs,
            self.expires_at,
            self.nonce
        )
    }
    fn terms(&self) -> SelfGrantTerms {
        SelfGrantTerms {
            budget_msat: self.budget_msat,
            per_call_max_msat: self.per_call_max_msat,
            window_secs: self.window_secs,
        }
    }
}

/// A read conveys no authority.
#[derive(Debug, Clone, Serialize)]
pub struct SelfGrantView {
    /// Node-issued exact terms.
    #[serde(flatten)]
    pub operation: SelfGrantOperation,
    /// Exact bytes the owner is shown and signs.
    pub approval_message: String,
    /// pending, consumed, or expired.
    pub status: &'static str,
}

#[derive(Clone)]
pub(super) struct Pending {
    pub(super) operation: SelfGrantOperation,
    created: Instant,
    consumed: bool,
}

impl Pending {
    fn live(&self, now: i64) -> bool {
        self.operation.expires_at > now && self.created.elapsed().as_secs() < TTL as u64
    }
    fn view(&self) -> SelfGrantView {
        SelfGrantView {
            operation: self.operation.clone(),
            approval_message: self.operation.message(),
            status: if self.consumed {
                "consumed"
            } else if self.live(chrono::Utc::now().timestamp()) {
                "pending"
            } else {
                "expired"
            },
        }
    }
}

/// Whether, and how much, this pairing may approve for itself right now.
#[derive(Debug, Clone, Serialize)]
pub struct SelfGrantStatus {
    /// A request would be accepted now.
    pub available: bool,
    /// Stable refusal code when not available.
    pub reason: Option<&'static str>,
    /// Total over any 24 hours, msat.
    pub ceiling_msat: u64,
    /// Per payment, msat.
    pub per_payment_max_msat: u64,
    /// Self grants of the last 24 hours, msat.
    pub used_msat: u64,
    /// What a new self grant could still ask for, msat.
    pub available_msat: u64,
    /// When the key-change cooldown ends, if it applies.
    pub cooldown_until: Option<i64>,
    /// Enrolled owner device keys on this box.
    pub owner_device_count: usize,
    /// This pairing's self grants of the last two days, newest first.
    pub recent: Vec<SelfGrantRecord>,
}

/// Why a self grant was refused. `code()` is the stable reason.
#[derive(Debug, thiserror::Error)]
pub enum SelfGrantRefusal {
    /// This node run does not offer self grants (no local owner authority).
    #[error(
        "approving on this device is not offered by this node; approve on the node's computer"
    )]
    Unavailable,
    /// Device approvals are off node-wide; the stable reason code.
    #[error("{}", device::device_approvals_off_message(.0))]
    Off(&'static str),
    /// Not exactly one owner device key, or it is not this pairing's.
    #[error("this box has another owner device; approve on that device")]
    NotSingleOwner,
    /// An owner device key changed less than three days ago.
    #[error(
        "an owner device changed recently; approve on the node's computer until the cooldown ends"
    )]
    KeyCooldown {
        /// Unix seconds the cooldown ends.
        until: i64,
    },
    /// Above the 24-hour ceiling or the per-payment limit.
    #[error(
        "this is above the limit for approving on this device; approve it on the node's computer"
    )]
    OverCeiling,
    /// A self grant is still live.
    #[error("an approved amount is still running; wait until it ends")]
    Live,
    /// The request is unknown to this pairing, used, or past its deadline.
    #[error("the request expired or was already used; ask again")]
    Expired,
    /// The signature does not verify for this request and key.
    #[error("the device signature did not verify for this request")]
    Signature,
    /// The terms are malformed.
    #[error("invalid self grant terms")]
    Invalid,
    /// Pairing, rate or storage refusal.
    #[error(transparent)]
    Pairing(#[from] PairingError),
}

impl SelfGrantRefusal {
    /// Stable reason code for apps.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unavailable => "owner_present_unavailable",
            Self::Off(reason) => reason,
            Self::NotSingleOwner => "approval_not_single_owner",
            Self::KeyCooldown { .. } => "approval_key_cooldown",
            Self::OverCeiling => "approval_over_ceiling",
            Self::Live => "approval_self_grant_live",
            Self::Expired => "approval_expired",
            Self::Signature => "approval_signature",
            Self::Invalid => "approval_invalid",
            Self::Pairing(PairingError::TooManyPending) => "approval_rate_limited",
            Self::Pairing(PairingError::Io(_)) => "approval_unsaved",
            Self::Pairing(_) => "approval_forbidden",
        }
    }
}

/// Persisted evidence that the owner signed these exact terms on the single
/// owner device. Never logged or returned by status reads.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelfGrantReceipt {
    operation: SelfGrantOperation,
    approver: DeviceKey,
    signature: String,
}

impl SelfGrantReceipt {
    /// Re-verified whenever the grant is used: the owner root attests the key,
    /// the key signed the node's message, and the grant is exactly those terms.
    pub(super) fn verifies(&self, service: &PairingService, grant: &SpendGrant) -> bool {
        let op = &self.operation;
        let key = &self.approver;
        let Some(root) = service.owner_approval_key.as_ref() else {
            return false;
        };
        let signed = || -> Result<(), PairingError> {
            device::verify_owner_approval(
                root,
                &device::owner_approval_message(
                    &op.node,
                    &key.client_pubkey,
                    key.epoch,
                    &key.public_key,
                ),
                &key.owner_approval,
            )?;
            let public = device::parse_public_key(&key.public_key)?;
            if device::key_id_for(&public) != key.key_id {
                return Err(PairingError::BindingMismatch);
            }
            device::verify_p256(&public, op.message().as_bytes(), &self.signature)
        };
        let Some(budget) = &grant.budget else {
            return false;
        };
        signed().is_ok()
            && key.key_id == op.key_id
            && key.client_id == op.client_id
            && key.epoch == op.epoch
            && super::client_id_from_pubkey(&key.client_pubkey) == key.client_id
            && grant.owner_approval.is_none()
            && grant.client_id == op.client_id
            && grant.epoch == op.epoch
            && grant.identity_fingerprint == op.node
            && grant.op_id == op.op_id
            && grant.granted_by == format!("device:{}", key.key_id)
            && grant.scopes == [Scope::Spend]
            && grant.granted_at < op.expires_at
            && grant.granted_at >= op.expires_at - TTL
            && grant.granted_at.checked_add(op.window_secs) == Some(grant.expires_at)
            && op.budget_msat <= DEFAULT_CEILING_MSAT
            && op.per_call_max_msat <= DEFAULT_PER_PAYMENT_MSAT
            && budget.budget_msat == op.budget_msat
            && budget.per_call_max_msat == op.per_call_max_msat
            && budget.breakers == crate::spend_budget::BreakerLimits::default()
            && budget.payee_allowlist.is_none()
            && !budget.allow_liquidity_fees
            && !budget.recipients_only
            // A later first-contact approval may only add narrower caps.
            && budget
                .per_recipient_msat
                .values()
                .all(|cap| *cap <= op.budget_msat)
    }
}

impl PairingService {
    /// Whether this node run can offer self grants at all.
    pub fn self_grant_offered(&self) -> bool {
        self.local_owner_device
            && self.device_authority_off.is_none()
            && self.owner_approval_key.is_some()
    }

    fn self_grant_mode(&self) -> Result<(), SelfGrantRefusal> {
        if !self.local_owner_device {
            return Err(SelfGrantRefusal::Unavailable);
        }
        if let Some(reason) = self.device_authority_off {
            return Err(SelfGrantRefusal::Off(reason));
        }
        if self.owner_approval_key.is_none() {
            return Err(SelfGrantRefusal::Off(device::OWNER_KEY_UNAVAILABLE));
        }
        Ok(())
    }

    /// Owner device keys whose owner attestation verifies, by key id.
    fn valid_owner_keys(&self, inner: &Inner) -> Vec<DeviceKey> {
        let mut seen = BTreeSet::new();
        inner
            .file
            .device_keys
            .iter()
            .filter(|k| {
                device::parse_public_key(&k.public_key)
                    .is_ok_and(|raw| device::key_id_for(&raw) == k.key_id)
                    && self
                        .intent_key(inner, &k.client_id, k.epoch, &k.key_id)
                        .is_ok()
            })
            .filter(|k| seen.insert(k.key_id.clone()))
            .cloned()
            .collect()
    }

    fn self_grant_used(inner: &Inner, now: i64) -> u64 {
        inner
            .file
            .self_grants
            .iter()
            .filter(|r| r.granted_at > now - CEILING_WINDOW_SECS)
            .map(|r| r.budget_msat)
            .fold(0, u64::saturating_add)
    }

    /// Everything but the terms: node mode, pairing, single owner, cooldown and
    /// no live self grant. Returns the key that must sign.
    fn self_grant_eligible(
        &self,
        inner: &Inner,
        client_id: &str,
        epoch: u64,
        now: i64,
    ) -> Result<DeviceKey, SelfGrantRefusal> {
        self.self_grant_mode()?;
        self.approval_client(inner, client_id, epoch)?;
        let keys = self.valid_owner_keys(inner);
        let [key] = keys.as_slice() else {
            return Err(SelfGrantRefusal::NotSingleOwner);
        };
        if key.client_id != client_id || key.epoch != epoch {
            return Err(SelfGrantRefusal::NotSingleOwner);
        }
        match &inner.file.owner_keys {
            Some(history) => {
                if let Some(at) = history.changed_at {
                    if now < at.saturating_add(COOLDOWN_SECS) {
                        return Err(SelfGrantRefusal::KeyCooldown {
                            until: at.saturating_add(COOLDOWN_SECS),
                        });
                    }
                }
            }
            None => {
                return Err(SelfGrantRefusal::KeyCooldown {
                    until: now.saturating_add(COOLDOWN_SECS),
                })
            }
        }
        if inner
            .file
            .grants
            .iter()
            .any(|g| g.self_approval.is_some() && g.is_live(now))
        {
            return Err(SelfGrantRefusal::Live);
        }
        Ok(key.clone())
    }

    fn self_grant_fits(
        &self,
        inner: &Inner,
        terms: &SelfGrantTerms,
        now: i64,
    ) -> Result<(), SelfGrantRefusal> {
        terms.grant_terms()?;
        let in_window = inner
            .file
            .self_grants
            .iter()
            .filter(|r| r.granted_at > now - CEILING_WINDOW_SECS)
            .count();
        if in_window >= LEDGER_MAX {
            return Err(PairingError::TooManyPending.into());
        }
        let limits = self.self_grant_limits;
        let used = Self::self_grant_used(inner, now);
        if terms.per_call_max_msat > limits.per_payment_max_msat
            || terms
                .budget_msat
                .checked_add(used)
                .is_none_or(|total| total > limits.ceiling_msat)
        {
            return Err(SelfGrantRefusal::OverCeiling);
        }
        Ok(())
    }

    /// Eligibility, room left and this pairing's recent self grants.
    pub fn self_grant_status(
        &self,
        client_id: &str,
        epoch: u64,
    ) -> Result<SelfGrantStatus, SelfGrantRefusal> {
        let inner = self.lock();
        self.approval_client(&inner, client_id, epoch)?;
        let now = chrono::Utc::now().timestamp();
        let limits = self.self_grant_limits;
        let used = Self::self_grant_used(&inner, now);
        let eligible = self.self_grant_eligible(&inner, client_id, epoch, now);
        let mut recent: Vec<_> = inner
            .file
            .self_grants
            .iter()
            .filter(|r| r.client_id == client_id)
            .cloned()
            .collect();
        recent.sort_by_key(|r| std::cmp::Reverse(r.granted_at));
        let room = limits.ceiling_msat.saturating_sub(used);
        let reason = match &eligible {
            Err(refusal) => Some(refusal.code()),
            Ok(_) if room == 0 => Some(SelfGrantRefusal::OverCeiling.code()),
            Ok(_) => None,
        };
        Ok(SelfGrantStatus {
            available: reason.is_none(),
            reason,
            ceiling_msat: limits.ceiling_msat,
            per_payment_max_msat: limits.per_payment_max_msat,
            used_msat: used,
            available_msat: room,
            cooldown_until: match eligible {
                Err(SelfGrantRefusal::KeyCooldown { until }) => Some(until),
                _ => None,
            },
            owner_device_count: self.valid_owner_keys(&inner).len(),
            recent,
        })
    }

    /// Creates a proposal only: never writes a grant.
    pub fn request_self_grant(
        &self,
        client_id: &str,
        epoch: u64,
        terms: SelfGrantTerms,
    ) -> Result<SelfGrantView, SelfGrantRefusal> {
        let mut inner = self.lock();
        let now = chrono::Utc::now().timestamp();
        let key = self.self_grant_eligible(&inner, client_id, epoch, now)?;
        self.self_grant_fits(&inner, &terms, now)?;
        inner.self_grant_pending.retain(|_, p| p.live(now));
        if inner
            .self_grant_pending
            .values()
            .filter(|p| !p.consumed && p.operation.client_id == client_id)
            .count()
            >= 3
        {
            return Err(PairingError::TooManyPending.into());
        }
        let mut nonce = [0u8; 16];
        rand::rng().fill_bytes(&mut nonce);
        let operation = SelfGrantOperation {
            op_id: uuid::Uuid::new_v4().to_string(),
            node: inner.identity_fingerprint.clone(),
            client_id: client_id.into(),
            key_id: key.key_id,
            epoch,
            budget_msat: terms.budget_msat,
            per_call_max_msat: terms.per_call_max_msat,
            window_secs: terms.window_secs,
            nonce: hex::encode(nonce),
            expires_at: now + TTL,
        };
        let pending = Pending {
            operation,
            created: Instant::now(),
            consumed: false,
        };
        let view = pending.view();
        inner
            .self_grant_pending
            .insert(view.operation.op_id.clone(), pending);
        Ok(view)
    }

    /// Only the requester may read its own request.
    pub fn self_grant_view(
        &self,
        client_id: &str,
        epoch: u64,
        op_id: &str,
    ) -> Result<SelfGrantView, SelfGrantRefusal> {
        let inner = self.lock();
        self.approval_client(&inner, client_id, epoch)?;
        inner
            .self_grant_pending
            .get(op_id)
            .filter(|p| p.operation.client_id == client_id && p.operation.epoch == epoch)
            .map(Pending::view)
            .ok_or(SelfGrantRefusal::Expired)
    }

    /// Verifies, re-checks eligibility, writes and consumes under one lock.
    pub fn approve_self_grant(
        &self,
        client_id: &str,
        epoch: u64,
        op_id: &str,
        key_id: &str,
        signature: &str,
    ) -> Result<SelfGrantView, SelfGrantRefusal> {
        let mut inner = self.lock();
        let now = chrono::Utc::now().timestamp();
        // Re-evaluated now, never carried over from the request.
        let key = self.self_grant_eligible(&inner, client_id, epoch, now)?;
        let pending = inner
            .self_grant_pending
            .get(op_id)
            .filter(|p| p.operation.client_id == client_id && p.operation.epoch == epoch)
            .cloned()
            .ok_or(SelfGrantRefusal::Expired)?;
        if pending.consumed || !pending.live(now) {
            return Err(SelfGrantRefusal::Expired);
        }
        let op = &pending.operation;
        if op.node != inner.identity_fingerprint || op.key_id != key.key_id || key_id != key.key_id
        {
            return Err(SelfGrantRefusal::Signature);
        }
        let public = device::parse_public_key(&key.public_key)?;
        device::verify_p256(&public, op.message().as_bytes(), signature)
            .map_err(|_| SelfGrantRefusal::Signature)?;
        let terms = op.terms();
        self.self_grant_fits(&inner, &terms, now)?;
        let budget = GrantBudget::from_terms(&terms.grant_terms()?);
        let mut grant = SpendGrant {
            op_id: op.op_id.clone(),
            client_id: op.client_id.clone(),
            scopes: vec![Scope::Spend],
            granted_at: now,
            expires_at: now + op.window_secs,
            identity_fingerprint: op.node.clone(),
            epoch: op.epoch,
            granted_by: format!("device:{}", key.key_id),
            budget: Some(budget),
            owner_approval: None,
            self_approval: Some(SelfGrantReceipt {
                operation: op.clone(),
                approver: key.clone(),
                signature: signature.into(),
            }),
            ended: None,
        };
        let record = SelfGrantRecord {
            op_id: op.op_id.clone(),
            client_id: op.client_id.clone(),
            key_id: key.key_id.clone(),
            granted_at: now,
            expires_at: grant.expires_at,
            budget_msat: op.budget_msat,
            per_call_max_msat: op.per_call_max_msat,
        };
        let before = inner.file.clone();
        inner.file.replace_grants(&mut grant, self.call_continuity);
        inner.file.grants.push(grant);
        inner
            .file
            .self_grants
            .retain(|r| r.granted_at > now - LEDGER_KEEP_SECS);
        // Only records past the ceiling window may go; the cap above keeps the
        // window itself bounded.
        while inner.file.self_grants.len() >= LEDGER_MAX
            && inner
                .file
                .self_grants
                .first()
                .is_some_and(|r| r.granted_at <= now - CEILING_WINDOW_SECS)
        {
            inner.file.self_grants.remove(0);
        }
        inner.file.self_grants.push(record);
        if let Err(e) = self.persist(&mut inner.file) {
            inner.file = before;
            return Err(e.into());
        }
        let pending = inner
            .self_grant_pending
            .get_mut(op_id)
            .expect("locked operation");
        pending.consumed = true;
        Ok(pending.view())
    }
}

/// Process-local pending self-grant requests. A restart drops them all.
pub(super) type PendingSelfGrants = HashMap<String, Pending>;
