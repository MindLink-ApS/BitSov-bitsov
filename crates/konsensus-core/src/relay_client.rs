//! Signed relay discovery and the recipient's bounded pull state.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use ed25519_dalek::Signature;
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::{identity::NodeIdentity, MessageId, NodeId};

pub const STATUS_CAPABILITY: &str = "relay_status_v1";
pub const STATUS_DOMAIN: &[u8] = b"bitsov-relay-binding-status/v1";
pub const MAX_TTL_SECS: u32 = 86_400;
pub const MIN_TTL_SECS: u32 = 1800;
const POINTER_DOMAIN: &[u8] = b"bitsov-relay-pointer/v1";

pub fn supports_status(capabilities: &[String]) -> bool {
    let custom = format!("Custom(\"{STATUS_CAPABILITY}\")");
    capabilities
        .iter()
        .any(|capability| capability == STATUS_CAPABILITY || capability == &custom)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayPointer {
    #[serde(deserialize_with = "crate::wire_json::strings::string_value::<_, _, 64>")]
    pub recipient: NodeId,
    #[serde(deserialize_with = "crate::wire_json::strings::string_value::<_, _, 64>")]
    pub relay: NodeId,
    pub binding_id: [u8; 16],
    #[serde(deserialize_with = "signature_bytes")]
    pub signature: Vec<u8>,
}

impl RelayPointer {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = POINTER_DOMAIN.to_vec();
        bytes.extend(self.recipient.as_bytes());
        bytes.extend(self.relay.as_bytes());
        bytes.extend(self.binding_id);
        bytes
    }

    pub fn sign(identity: &NodeIdentity, relay: NodeId, binding_id: [u8; 16]) -> Self {
        let mut pointer = Self {
            recipient: *identity.node_id(),
            relay,
            binding_id,
            signature: Vec::new(),
        };
        pointer.signature = identity.sign(&pointer.signing_bytes()).to_bytes().to_vec();
        pointer
    }

    pub fn verify(&self, owner: &NodeId) -> bool {
        self.recipient == *owner && verify(owner, &self.signing_bytes(), &self.signature)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingStatus {
    #[serde(deserialize_with = "crate::wire_json::strings::string_value::<_, _, 64>")]
    pub recipient: NodeId,
    #[serde(deserialize_with = "crate::wire_json::strings::string_value::<_, _, 64>")]
    pub relay: NodeId,
    pub binding_id: [u8; 16],
    pub ttl_max_secs: u32,
    pub quota_bytes: u64,
    pub held_bytes: u64,
    pub issued_at: u64,
    #[serde(deserialize_with = "signature_bytes")]
    pub signature: Vec<u8>,
}

impl BindingStatus {
    /// Domain tag, two raw node ids, binding id, then unsigned big-endian integers.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = STATUS_DOMAIN.to_vec();
        bytes.extend(self.recipient.as_bytes());
        bytes.extend(self.relay.as_bytes());
        bytes.extend(self.binding_id);
        bytes.extend(self.ttl_max_secs.to_be_bytes());
        bytes.extend(self.quota_bytes.to_be_bytes());
        bytes.extend(self.held_bytes.to_be_bytes());
        bytes.extend(self.issued_at.to_be_bytes());
        bytes
    }

    pub fn sign(
        identity: &NodeIdentity,
        pointer: &RelayPointer,
        ttl_max_secs: u32,
        quota_bytes: u64,
        held_bytes: u64,
        issued_at: u64,
    ) -> Self {
        let mut status = Self {
            recipient: *identity.node_id(),
            relay: pointer.relay,
            binding_id: pointer.binding_id,
            ttl_max_secs,
            quota_bytes,
            held_bytes,
            issued_at,
            signature: Vec::new(),
        };
        status.signature = identity.sign(&status.signing_bytes()).to_bytes().to_vec();
        status
    }

    pub fn verify(&self) -> bool {
        verify(&self.recipient, &self.signing_bytes(), &self.signature)
    }

    pub fn validate(
        &self,
        pointer: &RelayPointer,
        envelope_bytes: u64,
        now: u64,
    ) -> Result<(), &'static str> {
        self.validate_inner(pointer, envelope_bytes, now, MIN_TTL_SECS)
    }

    #[cfg(feature = "test-support")]
    pub fn validate_for_test(
        &self,
        pointer: &RelayPointer,
        envelope_bytes: u64,
        now: u64,
        minimum_ttl_secs: u32,
    ) -> Result<(), &'static str> {
        self.validate_inner(pointer, envelope_bytes, now, minimum_ttl_secs)
    }

    fn validate_inner(
        &self,
        pointer: &RelayPointer,
        envelope_bytes: u64,
        now: u64,
        minimum_ttl_secs: u32,
    ) -> Result<(), &'static str> {
        if !pointer.verify(&pointer.recipient) || !self.verify() {
            return Err("relay_bad_signature");
        }
        if self.recipient != pointer.recipient
            || self.relay != pointer.relay
            || self.binding_id != pointer.binding_id
        {
            return Err("relay_wrong_binding");
        }
        if now.saturating_sub(self.issued_at) > 1800 {
            return Err("relay_stale_status");
        }
        if self.issued_at.saturating_sub(now) > 300 {
            return Err("relay_future_status");
        }
        if !(minimum_ttl_secs.max(1)..=MAX_TTL_SECS).contains(&self.ttl_max_secs) {
            return Err("relay_ttl_unavailable");
        }
        if self.held_bytes > self.quota_bytes || envelope_bytes > self.quota_bytes - self.held_bytes
        {
            return Err("relay_quota_unavailable");
        }
        Ok(())
    }
}

fn signature_bytes<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    struct Bytes;
    impl<'de> serde::de::Visitor<'de> for Bytes {
        type Value = Vec<u8>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an Ed25519 signature")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
            let mut out = Vec::new();
            while let Some(byte) = seq.next_element::<u8>()? {
                if out.len() == 64 {
                    return Err(serde::de::Error::custom("signature exceeds 64 bytes"));
                }
                out.push(byte);
            }
            Ok(out)
        }
    }
    crate::wire_json::strings::sequence(deserializer, Bytes)
}

fn verify(owner: &NodeId, bytes: &[u8], signature: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (owner.to_verifying_key(), Signature::from_slice(signature))
    else {
        return false;
    };
    key.verify_strict(bytes, &signature).is_ok()
}

/// Additional data on the existing acknowledgment carrier. Absent for older requests.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayReply {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<BindingStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnBinding {
    pub pointer: RelayPointer,
    pub ttl_max_secs: u32,
    pub quota_bytes: u64,
    pub held_bytes: u64,
    pub registered: bool,
}

/// All-in limits for automatically paid register/drain/ack/status controls.
#[derive(Debug, Clone, Copy)]
pub struct ControlLimits {
    pub per_control_msat: u64,
    pub daily_msat: u64,
}
impl Default for ControlLimits {
    fn default() -> Self {
        Self {
            per_control_msat: 10_000,
            daily_msat: 100_000,
        }
    }
}

#[derive(Default)]
pub struct ClientState {
    pub control_limits: ControlLimits,
    #[cfg(feature = "test-support")]
    pub test_min_ttl_secs: Option<u32>,
    pub enabled: bool,
    pub own: Option<OwnBinding>,
    pub pointers: HashMap<NodeId, RelayPointer>,
    retired: Vec<(u64, u32)>,
    windows: HashMap<MessageId, DrainWindow>,
    pub accepted: Vec<MessageId>,
    pub pending_acks: Vec<(NodeId, MessageId)>,
}

struct DrainWindow {
    relay: NodeId,
    generation: std::time::Instant,
    ttl_secs: u32,
    deadline_ms: u64,
    remaining: Option<u32>,
    seen: HashSet<MessageId>,
}

#[derive(Default, Serialize, Deserialize)]
pub struct ClientSnapshot {
    own: Option<OwnBinding>,
    pointers: HashMap<NodeId, RelayPointer>,
    retired: Vec<(u64, u32)>,
    accepted: Vec<MessageId>,
    pending_acks: Vec<(NodeId, MessageId)>,
}

impl ClientState {
    pub fn snapshot(&self) -> ClientSnapshot {
        ClientSnapshot {
            own: self.own.clone(),
            pointers: self.pointers.clone(),
            retired: self.retired.clone(),
            accepted: self.accepted.clone(),
            pending_acks: self.pending_acks.clone(),
        }
    }
    pub fn restore(&mut self, snapshot: ClientSnapshot) {
        self.own = snapshot.own;
        self.pointers = snapshot.pointers;
        self.retired = snapshot.retired;
        self.accepted = snapshot.accepted;
        self.pending_acks = snapshot.pending_acks;
    }
    pub fn open_binding(&mut self, pointer: RelayPointer, ttl_max_secs: u32) {
        self.own = Some(OwnBinding {
            pointer,
            ttl_max_secs: ttl_max_secs.min(MAX_TTL_SECS),
            quota_bytes: 1024 * 1024,
            held_bytes: 0,
            registered: false,
        });
    }

    pub fn close_binding(&mut self, now: u64) {
        if let Some(binding) = self.own.take() {
            self.retired.push((
                now.saturating_add(u64::from(binding.ttl_max_secs)),
                binding.ttl_max_secs,
            ));
        }
        self.windows.clear();
    }

    pub fn nonce_retention(&self, now: u64) -> u64 {
        self.own
            .iter()
            .map(|b| b.ttl_max_secs)
            .chain(
                self.retired
                    .iter()
                    .filter(|(until, _)| now < *until)
                    .map(|(_, ttl)| *ttl),
            )
            .map(|ttl| u64::from(ttl) + 300)
            .max()
            .unwrap_or(0)
            .max(3600)
    }

    pub fn retain_connection(&mut self, peer: &NodeId, generation: std::time::Instant) {
        self.windows
            .retain(|_, window| window.relay == *peer && window.generation == generation);
    }

    pub fn begin_drain(&mut self, id: MessageId, generation: std::time::Instant, now_ms: u64) {
        if !self.enabled || !self.windows.is_empty() {
            return;
        }
        if let Some(binding) = &self.own {
            self.windows.insert(
                id,
                DrainWindow {
                    relay: binding.pointer.relay,
                    generation,
                    ttl_secs: binding.ttl_max_secs,
                    deadline_ms: now_ms.saturating_add(60_000),
                    remaining: None,
                    seen: HashSet::new(),
                },
            );
        }
    }

    pub fn drain_manifest(&mut self, peer: &NodeId, id: &MessageId, count: u32, now_ms: u64) {
        if let Some(window) = self.windows.get_mut(id) {
            if window.relay != *peer {
                return;
            }
            window.remaining = Some(count.min(64));
            window.deadline_ms = now_ms.saturating_add(60_000);
            if count == 0 {
                self.windows.remove(id);
            }
        }
    }

    /// Consume one arrival from the exact connection used for this pull.
    pub fn receive_age(
        &mut self,
        peer: &NodeId,
        generation: std::time::Instant,
        id: MessageId,
        now_ms: u64,
    ) -> Option<u64> {
        if !self.enabled {
            return None;
        }
        self.windows.retain(|_, window| now_ms < window.deadline_ms);
        let (drain_id, window) = self.windows.iter_mut().find(|(_, w)| {
            w.relay == *peer && w.generation == generation && w.remaining.is_some()
        })?;
        if !window.seen.insert(id) {
            return None;
        }
        let ttl_ms = u64::from(window.ttl_secs) * 1000;
        window.deadline_ms = now_ms.saturating_add(60_000);
        let remaining = window.remaining.as_mut()?;
        *remaining = remaining.saturating_sub(1);
        if *remaining == 0 {
            let id = *drain_id;
            self.windows.remove(&id);
        }
        Some(ttl_ms)
    }

    pub fn drain_open(&mut self, now_ms: u64) -> bool {
        self.windows.retain(|_, window| now_ms < window.deadline_ms);
        !self.windows.is_empty()
    }
}

type ReplySender = oneshot::Sender<Result<RelayReply, String>>;
#[derive(Default)]
pub struct RelayClient {
    state: Mutex<ClientState>,
    pending: Mutex<HashMap<MessageId, (NodeId, ReplySender)>>,
}

impl RelayClient {
    pub fn with_state<T>(&self, f: impl FnOnce(&mut ClientState) -> T) -> T {
        f(&mut self.state.lock().expect("relay client state"))
    }
    pub fn enabled(&self) -> bool {
        self.with_state(|s| s.enabled)
    }
    pub fn request(
        &self,
        peer: NodeId,
        id: MessageId,
    ) -> Result<oneshot::Receiver<Result<RelayReply, String>>, &'static str> {
        let mut pending = self.pending.lock().expect("relay requests");
        if pending.len() >= 64 {
            return Err("relay_busy");
        }
        let (tx, rx) = oneshot::channel();
        pending.insert(id, (peer, tx));
        Ok(rx)
    }
    pub fn cancel(&self, id: &MessageId) {
        self.pending.lock().expect("relay requests").remove(id);
    }
    pub fn complete(
        &self,
        peer: &NodeId,
        id: &MessageId,
        reply: Result<RelayReply, String>,
        now_ms: u64,
    ) -> bool {
        let mut pending = self.pending.lock().expect("relay requests");
        if !pending
            .get(id)
            .is_some_and(|(expected, _)| expected == peer)
        {
            return false;
        }
        if let Ok(data) = &reply {
            if let Some(count) = data.item_count {
                self.with_state(|s| s.drain_manifest(peer, id, count, now_ms));
            }
            if let Some(bytes) = data.held_bytes {
                self.with_state(|s| {
                    if let Some(b) = &mut s.own {
                        if b.pointer.relay == *peer {
                            b.held_bytes = bytes;
                        }
                    }
                });
            }
        }
        if let Some((_, tx)) = pending.remove(id) {
            let _ = tx.send(reply);
        }
        true
    }
}

#[cfg(test)]
mod tests;
