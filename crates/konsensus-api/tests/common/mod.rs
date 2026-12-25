#![allow(unused_imports)]
// Each integration test compiles this shared fixture module independently.
#![allow(dead_code)]
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use tower::ServiceExt;

use konsensus_core::gate::PaymentGate;
use konsensus_core::identity::NodeIdentity;
use konsensus_core::traits::chain::{
    BlockHeader, ChainError, ChainProvider, FeeEstimate, TrustLevel,
};
use konsensus_core::traits::lightning::{
    Invoice, LightningError, LightningProvider, PaymentDetails, PaymentDirection, PaymentStatus,
};
use konsensus_core::traits::pricing::{PricingEngine, PricingError};
use konsensus_core::traits::transport::{MessageTransport, TransportError};
use konsensus_core::types::{MessageId, NodeId, Nonce, Recipient, RoomId};
use konsensus_core::UkmEnvelope;
use konsensus_message::PeerRegistry;
use konsensus_storage::error::StorageError;
use konsensus_storage::models::{OnboardingStateRecord, Peer, Room};
use konsensus_storage::InviteSchemaCapabilities;
use konsensus_storage::{ListCursor, MessageListQuery, Storage};

use konsensus_api::audit::AuditLog;
use konsensus_api::auth;
use konsensus_api::build_router;
use konsensus_api::rate_limit::RateLimiter;
use konsensus_api::state::AppState;

// ─── Stub: In-memory Storage ────────────────────────────────────────

/// Park one peer write to exercise handler ordering, optionally failing it.
#[derive(Default)]
pub struct PeerWriteGate {
    pub entered: tokio::sync::Notify,
    pub release: tokio::sync::Notify,
    pub fail: bool,
}

impl PeerWriteGate {
    async fn run(&self) -> Result<(), StorageError> {
        self.entered.notify_one();
        self.release.notified().await;
        if self.fail {
            Err(StorageError::Database(sqlx::Error::Protocol(
                "injected peer write failure".into(),
            )))
        } else {
            Ok(())
        }
    }
}

pub struct MemStorage {
    pub peer_upsert_gate: Mutex<Option<Arc<PeerWriteGate>>>,
    pub peer_delete_gate: Mutex<Option<Arc<PeerWriteGate>>>,
    /// Parks the next issued invite after it and its contact are stored.
    pub invite_store_gate: Mutex<Option<Arc<PeerWriteGate>>>,
    /// Parks the next invite capability check, which an issue makes after its
    /// early check for a pending invite and before it stores its own.
    pub invite_caps_gate: Mutex<Option<Arc<PeerWriteGate>>>,
    pub call_block_dispatch_gate: Mutex<Option<Arc<PeerWriteGate>>>,
    pub outbox_dispatch_gate: Mutex<Option<Arc<PeerWriteGate>>>,
    pub call_offer_dispatch_gate: Mutex<Option<Arc<PeerWriteGate>>>,
    pub fail_call_get_for: Mutex<Option<String>>,
    /// What the next reads of an invoice's claim fail with, one after the other, and the
    /// next writes of one that stands for it.
    pub fail_claim_gets: Mutex<Vec<StorageError>>,
    pub fail_call_put_for: Mutex<Option<String>>,
    /// The next write of this call lands, but reports a failure (a lost acknowledgement).
    pub lose_call_put_ack_for: Mutex<Option<String>>,
    /// Runs once, before the next read of an outbox operation.
    pub outbox_read_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pub call_get_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Parks the next read of this call, after reading it, until the gate is released.
    pub call_get_gate: Mutex<Option<(String, Arc<PeerWriteGate>)>>,
    /// Runs once, right after the next listing of pending call reservations.
    pub call_pending_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Runs once, on the next page of rows holding free-reply receipts before it is returned.
    #[allow(clippy::type_complexity)]
    pub receipt_page_hook: Mutex<Option<Box<dyn FnOnce(&mut konsensus_storage::FreeReplyReceiptPage) + Send>>>,
    /// Runs before every outbox operation write; an error fails that write.
    #[allow(clippy::type_complexity)]
    pub outbox_write_hook: Mutex<Option<Box<dyn FnMut(&konsensus_storage::OutboxOperation) -> Result<(), StorageError> + Send>>>,
    calls: Mutex<HashMap<(NodeId, String), konsensus_core::payloads::call::CallEntry>>,
    call_offers: Mutex<HashMap<(NodeId, String), MessageId>>,
    outbox: Mutex<HashMap<String, konsensus_storage::OutboxOperation>>,
    /// The channel-open / send-onchain / direct-payment operation ledger.
    operations: Mutex<HashMap<String, konsensus_storage::ChannelOpenOperation>>,
    calendar: Mutex<HashMap<String, konsensus_storage::calendar::CalendarEventRecord>>,
    messages: Mutex<HashMap<String, UkmEnvelope>>,
    /// AES-GCM-encrypted plaintext blobs keyed by message id hex (mirrors prod).
    message_plaintext: Mutex<HashMap<String, Vec<u8>>>,
    rooms: Mutex<HashMap<String, Room>>,
    room_members: Mutex<HashMap<String, Vec<NodeId>>>,
    peers: Mutex<HashMap<String, Peer>>,
    files: Mutex<HashMap<String, konsensus_storage::FileRecord>>,
    invites_issued: Mutex<HashMap<uuid::Uuid, konsensus_storage::InviteIssuedRecord>>,
    accepted_invites: Mutex<HashMap<[u8; 16], konsensus_storage::AcceptedInviteRecord>>,
    onboarding_state: Mutex<Option<OnboardingStateRecord>>,
    invite_schema_capabilities: InviteSchemaCapabilities,
    fail_next_whitelist_write: Mutex<bool>,
    fail_next_outcome_write: Mutex<bool>,
}

impl MemStorage {
    /// Move a stored call's deadline, as the clock passing it would.
    #[allow(dead_code)]
    pub fn set_call_deadline(&self, peer: &NodeId, call_id: &str, deadline_ms: u64) {
        if let Some(entry) = self.calls.lock().unwrap().get_mut(&(*peer, call_id.to_string())) {
            entry.deadline_ms = deadline_ms;
        }
    }

    /// Replace a stored call row directly, as another task's committed write would.
    #[allow(dead_code)]
    pub fn set_call(&self, peer: &NodeId, call_id: &str, entry: konsensus_core::payloads::call::CallEntry) {
        self.calls.lock().unwrap().insert((*peer, call_id.to_string()), entry);
    }

    /// A stored call's phase, read without the async storage path (from a hook).
    #[allow(dead_code)]
    pub fn call_phase(&self, peer: &NodeId, call_id: &str) -> Option<konsensus_core::payloads::call::Phase> {
        self.calls.lock().unwrap().get(&(*peer, call_id.to_string())).map(|e| e.phase)
    }

    pub fn new() -> Self {
        Self {
            peer_upsert_gate: Mutex::new(None),
            peer_delete_gate: Mutex::new(None),
            invite_store_gate: Mutex::new(None),
            invite_caps_gate: Mutex::new(None),
            call_block_dispatch_gate: Mutex::new(None),
            outbox_dispatch_gate: Mutex::new(None),
            call_offer_dispatch_gate: Mutex::new(None),
            fail_call_get_for: Mutex::new(None),
            fail_claim_gets: Mutex::new(Vec::new()),
            fail_call_put_for: Mutex::new(None),
            lose_call_put_ack_for: Mutex::new(None),
            outbox_read_hook: Mutex::new(None),
            call_get_hook: Mutex::new(None),
            call_get_gate: Mutex::new(None),
            call_pending_hook: Mutex::new(None),
            receipt_page_hook: Mutex::new(None),
            outbox_write_hook: Mutex::new(None),
            calls: Mutex::new(HashMap::new()),
            call_offers: Mutex::new(HashMap::new()),
            outbox: Mutex::new(HashMap::new()),
            operations: Mutex::new(HashMap::new()),
            calendar: Mutex::new(HashMap::new()),
            messages: Mutex::new(HashMap::new()),
            message_plaintext: Mutex::new(HashMap::new()),
            rooms: Mutex::new(HashMap::new()),
            room_members: Mutex::new(HashMap::new()),
            peers: Mutex::new(HashMap::new()),
            files: Mutex::new(HashMap::new()),
            invites_issued: Mutex::new(HashMap::new()),
            accepted_invites: Mutex::new(HashMap::new()),
            onboarding_state: Mutex::new(None),
            invite_schema_capabilities: InviteSchemaCapabilities::v2_ready_default(),
            fail_next_whitelist_write: Mutex::new(false),
            fail_next_outcome_write: Mutex::new(false),
        }
    }

    pub fn new_v1_only() -> Self {
        Self {
            invite_schema_capabilities: InviteSchemaCapabilities::not_ready(),
            ..Self::new()
        }
    }

    /// The next `record_channel_open_outcome` fails with a storage error.
    pub fn fail_next_outcome_write(&self) {
        *self.fail_next_outcome_write.lock().unwrap() = true;
    }

    pub fn fail_next_whitelist_write(&self) {
        *self.fail_next_whitelist_write.lock().unwrap() = true;
    }
}

#[async_trait]
impl Storage for MemStorage {
    async fn call_get(
        &self,
        peer: &NodeId,
        call_id: &str,
    ) -> Result<Option<konsensus_core::payloads::call::CallEntry>, StorageError> {
        let hook = self.call_get_hook.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        if self.fail_call_get_for.lock().unwrap().as_deref() == Some(call_id) {
            return Err(StorageError::Serialization(
                "injected call read failure".into(),
            ));
        }
        let read = self
            .calls
            .lock()
            .unwrap()
            .get(&(*peer, call_id.to_owned()))
            .cloned();
        let gate = {
            let mut gate = self.call_get_gate.lock().unwrap();
            if gate.as_ref().is_some_and(|(id, _)| id == call_id) { gate.take() } else { None }
        };
        if let Some((_, gate)) = gate {
            // Parked after the read: the caller gets the row as it was then.
            gate.run().await?;
        }
        Ok(read)
    }

    async fn call_put(
        &self,
        peer: &NodeId,
        call_id: &str,
        entry: &konsensus_core::payloads::call::CallEntry,
    ) -> Result<(), StorageError> {
        if self.fail_call_put_for.lock().unwrap().as_deref() == Some(call_id) {
            return Err(StorageError::Serialization(
                "injected call write failure".into(),
            ));
        }
        self.calls
            .lock()
            .unwrap()
            .insert((*peer, call_id.to_owned()), entry.clone());
        let lost = {
            let mut lose = self.lose_call_put_ack_for.lock().unwrap();
            if lose.as_deref() == Some(call_id) { lose.take() } else { None }
        };
        if lost.is_some() {
            return Err(StorageError::Serialization("injected lost call write acknowledgement".into()));
        }
        Ok(())
    }

    /// No admission holds in memory: the grant alone, with the same fault hook.
    async fn call_commit_admitted(
        &self,
        peer: &NodeId,
        call_id: &str,
        entry: &konsensus_core::payloads::call::CallEntry,
        _id: &MessageId,
    ) -> Result<(), StorageError> {
        self.call_put(peer, call_id, entry).await
    }

    async fn call_offer_bind(&self, peer: &NodeId, call_id: &str, offer: &MessageId) -> Result<(), StorageError> {
        let key = (*peer, call_id.to_owned());
        if !self.calls.lock().unwrap().get(&key).is_some_and(|e| e.side == konsensus_core::payloads::call::Side::Caller) {
            return Err(StorageError::Conversion("no caller call row to bind its offer to".into()));
        }
        self.call_offers.lock().unwrap().insert(key, *offer);
        Ok(())
    }

    async fn call_offer(&self, peer: &NodeId, call_id: &str) -> Result<Option<MessageId>, StorageError> {
        Ok(self.call_offers.lock().unwrap().get(&(*peer, call_id.to_owned())).copied())
    }

    async fn call_delete(&self, peer: &NodeId, call_id: &str) -> Result<(), StorageError> {
        self.calls
            .lock()
            .unwrap()
            .remove(&(*peer, call_id.to_owned()));
        Ok(())
    }

    async fn call_counts(
        &self,
        peer: &NodeId,
        now: u64,
    ) -> Result<konsensus_core::payloads::call::CallCounts, StorageError> {
        use konsensus_core::payloads::call::{CallCounts, Phase};
        let mut counts = CallCounts::default();
        for ((p, _), entry) in self.calls.lock().unwrap().iter() {
            let Some(entry) = entry.clone().at(now) else {
                continue;
            };
            if entry.pending.is_some() || entry.phase != Phase::Ended {
                counts.open_total += 1;
                counts.open_peer += u64::from(p == peer);
            } else {
                counts.burned_total += 1;
                counts.burned_peer += u64::from(p == peer);
            }
        }
        Ok(counts)
    }

    async fn call_live(
        &self,
    ) -> Result<Vec<(NodeId, String, konsensus_core::payloads::call::CallEntry)>, StorageError>
    {
        Ok(self
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, e)| e.phase != konsensus_core::payloads::call::Phase::Ended)
            .map(|((peer, id), entry)| (*peer, id.clone(), entry.clone()))
            .collect())
    }

    async fn call_pending(
        &self,
    ) -> Result<Vec<(NodeId, String, konsensus_core::payloads::call::CallEntry)>, StorageError>
    {
        let pending = self
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, e)| e.pending.is_some())
            .map(|((peer, id), entry)| (*peer, id.clone(), entry.clone()))
            .collect();
        let hook = self.call_pending_hook.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        Ok(pending)
    }

    async fn call_with_free_reply_receipts(
        &self,
        after: Option<(&[u8], &[u8])>,
        max: u32,
    ) -> Result<konsensus_storage::FreeReplyReceiptPage, StorageError>
    {
        // Rows are held decoded in memory, so every listed row has its entry.
        // An empty receipt list here is the SQL backends' NULL column: their
        // writes store no receipts as NULL, never as an empty list, so this
        // filter and their `IS NOT NULL` list the same rows.
        let mut rows: Vec<konsensus_storage::FreeReplyReceiptRow> = self
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|((peer, id), e)| !e.free_reply_receipts.is_empty()
                && after.is_none_or(|(p, c)| (peer.to_hex().as_bytes(), id.as_bytes()) > (p, c)))
            .map(|((peer, id), entry)| (peer.to_hex(), id.clone(), Some((*peer, entry.clone()))))
            .collect();
        rows.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        rows.truncate(max as usize);
        let last_key = rows.last().map(|(p, c, _)| (p.clone().into_bytes(), c.clone().into_bytes()));
        let mut page = konsensus_storage::FreeReplyReceiptPage { scanned: rows.len(), last_key, rows };
        let hook = self.receipt_page_hook.lock().unwrap().take();
        if let Some(hook) = hook {
            hook(&mut page);
        }
        Ok(page)
    }

    async fn insert_channel_open_operation(
        &self,
        op: &konsensus_storage::ChannelOpenOperation,
    ) -> Result<bool, StorageError> {
        if op.operation_id.starts_with("beside:") {
            if let Some(error) = self.fail_claim_gets.lock().unwrap().pop() {
                return Err(error);
            }
        }
        let mut rows = self.operations.lock().unwrap();
        if rows.contains_key(&op.operation_id) {
            return Ok(false);
        }
        rows.insert(op.operation_id.clone(), op.clone());
        Ok(true)
    }
    async fn get_channel_open_operation(
        &self,
        id: &str,
    ) -> Result<Option<konsensus_storage::ChannelOpenOperation>, StorageError> {
        if id.starts_with("invoice:") {
            if let Some(error) = self.fail_claim_gets.lock().unwrap().pop() {
                return Err(error);
            }
        }
        Ok(self.operations.lock().unwrap().get(id).cloned())
    }
    async fn resolve_channel_open_operation(
        &self,
        id: &str,
        state: &str,
        result: Option<&[u8]>,
        last_error: Option<&str>,
    ) -> Result<bool, StorageError> {
        let mut rows = self.operations.lock().unwrap();
        let Some(op) = rows.get_mut(id).filter(|op| op.state == "pending") else {
            return Ok(false);
        };
        op.state = state.to_owned();
        op.result = result.map(<[u8]>::to_vec);
        op.last_error = last_error.map(str::to_owned);
        op.updated_at = chrono::Utc::now().timestamp_millis();
        Ok(true)
    }
    async fn record_channel_open_outcome(
        &self,
        expected: &konsensus_storage::ChannelOpenOperation,
        state: &str,
        result: Option<&[u8]>,
        last_error: Option<&str>,
    ) -> Result<bool, StorageError> {
        if std::mem::take(&mut *self.fail_next_outcome_write.lock().unwrap()) {
            return Err(StorageError::Serialization(
                "injected outcome write failure".into(),
            ));
        }
        let mut rows = self.operations.lock().unwrap();
        let Some(op) = rows.get_mut(&expected.operation_id).filter(|op| {
            op.state != "opened"
                && op.state == expected.state
                && op.request_hash == expected.request_hash
                && op.created_at == expected.created_at
        }) else {
            return Ok(false);
        };
        op.state = state.to_owned();
        op.result = result.map(<[u8]>::to_vec);
        op.last_error = last_error.map(str::to_owned);
        op.updated_at = chrono::Utc::now().timestamp_millis();
        Ok(true)
    }
    async fn retire_channel_open_operation(&self, kept_as: &str, tombstone: &konsensus_storage::ChannelOpenOperation) -> Result<bool, StorageError> {
        let mut rows = self.operations.lock().unwrap();
        let Some(mut old) = rows.remove(&tombstone.operation_id) else { return Ok(false) };
        old.operation_id = kept_as.into();
        rows.insert(kept_as.into(), old);
        rows.insert(tombstone.operation_id.clone(), tombstone.clone());
        Ok(true)
    }
    async fn list_direct_payment_operations(&self) -> Result<konsensus_storage::DirectPayments, StorageError> {
        let rows = self.operations.lock().unwrap();
        let direct = |id: &str| id.starts_with("pay:") || id.starts_with("pay_approved:");
        let rows = rows.values().filter(|op| direct(&op.operation_id)).cloned().collect();
        Ok(konsensus_storage::DirectPayments { rows, unreadable: Vec::new() })
    }
    async fn list_outbox_operations_by_payment(
        &self,
        payment_hash: &str,
    ) -> Result<Vec<konsensus_storage::OutboxOperation>, StorageError> {
        let named = |hash: &Option<String>| hash.as_deref() == Some(payment_hash);
        let rows = self.outbox.lock().unwrap();
        Ok(rows.values().filter(|op| named(&op.payment_hash) || named(&op.admission_payment_hash)).cloned().collect())
    }
    async fn list_sent_payment_hashes(&self, sender: &str) -> Result<konsensus_storage::SentPayments, StorageError> {
        let operations = self.outbox.lock().unwrap();
        let named = operations.values().flat_map(|op| [op.payment_hash.clone(), op.admission_payment_hash.clone()]);
        let messages = self.messages.lock().unwrap();
        let sent = messages.values().filter(|m| m.sender.to_hex() == sender);
        let hashes = named.flatten().chain(sent.map(|m| hex::encode(m.payment_proof.payment_hash))).collect();
        Ok(konsensus_storage::SentPayments { hashes, ..Default::default() })
    }
    async fn sent_message_paid_with(&self, sender: &str, payment_hash: &str) -> Result<bool, StorageError> {
        let messages = self.messages.lock().unwrap();
        Ok(messages
            .values()
            .any(|m| m.sender.to_hex() == sender && hex::encode(m.payment_proof.payment_hash) == payment_hash))
    }
    async fn delete_pending_channel_open_operation(&self, id: &str) -> Result<bool, StorageError> {
        let mut rows = self.operations.lock().unwrap();
        if rows.get(id).is_some_and(|op| op.state == "pending") {
            rows.remove(id);
            return Ok(true);
        }
        Ok(false)
    }
    async fn insert_outbox_operation(
        &self,
        op: &konsensus_storage::OutboxOperation,
    ) -> Result<bool, StorageError> {
        let mut rows = self.outbox.lock().unwrap();
        if rows.contains_key(&op.operation_id) {
            return Ok(false);
        }
        rows.insert(op.operation_id.clone(), op.clone());
        Ok(true)
    }
    async fn update_outbox_operation(
        &self,
        op: &konsensus_storage::OutboxOperation,
    ) -> Result<bool, StorageError> {
        // Taken out while it runs: a hook that panics (a node stopping) leaves
        // no poisoned lock behind.
        let hook = self.outbox_write_hook.lock().unwrap().take();
        if let Some(mut hook) = hook {
            let result = hook(op);
            *self.outbox_write_hook.lock().unwrap() = Some(hook);
            result?;
        }
        let dispatching = op.state == "paying" && serde_json::from_slice::<serde_json::Value>(&op.recovery)
            .is_ok_and(|data| data["dispatched"] == true);
        let gate = if dispatching { self.outbox_dispatch_gate.lock().unwrap().take() } else { None };
        if let Some(gate) = gate { gate.run().await?; }
        let dispatched = op.kind == 404 && serde_json::from_slice::<serde_json::Value>(&op.recovery)
            .is_ok_and(|data| data["dispatched"] == true);
        let gate = if dispatched { self.call_block_dispatch_gate.lock().unwrap().take() } else { None };
        if let Some(gate) = gate { gate.run().await?; }
        let offer_dispatched = op.kind == 400 && serde_json::from_slice::<serde_json::Value>(&op.recovery)
            .is_ok_and(|data| data["dispatched"] == true);
        let gate = if offer_dispatched { self.call_offer_dispatch_gate.lock().unwrap().take() } else { None };
        if let Some(gate) = gate { gate.run().await?; }
        let mut rows = self.outbox.lock().unwrap();
        if rows
            .get(&op.operation_id)
            .is_none_or(|p| p.version != op.version
                // As the real stores: never a final refusal over a payment in flight.
                || (op.state == "failed_paid" && matches!(p.state.as_str(), "paying" | "payment_unknown")))
        {
            return Ok(false);
        }
        let mut next = op.clone();
        next.version += 1;
        rows.insert(op.operation_id.clone(), next);
        Ok(true)
    }
    async fn get_outbox_operation(
        &self,
        id: &str,
    ) -> Result<Option<konsensus_storage::OutboxOperation>, StorageError> {
        let hook = self.outbox_read_hook.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        Ok(self.outbox.lock().unwrap().get(id).cloned())
    }
    async fn list_recoverable_operations(
        &self,
    ) -> Result<Vec<konsensus_storage::OutboxOperation>, StorageError> {
        Ok(self
            .outbox
            .lock()
            .unwrap()
            .values()
            .filter(|p| matches!(p.state.as_str(), "paying" | "payment_unknown" | "paid"))
            .cloned()
            .collect())
    }
    async fn commit_outbox_envelope(
        &self,
        op: &konsensus_storage::OutboxOperation,
        env: &UkmEnvelope,
    ) -> Result<bool, StorageError> {
        if !self.update_outbox_operation(op).await? {
            return Ok(false);
        }
        self.store_message(env).await?;
        Ok(true)
    }

    async fn store_calendar_event(
        &self,
        event: &konsensus_storage::calendar::CalendarEventRecord,
    ) -> Result<(), StorageError> {
        self.calendar
            .lock()
            .unwrap()
            .insert(event.id.clone(), event.clone());
        Ok(())
    }
    async fn get_calendar_event(
        &self,
        id: &str,
    ) -> Result<Option<konsensus_storage::calendar::CalendarEventRecord>, StorageError> {
        Ok(self.calendar.lock().unwrap().get(id).cloned())
    }

    async fn list_calendar_events_in_range(
        &self,
        from_ms: u64,
        to_ms: u64,
        limit: u32,
    ) -> Result<Vec<konsensus_storage::calendar::CalendarEventRecord>, StorageError> {
        let mut events: Vec<_> = self
            .calendar
            .lock()
            .unwrap()
            .values()
            .filter(|event| event.start_ms < to_ms && event.end_ms > from_ms)
            .cloned()
            .collect();
        events.sort_by_key(|event| event.start_ms);
        events.truncate(limit as usize);
        Ok(events)
    }

    async fn invite_schema_capabilities(&self) -> Result<InviteSchemaCapabilities, StorageError> {
        let gate = self.invite_caps_gate.lock().unwrap().take();
        if let Some(gate) = gate {
            gate.run().await?;
        }
        Ok(self.invite_schema_capabilities)
    }

    async fn store_message(&self, envelope: &UkmEnvelope) -> Result<(), StorageError> {
        self.messages
            .lock()
            .unwrap()
            .insert(envelope.id.to_hex(), envelope.clone());
        Ok(())
    }

    async fn get_message(&self, id: &MessageId) -> Result<Option<UkmEnvelope>, StorageError> {
        Ok(self.messages.lock().unwrap().get(&id.to_hex()).cloned())
    }

    async fn get_messages_for_recipient(
        &self,
        _recipient: &Recipient,
        limit: u32,
        _before_timestamp: Option<u64>,
    ) -> Result<Vec<UkmEnvelope>, StorageError> {
        let msgs = self.messages.lock().unwrap();
        Ok(msgs.values().take(limit as usize).cloned().collect())
    }

    async fn message_page(
        &self,
        query: &MessageListQuery<'_>,
        limit: u32,
        before: Option<u64>,
        cursor: Option<&ListCursor<u64>>,
    ) -> Result<Vec<UkmEnvelope>, StorageError> {
        let before_ts = before.unwrap_or(u64::MAX);
        let msgs = self.messages.lock().unwrap();
        let mut result: Vec<_> = msgs
            .values()
            .filter(|env| {
                if env.timestamp >= before_ts {
                    return false;
                }
                if let Some(at) = cursor {
                    if (env.timestamp, env.id.to_hex().as_str()) >= (at.timestamp, at.id.as_str()) {
                        return false;
                    }
                }
                match query {
                    MessageListQuery::Recipient(recipient) => match recipient {
                        Recipient::Node(id) => {
                            matches!(&env.recipient, Recipient::Node(r) if r == id)
                        }
                        Recipient::Room(id) => {
                            matches!(&env.recipient, Recipient::Room(r) if r == id)
                        }
                        Recipient::Broadcast => {
                            matches!(env.recipient, Recipient::Broadcast)
                        }
                    },
                    MessageListQuery::Conversation { peer, is_room: true, .. } => {
                        matches!(&env.recipient, Recipient::Room(rid) if rid.to_string() == *peer)
                    }
                    MessageListQuery::Conversation { me, peer, is_room: false } => {
                        let sender_hex = env.sender.to_hex();
                        let recip_hex = match &env.recipient {
                            Recipient::Node(n) => n.to_hex(),
                            Recipient::Room(_) | Recipient::Broadcast => return false,
                        };
                        (sender_hex == *peer && recip_hex == *me)
                            || (sender_hex == *me && recip_hex == *peer)
                    }
                    MessageListQuery::NodeKind { me, kind } => {
                        env.kind == *kind
                            && (env.sender.to_hex() == *me
                                || matches!(&env.recipient, Recipient::Node(n) if n.to_hex() == *me))
                    }
                }
            })
            .cloned()
            .collect();
        result.sort_by_key(|a| std::cmp::Reverse((a.timestamp, a.id.to_hex())));
        result.truncate(limit as usize);
        Ok(result)
    }

    async fn get_conversation_messages(
        &self,
        my_node_id: &str,
        peer_or_room_id: &str,
        is_room: bool,
        limit: u32,
        before_timestamp: Option<u64>,
    ) -> Result<Vec<UkmEnvelope>, StorageError> {
        let msgs = self.messages.lock().unwrap();
        let before = before_timestamp.unwrap_or(u64::MAX);
        let mut result: Vec<_> = msgs
            .values()
            .filter(|env| {
                if env.timestamp >= before {
                    return false;
                }
                if is_room {
                    if let Recipient::Room(ref rid) = env.recipient {
                        return rid.to_string() == peer_or_room_id;
                    }
                    false
                } else {
                    let sender_hex = env.sender.to_hex();
                    let recip_hex = match &env.recipient {
                        Recipient::Node(n) => n.to_hex(),
                        Recipient::Room(_) | Recipient::Broadcast => return false,
                    };
                    (sender_hex == peer_or_room_id && recip_hex == my_node_id)
                        || (sender_hex == my_node_id && recip_hex == peer_or_room_id)
                }
            })
            .cloned()
            .collect();
        result.sort_by_key(|p| std::cmp::Reverse(p.timestamp));
        result.truncate(limit as usize);
        Ok(result)
    }

    async fn get_node_messages_of_kind(
        &self,
        my_node_id: &str,
        kind: u16,
        limit: u32,
        before_timestamp: Option<u64>,
    ) -> Result<Vec<UkmEnvelope>, StorageError> {
        let before = before_timestamp.unwrap_or(u64::MAX);
        let mut result: Vec<_> = self
            .messages
            .lock()
            .unwrap()
            .values()
            .filter(|env| env.kind == kind && env.timestamp < before)
            .filter(|env| {
                matches!(&env.recipient, Recipient::Node(n) if n.to_hex() == my_node_id)
                    || env.sender.to_hex() == my_node_id
            })
            .filter(|env| matches!(env.recipient, Recipient::Node(_)))
            .cloned()
            .collect();
        result.sort_by_key(|env| std::cmp::Reverse(env.timestamp));
        result.truncate(limit as usize);
        Ok(result)
    }

    async fn delete_message(&self, id: &MessageId) -> Result<bool, StorageError> {
        Ok(self.messages.lock().unwrap().remove(&id.to_hex()).is_some())
    }

    async fn delete_messages_older_than(&self, before_ms: u64) -> Result<u64, StorageError> {
        let mut msgs = self.messages.lock().unwrap();
        let before_count = msgs.len();
        msgs.retain(|_, env| env.timestamp >= before_ms);
        Ok((before_count - msgs.len()) as u64)
    }

    async fn energy_rows_since(
        &self,
        since_ms: u64,
        limit: u32,
    ) -> Result<Vec<konsensus_storage::EnergyRow>, StorageError> {
        let msgs = self.messages.lock().unwrap();
        let mut rows: Vec<_> = msgs
            .values()
            .filter(|env| env.timestamp >= since_ms && env.payment_proof.amount_msat > 0)
            .filter_map(|env| {
                let (recipient_type, recipient_id) = match &env.recipient {
                    Recipient::Node(id) => ("node", id.to_hex()),
                    Recipient::Room(id) => ("room", id.to_string()),
                    Recipient::Broadcast => return None,
                };
                Some(konsensus_storage::EnergyRow {
                    sender: env.sender.to_hex(),
                    recipient_type: recipient_type.into(),
                    recipient_id,
                    timestamp_ms: env.timestamp,
                    amount_msat: env.payment_proof.amount_msat,
                })
            })
            .collect();
        rows.sort_by_key(|r| r.timestamp_ms);
        rows.truncate(limit as usize);
        Ok(rows)
    }

    async fn create_room(&self, room: &Room) -> Result<(), StorageError> {
        self.rooms
            .lock()
            .unwrap()
            .insert(room.id.to_string(), room.clone());
        Ok(())
    }

    async fn get_room(&self, id: &RoomId) -> Result<Option<Room>, StorageError> {
        Ok(self.rooms.lock().unwrap().get(&id.to_string()).cloned())
    }

    async fn list_rooms(&self) -> Result<Vec<Room>, StorageError> {
        Ok(self.rooms.lock().unwrap().values().cloned().collect())
    }

    async fn add_room_member(&self, room_id: &RoomId, member: &NodeId) -> Result<(), StorageError> {
        self.room_members
            .lock()
            .unwrap()
            .entry(room_id.to_string())
            .or_default()
            .push(*member);
        Ok(())
    }

    async fn remove_room_member(
        &self,
        room_id: &RoomId,
        member: &NodeId,
    ) -> Result<(), StorageError> {
        if let Some(members) = self
            .room_members
            .lock()
            .unwrap()
            .get_mut(&room_id.to_string())
        {
            members.retain(|m| m != member);
        }
        Ok(())
    }

    async fn delete_room(&self, id: &RoomId) -> Result<bool, StorageError> {
        let rid = id.to_string();
        let existed = self.rooms.lock().unwrap().remove(&rid).is_some();
        self.room_members.lock().unwrap().remove(&rid);
        Ok(existed)
    }

    async fn get_room_members(&self, room_id: &RoomId) -> Result<Vec<NodeId>, StorageError> {
        Ok(self
            .room_members
            .lock()
            .unwrap()
            .get(&room_id.to_string())
            .cloned()
            .unwrap_or_default())
    }

    async fn upsert_peer(&self, peer: &Peer) -> Result<(), StorageError> {
        let gate = self.peer_upsert_gate.lock().unwrap().take();
        if let Some(gate) = gate {
            gate.run().await?;
        }
        self.peers
            .lock()
            .unwrap()
            .insert(peer.node_id.to_hex(), peer.clone());
        Ok(())
    }

    async fn get_peer(&self, id: &NodeId) -> Result<Option<Peer>, StorageError> {
        Ok(self.peers.lock().unwrap().get(&id.to_hex()).cloned())
    }

    async fn list_peers(&self) -> Result<Vec<Peer>, StorageError> {
        Ok(self.peers.lock().unwrap().values().cloned().collect())
    }

    async fn delete_peer(&self, id: &NodeId) -> Result<bool, StorageError> {
        let gate = self.peer_delete_gate.lock().unwrap().take();
        if let Some(gate) = gate {
            gate.run().await?;
        }
        Ok(self.peers.lock().unwrap().remove(&id.to_hex()).is_some())
    }

    // This general route fixture accepts replay keys; the real SQLite and gate
    // suites exercise atomic replay rejection and rollback.
    async fn store_paid_nonce(
        &self,
        _nonce: &Nonce,
        _hash: &[u8; 32],
        _sender: &NodeId,
        _message: &MessageId,
    ) -> Result<konsensus_core::gate::PaidReplay, StorageError> {
        Ok(konsensus_core::gate::PaidReplay::Accepted)
    }

    async fn store_nonce(&self, _nonce: &Nonce, _sender: &NodeId) -> Result<bool, StorageError> {
        Ok(true)
    }

    // Explicitly accept fresh payment hashes. The `Storage` trait default for
    // `store_payment_receipt` is fail-closed (returns an error) so that real
    // backends cannot silently skip economic replay protection. This in-memory
    // test stub mirrors `store_nonce` above and always reports "new"; dedicated
    // replay-rejection coverage lives against the real SQLite/Postgres backends
    // and the gate (see konsensus-storage and konsensus-core test suites).
    async fn store_payment_receipt(
        &self,
        _payment_hash: &[u8; 32],
        _sender: &NodeId,
        _message_id: &MessageId,
    ) -> Result<bool, StorageError> {
        Ok(true)
    }

    async fn has_nonce(&self, _nonce: &Nonce) -> Result<bool, StorageError> {
        Ok(false)
    }

    async fn store_session(
        &self,
        _peer_id: &NodeId,
        _state_blob: &[u8],
    ) -> Result<(), StorageError> {
        Ok(())
    }

    async fn load_session(&self, _peer_id: &NodeId) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(None)
    }

    async fn delete_session(&self, _peer_id: &NodeId) -> Result<bool, StorageError> {
        Ok(false)
    }

    async fn list_sessions(&self) -> Result<Vec<NodeId>, StorageError> {
        Ok(Vec::new())
    }

    async fn mark_pending_sent(&self, _: &MessageId, _: &NodeId) -> Result<(), StorageError> {
        Ok(())
    }
    async fn update_message_wrapper(&self, envelope: &UkmEnvelope) -> Result<(), StorageError> {
        let mut messages = self.messages.lock().unwrap();
        if let Some(stored) = messages.get_mut(&envelope.id.to_hex()) {
            stored.timestamp = envelope.timestamp;
            stored.signature = envelope.signature;
        }
        Ok(())
    }

    async fn queue_pending_delivery(&self, _: &MessageId, _: &NodeId) -> Result<(), StorageError> {
        Ok(())
    }

    async fn get_pending_for_peer(
        &self,
        _: &NodeId,
    ) -> Result<Vec<(MessageId, u32)>, StorageError> {
        Ok(Vec::new())
    }

    async fn remove_pending_delivery(&self, _: &MessageId, _: &NodeId) -> Result<(), StorageError> {
        Ok(())
    }

    async fn increment_pending_attempts(
        &self,
        _: &MessageId,
        _: &NodeId,
    ) -> Result<(), StorageError> {
        Ok(())
    }

    async fn get_pending_peers(&self) -> Result<Vec<NodeId>, StorageError> {
        Ok(Vec::new())
    }

    async fn clear_pending_for_peer(&self, _: &NodeId) -> Result<u64, StorageError> {
        Ok(0)
    }

    async fn cleanup_stale_pending(&self, _: u32) -> Result<u64, StorageError> {
        Ok(0)
    }

    async fn count_pending_deliveries(&self) -> Result<u64, StorageError> {
        Ok(0)
    }

    async fn cleanup_expired_nonces(&self, _max_age_secs: u64) -> Result<u64, StorageError> {
        Ok(0)
    }

    async fn store_file(&self, file: &konsensus_storage::FileRecord) -> Result<(), StorageError> {
        self.files
            .lock()
            .unwrap()
            .insert(file.id.clone(), file.clone());
        Ok(())
    }
    async fn get_file(
        &self,
        id: &str,
    ) -> Result<Option<konsensus_storage::FileRecord>, StorageError> {
        Ok(self.files.lock().unwrap().get(id).cloned())
    }
    async fn get_file_metadata(
        &self,
        _: &str,
    ) -> Result<Option<konsensus_storage::FileMetadata>, StorageError> {
        Ok(None)
    }
    async fn list_files(
        &self,
        _: u32,
    ) -> Result<Vec<konsensus_storage::FileMetadata>, StorageError> {
        Ok(vec![])
    }
    async fn delete_file(&self, id: &str) -> Result<bool, StorageError> {
        Ok(self.files.lock().unwrap().remove(id).is_some())
    }
    async fn store_message_plaintext(
        &self,
        id: &konsensus_core::MessageId,
        encrypted: &[u8],
    ) -> Result<(), StorageError> {
        self.message_plaintext
            .lock()
            .unwrap()
            .insert(id.to_hex(), encrypted.to_vec());
        Ok(())
    }
    async fn get_message_plaintext(
        &self,
        id: &konsensus_core::MessageId,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self
            .message_plaintext
            .lock()
            .unwrap()
            .get(&id.to_hex())
            .cloned())
    }

    async fn add_invite_issued(
        &self,
        record: &konsensus_storage::InviteIssuedRecord,
    ) -> Result<(), StorageError> {
        self.invites_issued
            .lock()
            .unwrap()
            .insert(record.id, record.clone());
        Ok(())
    }

    async fn add_invite_and_whitelist(
        &self,
        invite: &konsensus_storage::InviteIssuedRecord,
        peer_pubkey: [u8; 32],
    ) -> Result<(), StorageError> {
        self.add_invite_issued(invite).await?;
        if let Err(e) = self
            .add_whitelisted_peer_with_invite_ref(peer_pubkey, invite.id)
            .await
        {
            self.invites_issued.lock().unwrap().remove(&invite.id);
            return Err(e);
        }
        let gate = self.invite_store_gate.lock().unwrap().take();
        if let Some(gate) = gate {
            gate.run().await?;
        }

        Ok(())
    }

    async fn find_invite_issued(
        &self,
        id: &uuid::Uuid,
    ) -> Result<Option<konsensus_storage::InviteIssuedRecord>, StorageError> {
        Ok(self.invites_issued.lock().unwrap().get(id).cloned())
    }

    async fn revoke_invite(&self, id: &uuid::Uuid, now_unix: u64) -> Result<bool, StorageError> {
        let mut invites = self.invites_issued.lock().unwrap();
        let Some(invite) = invites
            .get_mut(id)
            .filter(|i| i.state == konsensus_storage::InviteState::Pending)
        else {
            return Ok(false);
        };
        invite.state = konsensus_storage::InviteState::Revoked;
        invite.revoked_at = Some(now_unix);
        Ok(true)
    }

    async fn list_invites_issued(
        &self,
    ) -> Result<Vec<konsensus_storage::InviteIssuedRecord>, StorageError> {
        Ok(self
            .invites_issued
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect())
    }

    async fn add_whitelisted_peer_with_invite_ref(
        &self,
        pubkey: [u8; 32],
        invite_id: uuid::Uuid,
    ) -> Result<(), StorageError> {
        let mut fail = self.fail_next_whitelist_write.lock().unwrap();
        if *fail {
            *fail = false;
            return Err(StorageError::Serialization(
                "injected whitelist write failure".into(),
            ));
        }
        drop(fail);

        let node_id = NodeId::from_bytes(pubkey);
        let mut peers = self.peers.lock().unwrap();
        let mut peer = peers
            .remove(&node_id.to_hex())
            .unwrap_or_else(|| Peer::new(node_id));
        peer.metadata["invite_ref"] = serde_json::Value::String(invite_id.to_string());
        peer.metadata["whitelist_source"] = serde_json::Value::String("invite".to_string());
        peers.insert(node_id.to_hex(), peer);
        Ok(())
    }

    async fn add_invite_and_whitelist_with_peer_metadata(
        &self,
        invite: &konsensus_storage::InviteIssuedRecord,
        peer_pubkey: [u8; 32],
        metadata_json: &str,
    ) -> Result<(), StorageError> {
        // Mirror of the real backends' atomic primitive (HARD-3): write the invite
        // row and the peer row whose metadata_json is taken verbatim — no
        // server-side invite_ref/whitelist_source merge — rolling the invite back
        // if the whitelist write fails, so both succeed or both roll back.
        self.add_invite_issued(invite).await?;
        if let Err(e) = self
            .add_whitelisted_peer_with_metadata(peer_pubkey, metadata_json)
            .await
        {
            self.invites_issued.lock().unwrap().remove(&invite.id);
            return Err(e);
        }
        Ok(())
    }

    async fn add_whitelisted_peer_with_metadata(
        &self,
        pubkey: [u8; 32],
        metadata_json: &str,
    ) -> Result<(), StorageError> {
        // Honour the same injected-failure hook the invite_ref variant uses so the
        // atomicity tests can force a whitelist-write failure on this path too.
        let mut fail = self.fail_next_whitelist_write.lock().unwrap();
        if *fail {
            *fail = false;
            return Err(StorageError::Serialization(
                "injected whitelist write failure".into(),
            ));
        }
        drop(fail);

        // The caller owns the metadata blob; overwrite the peer's metadata column
        // wholesale rather than merging individual keys. This matches the real
        // backends, where the blob is opaque (ciphertext under EncryptedStorage)
        // and must never be re-parsed or split.
        let metadata: serde_json::Value = serde_json::from_str(metadata_json)
            .map_err(|e| StorageError::Serialization(format!("invalid peer metadata_json: {e}")))?;
        let node_id = NodeId::from_bytes(pubkey);
        let mut peers = self.peers.lock().unwrap();
        let mut peer = peers
            .remove(&node_id.to_hex())
            .unwrap_or_else(|| Peer::new(node_id));
        peer.metadata = metadata;
        peers.insert(node_id.to_hex(), peer);
        Ok(())
    }

    async fn add_accepted_invite(
        &self,
        record: &konsensus_storage::AcceptedInviteRecord,
    ) -> Result<(), StorageError> {
        // Mirror production semantics: a second insert with the same
        // nonce fails as an already-exists conflict.
        let mut map = self.accepted_invites.lock().unwrap();
        if map.contains_key(&record.nonce) {
            return Err(StorageError::AlreadyExists(
                "accepted invite already exists".into(),
            ));
        }
        map.insert(record.nonce, record.clone());
        Ok(())
    }

    async fn find_accepted_invite(
        &self,
        nonce: &[u8; 16],
    ) -> Result<Option<konsensus_storage::AcceptedInviteRecord>, StorageError> {
        Ok(self.accepted_invites.lock().unwrap().get(nonce).cloned())
    }

    async fn upsert_onboarding_state(
        &self,
        state: &OnboardingStateRecord,
    ) -> Result<(), StorageError> {
        *self.onboarding_state.lock().unwrap() = Some(state.clone());
        Ok(())
    }

    async fn get_onboarding_state(&self) -> Result<Option<OnboardingStateRecord>, StorageError> {
        Ok(self.onboarding_state.lock().unwrap().clone())
    }
}

// ─── Stub: Lightning Provider ───────────────────────────────────────

pub struct StubLightning;

#[async_trait]
impl LightningProvider for StubLightning {
    async fn pay_invoice_with_fee_limit(
        &self,
        invoice: &str,
        _cap: u64,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.pay_invoice(invoice).await
    }

    async fn keysend_with_fee_limit(
        &self,
        dest: &str,
        amount: u64,
        memo: Option<&str>,
        _cap: u64,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.keysend(dest, amount, memo).await
    }

    async fn create_invoice(
        &self,
        amount_msat: u64,
        description: &str,
        expiry_secs: u32,
    ) -> Result<Invoice, LightningError> {
        Ok(Invoice {
            bolt11: "lnbc1stub...".into(),
            payment_hash: "aa".repeat(32),
            amount_msat,
            description: description.to_string(),
            expiry_secs,
            created_at: 1_700_000_000,
        })
    }

    async fn pay_invoice(&self, bolt11: &str) -> Result<PaymentDetails, LightningError> {
        let invoice = bolt11.parse::<lightning_invoice::Bolt11Invoice>().ok();
        Ok(PaymentDetails {
            payment_hash: invoice
                .as_ref()
                .map_or("bb".repeat(32), |i| i.payment_hash().to_string()),
            preimage: invoice
                .as_ref()
                .and_then(|i| preimage_of(&i.payment_hash().to_string()))
                .or_else(|| Some("cc".repeat(32))),
            amount_msat: invoice
                .and_then(|i| i.amount_milli_satoshis())
                .unwrap_or(1000),
            status: PaymentStatus::Settled,
            direction: PaymentDirection::Outgoing,
            timestamp: 1_700_000_000,
            memo: None,
            fee_msat: Some(0),
        })
    }

    async fn get_payment_status(
        &self,
        payment_hash: &str,
    ) -> Result<PaymentDetails, LightningError> {
        Ok(PaymentDetails {
            payment_hash: payment_hash.to_string(),
            preimage: None,
            amount_msat: 1000,
            status: PaymentStatus::Pending,
            direction: PaymentDirection::Incoming,
            timestamp: 1_700_000_000,
            memo: None,
            fee_msat: Some(0),
        })
    }

    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        Ok(100_000_000) // 100k sats
    }

    async fn list_payments(&self, limit: u32) -> Result<Vec<PaymentDetails>, LightningError> {
        let mut payments = vec![
            PaymentDetails {
                payment_hash: "dd".repeat(32),
                preimage: Some("ee".repeat(32)),
                amount_msat: 25,
                status: PaymentStatus::Settled,
                direction: PaymentDirection::Outgoing,
                timestamp: 1_700_000_100,
                memo: Some("test message".into()),
                fee_msat: Some(1),
            },
            PaymentDetails {
                payment_hash: "ff".repeat(32),
                preimage: None,
                amount_msat: 50,
                status: PaymentStatus::Settled,
                direction: PaymentDirection::Incoming,
                timestamp: 1_700_000_200,
                memo: None,
                fee_msat: None,
            },
        ];
        payments.truncate(limit as usize);
        Ok(payments)
    }

    async fn keysend(
        &self,
        _dest_pubkey: &str,
        amount_msat: u64,
        _memo: Option<&str>,
    ) -> Result<PaymentDetails, LightningError> {
        Ok(PaymentDetails {
            payment_hash: hex::encode(<sha2::Sha256 as sha2::Digest>::digest([0xcd; 32])),
            preimage: Some("cd".repeat(32)),
            amount_msat,
            status: PaymentStatus::Settled,
            direction: PaymentDirection::Outgoing,
            timestamp: 1_700_000_000,
            memo: None,
            fee_msat: Some(0),
        })
    }

    async fn is_available(&self) -> bool {
        true
    }

    async fn get_funding_address(&self) -> Option<String> {
        Some("bcrt1qstubfundingaddress0000000000000000000000".into())
    }

    async fn send_onchain(
        &self,
        _address: &str,
        _amount_sats: u64,
        _fee_rate_sat_per_vb: Option<f32>,
    ) -> Result<String, LightningError> {
        Ok("deadbeef".repeat(8))
    }

    async fn open_channel(
        &self,
        _peer_pubkey: &str,
        _peer_addr: &str,
        _amount_sats: u64,
        announce: bool,
        fee_rate_sat_per_vb: Option<f32>,
    ) -> Result<String, LightningError> {
        // Model LDK's unsupported fee override rather than false success.
        if fee_rate_sat_per_vb.is_some() {
            return Err(LightningError::PaymentNotDispatched(
                "stub cannot enforce a per-channel funding fee rate".into(),
            ));
        }
        Ok(if announce {
            "stub-announced-channel-id"
        } else {
            "stub-channel-id"
        }
        .into())
    }

    async fn close_channel(
        &self,
        channel_id: &str,
        force: bool,
    ) -> Result<Option<String>, LightningError> {
        if channel_id == "fail" {
            return Err(LightningError::Backend("stub close failed".into()));
        }
        let suffix = if force { "force" } else { "coop" };
        Ok(Some(format!("stub-closing-txid-{suffix}")))
    }
}

// ─── Stub: Chain Provider ───────────────────────────────────────────

pub struct StubChain;

#[async_trait]
impl ChainProvider for StubChain {
    fn trust_level(&self) -> TrustLevel {
        TrustLevel::ServerTrust
    }

    async fn get_block_height(&self) -> Result<u64, ChainError> {
        Ok(850_000)
    }

    async fn get_block_header(&self, height: u64) -> Result<BlockHeader, ChainError> {
        Ok(BlockHeader {
            height,
            hash: "00".repeat(32),
            timestamp: 1_700_000_000,
            bits: 0x1703_2e3b,
        })
    }

    async fn estimate_fee(&self, _target_blocks: u32) -> Result<FeeEstimate, ChainError> {
        Ok(FeeEstimate {
            sat_per_vbyte: 5.0,
            target_blocks: 6,
        })
    }

    async fn is_tx_confirmed(
        &self,
        _txid: &str,
        _min_confirmations: u32,
    ) -> Result<bool, ChainError> {
        Ok(true)
    }

    async fn is_synced(&self) -> bool {
        true
    }
}

/// A chain that has grown by so many blocks since a payment, made far enough apart
/// that their number decides.
#[derive(Default)]
pub struct Blocks(pub std::sync::atomic::AtomicU64);

#[async_trait]
impl ChainProvider for Blocks {
    fn trust_level(&self) -> TrustLevel {
        TrustLevel::FullValidation
    }
    async fn get_block_height(&self) -> Result<u64, ChainError> {
        Ok(850_000 + self.0.load(std::sync::atomic::Ordering::SeqCst))
    }
    async fn get_block_header(&self, height: u64) -> Result<BlockHeader, ChainError> {
        let timestamp = 1_700_000_000 + (height - 850_000) * 700;
        Ok(BlockHeader { height, hash: format!("{height:064x}"), timestamp, bits: 0 })
    }
    async fn estimate_fee(&self, _: u32) -> Result<FeeEstimate, ChainError> {
        Err(ChainError::Connection("not here".into()))
    }
    async fn is_tx_confirmed(&self, _: &str, _: u32) -> Result<bool, ChainError> {
        Err(ChainError::Connection("not here".into()))
    }
    async fn is_synced(&self) -> bool {
        true
    }
}

/// A chain source at height 850 000 that answers `ok_reads` tip reads and
/// then fails every one. Counts all tip reads. Other reads work as
/// [`StubChain`]'s.
pub struct TipDownChain {
    pub read_gate: Mutex<Option<Arc<PeerWriteGate>>>,
    pub ok_reads: std::sync::atomic::AtomicUsize,
    pub reads: std::sync::atomic::AtomicUsize,
    /// When down, answer height 0 instead of an error.
    pub zero: bool,
}

impl TipDownChain {
    /// Down from the first read.
    pub fn down() -> Self {
        Self::after(0)
    }
    /// Up for `ok_reads` tip reads, then down.
    pub fn after(ok_reads: usize) -> Self {
        Self {
            read_gate: Mutex::new(None),
            ok_reads: std::sync::atomic::AtomicUsize::new(ok_reads),
            reads: std::sync::atomic::AtomicUsize::new(0),
            zero: false,
        }
    }
    /// Answers height 0 from the first read: an unknown tip, not a height.
    pub fn zero() -> Self {
        Self {
            zero: true,
            ..Self::down()
        }
    }
    pub fn reads(&self) -> usize {
        self.reads.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait]
impl ChainProvider for TipDownChain {
    fn trust_level(&self) -> TrustLevel {
        TrustLevel::FullValidation
    }
    async fn get_block_height(&self) -> Result<u64, ChainError> {
        use std::sync::atomic::Ordering;
        self.reads.fetch_add(1, Ordering::SeqCst);
        let gate = self.read_gate.lock().unwrap().take();
        if let Some(gate) = gate {
            gate.run().await.map_err(|e| ChainError::Connection(e.to_string()))?;
        }
        // Tests read the tip from one task at a time.
        let left = self.ok_reads.load(Ordering::SeqCst);
        let up = left > 0;
        if up {
            self.ok_reads.store(left - 1, Ordering::SeqCst);
        }
        if up {
            Ok(850_000)
        } else if self.zero {
            Ok(0)
        } else {
            Err(ChainError::Connection("chain source unreachable".into()))
        }
    }
    async fn get_block_header(&self, height: u64) -> Result<BlockHeader, ChainError> {
        StubChain.get_block_header(height).await
    }
    async fn estimate_fee(&self, target_blocks: u32) -> Result<FeeEstimate, ChainError> {
        StubChain.estimate_fee(target_blocks).await
    }
    async fn is_tx_confirmed(
        &self,
        txid: &str,
        min_confirmations: u32,
    ) -> Result<bool, ChainError> {
        StubChain.is_tx_confirmed(txid, min_confirmations).await
    }
    async fn is_synced(&self) -> bool {
        true
    }
}

/// A `not_ready` refusal because the local chain tip could not be read.
pub fn assert_chain_not_ready(status: u16, body: &serde_json::Value) {
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["code"], "not_ready", "{body}");
    assert_eq!(body["reason"], "chain_unavailable", "{body}");
    assert_eq!(body["retry_allowed"], true, "{body}");
    // About the chain source, not the wallet.
    assert!(
        body["error"].as_str().unwrap().contains("chain source"),
        "{body}"
    );
    assert!(body.get("money_ready").is_none(), "{body}");
}

/// A pricing engine that always answers like a chain-aware engine without a
/// usable tip.
pub struct ChainlessPricing;

#[async_trait]
impl PricingEngine for ChainlessPricing {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    async fn get_price_msat(&self, _kind: u16) -> Result<u64, PricingError> {
        Err(PricingError::ChainUnavailable(
            "chain tip unavailable".into(),
        ))
    }
    async fn get_category_price_msat(
        &self,
        _category: konsensus_core::kind::KindCategory,
    ) -> Result<u64, PricingError> {
        Err(PricingError::ChainUnavailable(
            "chain tip unavailable".into(),
        ))
    }
}

// ─── Stub: Pricing Engine ───────────────────────────────────────────

pub struct StubPricing;

#[async_trait]
impl PricingEngine for StubPricing {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    async fn get_price_msat(&self, _kind: u16) -> Result<u64, PricingError> {
        Ok(10)
    }

    async fn get_category_price_msat(
        &self,
        _category: konsensus_core::kind::KindCategory,
    ) -> Result<u64, PricingError> {
        Ok(10)
    }
}

// ─── Stub: Transport ────────────────────────────────────────────────

pub struct StubTransport;

#[async_trait]
impl MessageTransport for StubTransport {
    async fn send(&self, _peer: &NodeId, _envelope: &UkmEnvelope) -> Result<(), TransportError> {
        Ok(())
    }

    async fn recv(&self) -> Result<UkmEnvelope, TransportError> {
        // Block forever — tests don't call recv
        futures::future::pending().await
    }

    async fn connect(&self, _peer: &NodeId, _addr: &str) -> Result<(), TransportError> {
        Ok(())
    }

    async fn disconnect(&self, _peer: &NodeId) -> Result<(), TransportError> {
        Ok(())
    }

    async fn is_connected(&self, _peer: &NodeId) -> bool {
        false
    }

    async fn connected_peers(&self) -> Vec<NodeId> {
        Vec::new()
    }
}

// ─── Test Helper ────────────────────────────────────────────────────

/// Build the production router for a test, injecting a loopback
/// `ConnectInfo` so the rate-limit middleware can identify the caller.
///
/// In production the router is served with
/// `into_make_service_with_connect_info::<SocketAddr>()`, which populates
/// every request with the real peer address. `tower`'s `oneshot` — used by
/// these integration tests — bypasses that, leaving `ConnectInfo` absent.
///
/// HARD-8 makes the rate-limit middleware fail closed on a missing client
/// IP (a missing address must NOT masquerade as loopback), so tests must
/// supply an address explicitly. `MockConnectInfo` is axum's sanctioned
/// mechanism for exactly this. We use loopback because the tests run on the
/// same host; it carries no special rate-limit exemption.
pub fn test_router(state: Arc<AppState>) -> axum::Router {
    use axum::extract::connect_info::MockConnectInfo;
    use std::net::{Ipv4Addr, SocketAddr};

    build_router(state).layer(MockConnectInfo(SocketAddr::new(
        std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
        50000,
    )))
}

pub fn test_identity() -> NodeIdentity {
    NodeIdentity::from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "",
    )
    .unwrap()
}

pub fn test_state() -> Arc<AppState> {
    let identity = Arc::new(test_identity());
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let session_manager = Arc::new(konsensus_crypto::SessionManager::new(Arc::new(
        test_identity(),
    )));

    Arc::new(AppState {
        starter: Default::default(),
        identity: Arc::clone(&identity),
        storage: Arc::new(MemStorage::new()),
        lightning: Arc::new(StubLightning),
        chain: Arc::new(StubChain),
        pricing: Arc::new(StubPricing),
        gate: Arc::new(PaymentGate::new()),
        peer_registry: Arc::new(tokio::sync::RwLock::new(PeerRegistry::new())),
        transport: Arc::new(StubTransport),
        session_manager,
        jwt_secret: "test-jwt-secret-for-api-tests".into(),
        message_runtime: Default::default(),
        file_staging: Default::default(),
        auth_challenges: konsensus_api::AuthChallenges::new(),
        pairing: None,
        cors_enabled: false,
        operator_probes_enabled: true,
        sensitive_identity_routes_enabled: true,
        has_identity_passphrase: false,
        ws_broadcast: tokio::sync::broadcast::channel(16).0,
        call_devices: Default::default(),
        ws_delivery_broadcast: tokio::sync::broadcast::channel(16).0,
        rate_limiter: Arc::new(RateLimiter::new(100)),
        mnemonic_reveal_limiter: Arc::new(RateLimiter::mnemonic_reveal_default()),
        audit_log: Arc::new(AuditLog::open(tmp.path()).unwrap()),
        started_at: std::time::Instant::now(),
        content_dir: None,
        web_page_price_msat: None,
        peer_prices: Arc::new(konsensus_pricing::PeerPriceCache::new()),
        routing: Arc::new(konsensus_routing::RoutingTable::with_defaults()),
        plaintext_cipher: None,
        send_timestamps: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        invoice_requests: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        data_dir: None,
        backup_dir: None,
        peer_ln_pubkeys: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        peer_ln_key_proofs: Default::default(),
        lightning_backend: "mock".into(),
        chain_backend: "mock".into(),
        introduction: Default::default(),
        front_door: Default::default(),
        sponsor: Default::default(),
        stun_port: None,
        max_call_minutes: 60,
        call_reply_free: false,
        call_hangup_invoice: false,
        // These fixtures answer invoice requests without a payee binding;
        // tests/invoice_payee_binding.rs covers the default (refusing) mode.
        allow_unbound_invoice_payee: true,
        configured_stun_server: None,
        custody_mode: konsensus_api::custody::CustodyMode::LocalSeed,
        call_media: None,
        recovery_dir: None,
        gossip_validator: None,
    })
}

/// A separately constructed node, with its own identity and session manager.
pub fn independent_test_state() -> Arc<AppState> {
    let mut state = (*test_state()).clone();
    state.identity = Arc::new(NodeIdentity::generate().unwrap().1);
    state.session_manager = Arc::new(konsensus_crypto::SessionManager::new(Arc::clone(
        &state.identity,
    )));
    Arc::new(state)
}

/// Fixed AES master key for the plaintext cache in cipher-enabled tests.
pub const TEST_PLAINTEXT_KEY: [u8; 32] = [0x11u8; 32];

/// The plaintext-cache cipher paired with [`TEST_PLAINTEXT_KEY`]; use it to seed
/// encrypted plaintext that a cipher-enabled `AppState` can decrypt.
pub fn test_plaintext_cipher() -> konsensus_crypto::PlaintextCacheCipher {
    konsensus_crypto::PlaintextCacheCipher::new(&TEST_PLAINTEXT_KEY)
}

/// Like [`test_state_with_storage`] but with the plaintext-cache cipher configured
/// (keyed by [`TEST_PLAINTEXT_KEY`]), so the message-plaintext and search endpoints
/// can decrypt cached blobs seeded via [`test_plaintext_cipher`].
pub fn test_state_with_storage_and_cipher(storage: Arc<dyn Storage>) -> Arc<AppState> {
    let identity = Arc::new(test_identity());
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let session_manager = Arc::new(konsensus_crypto::SessionManager::new(Arc::new(
        test_identity(),
    )));

    Arc::new(AppState {
        starter: Default::default(),
        identity: Arc::clone(&identity),
        storage,
        lightning: Arc::new(StubLightning),
        chain: Arc::new(StubChain),
        pricing: Arc::new(StubPricing),
        gate: Arc::new(PaymentGate::new()),
        peer_registry: Arc::new(tokio::sync::RwLock::new(PeerRegistry::new())),
        transport: Arc::new(StubTransport),
        session_manager,
        jwt_secret: "test-jwt-secret-for-api-tests".into(),
        message_runtime: Default::default(),
        file_staging: Default::default(),
        auth_challenges: konsensus_api::AuthChallenges::new(),
        pairing: None,
        cors_enabled: false,
        operator_probes_enabled: true,
        sensitive_identity_routes_enabled: true,
        has_identity_passphrase: false,
        ws_broadcast: tokio::sync::broadcast::channel(16).0,
        call_devices: Default::default(),
        ws_delivery_broadcast: tokio::sync::broadcast::channel(16).0,
        rate_limiter: Arc::new(RateLimiter::new(100)),
        mnemonic_reveal_limiter: Arc::new(RateLimiter::mnemonic_reveal_default()),
        audit_log: Arc::new(AuditLog::open(tmp.path()).unwrap()),
        started_at: std::time::Instant::now(),
        content_dir: None,
        web_page_price_msat: None,
        peer_prices: Arc::new(konsensus_pricing::PeerPriceCache::new()),
        routing: Arc::new(konsensus_routing::RoutingTable::with_defaults()),
        plaintext_cipher: Some(Arc::new(test_plaintext_cipher())),
        send_timestamps: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        invoice_requests: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        data_dir: None,
        backup_dir: None,
        peer_ln_pubkeys: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        peer_ln_key_proofs: Default::default(),
        lightning_backend: "mock".into(),
        chain_backend: "mock".into(),
        introduction: Default::default(),
        front_door: Default::default(),
        sponsor: Default::default(),
        stun_port: None,
        max_call_minutes: 60,
        call_reply_free: false,
        call_hangup_invoice: false,
        allow_unbound_invoice_payee: true,
        configured_stun_server: None,
        custody_mode: konsensus_api::custody::CustodyMode::LocalSeed,
        call_media: None,
        recovery_dir: None,
        gossip_validator: None,
    })
}

pub fn test_state_with_storage(storage: Arc<dyn Storage>) -> Arc<AppState> {
    let identity = Arc::new(test_identity());
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let session_manager = Arc::new(konsensus_crypto::SessionManager::new(Arc::new(
        test_identity(),
    )));

    Arc::new(AppState {
        starter: Default::default(),
        identity: Arc::clone(&identity),
        storage,
        lightning: Arc::new(StubLightning),
        chain: Arc::new(StubChain),
        pricing: Arc::new(StubPricing),
        gate: Arc::new(PaymentGate::new()),
        peer_registry: Arc::new(tokio::sync::RwLock::new(PeerRegistry::new())),
        transport: Arc::new(StubTransport),
        session_manager,
        jwt_secret: "test-jwt-secret-for-api-tests".into(),
        message_runtime: Default::default(),
        file_staging: Default::default(),
        auth_challenges: konsensus_api::AuthChallenges::new(),
        pairing: None,
        cors_enabled: false,
        operator_probes_enabled: true,
        sensitive_identity_routes_enabled: true,
        has_identity_passphrase: false,
        ws_broadcast: tokio::sync::broadcast::channel(16).0,
        call_devices: Default::default(),
        ws_delivery_broadcast: tokio::sync::broadcast::channel(16).0,
        rate_limiter: Arc::new(RateLimiter::new(100)),
        mnemonic_reveal_limiter: Arc::new(RateLimiter::mnemonic_reveal_default()),
        audit_log: Arc::new(AuditLog::open(tmp.path()).unwrap()),
        started_at: std::time::Instant::now(),
        content_dir: None,
        web_page_price_msat: None,
        peer_prices: Arc::new(konsensus_pricing::PeerPriceCache::new()),
        routing: Arc::new(konsensus_routing::RoutingTable::with_defaults()),
        plaintext_cipher: None,
        send_timestamps: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        invoice_requests: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        data_dir: None,
        backup_dir: None,
        peer_ln_pubkeys: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        peer_ln_key_proofs: Default::default(),
        lightning_backend: "mock".into(),
        chain_backend: "mock".into(),
        introduction: Default::default(),
        front_door: Default::default(),
        sponsor: Default::default(),
        stun_port: None,
        max_call_minutes: 60,
        call_reply_free: false,
        call_hangup_invoice: false,
        allow_unbound_invoice_payee: true,
        configured_stun_server: None,
        custody_mode: konsensus_api::custody::CustodyMode::LocalSeed,
        call_media: None,
        recovery_dir: None,
        gossip_validator: None,
    })
}

/// A full-authority token, equivalent to what the key-proof issuer (`POST /auth/token`)
/// mints. The pre-existing suite exercises route behaviour, not authorization, so it keeps
/// the strongest token; scope *restriction* is proved separately in
/// `scope_enforcement_tests.rs` against a loopback-shaped token.
pub fn auth_header(state: &AppState) -> String {
    let node_id_hex = state.identity.node_id().to_hex();
    let token = auth::create_token(&node_id_hex, &state.jwt_secret, auth::Scope::all()).unwrap();
    format!("Bearer {token}")
}

pub fn test_state_with_content_dir(dir: std::path::PathBuf) -> Arc<AppState> {
    let identity = Arc::new(test_identity());
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let session_manager = Arc::new(konsensus_crypto::SessionManager::new(Arc::new(
        test_identity(),
    )));

    Arc::new(AppState {
        starter: Default::default(),
        identity: Arc::clone(&identity),
        storage: Arc::new(MemStorage::new()),
        lightning: Arc::new(StubLightning),
        chain: Arc::new(StubChain),
        pricing: Arc::new(StubPricing),
        gate: Arc::new(PaymentGate::new()),
        peer_registry: Arc::new(tokio::sync::RwLock::new(PeerRegistry::new())),
        transport: Arc::new(StubTransport),
        session_manager,
        jwt_secret: "test-jwt-secret-for-api-tests".into(),
        message_runtime: Default::default(),
        file_staging: Default::default(),
        auth_challenges: konsensus_api::AuthChallenges::new(),
        pairing: None,
        cors_enabled: false,
        operator_probes_enabled: true,
        sensitive_identity_routes_enabled: true,
        has_identity_passphrase: false,
        ws_broadcast: tokio::sync::broadcast::channel(16).0,
        call_devices: Default::default(),
        ws_delivery_broadcast: tokio::sync::broadcast::channel(16).0,
        rate_limiter: Arc::new(RateLimiter::new(100)),
        mnemonic_reveal_limiter: Arc::new(RateLimiter::mnemonic_reveal_default()),
        audit_log: Arc::new(AuditLog::open(tmp.path()).unwrap()),
        started_at: std::time::Instant::now(),
        content_dir: Some(dir),
        web_page_price_msat: Some(50),
        peer_prices: Arc::new(konsensus_pricing::PeerPriceCache::new()),
        routing: Arc::new(konsensus_routing::RoutingTable::with_defaults()),
        plaintext_cipher: None,
        send_timestamps: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        invoice_requests: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        data_dir: None,
        backup_dir: None,
        peer_ln_pubkeys: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        peer_ln_key_proofs: Default::default(),
        lightning_backend: "mock".into(),
        chain_backend: "mock".into(),
        introduction: Default::default(),
        front_door: Default::default(),
        sponsor: Default::default(),
        stun_port: None,
        max_call_minutes: 60,
        call_reply_free: false,
        call_hangup_invoice: false,
        allow_unbound_invoice_payee: true,
        configured_stun_server: None,
        custody_mode: konsensus_api::custody::CustodyMode::LocalSeed,
        call_media: None,
        recovery_dir: None,
        gossip_validator: None,
    })
}

pub fn test_state_with_data_dir(dir: std::path::PathBuf) -> Arc<AppState> {
    let identity = Arc::new(test_identity());
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let session_manager = Arc::new(konsensus_crypto::SessionManager::new(Arc::new(
        test_identity(),
    )));

    Arc::new(AppState {
        starter: Default::default(),
        identity: Arc::clone(&identity),
        storage: Arc::new(MemStorage::new()),
        lightning: Arc::new(StubLightning),
        chain: Arc::new(StubChain),
        pricing: Arc::new(StubPricing),
        gate: Arc::new(PaymentGate::new()),
        peer_registry: Arc::new(tokio::sync::RwLock::new(PeerRegistry::new())),
        transport: Arc::new(StubTransport),
        session_manager,
        jwt_secret: "test-jwt-secret-for-api-tests".into(),
        message_runtime: Default::default(),
        file_staging: Default::default(),
        auth_challenges: konsensus_api::AuthChallenges::new(),
        pairing: None,
        cors_enabled: false,
        operator_probes_enabled: true,
        sensitive_identity_routes_enabled: true,
        has_identity_passphrase: false,
        ws_broadcast: tokio::sync::broadcast::channel(16).0,
        call_devices: Default::default(),
        ws_delivery_broadcast: tokio::sync::broadcast::channel(16).0,
        rate_limiter: Arc::new(RateLimiter::new(100)),
        mnemonic_reveal_limiter: Arc::new(RateLimiter::mnemonic_reveal_default()),
        audit_log: Arc::new(AuditLog::open(tmp.path()).unwrap()),
        started_at: std::time::Instant::now(),
        content_dir: None,
        web_page_price_msat: None,
        peer_prices: Arc::new(konsensus_pricing::PeerPriceCache::new()),
        routing: Arc::new(konsensus_routing::RoutingTable::with_defaults()),
        plaintext_cipher: None,
        send_timestamps: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        invoice_requests: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        data_dir: Some(dir),
        backup_dir: None,
        peer_ln_pubkeys: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        peer_ln_key_proofs: Default::default(),
        lightning_backend: "mock".into(),
        chain_backend: "mock".into(),
        introduction: Default::default(),
        front_door: Default::default(),
        sponsor: Default::default(),
        stun_port: None,
        max_call_minutes: 60,
        call_reply_free: false,
        call_hangup_invoice: false,
        allow_unbound_invoice_payee: true,
        configured_stun_server: None,
        custody_mode: konsensus_api::custody::CustodyMode::LocalSeed,
        call_media: None,
        recovery_dir: None,
        gossip_validator: None,
    })
}

// ─── Connected Transport Stub ──────────────────────────────────────
//
// Unlike StubTransport (which returns is_connected=false for all peers),
// this transport tracks which peers are "connected" and records sent
// envelopes/frames for verification.

type InvoiceResponder =
    dyn Fn(String, u64) -> Option<konsensus_api::state::InvoiceResponseData> + Send + Sync;

pub struct ConnectedStubTransport {
    pub connected: std::sync::Mutex<std::collections::HashSet<NodeId>>,
    pub sent_envelopes: std::sync::Mutex<Vec<(NodeId, UkmEnvelope)>>,
    /// Invoice request fulfiller: when send_raw_frame receives a
    /// RequestInvoice frame, this closure produces the InvoiceResponseData.
    /// Used to simulate the peer responding to invoice requests.
    pub invoice_responder: Option<Box<InvoiceResponder>>,
    /// Shared reference to the invoice_requests map so the transport can
    /// fulfill pending requests (simulating the peer responding).
    pub invoice_requests: Arc<
        tokio::sync::Mutex<
            HashMap<
                String,
                tokio::sync::oneshot::Sender<konsensus_api::state::InvoiceRequestOutcome>,
            >,
        >,
    >,
    /// One live connection per peer, established when the stub was built.
    pub since: Option<std::time::Instant>,
    /// Every raw control frame sent (e.g. `PriceQuery`), in order.
    pub raw_frames: std::sync::Mutex<Vec<Vec<u8>>>,
    /// Capabilities each connected peer advertised (as `peer_info` renders
    /// them); a peer without an entry reports no peer info.
    pub peer_capabilities: std::sync::Mutex<HashMap<NodeId, Vec<String>>>,
    /// The purpose of every invoice request, in order.
    pub invoice_purposes: std::sync::Mutex<Vec<String>>,
    /// Answers an invoice request by its purpose before the responder does:
    /// `Some(Some(reason))` refuses it, `Some(None)` never answers it, `None`
    /// leaves it to the responder.
    pub invoice_refuser: Option<Box<InvoiceRefuser>>,
    /// Invoice requests whose purpose starts with one of these fail to send
    /// (`send_raw_frame` errs), as on a disconnect after the connected check.
    pub fail_send_for: std::sync::Mutex<Vec<String>>,
    /// Invoice requests whose purpose starts with one of these are sent, but
    /// their pending answer channel is dropped without an answer.
    pub drop_answer_for: std::sync::Mutex<Vec<String>>,
    /// The key each connected peer's current link delivered and that was
    /// verified, for peers whose link is modelled explicitly: `None` after a
    /// reconnect on which the peer sent no fresh Lightning info. A connected
    /// peer without an entry models a live, privileged link that delivered
    /// the key it is paid at.
    pub live_lightning_keys: std::sync::Mutex<HashMap<NodeId, Option<String>>>,
    /// Count of liveness checks after which every peer's link is dropped (its
    /// key no longer live), to model a reconnect between two checks.
    pub drop_links_after_checks: std::sync::Mutex<Option<usize>>,
    pub liveness_checks: std::sync::atomic::AtomicUsize,
    /// Answers a message-kind `PriceQuery` as a connected contact does: see
    /// [`ConnectedStubTransport::answering`]. `None` is a silent peer.
    pub price_answers: std::sync::Mutex<Option<Arc<PriceAnswers>>>,
}

/// Where a stub peer's price answers go, and what it charges.
pub struct PriceAnswers {
    pub cache: Arc<konsensus_pricing::PeerPriceCache>,
    pub pricing: Arc<dyn PricingEngine>,
    pub chain: Arc<dyn ChainProvider>,
}

type InvoiceRefuser = dyn Fn(&str) -> Option<Option<String>> + Send + Sync;

impl ConnectedStubTransport {
    pub fn new(
        connected_peers: Vec<NodeId>,
        invoice_requests: Arc<
            tokio::sync::Mutex<
                HashMap<
                    String,
                    tokio::sync::oneshot::Sender<konsensus_api::state::InvoiceRequestOutcome>,
                >,
            >,
        >,
    ) -> Self {
        Self {
            connected: std::sync::Mutex::new(connected_peers.into_iter().collect()),
            sent_envelopes: std::sync::Mutex::new(Vec::new()),
            invoice_responder: None,
            invoice_requests,
            since: Some(std::time::Instant::now()),
            raw_frames: std::sync::Mutex::new(Vec::new()),
            peer_capabilities: std::sync::Mutex::new(HashMap::new()),
            invoice_purposes: std::sync::Mutex::new(Vec::new()),
            invoice_refuser: None,
            fail_send_for: std::sync::Mutex::new(Vec::new()),
            drop_answer_for: std::sync::Mutex::new(Vec::new()),
            live_lightning_keys: std::sync::Mutex::new(HashMap::new()),
            drop_links_after_checks: std::sync::Mutex::new(None),
            liveness_checks: std::sync::atomic::AtomicUsize::new(0),
            price_answers: std::sync::Mutex::new(None),
        }
    }

    /// Connected to `peers`, which answer a `PriceQuery` for a message kind
    /// with `state`'s own tariff, as of `state`'s chain tip, into `state`'s
    /// price cache: a contact charging what this node charges. Call-tariff
    /// queries stay unanswered (each call test scripts its own answer), and a
    /// stub built with [`ConnectedStubTransport::new`] answers nothing.
    pub fn answering(peers: Vec<NodeId>, state: &AppState) -> Self {
        Self::new(peers, Arc::clone(&state.invoice_requests)).with_price_answers(PriceAnswers {
            cache: Arc::clone(&state.peer_prices),
            pricing: Arc::clone(&state.pricing),
            chain: Arc::clone(&state.chain),
        })
    }

    /// See [`ConnectedStubTransport::price_answers`].
    pub fn with_price_answers(self, answers: PriceAnswers) -> Self {
        *self.price_answers.lock().unwrap() = Some(Arc::new(answers));
        self
    }

    /// From now on the connected peers answer price queries for `state`, as
    /// [`ConnectedStubTransport::answering`] does (for a stub built before
    /// its state).
    pub fn answer_for(&self, state: &AppState) {
        *self.price_answers.lock().unwrap() = Some(Arc::new(PriceAnswers {
            cache: Arc::clone(&state.peer_prices),
            pricing: Arc::clone(&state.pricing),
            chain: Arc::clone(&state.chain),
        }));
    }

    /// `peer` reconnected without sending its Lightning info again: a key kept
    /// from its earlier link is no longer live.
    pub fn reconnect_without_lightning_info(&self, peer: NodeId) {
        self.live_lightning_keys.lock().unwrap().insert(peer, None);
    }

    /// `peer` sent `key` on the current link and it was verified.
    pub fn deliver_lightning_info(&self, peer: NodeId, key: &str) {
        self.live_lightning_keys.lock().unwrap().insert(peer, Some(key.to_owned()));
    }

    /// The link drops after `checks` more liveness checks.
    pub fn drop_links_after_liveness_checks(&self, checks: usize) {
        *self.drop_links_after_checks.lock().unwrap() =
            Some(self.liveness_checks.load(std::sync::atomic::Ordering::SeqCst) + checks);
    }

    /// See [`ConnectedStubTransport::invoice_refuser`].
    pub fn with_invoice_refuser(
        mut self,
        refuser: impl Fn(&str) -> Option<Option<String>> + Send + Sync + 'static,
    ) -> Self {
        self.invoice_refuser = Some(Box::new(refuser));
        self
    }

    /// `peer` advertised `capabilities` in its Hello (e.g. `Custom("room_binding_v1")`).
    pub fn advertise(&self, peer: NodeId, capabilities: &[&str]) {
        self.peer_capabilities
            .lock()
            .unwrap()
            .insert(peer, capabilities.iter().map(|c| c.to_string()).collect());
    }

    pub fn with_invoice_responder(
        mut self,
        responder: impl Fn(String, u64) -> Option<konsensus_api::state::InvoiceResponseData>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        self.invoice_responder = Some(Box::new(responder));
        self
    }
}

#[async_trait]
impl MessageTransport for ConnectedStubTransport {
    async fn send(&self, peer: &NodeId, envelope: &UkmEnvelope) -> Result<(), TransportError> {
        if !self.connected.lock().unwrap().contains(peer) {
            return Err(TransportError::NotConnected(peer.to_hex()));
        }
        self.sent_envelopes
            .lock()
            .unwrap()
            .push((*peer, envelope.clone()));
        Ok(())
    }

    async fn recv(&self) -> Result<UkmEnvelope, TransportError> {
        futures::future::pending().await
    }

    async fn connect(&self, _peer: &NodeId, _addr: &str) -> Result<(), TransportError> {
        Ok(())
    }

    async fn disconnect(&self, _peer: &NodeId) -> Result<(), TransportError> {
        Ok(())
    }

    async fn is_connected(&self, peer: &NodeId) -> bool {
        self.connected.lock().unwrap().contains(peer)
    }

    fn peer_lightning_key_live(&self, peer: &NodeId, key: &str) -> bool {
        let checks = self.liveness_checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.drop_links_after_checks.lock().unwrap().is_some_and(|after| checks >= after) {
            return false;
        }
        self.connected.lock().unwrap().contains(peer)
            && self.live_lightning_keys.lock().unwrap().get(peer).is_none_or(|live| live.as_deref() == Some(key))
    }

    async fn connected_since(&self, peer: &NodeId) -> Option<std::time::Instant> {
        self.since
            .filter(|_| self.connected.lock().unwrap().contains(peer))
    }

    async fn peer_info(&self, peer: &NodeId) -> Option<konsensus_core::traits::ConnectedPeerInfo> {
        if !self.connected.lock().unwrap().contains(peer) {
            return None;
        }
        let capabilities = self.peer_capabilities.lock().unwrap().get(peer)?.clone();
        Some(konsensus_core::traits::ConnectedPeerInfo {
            tier: "T1".into(),
            capabilities,
        })
    }

    async fn connected_peers(&self) -> Vec<NodeId> {
        self.connected.lock().unwrap().iter().cloned().collect()
    }

    async fn send_raw_frame(
        &self,
        peer: &NodeId,
        frame_bytes: &[u8],
    ) -> Result<(), TransportError> {
        self.raw_frames.lock().unwrap().push(frame_bytes.to_vec());
        let answers = self.price_answers.lock().unwrap().clone();
        if let (Some(answers), Ok(konsensus_message::wire::Frame::PriceQuery { kind })) =
            (answers, konsensus_message::wire::Frame::from_bytes(frame_bytes))
        {
            let call = matches!(kind, konsensus_core::kind::KIND_CALL_INVITE | konsensus_core::kind::KIND_CALL_BLOCK);
            if !call && self.connected.lock().unwrap().contains(peer) {
                if let (Ok(price), Ok(height)) =
                    (answers.pricing.get_price_msat(kind).await, answers.chain.get_block_height().await)
                {
                    answers.cache.update_kind_price(*peer, kind, price, height).await;
                }
            }
            return Ok(());
        }
        // Parse the frame to detect invoice requests and auto-respond.
        if let Ok(konsensus_message::wire::Frame::RequestInvoice {
            ref request_id,
            amount_msat,
            ref purpose,
        }) = konsensus_message::wire::Frame::from_bytes(frame_bytes)
        {
            self.invoice_purposes.lock().unwrap().push(purpose.clone());
            if self.fail_send_for.lock().unwrap().iter().any(|prefix| purpose.starts_with(prefix.as_str())) {
                return Err(TransportError::ConnectionFailed("stub: send failed".into()));
            }
            if self.drop_answer_for.lock().unwrap().iter().any(|prefix| purpose.starts_with(prefix.as_str())) {
                let (invoice_requests, req_id) = (Arc::clone(&self.invoice_requests), request_id.clone());
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    drop(invoice_requests.lock().await.remove(&req_id));
                });
                return Ok(());
            }
            if let Some(answer) = self.invoice_refuser.as_ref().and_then(|refuser| refuser(purpose)) {
                if let Some(reason) = answer {
                    let (invoice_requests, req_id, recipient) =
                        (Arc::clone(&self.invoice_requests), request_id.clone(), *peer);
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                        if let Some(tx) = invoice_requests.lock().await.remove(&req_id) {
                            let _ = tx.send(Err(konsensus_api::state::InvoiceResponseError { recipient, reason }));
                        }
                    });
                }
                return Ok(());
            }
            if let Some(ref responder) = self.invoice_responder {
                if let Some(response_data) = responder(request_id.clone(), amount_msat) {
                    let invoice_requests = Arc::clone(&self.invoice_requests);
                    let req_id = request_id.clone();
                    // Fulfill the pending request asynchronously.
                    tokio::spawn(async move {
                        // Brief delay to simulate network round-trip.
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                        let mut map = invoice_requests.lock().await;
                        if let Some(tx) = map.remove(&req_id) {
                            let _ = tx.send(Ok(response_data));
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

// ─── Test BOLT11 Invoice Helper ────────────────────────────────────

/// Create a valid BOLT11 invoice string for test purposes.
///
/// Uses the lightning-invoice InvoiceBuilder with a deterministic key.
/// An invoice of its own each time, as every wallet makes them.
pub fn create_test_bolt11(amount_msat: u64) -> String {
    create_test_bolt11_with_hash(amount_msat, rand::random())
}

/// The preimages of the invoices made here, by payment hash.
static PREIMAGES: std::sync::Mutex<std::collections::BTreeMap<String, [u8; 32]>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// The preimage of an invoice made here, hex, as a wallet learns it by paying.
pub fn preimage_of(payment_hash: &str) -> Option<String> {
    PREIMAGES.lock().unwrap().get(payment_hash).map(hex::encode)
}

pub fn create_test_bolt11_with_hash(amount_msat: u64, hash_seed: [u8; 32]) -> String {
    create_test_bolt11_for(amount_msat, hash_seed, "konsensus test", 3_600)
}

/// `description` and lifetime as the payee chooses them: an admission binds its
/// request id and lives less than a minute.
pub fn create_test_bolt11_for(amount_msat: u64, hash_seed: [u8; 32], description: &str, expiry_secs: u64) -> String {
    use bitcoin::hashes::{sha256, Hash};
    use lightning_invoice::{Currency, InvoiceBuilder};

    let payment_hash = sha256::Hash::hash(&hash_seed);
    PREIMAGES.lock().unwrap().insert(payment_hash.to_string(), hash_seed);
    let payment_secret = lightning_invoice::PaymentSecret([42u8; 32]);

    let invoice = InvoiceBuilder::new(Currency::BitcoinTestnet)
        .description(description.into())
        .payment_hash(payment_hash)
        .payment_secret(payment_secret)
        .current_timestamp()
        .min_final_cltv_expiry_delta(18)
        .expiry_time(std::time::Duration::from_secs(expiry_secs))
        .amount_milli_satoshis(amount_msat)
        .build_signed(|hash| {
            let secp = secp256k1::Secp256k1::new();
            let key = secp256k1::SecretKey::from_slice(&[1u8; 32]).unwrap();
            secp.sign_ecdsa_recoverable(hash, &key)
        })
        .unwrap();

    invoice.to_string()
}

// ─── E2EE Session Setup Helper ─────────────────────────────────────

/// Create a peer identity and establish an E2EE session with it in
/// the given session manager. Returns the peer's NodeId.
pub async fn setup_e2ee_session(session_manager: &konsensus_crypto::SessionManager) -> NodeId {
    setup_e2ee_session_with_mnemonic(
        session_manager,
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
    )
    .await
}

/// Like [`setup_e2ee_session`], but lets the caller pick the peer's mnemonic so
/// multiple *distinct* peers can be established against the same session manager
/// (e.g. the members of a room fan-out). Returns the peer's NodeId.
pub async fn setup_e2ee_session_with_mnemonic(
    session_manager: &konsensus_crypto::SessionManager,
    mnemonic: &str,
) -> NodeId {
    let peer_identity = NodeIdentity::from_mnemonic(mnemonic, "").unwrap();
    let peer_id = *peer_identity.node_id();

    // Create the peer's session manager to get a prekey bundle.
    let peer_sm = konsensus_crypto::SessionManager::new(Arc::new(peer_identity));
    let peer_bundle = peer_sm.prekey_bundle().await;

    // Our session manager initiates a sender session with the peer.
    session_manager
        .initiate_session(&peer_id, &peer_bundle)
        .await
        .unwrap();

    peer_id
}

pub fn test_state_with_gossip() -> Arc<AppState> {
    let identity = Arc::new(test_identity());
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let session_manager = Arc::new(konsensus_crypto::SessionManager::new(Arc::new(
        test_identity(),
    )));

    Arc::new(AppState {
        starter: Default::default(),
        identity: Arc::clone(&identity),
        storage: Arc::new(MemStorage::new()),
        lightning: Arc::new(StubLightning),
        chain: Arc::new(StubChain),
        pricing: Arc::new(StubPricing),
        gate: Arc::new(PaymentGate::new()),
        peer_registry: Arc::new(tokio::sync::RwLock::new(PeerRegistry::new())),
        transport: Arc::new(StubTransport),
        session_manager,
        jwt_secret: "test-jwt-secret-for-api-tests".into(),
        message_runtime: Default::default(),
        file_staging: Default::default(),
        auth_challenges: konsensus_api::AuthChallenges::new(),
        pairing: None,
        cors_enabled: false,
        operator_probes_enabled: true,
        sensitive_identity_routes_enabled: true,
        has_identity_passphrase: false,
        ws_broadcast: tokio::sync::broadcast::channel(16).0,
        call_devices: Default::default(),
        ws_delivery_broadcast: tokio::sync::broadcast::channel(16).0,
        rate_limiter: Arc::new(RateLimiter::new(100)),
        mnemonic_reveal_limiter: Arc::new(RateLimiter::mnemonic_reveal_default()),
        audit_log: Arc::new(AuditLog::open(tmp.path()).unwrap()),
        started_at: std::time::Instant::now(),
        content_dir: None,
        web_page_price_msat: None,
        peer_prices: Arc::new(konsensus_pricing::PeerPriceCache::new()),
        routing: Arc::new(konsensus_routing::RoutingTable::with_defaults()),
        plaintext_cipher: None,
        send_timestamps: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        invoice_requests: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        data_dir: None,
        backup_dir: None,
        peer_ln_pubkeys: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        peer_ln_key_proofs: Default::default(),
        lightning_backend: "mock".into(),
        chain_backend: "mock".into(),
        introduction: Default::default(),
        front_door: Default::default(),
        sponsor: Default::default(),
        stun_port: None,
        max_call_minutes: 60,
        call_reply_free: false,
        call_hangup_invoice: false,
        allow_unbound_invoice_payee: true,
        configured_stun_server: None,
        custody_mode: konsensus_api::custody::CustodyMode::LocalSeed,
        call_media: None,
        recovery_dir: None,
        gossip_validator: Some(Arc::new(konsensus_gossip::GossipValidator::new(
            Default::default(),
        ))),
    })
}

/// Helper: build a test UKM envelope and store it in state.
pub async fn store_test_envelope(state: &AppState) -> String {
    use konsensus_core::{PaymentProof, UkmEnvelopeBuilder};
    use sha2::{Digest, Sha256};

    let sender = *state.identity.node_id();
    let recipient = Recipient::Node(sender); // send to self for testing
    let preimage = [0xABu8; 32];
    let hash: [u8; 32] = Sha256::digest(preimage).into();
    let proof = PaymentProof::new(hash, preimage, 10);

    let mut envelope = UkmEnvelopeBuilder::new(
        100, // KIND_CHAT
        sender,
        recipient,
        b"encrypted-test-data".to_vec(),
        proof,
    )
    .build();

    let sig = state.identity.sign(&envelope.signable_bytes());
    envelope.signature = konsensus_core::Signature::from_ed25519(&sig);

    let msg_id = envelope.id.to_hex();
    state.storage.store_message(&envelope).await.unwrap();
    msg_id
}

/// Store a to-self message with a distinct id (varied by `distinct`) plus its
/// plaintext encrypted under [`test_plaintext_cipher`], so search/plaintext
/// endpoints on a cipher-enabled state can decrypt it. Returns the message id.
pub async fn store_test_message_with_plaintext(
    state: &AppState,
    distinct: &[u8],
    plaintext: &str,
) -> String {
    use konsensus_core::{PaymentProof, UkmEnvelopeBuilder};
    use sha2::{Digest, Sha256};

    let sender = *state.identity.node_id();
    let recipient = Recipient::Node(sender);
    let preimage = [0xABu8; 32];
    let hash: [u8; 32] = Sha256::digest(preimage).into();
    let proof = PaymentProof::new(hash, preimage, 10);

    // `distinct` varies the ciphertext so each message gets a unique id.
    let mut envelope =
        UkmEnvelopeBuilder::new(100, sender, recipient, distinct.to_vec(), proof).build();
    let sig = state.identity.sign(&envelope.signable_bytes());
    envelope.signature = konsensus_core::Signature::from_ed25519(&sig);

    let msg_id = envelope.id.to_hex();
    state.storage.store_message(&envelope).await.unwrap();

    let encrypted = test_plaintext_cipher()
        .encrypt(&msg_id, plaintext.as_bytes())
        .unwrap();
    state
        .storage
        .store_message_plaintext(&envelope.id, &encrypted)
        .await
        .unwrap();
    msg_id
}

/// A `LightningProvider` that counts every money-moving call, delegating the rest to
/// [`StubLightning`].
///
/// Exists so a test can assert *no payment was dispatched* rather than merely that a
/// request returned 403. A status code alone does not distinguish "refused before the
/// handler ran" from "ran, paid, then failed".
#[derive(Default)]
pub struct CountingLightning {
    /// Incremented by `pay_invoice`, `keysend`, `send_onchain` and `open_channel`.
    pub money_calls: std::sync::atomic::AtomicUsize,
    /// Incremented by `create_invoice` — a receive-side action, counted separately.
    pub invoice_calls: std::sync::atomic::AtomicUsize,
}

impl CountingLightning {
    pub fn money(&self) -> usize {
        self.money_calls.load(std::sync::atomic::Ordering::SeqCst)
    }
    pub fn invoices(&self) -> usize {
        self.invoice_calls.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn bump(counter: &std::sync::atomic::AtomicUsize) {
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[async_trait]
impl LightningProvider for CountingLightning {
    async fn pay_invoice_with_fee_limit(
        &self,
        invoice: &str,
        _cap: u64,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.pay_invoice(invoice).await
    }

    async fn keysend_with_fee_limit(
        &self,
        dest: &str,
        amount: u64,
        memo: Option<&str>,
        _cap: u64,
    ) -> Result<
        konsensus_core::traits::lightning::PaymentDetails,
        konsensus_core::traits::lightning::LightningError,
    > {
        self.keysend(dest, amount, memo).await
    }

    async fn create_invoice(
        &self,
        amount_msat: u64,
        description: &str,
        expiry_secs: u32,
    ) -> Result<Invoice, LightningError> {
        Self::bump(&self.invoice_calls);
        StubLightning
            .create_invoice(amount_msat, description, expiry_secs)
            .await
    }
    async fn pay_invoice(&self, bolt11: &str) -> Result<PaymentDetails, LightningError> {
        Self::bump(&self.money_calls);
        StubLightning.pay_invoice(bolt11).await
    }
    async fn get_payment_status(&self, hash: &str) -> Result<PaymentDetails, LightningError> {
        StubLightning.get_payment_status(hash).await
    }
    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        StubLightning.get_balance_msat().await
    }
    async fn list_payments(&self, limit: u32) -> Result<Vec<PaymentDetails>, LightningError> {
        StubLightning.list_payments(limit).await
    }
    async fn keysend(
        &self,
        dest_pubkey: &str,
        amount_msat: u64,
        memo: Option<&str>,
    ) -> Result<PaymentDetails, LightningError> {
        Self::bump(&self.money_calls);
        StubLightning.keysend(dest_pubkey, amount_msat, memo).await
    }
    async fn is_available(&self) -> bool {
        StubLightning.is_available().await
    }
    async fn get_funding_address(&self) -> Option<String> {
        StubLightning.get_funding_address().await
    }
    async fn send_onchain(
        &self,
        address: &str,
        amount_sats: u64,
        fee_rate_sat_per_vb: Option<f32>,
    ) -> Result<String, LightningError> {
        Self::bump(&self.money_calls);
        StubLightning
            .send_onchain(address, amount_sats, fee_rate_sat_per_vb)
            .await
    }
    async fn open_channel(
        &self,
        peer_pubkey: &str,
        peer_addr: &str,
        amount_sats: u64,
        announce: bool,
        fee_rate_sat_per_vb: Option<f32>,
    ) -> Result<String, LightningError> {
        Self::bump(&self.money_calls);
        StubLightning
            .open_channel(
                peer_pubkey,
                peer_addr,
                amount_sats,
                announce,
                fee_rate_sat_per_vb,
            )
            .await
    }
    async fn close_channel(
        &self,
        channel_id: &str,
        force: bool,
    ) -> Result<Option<String>, LightningError> {
        StubLightning.close_channel(channel_id, force).await
    }
}

/// `test_state()` with a caller-supplied Lightning provider, so a test can count
/// money-moving calls. Mirrors the literal above; keep the two in step.
pub fn test_state_with_lightning(lightning: Arc<dyn LightningProvider>) -> Arc<AppState> {
    test_state_with_lightning_and_storage(lightning, Arc::new(MemStorage::new()))
}

pub fn test_state_with_lightning_and_storage(
    lightning: Arc<dyn LightningProvider>,
    storage: Arc<dyn Storage>,
) -> Arc<AppState> {
    let identity = Arc::new(test_identity());
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let session_manager = Arc::new(konsensus_crypto::SessionManager::new(Arc::new(
        test_identity(),
    )));

    Arc::new(AppState {
        starter: Default::default(),
        identity: Arc::clone(&identity),
        storage,
        lightning,
        chain: Arc::new(StubChain),
        pricing: Arc::new(StubPricing),
        gate: Arc::new(PaymentGate::new()),
        peer_registry: Arc::new(tokio::sync::RwLock::new(PeerRegistry::new())),
        transport: Arc::new(StubTransport),
        session_manager,
        jwt_secret: "test-jwt-secret-for-api-tests".into(),
        message_runtime: Default::default(),
        file_staging: Default::default(),
        auth_challenges: konsensus_api::AuthChallenges::new(),
        pairing: None,
        cors_enabled: false,
        operator_probes_enabled: true,
        sensitive_identity_routes_enabled: true,
        has_identity_passphrase: false,
        ws_broadcast: tokio::sync::broadcast::channel(16).0,
        call_devices: Default::default(),
        ws_delivery_broadcast: tokio::sync::broadcast::channel(16).0,
        rate_limiter: Arc::new(RateLimiter::new(100)),
        mnemonic_reveal_limiter: Arc::new(RateLimiter::mnemonic_reveal_default()),
        audit_log: Arc::new(AuditLog::open(tmp.path()).unwrap()),
        started_at: std::time::Instant::now(),
        content_dir: None,
        web_page_price_msat: None,
        peer_prices: Arc::new(konsensus_pricing::PeerPriceCache::new()),
        routing: Arc::new(konsensus_routing::RoutingTable::with_defaults()),
        plaintext_cipher: None,
        send_timestamps: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        invoice_requests: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        data_dir: None,
        backup_dir: None,
        peer_ln_pubkeys: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        peer_ln_key_proofs: Default::default(),
        lightning_backend: "mock".into(),
        chain_backend: "mock".into(),
        introduction: Default::default(),
        front_door: Default::default(),
        sponsor: Default::default(),
        stun_port: None,
        max_call_minutes: 60,
        call_reply_free: false,
        call_hangup_invoice: false,
        allow_unbound_invoice_payee: true,
        configured_stun_server: None,
        custody_mode: konsensus_api::custody::CustodyMode::LocalSeed,
        call_media: None,
        recovery_dir: None,
        gossip_validator: None,
    })
}

/// A session store whose saves can be made to fail, for all peers or for one.
#[derive(Default)]
pub struct FlakySessionStore {
    data: std::sync::Mutex<HashMap<NodeId, Vec<u8>>>,
    fail_all: std::sync::atomic::AtomicBool,
    fail_peer: std::sync::Mutex<Option<NodeId>>,
}

impl FlakySessionStore {
    pub fn fail_all(&self, fail: bool) {
        self.fail_all
            .store(fail, std::sync::atomic::Ordering::SeqCst);
    }
    pub fn fail_peer(&self, peer: Option<NodeId>) {
        *self.fail_peer.lock().unwrap() = peer;
    }
}

#[async_trait]
impl konsensus_crypto::SessionStore for FlakySessionStore {
    async fn save_session(
        &self,
        peer: &NodeId,
        state: &[u8],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if self.fail_all.load(std::sync::atomic::Ordering::SeqCst)
            || *self.fail_peer.lock().unwrap() == Some(*peer)
        {
            return Err("test: disk full".into());
        }
        self.data.lock().unwrap().insert(*peer, state.to_vec());
        Ok(())
    }
    async fn load_session(
        &self,
        peer: &NodeId,
    ) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(self.data.lock().unwrap().get(peer).cloned())
    }
    async fn delete_session(
        &self,
        peer: &NodeId,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.data.lock().unwrap().remove(peer);
        Ok(())
    }
    async fn list_sessions(&self) -> Result<Vec<NodeId>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(self.data.lock().unwrap().keys().copied().collect())
    }
}

/// `peer`'s price table as a connected contact sends it on connect: this
/// node's own tariff for every category, fresh at `state`'s chain tip. For
/// tests about something other than pricing whose transport answers no
/// `PriceQuery`.
pub async fn contact_price_table(state: &AppState, peer: NodeId) {
    use konsensus_core::kind::KindCategory::*;
    let mut prices = HashMap::new();
    for category in [Communication, StructuredData, FilesMedia, Collaboration, RealTimeSignaling, WebContent, Storage, Control, AppExtension] {
        let price = state.pricing.get_category_price_msat(category).await.unwrap();
        prices.insert(konsensus_pricing::peer_prices::category_to_string(category), price);
    }
    // As a node publishes it: each kind with a tariff of its own under its key.
    for kind in konsensus_pricing::static_pricing::OWN_TARIFF_KINDS {
        let price = state.pricing.get_price_msat(kind).await.unwrap();
        prices.insert(konsensus_pricing::peer_prices::kind_key(kind), price);
    }
    let tip = state.chain.get_block_height().await.unwrap();
    state.peer_prices.update(peer, prices, tip, 0, 0.0).await;
}
