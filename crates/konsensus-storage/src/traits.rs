//! Storage trait — the interface implemented by SQLite and PostgreSQL backends.

use async_trait::async_trait;

use konsensus_core::{
    HostingContractState, MessageId, NodeId, Nonce, OperatorHostingContract,
    OperatorHostingPayment, Recipient, RoomId, UkmEnvelope,
};

use crate::calendar::{CalendarAdmission, CalendarEventRecord, RsvpRecord};
use crate::error::StorageError;
use crate::invites::{
    AcceptedInviteRecord, InviteIssuedRecord, InviteSchemaCapabilities, InviteState,
};
use crate::models::{EnergyRow, FileMetadata, FileRecord, OnboardingStateRecord, Peer, Room};
use crate::reactions::ReactionRecord;

/// Outcome of the durable recipient acceptance transaction. `Withdrawn`: this
/// exact envelope (same id and sender) was accepted and later withdrawn by the
/// application (`reject_accepted_envelope`, receipt `accepted = -1`); its
/// payment stays burned and it is never acknowledged or re-accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaidAcceptance {
    Accepted,
    AlreadyAccepted,
    NonceReused,
    PaymentReused,
    Withdrawn,
}

/// Active receiver deferrals retained for one payment proof.
pub const MAX_DEFERRALS_PER_PROOF: i64 = 3;
/// Active receiver deferrals retained for one sender across payment proofs.
pub const MAX_DEFERRALS_PER_SENDER: i64 = 12;
/// Local retention window, matching the default envelope freshness window.
/// A paid envelope's deferral that expired unredeemed: its proof was never
/// burned. Nothing secret: no preimage, no ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiredDeferral {
    pub message_id: String,
    pub payment_hash: String,
    pub amount_msat: i64,
}

pub const ENVELOPE_DEFERRAL_TTL_MS: i64 = 5 * 60 * 1000;
/// Maximum expired rows reclaimed by one maintenance or insertion sweep.
pub const DEFERRAL_CLEANUP_BATCH: u32 = 256;

pub(crate) fn deferral_now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64).unwrap_or(0)
}

/// Device-delivery outcome stored in the existing immutable payment receipt.
/// Negative values cannot be mistaken for ordinary paid acceptance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallInviteOutcome { Pending, Fetched, NotReachable }

impl CallInviteOutcome {
    pub(crate) fn stored(self) -> i32 {
        match self { Self::Pending => -2, Self::Fetched => 1, Self::NotReachable => -3 }
    }
    pub(crate) fn from_stored(value: i32) -> Option<Self> {
        match value { -2 => Some(Self::Pending), 1 => Some(Self::Fetched), -3 => Some(Self::NotReachable), _ => None }
    }
}

/// How a device wait's expiry resolved against delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallInviteExpiry {
    /// Not delivered: marked not reachable, held, and its awaiting row ended.
    Expired,
    /// A device delivery committed first: the call is ringing or live.
    Delivered,
    /// Neither: the call moved on without a delivery. Nothing was written.
    Gone,
}

/// Backend-agnostic storage interface for UKM envelopes, rooms, peers, and nonces.
#[async_trait]
pub trait Storage: Send + Sync {
    async fn record_upgrade_envelope(&self, id: &MessageId) -> Result<Option<UkmEnvelope>, StorageError> {
        self.get_message(id).await
    }

    /// after is the previous RecordRow::scan_after opaque cursor, not its ID.
    async fn record_upgrade_rows(&self, _table: crate::record_upgrade::RecordTable, _after: Option<&str>, _limit: u32) -> Result<Vec<crate::record_upgrade::RecordRow>, StorageError> {
        Err(StorageError::Unsupported("record format upgrade".into()))
    }
    async fn record_upgrade_row(&self, _table: crate::record_upgrade::RecordTable, _id: &str) -> Result<Option<crate::record_upgrade::RecordRow>, StorageError> {
        Err(StorageError::Unsupported("record format reread".into()))
    }
    async fn record_upgrade_replace(&self, _table: crate::record_upgrade::RecordTable, _old: &crate::record_upgrade::RecordRow, _new: &crate::record_upgrade::RecordRow) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("record format upgrade".into()))
    }

    /// Exact immutable receipt binding; timestamp/signature renewal is allowed.
    async fn call_invite_outcome(&self, _envelope: &UkmEnvelope) -> Result<Option<CallInviteOutcome>, StorageError> {
        Ok(None)
    }

    /// Update an existing paid invite's outcome without inserting replay keys.
    async fn call_invite_set_outcome(&self, _id: &MessageId, _peer: &NodeId, _outcome: CallInviteOutcome) -> Result<(), StorageError> {
        Err(StorageError::Unsupported("call invite outcome".into()))
    }

    /// Record a device delivery atomically: the invite's receipt becomes
    /// `Fetched` and its call row is written in one transaction, so no reader
    /// and no restart can observe one without the other.
    async fn call_invite_deliver(&self, _id: &MessageId, _peer: &NodeId, _call_id: &str, _entry: &konsensus_core::payloads::call::CallEntry) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("call invite delivery".into()))
    }

    /// Record `offer` as the caller's current paid offer for this call row.
    async fn call_offer_bind(&self, _peer: &NodeId, _call_id: &str, _offer: &MessageId) -> Result<(), StorageError> {
        Err(StorageError::Unsupported("call offer binding".into()))
    }

    /// The caller's current paid offer for this call row, if bound.
    async fn call_offer(&self, _peer: &NodeId, _call_id: &str) -> Result<Option<MessageId>, StorageError> {
        Ok(None)
    }

    /// Expire a device wait atomically against delivery: only while the
    /// invite's receipt is still pending (or already not reachable, on a
    /// retry) mark it not reachable, re-hold the envelope and end the
    /// awaiting row of this generation (`deadline_ms`). Writes nothing when a
    /// delivery committed first, or the call moved on without one.
    async fn call_invite_expire(&self, _id: &MessageId, _peer: &NodeId, _call_id: &str, _deadline_ms: u64) -> Result<CallInviteExpiry, StorageError> {
        Err(StorageError::Unsupported("call invite expiry".into()))
    }

    /// Startup: withdraw at most `max` pending device waits, retaining refusals.
    /// Returns each withdrawn invite (message id, caller) so the caller can
    /// be told it is not reachable instead of waiting out its answer window.
    async fn call_invite_recover(&self, _max: u32) -> Result<Vec<(MessageId, NodeId)>, StorageError> {
        Ok(Vec::new())
    }

    async fn starter_request_get(&self, id: &str) -> Result<Option<crate::starter_request::StarterRequest>, StorageError> {
        let _ = id;
        Err(StorageError::Unsupported("starter newcomer".into()))
    }

    async fn starter_request_current(&self) -> Result<Option<crate::starter_request::StarterRequest>, StorageError> {

        Err(StorageError::Unsupported("starter newcomer".into()))
    }

    async fn starter_request_create(&self, r: &crate::starter_request::StarterRequest) -> Result<(crate::starter_request::StarterRequest, bool), StorageError> {
        let _ = r;
        Err(StorageError::Unsupported("starter newcomer".into()))
    }

    async fn starter_request_adopt(&self, r: &crate::starter_request::StarterRequest) -> Result<crate::starter_request::StarterRequest, StorageError> {
        let _ = r;
        Err(StorageError::Unsupported("starter newcomer".into()))
    }

    async fn starter_request_rearm(&self, id: &str) -> Result<(), StorageError> {
        let _=id; Err(StorageError::Unsupported("starter newcomer".into()))
    }

    async fn starter_request_save(&self, r: &crate::starter_request::StarterRequest) -> Result<(), StorageError> {
        let _ = r;
        Err(StorageError::Unsupported("starter newcomer".into()))
    }

    async fn starter_request_retry(&self, id: &str, now: i64) -> Result<crate::starter_request::StarterRequest, StorageError> {
        let _ = id; let _ = now;
        Err(StorageError::Unsupported("starter newcomer".into()))
    }

    async fn starter_update(
        &self,
        _update: crate::starter::StarterUpdate,
        _now: Option<i64>,
    ) -> Result<crate::starter::StarterOutcome, StorageError> {
        Err(StorageError::Unsupported("starter hub".into()))
    }
    async fn starter_grants(&self) -> Result<Vec<crate::starter::StarterGrant>, StorageError> {
        Err(StorageError::Unsupported("starter hub".into()))
    }
    async fn starter_query(
        &self,
        _query: crate::starter::StarterQuery,
    ) -> Result<Vec<crate::starter::StarterGrant>, StorageError> {
        Err(StorageError::Unsupported("starter queries".into()))
    }
    async fn starter_has_served_invite(&self, _peer: &[u8; 32]) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("starter invite lookup".into()))
    }
    async fn starter_counters(&self) -> Result<crate::starter::StarterCounters, StorageError> {
        Err(StorageError::Unsupported("starter hub".into()))
    }
    /// Local at-rest read diagnostics, never exposed by public health.
    fn storage_read_health(&self) -> crate::StorageReadHealth {
        crate::StorageReadHealth::default()
    }

    /// Raw bounded keyset read. Backends must preserve timestamp/id ordering.
    async fn message_page(&self, query: &crate::MessageListQuery<'_>, limit: u32, before: Option<u64>, cursor: Option<&crate::ListCursor<u64>>) -> Result<Vec<UkmEnvelope>, StorageError> {
        if cursor.is_some() { return Err(StorageError::Unsupported("message keyset pagination".into())); }
        match query {
            crate::MessageListQuery::Recipient(recipient) => self.get_messages_for_recipient(recipient, limit, before).await,
            crate::MessageListQuery::Conversation { me, peer, is_room } => self.get_conversation_messages(me, peer, *is_room, limit, before).await,
            crate::MessageListQuery::NodeKind { me, kind } => self.get_node_messages_of_kind(me, *kind, limit, before).await,
        }
    }

    async fn message_page_with_diagnostics(&self, query: &crate::MessageListQuery<'_>, limit: u32, before: Option<u64>, cursor: Option<&crate::ListCursor<u64>>) -> Result<crate::StorageList<UkmEnvelope>, StorageError> {
        Ok(crate::StorageList::readable(self.message_page(query, limit, before, cursor).await?))
    }

    async fn file_page(&self, limit: u32, cursor: Option<&crate::ListCursor<String>>) -> Result<Vec<crate::FileListRow>, StorageError> {
        if cursor.is_some() { return Err(StorageError::Unsupported("file keyset pagination".into())); }
        Ok(self.list_files(limit).await?.into_iter().map(Into::into).collect())
    }

    async fn file_page_with_diagnostics(&self, limit: u32, cursor: Option<&crate::ListCursor<String>>) -> Result<crate::StorageList<FileMetadata>, StorageError> {
        let rows = self.file_page(limit, cursor).await?;
        let mut result = crate::StorageList::readable(Vec::with_capacity(rows.len()));
        for row in rows {
            result.readable_cursors.push(row.cursor);
            result.items.push(row.metadata);
        }
        Ok(result)
    }

    /// This scan's readable rows and exact unreadable count. Database errors stay errors.
    async fn get_messages_for_recipient_with_diagnostics(&self, recipient: &Recipient, limit: u32, before_timestamp: Option<u64>) -> Result<crate::StorageList<UkmEnvelope>, StorageError> {
        Ok(crate::StorageList::readable(self.get_messages_for_recipient(recipient, limit, before_timestamp).await?))
    }

    /// This scan's readable rows and exact unreadable count. Database errors stay errors.
    async fn get_conversation_messages_with_diagnostics(&self, my_node_id: &str, peer_or_room_id: &str, is_room: bool, limit: u32, before_timestamp: Option<u64>) -> Result<crate::StorageList<UkmEnvelope>, StorageError> {
        Ok(crate::StorageList::readable(self.get_conversation_messages(my_node_id, peer_or_room_id, is_room, limit, before_timestamp).await?))
    }

    /// This scan's readable rows and exact unreadable count. Database errors stay errors.
    async fn get_node_messages_of_kind_with_diagnostics(&self, my_node_id: &str, kind: u16, limit: u32, before_timestamp: Option<u64>) -> Result<crate::StorageList<UkmEnvelope>, StorageError> {
        Ok(crate::StorageList::readable(self.get_node_messages_of_kind(my_node_id, kind, limit, before_timestamp).await?))
    }

    /// This scan's readable rows and exact unreadable count. Database errors stay errors.
    async fn list_rooms_with_diagnostics(&self) -> Result<crate::StorageList<Room>, StorageError> {
        Ok(crate::StorageList::readable(self.list_rooms().await?))
    }

    /// This scan's readable rows and exact unreadable count. Database errors stay errors.
    async fn list_peers_with_diagnostics(&self) -> Result<crate::StorageList<Peer>, StorageError> {
        Ok(crate::StorageList::readable(self.list_peers().await?))
    }

    /// This scan's readable rows and exact unreadable count. Database errors stay errors.
    async fn list_files_with_diagnostics(&self, limit: u32) -> Result<crate::StorageList<FileMetadata>, StorageError> {
        Ok(crate::StorageList::readable(self.list_files(limit).await?))
    }

    /// This scan's readable rows and exact unreadable count. Database errors stay errors.
    async fn list_recoverable_operations_with_diagnostics(&self) -> Result<crate::StorageList<crate::OutboxOperation>, StorageError> {
        Ok(crate::StorageList::readable(self.list_recoverable_operations().await?))
    }

    /// This scan's readable rows and exact unreadable count. Database errors stay errors.
    async fn list_failed_prepared_operations_with_diagnostics(&self) -> Result<crate::StorageList<crate::OutboxOperation>, StorageError> {
        Ok(crate::StorageList::readable(self.list_failed_prepared_operations().await?))
    }

    /// This scan's readable rows and exact unreadable count. Database errors stay errors.
    async fn list_compactable_operations_with_diagnostics(&self, before_ms: i64, limit: u32) -> Result<crate::StorageList<crate::OutboxOperation>, StorageError> {
        Ok(crate::StorageList::readable(self.list_compactable_operations(before_ms, limit).await?))
    }

    /// Record transport write success without regressing an immediate ACK/reject.
    async fn record_outbox_sent(&self, _id: &MessageId, _peer: &NodeId) -> Result<(), StorageError> { Ok(()) }

    /// Atomically publish the paid envelope, pending queue entry and operation.
    /// A paid web request (kind 500/510) also commits its outstanding-reply row
    /// (`outstanding_web_requests`) in the same transaction: a crash after the
    /// envelope exists can never leave its reply unbindable.
    /// Uses the same version CAS as update_outbox_operation; false writes nothing.
    async fn commit_outbox_envelope(&self, _op: &crate::OutboxOperation, _envelope: &UkmEnvelope) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("outbox operations".into()))
    }

    /// Replace a paid envelope explicitly deferred before recipient acceptance.
    /// Atomically changes its operation, queue and cached plaintext; payment
    /// identity and accounting stay unchanged. A stale version writes nothing.
    async fn replace_outbox_envelope(
        &self,
        _op: &crate::OutboxOperation,
        _previous: &MessageId,
        _envelope: &UkmEnvelope,
        _plaintext_enc: Option<&[u8]>,
    ) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("outbox envelope replacement".into()))
    }

    /// Durably fence unreadable bytes before authorizing replacement ciphertext.
    /// False authorizes nothing: the payment is already consumed or a binding
    /// conflicts, or an active deferral limit is reached. Exact retries do not
    /// extend the bounded lifetime. Acceptance removes deferrals for that proof.
    async fn defer_unreadable_envelope(&self, _envelope: &UkmEnvelope) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("envelope deferral".into()))
    }

    async fn is_envelope_deferred(&self, _envelope: &UkmEnvelope) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("envelope deferral".into()))
    }

    /// An unfinished paid direct-message recovery obligation with this peer.
    /// Requires an active unconsumed positive inbound deferral or an exact positive paid
    /// outbound operation, modern recipient deferral and active dispatch binding.
    async fn session_repair_pending(&self, own: &NodeId, peer: &NodeId) -> Result<bool, StorageError> {
        Ok(self.session_repair_expires_at(own, peer).await?.is_some())
    }

    /// Latest active repair deadline in Unix milliseconds. Inbound permission
    /// ends at row expiry; a bound outbound operation grants at most one TTL.
    async fn session_repair_expires_at(&self, _own: &NodeId, _peer: &NodeId) -> Result<Option<i64>, StorageError> {
        Err(StorageError::Unsupported("session repair obligation".into()))
    }

    /// Reclaim at most `max` expired deferrals. Expiry checks do not depend on cleanup.
    async fn cleanup_expired_deferrals(&self, now_ms: i64, max: u32) -> Result<u64, StorageError> {
        Ok(self.take_expired_deferrals(now_ms, max).await?.len() as u64)
    }

    /// Remove at most `max` expired deferrals and return them, so each expiry
    /// can be recorded. The only path that deletes a deferral.
    async fn take_expired_deferrals(&self, _now_ms: i64, _max: u32) -> Result<Vec<ExpiredDeferral>, StorageError> {
        Err(StorageError::Unsupported("envelope deferral cleanup".into()))
    }

    /// Insert once. A duplicate never overwrites the request binding.
    async fn insert_outbox_operation(&self, _op: &crate::OutboxOperation) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("outbox operations".into()))
    }
    /// Compare-and-swap using op.version; a successful write increments it.
    async fn update_outbox_operation(&self, _op: &crate::OutboxOperation) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("outbox operations".into()))
    }
    /// [`Self::update_outbox_operation`] and, in the same transaction and only
    /// if that write applied, delete the operation's pending delivery to
    /// `recipient`, so a terminal operation never leaves a delivery that a
    /// later reconnect would still send.
    async fn update_outbox_operation_dropping_pending(&self, _op: &crate::OutboxOperation, _message_id: &MessageId, _recipient: &NodeId) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("outbox operations".into()))
    }
    /// Durable operation binding used by paid-block delivery confirmations.
    async fn get_outbox_operation_by_message(&self, _id: &MessageId) -> Result<Option<crate::OutboxOperation>, StorageError> {
        Err(StorageError::Unsupported("outbox operation by message".into()))
    }

    /// Operations to `recipient` last changed at or after `since_ms`.
    async fn list_outbox_operations_changed_since(&self, _recipient: &str, _since_ms: i64) -> Result<Vec<crate::OutboxOperation>, StorageError> {
        Err(StorageError::Unsupported("list_outbox_operations_changed_since".into()))
    }
    async fn get_outbox_operation(&self, _id: &str) -> Result<Option<crate::OutboxOperation>, StorageError> {
        Err(StorageError::Unsupported("outbox operations".into()))
    }

    // ── open-channel idempotency (#331) ────────────────────────────────
    // Defaults refuse: a backend without durable records cannot honour an
    // operation_id, and the handler must not open without one.

    /// Insert once, before dispatch. False when the id already exists; a
    /// duplicate never overwrites the request binding.
    async fn insert_channel_open_operation(&self, _op: &crate::ChannelOpenOperation) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("channel open operations".into()))
    }
    async fn get_channel_open_operation(&self, _id: &str) -> Result<Option<crate::ChannelOpenOperation>, StorageError> {
        Err(StorageError::Unsupported("channel open operations".into()))
    }
    /// Move a `pending` record to `state` (`opened` or `uncertain`). Records
    /// already resolved are never rewritten; false writes nothing.
    async fn resolve_channel_open_operation(
        &self,
        _id: &str,
        _state: &str,
        _result: Option<&[u8]>,
        _last_error: Option<&str>,
    ) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("channel open operations".into()))
    }
    /// Put `tombstone` in the place of the row with its id, whatever state that is
    /// in, and keep the row as it is under the id `kept_as`. Both in one write.
    /// `false` if there is no such row.
    async fn retire_channel_open_operation(
        &self,
        _kept_as: &str,
        _tombstone: &crate::ChannelOpenOperation,
    ) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("channel open operations".into()))
    }
    /// Every direct payment of an invoice on record (`pay:` and `pay_approved:`
    /// ids), whatever became of it. Never pruned. A damaged one is named, not left
    /// out: it may be the payment that is looked for.
    async fn list_direct_payment_operations(&self) -> Result<crate::DirectPayments, StorageError> {
        Ok(crate::DirectPayments::default())
    }
    /// How the index over the ids of this ledger is. Reads the whole ledger.
    async fn payment_index(&self) -> Result<crate::LedgerIndex, StorageError> {
        Ok(crate::LedgerIndex::Whole)
    }
    /// Whether this ledger has room for a row with this id. None is written, so this
    /// does not say whether the disk takes it.
    async fn try_channel_open_operation(&self, _id: &str) -> Result<(), StorageError> {
        Ok(())
    }
    /// Message operations that name `payment_hash` as their own payment or as
    /// their admission's.
    async fn list_outbox_operations_by_payment(&self, _payment_hash: &str) -> Result<Vec<crate::OutboxOperation>, StorageError> {
        Ok(Vec::new())
    }
    /// Every payment hash a message operation names, and every one `sender` paid
    /// a stored message with. Rows that cannot be read are named, not left out.
    async fn list_sent_payment_hashes(&self, _sender: &str) -> Result<crate::SentPayments, StorageError> {
        Ok(crate::SentPayments::default())
    }
    /// Whether `sender` paid a stored message with `payment_hash`.
    async fn sent_message_paid_with(&self, _sender: &str, _payment_hash: &str) -> Result<bool, StorageError> {
        Ok(false)
    }
    /// Remove a `pending` record after a proven non-dispatch, so the same id
    /// may be retried. Resolved records are never removed.
    async fn delete_pending_channel_open_operation(&self, _id: &str) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("channel open operations".into()))
    }
    /// Fenced outcome write (direct payments): move the row to `state` only
    /// while it is still the row `expected` describes, with the same request
    /// binding (`request_hash`), insertion time (`created_at`) and current
    /// `state`. A row deleted and re-inserted under the same id, or already
    /// finalized by another writer, is left untouched; false writes nothing and
    /// the caller re-reads the authoritative row. `opened` is never rewritten.
    async fn record_channel_open_outcome(
        &self,
        _expected: &crate::ChannelOpenOperation,
        _state: &str,
        _result: Option<&[u8]>,
        _last_error: Option<&str>,
    ) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("channel open operations".into()))
    }
    /// Complete recovery authority: never silently truncate unpaid/paid work.
    /// Select unresolved accounting/payment intents and undelivered envelopes
    /// through the recovery index; resolved terminal history is excluded.
    async fn list_recoverable_operations(&self) -> Result<Vec<crate::OutboxOperation>, StorageError> {
        Err(StorageError::Unsupported("outbox operations".into()))
    }

    /// Sender-held operations (`held`), oldest deadline first. The held sweep
    /// expires or delivers each one; no other row is listed.
    async fn list_held_operations(&self) -> Result<Vec<crate::OutboxOperation>, StorageError> {
        Ok(Vec::new())
    }

    /// Number of `held` operations, for one recipient or (None) for the node.
    /// Storage without outbox support refuses, so held compose fails closed.
    async fn count_held_operations(&self, _recipient: Option<&str>) -> Result<u64, StorageError> {
        Err(StorageError::Unsupported("held outbox operations".into()))
    }

    /// Whether an earlier send to `recipient` was admitted there with a settled
    /// payment: an `acked` operation whose message payment settled. This is the
    /// prior settled, recipient-bound admission held delivery requires.
    async fn has_settled_delivery_to(&self, _recipient: &str) -> Result<bool, StorageError> {
        Ok(false)
    }

    /// `prepared` rows that recorded a failure (`last_error`): compose attempts
    /// that stopped before paying. Recovery proves each unpaid and releases it.
    async fn list_failed_prepared_operations(&self) -> Result<Vec<crate::OutboxOperation>, StorageError> {
        Ok(Vec::new())
    }

    /// Bounded terminal payload retention. Permanent operation identity and
    /// recipient receipt bindings must never be deleted by this maintenance.
    async fn list_compactable_operations(&self, _before_ms: i64, _limit: u32) -> Result<Vec<crate::OutboxOperation>, StorageError> {
        Ok(Vec::new())
    }

    // ── Messages ───────────────────────────────────────────────────────

    /// Store a UKM envelope.
    async fn store_message(&self, envelope: &UkmEnvelope) -> Result<(), StorageError>;

    /// Classify existing paid replay/receipt state before attempting decryption.
    /// Call only after full gate validation. `None` requires a readable envelope
    /// before acceptance; it consumes no new proof or nonce and stores no message.
    /// Legacy full-message evidence may heal its durable receipt metadata.
    async fn paid_envelope_status(&self, _envelope: &UkmEnvelope) -> Result<Option<PaidAcceptance>, StorageError> {
        Err(StorageError::Unsupported("paid_envelope_status".into()))
    }

    /// Commit replay keys and the validated envelope together, or write nothing.
    /// Call only after full payment-gate validation. At-rest wrappers may encrypt
    /// ciphertext; backends compare the validated ID and immutable metadata.
    async fn accept_paid_envelope(&self, _envelope: &UkmEnvelope) -> Result<PaidAcceptance, StorageError> {
        Err(StorageError::Unsupported("accept_paid_envelope".into()))
    }

    /// Paid acceptance for a kind that is held before acceptance (call
    /// signals, room chats, calendar). Identical to `accept_paid_envelope`,
    /// except that a FRESH acceptance requires the envelope's admission hold to
    /// exist, checked inside the acceptance transaction (hold-first row lock on
    /// PostgreSQL; under the writer lock on SQLite). A hold the sweep already
    /// withdrew therefore cannot be followed by an unheld acceptance: the
    /// acceptance fails with `NotFound` and nothing is written, and the
    /// sender's retry places a fresh hold. A replay of an already accepted
    /// envelope needs no hold. Backends with holds must override this; the
    /// default is for backends without holds.
    async fn accept_held_paid_envelope(&self, envelope: &UkmEnvelope) -> Result<PaidAcceptance, StorageError> {
        self.accept_paid_envelope(envelope).await
    }

    /// Exact, previously accepted proof subsequently rejected by the application.
    async fn is_paid_envelope_rejected(&self, _envelope: &UkmEnvelope) -> Result<bool, StorageError> {
        Ok(false)
    }

    /// Match immutable acceptance without reserving replay keys or writing messages.
    /// Legacy full-message evidence is backfilled into the receipt before returning.
    async fn is_paid_envelope_accepted(&self, _envelope: &UkmEnvelope) -> Result<bool, StorageError> {
        Ok(false)
    }

    /// Persist recipient-issued kind/category offers before publication, for at most one hour.
    async fn record_delivery_prices(&self, _sender: &NodeId, _prices: &[(String, u64)], _excluded_kinds: &[u16], _issued_at: u64, _expires_at: u64) -> Result<(), StorageError> {
        Err(StorageError::Unsupported("record_delivery_prices".into()))
    }

    /// Find an unexpired offer issued to this sender before its inbound settlement.
    async fn delivery_price_floor(&self, _envelope: &UkmEnvelope, _paid_at: u64, _now: u64) -> Result<Option<u64>, StorageError> {
        Ok(None)
    }

    /// Persist only a renewed timestamp/signature, preserving the paid identity.
    async fn update_message_wrapper(&self, _envelope: &UkmEnvelope) -> Result<(), StorageError> {
        Err(StorageError::Unsupported("update_message_wrapper".into()))
    }

    /// Persist a dispatch intent BEFORE transport can return an immediate ACK.
    async fn mark_pending_sent(&self, _id: &MessageId, _peer: &NodeId) -> Result<(), StorageError> {
        Err(StorageError::Unsupported("mark_pending_sent".into()))
    }

    /// Set when dispatched deliveries to `peer` whose latest rejection is
    /// exactly `reason` (only `id`, if given) may be resent: 0 now,
    /// `i64::MAX` parked until set again. Returns the rows changed.
    async fn set_pending_retry_after(&self, _peer: &NodeId, _id: Option<&MessageId>, _reason: &str, _retry_after_ms: i64) -> Result<u64, StorageError> {
        Err(StorageError::Unsupported("set_pending_retry_after".into()))
    }

    /// Match a non-destructive rejection to an already dispatched outbox entry.
    async fn is_pending_dispatched(&self, _id: &MessageId, _peer: &NodeId, _sender: &NodeId) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("is_pending_dispatched".into()))
    }

    /// A dispatched delivery to this peer already reported unreadability.
    /// This provenance retains the paid liability across later legacy replies;
    /// it grants neither delivery confirmation nor ciphertext replacement.
    async fn pending_was_undecryptable(&self, _id: &MessageId, _peer: &NodeId, _sender: &NodeId) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("pending unreadable delivery".into()))
    }

    /// Record one rejection per dispatch, retaining the paid envelope. Terminal
    /// failures never retry; transient failures back off durably (60s to 1h).
    async fn reject_pending(&self, _id: &MessageId, _peer: &NodeId, _sender: &NodeId, _reason: &str, _terminal: bool) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("reject_pending".into()))
    }

    /// Atomically consume a dispatched outbox entry bound to our identity and peer.
    async fn acknowledge_pending(&self, _id: &MessageId, _peer: &NodeId, _sender: &NodeId) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("acknowledge_pending".into()))
    }

    /// Legacy hash-reuse completion additionally binds the exact stored payment.
    async fn acknowledge_pending_payment(&self, _id: &MessageId, _peer: &NodeId, _sender: &NodeId, _hash: &[u8; 32]) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("acknowledge_pending_payment".into()))
    }

    /// Queue before every first dispatch; retries retain the same row until ACK.
    async fn prepare_delivery(&self, id: &MessageId, peer: &NodeId) -> Result<(), StorageError> {
        self.queue_pending_delivery(id, peer).await?;
        self.mark_pending_sent(id, peer).await
    }

    /// Retrieve a message by its ID.
    async fn get_message(&self, id: &MessageId) -> Result<Option<UkmEnvelope>, StorageError>;

    /// Get messages for a recipient, newest first, with pagination.
    async fn get_messages_for_recipient(
        &self,
        recipient: &Recipient,
        limit: u32,
        before_timestamp: Option<u64>,
    ) -> Result<Vec<UkmEnvelope>, StorageError>;

    /// Get messages for a conversation (both sent and received), newest first.
    ///
    /// For peer conversations: returns messages where (sender=peer AND
    /// recipient=my_node) OR (sender=my_node AND recipient=peer).
    /// For room conversations: returns messages where recipient=room_id.
    ///
    /// This is the primary method for loading a conversation's full history,
    /// including outgoing messages that `get_messages_for_recipient` misses.
    async fn get_conversation_messages(
        &self,
        my_node_id: &str,
        peer_or_room_id: &str,
        is_room: bool,
        limit: u32,
        before_timestamp: Option<u64>,
    ) -> Result<Vec<UkmEnvelope>, StorageError>;

    /// Messages of `kind` between this node and any node, sent or received
    /// (node recipients only), newest first. A room thread is built from these:
    /// its members are only known from the room binding inside each plaintext.
    async fn get_node_messages_of_kind(
        &self,
        _my_node_id: &str,
        _kind: u16,
        _limit: u32,
        _before_timestamp: Option<u64>,
    ) -> Result<Vec<UkmEnvelope>, StorageError> {
        Err(StorageError::Unsupported("node messages of kind".into()))
    }

    /// Delete a message by ID. Returns true if a row was deleted.
    async fn delete_message(&self, id: &MessageId) -> Result<bool, StorageError>;

    /// Delete all messages older than the given timestamp (milliseconds since epoch).
    ///
    /// Used by the retention cleanup task. Returns the number of messages deleted.
    async fn delete_messages_older_than(&self, before_ms: u64) -> Result<u64, StorageError>;

    /// Payment metadata of paid messages with `timestamp_ms >= since_ms`, oldest
    /// first, at most `limit` rows (N1 energy read). Metadata columns only.
    ///
    /// Default: unsupported, so a backend that does not implement it makes the
    /// energy read fail visibly instead of reporting a false zero.
    async fn energy_rows_since(
        &self,
        _since_ms: u64,
        _limit: u32,
    ) -> Result<Vec<EnergyRow>, StorageError> {
        Err(StorageError::Unsupported("energy_rows_since".to_string()))
    }

    // ── Rooms ──────────────────────────────────────────────────────────

    /// Create a new room.
    async fn create_room(&self, room: &Room) -> Result<(), StorageError>;

    /// Get a room by ID.
    async fn get_room(&self, id: &RoomId) -> Result<Option<Room>, StorageError>;

    /// List all rooms.
    async fn list_rooms(&self) -> Result<Vec<Room>, StorageError>;

    /// Add a member to a room.
    async fn add_room_member(&self, room_id: &RoomId, member: &NodeId) -> Result<(), StorageError>;

    /// Remove a member from a room.
    async fn remove_room_member(
        &self,
        room_id: &RoomId,
        member: &NodeId,
    ) -> Result<(), StorageError>;

    /// Delete a room and all its memberships.
    ///
    /// Returns `true` if the room existed and was deleted.
    async fn delete_room(&self, id: &RoomId) -> Result<bool, StorageError>;

    /// Get **all** members of a room — implementations MUST NOT cap or paginate this.
    ///
    /// The message send/compose fan-out reads this to decide who receives a room
    /// message. A `LIMIT` here silently excludes the overflow members of a room
    /// larger than the cap from delivery — a Principle-2 fail-open (DBH2, sibling
    /// of the `list_peers` truncation). Uncapping is the *correct* fix: a member
    /// silently dropped from delivery is a correctness bug, strictly worse than the
    /// scalability follow-up below.
    ///
    /// **Caller contract (unbounded return — DBH2 / `ROOM-FANOUT-STREAM`):** because
    /// this now returns the *full* member set with no cap, the message fan-out caller
    /// MUST stream/paginate delivery for large rooms rather than collect every member
    /// into a single `Vec<NodeId>` and send in one synchronous pass. The current
    /// callers in `konsensus-api` (`handlers/messages/{send,compose}.rs`) still
    /// collect-then-send, which is acceptable at present mesh size but trades the old
    /// silent-truncation fail-open for a memory/latency cliff on a very large room.
    /// The tracked follow-up `ROOM-FANOUT-STREAM` in `TASK_QUEUE.md` replaces that
    /// collect-into-`Vec` with chunked/streamed delivery and backpressure; until it
    /// lands, do not assume this enumerator is cheap on a 100k-member room.
    async fn get_room_members(&self, room_id: &RoomId) -> Result<Vec<NodeId>, StorageError>;

    // ── Peers ──────────────────────────────────────────────────────────

    /// Insert or update a peer.
    async fn upsert_peer(&self, peer: &Peer) -> Result<(), StorageError>;

    /// Get a peer by node ID.
    async fn get_peer(&self, id: &NodeId) -> Result<Option<Peer>, StorageError>;

    /// List **all** known peers — implementations MUST NOT cap or paginate this.
    ///
    /// Since #197 the `peers` rows are the single durable gate-whitelist authority:
    /// they are boot-loaded into the `PeerRegistry` (`merge_persisted_peers`) and
    /// are the source of the RV-RESTORE backup (`WhitelistBackup::collect`). A
    /// `LIMIT` here silently drops paid counterparties off the gate whitelist of a
    /// node with more peers than the cap, at restart/restore — a Principle-2
    /// fail-open (DBH1). UI/list
    /// endpoints read the in-memory `PeerRegistry`, not this method, so there is no
    /// caller that needs a bounded variant.
    async fn list_peers(&self) -> Result<Vec<Peer>, StorageError>;

    /// Delete a peer. Returns true if a row was deleted.
    ///
    /// In the same transaction, every invite this node accepted from that
    /// peer is expired (kept, so its nonce still refuses a second redemption),
    /// so the startup whitelist replay does not add the removed peer back.
    async fn delete_peer(&self, id: &NodeId) -> Result<bool, StorageError>;

    // ── Nonces (replay protection) ─────────────────────────────────────

    /// Atomically consume nonce and payment replay keys, or write neither.
    /// Unsupported backends fail closed.
    async fn store_paid_nonce(
        &self, nonce: &Nonce, payment_hash: &[u8; 32], sender: &NodeId, message_id: &MessageId,
    ) -> Result<konsensus_core::gate::PaidReplay, StorageError> {
        let _ = (nonce, payment_hash, sender, message_id);
        Err(StorageError::Unsupported("atomic paid replay protection not implemented".into()))
    }

    /// Store a nonce; returns `false` if it already exists.
    async fn store_nonce(&self, nonce: &Nonce, sender: &NodeId) -> Result<bool, StorageError>;

    /// Store an accepted Lightning payment hash for economic replay protection.
    /// Returns `false` if the payment hash already exists.
    ///
    /// **FAIL-CLOSED DEFAULT.** This default returns
    /// [`StorageError::Unsupported`] rather than `Ok(true)`. Economic replay
    /// protection is money-path (Principle 2): a permissive `Ok(true)` default
    /// would silently accept a replayed Lightning payment proof for any backend
    /// that forgets to override this method, because the payment gate treats a
    /// `true` return as "new, not seen before". Failing closed surfaces the
    /// missing implementation as a `NonceCheckFailed` rejection at the gate
    /// instead of a silent money-path bypass. Every durable backend MUST
    /// override this with an insert-or-reject store keyed on `payment_hash`.
    async fn store_payment_receipt(
        &self,
        _payment_hash: &[u8; 32],
        _sender: &NodeId,
        _message_id: &MessageId,
    ) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported(
            "store_payment_receipt must be overridden: economic replay \
             protection is fail-closed and requires a durable payment-hash store"
                .to_string(),
        ))
    }

    /// Check if a nonce has been seen before.
    async fn has_nonce(&self, nonce: &Nonce) -> Result<bool, StorageError>;

    /// Remove nonces older than `max_age_secs` seconds.
    ///
    /// Returns the number of nonces deleted. This prevents unbounded table
    /// growth over time. Nonces older than the max message age are no longer
    /// needed for replay protection since the timestamp check will reject
    /// messages that old anyway.
    async fn cleanup_expired_nonces(&self, max_age_secs: u64) -> Result<u64, StorageError>;

    // ── E2EE Sessions ──────────────────────────────────────────────────

    /// Store or update serialized E2EE session state for a peer.
    ///
    /// The `state_blob` is an opaque byte array (typically JSON-serialized
    /// `RatchetState`). The caller is responsible for encrypting it before
    /// storage if at-rest encryption is needed.
    async fn store_session(&self, peer_id: &NodeId, state_blob: &[u8]) -> Result<(), StorageError>;

    /// Load serialized E2EE session state for a peer.
    ///
    /// Returns `None` if no session exists for this peer.
    async fn load_session(&self, peer_id: &NodeId) -> Result<Option<Vec<u8>>, StorageError>;

    /// Delete a stored session for a peer.
    ///
    /// Returns `true` if a session was deleted.
    async fn delete_session(&self, peer_id: &NodeId) -> Result<bool, StorageError>;

    /// List **all** peer IDs that have stored sessions — implementations MUST NOT
    /// cap or paginate this.
    ///
    /// `restore_sessions()` reads this at boot to resume every E2EE session from the
    /// previous run. A `LIMIT` here silently drops the overflow ratchet state on a
    /// node with more live sessions than the cap, forcing an unnecessary X3DH
    /// re-handshake and orphaning pending deliveries keyed to those sessions — a
    /// Principle-2 fail-open (DBH2).
    async fn list_sessions(&self) -> Result<Vec<NodeId>, StorageError>;

    // ── Pending Deliveries (message queue for offline peers) ─────────

    /// Queue a message for later delivery to a peer.
    ///
    /// Called when a message can't be delivered because the recipient is
    /// offline. The delivery will be retried when the peer reconnects.
    async fn queue_pending_delivery(
        &self,
        message_id: &MessageId,
        recipient: &NodeId,
    ) -> Result<(), StorageError>;

    /// Get all pending message IDs for a specific peer.
    ///
    /// Returns `(message_id, attempt_count)` pairs ordered by queue time.
    ///
    /// HARD-4: AUTHORITY. The pending-delivery flusher reads this to re-send
    /// every queued message on reconnect; it MUST return the COMPLETE per-peer
    /// queue. Implementations must NOT add a bare `LIMIT` (that re-creates the
    /// DBH1/DBH2 silent fail-open — the overflow would never re-send).
    async fn get_pending_for_peer(
        &self,
        recipient: &NodeId,
    ) -> Result<Vec<(MessageId, u32)>, StorageError>;

    /// Remove a pending delivery after successful delivery.
    async fn remove_pending_delivery(
        &self,
        message_id: &MessageId,
        recipient: &NodeId,
    ) -> Result<(), StorageError>;

    /// Increment the attempt counter for a pending delivery.
    async fn increment_pending_attempts(
        &self,
        message_id: &MessageId,
        recipient: &NodeId,
    ) -> Result<(), StorageError>;

    /// Get **all** peer IDs that have pending deliveries — implementations MUST NOT
    /// cap or paginate this.
    ///
    /// `pending_deliveries` is the durable outbound queue authority. A `LIMIT` here
    /// means a node with queued mail to more than the cap of distinct peers silently
    /// never enumerates the overflow recipients, so their already-accepted messages
    /// are never flushed — a Principle-2 fail-open (DBH2).
    async fn get_pending_peers(&self) -> Result<Vec<NodeId>, StorageError>;

    /// Count total pending deliveries.
    async fn count_pending_deliveries(&self) -> Result<u64, StorageError>;

    /// Remove all pending deliveries for a specific peer.
    ///
    /// Explicit administrative removal only. Session resets must retain paid rows.
    async fn clear_pending_for_peer(&self, recipient: &NodeId) -> Result<u64, StorageError>;

    /// Mark deliveries past the retry threshold stalled, retaining paid envelopes.
    /// Returns newly stalled rows; the periodic scan continues retrying them.
    async fn cleanup_stale_pending(&self, max_attempts: u32) -> Result<u64, StorageError>;

    // ── Files ──────────────────────────────────────────────────────────

    /// Store a file record (metadata + data).
    async fn store_file(&self, file: &FileRecord) -> Result<(), StorageError>;

    /// Get a file record by ID (includes data).
    async fn get_file(&self, id: &str) -> Result<Option<FileRecord>, StorageError>;

    /// Get file metadata only (no data payload).
    async fn get_file_metadata(&self, id: &str) -> Result<Option<FileMetadata>, StorageError>;

    /// List file metadata, newest first, with a limit.
    async fn list_files(&self, limit: u32) -> Result<Vec<FileMetadata>, StorageError>;

    /// Delete a file by ID. Returns true if a row was deleted.
    async fn delete_file(&self, id: &str) -> Result<bool, StorageError>;

    // ── Plaintext Cache ─────────────────────────────────────────────────

    /// Store cached (encrypted-at-rest) plaintext for a message.
    ///
    /// Called after the node decrypts an incoming E2EE message. The data
    /// is AES-256-GCM encrypted by the caller before storage — this method
    /// stores opaque bytes. The REST API retrieves and decrypts these bytes
    /// so the frontend can access decrypted content (e.g., for the sovereign
    /// browser's page responses).
    async fn store_message_plaintext(
        &self,
        id: &MessageId,
        encrypted_plaintext: &[u8],
    ) -> Result<(), StorageError>;

    /// Retrieve cached (encrypted-at-rest) plaintext for a message.
    ///
    /// Returns `None` if no plaintext was cached (e.g., decryption failed
    /// on receive, or the message predates the plaintext cache migration).
    async fn get_message_plaintext(&self, id: &MessageId) -> Result<Option<Vec<u8>>, StorageError>;

    // ── Invites (ON-B inviter flow) ────────────────────────────────────

    /// Report whether the local storage schema can persist BitSovInvite v2 fields.
    async fn invite_schema_capabilities(&self) -> Result<InviteSchemaCapabilities, StorageError> {
        Ok(InviteSchemaCapabilities::not_ready())
    }

    /// Persist a newly issued invite.
    async fn add_invite_issued(&self, _record: &InviteIssuedRecord) -> Result<(), StorageError> {
        Err(StorageError::Unsupported(
            "invite issuance storage not implemented for this backend".into(),
        ))
    }

    /// Atomically persist a newly issued invite and invite-derived whitelist entry.
    ///
    /// Backends must ensure both writes succeed or both are rolled back.
    async fn add_invite_and_whitelist(
        &self,
        _invite: &InviteIssuedRecord,
        _peer_pubkey: [u8; 32],
    ) -> Result<(), StorageError> {
        Err(StorageError::Unsupported(
            "atomic invite+whitelist storage not implemented for this backend".into(),
        ))
    }

    /// Atomically persist a newly issued invite and an invite-derived whitelist
    /// entry whose peer `metadata_json` is supplied verbatim by the caller.
    ///
    /// Unlike [`add_invite_and_whitelist`], this primitive performs **no**
    /// server-side merge of `invite_ref` / `whitelist_source`: the caller is
    /// responsible for having merged those keys into `metadata_json` (and, for
    /// the [`crate::EncryptedStorage`] wrapper, for having encrypted the blob).
    /// The peer row's `metadata_json` column is overwritten wholesale so the
    /// opaque ciphertext is never re-parsed or split by the backend. The invite
    /// row and the peer row are still written in a single transaction so both
    /// succeed or both roll back.
    ///
    /// This exists so the encryption wrapper can guarantee `invite_ref` /
    /// `whitelist_source` are ciphertext at rest (Principle 4): a backend that
    /// built the metadata itself would write those keys as plaintext JSON.
    async fn add_invite_and_whitelist_with_peer_metadata(
        &self,
        _invite: &InviteIssuedRecord,
        _peer_pubkey: [u8; 32],
        _metadata_json: &str,
    ) -> Result<(), StorageError> {
        Err(StorageError::Unsupported(
            "atomic invite+whitelist storage with supplied peer metadata not implemented for this backend"
                .into(),
        ))
    }

    /// Find an issued invite by UUID.
    async fn find_invite_issued(
        &self,
        _id: &uuid::Uuid,
    ) -> Result<Option<InviteIssuedRecord>, StorageError> {
        Err(StorageError::Unsupported(
            "invite issuance storage not implemented for this backend".into(),
        ))
    }

    /// List all issued invites.
    ///
    /// HARD-4: AUTHORITY. Read by the duplicate-pending-invite gate
    /// (`has_live_pending_for_invitee`) and the acceptance lookup
    /// (`find_pending_invite_for_invitee`); both make a correctness decision over
    /// the FULL set. Implementations MUST return every issued invite — no bare
    /// `LIMIT`. The `GET /api/v1/invites` list surface reads this same complete
    /// method and re-signs in memory, so there is no separate bounded variant.
    async fn list_invites_issued(&self) -> Result<Vec<InviteIssuedRecord>, StorageError> {
        Err(StorageError::Unsupported(
            "invite issuance listing not implemented for this backend".into(),
        ))
    }

    /// Find the newest pending issued invite for a specific invitee public key.
    async fn find_pending_invite_for_invitee(
        &self,
        invitee_pubkey: &[u8; 32],
    ) -> Result<Option<InviteIssuedRecord>, StorageError> {
        let invites = self.list_invites_issued().await?;
        Ok(invites
            .into_iter()
            .filter(|invite| {
                invite.invitee_pubkey == *invitee_pubkey && invite.state == InviteState::Pending
            })
            .max_by_key(|invite| invite.created_at))
    }

    /// Mark a pending issued invite accepted. Returns false if it was not pending.
    async fn mark_invite_accepted(
        &self,
        _id: &uuid::Uuid,
        _now_unix: u64,
    ) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported(
            "invite accept-state update not implemented for this backend".into(),
        ))
    }

    /// Mark a pending issued invite as having an in-flight channel open.
    ///
    /// Returns false if the invite was not pending. This is used as the
    /// persisted idempotency gate before spending sats on automatic channel
    /// open, so duplicate peer events cannot race a second open while LDK is
    /// still negotiating the first channel.
    async fn mark_invite_opening(
        &self,
        _id: &uuid::Uuid,
        _now_unix: u64,
    ) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported(
            "invite opening-state update not implemented for this backend".into(),
        ))
    }

    /// Roll an in-flight channel-open invite back to pending after open failure.
    async fn mark_invite_pending(&self, _id: &uuid::Uuid) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported(
            "invite pending-state rollback not implemented for this backend".into(),
        ))
    }

    /// Mark a pending issued invite expired. Returns false if it was not pending.
    async fn mark_invite_expired(
        &self,
        _id: &uuid::Uuid,
        _now_unix: u64,
    ) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported(
            "invite expiry-state update not implemented for this backend".into(),
        ))
    }

    /// Revoke an issued invite.
    async fn revoke_invite(&self, _id: &uuid::Uuid, _now_unix: u64) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported(
            "invite revocation not implemented for this backend".into(),
        ))
    }

    /// Add a peer to the local whitelist and tag it with the issuing invite UUID.
    ///
    /// Backends should persist this so inviter-side invite revocation can remove
    /// invite-derived whitelist entries deterministically.
    async fn add_whitelisted_peer_with_invite_ref(
        &self,
        _pubkey: [u8; 32],
        _invite_id: uuid::Uuid,
    ) -> Result<(), StorageError> {
        Err(StorageError::Serialization(
            "invite-derived whitelist storage not implemented for this backend".into(),
        ))
    }

    /// Add (or update) a whitelisted peer row whose `metadata_json` is supplied
    /// verbatim by the caller, overwriting the column wholesale.
    ///
    /// Like [`add_invite_and_whitelist_with_peer_metadata`], this performs no
    /// server-side `invite_ref` / `whitelist_source` merge: the caller owns the
    /// metadata (and its encryption). Used by the [`crate::EncryptedStorage`]
    /// wrapper so the invite tag is ciphertext at rest rather than plaintext
    /// JSON the backend would otherwise build itself (Principle 4).
    async fn add_whitelisted_peer_with_metadata(
        &self,
        _pubkey: [u8; 32],
        _metadata_json: &str,
    ) -> Result<(), StorageError> {
        Err(StorageError::Serialization(
            "invite-derived whitelist storage with supplied peer metadata not implemented for this backend"
                .into(),
        ))
    }

    /// Persist a newly accepted invite.
    async fn add_accepted_invite(
        &self,
        _record: &AcceptedInviteRecord,
    ) -> Result<(), StorageError> {
        Err(StorageError::Serialization(
            "accepted invite storage not implemented for this backend".into(),
        ))
    }

    /// Find an accepted invite by nonce.
    async fn find_accepted_invite(
        &self,
        _nonce: &[u8; 16],
    ) -> Result<Option<AcceptedInviteRecord>, StorageError> {
        Err(StorageError::Serialization(
            "accepted invite storage not implemented for this backend".into(),
        ))
    }

    /// List accepted invites whose original invite expiry is still in the future.
    ///
    /// Node startup uses this to replay invite-derived whitelist entries into
    /// the dynamic transport whitelist before accepting inbound peer traffic.
    async fn list_active_accepted_invites(
        &self,
        _now_unix: u64,
    ) -> Result<Vec<AcceptedInviteRecord>, StorageError> {
        Err(StorageError::Serialization(
            "accepted invite listing not implemented for this backend".into(),
        ))
    }

    /// Every accepted invite, expired ones included, for a whitelist backup.
    ///
    /// A removed contact's invite is kept expired: its nonce row is what keeps
    /// that still-valid token from being redeemed again, so a backup restored
    /// onto fresh storage must carry it too.
    async fn list_accepted_invites_for_backup(&self) -> Result<Vec<AcceptedInviteRecord>, StorageError> {
        Err(StorageError::Serialization(
            "accepted invite listing not implemented for this backend".into(),
        ))
    }

    // ── Onboarding state (ONB6 invitee funding) ─────────────────────────

    /// Upsert invitee onboarding state row (`id=1`).
    async fn upsert_onboarding_state(
        &self,
        _state: &OnboardingStateRecord,
    ) -> Result<(), StorageError> {
        Err(StorageError::Unsupported(
            "onboarding state storage not implemented for this backend".into(),
        ))
    }

    /// Load invitee onboarding state row (`id=1`).
    async fn get_onboarding_state(&self) -> Result<Option<OnboardingStateRecord>, StorageError> {
        Err(StorageError::Unsupported(
            "onboarding state storage not implemented for this backend".into(),
        ))
    }

    // ── Calendar ────────────────────────────────────────────────────────

    /// Insert or update a calendar event record (upsert by `id`).
    async fn store_calendar_event(
        &self,
        _record: &CalendarEventRecord,
    ) -> Result<(), StorageError> {
        Err(StorageError::Unsupported(
            "calendar storage not implemented for this backend".into(),
        ))
    }

    /// Retrieve a calendar event by its UUID.
    async fn get_calendar_event(
        &self,
        _id: &str,
    ) -> Result<Option<CalendarEventRecord>, StorageError> {
        Err(StorageError::Unsupported(
            "calendar storage not implemented for this backend".into(),
        ))
    }

    /// List calendar events whose time range overlaps `[from_ms, to_ms)`.
    async fn list_calendar_events_in_range(
        &self,
        _from_ms: u64,
        _to_ms: u64,
        _limit: u32,
    ) -> Result<Vec<CalendarEventRecord>, StorageError> {
        Err(StorageError::Unsupported(
            "calendar storage not implemented for this backend".into(),
        ))
    }

    /// Delete a calendar event by UUID. Returns `true` if a row was deleted.
    async fn delete_calendar_event(&self, _id: &str) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported(
            "calendar storage not implemented for this backend".into(),
        ))
    }

    /// Insert or update an RSVP record (upsert by `(event_id, responder)`).
    async fn store_rsvp(&self, _record: &RsvpRecord) -> Result<(), StorageError> {
        Err(StorageError::Unsupported(
            "calendar storage not implemented for this backend".into(),
        ))
    }

    /// Admit an accepted inbound calendar envelope: in one transaction, require
    /// its live admission hold, check that the envelope is stored for this
    /// sender, persist its event (upsert by id) or RSVP (upsert by
    /// `(event_id, responder)`) or nothing (`Opaque`, an undecryptable
    /// envelope), and consume exactly that one hold. Rolls back on any failure, so the envelope either has
    /// its mutation and is visible, or stays held (hidden, withdrawn by the
    /// sweep) with no mutation. An envelope that is not stored is refused with
    /// `NotFound` and nothing is written.
    async fn commit_calendar_admission(
        &self,
        _envelope: &konsensus_core::UkmEnvelope,
        _admission: &CalendarAdmission,
    ) -> Result<(), StorageError> {
        Err(StorageError::Unsupported(
            "calendar storage not implemented for this backend".into(),
        ))
    }

    /// Return all recurring master events (recurrence_json IS NOT NULL, parent_id IS NULL).
    ///
    /// HARD-4: correctness-complete. The calendar view expands every master into
    /// occurrences inside the requested window; a `LIMIT` here would silently
    /// hide whole recurring series. Must return all masters — no bare `LIMIT`.
    async fn list_recurring_master_events(&self) -> Result<Vec<CalendarEventRecord>, StorageError> {
        Err(StorageError::Unsupported(
            "calendar storage not implemented for this backend".into(),
        ))
    }

    /// Return recurring master events that started before `to_ms`, capped by `limit`.
    ///
    /// Calendar list callers use this as a `budget + 1` probe: if the extra row is
    /// present, the request fails closed instead of silently hiding a recurring
    /// series. Backends should apply the bound in storage, not by loading all
    /// recurring masters and truncating in memory.
    async fn list_recurring_master_events_before(
        &self,
        _to_ms: u64,
        _limit: u32,
    ) -> Result<Vec<CalendarEventRecord>, StorageError> {
        Err(StorageError::Unsupported(
            "calendar storage not implemented for this backend".into(),
        ))
    }

    /// Return exception/override records whose window overlaps `[from_ms, to_ms)`.
    ///
    /// HARD-4: correctness-complete (range-scoped). Exceptions suppress / override
    /// expanded occurrences; a `LIMIT` would silently let a deleted or moved
    /// occurrence reappear. Must return all exceptions in range — no bare `LIMIT`.
    async fn list_calendar_exceptions_in_range(
        &self,
        _from_ms: u64,
        _to_ms: u64,
    ) -> Result<Vec<CalendarEventRecord>, StorageError> {
        Err(StorageError::Unsupported(
            "calendar storage not implemented for this backend".into(),
        ))
    }

    // ── Reactions ───────────────────────────────────────────────────────

    /// Upsert a reaction record keyed by `(message_id, sender, emoji)`.
    ///
    /// If a reaction with the same `(message_id, sender, emoji)` already exists,
    /// this is a no-op (idempotent). To retract, call `delete_reaction`.
    async fn store_reaction(&self, _record: &ReactionRecord) -> Result<(), StorageError> {
        Err(StorageError::Unsupported(
            "reaction storage not implemented for this backend".into(),
        ))
    }

    /// Delete a reaction by `(message_id, sender, emoji)`.
    ///
    /// Returns `true` if a row was deleted (i.e., the reaction existed).
    async fn delete_reaction(
        &self,
        _message_id: &str,
        _sender: &str,
        _emoji: &str,
    ) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported(
            "reaction storage not implemented for this backend".into(),
        ))
    }

    /// Return all reactions for a given message, ordered by creation time.
    async fn get_reactions_for_message(
        &self,
        _message_id: &str,
    ) -> Result<Vec<ReactionRecord>, StorageError> {
        Err(StorageError::Unsupported(
            "reaction storage not implemented for this backend".into(),
        ))
    }
    // -- Fiat Rate Snapshots -----------------------------------------------

    /// Persist (or update) a daily fiat exchange-rate snapshot.
    ///
    /// Uses upsert semantics keyed on `(date, currency)` -- repeated writes for
    /// the same day overwrite with the latest rate and source, so the task is
    /// safe to restart mid-day.
    async fn store_fiat_rate_snapshot(
        &self,
        _snapshot: &crate::fiat_snapshots::FiatRateSnapshot,
    ) -> Result<(), StorageError> {
        Err(StorageError::Unsupported(
            "fiat rate snapshots not implemented for this backend".into(),
        ))
    }

    /// Return all snapshots whose date falls in `[from_date, to_date]` (inclusive).
    ///
    /// Both bounds are ISO-8601 date strings (`"YYYY-MM-DD"`).  Results are
    /// ordered `date DESC, currency ASC`.
    ///
    /// HARD-4: READ-SURFACE, range-scoped. Bounded by the caller's date window,
    /// not a full-table scan. Must return every row inside the window — no bare
    /// `LIMIT` (which would silently drop dates the caller asked for).
    async fn list_fiat_rate_snapshots(
        &self,
        _from_date: &str,
        _to_date: &str,
    ) -> Result<Vec<crate::fiat_snapshots::FiatRateSnapshot>, StorageError> {
        Err(StorageError::Unsupported(
            "fiat rate snapshots not implemented for this backend".into(),
        ))
    }

    // -- Operator Hosting Contracts ----------------------------------------

    /// Insert or update an operator hosting contract.
    async fn upsert_operator_hosting_contract(
        &self,
        _contract: &OperatorHostingContract,
    ) -> Result<(), StorageError> {
        Err(StorageError::Serialization(
            "operator hosting contracts not implemented for this backend".into(),
        ))
    }

    /// Return all operator hosting contracts known to this node.
    ///
    /// HARD-4: AUTHORITY (money-path). The daily payment task
    /// (`hosting_pay::pay_due_contracts_once`) iterates EVERY contract to pay due
    /// tenants; a `LIMIT` would silently skip paying the overflow contracts — a
    /// Principle-2 money-path fail. Must return all contracts. If a memory bound
    /// is ever genuinely needed, use a STREAMING/chunked read with a complete-set
    /// contract, never a bare `LIMIT`.
    async fn list_operator_hosting_contracts(
        &self,
    ) -> Result<Vec<OperatorHostingContract>, StorageError> {
        Err(StorageError::Serialization(
            "operator hosting contracts not implemented for this backend".into(),
        ))
    }

    /// Update only the contract state.
    async fn update_operator_hosting_contract_state(
        &self,
        _contract_id: &uuid::Uuid,
        _state: HostingContractState,
        _updated_at: u64,
    ) -> Result<(), StorageError> {
        Err(StorageError::Serialization(
            "operator hosting contracts not implemented for this backend".into(),
        ))
    }

    /// Update state and last paid timestamp after a successful tenant payment.
    async fn mark_operator_hosting_contract_paid(
        &self,
        _contract_id: &uuid::Uuid,
        _last_paid_at: u64,
        _updated_at: u64,
    ) -> Result<(), StorageError> {
        Err(StorageError::Serialization(
            "operator hosting contracts not implemented for this backend".into(),
        ))
    }

    /// Record a hosting payment. Returns `true` when a row was inserted.
    async fn record_operator_hosting_payment(
        &self,
        _payment: &OperatorHostingPayment,
    ) -> Result<bool, StorageError> {
        Err(StorageError::Serialization(
            "operator hosting payments not implemented for this backend".into(),
        ))
    }

    /// List payments for a hosting contract, newest first.
    ///
    /// HARD-4: READ-SURFACE, scoped to one contract (`WHERE contract_id = ?`).
    /// Bounded by a single contract's payment history, not a full-table scan.
    /// Must return that contract's complete history — no bare `LIMIT`.
    async fn list_operator_hosting_payments(
        &self,
        _contract_id: &uuid::Uuid,
    ) -> Result<Vec<OperatorHostingPayment>, StorageError> {
        Err(StorageError::Serialization(
            "operator hosting payments not implemented for this backend".into(),
        ))
    }

    /// Record a paid outbound page/manifest request for reply binding.
    /// Default is a no-op (gate falls through to the price floor).
    async fn record_outgoing_web_request(
        &self,
        _payment_hash: &[u8; 32],
        _request: konsensus_core::web_reply::OutstandingWebRequest,
    ) -> Result<(), StorageError> {
        Ok(())
    }

    /// Atomically take an outstanding web request by payment hash.
    async fn take_outstanding_web_request(
        &self,
        _payment_hash: &[u8; 32],
    ) -> Result<Option<konsensus_core::web_reply::OutstandingWebRequest>, StorageError> {
        Ok(None)
    }

    /// Delete up to `max` outstanding web requests that expired before
    /// `now_ms`. Returns how many were removed. An expired entry can never
    /// bind a reply (`reply_matches_outstanding` checks expiry), so this only
    /// reclaims space.
    async fn sweep_outstanding_web_requests(&self, _now_ms: u64, _max: u32) -> Result<u64, StorageError> {
        Ok(0)
    }

    // ── 1:1 call state (kinds 400-403) ─────────────────────────────────
    // Defaults refuse: a backend without durable call state cannot take calls.

    /// Append an armed attachment record and return its durable, never-reused generation.
    async fn call_media_publish(&self, _peer: &konsensus_core::NodeId, _call_id: &str) -> Result<u64, StorageError> {
        Err(StorageError::Unsupported("call media journal".into()))
    }

    /// Latest published generation, including across process restarts.
    async fn call_media_generation(&self, _peer: &konsensus_core::NodeId, _call_id: &str) -> Result<Option<u64>, StorageError> {
        Ok(None)
    }

    /// Whether this call id remains pinned by unresolved media recovery.
    async fn call_media_has_pending(&self, _peer: &konsensus_core::NodeId, _call_id: &str) -> Result<bool, StorageError> {
        Ok(false)
    }

    /// Append policy or completion evidence; never overwrite the armed attachment.
    async fn call_media_record_detach(&self, _intent: &crate::call_media::PendingMediaDetach, _completed: bool) -> Result<(), StorageError> {
        Err(StorageError::Unsupported("call media journal".into()))
    }

    /// Page unresolved current attachments in generation order. Includes armed
    /// attachments whose process may have died before recording a detach.
    async fn call_media_pending(&self, _after: u64, _max: u32) -> Result<Vec<crate::call_media::PendingMediaDetach>, StorageError> {
        Ok(Vec::new())
    }

    /// The stored state of `(peer, call_id)`, as written (not yet aged).
    async fn call_get(&self, _peer: &konsensus_core::NodeId, _call_id: &str) -> Result<Option<konsensus_core::payloads::call::CallEntry>, StorageError> {
        Err(StorageError::Unsupported("call state".into()))
    }

    /// Read at most `MAX_OPEN_CALLS_PER_PEER` open calls for exactly this peer.
    /// Pending reservations survive expiry and sort first, then by call id.
    /// Returns stored (not aged) state; never sweeps or reconciles it.
    async fn call_open_by_peer(&self, _peer: &konsensus_core::NodeId, _now_ms: u64) -> Result<Vec<(String, konsensus_core::payloads::call::CallEntry)>, StorageError> {
        Err(StorageError::Unsupported("call state".into()))
    }

    /// Insert or replace `(peer, call_id)`.
    async fn call_put(&self, _peer: &konsensus_core::NodeId, _call_id: &str, _entry: &konsensus_core::payloads::call::CallEntry) -> Result<(), StorageError> {
        Err(StorageError::Unsupported("call state".into()))
    }

    /// Commit a paid call block: insert or replace `(peer, call_id)` AND
    /// release the admission hold on its message `id`, in ONE transaction.
    /// A granted interval is durable exactly when its message is admitted:
    /// no failure can leave a committed grant behind a hold that the sweep
    /// would later withdraw (marking a paid, granted block rejected). If the
    /// release fails, the grant is rolled back with it.
    async fn call_commit_admitted(&self, _peer: &konsensus_core::NodeId, _call_id: &str, _entry: &konsensus_core::payloads::call::CallEntry, _id: &MessageId) -> Result<(), StorageError> {
        Err(StorageError::Unsupported("call state".into()))
    }

    /// Forget `(peer, call_id)` (an offer that was never paid).
    async fn call_delete(&self, _peer: &konsensus_core::NodeId, _call_id: &str) -> Result<(), StorageError> {
        Err(StorageError::Unsupported("call state".into()))
    }

    /// Open calls and burned ids as of `now_ms`, for this peer and in total.
    /// Open: a pending signal of ours, or reserved/ringing/live before its
    /// deadline. Burned: otherwise, while replay protection runs past `now_ms`.
    async fn call_counts(&self, _peer: &konsensus_core::NodeId, _now_ms: u64) -> Result<konsensus_core::payloads::call::CallCounts, StorageError> {
        Err(StorageError::Unsupported("call state".into()))
    }

    /// Drop up to `max` burned ids (of `peer`, or of anyone) whose replay
    /// protection ends at or before `replay_until_at_most`, oldest first. Never
    /// an open call or a row with a pending signal. Returns how many went.
    async fn call_evict_burned(&self, _peer: Option<&konsensus_core::NodeId>, _replay_until_at_most: u64, _now_ms: u64, _max: u64) -> Result<u64, StorageError> {
        Err(StorageError::Unsupported("call state".into()))
    }

    /// Every entry with a reserved, unsettled signal of ours.
    async fn call_pending(&self) -> Result<Vec<(konsensus_core::NodeId, String, konsensus_core::payloads::call::CallEntry)>, StorageError> {
        Ok(Vec::new())
    }

    /// At most MAX_OPEN_CALLS live rows, including expired ones, oldest first.
    async fn call_live(&self) -> Result<Vec<(konsensus_core::NodeId, String, konsensus_core::payloads::call::CallEntry)>, StorageError> {
        Err(StorageError::Unsupported("call state".into()))
    }

    /// How many invoice bindings are stored for this peer, call and sequence.
    /// Callers check this before asking the wallet for another invoice.
    async fn call_block_invoice_count(&self, _peer: &NodeId, _call_id: &str, _seq: u32) -> Result<u32, StorageError> {
        Err(StorageError::Unsupported("call block invoice provenance".into()))
    }

    /// Bind an invoice hash to the peer and block before publishing it.
    /// Stored separately from replay receipts; duplicates cannot rebind a hash.
    /// Refuse past MAX_CALL_BLOCK_INVOICES per (peer, call_id, seq), retaining
    /// all issued bindings until their retention window has been swept.
    async fn record_call_block_invoice(&self, _peer: &NodeId, _call_id: &str, _seq: u32, _payment_hash: &[u8; 32], _retain_until_ms: u64) -> Result<(), StorageError> {
        Err(StorageError::Unsupported("call block invoice provenance".into()))
    }

    /// Only a callee-issued block invoice can admit a 404. Unknown is not valid.
    async fn has_call_block_invoice(&self, _peer: &NodeId, _call_id: &str, _seq: u32, _payment_hash: &[u8; 32]) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("call block invoice provenance".into()))
    }

    /// Awaiting-device rows for startup recovery, bounded by call admission.
    /// Returns raw rows, including expired ones; recovery ends them all.
    async fn call_awaiting(&self) -> Result<Vec<(konsensus_core::NodeId, String, konsensus_core::payloads::call::CallEntry)>, StorageError> {
        Ok(Vec::new())
    }

    /// Reclaim stale ended reservations and drop up to `max` expired tombstones.
    /// Also prune up to `max` invoice bindings past their call's resume window.
    async fn call_sweep(&self, _now_ms: u64, _max: u32) -> Result<u64, StorageError> {
        Ok(0)
    }

    /// Up to `max` call rows holding free-reply receipts, in key order after
    /// the raw key `after` (from the start when `None`), for pruning the
    /// receipts whose saved reply can no longer be recovered page by page.
    /// A row whose columns cannot be decoded is still listed, without its
    /// entry; one whose key is not readable text is only counted in
    /// `scanned` and `last_key`. Either way a scan moves past it, and it keeps
    /// its receipts column and its row.
    async fn call_with_free_reply_receipts(&self, _after: Option<(&[u8], &[u8])>, _max: u32) -> Result<crate::FreeReplyReceiptPage, StorageError> {
        Ok(crate::FreeReplyReceiptPage::default())
    }

    /// An envelope the gate accepted and stored was refused by the application
    /// (a call signal for no live call): remove the message and its cached
    /// plaintext and mark its receipt application-rejected (`accepted = -1`), so
    /// history, resync and duplicate ACKs never present it as delivered, while
    /// its payment hash and nonce stay burned.
    async fn reject_accepted_envelope(&self, _envelope: &konsensus_core::UkmEnvelope) -> Result<(), StorageError> {
        Err(StorageError::Unsupported("reject accepted envelope".into()))
    }

    // ── Incoming call signal admission hold (review delta2 #4) ──────────
    // A held message is invisible to history, resync and duplicate ACKs.

    /// Whether `envelope` is a replay of a paid envelope this node accepted and
    /// then refused at the application (`reject_accepted_envelope`, or the hold
    /// sweep): its receipt is bound to this exact id and sender with
    /// `accepted = -1`. The receive loop answers such a replay with a terminal
    /// application rejection instead of a payment-reuse reason, which an older
    /// sender would read as a legacy acknowledgement.
    async fn is_application_rejected(&self, _envelope: &konsensus_core::UkmEnvelope) -> Result<bool, StorageError> {
        Ok(false)
    }

    /// Hold `envelope` before its paid acceptance, unless a message with its
    /// id is already stored. Returns whether this call placed the hold.
    async fn call_admission_hold(&self, _envelope: &konsensus_core::UkmEnvelope, _now_ms: u64) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("call admission hold".into()))
    }

    /// Hide an already-stored refused invite durably before physical cleanup.
    /// Reuses the admission hold and makes it eligible for the existing sweep.
    async fn call_admission_rehold(&self, _envelope: &konsensus_core::UkmEnvelope) -> Result<(), StorageError> {
        Err(StorageError::Unsupported("call admission hold".into()))
    }

    /// The signal was admitted (or never stored): make it visible / forget the hold.
    async fn call_admission_release(&self, _id: &MessageId) -> Result<(), StorageError> {
        Err(StorageError::Unsupported("call admission hold".into()))
    }

    /// Whether `id` is held.
    async fn call_admission_held(&self, _id: &MessageId) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("call admission hold".into()))
    }

    /// Fail closed on every hold placed before `held_before_ms` (a refusal
    /// whose cleanup failed, or a crash before admission finished): withdraw
    /// its message and plaintext, mark its receipt application-rejected, drop
    /// the hold. Returns how many holds were withdrawn.
    async fn call_admission_withdraw(&self, _held_before_ms: u64) -> Result<u64, StorageError> {
        Ok(0)
    }
}
