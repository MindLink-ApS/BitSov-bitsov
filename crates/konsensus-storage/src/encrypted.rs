//! EncryptedStorage wrapper — adds AES-256-GCM at-rest encryption.
//!
//! Wraps any `Storage` implementation and encrypts sensitive fields with
//! associated data identifying their table, column, and record key.
//!
//! ## What is encrypted
//!
//! - **Message ciphertext** — the E2EE payload (already encrypted, defense-in-depth)
//! - **Peer metadata** — display_name, address, metadata (protects social graph / topology)
//! - **Room metadata** — name, metadata (protects group identifiers)
//! - **File metadata and bytes** — filename, mime_type, data
//!
//! Principle 4: Data lives only on sender & receiver — no plaintext at any layer.

use konsensus_crypto::record_cipher::{LegacyReadPolicy, RecordCipher};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::Mutex as TokioMutex;

use hex;

use konsensus_core::{
    HostingContractState, MessageId, NodeId, Nonce, OperatorHostingContract,
    OperatorHostingPayment, Recipient, RoomId, UkmEnvelope, UkmEnvelopeBuilder,
};

use crate::calendar::{CalendarEventRecord, RsvpRecord};
use crate::error::StorageError;
use crate::invites::{AcceptedInviteRecord, InviteIssuedRecord, InviteSchemaCapabilities};
use crate::models::{
    merge_peer_metadata_preserving_invite_ref, FileMetadata, FileRecord, OnboardingStateRecord,
    Peer, Room,
};
use crate::traits::Storage;

/// AES-256-GCM at-rest encryption wrapper over any `Storage` backend.
///
/// Sensitive message, peer, room, file, and operation fields use v2 records.
/// Legacy encrypted records require an explicit local upgrade policy.
/// The default constructor accepts only location-bound v2 records.
pub struct EncryptedStorage<S: Storage> {
    inner: S,
    cipher: RecordCipher,
    read_health: std::sync::Mutex<crate::StorageReadHealth>,
    /// Per-peer locks serialising `upsert_peer`'s read-decrypt-merge-encrypt-write
    /// sequence. The merge that preserves `invite_ref` / `whitelist_source` cannot
    /// be pushed into the inner SQL UPSERT because the metadata is an opaque
    /// ciphertext blob at the DB layer, so the read-modify-write must instead be
    /// serialised here to close the TOCTOU window (HARD-3). Locks are keyed by
    /// `NodeId` so writes to different peers never contend.
    peer_locks: std::sync::Mutex<std::collections::HashMap<NodeId, Arc<TokioMutex<()>>>>,
}

impl<S: Storage> EncryptedStorage<S> {
    /// Create a v2-only encrypted storage wrapper. Use with_policy for a local v1 upgrade.
    ///
    /// The `key` should be the 32-byte AES key from `NodeIdentity::aes_key()`.
    pub fn new(inner: S, key: &[u8; 32]) -> Self {
        Self::with_policy(inner, key, LegacyReadPolicy::default())
    }

    pub fn with_policy(inner: S, key: &[u8; 32], policy: LegacyReadPolicy) -> Self {
        let cipher = RecordCipher::new(key, policy);
        Self {
            inner,
            cipher,
            read_health: std::sync::Mutex::new(crate::StorageReadHealth::default()),
            peer_locks: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Get (or lazily create) the per-peer serialisation lock for `node_id`.
    fn peer_lock(&self, node_id: &NodeId) -> Arc<TokioMutex<()>> {
        let mut locks = self
            .peer_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        locks.entry(*node_id).or_default().clone()
    }

    fn encrypt(&self, table: &str, column: &str, row: &str, plaintext: &[u8]) -> Result<Vec<u8>, StorageError> {
        self.cipher.encrypt(table, column, row, plaintext).map_err(StorageError::Encryption)
    }

    fn decrypt(&self, table: &str, column: &str, row: &str, data: &[u8]) -> Result<Vec<u8>, StorageError> {
        self.cipher.decrypt(table, column, row, data).map_err(StorageError::Encryption)
    }

    /// Encrypt the ciphertext field of an envelope for storage.
    fn encrypt_envelope(&self, envelope: &UkmEnvelope) -> Result<UkmEnvelope, StorageError> {
        let encrypted_ct = self.encrypt("messages", "ciphertext", &envelope.id.to_hex(), &envelope.ciphertext)?;

        // Rebuild envelope with encrypted ciphertext but same nonce/id
        // We need to set the ID manually since the ciphertext changed
        let mut encrypted = envelope.clone();
        encrypted.ciphertext = encrypted_ct;
        Ok(encrypted)
    }

    /// Decrypt the ciphertext field of an envelope after loading.
    fn decrypt_envelope(&self, envelope: &UkmEnvelope) -> Result<UkmEnvelope, StorageError> {
        let decrypted_ct = self.decrypt("messages", "ciphertext", &envelope.id.to_hex(), &envelope.ciphertext)?;

        // Rebuild with original plaintext ciphertext and recompute ID
        let rebuilt = UkmEnvelopeBuilder::new(
            envelope.kind,
            envelope.sender,
            envelope.recipient,
            decrypted_ct,
            envelope.payment_proof.clone(),
        )
        .timestamp(envelope.timestamp)
        .nonce(envelope.nonce)
        .signature(envelope.signature)
        .references(envelope.references.clone())
        .build();

        if rebuilt.id != envelope.id {
            return Err(StorageError::Conversion("envelope id does not match stored row".into()));
        }
        Ok(rebuilt)
    }

    /// Encrypt a string field for at-rest storage.
    ///
    /// Returns the encrypted bytes as a hex-encoded string, suitable for
    /// TEXT columns in SQLite/PostgreSQL.
    fn encrypt_string(&self, table: &str, column: &str, row: &str, plaintext: &str) -> Result<String, StorageError> {
        let encrypted = self.encrypt(table, column, row, plaintext.as_bytes())?;
        Ok(hex::encode(encrypted))
    }

    /// Decrypt a hex-encoded encrypted string field.
    fn decrypt_string(&self, table: &str, column: &str, row: &str, hex_ciphertext: &str) -> Result<String, StorageError> {
        let encrypted = hex::decode(hex_ciphertext)
            .map_err(|e| StorageError::Encryption(format!("hex decode: {e}")))?;
        let decrypted = self.decrypt(table, column, row, &encrypted)?;
        String::from_utf8(decrypted)
            .map_err(|e| StorageError::Encryption(format!("utf8 decode: {e}")))
    }

    /// Encrypt an optional string field.
    fn encrypt_opt_string(
        &self,
        table: &str, column: &str, row: &str, opt: &Option<String>,
    ) -> Result<Option<String>, StorageError> {
        match opt {
            Some(s) => Ok(Some(self.encrypt_string(table, column, row, s)?)),
            None => Ok(None),
        }
    }

    /// Decrypt an optional hex-encoded encrypted string field.
    fn decrypt_opt_string(
        &self,
        table: &str, column: &str, row: &str, opt: &Option<String>,
    ) -> Result<Option<String>, StorageError> {
        match opt {
            Some(s) => Ok(Some(self.decrypt_string(table, column, row, s)?)),
            None => Ok(None),
        }
    }

    /// Encrypt a serde_json::Value field (serialized to JSON string, then encrypted).
    fn encrypt_json(&self, table: &str, column: &str, row: &str, value: &serde_json::Value) -> Result<serde_json::Value, StorageError> {
        let json_str = serde_json::to_string(value)
            .map_err(|e| StorageError::Encryption(format!("json serialize: {e}")))?;
        let encrypted = self.encrypt_string(table, column, row, &json_str)?;
        Ok(serde_json::Value::String(encrypted))
    }

    /// Decrypt a serde_json::Value field (hex string → decrypt → parse JSON).
    fn decrypt_json(&self, table: &str, column: &str, row: &str, value: &serde_json::Value) -> Result<serde_json::Value, StorageError> {
        match value.as_str() {
            Some(hex_str) => {
                let json_str = self.decrypt_string(table, column, row, hex_str)?;
                serde_json::from_str(&json_str)
                    .map_err(|e| StorageError::Encryption(format!("json parse: {e}")))
            }
            None => Err(StorageError::Encryption("encrypted JSON field is required".into())),
        }
    }

    /// Encrypt a Peer's sensitive fields (display_name, address, metadata).
    fn encrypt_peer(&self, peer: &Peer) -> Result<Peer, StorageError> {
        Ok(Peer {
            node_id: peer.node_id,
            address: self.encrypt_opt_string("peers", "address", &peer.node_id.to_hex(), &peer.address)?,
            last_seen: peer.last_seen.clone(),
            display_name: self.encrypt_opt_string("peers", "display_name", &peer.node_id.to_hex(), &peer.display_name)?,
            metadata: self.encrypt_json("peers", "metadata_json", &peer.node_id.to_hex(), &peer.metadata)?,
        })
    }

    /// Decrypt a Peer's sensitive fields.
    fn decrypt_peer(&self, peer: &Peer) -> Result<Peer, StorageError> {
        Ok(Peer {
            node_id: peer.node_id,
            address: self.decrypt_opt_string("peers", "address", &peer.node_id.to_hex(), &peer.address)?,
            last_seen: peer.last_seen.clone(),
            display_name: self.decrypt_opt_string("peers", "display_name", &peer.node_id.to_hex(), &peer.display_name)?,
            metadata: self.decrypt_json("peers", "metadata_json", &peer.node_id.to_hex(), &peer.metadata)?,
        })
    }

    /// Encrypt a Room's sensitive fields (name, metadata).
    fn encrypt_room(&self, room: &Room) -> Result<Room, StorageError> {
        Ok(Room {
            id: room.id,
            name: self.encrypt_string("rooms", "name", &room.id.to_string(), &room.name)?,
            created_by: room.created_by,
            created_at: room.created_at.clone(),
            metadata: self.encrypt_json("rooms", "metadata_json", &room.id.to_string(), &room.metadata)?,
        })
    }

    /// Decrypt a Room's sensitive fields.
    fn decrypt_room(&self, room: &Room) -> Result<Room, StorageError> {
        Ok(Room {
            id: room.id,
            name: self.decrypt_string("rooms", "name", &room.id.to_string(), &room.name)?,
            created_by: room.created_by,
            created_at: room.created_at.clone(),
            metadata: self.decrypt_json("rooms", "metadata_json", &room.id.to_string(), &room.metadata)?,
        })
    }

    /// Encrypt a FileRecord's sensitive fields (filename, mime_type, data).
    fn encrypt_file_record(&self, file: &FileRecord) -> Result<FileRecord, StorageError> {
        Ok(FileRecord {
            id: file.id.clone(),
            filename: self.encrypt_string("files", "filename", &file.id, &file.filename)?,
            mime_type: self.encrypt_string("files", "mime_type", &file.id, &file.mime_type)?,
            size_bytes: file.size_bytes,
            blake3_hash: file.blake3_hash.clone(),
            sender: file.sender.clone(),
            message_id: file.message_id.clone(),
            data: self.encrypt("files", "data", &file.id, &file.data)?,
            created_at: file.created_at.clone(),
        })
    }

    /// Decrypt a FileRecord's sensitive fields.
    fn decrypt_file_record(&self, file: &FileRecord) -> Result<FileRecord, StorageError> {
        Ok(FileRecord {
            id: file.id.clone(),
            filename: self.decrypt_string("files", "filename", &file.id, &file.filename)?,
            mime_type: self.decrypt_string("files", "mime_type", &file.id, &file.mime_type)?,
            size_bytes: file.size_bytes,
            blake3_hash: file.blake3_hash.clone(),
            sender: file.sender.clone(),
            message_id: file.message_id.clone(),
            data: self.decrypt("files", "data", &file.id, &file.data)?,
            created_at: file.created_at.clone(),
        })
    }

    /// Decrypt a FileMetadata's sensitive fields.
    fn decrypt_file_metadata(&self, meta: &FileMetadata) -> Result<FileMetadata, StorageError> {
        Ok(FileMetadata {
            id: meta.id.clone(),
            filename: self.decrypt_string("files", "filename", &meta.id, &meta.filename)?,
            mime_type: self.decrypt_string("files", "mime_type", &meta.id, &meta.mime_type)?,
            size_bytes: meta.size_bytes,
            blake3_hash: meta.blake3_hash.clone(),
            sender: meta.sender.clone(),
            message_id: meta.message_id.clone(),
            created_at: meta.created_at.clone(),
        })
    }

    /// Build the encrypted `metadata_json` blob (as a JSON string scalar) for an
    /// invite-derived peer write.
    ///
    /// Reads and decrypts any existing peer metadata, merges in the invite tag
    /// (`invite_ref` / `whitelist_source`) preserving prior keys, then encrypts
    /// the whole object with `encrypt_json`. The returned string is exactly what
    /// the inner backend stores in `metadata_json`, so the invite tag is
    /// ciphertext at rest rather than plaintext JSON (Principle 4).
    ///
    /// Callers must hold the per-peer lock for `node_id` so the read-decrypt of
    /// the existing metadata cannot race a concurrent `upsert_peer` (HARD-3).
    async fn encrypted_invite_peer_metadata(
        &self,
        node_id: &NodeId,
        invite_id: &uuid::Uuid,
    ) -> Result<String, StorageError> {
        let existing = match self.inner.get_peer(node_id).await? {
            Some(encrypted) => Some(self.decrypt_peer(&encrypted)?),
            None => None,
        };

        let mut metadata = existing
            .map(|peer| peer.metadata)
            .filter(|value| value.is_object())
            .unwrap_or_else(|| serde_json::json!({}));

        // `is_object()` is guaranteed by the filter above; fall back defensively.
        let Some(obj) = metadata.as_object_mut() else {
            return Err(StorageError::Serialization(
                "decrypted peer metadata is not a JSON object".into(),
            ));
        };
        obj.remove("storage_legacy_untrusted");
        obj.insert(
            "invite_ref".to_string(),
            serde_json::Value::String(invite_id.to_string()),
        );
        obj.insert(
            "whitelist_source".to_string(),
            serde_json::Value::String("invite".to_string()),
        );

        let encrypted = self.encrypt_json("peers", "metadata_json", &node_id.to_hex(), &metadata)?;
        serde_json::to_string(&encrypted).map_err(|e| StorageError::Serialization(e.to_string()))
    }

    /// Only the row identifier is logged: never error text, content, or keys.
    fn decrypt_list<T>(
        &self,
        rows: Vec<T>,
        decrypt: impl Fn(&T) -> Result<T, StorageError>,
        row_id: impl Fn(&T) -> String,
    ) -> crate::StorageList<T> {
        let mut result = crate::StorageList::readable(Vec::with_capacity(rows.len()));
        for row in rows {
            match decrypt(&row) {
                Ok(item) => result.items.push(item),
                Err(_) => {
                    tracing::warn!(row_id = %row_id(&row), "at-rest decrypt failed (storage key mismatch or corrupt row)");
                    result.unreadable_count += 1;
                }
            }
        }
        self.record_list_health(&result);
        result
    }

    fn record_list_health<T>(&self, result: &crate::StorageList<T>) {
        let mut health = self.read_health.lock().unwrap_or_else(|e| e.into_inner());
        health.storage_unreadable_rows = health.storage_unreadable_rows.saturating_add(result.unreadable_count);
        if result.storage_key_mismatch() && !health.storage_key_mismatch {
            health.storage_key_mismatch = true;
            tracing::error!("storage_key_mismatch: at least half of a storage list could not be read");
        }
    }

    /// Refill in bounded raw batches, stopping at the last processed row.
    /// Cursor advances over *all* rows, including decryption failures and ties.
    async fn refill<R, T, C, F, Fut>(
        &self,
        limit: u32,
        mut cursor: Option<crate::ListCursor<C>>,
        fetch: F,
        position: impl Fn(&R) -> crate::ListCursor<C>,
        decrypt: impl Fn(&R) -> Result<T, StorageError>,
    ) -> Result<crate::StorageList<T>, StorageError>
    where
        C: Clone + ToString,
        F: Fn(u32, Option<crate::ListCursor<C>>) -> Fut,
        Fut: std::future::Future<Output = Result<Vec<R>, StorageError>>,
    {
        let budget = crate::list::scan_budget(limit);
        let mut scanned = 0;
        let mut result = crate::StorageList::readable(Vec::new());
        while result.items.len() < limit as usize && scanned < budget {
            let batch_limit = limit.min(budget - scanned);
            // Keep the last processed position if the next fetch is empty.
            let rows = fetch(batch_limit, cursor.clone()).await?;
            let exhausted = rows.len() < batch_limit as usize;
            for row in rows {
                let at = position(&row);
                match decrypt(&row) {
                    Ok(item) => {
                        result.readable_cursors.push(crate::ListCursor { timestamp: at.timestamp.to_string(), id: at.id.clone() });
                        result.items.push(item);
                    }
                    Err(_) => {
                        tracing::warn!(row_id = %at.id, "at-rest decrypt failed (storage key mismatch or corrupt row)");
                        result.unreadable_count += 1;
                    }
                }
                cursor = Some(at);
                scanned += 1;
                if result.items.len() == limit as usize { break; }
            }
            if exhausted { break; }
        }
        // Even an exhausted scan must let clients advance past unreadable rows.
        // Only a subsequent empty scan without omissions is unambiguous exhaustion.
        if result.unreadable_count > 0 || (scanned == budget && result.items.len() < limit as usize) {
            result.continuation = cursor.map(|at| crate::ListCursor {
                timestamp: at.timestamp.to_string(), id: at.id,
            });
        }
        self.record_list_health(&result);
        Ok(result)
    }

    fn decrypt_outbox_operation(&self, op: &crate::OutboxOperation) -> Result<crate::OutboxOperation, StorageError> {
        let mut op = op.clone();
        // Empty recovery is valid for existing compacted tombstones.
        if !op.recovery.is_empty() {
            op.recovery = self.decrypt("outbox_operations", "recovery", &op.operation_id, &op.recovery)?;
        }
        Ok(op)
    }

    /// Get a reference to the inner storage.
    pub fn inner(&self) -> &S {
        &self.inner
    }
}

#[async_trait]
impl<S: Storage> Storage for EncryptedStorage<S> {
    async fn record_upgrade_envelope(&self, id: &MessageId) -> Result<Option<UkmEnvelope>, StorageError> {
        self.inner.record_upgrade_envelope(id).await
    }

    async fn record_upgrade_rows(&self, table: crate::record_upgrade::RecordTable, after: Option<&str>, limit: u32) -> Result<Vec<crate::record_upgrade::RecordRow>, StorageError> {
        self.inner.record_upgrade_rows(table, after, limit).await
    }
    async fn record_upgrade_row(&self, table: crate::record_upgrade::RecordTable, id: &str) -> Result<Option<crate::record_upgrade::RecordRow>, StorageError> {
        self.inner.record_upgrade_row(table, id).await
    }
    async fn record_upgrade_replace(&self, table: crate::record_upgrade::RecordTable, old: &crate::record_upgrade::RecordRow, new: &crate::record_upgrade::RecordRow) -> Result<bool, StorageError> {
        self.inner.record_upgrade_replace(table, old, new).await
    }

    async fn starter_request_get(&self, id: &str) -> Result<Option<crate::starter_request::StarterRequest>, StorageError> {
        self.inner.starter_request_get(id).await
    }

    async fn starter_request_current(&self) -> Result<Option<crate::starter_request::StarterRequest>, StorageError> {
        self.inner.starter_request_current().await
    }

    async fn starter_request_create(&self, r: &crate::starter_request::StarterRequest) -> Result<(crate::starter_request::StarterRequest, bool), StorageError> {
        self.inner.starter_request_create(r).await
    }

    async fn starter_request_adopt(&self, r: &crate::starter_request::StarterRequest) -> Result<crate::starter_request::StarterRequest, StorageError> {
        self.inner.starter_request_adopt(r).await
    }

    async fn starter_request_rearm(&self, id: &str) -> Result<(), StorageError> {
        self.inner.starter_request_rearm(id).await
    }

    async fn starter_request_save(&self, r: &crate::starter_request::StarterRequest) -> Result<(), StorageError> {
        self.inner.starter_request_save(r).await
    }

    async fn starter_request_retry(&self, id: &str, now: i64) -> Result<crate::starter_request::StarterRequest, StorageError> {
        self.inner.starter_request_retry(id, now).await
    }


    fn storage_read_health(&self) -> crate::StorageReadHealth {
        *self.read_health.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn record_outbox_sent(&self, id: &MessageId, peer: &NodeId) -> Result<(), StorageError> {
        self.inner.record_outbox_sent(id, peer).await
    }

    async fn commit_outbox_envelope(&self, op: &crate::OutboxOperation, envelope: &UkmEnvelope) -> Result<bool, StorageError> {
        let mut encrypted = op.clone(); encrypted.recovery = self.encrypt("outbox_operations", "recovery", &op.operation_id, &op.recovery)?;
        self.inner.commit_outbox_envelope(&encrypted, &self.encrypt_envelope(envelope)?).await
    }

    async fn replace_outbox_envelope(&self, op: &crate::OutboxOperation, previous: &MessageId, envelope: &UkmEnvelope, plaintext_enc: Option<&[u8]>) -> Result<bool, StorageError> {
        let mut encrypted = op.clone();
        encrypted.recovery = self.encrypt("outbox_operations", "recovery", &op.operation_id, &op.recovery)?;
        self.inner.replace_outbox_envelope(&encrypted, previous, &self.encrypt_envelope(envelope)?, plaintext_enc).await
    }

    async fn defer_unreadable_envelope(&self, envelope: &UkmEnvelope) -> Result<bool, StorageError> {
        self.inner.defer_unreadable_envelope(envelope).await
    }

    async fn is_envelope_deferred(&self, envelope: &UkmEnvelope) -> Result<bool, StorageError> {
        self.inner.is_envelope_deferred(envelope).await
    }

    async fn session_repair_expires_at(&self, own: &NodeId, peer: &NodeId) -> Result<Option<i64>, StorageError> {
        self.inner.session_repair_expires_at(own, peer).await
    }

    async fn take_expired_deferrals(&self, now_ms: i64, max: u32) -> Result<Vec<crate::ExpiredDeferral>, StorageError> {
        self.inner.take_expired_deferrals(now_ms, max).await
    }

    async fn insert_outbox_operation(&self, op: &crate::OutboxOperation) -> Result<bool, StorageError> {
        let mut encrypted = op.clone();
        encrypted.recovery = self.encrypt("outbox_operations", "recovery", &op.operation_id, &op.recovery)?;
        self.inner.insert_outbox_operation(&encrypted).await
    }
    async fn update_outbox_operation(&self, op: &crate::OutboxOperation) -> Result<bool, StorageError> {
        let mut encrypted = op.clone();
        encrypted.recovery = self.encrypt("outbox_operations", "recovery", &op.operation_id, &op.recovery)?;
        self.inner.update_outbox_operation(&encrypted).await
    }
    async fn update_outbox_operation_dropping_pending(&self, op: &crate::OutboxOperation, message_id: &MessageId, recipient: &NodeId) -> Result<bool, StorageError> {
        let mut encrypted = op.clone();
        encrypted.recovery = self.encrypt("outbox_operations", "recovery", &op.operation_id, &op.recovery)?;
        self.inner.update_outbox_operation_dropping_pending(&encrypted, message_id, recipient).await
    }
    async fn starter_update(
        &self,
        mut update: crate::starter::StarterUpdate,
        now: Option<i64>,
    ) -> Result<crate::starter::StarterOutcome, StorageError> {
        // Indexed grant identifiers follow the peer/invite metadata policy. Operation
        // payloads retain the same at-rest encryption as ordinary channel opens.
        if let crate::starter::StarterUpdate::Claim { operation, .. } = &mut update {
            operation.request = self.encrypt("channel_open_operations", "request", &operation.operation_id, &operation.request)?;
        }
        self.inner.starter_update(update, now).await
    }
    async fn starter_grants(&self) -> Result<Vec<crate::starter::StarterGrant>, StorageError> {
        self.inner.starter_grants().await
    }
    async fn starter_query(
        &self,
        query: crate::starter::StarterQuery,
    ) -> Result<Vec<crate::starter::StarterGrant>, StorageError> {
        self.inner.starter_query(query).await
    }
    async fn starter_has_served_invite(&self, peer: &[u8; 32]) -> Result<bool, StorageError> {
        self.inner.starter_has_served_invite(peer).await
    }
    async fn starter_counters(&self) -> Result<crate::starter::StarterCounters, StorageError> {
        self.inner.starter_counters().await
    }
    async fn insert_channel_open_operation(&self, op: &crate::ChannelOpenOperation) -> Result<bool, StorageError> {
        let mut encrypted = op.clone();
        encrypted.request = self.encrypt("channel_open_operations", "request", &op.operation_id, &op.request)?;
        encrypted.result = op.result.as_deref().map(|r| self.encrypt("channel_open_operations", "result", &op.operation_id, r)).transpose()?;
        self.inner.insert_channel_open_operation(&encrypted).await
    }
    async fn get_channel_open_operation(&self, id: &str) -> Result<Option<crate::ChannelOpenOperation>, StorageError> {
        let Some(mut op) = self.inner.get_channel_open_operation(id).await? else { return Ok(None) };
        op.request = self.decrypt("channel_open_operations", "request", &op.operation_id, &op.request)?;
        op.result = op.result.as_deref().map(|r| self.decrypt("channel_open_operations", "result", &op.operation_id, r)).transpose()?;
        Ok(Some(op))
    }
    async fn resolve_channel_open_operation(&self, id: &str, state: &str, result: Option<&[u8]>, last_error: Option<&str>) -> Result<bool, StorageError> {
        let result = result.map(|r| self.encrypt("channel_open_operations", "result", id, r)).transpose()?;
        self.inner.resolve_channel_open_operation(id, state, result.as_deref(), last_error).await
    }
    async fn record_channel_open_outcome(&self, expected: &crate::ChannelOpenOperation, state: &str, result: Option<&[u8]>, last_error: Option<&str>) -> Result<bool, StorageError> {
        // The fence reads only unencrypted columns (id, request hash, time, state).
        let result = result.map(|r| self.encrypt("channel_open_operations", "result", &expected.operation_id, r)).transpose()?;
        self.inner.record_channel_open_outcome(expected, state, result.as_deref(), last_error).await
    }
    async fn list_direct_payment_operations(&self) -> Result<crate::DirectPayments, StorageError> {
        let stored = self.inner.list_direct_payment_operations().await?;
        let mut read = crate::DirectPayments { unreadable: stored.unreadable, ..Default::default() };
        for damaged in &mut read.unreadable {
            let request = damaged.request.take();
            damaged.request = request.and_then(|r| self.decrypt("channel_open_operations", "request", &damaged.operation_id, &r).ok());
        }
        for mut op in stored.others {
            match self.decrypt("channel_open_operations", "request", &op.operation_id, &op.request) {
                Ok(request) => {
                    op.request = request;
                    read.others.push(op);
                }
                // Sealed under another id, perhaps a payment's.
                Err(_) => read.unreadable.push(crate::DamagedRow {
                    operation_id: op.operation_id,
                    created_at: Some(op.created_at),
                    request: None,
                }),
            }
        }
        for mut op in stored.rows {
            let field = |name, value: &[u8]| self.decrypt("channel_open_operations", name, &op.operation_id, value);
            let request = field("request", &op.request);
            let result = op.result.as_deref().map(|r| field("result", r)).transpose();
            match (request, result) {
                (Ok(request), Ok(result)) => {
                    (op.request, op.result) = (request, result);
                    read.rows.push(op);
                }
                (request, _) => read.unreadable.push(crate::DamagedRow {
                    operation_id: op.operation_id,
                    created_at: Some(op.created_at),
                    request: request.ok(),
                }),
            }
        }
        Ok(read)
    }
    async fn payment_index(&self) -> Result<crate::LedgerIndex, StorageError> {
        self.inner.payment_index().await
    }
    async fn try_channel_open_operation(&self, id: &str) -> Result<(), StorageError> {
        self.inner.try_channel_open_operation(id).await
    }
    async fn list_sent_payment_hashes(&self, sender: &str) -> Result<crate::SentPayments, StorageError> {
        self.inner.list_sent_payment_hashes(sender).await
    }
    async fn sent_message_paid_with(&self, sender: &str, payment_hash: &str) -> Result<bool, StorageError> {
        self.inner.sent_message_paid_with(sender, payment_hash).await
    }
    async fn list_outbox_operations_by_payment(&self, payment_hash: &str) -> Result<Vec<crate::OutboxOperation>, StorageError> {
        let mut rows = self.inner.list_outbox_operations_by_payment(payment_hash).await?;
        for op in &mut rows {
            if !op.recovery.is_empty() {
                match self.decrypt("outbox_operations", "recovery", &op.operation_id, &op.recovery) {
                    Ok(recovery) => op.recovery = recovery,
                    // Left as it is stored, which reads as damaged. An empty one
                    // would read as a row that has nothing pending.
                    Err(error) => tracing::warn!(operation_id = %op.operation_id, %error, "the state of a message cannot be read"),
                }
            }
        }
        Ok(rows)
    }
    async fn retire_channel_open_operation(&self, kept_as: &str, tombstone: &crate::ChannelOpenOperation) -> Result<bool, StorageError> {
        let id = &tombstone.operation_id;
        let mut encrypted = tombstone.clone();
        encrypted.request = self.encrypt("channel_open_operations", "request", id, &tombstone.request)?;
        encrypted.result = tombstone.result.as_deref().map(|r| self.encrypt("channel_open_operations", "result", id, r)).transpose()?;
        self.inner.retire_channel_open_operation(kept_as, &encrypted).await
    }
    async fn delete_pending_channel_open_operation(&self, id: &str) -> Result<bool, StorageError> {
        self.inner.delete_pending_channel_open_operation(id).await
    }
    async fn list_outbox_operations_changed_since(&self, recipient: &str, since_ms: i64) -> Result<Vec<crate::OutboxOperation>, StorageError> {
        let mut ops = self.inner.list_outbox_operations_changed_since(recipient, since_ms).await?;
        for op in &mut ops {
            if !op.recovery.is_empty() { op.recovery = self.decrypt("outbox_operations", "recovery", &op.operation_id, &op.recovery)?; }
        }
        Ok(ops)
    }
    async fn get_outbox_operation(&self, id: &str) -> Result<Option<crate::OutboxOperation>, StorageError> {
        let mut op = self.inner.get_outbox_operation(id).await?;
        if let Some(op) = &mut op { if !op.recovery.is_empty() { op.recovery = self.decrypt("outbox_operations", "recovery", &op.operation_id, &op.recovery)?; } }
        Ok(op)
    }
    async fn get_outbox_operation_by_message(&self, id: &MessageId) -> Result<Option<crate::OutboxOperation>, StorageError> {
        let mut op = self.inner.get_outbox_operation_by_message(id).await?;
        if let Some(op) = &mut op { if !op.recovery.is_empty() { op.recovery = self.decrypt("outbox_operations", "recovery", &op.operation_id, &op.recovery)?; } }
        Ok(op)
    }
    async fn list_recoverable_operations(&self) -> Result<Vec<crate::OutboxOperation>, StorageError> {
        Ok(self.list_recoverable_operations_with_diagnostics().await?.items)
    }

    async fn list_recoverable_operations_with_diagnostics(&self) -> Result<crate::StorageList<crate::OutboxOperation>, StorageError> {
        let rows = self.inner.list_recoverable_operations().await?;
        Ok(self.decrypt_list(rows, |row| self.decrypt_outbox_operation(row), |row| row.operation_id.to_string()))
    }

    async fn list_held_operations(&self) -> Result<Vec<crate::OutboxOperation>, StorageError> {
        let rows = self.inner.list_held_operations().await?;
        Ok(self.decrypt_list(rows, |row| self.decrypt_outbox_operation(row), |row| row.operation_id.to_string()).items)
    }

    async fn count_held_operations(&self, recipient: Option<&str>) -> Result<u64, StorageError> {
        self.inner.count_held_operations(recipient).await
    }

    async fn has_settled_delivery_to(&self, recipient: &str) -> Result<bool, StorageError> {
        self.inner.has_settled_delivery_to(recipient).await
    }

    async fn list_failed_prepared_operations(&self) -> Result<Vec<crate::OutboxOperation>, StorageError> {
        Ok(self.list_failed_prepared_operations_with_diagnostics().await?.items)
    }

    async fn list_failed_prepared_operations_with_diagnostics(&self) -> Result<crate::StorageList<crate::OutboxOperation>, StorageError> {
        let rows = self.inner.list_failed_prepared_operations().await?;
        Ok(self.decrypt_list(rows, |row| self.decrypt_outbox_operation(row), |row| row.operation_id.to_string()))
    }

    async fn list_compactable_operations(&self, before_ms: i64, limit: u32) -> Result<Vec<crate::OutboxOperation>, StorageError> {
        Ok(self.list_compactable_operations_with_diagnostics(before_ms, limit).await?.items)
    }

    async fn list_compactable_operations_with_diagnostics(&self, before_ms: i64, limit: u32) -> Result<crate::StorageList<crate::OutboxOperation>, StorageError> {
        let rows = self.inner.list_compactable_operations(before_ms, limit).await?;
        Ok(self.decrypt_list(rows, |row| self.decrypt_outbox_operation(row), |row| row.operation_id.to_string()))
    }

    async fn store_message(&self, envelope: &UkmEnvelope) -> Result<(), StorageError> {
        let encrypted = self.encrypt_envelope(envelope)?;
        self.inner.store_message(&encrypted).await
    }

    async fn record_delivery_prices(&self, sender: &NodeId, prices: &[(String, u64)], excluded_kinds: &[u16], issued_at: u64, expires_at: u64) -> Result<(), StorageError> {
        self.inner.record_delivery_prices(sender, prices, excluded_kinds, issued_at, expires_at).await
    }

    async fn delivery_price_floor(&self, envelope: &UkmEnvelope, paid_at: u64, now: u64) -> Result<Option<u64>, StorageError> {
        self.inner.delivery_price_floor(envelope, paid_at, now).await
    }

    async fn is_paid_envelope_rejected(&self, envelope: &UkmEnvelope) -> Result<bool, StorageError> {
        self.inner.is_paid_envelope_rejected(envelope).await
    }

    async fn is_paid_envelope_accepted(&self, envelope: &UkmEnvelope) -> Result<bool, StorageError> {
        // Receipt matching uses immutable metadata, never randomized at-rest ciphertext.
        self.inner.is_paid_envelope_accepted(envelope).await
    }

    async fn paid_envelope_status(&self, envelope: &UkmEnvelope) -> Result<Option<crate::PaidAcceptance>, StorageError> {
        self.inner.paid_envelope_status(&self.encrypt_envelope(envelope)?).await
    }

    async fn accept_paid_envelope(&self, envelope: &UkmEnvelope) -> Result<crate::PaidAcceptance, StorageError> {
        self.inner.accept_paid_envelope(&self.encrypt_envelope(envelope)?).await
    }

    async fn accept_held_paid_envelope(&self, envelope: &UkmEnvelope) -> Result<crate::PaidAcceptance, StorageError> {
        self.inner.accept_held_paid_envelope(&self.encrypt_envelope(envelope)?).await
    }

    async fn update_message_wrapper(&self, envelope: &UkmEnvelope) -> Result<(), StorageError> {
        self.inner.update_message_wrapper(envelope).await
    }

    async fn mark_pending_sent(&self, id: &MessageId, peer: &NodeId) -> Result<(), StorageError> {
        self.inner.mark_pending_sent(id, peer).await
    }

    async fn set_pending_retry_after(&self, peer: &NodeId, id: Option<&MessageId>, reason: &str, retry_after_ms: i64) -> Result<u64, StorageError> {
        self.inner.set_pending_retry_after(peer, id, reason, retry_after_ms).await
    }

    async fn is_pending_dispatched(&self, id: &MessageId, peer: &NodeId, sender: &NodeId) -> Result<bool, StorageError> {
        self.inner.is_pending_dispatched(id, peer, sender).await
    }

    async fn pending_was_undecryptable(&self, id: &MessageId, peer: &NodeId, sender: &NodeId) -> Result<bool, StorageError> {
        self.inner.pending_was_undecryptable(id, peer, sender).await
    }

    async fn reject_pending(&self, id: &MessageId, peer: &NodeId, sender: &NodeId, reason: &str, terminal: bool) -> Result<bool, StorageError> {
        self.inner.reject_pending(id, peer, sender, reason, terminal).await
    }

    async fn acknowledge_pending(&self, id: &MessageId, peer: &NodeId, sender: &NodeId) -> Result<bool, StorageError> {
        self.inner.acknowledge_pending(id, peer, sender).await
    }

    async fn acknowledge_pending_payment(&self, id: &MessageId, peer: &NodeId, sender: &NodeId, hash: &[u8; 32]) -> Result<bool, StorageError> {
        self.inner.acknowledge_pending_payment(id, peer, sender, hash).await
    }

    async fn get_message(&self, id: &MessageId) -> Result<Option<UkmEnvelope>, StorageError> {
        // The stored ID is based on encrypted ciphertext, so we can't look up
        // by the original ID directly. We need to search differently.
        // However, the ID in storage was computed from the *original* ciphertext
        // before encryption — wait, no. In encrypt_envelope we clone and replace
        // ciphertext, keeping the original ID. So the stored ID matches.
        match self.inner.get_message(id).await? {
            Some(encrypted) => Ok(Some(self.decrypt_envelope(&encrypted)?)),
            None => Ok(None),
        }
    }

    async fn message_page(&self, query: &crate::MessageListQuery<'_>, limit: u32, before: Option<u64>, cursor: Option<&crate::ListCursor<u64>>) -> Result<Vec<UkmEnvelope>, StorageError> {
        Ok(self.message_page_with_diagnostics(query, limit, before, cursor).await?.items)
    }

    async fn message_page_with_diagnostics(&self, query: &crate::MessageListQuery<'_>, limit: u32, before: Option<u64>, cursor: Option<&crate::ListCursor<u64>>) -> Result<crate::StorageList<UkmEnvelope>, StorageError> {
        self.refill(limit, cursor.cloned(),
            |batch, at| async move { self.inner.message_page(query, batch, before, at.as_ref()).await },
            |row: &UkmEnvelope| crate::ListCursor { timestamp: row.timestamp, id: row.id.to_hex() },
            |row| self.decrypt_envelope(row),
        ).await
    }

    async fn file_page(&self, limit: u32, cursor: Option<&crate::ListCursor<String>>) -> Result<Vec<crate::FileListRow>, StorageError> {
        let rows = self.file_page_with_diagnostics(limit, cursor).await?;
        Ok(rows.items.into_iter().zip(rows.readable_cursors).map(|(metadata, cursor)| crate::FileListRow { metadata, cursor }).collect())
    }

    async fn file_page_with_diagnostics(&self, limit: u32, cursor: Option<&crate::ListCursor<String>>) -> Result<crate::StorageList<FileMetadata>, StorageError> {
        self.refill(limit, cursor.cloned(),
            |batch, at| async move { self.inner.file_page(batch, at.as_ref()).await },
            |row: &crate::FileListRow| row.cursor.clone(),
            |row| self.decrypt_file_metadata(&row.metadata),
        ).await
    }

    async fn get_messages_for_recipient(
        &self,
        recipient: &Recipient,
        limit: u32,
        before_timestamp: Option<u64>,
    ) -> Result<Vec<UkmEnvelope>, StorageError> {
        Ok(self.get_messages_for_recipient_with_diagnostics(recipient, limit, before_timestamp).await?.items)
    }

    async fn get_messages_for_recipient_with_diagnostics(&self, recipient: &Recipient, limit: u32, before_timestamp: Option<u64>) -> Result<crate::StorageList<UkmEnvelope>, StorageError> {
        self.message_page_with_diagnostics(&crate::MessageListQuery::Recipient(recipient), limit, before_timestamp, None).await
    }

    async fn get_conversation_messages(
        &self,
        my_node_id: &str,
        peer_or_room_id: &str,
        is_room: bool,
        limit: u32,
        before_timestamp: Option<u64>,
    ) -> Result<Vec<UkmEnvelope>, StorageError> {
        Ok(self.get_conversation_messages_with_diagnostics(my_node_id, peer_or_room_id, is_room, limit, before_timestamp).await?.items)
    }

    async fn get_conversation_messages_with_diagnostics(&self, my_node_id: &str, peer_or_room_id: &str, is_room: bool, limit: u32, before_timestamp: Option<u64>) -> Result<crate::StorageList<UkmEnvelope>, StorageError> {
        self.message_page_with_diagnostics(&crate::MessageListQuery::Conversation { me: my_node_id, peer: peer_or_room_id, is_room }, limit, before_timestamp, None).await
    }

    async fn get_node_messages_of_kind(
        &self,
        my_node_id: &str,
        kind: u16,
        limit: u32,
        before_timestamp: Option<u64>,
    ) -> Result<Vec<UkmEnvelope>, StorageError> {
        Ok(self.get_node_messages_of_kind_with_diagnostics(my_node_id, kind, limit, before_timestamp).await?.items)
    }

    async fn get_node_messages_of_kind_with_diagnostics(&self, my_node_id: &str, kind: u16, limit: u32, before_timestamp: Option<u64>) -> Result<crate::StorageList<UkmEnvelope>, StorageError> {
        self.message_page_with_diagnostics(&crate::MessageListQuery::NodeKind { me: my_node_id, kind }, limit, before_timestamp, None).await
    }

    async fn delete_message(&self, id: &MessageId) -> Result<bool, StorageError> {
        self.inner.delete_message(id).await
    }

    async fn delete_messages_older_than(&self, before_ms: u64) -> Result<u64, StorageError> {
        self.inner.delete_messages_older_than(before_ms).await
    }

    // Metadata columns are stored in the clear (only the ciphertext is sealed),
    // so the energy read passes straight through.
    async fn energy_rows_since(
        &self,
        since_ms: u64,
        limit: u32,
    ) -> Result<Vec<crate::models::EnergyRow>, StorageError> {
        self.inner.energy_rows_since(since_ms, limit).await
    }

    // Room operations — encrypt name and metadata at rest
    async fn create_room(&self, room: &Room) -> Result<(), StorageError> {
        let encrypted = self.encrypt_room(room)?;
        self.inner.create_room(&encrypted).await
    }

    async fn get_room(&self, id: &RoomId) -> Result<Option<Room>, StorageError> {
        match self.inner.get_room(id).await? {
            Some(encrypted) => Ok(Some(self.decrypt_room(&encrypted)?)),
            None => Ok(None),
        }
    }

    async fn list_rooms(&self) -> Result<Vec<Room>, StorageError> {
        Ok(self.list_rooms_with_diagnostics().await?.items)
    }

    async fn list_rooms_with_diagnostics(&self) -> Result<crate::StorageList<Room>, StorageError> {
        let rows = self.inner.list_rooms().await?;
        Ok(self.decrypt_list(rows, |row| self.decrypt_room(row), |row| row.id.to_string()))
    }

    async fn delete_room(&self, id: &RoomId) -> Result<bool, StorageError> {
        self.inner.delete_room(id).await
    }

    async fn add_room_member(&self, room_id: &RoomId, member: &NodeId) -> Result<(), StorageError> {
        self.inner.add_room_member(room_id, member).await
    }

    async fn remove_room_member(
        &self,
        room_id: &RoomId,
        member: &NodeId,
    ) -> Result<(), StorageError> {
        self.inner.remove_room_member(room_id, member).await
    }

    async fn get_room_members(&self, room_id: &RoomId) -> Result<Vec<NodeId>, StorageError> {
        self.inner.get_room_members(room_id).await
    }

    // Peer operations — encrypt display_name, address, metadata at rest
    async fn upsert_peer(&self, peer: &Peer) -> Result<(), StorageError> {
        // The metadata is encrypted into an opaque ciphertext blob before it
        // reaches the inner store, so the `invite_ref` / `whitelist_source`
        // preservation merge cannot be delegated to the inner SQL UPSERT (it
        // would have to decrypt to merge). The read-decrypt-merge-encrypt-write
        // sequence is therefore performed here and serialised per-peer so two
        // concurrent `upsert_peer` calls on the same node cannot read the same
        // "before" state and clobber each other's update (HARD-3 TOCTOU fix).
        let lock = self.peer_lock(&peer.node_id);
        let _guard = lock.lock().await;

        let existing = match self.inner.get_peer(&peer.node_id).await? {
            Some(encrypted) => Some(self.decrypt_peer(&encrypted)?),
            None => None,
        };
        let mut merged_peer = peer.clone();
        merged_peer.metadata = merge_peer_metadata_preserving_invite_ref(
            &peer.metadata,
            existing.as_ref().map(|peer| &peer.metadata),
        );
        let encrypted = self.encrypt_peer(&merged_peer)?;
        self.inner.upsert_peer(&encrypted).await
    }

    async fn get_peer(&self, id: &NodeId) -> Result<Option<Peer>, StorageError> {
        match self.inner.get_peer(id).await? {
            Some(encrypted) => Ok(Some(self.decrypt_peer(&encrypted)?)),
            None => Ok(None),
        }
    }

    async fn list_peers(&self) -> Result<Vec<Peer>, StorageError> {
        Ok(self.list_peers_with_diagnostics().await?.items)
    }

    async fn list_peers_with_diagnostics(&self) -> Result<crate::StorageList<Peer>, StorageError> {
        let rows = self.inner.list_peers().await?;
        Ok(self.decrypt_list(rows, |row| self.decrypt_peer(row), |row| row.node_id.to_string()))
    }

    async fn delete_peer(&self, id: &NodeId) -> Result<bool, StorageError> {
        self.inner.delete_peer(id).await
    }

    // Nonce operations pass through unchanged
    async fn store_paid_nonce(
        &self, nonce: &Nonce, payment_hash: &[u8; 32], sender: &NodeId, message_id: &MessageId,
    ) -> Result<konsensus_core::gate::PaidReplay, StorageError> {
        self.inner.store_paid_nonce(nonce, payment_hash, sender, message_id).await
    }

    async fn store_nonce(&self, nonce: &Nonce, sender: &NodeId) -> Result<bool, StorageError> {
        self.inner.store_nonce(nonce, sender).await
    }

    async fn store_payment_receipt(
        &self,
        payment_hash: &[u8; 32],
        sender: &NodeId,
        message_id: &MessageId,
    ) -> Result<bool, StorageError> {
        self.inner
            .store_payment_receipt(payment_hash, sender, message_id)
            .await
    }

    async fn record_outgoing_web_request(
        &self,
        payment_hash: &[u8; 32],
        request: konsensus_core::web_reply::OutstandingWebRequest,
    ) -> Result<(), StorageError> {
        self.inner.record_outgoing_web_request(payment_hash, request).await
    }

    async fn take_outstanding_web_request(
        &self,
        payment_hash: &[u8; 32],
    ) -> Result<Option<konsensus_core::web_reply::OutstandingWebRequest>, StorageError> {
        self.inner.take_outstanding_web_request(payment_hash).await
    }

    async fn sweep_outstanding_web_requests(&self, now_ms: u64, max: u32) -> Result<u64, StorageError> {
        self.inner.sweep_outstanding_web_requests(now_ms, max).await
    }

    async fn call_invite_outcome(&self, envelope: &UkmEnvelope) -> Result<Option<crate::CallInviteOutcome>, StorageError> {
        self.inner.call_invite_outcome(envelope).await
    }

    async fn call_invite_set_outcome(&self, id: &MessageId, peer: &konsensus_core::NodeId, outcome: crate::CallInviteOutcome) -> Result<(), StorageError> {
        self.inner.call_invite_set_outcome(id, peer, outcome).await
    }

    async fn call_offer_bind(&self, peer: &konsensus_core::NodeId, call_id: &str, offer: &MessageId) -> Result<(), StorageError> {
        self.inner.call_offer_bind(peer, call_id, offer).await
    }

    async fn call_offer(&self, peer: &konsensus_core::NodeId, call_id: &str) -> Result<Option<MessageId>, StorageError> {
        self.inner.call_offer(peer, call_id).await
    }

    async fn call_invite_expire(&self, id: &MessageId, peer: &konsensus_core::NodeId, call_id: &str, deadline_ms: u64) -> Result<crate::CallInviteExpiry, StorageError> {
        self.inner.call_invite_expire(id, peer, call_id, deadline_ms).await
    }

    async fn call_invite_deliver(&self, id: &MessageId, peer: &konsensus_core::NodeId, call_id: &str, entry: &konsensus_core::payloads::call::CallEntry) -> Result<bool, StorageError> {
        // Routing metadata only, like call_put and the receipt outcome.
        self.inner.call_invite_deliver(id, peer, call_id, entry).await
    }

    async fn call_invite_recover(&self, max: u32) -> Result<Vec<(MessageId, NodeId)>, StorageError> {
        self.inner.call_invite_recover(max).await
    }

    async fn call_media_publish(&self, peer: &konsensus_core::NodeId, call_id: &str) -> Result<u64, StorageError> {
        self.inner.call_media_publish(peer, call_id).await
    }

    async fn call_media_generation(&self, peer: &konsensus_core::NodeId, call_id: &str) -> Result<Option<u64>, StorageError> {
        self.inner.call_media_generation(peer, call_id).await
    }

    async fn call_media_has_pending(&self, peer: &konsensus_core::NodeId, call_id: &str) -> Result<bool, StorageError> {
        self.inner.call_media_has_pending(peer, call_id).await
    }

    async fn call_media_record_detach(&self, intent: &crate::call_media::PendingMediaDetach, completed: bool) -> Result<(), StorageError> {
        self.inner.call_media_record_detach(intent, completed).await
    }

    async fn call_media_pending(&self, after: u64, max: u32) -> Result<Vec<crate::call_media::PendingMediaDetach>, StorageError> {
        self.inner.call_media_pending(after, max).await
    }

    async fn call_get(&self, peer: &konsensus_core::NodeId, call_id: &str) -> Result<Option<konsensus_core::payloads::call::CallEntry>, StorageError> {
        self.inner.call_get(peer, call_id).await
    }

    async fn call_open_by_peer(&self, peer: &konsensus_core::NodeId, now_ms: u64) -> Result<Vec<(String, konsensus_core::payloads::call::CallEntry)>, StorageError> {
        self.inner.call_open_by_peer(peer, now_ms).await
    }

    async fn call_put(&self, peer: &konsensus_core::NodeId, call_id: &str, entry: &konsensus_core::payloads::call::CallEntry) -> Result<(), StorageError> {
        self.inner.call_put(peer, call_id, entry).await
    }

    async fn call_commit_admitted(&self, peer: &konsensus_core::NodeId, call_id: &str, entry: &konsensus_core::payloads::call::CallEntry, id: &MessageId) -> Result<(), StorageError> {
        self.inner.call_commit_admitted(peer, call_id, entry, id).await
    }

    async fn call_delete(&self, peer: &konsensus_core::NodeId, call_id: &str) -> Result<(), StorageError> {
        self.inner.call_delete(peer, call_id).await
    }

    async fn call_counts(&self, peer: &konsensus_core::NodeId, now_ms: u64) -> Result<konsensus_core::payloads::call::CallCounts, StorageError> {
        self.inner.call_counts(peer, now_ms).await
    }

    async fn call_evict_burned(&self, peer: Option<&konsensus_core::NodeId>, replay_until_at_most: u64, now_ms: u64, max: u64) -> Result<u64, StorageError> {
        self.inner.call_evict_burned(peer, replay_until_at_most, now_ms, max).await
    }

    async fn call_pending(&self) -> Result<Vec<(konsensus_core::NodeId, String, konsensus_core::payloads::call::CallEntry)>, StorageError> {
        self.inner.call_pending().await
    }

    async fn call_live(&self) -> Result<Vec<(konsensus_core::NodeId, String, konsensus_core::payloads::call::CallEntry)>, StorageError> {
        self.inner.call_live().await
    }

    async fn call_block_invoice_count(&self, peer: &NodeId, call_id: &str, seq: u32) -> Result<u32, StorageError> {
        self.inner.call_block_invoice_count(peer, call_id, seq).await
    }

    async fn record_call_block_invoice(&self, peer: &NodeId, call_id: &str, seq: u32, payment_hash: &[u8; 32], retain_until_ms: u64) -> Result<(), StorageError> {
        // Routing/payment metadata only, like call_state; no payload or preimage.
        self.inner.record_call_block_invoice(peer, call_id, seq, payment_hash, retain_until_ms).await
    }

    async fn has_call_block_invoice(&self, peer: &NodeId, call_id: &str, seq: u32, payment_hash: &[u8; 32]) -> Result<bool, StorageError> {
        self.inner.has_call_block_invoice(peer, call_id, seq, payment_hash).await
    }

    async fn call_awaiting(&self) -> Result<Vec<(konsensus_core::NodeId, String, konsensus_core::payloads::call::CallEntry)>, StorageError> {
        self.inner.call_awaiting().await
    }

    async fn call_with_free_reply_receipts(&self, after: Option<(&[u8], &[u8])>, max: u32) -> Result<crate::FreeReplyReceiptPage, StorageError> {
        self.inner.call_with_free_reply_receipts(after, max).await
    }
    async fn call_sweep(&self, now_ms: u64, max: u32) -> Result<u64, StorageError> {
        self.inner.call_sweep(now_ms, max).await
    }

    async fn reject_accepted_envelope(&self, envelope: &konsensus_core::UkmEnvelope) -> Result<(), StorageError> {
        self.inner.reject_accepted_envelope(envelope).await
    }

    async fn is_application_rejected(&self, envelope: &konsensus_core::UkmEnvelope) -> Result<bool, StorageError> {
        // Receipt matching uses immutable metadata, never the at-rest ciphertext.
        self.inner.is_application_rejected(envelope).await
    }

    async fn call_admission_hold(&self, envelope: &konsensus_core::UkmEnvelope, now_ms: u64) -> Result<bool, StorageError> {
        self.inner.call_admission_hold(envelope, now_ms).await
    }

    async fn call_admission_rehold(&self, envelope: &konsensus_core::UkmEnvelope) -> Result<(), StorageError> {
        self.inner.call_admission_rehold(envelope).await
    }

    async fn call_admission_release(&self, id: &MessageId) -> Result<(), StorageError> {
        self.inner.call_admission_release(id).await
    }

    async fn call_admission_held(&self, id: &MessageId) -> Result<bool, StorageError> {
        self.inner.call_admission_held(id).await
    }

    async fn call_admission_withdraw(&self, held_before_ms: u64) -> Result<u64, StorageError> {
        self.inner.call_admission_withdraw(held_before_ms).await
    }

    async fn has_nonce(&self, nonce: &Nonce) -> Result<bool, StorageError> {
        self.inner.has_nonce(nonce).await
    }

    async fn cleanup_expired_nonces(&self, max_age_secs: u64) -> Result<u64, StorageError> {
        self.inner.cleanup_expired_nonces(max_age_secs).await
    }

    // Session operations pass through — session blobs are encrypted
    // with AES-256-GCM by the SessionManager (domain-separated key)
    // before reaching storage. No double-encryption needed.
    async fn store_session(
        &self,
        peer_id: &NodeId,
        state_blob: &[u8],
    ) -> Result<(), StorageError> {
        self.inner.store_session(peer_id, state_blob).await
    }

    async fn load_session(
        &self,
        peer_id: &NodeId,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.load_session(peer_id).await
    }

    async fn delete_session(&self, peer_id: &NodeId) -> Result<bool, StorageError> {
        self.inner.delete_session(peer_id).await
    }

    async fn list_sessions(&self) -> Result<Vec<NodeId>, StorageError> {
        self.inner.list_sessions().await
    }

    // ── Pending Deliveries (passthrough — no encryption needed) ─────

    async fn queue_pending_delivery(
        &self,
        message_id: &MessageId,
        recipient: &NodeId,
    ) -> Result<(), StorageError> {
        self.inner.queue_pending_delivery(message_id, recipient).await
    }

    async fn get_pending_for_peer(
        &self,
        recipient: &NodeId,
    ) -> Result<Vec<(MessageId, u32)>, StorageError> {
        self.inner.get_pending_for_peer(recipient).await
    }

    async fn remove_pending_delivery(
        &self,
        message_id: &MessageId,
        recipient: &NodeId,
    ) -> Result<(), StorageError> {
        self.inner.remove_pending_delivery(message_id, recipient).await
    }

    async fn increment_pending_attempts(
        &self,
        message_id: &MessageId,
        recipient: &NodeId,
    ) -> Result<(), StorageError> {
        self.inner.increment_pending_attempts(message_id, recipient).await
    }

    async fn get_pending_peers(&self) -> Result<Vec<NodeId>, StorageError> {
        self.inner.get_pending_peers().await
    }

    async fn count_pending_deliveries(&self) -> Result<u64, StorageError> {
        self.inner.count_pending_deliveries().await
    }

    async fn clear_pending_for_peer(&self, recipient: &NodeId) -> Result<u64, StorageError> {
        self.inner.clear_pending_for_peer(recipient).await
    }

    async fn cleanup_stale_pending(&self, max_attempts: u32) -> Result<u64, StorageError> {
        self.inner.cleanup_stale_pending(max_attempts).await
    }

    // ── Files — encrypt filename and mime_type at rest ─────

    async fn store_file(&self, file: &FileRecord) -> Result<(), StorageError> {
        let encrypted = self.encrypt_file_record(file)?;
        self.inner.store_file(&encrypted).await
    }

    async fn get_file(&self, id: &str) -> Result<Option<FileRecord>, StorageError> {
        match self.inner.get_file(id).await? {
            Some(encrypted) => Ok(Some(self.decrypt_file_record(&encrypted)?)),
            None => Ok(None),
        }
    }

    async fn get_file_metadata(&self, id: &str) -> Result<Option<FileMetadata>, StorageError> {
        match self.inner.get_file_metadata(id).await? {
            Some(encrypted) => Ok(Some(self.decrypt_file_metadata(&encrypted)?)),
            None => Ok(None),
        }
    }

    async fn list_files(&self, limit: u32) -> Result<Vec<FileMetadata>, StorageError> {
        Ok(self.list_files_with_diagnostics(limit).await?.items)
    }

    async fn list_files_with_diagnostics(&self, limit: u32) -> Result<crate::StorageList<FileMetadata>, StorageError> {
        self.file_page_with_diagnostics(limit, None).await
    }

    async fn delete_file(&self, id: &str) -> Result<bool, StorageError> {
        self.inner.delete_file(id).await
    }

    // ── Plaintext Cache (pass-through — caller pre-encrypts) ────────────

    async fn store_message_plaintext(
        &self,
        id: &MessageId,
        encrypted_plaintext: &[u8],
    ) -> Result<(), StorageError> {
        self.inner
            .store_message_plaintext(id, encrypted_plaintext)
            .await
    }

    async fn get_message_plaintext(
        &self,
        id: &MessageId,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get_message_plaintext(id).await
    }

    // ── Invites (pass-through — invite rows contain signed protocol data) ─

    async fn invite_schema_capabilities(
        &self,
    ) -> Result<InviteSchemaCapabilities, StorageError> {
        self.inner.invite_schema_capabilities().await
    }

    async fn add_invite_issued(&self, record: &InviteIssuedRecord) -> Result<(), StorageError> {
        self.inner.add_invite_issued(record).await
    }

    async fn add_invite_and_whitelist(
        &self,
        invite: &InviteIssuedRecord,
        peer_pubkey: [u8; 32],
    ) -> Result<(), StorageError> {
        // The inner backend builds the peer `metadata_json` itself, writing
        // `invite_ref` / `whitelist_source` as *plaintext* JSON. Routing it
        // straight through would leave that invite tag readable at rest until a
        // later `upsert_peer` re-encrypted it — a Principle 4 violation and the
        // encrypted-storage split-write bug class. Instead we encrypt the peer
        // metadata here and hand the inner backend an opaque ciphertext blob via
        // `add_invite_and_whitelist_with_peer_metadata`, which still writes the
        // invite row and the peer row in one transaction (atomicity preserved).
        //
        // The per-peer lock serialises the read-decrypt-merge-encrypt against
        // `upsert_peer` so the two cannot race and clobber each other (HARD-3).
        let node_id = NodeId::from_bytes(peer_pubkey);
        let lock = self.peer_lock(&node_id);
        let _guard = lock.lock().await;

        let metadata_json = self
            .encrypted_invite_peer_metadata(&node_id, &invite.id)
            .await?;
        self.inner
            .add_invite_and_whitelist_with_peer_metadata(invite, peer_pubkey, &metadata_json)
            .await
    }

    async fn find_invite_issued(
        &self,
        id: &uuid::Uuid,
    ) -> Result<Option<InviteIssuedRecord>, StorageError> {
        self.inner.find_invite_issued(id).await
    }

    async fn list_invites_issued(&self) -> Result<Vec<InviteIssuedRecord>, StorageError> {
        self.inner.list_invites_issued().await
    }

    async fn find_pending_invite_for_invitee(
        &self,
        invitee_pubkey: &[u8; 32],
    ) -> Result<Option<InviteIssuedRecord>, StorageError> {
        self.inner.find_pending_invite_for_invitee(invitee_pubkey).await
    }

    async fn mark_invite_accepted(
        &self,
        id: &uuid::Uuid,
        now_unix: u64,
    ) -> Result<bool, StorageError> {
        self.inner.mark_invite_accepted(id, now_unix).await
    }

    async fn mark_invite_opening(
        &self,
        id: &uuid::Uuid,
        now_unix: u64,
    ) -> Result<bool, StorageError> {
        self.inner.mark_invite_opening(id, now_unix).await
    }

    async fn mark_invite_pending(&self, id: &uuid::Uuid) -> Result<bool, StorageError> {
        self.inner.mark_invite_pending(id).await
    }

    async fn mark_invite_expired(
        &self,
        id: &uuid::Uuid,
        now_unix: u64,
    ) -> Result<bool, StorageError> {
        self.inner.mark_invite_expired(id, now_unix).await
    }

    async fn revoke_invite(&self, id: &uuid::Uuid, now_unix: u64) -> Result<bool, StorageError> {
        self.inner.revoke_invite(id, now_unix).await
    }

    async fn add_whitelisted_peer_with_invite_ref(
        &self,
        pubkey: [u8; 32],
        invite_id: uuid::Uuid,
    ) -> Result<(), StorageError> {
        // Share the same per-peer lock as `upsert_peer` so the invite_ref write
        // cannot interleave with `upsert_peer`'s read-decrypt-merge-encrypt-write
        // and be silently overwritten by a stale-read upsert (HARD-3 TOCTOU fix).
        let node_id = NodeId::from_bytes(pubkey);
        let lock = self.peer_lock(&node_id);
        let _guard = lock.lock().await;

        // Encrypt the invite tag here rather than delegating to the inner backend
        // (which would write `invite_ref` / `whitelist_source` as plaintext JSON
        // at rest — Principle 4 violation). The inner backend stores the opaque
        // ciphertext blob verbatim via `add_whitelisted_peer_with_metadata`.
        let metadata_json = self
            .encrypted_invite_peer_metadata(&node_id, &invite_id)
            .await?;
        self.inner
            .add_whitelisted_peer_with_metadata(pubkey, &metadata_json)
            .await
    }

    async fn add_accepted_invite(
        &self,
        record: &AcceptedInviteRecord,
    ) -> Result<(), StorageError> {
        self.inner.add_accepted_invite(record).await
    }

    async fn find_accepted_invite(
        &self,
        nonce: &[u8; 16],
    ) -> Result<Option<AcceptedInviteRecord>, StorageError> {
        self.inner.find_accepted_invite(nonce).await
    }

    async fn list_active_accepted_invites(
        &self,
        now_unix: u64,
    ) -> Result<Vec<AcceptedInviteRecord>, StorageError> {
        self.inner.list_active_accepted_invites(now_unix).await
    }

    async fn list_accepted_invites_for_backup(&self) -> Result<Vec<AcceptedInviteRecord>, StorageError> {
        self.inner.list_accepted_invites_for_backup().await
    }

    async fn upsert_onboarding_state(
        &self,
        state: &OnboardingStateRecord,
    ) -> Result<(), StorageError> {
        self.inner.upsert_onboarding_state(state).await
    }

    async fn get_onboarding_state(&self) -> Result<Option<OnboardingStateRecord>, StorageError> {
        self.inner.get_onboarding_state().await
    }

    // ── Calendar and fiat (pass-through — queried in SQL, stored plaintext) ─

    async fn store_calendar_event(&self, record: &CalendarEventRecord) -> Result<(), StorageError> {
        self.inner.store_calendar_event(record).await
    }

    async fn get_calendar_event(&self, id: &str) -> Result<Option<CalendarEventRecord>, StorageError> {
        self.inner.get_calendar_event(id).await
    }

    async fn list_calendar_events_in_range(
        &self,
        from_ms: u64,
        to_ms: u64,
        limit: u32,
    ) -> Result<Vec<CalendarEventRecord>, StorageError> {
        self.inner.list_calendar_events_in_range(from_ms, to_ms, limit).await
    }

    async fn list_recurring_master_events(&self) -> Result<Vec<CalendarEventRecord>, StorageError> {
        self.inner.list_recurring_master_events().await
    }

    async fn list_recurring_master_events_before(
        &self,
        to_ms: u64,
        limit: u32,
    ) -> Result<Vec<CalendarEventRecord>, StorageError> {
        self.inner
            .list_recurring_master_events_before(to_ms, limit)
            .await
    }

    async fn list_calendar_exceptions_in_range(
        &self,
        from_ms: u64,
        to_ms: u64,
    ) -> Result<Vec<CalendarEventRecord>, StorageError> {
        self.inner
            .list_calendar_exceptions_in_range(from_ms, to_ms)
            .await
    }

    async fn delete_calendar_event(&self, id: &str) -> Result<bool, StorageError> {
        self.inner.delete_calendar_event(id).await
    }

    async fn store_rsvp(&self, record: &RsvpRecord) -> Result<(), StorageError> {
        self.inner.store_rsvp(record).await
    }

    async fn store_fiat_rate_snapshot(
        &self,
        snapshot: &crate::fiat_snapshots::FiatRateSnapshot,
    ) -> Result<(), StorageError> {
        self.inner.store_fiat_rate_snapshot(snapshot).await
    }

    async fn list_fiat_rate_snapshots(
        &self,
        from_date: &str,
        to_date: &str,
    ) -> Result<Vec<crate::fiat_snapshots::FiatRateSnapshot>, StorageError> {
        self.inner
            .list_fiat_rate_snapshots(from_date, to_date)
            .await
    }

    async fn commit_calendar_admission(
        &self,
        envelope: &konsensus_core::UkmEnvelope,
        admission: &crate::CalendarAdmission,
    ) -> Result<(), StorageError> {
        // Calendar rows stay plaintext (as `store_calendar_event`); the envelope
        // is matched by id and sender only.
        self.inner.commit_calendar_admission(envelope, admission).await
    }

    // ── Operator hosting (pass-through — contract state contains no message plaintext) ─

    async fn upsert_operator_hosting_contract(
        &self,
        contract: &OperatorHostingContract,
    ) -> Result<(), StorageError> {
        self.inner.upsert_operator_hosting_contract(contract).await
    }

    async fn list_operator_hosting_contracts(
        &self,
    ) -> Result<Vec<OperatorHostingContract>, StorageError> {
        self.inner.list_operator_hosting_contracts().await
    }

    async fn update_operator_hosting_contract_state(
        &self,
        contract_id: &uuid::Uuid,
        state: HostingContractState,
        updated_at: u64,
    ) -> Result<(), StorageError> {
        self.inner
            .update_operator_hosting_contract_state(contract_id, state, updated_at)
            .await
    }

    async fn mark_operator_hosting_contract_paid(
        &self,
        contract_id: &uuid::Uuid,
        last_paid_at: u64,
        updated_at: u64,
    ) -> Result<(), StorageError> {
        self.inner
            .mark_operator_hosting_contract_paid(contract_id, last_paid_at, updated_at)
            .await
    }

    async fn record_operator_hosting_payment(
        &self,
        payment: &OperatorHostingPayment,
    ) -> Result<bool, StorageError> {
        self.inner.record_operator_hosting_payment(payment).await
    }

    async fn list_operator_hosting_payments(
        &self,
        contract_id: &uuid::Uuid,
    ) -> Result<Vec<OperatorHostingPayment>, StorageError> {
        self.inner.list_operator_hosting_payments(contract_id).await
    }
}

// ── NonceStore implementation for PaymentGate ────────────────────────────

#[async_trait]
impl<S: Storage + konsensus_core::gate::NonceStore> konsensus_core::gate::NonceStore
    for EncryptedStorage<S>
{
    async fn check_and_store_paid(
        &self, nonce: &konsensus_core::Nonce, payment_hash: &[u8; 32],
        sender: &konsensus_core::NodeId, message_id: &konsensus_core::MessageId,
    ) -> Result<konsensus_core::gate::PaidReplay, Box<dyn std::error::Error + Send + Sync>> {
        self.inner.check_and_store_paid(nonce, payment_hash, sender, message_id).await
    }

    async fn check_and_store(
        &self,
        nonce: &Nonce,
        sender: &NodeId,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        self.inner.check_and_store(nonce, sender).await
    }

    async fn check_and_store_payment_hash(
        &self,
        payment_hash: &[u8; 32],
        sender: &NodeId,
        message_id: &MessageId,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        self.inner
            .check_and_store_payment_hash(payment_hash, sender, message_id)
            .await
    }
}

#[cfg(test)]
#[path = "tests/encrypted.rs"]
mod tests;
