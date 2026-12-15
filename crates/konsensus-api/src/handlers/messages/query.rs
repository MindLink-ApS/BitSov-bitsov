//! Message query and management endpoints — list, get, get plaintext, and delete.

use konsensus_storage::{ListCursor, MessageListQuery, Storage};
use crate::handlers::list_diagnostics::message_cursor;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use konsensus_core::payloads::room::{RoomBinding, RoomChat};
use konsensus_core::types::{MessageId, NodeId, Recipient};

use crate::audit::events;
use crate::auth::scoped::{ScopedAuth, Admin, MessagesRead};
use crate::error::ApiError;
use crate::freshness::DataFreshness;
use crate::state::AppState;
use crate::handlers::list_diagnostics::ListDiagnostics;

/// Maximum allowed limit for list queries.
pub(super) const MAX_LIST_LIMIT: u32 = 1000;

/// Query parameters for listing messages.
#[derive(Deserialize)]
pub struct ListMessagesQuery {
    /// Maximum number of messages to return (capped at 1000).
    #[serde(default = "default_limit")]
    pub limit: u32,
    /// Return messages before this timestamp (ms since epoch).
    pub before: Option<u64>,
    pub before_id: Option<String>,
    /// Raw scan continuation for room threads, independent of logical `before`.
    pub scan_before: Option<u64>,
    pub scan_before_id: Option<String>,
    /// Filter to a specific conversation (peer node ID or room UUID).
    ///
    /// When set, returns both sent and received messages for the conversation.
    /// Without this, only incoming messages (recipient = this node) are returned.
    pub peer: Option<String>,
    /// Only chats bound to this room id (64 lowercase hex): the room thread,
    /// received and sent, among the most recent [`MAX_SEARCH_SCAN`] chats
    /// with any node. Our per-member copies of one room message are one entry,
    /// at its newest copy's timestamp; `before` and `limit` count entries.
    /// Not combined with `peer`.
    pub room: Option<String>,
}

fn default_limit() -> u32 {
    50
}

/// Clamp a user-supplied limit to the allowed maximum.
pub(super) fn clamp_limit(limit: u32) -> u32 {
    limit.min(MAX_LIST_LIMIT)
}

/// Message in API response format.
#[derive(Serialize)]
pub struct MessageResponse {
    /// Message ID (hex-encoded blake3 hash).
    pub id: String,
    /// Message kind (u16 from the kind taxonomy, e.g. 100 = chat).
    pub kind: u16,
    /// Sender node ID (hex).
    pub sender: String,
    /// Recipient node ID (hex) or room ID (UUID string).
    pub recipient: String,
    /// Timestamp in milliseconds since Unix epoch.
    pub timestamp: u64,
    /// E2E-encrypted ciphertext (hex-encoded).
    pub ciphertext: String,
    /// Payment amount in millisatoshis attached to this message. Omitted
    /// without `wallet_read` (see [`MessageResponse::redact_for`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment_amount_msat: Option<u64>,
    /// Payment hash (hex, 32 bytes). Omitted without `wallet_read`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment_hash: Option<String>,
    /// Decrypted plaintext content, if available from the plaintext cache.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plaintext: Option<String>,
    /// Message references for threading (hex-encoded MessageId list).
    /// Present on KIND_REPLY (kind=2) messages; omitted when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
    /// The room this chat belongs to (its binding, both ends in the roster).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub room: Option<RoomBinding>,
    /// The room message id (`msg`), the same on every member's copy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub room_msg: Option<String>,
    /// In a room thread (`?room=`), our own room message is one entry whose
    /// `recipient` is the room id, `payment_amount_msat` the sum, and `id`,
    /// `ciphertext` and `payment_hash` those of its newest copy; this lists
    /// every member's copy, sorted by recipient.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub copies: Vec<RoomCopy>,
}

/// One member's copy of our own room message.
#[derive(Serialize)]
pub struct RoomCopy {
    pub recipient: String,
    pub id: String,
    /// Omitted without `wallet_read`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment_amount_msat: Option<u64>,
}

impl MessageResponse {
    /// Omit the money fields (`payment_amount_msat`, `payment_hash` and each
    /// copy's `payment_amount_msat`) unless `scopes` holds `wallet_read`. The
    /// one place this response's omission is written; every message route
    /// calls it just before serialising. An owner's output is unchanged.
    pub fn redact_for(&mut self, scopes: &[crate::auth::Scope]) {
        if !scopes.contains(&crate::auth::Scope::WalletRead) {
            self.payment_amount_msat = None;
            self.payment_hash = None;
            for copy in &mut self.copies {
                copy.payment_amount_msat = None;
            }
        }
    }

    /// This chat's room: its binding, if sender and recipient node are both in
    /// the roster (a refused one is withdrawn on receive; this holds on read).
    fn room_of(&self, plaintext: &str) -> Option<RoomChat> {
        if self.kind != konsensus_core::kind::KIND_CHAT {
            return None;
        }
        let chat = RoomChat::parse(plaintext).ok()??;
        let (from, to) = (NodeId::from_hex(&self.sender).ok()?, NodeId::from_hex(&self.recipient).ok()?);
        chat.room.check(&from, &to).ok()?;
        Some(chat)
    }

    pub(super) fn from_envelope(env: &konsensus_core::UkmEnvelope) -> Self {
        let recipient_str = match &env.recipient {
            Recipient::Node(id) => id.to_hex(),
            Recipient::Room(id) => id.to_string(),
            Recipient::Broadcast => "broadcast".to_string(),
        };
        Self {
            id: env.id.to_hex(),
            kind: env.kind,
            sender: env.sender.to_hex(),
            recipient: recipient_str,
            timestamp: env.timestamp,
            ciphertext: hex::encode(&env.ciphertext),
            payment_amount_msat: Some(env.payment_proof.amount_msat),
            payment_hash: Some(hex::encode(env.payment_proof.payment_hash)),
            plaintext: None,
            references: env.references.iter().map(|r| r.to_hex()).collect(),
            room: None,
            room_msg: None,
            copies: Vec::new(),
        }
    }

    /// Attach cached plaintext by decrypting the at-rest encrypted blob.
    pub(super) fn with_cached_plaintext(mut self, encrypted: Option<Vec<u8>>, cipher: Option<&konsensus_crypto::PlaintextCacheCipher>) -> Self {
        if let (Some(enc), Some(c)) = (encrypted, cipher) {
            match c.decrypt(&self.id, &enc) {
                Ok(bytes) => {
                    if let Ok(text) = String::from_utf8(bytes) {
                        if let Some(chat) = self.room_of(&text) {
                            self.room = Some(chat.room);
                            self.room_msg = Some(chat.msg);
                        }
                        self.plaintext = Some(text);
                    }
                }
                Err(e) => {
                    tracing::debug!(msg_id = %self.id, error = %e, "failed to decrypt cached plaintext");
                }
            }
        }
        self
    }
}

/// Inspection by an owner token or an internal reader is not device receipt.
/// Whether the paired device may be handed `envelope`: false for a waiting
/// invite whose delivery could not start ringing (e.g. its wait expired).
async fn device_fetched(auth: &ScopedAuth<MessagesRead>, state: &AppState, envelope: &konsensus_core::UkmEnvelope) -> Result<bool, ApiError> {
    if auth.pairing.is_some() && auth.node_id == state.identity.node_id().to_hex() {
        return state.call_devices.fetched(state.storage.as_ref(), envelope, crate::calls::now_ms).await
            .map_err(|e| ApiError::Storage(e.to_string()));
    }
    Ok(true)
}

/// `GET /api/v1/messages/:id` — get a specific message.
pub(super) async fn get_message(
    auth: ScopedAuth<MessagesRead>,
    State(state): State<Arc<AppState>>,
    Path(id_hex): Path<String>,
) -> Result<Json<MessageResponse>, ApiError> {
    let id = MessageId::from_hex(&id_hex)
        .map_err(|e| ApiError::BadRequest(format!("invalid message ID: {e}")))?;

    let envelope = state
        .storage
        .get_message(&id)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("message {id_hex} not found")))?;

    let cached = state
        .storage
        .get_message_plaintext(&id)
        .await
        .unwrap_or(None);

    let cipher = state.plaintext_cipher.as_deref();
    if envelope.is_admission_proof() {
        return Err(ApiError::NotFound(format!("message {id_hex} not found")));
    }
    if !device_fetched(&auth, &state, &envelope).await? {
        return Err(ApiError::Conflict("call invite is no longer deliverable".into()));
    }
    let mut response = MessageResponse::from_envelope(&envelope).with_cached_plaintext(cached, cipher);
    response.redact_for(&auth.scopes);
    Ok(Json(response))
}

/// `GET /api/v1/messages/:id/plaintext` — get decrypted plaintext for a message.
///
/// Returns the cached decrypted content if available. The plaintext is stored
/// AES-256-GCM encrypted at rest and decrypted on retrieval using the node's
/// derived key. Returns 404 if no cached plaintext exists (e.g., the message
/// could not be decrypted on receive, or predates the plaintext cache).
pub(super) async fn get_message_plaintext(
    auth: ScopedAuth<MessagesRead>,
    State(state): State<Arc<AppState>>,
    Path(id_hex): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let id = MessageId::from_hex(&id_hex)
        .map_err(|e| ApiError::BadRequest(format!("invalid message ID: {e}")))?;

    let cipher = state
        .plaintext_cipher
        .as_ref()
        .ok_or_else(|| ApiError::Internal("plaintext cipher not configured".into()))?;

    let encrypted = state
        .storage
        .get_message_plaintext(&id)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("no cached plaintext for message {id_hex}")))?;

    let decrypted = cipher
        .decrypt(&id.to_hex(), &encrypted)
        .map_err(|e| ApiError::Internal(format!("plaintext decryption failed: {e}")))?;

    // Try to parse as UTF-8 text; fall back to base64 for binary content
    let content = match String::from_utf8(decrypted.clone()) {
        Ok(text) => serde_json::json!({
            "message_id": id_hex,
            "plaintext": text,
            "encoding": "utf8",
        }),
        Err(_) => {
            use base64::Engine;
            serde_json::json!({
                "message_id": id_hex,
                "plaintext": base64::engine::general_purpose::STANDARD.encode(&decrypted),
                "encoding": "base64",
            })
        }
    };

    // Cached plaintext is only served with its message: a withdrawn invite
    // (e.g. expired not reachable) must not leak out through this path.
    let envelope = state.storage.get_message(&id).await.map_err(|e| ApiError::Storage(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("message {id_hex} not found")))?;
    if envelope.is_admission_proof() {
        return Err(ApiError::NotFound(format!("message {id_hex} not found")));
    }
    if !device_fetched(&auth, &state, &envelope).await? {
        return Err(ApiError::Conflict("call invite is no longer deliverable".into()));
    }
    Ok(Json(content))
}

/// Fill a chat page of `limit` visible rows, skipping first-contact admission
/// proofs that remain in storage for settlement. Proofs must not consume the
/// visible-page budget: keep reading until `limit` visible rows, storage is
/// exhausted, or a hard scan cap is reached (then a continuation cursor).
///
/// Storage sets a continuation whenever it hits an unreadable row. That is a
/// resume point for *this* scan, not a reason to return a short or empty page
/// while budget remains: keep reading from that cursor until the visible page
/// is full, data ends, or the cap is reached. Never return an empty page while
/// a continuation exists and budget remains.
async fn visible_message_page(
    storage: &dyn Storage,
    query: &MessageListQuery<'_>,
    limit: u32,
    mut before: Option<u64>,
    mut cursor: Option<ListCursor<u64>>,
) -> Result<(ListDiagnostics, Vec<konsensus_core::UkmEnvelope>), ApiError> {
    let budget = konsensus_storage::MAX_LIST_SCAN;
    let mut scanned = 0u32;
    let mut visible = Vec::new();
    let mut diagnostics = ListDiagnostics::default();
    let mut last_scanned: Option<ListCursor<u64>> = None;
    let mut more = false;

    while visible.len() < limit as usize && scanned < budget {
        let remaining_visible = limit.saturating_sub(visible.len() as u32);
        let remaining_scan = budget.saturating_sub(scanned);
        // Fetch remaining visible slots, not a `limit * 10` window of proofs.
        // Proofs decrypt as readable rows, so they fill this batch and are
        // skipped below; the loop continues until the visible page is full.
        let batch = remaining_visible.min(remaining_scan);
        if batch == 0 {
            break;
        }
        let page = storage
            .message_page_with_diagnostics(query, batch, if cursor.is_some() { None } else { before }, cursor.as_ref())
            .await
            .map_err(|e| ApiError::Storage(e.to_string()))?;
        diagnostics.unreadable_count = diagnostics.unreadable_count.saturating_add(page.unreadable_count);
        diagnostics.storage_key_mismatch |= page.storage_key_mismatch();
        let unread = u32::try_from(page.unreadable_count).unwrap_or(u32::MAX);
        scanned = scanned.saturating_add(unread);
        if let Some(cont) = page.continuation.clone() {
            diagnostics.continuation = Some(cont.clone());
            if let Ok(timestamp) = cont.timestamp.parse::<u64>() {
                last_scanned = Some(ListCursor { timestamp, id: cont.id.clone() });
            }
        }
        let fetched = page.items.len() as u32;
        for env in page.items {
            last_scanned = Some(ListCursor { timestamp: env.timestamp, id: env.id.to_hex() });
            scanned = scanned.saturating_add(1);
            if env.is_admission_proof() {
                continue;
            }
            visible.push(env);
            if visible.len() == limit as usize {
                break;
            }
        }
        if visible.len() == limit as usize {
            more = true;
            break;
        }
        if let Some(cont) = page.continuation {
            if scanned >= budget {
                more = true;
                break;
            }
            let Ok(timestamp) = cont.timestamp.parse::<u64>() else {
                more = true;
                break;
            };
            let next = ListCursor { timestamp, id: cont.id };
            if cursor.as_ref() == Some(&next) {
                more = true;
                break;
            }
            cursor = Some(next);
            before = None;
            continue;
        }
        if fetched < batch {
            more = false;
            break;
        }
        let Some(at) = last_scanned.clone() else {
            break;
        };
        cursor = Some(at);
        before = None;
    }

    if let Some(at) = &last_scanned {
        if diagnostics.unreadable_count > 0 || scanned >= budget {
            diagnostics.continuation = Some(ListCursor {
                timestamp: at.timestamp.to_string(),
                id: at.id.clone(),
            });
        }
    }
    if visible.len() == limit as usize {
        if let Some(last) = visible.last() {
            diagnostics.next_before = Some(ListCursor {
                timestamp: last.timestamp.to_string(),
                id: last.id.to_hex(),
            });
        }
    } else if more || scanned >= budget {
        if let Some(at) = last_scanned {
            diagnostics.next_before = Some(ListCursor {
                timestamp: at.timestamp.to_string(),
                id: at.id,
            });
        }
    } else {
        diagnostics.next_before = None;
    }
    Ok((diagnostics, visible))
}

/// `GET /api/v1/messages` — list messages for this node.
///
/// Without `peer` param: returns incoming messages (recipient = this node).
/// With `peer` param: returns both sent and received messages for that
/// conversation, enabling full conversation history including outgoing messages.
/// With `room` param (64 lowercase hex): the room thread, both directions:
/// chats carrying a valid binding to that room id among the newest
/// `MAX_SEARCH_SCAN` chats with any node, our per-member copies of one room
/// message shown once (see [`MessageResponse::copies`]).
///
/// `BitSov-Data-As-Of` is the time the message store was read for this
/// response (the store is local and authoritative, so normally "now").
pub(super) async fn list_messages(
    auth: ScopedAuth<MessagesRead>,
    State(state): State<Arc<AppState>>,
    Query(params): Query<ListMessagesQuery>,
) -> Result<(DataFreshness, ListDiagnostics, Json<Vec<MessageResponse>>), ApiError> {
    let my_node_hex = state.identity.node_id().to_hex();
    let store_read = DataFreshness::now();
    let limit = clamp_limit(params.limit);
    let cursor = message_cursor(params.before, params.before_id.as_deref())?;
    let scan_cursor = message_cursor(params.scan_before, params.scan_before_id.as_deref())?;
    let before = if cursor.is_some() { None } else { params.before };
    if let Some(room) = &params.room {
        if !konsensus_core::payloads::room::is_room_id(room) {
            return Err(ApiError::BadRequest("invalid room: expected a 64-char lowercase hex room id".into()));
        }
        if params.peer.is_some() {
            return Err(ApiError::BadRequest("room and peer are exclusive".into()));
        }
        let (diagnostics, mut messages) = room_thread(&state, &my_node_hex, room, limit, params.before, params.scan_before, scan_cursor.as_ref()).await?;
        for message in &mut messages {
            message.redact_for(&auth.scopes);
        }
        return Ok((store_read, diagnostics, Json(messages)));
    }

    let recipient;
    let query = if let Some(ref peer_id) = params.peer {
        // Validate peer_id format: either a hex node ID or a UUID room ID.
        let is_room = if peer_id.contains('-') {
            // Validate as UUID
            Uuid::parse_str(peer_id)
                .map_err(|e| ApiError::BadRequest(format!("invalid room UUID: {e}")))?;
            true
        } else {
            // Validate as hex node ID (64 hex chars)
            if peer_id.len() != 64 || !peer_id.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(ApiError::BadRequest(
                    "invalid peer: expected 64-char hex node ID or UUID".into(),
                ));
            }
            false
        };
        MessageListQuery::Conversation { me: &my_node_hex, peer: peer_id, is_room }
    } else {
        recipient = Recipient::Node(*state.identity.node_id());
        MessageListQuery::Recipient(&recipient)
    };
    let (diagnostics, visible) = visible_message_page(
        state.storage.as_ref(),
        &query,
        limit,
        before,
        cursor,
    )
    .await?;
    let cipher = state.plaintext_cipher.as_deref();
    let mut responses = Vec::with_capacity(visible.len());
    for env in &visible {
        let mut resp = MessageResponse::from_envelope(env);
        if cipher.is_some() {
            let cached = state
                .storage
                .get_message_plaintext(&env.id)
                .await
                .unwrap_or(None);
            resp = resp.with_cached_plaintext(cached, cipher);
        }
        responses.push(resp);
    }

    // Mark device delivery only once the whole response is built, so a later
    // item's failure can never leave earlier invites ringing but unreturned.
    // An invite whose delivery did not commit is left out: returning it would
    // hand the device a call it cannot answer. It stays awaiting, so the next
    // listing retries it; other items are unaffected.
    let mut undelivered = std::collections::HashSet::new();
    for env in &visible {
        match device_fetched(&auth, &state, env).await {
            Ok(true) => {}
            Ok(false) => { undelivered.insert(env.id); }
            Err(error) => {
                tracing::warn!(msg_id = %env.id, ?error, "listed call invite not marked delivered; withheld");
                undelivered.insert(env.id);
            }
        }
    }
    let responses = visible.iter().zip(responses)
        .filter(|(env, _)| !undelivered.contains(&env.id))
        .map(|(_, mut resp)| {
            resp.redact_for(&auth.scopes);
            resp
        })
        .collect::<Vec<_>>();
    Ok((store_read, diagnostics, Json(responses)))
}

/// `?room=`: the room thread, both directions, as logical entries: a received
/// chat, or one of our room messages with every member copy (same `msg`). It
/// is built from the newest [`MAX_SEARCH_SCAN`] chats with any node, always
/// from the top: copies of one message can be far apart (a resend to a member
/// that was refused), so `before` cannot be applied to single envelopes
/// without splitting a message across pages (review #155 delta 1). Each entry
/// is placed at its newest copy's timestamp, ordered newest first (ties by
/// id); `before` and `limit` then apply to entries, so a page never repeats
/// or splits a message.
async fn room_thread(state: &AppState, me: &str, room_id: &str, limit: u32, before: Option<u64>, scan_before: Option<u64>, cursor: Option<&konsensus_storage::ListCursor<u64>>) -> Result<(ListDiagnostics, Vec<MessageResponse>), ApiError> {
    let messages = state
        .storage
        .message_page_with_diagnostics(&MessageListQuery::NodeKind { me, kind: konsensus_core::kind::KIND_CHAT }, MAX_SEARCH_SCAN, if cursor.is_some() { None } else { scan_before }, cursor)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?;
    let mut diagnostics = ListDiagnostics::from(&messages);
    // Room source checkpoints use scan_before, never the logical before cursor.
    diagnostics.next_before = None;
    let Some(cipher) = state.plaintext_cipher.as_deref() else { return Ok((diagnostics, Vec::new())) };
    let mut thread: Vec<MessageResponse> = Vec::new();
    // Our room message id -> its entry in `thread`.
    let mut sent: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for env in &messages.items {
        if env.is_admission_proof() {
            continue;
        }
        let cached = state.storage.get_message_plaintext(&env.id).await.unwrap_or(None);
        let mut resp = MessageResponse::from_envelope(env).with_cached_plaintext(cached, Some(cipher));
        if resp.room.as_ref().is_none_or(|room| room.id != room_id) {
            continue;
        }
        if resp.sender == me {
            let copy = RoomCopy { recipient: resp.recipient.clone(), id: resp.id.clone(), payment_amount_msat: resp.payment_amount_msat };
            let msg = resp.room_msg.clone().unwrap_or_default();
            if let Some(&at) = sent.get(&msg) {
                let entry = &mut thread[at];
                entry.payment_amount_msat = Some(
                    entry.payment_amount_msat.unwrap_or(0).saturating_add(copy.payment_amount_msat.unwrap_or(0)),
                );
                if resp.timestamp > entry.timestamp || (resp.timestamp == entry.timestamp && resp.id > entry.id) {
                    // The newest copy represents the entry.
                    (entry.id, entry.timestamp, entry.ciphertext, entry.payment_hash) = (resp.id, resp.timestamp, resp.ciphertext, resp.payment_hash);
                }
                entry.copies.push(copy);
                continue;
            }
            resp.recipient = room_id.to_string();
            resp.copies.push(copy);
            sent.insert(msg, thread.len());
        }
        thread.push(resp);
    }
    thread.sort_by(|a, b| (b.timestamp, &b.id).cmp(&(a.timestamp, &a.id)));
    thread.retain(|entry| before.is_none_or(|before| entry.timestamp < before));
    thread.truncate(limit as usize);
    for entry in &mut thread {
        entry.copies.sort_by(|a, b| a.recipient.cmp(&b.recipient));
    }
    Ok((diagnostics, thread))
}

/// Maximum number of most-recent messages a single search will decrypt and scan.
/// Bounds the in-memory decryption work so a search cannot be turned into a DoS.
pub(super) const MAX_SEARCH_SCAN: u32 = 1000;

/// Query parameters for searching messages.
#[derive(Deserialize)]
pub struct SearchMessagesQuery {
    /// Case-insensitive substring to match against decrypted message plaintext.
    pub q: String,
    /// Maximum number of matches to return (capped at 1000).
    #[serde(default = "default_limit")]
    pub limit: u32,
    /// Restrict the search to one conversation (peer node ID hex or room UUID).
    /// Without it, searches this node's received messages.
    pub peer: Option<String>,
    pub before: Option<u64>,
    pub before_id: Option<String>,
}

/// A single search hit — message metadata plus a plaintext snippet around the match.
#[derive(Serialize)]
pub struct SearchResult {
    /// Message ID (hex-encoded blake3 hash).
    pub id: String,
    /// Message kind (u16 from the kind taxonomy).
    pub kind: u16,
    /// Sender node ID (hex).
    pub sender: String,
    /// Recipient node ID (hex) or room ID (UUID string).
    pub recipient: String,
    /// Timestamp in milliseconds since Unix epoch.
    pub timestamp: u64,
    /// Plaintext snippet around the first match. Built in RAM; never persisted.
    pub snippet: String,
}

/// Build a plaintext snippet around the first (case-insensitive) match.
///
/// Character-based windowing keeps this panic-free on any UTF-8 input. The match
/// index is derived from the lowercased haystack; for input whose length changes
/// under lowercasing the window may shift by a few characters — acceptable for a
/// display snippet and never unsafe.
fn search_snippet(text: &str, needle_lower: &str, ctx: usize) -> String {
    let lower = text.to_lowercase();
    match lower.find(needle_lower) {
        Some(byte_idx) => {
            let match_char = lower[..byte_idx].chars().count();
            let start = match_char.saturating_sub(ctx);
            let take = ctx * 2 + needle_lower.chars().count();
            let body: String = text.chars().skip(start).take(take).collect();
            let prefix = if start > 0 { "\u{2026}" } else { "" };
            let suffix = if text.chars().count() > start + take { "\u{2026}" } else { "" };
            format!("{prefix}{body}{suffix}")
        }
        None => text.chars().take(ctx * 2).collect(),
    }
}

/// `GET /api/v1/messages/search?q=…` — local, on-device message search.
///
/// **Principle 4:** there is NO plaintext (or FTS) index at rest. This decrypts
/// the `plaintext_enc` cache of the most-recent messages IN MEMORY (bounded by
/// [`MAX_SEARCH_SCAN`]) and substring-matches on the fly — exactly as
/// `list_messages` already decrypts for display. Nothing is written; the
/// decrypted content never leaves the node's RAM. Binary/undecryptable messages
/// are silently skipped. Without `peer`, searches received messages (mirrors
/// `list_messages`); with `peer`, searches that conversation.
pub(super) async fn search_messages(
    auth: ScopedAuth<MessagesRead>,
    State(state): State<Arc<AppState>>,
    Query(params): Query<SearchMessagesQuery>,
) -> Result<(ListDiagnostics, Json<Vec<SearchResult>>), ApiError> {
    let needle = params.q.trim();
    if needle.is_empty() {
        return Err(ApiError::BadRequest("search query 'q' must not be empty".into()));
    }
    let needle_lower = needle.to_lowercase();

    let cipher = state.plaintext_cipher.as_deref().ok_or_else(|| {
        ApiError::Internal("search requires the plaintext cache to be configured".into())
    })?;

    let my_node_hex = state.identity.node_id().to_hex();
    let cursor = message_cursor(params.before, params.before_id.as_deref())?;
    let before = if cursor.is_some() { None } else { params.before };

    // Load the most-recent messages to scan (bounded). Mirrors list_messages.
    let messages = if let Some(ref peer_id) = params.peer {
        let is_room = if peer_id.contains('-') {
            Uuid::parse_str(peer_id)
                .map_err(|e| ApiError::BadRequest(format!("invalid room UUID: {e}")))?;
            true
        } else {
            if peer_id.len() != 64 || !peer_id.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(ApiError::BadRequest(
                    "invalid peer: expected 64-char hex node ID or UUID".into(),
                ));
            }
            false
        };
        state
            .storage
            .message_page_with_diagnostics(&MessageListQuery::Conversation { me: &my_node_hex, peer: peer_id, is_room }, MAX_SEARCH_SCAN, before, cursor.as_ref())
            .await
            .map_err(|e| ApiError::Storage(e.to_string()))?
    } else {
        let recipient = Recipient::Node(*state.identity.node_id());
        state
            .storage
            .message_page_with_diagnostics(&MessageListQuery::Recipient(&recipient), MAX_SEARCH_SCAN, before, cursor.as_ref())
            .await
            .map_err(|e| ApiError::Storage(e.to_string()))?
    };

    let limit = clamp_limit(params.limit) as usize;
    let mut diagnostics = ListDiagnostics::from(&messages);
    let mut results = Vec::new();
    let mut matched = Vec::new();
    for env in &messages.items {
        if env.is_admission_proof() {
            continue;
        }
        if results.len() >= limit {
            diagnostics.next_before = results.last().map(|last: &SearchResult| konsensus_storage::ListCursor {
                timestamp: last.timestamp.to_string(), id: last.id.clone(),
            });
            break;
        }
        let encrypted = match state.storage.get_message_plaintext(&env.id).await {
            Ok(Some(blob)) => blob,
            _ => continue, // no cached plaintext (undecryptable / pre-cache) — skip
        };
        let decrypted = match cipher.decrypt(&env.id.to_hex(), &encrypted) {
            Ok(bytes) => bytes,
            Err(_) => continue,
        };
        let text = match String::from_utf8(decrypted) {
            Ok(t) => t,
            Err(_) => continue, // binary content — not text-searchable
        };
        if text.to_lowercase().contains(&needle_lower) {
            matched.push(env);
            let recipient_str = match &env.recipient {
                Recipient::Node(id) => id.to_hex(),
                Recipient::Room(id) => id.to_string(),
                Recipient::Broadcast => "broadcast".to_string(),
            };
            results.push(SearchResult {
                id: env.id.to_hex(),
                kind: env.kind,
                sender: env.sender.to_hex(),
                recipient: recipient_str,
                timestamp: env.timestamp,
                snippet: search_snippet(&text, &needle_lower, 48),
            });
        }
    }

    // A paired device sees a call invite here only as it would in a listing:
    // its delivery is recorded (starting the ring), and one that cannot
    // ring any more is withheld rather than handed out.
    let mut undelivered = std::collections::HashSet::new();
    for env in matched {
        match device_fetched(&auth, &state, env).await {
            Ok(true) => {}
            Ok(false) => { undelivered.insert(env.id.to_hex()); }
            Err(error) => {
                tracing::warn!(msg_id = %env.id, ?error, "searched call invite not marked delivered; withheld");
                undelivered.insert(env.id.to_hex());
            }
        }
    }
    results.retain(|r| !undelivered.contains(&r.id));
    Ok((diagnostics, Json(results)))
}

/// `DELETE /api/v1/messages/:id` — delete a message.
pub(super) async fn delete_message(
    _auth: ScopedAuth<Admin>,
    State(state): State<Arc<AppState>>,
    Path(id_hex): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let id = MessageId::from_hex(&id_hex)
        .map_err(|e| ApiError::BadRequest(format!("invalid message ID: {e}")))?;

    let deleted = state
        .storage
        .delete_message(&id)
        .await
        .map_err(|e| ApiError::Storage(e.to_string()))?;

    state.audit_log.record(
        events::MESSAGE_DELETED,
        &_auth.node_id,
        Some(serde_json::json!({"message_id": id_hex})),
    );

    Ok(Json(serde_json::json!({ "deleted": deleted })))
}

#[cfg(test)]
mod search_snippet_tests {
    use super::search_snippet;

    #[test]
    fn snippet_wraps_match_with_ellipses() {
        let text = "the quick brown fox jumps over the lazy dog and keeps going for a while";
        let s = super::search_snippet(text, "brown fox", 5);
        assert!(s.contains("brown fox"), "snippet must contain the match: {s}");
        // Match is mid-text, so both ends are elided.
        assert!(s.starts_with('\u{2026}'), "expected leading ellipsis: {s}");
    }

    #[test]
    fn snippet_at_start_has_no_leading_ellipsis() {
        let s = search_snippet("hello world this is a message", "hello", 20);
        assert!(s.starts_with("hello"), "no leading ellipsis when match is at start: {s}");
    }

    #[test]
    fn snippet_case_insensitive_positioning() {
        // Needle is already lowercased by the caller; text has mixed case.
        let s = search_snippet("Meeting about the QUARTERLY budget review", "quarterly", 4);
        assert!(s.to_lowercase().contains("quarterly"), "matches case-insensitively: {s}");
        // Original casing is preserved in the returned snippet.
        assert!(s.contains("QUARTERLY"), "preserves original casing: {s}");
    }

    #[test]
    fn snippet_no_match_returns_head() {
        let s = search_snippet("some other content entirely", "absent", 6);
        assert!(!s.contains('\u{2026}') || s.len() <= "some other content entirely".len() + 3);
        assert!(s.starts_with("some"), "falls back to head of text: {s}");
    }

    #[test]
    fn snippet_is_panic_safe_on_multibyte() {
        // Multibyte content around the match must never panic (char-based windowing).
        let text = "café ☕ meeting notes — quarterly café review ☕ done";
        let _ = search_snippet(text, "quarterly", 3);
        let _ = search_snippet(text, "café", 2);
        let _ = search_snippet("日本語のメッセージ test 検索", "test", 2);
    }
}
