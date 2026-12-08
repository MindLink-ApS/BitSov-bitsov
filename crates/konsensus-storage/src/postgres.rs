//! PostgreSQL storage backend using sqlx.
//!
//! Same schema and trait implementation as SQLite, but uses PostgreSQL
//! for T2 Standard and above sovereignty tiers.

use async_trait::async_trait;
use sqlx::postgres::{PgPool, PgPoolOptions};
use std::str::FromStr;

use konsensus_core::{
    HostingContractState, MessageId, NodeId, Nonce, OperatorHostingContract,
    OperatorHostingPayment, OperatorHostingPaymentDirection, PaymentProof, Recipient,
    RoomId, Signature, UkmEnvelope,
};

use crate::calendar::{CalendarEventRecord, RsvpRecord};
use crate::error::StorageError;
use crate::invites::{
    AcceptedInviteRecord, InviteIssuedRecord, InviteSchemaCapabilities, InviteState,
};
use crate::models::{FileMetadata, FileRecord, OnboardingStateRecord, Peer, Room};
use crate::traits::Storage;

/// PostgreSQL-backed storage for T2+ sovereignty tiers.
pub struct PostgresStorage {
    pool: PgPool,
    relay_client_ready: std::sync::atomic::AtomicBool,
}

impl PostgresStorage {
    fn operation_tables(&self) -> &'static [&'static str] {
        if self
            .relay_client_ready
            .load(std::sync::atomic::Ordering::Acquire)
        {
            &["relay_client_operations", "outbox_operations"]
        } else {
            &["outbox_operations"]
        }
    }

    async fn operation_table(&self, id: &str) -> Result<&'static str, StorageError> {
        if self
            .relay_client_ready
            .load(std::sync::atomic::Ordering::Acquire)
            && sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM relay_client_operations WHERE operation_id = $1)",
            )
            .bind(id)
            .fetch_one(&self.pool)
            .await?
        {
            return Ok("relay_client_operations");
        }
        Ok("outbox_operations")
    }

    async fn load_message_record(
        &self,
        id: &MessageId,
        include_held: bool,
    ) -> Result<Option<UkmEnvelope>, StorageError> {
        let id_hex = id.to_hex();

        let row = sqlx::query_as::<_, (
            String, i64, String, String, String, i64, Vec<u8>, String, String, i64, String,
            String, String,
        )>(
            "SELECT id, kind::BIGINT, sender, recipient_type, recipient_id, timestamp_ms, \
             ciphertext, payment_hash, preimage, amount_msat, signature, nonce, references_json \
             FROM messages WHERE id = $1 AND ($2 OR id NOT IN (SELECT message_id FROM call_admission_hold))",
        )
        .bind(&id_hex)
        .bind(include_held)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(r) => {
                let envelope = row_to_envelope(
                    &r.0, r.1, &r.2, &r.3, &r.4, r.5, &r.6, &r.7, &r.8, r.9, &r.10, &r.11,
                    &r.12,
                )?;
                Ok(Some(envelope))
            }
            None => Ok(None),
        }
    }

    /// Connect to a PostgreSQL database and run migrations.
    pub async fn connect(url: &str) -> Result<Self, StorageError> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect(url)
            .await?;

        let storage = Self {
            pool,
            relay_client_ready: std::sync::atomic::AtomicBool::new(false),
        };
        storage.run_migrations().await?;
        Ok(storage)
    }

    /// Run incremental, tracked migrations (PostgreSQL-compatible).
    ///
    /// Each migration runs exactly once, tracked in `_konsensus_migrations`.
    /// Migration numbers match the SQLite migration files for parity.
    async fn run_migrations(&self) -> Result<(), StorageError> {
        // Create migration tracking table
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS _konsensus_migrations (\
                 version INTEGER PRIMARY KEY, \
                 name TEXT NOT NULL, \
                 applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()\
             )",
        )
        .execute(&self.pool)
        .await?;

        // Detect existing databases upgraded from the old monolithic migration.
        // If tables exist but no migration records, seed versions 1-5 as applied.
        let applied: Vec<i32> =
            sqlx::query_scalar("SELECT version FROM _konsensus_migrations ORDER BY version")
                .fetch_all(&self.pool)
                .await?;

        if applied.contains(&44) {
            return Err(StorageError::Unsupported("withdrawn relay client migration 044 detected; reset this development database before starting".into()));
        }
        if applied.is_empty() {
            // Check if this is an existing database (messages table already exists)
            let table_exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM information_schema.tables \
                 WHERE table_schema = current_schema() AND table_name = 'messages')",
            )
            .fetch_one(&self.pool)
            .await
            .unwrap_or(false);

            if table_exists {
                // Seed migrations 1-5 as already applied (old monolithic schema)
                for v in 1..=5 {
                    let name = Self::pg_migrations()
                        .iter()
                        .find(|(ver, _, _)| *ver == v)
                        .map(|(_, n, _)| *n)
                        .unwrap_or("unknown");
                    sqlx::query(
                        "INSERT INTO _konsensus_migrations (version, name) VALUES ($1, $2) \
                         ON CONFLICT DO NOTHING",
                    )
                    .bind(v)
                    .bind(name)
                    .execute(&self.pool)
                    .await?;
                }
                // Re-read applied versions after seeding
                let applied: Vec<i32> = sqlx::query_scalar(
                    "SELECT version FROM _konsensus_migrations ORDER BY version",
                )
                .fetch_all(&self.pool)
                .await?;
                return self.apply_pending_migrations(&applied).await;
            }
        }

        self.apply_pending_migrations(&applied).await
    }

    /// Applied versions this binary's migration list does not contain.
    ///
    /// The result is sorted and de-duplicated. Versions this binary knows,
    /// including numbers it has not applied yet, are not returned.
    pub(crate) fn unknown_applied_migrations(applied: &[i32], known: &[i32]) -> Vec<i32> {
        let mut unknown: Vec<i32> = applied
            .iter()
            .copied()
            .filter(|version| !known.contains(version))
            .collect();
        unknown.sort_unstable();
        unknown.dedup();
        unknown
    }

    /// Postgres 007–009 were registered only on an unreleased head, then withdrawn.
    /// Version 033 repairs that catalog. A database that already recorded 007–009
    /// must still start; those numbers are not a schema from a newer binary.
    const WITHDRAWN_PG_VERSIONS: [i32; 3] = [7, 8, 9];

    fn refuse_future_schema(applied: &[i32]) -> Result<(), StorageError> {
        let mut known: Vec<i32> = Self::pg_migrations()
            .iter()
            .map(|(version, _, _)| *version)
            .collect();
        known.extend(Self::WITHDRAWN_PG_VERSIONS);
        let versions = Self::unknown_applied_migrations(applied, &known);
        if versions.is_empty() {
            return Ok(());
        }
        let max_known = Self::pg_migrations()
            .iter()
            .map(|(version, _, _)| *version)
            .max()
            .unwrap_or(0);
        Err(StorageError::FutureSchema {
            versions,
            max_known,
        })
    }

    /// Apply any migrations not yet in the applied list.
    ///
    /// A version recorded by a newer binary is refused before any statement
    /// runs. SQLite already fails that case with `VersionMissing`.
    async fn apply_pending_migrations(&self, applied: &[i32]) -> Result<(), StorageError> {
        Self::refuse_future_schema(applied)?;
        for (version, name, sql) in Self::pg_migrations() {
            if applied.contains(&version) {
                continue;
            }
            let mut tx = self.pool.begin().await?;
            // Serialize concurrent startups and recheck after acquiring the lock.
            sqlx::query("LOCK TABLE _konsensus_migrations IN EXCLUSIVE MODE").execute(&mut *tx).await?;
            let recorded: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _konsensus_migrations WHERE version = $1)")
                .bind(version).fetch_one(&mut *tx).await?;
            if !recorded {
                // Migrations contain multiple statements; use the simple protocol.
                sqlx::raw_sql(sql).execute(&mut *tx).await?;
                sqlx::query("INSERT INTO _konsensus_migrations (version, name) VALUES ($1, $2)")
                    .bind(version).bind(name).execute(&mut *tx).await?;
            }
            tx.commit().await?;
        }

        Ok(())
    }

    /// Ordered list of PostgreSQL migrations: (version, name, sql).
    fn pg_migrations() -> Vec<(i32, &'static str, &'static str)> {
        vec![
            (
                1,
                "initial",
                r#"
                CREATE TABLE IF NOT EXISTS messages (
                    id            TEXT PRIMARY KEY,
                    kind          INTEGER NOT NULL,
                    sender        TEXT NOT NULL,
                    recipient_type TEXT NOT NULL,
                    recipient_id  TEXT NOT NULL,
                    timestamp_ms  BIGINT NOT NULL,
                    ciphertext    BYTEA NOT NULL,
                    payment_hash  TEXT NOT NULL,
                    preimage      TEXT NOT NULL,
                    amount_msat   BIGINT NOT NULL,
                    signature     TEXT NOT NULL,
                    nonce         TEXT NOT NULL,
                    references_json TEXT NOT NULL DEFAULT '[]',
                    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
                CREATE INDEX IF NOT EXISTS idx_messages_recipient
                    ON messages(recipient_type, recipient_id, timestamp_ms DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_sender
                    ON messages(sender, timestamp_ms DESC);

                CREATE TABLE IF NOT EXISTS rooms (
                    id            TEXT PRIMARY KEY,
                    name          TEXT NOT NULL,
                    created_by    TEXT NOT NULL,
                    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS room_members (
                    room_id       TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
                    node_id       TEXT NOT NULL,
                    joined_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    role          TEXT NOT NULL DEFAULT 'member',
                    PRIMARY KEY (room_id, node_id)
                );

                CREATE TABLE IF NOT EXISTS peers (
                    node_id       TEXT PRIMARY KEY,
                    address       TEXT,
                    last_seen     TIMESTAMPTZ,
                    display_name  TEXT,
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS nonces (
                    nonce_hex     TEXT PRIMARY KEY,
                    sender        TEXT NOT NULL,
                    received_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
                CREATE INDEX IF NOT EXISTS idx_nonces_sender ON nonces(sender);
                "#,
            ),
            (
                2,
                "sessions",
                r#"
                CREATE TABLE IF NOT EXISTS sessions (
                    peer_id       TEXT PRIMARY KEY,
                    state_blob    BYTEA NOT NULL,
                    established_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
                "#,
            ),
            (
                3,
                "pending_deliveries",
                r#"
                CREATE TABLE IF NOT EXISTS pending_deliveries (
                    message_id    TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                    recipient_id  TEXT NOT NULL,
                    queued_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    attempts      INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (message_id, recipient_id)
                );
                CREATE INDEX IF NOT EXISTS idx_pending_recipient
                    ON pending_deliveries(recipient_id);
                "#,
            ),
            (
                4,
                "files",
                r#"
                CREATE TABLE IF NOT EXISTS files (
                    id            TEXT PRIMARY KEY,
                    filename      TEXT NOT NULL,
                    mime_type     TEXT NOT NULL DEFAULT 'application/octet-stream',
                    size_bytes    BIGINT NOT NULL,
                    blake3_hash   TEXT NOT NULL,
                    sender        TEXT NOT NULL,
                    message_id    TEXT,
                    data          BYTEA NOT NULL,
                    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
                CREATE INDEX IF NOT EXISTS idx_files_sender ON files(sender);
                CREATE INDEX IF NOT EXISTS idx_files_message ON files(message_id);
                CREATE INDEX IF NOT EXISTS idx_files_created ON files(created_at DESC);
                "#,
            ),
            (
                5,
                "message_plaintext",
                "ALTER TABLE messages ADD COLUMN IF NOT EXISTS plaintext_enc BYTEA;",
            ),
            (
                6,
                "pending_deliveries_fk",
                // For PostgreSQL, the FK was added in migration 3 for new databases.
                // For existing databases that ran the old monolithic migration,
                // we add the constraint if it doesn't already exist.
                r#"
                DO $$
                BEGIN
                    IF NOT EXISTS (
                        SELECT 1 FROM information_schema.table_constraints
                        WHERE constraint_type = 'FOREIGN KEY'
                        AND table_name = 'pending_deliveries'
                        AND constraint_name = 'pending_deliveries_message_id_fkey'
                    ) THEN
                        ALTER TABLE pending_deliveries
                            ADD CONSTRAINT pending_deliveries_message_id_fkey
                            FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE;
                    END IF;
                END
                $$;
                "#,
            ),
            (
                10,
                "invites_issued",
                r#"
                CREATE TABLE IF NOT EXISTS invites_issued (
                    id                          BYTEA   PRIMARY KEY,
                    invitee_pubkey              BYTEA   NOT NULL,
                    expiry_unix                 BIGINT  NOT NULL,
                    channel_size_hint_sats      BIGINT,
                    nonce                       BYTEA   NOT NULL,
                    state                       TEXT    NOT NULL DEFAULT 'pending'
                                                    CHECK(state IN ('pending','accepted','revoked')),
                    created_at                  BIGINT  NOT NULL,
                    accepted_at                 BIGINT,
                    revoked_at                  BIGINT
                );
                CREATE INDEX IF NOT EXISTS idx_invites_issued_invitee
                    ON invites_issued(invitee_pubkey);
                CREATE INDEX IF NOT EXISTS idx_invites_issued_state
                    ON invites_issued(state);
                "#,
            ),
            (
                11,
                "accepted_invites",
                r#"
                CREATE TABLE IF NOT EXISTS accepted_invites (
                    nonce           BYTEA   PRIMARY KEY,
                    inviter_pubkey  BYTEA   NOT NULL,
                    expiry_unix     BIGINT  NOT NULL,
                    accepted_at     BIGINT  NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_accepted_invites_inviter
                    ON accepted_invites(inviter_pubkey);
                "#,
            ),
            (
                12,
                "onboarding_state",
                r#"
                CREATE TABLE IF NOT EXISTS onboarding_state (
                    id                              INTEGER PRIMARY KEY,
                    current_step                    TEXT    NOT NULL DEFAULT 'paste-invite',
                    tier                            TEXT,
                    funding_amount_sats             BIGINT,
                    funding_address                 TEXT,
                    funding_txid                    TEXT,
                    confirmations                   INTEGER NOT NULL DEFAULT 0,
                    updated_at                      BIGINT
                );
                INSERT INTO onboarding_state (id, current_step) VALUES (1, 'paste-invite')
                    ON CONFLICT (id) DO NOTHING;
                "#,
            ),
            (
                13,
                "operator_hosting_contracts",
                r#"
                CREATE TABLE IF NOT EXISTS operator_hosting_contracts (
                    id              TEXT PRIMARY KEY,
                    tenant_pubkey   TEXT NOT NULL,
                    operator_pubkey TEXT NOT NULL,
                    sats_per_day    BIGINT NOT NULL CHECK (sats_per_day > 0),
                    started_at      BIGINT NOT NULL,
                    last_paid_at    BIGINT,
                    state           TEXT NOT NULL DEFAULT 'active'
                                    CHECK (state IN ('active', 'overdue', 'paused', 'stopped')),
                    updated_at      BIGINT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_operator_hosting_contracts_tenant
                    ON operator_hosting_contracts(tenant_pubkey);
                CREATE INDEX IF NOT EXISTS idx_operator_hosting_contracts_state
                    ON operator_hosting_contracts(state);

                CREATE TABLE IF NOT EXISTS operator_hosting_payments (
                    payment_hash    TEXT PRIMARY KEY,
                    contract_id     TEXT NOT NULL REFERENCES operator_hosting_contracts(id) ON DELETE CASCADE,
                    tenant_pubkey   TEXT NOT NULL,
                    operator_pubkey TEXT NOT NULL,
                    amount_msat     BIGINT NOT NULL CHECK (amount_msat > 0),
                    paid_at         BIGINT NOT NULL,
                    direction       TEXT NOT NULL CHECK (direction IN ('incoming', 'outgoing')),
                    preimage        TEXT,
                    memo            TEXT,
                    created_at      BIGINT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_operator_hosting_payments_contract
                    ON operator_hosting_payments(contract_id, paid_at DESC);
                CREATE INDEX IF NOT EXISTS idx_operator_hosting_payments_tenant
                    ON operator_hosting_payments(tenant_pubkey, paid_at DESC);
                "#,
            ),
            (
                14,
                "invite_v2_fields",
                r#"
                ALTER TABLE invites_issued
                    ADD COLUMN IF NOT EXISTS addr TEXT NOT NULL DEFAULT '';
                ALTER TABLE invites_issued
                    ADD COLUMN IF NOT EXISTS max_fee_rate_sat_per_vb BIGINT;
                ALTER TABLE invites_issued
                    ADD COLUMN IF NOT EXISTS channel_open_intent_expiry_unix BIGINT;
                "#,
            ),
            (
                15,
                "invite_expired_state",
                r#"
                ALTER TABLE invites_issued
                    DROP CONSTRAINT IF EXISTS invites_issued_state_check;
                ALTER TABLE invites_issued
                    ADD CONSTRAINT invites_issued_state_check
                    CHECK(state IN ('pending','accepted','revoked','expired'));
                "#,
            ),
            (
                16,
                "invite_opening_state",
                r#"
                ALTER TABLE invites_issued
                    DROP CONSTRAINT IF EXISTS invites_issued_state_check;
                ALTER TABLE invites_issued
                    ADD CONSTRAINT invites_issued_state_check
                    CHECK(state IN ('pending','accepted','opening','revoked','expired'));
                "#,
            ),
            (
                17,
                "onboarding_state_funding_evidence",
                r#"
                ALTER TABLE onboarding_state
                    ADD COLUMN IF NOT EXISTS funding_amount_sats_required BIGINT;
                ALTER TABLE onboarding_state
                    ADD COLUMN IF NOT EXISTS funding_amount_sats_received INTEGER NOT NULL DEFAULT 0;
                ALTER TABLE onboarding_state
                    ADD COLUMN IF NOT EXISTS last_poll_at BIGINT;
                ALTER TABLE onboarding_state
                    ADD COLUMN IF NOT EXISTS funding_evidence TEXT;
                ALTER TABLE onboarding_state
                    ADD COLUMN IF NOT EXISTS tier TEXT;

                UPDATE onboarding_state
                SET funding_amount_sats_required = COALESCE(funding_amount_sats_required, funding_amount_sats);
                "#,
            ),
            (
                18,
                "onboarding_state_scope",
                r#"
                ALTER TABLE onboarding_state
                    ADD COLUMN IF NOT EXISTS invite_id TEXT;
                ALTER TABLE onboarding_state
                    ADD COLUMN IF NOT EXISTS inviter_pubkey BYTEA;
                ALTER TABLE onboarding_state
                    ADD COLUMN IF NOT EXISTS inviter_ln_pubkey TEXT;
                "#,
            ),
            (
                19,
                "payment_receipts",
                r#"
                CREATE TABLE IF NOT EXISTS payment_receipts (
                    payment_hash TEXT PRIMARY KEY,
                    message_id   TEXT NOT NULL,
                    sender       TEXT NOT NULL,
                    received_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
                CREATE INDEX IF NOT EXISTS idx_payment_receipts_sender
                    ON payment_receipts(sender, received_at DESC);
                "#,
            ),
            (20, "pending_delivery_state", "ALTER TABLE pending_deliveries ADD COLUMN IF NOT EXISTS state TEXT NOT NULL DEFAULT 'pending'; ALTER TABLE pending_deliveries ADD COLUMN IF NOT EXISTS dispatched INTEGER NOT NULL DEFAULT 0;"),
            (21, "paid_delivery_rejections", include_str!("../migrations/postgres/021_paid_delivery_rejections.sql")),
            (22, "receipt bindings", include_str!("../migrations/022_receipt_bindings.sql")),
            (23, "delivery price quotes", include_str!("../migrations/023_delivery_price_quotes.sql")),
    (24, "outbox operations", include_str!("../migrations/postgres/024_outbox_operations.sql")),
    (25, "outbox recovery", include_str!("../migrations/postgres/025_outbox_recovery.sql")),
    (26, "outstanding web requests", include_str!("../migrations/026_outstanding_web_requests.sql")),
    (27, "call state", include_str!("../migrations/027_call_state.sql")),
    (28, "call request hold", include_str!("../migrations/028_call_request_hold.sql")),
    (29, "operation abandon", include_str!("../migrations/postgres/029_operation_abandon.sql")),
    (30, "channel open operations", include_str!("../migrations/postgres/030_channel_open_operations.sql")),
    (31, "starter requests", include_str!("../migrations/postgres/031_starter_requests.sql")),
    (32, "starter queries", include_str!("../migrations/postgres/032_starter_queries.sql")),
            (
                33,
                "calendar and schema parity",
                include_str!("../migrations/postgres/033_calendar_and_schema_parity.sql"),
            ),
    // 034 stays unused. Main reserved it for the call-invite work and shipped 035–037 around that gap.
    (35, "call blocks", include_str!("../migrations/035_call_blocks.sql")),
    (36, "call unpaid notice", include_str!("../migrations/036_call_unpaid_notice.sql")),
    (37, "call block invoices", include_str!("../migrations/037_call_block_invoices.sql")),
    (38, "envelope deferrals", include_str!("../migrations/038_envelope_deferrals.sql")),
    (39, "envelope deferral expiry", include_str!("../migrations/039_envelope_deferral_expiry.sql")),
    (40, "call media detach intents", include_str!("../migrations/postgres/040_call_media_detach_intents.sql")),
    (41, "call offer binding", include_str!("../migrations/041_call_offer_binding.sql")),
    (42, "call free reply receipts", include_str!("../migrations/042_call_free_reply_receipts.sql")),
    (43, "outbox held", include_str!("../migrations/postgres/043_outbox_held.sql")),
        ]
    }

    /// Get a reference to the connection pool.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

// Reuse helpers from sqlite module via standalone functions
fn recipient_to_parts(r: &Recipient) -> (&'static str, String) {
    match r {
        Recipient::Node(id) => ("node", id.to_hex()),
        Recipient::Room(id) => ("room", id.to_string()),
        Recipient::Broadcast => ("broadcast", String::new()),
    }
}

fn recipient_from_parts(rtype: &str, rid: &str) -> Result<Recipient, StorageError> {
    match rtype {
        "node" => {
            let id = NodeId::from_hex(rid)
                .map_err(|e| StorageError::Conversion(format!("node id: {e}")))?;
            Ok(Recipient::Node(id))
        }
        "room" => {
            let id = RoomId::parse(rid)
                .map_err(|e| StorageError::Conversion(format!("room id: {e}")))?;
            Ok(Recipient::Room(id))
        }
        "broadcast" => Ok(Recipient::Broadcast),
        other => Err(StorageError::Conversion(format!(
            "unknown recipient type: {other}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn row_to_envelope(
    id: &str,
    kind: i64,
    sender: &str,
    recipient_type: &str,
    recipient_id: &str,
    timestamp_ms: i64,
    ciphertext: &[u8],
    payment_hash: &str,
    preimage: &str,
    amount_msat: i64,
    signature: &str,
    nonce: &str,
    references_json: &str,
) -> Result<UkmEnvelope, StorageError> {
    let sender_id =
        NodeId::from_hex(sender).map_err(|e| StorageError::Conversion(format!("sender: {e}")))?;
    let recipient = recipient_from_parts(recipient_type, recipient_id)?;

    let ph_bytes: [u8; 32] = hex::decode(payment_hash)
        .map_err(|e| StorageError::Conversion(format!("payment_hash: {e}")))?
        .try_into()
        .map_err(|_| StorageError::Conversion("payment_hash: wrong length".into()))?;
    let pi_bytes: [u8; 32] = hex::decode(preimage)
        .map_err(|e| StorageError::Conversion(format!("preimage: {e}")))?
        .try_into()
        .map_err(|_| StorageError::Conversion("preimage: wrong length".into()))?;
    let amount_u64 = u64::try_from(amount_msat)
        .map_err(|_| StorageError::Conversion(format!("amount_msat negative: {amount_msat}")))?;
    let proof = PaymentProof::new(ph_bytes, pi_bytes, amount_u64);

    let sig_bytes: [u8; 64] = hex::decode(signature)
        .map_err(|e| StorageError::Conversion(format!("signature: {e}")))?
        .try_into()
        .map_err(|_| StorageError::Conversion("signature: wrong length".into()))?;
    let sig = Signature::from_bytes(sig_bytes);

    let nonce_bytes: [u8; 24] = hex::decode(nonce)
        .map_err(|e| StorageError::Conversion(format!("nonce: {e}")))?
        .try_into()
        .map_err(|_| StorageError::Conversion("nonce: wrong length".into()))?;
    let nonce = Nonce::from_bytes(nonce_bytes);

    let refs: Vec<String> = serde_json::from_str(references_json)
        .map_err(|e| StorageError::Serialization(format!("references: {e}")))?;
    let references: Result<Vec<MessageId>, _> = refs.iter().map(|s| MessageId::from_hex(s)).collect();
    let references =
        references.map_err(|e| StorageError::Conversion(format!("reference id: {e}")))?;

    let stored_id = MessageId::from_hex(id)
        .map_err(|e| StorageError::Conversion(format!("message id: {e}")))?;

    let kind_u16 = u16::try_from(kind)
        .map_err(|_| StorageError::Conversion(format!("kind out of u16 range: {kind}")))?;
    let timestamp_u64 = u64::try_from(timestamp_ms)
        .map_err(|_| StorageError::Conversion(format!("timestamp negative: {timestamp_ms}")))?;

    Ok(UkmEnvelope {
        id: stored_id,
        kind: kind_u16,
        sender: sender_id,
        recipient,
        timestamp: timestamp_u64,
        ciphertext: ciphertext.to_vec(),
        payment_proof: proof,
        signature: sig,
        nonce,
        references,
    })
}

fn u64_to_i64(value: u64, field: &str) -> Result<i64, StorageError> {
    i64::try_from(value)
        .map_err(|_| StorageError::Conversion(format!("{field} overflows i64: {value}")))
}

fn i64_to_u64(value: i64, field: &str) -> Result<u64, StorageError> {
    u64::try_from(value)
        .map_err(|_| StorageError::Conversion(format!("{field} negative: {value}")))
}

#[allow(clippy::too_many_arguments)]
fn row_to_hosting_contract(
    id: String,
    tenant_pubkey: String,
    operator_pubkey: String,
    sats_per_day: i64,
    started_at: i64,
    last_paid_at: Option<i64>,
    state: String,
) -> Result<OperatorHostingContract, StorageError> {
    let contract = OperatorHostingContract {
        id: uuid::Uuid::parse_str(&id)
            .map_err(|e| StorageError::Conversion(format!("hosting contract id: {e}")))?,
        tenant_pubkey: NodeId::from_hex(&tenant_pubkey)
            .map_err(|e| StorageError::Conversion(format!("tenant_pubkey: {e}")))?,
        operator_pubkey,
        sats_per_day: i64_to_u64(sats_per_day, "sats_per_day")?,
        started_at: i64_to_u64(started_at, "started_at")?,
        last_paid_at: last_paid_at
            .map(|ts| i64_to_u64(ts, "last_paid_at"))
            .transpose()?,
        state: HostingContractState::from_str(&state)
            .map_err(|e| StorageError::Conversion(e.to_string()))?,
    };
    contract
        .validate()
        .map_err(|e| StorageError::Conversion(e.to_string()))?;
    Ok(contract)
}

#[allow(clippy::too_many_arguments)]
fn row_to_hosting_payment(
    payment_hash: String,
    contract_id: String,
    tenant_pubkey: String,
    operator_pubkey: String,
    amount_msat: i64,
    paid_at: i64,
    direction: String,
    preimage: Option<String>,
    memo: Option<String>,
) -> Result<OperatorHostingPayment, StorageError> {
    Ok(OperatorHostingPayment {
        payment_hash,
        contract_id: uuid::Uuid::parse_str(&contract_id)
            .map_err(|e| StorageError::Conversion(format!("hosting contract id: {e}")))?,
        tenant_pubkey: NodeId::from_hex(&tenant_pubkey)
            .map_err(|e| StorageError::Conversion(format!("tenant_pubkey: {e}")))?,
        operator_pubkey,
        amount_msat: i64_to_u64(amount_msat, "amount_msat")?,
        paid_at: i64_to_u64(paid_at, "paid_at")?,
        direction: OperatorHostingPaymentDirection::from_str(&direction)
            .map_err(|e| StorageError::Conversion(e.to_string()))?,
        preimage,
        memo,
    })
}

/// Session-listing query for the Postgres backend. Returns ALL stored sessions —
/// deliberately **no `LIMIT`** (DBH2), mirroring the SQLite backend. `restore_sessions()`
/// reads this at boot to resume every E2EE session; a cap here silently drops the
/// overflow ratchet state (the old `LIMIT 1000` discarded the oldest by
/// `updated_at DESC`), a Principle-2 fail-open at scale. CI has no Postgres service,
/// so this path is guarded by code symmetry with SQLite plus the `dbh2_guard`
/// string-assertion test below — not a live query.
const SESSIONS_SELECT: &str = "SELECT peer_id FROM sessions ORDER BY updated_at DESC";

/// Distinct-recipient query for the Postgres backend. Returns EVERY peer with a
/// queued delivery — deliberately **no `LIMIT`** (DBH2), mirroring SQLite. A cap
/// here means a node with queued mail to more than the cap of distinct peers never
/// flushes the overflow recipients on reconnect, a Principle-2 fail-open. Guarded by
/// code symmetry with SQLite plus the `dbh2_guard` test below.
const PENDING_PEERS_SELECT: &str = "SELECT DISTINCT recipient_id FROM pending_deliveries WHERE state != 'failed_paid'";

/// Room-membership query for the Postgres backend. Returns ALL members of a room —
/// deliberately **no `LIMIT`** (DBH2), mirroring SQLite. The room message fan-out
/// reads this; a cap silently excludes the overflow members from delivery on a room
/// larger than the cap (old `LIMIT 10000`), a Principle-2 fail-open. Guarded by code
/// symmetry with SQLite plus the `dbh2_guard` test below.
const ROOM_MEMBERS_SELECT: &str =
    "SELECT node_id FROM room_members WHERE room_id = $1 ORDER BY joined_at";

// ── HARD-4 complete-set query constants (Postgres) ───────────────────────
//
// Mirror of the SQLite `*_SELECT` constants (see `sqlite.rs`). Same HARD-4
// classification (AUTHORITY / correctness-complete / WHERE-scoped read-surface):
// none of these queries may grow a bare `LIMIT`, which would re-create the
// DBH1/DBH2 silent fail-open. The `hard4_guard` test below asserts no `LIMIT`
// regresses in. `list_fiat_rate_snapshots` is range-scoped the same way as SQLite.

/// `get_pending_for_peer` — AUTHORITY. Per-peer outbound delivery queue; the
/// pending-delivery flusher must see the complete queue. WHERE-scoped to one
/// peer.
const PENDING_FOR_PEER_SELECT: &str =
    "SELECT message_id, attempts FROM pending_deliveries \
     WHERE recipient_id = $1 AND state != 'failed_paid' AND retry_after_ms <= CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000 AS BIGINT) ORDER BY queued_at ASC";

/// `list_invites_issued` — AUTHORITY. Duplicate-pending-invite gate and
/// acceptance lookup; must be complete.
const INVITES_ISSUED_SELECT: &str =
    "SELECT id, invitee_pubkey, expiry_unix, channel_size_hint_sats, addr, max_fee_rate_sat_per_vb, channel_open_intent_expiry_unix, nonce, state, created_at, accepted_at, revoked_at \
     FROM invites_issued ORDER BY created_at DESC";

/// `list_active_accepted_invites` — AUTHORITY. Replayed at node startup to
/// repopulate the in-memory admission whitelist. A `LIMIT` is a Principle-2
/// fail-open: it would omit active invites from the startup whitelist, so
/// validly-invited peers are rejected as `NotWhitelisted` after a restart; the
/// mnemonic-recovery / RV-RESTORE path also needs the complete active set. Must
/// be complete. The `accepted_invites_guard` unit test asserts no `LIMIT`.
const ACTIVE_ACCEPTED_INVITES_SELECT: &str =
    "SELECT nonce, inviter_pubkey, expiry_unix, accepted_at \
     FROM accepted_invites WHERE expiry_unix > $1 ORDER BY accepted_at ASC";

/// `list_recurring_master_events` — correctness-complete. All recurring masters
/// for occurrence expansion in the calendar view.
const RECURRING_MASTER_EVENTS_SELECT: &str =
    "SELECT id, message_id, organizer, title, description, start_ms, end_ms, tz,
            location, attendees_json, recurrence_json, color, created_at, parent_id
     FROM calendar_events
     WHERE recurrence_json IS NOT NULL AND parent_id IS NULL
     ORDER BY start_ms ASC";

/// `list_recurring_master_events_before` — bounded API read probe. The caller
/// passes `budget + 1` and fails closed if the extra row exists, so this LIMIT
/// does not silently hide recurring series.
const RECURRING_MASTER_EVENTS_BEFORE_SELECT: &str =
    "SELECT id, message_id, organizer, title, description, start_ms, end_ms, tz,
            location, attendees_json, recurrence_json, color, created_at, parent_id
     FROM calendar_events
     WHERE recurrence_json IS NOT NULL AND parent_id IS NULL AND start_ms < $1
     ORDER BY start_ms ASC
     LIMIT $2";

/// `list_calendar_exceptions_in_range` — correctness-complete. Exceptions
/// suppress expanded occurrences; range-scoped, must be complete in range.
const CALENDAR_EXCEPTIONS_IN_RANGE_SELECT: &str =
    "SELECT id, message_id, organizer, title, description, start_ms, end_ms, tz,
            location, attendees_json, recurrence_json, color, created_at, parent_id
     FROM calendar_events
     WHERE parent_id IS NOT NULL AND start_ms < $2 AND end_ms > $1
     ORDER BY start_ms ASC";

/// `list_fiat_rate_snapshots` — READ-SURFACE, range-scoped. Bounded by the
/// caller's `[from_date, to_date]` window. Must return every row inside the
/// window — no bare `LIMIT`.
const FIAT_RATE_SNAPSHOTS_SELECT: &str =
    "SELECT date, currency, rate, source, created_at
     FROM fiat_rate_snapshots
     WHERE date >= $1 AND date <= $2
     ORDER BY date DESC, currency ASC";

/// `list_operator_hosting_contracts` — AUTHORITY (money-path). The daily payment
/// task iterates every contract; a cap silently skips paying tenants. If a
/// memory bound is ever needed it MUST be streaming/chunked, never a bare
/// `LIMIT`.
const OPERATOR_HOSTING_CONTRACTS_SELECT: &str =
    "SELECT id, tenant_pubkey, operator_pubkey, sats_per_day, started_at, last_paid_at, state
     FROM operator_hosting_contracts
     ORDER BY started_at ASC";

/// `list_operator_hosting_payments` — READ-SURFACE, scoped to one contract.
const OPERATOR_HOSTING_PAYMENTS_SELECT: &str =
    "SELECT payment_hash, contract_id, tenant_pubkey, operator_pubkey, amount_msat,
            paid_at, direction, preimage, memo
     FROM operator_hosting_payments
     WHERE contract_id = $1
     ORDER BY paid_at DESC";
/// Read a `TIMESTAMPTZ` column into an RFC 3339 string field (`Peer::last_seen`,
/// `Room::created_at`): UTC with microseconds, the full precision Postgres
/// stores. NULL stays NULL. Writes to these columns cast the bound text with
/// `::timestamptz`.
macro_rules! utc_rfc3339 {
    ($column:literal) => {
        concat!(
            "to_char(",
            $column,
            " AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')"
        )
    };
}

/// Peer-listing query for the Postgres backend. Returns ALL peers — deliberately
/// **no `LIMIT`** (DBH1), mirroring the SQLite backend. The `peers` table is the
/// durable gate-whitelist authority (boot-loaded via `merge_persisted_peers`) and
/// the RV-RESTORE backup source; a cap here is a Principle-2 fail-open at scale.
/// CI has no Postgres service, so this path is guarded by code symmetry with
/// SQLite plus the `dbh1_guard` string-assertion test below — not a live query.
const PEERS_SELECT: &str = concat!(
    "SELECT node_id, address, ",
    utc_rfc3339!("last_seen"),
    ", display_name, metadata_json FROM peers ORDER BY node_id"
);

impl PostgresStorage {
    async fn commit_outbox_envelope_inner(&self, op: &crate::OutboxOperation, envelope: &UkmEnvelope, previous: Option<&MessageId>, plaintext_enc: Option<&[u8]>) -> Result<bool, StorageError> {
        if op.state != "paid" || op.message_id.as_deref() != Some(envelope.id.to_hex().as_str()) || envelope.recipient != Recipient::Node(NodeId::from_hex(&op.recipient).map_err(|e| StorageError::Conversion(e.to_string()))?) {
            return Err(StorageError::Conversion("invalid paid operation binding".into()));
        }
        let table = self.operation_table(&op.operation_id).await?;
        let mut tx = self.pool.begin().await?;

        if let Some(previous) = previous {
            let current: Option<crate::OutboxOperation> = sqlx::query_as(&"SELECT operation_id, recipient, kind, request_hash, state, payment_hash, admission_payment_hash, message_id, settled_msat, readmission_msat, created_at, updated_at, last_sent_at, attempts, last_error, version, recovery, accounting_pending, recovery_compacted, held_until FROM outbox_operations WHERE operation_id = $1".replace("outbox_operations", table))
                .bind(&op.operation_id).fetch_optional(&mut *tx).await?;
            let Some(current) = current else { tx.rollback().await?; return Ok(false); };
            if !crate::outbox::validate_handover_replacement(&current, op, previous, envelope)? {
                tx.rollback().await?;
                return Ok(false);
            }
            let (rtype, rid) = recipient_to_parts(&envelope.recipient);
            let refs: Vec<String> = envelope.references.iter().map(|id| id.to_hex()).collect();
            let matches: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages m JOIN pending_deliveries p ON p.message_id = m.id WHERE m.id = $1 AND m.sender = $2 AND m.kind = $3 AND m.recipient_type = $4 AND m.recipient_id = $5 AND m.payment_hash = $6 AND m.preimage = $7 AND m.amount_msat = $8 AND m.nonce = $9 AND m.references_json = $10 AND p.recipient_id = $11 AND p.dispatched = 1 AND p.state != 'failed_paid' AND p.rejection_reason = $12")
                .bind(previous.to_hex()).bind(envelope.sender.to_hex()).bind(i64::from(envelope.kind))
                .bind(rtype).bind(&rid).bind(hex::encode(envelope.payment_proof.payment_hash))
                .bind(hex::encode(envelope.payment_proof.preimage)).bind(op.settled_msat)
                .bind(hex::encode(envelope.nonce.as_bytes()))
                .bind(serde_json::to_string(&refs).map_err(|e| StorageError::Serialization(e.to_string()))?)
                .bind(&op.recipient).bind(&current.last_error).fetch_one(&mut *tx).await?;
            if matches != 1 {
                return Err(StorageError::Conversion("deferred envelope binding changed".into()));
            }
            // Remove the old dispatch authority before publishing a new ID. A
            // concurrent old ACK either wins the operation CAS or has no row.
            sqlx::query("DELETE FROM pending_deliveries WHERE message_id = $1 AND recipient_id = $2")
                .bind(previous.to_hex()).bind(&op.recipient).execute(&mut *tx).await?;
        }
        let changed = sqlx::query(&"UPDATE outbox_operations SET state = $1, payment_hash = $2, admission_payment_hash = $3, message_id = $4, settled_msat = $5, readmission_msat = $6, updated_at = $7, last_sent_at = $8, attempts = $9, last_error = $10, recovery = $11, accounting_pending = $12, recovery_compacted = $13, version = version + 1 WHERE operation_id = $14 AND version = $15".replace("outbox_operations", table))
            .bind(&op.state)
            .bind(&op.payment_hash)
            .bind(&op.admission_payment_hash)
            .bind(&op.message_id)
            .bind(op.settled_msat)
            .bind(op.readmission_msat)
            .bind(op.updated_at)
            .bind(op.last_sent_at)
            .bind(op.attempts)
            .bind(&op.last_error)
            .bind(&op.recovery)
            .bind(op.accounting_pending)
            .bind(op.recovery_compacted)
            .bind(&op.operation_id).bind(op.version)
            .execute(&mut *tx).await?.rows_affected() == 1;
        if !changed { tx.rollback().await?; return Ok(false); }
        if table == "relay_client_operations" {
            sqlx::query("UPDATE outbox_operations SET message_id = $1, recipient = $2 WHERE operation_id = $3 AND last_error = 'relay_client_journal'")
                .bind(&op.message_id).bind(&op.recipient).bind(&op.operation_id).execute(&mut *tx).await?;
        }
        let id = envelope.id.to_hex();
        let kind = i64::from(envelope.kind);
        let sender = envelope.sender.to_hex();
        let (rtype, rid) = recipient_to_parts(&envelope.recipient);
        let ts = i64::try_from(envelope.timestamp)
            .map_err(|_| StorageError::Conversion(format!("timestamp overflows i64: {}", envelope.timestamp)))?;
        let ciphertext = &envelope.ciphertext;
        let ph = hex::encode(envelope.payment_proof.payment_hash);
        let pi = hex::encode(envelope.payment_proof.preimage);
        let amt = i64::try_from(envelope.payment_proof.amount_msat)
            .map_err(|_| StorageError::Conversion(format!("amount_msat overflows i64: {}", envelope.payment_proof.amount_msat)))?;
        let sig = hex::encode(envelope.signature.as_bytes());
        let nonce = hex::encode(envelope.nonce.as_bytes());
        let refs: Vec<String> = envelope.references.iter().map(|r| r.to_hex()).collect();
        let refs_json =
            serde_json::to_string(&refs).map_err(|e| StorageError::Serialization(e.to_string()))?;

        sqlx::query(
            "INSERT INTO messages (id, kind, sender, recipient_type, recipient_id, timestamp_ms, \
             ciphertext, payment_hash, preimage, amount_msat, signature, nonce, references_json, plaintext_enc) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
        )
        .bind(&id)
        .bind(kind)
        .bind(&sender)
        .bind(rtype)
        .bind(&rid)
        .bind(ts)
        .bind(ciphertext)
        .bind(&ph)
        .bind(&pi)
        .bind(amt)
        .bind(&sig)
        .bind(&nonce)
        .bind(&refs_json)
        .bind(plaintext_enc)
        .execute(&mut *tx)
        .await?;

        sqlx::query("INSERT INTO pending_deliveries (message_id, recipient_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(envelope.id.to_hex()).bind(&op.recipient).execute(&mut *tx).await?;
        if let Some(previous) = previous {
            sqlx::query("DELETE FROM messages WHERE id = $1 AND sender = $2")
                .bind(previous.to_hex()).bind(&sender).execute(&mut *tx).await?;
        }
        // A paid web request binds its reply in the same transaction as its
        // envelope: no crash window between "paid and queued" and "reply bindable".
        if let Some(row) = crate::outstanding_web_request_row(envelope)? {
            sqlx::query("INSERT INTO outstanding_web_requests (payment_hash, request_id, peer, expected_reply_kind, expires_at_ms) VALUES ($1, $2, $3, $4, $5) ON CONFLICT(payment_hash) DO UPDATE SET request_id = excluded.request_id, peer = excluded.peer, expected_reply_kind = excluded.expected_reply_kind, expires_at_ms = excluded.expires_at_ms")
                .bind(row.payment_hash).bind(row.request_id).bind(row.peer).bind(row.expected_reply_kind).bind(row.expires_at_ms)
                .execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

}

impl PostgresStorage {
    /// `require_hold`: a held kind (call signal, candidate room chat,
    /// calendar) is accepted fresh only while its admission hold exists. The
    /// hold row is locked first, before the paid-identity advisory lock, the
    /// same hold-first order as the hold sweep, the withdrawal and the
    /// calendar admission. Only `readable` acceptance may require the hold.
    async fn accept_paid_envelope_inner(&self, envelope: &UkmEnvelope, readable: bool, require_hold: bool) -> Result<Option<crate::PaidAcceptance>, StorageError> {
        use crate::PaidAcceptance::*;
        let id = envelope.id.to_hex();
        let kind = i64::from(envelope.kind);
        let sender = envelope.sender.to_hex();
        let (rtype, rid) = recipient_to_parts(&envelope.recipient);
        let ts = i64::try_from(envelope.timestamp)
            .map_err(|_| StorageError::Conversion(format!("timestamp overflows i64: {}", envelope.timestamp)))?;
        let ciphertext = &envelope.ciphertext;
        let ph = hex::encode(envelope.payment_proof.payment_hash);
        let pi = hex::encode(envelope.payment_proof.preimage);
        let amt = i64::try_from(envelope.payment_proof.amount_msat)
            .map_err(|_| StorageError::Conversion(format!("amount_msat overflows i64: {}", envelope.payment_proof.amount_msat)))?;
        let sig = hex::encode(envelope.signature.as_bytes());
        let nonce = hex::encode(envelope.nonce.as_bytes());
        let refs: Vec<String> = envelope.references.iter().map(|r| r.to_hex()).collect();
        let refs_json =
            serde_json::to_string(&refs).map_err(|e| StorageError::Serialization(e.to_string()))?;

        let mut tx = self.pool.begin().await?;
        // Hold-first lock order, shared with the sweep, the withdrawal and the
        // calendar admission; none of them takes the advisory lock below.
        let hold_locked = if require_hold {
            sqlx::query_as::<_, (String,)>("SELECT message_id FROM call_admission_hold WHERE message_id = $1 FOR UPDATE")
                .bind(&id).fetch_optional(&mut *tx).await?.is_some()
        } else {
            false
        };
        // Acceptance and deferral serialize on the same paid identity.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(&ph).execute(&mut *tx).await?;
        let receipt = sqlx::query("INSERT INTO payment_receipts (payment_hash, message_id, sender) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
            .bind(&ph).bind(&id).bind(&sender).execute(&mut *tx).await?;
        let deferred: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM envelope_deferrals WHERE message_id = $1 AND sender = $2 AND payment_hash = $3 AND expires_at_ms > $4)")
            .bind(&id).bind(&sender).bind(&ph).bind(crate::traits::deferral_now_ms()).fetch_one(&mut *tx).await?;
        if deferred {
            tx.rollback().await?;
            return Err(StorageError::Conversion("envelope deferred for session recovery".into()));
        }
        let healing = receipt.rows_affected() == 0;
        if healing {
            // Serialize legacy healers on the receipt binding (SQLite already
            // holds the writer lock from the INSERT above).
            let binding: (String, String, i32) = sqlx::query_as("SELECT message_id, sender, accepted FROM payment_receipts WHERE payment_hash = $1 FOR UPDATE")
                .bind(&ph).fetch_one(&mut *tx).await?;
            if binding.0 != id || binding.1 != sender {
                tx.rollback().await?;
                return Ok(Some(PaymentReused));
            }
            // The same envelope, refused and withdrawn by the application: its
            // sender is told so again, never that its proof belongs to another.
            if binding.2 == -1 {
                tx.rollback().await?;
                return Ok(Some(Withdrawn));
            }
            // Receipt metadata is independent of retained message content and
            // excludes only the timestamp/signature wrapper refreshed on retry.
            let durable: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM payment_receipts WHERE payment_hash = $1 AND message_id = $2 AND sender = $3 AND accepted = 1 AND kind = $4 AND recipient_type = $5 AND recipient_id = $6 AND preimage = $7 AND amount_msat = $8 AND nonce = $9 AND references_json = $10")
                .bind(&ph).bind(&id).bind(&sender).bind(kind).bind(rtype).bind(&rid)
                .bind(&pi).bind(amt).bind(&nonce).bind(&refs_json)
                .fetch_one(&mut *tx).await?;
            if durable == 1 {
                tx.rollback().await?;
                return Ok(Some(AlreadyAccepted));
            }
            let matched: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM payment_receipts r JOIN messages m ON m.id = r.message_id WHERE r.accepted IN (0, 1) AND r.payment_hash = $1 AND r.message_id = $2 AND r.sender = $3 AND m.sender = r.sender AND m.kind = $4 AND m.recipient_type = $5 AND m.recipient_id = $6 AND m.payment_hash = r.payment_hash AND m.preimage = $7 AND m.amount_msat = $8 AND m.nonce = $9 AND m.references_json = $10")
                .bind(&ph).bind(&id).bind(&sender).bind(kind).bind(rtype).bind(&rid)
                .bind(&pi).bind(amt).bind(&nonce).bind(&refs_json)
                .fetch_one(&mut *tx).await?;
            if matched == 1 {
                sqlx::query("UPDATE payment_receipts SET accepted = 1, kind = $1, recipient_type = $2, recipient_id = $3, preimage = $4, amount_msat = $5, nonce = $6, references_json = $7 WHERE payment_hash = $8")
                    .bind(kind).bind(rtype).bind(&rid).bind(&pi).bind(amt).bind(&nonce).bind(&refs_json).bind(&ph).execute(&mut *tx).await?;
                tx.commit().await?;
                return Ok(Some(AlreadyAccepted));
            }
            let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE id = $1")
                .bind(&id).fetch_one(&mut *tx).await?;
            if exists != 0 || binding.2 != 0 {
                tx.rollback().await?;
                return Ok(Some(PaymentReused));
            }
            // Full gate validation precedes this transaction. The receipt
            // binds this paid identity; repair only its missing message row.
        }
        let inserted = sqlx::query("INSERT INTO nonces (nonce_hex, sender) VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(&nonce).bind(&sender).execute(&mut *tx).await?;
        if inserted.rows_affected() == 0 {
            let owner: String = sqlx::query_scalar("SELECT sender FROM nonces WHERE nonce_hex = $1")
                .bind(&nonce).fetch_one(&mut *tx).await?;
            if !healing || owner != sender {
                tx.rollback().await?;
                return Ok(Some(NonceReused));
            }
        }
        if !readable {
            // Classify the existing receipt/nonce using the same transaction as
            // acceptance, but leave fresh and resumable legacy proofs untouched.
            // This also rolls back speculative receipt and nonce inserts.
            tx.rollback().await?;
            return Ok(None);
        }
        // A held kind is accepted fresh only under its admission hold: the hold
        // sweep may have withdrawn an expired or inherited hold between the hold
        // and this acceptance, and an unheld acceptance would never be admitted
        // yet be replay-acknowledged. The hold row was locked first, above.
        if require_hold && !hold_locked {
            tx.rollback().await?;
            return Err(StorageError::NotFound(format!("admission hold for {id}")));
        }
        sqlx::query(
            "INSERT INTO messages (id, kind, sender, recipient_type, recipient_id, timestamp_ms, \
             ciphertext, payment_hash, preimage, amount_msat, signature, nonce, references_json) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(&id)
        .bind(kind)
        .bind(&sender)
        .bind(rtype)
        .bind(&rid)
        .bind(ts)
        .bind(ciphertext)
        .bind(&ph)
        .bind(&pi)
        .bind(amt)
        .bind(&sig)
        .bind(&nonce)
        .bind(&refs_json)
        .execute(&mut *tx)
        .await?;

        sqlx::query("UPDATE payment_receipts SET accepted = 1, kind = $1, recipient_type = $2, recipient_id = $3, preimage = $4, amount_msat = $5, nonce = $6, references_json = $7 WHERE payment_hash = $8")
            .bind(kind).bind(rtype).bind(&rid).bind(&pi).bind(amt).bind(&nonce).bind(&refs_json).bind(&ph).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM envelope_deferrals WHERE payment_hash = $1")
            .bind(&ph).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(Some(Accepted))
    }

}

#[async_trait]
impl Storage for PostgresStorage {
    async fn init_relay_client(&self) -> Result<(), StorageError> {
        let mut tx = self.pool.begin().await?;
        sqlx::Executor::execute(&mut *tx, include_str!("relay_client_postgres.sql")).await?;
        sqlx::query("UPDATE relay_client_operations SET state = 'acked', version = version + 1 WHERE state IN ('paid', 'sent', 'rejected_retryable', 'deposited', 'paid_not_confirmed') AND EXISTS (SELECT 1 FROM outbox_operations f WHERE f.operation_id = relay_client_operations.operation_id AND f.last_error = 'relay_client_journal' AND f.state = 'acked')")
            .execute(&mut *tx).await?;
        tx.commit().await?;
        self.relay_client_ready
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    async fn move_outbox_to_relay(
        &self,
        op: &crate::OutboxOperation,
    ) -> Result<bool, StorageError> {
        if !self
            .relay_client_ready
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(StorageError::Unsupported(
                "relay client storage is disabled".into(),
            ));
        }
        if self.operation_table(&op.operation_id).await? == "relay_client_operations" {
            return Ok(true);
        }
        let mut tx = self.pool.begin().await?;
        let version: Option<i64> = sqlx::query_scalar(
            "SELECT version FROM outbox_operations WHERE operation_id = $1 FOR UPDATE",
        )
        .bind(&op.operation_id)
        .fetch_optional(&mut *tx)
        .await?;
        if version != Some(op.version) {
            tx.rollback().await?;
            return Ok(false);
        }
        let inserted = sqlx::query("INSERT INTO relay_client_operations SELECT * FROM outbox_operations WHERE operation_id = $1 AND version = $2 ON CONFLICT(operation_id) DO NOTHING")
            .bind(&op.operation_id).bind(op.version).execute(&mut *tx).await?.rows_affected() == 1;
        if inserted {
            sqlx::query("UPDATE outbox_operations SET state = 'abandoned', last_error = 'relay_client_journal', recovery = ''::bytea, accounting_pending = FALSE, recovery_compacted = TRUE, version = version + 1 WHERE operation_id = $1 AND version = $2")
                .bind(&op.operation_id).bind(op.version).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(inserted)
    }

    async fn record_upgrade_rows(&self, table: crate::record_upgrade::RecordTable, after: Option<&str>, limit: u32) -> Result<Vec<crate::record_upgrade::RecordRow>, StorageError> {
        crate::record_upgrade::postgres::rows(&self.pool, table, after, limit).await
    }
    async fn record_upgrade_row(&self, table: crate::record_upgrade::RecordTable, id: &str) -> Result<Option<crate::record_upgrade::RecordRow>, StorageError> {
        crate::record_upgrade::postgres::row(&self.pool, table, id).await
    }
    async fn record_upgrade_replace(&self, table: crate::record_upgrade::RecordTable, old: &crate::record_upgrade::RecordRow, new: &crate::record_upgrade::RecordRow) -> Result<bool, StorageError> {
        crate::record_upgrade::postgres::replace(&self.pool, table, old, new).await
    }

    async fn starter_request_get(&self, id: &str) -> Result<Option<crate::starter_request::StarterRequest>, StorageError> {
        crate::starter_request::postgres::get(&self.pool, id).await
    }

    async fn starter_request_current(&self) -> Result<Option<crate::starter_request::StarterRequest>, StorageError> {
        crate::starter_request::postgres::current(&self.pool).await
    }

    async fn starter_request_create(&self, r: &crate::starter_request::StarterRequest) -> Result<(crate::starter_request::StarterRequest, bool), StorageError> {
        crate::starter_request::postgres::create(&self.pool, r).await
    }

    async fn starter_request_adopt(&self, r: &crate::starter_request::StarterRequest) -> Result<crate::starter_request::StarterRequest, StorageError> {
        crate::starter_request::postgres::adopt(&self.pool, r).await
    }

    async fn starter_request_rearm(&self, id: &str) -> Result<(), StorageError> {
        crate::starter_request::postgres::rearm(&self.pool,id).await
    }

    async fn starter_request_save(&self, r: &crate::starter_request::StarterRequest) -> Result<(), StorageError> {
        crate::starter_request::postgres::save(&self.pool, r).await
    }

    async fn starter_request_retry(&self, id: &str, now: i64) -> Result<crate::starter_request::StarterRequest, StorageError> {
        crate::starter_request::postgres::retry(&self.pool, id, now).await
    }

    async fn record_outbox_sent(&self, id: &MessageId, peer: &NodeId) -> Result<(), StorageError> {
        for table in self.operation_tables() {
            let sql = "UPDATE outbox_operations SET state = 'sent', last_sent_at = CAST(EXTRACT(EPOCH FROM NOW()) * 1000 AS BIGINT), updated_at = CAST(EXTRACT(EPOCH FROM NOW()) * 1000 AS BIGINT), version = version + 1 WHERE message_id = $1 AND recipient = $2 AND state IN ('paid', 'sent')".replace("outbox_operations", table);
            sqlx::query(&sql)
            .bind(id.to_hex()).bind(peer.to_hex()).execute(&self.pool).await?;
        }
        Ok(())
    }

    async fn insert_outbox_operation(&self, op: &crate::OutboxOperation) -> Result<bool, StorageError> {
        let relay = self.relay_client_ready.load(std::sync::atomic::Ordering::Acquire)
            && (600..=605).contains(&op.kind);
        let mut fence = op.clone();
        if relay {
            fence.state = "abandoned".into();
            fence.last_error = Some("relay_client_journal".into());
            fence.recovery.clear();
            fence.accounting_pending = false;
            fence.recovery_compacted = true;
        }
        let mut tx = self.pool.begin().await?;
        let inserted = sqlx::query("INSERT INTO outbox_operations (operation_id, recipient, kind, request_hash, state, payment_hash, admission_payment_hash, message_id, settled_msat, readmission_msat, created_at, updated_at, last_sent_at, attempts, last_error, version, recovery, accounting_pending, recovery_compacted, held_until) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20) ON CONFLICT(operation_id) DO NOTHING")
            .bind(&fence.operation_id)
            .bind(&fence.recipient)
            .bind(fence.kind)
            .bind(&fence.request_hash)
            .bind(&fence.state)
            .bind(&fence.payment_hash)
            .bind(&fence.admission_payment_hash)
            .bind(&fence.message_id)
            .bind(fence.settled_msat)
            .bind(fence.readmission_msat)
            .bind(fence.created_at)
            .bind(fence.updated_at)
            .bind(fence.last_sent_at)
            .bind(fence.attempts)
            .bind(&fence.last_error)
            .bind(fence.version)
            .bind(&fence.recovery)
            .bind(fence.accounting_pending)
            .bind(fence.recovery_compacted)
            .bind(fence.held_until)
            .execute(&mut *tx).await?.rows_affected() == 1;
        if inserted && relay {
            sqlx::query(&"INSERT INTO outbox_operations (operation_id, recipient, kind, request_hash, state, payment_hash, admission_payment_hash, message_id, settled_msat, readmission_msat, created_at, updated_at, last_sent_at, attempts, last_error, version, recovery, accounting_pending, recovery_compacted, held_until) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20) ON CONFLICT(operation_id) DO NOTHING".replace("outbox_operations", "relay_client_operations"))
            .bind(&op.operation_id)
            .bind(&op.recipient)
            .bind(op.kind)
            .bind(&op.request_hash)
            .bind(&op.state)
            .bind(&op.payment_hash)
            .bind(&op.admission_payment_hash)
            .bind(&op.message_id)
            .bind(op.settled_msat)
            .bind(op.readmission_msat)
            .bind(op.created_at)
            .bind(op.updated_at)
            .bind(op.last_sent_at)
            .bind(op.attempts)
            .bind(&op.last_error)
            .bind(op.version)
            .bind(&op.recovery)
            .bind(op.accounting_pending)
            .bind(op.recovery_compacted)
            .bind(op.held_until)
            .execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(inserted)
    }
    async fn update_outbox_operation(&self, op: &crate::OutboxOperation) -> Result<bool, StorageError> {
        let table = self.operation_table(&op.operation_id).await?;
        Ok(sqlx::query(&"UPDATE outbox_operations SET state = $1, payment_hash = $2, admission_payment_hash = $3, message_id = $4, settled_msat = $5, readmission_msat = $6, updated_at = $7, last_sent_at = $8, attempts = $9, last_error = $10, recovery = $11, accounting_pending = $12, recovery_compacted = $13, version = version + 1 WHERE operation_id = $14 AND version = $15".replace("outbox_operations", table))
            .bind(&op.state)
            .bind(&op.payment_hash)
            .bind(&op.admission_payment_hash)
            .bind(&op.message_id)
            .bind(op.settled_msat)
            .bind(op.readmission_msat)
            .bind(op.updated_at)
            .bind(op.last_sent_at)
            .bind(op.attempts)
            .bind(&op.last_error)
            .bind(&op.recovery)
            .bind(op.accounting_pending)
            .bind(op.recovery_compacted)
            .bind(&op.operation_id).bind(op.version)
            .execute(&self.pool).await?.rows_affected() == 1)
    }

    async fn get_outbox_operation(&self, id: &str) -> Result<Option<crate::OutboxOperation>, StorageError> {
        for table in self.operation_tables() {
            let op: Option<crate::OutboxOperation> = sqlx::query_as(&"SELECT operation_id, recipient, kind, request_hash, state, payment_hash, admission_payment_hash, message_id, settled_msat, readmission_msat, created_at, updated_at, last_sent_at, attempts, last_error, version, recovery, accounting_pending, recovery_compacted, held_until FROM outbox_operations WHERE operation_id = $1".replace("outbox_operations", table))
                .bind(id).fetch_optional(&self.pool).await?;
            if *table == "outbox_operations"
                && op.as_ref().is_some_and(|op| {
                    op.recovery_compacted
                        && op.recovery.is_empty()
                        && matches!(op.state.as_str(), "abandoned" | "acked")
                        && op.last_error.as_deref() == Some("relay_client_journal")
                })
            {
                return Err(StorageError::Unsupported("operation belongs to the relay client journal; enable the relay client to recover it".into()));
            }
            if op.is_some() {
                return Ok(op);
            }
        }
        Ok(None)
    }
    async fn get_outbox_operation_by_message(&self, id: &MessageId) -> Result<Option<crate::OutboxOperation>, StorageError> {
        for table in self.operation_tables() {
            let op: Option<crate::OutboxOperation> = sqlx::query_as(&"SELECT operation_id, recipient, kind, request_hash, state, payment_hash, admission_payment_hash, message_id, settled_msat, readmission_msat, created_at, updated_at, last_sent_at, attempts, last_error, version, recovery, accounting_pending, recovery_compacted, held_until FROM outbox_operations WHERE message_id = $1".replace("outbox_operations", table))
                .bind(id.to_hex()).fetch_optional(&self.pool).await?;
            if *table == "outbox_operations"
                && op.as_ref().is_some_and(|op| {
                    op.recovery_compacted
                        && op.recovery.is_empty()
                        && matches!(op.state.as_str(), "abandoned" | "acked")
                        && op.last_error.as_deref() == Some("relay_client_journal")
                })
            {
                return Err(StorageError::Unsupported("operation belongs to the relay client journal; enable the relay client to recover it".into()));
            }
            if op.is_some() {
                return Ok(op);
            }
        }
        Ok(None)
    }
    async fn starter_update(&self, update: crate::starter::StarterUpdate, now: Option<i64>) -> Result<crate::starter::StarterOutcome, StorageError> {
        crate::starter::postgres::update(&self.pool, update, now).await
    }
    async fn starter_grants(&self) -> Result<Vec<crate::starter::StarterGrant>, StorageError> {
        crate::starter::postgres::grants(&self.pool).await
    }
    async fn starter_query(
        &self,
        query: crate::starter::StarterQuery,
    ) -> Result<Vec<crate::starter::StarterGrant>, StorageError> {
        crate::starter::postgres::query(&self.pool, query).await
    }
    async fn starter_has_served_invite(&self, peer: &[u8; 32]) -> Result<bool, StorageError> {
        crate::starter::postgres::has_served_invite(&self.pool, peer).await
    }
    async fn starter_counters(&self) -> Result<crate::starter::StarterCounters, StorageError> {
        crate::starter::postgres::counters(&self.pool).await
    }
    async fn insert_channel_open_operation(&self, op: &crate::ChannelOpenOperation) -> Result<bool, StorageError> {
        Ok(sqlx::query("INSERT INTO channel_open_operations (operation_id, request_hash, state, request, result, last_error, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT(operation_id) DO NOTHING")
            .bind(&op.operation_id)
            .bind(&op.request_hash)
            .bind(&op.state)
            .bind(&op.request)
            .bind(&op.result)
            .bind(&op.last_error)
            .bind(op.created_at)
            .bind(op.updated_at)
            .execute(&self.pool).await?.rows_affected() == 1)
    }
    async fn get_channel_open_operation(&self, id: &str) -> Result<Option<crate::ChannelOpenOperation>, StorageError> {
        Ok(sqlx::query_as("SELECT operation_id, request_hash, state, request, result, last_error, created_at, updated_at FROM channel_open_operations WHERE operation_id = $1").bind(id).fetch_optional(&self.pool).await?)
    }
    async fn resolve_channel_open_operation(&self, id: &str, state: &str, result: Option<&[u8]>, last_error: Option<&str>) -> Result<bool, StorageError> {
        Ok(sqlx::query("UPDATE channel_open_operations SET state = $1, result = $2, last_error = $3, updated_at = $4 WHERE operation_id = $5 AND state = 'pending'")
            .bind(state)
            .bind(result)
            .bind(last_error)
            .bind(chrono::Utc::now().timestamp_millis())
            .bind(id)
            .execute(&self.pool).await?.rows_affected() == 1)
    }
    async fn record_channel_open_outcome(&self, expected: &crate::ChannelOpenOperation, state: &str, result: Option<&[u8]>, last_error: Option<&str>) -> Result<bool, StorageError> {
        if expected.state == crate::channel_open::CHANNEL_OPEN_OPENED {
            return Ok(false);
        }
        let changed = sqlx::query("UPDATE channel_open_operations SET state = $1, result = $2, last_error = $3, updated_at = $4 WHERE operation_id = $5 AND request_hash = $6 AND created_at = $7 AND state = $8")
            .bind(state).bind(result).bind(last_error).bind(chrono::Utc::now().timestamp_millis())
            .bind(&expected.operation_id).bind(&expected.request_hash).bind(expected.created_at).bind(&expected.state)
            .execute(&self.pool).await?.rows_affected();
        Ok(changed == 1)
    }
    async fn delete_pending_channel_open_operation(&self, id: &str) -> Result<bool, StorageError> {
        Ok(sqlx::query("DELETE FROM channel_open_operations WHERE operation_id = $1 AND state = 'pending'")
            .bind(id)
            .execute(&self.pool).await?.rows_affected() == 1)
    }
    async fn list_recoverable_operations(&self) -> Result<Vec<crate::OutboxOperation>, StorageError> {
        let mut rows: Vec<crate::OutboxOperation> = Vec::new();
        for table in self.operation_tables() {
            let sql = "SELECT operation_id, recipient, kind, request_hash, state, payment_hash, admission_payment_hash, message_id, settled_msat, readmission_msat, created_at, updated_at, last_sent_at, attempts, last_error, version, recovery, accounting_pending, recovery_compacted, held_until FROM outbox_operations WHERE (accounting_pending = TRUE OR state IN ('paying', 'payment_unknown', 'paid', 'sent', 'rejected_retryable')) ORDER BY created_at".replace("outbox_operations", table);
            rows.extend(sqlx::query_as(&sql).fetch_all(&self.pool).await?);
        }
        rows.sort_by_key(|op| op.created_at);
        Ok(rows)
    }
    async fn list_failed_prepared_operations(&self) -> Result<Vec<crate::OutboxOperation>, StorageError> {
        let mut rows: Vec<crate::OutboxOperation> = Vec::new();
        for table in self.operation_tables() {
            let sql = "SELECT operation_id, recipient, kind, request_hash, state, payment_hash, admission_payment_hash, message_id, settled_msat, readmission_msat, created_at, updated_at, last_sent_at, attempts, last_error, version, recovery, accounting_pending, recovery_compacted, held_until FROM outbox_operations WHERE state = 'prepared' AND last_error IS NOT NULL ORDER BY created_at".replace("outbox_operations", table);
            rows.extend(sqlx::query_as(&sql).fetch_all(&self.pool).await?);
        }
        rows.sort_by_key(|op| op.created_at);
        Ok(rows)
    }
    async fn list_held_operations(&self) -> Result<Vec<crate::OutboxOperation>, StorageError> {
        Ok(sqlx::query_as("SELECT operation_id, recipient, kind, request_hash, state, payment_hash, admission_payment_hash, message_id, settled_msat, readmission_msat, created_at, updated_at, last_sent_at, attempts, last_error, version, recovery, accounting_pending, recovery_compacted, held_until FROM outbox_operations WHERE state = 'held' ORDER BY held_until").fetch_all(&self.pool).await?)
    }
    async fn reserve_relay_control(
        &self,
        id: &str,
        amount: u64,
        per_control: u64,
        daily: u64,
        now_ms: i64,
    ) -> Result<crate::RelayControlReservation, StorageError> {
        use crate::RelayControlReservation as Reserved;
        if !self
            .relay_client_ready
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(StorageError::Unsupported(
                "relay client storage is disabled".into(),
            ));
        }
        let mut tx = self.pool.begin().await?;
        // Take the singleton's write lock before reading the rolling sum. Both
        // backends serialize competing controls, including other connections.
        sqlx::query("UPDATE relay_client_control_budget SET refused_over_cap_count = refused_over_cap_count WHERE id = 1")
            .execute(&mut *tx).await?;
        let previous: Option<i64> = sqlx::query_scalar(
            "SELECT amount_msat FROM relay_client_control_spend WHERE operation_id = $1",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(previous) = previous {
            if u64::try_from(previous).ok() != Some(amount) {
                return Err(StorageError::Conversion(
                    "relay control reservation terms changed".into(),
                ));
            }
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM relay_client_operations WHERE operation_id = $1)",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            if exists {
                tx.commit().await?;
                return Ok(Reserved::Accepted);
            }
            // No journal row means no payment could have started. Renew the
            // orphan only under today's limits and rolling window.
            sqlx::query("DELETE FROM relay_client_control_spend WHERE operation_id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        let cutoff = now_ms.saturating_sub(24 * 60 * 60 * 1000);
        let spent: i64 = sqlx::query_scalar("SELECT CAST(COALESCE(SUM(amount_msat), 0) AS BIGINT) FROM relay_client_control_spend s WHERE reserved_at > $1 OR EXISTS (SELECT 1 FROM relay_client_operations o WHERE o.operation_id = s.operation_id AND (o.state IN ('paying', 'payment_unknown') OR o.accounting_pending = TRUE))")
            .bind(cutoff).fetch_one(&mut *tx).await?;
        let result = if amount > per_control || amount > i64::MAX as u64 {
            Reserved::PerControlCap
        } else if u128::from(spent.max(0) as u64) + u128::from(amount) > u128::from(daily) {
            Reserved::DailyCap
        } else {
            Reserved::Accepted
        };
        if result == Reserved::Accepted {
            sqlx::query("INSERT INTO relay_client_control_spend(operation_id, amount_msat, reserved_at) VALUES($1, $2, $3)")
                .bind(id).bind(amount as i64).bind(now_ms).execute(&mut *tx).await?;
        } else {
            sqlx::query("UPDATE relay_client_control_budget SET refused_over_cap_count = refused_over_cap_count + 1 WHERE id = 1")
                .execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(result)
    }

    async fn relay_control_refused_over_cap_count(&self) -> Result<u64, StorageError> {
        if !self
            .relay_client_ready
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(0);
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT refused_over_cap_count FROM relay_client_control_budget WHERE id = 1",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(count.max(0) as u64)
    }

    async fn relay_paid_not_confirmed_count(&self) -> Result<u64, StorageError> {
        if !self
            .relay_client_ready
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(0);
        }
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM relay_client_unconfirmed")
            .fetch_one(&self.pool)
            .await?;
        Ok(count.max(0) as u64)
    }

    async fn count_held_operations(&self, recipient: Option<&str>) -> Result<u64, StorageError> {
        let count: i64 = match recipient {
            Some(recipient) => sqlx::query_scalar("SELECT COUNT(*) FROM outbox_operations WHERE state = 'held' AND recipient = $1").bind(recipient).fetch_one(&self.pool).await?,
            None => sqlx::query_scalar("SELECT COUNT(*) FROM outbox_operations WHERE state = 'held'").fetch_one(&self.pool).await?,
        };
        Ok(u64::try_from(count).unwrap_or(0))
    }
    async fn has_settled_delivery_to(&self, recipient: &str) -> Result<bool, StorageError> {
        for table in self.operation_tables() {
            if sqlx::query_scalar::<_, i64>(&"SELECT COUNT(*) FROM outbox_operations WHERE recipient = $1 AND state = 'acked' AND settled_msat > 0 AND payment_hash IS NOT NULL".replace("outbox_operations", table))
                .bind(recipient).fetch_one(&self.pool).await? > 0 { return Ok(true); }
        }
        Ok(false)
    }
    async fn list_compactable_operations(&self, before_ms: i64, limit: u32) -> Result<Vec<crate::OutboxOperation>, StorageError> {
        let mut rows: Vec<crate::OutboxOperation> = Vec::new();
        for table in self.operation_tables() {
            let sql = "SELECT operation_id, recipient, kind, request_hash, state, payment_hash, admission_payment_hash, message_id, settled_msat, readmission_msat, created_at, updated_at, last_sent_at, attempts, last_error, version, recovery, accounting_pending, recovery_compacted, held_until FROM outbox_operations WHERE accounting_pending = FALSE AND recovery_compacted = FALSE AND state IN ('acked', 'failed_paid', 'released', 'abandoned', 'expired_unpaid') AND updated_at < $1 ORDER BY updated_at LIMIT $2".replace("outbox_operations", table);
            let sql = if *table == "relay_client_operations" {
                sql.replace(
                    "'expired_unpaid')",
                    "'expired_unpaid', 'paid_not_confirmed')",
                )
            } else {
                sql
            };
            rows.extend(
                sqlx::query_as(&sql)
                    .bind(before_ms)
                    .bind(i64::from(limit))
                    .fetch_all(&self.pool)
                    .await?,
            );
        }
        rows.sort_by_key(|op| op.updated_at);
        rows.truncate(limit as usize);
        Ok(rows)
    }


    async fn commit_outbox_envelope(&self, op: &crate::OutboxOperation, envelope: &UkmEnvelope) -> Result<bool, StorageError> {
        self.commit_outbox_envelope_inner(op, envelope, None, None).await
    }

    async fn replace_outbox_envelope(&self, op: &crate::OutboxOperation, previous: &MessageId, envelope: &UkmEnvelope, plaintext_enc: Option<&[u8]>) -> Result<bool, StorageError> {
        self.commit_outbox_envelope_inner(op, envelope, Some(previous), plaintext_enc).await
    }

    async fn store_message(&self, envelope: &UkmEnvelope) -> Result<(), StorageError> {
        let id = envelope.id.to_hex();
        let kind = i64::from(envelope.kind);
        let sender = envelope.sender.to_hex();
        let (rtype, rid) = recipient_to_parts(&envelope.recipient);
        let ts = i64::try_from(envelope.timestamp)
            .map_err(|_| StorageError::Conversion(format!("timestamp overflows i64: {}", envelope.timestamp)))?;
        let ciphertext = &envelope.ciphertext;
        let ph = hex::encode(envelope.payment_proof.payment_hash);
        let pi = hex::encode(envelope.payment_proof.preimage);
        let amt = i64::try_from(envelope.payment_proof.amount_msat)
            .map_err(|_| StorageError::Conversion(format!("amount_msat overflows i64: {}", envelope.payment_proof.amount_msat)))?;
        let sig = hex::encode(envelope.signature.as_bytes());
        let nonce = hex::encode(envelope.nonce.as_bytes());
        let refs: Vec<String> = envelope.references.iter().map(|r| r.to_hex()).collect();
        let refs_json =
            serde_json::to_string(&refs).map_err(|e| StorageError::Serialization(e.to_string()))?;

        sqlx::query(
            "INSERT INTO messages (id, kind, sender, recipient_type, recipient_id, timestamp_ms, \
             ciphertext, payment_hash, preimage, amount_msat, signature, nonce, references_json) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(&id)
        .bind(kind)
        .bind(&sender)
        .bind(rtype)
        .bind(&rid)
        .bind(ts)
        .bind(ciphertext)
        .bind(&ph)
        .bind(&pi)
        .bind(amt)
        .bind(&sig)
        .bind(&nonce)
        .bind(&refs_json)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn record_delivery_prices(&self, sender: &NodeId, prices: &[(String, u64)], excluded_kinds: &[u16], issued_at: u64, expires_at: u64) -> Result<(), StorageError> {
        if expires_at <= issued_at || expires_at - issued_at > konsensus_core::gate::DELIVERY_PRICE_WINDOW_SECS {
            return Err(StorageError::Conversion("invalid delivery price window".into()));
        }
        let issued = i64::try_from(issued_at).map_err(|_| StorageError::Conversion("quote time overflow".into()))?;
        let expires = i64::try_from(expires_at).map_err(|_| StorageError::Conversion("quote expiry overflow".into()))?;
        let exclusions = format!(",{},", excluded_kinds.iter().map(u16::to_string).collect::<Vec<_>>().join(","));
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM delivery_price_quotes WHERE expires_at < $1").bind(issued.saturating_sub(konsensus_core::gate::DELIVERY_PRICE_WINDOW_SECS as i64)).execute(&mut *tx).await?;
        for (scope, amount) in prices {
            let amount = i64::try_from(*amount).map_err(|_| StorageError::Conversion("quote amount overflow".into()))?;
            sqlx::query("INSERT INTO delivery_price_quotes (sender, scope, amount_msat, issued_at, expires_at, excluded_kinds) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING")
                .bind(sender.to_hex()).bind(scope).bind(amount).bind(issued).bind(expires).bind(&exclusions).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn delivery_price_floor(&self, envelope: &UkmEnvelope, paid_at: u64, now: u64) -> Result<Option<u64>, StorageError> {
        // Paid-at comes from our Lightning backend, never the signed wrapper.
        if paid_at > now || now.saturating_sub(paid_at) > konsensus_core::gate::DELIVERY_PRICE_WINDOW_SECS { return Ok(None); }
        let paid = i64::try_from(paid_at).map_err(|_| StorageError::Conversion("payment time overflow".into()))?;
        let category = format!("category:{}", konsensus_core::kind::KindCategory::from_kind(envelope.kind).price_table_key());
        let amount: Option<i64> = sqlx::query_scalar("SELECT MIN(amount_msat) FROM delivery_price_quotes WHERE sender = $1 AND (scope = $2 OR (scope = $3 AND excluded_kinds NOT LIKE $4)) AND issued_at <= $5 AND expires_at >= $6")
            .bind(envelope.sender.to_hex()).bind(format!("kind:{}", envelope.kind)).bind(category).bind(format!("%,{},%", envelope.kind)).bind(paid).bind(paid)
            .fetch_one(&self.pool).await?;
        amount.map(|n| u64::try_from(n).map_err(|_| StorageError::Conversion("negative quoted price".into()))).transpose()
    }

    async fn is_paid_envelope_rejected(&self, envelope: &UkmEnvelope) -> Result<bool, StorageError> {
        let id = envelope.id.to_hex();
        let kind = i64::from(envelope.kind);
        let sender = envelope.sender.to_hex();
        let (rtype, rid) = recipient_to_parts(&envelope.recipient);
        let ph = hex::encode(envelope.payment_proof.payment_hash);
        let pi = hex::encode(envelope.payment_proof.preimage);
        let amt = i64::try_from(envelope.payment_proof.amount_msat)
            .map_err(|_| StorageError::Conversion(format!("amount_msat overflows i64: {}", envelope.payment_proof.amount_msat)))?;
        let nonce = hex::encode(envelope.nonce.as_bytes());
        let refs: Vec<String> = envelope.references.iter().map(|r| r.to_hex()).collect();
        let refs_json =
            serde_json::to_string(&refs).map_err(|e| StorageError::Serialization(e.to_string()))?;

        let durable: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM payment_receipts WHERE payment_hash = $1 AND message_id = $2 AND sender = $3 AND accepted = -1 AND kind = $4 AND recipient_type = $5 AND recipient_id = $6 AND preimage = $7 AND amount_msat = $8 AND nonce = $9 AND references_json = $10")
            .bind(&ph).bind(&id).bind(&sender).bind(kind).bind(rtype).bind(&rid)
            .bind(&pi).bind(amt).bind(&nonce).bind(&refs_json)
            .fetch_one(&self.pool).await?;
        Ok(durable == 1)
    }

    async fn call_invite_outcome(&self, envelope: &UkmEnvelope) -> Result<Option<crate::CallInviteOutcome>, StorageError> {
        if envelope.kind != konsensus_core::kind::KIND_CALL_INVITE { return Ok(None); }
        let id = envelope.id.to_hex();
        let kind = i64::from(envelope.kind);
        let sender = envelope.sender.to_hex();
        let (rtype, rid) = recipient_to_parts(&envelope.recipient);
        let ph = hex::encode(envelope.payment_proof.payment_hash);
        let pi = hex::encode(envelope.payment_proof.preimage);
        let amt = i64::try_from(envelope.payment_proof.amount_msat)
            .map_err(|_| StorageError::Conversion(format!("amount_msat overflows i64: {}", envelope.payment_proof.amount_msat)))?;
        let nonce = hex::encode(envelope.nonce.as_bytes());
        let refs: Vec<String> = envelope.references.iter().map(|r| r.to_hex()).collect();
        let refs_json =
            serde_json::to_string(&refs).map_err(|e| StorageError::Serialization(e.to_string()))?;

        let value: Option<i32> = sqlx::query_scalar("SELECT accepted FROM payment_receipts WHERE (accepted <> 1 OR message_id NOT IN (SELECT message_id FROM call_admission_hold)) AND payment_hash = $1 AND message_id = $2 AND sender = $3 AND kind = $4 AND recipient_type = $5 AND recipient_id = $6 AND preimage = $7 AND amount_msat = $8 AND nonce = $9 AND references_json = $10")
            .bind(&ph).bind(&id).bind(&sender).bind(kind).bind(rtype).bind(&rid)
            .bind(&pi).bind(amt).bind(&nonce).bind(&refs_json)
            .fetch_optional(&self.pool).await?;
        Ok(value.and_then(crate::CallInviteOutcome::from_stored))
    }

    async fn call_invite_set_outcome(&self, id: &MessageId, peer: &NodeId, outcome: crate::CallInviteOutcome) -> Result<(), StorageError> {
        sqlx::query("UPDATE payment_receipts SET accepted = $1 WHERE message_id = $2 AND sender = $3 AND kind = 400 AND accepted IN (1, -2)")
            .bind(outcome.stored()).bind(id.to_hex()).bind(peer.to_hex()).execute(&self.pool).await?;
        Ok(())
    }

    async fn call_invite_recover(&self, max: u32) -> Result<Vec<(MessageId, NodeId)>, StorageError> {
        let mut tx = self.pool.begin().await?;
        // Holds make a partial/failed startup cleanup invisible to readers.
        sqlx::query("INSERT INTO call_admission_hold (message_id, sender, held_at_ms) SELECT message_id, sender, 0 FROM payment_receipts WHERE kind = 400 AND accepted = -2 ORDER BY message_id LIMIT $1 ON CONFLICT DO NOTHING")
            .bind(i64::from(max)).execute(&mut *tx).await?;
        let done: Vec<(String, String)> = sqlx::query_as("UPDATE payment_receipts SET accepted = -3 WHERE kind = 400 AND accepted = -2 AND message_id IN (SELECT message_id FROM call_admission_hold) RETURNING message_id, sender")
            .fetch_all(&mut *tx).await?;
        sqlx::query("DELETE FROM messages WHERE id IN (SELECT r.message_id FROM payment_receipts r JOIN call_admission_hold h ON h.message_id = r.message_id WHERE r.kind = 400 AND r.accepted = -3)")
            .execute(&mut *tx).await?;
        sqlx::query("DELETE FROM call_admission_hold WHERE message_id IN (SELECT r.message_id FROM payment_receipts r JOIN call_admission_hold h ON h.message_id = r.message_id WHERE r.kind = 400 AND r.accepted = -3)")
            .execute(&mut *tx).await?;
        tx.commit().await?;
        done.iter()
            .map(|(id, sender)| Ok((MessageId::from_hex(id).map_err(|e| StorageError::Conversion(e.to_string()))?, NodeId::from_hex(sender).map_err(|e| StorageError::Conversion(e.to_string()))?)))
            .collect()
    }

    async fn is_paid_envelope_accepted(&self, envelope: &UkmEnvelope) -> Result<bool, StorageError> {
        let id = envelope.id.to_hex();
        let kind = i64::from(envelope.kind);
        let sender = envelope.sender.to_hex();
        let (rtype, rid) = recipient_to_parts(&envelope.recipient);
        let ph = hex::encode(envelope.payment_proof.payment_hash);
        let pi = hex::encode(envelope.payment_proof.preimage);
        let amt = i64::try_from(envelope.payment_proof.amount_msat)
            .map_err(|_| StorageError::Conversion(format!("amount_msat overflows i64: {}", envelope.payment_proof.amount_msat)))?;
        let nonce = hex::encode(envelope.nonce.as_bytes());
        let refs: Vec<String> = envelope.references.iter().map(|r| r.to_hex()).collect();
        let refs_json =
            serde_json::to_string(&refs).map_err(|e| StorageError::Serialization(e.to_string()))?;

        let durable: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM payment_receipts WHERE message_id NOT IN (SELECT message_id FROM call_admission_hold) AND payment_hash = $1 AND message_id = $2 AND sender = $3 AND accepted = 1 AND kind = $4 AND recipient_type = $5 AND recipient_id = $6 AND preimage = $7 AND amount_msat = $8 AND nonce = $9 AND references_json = $10")
            .bind(&ph).bind(&id).bind(&sender).bind(kind).bind(rtype).bind(&rid)
            .bind(&pi).bind(amt).bind(&nonce).bind(&refs_json)
            .fetch_one(&self.pool).await?;
        if durable == 1 { return Ok(true); }
        let matched: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM payment_receipts r JOIN messages m ON m.id = r.message_id WHERE r.accepted IN (0, 1) AND r.message_id NOT IN (SELECT message_id FROM call_admission_hold) AND r.payment_hash = $1 AND r.message_id = $2 AND r.sender = $3 AND m.sender = r.sender AND m.kind = $4 AND m.recipient_type = $5 AND m.recipient_id = $6 AND m.payment_hash = r.payment_hash AND m.preimage = $7 AND m.amount_msat = $8 AND m.nonce = $9 AND m.references_json = $10")
            .bind(&ph).bind(&id).bind(&sender).bind(kind).bind(rtype).bind(&rid)
            .bind(&pi).bind(amt).bind(&nonce).bind(&refs_json)
            .fetch_one(&self.pool).await?;
        if matched != 1 { return Ok(false); }
        // A legacy full-message match is already accepted. Preserve its binding
        // before ACK so subsequent content retention cannot erase that evidence.
        // The guarded UPDATE never inserts a message or consumes a fresh proof.
        let upgraded = sqlx::query("UPDATE payment_receipts SET accepted = 1, kind = $1, recipient_type = $2, recipient_id = $3, preimage = $4, amount_msat = $5, nonce = $6, references_json = $7 WHERE payment_hash = $8 AND message_id = $9 AND sender = $10 AND EXISTS (SELECT 1 FROM messages m WHERE m.id = payment_receipts.message_id AND m.sender = payment_receipts.sender AND m.kind = $11 AND m.recipient_type = $12 AND m.recipient_id = $13 AND m.payment_hash = payment_receipts.payment_hash AND m.preimage = $14 AND m.amount_msat = $15 AND m.nonce = $16 AND m.references_json = $17)")
            .bind(kind).bind(rtype).bind(&rid).bind(&pi).bind(amt).bind(&nonce).bind(&refs_json)
            .bind(&ph).bind(&id).bind(&sender)
            .bind(kind).bind(rtype).bind(&rid).bind(&pi).bind(amt).bind(&nonce).bind(&refs_json)
            .execute(&self.pool).await?.rows_affected();
        if upgraded != 1 {
            // A retention race is retryable, never a current-price rejection.
            return Err(StorageError::Conversion("legacy acceptance binding changed during lookup".into()));
        }
        Ok(true)
    }

    async fn defer_unreadable_envelope(&self, envelope: &UkmEnvelope) -> Result<bool, StorageError> {
        use crate::traits::{deferral_now_ms, DEFERRAL_CLEANUP_BATCH, ENVELOPE_DEFERRAL_TTL_MS, MAX_DEFERRALS_PER_PROOF, MAX_DEFERRALS_PER_SENDER};
        let id = envelope.id.to_hex();
        let sender = envelope.sender.to_hex();
        let ph = hex::encode(envelope.payment_proof.payment_hash);
        let (rtype, rid) = recipient_to_parts(&envelope.recipient);
        let amount = i64::try_from(envelope.payment_proof.amount_msat)
            .map_err(|_| StorageError::Conversion("deferral amount overflows i64".into()))?;
        let now = deferral_now_ms();
        let expires = now.saturating_add(ENVELOPE_DEFERRAL_TTL_MS).min(
            i64::try_from(envelope.timestamp).unwrap_or(i64::MAX).saturating_add(ENVELOPE_DEFERRAL_TTL_MS));
        if expires <= now { return Ok(false); }
        let mut tx = self.pool.begin().await?;
        // Serialize proof acceptance and both deferral limits, including
        // concurrent distinct proofs submitted by the same sender.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(&ph).execute(&mut *tx).await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 1))")
            .bind(&sender).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM envelope_deferrals WHERE message_id IN (SELECT message_id FROM envelope_deferrals WHERE expires_at_ms <= $1 ORDER BY expires_at_ms, message_id LIMIT $2)")
            .bind(now).bind(i64::from(DEFERRAL_CLEANUP_BATCH)).execute(&mut *tx).await?;
        // Exact retries keep their original deadline and signed terms.
        sqlx::query("INSERT INTO envelope_deferrals (message_id, sender, payment_hash, recipient_type, recipient_id, amount_msat, expires_at_ms)
                SELECT $1, $2, $3, $4, $5, $6, $7
                WHERE NOT EXISTS (SELECT 1 FROM payment_receipts WHERE payment_hash = $3)
                  AND (SELECT COUNT(*) FROM envelope_deferrals WHERE payment_hash = $3 AND expires_at_ms > $8) < $9
                  AND (SELECT COUNT(*) FROM envelope_deferrals WHERE sender = $2 AND expires_at_ms > $8) < $10
                ON CONFLICT(message_id) DO NOTHING")
            .bind(&id).bind(&sender).bind(&ph).bind(rtype).bind(&rid).bind(amount)
            .bind(expires).bind(now)
            .bind(MAX_DEFERRALS_PER_PROOF).bind(MAX_DEFERRALS_PER_SENDER)
            .execute(&mut *tx).await?;
        let deferred: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM envelope_deferrals WHERE message_id = $1 AND sender = $2 AND payment_hash = $3 AND recipient_type = $4 AND recipient_id = $5 AND amount_msat = $6 AND expires_at_ms > $7)")
            .bind(&id).bind(&sender).bind(&ph).bind(rtype).bind(&rid).bind(amount).bind(now)
            .fetch_one(&mut *tx).await?;
        tx.commit().await?;
        Ok(deferred)
    }

    async fn is_envelope_deferred(&self, envelope: &UkmEnvelope) -> Result<bool, StorageError> {
        let (rtype, rid) = recipient_to_parts(&envelope.recipient);
        let amount = i64::try_from(envelope.payment_proof.amount_msat)
            .map_err(|_| StorageError::Conversion("deferral amount overflows i64".into()))?;
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM envelope_deferrals WHERE message_id = $1 AND sender = $2 AND payment_hash = $3 AND recipient_type = $4 AND recipient_id = $5 AND amount_msat = $6 AND expires_at_ms > $7)")
            .bind(envelope.id.to_hex()).bind(envelope.sender.to_hex())
            .bind(hex::encode(envelope.payment_proof.payment_hash)).bind(rtype).bind(&rid).bind(amount)
            .bind(crate::traits::deferral_now_ms())
            .fetch_one(&self.pool).await.map_err(Into::into)
    }

    async fn session_repair_expires_at(&self, own: &NodeId, peer: &NodeId) -> Result<Option<i64>, StorageError> {
        let now = crate::traits::deferral_now_ms();
        let mut latest: Option<i64> = None;
        for table in self.operation_tables() {
            let expires: Option<i64> = sqlx::query_scalar(&"SELECT MAX(expires_at_ms) FROM (SELECT d.expires_at_ms FROM envelope_deferrals d WHERE d.sender = $2 AND d.recipient_type = 'node' AND d.recipient_id = $1 AND d.amount_msat > 0 AND d.expires_at_ms > $3 AND NOT EXISTS (SELECT 1 FROM payment_receipts r WHERE r.payment_hash = d.payment_hash) UNION ALL SELECT $4 WHERE EXISTS (SELECT 1 FROM outbox_operations o JOIN pending_deliveries p ON p.message_id = o.message_id AND p.recipient_id = o.recipient JOIN messages m ON m.id = o.message_id WHERE o.recipient = $2 AND o.state IN ('paid', 'sent', 'rejected_retryable') AND substr(o.last_error, 1, 17) = 'session_handover:' AND p.state IN ('pending', 'stalled') AND p.dispatched = 1 AND p.rejection_reason = o.last_error AND m.sender = $1 AND m.recipient_type = 'node' AND m.recipient_id = $2 AND m.kind = o.kind AND m.amount_msat > 0 AND o.settled_msat = m.amount_msat AND o.payment_hash = m.payment_hash) ) repair".replace("outbox_operations", table))
            .bind(own.to_hex()).bind(peer.to_hex()).bind(now)
            .bind(now.saturating_add(crate::ENVELOPE_DEFERRAL_TTL_MS))
            .fetch_one(&self.pool).await?;
            latest = latest.max(expires);
        }
        Ok(latest)
    }

    async fn cleanup_expired_deferrals(&self, now_ms: i64, max: u32) -> Result<u64, StorageError> {
        Ok(sqlx::query("DELETE FROM envelope_deferrals WHERE message_id IN (SELECT message_id FROM envelope_deferrals WHERE expires_at_ms <= $1 ORDER BY expires_at_ms, message_id LIMIT $2)")
            .bind(now_ms).bind(i64::from(max.min(crate::DEFERRAL_CLEANUP_BATCH)))
            .execute(&self.pool).await?.rows_affected())
    }

    async fn paid_envelope_status(&self, envelope: &UkmEnvelope) -> Result<Option<crate::PaidAcceptance>, StorageError> {
        self.accept_paid_envelope_inner(envelope, false, false).await
    }

    async fn accept_paid_envelope(&self, envelope: &UkmEnvelope) -> Result<crate::PaidAcceptance, StorageError> {
        self.accept_paid_envelope_inner(envelope, true, false).await?
            .ok_or_else(|| StorageError::Conversion("paid acceptance returned no outcome".into()))
    }

    async fn accept_held_paid_envelope(&self, envelope: &UkmEnvelope) -> Result<crate::PaidAcceptance, StorageError> {
        self.accept_paid_envelope_inner(envelope, true, true).await?
            .ok_or_else(|| StorageError::Conversion("paid acceptance returned no outcome".into()))
    }

    async fn update_message_wrapper(&self, envelope: &UkmEnvelope) -> Result<(), StorageError> {
        let ts = i64::try_from(envelope.timestamp).map_err(|_| StorageError::Conversion("timestamp overflow".into()))?;
        let result = sqlx::query("UPDATE messages SET timestamp_ms = $1, signature = $2 WHERE id = $3 AND sender = $4 AND payment_hash = $5")
            .bind(ts).bind(hex::encode(envelope.signature.as_bytes())).bind(envelope.id.to_hex())
            .bind(envelope.sender.to_hex()).bind(hex::encode(envelope.payment_proof.payment_hash))
            .execute(&self.pool).await?;
        if result.rows_affected() != 1 { return Err(StorageError::Conversion("missing paid envelope".into())); }
        Ok(())
    }

    async fn mark_pending_sent(&self, id: &MessageId, peer: &NodeId) -> Result<(), StorageError> {
        let mut tx = self.pool.begin().await?;
        let changed = sqlx::query("UPDATE pending_deliveries SET dispatched = 1, retry_after_ms = 0 WHERE message_id = $1 AND recipient_id = $2 AND state != 'failed_paid' AND retry_after_ms <= CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000 AS BIGINT)")
            .bind(id.to_hex()).bind(peer.to_hex()).execute(&mut *tx).await?.rows_affected();
        if changed != 1 { return Err(StorageError::Conversion("delivery is not eligible for dispatch".into())); }
        if changed == 1 {
            for table in self.operation_tables() {
                let sql = "UPDATE outbox_operations SET state = CASE WHEN state = 'rejected_retryable' THEN 'paid' ELSE state END, version = version + 1, updated_at = CAST(EXTRACT(EPOCH FROM NOW()) * 1000 AS BIGINT), attempts = attempts + 1 WHERE message_id = $1 AND recipient = $2 AND state IN ('paid', 'sent', 'rejected_retryable')".replace("outbox_operations", table);
                sqlx::query(&sql)
                    .bind(id.to_hex())
                    .bind(peer.to_hex())
                    .execute(&mut *tx)
                    .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    async fn is_pending_dispatched(&self, id: &MessageId, peer: &NodeId, sender: &NodeId) -> Result<bool, StorageError> {
        Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pending_deliveries p JOIN messages m ON m.id = p.message_id WHERE p.message_id = $1 AND p.recipient_id = $2 AND p.dispatched = 1 AND p.state != 'failed_paid' AND m.sender = $3)").bind(id.to_hex()).bind(peer.to_hex()).bind(sender.to_hex()).fetch_one(&self.pool).await?)
    }

    async fn pending_was_undecryptable(&self, id: &MessageId, peer: &NodeId, sender: &NodeId) -> Result<bool, StorageError> {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pending_deliveries p JOIN messages m ON m.id = p.message_id WHERE p.message_id = $1 AND p.recipient_id = $2 AND m.sender = $3 AND p.dispatched = 1 AND p.state != 'failed_paid' AND substr(p.rejection_reason, 1, 14) = 'undecryptable:')")
            .bind(id.to_hex()).bind(peer.to_hex()).bind(sender.to_hex())
            .fetch_one(&self.pool).await.map_err(Into::into)
    }

    async fn reject_pending(&self, id: &MessageId, peer: &NodeId, sender: &NodeId, reason: &str, terminal: bool) -> Result<bool, StorageError> {
        let mut tx = self.pool.begin().await?;
        let changed = sqlx::query("UPDATE pending_deliveries SET state = $1, rejection_reason = $2, retry_after_ms = CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000 AS BIGINT) + LEAST(3600000, 60000 * (1 << LEAST(attempts, 6))), attempts = attempts + 1 WHERE message_id = $3 AND recipient_id = $4 AND dispatched = 1 AND state != 'failed_paid' AND retry_after_ms = 0 AND EXISTS (SELECT 1 FROM messages WHERE id = pending_deliveries.message_id AND sender = $5)")
            .bind(if terminal { "failed_paid" } else { "pending" }).bind(reason)
            .bind(id.to_hex()).bind(peer.to_hex()).bind(sender.to_hex())
            .execute(&mut *tx).await?.rows_affected() == 1;
            if changed {
            for table in self.operation_tables() {
                let sql = "UPDATE outbox_operations SET state = $1, last_error = $2, version = version + 1, updated_at = CAST(EXTRACT(EPOCH FROM NOW()) * 1000 AS BIGINT) WHERE message_id = $3 AND recipient = $4 AND state IN ('paid', 'sent', 'rejected_retryable')".replace("outbox_operations", table);
                sqlx::query(&sql)
                    .bind(if terminal {
                        "failed_paid"
                    } else {
                        "rejected_retryable"
                    })
                    .bind(reason)
                    .bind(id.to_hex())
                    .bind(peer.to_hex())
                    .execute(&mut *tx)
                    .await?;
            }
        }
        tx.commit().await?;
        Ok(changed)
    }

    async fn acknowledge_pending(&self, id: &MessageId, peer: &NodeId, sender: &NodeId) -> Result<bool, StorageError> {
        let mut tx = self.pool.begin().await?;
        let changed = sqlx::query("DELETE FROM pending_deliveries WHERE message_id = $1 AND recipient_id = $2 AND dispatched = 1 AND state != 'failed_paid' AND EXISTS (SELECT 1 FROM messages WHERE id = pending_deliveries.message_id AND sender = $3)").bind(id.to_hex()).bind(peer.to_hex()).bind(sender.to_hex())
            .execute(&mut *tx).await?.rows_affected() == 1;
            if changed {
            for table in self.operation_tables() {
                let sql = "UPDATE outbox_operations SET state = 'acked', version = version + 1, updated_at = CAST(EXTRACT(EPOCH FROM NOW()) * 1000 AS BIGINT) WHERE message_id = $1 AND recipient = $2 AND state IN ('paid', 'sent', 'rejected_retryable')".replace("outbox_operations", table);
                let sql = if *table == "relay_client_operations" {
                    sql.replace(
                        "'rejected_retryable')",
                        "'rejected_retryable', 'deposited', 'paid_not_confirmed')",
                    )
                } else {
                    sql.replace("state IN ('paid', 'sent', 'rejected_retryable')", "(state IN ('paid', 'sent', 'rejected_retryable') OR (state = 'abandoned' AND last_error = 'relay_client_journal'))")
                };
                sqlx::query(&sql)
                    .bind(id.to_hex())
                    .bind(peer.to_hex())
                    .execute(&mut *tx)
                    .await?;
            }
        }
        tx.commit().await?;
        Ok(changed)
    }

    async fn acknowledge_pending_payment(&self, id: &MessageId, peer: &NodeId, sender: &NodeId, hash: &[u8; 32]) -> Result<bool, StorageError> {
        let mut tx = self.pool.begin().await?;
        let changed = sqlx::query("DELETE FROM pending_deliveries WHERE message_id = $1 AND recipient_id = $2 AND dispatched = 1 AND state != 'failed_paid' AND EXISTS (SELECT 1 FROM messages WHERE id = pending_deliveries.message_id AND sender = $3 AND payment_hash = $4)").bind(id.to_hex()).bind(peer.to_hex()).bind(sender.to_hex()).bind(hex::encode(hash))
            .execute(&mut *tx).await?.rows_affected() == 1;
            if changed {
            for table in self.operation_tables() {
                let sql = "UPDATE outbox_operations SET state = 'acked', version = version + 1, updated_at = CAST(EXTRACT(EPOCH FROM NOW()) * 1000 AS BIGINT) WHERE message_id = $1 AND recipient = $2 AND state IN ('paid', 'sent', 'rejected_retryable')".replace("outbox_operations", table);
                let sql = if *table == "relay_client_operations" {
                    sql.replace(
                        "'rejected_retryable')",
                        "'rejected_retryable', 'deposited', 'paid_not_confirmed')",
                    )
                } else {
                    sql.replace("state IN ('paid', 'sent', 'rejected_retryable')", "(state IN ('paid', 'sent', 'rejected_retryable') OR (state = 'abandoned' AND last_error = 'relay_client_journal'))")
                };
                sqlx::query(&sql)
                    .bind(id.to_hex())
                    .bind(peer.to_hex())
                    .execute(&mut *tx)
                    .await?;
            }
        }
        tx.commit().await?;
        Ok(changed)
    }

    async fn get_message(&self, id: &MessageId) -> Result<Option<UkmEnvelope>, StorageError> {
        self.load_message_record(id, false).await
    }

    async fn record_upgrade_envelope(&self, id: &MessageId) -> Result<Option<UkmEnvelope>, StorageError> {
        self.load_message_record(id, true).await
    }

    async fn get_messages_for_recipient(&self, recipient: &Recipient, limit: u32, before_timestamp: Option<u64>) -> Result<Vec<UkmEnvelope>, StorageError> {
        self.message_page(&crate::MessageListQuery::Recipient(recipient), limit, before_timestamp, None).await
    }

    async fn get_conversation_messages(&self, my_node_id: &str, peer_or_room_id: &str, is_room: bool, limit: u32, before_timestamp: Option<u64>) -> Result<Vec<UkmEnvelope>, StorageError> {
        self.message_page(&crate::MessageListQuery::Conversation { me: my_node_id, peer: peer_or_room_id, is_room }, limit, before_timestamp, None).await
    }

    async fn get_node_messages_of_kind(&self, my_node_id: &str, kind: u16, limit: u32, before_timestamp: Option<u64>) -> Result<Vec<UkmEnvelope>, StorageError> {
        self.message_page(&crate::MessageListQuery::NodeKind { me: my_node_id, kind }, limit, before_timestamp, None).await
    }

    async fn message_page(&self, scope: &crate::MessageListQuery<'_>, limit: u32, before: Option<u64>, cursor: Option<&crate::ListCursor<u64>>) -> Result<Vec<UkmEnvelope>, StorageError> {
        let mut query = sqlx::QueryBuilder::<sqlx::Postgres>::new(
            "SELECT id, kind::BIGINT, sender, recipient_type, recipient_id, timestamp_ms, ciphertext, payment_hash, preimage, amount_msat, signature, nonce, references_json FROM messages WHERE id NOT IN (SELECT message_id FROM call_admission_hold) AND "
        );
        match scope {
            crate::MessageListQuery::Recipient(recipient) => {
                let (rtype, rid) = recipient_to_parts(recipient);
                query.push("recipient_type = ").push_bind(rtype).push(" AND recipient_id = ").push_bind(rid);
            }
            crate::MessageListQuery::Conversation { peer, is_room: true, .. } => {
                query.push("recipient_type = 'room' AND recipient_id = ").push_bind(*peer);
            }
            crate::MessageListQuery::Conversation { me, peer, is_room: false } => {
                query.push("recipient_type = 'node' AND ((sender = ").push_bind(*peer)
                    .push(" AND recipient_id = ").push_bind(*me)
                    .push(") OR (sender = ").push_bind(*me)
                    .push(" AND recipient_id = ").push_bind(*peer).push("))");
            }
            crate::MessageListQuery::NodeKind { me, kind } => {
                query.push("kind = ").push_bind(i64::from(*kind))
                    .push(" AND recipient_type = 'node' AND (sender = ").push_bind(*me)
                    .push(" OR recipient_id = ").push_bind(*me).push(")");
            }
        }
        query.push(" AND timestamp_ms < ").push_bind(before.map_or(i64::MAX, |t| t.min(i64::MAX as u64) as i64));
        if let Some(cursor) = cursor {
            query.push(" AND (timestamp_ms, id) < (").push_bind(cursor.timestamp.min(i64::MAX as u64) as i64)
                .push(", ").push_bind(&cursor.id).push(")");
        }
        query.push(" ORDER BY timestamp_ms DESC, id DESC LIMIT ").push_bind(i64::from(limit));
        let rows = query.build_query_as::<(
            String, i64, String, String, String, i64, Vec<u8>, String, String, i64, String, String, String,
        )>().fetch_all(&self.pool).await?;
        rows.into_iter().map(|r| row_to_envelope(
            &r.0, r.1, &r.2, &r.3, &r.4, r.5, &r.6, &r.7, &r.8, r.9, &r.10, &r.11, &r.12,
        )).collect()
    }

    async fn delete_message(&self, id: &MessageId) -> Result<bool, StorageError> {
        let id_hex = id.to_hex();
        // Clean up pending deliveries first (belt-and-suspenders with FK CASCADE)
        sqlx::query("DELETE FROM pending_deliveries WHERE message_id = $1")
            .bind(&id_hex)
            .execute(&self.pool)
            .await?;
        let result = sqlx::query("DELETE FROM messages WHERE id = $1")
            .bind(&id_hex)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn energy_rows_since(
        &self,
        since_ms: u64,
        limit: u32,
    ) -> Result<Vec<crate::models::EnergyRow>, StorageError> {
        let rows = sqlx::query_as::<_, (String, String, String, i64, i64)>(
            "SELECT sender, recipient_type, recipient_id, timestamp_ms, amount_msat \
             FROM messages WHERE timestamp_ms >= $1 AND amount_msat > 0 \
             ORDER BY timestamp_ms ASC LIMIT $2",
        )
        .bind(since_ms.min(i64::MAX as u64) as i64)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(sender, recipient_type, recipient_id, ts, amount)| crate::models::EnergyRow {
                sender,
                recipient_type,
                recipient_id,
                timestamp_ms: u64::try_from(ts).unwrap_or(0),
                amount_msat: u64::try_from(amount).unwrap_or(0),
            })
            .collect())
    }

    async fn delete_messages_older_than(&self, before_ms: u64) -> Result<u64, StorageError> {
        let result = sqlx::query("DELETE FROM messages WHERE timestamp_ms < $1 AND NOT EXISTS (SELECT 1 FROM pending_deliveries WHERE message_id = messages.id)")
            .bind(before_ms.min(i64::MAX as u64) as i64).execute(&self.pool).await?;
        Ok(result.rows_affected())
    }

    async fn create_room(&self, room: &Room) -> Result<(), StorageError> {
        let id = room.id.to_string();
        let created_by = room.created_by.to_hex();
        let metadata = serde_json::to_string(&room.metadata)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;

        // `created_at` is TIMESTAMPTZ and `$4` is sent as text: cast it, as in
        // `upsert_peer`.
        sqlx::query(
            "INSERT INTO rooms (id, name, created_by, created_at, metadata_json) \
             VALUES ($1, $2, $3, $4::timestamptz, $5)",
        )
        .bind(&id)
        .bind(&room.name)
        .bind(&created_by)
        .bind(&room.created_at)
        .bind(&metadata)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn get_room(&self, id: &RoomId) -> Result<Option<Room>, StorageError> {
        let id_str = id.to_string();

        let row = sqlx::query_as::<_, (String, String, String, String, String)>(concat!(
            "SELECT id, name, created_by, ",
            utc_rfc3339!("created_at"),
            ", metadata_json FROM rooms WHERE id = $1"
        ))
        .bind(&id_str)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some((id, name, created_by, created_at, metadata_json)) => {
                let room_id = RoomId::parse(&id)
                    .map_err(|e| StorageError::Conversion(format!("room id: {e}")))?;
                let creator = NodeId::from_hex(&created_by)
                    .map_err(|e| StorageError::Conversion(format!("created_by: {e}")))?;
                let metadata: serde_json::Value = serde_json::from_str(&metadata_json)
                    .map_err(|e| StorageError::Serialization(e.to_string()))?;
                Ok(Some(Room {
                    id: room_id,
                    name,
                    created_by: creator,
                    created_at,
                    metadata,
                }))
            }
            None => Ok(None),
        }
    }

    async fn list_rooms(&self) -> Result<Vec<Room>, StorageError> {
        let rows = sqlx::query_as::<_, (String, String, String, String, String)>(concat!(
            "SELECT id, name, created_by, ",
            utc_rfc3339!("created_at"),
            ", metadata_json FROM rooms ORDER BY created_at DESC LIMIT 1000"
        ))
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|(id, name, created_by, created_at, metadata_json)| {
                let room_id = RoomId::parse(&id)
                    .map_err(|e| StorageError::Conversion(format!("room id: {e}")))?;
                let creator = NodeId::from_hex(&created_by)
                    .map_err(|e| StorageError::Conversion(format!("created_by: {e}")))?;
                let metadata: serde_json::Value = serde_json::from_str(&metadata_json)
                    .map_err(|e| StorageError::Serialization(e.to_string()))?;
                Ok(Room {
                    id: room_id,
                    name,
                    created_by: creator,
                    created_at,
                    metadata,
                })
            })
            .collect()
    }

    async fn delete_room(&self, id: &RoomId) -> Result<bool, StorageError> {
        let rid = id.to_string();

        sqlx::query("DELETE FROM room_members WHERE room_id = $1")
            .bind(&rid)
            .execute(&self.pool)
            .await?;

        let result = sqlx::query("DELETE FROM rooms WHERE id = $1")
            .bind(&rid)
            .execute(&self.pool)
            .await?;

        Ok(result.rows_affected() > 0)
    }

    async fn add_room_member(&self, room_id: &RoomId, member: &NodeId) -> Result<(), StorageError> {
        let rid = room_id.to_string();
        let nid = member.to_hex();

        sqlx::query(
            "INSERT INTO room_members (room_id, node_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(&rid)
        .bind(&nid)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn remove_room_member(
        &self,
        room_id: &RoomId,
        member: &NodeId,
    ) -> Result<(), StorageError> {
        let rid = room_id.to_string();
        let nid = member.to_hex();

        sqlx::query("DELETE FROM room_members WHERE room_id = $1 AND node_id = $2")
            .bind(&rid)
            .bind(&nid)
            .execute(&self.pool)
            .await?;

        Ok(())
    }

    async fn get_room_members(&self, room_id: &RoomId) -> Result<Vec<NodeId>, StorageError> {
        let rid = room_id.to_string();

        let rows = sqlx::query_as::<_, (String,)>(ROOM_MEMBERS_SELECT)
        .bind(&rid)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|(nid,)| {
                NodeId::from_hex(&nid)
                    .map_err(|e| StorageError::Conversion(format!("member node_id: {e}")))
            })
            .collect()
    }

    async fn upsert_peer(&self, peer: &Peer) -> Result<(), StorageError> {
        let nid = peer.node_id.to_hex();
        let metadata = serde_json::to_string(&peer.metadata)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;

        // Single atomic UPSERT — no read-then-write. The `invite_ref` /
        // `whitelist_source` preservation that previously required a SELECT +
        // Rust-side merge is now expressed inside the `ON CONFLICT` clause so a
        // concurrent writer cannot interleave between the read and the write
        // (HARD-3 TOCTOU fix). Mirrors `merge_peer_metadata_preserving_invite_ref`:
        // for each preserved key, the existing row's value wins, falling back to
        // the incoming value when the existing row lacks it.
        //
        // The `jsonb_typeof(...) = 'object'` guard makes this safe for the
        // `EncryptedStorage` wrapper, where `metadata_json` is an opaque
        // encrypted *string scalar* rather than a JSON object: in that case we
        // overwrite wholesale (the wrapper merges plaintext metadata itself
        // before encrypting). `metadata_json` is a TEXT column, so we cast to
        // jsonb for the merge and back to text for storage.
        //
        // `$3` is sent as text. `last_seen` is TIMESTAMPTZ, so it needs an
        // explicit cast; without it Postgres rejects the statement (42804)
        // even when the value is NULL.
        sqlx::query(
            "INSERT INTO peers (node_id, address, last_seen, display_name, metadata_json) \
             VALUES ($1, $2, $3::timestamptz, $4, $5) \
             ON CONFLICT(node_id) DO UPDATE SET \
             address = COALESCE(EXCLUDED.address, peers.address), \
             last_seen = COALESCE(EXCLUDED.last_seen, peers.last_seen), \
             display_name = COALESCE(EXCLUDED.display_name, peers.display_name), \
             metadata_json = CASE \
               WHEN jsonb_typeof(EXCLUDED.metadata_json::jsonb) = 'object' \
                AND jsonb_typeof(peers.metadata_json::jsonb) = 'object' \
               THEN ( \
                 (EXCLUDED.metadata_json::jsonb) || jsonb_strip_nulls(jsonb_build_object( \
                   'invite_ref', COALESCE( \
                     peers.metadata_json::jsonb -> 'invite_ref', \
                     EXCLUDED.metadata_json::jsonb -> 'invite_ref'), \
                   'whitelist_source', COALESCE( \
                     peers.metadata_json::jsonb -> 'whitelist_source', \
                     EXCLUDED.metadata_json::jsonb -> 'whitelist_source')) \
                 ))::text \
               ELSE EXCLUDED.metadata_json \
             END",
        )
        .bind(&nid)
        .bind(&peer.address)
        .bind(&peer.last_seen)
        .bind(&peer.display_name)
        .bind(&metadata)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn get_peer(&self, id: &NodeId) -> Result<Option<Peer>, StorageError> {
        let nid = id.to_hex();

        let row = sqlx::query_as::<_, (String, Option<String>, Option<String>, Option<String>, String)>(
            concat!(
                "SELECT node_id, address, ",
                utc_rfc3339!("last_seen"),
                ", display_name, metadata_json FROM peers WHERE node_id = $1"
            ),
        )
        .bind(&nid)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some((node_id, address, last_seen, display_name, metadata_json)) => {
                let nid = NodeId::from_hex(&node_id)
                    .map_err(|e| StorageError::Conversion(format!("peer node_id: {e}")))?;
                let metadata: serde_json::Value = serde_json::from_str(&metadata_json)
                    .map_err(|e| StorageError::Serialization(e.to_string()))?;
                Ok(Some(Peer {
                    node_id: nid,
                    address,
                    last_seen,
                    display_name,
                    metadata,
                }))
            }
            None => Ok(None),
        }
    }

    async fn list_peers(&self) -> Result<Vec<Peer>, StorageError> {
        let rows = sqlx::query_as::<_, (String, Option<String>, Option<String>, Option<String>, String)>(
            PEERS_SELECT,
        )
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|(node_id, address, last_seen, display_name, metadata_json)| {
                let nid = NodeId::from_hex(&node_id)
                    .map_err(|e| StorageError::Conversion(format!("peer node_id: {e}")))?;
                let metadata: serde_json::Value = serde_json::from_str(&metadata_json)
                    .map_err(|e| StorageError::Serialization(e.to_string()))?;
                Ok(Peer {
                    node_id: nid,
                    address,
                    last_seen,
                    display_name,
                    metadata,
                })
            })
            .collect()
    }

    async fn delete_peer(&self, id: &NodeId) -> Result<bool, StorageError> {
        let nid = id.to_hex();
        let result = sqlx::query("DELETE FROM peers WHERE node_id = $1")
            .bind(&nid)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn store_paid_nonce(
        &self, nonce: &Nonce, payment_hash: &[u8; 32], sender: &NodeId, message_id: &MessageId,
    ) -> Result<konsensus_core::gate::PaidReplay, StorageError> {
        use konsensus_core::gate::PaidReplay;
        let mut tx = self.pool.begin().await?;
        let nonce_new = sqlx::query("INSERT INTO nonces (nonce_hex, sender) VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(hex::encode(nonce.as_bytes())).bind(sender.to_hex()).execute(&mut *tx).await?.rows_affected() != 0;
        if !nonce_new { tx.rollback().await?; return Ok(PaidReplay::NonceReused); }
        let payment_new = sqlx::query("INSERT INTO payment_receipts (payment_hash, message_id, sender) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
            .bind(hex::encode(payment_hash)).bind(message_id.to_hex()).bind(sender.to_hex())
            .execute(&mut *tx).await?.rows_affected() != 0;
        if !payment_new { tx.rollback().await?; return Ok(PaidReplay::PaymentReused); }
        tx.commit().await?;
        Ok(PaidReplay::Accepted)
    }

    async fn store_nonce(&self, nonce: &Nonce, sender: &NodeId) -> Result<bool, StorageError> {
        let nonce_hex = hex::encode(nonce.as_bytes());
        let sender_hex = sender.to_hex();

        let result = sqlx::query(
            "INSERT INTO nonces (nonce_hex, sender) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(&nonce_hex)
        .bind(&sender_hex)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    async fn store_payment_receipt(
        &self,
        payment_hash: &[u8; 32],
        sender: &NodeId,
        message_id: &MessageId,
    ) -> Result<bool, StorageError> {
        let payment_hash_hex = hex::encode(payment_hash);
        let sender_hex = sender.to_hex();
        let message_id_hex = message_id.to_hex();

        let result = sqlx::query(
            "INSERT INTO payment_receipts (payment_hash, message_id, sender) \
             VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(&payment_hash_hex)
        .bind(&message_id_hex)
        .bind(&sender_hex)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    async fn record_outgoing_web_request(
        &self,
        payment_hash: &[u8; 32],
        request: konsensus_core::web_reply::OutstandingWebRequest,
    ) -> Result<(), StorageError> {
        // Durable (#129 R1): a restart between paying and the reply keeps the binding.
        let expires = i64::try_from(request.expires_at_ms).map_err(|_| StorageError::Conversion("web request expiry overflow".into()))?;
        sqlx::query("INSERT INTO outstanding_web_requests (payment_hash, request_id, peer, expected_reply_kind, expires_at_ms) VALUES ($1, $2, $3, $4, $5) ON CONFLICT(payment_hash) DO UPDATE SET request_id = excluded.request_id, peer = excluded.peer, expected_reply_kind = excluded.expected_reply_kind, expires_at_ms = excluded.expires_at_ms")
            .bind(hex::encode(payment_hash))
            .bind(request.request_id.to_hex())
            .bind(request.peer.to_hex())
            .bind(i64::from(request.expected_reply_kind))
            .bind(expires)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn take_outstanding_web_request(
        &self,
        payment_hash: &[u8; 32],
    ) -> Result<Option<konsensus_core::web_reply::OutstandingWebRequest>, StorageError> {
        // One statement: two concurrent takes cannot both get the row.
        let row: Option<(String, String, i64, i64)> = sqlx::query_as(
            "DELETE FROM outstanding_web_requests WHERE payment_hash = $1 RETURNING request_id, peer, expected_reply_kind, expires_at_ms",
        )
        .bind(hex::encode(payment_hash))
        .fetch_optional(&self.pool)
        .await?;
        row.map(outstanding_from_row).transpose()
    }

    async fn sweep_outstanding_web_requests(&self, now_ms: u64, max: u32) -> Result<u64, StorageError> {
        let now = i64::try_from(now_ms).map_err(|_| StorageError::Conversion("sweep time overflow".into()))?;
        let result = sqlx::query("DELETE FROM outstanding_web_requests WHERE payment_hash IN (SELECT payment_hash FROM outstanding_web_requests WHERE expires_at_ms < $1 ORDER BY expires_at_ms LIMIT $2)")
            .bind(now)
            .bind(i64::from(max))
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }

    async fn call_media_publish(&self, peer: &konsensus_core::NodeId, call_id: &str) -> Result<u64, StorageError> {
        let mut tx = self.pool.begin().await?;
        let id: i64 = sqlx::query_scalar("INSERT INTO call_media_detach_intents(peer, call_id, event, only_unpaid, may_hangup_live) VALUES ($1, $2, 'attached', 0, 1) RETURNING id")
            .bind(peer.to_hex()).bind(call_id).fetch_one(&mut *tx).await?;
        sqlx::query("INSERT INTO call_media_heads(peer, call_id, generation, latest_event, completed) VALUES ($1, $2, $3, $4, 0) ON CONFLICT(peer, call_id) DO UPDATE SET generation = excluded.generation, latest_event = excluded.latest_event, completed = 0")
            .bind(peer.to_hex()).bind(call_id).bind(id).bind(id).execute(&mut *tx).await?;
        tx.commit().await?;
        u64::try_from(id).map_err(|_| StorageError::Conversion("invalid attachment generation".into()))
    }

    async fn call_media_generation(&self, peer: &konsensus_core::NodeId, call_id: &str) -> Result<Option<u64>, StorageError> {
        let id: Option<i64> = sqlx::query_scalar("SELECT generation FROM call_media_heads WHERE peer = $1 AND call_id = $2")
            .bind(peer.to_hex()).bind(call_id).fetch_optional(&self.pool).await?;
        id.map(|id| u64::try_from(id).map_err(|_| StorageError::Conversion("invalid attachment generation".into()))).transpose()
    }

    async fn call_media_has_pending(&self, peer: &konsensus_core::NodeId, call_id: &str) -> Result<bool, StorageError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM call_media_heads WHERE peer = $1 AND call_id = $2 AND completed = 0")
            .bind(peer.to_hex()).bind(call_id).fetch_one(&self.pool).await?;
        Ok(count == 1)
    }

    async fn call_media_record_detach(&self, intent: &crate::call_media::PendingMediaDetach, completed: bool) -> Result<(), StorageError> {
        let generation = i64::try_from(intent.generation).map_err(|_| StorageError::Conversion("attachment generation overflow".into()))?;
        let mut tx = self.pool.begin().await?;
        // Lock the current projection before appending; completed or superseded
        // generations can never be reopened by a delayed callback.
        let previous: Option<i64> = sqlx::query_scalar("UPDATE call_media_heads SET latest_event = latest_event WHERE peer = $1 AND call_id = $2 AND generation = $3 AND completed = 0 RETURNING latest_event")
            .bind(intent.peer.to_hex()).bind(&intent.call_id).bind(generation).fetch_optional(&mut *tx).await?;
        let previous = previous.ok_or_else(|| StorageError::Conversion("media attachment no longer pending".into()))?;
        let policy: (String, i32, i32) = sqlx::query_as("SELECT event, only_unpaid, may_hangup_live FROM call_media_detach_intents WHERE id = $1")
            .bind(previous).fetch_one(&mut *tx).await?;
        if !completed && policy == ("detach".into(), i32::from(intent.only_unpaid), i32::from(intent.may_hangup_live)) {
            tx.commit().await?;
            return Ok(());
        }
        let id: i64 = sqlx::query_scalar("INSERT INTO call_media_detach_intents(peer, call_id, generation, event, only_unpaid, may_hangup_live) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id")
            .bind(intent.peer.to_hex()).bind(&intent.call_id).bind(generation)
            .bind(if completed { "complete" } else { "detach" }).bind(i32::from(intent.only_unpaid)).bind(i32::from(intent.may_hangup_live))
            .fetch_one(&mut *tx).await?;
        sqlx::query("UPDATE call_media_heads SET latest_event = $1, completed = $2 WHERE peer = $3 AND call_id = $4 AND generation = $5")
            .bind(id).bind(i32::from(completed)).bind(intent.peer.to_hex()).bind(&intent.call_id).bind(generation).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn call_media_pending(&self, after: u64, max: u32) -> Result<Vec<crate::call_media::PendingMediaDetach>, StorageError> {
        let mut after = i64::try_from(after).map_err(|_| StorageError::Conversion("attachment generation overflow".into()))?;
        loop {
            let rows: Vec<crate::call_media::IntentRow> = sqlx::query_as("SELECT h.generation, h.peer, h.call_id, e.only_unpaid, e.may_hangup_live, CASE WHEN e.event = 'attached' THEN 0 ELSE 1 END FROM call_media_heads h JOIN call_media_detach_intents e ON e.id = h.latest_event WHERE h.completed = 0 AND h.generation > $1 ORDER BY h.generation LIMIT $2")
                .bind(after).bind(i64::from(max)).fetch_all(&self.pool).await?;
            let Some(last) = rows.last() else { return Ok(Vec::new()) };
            after = last.0;
            let decoded = crate::call_media::decode_intents(rows);
            if !decoded.is_empty() { return Ok(decoded); }
            // Advance through undecodable pages while retaining their pending heads.
        }
    }

    async fn call_get(&self, peer: &konsensus_core::NodeId, call_id: &str) -> Result<Option<konsensus_core::payloads::call::CallEntry>, StorageError> {
        let row: Option<CallRow> = sqlx::query_as("SELECT side, phase, deadline_ms, pending_operation_id, pending_kind, pending_request_hash, paid_until_ms, next_block_seq, end_reason, unpaid_notice_used, free_reply_receipts FROM call_state WHERE peer = $1 AND call_id = $2")
            .bind(peer.to_hex()).bind(call_id).fetch_optional(&self.pool).await?;
        row.map(call_entry_from_row).transpose()
    }

    async fn call_open_by_peer(&self, peer: &konsensus_core::NodeId, now_ms: u64) -> Result<Vec<(String, konsensus_core::payloads::call::CallEntry)>, StorageError> {
        let now = i64::try_from(now_ms).map_err(|_| StorageError::Conversion("call time overflow".into()))?;
        let rows: Vec<(String, String, String, i64, Option<String>, Option<i64>, Option<String>, Option<i64>, i64, Option<String>, i64, Option<String>)> = sqlx::query_as(
            "SELECT call_id, side, phase, deadline_ms, pending_operation_id, pending_kind, pending_request_hash, paid_until_ms, next_block_seq, end_reason, unpaid_notice_used, free_reply_receipts FROM call_state \
             WHERE peer = $1 AND (pending_operation_id IS NOT NULL OR (phase <> 'ended' AND (CASE WHEN phase = 'live' THEN deadline_ms >= $2 ELSE deadline_ms > $2 END))) \
             ORDER BY CASE WHEN pending_operation_id IS NOT NULL THEN 0 ELSE 1 END, call_id LIMIT $3")
            .bind(peer.to_hex()).bind(now)
            .bind(konsensus_core::payloads::call::MAX_OPEN_CALLS_PER_PEER as i64)
            .fetch_all(&self.pool).await?;
        rows.into_iter().map(|(id, side, phase, deadline, op, kind, hash, paid, seq, reason, notice, receipts)| {
            Ok((id, call_entry_from_row((side, phase, deadline, op, kind, hash, paid, seq, reason, notice, receipts))?))
        }).collect()
    }

    async fn call_put(&self, peer: &konsensus_core::NodeId, call_id: &str, entry: &konsensus_core::payloads::call::CallEntry) -> Result<(), StorageError> {
        call_upsert(peer, call_id, entry)?.execute(&self.pool).await?;
        Ok(())
    }

    async fn call_commit_admitted(&self, peer: &konsensus_core::NodeId, call_id: &str, entry: &konsensus_core::payloads::call::CallEntry, id: &MessageId) -> Result<(), StorageError> {
        // One transaction: the grant and the release stand or fall together.
        let mut tx = self.pool.begin().await?;
        call_upsert(peer, call_id, entry)?.execute(&mut *tx).await?;
        sqlx::query("DELETE FROM call_admission_hold WHERE message_id = $1")
            .bind(id.to_hex()).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn call_invite_deliver(&self, id: &MessageId, peer: &konsensus_core::NodeId, call_id: &str, entry: &konsensus_core::payloads::call::CallEntry) -> Result<bool, StorageError> {
        let mut tx = self.pool.begin().await?;
        let (phase, _, accepted) = call_invite_locked(&mut tx, id, peer, call_id).await?;
        // The awaiting row, not the receipt alone, proves no delivery yet: a
        // paid acceptance whose Pending mark was never written also reads 1.
        if phase.as_deref() == Some("awaiting_device") && matches!(accepted, Some(1 | -2)) {
            sqlx::query("UPDATE payment_receipts SET accepted = 1 WHERE message_id = $1 AND sender = $2 AND kind = 400")
                .bind(id.to_hex()).bind(peer.to_hex()).execute(&mut *tx).await?;
            call_upsert(peer, call_id, entry)?.execute(&mut *tx).await?;
            tx.commit().await?;
            return Ok(true);
        }
        if call_invite_delivered(phase.as_deref(), accepted) {
            return Ok(false);
        }
        Err(StorageError::Conversion("call invite receipt not pending".into()))
    }

    async fn call_offer_bind(&self, peer: &konsensus_core::NodeId, call_id: &str, offer: &MessageId) -> Result<(), StorageError> {
        let bound = sqlx::query("UPDATE call_state SET offer_id = $1 WHERE peer = $2 AND call_id = $3 AND side = 'caller'")
            .bind(offer.to_hex()).bind(peer.to_hex()).bind(call_id).execute(&self.pool).await?;
        if bound.rows_affected() != 1 {
            return Err(StorageError::Conversion("no caller call row to bind its offer to".into()));
        }
        Ok(())
    }

    async fn call_offer(&self, peer: &konsensus_core::NodeId, call_id: &str) -> Result<Option<MessageId>, StorageError> {
        let offer: Option<Option<String>> = sqlx::query_scalar("SELECT offer_id FROM call_state WHERE peer = $1 AND call_id = $2")
            .bind(peer.to_hex()).bind(call_id).fetch_optional(&self.pool).await?;
        offer.flatten().map(|hex| MessageId::from_hex(&hex).map_err(|e| StorageError::Conversion(e.to_string()))).transpose()
    }

    async fn call_invite_expire(&self, id: &MessageId, peer: &konsensus_core::NodeId, call_id: &str, deadline_ms: u64) -> Result<crate::CallInviteExpiry, StorageError> {
        let deadline = i64::try_from(deadline_ms).map_err(|_| StorageError::Conversion("call deadline overflow".into()))?;
        let tombstone = deadline.saturating_add(i64::try_from(konsensus_core::payloads::call::TOMBSTONE_MS).unwrap_or(i64::MAX));
        let mut tx = self.pool.begin().await?;
        let (phase, row_deadline, accepted) = call_invite_locked(&mut tx, id, peer, call_id).await?;
        if call_invite_delivered(phase.as_deref(), accepted) {
            return Ok(crate::CallInviteExpiry::Delivered);
        }
        let awaiting = phase.as_deref() == Some("awaiting_device") && row_deadline == Some(deadline);
        if !awaiting && !matches!(accepted, Some(-2 | -3)) {
            return Ok(crate::CallInviteExpiry::Gone);
        }
        sqlx::query("UPDATE payment_receipts SET accepted = -3 WHERE message_id = $1 AND sender = $2 AND kind = 400 AND accepted IN (1, -2, -3)")
            .bind(id.to_hex()).bind(peer.to_hex()).execute(&mut *tx).await?;
        // Held before it is withdrawn: a failed withdrawal stays protected
        // and the held-message sweep retries it.
        sqlx::query("INSERT INTO call_admission_hold (message_id, sender, held_at_ms) SELECT id, sender, 0 FROM messages WHERE id = $1 AND sender = $2 ON CONFLICT DO NOTHING")
            .bind(id.to_hex()).bind(peer.to_hex()).execute(&mut *tx).await?;
        if awaiting {
            sqlx::query("UPDATE call_state SET phase = 'ended', deadline_ms = $1, replay_until_ms = $2 WHERE peer = $3 AND call_id = $4")
                .bind(tombstone).bind(tombstone).bind(peer.to_hex()).bind(call_id).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(crate::CallInviteExpiry::Expired)
    }

    async fn call_delete(&self, peer: &konsensus_core::NodeId, call_id: &str) -> Result<(), StorageError> {
        sqlx::query("DELETE FROM call_state WHERE peer = $1 AND call_id = $2")
            .bind(peer.to_hex()).bind(call_id).execute(&self.pool).await?;
        Ok(())
    }

    async fn call_counts(&self, peer: &konsensus_core::NodeId, now_ms: u64) -> Result<konsensus_core::payloads::call::CallCounts, StorageError> {
        let now = i64::try_from(now_ms).map_err(|_| StorageError::Conversion("call time overflow".into()))?;
        // Open: ours pending, or not ended and before its deadline. Burned: the rest, while protected.
        let (open_peer, open_total, burned_peer, burned_total): (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT \
                COALESCE(SUM(CASE WHEN open = 1 AND peer = $1 THEN 1 ELSE 0 END), 0), \
                COALESCE(SUM(CASE WHEN open = 1 THEN 1 ELSE 0 END), 0), \
                COALESCE(SUM(CASE WHEN open = 0 AND peer = $2 THEN 1 ELSE 0 END), 0), \
                COALESCE(SUM(CASE WHEN open = 0 THEN 1 ELSE 0 END), 0) \
             FROM (SELECT peer, CASE WHEN pending_operation_id IS NOT NULL OR (phase <> 'ended' AND (CASE WHEN phase = 'live' THEN deadline_ms >= $3 ELSE deadline_ms > $3 END)) THEN 1 ELSE 0 END AS open \
                   FROM call_state WHERE replay_until_ms > $4 OR pending_operation_id IS NOT NULL OR free_reply_receipts IS NOT NULL OR EXISTS (SELECT 1 FROM call_media_heads h WHERE h.peer = call_state.peer AND h.call_id = call_state.call_id AND h.completed = 0)) AS rows")
            .bind(peer.to_hex()).bind(peer.to_hex()).bind(now).bind(now).fetch_one(&self.pool).await?;
        let n = |v: i64| u64::try_from(v).unwrap_or(0);
        Ok(konsensus_core::payloads::call::CallCounts { open_peer: n(open_peer), open_total: n(open_total), burned_peer: n(burned_peer), burned_total: n(burned_total) })
    }

    async fn call_evict_burned(&self, peer: Option<&konsensus_core::NodeId>, replay_until_at_most: u64, now_ms: u64, max: u64) -> Result<u64, StorageError> {
        let ms = |v: u64| i64::try_from(v).map_err(|_| StorageError::Conversion("call time overflow".into()));
        let done = sqlx::query(
            "DELETE FROM call_state WHERE (peer, call_id) IN (SELECT peer, call_id FROM call_state \
             WHERE ($1::TEXT IS NULL OR peer = $2) AND pending_operation_id IS NULL AND free_reply_receipts IS NULL AND (phase = 'ended' OR deadline_ms <= $3) \
             AND replay_until_ms <= $4 AND NOT EXISTS (SELECT 1 FROM call_media_heads h WHERE h.peer = call_state.peer AND h.call_id = call_state.call_id AND h.completed = 0) ORDER BY replay_until_ms LIMIT $5)")
            .bind(peer.map(|p| p.to_hex())).bind(peer.map(|p| p.to_hex()))
            .bind(ms(now_ms)?).bind(ms(replay_until_at_most)?).bind(ms(max)?)
            .execute(&self.pool).await?;
        Ok(done.rows_affected())
    }

    async fn call_pending(&self) -> Result<Vec<(konsensus_core::NodeId, String, konsensus_core::payloads::call::CallEntry)>, StorageError> {
        let rows: Vec<(String, String, String, String, i64, Option<String>, Option<i64>, Option<String>, Option<i64>, i64, Option<String>, i64, Option<String>)> = sqlx::query_as(
            "SELECT peer, call_id, side, phase, deadline_ms, pending_operation_id, pending_kind, pending_request_hash, paid_until_ms, next_block_seq, end_reason, unpaid_notice_used, free_reply_receipts FROM call_state WHERE pending_operation_id IS NOT NULL")
            .fetch_all(&self.pool).await?;
        rows.into_iter().map(|(peer, id, side, phase, deadline, op, kind, hash, paid, seq, reason, notice, receipts)| {
            let peer = konsensus_core::NodeId::from_hex(&peer).map_err(|_| StorageError::Conversion("call state: bad peer".into()))?;
            Ok((peer, id, call_entry_from_row((side, phase, deadline, op, kind, hash, paid, seq, reason, notice, receipts))?))
        }).collect()
    }

    async fn call_live(&self) -> Result<Vec<(konsensus_core::NodeId, String, konsensus_core::payloads::call::CallEntry)>, StorageError> {
        let rows: Vec<(String, String, String, String, i64, Option<String>, Option<i64>, Option<String>, Option<i64>, i64, Option<String>, i64, Option<String>)> = sqlx::query_as(
            "SELECT peer, call_id, side, phase, deadline_ms, pending_operation_id, pending_kind, pending_request_hash, paid_until_ms, next_block_seq, end_reason, unpaid_notice_used, free_reply_receipts FROM call_state WHERE phase = 'live' ORDER BY deadline_ms LIMIT $1")
            .bind(konsensus_core::payloads::call::MAX_OPEN_CALLS as i64).fetch_all(&self.pool).await?;
        rows.into_iter().map(|(peer, id, side, phase, deadline, op, kind, hash, paid, seq, reason, notice, receipts)| {
            let peer = konsensus_core::NodeId::from_hex(&peer).map_err(|_| StorageError::Conversion("call state: bad peer".into()))?;
            Ok((peer, id, call_entry_from_row((side, phase, deadline, op, kind, hash, paid, seq, reason, notice, receipts))?))
        }).collect()
    }

    async fn call_block_invoice_count(&self, peer: &NodeId, call_id: &str, seq: u32) -> Result<u32, StorageError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM call_block_invoices WHERE peer = $1 AND call_id = $2 AND seq = $3")
            .bind(peer.to_hex()).bind(call_id).bind(i64::from(seq)).fetch_one(&self.pool).await?;
        u32::try_from(count).map_err(|_| StorageError::Conversion("call block invoice count overflow".into()))
    }

    async fn record_call_block_invoice(&self, peer: &NodeId, call_id: &str, seq: u32, payment_hash: &[u8; 32], retain_until_ms: u64) -> Result<(), StorageError> {
        let until = i64::try_from(retain_until_ms).map_err(|_| StorageError::Conversion("call invoice time overflow".into()))?;
        let mut tx = self.pool.begin().await?;
        // Serialize issuance for this tuple even when it has no rows yet.
        // The following statement gets a fresh snapshot after the lock wait.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("call_block_invoice:{}:{call_id}:{seq}", peer.to_hex()))
            .execute(&mut *tx).await?;
        let inserted = sqlx::query("INSERT INTO call_block_invoices (payment_hash, peer, call_id, seq, retain_until_ms) SELECT $1, $2, $3, $4, $5 WHERE (SELECT COUNT(*) FROM call_block_invoices WHERE peer = $2 AND call_id = $3 AND seq = $4) < $6")
            .bind(hex::encode(payment_hash)).bind(peer.to_hex()).bind(call_id).bind(i64::from(seq)).bind(until)
            .bind(i64::from(konsensus_core::payloads::call::MAX_CALL_BLOCK_INVOICES))
            .execute(&mut *tx).await?;
        if inserted.rows_affected() == 0 {
            return Err(StorageError::Conversion("call block invoice capacity reached".into()));
        }
        tx.commit().await?;
        Ok(())
    }

    async fn has_call_block_invoice(&self, peer: &NodeId, call_id: &str, seq: u32, payment_hash: &[u8; 32]) -> Result<bool, StorageError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM call_block_invoices WHERE payment_hash = $1 AND peer = $2 AND call_id = $3 AND seq = $4")
            .bind(hex::encode(payment_hash)).bind(peer.to_hex()).bind(call_id).bind(i64::from(seq))
            .fetch_one(&self.pool).await?;
        Ok(count == 1)
    }

    async fn call_awaiting(&self) -> Result<Vec<(konsensus_core::NodeId, String, konsensus_core::payloads::call::CallEntry)>, StorageError> {
        let rows: Vec<(String, String, String, String, i64, Option<String>, Option<i64>, Option<String>, Option<i64>, i64, Option<String>, i64, Option<String>)> = sqlx::query_as(
            "SELECT peer, call_id, side, phase, deadline_ms, pending_operation_id, pending_kind, pending_request_hash, paid_until_ms, next_block_seq, end_reason, unpaid_notice_used, free_reply_receipts FROM call_state WHERE side = 'callee' AND phase = 'awaiting_device' ORDER BY peer, call_id LIMIT $1")
            .bind(konsensus_core::payloads::call::MAX_OPEN_CALLS as i64).fetch_all(&self.pool).await?;
        rows.into_iter().map(|(peer, id, side, phase, deadline, op, kind, hash, paid, seq, reason, notice, receipts)| {
            let peer = konsensus_core::NodeId::from_hex(&peer).map_err(|_| StorageError::Conversion("call state: bad peer".into()))?;
            Ok((peer, id, call_entry_from_row((side, phase, deadline, op, kind, hash, paid, seq, reason, notice, receipts))?))
        }).collect()
    }

    async fn call_with_free_reply_receipts(&self, after: Option<(&[u8], &[u8])>, max: u32) -> Result<crate::FreeReplyReceiptPage, StorageError> {
        // Untyped rows keyed by their raw bytes, in byte order: every stored
        // row has a usable key, and a column holding a value of the wrong type
        // fails only its own row, never the page. Query errors stay errors.
        let rows = sqlx::query(
            "SELECT convert_to(peer, 'UTF8'), convert_to(call_id, 'UTF8'), side, phase, deadline_ms, pending_operation_id, pending_kind, pending_request_hash, paid_until_ms, next_block_seq, end_reason, unpaid_notice_used, free_reply_receipts FROM call_state WHERE free_reply_receipts IS NOT NULL AND ($1::BYTEA IS NULL OR convert_to(peer, 'UTF8') > $1 OR (convert_to(peer, 'UTF8') = $1 AND convert_to(call_id, 'UTF8') > $2)) ORDER BY convert_to(peer, 'UTF8'), convert_to(call_id, 'UTF8') LIMIT $3")
            .bind(after.map(|(p, _)| p)).bind(after.map(|(_, c)| c))
            .bind(i64::from(max)).fetch_all(&self.pool).await?;
        let mut page = crate::FreeReplyReceiptPage { rows: Vec::with_capacity(rows.len()), scanned: rows.len(), last_key: None };
        let mut unkeyed = 0usize;
        for row in &rows {
            use sqlx::Row;
            let peer_key: Vec<u8> = row.try_get::<Option<Vec<u8>>, _>(0).ok().flatten().unwrap_or_default();
            let call_key: Vec<u8> = row.try_get::<Option<Vec<u8>>, _>(1).ok().flatten().unwrap_or_default();
            match (String::from_utf8(peer_key.clone()), String::from_utf8(call_key.clone())) {
                (Ok(peer), Ok(id)) => {
                    let entry = free_reply_receipt_entry(row, &peer);
                    page.rows.push((peer, id, entry));
                }
                _ => unkeyed += 1,
            }
            page.last_key = Some((peer_key, call_key));
        }
        if unkeyed > 0 {
            tracing::warn!(rows = unkeyed, "call rows holding free-reply receipts have unreadable keys; left untouched");
        }
        Ok(page)
    }

    async fn call_sweep(&self, now_ms: u64, max: u32) -> Result<u64, StorageError> {
        let now = i64::try_from(now_ms).map_err(|_| StorageError::Conversion("call time overflow".into()))?;
        // Reclaim legacy caller reservations once no interval can be resumed.
        // The independent outbox operation retains all payment evidence.
        sqlx::query("UPDATE call_state SET pending_operation_id = NULL, pending_kind = NULL, pending_request_hash = NULL WHERE (peer, call_id) IN (SELECT peer, call_id FROM call_state WHERE phase = 'ended' AND side = 'caller' AND pending_kind = 404 AND pending_operation_id IS NOT NULL AND (end_reason IS NULL OR end_reason <> 'unpaid' OR deadline_ms - $3 + $4 < $1) ORDER BY deadline_ms LIMIT $2)")
            .bind(now).bind(i64::from(max))
            .bind(konsensus_core::payloads::call::TOMBSTONE_MS as i64)
            .bind(konsensus_core::payloads::call::CALL_BLOCK_RESUME_MS as i64)
            .execute(&self.pool).await?;
        sqlx::query("DELETE FROM call_block_invoices WHERE payment_hash IN (SELECT payment_hash FROM call_block_invoices WHERE retain_until_ms < $1 ORDER BY retain_until_ms LIMIT $2)")
            .bind(now).bind(i64::from(max)).execute(&self.pool).await?;
        let done = sqlx::query("DELETE FROM call_state WHERE (peer, call_id) IN (SELECT peer, call_id FROM call_state WHERE replay_until_ms <= $1 AND (pending_operation_id IS NULL OR (phase = 'ended' AND side = 'caller' AND pending_kind = 404)) AND free_reply_receipts IS NULL AND NOT EXISTS (SELECT 1 FROM call_media_heads h WHERE h.peer = call_state.peer AND h.call_id = call_state.call_id AND h.completed = 0) ORDER BY replay_until_ms LIMIT $2)")
            .bind(now).bind(i64::from(max)).execute(&self.pool).await?;
        Ok(done.rows_affected())
    }

    async fn reject_accepted_envelope(&self, envelope: &konsensus_core::UkmEnvelope) -> Result<(), StorageError> {
        let id = envelope.id.to_hex();
        let mut tx = self.pool.begin().await?;
        // Hold-first lock order, shared with the sweep and the calendar admission.
        sqlx::query_as::<_, (String,)>("SELECT message_id FROM call_admission_hold WHERE message_id = $1 FOR UPDATE")
            .bind(&id).fetch_optional(&mut *tx).await?;
        sqlx::query("DELETE FROM messages WHERE id = $1 AND sender = $2")
            .bind(&id).bind(envelope.sender.to_hex()).execute(&mut *tx).await?;
        sqlx::query("UPDATE payment_receipts SET accepted = CASE WHEN accepted IN (-2, -3) OR kind = 400 THEN -3 ELSE -1 END WHERE payment_hash = $1 AND message_id = $2")
            .bind(hex::encode(envelope.payment_proof.payment_hash)).bind(&id).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM call_admission_hold WHERE message_id = $1")
            .bind(&id).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn is_application_rejected(&self, envelope: &konsensus_core::UkmEnvelope) -> Result<bool, StorageError> {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM payment_receipts WHERE payment_hash = $1 AND message_id = $2 AND sender = $3 AND accepted = -1")
            .bind(hex::encode(envelope.payment_proof.payment_hash)).bind(envelope.id.to_hex()).bind(envelope.sender.to_hex())
            .fetch_one(&self.pool).await?;
        Ok(n > 0)
    }

    async fn call_admission_hold(&self, envelope: &konsensus_core::UkmEnvelope, now_ms: u64) -> Result<bool, StorageError> {
        let id = envelope.id.to_hex();
        let now = i64::try_from(now_ms).map_err(|_| StorageError::Conversion("call time overflow".into()))?;
        let done = sqlx::query("INSERT INTO call_admission_hold (message_id, sender, held_at_ms) SELECT $1::TEXT, $2::TEXT, $3::BIGINT WHERE NOT EXISTS (SELECT 1 FROM messages WHERE id = $4::TEXT) ON CONFLICT DO NOTHING")
            .bind(&id).bind(envelope.sender.to_hex()).bind(now).bind(&id).execute(&self.pool).await?;
        Ok(done.rows_affected() == 1)
    }

    async fn call_admission_rehold(&self, envelope: &konsensus_core::UkmEnvelope) -> Result<(), StorageError> {
        sqlx::query("INSERT INTO call_admission_hold (message_id, sender, held_at_ms) SELECT id, sender, 0 FROM messages WHERE id = $1 AND sender = $2 ON CONFLICT DO NOTHING")
            .bind(envelope.id.to_hex()).bind(envelope.sender.to_hex()).execute(&self.pool).await?;
        Ok(())
    }

    async fn call_admission_release(&self, id: &MessageId) -> Result<(), StorageError> {
        sqlx::query("DELETE FROM call_admission_hold WHERE message_id = $1")
            .bind(id.to_hex()).execute(&self.pool).await?;
        Ok(())
    }

    async fn call_admission_held(&self, id: &MessageId) -> Result<bool, StorageError> {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM call_admission_hold WHERE message_id = $1")
            .bind(id.to_hex()).fetch_one(&self.pool).await?;
        Ok(n > 0)
    }

    async fn call_admission_withdraw(&self, held_before_ms: u64) -> Result<u64, StorageError> {
        let before = i64::try_from(held_before_ms).unwrap_or(i64::MAX);
        let mut tx = self.pool.begin().await?;
        // Lock the candidate holds first and act only on the locked set: a
        // concurrent admission that already consumed a hold (it locks the hold
        // row first as well) is skipped once it commits, and one that starts
        // after this lock finds the hold gone and rolls back.
        let held: Vec<(String, String)> = sqlx::query_as("SELECT message_id, sender FROM call_admission_hold WHERE held_at_ms < $1 FOR UPDATE")
            .bind(before).fetch_all(&mut *tx).await?;
        let mut done = 0u64;
        for (message_id, sender) in &held {
            sqlx::query("UPDATE payment_receipts SET accepted = CASE WHEN accepted IN (-2, -3) OR kind = 400 THEN -3 ELSE -1 END WHERE message_id = $1 AND sender = $2")
                .bind(message_id).bind(sender).execute(&mut *tx).await?;
            sqlx::query("DELETE FROM messages WHERE id = $1 AND sender = $2")
                .bind(message_id).bind(sender).execute(&mut *tx).await?;
            done += sqlx::query("DELETE FROM call_admission_hold WHERE message_id = $1")
                .bind(message_id).execute(&mut *tx).await?.rows_affected();
        }
        tx.commit().await?;
        Ok(done)
    }

    async fn has_nonce(&self, nonce: &Nonce) -> Result<bool, StorageError> {
        let nonce_hex = hex::encode(nonce.as_bytes());

        let row = sqlx::query_as::<_, (i64,)>(
            "SELECT COUNT(*) FROM nonces WHERE nonce_hex = $1",
        )
        .bind(&nonce_hex)
        .fetch_one(&self.pool)
        .await?;

        Ok(row.0 > 0)
    }

    async fn cleanup_expired_nonces(&self, max_age_secs: u64) -> Result<u64, StorageError> {
        let result = sqlx::query(
            "DELETE FROM nonces WHERE received_at < NOW() - make_interval(secs => $1::double precision)",
        )
        .bind(i64::try_from(max_age_secs.min(i64::MAX as u64)).unwrap_or(i64::MAX))
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected())
    }

    // ── E2EE Sessions ──────────────────────────────────────────────────

    async fn store_session(
        &self,
        peer_id: &NodeId,
        state_blob: &[u8],
    ) -> Result<(), StorageError> {
        let pid = peer_id.to_hex();

        sqlx::query(
            "INSERT INTO sessions (peer_id, state_blob, updated_at) \
             VALUES ($1, $2, NOW()) \
             ON CONFLICT(peer_id) DO UPDATE SET \
             state_blob = EXCLUDED.state_blob, \
             updated_at = NOW()",
        )
        .bind(&pid)
        .bind(state_blob)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn load_session(
        &self,
        peer_id: &NodeId,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let pid = peer_id.to_hex();

        let row = sqlx::query_as::<_, (Vec<u8>,)>(
            "SELECT state_blob FROM sessions WHERE peer_id = $1",
        )
        .bind(&pid)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|(blob,)| blob))
    }

    async fn delete_session(&self, peer_id: &NodeId) -> Result<bool, StorageError> {
        let pid = peer_id.to_hex();
        let result = sqlx::query("DELETE FROM sessions WHERE peer_id = $1")
            .bind(&pid)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn list_sessions(&self) -> Result<Vec<NodeId>, StorageError> {
        let rows = sqlx::query_as::<_, (String,)>(
            SESSIONS_SELECT,
        )
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|(pid,)| {
                NodeId::from_hex(&pid)
                    .map_err(|e| StorageError::Conversion(format!("session peer_id: {e}")))
            })
            .collect()
    }

    // ── Pending Deliveries ──────────────────────────────────────────────

    async fn queue_pending_delivery(
        &self,
        message_id: &MessageId,
        recipient: &NodeId,
    ) -> Result<(), StorageError> {
        let mid = message_id.to_hex();
        let rid = recipient.to_hex();

        sqlx::query(
            "INSERT INTO pending_deliveries (message_id, recipient_id) VALUES ($1, $2) \
             ON CONFLICT DO NOTHING",
        )
        .bind(&mid)
        .bind(&rid)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn get_pending_for_peer(
        &self,
        recipient: &NodeId,
    ) -> Result<Vec<(MessageId, u32)>, StorageError> {
        let rid = recipient.to_hex();

        let rows = sqlx::query_as::<_, (String, i32)>(PENDING_FOR_PEER_SELECT)
            .bind(&rid)
            .fetch_all(&self.pool)
            .await?;

        rows.into_iter()
            .map(|(mid, attempts)| {
                let id = MessageId::from_hex(&mid)
                    .map_err(|e| StorageError::Conversion(format!("pending message_id: {e}")))?;
                let att = u32::try_from(attempts)
                    .map_err(|_| StorageError::Conversion(format!("attempts out of u32 range: {attempts}")))?;
                Ok((id, att))
            })
            .collect()
    }

    async fn remove_pending_delivery(
        &self,
        message_id: &MessageId,
        recipient: &NodeId,
    ) -> Result<(), StorageError> {
        let mid = message_id.to_hex();
        let rid = recipient.to_hex();

        sqlx::query(
            "DELETE FROM pending_deliveries WHERE message_id = $1 AND recipient_id = $2",
        )
        .bind(&mid)
        .bind(&rid)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn increment_pending_attempts(
        &self,
        message_id: &MessageId,
        recipient: &NodeId,
    ) -> Result<(), StorageError> {
        let mid = message_id.to_hex();
        let rid = recipient.to_hex();

        sqlx::query(
            "UPDATE pending_deliveries SET attempts = attempts + 1 \
             WHERE message_id = $1 AND recipient_id = $2 AND state != 'failed_paid'",
        )
        .bind(&mid)
        .bind(&rid)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn get_pending_peers(&self) -> Result<Vec<NodeId>, StorageError> {
        let rows = sqlx::query_as::<_, (String,)>(
            PENDING_PEERS_SELECT,
        )
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|(rid,)| {
                NodeId::from_hex(&rid)
                    .map_err(|e| StorageError::Conversion(format!("pending recipient_id: {e}")))
            })
            .collect()
    }

    async fn count_pending_deliveries(&self) -> Result<u64, StorageError> {
        let row = sqlx::query_as::<_, (i64,)>(
            "SELECT COUNT(*) FROM pending_deliveries",
        )
        .fetch_one(&self.pool)
        .await?;

        // COUNT(*) is always non-negative; clamp for safety
        Ok(u64::try_from(row.0).unwrap_or(0))
    }

    async fn clear_pending_for_peer(&self, recipient: &NodeId) -> Result<u64, StorageError> {
        let recipient_hex = recipient.to_hex();
        let result = sqlx::query(
            "DELETE FROM pending_deliveries WHERE recipient_id = $1",
        )
        .bind(&recipient_hex)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected())
    }

    async fn cleanup_stale_pending(&self, max_attempts: u32) -> Result<u64, StorageError> {
        let result = sqlx::query(
            "UPDATE pending_deliveries SET state = 'stalled' WHERE attempts >= $1 AND state = 'pending'",
        )
        .bind(max_attempts as i64)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected())
    }

    // ── Files ──────────────────────────────────────────────────────────

    async fn store_file(&self, file: &FileRecord) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO files (id, filename, mime_type, size_bytes, blake3_hash, sender, message_id, data) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&file.id)
        .bind(&file.filename)
        .bind(&file.mime_type)
        .bind(i64::try_from(file.size_bytes)
            .map_err(|_| StorageError::Conversion(format!("file size overflows i64: {}", file.size_bytes)))?)
        .bind(&file.blake3_hash)
        .bind(&file.sender)
        .bind(&file.message_id)
        .bind(&file.data)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn get_file(&self, id: &str) -> Result<Option<FileRecord>, StorageError> {
        let row = sqlx::query_as::<_, (
            String, String, String, i64, String, String, Option<String>, Vec<u8>, String,
        )>(
            "SELECT id, filename, mime_type, size_bytes, blake3_hash, sender, message_id, data, \
             to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') \
             FROM files WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|(id, filename, mime_type, size_bytes, blake3_hash, sender, message_id, data, created_at)| {
            FileRecord {
                id,
                filename,
                mime_type,
                size_bytes: u64::try_from(size_bytes).unwrap_or_else(|_| {
                    tracing::warn!(size_bytes, "negative file size in DB, clamping to 0");
                    0
                }),
                blake3_hash,
                sender,
                message_id,
                data,
                created_at,
            }
        }))
    }

    async fn get_file_metadata(&self, id: &str) -> Result<Option<FileMetadata>, StorageError> {
        let row = sqlx::query_as::<_, (
            String, String, String, i64, String, String, Option<String>, String,
        )>(
            "SELECT id, filename, mime_type, size_bytes, blake3_hash, sender, message_id, \
             to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') \
             FROM files WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|(id, filename, mime_type, size_bytes, blake3_hash, sender, message_id, created_at)| {
            FileMetadata {
                id,
                filename,
                mime_type,
                size_bytes: u64::try_from(size_bytes).unwrap_or_else(|_| {
                    tracing::warn!(size_bytes, "negative file size in DB, clamping to 0");
                    0
                }),
                blake3_hash,
                sender,
                message_id,
                created_at,
            }
        }))
    }

    async fn list_files(&self, limit: u32) -> Result<Vec<FileMetadata>, StorageError> {
        Ok(self.file_page(limit, None).await?.into_iter().map(|row| row.metadata).collect())
    }

    async fn file_page(&self, limit: u32, cursor: Option<&crate::ListCursor<String>>) -> Result<Vec<crate::FileListRow>, StorageError> {
        let mut query = sqlx::QueryBuilder::<sqlx::Postgres>::new("SELECT id, filename, mime_type, size_bytes, blake3_hash, sender, message_id, to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"'), to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') FROM files");
        if let Some(cursor) = cursor {
            query.push(" WHERE (created_at, id) < (").push_bind(&cursor.timestamp).push("::timestamptz, ").push_bind(&cursor.id).push(")");
        }
        query.push(" ORDER BY created_at DESC, id DESC LIMIT ").push_bind(i64::from(limit));
        let rows = query.build_query_as::<(
            String, String, String, i64, String, String, Option<String>, String, String,
        )>().fetch_all(&self.pool).await?;

        Ok(rows.into_iter().map(|(id, filename, mime_type, size_bytes, blake3_hash, sender, message_id, created_at, exact_timestamp)| {
            let cursor = crate::ListCursor { timestamp: exact_timestamp, id: id.clone() };
            let metadata = FileMetadata {
                id,
                filename,
                mime_type,
                size_bytes: u64::try_from(size_bytes).unwrap_or_else(|_| {
                    tracing::warn!(size_bytes, "negative file size in DB, clamping to 0");
                    0
                }),
                blake3_hash,
                sender,
                message_id,
                created_at,
            };
            crate::FileListRow { metadata, cursor }
        }).collect())
    }

    async fn delete_file(&self, id: &str) -> Result<bool, StorageError> {
        let result = sqlx::query("DELETE FROM files WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    // ── Plaintext Cache ─────────────────────────────────────────────────

    async fn store_message_plaintext(
        &self,
        id: &MessageId,
        encrypted_plaintext: &[u8],
    ) -> Result<(), StorageError> {
        sqlx::query("UPDATE messages SET plaintext_enc = $1 WHERE id = $2")
            .bind(encrypted_plaintext)
            .bind(id.to_hex())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn get_message_plaintext(
        &self,
        id: &MessageId,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let row: Option<(Option<Vec<u8>>,)> =
            sqlx::query_as("SELECT plaintext_enc FROM messages WHERE id NOT IN (SELECT message_id FROM call_admission_hold) AND id = $1")
                .bind(id.to_hex())
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.and_then(|(data,)| data))
    }

    async fn invite_schema_capabilities(
        &self,
    ) -> Result<InviteSchemaCapabilities, StorageError> {
        let columns: Vec<String> = sqlx::query_scalar(
            "SELECT column_name FROM information_schema.columns \
             WHERE table_schema = current_schema() AND table_name = 'invites_issued'",
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(InviteSchemaCapabilities {
            addr_column: columns.iter().any(|name| name == "addr"),
            max_fee_rate_sat_per_vb_column: columns
                .iter()
                .any(|name| name == "max_fee_rate_sat_per_vb"),
            channel_open_intent_expiry_unix_column: columns
                .iter()
                .any(|name| name == "channel_open_intent_expiry_unix"),
        })
    }

    async fn add_invite_issued(&self, record: &InviteIssuedRecord) -> Result<(), StorageError> {
        let expiry_unix = i64::try_from(record.expiry_unix).map_err(|_| {
            StorageError::Conversion(format!("expiry_unix overflows i64: {}", record.expiry_unix))
        })?;
        let channel_size_hint_sats = record.channel_size_hint_sats.map(i64::from);
        let max_fee_rate_sat_per_vb = record.max_fee_rate_sat_per_vb.map(i64::from);
        let channel_open_intent_expiry_unix = record
            .channel_open_intent_expiry_unix
            .map(i64::try_from)
            .transpose()
            .map_err(|_| StorageError::Conversion("channel_open_intent_expiry_unix overflows i64".into()))?;
        let created_at = i64::try_from(record.created_at).map_err(|_| {
            StorageError::Conversion(format!("created_at overflows i64: {}", record.created_at))
        })?;
        let accepted_at = record
            .accepted_at
            .map(i64::try_from)
            .transpose()
            .map_err(|_| StorageError::Conversion("accepted_at overflows i64".into()))?;
        let revoked_at = record
            .revoked_at
            .map(i64::try_from)
            .transpose()
            .map_err(|_| StorageError::Conversion("revoked_at overflows i64".into()))?;

        sqlx::query(
            "INSERT INTO invites_issued \
             (id, invitee_pubkey, expiry_unix, channel_size_hint_sats, addr, max_fee_rate_sat_per_vb, channel_open_intent_expiry_unix, nonce, state, created_at, accepted_at, revoked_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(record.id.as_bytes().as_slice())
        .bind(record.invitee_pubkey.as_slice())
        .bind(expiry_unix)
        .bind(channel_size_hint_sats)
        .bind(&record.addr)
        .bind(max_fee_rate_sat_per_vb)
        .bind(channel_open_intent_expiry_unix)
        .bind(record.nonce.as_slice())
        .bind(record.state.to_string())
        .bind(created_at)
        .bind(accepted_at)
        .bind(revoked_at)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn add_invite_and_whitelist(
        &self,
        invite: &InviteIssuedRecord,
        peer_pubkey: [u8; 32],
    ) -> Result<(), StorageError> {
        let expiry_unix = i64::try_from(invite.expiry_unix).map_err(|_| {
            StorageError::Conversion(format!("expiry_unix overflows i64: {}", invite.expiry_unix))
        })?;
        let channel_size_hint_sats = invite.channel_size_hint_sats.map(i64::from);
        let max_fee_rate_sat_per_vb = invite.max_fee_rate_sat_per_vb.map(i64::from);
        let channel_open_intent_expiry_unix = invite
            .channel_open_intent_expiry_unix
            .map(i64::try_from)
            .transpose()
            .map_err(|_| StorageError::Conversion("channel_open_intent_expiry_unix overflows i64".into()))?;
        let created_at = i64::try_from(invite.created_at).map_err(|_| {
            StorageError::Conversion(format!("created_at overflows i64: {}", invite.created_at))
        })?;
        let accepted_at = invite
            .accepted_at
            .map(i64::try_from)
            .transpose()
            .map_err(|_| StorageError::Conversion("accepted_at overflows i64".into()))?;
        let revoked_at = invite
            .revoked_at
            .map(i64::try_from)
            .transpose()
            .map_err(|_| StorageError::Conversion("revoked_at overflows i64".into()))?;

        let node_id = NodeId::from_bytes(peer_pubkey).to_hex();
        let mut tx = self.pool.begin().await?;

        sqlx::query(
            "INSERT INTO invites_issued \
             (id, invitee_pubkey, expiry_unix, channel_size_hint_sats, addr, max_fee_rate_sat_per_vb, channel_open_intent_expiry_unix, nonce, state, created_at, accepted_at, revoked_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(invite.id.as_bytes().as_slice())
        .bind(invite.invitee_pubkey.as_slice())
        .bind(expiry_unix)
        .bind(channel_size_hint_sats)
        .bind(&invite.addr)
        .bind(max_fee_rate_sat_per_vb)
        .bind(channel_open_intent_expiry_unix)
        .bind(invite.nonce.as_slice())
        .bind(invite.state.to_string())
        .bind(created_at)
        .bind(accepted_at)
        .bind(revoked_at)
        .execute(&mut *tx)
        .await
        .map_err(StorageError::Database)?;

        let mut metadata = sqlx::query_as::<_, (String,)>(
            "SELECT metadata_json FROM peers WHERE node_id = $1",
        )
        .bind(&node_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(StorageError::Database)?
        .and_then(|(json,)| serde_json::from_str::<serde_json::Value>(&json).ok())
        .filter(|v| v.is_object())
        .unwrap_or_else(|| serde_json::json!({}));

        metadata["invite_ref"] = serde_json::Value::String(invite.id.to_string());
        metadata["whitelist_source"] = serde_json::Value::String("invite".to_string());
        let metadata_json = serde_json::to_string(&metadata)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;

        sqlx::query(
            "INSERT INTO peers (node_id, address, last_seen, display_name, metadata_json) \
             VALUES ($1, NULL, NULL, NULL, $2) \
             ON CONFLICT(node_id) DO UPDATE SET metadata_json = EXCLUDED.metadata_json",
        )
        .bind(&node_id)
        .bind(&metadata_json)
        .execute(&mut *tx)
        .await
        .map_err(StorageError::Database)?;

        tx.commit().await.map_err(StorageError::Database)?;
        Ok(())
    }

    async fn add_invite_and_whitelist_with_peer_metadata(
        &self,
        invite: &InviteIssuedRecord,
        peer_pubkey: [u8; 32],
        metadata_json: &str,
    ) -> Result<(), StorageError> {
        let expiry_unix = i64::try_from(invite.expiry_unix).map_err(|_| {
            StorageError::Conversion(format!("expiry_unix overflows i64: {}", invite.expiry_unix))
        })?;
        let channel_size_hint_sats = invite.channel_size_hint_sats.map(i64::from);
        let max_fee_rate_sat_per_vb = invite.max_fee_rate_sat_per_vb.map(i64::from);
        let channel_open_intent_expiry_unix = invite
            .channel_open_intent_expiry_unix
            .map(i64::try_from)
            .transpose()
            .map_err(|_| StorageError::Conversion("channel_open_intent_expiry_unix overflows i64".into()))?;
        let created_at = i64::try_from(invite.created_at).map_err(|_| {
            StorageError::Conversion(format!("created_at overflows i64: {}", invite.created_at))
        })?;
        let accepted_at = invite
            .accepted_at
            .map(i64::try_from)
            .transpose()
            .map_err(|_| StorageError::Conversion("accepted_at overflows i64".into()))?;
        let revoked_at = invite
            .revoked_at
            .map(i64::try_from)
            .transpose()
            .map_err(|_| StorageError::Conversion("revoked_at overflows i64".into()))?;

        let node_id = NodeId::from_bytes(peer_pubkey).to_hex();
        let mut tx = self.pool.begin().await.map_err(StorageError::Database)?;

        sqlx::query(
            "INSERT INTO invites_issued \
             (id, invitee_pubkey, expiry_unix, channel_size_hint_sats, addr, max_fee_rate_sat_per_vb, channel_open_intent_expiry_unix, nonce, state, created_at, accepted_at, revoked_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(invite.id.as_bytes().as_slice())
        .bind(invite.invitee_pubkey.as_slice())
        .bind(expiry_unix)
        .bind(channel_size_hint_sats)
        .bind(&invite.addr)
        .bind(max_fee_rate_sat_per_vb)
        .bind(channel_open_intent_expiry_unix)
        .bind(invite.nonce.as_slice())
        .bind(invite.state.to_string())
        .bind(created_at)
        .bind(accepted_at)
        .bind(revoked_at)
        .execute(&mut *tx)
        .await
        .map_err(StorageError::Database)?;

        // Overwrite the peer metadata wholesale with the caller-supplied blob.
        // For the EncryptedStorage wrapper this is an opaque ciphertext scalar,
        // so the backend must never parse/merge it — the caller already merged
        // `invite_ref` / `whitelist_source` before encrypting.
        sqlx::query(
            "INSERT INTO peers (node_id, address, last_seen, display_name, metadata_json) \
             VALUES ($1, NULL, NULL, NULL, $2) \
             ON CONFLICT(node_id) DO UPDATE SET metadata_json = EXCLUDED.metadata_json",
        )
        .bind(&node_id)
        .bind(metadata_json)
        .execute(&mut *tx)
        .await
        .map_err(StorageError::Database)?;

        tx.commit().await.map_err(StorageError::Database)?;
        Ok(())
    }

    async fn find_invite_issued(
        &self,
        id: &uuid::Uuid,
    ) -> Result<Option<InviteIssuedRecord>, StorageError> {
        let row = sqlx::query_as::<
            _,
            (
                Vec<u8>,
                Vec<u8>,
                i64,
                Option<i64>,
                String,
                Option<i64>,
                Option<i64>,
                Vec<u8>,
                String,
                i64,
                Option<i64>,
                Option<i64>,
            ),
        >(
            "SELECT id, invitee_pubkey, expiry_unix, channel_size_hint_sats, addr, max_fee_rate_sat_per_vb, channel_open_intent_expiry_unix, nonce, state, created_at, accepted_at, revoked_at \
             FROM invites_issued WHERE id = $1",
        )
        .bind(id.as_bytes().as_slice())
        .fetch_optional(&self.pool)
        .await?;

        row.map(|r| {
            let id_bytes: [u8; 16] = r
                .0
                .try_into()
                .map_err(|_| StorageError::Conversion("invalid invites_issued.id length".into()))?;
            let invitee_pubkey: [u8; 32] = r.1.try_into().map_err(|_| {
                StorageError::Conversion("invalid invites_issued.invitee_pubkey length".into())
            })?;
            let nonce: [u8; 16] = r.7.try_into().map_err(|_| {
                StorageError::Conversion("invalid invites_issued.nonce length".into())
            })?;
            let expiry_unix = u64::try_from(r.2).map_err(|_| {
                StorageError::Conversion(format!("negative invites_issued.expiry_unix: {}", r.2))
            })?;
            let channel_size_hint_sats = r
                .3
                .map(u32::try_from)
                .transpose()
                .map_err(|_| StorageError::Conversion("channel_size_hint_sats out of range".into()))?;
            let max_fee_rate_sat_per_vb = r
                .5
                .map(u32::try_from)
                .transpose()
                .map_err(|_| StorageError::Conversion("max_fee_rate_sat_per_vb out of range".into()))?;
            let channel_open_intent_expiry_unix = r
                .6
                .map(u64::try_from)
                .transpose()
                .map_err(|_| StorageError::Conversion("channel_open_intent_expiry_unix out of range".into()))?;
            let state = InviteState::from_str(&r.8)
                .map_err(|e| StorageError::Conversion(format!("invalid invites_issued.state: {e}")))?;
            let created_at = u64::try_from(r.9).map_err(|_| {
                StorageError::Conversion(format!("negative invites_issued.created_at: {}", r.9))
            })?;
            let accepted_at = r
                .10
                .map(u64::try_from)
                .transpose()
                .map_err(|_| StorageError::Conversion("accepted_at out of range".into()))?;
            let revoked_at = r
                .11
                .map(u64::try_from)
                .transpose()
                .map_err(|_| StorageError::Conversion("revoked_at out of range".into()))?;

            Ok(InviteIssuedRecord {
                id: uuid::Uuid::from_bytes(id_bytes),
                invitee_pubkey,
                expiry_unix,
                channel_size_hint_sats,
                addr: r.4,
                max_fee_rate_sat_per_vb,
                channel_open_intent_expiry_unix,
                nonce,
                state,
                created_at,
                accepted_at,
                revoked_at,
            })
        })
        .transpose()
    }

    async fn find_pending_invite_for_invitee(
        &self,
        peer: &[u8; 32],
    ) -> Result<Option<InviteIssuedRecord>, StorageError> {
        match crate::starter::postgres::pending_invite_id(&self.pool, peer).await? {
            Some(id) => self.find_invite_issued(&id).await,
            None => Ok(None),
        }
    }

    async fn list_invites_issued(&self) -> Result<Vec<InviteIssuedRecord>, StorageError> {
        let rows = sqlx::query_as::<
            _,
            (
                Vec<u8>,
                Vec<u8>,
                i64,
                Option<i64>,
                String,
                Option<i64>,
                Option<i64>,
                Vec<u8>,
                String,
                i64,
                Option<i64>,
                Option<i64>,
            ),
        >(
            INVITES_ISSUED_SELECT,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(StorageError::Database)?;

        rows.into_iter()
            .map(|r| {
                let id_bytes: [u8; 16] = r.0.try_into().map_err(|_| {
                    StorageError::Conversion("invalid invites_issued.id length".into())
                })?;
                let invitee_pubkey: [u8; 32] = r.1.try_into().map_err(|_| {
                    StorageError::Conversion("invalid invites_issued.invitee_pubkey length".into())
                })?;
                let nonce: [u8; 16] = r.7.try_into().map_err(|_| {
                    StorageError::Conversion("invalid invites_issued.nonce length".into())
                })?;
                let expiry_unix = u64::try_from(r.2).map_err(|_| {
                    StorageError::Conversion(format!("negative invites_issued.expiry_unix: {}", r.2))
                })?;
                let channel_size_hint_sats = r
                    .3
                    .map(u32::try_from)
                    .transpose()
                    .map_err(|_| {
                        StorageError::Conversion("channel_size_hint_sats out of range".into())
                    })?;
                let max_fee_rate_sat_per_vb = r
                    .5
                    .map(u32::try_from)
                    .transpose()
                    .map_err(|_| {
                        StorageError::Conversion("max_fee_rate_sat_per_vb out of range".into())
                    })?;
                let channel_open_intent_expiry_unix = r
                    .6
                    .map(u64::try_from)
                    .transpose()
                    .map_err(|_| {
                        StorageError::Conversion("channel_open_intent_expiry_unix out of range".into())
                    })?;
                let state = InviteState::from_str(&r.8).map_err(|e| {
                    StorageError::Conversion(format!("invalid invites_issued.state: {e}"))
                })?;
                let created_at = u64::try_from(r.9).map_err(|_| {
                    StorageError::Conversion(format!("negative invites_issued.created_at: {}", r.9))
                })?;
                let accepted_at = r
                    .10
                    .map(u64::try_from)
                    .transpose()
                    .map_err(|_| StorageError::Conversion("accepted_at out of range".into()))?;
                let revoked_at = r
                    .11
                    .map(u64::try_from)
                    .transpose()
                    .map_err(|_| StorageError::Conversion("revoked_at out of range".into()))?;

                Ok(InviteIssuedRecord {
                    id: uuid::Uuid::from_bytes(id_bytes),
                    invitee_pubkey,
                    expiry_unix,
                    channel_size_hint_sats,
                    addr: r.4,
                    max_fee_rate_sat_per_vb,
                    channel_open_intent_expiry_unix,
                    nonce,
                    state,
                    created_at,
                    accepted_at,
                    revoked_at,
                })
            })
            .collect()
    }

    async fn revoke_invite(&self, id: &uuid::Uuid, now_unix: u64) -> Result<bool, StorageError> {
        let result = sqlx::query(
            "UPDATE invites_issued SET state = $1, revoked_at = $2 WHERE id = $3 AND state = $4",
        )
        .bind(InviteState::Revoked.to_string())
        .bind(now_unix as i64)
        .bind(id.as_bytes().as_slice())
        .bind(InviteState::Pending.to_string())
        .execute(&self.pool)
        .await
        .map_err(StorageError::Database)?;

        Ok(result.rows_affected() > 0)
    }

    async fn mark_invite_accepted(
        &self,
        id: &uuid::Uuid,
        now_unix: u64,
    ) -> Result<bool, StorageError> {
        let now_i64 = i64::try_from(now_unix)
            .map_err(|_| StorageError::Conversion("accepted_at overflows i64".into()))?;
        let result = sqlx::query(
            "UPDATE invites_issued SET state = $1, accepted_at = $2 WHERE id = $3 AND state IN ($4, $5)",
        )
        .bind(InviteState::Accepted.to_string())
        .bind(now_i64)
        .bind(id.as_bytes().as_slice())
        .bind(InviteState::Pending.to_string())
        .bind(InviteState::Opening.to_string())
        .execute(&self.pool)
        .await
        .map_err(StorageError::Database)?;

        Ok(result.rows_affected() > 0)
    }

    async fn mark_invite_opening(
        &self,
        id: &uuid::Uuid,
        now_unix: u64,
    ) -> Result<bool, StorageError> {
        let now_i64 = i64::try_from(now_unix)
            .map_err(|_| StorageError::Conversion("accepted_at overflows i64".into()))?;
        let result = sqlx::query(
            "UPDATE invites_issued SET state = $1, accepted_at = $2 WHERE id = $3 AND state = $4",
        )
        .bind(InviteState::Opening.to_string())
        .bind(now_i64)
        .bind(id.as_bytes().as_slice())
        .bind(InviteState::Pending.to_string())
        .execute(&self.pool)
        .await
        .map_err(StorageError::Database)?;

        Ok(result.rows_affected() > 0)
    }

    async fn mark_invite_pending(&self, id: &uuid::Uuid) -> Result<bool, StorageError> {
        let result = sqlx::query(
            "UPDATE invites_issued SET state = $1, accepted_at = NULL WHERE id = $2 AND state = $3",
        )
        .bind(InviteState::Pending.to_string())
        .bind(id.as_bytes().as_slice())
        .bind(InviteState::Opening.to_string())
        .execute(&self.pool)
        .await
        .map_err(StorageError::Database)?;

        Ok(result.rows_affected() > 0)
    }

    async fn mark_invite_expired(
        &self,
        id: &uuid::Uuid,
        now_unix: u64,
    ) -> Result<bool, StorageError> {
        let now_i64 = i64::try_from(now_unix)
            .map_err(|_| StorageError::Conversion("revoked_at overflows i64".into()))?;
        let result = sqlx::query(
            "UPDATE invites_issued SET state = $1, revoked_at = $2 WHERE id = $3 AND state = $4",
        )
        .bind(InviteState::Expired.to_string())
        .bind(now_i64)
        .bind(id.as_bytes().as_slice())
        .bind(InviteState::Pending.to_string())
        .execute(&self.pool)
        .await
        .map_err(StorageError::Database)?;

        Ok(result.rows_affected() > 0)
    }

    async fn add_whitelisted_peer_with_invite_ref(
        &self,
        pubkey: [u8; 32],
        invite_id: uuid::Uuid,
    ) -> Result<(), StorageError> {
        let node_id = NodeId::from_bytes(pubkey).to_hex();
        let mut metadata = sqlx::query_as::<_, (String,)>(
            "SELECT metadata_json FROM peers WHERE node_id = $1",
        )
        .bind(&node_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StorageError::Database)?
        .and_then(|(json,)| serde_json::from_str::<serde_json::Value>(&json).ok())
        .filter(|v| v.is_object())
        .unwrap_or_else(|| serde_json::json!({}));

        metadata["invite_ref"] = serde_json::Value::String(invite_id.to_string());
        metadata["whitelist_source"] = serde_json::Value::String("invite".to_string());
        let metadata_json = serde_json::to_string(&metadata)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;

        sqlx::query(
            "INSERT INTO peers (node_id, address, last_seen, display_name, metadata_json) \
             VALUES ($1, NULL, NULL, NULL, $2) \
             ON CONFLICT(node_id) DO UPDATE SET metadata_json = EXCLUDED.metadata_json",
        )
        .bind(&node_id)
        .bind(&metadata_json)
        .execute(&self.pool)
        .await
        .map_err(StorageError::Database)?;

        Ok(())
    }

    async fn add_whitelisted_peer_with_metadata(
        &self,
        pubkey: [u8; 32],
        metadata_json: &str,
    ) -> Result<(), StorageError> {
        let node_id = NodeId::from_bytes(pubkey).to_hex();

        // Overwrite the peer metadata wholesale with the caller-supplied blob.
        // The caller owns the `invite_ref` / `whitelist_source` merge and (for
        // the EncryptedStorage wrapper) the encryption, so the backend must not
        // parse or merge this value — it may be an opaque ciphertext scalar.
        sqlx::query(
            "INSERT INTO peers (node_id, address, last_seen, display_name, metadata_json) \
             VALUES ($1, NULL, NULL, NULL, $2) \
             ON CONFLICT(node_id) DO UPDATE SET metadata_json = EXCLUDED.metadata_json",
        )
        .bind(&node_id)
        .bind(metadata_json)
        .execute(&self.pool)
        .await
        .map_err(StorageError::Database)?;

        Ok(())
    }

    async fn add_accepted_invite(&self, record: &AcceptedInviteRecord) -> Result<(), StorageError> {
        let expiry_unix = i64::try_from(record.expiry_unix).map_err(|_| {
            StorageError::Conversion(format!("expiry_unix overflows i64: {}", record.expiry_unix))
        })?;
        let accepted_at = i64::try_from(record.accepted_at).map_err(|_| {
            StorageError::Conversion(format!("accepted_at overflows i64: {}", record.accepted_at))
        })?;

        sqlx::query(
            "INSERT INTO accepted_invites (nonce, inviter_pubkey, expiry_unix, accepted_at) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(record.nonce.as_slice())
        .bind(record.inviter_pubkey.as_slice())
        .bind(expiry_unix)
        .bind(accepted_at)
        .execute(&self.pool)
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("23505") => {
                StorageError::AlreadyExists("accepted invite already exists".into())
            }
            _ => StorageError::Database(e),
        })?;

        Ok(())
    }

    async fn find_accepted_invite(
        &self,
        nonce: &[u8; 16],
    ) -> Result<Option<AcceptedInviteRecord>, StorageError> {
        let row = sqlx::query_as::<_, (Vec<u8>, Vec<u8>, i64, i64)>(
            "SELECT nonce, inviter_pubkey, expiry_unix, accepted_at \
             FROM accepted_invites WHERE nonce = $1",
        )
        .bind(nonce.as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(StorageError::Database)?;

        row.map(|r| {
            let inviter_pubkey: [u8; 32] = r.1.try_into().map_err(|_| {
                StorageError::Conversion("invalid accepted_invites.inviter_pubkey length".into())
            })?;
            let expiry_unix = u64::try_from(r.2).map_err(|_| {
                StorageError::Conversion(format!("negative accepted_invites.expiry_unix: {}", r.2))
            })?;
            let accepted_at = u64::try_from(r.3).map_err(|_| {
                StorageError::Conversion(format!("negative accepted_invites.accepted_at: {}", r.3))
            })?;

            Ok(AcceptedInviteRecord {
                nonce: r.0.try_into().map_err(|_| {
                    StorageError::Conversion("invalid accepted_invites.nonce length".into())
                })?,
                inviter_pubkey,
                expiry_unix,
                accepted_at,
            })
        })
        .transpose()
    }

    async fn list_active_accepted_invites(
        &self,
        now_unix: u64,
    ) -> Result<Vec<AcceptedInviteRecord>, StorageError> {
        let now_unix = i64::try_from(now_unix).map_err(|_| {
            StorageError::Conversion(format!("now_unix overflows i64: {now_unix}"))
        })?;
        let table_exists: bool =
            sqlx::query_scalar("SELECT to_regclass('public.accepted_invites') IS NOT NULL")
                .fetch_one(&self.pool)
                .await
                .map_err(StorageError::Database)?;
        if !table_exists {
            return Ok(Vec::new());
        }
        let rows = sqlx::query_as::<_, (Vec<u8>, Vec<u8>, i64, i64)>(ACTIVE_ACCEPTED_INVITES_SELECT)
            .bind(now_unix)
            .fetch_all(&self.pool)
            .await
            .map_err(StorageError::Database)?;

        rows.into_iter()
            .map(|r| {
                let inviter_pubkey: [u8; 32] = r.1.try_into().map_err(|_| {
                    StorageError::Conversion("invalid accepted_invites.inviter_pubkey length".into())
                })?;
                let expiry_unix = u64::try_from(r.2).map_err(|_| {
                    StorageError::Conversion(format!("negative accepted_invites.expiry_unix: {}", r.2))
                })?;
                let accepted_at = u64::try_from(r.3).map_err(|_| {
                    StorageError::Conversion(format!("negative accepted_invites.accepted_at: {}", r.3))
                })?;

                Ok(AcceptedInviteRecord {
                    nonce: r.0.try_into().map_err(|_| {
                        StorageError::Conversion("invalid accepted_invites.nonce length".into())
                    })?,
                    inviter_pubkey,
                    expiry_unix,
                    accepted_at,
                })
            })
            .collect()
    }

    async fn upsert_onboarding_state(
        &self,
        state: &OnboardingStateRecord,
    ) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO onboarding_state
                (id, invite_id, inviter_pubkey, inviter_ln_pubkey, current_step, tier, funding_address, funding_amount_sats_required, funding_amount_sats_received, last_poll_at, funding_evidence)
             VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT(id) DO UPDATE SET
                invite_id = EXCLUDED.invite_id,
                inviter_pubkey = EXCLUDED.inviter_pubkey,
                inviter_ln_pubkey = EXCLUDED.inviter_ln_pubkey,
                current_step = EXCLUDED.current_step,
                tier = EXCLUDED.tier,
                funding_address = EXCLUDED.funding_address,
                funding_amount_sats_required = EXCLUDED.funding_amount_sats_required,
                funding_amount_sats_received = EXCLUDED.funding_amount_sats_received,
                last_poll_at = EXCLUDED.last_poll_at,
                funding_evidence = EXCLUDED.funding_evidence",
        )
        .bind(state.invite_id.map(|id| id.to_string()))
        .bind(state.inviter_pubkey.map(|bytes| bytes.to_vec()))
        .bind(&state.inviter_ln_pubkey)
        .bind(&state.current_step)
        .bind(&state.tier)
        .bind(&state.funding_address)
        .bind(state.funding_amount_sats_required.map(i64::from))
        .bind(i64::from(state.funding_amount_sats_received))
        .bind(state.last_poll_at.map(|v| v as i64))
        .bind(&state.funding_evidence)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_onboarding_state(&self) -> Result<Option<OnboardingStateRecord>, StorageError> {
        let row = sqlx::query_as::<
            _,
            (
                Option<String>,
                Option<Vec<u8>>,
                Option<String>,
                String,
                Option<String>,
                Option<String>,
                Option<i64>,
                i64,
                Option<i64>,
                Option<String>,
            ),
        >(
            "SELECT invite_id, inviter_pubkey, inviter_ln_pubkey, current_step, tier, funding_address, funding_amount_sats_required, funding_amount_sats_received, last_poll_at, funding_evidence
             FROM onboarding_state WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?;

        row.map(|(invite_id, inviter_pubkey, inviter_ln_pubkey, current_step, tier, funding_address, req, recv, last_poll_at, funding_evidence)| {
            let invite_id = invite_id
                .map(|value| uuid::Uuid::parse_str(&value).map_err(|e| StorageError::Conversion(format!("onboarding_state.invite_id: {e}"))))
                .transpose()?;
            let inviter_pubkey = inviter_pubkey
                .map(|bytes| bytes.try_into().map_err(|_| StorageError::Conversion("onboarding_state.inviter_pubkey wrong length".into())))
                .transpose()?;
            let funding_amount_sats_required = req
                .map(|value| u32::try_from(value).map_err(|_| StorageError::Conversion("onboarding_state.funding_amount_sats_required out of range".into())))
                .transpose()?;
            let funding_amount_sats_received = u32::try_from(recv).map_err(|_| {
                StorageError::Conversion("onboarding_state.funding_amount_sats_received out of range".into())
            })?;
            let last_poll_at = last_poll_at
                .map(|value| u64::try_from(value).map_err(|_| StorageError::Conversion("onboarding_state.last_poll_at negative".into())))
                .transpose()?;

            Ok(OnboardingStateRecord {
                invite_id,
                inviter_pubkey,
                inviter_ln_pubkey,
                current_step,
                tier,
                funding_address,
                funding_amount_sats_required,
                funding_amount_sats_received,
                last_poll_at,
                funding_evidence,
            })
        })
        .transpose()
    }

    async fn store_calendar_event(&self, record: &CalendarEventRecord) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO calendar_events
               (id, message_id, organizer, title, description, start_ms, end_ms, tz,
                location, attendees_json, recurrence_json, color, parent_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
             ON CONFLICT(id) DO UPDATE SET
               message_id      = EXCLUDED.message_id,
               title           = EXCLUDED.title,
               description     = EXCLUDED.description,
               start_ms        = EXCLUDED.start_ms,
               end_ms          = EXCLUDED.end_ms,
               tz              = EXCLUDED.tz,
               location        = EXCLUDED.location,
               attendees_json  = EXCLUDED.attendees_json,
               recurrence_json = EXCLUDED.recurrence_json,
               color           = EXCLUDED.color,
               parent_id       = EXCLUDED.parent_id",
        )
        .bind(&record.id)
        .bind(&record.message_id)
        .bind(&record.organizer)
        .bind(&record.title)
        .bind(&record.description)
        .bind(record.start_ms as i64)
        .bind(record.end_ms as i64)
        .bind(&record.tz)
        .bind(&record.location)
        .bind(&record.attendees_json)
        .bind(&record.recurrence_json)
        .bind(&record.color)
        .bind(&record.parent_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_calendar_event(&self, id: &str) -> Result<Option<CalendarEventRecord>, StorageError> {
        let row: Option<(
            String,
            Option<String>,
            String,
            String,
            Option<String>,
            i64,
            i64,
            String,
            Option<String>,
            String,
            Option<String>,
            Option<String>,
            String,
            Option<String>,
        )> = sqlx::query_as(
            "SELECT id, message_id, organizer, title, description, start_ms, end_ms, tz,
                    location, attendees_json, recurrence_json, color, created_at, parent_id
             FROM calendar_events WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(
            |(id, message_id, organizer, title, description, start_ms, end_ms, tz,
              location, attendees_json, recurrence_json, color, created_at, parent_id)| {
                CalendarEventRecord {
                    id,
                    message_id,
                    organizer,
                    title,
                    description,
                    start_ms: start_ms as u64,
                    end_ms: end_ms as u64,
                    tz,
                    location,
                    attendees_json,
                    recurrence_json,
                    color,
                    created_at,
                    parent_id,
                }
            },
        ))
    }

    async fn list_calendar_events_in_range(
        &self,
        from_ms: u64,
        to_ms: u64,
        limit: u32,
    ) -> Result<Vec<CalendarEventRecord>, StorageError> {
        let rows: Vec<(
            String,
            Option<String>,
            String,
            String,
            Option<String>,
            i64,
            i64,
            String,
            Option<String>,
            String,
            Option<String>,
            Option<String>,
            String,
            Option<String>,
        )> = sqlx::query_as(
            "SELECT id, message_id, organizer, title, description, start_ms, end_ms, tz,
                    location, attendees_json, recurrence_json, color, created_at, parent_id
             FROM calendar_events
             WHERE start_ms < $2 AND end_ms > $1
               AND recurrence_json IS NULL AND parent_id IS NULL
             ORDER BY start_ms ASC
             LIMIT $3",
        )
        .bind(from_ms as i64)
        .bind(to_ms as i64)
        .bind(limit.min(500) as i64)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(
                |(id, message_id, organizer, title, description, start_ms, end_ms, tz,
                  location, attendees_json, recurrence_json, color, created_at, parent_id)| {
                    CalendarEventRecord {
                        id,
                        message_id,
                        organizer,
                        title,
                        description,
                        start_ms: start_ms as u64,
                        end_ms: end_ms as u64,
                        tz,
                        location,
                        attendees_json,
                        recurrence_json,
                        color,
                        created_at,
                        parent_id,
                    }
                },
            )
            .collect())
    }

    async fn delete_calendar_event(&self, id: &str) -> Result<bool, StorageError> {
        let result = sqlx::query("DELETE FROM calendar_events WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn list_recurring_master_events(&self) -> Result<Vec<CalendarEventRecord>, StorageError> {
        let rows: Vec<(
            String,
            Option<String>,
            String,
            String,
            Option<String>,
            i64,
            i64,
            String,
            Option<String>,
            String,
            Option<String>,
            Option<String>,
            String,
            Option<String>,
        )> = sqlx::query_as(RECURRING_MASTER_EVENTS_SELECT)
            .fetch_all(&self.pool)
            .await?;

        Ok(rows
            .into_iter()
            .map(
                |(id, message_id, organizer, title, description, start_ms, end_ms, tz,
                  location, attendees_json, recurrence_json, color, created_at, parent_id)| {
                    CalendarEventRecord {
                        id,
                        message_id,
                        organizer,
                        title,
                        description,
                        start_ms: start_ms as u64,
                        end_ms: end_ms as u64,
                        tz,
                        location,
                        attendees_json,
                        recurrence_json,
                        color,
                        created_at,
                        parent_id,
                    }
                },
            )
            .collect())
    }

    async fn list_recurring_master_events_before(
        &self,
        to_ms: u64,
        limit: u32,
    ) -> Result<Vec<CalendarEventRecord>, StorageError> {
        let rows: Vec<(
            String,
            Option<String>,
            String,
            String,
            Option<String>,
            i64,
            i64,
            String,
            Option<String>,
            String,
            Option<String>,
            Option<String>,
            String,
            Option<String>,
        )> = sqlx::query_as(RECURRING_MASTER_EVENTS_BEFORE_SELECT)
            .bind(to_ms as i64)
            .bind(limit as i64)
            .fetch_all(&self.pool)
            .await?;

        Ok(rows
            .into_iter()
            .map(
                |(id, message_id, organizer, title, description, start_ms, end_ms, tz,
                  location, attendees_json, recurrence_json, color, created_at, parent_id)| {
                    CalendarEventRecord {
                        id,
                        message_id,
                        organizer,
                        title,
                        description,
                        start_ms: start_ms as u64,
                        end_ms: end_ms as u64,
                        tz,
                        location,
                        attendees_json,
                        recurrence_json,
                        color,
                        created_at,
                        parent_id,
                    }
                },
            )
            .collect())
    }

    async fn list_calendar_exceptions_in_range(
        &self,
        from_ms: u64,
        to_ms: u64,
    ) -> Result<Vec<CalendarEventRecord>, StorageError> {
        let rows: Vec<(
            String,
            Option<String>,
            String,
            String,
            Option<String>,
            i64,
            i64,
            String,
            Option<String>,
            String,
            Option<String>,
            Option<String>,
            String,
            Option<String>,
        )> = sqlx::query_as(CALENDAR_EXCEPTIONS_IN_RANGE_SELECT)
            .bind(from_ms as i64)
            .bind(to_ms as i64)
            .fetch_all(&self.pool)
            .await?;

        Ok(rows
            .into_iter()
            .map(
                |(id, message_id, organizer, title, description, start_ms, end_ms, tz,
                  location, attendees_json, recurrence_json, color, created_at, parent_id)| {
                    CalendarEventRecord {
                        id,
                        message_id,
                        organizer,
                        title,
                        description,
                        start_ms: start_ms as u64,
                        end_ms: end_ms as u64,
                        tz,
                        location,
                        attendees_json,
                        recurrence_json,
                        color,
                        created_at,
                        parent_id,
                    }
                },
            )
            .collect())
    }

    async fn store_rsvp(&self, record: &RsvpRecord) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO calendar_rsvps (id, event_id, responder, response, comment)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT(event_id, responder) DO UPDATE SET
               response = EXCLUDED.response,
               comment  = EXCLUDED.comment",
        )
        .bind(&record.id)
        .bind(&record.event_id)
        .bind(&record.responder)
        .bind(&record.response)
        .bind(&record.comment)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn store_fiat_rate_snapshot(
        &self,
        snapshot: &crate::fiat_snapshots::FiatRateSnapshot,
    ) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO fiat_rate_snapshots (date, currency, rate, source)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT(date, currency) DO UPDATE SET
               rate   = EXCLUDED.rate,
               source = EXCLUDED.source",
        )
        .bind(&snapshot.date)
        .bind(&snapshot.currency)
        .bind(snapshot.rate)
        .bind(&snapshot.source)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_fiat_rate_snapshots(
        &self,
        from_date: &str,
        to_date: &str,
    ) -> Result<Vec<crate::fiat_snapshots::FiatRateSnapshot>, StorageError> {
        let rows: Vec<(String, String, f64, String, String)> =
            sqlx::query_as(FIAT_RATE_SNAPSHOTS_SELECT)
                .bind(from_date)
                .bind(to_date)
                .fetch_all(&self.pool)
                .await?;

        Ok(rows
            .into_iter()
            .map(|(date, currency, rate, source, created_at)| {
                crate::fiat_snapshots::FiatRateSnapshot {
                    date,
                    currency,
                    rate,
                    source,
                    created_at,
                }
            })
            .collect())
    }

    async fn commit_calendar_admission(
        &self,
        envelope: &konsensus_core::UkmEnvelope,
        admission: &crate::CalendarAdmission,
    ) -> Result<(), StorageError> {
        let id = envelope.id.to_hex();
        let mut tx = self.pool.begin().await?;
        // Lock the hold row first (the sweep locks holds first too, so the two
        // serialize without deadlock): if the sweep withdrew the envelope the
        // row is gone and nothing may be written for it. Then lock the message.
        let held: Option<(String,)> = sqlx::query_as("SELECT message_id FROM call_admission_hold WHERE message_id = $1 FOR UPDATE")
            .bind(&id).fetch_optional(&mut *tx).await?;
        if held.is_none() {
            tx.rollback().await?;
            return Err(StorageError::NotFound(format!("admission hold for {id}")));
        }
        let stored: Option<(String,)> = sqlx::query_as("SELECT id FROM messages WHERE id = $1 AND sender = $2 FOR UPDATE")
            .bind(&id).bind(envelope.sender.to_hex()).fetch_optional(&mut *tx).await?;
        if stored.is_none() {
            tx.rollback().await?;
            return Err(StorageError::NotFound(format!("accepted envelope {id}")));
        }
        match admission {
            crate::CalendarAdmission::Event(record) => {
                sqlx::query(
                    "INSERT INTO calendar_events
                       (id, message_id, organizer, title, description, start_ms, end_ms, tz,
                        location, attendees_json, recurrence_json, color, parent_id)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                     ON CONFLICT(id) DO UPDATE SET
                       message_id      = EXCLUDED.message_id,
                       title           = EXCLUDED.title,
                       description     = EXCLUDED.description,
                       start_ms        = EXCLUDED.start_ms,
                       end_ms          = EXCLUDED.end_ms,
                       tz              = EXCLUDED.tz,
                       location        = EXCLUDED.location,
                       attendees_json  = EXCLUDED.attendees_json,
                       recurrence_json = EXCLUDED.recurrence_json,
                       color           = EXCLUDED.color,
                       parent_id       = EXCLUDED.parent_id",
                )
                .bind(&record.id)
                .bind(&record.message_id)
                .bind(&record.organizer)
                .bind(&record.title)
                .bind(&record.description)
                .bind(record.start_ms as i64)
                .bind(record.end_ms as i64)
                .bind(&record.tz)
                .bind(&record.location)
                .bind(&record.attendees_json)
                .bind(&record.recurrence_json)
                .bind(&record.color)
                .bind(&record.parent_id)
                .execute(&mut *tx)
                .await?;
            }
            crate::CalendarAdmission::Rsvp(record) => {
                sqlx::query(
                    "INSERT INTO calendar_rsvps (id, event_id, responder, response, comment)
                     VALUES ($1, $2, $3, $4, $5)
                     ON CONFLICT(event_id, responder) DO UPDATE SET
                       response = EXCLUDED.response,
                       comment  = EXCLUDED.comment",
                )
                .bind(&record.id)
                .bind(&record.event_id)
                .bind(&record.responder)
                .bind(&record.response)
                .bind(&record.comment)
                .execute(&mut *tx)
                .await?;
            }
            crate::CalendarAdmission::Opaque => {}
        }
        let released = sqlx::query("DELETE FROM call_admission_hold WHERE message_id = $1")
            .bind(&id).execute(&mut *tx).await?;
        if released.rows_affected() != 1 {
            tx.rollback().await?;
            return Err(StorageError::NotFound(format!("admission hold for {id}")));
        }
        tx.commit().await?;
        Ok(())
    }

    async fn upsert_operator_hosting_contract(
        &self,
        contract: &OperatorHostingContract,
    ) -> Result<(), StorageError> {
        contract
            .validate()
            .map_err(|e| StorageError::Conversion(e.to_string()))?;
        let now = chrono::Utc::now().timestamp();

        sqlx::query(
            "INSERT INTO operator_hosting_contracts
                (id, tenant_pubkey, operator_pubkey, sats_per_day, started_at, last_paid_at, state, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT(id) DO UPDATE SET
                tenant_pubkey = EXCLUDED.tenant_pubkey,
                operator_pubkey = EXCLUDED.operator_pubkey,
                sats_per_day = EXCLUDED.sats_per_day,
                started_at = EXCLUDED.started_at,
                last_paid_at = EXCLUDED.last_paid_at,
                state = EXCLUDED.state,
                updated_at = EXCLUDED.updated_at",
        )
        .bind(contract.id.to_string())
        .bind(contract.tenant_pubkey.to_hex())
        .bind(&contract.operator_pubkey)
        .bind(u64_to_i64(contract.sats_per_day, "sats_per_day")?)
        .bind(u64_to_i64(contract.started_at, "started_at")?)
        .bind(contract.last_paid_at.map(|ts| u64_to_i64(ts, "last_paid_at")).transpose()?)
        .bind(contract.state.as_str())
        .bind(now)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn list_operator_hosting_contracts(
        &self,
    ) -> Result<Vec<OperatorHostingContract>, StorageError> {
        let rows: Vec<(String, String, String, i64, i64, Option<i64>, String)> =
            sqlx::query_as(OPERATOR_HOSTING_CONTRACTS_SELECT)
                .fetch_all(&self.pool)
                .await?;

        rows.into_iter()
            .map(|(id, tenant, operator, sats, started, last_paid, state)| {
                row_to_hosting_contract(id, tenant, operator, sats, started, last_paid, state)
            })
            .collect()
    }

    async fn update_operator_hosting_contract_state(
        &self,
        contract_id: &uuid::Uuid,
        state: HostingContractState,
        updated_at: u64,
    ) -> Result<(), StorageError> {
        sqlx::query(
            "UPDATE operator_hosting_contracts
             SET state = $1, updated_at = $2
             WHERE id = $3",
        )
        .bind(state.as_str())
        .bind(u64_to_i64(updated_at, "updated_at")?)
        .bind(contract_id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn mark_operator_hosting_contract_paid(
        &self,
        contract_id: &uuid::Uuid,
        last_paid_at: u64,
        updated_at: u64,
    ) -> Result<(), StorageError> {
        sqlx::query(
            "UPDATE operator_hosting_contracts
             SET last_paid_at = $1, state = 'active', updated_at = $2
             WHERE id = $3",
        )
        .bind(u64_to_i64(last_paid_at, "last_paid_at")?)
        .bind(u64_to_i64(updated_at, "updated_at")?)
        .bind(contract_id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn record_operator_hosting_payment(
        &self,
        payment: &OperatorHostingPayment,
    ) -> Result<bool, StorageError> {
        let result = sqlx::query(
            "INSERT INTO operator_hosting_payments
                (payment_hash, contract_id, tenant_pubkey, operator_pubkey, amount_msat, paid_at, direction, preimage, memo, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT(payment_hash) DO NOTHING",
        )
        .bind(&payment.payment_hash)
        .bind(payment.contract_id.to_string())
        .bind(payment.tenant_pubkey.to_hex())
        .bind(&payment.operator_pubkey)
        .bind(u64_to_i64(payment.amount_msat, "amount_msat")?)
        .bind(u64_to_i64(payment.paid_at, "paid_at")?)
        .bind(payment.direction.as_str())
        .bind(&payment.preimage)
        .bind(&payment.memo)
        .bind(chrono::Utc::now().timestamp())
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    async fn list_operator_hosting_payments(
        &self,
        contract_id: &uuid::Uuid,
    ) -> Result<Vec<OperatorHostingPayment>, StorageError> {
        let rows: Vec<(
            String,
            String,
            String,
            String,
            i64,
            i64,
            String,
            Option<String>,
            Option<String>,
        )> = sqlx::query_as(OPERATOR_HOSTING_PAYMENTS_SELECT)
            .bind(contract_id.to_string())
            .fetch_all(&self.pool)
            .await?;

        rows.into_iter()
            .map(|(hash, id, tenant, operator, amount, paid_at, direction, preimage, memo)| {
                row_to_hosting_payment(
                    hash, id, tenant, operator, amount, paid_at, direction, preimage, memo,
                )
            })
            .collect()
    }
}

// ── NonceStore implementation for PaymentGate ────────────────────────────

#[async_trait]
impl konsensus_core::gate::NonceStore for PostgresStorage {
    async fn check_and_store_paid(
        &self, nonce: &konsensus_core::Nonce, payment_hash: &[u8; 32],
        sender: &konsensus_core::NodeId, message_id: &konsensus_core::MessageId,
    ) -> Result<konsensus_core::gate::PaidReplay, Box<dyn std::error::Error + Send + Sync>> {
        Ok(self.store_paid_nonce(nonce, payment_hash, sender, message_id).await?)
    }

    async fn check_and_store(
        &self,
        nonce: &Nonce,
        sender: &NodeId,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        Ok(self.store_nonce(nonce, sender).await?)
    }

    async fn check_and_store_payment_hash(
        &self,
        payment_hash: &[u8; 32],
        sender: &NodeId,
        message_id: &MessageId,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        Ok(self.store_payment_receipt(payment_hash, sender, message_id).await?)
    }
}

#[cfg(test)]
mod dbh2_guard {
    /// DBH2: the Postgres sibling authority-listing queries
    /// (`list_sessions`, `get_pending_peers`, `get_room_members`) must never
    /// regain a `LIMIT` — each is a durable authority where a cap is a
    /// Principle-2 fail-open at scale, identical in shape to the DBH1
    /// `list_peers` truncation. CI has no Postgres service, so this string
    /// assertion plus code symmetry with the SQLite backend is the in-CI proof;
    /// the only true Postgres proof is the operator's GA-drill against a live
    /// Postgres node, which is out of scope for the autonomous build.
    #[test]
    fn sessions_select_is_unbounded() {
        assert!(
            !super::SESSIONS_SELECT.to_uppercase().contains("LIMIT"),
            "postgres SESSIONS_SELECT must not contain LIMIT (DBH2 fail-open guard): {}",
            super::SESSIONS_SELECT
        );
    }

    #[test]
    fn pending_peers_select_is_unbounded() {
        assert!(
            !super::PENDING_PEERS_SELECT.to_uppercase().contains("LIMIT"),
            "postgres PENDING_PEERS_SELECT must not contain LIMIT (DBH2 fail-open guard): {}",
            super::PENDING_PEERS_SELECT
        );
    }

    #[test]
    fn room_members_select_is_unbounded() {
        assert!(
            !super::ROOM_MEMBERS_SELECT.to_uppercase().contains("LIMIT"),
            "postgres ROOM_MEMBERS_SELECT must not contain LIMIT (DBH2 fail-open guard): {}",
            super::ROOM_MEMBERS_SELECT
        );
    }
}

#[cfg(test)]
mod hard4_guard {
    // CI has no Postgres service (see ci.yml), so the Postgres HARD-4 path is
    // verified by code symmetry with the SQLite impl plus this const-string
    // guard — the same approach DBH1/DBH2 used for their Postgres guards. The
    // only true Postgres proof is the operator's GA-drill against a live node.
    use super::*;

    #[test]
    fn hard4_postgres_select_consts_have_no_limit() {
        for (name, sql) in [
            ("PENDING_FOR_PEER_SELECT", PENDING_FOR_PEER_SELECT),
            ("INVITES_ISSUED_SELECT", INVITES_ISSUED_SELECT),
            ("RECURRING_MASTER_EVENTS_SELECT", RECURRING_MASTER_EVENTS_SELECT),
            (
                "CALENDAR_EXCEPTIONS_IN_RANGE_SELECT",
                CALENDAR_EXCEPTIONS_IN_RANGE_SELECT,
            ),
            ("FIAT_RATE_SNAPSHOTS_SELECT", FIAT_RATE_SNAPSHOTS_SELECT),
            (
                "OPERATOR_HOSTING_CONTRACTS_SELECT",
                OPERATOR_HOSTING_CONTRACTS_SELECT,
            ),
            (
                "OPERATOR_HOSTING_PAYMENTS_SELECT",
                OPERATOR_HOSTING_PAYMENTS_SELECT,
            ),
        ] {
            assert!(
                !sql.to_ascii_uppercase().contains("LIMIT"),
                "HARD-4: {name} must stay COMPLETE — a bare LIMIT re-creates the \
                 DBH1/DBH2 silent fail-open. Use a streaming/chunked complete-set \
                 read if a memory bound is genuinely needed."
            );
        }
    }

    /// DBH1: the Postgres peer-listing query must never regain a `LIMIT` clause —
    /// that silently truncates the durable gate-whitelist authority on a node
    /// with more than 1000 peers (Principle-2 fail-open). CI has no Postgres service, so
    /// this string assertion + code symmetry with the SQLite backend is the in-CI
    /// proof. The only true Postgres proof is the operator's GA-drill against a
    /// live Postgres node, which is out of scope for the autonomous build.
    #[test]
    fn peers_select_is_unbounded() {
        assert!(
            !super::PEERS_SELECT.to_uppercase().contains("LIMIT"),
            "postgres PEERS_SELECT must not contain LIMIT (DBH1 fail-open guard): {}",
            super::PEERS_SELECT
        );
    }
}

#[cfg(test)]
mod accepted_invites_guard {
    /// AUTHORITY: the accepted-invites replay query repopulates the admission
    /// whitelist at node startup. A `LIMIT` would silently drop active invites —
    /// a Principle-2 fail-open where validly-invited peers are rejected as
    /// `NotWhitelisted` after a restart, and the RV-RESTORE path loses
    /// relationships. Asserts the source constant so a cap cannot regress in.
    #[test]
    fn active_accepted_invites_select_is_unbounded() {
        assert!(
            !super::ACTIVE_ACCEPTED_INVITES_SELECT
                .to_uppercase()
                .contains("LIMIT"),
            "postgres ACTIVE_ACCEPTED_INVITES_SELECT must not contain LIMIT (AUTHORITY fail-open guard): {}",
            super::ACTIVE_ACCEPTED_INVITES_SELECT
        );
    }
}

#[cfg(test)]
mod migration_recovery_tests {
    use super::*;

    #[test]
    fn postgres_refuses_a_schema_newer_than_this_binary() {
        let known: Vec<i32> = PostgresStorage::pg_migrations()
            .iter()
            .map(|(version, _, _)| *version)
            .collect();
        let max_known = known.iter().copied().max().unwrap();
        for version in [35, 36, 37, 38] {
            assert!(
                known.contains(&version),
                "migration {version} must be inside the downgrade fence"
            );
        }
        assert!(PostgresStorage::unknown_applied_migrations(&known, &known).is_empty());
        let alien = (1..=max_known + 1)
            .find(|version| !known.contains(version))
            .unwrap();
        let mut expected = vec![alien, max_known + 1];
        expected.sort_unstable();
        expected.dedup();
        assert_eq!(
            PostgresStorage::unknown_applied_migrations(
                &[known[0], alien, max_known + 1, alien],
                &known
            ),
            expected
        );

        let err = PostgresStorage::refuse_future_schema(&[1, max_known + 1]).unwrap_err();
        let text = err.to_string();
        match err {
            StorageError::FutureSchema {
                versions,
                max_known: reported,
            } => {
                assert_eq!(versions, vec![max_known + 1]);
                assert_eq!(reported, max_known);
            }
            other => panic!("expected FutureSchema, got {other}"),
        }
        assert!(text.contains(&format!("{max_known}")));
        assert!(text.contains("Refusing to start"));
        assert!(!text.contains("postgres://"));
        assert!(!text.contains("password"));

        assert!(
            PostgresStorage::refuse_future_schema(&[1, 7, 8, 9]).is_ok(),
            "withdrawn versions 7-9 must not block startup"
        );
        let reserved = PostgresStorage::refuse_future_schema(&[1, 34]).unwrap_err();
        match reserved {
            StorageError::FutureSchema { versions, max_known: reported } => {
                assert_eq!(versions, vec![34]);
                assert_eq!(reported, max_known);
            }
            other => panic!("expected FutureSchema, got {other}"),
        }
    }

    #[tokio::test]
    #[ignore = "requires BITSOV_TEST_POSTGRES_URL pointing to a disposable PostgreSQL server"]
    async fn call_notice_upgrade_and_all_readers_survive_reconnect() {
        use konsensus_core::payloads::call::{self as calls, Phase, Side};
        let url = std::env::var("BITSOV_TEST_POSTGRES_URL").unwrap();
        let admin = PgPool::connect(&url).await.unwrap();
        let name = format!("call_notice_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE DATABASE {name}")).execute(&admin).await.unwrap();
        let db_url = format!("{}/{name}", url.rsplit_once('/').unwrap().0);
        let peer = NodeId::from_bytes([8; 32]);
        let call_id = "0123456789abcdef0123456789abcdef";
        // Upgrade an existing 035 row; the marker must default to unused.
        let pool = PgPool::connect(&db_url).await.unwrap();
        sqlx::raw_sql("CREATE TABLE _konsensus_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL)")
            .execute(&pool).await.unwrap();
        for (version, description, sql) in PostgresStorage::pg_migrations().into_iter().filter(|(v, _, _)| *v < 36) {
            sqlx::raw_sql(sql).execute(&pool).await.unwrap();
            sqlx::query("INSERT INTO _konsensus_migrations VALUES ($1, $2)")
                .bind(version).bind(description).execute(&pool).await.unwrap();
        }
        sqlx::query("INSERT INTO call_state (peer, call_id, side, phase, deadline_ms, replay_until_ms) VALUES ($1, $2, 'callee', 'live', 31000, 86431000)")
            .bind(peer.to_hex()).bind(call_id).execute(&pool).await.unwrap();
        pool.close().await;
        let db = PostgresStorage::connect(&db_url).await.unwrap();
        let live = db.call_get(&peer, call_id).await.unwrap().unwrap();
        assert_eq!((live.side, live.phase, live.unpaid_notice_used), (Side::Callee, Phase::Live, false));
        assert_eq!(db.call_live().await.unwrap(), vec![(peer, call_id.to_owned(), live.clone())]);
        assert_eq!(db.call_open_by_peer(&peer, 1_000).await.unwrap(), vec![(call_id.to_owned(), live.clone())]);
        let pending = calls::reserve_unpaid_hangup(Some(live.at(31_001).unwrap()), "notice", "hash").unwrap();
        db.call_put(&peer, call_id, &pending).await.unwrap();
        assert_eq!(db.call_pending().await.unwrap(), vec![(peer, call_id.to_owned(), pending.clone())]);
        assert_eq!(db.call_open_by_peer(&peer, 31_001).await.unwrap(), vec![(call_id.to_owned(), pending.clone())]);
        let ended = calls::commit(pending, "notice", 31_002).unwrap();
        db.call_put(&peer, call_id, &ended).await.unwrap();
        db.record_call_block_invoice(&peer, call_id, 0, &[3; 32], 90_000).await.unwrap();
        assert!(db.record_call_block_invoice(&peer, call_id, 1, &[3; 32], 90_000).await.is_err());
        db.pool.close().await;
        let db = PostgresStorage::connect(&db_url).await.unwrap();
        let persisted = db.call_get(&peer, call_id).await.unwrap().unwrap();
        assert_eq!(persisted, ended);
        assert!(persisted.unpaid_notice_used);
        assert!(calls::reserve_unpaid_hangup(Some(persisted), "again", "hash2").is_err());
        assert!(db.has_call_block_invoice(&peer, call_id, 0, &[3; 32]).await.unwrap());
        assert!(!db.has_call_block_invoice(&NodeId::from_bytes([9; 32]), call_id, 0, &[3; 32]).await.unwrap());
        assert!(!db.has_call_block_invoice(&peer, call_id, 1, &[3; 32]).await.unwrap());
        assert!(!db.has_call_block_invoice(&peer, "different", 0, &[3; 32]).await.unwrap());
        assert!(!db.has_call_block_invoice(&peer, call_id, 0, &[4; 32]).await.unwrap());
        let stalled = calls::CallEntry { side: Side::Caller, end_reason: Some(calls::HangupReason::Hangup),
            pending: Some(calls::Pending { kind: 404, operation_id: "block".into(), request_hash: "hash".into() }), ..ended };
        db.call_put(&peer, call_id, &stalled).await.unwrap();
        db.call_sweep(90_001, 1).await.unwrap();
        assert!(db.call_pending().await.unwrap().is_empty());
        assert_eq!(db.call_counts(&peer, 90_001).await.unwrap().open_peer, 0);
        assert!(!db.has_call_block_invoice(&peer, call_id, 0, &[3; 32]).await.unwrap());
        db.call_put(&peer, call_id, &stalled).await.unwrap();
        db.call_sweep(stalled.deadline_ms, 1).await.unwrap();
        assert!(db.call_get(&peer, call_id).await.unwrap().is_none());
        db.pool.close().await;
        sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)")).execute(&admin).await.unwrap();
        admin.close().await;
    }

    /// Free-reply receipts on Postgres: a row written before migration 042
    /// reads with none; receipts round-trip exactly, page by row key, keep
    /// their row through sweep and eviction, and survive a reconnect.
    #[tokio::test]
    #[ignore = "requires BITSOV_TEST_POSTGRES_URL pointing to a disposable PostgreSQL server"]
    async fn call_free_reply_receipts_upgrade_round_trip_and_page() {
        use konsensus_core::payloads::call::{CallEntry, FreeReplyReceipt, Phase, Side, TOMBSTONE_MS};
        let url = std::env::var("BITSOV_TEST_POSTGRES_URL").unwrap();
        let admin = PgPool::connect(&url).await.unwrap();
        let name = format!("call_receipts_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE DATABASE {name}")).execute(&admin).await.unwrap();
        let db_url = format!("{}/{name}", url.rsplit_once('/').unwrap().0);
        let call_id = "0123456789abcdef0123456789abcdef";
        let old_peer = NodeId::from_bytes([1; 32]);
        // A row written by a node before migration 042.
        let pool = PgPool::connect(&db_url).await.unwrap();
        sqlx::raw_sql("CREATE TABLE _konsensus_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL)")
            .execute(&pool).await.unwrap();
        for (version, description, sql) in PostgresStorage::pg_migrations().into_iter().filter(|(v, _, _)| *v < 42) {
            sqlx::raw_sql(sql).execute(&pool).await.unwrap();
            sqlx::query("INSERT INTO _konsensus_migrations VALUES ($1, $2)")
                .bind(version).bind(description).execute(&pool).await.unwrap();
        }
        sqlx::query("INSERT INTO call_state (peer, call_id, side, phase, deadline_ms, replay_until_ms, pending_operation_id, pending_kind, pending_request_hash) VALUES ($1, $2, 'callee', 'ringing', 5000, 86405000, 'op', 401, 'digest')")
            .bind(old_peer.to_hex()).bind(call_id).execute(&pool).await.unwrap();
        pool.close().await;
        let db = PostgresStorage::connect(&db_url).await.unwrap();
        let old = db.call_get(&old_peer, call_id).await.unwrap().unwrap();
        assert!(old.free_reply_receipts.is_empty());
        assert_eq!(old.pending.as_ref().map(|p| p.operation_id.as_str()), Some("op"));
        assert!(db.call_with_free_reply_receipts(None, 10).await.unwrap().rows.is_empty());

        let receipt = |peer: &NodeId, op: &str| FreeReplyReceipt {
            peer: peer.to_hex(), call_id: call_id.into(), kind: 401, operation_id: op.into(),
            request_hash: "digest".into(), phase: "live".into(), applied_ms: 1_000,
        };
        let held = |peer: &NodeId, op: &str| CallEntry {
            side: Side::Callee, phase: Phase::Ended, deadline_ms: TOMBSTONE_MS, pending: None,
            paid_until_ms: None, next_block_seq: 0, end_reason: None, unpaid_notice_used: false,
            free_reply_receipts: vec![receipt(peer, op)],
        };
        let peers: Vec<NodeId> = (2..=4u8).map(|b| NodeId::from_bytes([b; 32])).collect();
        for (n, peer) in peers.iter().enumerate() {
            db.call_put(peer, call_id, &held(peer, &format!("op{n}"))).await.unwrap();
        }
        // Exact round trip, then key-ordered pages after a cursor.
        assert_eq!(db.call_get(&peers[0], call_id).await.unwrap(), Some(held(&peers[0], "op0")));
        let first = db.call_with_free_reply_receipts(None, 2).await.unwrap().rows;
        assert_eq!(first.iter().map(|(p, _, _)| p.clone()).collect::<Vec<_>>(), peers[..2].iter().map(|p| p.to_hex()).collect::<Vec<_>>());
        let (last_peer, last_call, _) = first.last().unwrap();
        let rest = db.call_with_free_reply_receipts(Some((last_peer.as_bytes(), last_call.as_bytes())), 2).await.unwrap().rows;
        assert_eq!(rest, vec![(peers[2].to_hex(), call_id.to_owned(), Some((peers[2], held(&peers[2], "op2"))))]);
        // A second call of one peer pages in call id order.
        let later_call = "fedcba9876543210fedcba9876543210";
        db.call_put(&peers[1], later_call, &held(&peers[1], "op1b")).await.unwrap();
        let after_first = db.call_with_free_reply_receipts(Some((peers[1].to_hex().as_bytes(), call_id.as_bytes())), 1).await.unwrap().rows;
        assert_eq!(after_first.iter().map(|(p, c, _)| (p.clone(), c.clone())).collect::<Vec<_>>(), vec![(peers[1].to_hex(), later_call.to_owned())]);
        db.call_put(&peers[1], later_call, &CallEntry { free_reply_receipts: Vec::new(), ..held(&peers[1], "op1b") }).await.unwrap();
        // An undecodable row is listed without its entry, keeps its column, and
        // a sweep never drops it.
        sqlx::query("UPDATE call_state SET free_reply_receipts = '{not json' WHERE peer = $1").bind(peers[2].to_hex())
            .execute(&db.pool).await.unwrap();
        let listed = db.call_with_free_reply_receipts(None, 10).await.unwrap().rows;
        assert_eq!(listed.iter().map(|(p, _, e)| (p.clone(), e.is_some())).collect::<Vec<_>>(),
            peers.iter().map(|p| (p.to_hex(), *p != peers[2])).collect::<Vec<_>>());
        db.call_sweep(10 * TOMBSTONE_MS, 10).await.unwrap();
        let raw: Option<String> = sqlx::query_scalar("SELECT free_reply_receipts FROM call_state WHERE peer = $1")
            .bind(peers[2].to_hex()).fetch_one(&db.pool).await.unwrap();
        assert_eq!(raw.as_deref(), Some("{not json"));
        db.call_put(&peers[2], call_id, &held(&peers[2], "op2")).await.unwrap();
        // Held rows survive sweep and eviction long after their tombstone.
        let far = 10 * TOMBSTONE_MS;
        db.call_evict_burned(Some(&peers[0]), far, far, 10).await.unwrap();
        db.call_sweep(far, 10).await.unwrap();
        assert_eq!(db.call_get(&peers[0], call_id).await.unwrap(), Some(held(&peers[0], "op0")));
        let counts = db.call_counts(&peers[0], far).await.unwrap();
        assert_eq!((counts.open_peer, counts.burned_peer), (0, 1));
        // Released: swept like any other row. The others survive a reconnect.
        db.call_put(&peers[0], call_id, &CallEntry { free_reply_receipts: Vec::new(), ..held(&peers[0], "op0") }).await.unwrap();
        db.call_sweep(far, 10).await.unwrap();
        assert!(db.call_get(&peers[0], call_id).await.unwrap().is_none());
        db.pool.close().await;
        let db = PostgresStorage::connect(&db_url).await.unwrap();
        assert_eq!(db.call_with_free_reply_receipts(None, 10).await.unwrap().rows.len(), 2);
        assert_eq!(db.call_get(&peers[1], call_id).await.unwrap(), Some(held(&peers[1], "op1")));
        db.pool.close().await;
        sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)")).execute(&admin).await.unwrap();
        admin.close().await;
    }


    /// #129 R1/R2 on Postgres: the outstanding web request survives a reconnect,
    /// is taken once, and expired rows are swept with a bound.
    #[tokio::test]
    #[ignore = "requires BITSOV_TEST_POSTGRES_URL pointing to a disposable PostgreSQL server"]
    async fn outstanding_web_requests_survive_reconnect_and_are_swept() {
        use konsensus_core::web_reply::OutstandingWebRequest;
        let url = std::env::var("BITSOV_TEST_POSTGRES_URL").unwrap();
        let admin = PgPool::connect(&url).await.unwrap();
        let name = format!("webreq_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE DATABASE {name}")).execute(&admin).await.unwrap();
        let db_url = format!("{}/{name}", url.rsplit_once('/').unwrap().0);
        let row = |b: u8, expires_at_ms: u64| OutstandingWebRequest {
            request_id: konsensus_core::types::MessageId::from_bytes([b; 32]),
            peer: NodeId::from_bytes([b; 32]),
            expected_reply_kind: konsensus_core::kind::KIND_PAGE_RESPONSE,
            expires_at_ms,
        };
        {
            let db = PostgresStorage::connect(&db_url).await.unwrap();
            db.record_outgoing_web_request(&[1; 32], row(1, 10_000)).await.unwrap();
            for b in 2..5 {
                db.record_outgoing_web_request(&[b; 32], row(b, 100 + u64::from(b))).await.unwrap();
            }
            db.pool.close().await;
        }
        let db = PostgresStorage::connect(&db_url).await.unwrap();
        assert_eq!(db.sweep_outstanding_web_requests(1_000, 2).await.unwrap(), 2);
        assert_eq!(db.sweep_outstanding_web_requests(1_000, 2).await.unwrap(), 1);
        assert_eq!(db.take_outstanding_web_request(&[1; 32]).await.unwrap(), Some(row(1, 10_000)));
        assert_eq!(db.take_outstanding_web_request(&[1; 32]).await.unwrap(), None);
        db.pool.close().await;
        sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)")).execute(&admin).await.unwrap();
    }

    /// Calendar admission and the hold sweep serialize on the hold row: while
    /// a sweep transaction holds the lock, admission blocks; once the sweep has
    /// withdrawn the envelope, admission finds no hold, rolls back, and writes
    /// nothing. An envelope with no hold is refused before any write.
    #[tokio::test]
    #[ignore = "requires BITSOV_TEST_POSTGRES_URL pointing to a disposable PostgreSQL server"]
    async fn calendar_admission_serializes_against_the_hold_sweep() {
        use crate::{CalendarAdmission, RsvpRecord, Storage};
        let url = std::env::var("BITSOV_TEST_POSTGRES_URL").unwrap();
        let admin = PgPool::connect(&url).await.unwrap();
        let name = format!("caladmit_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE DATABASE {name}")).execute(&admin).await.unwrap();
        let db_url = format!("{}/{name}", url.rsplit_once('/').unwrap().0);
        let db = std::sync::Arc::new(PostgresStorage::connect(&db_url).await.unwrap());
        let sender = NodeId::from_bytes([7u8; 32]);
        let proof = {
            use sha2::Digest;
            let preimage = [9u8; 32];
            let hash: [u8; 32] = sha2::Sha256::digest(preimage).into();
            konsensus_core::PaymentProof::new(hash, preimage, 1_000)
        };
        let env = konsensus_core::UkmEnvelopeBuilder::new(
            konsensus_core::kind::KIND_RSVP,
            sender,
            konsensus_core::Recipient::Node(NodeId::from_bytes([8u8; 32])),
            vec![1],
            proof,
        )
        .build();
        let rsvp = CalendarAdmission::Rsvp(RsvpRecord {
            id: "r1".into(),
            event_id: "evt-1".into(),
            responder: sender.to_hex(),
            response: "accepted".into(),
            comment: None,
            created_at: String::new(),
        });
        let rsvps = |db: &PostgresStorage| {
            let pool = db.pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM calendar_rsvps")
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            }
        };

        // No hold: refused before any write.
        db.store_message(&env).await.unwrap();
        let err = db.commit_calendar_admission(&env, &rsvp).await.unwrap_err();
        assert!(matches!(err, StorageError::NotFound(_)), "{err}");
        assert_eq!(rsvps(&db).await, 0);

        // Held, and a sweep transaction has locked the hold: admission blocks
        // until the sweep commits its withdrawal, then rolls back.
        sqlx::query("INSERT INTO call_admission_hold (message_id, sender, held_at_ms) VALUES ($1, $2, 1)")
            .bind(env.id.to_hex()).bind(sender.to_hex()).execute(&db.pool).await.unwrap();
        let mut sweep = db.pool.begin().await.unwrap();
        let locked: Vec<(String, String)> = sqlx::query_as("SELECT message_id, sender FROM call_admission_hold WHERE held_at_ms < $1 FOR UPDATE")
            .bind(i64::MAX).fetch_all(&mut *sweep).await.unwrap();
        assert_eq!(locked.len(), 1);
        let admission = tokio::spawn({
            let db = db.clone();
            let env = env.clone();
            let rsvp = rsvp.clone();
            async move { db.commit_calendar_admission(&env, &rsvp).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!admission.is_finished(), "admission must wait for the sweep's lock");
        for (message_id, s) in &locked {
            sqlx::query("UPDATE payment_receipts SET accepted = -1 WHERE message_id = $1 AND sender = $2")
                .bind(message_id).bind(s).execute(&mut *sweep).await.unwrap();
            sqlx::query("DELETE FROM messages WHERE id = $1 AND sender = $2")
                .bind(message_id).bind(s).execute(&mut *sweep).await.unwrap();
            sqlx::query("DELETE FROM call_admission_hold WHERE message_id = $1")
                .bind(message_id).execute(&mut *sweep).await.unwrap();
        }
        sweep.commit().await.unwrap();
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), admission)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(outcome, Err(StorageError::NotFound(_))), "{outcome:?}");
        assert_eq!(rsvps(&db).await, 0, "a withdrawn envelope must not leave an RSVP behind");
        assert!(db.get_message(&env.id).await.unwrap().is_none());

        // Held and stored, no contention: the write and the release commit together.
        db.store_message(&env).await.unwrap();
        sqlx::query("INSERT INTO call_admission_hold (message_id, sender, held_at_ms) VALUES ($1, $2, 1)")
            .bind(env.id.to_hex()).bind(sender.to_hex()).execute(&db.pool).await.unwrap();
        db.commit_calendar_admission(&env, &rsvp).await.unwrap();
        assert_eq!(rsvps(&db).await, 1);
        assert!(!db.call_admission_held(&env.id).await.unwrap());
        assert_eq!(db.call_admission_withdraw(u64::MAX).await.unwrap(), 0);

        // Held paid acceptance against the sweep: a fresh envelope is held, the
        // sweep transaction locks that hold, the acceptance blocks on it, and
        // once the sweep has withdrawn the hold the acceptance is refused with
        // nothing written. A fresh hold then lets it be accepted.
        let fresh = konsensus_core::UkmEnvelopeBuilder::new(
            konsensus_core::kind::KIND_RSVP,
            sender,
            konsensus_core::Recipient::Node(NodeId::from_bytes([8u8; 32])),
            vec![2],
            {
                use sha2::Digest;
                let preimage = [10u8; 32];
                let hash: [u8; 32] = sha2::Sha256::digest(preimage).into();
                konsensus_core::PaymentProof::new(hash, preimage, 1_000)
            },
        )
        .build();
        assert!(db.call_admission_hold(&fresh, 1).await.unwrap());
        let mut sweep = db.pool.begin().await.unwrap();
        let locked: Vec<(String, String)> = sqlx::query_as("SELECT message_id, sender FROM call_admission_hold WHERE held_at_ms < $1 FOR UPDATE")
            .bind(i64::MAX).fetch_all(&mut *sweep).await.unwrap();
        assert_eq!(locked.len(), 1);
        let acceptance = tokio::spawn({
            let db = db.clone();
            let fresh = fresh.clone();
            async move { db.accept_held_paid_envelope(&fresh).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!acceptance.is_finished(), "held acceptance must wait for the sweep's hold lock");
        for (message_id, s) in &locked {
            sqlx::query("DELETE FROM call_admission_hold WHERE message_id = $1 AND sender = $2")
                .bind(message_id).bind(s).execute(&mut *sweep).await.unwrap();
        }
        sweep.commit().await.unwrap();
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), acceptance)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(outcome, Err(StorageError::NotFound(_))), "{outcome:?}");
        assert!(db.get_message(&fresh.id).await.unwrap().is_none());
        assert!(!db.has_nonce(&fresh.nonce).await.unwrap(), "no replay key burned");
        assert!(db.call_admission_hold(&fresh, 2).await.unwrap());
        assert!(matches!(
            db.accept_held_paid_envelope(&fresh).await.unwrap(),
            crate::PaidAcceptance::Accepted
        ));
        assert!(db.call_admission_held(&fresh.id).await.unwrap());

        // Opaque admission against the sweep: the accepted, held envelope's
        // opaque admission blocks on the sweep's hold lock and, once the sweep
        // has withdrawn it, is refused with the envelope gone. A later held
        // and accepted envelope's opaque admission consumes its hold.
        let mut sweep = db.pool.begin().await.unwrap();
        let locked: Vec<(String, String)> = sqlx::query_as("SELECT message_id, sender FROM call_admission_hold WHERE held_at_ms < $1 FOR UPDATE")
            .bind(i64::MAX).fetch_all(&mut *sweep).await.unwrap();
        assert_eq!(locked.len(), 1);
        let opaque = tokio::spawn({
            let db = db.clone();
            let fresh = fresh.clone();
            async move { db.commit_calendar_admission(&fresh, &CalendarAdmission::Opaque).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!opaque.is_finished(), "opaque admission must wait for the sweep's hold lock");
        for (message_id, s) in &locked {
            sqlx::query("UPDATE payment_receipts SET accepted = -1 WHERE message_id = $1 AND sender = $2")
                .bind(message_id).bind(s).execute(&mut *sweep).await.unwrap();
            sqlx::query("DELETE FROM messages WHERE id = $1 AND sender = $2")
                .bind(message_id).bind(s).execute(&mut *sweep).await.unwrap();
            sqlx::query("DELETE FROM call_admission_hold WHERE message_id = $1")
                .bind(message_id).execute(&mut *sweep).await.unwrap();
        }
        sweep.commit().await.unwrap();
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), opaque)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(outcome, Err(StorageError::NotFound(_))), "{outcome:?}");
        assert!(db.get_message(&fresh.id).await.unwrap().is_none());
        assert!(db.is_application_rejected(&fresh).await.unwrap());
        assert!(!db.is_paid_envelope_accepted(&fresh).await.unwrap());
        let later = konsensus_core::UkmEnvelopeBuilder::new(
            konsensus_core::kind::KIND_CALENDAR_EVENT,
            sender,
            konsensus_core::Recipient::Node(NodeId::from_bytes([8u8; 32])),
            vec![3],
            {
                use sha2::Digest;
                let preimage = [11u8; 32];
                let hash: [u8; 32] = sha2::Sha256::digest(preimage).into();
                konsensus_core::PaymentProof::new(hash, preimage, 1_000)
            },
        )
        .build();
        assert!(db.call_admission_hold(&later, 1).await.unwrap());
        assert!(matches!(
            db.accept_held_paid_envelope(&later).await.unwrap(),
            crate::PaidAcceptance::Accepted
        ));
        db.commit_calendar_admission(&later, &CalendarAdmission::Opaque).await.unwrap();
        assert!(!db.call_admission_held(&later.id).await.unwrap());
        assert!(db.get_message(&later.id).await.unwrap().is_some());
        assert!(db.is_paid_envelope_accepted(&later).await.unwrap());

        db.pool.close().await;
        sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)")).execute(&admin).await.unwrap();
    }

    // This test creates and removes its own databases on a disposable server.
    #[tokio::test]
    #[ignore = "requires BITSOV_TEST_POSTGRES_URL pointing to a disposable PostgreSQL server"]
    async fn interrupted_upgrade_is_atomic_and_old_partial_020_resumes() {
        let url = std::env::var("BITSOV_TEST_POSTGRES_URL").unwrap();
        let admin = PgPool::connect(&url).await.unwrap();
        for partial in [0, 1, 2] {
            let name = format!("migration_{}", uuid::Uuid::new_v4().simple());
            sqlx::query(&format!("CREATE DATABASE {name}")).execute(&admin).await.unwrap();
            let base = url.rsplit_once('/').unwrap().0;
            let db = PostgresStorage {
                relay_client_ready: std::sync::atomic::AtomicBool::new(false),
                pool: PgPool::connect(&format!("{base}/{name}")).await.unwrap(),
            };
            sqlx::raw_sql("CREATE TABLE _konsensus_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL)").execute(&db.pool).await.unwrap();
            for (v, name, sql) in PostgresStorage::pg_migrations().into_iter().filter(|(v, _, _)| *v < 20) {
                sqlx::raw_sql(sql).execute(&db.pool).await.unwrap();
                sqlx::query("INSERT INTO _konsensus_migrations VALUES ($1, $2)").bind(v).bind(name).execute(&db.pool).await.unwrap();
            }
            if partial == 0 {
                // Kill the migration connection precisely between DDL and bookkeeping.
                sqlx::raw_sql("CREATE FUNCTION interrupt_upgrade() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.version = 20 THEN PERFORM pg_terminate_backend(pg_backend_pid()); END IF; RETURN NEW; END $$; CREATE TRIGGER interrupt_upgrade BEFORE INSERT ON _konsensus_migrations FOR EACH ROW EXECUTE FUNCTION interrupt_upgrade();").execute(&db.pool).await.unwrap();
                assert!(db.run_migrations().await.is_err());
                let columns: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM information_schema.columns WHERE table_name = 'pending_deliveries' AND column_name IN ('state', 'dispatched')").fetch_one(&db.pool).await.unwrap();
                // Clean up before asserting, so a red run leaves no orphan database.
                sqlx::raw_sql("DROP TRIGGER interrupt_upgrade ON _konsensus_migrations; DROP FUNCTION interrupt_upgrade()").execute(&db.pool).await.unwrap();
                if columns != 0 {
                    db.pool.close().await;
                    sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)")).execute(&admin).await.unwrap();
                    panic!("interrupted migration committed {columns} columns without its version record");
                }
            } else {
                sqlx::raw_sql("ALTER TABLE pending_deliveries ADD COLUMN state TEXT NOT NULL DEFAULT 'pending'").execute(&db.pool).await.unwrap();
                if partial == 2 {
                    sqlx::raw_sql("ALTER TABLE pending_deliveries ADD COLUMN dispatched INTEGER NOT NULL DEFAULT 0").execute(&db.pool).await.unwrap();
                }
            }
            let result = db.run_migrations().await;
            if result.is_ok() {
                db.run_migrations().await.unwrap();
                // Pre-seed applied everything below 20; resume must record every
                // remaining entry in `pg_migrations()` (count follows the set).
                let expected = PostgresStorage::pg_migrations()
                    .iter()
                    .filter(|(v, _, _)| *v >= 20)
                    .count() as i64;
                let versions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _konsensus_migrations WHERE version >= 20").fetch_one(&db.pool).await.unwrap();
                assert_eq!(versions, expected);
                // Slice 2 backend contract: insert/CAS, atomic paid publication,
                // transport receipt, and ACK cannot regress across stale writers.
                let sender = NodeId::from_bytes([1; 32]);
                let peer = NodeId::from_bytes([2; 32]);
                let paid = konsensus_core::UkmEnvelopeBuilder::new(1, sender, Recipient::Node(peer), vec![99], PaymentProof::new([8;32], [9;32], 1000)).build();
                let mut operation = crate::OutboxOperation::prepared(uuid::Uuid::new_v4().to_string(), peer.to_hex(), 1, "request".into());
                operation.message_id = Some(paid.id.to_hex());
                operation.recovery = b"encrypted draft".to_vec();
                assert!(db.insert_outbox_operation(&operation).await.unwrap());
                assert!(!db.insert_outbox_operation(&operation).await.unwrap());
                operation.state = "paying".into();
                let (a, b) = tokio::join!(db.update_outbox_operation(&operation), db.update_outbox_operation(&operation));
                assert_ne!(a.unwrap(), b.unwrap());
                operation = db.get_outbox_operation(&operation.operation_id).await.unwrap().unwrap();
                operation.state = "paid".into();
                assert!(db.commit_outbox_envelope(&operation, &paid).await.unwrap());
                db.mark_pending_sent(&paid.id, &peer).await.unwrap();
                db.record_outbox_sent(&paid.id, &peer).await.unwrap();
                let stale = db.get_outbox_operation(&operation.operation_id).await.unwrap().unwrap();
                assert_eq!(stale.state, "sent");
                assert!(db.acknowledge_pending(&paid.id, &peer, &sender).await.unwrap());
                assert!(!db.update_outbox_operation(&stale).await.unwrap());
                assert_eq!(db.get_outbox_operation(&operation.operation_id).await.unwrap().unwrap().state, "acked");
                // Accounting survives ACK, and clearing it removes terminal
                // history from the indexed recovery query without deleting IDs.
                let mut terminal = db.get_outbox_operation(&operation.operation_id).await.unwrap().unwrap();
                assert!(terminal.accounting_pending);
                assert_eq!(db.list_recoverable_operations().await.unwrap().len(), 1);
                terminal.accounting_pending = false;
                terminal.updated_at = 0;
                assert!(db.update_outbox_operation(&terminal).await.unwrap());
                assert!(db.list_recoverable_operations().await.unwrap().is_empty());
                let mut batch = db.list_compactable_operations(1, 100).await.unwrap();
                assert_eq!(batch.len(), 1);
                batch[0].recovery_compacted = true;
                batch[0].recovery = b"receipt".to_vec();
                assert!(db.update_outbox_operation(&batch[0]).await.unwrap());
                assert!(db.list_compactable_operations(1, 100).await.unwrap().is_empty());
                for state in ["prepared", "released", "paying", "payment_unknown", "paid", "sent", "acked", "rejected_retryable", "failed_paid", "abandoned"] {
                    for pending in [false, true] {
                        let mut row = crate::OutboxOperation::prepared(format!("{state}-{pending}"), peer.to_hex(), 1, "request".into());
                        row.state = state.into();
                        row.accounting_pending = pending;
                        assert!(db.insert_outbox_operation(&row).await.unwrap());
                    }
                }
                assert_eq!(db.list_recoverable_operations().await.unwrap().len(), 15);
                sqlx::query("UPDATE outbox_operations SET updated_at = 0 WHERE state IN ('released', 'abandoned')").execute(&db.pool).await.unwrap();
                let compactable = db.list_compactable_operations(1, 100).await.unwrap();
                assert_eq!(compactable.len(), 2);
                assert!(compactable.iter().any(|op| op.operation_id == "abandoned-false"));
                assert!(compactable.iter().any(|op| op.operation_id == "released-false"));
                assert!(db.list_failed_prepared_operations().await.unwrap().is_empty());
                let mut failed = crate::OutboxOperation::prepared("prepared-failed".into(), peer.to_hex(), 1, "request".into());
                failed.last_error = Some("admission journal: os error 2".into());
                assert!(db.insert_outbox_operation(&failed).await.unwrap());
                let listed = db.list_failed_prepared_operations().await.unwrap();
                assert_eq!(listed.iter().map(|op| op.operation_id.as_str()).collect::<Vec<_>>(), ["prepared-failed"]);
                // Exercise retained receipt acceptance on PostgreSQL too.
                let sender = NodeId::from_bytes([1; 32]);
                let peer = NodeId::from_bytes([2; 32]);
                let env = konsensus_core::UkmEnvelopeBuilder::new(0, sender, Recipient::Node(peer), vec![7], PaymentProof::new([3; 32], [4; 32], 1000)).build();
                assert_eq!(db.accept_paid_envelope(&env).await.unwrap(), crate::PaidAcceptance::Accepted);
                db.prepare_delivery(&env.id, &peer).await.unwrap();
                assert!(!db.acknowledge_pending_payment(&env.id, &peer, &sender, &[8; 32]).await.unwrap());
                assert!(db.acknowledge_pending_payment(&env.id, &peer, &sender, &env.payment_proof.payment_hash).await.unwrap());
                // Exercise the read-only fast path and legacy metadata upgrade.
                sqlx::query("UPDATE payment_receipts SET accepted = 0, kind = NULL WHERE payment_hash = $1")
                    .bind(hex::encode(env.payment_proof.payment_hash)).execute(&db.pool).await.unwrap();
                assert!(db.is_paid_envelope_accepted(&env).await.unwrap());
                db.record_delivery_prices(&sender, &[("kind:0".into(), 1000)], &[1], 1000, 4600).await.unwrap();
                assert_eq!(db.delivery_price_floor(&env, 2000, 5600).await.unwrap(), Some(1000));
                assert_eq!(db.delivery_price_floor(&env, 2000, 5601).await.unwrap(), None);
                db.delete_messages_older_than(env.timestamp + 1).await.unwrap();
                assert_eq!(db.accept_paid_envelope(&env).await.unwrap(), crate::PaidAcceptance::AlreadyAccepted);
                assert!(db.get_message(&env.id).await.unwrap().is_none());
                assert!(db.is_paid_envelope_accepted(&env).await.unwrap());
                let mut changed = env.clone(); changed.kind += 1;
                assert!(!db.is_paid_envelope_accepted(&changed).await.unwrap());
                assert_eq!(db.accept_paid_envelope(&changed).await.unwrap(), crate::PaidAcceptance::PaymentReused);
            }
            db.pool.close().await;
            sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)")).execute(&admin).await.unwrap();
            result.unwrap();
        }
        admin.close().await;
    }
}

#[cfg(test)]
mod schema_parity_tests {
    use super::*;
    use crate::contacts::ContactRepo;
    use crate::models::OnboardingStateRecord;
    use crate::schema_catalog;

    #[test]
    fn pg_schema_parity_does_not_backfill_old_migration_numbers() {
        let versions: Vec<i32> = PostgresStorage::pg_migrations()
            .iter()
            .map(|(version, _, _)| *version)
            .collect();
        assert_eq!(
            versions,
            (1..=43).filter(|v| !matches!(v, 7..=9 | 34)).collect::<Vec<_>>()
        );
        let sql = include_str!("../migrations/postgres/033_calendar_and_schema_parity.sql");
        assert!(
            !sql.starts_with("-- no-transaction"),
            "version 33 must roll back as a unit"
        );
    }

    fn disposable_name(prefix: &str) -> String {
        format!("{prefix}_{}", uuid::Uuid::new_v4().simple())
    }

    async fn admin_pool() -> (sqlx::PgPool, String) {
        let url = std::env::var("BITSOV_TEST_POSTGRES_URL").expect("BITSOV_TEST_POSTGRES_URL");
        let admin = sqlx::PgPool::connect(&url).await.unwrap();
        (admin, url)
    }

    async fn create_database(admin: &sqlx::PgPool, url: &str, name: &str) -> String {
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(admin)
            .await
            .unwrap();
        format!("{}/{name}", url.rsplit_once('/').unwrap().0)
    }

    async fn drop_database(admin: &sqlx::PgPool, name: &str) {
        sqlx::query(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
            .execute(admin)
            .await
            .ok();
    }

    #[tokio::test]
    #[ignore = "requires BITSOV_TEST_POSTGRES_URL pointing to a disposable PostgreSQL server"]
    async fn postgres_upsert_peer_round_trips_last_seen() {
        let (admin, url) = admin_pool().await;
        let name = disposable_name("peer_last_seen");
        let db_url = create_database(&admin, &url, &name).await;
        let result = async {
            // Sub-millisecond on purpose: Postgres keeps microseconds.
            const SEEN: &str = "2026-11-08T16:44:13.250123Z";
            let db = PostgresStorage::connect(&db_url).await.unwrap();
            let id = NodeId::from_bytes([5u8; 32]);
            let last_seen = |peer: Option<Peer>| peer.expect("peer stored").last_seen;

            // A peer without `last_seen` is stored and reads back as None,
            // through both readers.
            db.upsert_peer(&Peer::new(id)).await.unwrap();
            assert_eq!(last_seen(db.get_peer(&id).await.unwrap()), None);
            let listed = db.list_peers().await.unwrap();
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].last_seen, None);

            let mut peer = Peer::new(id);
            peer.address = Some("peer.example:9735".into());
            peer.last_seen = Some(SEEN.into());
            db.upsert_peer(&peer).await.unwrap();
            let loaded = db.get_peer(&id).await.unwrap().unwrap();
            assert_eq!(loaded.last_seen.as_deref(), Some(SEEN));
            assert_eq!(loaded.address.as_deref(), Some("peer.example:9735"));
            let listed = db.list_peers().await.unwrap();
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].last_seen.as_deref(), Some(SEEN));

            // Writing back what was read keeps the same value.
            db.upsert_peer(&loaded).await.unwrap();
            let rewritten = last_seen(db.get_peer(&id).await.unwrap());
            assert_eq!(rewritten.as_deref(), Some(SEEN));

            // An update without `last_seen` keeps the stored value.
            db.upsert_peer(&Peer::new(id)).await.unwrap();
            let kept = last_seen(db.get_peer(&id).await.unwrap());
            assert_eq!(kept.as_deref(), Some(SEEN));

            // An offset timestamp is stored as the same instant and read in UTC.
            peer.last_seen = Some("2026-11-09T01:00:00+02:00".into());
            db.upsert_peer(&peer).await.unwrap();
            let utc = last_seen(db.get_peer(&id).await.unwrap());
            assert_eq!(utc.as_deref(), Some("2026-11-08T23:00:00.000000Z"));
            db.pool.close().await;
        }
        .await;
        drop_database(&admin, &name).await;
        admin.close().await;
        result
    }

    #[tokio::test]
    #[ignore = "requires BITSOV_TEST_POSTGRES_URL pointing to a disposable PostgreSQL server"]
    async fn postgres_room_round_trips_created_at() {
        let (admin, url) = admin_pool().await;
        let name = disposable_name("room_created_at");
        let db_url = create_database(&admin, &url, &name).await;
        let result = async {
            let db = PostgresStorage::connect(&db_url).await.unwrap();
            let creator = NodeId::from_bytes([6u8; 32]);
            let micros = |text: &str| {
                chrono::DateTime::parse_from_rfc3339(text)
                    .expect("RFC 3339 created_at")
                    .timestamp_micros()
            };

            // `Room::new` writes the current time with nanoseconds and a
            // `+00:00` offset. It reads back in UTC as the same instant,
            // rounded to the microsecond.
            let fresh = Room::new("fresh".into(), creator);
            db.create_room(&fresh).await.unwrap();
            let loaded = db.get_room(&fresh.id).await.unwrap().expect("room stored");
            let loaded_fresh = loaded.created_at.clone();
            assert_eq!(loaded.name, "fresh");
            assert_eq!(loaded.created_by, creator);
            assert!(loaded.created_at.ends_with('Z'), "{}", loaded.created_at);
            let drift = micros(&loaded.created_at) - micros(&fresh.created_at);
            let fresh_at = &fresh.created_at;
            assert!(drift.abs() <= 1, "{loaded_fresh} vs {fresh_at}");

            // An earlier room with an offset and sub-millisecond time.
            let older = Room {
                id: RoomId::new(),
                name: "older".into(),
                created_by: creator,
                created_at: "2020-01-02T03:04:05.250123+02:00".into(),
                metadata: serde_json::json!({}),
            };
            db.create_room(&older).await.unwrap();
            let loaded = db.get_room(&older.id).await.unwrap().expect("room stored");
            assert_eq!(loaded.created_at, "2020-01-02T01:04:05.250123Z");

            // The list uses the same format, newest first.
            let listed = db.list_rooms().await.unwrap();
            let names: Vec<&str> = listed.iter().map(|room| room.name.as_str()).collect();
            assert_eq!(names, ["fresh", "older"]);
            assert_eq!(listed[1].created_at, "2020-01-02T01:04:05.250123Z");
            assert_eq!(listed[0].created_at, loaded_fresh);
            db.pool.close().await;
        }
        .await;
        drop_database(&admin, &name).await;
        admin.close().await;
        result
    }

    #[tokio::test]
    #[ignore = "requires BITSOV_TEST_POSTGRES_URL pointing to a disposable PostgreSQL server"]
    async fn main_032_postgres_plus_033_matches_fresh_install() {
        let (admin, url) = admin_pool().await;
        let upgrade_name = disposable_name("main032");
        let fresh_name = disposable_name("fresh033");
        let upgrade_url = create_database(&admin, &url, &upgrade_name).await;
        let fresh_url = create_database(&admin, &url, &fresh_name).await;
        let db = PostgresStorage {
            relay_client_ready: std::sync::atomic::AtomicBool::new(false),
            pool: PgPool::connect(&upgrade_url).await.unwrap(),
        };
        sqlx::raw_sql(include_str!("tests/fixtures/main_032/postgres.sql"))
            .execute(db.pool())
            .await
            .expect("apply frozen main migrations through 032");
        let migration = include_str!("../migrations/postgres/033_calendar_and_schema_parity.sql");
        sqlx::raw_sql(migration)
            .execute(db.pool())
            .await
            .expect("upgrade main with only migration 033");
        let upgraded = schema_catalog::load_postgres(db.pool()).await;
        schema_catalog::assert_parity(&upgraded);
        let fresh = PostgresStorage::connect(&fresh_url).await.unwrap();
        assert_eq!(upgraded, schema_catalog::load_postgres(fresh.pool()).await);

        // Even nodes that recorded 007–009 must converge using 033 alone.
        sqlx::raw_sql(
            "INSERT INTO _konsensus_migrations (version, name) VALUES
             (7, 'fiat rate snapshots'), (8, 'recovery'), (9, 'contacts')",
        )
        .execute(db.pool())
        .await
        .unwrap();
        db.run_migrations().await.unwrap();
        sqlx::raw_sql(migration)
            .execute(db.pool())
            .await
            .expect("migration 033 must be idempotent");
        assert_eq!(upgraded, schema_catalog::load_postgres(db.pool()).await);
        assert_secondary_unique_counts(db.pool()).await;
        db.pool.close().await;
        fresh.pool.close().await;
        drop_database(&admin, &upgrade_name).await;
        drop_database(&admin, &fresh_name).await;
        admin.close().await;
    }

    /// One secondary unique index per column set. A second index on the same
    /// columns makes `ON CONFLICT` inference fail.
    async fn assert_secondary_unique_counts(pool: &PgPool) {
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT t.relname, COUNT(ix.indexrelid)
             FROM pg_class t
             JOIN pg_namespace n ON n.oid = t.relnamespace
             LEFT JOIN pg_index ix
               ON ix.indrelid = t.oid
              AND ix.indisunique
              AND NOT ix.indisprimary
              AND ix.indpred IS NULL
             WHERE n.nspname = current_schema()
               AND t.relname = ANY($1)
             GROUP BY t.relname
             ORDER BY t.relname",
        )
        .bind(vec![
            "calendar_events",
            "calendar_rsvps",
            "contacts",
            "fiat_rate_snapshots",
            "invites_issued",
            "onboarding_state",
            "recovery_schemes",
            "recovery_shards",
            "recovery_trustees",
        ])
        .fetch_all(pool)
        .await
        .unwrap();
        let actual: Vec<(String, i64)> = rows;
        let expected = [
            ("calendar_events", 0i64),
            ("calendar_rsvps", 1),
            ("contacts", 0),
            ("fiat_rate_snapshots", 0),
            ("invites_issued", 1),
            ("onboarding_state", 0),
            ("recovery_schemes", 0),
            ("recovery_shards", 1),
            ("recovery_trustees", 2),
        ]
        .into_iter()
        .map(|(name, count)| (name.to_string(), count))
        .collect::<Vec<_>>();
        assert_eq!(actual, expected);
    }

    async fn database_without(skip: &[i32]) -> (sqlx::PgPool, String, PostgresStorage) {
        let (admin, url) = admin_pool().await;
        let name = disposable_name("parity");
        let db_url = create_database(&admin, &url, &name).await;
        let db = PostgresStorage {
            relay_client_ready: std::sync::atomic::AtomicBool::new(false),
            pool: sqlx::PgPool::connect(&db_url).await.unwrap(),
        };
        sqlx::raw_sql(
            "CREATE TABLE _konsensus_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL)",
        )
        .execute(db.pool())
        .await
        .unwrap();
        for (version, migration_name, sql) in PostgresStorage::pg_migrations() {
            if skip.contains(&version) {
                continue;
            }
            sqlx::raw_sql(sql)
                .execute(db.pool())
                .await
                .unwrap_or_else(|e| panic!("apply old version {version} ({migration_name}): {e}"));
            sqlx::query("INSERT INTO _konsensus_migrations (version, name) VALUES ($1, $2)")
                .bind(version)
                .bind(migration_name)
                .execute(db.pool())
                .await
                .unwrap();
        }
        (admin, name, db)
    }

    #[tokio::test]
    #[ignore = "requires BITSOV_TEST_POSTGRES_URL pointing to a disposable PostgreSQL server"]
    async fn fresh_postgres_matches_sqlite_catalog_and_round_trips() {
        let (admin, url) = admin_pool().await;
        let name = disposable_name("parity");
        let db_url = create_database(&admin, &url, &name).await;
        let result = async {
            let db = PostgresStorage::connect(&db_url).await.unwrap();
            schema_catalog::assert_parity(&schema_catalog::load_postgres(db.pool()).await);
            assert_secondary_unique_counts(db.pool()).await;

            sqlx::query(
                "INSERT INTO recovery_schemes (id, scheme_type, threshold, total_shares, created_at, updated_at)
                 VALUES ('sch', 'shamir', 1, 1, 't', 't')",
            )
            .execute(db.pool())
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO recovery_trustees (id, scheme_id, trustee_node_id, share_index, created_at)
                 VALUES ('tr1', 'sch', 'node-a', 0, 't')
                 ON CONFLICT (scheme_id, trustee_node_id) DO UPDATE SET created_at = EXCLUDED.created_at",
            )
            .execute(db.pool())
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO recovery_trustees (id, scheme_id, trustee_node_id, share_index, created_at)
                 VALUES ('tr2', 'sch', 'node-a', 0, 't2')
                 ON CONFLICT (scheme_id, share_index) DO UPDATE SET created_at = EXCLUDED.created_at",
            )
            .execute(db.pool())
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO recovery_shards (id, owner_node_id, share_index, shard_ciphertext, received_at)
                 VALUES ('sh1', 'owner', 0, $1, 't')
                 ON CONFLICT (owner_node_id, share_index)
                 DO UPDATE SET shard_ciphertext = EXCLUDED.shard_ciphertext",
            )
            .bind(vec![1u8])
            .execute(db.pool())
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO recovery_shards (id, owner_node_id, share_index, shard_ciphertext, received_at)
                 VALUES ('sh2', 'owner', 0, $1, 't2')
                 ON CONFLICT (owner_node_id, share_index)
                 DO UPDATE SET shard_ciphertext = EXCLUDED.shard_ciphertext",
            )
            .bind(vec![2u8])
            .execute(db.pool())
            .await
            .unwrap();
            let shard: Vec<u8> = sqlx::query_scalar(
                "SELECT shard_ciphertext FROM recovery_shards WHERE owner_node_id = 'owner'",
            )
            .fetch_one(db.pool())
            .await
            .unwrap();
            assert_eq!(shard, vec![2u8]);

            let snapshot = crate::fiat_snapshots::FiatRateSnapshot {
                date: "2026-04-21".into(),
                currency: "USD".into(),
                rate: 65_000.5,
                source: "MempoolSpace".into(),
                created_at: String::new(),
            };
            db.store_fiat_rate_snapshot(&snapshot).await.unwrap();
            let mut again = snapshot.clone();
            again.rate = 66_000.0;
            db.store_fiat_rate_snapshot(&again).await.unwrap();
            let snaps = db
                .list_fiat_rate_snapshots("2026-04-01", "2026-04-30")
                .await
                .unwrap();
            assert_eq!(snaps.len(), 1);
            assert_eq!(snaps[0].rate, 66_000.0);
            assert!(!snaps[0].created_at.is_empty());

            let event = crate::calendar::CalendarEventRecord {
                id: "event-1".into(),
                message_id: None,
                organizer: "aa".repeat(32),
                title: "signet standup".into(),
                description: None,
                start_ms: 1_700_000_000_000,
                end_ms: 1_700_000_360_000,
                tz: "UTC".into(),
                location: None,
                attendees_json: "[]".into(),
                recurrence_json: None,
                color: None,
                created_at: String::new(),
                parent_id: None,
            };
            db.store_calendar_event(&event).await.unwrap();
            let stored = db.get_calendar_event("event-1").await.unwrap().unwrap();
            assert_eq!(stored.title, "signet standup");
            assert!(!stored.created_at.is_empty());
            let mut updated = event.clone();
            updated.title = "moved".into();
            db.store_calendar_event(&updated).await.unwrap();
            let after = db.get_calendar_event("event-1").await.unwrap().unwrap();
            assert_eq!(after.title, "moved");
            assert_eq!(after.created_at, stored.created_at);

            let rsvp = crate::calendar::RsvpRecord {
                id: "rsvp-1".into(),
                event_id: "event-1".into(),
                responder: "bb".repeat(32),
                response: "accepted".into(),
                comment: None,
                created_at: String::new(),
            };
            db.store_rsvp(&rsvp).await.unwrap();
            let mut changed = rsvp.clone();
            changed.id = "rsvp-2".into();
            changed.response = "declined".into();
            db.store_rsvp(&changed).await.unwrap();
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM calendar_rsvps WHERE event_id = 'event-1'",
            )
            .fetch_one(db.pool())
            .await
            .unwrap();
            assert_eq!(count, 1);

            let state = OnboardingStateRecord {
                invite_id: None,
                inviter_pubkey: None,
                inviter_ln_pubkey: None,
                current_step: "funding".into(),
                tier: Some("full".into()),
                funding_address: Some("bcrt1qexample".into()),
                funding_amount_sats_required: Some(u32::MAX),
                funding_amount_sats_received: u32::MAX,
                last_poll_at: Some(1_700_000_123),
                funding_evidence: Some("wallet_balance_observed".into()),
            };
            db.upsert_onboarding_state(&state).await.unwrap();
            let loaded = db.get_onboarding_state().await.unwrap().unwrap();
            assert_eq!(loaded.funding_amount_sats_received, u32::MAX);
            assert_eq!(loaded.funding_amount_sats_required, Some(u32::MAX));

            let duplicate = sqlx::query(
                "INSERT INTO invites_issued (id, invitee_pubkey, expiry_unix, nonce, state, created_at)
                 VALUES ($1, $2, 10, $3, 'pending', 10), ($4, $2, 11, $3, 'pending', 11)",
            )
            .bind([1u8; 16].as_slice())
            .bind([2u8; 32].as_slice())
            .bind([3u8; 16].as_slice())
            .bind([4u8; 16].as_slice())
            .execute(db.pool())
            .await;
            assert!(duplicate.is_err(), "nonce must be unique");

            db.run_migrations().await.unwrap();
            db.pool.close().await;
        }
        .await;
        drop_database(&admin, &name).await;
        admin.close().await;
        result
    }

    #[tokio::test]
    #[ignore = "requires BITSOV_TEST_POSTGRES_URL pointing to a disposable PostgreSQL server"]
    async fn previous_postgres_version_upgrades_without_data_loss() {
        let (admin, url) = admin_pool().await;
        let name = disposable_name("upgrade");
        let db_url = create_database(&admin, &url, &name).await;
        let result = async {
            let db = PostgresStorage {
                relay_client_ready: std::sync::atomic::AtomicBool::new(false),
                pool: sqlx::PgPool::connect(&db_url).await.unwrap(),
            };
            sqlx::raw_sql(include_str!("tests/fixtures/main_032/postgres.sql"))
                .execute(db.pool())
                .await
                .expect("apply frozen main migrations through 032");
            // Simulate nodes that already marked these versions applied. Only
            // the forward migration may repair the hand-built tables below.
            sqlx::raw_sql(
                "INSERT INTO _konsensus_migrations (version, name) VALUES
                 (7, 'fiat rate snapshots'), (8, 'recovery'), (9, 'contacts')",
            )
            .execute(db.pool())
            .await
            .unwrap();

            let peer = NodeId::from_bytes([9u8; 32]);
            sqlx::query("INSERT INTO peers (node_id, metadata_json) VALUES ($1, '{}')")
                .bind(peer.to_hex())
                .execute(db.pool())
                .await
                .unwrap();
            let nonce = [0x33u8; 16];
            sqlx::query(
                "INSERT INTO invites_issued (
                    id, invitee_pubkey, expiry_unix, channel_size_hint_sats, addr,
                    max_fee_rate_sat_per_vb, channel_open_intent_expiry_unix, nonce, state, created_at
                 ) VALUES ($1, $2, 1700000000, 50000, '127.0.0.1:9735', 5, 1700000100, $3, 'pending', 1700000000)",
            )
            .bind([0x11u8; 16].as_slice())
            .bind([0x22u8; 32].as_slice())
            .bind(nonce.as_slice())
            .execute(db.pool())
            .await
            .unwrap();
            sqlx::query(
                "UPDATE onboarding_state
                 SET current_step = 'funding',
                     funding_amount_sats_received = 1000,
                     funding_amount_sats = 4000,
                     funding_txid = 'txid-keep',
                     confirmations = 3
                 WHERE id = 1",
            )
            .execute(db.pool())
            .await
            .unwrap();

            sqlx::raw_sql(
                "CREATE TABLE fiat_rate_snapshots (
                    date TEXT NOT NULL,
                    currency TEXT NOT NULL,
                    rate REAL NOT NULL,
                    source TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (date, currency)
                 )",
            )
            .execute(db.pool())
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO fiat_rate_snapshots (date, currency, rate, source, created_at)
                 VALUES ('2026-04-21', 'USD', 1.25, 'hand', '2026-04-21T00:00:00.000Z')",
            )
            .execute(db.pool())
            .await
            .unwrap();
            sqlx::raw_sql(
                "CREATE TABLE calendar_events (
                    id TEXT PRIMARY KEY,
                    message_id TEXT,
                    organizer TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT,
                    start_ms BIGINT,
                    end_ms BIGINT,
                    tz TEXT,
                    location TEXT,
                    attendees_json TEXT,
                    recurrence_json TEXT,
                    color TEXT,
                    created_at TEXT NOT NULL DEFAULT '',
                    parent_id TEXT
                 )",
            )
            .execute(db.pool())
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO calendar_events (id, organizer, title, start_ms, end_ms, tz, attendees_json, created_at)
                 VALUES ('hand-event', 'org', 'kept title', 10, 20, 'UTC', '[]', '2026-01-01T00:00:00Z')",
            )
            .execute(db.pool())
            .await
            .unwrap();

            // A hand-built boolean contact book and recovery tables that already
            // have their unique keys. Version 33 must keep the rows and must
            // not add a second unique index.
            sqlx::raw_sql(
                "CREATE TABLE contacts (
                    node_id TEXT PRIMARY KEY,
                    muted BOOLEAN NOT NULL DEFAULT FALSE,
                    blocked BOOLEAN NOT NULL DEFAULT FALSE
                 );
                 CREATE TABLE recovery_schemes (
                    id TEXT PRIMARY KEY,
                    scheme_type TEXT NOT NULL,
                    threshold INTEGER NOT NULL CHECK (threshold > 0),
                    total_shares INTEGER NOT NULL CHECK (total_shares >= threshold),
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                 );
                 CREATE TABLE recovery_trustees (
                    id TEXT PRIMARY KEY,
                    scheme_id TEXT NOT NULL REFERENCES recovery_schemes(id) ON DELETE CASCADE,
                    trustee_node_id TEXT NOT NULL,
                    share_index INTEGER NOT NULL,
                    shard_commitment TEXT,
                    delivered_at TEXT,
                    created_at TEXT NOT NULL,
                    UNIQUE (scheme_id, trustee_node_id),
                    UNIQUE (scheme_id, share_index)
                 );
                 CREATE TABLE recovery_shards (
                    id TEXT PRIMARY KEY,
                    owner_node_id TEXT NOT NULL,
                    share_index INTEGER NOT NULL,
                    shard_ciphertext BYTEA NOT NULL,
                    scheme_metadata_json TEXT NOT NULL DEFAULT '{}',
                    received_at TEXT NOT NULL,
                    UNIQUE (owner_node_id, share_index)
                 );",
            )
            .execute(db.pool())
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO contacts (node_id, muted, blocked) VALUES ('peer-bool', TRUE, FALSE)",
            )
            .execute(db.pool())
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO recovery_schemes (id, scheme_type, threshold, total_shares, created_at, updated_at)
                 VALUES ('sch-keep', 'shamir', 2, 3, 'c', 'u')",
            )
            .execute(db.pool())
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO recovery_shards (id, owner_node_id, share_index, shard_ciphertext, received_at)
                 VALUES ('shard-keep', 'owner-keep', 1, $1, 'then')",
            )
            .bind(vec![7u8, 7])
            .execute(db.pool())
            .await
            .unwrap();

            db.run_migrations().await.unwrap();
            db.run_migrations().await.unwrap();

            let loaded_peer = db.get_peer(&peer).await.unwrap().expect("peer survived");
            assert_eq!(loaded_peer.node_id, peer);
            let invites = db.list_invites_issued().await.unwrap();
            assert_eq!(invites.len(), 1);
            assert_eq!(invites[0].nonce, nonce);
            assert_eq!(invites[0].addr, "127.0.0.1:9735");

            let state = db.get_onboarding_state().await.unwrap().unwrap();
            assert_eq!(state.current_step, "funding");
            assert_eq!(state.funding_amount_sats_received, 1000);
            let legacy: (i64, String, i32) = sqlx::query_as(
                "SELECT funding_amount_sats, funding_txid, confirmations
                 FROM onboarding_state WHERE id = 1",
            )
            .fetch_one(db.pool())
            .await
            .unwrap();
            assert_eq!(legacy, (4000, "txid-keep".into(), 3));

            let mut full = state;
            full.funding_amount_sats_received = u32::MAX;
            db.upsert_onboarding_state(&full).await.unwrap();
            let widened = db.get_onboarding_state().await.unwrap().unwrap();
            assert_eq!(widened.funding_amount_sats_received, u32::MAX);

            let snaps = db
                .list_fiat_rate_snapshots("2026-04-21", "2026-04-21")
                .await
                .unwrap();
            assert_eq!(snaps.len(), 1);
            assert_eq!(snaps[0].rate, 1.25);
            assert_eq!(snaps[0].source, "hand");
            let hand = db.get_calendar_event("hand-event").await.unwrap().unwrap();
            assert_eq!(hand.title, "kept title");

            let duplicate = sqlx::query(
                "INSERT INTO invites_issued (id, invitee_pubkey, expiry_unix, nonce, state, created_at)
                 VALUES ($1, $2, 11, $3, 'pending', 11)",
            )
            .bind([0x44u8; 16].as_slice())
            .bind([0x22u8; 32].as_slice())
            .bind(nonce.as_slice())
            .execute(db.pool())
            .await;
            assert!(duplicate.is_err(), "upgrade must enforce nonce uniqueness");

            let flags: (i32, i32) = sqlx::query_as(
                "SELECT muted, blocked FROM contacts WHERE node_id = 'peer-bool'",
            )
            .fetch_one(db.pool())
            .await
            .unwrap();
            assert_eq!(flags, (1, 0));
            let contact = crate::contacts::PostgresContactRepo::new(db.pool().clone())
                .get_contact("peer-bool")
                .await
                .unwrap()
                .unwrap();
            assert!(contact.muted);
            assert!(!contact.blocked);

            let kept: Vec<u8> = sqlx::query_scalar(
                "SELECT shard_ciphertext FROM recovery_shards WHERE id = 'shard-keep'",
            )
            .fetch_one(db.pool())
            .await
            .unwrap();
            assert_eq!(kept, vec![7u8, 7]);
            sqlx::query(
                "INSERT INTO recovery_shards (id, owner_node_id, share_index, shard_ciphertext, received_at)
                 VALUES ('shard-new', 'owner-keep', 1, $1, 'now')
                 ON CONFLICT (owner_node_id, share_index)
                 DO UPDATE SET shard_ciphertext = EXCLUDED.shard_ciphertext",
            )
            .bind(vec![8u8])
            .execute(db.pool())
            .await
            .unwrap();
            let updated: Vec<u8> = sqlx::query_scalar(
                "SELECT shard_ciphertext FROM recovery_shards WHERE owner_node_id = 'owner-keep'",
            )
            .fetch_one(db.pool())
            .await
            .unwrap();
            assert_eq!(updated, vec![8u8]);
            assert_secondary_unique_counts(db.pool()).await;
            db.pool.close().await;
        }
        .await;
        drop_database(&admin, &name).await;
        admin.close().await;
        result
    }

    async fn assert_version_33_rolled_back(db: &PostgresStorage) {
        let err = db.run_migrations().await;
        assert!(err.is_err(), "migration 33 must refuse and roll back");
        let recorded: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM _konsensus_migrations WHERE version = 33)",
        )
        .fetch_one(db.pool())
        .await
        .unwrap();
        assert!(!recorded, "failed migration must not be recorded");
        let calendar: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM information_schema.tables
                WHERE table_schema = current_schema() AND table_name = 'calendar_events'
             )",
        )
        .fetch_one(db.pool())
        .await
        .unwrap();
        assert!(
            !calendar,
            "calendar tables created by version 33 must roll back"
        );
    }

    #[tokio::test]
    #[ignore = "requires BITSOV_TEST_POSTGRES_URL pointing to a disposable PostgreSQL server"]
    async fn postgres_refuses_to_delete_duplicate_invite_nonces() {
        let (admin, name, db) = database_without(&[33]).await;
        let result = async {
            sqlx::query(
                "INSERT INTO invites_issued (id, invitee_pubkey, expiry_unix, nonce, state, created_at)
                 VALUES ($1, $2, 10, $3, 'pending', 10), ($4, $2, 11, $3, 'pending', 11)",
            )
            .bind([1u8; 16].as_slice())
            .bind([2u8; 32].as_slice())
            .bind([3u8; 16].as_slice())
            .bind([4u8; 16].as_slice())
            .execute(db.pool())
            .await
            .unwrap();
            assert_version_33_rolled_back(&db).await;
            let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM invites_issued")
                .fetch_one(db.pool())
                .await
                .unwrap();
            assert_eq!(rows, 2);
            db.pool.close().await;
        }
        .await;
        drop_database(&admin, &name).await;
        admin.close().await;
        result
    }

    #[tokio::test]
    #[ignore = "requires BITSOV_TEST_POSTGRES_URL pointing to a disposable PostgreSQL server"]
    async fn postgres_refuses_to_delete_extra_onboarding_rows() {
        let (admin, name, db) = database_without(&[33]).await;
        let result = async {
            sqlx::query(
                "INSERT INTO onboarding_state (id, current_step) VALUES (2, 'paste-invite')",
            )
            .execute(db.pool())
            .await
            .unwrap();
            assert_version_33_rolled_back(&db).await;
            let ids: Vec<i32> = sqlx::query_scalar("SELECT id FROM onboarding_state ORDER BY id")
                .fetch_all(db.pool())
                .await
                .unwrap();
            assert_eq!(ids, vec![1, 2]);
            db.pool.close().await;
        }
        .await;
        drop_database(&admin, &name).await;
        admin.close().await;
        result
    }
}

/// A taken `outstanding_web_requests` row. A corrupt row is an error, never a binding.
fn outstanding_from_row(
    (request_id, peer, kind, expires): (String, String, i64, i64),
) -> Result<konsensus_core::web_reply::OutstandingWebRequest, StorageError> {
    let bad = |what: &str| StorageError::Conversion(format!("outstanding web request: bad {what}"));
    Ok(konsensus_core::web_reply::OutstandingWebRequest {
        request_id: konsensus_core::types::MessageId::from_hex(&request_id).map_err(|_| bad("request id"))?,
        peer: konsensus_core::types::NodeId::from_hex(&peer).map_err(|_| bad("peer"))?,
        expected_reply_kind: u16::try_from(kind).map_err(|_| bad("reply kind"))?,
        expires_at_ms: u64::try_from(expires).map_err(|_| bad("expiry"))?,
    })
}

/// Insert or replace one call row, on the pool or inside a transaction.
fn call_upsert<'q>(peer: &konsensus_core::NodeId, call_id: &'q str, entry: &konsensus_core::payloads::call::CallEntry) -> Result<sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>, StorageError> {
    let ms = |v: u64| i64::try_from(v).map_err(|_| StorageError::Conversion("call deadline overflow".into()));
    Ok(sqlx::query("INSERT INTO call_state (peer, call_id, side, phase, deadline_ms, replay_until_ms, pending_operation_id, pending_kind, pending_request_hash, paid_until_ms, next_block_seq, end_reason, unpaid_notice_used, free_reply_receipts) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
            ON CONFLICT(peer, call_id) DO UPDATE SET side = excluded.side, phase = excluded.phase, deadline_ms = excluded.deadline_ms, replay_until_ms = excluded.replay_until_ms, pending_operation_id = excluded.pending_operation_id, pending_kind = excluded.pending_kind, pending_request_hash = excluded.pending_request_hash, paid_until_ms = excluded.paid_until_ms, next_block_seq = excluded.next_block_seq, end_reason = excluded.end_reason, unpaid_notice_used = excluded.unpaid_notice_used, free_reply_receipts = excluded.free_reply_receipts")
        .bind(peer.to_hex()).bind(call_id)
        .bind(entry.side.as_str()).bind(entry.phase.as_str())
        .bind(ms(entry.deadline_ms)?).bind(ms(entry.replay_until_ms())?)
        .bind(entry.pending.as_ref().map(|p| p.operation_id.clone()))
        .bind(entry.pending.as_ref().map(|p| i64::from(p.kind)))
        .bind(entry.pending.as_ref().map(|p| p.request_hash.clone()))
        .bind(entry.paid_until_ms.map(ms).transpose()?)
        .bind(i64::from(entry.next_block_seq))
        .bind(entry.end_reason.map(|reason| reason.as_str()))
        .bind(i64::from(entry.unpaid_notice_used))
        .bind(if entry.free_reply_receipts.is_empty() { None } else {
            Some(serde_json::to_string(&entry.free_reply_receipts).map_err(|e| StorageError::Conversion(format!("call state: free reply receipts: {e}")))?)
        }))
}

/// `(side, phase, deadline_ms, pending_operation_id, pending_kind, pending_request_hash)` of `call_state`.
type CallRow = (String, String, i64, Option<String>, Option<i64>, Option<String>, Option<i64>, i64, Option<String>, i64, Option<String>);

/// The entry of one listed receipt row, decoded column by column; `None`
/// when any column (or the peer) cannot be decoded.
fn free_reply_receipt_entry(row: &sqlx::postgres::PgRow, peer: &str) -> Option<(konsensus_core::NodeId, konsensus_core::payloads::call::CallEntry)> {
    use sqlx::Row;
    let node = konsensus_core::NodeId::from_hex(peer).ok()?;
    let columns: CallRow = (
        row.try_get(2).ok()?, row.try_get(3).ok()?, row.try_get(4).ok()?, row.try_get(5).ok()?,
        row.try_get(6).ok()?, row.try_get(7).ok()?, row.try_get(8).ok()?, row.try_get(9).ok()?,
        row.try_get(10).ok()?, row.try_get(11).ok()?, row.try_get(12).ok()?,
    );
    call_entry_from_row(columns).ok().map(|entry| (node, entry))
}

/// A stored call row. A corrupt row is an error, never a call.
fn call_entry_from_row((side, phase, deadline, op, kind, hash, paid, seq, reason, notice, receipts): CallRow) -> Result<konsensus_core::payloads::call::CallEntry, StorageError> {
    use konsensus_core::payloads::call::{CallEntry, Pending, Phase, Side};
    let bad = |what: &str| StorageError::Conversion(format!("call state: bad {what}"));
    let pending = match (op, kind) {
        (Some(operation_id), Some(kind)) => Some(Pending { operation_id, kind: u16::try_from(kind).map_err(|_| bad("pending kind"))?, request_hash: hash.unwrap_or_default() }),
        (None, None) => None,
        _ => return Err(bad("pending")),
    };
    Ok(CallEntry {
        side: Side::parse(&side).ok_or_else(|| bad("side"))?,
        phase: Phase::parse(&phase).ok_or_else(|| bad("phase"))?,
        deadline_ms: u64::try_from(deadline).map_err(|_| bad("deadline"))?,
        paid_until_ms: paid.map(|v| u64::try_from(v).map_err(|_| bad("paid until"))).transpose()?,
        next_block_seq: u32::try_from(seq).map_err(|_| bad("block sequence"))?,
        end_reason: reason.map(|v| konsensus_core::payloads::call::HangupReason::parse(&v).ok_or_else(|| bad("end reason"))).transpose()?,
        unpaid_notice_used: match notice { 0 => false, 1 => true, _ => return Err(bad("unpaid notice")) },
        pending,
        // NULL on rows written before receipts existed.
        free_reply_receipts: receipts.map(|v| serde_json::from_str(&v).map_err(|_| bad("free reply receipts"))).transpose()?.unwrap_or_default(),
    })
}

/// Lock an invite's call row first, so delivery and expiry of the same wait
/// serialize, then read the row phase/deadline and the receipt state.
async fn call_invite_locked(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, id: &MessageId, peer: &konsensus_core::NodeId, call_id: &str) -> Result<(Option<String>, Option<i64>, Option<i32>), StorageError> {
    sqlx::query("UPDATE call_state SET phase = phase WHERE peer = $1 AND call_id = $2")
        .bind(peer.to_hex()).bind(call_id).execute(&mut **tx).await?;
    let row: Option<(String, i64)> = sqlx::query_as("SELECT phase, deadline_ms FROM call_state WHERE peer = $1 AND call_id = $2")
        .bind(peer.to_hex()).bind(call_id).fetch_optional(&mut **tx).await?;
    let accepted: Option<i32> = sqlx::query_scalar("SELECT accepted FROM payment_receipts WHERE message_id = $1 AND sender = $2 AND kind = 400")
        .bind(id.to_hex()).bind(peer.to_hex()).fetch_optional(&mut **tx).await?;
    let (phase, deadline) = row.unzip();
    Ok((phase, deadline, accepted))
}

/// Committed device delivery: the receipt reads delivered and the row moved
/// on to ringing or live. Never the receipt alone.
fn call_invite_delivered(phase: Option<&str>, accepted: Option<i32>) -> bool {
    accepted == Some(1) && matches!(phase, Some("ringing" | "live"))
}

#[cfg(test)]
mod relay_client_tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires BITSOV_TEST_POSTGRES_URL pointing to a disposable loopback PostgreSQL server"]
    async fn relay_client_schema_is_lazy_and_budget_is_durable() {
        use crate::RelayControlReservation as Reserved;
        let url = std::env::var("BITSOV_TEST_POSTGRES_URL").unwrap();
        let options = sqlx::postgres::PgConnectOptions::from_str(&url).unwrap();
        assert!(matches!(
            options.get_host(),
            "localhost" | "127.0.0.1" | "::1"
        ));
        let admin = PgPool::connect(&url).await.unwrap();
        let name = format!("relay_client_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&admin)
            .await
            .unwrap();
        let db_url = format!("{}/{name}", url.rsplit_once('/').unwrap().0);
        let db = PostgresStorage::connect(&db_url).await.unwrap();
        let present: bool =
            sqlx::query_scalar("SELECT to_regclass('relay_client_operations') IS NOT NULL")
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert!(!present);
        let constraint: String = sqlx::query_scalar("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'outbox_operations'::regclass AND conname = 'outbox_operations_state_check'").fetch_one(&db.pool).await.unwrap();
        db.init_relay_client().await.unwrap();
        db.init_relay_client().await.unwrap();
        assert_eq!(constraint, sqlx::query_scalar::<_, String>("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'outbox_operations'::regclass AND conname = 'outbox_operations_state_check'").fetch_one(&db.pool).await.unwrap());
        assert_eq!(
            db.reserve_relay_control("first", 1000, 1000, 2000, 100)
                .await
                .unwrap(),
            Reserved::Accepted
        );
        assert_eq!(
            db.reserve_relay_control("second", 1000, 1000, 2000, 100)
                .await
                .unwrap(),
            Reserved::Accepted
        );
        assert_eq!(
            db.reserve_relay_control("third", 1, 1000, 2000, 100)
                .await
                .unwrap(),
            Reserved::DailyCap
        );
        db.pool.close().await;
        let db = PostgresStorage::connect(&db_url).await.unwrap();
        db.init_relay_client().await.unwrap();
        assert_eq!(db.relay_control_refused_over_cap_count().await.unwrap(), 1);
        assert_eq!(
            db.reserve_relay_control("fourth", 1, 1000, 2000, 101)
                .await
                .unwrap(),
            Reserved::DailyCap
        );
        db.pool.close().await;
        sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)"))
            .execute(&admin)
            .await
            .unwrap();
        admin.close().await;
    }
}
