//! Sender-held outbox rows: the `held` / `expired_unpaid` states, the
//! `held_until` deadline, the held listings, and the upgrade that adds them.

use std::path::Path;

use crate::{EncryptedStorage, OutboxOperation, SqliteStorage, Storage};

fn held(id: &str, recipient: &str, held_until: i64) -> OutboxOperation {
    let mut op = OutboxOperation::prepared(id.into(), recipient.into(), 0, format!("request-{id}"));
    op.state = "held".into();
    op.held_until = Some(held_until);
    op.message_id = Some(format!("{:064x}", id.len()));
    op.recovery = b"sealed draft evidence".to_vec();
    op.accounting_pending = false;
    op
}

async fn stores() -> Vec<Box<dyn Storage>> {
    vec![
        Box::new(SqliteStorage::in_memory().await.unwrap()),
        Box::new(EncryptedStorage::new(SqliteStorage::in_memory().await.unwrap(), &[7; 32])),
    ]
}

#[tokio::test]
async fn held_rows_round_trip_with_their_deadline() {
    for store in stores().await {
        let op = held("held-1", "peer-a", 1_000);
        assert!(store.insert_outbox_operation(&op).await.unwrap());
        let loaded = store.get_outbox_operation("held-1").await.unwrap().unwrap();
        assert_eq!(loaded, op);
        assert_eq!(loaded.held_until, Some(1_000));
        // The deadline is fixed at hold time: later updates never move it.
        let mut next = loaded.clone();
        next.state = "expired_unpaid".into();
        next.held_until = Some(9_999);
        assert!(store.update_outbox_operation(&next).await.unwrap());
        let expired = store.get_outbox_operation("held-1").await.unwrap().unwrap();
        assert_eq!(expired.state, "expired_unpaid");
        assert_eq!(expired.held_until, Some(1_000));
        // An ordinary send has no deadline.
        let plain = OutboxOperation::prepared("plain".into(), "peer-a".into(), 0, "r".into());
        assert!(store.insert_outbox_operation(&plain).await.unwrap());
        assert_eq!(store.get_outbox_operation("plain").await.unwrap().unwrap().held_until, None);
    }
}

#[tokio::test]
async fn held_listing_and_counts_cover_only_held_rows() {
    for store in stores().await {
        for (id, peer, until) in [("h1", "peer-a", 30), ("h2", "peer-a", 10), ("h3", "peer-b", 20)] {
            assert!(store.insert_outbox_operation(&held(id, peer, until)).await.unwrap());
        }
        let mut other = held("gone", "peer-a", 5);
        other.state = "abandoned".into();
        assert!(store.insert_outbox_operation(&other).await.unwrap());
        let listed: Vec<String> = store.list_held_operations().await.unwrap().into_iter().map(|op| op.operation_id).collect();
        assert_eq!(listed, ["h2", "h3", "h1"], "held rows only, oldest deadline first");
        assert_eq!(store.count_held_operations(Some("peer-a")).await.unwrap(), 2);
        assert_eq!(store.count_held_operations(Some("peer-b")).await.unwrap(), 1);
        assert_eq!(store.count_held_operations(Some("peer-c")).await.unwrap(), 0);
        assert_eq!(store.count_held_operations(None).await.unwrap(), 3);
        // Held rows hold no payment evidence and never enter payment recovery.
        assert!(store.list_recoverable_operations().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn prior_settled_delivery_requires_an_acked_paid_send() {
    for store in stores().await {
        assert!(!store.has_settled_delivery_to("peer-a").await.unwrap());
        let mut unpaid = OutboxOperation::prepared("free".into(), "peer-a".into(), 0, "r".into());
        unpaid.state = "acked".into();
        unpaid.accounting_pending = false;
        assert!(store.insert_outbox_operation(&unpaid).await.unwrap());
        assert!(!store.has_settled_delivery_to("peer-a").await.unwrap(), "a free acked send is no admission");
        let mut pending = OutboxOperation::prepared("sent".into(), "peer-a".into(), 0, "r".into());
        pending.state = "sent".into();
        pending.settled_msat = 1_000;
        pending.payment_hash = Some("11".repeat(32));
        assert!(store.insert_outbox_operation(&pending).await.unwrap());
        assert!(!store.has_settled_delivery_to("peer-a").await.unwrap(), "paid but not admitted yet");
        let mut acked = pending.clone();
        acked.operation_id = "acked".into();
        acked.state = "acked".into();
        assert!(store.insert_outbox_operation(&acked).await.unwrap());
        assert!(store.has_settled_delivery_to("peer-a").await.unwrap());
        assert!(!store.has_settled_delivery_to("peer-b").await.unwrap(), "bound to the recipient");
    }
}

#[tokio::test]
async fn expired_unpaid_is_terminal_history_for_retention() {
    for store in stores().await {
        let mut op = held("old", "peer-a", 1);
        op.state = "expired_unpaid".into();
        op.updated_at = 10;
        assert!(store.insert_outbox_operation(&op).await.unwrap());
        let mut live = held("live", "peer-a", 1);
        live.updated_at = 10;
        assert!(store.insert_outbox_operation(&live).await.unwrap());
        let compactable: Vec<String> = store.list_compactable_operations(100, 10).await.unwrap().into_iter().map(|op| op.operation_id).collect();
        assert_eq!(compactable, ["old"], "held is live; expired_unpaid is terminal");
    }
}

#[tokio::test]
async fn unknown_states_are_still_refused() {
    let store = SqliteStorage::in_memory().await.unwrap();
    let mut op = held("bad", "peer-a", 1);
    op.state = "holding".into();
    assert!(store.insert_outbox_operation(&op).await.is_err());
}

fn copy_migrations_through(dest: &Path, max_version: i64) {
    let src = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/migrations"));
    for entry in std::fs::read_dir(src).unwrap() {
        let path = entry.unwrap().path();
        if !path.is_file() || path.extension().and_then(|ext| ext.to_str()) != Some("sql") {
            continue;
        }
        let name = path.file_name().unwrap().to_str().unwrap();
        let version: i64 = name.split_once('_').unwrap().0.parse().unwrap();
        if version <= max_version {
            std::fs::copy(&path, dest.join(name)).unwrap();
        }
    }
}

#[tokio::test]
async fn upgrade_from_042_keeps_every_outbox_row_and_checksum() {
    let dir = tempfile::tempdir().unwrap();
    let migrations = dir.path().join("migrations");
    std::fs::create_dir(&migrations).unwrap();
    copy_migrations_through(&migrations, 42);
    let db_path = dir.path().join("prev.sqlite");
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(&db_path).create_if_missing(true))
        .await
        .unwrap();
    sqlx::migrate::Migrator::new(migrations.as_path()).await.unwrap().run(&pool).await.unwrap();
    let before: Vec<(i64, Vec<u8>)> = sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations ORDER BY version")
        .fetch_all(&pool).await.unwrap();
    assert_eq!(before.last().map(|(v, _)| *v), Some(42));
    let states = ["prepared", "paying", "paid", "sent", "acked", "released", "payment_unknown", "rejected_retryable", "failed_paid", "abandoned"];
    for (n, state) in states.iter().enumerate() {
        sqlx::query("INSERT INTO outbox_operations (operation_id, recipient, kind, request_hash, state, payment_hash, admission_payment_hash, message_id, settled_msat, readmission_msat, created_at, updated_at, last_sent_at, attempts, last_error, version, recovery, accounting_pending, recovery_compacted) VALUES (?, 'peer', 0, 'req', ?, ?, NULL, ?, ?, 0, ?, ?, NULL, ?, ?, ?, ?, ?, ?)")
            .bind(format!("op-{n}")).bind(state).bind(format!("{n:064x}")).bind(format!("{:064x}", n + 100))
            .bind(1_000 * n as i64).bind(n as i64).bind(n as i64 + 1).bind(n as i64)
            .bind(format!("error {n}")).bind(n as i64 * 3).bind(vec![n as u8; 40]).bind(n % 2 == 0).bind(n % 3 == 0)
            .execute(&pool).await.unwrap();
    }
    type Head = (String, String, String, Option<String>, Option<String>, i64, i64);
    type Tail = (i64, i64, Option<String>, i64, Vec<u8>, bool, bool);
    const HEAD: &str = "SELECT operation_id, recipient, state, payment_hash, message_id, settled_msat, created_at FROM outbox_operations ORDER BY operation_id";
    const TAIL: &str = "SELECT updated_at, attempts, last_error, version, recovery, accounting_pending, recovery_compacted FROM outbox_operations ORDER BY operation_id";
    let heads: Vec<Head> = sqlx::query_as(HEAD).fetch_all(&pool).await.unwrap();
    let tails: Vec<Tail> = sqlx::query_as(TAIL).fetch_all(&pool).await.unwrap();
    assert_eq!(heads.len(), states.len());
    pool.close().await;

    let db = SqliteStorage::open(db_path.to_str().unwrap()).await.expect("upgrade to latest schema");
    let after: Vec<(i64, Vec<u8>)> = sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations ORDER BY version")
        .fetch_all(db.pool()).await.unwrap();
    assert_eq!(&after[..before.len()], &before[..], "applied checksums are unchanged");
    assert_eq!(after[before.len()..].iter().map(|(v, _)| *v).collect::<Vec<_>>(), vec![43, 45]);
    let upgraded_heads: Vec<Head> = sqlx::query_as(HEAD).fetch_all(db.pool()).await.unwrap();
    let upgraded_tails: Vec<Tail> = sqlx::query_as(TAIL).fetch_all(db.pool()).await.unwrap();
    assert_eq!(upgraded_heads, heads, "every outbox row survives byte for byte");
    assert_eq!(upgraded_tails, tails, "every outbox row survives byte for byte");
    for n in 0..states.len() {
        assert_eq!(db.get_outbox_operation(&format!("op-{n}")).await.unwrap().unwrap().held_until, None);
    }
    assert!(db.insert_outbox_operation(&held("new-held", "peer", 5)).await.unwrap());
    assert_eq!(db.count_held_operations(Some("peer")).await.unwrap(), 1);
}
