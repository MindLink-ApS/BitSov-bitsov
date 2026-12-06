//! A node database written by an earlier release must open unchanged.
//!
//! The fixtures in `fixtures/sqlite_3_45_0/` were written by the node's own
//! `SqliteStorage` while it was built on sqlx 0.8.0 and bundled SQLite 3.45.0.
//! See the README there. These tests open copies of those files with the
//! current build and check that the migration ledger, the schema and the stored
//! rows are exactly what the older build left behind.

use super::SqliteStorage;
use crate::models::{Peer, Room};
use crate::traits::Storage;
use konsensus_core::{NodeId, PaymentProof, Recipient, RoomId, UkmEnvelopeBuilder};
use sqlx::SqlitePool;
use std::path::{Path, PathBuf};

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/tests/fixtures/sqlite_3_45_0"
);

const SENDER: [u8; 32] = [0x11; 32];
const PEER: [u8; 32] = [0x22; 32];
const ROOM: &str = "33333333-3333-4333-8333-333333333333";

/// Copy fixture files into a fresh directory so a test never writes to the
/// checked-in bytes. `files` are (fixture name, name in the copy).
fn copy_fixture(dir: &Path, files: &[(&str, &str)]) -> PathBuf {
    for (from, to) in files {
        std::fs::copy(Path::new(FIXTURES).join(from), dir.join(to)).unwrap();
    }
    dir.join(files[0].1)
}

async fn ledger(pool: &SqlitePool) -> Vec<(i64, String, bool, Vec<u8>)> {
    sqlx::query_as(
        "SELECT version, description, success, checksum FROM _sqlx_migrations ORDER BY version",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn schema(pool: &SqlitePool) -> Vec<(String, String, Option<String>)> {
    sqlx::query_as(
        "SELECT type, name, sql FROM sqlite_schema WHERE name <> '_sqlx_migrations' ORDER BY type, name",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn fresh(dir: &Path) -> SqliteStorage {
    let path = dir.join("fresh.sqlite");
    SqliteStorage::open_with_migrations_dir(path.to_str().unwrap(), None)
        .await
        .unwrap()
}

async fn assert_released_rows(db: &SqliteStorage, tag: &str) {
    let peer = NodeId::from_bytes(PEER);
    let sender = NodeId::from_bytes(SENDER);
    let msgs = db
        .get_messages_for_recipient(&Recipient::Node(peer), 10, None)
        .await
        .unwrap();
    assert_eq!(msgs.len(), 3, "{tag}: released messages");
    for msg in &msgs {
        let i = (msg.timestamp - 1_765_000_000_000) / 1000;
        assert!(i < 3, "{tag}: unexpected timestamp {}", msg.timestamp);
        assert_eq!(msg.kind, 1);
        assert_eq!(msg.sender, sender);
        assert_eq!(msg.recipient, Recipient::Node(peer));
        assert_eq!(msg.ciphertext, format!("{tag} message {i}").into_bytes());
        assert_eq!(msg.payment_proof.payment_hash, [i as u8 + 1; 32]);
        assert_eq!(msg.payment_proof.preimage, [i as u8 + 9; 32]);
        assert_eq!(msg.payment_proof.amount_msat, 1000 + i);
        let by_id = db.get_message(&msg.id).await.unwrap().expect("message by id");
        assert_eq!(by_id.id, msg.id);
        assert_eq!(by_id.signature, msg.signature);
        assert_eq!(by_id.nonce, msg.nonce);
    }

    let stored_peer = db.get_peer(&peer).await.unwrap().expect("peer");
    assert_eq!(stored_peer.display_name.as_deref(), Some(&*format!("{tag} peer")));
    assert_eq!(stored_peer.address.as_deref(), Some("peer.example:9735"));
    assert_eq!(stored_peer.metadata, serde_json::json!({ "fixture": tag }));

    let room_id = RoomId::parse(ROOM).unwrap();
    let room = db.get_room(&room_id).await.unwrap().expect("room");
    assert_eq!(room.name, format!("{tag} room"));
    assert_eq!(room.created_by, sender);
    assert_eq!(db.get_room_members(&room_id).await.unwrap(), vec![peer]);

    let op = db
        .get_outbox_operation(&format!("{tag}-op"))
        .await
        .unwrap()
        .expect("outbox operation");
    assert_eq!(op.recipient, hex::encode(PEER));
    assert_eq!(op.state, "prepared");
}

async fn assert_integrity(pool: &SqlitePool) {
    let (check,): (String,) = sqlx::query_as("PRAGMA integrity_check")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(check, "ok");
    let violations: Vec<(String, i64, String, i64)> = sqlx::query_as("PRAGMA foreign_key_check")
        .fetch_all(pool)
        .await
        .unwrap();
    assert!(violations.is_empty(), "{violations:?}");
}

#[tokio::test]
async fn released_database_opens_with_identical_ledger_schema_and_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = copy_fixture(dir.path(), &[("node.sqlite", "node.sqlite")]);
    let reference = fresh(dir.path()).await;

    let db = SqliteStorage::open_with_migrations_dir(path.to_str().unwrap(), None)
        .await
        .expect("a database written by the previous release must open");
    // The migrator found nothing to apply, and every checksum the old build
    // recorded matches what this build computes for the same SQL.
    assert_eq!(ledger(db.pool()).await, ledger(reference.pool()).await);
    assert_eq!(schema(db.pool()).await, schema(reference.pool()).await);
    assert_integrity(db.pool()).await;
    assert_released_rows(&db, "clean").await;

    // The upgraded build can keep writing to the old file, and the write
    // survives a reopen.
    let env = UkmEnvelopeBuilder::new(
        1,
        NodeId::from_bytes(SENDER),
        Recipient::Node(NodeId::from_bytes(PEER)),
        b"after upgrade".to_vec(),
        PaymentProof::new([0x44; 32], [0x55; 32], 2000),
    )
    .timestamp(1_765_000_100_000)
    .build();
    db.store_message(&env).await.unwrap();
    db.upsert_peer(&Peer {
        node_id: NodeId::from_bytes([0x66; 32]),
        address: None,
        last_seen: None,
        display_name: Some("new peer".into()),
        metadata: serde_json::json!({}),
    })
    .await
    .unwrap();
    db.create_room(&Room {
        id: RoomId::parse("77777777-7777-4777-8777-777777777777").unwrap(),
        name: "new room".into(),
        created_by: NodeId::from_bytes(SENDER),
        created_at: "2026-12-07T00:00:00Z".into(),
        metadata: serde_json::json!({}),
    })
    .await
    .unwrap();
    db.pool().close().await;

    let db = SqliteStorage::open_with_migrations_dir(path.to_str().unwrap(), None)
        .await
        .unwrap();
    let reopened = db.get_message(&env.id).await.unwrap().expect("new message");
    assert_eq!(reopened.ciphertext, b"after upgrade");
    assert_eq!(
        db.get_messages_for_recipient(&Recipient::Node(NodeId::from_bytes(PEER)), 10, None)
            .await
            .unwrap()
            .len(),
        4
    );
    assert!(db.get_peer(&NodeId::from_bytes([0x66; 32])).await.unwrap().is_some());
    assert_eq!(ledger(db.pool()).await, ledger(reference.pool()).await);
    assert_integrity(db.pool()).await;
}

#[tokio::test]
async fn released_database_with_unflushed_wal_recovers_its_rows() {
    // The old build was stopped with these writes still only in the WAL, as
    // after a crash or power loss. The new build must replay them.
    let dir = tempfile::tempdir().unwrap();
    let path = copy_fixture(
        dir.path(),
        &[
            ("node-wal.sqlite", "node.sqlite"),
            ("node-wal.sqlite-wal", "node.sqlite-wal"),
        ],
    );
    let reference = fresh(dir.path()).await;

    let db = SqliteStorage::open_with_migrations_dir(path.to_str().unwrap(), None)
        .await
        .expect("a database with a WAL left by the previous release must open");
    assert_eq!(ledger(db.pool()).await, ledger(reference.pool()).await);
    assert_eq!(schema(db.pool()).await, schema(reference.pool()).await);
    assert_integrity(db.pool()).await;
    assert_released_rows(&db, "wal").await;
}

#[tokio::test]
async fn released_database_file_header_is_unchanged() {
    // Page size and the WAL journal mode come from the file itself. A release
    // must not rewrite them when it opens an existing database.
    let dir = tempfile::tempdir().unwrap();
    let path = copy_fixture(dir.path(), &[("node.sqlite", "node.sqlite")]);
    let db = SqliteStorage::open_with_migrations_dir(path.to_str().unwrap(), None)
        .await
        .unwrap();
    let (page_size,): (i64,) = sqlx::query_as("PRAGMA page_size")
        .fetch_one(db.pool())
        .await
        .unwrap();
    let (mode,): (String,) = sqlx::query_as("PRAGMA journal_mode")
        .fetch_one(db.pool())
        .await
        .unwrap();
    let (user_version,): (i64,) = sqlx::query_as("PRAGMA user_version")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!((page_size, mode.as_str(), user_version), (4096, "wal", 0));
}

#[tokio::test]
async fn bundled_sqlite_carries_the_rustsec_2026_0459_fix() {
    // RUSTSEC-2026-0459 is fixed in SQLite 3.54.0 (libsqlite3-sys 0.39). Fail if
    // the build ever links an older bundled SQLite again.
    let db = SqliteStorage::in_memory().await.unwrap();
    let (text,): (String,) = sqlx::query_as("SELECT sqlite_version()")
        .fetch_one(db.pool())
        .await
        .unwrap();
    let parts: Vec<i64> = text.split('.').map(|p| p.parse().unwrap()).collect();
    let number = parts[0] * 1_000_000 + parts[1] * 1_000 + parts.get(2).copied().unwrap_or(0);
    assert!(number >= 3_054_000, "bundled SQLite {text} predates the 3.54.0 fix");
}
