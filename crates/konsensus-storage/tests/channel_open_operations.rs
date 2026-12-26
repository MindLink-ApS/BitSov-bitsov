//! open-channel idempotency records (#331).
use konsensus_storage::{
    channel_open::{CHANNEL_OPEN_OPENED, CHANNEL_OPEN_PENDING, CHANNEL_OPEN_UNCERTAIN},
    ChannelOpenOperation, EncryptedStorage, OutboxOperation, SqliteStorage, Storage,
};

#[tokio::test]
async fn insert_once_resolve_once_and_survive_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("channels.db");
    let db = SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
    let op = ChannelOpenOperation::pending("op".into(), "digest".into(), b"{}".to_vec());
    assert!(db.insert_channel_open_operation(&op).await.unwrap());
    let other = ChannelOpenOperation::pending("op".into(), "other".into(), b"[]".to_vec());
    assert!(
        !db.insert_channel_open_operation(&other).await.unwrap(),
        "a duplicate never overwrites"
    );
    assert_eq!(
        db.get_channel_open_operation("op")
            .await
            .unwrap()
            .unwrap()
            .request_hash,
        "digest"
    );
    assert!(db
        .resolve_channel_open_operation("op", CHANNEL_OPEN_UNCERTAIN, None, Some("timeout"))
        .await
        .unwrap());
    assert!(
        !db.resolve_channel_open_operation("op", CHANNEL_OPEN_OPENED, Some(b"r"), None)
            .await
            .unwrap(),
        "a resolved record is never rewritten"
    );
    assert!(
        !db.delete_pending_channel_open_operation("op")
            .await
            .unwrap(),
        "only pending rows are removed"
    );
    drop(db);
    let db = SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
    let loaded = db.get_channel_open_operation("op").await.unwrap().unwrap();
    assert_eq!(loaded.state, CHANNEL_OPEN_UNCERTAIN);
    assert_eq!(loaded.last_error.as_deref(), Some("timeout"));
    assert_eq!(loaded.result, None);
    assert!(db
        .get_channel_open_operation("missing")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn pending_rows_can_be_released_after_proven_non_dispatch() {
    let db = SqliteStorage::in_memory().await.unwrap();
    let op = ChannelOpenOperation::pending("op".into(), "digest".into(), b"{}".to_vec());
    assert!(db.insert_channel_open_operation(&op).await.unwrap());
    assert!(db
        .delete_pending_channel_open_operation("op")
        .await
        .unwrap());
    assert!(db.get_channel_open_operation("op").await.unwrap().is_none());
    assert!(db.insert_channel_open_operation(&op).await.unwrap());
    assert_eq!(
        db.get_channel_open_operation("op")
            .await
            .unwrap()
            .unwrap()
            .state,
        CHANNEL_OPEN_PENDING
    );
}

#[tokio::test]
async fn encrypted_storage_seals_request_and_result() {
    let store = EncryptedStorage::new(SqliteStorage::in_memory().await.unwrap(), &[9; 32]);
    let op = ChannelOpenOperation::pending("op".into(), "digest".into(), b"peer params".to_vec());
    assert!(store.insert_channel_open_operation(&op).await.unwrap());
    assert!(store
        .resolve_channel_open_operation("op", CHANNEL_OPEN_OPENED, Some(b"channel result"), None)
        .await
        .unwrap());
    let raw = store
        .inner()
        .get_channel_open_operation("op")
        .await
        .unwrap()
        .unwrap();
    assert_ne!(raw.request, b"peer params");
    assert_ne!(raw.result.as_deref(), Some(&b"channel result"[..]));
    let read = store
        .get_channel_open_operation("op")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.request, b"peer params");
    assert_eq!(read.result.as_deref(), Some(&b"channel result"[..]));
    assert_eq!(read.state, CHANNEL_OPEN_OPENED);
}

/// What the box looks through before it pays an invoice: every direct payment on
/// record, whatever became of it and however damaged, and nothing else; and the
/// messages that name a payment hash.
#[tokio::test]
async fn payments_on_record_are_found_for_an_invoice() {
    let db = EncryptedStorage::new(SqliteStorage::in_memory().await.unwrap(), &[7; 32]);
    for id in ["pay:owner:a", "pay_approved:client:c:b", "pay:owner:c", "keysend:owner:d", "payday", "op"] {
        let op = ChannelOpenOperation::pending(id.into(), "digest".into(), b"{\"payment_hash\":\"h\"}".to_vec());
        assert!(db.insert_channel_open_operation(&op).await.unwrap());
    }
    assert!(db.resolve_channel_open_operation("pay:owner:a", CHANNEL_OPEN_OPENED, Some(b"r"), None).await.unwrap());
    sqlx::query("UPDATE channel_open_operations SET request = X'00' WHERE operation_id = 'pay:owner:c'")
        .execute(db.inner().pool())
        .await
        .unwrap();
    let found = db.list_direct_payment_operations().await.unwrap();
    let ids: Vec<_> = found.unreadable.iter().map(|row| row.operation_id.as_str()).collect();
    assert_eq!(ids, ["pay:owner:c"], "a damaged row is named, never handed out empty");
    let mut rows = found.rows;
    rows.sort_by(|a, b| a.operation_id.cmp(&b.operation_id));
    let said: Vec<_> = rows.iter().map(|r| (r.operation_id.as_str(), r.request.len(), r.result.as_deref())).collect();
    assert_eq!(
        said,
        [("pay:owner:a", 20, Some(&b"r"[..])), ("pay_approved:client:c:b", 20, None)]
    );

    for (id, state, own, admission) in [
        ("open", "paying", Some("h"), None),
        ("unknown", "payment_unknown", Some("h"), None),
        ("done", "acked", Some("h"), None),
        ("admitted", "prepared", None, Some("h")),
        ("other", "paying", Some("x"), None),
    ] {
        let mut op = OutboxOperation::prepared(id.into(), "aa".repeat(32), 100, "digest".into());
        op.state = state.into();
        op.payment_hash = own.map(str::to_owned);
        op.admission_payment_hash = admission.map(str::to_owned);
        op.recovery = b"{}".to_vec();
        assert!(db.insert_outbox_operation(&op).await.unwrap());
    }
    let rows = db.list_outbox_operations_by_payment("h").await.unwrap();
    assert!(rows.iter().all(|op| op.recovery == b"{}"));
    let mut ids: Vec<_> = rows.into_iter().map(|op| op.operation_id).collect();
    ids.sort();
    assert_eq!(ids, ["admitted", "done", "open", "unknown"]);

    // A damaged state is not the empty one of a row from an early version, which
    // says that nothing is pending.
    let mut early = OutboxOperation::prepared("legacy:x:y".into(), "aa".repeat(32), 100, "digest".into());
    (early.admission_payment_hash, early.recovery) = (Some("e".into()), b"{}".to_vec());
    assert!(db.insert_outbox_operation(&early).await.unwrap());
    sqlx::query("UPDATE outbox_operations SET recovery = X'00' WHERE operation_id = 'legacy:x:y'")
        .execute(db.inner().pool())
        .await
        .unwrap();
    let rows = db.list_outbox_operations_by_payment("e").await.unwrap();
    assert!(rows.len() == 1 && !rows[0].recovery.is_empty(), "read as nothing pending");

    // Messages this box sent and paid for, not those it was paid for.
    for (id, sender, hash) in [("1", "me", "m"), ("2", "you", "y")] {
        sqlx::query("INSERT INTO messages (id, kind, sender, recipient_type, recipient_id, timestamp_ms, ciphertext, payment_hash, preimage, amount_msat, signature, nonce, references_json) VALUES (?, 0, ?, 'node', 'x', 1, X'00', ?, 'p', 1, 's', 'n', '[]')")
            .bind(id).bind(sender).bind(hash)
            .execute(db.inner().pool())
            .await
            .unwrap();
    }
    let mut hashes = db.list_sent_payment_hashes("me").await.unwrap().hashes;
    hashes.sort();
    hashes.dedup();
    assert_eq!(hashes, ["e", "h", "m", "x"]);
    for (hash, sent) in [("m", true), ("y", false), ("h", false)] {
        assert_eq!(db.sent_message_paid_with("me", hash).await.unwrap(), sent, "{hash}");
    }
}

/// A cell that cannot be read as what its column holds spoils its own row only, in
/// a plain store and in a sealed one. What is left of it is told, and it can be
/// retired: its place is taken and nothing of it is deleted.
#[tokio::test]
async fn one_damaged_cell_spoils_one_row() {
    let cells = [
        ("request_hash", "CAST(X'FF' AS TEXT)"),
        ("state", "CAST(X'FF' AS TEXT)"),
        ("last_error", "CAST(X'FF' AS TEXT)"),
        ("created_at", "'yesterday'"),
        ("request", "7"),
    ];
    for sealed in [false, true] {
        for (column, value) in cells {
            let case = format!("{column}, sealed: {sealed}");
            let sqlite = SqliteStorage::in_memory().await.unwrap();
            let pool = sqlite.pool().clone();
            let db: Box<dyn Storage> =
                if sealed { Box::new(EncryptedStorage::new(sqlite, &[7; 32])) } else { Box::new(sqlite) };
            for id in ["pay:owner:a", "pay:owner:b"] {
                let op = ChannelOpenOperation::pending(id.into(), "digest".into(), b"{\"payment_hash\":\"h\"}".to_vec());
                assert!(db.insert_channel_open_operation(&op).await.unwrap());
            }
            // As a disk does it: no statement could.
            for statement in [
                "PRAGMA ignore_check_constraints = ON".to_owned(),
                format!("UPDATE channel_open_operations SET {column} = {value} WHERE operation_id = 'pay:owner:b'"),
                "PRAGMA ignore_check_constraints = OFF".to_owned(),
            ] {
                sqlx::query(&statement).execute(&pool).await.unwrap();
            }
            let found = db.list_direct_payment_operations().await.unwrap_or_else(|e| panic!("{case}: {e}"));
            assert_eq!(found.rows.iter().map(|r| r.operation_id.as_str()).collect::<Vec<_>>(), ["pay:owner:a"], "{case}");
            let [damaged] = found.unreadable.as_slice() else { panic!("{case}: {:?}", found.unreadable) };
            assert_eq!(damaged.operation_id, "pay:owner:b", "{case}");
            assert_eq!(damaged.created_at.is_some(), column != "created_at", "{case}");
            let request = (column != "request").then(|| b"{\"payment_hash\":\"h\"}".to_vec());
            assert_eq!(damaged.request, request, "{case}");

            let tombstone = ChannelOpenOperation::pending("pay:owner:b".into(), "retired".into(), b"{}".to_vec());
            assert!(db.retire_channel_open_operation("retired:b", &tombstone).await.unwrap(), "{case}");
            assert!(db.list_direct_payment_operations().await.unwrap().unreadable.is_empty(), "{case}");
            assert_eq!(db.get_channel_open_operation("pay:owner:b").await.unwrap().unwrap().request, b"{}", "{case}");
            let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM channel_open_operations WHERE operation_id = 'retired:b'")
                .fetch_one(&pool).await.unwrap();
            assert_eq!(kept, 1, "{case}");
            let none = ChannelOpenOperation::pending("pay:owner:none".into(), String::new(), Vec::new());
            assert!(!db.retire_channel_open_operation("retired:none", &none).await.unwrap(), "{case}");
            assert!(db.get_channel_open_operation("pay:owner:none").await.unwrap().is_none(), "{case}");
        }
    }
}

/// The id of a row is damaged itself: the row is named by the bytes that are there.
#[tokio::test]
async fn a_row_with_a_damaged_id_is_named_by_its_bytes() {
    let db = SqliteStorage::in_memory().await.unwrap();
    for id in ["pay:owner:a", "pay:owner:b"] {
        let op = ChannelOpenOperation::pending(id.into(), "digest".into(), b"{}".to_vec());
        assert!(db.insert_channel_open_operation(&op).await.unwrap());
    }
    sqlx::query("UPDATE channel_open_operations SET operation_id = CAST(X'7061793aff62' AS TEXT) WHERE operation_id = 'pay:owner:b'")
        .execute(db.pool()).await.unwrap();
    let found = db.list_direct_payment_operations().await.unwrap();
    assert_eq!((found.rows.len(), found.unreadable.len()), (1, 1));
    assert_eq!(found.unreadable[0].operation_id, "hex:7061793aff62");
}

/// A row whose id lost its start is told of beside the payments, sealed or not; what the
/// box itself writes under other names is not.
#[tokio::test]
async fn a_row_of_no_known_kind_is_told_of() {
    for sealed in [false, true] {
        let sqlite = SqliteStorage::in_memory().await.unwrap();
        let pool = sqlite.pool().clone();
        let db: Box<dyn Storage> = if sealed { Box::new(EncryptedStorage::new(sqlite, &[7; 32])) } else { Box::new(sqlite) };
        let ids = ["a-channel", "beside:invoice:a", "invoice:a", "invoices:read", "keysend:owner:a", "pay:owner:a", "pay:owner:b",
            "pay_approved:a", "retired:1:pay:owner:c", "send-onchain:a", "try:a"];
        for id in ids {
            let op = ChannelOpenOperation::pending(id.into(), "digest".into(), b"{}".to_vec());
            assert!(db.insert_channel_open_operation(&op).await.unwrap());
        }
        sqlx::query("UPDATE channel_open_operations SET operation_id = 'pax:owner:b' WHERE operation_id = 'pay:owner:b'")
            .execute(&pool).await.unwrap();
        let found = db.list_direct_payment_operations().await.unwrap();
        assert_eq!(found.rows.len(), 2, "sealed: {sealed}");
        let mut others: Vec<_> = found.others.iter().map(|row| row.operation_id.as_str()).collect();
        others.sort_unstable();
        let damaged: Vec<_> = found.unreadable.iter().map(|row| row.operation_id.as_str()).collect();
        if sealed {
            assert_eq!((others, damaged), (vec!["a-channel"], vec!["pax:owner:b"]));
        } else {
            assert_eq!((others, damaged), (vec!["a-channel", "pax:owner:b"], vec![]));
        }
    }
}

/// Two connections write the same key at the same instant: the store lets
/// exactly one through, and says so to it alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_key_is_written_by_exactly_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("box.db");
    let open = || SqliteStorage::open(path.to_str().unwrap());
    let stores = [std::sync::Arc::new(open().await.unwrap()), std::sync::Arc::new(open().await.unwrap())];
    for round in 0..25 {
        let start = std::sync::Arc::new(tokio::sync::Barrier::new(8));
        let writers: Vec<_> = (0..8)
            .map(|n| {
                let (db, start) = (stores[n % 2].clone(), start.clone());
                tokio::spawn(async move {
                    let op = ChannelOpenOperation::pending(format!("invoice:{round}"), String::new(), vec![n as u8]);
                    start.wait().await;
                    db.insert_channel_open_operation(&op).await.unwrap()
                })
            })
            .collect();
        let mut won = 0;
        for writer in writers {
            won += usize::from(writer.await.unwrap());
        }
        assert_eq!(won, 1);
    }
}
