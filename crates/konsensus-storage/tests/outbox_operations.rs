use konsensus_storage::{OutboxOperation, SqliteStorage, Storage};

#[tokio::test]
async fn operation_insert_and_claim_survive_restart_and_serialize_duplicates() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("outbox.db");
    let db = SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
    let mut op = OutboxOperation::prepared("op".into(), "peer".into(), 1, "digest".into());
    assert!(db.insert_outbox_operation(&op).await.unwrap());
    assert!(!db.insert_outbox_operation(&op).await.unwrap());
    op.state = "paying".into();
    let (a, b) = tokio::join!(
        db.update_outbox_operation(&op),
        db.update_outbox_operation(&op)
    );
    assert_ne!(a.unwrap(), b.unwrap());
    drop(db);
    let db = SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
    let loaded = db.get_outbox_operation("op").await.unwrap().unwrap();
    assert_eq!(loaded.state, "paying");
    assert_eq!(loaded.version, 1);
    assert_eq!(db.list_recoverable_operations().await.unwrap().len(), 1);
}

#[tokio::test]
async fn ack_is_atomic_with_pending_removal_and_cannot_be_overwritten() {
    use konsensus_core::{NodeIdentity, PaymentProof, Recipient, UkmEnvelopeBuilder};
    let db = SqliteStorage::in_memory().await.unwrap();
    let (_, sender) = NodeIdentity::generate().unwrap();
    let (_, peer) = NodeIdentity::generate().unwrap();
    let envelope = UkmEnvelopeBuilder::new(
        1,
        *sender.node_id(),
        Recipient::Node(*peer.node_id()),
        vec![1],
        PaymentProof::new([0; 32], [0; 32], 1000),
    )
    .build();
    db.store_message(&envelope).await.unwrap();
    let mut op =
        OutboxOperation::prepared("op".into(), peer.node_id().to_hex(), 1, "digest".into());
    op.state = "paid".into();
    op.message_id = Some(envelope.id.to_hex());
    db.insert_outbox_operation(&op).await.unwrap();
    db.prepare_delivery(&envelope.id, peer.node_id())
        .await
        .unwrap();
    let stale = db.get_outbox_operation("op").await.unwrap().unwrap();
    sqlx::raw_sql("CREATE TRIGGER fail_ack BEFORE UPDATE ON outbox_operations WHEN NEW.state = 'acked' BEGIN SELECT RAISE(ABORT, 'injected ack failure'); END").execute(db.pool()).await.unwrap();
    assert!(db
        .acknowledge_pending(&envelope.id, peer.node_id(), sender.node_id())
        .await
        .is_err());
    assert_eq!(db.count_pending_deliveries().await.unwrap(), 1);
    sqlx::raw_sql("DROP TRIGGER fail_ack")
        .execute(db.pool())
        .await
        .unwrap();
    assert!(!db
        .acknowledge_pending(&envelope.id, sender.node_id(), sender.node_id())
        .await
        .unwrap());
    assert!(db
        .acknowledge_pending(&envelope.id, peer.node_id(), sender.node_id())
        .await
        .unwrap());
    assert!(!db.update_outbox_operation(&stale).await.unwrap());
    assert_eq!(
        db.get_outbox_operation("op").await.unwrap().unwrap().state,
        "acked"
    );
}

#[tokio::test]
async fn encrypted_wrapper_protects_recovery_and_roundtrips() {
    use konsensus_storage::EncryptedStorage;
    let db = SqliteStorage::in_memory().await.unwrap();
    let pool = db.pool().clone();
    let encrypted = EncryptedStorage::new(db, &[7; 32]);
    let mut op = OutboxOperation::prepared("op".into(), "peer".into(), 1, "digest".into());
    op.recovery = b"encrypted envelope draft".to_vec();
    encrypted.insert_outbox_operation(&op).await.unwrap();
    let raw: Vec<u8> = sqlx::query_scalar("SELECT recovery FROM outbox_operations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_ne!(raw, op.recovery);
    assert_eq!(
        encrypted.get_outbox_operation("op").await.unwrap().unwrap(),
        op
    );
    op.state = "paying".into();
    assert!(encrypted.update_outbox_operation(&op).await.unwrap());
    assert_eq!(
        encrypted.list_recoverable_operations().await.unwrap()[0].recovery,
        op.recovery
    );
}

#[tokio::test]
async fn paid_commit_rolls_back_envelope_queue_and_operation_together() {
    use konsensus_core::{NodeIdentity, PaymentProof, Recipient, UkmEnvelopeBuilder};
    let db = SqliteStorage::in_memory().await.unwrap();
    let (_, sender) = NodeIdentity::generate().unwrap();
    let (_, peer) = NodeIdentity::generate().unwrap();
    let env = UkmEnvelopeBuilder::new(
        1,
        *sender.node_id(),
        Recipient::Node(*peer.node_id()),
        vec![1],
        PaymentProof::new([0; 32], [0; 32], 1000),
    )
    .build();
    let mut op =
        OutboxOperation::prepared("commit".into(), peer.node_id().to_hex(), 1, "digest".into());
    op.state = "paying".into();
    op.message_id = Some(env.id.to_hex());
    db.insert_outbox_operation(&op).await.unwrap();
    op.state = "paid".into();
    sqlx::raw_sql("CREATE TRIGGER fail_queue BEFORE INSERT ON pending_deliveries BEGIN SELECT RAISE(ABORT, 'injected queue failure'); END").execute(db.pool()).await.unwrap();
    assert!(db.commit_outbox_envelope(&op, &env).await.is_err());
    assert!(db.get_message(&env.id).await.unwrap().is_none());
    assert_eq!(
        db.get_outbox_operation("commit")
            .await
            .unwrap()
            .unwrap()
            .state,
        "paying"
    );
    sqlx::raw_sql("DROP TRIGGER fail_queue")
        .execute(db.pool())
        .await
        .unwrap();
    assert!(db.commit_outbox_envelope(&op, &env).await.unwrap());
    assert_eq!(db.count_pending_deliveries().await.unwrap(), 1);
    assert_eq!(
        db.get_outbox_operation("commit")
            .await
            .unwrap()
            .unwrap()
            .state,
        "paid"
    );
}

#[tokio::test]
async fn indexed_recovery_cost_does_not_grow_with_encrypted_terminal_history() {
    use konsensus_storage::EncryptedStorage;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    let raw = SqliteStorage::in_memory().await.unwrap();
    let pool = raw.pool().clone();
    let db = EncryptedStorage::new(raw, &[7; 32]);
    let states = [
        "prepared",
        "released",
        "paying",
        "payment_unknown",
        "paid",
        "sent",
        "acked",
        "rejected_retryable",
        "failed_paid",
    ];
    for state in states {
        for pending in [false, true] {
            let mut op = OutboxOperation::prepared(
                format!("{state}-{pending}"),
                "peer".into(),
                1,
                "request".into(),
            );
            op.state = state.into();
            op.accounting_pending = pending;
            op.recovery = b"opaque recovery".to_vec();
            db.insert_outbox_operation(&op).await.unwrap();
        }
    }
    // Count actual SQLite VM steps on the production query, not elapsed wall
    // time. A full table scan or sort proportional to history fails this test.
    let steps = Arc::new(AtomicUsize::new(0));
    {
        let mut conn = pool.acquire().await.unwrap();
        let counter = steps.clone();
        conn.lock_handle()
            .await
            .unwrap()
            .set_progress_handler(1, move || {
                counter.fetch_add(1, Ordering::Relaxed);
                true
            });
    }
    steps.store(0, Ordering::Relaxed);
    let before = db.list_recoverable_operations().await.unwrap();
    let baseline = steps.load(Ordering::Relaxed);
    assert_eq!(before.len(), 14);
    for op in &before {
        assert!(
            op.accounting_pending
                || [
                    "paying",
                    "payment_unknown",
                    "paid",
                    "sent",
                    "rejected_retryable"
                ]
                .contains(&op.state.as_str())
        );
        assert_eq!(op.recovery, b"opaque recovery");
    }
    // Deliberately invalid encrypted bytes prove discarded history is never
    // decrypted by the wrapper. Terminal retention has its own bounded query.
    sqlx::query("WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < 20000) INSERT INTO outbox_operations (operation_id, recipient, kind, request_hash, state, settled_msat, readmission_msat, created_at, updated_at, attempts, version, recovery, accounting_pending, recovery_compacted) SELECT 'old-' || x, 'peer', 1, 'request', CASE WHEN x % 2 = 0 THEN 'acked' ELSE 'failed_paid' END, 0, 0, 0, 0, 0, 0, X'FF', FALSE, TRUE FROM n")
        .execute(&pool).await.unwrap();
    steps.store(0, Ordering::Relaxed);
    assert_eq!(db.list_recoverable_operations().await.unwrap(), before);
    let with_history = steps.load(Ordering::Relaxed);
    assert!(
        with_history <= baseline + 64,
        "recovery VM steps grew from {baseline} to {with_history}"
    );
    steps.store(0, Ordering::Relaxed);
    assert!(db
        .list_compactable_operations(1, 100)
        .await
        .unwrap()
        .is_empty());
    assert!(
        steps.load(Ordering::Relaxed) < 100,
        "retention must also use its partial index"
    );
}

#[tokio::test]
async fn migration_025_conservatively_backfills_opaque_accounting_and_preserves_checksums() {
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    let dir = tempfile::tempdir().unwrap();
    let migrations = dir.path().join("migrations");
    std::fs::create_dir(&migrations).unwrap();
    for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/migrations")).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let name = name.to_str().unwrap();
        if entry.path().is_file() && name < "025" {
            std::fs::copy(entry.path(), migrations.join(name)).unwrap();
        }
    }
    let path = dir.path().join("old.db");
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true),
        )
        .await
        .unwrap();
    sqlx::migrate::Migrator::new(migrations.as_path())
        .await
        .unwrap()
        .run(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO outbox_operations (operation_id, recipient, kind, request_hash, state, settled_msat, readmission_msat, created_at, updated_at, attempts, version, recovery) VALUES ('old', 'peer', 1, 'digest', 'acked', 0, 0, 0, 0, 0, 0, X'FF')")
        .execute(&pool).await.unwrap();
    pool.close().await;
    let db = SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
    let mut old = db.get_outbox_operation("old").await.unwrap().unwrap();
    assert!(
        old.accounting_pending,
        "migration must not guess about opaque legacy debts"
    );
    assert_eq!(
        db.list_recoverable_operations().await.unwrap(),
        vec![old.clone()]
    );
    old.accounting_pending = false;
    db.update_outbox_operation(&old).await.unwrap();
    assert!(db.list_recoverable_operations().await.unwrap().is_empty());
    assert_eq!(
        db.list_compactable_operations(1, 100).await.unwrap().len(),
        1
    );
    db.pool().close().await;
    let db = SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
    assert!(
        !db.get_outbox_operation("old")
            .await
            .unwrap()
            .unwrap()
            .accounting_pending
    );
}

#[tokio::test]
async fn encrypted_retention_is_batched_and_never_selects_pending_liabilities() {
    use konsensus_storage::EncryptedStorage;
    let db = EncryptedStorage::new(SqliteStorage::in_memory().await.unwrap(), &[7; 32]);
    for i in 0..106 {
        let mut op =
            OutboxOperation::prepared(format!("op-{i}"), "peer".into(), 1, "digest".into());
        op.state = "acked".into();
        op.updated_at = 0;
        op.accounting_pending = i == 105;
        op.recovery = b"old recovery evidence".to_vec();
        db.insert_outbox_operation(&op).await.unwrap();
    }
    let batch = db.list_compactable_operations(1, 100).await.unwrap();
    assert_eq!(batch.len(), 100);
    for mut op in batch {
        assert!(!op.accounting_pending);
        assert_eq!(op.recovery, b"old recovery evidence");
        let stale = op.clone();
        op.recovery = b"permanent receipt".to_vec();
        op.recovery_compacted = true;
        assert!(db.update_outbox_operation(&op).await.unwrap());
        assert!(!db.update_outbox_operation(&stale).await.unwrap());
    }
    assert_eq!(
        db.list_compactable_operations(1, 100).await.unwrap().len(),
        5
    );
    let pending = db.list_recoverable_operations().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].operation_id, "op-105");
    assert_eq!(pending[0].recovery, b"old recovery evidence");
}

#[tokio::test]
async fn failed_prepared_listing_selects_only_prepared_rows_with_an_error() {
    use konsensus_storage::EncryptedStorage;
    let encrypted = EncryptedStorage::new(SqliteStorage::in_memory().await.unwrap(), &[7; 32]);
    for (id, state, error) in [
        ("stuck", "prepared", Some("admission journal: os error 2")),
        ("fresh", "prepared", None),
        ("released", "released", Some("disk gone")),
        ("unknown", "payment_unknown", Some("lost reply")),
    ] {
        let mut op = OutboxOperation::prepared(id.into(), "peer".into(), 1, "digest".into());
        op.state = state.into();
        op.last_error = error.map(Into::into);
        op.recovery = b"{\"dispatched\":false}".to_vec();
        assert!(encrypted.insert_outbox_operation(&op).await.unwrap());
    }
    let listed = encrypted.list_failed_prepared_operations().await.unwrap();
    assert_eq!(
        listed
            .iter()
            .map(|op| op.operation_id.as_str())
            .collect::<Vec<_>>(),
        ["stuck"]
    );
    assert_eq!(
        listed[0].recovery, b"{\"dispatched\":false}",
        "recovery is decrypted"
    );
}

#[tokio::test]
async fn abandoned_operations_recover_pending_accounting_and_compact_like_released() {
    let db = SqliteStorage::in_memory().await.unwrap();
    for state in ["abandoned", "released"] {
        for pending in [false, true] {
            let mut op =
                OutboxOperation::prepared(format!("{state}-{pending}"), "".into(), 0, "".into());
            op.state = state.into();
            op.accounting_pending = pending;
            op.updated_at = 0;
            db.insert_outbox_operation(&op).await.unwrap();
        }
    }
    let recoverable = db.list_recoverable_operations().await.unwrap();
    assert_eq!(
        recoverable
            .iter()
            .map(|op| op.operation_id.as_str())
            .collect::<Vec<_>>(),
        ["abandoned-true", "released-true"]
    );
    let mut compactable: Vec<_> = db
        .list_compactable_operations(1, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|op| op.operation_id)
        .collect();
    compactable.sort();
    assert_eq!(compactable, ["abandoned-false", "released-false"]);
}

#[tokio::test]
async fn migration_029_preserves_receipts_versions_and_opaque_recovery() {
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    let dir = tempfile::tempdir().unwrap();
    let migrations = dir.path().join("migrations");
    std::fs::create_dir(&migrations).unwrap();
    for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/migrations")).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if entry.path().is_file() && name.to_str().unwrap() < "029" {
            std::fs::copy(entry.path(), migrations.join(name)).unwrap();
        }
    }
    let path = dir.path().join("before-abandon.db");
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true),
        )
        .await
        .unwrap();
    sqlx::migrate::Migrator::new(migrations.as_path())
        .await
        .unwrap()
        .run(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO outbox_operations (operation_id, recipient, kind, request_hash, state, payment_hash, admission_payment_hash, message_id, settled_msat, readmission_msat, created_at, updated_at, last_sent_at, attempts, last_error, version, recovery, accounting_pending, recovery_compacted) VALUES ('retained', 'peer', 1, 'digest', 'acked', 'message-payment', 'admission-payment', 'message-id', 1000, 2000, 11, 22, 33, 4, 'error', 7, X'00FFAA', FALSE, TRUE)")
        .execute(&pool).await.unwrap();
    let before: OutboxOperation = sqlx::query_as("SELECT * FROM outbox_operations")
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    let db = SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
    assert_eq!(
        db.get_outbox_operation("retained").await.unwrap(),
        Some(before.clone())
    );
    let mut abandoned = OutboxOperation::prepared("unused".into(), "".into(), 0, "".into());
    abandoned.state = "abandoned".into();
    abandoned.accounting_pending = false;
    assert!(db.insert_outbox_operation(&abandoned).await.unwrap());
    db.pool().close().await;
    let db = SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
    assert_eq!(
        db.get_outbox_operation("retained").await.unwrap(),
        Some(before)
    );
    assert_eq!(
        db.get_outbox_operation("unused").await.unwrap(),
        Some(abandoned)
    );
}

/// A paid web request (kind 500/510) commits its outstanding-reply row in the
/// paid-envelope transaction: a failure writing the row commits nothing, and a
/// successful commit leaves the row bound to the envelope's request id.
#[tokio::test]
async fn paid_web_request_commit_binds_its_reply_in_the_same_transaction() {
    use konsensus_core::{
        kind::{KIND_PAGE_REQUEST, KIND_PAGE_RESPONSE},
        NodeIdentity, PaymentProof, Recipient, UkmEnvelopeBuilder,
    };
    let db = SqliteStorage::in_memory().await.unwrap();
    let (_, sender) = NodeIdentity::generate().unwrap();
    let (_, peer) = NodeIdentity::generate().unwrap();
    let preimage = [7u8; 32];
    let hash: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(preimage).into();
    let env = UkmEnvelopeBuilder::new(
        KIND_PAGE_REQUEST,
        *sender.node_id(),
        Recipient::Node(*peer.node_id()),
        vec![1],
        PaymentProof::new(hash, preimage, 50),
    )
    .build();
    let mut op = OutboxOperation::prepared(
        "web".into(),
        peer.node_id().to_hex(),
        KIND_PAGE_REQUEST,
        "digest".into(),
    );
    op.state = "paying".into();
    op.message_id = Some(env.id.to_hex());
    db.insert_outbox_operation(&op).await.unwrap();
    op.state = "paid".into();

    // The reply row cannot be written: the envelope and queue entry are not
    // committed either, and the operation is still paying.
    sqlx::raw_sql("CREATE TRIGGER fail_reply BEFORE INSERT ON outstanding_web_requests BEGIN SELECT RAISE(ABORT, 'injected reply-row failure'); END")
        .execute(db.pool())
        .await
        .unwrap();
    assert!(db.commit_outbox_envelope(&op, &env).await.is_err());
    assert!(db.get_message(&env.id).await.unwrap().is_none());
    assert_eq!(db.count_pending_deliveries().await.unwrap(), 0);
    assert_eq!(
        db.get_outbox_operation("web").await.unwrap().unwrap().state,
        "paying"
    );
    assert!(db
        .take_outstanding_web_request(&hash)
        .await
        .unwrap()
        .is_none());
    sqlx::raw_sql("DROP TRIGGER fail_reply")
        .execute(db.pool())
        .await
        .unwrap();

    assert!(db.commit_outbox_envelope(&op, &env).await.unwrap());
    assert!(db.get_message(&env.id).await.unwrap().is_some());
    assert_eq!(db.count_pending_deliveries().await.unwrap(), 1);
    let outstanding = db
        .take_outstanding_web_request(&hash)
        .await
        .unwrap()
        .expect("reply row committed with the envelope");
    assert_eq!(outstanding.request_id, env.id);
    assert_eq!(outstanding.peer, *peer.node_id());
    assert_eq!(outstanding.expected_reply_kind, KIND_PAGE_RESPONSE);
    assert!(outstanding.expires_at_ms > chrono::Utc::now().timestamp_millis() as u64);
    // Taken once.
    assert!(db
        .take_outstanding_web_request(&hash)
        .await
        .unwrap()
        .is_none());

    // Other kinds commit no reply row.
    let chat = UkmEnvelopeBuilder::new(
        1,
        *sender.node_id(),
        Recipient::Node(*peer.node_id()),
        vec![2],
        PaymentProof::new([3; 32], [3; 32], 50),
    )
    .build();
    let mut op = OutboxOperation::prepared("chat".into(), peer.node_id().to_hex(), 1, "d".into());
    op.state = "paying".into();
    op.message_id = Some(chat.id.to_hex());
    db.insert_outbox_operation(&op).await.unwrap();
    op.state = "paid".into();
    assert!(db.commit_outbox_envelope(&op, &chat).await.unwrap());
    assert!(db
        .take_outstanding_web_request(&[3; 32])
        .await
        .unwrap()
        .is_none());
}

/// A final refusal is never written over a payment still in flight or
/// unresolved: the write itself refuses it, whichever caller tries. The same
/// operation can still move on normally, and a paid one can still be refused.
#[tokio::test]
async fn a_final_refusal_is_never_written_over_a_payment_in_flight() {
    use konsensus_core::{MessageId, NodeId};
    let db = SqliteStorage::in_memory().await.unwrap();
    for (i, in_flight) in ["paying", "payment_unknown"].into_iter().enumerate() {
        let id = format!("op-{i}");
        let mut op = OutboxOperation::prepared(id.clone(), "peer".into(), 1, "digest".into());
        assert!(db.insert_outbox_operation(&op).await.unwrap());
        // Move the fresh operation into the in-flight state under test.
        op.state = in_flight.into();
        assert!(db.update_outbox_operation(&op).await.unwrap());
        op.version += 1;
        let mut refused = op.clone();
        refused.state = "failed_paid".into();
        assert!(!db.update_outbox_operation(&refused).await.unwrap(), "{in_flight} -> failed_paid");
        assert!(!db.update_outbox_operation_dropping_pending(&refused, &MessageId::from_bytes([7; 32]), &NodeId::from_bytes([8; 32])).await.unwrap(),
            "{in_flight} -> failed_paid while dropping pending");
        let stored = db.get_outbox_operation(&id).await.unwrap().unwrap();
        assert_eq!((stored.state.as_str(), stored.version), (in_flight, op.version), "{in_flight} unchanged");
        // The guard only blocks the final refusal: settling still works.
        op.state = "paid".into();
        assert!(db.update_outbox_operation(&op).await.unwrap(), "{in_flight} -> paid");
        op.version += 1;
        op.state = "failed_paid".into();
        assert!(db.update_outbox_operation(&op).await.unwrap(), "paid -> failed_paid");
        assert_eq!(db.get_outbox_operation(&id).await.unwrap().unwrap().state, "failed_paid");
    }
}

/// The PostgreSQL writes are not run here (no server in this suite), so
/// their text is pinned: every full outbox-operation UPDATE in both backends
/// carries the in-flight guard. Dropping it from any one statement fails this.
#[test]
fn every_outbox_operation_update_carries_the_in_flight_guard() {
    for (name, source, tail) in [
        ("sqlite", include_str!("../src/sqlite.rs"), "AND NOT (? = 'failed_paid' AND state IN ('paying', 'payment_unknown'))"),
        ("postgres", include_str!("../src/postgres.rs"), "AND NOT ($1 = 'failed_paid' AND state IN ('paying', 'payment_unknown'))"),
    ] {
        let updates: Vec<&str> = source.split("UPDATE outbox_operations SET state = ").skip(1)
            .filter(|rest| rest.starts_with("?, payment_hash") || rest.starts_with("$1, payment_hash"))
            .map(|rest| &rest[..rest.find("\")").unwrap()])
            .collect();
        assert_eq!(updates.len(), 3, "{name}: the three full operation writes");
        for update in updates {
            assert!(update.ends_with(tail), "{name}: an operation write without the in-flight guard: ...{}", &update[update.len().saturating_sub(120)..]);
        }
    }
}

/// The paid-envelope commit path can never write a final refusal: it binds
/// only a `paid` operation, so a `failed_paid` one over a payment in flight
/// is an error before any write, with no envelope stored and the row unchanged.
#[tokio::test]
async fn the_envelope_commit_never_writes_a_final_refusal() {
    use konsensus_core::{NodeIdentity, PaymentProof, Recipient, UkmEnvelopeBuilder};
    let db = SqliteStorage::in_memory().await.unwrap();
    let (_, sender) = NodeIdentity::generate().unwrap();
    let (_, peer) = NodeIdentity::generate().unwrap();
    let envelope = UkmEnvelopeBuilder::new(1, *sender.node_id(), Recipient::Node(*peer.node_id()), vec![1], PaymentProof::new([0; 32], [0; 32], 1000)).build();
    for (i, in_flight) in ["paying", "payment_unknown"].into_iter().enumerate() {
        let id = format!("envelope-op-{i}");
        let mut op = OutboxOperation::prepared(id.clone(), peer.node_id().to_hex(), 1, "digest".into());
        op.message_id = Some(envelope.id.to_hex());
        assert!(db.insert_outbox_operation(&op).await.unwrap());
        op.state = in_flight.into();
        assert!(db.update_outbox_operation(&op).await.unwrap());
        op.version += 1;
        let mut refused = op.clone();
        refused.state = "failed_paid".into();
        assert!(db.commit_outbox_envelope(&refused, &envelope).await.is_err(), "{in_flight}: only a paid operation commits an envelope");
        assert!(db.get_message(&envelope.id).await.unwrap().is_none(), "{in_flight}: no envelope stored");
        let stored = db.get_outbox_operation(&id).await.unwrap().unwrap();
        assert_eq!((stored.state.as_str(), stored.version), (in_flight, op.version), "{in_flight} unchanged");
    }
}

/// A storage error must not publish the requested state, including errors
/// raised after SQLite has tentatively modified the row. The original row
/// must remain retryable after the fault is removed.
#[tokio::test]
async fn failed_outbox_update_preserves_the_complete_row_before_retry() {
    let db = SqliteStorage::in_memory().await.unwrap();
    let op = OutboxOperation::prepared("failed-update".into(), "peer".into(), 1, "digest".into());
    assert!(db.insert_outbox_operation(&op).await.unwrap());
    let before = db.get_outbox_operation(&op.operation_id).await.unwrap().unwrap();
    sqlx::raw_sql("CREATE TRIGGER refuse_update AFTER UPDATE ON outbox_operations BEGIN SELECT RAISE(FAIL, 'injected update failure'); END")
        .execute(db.pool()).await.unwrap();
    let mut next = before.clone();
    next.state = "held".into();
    next.message_id = Some("sealed-message".into());
    next.recovery = b"sealed-recovery".to_vec();
    next.updated_at += 1;
    assert!(db.update_outbox_operation(&next).await.is_err());
    assert_eq!(db.get_outbox_operation(&op.operation_id).await.unwrap().unwrap(), before);
    sqlx::raw_sql("DROP TRIGGER refuse_update").execute(db.pool()).await.unwrap();
    assert_eq!(db.get_outbox_operation(&op.operation_id).await.unwrap().unwrap(), before);
    assert!(db.update_outbox_operation(&next).await.unwrap());
    next.version += 1;
    assert_eq!(db.get_outbox_operation(&op.operation_id).await.unwrap().unwrap(), next);
}
