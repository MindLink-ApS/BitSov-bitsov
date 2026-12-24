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
    let mut rows = db.list_direct_payment_operations().await.unwrap();
    rows.sort_by(|a, b| a.operation_id.cmp(&b.operation_id));
    let said: Vec<_> = rows.iter().map(|r| (r.operation_id.as_str(), r.request.len(), r.result.as_deref())).collect();
    assert_eq!(
        said,
        [("pay:owner:a", 20, Some(&b"r"[..])), ("pay:owner:c", 0, None), ("pay_approved:client:c:b", 20, None)]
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
    for (open_only, expected) in [(true, vec!["open", "unknown"]), (false, vec!["admitted", "done", "open", "unknown"])] {
        let rows = db.list_outbox_operations_by_payment("h", open_only).await.unwrap();
        assert!(rows.iter().all(|op| op.recovery == b"{}"));
        let mut ids: Vec<_> = rows.into_iter().map(|op| op.operation_id).collect();
        ids.sort();
        assert_eq!(ids, expected);
    }
}
