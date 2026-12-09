use super::{EmbeddedMigrations, SqliteStorage};
use crate::{Storage, StorageError};
use sqlx::migrate::{MigrateError, Migrator};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;
use std::borrow::Cow;
use std::path::Path;

async fn connect(path: &Path) -> SqlitePool {
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(path)
                .create_if_missing(true)
                .foreign_keys(true),
        )
        .await
        .unwrap()
}

fn prefix(count: usize) -> Migrator {
    Migrator {
        migrations: Cow::Owned(
            EmbeddedMigrations::migrations()
                .into_iter()
                .take(count)
                .collect(),
        ),
        ..Migrator::DEFAULT
    }
}

async fn schema(pool: &SqlitePool) -> Vec<(String, String, Option<String>)> {
    sqlx::query_as("SELECT type, name, sql FROM sqlite_schema ORDER BY type, name")
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn ledger(pool: &SqlitePool) -> Vec<(i64, String, bool, Vec<u8>)> {
    sqlx::query_as(
        "SELECT version, description, success, checksum FROM _sqlx_migrations ORDER BY version",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn insert_peer(pool: &SqlitePool) {
    sqlx::query("INSERT INTO peers (node_id, display_name, metadata_json) VALUES ('sentinel', 'retained', '{\"value\":7}')")
        .execute(pool)
        .await
        .unwrap();
}

async fn assert_peer(pool: &SqlitePool) {
    let row: (String, String) =
        sqlx::query_as("SELECT display_name, metadata_json FROM peers WHERE node_id = 'sentinel'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(row, ("retained".into(), "{\"value\":7}".into()));
}

#[tokio::test]
async fn every_released_prefix_upgrades_to_the_complete_schema() {
    let dir = tempfile::tempdir().unwrap();
    let fresh_path = dir.path().join("fresh.sqlite");
    let fresh = SqliteStorage::open_with_migrations_dir(fresh_path.to_str().unwrap(), None)
        .await
        .unwrap();
    let expected_schema = schema(fresh.pool()).await;
    let expected_ledger = ledger(fresh.pool()).await;
    let count = EmbeddedMigrations::migrations().len();
    fresh.pool().close().await;

    // Each suffix runs every remaining migration, preserving the reserved gap.
    for applied in 0..=count {
        let path = dir.path().join(format!("prefix-{applied}.sqlite"));
        let pool = connect(&path).await;
        prefix(applied).run(&pool).await.unwrap();
        if applied > 0 {
            insert_peer(&pool).await;
        }
        pool.close().await;

        let upgraded = SqliteStorage::open_with_migrations_dir(path.to_str().unwrap(), None)
            .await
            .unwrap_or_else(|e| panic!("upgrade prefix {applied}: {e}"));
        assert_eq!(
            schema(upgraded.pool()).await,
            expected_schema,
            "prefix {applied}"
        );
        assert_eq!(
            ledger(upgraded.pool()).await,
            expected_ledger,
            "prefix {applied}"
        );
        if applied > 0 {
            assert_peer(upgraded.pool()).await;
        }
        upgraded.pool().close().await;
    }
}

#[tokio::test]
async fn upgrade_from_043_preserves_calendar_events_without_backfilling_deliveries() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("calendar-043.sqlite");
    let pool = connect(&path).await;
    let count = EmbeddedMigrations::migrations()
        .iter()
        .take_while(|migration| migration.version <= 43)
        .count();
    prefix(count).run(&pool).await.unwrap();
    let before_ledger = ledger(&pool).await;
    assert_eq!(before_ledger.last().map(|row| row.0), Some(43));
    sqlx::raw_sql(
        "INSERT INTO calendar_events
         (id, message_id, organizer, title, description, start_ms, end_ms, tz, location,
          attendees_json, recurrence_json, color, created_at, parent_id) VALUES
         ('event-a', 'message-a', 'organizer-a', 'Planning', 'Agenda', 1000, 2000,
          'Europe/Copenhagen', 'Room A', '[\"peer-a\"]', '{\"freq\":\"daily\"}', '#123456',
          '2026-12-01T10:00:00Z', NULL),
         ('event-b', NULL, 'organizer-b', 'Follow-up', NULL, 3000, 4000, 'UTC', NULL,
          '[]', NULL, NULL, '2026-12-02T10:00:00Z', 'event-a')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let old = SqliteStorage { pool };
    let mut before_events = Vec::new();
    for id in ["event-a", "event-b"] {
        before_events.push(
            serde_json::to_value(old.get_calendar_event(id).await.unwrap().unwrap()).unwrap(),
        );
    }
    old.pool().close().await;

    let db = SqliteStorage::open_with_migrations_dir(path.to_str().unwrap(), None)
        .await
        .expect("upgrade from 043 across the unused 044 slot");
    let after_ledger = ledger(db.pool()).await;
    assert_eq!(&after_ledger[..before_ledger.len()], &before_ledger);
    assert_eq!(
        after_ledger[before_ledger.len()..]
            .iter()
            .map(|row| row.0)
            .collect::<Vec<_>>(),
        vec![45]
    );
    for (id, expected) in ["event-a", "event-b"].into_iter().zip(before_events) {
        assert_eq!(
            serde_json::to_value(db.get_calendar_event(id).await.unwrap().unwrap()).unwrap(),
            expected
        );
    }
    let events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM calendar_events")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(events, 2);
    let deliveries: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM calendar_deliveries")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(
        deliveries, 0,
        "old events must not manufacture delivery attempts"
    );
    sqlx::query("INSERT INTO calendar_deliveries (id, event_id, recipient, payment, amount_msat) VALUES ('delivery-a', 'event-a', 'peer-a', 'unknown', 123)")
        .execute(db.pool()).await.unwrap();
    let deliveries = db.list_calendar_deliveries("event-a").await.unwrap();
    assert_eq!(deliveries.len(), 1);
    let delivery = &deliveries[0];
    assert_eq!(
        (
            delivery.id.as_str(),
            delivery.event_id.as_str(),
            delivery.recipient.as_str(),
            delivery.payment.as_str(),
            delivery.amount_msat
        ),
        ("delivery-a", "event-a", "peer-a", "unknown", 123)
    );
    assert!(delivery.payment_hash.is_none());
    assert!(delivery.admission_hash.is_none());
    assert_eq!(delivery.admission_state, "none");
    assert_eq!(delivery.admission_msat, 0);
    assert!(delivery.message_id.is_none());
    assert!(!delivery.delivered);
    assert!(!delivery.dispatching);
    assert_eq!(delivery.created_at_ms, 0);
    let mut checkpoint = delivery.clone();
    checkpoint.payment_hash = Some("wallet-operation-reference".into());
    checkpoint.dispatching = true;
    checkpoint.created_at_ms = 1234;
    checkpoint.admission_hash = Some("admission-hash".into());
    checkpoint.admission_state = "settled".into();
    checkpoint.admission_msat = 1000;
    db.store_calendar_delivery(&checkpoint).await.unwrap();
    let rows = db.list_calendar_deliveries("event-a").await.unwrap();
    assert_eq!(
        rows[0].payment_hash.as_deref(),
        Some("wallet-operation-reference")
    );
    assert!(rows[0].dispatching);
    assert_eq!(rows[0].created_at_ms, 1234);
    assert_eq!(rows[0].admission_hash.as_deref(), Some("admission-hash"));
    assert_eq!(rows[0].admission_state, "settled");
    assert_eq!(rows[0].admission_msat, 1000);
    db.pool().close().await;
}

#[tokio::test]
async fn unknown_gap_and_future_versions_are_refused_without_pending_changes() {
    let dir = tempfile::tempdir().unwrap();
    // Two unused slots and a future version are still refused if recorded.
    for version in [34_i64, 44, i64::MAX] {
        for applied in [1, EmbeddedMigrations::migrations().len()] {
            let path = dir
                .path()
                .join(format!("unknown-{version}-{applied}.sqlite"));
            let pool = connect(&path).await;
            prefix(applied).run(&pool).await.unwrap();
            insert_peer(&pool).await;
            sqlx::query("INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) VALUES (?, 'unrecognized', TRUE, X'00', 0)")
                .bind(version)
                .execute(&pool)
                .await
                .unwrap();
            let before_schema = schema(&pool).await;
            let before_ledger = ledger(&pool).await;
            pool.close().await;

            let err =
                match SqliteStorage::open_with_migrations_dir(path.to_str().unwrap(), None).await {
                    Ok(db) => {
                        db.pool().close().await;
                        panic!("unknown version {version} must refuse startup");
                    }
                    Err(err) => err,
                };
            assert!(
                matches!(err, StorageError::Migration(MigrateError::VersionMissing(v)) if v == version)
            );
            assert!(err.to_string().contains(&version.to_string()));
            let pool = connect(&path).await;
            assert_eq!(schema(&pool).await, before_schema);
            assert_eq!(ledger(&pool).await, before_ledger);
            assert_peer(&pool).await;
            pool.close().await;
        }
    }
}

#[tokio::test]
async fn changed_applied_checksum_is_refused_before_any_pending_migration() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("checksum.sqlite");
    let pool = connect(&path).await;
    prefix(1).run(&pool).await.unwrap();
    insert_peer(&pool).await;
    sqlx::query("UPDATE _sqlx_migrations SET checksum = X'00' WHERE version = 1")
        .execute(&pool)
        .await
        .unwrap();
    let before_schema = schema(&pool).await;
    let before_ledger = ledger(&pool).await;
    pool.close().await;
    let result = SqliteStorage::open_with_migrations_dir(path.to_str().unwrap(), None).await;
    assert!(matches!(
        result,
        Err(StorageError::Migration(MigrateError::VersionMismatch(1)))
    ));
    let pool = connect(&path).await;
    assert_eq!(schema(&pool).await, before_schema);
    assert_eq!(ledger(&pool).await, before_ledger);
    assert_peer(&pool).await;
    pool.close().await;
}

#[tokio::test]
async fn each_failed_migration_preserves_previous_schema_rows_and_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let source = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/migrations"));
    let migrations = EmbeddedMigrations::migrations();
    for (index, migration) in migrations.iter().enumerate() {
        let external = dir.path().join(format!("migrations-{}", migration.version));
        std::fs::create_dir(&external).unwrap();
        for entry in std::fs::read_dir(source).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_file()
                && entry.path().extension().is_some_and(|e| e == "sql")
            {
                let name = entry.file_name();
                let name_str = name.to_str().unwrap();
                let version: i64 = name_str.split('_').next().unwrap().parse().unwrap();
                if version == migration.version {
                    // Fail after real DDL and a data write, never before them.
                    let sql = format!("{}\nCREATE TABLE rollback_probe (id INTEGER);\nUPDATE peers SET display_name = 'changed';\nINSERT INTO absent_failure_target VALUES (1);", migration.sql);
                    std::fs::write(external.join(name), sql).unwrap();
                } else {
                    std::fs::copy(entry.path(), external.join(name)).unwrap();
                }
            }
        }
        let path = dir
            .path()
            .join(format!("failed-{}.sqlite", migration.version));
        let pool = connect(&path).await;
        prefix(index).run(&pool).await.unwrap();
        if index > 0 {
            insert_peer(&pool).await;
        }
        let before_schema = schema(&pool).await;
        let before_ledger = ledger(&pool).await;
        pool.close().await;
        let result =
            SqliteStorage::open_with_migrations_dir(path.to_str().unwrap(), Some(&external)).await;
        assert!(result
            .as_ref()
            .err()
            .unwrap()
            .to_string()
            .contains("absent_failure_target"));
        assert!(
            matches!(result, Err(StorageError::Migration(MigrateError::ExecuteMigration(_, v))) if v == migration.version),
            "migration {} must fail at injected SQL",
            migration.version
        );
        let pool = connect(&path).await;
        assert_eq!(
            schema(&pool).await,
            before_schema,
            "migration {}",
            migration.version
        );
        assert_eq!(
            ledger(&pool).await,
            before_ledger,
            "migration {}",
            migration.version
        );
        if index > 0 {
            assert_peer(&pool).await;
        }
        pool.close().await;
        // A clean retry proves failure neither poisoned nor advanced the schema.
        let retried = SqliteStorage::open_with_migrations_dir(path.to_str().unwrap(), None)
            .await
            .unwrap();
        assert_eq!(ledger(retried.pool()).await.len(), migrations.len());
        retried.pool().close().await;
    }
}

#[tokio::test]
async fn calendar_delivery_unknown_admission_uniquely_fences_terminal_message_payment() {
    for payment in ["refused", "settled"] {
        let db = SqliteStorage::in_memory().await.unwrap();
        sqlx::query("INSERT INTO calendar_events (id, organizer, title, start_ms, end_ms, tz, attendees_json) VALUES ('fenced', 'organizer', 'Admission fence', 1000, 2000, 'UTC', '[]')")
            .execute(db.pool()).await.unwrap();
        let mut first = crate::CalendarDeliveryRecord {
            id: "first".into(),
            event_id: "fenced".into(),
            recipient: "peer".into(),
            payment: payment.into(),
            payment_hash: None,
            admission_hash: Some("admission-hash".into()),
            admission_state: "unknown".into(),
            admission_msat: 1000,
            amount_msat: if payment == "settled" { 1000 } else { 0 },
            message_id: None,
            delivered: false,
            dispatching: false,
            created_at_ms: 0,
            attempt_order: 0,
        };
        db.store_calendar_delivery(&first).await.unwrap();
        for message_unknown in [false, true] {
            let mut second = first.clone();
            second.id = "second".into();
            if message_unknown {
                second.payment = "unknown".into();
                second.admission_state = "none".into();
                second.admission_hash = None;
                second.admission_msat = 0;
            }
            let error = db.store_calendar_delivery(&second).await.unwrap_err();
            assert!(matches!(error, StorageError::Database(sqlx::Error::Database(ref cause))
                if cause.is_unique_violation()), "{error}");
            assert_eq!(db.list_calendar_deliveries("fenced").await.unwrap().len(), 1);
        }
        // Resolving the admission releases the index fence for a fresh intent.
        first.admission_state = "settled".into();
        db.store_calendar_delivery(&first).await.unwrap();
        first.id = "second".into();
        first.payment = "unknown".into();
        db.store_calendar_delivery(&first).await.unwrap();
        assert_eq!(db.list_calendar_deliveries("fenced").await.unwrap().len(), 2);
    }
}

#[tokio::test]
async fn calendar_delivery_attempt_order_ignores_dispatch_timestamps() {
    let db = SqliteStorage::in_memory().await.unwrap();
    sqlx::query("INSERT INTO calendar_events (id, organizer, title, start_ms, end_ms, tz, attendees_json) VALUES ('ordered', 'organizer', 'Ordering', 1000, 2000, 'UTC', '[]')")
        .execute(db.pool()).await.unwrap();
    let mut first = crate::CalendarDeliveryRecord {
        id: "z-first".into(),
        event_id: "ordered".into(),
        recipient: "peer".into(),
        payment: "settled".into(),
        payment_hash: None,
        admission_hash: None,
        admission_state: "none".into(),
        admission_msat: 0,
        amount_msat: 1000,
        message_id: Some("first-envelope".into()),
        delivered: false,
        dispatching: false,
        created_at_ms: 2000,
        attempt_order: 0,
    };
    db.store_calendar_delivery(&first).await.unwrap();
    let mut second = first.clone();
    second.id = "a-second".into();
    second.message_id = Some("second-envelope".into());
    second.created_at_ms = 1000;
    db.store_calendar_delivery(&second).await.unwrap();
    for timestamp in [1000, 3000] {
        first.created_at_ms = timestamp;
        first.dispatching = true;
        db.store_calendar_delivery(&first).await.unwrap();
        let rows = db.list_calendar_deliveries("ordered").await.unwrap();
        assert_eq!(
            rows.iter().map(|row| row.id.as_str()).collect::<Vec<_>>(),
            vec!["z-first", "a-second"]
        );
    }
    // Legacy/default orders can tie. The ID makes selection deterministic.
    sqlx::query("UPDATE calendar_deliveries SET attempt_order = 0 WHERE event_id = 'ordered'")
        .execute(db.pool()).await.unwrap();
    let rows = db.list_calendar_deliveries("ordered").await.unwrap();
    assert_eq!(rows.iter().map(|row| row.id.as_str()).collect::<Vec<_>>(), vec!["a-second", "z-first"]);

}
