//! The LDK sqlite store written by an earlier release must open unchanged.
//!
//! `fixtures/sqlite_3_45_0/ldk_node_data.sqlite` was written through
//! `ldk_node::io::sqlite_store::SqliteStore` with the file and table names the
//! node builder uses, while the build still bundled SQLite 3.45.0 (rusqlite
//! 0.31). Channel manager, monitors and payment records all live in this one
//! table, so a store that cannot read it would lose channel state.

use ldk_node::io::sqlite_store::{SqliteStore, KV_TABLE_NAME, SQLITE_DB_FILE_NAME};
use ldk_node::lightning::util::persist::KVStoreSync;
use std::path::Path;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/sqlite_3_45_0/ldk_node_data.sqlite"
);
const MON_A: &str = "0101010101010101010101010101010101010101010101010101010101010101_0";
const MON_B: &str = "0202020202020202020202020202020202020202020202020202020202020202_1";

/// The deterministic payload the fixture writer stored for each seed.
fn blob(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + seed as usize * 7) % 251) as u8).collect()
}

fn open(dir: &Path) -> SqliteStore {
    SqliteStore::new(
        dir.to_path_buf(),
        Some(SQLITE_DB_FILE_NAME.to_string()),
        Some(KV_TABLE_NAME.to_string()),
    )
    .expect("the store written by the previous release must open")
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

fn assert_released_records(store: &SqliteStore) {
    // The manager was overwritten once; only the second write may be visible.
    assert_eq!(store.read("", "", "manager").unwrap(), blob(7, 9100));
    assert_eq!(store.read("monitors", "", MON_A).unwrap(), blob(2, 20000));
    assert_eq!(store.read("monitors", "", MON_B).unwrap(), blob(3, 300));
    assert_eq!(store.read("payments", "", "a1").unwrap(), blob(4, 64));
    assert_eq!(store.read("monitor_updates", MON_A, "7").unwrap(), blob(6, 512));
    let removed = store.read("payments", "", "removed").unwrap_err();
    assert_eq!(removed.kind(), ldk_node::lightning::io::ErrorKind::NotFound);
    assert_eq!(
        sorted(store.list("monitors", "").unwrap()),
        vec![MON_A.to_string(), MON_B.to_string()]
    );
    assert_eq!(store.list("payments", "").unwrap(), vec!["a1".to_string()]);
    assert_eq!(store.list("monitor_updates", MON_A).unwrap(), vec!["7".to_string()]);
}

fn user_version_and_integrity(path: &Path) -> (i64, String) {
    let conn = rusqlite::Connection::open(path).unwrap();
    let version = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    let check = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    (version, check)
}

#[test]
fn ldk_store_written_by_previous_release_reads_back_every_record() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join(SQLITE_DB_FILE_NAME);
    std::fs::copy(FIXTURE, &db).unwrap();
    assert_eq!(user_version_and_integrity(&db), (2, "ok".to_string()));

    let store = open(dir.path());
    assert_released_records(&store);

    // New writes land next to the old rows and survive a reopen.
    store.write("monitors", "", MON_B, blob(8, 4000)).unwrap();
    store.write("payments", "", "a2", blob(9, 64)).unwrap();
    store.remove("payments", "", "a1", false).unwrap();
    drop(store);

    let store = open(dir.path());
    assert_eq!(store.read("", "", "manager").unwrap(), blob(7, 9100));
    assert_eq!(store.read("monitors", "", MON_A).unwrap(), blob(2, 20000));
    assert_eq!(store.read("monitors", "", MON_B).unwrap(), blob(8, 4000));
    assert_eq!(store.list("payments", "").unwrap(), vec!["a2".to_string()]);
    drop(store);
    // Opening must not bump the schema version or damage the file.
    assert_eq!(user_version_and_integrity(&db), (2, "ok".to_string()));
}

#[test]
fn bundled_sqlite_carries_the_rustsec_2026_0459_fix() {
    // RUSTSEC-2026-0459 is fixed in SQLite 3.54.0 (libsqlite3-sys 0.39). The LDK
    // store links the same bundled SQLite; fail if an older one returns.
    assert!(
        rusqlite::version_number() >= 3_054_000,
        "bundled SQLite {} predates the 3.54.0 fix",
        rusqlite::version()
    );
}
