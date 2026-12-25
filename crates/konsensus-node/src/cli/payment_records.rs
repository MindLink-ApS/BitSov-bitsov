//! `konsensus repair payment-records` — the way out when a record of an earlier
//! payment cannot be read and the box pays no invoice because of it.
use std::path::Path;

use anyhow::{Context, Result};
use konsensus_api::handlers::payments::damaged::{self, DamagedPayment, NewInvoices};
use konsensus_storage::{LedgerIndex, Storage};

pub async fn cmd_payment_records(
    config_path: &Path,
    mnemonic_password: Option<&str>,
    retire: Option<&str>,
    confirm: bool,
) -> Result<()> {
    let (config, identity) = crate::whitelist_cmd::open_identity(config_path, mnemonic_password)?;
    let storage = crate::whitelist_cmd::open_storage(&config, &identity).await?;
    println!("{}", payment_records(storage.as_ref(), &identity.node_id().to_hex(), retire, confirm).await?);
    Ok(())
}

async fn payment_records(storage: &dyn Storage, me: &str, retire: Option<&str>, confirm: bool) -> Result<String> {
    let rows = damaged::list(storage, me).await.context("the payment records could not be read at all")?;
    let Some(id) = retire else {
        let mut more = String::new();
        match storage.payment_index().await? {
            LedgerIndex::Whole => {}
            LedgerIndex::Damaged => more.push_str(
                "\n\nThe index of the payment records is damaged. Repair it before you pay more invoices.",
            ),
            LedgerIndex::Disagrees => more.push_str(
                "\n\nThe payment records and their index do not agree, and nobody can tell which of them is \
                 right: the box could overlook a record. Do not repair the index: that keeps only what the \
                 records say.",
            ),
        }
        let some = "\n\nNew payment records cannot be written everywhere, because the database is damaged where \
                    they go. Some invoices cannot be paid until the database is repaired.";
        let tried = match damaged::new_invoices(storage).await {
            Ok(NewInvoices::All) => damaged::write_down(storage).await.map(|()| ""),
            Ok(NewInvoices::Some) => Ok(some),
            Ok(NewInvoices::None) => Ok(
                "\n\nNew payment records cannot be written, because the database is damaged where they go. \
                 No invoice can be paid until the database is repaired.",
            ),
            Err(error) => Err(error),
        };
        match tried {
            Ok(said) => more.push_str(said),
            Err(error) if error.is_corrupt_page() => more.push_str(some),
            Err(error) => more.push_str(&format!(
                "\n\nNew payment records cannot be written now. While that is so, no invoice can be paid. \
                 Look at the disk first. The reason: {error}"
            )),
        }
        if !more.is_empty() {
            more.push_str("\n\ndocs/v2/OWNER-APPROVALS.md says what can be done.");
        }
        if rows.is_empty() {
            return Ok(format!("Every payment record can be read.{more}"));
        }
        let shown: Vec<_> = rows.iter().map(describe).collect();
        return Ok(format!(
            "{} payment record(s) cannot be read:\n\n{}\n\nAsk each recipient whether they were paid. \
             A record that cannot be repaired can be retired:\n  \
             konsensus repair payment-records --retire <ID> --confirm{more}",
            rows.len(),
            shown.join("\n\n")
        ));
    };
    let row = rows.iter().find(|row| row.operation_id == id).with_context(|| {
        format!("no damaged payment record has the id {id}. One that can be read is not retired. Nothing was changed")
    })?;
    if !confirm {
        anyhow::bail!(
            "{}\n\nOnce this record is retired the box may pay its invoice a second time. \
             Run it again with --confirm. Nothing was changed",
            describe(row)
        );
    }
    anyhow::ensure!(damaged::retire(storage, me, id).await?, "the record is gone. Nothing was changed");
    let left = damaged::list(storage, me).await?.len();
    Ok(format!(
        "Retired: {id}. Nothing of it is deleted. {}",
        if left == 0 { "Every other payment record can be read.".into() } else { format!("{left} more cannot be read.") }
    ))
}

fn describe(row: &DamagedPayment) -> String {
    let date = row.created_at.and_then(chrono::DateTime::from_timestamp_millis);
    format!(
        "  id:      {}\n  date:    {}\n  amount:  {}\n  invoice: {}",
        row.operation_id,
        date.map_or("cannot be read".into(), |date| date.format("%Y-%m-%d %H:%M UTC").to_string()),
        row.amount_msat.map_or("cannot be read".into(), |msat| format!("{} sat", msat.div_ceil(1_000))),
        row.payment_hash.as_deref().unwrap_or("cannot be read"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use konsensus_storage::{ChannelOpenOperation, SqliteStorage};

    /// Shown with what is left of it, retired only when that is confirmed, and one
    /// that can be read is never touched.
    #[tokio::test]
    async fn a_damaged_payment_record_is_shown_and_retired() {
        let storage = SqliteStorage::in_memory().await.unwrap();
        for id in ["pay:owner:good", "pay:owner:bad"] {
            let hash = "ab".repeat(32);
            let request = serde_json::json!({"payment_hash": hash}).to_string().into_bytes();
            let mut op = ChannelOpenOperation::pending(id.into(), "digest".into(), request);
            op.created_at = 1_766_000_000_000;
            assert!(storage.insert_channel_open_operation(&op).await.unwrap());
        }
        assert_eq!(payment_records(&storage, "me", None, false).await.unwrap(), "Every payment record can be read.");
        sqlx::query("UPDATE channel_open_operations SET last_error = CAST(X'FF' AS TEXT) WHERE operation_id = 'pay:owner:bad'")
            .execute(storage.pool()).await.unwrap();

        let shown = payment_records(&storage, "me", None, false).await.unwrap();
        for words in ["1 payment record(s)", "pay:owner:bad", "2025-12-17 19:33 UTC", &"ab".repeat(32), "--retire <ID> --confirm"] {
            assert!(shown.contains(words), "{words}: {shown}");
        }
        assert!(!shown.contains("pay:owner:good"), "{shown}");

        let asked = payment_records(&storage, "me", Some("pay:owner:bad"), false).await.unwrap_err().to_string();
        assert!(asked.contains("--confirm") && asked.contains("second time"), "{asked}");
        assert_eq!(damaged::list(&storage, "me").await.unwrap().len(), 1, "nothing is done unconfirmed");
        for id in ["pay:owner:good", "pay:owner:none"] {
            assert!(payment_records(&storage, "me", Some(id), true).await.is_err(), "{id}");
        }
        assert_eq!(storage.get_channel_open_operation("pay:owner:good").await.unwrap().unwrap().request_hash, "digest");

        let done = payment_records(&storage, "me", Some("pay:owner:bad"), true).await.unwrap();
        assert!(done.contains("Every other payment record can be read"), "{done}");
        assert_eq!(payment_records(&storage, "me", None, false).await.unwrap(), "Every payment record can be read.");

        // The id itself is damaged: it is shown so that it can be typed.
        sqlx::query("UPDATE channel_open_operations SET operation_id = CAST(X'7061793aff62' AS TEXT) WHERE operation_id = 'pay:owner:good'")
            .execute(storage.pool()).await.unwrap();
        let shown = payment_records(&storage, "me", None, false).await.unwrap();
        assert!(shown.contains("hex:7061793aff62") && shown.contains(&"ab".repeat(32)), "{shown}");
        let done = payment_records(&storage, "me", Some("hex:7061793aff62"), true).await.unwrap();
        assert!(done.contains("Every other payment record can be read"), "{done}");
        assert_eq!(payment_records(&storage, "me", None, false).await.unwrap(), "Every payment record can be read.");
    }

    /// A box with one claim. `change` spoils the page of `kind` that holds it: 10 is a
    /// page of the index, 13 one of the rows.
    async fn shown_after(kind: u8, change: impl Fn(&mut [u8])) -> String {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("box.db");
        let storage = SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
        let op = ChannelOpenOperation::pending("invoice:one".into(), String::new(), Vec::new());
        assert!(storage.insert_channel_open_operation(&op).await.unwrap());
        assert_eq!(payment_records(&storage, "me", None, false).await.unwrap(), "Every payment record can be read.");
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(storage.pool()).await.unwrap();
        storage.pool().close().await;
        let mut bytes = std::fs::read(&path).unwrap();
        let holds = |page: &[u8]| page.windows(11).any(|w| w == b"invoice:one");
        change(bytes.chunks_mut(4_096).find(|page| page[0] == kind && holds(page)).unwrap());
        std::fs::write(&path, bytes).unwrap();
        let storage = SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
        payment_records(&storage, "me", None, false).await.unwrap()
    }

    /// The index over the records is damaged and the records are whole: that is said,
    /// with where to read how it is repaired.
    #[tokio::test]
    async fn a_damaged_index_is_named() {
        let shown = shown_after(10, |page| page[..100].fill(0)).await;
        for words in ["The index", "is damaged", "OWNER-APPROVALS.md"] {
            assert!(shown.contains(words), "{words}: {shown}");
        }
    }

    /// An id that is changed in the index or in its row, which the database does not
    /// notice: nobody can tell which of them is right, and the repair keeps the row.
    #[tokio::test]
    async fn an_index_that_says_something_else_is_not_to_be_repaired() {
        let change = |page: &mut [u8]| {
            let at = page.windows(11).position(|w| w == b"invoice:one").unwrap();
            page[at + 10] ^= 1;
        };
        for kind in [10, 13] {
            let shown = shown_after(kind, change).await;
            for words in ["do not agree", "Do not repair", "OWNER-APPROVALS.md"] {
                assert!(shown.contains(words), "{kind}: {words}: {shown}");
            }
        }
    }

    /// Everything can be read, and nothing can be written any more.
    #[tokio::test]
    async fn a_disk_that_takes_no_writes_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("box.db");
        let storage = SqliteStorage::open(path.to_str().unwrap()).await.unwrap();
        let op = ChannelOpenOperation::pending("invoice:one".into(), String::new(), Vec::new());
        assert!(storage.insert_channel_open_operation(&op).await.unwrap());
        for _ in 0..2 {
            assert_eq!(payment_records(&storage, "me", None, false).await.unwrap(), "Every payment record can be read.");
        }
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM channel_open_operations").fetch_one(storage.pool()).await.unwrap();
        assert_eq!(rows, 1);
        stop_writes(&path);
        let shown = payment_records(&storage, "me", None, false).await.unwrap();
        for words in ["New payment records cannot be written", "no invoice can be paid", "OWNER-APPROVALS.md"] {
            assert!(shown.contains(words), "{words}: {shown}");
        }
    }

    /// From now on the disk refuses every write to the database at `path`, as one does that
    /// went read-only under a running box: what is open can still be read.
    fn stop_writes(path: &std::path::Path) {
        use std::os::fd::{AsRawFd as _, BorrowedFd};
        use std::os::unix::fs::MetadataExt as _;
        let log = std::fs::File::open(format!("{}-wal", path.display())).unwrap();
        let is = log.metadata().map(|m| (m.dev(), m.ino())).unwrap();
        let mut stopped = 0;
        for fd in (0..4_096).filter(|fd| *fd != log.as_raw_fd()) {
            // SAFETY: only looked at, and one that is not open is an error.
            if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
                continue;
            }
            let Ok(open) = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned() else { continue };
            if std::fs::File::from(open).metadata().is_ok_and(|m| (m.dev(), m.ino()) == is) {
                // SAFETY: both are open, and this file belongs to this test alone.
                assert!(unsafe { libc::dup2(log.as_raw_fd(), fd) } >= 0);
                stopped += 1;
            }
        }
        assert!(stopped > 0);
    }

    /// The rows that are there can lie elsewhere: what is said is that none can be
    /// added, and not that the index is damaged.
    #[tokio::test]
    async fn a_place_for_new_records_that_is_damaged_is_named() {
        let shown = shown_after(13, |page| page[..100].fill(0)).await;
        for words in ["New payment records cannot be written", "No invoice can be paid", "OWNER-APPROVALS.md"] {
            assert!(shown.contains(words), "{words}: {shown}");
        }
        assert!(!shown.contains("The index"), "{shown}");
    }
}
