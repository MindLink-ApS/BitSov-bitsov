//! Durable payment-attempt reconciliation, not a recipient admission grant.
//! Written before dispatch. Only recipient settlement can authorize admission.
use crate::{error::ApiError, state::AppState};
use konsensus_core::{NodeId, UkmEnvelope};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

/// Original context for the N2 settlement notification, never admission authority.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct ReadmissionSettlement {
    pub budget_msat: Option<u64>,
    #[serde(default)]
    pub reported: bool,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Attempt {
    /// False proves the operation-journal handshake has not reached dispatch.
    /// Legacy journals remain conservatively dispatched.
    #[serde(default = "legacy_proof_delivered")]
    pub dispatch_started: bool,
    #[serde(default)]
    pub previous_attempt: Option<Box<Attempt>>,
    #[serde(default)]
    pub operation: Option<crate::spend_budget::OperationReservationLink>,
    #[serde(default)]
    pub max_routing_fee_msat: Option<u64>,
    pub payment_hash: String,
    pub amount_msat: u64,
    pub quote: Option<(u16, u64)>,
    pub envelope: Option<UkmEnvelope>,
    #[serde(default)]
    pub settled_at_unix: Option<u64>,
    #[serde(default)]
    pub original_reservation: Option<crate::spend_budget::Reservation>,
    #[serde(default)]
    pub message_may_have_dispatched: bool,
    #[serde(default)]
    pub readmission: Option<ReadmissionSettlement>,
    /// Whether the proof in `envelope` may have gone out. A journal written
    /// before this field existed counts as delivered: its proof may have been
    /// consumed, so it is never re-sent on a replacement connection.
    #[serde(default = "legacy_proof_delivered")]
    pub proof_delivered: bool,
}
fn legacy_proof_delivered() -> bool {
    true
}
fn error(e: impl std::fmt::Display) -> ApiError {
    ApiError::Storage(format!("admission journal: {e}"))
}
fn directory(state: &AppState) -> Option<std::path::PathBuf> {
    state
        .data_dir
        .as_ref()
        .map(|p| p.join("admission-attempts"))
}
pub(super) fn load(state: &AppState, peer: &NodeId) -> Result<Option<Attempt>, ApiError> {
    let Some(dir) = directory(state) else {
        return Ok(None);
    };
    match fs::read(dir.join(peer.to_hex())) {
        Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(error),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(error(e)),
    }
}
/// What the journal says of admissions paid with `payment_hash`, to anybody. A
/// file that cannot be read is an error: it may be the one.
pub(super) fn sent(state: &AppState, payment_hash: &str) -> Result<Vec<crate::handlers::payments::once::Sent>, ApiError> {
    use crate::handlers::payments::once::Sent;
    let sent = |a: &Attempt| if a.settled_at_unix.is_some() { Sent::Settled } else { Sent::Open };
    let attempts = directory(state).map_or(Ok(Vec::new()), |dir| dispatched_in(&dir))?;
    Ok(attempts.iter().filter(|a| a.payment_hash == payment_hash).map(sent).collect())
}

/// The payment hash of every admission on record that was sent.
pub(super) fn hashes(state: &AppState) -> Result<Vec<String>, ApiError> {
    let attempts = directory(state).map_or(Ok(Vec::new()), |dir| dispatched_in(&dir))?;
    Ok(attempts.into_iter().map(|a| a.payment_hash).collect())
}

/// The file is named after the peer: the owner can see which one it is.
fn named(file: &fs::DirEntry, e: &dyn std::fmt::Display) -> ApiError {
    error(format!("{}: {e}", file.file_name().to_string_lossy()))
}

/// Every attempt that was dispatched, those behind the latest one too.
fn dispatched_in(dir: &Path) -> Result<Vec<Attempt>, ApiError> {
    let files = match fs::read_dir(dir) {
        Ok(files) => files,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(error(e)),
    };
    let mut attempts = Vec::new();
    for file in files {
        let file = file.map_err(error)?;
        // Unfinished writes start with a dot; the finished ones are peers.
        if file.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let bytes = match fs::read(file.path()) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(named(&file, &e)),
        };
        let mut attempt = Some(serde_json::from_slice::<Attempt>(&bytes).map_err(|e| named(&file, &e))?);
        while let Some(mut a) = attempt {
            attempt = a.previous_attempt.take().map(|a| *a);
            if a.dispatch_started {
                attempts.push(a);
            }
        }
    }
    Ok(attempts)
}
fn sync_dir(dir: &Path) -> Result<(), ApiError> {
    // `Path::new("konsensus.toml").parent()` is the empty path. Opening it
    // fails with os error 2; treat it as the current directory.
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    fs::File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(error)
}
pub(super) fn save(state: &AppState, peer: &NodeId, attempt: &Attempt) -> Result<(), ApiError> {
    let Some(dir) = directory(state) else {
        return Ok(());
    }; // ephemeral test states
    save_in(&dir, peer, attempt)
}

/// Persist `attempt` under `dir` (normally `<data_dir>/admission-attempts`).
fn save_in(dir: &Path, peer: &NodeId, attempt: &Attempt) -> Result<(), ApiError> {
    fs::create_dir_all(dir).map_err(error)?;
    if let Some(parent) = dir.parent() {
        sync_dir(parent)?;
    }
    write_whole(dir, &peer.to_hex(), &serde_json::to_vec(attempt).map_err(error)?)
}

/// Put `bytes` in the place of the file `name` in `dir`: all of them or none.
pub(crate) fn write_whole(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), ApiError> {
    let tmp = dir.join(format!(".{}", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp).map_err(error)?;
        file.write_all(bytes).map_err(error)?;
        file.sync_all().map_err(error)?;
        fs::rename(&tmp, dir.join(name)).map_err(error)?;
        sync_dir(dir)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
pub(super) fn clear(state: &AppState, peer: &NodeId) -> Result<(), ApiError> {
    let Some(dir) = directory(state) else {
        return Ok(());
    };
    match fs::remove_file(dir.join(peer.to_hex())) {
        Ok(()) => sync_dir(&dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(error(e)),
    }
}

/// Resolve a positively failed attempt before removing its recovery identity.
pub(super) fn clear_failed(state: &AppState, peer: &NodeId) -> Result<(), ApiError> {
    if let Some(attempt) = load(state, peer)? {
        if !attempt.message_may_have_dispatched {
            if let (Some(service), Some(original)) = (&state.pairing, &attempt.original_reservation) {
                service.resolve_spend(original, &peer.to_hex(), 0);
            }
        }
    }
    clear(state, peer)
}


/// Remove only the exact known-undispatched guard, restoring any earlier record.
/// Persisted intent makes cancellation/process death during the async operation
/// write recoverable too; a legacy or possibly-dispatched attempt is untouched.
pub(super) fn undo_undispatched(state: &AppState, peer: &NodeId, hash: &str) -> Result<bool, ApiError> {
    let Some(attempt) = load(state, peer)? else { return Ok(false); };
    if attempt.payment_hash != hash || attempt.dispatch_started { return Ok(false); }
    if let (Some(service), Some(original)) = (&state.pairing, &attempt.original_reservation) {
        service.try_resolve_spend(original, &peer.to_hex(), 0).map_err(error)?;
    }
    match attempt.previous_attempt {
        Some(previous) => save(state, peer, &previous)?,
        None => clear(state, peer)?,
    }
    Ok(true)
}

/// Checkpoint positive non-dispatch before any cancellable operation-store await.
pub(super) fn mark_undispatched(state: &AppState, peer: &NodeId, hash: &str) -> Result<(), ApiError> {
    if let Some(mut attempt) = load(state, peer)? {
        if attempt.payment_hash == hash {
            attempt.dispatch_started = false;
            save(state, peer, &attempt)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod relative_config_tests {
    use super::*;
    use konsensus_core::NodeId;
    use std::env;

    fn sample_attempt() -> Attempt {
        Attempt {
            dispatch_started: false,
            previous_attempt: None,
            operation: None,
            max_routing_fee_msat: None,
            payment_hash: "ab".repeat(32),
            amount_msat: 1_000,
            quote: None,
            envelope: None,
            settled_at_unix: None,
            original_reservation: None,
            message_may_have_dispatched: false,
            readmission: None,
            proof_delivered: false,
        }
    }

    /// Admissions that were sent are found, an earlier one behind the latest too;
    /// one that never was is not, and a file that cannot be read is no "nothing
    /// found".
    #[test]
    fn sent_admissions_are_found_in_the_journal() {
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("admission-attempts");
        let found = || dispatched_in(&journal).map(|all| all.into_iter().map(|a| a.payment_hash).collect::<Vec<_>>());
        assert!(found().unwrap().is_empty());
        let peer = |n: u8| NodeId::from_hex(&hex::encode([n; 32])).unwrap();
        save_in(&journal, &peer(1), &sample_attempt()).unwrap();
        assert!(found().unwrap().is_empty(), "not sent");
        let open = Attempt { dispatch_started: true, ..sample_attempt() };
        let later = Attempt { payment_hash: "cd".repeat(32), previous_attempt: Some(Box::new(open)), ..sample_attempt() };
        save_in(&journal, &peer(2), &later).unwrap();
        assert_eq!(found().unwrap(), ["ab".repeat(32)]);
        std::fs::write(journal.join(peer(3).to_hex()), b"half").unwrap();
        assert!(found().is_err());
    }

    #[test]
    fn empty_parent_syncs_as_cwd() {
        sync_dir(Path::new("")).expect("empty path must mean the current directory");
    }

    /// Pilot bug: `konsensus start --config konsensus.toml` → empty parent →
    /// journal save failed with os error 2. With cwd set to a temp data dir and
    /// a relative config name, absolute resolution + empty-parent sync must let
    /// an admission journal save and reload.
    #[test]
    fn relative_config_path_can_save_admission_journal() {
        let tmp = tempfile::tempdir().unwrap();
        let prev = env::current_dir().unwrap();
        env::set_current_dir(tmp.path()).unwrap();

        let result = (|| -> Result<(), Box<dyn std::error::Error>> {
            std::fs::write("konsensus.toml", "# relative\n")?;
            let relative = Path::new("konsensus.toml");
            assert!(
                relative.parent().is_some_and(|p| p.as_os_str().is_empty()),
                "bare relative config must have an empty parent"
            );

            // Absolute join (startup does canonicalize-or-join the same way).
            let absolute = env::current_dir()?.join(relative);
            let data_dir = absolute
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| std::path::PathBuf::from("."));
            assert!(data_dir.is_absolute());
            assert_eq!(
                data_dir.canonicalize()?,
                tmp.path().canonicalize()?
            );

            let peer = NodeId::from_bytes([9; 32]);
            let dir = data_dir.join("admission-attempts");
            save_in(&dir, &peer, &sample_attempt())?;
            let bytes = std::fs::read(dir.join(peer.to_hex()))?;
            let loaded: Attempt = serde_json::from_slice(&bytes)?;
            assert_eq!(loaded.payment_hash, "ab".repeat(32));
            assert_eq!(loaded.amount_msat, 1_000);

            // Defense in depth: even the bare empty parent must fsync.
            sync_dir(relative.parent().unwrap())?;
            Ok(())
        })();

        env::set_current_dir(prev).unwrap();
        result.expect("relative config journal save");
    }
}
