// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::ops::Deref;

use bitcoin::{Transaction, Txid};
use lightning::chain::chaininterface::BroadcasterInterface;
use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, Mutex, MutexGuard};
use tokio::time::Instant;

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

struct PermitState {
    cancelled: bool,
    /// Unix second when retries must stop. This is the start of the quiet window.
    quiet_at: u64,
    inflight: usize,
    /// A submission ended (or was dropped) after a release had cancelled this
    /// spend, so the absence lookup behind that release may be stale. The next
    /// release is refused once and consumes this flag.
    ambiguous: bool,
    /// A release gave up waiting while a submission was still in flight. That
    /// submission makes the outcome ambiguous when it ends.
    overlapped: bool,
}

/// In-memory stop for one reserved spend. The retry loop checks it before and
/// after every submission. Release waits until no submission is in flight.
pub(crate) struct LocalSpendPermit {
    state: StdMutex<PermitState>,
    idle: Condvar,
}

impl LocalSpendPermit {
    fn new(quiet_at: u64) -> Arc<Self> {
        Arc::new(Self {
            state: StdMutex::new(PermitState {
                cancelled: false,
                quiet_at,
                inflight: 0,
                ambiguous: false,
                overlapped: false,
            }),
            idle: Condvar::new(),
        })
    }

    fn allows(&self, at: u64) -> bool {
        let state = self.state.lock().unwrap();
        !state.cancelled && at < state.quiet_at
    }

    fn set_quiet_at(&self, quiet_at: u64) {
        let mut state = self.state.lock().unwrap();
        if !state.cancelled {
            state.quiet_at = quiet_at;
        }
    }

    /// A new reservation of this txid. A cancel, ambiguity or overlap left by
    /// an earlier, released reservation does not apply to it. `inflight` is
    /// kept: a call that is still running must still be waited for.
    fn reopen(&self, quiet_at: u64) {
        let mut state = self.state.lock().unwrap();
        state.cancelled = false;
        state.ambiguous = false;
        state.overlapped = false;
        state.quiet_at = quiet_at;
    }

    /// Mark a submission as started. `None` means the caller must not send.
    fn begin(self: &Arc<Self>) -> Option<SubmissionGuard> {
        let mut state = self.state.lock().unwrap();
        if state.cancelled || unix_now() >= state.quiet_at {
            return None;
        }
        state.inflight += 1;
        Some(SubmissionGuard {
            submission: Some(Arc::new(Submission {
                permit: Arc::clone(self),
                returned: std::sync::atomic::AtomicBool::new(false),
            })),
        })
    }

    /// End one submission. `dropped` means the caller stopped waiting before
    /// the call returned, so its outcome is unknown.
    fn end(&self, dropped: bool) {
        let mut state = self.state.lock().unwrap();
        state.inflight = state.inflight.saturating_sub(1);
        // Only an overlap with a release makes the outcome ambiguous. Reaching
        // the quiet window just stops further retries: the release comes a
        // full quiet hour later.
        if state.cancelled || state.overlapped || dropped {
            state.ambiguous = true;
        }
        if state.inflight == 0 {
            state.overlapped = false;
            self.idle.notify_all();
        }
    }

    /// `keep_stopped` keeps the permit cancelled even when the wait gives up.
    fn cancel_and_wait(&self, timeout: Duration, keep_stopped: bool) -> Result<(), ReleaseRefused> {
        let mut state = self.state.lock().unwrap();
        state.cancelled = true;
        let started = std::time::Instant::now();
        while state.inflight > 0 {
            let remaining = timeout.saturating_sub(started.elapsed());
            if !remaining.is_zero() {
                state = self.idle.wait_timeout(state, remaining).unwrap().0;
                continue;
            }
            // Still in flight. The reservation stays, so retries resume; the
            // late submission marks the next release ambiguous when it ends.
            state.overlapped = true;
            if !state.ambiguous && !keep_stopped {
                state.cancelled = false;
            }
            return Err(ReleaseRefused::InFlight);
        }
        if state.ambiguous {
            // This refusal is the one the ambiguity asked for. A later release
            // follows a lookup made after every submission had ended. Retries
            // stay stopped: a release was requested for this spend.
            state.ambiguous = false;
            return Err(ReleaseRefused::Ambiguous);
        }
        Ok(())
    }

    fn is_cancelled(&self) -> bool {
        self.state.lock().unwrap().cancelled
    }

    fn resume(&self) {
        let mut state = self.state.lock().unwrap();
        if !state.ambiguous {
            state.cancelled = false;
        }
    }
}

/// Why a release did not free a reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReleaseRefused {
    /// A submission was still running when the wait ended. Retries resume.
    InFlight,
    /// A submission ended after the cancel. Retries stay stopped; the next
    /// release can proceed.
    Ambiguous,
}

/// One started submission. It ends when the last holder lets go: the guard,
/// and any [`SubmissionHold`] moved into a call that can outlive the guard
/// (Electrum's `spawn_blocking`).
struct Submission {
    permit: Arc<LocalSpendPermit>,
    returned: std::sync::atomic::AtomicBool,
}

impl Drop for Submission {
    fn drop(&mut self) {
        // Not returned to the guard: the caller stopped waiting, so the
        // call's outcome is unknown.
        let returned = self.returned.load(std::sync::atomic::Ordering::SeqCst);
        self.permit.end(!returned);
    }
}

/// Held for the whole of one submission. Dropping it without [`Self::finish`]
/// (for example when the broadcast worker is cancelled mid-call) ends the
/// submission once no [`SubmissionHold`] is left, and marks its outcome as
/// unknown.
#[must_use]
pub(crate) struct SubmissionGuard {
    submission: Option<Arc<Submission>>,
}

/// Keeps a submission in flight while a detached call (a blocking thread)
/// is still running. Move it into that call and drop it when the call ends.
#[derive(Clone)]
pub(crate) struct SubmissionHold {
    _submission: Option<Arc<Submission>>,
}

impl SubmissionGuard {
    /// A submission that no reservation tracks.
    pub(crate) fn untracked() -> Self {
        Self { submission: None }
    }

    pub(crate) fn hold(&self) -> SubmissionHold {
        SubmissionHold { _submission: self.submission.clone() }
    }

    /// The call returned. False means it overlapped a release or the quiet
    /// window, and no further retry is allowed.
    pub(crate) fn finish(mut self) -> bool {
        let Some(submission) = self.submission.take() else { return true };
        submission.returned.store(true, std::sync::atomic::Ordering::SeqCst);
        let permit = Arc::clone(&submission.permit);
        drop(submission);
        permit.allows(unix_now())
    }
}

/// What the broadcast paths ask before and around each submission.
pub(crate) trait SpendSubmission: Send + Sync {
    fn submission_allowed(&self, txid: Txid) -> bool;
    /// `None` means the caller must not send. The guard ends the submission.
    fn begin_submission(&self, txid: Txid) -> Option<SubmissionGuard>;
}

use crate::logger::{log_error, LdkLogger};

const BCAST_PACKAGE_QUEUE_SIZE: usize = 50;

pub(crate) struct TransactionBroadcaster<L: Deref>
where
    L::Target: LdkLogger,
{
    queue_sender: mpsc::Sender<Vec<Transaction>>,
    queue_receiver: Mutex<mpsc::Receiver<Vec<Transaction>>>,
    logger: L,
    attempts: std::sync::Mutex<HashMap<Txid, (Instant, u64)>>,
    pending: std::sync::Mutex<HashMap<Txid, usize>>,
    in_flight: std::sync::Mutex<HashMap<Vec<Txid>, Vec<Transaction>>>,
    /// Local on-chain spends only. Unset txids are LDK packages and are not stopped.
    local_permits: std::sync::Mutex<HashMap<Txid, Arc<LocalSpendPermit>>>,
    /// Test hook: runs whenever a cancelled permit allows submissions again.
    #[cfg(test)]
    reopen_probe: std::sync::Mutex<Option<Arc<dyn Fn(Txid) + Send + Sync>>>,
}

impl<L: Deref> TransactionBroadcaster<L>
where
    L::Target: LdkLogger,
{
    pub(crate) fn new(logger: L) -> Self {
        let (queue_sender, queue_receiver) = mpsc::channel(BCAST_PACKAGE_QUEUE_SIZE);
        Self {
            queue_sender,
            queue_receiver: Mutex::new(queue_receiver),
            logger,
            attempts: std::sync::Mutex::new(HashMap::new()),
            pending: std::sync::Mutex::new(HashMap::new()),
            in_flight: std::sync::Mutex::new(HashMap::new()),
            local_permits: std::sync::Mutex::new(HashMap::new()),
            #[cfg(test)]
            reopen_probe: std::sync::Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_reopen_probe(&self, probe: Option<Arc<dyn Fn(Txid) + Send + Sync>>) {
        *self.reopen_probe.lock().unwrap() = probe;
    }

    /// Called without the permit map lock, after `permit` may have stopped
    /// being cancelled.
    fn after_reopen(&self, txid: Txid, permit: &LocalSpendPermit) {
        #[cfg(test)]
        if !permit.is_cancelled() {
            let probe = self.reopen_probe.lock().unwrap().clone();
            if let Some(probe) = probe {
                probe(txid);
            }
        }
        #[cfg(not(test))]
        let _ = (txid, permit);
    }

    /// Remember a reserved spend. `quiet_at` is the unix second when retries stop.
    /// A cancelled permit stays cancelled. The deadline is published before the
    /// map lock is released, so two arms cannot apply an older deadline after
    /// a newer one.
    pub(crate) fn arm_local_spend(&self, txid: Txid, quiet_at: u64) {
        let mut permits = self.local_permits.lock().unwrap();
        let permit = permits.entry(txid).or_insert_with(|| LocalSpendPermit::new(quiet_at)).clone();
        permit.set_quiet_at(quiet_at);
    }

    /// A new reservation was just recorded for `txid` (none existed). A permit
    /// left cancelled by an earlier, released reservation of the same txid is
    /// reopened for it. Queued retries of the identical transaction are then
    /// allowed again, which is what the new reservation wants.
    pub(crate) fn renew_local_spend(&self, txid: Txid, quiet_at: u64) {
        let permit = {
            let mut permits = self.local_permits.lock().unwrap();
            match permits.get(&txid) {
                Some(permit) => {
                    permit.reopen(quiet_at);
                    Arc::clone(permit)
                },
                None => {
                    let permit = LocalSpendPermit::new(quiet_at);
                    permits.insert(txid, Arc::clone(&permit));
                    permit
                },
            }
        };
        self.after_reopen(txid, &permit);
    }

    /// Stop retries of a spend without waiting. Used when a reservation is
    /// kept because a broadcast of it is unresolved.
    pub(crate) fn stop_local_spend(&self, txid: Txid) {
        if let Some(permit) = self.local_permits.lock().unwrap().get(&txid).cloned() {
            permit.state.lock().unwrap().cancelled = true;
        }
    }

    /// The spend is final on chain (or superseded by a final replacement).
    /// Nothing can release it any more, so its permit is dropped. Released
    /// spends keep their cancelled permit so queued retries stay stopped.
    pub(crate) fn forget_local_spend(&self, txid: Txid) {
        self.local_permits.lock().unwrap().remove(&txid);
    }

    /// Cancel retries and wait until any submission that already started has
    /// finished. `Err` means the outcome is ambiguous or still in flight: keep
    /// the reservation. The wait outlasts every backend client's own timeout,
    /// so a slow but normal call ends before the release gives up.
    pub(crate) fn stop_for_release(&self, txid: Txid) -> Result<(), ReleaseRefused> {
        let permit = self.local_permits.lock().unwrap().get(&txid).cloned();
        let Some(permit) = permit else { return Ok(()) };
        let result = permit
            .cancel_and_wait(Duration::from_secs(crate::config::LOCAL_SPEND_RELEASE_WAIT_SECS), false);
        self.after_reopen(txid, &permit);
        result
    }

    /// Like [`Self::stop_for_release`], for the rollback of a reservation
    /// that never reached the broadcaster. The permit stays cancelled on
    /// every outcome, so no retry can start while the rollback runs.
    pub(crate) fn stop_for_rollback(&self, txid: Txid) -> Result<(), ReleaseRefused> {
        let permit = self.local_permits.lock().unwrap().get(&txid).cloned();
        let Some(permit) = permit else { return Ok(()) };
        permit.cancel_and_wait(Duration::from_secs(crate::config::LOCAL_SPEND_RELEASE_WAIT_SECS), true)
    }

    /// Eviction could not be persisted. Keep broadcasting unless a submission
    /// already overlapped the cancelled release.
    pub(crate) fn resume_local_spend(&self, txid: Txid) {
        let permit = self.local_permits.lock().unwrap().get(&txid).cloned();
        if let Some(permit) = permit {
            permit.resume();
            self.after_reopen(txid, &permit);
        }
    }

    pub(crate) fn local_spend_cancelled(&self, txid: Txid) -> bool {
        self.local_permits.lock().unwrap().get(&txid).is_some_and(|permit| permit.is_cancelled())
    }

    #[cfg(test)]
    pub(crate) fn tracks_local_spend(&self, txid: Txid) -> bool {
        self.local_permits.lock().unwrap().contains_key(&txid)
    }

    // Save before the first await. A dropped/aborted worker leaves this package
    // available for the next worker on the same Node, even if the queue is full.
    pub(crate) fn begin_broadcast(&self, package: &[Transaction]) {
        let txids = package.iter().map(Transaction::compute_txid).collect();
        self.in_flight.lock().unwrap().insert(txids, package.to_vec());
    }
    pub(crate) fn interrupted_broadcasts(&self) -> Vec<Vec<Transaction>> {
        self.in_flight.lock().unwrap().values().cloned().collect()
    }

    pub(crate) fn broadcast_completed(&self, txids: &[Txid]) {
        self.in_flight.lock().unwrap().remove(txids);
        let mut pending = self.pending.lock().unwrap();
        for txid in txids {
            if let Some(count) = pending.get_mut(txid) {
                *count -= 1;
                if *count == 0 {
                    pending.remove(txid);
                }
            }
        }
    }

    pub(crate) async fn get_broadcast_queue(
        &self,
    ) -> MutexGuard<'_, mpsc::Receiver<Vec<Transaction>>> {
        self.queue_receiver.lock().await
    }
}

impl<L: Deref + Send + Sync> SpendSubmission for TransactionBroadcaster<L>
where
    L::Target: LdkLogger,
{
    fn submission_allowed(&self, txid: Txid) -> bool {
        match self.local_permits.lock().unwrap().get(&txid) {
            Some(permit) => permit.allows(unix_now()),
            None => true,
        }
    }

    fn begin_submission(&self, txid: Txid) -> Option<SubmissionGuard> {
        match self.local_permits.lock().unwrap().get(&txid).cloned() {
            Some(permit) => permit.begin(),
            None => Some(SubmissionGuard::untracked()),
        }
    }
}

impl<L: Deref> BroadcasterInterface for TransactionBroadcaster<L>
where
    L::Target: LdkLogger,
{
    fn broadcast_transactions(&self, txs: &[&Transaction]) {
        let now = Instant::now();
        let mut attempts = self.attempts.lock().unwrap();
        let mut pending = self.pending.lock().unwrap();
        if txs
            .iter()
            .all(|tx| pending.contains_key(&tx.compute_txid()))
        {
            return;
        }
        // Bound history after transactions stop being offered by LDK. Never evict
        // a pending cooldown; expiry only makes a later broadcast more conservative.
        attempts.retain(|_, (next, _)| {
            now.saturating_duration_since(*next) < Duration::from_secs(86400)
        });
        if txs.iter().all(|tx| {
            attempts
                .get(&tx.compute_txid())
                .is_some_and(|(next, _)| now < *next)
        }) {
            return;
        }
        // Keep the whole package if it contains a new/due child: its parent may
        // be required for package relay. Repeated identical packages back off.
        let package = txs.iter().map(|&t| t.clone()).collect::<Vec<Transaction>>();
        match self.queue_sender.try_send(package) {
            Ok(()) => {
                for tx in txs {
                    *pending.entry(tx.compute_txid()).or_default() += 1;
                    let delay = attempts
                        .get(&tx.compute_txid())
                        .map_or(30, |(_, delay)| (delay * 2).min(300));
                    attempts.insert(tx.compute_txid(), (now + Duration::from_secs(delay), delay));
                }
            }
            Err(e) => log_error!(self.logger, "Failed to broadcast transactions: {}", e),
        }
    }
}

#[cfg(test)]
mod bitsov_rebroadcast_tests {
    use super::*;
    use bitcoin::hashes::Hash;
    #[tokio::test(start_paused = true)]
    async fn repeated_pending_transaction_is_backed_off_but_not_lost() {
        let dir = tempfile::tempdir().unwrap();
        let mut builder = crate::Builder::new();
        builder.set_storage_dir_path(dir.path().to_str().unwrap().to_owned());
        let node = builder.build().unwrap();
        let broadcaster = &node.tx_broadcaster;
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        let mut queue = broadcaster.get_broadcast_queue().await;
        broadcaster.broadcast_transactions(&[&tx]);
        assert!(queue.try_recv().is_ok());
        broadcaster.broadcast_completed(&[tx.compute_txid()]);
        broadcaster.broadcast_transactions(&[&tx]);
        assert!(
            queue.try_recv().is_err(),
            "duplicate must not consume backend quota"
        );
        tokio::time::advance(std::time::Duration::from_secs(30)).await;
        broadcaster.broadcast_transactions(&[&tx]);
        assert!(queue.try_recv().is_ok());
        broadcaster.broadcast_completed(&[tx.compute_txid()]);
        tokio::time::advance(std::time::Duration::from_secs(30)).await;
        broadcaster.broadcast_transactions(&[&tx]);
        assert!(queue.try_recv().is_err(), "second retry waits 60 seconds");
        tokio::time::advance(std::time::Duration::from_secs(30)).await;
        broadcaster.broadcast_transactions(&[&tx]);
        assert!(queue.try_recv().is_ok());
        broadcaster.broadcast_completed(&[tx.compute_txid()]);
    }
    #[tokio::test(start_paused = true)]
    async fn queued_transaction_does_not_accumulate_duplicates_during_long_cooldown() {
        let dir = tempfile::tempdir().unwrap();
        let mut builder = crate::Builder::new();
        builder.set_storage_dir_path(dir.path().to_str().unwrap().to_owned());
        let node = builder.build().unwrap();
        let broadcaster = &node.tx_broadcaster;
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        let mut queue = broadcaster.get_broadcast_queue().await;
        broadcaster.broadcast_transactions(&[&tx]);
        assert!(queue.try_recv().is_ok());
        for _ in 0..20 {
            tokio::time::advance(Duration::from_secs(300)).await;
            broadcaster.broadcast_transactions(&[&tx]);
            assert!(
                queue.try_recv().is_err(),
                "cooldown must not build a recovery burst"
            );
        }
        broadcaster.broadcast_completed(&[tx.compute_txid()]);
        broadcaster.broadcast_transactions(&[&tx]);
        assert!(queue.try_recv().is_ok());
    }
    #[tokio::test(start_paused = true)]
    async fn abort_preserves_dequeued_package_for_restart_without_duplicate_burst() {
        let dir = tempfile::tempdir().unwrap();
        let mut builder = crate::Builder::new();
        builder.set_storage_dir_path(dir.path().to_str().unwrap().to_owned());
        let node = builder.build().unwrap();
        let broadcaster = node.tx_broadcaster.clone();
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        broadcaster.broadcast_transactions(&[&tx]);
        let worker_broadcaster = broadcaster.clone();
        let worker = tokio::spawn(async move {
            let mut queue = worker_broadcaster.get_broadcast_queue().await;
            let package = queue.recv().await.unwrap();
            worker_broadcaster.begin_broadcast(&package);
            std::future::pending::<()>().await;
            worker_broadcaster.broadcast_completed(&[package[0].compute_txid()]);
        });
        tokio::task::yield_now().await;
        worker.abort();
        let _ = worker.await;
        let interrupted = broadcaster
            .interrupted_broadcasts().pop()
            .expect("aborted package must survive for restart");
        assert_eq!(interrupted, vec![tx.clone()]);
        let mut queue = broadcaster.get_broadcast_queue().await;
        tokio::time::advance(Duration::from_secs(300)).await;
        broadcaster.broadcast_transactions(&[&tx]);
        assert!(
            queue.try_recv().is_err(),
            "restarted worker owns interrupted package"
        );
        broadcaster.broadcast_completed(&[tx.compute_txid()]);
        assert!(broadcaster.interrupted_broadcasts().is_empty());
        broadcaster.broadcast_transactions(&[&tx]);
        assert!(queue.try_recv().is_ok());
    }

    #[test]
    fn later_arm_wins_and_a_cancelled_permit_stays_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let mut builder = crate::Builder::new();
        builder.set_storage_dir_path(dir.path().to_str().unwrap().to_owned());
        let node = builder.build().unwrap();
        let broadcaster = &node.tx_broadcaster;
        let txid = Txid::all_zeros();
        let now = super::unix_now();
        broadcaster.arm_local_spend(txid, now + 10);
        broadcaster.arm_local_spend(txid, now + 40);
        assert!(broadcaster.submission_allowed(txid), "the later deadline is the one that applies");
        broadcaster.arm_local_spend(txid, now.saturating_sub(5));
        assert!(
            !broadcaster.submission_allowed(txid),
            "a deadline already in the past stops submission"
        );
        broadcaster.arm_local_spend(txid, now + 40);
        assert!(broadcaster.submission_allowed(txid));
        assert!(broadcaster.stop_for_release(txid).is_ok());
        broadcaster.arm_local_spend(txid, now + 100);
        assert!(broadcaster.local_spend_cancelled(txid));
        assert!(!broadcaster.submission_allowed(txid), "arming again must not reopen a cancelled permit");
    }
    #[tokio::test]
    async fn completing_one_package_retains_other_interrupted_packages() {
        let dir = tempfile::tempdir().unwrap();
        let mut builder = crate::Builder::new();
        builder.set_storage_dir_path(dir.path().to_str().unwrap().to_owned());
        let node = builder.build().unwrap();
        let broadcaster = &node.tx_broadcaster;
        let first = Transaction { version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO, input: vec![], output: vec![] };
        let mut second = first.clone();
        second.lock_time = bitcoin::absolute::LockTime::from_consensus(1);
        let mut queue = broadcaster.get_broadcast_queue().await;
        broadcaster.broadcast_transactions(&[&first]);
        broadcaster.broadcast_transactions(&[&second]);
        broadcaster.begin_broadcast(&queue.recv().await.unwrap());
        broadcaster.begin_broadcast(&queue.recv().await.unwrap());
        assert_eq!(broadcaster.interrupted_broadcasts().len(), 2);
        broadcaster.broadcast_completed(&[second.compute_txid()]);
        assert_eq!(broadcaster.interrupted_broadcasts(), vec![vec![first.clone()]]);
        broadcaster.broadcast_transactions(&[&first]);
        assert!(queue.try_recv().is_err(), "incomplete package must remain coalesced");
    }

    fn permit_node() -> (tempfile::TempDir, crate::Node) {
        let dir = tempfile::tempdir().unwrap();
        let mut builder = crate::Builder::new();
        builder.set_storage_dir_path(dir.path().to_str().unwrap().to_owned());
        let node = builder.build().unwrap();
        (dir, node)
    }

    fn release_with_wait(
        broadcaster: &TransactionBroadcaster<Arc<crate::logger::Logger>>, txid: Txid, wait: Duration,
    ) -> Result<(), ReleaseRefused> {
        let permit = broadcaster.local_permits.lock().unwrap().get(&txid).cloned().unwrap();
        permit.cancel_and_wait(wait, false)
    }

    #[test]
    fn crossing_the_quiet_window_mid_submission_does_not_block_a_later_release() {
        let (_dir, node) = permit_node();
        let broadcaster = &node.tx_broadcaster;
        let txid = Txid::all_zeros();
        let now = super::unix_now();
        broadcaster.arm_local_spend(txid, now + 40);
        let guard = broadcaster.begin_submission(txid).expect("allowed before the quiet window");
        broadcaster.arm_local_spend(txid, now.saturating_sub(5));
        assert!(!guard.finish(), "no retry once the quiet window has started");
        assert!(!broadcaster.submission_allowed(txid));
        assert_eq!(broadcaster.stop_for_release(txid), Ok(()), "the quiet window alone is not ambiguous");
    }

    #[test]
    fn release_wait_outlasts_every_backend_client_timeout() {
        use crate::config::{
            DEFAULT_ESPLORA_CLIENT_TIMEOUT_SECS, LOCAL_SPEND_RELEASE_WAIT_SECS, TX_BROADCAST_TIMEOUT_SECS,
        };
        assert!(LOCAL_SPEND_RELEASE_WAIT_SECS >= 12);
        assert!(LOCAL_SPEND_RELEASE_WAIT_SECS > DEFAULT_ESPLORA_CLIENT_TIMEOUT_SECS);
        assert!(LOCAL_SPEND_RELEASE_WAIT_SECS > TX_BROADCAST_TIMEOUT_SECS);
    }

    #[test]
    fn timed_out_release_keeps_offering_the_spend_and_flags_the_late_submission() {
        let (_dir, node) = permit_node();
        let broadcaster = &node.tx_broadcaster;
        let txid = Txid::all_zeros();
        broadcaster.arm_local_spend(txid, super::unix_now() + 40);
        let guard = broadcaster.begin_submission(txid).unwrap();
        assert_eq!(
            release_with_wait(broadcaster, txid, Duration::from_millis(10)),
            Err(ReleaseRefused::InFlight)
        );
        assert!(!broadcaster.local_spend_cancelled(txid), "a kept reservation is not left cancelled");
        assert!(broadcaster.submission_allowed(txid), "a kept reservation keeps being offered");
        assert!(guard.finish());
        assert_eq!(
            broadcaster.stop_for_release(txid),
            Err(ReleaseRefused::Ambiguous),
            "the submission outlived a release, so the next one is refused once"
        );
        assert!(broadcaster.local_spend_cancelled(txid), "retries stay stopped after an ambiguous refusal");
        assert_eq!(broadcaster.stop_for_release(txid), Ok(()), "a later release can proceed");
    }

    /// A rollback that gives up waiting keeps retries stopped: unlike a
    /// release, it keeps no reservation that wants them.
    #[test]
    fn timed_out_rollback_keeps_the_permit_cancelled() {
        let (_dir, node) = permit_node();
        let broadcaster = &node.tx_broadcaster;
        let txid = Txid::all_zeros();
        broadcaster.arm_local_spend(txid, super::unix_now() + 40);
        let guard = broadcaster.begin_submission(txid).unwrap();
        let permit = broadcaster.local_permits.lock().unwrap().get(&txid).cloned().unwrap();
        assert_eq!(
            permit.cancel_and_wait(Duration::from_millis(10), true),
            Err(ReleaseRefused::InFlight)
        );
        assert!(broadcaster.local_spend_cancelled(txid));
        assert!(!broadcaster.submission_allowed(txid));
        assert!(!guard.finish(), "the late submission may not be retried");
        assert!(broadcaster.local_spend_cancelled(txid));
    }

    #[test]
    fn dropped_submission_ends_and_does_not_hold_a_release() {
        let (_dir, node) = permit_node();
        let broadcaster = &node.tx_broadcaster;
        let txid = Txid::all_zeros();
        broadcaster.arm_local_spend(txid, super::unix_now() + 40);
        drop(broadcaster.begin_submission(txid).unwrap());
        let started = std::time::Instant::now();
        assert_eq!(
            release_with_wait(broadcaster, txid, Duration::from_secs(30)),
            Err(ReleaseRefused::Ambiguous),
            "a dropped call has an unknown outcome"
        );
        assert!(started.elapsed() < Duration::from_secs(5), "nothing is left in flight");
        assert_eq!(broadcaster.stop_for_release(txid), Ok(()));
    }

    #[test]
    fn a_new_reservation_reopens_a_released_permit_and_finality_drops_it() {
        let (_dir, node) = permit_node();
        let broadcaster = &node.tx_broadcaster;
        let txid = Txid::all_zeros();
        let now = super::unix_now();
        broadcaster.arm_local_spend(txid, now + 40);
        assert_eq!(broadcaster.stop_for_release(txid), Ok(()));
        broadcaster.arm_local_spend(txid, now + 40);
        assert!(!broadcaster.submission_allowed(txid), "re-arming the released reservation stays stopped");
        broadcaster.renew_local_spend(txid, now + 40);
        assert!(broadcaster.submission_allowed(txid), "a new reservation of the same txid is offered");
        broadcaster.forget_local_spend(txid);
        assert!(!broadcaster.tracks_local_spend(txid));
    }

    #[test]
    fn a_renewed_permit_does_not_inherit_an_earlier_overlap() {
        let (_dir, node) = permit_node();
        let broadcaster = &node.tx_broadcaster;
        let txid = Txid::all_zeros();
        let now = super::unix_now();
        broadcaster.arm_local_spend(txid, now + 40);
        let guard = broadcaster.begin_submission(txid).unwrap();
        assert_eq!(
            release_with_wait(broadcaster, txid, Duration::from_millis(10)),
            Err(ReleaseRefused::InFlight)
        );
        broadcaster.renew_local_spend(txid, now + 40);
        let (inflight, overlapped) = {
            let permit = broadcaster.local_permits.lock().unwrap().get(&txid).cloned().unwrap();
            let state = permit.state.lock().unwrap();
            (state.inflight, state.overlapped)
        };
        assert_eq!(inflight, 1, "a call still running stays counted");
        assert!(!overlapped, "the new reservation has not been released");
        assert!(guard.finish());
        assert_eq!(
            broadcaster.stop_for_release(txid),
            Ok(()),
            "a submission that overlapped no release of the new reservation is not ambiguous"
        );
    }

}
