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
    /// A POST was in flight after the spend was no longer allowed to broadcast.
    ambiguous: bool,
}

/// In-memory stop for one reserved spend. The retry loop checks it before and
/// after every submission. Release waits until no POST is in flight.
struct LocalSpendPermit {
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

    /// Mark a POST as started. False means the caller must not send.
    fn begin(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.cancelled || unix_now() >= state.quiet_at {
            return false;
        }
        state.inflight += 1;
        true
    }

    /// Finish the POST. False means it overlapped a cancel or the quiet window.
    fn finish(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        state.inflight = state.inflight.saturating_sub(1);
        let allowed = !state.cancelled && unix_now() < state.quiet_at;
        if !allowed {
            state.ambiguous = true;
        }
        if state.inflight == 0 {
            self.idle.notify_all();
        }
        allowed
    }

    fn cancel_and_wait(&self, timeout: Duration) -> Result<(), ()> {
        let mut state = self.state.lock().unwrap();
        state.cancelled = true;
        let started = std::time::Instant::now();
        while state.inflight > 0 {
            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(());
            }
            let (guard, status) = self.idle.wait_timeout(state, remaining).unwrap();
            state = guard;
            if status.timed_out() && state.inflight > 0 {
                return Err(());
            }
        }
        if state.ambiguous { Err(()) } else { Ok(()) }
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

/// What the Esplora retry loop asks before and after each POST.
pub(crate) trait SpendSubmission: Send + Sync {
    fn submission_allowed(&self, txid: Txid) -> bool;
    fn begin_submission(&self, txid: Txid) -> bool;
    fn finish_submission(&self, txid: Txid) -> bool;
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
        }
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

    /// Cancel retries and wait until any POST that already started has finished.
    /// `Err` means the outcome is ambiguous or still in flight: keep the reservation.
    pub(crate) fn stop_for_release(&self, txid: Txid) -> Result<(), ()> {
        let permit = self.local_permits.lock().unwrap().get(&txid).cloned();
        let Some(permit) = permit else { return Ok(()) };
        permit.cancel_and_wait(Duration::from_secs(crate::config::TX_BROADCAST_TIMEOUT_SECS + 2))
    }

    /// Eviction could not be persisted. Keep broadcasting unless a POST already
    /// overlapped the cancelled release.
    pub(crate) fn resume_local_spend(&self, txid: Txid) {
        if let Some(permit) = self.local_permits.lock().unwrap().get(&txid).cloned() {
            permit.resume();
        }
    }

    pub(crate) fn local_spend_cancelled(&self, txid: Txid) -> bool {
        self.local_permits.lock().unwrap().get(&txid).is_some_and(|permit| permit.is_cancelled())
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

    fn begin_submission(&self, txid: Txid) -> bool {
        match self.local_permits.lock().unwrap().get(&txid).cloned() {
            Some(permit) => permit.begin(),
            None => true,
        }
    }

    fn finish_submission(&self, txid: Txid) -> bool {
        match self.local_permits.lock().unwrap().get(&txid).cloned() {
            Some(permit) => permit.finish(),
            None => true,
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

}
