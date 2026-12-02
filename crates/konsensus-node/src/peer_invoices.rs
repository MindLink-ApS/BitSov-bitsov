//! Bounds on service invoices issued to an already admitted peer.
//!
//! Each request can create a wallet invoice. This book caps how often one peer
//! may ask, how many unpaid invoices that peer may hold, and how many the node
//! holds in total. Expired rows stop counting and are deleted from the wallet
//! when the backend still has them as pending.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use konsensus_core::traits::lightning::{LightningProvider, PaymentStatus};
use konsensus_core::types::NodeId;

use konsensus_api::invoice_refusal::INVOICE_LIMITED;

/// Unpaid service invoices one peer may have open at once.
pub(crate) const PEER_OUTSTANDING_CAP: usize = 4;
/// Unpaid service invoices the node holds for every peer together.
pub(crate) const GLOBAL_OUTSTANDING_CAP: usize = 32;
/// Requests one peer may make during [`RATE_WINDOW`], including attempts that
/// fail after the cap check.
pub(crate) const PEER_RATE_BURST: usize = 8;
pub(crate) const RATE_WINDOW: Duration = Duration::from_secs(10);
/// Wallet expiry for a service invoice requested by a peer.
pub(crate) const INVOICE_EXPIRY_SECS: u32 = 120;
pub(crate) const CLEANUP_INTERVAL: Duration = Duration::from_secs(30);
/// A message invoice still unpaid this long after issue is a failed attempt:
/// the payer dispatches as soon as it holds the invoice and gives up routing
/// after about ten seconds. When the peer is at its cap, its oldest such
/// invoice is deleted from the wallet to make room, instead of locking the
/// peer out until expiry. An HTLC arriving later for it is refused.
pub(crate) const REPLACE_UNPAID_AFTER_SECS: u64 = 30;

pub(crate) const RECONCILIATION_BUDGET: Duration = Duration::from_secs(2);
const STATUS_BUDGET: Duration = Duration::from_millis(100);

const MAX_RATE_PEERS: usize = 1024;
/// Rows the book may retain, including expired ones whose wallet deletion has
/// not succeeded yet. Issuance stops at this bound so a cleanup backlog
/// cannot grow while the wallet keeps failing deletes or status checks.
pub(crate) const MAX_RETAINED_ROWS: usize = 2 * GLOBAL_OUTSTANDING_CAP;

/// Why a service invoice was refused. Callers answer with [`INVOICE_LIMITED`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InvoiceLimit {
    Recovering,
    Rate,
    PeerOutstanding,
    Global,
}

impl InvoiceLimit {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Recovering | Self::Rate | Self::PeerOutstanding | Self::Global => INVOICE_LIMITED,
        }
    }
}

#[derive(Debug, Clone)]
struct Row {
    /// `None` is an invoice restored after restart. It counts toward the global
    /// cap only; this process no longer knows which peer asked for it.
    peer: Option<NodeId>,
    hash: String,
    expires_at: u64,
    /// A creation attempt whose outcome is unknown: no hash, but it may have
    /// left a wallet invoice. It holds both caps until it expires.
    unconfirmed: bool,
    /// From this time an unpaid message invoice may be deleted to make room
    /// for the same peer. `None`: never (call-bound or restored invoices).
    replaceable_from: Option<u64>,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct PeerInvoiceBook {
    reconciled: bool,
    rates: HashMap<NodeId, (Instant, usize)>,
    rows: Vec<Row>,
    /// Hashes [`make_room_for_peer`] released from the live book (deleted
    /// from the wallet, or found settled, failed or expired) since the last
    /// reconciliation was applied. That worker may have read the wallet before
    /// the release; its result must not bring them back. Cleared on apply: at
    /// most one reconciliation runs at a time, and the next one reads the
    /// wallet after these deletes.
    replaced: HashSet<String>,
}

impl PeerInvoiceBook {
    /// Reserve a slot for a new service invoice. Expired rows do not count.
    /// The rate counter advances only when both outstanding caps allow it.
    pub(crate) fn try_issue(
        &mut self,
        peer: &NodeId,
        now: Instant,
        now_unix: u64,
    ) -> Result<(), InvoiceLimit> {
        self.rates
            .retain(|_, (start, _)| now.saturating_duration_since(*start) < RATE_WINDOW);
        self.check_caps(peer, now_unix)?;
        self.take_rate(peer, now)
    }

    fn check_caps(&self, peer: &NodeId, now_unix: u64) -> Result<(), InvoiceLimit> {
        if !self.reconciled {
            return Err(InvoiceLimit::Recovering);
        }
        if self.outstanding(Some(peer), now_unix) >= PEER_OUTSTANDING_CAP {
            return Err(InvoiceLimit::PeerOutstanding);
        }
        if self.outstanding(None, now_unix) >= GLOBAL_OUTSTANDING_CAP
            || self.rows.len() >= MAX_RETAINED_ROWS
        {
            return Err(InvoiceLimit::Global);
        }
        Ok(())
    }

    /// Like [`Self::try_issue`] for a request whose rate slot was already
    /// taken by [`make_room_for_peer`]: the caps are checked again, the rate
    /// is not charged twice.
    pub(crate) fn try_issue_reserved(
        &mut self,
        peer: &NodeId,
        now_unix: u64,
    ) -> Result<(), InvoiceLimit> {
        self.check_caps(peer, now_unix)
    }

    /// Count one request against the peer's burst.
    fn take_rate(&mut self, peer: &NodeId, now: Instant) -> Result<(), InvoiceLimit> {
        if !self.rates.contains_key(peer) && self.rates.len() >= MAX_RATE_PEERS {
            return Err(InvoiceLimit::Rate);
        }
        let entry = self.rates.entry(*peer).or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= RATE_WINDOW {
            *entry = (now, 0);
        }
        if entry.1 >= PEER_RATE_BURST {
            return Err(InvoiceLimit::Rate);
        }
        entry.1 += 1;
        Ok(())
    }

    /// Undo a rate-slot reservation refused before pricing or the wallet.
    pub(crate) fn rollback_issue(&mut self, peer: &NodeId) {
        if let Some((_, count)) = self.rates.get_mut(peer) {
            if *count > 0 {
                *count -= 1;
            }
        }
    }

    pub(crate) fn commit(&mut self, peer: NodeId, hash: String, expires_at: u64) {
        self.rows.push(Row {
            peer: Some(peer),
            hash,
            expires_at,
            unconfirmed: false,
            replaceable_from: None,
        });
    }

    /// Record a message invoice. Unlike call-bound invoices, it may be
    /// replaced once unpaid for [`REPLACE_UNPAID_AFTER_SECS`].
    pub(crate) fn commit_message(
        &mut self,
        peer: NodeId,
        hash: String,
        created_at: u64,
        expires_at: u64,
    ) {
        self.rows.push(Row {
            peer: Some(peer),
            hash,
            expires_at,
            unconfirmed: false,
            replaceable_from: Some(created_at.saturating_add(REPLACE_UNPAID_AFTER_SECS)),
        });
    }

    /// The peer's counted, hash-known rows, oldest first.
    fn peer_rows(&self, peer: &NodeId, now_unix: u64) -> Vec<(String, Option<u64>)> {
        let mut rows: Vec<_> = self
            .rows
            .iter()
            .filter(|row| {
                !row.unconfirmed && row.peer == Some(*peer) && now_unix < row.expires_at
            })
            .map(|row| (row.hash.clone(), row.replaceable_from, row.expires_at))
            .collect();
        rows.sort_by_key(|(_, from, expires_at)| (from.unwrap_or(u64::MAX), *expires_at));
        rows.into_iter().map(|(hash, from, _)| (hash, from)).collect()
    }

    /// Keep a slot for a creation attempt that may have left an invoice in the
    /// wallet. It counts toward the peer and global caps until `expires_at`.
    pub(crate) fn hold_unconfirmed(&mut self, peer: NodeId, request_id: &str, expires_at: u64) {
        self.rows.push(Row {
            peer: Some(peer),
            hash: format!("unconfirmed:{request_id}"),
            expires_at,
            unconfirmed: true,
            replaceable_from: None,
        });
    }

    /// Count a still-pending invoice whose peer was not kept across restart.
    pub(crate) fn note_unattributed(&mut self, hash: String, expires_at: u64) {
        if self.rows.iter().any(|row| row.hash == hash) {
            return;
        }
        self.rows.push(Row {
            peer: None,
            hash,
            expires_at,
            unconfirmed: false,
            replaceable_from: None,
        });
    }

    /// Merge only observations from the snapshot. Requests may have committed
    /// new invoices while the worker was running; never replace the live book.
    pub(crate) fn apply_reconciliation(&mut self, result: Reconciliation) {
        self.reconciled = result.ready;
        self.rows.retain(|row| !result.removed.contains(&row.hash));
        let replaced = std::mem::take(&mut self.replaced);
        for (hash, expires_at) in result.imported {
            if !result.removed.contains(&hash) && !replaced.contains(&hash) {
                self.note_unattributed(hash, expires_at);
            }
        }
    }

    fn outstanding(&self, peer: Option<&NodeId>, now_unix: u64) -> usize {
        self.rows
            .iter()
            .filter(|row| now_unix < row.expires_at && peer.is_none_or(|id| row.peer == Some(*id)))
            .count()
    }
}

/// A peer at its outstanding cap asks again. Free its slots that no longer
/// hold an unpaid invoice (paid or failed rows wait for the next sweep
/// otherwise), else delete its oldest message invoice unpaid for
/// [`REPLACE_UNPAID_AFTER_SECS`]. Returns whether a slot was freed.
///
/// Every attempt costs the peer one rate slot, so a peer at its cap cannot
/// make this node do unbounded wallet reads. Nothing here raises a cap: the
/// peer still holds at most [`PEER_OUTSTANDING_CAP`] unpaid invoices.
///
/// Money: a row is dropped only when the wallet reports it settled, failed
/// or expired, or confirms it deleted a still-pending invoice. A deleted
/// invoice has no wallet record, so an HTLC arriving for it later is failed
/// back unpaid. A settled invoice is never deleted.
pub(crate) async fn make_room_for_peer(
    book: &mut PeerInvoiceBook,
    lightning: &dyn LightningProvider,
    peer: &NodeId,
    now: Instant,
    now_unix: u64,
) -> bool {
    if !book.reconciled || book.take_rate(peer, now).is_err() {
        return false;
    }
    let rows = book.peer_rows(peer, now_unix);
    use futures::{stream, StreamExt};
    let mut statuses = stream::iter(
        rows.iter()
            .map(|(hash, _)| hash.clone())
            .collect::<Vec<_>>()
            .into_iter()
            .map(|hash| async move {
                let status =
                    tokio::time::timeout(STATUS_BUDGET, lightning.get_payment_status(&hash)).await;
                let closed = matches!(
                    status,
                    Ok(Ok(ref details))
                        if matches!(
                            details.status,
                            PaymentStatus::Settled | PaymentStatus::Failed | PaymentStatus::Expired
                        )
                );
                (hash, closed)
            }),
    )
    .buffer_unordered(PEER_OUTSTANDING_CAP);
    let mut freed = false;
    while let Some((hash, is_closed)) = statuses.next().await {
        if is_closed {
            book.rows.retain(|row| row.hash != hash);
            // A worker that read the wallet before this release may still
            // list it (a paid invoice keeps its expiry entry until swept).
            book.replaced.insert(hash);
            freed = true;
        }
    }
    drop(statuses);
    if freed {
        return true;
    }
    let Some((stale, _)) = rows
        .into_iter()
        .find(|(_, from)| from.is_some_and(|from| now_unix >= from))
    else {
        return false;
    };
    // Only a confirmed deletion of a pending invoice frees the slot. A
    // backend that cannot delete keeps the invoice payable, so it keeps
    // counting.
    let forgotten = matches!(
        tokio::time::timeout(STATUS_BUDGET, lightning.forget_pending_invoice(&stale)).await,
        Ok(Ok(true))
    );
    if forgotten {
        tracing::debug!(peer = %peer, "replaced a stale unpaid message invoice");
        book.rows.retain(|row| row.hash != stale);
        book.replaced.insert(stale);
    }
    forgotten
}

/// `u64::MAX` is an unknown deadline: nothing proves the invoice is one of
/// ours (an owner invoice may run for days). It is neither counted nor purged.
fn is_unknown_expiry(expires_at: u64) -> bool {
    expires_at == u64::MAX
}

pub(crate) struct Reconciliation {
    ready: bool,
    imported: Vec<(String, u64)>,
    removed: HashSet<String>,
}

/// One worker owns a snapshot, with a total budget independent of backend RPC
/// timeouts. Cancellation conservatively retains any unconfirmed cap slots.
/// Run in a separate task so no wallet lookup can stall control dispatch.
pub(crate) async fn reconcile(
    mut snapshot: PeerInvoiceBook,
    lightning: Arc<dyn LightningProvider>,
    now_unix: u64,
) -> Reconciliation {
    let mut result = Reconciliation {
        ready: false,
        imported: Vec::new(),
        removed: HashSet::new(),
    };
    let mut before: HashSet<_> = snapshot.rows.iter().map(|row| row.hash.clone()).collect();
    let _ = tokio::time::timeout(RECONCILIATION_BUDGET, async {
        if !lightning.receive_invoice_capable().await {
            return;
        }
        let Ok(imported) = lightning.pending_invoice_expiries().await else {
            return;
        };
        // Never infer service provenance for an invoice with no known deadline:
        // deleting it could destroy a valid owner invoice.
        let imported: Vec<(String, u64)> = imported
            .into_iter()
            .filter(|(_, expires_at)| !is_unknown_expiry(*expires_at))
            .collect();
        for (hash, expires_at) in &imported {
            before.insert(hash.clone());
            snapshot.note_unattributed(hash.clone(), *expires_at);
        }
        result.imported = imported;
        result.ready = true;
        purge_expired_peer_invoices(&mut snapshot, lightning.as_ref(), now_unix).await;
    })
    .await;
    // Completed observations survive cancellation of the remaining sweep.
    let after: HashSet<_> = snapshot.rows.iter().map(|row| row.hash.clone()).collect();
    result.removed = before.difference(&after).cloned().collect();
    result
}

/// Delete expired pending invoices, then drop rows that are no longer an
/// unpaid hold. A settled invoice stays in the wallet and stops
/// occupying a cap slot. A failed delete stays in the book, without counting
/// toward the caps, until a later sweep.
pub(crate) async fn purge_expired_peer_invoices(
    book: &mut PeerInvoiceBook,
    lightning: &dyn LightningProvider,
    now_unix: u64,
) {
    // Deletion verifies that each wallet record is still pending. Give expiry
    // retries the sweep budget before status reads, which can otherwise starve
    // all deletes once a large backlog accumulates during a wallet outage.
    // An expired unconfirmed hold has no wallet record of its own to delete;
    // any invoice it created is imported (or known) under its real hash.
    book.rows
        .retain(|row| !(row.unconfirmed && now_unix >= row.expires_at));
    let expired: Vec<String> = book
        .rows
        .iter()
        .filter(|row| !row.unconfirmed && now_unix >= row.expires_at)
        .map(|row| row.hash.clone())
        .collect();
    use futures::{stream, StreamExt};
    let mut deletions = stream::iter(expired.into_iter().map(|hash| async move {
        let forgotten = matches!(
            tokio::time::timeout(STATUS_BUDGET, lightning.forget_pending_invoice(&hash)).await,
            Ok(Ok(true))
        );
        (hash, forgotten)
    }))
    .buffer_unordered(8);
    while let Some((hash, forgotten)) = deletions.next().await {
        if forgotten {
            book.rows.retain(|row| row.hash != hash);
        }
    }
    release_closed_rows(book, lightning, now_unix).await;
    if let Ok(Err(error)) = tokio::time::timeout(
        STATUS_BUDGET,
        lightning.purge_expired_pending_invoices(now_unix),
    )
    .await
    {
        tracing::debug!(error = %error, "backend invoice expiry sweep failed");
    }
}

/// A paid, failed, or missing invoice no longer holds a cap slot. The wallet
/// record is left untouched here; expiry deletion is a separate step.
///
/// A row past its expiry that the wallet answers `PaymentNotFound` for has
/// nothing left to delete or pay: it ages out here, from the status read this
/// sweep already makes, instead of being retained forever. Before expiry the
/// same answer stays inconclusive and keeps the slot.
async fn release_closed_rows(
    book: &mut PeerInvoiceBook,
    lightning: &dyn LightningProvider,
    now_unix: u64,
) {
    use futures::{stream, StreamExt};
    let mut statuses = stream::iter(
        book.rows
            .iter()
            .filter(|row| !row.unconfirmed)
            .map(|row| (row.hash.clone(), now_unix >= row.expires_at))
            .collect::<Vec<_>>()
            .into_iter()
            .map(|(hash, expired)| async move {
                let status =
                    tokio::time::timeout(STATUS_BUDGET, lightning.get_payment_status(&hash)).await;
                let closed = match status {
                    Ok(Ok(ref details)) => matches!(
                        details.status,
                        PaymentStatus::Settled | PaymentStatus::Failed | PaymentStatus::Expired
                    ),
                    Ok(Err(
                        konsensus_core::traits::lightning::LightningError::PaymentNotFound(_),
                    )) => expired,
                    _ => false,
                };
                (hash, closed)
            }),
    )
    .buffer_unordered(8);
    while let Some((hash, is_closed)) = statuses.next().await {
        if is_closed {
            let _ =
                tokio::time::timeout(STATUS_BUDGET, lightning.forget_pending_invoice(&hash)).await;
            book.rows.retain(|row| row.hash != hash);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(byte: u8) -> NodeId {
        NodeId::from_bytes([byte; 32])
    }

    #[test]
    fn outstanding_caps_hold_for_one_peer_and_for_the_node() {
        let mut book = PeerInvoiceBook {
            reconciled: true,
            ..Default::default()
        };
        let now = Instant::now();
        let unix = 1_000_000u64;
        let first = peer(1);
        for i in 0..PEER_OUTSTANDING_CAP {
            book.try_issue(&first, now, unix).unwrap();
            book.commit(first, format!("a{i}"), unix + 120);
        }
        assert_eq!(
            book.try_issue(&first, now, unix),
            Err(InvoiceLimit::PeerOutstanding)
        );
        let mut issued = PEER_OUTSTANDING_CAP;
        let mut id = 2u8;
        while issued < GLOBAL_OUTSTANDING_CAP {
            let peer = peer(id);
            book.try_issue(&peer, now, unix).unwrap();
            book.commit(peer, format!("g{id}"), unix + 120);
            issued += 1;
            id = id.checked_add(1).unwrap();
        }
        assert_eq!(
            book.try_issue(&peer(id), now, unix),
            Err(InvoiceLimit::Global)
        );
        assert_eq!(book.outstanding(None, unix), GLOBAL_OUTSTANDING_CAP);
    }

    #[test]
    fn rate_limit_holds_after_outstanding_rows_expire() {
        let mut book = PeerInvoiceBook {
            reconciled: true,
            ..Default::default()
        };
        let peer = peer(7);
        let now = Instant::now();
        let unix = 5_000u64;
        for i in 0..PEER_RATE_BURST {
            book.try_issue(&peer, now, unix).unwrap();
            book.commit(peer, format!("r{i}"), unix);
        }
        assert_eq!(book.outstanding(Some(&peer), unix), 0);
        assert_eq!(book.try_issue(&peer, now, unix), Err(InvoiceLimit::Rate));
        assert_eq!(book.try_issue(&peer, now + RATE_WINDOW, unix), Ok(()));
    }

    #[test]
    fn expired_rows_stop_counting_before_they_are_forgotten() {
        let mut book = PeerInvoiceBook {
            reconciled: true,
            ..Default::default()
        };
        let peer = peer(3);
        let now = Instant::now();
        book.try_issue(&peer, now, 10).unwrap();
        book.commit(peer, "old".into(), 20);
        assert_eq!(book.outstanding(Some(&peer), 20), 0);
        assert!(book.try_issue(&peer, now, 20).is_ok());
    }

    #[test]
    fn failed_rate_reservation_counts_on_refusal_paths() {
        let mut book = PeerInvoiceBook {
            reconciled: true,
            ..Default::default()
        };
        let peer = peer(4);
        let now = Instant::now();
        let unix = 1_000u64;
        for _ in 0..PEER_RATE_BURST {
            book.try_issue(&peer, now, unix).unwrap();
        }
        assert_eq!(book.try_issue(&peer, now, unix), Err(InvoiceLimit::Rate));
        assert_eq!(book.try_issue(&peer, now + RATE_WINDOW, unix), Ok(()));
    }

    #[tokio::test]
    async fn inconclusive_status_lookup_keeps_the_cap_slot() {
        use async_trait::async_trait;
        use konsensus_core::traits::lightning::{
            Invoice, LightningError, LightningProvider as LP, PaymentDetails,
        };
        use std::sync::Arc;

        struct LookupFails {
            inventory: Vec<(String, u64)>,
        }

        #[async_trait]
        impl LP for LookupFails {
            async fn receive_invoice_capable(&self) -> bool {
                true
            }
            async fn pending_invoice_expiries(&self) -> Result<Vec<(String, u64)>, LightningError> {
                Ok(self.inventory.clone())
            }
            async fn get_payment_status(&self, _: &str) -> Result<PaymentDetails, LightningError> {
                Err(LightningError::PaymentNotFound("missing".into()))
            }
            async fn create_invoice(
                &self,
                _: u64,
                _: &str,
                _: u32,
            ) -> Result<Invoice, LightningError> {
                Err(LightningError::Backend("unused".into()))
            }
            async fn pay_invoice(&self, _: &str) -> Result<PaymentDetails, LightningError> {
                Err(LightningError::Backend("unused".into()))
            }
            async fn get_balance_msat(&self) -> Result<u64, LightningError> {
                Ok(0)
            }
            async fn is_available(&self) -> bool {
                true
            }
        }

        let lightning: Arc<dyn LightningProvider> = Arc::new(LookupFails {
            inventory: vec![("aa".repeat(32), 9_999)],
        });
        let mut book = PeerInvoiceBook::default();
        for n in 0..PEER_OUTSTANDING_CAP {
            book.commit(peer(1), format!("open-{n}"), 120);
        }
        let result = reconcile(book.clone(), lightning, 0).await;
        book.apply_reconciliation(result);
        assert!(book.try_issue(&peer(2), Instant::now(), 0).is_ok());
        assert_eq!(
            book.rows
                .iter()
                .filter(|row| row.peer == Some(peer(1)))
                .count(),
            PEER_OUTSTANDING_CAP
        );
        assert_eq!(
            book.try_issue(&peer(1), Instant::now(), 0),
            Err(InvoiceLimit::PeerOutstanding)
        );
    }

    #[tokio::test]
    async fn receive_capable_backends_reconcile_without_money_ready() {
        use async_trait::async_trait;
        use konsensus_core::traits::lightning::{
            Invoice, LightningError, LightningProvider as LP, PaymentDetails,
        };
        use std::sync::Arc;

        struct ReceiveOnly;

        #[async_trait]
        impl LP for ReceiveOnly {
            async fn money_ready(&self) -> bool {
                false
            }
            async fn receive_invoice_capable(&self) -> bool {
                true
            }
            async fn pending_invoice_expiries(&self) -> Result<Vec<(String, u64)>, LightningError> {
                Ok(vec![("bb".repeat(32), 500)])
            }
            async fn create_invoice(
                &self,
                _: u64,
                _: &str,
                _: u32,
            ) -> Result<Invoice, LightningError> {
                Err(LightningError::Backend("unused".into()))
            }
            async fn pay_invoice(&self, _: &str) -> Result<PaymentDetails, LightningError> {
                Err(LightningError::Backend("unused".into()))
            }
            async fn get_payment_status(&self, _: &str) -> Result<PaymentDetails, LightningError> {
                Err(LightningError::PaymentNotFound("missing".into()))
            }
            async fn get_balance_msat(&self) -> Result<u64, LightningError> {
                Ok(0)
            }
            async fn is_available(&self) -> bool {
                true
            }
        }

        let lightning: Arc<dyn LightningProvider> = Arc::new(ReceiveOnly);
        let mut book = PeerInvoiceBook::default();
        let result = reconcile(book.clone(), lightning, 0).await;
        book.apply_reconciliation(result);
        assert!(book.try_issue(&peer(1), Instant::now(), 0).is_ok());
        assert!(book.rows.iter().any(|row| row.hash == "bb".repeat(32)));
    }

    #[test]
    fn unconfirmed_creation_holds_the_peer_slot_until_it_expires() {
        let mut book = PeerInvoiceBook { reconciled: true, ..Default::default() };
        let now = Instant::now();
        let unix = 10_000u64;
        let p = peer(3);
        for i in 0..PEER_OUTSTANDING_CAP {
            book.try_issue(&p, now, unix).unwrap();
            book.hold_unconfirmed(p, &format!("req{i}"), unix + 120);
        }
        // Ambiguous failures still count: no fifth invoice for this peer.
        assert_eq!(book.try_issue(&p, now, unix), Err(InvoiceLimit::PeerOutstanding));
        assert_eq!(book.outstanding(None, unix), PEER_OUTSTANDING_CAP);
        assert_eq!(book.try_issue(&p, now + RATE_WINDOW, unix + 120), Ok(()));
    }

    #[test]
    fn retained_cleanup_backlog_stops_issuance() {
        let mut book = PeerInvoiceBook { reconciled: true, ..Default::default() };
        let unix = 20_000u64;
        // Expired rows whose wallet deletion keeps failing are retained.
        for i in 0..MAX_RETAINED_ROWS {
            book.note_unattributed(format!("stuck{i}"), unix - 1);
        }
        assert_eq!(book.outstanding(None, unix), 0);
        assert_eq!(book.try_issue(&peer(4), Instant::now(), unix), Err(InvoiceLimit::Global));
    }

    #[tokio::test]
    async fn unknown_deadline_imports_are_never_counted_or_purged() {
        use konsensus_core::traits::lightning::{Invoice, LightningError, PaymentDetails};
        struct Unknown(std::sync::Mutex<usize>);
        #[async_trait::async_trait]
        impl LightningProvider for Unknown {
            async fn receive_invoice_capable(&self) -> bool { true }
            async fn pending_invoice_expiries(&self) -> Result<Vec<(String, u64)>, LightningError> {
                Ok(vec![("ee".repeat(32), u64::MAX)])
            }
            async fn forget_pending_invoice(&self, _: &str) -> Result<bool, LightningError> {
                *self.0.lock().unwrap() += 1;
                Ok(true)
            }
            async fn create_invoice(&self, _: u64, _: &str, _: u32) -> Result<Invoice, LightningError> {
                Err(LightningError::Backend("unused".into()))
            }
            async fn pay_invoice(&self, _: &str) -> Result<PaymentDetails, LightningError> {
                Err(LightningError::Backend("unused".into()))
            }
            async fn get_payment_status(&self, _: &str) -> Result<PaymentDetails, LightningError> {
                Err(LightningError::PaymentNotFound("missing".into()))
            }
            async fn get_balance_msat(&self) -> Result<u64, LightningError> { Ok(0) }
            async fn is_available(&self) -> bool { true }
        }
        let wallet = Arc::new(Unknown(std::sync::Mutex::new(0)));
        let lightning: Arc<dyn LightningProvider> = wallet.clone();
        let mut book = PeerInvoiceBook::default();
        // Far in the future: an unknown-deadline owner invoice is still kept.
        let result = reconcile(book.clone(), lightning, u64::MAX - 1).await;
        book.apply_reconciliation(result);
        assert!(book.rows.is_empty());
        assert_eq!(*wallet.0.lock().unwrap(), 0, "an unknown-deadline invoice was deleted");
    }

    #[test]
    fn restored_invoices_count_toward_the_global_cap_only() {
        let mut book = PeerInvoiceBook {
            reconciled: true,
            ..Default::default()
        };
        let now = Instant::now();
        let unix = 1_000u64;
        for i in 0..GLOBAL_OUTSTANDING_CAP {
            book.note_unattributed(format!("u{i}"), unix + 120);
        }
        let peer = peer(9);
        assert_eq!(book.outstanding(Some(&peer), unix), 0);
        assert_eq!(book.try_issue(&peer, now, unix), Err(InvoiceLimit::Global));
    }

    /// Recipient and payer on one shared mock ledger, no network or funds.
    fn shared_wallets() -> (
        tempfile::TempDir,
        konsensus_lightning::shared_mock::SharedMockProvider,
        konsensus_lightning::shared_mock::SharedMockProvider,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("ledger.sqlite");
        let recipient =
            konsensus_lightning::shared_mock::SharedMockProvider::new(&db, "recipient", 0).unwrap();
        let payer =
            konsensus_lightning::shared_mock::SharedMockProvider::new(&db, "payer", 1_000_000)
                .unwrap();
        (dir, recipient, payer)
    }

    /// Fill the payer's slots with message invoices, as four sends whose
    /// routes failed do. Returns (created_at of the oldest, bolt11s).
    async fn fill_with_message_invoices(
        book: &mut PeerInvoiceBook,
        wallet: &dyn LightningProvider,
        payer: &NodeId,
        now: Instant,
    ) -> (u64, Vec<(String, String)>) {
        let mut issued = Vec::new();
        let mut first = u64::MAX;
        for n in 0..PEER_OUTSTANDING_CAP {
            let unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            book.try_issue(payer, now, unix).unwrap();
            let invoice = wallet
                .create_invoice(1_000, &format!("konsensus:req{n}"), INVOICE_EXPIRY_SECS)
                .await
                .unwrap();
            first = first.min(invoice.created_at);
            book.commit_message(
                *payer,
                invoice.payment_hash.clone(),
                invoice.created_at,
                invoice.created_at + u64::from(INVOICE_EXPIRY_SECS),
            );
            issued.push((invoice.payment_hash, invoice.bolt11));
        }
        (first, issued)
    }

    fn ready() -> PeerInvoiceBook {
        PeerInvoiceBook {
            reconciled: true,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn failed_sends_no_longer_lock_the_payer_out_until_expiry() {
        let (_dir, recipient, payer_wallet) = shared_wallets();
        let mut book = ready();
        let payer = peer(5);
        let now = Instant::now();
        let (created, issued) = fill_with_message_invoices(&mut book, &recipient, &payer, now).await;
        // Four unpaid invoices: the fifth request is refused, as before.
        assert_eq!(
            book.try_issue(&payer, now, created),
            Err(InvoiceLimit::PeerOutstanding)
        );
        // Before the replace age nothing is deleted: a payment may be in flight.
        let young = created + REPLACE_UNPAID_AFTER_SECS - 1;
        assert!(!make_room_for_peer(&mut book, &recipient, &payer, now, young).await);
        assert_eq!(book.outstanding(Some(&payer), young), PEER_OUTSTANDING_CAP);
        assert_eq!(recipient.pending_invoice_expiries().await.unwrap().len(), 4);

        // Unpaid for the replace age: the oldest is deleted and the payer is
        // served at once, not after the 120 s expiry.
        let stale = created + REPLACE_UNPAID_AFTER_SECS + 1;
        let later = now + RATE_WINDOW;
        assert!(make_room_for_peer(&mut book, &recipient, &payer, later, stale).await);
        assert_eq!(book.try_issue(&payer, later, stale), Ok(()));
        assert_eq!(recipient.pending_invoice_expiries().await.unwrap().len(), 3);

        // The replaced invoice can never be settled; nothing moved.
        let (dropped_hash, dropped_bolt11) = &issued[0];
        assert!(payer_wallet.pay_invoice(dropped_bolt11).await.is_err());
        assert!(recipient.get_payment_status(dropped_hash).await.is_err());
        assert_eq!(payer_wallet.get_balance_msat().await.unwrap(), 1_000_000);

        // A kept invoice still pays exactly once.
        let (kept_hash, kept_bolt11) = &issued[1];
        payer_wallet.pay_invoice(kept_bolt11).await.unwrap();
        assert_eq!(
            recipient.get_payment_status(kept_hash).await.unwrap().status,
            PaymentStatus::Settled
        );
        let _ = payer_wallet.pay_invoice(kept_bolt11).await;
        assert_eq!(payer_wallet.get_balance_msat().await.unwrap(), 999_000);
    }

    #[tokio::test]
    async fn a_paid_invoice_frees_its_slot_at_once_and_stays_settled() {
        let (_dir, recipient, payer_wallet) = shared_wallets();
        let mut book = ready();
        let payer = peer(6);
        let now = Instant::now();
        let (created, issued) = fill_with_message_invoices(&mut book, &recipient, &payer, now).await;
        payer_wallet.pay_invoice(&issued[2].1).await.unwrap();
        // Quick resends: no replace age needed, the paid row is released.
        assert!(make_room_for_peer(&mut book, &recipient, &payer, now, created).await);
        assert_eq!(book.outstanding(Some(&payer), created), PEER_OUTSTANDING_CAP - 1);
        assert_eq!(
            recipient.get_payment_status(&issued[2].0).await.unwrap().status,
            PaymentStatus::Settled,
            "a settled receipt is never deleted"
        );
        // The unpaid ones were left alone.
        assert_eq!(recipient.pending_invoice_expiries().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn call_bound_unconfirmed_and_other_peers_invoices_are_never_replaced() {
        let (_dir, recipient, _payer) = shared_wallets();
        let mut book = ready();
        let payer = peer(7);
        let other = peer(8);
        let now = Instant::now();
        let unix = 50_000u64;
        // Call-bound invoices (plain commit) and unknown creations hold the cap.
        for n in 0..PEER_OUTSTANDING_CAP - 1 {
            let invoice = recipient.create_invoice(1_000, "konsensus:call", 600).await.unwrap();
            book.commit(payer, invoice.payment_hash, unix + 600 + n as u64);
        }
        book.hold_unconfirmed(payer, "lost", unix + 120);
        let theirs = recipient.create_invoice(1_000, "konsensus:x", 120).await.unwrap();
        book.commit_message(other, theirs.payment_hash.clone(), unix - 100, unix + 20);
        assert_eq!(book.try_issue(&payer, now, unix), Err(InvoiceLimit::PeerOutstanding));
        assert!(!make_room_for_peer(&mut book, &recipient, &payer, now, unix).await);
        assert_eq!(book.outstanding(Some(&payer), unix), PEER_OUTSTANDING_CAP);
        assert_eq!(book.outstanding(Some(&other), unix), 1);
        assert_eq!(recipient.pending_invoice_expiries().await.unwrap().len(), 4);
    }

    #[tokio::test]
    async fn a_backend_that_cannot_delete_keeps_the_slot() {
        use konsensus_core::traits::lightning::{Invoice, LightningError, PaymentDetails, PaymentDirection};
        struct NoDelete;
        #[async_trait::async_trait]
        impl LightningProvider for NoDelete {
            async fn create_invoice(&self, _: u64, _: &str, _: u32) -> Result<Invoice, LightningError> {
                Err(LightningError::Backend("unused".into()))
            }
            async fn pay_invoice(&self, _: &str) -> Result<PaymentDetails, LightningError> {
                Err(LightningError::Backend("unused".into()))
            }
            async fn get_payment_status(&self, hash: &str) -> Result<PaymentDetails, LightningError> {
                Ok(PaymentDetails {
                    payment_hash: hash.into(),
                    preimage: None,
                    amount_msat: 1_000,
                    timestamp: 0,
                    memo: None,
                    fee_msat: None,
                    direction: PaymentDirection::Incoming,
                    status: PaymentStatus::Pending,
                })
            }
            async fn get_balance_msat(&self) -> Result<u64, LightningError> { Ok(0) }
            async fn is_available(&self) -> bool { true }
        }
        let mut book = ready();
        let payer = peer(9);
        let unix = 70_000u64;
        for n in 0..PEER_OUTSTANDING_CAP {
            book.commit_message(payer, format!("h{n}"), unix - 60, unix + 60);
        }
        assert!(!make_room_for_peer(&mut book, &NoDelete, &payer, Instant::now(), unix).await);
        assert_eq!(book.outstanding(Some(&payer), unix), PEER_OUTSTANDING_CAP);
    }

    #[tokio::test]
    async fn making_room_costs_rate_slots_and_never_raises_the_cap() {
        let (_dir, recipient, _payer) = shared_wallets();
        let mut book = ready();
        let payer = peer(10);
        let now = Instant::now();
        let unix = 90_000u64;
        for n in 0..PEER_OUTSTANDING_CAP {
            let invoice = recipient.create_invoice(1_000, &format!("m{n}"), 120).await.unwrap();
            book.commit_message(payer, invoice.payment_hash, unix - 60, unix + 60);
        }
        // A peer hammering at its cap runs out of rate slots: no unbounded
        // wallet work, and no slot is freed once the burst is spent.
        let mut freed = 0;
        for _ in 0..PEER_RATE_BURST + 4 {
            if make_room_for_peer(&mut book, &recipient, &payer, now, unix).await {
                freed += 1;
            }
            assert!(book.outstanding(Some(&payer), unix) <= PEER_OUTSTANDING_CAP);
        }
        assert_eq!(freed, PEER_OUTSTANDING_CAP);
        assert_eq!(book.try_issue(&payer, now, unix), Err(InvoiceLimit::Rate));
    }

    /// A wallet whose inventory read can be stale: it reports what it held
    /// when a reconciliation worker read it, while live deletes go on.
    struct RacingWallet {
        inventory: std::sync::Mutex<Vec<(String, u64)>>,
        pending: std::sync::Mutex<HashSet<String>>,
        settled: std::sync::Mutex<HashSet<String>>,
    }

    #[async_trait::async_trait]
    impl LightningProvider for RacingWallet {
        async fn receive_invoice_capable(&self) -> bool {
            true
        }
        async fn pending_invoice_expiries(
            &self,
        ) -> Result<Vec<(String, u64)>, konsensus_core::traits::lightning::LightningError> {
            Ok(self.inventory.lock().unwrap().clone())
        }
        async fn forget_pending_invoice(
            &self,
            hash: &str,
        ) -> Result<bool, konsensus_core::traits::lightning::LightningError> {
            Ok(self.pending.lock().unwrap().remove(hash))
        }
        async fn get_payment_status(
            &self,
            hash: &str,
        ) -> Result<
            konsensus_core::traits::lightning::PaymentDetails,
            konsensus_core::traits::lightning::LightningError,
        > {
            use konsensus_core::traits::lightning::{LightningError, PaymentDetails, PaymentDirection};
            let settled = self.settled.lock().unwrap().contains(hash);
            if !settled && !self.pending.lock().unwrap().contains(hash) {
                return Err(LightningError::PaymentNotFound(hash.into()));
            }
            let status = if settled { PaymentStatus::Settled } else { PaymentStatus::Pending };
            Ok(PaymentDetails {
                payment_hash: hash.into(),
                preimage: None,
                amount_msat: 1_000,
                timestamp: 0,
                memo: None,
                fee_msat: None,
                direction: PaymentDirection::Incoming,
                status,
            })
        }
        async fn create_invoice(
            &self,
            _: u64,
            _: &str,
            _: u32,
        ) -> Result<
            konsensus_core::traits::lightning::Invoice,
            konsensus_core::traits::lightning::LightningError,
        > {
            Err(konsensus_core::traits::lightning::LightningError::Backend("unused".into()))
        }
        async fn pay_invoice(
            &self,
            _: &str,
        ) -> Result<
            konsensus_core::traits::lightning::PaymentDetails,
            konsensus_core::traits::lightning::LightningError,
        > {
            Err(konsensus_core::traits::lightning::LightningError::Backend("unused".into()))
        }
        async fn get_balance_msat(&self) -> Result<u64, konsensus_core::traits::lightning::LightningError> {
            Ok(0)
        }
        async fn is_available(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn a_stale_reconciliation_never_brings_back_a_replaced_invoice() {
        let wallet = Arc::new(RacingWallet {
            inventory: std::sync::Mutex::new(Vec::new()),
            pending: std::sync::Mutex::new(HashSet::new()),
            settled: std::sync::Mutex::new(HashSet::new()),
        });
        let lightning: Arc<dyn LightningProvider> = wallet.clone();
        let payer = peer(11);
        let unix = 100_000u64;
        let mut book = ready();
        let start = Instant::now();
        // More races than the book may retain: each must leave nothing behind.
        for n in 0..=MAX_RETAINED_ROWS {
            let hash = format!("{n:064x}");
            wallet.pending.lock().unwrap().insert(hash.clone());
            book.commit_message(payer, hash.clone(), unix - 60, unix + 60);
            // The worker takes its snapshot and reads the wallet ...
            let snapshot = book.clone();
            *wallet.inventory.lock().unwrap() = vec![(hash.clone(), unix + 60)];
            // ... while the live book replaces the stale invoice.
            let now = start + RATE_WINDOW * (n as u32 + 1);
            assert!(make_room_for_peer(&mut book, lightning.as_ref(), &payer, now, unix).await);
            let result = reconcile(snapshot, lightning.clone(), unix).await;
            book.apply_reconciliation(result);
            assert!(
                !book.rows.iter().any(|row| row.hash == hash),
                "race {n}: a replaced invoice was re-imported"
            );
        }
        assert!(book.rows.is_empty());
        assert_eq!(
            book.try_issue(&peer(12), start + RATE_WINDOW * 200, unix),
            Ok(()),
            "service invoices must not be blocked by replaced invoices"
        );
    }

    #[tokio::test]
    async fn an_expired_row_the_wallet_no_longer_knows_ages_out() {
        let wallet = RacingWallet {
            inventory: std::sync::Mutex::new(Vec::new()),
            pending: std::sync::Mutex::new(HashSet::new()),
            settled: std::sync::Mutex::new(HashSet::new()),
        };
        let unix = 200_000u64;
        let mut book = ready();
        book.note_unattributed("aa".repeat(32), unix - 1);
        // Not yet expired and missing: inconclusive, keep it (see
        // inconclusive_status_lookup_keeps_the_cap_slot).
        book.note_unattributed("bb".repeat(32), unix + 60);
        purge_expired_peer_invoices(&mut book, &wallet, unix).await;
        assert!(!book.rows.iter().any(|row| row.hash == "aa".repeat(32)));
        assert!(book.rows.iter().any(|row| row.hash == "bb".repeat(32)));
    }

    #[test]
    fn a_replacement_uses_the_rate_slot_making_room_reserved() {
        let mut book = ready();
        let payer = peer(13);
        let now = Instant::now();
        let unix = 300_000u64;
        // Spend all but one rate slot: three already-expired rows, four live.
        for n in 0..PEER_RATE_BURST - 1 {
            book.try_issue(&payer, now, unix).unwrap();
            let expires_at = if n < 3 { unix } else { unix + 60 };
            book.commit_message(payer, format!("r{n}"), unix - 60, expires_at);
        }
        assert_eq!(book.try_issue(&payer, now, unix), Err(InvoiceLimit::PeerOutstanding));
        // The last slot pays for making room; the replacement needs no other.
        book.take_rate(&payer, now).unwrap();
        book.rows.retain(|row| row.hash != "r3");
        assert_eq!(book.try_issue_reserved(&payer, unix), Ok(()));
        assert_eq!(book.try_issue(&payer, now, unix), Err(InvoiceLimit::Rate));
    }

    #[tokio::test]
    async fn a_stale_reconciliation_never_brings_back_a_released_paid_invoice() {
        let wallet = Arc::new(RacingWallet {
            inventory: std::sync::Mutex::new(Vec::new()),
            pending: std::sync::Mutex::new(HashSet::new()),
            settled: std::sync::Mutex::new(HashSet::new()),
        });
        let lightning: Arc<dyn LightningProvider> = wallet.clone();
        let payer = peer(14);
        let unix = 400_000u64;
        let mut book = ready();
        let hashes: Vec<String> = (0..PEER_OUTSTANDING_CAP).map(|n| format!("{:064x}", 0xa0 + n)).collect();
        for hash in &hashes {
            wallet.pending.lock().unwrap().insert(hash.clone());
            book.commit_message(payer, hash.clone(), unix - 5, unix + 115);
        }
        // The wallet keeps listing a paid invoice's expiry until it is swept.
        *wallet.inventory.lock().unwrap() =
            hashes.iter().map(|hash| (hash.clone(), unix + 115)).collect();
        // The worker reads every invoice while all are still pending ...
        let result = reconcile(book.clone(), lightning.clone(), unix).await;
        // ... then the payer pays the first one, and the live book releases it.
        wallet.pending.lock().unwrap().remove(&hashes[0]);
        wallet.settled.lock().unwrap().insert(hashes[0].clone());
        assert!(make_room_for_peer(&mut book, lightning.as_ref(), &payer, Instant::now(), unix).await);
        assert_eq!(book.outstanding(None, unix), PEER_OUTSTANDING_CAP - 1);
        book.apply_reconciliation(result);
        assert!(
            !book.rows.iter().any(|row| row.hash == hashes[0]),
            "a released paid invoice was re-imported"
        );
        assert_eq!(book.outstanding(None, unix), PEER_OUTSTANDING_CAP - 1);
    }
}
