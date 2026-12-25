//! Serializes owner-initiated on-chain operations through their asynchronous outcome.

use std::{future::Future, sync::Arc, time::Duration};

use konsensus_core::traits::lightning::{ChannelOpenResult, ChannelOpenStatus, LightningError};
use tokio::sync::Mutex;

/// Read a destination address and require it to be one on `network`.
///
/// The address alone cannot tell every network apart. Mainnet is always told
/// from the test networks, and regtest from testnet and signet in the
/// `bcrt1`/`tb1` forms. Testnet and signet share `tb1`, and all test networks
/// share the older base58 forms (`m`, `n`, `2`), so those pass on each other.
pub(crate) fn destination(
    address: &str,
    network: bitcoin::Network,
) -> Result<bitcoin::Address, LightningError> {
    use bitcoin::address::{Address, NetworkUnchecked};
    address
        .parse::<Address<NetworkUnchecked>>()
        .map_err(|e| LightningError::PaymentNotDispatched(format!("invalid address: {e}")))?
        .require_network(network)
        .map_err(|_| {
            LightningError::PaymentNotDispatched(format!(
                "address belongs to another Bitcoin network; this node is on {network}, so nothing was sent"
            ))
        })
}

const POLL_INTERVAL: Duration = Duration::from_millis(250);
const FUNDING_TIMEOUT: Duration = Duration::from_secs(60);
const BROADCAST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Default)]
pub(crate) struct OnchainOperations {
    lock: Arc<Mutex<()>>,
}

impl OnchainOperations {
    pub(crate) fn new(lock: Arc<Mutex<()>>) -> Self {
        Self { lock }
    }

    pub(crate) async fn run<T, F>(&self, operation: F) -> Result<T, LightningError>
    where
        T: Send + 'static,
        F: Future<Output = Result<T, LightningError>> + Send + 'static,
    {
        // Cancellation while queued is harmless. Once dispatched, the worker owns
        // the lock until verification finishes even if the HTTP caller goes away.
        let guard = self.lock.clone().lock_owned().await;
        tokio::spawn(async move {
            let _guard = guard;
            let result = operation.await;
            if let Err(error) = &result {
                tracing::warn!(%error, "on-chain operation did not complete successfully");
            }
            result
        })
        .await
        .map_err(|e| LightningError::Backend(format!("on-chain operation worker failed: {e}")))?
    }
}

#[derive(Clone)]
pub(crate) struct ChainVisibility {
    pub(crate) node: Arc<ldk_node::Node>,
    pub(crate) bitcoind: Option<Arc<konsensus_chain::BitcoindProvider>>,
    pub(crate) electrum: Option<Arc<konsensus_chain::ElectrumProvider>>,
}

impl ChainVisibility {
    pub(crate) async fn tx_visible(&self, txid: String) -> Result<bool, String> {
        if let Some(rpc) = &self.bitcoind {
            rpc.tx_visible(&txid).await.map_err(|e| e.to_string())
        } else if let Some(server) = &self.electrum {
            server.tx_visible(&txid).await.map_err(|e| e.to_string())
        } else {
            let txid = txid.parse().map_err(|_| "invalid transaction id".to_owned())?;
            self.node.funding_present(txid).await.map_err(|e| e.to_string())
        }
    }
}

/// The same reconciliation runs at startup and about once a minute. An
/// affirmative not-found result is required; transport or index errors retain
/// ownership. Absence inside the 24-hour window keeps the inputs reserved. A
/// plain on-chain send is offered again only while more than an hour remains
/// before that release. A channel funding transaction is not offered from
/// this path. Expiry of the 24-hour window is the last resort that releases
/// the inputs. A failure while offering one transaction does not skip the
/// others: each reservation is reconciled on its own.
pub(crate) async fn reconcile_local_spends(
    node: &Arc<ldk_node::Node>,
    chain: &ChainVisibility,
    cursor: &mut ReconcileCursor,
) {
    reconcile_local_spends_with(node, |id| chain.tx_visible(id), cursor).await;
}

/// Where the next reconciliation pass starts.
#[derive(Debug, Default)]
pub(crate) struct ReconcileCursor {
    /// The last reservation a pass reached; the next pass starts after it.
    after: Option<ldk_node::bitcoin::Txid>,
    /// A row whose release failed, or had not returned when the pass budget
    /// ended. The next pass tries it first, once. If it fails again it waits
    /// for its turn, so a row that keeps failing cannot starve the others.
    retry: Option<ldk_node::bitcoin::Txid>,
}

async fn reconcile_local_spends_with<F, Fut>(
    node: &Arc<ldk_node::Node>,
    visible: F,
    cursor: &mut ReconcileCursor,
) where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<bool, String>>,
{
    let release_node = Arc::clone(node);
    let release = move |txid, visible| {
        release_node
            .reconcile_local_spend(txid, visible)
            .map_err(|error| error.to_string())
    };
    reconcile_rows_with(node, visible, release, cursor).await;
}

/// `release` reconciles one row after its lookup. It runs on a blocking
/// thread with the gate held.
async fn reconcile_rows_with<F, Fut, R>(
    node: &Arc<ldk_node::Node>,
    mut visible: F,
    release: R,
    cursor: &mut ReconcileCursor,
) where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<bool, String>>,
    R: Fn(ldk_node::bitcoin::Txid, bool) -> Result<(), String> + Clone + Send + 'static,
{
    // One total budget, including gate acquisition, bounds startup/recovery.
    // Yield the gate between rows so an owner release or urgent bump can run.
    let mut reservations = node.local_spend_reservations();
    reservations.sort_by_key(|r| r.txid);
    if let Some(last) = cursor.after {
        let next = reservations.partition_point(|r| r.txid <= last);
        reservations.rotate_left(next);
    }
    let retry = cursor.retry.take();
    if let Some(i) = retry.and_then(|retry| reservations.iter().position(|r| r.txid == retry)) {
        let row = reservations.remove(i);
        reservations.insert(0, row);
    }
    let pass = async {
        for reservation in reservations {
            let guard = node.onchain_operation_lock().lock_owned().await;
            let txid = reservation.txid;
            let retried = retry == Some(txid);
            // Advance before querying: one hung source lookup cannot starve
            // every later reservation across all subsequent bounded passes.
            // A retried row is out of turn and does not move the cursor.
            if !retried {
                cursor.after = Some(txid);
            }
            match visible(txid.to_string()).await {
                Ok(visible) => {
                    // Until the release returns, count it as failed: if the
                    // budget ends first, the next pass starts with this row.
                    let earlier = if retried {
                        cursor.retry
                    } else {
                        cursor.retry.replace(txid)
                    };
                    // A release can wait for a broadcast in flight. Run it off
                    // the async workers, like the owner release. The gate moves
                    // with it, so it stays held until the call returns even if
                    // the pass budget ends first.
                    let release = release.clone();
                    let outcome = tokio::task::spawn_blocking(move || {
                        let _guard = guard;
                        release(txid, visible)
                    })
                    .await;
                    match outcome {
                        Ok(Ok(())) => cursor.retry = earlier,
                        Ok(Err(error)) => tracing::warn!(
                            %txid,
                            %error,
                            "local spend reconciliation persistence failed"
                        ),
                        Err(error) => tracing::warn!(
                            %txid,
                            %error,
                            "local spend reconciliation task failed; reservation retained"
                        ),
                    }
                }
                Err(_) => {
                    tracing::warn!(%txid, "local spend lookup unavailable; reservation retained")
                }
            }
        }
    };
    if tokio::time::timeout(BROADCAST_TIMEOUT, pass).await.is_err() {
        tracing::warn!(
            "local spend reconciliation budget exhausted; remaining reservations retained"
        );
    }
}

/// Caller holds the operation gate across the lookup and durable release.
/// Only the configured source's definitive not-found result permits release.
pub(crate) async fn release_local_spend_with<F, Fut>(
    node: Arc<ldk_node::Node>,
    txid: ldk_node::bitcoin::Txid,
    visible: F,
) -> Result<(), LightningError>
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = Result<bool, String>>,
{
    match tokio::time::timeout(BROADCAST_TIMEOUT, visible(txid.to_string())).await {
        Ok(Ok(false)) => {}
        Ok(Ok(true)) => return Err(LightningError::Backend(format!(
            "cannot release {txid}: transaction is visible to the chain source; reservation retained"
        ))),
        Ok(Err(_)) => return Err(LightningError::Backend(format!(
            "cannot release {txid}: chain-source lookup is inconclusive; reservation retained"
        ))),
        Err(_) => return Err(LightningError::Backend(format!(
            "cannot release {txid}: chain-source lookup timed out; reservation retained"
        ))),
    }
    tokio::task::spawn_blocking(move || node.release_local_spend(txid))
        .await
        .map_err(|e| LightningError::Backend(e.to_string()))?
        .map_err(|e| LightningError::Backend(e.to_string()))
}

pub(crate) async fn verify_broadcast<F, Fut>(
    txid: &str,
    mut visible: F,
) -> Result<(), LightningError>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<bool, String>>,
{
    let result = tokio::time::timeout(BROADCAST_TIMEOUT, async {
        loop {
            if matches!(visible(txid.to_owned()).await, Ok(true)) {
                return Ok::<(), String>(());
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    })
    .await;
    match result {
        Ok(Ok(())) => Ok(()),
        _ => Err(LightningError::BroadcastUnconfirmed {
            txid: txid.to_owned(),
        }),
    }
}

pub(crate) async fn finish_channel_open<F, V, Fut>(
    channel_id: String,
    mut funding_txid: F,
    visible: V,
) -> Result<ChannelOpenResult, LightningError>
where
    F: FnMut() -> Result<Option<String>, LightningError>,
    V: FnMut(String) -> Fut,
    Fut: Future<Output = Result<bool, String>>,
{
    let txid = tokio::time::timeout(FUNDING_TIMEOUT, async {
        loop {
            if let Some(txid) = funding_txid()? {
                return Ok::<_, LightningError>(txid);
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }).await.map_err(|_| LightningError::Backend(format!(
        "channel {channel_id}: funding transaction unavailable after 60s; outcome uncertain; inspect channel before retrying"
    )))??;
    let status = match verify_broadcast(&txid, visible).await {
        Ok(()) => ChannelOpenStatus::Opening,
        Err(_) => ChannelOpenStatus::PendingVisibility,
    };
    Ok(ChannelOpenResult {
        user_channel_id: None,
        funding_txo: None,
        funding_fee: None,
        channel_id,
        funding_txid: Some(txid),
        status,
    })
}

/// Cooperative close negotiates asynchronously; hold the shared gate until LDK
/// removes the channel, or report uncertainty on timeout. This never force-closes.
pub(crate) async fn finish_channel_close(
    channel_id: &str,
    mut still_open: impl FnMut() -> bool,
) -> Result<Option<String>, LightningError> {
    tokio::time::timeout(FUNDING_TIMEOUT, async {
        while still_open() {
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    })
    .await
    .map_err(|_| {
        LightningError::Backend(format!(
            "channel {channel_id}: close not completed after 60s; inspect channel before retrying"
        ))
    })?;
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    #[tokio::test]
    async fn gate_remains_owned_after_caller_cancellation() {
        let gate = Arc::new(OnchainOperations::default());
        let entered = Arc::new(Notify::new());
        let finish = Arc::new(Notify::new());
        let first = {
            let (gate, entered, finish) = (gate.clone(), entered.clone(), finish.clone());
            tokio::spawn(async move {
                gate.run(async move {
                    entered.notify_one();
                    finish.notified().await;
                    Ok(())
                })
                .await
            })
        };
        entered.notified().await;
        first.abort();
        let _ = first.await;
        let second_entered = Arc::new(AtomicBool::new(false));
        let second = {
            let (gate, flag) = (gate.clone(), second_entered.clone());
            tokio::spawn(async move {
                gate.run(async move {
                    flag.store(true, Ordering::SeqCst);
                    Ok(())
                })
                .await
            })
        };
        // Let the second caller try to enter; the cancelled first still owns the gate.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(!second_entered.load(Ordering::SeqCst));
        finish.notify_one();
        second.await.unwrap().unwrap();
        assert!(second_entered.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn separate_nodes_are_not_serialized_together() {
        let first = OnchainOperations::default();
        let second = OnchainOperations::default();
        let entered = Arc::new(Notify::new());
        let finish = Arc::new(Notify::new());
        let pending = {
            let (entered, finish) = (entered.clone(), finish.clone());
            tokio::spawn(async move {
                first
                    .run(async move {
                        entered.notify_one();
                        finish.notified().await;
                        Ok(())
                    })
                    .await
            })
        };
        entered.notified().await;
        second.run(async { Ok(()) }).await.unwrap();
        finish.notify_one();
        pending.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn slow_or_unavailable_visibility_returns_pending_with_channel_and_txid() {
        for visible in [Ok(false), Err("lookup unavailable".to_string())] {
            let result = finish_channel_open(
                "UserChannelId(7)".into(),
                || Ok(Some("funding-tx".into())),
                |_| std::future::ready(visible.clone()),
            )
            .await
            .unwrap();
            assert_eq!(result.channel_id, "UserChannelId(7)");
            assert_eq!(result.funding_txid.as_deref(), Some("funding-tx"));
            assert_eq!(result.status, ChannelOpenStatus::PendingVisibility);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn lookup_error_is_retried_until_visible() {
        let mut attempts = 0;
        verify_broadcast("funding-tx", |_| {
            attempts += 1;
            std::future::ready(if attempts == 1 {
                Err("temporary lookup failure".into())
            } else {
                Ok(true)
            })
        })
        .await
        .unwrap();
        assert_eq!(attempts, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_funding_handshake_is_bounded() {
        let error = finish_channel_open(
            "UserChannelId(9)".into(),
            || Ok(None),
            |_| std::future::ready(Ok(true)),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("UserChannelId(9)"));
    }

    #[tokio::test(start_paused = true)]
    async fn normal_single_open_waits_for_funding_and_acceptance() {
        let mut funding_polls = 0;
        let mut visibility_polls = 0;
        let result = finish_channel_open(
            "UserChannelId(7)".into(),
            || {
                funding_polls += 1;
                Ok((funding_polls > 1).then(|| "funding-tx".into()))
            },
            |txid| {
                assert_eq!(txid, "funding-tx");
                visibility_polls += 1;
                std::future::ready(Ok(visibility_polls > 1))
            },
        )
        .await
        .unwrap();
        assert_eq!(result.channel_id, "UserChannelId(7)");
        assert_eq!(result.status, ChannelOpenStatus::Opening);
        assert_eq!(funding_polls, 2);
        assert_eq!(visibility_polls, 2);
    }
    fn restarted_reservations() -> (tempfile::TempDir, Arc<ldk_node::Node>) {
        restarted_reservations_with(|_| {})
    }

    fn restarted_reservations_with(
        chain_source: impl FnOnce(&mut ldk_node::Builder),
    ) -> (tempfile::TempDir, Arc<ldk_node::Node>) {
        use bitcoin::{
            absolute::LockTime, transaction::Version, Amount, ScriptBuf, Transaction, TxIn, TxOut,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut builder = ldk_node::Builder::new();
        builder.set_network(bitcoin::Network::Regtest);
        builder.set_entropy_seed_bytes([73; 64]);
        builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
        drop(builder.build_with_fs_store().unwrap());
        let rows = dir.path().join("fs_store/bitsov_local_spends");
        std::fs::create_dir_all(&rows).unwrap();
        for amount in [100, 200, 300] {
            let tx = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn::default()],
                output: vec![TxOut {
                    value: Amount::from_sat(amount),
                    script_pubkey: ScriptBuf::new(),
                }],
            };
            let mut row = vec![2, 0, 0];
            row.extend(1_u64.to_le_bytes());
            row.extend(0_u64.to_le_bytes());
            row.extend(bitcoin::consensus::serialize(&tx));
            std::fs::write(rows.join(tx.compute_txid().to_string()), row).unwrap();
        }
        std::fs::write(rows.join("malformed"), [9]).unwrap();
        chain_source(&mut builder);
        (dir, Arc::new(builder.build_with_fs_store().unwrap()))
    }

    #[tokio::test(start_paused = true)]
    async fn owner_release_requires_definitive_absence() {
        for (visibility, refused) in [
            (Ok(true), true),
            (Err("lookup failed".into()), true),
            (Ok(false), false),
        ] {
            let (dir, node) = restarted_reservations();
            let txid = node.local_spend_reservations()[0].txid;
            let gate = OnchainOperations::new(node.onchain_operation_lock());
            let worker_node = node.clone();
            let result = gate
                .run(async move {
                    release_local_spend_with(worker_node, txid, |id| {
                        assert_eq!(id, txid.to_string());
                        std::future::ready(visibility)
                    })
                    .await
                })
                .await;
            assert_eq!(result.is_err(), refused);
            if let Err(error) = result {
                assert!(error.to_string().contains("reservation retained"));
            }
            assert_eq!(
                node.local_spend_reservations().len(),
                if refused { 3 } else { 2 }
            );
            assert_eq!(
                dir.path()
                    .join("fs_store/bitsov_local_spends")
                    .join(txid.to_string())
                    .exists(),
                refused
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn owner_release_retains_reservation_on_lookup_timeout() {
        let (_dir, node) = restarted_reservations();
        let txid = node.local_spend_reservations()[0].txid;
        let gate = OnchainOperations::new(node.onchain_operation_lock());
        let worker_node = node.clone();
        let result = gate
            .run(async move {
                release_local_spend_with(worker_node, txid, |_| {
                    std::future::pending::<Result<bool, String>>()
                })
                .await
            })
            .await;
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("reservation retained"));
        assert_eq!(node.local_spend_reservations().len(), 3);
        assert!(node.onchain_operation_lock().try_lock().is_ok());
    }

    #[tokio::test]
    async fn owner_release_without_chain_source_is_inconclusive() {
        use konsensus_core::traits::lightning::LightningProvider;
        let (_dir, node) = restarted_reservations();
        let provider = crate::ldk::LdkProvider::from_node(node.clone());
        let txid = node.local_spend_reservations()[0].txid;
        assert!(provider
            .release_local_spend(&txid.to_string())
            .await
            .is_err());
        assert_eq!(node.local_spend_reservations().len(), 3);
    }

    #[tokio::test]
    async fn reconciliation_without_chain_source_keeps_reservations() {
        let (_dir, node) = restarted_reservations();
        let chain = ChainVisibility { node: node.clone(), bitcoind: None, electrum: None };
        let mut cursor = ReconcileCursor::default();
        reconcile_local_spends(&node, &chain, &mut cursor).await;
        assert_eq!(node.local_spend_reservations().len(), 3);
        assert!(node.local_spend_reservations().iter().all(|row| row.last_seen_at.is_none()));
    }

    /// Two real sources that both answer "not found". That frees coins and drops
    /// a balance only while both may be asked: with one or both out of use, or
    /// one that has not shown its network yet, nothing is proven.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn absence_needs_every_configured_source() {
        use konsensus_chain::bearer::BearerFailover;
        use konsensus_core::traits::lightning::LightningProvider;
        let mut urls = Vec::new();
        for _ in 0..2 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            urls.push(format!("http://{}", listener.local_addr().unwrap()));
            let app = axum::Router::new()
                .fallback(|| async { (axum::http::StatusCode::NOT_FOUND, "not found") });
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        }
        for (verified, banned, proven) in [
            ([true, true], vec![], true),
            ([true, false], vec![], false),
            ([false, true], vec![], false),
            ([true, true], vec![0], false),
            ([true, true], vec![1], false),
            ([true, true], vec![0, 1], false),
        ] {
            let case = format!("verified {verified:?}, on another network {banned:?}");
            let node = || {
                let transport =
                    BearerFailover::without_credentials(&urls[0], &urls[1], verified).unwrap();
                for source in &banned {
                    transport.mismatched(&urls[*source]);
                }
                restarted_reservations_with(|builder| {
                    builder.set_chain_source_esplora_with_transport(
                        urls[0].clone(),
                        None,
                        transport,
                    );
                })
            };

            // The owner asks to release one reservation.
            let (_dir, released) = node();
            let provider = crate::ldk::LdkProvider::from_node(released.clone());
            let txid = released.local_spend_reservations()[0].txid;
            let result = provider.release_local_spend(&txid.to_string()).await;
            assert_eq!(result.is_ok(), proven, "{case}");
            let left = released.local_spend_reservations().len();
            assert_eq!(left, if proven { 2 } else { 3 }, "{case}");

            // The regular pass, for reservations older than 24 hours.
            let (_dir, reconciled) = node();
            let chain = ChainVisibility {
                node: reconciled.clone(),
                bitcoind: None,
                electrum: None,
            };
            reconcile_local_spends(&reconciled, &chain, &mut ReconcileCursor::default()).await;
            let left = reconciled.local_spend_reservations().len();
            assert_eq!(left, if proven { 0 } else { 3 }, "{case}");

            // A closed channel's balance.
            let mut balances = crate::balance::tests::balances();
            balances.lightning_balances = vec![crate::balance::tests::on_close()];
            let result = crate::balance::verify_closed_funding(
                &mut balances,
                &Default::default(),
                |_| async {
                    let present = reconciled.funding_present(txid).await;
                    present.map_err(|error| LightningError::Backend(error.to_string()))
                },
            )
            .await;
            assert_eq!(result.is_ok(), proven, "{case}");
            let left = balances.lightning_balances.len();
            assert_eq!(left, if proven { 0 } else { 1 }, "{case}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn startup_reconciliation_retains_on_lookup_error_then_releases_absent_rows() {
        let (_dir, node) = restarted_reservations();
        let provider = crate::ldk::LdkProvider::from_node(node.clone());
        use konsensus_core::traits::lightning::LightningProvider;
        assert_eq!(provider.local_spend_diagnostics().unreadable_rows, 1);
        let mut cursor = ReconcileCursor::default();
        reconcile_local_spends_with(
            &node,
            |_| std::future::ready(Err("lookup failed".into())),
            &mut cursor,
        )
        .await;
        assert_eq!(node.local_spend_reservations().len(), 3);
        reconcile_local_spends_with(&node, |_| std::future::ready(Ok(false)), &mut cursor).await;
        assert!(node.local_spend_reservations().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn reconciliation_has_total_budget_releases_gate_and_resumes_after_hung_row() {
        let (_dir, node) = restarted_reservations();
        let mut cursor = ReconcileCursor::default();
        let started = tokio::time::Instant::now();
        reconcile_local_spends_with(
            &node,
            |_| std::future::pending::<Result<bool, String>>(),
            &mut cursor,
        )
        .await;
        assert_eq!(started.elapsed(), Duration::from_secs(10));
        assert!(node.onchain_operation_lock().try_lock().is_ok());
        assert_eq!(node.local_spend_reservations().len(), 3);
        let hung = cursor.after.unwrap();
        let mut first_lookup = None;
        reconcile_local_spends_with(
            &node,
            |id| {
                first_lookup.get_or_insert(id);
                std::future::ready(Ok(false))
            },
            &mut cursor,
        )
        .await;
        assert_ne!(first_lookup.unwrap(), hung.to_string());
        assert!(node.local_spend_reservations().is_empty());
    }

    /// A row whose release fails is tried first in the next pass, not only
    /// after the cursor has gone round every other reservation.
    #[tokio::test(start_paused = true)]
    async fn a_failed_release_is_retried_first_in_the_next_pass() {
        let (_dir, node) = restarted_reservations();
        let mut rows: Vec<_> = node.local_spend_reservations().iter().map(|r| r.txid).collect();
        rows.sort();
        let (failing, hung) = (rows[0], rows[1]);
        let mut cursor = ReconcileCursor::default();
        // The first row's release fails; the pass budget then ends on a hung
        // lookup of the second.
        reconcile_rows_with(
            &node,
            |id| {
                let hang = id == hung.to_string();
                async move {
                    if hang {
                        std::future::pending::<()>().await;
                    }
                    Ok(false)
                }
            },
            move |txid, _| {
                if txid == failing {
                    Err("release refused".into())
                } else {
                    Ok(())
                }
            },
            &mut cursor,
        )
        .await;
        let mut lookups = Vec::new();
        reconcile_rows_with(
            &node,
            |id| {
                lookups.push(id);
                std::future::ready(Ok(false))
            },
            |_, _| Ok(()),
            &mut cursor,
        )
        .await;
        assert_eq!(lookups.first(), Some(&failing.to_string()), "the failed row comes first");
        assert_eq!(lookups.len(), 3, "every row is still reconciled once");
    }
}
