// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

pub(crate) mod bitcoind;
mod bitcoind_rpc_auth;
mod electrum;
mod esplora;
mod broadcast;
mod rate_limit;
pub(crate) mod sync_health;
mod sync_retry;
use sync_health::{ChainSyncFailure, SyncHealth};
pub use bitcoind_rpc_auth::{BitcoindCredentialsReload, BitcoindNetworkMismatch};

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use bitcoin::{Script, Transaction, Txid};
use lightning::chain::{BestBlock, Filter};
use lightning_block_sync::gossip::UtxoSource;

use crate::chain::bitcoind::BitcoindChainSource;
use crate::chain::electrum::ElectrumChainSource;
use crate::chain::esplora::EsploraChainSource;
use crate::config::{
	BackgroundSyncConfig, BitcoindRestClientConfig, Config, ElectrumSyncConfig, EsploraSyncConfig,
	RESOLVED_CHANNEL_MONITOR_ARCHIVAL_INTERVAL,
};
use crate::fee_estimator::OnchainFeeEstimator;
use crate::io::utils::write_node_metrics;
use crate::logger::{log_debug, log_info, LdkLogger, Logger};
use crate::runtime::Runtime;
use crate::types::{Broadcaster, ChainMonitor, ChannelManager, DynStore, Sweeper, Wallet};
use crate::{BuildError, Error, NodeMetrics};

pub(crate) enum WalletSyncStatus {
	Completed,
	InProgress { subscribers: tokio::sync::broadcast::Sender<Result<(), Error>> },
}

impl WalletSyncStatus {
	// Always release ownership, including when shutdown cancels this future.
	async fn run(
		status: &Mutex<Self>, timeout: Duration, timeout_error: Error,
		work: impl std::future::Future<Output = Result<(), Error>>,
	) -> Result<(), Error> {
		let receiver = status.lock().unwrap().register_or_subscribe_pending_sync();
		if let Some(mut receiver) = receiver {
			return tokio::time::timeout(timeout, receiver.recv())
				.await
				.map_err(|_| timeout_error)?
				.unwrap_or(Err(Error::WalletOperationFailed));
		}
		let mut guard = WalletSyncGuard { status, result: Err(timeout_error) };
		guard.result = tokio::time::timeout(timeout, work).await.unwrap_or(Err(timeout_error));
		guard.result
	}

	fn register_or_subscribe_pending_sync(
		&mut self,
	) -> Option<tokio::sync::broadcast::Receiver<Result<(), Error>>> {
		match self {
			WalletSyncStatus::Completed => {
				// We're first to register for a sync.
				let (tx, _) = tokio::sync::broadcast::channel(1);
				*self = WalletSyncStatus::InProgress { subscribers: tx };
				None
			},
			WalletSyncStatus::InProgress { subscribers } => {
				// A sync is in-progress, we subscribe.
				let rx = subscribers.subscribe();
				Some(rx)
			},
		}
	}

	fn propagate_result_to_subscribers(&mut self, res: Result<(), Error>) {
		// Send the notification to any other tasks that might be waiting on it by now.
		{
			match self {
				WalletSyncStatus::Completed => {
					// No sync in-progress, do nothing.
					return;
				},
				WalletSyncStatus::InProgress { subscribers } => {
					// A sync is in-progress, we notify subscribers.
					// A subscriber can disappear between receiver_count and send.
					// No receivers is normal (e.g. a caller timed out), not a panic.
					let _ = subscribers.send(res);
					*self = WalletSyncStatus::Completed;
				},
			}
		}
	}
}

struct WalletSyncGuard<'a> {
	status: &'a Mutex<WalletSyncStatus>,
	result: Result<(), Error>,
}

impl Drop for WalletSyncGuard<'_> {
	fn drop(&mut self) {
		self.status.lock().unwrap().propagate_result_to_subscribers(self.result);
	}
}

type FundingVerifier = Arc<dyn Fn(Txid) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, Error>> + Send>> + Send + Sync>;

/// Hold the local-spend permit from before the blocking broadcast until that
/// call returns. A release during the call waits, then keeps the reservation.
/// If this future is dropped mid-call (the broadcast worker was stopped), the
/// submission ends once the call itself has let go of the hold it was given.
/// A call that runs on a detached blocking thread must keep the hold until
/// that thread finishes, so a release keeps waiting (and refusing) until then.
pub(super) async fn submit_while_reserved<F: Future<Output = ()>>(
	submission: &dyn crate::tx_broadcaster::SpendSubmission,
	logger: &Logger,
	tx: &Transaction,
	call: impl FnOnce(crate::tx_broadcaster::SubmissionHold) -> F,
) {
	let txid = tx.compute_txid();
	let guard =
		if submission.submission_allowed(txid) { submission.begin_submission(txid) } else { None };
	let Some(guard) = guard else {
		log_info!(
			logger,
			"Stopped broadcast of {} because its reservation no longer allows it",
			txid
		);
		return;
	};
	call(guard.hold()).await;
	if !guard.finish() {
		log_info!(
			logger,
			"Broadcast of {} overlapped a release; the reservation stays",
			txid
		);
	}
}

/// Test stand-in for the blocking Core or Electrum broadcast. The permit stays
/// held until `submit` returns, the same way an Esplora POST is owned.
pub(crate) trait BroadcastStandIn: Send + Sync {
	fn submit<'a>(
		&'a self, tx: &'a Transaction,
	) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

pub(crate) struct ChainSource {
	kind: ChainSourceKind,
	sync_health: RwLock<SyncHealth>,
	funding_verifier: RwLock<Option<FundingVerifier>>,
	broadcast_stand_in: Mutex<Option<Arc<dyn BroadcastStandIn>>>,
	tx_broadcaster: Arc<Broadcaster>,
	logger: Arc<Logger>,
}

enum ChainSourceKind {
	Esplora(EsploraChainSource),
	Electrum(ElectrumChainSource),
	Bitcoind(BitcoindChainSource),
}

impl ChainSource {
    pub(crate) fn set_funding_verifier<F, Fut>(&self, verify: F)
    where F: Fn(Txid) -> Fut + Send + Sync + 'static,
          Fut: std::future::Future<Output = Result<bool, Error>> + Send + 'static {
        *self.funding_verifier.write().unwrap() = Some(Arc::new(move |txid| Box::pin(verify(txid))));
    }
    pub(crate) async fn funding_present(&self, txid: Txid) -> Result<bool, Error> {
        let verifier = self.funding_verifier.read().unwrap().clone();
        if let Some(verifier) = verifier { return verifier(txid).await; }
        match &self.kind {
            ChainSourceKind::Esplora(source) => source.funding_present(txid).await,
            _ => Err(Error::TxSyncFailed), // Missing indexed evidence is inconclusive.
        }
    }

	pub(crate) fn sync_failure(&self) -> Option<ChainSyncFailure> {
		match &self.kind {
			ChainSourceKind::Bitcoind(source) => source.sync_failure(),
            ChainSourceKind::Esplora(source) => {
                let failure = self.sync_health.read().unwrap().failure();
                source.rate_limit_failure().map(|mut limited| {
                    if let Some(previous) = failure { limited.since = limited.since.min(previous.since); }
                    limited
                }).or(failure)
            },
			_ => self.sync_health.read().unwrap().failure(),
		}
	}

	pub(crate) fn new_esplora(
		server_url: String, headers: HashMap<String, String>, sync_config: EsploraSyncConfig,
		fee_estimator: Arc<OnchainFeeEstimator>, tx_broadcaster: Arc<Broadcaster>,
		kv_store: Arc<DynStore>, config: Arc<Config>, logger: Arc<Logger>,
		node_metrics: Arc<RwLock<NodeMetrics>>,
        transport: Option<Arc<dyn esplora_client::r#async::HttpTransport>>,
	) -> Result<(Self, Option<BestBlock>), BuildError> {
		let mut esplora_chain_source = EsploraChainSource::new(
			server_url,
			headers,
			sync_config,
			fee_estimator,
			kv_store,
			config,
			Arc::clone(&logger),
			node_metrics,
		)?;
        if let Some(transport) = transport { esplora_chain_source.set_transport(transport); }
		let broadcaster = Arc::clone(&tx_broadcaster);
		esplora_chain_source
			.set_submission(broadcaster as Arc<dyn crate::tx_broadcaster::SpendSubmission>);
		let kind = ChainSourceKind::Esplora(esplora_chain_source);
		Ok((Self::assemble(kind, tx_broadcaster, logger), None))
	}

	pub(crate) fn new_electrum(
		server_url: String, sync_config: ElectrumSyncConfig,
		fee_estimator: Arc<OnchainFeeEstimator>, tx_broadcaster: Arc<Broadcaster>,
		kv_store: Arc<DynStore>, config: Arc<Config>, logger: Arc<Logger>,
		node_metrics: Arc<RwLock<NodeMetrics>>,
	) -> (Self, Option<BestBlock>) {
		let electrum_chain_source = ElectrumChainSource::new(
			server_url,
			sync_config,
			fee_estimator,
			kv_store,
			config,
			Arc::clone(&logger),
			node_metrics,
		);
		let kind = ChainSourceKind::Electrum(electrum_chain_source);
		(Self::assemble(kind, tx_broadcaster, logger), None)
	}

	pub(crate) async fn new_bitcoind_rpc(
		rpc_host: String, rpc_port: u16, rpc_user: String, rpc_password: String,
		credentials_reload: Option<BitcoindCredentialsReload>,
		fee_estimator: Arc<OnchainFeeEstimator>, tx_broadcaster: Arc<Broadcaster>,
		kv_store: Arc<DynStore>, config: Arc<Config>, logger: Arc<Logger>,
		node_metrics: Arc<RwLock<NodeMetrics>>,
	) -> (Self, Option<BestBlock>) {
		let bitcoind_chain_source = BitcoindChainSource::new_rpc(
			rpc_host,
			rpc_port,
			rpc_user,
			rpc_password,
			credentials_reload,
			fee_estimator,
			kv_store,
			config,
			Arc::clone(&logger),
			node_metrics,
		);
		let best_block = bitcoind_chain_source.poll_best_block().await.ok();
		let kind = ChainSourceKind::Bitcoind(bitcoind_chain_source);
		(Self::assemble(kind, tx_broadcaster, logger), best_block)
	}

	pub(crate) async fn new_bitcoind_rest(
		rpc_host: String, rpc_port: u16, rpc_user: String, rpc_password: String,
		credentials_reload: Option<BitcoindCredentialsReload>,
		fee_estimator: Arc<OnchainFeeEstimator>, tx_broadcaster: Arc<Broadcaster>,
		kv_store: Arc<DynStore>, config: Arc<Config>, rest_client_config: BitcoindRestClientConfig,
		logger: Arc<Logger>, node_metrics: Arc<RwLock<NodeMetrics>>,
	) -> (Self, Option<BestBlock>) {
		let bitcoind_chain_source = BitcoindChainSource::new_rest(
			rpc_host,
			rpc_port,
			rpc_user,
			rpc_password,
			credentials_reload,
			fee_estimator,
			kv_store,
			config,
			rest_client_config,
			Arc::clone(&logger),
			node_metrics,
		);
		let best_block = bitcoind_chain_source.poll_best_block().await.ok();
		let kind = ChainSourceKind::Bitcoind(bitcoind_chain_source);
		(Self::assemble(kind, tx_broadcaster, logger), best_block)
	}

	fn assemble(kind: ChainSourceKind, tx_broadcaster: Arc<Broadcaster>, logger: Arc<Logger>) -> Self {
		Self {
			kind,
			tx_broadcaster,
			logger,
			sync_health: RwLock::new(SyncHealth::default()),
			funding_verifier: RwLock::new(None),
			broadcast_stand_in: Mutex::new(None),
		}
	}

	#[cfg(test)]
	pub(crate) fn set_broadcast_stand_in(&self, stand_in: Arc<dyn BroadcastStandIn>) {
		*self.broadcast_stand_in.lock().unwrap() = Some(stand_in);
	}

	pub(crate) fn start(&self, runtime: Arc<Runtime>) -> Result<(), Error> {
		match &self.kind {
			ChainSourceKind::Electrum(electrum_chain_source) => {
				electrum_chain_source.start(runtime)?
			},
			_ => {
				// Nothing to do for other chain sources.
			},
		}
		Ok(())
	}

	pub(crate) fn stop(&self) {
		match &self.kind {
			ChainSourceKind::Electrum(electrum_chain_source) => electrum_chain_source.stop(),
			_ => {
				// Nothing to do for other chain sources.
			},
		}
	}

	pub(crate) fn as_utxo_source(&self) -> Option<Arc<dyn UtxoSource>> {
		match &self.kind {
			ChainSourceKind::Bitcoind(bitcoind_chain_source) => {
				Some(bitcoind_chain_source.as_utxo_source())
			},
			_ => None,
		}
	}

	pub(crate) fn is_transaction_based(&self) -> bool {
		match &self.kind {
			ChainSourceKind::Esplora(_) => true,
			ChainSourceKind::Electrum { .. } => true,
			ChainSourceKind::Bitcoind { .. } => false,
		}
	}

	pub(crate) async fn continuously_sync_wallets(
		&self, stop_sync_receiver: tokio::sync::watch::Receiver<()>, onchain_wallet: Arc<Wallet>,
		channel_manager: Arc<ChannelManager>, chain_monitor: Arc<ChainMonitor>,
		output_sweeper: Arc<Sweeper>,
	) {
		match &self.kind {
			ChainSourceKind::Esplora(esplora_chain_source) => {
				if let Some(background_sync_config) =
					esplora_chain_source.sync_config.background_sync_config.as_ref()
				{
					self.start_tx_based_sync_loop(
						stop_sync_receiver,
						onchain_wallet,
						channel_manager,
						chain_monitor,
						output_sweeper,
						background_sync_config,
					)
					.await
				} else {
					// Background syncing is disabled
					log_info!(
						self.logger,
						"Background syncing is disabled. Manual syncing required for onchain wallet, lightning wallet, and fee rate updates.",
					);
					return;
				}
			},
			ChainSourceKind::Electrum(electrum_chain_source) => {
				if let Some(background_sync_config) =
					electrum_chain_source.sync_config.background_sync_config.as_ref()
				{
					self.start_tx_based_sync_loop(
						stop_sync_receiver,
						onchain_wallet,
						channel_manager,
						chain_monitor,
						output_sweeper,
						background_sync_config,
					)
					.await
				} else {
					// Background syncing is disabled
					log_info!(
						self.logger,
						"Background syncing is disabled. Manual syncing required for onchain wallet, lightning wallet, and fee rate updates.",
					);
					return;
				}
			},
			ChainSourceKind::Bitcoind(bitcoind_chain_source) => {
				bitcoind_chain_source
					.continuously_sync_wallets(
						stop_sync_receiver,
						onchain_wallet,
						channel_manager,
						chain_monitor,
						output_sweeper,
					)
					.await
			},
		}
	}

	async fn start_tx_based_sync_loop(
		&self, stop_sync_receiver: tokio::sync::watch::Receiver<()>,
		onchain_wallet: Arc<Wallet>, channel_manager: Arc<ChannelManager>,
		chain_monitor: Arc<ChainMonitor>, output_sweeper: Arc<Sweeper>,
		background_sync_config: &BackgroundSyncConfig,
	) {
		// Independent workers: an async wallet wait must not starve other syncs.
		// join! keeps all work owned by this task; attempts retain source deadlines.
		tokio::join!(
			sync_retry::run(stop_sync_receiver.clone(), "onchain",
				background_sync_config.onchain_wallet_sync_interval_secs, true,
				|| self.sync_onchain_wallet(Arc::clone(&onchain_wallet))),
			sync_retry::run(stop_sync_receiver.clone(), "lightning",
				background_sync_config.lightning_wallet_sync_interval_secs, true,
				|| self.sync_lightning_wallet(Arc::clone(&channel_manager),
					Arc::clone(&chain_monitor), Arc::clone(&output_sweeper))),
			// Startup already refreshed fees, so preserve the initial delay.
			sync_retry::run(stop_sync_receiver, "fees",
				background_sync_config.fee_rate_cache_update_interval_secs, false,
				|| self.update_fee_rate_estimates()),
		);
	}

	// Synchronize the onchain wallet via transaction-based protocols (i.e., Esplora, Electrum,
	// etc.)
	pub(crate) async fn sync_onchain_wallet(
		&self, onchain_wallet: Arc<Wallet>,
	) -> Result<(), Error> {
		let result = match &self.kind {
			ChainSourceKind::Esplora(esplora_chain_source) => {
				esplora_chain_source.sync_onchain_wallet(onchain_wallet).await
			},
			ChainSourceKind::Electrum(electrum_chain_source) => {
				electrum_chain_source.sync_onchain_wallet(onchain_wallet).await
			},
			ChainSourceKind::Bitcoind { .. } => {
				// In BitcoindRpc mode we sync lightning and onchain wallet in one go via
				// `ChainPoller`. So nothing to do here.
				unreachable!("Onchain wallet will be synced via chain polling")
			},
		};
		self.sync_health.write().unwrap().record_result(0, &result);
		result
	}

	// Synchronize the Lightning wallet via transaction-based protocols (i.e., Esplora, Electrum,
	// etc.)
	pub(crate) async fn sync_lightning_wallet(
		&self, channel_manager: Arc<ChannelManager>, chain_monitor: Arc<ChainMonitor>,
		output_sweeper: Arc<Sweeper>,
	) -> Result<(), Error> {
		let result = match &self.kind {
			ChainSourceKind::Esplora(esplora_chain_source) => {
				esplora_chain_source
					.sync_lightning_wallet(channel_manager, chain_monitor, output_sweeper)
					.await
			},
			ChainSourceKind::Electrum(electrum_chain_source) => {
				electrum_chain_source
					.sync_lightning_wallet(channel_manager, chain_monitor, output_sweeper)
					.await
			},
			ChainSourceKind::Bitcoind { .. } => {
				// In BitcoindRpc mode we sync lightning and onchain wallet in one go via
				// `ChainPoller`. So nothing to do here.
				unreachable!("Lightning wallet will be synced via chain polling")
			},
		};
		self.sync_health.write().unwrap().record_result(1, &result);
		result
	}

	pub(crate) async fn poll_and_update_listeners(
		&self, onchain_wallet: Arc<Wallet>, channel_manager: Arc<ChannelManager>,
		chain_monitor: Arc<ChainMonitor>, output_sweeper: Arc<Sweeper>,
	) -> Result<(), Error> {
		match &self.kind {
			ChainSourceKind::Esplora { .. } => {
				// In Esplora mode we sync lightning and onchain wallets via
				// `sync_onchain_wallet` and `sync_lightning_wallet`. So nothing to do here.
				unreachable!("Listeners will be synced via transction-based syncing")
			},
			ChainSourceKind::Electrum { .. } => {
				// In Electrum mode we sync lightning and onchain wallets via
				// `sync_onchain_wallet` and `sync_lightning_wallet`. So nothing to do here.
				unreachable!("Listeners will be synced via transction-based syncing")
			},
			ChainSourceKind::Bitcoind(bitcoind_chain_source) => {
				bitcoind_chain_source
					.poll_and_update_listeners(
						onchain_wallet,
						channel_manager,
						chain_monitor,
						output_sweeper,
					)
					.await
			},
		}
	}

	pub(crate) async fn update_fee_rate_estimates(&self) -> Result<(), Error> {
		match &self.kind {
			ChainSourceKind::Esplora(esplora_chain_source) => {
				esplora_chain_source.update_fee_rate_estimates().await
			},
			ChainSourceKind::Electrum(electrum_chain_source) => {
				electrum_chain_source.update_fee_rate_estimates().await
			},
			ChainSourceKind::Bitcoind(bitcoind_chain_source) => {
				bitcoind_chain_source.update_fee_rate_estimates().await
			},
		}
	}

    pub(crate) async fn continuously_process_broadcast_queue(
        self: &Arc<Self>, mut stop_tx_bcast_receiver: tokio::sync::watch::Receiver<()>,
        channel_manager: Arc<ChannelManager>, chain_monitor: Arc<ChainMonitor>,
    ) {
        let mut receiver = self.tx_broadcaster.get_broadcast_queue().await;
        // JoinSet aborts all child futures if this worker is cancelled. Only this
        // worker clears ownership on completion; interrupted packages survive.
        let mut packages = tokio::task::JoinSet::new();
        let start_package = |package: Vec<bitcoin::Transaction>, packages: &mut tokio::task::JoinSet<Vec<Txid>>| {
            self.tx_broadcaster.begin_broadcast(&package);
            let source = Arc::clone(self);
            let manager = Arc::clone(&channel_manager);
            let monitor = Arc::clone(&chain_monitor);
            packages.spawn(async move { source.process_broadcast_package(package, manager, monitor).await });
        };
        for package in self.tx_broadcaster.interrupted_broadcasts() {
            start_package(package, &mut packages);
        }
        loop {
            tokio::select! {
                _ = stop_tx_bcast_receiver.changed() => {
                    log_debug!(self.logger, "Stopping broadcasting transactions.");
                    return;
                }
                Some(next_package) = receiver.recv() => {
                    start_package(next_package, &mut packages);
                }
                Some(result) = packages.join_next(), if !packages.is_empty() => {
                    match result {
                        Ok(txids) => self.tx_broadcaster.broadcast_completed(&txids),
                        // Preserve all outstanding packages for the next worker.
                        Err(error) => std::panic::resume_unwind(error.into_panic()),
                    }
                }
            }
        }
    }

    async fn process_broadcast_package(
        &self, package: Vec<bitcoin::Transaction>,
        channel_manager: Arc<ChannelManager>, chain_monitor: Arc<ChainMonitor>,
    ) -> Vec<Txid> {
        let txids = package.iter().map(bitcoin::Transaction::compute_txid).collect();
        let open: std::collections::HashSet<_> = channel_manager.list_channels().iter().map(|ch| ch.channel_id).collect();
        let closed = chain_monitor.list_monitors().into_iter().filter(|id| !open.contains(id))
            .filter_map(|id| chain_monitor.get_monitor(id).ok().map(|monitor| monitor.get_funding_txo().into_bitcoin_outpoint()))
            .collect();
        let package = broadcast::eligible_package(package, &closed, |id| self.funding_present(id)).await;
        // Drop a local spend whose reservation was released while this package waited.
        // Every backend also takes the permit around its own blocking call.
        let package: Vec<_> = package
            .into_iter()
            .filter(|tx| !self.tx_broadcaster.local_spend_cancelled(tx.compute_txid()))
            .collect();
        let submission = Arc::clone(&self.tx_broadcaster);
        let stand_in = self.broadcast_stand_in.lock().unwrap().clone();
        match &self.kind {
            ChainSourceKind::Esplora(source) => source.process_broadcast_package(package).await,
            ChainSourceKind::Electrum(source) => {
                source.process_broadcast_package(package, submission.as_ref(), stand_in).await
            },
            ChainSourceKind::Bitcoind(source) => {
                source.process_broadcast_package(package, submission.as_ref(), stand_in).await
            },
        }
        txids
    }

}

impl Filter for ChainSource {
	fn register_tx(&self, txid: &Txid, script_pubkey: &Script) {
		match &self.kind {
			ChainSourceKind::Esplora(esplora_chain_source) => {
				esplora_chain_source.register_tx(txid, script_pubkey)
			},
			ChainSourceKind::Electrum(electrum_chain_source) => {
				electrum_chain_source.register_tx(txid, script_pubkey)
			},
			ChainSourceKind::Bitcoind { .. } => (),
		}
	}
	fn register_output(&self, output: lightning::chain::WatchedOutput) {
		match &self.kind {
			ChainSourceKind::Esplora(esplora_chain_source) => {
				esplora_chain_source.register_output(output)
			},
			ChainSourceKind::Electrum(electrum_chain_source) => {
				electrum_chain_source.register_output(output)
			},
			ChainSourceKind::Bitcoind { .. } => (),
		}
	}
}

fn periodically_archive_fully_resolved_monitors(
	channel_manager: Arc<ChannelManager>, chain_monitor: Arc<ChainMonitor>,
	kv_store: Arc<DynStore>, logger: Arc<Logger>, node_metrics: Arc<RwLock<NodeMetrics>>,
) -> Result<(), Error> {
	let mut locked_node_metrics = node_metrics.write().unwrap();
	let cur_height = channel_manager.current_best_block().height;
	let should_archive = locked_node_metrics
		.latest_channel_monitor_archival_height
		.as_ref()
		.map_or(true, |h| cur_height >= h + RESOLVED_CHANNEL_MONITOR_ARCHIVAL_INTERVAL);

	if should_archive {
		chain_monitor.archive_fully_resolved_channel_monitors();
		locked_node_metrics.latest_channel_monitor_archival_height = Some(cur_height);
		write_node_metrics(&*locked_node_metrics, kv_store, logger)?;
	}
	Ok(())
}

#[cfg(test)]
mod bitsov_sync_tests {
	use super::*;

	#[tokio::test]
	async fn cancelled_sync_notifies_waiters_and_allows_retry() {
		let status = Mutex::new(WalletSyncStatus::Completed);
		let mut owner = Box::pin(WalletSyncStatus::run(
			&status, Duration::from_secs(10), Error::WalletOperationTimeout,
			std::future::pending(),
		));
		// Poll once to register ownership; no socket or node is started.
		assert!(tokio::time::timeout(Duration::from_millis(1), &mut owner).await.is_err());
		let mut waiter = status.lock().unwrap().register_or_subscribe_pending_sync().unwrap();
		drop(owner);
		let result = tokio::time::timeout(Duration::from_millis(20), waiter.recv()).await;
		assert!(matches!(result, Ok(Ok(Err(_)))), "cancelled owner stranded its waiter");
		assert_eq!(WalletSyncStatus::run(
			&status, Duration::from_secs(10), Error::WalletOperationTimeout, async { Ok(()) },
		).await, Ok(()));
	}
}
