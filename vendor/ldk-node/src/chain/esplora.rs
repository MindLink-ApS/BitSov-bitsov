// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bdk_esplora::EsploraAsyncExt;
use bitcoin::{FeeRate, Network, Script, Transaction, Txid};
use esplora_client::AsyncClient as EsploraAsyncClient;
use lightning::chain::{BestBlock, Confirm, Filter, WatchedOutput};
use lightning::util::ser::Writeable;
use lightning_transaction_sync::EsploraSyncClient;

use super::{periodically_archive_fully_resolved_monitors, WalletSyncStatus};
use crate::config::{
	Config, EsploraSyncConfig, BDK_CLIENT_CONCURRENCY,
	BDK_WALLET_SYNC_TIMEOUT_SECS, DEFAULT_ESPLORA_CLIENT_TIMEOUT_SECS,
	FEE_RATE_CACHE_UPDATE_TIMEOUT_SECS, LDK_WALLET_SYNC_TIMEOUT_SECS, TX_BROADCAST_TIMEOUT_SECS,
};
use crate::fee_estimator::{
	apply_post_estimation_adjustments, get_all_conf_targets, get_num_block_defaults_for_target,
	OnchainFeeEstimator,
};
use crate::io::utils::write_node_metrics;
use crate::logger::{log_bytes, log_error, log_info, log_trace, LdkLogger, Logger};
use crate::types::{ChainMonitor, ChannelManager, DynStore, Sweeper, Wallet};
use crate::{BuildError, Error, NodeMetrics};

/// Bound on each of the two questions to a source before its first sync: which
/// network it serves, and whether it knows the last synced block.
const SOURCE_CHECK_TIMEOUT_SECS: u64 = 5;

/// Which source, by transport index, completed a sync, and the wallet's best
/// block after it. Fees have none.
#[derive(Clone, Copy)]
struct CompletedSync {
	source: usize,
	best: Option<BestBlock>,
}

/// Pauses in a row for one request. A server's own pause is five minutes at most.
const MOST_WAITING: Duration = Duration::from_secs(30 * 60);

/// Asks the same again after the pause that a source wants.
#[derive(Debug)]
struct Patient {
	inner: Arc<dyn esplora_client::r#async::HttpTransport>,
	/// Knows the pause if `inner` does not.
	delay: Option<Arc<super::rate_limit::RateLimitedTransport>>,
}
impl esplora_client::r#async::HttpTransport for Patient {
	fn redact_errors(&self) -> bool {
		self.inner.redact_errors()
	}
	fn rate_limit_failure(&self) -> Option<super::sync_health::ChainSyncFailure> {
		self.inner.rate_limit_failure()
	}
	fn retry_delay(&self) -> Duration {
		self.delay.as_ref().map_or_else(|| self.inner.retry_delay(), |own| own.retry_delay())
	}
	fn execute(
		&self, mut request: reqwest::RequestBuilder,
	) -> std::pin::Pin<
		Box<
			dyn std::future::Future<Output = Result<reqwest::Response, esplora_client::Error>>
				+ Send
				+ '_,
		>,
	> {
		Box::pin(async move {
			let mut waited = Duration::ZERO;
			loop {
				let again = request.try_clone();
				let answer = self.inner.execute(request).await;
				let limited = matches!(&answer, Err(esplora_client::Error::HttpResponse { status: 429, .. }))
					|| answer.as_ref().is_ok_and(|a| a.status().as_u16() == 429);
				let Some(next) = again.filter(|_| limited && waited < MOST_WAITING) else {
					return answer;
				};
				request = next;
				// Zero while another request asks whether the pause is over.
				let delay = self.retry_delay().max(Duration::from_secs(1));
				waited += delay;
				tokio::time::sleep(delay).await;
			}
		})
	}
}

pub(super) struct EsploraChainSource {
    live_transport: Option<Arc<dyn esplora_client::r#async::HttpTransport>>,
	pub(super) sync_config: EsploraSyncConfig,
	esplora_client: EsploraAsyncClient,
	rate_limit: Arc<super::rate_limit::RateLimitedTransport>,
	onchain_wallet_sync_status: Mutex<WalletSyncStatus>,
	tx_sync: Arc<EsploraSyncClient<Arc<Logger>>>,
	lightning_wallet_sync_status: Mutex<WalletSyncStatus>,
	fee_estimator: Arc<OnchainFeeEstimator>,
	kv_store: Arc<DynStore>,
	config: Arc<Config>,
	logger: Arc<Logger>,
	node_metrics: Arc<RwLock<NodeMetrics>>,
	/// The last completed sync of each kind.
	onchain_source: Mutex<Option<CompletedSync>>,
	lightning_source: Mutex<Option<CompletedSync>>,
	fee_source: Mutex<Option<CompletedSync>>,
	/// Set for a running node. Absent in direct client tests, which are not local spends.
	submission: Option<Arc<dyn crate::tx_broadcaster::SpendSubmission>>,
}

// Keep a per-request deadline in addition to the aggregate wallet deadlines.
// Tests inject a resolver on this builder; production uses the default transport.
fn esplora_http_client_builder(
	headers: HashMap<String, String>,
) -> Result<reqwest::ClientBuilder, BuildError> {
	let mut default_headers = reqwest::header::HeaderMap::new();
	for (name, value) in headers {
		default_headers.insert(
			reqwest::header::HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes())
				.map_err(|_| BuildError::InvalidEsploraHeaders)?,
			reqwest::header::HeaderValue::from_str(&value)
				.map_err(|_| BuildError::InvalidEsploraHeaders)?,
		);
	}
	Ok(reqwest::Client::builder()
		.timeout(Duration::from_secs(DEFAULT_ESPLORA_CLIENT_TIMEOUT_SECS))
		.default_headers(default_headers))
}

impl EsploraChainSource {
	pub(crate) fn new(
		server_url: String, headers: HashMap<String, String>, sync_config: EsploraSyncConfig,
		fee_estimator: Arc<OnchainFeeEstimator>, kv_store: Arc<DynStore>, config: Arc<Config>,
		logger: Arc<Logger>, node_metrics: Arc<RwLock<NodeMetrics>>,
	) -> Result<Self, BuildError> {
		let http_client = esplora_http_client_builder(headers)?
			.build()
			.map_err(|_| BuildError::EsploraClientSetupFailed)?;
		let rate_limit = super::rate_limit::RateLimitedTransport::shared(&server_url);
		let submission = None;
		let esplora_client = EsploraAsyncClient::from_client(server_url, http_client)
            .with_timeout(Duration::from_secs(DEFAULT_ESPLORA_CLIENT_TIMEOUT_SECS))
            .with_transport(rate_limit.clone());
		let tx_sync =
			Arc::new(EsploraSyncClient::from_client(esplora_client.clone(), Arc::clone(&logger)));

		let onchain_wallet_sync_status = Mutex::new(WalletSyncStatus::Completed);
		let lightning_wallet_sync_status = Mutex::new(WalletSyncStatus::Completed);
		Ok(Self {
            live_transport: None,
			sync_config,
			esplora_client,
			rate_limit,
			onchain_wallet_sync_status,
			tx_sync,
			lightning_wallet_sync_status,
			fee_estimator,
			kv_store,
			config,
			logger,
			node_metrics,
			onchain_source: Mutex::new(None),
			lightning_source: Mutex::new(None),
			fee_source: Mutex::new(None),
			submission,
		})
	}

	pub(super) fn set_submission(&mut self, submission: Arc<dyn crate::tx_broadcaster::SpendSubmission>) {
		self.submission = Some(submission);
	}

	fn submission_allowed(&self, txid: Txid) -> bool {
		self.submission.as_ref().map(|gate| gate.submission_allowed(txid)).unwrap_or(true)
	}

	fn begin_submission(&self, txid: Txid) -> Option<crate::tx_broadcaster::SubmissionGuard> {
		match self.submission.as_ref() {
			Some(gate) => gate.begin_submission(txid),
			None => Some(crate::tx_broadcaster::SubmissionGuard::untracked()),
		}
	}

    pub(super) fn set_transport(&mut self, transport: Arc<dyn esplora_client::r#async::HttpTransport>) {
        self.live_transport = Some(transport.clone());
        self.esplora_client = self.esplora_client.clone().with_transport(transport);
        self.tx_sync = Arc::new(EsploraSyncClient::from_client(self.esplora_client.clone(), self.logger.clone()));
    }

    pub(super) fn rate_limit_failure(&self) -> Option<super::sync_health::ChainSyncFailure> {
        match &self.live_transport {
            Some(transport) => transport.rate_limit_failure(),
            None => self.rate_limit.failure(),
        }
    }
    fn classify<T>(&self, result: Result<T, Error>) -> Result<T, Error> {
        result.map_err(|error| if self.rate_limit_failure().is_some() { Error::ChainRateLimited } else { error })
    }

	/// Run one whole sync on one source, and on the next one if it fails there.
	/// A source other than the one that completed the last sync first has to show
	/// its network, and `sync` is told. The last one stays the last one, whatever
	/// was tried in between, until another one completes a sync.
	///
	/// `best` is the wallet's best block. An attempt that failed may have moved
	/// it, so then the next source has to know it too, also the last one.
	async fn on_one_source<B, F, Fut>(
		&self, last: &Mutex<Option<CompletedSync>>, best: B, sync: F,
	) -> Result<(), Error>
	where
		B: Fn() -> Option<BestBlock>,
		F: Fn(bool) -> Fut,
		Fut: std::future::Future<Output = Result<(), Error>>,
	{
		let Some(transport) = self.live_transport.as_ref() else { return sync(false).await };
		let several = transport.configured() > 1;
		let mut tried = Vec::new();
		// Also the answer when no source may be used.
		let mut result = Err(Error::TxSyncFailed);
		// Ask again after each attempt: a failure changes the order.
		while let Some(source) = transport.sources().into_iter().find(|s| !tried.contains(s)) {
			tried.push(source);
			let completed = *last.lock().unwrap();
			let changed = completed.map_or(several, |last| last.source != source);
			let moved = several && completed.is_some_and(|last| last.best != best());
			result = esplora_client::source::within(source, async {
				if changed {
					self.shows_our_network(transport.as_ref(), source).await?;
				}
				if let Some(best) = best().filter(|_| changed || moved) {
					self.knows_our_tip(best).await?;
				}
				sync(changed).await
			})
			.await;
			transport.finished(source, result.is_ok());
			if result.is_ok() {
				*last.lock().unwrap() = Some(CompletedSync { source, best: best() });
				break;
			}
		}
		result
	}

	/// Time for one sync, with its two questions, on each source in turn.
	fn sync_deadline(&self, attempt_secs: u64) -> Duration {
		match self.live_transport.as_ref() {
			Some(transport) if transport.configured() > 1 => {
				let sources = transport.sources().len().max(1) as u32;
				Duration::from_secs(attempt_secs + 2 * SOURCE_CHECK_TIMEOUT_SECS) * sources
			},
			_ => Duration::from_secs(attempt_secs),
		}
	}

	/// A source passed this check when the node started, but may serve another
	/// network by now. Read from there, the other chain would look like a long
	/// reorganisation. One that does is out for the life of the process; one
	/// that does not answer is only not used this time.
	async fn shows_our_network(
		&self, transport: &dyn esplora_client::r#async::HttpTransport, source: usize,
	) -> Result<(), Error> {
		let genesis = async {
			let hash = self.esplora_client.get_block_hash(0).await?;
			// A name alone proves nothing: the header has to hash to it.
			let header = self.esplora_client.get_header_by_hash(&hash).await?;
			Ok::<_, esplora_client::Error>((header.block_hash() == hash).then_some(hash))
		};
		let ours = bitcoin::constants::genesis_block(self.config.network).block_hash();
		match tokio::time::timeout(Duration::from_secs(SOURCE_CHECK_TIMEOUT_SECS), genesis).await {
			Ok(Ok(Some(hash))) if hash == ours => Ok(()),
			Ok(Ok(Some(_))) => {
				log_error!(self.logger, "Chain source is on another network; not using it again.");
				transport.wrong_network(source);
				Err(Error::TxSyncFailed)
			},
			_ => self.classify(Err(Error::TxSyncFailed)),
		}
	}

	/// Two honest sources can be a block apart. One that lacks the block this
	/// wallet already synced to would make it look like a reorganisation, which
	/// can close a channel, so it may not serve a sync. One that is ahead and
	/// still lacks that block shows a real reorganisation.
	async fn knows_our_tip(&self, best: BestBlock) -> Result<(), Error> {
		if best.height == 0 {
			return Ok(());
		}
		let check = async {
			match self.esplora_client.get_block_status(&best.block_hash).await {
				Ok(status) if status.in_best_chain => return Ok(true),
				Ok(_) | Err(esplora_client::Error::HttpResponse { status: 404, .. }) => {},
				Err(error) => return Err(error),
			}
			Ok(self.esplora_client.get_height().await? > best.height)
		};
		match tokio::time::timeout(Duration::from_secs(SOURCE_CHECK_TIMEOUT_SECS), check).await {
			Ok(Ok(true)) => Ok(()),
			Ok(Ok(false)) => {
				log_info!(self.logger, "Chain source is behind the last synced block; not using it yet.");
				Err(Error::TxSyncFailed)
			},
			_ => Err(Error::TxSyncFailed),
		}
	}

	pub(super) async fn sync_onchain_wallet(
		&self, onchain_wallet: Arc<Wallet>,
	) -> Result<(), Error> {
		let first = !self.node_metrics.read().unwrap().wallet_scanned(&self.config);
		let secs = if first { self.config.first_scan().1 } else { BDK_WALLET_SYNC_TIMEOUT_SECS };
		let result = WalletSyncStatus::run(
			&self.onchain_wallet_sync_status, self.sync_deadline(secs),
			Error::WalletOperationTimeout,
			self.on_one_source(&self.onchain_source, || Some(onchain_wallet.current_best_block()), |changed| {
				self.sync_onchain_wallet_inner(Arc::clone(&onchain_wallet), changed)
			}),
        ).await;
        self.classify(result)
    }

	async fn sync_onchain_wallet_inner(
		&self, onchain_wallet: Arc<Wallet>, source_changed: bool,
	) -> Result<(), Error> {
		// If this is our first sync, do a full scan with the configured gap limit.
		// Otherwise just do an incremental sync.
		let incremental_sync = self.node_metrics.read().unwrap().wallet_scanned(&self.config);

		macro_rules! get_and_apply_wallet_update {
			($sync_future: expr) => {{
				let now = Instant::now();
				match $sync_future.await {
					Ok(res) => match res {
						Ok(update) => match onchain_wallet.apply_update(update) {
							Ok(()) => {
								log_info!(
									self.logger,
									"{} of on-chain wallet finished in {}ms.",
									if incremental_sync { "Incremental sync" } else { "Sync" },
									now.elapsed().as_millis()
								);
								let unix_time_secs_opt = SystemTime::now()
									.duration_since(UNIX_EPOCH)
									.ok()
									.map(|d| d.as_secs());
									{
										let mut locked_node_metrics = self.node_metrics.write().unwrap();
										locked_node_metrics.record_wallet_sync(&self.config, unix_time_secs_opt, !incremental_sync);
										write_node_metrics(
											&*locked_node_metrics,
											Arc::clone(&self.kv_store),
											Arc::clone(&self.logger)
										)?;
									}
									Ok(())
							},
							Err(e) => Err(e),
						},
						Err(e) => match *e {
							esplora_client::Error::Reqwest(he) => {
								if let Some(status_code) = he.status() {
									log_error!(
										self.logger,
										"{} of on-chain wallet failed due to HTTP {} error: {}",
										if incremental_sync { "Incremental sync" } else { "Sync" },
										status_code,
										he,
									);
								} else {
									log_error!(
										self.logger,
										"{} of on-chain wallet failed due to HTTP error: {}",
										if incremental_sync { "Incremental sync" } else { "Sync" },
										he,
									);
								}
								Err(Error::WalletOperationFailed)
							},
							_ => {
								log_error!(
									self.logger,
									"{} of on-chain wallet failed due to Esplora error: {}",
									if incremental_sync { "Incremental sync" } else { "Sync" },
									e
								);
								Err(Error::WalletOperationFailed)
							},
						},
					},
					Err(e) => {
						log_error!(
							self.logger,
							"{} of on-chain wallet timed out: {}",
							if incremental_sync { "Incremental sync" } else { "Sync" },
							e
						);
						Err(Error::WalletOperationTimeout)
					},
				}
			}}
		}

		if incremental_sync {
			let sync_request = onchain_wallet.get_incremental_sync_request();
			let wallet_sync_timeout_fut = tokio::time::timeout(
				Duration::from_secs(BDK_WALLET_SYNC_TIMEOUT_SECS),
				async {
					let mut update =
						self.esplora_client.sync(sync_request, BDK_CLIENT_CONCURRENCY).await?;
					if source_changed {
						// A payment just sent may not have reached this source yet. Its
						// absence counts only when a second sync here misses it too.
						update.tx_update.evicted_ats.clear();
					}
					Ok::<_, Box<esplora_client::Error>>(update)
				},
			);
			get_and_apply_wallet_update!(wallet_sync_timeout_fut)
		} else {
			let (gap, timeout_secs) = self.config.first_scan();
			let full_scan_request = onchain_wallet.get_full_scan_request();
			let client = self.scan_client();
			let wallet_sync_timeout_fut = tokio::time::timeout(
				Duration::from_secs(timeout_secs),
				client.full_scan(
					full_scan_request,
					gap,
					BDK_CLIENT_CONCURRENCY,
				),
			);
			get_and_apply_wallet_update!(wallet_sync_timeout_fut)
		}
	}

	/// The client for a first scan. With a single source there is no other to go to, so
	/// a pause that it asks for is waited out: one refused request in thousands would
	/// else throw away the whole scan, which begins again and meets the same limit.
	fn scan_client(&self) -> EsploraAsyncClient {
		let several = self.live_transport.as_ref().is_some_and(|t| t.configured() > 1);
		if several || !self.config.patient_scan() {
			return self.esplora_client.clone();
		}
		let own = Arc::clone(&self.rate_limit);
		let (inner, delay): (Arc<dyn esplora_client::r#async::HttpTransport>, _) =
			match self.live_transport.clone() {
				Some(live) => (live, None),
				None => (Arc::clone(&own) as _, Some(own)),
			};
		self.esplora_client.clone().with_transport(Arc::new(Patient { inner, delay }))
	}

	pub(super) async fn sync_lightning_wallet(
		&self, channel_manager: Arc<ChannelManager>, chain_monitor: Arc<ChainMonitor>,
		output_sweeper: Arc<Sweeper>,
	) -> Result<(), Error> {
		let result = WalletSyncStatus::run(
			&self.lightning_wallet_sync_status, self.sync_deadline(LDK_WALLET_SYNC_TIMEOUT_SECS),
			Error::TxSyncTimeout,
			self.on_one_source(&self.lightning_source, || Some(channel_manager.current_best_block()), |_| {
				self.sync_lightning_wallet_inner(
					Arc::clone(&channel_manager), Arc::clone(&chain_monitor),
					Arc::clone(&output_sweeper),
				)
			}),
        ).await;
        self.classify(result)
    }

	async fn sync_lightning_wallet_inner(
		&self, channel_manager: Arc<ChannelManager>, chain_monitor: Arc<ChainMonitor>,
		output_sweeper: Arc<Sweeper>,
	) -> Result<(), Error> {
		let sync_cman = Arc::clone(&channel_manager);
		let sync_cmon = Arc::clone(&chain_monitor);
		let sync_sweeper = Arc::clone(&output_sweeper);
		let confirmables = vec![
			&*sync_cman as &(dyn Confirm + Sync + Send),
			&*sync_cmon as &(dyn Confirm + Sync + Send),
			&*sync_sweeper as &(dyn Confirm + Sync + Send),
		];

		let timeout_fut = tokio::time::timeout(
			Duration::from_secs(LDK_WALLET_SYNC_TIMEOUT_SECS),
			self.tx_sync.sync(confirmables),
		);
		let now = Instant::now();
		match timeout_fut.await {
			Ok(res) => match res {
				Ok(()) => {
					log_info!(
						self.logger,
						"Sync of Lightning wallet finished in {}ms.",
						now.elapsed().as_millis()
					);

					let unix_time_secs_opt =
						SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
					{
						let mut locked_node_metrics = self.node_metrics.write().unwrap();
						locked_node_metrics.record_lightning_sync(
							channel_manager.current_best_block().height, unix_time_secs_opt,
						);
						write_node_metrics(
							&*locked_node_metrics,
							Arc::clone(&self.kv_store),
							Arc::clone(&self.logger),
						)?;
					}

					periodically_archive_fully_resolved_monitors(
						Arc::clone(&channel_manager),
						Arc::clone(&chain_monitor),
						Arc::clone(&self.kv_store),
						Arc::clone(&self.logger),
						Arc::clone(&self.node_metrics),
					)?;
					Ok(())
				},
				Err(e) => {
					log_error!(self.logger, "Sync of Lightning wallet failed: {}", e);
					Err(e.into())
				},
			},
			Err(e) => {
				log_error!(self.logger, "Lightning wallet sync timed out: {}", e);
				Err(Error::TxSyncTimeout)
			},
		}
	}

	pub(crate) async fn update_fee_rate_estimates(&self) -> Result<(), Error> {
		// A start is tried again only after a fee error, so report one.
		self.on_one_source(&self.fee_source, || None, |_| self.update_fee_rate_estimates_inner())
			.await
			.map_err(|error| match error {
				Error::TxSyncFailed => Error::FeerateEstimationUpdateFailed,
				error => error,
			})
	}

	async fn update_fee_rate_estimates_inner(&self) -> Result<(), Error> {
		let now = Instant::now();
		let estimates = tokio::time::timeout(
			Duration::from_secs(FEE_RATE_CACHE_UPDATE_TIMEOUT_SECS),
			self.esplora_client.get_fee_estimates(),
		)
		.await
		.map_err(|e| {
			log_error!(self.logger, "Updating fee rate estimates timed out: {}", e);
			Error::FeerateEstimationUpdateTimeout
		})?
		.map_err(|e| {
			log_error!(self.logger, "Failed to retrieve fee rate estimates: {}", e);
			if self.rate_limit_failure().is_some() { Error::ChainRateLimited } else { Error::FeerateEstimationUpdateFailed }
		})?;

		if estimates.is_empty() && self.config.network == Network::Bitcoin {
			// Ensure we fail if we didn't receive any estimates.
			log_error!(
						self.logger,
						"Failed to retrieve fee rate estimates: empty fee estimates are dissallowed on Mainnet.",
					);
			return Err(Error::FeerateEstimationUpdateFailed);
		}

		let confirmation_targets = get_all_conf_targets();

		let mut new_fee_rate_cache = HashMap::with_capacity(10);
		let mut funding_targets = std::collections::HashSet::new();
		for target in confirmation_targets {
			let num_blocks = get_num_block_defaults_for_target(target);

			// Convert the retrieved fee rate and fall back to 1 sat/vb if we fail or it
			// yields less than that. This is mostly necessary to continue on
			// `signet`/`regtest` where we might not get estimates (or bogus values).
			let raw_estimate = esplora_client::convert_fee_rate(num_blocks, estimates.clone());
            if crate::fee_estimator::usable_funding_estimate(raw_estimate.map(f64::from)) { funding_targets.insert(target); }
            let converted_estimate_sat_vb = raw_estimate.map_or(1.0, |converted| converted.max(1.0));

			let fee_rate = FeeRate::from_sat_per_kwu((converted_estimate_sat_vb * 250.0) as u64);

			// LDK 0.0.118 introduced changes to the `ConfirmationTarget` semantics that
			// require some post-estimation adjustments to the fee rates, which we do here.
			let adjusted_fee_rate = apply_post_estimation_adjustments(target, fee_rate);

			new_fee_rate_cache.insert(target, adjusted_fee_rate);

			log_trace!(
				self.logger,
				"Fee rate estimation updated for {:?}: {} sats/kwu",
				target,
				adjusted_fee_rate.to_sat_per_kwu(),
			);
		}

		self.fee_estimator.set_fee_rate_cache(new_fee_rate_cache, funding_targets);

		log_info!(
			self.logger,
			"Fee rate cache update finished in {}ms.",
			now.elapsed().as_millis()
		);
		let unix_time_secs_opt =
			SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
		{
			let mut locked_node_metrics = self.node_metrics.write().unwrap();
			locked_node_metrics.latest_fee_rate_cache_update_timestamp = unix_time_secs_opt;
			write_node_metrics(
				&*locked_node_metrics,
				Arc::clone(&self.kv_store),
				Arc::clone(&self.logger),
			)?;
		}

		Ok(())
	}

    pub(super) async fn funding_present(&self, txid: Txid) -> Result<bool, Error> {
        // /status may return 200 {"confirmed":false} for an unknown txid.
        // get_tx_info uses /tx/{txid} and maps only its explicit 404 to None.
        let Some(transport) = self.live_transport.as_ref() else {
            return match self.esplora_client.get_tx_info(&txid).await {
                Ok(tx) => Ok(tx.is_some()),
                Err(_) => self.classify(Err(Error::TxSyncFailed)),
            };
        };
        // The source that took the transaction may be the one not answering
        // now, or one this node may no longer ask. It is absent only when every
        // configured source says so. With none to ask, nothing is known.
        let sources = transport.sources();
        let mut unknown = sources.is_empty() || sources.len() < transport.configured();
        for source in sources {
            match esplora_client::source::within(source, self.esplora_client.get_tx_info(&txid)).await {
                Ok(Some(_)) => return Ok(true),
                Ok(None) => {},
                Err(_) => {
                    transport.finished(source, false);
                    unknown = true;
                },
            }
        }
        if unknown { self.classify(Err(Error::TxSyncFailed)) } else { Ok(false) }
    }

    /// `Ok(None)` means the local reservation was released and the transaction was not submitted.
    async fn broadcast_with_backoff(
        &self, tx: &Transaction,
    ) -> Result<Option<Result<(), esplora_client::Error>>, tokio::time::error::Elapsed> {
        let txid = tx.compute_txid();
        loop {
            // Quiet window and cancellation both refuse the retry, including
            // one already waiting on HTTP 429.
            if !self.submission_allowed(txid) {
                return Ok(None);
            }
            // A single bounded wait, never extended by another package or GET.
            // The transport admits the following POST as its own recovery probe.
            let delay = self.live_transport.as_ref().map_or_else(|| self.rate_limit.retry_delay(), |t| t.retry_delay()).min(Duration::from_secs(300));
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            // Marks the POST in flight only if the permit still allows it.
            // Dropping this future (worker stopped) ends the submission too.
            let Some(guard) = self.begin_submission(txid) else {
                return Ok(None);
            };
            // Do not drop the POST when the bound elapses. The guard finishes
            // only after broadcast returns, so a release cannot treat the
            // inputs as free while this call can still reach the server.
            let (result, past_bound) = {
                let mut call = std::pin::pin!(self.esplora_client.broadcast(tx));
                let mut bound = std::pin::pin!(tokio::time::sleep(Duration::from_secs(
                    TX_BROADCAST_TIMEOUT_SECS,
                )));
                let mut past_bound = false;
                loop {
                    tokio::select! {
                        result = call.as_mut() => break (result, past_bound),
                        _ = bound.as_mut(), if !past_bound => {
                            past_bound = true;
                        }
                    }
                }
            };
            if past_bound {
                log_error!(
                    self.logger,
                    "Broadcast of {} outlived the {}s bound and was not cancelled",
                    txid,
                    TX_BROADCAST_TIMEOUT_SECS
                );
            }
            // A release or the quiet window during the POST makes the outcome ambiguous.
            if !guard.finish() {
                return Ok(None);
            }
            if matches!(&result, Err(esplora_client::Error::HttpResponse { status: 429, .. })) {
                // Retain this transaction while other packages progress independently.
                continue;
            }
            return Ok(Some(result));
        }
    }

	pub(crate) async fn process_broadcast_package(&self, package: Vec<Transaction>) {
		for tx in &package {
			let txid = tx.compute_txid();
            let timeout_fut = self.broadcast_with_backoff(tx);
			match timeout_fut.await {
				Ok(None) => {
					log_info!(
						self.logger,
						"Stopped broadcast of {} because its reservation was released",
						txid
					);
				},
				Ok(Some(res)) => match res {
					Ok(()) => {
						log_trace!(self.logger, "Successfully broadcast transaction {}", txid);
					},
					Err(e) => match e {
						esplora_client::Error::HttpResponse { status, message } => {
							if status == 400 {
								// Log 400 at lesser level, as this often just means bitcoind already knows the
								// transaction.
								// FIXME: We can further differentiate here based on the error
								// message which will be available with rust-esplora-client 0.7 and
								// later.
								log_trace!(
									self.logger,
									"Failed to broadcast due to HTTP connection error: {}",
									message
								);
							} else {
								log_error!(
									self.logger,
									"Failed to broadcast due to HTTP connection error: {} - {}",
									status,
									message
								);
							}
							log_trace!(
								self.logger,
								"Failed broadcast transaction bytes: {}",
								log_bytes!(tx.encode())
							);
						},
						_ => {
							log_error!(
								self.logger,
								"Failed to broadcast transaction {}: {}",
								txid,
								e
							);
							log_trace!(
								self.logger,
								"Failed broadcast transaction bytes: {}",
								log_bytes!(tx.encode())
							);
						},
					},
				},
				Err(e) => {
					log_error!(
						self.logger,
						"Failed to broadcast transaction due to timeout {}: {}",
						txid,
						e
					);
					log_trace!(
						self.logger,
						"Failed broadcast transaction bytes: {}",
						log_bytes!(tx.encode())
					);
				},
			}
		}
	}
}

impl Filter for EsploraChainSource {
	fn register_tx(&self, txid: &Txid, script_pubkey: &Script) {
		self.tx_sync.register_tx(txid, script_pubkey);
	}
	fn register_output(&self, output: WatchedOutput) {
		self.tx_sync.register_output(output);
	}
}

#[cfg(test)]
mod bitsov_request_tests {
	use super::*;

	fn build_with_header(name: &str, value: &str) -> Result<(), BuildError> {
		let dir = tempfile::tempdir().unwrap();
		let mut builder = crate::Builder::new();
		builder.set_storage_dir_path(dir.path().to_str().unwrap().to_owned());
		builder.set_chain_source_esplora_with_headers(
			"http://chain.invalid".into(),
			HashMap::from([(name.to_owned(), value.to_owned())]),
			None,
		);
		// Construction only: no start, resolver, listener or connection.
		builder.build().map(|_| ())
	}

	#[test]
	fn mixed_case_esplora_headers_build() {
		assert!(build_with_header("Authorization", "Bearer test-token").is_ok());
		assert!(build_with_header("X-Custom-Header", "test-value").is_ok());
	}

	#[test]
	fn invalid_esplora_header_names_return_construction_error() {
		for name in ["", "bad header", "bad:header", "bad\r\nheader", "héader"] {
			assert!(matches!(
				build_with_header(name, "test-value"),
				Err(BuildError::InvalidEsploraHeaders)
			));
		}
	}

	#[test]
	fn invalid_esplora_header_values_return_construction_error() {
		for value in ["bad\r\nvalue", "bad\0value"] {
			assert!(matches!(
				build_with_header("Authorization", value),
				Err(BuildError::InvalidEsploraHeaders)
			));
		}
	}

	struct HangingResolver;
	impl reqwest::dns::Resolve for HangingResolver {
		fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
			// Never returns an address, so no DNS query or TCP connection is possible.
			Box::pin(std::future::pending())
		}
	}

	#[tokio::test(start_paused = true)]
	async fn hanging_esplora_request_hits_production_client_deadline() {
		let http = esplora_http_client_builder(HashMap::new()).unwrap()
			.no_proxy().dns_resolver(Arc::new(HangingResolver)).build().unwrap();
		let client: EsploraAsyncClient = EsploraAsyncClient::from_client("http://chain.invalid".into(), http);
		let started = tokio::time::Instant::now();
		let result = tokio::time::timeout(Duration::from_secs(11), client.get_tip_hash()).await;
		assert!(matches!(result, Ok(Err(esplora_client::Error::Reqwest(ref error))) if error.is_timeout()));
		assert_eq!(started.elapsed(), Duration::from_secs(10));
	}

    #[tokio::test(start_paused = true)]
    async fn hanging_funding_presence_check_hits_client_deadline() {
        use bitcoin::hashes::Hash;
        let dir = tempfile::tempdir().unwrap();
        let mut builder = crate::Builder::new();
        builder.set_storage_dir_path(dir.path().to_str().unwrap().to_owned());
        let node = builder.build().unwrap();
        let mut source = EsploraChainSource::new("http://funding.invalid".into(),
            HashMap::new(), EsploraSyncConfig::default(), node.fee_estimator.clone(),
            node.kv_store.clone(), node.config.clone(), node.logger.clone(), node.node_metrics.clone()).unwrap();
        let http = esplora_http_client_builder(HashMap::new()).unwrap()
            .no_proxy().dns_resolver(Arc::new(HangingResolver)).build().unwrap();
        // No per-request timeout here: exercise the production reqwest client
        // deadline through funding_present, including its error mapping.
        source.esplora_client = EsploraAsyncClient::from_client("http://funding.invalid".into(), http)
            .with_transport(source.rate_limit.clone());
        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(11), source.funding_present(Txid::all_zeros())).await;
        assert_eq!(result, Ok(Err(Error::TxSyncFailed)));
        assert_eq!(started.elapsed(), Duration::from_secs(10));
    }

}

#[cfg(test)]
mod bitsov_http_rate_tests {
    use super::*;
    use esplora_client::r#async::HttpTransport;
    use std::collections::VecDeque;
    type Reply = (&'static str, u16, Option<&'static str>, &'static str);
    #[derive(Debug)]
    struct Fixture {
        limiter: Arc<super::super::rate_limit::RateLimitedTransport>,
        replies: Mutex<VecDeque<Reply>>,
        requests: Mutex<Vec<String>>,
        posted: Mutex<Vec<Txid>>,
        parked: Mutex<Option<Txid>>,
    }
    impl HttpTransport for Fixture {
        fn execute(&self, request: reqwest::RequestBuilder) -> std::pin::Pin<Box<dyn std::future::Future<Output=Result<reqwest::Response, esplora_client::Error>> + Send + '_>> {
            let request = request.build().unwrap();
            let broadcast = request.method() == reqwest::Method::POST;
            Box::pin(self.limiter.run(broadcast, move || async move {
                let path = request.url().path().to_owned();
                if request.method() == reqwest::Method::POST {
                    let hex = std::str::from_utf8(request.body().unwrap().as_bytes().unwrap()).unwrap();
                    let tx: Transaction = bitcoin::consensus::encode::deserialize_hex(hex).unwrap();
                    let txid = tx.compute_txid();
                    self.posted.lock().unwrap().push(txid);
                    if *self.parked.lock().unwrap() == Some(txid) {
                        return Ok(http::Response::builder().status(429).header("retry-after", "86400").body("").unwrap().into());
                    }
                }
                self.requests.lock().unwrap().push(path.clone());
                let (expected, status, retry, body) = self.replies.lock().unwrap().pop_front().expect("unexpected HTTP request");
                assert_eq!(path, expected);
                let mut response = http::Response::builder().status(status);
                if let Some(retry) = retry { response = response.header("retry-after", retry); }
                Ok(response.body(body).unwrap().into())
            }))
        }
    }
    fn fixture(replies: Vec<Reply>) -> (tempfile::TempDir, crate::Node, EsploraChainSource, Arc<Fixture>) {
        let dir = tempfile::tempdir().unwrap();
        let mut builder = crate::Builder::new();
        builder.set_storage_dir_path(dir.path().to_str().unwrap().to_owned());
        let node = builder.build().unwrap();
        let mut source = EsploraChainSource::new(format!("https://user:secret@chain.invalid/api?private={}", dir.path().display()), HashMap::new(), EsploraSyncConfig::default(),
            node.fee_estimator.clone(), node.kv_store.clone(), node.config.clone(), node.logger.clone(), node.node_metrics.clone()).unwrap();
        let fixture = Arc::new(Fixture { limiter: source.rate_limit.clone(), replies: Mutex::new(replies.into()), requests: Mutex::new(vec![]), posted: Mutex::new(vec![]), parked: Mutex::new(None) });
        source.esplora_client = EsploraAsyncClient::from_client("https://chain.invalid".into(), reqwest::Client::new()).with_transport(fixture.clone());
        source.tx_sync = Arc::new(EsploraSyncClient::from_client(source.esplora_client.clone(), node.logger.clone()));
        (dir, node, source, fixture)
    }
    #[tokio::test]
    async fn live_transport_keeps_wallet_fee_and_broadcast_request_budgets() {
        #[derive(Debug)]
        struct Budget;
        impl HttpTransport for Budget {
            fn execute(&self, request: reqwest::RequestBuilder) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<reqwest::Response, esplora_client::Error>> + Send + '_>> {
                Box::pin(async move {
                    let request = request.build().unwrap();
                    assert_eq!(request.timeout(), Some(&Duration::from_secs(10)));
                    let body = match request.url().path() {
                        "/api/blocks/tip/height" => "900000",
                        "/api/fee-estimates" => "{\"6\":2.0}",
                        "/api/tx" => "",
                        _ => panic!("unexpected request"),
                    };
                    Ok(http::Response::builder().body(body).unwrap().into())
                })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let mut builder = crate::Builder::new();
        builder.set_storage_dir_path(dir.path().to_str().unwrap().to_owned());
        builder.set_chain_source_esplora_with_transport("https://budget.invalid/api".into(), None, Arc::new(Budget));
        let node = builder.build().unwrap();
        let super::super::ChainSourceKind::Esplora(source) = &node.chain_source.kind else { panic!("wrong source") };
        let client = source.esplora_client.clone();
        assert_eq!(client.get_height().await.unwrap(), 900000);
        client.get_fee_estimates().await.unwrap();
        client.broadcast(&transaction(0)).await.unwrap();
    }

    #[tokio::test]
    async fn live_transport_builder_reaches_fee_client_and_redacts_decode_logs() {
        #[derive(Debug)]
        struct Live;
        impl HttpTransport for Live {
            fn redact_errors(&self) -> bool { true }
            fn execute(&self, request: reqwest::RequestBuilder) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<reqwest::Response, esplora_client::Error>> + Send + '_>> {
                Box::pin(async move {
                    assert_eq!(request.build().unwrap().url().path(), "/api/fee-estimates");
                    Ok(http::Response::builder().status(200).body("{\"1\":\"credential-sentinel\"}").unwrap().into())
                })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let mut builder = crate::Builder::new();
        builder.set_storage_dir_path(dir.path().to_str().unwrap().to_owned());
        let log_path = dir.path().join("live.log");
        builder.set_filesystem_logger(Some(log_path.to_str().unwrap().to_owned()), None);
        builder.set_chain_source_esplora_with_transport("https://live.invalid/api".into(), None, Arc::new(Live));
        let node = builder.build().unwrap();
        let super::super::ChainSourceKind::Esplora(source) = &node.chain_source.kind else { panic!("wrong source") };
        assert_eq!(source.update_fee_rate_estimates().await, Err(Error::FeerateEstimationUpdateFailed));
        let logs = std::fs::read_to_string(log_path).unwrap();
        assert!(logs.contains("InvalidResponse"));
        assert!(!logs.contains("credential-sentinel"));
    }

    #[tokio::test(start_paused = true)]
    async fn real_fee_sync_funding_and_broadcast_calls_share_cooldown_and_recover() {
        let (_dir, node, source, fixture) = fixture(vec![
            ("/fee-estimates", 429, Some("120"), "private error text"),
            ("/tx", 200, None, ""),
            ("/fee-estimates", 200, None, "{\"1\":1.0}"),
        ]);
        assert_eq!(source.update_fee_rate_estimates().await, Err(Error::ChainRateLimited));
        assert_eq!(source.sync_onchain_wallet(node.wallet.clone()).await, Err(Error::ChainRateLimited));
        assert_eq!(source.sync_lightning_wallet(node.channel_manager.clone(), node.chain_monitor.clone(), node.output_sweeper.clone()).await, Err(Error::ChainRateLimited));
        use bitcoin::hashes::Hash;
        assert_eq!(source.funding_present(Txid::all_zeros()).await, Err(Error::ChainRateLimited));
        assert_eq!(fixture.requests.lock().unwrap().len(), 1);
        let source = Arc::new(source);
        let broadcast = source.clone();
        let task = tokio::spawn(async move {
            broadcast.process_broadcast_package(vec![Transaction { version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO, input: vec![], output: vec![] }]).await;
        });
        tokio::task::yield_now().await;
        let remaining = source.rate_limit.retry_delay();
        tokio::time::advance(remaining - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(fixture.requests.lock().unwrap().len(), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        task.await.unwrap();
        assert!(source.rate_limit_failure().is_none());
        assert_eq!(source.update_fee_rate_estimates().await, Ok(()));
        assert_eq!(fixture.requests.lock().unwrap().len(), 3);
    }
    #[tokio::test]
    async fn funding_http_evidence_is_explicit_and_not_found_is_not_rate_limit() {
        use bitcoin::hashes::Hash;
        let path: &'static str = Box::leak(format!("/tx/{}", Txid::all_zeros()).into_boxed_str());
        let unconfirmed = tx_info(false);
        let confirmed = tx_info(true);
        let (_dir, _node, source, fixture) = fixture(vec![
            (path, 404, None, "not found"), (path, 200, None, "garbage"),
            (path, 200, None, "{}"), (path, 401, None, "unavailable"),
            (path, 200, None, unconfirmed),
            (path, 200, None, confirmed), (path, 429, None, ""),
        ]);
        assert_eq!(source.funding_present(Txid::all_zeros()).await, Ok(false));
        assert!(source.funding_present(Txid::all_zeros()).await.is_err());
        assert!(source.funding_present(Txid::all_zeros()).await.is_err());
        assert!(source.funding_present(Txid::all_zeros()).await.is_err());
        assert_eq!(source.funding_present(Txid::all_zeros()).await, Ok(true));
        assert_eq!(source.funding_present(Txid::all_zeros()).await, Ok(true));
        assert_eq!(source.funding_present(Txid::all_zeros()).await, Err(Error::ChainRateLimited));
        assert_eq!(fixture.requests.lock().unwrap().len(), 7);
    }
    fn tx_info(confirmed: bool) -> &'static str {
        use bitcoin::hashes::Hash;
        Box::leak(format!(r#"{{"txid":"{}","version":2,"locktime":0,"vin":[],"vout":[],"size":10,"weight":40,"fee":0,"status":{{"confirmed":{confirmed}}}}}"#, Txid::all_zeros()).into_boxed_str())
    }
    #[derive(Debug, Default)]
    struct AbsentTransport(std::sync::atomic::AtomicUsize);
    impl HttpTransport for AbsentTransport {
        fn execute(&self, _: reqwest::RequestBuilder) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<reqwest::Response, esplora_client::Error>> + Send + '_>> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Ok(http::Response::builder().status(404).body("not found").unwrap().into()) })
        }
    }
    #[tokio::test]
    async fn empty_esplora_source_never_attempts_presence_request() {
        use bitcoin::hashes::Hash;
        let (_dir, _node, mut source, _) = fixture(vec![]);
        for url in ["", " ", "/"] {
            let transport = Arc::new(AbsentTransport::default());
            source.esplora_client = EsploraAsyncClient::from_client(url.into(), reqwest::Client::new())
                .with_transport(transport.clone());
            let direct = source.esplora_client.get_tx_info(&Txid::all_zeros()).await;
            let funding = source.funding_present(Txid::all_zeros()).await;
            assert_eq!(transport.0.load(std::sync::atomic::Ordering::SeqCst), 0, "unconfigured URL {url:?} reached HTTP transport");
            assert!(direct.is_err());
            assert_eq!(funding, Err(Error::TxSyncFailed));
        }
    }
    #[tokio::test]
    async fn implicit_default_source_never_attempts_funding_request() {
        use bitcoin::hashes::Hash;
        let (_dir, mut node, mut source, _) = fixture(vec![]);
        let transport = Arc::new(AbsentTransport::default());
        source.esplora_client = source.esplora_client.clone().with_transport(transport.clone());
        // Preserve the real builder's funding policy while replacing HTTP with
        // an in-memory 404. Other node components retain the original Arc.
        let verifier = node.chain_source.funding_verifier.read().unwrap().clone();
        node.chain_source = Arc::new(super::super::ChainSource {
            kind: super::super::ChainSourceKind::Esplora(source),
            sync_health: RwLock::new(super::super::SyncHealth::default()),
            funding_verifier: RwLock::new(verifier), tx_broadcaster: node.tx_broadcaster.clone(), logger: node.logger.clone(),
            broadcast_stand_in: Mutex::new(None),
        });
        // All provider callers and ghost suppression share this lookup.
        let funding = node.funding_present(Txid::all_zeros()).await;
        assert_eq!(transport.0.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(funding, Err(Error::TxSyncFailed));
    }
    fn transaction(locktime: u32) -> Transaction {
        Transaction { version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::from_consensus(locktime), input: vec![], output: vec![] }
    }
    #[tokio::test]
    async fn unknown_status_is_not_presence_evidence_for_any_node_caller() {
        use bitcoin::hashes::Hash;
        let txid = Txid::all_zeros();
        let status = Box::leak(format!("/tx/{txid}/status").into_boxed_str());
        let info = Box::leak(format!("/tx/{txid}").into_boxed_str());
        let (_dir, mut node, source, _) = fixture(vec![
            (status, 200, None, r#"{"confirmed":false}"#), (info, 404, None, "not found"),
        ]);
        assert!(!source.esplora_client.get_tx_status(&txid).await.unwrap().confirmed);
        node.chain_source = Arc::new(super::super::ChainSource {
            kind: super::super::ChainSourceKind::Esplora(source),
            sync_health: RwLock::new(super::super::SyncHealth::default()),
            funding_verifier: RwLock::new(None), tx_broadcaster: node.tx_broadcaster.clone(), logger: node.logger.clone(),
            broadcast_stand_in: Mutex::new(None),
        });
        // #192 balances and reservation reconciliation both use this public API.
        assert_eq!(node.funding_present(txid).await, Ok(false));
    }
    #[tokio::test(start_paused = true)]
    async fn huge_retry_after_allows_post_probe_within_300_seconds() {
        let (_dir, _node, source, fixture) = fixture(vec![
            ("/tx", 429, Some("86400"), ""), ("/tx", 200, None, ""),
        ]);
        let started = tokio::time::Instant::now();
        assert!(tokio::time::timeout(Duration::from_secs(301), source.process_broadcast_package(vec![transaction(0)])).await.is_ok());
        assert!(started.elapsed() <= Duration::from_secs(300));
        assert_eq!(fixture.posted.lock().unwrap().len(), 2);
        assert!(source.rate_limit_failure().is_none());
    }
    #[tokio::test(start_paused = true)]
    async fn newer_cooldown_cannot_extend_a_waiting_post_deadline() {
        let (_dir, _node, source, fixture) = fixture(vec![
            ("/fee-estimates", 429, Some("300"), ""), ("/tx", 200, None, ""),
        ]);
        assert_eq!(source.update_fee_rate_estimates().await, Err(Error::ChainRateLimited));
        let source = Arc::new(source);
        let broadcaster = source.clone();
        let started = tokio::time::Instant::now();
        let task = tokio::spawn(async move { broadcaster.process_broadcast_package(vec![transaction(0)]).await });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(299)).await;
        // Model a different in-flight package receiving a fresh 429 just before
        // this POST's wait expires. Its header cannot move our deadline.
        assert!(source.rate_limit.run(true, || async {
            Ok(http::Response::builder().status(429).header("retry-after", "86400").body("").unwrap().into())
        }).await.is_err());
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_secs(1), task).await.expect("POST deadline must not move").expect("broadcast task");
        assert!(started.elapsed() <= Duration::from_secs(300));
        assert_eq!(*fixture.posted.lock().unwrap(), vec![transaction(0).compute_txid()]);
        // A successful POST does not clear the newer GET cooldown.
        assert!(source.rate_limit_failure().is_some());
    }
    #[tokio::test(start_paused = true)]
    async fn parked_package_does_not_block_new_sweep_and_survives_worker_restart() {
        use lightning::chain::chaininterface::BroadcasterInterface;
        let (_dir, node, source, fixture) = fixture(vec![("/tx", 200, None, ""), ("/tx", 200, None, "")]);
        let parked = transaction(0);
        let mut sweep = transaction(1);
        // A justice/sweep input spends a commitment output, not funding.
        sweep.input.push(bitcoin::TxIn { previous_output: bitcoin::OutPoint { txid: transaction(2).compute_txid(), vout: 0 }, ..Default::default() });
        *fixture.parked.lock().unwrap() = Some(parked.compute_txid());
        let chain = Arc::new(super::super::ChainSource {
            kind: super::super::ChainSourceKind::Esplora(source),
            sync_health: RwLock::new(super::super::SyncHealth::default()),
            funding_verifier: RwLock::new(None), tx_broadcaster: node.tx_broadcaster.clone(), logger: node.logger.clone(),
            broadcast_stand_in: Mutex::new(None),
        });
        let (stop, receiver) = tokio::sync::watch::channel(());
        let worker_chain = chain.clone();
        let manager = node.channel_manager.clone();
        let monitor = node.chain_monitor.clone();
        node.tx_broadcaster.broadcast_transactions(&[&parked]);
        let worker = tokio::spawn(async move { worker_chain.continuously_process_broadcast_queue(receiver, manager, monitor).await });
        for _ in 0..20 { tokio::task::yield_now().await; }
        assert_eq!(*fixture.posted.lock().unwrap(), vec![parked.compute_txid()]);
        node.tx_broadcaster.broadcast_transactions(&[&sweep]);
        for _ in 0..20 { tokio::task::yield_now().await; }
        tokio::time::advance(Duration::from_secs(300)).await;
        for _ in 0..40 { tokio::task::yield_now().await; }
        assert!(fixture.posted.lock().unwrap().contains(&sweep.compute_txid()), "a repeated 429 on one package must not withhold a new justice/sweep POST");
        stop.send(()).unwrap();
        worker.await.unwrap();
        assert_eq!(node.tx_broadcaster.interrupted_broadcasts(), vec![vec![parked.clone()]]);
        *fixture.parked.lock().unwrap() = None;
        let manager = node.channel_manager.clone();
        let monitor = node.chain_monitor.clone();
        let worker = tokio::spawn(async move { chain.continuously_process_broadcast_queue(stop.subscribe(), manager, monitor).await });
        for _ in 0..20 { tokio::task::yield_now().await; }
        tokio::time::advance(Duration::from_secs(300)).await;
        for _ in 0..40 { tokio::task::yield_now().await; }
        assert!(node.tx_broadcaster.interrupted_broadcasts().is_empty());
        assert_eq!(fixture.posted.lock().unwrap().iter().filter(|&&id| id == sweep.compute_txid()).count(), 1);
        worker.abort();
        let _ = worker.await;
    }

}

#[cfg(test)]
mod bitsov_two_source_tests {
	use super::*;
	use bitcoin::block::Header;
	use bitcoin::hashes::Hash;
	use esplora_client::r#async::HttpTransport;

	#[derive(Default)]
	struct Server {
		headers: Vec<Header>,
		/// Answers this many requests, then refuses all. `None` answers all.
		left: Option<usize>,
		/// The one transaction it knows, unconfirmed.
		tx: Option<Transaction>,
		asked: Vec<String>,
	}
	/// Two sources. The first is preferred until it fails, and again after
	/// `finished(0, true)`.
	struct Two {
		servers: [Mutex<Server>; 2],
		first_failed: std::sync::atomic::AtomicBool,
		banned: [std::sync::atomic::AtomicBool; 2],
		/// There is only the first one.
		alone: std::sync::atomic::AtomicBool,
		/// Answers this many requests, then once "too many requests".
		pause_after: Mutex<Option<usize>>,
		/// Requests that named no source.
		unbound: std::sync::atomic::AtomicUsize,
	}
	impl std::fmt::Debug for Two {
		fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Two") }
	}
	impl Two {
		fn asked(&self, source: usize) -> Vec<String> {
			std::mem::take(&mut self.servers[source].lock().unwrap().asked)
		}
		fn prefer(&self, source: usize) {
			self.first_failed.store(source == 1, std::sync::atomic::Ordering::SeqCst);
		}
		fn limit(&self, source: usize, left: Option<usize>) {
			self.servers[source].lock().unwrap().left = left;
		}
	}
	fn unavailable() -> esplora_client::Error {
		esplora_client::Error::HttpResponse { status: 503, message: "test".into() }
	}
	impl HttpTransport for Two {
		fn sources(&self) -> Vec<usize> {
			let mut sources = if self.first_failed.load(std::sync::atomic::Ordering::SeqCst) { vec![1, 0] } else { vec![0, 1] };
			sources.retain(|source| !self.banned[*source].load(std::sync::atomic::Ordering::SeqCst));
			sources.retain(|source| *source < self.configured());
			sources
		}
		fn configured(&self) -> usize { if self.alone.load(std::sync::atomic::Ordering::SeqCst) { 1 } else { 2 } }
		fn wrong_network(&self, source: usize) {
			self.banned[source].store(true, std::sync::atomic::Ordering::SeqCst);
		}
		fn finished(&self, source: usize, ok: bool) {
			if !ok { self.prefer(1 - source); }
		}
		fn execute(&self, request: reqwest::RequestBuilder) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<reqwest::Response, esplora_client::Error>> + Send + '_>> {
			let source = esplora_client::source::current().unwrap_or_else(|| {
				self.unbound.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
				self.sources()[0]
			});
			Box::pin(async move {
				let path = request.build().unwrap().url().path().trim_start_matches("/api/").to_owned();
				let left = self.pause_after.lock().unwrap().take();
				if left == Some(0) {
					return Err(esplora_client::Error::HttpResponse { status: 429, message: "test".into() });
				}
				*self.pause_after.lock().unwrap() = left.map(|left| left - 1);
				let mut server = self.servers[source].lock().unwrap();
				server.asked.push(path.clone());
				match &mut server.left {
					Some(0) => return Err(unavailable()),
					Some(left) => *left -= 1,
					None => {},
				}
				let (status, body) = match server.answer(&path) { Some(body) => (200, body), None => (404, String::new()) };
				Ok(http::Response::builder().status(status).body(body).unwrap().into())
			})
		}
	}
	impl Server {
		fn answer(&self, path: &str) -> Option<String> {
			let headers = &self.headers;
			let find = |hash: &str| headers.iter().position(|h| h.block_hash().to_string() == hash);
			let tip = headers.len() - 1;
			Some(match path.split('/').collect::<Vec<_>>().as_slice() {
				["blocks", "tip", "height"] => tip.to_string(),
				["blocks", "tip", "hash"] => headers[tip].block_hash().to_string(),
				["block-height", height] => headers.get(height.parse::<usize>().unwrap())?.block_hash().to_string(),
				["block", hash, "header"] => bitcoin::consensus::encode::serialize_hex(&headers[find(hash)?]),
				["block", hash, "status"] => match find(hash) {
					Some(height) => format!(r#"{{"in_best_chain":true,"height":{height}}}"#),
					None => r#"{"in_best_chain":false}"#.into(),
				},
				["blocks"] => {
					let blocks: Vec<String> = (0..=tip).rev().take(10).map(|n| {
						let h = &headers[n];
						let previous = if n > 0 { format!("\"{}\"", h.prev_blockhash) } else { "null".into() };
						format!(r#"{{"id":"{}","height":{n},"version":1,"timestamp":{t},"mediantime":{t},"tx_count":1,"size":300,"weight":1200,"merkle_root":"{}","previousblockhash":{previous},"nonce":{},"bits":{},"difficulty":1.0}}"#,
							h.block_hash(), h.merkle_root, h.nonce, h.bits.to_consensus(), t = h.time)
					}).collect();
					format!("[{}]", blocks.join(","))
				},
				["fee-estimates"] => r#"{"1":1.0}"#.into(),
				["tx", txid] => info(self.tx.as_ref().filter(|tx| tx.compute_txid().to_string() == *txid)?),
				["scripthash", hash, "txs"] => match self.tx.as_ref().filter(|tx| {
					use bitcoin::hashes::sha256;
					format!("{:x}", sha256::Hash::hash(tx.output[0].script_pubkey.as_bytes())) == *hash
				}) {
					Some(tx) => format!("[{}]", info(tx)),
					None => "[]".into(),
				},
				_ => return None,
			})
		}
	}
	fn info(tx: &Transaction) -> String {
		format!(r#"{{"txid":"{}","version":2,"locktime":0,"vin":[{{"txid":"{}","vout":0,"prevout":{{"value":60000,"scriptpubkey":"51"}},"scriptsig":"","sequence":0,"is_coinbase":false}}],"vout":[{{"value":{},"scriptpubkey":"{}"}}],"size":10,"weight":40,"fee":10000,"status":{{"confirmed":false}}}}"#,
			tx.compute_txid(), tx.input[0].previous_output.txid,
			tx.output[0].value.to_sat(), tx.output[0].script_pubkey.to_hex_string())
	}
	/// `length` blocks on genesis. `fork` gives other blocks from height 5 on.
	fn headers(length: u32, fork: u8) -> Vec<Header> { headers_on(Network::Bitcoin, length, fork) }
	fn headers_on(network: Network, length: u32, fork: u8) -> Vec<Header> {
		let mut headers = vec![bitcoin::constants::genesis_block(network).header];
		for height in 1..=length {
			let previous = headers[height as usize - 1];
			let mark = if height >= 5 { fork } else { 0 };
			headers.push(Header {
				prev_blockhash: previous.block_hash(),
				merkle_root: bitcoin::TxMerkleNode::from_byte_array([mark; 32]),
				time: previous.time + 600, nonce: height, ..previous
			});
		}
		headers
	}
	/// An unconfirmed payment to this wallet.
	fn incoming(f: &Fixture) -> Transaction {
		let address = f.node.wallet.get_new_address().unwrap();
		Transaction {
			version: bitcoin::transaction::Version::TWO, lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![bitcoin::TxIn { previous_output: bitcoin::OutPoint::new(Txid::from_byte_array([7; 32]), 0),
				sequence: bitcoin::Sequence::ZERO, ..Default::default() }],
			output: vec![bitcoin::TxOut { value: bitcoin::Amount::from_sat(50_000), script_pubkey: address.script_pubkey() }],
		}
	}
	/// What a source new to a sync is asked first, and then `next`.
	fn proof_and(next: &str) -> [String; 3] {
		let genesis = headers(0, 0)[0].block_hash();
		["block-height/0".into(), format!("block/{genesis}/header"), next.into()]
	}
	struct Fixture { _dir: tempfile::TempDir, node: crate::Node, two: Arc<Two> }
	impl Fixture {
		fn new(first: Vec<Header>, second: Vec<Header>) -> Self {
			Self::open(tempfile::tempdir().unwrap(), None, first, second)
		}
		/// The same words every time; `gap` as `recover` sets it.
		fn open(dir: tempfile::TempDir, gap: Option<usize>, first: Vec<Header>, second: Vec<Header>) -> Self {
			Self::with(dir, Config { restored_wallet_gap: gap, ..Default::default() }, first, second)
		}
		fn with(dir: tempfile::TempDir, config: Config, first: Vec<Header>, second: Vec<Header>) -> Self {
			let two = Arc::new(Two {
				servers: [first, second].map(|headers| Mutex::new(Server { headers, ..Default::default() })),
				first_failed: false.into(),
				banned: Default::default(),
				alone: false.into(),
				pause_after: None.into(),
				unbound: 0.into(),
			});
			let mut builder = crate::Builder::from_config(config);
			builder.set_entropy_seed_bytes([73; 64]);
			builder.set_storage_dir_path(dir.path().to_str().unwrap().to_owned());
			builder.set_chain_source_esplora_with_transport("https://two.invalid/api".into(), None, two.clone());
			// The other store deletes itself in tests; this one outlives its node.
			Self { node: builder.build_with_fs_store().unwrap(), two, _dir: dir }
		}
		fn source(&self) -> &EsploraChainSource {
			let super::super::ChainSourceKind::Esplora(source) = &self.node.chain_source.kind else { panic!("wrong source") };
			source
		}
		async fn lightning(&self) -> Result<(), Error> {
			self.source().sync_lightning_wallet(self.node.channel_manager.clone(), self.node.chain_monitor.clone(), self.node.output_sweeper.clone()).await
		}
		async fn onchain(&self) -> Result<(), Error> { self.source().sync_onchain_wallet(self.node.wallet.clone()).await }
		fn height(&self) -> u32 { self.node.channel_manager.current_best_block().height }
	}

	/// A box whose words own one coin, at receive address 400, and its data folder.
	fn coin_at_400() -> Transaction { coin_at(400) }
	fn coin_at(index: usize) -> Transaction {
		let f = Fixture::new(headers(0, 0), headers(0, 0));
		for _ in 0..index {
			f.node.wallet.get_new_address().unwrap();
		}
		incoming(&f)
	}
	impl Fixture {
		fn restored(dir: tempfile::TempDir, coin: &Transaction) -> Self {
			Self::restored_with(dir, coin, 1000)
		}
		fn restored_with(dir: tempfile::TempDir, coin: &Transaction, gap: usize) -> Self {
			let f = Self::open(dir, Some(gap), headers(8, 0), headers(8, 0));
			for server in &f.two.servers { server.lock().unwrap().tx = Some(coin.clone()); }
			f
		}
		fn shown(&self) -> u64 { self.node.wallet.get_balances(0).unwrap().0 }
		fn scripts_asked(&self) -> usize {
			let asked = [self.two.asked(0), self.two.asked(1)].concat();
			asked.iter().filter(|path| path.starts_with("scripthash")).count()
		}
		fn stamp(&self) {
			self.node.node_metrics.write().unwrap().latest_onchain_wallet_sync_timestamp = Some(1);
		}
	}

	#[tokio::test]
	async fn a_restored_wallet_that_met_core_first_still_looks_wide_and_only_once() {
		let coin = coin_at_400();
		let f = Fixture::restored(tempfile::tempdir().unwrap(), &coin);
		// Core has synced this store, and that sets the same time stamp.
		f.stamp();
		f.onchain().await.unwrap();
		assert_eq!(f.shown(), 50_000);
		assert!(f.scripts_asked() >= 2_000, "wide on both kinds of address");
		f.onchain().await.unwrap();
		assert!(f.scripts_asked() < 500, "from then on only addresses in use");
		// Nor again after a restart.
		let Fixture { _dir: dir, node, .. } = f;
		drop(node);
		let f = Fixture::restored(dir, &coin);
		f.onchain().await.unwrap();
		assert!(f.scripts_asked() < 500);
		assert_eq!(f.shown(), 50_000);
	}

	#[tokio::test]
	async fn a_restored_wallet_begun_by_an_older_release_looks_wide_after_the_update() {
		let coin = coin_at_400();
		let f = Fixture::open(tempfile::tempdir().unwrap(), None, headers(8, 0), headers(8, 0));
		for server in &f.two.servers { server.lock().unwrap().tx = Some(coin.clone()); }
		f.onchain().await.unwrap();
		assert_eq!((f.shown(), f.scripts_asked()), (0, 40), "the old gap misses it");
		let Fixture { _dir: dir, node, .. } = f;
		drop(node);
		let f = Fixture::restored(dir, &coin);
		f.onchain().await.unwrap();
		assert_eq!(f.shown(), 50_000);
	}

	#[tokio::test]
	async fn a_restored_wallet_scanned_with_a_smaller_gap_is_scanned_again_with_the_wanted_one() {
		let coin = coin_at(1200);
		let f = Fixture::restored(tempfile::tempdir().unwrap(), &coin);
		f.onchain().await.unwrap();
		assert_eq!(f.shown(), 0, "beyond 1,000 unused addresses");
		let Fixture { _dir: dir, node, .. } = f;
		drop(node);
		let f = Fixture::restored_with(dir, &coin, 2000);
		f.onchain().await.unwrap();
		assert_eq!(f.shown(), 50_000);
		// A normal start wants 1,000 again; more than that has been done.
		let Fixture { _dir: dir, node, .. } = f;
		drop(node);
		let f = Fixture::restored(dir, &coin);
		f.onchain().await.unwrap();
		assert!(f.scripts_asked() < 1_500, "only addresses in use");
		assert_eq!(f.shown(), 50_000);
	}

	#[tokio::test]
	async fn a_coin_that_came_after_the_wide_scan_is_found_by_scanning_again() {
		let coin = coin_at_400();
		let f = Fixture::open(tempfile::tempdir().unwrap(), Some(1000), headers(8, 0), headers(8, 0));
		f.onchain().await.unwrap();
		for server in &f.two.servers { server.lock().unwrap().tx = Some(coin.clone()); }
		f.onchain().await.unwrap();
		assert_eq!(f.shown(), 0, "address 400 is not watched");
		f.node.scan_restored_wallet_again();
		f.onchain().await.unwrap();
		assert_eq!(f.shown(), 50_000);
	}

	#[tokio::test]
	async fn the_first_address_is_the_same_whether_the_scan_or_the_question_comes_first() {
		let coin = coin_at(0);
		let first = |f: &Fixture| f.node.first_onchain_address().unwrap().script_pubkey();
		for gap in [None, Some(1000)] {
			// The first sync runs in the background and has seen that address 0 was used.
			let f = Fixture::open(tempfile::tempdir().unwrap(), gap, headers(8, 0), headers(8, 0));
			for server in &f.two.servers { server.lock().unwrap().tx = Some(coin.clone()); }
			f.onchain().await.unwrap();
			assert_eq!(first(&f), coin.output[0].script_pubkey);
			assert_eq!(first(&f), coin.output[0].script_pubkey, "asked again");
			// Or it has not: then money that comes there later must be seen.
			let f = Fixture::open(tempfile::tempdir().unwrap(), gap, headers(8, 0), headers(8, 0));
			f.onchain().await.unwrap();
			assert_eq!(first(&f), coin.output[0].script_pubkey);
			for server in &f.two.servers { server.lock().unwrap().tx = Some(coin.clone()); }
			f.onchain().await.unwrap();
			assert_eq!(f.shown(), 50_000);
		}
	}

	/// One source, which wants a pause in the middle of the wide scan.
	async fn paused_scan(console: bool) -> (Result<(), Error>, Fixture) {
		let coin = coin_at_400();
		let config = Config { restored_wallet_gap: Some(1000), cooperative_close_only: console, ..Default::default() };
		let f = Fixture::with(tempfile::tempdir().unwrap(), config, headers(8, 0), headers(8, 0));
		f.two.servers[0].lock().unwrap().tx = Some(coin);
		f.two.alone.store(true, std::sync::atomic::Ordering::SeqCst);
		*f.two.pause_after.lock().unwrap() = Some(1_200);
		(f.onchain().await, f)
	}

	#[tokio::test]
	async fn a_wide_look_goes_on_where_it_was_after_a_pause_that_the_source_wants() {
		let (result, f) = paused_scan(true).await;
		result.unwrap();
		assert_eq!(f.shown(), 50_000);
		let mut asked = f.two.asked(0);
		asked.retain(|path| path.starts_with("scripthash"));
		let all = asked.len();
		asked.sort();
		asked.dedup();
		assert!(all >= 2_000 && asked.len() == all, "{all} requests for {} addresses", asked.len());
		// A running node does not wait: its channels need the same loop.
		assert!(paused_scan(false).await.0.is_err());
	}

	#[test]
	fn a_wider_look_has_more_time() {
		let secs = |gap| Config { restored_wallet_gap: gap, ..Default::default() }.first_scan().1;
		assert_eq!((secs(None), secs(Some(1000)), secs(Some(4000))), (20, 1800, 7200));
		let console = Config { restored_wallet_gap: Some(1000), cooperative_close_only: true, ..Default::default() };
		assert_eq!(console.first_scan(), (1000, 43_200));
	}

	#[tokio::test]
	async fn a_wide_look_that_ends_early_does_not_count() {
		let coin = coin_at_400();
		let f = Fixture::restored(tempfile::tempdir().unwrap(), &coin);
		f.stamp();
		for source in [0, 1] { f.two.limit(source, Some(300)); }
		assert!(f.onchain().await.is_err());
		assert_eq!(f.shown(), 0);
		let Fixture { _dir: dir, node, .. } = f;
		drop(node);
		let f = Fixture::restored(dir, &coin);
		f.onchain().await.unwrap();
		assert_eq!(f.shown(), 50_000);
	}

	#[tokio::test]
	async fn a_wallet_of_its_own_words_never_looks_wide() {
		let f = Fixture::new(headers(8, 0), headers(8, 0));
		f.onchain().await.unwrap();
		assert_eq!(f.scripts_asked(), 40);
		f.onchain().await.unwrap();
		assert_eq!(f.scripts_asked(), 0);
	}

	/// The binding belongs to one task. A request from a task that a library
	/// started during a sync would carry none and could go to the other source.
	#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
	async fn every_request_of_every_sync_is_bound_to_its_source() {
		let f = Fixture::new(headers(8, 0), headers(8, 0));
		let unbound = || f.two.unbound.load(std::sync::atomic::Ordering::SeqCst);
		// Each sync, first on one source and then on the other.
		for source in [0, 1] {
			f.two.prefer(source);
			f.onchain().await.unwrap();
			let scan = f.two.asked(source);
			let scripts = scan.iter().filter(|path| path.starts_with("scripthash")).count();
			assert_eq!(scripts, if source == 0 { 40 } else { 1 }, "a full scan, then only addresses in use");
			// Something for the next, incremental sync to ask about.
			f.node.wallet.get_new_address().unwrap();
			f.onchain().await.unwrap();
			let paths = f.two.asked(source);
			assert!(paths.iter().any(|path| path.starts_with("scripthash")), "{paths:?}");
			f.lightning().await.unwrap();
			assert!(!f.two.asked(source).is_empty());
			f.source().update_fee_rate_estimates().await.unwrap();
			assert_eq!(f.two.asked(source), proof_and("fee-estimates"));
			// Only a change of source costs those questions.
			f.source().update_fee_rate_estimates().await.unwrap();
			assert_eq!(f.two.asked(source), ["fee-estimates"]);
			f.lightning().await.unwrap();
			assert_eq!(f.two.asked(source), ["blocks/tip/hash"]);
			assert_eq!(f.two.asked(1 - source), [""; 0], "the other source was asked nothing");
			assert_eq!(unbound(), 0);
			for server in &f.two.servers { server.lock().unwrap().headers = headers(9, 0); }
		}
		// The count does see such a request.
		let client = f.source().esplora_client.clone();
		esplora_client::source::within(0, async { tokio::spawn(async move { client.get_height().await }).await })
			.await.unwrap().unwrap();
		assert_eq!(unbound(), 1);
	}

	#[tokio::test]
	async fn a_sync_that_fails_midway_starts_over_on_the_other_source() {
		for served in 0..6 {
			let f = Fixture::new(headers(8, 0), headers(8, 0));
			f.two.limit(0, Some(served));
			f.lightning().await.unwrap();
			assert_eq!(f.height(), 8);
			let second = f.two.asked(1);
			// Everything it needs, from its own first request on.
			assert_eq!(second[..3], proof_and("blocks/tip/hash"), "{second:?}");
			assert_eq!(f.two.asked(0).len(), served + 1);
		}
		// The first scan of a new wallet likewise, wherever the limit falls.
		for served in [0, 1, 2, 3, 9, 32] {
			let f = Fixture::new(headers(8, 0), headers(8, 0));
			f.two.limit(0, Some(served));
			f.onchain().await.unwrap();
			let second = f.two.asked(1);
			assert_eq!(second[..3], proof_and("blocks"), "{second:?}");
			assert_eq!(second.iter().filter(|path| path.starts_with("scripthash")).count(), 40);
			assert_eq!(f.node.wallet.current_best_block().height, 8);
		}
	}

	#[tokio::test]
	async fn a_source_behind_our_last_block_serves_no_sync() {
		// The second source is one block behind, then has caught up.
		let f = Fixture::new(headers(8, 0), headers(7, 0));
		f.lightning().await.unwrap();
		f.onchain().await.unwrap();
		let synced = f.source().node_metrics.read().unwrap().latest_lightning_wallet_sync_timestamp;
		f.two.limit(0, Some(0));
		f.two.asked(1);
		assert!(f.lightning().await.is_err());
		assert!(f.onchain().await.is_err());
		assert_eq!(f.height(), 8, "never a step back");
		assert_eq!(f.node.wallet.current_best_block().height, 8);
		assert_eq!(f.source().node_metrics.read().unwrap().latest_lightning_wallet_sync_timestamp, synced);
		let our_tip = headers(8, 0)[8].block_hash();
		let mut one_sync = proof_and(&format!("block/{our_tip}/status")).to_vec();
		one_sync.push("blocks/tip/height".into());
		assert_eq!(f.two.asked(1), [one_sync.clone(), one_sync].concat());
		f.two.servers[1].lock().unwrap().headers = headers(9, 0);
		f.lightning().await.unwrap();
		f.onchain().await.unwrap();
		assert_eq!(f.height(), 9);
		assert_eq!(f.node.wallet.current_best_block().height, 9);
		// On the same source the question is not asked again.
		f.two.asked(1);
		f.lightning().await.unwrap();
		assert_eq!(f.two.asked(1), ["blocks/tip/hash"]);
	}

	#[tokio::test]
	async fn a_source_that_moved_us_on_and_failed_is_not_followed_by_an_older_one() {
		let f = Fixture::new(headers(9, 0), headers(8, 0));
		f.two.prefer(1);
		f.lightning().await.unwrap();
		assert_eq!(f.height(), 8);
		// The first source gives the newer block, then fails before the end.
		f.two.prefer(0);
		f.two.limit(0, Some(7));
		assert!(f.lightning().await.is_err());
		assert_eq!(f.height(), 9);
		assert!(f.lightning().await.is_err());
		assert_eq!(f.height(), 9, "the second source, last used, is a block behind");
	}

	#[tokio::test]
	async fn a_longer_chain_without_our_block_is_a_reorganisation() {
		// Same height, other blocks: no proof which one stays.
		let f = Fixture::new(headers(8, 0), headers(8, 1));
		f.lightning().await.unwrap();
		f.two.limit(0, Some(0));
		assert!(f.lightning().await.is_err());
		f.two.servers[1].lock().unwrap().headers = headers(9, 1);
		f.lightning().await.unwrap();
		assert_eq!(f.node.channel_manager.current_best_block().block_hash, headers(9, 1)[9].block_hash());
	}

	/// Both sources were fine, then one serves another network with more blocks,
	/// and the other one stops answering before anything else noticed.
	#[tokio::test]
	async fn a_source_that_changed_its_network_is_never_read() {
		for changed in [1, 0] {
			let good = 1 - changed;
			let f = Fixture::new(headers(8, 0), headers(8, 0));
			f.two.prefer(good);
			f.lightning().await.unwrap();
			f.onchain().await.unwrap();
			f.source().update_fee_rate_estimates().await.unwrap();
			let ours = headers(8, 0)[8].block_hash();
			f.two.asked(changed);
			f.two.servers[changed].lock().unwrap().headers = headers_on(Network::Testnet, 12, 0);
			f.two.limit(good, Some(0));
			assert!(f.lightning().await.is_err());
			assert!(f.onchain().await.is_err());
			assert_eq!(f.source().update_fee_rate_estimates().await, Err(Error::FeerateEstimationUpdateFailed));
			assert_eq!(f.node.channel_manager.current_best_block().block_hash, ours);
			assert_eq!(f.node.wallet.current_best_block().block_hash, ours);
			// Asked for its first block and that header, once, and then no more.
			let asked = f.two.asked(changed);
			assert_eq!((asked.len(), asked[0].as_str()), (2, "block-height/0"), "{asked:?}");
			// Not even when it is back on our network.
			f.two.servers[changed].lock().unwrap().headers = headers(9, 0);
			assert!(f.lightning().await.is_err());
			assert_eq!(f.two.asked(changed), [""; 0]);
			// The other source still serves everything once it answers.
			f.two.limit(good, None);
			f.two.servers[good].lock().unwrap().headers = headers(9, 0);
			f.lightning().await.unwrap();
			f.onchain().await.unwrap();
			assert_eq!(f.height(), 9);
		}
	}

	#[tokio::test]
	async fn a_source_on_another_network_does_not_stop_a_sync_on_the_other() {
		let f = Fixture::new(headers(8, 0), headers(8, 0));
		f.two.prefer(1);
		f.lightning().await.unwrap();
		// The first source comes back in use, on another network.
		f.two.servers[0].lock().unwrap().headers = headers_on(Network::Signet, 30, 0);
		f.two.servers[1].lock().unwrap().headers = headers(9, 0);
		f.two.prefer(0);
		f.lightning().await.unwrap();
		assert_eq!(f.node.channel_manager.current_best_block().block_hash, headers(9, 0)[9].block_hash());
		assert_eq!(f.two.sources(), [1]);
	}

	#[tokio::test]
	async fn a_first_source_that_keeps_failing_does_not_make_the_other_one_new() {
		let f = Fixture::new(headers(8, 0), headers(8, 0));
		let tx = incoming(&f);
		f.two.servers[0].lock().unwrap().tx = Some(tx.clone());
		f.onchain().await.unwrap();
		f.lightning().await.unwrap();
		f.source().update_fee_rate_estimates().await.unwrap();
		f.two.asked(0);
		f.two.limit(0, Some(0));
		let known = || f.node.wallet.get_unconfirmed_txids().contains(&tx.compute_txid());
		let proof = |asked: &[String]| asked.iter().filter(|path| *path == "block-height/0").count();
		for sync in 0..6 {
			// Its pause is over each time: tried first, and fails.
			f.two.prefer(0);
			f.onchain().await.unwrap();
			// Once as the last source, then as one that has to show its network.
			assert_eq!(f.two.asked(0), [if sync == 0 { "blocks" } else { "block-height/0" }]);
			let asked = f.two.asked(1);
			assert_eq!(proof(&asked), usize::from(sync == 0), "{asked:?}");
			assert_eq!(asked.iter().any(|path| path.ends_with("/status")), sync == 0, "{asked:?}");
			// Kept by the first sync there, dropped by the second.
			assert_eq!(known(), sync == 0);
			f.two.prefer(0);
			f.lightning().await.unwrap();
			f.two.prefer(0);
			f.source().update_fee_rate_estimates().await.unwrap();
			assert_eq!(proof(&f.two.asked(1)), if sync == 0 { 2 } else { 0 });
			f.two.asked(0);
		}
		// Back again, the first source is a new one: it has to show its network.
		f.two.limit(0, None);
		f.two.prefer(0);
		f.onchain().await.unwrap();
		assert_eq!(proof(&f.two.asked(0)), 1);
		assert_eq!(f.two.asked(1), [""; 0]);
	}

	#[tokio::test]
	async fn with_no_usable_source_every_sync_fails_and_asks_nothing() {
		let f = Fixture::new(headers(8, 0), headers(8, 0));
		f.lightning().await.unwrap();
		f.onchain().await.unwrap();
		f.source().update_fee_rate_estimates().await.unwrap();
		let times = || {
			let metrics = f.source().node_metrics.read().unwrap();
			(metrics.latest_lightning_wallet_sync_timestamp, metrics.latest_onchain_wallet_sync_timestamp,
				metrics.latest_fee_rate_cache_update_timestamp)
		};
		let before = times();
		f.two.asked(0);
		f.two.wrong_network(0);
		f.two.wrong_network(1);
		tokio::time::sleep(Duration::from_millis(1100)).await;
		assert!(f.lightning().await.is_err());
		assert!(f.onchain().await.is_err());
		assert_eq!(f.source().update_fee_rate_estimates().await, Err(Error::FeerateEstimationUpdateFailed));
		assert_eq!(times(), before, "nothing counts as synced");
		assert_eq!((f.two.asked(0), f.two.asked(1)), (vec![], vec![]));
	}

	/// The claim of a closed channel whose funding is absent is not broadcast.
	/// Only a full answer may stop one.
	#[tokio::test]
	async fn a_claim_is_held_back_only_when_every_source_was_asked() {
		let funding = bitcoin::OutPoint::new(Txid::from_byte_array([7; 32]), 0);
		let claim = Transaction {
			version: bitcoin::transaction::Version::TWO, lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![bitcoin::TxIn { previous_output: funding, ..Default::default() }], output: vec![],
		};
		for (banned, held_back) in [(vec![], true), (vec![0], false), (vec![1], false), (vec![0, 1], false)] {
			let f = Fixture::new(headers(8, 0), headers(8, 0));
			for source in &banned { f.two.wrong_network(*source); }
			let kept = super::super::broadcast::eligible_package(
				vec![claim.clone()], &std::collections::HashSet::from([funding]),
				|id| f.node.chain_source.funding_present(id),
			).await;
			assert_eq!(kept.is_empty(), held_back, "on another network: {banned:?}");
			for source in banned { assert_eq!(f.two.asked(source), [""; 0]); }
		}
	}

	#[tokio::test]
	async fn a_change_of_source_waits_for_the_proof_of_its_network() {
		for answered in [0, 1] {
			let f = Fixture::new(headers(8, 0), headers(9, 0));
			f.lightning().await.unwrap();
			f.two.asked(1);
			f.two.limit(0, Some(0));
			// It stops answering before the proof is complete: not used, not banned.
			f.two.limit(1, Some(answered));
			assert!(f.lightning().await.is_err());
			assert_eq!(f.height(), 8);
			assert_eq!(f.two.asked(1).len(), answered + 1);
			f.two.limit(1, None);
			f.lightning().await.unwrap();
			assert_eq!(f.height(), 9);
		}
	}

	#[tokio::test]
	async fn a_payment_one_source_has_not_seen_yet_is_not_forgotten() {
		let f = Fixture::new(headers(8, 0), headers(8, 0));
		let tx = incoming(&f);
		f.two.servers[0].lock().unwrap().tx = Some(tx.clone());
		let known = || f.node.wallet.get_unconfirmed_txids().contains(&tx.compute_txid());
		f.onchain().await.unwrap();
		assert!(known());
		f.two.limit(0, Some(0));
		f.onchain().await.unwrap();
		assert!(known(), "one look at another source proves nothing");
		// A second sync there that still misses it counts, as on one source.
		f.onchain().await.unwrap();
		assert!(!known());
	}

	#[tokio::test]
	async fn a_transaction_is_absent_only_when_every_source_says_so() {
		let tx = Transaction {
			version: bitcoin::transaction::Version::TWO, lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![bitcoin::TxIn::default()],
			output: vec![bitcoin::TxOut { value: bitcoin::Amount::from_sat(1), script_pubkey: Default::default() }],
		};
		let txid = tx.compute_txid();
		let f = Fixture::new(headers(8, 0), headers(8, 0));
		assert_eq!(f.source().funding_present(txid).await, Ok(false));
		f.two.servers[0].lock().unwrap().tx = Some(tx);
		assert_eq!(f.source().funding_present(txid).await, Ok(true));
		f.two.prefer(1);
		assert_eq!(f.source().funding_present(txid).await, Ok(true));
		// The one that took it is down: unknown, never absent.
		f.two.limit(0, Some(0));
		assert!(f.source().funding_present(txid).await.is_err());
		// The same for one that is no longer asked at all, and for both.
		for banned in [vec![0], vec![1], vec![0, 1]] {
			let f = Fixture::new(headers(8, 0), headers(8, 0));
			for source in &banned { f.two.wrong_network(*source); }
			assert_eq!(f.node.funding_present(txid).await, Err(Error::TxSyncFailed), "{banned:?}");
		}
	}
}
