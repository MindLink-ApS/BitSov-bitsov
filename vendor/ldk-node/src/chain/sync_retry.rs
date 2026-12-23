//! Bounded, process-local retries. Never log remote error text or chain identifiers.
use std::future::Future;
use std::time::Duration;

use crate::awake::AwakeClock;
use crate::config::WALLET_SYNC_INTERVAL_MINIMUM_SECS;
use crate::Error;

const RETRY_MIN_SECS: u64 = 10;
const RETRY_MAX_SECS: u64 = 300;

pub(super) async fn run<F, Fut>(
	stop: tokio::sync::watch::Receiver<()>,
	operation: &'static str,
	interval_secs: u64,
	immediate: bool,
	sync: F,
) where
	F: FnMut() -> Fut,
	Fut: Future<Output = Result<(), Error>>,
{
	run_by(AwakeClock::new(), stop, operation, interval_secs, immediate, sync).await
}

/// Readiness judges the last sync by the wall clock, so the waits must end by it too: after the
/// machine slept, sync at once and start the retry delays from the shortest.
async fn run_by<W, F, Fut>(
	mut clock: AwakeClock<W>,
	mut stop: tokio::sync::watch::Receiver<()>,
	operation: &'static str,
	interval_secs: u64,
	immediate: bool,
	mut sync: F,
) where
	W: Fn() -> std::time::SystemTime,
	F: FnMut() -> Fut,
	Fut: Future<Output = Result<(), Error>>,
{
	let interval = Duration::from_secs(interval_secs.max(WALLET_SYNC_INTERVAL_MINIMUM_SECS));
	let mut delay = if immediate { Duration::ZERO } else { interval };
	let mut retry_secs = RETRY_MIN_SECS;
	loop {
		tokio::select! {
			biased;
			_ = stop.changed() => return,
			slept = clock.pause(delay) => {
				if slept {
					retry_secs = RETRY_MIN_SECS;
				}
			},
		}
		// Let the source's bounded attempt finish before stopping. In particular,
		// Electrum's blocking worker must not be detached by a shutdown select.
		match sync().await {
			Ok(()) => {
				delay = interval;
				retry_secs = RETRY_MIN_SECS;
			}
			Err(error) => {
				delay = Duration::from_secs(retry_secs);
				// This deliberately uses the application log facade, even if LDK's
				// detailed logger writes to a file. One line per failed attempt;
				// the retry delay bounds log rate to at most once/10s per worker.
				let kind = match error {
                    Error::ChainRateLimited => "rate_limited",
					Error::WalletOperationTimeout
					| Error::TxSyncTimeout
					| Error::FeerateEstimationUpdateTimeout => "timeout",
					_ => "sync_failed",
				};
				log::error!(target: "ldk_node::chain_sync",
					"chain_sync_failed operation={} kind={} retry_in_secs={}",
					operation, kind, retry_secs);
				retry_secs = retry_secs.saturating_mul(2).min(RETRY_MAX_SECS);
			}
		}
	}
}

#[cfg(test)]
pub(crate) mod bitsov_retry_tests {
	use super::*;
	use crate::chain::{sync_health::SyncHealth, WalletSyncStatus};
	use std::sync::{Arc, Mutex};

	#[derive(Default)]
	struct Capture(Mutex<Vec<String>>);
	impl log::Log for Capture {
		fn enabled(&self, metadata: &log::Metadata) -> bool {
			metadata.target() == "ldk_node::chain_sync"
		}
		fn log(&self, record: &log::Record) {
			if self.enabled(record.metadata()) {
				self.0.lock().unwrap().push(record.args().to_string());
			}
		}
		fn flush(&self) {}
	}
	static LOG: Capture = Capture(Mutex::new(Vec::new()));

    pub(crate) fn capture_logs() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            log::set_logger(&LOG).unwrap();
            log::set_max_level(log::LevelFilter::Error);
        });
    }
    pub(crate) fn captured_logs() -> Vec<String> { LOG.0.lock().unwrap().clone() }

	#[tokio::test(start_paused = true)]
	async fn errors_back_off_cap_recover_and_log_without_busy_loop() {
        capture_logs();
		let (stop, receiver) = tokio::sync::watch::channel(());
		let times = Arc::new(Mutex::new(Vec::new()));
		let health = Arc::new(Mutex::new(SyncHealth::default()));
		let started = tokio::time::Instant::now();
		let observed = times.clone();
		let recorded = health.clone();
		let task = tokio::spawn(run(receiver, "onchain", 80, true, move || {
			let mut times = observed.lock().unwrap();
			times.push(started.elapsed().as_secs());
			let succeeded = times.len() == 8;
			recorded.lock().unwrap().record(0, succeeded);
			async move {
				if succeeded {
					Ok(())
				} else {
					Err(Error::WalletOperationFailed)
				}
			}
		}));
		// Virtual time: wait for each actual attempt, keeping the task alive after errors.
		for expected in [0, 10, 30, 70, 150, 310, 610, 910, 990, 1000] {
			while times.lock().unwrap().last().copied() != Some(expected) {
				tokio::time::sleep(Duration::from_secs(1)).await;
				assert!(
					started.elapsed().as_secs() <= expected + 2,
					"retry stalled or ran early"
				);
			}
			assert_eq!(health.lock().unwrap().failure().is_none(), expected == 910);
		}
		stop.send(()).unwrap();
		task.await.unwrap();
		assert_eq!(
			*times.lock().unwrap(),
			[0, 10, 30, 70, 150, 310, 610, 910, 990, 1000]
		);
		let all_logs = LOG.0.lock().unwrap();
		let logs: Vec<_> = all_logs
			.iter()
			.filter(|line| line.contains("operation=onchain "))
			.collect();
		assert_eq!(logs.len(), 9);
		assert!(logs.iter().all(|line| line
			.starts_with("chain_sync_failed operation=onchain kind=sync_failed retry_in_secs=")));
	}

	#[tokio::test(start_paused = true)]
	async fn hanging_work_times_out_releases_waiters_and_recovers() {
		let status = Arc::new(Mutex::new(WalletSyncStatus::Completed));
		let owner_status = status.clone();
		let owner = tokio::spawn(async move {
			WalletSyncStatus::run(
				&owner_status,
				Duration::from_secs(10),
				Error::TxSyncTimeout,
				std::future::pending(),
			)
			.await
		});
		tokio::task::yield_now().await;
		let mut waiter = status
			.lock()
			.unwrap()
			.register_or_subscribe_pending_sync()
			.unwrap();
		assert_eq!(owner.await.unwrap(), Err(Error::TxSyncTimeout));
		assert_eq!(waiter.recv().await.unwrap(), Err(Error::TxSyncTimeout));
		assert_eq!(
			WalletSyncStatus::run(
				&status,
				Duration::from_secs(10),
				Error::TxSyncTimeout,
				async { Ok(()) }
			)
			.await,
			Ok(())
		);
	}

	#[tokio::test(start_paused = true)]
	async fn abandoned_subscriber_is_bounded_without_stealing_ownership() {
		let status = Mutex::new(WalletSyncStatus::Completed);
		assert!(status
			.lock()
			.unwrap()
			.register_or_subscribe_pending_sync()
			.is_none());
		assert_eq!(
			WalletSyncStatus::run(
				&status,
				Duration::from_secs(10),
				Error::TxSyncTimeout,
				async { panic!("subscriber must not start another sync") }
			)
			.await,
			Err(Error::TxSyncTimeout)
		);
		assert!(matches!(
			*status.lock().unwrap(),
			WalletSyncStatus::InProgress { .. }
		));
		// An owner completing after every subscriber has timed out must not panic.
		status
			.lock()
			.unwrap()
			.propagate_result_to_subscribers(Ok(()));
		assert_eq!(
			WalletSyncStatus::run(
				&status,
				Duration::from_secs(10),
				Error::TxSyncTimeout,
				async { Ok(()) }
			)
			.await,
			Ok(())
		);
	}

	#[tokio::test(start_paused = true)]
	async fn delayed_fees_and_shutdown_do_not_start_unwanted_work() {
		let (stop, receiver) = tokio::sync::watch::channel(());
		let task = tokio::spawn(run(receiver, "fees", 600, false, || async {
			panic!("startup already refreshed fees")
		}));
		tokio::task::yield_now().await;
		tokio::time::advance(Duration::from_secs(599)).await;
		stop.send(()).unwrap();
		task.await.unwrap();
	}
	#[tokio::test(start_paused = true)]
	async fn stalled_wallet_does_not_starve_other_retries_or_fees() {
		let (stop, receiver) = tokio::sync::watch::channel(());
		let counts = Arc::new(Mutex::new([0; 3]));
		let observed = counts.clone();
		let task = tokio::spawn(async move {
			let status = Mutex::new(WalletSyncStatus::Completed);
			tokio::join!(
				run(receiver.clone(), "test_stalled", 80, true, || {
					observed.lock().unwrap()[0] += 1;
					WalletSyncStatus::run(
						&status,
						Duration::from_secs(10),
						Error::WalletOperationTimeout,
						std::future::pending(),
					)
				}),
				run(receiver.clone(), "test_recovering", 30, true, || {
					let mut counts = observed.lock().unwrap();
					counts[1] += 1;
					let result = if counts[1] == 1 {
						Err(Error::TxSyncFailed)
					} else {
						Ok(())
					};
					async move { result }
				}),
				run(receiver, "test_fees", 10, false, || {
					observed.lock().unwrap()[2] += 1;
					async { Ok(()) }
				}),
			);
			assert!(matches!(
				*status.lock().unwrap(),
				WalletSyncStatus::Completed
			));
		});
		// Small advances allow every intermediate deadline to run before shutdown.
		for _ in 0..25 {
			tokio::time::sleep(Duration::from_secs(1)).await;
		}
		assert_eq!(*counts.lock().unwrap(), [2, 2, 2]);
		stop.send(()).unwrap();
		// The active attempt finishes at its deadline, then stops without another retry.
		task.await.unwrap();
		assert_eq!(*counts.lock().unwrap(), [2, 2, 2]);
	}

	/// The wall clock of a machine that can sleep: awake time plus what the test adds.
	#[derive(Clone)]
	struct Wall {
		started: tokio::time::Instant,
		offset_secs: Arc<Mutex<i64>>,
	}
	impl Wall {
		fn new() -> Self {
			Self { started: tokio::time::Instant::now(), offset_secs: Default::default() }
		}
		fn jump(&self, secs: i64) {
			*self.offset_secs.lock().unwrap() += secs;
		}
		fn clock(&self) -> AwakeClock<impl Fn() -> std::time::SystemTime> {
			let wall = self.clone();
			AwakeClock::with_wall(move || {
				let base = std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
				let now = base + wall.started.elapsed();
				let offset = *wall.offset_secs.lock().unwrap();
				let by = Duration::from_secs(offset.unsigned_abs());
				if offset < 0 { now - by } else { now + by }
			})
		}
		fn awake_secs(&self) -> u64 {
			self.started.elapsed().as_secs()
		}
	}

	/// Awake seconds at which each sync started, while `fails` says whether the next one fails.
	struct Watched {
		wall: Wall,
		times: Arc<Mutex<Vec<u64>>>,
		fails: Arc<Mutex<bool>>,
		stop: tokio::sync::watch::Sender<()>,
		task: tokio::task::JoinHandle<()>,
	}
	impl Watched {
		fn start(interval_secs: u64) -> Self {
			let (stop, receiver) = tokio::sync::watch::channel(());
			let (wall, times) = (Wall::new(), Arc::new(Mutex::new(Vec::new())));
			let fails = Arc::new(Mutex::new(false));
			let (clock, on, seen, fail) =
				(wall.clock(), wall.clone(), times.clone(), fails.clone());
			let task = tokio::spawn(run_by(clock, receiver, "test_sleep", interval_secs, true, move || {
				seen.lock().unwrap().push(on.awake_secs());
				let failed = *fail.lock().unwrap();
				async move {
					if failed { Err(Error::TxSyncFailed) } else { Ok(()) }
				}
			}));
			Self { wall, times, fails, stop, task }
		}
		async fn until(&self, awake_secs: u64) {
			tokio::time::sleep_until(self.wall.started + Duration::from_secs(awake_secs)).await;
			// Let a sync due at this very second run.
			tokio::time::sleep(Duration::from_millis(50)).await;
		}
		async fn finish(self) -> Vec<u64> {
			self.stop.send(()).unwrap();
			self.task.await.unwrap();
			let times = self.times.lock().unwrap().clone();
			times
		}
	}

	const TWO_HOURS: i64 = 2 * 60 * 60;

	#[tokio::test(start_paused = true)]
	async fn a_sync_follows_within_seconds_of_waking_in_every_wait() {
		// The periods of fees, on-chain and Lightning, asleep early, midway and late in the wait.
		for period in [600, 80, 30] {
			for asleep_at in [1, period / 2, period - 7] {
				let watched = Watched::start(period);
				watched.until(asleep_at).await;
				watched.wall.jump(TWO_HOURS);
				watched.until(asleep_at + 6).await;
				let times = watched.times.lock().unwrap().clone();
				assert_eq!(times.len(), 2, "period {period}, asleep at {asleep_at}: {times:?}");
				let woke = times[1];
				// Afterwards the ordinary period again.
				watched.until(woke + period * 2).await;
				assert_eq!(watched.finish().await[1..], [woke, woke + period, woke + period * 2]);
			}
		}
	}

	#[tokio::test(start_paused = true)]
	async fn a_network_that_fails_after_waking_is_retried_from_the_shortest_delay() {
		let watched = Watched::start(600);
		watched.until(1).await;
		*watched.fails.lock().unwrap() = true;
		// 600, 610, 630, 670, 750, 910, then every 300 s.
		watched.until(1250).await;
		assert_eq!(*watched.times.lock().unwrap(), [0, 600, 610, 630, 670, 750, 910, 1210]);
		watched.wall.jump(TWO_HOURS);
		watched.until(1300).await;
		let woke = watched.times.lock().unwrap()[8];
		assert!((1250..=1256).contains(&woke), "{woke}");
		*watched.fails.lock().unwrap() = false;
		watched.until(woke + 71).await;
		assert_eq!(watched.finish().await[8..], [woke, woke + 10, woke + 30, woke + 70]);
	}

	#[tokio::test(start_paused = true)]
	async fn a_wall_clock_set_back_neither_stalls_nor_hides_a_later_sleep() {
		let watched = Watched::start(600);
		watched.until(100).await;
		watched.wall.jump(-3 * TWO_HOURS);
		watched.until(1201).await;
		assert_eq!(*watched.times.lock().unwrap(), [0, 600, 1200]);
		watched.wall.jump(TWO_HOURS);
		watched.until(1207).await;
		assert_eq!(watched.finish().await.len(), 4);
	}

	#[tokio::test(start_paused = true)]
	async fn a_wall_clock_set_ahead_costs_one_early_sync() {
		let watched = Watched::start(600);
		watched.until(102).await;
		watched.wall.jump(365 * 24 * 60 * 60);
		watched.until(1400).await;
		assert_eq!(watched.finish().await, [0, 105, 705, 1305]);
	}

	#[tokio::test(start_paused = true)]
	async fn a_clock_that_swings_every_second_does_not_busy_loop() {
		let watched = Watched::start(600);
		for second in 1..=100 {
			watched.wall.jump(if second % 2 == 0 { TWO_HOURS } else { -TWO_HOURS });
			watched.until(second).await;
		}
		assert!(watched.finish().await.len() <= 1 + 100 / 5);
	}

	#[tokio::test(start_paused = true)]
	async fn a_sleep_during_the_sync_itself_leads_to_another_at_once() {
		let (stop, receiver) = tokio::sync::watch::channel(());
		let wall = Wall::new();
		let times = Arc::new(Mutex::new(Vec::new()));
		let (on, seen) = (wall.clone(), times.clone());
		let task = tokio::spawn(run_by(wall.clock(), receiver, "test_sleep", 600, true, move || {
			let first = seen.lock().unwrap().is_empty();
			seen.lock().unwrap().push(on.awake_secs());
			if first {
				on.jump(TWO_HOURS);
			}
			async move {
				if first { Err(Error::TxSyncTimeout) } else { Ok(()) }
			}
		}));
		tokio::time::sleep(Duration::from_secs(300)).await;
		assert_eq!(*times.lock().unwrap(), [0, 0]);
		stop.send(()).unwrap();
		task.await.unwrap();
	}
}
