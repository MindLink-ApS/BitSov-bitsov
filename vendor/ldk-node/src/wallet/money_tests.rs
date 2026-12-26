use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use esplora_client::r#async::HttpTransport;
use tokio::time::Instant;

use super::*;
use bitcoin::{OutPoint, Sequence, TxIn, Witness};
use lightning::chain::chaininterface::BroadcasterInterface;
use lightning::io;
use lightning::util::persist::{KVStore, KVStoreSync};

use crate::fee_estimator::FeeEstimator;
use crate::io::test_utils::InMemoryStore;
use crate::types::DynStore;

/// Fails writes and removes in the local-spend namespace. Every other key,
/// including the BDK wallet, keeps working. Counters record that both failures
/// were actually injected.
struct LocalSpendFaultStore {
	inner: InMemoryStore,
	fail: AtomicBool,
	failed_writes: AtomicUsize,
	failed_removes: AtomicUsize,
	/// Local-spend writes still let through before one is paused and failed.
	pause_after: AtomicUsize,
	paused: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
	/// Local-spend removes still let through before every later one fails.
	removes_left: AtomicUsize,
	/// Fails writes of the BDK wallet while set.
	fail_bdk: AtomicBool,
	failed_bdk_writes: AtomicUsize,
}

impl LocalSpendFaultStore {
	fn new() -> Self {
		Self {
			inner: InMemoryStore::new(),
			fail: AtomicBool::new(false),
			failed_writes: AtomicUsize::new(0),
			failed_removes: AtomicUsize::new(0),
			pause_after: AtomicUsize::new(usize::MAX),
			paused: Mutex::new(None),
			removes_left: AtomicUsize::new(usize::MAX),
			fail_bdk: AtomicBool::new(false),
			failed_bdk_writes: AtomicUsize::new(0),
		}
	}

	fn fail_bdk_persistence(&self, fail: bool) {
		self.fail_bdk.store(fail, Ordering::SeqCst);
	}

	/// Let `pass` local-spend writes through, then hold the next one until
	/// the returned sender fires, and fail it. The receiver reports that the
	/// write is being held.
	fn pause_local_spend_write_after(
		&self, pass: usize,
	) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
		let (entered_tx, entered_rx) = std::sync::mpsc::channel();
		let (proceed_tx, proceed_rx) = std::sync::mpsc::channel();
		*self.paused.lock().unwrap() = Some((entered_tx, proceed_rx));
		self.pause_after.store(pass, Ordering::SeqCst);
		(entered_rx, proceed_tx)
	}

	fn hold_paused_write(&self, primary_namespace: &str) -> bool {
		if primary_namespace != "bitsov_local_spends" {
			return false;
		}
		let left = self.pause_after.load(Ordering::SeqCst);
		if left == usize::MAX {
			return false;
		}
		if left > 0 {
			self.pause_after.store(left - 1, Ordering::SeqCst);
			return false;
		}
		self.pause_after.store(usize::MAX, Ordering::SeqCst);
		if let Some((entered, proceed)) = self.paused.lock().unwrap().take() {
			let _ = entered.send(());
			let _ = proceed.recv();
		}
		true
	}

	/// Let `pass` local-spend removes through, then fail every later one.
	fn fail_local_spend_removes_after(&self, pass: usize) {
		self.removes_left.store(pass, Ordering::SeqCst);
	}

	fn remove_rejected(&self, primary_namespace: &str) -> bool {
		if primary_namespace != "bitsov_local_spends" {
			return false;
		}
		let left = self.removes_left.load(Ordering::SeqCst);
		if left == usize::MAX {
			return false;
		}
		if left > 0 {
			self.removes_left.store(left - 1, Ordering::SeqCst);
			return false;
		}
		true
	}

	fn fail_local_spend_persistence(&self, fail: bool) {
		self.fail.store(fail, Ordering::SeqCst);
	}

	fn rejects(&self, primary_namespace: &str) -> bool {
		self.fail.load(Ordering::SeqCst) && primary_namespace == "bitsov_local_spends"
	}
}

impl KVStoreSync for LocalSpendFaultStore {
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> io::Result<Vec<u8>> {
		KVStoreSync::read(&self.inner, primary_namespace, secondary_namespace, key)
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> io::Result<()> {
		if self.rejects(primary_namespace) || self.hold_paused_write(primary_namespace) {
			self.failed_writes.fetch_add(1, Ordering::SeqCst);
			return Err(io::Error::new(io::ErrorKind::Other, "injected local spend write failure"));
		}
		if self.fail_bdk.load(Ordering::SeqCst) && primary_namespace == "bdk_wallet" {
			self.failed_bdk_writes.fetch_add(1, Ordering::SeqCst);
			return Err(io::Error::new(io::ErrorKind::Other, "injected wallet write failure"));
		}
		KVStoreSync::write(&self.inner, primary_namespace, secondary_namespace, key, buf)
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> io::Result<()> {
		if self.rejects(primary_namespace) || self.remove_rejected(primary_namespace) {
			self.failed_removes.fetch_add(1, Ordering::SeqCst);
			return Err(io::Error::new(io::ErrorKind::Other, "injected local spend remove failure"));
		}
		KVStoreSync::remove(&self.inner, primary_namespace, secondary_namespace, key, lazy)
	}

	fn list(&self, primary_namespace: &str, secondary_namespace: &str) -> io::Result<Vec<String>> {
		KVStoreSync::list(&self.inner, primary_namespace, secondary_namespace)
	}
}

impl KVStore for LocalSpendFaultStore {
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, io::Error>> + 'static + Send>> {
		let res = KVStoreSync::read(self, primary_namespace, secondary_namespace, key);
		Box::pin(async move { res })
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> Pin<Box<dyn Future<Output = Result<(), io::Error>> + 'static + Send>> {
		let res = KVStoreSync::write(self, primary_namespace, secondary_namespace, key, buf);
		Box::pin(async move { res })
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> Pin<Box<dyn Future<Output = Result<(), io::Error>> + 'static + Send>> {
		let res = KVStoreSync::remove(self, primary_namespace, secondary_namespace, key, lazy);
		Box::pin(async move { res })
	}

	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, io::Error>> + 'static + Send>> {
		let res = KVStoreSync::list(self, primary_namespace, secondary_namespace);
		Box::pin(async move { res })
	}
}

fn node(dir: &std::path::Path) -> crate::Node {
	let mut builder = crate::Builder::new();
	builder.set_network(bitcoin::Network::Regtest);
	builder.set_entropy_seed_bytes([73; 64]);
	builder.set_storage_dir_path(dir.to_str().unwrap().into());
	// Never start the node: real BDK signing/persistence, no network or funds.
	builder.build_with_fs_store().unwrap()
}

fn fund(wallet: &Wallet) {
    fund_with(wallet, 150_000);
}

fn fund_with(wallet: &Wallet, coin_sats: u64) {
	fund_coins(wallet, &[coin_sats; 2]);
}

fn fund_coins(wallet: &Wallet, coins_sats: &[u64]) {
	let address = wallet.get_new_address().unwrap();
	let tx = Transaction {
		version: bitcoin::transaction::Version::TWO,
		lock_time: LockTime::ZERO,
		input: vec![TxIn {
			previous_output: OutPoint { txid: Txid::from_byte_array([42; 32]), vout: 0 },
			script_sig: ScriptBuf::new(),
			sequence: Sequence::MAX,
			witness: Witness::new(),
		}],
		output: coins_sats
			.iter()
			.map(|sats| TxOut {
				value: Amount::from_sat(*sats),
				script_pubkey: address.script_pubkey(),
			})
			.collect(),
	};
	let tip = wallet.inner.lock().unwrap().latest_checkpoint();
	let block =
		bdk_chain::BlockId { height: 1, hash: bitcoin::BlockHash::from_byte_array([1; 32]) };
	let anchor = bdk_chain::ConfirmationBlockTime { block_id: block, confirmation_time: 1 };
	let mut tx_update = bdk_chain::TxUpdate::default();
	tx_update.anchors.insert((anchor, tx.compute_txid()));
	tx_update.txs.push(Arc::new(tx));
	wallet
		.apply_update(Update {
			tx_update,
			chain: Some(tip.push(block).unwrap()),
			..Default::default()
		})
		.unwrap();
}

fn funding(wallet: &Wallet, destination: u8) -> Transaction {
	let key = bitcoin::secp256k1::PublicKey::from_secret_key(
		&Secp256k1::new(),
		&SecretKey::from_slice(&[destination; 32]).unwrap(),
	);
	let script =
		bitcoin::Address::p2wpkh(&bitcoin::CompressedPublicKey(key), bitcoin::Network::Regtest)
			.script_pubkey();
	wallet
		.create_funding_transaction(
			script,
			Amount::from_sat(80_000),
			ConfirmationTarget::ChannelFunding,
			LockTime::ZERO,
		)
		.unwrap()
}

fn assert_distinct_inputs(first: &Transaction, second: &Transaction) {
	for input in &first.input {
		assert!(
			!second.input.iter().any(|other| other.previous_output == input.previous_output),
			"two operations selected the same wallet input"
		);
	}
}

#[test]
fn concurrent_funding_transactions_do_not_reuse_inputs() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let barrier = std::sync::Barrier::new(2);
	let (first, second) = std::thread::scope(|scope| {
		let a = scope.spawn(|| {
			barrier.wait();
			funding(&node.wallet, 2)
		});
		let b = scope.spawn(|| {
			barrier.wait();
			funding(&node.wallet, 3)
		});
		(a.join().unwrap(), b.join().unwrap())
	});
	assert_distinct_inputs(&first, &second);
}

#[test]
fn funding_inputs_remain_spent_after_restart_without_chain_sync() {
	let dir = tempfile::tempdir().unwrap();
	let first = {
		let node = node(dir.path());
		fund(&node.wallet);
		funding(&node.wallet, 2)
	};
	let node = node(dir.path());
	assert_distinct_inputs(&first, &funding(&node.wallet, 3));
}

#[test]
fn onchain_send_then_funding_does_not_reuse_inputs() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let address = node.wallet.get_new_address().unwrap();
	let txid = node
		.wallet
		.send_to_address(
			&address,
			OnchainSendAmount::ExactRetainingReserve {
				amount_sats: 80_000,
				cur_anchor_reserve_sats: 0,
			},
			Some(FeeRate::from_sat_per_vb(2).unwrap()),
		)
		.unwrap();
	let first = node
		.wallet
		.get_cached_txs()
		.into_iter()
		.find(|tx| tx.compute_txid() == txid)
		.expect("signed send must be registered in BDK before returning");
	assert_distinct_inputs(&first, &funding(&node.wallet, 3));
}

#[test]
fn single_funding_keeps_amount_and_estimated_fee() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let tx = funding(&node.wallet, 2);
	assert!(tx.output.iter().any(|out| out.value == Amount::from_sat(80_000)));
	assert_eq!(tx.input.len(), 1);
	assert!(!tx.input[0].witness.is_empty());
	let fee = node.wallet.inner.lock().unwrap().calculate_fee(&tx).unwrap();
	let rate = node.wallet.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding);
	assert!(fee >= rate * tx.weight());
}

fn small_funding(wallet: &Wallet) -> Result<Transaction, Error> {
	wallet.create_funding_transaction(
		ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array([9; 32])),
		Amount::from_sat(10_000),
		ConfirmationTarget::ChannelFunding,
		LockTime::ZERO,
	)
}

#[test]
fn eviction_and_restart_do_not_release_uncertain_inputs_or_change() {
	let dir = tempfile::tempdir().unwrap();
	let (first, second) = {
		let node = node(dir.path());
		fund(&node.wallet);
		let first = funding(&node.wallet, 2);
		let second = funding(&node.wallet, 3);
		node.wallet
			.apply_mempool_txs(
				vec![],
				vec![(first.compute_txid(), u64::MAX), (second.compute_txid(), u64::MAX)],
			)
			.unwrap();
		assert!(
			small_funding(&node.wallet).is_err(),
			"chain-source absence must not release our inputs"
		);
		(first, second)
	};
	let node = node(dir.path());
	assert!(
		small_funding(&node.wallet).is_err(),
		"reservation must survive restart after eviction"
	);
	assert_distinct_inputs(&first, &second);
}

#[test]
fn unresolved_change_cannot_fund_another_transaction() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let first = funding(&node.wallet, 2);
	let _second = funding(&node.wallet, 3);
	assert!(small_funding(&node.wallet).is_err());
	node.transaction_broadcast_verified(first.compute_txid()).unwrap();
	let next = small_funding(&node.wallet).unwrap();
	assert!(next.input.iter().any(|input| input.previous_output.txid == first.compute_txid()));
	assert_distinct_inputs(&first, &next);
}

#[test]
fn definitive_funding_abandonment_recycles_inputs_without_poisoned_change() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let first = funding(&node.wallet, 2);
	let _second = funding(&node.wallet, 3);
	node.wallet.abandon_funding(&first).unwrap();
	let replacement = funding(&node.wallet, 4);
	assert_eq!(replacement.input[0].previous_output, first.input[0].previous_output);
	assert!(replacement
		.input
		.iter()
		.all(|input| input.previous_output.txid != first.compute_txid()));
}

fn bump_psbt(wallet: &Wallet) -> Psbt {
	let mut inner = wallet.inner.lock().unwrap();
	let unavailable = wallet.local_spends.lock().unwrap().unavailable();
	let mut builder = inner.build_tx();
	builder.unspendable(unavailable);
	builder
		.add_recipient(
			ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array([8; 32])),
			Amount::from_sat(80_000),
		)
		.fee_rate(FeeRate::from_sat_per_vb(2).unwrap());
	let mut psbt = builder.finish().unwrap();
	// Model the LDK-provided anchor as the first, already-signed foreign input.
	psbt.unsigned_tx.input.insert(
		0,
		TxIn {
			previous_output: OutPoint { txid: Txid::from_byte_array([88; 32]), vout: 0 },
			script_sig: ScriptBuf::new(),
			sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
			witness: Witness::new(),
		},
	);
	psbt.inputs.insert(
		0,
		bitcoin::psbt::Input {
			witness_utxo: Some(TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new() }),
			final_script_witness: Some(Witness::from_slice(&[&[1]])),
			..Default::default()
		},
	);
	psbt
}

#[test]
fn close_fee_spend_is_reserved_before_next_funding() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let bump = node.wallet.sign_psbt_inner(bump_psbt(&node.wallet)).unwrap();
	let funding = funding(&node.wallet, 2);
	assert_distinct_inputs(&bump, &funding);
	assert!(small_funding(&node.wallet).is_err());
}

#[test]
fn stale_close_fee_coin_selection_cannot_sign_over_a_funding_spend() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let stale_bump = bump_psbt(&node.wallet);
	let _first = funding(&node.wallet, 2);
	let _second = funding(&node.wallet, 3);
	assert!(node.wallet.sign_psbt_inner(stale_bump).is_err());
}

#[test]
fn a_promised_coin_never_pays_the_fee_of_a_close() {
	let dir = tempfile::tempdir().unwrap();
	let coins = {
		let node = node(dir.path());
		fund(&node.wallet);
		node.wallet.list_confirmed_utxos_inner().unwrap()
	};
	assert_eq!(coins.len(), 2);
	let promised = coins[0].outpoint;
	let mut builder = crate::Builder::from_config(crate::config::Config {
		locked_coins: vec![promised],
		..Default::default()
	});
	builder.set_network(bitcoin::Network::Regtest);
	builder.set_entropy_seed_bytes([73; 64]);
	builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
	let node = builder.build_with_fs_store().unwrap();
	for free in [
		node.wallet.list_confirmed_utxos_inner().unwrap(),
		node.wallet.list_confirmed_utxos_for_claim(None, true).unwrap(),
	] {
		assert_eq!(free.len(), 1);
		assert_ne!(free[0].outpoint, promised);
	}
	assert_eq!(node.move_home_own_closes().unwrap().fee_coins_sats, 150_000);
}

#[test]
fn a_console_learns_what_this_wallet_spent_and_what_is_on_its_way() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	assert_eq!(node.move_home_addresses(), [0, 0]);
	fund(&node.wallet);
	let coins: Vec<_> = node.wallet.list_confirmed_utxos_inner().unwrap();
	let coins: Vec<_> = coins.iter().map(|coin| coin.outpoint).collect();
	assert_eq!(node.move_home_spends(&coins), []);
	assert_eq!(node.move_home_own_closes().unwrap().arriving_sats, 0);
	let spend = funding(&node.wallet, 2);
	let deposit = Transaction {
		output: vec![TxOut {
			value: Amount::from_sat(25_000),
			script_pubkey: node.first_onchain_address().unwrap().script_pubkey(),
		}],
		input: vec![TxIn {
			previous_output: OutPoint { txid: Txid::from_byte_array([43; 32]), vout: 0 },
			..Default::default()
		}],
		..spend.clone()
	};
	let now = local_spends::now();
	node.wallet
		.apply_mempool_txs(vec![(spend.clone(), now), (deposit, now)], vec![])
		.unwrap();
	let coin = spend.input[0].previous_output;
	assert_eq!(node.move_home_spends(&coins), [(coin, spend.compute_txid())]);
	assert_eq!(node.move_home_addresses(), [1, 1]);
}

/// A console that waits for a coin must not wait for one that may come too late.
#[test]
fn only_a_coin_with_the_fee_of_today_is_on_its_way() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let urgent = lightning::chain::chaininterface::ConfirmationTarget::UrgentOnChainSweep;
	let today = FeeRate::from_sat_per_kwu(12 * 250);
	node.fee_estimator.set_test_fee_rate_cache([(urgent.into(), today)].into());
	let coins = node.wallet.list_confirmed_utxos_inner().unwrap();
	let to_itself = |input: OutPoint, sats: u64| Transaction {
		version: bitcoin::transaction::Version::TWO,
		lock_time: LockTime::ZERO,
		input: vec![TxIn { previous_output: input, ..Default::default() }],
		output: vec![TxOut {
			value: Amount::from_sat(sats),
			script_pubkey: node.first_onchain_address().unwrap().script_pubkey(),
		}],
	};
	let now = local_spends::now();
	// What an own send at 2 sat/vB brings back, and one whose fee this wallet cannot know.
	let slow = to_itself(coins[0].outpoint, 149_800);
	let unknown = to_itself(OutPoint { txid: Txid::from_byte_array([44; 32]), vout: 0 }, 30_000);
	node.wallet.apply_mempool_txs(vec![(slow, now), (unknown, now)], vec![]).unwrap();
	assert_eq!(node.move_home_own_closes().unwrap().arriving_sats, 0);
	let fast = to_itself(coins[1].outpoint, 140_000);
	node.wallet.apply_mempool_txs(vec![(fast, now)], vec![]).unwrap();
	assert_eq!(node.move_home_own_closes().unwrap().arriving_sats, 140_000);
}

#[test]
fn pending_close_fee_inputs_remain_available_for_rbf_only() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let psbt = bump_psbt(&node.wallet);
	let previous_input = psbt.unsigned_tx.input[1].previous_output;
	let bump = node.wallet.sign_psbt_inner(psbt.clone()).unwrap();
	assert!(
		node.wallet
			.list_confirmed_utxos_for_claim(Some(bump.input[0].previous_output), false)
			.unwrap()
			.iter()
			.any(|utxo| utxo.outpoint == previous_input),
		"an unresolved bump must be able to replace its own fee spend"
	);
	let next = funding(&node.wallet, 2);
	assert_distinct_inputs(&bump, &next);
	let mut replacement = psbt;
	replacement.unsigned_tx.output[0].value -= Amount::from_sat(500);
	node.wallet.sign_psbt_inner(replacement).unwrap();
}

// Advance either sync path without introducing another spend.
fn advance_confirmations(wallet: &Wallet, via_blocks: bool, through: u32) {
	for height in 3..=through {
		let mut block = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
		block.header.prev_blockhash = wallet.current_best_block().block_hash;
		block.header.nonce = height;
		block.txdata.clear();
		if via_blocks {
			wallet.block_connected(&block, height);
		} else {
			let tip = wallet.inner.lock().unwrap().latest_checkpoint();
			wallet
				.apply_update(Update {
					chain: Some(
						tip.push(bdk_chain::BlockId { height, hash: block.block_hash() }).unwrap(),
					),
					..Default::default()
				})
				.unwrap();
		}
	}
}

#[test]
fn shallow_reorg_retains_input_reservations_across_restart_and_eviction() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let first = funding(&node.wallet, 2);
	funding(&node.wallet, 3);
	let fork = node.wallet.current_best_block();
	let mut block = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
	block.header.prev_blockhash = fork.block_hash;
	block.txdata = vec![first.clone()];
	node.wallet.block_connected(&block, 2);
	node.wallet.blocks_disconnected(fork);
	block.header.nonce += 1;
	block.txdata.clear();
	node.wallet.block_connected(&block, 2);
	node.wallet.apply_mempool_txs(vec![(first.clone(), local_spends::now())], vec![]).unwrap();
	assert!(node
		.wallet
		.inner
		.lock()
		.unwrap()
		.transactions()
		.any(|tx| tx.tx_node.txid == first.compute_txid() && !tx.chain_position.is_confirmed()));
	drop(node);
	let node = self::node(dir.path());
	// Even if the reorged mempool spend later disappears from BDK's view,
	// its input must remain unavailable to both ordinary and bump builders.
	node.wallet
		.apply_mempool_txs(vec![], vec![(first.compute_txid(), local_spends::now() + 1)])
		.unwrap();
	assert!(
		node.wallet
			.create_funding_transaction(
				ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array([9; 32])),
				Amount::from_sat(80_000),
				ConfirmationTarget::ChannelFunding,
				LockTime::ZERO,
			)
			.is_err(),
		"shallow reorg unlocked a signed spend's input"
	);
	assert!(node
		.wallet
		.list_confirmed_utxos_inner()
		.unwrap()
		.iter()
		.all(|utxo| first.input.iter().all(|i| i.previous_output != utxo.outpoint)));
	assert!(node.local_spend_reservations().iter().any(|r| r.txid == first.compute_txid()));
}

#[test]
fn source_absence_cannot_release_shallow_confirmed_spends_or_replacements() {
	for replacement in [false, true] {
		for owner_release in [false, true] {
			let dir = tempfile::tempdir().unwrap();
			let node = node(dir.path());
			fund(&node.wallet);
			let first = if replacement {
				node.wallet.sign_psbt_inner(bump_psbt(&node.wallet)).unwrap()
			} else {
				funding(&node.wallet, 2)
			};
			let confirmed = if replacement {
				node.wallet.sign_psbt_inner(bump_psbt(&node.wallet)).unwrap()
			} else {
				first.clone()
			};
			let mut block = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
			block.header.prev_blockhash = node.wallet.current_best_block().block_hash;
			block.txdata = vec![confirmed];
			node.wallet.block_connected(&block, 2);
			age_reservation(&node, first.compute_txid(), 1, None);
			// Core without txindex can report not-found for a confirmed tx.
			// That source result must not override the wallet's chain evidence.
			if owner_release {
				let error = node.release_local_spend(first.compute_txid()).unwrap_err();
				assert!(error.to_string().contains("confirmed"));
			} else {
				node.reconcile_local_spend(first.compute_txid(), false).unwrap();
			}
			assert!(node.local_spend_reservations().iter().any(|r| r.txid == first.compute_txid()));
		}
	}
}

#[test]
fn reservation_cleanup_waits_for_finality_on_both_sync_paths() {
	for via_blocks in [false, true] {
		let dir = tempfile::tempdir().unwrap();
		let node = node(dir.path());
		fund(&node.wallet);
		let first = funding(&node.wallet, 2);
		let mut block = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
		block.header.prev_blockhash = node.wallet.current_best_block().block_hash;
		block.txdata = vec![first.clone()];
		node.wallet.block_connected(&block, 2);
		advance_confirmations(&node.wallet, via_blocks, ANTI_REORG_DELAY);
		assert!(
			node.local_spend_reservations().iter().any(|r| r.txid == first.compute_txid()),
			"reservation removed one confirmation before finality"
		);
		drop(node);
		let node = self::node(dir.path());
		let mut block = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
		block.header.prev_blockhash = node.wallet.current_best_block().block_hash;
		block.txdata.clear();
		let height = ANTI_REORG_DELAY + 1;
		if via_blocks {
			node.wallet.block_connected(&block, height);
		} else {
			let tip = node.wallet.inner.lock().unwrap().latest_checkpoint();
			node.wallet
				.apply_update(Update {
					chain: Some(
						tip.push(bdk_chain::BlockId { height, hash: block.block_hash() }).unwrap(),
					),
					..Default::default()
				})
				.unwrap();
		}
		assert!(node.local_spend_reservations().is_empty());
		drop(node);
		assert!(self::node(dir.path()).local_spend_reservations().is_empty());
	}
}

#[test]
fn core_block_confirmation_releases_change_without_mempool_observation() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let first = funding(&node.wallet, 2);
	let _second = funding(&node.wallet, 3);
	let mut block = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
	block.header.prev_blockhash = node.wallet.current_best_block().block_hash;
	block.txdata = vec![first.clone()];
	node.wallet.block_connected(&block, 2);
	drop(node);
	let node = self::node(dir.path());
	let next = small_funding(&node.wallet).unwrap();
	assert!(next.input.iter().any(|input| input.previous_output.txid == first.compute_txid()));
}

#[test]
fn finalized_bump_replacement_releases_unused_fee_input() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let first = node.wallet.sign_psbt_inner(bump_psbt(&node.wallet)).unwrap();
	let second = node.wallet.sign_psbt_inner(bump_psbt(&node.wallet)).unwrap();
	let old_fee_input = first.input[1].previous_output;
	let confirmed_fee_input = second.input[1].previous_output;
	assert_ne!(old_fee_input, confirmed_fee_input);
	let mut block = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
	block.header.prev_blockhash = node.wallet.current_best_block().block_hash;
	block.txdata = vec![second];
	node.wallet.block_connected(&block, 2);
	advance_confirmations(&node.wallet, true, ANTI_REORG_DELAY);
	assert_eq!(node.local_spend_reservations().len(), 2);
	assert!(
		node.wallet
			.create_funding_transaction(
				ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array([9; 32])),
				Amount::from_sat(80_000),
				ConfirmationTarget::ChannelFunding,
				LockTime::ZERO,
			)
			.is_err(),
		"replacement freed fee input before finality"
	);
	let mut final_block = block.clone();
	final_block.header.prev_blockhash = node.wallet.current_best_block().block_hash;
	final_block.txdata.clear();
	node.wallet.block_connected(&final_block, ANTI_REORG_DELAY + 1);
	assert!(node.local_spend_reservations().is_empty());
	drop(node);
	let node = self::node(dir.path());
	let next = funding(&node.wallet, 3);
	assert!(next.input.iter().any(|input| input.previous_output == old_fee_input));
	assert!(!node
		.wallet
		.list_confirmed_utxos_inner()
		.unwrap()
		.iter()
		.any(|utxo| utxo.outpoint == confirmed_fee_input));
}

#[tokio::test]
async fn restarted_ldk_selector_respects_persisted_bump_claim_ownership() {
	use lightning::events::bump_transaction::CoinSelectionSource;
	let dir = tempfile::tempdir().unwrap();
	let (original, reserved) = {
		let node = node(dir.path());
		fund(&node.wallet);
		let original = bump_psbt(&node.wallet);
		let reserved = original.unsigned_tx.input[1].previous_output;
		node.wallet.sign_psbt_inner(original.clone()).unwrap();
		(original, reserved)
	};
	let node = node(dir.path());
	let selector = super::bump::BumpWallet::new(node.wallet.clone(), node.logger.clone());
	let claim = |byte| {
		vec![Input {
			outpoint: OutPoint { txid: Txid::from_byte_array([byte; 32]), vout: 0 },
			previous_utxo: TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new() },
			satisfaction_weight: 200,
		}]
	};
	let other = selector
		.select_confirmed_utxos(lightning::chain::ClaimId([2; 32]), claim(89), &[], 2000, 400_000)
		.await
		.unwrap();
	assert!(other.confirmed_utxos.iter().all(|utxo| utxo.outpoint != reserved));
	// Consume the other coin normally; the original claim must still be able to RBF.
	let ordinary = funding(&node.wallet, 3);
	assert!(ordinary.input.iter().all(|i| i.previous_output != reserved));
	let own = selector
		.select_confirmed_utxos(lightning::chain::ClaimId([1; 32]), claim(88), &[], 3000, 400_000)
		.await
		.unwrap();
	assert!(own.confirmed_utxos.iter().any(|utxo| utxo.outpoint == reserved));
	let mut replacement = original;
	replacement.unsigned_tx.output[0].value -= Amount::from_sat(500);
	selector.sign_psbt(replacement).await.unwrap();
}

#[tokio::test]
async fn ldks_required_last_resort_conflicts_never_include_ordinary_spends() {
	use lightning::events::bump_transaction::CoinSelectionSource;
	for reserve_as_bump in [true, false] {
		let dir = tempfile::tempdir().unwrap();
		let node = node(dir.path());
		fund(&node.wallet);
		let original = bump_psbt(&node.wallet);
		if reserve_as_bump {
			node.wallet.sign_psbt_inner(original.clone()).unwrap();
		} else {
			funding(&node.wallet, 2);
		}
		funding(&node.wallet, 3);
		let selector = super::bump::BumpWallet::new(node.wallet.clone(), node.logger.clone());
		let other_claim = OutPoint { txid: Txid::from_byte_array([89; 32]), vout: 0 };
		let result = selector
			.select_confirmed_utxos(
				lightning::chain::ClaimId([2; 32]),
				vec![Input {
					outpoint: other_claim,
					previous_utxo: TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new() },
					satisfaction_weight: 200,
				}],
				&[],
				2000,
				400_000,
			)
			.await;
		if reserve_as_bump {
			let selected = result.unwrap();
			assert_eq!(
				selected.confirmed_utxos[0].outpoint,
				original.unsigned_tx.input[1].previous_output
			);
			let mut replacement = original;
			replacement.unsigned_tx.input[0].previous_output = other_claim;
			replacement.unsigned_tx.output[0].value -= Amount::from_sat(500);
			selector.sign_psbt(replacement).await.unwrap();
		} else {
			assert!(
				result.is_err(),
				"even last-resort close recovery must not double-spend an ordinary send/open"
			);
		}
	}
}

#[test]
fn manual_broadcast_outpoint_discard_releases_inputs_and_is_idempotent() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let first = funding(&node.wallet, 2);
	funding(&node.wallet, 3);
	let discard = lightning::events::FundingInfo::OutPoint {
		outpoint: lightning::chain::transaction::OutPoint { txid: first.compute_txid(), index: 0 },
	};
	node.wallet.discard_funding(discard.clone()).unwrap();
	node.wallet.discard_funding(discard).unwrap();
	let next = funding(&node.wallet, 4);
	assert_eq!(next.input[0].previous_output, first.input[0].previous_output);
}

#[test]
fn malformed_reservation_does_not_prevent_restart() {
	let dir = tempfile::tempdir().unwrap();
	let first = node(dir.path());
	let store = first.wallet.persister.lock().unwrap().kv_store.clone();
	lightning::util::persist::KVStoreSync::write(
		&*store,
		"bitsov_local_spends",
		"",
		"bad-row",
		vec![9],
	)
	.unwrap();
	drop(first);
	let restarted = node(dir.path());
	assert_eq!(restarted.local_spend_unreadable_rows(), 1);
}

#[test]
fn failed_bdk_persist_does_not_pin_prebroadcast_funding() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	// An uninitialized BDK persister fails writes, while the reservation store
	// remains writable. This reproduces KV success followed by BDK failure.
	let store = node.wallet.persister.lock().unwrap().kv_store.clone();
	let replacement = KVStoreWalletPersister::new(store.clone(), node.logger.clone());
	let original = std::mem::replace(&mut *node.wallet.persister.lock().unwrap(), replacement);
	assert!(small_funding(&node.wallet).is_err());
	assert!(lightning::util::persist::KVStoreSync::list(&*store, "bitsov_local_spends", "")
		.unwrap()
		.is_empty());
	*node.wallet.persister.lock().unwrap() = original;
	let first = funding(&node.wallet, 2);
	let second = funding(&node.wallet, 3);
	assert_distinct_inputs(&first, &second);
}

fn fault_node(dir: &std::path::Path, store: &Arc<LocalSpendFaultStore>) -> crate::Node {
	let mut builder = crate::Builder::new();
	builder.set_network(bitcoin::Network::Regtest);
	builder.set_entropy_seed_bytes([73; 64]);
	builder.set_storage_dir_path(dir.to_str().unwrap().into());
	let kv_store: Arc<DynStore> = Arc::clone(store) as Arc<DynStore>;
	builder.build_with_store(kv_store).unwrap()
}

/// The reservation write and the cleanup removal both fail. The in-memory
/// on-chain row stays, but it was never persisted and must not be broadcast.
/// A restart has no reservation at all.
#[tokio::test]
async fn failed_reservation_and_cleanup_writes_are_not_rebroadcast() {
	let dir = tempfile::tempdir().unwrap();
	let store = Arc::new(LocalSpendFaultStore::new());
	let node = fault_node(dir.path(), &store);
	fund(&node.wallet);
	store.fail_local_spend_persistence(true);
	let address = node.wallet.get_new_address().unwrap();
	let error = node
		.wallet
		.send_to_address(
			&address,
			OnchainSendAmount::ExactRetainingReserve {
				amount_sats: 80_000,
				cur_anchor_reserve_sats: 0,
			},
			Some(FeeRate::from_sat_per_vb(2).unwrap()),
		)
		.unwrap_err();
	assert_eq!(error, Error::PersistenceFailed);
	assert!(store.failed_writes.load(Ordering::SeqCst) >= 1, "the reservation write must fail");
	assert!(store.failed_removes.load(Ordering::SeqCst) >= 1, "the cleanup removal must fail");
	let reserved = node.local_spend_reservations();
	assert_eq!(reserved.len(), 1, "the failed pre-broadcast row stays in memory");
	let txid = reserved[0].txid;
	assert!(
		KVStoreSync::list(&*store, "bitsov_local_spends", "").unwrap().is_empty(),
		"a failed reservation write must not become durable"
	);
	assert!(!node.wallet.rebroadcast_local_spend(txid, local_spends::now()).unwrap());
	node.reconcile_local_spend(txid, false).unwrap();
	let mut queue = node.tx_broadcaster.get_broadcast_queue().await;
	assert!(
		queue.try_recv().is_err(),
		"absence reconciliation must not broadcast a row that has no durable reservation"
	);
	drop(queue);
	drop(node);
	store.fail_local_spend_persistence(false);
	let restarted = fault_node(dir.path(), &store);
	assert!(
		restarted.local_spend_reservations().iter().all(|row| row.txid != txid),
		"restart loses a reservation whose write never succeeded"
	);
	restarted.reconcile_local_spend(txid, false).unwrap();
	let mut queue = restarted.tx_broadcaster.get_broadcast_queue().await;
	assert!(queue.try_recv().is_err(), "restart must not offer the pre-broadcast transaction");
	drop(queue);
	let next = funding(&restarted.wallet, 4);
	assert_eq!(next.input.len(), 1);
}

fn send(wallet: &Wallet) -> Txid {
	let address = wallet.get_new_address().unwrap();
	wallet
		.send_to_address(
			&address,
			OnchainSendAmount::ExactRetainingReserve {
				amount_sats: 80_000,
				cur_anchor_reserve_sats: 0,
			},
			Some(FeeRate::from_sat_per_vb(2).unwrap()),
		)
		.unwrap()
}

// Age the durable record, not the wall clock. Restart must use stored times.
fn age_reservation(node: &crate::Node, txid: Txid, at: u64, last_seen: Option<u64>) {
	let store = node.wallet.persister.lock().unwrap().kv_store.clone();
	let mut bytes =
		KVStoreSync::read(&*store, "bitsov_local_spends", "", &txid.to_string()).unwrap();
	assert_eq!(bytes.first().copied(), Some(4), "aged reservations are version 4");
	bytes[5..13].copy_from_slice(&at.to_le_bytes());
	bytes[13..21].copy_from_slice(&last_seen.unwrap_or(0).to_le_bytes());
	KVStoreSync::write(&*store, "bitsov_local_spends", "", &txid.to_string(), bytes).unwrap();
	*node.wallet.local_spends.lock().unwrap() = local_spends::LocalSpends::load(store).unwrap();
	node.wallet.arm_spend(txid);
}

#[tokio::test]
async fn restart_reconcile_rebroadcasts_an_absent_spend_and_keeps_its_inputs() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let txid = send(&node.wallet);
	let signed = node
		.wallet
		.inner
		.lock()
		.unwrap()
		.transactions()
		.find(|tx| tx.tx_node.txid == txid)
		.unwrap()
		.tx_node
		.tx
		.as_ref()
		.clone();
	drop(node);
	let restarted = self::node(dir.path());
	assert!(restarted.local_spend_reservations().iter().any(|r| r.txid == txid));
	restarted.reconcile_local_spend(txid, false).unwrap();
	assert!(
		restarted.local_spend_reservations().iter().any(|r| r.txid == txid),
		"absence inside the day window must not release a signed spend"
	);
	let mut queue = restarted.tx_broadcaster.get_broadcast_queue().await;
	assert_eq!(
		queue.try_recv().unwrap(),
		vec![signed],
		"the stored signed transaction must be offered to the broadcaster again"
	);
}

#[tokio::test]
async fn day_old_absence_releases_without_offering_the_transaction_again() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let txid = send(&node.wallet);
	age_reservation(&node, txid, local_spends::now() - local_spends::ABSENCE_WINDOW_SECS - 1, None);
	drop(node);
	let restarted = self::node(dir.path());
	restarted.reconcile_local_spend(txid, false).unwrap();
	assert!(restarted.local_spend_reservations().iter().all(|r| r.txid != txid));
	let mut queue = restarted.tx_broadcaster.get_broadcast_queue().await;
	assert!(
		queue.try_recv().is_err(),
		"the day-long absence release is the last resort and must not offer the transaction again"
	);
	assert!(funding(&restarted.wallet, 4).input.iter().all(|input| input.previous_output.txid != txid));
}

fn restarted_send_created_at(created: u64) -> (tempfile::TempDir, crate::Node, Txid, Transaction) {
	let dir = tempfile::tempdir().unwrap();
	let node = self::node(dir.path());
	fund(&node.wallet);
	let txid = send(&node.wallet);
	let signed = node
		.wallet
		.inner
		.lock()
		.unwrap()
		.transactions()
		.find(|tx| tx.tx_node.txid == txid)
		.unwrap()
		.tx_node
		.tx
		.as_ref()
		.clone();
	age_reservation(&node, txid, created, None);
	drop(node);
	let restarted = self::node(dir.path());
	assert_eq!(
		restarted.local_spend_reservations().iter().find(|row| row.txid == txid).unwrap().created_at,
		created
	);
	(dir, restarted, txid, signed)
}

/// An unconfirmed funding transaction sits in `local_spends` from the moment it
/// is signed, which is before `funding_signed`. Reconciliation must not offer it.
#[tokio::test]
async fn unconfirmed_funding_transaction_is_not_rebroadcast() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let tx = funding(&node.wallet, 2);
	let txid = tx.compute_txid();
	node.reconcile_local_spend(txid, false).unwrap();
	assert!(node.local_spend_reservations().iter().any(|row| row.txid == txid));
	{
		let mut queue = node.tx_broadcaster.get_broadcast_queue().await;
		assert!(
			queue.try_recv().is_err(),
			"an unconfirmed funding transaction must not be offered during the channel handshake"
		);
	}
	drop(node);
	let restarted = self::node(dir.path());
	assert!(restarted.local_spend_reservations().iter().any(|row| row.txid == txid));
	restarted.reconcile_local_spend(txid, false).unwrap();
	assert!(
		restarted.local_spend_reservations().iter().any(|row| row.txid == txid),
		"absence keeps the funding inputs reserved"
	);
	let mut queue = restarted.tx_broadcaster.get_broadcast_queue().await;
	assert!(
		queue.try_recv().is_err(),
		"startup reconciliation must not rebroadcast an unconfirmed funding transaction"
	);
}

/// Rows written before spends were tagged have no kind. A funding transaction
/// already on disk has that shape and must not be offered.
#[tokio::test]
async fn untagged_local_spend_is_not_rebroadcast() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let tx = funding(&node.wallet, 2);
	let txid = tx.compute_txid();
	let created = local_spends::now();
	let mut bytes = vec![2, 0, 0];
	bytes.extend(created.to_le_bytes());
	bytes.extend(0u64.to_le_bytes());
	bytes.extend(bitcoin::consensus::serialize(&tx));
	let store = node.wallet.persister.lock().unwrap().kv_store.clone();
	KVStoreSync::write(&*store, "bitsov_local_spends", "", &txid.to_string(), bytes).unwrap();
	drop(node);
	let restarted = self::node(dir.path());
	restarted.reconcile_local_spend(txid, false).unwrap();
	assert!(
		restarted.local_spend_reservations().iter().any(|row| row.txid == txid),
		"an untagged spend stays reserved"
	);
	let mut queue = restarted.tx_broadcaster.get_broadcast_queue().await;
	assert!(queue.try_recv().is_err(), "an untagged local spend must not be rebroadcast");
}

/// The quiet period starts one hour before the 24-hour release. Its first
/// second keeps the reservation and does not offer the transaction. The
/// release itself does not offer it either.
#[tokio::test]
async fn rebroadcast_stops_one_hour_before_the_absence_release() {
	let created = 1_700_000_000u64;
	let cutoff = local_spends::ABSENCE_WINDOW_SECS - local_spends::REBROADCAST_QUIET_SECS;

	let (_dir, node, txid, signed) = restarted_send_created_at(created);
	assert!(node.wallet.rebroadcast_local_spend(txid, created + cutoff - 1).unwrap());
	assert!(node.local_spend_reservations().iter().any(|row| row.txid == txid));
	let mut queue = node.tx_broadcaster.get_broadcast_queue().await;
	assert_eq!(queue.try_recv().unwrap(), vec![signed]);
	drop(queue);

	let (_dir, node, txid, _) = restarted_send_created_at(created);
	assert!(!node.wallet.rebroadcast_local_spend(txid, created + cutoff).unwrap());
	assert!(
		node.local_spend_reservations().iter().any(|row| row.txid == txid),
		"the quiet period keeps the inputs reserved"
	);
	let mut queue = node.tx_broadcaster.get_broadcast_queue().await;
	assert!(
		queue.try_recv().is_err(),
		"the first second of the quiet period must not rebroadcast"
	);
	drop(queue);

	let (_dir, node, txid, _) = restarted_send_created_at(created);
	assert!(node
		.wallet
		.reconcile_absent_spend(txid, created + local_spends::ABSENCE_WINDOW_SECS)
		.unwrap());
	assert!(node.local_spend_reservations().iter().all(|row| row.txid != txid));
	let mut queue = node.tx_broadcaster.get_broadcast_queue().await;
	assert!(queue.try_recv().is_err(), "the 24-hour release must not offer the transaction");
}

/// The first POST is the original send. Later POSTs of that txid are 429 until
/// `recover`, which is what the backend does after the reservation is gone.
#[derive(Debug)]
struct RebroadcastRetryGate {
	posts: Mutex<Vec<Txid>>,
	recover: AtomicBool,
	/// When set, every POST is 429 until `recover`. Otherwise only repeats are.
	deny_all: AtomicBool,
	retry_at: Mutex<Option<Instant>>,
}

impl RebroadcastRetryGate {
	fn posts_of(&self, txid: Txid) -> usize {
		self.posts.lock().unwrap().iter().filter(|id| **id == txid).count()
	}
}

impl HttpTransport for RebroadcastRetryGate {
	fn retry_delay(&self) -> Duration {
		self.retry_at
			.lock()
			.unwrap()
			.map(|until| until.saturating_duration_since(Instant::now()))
			.unwrap_or(Duration::ZERO)
	}

	fn execute(
		&self, request: reqwest::RequestBuilder,
	) -> Pin<Box<dyn Future<Output = Result<reqwest::Response, esplora_client::Error>> + Send + '_>>
	{
		let request = request.build().unwrap();
		let response = if request.method() != reqwest::Method::POST {
			http::Response::builder().status(200).body(String::new()).unwrap()
		} else {
			let hex = std::str::from_utf8(request.body().unwrap().as_bytes().unwrap()).unwrap();
			let tx: Transaction =
				bitcoin::consensus::encode::deserialize_hex(hex).unwrap();
			let txid = tx.compute_txid();
			let mut posts = self.posts.lock().unwrap();
			let seen = posts.iter().filter(|id| **id == txid).count();
			posts.push(txid);
			drop(posts);
			let deny = self.deny_all.load(Ordering::SeqCst) || seen > 0;
			if !deny {
				http::Response::builder().status(200).body(String::new()).unwrap()
			} else if !self.recover.load(Ordering::SeqCst) {
				*self.retry_at.lock().unwrap() = Some(Instant::now() + Duration::from_secs(300));
				http::Response::builder()
					.status(429)
					.header("retry-after", "300")
					.body(String::new())
					.unwrap()
			} else {
				http::Response::builder().status(200).body(String::new()).unwrap()
			}
		};
		Box::pin(async move { Ok(response.into()) })
	}
}

/// One node, one worker. The rebroadcast is already inside the 429 retry when
/// the reservation expires. After the backend would accept the transaction,
/// that retry must not submit it.
#[tokio::test(start_paused = true)]
async fn released_reservation_stops_a_retained_rebroadcast_retry() {
	let dir = tempfile::tempdir().unwrap();
	let gate = Arc::new(RebroadcastRetryGate {
		posts: Mutex::new(Vec::new()),
		recover: AtomicBool::new(false),
		deny_all: AtomicBool::new(false),
		retry_at: Mutex::new(None),
	});
	let mut builder = crate::Builder::new();
	builder.set_network(bitcoin::Network::Regtest);
	builder.set_entropy_seed_bytes([73; 64]);
	builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
	builder.set_chain_source_esplora_with_transport(
		"https://chain.invalid".into(),
		None,
		Arc::clone(&gate) as Arc<dyn HttpTransport>,
	);
	let node = builder.build().unwrap();
	let (stop, receiver) = tokio::sync::watch::channel(());
	let chain = Arc::clone(&node.chain_source);
	let manager = Arc::clone(&node.channel_manager);
	let monitor = Arc::clone(&node.chain_monitor);
	let worker = tokio::spawn(async move {
		chain.continuously_process_broadcast_queue(receiver, manager, monitor).await
	});
	fund(&node.wallet);
	let txid = send(&node.wallet);
	for _ in 0..100 {
		tokio::task::yield_now().await;
		if gate.posts_of(txid) >= 1 && node.tx_broadcaster.interrupted_broadcasts().is_empty() {
			break;
		}
	}
	assert_eq!(gate.posts_of(txid), 1, "the original send must be submitted once");
	tokio::time::advance(Duration::from_secs(30)).await;
	assert!(node.wallet.rebroadcast_local_spend(txid, local_spends::now()).unwrap());
	for _ in 0..100 {
		tokio::task::yield_now().await;
		if gate.posts_of(txid) >= 2 {
			break;
		}
	}
	assert_eq!(gate.posts_of(txid), 2, "the rebroadcast must be held in the 429 retry");
	age_reservation(&node, txid, local_spends::now() - local_spends::ABSENCE_WINDOW_SECS - 1, None);
	node.reconcile_local_spend(txid, false).unwrap();
	assert!(node.local_spend_reservations().iter().all(|row| row.txid != txid));
	gate.recover.store(true, Ordering::SeqCst);
	tokio::time::advance(Duration::from_secs(300)).await;
	for _ in 0..50 {
		tokio::task::yield_now().await;
	}
	assert_eq!(
		gate.posts_of(txid),
		2,
		"the old payment must not be submitted after the reservation is released"
	);
	assert!(node.tx_broadcaster.interrupted_broadcasts().is_empty());
	stop.send(()).unwrap();
	worker.await.unwrap();
}

fn retry_gate(deny_all: bool) -> Arc<RebroadcastRetryGate> {
	Arc::new(RebroadcastRetryGate {
		posts: Mutex::new(Vec::new()),
		recover: AtomicBool::new(false),
		deny_all: AtomicBool::new(deny_all),
		retry_at: Mutex::new(None),
	})
}

async fn node_with_worker(
	gate: Arc<RebroadcastRetryGate>,
) -> (tempfile::TempDir, crate::Node, tokio::sync::watch::Sender<()>, tokio::task::JoinHandle<()>) {
	let dir = tempfile::tempdir().unwrap();
	let mut builder = crate::Builder::new();
	builder.set_network(bitcoin::Network::Regtest);
	builder.set_entropy_seed_bytes([73; 64]);
	builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
	builder.set_chain_source_esplora_with_transport(
		"https://chain.invalid".into(),
		None,
		Arc::clone(&gate) as Arc<dyn HttpTransport>,
	);
	let node = builder.build().unwrap();
	let (stop, receiver) = tokio::sync::watch::channel(());
	let chain = Arc::clone(&node.chain_source);
	let manager = Arc::clone(&node.channel_manager);
	let monitor = Arc::clone(&node.chain_monitor);
	let worker = tokio::spawn(async move {
		chain.continuously_process_broadcast_queue(receiver, manager, monitor).await
	});
	(dir, node, stop, worker)
}

async fn wait_posts(gate: &RebroadcastRetryGate, txid: Txid, count: usize) {
	for _ in 0..100 {
		tokio::task::yield_now().await;
		if gate.posts_of(txid) >= count {
			return;
		}
	}
}

/// Funding and fee-bump broadcasts are LDK's, not the on-chain send path. Their
/// 429 retry must still stop once the reservation is released.
#[tokio::test(start_paused = true)]
async fn funding_and_bump_retries_stop_when_the_reservation_is_released() {
	for make_tx in [false, true] {
		let gate = retry_gate(true);
		let (_dir, node, stop, worker) = node_with_worker(Arc::clone(&gate)).await;
		fund(&node.wallet);
		let tx = if make_tx {
			funding(&node.wallet, 2)
		} else {
			node.wallet.sign_psbt_inner(bump_psbt(&node.wallet)).unwrap()
		};
		let txid = tx.compute_txid();
		node.tx_broadcaster.broadcast_transactions(&[&tx]);
		wait_posts(&gate, txid, 1).await;
		assert_eq!(gate.posts_of(txid), 1, "the spend must be held on the first 429");
		age_reservation(&node, txid, local_spends::now() - local_spends::ABSENCE_WINDOW_SECS - 1, None);
		node.reconcile_local_spend(txid, false).unwrap();
		assert!(node.local_spend_reservations().iter().all(|row| row.txid != txid));
		gate.recover.store(true, Ordering::SeqCst);
		tokio::time::advance(Duration::from_secs(300)).await;
		for _ in 0..50 {
			tokio::task::yield_now().await;
		}
		assert_eq!(
			gate.posts_of(txid),
			1,
			"a funding or fee-bump retry must not be submitted after release"
		);
		stop.send(()).unwrap();
		worker.await.unwrap();
	}
}

/// A 429 retry that reaches the quiet hour must not be submitted, even though
/// the reservation is still held.
#[tokio::test(start_paused = true)]
async fn quiet_window_stops_a_retained_rebroadcast_retry() {
	let gate = retry_gate(false);
	let (_dir, node, stop, worker) = node_with_worker(Arc::clone(&gate)).await;
	fund(&node.wallet);
	let txid = send(&node.wallet);
	wait_posts(&gate, txid, 1).await;
	for _ in 0..100 {
		tokio::task::yield_now().await;
		if node.tx_broadcaster.interrupted_broadcasts().is_empty() {
			break;
		}
	}
	tokio::time::advance(Duration::from_secs(30)).await;
	assert!(node.wallet.rebroadcast_local_spend(txid, local_spends::now()).unwrap());
	wait_posts(&gate, txid, 2).await;
	assert_eq!(gate.posts_of(txid), 2, "the rebroadcast must be held in the 429 retry");
	let quiet = local_spends::ABSENCE_WINDOW_SECS - local_spends::REBROADCAST_QUIET_SECS;
	age_reservation(&node, txid, local_spends::now() - quiet - 1, None);
	assert!(node.local_spend_reservations().iter().any(|row| row.txid == txid));
	gate.recover.store(true, Ordering::SeqCst);
	tokio::time::advance(Duration::from_secs(300)).await;
	for _ in 0..50 {
		tokio::task::yield_now().await;
	}
	assert_eq!(
		gate.posts_of(txid),
		2,
		"a retry inside the quiet hour must not be submitted"
	);
	stop.send(()).unwrap();
	worker.await.unwrap();
}

/// The POST has already started when release runs. Release waits for it and
/// keeps the reservation because the submission overlapped the cancel.
#[derive(Debug)]
struct HoldGate {
	posts: Mutex<Vec<Txid>>,
	entered: AtomicBool,
	proceed: tokio::sync::Notify,
}

impl HttpTransport for HoldGate {
	fn execute(
		&self, request: reqwest::RequestBuilder,
	) -> Pin<Box<dyn Future<Output = Result<reqwest::Response, esplora_client::Error>> + Send + '_>>
	{
		let request = request.build().unwrap();
		if request.method() != reqwest::Method::POST {
			return Box::pin(async { Ok(http::Response::builder().status(200).body(String::new()).unwrap().into()) });
		}
		let hex = std::str::from_utf8(request.body().unwrap().as_bytes().unwrap()).unwrap();
		let tx: Transaction = bitcoin::consensus::encode::deserialize_hex(hex).unwrap();
		self.posts.lock().unwrap().push(tx.compute_txid());
		self.entered.store(true, Ordering::SeqCst);
		Box::pin(async move {
			self.proceed.notified().await;
			Ok(http::Response::builder().status(200).body(String::new()).unwrap().into())
		})
	}
}

#[tokio::test(start_paused = true)]
async fn release_keeps_the_reservation_when_a_post_is_in_flight() {
	let dir = tempfile::tempdir().unwrap();
	let gate = Arc::new(HoldGate {
		posts: Mutex::new(Vec::new()),
		entered: AtomicBool::new(false),
		proceed: tokio::sync::Notify::new(),
	});
	let mut builder = crate::Builder::new();
	builder.set_network(bitcoin::Network::Regtest);
	builder.set_entropy_seed_bytes([73; 64]);
	builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
	builder.set_chain_source_esplora_with_transport(
		"https://chain.invalid".into(),
		None,
		Arc::clone(&gate) as Arc<dyn HttpTransport>,
	);
	let node = builder.build().unwrap();
	let (stop, receiver) = tokio::sync::watch::channel(());
	let chain = Arc::clone(&node.chain_source);
	let manager = Arc::clone(&node.channel_manager);
	let monitor = Arc::clone(&node.chain_monitor);
	let broadcaster = Arc::clone(&node.tx_broadcaster);
	let worker = tokio::spawn(async move {
		chain.continuously_process_broadcast_queue(receiver, manager, monitor).await
	});
	fund(&node.wallet);
	let txid = send(&node.wallet);
	for _ in 0..100 {
		tokio::task::yield_now().await;
		if gate.entered.load(Ordering::SeqCst) {
			break;
		}
	}
	assert!(gate.entered.load(Ordering::SeqCst), "the POST must be in flight before release");
	age_reservation(&node, txid, local_spends::now() - local_spends::ABSENCE_WINDOW_SECS - 1, None);
	let (done_tx, done_rx) = std::sync::mpsc::channel();
	let started = std::time::Instant::now();
	let release = std::thread::spawn(move || {
		let result = node.reconcile_local_spend(txid, false);
		let kept = node.local_spend_reservations().iter().any(|row| row.txid == txid);
		let _ = done_tx.send(());
		(result, kept)
	});
	while !broadcaster.local_spend_cancelled(txid) {
		assert!(started.elapsed() < std::time::Duration::from_secs(2), "release did not cancel");
		tokio::task::yield_now().await;
	}
	gate.proceed.notify_one();
	while done_rx.try_recv().is_err() {
		assert!(
			started.elapsed() < std::time::Duration::from_secs(2),
			"release timed out instead of observing the in-flight POST"
		);
		tokio::task::yield_now().await;
	}
	let (result, kept) = release.join().unwrap();
	assert!(result.is_err(), "an in-flight POST makes release fail closed");
	assert!(kept, "the reservation stays while the submission is ambiguous");
	stop.send(()).unwrap();
	worker.await.unwrap();
}

/// The POST is still inside `broadcast` when the timeout bound elapses. The
/// permit stays held until that call returns, so release cannot unlock the inputs.
#[tokio::test(start_paused = true)]
async fn esplora_timeout_does_not_drop_an_in_flight_post() {
	let dir = tempfile::tempdir().unwrap();
	let gate = Arc::new(HoldGate {
		posts: Mutex::new(Vec::new()),
		entered: AtomicBool::new(false),
		proceed: tokio::sync::Notify::new(),
	});
	let mut builder = crate::Builder::new();
	builder.set_network(bitcoin::Network::Regtest);
	builder.set_entropy_seed_bytes([73; 64]);
	builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
	builder.set_chain_source_esplora_with_transport(
		"https://chain.invalid".into(),
		None,
		Arc::clone(&gate) as Arc<dyn HttpTransport>,
	);
	let node = builder.build().unwrap();
	let (stop, receiver) = tokio::sync::watch::channel(());
	let chain = Arc::clone(&node.chain_source);
	let manager = Arc::clone(&node.channel_manager);
	let monitor = Arc::clone(&node.chain_monitor);
	let broadcaster = Arc::clone(&node.tx_broadcaster);
	let worker = tokio::spawn(async move {
		chain.continuously_process_broadcast_queue(receiver, manager, monitor).await
	});
	fund(&node.wallet);
	let txid = send(&node.wallet);
	for _ in 0..100 {
		tokio::task::yield_now().await;
		if gate.entered.load(Ordering::SeqCst) {
			break;
		}
	}
	assert!(gate.entered.load(Ordering::SeqCst), "the POST must be in flight");
	tokio::time::advance(Duration::from_secs(crate::config::TX_BROADCAST_TIMEOUT_SECS + 1)).await;
	for _ in 0..20 {
		tokio::task::yield_now().await;
	}
	assert!(
		!broadcaster.local_spend_cancelled(txid),
		"the timeout alone must not cancel the permit"
	);
	age_reservation(&node, txid, local_spends::now() - local_spends::ABSENCE_WINDOW_SECS - 1, None);
	let (done_tx, done_rx) = std::sync::mpsc::channel();
	let started = std::time::Instant::now();
	let release = std::thread::spawn(move || {
		let result = node.reconcile_local_spend(txid, false);
		let kept = node.local_spend_reservations().iter().any(|row| row.txid == txid);
		let _ = done_tx.send(());
		(result, kept)
	});
	while !broadcaster.local_spend_cancelled(txid) {
		assert!(started.elapsed() < std::time::Duration::from_secs(2), "release did not cancel");
		tokio::task::yield_now().await;
	}
	gate.proceed.notify_one();
	while done_rx.try_recv().is_err() {
		assert!(
			started.elapsed() < std::time::Duration::from_secs(2),
			"release treated the timed-out POST as finished"
		);
		tokio::task::yield_now().await;
	}
	let (result, kept) = release.join().unwrap();
	assert!(result.is_err(), "a POST past the bound still overlaps release");
	assert!(kept, "the reservation stays until the POST returns");
	stop.send(()).unwrap();
	worker.await.unwrap();
}

struct HoldBroadcast {
	posts: Mutex<Vec<Txid>>,
	entered: AtomicBool,
	proceed: tokio::sync::Notify,
}

impl crate::chain::BroadcastStandIn for HoldBroadcast {
	fn submit<'a>(
		&'a self, tx: &'a Transaction,
	) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
		self.posts.lock().unwrap().push(tx.compute_txid());
		self.entered.store(true, Ordering::SeqCst);
		Box::pin(async move { self.proceed.notified().await })
	}
}

struct CountBroadcast {
	posts: Mutex<Vec<Txid>>,
}

impl crate::chain::BroadcastStandIn for CountBroadcast {
	fn submit<'a>(
		&'a self, tx: &'a Transaction,
	) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
		self.posts.lock().unwrap().push(tx.compute_txid());
		Box::pin(async {})
	}
}

enum ChainBackend {
	Electrum,
	CoreRpc,
	CoreRest,
}

fn node_for_backend(backend: ChainBackend) -> (tempfile::TempDir, crate::Node) {
	let dir = tempfile::tempdir().unwrap();
	let mut builder = crate::Builder::new();
	builder.set_network(bitcoin::Network::Regtest);
	builder.set_entropy_seed_bytes([73; 64]);
	builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
	match backend {
		ChainBackend::Electrum => {
			builder.set_chain_source_electrum("127.0.0.1:1".into(), None);
		},
		ChainBackend::CoreRpc => {
			builder.set_chain_source_bitcoind_rpc(
				"127.0.0.1".into(),
				1,
				"regtest".into(),
				"regtest".into(),
			);
		},
		ChainBackend::CoreRest => {
			builder.set_chain_source_bitcoind_rest(
				"127.0.0.1".into(),
				1,
				"127.0.0.1".into(),
				1,
				"regtest".into(),
				"regtest".into(),
			);
		},
	}
	(dir, builder.build().unwrap())
}

fn start_broadcast_worker(
	node: &crate::Node,
) -> (tokio::sync::watch::Sender<()>, tokio::task::JoinHandle<()>) {
	let (stop, receiver) = tokio::sync::watch::channel(());
	let chain = Arc::clone(&node.chain_source);
	let manager = Arc::clone(&node.channel_manager);
	let monitor = Arc::clone(&node.chain_monitor);
	let worker = tokio::spawn(async move {
		chain.continuously_process_broadcast_queue(receiver, manager, monitor).await
	});
	(stop, worker)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn core_and_electrum_keep_a_reservation_while_broadcast_is_in_flight() {
	for backend in [ChainBackend::Electrum, ChainBackend::CoreRpc, ChainBackend::CoreRest] {
		let stand = Arc::new(HoldBroadcast {
			posts: Mutex::new(Vec::new()),
			entered: AtomicBool::new(false),
			proceed: tokio::sync::Notify::new(),
		});
		let (_dir, node) = node_for_backend(backend);
		node.chain_source.set_broadcast_stand_in(
			Arc::clone(&stand) as Arc<dyn crate::chain::BroadcastStandIn>,
		);
		let (stop, worker) = start_broadcast_worker(&node);
		fund(&node.wallet);
		let txid = send(&node.wallet);
		let started_wait = std::time::Instant::now();
		while !stand.entered.load(Ordering::SeqCst) {
			assert!(
				started_wait.elapsed() < std::time::Duration::from_secs(2),
				"the broadcast must be in flight before release"
			);
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
		age_reservation(&node, txid, local_spends::now() - local_spends::ABSENCE_WINDOW_SECS - 1, None);
		let broadcaster = Arc::clone(&node.tx_broadcaster);
		let (done_tx, done_rx) = std::sync::mpsc::channel();
		let started = std::time::Instant::now();
		let release = std::thread::spawn(move || {
			let result = node.reconcile_local_spend(txid, false);
			let kept = node.local_spend_reservations().iter().any(|row| row.txid == txid);
			let _ = done_tx.send(());
			(result, kept)
		});
		while !broadcaster.local_spend_cancelled(txid) {
			assert!(started.elapsed() < std::time::Duration::from_secs(2), "release did not cancel");
			tokio::task::yield_now().await;
		}
		stand.proceed.notify_one();
		while done_rx.try_recv().is_err() {
			assert!(
				started.elapsed() < std::time::Duration::from_secs(2),
				"release timed out instead of observing the in-flight broadcast"
			);
			tokio::task::yield_now().await;
		}
		let (result, kept) = release.join().unwrap();
		assert!(result.is_err(), "an in-flight broadcast makes release fail closed");
		assert!(kept, "the reservation stays while the submission is ambiguous");
		assert_eq!(stand.posts.lock().unwrap().iter().filter(|id| **id == txid).count(), 1);
		stop.send(()).unwrap();
		worker.await.unwrap();
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn core_and_electrum_do_not_broadcast_a_released_spend() {
	for backend in [ChainBackend::Electrum, ChainBackend::CoreRpc, ChainBackend::CoreRest] {
		let stand = Arc::new(CountBroadcast { posts: Mutex::new(Vec::new()) });
		let (_dir, node) = node_for_backend(backend);
		node.chain_source.set_broadcast_stand_in(
			Arc::clone(&stand) as Arc<dyn crate::chain::BroadcastStandIn>,
		);
		fund(&node.wallet);
		let txid = send(&node.wallet);
		age_reservation(&node, txid, local_spends::now() - local_spends::ABSENCE_WINDOW_SECS - 1, None);
		node.reconcile_local_spend(txid, false).unwrap();
		assert!(node.local_spend_reservations().iter().all(|row| row.txid != txid));
		let (stop, worker) = start_broadcast_worker(&node);
		let sentinel = Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::from_consensus(9),
			input: vec![],
			output: vec![],
		};
		let sentinel_id = sentinel.compute_txid();
		node.tx_broadcaster.broadcast_transactions(&[&sentinel]);
		let started_wait = std::time::Instant::now();
		while !stand.posts.lock().unwrap().contains(&sentinel_id) {
			assert!(
				started_wait.elapsed() < std::time::Duration::from_secs(2),
				"the worker did not reach a later package"
			);
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
		assert!(
			stand.posts.lock().unwrap().iter().all(|id| *id != txid),
			"a queued spend must not be broadcast after its reservation is released"
		);
		stop.send(()).unwrap();
		worker.await.unwrap();
	}
}

/// Stopping the broadcast worker while a Core submission is in flight cancels
/// that call and ends the submission. The next release is refused once,
/// because the call's outcome is unknown, and does not wait for it; the
/// release after that frees the inputs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_the_worker_mid_broadcast_does_not_strand_the_reservation() {
	for backend in [ChainBackend::CoreRpc, ChainBackend::CoreRest] {
		let stand = Arc::new(HoldBroadcast {
			posts: Mutex::new(Vec::new()),
			entered: AtomicBool::new(false),
			proceed: tokio::sync::Notify::new(),
		});
		let (_dir, node) = node_for_backend(backend);
		node.chain_source.set_broadcast_stand_in(
			Arc::clone(&stand) as Arc<dyn crate::chain::BroadcastStandIn>,
		);
		let (stop, worker) = start_broadcast_worker(&node);
		fund(&node.wallet);
		let txid = send(&node.wallet);
		let started_wait = std::time::Instant::now();
		while !stand.entered.load(Ordering::SeqCst) {
			assert!(
				started_wait.elapsed() < std::time::Duration::from_secs(2),
				"the broadcast must be in flight before the worker stops"
			);
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
		stop.send(()).unwrap();
		worker.await.unwrap();
		age_reservation(&node, txid, local_spends::now() - local_spends::ABSENCE_WINDOW_SECS - 1, None);
		assert_released_after_one_refusal(&node, txid);
	}
}

/// Electrum broadcasts on a blocking thread that a stopped worker cannot
/// cancel. Until that thread returns, a release must keep waiting and then
/// refuse; once it returns, the next release is refused once and the one
/// after frees the inputs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn electrum_release_waits_for_a_blocking_broadcast_that_outlives_the_worker() {
	let stand = Arc::new(HoldBroadcast {
		posts: Mutex::new(Vec::new()),
		entered: AtomicBool::new(false),
		proceed: tokio::sync::Notify::new(),
	});
	let (_dir, node) = node_for_backend(ChainBackend::Electrum);
	node.chain_source.set_broadcast_stand_in(
		Arc::clone(&stand) as Arc<dyn crate::chain::BroadcastStandIn>,
	);
	let (stop, worker) = start_broadcast_worker(&node);
	fund(&node.wallet);
	let txid = send(&node.wallet);
	let started_wait = std::time::Instant::now();
	while !stand.entered.load(Ordering::SeqCst) {
		assert!(started_wait.elapsed() < std::time::Duration::from_secs(2), "the broadcast must be in flight");
		tokio::time::sleep(Duration::from_millis(10)).await;
	}
	stop.send(()).unwrap();
	worker.await.unwrap();
	age_reservation(&node, txid, local_spends::now() - local_spends::ABSENCE_WINDOW_SECS - 1, None);
	let node = Arc::new(node);
	let releasing = Arc::clone(&node);
	let (done_tx, done_rx) = std::sync::mpsc::channel();
	let release = std::thread::spawn(move || {
		let result = releasing.reconcile_local_spend(txid, false);
		let _ = done_tx.send(());
		result
	});
	tokio::time::sleep(Duration::from_millis(300)).await;
	assert!(
		done_rx.try_recv().is_err(),
		"release must keep waiting while the blocking broadcast is still running"
	);
	stand.proceed.notify_one();
	let started = std::time::Instant::now();
	while done_rx.try_recv().is_err() {
		assert!(started.elapsed() < std::time::Duration::from_secs(5), "release did not see the call end");
		tokio::time::sleep(Duration::from_millis(10)).await;
	}
	assert!(release.join().unwrap().is_err(), "the call ended after the cancel, so release is refused");
	assert!(node.local_spend_reservations().iter().any(|row| row.txid == txid));
	node.reconcile_local_spend(txid, false).unwrap();
	assert!(node.local_spend_reservations().iter().all(|row| row.txid != txid));
}

fn fault_core_node(dir: &std::path::Path, store: &Arc<LocalSpendFaultStore>) -> crate::Node {
	let mut builder = crate::Builder::new();
	builder.set_network(bitcoin::Network::Regtest);
	builder.set_entropy_seed_bytes([73; 64]);
	builder.set_storage_dir_path(dir.to_str().unwrap().into());
	builder.set_chain_source_bitcoind_rpc("127.0.0.1".into(), 1, "regtest".into(), "regtest".into());
	let kv_store: Arc<DynStore> = Arc::clone(store) as Arc<DynStore>;
	builder.build_with_store(kv_store).unwrap()
}

/// A released transaction is reserved again and one of its retries is
/// already queued. While the new reservation's durable writes are still
/// running, that retry must not be submitted; when a write fails, nothing
/// has escaped and the permit stays cancelled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_retry_waits_until_a_re_reservation_is_durable() {
	let dir = tempfile::tempdir().unwrap();
	let store = Arc::new(LocalSpendFaultStore::new());
	let node = fault_core_node(dir.path(), &store);
	let stand = Arc::new(HoldBroadcast {
		posts: Mutex::new(Vec::new()),
		entered: AtomicBool::new(false),
		proceed: tokio::sync::Notify::new(),
	});
	node.chain_source.set_broadcast_stand_in(
		Arc::clone(&stand) as Arc<dyn crate::chain::BroadcastStandIn>,
	);
	fund(&node.wallet);
	let txid = send(&node.wallet);
	let tx = node.wallet.local_spends.lock().unwrap().transaction(txid).unwrap();
	age_reservation(&node, txid, local_spends::now() - local_spends::ABSENCE_WINDOW_SECS - 1, None);
	node.reconcile_local_spend(txid, false).unwrap();
	assert!(node.tx_broadcaster.local_spend_cancelled(txid));
	// The reservation row write passes; the broadcast-ready write is held, then fails.
	let (entered, proceed) = store.pause_local_spend_write_after(1);
	let node = Arc::new(node);
	let recording = Arc::clone(&node);
	let record = std::thread::spawn(move || {
		let mut wallet = recording.wallet.inner.lock().unwrap();
		recording.wallet.record_outgoing_transaction(&mut wallet, &tx, local_spends::SpendKind::Onchain)
	});
	entered.recv_timeout(std::time::Duration::from_secs(5)).expect("the ready write must be reached");
	let (stop, worker) = start_broadcast_worker(&node);
	let started = std::time::Instant::now();
	while started.elapsed() < std::time::Duration::from_millis(500) && !stand.entered.load(Ordering::SeqCst) {
		tokio::time::sleep(Duration::from_millis(10)).await;
	}
	let escaped = stand.entered.load(Ordering::SeqCst);
	stand.proceed.notify_one();
	proceed.send(()).unwrap();
	let result = record.join().unwrap();
	stop.send(()).unwrap();
	worker.await.unwrap();
	assert!(!escaped, "a queued retry must not run before the new reservation is durable");
	assert!(result.is_err(), "the failed ready write fails the re-reservation");
	assert!(node.tx_broadcaster.local_spend_cancelled(txid), "the permit stays cancelled");
	assert!(stand.posts.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn stopping_the_worker_mid_esplora_post_does_not_strand_the_reservation() {
	let dir = tempfile::tempdir().unwrap();
	let gate = Arc::new(HoldGate {
		posts: Mutex::new(Vec::new()),
		entered: AtomicBool::new(false),
		proceed: tokio::sync::Notify::new(),
	});
	let mut builder = crate::Builder::new();
	builder.set_network(bitcoin::Network::Regtest);
	builder.set_entropy_seed_bytes([73; 64]);
	builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
	builder.set_chain_source_esplora_with_transport(
		"https://chain.invalid".into(),
		None,
		Arc::clone(&gate) as Arc<dyn HttpTransport>,
	);
	let node = builder.build().unwrap();
	let (stop, worker) = start_broadcast_worker(&node);
	fund(&node.wallet);
	let txid = send(&node.wallet);
	for _ in 0..100 {
		tokio::task::yield_now().await;
		if gate.entered.load(Ordering::SeqCst) {
			break;
		}
	}
	assert!(gate.entered.load(Ordering::SeqCst), "the POST must be in flight before the worker stops");
	stop.send(()).unwrap();
	worker.await.unwrap();
	age_reservation(&node, txid, local_spends::now() - local_spends::ABSENCE_WINDOW_SECS - 1, None);
	assert_released_after_one_refusal(&node, txid);
}

fn assert_released_after_one_refusal(node: &crate::Node, txid: Txid) {
	let started = std::time::Instant::now();
	assert!(node.reconcile_local_spend(txid, false).is_err(), "an interrupted call is refused once");
	assert!(
		started.elapsed() < std::time::Duration::from_secs(5),
		"release must not wait for a submission the stopped worker dropped"
	);
	assert!(node.local_spend_reservations().iter().any(|row| row.txid == txid));
	node.reconcile_local_spend(txid, false).unwrap();
	assert!(
		node.local_spend_reservations().iter().all(|row| row.txid != txid),
		"the next release frees the inputs"
	);
}

/// The same input drained to the same address at the same fee and tip gives
/// the same txid. A new reservation of that transaction after a release must
/// be broadcast, including a retry that was already queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identical_spend_reserved_after_release_is_broadcast() {
	for backend in [ChainBackend::Electrum, ChainBackend::CoreRpc, ChainBackend::CoreRest] {
		let stand = Arc::new(CountBroadcast { posts: Mutex::new(Vec::new()) });
		let (_dir, node) = node_for_backend(backend);
		node.chain_source.set_broadcast_stand_in(
			Arc::clone(&stand) as Arc<dyn crate::chain::BroadcastStandIn>,
		);
		fund(&node.wallet);
		let txid = send(&node.wallet);
		let tx = node.wallet.local_spends.lock().unwrap().transaction(txid).unwrap();
		age_reservation(&node, txid, local_spends::now() - local_spends::ABSENCE_WINDOW_SECS - 1, None);
		node.reconcile_local_spend(txid, false).unwrap();
		assert!(node.local_spend_reservations().iter().all(|row| row.txid != txid));
		assert!(node.tx_broadcaster.local_spend_cancelled(txid));
		{
			let mut wallet = node.wallet.inner.lock().unwrap();
			node.wallet
				.record_outgoing_transaction(&mut wallet, &tx, local_spends::SpendKind::Onchain)
				.unwrap();
		}
		assert!(node.local_spend_reservations().iter().any(|row| row.txid == txid));
		assert!(!node.tx_broadcaster.local_spend_cancelled(txid));
		assert!(
			node.wallet.inner.lock().unwrap().transactions().any(|t| t.tx_node.txid == txid),
			"the wallet spends the inputs again right after the release"
		);
		let (stop, worker) = start_broadcast_worker(&node);
		let started_wait = std::time::Instant::now();
		while !stand.posts.lock().unwrap().contains(&txid) {
			assert!(
				started_wait.elapsed() < std::time::Duration::from_secs(2),
				"the new reservation's transaction was not broadcast"
			);
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
		stop.send(()).unwrap();
		worker.await.unwrap();
	}
}

#[track_caller]
fn assert_spend_released(node: &crate::Node, tx: &Transaction) {
	let txid = tx.compute_txid();
	assert!(node.local_spend_reservations().iter().all(|row| row.txid != txid));
	let wallet = node.wallet.inner.lock().unwrap();
	assert!(
		wallet.transactions().all(|t| t.tx_node.txid != txid),
		"a released spend must leave the wallet's view"
	);
	let unspent: Vec<OutPoint> = wallet.list_unspent().map(|u| u.outpoint).collect();
	for input in &tx.input {
		assert!(
			unspent.contains(&input.previous_output),
			"the inputs of a released spend must be spendable again"
		);
	}
}

/// A spend is released, reserved again and released again, all within one
/// second. The second release must evict the transaction even though the
/// new reservation was seen after the first eviction.
#[test]
fn second_release_within_a_second_frees_the_inputs() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let txid = send(&node.wallet);
	let tx = node.wallet.local_spends.lock().unwrap().transaction(txid).unwrap();
	node.release_local_spend(txid).unwrap();
	assert_spend_released(&node, &tx);
	{
		let mut wallet = node.wallet.inner.lock().unwrap();
		node.wallet
			.record_outgoing_transaction(&mut wallet, &tx, local_spends::SpendKind::Onchain)
			.unwrap();
	}
	assert!(node.wallet.inner.lock().unwrap().transactions().any(|t| t.tx_node.txid == txid));
	node.release_local_spend(txid).unwrap();
	assert_spend_released(&node, &tx);
	assert!(node.tx_broadcaster.local_spend_cancelled(txid));
}

/// A spend is released and reserved again within one second, and the new
/// reservation's ready write fails after the BDK write succeeded. The
/// rollback must evict the transaction again, and the permit stays
/// cancelled.
#[test]
fn rollback_of_a_re_reservation_within_a_second_frees_the_inputs() {
	let dir = tempfile::tempdir().unwrap();
	let store = Arc::new(LocalSpendFaultStore::new());
	let node = fault_node(dir.path(), &store);
	fund(&node.wallet);
	let txid = send(&node.wallet);
	let tx = node.wallet.local_spends.lock().unwrap().transaction(txid).unwrap();
	node.release_local_spend(txid).unwrap();
	assert_spend_released(&node, &tx);
	// The reservation row write passes; the broadcast-ready write fails.
	let (entered, proceed) = store.pause_local_spend_write_after(1);
	proceed.send(()).unwrap();
	let result = {
		let mut wallet = node.wallet.inner.lock().unwrap();
		node.wallet.record_outgoing_transaction(&mut wallet, &tx, local_spends::SpendKind::Onchain)
	};
	entered.try_recv().expect("the ready write must be reached");
	assert!(result.is_err(), "the failed ready write fails the re-reservation");
	assert_spend_released(&node, &tx);
	assert!(node.tx_broadcaster.local_spend_cancelled(txid), "the permit stays cancelled");
	use crate::tx_broadcaster::SpendSubmission;
	assert!(!node.tx_broadcaster.submission_allowed(txid));
}

/// A spend that is final on chain cannot be released any more. Its permit is
/// dropped instead of being kept for the life of the process.
#[test]
fn finality_drops_the_spend_permit() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let txid = send(&node.wallet);
	assert!(node.tx_broadcaster.tracks_local_spend(txid));
	let signed = node.wallet.local_spends.lock().unwrap().transaction(txid).unwrap();
	let mut block = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
	block.header.prev_blockhash = node.wallet.current_best_block().block_hash;
	block.txdata = vec![signed];
	node.wallet.block_connected(&block, 2);
	assert!(node.tx_broadcaster.tracks_local_spend(txid), "a shallow confirmation keeps it");
	advance_confirmations(&node.wallet, true, ANTI_REORG_DELAY + 1);
	assert!(node.local_spend_reservations().iter().all(|row| row.txid != txid));
	assert!(!node.tx_broadcaster.tracks_local_spend(txid));
}

/// A released transaction is reserved again and the BDK write fails, and so
/// does the eviction write of the rollback. No reservation is left, so the
/// permit must stay cancelled: a queued retry of the same transaction must
/// not be offered with its inputs free.
#[test]
fn failed_re_reservation_with_a_failed_rollback_keeps_the_permit_cancelled() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let txid = send(&node.wallet);
	let tx = node.wallet.local_spends.lock().unwrap().transaction(txid).unwrap();
	age_reservation(&node, txid, local_spends::now() - local_spends::ABSENCE_WINDOW_SECS - 1, None);
	node.reconcile_local_spend(txid, false).unwrap();
	assert!(node.tx_broadcaster.local_spend_cancelled(txid));
	// An uninitialized BDK persister fails every write; the reservation
	// store keeps working.
	let store = node.wallet.persister.lock().unwrap().kv_store.clone();
	let replacement = KVStoreWalletPersister::new(store.clone(), node.logger.clone());
	let original = std::mem::replace(&mut *node.wallet.persister.lock().unwrap(), replacement);
	let result = {
		let mut wallet = node.wallet.inner.lock().unwrap();
		node.wallet.record_outgoing_transaction(&mut wallet, &tx, local_spends::SpendKind::Onchain)
	};
	*node.wallet.persister.lock().unwrap() = original;
	assert_eq!(result, Err(Error::PersistenceFailed));
	assert!(
		node.local_spend_reservations().iter().all(|row| row.txid != txid),
		"a never-broadcast re-reservation does not pin its inputs"
	);
	assert!(KVStoreSync::read(&*store, "bitsov_local_spends", "", &txid.to_string()).is_err());
	assert!(
		node.tx_broadcaster.local_spend_cancelled(txid),
		"with no reservation left, retries of the transaction stay stopped"
	);
	use crate::tx_broadcaster::SpendSubmission;
	assert!(!node.tx_broadcaster.submission_allowed(txid));
	// The new sighting never became durable, so neither view keeps the
	// transaction: the inputs are free, in memory and after a restart.
	assert_spend_released(&node, &tx);
	assert_inputs_not_held(&node, &tx);
	drop(node);
	let restarted = self::node(dir.path());
	assert_spend_released(&restarted, &tx);
	assert_inputs_not_held(&restarted, &tx);
	assert_inputs_selected(&restarted, &tx);
}

#[track_caller]
fn assert_inputs_not_held(node: &crate::Node, tx: &Transaction) {
	let unavailable = node.wallet.local_spends.lock().unwrap().unavailable();
	for input in &tx.input {
		assert!(
			!unavailable.contains(&input.previous_output),
			"no reservation may hold the inputs of a released spend"
		);
	}
}

/// Coin selection that needs every wallet coin takes the spend's inputs.
#[track_caller]
fn assert_inputs_selected(node: &crate::Node, tx: &Transaction) {
	let key = bitcoin::secp256k1::PublicKey::from_secret_key(
		&Secp256k1::new(),
		&SecretKey::from_slice(&[9; 32]).unwrap(),
	);
	let script =
		bitcoin::Address::p2wpkh(&bitcoin::CompressedPublicKey(key), bitcoin::Network::Regtest)
			.script_pubkey();
	let selected = node
		.wallet
		.create_funding_transaction(
			script,
			Amount::from_sat(250_000),
			ConfirmationTarget::ChannelFunding,
			LockTime::ZERO,
		)
		.expect("both coins must be selectable");
	for input in &tx.input {
		assert!(
			selected.input.iter().any(|used| used.previous_output == input.previous_output),
			"the released spend's inputs must be selectable again"
		);
	}
}

/// Reserves `tx` again. The reservation row and the BDK write succeed, the
/// broadcast-ready write fails, and every BDK write after that fails too, so
/// the rollback's eviction is not persisted. BDK writes stay failing.
fn re_reserve_with_a_failed_rollback_eviction(
	node: &crate::Node, store: &LocalSpendFaultStore, tx: &Transaction,
) -> Result<(), Error> {
	let (entered, proceed) = store.pause_local_spend_write_after(1);
	let result = std::thread::scope(|scope| {
		let record = scope.spawn(|| {
			let mut wallet = node.wallet.inner.lock().unwrap();
			node.wallet.record_outgoing_transaction(&mut wallet, tx, local_spends::SpendKind::Onchain)
		});
		entered
			.recv_timeout(std::time::Duration::from_secs(5))
			.expect("the ready write must be reached");
		store.fail_bdk_persistence(true);
		proceed.send(()).unwrap();
		record.join().unwrap()
	});
	assert!(store.failed_bdk_writes.load(Ordering::SeqCst) >= 1, "the eviction write must fail");
	result
}

/// A released spend is reserved again. The new sighting reaches BDK on disk,
/// then the ready write fails and so does the rollback's eviction write. The
/// node stops before any later write. After the reload, BDK and the
/// reservations must agree: a transaction BDK still counts as spending the
/// inputs keeps its reservation, is not offered to the broadcaster, and an
/// owner release still frees it.
#[test]
fn reload_after_a_failed_rollback_eviction_keeps_wallet_and_reservation_in_step() {
	let dir = tempfile::tempdir().unwrap();
	let store = Arc::new(LocalSpendFaultStore::new());
	let tx = {
		let node = fault_node(dir.path(), &store);
		fund(&node.wallet);
		let txid = send(&node.wallet);
		let tx = node.wallet.local_spends.lock().unwrap().transaction(txid).unwrap();
		node.release_local_spend(txid).unwrap();
		assert_spend_released(&node, &tx);
		let result = re_reserve_with_a_failed_rollback_eviction(&node, &store, &tx);
		assert!(result.is_err(), "the failed ready write fails the re-reservation");
		assert!(node.tx_broadcaster.local_spend_cancelled(txid), "the permit stays cancelled");
		tx
	};
	store.fail_bdk_persistence(false);
	let node = fault_node(dir.path(), &store);
	let txid = tx.compute_txid();
	let canonical =
		node.wallet.inner.lock().unwrap().transactions().any(|t| t.tx_node.txid == txid);
	assert!(canonical, "the new sighting was durable and the eviction was not");
	assert!(
		node.local_spend_reservations().iter().any(|row| row.txid == txid),
		"a transaction BDK counts as spending the inputs must keep its reservation"
	);
	assert!(
		!node.wallet.rebroadcast_local_spend(txid, local_spends::now()).unwrap(),
		"a reservation that never became broadcast-ready is not offered"
	);
	let unavailable = node.wallet.local_spends.lock().unwrap().unavailable();
	assert!(tx.input.iter().all(|input| unavailable.contains(&input.previous_output)));
	node.release_local_spend(txid).unwrap();
	assert_spend_released(&node, &tx);
	assert_inputs_selected(&node, &tx);
}

/// An owner released a spend a moment ago and a retry of it is still queued.
/// The identical transaction is reserved again: the row and the BDK write
/// succeed, the ready write fails, and the rollback's eviction write fails
/// too. The queued retry must not start at any point of that rollback, so
/// its permit must not allow submissions again, not even briefly. Whenever
/// it does, the broadcast worker gets the chance to run the queued retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_retry_cannot_start_inside_a_failed_rollback_after_an_owner_release() {
	let dir = tempfile::tempdir().unwrap();
	let store = Arc::new(LocalSpendFaultStore::new());
	let node = Arc::new(fault_core_node(dir.path(), &store));
	let stand = Arc::new(CountBroadcast { posts: Mutex::new(Vec::new()) });
	node.chain_source.set_broadcast_stand_in(
		Arc::clone(&stand) as Arc<dyn crate::chain::BroadcastStandIn>,
	);
	fund(&node.wallet);
	// No worker runs yet, so the send's broadcast stays queued.
	let txid = send(&node.wallet);
	let tx = node.wallet.local_spends.lock().unwrap().transaction(txid).unwrap();
	node.release_local_spend(txid).unwrap();
	assert!(node.tx_broadcaster.local_spend_cancelled(txid));
	type Worker = (tokio::sync::watch::Sender<()>, tokio::task::JoinHandle<()>);
	let worker: Arc<Mutex<Option<Worker>>> = Arc::new(Mutex::new(None));
	let reopened = Arc::new(AtomicUsize::new(0));
	{
		let runtime = tokio::runtime::Handle::current();
		let probe_node = Arc::downgrade(&node);
		let probe_stand = Arc::clone(&stand);
		let probe_worker = Arc::clone(&worker);
		let probe_reopened = Arc::clone(&reopened);
		node.tx_broadcaster.set_reopen_probe(Some(Arc::new(move |reopened_txid| {
			if reopened_txid != txid {
				return;
			}
			probe_reopened.fetch_add(1, Ordering::SeqCst);
			let Some(node) = probe_node.upgrade() else { return };
			{
				let mut slot = probe_worker.lock().unwrap();
				if slot.is_none() {
					let _context = runtime.enter();
					*slot = Some(start_broadcast_worker(&node));
				}
			}
			let started = std::time::Instant::now();
			while started.elapsed() < std::time::Duration::from_secs(2)
				&& !probe_stand.posts.lock().unwrap().contains(&txid)
			{
				std::thread::sleep(std::time::Duration::from_millis(10));
			}
		})));
	}
	let recording = Arc::clone(&node);
	let recording_store = Arc::clone(&store);
	let recording_tx = tx.clone();
	let record = std::thread::spawn(move || {
		re_reserve_with_a_failed_rollback_eviction(&recording, &recording_store, &recording_tx)
	});
	while !record.is_finished() {
		tokio::time::sleep(Duration::from_millis(10)).await;
	}
	let result = record.join().unwrap();
	node.tx_broadcaster.set_reopen_probe(None);
	assert!(result.is_err(), "the failed ready write fails the re-reservation");
	// The rollback is over. Give a worker time to run anything still queued.
	let running = worker.lock().unwrap().take();
	let (stop, handle) = match running {
		Some(running) => running,
		None => start_broadcast_worker(&node),
	};
	tokio::time::sleep(Duration::from_millis(300)).await;
	stop.send(()).unwrap();
	handle.await.unwrap();
	assert!(
		!stand.posts.lock().unwrap().contains(&txid),
		"a queued retry of a released spend ran during the rollback"
	);
	assert_eq!(reopened.load(Ordering::SeqCst), 0, "the rollback reopened the permit");
	assert!(node.tx_broadcaster.local_spend_cancelled(txid), "the permit stays cancelled");
	use crate::tx_broadcaster::SpendSubmission;
	assert!(!node.tx_broadcaster.submission_allowed(txid));
}

/// A failed rollback kept a reservation that never became broadcast-ready,
/// and a retry queued for the earlier, released reservation of the same
/// txid is still waiting. An owner release of the kept reservation whose
/// eviction fails again must not let that retry run: the reservation was
/// never broadcast-ready, so nothing may submit it. A later release whose
/// eviction sticks frees the inputs without a broadcast either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_release_of_a_retained_unready_reservation_keeps_queued_retries_stopped() {
	let dir = tempfile::tempdir().unwrap();
	let store = Arc::new(LocalSpendFaultStore::new());
	let node = Arc::new(fault_core_node(dir.path(), &store));
	let stand = Arc::new(CountBroadcast { posts: Mutex::new(Vec::new()) });
	node.chain_source.set_broadcast_stand_in(
		Arc::clone(&stand) as Arc<dyn crate::chain::BroadcastStandIn>,
	);
	fund(&node.wallet);
	// No worker runs yet, so the send's broadcast stays queued.
	let txid = send(&node.wallet);
	let tx = node.wallet.local_spends.lock().unwrap().transaction(txid).unwrap();
	node.release_local_spend(txid).unwrap();
	assert_spend_released(&node, &tx);
	let recording = Arc::clone(&node);
	let recording_store = Arc::clone(&store);
	let recording_tx = tx.clone();
	let result = tokio::task::spawn_blocking(move || {
		re_reserve_with_a_failed_rollback_eviction(&recording, &recording_store, &recording_tx)
	})
	.await
	.unwrap();
	assert!(result.is_err(), "the failed ready write fails the re-reservation");
	assert!(
		node.local_spend_reservations().iter().any(|row| row.txid == txid),
		"the rollback keeps the reservation BDK still counts"
	);
	// BDK writes still fail, so the owner release cannot persist its eviction.
	assert!(node.release_local_spend(txid).is_err(), "the eviction write fails");
	assert!(
		node.local_spend_reservations().iter().any(|row| row.txid == txid),
		"a release whose eviction failed keeps the reservation"
	);
	assert!(
		node.tx_broadcaster.local_spend_cancelled(txid),
		"a reservation that never became broadcast-ready stays stopped"
	);
	use crate::tx_broadcaster::SpendSubmission;
	assert!(!node.tx_broadcaster.submission_allowed(txid));
	let (stop, handle) = start_broadcast_worker(&node);
	tokio::time::sleep(Duration::from_millis(300)).await;
	stop.send(()).unwrap();
	handle.await.unwrap();
	assert!(
		!stand.posts.lock().unwrap().contains(&txid),
		"a queued retry ran for a reservation that was never broadcast-ready"
	);
	// The store recovers. The next owner release frees the inputs, still
	// without a broadcast.
	store.fail_bdk_persistence(false);
	node.release_local_spend(txid).unwrap();
	assert_spend_released(&node, &tx);
	let (stop, handle) = start_broadcast_worker(&node);
	tokio::time::sleep(Duration::from_millis(300)).await;
	stop.send(()).unwrap();
	handle.await.unwrap();
	assert!(!stand.posts.lock().unwrap().contains(&txid), "a released spend was broadcast");
	assert_inputs_selected(&node, &tx);
}

/// Two spends become final in the same pass and the second removal fails.
/// The first reservation is already gone, so its permit must be dropped too.
#[test]
fn a_failed_removal_still_drops_permits_of_spends_already_finalized() {
	let dir = tempfile::tempdir().unwrap();
	let store = Arc::new(LocalSpendFaultStore::new());
	let node = fault_node(dir.path(), &store);
	fund(&node.wallet);
	let first = send(&node.wallet);
	let second = send(&node.wallet);
	let txs: Vec<_> = [first, second]
		.iter()
		.map(|txid| node.wallet.local_spends.lock().unwrap().transaction(*txid).unwrap())
		.collect();
	let mut block = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
	block.header.prev_blockhash = node.wallet.current_best_block().block_hash;
	block.txdata = txs;
	node.wallet.block_connected(&block, 2);
	advance_confirmations(&node.wallet, true, ANTI_REORG_DELAY);
	assert_eq!(node.local_spend_reservations().len(), 2);
	store.fail_local_spend_removes_after(1);
	let mut final_block = block.clone();
	final_block.header.prev_blockhash = node.wallet.current_best_block().block_hash;
	final_block.txdata.clear();
	node.wallet.block_connected(&final_block, ANTI_REORG_DELAY + 1);
	assert_eq!(store.failed_removes.load(Ordering::SeqCst), 1, "the second removal must fail");
	let left: Vec<_> = node.local_spend_reservations().iter().map(|row| row.txid).collect();
	assert_eq!(left.len(), 1, "one reservation was removed before the failure");
	for txid in [first, second] {
		assert_eq!(
			node.tx_broadcaster.tracks_local_spend(txid),
			left.contains(&txid),
			"a removed reservation keeps no permit; a kept one keeps its permit"
		);
	}
}

/// A confirmed on-chain send is inside the rebroadcast window, so the
/// confirmed-input guard is what keeps it off the broadcaster. A funding
/// reservation is excluded before that guard runs. The node is restarted so
/// the original send's backoff cannot hide a missing guard either.
#[tokio::test]
async fn confirmed_spend_of_the_same_inputs_is_not_offered_again() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let txid = send(&node.wallet);
	let signed = node
		.wallet
		.inner
		.lock()
		.unwrap()
		.transactions()
		.find(|tx| tx.tx_node.txid == txid)
		.unwrap()
		.tx_node
		.tx
		.as_ref()
		.clone();
	drop(node);
	let node = self::node(dir.path());
	let mut block = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
	block.header.prev_blockhash = node.wallet.current_best_block().block_hash;
	block.txdata = vec![signed];
	node.wallet.block_connected(&block, 2);
	assert!(
		node.wallet.inner.lock().unwrap().transactions().any(|tx| {
			tx.tx_node.txid == txid && tx.chain_position.is_confirmed()
		}),
		"the on-chain send must be confirmed before the absence lookup"
	);
	node.reconcile_local_spend(txid, false).unwrap();
	assert!(node.local_spend_reservations().iter().any(|r| r.txid == txid));
	let mut queue = node.tx_broadcaster.get_broadcast_queue().await;
	assert!(queue.try_recv().is_err(), "a confirmed spend of these inputs must not be broadcast again");
}

#[test]
fn seen_spend_stays_reserved_on_restart_until_the_day_window() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path());
    fund(&node.wallet);
    let txid = send(&node.wallet);
    let now = local_spends::now();
    age_reservation(&node, txid, now - 86_400 * 2, Some(now - 60));
    drop(node);
    let node = self::node(dir.path());
    node.reconcile_local_spend(txid, false).unwrap();
    assert!(
        node.local_spend_reservations().iter().any(|r| r.txid == txid),
        "a spend the chain source has seen must survive restart until the day-long absence window"
    );
}

#[test]
fn stranded_send_released_after_window_and_restart_reconciliation() {
	for restart in [false, true] {
		let dir = tempfile::tempdir().unwrap();
		let mut node = node(dir.path());
		fund(&node.wallet);
		let txid = send(&node.wallet);
		let _other = funding(&node.wallet, 3);
		let now = local_spends::now();
		age_reservation(&node, txid, now - 86_401, None);
		if restart {
			drop(node);
			node = self::node(dir.path());
		}
		// A mere restart/old age is insufficient: an actual successful absence
		// lookup is required, so source outages cannot unlock uncertain spends.
		assert!(small_funding(&node.wallet).is_err());
		node.reconcile_local_spend(txid, false).unwrap();
		assert!(node.local_spend_reservations().iter().all(|r| r.txid != txid));
		let next = funding(&node.wallet, 4);
		assert!(next.input.iter().all(|i| i.previous_output.txid != txid));
		drop(node);
		assert!(self::node(dir.path()).local_spend_reservations().iter().all(|r| r.txid != txid));
	}
}

#[test]
fn recent_sighting_extends_window_and_absence_before_window_retains_inputs() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let txid = send(&node.wallet);
	let now = local_spends::now();
	age_reservation(&node, txid, now - 172_800, Some(now - 60));
	node.reconcile_local_spend(txid, false).unwrap();
	assert!(node.local_spend_reservations().iter().any(|r| r.txid == txid));
	node.reconcile_local_spend(txid, true).unwrap();
	assert!(
		node.local_spend_reservations()
			.iter()
			.find(|r| r.txid == txid)
			.unwrap()
			.last_seen_at
			.unwrap() >= now
	);
}

#[test]
fn owner_release_recycles_only_requested_reservation_and_survives_restart() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let first = funding(&node.wallet, 2);
	let second = funding(&node.wallet, 3);
	node.release_local_spend(first.compute_txid()).unwrap();
	node.release_local_spend(first.compute_txid()).unwrap();
	drop(node);
	let node = self::node(dir.path());
	assert_eq!(node.local_spend_reservations().len(), 1);
	assert_eq!(node.local_spend_reservations()[0].txid, second.compute_txid());
	assert_eq!(funding(&node.wallet, 4).input[0].previous_output, first.input[0].previous_output);
}

#[test]
fn legacy_reservation_age_is_migrated_once_and_finality_removes_record() {
	use lightning::util::persist::KVStoreSync;
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let tx = funding(&node.wallet, 2);
	let store = node.wallet.persister.lock().unwrap().kv_store.clone();
	let mut legacy = vec![0, 0];
	legacy.extend(bitcoin::consensus::serialize(&tx));
	KVStoreSync::write(&*store, "bitsov_local_spends", "", &tx.compute_txid().to_string(), legacy)
		.unwrap();
	drop(node);
	let node = self::node(dir.path());
	let created = node.local_spend_reservations()[0].created_at;
	assert!(created > 0);
	drop(node);
	let node = self::node(dir.path());
	assert_eq!(node.local_spend_reservations()[0].created_at, created);
	let mut block = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
	block.header.prev_blockhash = node.wallet.current_best_block().block_hash;
	block.txdata = vec![tx];
	node.wallet.block_connected(&block, 2);
	assert_eq!(node.local_spend_reservations().len(), 1);
	advance_confirmations(&node.wallet, true, ANTI_REORG_DELAY + 1);
	assert!(node.local_spend_reservations().is_empty());
}

#[test]
fn owner_release_keeps_retry_record_if_bdk_eviction_persist_fails() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let first = funding(&node.wallet, 2);
	funding(&node.wallet, 3);
	let store = node.wallet.persister.lock().unwrap().kv_store.clone();
	*node.wallet.persister.lock().unwrap() =
		KVStoreWalletPersister::new(store, node.logger.clone());
	assert!(node.release_local_spend(first.compute_txid()).is_err());
	drop(node);
	let node = self::node(dir.path());
	assert!(node.local_spend_reservations().iter().any(|r| r.txid == first.compute_txid()));
	assert!(small_funding(&node.wallet).is_err());
	node.release_local_spend(first.compute_txid()).unwrap();
	assert_eq!(funding(&node.wallet, 4).input[0].previous_output, first.input[0].previous_output);
}

#[tokio::test(start_paused = true)]
async fn signed_pending_funding_keeps_rebroadcasting_with_bounded_backoff() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let tx = funding(&node.wallet, 2);
	assert!(tx.input.iter().all(|input| !input.witness.is_empty()));
	let mut queue = node.tx_broadcaster.get_broadcast_queue().await;
	node.tx_broadcaster.broadcast_transactions(&[&tx]);
	assert_eq!(queue.try_recv().unwrap(), vec![tx.clone()]);
	node.tx_broadcaster.broadcast_completed(&[tx.compute_txid()]);
	for delay in [30, 60, 120, 240, 300, 300] {
		tokio::time::advance(std::time::Duration::from_secs(delay - 1)).await;
		node.tx_broadcaster.broadcast_transactions(&[&tx]);
		assert!(queue.try_recv().is_err());
		tokio::time::advance(std::time::Duration::from_secs(1)).await;
		node.tx_broadcaster.broadcast_transactions(&[&tx]);
		assert_eq!(queue.try_recv().unwrap(), vec![tx.clone()]);
		node.tx_broadcaster.broadcast_completed(&[tx.compute_txid()]);
	}
	// Scheduling never releases wallet ownership or treats a refusal as settlement.
	assert!(node
		.local_spend_reservations()
		.iter()
		.any(|reservation| reservation.txid == tx.compute_txid()));
}

#[test]
fn funding_policy_survives_restart_and_cache_increase_with_hard_cap() {
	use crate::funding::{FundingPolicy, FundingPriority};
	let dir = tempfile::tempdir().unwrap();
	let id = crate::funding::new_policy_channel_id();
	{
		let node = node(dir.path());
		fund(&node.wallet);
		let policy =
			FundingPolicy::new(FundingPriority::Fast, FeeRate::from_sat_per_kwu(1250), Some(1))
				.unwrap();
		crate::funding::save(node.kv_store.as_ref(), id, &policy).unwrap();
	}
	let node = node(dir.path());
	node.fee_estimator.set_test_fee_rate_cache(std::collections::HashMap::from([(
		ConfirmationTarget::OnchainPayment,
		FeeRate::from_sat_per_kwu(25000),
	)]));
	let script = node.wallet.get_new_address().unwrap().script_pubkey();
	let err = node
		.wallet
		.create_channel_funding_transaction(
			script.clone(),
			Amount::from_sat(80_000),
			id,
			LockTime::ZERO,
		)
		.unwrap_err();
	assert_eq!(err, Error::FundingFeeCapExceeded);
	assert!(node.wallet.local_spends.lock().unwrap().reservations().is_empty());
	let mut policy = crate::funding::load(node.kv_store.as_ref(), id).unwrap().unwrap();
	assert_eq!(policy.fee_rate.to_sat_per_kwu(), 1250);
	policy.max_fee_sats = Some(2000);
	crate::funding::save(node.kv_store.as_ref(), id, &policy).unwrap();
	let tx = node
		.wallet
		.create_channel_funding_transaction(script, Amount::from_sat(80_000), id, LockTime::ZERO)
		.unwrap();
	let wallet = node.wallet.inner.lock().unwrap();
	let fee = wallet.calculate_fee(&tx).unwrap().to_sat();
	assert!(fee <= 2000);
	assert!(fee * 4 >= tx.weight().to_wu() * 5, "fee={fee}, weight={}", tx.weight());
	assert!(fee < tx.vsize() as u64 * 6);
}

#[test]
fn missing_or_corrupt_funding_policy_never_falls_back() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let id = crate::funding::new_policy_channel_id();
	let script = node.wallet.get_new_address().unwrap().script_pubkey();
	assert!(node
		.wallet
		.create_channel_funding_transaction(
			script.clone(),
			Amount::from_sat(80_000),
			id,
			LockTime::ZERO
		)
		.is_err());
	lightning::util::persist::KVStoreSync::write(
		node.kv_store.as_ref(),
		"bitsov_funding",
		"",
		&id.to_string(),
		vec![1, 2],
	)
	.unwrap();
	assert!(node
		.wallet
		.create_channel_funding_transaction(script, Amount::from_sat(80_000), id, LockTime::ZERO)
		.is_err());
}

#[test]
fn funding_absolute_cap_accepts_exact_fee_and_refuses_one_sat_less() {
	use crate::funding::{FundingPolicy, FundingPriority};
	let build = |cap| {
		let dir = tempfile::tempdir().unwrap();
		let node = node(dir.path());
		fund(&node.wallet);
		let id = crate::funding::new_policy_channel_id();
		let policy =
			FundingPolicy::new(FundingPriority::Normal, FeeRate::from_sat_per_kwu(1250), cap)
				.unwrap();
		crate::funding::save(node.kv_store.as_ref(), id, &policy).unwrap();
		let script = node.wallet.get_new_address().unwrap().script_pubkey();
		let next_change = || {
			let mut wallet = node.wallet.inner.lock().unwrap();
			wallet.next_unused_address(KeychainKind::Internal).index
		};
		let free_change = next_change();
		let result = node.wallet.create_channel_funding_transaction(
			script,
			Amount::from_sat(80_000),
			id,
			LockTime::ZERO,
		);
		match result {
			Ok(tx) => Ok(node.wallet.inner.lock().unwrap().calculate_fee(&tx).unwrap().to_sat()),
			Err(error) => {
				assert!(node.wallet.local_spends.lock().unwrap().reservations().is_empty());
				// A restore finds change by a gap, so a refused build may not use one up.
				assert_eq!(next_change(), free_change, "its change address is free again");
				Err(error)
			}
		}
	};
	let fee = build(None).unwrap();
	assert_eq!(build(Some(fee)), Ok(fee));
	assert_eq!(build(Some(fee - 1)), Err(Error::FundingFeeCapExceeded));
}

/// The fee shown and checked before the peer is dialed is the fee of the transaction
/// built afterwards, also when one coin is enough but two would do.
#[test]
fn the_early_funding_fee_is_the_fee_of_the_transaction_built() {
	use crate::funding::{FundingPolicy, FundingPriority};
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund_coins(&node.wallet, &[49_000, 150_000]);
	let rate = FeeRate::from_sat_per_kwu(2_500);
	let shown: std::collections::BTreeSet<u64> =
		(0..40).map(|_| node.wallet.funding_fee_sats(100_000, rate).unwrap()).collect();
	assert_eq!(shown.len(), 1, "one wallet, one rate, one fee: {shown:?}");
	let fee = *shown.first().unwrap();

	let id = crate::funding::new_policy_channel_id();
	let policy = FundingPolicy::new(FundingPriority::Normal, rate, Some(fee)).unwrap();
	crate::funding::save(node.kv_store.as_ref(), id, &policy).unwrap();
	let script = ScriptBuf::new().to_p2wsh();
	let tx = node
		.wallet
		.create_channel_funding_transaction(script, Amount::from_sat(100_000), id, LockTime::ZERO)
		.expect("the fee just shown is accepted");
	assert_eq!(node.wallet.inner.lock().unwrap().calculate_fee(&tx).unwrap().to_sat(), fee);
}

/// An unconfirmed transaction that spends a coin from outside the wallet.
fn receive_unconfirmed(wallet: &Wallet, keychain: KeychainKind, sats: u64, seed: u8) -> OutPoint {
	let mut wallet = wallet.inner.lock().unwrap();
	let script_pubkey = wallet.reveal_next_address(keychain).script_pubkey();
	let tx = Transaction {
		version: bitcoin::transaction::Version::TWO,
		lock_time: LockTime::ZERO,
		input: vec![TxIn {
			previous_output: OutPoint { txid: Txid::from_byte_array([seed; 32]), vout: 0 },
			..Default::default()
		}],
		output: vec![TxOut { value: Amount::from_sat(sats), script_pubkey }],
	};
	let coin = OutPoint { txid: tx.compute_txid(), vout: 0 };
	wallet.apply_unconfirmed_txs([(tx, 1)]);
	coin
}

/// Fund a channel as an open does: with the fee shown before the peer is dialed as limit.
fn fund_channel(wallet: &Wallet, amount: u64) -> Result<Transaction, Error> {
	let rate = FeeRate::from_sat_per_kwu(2_500);
	let shown = wallet.funding_fee_sats(amount, rate)?;
	let tx = wallet.create_funding_with_policy(
		ScriptBuf::new().to_p2wsh(),
		Amount::from_sat(amount),
		rate,
		Some(shown),
		LockTime::ZERO,
	)?;
	let fee = wallet.inner.lock().unwrap().calculate_fee(&tx).unwrap().to_sat();
	assert_eq!(fee, shown, "the fee shown is the fee built");
	Ok(tx)
}

fn spends_from(tx: &Transaction, parent: Txid) -> bool {
	tx.input.iter().any(|input| input.previous_output.txid == parent)
}

/// A deposit from someone else that is not confirmed is not in the balance a channel open
/// is checked against, so the funding does not spend it either, although it is the largest
/// coin: its sender can still replace it. The change of our own funding is in both.
#[test]
fn a_channel_is_not_funded_from_an_unconfirmed_deposit() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund_coins(&node.wallet, &[150_000]);
	receive_unconfirmed(&node.wallet, KeychainKind::External, 2_000_000, 43);
	assert_eq!(node.wallet.get_spendable_amount_sats(0).unwrap(), 150_000);
	assert!(fund_channel(&node.wallet, 200_000).is_err(), "more than the balance counts");

	let first = fund_channel(&node.wallet, 50_000).unwrap();
	node.transaction_broadcast_verified(first.compute_txid()).unwrap();
	let second = fund_channel(&node.wallet, 40_000).expect("the change of our own funding");
	assert!(second.input.len() == 1 && spends_from(&second, first.compute_txid()));
	// And the change of that one, two of our own transactions deep.
	node.transaction_broadcast_verified(second.compute_txid()).unwrap();
	let third = fund_channel(&node.wallet, 20_000).expect("the change of the change");
	assert!(spends_from(&third, second.compute_txid()));
}

/// The change of a close's fee child is ours, but the close can need a new child at a
/// higher fee, and that one spends the same coins again. A channel is not funded on it.
#[test]
fn a_channel_is_not_funded_from_the_change_of_a_close_fee_child() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let psbt = bump_psbt(&node.wallet);
	let child = node.wallet.sign_psbt_inner(psbt.clone()).unwrap();
	node.transaction_broadcast_verified(child.compute_txid()).unwrap();
	assert!(node.wallet.get_spendable_amount_sats(0).unwrap() > 200_000, "the balance counts it");

	assert!(fund_channel(&node.wallet, 170_000).is_err(), "more than the confirmed coin");
	let funding = fund_channel(&node.wallet, 100_000).unwrap();
	assert!(!spends_from(&funding, child.compute_txid()), "funded on the child's change");
	let mut replacement = psbt;
	replacement.unsigned_tx.output[0].value -= Amount::from_sat(500);
	let replacement = node.wallet.sign_psbt_inner(replacement).unwrap();
	assert_eq!(replacement.input[1].previous_output, child.input[1].previous_output);
	assert_distinct_inputs(&replacement, &funding);
}

/// The sweep of a closed channel pays to one of our change addresses, and is built again at
/// a new block. A channel is funded on it only once it is confirmed.
#[test]
fn a_channel_is_not_funded_from_an_unconfirmed_sweep() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund_coins(&node.wallet, &[150_000]);
	let sweep = receive_unconfirmed(&node.wallet, KeychainKind::Internal, 300_000, 44);
	assert_eq!(node.wallet.get_spendable_amount_sats(0).unwrap(), 450_000);
	assert!(fund_channel(&node.wallet, 200_000).is_err(), "more than the confirmed coin");
	assert!(!spends_from(&fund_channel(&node.wallet, 100_000).unwrap(), sweep.txid));
}

/// The change of our own send, when that send spent an unconfirmed deposit, goes with the
/// deposit.
#[test]
fn a_channel_is_not_funded_from_the_change_of_a_spent_unconfirmed_deposit() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund_coins(&node.wallet, &[90_000]);
	let deposit = receive_unconfirmed(&node.wallet, KeychainKind::External, 2_000_000, 45);
	// A send picks its coins at random. This is the one that picked the deposit.
	let sent = {
		let mut wallet = node.wallet.inner.lock().unwrap();
		let mut builder = wallet.build_tx();
		builder.add_utxo(deposit).unwrap().manually_selected_only();
		builder.add_recipient(ScriptBuf::new().to_p2wsh(), Amount::from_sat(80_000));
		let mut psbt = builder.finish().unwrap();
		wallet.sign(&mut psbt, SignOptions::default()).unwrap();
		let tx = psbt.extract_tx().unwrap();
		node.wallet
			.record_outgoing_transaction(&mut wallet, &tx, local_spends::SpendKind::Onchain)
			.unwrap();
		tx.compute_txid()
	};
	node.transaction_broadcast_verified(sent).unwrap();
	assert!(node.wallet.get_spendable_amount_sats(0).unwrap() > 1_000_000, "the balance counts it");
	assert!(fund_channel(&node.wallet, 100_000).is_err(), "funded on an unconfirmed deposit");
}

#[test]
fn funding_quotes_and_channel_policies_are_independent() {
	use crate::funding::FundingPriority;
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	node.fee_estimator.set_test_fee_rate_cache(std::collections::HashMap::from([
		(ConfirmationTarget::ChannelFunding, FeeRate::from_sat_per_kwu(1254)),
		(ConfirmationTarget::OnchainPayment, FeeRate::from_sat_per_kwu(3000)),
	]));
	let normal = node.funding_fee_quote(FundingPriority::Normal, Some(2000)).unwrap();
	let fast = node.funding_fee_quote(FundingPriority::Fast, Some(4000)).unwrap();
	assert_eq!(normal.estimated_fee_rate_sat_per_kwu(), 1254);
	assert_eq!(fast.estimated_fee_rate_sat_per_kwu(), 3000);
	let normal_id = crate::funding::new_policy_channel_id();
	let fast_id = crate::funding::new_policy_channel_id();
	crate::funding::save(node.kv_store.as_ref(), normal_id, &normal).unwrap();
	crate::funding::save(node.kv_store.as_ref(), fast_id, &fast).unwrap();
	let normal_script = node.wallet.get_new_address().unwrap().script_pubkey();
	let fast_script = node.wallet.get_new_address().unwrap().script_pubkey();
	let a = node
		.wallet
		.create_channel_funding_transaction(
			normal_script,
			Amount::from_sat(80_000),
			normal_id,
			LockTime::ZERO,
		)
		.unwrap();
	let b = node
		.wallet
		.create_channel_funding_transaction(
			fast_script,
			Amount::from_sat(80_000),
			fast_id,
			LockTime::ZERO,
		)
		.unwrap();
	assert_distinct_inputs(&a, &b);
	let wallet = node.wallet.inner.lock().unwrap();
	let a_fee = wallet.calculate_fee(&a).unwrap().to_sat();
	let b_fee = wallet.calculate_fee(&b).unwrap().to_sat();
	assert!(a_fee <= 2000 && b_fee <= 4000);
	assert!(a_fee < b_fee);
}

#[test]
fn funding_failure_reason_survives_restart() {
	let dir = tempfile::tempdir().unwrap();
	let id = crate::funding::new_policy_channel_id();
	{
		let node = node(dir.path());
		assert!(node.channel_funding_failure(crate::UserChannelId(id)).unwrap().is_none());
		node.wallet.record_funding_failure(id, Error::FundingFeeCapExceeded).unwrap();
	}
	let node = node(dir.path());
	let reason = node.channel_funding_failure(crate::UserChannelId(id)).unwrap().unwrap();
	assert_eq!(reason, "funding_fee_cap_exceeded");
}

#[test]
fn funding_failure_is_terminal_across_restart_even_if_wallet_recovers() {
	use crate::funding::{FundingPolicy, FundingPriority};
	let dir = tempfile::tempdir().unwrap();
	let id = crate::funding::new_policy_channel_id();
	{
		let node = node(dir.path());
		let policy =
			FundingPolicy::new(FundingPriority::Normal, FeeRate::from_sat_per_kwu(1250), None)
				.unwrap();
		crate::funding::save(node.kv_store.as_ref(), id, &policy).unwrap();
		// Model a construction failure already reported to the owner. Test the
		// terminal wallet policy, not LDK event persistence (FundingGenerationReady
		// itself is not persisted by this pinned LDK version).
		node.wallet.record_funding_failure(id, Error::InsufficientFunds).unwrap();
	}
	let node = node(dir.path());
	fund(&node.wallet); // wallet can now fund, but the refused opening must not
	let script = node.wallet.get_new_address().unwrap().script_pubkey();
	let result = node.wallet.create_channel_funding_transaction(
		script,
		Amount::from_sat(80_000),
		id,
		LockTime::ZERO,
	);
	assert!(result.is_err(), "a refused opening was funded on a repeated construction attempt");
	assert!(node.wallet.local_spends.lock().unwrap().reservations().is_empty());
	node.wallet.record_funding_failure(id, Error::WalletOperationFailed).unwrap();
	let reason = node.channel_funding_failure(crate::UserChannelId(id)).unwrap().unwrap();
	assert_eq!(reason, Error::InsufficientFunds.to_string(), "retain the first refusal reason");
}

/// Exercise the real Esplora empty-response conversion and legacy BDK funding
/// construction without starting a node, binding sockets, or using real funds.
#[tokio::test]
async fn default_funding_with_empty_non_mainnet_esplora_estimates() {
	#[derive(Debug)]
	struct EmptyEstimates;
	impl esplora_client::r#async::HttpTransport for EmptyEstimates {
		fn execute(
			&self,
			request: reqwest::RequestBuilder,
		) -> std::pin::Pin<
			Box<
				dyn std::future::Future<Output = Result<reqwest::Response, esplora_client::Error>>
					+ Send
					+ '_,
			>,
		> {
			assert_eq!(request.build().unwrap().url().path(), "/fee-estimates");
			Box::pin(async { Ok(http::Response::builder().status(200).body("{}").unwrap().into()) })
		}
	}
	for network in [bitcoin::Network::Regtest, bitcoin::Network::Signet] {
		let dir = tempfile::tempdir().unwrap();
		let mut builder = crate::Builder::new();
		builder.set_network(network);
		builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
		builder.set_chain_source_esplora_with_transport(
			"http://unused.invalid".into(),
			None,
			Arc::new(EmptyEstimates),
		);
		let node = builder.build_with_fs_store().unwrap();
		node.chain_source.update_fee_rate_estimates().await.unwrap();
		assert!(node.funding_fee_quote(crate::funding::FundingPriority::Normal, None).is_err());
		fund(&node.wallet);
		let script = node.wallet.get_new_address().unwrap().script_pubkey();
		let tx = node
			.wallet
			.create_channel_funding_transaction(
				script,
				Amount::from_sat(80_000),
				42,
				LockTime::ZERO,
			)
			.unwrap();
		assert!(tx.input.iter().all(|input| !input.witness.is_empty()));
		assert!(node.local_spend_reservations().iter().any(|r| r.txid == tx.compute_txid()));
	}
}

fn move_home_destination() -> Address {
	let key = bitcoin::secp256k1::PublicKey::from_secret_key(
		&Secp256k1::new(),
		&SecretKey::from_slice(&[91; 32]).unwrap(),
	);
	Address::p2wpkh(&bitcoin::CompressedPublicKey(key), bitcoin::Network::Regtest)
}

#[test]
fn move_home_preview_is_deterministic_and_does_not_reserve_coins() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let destination = move_home_destination();
	let rate = FeeRate::from_sat_per_vb(2).unwrap();
	let (tx, fee) = node.wallet.prepare_move_home(&destination, rate).unwrap();
	let second = node.wallet.prepare_move_home(&destination, rate).unwrap();
	assert_eq!((tx.clone(), fee), second);
	assert_eq!(tx.input.len(), 2);
	assert_eq!(tx.output.len(), 1);
	assert_eq!(tx.output[0].script_pubkey, destination.script_pubkey());
	assert_eq!(tx.output[0].value.to_sat() + fee, 300_000);
	assert!(fee >= (rate * tx.weight()).to_sat());
	assert!(node.local_spend_reservations().is_empty());
	assert_eq!(node.list_balances().total_onchain_balance_sats, 300_000);
}

#[test]
fn move_home_replay_survives_wallet_restart_and_owns_same_inputs() {
	let dir = tempfile::tempdir().unwrap();
	let destination = move_home_destination();
	let (tx, fee) = {
		let node = node(dir.path());
		fund(&node.wallet);
		let (tx, fee) = node
			.wallet
			.prepare_move_home(&destination, FeeRate::from_sat_per_vb(2).unwrap())
			.unwrap();
		node.wallet.replay_move_home(&tx, &destination, fee).unwrap();
		(tx, fee)
	};
	let node = node(dir.path());
	node.wallet.replay_move_home(&tx, &destination, fee).unwrap();
	assert_eq!(node.local_spend_reservations().len(), 1);
	assert_eq!(node.local_spend_reservations()[0].txid, tx.compute_txid());
	assert!(small_funding(&node.wallet).is_err());
	assert_eq!(node.wallet.move_home_confirmations(tx.compute_txid()), 0);
}

#[test]
fn move_home_refuses_wrong_fee_address_and_self_destination() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let destination = move_home_destination();
	let rate = FeeRate::from_sat_per_vb(2).unwrap();
	let own = node.wallet.get_new_address().unwrap();
	assert!(node.wallet.prepare_move_home(&own, rate).is_err());
	let (tx, fee) = node.wallet.prepare_move_home(&destination, rate).unwrap();
	assert!(node.wallet.replay_move_home(&tx, &destination, fee + 1).is_err());
	assert!(node.wallet.replay_move_home(&tx, &own, fee).is_err());
	assert!(node.local_spend_reservations().is_empty());
}

#[test]
fn move_home_refuses_preexisting_spend_reservations() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	fund(&node.wallet);
	let _pending = funding(&node.wallet, 2);
	assert!(node
		.wallet
		.prepare_move_home(&move_home_destination(), FeeRate::from_sat_per_vb(2).unwrap())
		.is_err());
}

#[test]
fn move_home_replay_refuses_conflicted_or_replaced_inputs() {
	for already_replayed in [false, true] {
		for confirmed in [false, true] {
			let dir = tempfile::tempdir().unwrap();
			let node = node(dir.path());
			fund(&node.wallet);
			let destination = move_home_destination();
			let (tx, fee) = node
				.wallet
				.prepare_move_home(&destination, FeeRate::from_sat_per_vb(2).unwrap())
				.unwrap();
			if already_replayed {
				node.wallet
					.replay_move_home(&tx, &destination, fee)
					.unwrap();
			}
			let mut replacement = tx.clone();
			replacement.output[0].value -= Amount::from_sat(1000);
			let replacement_id = replacement.compute_txid();
			assert_eq!(node.move_home_overtaken(&tx), None);
			let mut tx_update = bdk_chain::TxUpdate::default();
			let tip = node.wallet.inner.lock().unwrap().latest_checkpoint();
			let block = bdk_chain::BlockId {
				height: 2,
				hash: bitcoin::BlockHash::from_byte_array([2; 32]),
			};
			if confirmed {
				tx_update.anchors.insert((
					bdk_chain::ConfirmationBlockTime {
						block_id: block,
						confirmation_time: 2,
					},
					replacement.compute_txid(),
				));
			} else {
				tx_update
					.seen_ats
					.insert((replacement.compute_txid(), local_spends::now() + 100));
			}
			tx_update.txs.push(Arc::new(replacement));
			node.wallet
				.apply_update(Update {
					tx_update,
					chain: Some(tip.push(block).unwrap()),
					..Default::default()
				})
				.unwrap();
			assert_eq!(node.wallet.move_home_confirmations(tx.compute_txid()), 0);
			let other = node.move_home_overtaken(&tx);
			assert_eq!(other, Some((replacement_id, u32::from(confirmed))));
			let before = node.local_spend_reservations();
			assert_eq!(
				node.wallet.replay_move_home(&tx, &destination, fee),
				Err(Error::MoveHomeSweepUnavailable),
				"replayed={already_replayed}, confirmed conflict={confirmed}"
			);
			assert_eq!(node.local_spend_reservations().len(), before.len());
			drop(node);
			let restarted = self::node(dir.path());
			assert_eq!(
				restarted.wallet.replay_move_home(&tx, &destination, fee),
				Err(Error::MoveHomeSweepUnavailable)
			);
		}
	}
}

/// A restored wallet on a chain that is long past its coins, as with bitcoind:
/// the only checkpoint above genesis is the tip of the day.
fn restored_tip(wallet: &super::Wallet, height: u32) {
	let mut inner = wallet.inner.lock().unwrap();
	let block = bdk_chain::BlockId { height, hash: block_hash(height) };
	let chain = Some(inner.latest_checkpoint().insert(block));
	inner.apply_update(Update { chain, ..Default::default() }).unwrap();
}
fn block_hash(height: u32) -> bitcoin::BlockHash {
	bitcoin::BlockHash::from_byte_array([height as u8; 32])
}
fn restored_coin(wallet: &super::Wallet, index: u32, height: u32, sats: u64) -> RestoredCoin {
	let script_pubkey = wallet
		.inner
		.lock()
		.unwrap()
		.peek_address(KeychainKind::External, index)
		.address
		.script_pubkey();
	RestoredCoin {
		transaction: Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: LockTime::from_consensus(height),
			input: vec![TxIn {
				previous_output: OutPoint { txid: Txid::from_byte_array([42; 32]), vout: index },
				..Default::default()
			}],
			output: vec![TxOut { value: Amount::from_sat(sats), script_pubkey }],
		},
		height,
		block_hash: block_hash(height),
		block_time: 1,
	}
}

#[test]
fn restored_coins_are_shown_whatever_their_age_and_stay_after_a_restart() {
	let dir = tempfile::tempdir().unwrap();
	{
		let node = node(dir.path());
		restored_tip(&node.wallet, 200);
		assert_eq!(node.list_balances().total_onchain_balance_sats, 0);
		// Index 60 is far past the addresses a fresh wallet watches by itself.
		let mut coins = vec![
			restored_coin(&node.wallet, 0, 7, 100_000),
			restored_coin(&node.wallet, 60, 190, 40_000),
			restored_coin(&node.wallet, 61, 201, 9_000),
		];
		assert_eq!(node.import_restored_coins(&coins, [Some(61), None]).unwrap(), 200);
		assert_eq!(
			node.list_balances().total_onchain_balance_sats,
			140_000,
			"block sync brings what is above the tip, not the import"
		);
		assert_eq!(node.wallet.current_best_block().height, 200, "the tip stays");
		assert_eq!(node.wallet.current_best_block().block_hash, block_hash(200));
		// A second run, or one after a crash, changes nothing.
		assert_eq!(node.import_restored_coins(&coins, [Some(61), None]).unwrap(), 200);
		assert_eq!(node.list_balances().total_onchain_balance_sats, 140_000);
		// A coin that a block the wallet passed unaware has spent: with the
		// spending transaction it goes, without it the wallet would keep it.
		let gone = restored_coin(&node.wallet, 5, 180, 70_000);
		node.import_restored_coins(&[gone.clone()], [Some(61), None]).unwrap();
		assert_eq!(node.list_balances().total_onchain_balance_sats, 210_000);
		let mut spender = restored_coin(&node.wallet, 6, 195, 1);
		spender.transaction.input[0].previous_output =
			OutPoint { txid: gone.transaction.compute_txid(), vout: 0 };
		spender.transaction.output[0].script_pubkey = move_home_destination().script_pubkey();
		node.import_restored_coins(&[spender], [Some(61), None]).unwrap();
		assert_eq!(node.list_balances().total_onchain_balance_sats, 140_000);
		// Emptied or not, an address up to there is not given out again.
		let next = node.onchain_payment().new_address().unwrap();
		let wallet = node.wallet.inner.lock().unwrap();
		assert_eq!(next, wallet.peek_address(KeychainKind::External, 62).address);
		drop(wallet);
		// A block the wallet knows differently: refuse, never lose the tip.
		coins[1].block_hash = block_hash(1);
		assert!(node.import_restored_coins(&coins[1..2], [None, None]).is_err());
		assert_eq!(node.wallet.current_best_block().height, 200);
	}
	let node = node(dir.path());
	assert_eq!(node.list_balances().total_onchain_balance_sats, 140_000);
	let (tx, fee) = node
		.wallet
		.prepare_move_home(&move_home_destination(), FeeRate::from_sat_per_vb(2).unwrap())
		.unwrap();
	assert_eq!(tx.output[0].value.to_sat() + fee, 140_000, "and they can be spent");
}

/// The chain source says `sat_per_vb` for the two targets this wallet pays at.
fn estimates(node: &crate::Node, sat_per_vb: u64) {
    node.fee_estimator.set_test_fee_rate_cache(
        [
            ConfirmationTarget::OnchainPayment,
            ConfirmationTarget::ChannelFunding,
        ]
        .map(|target| (target, FeeRate::from_sat_per_kwu(sat_per_vb * 250)))
        .into_iter()
        .collect(),
    );
}

fn exact(amount_sats: u64) -> OnchainSendAmount {
    OnchainSendAmount::ExactRetainingReserve {
        amount_sats,
        cur_anchor_reserve_sats: 0,
    }
}

/// 5,000 sat/vB is a mistake or a lie. Nothing is signed at it, and the refusal
/// names the rate, the fee and the ceiling.
#[test]
fn an_absurd_estimate_is_never_paid_by_a_send_or_a_channel_open() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path());
    fund_with(&node.wallet, 5_000_000);
    estimates(&node, 5_000);
    let address = node.wallet.get_new_address().unwrap();
    let send = node.wallet.send_to_address(&address, exact(50_000), None);
    let open = small_funding(&node.wallet).map(|tx| tx.compute_txid());
    for (what, result) in [("send", send), ("open", open)] {
        let refusal = result.map_or_else(|error| error.to_string(), |_| "signed".into());
        assert_eq!(
			refusal,
			"The chain source's fee estimate is 5000 sat/vB, about 705000 sats for a small transaction. That is above this node's ceiling of 300 sat/vB, so nothing was signed.",
			"{what}"
		);
    }
    assert!(
        node.local_spend_reservations().is_empty(),
        "no coins may be reserved"
    );
    // At the ceiling itself the wallet still opens.
    estimates(&node, 300);
    small_funding(&node.wallet).unwrap();
}

/// A source that stopped answering two hours ago says nothing about today's fee.
#[test]
fn an_old_estimate_is_never_paid_by_a_send_or_a_channel_open() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path());
    fund(&node.wallet);
    estimates(&node, 5);
    node.fee_estimator
        .age_estimates(std::time::Duration::from_secs(7200));
    let address = node.wallet.get_new_address().unwrap();
    let send = node.wallet.send_to_address(&address, exact(80_000), None);
    assert_eq!(send, Err(Error::FeerateEstimationUpdateFailed));
    assert_eq!(
        small_funding(&node.wallet).map(|tx| tx.compute_txid()),
        Err(Error::FeerateEstimationUpdateFailed)
    );
    assert!(node.local_spend_reservations().is_empty());
    // The owner can still name a rate.
    node.wallet
        .send_to_address(
            &address,
            exact(80_000),
            Some(FeeRate::from_sat_per_vb(2).unwrap()),
        )
        .unwrap();
}

/// 300 sat/vB is under the rate ceiling and still 42,300 sats on a 10,000-sat send.
#[test]
fn a_fee_above_a_tenth_of_the_amount_needs_the_owners_own_limit() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path());
    fund(&node.wallet);
    estimates(&node, 300);
    let address = node.wallet.get_new_address().unwrap();
    for rate in [None, FeeRate::from_sat_per_vb(300)] {
        let refusal = node
            .wallet
            .send_to_address(&address, exact(10_000), rate)
            .map_or_else(|error| error.to_string(), |_| "signed".into());
        assert!(
            refusal.contains("sats (300 sat/vB), above the 1000 sats allowed, so"),
            "named rate {rate:?}: {refusal}"
        );
    }
    let shown = node
        .wallet
        .send_with_fee_limit(&address, exact(10_000), None, None, true)
        .expect("a preview shows the fee a send would refuse");
    assert_eq!((shown.txid, shown.allowed_fee_sats), (None, 1_000));
    assert!(shown.fee_sats > 42_000, "{shown:?}");
    let one_less = Some(shown.fee_sats - 1);
    assert!(matches!(
        node.wallet.send_with_fee_limit(&address, exact(10_000), None, one_less, false),
        Err(Error::OnchainFeeAboveLimit { fee_sats, .. }) if fee_sats == shown.fee_sats
    ));
    assert!(node.local_spend_reservations().is_empty());
    let sent = node
        .wallet
        .send_with_fee_limit(&address, exact(10_000), None, Some(shown.fee_sats), false)
        .unwrap();
    assert_eq!(sent.fee_sats, shown.fee_sats);
    assert_eq!(
        node.onchain_transaction_fee_sats(sent.txid.unwrap()),
        Some(shown.fee_sats)
    );
}

/// The owner agreed to the previewed fee. A jump before the send is not paid.
#[test]
fn a_fee_jump_between_preview_and_send_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path());
    fund(&node.wallet);
    estimates(&node, 10);
    let address = node.wallet.get_new_address().unwrap();
    let send = |limit, preview| {
        node.wallet
            .send_with_fee_limit(&address, exact(80_000), None, limit, preview)
    };
    let shown = send(None, true).unwrap();
    assert_eq!(shown.txid, None);
    assert!(
        node.local_spend_reservations().is_empty(),
        "a preview reserves nothing"
    );
    assert_eq!(node.list_balances().spendable_onchain_balance_sats, 300_000);
    // Still under a tenth of the amount: only the owner's limit stops it.
    estimates(&node, 20);
    assert!(matches!(
        send(Some(shown.fee_sats), false),
        Err(Error::OnchainFeeAboveLimit { sat_per_vb: 20, limit_sats, .. }) if limit_sats == shown.fee_sats
    ));
    assert!(node.local_spend_reservations().is_empty());
    estimates(&node, 10);
    let sent = send(Some(shown.fee_sats), false).unwrap();
    assert_eq!(
        sent.fee_sats, shown.fee_sats,
        "the send pays what the preview said"
    );
    assert_eq!(node.local_spend_reservations().len(), 1);
}

/// A decimal slip: 5,000 for 5. On a large amount the fee is under a tenth of it, so the
/// rate itself has to stop it until the owner names the fee too.
#[test]
fn a_named_rate_above_the_ceiling_needs_the_owners_own_limit() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path());
    fund_with(&node.wallet, 20_000_000);
    let address = node.wallet.get_new_address().unwrap();
    let send = |sat_per_vb, limit, preview| {
        let rate = Some(FeeRate::from_sat_per_vb(sat_per_vb).unwrap());
        node.wallet
            .send_with_fee_limit(&address, exact(10_000_000), rate, limit, preview)
    };
    let refusal = send(5_000, None, false)
        .map_or_else(|error| error.to_string(), |sent| format!("signed: {sent:?}"));
    assert!(
        refusal.starts_with("The miner fee would be 70")
            && refusal.contains("(5000 sat/vB), and paying that needs a fee limit of your own"),
        "{refusal}"
    );
    assert!(node.local_spend_reservations().is_empty());
    let shown = send(5_000, None, true).expect("a preview names the fee");
    assert!(shown.fee_sats > 700_000 && shown.fee_sats < 1_000_000, "{shown:?}");
    assert_eq!(shown.allowed_fee_sats, 0);
    // The owner may still mean it; and at the ceiling nothing more is asked.
    send(5_000, Some(shown.fee_sats), false).unwrap();
    send(300, None, false).unwrap();
}

/// A channel open is held to the same share of the amount as a send, before the peer is
/// dialed, and pins that limit for the funding transaction.
#[test]
fn a_channel_open_never_pays_more_than_a_tenth_unasked() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path());
    fund(&node.wallet);
    let peer = bitcoin::secp256k1::PublicKey::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[5; 32]).unwrap(),
    );
    // Nobody listens there: ConnectionFailed means the open got past the fee.
    let nobody: lightning::ln::msgs::SocketAddress = "127.0.0.1:9".parse().unwrap();
    // Running only during the call: this node was never started, so it cannot stop.
    let running = |open: &dyn Fn() -> Result<crate::UserChannelId, Error>| {
        *node.is_running.write().unwrap() = true;
        let result = open();
        *node.is_running.write().unwrap() = false;
        result
    };
    let open = |amount_sats| {
        running(&|| node.open_channel(peer, nobody.clone(), amount_sats, None, None))
    };
    let normal = crate::funding::FundingPriority::Normal;

    estimates(&node, 299);
    let quote = node.funding_fee_quote(normal, None).unwrap();
    let fee = node.funding_fee_sats(50_000, &quote).unwrap();
    assert!(fee > 40_000, "{fee}");
    assert_eq!(
        open(50_000),
        Err(Error::OnchainFeeAboveLimit {
            fee_sats: fee,
            sat_per_vb: 299,
            limit_sats: 5_000
        })
    );
    // The owner's own limit is what counts when there is one, also before the dial.
    let open_within = |limit_sats| {
        let policy = node.funding_fee_quote(normal, Some(limit_sats)).unwrap();
        running(&|| {
            let policy = policy.clone();
            node.open_channel_with_funding_policy(peer, nobody.clone(), 50_000, false, policy, None)
        })
    };
    assert_eq!(
        open_within(fee - 1),
        Err(Error::OnchainFeeAboveLimit { fee_sats: fee, sat_per_vb: 299, limit_sats: fee - 1 })
    );
    assert_eq!(open_within(fee), Err(Error::ConnectionFailed));
    estimates(&node, 10);
    assert_eq!(open(50_000), Err(Error::ConnectionFailed));
    // More than the wallet has, fee included.
    assert_eq!(open(299_999), Err(Error::InsufficientFunds));
    assert!(node.local_spend_reservations().is_empty());
}

/// The coins of a closed channel, on their way to the wallet.
async fn closed_channel(node: &crate::Node, sats: u64, vout: u16) {
    let script = node
        .keys_manager
        .inner
        .get_destination_script([0; 32])
        .unwrap();
    let descriptor = SpendableOutputDescriptor::StaticOutput {
        outpoint: lightning::chain::transaction::OutPoint {
            txid: Txid::from_byte_array([77; 32]),
            index: vout,
        },
        output: TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: script,
        },
        channel_keys_id: None,
    };
    node.output_sweeper
        .track_spendable_outputs(vec![descriptor], None, false, None)
        .await
        .unwrap();
}

fn sweep_estimate(node: &crate::Node, sat_per_vb: u64) {
    let target = lightning::chain::chaininterface::ConfirmationTarget::OutputSpendingFee;
    node.fee_estimator.set_test_fee_rate_cache(
        [(target.into(), FeeRate::from_sat_per_kwu(sat_per_vb * 250))]
            .into_iter()
            .collect(),
    );
}

async fn swept(node: &crate::Node) -> Option<Transaction> {
    let _ = node
        .output_sweeper
        .regenerate_and_broadcast_spend_if_necessary()
        .await;
    let mut queue = node.tx_broadcaster.get_broadcast_queue().await;
    queue.try_recv().ok().map(|mut package| package.remove(0))
}

/// 299 sat/vB is under the ceiling and takes most of a small channel. Only this node can
/// spend these coins and no deadline runs, so they wait, and the owner can read why.
#[tokio::test]
async fn a_sweep_waits_while_the_fee_takes_more_than_a_tenth() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path());
    closed_channel(&node, 45_000, 0).await;
    sweep_estimate(&node, 299);
    assert_eq!(swept(&node).await, None, "the fee takes most of 45,000 sats");
    let note = node.closed_channel_sweep_note().unwrap_or_default();
    assert!(
        note.starts_with("45000 sats from a closed channel wait") && note.contains("(299 sat/vB)"),
        "{note}"
    );
    // Also when the fee would take everything and no transaction can be built at all.
    sweep_estimate(&node, 300_000);
    assert_eq!(swept(&node).await, None);
    assert!(node.closed_channel_sweep_note().is_some());
    sweep_estimate(&node, 20);
    let tx = swept(&node).await.expect("a fee under a tenth is paid");
    assert!(45_000 - tx.output[0].value.to_sat() <= 4_500);
    assert_eq!(node.closed_channel_sweep_note(), None);
}

/// Waiting is for a fee that can fall. A small output still goes out at 5 sat/vB, and an
/// owner who is moving the node is never made to wait.
#[tokio::test]
async fn a_small_or_urgent_sweep_is_not_held() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path());
    closed_channel(&node, 3_000, 0).await;
    sweep_estimate(&node, 5);
    assert!(swept(&node).await.is_some(), "3,000 sats at 5 sat/vB");

    let dir = tempfile::tempdir().unwrap();
    let mut config = crate::config::default_config();
    config.network = bitcoin::Network::Regtest;
    config.cooperative_close_only = true;
    let mut builder = crate::Builder::from_config(config);
    builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
    let moving = builder.build_with_fs_store().unwrap();
    closed_channel(&moving, 45_000, 0).await;
    sweep_estimate(&moving, 100);
    assert!(swept(&moving).await.is_some(), "the owner is moving the node");
}

/// Above the ceiling a large sweep is offered at the ceiling, and the owner is told that it
/// may wait and what to raise. While a sweep waits the sweeper keeps its place in the chain
/// on disk: a restart must not replay every block since.
#[tokio::test]
async fn a_held_sweep_is_explained_and_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    {
        let node = node(dir.path());
        closed_channel(&node, 45_000, 0).await;
        sweep_estimate(&node, 299);
        let mut block = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        block.header.prev_blockhash = node.output_sweeper.current_best_block().block_hash;
        block.txdata.clear();
        lightning::chain::Listen::block_connected(&*node.output_sweeper, &block, 1);
        assert_eq!(swept(&node).await, None);
        crate::chain::bitcoind::keep_sweepers_place(&node.output_sweeper).await;
        assert_eq!(node.output_sweeper.tracked_spendable_outputs().len(), 1);
    }
    let node = node(dir.path());
    assert_eq!(node.output_sweeper.current_best_block().height, 1);
    closed_channel(&node, 10_000_000, 1).await;
    sweep_estimate(&node, 5_000);
    let tx = swept(&node).await.expect("offered at the ceiling");
    let fee = 10_045_000 - tx.output[0].value.to_sat();
    let rate = fee * 1000 / tx.weight().to_wu();
    assert!((74_000..=76_000).contains(&rate), "{rate} per kWU");
    let note = node.closed_channel_sweep_note().unwrap_or_default();
    for part in ["300 sat/vB", "5000 sat/vB", "max_onchain_fee_rate_sat_per_vb"] {
        assert!(note.contains(part), "{note}");
    }
}

/// LDK's own event for a channel we closed one-sidedly while the server said 5,000 sat/vB.
/// Our side of it is 100,000 sats.
fn one_sided_close() -> lightning::events::bump_transaction::BumpTransactionEvent {
    use lightning::ln::functional_test_utils::*;
    let cfg = create_chanmon_cfgs(2);
    let configs = create_node_cfgs(2, &cfg);
    let mut anchors = test_default_channel_config();
    anchors
        .channel_handshake_config
        .negotiate_anchors_zero_fee_htlc_tx = true;
    anchors.manually_accept_inbound_channels = true;
    let managers = create_node_chanmgrs(2, &configs, &[Some(anchors.clone()), Some(anchors)]);
    let nodes = create_network(2, &configs, &managers);
    let (_, _, id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
    let peer = nodes[1].node.get_our_node_id();
    *cfg[0].fee_estimator.sat_per_kw.lock().unwrap() = 5_000 * 250;
    nodes[0]
        .node
        .force_close_broadcasting_latest_txn(&id, &peer, "test".into())
        .unwrap();
    let mut events = nodes[0]
        .chain_monitor
        .chain_monitor
        .get_and_clear_pending_events();
    let Some(lightning::events::Event::BumpTransaction(event)) = events.pop() else {
        panic!("{events:?}")
    };
    // Dropped, these test nodes check for unread messages; not what is tested here.
    std::mem::forget(nodes);
    event
}

fn bump_handler(node: &crate::Node) -> crate::types::BumpTransactionEventHandler {
    crate::types::BumpTransactionEventHandler::new(
        node.tx_broadcaster.clone(),
        Arc::new(bump::BumpWallet::new(
            node.wallet.clone(),
            node.logger.clone(),
        )),
        node.keys_manager.clone(),
        node.logger.clone(),
    )
}

/// Hand `event` to this node's own event handler and take what it broadcasts, with the fee
/// of the whole package.
async fn bumped(
    node: &crate::Node,
    event: &lightning::events::bump_transaction::BumpTransactionEvent,
    today_sat_per_vb: u64,
) -> (Vec<Transaction>, u64) {
    use lightning::events::bump_transaction::BumpTransactionEvent;
    let urgent = lightning::chain::chaininterface::ConfirmationTarget::UrgentOnChainSweep;
    let rate = FeeRate::from_sat_per_kwu(today_sat_per_vb * 250);
    node.fee_estimator
        .set_test_fee_rate_cache([(urgent.into(), rate)].into_iter().collect());
    let handler = crate::event::EventHandler::new(
        node.event_queue.clone(),
        node.wallet.clone(),
        Arc::new(bump_handler(node)),
        node.channel_manager.clone(),
        node.connection_manager.clone(),
        node.output_sweeper.clone(),
        node.network_graph.clone(),
        None,
        node.payment_store.clone(),
        node.peer_store.clone(),
        None,
        node.onion_messenger.clone(),
        None,
        node.runtime.clone(),
        node.logger.clone(),
        node.config.clone(),
    );
    handler
        .handle_event(lightning::events::Event::BumpTransaction(event.clone()))
        .await
        .unwrap();
    let mut queue = node.tx_broadcaster.get_broadcast_queue().await;
    let package = tokio::time::timeout(Duration::from_secs(5), queue.recv())
        .await
        .expect("our commitment goes out")
        .unwrap();
    let BumpTransactionEvent::ChannelClose {
        commitment_tx,
        commitment_tx_fee_satoshis,
        ..
    } = event
    else {
        panic!("not a close")
    };
    assert_eq!(package[0].compute_txid(), commitment_tx.compute_txid());
    let wallet = node.wallet.inner.lock().unwrap();
    let mut fee = *commitment_tx_fee_satoshis;
    for child in &package[1..] {
        let coins = child.input[1..].iter().map(|input| {
            let coin = wallet.get_tx(input.previous_output.txid).unwrap();
            coin.tx_node.output[input.previous_output.vout as usize].value.to_sat()
        });
        let kept: u64 = child.output.iter().map(|output| output.value.to_sat()).sum();
        fee += 330 + coins.sum::<u64>() - kept;
    }
    (package, fee)
}

/// The wallet holds the usual reserve of 25,000 sats, far less than 5,000 sat/vB would cost.
/// Our commitment still goes out, with a child that pays what is there: while the server is
/// absurd, and also when it is right again and LDK keeps asking for 5,000.
#[tokio::test]
async fn an_absurd_estimate_never_keeps_our_commitment_from_the_chain() {
    let event = one_sided_close();
    let dir = tempfile::tempdir().unwrap();
    let node = node(dir.path());
    fund_with(&node.wallet, 12_500);
    for today in [5_000, 12] {
        let (package, fee) = bumped(&node, &event, today).await;
        assert_eq!(package.len(), 2, "with today at {today}");
        assert!((15_000..=26_500).contains(&fee), "{fee} with today at {today}");
    }
    // No coins at all: the commitment goes out with the fee it already has.
    let dir = tempfile::tempdir().unwrap();
    let empty = self::node(dir.path());
    let (package, _) = bumped(&empty, &event, 5_000).await;
    assert_eq!(package.len(), 1);
}

/// Claims of `count` payments of 20,000 sats each on our own commitment, at `rate` per kWU.
fn htlc_claims(count: u32, rate: u32) -> lightning::events::bump_transaction::BumpTransactionEvent {
    use bitcoin::secp256k1::{ecdsa::Signature, PublicKey};
    use lightning::ln::chan_utils::{
        ChannelPublicKeys, ChannelTransactionParameters, CounterpartyChannelTransactionParameters,
        HTLCOutputInCommitment,
    };
    use lightning::sign::{ChannelDerivationParameters, HTLCDescriptor};
    let point = PublicKey::from_slice(&[2; 33]).unwrap();
    let pubkeys = ChannelPublicKeys {
        funding_pubkey: point,
        revocation_basepoint: point.into(),
        payment_point: point,
        delayed_payment_basepoint: point.into(),
        htlc_basepoint: point.into(),
    };
    let transaction_parameters = ChannelTransactionParameters {
        holder_pubkeys: pubkeys.clone(),
        holder_selected_contest_delay: 42,
        is_outbound_from_holder: true,
        counterparty_parameters: Some(CounterpartyChannelTransactionParameters {
            pubkeys,
            selected_contest_delay: 42,
        }),
        funding_outpoint: Some(lightning::chain::transaction::OutPoint {
            txid: Txid::from_byte_array([42; 32]),
            index: 0,
        }),
        splice_parent_funding_txid: None,
        channel_type_features:
            lightning::types::features::ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies(
            ),
        channel_value_satoshis: 1_000_000,
    };
    let claim = |index| HTLCDescriptor {
        channel_derivation_parameters: ChannelDerivationParameters {
            value_satoshis: 1_000_000,
            keys_id: [42; 32],
            transaction_parameters: transaction_parameters.clone(),
        },
        commitment_txid: Txid::from_byte_array([43; 32]),
        per_commitment_number: 0,
        per_commitment_point: point,
        feerate_per_kw: 0,
        htlc: HTLCOutputInCommitment {
            offered: true,
            amount_msat: 20_000_000,
            cltv_expiry: 100,
            payment_hash: lightning::types::payment::PaymentHash([1; 32]),
            transaction_output_index: Some(index),
        },
        preimage: None,
        counterparty_sig: Signature::from_compact(&[1; 64]).unwrap(),
    };
    lightning::events::bump_transaction::BumpTransactionEvent::HTLCResolution {
        channel_id: lightning::ln::types::ChannelId([42; 32]),
        counterparty_node_id: point,
        claim_id: lightning::chain::ClaimId([43; 32]),
        target_feerate_sat_per_1000_weight: rate,
        htlc_descriptors: (0..count).map(claim).collect(),
        tx_lock_time: LockTime::ZERO,
    }
}

/// A claim races a deadline: a rate the coins cannot pay is lowered until they can, and a
/// claim that is already on its way is not sent twice.
#[tokio::test]
async fn a_rate_the_coins_cannot_pay_never_holds_an_htlc_claim_back() {
    let claimed = |sent: &Transaction| -> Vec<u32> {
        let commitment = Txid::from_byte_array([43; 32]);
        let inputs = sent.input.iter().map(|input| input.previous_output);
        inputs.filter(|out| out.txid == commitment).map(|out| out.vout).collect()
    };
    for (count, rate, expected) in [
        (1, 5_000 * 250, vec![vec![0]]),
        // Both coins pay for one claim at this rate, not for two.
        (3, 17_000, vec![vec![0], vec![1, 2]]),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let node = node(dir.path());
        fund_with(&node.wallet, 12_500);
        estimates(&node, 12);
        bump::run(&node.wallet, &bump_handler(&node), htlc_claims(count, rate)).await;
        let mut queue = node.tx_broadcaster.get_broadcast_queue().await;
        let mut sent = Vec::new();
        while let Ok(mut package) = queue.try_recv() {
            sent.push(claimed(&package.remove(0)));
        }
        assert_eq!(sent, expected, "{count} claims at {rate} per kWU");
    }
}

/// The money that a console keeps for a close is what the close would take, and not more
/// because of an absurd estimate. 600 vbytes at the ceiling of 300 are 180,000 sats.
#[test]
fn the_fee_kept_for_a_close_follows_what_the_close_pays() {
	let dir = tempfile::tempdir().unwrap();
	let node = node(dir.path());
	for (today, value, kept) in
		[(10, 500_000, 6_000), (5_000, 100_000, 180_000), (5_000, 500_000, 249_999)]
	{
		let rate = FeeRate::from_sat_per_kwu(today * 250);
		let urgent = lightning::chain::chaininterface::ConfirmationTarget::UrgentOnChainSweep;
		node.fee_estimator.set_test_fee_rate_cache([(urgent.into(), rate)].into());
		assert_eq!(node.own_close_fee(rate, 2_400, value), kept, "{today} sat/vB");
	}
}

/// The wallet could pay 5,000 sat/vB, about two million sats, to get 100,000 back. Above the
/// ceiling it pays at most half of that, here less than the ceiling comes to: so the ceiling.
#[tokio::test]
async fn a_full_wallet_never_pays_an_absurd_rate_for_a_close() {
    let event = one_sided_close();
    for today in [5_000, 100, 12] {
        let dir = tempfile::tempdir().unwrap();
        let node = node(dir.path());
        fund_with(&node.wallet, 10_000_000);
        let (package, fee) = bumped(&node, &event, today).await;
        let vbytes = package.iter().map(|tx| tx.weight().to_wu()).sum::<u64>() / 4;
        let rate = fee / vbytes;
        assert!(
            (290..=310).contains(&rate),
            "{rate} sat/vB, {fee} sats with today at {today}"
        );
    }
}
