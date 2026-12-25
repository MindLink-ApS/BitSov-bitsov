// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::ops::Deref;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use bdk_chain::spk_client::{FullScanRequest, SyncRequest};
use bdk_wallet::coin_selection::LargestFirstCoinSelection;
use bdk_wallet::descriptor::ExtendedDescriptor;
#[allow(deprecated)]
use bdk_wallet::SignOptions;
use bdk_wallet::{Balance, KeychainKind, PersistedWallet, Update};
use bitcoin::address::NetworkUnchecked;
use bitcoin::blockdata::constants::WITNESS_SCALE_FACTOR;
use bitcoin::blockdata::locktime::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::psbt::{self, Psbt};
use bitcoin::secp256k1::ecdh::SharedSecret;
use bitcoin::secp256k1::ecdsa::{RecoverableSignature, Signature};
use bitcoin::secp256k1::{All, PublicKey, Scalar, Secp256k1, SecretKey};
use bitcoin::{
	Address, Amount, FeeRate, ScriptBuf, Transaction, TxOut, Txid, WPubkeyHash, Weight,
	WitnessProgram, WitnessVersion,
};
use lightning::chain::chaininterface::BroadcasterInterface;
use lightning::chain::channelmonitor::ANTI_REORG_DELAY;
use lightning::chain::{BestBlock, Listen};
use lightning::events::bump_transaction::{Input, Utxo, WalletSource};
use lightning::ln::channelmanager::PaymentId;
use lightning::ln::funding::FundingTxInput;
use lightning::ln::inbound_payment::ExpandedKey;
use lightning::ln::msgs::UnsignedGossipMessage;
use lightning::ln::script::ShutdownScript;
use lightning::log_warn;
use lightning::sign::{
	ChangeDestinationSource, EntropySource, InMemorySigner, KeysManager, NodeSigner, OutputSpender,
	PeerStorageKey, Recipient, SignerProvider, SpendableOutputDescriptor,
};
use lightning::util::message_signing;
use lightning_invoice::RawBolt11Invoice;
pub(crate) use local_spends::now as reservation_time;
pub use local_spends::LocalSpendReservation;
use persist::KVStoreWalletPersister;

use crate::config::Config;
use crate::fee_estimator::{ConfirmationTarget, OnchainFeeEstimator};
use crate::logger::{log_debug, log_error, log_info, log_trace, LdkLogger, Logger};
use crate::payment::store::ConfirmationStatus;
use crate::payment::{PaymentDetails, PaymentDirection, PaymentStatus};
use crate::types::{Broadcaster, PaymentStore};
use crate::Error;

/// Why a reservation could not be abandoned.
enum AbandonFailure {
	/// A broadcast of the transaction is in flight or its outcome is unknown.
	Refused,
	/// The eviction was not persisted. The reservation is untouched.
	NotEvicted,
	/// The eviction was persisted, but removing the reservation failed.
	Failed(Error),
}

/// Who abandons a reservation, which decides what happens to its retries
/// when the abandonment does not complete.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Abandoner {
	/// An owner, expiry or funding release. A kept reservation keeps
	/// broadcasting only if it was broadcast-ready.
	Release,
	/// The rollback of a reservation whose durable writes failed. That
	/// attempt never reached the broadcaster, so its retries never resume.
	Rollback,
}

/// Without the owner's own limit, a send or a channel open pays at most one tenth of its
/// amount in fees.
pub const MAX_FEE_SHARE_OF_AMOUNT: u64 = 10;

/// What an on-chain send cost, or would cost.
#[derive(Clone, Copy, Debug)]
pub struct OnchainSend {
    /// The transaction handed to the broadcaster; `None` for a preview.
    pub txid: Option<Txid>,
    /// The exact miner fee.
    pub fee_sats: u64,
    /// The rate the transaction was built at.
    pub fee_rate: FeeRate,
    /// The most this send may pay: the owner's limit, or the share of the amount.
    pub allowed_fee_sats: u64,
}

pub(crate) enum OnchainSendAmount {
	ExactRetainingReserve { amount_sats: u64, cur_anchor_reserve_sats: u64 },
	AllRetainingReserve { cur_anchor_reserve_sats: u64 },
	AllDrainingReserve,
}

pub(crate) mod bump;
mod local_spends;
mod move_home;
mod restored_coins;
pub use restored_coins::{FirstScanPosition, RestoredCoin};
pub(crate) mod persist;
pub(crate) mod ser;

/// How a channel's funding coins are picked: the same wallet always gives the same coins,
/// so the fee checked before a peer is dialed is the fee of the transaction built later.
const FUNDING_COINS: LargestFirstCoinSelection = LargestFirstCoinSelection;

pub(crate) struct Wallet {
	first_scan: FirstScanPosition,
	local_spends: Mutex<local_spends::LocalSpends>,
	pub(crate) operation_lock: Arc<tokio::sync::Mutex<()>>,
	bump_selection: Mutex<bump::BumpSelection>,
	// A BDK on-chain wallet.
	inner: Mutex<PersistedWallet<KVStoreWalletPersister>>,
	persister: Mutex<KVStoreWalletPersister>,
	broadcaster: Arc<Broadcaster>,
	fee_estimator: Arc<OnchainFeeEstimator>,
	payment_store: Arc<PaymentStore>,
	config: Arc<Config>,
	logger: Arc<Logger>,
}

impl Wallet {
	pub(crate) fn new(
		wallet: bdk_wallet::PersistedWallet<KVStoreWalletPersister>,
		wallet_persister: KVStoreWalletPersister,
		broadcaster: Arc<Broadcaster>,
		fee_estimator: Arc<OnchainFeeEstimator>,
		payment_store: Arc<PaymentStore>,
		config: Arc<Config>,
		logger: Arc<Logger>,
	) -> Result<Self, Error> {
		let local_spends = local_spends::LocalSpends::load(Arc::clone(&wallet_persister.kv_store))?;
		let deadlines = local_spends.broadcast_deadlines();
		if local_spends.unreadable_rows > 0 {
			log_warn!(
				logger,
				"Skipped {} malformed/unreadable local spend rows; inspect reservation diagnostics",
				local_spends.unreadable_rows
			);
		}
		let inner = Mutex::new(wallet);
		let persister = Mutex::new(wallet_persister);
		let wallet = Self {
			first_scan: Default::default(),
			inner,
			persister,
			broadcaster,
			fee_estimator,
			payment_store,
			config,
			logger,
			local_spends: Mutex::new(local_spends),
			operation_lock: Arc::new(tokio::sync::Mutex::new(())),
			bump_selection: Mutex::new(bump::BumpSelection::default()),
		};
		for (txid, quiet_at) in deadlines {
			wallet.broadcaster.arm_local_spend(txid, quiet_at);
		}
		Ok(wallet)
	}

	pub(super) fn arm_spend(&self, txid: Txid) {
		if let Some(quiet_at) = self.local_spends.lock().unwrap().quiet_deadline(txid) {
			self.broadcaster.arm_local_spend(txid, quiet_at);
		}
	}

	pub(crate) fn get_full_scan_request(&self) -> FullScanRequest<KeychainKind> {
		let position = self.first_scan.clone();
		let request = self.inner.lock().unwrap().start_full_scan();
		request.inspect(move |keychain, index, _| position.set(keychain, index)).build()
	}

	pub(crate) fn get_incremental_sync_request(&self) -> SyncRequest<(KeychainKind, u32)> {
		self.inner.lock().unwrap().start_sync_with_revealed_spks().build()
	}

	pub(crate) fn get_cached_txs(&self) -> Vec<Arc<Transaction>> {
		self.inner.lock().unwrap().tx_graph().full_txs().map(|tx_node| tx_node.tx).collect()
	}

	pub(crate) fn get_unconfirmed_txids(&self) -> Vec<Txid> {
		self.inner
			.lock()
			.unwrap()
			.transactions()
			.filter(|t| t.chain_position.is_unconfirmed())
			.map(|t| t.tx_node.txid)
			.collect()
	}

	pub(crate) fn current_best_block(&self) -> BestBlock {
		let checkpoint = self.inner.lock().unwrap().latest_checkpoint();
		BestBlock { block_hash: checkpoint.hash(), height: checkpoint.height() }
	}

	pub(crate) fn apply_update(&self, update: impl Into<Update>) -> Result<(), Error> {
		let mut locked_wallet = self.inner.lock().unwrap();
		let update = update.into();
		for (txid, _) in &update.tx_update.seen_ats {
			self.local_spends.lock().unwrap().verified(*txid)?;
			self.arm_spend(*txid);
		}
		for (_, txid) in &update.tx_update.anchors {
			self.local_spends.lock().unwrap().verified(*txid)?;
			self.arm_spend(*txid);
		}
		match locked_wallet.apply_update(update) {
			Ok(()) => {
				let mut locked_persister = self.persister.lock().unwrap();
				locked_wallet.persist(&mut locked_persister).map_err(|e| {
					log_error!(self.logger, "Failed to persist wallet: {}", e);
					Error::PersistenceFailed
				})?;

				self.reconcile_confirmed_spends(&locked_wallet)?;
				self.update_payment_store(&mut *locked_wallet).map_err(|e| {
					log_error!(self.logger, "Failed to update payment store: {}", e);
					Error::PersistenceFailed
				})?;

				Ok(())
			}
			Err(e) => {
				log_error!(self.logger, "Sync failed due to chain connection error: {}", e);
				Err(Error::WalletOperationFailed)
			}
		}
	}

	pub(crate) fn apply_mempool_txs(
		&self,
		unconfirmed_txs: Vec<(Transaction, u64)>,
		evicted_txids: Vec<(Txid, u64)>,
	) -> Result<(), Error> {
		let mut locked_wallet = self.inner.lock().unwrap();
		for (tx, _) in &unconfirmed_txs {
			let txid = tx.compute_txid();
			self.local_spends.lock().unwrap().verified(txid)?;
			self.arm_spend(txid);
		}
		locked_wallet.apply_unconfirmed_txs(unconfirmed_txs);
		locked_wallet.apply_evicted_txs(evicted_txids);

		let mut locked_persister = self.persister.lock().unwrap();
		locked_wallet.persist(&mut locked_persister).map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			Error::PersistenceFailed
		})?;

		Ok(())
	}

	fn update_payment_store<'a>(
		&self,
		locked_wallet: &'a mut PersistedWallet<KVStoreWalletPersister>,
	) -> Result<(), Error> {
		for wtx in locked_wallet.transactions() {
			let id = PaymentId(wtx.tx_node.txid.to_byte_array());
			let txid = wtx.tx_node.txid;
			let (payment_status, confirmation_status) = match wtx.chain_position {
				bdk_chain::ChainPosition::Confirmed { anchor, .. } => {
					let confirmation_height = anchor.block_id.height;
					let cur_height = locked_wallet.latest_checkpoint().height();
					let payment_status = if cur_height >= confirmation_height + ANTI_REORG_DELAY - 1
					{
						PaymentStatus::Succeeded
					} else {
						PaymentStatus::Pending
					};
					let confirmation_status = ConfirmationStatus::Confirmed {
						block_hash: anchor.block_id.hash,
						height: confirmation_height,
						timestamp: anchor.confirmation_time,
					};
					(payment_status, confirmation_status)
				}
				bdk_chain::ChainPosition::Unconfirmed { .. } => {
					(PaymentStatus::Pending, ConfirmationStatus::Unconfirmed)
				}
			};
			// TODO: It would be great to introduce additional variants for
			// `ChannelFunding` and `ChannelClosing`. For the former, we could just
			// take a reference to `ChannelManager` here and check against
			// `list_channels`. But for the latter the best approach is much less
			// clear: for force-closes/HTLC spends we should be good querying
			// `OutputSweeper::tracked_spendable_outputs`, but regular channel closes
			// (i.e., `SpendableOutputDescriptor::StaticOutput` variants) are directly
			// spent to a wallet address. The only solution I can come up with is to
			// create and persist a list of 'static pending outputs' that we could use
			// here to determine the `PaymentKind`, but that's not really satisfactory, so
			// we're punting on it until we can come up with a better solution.
			let kind = crate::payment::PaymentKind::Onchain { txid, status: confirmation_status };
			let fee = locked_wallet.calculate_fee(&wtx.tx_node.tx).unwrap_or(Amount::ZERO);
			let (sent, received) = locked_wallet.sent_and_received(&wtx.tx_node.tx);
			let (direction, amount_msat) = if sent > received {
				let direction = PaymentDirection::Outbound;
				let amount_msat = Some(
					sent.to_sat().saturating_sub(fee.to_sat()).saturating_sub(received.to_sat())
						* 1000,
				);
				(direction, amount_msat)
			} else {
				let direction = PaymentDirection::Inbound;
				let amount_msat = Some(
					received.to_sat().saturating_sub(sent.to_sat().saturating_sub(fee.to_sat()))
						* 1000,
				);
				(direction, amount_msat)
			};

			let fee_paid_msat = Some(fee.to_sat() * 1000);

			let payment = PaymentDetails::new(
				id,
				kind,
				amount_msat,
				fee_paid_msat,
				direction,
				payment_status,
			);

			self.payment_store.insert_or_update(payment)?;
		}

		Ok(())
	}

	pub(crate) fn create_funding_transaction(
		&self,
		output_script: ScriptBuf,
		amount: Amount,
		confirmation_target: ConfirmationTarget,
		locktime: LockTime,
	) -> Result<Transaction, Error> {
		let fee_rate = self.fee_estimator.wallet_rate(confirmation_target)?;
		self.create_funding_with_policy(output_script, amount, fee_rate, None, locktime)
	}

	// BITSOV-PATCH: use exactly the #190 fresh estimator and policy validation.
	pub(crate) fn jit_funding_policy(
		&self,
		priority: crate::funding::FundingPriority,
		cap: u64,
	) -> Result<crate::funding::FundingPolicy, Error> {
		crate::funding::FundingPolicy::new(
			priority,
			self.fee_estimator.funding_rate(priority.target())?,
			Some(cap),
		)
	}

	pub(crate) fn record_funding_failure(&self, id: u128, error: Error) -> Result<(), Error> {
		let store = Arc::clone(&self.persister.lock().unwrap().kv_store);
		crate::funding::record_failure(store.as_ref(), id, error)
	}

	pub(crate) fn create_channel_funding_transaction(
		&self,
		output_script: ScriptBuf,
		amount: Amount,
		user_channel_id: u128,
		locktime: LockTime,
	) -> Result<Transaction, Error> {
		let store = Arc::clone(&self.persister.lock().unwrap().kv_store);
		// A refusal already observable by the owner is terminal, even if wallet
		// conditions improve before another construction attempt for this ID.
		if crate::funding::failure(store.as_ref(), user_channel_id)?.is_some() {
			return Err(Error::OnchainTxCreationFailed);
		}
		match crate::funding::load(store.as_ref(), user_channel_id)? {
			Some(policy) => self.create_funding_with_policy(
				output_script,
				amount,
				policy.fee_rate,
				policy.max_fee_sats,
				locktime,
			),
			None => self.create_funding_transaction(
				output_script,
				amount,
				ConfirmationTarget::ChannelFunding,
				locktime,
			),
		}
	}

	/// Coins a channel's funding may not spend: those our own transactions hold, and an
	/// unconfirmed coin that someone else can still take away (see [`Self::stays_ours`]). A
	/// funding on top of such a coin goes with it, and it is never offered again.
	fn funding_unspendable(&self, wallet: &PersistedWallet<KVStoreWalletPersister>) -> Vec<bitcoin::OutPoint> {
		let unconfirmed: HashMap<Txid, Arc<Transaction>> = wallet
			.transactions()
			.filter(|tx| tx.chain_position.is_unconfirmed())
			.map(|tx| (tx.tx_node.txid, Arc::clone(&tx.tx_node.tx)))
			.collect();
		let mut unspendable = self.local_spends.lock().unwrap().unavailable();
		unspendable.extend(
			wallet
				.list_unspent()
				.map(|coin| coin.outpoint)
				.filter(|coin| !Self::stays_ours(wallet, &unconfirmed, *coin)),
		);
		unspendable
	}

	/// Whether `coin` is confirmed, or change of a transaction that spends only our own
	/// coins, each of which stays ours too. A deposit can be replaced by its sender. A
	/// transaction with an input from outside this wallet can be replaced as well: LDK builds
	/// the fee child of a close and the sweep of a closed channel again at a higher fee, from
	/// the same coins.
	fn stays_ours(
		wallet: &PersistedWallet<KVStoreWalletPersister>,
		unconfirmed: &HashMap<Txid, Arc<Transaction>>,
		coin: bitcoin::OutPoint,
	) -> bool {
		let mut coins = vec![coin];
		let mut seen = HashSet::new();
		while let Some(coin) = coins.pop() {
			let keychain = wallet
				.tx_graph()
				.get_txout(coin)
				.and_then(|output| wallet.derivation_of_spk(output.script_pubkey.clone()));
			match (keychain, unconfirmed.get(&coin.txid)) {
				(Some(_), None) => {},
				(Some((KeychainKind::Internal, _)), Some(parent)) => {
					if seen.insert(coin.txid) {
						coins.extend(parent.input.iter().map(|input| input.previous_output));
					}
				},
				_ => return false,
			}
		}
		true
	}

	/// The fee of a channel's funding transaction at `fee_rate`. Every funding script is a
	/// P2WSH, so the size does not depend on the peer, and [`Self::create_funding_with_policy`]
	/// picks the same coins. It differs from the fee paid later only if the wallet's coins change
	/// before the transaction is built.
	#[allow(deprecated)]
	pub(crate) fn funding_fee_sats(
		&self,
		amount_sats: u64,
		fee_rate: FeeRate,
	) -> Result<u64, Error> {
		let mut locked_wallet = self.inner.lock().unwrap();
		let unspendable = self.funding_unspendable(&locked_wallet);
		let mut tx_builder = locked_wallet.build_tx().coin_selection(FUNDING_COINS);
		tx_builder.unspendable(unspendable);
		let script = ScriptBuf::new().to_p2wsh();
		tx_builder.add_recipient(script, Amount::from_sat(amount_sats)).fee_rate(fee_rate);
		let psbt = tx_builder.finish()?;
		locked_wallet.cancel_tx(&psbt.unsigned_tx);
		Ok(psbt.fee().map_err(|_| Error::OnchainTxCreationFailed)?.to_sat())
	}

	#[allow(deprecated)]
	fn create_funding_with_policy(
		&self,
		output_script: ScriptBuf,
		amount: Amount,
		fee_rate: FeeRate,
		max_fee_sats: Option<u64>,
		locktime: LockTime,
	) -> Result<Transaction, Error> {
		let mut locked_wallet = self.inner.lock().unwrap();
		let unspendable = self.funding_unspendable(&locked_wallet);
		let mut tx_builder = locked_wallet.build_tx().coin_selection(FUNDING_COINS);
		tx_builder.unspendable(unspendable);

		tx_builder.add_recipient(output_script, amount).fee_rate(fee_rate).nlocktime(locktime);

		let psbt = match tx_builder.finish() {
			Ok(psbt) => {
				log_trace!(self.logger, "Created funding PSBT: {:?}", psbt);
				psbt
			}
			Err(err) => {
				log_error!(self.logger, "Failed to create funding transaction: {}", err);
				return Err(err.into());
			}
		};

		// A refusal gives the change address back, as `funding_fee_sats` does.
		let unsigned_tx = psbt.unsigned_tx.clone();
		let tx = match self.sign_funding(&mut locked_wallet, psbt, max_fee_sats) {
			Ok(tx) => tx,
			Err(error) => {
				locked_wallet.cancel_tx(&unsigned_tx);
				return Err(error);
			}
		};
		self.record_outgoing_transaction(&mut locked_wallet, &tx, local_spends::SpendKind::Funding)?;
		Ok(tx)
	}

	#[allow(deprecated)]
	fn sign_funding(
		&self,
		wallet: &mut PersistedWallet<KVStoreWalletPersister>,
		mut psbt: Psbt,
		max_fee_sats: Option<u64>,
	) -> Result<Transaction, Error> {
		// Include dust/change folded into fees. Check the actual absolute PSBT fee
		// BEFORE signing, input reservation, or any transaction can escape.
		let fee = psbt.fee().map_err(|_| Error::OnchainTxCreationFailed)?.to_sat();
		if max_fee_sats.is_some_and(|cap| fee > cap) {
			return Err(Error::FundingFeeCapExceeded);
		}

		match wallet.sign(&mut psbt, SignOptions::default()) {
			Ok(finalized) => {
				if !finalized {
					return Err(Error::OnchainTxCreationFailed);
				}
			}
			Err(err) => {
				log_error!(self.logger, "Failed to create funding transaction: {}", err);
				return Err(err.into());
			}
		}

		psbt.extract_tx().map_err(|e| {
			log_error!(self.logger, "Failed to extract transaction: {}", e);
			e.into()
		})
	}

	/// Register our signed spend before another builder can select its inputs. BDK's
	/// build_tx/sign only reserve change addresses, not UTXOs. Applying and persisting
	/// the transaction under the same wallet lock also protects the asynchronous LDK
	/// funding handshake, cancelled API requests, and restarts before chain sync.
	/// This is local spend knowledge, NOT evidence of chain-source acceptance.
	/// An on-chain send is marked broadcast-ready only after the reservation and
	/// the BDK changeset have both been persisted. A row that never reaches that
	/// mark is not offered again.
	fn record_outgoing_transaction(
		&self,
		wallet: &mut PersistedWallet<KVStoreWalletPersister>,
		tx: &Transaction,
		kind: local_spends::SpendKind,
	) -> Result<(), Error> {
		let now = std::time::SystemTime::now()
			.duration_since(std::time::UNIX_EPOCH)
			.map_err(|_| Error::WalletOperationFailed)?
			.as_secs();
		let txid = tx.compute_txid();
		// Set once BDK has persisted the new sighting.
		let mut seen_durable = false;
		let result = (|| {
			let fresh = {
				let mut local = self.local_spends.lock().unwrap();
				let fresh = local.quiet_deadline(txid).is_none();
				local.record(tx, kind)?;
				fresh
			};
			// A release evicts the transaction one second ahead of its clock.
			// BDK keeps a transaction evicted unless it was seen strictly after
			// the eviction, so a new reservation of the same txid must be seen
			// later than that; otherwise BDK would keep its inputs free and the
			// write below could be skipped as unchanged.
			let seen_at = match wallet.tx_graph().get_last_evicted(txid) {
				Some(evicted_at) => now.max(evicted_at.saturating_add(1)),
				None => now,
			};
			wallet.apply_unconfirmed_txs([(tx.clone(), seen_at)]);
			wallet.persist(&mut self.persister.lock().unwrap()).map_err(|e| {
				log_error!(self.logger, "Failed to persist outgoing transaction: {}", e);
				Error::PersistenceFailed
			})?;
			seen_durable = true;
			// Both durable writes have succeeded. Persist the ready bit before
			// the caller is allowed to broadcast. A failed ready write clears
			// the in-memory bit before this returns.
			if kind == local_spends::SpendKind::Onchain {
				self.local_spends.lock().unwrap().mark_broadcast_ready(tx.compute_txid())?;
			}
			Ok(fresh)
		})();
		let fresh = match result {
			Ok(fresh) => fresh,
			Err(error) => {
				self.roll_back_unbroadcast(wallet, tx, seen_durable)?;
				return Err(error);
			},
		};
		// Every durable write succeeded. Only now may a new reservation of a
		// txid that an earlier reservation released (for example an identical
		// re-drain) reopen its permit; until here a queued retry stays stopped.
		if fresh {
			if let Some(quiet_at) = self.local_spends.lock().unwrap().quiet_deadline(txid) {
				self.broadcaster.renew_local_spend(txid, quiet_at);
			}
		}
		// Funding, fee bumps, and on-chain sends all get a permit before anyone
		// can broadcast them. Release cancels that permit.
		self.arm_spend(txid);
		Ok(())
	}

	/// A reservation whose durable writes failed. Its permit was not reopened,
	/// so this attempt has not reached the broadcaster. The rollback keeps
	/// the permit cancelled from start to end: a retry queued for an earlier,
	/// released reservation of the same txid must never start in between.
	///
	/// `seen_durable` means BDK has persisted the new sighting, so a restart
	/// would load the transaction as spending its inputs until the eviction
	/// is persisted too.
	fn roll_back_unbroadcast(
		&self,
		wallet: &mut PersistedWallet<KVStoreWalletPersister>,
		tx: &Transaction,
		seen_durable: bool,
	) -> Result<(), Error> {
		match self.abandon_funding_checked(wallet, tx, Abandoner::Rollback) {
			Ok(()) => {},
			Err(AbandonFailure::Refused) => {
				// A broadcast of this txid (from an earlier, released
				// reservation) is still in flight or its outcome is unknown.
				// Keep the reservation and keep retries stopped.
				self.broadcaster.stop_local_spend(tx.compute_txid());
				log_error!(
					self.logger,
					"Pre-broadcast cleanup of {} refused while a broadcast of it is unresolved; the reservation stays",
					tx.compute_txid()
				);
			},
			Err(AbandonFailure::NotEvicted) if seen_durable => {
				// BDK on disk still counts the transaction as spending its
				// inputs. Removing the reservation now would let a restart
				// load a spend that no reservation owns. Keep it: it was
				// never marked broadcast-ready, so it is not offered again,
				// its inputs stay held, and an owner release or the absence
				// window frees it with a persisted eviction.
				log_error!(
					self.logger,
					"Pre-broadcast cleanup of {} could not persist its eviction; the reservation stays and is not broadcast",
					tx.compute_txid()
				);
			},
			Err(AbandonFailure::NotEvicted) => {
				log_error!(
					self.logger,
					"Pre-broadcast cleanup of {} could not persist its eviction",
					tx.compute_txid()
				);
				// The new sighting never reached BDK on disk, so a restart
				// already sees the inputs free. This attempt never reached
				// LDK/the broadcaster. Unlike an ordinary owner/expiry
				// release, remove its KV owner even though the eviction
				// could not be persisted yet.
				self.local_spends.lock().unwrap().abandon(tx.compute_txid())?;
			},
			Err(AbandonFailure::Failed(cleanup)) => {
				log_error!(self.logger, "Pre-broadcast cleanup persistence failed: {}", cleanup);
				// The eviction is persisted; the reservation removal failed
				// and is tried once more.
				self.local_spends.lock().unwrap().abandon(tx.compute_txid())?;
			},
		}
		Ok(())
	}

	fn reconcile_confirmed_spends(
		&self,
		wallet: &PersistedWallet<KVStoreWalletPersister>,
	) -> Result<(), Error> {
		let mut verified = Vec::new();
		let mut finalized = Vec::new();
		let result = (|| -> Result<(), Error> {
			let mut local = self.local_spends.lock().unwrap();
			let height = wallet.latest_checkpoint().height();
			for tx in wallet.transactions() {
				if let bdk_chain::ChainPosition::Confirmed { anchor, .. } = tx.chain_position {
					// Confirmation makes change usable, but a shallow reorg can return
					// this signed spend (or its replacement) to the mempool. Keep its
					// durable input ownership until the same finality as payments.
					if height.saturating_sub(anchor.block_id.height) >= ANTI_REORG_DELAY - 1 {
						local.finalized(&tx.tx_node.tx, &mut finalized)?;
					} else {
						local.verified(tx.tx_node.txid)?;
						verified.push(tx.tx_node.txid);
					}
				}
			}
			Ok(())
		})();
		// Rows removed before a failure are gone for good; a later pass cannot
		// find them again. Drop their permits even when this pass failed.
		for txid in finalized {
			self.broadcaster.forget_local_spend(txid);
		}
		result?;
		for txid in verified {
			self.arm_spend(txid);
		}
		Ok(())
	}

	pub(crate) fn transaction_verified(&self, txid: Txid) -> Result<(), Error> {
		let _wallet = self.inner.lock().unwrap();
		self.local_spends.lock().unwrap().verified(txid)?;
		self.arm_spend(txid);
		Ok(())
	}

	pub(crate) fn discard_funding(
		&self,
		funding: lightning::events::FundingInfo,
	) -> Result<(), Error> {
		let tx = match funding {
			lightning::events::FundingInfo::Tx { transaction } => Some(transaction),
			lightning::events::FundingInfo::OutPoint { outpoint } => {
				self.local_spends.lock().unwrap().transaction(outpoint.txid)
			}
		};
		// Drop the ledger guard before taking the wallet lock in abandon_funding.
		if let Some(tx) = tx {
			self.abandon_funding(&tx)?;
		}
		Ok(())
	}

	pub(crate) fn local_spend_reservations(&self) -> Vec<LocalSpendReservation> {
		self.local_spends.lock().unwrap().reservations()
	}

	pub(crate) fn local_spend_unreadable_rows(&self) -> u64 {
		self.local_spends.lock().unwrap().unreadable_rows
	}

	fn has_confirmed_input_spend(
		wallet: &PersistedWallet<KVStoreWalletPersister>,
		tx: &Transaction,
	) -> bool {
		wallet.transactions().any(|known| {
			known.chain_position.is_confirmed()
				&& known.tx_node.tx.input.iter().any(|input| {
					tx.input
						.iter()
						.any(|reserved| reserved.previous_output == input.previous_output)
				})
		})
	}

	/// Called only after a successful source lookup reports absence. Errors
	/// must not be passed as absence. The age check and eviction share the wallet lock.
	pub(crate) fn reconcile_absent_spend(&self, txid: Txid, at: u64) -> Result<bool, Error> {
		let mut wallet = self.inner.lock().unwrap();
		self.reconcile_confirmed_spends(&wallet)?;
		let tx = {
			let local = self.local_spends.lock().unwrap();
			if !local.expired(txid, at) {
				return Ok(false);
			}
			local.transaction(txid)
		};
		if let Some(tx) = tx {
			// Source not-found (e.g. Core without txindex) cannot override our
			// chain evidence. Finalized rows were already reconciled above.
			if Self::has_confirmed_input_spend(&wallet, &tx) {
				return Ok(false);
			}
			let txid = tx.compute_txid();
			self.abandon_funding_inner(&mut wallet, &tx)?;
			log_warn!(self.logger, "Released local spend {} after bounded chain-source absence; transaction may still propagate", txid);
			return Ok(true);
		}
		Ok(false)
	}

	/// Offer a stored plain on-chain send to the broadcaster again. Called only
	/// after a definitive absence lookup. Channel funding, fee bumps, and
	/// untagged rows are not offered. A row is not offered until its
	/// reservation and the BDK changeset have both been persisted; a failed
	/// pre-broadcast row stays in memory and is not offered. A send inside the
	/// final quiet hour before the 24-hour release is not offered either: it
	/// could still propagate after the inputs unlock. A confirmed spend of
	/// those inputs is not offered. The broadcaster's own backoff applies, so
	/// a periodic reconcile does not submit the same transaction on every pass.
	/// A retry already waiting, including on HTTP 429, is cancelled before the
	/// reservation is released.
	///
	/// The wallet lock and the reservation lock are the locks abandonment
	/// takes, in that order. Both are held through the enqueue so an owner
	/// release cannot drop the reservation and spend the inputs in between.
	pub(crate) fn rebroadcast_local_spend(&self, txid: Txid, at: u64) -> Result<bool, Error> {
		let offered = {
			let wallet = self.inner.lock().unwrap();
			let local = self.local_spends.lock().unwrap();
			if !local.should_rebroadcast(txid, at) {
				return Ok(false);
			}
			// Membership is read again under the same locks. Abandonment needs
			// both of them, so the transaction cannot leave `local_spends`
			// before the enqueue returns.
			let Some(tx) = local.transaction(txid) else {
				return Ok(false);
			};
			if Self::has_confirmed_input_spend(&wallet, &tx) {
				return Ok(false);
			}
			// Refresh the quiet deadline under the reservation lock, then enqueue.
			if let Some(quiet_at) = local.quiet_deadline(txid) {
				self.broadcaster.arm_local_spend(txid, quiet_at);
			}
			self.broadcaster.broadcast_transactions(&[&tx]);
			true
		};
		if offered {
			log_info!(
				self.logger,
				"Rebroadcast local spend {}; chain source reported it absent and its inputs stay reserved",
				txid
			);
		}
		Ok(offered)
	}

	/// Owner-directed abandonment. The caller must hold the operation gate and
	/// authenticate the owner, and obtain definitive absence from the configured
	/// chain source under that gate. Lookup errors/visibility must refuse release.
	/// An absent signed transaction may still propagate later.
	pub(crate) fn release_local_spend(&self, txid: Txid) -> Result<(), Error> {
		let mut wallet = self.inner.lock().unwrap();
		self.reconcile_confirmed_spends(&wallet)?;
		let tx = self.local_spends.lock().unwrap().transaction(txid);
		if let Some(tx) = tx {
			if Self::has_confirmed_input_spend(&wallet, &tx) {
				return Err(Error::LocalSpendStillConfirmed);
			}
			self.abandon_funding_inner(&mut wallet, &tx)?;
			log_warn!(
				self.logger,
				"Owner released local spend {}; transaction may still propagate",
				txid
			);
		}
		Ok(())
	}

	pub(crate) fn abandon_funding(&self, tx: &Transaction) -> Result<(), Error> {
		self.abandon_funding_inner(&mut self.inner.lock().unwrap(), tx)
	}

	fn abandon_funding_inner(
		&self,
		wallet: &mut PersistedWallet<KVStoreWalletPersister>,
		tx: &Transaction,
	) -> Result<(), Error> {
		self.abandon_funding_checked(wallet, tx, Abandoner::Release).map_err(|failure| match failure {
			AbandonFailure::Refused => Error::WalletOperationFailed,
			AbandonFailure::NotEvicted => Error::PersistenceFailed,
			AbandonFailure::Failed(error) => error,
		})
	}

	/// Like `abandon_funding_inner`, but keeps a refused release apart from
	/// a failed write. A rollback, or a release of a reservation that was
	/// never broadcast-ready, never lets retries resume.
	fn abandon_funding_checked(
		&self,
		wallet: &mut PersistedWallet<KVStoreWalletPersister>,
		tx: &Transaction,
		by: Abandoner,
	) -> Result<(), AbandonFailure> {
		let txid = tx.compute_txid();
		// A reservation that was never broadcast-ready (kept by a failed
		// rollback) must never be submitted, so releasing it keeps its
		// retries stopped on every outcome, like a rollback. A retry still
		// queued from an earlier, released reservation of the same txid
		// would otherwise run while this one is not broadcast-ready.
		let keep_stopped = by == Abandoner::Rollback
			|| self.local_spends.lock().unwrap().never_broadcast_ready(txid);
		// Stop new retries, then wait for a POST that already started. If that
		// attempt's outcome is ambiguous, keep the reservation.
		let stopped = if keep_stopped {
			self.broadcaster.stop_for_rollback(txid)
		} else {
			self.broadcaster.stop_for_release(txid)
		};
		match stopped {
			Ok(()) => {},
			Err(crate::tx_broadcaster::ReleaseRefused::InFlight) => {
				log_error!(
					self.logger,
					"Refusing to release {} while a broadcast attempt is still in flight; the reservation stays",
					txid
				);
				return Err(AbandonFailure::Refused);
			},
			Err(crate::tx_broadcaster::ReleaseRefused::Ambiguous) => {
				log_error!(
					self.logger,
					"Refusing to release {}: a broadcast attempt overlapped the release; retries stay stopped and a later release can proceed",
					txid
				);
				return Err(AbandonFailure::Refused);
			},
		}
		// BDK keeps a transaction evicted only while the eviction is not older
		// than its last-seen time. A reservation renewed after an earlier
		// release can be seen ahead of the clock, so evict after that too.
		let last_seen = wallet.tx_graph().get_tx_node(txid).and_then(|node| node.last_seen);
		let evicted_at = local_spends::now().max(last_seen.unwrap_or(0)).saturating_add(1);
		wallet.cancel_tx(tx);
		wallet.apply_evicted_txs([(txid, evicted_at)]);
		if wallet.persist(&mut self.persister.lock().unwrap()).is_err() {
			// Eviction did not stick. Keep the reservation. A release of a
			// broadcast-ready reservation lets its retries resume; a rollback
			// or a reservation that was never broadcast-ready does not.
			if !keep_stopped {
				self.broadcaster.resume_local_spend(txid);
			}
			return Err(AbandonFailure::NotEvicted);
		}
		self.local_spends.lock().unwrap().abandon(txid).map_err(AbandonFailure::Failed)
	}

	pub(crate) fn get_new_address(&self) -> Result<bitcoin::Address, Error> {
		let mut locked_wallet = self.inner.lock().unwrap();
		let mut locked_persister = self.persister.lock().unwrap();

		let address_info = locked_wallet.reveal_next_address(KeychainKind::External);
		locked_wallet.persist(&mut locked_persister).map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			Error::PersistenceFailed
		})?;
		Ok(address_info.address)
	}

	pub(crate) fn get_new_internal_address(&self) -> Result<bitcoin::Address, Error> {
		let mut locked_wallet = self.inner.lock().unwrap();
		let mut locked_persister = self.persister.lock().unwrap();

		let address_info = locked_wallet.next_unused_address(KeychainKind::Internal);
		locked_wallet.persist(&mut locked_persister).map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			Error::PersistenceFailed
		})?;
		Ok(address_info.address)
	}

	pub(crate) fn cancel_tx(&self, tx: &Transaction) -> Result<(), Error> {
		let mut locked_wallet = self.inner.lock().unwrap();
		let mut locked_persister = self.persister.lock().unwrap();

		locked_wallet.cancel_tx(tx);
		locked_wallet.persist(&mut locked_persister).map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			Error::PersistenceFailed
		})?;

		Ok(())
	}

	pub(crate) fn get_balances(
		&self,
		total_anchor_channels_reserve_sats: u64,
	) -> Result<(u64, u64), Error> {
		let balance = self.inner.lock().unwrap().balance();

		self.get_balances_inner(balance, total_anchor_channels_reserve_sats)
	}

	fn get_balances_inner(
		&self,
		balance: Balance,
		total_anchor_channels_reserve_sats: u64,
	) -> Result<(u64, u64), Error> {
		let (total, spendable) = (
			balance.total().to_sat(),
			balance.trusted_spendable().to_sat().saturating_sub(total_anchor_channels_reserve_sats),
		);

		Ok((total, spendable))
	}

	pub(crate) fn get_spendable_amount_sats(
		&self,
		total_anchor_channels_reserve_sats: u64,
	) -> Result<u64, Error> {
		self.get_balances(total_anchor_channels_reserve_sats).map(|(_, s)| s)
	}

	pub(crate) fn parse_and_validate_address(&self, address: &Address) -> Result<Address, Error> {
		Address::<NetworkUnchecked>::from_str(address.to_string().as_str())
			.map_err(|_| Error::InvalidAddress)?
			.require_network(self.config.network)
			.map_err(|_| Error::InvalidAddress)
	}

	pub(crate) fn send_to_address(
		&self,
		address: &bitcoin::Address,
		send_amount: OnchainSendAmount,
		fee_rate: Option<FeeRate>,
	) -> Result<Txid, Error> {
		self.send_with_fee_limit(address, send_amount, fee_rate, None, false)?
			.txid
			.ok_or(Error::WalletOperationFailed)
	}

	/// The miner fee of a transaction this wallet knows with all its inputs.
	pub(crate) fn transaction_fee_sats(&self, txid: Txid) -> Option<u64> {
		let wallet = self.inner.lock().unwrap();
		let tx = wallet.get_tx(txid)?.tx_node.tx;
		wallet.calculate_fee(&tx).ok().map(|fee| fee.to_sat())
	}

	/// Send with the fee held to `max_fee_sats` or, without it, to one tenth of the
	/// amount. `preview` builds the same transaction, reports its fee and signs,
	/// reserves and broadcasts nothing.
	#[allow(deprecated)]
	pub(crate) fn send_with_fee_limit(
		&self,
		address: &bitcoin::Address,
		send_amount: OnchainSendAmount,
		fee_rate: Option<FeeRate>,
		max_fee_sats: Option<u64>,
		preview: bool,
	) -> Result<OnchainSend, Error> {
		self.parse_and_validate_address(&address)?;

		// Use the set fee_rate or default to fee estimation.
		let fee_rate = match fee_rate {
			Some(rate) => rate,
			None => self.fee_estimator.wallet_rate(ConfirmationTarget::OnchainPayment)?,
		};

		let (tx, fee_sats, allowed_fee_sats) = {
			let mut locked_wallet = self.inner.lock().unwrap();

			// Prepare the tx_builder. We properly check the reserve requirements (again) further down.
			const DUST_LIMIT_SATS: u64 = 546;
			let tx_builder = match send_amount {
				OnchainSendAmount::ExactRetainingReserve { amount_sats, .. } => {
					let unavailable = self.local_spends.lock().unwrap().unavailable();
					let mut tx_builder = locked_wallet.build_tx();
					tx_builder.unspendable(unavailable);
					let amount = Amount::from_sat(amount_sats);
					tx_builder.add_recipient(address.script_pubkey(), amount).fee_rate(fee_rate);
					tx_builder
				}
				OnchainSendAmount::AllRetainingReserve { cur_anchor_reserve_sats }
					if cur_anchor_reserve_sats > DUST_LIMIT_SATS =>
				{
					let change_address_info = locked_wallet.peek_address(KeychainKind::Internal, 0);
					let balance = locked_wallet.balance();
					let spendable_amount_sats = self
						.get_balances_inner(balance, cur_anchor_reserve_sats)
						.map(|(_, s)| s)
						.unwrap_or(0);
					let tmp_tx = {
						let unavailable = self.local_spends.lock().unwrap().unavailable();
						let mut tmp_tx_builder = locked_wallet.build_tx();
						tmp_tx_builder.unspendable(unavailable);
						tmp_tx_builder
							.drain_wallet()
							.drain_to(address.script_pubkey())
							.add_recipient(
								change_address_info.address.script_pubkey(),
								Amount::from_sat(cur_anchor_reserve_sats),
							)
							.fee_rate(fee_rate);
						match tmp_tx_builder.finish() {
							Ok(psbt) => psbt.unsigned_tx,
							Err(err) => {
								log_error!(
									self.logger,
									"Failed to create temporary transaction: {}",
									err
								);
								return Err(err.into());
							}
						}
					};

					let estimated_tx_fee = locked_wallet.calculate_fee(&tmp_tx).map_err(|e| {
						log_error!(
							self.logger,
							"Failed to calculate fee of temporary transaction: {}",
							e
						);
						e
					})?;

					// 'cancel' the transaction to free up any used change addresses
					locked_wallet.cancel_tx(&tmp_tx);

					let estimated_spendable_amount = Amount::from_sat(
						spendable_amount_sats.saturating_sub(estimated_tx_fee.to_sat()),
					);

					if estimated_spendable_amount == Amount::ZERO {
						log_error!(self.logger,
							"Unable to send payment without infringing on Anchor reserves. Available: {}sats, estimated fee required: {}sats.",
							spendable_amount_sats,
							estimated_tx_fee,
						);
						return Err(Error::InsufficientFunds);
					}

					let unavailable = self.local_spends.lock().unwrap().unavailable();
					let mut tx_builder = locked_wallet.build_tx();
					tx_builder.unspendable(unavailable);
					tx_builder
						.add_recipient(address.script_pubkey(), estimated_spendable_amount)
						.fee_absolute(estimated_tx_fee);
					tx_builder
				}
				OnchainSendAmount::AllDrainingReserve
				| OnchainSendAmount::AllRetainingReserve { cur_anchor_reserve_sats: _ } => {
					let unavailable = self.local_spends.lock().unwrap().unavailable();
					let mut tx_builder = locked_wallet.build_tx();
					tx_builder.unspendable(unavailable);
					tx_builder.drain_wallet().drain_to(address.script_pubkey()).fee_rate(fee_rate);
					tx_builder
				}
			};

			let mut psbt = match tx_builder.finish() {
				Ok(psbt) => {
					log_trace!(self.logger, "Created PSBT: {:?}", psbt);
					psbt
				}
				Err(err) => {
					log_error!(self.logger, "Failed to create transaction: {}", err);
					return Err(err.into());
				}
			};

			// Check the reserve requirements (again) and return an error if they aren't met.
			match send_amount {
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats,
					cur_anchor_reserve_sats,
				} => {
					let balance = locked_wallet.balance();
					let spendable_amount_sats = self
						.get_balances_inner(balance, cur_anchor_reserve_sats)
						.map(|(_, s)| s)
						.unwrap_or(0);
					let tx_fee_sats = locked_wallet
						.calculate_fee(&psbt.unsigned_tx)
						.map_err(|e| {
							log_error!(
								self.logger,
								"Failed to calculate fee of candidate transaction: {}",
								e
							);
							e
						})?
						.to_sat();
					if spendable_amount_sats < amount_sats.saturating_add(tx_fee_sats) {
						log_error!(self.logger,
							"Unable to send payment due to insufficient funds. Available: {}sats, Required: {}sats + {}sats fee",
							spendable_amount_sats,
							amount_sats,
							tx_fee_sats,
						);
						return Err(Error::InsufficientFunds);
					}
				}
				OnchainSendAmount::AllRetainingReserve { cur_anchor_reserve_sats } => {
					let balance = locked_wallet.balance();
					let spendable_amount_sats = self
						.get_balances_inner(balance, cur_anchor_reserve_sats)
						.map(|(_, s)| s)
						.unwrap_or(0);
					let (sent, received) = locked_wallet.sent_and_received(&psbt.unsigned_tx);
					let drain_amount = sent - received;
					if spendable_amount_sats < drain_amount.to_sat() {
						log_error!(self.logger,
							"Unable to send payment due to insufficient funds. Available: {}sats, Required: {}",
							spendable_amount_sats,
							drain_amount,
						);
						return Err(Error::InsufficientFunds);
					}
				}
				_ => {}
			}

			let fee_sats = psbt.fee().map_err(|_| Error::OnchainTxCreationFailed)?.to_sat();
			let script = address.script_pubkey();
			let sent_sats: u64 = psbt
				.unsigned_tx
				.output
				.iter()
				.filter(|out| out.script_pubkey == script)
				.map(|out| out.value.to_sat())
				.sum();
			// A named rate above the ceiling is a mistake until the owner names the fee too:
			// on a large amount one tenth would not stop it.
			let limit_sats = if self.fee_estimator.is_above_ceiling(fee_rate) {
				0
			} else {
				sent_sats / MAX_FEE_SHARE_OF_AMOUNT
			};
			let allowed_fee_sats = max_fee_sats.unwrap_or(limit_sats);
			// A preview shows a fee that a send would refuse only for its share.
			if fee_sats > allowed_fee_sats && !(preview && max_fee_sats.is_none()) {
				locked_wallet.cancel_tx(&psbt.unsigned_tx);
				return Err(Error::OnchainFeeAboveLimit {
					fee_sats,
					sat_per_vb: fee_rate.to_sat_per_kwu().div_ceil(250),
					limit_sats: allowed_fee_sats,
				});
			}
			if preview {
				locked_wallet.cancel_tx(&psbt.unsigned_tx);
				return Ok(OnchainSend { txid: None, fee_sats, fee_rate, allowed_fee_sats });
			}

			match locked_wallet.sign(&mut psbt, SignOptions::default()) {
				Ok(finalized) => {
					if !finalized {
						return Err(Error::OnchainTxCreationFailed);
					}
				}
				Err(err) => {
					log_error!(self.logger, "Failed to create transaction: {}", err);
					return Err(err.into());
				}
			}

			let tx = psbt.extract_tx().map_err(|e| {
				log_error!(self.logger, "Failed to extract transaction: {}", e);
				e
			})?;
			self.record_outgoing_transaction(
				&mut locked_wallet,
				&tx,
				local_spends::SpendKind::Onchain,
			)?;
			(tx, fee_sats, allowed_fee_sats)
		};

		let txid = tx.compute_txid();
		self.arm_spend(txid);
		self.broadcaster.broadcast_transactions(&[&tx]);

		match send_amount {
			OnchainSendAmount::ExactRetainingReserve { amount_sats, .. } => {
				log_info!(
					self.logger,
					"Created new transaction {} sending {}sats on-chain to address {}",
					txid,
					amount_sats,
					address
				);
			}
			OnchainSendAmount::AllRetainingReserve { cur_anchor_reserve_sats } => {
				log_info!(
					self.logger,
					"Created new transaction {} sending available on-chain funds retaining a reserve of {}sats to address {}",
					txid,
					cur_anchor_reserve_sats,
					address,
				);
			}
			OnchainSendAmount::AllDrainingReserve => {
				log_info!(
					self.logger,
					"Created new transaction {} sending all available on-chain funds to address {}",
					txid,
					address
				);
			}
		}

		Ok(OnchainSend { txid: Some(txid), fee_sats, fee_rate, allowed_fee_sats })
	}

	pub(crate) fn select_confirmed_utxos(
		&self,
		must_spend: Vec<Input>,
		must_pay_to: &[TxOut],
		fee_rate: FeeRate,
	) -> Result<Vec<FundingTxInput>, ()> {
		let mut locked_wallet = self.inner.lock().unwrap();
		debug_assert!(matches!(
			locked_wallet.public_descriptor(KeychainKind::External),
			ExtendedDescriptor::Wpkh(_)
		));
		debug_assert!(matches!(
			locked_wallet.public_descriptor(KeychainKind::Internal),
			ExtendedDescriptor::Wpkh(_)
		));

		let unavailable = self.local_spends.lock().unwrap().unavailable();
		let mut tx_builder = locked_wallet.build_tx();
		tx_builder.unspendable(unavailable);
		tx_builder.only_witness_utxo();

		for input in &must_spend {
			let psbt_input = psbt::Input {
				witness_utxo: Some(input.previous_utxo.clone()),
				..Default::default()
			};
			let weight = Weight::from_wu(input.satisfaction_weight);
			tx_builder.add_foreign_utxo(input.outpoint, psbt_input, weight).map_err(|_| ())?;
		}

		for output in must_pay_to {
			tx_builder.add_recipient(output.script_pubkey.clone(), output.value);
		}

		tx_builder.fee_rate(fee_rate);
		tx_builder.exclude_unconfirmed();

		tx_builder
			.finish()
			.map_err(|e| {
				log_error!(self.logger, "Failed to select confirmed UTXOs: {}", e);
			})?
			.unsigned_tx
			.input
			.iter()
			.filter(|txin| must_spend.iter().all(|input| input.outpoint != txin.previous_output))
			.filter_map(|txin| {
				locked_wallet
					.tx_details(txin.previous_output.txid)
					.map(|tx_details| tx_details.tx.deref().clone())
					.map(|prevtx| FundingTxInput::new_p2wpkh(prevtx, txin.previous_output.vout))
			})
			.collect::<Result<Vec<_>, ()>>()
	}

	/// What a fee bump could be paid with now.
	pub(crate) fn fee_coins_sats(&self) -> Result<u64, Error> {
		let coins = self
			.list_confirmed_utxos_for_claim(None, true)
			.map_err(|_| Error::WalletOperationFailed)?;
		Ok(coins.iter().map(|coin| coin.output.value.to_sat()).sum())
	}

	/// On its way to a receive address, in no block yet: with a fee of at least this rate,
	/// and with a lower or unknown one. Change is not counted: it was this wallet's before.
	/// A send of this wallet can pay to a receive address too.
	pub(crate) fn arriving_sats(&self, rate: FeeRate) -> (u64, u64) {
		let wallet = self.inner.lock().unwrap();
		let (mut fast, mut slow) = (0, 0);
		for coin in wallet.list_unspent() {
			if coin.keychain != KeychainKind::External || coin.chain_position.is_confirmed() {
				continue;
			}
			let pays = wallet.get_tx(coin.outpoint.txid).is_some_and(|tx| {
				let fee = wallet.calculate_fee(&tx.tx_node.tx);
				fee.is_ok_and(|fee| fee >= rate * tx.tx_node.tx.weight())
			});
			*(if pays { &mut fast } else { &mut slow }) += coin.txout.value.to_sat();
		}
		(fast, slow)
	}

	/// Without transactions that another one has replaced.
	pub(crate) fn spends_of(&self, coins: &[bitcoin::OutPoint]) -> Vec<(bitcoin::OutPoint, Txid)> {
		let wallet = self.inner.lock().unwrap();
		let spends = wallet.transactions().flat_map(|known| {
			let txid = known.tx_node.txid;
			let inputs = known.tx_node.tx.input.iter().map(|input| input.previous_output);
			inputs.map(move |coin| (coin, txid)).collect::<Vec<_>>()
		});
		spends.filter(|(coin, _)| coins.contains(coin)).collect()
	}

	pub(crate) fn addresses_given_out(&self) -> [u32; 2] {
		let wallet = self.inner.lock().unwrap();
		[KeychainKind::External, KeychainKind::Internal]
			.map(|keychain| wallet.derivation_index(keychain).map_or(0, |index| index + 1))
	}

	fn list_confirmed_utxos_inner(&self) -> Result<Vec<Utxo>, ()> {
		self.list_confirmed_utxos_for_claim(None, false)
	}

	fn list_confirmed_utxos_for_claim(
		&self,
		claim: Option<bitcoin::OutPoint>,
		allow_other_bumps: bool,
	) -> Result<Vec<Utxo>, ()> {
		let locked_wallet = self.inner.lock().unwrap();
		let mut utxos = Vec::new();
		let confirmed_txs: std::collections::HashSet<Txid> = locked_wallet
			.transactions()
			.filter(|t| t.chain_position.is_confirmed())
			.map(|t| t.tx_node.txid)
			.collect();
		let local = self.local_spends.lock().unwrap();
		let unavailable = local.unavailable();
		let bump_inputs = local.bump_inputs(&confirmed_txs, claim, allow_other_bumps);
		drop(local);
		let unspent_confirmed_utxos = locked_wallet.list_output().filter(|u| {
			confirmed_txs.contains(&u.outpoint.txid)
				&& !self.config.locked_coins.contains(&u.outpoint)
				&& ((!u.is_spent && !unavailable.contains(&u.outpoint))
					|| bump_inputs.contains(&u.outpoint))
		});

		for u in unspent_confirmed_utxos {
			let script_pubkey = u.txout.script_pubkey;
			match script_pubkey.witness_version() {
				Some(version @ WitnessVersion::V0) => {
					// According to the SegWit rules of [BIP 141] a witness program is defined as:
					// > A scriptPubKey (or redeemScript as defined in BIP16/P2SH) that consists of
					// > a 1-byte push opcode (one of OP_0,OP_1,OP_2,.. .,OP_16) followed by a direct
					// > data push between 2 and 40 bytes gets a new special meaning. The value of
					// > the first push is called the "version byte". The following byte vector
					// > pushed is called the "witness program"."
					//
					// We therefore skip the first byte we just read via `witness_version` and use
					// the rest (i.e., the data push) as the raw bytes to construct the
					// `WitnessProgram` below.
					//
					// [BIP 141]: https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki#witness-program
					let witness_bytes = &script_pubkey.as_bytes()[2..];
					let witness_program =
						WitnessProgram::new(version, witness_bytes).map_err(|e| {
							log_error!(self.logger, "Failed to retrieve script payload: {}", e);
						})?;

					let wpkh = WPubkeyHash::from_slice(&witness_program.program().as_bytes())
						.map_err(|e| {
							log_error!(self.logger, "Failed to retrieve script payload: {}", e);
						})?;
					let utxo = Utxo::new_v0_p2wpkh(u.outpoint, u.txout.value, &wpkh);
					utxos.push(utxo);
				}
				Some(version @ WitnessVersion::V1) => {
					// According to the SegWit rules of [BIP 141] a witness program is defined as:
					// > A scriptPubKey (or redeemScript as defined in BIP16/P2SH) that consists of
					// > a 1-byte push opcode (one of OP_0,OP_1,OP_2,.. .,OP_16) followed by a direct
					// > data push between 2 and 40 bytes gets a new special meaning. The value of
					// > the first push is called the "version byte". The following byte vector
					// > pushed is called the "witness program"."
					//
					// We therefore skip the first byte we just read via `witness_version` and use
					// the rest (i.e., the data push) as the raw bytes to construct the
					// `WitnessProgram` below.
					//
					// [BIP 141]: https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki#witness-program
					let witness_bytes = &script_pubkey.as_bytes()[2..];
					let witness_program =
						WitnessProgram::new(version, witness_bytes).map_err(|e| {
							log_error!(self.logger, "Failed to retrieve script payload: {}", e);
						})?;

					XOnlyPublicKey::from_slice(&witness_program.program().as_bytes()).map_err(
						|e| {
							log_error!(self.logger, "Failed to retrieve script payload: {}", e);
						},
					)?;

					let utxo = Utxo {
						outpoint: u.outpoint,
						output: TxOut {
							value: u.txout.value,
							script_pubkey: ScriptBuf::new_witness_program(&witness_program),
						},
						satisfaction_weight: 1 /* empty script_sig */ * WITNESS_SCALE_FACTOR as u64 +
							1 /* witness items */ + 1 /* schnorr sig len */ + 64, // schnorr sig
					};
					utxos.push(utxo);
				}
				Some(version) => {
					log_error!(self.logger, "Unexpected witness version: {}", version,);
				}
				None => {
					log_error!(
						self.logger,
						"Tried to use a non-witness script. This must never happen."
					);
					panic!("Tried to use a non-witness script. This must never happen.");
				}
			}
		}

		Ok(utxos)
	}

	#[allow(deprecated)]
	fn get_change_script_inner(&self) -> Result<ScriptBuf, ()> {
		let mut locked_wallet = self.inner.lock().unwrap();
		let mut locked_persister = self.persister.lock().unwrap();

		let address_info = locked_wallet.next_unused_address(KeychainKind::Internal);
		locked_wallet.persist(&mut locked_persister).map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			()
		})?;
		Ok(address_info.address.script_pubkey())
	}

	#[allow(deprecated)]
	pub(crate) fn sign_owned_inputs(&self, unsigned_tx: Transaction) -> Result<Transaction, ()> {
		let locked_wallet = self.inner.lock().unwrap();

		let mut psbt = Psbt::from_unsigned_tx(unsigned_tx).map_err(|e| {
			log_error!(self.logger, "Failed to construct PSBT: {}", e);
		})?;
		for (i, txin) in psbt.unsigned_tx.input.iter().enumerate() {
			if let Some(utxo) = locked_wallet.get_utxo(txin.previous_output) {
				debug_assert!(!utxo.is_spent);
				psbt.inputs[i] = locked_wallet.get_psbt_input(utxo, None, true).map_err(|e| {
					log_error!(self.logger, "Failed to construct PSBT input: {}", e);
				})?;
			}
		}

		let mut sign_options = SignOptions::default();
		sign_options.trust_witness_utxo = true;

		match locked_wallet.sign(&mut psbt, sign_options) {
			Ok(finalized) => debug_assert!(!finalized),
			Err(e) => {
				log_error!(self.logger, "Failed to sign owned inputs: {}", e);
				return Err(());
			}
		}

		match psbt.extract_tx() {
			Ok(tx) => Ok(tx),
			Err(bitcoin::psbt::ExtractTxError::MissingInputValue { tx }) => Ok(tx),
			Err(e) => {
				log_error!(self.logger, "Failed to extract transaction: {}", e);
				Err(())
			}
		}
	}

	#[allow(deprecated)]
	fn sign_psbt_inner(&self, mut psbt: Psbt) -> Result<Transaction, ()> {
		let mut locked_wallet = self.inner.lock().unwrap();

		self.local_spends.lock().unwrap().check_bump(&psbt.unsigned_tx)?;

		// While BDK populates both `witness_utxo` and `non_witness_utxo` fields, LDK does not. As
		// BDK by default doesn't trust the witness UTXO to account for the Segwit bug, we must
		// disable it here as otherwise we fail to sign.
		let mut sign_options = SignOptions::default();
		sign_options.trust_witness_utxo = true;

		match locked_wallet.sign(&mut psbt, sign_options) {
			Ok(_finalized) => {
				// BDK will fail to finalize for all LDK-provided inputs of the PSBT. Unfortunately
				// we can't check more fine grained if it succeeded for all the other inputs here,
				// so we just ignore the returned `finalized` bool.
			}
			Err(err) => {
				log_error!(self.logger, "Failed to sign transaction: {}", err);
				return Err(());
			}
		}

		let tx = psbt.extract_tx().map_err(|e| {
			log_error!(self.logger, "Failed to extract transaction: {}", e);
			()
		})?;

		self.record_outgoing_transaction(&mut locked_wallet, &tx, local_spends::SpendKind::Bump)
			.map_err(|_| ())?;
		Ok(tx)
	}
}

impl Listen for Wallet {
	fn filtered_block_connected(
		&self,
		_header: &bitcoin::block::Header,
		_txdata: &lightning::chain::transaction::TransactionData,
		_height: u32,
	) {
		debug_assert!(false, "Syncing filtered blocks is currently not supported");
		// As far as we can tell this would be a no-op anyways as we don't have to tell BDK about
		// the header chain of intermediate blocks. According to the BDK team, it's sufficient to
		// only connect full blocks starting from the last point of disagreement.
	}

	fn block_connected(&self, block: &bitcoin::Block, height: u32) {
		let mut locked_wallet = self.inner.lock().unwrap();

		let pre_checkpoint = locked_wallet.latest_checkpoint();
		if pre_checkpoint.height() != height - 1
			|| pre_checkpoint.hash() != block.header.prev_blockhash
		{
			log_debug!(
				self.logger,
				"Detected reorg while applying a connected block to on-chain wallet: new block with hash {} at height {}",
				block.header.block_hash(),
				height
			);
		}

		match locked_wallet.apply_block(block, height) {
			Ok(()) => {
				if let Err(e) = self.update_payment_store(&mut *locked_wallet) {
					log_error!(self.logger, "Failed to update payment store: {}", e);
					return;
				}
			}
			Err(e) => {
				log_error!(
					self.logger,
					"Failed to apply connected block to on-chain wallet: {}",
					e
				);
				return;
			}
		};

		let mut locked_persister = self.persister.lock().unwrap();
		match locked_wallet.persist(&mut locked_persister) {
			Ok(_) => (),
			Err(e) => {
				log_error!(self.logger, "Failed to persist on-chain wallet: {}", e);
				return;
			}
		};
		if let Err(e) = self.reconcile_confirmed_spends(&locked_wallet) {
			log_error!(self.logger, "Failed to update confirmed spend reservations: {}", e);
		}
	}

	fn blocks_disconnected(&self, _fork_point_block: BestBlock) {
		// This is a no-op as we don't have to tell BDK about disconnections. According to the BDK
		// team, it's sufficient in case of a reorg to always connect blocks starting from the last
		// point of disagreement.
	}
}

impl WalletSource for Wallet {
	fn list_confirmed_utxos<'a>(
		&'a self,
	) -> Pin<Box<dyn Future<Output = Result<Vec<Utxo>, ()>> + Send + 'a>> {
		Box::pin(async move { self.list_confirmed_utxos_inner() })
	}

	fn get_change_script<'a>(
		&'a self,
	) -> Pin<Box<dyn Future<Output = Result<ScriptBuf, ()>> + Send + 'a>> {
		Box::pin(async move { self.get_change_script_inner() })
	}

	fn sign_psbt<'a>(
		&'a self,
		psbt: Psbt,
	) -> Pin<Box<dyn Future<Output = Result<Transaction, ()>> + Send + 'a>> {
		Box::pin(async move { self.sign_psbt_inner(psbt) })
	}
}

/// Similar to [`KeysManager`], but overrides the destination and shutdown scripts so they are
/// directly spendable by the BDK wallet.
pub(crate) struct WalletKeysManager {
	inner: KeysManager,
	wallet: Arc<Wallet>,
	logger: Arc<Logger>,
}

impl WalletKeysManager {
	/// Constructs a `WalletKeysManager` that overrides the destination and shutdown scripts.
	///
	/// See [`KeysManager::new`] for more information on `seed`, `starting_time_secs`, and
	/// `starting_time_nanos`.
	pub fn new(
		seed: &[u8; 32],
		starting_time_secs: u64,
		starting_time_nanos: u32,
		wallet: Arc<Wallet>,
		logger: Arc<Logger>,
	) -> Self {
		let inner = KeysManager::new(seed, starting_time_secs, starting_time_nanos, true);
		Self { inner, wallet, logger }
	}

	pub fn sign_message(&self, msg: &[u8]) -> String {
		message_signing::sign(msg, &self.inner.get_node_secret_key())
	}

	pub fn get_node_secret_key(&self) -> SecretKey {
		self.inner.get_node_secret_key()
	}

	pub fn verify_signature(&self, msg: &[u8], sig: &str, pkey: &PublicKey) -> bool {
		message_signing::verify(msg, sig, pkey)
	}
}

impl NodeSigner for WalletKeysManager {
	fn get_node_id(&self, recipient: Recipient) -> Result<PublicKey, ()> {
		self.inner.get_node_id(recipient)
	}

	fn ecdh(
		&self,
		recipient: Recipient,
		other_key: &PublicKey,
		tweak: Option<&Scalar>,
	) -> Result<SharedSecret, ()> {
		self.inner.ecdh(recipient, other_key, tweak)
	}

	fn get_expanded_key(&self) -> ExpandedKey {
		self.inner.get_expanded_key()
	}

	fn get_peer_storage_key(&self) -> PeerStorageKey {
		self.inner.get_peer_storage_key()
	}

	fn get_receive_auth_key(&self) -> lightning::sign::ReceiveAuthKey {
		self.inner.get_receive_auth_key()
	}

	fn sign_invoice(
		&self,
		invoice: &RawBolt11Invoice,
		recipient: Recipient,
	) -> Result<RecoverableSignature, ()> {
		self.inner.sign_invoice(invoice, recipient)
	}

	fn sign_gossip_message(&self, msg: UnsignedGossipMessage<'_>) -> Result<Signature, ()> {
		self.inner.sign_gossip_message(msg)
	}

	fn sign_bolt12_invoice(
		&self,
		invoice: &lightning::offers::invoice::UnsignedBolt12Invoice,
	) -> Result<bitcoin::secp256k1::schnorr::Signature, ()> {
		self.inner.sign_bolt12_invoice(invoice)
	}
	fn sign_message(&self, msg: &[u8]) -> Result<String, ()> {
		self.inner.sign_message(msg)
	}
}

impl OutputSpender for WalletKeysManager {
	/// See [`KeysManager::spend_spendable_outputs`] for documentation on this method.
	/// Only the output sweeper calls it, and tries again after an error.
	fn spend_spendable_outputs(
		&self,
		descriptors: &[&SpendableOutputDescriptor],
		outputs: Vec<TxOut>,
		change_destination_script: ScriptBuf,
		feerate_sat_per_1000_weight: u32,
		locktime: Option<LockTime>,
		secp_ctx: &Secp256k1<All>,
	) -> Result<Transaction, ()> {
		let tx = self.inner.spend_spendable_outputs(
			descriptors,
			outputs,
			change_destination_script,
			feerate_sat_per_1000_weight,
			locktime,
			secp_ctx,
		);
		let value_sats: u64 = descriptors
			.iter()
			.map(|descriptor| match descriptor {
				SpendableOutputDescriptor::StaticOutput { output, .. } => output.value.to_sat(),
				SpendableOutputDescriptor::DelayedPaymentOutput(d) => d.output.value.to_sat(),
				SpendableOutputDescriptor::StaticPaymentOutput(d) => d.output.value.to_sat(),
			})
			.sum();
		// No transaction at all: the fee would take everything.
		let swept_sats = tx.as_ref().map_or(0, |tx| {
			tx.output.iter().map(|output| output.value.to_sat()).sum()
		});
		let fee_sats = value_sats.saturating_sub(swept_sats);
		let fine = self.wallet.fee_estimator.sweep_may_pay(
			value_sats,
			fee_sats,
			feerate_sat_per_1000_weight,
		);
		if fine && tx.is_err() {
			log_error!(self.logger, "Failed to build the sweep of a closed channel's coins.");
		}
		// An owner who is moving the node waits for these coins: do not hold them.
		if !fine && !self.wallet.config.cooperative_close_only {
			return Err(());
		}
		tx
	}
}

impl EntropySource for WalletKeysManager {
	fn get_secure_random_bytes(&self) -> [u8; 32] {
		self.inner.get_secure_random_bytes()
	}
}

impl SignerProvider for WalletKeysManager {
	type EcdsaSigner = InMemorySigner;

	fn generate_channel_keys_id(&self, inbound: bool, user_channel_id: u128) -> [u8; 32] {
		self.inner.generate_channel_keys_id(inbound, user_channel_id)
	}

	fn derive_channel_signer(&self, channel_keys_id: [u8; 32]) -> Self::EcdsaSigner {
		self.inner.derive_channel_signer(channel_keys_id)
	}

	fn get_destination_script(&self, _channel_keys_id: [u8; 32]) -> Result<ScriptBuf, ()> {
		let address = self.wallet.get_new_address().map_err(|e| {
			log_error!(self.logger, "Failed to retrieve new address from wallet: {}", e);
		})?;
		Ok(address.script_pubkey())
	}

	fn get_shutdown_scriptpubkey(&self) -> Result<ShutdownScript, ()> {
		let address = self.wallet.get_new_address().map_err(|e| {
			log_error!(self.logger, "Failed to retrieve new address from wallet: {}", e);
		})?;

		match address.witness_program() {
			Some(program) => ShutdownScript::new_witness_program(&program).map_err(|e| {
				log_error!(self.logger, "Invalid shutdown script: {:?}", e);
			}),
			_ => {
				log_error!(
					self.logger,
					"Tried to use a non-witness address. This must never happen."
				);
				panic!("Tried to use a non-witness address. This must never happen.");
			}
		}
	}
}

impl ChangeDestinationSource for WalletKeysManager {
	fn get_change_destination_script<'a>(
		&'a self,
	) -> Pin<Box<dyn Future<Output = Result<ScriptBuf, ()>> + Send + 'a>> {
		let wallet = Arc::clone(&self.wallet);
		let logger = Arc::clone(&self.logger);
		Box::pin(async move {
			wallet
				.get_new_internal_address()
				.map_err(|e| {
					log_error!(logger, "Failed to retrieve new address from wallet: {}", e);
				})
				.map(|addr| addr.script_pubkey())
				.map_err(|_| ())
		})
	}
}

#[cfg(test)]
#[path = "money_tests.rs"]
mod bitsov_money_tests;
