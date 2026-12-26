//! Coins of a wallet restored from its words, found outside of block sync.
use super::*;

/// A confirmed transaction that pays a restored wallet, or spends a coin that was
/// imported before, and its block.
#[derive(Debug, Clone)]
pub struct RestoredCoin {
	/// The full transaction. The caller has checked its id.
	pub transaction: Transaction,
	/// The height of its block.
	pub height: u32,
	/// The hash of its block.
	pub block_hash: bitcoin::BlockHash,
	/// The time in the header of its block.
	pub block_time: u64,
}

/// The address that the first scan of a wallet has come to. A handle: it can be
/// read while the scan runs. Receive addresses come first, then change addresses.
#[derive(Clone, Default)]
pub struct FirstScanPosition(Arc<Mutex<Option<(KeychainKind, u32)>>>);

impl FirstScanPosition {
	pub(super) fn set(&self, keychain: KeychainKind, index: u32) {
		*self.0.lock().unwrap() = Some((keychain, index));
	}
	/// Whether it is at change addresses, and the number. `None` before it began.
	pub fn get(&self) -> Option<(bool, u32)> {
		self.0.lock().unwrap().map(|(keychain, index)| (keychain == KeychainKind::Internal, index))
	}
}

impl Wallet {
	pub(crate) fn first_scan_position(&self) -> FirstScanPosition {
		self.first_scan.clone()
	}

	/// Receive address 0, watched from now on, whether or not it was used before.
	pub(crate) fn first_address(&self) -> Result<Address, Error> {
		let mut wallet = self.inner.lock().unwrap();
		let _ = wallet.reveal_addresses_to(KeychainKind::External, 0);
		wallet.persist(&mut self.persister.lock().unwrap()).map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			Error::PersistenceFailed
		})?;
		Ok(wallet.peek_address(KeychainKind::External, 0).address)
	}

	/// Block sync of a fresh wallet starts at the tip of that day, so it never
	/// meets older coins. This adds them with their blocks. The wallet's tip does
	/// not move: block sync goes on where it was, and brings every block above it.
	///
	/// Receive and change addresses up to `known` count as given out: they are
	/// watched from now on, and new receive addresses begin after them. Change goes
	/// to the lowest address without a transaction here, as in any wallet.
	///
	/// Coins above the wallet's tip are left to block sync. The returned height is
	/// that tip. If it is above the height at which the coins were listed, blocks
	/// may have passed unwatched: list and import again. Doing so is harmless.
	pub(crate) fn import_restored_coins(
		&self,
		coins: &[RestoredCoin],
		known: [Option<u32>; 2],
	) -> Result<u32, Error> {
		let mut wallet = self.inner.lock().unwrap();
		let mut chain = wallet.latest_checkpoint();
		let tip = chain.height();
		let mut update = Update::default();
		for (keychain, index) in
			[KeychainKind::External, KeychainKind::Internal].into_iter().zip(known)
		{
			if let Some(index) = index {
				update.last_active_indices.insert(keychain, index);
			}
		}
		for coin in coins.iter().filter(|coin| coin.height <= tip) {
			let block_id = bdk_chain::BlockId { height: coin.height, hash: coin.block_hash };
			// Another block at this height: one of the two views is being reorged
			// away. Inserting it would throw away the wallet's own tip.
			if chain.get(coin.height).is_some_and(|known| known.hash() != coin.block_hash) {
				log_error!(self.logger, "Restored coin is in a block the wallet does not know");
				return Err(Error::WalletOperationFailed);
			}
			chain = chain.insert(block_id);
			let txid = coin.transaction.compute_txid();
			update.tx_update.txs.push(Arc::new(coin.transaction.clone()));
			update.tx_update.anchors.insert((
				bdk_chain::ConfirmationBlockTime { block_id, confirmation_time: coin.block_time },
				txid,
			));
		}
		update.chain = Some(chain);
		wallet.apply_update(update).map_err(|e| {
			log_error!(self.logger, "Failed to add restored coins: {}", e);
			Error::WalletOperationFailed
		})?;
		let mut persister = self.persister.lock().unwrap();
		wallet.persist(&mut persister).map_err(|e| {
			log_error!(self.logger, "Failed to persist restored coins: {}", e);
			Error::PersistenceFailed
		})?;
		drop(persister);
		self.update_payment_store(&mut *wallet)?;
		Ok(tip)
	}
}
