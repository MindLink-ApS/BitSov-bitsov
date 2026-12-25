//! Recovery uses only public scripts and chain transactions, never channel state.

/// A block arrived in the middle of a read that is about one tip.
const MOVED: &str = "a new block arrived while the chain was read; try again";
fn moved() -> ChainError {
    ChainError::Backend(MOVED.into())
}
/// These reads take moments: do them again for the new tip.
macro_rules! steady {
    ($read:expr) => {{
        let mut left = 10;
        loop {
            left -= 1;
            match $read.await {
                Err(ChainError::Backend(reason)) if reason == MOVED && left > 0 => {
                    tokio::time::sleep(Duration::from_millis(200)).await
                }
                result => break result,
            }
        }
    }};
}

mod bitcoind;
mod coins;
mod electrum;
mod esplora;
pub use bitcoind::{WalletCoin, WalletCoins};
pub(crate) use coins::Strangers;

use async_trait::async_trait;
use bitcoin::{Transaction, Txid};
use konsensus_core::traits::chain::ChainError;
use konsensus_recovery::{FoundOutput, OutputKind, RecoveryScript, Scanner};
use std::time::Duration;

/// Active-chain transaction, authenticated by recomputing its txid.
#[derive(Clone, Debug)]
pub struct ChainTransaction {
    pub transaction: Transaction,
    pub confirmations: u32,
}

#[async_trait]
pub trait RecoveryChain: Scanner<Error = ChainError> + Send + Sync {
    /// Confirmed spending transaction for a known channel funding output.
    async fn funding_spend(
        &self,
        outpoint: bitcoin::OutPoint,
    ) -> Result<Option<ChainTransaction>, ChainError>;
    async fn transaction(&self, txid: Txid) -> Result<Option<ChainTransaction>, ChainError>;
    /// The transaction that made `output`. An output that is still unspent says
    /// in which block it is, so a source without an index finds it at any age.
    async fn transaction_of(
        &self,
        output: &FoundOutput,
    ) -> Result<Option<ChainTransaction>, ChainError> {
        self.transaction(output.outpoint.txid).await
    }
    /// Confirmations of exactly this output while it is unspent, from a source that
    /// can tell without the block that holds it. The id commits to the whole
    /// transaction, so this proves it as well. `None`: spent, or not to be told so.
    async fn unspent_depth(&self, _output: &FoundOutput) -> Result<Option<u32>, ChainError> {
        Ok(None)
    }
    /// Includes mempool spends; fails closed on a changing tip or unknown prevout.
    async fn recheck(&self, outputs: &[FoundOutput]) -> Result<bool, ChainError>;
    /// Which of these are there and unspent, also in the mempool, and at what depth.
    async fn unspent(&self, outputs: &[FoundOutput]) -> Result<Vec<Option<u32>>, ChainError> {
        let scripts: Vec<_> = outputs
            .iter()
            .map(|output| RecoveryScript {
                key_index: 0,
                kind: OutputKind::StaticRemoteKey,
                script_pubkey: output.txout.script_pubkey.clone(),
            })
            .collect();
        let found = self.scan(&scripts).await?;
        let depth = |output: &FoundOutput| {
            let mut found = found.iter();
            let same = found.find(|f| f.outpoint == output.outpoint);
            same.map(|f| f.confirmations)
        };
        Ok(outputs.iter().map(depth).collect())
    }
    /// Why the source would not take this transaction now, asked before the owner's
    /// consent. `None`: it would, or this source cannot say so beforehand.
    async fn refusal(&self, _tx: &Transaction, _fee_sats: u64) -> Option<String> {
        None
    }
    async fn broadcast(&self, tx: &Transaction) -> Result<(), ChainError>;
}

fn invalid() -> ChainError {
    ChainError::Backend("invalid or inconsistent recovery chain response".into())
}
fn decode(raw: &str, txid: Txid) -> Result<Transaction, ChainError> {
    let bytes = hex::decode(raw).map_err(|_| invalid())?;
    let tx: Transaction = bitcoin::consensus::deserialize(&bytes).map_err(|_| invalid())?;
    if tx.compute_txid() != txid {
        return Err(invalid());
    }
    Ok(tx)
}
fn depth(tip: u32, height: u32) -> Result<u32, ChainError> {
    if height == 0 {
        return Ok(0);
    }
    tip.checked_sub(height)
        .and_then(|n| n.checked_add(1))
        .ok_or_else(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn confirmation_depth_refuses_future_height() {
        assert_eq!(depth(10, 10).unwrap(), 1);
        assert_eq!(depth(10, 0).unwrap(), 0);
        assert!(depth(10, 11).is_err());
    }
    #[test]
    fn raw_transaction_must_match_requested_txid() {
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        assert!(decode(
            &bitcoin::consensus::encode::serialize_hex(&tx),
            "abababababababababababababababababababababababababababababababab"
                .parse()
                .unwrap()
        )
        .is_err());
    }
}

#[cfg(test)]
mod adapters_tests;
#[cfg(test)]
mod coins_tests;
