use super::*;
use crate::EsploraProvider;
use bitcoin::{
    hashes::{sha256, Hash},
    OutPoint, ScriptBuf,
};
use konsensus_recovery::RecoveryScript;
use serde::Deserialize;

#[derive(Deserialize)]
struct Status {
    confirmed: bool,
    block_height: Option<u32>,
    block_hash: Option<String>,
}
#[derive(Deserialize)]
struct Utxo {
    txid: Txid,
    vout: u32,
    value: u64,
    status: Status,
}
#[derive(Deserialize)]
struct Outspend {
    spent: bool,
    txid: Option<Txid>,
}

/// Pauses in a row for one question. A server's own pause is five minutes at most.
const MOST_WAITING: Duration = Duration::from_secs(30 * 60);

impl EsploraProvider {
    /// Waits while the servers want no more requests, and goes on where it was: a
    /// scan is thousands of questions, and beginning again would end the same way.
    async fn recovery_text(&self, path: &str) -> Result<String, ChainError> {
        let (mut waited, mut asked_again) = (Duration::ZERO, 0);
        loop {
            let error = match self.get_text(path).await {
                Err(error @ ChainError::NotAvailable(_)) => error,
                answer => return answer,
            };
            match self.cooldown() {
                Some(delay) if waited < MOST_WAITING => {
                    waited += delay;
                    tokio::time::sleep(delay + Duration::from_millis(100)).await;
                }
                Some(_) => return Err(ChainError::NotAvailable("this Esplora server limits the number of requests and has not answered for half an hour. Use a Bitcoin Core or an Electrum server, or run the same command again later".into())),
                // The pause is over, and another reader is just asking.
                None if self.limited() && asked_again < 10 => {
                    asked_again += 1;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                None => return Err(error),
            }
        }
    }
    async fn recovery_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<T, ChainError> {
        serde_json::from_str(&self.recovery_text(path).await?).map_err(|_| invalid())
    }
    async fn recovery_tip(&self) -> Result<(String, u32), ChainError> {
        let hash = self.recovery_text("/blocks/tip/hash").await?;
        let v: serde_json::Value = self.recovery_json(&format!("/block/{hash}")).await?;
        let height = v["height"]
            .as_u64()
            .and_then(|n| n.try_into().ok())
            .ok_or_else(invalid)?;
        Ok((hash, height))
    }
    async fn recovery_depth(&self, status: &Status, tip: u32) -> Result<u32, ChainError> {
        if !status.confirmed {
            return Ok(0);
        }
        let height = status.block_height.ok_or_else(invalid)?;
        let hash = self
            .recovery_text(&format!("/block-height/{height}"))
            .await?;
        if Some(&hash) != status.block_hash.as_ref() {
            return Err(moved());
        }
        depth(tip, height)
    }
    async fn recovery_scan(&self, scripts: &[ScriptBuf]) -> Result<Vec<FoundOutput>, ChainError> {
        let mut outputs = Vec::new();
        let mut statuses = Vec::new();
        for script in scripts {
            // Esplora's scripthash endpoint uses SHA256 in display byte order.
            let hash = sha256::Hash::hash(script.as_bytes());
            let utxos: Vec<Utxo> = self
                .recovery_json(&format!("/scripthash/{hash}/utxo"))
                .await?;
            for utxo in utxos {
                let raw = self
                    .recovery_text(&format!("/tx/{}/hex", utxo.txid))
                    .await?;
                let tx = decode(&raw, utxo.txid)?;
                let txout = tx
                    .output
                    .get(utxo.vout as usize)
                    .ok_or_else(invalid)?
                    .clone();
                if txout.script_pubkey != *script || txout.value.to_sat() != utxo.value {
                    return Err(invalid());
                }
                let outspend: Outspend = self
                    .recovery_json(&format!("/tx/{}/outspend/{}", utxo.txid, utxo.vout))
                    .await?;
                if outspend.spent {
                    continue;
                }
                outputs.push(FoundOutput {
                    outpoint: OutPoint {
                        txid: utxo.txid,
                        vout: utxo.vout,
                    },
                    txout,
                    confirmations: 0,
                });
                statuses.push(utxo.status);
            }
        }
        // Discovering 2,000 scripts can span several blocks. Authenticate all
        // discovered outputs against a fresh tip in a short final window,
        // rather than requiring the entire HTTP scan to finish within one block.
        // Approval separately rechecks every exact input, including mempool spends.
        let mut left = 10;
        loop {
            let tip = self.recovery_tip().await?;
            for (output, status) in outputs.iter_mut().zip(&statuses) {
                output.confirmations = self.recovery_depth(status, tip.1).await?;
            }
            if self.recovery_tip().await? == tip {
                break;
            }
            left -= 1;
            if left == 0 {
                return Err(moved());
            }
        }
        outputs.sort_by_key(|o| o.outpoint);
        outputs.dedup_by_key(|o| o.outpoint);
        Ok(outputs)
    }
    async fn recovery_transaction(
        &self,
        txid: Txid,
    ) -> Result<Option<ChainTransaction>, ChainError> {
        let tip = self.recovery_tip().await?;
        let raw = match self.recovery_text(&format!("/tx/{txid}/hex")).await {
            // A server that has a tip and not this transaction. The caller decides
            // what that means; it never leads to another broadcast by itself.
            Err(ChainError::Backend(reason)) if reason.ends_with("404 Not Found") => {
                return Err(ChainError::TxNotFound("not on this Esplora server".into()))
            }
            raw => raw?,
        };
        let transaction = decode(&raw, txid)?;
        let status: Status = self.recovery_json(&format!("/tx/{txid}/status")).await?;
        let confirmations = self.recovery_depth(&status, tip.1).await?;
        if self.recovery_tip().await? != tip {
            return Err(moved());
        }
        Ok(Some(ChainTransaction {
            transaction,
            confirmations,
        }))
    }
}
#[async_trait]
impl Scanner for EsploraProvider {
    type Error = ChainError;
    async fn scan(&self, scripts: &[RecoveryScript]) -> Result<Vec<FoundOutput>, ChainError> {
        let scripts: Vec<_> = scripts.iter().map(|s| s.script_pubkey.clone()).collect();
        steady!(self.recovery_scan(&scripts))
    }
}
#[async_trait]
impl RecoveryChain for EsploraProvider {
    async fn funding_spend(
        &self,
        outpoint: OutPoint,
    ) -> Result<Option<ChainTransaction>, ChainError> {
        let spent: Outspend = self
            .recovery_json(&format!("/tx/{}/outspend/{}", outpoint.txid, outpoint.vout))
            .await?;
        if !spent.spent {
            return Ok(None);
        }
        let tx = self
            .transaction(spent.txid.ok_or_else(invalid)?)
            .await?
            .ok_or_else(invalid)?;
        if !tx
            .transaction
            .input
            .iter()
            .any(|i| i.previous_output == outpoint)
        {
            return Err(invalid());
        }
        Ok((tx.confirmations > 0).then_some(tx))
    }
    async fn transaction(&self, txid: Txid) -> Result<Option<ChainTransaction>, ChainError> {
        steady!(self.recovery_transaction(txid))
    }
    async fn recheck(&self, outputs: &[FoundOutput]) -> Result<bool, ChainError> {
        let scripts: Vec<_> = outputs
            .iter()
            .map(|o| o.txout.script_pubkey.clone())
            .collect();
        let live = steady!(self.recovery_scan(&scripts))?;
        Ok(outputs.iter().all(|o| {
            live.iter()
                .any(|v| v.outpoint == o.outpoint && v.txout == o.txout && v.confirmations > 0)
        }))
    }
    async fn broadcast(&self, tx: &Transaction) -> Result<(), ChainError> {
        let raw = bitcoin::consensus::encode::serialize_hex(tx);
        let mut waited = Duration::ZERO;
        let result = loop {
            match self.recovery_broadcast(&raw).await {
                // Not looked at. That is no refusal of the transaction: ask again.
                Err(ChainError::NotAvailable(reason)) if reason == crate::esplora::TOO_MANY => {
                    if waited >= MOST_WAITING {
                        return Err(ChainError::Connection(reason));
                    }
                    let delay = self.cooldown().unwrap_or(Duration::from_secs(1));
                    waited += delay;
                    tokio::time::sleep(delay + Duration::from_millis(100)).await;
                }
                answer => break answer?,
            }
        };
        if result != crate::bearer::KNOWN && result.trim() != tx.compute_txid().to_string() {
            return Err(invalid());
        }
        Ok(())
    }
}
