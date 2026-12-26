use super::{coins::Coins, *};
use crate::BitcoindProvider;
use bitcoin::{Amount, Denomination, OutPoint, ScriptBuf, TxOut};
use konsensus_recovery::{RecoveryScript, Scanner};
use serde_json::{json, Value};
use std::collections::HashSet;

pub(super) fn parsed<T: std::str::FromStr>(v: &Value) -> Result<T, ChainError> {
    v.as_str()
        .and_then(|text| text.parse().ok())
        .ok_or_else(invalid)
}
pub(super) fn number(v: &Value) -> Result<u32, ChainError> {
    v.as_u64()
        .and_then(|n| n.try_into().ok())
        .ok_or_else(invalid)
}
pub(super) fn txout(v: &Value) -> Result<TxOut, ChainError> {
    let script = v["scriptPubKey"]["hex"]
        .as_str()
        .or_else(|| v["scriptPubKey"].as_str())
        .ok_or_else(invalid)?;
    let amount = v
        .get("value")
        .or_else(|| v.get("amount"))
        .ok_or_else(invalid)?;
    Ok(TxOut {
        value: Amount::from_float_in(amount.as_f64().ok_or_else(invalid)?, Denomination::Bitcoin)
            .map_err(|_| invalid())?,
        script_pubkey: ScriptBuf::from_hex(script).map_err(|_| invalid())?,
    })
}
/// How far back the close of a channel that paid this box nothing is looked for.
const CLOSE_SEARCH_BLOCKS: u32 = 4_320;
impl BitcoindProvider {
    async fn recovery_tip(&self) -> Result<Value, ChainError> {
        let (_, hash) = coins::tip(&mut |method, params| self.rpc(method, params)).await?;
        Ok(hash.to_string().into())
    }
}
/// Unspent coins of a restored wallet, as Core's list of all unspent coins has
/// them. That list has no age limit and a pruned Core keeps it whole.
pub struct WalletCoins {
    /// The coins are as they were after the block at this height.
    pub height: u32,
    pub coins: Vec<WalletCoin>,
    /// Coins of the answer before this one that have been spent since, each
    /// with the transaction that spent it.
    pub spent: Vec<WalletCoin>,
    /// Every script a coin was seen on since the first look, spent or not, also
    /// when only an unconfirmed transaction spends it.
    pub used: HashSet<ScriptBuf>,
    state: Coins,
}
pub struct WalletCoin {
    pub output: FoundOutput,
    pub transaction: Transaction,
    pub height: u32,
    pub block_hash: bitcoin::BlockHash,
    pub block_time: u64,
}
impl BitcoindProvider {
    /// Coins of `scripts` at the chain's tip, and which of them an unconfirmed
    /// transaction already spends. Blocks may arrive meanwhile. With an earlier
    /// answer only the blocks since then are read.
    async fn coins(
        &self,
        scripts: &[RecoveryScript],
        before: Option<Coins>,
    ) -> Result<(Coins, HashSet<OutPoint>), ChainError> {
        let scripts = scripts.iter().map(|s| s.script_pubkey.clone()).collect();
        coins::read(&scripts, before, &mut |method, params| {
            self.rpc(method, params)
        })
        .await
    }

    /// The coins with the transactions that made them, which a wallet needs to
    /// show and spend them. Reads only the blocks that hold a coin. A pruned
    /// Core that has deleted one of those is an error that says so and names
    /// the money: never a smaller sum.
    pub async fn wallet_coins(
        &self,
        scripts: &[RecoveryScript],
        before: Option<WalletCoins>,
    ) -> Result<WalletCoins, ChainError> {
        let (mut state, leaving) = self
            .coins(scripts, before.map(|before| before.state))
            .await?;
        let info = self.call("getblockchaininfo", json!([])).await?;
        let kept = info["pruneheight"].as_u64().unwrap_or(0);
        // One that an unconfirmed transaction spends is not shown, so its block is not
        // needed. If that transaction goes away again, the next answer reads it.
        let stays = state.found.iter().filter(|(at, _)| !leaving.contains(at));
        let total: u64 = stays.clone().map(|(_, c)| c.txout.value.to_sat()).sum();
        let unread = stays.map(|(_, c)| c).filter(|c| c.mined.is_none());
        if let Some(oldest) = unread.map(|coin| coin.height).min() {
            if u64::from(oldest) < kept {
                return Err(ChainError::NotAvailable(format!(
                    "these words own {total} sats on-chain, but this Bitcoin Core is pruned: it keeps only the blocks from {kept} on, and a coin is in block {oldest}. This box cannot show or use the money with this Bitcoin Core. The money is NOT gone"
                )));
            }
        }
        for (outpoint, coin) in &mut state.found {
            if coin.mined.is_some() || leaving.contains(outpoint) {
                continue;
            }
            let hash = self.call("getblockhash", json!([coin.height])).await?;
            let header = self.call("getblockheader", json!([hash])).await?;
            let raw = self
                .call(
                    "getrawtransaction",
                    json!([outpoint.txid.to_string(), false, hash]),
                )
                .await?;
            let transaction = decode(raw.as_str().ok_or_else(invalid)?, outpoint.txid)?;
            if transaction.output.get(outpoint.vout as usize) != Some(&coin.txout) {
                return Err(invalid());
            }
            coin.mined = Some(coins::Mined {
                transaction,
                block_hash: parsed(&hash)?,
                block_time: header["time"].as_u64().ok_or_else(invalid)?,
            });
        }
        let coin = |outpoint: &OutPoint, txout: &TxOut, height, mined: &coins::Mined| {
            Ok::<_, ChainError>(WalletCoin {
                output: FoundOutput {
                    outpoint: *outpoint,
                    txout: txout.clone(),
                    confirmations: depth(state.height, height)?,
                },
                transaction: mined.transaction.clone(),
                height,
                block_hash: mined.block_hash,
                block_time: mined.block_time,
            })
        };
        let mut coins = Vec::with_capacity(state.found.len());
        for (outpoint, found) in &state.found {
            if !leaving.contains(outpoint) {
                let mined = found.mined.as_ref().ok_or_else(invalid)?;
                coins.push(coin(outpoint, &found.txout, found.height, mined)?);
            }
        }
        let mut spent = Vec::with_capacity(state.spent.len());
        for (outpoint, (txout, height, mined)) in &state.spent {
            spent.push(coin(outpoint, txout, *height, mined)?);
        }
        Ok(WalletCoins {
            height: state.height,
            coins,
            spent,
            used: state.used.clone(),
            state,
        })
    }
}
#[async_trait]
impl Scanner for BitcoindProvider {
    type Error = ChainError;
    async fn scan(&self, scripts: &[RecoveryScript]) -> Result<Vec<FoundOutput>, ChainError> {
        // First what is on its way: if it is mined meanwhile, the list of coins
        // has it, and it counts once, as confirmed.
        let wanted = scripts.iter().map(|s| s.script_pubkey.clone()).collect();
        let known = |lock: &std::sync::Mutex<coins::Strangers>| {
            std::mem::take(&mut *lock.lock().unwrap_or_else(|e| e.into_inner()))
        };
        let mut strangers = known(&self.strangers);
        let pending = coins::unconfirmed(&wanted, &mut strangers, &mut |method, params| {
            self.rpc(method, params)
        })
        .await?;
        *self.strangers.lock().unwrap_or_else(|e| e.into_inner()) = strangers;
        // Channel money and the wallet's coins alike: a new block during the
        // scan is followed, not a reason to begin again.
        let (coins, leaving) = self.coins(scripts, None).await?;
        let pending = pending
            .into_iter()
            .filter(|output| {
                !coins.found.contains_key(&output.outpoint)
                    && !coins.spent.contains_key(&output.outpoint)
            })
            .collect::<Vec<_>>();
        let mut found = coins
            .found
            .into_iter()
            .filter(|(outpoint, _)| !leaving.contains(outpoint))
            .map(|(outpoint, coin)| {
                Ok(FoundOutput {
                    outpoint,
                    txout: coin.txout,
                    confirmations: depth(coins.height, coin.height)?,
                })
            })
            .collect::<Result<Vec<_>, ChainError>>()?;
        found.extend(pending);
        found.sort_by_key(|output| output.outpoint);
        Ok(found)
    }
}
impl BitcoindProvider {
    async fn funding_spend_once(
        &self,
        outpoint: OutPoint,
    ) -> Result<Option<ChainTransaction>, ChainError> {
        let unspent = |mempool: bool| {
            let id = outpoint.txid.to_string();
            self.call("gettxout", json!([id, outpoint.vout, mempool]))
        };
        // Open, or its close is on its way and in no block yet: wait.
        if !unspent(true).await?.is_null() || !unspent(false).await?.is_null() {
            return Ok(None);
        }
        let info = self.call("getblockchaininfo", json!([])).await?;
        let height = number(&info["blocks"])?;
        // About a month. Historical absence is never inferred.
        let floor = height
            .saturating_sub(CLOSE_SEARCH_BLOCKS - 1)
            .max(info["pruneheight"].as_u64().unwrap_or(0) as u32);
        for block_height in (floor..=height).rev() {
            let hash = self.call("getblockhash", json!([block_height])).await?;
            let raw = self.call("getblock", json!([hash, 0])).await?;
            let bytes = hex::decode(raw.as_str().ok_or_else(invalid)?).map_err(|_| invalid())?;
            let block: bitcoin::Block =
                bitcoin::consensus::deserialize(&bytes).map_err(|_| invalid())?;
            if block.block_hash() != parsed(&hash)? {
                return Err(invalid());
            }
            for transaction in block.txdata {
                if transaction
                    .input
                    .iter()
                    .any(|i| i.previous_output == outpoint)
                {
                    // Reading so many blocks takes minutes, and new ones arrive.
                    let (tip, _) =
                        coins::tip(&mut |method, params| self.rpc(method, params)).await?;
                    if self.call("getblockhash", json!([block_height])).await? != hash {
                        return Err(moved());
                    }
                    return Ok(Some(ChainTransaction {
                        transaction,
                        confirmations: depth(tip, block_height)?,
                    }));
                }
            }
        }
        Err(ChainError::NotAvailable(format!("the channel {outpoint} of the backup is closed, but not in the last {CLOSE_SEARCH_BLOCKS} blocks that this Bitcoin Core has, so its close cannot be checked. On-chain money and money of closed channels can still be sent out with --send-everything-to ADDRESS")))
    }
    async fn transaction_once(&self, txid: Txid) -> Result<Option<ChainTransaction>, ChainError> {
        let tip = self.recovery_tip().await?;
        let v = match self
            .rpc("getrawtransaction", json!([txid.to_string(), true]))
            .await?
        {
            Ok(v) => v,
            Err(-5) => {
                // Recent closes/sweeps remain recoverable without txindex, including
                // pruned Core. Older retained outputs require a transaction index.
                let info = self.call("getblockchaininfo", json!([])).await?;
                let height = number(&info["blocks"])?;
                let floor = height
                    .saturating_sub(287)
                    .max(info["pruneheight"].as_u64().unwrap_or(0) as u32);
                let mut found = None;
                for height in (floor..=height).rev() {
                    let hash = self.call("getblockhash", json!([height])).await?;
                    let block = self.call("getblock", json!([hash, 1])).await?;
                    if block["tx"]
                        .as_array()
                        .ok_or_else(invalid)?
                        .iter()
                        .any(|v| v.as_str() == Some(txid.to_string().as_str()))
                    {
                        found = Some(
                            self.call("getrawtransaction", json!([txid.to_string(), true, hash]))
                                .await?,
                        );
                        break;
                    }
                }
                match found {
                    Some(v) => v,
                    None => return Err(ChainError::TxNotFound(
                        "not in the mempool, the index or the last 288 blocks of this Bitcoin Core"
                            .into(),
                    )),
                }
            }
            Err(_) => return Err(invalid()),
        };
        let transaction = decode(v["hex"].as_str().ok_or_else(invalid)?, txid)?;
        let confirmations = v["confirmations"]
            .as_u64()
            .unwrap_or(0)
            .try_into()
            .map_err(|_| invalid())?;
        if self.recovery_tip().await? != tip {
            return Err(moved());
        }
        Ok(Some(ChainTransaction {
            transaction,
            confirmations,
        }))
    }
    async fn recheck_once(&self, outputs: &[FoundOutput]) -> Result<bool, ChainError> {
        let tip = self.recovery_tip().await?;
        for output in outputs {
            let v = self
                .call(
                    "gettxout",
                    json!([output.outpoint.txid.to_string(), output.outpoint.vout, true]),
                )
                .await?;
            if v.is_null() {
                return Ok(false);
            }
            if v["bestblock"] != tip {
                return Err(moved());
            }
            if txout(&v)? != output.txout {
                return Err(invalid());
            }
            if number(&v["confirmations"])? == 0 {
                return Ok(false);
            }
        }
        if self.recovery_tip().await? != tip {
            return Err(moved());
        }
        Ok(true)
    }
}
#[async_trait]
impl RecoveryChain for BitcoindProvider {
    async fn funding_spend(
        &self,
        outpoint: OutPoint,
    ) -> Result<Option<ChainTransaction>, ChainError> {
        steady!(self.funding_spend_once(outpoint))
    }
    async fn transaction(&self, txid: Txid) -> Result<Option<ChainTransaction>, ChainError> {
        steady!(self.transaction_once(txid))
    }
    async fn transaction_of(
        &self,
        output: &FoundOutput,
    ) -> Result<Option<ChainTransaction>, ChainError> {
        let (outpoint, sats) = (output.outpoint, output.txout.value.to_sat());
        let by_block = steady!(coins::maker(outpoint, sats, &mut |method, params| {
            self.rpc(method, params)
        }))?;
        match by_block {
            Some(found) => Ok(Some(found)),
            // Spent, or not in a block yet.
            None => self.transaction(outpoint.txid).await,
        }
    }
    async fn unspent_depth(&self, output: &FoundOutput) -> Result<Option<u32>, ChainError> {
        coins::unspent_depth(output, &mut |method, params| self.rpc(method, params)).await
    }
    async fn unspent(&self, outputs: &[FoundOutput]) -> Result<Vec<Option<u32>>, ChainError> {
        let mut depths = Vec::new();
        for output in outputs {
            let (id, vout) = (output.outpoint.txid.to_string(), output.outpoint.vout);
            let live = self.call("gettxout", json!([id, vout, true])).await?;
            depths.push(match live.is_null() {
                true => None,
                false => Some(number(&live["confirmations"])?),
            });
        }
        Ok(depths)
    }
    async fn recheck(&self, outputs: &[FoundOutput]) -> Result<bool, ChainError> {
        steady!(self.recheck_once(outputs))
    }
    async fn refusal(&self, tx: &Transaction, _fee_sats: u64) -> Option<String> {
        let raw = bitcoin::consensus::encode::serialize_hex(tx);
        let answer = self.rpc("testmempoolaccept", json!([[raw]])).await;
        would_refuse(&answer.ok()?.ok()?)
    }
    async fn broadcast(&self, tx: &Transaction) -> Result<(), ChainError> {
        let raw = bitcoin::consensus::encode::serialize_hex(tx);
        let answer = self.rpc("sendrawtransaction", json!([raw])).await?;
        match taken(answer, tx.compute_txid()) {
            // The number alone does not say that it is the fee.
            Err(ChainError::Backend(said)) => Err(ChainError::Backend(
                self.refusal(tx, 0)
                    .await
                    .map_or(said, |reason| format!("Bitcoin Core said no: {reason}")),
            )),
            answer => answer,
        }
    }
}
/// Core's answer to the question whether it would take a transaction.
pub(super) fn would_refuse(answer: &Value) -> Option<String> {
    let reason = answer[0]["reject-reason"].as_str()?;
    // Sent before: that is no reason not to ask, the consent is refused elsewhere.
    let known = crate::bearer::says_known(reason);
    (answer[0]["allowed"] == false && !known).then(|| reason.to_owned())
}
/// Core's answer to a broadcast.
pub(super) fn taken(answer: Result<Value, i64>, txid: Txid) -> Result<(), ChainError> {
    match answer {
        Ok(id) if id.as_str() == Some(txid.to_string().as_str()) => Ok(()),
        Ok(_) => Err(invalid()),
        // Its outputs are in the list of unspent coins: it is in a block.
        Err(-27) => Ok(()),
        Err(code) => Err(ChainError::Backend(format!(
            "bitcoind sendrawtransaction failed (RPC {code})"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rpc_amounts_preserve_single_satoshis_and_reject_fractional_satoshis() {
        for sats in [1, 330, 546, 10_001, 80_000, 2_100_000_000_000_000u64] {
            let v = json!({"value": sats as f64 / 100_000_000.0, "scriptPubKey":{"hex":"00140000000000000000000000000000000000000000"}});
            assert_eq!(txout(&v).unwrap().value.to_sat(), sats);
        }
        assert!(txout(&json!({"value":0.000000001,"scriptPubKey":"00"})).is_err());
    }
}
