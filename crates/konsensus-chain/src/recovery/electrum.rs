use super::*;
use crate::ElectrumProvider;
use bitcoin::{OutPoint, ScriptBuf};
use electrum_client::{Client, ElectrumApi};
use konsensus_recovery::RecoveryScript;

fn failure(_: electrum_client::Error) -> ChainError {
    invalid()
}
/// `least`: what the server passes on, in bitcoin for 1,000 vbytes.
pub(super) fn too_low(fee_sats: u64, vbytes: u64, least: f64) -> Option<String> {
    let needed = (least * 100_000.0 * vbytes as f64).floor();
    (least.is_finite() && (fee_sats as f64) < needed).then(|| {
        format!(
            "this server passes on nothing below {:.1} sat/vB",
            least * 100_000.0
        )
    })
}
/// Core's words for an unknown transaction, as the servers pass them on.
fn says_missing(error: &serde_json::Value) -> bool {
    let text = error["message"].as_str().or(error.as_str()).unwrap_or("");
    error["code"] == -5
        || [
            "No such mempool or blockchain transaction",
            "missing transaction",
        ]
        .iter()
        .any(|words| text.contains(words))
}
/// Questions sent to the server together. A box asks about 2,000 scripts and more:
/// too much at once for the limits of some servers, and for the time of one answer.
const AT_ONCE: usize = 500;

fn scan(client: &Client, scripts: &[ScriptBuf]) -> Result<Vec<FoundOutput>, ChainError> {
    let tip = client.block_headers_subscribe().map_err(failure)?;
    let lists = client
        .batch_script_list_unspent(scripts.iter().map(|s| s.as_script()))
        .map_err(failure)?;
    if lists.len() != scripts.len() {
        return Err(invalid());
    }
    let mut outputs = Vec::new();
    for (script, list) in scripts.iter().zip(lists) {
        for item in list {
            let tx = client.transaction_get(&item.tx_hash).map_err(failure)?;
            if tx.compute_txid() != item.tx_hash {
                return Err(invalid());
            }
            let txout = tx.output.get(item.tx_pos).ok_or_else(invalid)?.clone();
            if txout.script_pubkey != *script || txout.value.to_sat() != item.value {
                return Err(invalid());
            }
            outputs.push(FoundOutput {
                outpoint: OutPoint {
                    txid: item.tx_hash,
                    vout: item.tx_pos.try_into().map_err(|_| invalid())?,
                },
                txout,
                confirmations: depth(
                    tip.height.try_into().map_err(|_| invalid())?,
                    item.height.try_into().map_err(|_| invalid())?,
                )?,
            });
        }
    }
    let after = client.block_headers_subscribe().map_err(failure)?;
    if after.height != tip.height || after.header.block_hash() != tip.header.block_hash() {
        return Err(moved());
    }
    outputs.sort_by_key(|o| o.outpoint);
    outputs.dedup_by_key(|o| o.outpoint);
    Ok(outputs)
}
#[async_trait]
impl Scanner for ElectrumProvider {
    type Error = ChainError;
    async fn scan(&self, scripts: &[RecoveryScript]) -> Result<Vec<FoundOutput>, ChainError> {
        let scripts: Vec<_> = scripts.iter().map(|s| s.script_pubkey.clone()).collect();
        let mut found = Vec::new();
        for some in scripts.chunks(AT_ONCE) {
            // A new block repeats this part only. Every coin is looked at again
            // before anything is approved.
            found.extend(steady!(async {
                let some = some.to_vec();
                self.query(move |client| scan(&client, &some)).await
            })?);
        }
        found.sort_by_key(|o: &FoundOutput| o.outpoint);
        found.dedup_by_key(|o| o.outpoint);
        Ok(found)
    }
}
#[async_trait]
impl RecoveryChain for ElectrumProvider {
    async fn funding_spend(
        &self,
        outpoint: OutPoint,
    ) -> Result<Option<ChainTransaction>, ChainError> {
        steady!(async {
            self.query(move |client| {
                let tip = client.block_headers_subscribe().map_err(failure)?;
                let funding = client.transaction_get(&outpoint.txid).map_err(failure)?;
                if funding.compute_txid() != outpoint.txid {
                    return Err(invalid());
                }
                let output = funding
                    .output
                    .get(outpoint.vout as usize)
                    .ok_or_else(invalid)?;
                for entry in client
                    .script_get_history(&output.script_pubkey)
                    .map_err(failure)?
                {
                    if entry.height <= 0 {
                        continue;
                    }
                    let tx = client.transaction_get(&entry.tx_hash).map_err(failure)?;
                    if tx.compute_txid() != entry.tx_hash {
                        return Err(invalid());
                    }
                    if tx.input.iter().any(|i| i.previous_output == outpoint) {
                        if client
                            .block_headers_subscribe()
                            .map_err(failure)?
                            .header
                            .block_hash()
                            != tip.header.block_hash()
                        {
                            return Err(moved());
                        }
                        return Ok(Some(ChainTransaction {
                            transaction: tx,
                            confirmations: depth(
                                tip.height.try_into().map_err(|_| invalid())?,
                                entry.height as u32,
                            )?,
                        }));
                    }
                }
                Ok(None)
            })
            .await
        })
    }
    async fn transaction(&self, txid: Txid) -> Result<Option<ChainTransaction>, ChainError> {
        steady!(async {
            self.query(move |client| {
                let tip = client.block_headers_subscribe().map_err(failure)?;
                let tx = match client.transaction_get(&txid) {
                    Ok(tx) => tx,
                    Err(electrum_client::Error::Protocol(error)) if says_missing(&error) => {
                        return Ok(None)
                    }
                    Err(e) => return Err(failure(e)),
                };
                if tx.compute_txid() != txid {
                    return Err(invalid());
                }
                let output = tx.output.first().ok_or_else(invalid)?;
                let history = client
                    .script_get_history(&output.script_pubkey)
                    .map_err(failure)?;
                let height = history
                    .iter()
                    .find(|h| h.tx_hash == txid)
                    .ok_or_else(invalid)?
                    .height;
                let confirmations = depth(
                    tip.height.try_into().map_err(|_| invalid())?,
                    height.max(0) as u32,
                )?;
                let after = client.block_headers_subscribe().map_err(failure)?;
                if after.header.block_hash() != tip.header.block_hash() {
                    return Err(moved());
                }
                Ok(Some(ChainTransaction {
                    transaction: tx,
                    confirmations,
                }))
            })
            .await
        })
    }
    async fn recheck(&self, outputs: &[FoundOutput]) -> Result<bool, ChainError> {
        let outputs = outputs.to_vec();
        steady!(async {
            let outputs = outputs.clone();
            self.query(move |client| {
                let scripts: Vec<_> = outputs
                    .iter()
                    .map(|o| o.txout.script_pubkey.clone())
                    .collect();
                let live = scan(&client, &scripts)?;
                Ok(outputs.iter().all(|o| {
                    live.iter().any(|v| {
                        v.outpoint == o.outpoint && v.txout == o.txout && v.confirmations > 0
                    })
                }))
            })
            .await
        })
    }
    async fn refusal(&self, tx: &Transaction, fee_sats: u64) -> Option<String> {
        let vbytes = tx.vsize() as u64;
        let least = self
            .query(|client| {
                let least = client.relay_fee().map_err(failure)?;
                // What its full mempool takes now. Not every server can say it.
                let now = client.raw_call("mempool.get_info", vec![]).ok();
                let now = now.and_then(|info| info["mempoolminfee"].as_f64());
                Ok(now.map_or(least, |now| now.max(least)))
            })
            .await
            .ok()?;
        too_low(fee_sats, vbytes, least)
    }
    async fn broadcast(&self, tx: &Transaction) -> Result<(), ChainError> {
        let tx = tx.clone();
        self.query(move |client| {
            let txid = match client.transaction_broadcast(&tx) {
                Ok(txid) => txid,
                Err(electrum_client::Error::Protocol(error)) => {
                    // The text is read here and never kept or logged.
                    let text = error["message"].as_str().or(error.as_str()).unwrap_or("");
                    if crate::bearer::says_known(text) {
                        return Ok(());
                    }
                    return Err(ChainError::Backend(format!(
                        "this Electrum server said no: {}",
                        crate::bearer::why_refused(text)
                    )));
                }
                // It did not say no. The transaction may have gone out.
                Err(_) => {
                    return Err(ChainError::Connection(
                        "Electrum broadcast without a clear answer".into(),
                    ))
                }
            };
            if txid != tx.compute_txid() {
                return Err(invalid());
            }
            Ok(())
        })
        .await
    }
}
