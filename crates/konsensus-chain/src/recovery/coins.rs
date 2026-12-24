//! Which unspent coins some scripts own, from Bitcoin Core, while blocks arrive.
//!
//! `scantxoutset` reads Core's whole list of unspent coins as it was at one
//! block. On a real network that takes minutes and the chain goes on meanwhile.
//! So the answer is taken for the block it names, and the few blocks after that
//! one are read here until the chain's tip is reached. Following a block takes
//! moments, so this ends however often blocks arrive.
use super::{bitcoind::*, *};
use bitcoin::{Block, BlockHash, OutPoint, ScriptBuf, TxOut};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashSet},
    future::Future,
    time::Duration,
};

/// Blocks followed after one scan: about two weeks. More is not a scan's delay.
const MOST_BLOCKS: u32 = 2_016;
/// How often a reorganisation may take the scan's own block away.
const SCANS: usize = 3;
const NEXT: Duration = Duration::from_millis(500);

/// One JSON-RPC call; the inner error is Core's code.
pub(super) type Reply = Result<Result<Value, i64>, ChainError>;

pub(super) fn answer(reply: Reply, method: &str) -> Result<Value, ChainError> {
    reply?.map_err(|code| ChainError::Backend(format!("bitcoind {method} failed (RPC {code})")))
}

#[derive(Clone)]
pub(super) struct Coin {
    pub txout: TxOut,
    pub height: u32,
    /// Known when its block was read here.
    pub mined: Option<Mined>,
}
#[derive(Clone)]
pub(super) struct Mined {
    pub transaction: Transaction,
    pub block_hash: BlockHash,
    pub block_time: u64,
}
/// The coins as they are after the block at `height`.
#[derive(Clone)]
pub(super) struct Coins {
    pub height: u32,
    hash: BlockHash,
    pub found: BTreeMap<OutPoint, Coin>,
    /// Coins of an earlier answer that a later block spent, and how.
    pub spent: BTreeMap<OutPoint, (TxOut, u32, Mined)>,
}
enum Followed {
    ToTheTip,
    /// The block the coins belong to is no longer in the chain.
    Reorganised,
}

/// `before` is an earlier answer: only the blocks since then are read.
pub(super) async fn read<F, Fut>(
    scripts: &HashSet<ScriptBuf>,
    before: Option<Coins>,
    rpc: &mut F,
) -> Result<(Coins, HashSet<OutPoint>), ChainError>
where
    F: FnMut(&'static str, Value) -> Fut,
    Fut: Future<Output = Reply>,
{
    let mut before = before;
    for _ in 0..SCANS {
        let mut coins = match before.take() {
            Some(mut coins) => {
                coins.spent.clear();
                coins
            }
            None => scan(scripts, rpc).await?,
        };
        let last = coins.height.saturating_add(MOST_BLOCKS);
        // The list does not say which coins an unconfirmed transaction already
        // spends. Ask once for each coin, then follow the blocks since: they take
        // away what was spent in one of them.
        let (mut looked, mut leaving) = (HashSet::new(), HashSet::new());
        while let Followed::ToTheTip = follow(&mut coins, scripts, last, rpc).await? {
            let new: Vec<_> = coins
                .found
                .iter()
                .filter(|(outpoint, _)| !looked.contains(*outpoint))
                .map(|(outpoint, coin)| (*outpoint, coin.txout.clone()))
                .collect();
            if new.is_empty() {
                leaving.retain(|outpoint| coins.found.contains_key(outpoint));
                return Ok((coins, leaving));
            }
            for (outpoint, expected) in new {
                let live = answer(
                    rpc(
                        "gettxout",
                        json!([outpoint.txid.to_string(), outpoint.vout, true]),
                    )
                    .await,
                    "gettxout",
                )?;
                if live.is_null() {
                    leaving.insert(outpoint);
                } else if txout(&live)? != expected {
                    return Err(invalid());
                }
                looked.insert(outpoint);
            }
        }
    }
    Err(ChainError::Backend(
        "the chain was reorganised while the coins were read; run the same command again".into(),
    ))
}

async fn scan<F, Fut>(scripts: &HashSet<ScriptBuf>, rpc: &mut F) -> Result<Coins, ChainError>
where
    F: FnMut(&'static str, Value) -> Fut,
    Fut: Future<Output = Reply>,
{
    tip(rpc).await?;
    let descriptors: Vec<_> = scripts
        .iter()
        .map(|s| format!("raw({})", s.to_hex_string()))
        .collect();
    let result = match rpc("scantxoutset", json!(["start", descriptors])).await? {
        Err(-8) => {
            return Err(ChainError::NotAvailable("Bitcoin Core refused to list its coins; most likely it is still busy with an earlier request. Wait some minutes and run the same command again".into()))
        }
        reply => answer(Ok(reply), "scantxoutset")?,
    };
    if result["success"] != true {
        return Err(invalid());
    }
    let mut found = BTreeMap::new();
    for item in result["unspents"].as_array().ok_or_else(invalid)? {
        let outpoint = OutPoint {
            txid: parsed(&item["txid"])?,
            vout: number(&item["vout"])?,
        };
        let txout = txout(item)?;
        if !scripts.contains(&txout.script_pubkey) {
            return Err(invalid());
        }
        let height = number(&item["height"])?;
        found.insert(
            outpoint,
            Coin {
                txout,
                height,
                mined: None,
            },
        );
    }
    let height = number(&result["height"])?;
    if found.values().any(|coin| coin.height > height) {
        return Err(invalid());
    }
    Ok(Coins {
        height,
        hash: parsed(&result["bestblock"])?,
        found,
        spent: BTreeMap::new(),
    })
}

async fn follow<F, Fut>(
    coins: &mut Coins,
    scripts: &HashSet<ScriptBuf>,
    last: u32,
    rpc: &mut F,
) -> Result<Followed, ChainError>
where
    F: FnMut(&'static str, Value) -> Fut,
    Fut: Future<Output = Reply>,
{
    loop {
        let (tip_height, tip_hash) = tip(rpc).await?;
        if tip_hash == coins.hash {
            return Ok(Followed::ToTheTip);
        }
        if tip_height <= coins.height {
            return Ok(Followed::Reorganised);
        }
        if coins.height >= last {
            return Err(ChainError::NotAvailable(
                "too many blocks since the coins were listed; run the same command again".into(),
            ));
        }
        let height = coins.height + 1;
        let hash = answer(rpc("getblockhash", json!([height])).await, "getblockhash")?;
        let raw = answer(rpc("getblock", json!([hash, 0])).await, "getblock")?;
        let bytes = hex::decode(raw.as_str().ok_or_else(invalid)?).map_err(|_| invalid())?;
        let block: Block = bitcoin::consensus::deserialize(&bytes).map_err(|_| invalid())?;
        if block.block_hash() != parsed::<BlockHash>(&hash)? {
            return Err(invalid());
        }
        if block.header.prev_blockhash != coins.hash {
            return Ok(Followed::Reorganised);
        }
        let mined = |transaction: &Transaction| Mined {
            transaction: transaction.clone(),
            block_hash: block.block_hash(),
            block_time: block.header.time.into(),
        };
        for tx in &block.txdata {
            for input in &tx.input {
                if let Some(coin) = coins.found.remove(&input.previous_output) {
                    coins
                        .spent
                        .insert(input.previous_output, (coin.txout, height, mined(tx)));
                }
            }
            for (vout, txout) in tx.output.iter().enumerate() {
                if scripts.contains(&txout.script_pubkey) {
                    coins.found.insert(
                        OutPoint::new(tx.compute_txid(), vout as u32),
                        Coin {
                            txout: txout.clone(),
                            height,
                            mined: Some(mined(tx)),
                        },
                    );
                }
            }
        }
        coins.height = height;
        coins.hash = block.block_hash();
    }
}

/// Height and hash of the active chain's tip. A header can be a moment ahead of
/// its block; a Core that is still catching up is an error.
pub(super) async fn tip<F, Fut>(rpc: &mut F) -> Result<(u32, BlockHash), ChainError>
where
    F: FnMut(&'static str, Value) -> Fut,
    Fut: Future<Output = Reply>,
{
    for wait in (0..60).rev() {
        let info = answer(
            rpc("getblockchaininfo", json!([])).await,
            "getblockchaininfo",
        )?;
        if info["initialblockdownload"] != false {
            return Err(invalid());
        }
        if info["blocks"] == info["headers"] {
            return Ok((number(&info["blocks"])?, parsed(&info["bestblockhash"])?));
        }
        if wait > 0 {
            tokio::time::sleep(NEXT).await;
        }
    }
    Err(ChainError::NotAvailable(
        "Bitcoin Core is behind the chain; wait until it has caught up".into(),
    ))
}
