use super::{coins::*, *};
use bitcoin::{
    absolute::LockTime, block, hashes::Hash, transaction, Amount, Block, BlockHash, CompactTarget,
    OutPoint, ScriptBuf, TxIn, TxMerkleNode, TxOut,
};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};

fn script(n: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([n; 20]))
}
/// Pays `sats` to `to`, spending `from` or, without one, a coin of a stranger.
fn pay(from: Option<OutPoint>, to: u8, sats: u64) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: from.unwrap_or(OutPoint::new(Txid::from_byte_array([to; 32]), 7)),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: script(to),
        }],
    }
}
fn coin(tx: &Transaction) -> OutPoint {
    OutPoint::new(tx.compute_txid(), 0)
}

/// A Bitcoin Core whose chain goes on while it is asked.
#[derive(Default)]
struct Core {
    blocks: Vec<Block>,
    /// Blocks that arrive during a scan, all of them before it answers.
    during_scan: VecDeque<Vec<Vec<Transaction>>>,
    /// Another empty block during every scan, for ever.
    always: bool,
    /// One more empty block at every so many questions.
    every: Option<usize>,
    mempool: HashSet<OutPoint>,
    /// Unconfirmed transactions.
    pending: Vec<Transaction>,
    /// During the first scan the last block is replaced by two others.
    reorganise: Option<Vec<Transaction>>,
    /// Pruned: blocks below this height are gone.
    kept: usize,
    asked: HashMap<&'static str, usize>,
    questions: usize,
}
impl Core {
    fn mine(&mut self, txdata: Vec<Transaction>) {
        let prev_blockhash = self
            .blocks
            .last()
            .map_or(BlockHash::all_zeros(), |b| b.block_hash());
        self.blocks.push(Block {
            header: block::Header {
                version: block::Version::TWO,
                prev_blockhash,
                merkle_root: TxMerkleNode::all_zeros(),
                time: 1_700_000_000 + self.questions as u32,
                bits: CompactTarget::from_consensus(0),
                nonce: self.blocks.len() as u32,
            },
            txdata,
        });
    }
    fn unspent(&self) -> HashMap<OutPoint, (TxOut, usize)> {
        let mut coins = HashMap::new();
        for (height, block) in self.blocks.iter().enumerate() {
            for tx in &block.txdata {
                for input in &tx.input {
                    coins.remove(&input.previous_output);
                }
                coins.insert(coin(tx), (tx.output[0].clone(), height));
            }
        }
        coins
    }
    fn answer(&mut self, method: &'static str, params: Value) -> Result<Value, i64> {
        *self.asked.entry(method).or_default() += 1;
        self.questions += 1;
        if self.every.is_some_and(|n| self.questions.is_multiple_of(n)) {
            self.mine(vec![]);
        }
        let tip = self.blocks.len() - 1;
        let hash = |height: usize| self.blocks[height].block_hash().to_string();
        Ok(match method {
            "getblockchaininfo" => {
                json!({"initialblockdownload": false, "blocks": tip, "headers": tip, "bestblockhash": hash(tip)})
            }
            "getblockhash" => json!(hash(params[0].as_u64().unwrap() as usize)),
            "getblock" => {
                let block = self
                    .blocks
                    .iter()
                    .find(|b| params[0] == b.block_hash().to_string());
                json!(bitcoin::consensus::encode::serialize_hex(block.ok_or(-5)?))
            }
            "gettxout" => {
                let outpoint = OutPoint::new(
                    super::bitcoind::parsed(&params[0]).unwrap(),
                    params[1].as_u64().unwrap() as u32,
                );
                match self.unspent().get(&outpoint) {
                    Some((txout, height))
                        if params[2] == false || !self.mempool.contains(&outpoint) =>
                    {
                        json!({
                            "confirmations": tip + 1 - height,
                            "bestblock": hash(tip),
                            "value": txout.value.to_btc(),
                            "scriptPubKey": {"hex": txout.script_pubkey.to_hex_string()},
                        })
                    }
                    _ if self.pending.iter().any(|tx| coin(tx) == outpoint)
                        && !self.mempool.contains(&outpoint) =>
                    {
                        json!({"confirmations": 0})
                    }
                    _ => Value::Null,
                }
            }
            "scantxoutset" => {
                let wanted: Vec<String> = serde_json::from_value(params[1].clone()).unwrap();
                let unspents: Vec<_> = self
                    .unspent()
                    .into_iter()
                    .filter(|(_, (txout, _))| {
                        wanted.contains(&format!("raw({})", txout.script_pubkey.to_hex_string()))
                    })
                    .map(|(outpoint, (txout, height))| {
                        json!({"txid": outpoint.txid, "vout": outpoint.vout, "height": height,
                               "amount": txout.value.to_btc(), "scriptPubKey": txout.script_pubkey.to_hex_string()})
                    })
                    .collect();
                let result = json!({"success": true, "height": tip, "bestblock": hash(tip), "unspents": unspents});
                if let Some(txs) = self.reorganise.take() {
                    self.blocks.pop();
                    self.mine(txs);
                    self.mine(vec![]);
                }
                for txs in self.during_scan.pop_front().unwrap_or_default() {
                    self.mine(txs);
                }
                if self.always {
                    self.mine(vec![]);
                }
                result
            }
            "getrawmempool" => json!(self
                .pending
                .iter()
                .map(|tx| tx.compute_txid().to_string())
                .collect::<Vec<_>>()),
            "getrawtransaction" if params.as_array().unwrap().len() == 2 => {
                let tx = self
                    .pending
                    .iter()
                    .find(|tx| params[0] == tx.compute_txid().to_string());
                json!(bitcoin::consensus::encode::serialize_hex(tx.ok_or(-5)?))
            }
            "getrawtransaction" => {
                let (_, block) = self
                    .blocks
                    .iter()
                    .enumerate()
                    .find(|(height, b)| {
                        *height >= self.kept && params[2] == b.block_hash().to_string()
                    })
                    .ok_or(-1)?;
                let tx = block
                    .txdata
                    .iter()
                    .find(|tx| params[0] == tx.compute_txid().to_string());
                json!(bitcoin::consensus::encode::serialize_hex(tx.ok_or(-5)?))
            }
            other => panic!("unexpected {other}"),
        })
    }
}
async fn ask(core: &mut Core, before: Option<Coins>) -> (Coins, HashSet<OutPoint>) {
    let scripts = (1..=9).map(script).collect();
    let core = std::cell::RefCell::new(core);
    read(&scripts, before, &mut |method, params| {
        let reply = core.borrow_mut().answer(method, params);
        async move { Ok(reply) }
    })
    .await
    .unwrap()
}
fn found(coins: &Coins) -> Vec<(u64, u32)> {
    let mut found: Vec<_> = coins
        .found
        .values()
        .map(|c| (c.txout.value.to_sat(), c.height))
        .collect();
    found.sort();
    found
}

#[tokio::test(start_paused = true)]
async fn blocks_that_arrive_during_every_scan_do_not_stop_it() {
    let (old, spent, new) = (pay(None, 1, 100), pay(None, 2, 200), pay(None, 3, 300));
    let mut core = Core {
        always: true,
        ..Default::default()
    };
    core.mine(vec![]);
    core.mine(vec![old.clone(), spent.clone()]);
    core.mine(vec![]);
    // Found by the scan and spent in the next block; another coin arrives in
    // the one after, and one that comes and goes at once.
    let passing = pay(None, 4, 400);
    core.during_scan.push_back(vec![
        vec![pay(Some(coin(&spent)), 99, 190)],
        vec![new, passing.clone(), pay(Some(coin(&passing)), 98, 390)],
    ]);
    let (coins, _) = ask(&mut core, None).await;
    assert_eq!(found(&coins), vec![(100, 1), (300, 4)]);
    assert_eq!(coins.height, 5, "and the empty block after them");
    // Addresses with a coin that came or went meanwhile count as used too.
    assert_eq!(coins.used, (1..=4).map(script).collect());
    assert_eq!(core.asked["scantxoutset"], 1, "one scan is enough");
}

#[tokio::test(start_paused = true)]
async fn a_block_at_every_few_questions_is_followed_to_the_end() {
    let mut core = Core::default();
    core.mine(vec![]);
    core.mine((1..=5).map(|n| pay(None, n, n.into())).collect());
    core.every = Some(9);
    let (coins, _) = ask(&mut core, None).await;
    assert_eq!(coins.found.len(), 5);
    assert_eq!(core.asked["scantxoutset"], 1);
}

#[tokio::test(start_paused = true)]
async fn a_later_answer_reads_only_the_blocks_since_and_names_what_was_spent() {
    let (stays, goes) = (pay(None, 1, 100), pay(None, 2, 200));
    let mut core = Core::default();
    core.mine(vec![]);
    core.mine(vec![stays, goes.clone()]);
    let (coins, _) = ask(&mut core, None).await;
    let spender = pay(Some(coin(&goes)), 99, 190);
    core.mine(vec![spender.clone(), pay(None, 3, 300)]);
    let (coins, _) = ask(&mut core, Some(coins)).await;
    assert_eq!(core.asked["scantxoutset"], 1);
    assert_eq!(found(&coins), vec![(100, 1), (300, 2)]);
    let (txout, height, mined) = &coins.spent[&coin(&goes)];
    assert_eq!((txout.value.to_sat(), *height), (200, 2));
    assert_eq!(mined.transaction, spender);
    let (coins, _) = ask(&mut core, Some(coins)).await;
    assert!(coins.spent.is_empty(), "told once");
}

#[tokio::test(start_paused = true)]
async fn a_reorganisation_below_the_scan_starts_it_again() {
    let mut core = Core::default();
    core.mine(vec![]);
    core.mine(vec![pay(None, 1, 100)]);
    core.mine(vec![pay(None, 2, 200)]);
    core.reorganise = Some(vec![pay(None, 3, 300)]);
    let (coins, _) = ask(&mut core, None).await;
    assert_eq!(found(&coins), vec![(100, 1), (300, 2)], "200 never was");
    assert_eq!(core.asked["scantxoutset"], 2);
}

#[tokio::test(start_paused = true)]
async fn a_coin_that_an_unconfirmed_transaction_spends_is_marked() {
    let (stays, goes) = (pay(None, 1, 100), pay(None, 2, 200));
    let mut core = Core::default();
    core.mine(vec![]);
    core.mine(vec![stays, goes.clone()]);
    core.mempool.insert(coin(&goes));
    let (coins, leaving) = ask(&mut core, None).await;
    assert_eq!(leaving, HashSet::from([coin(&goes)]));
    assert!(coins.used.contains(&script(2)), "its address was used");
}

#[tokio::test(start_paused = true)]
async fn a_header_ahead_of_its_block_is_waited_for_and_a_syncing_core_is_not() {
    let mut asked = 0;
    let (height, _) = tip(&mut |_, _| {
        asked += 1;
        let headers = if asked < 4 { 21 } else { 20 };
        async move {
            Ok(Ok(json!({"initialblockdownload": false, "blocks": 20, "headers": headers, "bestblockhash": "ab".repeat(32)})))
        }
    })
    .await
    .unwrap();
    assert_eq!((height, asked), (20, 4));
    let syncing = tip(&mut |_, _| async {
        Ok(Ok(json!({"initialblockdownload": true, "blocks": 20, "headers": 20, "bestblockhash": "ab".repeat(32)})))
    })
    .await;
    assert!(syncing.is_err());
}

#[tokio::test(start_paused = true)]
async fn a_close_of_any_age_is_read_from_its_own_block_without_an_index() {
    let close = pay(None, 1, 80_000);
    let mut core = Core::default();
    core.mine(vec![]);
    core.mine(vec![close.clone()]);
    for _ in 0..400 {
        core.mine(vec![]);
    }
    let core = std::cell::RefCell::new(core);
    let mut rpc = |method, params| {
        let reply = core.borrow_mut().answer(method, params);
        async move { Ok(reply) }
    };
    let found = maker(coin(&close), 80_000, &mut rpc)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.transaction, close);
    assert_eq!(found.confirmations, 401);
    // Pruned, and the block is gone: the amount, and the way that still works.
    core.borrow_mut().kept = 100;
    let error = maker(coin(&close), 80_000, &mut rpc)
        .await
        .unwrap_err()
        .to_string();
    for part in ["80000 sats", "block 1,", "NOT gone", "--send-everything-to"] {
        assert!(error.contains(part), "{error}");
    }
    // Its depth is still known, and that proves this output.
    let output = |sats| FoundOutput {
        outpoint: coin(&close),
        txout: TxOut {
            value: Amount::from_sat(sats),
            ..close.output[0].clone()
        },
        confirmations: 0,
    };
    let depth = unspent_depth(&output(80_000), &mut rpc).await.unwrap();
    assert_eq!(depth, Some(401));
    assert!(unspent_depth(&output(80_001), &mut rpc).await.is_err());
    // Spent or unknown: not an error, the caller asks in another way.
    let nothing = OutPoint::new(close.compute_txid(), 3);
    assert!(maker(nothing, 1, &mut rpc).await.unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn a_close_in_no_block_yet_is_seen_and_strangers_are_read_once() {
    let mut core = Core::default();
    core.mine(vec![]);
    let (close, gone) = (pay(None, 1, 80_000), pay(None, 2, 7_000));
    core.pending = vec![close.clone(), gone.clone(), pay(None, 77, 5)];
    // An unconfirmed output that is itself spent already is not there to wait for.
    core.mempool.insert(coin(&gone));
    let scripts = (1..=9).map(script).collect();
    let mut strangers = Default::default();
    let core = std::cell::RefCell::new(core);
    let mut rpc = |method, params| {
        let reply = core.borrow_mut().answer(method, params);
        async move { Ok(reply) }
    };
    for pass in 1..=2 {
        let found = unconfirmed(&scripts, &mut strangers, &mut rpc)
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].outpoint, coin(&close));
        assert_eq!(found[0].confirmations, 0);
        // Three transactions at first, then only the two that matter.
        assert_eq!(core.borrow().asked["getrawtransaction"], 1 + 2 * pass);
    }
}

#[tokio::test(start_paused = true)]
async fn a_look_at_other_scripts_does_not_hide_a_close_on_its_way() {
    let mut core = Core::default();
    core.mine(vec![]);
    let close = pay(None, 9, 80_000);
    core.pending = vec![close.clone(), pay(None, 77, 5)];
    let core = std::cell::RefCell::new(core);
    let mut rpc = |method, params| {
        let reply = core.borrow_mut().answer(method, params);
        async move { Ok(reply) }
    };
    let mut strangers = Default::default();
    let (wallet, channels): (HashSet<_>, HashSet<_>) =
        ((1..=4).map(script).collect(), (5..=9).map(script).collect());
    // First the wallet's own addresses, then the channels', as `recover` does.
    for _ in 0..3 {
        let coins = unconfirmed(&wallet, &mut strangers, &mut rpc)
            .await
            .unwrap();
        assert!(coins.is_empty());
        let found = unconfirmed(&channels, &mut strangers, &mut rpc)
            .await
            .unwrap();
        assert_eq!(found.len(), 1, "the close is on its way");
        // Only some of the channels: what paid none of all pays none of these.
        let some = [script(9)].into_iter().collect();
        let found = unconfirmed(&some, &mut strangers, &mut rpc).await.unwrap();
        assert_eq!(found.len(), 1);
    }
    // Each stranger once for each of the two lists, the close again at every look.
    assert_eq!(core.borrow().asked["getrawtransaction"], 2 + 2 + 1 + 4);
}
