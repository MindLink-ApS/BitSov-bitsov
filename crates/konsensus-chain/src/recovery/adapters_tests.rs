use super::*;
use crate::{
    BitcoindConfig, BitcoindProvider, ElectrumConfig, ElectrumOperator, ElectrumProvider,
    EsploraConfig, EsploraProvider,
};
use bitcoin::{absolute, transaction, Amount, OutPoint, Transaction, TxIn, TxOut};
use konsensus_core::traits::chain::TrustLevel;
use konsensus_recovery::RecoveryKeys;
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicBool, AtomicU32, Ordering},
    Arc,
};

fn fixture() -> (RecoveryKeys, Transaction) {
    let keys = RecoveryKeys::from_ldk_seed(&[5; 32]).unwrap();
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(55_000),
            script_pubkey: keys.scripts()[0].script_pubkey.clone(),
        }],
    };
    (keys, tx)
}

#[tokio::test]
async fn esplora_long_scan_allows_new_blocks_during_script_discovery() {
    let advanced = Arc::new(AtomicBool::new(false));
    let server_advanced = advanced.clone();
    let app = axum::Router::new().route(
        "/api/*path",
        axum::routing::get(
            move |axum::extract::Path(path): axum::extract::Path<String>| {
                let advanced = server_advanced.clone();
                async move {
                    match path.as_str() {
                        "blocks/tip/hash" => if advanced.load(Ordering::SeqCst) {
                            "bb"
                        } else {
                            "aa"
                        }
                        .repeat(32),
                        p if p.starts_with("block/") => {
                            json!({"height":if advanced.load(Ordering::SeqCst) { 21 } else { 20 }})
                                .to_string()
                        }
                        p if p.ends_with("/utxo") => {
                            advanced.store(true, Ordering::SeqCst);
                            "[]".into()
                        }
                        _ => panic!("unexpected request {path}"),
                    }
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let chain = EsploraProvider::new(EsploraConfig::custom(url, TrustLevel::ServerTrust)).unwrap();
    let keys = RecoveryKeys::from_ldk_seed(&[5; 32]).unwrap();
    assert!(chain.scan(&keys.scripts()[..2]).await.unwrap().is_empty());
    server.abort();
}
#[tokio::test]
async fn esplora_authenticates_prevouts_and_rechecks_mempool_spends() {
    let (keys, tx) = fixture();
    let txid = tx.compute_txid();
    let raw = bitcoin::consensus::encode::serialize_hex(&tx);
    let bad = Arc::new(AtomicBool::new(false));
    let spent = Arc::new(AtomicBool::new(false));
    let bad_server = bad.clone();
    let spent_server = spent.clone();
    let app = axum::Router::new().route("/api/*path", axum::routing::get(move |axum::extract::Path(path): axum::extract::Path<String>| {
        let bad = bad_server.clone(); let spent = spent_server.clone(); let raw = raw.clone();
        async move {
            match path.as_str() {
                "blocks/tip/hash" | "block-height/19" => "ab".repeat(32),
                p if p.starts_with("block/") => json!({"height":20}).to_string(),
                p if p.ends_with("/utxo") => json!([{"txid":txid,"vout":0,"value":if bad.load(Ordering::SeqCst) { 55_001 } else { 55_000 },"status":{"confirmed":true,"block_height":19,"block_hash":"ab".repeat(32)}}]).to_string(),
                p if p.ends_with("/hex") => raw,
                p if p.contains("/outspend/") => json!({"spent":spent.load(Ordering::SeqCst)}).to_string(),
                p if p.ends_with("/status") => json!({"confirmed":true,"block_height":19,"block_hash":"ab".repeat(32)}).to_string(),
                _ => panic!("unexpected Esplora request {path}"),
            }
        }
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let chain = EsploraProvider::new(EsploraConfig::custom(url, TrustLevel::ServerTrust)).unwrap();
    let outputs = chain.scan(&keys.scripts()[..1]).await.unwrap();
    assert_eq!(outputs[0].txout, tx.output[0]);
    assert_eq!(outputs[0].confirmations, 2);
    assert!(chain.recheck(&outputs).await.unwrap());
    assert_eq!(
        chain.transaction(txid).await.unwrap().unwrap().transaction,
        tx
    );
    spent.store(true, Ordering::SeqCst);
    assert!(!chain.recheck(&outputs).await.unwrap());
    bad.store(true, Ordering::SeqCst);
    assert!(chain.scan(&keys.scripts()[..1]).await.is_err());
    server.abort();
}
#[tokio::test]
async fn core_scan_excludes_mempool_spends_and_rejects_changed_prevouts() {
    let (keys, tx) = fixture();
    let txid = tx.compute_txid();
    let script = tx.output[0].script_pubkey.to_hex_string();
    let bad = Arc::new(AtomicBool::new(false));
    let spent = Arc::new(AtomicBool::new(false));
    let pruned = Arc::new(AtomicBool::new(false));
    let raw = bitcoin::consensus::encode::serialize_hex(&tx);
    let bad_server = bad.clone();
    let pruned_server = pruned.clone();
    let spent_server = spent.clone();
    let app = axum::Router::new().route("/", axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
        let bad = bad_server.clone(); let spent = spent_server.clone(); let script = script.clone(); let pruned = pruned_server.clone(); let raw = raw.clone();
        async move {
            let result = match body["method"].as_str().unwrap() {
                "getblockchaininfo" if pruned.load(Ordering::SeqCst) => json!({"initialblockdownload":false,"blocks":20,"headers":20,"bestblockhash":"ab".repeat(32),"pruned":true,"pruneheight":20}),
                "getrawmempool" => json!([]),
                "getblockhash" => { assert_eq!(body["params"], json!([19])); json!("cd".repeat(32)) }
                "getblockheader" => json!({"time":1_700_000_000}),
                "getrawtransaction" => { assert_eq!(body["params"], json!([txid, false, "cd".repeat(32)])); json!(raw) }
                "getblockchaininfo" => json!({"initialblockdownload":false,"blocks":20,"headers":20,"bestblockhash":"ab".repeat(32)}),
                "scantxoutset" => json!({"success":true,"bestblock":"ab".repeat(32),"height":20,"unspents":[{"txid":txid,"vout":0,"height":19,"amount":0.00055,"scriptPubKey":script}]}),
                "gettxout" if spent.load(Ordering::SeqCst) => Value::Null,
                "gettxout" => json!({"bestblock":"ab".repeat(32),"confirmations":2,"value":if bad.load(Ordering::SeqCst) { 0.00056 } else { 0.00055 },"scriptPubKey":{"hex":script}}),
                method => panic!("unexpected Core request {method}"),
            }; axum::Json(json!({"result":result,"error":null,"id":1}))
        }
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let password = dir.path().join("password");
    std::fs::write(&password, "fixture").unwrap();
    let chain = BitcoindProvider::new(BitcoindConfig {
        rpc_host: "127.0.0.1".into(),
        rpc_port: port,
        cookie_file: None,
        rpc_user: Some("fixture".into()),
        rpc_password_file: Some(password),
    })
    .unwrap();
    let outputs = chain.scan(&keys.scripts()[..1]).await.unwrap();
    assert_eq!(outputs[0].txout, tx.output[0]);
    // The same coin with all that a new wallet needs to show and spend it.
    let coins = chain
        .wallet_coins(&keys.scripts()[..1], None)
        .await
        .unwrap();
    assert_eq!((coins.height, coins.coins.len()), (20, 1));
    assert_eq!(coins.coins[0].transaction, tx);
    assert_eq!(coins.coins[0].height, 19);
    assert_eq!(coins.coins[0].block_hash.to_string(), "cd".repeat(32));
    // A pruned Core still lists the coin and no longer has its block. That is
    // said with the amount, never shown as less money.
    pruned.store(true, Ordering::SeqCst);
    let error = chain
        .wallet_coins(&keys.scripts()[..1], None)
        .await
        .err()
        .unwrap();
    assert!(matches!(error, ChainError::NotAvailable(_)));
    let error = error.to_string();
    assert!(
        error.contains("55000 sats") && error.contains("NOT gone"),
        "{error}"
    );
    assert_eq!(chain.scan(&keys.scripts()[..1]).await.unwrap(), outputs);
    // One that is on its way out is not money of this box any more, so its block is
    // not missed. It is again when that transaction is gone.
    spent.store(true, Ordering::SeqCst);
    let coins = chain
        .wallet_coins(&keys.scripts()[..1], None)
        .await
        .unwrap();
    assert!(coins.coins.is_empty());
    assert_eq!(coins.used.len(), 1, "its address is not given out again");
    spent.store(false, Ordering::SeqCst);
    assert!(chain
        .wallet_coins(&keys.scripts()[..1], Some(coins))
        .await
        .is_err());
    pruned.store(false, Ordering::SeqCst);
    spent.store(true, Ordering::SeqCst);
    assert!(chain.scan(&keys.scripts()[..1]).await.unwrap().is_empty());
    spent.store(false, Ordering::SeqCst);
    bad.store(true, Ordering::SeqCst);
    assert!(chain.scan(&keys.scripts()[..1]).await.is_err());
    server.abort();
}
#[tokio::test]
async fn electrum_batch_authenticates_raw_amounts_and_scripts() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let (keys, tx) = fixture();
    let txid = tx.compute_txid();
    let raw = bitcoin::consensus::encode::serialize_hex(&tx);
    let header = bitcoin::consensus::encode::serialize_hex(
        &bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest).header,
    );
    let bad = Arc::new(AtomicBool::new(false));
    let bad_server = bad.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let raw = raw.clone();
            let header = header.clone();
            let bad = bad_server.clone();
            tokio::spawn(async move {
                let (read, mut write) = socket.into_split();
                let mut lines = tokio::io::BufReader::new(read).lines();
                while let Some(line) = lines.next_line().await.unwrap() {
                    let request: Value = serde_json::from_str(&line).unwrap();
                    let result = match request["method"].as_str().unwrap() {
                        "blockchain.headers.subscribe" => json!({"height":20,"hex":header}),
                        "blockchain.scripthash.listunspent" => {
                            json!([{"tx_hash":txid,"tx_pos":0,"height":19,"value":if bad.load(Ordering::SeqCst) { 55_001 } else { 55_000 }}])
                        }
                        "blockchain.transaction.get" => json!(raw),
                        method => panic!("unexpected Electrum request {method}"),
                    };
                    let reply = format!(
                        "{}\n",
                        json!({"jsonrpc":"2.0","id":request["id"],"result":result})
                    );
                    write.write_all(reply.as_bytes()).await.unwrap();
                }
            });
        }
    });
    let chain = ElectrumProvider::new(ElectrumConfig {
        server_url: format!("tcp://{address}"),
        operator: ElectrumOperator::Own,
    })
    .unwrap();
    let outputs = chain.scan(&keys.scripts()[..1]).await.unwrap();
    assert_eq!(outputs[0].txout, tx.output[0]);
    assert_eq!(outputs[0].confirmations, 2);
    bad.store(true, Ordering::SeqCst);
    assert!(chain.scan(&keys.scripts()[..1]).await.is_err());
    server.abort();
}

/// What a source says when it is given a transaction that is in a block already,
/// and what it says when it does not take one. Real answers of Core, electrs and
/// ElectrumX; Core itself says yes to one that is in its mempool.
const IN_A_BLOCK: &str = r#"sendrawtransaction RPC error: {"code":-27,"message":"Transaction outputs already in utxo set"}"#;
const FEE_TOO_LOW: &str =
    r#"sendrawtransaction RPC error: {"code":-26,"message":"min relay fee not met"}"#;

#[test]
fn core_that_already_has_the_transaction_has_taken_it() {
    let (_, tx) = fixture();
    let txid = tx.compute_txid();
    let taken = |answer| super::bitcoind::taken(answer, txid);
    // In its mempool: Core names it again. In a block: code -27.
    taken(Ok(json!(txid.to_string()))).unwrap();
    taken(Err(-27)).unwrap();
    for refused in [-25, -26] {
        assert!(matches!(taken(Err(refused)), Err(ChainError::Backend(_))));
    }
    assert!(taken(Ok(json!("ab".repeat(32)))).is_err());
}

#[tokio::test]
async fn an_electrum_server_that_already_has_the_transaction_has_taken_it() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let (_, tx) = fixture();
    let error = Arc::new(std::sync::Mutex::new(Value::Null));
    let answer = error.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let (read, mut write) = socket.into_split();
            let mut lines = tokio::io::BufReader::new(read).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let request: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(request["method"], "blockchain.transaction.broadcast");
                let error = answer.lock().unwrap().clone();
                if error.is_null() {
                    break; // The connection ends without an answer.
                }
                let reply = json!({"jsonrpc":"2.0","id":request["id"],"error":error});
                let _ = write.write_all(format!("{reply}\n").as_bytes()).await;
            }
        }
    });
    let chain = ElectrumProvider::new(ElectrumConfig {
        server_url: format!("tcp://{address}"),
        operator: ElectrumOperator::Own,
    })
    .unwrap();
    for (message, taken) in [
        (IN_A_BLOCK, true),
        ("the transaction was rejected by network rules.\n\ntransaction already in block chain\n", true),
        ("the transaction was rejected by network rules.\n\ntxn-already-in-mempool\n", true),
        (FEE_TOO_LOW, false),
        ("the transaction was rejected by network rules.\n\nbad-txns-inputs-missingorspent\n", false),
    ] {
        *error.lock().unwrap() = json!({"code":1,"message":message});
        match chain.broadcast(&tx).await {
            Ok(()) => assert!(taken, "{message}"),
            Err(error) => assert!(
                !taken && matches!(error, ChainError::Backend(_)),
                "{message}: {error}"
            ),
        }
    }
    *error.lock().unwrap() = Value::Null;
    assert!(matches!(
        chain.broadcast(&tx).await,
        Err(ChainError::Connection(_))
    ));
    server.abort();
}

#[tokio::test]
async fn an_esplora_server_that_already_has_the_transaction_has_taken_it() {
    let (_, tx) = fixture();
    let reply = Arc::new(std::sync::Mutex::new((400u16, "")));
    let answer = reply.clone();
    let app = axum::Router::new().route(
        "/api/tx",
        axum::routing::post(move || {
            let (status, text) = *answer.lock().unwrap();
            async move { (axum::http::StatusCode::from_u16(status).unwrap(), text) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let chain = EsploraProvider::new(EsploraConfig::custom(url, TrustLevel::ServerTrust)).unwrap();
    for (text, taken) in [
        (IN_A_BLOCK, true),
        ("txn-already-in-mempool", true),
        (FEE_TOO_LOW, false),
        ("bad-txns-inputs-missingorspent", false),
    ] {
        *reply.lock().unwrap() = (400, text);
        match chain.broadcast(&tx).await {
            Ok(()) => assert!(taken, "{text}"),
            Err(error) => {
                let known = error.to_string().contains("fee is too low");
                assert_eq!(known, text == FEE_TOO_LOW, "{text}: {error}");
                assert!(!taken && matches!(error, ChainError::Backend(_)));
            }
        }
    }
    // A gateway that gave up says nothing about the transaction.
    *reply.lock().unwrap() = (504, "");
    assert!(matches!(
        chain.broadcast(&tx).await,
        Err(ChainError::Connection(_))
    ));
    server.abort();
}

/// An Esplora server whose tip goes one block on after each `every` questions
/// about it, `moves` times. `limit`: that many answers, then one "too many requests".
struct Moving {
    asked: std::sync::Mutex<Vec<String>>,
    every: usize,
    moves: usize,
    limit: std::sync::Mutex<Option<usize>>,
}
async fn moving(
    tx: Transaction,
    server: Arc<Moving>,
) -> (EsploraProvider, tokio::task::JoinHandle<()>) {
    use axum::{extract::Request, http::StatusCode};
    let app = axum::Router::new().fallback(move |request: Request| {
        let (server, tx) = (server.clone(), tx.clone());
        async move {
            let path = request.uri().path().trim_start_matches("/api").to_owned();
            if let Some(left) = &mut *server.limit.lock().unwrap() {
                if *left == 0 {
                    *left = usize::MAX;
                    return (StatusCode::TOO_MANY_REQUESTS, String::new());
                }
                *left -= 1;
            }
            let mut asked = server.asked.lock().unwrap();
            let before = asked.iter().filter(|p| *p == "/blocks/tip/hash").count();
            asked.push(path.clone());
            let moved = (before / server.every).min(server.moves);
            let txid = tx.compute_txid().to_string();
            let made = json!({"confirmed":true,"block_height":19,"block_hash":"cd".repeat(32)});
            let body = match path.trim_start_matches('/') {
                "blocks/tip/hash" => format!("{moved:064x}"),
                "block-height/19" => "cd".repeat(32),
                "tx" if request.method() == "POST" => txid,
                p if p.starts_with("block/") => {
                    json!({"height":20 + usize::from_str_radix(&p[6..], 16).unwrap()}).to_string()
                }
                p if p.ends_with("/utxo") => {
                    use bitcoin::hashes::{sha256, Hash};
                    let script = tx.output[0].script_pubkey.as_bytes();
                    if p.contains(&sha256::Hash::hash(script).to_string()) {
                        json!([{"txid":txid,"vout":0,"value":55_000,"status":made}]).to_string()
                    } else {
                        "[]".into()
                    }
                }
                p if p.contains("/outspend/") => json!({"spent":false}).to_string(),
                p if p == format!("tx/{txid}/hex") => {
                    bitcoin::consensus::encode::serialize_hex(&tx)
                }
                p if p == format!("tx/{txid}/status") => made.to_string(),
                _ => return (StatusCode::NOT_FOUND, "Transaction not found".into()),
            };
            (StatusCode::OK, body)
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let chain = EsploraProvider::new(EsploraConfig::custom(url, TrustLevel::ServerTrust)).unwrap();
    (chain, server)
}
fn server(every: usize, moves: usize) -> Arc<Moving> {
    Arc::new(Moving {
        asked: Default::default(),
        every,
        moves,
        limit: Default::default(),
    })
}

#[tokio::test]
async fn esplora_reads_again_when_a_block_arrives_in_the_middle() {
    let (keys, tx) = fixture();
    let (chain, task) = moving(tx.clone(), server(1, 3)).await;
    let found = chain.scan(&keys.scripts()[..1]).await.unwrap();
    assert_eq!(found[0].confirmations, 5, "the newest tip counts");
    task.abort();
    let (chain, task) = moving(tx.clone(), server(1, 3)).await;
    let found = chain.transaction(tx.compute_txid()).await.unwrap();
    assert_eq!(found.unwrap().confirmations, 5);
    task.abort();
    // The addresses are not read again for that.
    let moving_server = server(1, 3);
    let (chain, task) = moving(tx, moving_server.clone()).await;
    chain.scan(&keys.scripts()[..1]).await.unwrap();
    let asked = moving_server.asked.lock().unwrap();
    assert_eq!(asked.iter().filter(|p| p.ends_with("/utxo")).count(), 1);
    task.abort();
}

#[tokio::test]
async fn a_transaction_that_esplora_does_not_have_is_not_a_broken_source() {
    let (_, tx) = fixture();
    let (chain, task) = moving(tx, server(1, 0)).await;
    let missing = bitcoin::hashes::Hash::from_byte_array([9; 32]);
    assert!(matches!(
        chain.transaction(missing).await,
        Err(ChainError::TxNotFound(_))
    ));
    task.abort();
}

#[tokio::test]
async fn esplora_waits_when_it_is_asked_too_much_and_goes_on_where_it_was() {
    let (keys, tx) = fixture();
    let limited = server(1, 0);
    let (chain, task) = moving(tx.clone(), limited.clone()).await;
    *limited.limit.lock().unwrap() = Some(5);
    let began = std::time::Instant::now();
    let found = chain.scan(&keys.scripts()[..4]).await.unwrap();
    assert!(!found.is_empty());
    assert!(began.elapsed().as_secs() >= 9, "the pause was kept");
    let asked = limited.asked.lock().unwrap().clone();
    let first = asked.iter().filter(|p| p.ends_with("/utxo")).count();
    assert_eq!(first, 4, "nothing is read twice: {asked:?}");
    // A transaction is not held back by such a pause.
    *limited.limit.lock().unwrap() = Some(0);
    assert!(chain.get_text("/blocks/tip/hash").await.is_err());
    chain.broadcast(&tx).await.unwrap();
    // One that the server did not look at was not refused: it is sent again.
    *limited.limit.lock().unwrap() = Some(0);
    chain.broadcast(&tx).await.unwrap();
    let asked = limited.asked.lock().unwrap().clone();
    assert_eq!(asked.iter().filter(|p| *p == "/tx").count(), 2);
    task.abort();
}

#[tokio::test]
async fn electrum_reads_again_when_a_block_arrives_and_knows_what_is_missing() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let (keys, tx) = fixture();
    let txid = tx.compute_txid();
    let raw = bitcoin::consensus::encode::serialize_hex(&tx);
    let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest).header;
    let tips = Arc::new(AtomicU32::new(0));
    let missing = Arc::new(std::sync::Mutex::new(Value::Null));
    let (counted, answer) = (tips.clone(), missing.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let (raw, tips, missing) = (raw.clone(), counted.clone(), answer.clone());
            tokio::spawn(async move {
                let (read, mut write) = socket.into_split();
                let mut lines = tokio::io::BufReader::new(read).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let request: Value = serde_json::from_str(&line).unwrap();
                    let missing = missing.lock().unwrap().clone();
                    let mut reply = json!({"jsonrpc":"2.0","id":request["id"]});
                    match request["method"].as_str().unwrap() {
                        "blockchain.headers.subscribe" => {
                            // A block after each of the first three questions.
                            let n = tips.fetch_add(1, Ordering::SeqCst).min(3);
                            let header = bitcoin::block::Header {
                                nonce: n,
                                ..genesis
                            };
                            reply["result"] = json!({"height":20 + n,"hex":bitcoin::consensus::encode::serialize_hex(&header)});
                        }
                        "blockchain.scripthash.listunspent" => {
                            reply["result"] =
                                json!([{"tx_hash":txid,"tx_pos":0,"height":19,"value":55_000}]);
                        }
                        "blockchain.relayfee" => reply["result"] = json!(0.00001),
                        "mempool.get_info" => reply["result"] = json!({"mempoolminfee":0.00005}),
                        "blockchain.scripthash.get_history" => {
                            reply["result"] = json!([{"tx_hash":txid,"height":19}]);
                        }
                        "blockchain.transaction.get" if !missing.is_null() => {
                            reply["error"] = missing
                        }
                        "blockchain.transaction.get" => reply["result"] = json!(raw),
                        method => panic!("unexpected {method}"),
                    }
                    let _ = write.write_all(format!("{reply}\n").as_bytes()).await;
                }
            });
        }
    });
    let chain = ElectrumProvider::new(ElectrumConfig {
        server_url: format!("tcp://{address}"),
        operator: ElectrumOperator::Own,
    })
    .unwrap();
    let found = chain.scan(&keys.scripts()[..1]).await.unwrap();
    assert_eq!(found[0].confirmations, 5);
    // What the server passes on, and what its full mempool takes now.
    let fee = |sats| chain.refusal(&tx, sats);
    let vbytes = tx.vsize() as u64;
    assert_eq!(fee(5 * vbytes).await, None);
    let reason = fee(4 * vbytes).await.unwrap();
    assert!(reason.contains("5.0 sat/vB"), "{reason}");
    tips.store(0, Ordering::SeqCst);
    let found = chain.transaction(txid).await.unwrap().unwrap();
    assert_eq!(found.confirmations, 5);
    // Each server says it in its own way.
    for error in [
        json!({"code":-5,"message":"not found"}),
        json!({"code":2,"message":"daemon error: DaemonError({'code': -5, 'message': 'No such mempool or blockchain transaction. Use gettransaction for wallet transactions.'})"}),
        json!("missing transaction"),
    ] {
        *missing.lock().unwrap() = error.clone();
        assert!(chain.transaction(txid).await.unwrap().is_none(), "{error}");
    }
    *missing.lock().unwrap() = json!({"code":1,"message":"excessive resource usage"});
    assert!(chain.transaction(txid).await.is_err());
    server.abort();
}

#[test]
fn a_fee_that_is_too_low_now_is_known_before_the_consent() {
    use super::{bitcoind::would_refuse, electrum::too_low};
    let answer = |allowed: bool, reason: &str| json!([{"txid":"ab","allowed":allowed,"reject-reason":reason}]);
    let reason = "mempool min fee not met, 220 < 550";
    assert_eq!(would_refuse(&answer(false, reason)).unwrap(), reason);
    assert_eq!(would_refuse(&answer(false, "txn-already-in-mempool")), None);
    assert_eq!(would_refuse(&json!([{"txid":"ab","allowed":true}])), None);
    // 0.00005 bitcoin for 1,000 vbytes is 5 sat/vB.
    assert!(too_low(220, 110, 0.00005).unwrap().contains("5.0 sat/vB"));
    assert_eq!(too_low(550, 110, 0.00005), None);
}

/// Counts how many questions wait for an answer at the same time.
#[tokio::test]
async fn electrum_is_not_asked_about_thousands_of_addresses_at_once() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let (keys, _) = fixture();
    let header = bitcoin::consensus::encode::serialize_hex(
        &bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest).header,
    );
    let (parts, all) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
    let (most, counted) = (parts.clone(), all.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let (header, most, counted) = (header.clone(), most.clone(), counted.clone());
            tokio::spawn(async move {
                let (read, mut write) = socket.into_split();
                let mut lines = tokio::io::BufReader::new(read).lines();
                let mut now = 0;
                while let Ok(Some(line)) = lines.next_line().await {
                    let request: Value = serde_json::from_str(&line).unwrap();
                    let result = if request["method"] == "blockchain.headers.subscribe" {
                        now = 0;
                        json!({"height":20,"hex":header})
                    } else {
                        now += 1;
                        most.fetch_max(now, Ordering::SeqCst);
                        counted.fetch_add(1, Ordering::SeqCst);
                        json!([])
                    };
                    let reply = json!({"jsonrpc":"2.0","id":request["id"],"result":result});
                    let _ = write.write_all(format!("{reply}\n").as_bytes()).await;
                }
            });
        }
    });
    let chain = ElectrumProvider::new(ElectrumConfig {
        server_url: format!("tcp://{address}"),
        operator: ElectrumOperator::Own,
    })
    .unwrap();
    assert!(chain.scan(keys.scripts()).await.unwrap().is_empty());
    assert_eq!(all.load(Ordering::SeqCst), keys.scripts().len() as u32);
    assert!(parts.load(Ordering::SeqCst) <= 500, "{parts:?}");
    server.abort();
}
