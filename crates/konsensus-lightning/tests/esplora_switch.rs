//! A running node with two chain sources and no credentials, and a first source
//! that stops serving it. Real LDK, a disposable signet wallet, loopback only.
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};

use bitcoin::{block::Header, consensus::encode::serialize_hex, hashes::Hash};
use konsensus_core::traits::lightning::LightningProvider;
use konsensus_lightning::{LdkConfig, LdkProvider, RecoveringLightning};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Serve,
    /// HTTP 429 after this many further requests.
    LimitedAfter(usize),
    /// Closes every connection without an answer.
    Drop,
}

struct Source {
    url: String,
    mode: Arc<Mutex<Mode>>,
    headers: Arc<Mutex<Vec<Header>>>,
    requests: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Source {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The genesis block of `network` and `tip` made-up blocks on it, ending when
/// this test program started: two sources must have the very same blocks.
fn chain(network: bitcoin::Network, tip: u32) -> Vec<Header> {
    static NOW: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    let mut headers = vec![bitcoin::blockdata::constants::genesis_block(network).header];
    let now = *NOW.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32
    });
    for height in 1..=tip {
        let previous = headers[height as usize - 1];
        headers.push(Header {
            prev_blockhash: previous.block_hash(),
            merkle_root: bitcoin::TxMerkleNode::from_byte_array([height as u8; 32]),
            time: now - (tip - height) * 600,
            nonce: height,
            ..previous
        });
    }
    headers
}

fn answer(headers: &[Header], path: &str) -> Option<String> {
    let tip = headers.len() - 1;
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    let find = |hash: &str| {
        headers
            .iter()
            .position(|h| h.block_hash().to_string() == hash)
    };
    Some(match parts.as_slice() {
        ["blocks", "tip", "height"] => tip.to_string(),
        ["blocks", "tip", "hash"] => headers[tip].block_hash().to_string(),
        ["block-height", height] => headers
            .get(height.parse::<usize>().ok()?)?
            .block_hash()
            .to_string(),
        ["block", hash, "header"] => serialize_hex(&headers[find(hash)?]),
        ["block", hash, "status"] => match find(hash) {
            Some(height) => serde_json::json!({
                "in_best_chain": true, "height": height,
                "next_best": headers.get(height + 1).map(|h| h.block_hash()),
            }),
            None => serde_json::json!({"in_best_chain": false}),
        }
        .to_string(),
        ["blocks"] => serde_json::Value::Array(
            (0..=tip)
                .rev()
                .take(10)
                .map(|height| {
                    let h = &headers[height];
                    serde_json::json!({
                        "id": h.block_hash(), "height": height, "version": 1,
                        "timestamp": h.time, "mediantime": h.time, "tx_count": 1,
                        "size": 300, "weight": 1200, "merkle_root": h.merkle_root,
                        "previousblockhash": (height > 0).then_some(h.prev_blockhash),
                        "nonce": h.nonce, "bits": h.bits.to_consensus(), "difficulty": 1.0,
                    })
                })
                .collect(),
        )
        .to_string(),
        ["fee-estimates"] => r#"{"1":2.0,"6":1.0,"144":1.0}"#.into(),
        ["scripthash", _, "txs"] => "[]".into(),
        _ => return None,
    })
}

async fn source(mode: Mode) -> Source {
    let headers = Arc::new(Mutex::new(chain(bitcoin::Network::Signet, 20)));
    let served = Arc::clone(&headers);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let mode = Arc::new(Mutex::new(mode));
    let requests = Arc::new(AtomicUsize::new(0));
    let (shared, counted) = (Arc::clone(&mode), Arc::clone(&requests));
    let task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let (headers, mode, requests) = (
                Arc::clone(&served),
                Arc::clone(&shared),
                Arc::clone(&counted),
            );
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut chunk).await {
                        Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                requests.fetch_add(1, Ordering::SeqCst);
                let limited = {
                    let mut mode = mode.lock().unwrap();
                    match &mut *mode {
                        Mode::Serve => false,
                        Mode::Drop => return,
                        Mode::LimitedAfter(0) => true,
                        Mode::LimitedAfter(left) => {
                            *left -= 1;
                            false
                        }
                    }
                };
                let text = String::from_utf8_lossy(&request);
                let path = text.split_whitespace().nth(1).unwrap_or("/");
                let (status, body) = if limited {
                    ("429 Too Many Requests", "slow down".to_owned())
                } else {
                    match answer(&headers.lock().unwrap(), path) {
                        Some(body) => ("200 OK", body),
                        None => ("404 Not Found", "not found".to_owned()),
                    }
                };
                let _ = socket
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    Source {
        url,
        mode,
        headers,
        requests,
        task,
    }
}

fn config(dir: &tempfile::TempDir, primary: &Source, fallback: &Source) -> LdkConfig {
    LdkConfig {
        tower: Default::default(),
        forward_to_private_channels: false,
        our_to_self_delay_blocks: None,
        max_onchain_fee_rate_sat_per_vb: None,
        lsps2_service: Default::default(),
        channel_peers: None,
        channel_capacity_limits: Default::default(),
        // The shortest allowed: a wallet sync is stale after twenty seconds.
        esplora_sync_intervals: konsensus_lightning::ldk::EsploraSyncIntervals {
            onchain_wallet_sync_interval_secs: Some(10),
            lightning_wallet_sync_interval_secs: Some(10),
            fee_rate_cache_update_interval_secs: Some(10),
        },
        logging: Default::default(),
        electrum: None,
        bitcoind: None,
        liquidity: Default::default(),
        storage_dir: dir.path().join("ldk"),
        scb_backup_dir: None,
        scb_rotation_count: 3,
        mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".into(),
        passphrase: None,
        network: "signet".into(),
        esplora_url: primary.url.clone(),
        esplora_url_fallback: Some(fallback.url.clone()),
        credentials_file: None,
        rgs_url: None,
        lsp_node_id: None,
        lsp_address: None,
        lsp_token: None,
        listening_address: None,
    }
}

async fn ready_within(provider: &LdkProvider, limit: Duration) -> bool {
    let started = Instant::now();
    while started.elapsed() < limit {
        if provider.money_ready().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// Ready once, then the first source fails. Twice as long as a sync stays
/// fresh, the node must never stop being ready.
async fn stays_ready_when_the_first_source(fails: Mode) {
    let (primary, fallback) = (source(Mode::Serve).await, source(Mode::Serve).await);
    let dir = tempfile::tempdir().unwrap();
    let provider = LdkProvider::new(config(&dir, &primary, &fallback))
        .await
        .unwrap();
    assert!(ready_within(&provider, Duration::from_secs(15)).await);
    *primary.mode.lock().unwrap() = fails;
    let (first, second) = (
        primary.requests.load(Ordering::SeqCst),
        fallback.requests.load(Ordering::SeqCst),
    );
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(45) {
        assert!(
            provider.money_ready().await,
            "not ready {} s after the first source failed",
            started.elapsed().as_secs()
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let asked = primary.requests.load(Ordering::SeqCst) - first;
    assert!(asked <= 20, "{asked} requests to a source that is down");
    assert!(fallback.requests.load(Ordering::SeqCst) > second);
    provider.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limited_from_the_first_request_becomes_ready_on_the_fallback() {
    let primary = source(Mode::LimitedAfter(0)).await;
    let fallback = source(Mode::Serve).await;
    let dir = tempfile::tempdir().unwrap();
    let provider = LdkProvider::new(config(&dir, &primary, &fallback))
        .await
        .unwrap();
    assert!(ready_within(&provider, Duration::from_secs(15)).await);
    provider.shutdown().await.unwrap();
}

/// The limit falls into the first scan of a new wallet, whichever request it
/// hits: in the start itself, at the start of the scan and well into it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limited_during_the_first_scan_becomes_ready_on_the_fallback() {
    for served in [3, 5, 12, 40] {
        let primary = source(Mode::LimitedAfter(served)).await;
        let fallback = source(Mode::Serve).await;
        let dir = tempfile::tempdir().unwrap();
        let provider = LdkProvider::new(config(&dir, &primary, &fallback))
            .await
            .unwrap();
        assert!(
            ready_within(&provider, Duration::from_secs(20)).await,
            "limited after {served} requests"
        );
        provider.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stays_ready_when_the_first_source_starts_to_limit() {
    stays_ready_when_the_first_source(Mode::LimitedAfter(0)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stays_ready_when_the_first_source_takes_no_connection() {
    stays_ready_when_the_first_source(Mode::Drop).await;
}

/// With both sources limited the node says that it is not ready, asks rarely,
/// and is ready again once one of them serves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_limited_is_not_ready_and_asks_rarely() {
    let (primary, fallback) = (source(Mode::Serve).await, source(Mode::Serve).await);
    let dir = tempfile::tempdir().unwrap();
    let provider = LdkProvider::new(config(&dir, &primary, &fallback))
        .await
        .unwrap();
    assert!(ready_within(&provider, Duration::from_secs(15)).await);
    for source in [&primary, &fallback] {
        *source.mode.lock().unwrap() = Mode::LimitedAfter(0);
        source.requests.store(0, Ordering::SeqCst);
    }
    tokio::time::sleep(Duration::from_secs(45)).await;
    assert!(!provider.money_ready().await);
    for source in [&primary, &fallback] {
        let asked = source.requests.load(Ordering::SeqCst);
        // 429 cooldowns of 10, 20 and 40 seconds admit one probe each.
        assert!(asked <= 6, "{asked} requests in 45 s");
    }
    *fallback.mode.lock().unwrap() = Mode::Serve;
    assert!(ready_within(&provider, Duration::from_secs(180)).await);
    provider.shutdown().await.unwrap();
}

/// Both sources limited when the node starts: it stays up, not ready, asks
/// rarely, and becomes ready by itself on the one that serves it first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_limited_at_start_stays_up_and_becomes_ready_by_itself() {
    let primary = source(Mode::LimitedAfter(0)).await;
    let fallback = source(Mode::LimitedAfter(0)).await;
    let dir = tempfile::tempdir().unwrap();
    let config = config(&dir, &primary, &fallback);
    let node = RecoveringLightning::new(
        move || {
            let config = config.clone();
            async move {
                LdkProvider::new(config)
                    .await
                    .map(|provider| Arc::new(provider) as Arc<dyn LightningProvider>)
            }
        },
        Default::default(),
    )
    .await
    .expect("a limit is not a reason to end");
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert!(!node.money_ready().await);
    for source in [&primary, &fallback] {
        // The start and its retries after 5 and 10 seconds.
        let asked = source.requests.load(Ordering::SeqCst);
        assert!((1..=4).contains(&asked), "{asked} requests in 20 s");
    }
    *fallback.mode.lock().unwrap() = Mode::Serve;
    let started = Instant::now();
    while !node.money_ready().await {
        assert!(started.elapsed() < Duration::from_secs(60));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    node.shutdown().await.unwrap();
}

/// Both sources show the right network at start. Later the second one serves
/// another network with a longer chain, and then the first one goes away. The
/// wallet must keep its chain: a reorganisation to the other one would take the
/// confirmations from every channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fallback_that_changed_its_network_is_never_read() {
    let (primary, fallback) = (source(Mode::Serve).await, source(Mode::Serve).await);
    let dir = tempfile::tempdir().unwrap();
    let provider = LdkProvider::new(config(&dir, &primary, &fallback))
        .await
        .unwrap();
    assert!(ready_within(&provider, Duration::from_secs(15)).await);
    let ours = provider.node().status().current_best_block;
    assert_eq!(ours.height, 20);
    *fallback.headers.lock().unwrap() = chain(bitcoin::Network::Bitcoin, 30);
    *primary.mode.lock().unwrap() = Mode::Drop;
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(45) {
        let best = provider.node().status().current_best_block;
        assert_eq!(best.block_hash, ours.block_hash, "read the other chain");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!provider.money_ready().await);
    // The first source is back: LDK syncs again, still on our chain. Whether
    // money is ready again is the network watch's decision, not tested here.
    primary
        .headers
        .lock()
        .unwrap()
        .clone_from(&chain(bitcoin::Network::Signet, 21));
    *primary.mode.lock().unwrap() = Mode::Serve;
    let started = Instant::now();
    while provider.node().status().current_best_block.height != 21 {
        assert!(started.elapsed() < Duration::from_secs(90));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    provider.shutdown().await.unwrap();
}
