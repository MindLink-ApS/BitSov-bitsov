//! LDK's `start()` spawns the wallet sync before it binds the listening port.
//! When the bind fails, the tasks it started must not keep polling, and a
//! retry on the same node must keep its chain watches.
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ldk_node::config::{BackgroundSyncConfig, ElectrumSyncConfig};
use ldk_node::lightning::ln::msgs::SocketAddress;
use ldk_node::{Builder, Node, NodeError};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// LDK's minimum background sync interval.
const INTERVAL: u64 = 10;

fn genesis_header() -> String {
    let block =
        ldk_node::bitcoin::blockdata::constants::genesis_block(ldk_node::bitcoin::Network::Regtest);
    ldk_node::bitcoin::consensus::encode::serialize_hex(&block.header)
}

/// A local Electrum server that counts connections and records requests.
struct Server {
    url: String,
    connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<(Instant, Value)>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    async fn new() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("tcp://{}", listener.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let header = genesis_header();
        let (count, recorded) = (Arc::clone(&connections), Arc::clone(&requests));
        let task = tokio::spawn(async move {
            let mut open = tokio::task::JoinSet::new();
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                let (recorded, header) = (Arc::clone(&recorded), header.clone());
                open.spawn(async move {
                    let (read, mut write) = socket.into_split();
                    let mut lines = BufReader::new(read).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let request: Value = serde_json::from_str(&line).unwrap();
                        recorded
                            .lock()
                            .unwrap()
                            .push((Instant::now(), request.clone()));
                        let method = request["method"].as_str().unwrap_or_default();
                        let mut response = match method {
                            "server.version" => json!({"result": ["bitsov-fixture", "1.4"]}),
                            "blockchain.estimatefee" => json!({"result": 0.00002}),
                            "blockchain.block.header" if request["params"][0] == 0 => {
                                json!({"result": header})
                            }
                            _ => json!({"error": {"code": -1, "message": "unavailable"}}),
                        };
                        response["jsonrpc"] = json!("2.0");
                        response["id"] = request["id"].clone();
                        let line = format!("{response}\n");
                        if write.write_all(line.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
                while open.try_join_next().is_some() {}
            }
        });
        Self {
            url,
            connections,
            requests,
            task,
        }
    }

    fn requests_after(&self, moment: Instant) -> Vec<Value> {
        let requests = self.requests.lock().unwrap();
        requests
            .iter()
            .filter(|(at, _)| *at > moment)
            .map(|(_, request)| request.clone())
            .collect()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A node whose listening port is already taken, so `start()` fails at the
/// bind, after it has spawned the wallet syncs.
fn node_that_cannot_bind(
    server: &Server,
    occupied: &std::net::TcpListener,
) -> (Node, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut builder = Builder::new();
    builder.set_network(ldk_node::bitcoin::Network::Regtest);
    builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
    builder.set_chain_source_electrum(
        server.url.clone(),
        Some(ElectrumSyncConfig {
            background_sync_config: Some(BackgroundSyncConfig {
                onchain_wallet_sync_interval_secs: INTERVAL,
                lightning_wallet_sync_interval_secs: INTERVAL,
                fee_rate_cache_update_interval_secs: INTERVAL,
            }),
        }),
    );
    let address = SocketAddress::from_str(&occupied.local_addr().unwrap().to_string()).unwrap();
    builder.set_listening_addresses(vec![address]).unwrap();
    (builder.build().unwrap(), dir)
}

/// A failed start must leave nothing running. Without stopping them, the sync
/// tasks it spawned keep polling for as long as the failed node exists. So the
/// node is kept alive here: across two sync intervals after the failed start,
/// no wallet sync may run and the server may hear nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_bind_leaves_no_task_polling_the_chain_source() {
    let server = Server::new().await;
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (node, dir) = node_that_cannot_bind(&server, &occupied);

    let result = node.start();
    assert!(
        matches!(result, Err(NodeError::InvalidSocketAddress)),
        "{result:?}"
    );
    let syncs = || {
        std::fs::read_to_string(dir.path().join("ldk_node.log"))
            .unwrap()
            .lines()
            .filter(|line| line.contains("Sync of"))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    // A sync already in flight when start() failed may still log once.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let syncs_at_failure = syncs();
    let at_failure = Instant::now();
    assert!(
        !server.requests.lock().unwrap().is_empty(),
        "start() never reached the chain source"
    );

    // Two sync intervals with the failed node still alive.
    tokio::time::sleep(Duration::from_secs(2 * INTERVAL + 2)).await;
    assert_eq!(
        syncs(),
        syncs_at_failure,
        "a task spawned by the failed start kept syncing"
    );
    let later = server.requests_after(at_failure);
    assert!(
        later.is_empty(),
        "a task spawned by the failed start kept polling: {later:?}"
    );
    drop(node);
}

/// Electrum's watches (the transactions and outputs channel monitors register)
/// live in its sync client. A retry on the same node after a failed bind must
/// keep that client, not build a new one without them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retry_on_the_same_node_keeps_its_electrum_client() {
    let server = Server::new().await;
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (node, _dir) = node_that_cannot_bind(&server, &occupied);

    let result = node.start();
    assert!(
        matches!(result, Err(NodeError::InvalidSocketAddress)),
        "{result:?}"
    );
    let connections = server.connections.load(Ordering::SeqCst);
    assert!(connections > 0, "start() never reached the chain source");

    drop(occupied);
    node.start()
        .expect("a retry once the port is free starts the node");
    assert_eq!(
        server.connections.load(Ordering::SeqCst),
        connections,
        "the retry built a new Electrum client, without the watches registered with the old one"
    );
    node.stop().unwrap();
}
