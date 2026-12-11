//! LDK's `start()` spawns the wallet sync before it binds the listening port.
//! When the bind fails, those tasks must not outlive the failed start.
use std::str::FromStr;
use std::time::Duration;

use ldk_node::config::{BackgroundSyncConfig, ElectrumSyncConfig};
use ldk_node::lightning::ln::msgs::SocketAddress;
use ldk_node::{Builder, NodeError};

#[path = "../../konsensus-chain/tests/support/electrum_fixture.rs"]
mod electrum_fixture;

fn genesis_header() -> String {
    let block =
        ldk_node::bitcoin::blockdata::constants::genesis_block(ldk_node::bitcoin::Network::Regtest);
    ldk_node::bitcoin::consensus::encode::serialize_hex(&block.header)
}

/// A failed start must leave nothing running. Without stopping them, the sync
/// tasks it spawned keep polling for as long as the failed node exists, which
/// in BitSov is until recovery has built its replacement on the same store.
/// So the node is kept alive here: across two sync intervals after the failed
/// start, no wallet sync may run and the server may hear nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_bind_leaves_no_task_polling_the_chain_source() {
    let header = genesis_header();
    let electrum =
        electrum_fixture::Fixture::new(move |request| match request["method"].as_str().unwrap() {
            "server.version" => serde_json::json!({"result": ["bitsov-fixture", "1.4"]}),
            "blockchain.estimatefee" => serde_json::json!({"result": 0.00002}),
            "blockchain.block.header" if request["params"][0] == 0 => {
                serde_json::json!({"result": header})
            }
            _ => serde_json::json!({"error": {"code": -1, "message": "unavailable"}}),
        })
        .await;
    let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let interval = 10; // LDK's minimum background sync interval
    let mut builder = Builder::new();
    builder.set_network(ldk_node::bitcoin::Network::Regtest);
    builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
    builder.set_chain_source_electrum(
        electrum.url.clone(),
        Some(ElectrumSyncConfig {
            background_sync_config: Some(BackgroundSyncConfig {
                onchain_wallet_sync_interval_secs: interval,
                lightning_wallet_sync_interval_secs: interval,
                fee_rate_cache_update_interval_secs: interval,
            }),
        }),
    );
    let address = SocketAddress::from_str(&occupied.local_addr().unwrap().to_string()).unwrap();
    builder.set_listening_addresses(vec![address]).unwrap();
    let node = builder.build().unwrap();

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
    let requests_at_failure = electrum.requests.lock().unwrap().len();
    assert!(
        requests_at_failure > 0,
        "start() never reached the chain source"
    );

    // Two sync intervals with the failed node still alive.
    tokio::time::sleep(Duration::from_secs(2 * interval + 2)).await;
    assert_eq!(
        syncs(),
        syncs_at_failure,
        "a task spawned by the failed start kept syncing"
    );
    let requests = electrum.requests.lock().unwrap();
    assert_eq!(
        requests.len(),
        requests_at_failure,
        "a task spawned by the failed start kept polling: {:?}",
        &requests[requests_at_failure..]
    );
    drop(requests);
    drop(node);
}
