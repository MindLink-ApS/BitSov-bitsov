//! An owned Bitcoin Core tip fails closed: an unreachable, erroring, syncing
//! or stale Core is never ready and never yields a height. Loopback only; the
//! RPC server here is a local fixture, not a node.
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{routing::post, Json, Router};
use konsensus_chain::{BitcoindConfig, BitcoindProvider, FreshTip};
use konsensus_core::traits::chain::ChainProvider;
use serde_json::{json, Value};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// What the fixture Core answers; tests change it between reads.
#[derive(Clone)]
struct CoreState {
    rpc_error: bool,
    ibd: bool,
    blocks: u64,
    headers: u64,
    tip_time: u64,
}

impl CoreState {
    fn synced(tip_time: u64) -> Self {
        Self {
            rpc_error: false,
            ibd: false,
            blocks: 101,
            headers: 101,
            tip_time,
        }
    }
}

struct Core {
    state: Arc<Mutex<CoreState>>,
    provider: Arc<BitcoindProvider>,
    _dir: tempfile::TempDir,
    server: tokio::task::JoinHandle<()>,
}

impl Core {
    async fn start(initial: CoreState) -> Self {
        let state = Arc::new(Mutex::new(initial));
        let shared = state.clone();
        let app = Router::new().route(
            "/",
            post(move |Json(request): Json<Value>| {
                let state = shared.lock().unwrap().clone();
                async move {
                    if state.rpc_error {
                        return Json(json!({"result": null,
                            "error": {"code": -28, "message": "Loading block index"}, "id": 1}));
                    }
                    let result = match request["method"].as_str().unwrap() {
                        "getblockcount" => json!(state.blocks),
                        "getblockchaininfo" => json!({"chain": "regtest", "blocks": state.blocks,
                            "headers": state.headers, "initialblockdownload": state.ibd}),
                        "getblockhash" => json!("ab".repeat(32)),
                        "getblockheader" => json!({"height": state.blocks, "hash": "ab".repeat(32),
                            "time": state.tip_time, "bits": "207fffff"}),
                        other => panic!("unexpected RPC {other}"),
                    };
                    Json(json!({"result": result, "error": null, "id": 1}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = tempfile::tempdir().unwrap();
        let auth = dir.path().join("rpc-auth");
        std::fs::write(&auth, "user:fixture\n").unwrap();
        let config: BitcoindConfig = serde_json::from_value(
            json!({"rpc_host": "127.0.0.1", "rpc_port": port, "cookie_file": auth}),
        )
        .unwrap();
        Self {
            state,
            provider: Arc::new(BitcoindProvider::new(config).unwrap()),
            _dir: dir,
            server,
        }
    }

    fn set(&self, change: impl FnOnce(&mut CoreState)) {
        change(&mut self.state.lock().unwrap());
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        self.server.abort();
    }
}

#[tokio::test]
async fn an_unreachable_core_is_not_synced_and_has_no_tip() {
    // A port that nothing listens on any more.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dir = tempfile::tempdir().unwrap();
    let auth = dir.path().join("rpc-auth");
    std::fs::write(&auth, "user:fixture\n").unwrap();
    let config: BitcoindConfig = serde_json::from_value(
        json!({"rpc_host": "127.0.0.1", "rpc_port": port, "cookie_file": auth}),
    )
    .unwrap();
    let provider = Arc::new(BitcoindProvider::new(config).unwrap());
    assert!(!provider.is_synced().await);
    assert!(provider.get_block_height().await.is_err());
    for network in ["regtest", "signet", "bitcoin"] {
        let tip = FreshTip::wrap(provider.clone(), Some(network));
        assert!(tip.get_block_height().await.is_err(), "{network}: no height 0 stand-in");
        assert!(!tip.tip_is_fresh().await, "{network}");
        assert!(!tip.is_synced().await, "{network}");
    }
}

#[tokio::test]
async fn an_rpc_error_ibd_or_header_gap_is_not_synced() {
    let core = Core::start(CoreState::synced(now())).await;
    assert!(core.provider.is_synced().await, "baseline");

    core.set(|s| s.rpc_error = true);
    assert!(!core.provider.is_synced().await, "RPC error");
    assert!(core.provider.get_block_height().await.is_err());

    core.set(|s| *s = CoreState { ibd: true, ..CoreState::synced(now()) });
    assert!(!core.provider.is_synced().await, "initial block download");

    core.set(|s| *s = CoreState { headers: 105, ..CoreState::synced(now()) });
    assert!(!core.provider.is_synced().await, "blocks behind headers");

    core.set(|s| *s = CoreState::synced(now()));
    assert!(core.provider.is_synced().await, "recovers without a new provider");
}

#[tokio::test]
async fn a_stale_owned_tip_is_refused_and_a_fresh_one_recovers() {
    // Two days old: past the 24 h test-network bound and the 3 h mainnet bound.
    let core = Core::start(CoreState::synced(now() - 2 * 24 * 60 * 60)).await;
    for network in ["signet", "bitcoin"] {
        let tip = FreshTip::wrap(core.provider.clone(), Some(network));
        assert!(tip.get_block_height().await.is_err(), "{network}: stale tip refused");
        assert!(!tip.tip_is_fresh().await, "{network}");
    }
    // The same Core with a fresh tip: a new wrap reads it (a refusal is never cached).
    core.set(|s| s.tip_time = now());
    let tip = FreshTip::wrap(core.provider.clone(), Some("signet"));
    assert_eq!(tip.get_block_height().await.unwrap(), 101);
    assert!(tip.tip_is_fresh().await);
}

#[tokio::test]
async fn a_zero_height_owned_tip_is_refused_even_on_regtest() {
    let core = Core::start(CoreState {
        blocks: 0,
        headers: 0,
        ..CoreState::synced(now())
    })
    .await;
    let tip = FreshTip::wrap(core.provider.clone(), Some("regtest"));
    assert!(tip.get_block_height().await.is_err());
    assert!(!tip.tip_is_fresh().await);
}
