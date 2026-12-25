use super::*;
use crate::config::{
    ApiConfig, BackupConfig, ChainConfig, IdentityConfig, LightningConfig, NetworkConfig,
    NodeConfig, NodeTier, PaymentGateConfig, PricingConfig, RelayConfig, StorageConfig, WebConfig,
};
use std::collections::HashMap;
use std::path::PathBuf;

/// Helper: create a minimal valid config with a temp mnemonic file.
fn test_config(dir: &std::path::Path) -> NodeConfig {
    let mnemonic_path = dir.join("mnemonic.txt");
    // Valid 24-word BIP-39 mnemonic
    std::fs::write(
        &mnemonic_path,
        "abandon abandon abandon abandon abandon abandon abandon abandon \
         abandon abandon abandon abandon abandon abandon abandon abandon \
         abandon abandon abandon abandon abandon abandon abandon art",
    )
    .unwrap();
    NodeConfig {
        starter: Default::default(),
        pairing: Default::default(),
        setup_page: Default::default(),
        tower: Default::default(),
        node: Default::default(),
        logging: Default::default(),
        privacy: Default::default(),
        disk_free_floor_bytes: 0,
        routing_fees: Default::default(),
        tier: NodeTier::Light,
        identity: IdentityConfig {
            mnemonic_file: mnemonic_path,
            passphrase: String::new(),
            hosted: false,
        },
        network: NetworkConfig::default(),
        lightning: LightningConfig::Mock {
            initial_balance_msat: 100_000_000_000,
        },
        chain: ChainConfig::Mock,
        pricing: PricingConfig::default(),
        payment_gate: PaymentGateConfig::default(),
        storage: StorageConfig::Sqlite {
            path: dir.join("konsensus.db").to_string_lossy().into_owned(),
            encrypted: false,
            retention_days: 0,
        },
        backup: BackupConfig::default(),
        api: ApiConfig::default(),
        remote_access: Default::default(),
        web: WebConfig::default(),
        peers: Vec::new(),
        admission_mode: konsensus_message::ReachabilityMode::Whitelist,
        cookie_mode: konsensus_message::CookieMode::Disabled,
        dos_edge: Default::default(),
        starter_hub: Default::default(),
        onboarding_subsidy: crate::config::SubsidyConfig::default(),
        sponsor: crate::config::SponsorConfig::default(),
        relay: RelayConfig::default(),
        calls: Default::default(),
        payments: Default::default(),
        spend: Default::default(),
    }
}

/// Helper: create a config struct for snapshot tests (no temp dir needed).
fn snapshot_config(storage: StorageConfig) -> NodeConfig {
    NodeConfig {
        starter: Default::default(),
        pairing: Default::default(),
        setup_page: Default::default(),
        tower: Default::default(),
        node: Default::default(),
        logging: Default::default(),
        privacy: Default::default(),
        disk_free_floor_bytes: 0,
        routing_fees: Default::default(),
        tier: NodeTier::Light,
        identity: IdentityConfig {
            mnemonic_file: PathBuf::from("/tmp/m.txt"),
            passphrase: String::new(),
            hosted: false,
        },
        network: NetworkConfig::default(),
        lightning: LightningConfig::Mock {
            initial_balance_msat: 100_000,
        },
        chain: ChainConfig::Mock,
        pricing: PricingConfig::default(),
        payment_gate: PaymentGateConfig::default(),
        storage,
        backup: BackupConfig::default(),
        api: ApiConfig::default(),
        remote_access: Default::default(),
        web: WebConfig::default(),
        peers: Vec::new(),
        admission_mode: konsensus_message::ReachabilityMode::Whitelist,
        cookie_mode: konsensus_message::CookieMode::Disabled,
        dos_edge: Default::default(),
        starter_hub: Default::default(),
        onboarding_subsidy: crate::config::SubsidyConfig::default(),
        sponsor: crate::config::SponsorConfig::default(),
        relay: RelayConfig::default(),
        calls: Default::default(),
        payments: Default::default(),
        spend: Default::default(),
    }
}

// ── chain tip bound ────────────────────────────────────────────────

/// A source at height 900 000 whose best block is `age_secs` old.
struct AgedTip(u64);

#[async_trait::async_trait]
impl ChainProvider for AgedTip {
    fn trust_level(&self) -> konsensus_core::traits::chain::TrustLevel {
        konsensus_core::traits::chain::TrustLevel::FullValidation
    }
    async fn get_block_height(&self) -> Result<u64, konsensus_core::traits::chain::ChainError> {
        Ok(900_000)
    }
    async fn get_block_header(
        &self,
        height: u64,
    ) -> Result<konsensus_core::traits::chain::BlockHeader, konsensus_core::traits::chain::ChainError>
    {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        Ok(konsensus_core::traits::chain::BlockHeader {
            height,
            hash: "11".repeat(32),
            timestamp: now - self.0,
            bits: 0x1703_2e3b,
        })
    }
    async fn estimate_fee(
        &self,
        target_blocks: u32,
    ) -> Result<konsensus_core::traits::chain::FeeEstimate, konsensus_core::traits::chain::ChainError>
    {
        Ok(konsensus_core::traits::chain::FeeEstimate { target_blocks, sat_per_vbyte: 2.0 })
    }
    async fn is_tx_confirmed(
        &self,
        _txid: &str,
        _min_confirmations: u32,
    ) -> Result<bool, konsensus_core::traits::chain::ChainError> {
        Ok(true)
    }
    async fn is_synced(&self) -> bool {
        true
    }
}

fn tip_config(chain: ChainConfig, network: &str) -> NodeConfig {
    let mut config = snapshot_config(StorageConfig::Sqlite {
        path: ":memory:".into(),
        encrypted: false,
        retention_days: 0,
    });
    config.chain = chain;
    config.lightning = LightningConfig::Cln {
        rest_url: "https://127.0.0.1:3010".into(),
        resolve_ip: None,
        ca_cert_path: PathBuf::from("/tmp/ca.pem"),
        rune_file: PathBuf::from("/tmp/rune"),
        network: network.into(),
        minimum_version: "v24.08".into(),
    };
    config
}

fn esplora_chain() -> ChainConfig {
    ChainConfig::Esplora {
        api_url: "http://127.0.0.1:1".into(),
        esplora_url_fallback: None,
        credentials_file: None,
        accept_third_party_tip: false,
    }
}

#[tokio::test]
async fn real_chain_source_tip_is_bounded_by_its_network() {
    let four_hours = 4 * 3600;
    // Mainnet: four hours without a newer block is not ready.
    let chain = bounded_tip(Arc::new(AgedTip(four_hours)), &tip_config(esplora_chain(), "bitcoin"));
    assert!(chain.get_block_height().await.is_err());
    // A recent tip is ready.
    let chain = bounded_tip(Arc::new(AgedTip(600)), &tip_config(esplora_chain(), "bitcoin"));
    assert_eq!(chain.get_block_height().await.unwrap(), 900_000);
    // Signet allows a day; regtest has no bound.
    let chain = bounded_tip(Arc::new(AgedTip(four_hours)), &tip_config(esplora_chain(), "signet"));
    assert_eq!(chain.get_block_height().await.unwrap(), 900_000);
    let chain = bounded_tip(Arc::new(AgedTip(30 * 86_400)), &tip_config(esplora_chain(), "regtest"));
    assert_eq!(chain.get_block_height().await.unwrap(), 900_000);
    // Mock chain data is synthetic: never wrapped.
    let chain = bounded_tip(Arc::new(AgedTip(four_hours)), &tip_config(ChainConfig::Mock, "bitcoin"));
    assert_eq!(chain.get_block_height().await.unwrap(), 900_000);
}

#[tokio::test]
async fn from_config_reads_a_real_source_tip_through_the_bound() {
    use axum::routing::get;
    // The source reports a height but no readable best block.
    let app = axum::Router::new()
        .route("/api/blocks/tip/height", get(|| async { "150" }))
        .route(
            "/api/block-height/150",
            get(|| async { (axum::http::StatusCode::SERVICE_UNAVAILABLE, "") }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let dir = tempfile::tempdir().unwrap();
    let mut config = test_config(dir.path());
    config.chain = ChainConfig::Esplora {
        api_url: format!("http://{addr}"),
        esplora_url_fallback: None,
        credentials_file: None,
        accept_third_party_tip: false,
    };
    let node = KonsensusNode::from_config(config, None).await.unwrap();
    assert!(node.chain().get_block_height().await.is_err());
    server.abort();
}

// ── from_config tests ──────────────────────────────────────────────

#[tokio::test]
async fn from_config_mock_backends() {
    let dir = tempfile::tempdir().unwrap();
    let config = test_config(dir.path());
    let node = KonsensusNode::from_config(config, None).await.unwrap();
    assert_eq!(node.node_id().to_hex().len(), 64);
    let reg = node.peer_registry().read().await;
    assert_eq!(reg.len(), 0);
}

#[tokio::test]
async fn from_config_with_encrypted_storage() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = test_config(dir.path());
    config.storage = StorageConfig::Sqlite {
        path: dir.path().join("enc.db").to_string_lossy().into_owned(),
        encrypted: true,
        retention_days: 0,
    };
    let node = KonsensusNode::from_config(config, None).await.unwrap();
    assert_eq!(node.node_id().to_hex().len(), 64);
}

#[tokio::test]
async fn from_config_missing_mnemonic_fails() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = test_config(dir.path());
    config.identity.mnemonic_file = dir.path().join("missing_mnemonic.txt");
    let err = KonsensusNode::from_config(config, None)
        .await
        .err()
        .expect("should fail");
    assert!(
        err.to_string().contains("failed to read mnemonic"),
        "got: {err}"
    );
}

#[tokio::test]
async fn from_config_invalid_mnemonic_fails() {
    let dir = tempfile::tempdir().unwrap();
    let config = test_config(dir.path());
    std::fs::write(
        &config.identity.mnemonic_file,
        "not a valid mnemonic at all",
    )
    .unwrap();
    let err = KonsensusNode::from_config(config, None)
        .await
        .err()
        .expect("should fail");
    assert!(
        err.to_string().contains("mnemonic") || err.to_string().contains("identity"),
        "got: {err}"
    );
}

#[tokio::test]
async fn from_config_empty_mnemonic_fails() {
    let dir = tempfile::tempdir().unwrap();
    let config = test_config(dir.path());
    std::fs::write(&config.identity.mnemonic_file, "").unwrap();
    let err = KonsensusNode::from_config(config, None)
        .await
        .err()
        .expect("should fail");
    assert!(err.to_string().contains("mnemonic") || err.to_string().contains("identity"));
}

#[tokio::test]
async fn from_config_chain_aware_pricing() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = test_config(dir.path());
    config.pricing.mode = crate::config::PricingMode::ChainAware;
    let node = KonsensusNode::from_config(config, None).await.unwrap();
    assert_eq!(node.node_id().to_hex().len(), 64);
}

#[tokio::test]
async fn from_config_with_peers() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = test_config(dir.path());
    config.peers.push(crate::config::PeerConfigEntry {
        node_id: "ab".repeat(32),
        addr: "10.0.0.1:9735".parse().unwrap(),
        label: Some("test-peer".to_string()),
        auto_connect: false,
    });
    let node = KonsensusNode::from_config(config, None).await.unwrap();
    let reg = node.peer_registry().read().await;
    assert_eq!(reg.len(), 1);
}

#[tokio::test]
async fn from_config_with_multiple_peers() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = test_config(dir.path());
    for i in 0..3u8 {
        let hex = format!("{:02x}", i).repeat(32);
        config.peers.push(crate::config::PeerConfigEntry {
            node_id: hex,
            addr: format!("10.0.0.{}:9735", i + 1).parse().unwrap(),
            label: Some(format!("peer-{i}")),
            auto_connect: i == 0,
        });
    }
    let node = KonsensusNode::from_config(config, None).await.unwrap();
    let reg = node.peer_registry().read().await;
    assert_eq!(reg.len(), 3);
}

#[tokio::test]
async fn from_config_invalid_peer_node_id_fails() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = test_config(dir.path());
    config.peers.push(crate::config::PeerConfigEntry {
        node_id: "not-valid-hex".to_string(),
        addr: "10.0.0.1:9735".parse().unwrap(),
        label: None,
        auto_connect: true,
    });
    let err = KonsensusNode::from_config(config, None)
        .await
        .err()
        .expect("should fail");
    assert!(err.to_string().contains("invalid node_id"), "got: {err}");
}

#[tokio::test]
async fn from_config_deterministic_identity() {
    // Identity comes from the seed alone. Separate data directories keep the
    // second start independent of when the first node's state lease is released.
    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let config1 = test_config(dir1.path());
    let config2 = test_config(dir2.path());
    let node1 = KonsensusNode::from_config(config1, None).await.unwrap();
    let first_id = node1.node_id().to_hex();
    drop(node1);
    let node2 = KonsensusNode::from_config(config2, None).await.unwrap();
    assert_eq!(
        first_id,
        node2.node_id().to_hex(),
        "same mnemonic should produce same identity"
    );
}

#[tokio::test]
async fn from_config_different_passphrase_different_identity() {
    // Same seed, different passphrase. Separate data directories keep the second
    // start independent of when the first node's state lease is released.
    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let mut config1 = test_config(dir1.path());
    let mut config2 = test_config(dir2.path());
    config1.identity.passphrase = "alpha".to_string();
    config2.identity.passphrase = "beta".to_string();
    let node1 = KonsensusNode::from_config(config1, None).await.unwrap();
    let first_id = node1.node_id().to_hex();
    drop(node1);
    let node2 = KonsensusNode::from_config(config2, None).await.unwrap();
    assert_ne!(
        first_id,
        node2.node_id().to_hex(),
        "different passphrases should produce different identities"
    );
}

#[tokio::test]
async fn shutdown_signal_propagates() {
    let dir = tempfile::tempdir().unwrap();
    let config = test_config(dir.path());
    let node = KonsensusNode::from_config(config, None).await.unwrap();
    let mut rx = node.shutdown_rx();
    assert!(!*rx.borrow(), "shutdown should start as false");
    node.shutdown();
    rx.changed().await.unwrap();
    assert!(*rx.borrow(), "shutdown should be true after signal");
}

// ── Fee rate snapshot tests ────────────────────────────────────────

#[test]
fn fee_rate_snapshot_path_sqlite() {
    let config = snapshot_config(StorageConfig::Sqlite {
        path: "/data/konsensus/node.db".to_string(),
        encrypted: false,
        retention_days: 0,
    });
    let path = KonsensusNode::fee_rate_snapshot_path(&config);
    assert_eq!(
        path,
        std::path::PathBuf::from("/data/konsensus/fee_rate_snapshot.json")
    );
}

#[test]
fn fee_rate_snapshot_path_postgres_uses_cwd() {
    let config = snapshot_config(StorageConfig::Postgres {
        url: "postgres://localhost/konsensus".to_string(),
        encrypted: false,
        retention_days: 0,
    });
    let path = KonsensusNode::fee_rate_snapshot_path(&config);
    assert_eq!(path, std::path::PathBuf::from("./fee_rate_snapshot.json"));
}

#[test]
fn load_fee_rate_snapshot_missing_file_returns_none() {
    let path = std::path::Path::new("/nonexistent/snapshot.json");
    assert!(KonsensusNode::load_fee_rate_snapshot(path).is_none());
}

#[test]
fn load_fee_rate_snapshot_invalid_json_returns_none() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad_snapshot.json");
    std::fs::write(&path, "not valid json {{{").unwrap();
    assert!(KonsensusNode::load_fee_rate_snapshot(&path).is_none());
}

#[test]
fn load_fee_rate_snapshot_empty_file_returns_none() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty.json");
    std::fs::write(&path, "").unwrap();
    assert!(KonsensusNode::load_fee_rate_snapshot(&path).is_none());
}

#[test]
fn load_fee_rate_snapshot_valid_json() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snapshot.json");
    let mut targets = HashMap::new();
    targets.insert(6, 5.0);
    let snapshot = konsensus_pricing::FeeRateSnapshot {
        targets,
        block_height: 840_000,
        timestamp_secs: 1700000000,
    };
    std::fs::write(&path, serde_json::to_string(&snapshot).unwrap()).unwrap();
    let loaded = KonsensusNode::load_fee_rate_snapshot(&path).unwrap();
    assert!((loaded.targets[&6] - 5.0).abs() < f64::EPSILON);
    assert_eq!(loaded.block_height, 840_000);
    assert_eq!(loaded.timestamp_secs, 1700000000);
}

#[test]
fn save_and_load_fee_rate_snapshot_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let config = snapshot_config(StorageConfig::Sqlite {
        path: dir.path().join("node.db").to_string_lossy().into_owned(),
        encrypted: false,
        retention_days: 0,
    });
    let mut targets = HashMap::new();
    targets.insert(6, 12.5);
    targets.insert(3, 25.0);
    let snapshot = konsensus_pricing::FeeRateSnapshot {
        targets,
        block_height: 841_000,
        timestamp_secs: 1700001000,
    };
    KonsensusNode::save_fee_rate_snapshot(&config, &snapshot);

    let path = KonsensusNode::fee_rate_snapshot_path(&config);
    let loaded = KonsensusNode::load_fee_rate_snapshot(&path).unwrap();
    assert!((loaded.targets[&6] - 12.5).abs() < f64::EPSILON);
    assert!((loaded.targets[&3] - 25.0).abs() < f64::EPSILON);
    assert_eq!(loaded.block_height, 841_000);
}

#[test]
fn save_fee_rate_snapshot_to_nonexistent_dir_does_not_panic() {
    let config = snapshot_config(StorageConfig::Sqlite {
        path: "/nonexistent/deep/path/node.db".to_string(),
        encrypted: false,
        retention_days: 0,
    });
    let snapshot = konsensus_pricing::FeeRateSnapshot {
        targets: HashMap::new(),
        block_height: 800_000,
        timestamp_secs: 1600000000,
    };
    // Should not panic — just logs a warning
    KonsensusNode::save_fee_rate_snapshot(&config, &snapshot);
}

#[test]
fn save_fee_rate_snapshot_overwrites_existing() {
    let dir = tempfile::tempdir().unwrap();
    let config = snapshot_config(StorageConfig::Sqlite {
        path: dir.path().join("node.db").to_string_lossy().into_owned(),
        encrypted: false,
        retention_days: 0,
    });
    let mut targets1 = HashMap::new();
    targets1.insert(6, 10.0);
    let snapshot1 = konsensus_pricing::FeeRateSnapshot {
        targets: targets1,
        block_height: 100,
        timestamp_secs: 1000,
    };
    KonsensusNode::save_fee_rate_snapshot(&config, &snapshot1);

    let mut targets2 = HashMap::new();
    targets2.insert(6, 20.0);
    let snapshot2 = konsensus_pricing::FeeRateSnapshot {
        targets: targets2,
        block_height: 200,
        timestamp_secs: 2000,
    };
    KonsensusNode::save_fee_rate_snapshot(&config, &snapshot2);

    let path = KonsensusNode::fee_rate_snapshot_path(&config);
    let loaded = KonsensusNode::load_fee_rate_snapshot(&path).unwrap();
    assert_eq!(
        loaded.block_height, 200,
        "second save should overwrite first"
    );
}

// ── Accessor tests ─────────────────────────────────────────────────

#[tokio::test]
async fn node_accessors_return_expected_types() {
    let dir = tempfile::tempdir().unwrap();
    let config = test_config(dir.path());
    let node = KonsensusNode::from_config(config, None).await.unwrap();

    assert_eq!(node.identity().node_id(), node.node_id());
    assert!(node.lightning().is_available().await);
    assert!(node.config().pricing.chat_msat > 0);
}

#[tokio::test]
async fn from_config_chain_aware_with_ema_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = test_config(dir.path());
    config.pricing.mode = crate::config::PricingMode::ChainAware;

    // Write a snapshot file before building the node
    let mut targets = HashMap::new();
    targets.insert(6, 8.0);
    let snapshot = konsensus_pricing::FeeRateSnapshot {
        targets,
        block_height: 840_500,
        timestamp_secs: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    };
    let snapshot_path = dir.path().join("fee_rate_snapshot.json");
    std::fs::write(&snapshot_path, serde_json::to_string(&snapshot).unwrap()).unwrap();

    let node = KonsensusNode::from_config(config, None).await.unwrap();
    assert_eq!(node.node_id().to_hex().len(), 64);
}

#[tokio::test]
async fn from_config_mnemonic_with_extra_whitespace() {
    let dir = tempfile::tempdir().unwrap();
    let config = test_config(dir.path());
    // Add leading/trailing whitespace — from_config should trim it
    let mnemonic = "  abandon abandon abandon abandon abandon abandon abandon abandon \
         abandon abandon abandon abandon abandon abandon abandon abandon \
         abandon abandon abandon abandon abandon abandon abandon art  \n";
    std::fs::write(&config.identity.mnemonic_file, mnemonic).unwrap();
    let node = KonsensusNode::from_config(config, None).await.unwrap();
    assert_eq!(node.node_id().to_hex().len(), 64);
}

#[tokio::test]
async fn from_config_lnbits_lightning_provider() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = test_config(dir.path());
    config.lightning = LightningConfig::Lnbits {
        api_url: "http://localhost:5000".to_string(),
        admin_key: "test-key".to_string(),
    };
    let error = match KonsensusNode::from_config(config, None).await {
        Ok(_) => panic!("LNbits must fail at startup, before any payment"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("not_supported") && error.contains("LNbits"));
}

// BOOT-2: exhaustion of the real fee barrier must preserve local services.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_fee_barrier_preserves_local_identity_and_storage() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = test_config(dir.path());
    // Deriving the expected identity does not open a second node on the same
    // STATE_GENERATION.lock. Only the node under test owns the state lease.
    let mnemonic = std::fs::read_to_string(&config.identity.mnemonic_file).unwrap();
    let expected = *NodeIdentity::from_mnemonic(mnemonic.trim(), &config.identity.passphrase)
        .unwrap().node_id();
    config.backup.scb_dir = dir.path().join("backups").to_string_lossy().into_owned();
    // A private unavailable Esplora endpoint, rather than assuming port 1 is
    // closed on every host. Binding before spawn makes readiness deterministic.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let unavailable = tokio::spawn(async move {
        let app = axum::Router::new().fallback(|| async {
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        });
        axum::serve(listener, app).await.unwrap();
    });
    config.lightning = LightningConfig::Ldk {
        max_channel_capacity_sats: 1_000_000,
        max_total_channel_capacity_sats: 2_000_000,
        hub_only_channels: None,
        forward_to_private_channels: false,
        our_to_self_delay_blocks: None,
        max_onchain_fee_rate_sat_per_vb: None,
        lsps2_service: Default::default(),
        onchain_wallet_sync_interval_secs: None,
        lightning_wallet_sync_interval_secs: None,
        fee_rate_cache_update_interval_secs: None,
        liquidity: Default::default(),
        network: "regtest".into(),
        esplora_url: format!("http://{endpoint}"),
        esplora_url_fallback: None,
        credentials_file: None,
        rgs_url: None,
        lsp_node_id: None,
        lsp_address: None,
        lsp_token: None,
        listening_address: None,
        advertised_address: None,
    };
    let node = KonsensusNode::from_config(config, None)
        .await
        .expect("fee outage must leave local services available");
    assert_eq!(*node.node_id(), expected);
    assert!(!node.lightning().is_available().await);
    assert_eq!(node.storage().count_pending_deliveries().await.unwrap(), 0);
    let error = node
        .lightning()
        .create_invoice(1000, "offline", 60)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("not_ready"), "{error}");
    node.lightning().shutdown().await.unwrap();
    unavailable.abort();
    assert!(unavailable.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn disk_guard_refuses_new_work_but_preserves_reads_closes_and_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = test_config(dir.path());
    config.disk_free_floor_bytes = u64::MAX;
    let node = KonsensusNode::from_config(config, None).await.unwrap();
    let ln = node.lightning();
    assert!(ln.disk_status().unwrap().disk_low);
    assert!(ln.disk_status().unwrap().disk_free_bytes.is_some());
    assert!(ln
        .create_invoice(1000, "new work", 60)
        .await
        .unwrap_err()
        .to_string()
        .contains("disk_low"));
    assert!(ln
        .pay_invoice("invalid invoice")
        .await
        .unwrap_err()
        .to_string()
        .contains("disk_low"));
    assert!(ln
        .open_channel("peer", "address", 10000, false, None)
        .await
        .unwrap_err()
        .to_string()
        .contains("disk_low"));
    let refused = [
        ln.create_stateless_invoice(1000, "quote", 60)
            .await
            .unwrap_err(),
        ln.create_hodl_invoice("hash", 1000, "hold", 60)
            .await
            .unwrap_err(),
        ln.pay_invoice_with_fee_limit("invoice", 1000)
            .await
            .unwrap_err(),
        ln.keysend("peer", 1000, None).await.unwrap_err(),
        ln.keysend_with_fee_limit("peer", 1000, None, 1000)
            .await
            .unwrap_err(),
        ln.keysend_with_binding("peer", 1000, &[1])
            .await
            .unwrap_err(),
        ln.quote_liquidity("owner", 1000, 1000).await.unwrap_err(),
        ln.accept_liquidity("owner", "quote").await.unwrap_err(),
    ];
    for error in refused {
        assert!(error.to_string().contains("disk_low"));
    }
    assert_eq!(ln.get_balance_msat().await.unwrap(), 100_000_000_000);
    assert!(ln.list_channels().await.is_ok());
    // Mock does not support closes; its own error proves the disk guard allows dispatch.
    let close = ln
        .close_channel("channel", false)
        .await
        .unwrap_err()
        .to_string();
    assert!(!close.contains("disk_low"));
    assert!(ln.shutdown().await.is_ok());
    node.shutdown();
}

#[tokio::test]
async fn newer_generation_refused_before_database_creation() {
    let dir = tempfile::tempdir().unwrap();
    let config = test_config(dir.path());
    // Write the marker directly: taking and dropping the lease here would make the
    // start below depend on when the lock release becomes visible.
    std::fs::write(
        dir.path().join("STATE_GENERATION"),
        format!("bitsov-state-v1:{}\n", u64::MAX),
    )
    .unwrap();
    let err = KonsensusNode::from_config(config, None)
        .await
        .err()
        .expect("must refuse");
    assert!(err.to_string().contains("state_generation_newer"), "{err:#}");
    assert!(!dir.path().join("konsensus.db").exists());
}

#[tokio::test]
async fn state_lease_outlives_cloned_lightning_handle() {
    let dir = tempfile::tempdir().unwrap();
    let node = KonsensusNode::from_config(test_config(dir.path()), None)
        .await
        .unwrap();
    let lightning = node.lightning().clone();
    drop(node);
    assert!(
        crate::safety::ensure_generation(dir.path(), crate::safety::STATE_GENERATION)
            .unwrap_err()
            .to_string()
            .contains("state_generation_busy")
    );
    lightning.shutdown().await.unwrap();
    drop(lightning);
    crate::safety::ensure_generation(dir.path(), crate::safety::STATE_GENERATION).unwrap();
}

#[tokio::test]
async fn restore_fences_refuse_before_identity_or_storage_is_opened() {
    for marker in ["INSTANCE", "recover.json"] {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path());
        // A later startup stage would fail on this seed. The fence must win.
        std::fs::write(&config.identity.mnemonic_file, "invalid seed").unwrap();
        std::fs::create_dir(dir.path().join("ldk")).unwrap();
        let content = if marker == "INSTANCE" {
            r#"{"version":1,"instance_id":"01234567-89ab-cdef-0123-456789abcdef","binding":"0000000000000000000000000000000000000000000000000000000000000000"}"#
        } else {
            r#"{"version":1,"state":"open"}"#
        };
        std::fs::write(dir.path().join("ldk").join(marker), content).unwrap();
        let err = KonsensusNode::from_config(config, None)
            .await
            .err()
            .unwrap();
        let message = format!("{err:#}");
        assert!(message.contains("konsensus recover"), "{message}");
        assert!(!message.contains("mnemonic"), "{message}");
        assert!(!dir.path().join("konsensus.db").exists());
    }
}

#[tokio::test]
async fn upgrade_binds_retained_node_and_preserves_binding_on_restart() {
    let dir = tempfile::tempdir().unwrap();
    let config = test_config(dir.path());
    crate::safety::ensure_generation(dir.path(), 2).unwrap();
    let node = KonsensusNode::from_config(config.clone(), None)
        .await
        .unwrap();
    let binding = std::fs::read(dir.path().join("ldk/INSTANCE")).unwrap();
    drop(node);
    let _node = KonsensusNode::from_config(config, None).await.unwrap();
    assert_eq!(
        std::fs::read(dir.path().join("ldk/INSTANCE")).unwrap(),
        binding
    );
    drop(_node);
    assert!(crate::safety::ensure_generation(dir.path(), 2)
        .unwrap_err()
        .to_string()
        .contains("state_generation_newer"));
}

// ── chain source network ───────────────────────────────────────────

/// A loopback Bitcoin Core RPC fixture that reports `chain`.
async fn core_on(chain: &'static str) -> (u16, tokio::task::JoinHandle<()>) {
    use axum::{routing::post, Json, Router};
    let app = Router::new().route(
        "/",
        post(move |Json(request): Json<serde_json::Value>| async move {
            assert_eq!(request["method"], "getblockchaininfo");
            Json(serde_json::json!({
                "result": {"chain": chain, "blocks": 1, "headers": 1, "initialblockdownload": false},
                "error": null, "id": 1,
            }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (
        port,
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() }),
    )
}

// Multi-threaded so that, were the check missing, LDK fails the test cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn from_config_refuses_a_chain_source_on_another_network_before_node_state() {
    let dir = tempfile::tempdir().unwrap();
    let (port, server) = core_on("main").await;
    let cookie = dir.path().join(".cookie");
    std::fs::write(&cookie, "user:pass").unwrap();
    let mut config = test_config(dir.path());
    config.lightning = toml::from_str("backend = \"ldk\"\nnetwork = \"signet\"\n").unwrap();
    config.chain = ChainConfig::Bitcoind(
        serde_json::from_value(serde_json::json!({
            "rpc_host": "127.0.0.1", "rpc_port": port, "cookie_file": cookie,
        }))
        .unwrap(),
    );
    let err = KonsensusNode::from_config(config, None)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("configured network is signet"), "{err}");
    assert!(
        err.contains("bitcoind chain source is on bitcoin (mainnet)"),
        "{err}"
    );
    // Refused before any node state: no generation lock, storage, record
    // policy marker or Lightning state; only the files this test wrote.
    let mut written: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    written.sort();
    assert_eq!(written, [".cookie", "mnemonic.txt"]);
    server.abort();
}

// Multi-threaded so that, were the check missing, LDK fails the test cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn from_config_refuses_an_esplora_source_on_another_network() {
    use axum::{routing::get, Router};
    let block = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Testnet4);
    let hash = block.block_hash().to_string();
    let header = bitcoin::consensus::encode::serialize_hex(&block.header);
    let app = Router::new()
        .route("/api/block-height/0", get(move || async move { hash }))
        .route(
            "/api/block/:hash/header",
            get(move || async move { header }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let dir = tempfile::tempdir().unwrap();
    let mut config = test_config(dir.path());
    // Both sources are this loopback fixture; nothing else is contacted.
    config.lightning = toml::from_str(&format!(
        "backend = \"ldk\"\nnetwork = \"testnet\"\nesplora_url = \"{url}/api\"\n"
    ))
    .unwrap();
    config.chain = ChainConfig::Esplora {
        api_url: url,
        esplora_url_fallback: None,
        credentials_file: None,
        accept_third_party_tip: false,
    };
    let err = KonsensusNode::from_config(config, None)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.contains("configured network is testnet (testnet3)"),
        "{err}"
    );
    assert!(err.contains("esplora chain source is on testnet4"), "{err}");
    let written: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(
        written,
        ["mnemonic.txt"],
        "no node state before the refusal"
    );
    server.abort();
}

/// An explorer on `network`, serving the network check only.
async fn explorer_on(network: bitcoin::Network) -> (String, tokio::task::JoinHandle<()>) {
    use axum::{routing::get, Router};
    let block = bitcoin::blockdata::constants::genesis_block(network);
    let hash = block.block_hash().to_string();
    let header = bitcoin::consensus::encode::serialize_hex(&block.header);
    let app = Router::new()
        .route("/api/block-height/0", get(move || async move { hash }))
        .route(
            "/api/block/:hash/header",
            get(move || async move { header }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (
        url,
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() }),
    )
}

// Multi-threaded so that, were the check missing, LDK fails the test cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn from_config_refuses_an_ldk_esplora_url_on_another_network_before_node_state() {
    // [chain] matches; only LDK's own Esplora URL is on another network.
    let (chain_url, chain_server) = explorer_on(bitcoin::Network::Testnet).await;
    let (ldk_url, ldk_server) = explorer_on(bitcoin::Network::Testnet4).await;
    let dir = tempfile::tempdir().unwrap();
    let mut config = test_config(dir.path());
    config.lightning = toml::from_str(&format!(
        "backend = \"ldk\"\nnetwork = \"testnet\"\nesplora_url = \"{ldk_url}/api\"\n"
    ))
    .unwrap();
    // An explicit [chain] fallback keeps LDK's URL out of the [chain] provider,
    // so only the LDK check can refuse it.
    config.chain = ChainConfig::Esplora {
        api_url: chain_url.clone(),
        esplora_url_fallback: Some(chain_url),
        credentials_file: None,
        accept_third_party_tip: false,
    };
    let err = KonsensusNode::from_config(config, None)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.contains("configured network is testnet (testnet3)"),
        "{err}"
    );
    assert!(err.contains("esplora chain source is on testnet4"), "{err}");
    let written: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(
        written,
        ["mnemonic.txt"],
        "no node state before the refusal"
    );
    chain_server.abort();
    ldk_server.abort();
}

#[tokio::test(start_paused = true)]
async fn unverified_chain_network_starts_as_before() {
    use konsensus_chain::NetworkCheck;
    assert!(verify_chain_network(async { NetworkCheck::Verified })
        .await
        .is_ok());
    assert!(verify_chain_network(async { NetworkCheck::Unavailable })
        .await
        .is_ok());
    // A source that never answers counts as unreachable, not as a refusal.
    assert!(verify_chain_network(std::future::pending()).await.is_ok());
    let mismatch = konsensus_chain::NetworkMismatch {
        configured: bitcoin::Network::Signet,
        source: "electrum",
        reported: konsensus_chain::network::ReportedNetwork::Known(bitcoin::Network::Bitcoin),
    };
    let err = verify_chain_network(async move { NetworkCheck::Mismatch(mismatch) })
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("configured network is signet"), "{err}");
    assert!(
        err.contains("electrum chain source is on bitcoin (mainnet)"),
        "{err}"
    );
}

#[test]
fn chain_source_network_comes_from_the_lightning_network_setting() {
    for (name, network) in [
        ("bitcoin", bitcoin::Network::Bitcoin),
        ("testnet", bitcoin::Network::Testnet),
        ("signet", bitcoin::Network::Signet),
        ("regtest", bitcoin::Network::Regtest),
    ] {
        let ldk: LightningConfig =
            toml::from_str(&format!("backend = \"ldk\"\nnetwork = \"{name}\"\n")).unwrap();
        assert_eq!(ldk.chain_source_network(), Some(network));
    }
    let mock = LightningConfig::Mock {
        initial_balance_msat: 0,
    };
    assert_eq!(mock.chain_source_network(), None);
}

/// A contact the store holds at `addr`, as an invite accept or a REST add
/// writes it, seeded before the node boots: what a restart finds on disk.
async fn seed_stored_contact(config: &NodeConfig, peer: konsensus_core::NodeId, addr: &str) {
    let StorageConfig::Sqlite { path, .. } = &config.storage else {
        unreachable!("test config is SQLite")
    };
    let storage = konsensus_storage::SqliteStorage::open(path).await.unwrap();
    let mut stored = konsensus_storage::Peer::new(peer);
    stored.address = Some(addr.to_string());
    konsensus_storage::Storage::upsert_peer(&storage, &stored)
        .await
        .unwrap();
}

/// An accepted invite stores the inviter with the address the invite carried.
/// After a restart the invitee dials it again on its own: the inviter never
/// dials, so without this the contact stays unreachable.
#[tokio::test]
async fn stored_inviter_is_dialed_again_when_the_node_restarts() {
    use konsensus_core::traits::transport::MessageTransport;
    use konsensus_message::{NoiseTransport, TransportConfig};
    let dir = tempfile::tempdir().unwrap();
    let mut config = test_config(dir.path());
    config.network.listen_addr = "127.0.0.1:0".parse().unwrap();
    let (_, inviter_identity) = konsensus_core::NodeIdentity::generate().unwrap();
    let inviter_identity = Arc::new(inviter_identity);
    let inviter_id = *inviter_identity.node_id();
    let inviter = Arc::new(NoiseTransport::new(
        inviter_identity,
        TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        },
    ));
    inviter.start_listener().await.unwrap();
    let inviter_addr = inviter.listen_addr().unwrap().to_string();
    seed_stored_contact(&config, inviter_id, &inviter_addr).await;

    let node = KonsensusNode::from_config(config, None).await.unwrap();
    let invitee_id = *node.node_id();
    // What issuing the invite did on the inviter.
    inviter.add_to_whitelist(&invitee_id).await;
    node.start().await.unwrap();

    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !(node.transport().is_connected(&inviter_id).await
            && inviter.is_connected(&invitee_id).await)
        {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the restarted invitee dialed the stored inviter");
    node.shutdown();
}

/// A stored address that names no single host is never dialed on start; a
/// unicast one beside it is.
#[tokio::test]
async fn stored_contact_without_a_unicast_address_is_not_dialed_on_start() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = test_config(dir.path());
    config.network.listen_addr = "127.0.0.1:0".parse().unwrap();
    let peer = |b: u8| konsensus_core::NodeId::from_bytes([b; 32]);
    seed_stored_contact(&config, peer(1), "224.0.0.1:9735").await;
    seed_stored_contact(&config, peer(2), "255.255.255.255:9735").await;
    seed_stored_contact(&config, peer(3), "[ff02::1]:9735").await;
    seed_stored_contact(&config, peer(4), "[::ffff:224.0.0.1]:9735").await;
    seed_stored_contact(&config, peer(5), "203.0.113.7:9735").await;

    let node = KonsensusNode::from_config(config, None).await.unwrap();
    node.start().await.unwrap();
    let unsupervised = "supervision(endpoint,finished,contact,operations,quote_remaining)=None";
    for b in 1..=4 {
        let diagnostics = node.transport().reconnect_diagnostics(&peer(b)).await;
        assert!(diagnostics.contains(unsupervised), "{diagnostics}");
    }
    let diagnostics = node.transport().reconnect_diagnostics(&peer(5)).await;
    assert!(!diagnostics.contains(unsupervised), "{diagnostics}");
    node.shutdown();
}
