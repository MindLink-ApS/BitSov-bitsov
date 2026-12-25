//! Node assembly — wires all components based on configuration.
//!
//! The `KonsensusNode` is the running instance of a BitSov v2 node.
//! It owns the identity, storage, payment gate, transport, and API server.
//! Configuration determines which backend implementations are used.

use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::sync::{watch, RwLock};
use tracing::{info, warn};

use konsensus_chain::{EsploraConfig, EsploraProvider, MockChainProvider};
use konsensus_core::gate::{GateConfig, PaymentGate};
use konsensus_core::identity::NodeIdentity;
use konsensus_core::traits::chain::ChainProvider;
use konsensus_core::traits::lightning::LightningProvider;
use konsensus_core::traits::pricing::PricingEngine;
use konsensus_core::types::NodeId;
use konsensus_lightning::{
    ClnConfig, ClnProvider, LdkConfig, LdkProvider, LndConfig, LndProvider, MockLightningConfig,
    MockLightningProvider,
};
use konsensus_message::wire::Capability;
use konsensus_message::{NoiseTransport, PeerRegistry, TransportConfig};
use konsensus_pricing::{ChainAwarePricingConfig, ChainAwarePricingEngine, StaticPricingEngine};
use konsensus_routing::RoutingTable;
use konsensus_storage::Storage;

use crate::config::{ChainConfig, LightningConfig, NodeConfig, PricingMode, StorageConfig};

/// Bound on the start-time network check. A slow source counts as unreachable.
const CHAIN_NETWORK_CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Refuse to start when the chain source is on another network than the
/// configured one. An unreachable source starts as before: the provider
/// serves no chain data, so the node is not ready, until the source answers
/// on the configured network.
pub(crate) async fn verify_chain_network(
    check: impl std::future::Future<Output = konsensus_chain::NetworkCheck>,
) -> Result<()> {
    use konsensus_chain::NetworkCheck;
    match tokio::time::timeout(CHAIN_NETWORK_CHECK_TIMEOUT, check).await {
        Ok(NetworkCheck::Mismatch(mismatch)) => Err(anyhow::Error::new(mismatch)),
        Ok(NetworkCheck::Verified) => {
            info!("chain source network verified");
            Ok(())
        }
        Ok(NetworkCheck::Unavailable | NetworkCheck::NotConfigured) | Err(_) => {
            warn!(
                "chain source network not verified yet: source unreachable; \
                 chain data stays unavailable until it answers on the configured network"
            );
            Ok(())
        }
    }
}

/// LDK's own Esplora URLs can differ from `[chain]`. Refuse one on another
/// network here too, before any node file exists. No answer is left to LDK's
/// own start, which then stays offline until the source answers.
async fn verify_ldk_esplora_network(config: &NodeConfig, network: bitcoin::Network) -> Result<()> {
    let LightningConfig::Ldk {
        esplora_url,
        esplora_url_fallback,
        credentials_file,
        ..
    } = &config.lightning
    else {
        return Ok(());
    };
    if matches!(
        config.chain,
        ChainConfig::Bitcoind(_) | ChainConfig::Electrum(_)
    ) {
        // LDK then uses the [chain] source, checked above.
        return Ok(());
    }
    let primary = credentials_file
        .as_deref()
        .map(konsensus_chain::bearer::BearerAuth::from_file)
        .transpose()?
        .map(|auth| konsensus_chain::bearer::BearerFailover::new(auth, esplora_url, Vec::new()))
        .transpose()?;
    let mut urls = vec![esplora_url.as_str()];
    urls.extend(esplora_url_fallback.as_deref());
    // Bounded per endpoint inside the check.
    let result =
        konsensus_chain::network::verify_esplora_api_urls(network, &urls, primary.as_deref()).await;
    if let konsensus_chain::NetworkCheck::Mismatch(mismatch) = result.check {
        return Err(anyhow::Error::new(mismatch));
    }
    Ok(())
}

/// A running BitSov v2 node.
///
/// Owns all components and manages their lifecycle. Created via
/// [`KonsensusNode::from_config`], started with [`KonsensusNode::start`].
pub struct KonsensusNode {
    /// The node's cryptographic identity.
    identity: Arc<NodeIdentity>,

    disk: Arc<crate::safety::DiskGuard>,

    /// The full configuration.
    config: NodeConfig,

    /// Storage backend (type-erased).
    storage: Arc<dyn Storage>,

    record_policy: konsensus_crypto::record_cipher::LegacyReadPolicy,

    /// Lightning provider (type-erased).
    lightning: Arc<dyn LightningProvider>,

    /// Chain data provider (type-erased).
    chain: Arc<dyn ChainProvider>,

    /// Pricing engine (type-erased).
    pricing: Arc<dyn PricingEngine>,

    /// Payment gate (Principle 2 enforcement).
    gate: Arc<PaymentGate>,

    /// Peer registry (known peers + whitelist).
    peer_registry: Arc<RwLock<PeerRegistry>>,

    /// P2P transport.
    transport: Arc<NoiseTransport>,

    /// Synaptic routing table (bio-inspired adaptive routing).
    routing: Arc<RoutingTable>,

    /// Shutdown signal.
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,

    // Drop last, after all state owners; prevent concurrent binary generations.
    _state_guard: Arc<std::fs::File>,
}

impl KonsensusNode {
    /// Build a node using its configured channel-peer policy.
    #[cfg(test)]
    pub async fn from_config(config: NodeConfig, mnemonic_password: Option<&str>) -> Result<Self> {
        let peers = crate::guarded_lightning::ChannelPeers::from_config(&config.lightning)?;
        Self::from_config_with_channel_peers(config, mnemonic_password, peers).await
    }

    /// Build a node from configuration, limiting new channels in both directions
    /// to `channel_peers`.
    ///
    /// This wires all components together based on the config file's
    /// backend selections. The node is not started yet — call [`Self::start`] next.
    pub async fn from_config_with_channel_peers(
        config: NodeConfig,
        mnemonic_password: Option<&str>,
        channel_peers: crate::guarded_lightning::ChannelPeers,
    ) -> Result<Self> {
        config.validate_starter_hub(false)?;
        config.validate_routing_fee_backend()?;
        // A public explorer tip the owner never accepted: warn and label only.
        // The config is never changed: the owner edits it by hand.
        let explorer_default = crate::chain_tip::warn_at_start(&config);
        // Fail closed before starting LDK or opening node state on insecure credentials.
        let chain_auth = match &config.chain {
            ChainConfig::Esplora {
                credentials_file: Some(path),
                ..
            } => Some(konsensus_chain::bearer::BearerAuth::from_file(path)?),
            _ => None,
        };
        // ── 1. Initialize Chain provider ────────────────────────────────
        // Before any node state or Lightning: a source on another network
        // refuses startup.
        let network = config.lightning.chain_source_network();
        // Offline first: a known public server on another network is refused
        // without asking it.
        config.refuse_known_chain_url_on_another_network()?;
        if network.is_none() && !matches!(config.chain, ChainConfig::Mock) {
            // [chain] has no network of its own; only the Lightning backend sets one.
            warn!("chain source network not checked: the Lightning backend sets no network");
        }
        let chain: Arc<dyn ChainProvider> = match &config.chain {
            ChainConfig::Esplora { api_url, .. } => {
                let esplora_config = EsploraConfig::custom(
                    api_url.clone(),
                    konsensus_core::traits::chain::TrustLevel::ServerTrust,
                );
                info!(backend = "esplora", "chain provider");
                let provider = EsploraProvider::with_fallbacks(
                    esplora_config,
                    config.chain.esplora_fallbacks(&config.lightning),
                )?;
                let mut provider = match chain_auth {
                    Some(auth) => provider.with_bearer(auth)?,
                    None => provider,
                };
                if let Some(network) = network {
                    provider = provider.with_network(network);
                    verify_chain_network(provider.verify_network()).await?;
                }
                Arc::new(provider)
            }
            ChainConfig::Bitcoind(rpc) => {
                info!(backend = "bitcoind", "chain provider (own node)");
                let mut provider = konsensus_chain::BitcoindProvider::new(rpc.clone())?;
                if let Some(network) = network {
                    provider = provider.with_network(network);
                    verify_chain_network(provider.verify_network()).await?;
                }
                Arc::new(provider)
            }
            ChainConfig::Electrum(server) => {
                info!(backend = "electrum", "chain provider (server-trusting)");
                let mut provider = konsensus_chain::ElectrumProvider::new(server.clone())?;
                if let Some(network) = network {
                    provider = provider.with_network(network);
                    verify_chain_network(provider.verify_network()).await?;
                }
                Arc::new(provider)
            }
            ChainConfig::Mock => {
                info!(backend = "mock", "chain provider (testnet)");
                Arc::new(MockChainProvider::new())
            }
        };

        info!("chain provider initialized");
        if let Some(network) = network {
            verify_ldk_esplora_network(&config, network).await?;
        }

        // Same directory as the embedded LDK state. Check before opening either store.
        let data_dir = config
            .identity
            .mnemonic_file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        let state_guard = Arc::new(crate::safety::ensure_generation(
            data_dir,
            crate::safety::STATE_GENERATION,
        )?);
        konsensus_lightning::ldk::ensure_no_move_home(&data_dir.join("ldk"))?;
        crate::restore_fence::ensure_bound(data_dir)?;
        let disk = Arc::new(crate::safety::DiskGuard::new(
            data_dir.to_path_buf(),
            config.disk_free_floor_bytes,
        ));
        // ── 2. Load identity ────────────────────────────────────────────
        let mnemonic = crate::mnemonic_crypto::read_mnemonic(
            &config.identity.mnemonic_file,
            mnemonic_password,
        )
        .with_context(|| {
            format!(
                "failed to read mnemonic from {} (encrypted: {})",
                config.identity.mnemonic_file.display(),
                crate::mnemonic_crypto::is_encrypted_path(&config.identity.mnemonic_file),
            )
        })?;

        let identity = Arc::new(
            NodeIdentity::from_mnemonic(&mnemonic, &config.identity.passphrase)
                .with_context(|| "failed to derive identity from mnemonic")?,
        );

        info!(node_id = %identity.node_id(), "identity loaded");

        // ── 3. Initialize storage ───────────────────────────────────────
        let encrypted_storage = match &config.storage {
            StorageConfig::Sqlite { encrypted, .. } | StorageConfig::Postgres { encrypted, .. } => *encrypted,
        };
        let record_policy = konsensus_crypto::record_cipher::LegacyReadPolicy::for_storage(data_dir, encrypted_storage);
        let storage: Arc<dyn Storage> = match &config.storage {
            StorageConfig::Sqlite {
                path, encrypted, ..
            } => {
                let sqlite = konsensus_storage::SqliteStorage::open(path)
                    .await
                    .with_context(|| format!("failed to open SQLite at {path}"))?;
                if *encrypted {
                    Arc::new(konsensus_storage::EncryptedStorage::with_policy(
                        sqlite,
                        identity.aes_key(),
                        record_policy.clone(),
                    ))
                } else {
                    Arc::new(sqlite)
                }
            }
            StorageConfig::Postgres { url, encrypted, .. } => {
                let pg = konsensus_storage::PostgresStorage::connect(url)
                    .await
                    .with_context(|| "failed to connect to PostgreSQL")?;
                if *encrypted {
                    Arc::new(konsensus_storage::EncryptedStorage::with_policy(
                        pg,
                        identity.aes_key(),
                        record_policy.clone(),
                    ))
                } else {
                    Arc::new(pg)
                }
            }
        };

        info!("storage initialized");

        // ── 4. Initialize Lightning provider ────────────────────────────
        let lightning: Arc<dyn LightningProvider> = match &config.lightning {
            LightningConfig::Lnbits { .. } => {
                anyhow::bail!("not_supported: LNbits routing fee ceilings")
            }
            LightningConfig::Lnd {
                api_url,
                macaroon_hex,
                tls_cert_path,
            } => {
                let lnd_config = LndConfig {
                    api_url: api_url.clone(),
                    macaroon_hex: macaroon_hex.clone(),
                    tls_cert_path: tls_cert_path.clone(),
                };
                info!(backend = "lnd", api_url = %api_url, "lightning provider (direct LND REST)");
                let provider = LndProvider::new(lnd_config)
                    .map_err(|e| anyhow::anyhow!("lnd provider: {e}"))?
                    .with_routing_fee_policy(config.routing_fees);
                provider.probe_payment_capability().await;
                Arc::new(provider)
            }
            LightningConfig::Cln {
                rest_url,
                resolve_ip,
                ca_cert_path,
                rune_file,
                network,
                minimum_version,
            } => {
                let provider = ClnProvider::new(ClnConfig {
                    rest_url: rest_url.clone(),
                    resolve_ip: *resolve_ip,
                    ca_cert_path: ca_cert_path.clone(),
                    rune_file: rune_file.clone(),
                    network: network.clone(),
                    minimum_version: minimum_version.clone(),
                })
                .await
                .map_err(|e| anyhow::anyhow!("cln provider: {e}"))?
                .with_routing_fee_policy(config.routing_fees);
                info!(
                    backend = "cln",
                    "lightning provider (CLN preview; payments disabled)"
                );
                Arc::new(provider)
            }
            LightningConfig::SharedMock {
                ledger_path,
                initial_balance_msat,
            } => Arc::new(
                konsensus_lightning::shared_mock::SharedMockProvider::new(
                    ledger_path,
                    &identity.node_id().to_hex(),
                    *initial_balance_msat,
                )
                .map_err(|e| anyhow::anyhow!("shared mock: {e}"))?,
            ),
            LightningConfig::Mock {
                initial_balance_msat,
            } => {
                info!(
                    backend = "mock",
                    balance_msat = initial_balance_msat,
                    "lightning provider (testnet)"
                );
                Arc::new(MockLightningProvider::with_config(MockLightningConfig {
                    initial_balance_msat: *initial_balance_msat,
                }))
            }
            LightningConfig::Ldk {
                liquidity,
                lsps2_service,
                network,
                esplora_url,
                esplora_url_fallback,
                credentials_file,
                rgs_url,
                lsp_node_id,
                lsp_address,
                lsp_token,
                listening_address,
                forward_to_private_channels,
                our_to_self_delay_blocks,
                max_onchain_fee_rate_sat_per_vb,
                ..
            } => {
                let data_dir = config
                    .identity
                    .mnemonic_file
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| {
                        warn!("mnemonic_file has no parent directory — using current directory for LDK state");
                        std::path::Path::new(".")
                    });
                let ldk_storage_dir = data_dir.join("ldk");
                let ldk_config = LdkConfig {
                    tower: config.tower.clone(),
                    logging: config.logging,
                    electrum: match &config.chain {
                        ChainConfig::Electrum(server) => Some(server.clone()),
                        _ => None,
                    },
                    bitcoind: match &config.chain {
                        ChainConfig::Bitcoind(rpc) => Some(rpc.clone()),
                        _ => None,
                    },
                    liquidity: liquidity.clone(),
                    lsps2_service: lsps2_service.clone(),
                    channel_peers: channel_peers.allowlist(),
                    channel_capacity_limits: config
                        .lightning
                        .channel_capacity_limits()
                        .expect("LDK config"),
                    storage_dir: ldk_storage_dir,
                    scb_backup_dir: Some(std::path::PathBuf::from(&config.backup.scb_dir)),
                    scb_rotation_count: config.backup.rotation_count,
                    mnemonic: mnemonic.to_string(),
                    passphrase: Some(config.identity.passphrase.clone()).filter(|s| !s.is_empty()),
                    network: network.clone(),
                    esplora_url: esplora_url.clone(),
                    esplora_sync_intervals: config.lightning.esplora_sync_intervals(),
                    esplora_url_fallback: esplora_url_fallback.clone(),
                    credentials_file: credentials_file.clone(),
                    rgs_url: rgs_url.clone(),
                    lsp_node_id: lsp_node_id.clone(),
                    lsp_address: lsp_address.clone(),
                    lsp_token: lsp_token.clone(),
                    listening_address: listening_address.clone(),
                    forward_to_private_channels: *forward_to_private_channels,
                    our_to_self_delay_blocks: *our_to_self_delay_blocks,
                    max_onchain_fee_rate_sat_per_vb: *max_onchain_fee_rate_sat_per_vb,
                };
                info!(
                    backend = "ldk",
                    network = %network,
                    chain_backend = config.chain.backend_name(),
                    "lightning provider (embedded)"
                );
                // Keep the retry seed scrubbed on drop; each attempt uses the same
                // entropy, directory and configuration, never onboarding/init.
                let mut ldk_config = ldk_config;
                let mnemonic = zeroize::Zeroizing::new(std::mem::take(&mut ldk_config.mnemonic));
                let passphrase =
                    zeroize::Zeroizing::new(ldk_config.passphrase.take().unwrap_or_default());
                let policy = config.routing_fees;
                let admission_disk = disk.clone();
                let admission_lease = state_guard.clone();
                let admission: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
                    // LDK's event handler and asynchronous shutdown retain this
                    // callback after a cancelled construction or dropped node.
                    let _lease = &admission_lease;
                    !admission_disk.refresh().disk_low
                });
                Arc::new(
                    konsensus_lightning::RecoveringLightning::new(
                        move || {
                            let mut attempt = ldk_config.clone();
                            attempt.mnemonic = mnemonic.to_string();
                            attempt.passphrase = Some(passphrase.to_string());
                            let admission = admission.clone();
                            async move {
                                LdkProvider::new_with_work_admission(attempt, Some(admission))
                                    .await
                                    .map(|provider| {
                                        Arc::new(provider.with_routing_fee_policy(policy))
                                            as Arc<dyn LightningProvider>
                                    })
                            }
                        },
                        policy,
                    )
                    .await
                    .map_err(|e| anyhow::anyhow!("ldk provider: {e}"))?,
                )
            }
        };

        let lightning: Arc<dyn LightningProvider> =
            Arc::new(crate::guarded_lightning::GuardedLightning {
                inner: lightning,
                disk: disk.clone(),
                channel_peers,
                _state_guard: state_guard.clone(),
            });
        info!("lightning provider initialized");

        // ── 5. Initialize Pricing engine ────────────────────────────────
        let base_pricing_config = konsensus_pricing::StaticPricingConfig {
            chat_msat: config.pricing.chat_msat,
            longform_msat: config.pricing.longform_msat,
            calendar_msat: config.pricing.calendar_msat,
            file_ref_msat: config.pricing.file_ref_msat,
            control_msat: config.pricing.control_msat,
            collaboration_msat: config.pricing.collaboration_msat,
            realtime_signal_msat: config.pricing.realtime_signal_msat,
            call_msat: config.pricing.call_msat,
            call_block_msat: config.pricing.call_block_msat,
            app_ext_msat: config.pricing.app_ext_msat,
            web_content_msat: config.pricing.web_content_msat,
            // T2R3: relay storage uses the pricing-engine default until the node
            // config exposes it (relay is dormant/default-off — ADR-034).
            ..Default::default()
        };
        // From here on the chain tip is a recent best block or an error, for
        // pricing, admission, price tables and paid sends alike.
        let chain = bounded_tip(chain, &config);
        let pricing: Arc<dyn PricingEngine> = match config.pricing.mode {
            PricingMode::Static => {
                info!(mode = "static", "pricing engine");
                Arc::new(StaticPricingEngine::new(base_pricing_config))
            }
            PricingMode::ChainAware => {
                info!(
                    mode = "chain_aware",
                    fee_target_blocks = config.pricing.fee_target_blocks,
                    fee_cache_secs = config.pricing.fee_cache_secs,
                    "pricing engine"
                );
                let chain_pricing_config = ChainAwarePricingConfig {
                    base: base_pricing_config,
                    fee_target_blocks: config.pricing.fee_target_blocks,
                    cache_ttl: std::time::Duration::from_secs(config.pricing.fee_cache_secs),
                    max_price_multiplier: config.pricing.max_price_multiplier,
                    fee_rate_ema_alpha: config.pricing.fee_rate_ema_alpha,
                    category_fee_targets: config.pricing.category_fee_targets.clone(),
                };
                let engine = ChainAwarePricingEngine::new(chain_pricing_config, Arc::clone(&chain));

                // Load EMA snapshot from previous run if available.
                // This prevents cold-start pricing spikes after restarts.
                let snapshot_path = Self::fee_rate_snapshot_path(&config);
                if let Some(snapshot) = Self::load_fee_rate_snapshot(&snapshot_path) {
                    engine.seed_ema(snapshot).await;
                }

                Arc::new(engine)
            }
        };

        info!("pricing engine initialized");

        // ── 6. Build peer registry ──────────────────────────────────────
        let mut peer_registry = PeerRegistry::new();
        for peer_cfg in &config.peers {
            let node_id = NodeId::from_hex(&peer_cfg.node_id)
                .with_context(|| format!("invalid node_id hex: {}", peer_cfg.node_id))?;
            peer_registry.add(konsensus_message::PeerEntry {
                node_id,
                addr: peer_cfg.addr,
                label: peer_cfg.label.clone(),
                auto_connect: peer_cfg.auto_connect,
            });
        }

        // ── P3-2: load runtime-admitted peers from the durable store ─────
        // The PaymentGate reads its whitelist from this PeerRegistry. Peers
        // admitted at runtime (invite acceptances, REST `/peers`) persist to
        // the storage `peers` table — the single durable whitelist authority —
        // so they must be reloaded here, not just `config.peers`, or every
        // such peer silently drops off the gate whitelist on restart.
        match storage.list_peers().await {
            Ok(persisted) => merge_persisted_peers(&mut peer_registry, persisted),
            Err(e) => warn!(
                error = %e,
                "failed to load persisted peers into registry; runtime-admitted peers may be missing until re-added"
            ),
        }

        info!(peers = peer_registry.len(), "peer registry loaded");

        // ── 7. Build transport ──────────────────────────────────────────
        let transport_config = TransportConfig {
            listen_addr: config.network.listen_addr,
            tier: config.network.tier,
            capabilities: advertised_capabilities(config.relay.enabled, config.starter_hub.enabled,
                config.calls.call_reply_free_v1, config.calls.call_hangup_invoice_v1),
            whitelist: peer_registry.whitelist(),
            version: 2,
            admission_mode: config.admission_mode,
            cookie_mode: config.cookie_mode,
            dos_edge: config.dos_edge.clone(),
        };

        let transport = Arc::new(NoiseTransport::new(Arc::clone(&identity), transport_config));

        // ── 8. Build payment gate ───────────────────────────────────────
        let gate_config: GateConfig = config.payment_gate_runtime_config();
        info!(
            verify_lightning_settlement = gate_config.verify_lightning_settlement,
            "payment gate configured"
        );
        let gate = Arc::new(PaymentGate::with_config(gate_config));

        // ── 9. Build routing table ─────────────────────────────────────
        let routing = Arc::new(RoutingTable::with_defaults());
        info!("routing table initialized");

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let chain = crate::chain_tip::label(chain, explorer_default.as_ref());

        Ok(Self {
            _state_guard: state_guard,
            disk,
            identity,
            config,
            storage,
            record_policy,
            lightning,
            chain,
            pricing,
            gate,
            peer_registry: Arc::new(RwLock::new(peer_registry)),
            transport,
            routing,
            shutdown_tx,
            shutdown_rx,
        })
    }

    /// Start the node — begins listening for peer connections and starts
    /// the connection supervisor for local contacts.
    ///
    /// The supervisor monitors each peer's connection health, reconnects
    /// with exponential backoff on drops, while each connection handles its own keepalive.
    pub async fn start(&self) -> Result<()> {
        // Start P2P transport listener
        self.transport
            .start_listener()
            .await
            .context("failed to start transport listener")?;

        info!(addr = %self.config.network.listen_addr, "P2P transport listening");

        // Start supervised connections for local contacts, at the addresses
        // the `peers/{id}/connect` route would dial: a stored address that
        // names no single host is kept for inbound admission only.
        let registry = self.peer_registry.read().await;
        let supervised: Vec<_> = registry
            .all()
            .into_iter()
            .filter(|e| konsensus_api::peer_validation::validate_peer_addr(&e.addr).is_ok())
            .map(|e| (e.node_id, e.addr))
            .collect();
        drop(registry);

        if !supervised.is_empty() {
            info!(
                count = supervised.len(),
                "starting connection supervisor for local contacts"
            );
            self.transport.start_supervisor(supervised);
        }

        tokio::spawn(self.disk.clone().monitor(self.shutdown_rx()));

        let storage = self.storage.clone();
        let encrypted_storage = match &self.config.storage {
            StorageConfig::Sqlite { encrypted, .. }
            | StorageConfig::Postgres { encrypted, .. } => *encrypted,
        };
        let upgrade = konsensus_storage::record_upgrade::RecordUpgrade::new(
            self.identity.aes_key(),
            self.record_policy.clone(),
            encrypted_storage,
        );
        let mut shutdown = self.shutdown_rx();
        tokio::spawn(async move {
            let mut retry_attempt = 0u32;
            loop {
                let retry_delay =
                    konsensus_storage::record_upgrade::RecordUpgrade::retry_delay(retry_attempt);
                tokio::select! {
                    _ = shutdown.changed() => return,
                    result = upgrade.run(storage.as_ref()) => match result {
                        Ok(changed) => {
                            info!(changed, "storage record format cutoff is active");
                            return;
                        }
                        Err(_) => tracing::warn!(
                            retry_after_seconds = retry_delay.as_secs(),
                            "storage record format upgrade deferred; will retry",
                        ),
                    }
                }
                tokio::select! {
                    _ = shutdown.changed() => return,
                    _ = tokio::time::sleep(retry_delay) => {}
                }
                retry_attempt = retry_attempt.saturating_add(1);
            }
        });

        // Start routing table maintenance (periodic decay + pruning)
        self.routing.spawn_maintenance();
        info!("routing table maintenance tasks started");

        Ok(())
    }

    /// Get a handle to the shutdown receiver (for graceful shutdown).
    pub fn shutdown_rx(&self) -> watch::Receiver<bool> {
        self.shutdown_rx.clone()
    }

    /// Signal all components to shut down.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.transport.shutdown();
        info!("node shutdown signaled");
    }

    // ── Accessors for API layer ─────────────────────────────────────────

    /// The node's identity.
    pub fn identity(&self) -> &Arc<NodeIdentity> {
        &self.identity
    }

    /// The node's ID (Ed25519 public key).
    pub fn node_id(&self) -> &NodeId {
        self.identity.node_id()
    }

    /// The storage backend.
    pub fn record_policy(&self) -> konsensus_crypto::record_cipher::LegacyReadPolicy { self.record_policy.clone() }

    pub fn storage(&self) -> &Arc<dyn Storage> {
        &self.storage
    }

    /// The Lightning provider.
    pub fn lightning(&self) -> &Arc<dyn LightningProvider> {
        &self.lightning
    }

    /// The chain provider.
    pub fn chain(&self) -> &Arc<dyn ChainProvider> {
        &self.chain
    }

    /// The pricing engine.
    pub fn pricing(&self) -> &Arc<dyn PricingEngine> {
        &self.pricing
    }

    /// The payment gate.
    pub fn gate(&self) -> &Arc<PaymentGate> {
        &self.gate
    }

    /// The peer registry.
    pub fn peer_registry(&self) -> &Arc<RwLock<PeerRegistry>> {
        &self.peer_registry
    }

    /// The P2P transport.
    pub fn transport(&self) -> &Arc<NoiseTransport> {
        &self.transport
    }

    /// The synaptic routing table.
    pub fn routing(&self) -> &Arc<RoutingTable> {
        &self.routing
    }

    /// The full node configuration.
    #[allow(dead_code)]
    pub fn config(&self) -> &NodeConfig {
        &self.config
    }

    /// Derive the fee rate snapshot file path from the node config.
    ///
    /// Stored alongside the database file for co-locality.
    fn fee_rate_snapshot_path(config: &NodeConfig) -> std::path::PathBuf {
        let base_dir = match &config.storage {
            StorageConfig::Sqlite { path, .. } => std::path::Path::new(path)
                .parent()
                .unwrap_or(std::path::Path::new("."))
                .to_path_buf(),
            StorageConfig::Postgres { .. } => {
                // For PostgreSQL, use the current working directory
                std::path::PathBuf::from(".")
            }
        };
        base_dir.join("fee_rate_snapshot.json")
    }

    /// Load a fee rate snapshot from disk, if it exists.
    fn load_fee_rate_snapshot(
        path: &std::path::Path,
    ) -> Option<konsensus_pricing::FeeRateSnapshot> {
        let data = std::fs::read_to_string(path).ok()?;
        match serde_json::from_str(&data) {
            Ok(snapshot) => {
                tracing::info!(path = %path.display(), "loaded fee rate snapshot");
                Some(snapshot)
            }
            Err(e) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "failed to parse fee rate snapshot, ignoring"
                );
                None
            }
        }
    }

    /// Save a fee rate snapshot to disk.
    pub fn save_fee_rate_snapshot(
        config: &NodeConfig,
        snapshot: &konsensus_pricing::FeeRateSnapshot,
    ) {
        let path = Self::fee_rate_snapshot_path(config);
        match serde_json::to_string(snapshot) {
            Ok(json) => {
                if let Err(e) = std::fs::write(&path, json) {
                    tracing::warn!(
                        path = %path.display(),
                        error = %e,
                        "failed to save fee rate snapshot"
                    );
                } else {
                    tracing::debug!(path = %path.display(), "saved fee rate snapshot");
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to serialize fee rate snapshot");
            }
        }
    }
}

/// Merge durable, runtime-admitted peers into the registry that backs the
/// PaymentGate whitelist (P3-2).
///
/// The storage `peers` table is the single durable whitelist authority. Peers
/// admitted at runtime — invite acceptances (`/invites/accept`) and REST
/// `/peers` adds — persist there, so they must be
/// loaded into the registry at boot or they silently drop off the gate
/// whitelist on restart. `config.peers` take precedence (they carry real
/// addresses and `auto_connect`), so an existing entry is never clobbered.
///
/// `node_id` is the whitelist key the gate reads. A peer persisted without a
/// routable address (an invite acceptance learns the address only when the
/// invitee connects inbound) is admitted by `node_id` with a non-routable
/// sentinel address and `auto_connect = false` — it is accepted inbound, never
/// dialed.
/// A real chain source's tip, bounded by the configured network's age limit
/// (`[lightning] network`; see `konsensus_chain::tip::max_tip_age`). Mock
/// chain data is synthetic and stays as it is.
pub(crate) fn bounded_tip(
    chain: Arc<dyn ChainProvider>,
    config: &NodeConfig,
) -> Arc<dyn ChainProvider> {
    match config.chain {
        ChainConfig::Mock => chain,
        ChainConfig::Esplora { .. } | ChainConfig::Bitcoind(_) | ChainConfig::Electrum(_) => {
            konsensus_chain::FreshTip::wrap(chain, config.lightning.bitcoin_network().as_deref())
        }
    }
}

pub(crate) fn merge_persisted_peers(
    registry: &mut PeerRegistry,
    peers: Vec<konsensus_storage::Peer>,
) {
    for peer in peers {
        if peer.metadata.get("storage_legacy_untrusted").and_then(serde_json::Value::as_bool) == Some(true) {
            continue;
        }
        if registry.get(&peer.node_id).is_some() {
            continue;
        }
        let addr = peer
            .address
            .as_deref()
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| std::net::SocketAddr::from(([0, 0, 0, 0], 0)));
        registry.add(konsensus_message::PeerEntry {
            node_id: peer.node_id,
            addr,
            label: peer.display_name.clone(),
            auto_connect: false,
        });
    }
}

/// The capabilities this node advertises in the federation handshake.
///
/// **T2R8 (ADR-034):** `Capability::Relay` is advertised only when the operator
/// explicitly enables `[relay] enabled = true`. Default nodes stay non-relay;
/// enabling the flag is still a negotiation signal only and does not mount a
/// relay engine or change custody/decryption boundaries.
fn advertised_capabilities(relay_enabled: bool, starter_enabled: bool, call_reply_free: bool, call_hangup_invoice: bool) -> Vec<Capability> {
    let mut caps = default_advertised_capabilities(relay_enabled);
    if starter_enabled {
        caps.push(Capability::Custom("starter_hub_v1".into()));
    }
    // Peers answer or decline this node's ringing offers for free only when
    // it says so; older nodes and nodes with the switch off keep the paid reply.
    if call_reply_free {
        caps.push(Capability::Custom(konsensus_core::payloads::call::FREE_REPLY_CAPABILITY.into()));
    }
    // Peers pay this node's hangups through call-bound invoices only when it
    // says it issues them; everyone else keeps the existing paid hangup.
    if call_hangup_invoice {
        caps.push(Capability::Custom(konsensus_core::payloads::call::HANGUP_INVOICE_CAPABILITY.into()));
    }
    caps
}

#[test]
fn starter_capability_is_only_advertised_when_enabled() {
    let capability = Capability::Custom("starter_hub_v1".into());
    assert!(!advertised_capabilities(false, false, false, false).contains(&capability));
    assert!(advertised_capabilities(false, true, false, false).contains(&capability));
}

#[test]
fn free_call_replies_are_only_advertised_when_enabled() {
    let capability = Capability::Custom(konsensus_core::payloads::call::FREE_REPLY_CAPABILITY.into());
    assert!(!advertised_capabilities(false, false, false, false).contains(&capability));
    assert!(!default_advertised_capabilities(false).contains(&capability));
    assert!(advertised_capabilities(false, false, true, false).contains(&capability));
}

#[test]
fn call_hangup_invoices_are_only_advertised_when_enabled() {
    let capability = Capability::Custom(konsensus_core::payloads::call::HANGUP_INVOICE_CAPABILITY.into());
    assert!(!advertised_capabilities(false, false, true, false).contains(&capability));
    assert!(!default_advertised_capabilities(false).contains(&capability));
    assert!(advertised_capabilities(false, false, false, true).contains(&capability));
}

pub(crate) fn default_advertised_capabilities(relay_enabled: bool) -> Vec<Capability> {
    // Mesh meetings: peers' apps ring this node with a meeting leg only when
    // they see this advert (older nodes withdraw such a leg after payment).
    // Rooms: likewise, peers send room-bound chat only to nodes that list
    // `room_binding_v1`. Porch reads: peers' apps offer a paid read only to a
    // node that answers it. `Custom` is an existing variant, so older nodes
    // still decode the Hello.
    let mut caps = vec![
        Capability::X3dh,
        Capability::Custom(konsensus_core::payloads::call::MEETING_CAPABILITY.to_string()),
        Capability::Custom(konsensus_message::wire::CALL_MEDIA_CAPABILITY.to_string()),
        Capability::Custom(konsensus_core::payloads::room::ROOM_BINDING_CAPABILITY.to_string()),
        Capability::Custom(konsensus_core::payloads::content::PORCH_READ_CAPABILITY.to_string()),
        Capability::Custom(konsensus_core::payloads::content::PORCH_QUOTE_CAPABILITY.to_string()),
    ];
    if relay_enabled {
        caps.push(Capability::Relay);
    }
    caps
}

#[cfg(test)]
mod relay_capability_tests {
    use super::default_advertised_capabilities;
    use konsensus_message::wire::Capability;

    #[test]
    fn relay_capability_not_advertised_by_default() {
        let caps = default_advertised_capabilities(false);
        assert!(
            !caps.contains(&Capability::Relay),
            "a default node must NOT advertise Capability::Relay — the relay role stays inert \
             until [relay] enabled config-gates it (T2R8, ADR-034)"
        );
        // The standard capability is still advertised (no behavior change).
        assert!(caps.contains(&Capability::X3dh));
    }

    #[test]
    fn meeting_capability_is_advertised_in_the_form_peers_list_shows() {
        let caps = default_advertised_capabilities(false);
        let meeting = Capability::Custom("call_meeting_v1".into());
        assert!(caps.contains(&meeting));
        // `ConnectedPeerInfo` renders capabilities with `{:?}`; apps match this exact string.
        assert_eq!(format!("{meeting:?}"), r#"Custom("call_meeting_v1")"#);
        // An older node decodes it: `Custom` is an existing, name-tagged variant.
        let wire = serde_json::to_string(&caps).unwrap();
        assert_eq!(
            serde_json::from_str::<Vec<Capability>>(&wire).unwrap(),
            caps
        );
    }

    #[test]
    fn call_media_capability_is_advertised_in_the_form_peers_list_shows() {
        // M6 N2: a node forwards call media only to a peer that lists this.
        let media = Capability::Custom("call_media_v1".into());
        assert!(default_advertised_capabilities(false).contains(&media));
        assert_eq!(format!("{media:?}"), r#"Custom("call_media_v1")"#);
    }

    #[test]
    fn room_binding_capability_is_advertised_in_the_form_peers_list_shows() {
        let caps = default_advertised_capabilities(false);
        let room = Capability::Custom("room_binding_v1".into());
        assert!(caps.contains(&room));
        assert_eq!(format!("{room:?}"), r#"Custom("room_binding_v1")"#);
    }

    #[test]
    fn porch_read_capability_is_advertised_in_the_form_peers_list_shows() {
        let porch = Capability::Custom("porch_read_v1".into());
        assert!(default_advertised_capabilities(false).contains(&porch));
        assert_eq!(format!("{porch:?}"), r#"Custom("porch_read_v1")"#);
    }

    #[test]
    fn relay_capability_advertised_only_when_config_enabled() {
        let caps = default_advertised_capabilities(true);
        assert!(
            caps.contains(&Capability::Relay),
            "[relay] enabled=true must advertise Capability::Relay"
        );
        assert!(caps.contains(&Capability::X3dh));
    }
}

#[cfg(test)]
#[path = "tests/node.rs"]
mod tests;

#[cfg(test)]
mod p3_2_whitelist_tests {
    use super::merge_persisted_peers;
    use konsensus_core::types::NodeId;
    use konsensus_message::{PeerEntry, PeerRegistry};
    use konsensus_storage::Peer;
    use std::net::SocketAddr;

    fn nid(b: u8) -> NodeId {
        NodeId::from_bytes([b; 32])
    }

    /// Removal does not lock a contact out: removed (`DELETE /peers`), then
    /// added again (`POST /peers` upserts the row), it is in the whitelist at
    /// the next start, even though its old accepted invite was expired.
    #[tokio::test]
    async fn a_contact_removed_then_added_again_is_loaded_at_the_next_start() {
        use konsensus_storage::{AcceptedInviteRecord, SqliteStorage, Storage};
        let storage = SqliteStorage::in_memory().await.unwrap();
        storage.upsert_peer(&Peer::new(nid(4))).await.unwrap();
        storage
            .add_accepted_invite(&AcceptedInviteRecord { nonce: [6; 16], inviter_pubkey: [4; 32], expiry_unix: u64::MAX >> 2, accepted_at: 10 })
            .await
            .unwrap();
        assert!(storage.delete_peer(&nid(4)).await.unwrap());
        storage.upsert_peer(&Peer::new(nid(4))).await.unwrap();

        let mut reg = PeerRegistry::new();
        merge_persisted_peers(&mut reg, storage.list_peers().await.unwrap());
        assert!(reg.whitelist().contains(&nid(4)), "a contact added again is locked out after a restart");
    }

    #[test]
    fn persisted_peer_without_address_joins_whitelist_with_sentinel() {
        let mut reg = PeerRegistry::new();
        merge_persisted_peers(&mut reg, vec![Peer::new(nid(1))]);
        assert!(
            reg.whitelist().contains(&nid(1)),
            "node_id must be in the gate whitelist after boot-load (P3-2)"
        );
        assert_eq!(reg.addr(&nid(1)), Some(SocketAddr::from(([0, 0, 0, 0], 0))));
    }

    #[test]
    fn config_peer_is_not_clobbered_by_persisted_row() {
        let mut reg = PeerRegistry::new();
        let real: SocketAddr = "203.0.113.5:9735".parse().unwrap();
        reg.add(PeerEntry {
            node_id: nid(2),
            addr: real,
            label: Some("cfg".into()),
            auto_connect: true,
        });
        let mut p = Peer::new(nid(2));
        p.address = Some("0.0.0.0:0".into());
        merge_persisted_peers(&mut reg, vec![p]);
        assert_eq!(reg.addr(&nid(2)), Some(real), "config addr must survive");
        assert!(
            reg.get(&nid(2)).unwrap().auto_connect,
            "config auto_connect must survive"
        );
    }

    #[test]
    fn persisted_peer_with_address_is_loaded() {
        let mut reg = PeerRegistry::new();
        let mut p = Peer::new(nid(3));
        p.address = Some("198.51.100.7:9735".into());
        merge_persisted_peers(&mut reg, vec![p]);
        assert_eq!(
            reg.addr(&nid(3)),
            Some("198.51.100.7:9735".parse().unwrap())
        );
    }
}

#[tokio::test]
async fn plaintext_peer_does_not_enter_registry_before_or_after_upgrade() {
    use konsensus_storage::{EncryptedStorage, Peer, SqliteStorage, Storage};
    let dir = tempfile::tempdir().unwrap();
    let policy = konsensus_crypto::record_cipher::LegacyReadPolicy::in_data_dir(dir.path());
    let storage = EncryptedStorage::with_policy(SqliteStorage::in_memory().await.unwrap(), &[7; 32], policy.clone());
    let peer = Peer::new(konsensus_core::NodeId::from_bytes([1; 32]));
    storage.inner().upsert_peer(&peer).await.unwrap();
    let mut registry = PeerRegistry::new();
    merge_persisted_peers(&mut registry, storage.list_peers().await.unwrap());
    assert!(registry.get(&peer.node_id).is_none());
    konsensus_storage::record_upgrade::RecordUpgrade::new(&[7; 32], policy, true).run(&storage).await.unwrap();
    merge_persisted_peers(&mut registry, storage.list_peers().await.unwrap());
    assert!(registry.get(&peer.node_id).is_none());
}
