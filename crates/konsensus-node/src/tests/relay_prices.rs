//! Price announcements across owner admission of already live connections.
use super::*;
use konsensus_core::kind;
use konsensus_message::{ReachabilityMode, TransportConfig};

struct Node {
    state: Arc<konsensus_api::AppState>,
    identity: Arc<NodeIdentity>,
    transport: Arc<NoiseTransport>,
    prices: Arc<PeerPriceCache>,
    audit: Arc<AuditLog>,
    shutdown: watch::Sender<bool>,
    worker: tokio::task::JoinHandle<()>,
    _dir: tempfile::TempDir,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.worker.abort();
        self.transport.shutdown();
    }
}

async fn node(relay_enabled: bool) -> Node {
    node_with_storage_price(relay_enabled, 100).await
}

async fn node_with_storage_price(relay_enabled: bool, relay_storage_msat: u64) -> Node {
    let dir = tempfile::tempdir().unwrap();
    let identity = Arc::new(NodeIdentity::generate().unwrap().1);
    let transport = Arc::new(NoiseTransport::new(
        identity.clone(),
        TransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            admission_mode: ReachabilityMode::PriceOpen,
            capabilities: crate::node::default_advertised_capabilities(relay_enabled),
            ..Default::default()
        },
    ));
    transport.start_listener().await.unwrap();
    let prices = Arc::new(PeerPriceCache::new());
    let (shutdown, shutdown_rx) = watch::channel(false);
    let (ws_broadcast, _) = broadcast::channel(16);
    let (ws_delivery_tx, _) = broadcast::channel(16);
    let (pending_tx, _) = mpsc::channel(64);
    let (auto_channel_tx, _) = mpsc::channel(64);
    let audit = Arc::new(AuditLog::open(dir.path().join("audit.log")).unwrap());
    let state = Arc::new(konsensus_api::AppState {
        call_hangup_invoice: false,
        starter: Default::default(),
        identity: identity.clone(),
        storage: Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap()),
        lightning: Arc::new(konsensus_lightning::MockLightningProvider::new()),
        chain: Arc::new(konsensus_chain::MockChainProvider::with_config(
            konsensus_chain::MockChainConfig {
                initial_height: 200,
                ..Default::default()
            },
        )),
        pricing: Arc::new(konsensus_pricing::StaticPricingEngine::new(
            konsensus_pricing::StaticPricingConfig {
                chat_msat: 2_001,
                call_msat: 10_000,
                call_block_msat: 10_000,
                relay_storage_msat,
                ..Default::default()
            },
        )),
        gate: Arc::new(konsensus_core::PaymentGate::new()),
        peer_registry: Arc::new(tokio::sync::RwLock::new(PeerRegistry::new())),
        transport: transport.clone(),
        session_manager: Arc::new(SessionManager::new(identity.clone())),
        jwt_secret: "relay-price-test".into(),
        file_staging: Default::default(),
        auth_challenges: konsensus_api::AuthChallenges::new(),
        pairing: None,
        cors_enabled: false,
        operator_probes_enabled: false,
        sensitive_identity_routes_enabled: false,
        has_identity_passphrase: false,
        ws_broadcast: ws_broadcast.clone(),
        call_devices: Default::default(),
        ws_delivery_broadcast: ws_delivery_tx.clone(),
        rate_limiter: Arc::new(konsensus_api::rate_limit::RateLimiter::new(100)),
        mnemonic_reveal_limiter: Arc::new(
            konsensus_api::rate_limit::RateLimiter::mnemonic_reveal_default(),
        ),
        audit_log: audit.clone(),
        started_at: std::time::Instant::now(),
        content_dir: None,
        web_page_price_msat: None,
        peer_prices: prices.clone(),
        routing: Arc::new(konsensus_routing::RoutingTable::with_defaults()),
        plaintext_cipher: None,
        send_timestamps: Default::default(),
        invoice_requests: Default::default(),
        data_dir: None,
        backup_dir: None,
        peer_ln_pubkeys: Default::default(),
        peer_ln_key_proofs: Default::default(),
        lightning_backend: "mock".into(),
        chain_backend: "mock".into(),
        introduction: Default::default(),
        front_door: Default::default(),
        sponsor: Default::default(),
        stun_port: None,
        max_call_minutes: 60,
        call_reply_free: false,
        configured_stun_server: None,
        custody_mode: konsensus_api::custody::CustodyMode::LocalSeed,
        call_media: None,
        recovery_dir: None,
        gossip_validator: None,
    });
    let worker = tokio::spawn(run(SessionHandlerDeps {
        call_hangup_invoice: false,
        content_server: None,
        front_door: Default::default(),
        min_admission_cost_msat: 0,
        privacy: Default::default(),
        peer_exchange_floor: 0,
        transport: transport.clone(),
        session_manager: state.session_manager.clone(),
        storage: state.storage.clone(),
        our_node_id: *identity.node_id(),
        identity: identity.clone(),
        audit_log: audit.clone(),
        // The API and handler share the engine, tip and cache. No cached
        // entries or PriceTable frames are seeded.
        pricing: state.pricing.clone(),
        chain: state.chain.clone(),
        peer_prices: prices.clone(),
        peer_registry: state.peer_registry.clone(),
        routing: state.routing.clone(),
        gossip_validator: Arc::new(konsensus_gossip::GossipValidator::new(Default::default())),
        send_timestamps: Default::default(),
        lightning: state.lightning.clone(),
        lightning_addr: None,
        mock_lightning: false,
        invoice_requests: Default::default(),
        peer_ln_pubkeys: Default::default(),
        peer_ln_key_proofs: Default::default(),
        ws_broadcast,
        ws_delivery_tx,
        pending_tx,
        starter_hub_tx: None,
        starter_newcomer_tx: None,
        auto_channel_tx,
        shutdown_rx,
    }));
    Node {
        state,
        identity,
        transport,
        prices,
        audit,
        shutdown,
        worker,
        _dir: dir,
    }
}

#[tokio::test]
async fn relay_control_prices_arrive_after_late_client_admission() {
    use konsensus_api::handlers::messages::relay_control_price;

    let b = node_with_storage_price(true, 4_000).await;
    let d = node(false).await;
    let relay = b.identity.node_id();
    let recipient = d.identity.node_id();
    let controls = [
        kind::KIND_RELAY_REGISTER,
        kind::KIND_RELAY_ACK,
        kind::KIND_RELAY_DRAIN,
        kind::KIND_RELAY_STATUS,
    ];
    // B admits D first. Its production build_price_table announcement is
    // consumed by D's real handler while B is still unprivileged there.
    b.transport.add_to_whitelist(recipient).await;
    b.transport
        .connect(recipient, &d.transport.listen_addr().unwrap().to_string())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let refused = d.audit.membrane().pre_payment_refusals();
            if refused.buckets.iter().any(|bucket| {
                bucket
                    .counts
                    .get(&konsensus_api::membrane::PrePaymentReason::PriceBeforePayment)
                    .is_some_and(|count| *count > 0)
            }) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(d.prices.is_empty().await);
    for kind in controls {
        assert!(matches!(
            relay_control_price(&d.state, relay, kind).await,
            Err(konsensus_api::error::ApiError::BadRequest(reason))
                if reason == "relay_control_requires_fresh_price"
        ));
    }

    d.transport.add_to_whitelist(relay).await;
    // Wait for the full announcement, not a hand-seeded entry or an own-price
    // fallback. The receiver uses the same PriceTableReceived dispatcher.
    let received = tokio::time::timeout(Duration::from_secs(5), async {
        while d.prices.get_peer_entry(relay).await.is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let results =
        futures::future::join_all(controls.map(|kind| relay_control_price(&d.state, relay, kind)))
            .await;
    assert!(
        results.iter().all(|result| matches!(result, Ok(4_000))),
        "late admission must recover B's full table for 600/602/603/605: {results:?}; received={received:?}"
    );
    let entry = d.prices.get_peer_entry(relay).await.unwrap();
    assert_eq!(entry.prices.get("relay_storage"), Some(&4_000));
    assert_eq!(entry.prices.get("communication"), Some(&2_001));
}

#[tokio::test]
async fn relay_prices_arrive_after_owner_admits_live_peers() {
    let a = node(false).await;
    let b = node(true).await;
    let d = node(false).await;
    for peer in [&b, &d] {
        let id = peer.identity.node_id();
        // A's owner admits first; supervision can connect before B/D's owner
        // admits A. Force that real regtest ordering without a timing race.
        a.transport.add_to_whitelist(id).await;
        a.transport
            .connect(id, &peer.transport.listen_addr().unwrap().to_string())
            .await
            .unwrap();
    }
    // Wait until each receiver has consumed its unprivileged PeerConnected.
    // A PriceQuery is counted by the same FIFO dispatcher, without updating
    // prices or granting admission, so it is a deterministic processing barrier.
    for peer in [&b, &d] {
        a.transport
            .send_frame(
                peer.identity.node_id(),
                &Frame::PriceQuery {
                    kind: kind::KIND_CHAT,
                },
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while peer
                .audit
                .membrane()
                .pre_payment_refusals()
                .buckets
                .iter()
                .map(|bucket| {
                    bucket
                        .counts
                        .get(&konsensus_api::membrane::PrePaymentReason::PriceBeforePayment)
                        .copied()
                        .unwrap_or(0)
                })
                .sum::<u64>()
                == 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
    assert!(
        a.prices.is_empty().await,
        "unadmitted B/D must not announce prices"
    );
    for peer in [&b, &d] {
        peer.transport.add_to_whitelist(a.identity.node_id()).await;
    }
    let learned = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if a.prices
                .get_peer_entry(b.identity.node_id())
                .await
                .is_some()
                && a.prices
                    .get_peer_entry(d.identity.node_id())
                    .await
                    .is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        learned.is_ok(),
        "A needs B and D announcements after live admission: {:?}",
        a.prices.all_entries().await
    );
    a.transport.disconnect(d.identity.node_id()).await.unwrap();
    assert!(!a.transport.is_connected(d.identity.node_id()).await);
    for (peer, kind, expected) in [
        (&b, kind::KIND_RELAY_STATUS, 1_000),
        (&b, kind::KIND_RELAY_DEPOSIT, 1_000),
        (&d, kind::KIND_CHAT, 2_001),
    ] {
        assert_eq!(
            a.prices
                .get_fresh_discounted_peer_price(
                    peer.identity.node_id(),
                    kind,
                    200,
                    Duration::from_secs(3600)
                )
                .await,
            Some(expected)
        );
    }
}
