//! Price announcements after owner admission of an already live connection.
use super::*;
use konsensus_core::kind;
use konsensus_message::{ReachabilityMode, TransportConfig};

struct Node {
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
    let worker = tokio::spawn(run(SessionHandlerDeps {
        call_hangup_invoice: false,
        content_server: None,
        front_door: Default::default(),
        min_admission_cost_msat: 0,
        privacy: Default::default(),
        peer_exchange_floor: 0,
        transport: transport.clone(),
        session_manager: Arc::new(SessionManager::new(identity.clone())),
        storage: Arc::new(konsensus_storage::SqliteStorage::in_memory().await.unwrap()),
        our_node_id: *identity.node_id(),
        identity: identity.clone(),
        audit_log: audit.clone(),
        // Same engine and tariffs as App::start_relay, including the default
        // Storage price. No cached entries or PriceTable frames are seeded.
        pricing: Arc::new(konsensus_pricing::StaticPricingEngine::new(
            konsensus_pricing::StaticPricingConfig {
                chat_msat: 2_001,
                call_msat: 10_000,
                call_block_msat: 10_000,
                ..Default::default()
            },
        )),
        chain: Arc::new(konsensus_chain::MockChainProvider::with_config(
            konsensus_chain::MockChainConfig {
                initial_height: 200,
                ..Default::default()
            },
        )),
        peer_prices: prices.clone(),
        peer_registry: Arc::new(tokio::sync::RwLock::new(PeerRegistry::new())),
        routing: Arc::new(konsensus_routing::RoutingTable::with_defaults()),
        gossip_validator: Arc::new(konsensus_gossip::GossipValidator::new(Default::default())),
        send_timestamps: Default::default(),
        lightning: Arc::new(konsensus_lightning::MockLightningProvider::new()),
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
