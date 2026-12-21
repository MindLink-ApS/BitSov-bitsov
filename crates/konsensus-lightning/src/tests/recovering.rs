use super::*;
use konsensus_core::types::NodeId;
use std::{
    collections::HashMap,
    sync::{
        Mutex as StdMutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

#[derive(Default)]
struct Wallet {
    entries: StdMutex<HashMap<NodeId, Vec<RouteHop>>>,
    block_replay: AtomicBool,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}
#[async_trait]
impl LightningProvider for Wallet {
    async fn create_invoice(&self, _: u64, _: &str, _: u32) -> Result<Invoice, LightningError> {
        unreachable!()
    }
    async fn pay_invoice(&self, _: &str) -> Result<PaymentDetails, LightningError> {
        unreachable!()
    }
    async fn get_payment_status(&self, _: &str) -> Result<PaymentDetails, LightningError> {
        unreachable!()
    }
    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        Ok(0)
    }
    async fn is_available(&self) -> bool {
        true
    }
    async fn learn_contact_route_hops(
        &self,
        peer: &NodeId,
        proven: Option<&str>,
        hops: &[RouteHop],
    ) {
        if self.block_replay.swap(false, Ordering::SeqCst) {
            self.entered.notify_one();
            self.release.notified().await;
        }
        let mut entries = self.entries.lock().unwrap();
        if proven.is_some() && !hops.is_empty() {
            entries.insert(*peer, hops.to_vec());
        } else {
            entries.remove(peer);
        }
    }
}
fn hops(scid: u64) -> Vec<RouteHop> {
    vec![RouteHop {
        src: "02".repeat(33),
        scid,
        fee_base_msat: 10,
        fee_ppm: 1000,
        cltv_expiry_delta: 72,
        htlc_minimum_msat: Some(1),
        htlc_maximum_msat: None,
    }]
}
async fn offline_wallet(wallet: Arc<Wallet>) -> RecoveringLightning {
    let calls = Arc::new(AtomicUsize::new(0));
    let backend = wallet.clone();
    let p = RecoveringLightning::new(
        move || {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            let backend = backend.clone();
            async move {
                if call == 0 {
                    Err(LightningError::ChainSourceUnavailable {
                        network: "regtest".into(),
                        service: "loopback".into(),
                        attempts: 1,
                        elapsed_ms: 0,
                        cause: "offline fixture".into(),
                    })
                } else {
                    Ok(backend as Arc<dyn LightningProvider>)
                }
            }
        },
        RoutingFeePolicy::default(),
    )
    .await
    .unwrap();
    p
}

#[tokio::test(start_paused = true)]
async fn offline_shares_replay_after_recovery_with_latest_rotation_and_withdrawals() {
    let wallet = Arc::new(Wallet::default());
    let p = offline_wallet(wallet.clone()).await;
    let a = NodeId::from_bytes([1; 32]);
    let b = NodeId::from_bytes([2; 32]);
    let c = NodeId::from_bytes([3; 32]);
    p.learn_contact_route_hops(&a, Some("key-a"), &hops(12))
        .await;
    p.learn_contact_route_hops(&b, Some("key-b"), &hops(23))
        .await;
    p.learn_contact_route_hops(&a, Some("rotated-key-a"), &hops(13))
        .await;
    p.learn_contact_route_hops(&b, None, &hops(23)).await;
    p.learn_contact_route_hops(&c, Some("key-c"), &hops(34))
        .await;
    p.learn_contact_route_hops(&c, Some("key-c"), &[]).await;
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if wallet.entries.lock().unwrap().get(&a) == Some(&hops(13)) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("unchanged peers' offline shares replay on recovery");
    assert_eq!(
        wallet.entries.lock().unwrap().len(),
        1,
        "withdrawn shares never replay"
    );
    p.learn_contact_route_hops(&a, None, &[]).await;
    assert!(
        wallet.entries.lock().unwrap().is_empty(),
        "online proof loss forwards immediately"
    );
    p.shutdown().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn withdrawal_during_replay_cannot_resurrect_a_proven_share() {
    let wallet = Arc::new(Wallet::default());
    let p = Arc::new(offline_wallet(wallet.clone()).await);
    let peer = NodeId::from_bytes([1; 32]);
    p.learn_contact_route_hops(&peer, Some("key-a"), &hops(12))
        .await;
    wallet.block_replay.store(true, Ordering::SeqCst);
    wallet.entered.notified().await;
    let clearing = p.clone();
    let clear = tokio::spawn(async move {
        clearing.learn_contact_route_hops(&peer, None, &[]).await;
    });
    tokio::task::yield_now().await;
    assert!(
        !clear.is_finished(),
        "withdrawal waits for replay publication"
    );
    wallet.release.notify_one();
    clear.await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !p.money_ready().await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        wallet.entries.lock().unwrap().is_empty(),
        "no stale replay after proof withdrawal completes"
    );
    p.shutdown().await.unwrap();
}

/// What the starter hub and newcomer ask of a Lightning backend.
struct StarterBackend(&'static str);
#[async_trait]
impl LightningProvider for StarterBackend {
    async fn create_invoice(&self, _: u64, _: &str, _: u32) -> Result<Invoice, LightningError> {
        unreachable!()
    }
    async fn pay_invoice(&self, _: &str) -> Result<PaymentDetails, LightningError> {
        unreachable!()
    }
    async fn get_payment_status(&self, _: &str) -> Result<PaymentDetails, LightningError> {
        unreachable!()
    }
    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        Ok(0)
    }
    async fn is_available(&self) -> bool {
        true
    }
    fn starter_network(&self) -> Option<String> {
        Some(self.0.into())
    }
    async fn verify_message(&self, _: &[u8], sig: &str, _: &str) -> Result<bool, LightningError> {
        Ok(sig == "good")
    }
    async fn connect_peer(&self, _: &str, _: &str, _: bool) -> Result<(), LightningError> {
        Ok(())
    }
    async fn list_peers(&self) -> Result<Vec<LightningPeer>, LightningError> {
        Ok(vec![LightningPeer {
            pubkey: "02".repeat(33),
            address: String::new(),
            connected: true,
        }])
    }
    async fn suppress_peer_address(&self, _: &str) -> Result<(), LightningError> {
        Ok(())
    }
    async fn channel_is_ready(&self, _: &str) -> Result<bool, LightningError> {
        Ok(true)
    }
}
async fn wrapped(network: &'static str) -> RecoveringLightning {
    RecoveringLightning::new(
        move || async move { Ok(Arc::new(StarterBackend(network)) as Arc<dyn LightningProvider>) },
        RoutingFeePolicy::default(),
    )
    .await
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn starter_network_reaches_the_backend_on_test_networks_only() {
    for (network, starter) in [
        ("signet", Some("signet")),
        ("regtest", Some("regtest")),
        ("bitcoin", None),
        ("testnet", None),
    ] {
        let p = wrapped(network).await;
        assert_eq!(p.starter_network().as_deref(), starter, "{network}");
    }
    // No backend yet (the chain source was down at start): no starter.
    let p = offline_wallet(Default::default()).await;
    assert_eq!(p.starter_network(), None);
}

#[tokio::test(start_paused = true)]
async fn starter_peer_and_channel_calls_reach_the_backend_once_money_is_ready() {
    let p = wrapped("signet").await;
    // Still synchronizing: a signature check answers, peer and channel work waits.
    assert!(!p.money_ready().await);
    assert!(p.verify_message(b"m", "good", "k").await.unwrap());
    assert!(!p.verify_message(b"m", "bad", "k").await.unwrap());
    assert!(matches!(p.list_peers().await, Err(LightningError::NotReady)));
    assert!(matches!(
        p.connect_peer("k", "a", true).await,
        Err(LightningError::NotReady)
    ));
    assert!(matches!(
        p.suppress_peer_address("k").await,
        Err(LightningError::NotReady)
    ));
    assert!(matches!(
        p.channel_is_ready("c").await,
        Err(LightningError::NotReady)
    ));
    while !p.money_ready().await {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(p.list_peers().await.unwrap()[0].connected);
    p.connect_peer("k", "a", true).await.unwrap();
    p.suppress_peer_address("k").await.unwrap();
    assert!(p.channel_is_ready("c").await.unwrap());
}
