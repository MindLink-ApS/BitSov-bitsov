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
