//! Contact route hops shared while the backend is still offline.
use super::*;
use std::sync::Mutex as StdMutex;

type Learned = Arc<StdMutex<Vec<(String, String, Vec<RouteHop>)>>>;

/// Records every contact hop list it is handed.
struct Recorder(Learned);

#[async_trait]
impl LightningProvider for Recorder {
    async fn create_invoice(&self, _: u64, _: &str, _: u32) -> Result<Invoice, LightningError> {
        Err(LightningError::NotReady)
    }
    async fn pay_invoice(&self, _: &str) -> Result<PaymentDetails, LightningError> {
        Err(LightningError::NotReady)
    }
    async fn get_payment_status(&self, _: &str) -> Result<PaymentDetails, LightningError> {
        Err(LightningError::NotReady)
    }
    async fn get_balance_msat(&self) -> Result<u64, LightningError> {
        Ok(0)
    }
    async fn is_available(&self) -> bool {
        true
    }
    async fn learn_contact_route_hops(&self, id: &str, ln: &str, hops: &[RouteHop]) {
        self.0
            .lock()
            .unwrap()
            .push((id.to_string(), ln.to_string(), hops.to_vec()));
    }
}

fn hop(scid: u64) -> RouteHop {
    RouteHop {
        src: "03".repeat(33),
        scid,
        fee_base_msat: 1,
        fee_ppm: 1,
        cltv_expiry_delta: 40,
        htlc_minimum_msat: None,
        htlc_maximum_msat: None,
    }
}

/// Offline at boot; the first retry (after 5 s) brings the backend up.
async fn offline_then_recovering(learned: Learned) -> RecoveringLightning {
    let mut first = true;
    RecoveringLightning::new(
        move || {
            let fail = std::mem::replace(&mut first, false);
            let backend: Arc<dyn LightningProvider> = Arc::new(Recorder(learned.clone()));
            async move {
                if fail {
                    Err(LightningError::ChainSourceUnavailable {
                        network: "regtest".into(),
                        service: "test".into(),
                        attempts: 1,
                        elapsed_ms: 0,
                        cause: "offline".into(),
                    })
                } else {
                    Ok(backend)
                }
            }
        },
        Default::default(),
    )
    .await
    .unwrap()
}

async fn recover(lightning: &RecoveringLightning) {
    // Let the worker reach its retry sleep before the clock moves.
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(5)).await;
    for _ in 0..200 {
        if lightning.money_ready().await {
            break;
        }
        tokio::task::yield_now().await;
    }
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
    assert!(lightning.money_ready().await, "backend recovered");
}

/// Contacts send their hops once on connect and again only on change. Hops
/// that arrive while the backend is offline must reach it once it is back,
/// latest list per contact, and a cleared list must stay cleared (but stay a
/// claim on the contact's key, so it is replayed empty).
#[tokio::test(start_paused = true)]
async fn hops_shared_while_offline_reach_the_backend_after_recovery() {
    let learned: Learned = Default::default();
    let lightning = offline_then_recovering(learned.clone()).await;
    let (a, b, c) = ("02".repeat(33), "03".repeat(33), format!("02{}", "ab".repeat(32)));
    lightning.learn_contact_route_hops("id-a", &a, &[hop(1)]).await;
    lightning.learn_contact_route_hops("id-b", &b, &[hop(2)]).await;
    lightning.learn_contact_route_hops("id-b", &b, &[hop(3)]).await;
    lightning.learn_contact_route_hops("id-c", &c, &[hop(4)]).await;
    lightning.learn_contact_route_hops("id-c", &c, &[]).await;
    assert!(learned.lock().unwrap().is_empty(), "no backend yet");
    recover(&lightning).await;
    let mut got = learned.lock().unwrap().clone();
    got.sort_by(|x, y| x.0.cmp(&y.0));
    assert_eq!(
        got,
        vec![
            ("id-a".to_string(), a.clone(), vec![hop(1)]),
            ("id-b".to_string(), b.clone(), vec![hop(3)]),
            ("id-c".to_string(), c.clone(), vec![]),
        ],
        "latest offline share per contact is replayed once; cleared ones stay cleared"
    );
    // After recovery, shares go straight to the backend; nothing is replayed twice.
    lightning.learn_contact_route_hops("id-a", &a, &[hop(5)]).await;
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    let got = learned.lock().unwrap().clone();
    assert_eq!(got.len(), 4);
    assert_eq!(got[3], ("id-a".to_string(), a, vec![hop(5)]));
    lightning.shutdown().await.unwrap();
}

/// The offline cache is bounded: the oldest contact is dropped first.
#[tokio::test(start_paused = true)]
async fn offline_hop_cache_is_bounded() {
    let learned: Learned = Default::default();
    let lightning = offline_then_recovering(learned.clone()).await;
    let ln = "02".repeat(33);
    let over = crate::contact_hops::MAX_CONTACTS + 1;
    for i in 0..over {
        lightning
            .learn_contact_route_hops(&format!("id-{i}"), &ln, &[hop(i as u64 + 1)])
            .await;
    }
    recover(&lightning).await;
    let got = learned.lock().unwrap().clone();
    assert_eq!(got.len(), crate::contact_hops::MAX_CONTACTS);
    assert!(got.iter().all(|(id, _, _)| id != "id-0"), "oldest dropped");
    lightning.shutdown().await.unwrap();
}

/// Claims keep their order across an outage: a contact that claimed its key
/// first with an empty list, then shared hops, is replayed before another
/// identity that claimed the same key in between, so the backend still sees
/// it as the key's owner.
#[tokio::test(start_paused = true)]
async fn offline_replay_keeps_claim_order() {
    let learned: Learned = Default::default();
    let lightning = offline_then_recovering(learned.clone()).await;
    let b = "02".repeat(33);
    lightning.learn_contact_route_hops("id-b", &b, &[]).await;
    lightning.learn_contact_route_hops("id-x", &b, &[hop(1)]).await;
    lightning.learn_contact_route_hops("id-b", &b, &[hop(2)]).await;
    recover(&lightning).await;
    let got = learned.lock().unwrap().clone();
    assert_eq!(
        got,
        vec![
            ("id-b".to_string(), b.clone(), vec![hop(2)]),
            ("id-x".to_string(), b, vec![hop(1)]),
        ],
        "the older claim is replayed first"
    );
    lightning.shutdown().await.unwrap();
}
