//! Per-contact publication: failed sends retry, and promotions/reconnects get
//! the current list even when the channel topology did not change.
use super::{prove_lightning_key, sign_lightning_info};
use konsensus_core::{
    identity::NodeIdentity,
    traits::lightning::{LightningProvider, RouteHop},
    types::NodeId,
};
use konsensus_message::{wire::Frame, NoiseTransport};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

const SEND_DEADLINE: Duration = Duration::from_secs(2);
/// A receiver drops the hops a failed payment carried, while this side still
/// counts them as shared. Re-sending an unchanged list after this long bounds
/// how long such a contact stays unreachable over private hops, at the cost of
/// at most one extra frame per contact per interval. Changes go out at once.
pub(super) const RESHARE_INTERVAL: Duration = Duration::from_secs(10 * 60);
/// How often a contact that got our hops without a key proof is offered them
/// again with one, while the topology is unchanged (at most the re-share
/// interval).
const PROOF_RETRY: Duration = Duration::from_secs(60);
/// What a contact last received: these hops, with or without a key proof.
#[derive(Debug, Clone, PartialEq)]
struct Sent {
    hops: Vec<RouteHop>,
    proven: bool,
    at: tokio::time::Instant,
}
/// What each live contact last accepted, and when.
type Shared = HashMap<(NodeId, Instant), Sent>;
#[async_trait::async_trait]
trait Publisher: Send + Sync {
    async fn contacts(&self) -> Vec<(NodeId, Instant)>;
    async fn publish(&self, peer: &NodeId, generation: Instant, frame: &Frame) -> bool;
}
#[async_trait::async_trait]
impl Publisher for NoiseTransport {
    async fn contacts(&self) -> Vec<(NodeId, Instant)> {
        self.privileged_connections().await
    }
    async fn publish(&self, peer: &NodeId, generation: Instant, frame: &Frame) -> bool {
        self.share_lightning_info_within(peer, generation, frame, SEND_DEADLINE)
            .await
            .is_ok()
    }
}

async fn refresh<P: Publisher + ?Sized>(
    shared: &mut Shared,
    identity: &NodeIdentity,
    transport: &P,
    lightning: &Arc<dyn LightningProvider>,
    addr: &Option<String>,
    reshare: Duration,
) {
    let contacts = transport.contacts().await;
    shared.retain(|peer, _| contacts.contains(peer));
    let hops = lightning.inbound_route_hops().await;
    // Unproven hops are never sent, so an unproven record only waits for a
    // proof: retried every PROOF_RETRY (capped by the re-share interval),
    // not every tick.
    let pending: Vec<_> = contacts
        .into_iter()
        .filter(|peer| match shared.get(peer) {
            Some(sent) => {
                let wait = if sent.proven { reshare } else { PROOF_RETRY.min(reshare) };
                sent.hops != hops || sent.at.elapsed() >= wait
            }
            None => true,
        })
        .collect();
    if pending.is_empty() {
        return;
    }
    let Some(ln_pubkey) = lightning.get_node_pubkey().await else {
        return;
    };
    let ln_key_sig = prove_lightning_key(identity.node_id(), &ln_pubkey, lightning).await;
    // A receiver drops hops that come without a key proof, so none are sent:
    // the empty list withdraws whatever it held from us.
    let proven = !ln_key_sig.is_empty();
    let frame = Frame::LightningInfo {
        identity_sig: sign_lightning_info(identity, &ln_pubkey),
        ln_key_sig,
        ln_pubkey,
        ln_addr: addr.clone(),
        route_hops: if proven { hops.clone() } else { vec![] },
    };
    let frame = &frame;
    let now = tokio::time::Instant::now();
    let sends = pending.iter().map(|(peer, generation)| async move {
        tokio::time::timeout(SEND_DEADLINE, transport.publish(peer, *generation, frame))
            .await
            .unwrap_or(false)
    });
    for (peer, delivered) in pending.iter().zip(futures::future::join_all(sends).await) {
        if delivered {
            // An empty topology needs no proof: nothing is left to retry.
            shared.insert(
                *peer,
                Sent {
                    hops: hops.clone(),
                    proven: proven || hops.is_empty(),
                    at: now,
                },
            );
        }
    }
}

pub(super) struct Watcher(tokio::task::JoinHandle<()>);
impl Drop for Watcher {
    fn drop(&mut self) {
        self.0.abort();
    }
}
pub(super) fn spawn(
    identity: Arc<NodeIdentity>,
    transport: Arc<NoiseTransport>,
    lightning: Arc<dyn LightningProvider>,
    addr: Option<String>,
    reshare: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Watcher {
    Watcher(tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut shared = Shared::new();
        loop {
            tokio::select! {
                _ = tick.tick() => refresh(&mut shared, &identity, transport.as_ref(), &lightning, &addr, reshare).await,
                _ = shutdown.changed() => break,
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use konsensus_core::traits::lightning::{Invoice, LightningError, PaymentDetails};
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    #[derive(Default)]
    struct Wallet {
        hops: Mutex<Vec<RouteHop>>,
        fail_sign: AtomicBool,
    }
    fn secret() -> bitcoin::secp256k1::SecretKey {
        bitcoin::secp256k1::SecretKey::from_slice(&[42; 32]).unwrap()
    }
    #[async_trait::async_trait]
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
        async fn get_node_pubkey(&self) -> Option<String> {
            Some(
                bitcoin::secp256k1::PublicKey::from_secret_key(
                    &bitcoin::secp256k1::Secp256k1::new(),
                    &secret(),
                )
                .to_string(),
            )
        }
        async fn sign_message(&self, message: &[u8]) -> Result<String, LightningError> {
            if self.fail_sign.load(Ordering::SeqCst) {
                return Err(LightningError::NotReady);
            }
            Ok(ldk_node::lightning::util::message_signing::sign(
                message,
                &secret(),
            ))
        }
        async fn inbound_route_hops(&self) -> Vec<RouteHop> {
            self.hops.lock().unwrap().clone()
        }
    }
    struct Receiver {
        contacts: Mutex<Vec<(NodeId, Instant)>>,
        attempts: AtomicUsize,
        frames: Mutex<Vec<(NodeId, Vec<RouteHop>)>>,
    }
    #[async_trait::async_trait]
    impl Publisher for Receiver {
        async fn contacts(&self) -> Vec<(NodeId, Instant)> {
            self.contacts.lock().unwrap().clone()
        }
        async fn publish(&self, peer: &NodeId, _: Instant, frame: &Frame) -> bool {
            let Frame::LightningInfo { route_hops, .. } = frame else {
                panic!("expected LightningInfo")
            };
            if self.attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                return false;
            }
            self.frames
                .lock()
                .unwrap()
                .push((*peer, route_hops.clone()));
            true
        }
    }
    #[tokio::test]
    async fn failed_share_retries_new_privilege_receives_and_topology_changes_withdraw() {
        let identity = NodeIdentity::generate().unwrap().1;
        let wallet = Arc::new(Wallet::default());
        let lightning: Arc<dyn LightningProvider> = wallet.clone();
        let a = (NodeId::from_bytes([1; 32]), Instant::now());
        let b = (NodeId::from_bytes([2; 32]), Instant::now());
        let stranger = (NodeId::from_bytes([3; 32]), Instant::now());
        let rx = Receiver {
            contacts: Mutex::new(vec![a, b]),
            attempts: AtomicUsize::new(0),
            frames: Mutex::new(vec![]),
        };
        let mut shared = Shared::new();
        refresh(
            &mut shared,
            &identity,
            &rx,
            &lightning,
            &None,
            RESHARE_INTERVAL,
        )
        .await;
        assert_eq!(*rx.frames.lock().unwrap(), vec![(b.0, vec![])]);
        assert!(!shared.contains_key(&a));
        refresh(
            &mut shared,
            &identity,
            &rx,
            &lightning,
            &None,
            RESHARE_INTERVAL,
        )
        .await;
        assert_eq!(
            *rx.frames.lock().unwrap(),
            vec![(b.0, vec![]), (a.0, vec![])]
        );
        refresh(
            &mut shared,
            &identity,
            &rx,
            &lightning,
            &None,
            RESHARE_INTERVAL,
        )
        .await;
        assert_eq!(rx.attempts.load(Ordering::SeqCst), 3);
        assert!(!rx
            .frames
            .lock()
            .unwrap()
            .iter()
            .any(|(peer, _)| peer == &stranger.0));
        rx.contacts.lock().unwrap().push(stranger);
        refresh(
            &mut shared,
            &identity,
            &rx,
            &lightning,
            &None,
            RESHARE_INTERVAL,
        )
        .await;
        assert!(shared.contains_key(&stranger));
        rx.contacts.lock().unwrap()[0].1 += Duration::from_secs(1);
        refresh(
            &mut shared,
            &identity,
            &rx,
            &lightning,
            &None,
            RESHARE_INTERVAL,
        )
        .await;
        assert_eq!(rx.attempts.load(Ordering::SeqCst), 5);
        let hops = vec![RouteHop {
            src: "02".repeat(33),
            scid: 42,
            fee_base_msat: 10,
            fee_ppm: 1000,
            cltv_expiry_delta: 72,
            htlc_minimum_msat: Some(1),
            htlc_maximum_msat: Some(50000),
        }];
        *wallet.hops.lock().unwrap() = hops.clone();
        refresh(
            &mut shared,
            &identity,
            &rx,
            &lightning,
            &None,
            RESHARE_INTERVAL,
        )
        .await;
        assert_eq!(rx.attempts.load(Ordering::SeqCst), 8);
        assert!(rx.frames.lock().unwrap()[4..]
            .iter()
            .all(|(_, h)| h == &hops));
        wallet.hops.lock().unwrap().clear();
        refresh(
            &mut shared,
            &identity,
            &rx,
            &lightning,
            &None,
            RESHARE_INTERVAL,
        )
        .await;
        assert_eq!(rx.attempts.load(Ordering::SeqCst), 11);
        assert!(rx.frames.lock().unwrap()[7..]
            .iter()
            .all(|(_, h)| h.is_empty()));
    }
    #[tokio::test]
    async fn unavailable_key_proof_retries_without_topology_change() {
        let identity = NodeIdentity::generate().unwrap().1;
        let wallet = Arc::new(Wallet::default());
        *wallet.hops.lock().unwrap() = vec![RouteHop {
            src: "02".repeat(33),
            scid: 42,
            fee_base_msat: 10,
            fee_ppm: 1000,
            cltv_expiry_delta: 72,
            htlc_minimum_msat: None,
            htlc_maximum_msat: None,
        }];
        wallet.fail_sign.store(true, Ordering::SeqCst);
        let lightning: Arc<dyn LightningProvider> = wallet.clone();
        let contact = (NodeId::from_bytes([1; 32]), Instant::now());
        let rx = Receiver {
            contacts: Mutex::new(vec![contact]),
            attempts: AtomicUsize::new(1),
            frames: Mutex::new(vec![]),
        };
        let mut shared = Shared::new();
        refresh(
            &mut shared,
            &identity,
            &rx,
            &lightning,
            &None,
            RESHARE_INTERVAL,
        )
        .await;
        assert_eq!(
            *rx.frames.lock().unwrap(),
            vec![(contact.0, vec![])],
            "no hops go out without a key proof"
        );
        assert!(!shared[&contact].proven);
        refresh(
            &mut shared,
            &identity,
            &rx,
            &lightning,
            &None,
            RESHARE_INTERVAL,
        )
        .await;
        assert_eq!(rx.frames.lock().unwrap().len(), 1, "the 2nd tick sends nothing");
        wallet.fail_sign.store(false, Ordering::SeqCst);
        refresh(
            &mut shared,
            &identity,
            &rx,
            &lightning,
            &None,
            RESHARE_INTERVAL,
        )
        .await;
        assert_eq!(rx.frames.lock().unwrap().len(), 1, "a proof is retried only after PROOF_RETRY");
        shared.get_mut(&contact).unwrap().at -= PROOF_RETRY;
        refresh(
            &mut shared,
            &identity,
            &rx,
            &lightning,
            &None,
            RESHARE_INTERVAL,
        )
        .await;
        let frames = rx.frames.lock().unwrap().clone();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[1].1, *wallet.hops.lock().unwrap(), "proven hops after the retry");
        assert!(shared[&contact].proven);
    }
    #[tokio::test]
    async fn unproven_update_invalidates_old_success_even_if_topology_returns() {
        let identity = NodeIdentity::generate().unwrap().1;
        let wallet = Arc::new(Wallet::default());
        let lightning: Arc<dyn LightningProvider> = wallet.clone();
        let contact = (NodeId::from_bytes([1; 32]), Instant::now());
        let rx = Receiver {
            contacts: Mutex::new(vec![contact]),
            attempts: AtomicUsize::new(1),
            frames: Mutex::new(vec![]),
        };
        let mut shared = Shared::new();
        refresh(
            &mut shared,
            &identity,
            &rx,
            &lightning,
            &None,
            RESHARE_INTERVAL,
        )
        .await;
        assert!(shared.contains_key(&contact));
        *wallet.hops.lock().unwrap() = vec![RouteHop {
            src: "02".repeat(33),
            scid: 42,
            fee_base_msat: 10,
            fee_ppm: 1000,
            cltv_expiry_delta: 72,
            htlc_minimum_msat: None,
            htlc_maximum_msat: None,
        }];
        wallet.fail_sign.store(true, Ordering::SeqCst);
        refresh(
            &mut shared,
            &identity,
            &rx,
            &lightning,
            &None,
            RESHARE_INTERVAL,
        )
        .await;
        assert_eq!(
            rx.frames.lock().unwrap()[1].1,
            vec![],
            "an unproven update withdraws the receiver's old share"
        );
        assert!(!shared[&contact].proven);
        wallet.hops.lock().unwrap().clear();
        wallet.fail_sign.store(false, Ordering::SeqCst);
        refresh(
            &mut shared,
            &identity,
            &rx,
            &lightning,
            &None,
            RESHARE_INTERVAL,
        )
        .await;
        assert_eq!(
            rx.frames.lock().unwrap().len(),
            3,
            "old topology must be shared with proof again"
        );
        assert!(shared.contains_key(&contact));
    }
    fn hop(scid: u64) -> RouteHop {
        RouteHop {
            src: "02".repeat(33),
            scid,
            fee_base_msat: 10,
            fee_ppm: 1000,
            cltv_expiry_delta: 72,
            htlc_minimum_msat: None,
            htlc_maximum_msat: None,
        }
    }
    #[tokio::test(start_paused = true)]
    async fn unchanged_hops_go_again_once_per_interval() {
        let identity = NodeIdentity::generate().unwrap().1;
        let wallet = Arc::new(Wallet::default());
        *wallet.hops.lock().unwrap() = vec![hop(42)];
        let lightning: Arc<dyn LightningProvider> = wallet.clone();
        let contact = (NodeId::from_bytes([1; 32]), Instant::now());
        let rx = Receiver {
            contacts: Mutex::new(vec![contact]),
            attempts: AtomicUsize::new(1),
            frames: Mutex::new(vec![]),
        };
        let every = Duration::from_secs(60);
        let sent = || rx.frames.lock().unwrap().len();
        let mut shared = Shared::new();
        refresh(&mut shared, &identity, &rx, &lightning, &None, every).await;
        assert_eq!(sent(), 1);
        for round in 2..=3 {
            // One tick short of the interval: nothing goes out.
            tokio::time::advance(every - Duration::from_secs(1)).await;
            refresh(&mut shared, &identity, &rx, &lightning, &None, every).await;
            assert_eq!(sent(), round - 1);
            // At the interval: exactly one more frame, then quiet again.
            tokio::time::advance(Duration::from_secs(1)).await;
            for _ in 0..3 {
                refresh(&mut shared, &identity, &rx, &lightning, &None, every).await;
            }
            assert_eq!(sent(), round);
        }
        assert!(rx
            .frames
            .lock()
            .unwrap()
            .iter()
            .all(|(_, h)| h == &[hop(42)]));
    }
    #[tokio::test(start_paused = true)]
    async fn a_change_goes_out_at_once_and_restarts_the_interval() {
        let identity = NodeIdentity::generate().unwrap().1;
        let wallet = Arc::new(Wallet::default());
        *wallet.hops.lock().unwrap() = vec![hop(42)];
        let lightning: Arc<dyn LightningProvider> = wallet.clone();
        let contact = (NodeId::from_bytes([1; 32]), Instant::now());
        let rx = Receiver {
            contacts: Mutex::new(vec![contact]),
            attempts: AtomicUsize::new(1),
            frames: Mutex::new(vec![]),
        };
        let every = Duration::from_secs(60);
        let sent = || rx.frames.lock().unwrap().len();
        let mut shared = Shared::new();
        refresh(&mut shared, &identity, &rx, &lightning, &None, every).await;
        tokio::time::advance(Duration::from_secs(30)).await;
        *wallet.hops.lock().unwrap() = vec![hop(43)];
        refresh(&mut shared, &identity, &rx, &lightning, &None, every).await;
        assert_eq!(sent(), 2, "a change does not wait for the interval");
        // 31 s later the first share is past the interval, the change is not.
        tokio::time::advance(Duration::from_secs(31)).await;
        refresh(&mut shared, &identity, &rx, &lightning, &None, every).await;
        assert_eq!(sent(), 2);
        tokio::time::advance(Duration::from_secs(29)).await;
        refresh(&mut shared, &identity, &rx, &lightning, &None, every).await;
        assert_eq!(sent(), 3);
        assert_eq!(rx.frames.lock().unwrap()[2].1, vec![hop(43)]);
    }
    #[tokio::test(start_paused = true)]
    async fn a_failed_periodic_share_retries_on_the_next_tick() {
        let identity = NodeIdentity::generate().unwrap().1;
        let wallet = Arc::new(Wallet::default());
        *wallet.hops.lock().unwrap() = vec![hop(42)];
        let lightning: Arc<dyn LightningProvider> = wallet.clone();
        let contact = (NodeId::from_bytes([1; 32]), Instant::now());
        let rx = Receiver {
            contacts: Mutex::new(vec![contact]),
            attempts: AtomicUsize::new(1),
            frames: Mutex::new(vec![]),
        };
        let every = Duration::from_secs(60);
        let mut shared = Shared::new();
        refresh(&mut shared, &identity, &rx, &lightning, &None, every).await;
        tokio::time::advance(every).await;
        // The receiver's next publish fails once.
        rx.attempts.store(0, Ordering::SeqCst);
        refresh(&mut shared, &identity, &rx, &lightning, &None, every).await;
        assert_eq!(rx.frames.lock().unwrap().len(), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        refresh(&mut shared, &identity, &rx, &lightning, &None, every).await;
        assert_eq!(rx.frames.lock().unwrap().len(), 2);
        refresh(&mut shared, &identity, &rx, &lightning, &None, every).await;
        assert_eq!(rx.frames.lock().unwrap().len(), 2);
    }
    #[tokio::test(start_paused = true)]
    async fn an_unproven_list_goes_out_empty_once_and_the_proof_is_retried_per_interval() {
        let identity = NodeIdentity::generate().unwrap().1;
        let wallet = Arc::new(Wallet::default());
        *wallet.hops.lock().unwrap() = vec![hop(42)];
        wallet.fail_sign.store(true, Ordering::SeqCst);
        let lightning: Arc<dyn LightningProvider> = wallet.clone();
        let contact = (NodeId::from_bytes([1; 32]), Instant::now());
        let rx = Receiver {
            contacts: Mutex::new(vec![contact]),
            attempts: AtomicUsize::new(1),
            frames: Mutex::new(vec![]),
        };
        let every = Duration::from_secs(10 * 60);
        let mut shared = Shared::new();
        for _ in 0..3 {
            refresh(&mut shared, &identity, &rx, &lightning, &None, every).await;
            assert_eq!(*rx.frames.lock().unwrap(), vec![(contact.0, vec![])], "sent empty, once");
            assert!(!shared[&contact].proven);
        }
        wallet.fail_sign.store(false, Ordering::SeqCst);
        tokio::time::advance(PROOF_RETRY - Duration::from_secs(1)).await;
        refresh(&mut shared, &identity, &rx, &lightning, &None, every).await;
        assert_eq!(rx.frames.lock().unwrap().len(), 1, "not before PROOF_RETRY");
        tokio::time::advance(Duration::from_secs(1)).await;
        refresh(&mut shared, &identity, &rx, &lightning, &None, every).await;
        refresh(&mut shared, &identity, &rx, &lightning, &None, every).await;
        assert_eq!(rx.frames.lock().unwrap()[1..], [(contact.0, vec![hop(42)])], "proven hops, once");
        assert!(shared[&contact].proven);
    }
}
