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
/// First wait after our wallet fails to prove our key; doubles per failure.
const PROOF_BACKOFF_START: Duration = Duration::from_secs(1);
/// Longest wait between attempts to prove our key.
const PROOF_RETRY: Duration = Duration::from_secs(60);

/// Signing attempts back off while our wallet cannot prove our key, so a
/// failing wallet is not asked (and does not warn) every tick.
#[derive(Debug, Default)]
struct ProofBackoff {
    wait: Duration,
    next: Option<tokio::time::Instant>,
}
impl ProofBackoff {
    fn ready(&self, now: tokio::time::Instant) -> bool {
        self.next.is_none_or(|next| now >= next)
    }
    fn failed(&mut self, now: tokio::time::Instant) {
        self.wait = if self.wait.is_zero() {
            PROOF_BACKOFF_START
        } else {
            (self.wait * 2).min(PROOF_RETRY)
        };
        self.next = Some(now + self.wait);
    }
    fn succeeded(&mut self) {
        *self = Self::default();
    }
}

/// Lightning info frames sent to a contact outside this watcher (on connect,
/// or when our wallet recovers). Each replaces the hops that contact holds from
/// us, so the watcher takes it as what that connection now holds and re-shares
/// or withdraws from there.
type Sent = Vec<((NodeId, Instant), Vec<RouteHop>)>;
#[derive(Clone, Debug, Default)]
pub(super) struct SentElsewhere(Arc<std::sync::Mutex<Sent>>);
impl SentElsewhere {
    pub(super) fn record(&self, peer: NodeId, generation: Instant, hops: Vec<RouteHop>) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(((peer, generation), hops));
    }
    pub(super) fn take(&self) -> Sent {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// The hops each live contact holds from us. Hops only ever go out with our
/// key proof; without one, only an empty list goes out, to withdraw hops a
/// contact still holds.
#[derive(Debug, Default)]
struct Shared {
    held: HashMap<(NodeId, Instant), Vec<RouteHop>>,
    proof: ProofBackoff,
    elsewhere: SentElsewhere,
}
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
) {
    for (connection, hops) in shared.elsewhere.take() {
        shared.held.insert(connection, hops);
    }
    let contacts = transport.contacts().await;
    shared.held.retain(|peer, _| contacts.contains(peer));
    let hops = lightning.inbound_route_hops().await;
    let pending: Vec<_> = contacts
        .into_iter()
        .filter(|peer| shared.held.get(peer) != Some(&hops))
        .collect();
    if pending.is_empty() {
        return;
    }
    let Some(ln_pubkey) = lightning.get_node_pubkey().await else {
        return;
    };
    let now = tokio::time::Instant::now();
    let ln_key_sig = if shared.proof.ready(now) {
        let sig = prove_lightning_key(identity.node_id(), &ln_pubkey, lightning).await;
        if sig.is_empty() {
            shared.proof.failed(now);
        } else {
            shared.proof.succeeded();
        }
        sig
    } else {
        String::new()
    };
    let proven = !ln_key_sig.is_empty();
    // Without a proof a receiver keeps its proof of our (unchanged) key but
    // must not get new hops: send only an empty list, and only to contacts
    // that still hold hops from us.
    let (targets, sent): (Vec<_>, Vec<RouteHop>) = if proven {
        (pending, hops.clone())
    } else {
        let withdraw = pending
            .into_iter()
            .filter(|peer| shared.held.get(peer).is_some_and(|held| !held.is_empty()))
            .collect();
        (withdraw, vec![])
    };
    if targets.is_empty() {
        return;
    }
    let frame = Frame::LightningInfo {
        identity_sig: sign_lightning_info(identity, &ln_pubkey),
        ln_key_sig,
        ln_pubkey,
        ln_addr: addr.clone(),
        route_hops: sent.clone(),
    };
    let frame = &frame;
    let sends = targets.iter().map(|(peer, generation)| async move {
        tokio::time::timeout(SEND_DEADLINE, transport.publish(peer, *generation, frame))
            .await
            .unwrap_or(false)
    });
    for (peer, delivered) in targets.iter().zip(futures::future::join_all(sends).await) {
        if delivered {
            shared.held.insert(*peer, sent.clone());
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
    elsewhere: SentElsewhere,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Watcher {
    Watcher(tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut shared = Shared {
            elsewhere,
            ..Shared::default()
        };
        loop {
            tokio::select! {
                _ = tick.tick() => refresh(&mut shared, &identity, transport.as_ref(), &lightning, &addr).await,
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
        signs: AtomicUsize,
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
            self.signs.fetch_add(1, Ordering::SeqCst);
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
        let mut shared = Shared::default();
        refresh(&mut shared, &identity, &rx, &lightning, &None).await;
        assert_eq!(*rx.frames.lock().unwrap(), vec![(b.0, vec![])]);
        assert!(!shared.held.contains_key(&a));
        refresh(&mut shared, &identity, &rx, &lightning, &None).await;
        assert_eq!(
            *rx.frames.lock().unwrap(),
            vec![(b.0, vec![]), (a.0, vec![])]
        );
        refresh(&mut shared, &identity, &rx, &lightning, &None).await;
        assert_eq!(rx.attempts.load(Ordering::SeqCst), 3);
        assert!(!rx
            .frames
            .lock()
            .unwrap()
            .iter()
            .any(|(peer, _)| peer == &stranger.0));
        rx.contacts.lock().unwrap().push(stranger);
        refresh(&mut shared, &identity, &rx, &lightning, &None).await;
        assert!(shared.held.contains_key(&stranger));
        rx.contacts.lock().unwrap()[0].1 += Duration::from_secs(1);
        refresh(&mut shared, &identity, &rx, &lightning, &None).await;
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
        refresh(&mut shared, &identity, &rx, &lightning, &None).await;
        assert_eq!(rx.attempts.load(Ordering::SeqCst), 8);
        assert!(rx.frames.lock().unwrap()[4..]
            .iter()
            .all(|(_, h)| h == &hops));
        wallet.hops.lock().unwrap().clear();
        refresh(&mut shared, &identity, &rx, &lightning, &None).await;
        assert_eq!(rx.attempts.load(Ordering::SeqCst), 11);
        assert!(rx.frames.lock().unwrap()[7..]
            .iter()
            .all(|(_, h)| h.is_empty()));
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
    fn receiver(contact: (NodeId, Instant)) -> Receiver {
        Receiver {
            contacts: Mutex::new(vec![contact]),
            attempts: AtomicUsize::new(1),
            frames: Mutex::new(vec![]),
        }
    }
    /// Without a proof nothing goes to a contact that holds no hops from us;
    /// signing backs off 1, 2, 4 ... s up to PROOF_RETRY, and the first proof
    /// sends the hops and resets the back-off.
    #[tokio::test(start_paused = true)]
    async fn an_unprovable_key_sends_nothing_new_and_backs_off_signing() {
        let identity = NodeIdentity::generate().unwrap().1;
        let wallet = Arc::new(Wallet::default());
        *wallet.hops.lock().unwrap() = vec![hop(42)];
        wallet.fail_sign.store(true, Ordering::SeqCst);
        let lightning: Arc<dyn LightningProvider> = wallet.clone();
        let contact = (NodeId::from_bytes([1; 32]), Instant::now());
        let rx = receiver(contact);
        let signs = || wallet.signs.load(Ordering::SeqCst);
        let mut shared = Shared::default();
        refresh(&mut shared, &identity, &rx, &lightning, &None).await;
        assert_eq!(signs(), 1);
        assert!(rx.frames.lock().unwrap().is_empty(), "no unproven frame to a contact holding nothing");
        refresh(&mut shared, &identity, &rx, &lightning, &None).await;
        assert_eq!(signs(), 1, "the next tick does not sign again");
        let mut waits = vec![];
        for _ in 0..10 {
            waits.push(shared.proof.wait);
            tokio::time::advance(shared.proof.wait).await;
            refresh(&mut shared, &identity, &rx, &lightning, &None).await;
        }
        let secs: Vec<u64> = waits.iter().map(Duration::as_secs).collect();
        assert_eq!(secs, [1, 2, 4, 8, 16, 32, 60, 60, 60, 60]);
        assert_eq!(signs(), 11);
        assert!(rx.frames.lock().unwrap().is_empty());
        wallet.fail_sign.store(false, Ordering::SeqCst);
        tokio::time::advance(PROOF_RETRY).await;
        refresh(&mut shared, &identity, &rx, &lightning, &None).await;
        assert_eq!(*rx.frames.lock().unwrap(), vec![(contact.0, vec![hop(42)])], "proven hops");
        assert!(shared.proof.next.is_none(), "a proof resets the back-off");
        refresh(&mut shared, &identity, &rx, &lightning, &None).await;
        assert_eq!(rx.frames.lock().unwrap().len(), 1);
    }
    /// A topology change while our key cannot be proven withdraws the old
    /// hops with an empty list, once; the new hops follow with the next proof.
    #[tokio::test(start_paused = true)]
    async fn an_unproven_topology_change_only_withdraws_the_old_hops() {
        let identity = NodeIdentity::generate().unwrap().1;
        let wallet = Arc::new(Wallet::default());
        *wallet.hops.lock().unwrap() = vec![hop(42)];
        let lightning: Arc<dyn LightningProvider> = wallet.clone();
        let contact = (NodeId::from_bytes([1; 32]), Instant::now());
        let rx = receiver(contact);
        let mut shared = Shared::default();
        refresh(&mut shared, &identity, &rx, &lightning, &None).await;
        assert_eq!(shared.held[&contact], vec![hop(42)]);
        *wallet.hops.lock().unwrap() = vec![hop(43)];
        wallet.fail_sign.store(true, Ordering::SeqCst);
        for _ in 0..3 {
            refresh(&mut shared, &identity, &rx, &lightning, &None).await;
        }
        assert_eq!(
            rx.frames.lock().unwrap()[1..],
            [(contact.0, vec![])],
            "one empty list withdraws the old hops"
        );
        assert!(shared.held[&contact].is_empty());
        wallet.fail_sign.store(false, Ordering::SeqCst);
        tokio::time::advance(PROOF_BACKOFF_START).await;
        refresh(&mut shared, &identity, &rx, &lightning, &None).await;
        assert_eq!(rx.frames.lock().unwrap()[2..], [(contact.0, vec![hop(43)])]);
    }
    /// A Lightning info frame sent on connect replaces what the contact holds.
    /// One sent without our proof (no hops) withdrew them: the watcher shares
    /// them again. One that carried the current list needs nothing more.
    #[tokio::test]
    async fn a_frame_sent_elsewhere_is_what_the_contact_now_holds() {
        let identity = NodeIdentity::generate().unwrap().1;
        let wallet = Arc::new(Wallet::default());
        *wallet.hops.lock().unwrap() = vec![hop(42)];
        let lightning: Arc<dyn LightningProvider> = wallet.clone();
        let contact = (NodeId::from_bytes([1; 32]), Instant::now());
        let rx = receiver(contact);
        let mut shared = Shared::default();
        refresh(&mut shared, &identity, &rx, &lightning, &None).await;
        assert_eq!(rx.frames.lock().unwrap().len(), 1);
        shared.elsewhere.record(contact.0, contact.1, vec![]);
        refresh(&mut shared, &identity, &rx, &lightning, &None).await;
        assert_eq!(rx.frames.lock().unwrap()[1..], [(contact.0, vec![hop(42)])]);
        shared.elsewhere.record(contact.0, contact.1, vec![hop(42)]);
        refresh(&mut shared, &identity, &rx, &lightning, &None).await;
        assert_eq!(rx.frames.lock().unwrap().len(), 2, "already holds the current list");
    }
}
