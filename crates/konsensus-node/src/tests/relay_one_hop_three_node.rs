//! One relay hop: a sender whose direct path to a contact is closed reaches it
//! through one relay both of them know.
//!
//! Three real nodes in one process (the parent's test set-up): session handler,
//! message handler with the payment gate, app routes, Noise on loopback, the
//! shared mock ledger. The sender only ever dials the contact through a gate
//! the test shuts, which is what a closed direct path is.

use super::*;
use crate::relay::{InMemoryRelayStore, RelayBindingStore, RelayEngine, RelayPolicy};
use konsensus_api::handlers::messages::RelayClient;
use konsensus_core::lightning_binding::PeerLightningKey;
use konsensus_core::{MessageId, UkmEnvelope};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// The relay takes storage payments of one sat, the smallest Lightning payment.
const RELAY_MSAT: u64 = 1_000;

/// What a dishonest or failing relay does with a deposit it was paid for.
#[derive(Default)]
struct Behaviour {
    /// Never answer (and store nothing).
    silent: AtomicBool,
    holds: AtomicUsize,
}

/// The real in-memory store, able to misbehave.
struct Store {
    inner: InMemoryRelayStore,
    behaviour: Arc<Behaviour>,
}

#[async_trait::async_trait]
impl RelayBindingStore for Store {
    async fn register_binding(&self, binding: crate::relay::RelayBinding, max: usize) -> Result<(), crate::relay::RelayStoreError> {
        self.inner.register_binding(binding, max).await
    }
    async fn get_binding(&self, recipient: &NodeId) -> Option<crate::relay::RelayBinding> {
        self.inner.get_binding(recipient).await
    }
    async fn hold_envelope(
        &self, recipient: &NodeId, id: MessageId, depositor: NodeId, bytes: Vec<u8>, per_depositor: u64, received: u64, expires: u64,
    ) -> Result<u64, crate::relay::RelayStoreError> {
        self.behaviour.holds.fetch_add(1, Ordering::SeqCst);
        if self.behaviour.silent.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        self.inner.hold_envelope(recipient, id, depositor, bytes, per_depositor, received, expires).await
    }
    async fn list_held(&self, recipient: &NodeId, max: usize, now: u64) -> Vec<crate::relay::DrainItem> {
        self.inner.list_held(recipient, max, now).await
    }
    async fn prune_expired(&self, recipient: &NodeId, now: u64) -> Result<usize, crate::relay::RelayStoreError> {
        self.inner.prune_expired(recipient, now).await
    }
    async fn ack_delete(&self, recipient: &NodeId, ids: &[MessageId]) -> Result<usize, crate::relay::RelayStoreError> {
        self.inner.ack_delete(recipient, ids).await
    }
    async fn remove_binding(&self, recipient: &NodeId) -> Result<(), crate::relay::RelayStoreError> {
        self.inner.remove_binding(recipient).await
    }
    async fn binding_count(&self) -> usize {
        self.inner.binding_count().await
    }
}

/// A TCP door in front of the contact: shut, it drops what is connected and
/// refuses the rest.
struct Door {
    addr: SocketAddr,
    open: Arc<watch::Sender<bool>>,
}

impl Door {
    async fn before(upstream: String) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let open = Arc::new(watch::channel(true).0);
        let state = Arc::clone(&open);
        tokio::spawn(async move {
            while let Ok((mut from, _)) = listener.accept().await {
                let (upstream, mut open) = (upstream.clone(), state.subscribe());
                if !*open.borrow_and_update() { continue; }
                tokio::spawn(async move {
                    let Ok(mut to) = tokio::net::TcpStream::connect(upstream).await else { return };
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut from, &mut to) => {}
                        _ = open.wait_for(|open| !open) => {}
                    }
                });
            }
        });
        Self { addr, open }
    }
}

struct Three {
    sender: Node,
    relay: Node,
    friend: Node,
    door: Door,
    engine: Arc<RelayEngine>,
    store: Arc<Store>,
    behaviour: Arc<Behaviour>,
    ledger: tempfile::TempDir,
}

async fn node(identity: Arc<NodeIdentity>, ledger: &Path, name: &str, balance_msat: u64, wallet: Wallet, relay: Option<Arc<RelayEngine>>) -> Node {
    start_node(NodeSpec {
        identity, whitelist: vec![], ledger, name, balance_msat, wallet, peer: None,
        data_dir: None, session_store: None, pricing: None, relay,
    }).await
}

async fn link(from: &Node, to: &Node, addr: &str) {
    from.transport.connect(&to.id, addr).await.unwrap();
    wait_until("connected", LOAD_WAIT, || async {
        from.transport.is_connected(&to.id).await && to.transport.is_connected(&from.id).await
    }).await;
}

fn fresh() -> Arc<NodeIdentity> {
    Arc::new(NodeIdentity::generate().unwrap().1)
}

impl Three {
    /// Sender and friend know each other and the relay, from paid first
    /// contacts on direct connections. `balance`: the sender's, msat.
    async fn met(balance: u64) -> Self {
        let ledger = tempfile::tempdir().unwrap();
        let path = ledger.path().join("ledger.db");
        let behaviour = Arc::new(Behaviour::default());
        let store = Arc::new(Store { inner: InMemoryRelayStore::new(), behaviour: Arc::clone(&behaviour) });
        let engine = Arc::new(RelayEngine::new(Arc::clone(&store) as Arc<dyn RelayBindingStore>, RelayPolicy::inert_default()));
        let sender = node(fresh(), &path, "sender", balance, Wallet::KeysendTo("friend"), None).await;
        let relay = node(fresh(), &path, "relay", 0, Wallet::Plain, Some(Arc::clone(&engine))).await;
        let friend = node(fresh(), &path, "friend", 100_000, Wallet::Plain, None).await;
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        let door = Door::before(friend.addr()).await;
        sender.registry.write().await.add(konsensus_message::PeerEntry {
            node_id: friend.id, addr: door.addr, label: None, auto_connect: false,
        });
        let mut net = Self { sender, relay, friend, door, engine, store, behaviour, ledger };
        link(&net.sender, &net.friend, &net.door.addr.to_string()).await;
        link(&net.sender, &net.relay, &net.relay.addr()).await;
        link(&net.friend, &net.relay, &net.relay.addr()).await;
        let (friend, relay) = (net.friend.id, net.relay.id);
        for (from, to) in [(0, friend), (0, relay), (1, relay)] {
            let from = if from == 0 { &net.sender } else { &net.friend };
            let (status, body) = from.compose(&to, "hello").await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["accepted"], true, "{body}");
        }
        // The friend's feed so far: this first contact and its own to the relay.
        tokio::time::sleep(Duration::from_millis(300)).await;
        while net.friend.delivered.try_recv().is_ok() {}
        // The friend's price table, as its next priced message or announcement
        // brings it.
        let height = konsensus_core::traits::chain::ChainProvider::get_block_height(&konsensus_chain::mock::MockChainProvider::new()).await.unwrap();
        let prices = konsensus_pricing::StaticPricingEngine::new(konsensus_pricing::StaticPricingConfig { chat_msat: CHAT_MSAT, ..Default::default() });
        crate::session_handler::seed_contact_prices(&net.sender.peer_prices, friend, &prices, height).await;
        // As the friend's signed Lightning key arrives on a real wallet.
        let key = net.friend.wallet.get_node_pubkey().await.unwrap();
        net.sender.peer_ln_pubkeys.lock().await.insert(friend, PeerLightningKey::Verified(key));
        net
    }

    /// `met`, the owners named the relay, and the friend registered with it.
    async fn ready(balance: u64) -> Self {
        let net = Self::met(balance).await;
        net.name_relay();
        let (status, body) = net.register(&uuid(1)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["state"], "acked", "{body}");
        net
    }

    fn name_relay(&self) {
        let relay = self.relay.id;
        let _ = self.sender.runtime.relay_client.set(RelayClient::new(relay, [self.friend.id].into()));
        let _ = self.friend.runtime.relay_client.set(RelayClient::new(relay, Default::default()));
    }

    async fn register(&self, id: &str) -> (StatusCode, serde_json::Value) {
        self.friend.post("/api/v1/relay/register", serde_json::json!({"operation_id": id, "max_total_msat": 50_000})).await
    }

    async fn close_direct(&self) {
        self.door.open.send_replace(false);
        wait_until("the direct path is gone", LOAD_WAIT, || async {
            !self.sender.transport.is_connected(&self.friend.id).await && !self.friend.transport.is_connected(&self.sender.id).await
        }).await;
    }

    async fn open_direct(&self) {
        self.door.open.send_replace(true);
        link(&self.sender, &self.friend, &self.door.addr.to_string()).await;
    }

    async fn send(&self, text: &str, id: &str) -> serde_json::Value {
        let (status, body) = self.sender.compose_op(&self.friend.id, text, id).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn operation(&self, id: &str) -> serde_json::Value {
        let request = Request::builder().uri(format!("/api/v1/messages/operations/{id}"))
            .header("authorization", &self.sender.auth).body(Body::empty()).unwrap();
        let response = self.sender.router.clone().oneshot(request).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// What the sender paid since `before`, smallest first.
    async fn paid_since(&self, before: &[u64]) -> Vec<u64> {
        added(before, self.sender.paid_out().await)
    }

    async fn held(&self) -> Vec<Vec<u8>> {
        self.store.inner.list_held(&self.friend.id, 64, 0).await.into_iter().map(|item| item.envelope_bytes).collect()
    }

    fn stop(&self) {
        self.sender.stop();
        self.relay.stop();
        self.friend.stop();
    }
}

/// The payments in `after` that are not in `before`, smallest first. The ledger
/// dates payments by the second, so their order says nothing.
fn added(before: &[u64], mut after: Vec<u64>) -> Vec<u64> {
    for paid in before {
        let at = after.iter().position(|p| p == paid).expect("payments are never taken back");
        after.swap_remove(at);
    }
    after.sort_unstable();
    after
}

fn uuid(n: u8) -> String {
    format!("00000000-0000-4000-8000-0000000000{n:02x}")
}

const RICH: u64 = 1_000_000;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_direct_path_uses_and_pays_no_relay() {
    let mut net = Three::ready(RICH).await;
    let before = net.sender.paid_out().await;
    let body = net.send("direct", &uuid(2)).await;
    assert_eq!((&body["accepted"], &body["state"]), (&true.into(), &"acked".into()), "{body}");
    assert!(body.get("relay").is_none(), "{body}");
    net.friend.delivered_once("direct").await;
    assert_eq!(net.paid_since(&before).await, vec![CHAT_MSAT]);
    assert_eq!(net.behaviour.holds.load(Ordering::SeqCst), 0);
    net.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_path_that_answers_one_attempt_uses_no_relay() {
    let net = Three::ready(RICH).await;
    net.close_direct().await;
    net.door.open.send_replace(true);
    let before = net.sender.paid_out().await;
    let body = net.send("back again", &uuid(2)).await;
    assert!(body.get("relay").is_none(), "{body}");
    assert_eq!(net.behaviour.holds.load(Ordering::SeqCst), 0);
    assert!(net.paid_since(&before).await.iter().all(|paid| *paid == CHAT_MSAT), "message, and admission of the new link");
    net.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_direct_path_delivers_once_through_the_relay_and_pays_once() {
    let mut net = Three::ready(RICH).await;
    net.close_direct().await;
    let before = net.sender.paid_out().await;
    let received = net.friend.received_in().await;
    let text = "meet me at the usual place";
    let body = net.send(text, &uuid(2)).await;
    net.friend.delivered_once(text).await;

    // Paid, never "accepted": the relay's word is not the friend's receipt.
    assert_eq!(body["state"], "paid", "{body}");
    assert_eq!((&body["accepted"], &body["delivered"]), (&false.into(), &false.into()), "{body}");
    assert_eq!(body["relay"], serde_json::json!({"node": net.relay.id.to_hex(), "state": "held", "paid_msat": RELAY_MSAT}));
    assert_eq!(net.paid_since(&before).await, vec![RELAY_MSAT, CHAT_MSAT], "the relay once, the friend once");
    assert_eq!(added(&received, net.friend.received_in().await), vec![CHAT_MSAT]);

    // What the relay holds is sealed: the text is in none of it, and the relay
    // has no session that opens it.
    let held = net.held().await;
    assert_eq!(held.len(), 1);
    assert!(!held[0].windows(text.len()).any(|w| w == text.as_bytes()));
    let sealed: UkmEnvelope = serde_json::from_slice(&held[0]).unwrap();
    assert!(!sealed.ciphertext.windows(text.len()).any(|w| w == text.as_bytes()));
    let ratchet = konsensus_crypto::ratchet_message_from_bytes(&sealed.ciphertext).unwrap();
    assert!(net.relay.sessions.decrypt(&net.sender.id, &ratchet).await.is_err());
    assert!(net.relay.storage.get_message(&sealed.id).await.unwrap().is_none());

    // The same request again pays nothing and shows nothing twice.
    let again = net.send(text, &uuid(2)).await;
    assert_eq!(again["message_id"], body["message_id"]);
    assert_eq!(net.operation(&uuid(2)).await["relay"]["state"], "held");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(net.friend.delivered.try_recv().is_err(), "shown twice");
    assert_eq!(net.paid_since(&before).await, vec![RELAY_MSAT, CHAT_MSAT]);

    // Direct again: the friend's own receipt ends it, for free (the link's new
    // admission aside), and it still shows once.
    net.open_direct().await;
    let (status, hello) = net.sender.compose_op(&net.friend.id, "direct again", &uuid(3)).await;
    assert_eq!(status, StatusCode::OK, "{hello}");
    net.friend.delivered_once("direct again").await;
    let after = net.sender.paid_out().await.len();
    let done = net.send(text, &uuid(2)).await;
    assert_eq!((&done["state"], &done["accepted"]), (&"acked".into(), &true.into()), "{done}");
    assert_eq!(net.sender.paid_out().await.len(), after);
    assert!(net.friend.delivered.try_recv().is_err(), "shown twice");
    net.stop();
}

/// The relay takes the money, says it holds the message and gives it to nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_lies_about_delivery_never_makes_it_delivered() {
    let mut net = Three::ready(RICH).await;
    net.close_direct().await;
    net.friend.transport.disconnect(&net.relay.id).await.unwrap();
    net.friend.transport.shutdown();
    let before = net.sender.paid_out().await;
    let body = net.send("withheld", &uuid(2)).await;
    assert_eq!((&body["state"], &body["accepted"]), (&"paid".into(), &false.into()), "{body}");
    assert_eq!(body["relay"]["state"], "held", "the relay's claim, named as such");
    // The relay also forges the friend's receipt for the message itself.
    let id = MessageId::from_hex(body["message_id"].as_str().unwrap()).unwrap();
    net.relay.transport.send_frame(&net.sender.id, &Frame::MessageAck { id, duplicate: false, paid_until_ms: None }).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let later = net.operation(&uuid(2)).await;
    assert_eq!((&later["state"], &later["accepted"]), (&"paid".into(), &false.into()), "{later}");
    assert!(net.friend.delivered.try_recv().is_err());
    assert_eq!(net.paid_since(&before).await, vec![RELAY_MSAT, CHAT_MSAT]);
    net.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_relay_leaves_it_paid_once_and_unconfirmed() {
    let mut net = Three::ready(RICH).await;
    net.close_direct().await;
    net.behaviour.silent.store(true, Ordering::SeqCst);
    let before = net.sender.paid_out().await;
    for _ in 0..3 {
        let body = net.send("into the void", &uuid(2)).await;
        assert_eq!((&body["state"], &body["accepted"]), (&"paid".into(), &false.into()), "{body}");
        assert_eq!(body["relay"]["state"], "unconfirmed", "{body}");
    }
    assert_eq!(net.paid_since(&before).await, vec![RELAY_MSAT, CHAT_MSAT]);
    // The direct path ends it: delivered once, nothing more for this message.
    net.open_direct().await;
    let (_, body) = net.sender.compose_op(&net.friend.id, "first direct", &uuid(3)).await;
    assert_eq!(body["accepted"], true, "{body}");
    net.friend.delivered_once("first direct").await;
    let after = net.sender.paid_out().await.len();
    let done = net.send("into the void", &uuid(2)).await;
    assert_eq!(done["state"], "acked", "{done}");
    net.friend.delivered_once("into the void").await;
    assert_eq!(net.sender.paid_out().await.len(), after);
    net.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_repeats_a_message_shows_it_once() {
    let mut net = Three::ready(RICH).await;
    net.close_direct().await;
    net.send("only once", &uuid(2)).await;
    net.friend.delivered_once("only once").await;
    let received = net.friend.received_in().await;
    let sealed: UkmEnvelope = serde_json::from_slice(&net.held().await[0]).unwrap();
    for _ in 0..5 {
        net.relay.transport.send_frame(&net.friend.id, &Frame::Message(Box::new(sealed.clone()))).await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(net.friend.delivered.try_recv().is_err(), "shown twice");
    assert_eq!(net.friend.received_in().await, received);
    // A relay cannot change it either.
    let mut forged = sealed.clone();
    forged.timestamp += 1;
    net.relay.transport.send_frame(&net.friend.id, &Frame::Message(Box::new(forged))).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(net.friend.delivered.try_recv().is_err());
    net.stop();
}

/// The relay stops after taking the payment and before storing anything, then
/// comes back with its bindings.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_restarts_midway_delivers_once_for_one_payment() {
    let mut net = Three::ready(RICH).await;
    net.close_direct().await;
    net.behaviour.silent.store(true, Ordering::SeqCst);
    let before = net.sender.paid_out().await;
    let body = net.send("across a restart", &uuid(2)).await;
    assert_eq!(body["relay"]["state"], "unconfirmed", "{body}");

    net.relay.stop();
    net.behaviour.silent.store(false, Ordering::SeqCst);
    let relay = node(Arc::clone(&net.relay.identity), &net.ledger.path().join("ledger.db"), "relay", 0, Wallet::Plain, Some(Arc::clone(&net.engine))).await;
    net.relay = relay;
    wait_until("the old relay is gone", LOAD_WAIT, || async {
        !net.sender.transport.is_connected(&net.relay.id).await && !net.friend.transport.is_connected(&net.relay.id).await
    }).await;
    link(&net.friend, &net.relay, &net.relay.addr()).await;
    link(&net.sender, &net.relay, &net.relay.addr()).await;
    // The restarted relay admits the new connection when its own first act is
    // paid; the deposit carries that payment already.
    let body = net.send("across a restart", &uuid(2)).await;
    assert_eq!((&body["state"], &body["accepted"]), (&"paid".into(), &false.into()), "{body}");
    net.friend.delivered_once("across a restart").await;
    assert_eq!(net.paid_since(&before).await, vec![RELAY_MSAT, CHAT_MSAT]);
    net.stop();
}

/// A refusal costs the relay's price once. It stays a refusal: the relay's
/// duplicate answer to a resend is never read as "it has the message".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_the_friend_never_registered_with_refuses_once() {
    let net = Three::met(RICH).await;
    net.name_relay();
    net.close_direct().await;
    let before = net.sender.paid_out().await;
    for _ in 0..2 {
        let body = net.send("no binding", &uuid(2)).await;
        assert_eq!((&body["state"], &body["accepted"]), (&"paid".into(), &false.into()), "{body}");
        assert_eq!(body["relay"]["state"], "refused", "{body}");
    }
    assert_eq!(net.paid_since(&before).await, vec![RELAY_MSAT, CHAT_MSAT]);
    net.stop();
}

/// The sender could pay the friend but not the relay: the retry pays only the
/// relay, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deposit_that_could_not_be_paid_is_paid_once_by_the_retry() {
    // Two first contacts (admission and message each), then one message.
    let mut net = Three::ready(5 * CHAT_MSAT + RELAY_MSAT / 2).await;
    net.close_direct().await;
    let before = net.sender.paid_out().await;
    let body = net.send("short of money", &uuid(2)).await;
    assert_eq!((&body["state"], &body["relay"]["state"]), (&"paid".into(), &"not_sent".into()), "{body}");
    assert_eq!(net.paid_since(&before).await, vec![CHAT_MSAT]);

    let invoice = net.sender.wallet.create_invoice(10_000, "top up", 60).await.unwrap();
    net.friend.wallet.pay_invoice(&invoice.bolt11).await.unwrap();
    let body = net.send("short of money", &uuid(2)).await;
    assert_eq!(body["relay"]["state"], "held", "{body}");
    net.friend.delivered_once("short of money").await;
    assert_eq!(net.paid_since(&before).await, vec![RELAY_MSAT, CHAT_MSAT]);
    net.stop();
}

/// Everything that can be known beforehand refuses before any payment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_can_be_known_first_refuses_unpaid() {
    let net = Three::ready(RICH).await;
    net.close_direct().await;
    let before = net.sender.paid_out().await;
    let friend = net.friend.id;

    // The cap covers the message but not the message and the relay.
    let (status, body) = net.sender.compose_op_capped(&friend, "too dear", &uuid(3), CHAT_MSAT, 0).await;
    assert_eq!((status, &body["code"]), (StatusCode::CONFLICT, &"price_cap_exceeded".into()), "{body}");
    // No total was agreed.
    let (status, body) = net.sender.post("/api/v1/messages/compose", serde_json::json!({
        "recipient": friend.to_hex(), "kind": 0, "plaintext": "no cap", "operation_id": uuid(4)})).await;
    assert_eq!((status, &body["reason"]), (StatusCode::CONFLICT, &"total_cap_required".into()), "{body}");
    // Too long.
    let (status, body) = net.sender.compose_op(&friend, &"x".repeat(17 * 1024), &uuid(5)).await;
    assert_eq!((status, &body["reason"]), (StatusCode::BAD_REQUEST, &"relay_message_too_long".into()), "{body}");
    // The friend's Lightning key is not known.
    let key = net.sender.peer_ln_pubkeys.lock().await.remove(&friend).unwrap();
    let (status, body) = net.sender.compose_op(&friend, "no key", &uuid(6)).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    net.sender.peer_ln_pubkeys.lock().await.insert(friend, key);
    // The relay is not there.
    net.relay.stop();
    wait_until("the relay is gone", LOAD_WAIT, || async { !net.sender.transport.is_connected(&net.relay.id).await }).await;
    let (status, body) = net.sender.compose_op(&friend, "no relay", &uuid(7)).await;
    assert_eq!((status, &body["reason"]), (StatusCode::BAD_REQUEST, &"relay_unavailable".into()), "{body}");
    assert_eq!(body["paid"], false, "{body}");

    assert_eq!(net.paid_since(&before).await, Vec::<u64>::new());
    assert_eq!(net.behaviour.holds.load(Ordering::SeqCst), 0);
    net.stop();
}

/// Off by default, and only for the contacts the owner named.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_the_owners_setting_nothing_goes_through_a_relay() {
    let net = Three::met(RICH).await;
    let (status, body) = net.register(&uuid(1)).await;
    assert_eq!((status, &body["reason"]), (StatusCode::BAD_REQUEST, &"relay_not_configured".into()), "{body}");
    net.close_direct().await;
    let before = net.sender.paid_out().await;
    let (status, _) = net.sender.compose_op(&net.friend.id, "off", &uuid(2)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let _ = net.sender.runtime.relay_client.set(RelayClient::new(net.relay.id, Default::default()));
    let (status, _) = net.sender.compose_op(&net.friend.id, "not named", &uuid(3)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(net.paid_since(&before).await, Vec::<u64>::new());
    net.stop();
}

/// Registering is one paid act; a repeat of the request pays nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registering_pays_once_and_only_within_its_cap() {
    let net = Three::met(RICH).await;
    net.name_relay();
    let before = net.friend.paid_out().await;
    let (status, body) = net.friend.post("/api/v1/relay/register", serde_json::json!({"operation_id": uuid(1), "max_total_msat": 1})).await;
    assert_eq!((status, &body["code"]), (StatusCode::CONFLICT, &"price_cap_exceeded".into()), "{body}");
    for _ in 0..2 {
        let (status, body) = net.register(&uuid(1)).await;
        assert_eq!((status, &body["state"]), (StatusCode::OK, &"acked".into()), "{body}");
    }
    assert_eq!(added(&before, net.friend.paid_out().await), vec![RELAY_MSAT]);
    assert_eq!(net.store.inner.binding_count().await, 1);
    net.stop();
}
