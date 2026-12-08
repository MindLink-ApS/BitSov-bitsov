//! One store-and-forward relay over the private four-node payment line.
use super::*;
use crate::relay::store::{RelayBinding, RelayStoreError};
use crate::relay::{DrainItem, InMemoryRelayStore, RelayBindingStore};
use axum::http::StatusCode;
use konsensus_api::handlers::messages::relay_control;
use konsensus_core::{
    kind, lightning_binding,
    relay_client::{BindingStatus, RelayPointer},
    traits::transport::MessageTransport,
    MessageId, NodeId,
};
use konsensus_message::wire::Frame;

#[derive(Default)]
struct ServedStore {
    inner: InMemoryRelayStore,
    served: std::sync::Mutex<Option<BindingStatus>>,
}
#[async_trait::async_trait]
impl RelayBindingStore for ServedStore {
    async fn register_binding(
        &self,
        binding: RelayBinding,
        max: usize,
    ) -> Result<(), RelayStoreError> {
        self.inner.register_binding(binding, max).await
    }
    async fn get_binding(&self, peer: &NodeId) -> Option<RelayBinding> {
        self.inner.get_binding(peer).await
    }
    #[allow(clippy::too_many_arguments)]
    async fn hold_envelope(
        &self,
        peer: &NodeId,
        id: MessageId,
        depositor: NodeId,
        bytes: Vec<u8>,
        cap: u64,
        now: u64,
        until: u64,
    ) -> Result<u64, RelayStoreError> {
        self.inner
            .hold_envelope(peer, id, depositor, bytes, cap, now, until)
            .await
    }
    async fn list_held(&self, peer: &NodeId, max: usize, now: u64) -> Vec<DrainItem> {
        self.inner.list_held(peer, max, now).await
    }
    async fn prune_expired(&self, peer: &NodeId, now: u64) -> Result<usize, RelayStoreError> {
        self.inner.prune_expired(peer, now).await
    }
    async fn ack_delete(&self, peer: &NodeId, ids: &[MessageId]) -> Result<usize, RelayStoreError> {
        self.inner.ack_delete(peer, ids).await
    }
    async fn remove_binding(&self, peer: &NodeId) -> Result<(), RelayStoreError> {
        self.inner.remove_binding(peer).await
    }
    async fn binding_count(&self) -> usize {
        self.inner.binding_count().await
    }
    async fn put_status(&self, status: &BindingStatus) -> Result<(), RelayStoreError> {
        self.inner.put_status(status).await
    }
    async fn get_status(&self, peer: &NodeId) -> Option<BindingStatus> {
        let override_status = self.served.lock().unwrap().clone();
        if override_status
            .as_ref()
            .is_some_and(|s| s.recipient == *peer)
        {
            override_status
        } else {
            self.inner.get_status(peer).await
        }
    }
}

fn now() -> u64 {
    konsensus_api::calls::now_ms() / 1000
}
async fn control(
    app: &app::App,
    relay: NodeId,
    kind: u16,
    body: Value,
) -> Result<konsensus_core::relay_client::RelayReply, konsensus_api::error::ApiError> {
    let price = app
        .state
        .peer_prices
        .get_discounted_peer_price(&relay, kind)
        .await
        .unwrap_or(1000)
        .max(1000);
    relay_control(
        &app.state,
        relay,
        kind,
        serde_json::to_vec(&body).unwrap(),
        price,
        Some(20_000),
        format!("relay-line:{}", uuid::Uuid::new_v4()),
    )
    .await
}
async fn drain(
    app: &app::App,
    pointer: &RelayPointer,
    ttl: u32,
) -> konsensus_core::relay_client::RelayReply {
    let status = BindingStatus::sign(&app.state.identity, pointer, ttl, 1_000_000, 0, now());
    control(
        app,
        pointer.relay,
        kind::KIND_RELAY_DRAIN,
        json!({"max":64,"status":status}),
    )
    .await
    .unwrap()
}
async fn compose(app: &app::App, d: NodeId, held: bool, text: &str) -> (StatusCode, Value) {
    app.post("/api/v1/messages/compose",json!({"operation_id":uuid::Uuid::new_v4().to_string(),"recipient":d.to_hex(),"kind":0,"plaintext":text,"max_total_msat":100_000,"max_routing_fee_msat":20_000,"wait_ack_ms":0,"deliver_when_reachable":held}),true).await
}
async fn register(d: &app::App, pointer: &RelayPointer, ttl: u32) {
    d.state.storage.init_relay_client().await.unwrap();
    d.state.session_manager.relay_client.with_state(|s| {
        s.enabled = true;
        s.open_binding(pointer.clone(), ttl);
        if let Some(b) = &mut s.own {
            b.quota_bytes = 1_000_000;
        }
    });
    let status = BindingStatus::sign(&d.state.identity, pointer, ttl, 1_000_000, 0, now());
    control(d,pointer.relay,kind::KIND_RELAY_REGISTER,json!({"binding_id":pointer.binding_id,"quota_bytes":1_000_000,"ttl_max_secs":ttl,"depositor_whitelist_root":vec![0u8;32],"created_at":now(),"status":status})).await.unwrap();
    d.state
        .session_manager
        .relay_client
        .with_state(|s| s.own.as_mut().unwrap().registered = true);
}

pub(super) async fn run() {
    let store = Arc::new(ServedStore::default());
    let chain = infra::Chain::start().await;
    let dirs = [(); 4].map(|_| tempfile::tempdir().unwrap());
    let mut wallets = Vec::new();
    let mut addresses = Vec::new();
    for dir in &dirs {
        let mut config = infra::lightning_config(dir.path(), &chain.url);
        config.forward_to_private_channels = true;
        addresses.push(config.listening_address.clone().unwrap());
        let wallet = Arc::new(
            LdkProvider::new(config)
                .await
                .unwrap()
                .with_routing_fee_policy(routed_fee_policy()),
        );
        chain.fund(wallet.node()).await;
        wallets.push(wallet);
    }
    let nodes: Vec<_> = wallets.iter().map(|w| w.node()).collect();
    for i in 0..3 {
        wallets[i]
            .open_channel(
                &nodes[i + 1].node_id().to_string(),
                &addresses[i + 1],
                1_000_000,
                false,
                None,
            )
            .await
            .unwrap();
        chain.confirm_channel(nodes[i], nodes[i + 1], &nodes).await;
    }
    // Reverse liquidity for contact-setup replies, settled one private leg at
    // a time. These fixture transfers precede every measured payment count.
    for i in 0..3 {
        let invoice = wallets[i + 1]
            .create_invoice(100_000_000, "contact fixture liquidity", 600)
            .await
            .unwrap();
        wallets[i].pay_invoice(&invoice.bolt11).await.unwrap();
        settle(&wallets[i], &invoice.payment_hash).await;
    }
    assert_eq!(
        nodes
            .iter()
            .map(|n| n.list_channels().len())
            .collect::<Vec<_>>(),
        vec![1, 2, 2, 1]
    );
    assert!(nodes.iter().all(|n| n
        .list_channels()
        .iter()
        .all(|c| !c.is_announced && c.is_usable)));
    let mut apps = Vec::new();
    for i in 0..4 {
        apps.push(
            app::App::start_relay(
                dirs[i].path(),
                &chain,
                wallets[i].clone(),
                (i == 1).then(|| store.clone() as Arc<dyn RelayBindingStore>),
                (i == 3).then_some(15_000),
            )
            .await,
        );
    }
    // Owner admission starts transport supervision, even with auto_connect off.
    // Each registering connection must observe that admission. The measured
    // path uses only privileged, mutually settled contacts below.
    for i in 0..4 {
        for j in 0..4 {
            if i == j {
                continue;
            }
            let (status, body) = apps[i].post("/api/v1/peers", json!({
                "node_id": apps[j].state.identity.node_id().to_hex(),
                "addr": apps[j].transport.listen_addr().unwrap().to_string(), "auto_connect": false,
            }), true).await;
            assert_eq!(status, StatusCode::OK, "contact setup: {body}");
        }
    }
    for i in 0..4 {
        for j in i + 1..4 {
            apps[i]
                .transport
                .connect(
                    apps[j].state.identity.node_id(),
                    &apps[j].transport.listen_addr().unwrap().to_string(),
                )
                .await
                .unwrap();
        }
    }
    let mut missing = Vec::new();
    let ready = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            missing.clear();
            for (i, app) in apps.iter().enumerate() {
                let privileged = app.transport.connected_privileged_peers().await;
                for (j, other) in apps.iter().enumerate() {
                    if i == j {
                        continue;
                    }
                    let peer = other.state.identity.node_id();
                    if !privileged.contains(peer) {
                        missing.push(format!("{i}->{j}: privileged connection"));
                    }
                    if app.state.proven_ln_key(peer).await != Some(nodes[j].node_id().to_string()) {
                        missing.push(format!("{i}->{j}: proven Lightning key"));
                    }
                }
            }
            if missing.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(
        ready.is_ok(),
        "timeout: all four nodes exchange proven Lightning keys; missing pairs (nodes 0..3): {missing:?}"
    );
    // Settle every directed contact on the real messaging path before taking
    // the baseline. This also waits for each pair's E2EE session and hop share.
    for i in 0..4 {
        for j in i + 1..4 {
            if j - i == 3 {
                let d = *apps[j].state.identity.node_id();
                // Three private hops need an E2EE session before first-contact admission can dispatch.
                wait("three-hop contact E2EE session", || async {
                    apps[i].state.session_manager.has_session(&d).await
                })
                .await;
            }
            let (left, right) = apps.split_at_mut(j);
            // The first message to a new contact is a paid first contact:
            // the owner confirms it once, at the quoted total.
            let peer = right[0].state.identity.node_id().to_hex();
            // The target rate-limits admission quotes (one per 10 s): retry.
            let (status, quote) = loop {
                let answer = left[i]
                    .post(
                        "/api/v1/messages/first-contact/quote",
                        json!({"recipient": peer}),
                        false,
                    )
                    .await;
                if answer.0 != StatusCode::TOO_MANY_REQUESTS {
                    break answer;
                }
                tokio::time::sleep(Duration::from_secs(11)).await;
            };
            assert_eq!(
                status,
                StatusCode::OK,
                "first-contact quote {i}->{j}: {quote}"
            );
            let grant = left[i].service.grant_view_for(&left[i].client).unwrap();
            let (status, body) = left[i]
                .post(
                    "/api/v1/pair/first-contact-grant",
                    json!({
                        "client_id": left[i].client, "grant_op_id": grant.op_id, "recipient": peer,
                        "max_total_msat": quote["total_msat"], "contact_budget_msat": 100_000
                    }),
                    true,
                )
                .await;
            assert_eq!(
                status,
                StatusCode::OK,
                "first-contact grant {i}->{j}: {body}"
            );
            left[i]
                .compose(&mut right[0], "settled contact fixture")
                .await;
            right[0]
                .compose(&mut left[i], "settled contact fixture reply")
                .await;
        }
    }
    let a = *apps[0].state.identity.node_id();
    let b = *apps[1].state.identity.node_id();
    let d = *apps[3].state.identity.node_id();
    apps[0]
        .state
        .session_manager
        .relay_client
        .with_state(|s| s.enabled = true);
    apps[3]
        .state
        .session_manager
        .relay_client
        .with_state(|s| s.enabled = true);
    let pointer = RelayPointer::sign(&apps[3].state.identity, b, rand::random());
    let d_key = nodes[3].node_id().to_string();
    let announcement = Frame::LightningInfo {
        ln_pubkey: d_key.clone(),
        ln_addr: None,
        identity_sig: lightning_binding::sign(&apps[3].state.identity, &d_key).unwrap(),
        ln_key_sig: wallets[3]
            .sign_message(&konsensus_lightning::key_proof::signable_bytes(&d, &d_key).unwrap())
            .await
            .unwrap(),
        route_hops: wallets[3].inbound_route_hops().await,
        relay_pointer: Some(pointer.clone()),
    };
    apps[3]
        .transport
        .send_frame(&a, &announcement)
        .await
        .unwrap();
    wait(
        "recipient relay pointer learned on the settled session",
        || async {
            apps[0]
                .state
                .session_manager
                .relay_client
                .with_state(|s| s.pointers.get(&d) == Some(&pointer))
        },
    )
    .await;
    // Leave precisely the two application transport edges used by the relay.
    for i in 0..4 {
        for j in i + 1..4 {
            if (i, j) == (0, 1) || (i, j) == (1, 3) {
                continue;
            }
            let left = *apps[i].state.identity.node_id();
            let right = *apps[j].state.identity.node_id();
            apps[i].transport.remove_from_whitelist(&right).await;
            apps[j].transport.remove_from_whitelist(&left).await;
            let _ = apps[i].transport.disconnect(&right).await;
            let _ = apps[j].transport.disconnect(&left).await;
            for (from, to) in [(i, j), (j, i)] {
                let mut registry = apps[from].state.peer_registry.write().await;
                let mut contact = registry
                    .get(apps[to].state.identity.node_id())
                    .unwrap()
                    .clone();
                contact.addr = "127.0.0.1:1".parse().unwrap();
                registry.add(contact);
            }
        }
    }
    wait("direct application transport cut", || async {
        !apps[0].transport.is_connected(&d).await && !apps[3].transport.is_connected(&a).await
    })
    .await;
    assert!(apps[0].transport.connect(&d, "127.0.0.1:1").await.is_err());
    assert_eq!(apps[0].transport.connected_peers().await, vec![b]);
    assert_eq!(apps[3].transport.connected_peers().await, vec![b]);
    register(&apps[3], &pointer, 3600).await;
    let registration_at = tokio::time::Instant::now();
    assert_eq!(drain(&apps[3], &pointer, 3600).await.item_count, Some(0));

    let before = settled_outgoing(&wallets[0]).await.len();
    apps[0]
        .state
        .session_manager
        .relay_client
        .with_state(|s| s.enabled = false);
    let (http, body) = compose(&apps[0], d, false, "flag disabled").await;
    assert!(!http.is_success(), "{body}");
    assert_eq!(settled_outgoing(&wallets[0]).await.len(), before);
    apps[0].state.storage.init_relay_client().await.unwrap();
    apps[0].state.session_manager.relay_client.with_state(|s| {
        s.enabled = true;
        s.pointers.remove(&d);
    });
    let (http, body) = compose(&apps[0], d, false, "pointer withdrawn").await;
    assert!(!http.is_success(), "{body}");
    assert_eq!(settled_outgoing(&wallets[0]).await.len(), before);
    apps[0].state.session_manager.relay_client.with_state(|s| {
        s.pointers.insert(d, pointer.clone());
    });
    let incoming_before = wallets[3]
        .list_payments(1000)
        .await
        .unwrap()
        .into_iter()
        .filter(|p| p.direction == PaymentDirection::Incoming)
        .count();
    for forged in [false, true] {
        let mut status = BindingStatus::sign(
            &apps[3].state.identity,
            &pointer,
            3600,
            1_000_000,
            0,
            if forged { now() } else { now() - 1801 },
        );
        if forged {
            status.signature[0] ^= 1;
        }
        *store.served.lock().unwrap() = Some(status);
        let (http, body) = compose(
            &apps[0],
            d,
            false,
            if forged {
                "bad signature"
            } else {
                "stale status"
            },
        )
        .await;
        assert!(!http.is_success(), "{body}");
        assert_eq!(
            wallets[3]
                .list_payments(1000)
                .await
                .unwrap()
                .into_iter()
                .filter(|p| p.direction == PaymentDirection::Incoming)
                .count(),
            incoming_before
        );
        assert_eq!(store.get_binding(&d).await.unwrap().held_bytes, 0);
    }
    *store.served.lock().unwrap() = None;
    let before = settled_outgoing(&wallets[0]).await.len();
    let (http, body) = compose(&apps[0], d, true, "sender held takes priority").await;
    assert!(http.is_success(), "{body}");
    assert_eq!(body["state"], "held");
    assert_eq!(settled_outgoing(&wallets[0]).await.len(), before);
    assert_eq!(store.get_binding(&d).await.unwrap().held_bytes, 0);

    let outbound = || {
        (0..3)
            .map(|i| {
                nodes[i]
                    .list_channels()
                    .iter()
                    .find(|c| c.counterparty_node_id == nodes[i + 1].node_id())
                    .unwrap()
                    .outbound_capacity_msat
            })
            .collect::<Vec<_>>()
    };
    let mut previous = outbound();
    let mut stable = std::time::Instant::now();
    wait("relay fixture channel balances stable", || {
        let current = outbound();
        if current != previous {
            previous = current;
            stable = std::time::Instant::now();
        }
        let ready = stable.elapsed() >= Duration::from_secs(1);
        async move { ready }
    })
    .await;
    let line_before = outbound();
    let outgoing_before = settled_outgoing(&wallets[0]).await.len();
    let price_height = apps[0].state.chain.get_block_height().await;
    eprintln!("relay compose A price height: {price_height:?}");
    for (name, peer) in [("B", b), ("D", d)] {
        match apps[0].state.peer_prices.get_peer_entry(&peer).await {
            Some(entry) => eprintln!(
                "relay compose A peer_prices[{name}] peer={peer} block_height={} valid_blocks={} received_age_ms={} trust_discount={} prices={:?} chat={:?} status={:?} deposit={:?} stale={:?}",
                entry.block_height,
                entry.valid_blocks,
                entry.received_at.elapsed().as_millis(),
                entry.trust_discount,
                entry.prices,
                entry.get_discounted_price_for_kind(kind::KIND_CHAT),
                entry.get_discounted_price_for_kind(kind::KIND_RELAY_STATUS),
                entry.get_discounted_price_for_kind(kind::KIND_RELAY_DEPOSIT),
                price_height.as_ref().ok().map(|height| entry.is_stale(*height, Duration::from_secs(3600))),
            ),
            None => eprintln!("relay compose A peer_prices[{name}] peer={peer}: MISSING"),
        }
    }
    let (http, receipt) = compose(&apps[0], d, false, "sealed message over one relay").await;
    assert!(http.is_success(), "{receipt}");
    assert_eq!(receipt["state"], "deposited");
    assert_eq!(receipt["delivered"], false);
    assert_eq!(receipt["accepted"], false);
    assert!(!apps[0].transport.is_connected(&d).await);
    assert_eq!(
        settled_outgoing(&wallets[0]).await.len(),
        outgoing_before + 3
    );
    let message = MessageId::from_hex(receipt["message_id"].as_str().unwrap()).unwrap();
    let hash = receipt["payment_hash"].as_str().unwrap();
    settle(&wallets[0], hash).await;
    settle(&wallets[3], hash).await;
    let operation = receipt["operation_id"].as_str().unwrap();
    for (suffix, kind) in [
        ("relay-status", kind::KIND_RELAY_STATUS),
        ("relay-deposit:0", kind::KIND_RELAY_DEPOSIT),
    ] {
        let child = apps[0]
            .state
            .storage
            .get_outbox_operation(&format!("{operation}:{suffix}"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(child.kind, i64::from(kind));
        assert!(child.settled_msat > 0);
    }
    assert_eq!(
        wallets[3]
            .list_payments(1000)
            .await
            .unwrap()
            .into_iter()
            .filter(|p| p.payment_hash == hash
                && p.direction == PaymentDirection::Incoming
                && p.status == PaymentStatus::Settled)
            .count(),
        1
    );
    let d_payment = wallets[0].get_payment_status(hash).await.unwrap();
    let status_payment = apps[0]
        .state
        .storage
        .get_outbox_operation(&format!("{operation}:relay-status"))
        .await
        .unwrap()
        .unwrap();
    let deposit_payment = apps[0]
        .state
        .storage
        .get_outbox_operation(&format!("{operation}:relay-deposit:0"))
        .await
        .unwrap()
        .unwrap();
    let c_fee = hop_fee(
        hop_policy(nodes[3], nodes[2]).unwrap(),
        d_payment.amount_msat,
    );
    let b_fee = hop_fee(
        hop_policy(nodes[2], nodes[1]).unwrap(),
        d_payment.amount_msat + c_fee,
    );
    let expected = vec![
        d_payment.amount_msat
            + b_fee
            + c_fee
            + status_payment.settled_msat as u64
            + deposit_payment.settled_msat as u64,
        d_payment.amount_msat + c_fee,
        d_payment.amount_msat,
    ];
    wait(
        "relay message settles across all three private payment channels",
        || async {
            line_before
                .iter()
                .zip(outbound())
                .map(|(before, after)| before.saturating_sub(after))
                .collect::<Vec<_>>()
                == expected
        },
    )
    .await;
    assert_eq!(d_payment.fee_msat, Some(b_fee + c_fee));
    let held = store.list_held(&d, 64, now()).await;
    assert_eq!(held.len(), 1);
    let original = held[0].envelope_bytes.clone();
    // D's test gate uses fifteen seconds instead of five minutes. Its relay
    // path must still accept this message within the signed binding TTL.
    tokio::time::sleep(Duration::from_secs(16)).await;
    let old = konsensus_message::wire::envelope_from_bytes(&original).unwrap();
    apps[1]
        .transport
        .send_frame(&d, &Frame::Message(Box::new(old.clone())))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        apps[3]
            .state
            .storage
            .get_message(&message)
            .await
            .unwrap()
            .is_none(),
        "unsolicited old envelope refused"
    );
    assert_eq!(drain(&apps[3], &pointer, 3600).await.item_count, Some(1));
    let received = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let received = apps[3].received.recv().await.unwrap();
            if received.envelope.id == message {
                break received;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(
        received.plaintext.as_deref(),
        Some("sealed message over one relay")
    );
    assert_eq!(received.envelope.id, message);
    assert_eq!(
        super::relay_provenance().lock().unwrap().get(&(d, message)),
        Some(&b),
        "delivered envelope must arrive over B's authenticated relay hop"
    );
    wait("recipient accepted relay id", || async {
        apps[3]
            .state
            .session_manager
            .relay_client
            .with_state(|s| s.accepted.contains(&message))
    })
    .await;
    control(
        &apps[3],
        b,
        kind::KIND_RELAY_ACK,
        json!({"message_ids":[message]}),
    )
    .await
    .unwrap();
    assert_eq!(store.get_binding(&d).await.unwrap().held_bytes, 0);
    assert_eq!(drain(&apps[3], &pointer, 3600).await.item_count, Some(0));
    let duplicate=control(&apps[0],b,kind::KIND_RELAY_DEPOSIT,json!({"binding_recipient":d.as_bytes(),"inner_envelope_bytes":original,"inner_kind":0,"ttl_secs":3600})).await;
    assert!(duplicate.unwrap_err().to_string().contains("Duplicate"));
    assert_eq!(
        apps[0]
            .state
            .storage
            .get_outbox_operation(operation)
            .await
            .unwrap()
            .unwrap()
            .state,
        "deposited"
    );

    // A short-lived binding uses only the explicit test policy override.
    tokio::time::sleep_until(registration_at + Duration::from_secs(31)).await;
    store.remove_binding(&d).await.unwrap();
    let short = RelayPointer::sign(&apps[3].state.identity, b, rand::random());
    register(&apps[3], &short, 5).await;
    apps[0].state.session_manager.relay_client.with_state(|s| {
        s.pointers.insert(d, short.clone());
        s.test_min_ttl_secs = Some(1);
    });
    let before = settled_outgoing(&wallets[0]).await.len();
    let (http, expired) = compose(&apps[0], d, false, "expires before recipient pulls").await;
    assert!(http.is_success(), "{expired}");
    assert_eq!(expired["state"], "deposited");
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(drain(&apps[3], &short, 5).await.item_count, Some(0));
    konsensus_api::handlers::messages::reconcile_operations(&apps[0].state)
        .await
        .unwrap();
    let expired_op = apps[0]
        .state
        .storage
        .get_outbox_operation(expired["operation_id"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(expired_op.state, "paid_not_confirmed");
    assert_eq!(
        apps[0]
            .state
            .storage
            .relay_paid_not_confirmed_count()
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        settled_outgoing(&wallets[0]).await.len(),
        before + 3,
        "recipient paid once, status once, deposit once"
    );
    assert!(apps[3]
        .state
        .storage
        .get_message(&MessageId::from_hex(expired["message_id"].as_str().unwrap()).unwrap())
        .await
        .unwrap()
        .is_none());
    for app in apps {
        app.stop().await;
    }
    for wallet in &wallets {
        wallet.shutdown().await.unwrap();
    }
    println!("RELAY LINE PASS delivered=1 transport_hops=2 payment_hops=3");
}
