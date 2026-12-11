//! A contact listed before the first connect pays first contact; then (1) the
//! link reconnects and (2) the payee restarts. After each, one chat: the payer
//! must buy admission again (an invoice, never a keysend to the key cached
//! from the old link), the payee must count it admitted at receipt, and it is
//! delivered once for admission + message. A follow-up on the same, admitted
//! link may pay the message alone, by keysend.
use super::{app, infra, wait};
use konsensus_core::traits::lightning::LightningProvider;
use konsensus_core::traits::transport::MessageTransport;
use konsensus_core::NodeIdentity;
use konsensus_lightning::LdkProvider;
use serde_json::json;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

const CHAT_MSAT: u64 = 2_001;

async fn start_app(
    dir: &std::path::Path,
    chain: &infra::Chain,
    wallet: Arc<LdkProvider>,
    config: &konsensus_lightning::LdkConfig,
) -> app::App {
    app::App::start_with_options(
        dir,
        chain,
        wallet,
        Some(app::Options {
            identity: Arc::new(NodeIdentity::from_mnemonic(&config.mnemonic, "").unwrap()),
            chain_url: chain.api_url.clone(),
            calls: None,
            readiness_gated: false,
            owner_approval_key: None,
            chain: None,
        }),
    )
    .await
}

fn used(app: &app::App) -> u64 {
    app.service.grant_view_for(&app.client).map_or(0, |g| g.used_msat)
}

/// How A paid B for one send, as A's wallet recorded it.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Path { Keysend, Invoice }

fn outbound_since(node: &ldk_node::Node, before: &HashSet<String>) -> Vec<(Path, Option<u64>)> {
    let mut paths: Vec<_> = node.list_payments().into_iter()
        .filter(|p| !before.contains(&format!("{:?}", p.id)))
        .filter(|p| p.direction == ldk_node::payment::PaymentDirection::Outbound)
        .map(|p| (match p.kind {
            ldk_node::payment::PaymentKind::Spontaneous { .. } => Path::Keysend,
            _ => Path::Invoice,
        }, p.amount_msat))
        .collect();
    paths.sort();
    paths
}

struct Sent { used_delta_msat: u64, paths: Vec<(Path, Option<u64>)>, admitted_at_receipt: bool }

/// One chat from A to B, delivered once, with what it cost and how it was paid.
async fn send(text: &str, alice: &app::App, bob: &mut app::App, a: &LdkProvider) -> Sent {
    bob.received = bob.state.ws_broadcast.subscribe();
    let before_payments: HashSet<String> = a.node().list_payments().iter().map(|p| format!("{:?}", p.id)).collect();
    let before = used(alice);
    let (status, body) = alice
        .post("/api/v1/messages/compose",
            json!({"recipient": bob.state.identity.node_id().to_hex(), "kind": 0, "plaintext": text}), false)
        .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{text}: {body}");
    let admitted_at_receipt = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let got = bob.received.recv().await.expect("B's feed");
            if got.envelope.sender == *alice.state.identity.node_id() && got.plaintext.is_some() {
                assert_eq!(got.plaintext.as_deref(), Some(text));
                return bob.transport.connected_privileged_peers().await.contains(alice.state.identity.node_id());
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{text}: delivered to B"));
    tokio::time::sleep(Duration::from_secs(2)).await;
    while let Ok(extra) = bob.received.try_recv() {
        assert!(!(extra.envelope.sender == *alice.state.identity.node_id() && extra.plaintext.as_deref() == Some(text)),
            "{text}: delivered more than once");
    }
    Sent { used_delta_msat: used(alice) - before, paths: outbound_since(a.node(), &before_payments), admitted_at_receipt }
}

/// After a new link: admission again plus the message, both by invoice.
fn readmitted(label: &str, sent: &Sent) {
    assert!(sent.admitted_at_receipt, "{label}: B counts A admitted at receipt");
    assert_eq!(sent.used_delta_msat, 2 * CHAT_MSAT, "{label}: admission + message");
    assert_eq!(sent.paths, vec![(Path::Invoice, Some(CHAT_MSAT)), (Path::Invoice, Some(CHAT_MSAT))],
        "{label}: never a keysend to the key cached from the old link");
}

async fn connect(alice: &app::App, bob: &app::App) {
    alice
        .transport
        .connect(
            bob.state.identity.node_id(),
            &bob.transport.listen_addr().unwrap().to_string(),
        )
        .await
        .unwrap();
    wait("both ends connected", || async {
        alice.transport.is_connected(bob.state.identity.node_id()).await
            && bob.transport.is_connected(alice.state.identity.node_id()).await
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn real_ldk_regtest_reconnect_and_payee_restart_readmit_before_paying() {
    let chain = infra::Chain::start().await;
    let dirs = [(); 2].map(|_| tempfile::tempdir().unwrap());
    let configs = [
        infra::lightning_config(dirs[0].path(), &chain.url),
        infra::lightning_config(dirs[1].path(), &chain.url),
    ];
    let fees = super::three_node::direct_channel_fee_policy;
    let a = Arc::new(LdkProvider::new(configs[0].clone()).await.unwrap().with_routing_fee_policy(fees()));
    let mut b = Arc::new(LdkProvider::new(configs[1].clone()).await.unwrap().with_routing_fee_policy(fees()));
    chain.fund(b.node()).await;
    chain.fund(a.node()).await;
    let addr_b = configs[1].listening_address.clone().unwrap();
    a.open_channel(&b.node().node_id().to_string(), &addr_b, 1_000_000, false, None).await.unwrap();
    chain.confirm_channel(a.node(), b.node(), &[]).await;

    let mut alice = start_app(dirs[0].path(), &chain, a.clone(), &configs[0]).await;
    let mut bob = start_app(dirs[1].path(), &chain, b.clone(), &configs[1]).await;
    for w in [&a, &b] {
        wait("money ready", || w.money_ready()).await;
    }
    let peer = bob.state.identity.node_id().to_hex();
    // A's owner lists B before any connection; B does not list A.
    let (status, body) = alice
        .post("/api/v1/peers", json!({"node_id": peer, "addr": bob.transport.listen_addr().unwrap().to_string(), "auto_connect": false}), true)
        .await;
    assert!(status.is_success(), "{body}");
    connect(&alice, &bob).await;
    super::three_node::elevate(&mut alice, &[]).await;
    let (status, quote) = alice.post("/api/v1/messages/first-contact/quote", json!({"recipient": peer}), false).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{quote}");
    let grant = alice.service.grant_view_for(&alice.client).unwrap();
    let (status, body) = alice
        .post("/api/v1/pair/first-contact-grant", json!({
            "client_id": alice.client, "grant_op_id": grant.op_id, "recipient": peer,
            "max_total_msat": quote["total_msat"], "contact_budget_msat": 100_000
        }), true)
        .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");

    let first = send("first contact", &alice, &mut bob, &a).await;
    assert!(first.admitted_at_receipt);
    assert_eq!(first.used_delta_msat, 2 * CHAT_MSAT, "first contact: admission + message");
    let follow_up = send("follow-up on the same link", &alice, &mut bob, &a).await;
    assert!(follow_up.admitted_at_receipt);
    assert_eq!(follow_up.used_delta_msat, CHAT_MSAT, "same admitted link: the message only");

    // 1. The link reconnects.
    let b_id = *bob.state.identity.node_id();
    alice.transport.disconnect(&b_id).await.unwrap();
    wait("B sees the disconnect", || async { !bob.transport.is_connected(alice.state.identity.node_id()).await }).await;
    connect(&alice, &bob).await;
    readmitted("after reconnect", &send("after reconnect", &alice, &mut bob, &a).await);

    // 2. The payee restarts (same keys, same storage).
    bob.stop().await;
    b.shutdown().await.unwrap();
    drop(b);
    wait("A sees the disconnect", || async { !alice.transport.is_connected(&b_id).await }).await;
    b = Arc::new(LdkProvider::new(configs[1].clone()).await.unwrap().with_routing_fee_policy(fees()));
    bob = start_app(dirs[1].path(), &chain, b.clone(), &configs[1]).await;
    assert_eq!(*bob.state.identity.node_id(), b_id);
    wait("B money ready", || b.money_ready()).await;
    connect(&alice, &bob).await;
    wait("channel usable after restart", || async { b.node().list_channels().iter().all(|ch| ch.is_usable) }).await;
    readmitted("after payee restart", &send("after payee restart", &alice, &mut bob, &a).await);
}
