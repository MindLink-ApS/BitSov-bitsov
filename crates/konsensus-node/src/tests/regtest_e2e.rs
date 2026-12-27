//! Real LDK/Bitcoin Core regression. Run via scripts/regress/regtest_e2e.sh.
//! Catches fee-rate loss, free stranger admission, missing X3DH, lost replies,
//! and inaccurate payment/budget reconciliation (including sub-satoshi amounts).
use konsensus_core::traits::lightning::{LightningProvider, PaymentDirection, PaymentStatus};
use konsensus_core::NodeIdentity;
use konsensus_lightning::LdkProvider;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
#[path = "regtest/app.rs"]
mod app;
#[path = "regtest/infra.rs"]
mod infra;
#[path = "regtest/private_forwarding.rs"]
mod private_forwarding;
#[cfg(unix)]
#[path = "regtest/three_node.rs"]
mod three_node;
#[cfg(unix)]
#[path = "regtest/paid_call.rs"]
mod paid_call;
#[cfg(unix)]
#[path = "regtest/app_grant.rs"]
mod app_grant;
#[cfg(unix)]
#[path = "regtest/local_owner.rs"]
mod local_owner;
#[cfg(unix)]
#[path = "regtest/peer_price.rs"]
mod peer_price;
#[cfg(unix)]
#[path = "regtest/ai_peer_service.rs"]
mod ai_peer_service;
#[cfg(unix)]
#[path = "regtest/catalogue.rs"]
mod catalogue;
#[cfg(unix)]
#[path = "regtest/readmission_restart.rs"]
mod readmission_restart;

async fn wait<F, Fut>(label: &str, check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    wait_with_timeout(label, Duration::from_secs(60), check).await;
}

async fn wait_with_timeout<F, Fut>(label: &str, timeout: Duration, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    tokio::time::timeout(timeout, async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timeout: {label}"));
}

/// The hashes of every outgoing payment `wallet` holds now.
async fn outgoing_hashes(wallet: &LdkProvider) -> std::collections::HashSet<String> {
    wallet
        .list_payments(500)
        .await
        .unwrap()
        .into_iter()
        .filter(|p| p.direction == PaymentDirection::Outgoing)
        .map(|p| p.payment_hash)
        .collect()
}

/// For each outgoing payment `wallet` made since `before`, the contact hint
/// hops the contact invoice path added to it (none for a plain invoice or a
/// keysend).
async fn contact_hops_added_since(wallet: &LdkProvider, before: &std::collections::HashSet<String>) -> Vec<usize> {
    wallet
        .list_payments(500)
        .await
        .unwrap()
        .into_iter()
        .filter(|p| p.direction == PaymentDirection::Outgoing && !before.contains(&p.payment_hash))
        .filter_map(|p| wallet.contact_invoice_hops_added(&p.payment_hash))
        .collect()
}

async fn settle(a: &LdkProvider, hash: &str) {
    wait("payment settlement", || async {
        let payment = a.get_payment_status(hash).await.unwrap();
        assert_ne!(payment.status, PaymentStatus::Failed, "{payment:?}");
        payment.status == PaymentStatus::Settled
    })
    .await;
}

/// Routing-fee authority of the paying test nodes in the routed scenarios.
///
/// The messaging cap bounds a first contact at 6,000 msat all-in, including a
/// routing-fee allowance on each leg. Under the production 5,000 msat floor a
/// routed 2,001 + 2,001 quote is 14,002 msat, which the cap refuses. The cap is
/// the intended rule. A routed first contact on default settings needs a
/// direct channel; these scenarios exist to exercise the routed path, so the
/// test nodes authorize a fee near what the router really charges instead.
/// The quote becomes 2 * (2,001 + 100) = 4,202 msat.
fn routed_fee_policy() -> konsensus_core::traits::lightning::RoutingFeePolicy {
    konsensus_core::traits::lightning::RoutingFeePolicy {
        minimum_msat: ROUTED_FEE_FLOOR_MSAT,
        proportional_millionths: 10_000,
        maximum_msat: 10_000,
    }
}
const ROUTED_FEE_FLOOR_MSAT: u64 = 100;
/// The quote for a 2,001 msat admission plus a 2,001 msat message, each with
/// the routed scenarios' fee allowance.
const ROUTED_FIRST_CONTACT_MSAT: u64 = 2 * (2_001 + ROUTED_FEE_FLOOR_MSAT);

/// An app node with the routed scenarios' fee policy.
async fn routed_lightning(
    dir: &std::path::Path,
    chain: &infra::Chain,
) -> (Arc<LdkProvider>, String) {
    let config = infra::lightning_config(dir, &chain.url);
    let addr = config.listening_address.clone().unwrap();
    let provider = LdkProvider::new(config)
        .await
        .unwrap()
        .with_routing_fee_policy(routed_fee_policy());
    (Arc::new(provider), addr)
}

/// The routing-only node is plain ldk-node, so its channels keep LDK's stock
/// 1,000 msat flat forwarding fee. Two such legs alone take a routed first
/// contact over the cap. Put the router on the tariff a forwarding node of
/// ours applies to its private channels (10 msat + 0.1%).
fn router_tariff(router: &ldk_node::Node) {
    use konsensus_lightning::forwarding_fees::{
        DEFAULT_FORWARDING_FEE_BASE_MSAT, DEFAULT_FORWARDING_FEE_PPM,
    };
    for channel in router.list_channels() {
        let mut config = channel.config;
        config.forwarding_fee_base_msat = DEFAULT_FORWARDING_FEE_BASE_MSAT;
        config.forwarding_fee_proportional_millionths = DEFAULT_FORWARDING_FEE_PPM;
        router
            .update_channel_config(&channel.user_channel_id, channel.counterparty_node_id, config)
            .unwrap();
    }
}

/// The router's real fee on a 2,001 msat leg must fit the test allowance.
fn assert_fee_fits(fee_msat: u64) {
    assert!(
        fee_msat <= routed_fee_policy().ceiling(2_001, None),
        "router fee {fee_msat} msat exceeds the routed scenarios' fee allowance"
    );
}

fn capacity(node: &ldk_node::Node) -> u64 {
    node.list_channels()
        .iter()
        .map(|c| c.outbound_capacity_msat)
        .sum()
}

/// Per-step wall-clock timings for the report.
struct Steps {
    started: std::time::Instant,
    last: std::time::Instant,
}

impl Steps {
    fn new() -> Self {
        let now = std::time::Instant::now();
        Self {
            started: now,
            last: now,
        }
    }
    fn pass(&mut self, name: &str) {
        let now = std::time::Instant::now();
        println!(
            "STEP PASS {name}: {:.1}s (elapsed {:.1}s)",
            (now - self.last).as_secs_f64(),
            (now - self.started).as_secs_f64()
        );
        self.last = now;
    }
}

/// Talk-track beat timings for `scripts/demo-rehearsal.sh` (one line per beat).
struct Beats {
    last: std::time::Instant,
}

impl Beats {
    fn new() -> Self {
        Self {
            last: std::time::Instant::now(),
        }
    }
    fn pass(&mut self, name: &str) {
        let now = std::time::Instant::now();
        println!("BEAT PASS {name}: {:.3}s", (now - self.last).as_secs_f64());
        self.last = now;
    }
    fn skip(&mut self, name: &str, reason: &str) {
        println!("BEAT SKIP {name}: {reason}");
        self.last = std::time::Instant::now();
    }
}

/// The forwarding policy `node`'s peer C announced on their channel, as `node`
/// sees it: this is what C charges on its hop towards `node`, and what `node`'s
/// invoices carry in their route hints.
///
/// `None` until `node` has received C's current policy. C moves a new private
/// channel off LDK's stock fee when the channel becomes ready, so its first
/// channel_update can still carry the stock fee; the update with the new fee
/// follows. Callers poll this, so a policy that never reaches the peer still
/// fails their wait.
fn hop_policy(node: &ldk_node::Node, c: &ldk_node::Node) -> Option<(u64, u64)> {
    let c_id = c.node_id();
    let seen = node
        .list_channels()
        .into_iter()
        .find(|ch| ch.counterparty_node_id == c_id)?;
    let own = c
        .list_channels()
        .into_iter()
        .find(|ch| ch.channel_id == seen.channel_id)?;
    let policy = (
        u64::from(seen.counterparty_forwarding_info_fee_base_msat?),
        u64::from(seen.counterparty_forwarding_info_fee_proportional_millionths?),
    );
    let configured = (
        u64::from(own.config.forwarding_fee_base_msat),
        u64::from(own.config.forwarding_fee_proportional_millionths),
    );
    (policy == configured).then_some(policy)
}

fn hop_fee((base, ppm): (u64, u64), amount_msat: u64) -> u64 {
    base + amount_msat * ppm / 1_000_000
}

/// Topology A -- C -- B: C is a routing-only LDK node with no app, so every
/// A<->B payment pays C's positive forwarding fee. There is no A-B channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn real_ldk_regtest_e2e() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();
    let mut steps = Steps::new();
    let chain = infra::Chain::start().await;
    let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());
    let (a, _) = routed_lightning(dirs[0].path(), &chain).await;
    let (b, addr_b) = routed_lightning(dirs[1].path(), &chain).await;
    let (c, addr_c) = infra::router(dirs[2].path(), &chain).await;
    let c_pubkey = c.node_id().to_string();
    steps.pass("chain + 3 real LDK nodes started");
    // The inbound anchor acceptor must hold its reserve on-chain.
    chain.fund(b.node()).await;
    chain.fund(a.node()).await;
    chain.fund(&c).await;
    steps.pass("A, B and C funded 3,000,000 sat each from regtest coinbase");

    chain.refuse_explicit_rate(&a, &c_pubkey, &addr_c).await;
    steps.pass("explicit per-channel funding fee rate refused (#101), no channel, no broadcast");

    // Regression #190: regtest Esplora has no fee estimates. Explicit quotes
    // must refuse, while the default open below must still fund and confirm.
    let estimates: Value = reqwest::get(format!("{}/fee-estimates", chain.url))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(estimates, json!({}));
    assert!(matches!(
        a.funding_fee_quote(Default::default()).await,
        Err(konsensus_core::traits::lightning::LightningError::PaymentNotDispatched(_))
    ));
    // A opens through the product's supported path (no explicit rate).
    a.open_channel(&c_pubkey, &addr_c, 1_000_000, false, None)
        .await
        .unwrap();
    let fee_ac = chain.confirm_channel(a.node(), &c, &[b.node()]).await;
    c.open_channel(
        b.node().node_id(),
        addr_b.parse().unwrap(),
        1_000_000,
        None,
        None,
    )
    .unwrap();
    let fee_cb = chain.confirm_channel(&c, b.node(), &[a.node()]).await;
    assert_eq!(
        a.node().list_balances().total_onchain_balance_sats,
        2_000_000 - fee_ac
    );
    assert_eq!(
        c.list_balances().total_onchain_balance_sats,
        2_000_000 - fee_cb
    );
    let b_id = b.node().node_id();
    assert!(
        a.node()
            .list_channels()
            .iter()
            .all(|ch| ch.counterparty_node_id != b_id),
        "A and B must not share a channel"
    );
    steps.pass("channels A->C and C->B opened via estimator and usable");

    router_tariff(&c);
    wait("C's channel_update reaches A and B", || async {
        hop_policy(a.node(), &c).is_some() && hop_policy(b.node(), &c).is_some()
    })
    .await;
    let (to_b, to_a) = (
        hop_policy(b.node(), &c).unwrap(),
        hop_policy(a.node(), &c).unwrap(),
    );
    let (fee_b, fee_a) = (hop_fee(to_b, 2_001), hop_fee(to_a, 2_001));
    assert!(
        fee_b > 0 && fee_a > 0,
        "C must charge a positive forwarding fee"
    );
    assert_fee_fits(fee_b);
    assert_fee_fits(fee_a);
    println!("C forwarding policy: towards B {to_b:?}, towards A {to_a:?}; 2001 msat pays {fee_b} / {fee_a} msat");

    // Give B outbound liquidity to clear its reserve and reply. A real routed
    // transfer through C; it does not admit either Noise identity.
    let liquidity = 50_000_000;
    let inv = b
        .create_invoice(liquidity, "regtest reply liquidity", 600)
        .await
        .unwrap();
    let pending = a
        .pay_invoice_with_fee_limit(&inv.bolt11, hop_fee(to_b, liquidity))
        .await
        .unwrap();
    println!(
        "initial payment status: {:?}, fee: {:?}",
        pending.status, pending.fee_msat
    );
    settle(&a, &inv.payment_hash).await;
    settle(&b, &inv.payment_hash).await;
    assert_eq!(
        a.get_payment_status(&inv.payment_hash)
            .await
            .unwrap()
            .fee_msat,
        Some(hop_fee(to_b, liquidity))
    );
    wait("liquidity committed", || async {
        capacity(b.node()) > 10_000_000
    })
    .await;
    let (before_a, before_b, before_c) = (capacity(a.node()), capacity(b.node()), capacity(&c));
    steps.pass("routed liquidity A->C->B settled at exactly C's fee");

    let mut alice = app::App::start(dirs[0].path(), &chain, a.clone()).await;
    let mut bob = app::App::start(dirs[1].path(), &chain, b.clone()).await;
    let peer = bob.state.identity.node_id().to_hex();
    use konsensus_core::traits::transport::MessageTransport;
    alice
        .transport
        .connect(
            bob.state.identity.node_id(),
            &bob.transport.listen_addr().unwrap().to_string(),
        )
        .await
        .unwrap();
    wait("Noise connected", || {
        bob.transport.is_connected(alice.state.identity.node_id())
    })
    .await;
    assert!(
        !alice
            .state
            .session_manager
            .has_session(bob.state.identity.node_id())
            .await
    );
    assert!(bob.transport.connected_privileged_peers().await.is_empty());
    steps.pass("apps started, Noise connected, no session, B has no privileged peer");
    // The stateless quote gate deliberately quarantines the first second.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let payments_before = b.list_payments(100).await.unwrap().len();
    let (status, quote) = alice
        .post(
            "/api/v1/messages/first-contact/quote",
            json!({"recipient":peer}),
            false,
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{quote}");
    println!("stateless quote: {quote}");
    assert_eq!(quote["admission_msat"], 2_001);
    assert_eq!(quote["message_msat"], 2_001);
    assert_eq!(quote["total_msat"], ROUTED_FIRST_CONTACT_MSAT);
    assert_eq!(
        b.list_payments(100).await.unwrap().len(),
        payments_before,
        "stateless quote must not persist a Lightning invoice record"
    );
    assert_eq!(alice.used(), 0);
    let grant = alice.service.grant_view_for(&alice.client).unwrap();
    let (status, body) = alice
        .post(
            "/api/v1/pair/first-contact-grant",
            json!({
                "client_id":alice.client, "grant_op_id":grant.op_id, "recipient":peer,
                "max_total_msat":quote["total_msat"], "contact_budget_msat":100_000
            }),
            true,
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    steps.pass("stateless first-contact quote 4202 msat + owner grant");

    alice.compose(&mut bob, "hello stranger").await;
    assert!(
        alice
            .state
            .session_manager
            .has_session(bob.state.identity.node_id())
            .await
    );
    assert!(
        bob.state
            .session_manager
            .has_session(alice.state.identity.node_id())
            .await
    );
    println!("budget after first contact: A used {} msat", alice.used());
    steps.pass("first contact: admission + E2EE message delivered via C");
    alice.compose(&mut bob, "paid follow-up").await;
    println!("budget after follow-up: A used {} msat", alice.used());
    steps.pass("paid follow-up delivered");
    // #100: on the payer side a paid connection buys the session frames only;
    // RequestInvoice stays privileged-only. Unlisted, B's reply would be a
    // first contact of its own, refused for want of a grant, nothing paid.
    let alice_hex = alice.state.identity.node_id().to_hex();
    let payments_b = b.list_payments(100).await.unwrap().len();
    let (status, body) = bob
        .post(
            "/api/v1/messages/compose",
            json!({"recipient": alice_hex, "kind": 0, "plaintext": "unlisted reply"}),
            false,
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "first_contact", "{body}");
    assert_eq!(bob.used(), 0);
    assert_eq!(b.list_payments(100).await.unwrap().len(), payments_b);
    println!("unlisted reply refused, nothing paid: {body}");
    steps.pass("unlisted reply refused before any invoice request or payment");
    // The launcher reply case: A's owner lists B, which privileges the live
    // connection; B then pays the message price only.
    let (status, body) = alice
        .post(
            "/api/v1/peers",
            json!({
                "node_id": peer, "addr": bob.transport.listen_addr().unwrap().to_string(),
                "auto_connect": false
            }),
            true,
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    bob.compose(&mut alice, "B replies").await;
    println!("budget after reply: B used {} msat", bob.used());
    steps.pass("B's paid reply delivered to A");

    // A route exists (A->C->B) but costs more than the caller's fee ceiling:
    // refused before dispatch, reservation released, nothing moves.
    let (used_a, cap_a) = (alice.used(), capacity(a.node()));
    let over = b
        .create_invoice(2_001, "over fee ceiling", 600)
        .await
        .unwrap();
    let (status, body) = alice
        .post(
            "/api/v1/payments/pay",
            json!({"request_id": "regtest-over-ceiling", "bolt11": over.bolt11, "max_routing_fee_msat": fee_b - 1}),
            false,
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "not_dispatched", "{body}");
    assert_eq!(body["max_routing_fee_msat"], fee_b - 1);
    assert_eq!(alice.used(), used_a, "reservation must be released");
    assert_eq!(
        a.get_payment_status(&over.payment_hash)
            .await
            .unwrap()
            .status,
        PaymentStatus::Failed
    );
    assert_eq!(
        b.get_payment_status(&over.payment_hash)
            .await
            .unwrap()
            .status,
        PaymentStatus::Pending
    );
    assert_eq!(capacity(a.node()), cap_a);
    println!(
        "over-ceiling: route fee {fee_b} msat > cap {} msat refused: {body}",
        fee_b - 1
    );
    steps.pass("route above fee ceiling refused pre-dispatch, reservation released");

    // The same route with the ceiling at exactly C's fee dispatches and settles.
    let capped = b.create_invoice(2_001, "fee capped", 600).await.unwrap();
    let (status, body) = alice
        .post(
            "/api/v1/payments/pay",
            json!({"request_id": "regtest-fee-capped", "bolt11": capped.bolt11, "max_routing_fee_msat": fee_b}),
            false,
        )
        .await;
    // Dispatched: `200 settled` once the backend reports it, `202 in_flight`
    // while the HTLC is still out. Never a preimage before settlement.
    assert!(
        status == axum::http::StatusCode::OK || status == axum::http::StatusCode::ACCEPTED,
        "{status}: {body}"
    );
    if status == axum::http::StatusCode::ACCEPTED {
        assert_eq!(body["status"], "in_flight", "{body}");
        assert_eq!(body["preimage"], "", "{body}");
    } else {
        assert_eq!(body["status"], "settled", "{body}");
    }
    println!(
        "fee-capped pay response: {body}; A used {} msat",
        alice.used()
    );
    settle(&a, &capped.payment_hash).await;
    settle(&b, &capped.payment_hash).await;
    // The same request_id now answers settled from the record or the backend,
    // with the proof, and dispatches nothing again.
    let (status, replay) = alice
        .post(
            "/api/v1/payments/pay",
            json!({"request_id": "regtest-fee-capped", "bolt11": capped.bolt11, "max_routing_fee_msat": fee_b}),
            false,
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{replay}");
    assert_eq!(replay["status"], "settled", "{replay}");
    assert_eq!(replay["replayed"], true, "{replay}");
    assert_eq!(replay["payment_hash"], capped.payment_hash, "{replay}");
    assert_eq!(replay["preimage"].as_str().map(str::len), Some(64), "{replay}");
    steps.pass("fee-capped payment (cap == C's fee) settled");

    // Reconciliation, msat-exact, from real LDK payment records and channels.
    let sent_a = 4 * 2_001;
    let expected_a = before_a - sent_a - 4 * fee_b + 2_001;
    let expected_b = before_b + sent_a - 2_001 - fee_a;
    let expected_c = before_c + 4 * fee_b + fee_a;
    wait(
        "exact channel deltas after all HTLC commitments",
        || async {
            capacity(a.node()) == expected_a
                && capacity(b.node()) == expected_b
                && capacity(&c) == expected_c
        },
    )
    .await;
    for (node, amounts, fee) in [
        (&a, vec![liquidity, 2_001, 2_001, 2_001, 2_001], fee_b),
        (&b, vec![2_001], fee_a),
    ] {
        let payments = node.list_payments(100).await.unwrap();
        let mut settled: Vec<_> = payments
            .iter()
            .filter(|p| {
                p.direction == PaymentDirection::Outgoing
                    && p.status == PaymentStatus::Settled
                    && !p.payment_hash.is_empty()
            })
            .collect();
        settled.sort_by_key(|p| std::cmp::Reverse(p.amount_msat));
        assert_eq!(
            settled.iter().map(|p| p.amount_msat).collect::<Vec<_>>(),
            amounts,
            "{settled:?}"
        );
        for payment in &settled {
            let expected_fee = if payment.amount_msat == liquidity {
                hop_fee(to_b, liquidity)
            } else {
                fee
            };
            assert_eq!(payment.fee_msat, Some(expected_fee), "{payment:?}");
            use sha2::{Digest, Sha256};
            let preimage = hex::decode(payment.preimage.as_ref().unwrap()).unwrap();
            assert_eq!(hex::encode(Sha256::digest(preimage)), payment.payment_hash);
        }
    }
    // Real LDK also lists the on-chain channel funding as an outgoing,
    // hashless "payment": reconcile it against the mempool-measured fee.
    let funding: Vec<_> = a
        .list_payments(100)
        .await
        .unwrap()
        .into_iter()
        .filter(|p| p.payment_hash.is_empty() && p.direction == PaymentDirection::Outgoing)
        .collect();
    assert_eq!(funding.len(), 1, "{funding:?}");
    assert_eq!(funding[0].amount_msat, 1_000_000_000);
    assert_eq!(funding[0].fee_msat, Some(fee_ac * 1_000));
    let (used_a, used_b) = (alice.used(), bob.used());
    println!(
        "reconciled: A paid 4x2001 msat + 4x{fee_b} fee, received 2001; B paid 2001 + {fee_a} fee; C earned {} msat; budgets A {used_a} / B {used_b} msat; funding {fee_ac}+{fee_cb} sat",
        4 * fee_b + fee_a
    );
    assert_eq!(
        used_a,
        4 * (2_001 + fee_b),
        "A budget = principal + actual fees"
    );
    assert_eq!(used_b, 2_001 + fee_a, "B budget = principal + actual fee");
    steps.pass("msat reconciliation: channels, payment records, preimages, budgets");
    drop(alice);
    drop(bob);
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
    c.stop().unwrap();
    println!("REGTEST-E2E complete in {:?}", steps.started.elapsed());
}

/// One call signal through `from`'s real compose API.
async fn signal(
    from: &app::App,
    to: &str,
    kind: u16,
    plaintext: String,
) -> (axum::http::StatusCode, Value) {
    from.post(
        "/api/v1/messages/compose",
        json!({"recipient": to, "kind": kind, "plaintext": plaintext}),
        false,
    )
    .await
}

/// Wait for `app` to receive a signal of `kind` from `from` (its feed also
/// echoes its own sends).
async fn recv_kind(
    app: &mut app::App,
    from: &konsensus_core::NodeId,
    kind: u16,
) -> Arc<konsensus_api::state::WsMessage> {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let m = app.received.recv().await.unwrap();
            if m.envelope.sender == *from && m.envelope.kind == kind {
                return m;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timeout waiting for kind {kind}"))
}

/// Wait for `app` to receive the call invite for `call_id` from `from`, then
/// fetch it as `app`'s paired device does, through the authenticated messages
/// endpoint. An incoming invite waits for that device fetch; the internal feed
/// alone does not ring it. Returns once the call is ringing.
#[cfg(unix)]
async fn device_rings(
    app: &mut app::App,
    from: &konsensus_core::NodeId,
    call_id: &str,
) -> Arc<konsensus_api::state::WsMessage> {
    let invite = recv_kind(app, from, konsensus_core::kind::KIND_CALL_INVITE).await;
    let (status, body) = app
        .get(&format!("/api/v1/messages/{}", invite.envelope.id.to_hex()), false)
        .await;
    assert_eq!(status, axum::http::StatusCode::OK, "paired device fetch: {body}");
    let storage = app.state.storage.clone();
    wait("the fetched call invite rings", || {
        let storage = storage.clone();
        async move {
            storage.call_get(from, call_id).await.unwrap().is_some_and(|entry| {
                entry.phase == konsensus_core::payloads::call::Phase::Ringing
            })
        }
    })
    .await;
    invite
}

/// 1:1 call signalling over real LDK on regtest (overnight ticket A, step 2).
/// Same A -- C -- B topology as `real_ldk_regtest_e2e`. The offer (400) pays
/// B's `call_msat` (10,000 msat default) once; answer/ICE/hangup pay the
/// realtime price (1,000 msat after the 1-sat floor). A reused call id and a
/// signal after hangup are refused by the sender's own node before paying.
/// Media (WebRTC) never touches the node and is not part of this test.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn real_ldk_regtest_calls() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();
    let mut steps = Steps::new();
    let chain = infra::Chain::start().await;
    let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());
    let (a, _) = routed_lightning(dirs[0].path(), &chain).await;
    let (b, addr_b) = routed_lightning(dirs[1].path(), &chain).await;
    let (c, addr_c) = infra::router(dirs[2].path(), &chain).await;
    let c_pubkey = c.node_id().to_string();
    steps.pass("chain + 3 real LDK nodes started");
    // The inbound anchor acceptor must hold its reserve on-chain.
    chain.fund(b.node()).await;
    chain.fund(a.node()).await;
    chain.fund(&c).await;
    steps.pass("A, B and C funded 3,000,000 sat each from regtest coinbase");

    chain.refuse_explicit_rate(&a, &c_pubkey, &addr_c).await;
    steps.pass("explicit per-channel funding fee rate refused (#101), no channel, no broadcast");

    // A opens through the product's supported path (no explicit rate).
    a.open_channel(&c_pubkey, &addr_c, 1_000_000, false, None)
        .await
        .unwrap();
    let fee_ac = chain.confirm_channel(a.node(), &c, &[b.node()]).await;
    c.open_channel(
        b.node().node_id(),
        addr_b.parse().unwrap(),
        1_000_000,
        None,
        None,
    )
    .unwrap();
    let fee_cb = chain.confirm_channel(&c, b.node(), &[a.node()]).await;
    assert_eq!(
        a.node().list_balances().total_onchain_balance_sats,
        2_000_000 - fee_ac
    );
    assert_eq!(
        c.list_balances().total_onchain_balance_sats,
        2_000_000 - fee_cb
    );
    let b_id = b.node().node_id();
    assert!(
        a.node()
            .list_channels()
            .iter()
            .all(|ch| ch.counterparty_node_id != b_id),
        "A and B must not share a channel"
    );
    steps.pass("channels A->C and C->B opened via estimator and usable");

    router_tariff(&c);
    wait("C's channel_update reaches A and B", || async {
        hop_policy(a.node(), &c).is_some() && hop_policy(b.node(), &c).is_some()
    })
    .await;
    let (to_b, to_a) = (
        hop_policy(b.node(), &c).unwrap(),
        hop_policy(a.node(), &c).unwrap(),
    );
    let (fee_b, fee_a) = (hop_fee(to_b, 2_001), hop_fee(to_a, 2_001));
    assert!(
        fee_b > 0 && fee_a > 0,
        "C must charge a positive forwarding fee"
    );
    assert_fee_fits(fee_b);
    assert_fee_fits(fee_a);
    println!("C forwarding policy: towards B {to_b:?}, towards A {to_a:?}; 2001 msat pays {fee_b} / {fee_a} msat");

    // Give B outbound liquidity to clear its reserve and reply. A real routed
    // transfer through C; it does not admit either Noise identity.
    let liquidity = 50_000_000;
    let inv = b
        .create_invoice(liquidity, "regtest reply liquidity", 600)
        .await
        .unwrap();
    let pending = a
        .pay_invoice_with_fee_limit(&inv.bolt11, hop_fee(to_b, liquidity))
        .await
        .unwrap();
    println!(
        "initial payment status: {:?}, fee: {:?}",
        pending.status, pending.fee_msat
    );
    settle(&a, &inv.payment_hash).await;
    settle(&b, &inv.payment_hash).await;
    assert_eq!(
        a.get_payment_status(&inv.payment_hash)
            .await
            .unwrap()
            .fee_msat,
        Some(hop_fee(to_b, liquidity))
    );
    wait("liquidity committed", || async {
        capacity(b.node()) > 10_000_000
    })
    .await;
    let _ = (capacity(a.node()), capacity(b.node()), capacity(&c));
    steps.pass("routed liquidity A->C->B settled at exactly C's fee");

    let mut alice = app::App::start(dirs[0].path(), &chain, a.clone()).await;
    let mut bob = app::App::start(dirs[1].path(), &chain, b.clone()).await;
    let peer = bob.state.identity.node_id().to_hex();
    use konsensus_core::traits::transport::MessageTransport;
    alice
        .transport
        .connect(
            bob.state.identity.node_id(),
            &bob.transport.listen_addr().unwrap().to_string(),
        )
        .await
        .unwrap();
    wait("Noise connected", || {
        bob.transport.is_connected(alice.state.identity.node_id())
    })
    .await;
    assert!(
        !alice
            .state
            .session_manager
            .has_session(bob.state.identity.node_id())
            .await
    );
    assert!(bob.transport.connected_privileged_peers().await.is_empty());
    steps.pass("apps started, Noise connected, no session, B has no privileged peer");
    // The stateless quote gate deliberately quarantines the first second.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let payments_before = b.list_payments(100).await.unwrap().len();
    let (status, quote) = alice
        .post(
            "/api/v1/messages/first-contact/quote",
            json!({"recipient":peer}),
            false,
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{quote}");
    println!("stateless quote: {quote}");
    assert_eq!(quote["admission_msat"], 2_001);
    assert_eq!(quote["message_msat"], 2_001);
    assert_eq!(quote["total_msat"], ROUTED_FIRST_CONTACT_MSAT);
    assert_eq!(
        b.list_payments(100).await.unwrap().len(),
        payments_before,
        "stateless quote must not persist a Lightning invoice record"
    );
    assert_eq!(alice.used(), 0);
    let grant = alice.service.grant_view_for(&alice.client).unwrap();
    let (status, body) = alice
        .post(
            "/api/v1/pair/first-contact-grant",
            json!({
                "client_id":alice.client, "grant_op_id":grant.op_id, "recipient":peer,
                "max_total_msat":quote["total_msat"], "contact_budget_msat":100_000
            }),
            true,
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    steps.pass("stateless first-contact quote 4202 msat + owner grant");

    alice.compose(&mut bob, "hello stranger").await;
    assert!(
        alice
            .state
            .session_manager
            .has_session(bob.state.identity.node_id())
            .await
    );
    assert!(
        bob.state
            .session_manager
            .has_session(alice.state.identity.node_id())
            .await
    );
    println!("budget after first contact: A used {} msat", alice.used());
    steps.pass("first contact: admission + E2EE message delivered via C");
    alice.compose(&mut bob, "paid follow-up").await;
    println!("budget after follow-up: A used {} msat", alice.used());
    steps.pass("paid follow-up delivered");
    // #100: on the payer side a paid connection buys the session frames only;
    // RequestInvoice stays privileged-only. Unlisted, B's reply would be a
    // first contact of its own, refused for want of a grant, nothing paid.
    let alice_hex = alice.state.identity.node_id().to_hex();
    let payments_b = b.list_payments(100).await.unwrap().len();
    let (status, body) = bob
        .post(
            "/api/v1/messages/compose",
            json!({"recipient": alice_hex, "kind": 0, "plaintext": "unlisted reply"}),
            false,
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason"], "first_contact", "{body}");
    assert_eq!(bob.used(), 0);
    assert_eq!(b.list_payments(100).await.unwrap().len(), payments_b);
    println!("unlisted reply refused, nothing paid: {body}");
    steps.pass("unlisted reply refused before any invoice request or payment");
    // The launcher reply case: A's owner lists B, which privileges the live
    // connection; B then pays the message price only.
    let (status, body) = alice
        .post(
            "/api/v1/peers",
            json!({
                "node_id": peer, "addr": bob.transport.listen_addr().unwrap().to_string(),
                "auto_connect": false
            }),
            true,
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    bob.compose(&mut alice, "B replies").await;
    println!("budget after reply: B used {} msat", bob.used());
    steps.pass("B's paid reply delivered to A");

    // A holds B's price table, which advertises the call offer by kind.
    let bob_id = *bob.state.identity.node_id();
    let alice_id = *alice.state.identity.node_id();
    // A asks B for its call price (PriceQuery 400 -> PriceResponse); nothing is paid.
    let price = konsensus_api::calls::peer_call_price(&alice.state, &bob_id)
        .await
        .unwrap();
    assert_eq!(price, 10_000);
    let entry = alice
        .state
        .peer_prices
        .get_peer_entry(&bob_id)
        .await
        .unwrap();
    println!(
        "A asked B's call price: kind:400={:?}; realtime_signaling={:?}",
        entry.prices.get("kind:400"),
        entry.prices.get("realtime_signaling")
    );
    steps.pass("A asks B's live call price (10000 msat), nothing paid");

    let (a_used0, b_used0) = (alice.used(), bob.used());
    let (a_cap0, b_cap0, c_cap0) = (capacity(a.node()), capacity(b.node()), capacity(&c));
    let a_pay0 = a.list_payments(200).await.unwrap().len();
    let call_id = format!("{:032x}", rand::random::<u128>());
    let sdp = r"v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n";
    let bob_hex = bob_id.to_hex();
    let alice_hex = alice_id.to_hex();

    // Offer: paid once at B's call price; B's app is rung.
    let offer = format!(r#"{{"v":1,"call_id":"{call_id}","media":"audio","sdp":"{sdp}"}}"#);
    let started = std::time::Instant::now();
    let (status, body) = signal(&alice, &bob_hex, 400, offer.clone()).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    assert_eq!(body["amount_msat"], 10_000, "{body}");
    let rung = recv_kind(&mut bob, &alice_id, 400).await;
    assert_eq!(rung.plaintext.as_deref(), Some(offer.as_str()));
    println!(
        "offer paid 10000 msat and rang B in {:?}: {body}",
        started.elapsed()
    );
    steps.pass("call offer paid at call_msat and forwarded to B's WS");

    // The same call id again: A's node refuses before any quote or payment.
    let (status, body) = signal(&alice, &bob_hex, 400, offer.clone()).await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["reason"], "call_id_used", "{body}");
    // The caller cannot answer its own call.
    let answer = format!(r#"{{"v":1,"call_id":"{call_id}","sdp":"{sdp}"}}"#);
    let (status, body) = signal(&alice, &bob_hex, 401, answer.clone()).await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["reason"], "call_not_live", "{body}");
    assert_eq!(
        a.list_payments(200).await.unwrap().len(),
        a_pay0 + 1,
        "refusals pay nothing"
    );
    steps.pass("reused call id and caller-side answer refused before paying");

    // B answers; A receives it. ICE flows while live; B hangs up.
    let started = std::time::Instant::now();
    let (status, body) = signal(&bob, &alice_hex, 401, answer.clone()).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    assert_eq!(
        recv_kind(&mut alice, &bob_id, 401)
            .await
            .plaintext
            .as_deref(),
        Some(answer.as_str())
    );
    println!(
        "answer paid {} msat, reached A in {:?}",
        body["amount_msat"],
        started.elapsed()
    );
    let ice = format!(
        r#"{{"v":1,"call_id":"{call_id}","candidate":"candidate:1 1 udp 2122260223 127.0.0.1 54321 typ host","sdp_mid":"0","sdp_mline_index":0}}"#
    );
    let (status, body) = signal(&alice, &bob_hex, 402, ice.clone()).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    recv_kind(&mut bob, &alice_id, 402).await;
    let hangup = format!(r#"{{"v":1,"call_id":"{call_id}","reason":"hangup"}}"#);
    let (status, body) = signal(&bob, &alice_hex, 403, hangup).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    recv_kind(&mut alice, &bob_id, 403).await;
    steps.pass("answer, ICE and hangup paid and delivered both ways");

    // After the hangup, the call is over on both nodes.
    let (status, body) = signal(&alice, &bob_hex, 402, ice).await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["reason"], "call_not_live", "{body}");
    steps.pass("ICE after hangup refused before paying");

    // msat-exact: A paid offer 10000 + ICE 1000; B paid answer 1000 + hangup 1000,
    // each plus C's forwarding fee on its hop.
    let (fee_b10k, fee_b1k, fee_a1k) = (
        hop_fee(to_b, 10_000),
        hop_fee(to_b, 1_000),
        hop_fee(to_a, 1_000),
    );
    let a_paid = 10_000 + 1_000 + fee_b10k + fee_b1k;
    let b_paid = 2 * (1_000 + fee_a1k);
    wait("exact channel deltas after the call", || async {
        capacity(a.node()) == a_cap0 - a_paid + 2_000
            && capacity(b.node()) == b_cap0 + 11_000 - b_paid
            && capacity(&c) == c_cap0 + fee_b10k + fee_b1k + 2 * fee_a1k
    })
    .await;
    assert_eq!(
        alice.used() - a_used0,
        a_paid,
        "A budget = principals + actual fees"
    );
    assert_eq!(
        bob.used() - b_used0,
        b_paid,
        "B budget = principals + actual fees"
    );
    println!(
        "CALL RECONCILED: A paid {a_paid} msat (offer 10000 + ICE 1000 + fees {}), B paid {b_paid} msat (answer + hangup 2x1000 + fees {}), C earned {} msat",
        fee_b10k + fee_b1k, 2 * fee_a1k, fee_b10k + fee_b1k + 2 * fee_a1k
    );
    steps.pass("msat reconciliation: channels and budgets");

    // Review P2 (#131): a call after a reconnect must not be stuck behind the
    // call price query. Observed on real LDK: the uncapped (owner) call asks
    // B's call price, re-admits the new connection through the existing flow
    // (reported separately as readmission_msat), then pays the call once.
    alice
        .transport
        .disconnect(bob.state.identity.node_id())
        .await
        .unwrap();
    wait("disconnected", || async {
        !bob.transport
            .is_connected(alice.state.identity.node_id())
            .await
    })
    .await;
    alice
        .transport
        .connect(
            bob.state.identity.node_id(),
            &bob.transport.listen_addr().unwrap().to_string(),
        )
        .await
        .unwrap();
    wait("reconnected", || {
        bob.transport.is_connected(alice.state.identity.node_id())
    })
    .await;
    let pays = a.list_payments(200).await.unwrap().len();
    let fresh = format!("{:032x}", rand::random::<u128>());
    let offer2 = format!(r#"{{"v":1,"call_id":"{fresh}","media":"audio","sdp":"{sdp}"}}"#);
    let (status, body) = signal(&alice, &bob_hex, 400, offer2.clone()).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    assert_eq!(
        (
            body["amount_msat"].as_u64(),
            body["readmission_msat"].as_u64()
        ),
        (Some(10_000), Some(2_001)),
        "{body}"
    );
    assert_eq!(
        recv_kind(&mut bob, &alice_id, 400)
            .await
            .plaintext
            .as_deref(),
        Some(offer2.as_str())
    );
    assert!(a.list_payments(200).await.unwrap().len() > pays);
    let entry = alice
        .state
        .storage
        .call_get(&bob_id, &fresh)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (entry.phase, entry.pending),
        (konsensus_core::payloads::call::Phase::Ringing, None),
        "committed only once paid"
    );
    println!("call after reconnect: {body}");
    steps.pass("call after reconnect re-admitted once (2001 msat), then paid the call and rang B");
    drop(alice);
    drop(bob);
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
    c.stop().unwrap();
    println!("REGTEST-CALLS complete in {:?}", steps.started.elapsed());
}

/// Mesh meeting of three over real LDK on regtest (small group meetings,
/// prototype). Topology: apps A (host), B, C each with one channel to the
/// routing node R. A meeting is nothing but 1:1 calls sharing a meeting id
/// and roster [A, B, C]; the earlier participant places (and pays) each leg:
/// A->B, A->C, B->C. Each leg offer pays the callee's `call_msat` once
/// (10,000 msat); answers and hangups pay the realtime price (1,000 msat), each
/// plus R's forwarding fee. A leg out of roster order is refused by the
/// caller's own node before anything is paid.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn real_ldk_regtest_meeting() {
    use axum::http::StatusCode;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();
    let mut steps = Steps::new();
    let chain = infra::Chain::start().await;
    let dirs = [(); 4].map(|_| tempfile::tempdir().unwrap());
    let (a, _) = routed_lightning(dirs[0].path(), &chain).await;
    let (b, addr_b) = routed_lightning(dirs[1].path(), &chain).await;
    let (c, addr_c) = routed_lightning(dirs[2].path(), &chain).await;
    let (r, addr_r) = infra::router(dirs[3].path(), &chain).await;
    steps.pass("chain + 4 real LDK nodes started (apps A, B, C; router R)");
    // The inbound anchor acceptor must hold its reserve on-chain.
    chain.fund(b.node()).await;
    chain.fund(a.node()).await;
    chain.fund(c.node()).await;
    chain.fund(&r).await;
    a.open_channel(&r.node_id().to_string(), &addr_r, 1_000_000, false, None)
        .await
        .unwrap();
    chain
        .confirm_channel(a.node(), &r, &[b.node(), c.node()])
        .await;
    r.open_channel(
        b.node().node_id(),
        addr_b.parse().unwrap(),
        1_000_000,
        None,
        None,
    )
    .unwrap();
    chain
        .confirm_channel(&r, b.node(), &[a.node(), c.node()])
        .await;
    r.open_channel(
        c.node().node_id(),
        addr_c.parse().unwrap(),
        1_000_000,
        None,
        None,
    )
    .unwrap();
    chain
        .confirm_channel(&r, c.node(), &[a.node(), b.node()])
        .await;
    steps.pass("channels A->R, R->B, R->C opened and usable");

    router_tariff(&r);
    wait("R's channel_updates reach A, B and C", || async {
        hop_policy(a.node(), &r).is_some()
            && hop_policy(b.node(), &r).is_some()
            && hop_policy(c.node(), &r).is_some()
    })
    .await;
    // R's fee on its hop towards each app.
    let (to_a, to_b, to_c) = (
        hop_policy(a.node(), &r).unwrap(),
        hop_policy(b.node(), &r).unwrap(),
        hop_policy(c.node(), &r).unwrap(),
    );
    // B and C need outbound liquidity to answer, hang up and (B) place a leg.
    for (to, node, policy) in [(&b, "B", to_b), (&c, "C", to_c)] {
        let liquidity = 50_000_000;
        let inv = to
            .create_invoice(liquidity, "regtest meeting liquidity", 600)
            .await
            .unwrap();
        a.pay_invoice_with_fee_limit(&inv.bolt11, hop_fee(policy, liquidity))
            .await
            .unwrap();
        settle(&a, &inv.payment_hash).await;
        settle(to, &inv.payment_hash).await;
        println!("liquidity to {node} settled");
    }
    wait("liquidity committed", || async {
        capacity(b.node()) > 10_000_000 && capacity(c.node()) > 10_000_000
    })
    .await;
    steps.pass("routed liquidity A->R->B and A->R->C settled");

    let mut alice = app::App::start(dirs[0].path(), &chain, a.clone()).await;
    let mut bob = app::App::start(dirs[1].path(), &chain, b.clone()).await;
    let mut carol = app::App::start(dirs[2].path(), &chain, c.clone()).await;
    // The stateless quote gate deliberately quarantines the first second.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    // A cycle, so each node is first-contacted once: the admission ledger is
    // process-global and all three apps share this test process.
    contacts(&mut alice, &mut bob).await;
    contacts(&mut bob, &mut carol).await;
    contacts(&mut carol, &mut alice).await;
    steps.pass("A-B, A-C, B-C are paid contacts with E2EE sessions");

    let (a_id, b_id, c_id) = (
        *alice.state.identity.node_id(),
        *bob.state.identity.node_id(),
        *carol.state.identity.node_id(),
    );
    let (a_hex, b_hex, c_hex) = (a_id.to_hex(), b_id.to_hex(), c_id.to_hex());
    let meeting = format!("{:032x}", rand::random::<u128>());
    let sdp = r"v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n";
    let leg = |call_id: &str| {
        format!(
            r#"{{"v":1,"call_id":"{call_id}","media":"audio","sdp":"{sdp}","meeting":{{"id":"{meeting}","roster":["{a_hex}","{b_hex}","{c_hex}"]}}}}"#
        )
    };
    let answer = |call_id: &str| format!(r#"{{"v":1,"call_id":"{call_id}","sdp":"{sdp}"}}"#);
    let hangup = |call_id: &str| format!(r#"{{"v":1,"call_id":"{call_id}","reason":"hangup"}}"#);
    let (ab, ac, bc) = [(); 3]
        .map(|_| format!("{:032x}", rand::random::<u128>()))
        .into();

    let (a_used0, b_used0, c_used0) = (alice.used(), bob.used(), carol.used());
    let (a_cap0, b_cap0, c_cap0, r_cap0) = (
        capacity(a.node()),
        capacity(b.node()),
        capacity(c.node()),
        capacity(&r),
    );
    let pays = |n: &Arc<LdkProvider>| {
        let n = n.clone();
        async move { n.list_payments(500).await.unwrap().len() }
    };
    let c_pays0 = pays(&c).await;

    // A leg out of roster order: C (last) may not ring A. C's node refuses it
    // before any price query or payment.
    let wrong = format!("{:032x}", rand::random::<u128>());
    let (status, body) = signal(&carol, &a_hex, 400, leg(&wrong)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["reason"], "call_signal_invalid", "{body}");
    assert_eq!(pays(&c).await, c_pays0, "refused leg pays nothing");
    assert_eq!(carol.used(), c_used0);
    steps.pass("out-of-order leg (C->A) refused by C's own node, nothing paid");

    // Host invites: one leg to each invitee, each paid once at the callee's call price.
    for (to, to_hex, to_id, call) in [
        (&mut bob, &b_hex, b_id, &ab),
        (&mut carol, &c_hex, c_id, &ac),
    ] {
        to.received = to.state.ws_broadcast.subscribe();
        let (status, body) = signal(&alice, to_hex, 400, leg(call)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["amount_msat"], 10_000, "{body}");
        let rung = recv_from(to, &a_id, 400).await;
        assert_eq!(rung.plaintext.as_deref(), Some(leg(call).as_str()));
        let _ = to_id;
    }
    steps.pass("host A placed legs A->B and A->C, 10000 msat each, both rang");

    // The same leg again: refused before paying (single-use per leg).
    let (status, body) = signal(&alice, &b_hex, 400, leg(&ab)).await;
    assert_eq!(
        (status, body["reason"].as_str()),
        (StatusCode::BAD_REQUEST, Some("call_id_used")),
        "{body}"
    );

    // B joins: answers the host's leg, then places its own leg to the later C.
    alice.received = alice.state.ws_broadcast.subscribe();
    let (status, body) = signal(&bob, &a_hex, 401, answer(&ab)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    recv_from(&mut alice, &b_id, 401).await;
    // The call-price query limit (one per peer per 2 s) is process-global, and
    // A just asked C: in this shared test process B must wait it out.
    tokio::time::sleep(Duration::from_millis(2_100)).await;
    carol.received = carol.state.ws_broadcast.subscribe();
    let (status, body) = signal(&bob, &c_hex, 400, leg(&bc)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["amount_msat"], 10_000, "{body}");
    recv_from(&mut carol, &b_id, 400).await;
    steps.pass("B joined: answered A, placed leg B->C (10000 msat)");

    // C joins: answers both ringing legs of the meeting.
    alice.received = alice.state.ws_broadcast.subscribe();
    bob.received = bob.state.ws_broadcast.subscribe();
    let (status, body) = signal(&carol, &a_hex, 401, answer(&ac)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body2) = signal(&carol, &b_hex, 401, answer(&bc)).await;
    assert_eq!(status, StatusCode::OK, "{body2}");
    recv_from(&mut alice, &c_id, 401).await;
    recv_from(&mut bob, &c_id, 401).await;
    for (x, y, call) in [
        (&alice, &b_id, &ab),
        (&alice, &c_id, &ac),
        (&bob, &c_id, &bc),
    ] {
        let e = x.state.storage.call_get(y, call).await.unwrap().unwrap();
        assert_eq!(e.phase, konsensus_core::payloads::call::Phase::Live);
    }
    steps.pass("C joined: all three legs live (full mesh)");

    // C leaves: one paid hangup per live leg. A and B stay connected.
    alice.received = alice.state.ws_broadcast.subscribe();
    bob.received = bob.state.ws_broadcast.subscribe();
    for (to, call) in [(&a_hex, &ac), (&b_hex, &bc)] {
        let (status, body) = signal(&carol, to, 403, hangup(call)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    recv_from(&mut alice, &c_id, 403).await;
    recv_from(&mut bob, &c_id, 403).await;
    assert_eq!(
        alice
            .state
            .storage
            .call_get(&b_id, &ab)
            .await
            .unwrap()
            .unwrap()
            .phase,
        konsensus_core::payloads::call::Phase::Live
    );
    // An ended leg takes no more signals, even from a participant.
    let (status, body) = signal(&bob, &c_hex, 403, hangup(&bc)).await;
    assert_eq!(
        (status, body["reason"].as_str()),
        (StatusCode::BAD_REQUEST, Some("call_not_live")),
        "{body}"
    );
    steps.pass("C left (2 paid hangups); A-B still live; ended leg refused");

    // A ends the meeting's last leg.
    bob.received = bob.state.ws_broadcast.subscribe();
    let (status, body) = signal(&alice, &b_hex, 403, hangup(&ab)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    recv_from(&mut bob, &a_id, 403).await;
    steps.pass("A hung up the last leg");

    // msat-exact. Paid (principal + R's fee on the hop to the payee):
    //   A: offers A->B, A->C (10000 each), hangup A->B (1000)
    //   B: offer B->C (10000), answer B->A (1000)
    //   C: answers C->A, C->B, hangups C->A, C->B (1000 each)
    let f = |p, amt| hop_fee(p, amt);
    let a_paid = 10_000 + f(to_b, 10_000) + 10_000 + f(to_c, 10_000) + 1_000 + f(to_b, 1_000);
    let b_paid = 10_000 + f(to_c, 10_000) + 1_000 + f(to_a, 1_000);
    let c_paid = 2 * (1_000 + f(to_a, 1_000)) + 2 * (1_000 + f(to_b, 1_000));
    let (a_got, b_got, c_got) = (3_000, 13_000, 20_000);
    let r_earned = (a_paid - 21_000) + (b_paid - 11_000) + (c_paid - 4_000);
    wait("exact channel deltas after the meeting", || async {
        capacity(a.node()) == a_cap0 - a_paid + a_got
            && capacity(b.node()) == b_cap0 - b_paid + b_got
            && capacity(c.node()) == c_cap0 - c_paid + c_got
            && capacity(&r) == r_cap0 + r_earned
    })
    .await;
    assert_eq!(
        alice.used() - a_used0,
        a_paid,
        "A budget = principals + actual fees"
    );
    assert_eq!(
        bob.used() - b_used0,
        b_paid,
        "B budget = principals + actual fees"
    );
    assert_eq!(
        carol.used() - c_used0,
        c_paid,
        "C budget = principals + actual fees"
    );
    println!(
        "MEETING RECONCILED: A paid {a_paid} got {a_got}; B paid {b_paid} got {b_got}; C paid {c_paid} got {c_got}; R earned {r_earned} msat"
    );
    steps.pass("msat reconciliation: channels and budgets, per participant");
    drop((alice, bob, carol));
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
    c.shutdown().await.unwrap();
    r.stop().unwrap();
    println!("REGTEST-MEETING complete in {:?}", steps.started.elapsed());
}

/// Rooms MVP over real LDK on regtest. Topology: apps A (sender), B, C, D,
/// each with one channel to the routing node R. A room is ordinary chat
/// (kind 0) carrying a room binding {id, roster, salt}, the id committing to
/// the roster; A pays each other member through the room fan-out: B, C and D
/// each get their own envelope and are paid their chat price (2,001 msat)
/// plus R's fee on the hop to them. B replies with one 1:1 room leg, and A's
/// room thread shows both directions, A's three copies as one entry.
/// Refusals, msat-exact: A's own node refuses a roster without A, a 1:1 room
/// chat to a non-member and the room id with a swapped roster before paying;
/// a member whose node does not advertise `room_binding_v1` is skipped and
/// paid nothing; and A refuses (withdraws, never shows) paid room chats from
/// B whose roster lacks B or whose roster does not match the room id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn real_ldk_regtest_room() {
    use axum::http::StatusCode;
    use konsensus_core::traits::transport::MessageTransport;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();
    let mut steps = Steps::new();
    let chain = infra::Chain::start().await;
    let dirs = [(); 5].map(|_| tempfile::tempdir().unwrap());
    let (a, _) = routed_lightning(dirs[0].path(), &chain).await;
    let (b, addr_b) = routed_lightning(dirs[1].path(), &chain).await;
    let (c, addr_c) = routed_lightning(dirs[2].path(), &chain).await;
    let (d, addr_d) = routed_lightning(dirs[3].path(), &chain).await;
    let (r, addr_r) = infra::router(dirs[4].path(), &chain).await;
    steps.pass("chain + 5 real LDK nodes started (apps A, B, C, D; router R)");
    // The inbound anchor acceptor must hold its reserve on-chain.
    chain.fund(b.node()).await;
    chain.fund(d.node()).await;
    chain.fund(a.node()).await;
    chain.fund(c.node()).await;
    chain.fund(&r).await;
    a.open_channel(&r.node_id().to_string(), &addr_r, 1_000_000, false, None)
        .await
        .unwrap();
    chain
        .confirm_channel(a.node(), &r, &[b.node(), c.node(), d.node()])
        .await;
    r.open_channel(
        b.node().node_id(),
        addr_b.parse().unwrap(),
        800_000,
        None,
        None,
    )
    .unwrap();
    chain
        .confirm_channel(&r, b.node(), &[a.node(), c.node(), d.node()])
        .await;
    r.open_channel(
        c.node().node_id(),
        addr_c.parse().unwrap(),
        800_000,
        None,
        None,
    )
    .unwrap();
    chain
        .confirm_channel(&r, c.node(), &[a.node(), b.node(), d.node()])
        .await;
    r.open_channel(
        d.node().node_id(),
        addr_d.parse().unwrap(),
        800_000,
        None,
        None,
    )
    .unwrap();
    chain
        .confirm_channel(&r, d.node(), &[a.node(), b.node(), c.node()])
        .await;
    steps.pass("channels A->R, R->B, R->C, R->D opened and usable");

    router_tariff(&r);
    wait("R's channel_updates reach A, B, C and D", || async {
        [a.node(), b.node(), c.node(), d.node()]
            .iter()
            .all(|n| hop_policy(n, &r).is_some())
    })
    .await;
    let [to_a, to_b, to_c, to_d] =
        [a.node(), b.node(), c.node(), d.node()].map(|n| hop_policy(n, &r).unwrap());
    // Members need outbound liquidity to reply as contacts (and B to pay A).
    for (to, node, policy) in [(&b, "B", to_b), (&c, "C", to_c), (&d, "D", to_d)] {
        let liquidity = 50_000_000;
        let inv = to
            .create_invoice(liquidity, "regtest room liquidity", 600)
            .await
            .unwrap();
        a.pay_invoice_with_fee_limit(&inv.bolt11, hop_fee(policy, liquidity))
            .await
            .unwrap();
        settle(&a, &inv.payment_hash).await;
        settle(to, &inv.payment_hash).await;
        println!("liquidity to {node} settled");
    }
    wait("liquidity committed", || async {
        [b.node(), c.node(), d.node()]
            .iter()
            .all(|n| capacity(n) > 10_000_000)
    })
    .await;
    steps.pass("routed liquidity A->R->{B,C,D} settled");

    let mut alice = app::App::start(dirs[0].path(), &chain, a.clone()).await;
    let mut bob = app::App::start(dirs[1].path(), &chain, b.clone()).await;
    let mut carol = app::App::start(dirs[2].path(), &chain, c.clone()).await;
    let mut dave = app::App::start(dirs[3].path(), &chain, d.clone()).await;
    // The stateless quote gate deliberately quarantines the first second.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    // A first-contacts each member once (the admission ledger is process-global).
    let bob_reply = contacts(&mut alice, &mut bob).await;
    contacts(&mut alice, &mut carol).await;
    contacts(&mut alice, &mut dave).await;
    steps.pass("A-B, A-C, A-D are paid contacts with E2EE sessions");

    let (a_id, b_id, c_id, d_id) = (
        *alice.state.identity.node_id(),
        *bob.state.identity.node_id(),
        *carol.state.identity.node_id(),
        *dave.state.identity.node_id(),
    );
    for peer in [b_id, c_id, d_id] {
        let info = alice.transport.peer_info(&peer).await.expect("connected");
        assert!(
            info.capabilities
                .iter()
                .any(|c| c == r#"Custom("room_binding_v1")"#),
            "{:?}",
            info.capabilities
        );
    }
    use konsensus_core::payloads::room::RoomBinding;
    let room_of = |ids: &[konsensus_core::NodeId]| RoomBinding::create(ids).unwrap();
    let room_chat = |room: &RoomBinding, text: &str| {
        json!({"v": 1, "room": room, "msg": format!("{:032x}", rand::random::<u128>()), "text": text}).to_string()
    };
    async fn send_room(
        alice: &app::App,
        room: &RoomBinding,
        plaintext: String,
    ) -> (StatusCode, Value) {
        alice
            .post(
                "/api/v1/messages/compose",
                json!({"recipient": room.id, "is_room": true, "kind": 0, "plaintext": plaintext}),
                false,
            )
            .await
    }
    let pays = |n: &Arc<LdkProvider>| {
        let n = n.clone();
        async move { n.list_payments(500).await.unwrap().len() }
    };
    let chat_msat: u64 = 2_001;
    let (a_used0, b_used0) = (alice.used(), bob.used());
    let caps0 = [
        capacity(a.node()),
        capacity(b.node()),
        capacity(c.node()),
        capacity(d.node()),
        capacity(&r),
    ];
    let a_pays0 = pays(&a).await;

    // Refused by A's own node before any quote or payment.
    let full = room_of(&[a_id, b_id, c_id, d_id]);
    let not_mine = room_of(&[b_id, c_id, d_id]);
    let (status, body) = send_room(&alice, &not_mine, room_chat(&not_mine, "not mine")).await;
    assert_eq!(
        (status, body["reason"].as_str()),
        (StatusCode::BAD_REQUEST, Some("room_sender_not_member")),
        "{body}"
    );
    let (status, body) = alice
        .post("/api/v1/messages/compose", json!({"recipient": d_id.to_hex(), "kind": 0, "plaintext": room_chat(&room_of(&[a_id, b_id, c_id]), "not yours")}), false)
        .await;
    assert_eq!(
        (status, body["reason"].as_str()),
        (StatusCode::BAD_REQUEST, Some("room_recipient_not_member")),
        "{body}"
    );
    // The room id of [A, B, C, D] with D swapped for an outsider.
    let outsider = NodeIdentity::generate().unwrap().1;
    let mut swapped = full.clone();
    swapped.roster = room_of(&[a_id, b_id, c_id, *outsider.node_id()]).roster;
    let (status, body) = send_room(&alice, &full, room_chat(&swapped, "swapped")).await;
    assert_eq!(
        (status, body["reason"].as_str()),
        (StatusCode::BAD_REQUEST, Some("room_binding_invalid")),
        "{body}"
    );
    assert_eq!(
        (pays(&a).await, alice.used()),
        (a_pays0, a_used0),
        "nothing paid"
    );
    steps.pass("roster without A, a 1:1 room chat to a non-member, a swapped roster: refused by A's node, nothing paid");

    // Fan-out to 3 members: each paid once, on its own envelope.
    let text = room_chat(&full, "hello room");
    for app in [&mut bob, &mut carol, &mut dave] {
        app.received = app.state.ws_broadcast.subscribe();
    }
    let (status, body) = send_room(&alice, &full, text.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["amount_msat"], 3 * chat_msat, "{body}");
    let outcomes = body["member_outcomes"].as_array().unwrap();
    assert_eq!(outcomes.len(), 3, "{body}");
    for o in outcomes {
        assert_eq!(
            (o["status"].as_str(), o["amount_msat"].as_u64()),
            (Some("settled"), Some(chat_msat)),
            "{o}"
        );
    }
    for app in [&mut bob, &mut carol, &mut dave] {
        let got = recv_from(app, &a_id, 0).await;
        assert_eq!(got.plaintext.as_deref(), Some(text.as_str()));
        assert_eq!(
            got.envelope.recipient,
            konsensus_core::Recipient::Node(*app.state.identity.node_id()),
            "addressed to the member"
        );
        assert_eq!(got.envelope.payment_proof.amount_msat, chat_msat);
    }
    steps.pass("A -> {B, C, D}: 3 paid envelopes, 2001 msat each, all delivered");

    // B answers the room on its 1:1 leg to A (how the app sends: one leg per
    // member). A's room thread holds both directions, A's copies as one entry.
    let b_used_reply = bob.used();
    let reply_text = room_chat(&full, "hello from b");
    let reply = bob.compose(&mut alice, &reply_text).await;
    assert_eq!(reply["amount_msat"], chat_msat, "{reply}");
    let reply_paid = bob.used() - b_used_reply;
    let (status, thread) = alice
        .get(&format!("/api/v1/messages?room={}", full.id), true)
        .await;
    assert_eq!(status, StatusCode::OK, "{thread}");
    let thread = thread.as_array().unwrap();
    assert_eq!(thread.len(), 2, "{thread:?}");
    let ours = thread
        .iter()
        .find(|m| m["sender"] == a_id.to_hex())
        .expect("A's own room message");
    assert_eq!(
        (
            ours["recipient"].as_str(),
            ours["payment_amount_msat"].as_u64()
        ),
        (Some(full.id.as_str()), Some(3 * chat_msat)),
        "{ours}"
    );
    let copies: Vec<&str> = ours["copies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["recipient"].as_str().unwrap())
        .collect();
    let mut members = vec![b_id.to_hex(), c_id.to_hex(), d_id.to_hex()];
    members.sort();
    assert_eq!(copies, members, "{ours}");
    let theirs = thread
        .iter()
        .find(|m| m["sender"] == b_id.to_hex())
        .expect("B's room reply");
    assert_eq!(theirs["plaintext"].as_str(), Some(reply_text.as_str()));
    assert_eq!(theirs["room"]["id"].as_str(), Some(full.id.as_str()));
    steps.pass(
        "B's 1:1 room leg (2001 msat) reaches A; A's thread: B's reply + A's 3 copies as one",
    );

    // A member whose node does not advertise room_binding_v1 (here: a node
    // A is not connected to) is skipped before any quote, paid nothing.
    let absent = NodeIdentity::generate().unwrap().1;
    let partial_room = room_of(&[a_id, b_id, *absent.node_id()]);
    let partial = room_chat(&partial_room, "partial");
    bob.received = bob.state.ws_broadcast.subscribe();
    let (status, body) = send_room(&alice, &partial_room, partial.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["amount_msat"], chat_msat, "{body}");
    let skipped = body["member_outcomes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["recipient"] == absent.node_id().to_hex())
        .unwrap()
        .clone();
    assert_eq!(
        (
            skipped["status"].as_str(),
            skipped["amount_msat"].as_u64(),
            skipped["code"].as_str()
        ),
        (Some("refused"), Some(0), Some("room_binding_unsupported"))
    );
    assert_eq!(
        recv_from(&mut bob, &a_id, 0).await.plaintext.as_deref(),
        Some(partial.as_str())
    );
    steps.pass("unsupported member skipped (0 msat); B paid 2001 msat");

    // Receive side: B pays A for room chats only a modified node would send
    // (B's own compose refuses them). A's gate admits each payment, then A
    // refuses the binding: withdrawn, never shown, terminal for B.
    let price = bob_reply["amount_msat"].as_u64().unwrap();
    assert_eq!(price, chat_msat);
    let hex32 = |s: &str| <[u8; 32]>::try_from(hex::decode(s).unwrap()).unwrap();
    let mut swapped_in = full.clone();
    swapped_in.roster = room_of(&[a_id, b_id, c_id, *outsider.node_id()]).roster;
    for (rogue, code) in [
        (
            room_chat(&room_of(&[a_id, c_id, d_id]), "let me in"),
            "room_sender_not_member:",
        ),
        (
            room_chat(&swapped_in, "new roster, same room"),
            "room_binding_invalid:",
        ),
    ] {
        let invoice = a
            .create_invoice(price, "rogue room chat", 600)
            .await
            .unwrap();
        b.pay_invoice_with_fee_limit(&invoice.bolt11, hop_fee(to_a, price))
            .await
            .unwrap();
        settle(&b, &invoice.payment_hash).await;
        let preimage = b
            .get_payment_status(&invoice.payment_hash)
            .await
            .unwrap()
            .preimage
            .expect("preimage");
        let ratchet = bob
            .state
            .session_manager
            .encrypt(&a_id, rogue.as_bytes())
            .await
            .unwrap();
        let mut envelope = konsensus_core::UkmEnvelopeBuilder::new(
            0,
            b_id,
            konsensus_core::Recipient::Node(a_id),
            konsensus_crypto::ratchet_message_to_bytes(&ratchet),
            konsensus_core::PaymentProof::new(
                hex32(&invoice.payment_hash),
                hex32(&preimage),
                price,
            ),
        )
        .build();
        envelope.signature = konsensus_core::Signature::from_ed25519(
            &bob.state.identity.sign(&envelope.signable_bytes()),
        );
        bob.state.storage.store_message(&envelope).await.unwrap();
        bob.state
            .storage
            .prepare_delivery(&envelope.id, &a_id)
            .await
            .unwrap();
        let mut b_delivery = bob.state.ws_delivery_broadcast.subscribe();
        alice.received = alice.state.ws_broadcast.subscribe();
        bob.transport.send(&a_id, &envelope).await.unwrap();
        let status = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let s = b_delivery.recv().await.unwrap();
                if s.message_id == envelope.id.to_hex() {
                    return s;
                }
            }
        })
        .await
        .expect("A answered the rogue room chat");
        assert_eq!(status.status, "failed_paid", "terminal: {status:?}");
        assert!(
            status
                .reason
                .as_deref()
                .unwrap_or_default()
                .starts_with(code),
            "{status:?}"
        );
        assert!(
            alice
                .state
                .storage
                .get_message(&envelope.id)
                .await
                .unwrap()
                .is_none(),
            "withdrawn on A"
        );
        while let Ok(m) = alice.received.try_recv() {
            assert_ne!(
                m.envelope.id, envelope.id,
                "the refused room chat reached A's app"
            );
        }
        let (_, listed) = alice.get("/api/v1/messages?limit=1000", true).await;
        assert!(
            listed
                .as_array()
                .unwrap()
                .iter()
                .all(|m| m["id"] != envelope.id.to_hex()),
            "listed on A"
        );
    }
    steps.pass("A refused B's paid room chats (roster without B; swapped roster under the room id), withdrawn");

    // msat-exact, between the snapshots:
    //   A paid 3 fan-out legs + 1 partial leg; B paid A its room reply and
    //   two refused rogue chats.
    let f = hop_fee;
    let a_paid = chat_msat
        + f(to_b, chat_msat)
        + chat_msat
        + f(to_c, chat_msat)
        + chat_msat
        + f(to_d, chat_msat)
        + chat_msat
        + f(to_b, chat_msat);
    let b_paid = 3 * (price + f(to_a, price));
    let (a_got, b_got, c_got, d_got) = (3 * price, 2 * chat_msat, chat_msat, chat_msat);
    let r_earned = (a_paid - 4 * chat_msat) + (b_paid - 3 * price);
    wait("exact channel deltas after the room", || async {
        capacity(a.node()) == caps0[0] - a_paid + a_got
            && capacity(b.node()) == caps0[1] - b_paid + b_got
            && capacity(c.node()) == caps0[2] + c_got
            && capacity(d.node()) == caps0[3] + d_got
            && capacity(&r) == caps0[4] + r_earned
    })
    .await;
    assert_eq!(
        alice.used() - a_used0,
        a_paid,
        "A budget = principals + actual fees"
    );
    assert_eq!(
        reply_paid,
        price + f(to_a, price),
        "B's reply leg: price + actual fee"
    );
    assert_eq!(
        bob.used() - b_used0,
        reply_paid,
        "B's rogue payments bypassed its app budget"
    );
    println!(
        "ROOM RECONCILED: A paid {a_paid} got {a_got}; B paid {b_paid} got {b_got}; C got {c_got}; D got {d_got}; R earned {r_earned} msat"
    );
    steps.pass("msat reconciliation: channels and budgets, per member");
    drop((alice, bob, carol, dave));
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
    c.shutdown().await.unwrap();
    d.shutdown().await.unwrap();
    r.stop().unwrap();
    println!("REGTEST-ROOM complete in {:?}", steps.started.elapsed());
}

/// Real pre-dispatch reservation release. This is deliberately a NO-ROUTE
/// control, not a claim that a two-node direct channel charges forwarding fees.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn real_ldk_predispatch_refusal() {
    let chain = infra::Chain::start().await;
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, _) = infra::lightning(dir_a.path(), &chain).await;
    let (b, _) = infra::lightning(dir_b.path(), &chain).await;
    let alice = app::App::start(dir_a.path(), &chain, a.clone()).await;
    let invoice = b
        .create_invoice(2_001, "no-route refusal control", 600)
        .await
        .unwrap();
    // Startup sync is asynchronous. Reach the payment dispatch gate, rather
    // than racing its wallet-readiness guard and receiving 503/not_ready.
    wait("payer ready", || a.money_ready()).await;
    let (status, body) = alice
        .post(
            "/api/v1/payments/pay",
            json!({
                "request_id": "regtest-no-route", "bolt11": invoice.bolt11, "max_routing_fee_msat": 37
            }),
            false,
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "not_dispatched", "{body}");
    assert_eq!(body["max_routing_fee_msat"], 37);
    assert_eq!(
        alice.used(),
        0,
        "principal + fee reservation must be released"
    );
    assert_eq!(
        a.get_payment_status(&invoice.payment_hash)
            .await
            .unwrap()
            .status,
        PaymentStatus::Failed
    );
    assert_eq!(
        b.get_payment_status(&invoice.payment_hash)
            .await
            .unwrap()
            .status,
        PaymentStatus::Pending
    );
    assert_eq!(a.get_balance_msat().await.unwrap(), 0);
    assert_eq!(b.get_balance_msat().await.unwrap(), 0);
    assert!(a.node().list_channels().is_empty());
    println!("real LDK no-route refusal: 2001 msat + 37 msat fee reservation released; no balance movement");
    drop(alice);
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
}

/// A sender keeps an offline contact's message unpaid, then pays and delivers
/// that same sealed message once the recipient's persistent app comes back.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn real_ldk_regtest_held_delivery_when_back() {
    held_delivery_when_back(false).await;
}

/// A whole-box restart can restore Noise before the Lightning channel.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn real_ldk_regtest_held_delivery_when_whole_box_back() {
    held_delivery_when_back(true).await;
}

#[cfg(unix)]
async fn held_delivery_when_back(whole_box: bool) {
    use axum::http::StatusCode;
    use konsensus_core::traits::transport::MessageTransport;

    // Include every status: even a failed or in-flight attempt while offline
    // would violate the promise that holding makes no payment.
    async fn payment_hashes(
        node: &LdkProvider,
        direction: PaymentDirection,
        settled_only: bool,
    ) -> Vec<String> {
        let mut hashes: Vec<_> = node
            .list_payments(200)
            .await
            .unwrap()
            .into_iter()
            .filter(|payment| {
                payment.direction == direction
                    && (!settled_only || payment.status == PaymentStatus::Settled)
            })
            .map(|payment| payment.payment_hash)
            .collect();
        hashes.sort();
        hashes
    }

    async fn assert_progress(a: &LdkProvider, before: &[String], view: &Value) -> usize {
        // This isolated pair has no other outgoing traffic after the baseline.
        // Failed attempts may precede the single live/settled payment, but may
        // never strand the operation in a terminal state.
        let attempts: Vec<_> = a
            .list_payments(200)
            .await
            .unwrap()
            .into_iter()
            .filter(|p| {
                p.direction == PaymentDirection::Outgoing && !before.contains(&p.payment_hash)
            })
            .collect();
        assert!(
            matches!(
                view["state"].as_str(),
                Some(
                    "held"
                        | "paying"
                        | "payment_unknown"
                        | "paid"
                        | "sent"
                        | "acked"
                        | "prepared"
                        | "released"
                        | "rejected_retryable"
                )
            ),
            "whole-box return became terminal: {view}; payments={attempts:?}"
        );
        let failed = attempts
            .iter()
            .filter(|p| matches!(p.status, PaymentStatus::Failed | PaymentStatus::Expired))
            .count();
        assert!(
            attempts.len() - failed <= 1,
            "at most one live or settled outgoing payment: {view}; payments={attempts:?}"
        );
        // `held` is automatically retryable by the sweeper; its API
        // retry_allowed flag describes a manual retry and is false there.
        failed
    }

    // Reuse paid_message_and_reply's real two-node direct-channel fixture.
    let calls = || app::CallOptions {
        block_msat: 7_001,
        max_minutes: 3,
        offer_msat: 1_000,
        chat_msat: 2_001,
    };
    let pair = paid_call::Pair::start(
        calls(),
        calls(),
        [None; 2],
        three_node::direct_channel_fee_policy(),
    )
    .await;
    // Keep the fixture's chain and directories alive through app/wallet shutdown.
    let (a, mut d, chain) = (&pair.a, pair.b, &pair._chain);
    let (mut alice, mut dave) = (pair.caller, pair.callee);
    let a_id = *alice.state.identity.node_id();
    let d_id = *dave.state.identity.node_id();
    let d_identity = dave.state.identity.clone();
    let d_dir = dave.state.data_dir.clone().unwrap();
    three_node::elevate(&mut alice, &[]).await;
    // As in app_grant::pair, reconnect after both contacts are listed: the
    // initial supervised dial can precede the reciprocal LightningInfo exchange.
    let old_a = alice.transport.connected_since(&d_id).await.unwrap();
    let old_d = dave.transport.connected_since(&a_id).await.unwrap();
    alice.transport.disconnect(&d_id).await.unwrap();
    three_node::connect(&alice, &dave, "held contact setup reconnect").await;
    wait("held contact replacement connections", || async {
        alice
            .transport
            .connected_since(&d_id)
            .await
            .is_some_and(|generation| generation != old_a)
            && dave
                .transport
                .connected_since(&a_id)
                .await
                .is_some_and(|generation| generation != old_d)
    })
    .await;
    wait("D's bound Lightning identity", || async {
        matches!(
            alice.state.peer_ln_pubkeys.lock().await.get(&d_id),
            Some(konsensus_api::state::PeerLightningKey::Verified(key))
                if key == &d.node().node_id().to_string()
        )
    })
    .await;
    assert_eq!(a.node().list_channels().len(), 1, "only the A->D channel");
    assert!(a.node().list_channels()[0].is_usable);
    assert_eq!(
        a.node().list_channels()[0].counterparty_node_id,
        d.node().node_id()
    );
    let (a_before_first, d_before_first) = (capacity(a.node()), capacity(d.node()));
    let first = alice
        .compose(&mut dave, "settled contact before the hold")
        .await;
    settle(a, first["payment_hash"].as_str().unwrap()).await;
    settle(&d, first["payment_hash"].as_str().unwrap()).await;
    wait("initial message channel settlement", || async {
        capacity(a.node()) == a_before_first - 2_001 && capacity(d.node()) == d_before_first + 2_001
    })
    .await;
    assert!(alice
        .state
        .storage
        .has_settled_delivery_to(&d_id.to_hex())
        .await
        .unwrap());
    assert!(alice.state.session_manager.can_send(&d_id).await);
    let received_before = dave
        .state
        .storage
        .get_conversation_messages(&d_id.to_hex(), &a_id.to_hex(), false, 100, None)
        .await
        .unwrap()
        .len();
    let outgoing_before = payment_hashes(a, PaymentDirection::Outgoing, false).await;
    let incoming_before = payment_hashes(&d, PaymentDirection::Incoming, false).await;
    let outgoing_settled_before = payment_hashes(a, PaymentDirection::Outgoing, true).await;
    let incoming_settled_before = payment_hashes(&d, PaymentDirection::Incoming, true).await;
    let (a_capacity, d_capacity, used_before) =
        (capacity(a.node()), capacity(d.node()), alice.used());

    // Join D's app handlers before stopping or reopening its persistent state.
    // The original variant leaves Lightning running and observable offline.
    dave.stop().await;
    let d_ln_id = d.node().node_id();
    if whole_box {
        d.shutdown().await.unwrap();
        assert!(!d.node().status().is_running);
        wait("A sees D's Lightning channel unusable", || async {
            !a.node()
                .list_channels()
                .iter()
                .any(|c| c.counterparty_node_id == d_ln_id && c.is_usable)
        })
        .await;
        let channels = a.node().list_channels();
        assert_eq!(channels.len(), 1, "channel survives the offline box");
        assert!(
            !channels[0].is_usable,
            "A must observe D's Lightning absence"
        );
    }
    wait("D's app is unreachable", || async {
        !alice.transport.is_connected(&d_id).await
    })
    .await;
    let operation = uuid::Uuid::new_v4().to_string();
    let uri = format!("/api/v1/messages/operations/{operation}");
    let plaintext = "held on A until D is reachable again";
    // Holds currently require the owner key; a paired grant cannot reserve a
    // delayed spend. The existing app grant must remain untouched throughout.
    let (status, held) = alice
        .post(
            "/api/v1/messages/compose",
            json!({
                "operation_id": operation, "recipient": d_id.to_hex(), "kind": 0,
                "plaintext": plaintext, "deliver_when_reachable": true,
                "max_total_msat": 6_000, "wait_ack_ms": 0,
            }),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{held}");
    assert_eq!(held["state"], "held", "{held}");
    assert!(held["payment_hash"].is_null(), "{held}");
    assert_eq!(held["delivered"], false, "{held}");
    let message_id = held["message_id"].as_str().unwrap();
    konsensus_core::MessageId::from_hex(message_id).expect("sealed message id at hold");
    assert!(held["held_until"].as_i64().unwrap() > chrono::Utc::now().timestamp_millis());

    // Drive the same production reconciliation entry point as the timer.
    for _ in 0..2 {
        konsensus_api::handlers::messages::reconcile_operations(&alice.state)
            .await
            .unwrap();
        let (status, view) = alice.get(&uri, true).await;
        assert_eq!(status, StatusCode::OK, "{view}");
        assert_eq!(view["state"], "held", "{view}");
        assert_eq!(view["message_id"], held["message_id"]);
        assert_eq!(view["held_until"], held["held_until"]);
        assert!(view["payment_hash"].is_null(), "{view}");
        assert_eq!(view["delivered"], false, "{view}");
        assert_eq!(
            payment_hashes(a, PaymentDirection::Outgoing, false).await,
            outgoing_before,
            "offline: no outgoing payment"
        );
        assert_eq!(
            payment_hashes(&d, PaymentDirection::Incoming, false).await,
            incoming_before,
            "offline: no incoming payment"
        );
        assert_eq!(alice.used(), used_before, "offline: no app budget used");
        assert_eq!(capacity(a.node()), a_capacity, "offline: no channel debit");
        assert_eq!(capacity(d.node()), d_capacity, "offline: no channel credit");
    }

    if whole_box {
        // App::stop joined its tasks. Release its last provider handle before
        // rebuilding with the original config, including storage and listener.
        wait("D's app released its LDK provider", || async {
            Arc::strong_count(&d) == 1
        })
        .await;
        drop(d);
        d = Arc::new(
            LdkProvider::new(pair.b_config.clone())
                .await
                .unwrap()
                .with_routing_fee_policy(three_node::direct_channel_fee_policy()),
        );
        assert_eq!(d.node().node_id(), d_ln_id, "same Lightning node from disk");
        assert_eq!(capacity(d.node()), d_capacity, "persisted channel balance");
    }
    dave = app::App::start_with_options(
        &d_dir,
        chain,
        d.clone(),
        Some(app::Options {
            identity: d_identity,
            chain_url: chain.api_url.clone(),
            calls: Some(calls()),
            readiness_gated: false,
            owner_approval_key: None,
            chain: None,
        }),
    )
    .await;
    assert_eq!(
        *dave.state.identity.node_id(),
        d_id,
        "same recipient identity"
    );
    assert!(
        dave.state.session_manager.has_session(&a_id).await,
        "recipient session restored from disk"
    );
    let window_channel_usable = if whole_box {
        let addr = dave.transport.listen_addr().unwrap().to_string();
        // Observe A while the ordinary Noise dial runs, without the connect
        // helper's quote-gate sleep. Never dial/reestablish the LDK peer here.
        let (connected, usable) = tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(alice.transport.connect(&d_id, &addr), async {
                while !alice.transport.is_connected(&d_id).await {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                let usable = a
                    .node()
                    .list_channels()
                    .iter()
                    .any(|c| c.counterparty_node_id == d_ln_id && c.is_usable);
                println!("window_channel_usable={usable}");
                konsensus_api::handlers::messages::reconcile_operations(&alice.state)
                    .await
                    .unwrap();
                let (status, view) = alice.get(&uri, true).await;
                assert_eq!(status, StatusCode::OK, "{view}");
                let failed = assert_progress(a, &outgoing_before, &view).await;
                println!(
                    "whole-box window failed_attempts={failed} row_state={}",
                    view["state"]
                );
                usable
            })
        })
        .await
        .expect("whole-box recipient reconnects on Noise");
        connected.unwrap();
        usable
    } else {
        three_node::connect(&alice, &dave, "held recipient back on Noise").await;
        true
    };
    // A whole-box return may need a full 60s peer reconnect interval, plus
    // channel reestablishment and settlement. Keep the original deadline otherwise.
    let delivery_timeout = Duration::from_secs(if whole_box { 120 } else { 60 });
    wait_with_timeout("held operation sent", delivery_timeout, || async {
        konsensus_api::handlers::messages::reconcile_operations(&alice.state)
            .await
            .unwrap();
        let (status, view) = alice.get(&uri, true).await;
        assert_eq!(status, StatusCode::OK, "{view}");
        if whole_box {
            assert_progress(a, &outgoing_before, &view).await;
        }
        assert!(
            !matches!(
                view["state"].as_str(),
                Some("abandoned" | "expired_unpaid" | "failed_paid")
            ),
            "{view}"
        );
        matches!(view["state"].as_str(), Some("sent" | "acked"))
    })
    .await;
    let received = recv_from(&mut dave, &a_id, 0).await;
    assert_eq!(
        received.envelope.id.to_hex(),
        message_id,
        "same message sealed at hold"
    );
    assert_eq!(
        received.envelope.recipient,
        konsensus_core::Recipient::Node(d_id)
    );
    assert_eq!(received.plaintext.as_deref(), Some(plaintext));
    assert_ne!(
        received.envelope.ciphertext,
        plaintext.as_bytes(),
        "encrypted on the wire"
    );
    assert_eq!(received.envelope.payment_proof.amount_msat, 2_001);
    let hash = hex::encode(received.envelope.payment_proof.payment_hash);
    settle(a, &hash).await;
    settle(&d, &hash).await;
    let outgoing = a.get_payment_status(&hash).await.unwrap();
    let incoming = d.get_payment_status(&hash).await.unwrap();
    assert_eq!(outgoing.direction, PaymentDirection::Outgoing);
    assert_eq!(incoming.direction, PaymentDirection::Incoming);
    assert_eq!(outgoing.status, PaymentStatus::Settled);
    assert_eq!(incoming.status, PaymentStatus::Settled);
    assert_eq!(outgoing.payment_hash, hash);
    assert_eq!(incoming.payment_hash, hash);
    assert_eq!(outgoing.amount_msat, 2_001);
    assert_eq!(incoming.amount_msat, outgoing.amount_msat);
    assert_eq!(outgoing.fee_msat.unwrap_or(0), 0, "direct channel");
    assert_eq!(
        outgoing.preimage,
        Some(hex::encode(received.envelope.payment_proof.preimage))
    );
    assert_eq!(incoming.preimage, outgoing.preimage);
    wait("held operation acknowledged", || async {
        konsensus_api::handlers::messages::reconcile_operations(&alice.state)
            .await
            .unwrap();
        let (status, view) = alice.get(&uri, true).await;
        assert_eq!(status, StatusCode::OK, "{view}");
        if whole_box {
            assert_progress(a, &outgoing_before, &view).await;
        }
        view["state"] == "acked"
    })
    .await;
    wait("held payment channel debit", || async {
        capacity(a.node()) == a_capacity - outgoing.amount_msat
            && capacity(d.node()) == d_capacity + outgoing.amount_msat
    })
    .await;
    let (_, acked) = alice.get(&uri, true).await;
    if whole_box {
        let failed = assert_progress(a, &outgoing_before, &acked).await;
        println!(
            "whole-box return failed_attempts={failed} row_state={}",
            acked["state"]
        );
    }
    let outgoing_after = payment_hashes(a, PaymentDirection::Outgoing, false).await;
    let incoming_after = payment_hashes(&d, PaymentDirection::Incoming, false).await;
    let mut outgoing_expected = if whole_box {
        outgoing_settled_before
    } else {
        outgoing_before
    };
    outgoing_expected.push(hash.clone());
    outgoing_expected.sort();
    let mut incoming_expected = if whole_box {
        incoming_settled_before
    } else {
        incoming_before
    };
    incoming_expected.push(hash.clone());
    incoming_expected.sort();

    // Assert once at ACK, then twice more after full sweeps: no new payment,
    // message, channel movement or app budget charge may appear later.
    for check in 0..3 {
        if check > 0 {
            konsensus_api::handlers::messages::reconcile_operations(&alice.state)
                .await
                .unwrap();
        }
        let (status, view) = alice.get(&uri, true).await;
        assert_eq!(status, StatusCode::OK, "{view}");
        assert_eq!(view["state"], "acked", "{view}");
        assert_eq!(view["message_id"], message_id);
        assert_eq!(view["payment_hash"], hash);
        assert_eq!(view["delivered"], true, "{view}");
        assert_eq!(
            payment_hashes(a, PaymentDirection::Outgoing, whole_box).await,
            outgoing_expected,
            "exactly one new outgoing payment"
        );
        assert_eq!(
            payment_hashes(&d, PaymentDirection::Incoming, whole_box).await,
            incoming_expected,
            "exactly one new incoming payment"
        );
        assert_eq!(
            payment_hashes(a, PaymentDirection::Outgoing, false).await,
            outgoing_after,
            "no further outgoing attempt after ACK"
        );
        assert_eq!(
            payment_hashes(&d, PaymentDirection::Incoming, false).await,
            incoming_after,
            "no further incoming attempt after ACK"
        );
        assert_eq!(
            a_capacity - capacity(a.node()),
            outgoing.amount_msat,
            "A->D debit"
        );
        assert_eq!(
            capacity(d.node()) - d_capacity,
            incoming.amount_msat,
            "D channel credit"
        );
        assert_eq!(
            alice.used(),
            used_before,
            "owner delivery does not spend the app grant"
        );
        let messages = dave
            .state
            .storage
            .get_conversation_messages(&d_id.to_hex(), &a_id.to_hex(), false, 100, None)
            .await
            .unwrap();
        assert_eq!(
            messages.len(),
            received_before + 1,
            "exactly one received message"
        );
        assert_eq!(
            messages
                .iter()
                .filter(|message| message.id.to_hex() == message_id)
                .count(),
            1
        );
        while let Ok(extra) = dave.received.try_recv() {
            assert_ne!(
                extra.envelope.sender, a_id,
                "no duplicate recipient event: {extra:?}"
            );
        }
    }
    alice.stop().await;
    dave.stop().await;
    a.shutdown().await.unwrap();
    d.shutdown().await.unwrap();
    if whole_box {
        println!("HELD DELIVERY WHOLE BOX PASS paid_once=1 offline_paid=0 window_channel_usable={window_channel_usable}");
    } else {
        println!("HELD DELIVERY PASS paid_once=1 offline_paid=0");
    }
}

/// `x` and `y` become contacts the ordinary way: x pays first contact, lists
/// y, and y replies (returns y's reply receipt). No meeting or room shortcut.
async fn contacts(x: &mut app::App, y: &mut app::App) -> Value {
    use axum::http::StatusCode;
    use konsensus_core::traits::transport::MessageTransport;
    let y_hex = y.state.identity.node_id().to_hex();
    x.transport
        .connect(
            y.state.identity.node_id(),
            &y.transport.listen_addr().unwrap().to_string(),
        )
        .await
        .unwrap();
    wait("Noise connected", || {
        y.transport.is_connected(x.state.identity.node_id())
    })
    .await;
    let (status, quote) = x
        .post(
            "/api/v1/messages/first-contact/quote",
            json!({"recipient": y_hex}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{quote}");
    let grant = x.service.grant_view_for(&x.client).unwrap();
    let (status, body) = x
        .post(
            "/api/v1/pair/first-contact-grant",
            json!({"client_id": x.client, "grant_op_id": grant.op_id, "recipient": y_hex,
                   "max_total_msat": quote["total_msat"], "contact_budget_msat": 200_000}),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    x.compose(y, "hello").await;
    let (status, body) = x
        .post("/api/v1/peers", json!({"node_id": y_hex, "addr": y.transport.listen_addr().unwrap().to_string(), "auto_connect": false}), true)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    y.compose(x, "hello back").await
}

/// Next message on `app`'s feed from `from` of `kind` (the feed also echoes
/// the app's own sends).
async fn recv_from(
    app: &mut app::App,
    from: &konsensus_core::NodeId,
    kind: u16,
) -> Arc<konsensus_api::state::WsMessage> {
    use tokio::sync::broadcast::error::RecvError;
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match app.received.recv().await {
                Ok(m) if m.envelope.sender == *from && m.envelope.kind == kind => return m,
                Ok(_) | Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => panic!("feed closed"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timeout waiting for kind {kind}"))
}

/// One call signal through `from`'s real compose API.
async fn call_signal(
    from: &app::App,
    to: &konsensus_core::NodeId,
    kind: u16,
    text: &str,
) -> (axum::http::StatusCode, Value) {
    let body = json!({"recipient": to.to_hex(), "kind": kind, "plaintext": text});
    from.post("/api/v1/messages/compose", body, false).await
}

/// Channel capacities and grant usage at one point of the talk track.
#[derive(Clone, Copy)]
struct Snapshot {
    a: u64,
    b: u64,
    c: u64,
    used_a: u64,
    used_b: u64,
}

/// Per-beat msat books for the A -- C -- B rehearsal: each money beat states
/// what every channel and budget must move by, and waits for exactly that.
struct Books<'n> {
    a: &'n ldk_node::Node,
    b: &'n ldk_node::Node,
    c: &'n ldk_node::Node,
    last: Snapshot,
}

impl<'n> Books<'n> {
    fn snapshot(&self, alice: &app::App, bob: &app::App) -> Snapshot {
        Snapshot {
            a: capacity(self.a),
            b: capacity(self.b),
            c: capacity(self.c),
            used_a: alice.used(),
            used_b: bob.used(),
        }
    }

    /// Channel deltas in msat (signed) and budget debits since the last beat.
    async fn reconcile(
        &mut self,
        beat: &str,
        (alice, bob): (&app::App, &app::App),
        (da, db, dc): (i64, i64, i64),
        (ua, ub): (u64, u64),
    ) {
        let last = self.last;
        let moved = |from: u64, by: i64| u64::try_from(from as i64 + by).unwrap();
        let (a, b, c) = (moved(last.a, da), moved(last.b, db), moved(last.c, dc));
        wait(&format!("exact channel deltas for {beat}"), || async {
            capacity(self.a) == a && capacity(self.b) == b && capacity(self.c) == c
        })
        .await;
        assert_eq!(alice.used() - last.used_a, ua, "{beat}: A budget");
        assert_eq!(bob.used() - last.used_b, ub, "{beat}: B budget");
        assert_eq!(da + db + dc, 0, "{beat}: msat conserved across A, B and C");
        println!("MSAT {beat}: A {da:+} B {db:+} C {dc:+} msat; budget A +{ua} B +{ub} msat");
        self.last = self.snapshot(alice, bob);
    }
}

/// Settled outgoing payments `node` made, largest first.
async fn settled_outgoing(
    node: &LdkProvider,
) -> Vec<konsensus_core::traits::lightning::PaymentDetails> {
    let mut settled: Vec<_> = node
        .list_payments(200)
        .await
        .unwrap()
        .into_iter()
        .filter(|p| {
            p.direction == PaymentDirection::Outgoing
                && p.status == PaymentStatus::Settled
                && !p.payment_hash.is_empty()
        })
        .collect();
    settled.sort_by_key(|p| std::cmp::Reverse(p.amount_msat));
    settled
}

/// Demo talk-track rehearsal on real LDK regtest, A -- C -- B with B behind a
/// front door: B publishes a front-door card and exports it as a link; A
/// verifies it and knocks (first contact with owner approval, admission paid
/// once); paid message; paid reply; a voice note sent as a paid file and
/// received intact; a 1:1 call offer paid once at call_msat with answer and
/// hangup (only when the checkout has paid calls, #131, else a SKIP line);
/// refusal over cap at 0 msat; exact msat reconciliation. Every money beat
/// also reconciles to the msat on its own. Run via `scripts/demo-rehearsal.sh`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/demo-rehearsal.sh"]
async fn mexico_demo_rehearsal() {
    use axum::http::StatusCode;
    use base64::Engine;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();
    let chain = infra::Chain::start().await;
    let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());
    let (a, _) = routed_lightning(dirs[0].path(), &chain).await;
    let (b, addr_b) = routed_lightning(dirs[1].path(), &chain).await;
    let (c, addr_c) = infra::router(dirs[2].path(), &chain).await;
    let c_pubkey = c.node_id().to_string();
    // The inbound anchor acceptor must hold its reserve on-chain.
    chain.fund(b.node()).await;
    chain.fund(a.node()).await;
    chain.fund(&c).await;

    a.open_channel(&c_pubkey, &addr_c, 1_000_000, false, None)
        .await
        .unwrap();
    chain.confirm_channel(a.node(), &c, &[b.node()]).await;
    c.open_channel(
        b.node().node_id(),
        addr_b.parse().unwrap(),
        1_000_000,
        None,
        None,
    )
    .unwrap();
    chain.confirm_channel(&c, b.node(), &[a.node()]).await;
    assert!(
        a.node()
            .list_channels()
            .iter()
            .all(|ch| ch.counterparty_node_id != b.node().node_id()),
        "A and B must not share a channel"
    );

    router_tariff(&c);
    wait("C's channel_update reaches A and B", || async {
        hop_policy(a.node(), &c).is_some() && hop_policy(b.node(), &c).is_some()
    })
    .await;
    let (to_b, to_a) = (
        hop_policy(b.node(), &c).unwrap(),
        hop_policy(a.node(), &c).unwrap(),
    );
    let (fee_b, fee_a) = (hop_fee(to_b, 2_001), hop_fee(to_a, 2_001));
    assert!(
        fee_b > 0 && fee_a > 0,
        "C must charge a positive forwarding fee"
    );
    assert_fee_fits(fee_b);
    assert_fee_fits(fee_a);

    let liquidity = 50_000_000;
    let inv = b
        .create_invoice(liquidity, "demo reply liquidity", 600)
        .await
        .unwrap();
    a.pay_invoice_with_fee_limit(&inv.bolt11, hop_fee(to_b, liquidity))
        .await
        .unwrap();
    settle(&a, &inv.payment_hash).await;
    settle(&b, &inv.payment_hash).await;
    wait("liquidity committed", || async {
        capacity(b.node()) > 10_000_000
    })
    .await;

    let mut alice = app::App::start(dirs[0].path(), &chain, a.clone()).await;
    let mut bob = app::App::start(dirs[1].path(), &chain, b.clone()).await;
    let peer = bob.state.identity.node_id().to_hex();
    let (alice_id, bob_id) = (
        *alice.state.identity.node_id(),
        *bob.state.identity.node_id(),
    );
    use konsensus_core::traits::transport::MessageTransport;
    assert!(!alice.transport.is_connected(&bob_id).await);
    println!("SETUP three nodes on 127.0.0.1 (A--C--B); A has never dialled B");
    let mut books = Books {
        a: a.node(),
        b: b.node(),
        c: &c,
        last: Snapshot {
            a: 0,
            b: 0,
            c: 0,
            used_a: 0,
            used_b: 0,
        },
    };
    books.last = books.snapshot(&alice, &bob);
    let start = books.last;
    let mut beats = Beats::new();

    // Beat 1: B's owner publishes a front door; the link is also the QR payload.
    let (status, door) = bob
        .put(
            "/api/v1/front-door",
            json!({
                "display_name": "Bob", "tagline": "Paid messages welcome",
                "about": "Rehearsal front door on regtest"
            }),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{door}");
    let link = door["link"].as_str().unwrap().to_owned();
    assert!(link.starts_with("bitsov://front-door#"), "{link}");
    assert_eq!(door["qr_payload"], door["link"]);
    assert_eq!(
        (&door["verified"], &door["fresh"]),
        (&json!(true), &json!(true))
    );
    let card = &door["card"];
    assert_eq!(card["node_id"], peer);
    assert_eq!(card["network"], "regtest");
    assert_eq!(card["reach"], "local", "{card}");
    assert_eq!(card["prices"]["admission_msat"], 2_001);
    assert_eq!(card["prices"]["message_msat"], 2_001);
    let (status, published) = bob.get("/api/v1/front-door", false).await;
    assert_eq!(status, StatusCode::OK, "{published}");
    assert_eq!(published["link"], door["link"]);
    println!("front door link ({} chars): {link}", link.len());
    beats.pass("front-door card created and exported as link");

    // Beat 2: A verifies the pasted link: signed by B, fresh, on regtest.
    let (status, seen) = alice
        .post("/api/v1/front-door/verify", json!({"card": link}), false)
        .await;
    assert_eq!(status, StatusCode::OK, "{seen}");
    assert_eq!(
        (&seen["verified"], &seen["fresh"]),
        (&json!(true), &json!(true))
    );
    assert_eq!(&seen["card"], card);
    assert!(
        !alice.transport.is_connected(&bob_id).await,
        "verify never dials"
    );
    beats.pass("front-door card verified");

    // Beat 3: A knocks. Open dials B unprivileged (A consents to the displayed
    // local endpoint); the ordinary first contact with owner approval then
    // pays B's advertised admission exactly once.
    let (status, opened) = alice
        .post(
            "/api/v1/front-door/open",
            json!({"card": link, "allow_local": true}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{opened}");
    assert_eq!(
        (&opened["node_id"], &opened["connected"]),
        (&json!(peer), &json!(true))
    );
    wait("Noise connected via front door", || {
        bob.transport.is_connected(&alice_id)
    })
    .await;
    assert!(!alice.state.session_manager.has_session(&bob_id).await);
    assert!(bob.transport.connected_privileged_peers().await.is_empty());
    // The stateless quote gate deliberately quarantines the first second.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (status, quote) = alice
        .post(
            "/api/v1/messages/first-contact/quote",
            json!({"recipient": peer}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{quote}");
    assert_eq!(
        quote["admission_msat"], card["prices"]["admission_msat"],
        "{quote}"
    );
    assert_eq!(
        quote["message_msat"], card["prices"]["message_msat"],
        "{quote}"
    );
    assert_eq!(quote["total_msat"], ROUTED_FIRST_CONTACT_MSAT, "{quote}");
    let paid_before = settled_outgoing(&a).await.len();
    let grant = alice.service.grant_view_for(&alice.client).unwrap();
    let (status, body) = alice
        .post(
            "/api/v1/pair/first-contact-grant",
            json!({
                "client_id": alice.client, "grant_op_id": grant.op_id, "recipient": peer,
                "max_total_msat": quote["total_msat"], "contact_budget_msat": 100_000
            }),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    alice.compose(&mut bob, "hello from your front door").await;
    assert!(alice.state.session_manager.has_session(&bob_id).await);
    assert_eq!(
        settled_outgoing(&a).await.len(),
        paid_before + 2,
        "admission + first message"
    );
    let knock = 2 * (2_001 + fee_b);
    books
        .reconcile(
            "first contact",
            (&alice, &bob),
            (-(knock as i64), 2 * 2_001, 2 * fee_b as i64),
            (knock, 0),
        )
        .await;
    beats.pass("first contact with owner approval (front-door knock, paid once)");

    // Beat 4: paid follow-up under budget; admission is not paid again.
    alice.compose(&mut bob, "paid follow-up").await;
    assert_eq!(settled_outgoing(&a).await.len(), paid_before + 3);
    books
        .reconcile(
            "paid message",
            (&alice, &bob),
            (-((2_001 + fee_b) as i64), 2_001, fee_b as i64),
            (2_001 + fee_b, 0),
        )
        .await;
    beats.pass("paid message");

    // Beat 5: paid reply after A's owner lists B.
    let (status, body) = alice
        .post(
            "/api/v1/peers",
            json!({
                "node_id": peer, "addr": bob.transport.listen_addr().unwrap().to_string(),
                "auto_connect": false
            }),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    bob.compose(&mut alice, "B replies").await;
    books
        .reconcile(
            "paid reply",
            (&alice, &bob),
            (2_001, -((2_001 + fee_a) as i64), fee_a as i64),
            (0, 2_001 + fee_a),
        )
        .await;
    beats.pass("paid reply");

    // Beat 6: a voice note as the app sends it: an ordinary paid file
    // (kind 200, audio/webm, voice-note-<stamp>.webm), received intact.
    let clip: Vec<u8> = [0x1a, 0x45, 0xdf, 0xa3]
        .into_iter()
        .chain((0..24_000u32).map(|i| (i * 31 % 251) as u8))
        .collect();
    let name = "voice-note-20260930-101500.webm";
    let (status, staged) = alice
        .post(
            "/api/v1/files",
            json!({
                "filename": name, "mime_type": "audio/webm",
                "data_b64": base64::engine::general_purpose::STANDARD.encode(&clip)
            }),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{staged}");
    let (status, sent) = alice
        .post(
            &format!("/api/v1/files/{}/send", staged["file_id"].as_str().unwrap()),
            json!({"recipient": peer}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    assert_eq!(sent["delivered"], true, "{sent}");
    // file_ref_msat is 100 msat; Lightning pays at least 1 sat.
    let file_msat = 1_000;
    assert_eq!(sent["amount_msat"], file_msat, "{sent}");
    let got = recv_from(&mut bob, &alice_id, konsensus_core::kind::KIND_FILE_REF).await;
    assert_eq!(
        got.plaintext.as_deref(),
        Some(format!("[file: {name}]").as_str())
    );
    let (status, files) = bob.get("/api/v1/files", false).await;
    assert_eq!(status, StatusCode::OK, "{files}");
    let record = files
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["message_id"] == sent["message_id"])
        .unwrap_or_else(|| panic!("B has no file for {sent}: {files}"));
    assert_eq!(record["filename"], name);
    assert_eq!(record["mime_type"], "audio/webm");
    assert_eq!(record["sender"], alice_id.to_hex());
    assert_eq!(record["blake3_hash"], staged["blake3_hash"]);
    let (status, download) = bob
        .get(
            &format!("/api/v1/files/{}", record["id"].as_str().unwrap()),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(download["data_b64"].as_str().unwrap())
            .unwrap(),
        clip
    );
    let fee_file = hop_fee(to_b, file_msat);
    books
        .reconcile(
            "voice note",
            (&alice, &bob),
            (
                -((file_msat + fee_file) as i64),
                file_msat as i64,
                fee_file as i64,
            ),
            (file_msat + fee_file, 0),
        )
        .await;
    println!("voice note: {} bytes, {sent}", clip.len());
    beats.pass("voice note sent as paid file and received");

    // Beat 7: a 1:1 call (#131). The offer pays B's call_msat once; the same
    // call id is refused before paying; answer and hangup pay the realtime
    // price. Media (WebRTC) never touches the node.
    const CALL: &str = "1:1 call offer paid once at call_msat, answered and hung up";
    let (mut call_a, mut call_b) = (vec![], vec![]);
    if std::env::var("DEMO_REHEARSAL_CALLS").as_deref() == Ok("run") {
        let (call_msat, signal_msat) = (10_000, 1_000);
        let call_id = format!("{:032x}", rand::random::<u128>());
        let sdp = r"v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n";
        let offer = format!(r#"{{"v":1,"call_id":"{call_id}","media":"audio","sdp":"{sdp}"}}"#);
        let (status, body) = call_signal(&alice, &bob_id, 400, &offer).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["amount_msat"], call_msat, "{body}");
        let rung = recv_from(&mut bob, &alice_id, 400).await;
        assert_eq!(rung.plaintext.as_deref(), Some(offer.as_str()));
        let paid = settled_outgoing(&a).await.len();
        let (status, body) = call_signal(&alice, &bob_id, 400, &offer).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["reason"], "call_id_used", "{body}");
        assert_eq!(
            settled_outgoing(&a).await.len(),
            paid,
            "refusal pays nothing"
        );

        let answer = format!(r#"{{"v":1,"call_id":"{call_id}","sdp":"{sdp}"}}"#);
        let (status, body) = call_signal(&bob, &alice_id, 401, &answer).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["amount_msat"], signal_msat, "{body}");
        let answered = recv_from(&mut alice, &bob_id, 401).await;
        assert_eq!(answered.plaintext.as_deref(), Some(answer.as_str()));
        let hangup = format!(r#"{{"v":1,"call_id":"{call_id}","reason":"hangup"}}"#);
        let (status, body) = call_signal(&alice, &bob_id, 403, &hangup).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["amount_msat"], signal_msat, "{body}");
        recv_from(&mut bob, &alice_id, 403).await;

        let (fee_offer, fee_hangup, fee_answer) = (
            hop_fee(to_b, call_msat),
            hop_fee(to_b, signal_msat),
            hop_fee(to_a, signal_msat),
        );
        let (paid_a, paid_b) = (
            call_msat + fee_offer + signal_msat + fee_hangup,
            signal_msat + fee_answer,
        );
        books
            .reconcile(
                "call",
                (&alice, &bob),
                (
                    signal_msat as i64 - paid_a as i64,
                    (call_msat + signal_msat) as i64 - paid_b as i64,
                    (fee_offer + fee_hangup + fee_answer) as i64,
                ),
                (paid_a, paid_b),
            )
            .await;
        (call_a, call_b) = (vec![call_msat, signal_msat], vec![signal_msat]);
        beats.pass(CALL);
    } else {
        let reason = std::env::var("DEMO_REHEARSAL_CALLS_SKIP")
            .unwrap_or_else(|_| "paid 1:1 calls (#131) not enabled for this run".into());
        beats.skip(CALL, &reason);
    }

    // Beat 8: refuse a route above the fee cap; nothing moves (0 msat).
    let used_a = alice.used();
    let over = b
        .create_invoice(2_001, "over fee ceiling", 600)
        .await
        .unwrap();
    let (status, body) = alice
        .post(
            "/api/v1/payments/pay",
            json!({"request_id": "regtest-over-ceiling", "bolt11": over.bolt11, "max_routing_fee_msat": fee_b - 1}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "not_dispatched", "{body}");
    assert_eq!(alice.used(), used_a, "reservation must be released");
    assert_eq!(
        a.get_payment_status(&over.payment_hash)
            .await
            .unwrap()
            .status,
        PaymentStatus::Failed
    );
    assert_eq!(
        b.get_payment_status(&over.payment_hash)
            .await
            .unwrap()
            .status,
        PaymentStatus::Pending
    );
    books
        .reconcile("refusal", (&alice, &bob), (0, 0, 0), (0, 0))
        .await;
    beats.pass("refusal over cap at 0 msat");

    // Beat 9: the whole talk track against the ledgers: every settled payment
    // at its exact principal and C's exact fee, and the channel totals.
    let end = books.snapshot(&alice, &bob);
    let mut sent_a: Vec<u64> = [vec![liquidity, 2_001, 2_001, 2_001, file_msat], call_a].concat();
    let mut sent_b: Vec<u64> = [vec![2_001], call_b].concat();
    let mut spent = [0u64; 2];
    for ((node, amounts, towards), spent) in [(&a, &mut sent_a, to_b), (&b, &mut sent_b, to_a)]
        .into_iter()
        .zip(&mut spent)
    {
        amounts.sort_by_key(|&m| std::cmp::Reverse(m));
        let settled = settled_outgoing(node).await;
        assert_eq!(
            settled.iter().map(|p| p.amount_msat).collect::<Vec<_>>(),
            *amounts,
            "{settled:?}"
        );
        for payment in &settled {
            assert_eq!(
                payment.fee_msat,
                Some(hop_fee(towards, payment.amount_msat)),
                "{payment:?}"
            );
            use sha2::{Digest, Sha256};
            let preimage = hex::decode(payment.preimage.as_ref().unwrap()).unwrap();
            assert_eq!(hex::encode(Sha256::digest(preimage)), payment.payment_hash);
            if payment.amount_msat != liquidity {
                *spent += payment.amount_msat + hop_fee(towards, payment.amount_msat);
            }
        }
    }
    let received_b: u64 = sent_a.iter().filter(|&&m| m != liquidity).sum();
    let received_a: u64 = sent_b.iter().sum();
    let fees = spent[0] + spent[1] - received_a - received_b;
    assert_eq!(end.a, start.a - spent[0] + received_a);
    assert_eq!(end.b, start.b - spent[1] + received_b);
    assert_eq!(end.c, start.c + fees);
    assert_eq!(
        end.used_a - start.used_a,
        spent[0],
        "A budget = principals + fees"
    );
    assert_eq!(
        end.used_b - start.used_b,
        spent[1],
        "B budget = principals + fees"
    );
    println!(
        "reconciled: A {}->{} ({:+}), B {}->{} ({:+}), C {}->{} ({:+}) msat",
        start.a,
        end.a,
        end.a as i64 - start.a as i64,
        start.b,
        end.b,
        end.b as i64 - start.b as i64,
        start.c,
        end.c,
        end.c as i64 - start.c as i64
    );
    beats.pass("exact msat reconciliation");

    drop(alice);
    drop(bob);
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
    c.stop().unwrap();
}

/// Step 1 chain source: use only the existing Core harness, no electrs or peers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an offline BITCOIND_EXE; launches isolated regtest only"]
async fn bitcoind_chain_source_pruned_and_full() {
    use konsensus_chain::{BitcoindConfig, BitcoindProvider};
    use konsensus_core::traits::chain::ChainProvider;
    for pruned in [true, false] {
        let mut conf = corepc_node::Conf::default();
        conf.wallet = None;
        conf.network = "regtest";
        conf.p2p = corepc_node::P2P::No;
        conf.args = vec![
            "-regtest",
            "-fallbackfee=0.0001",
            "-networkactive=0",
            "-rpcbind=127.0.0.1",
            "-rpcallowip=127.0.0.1",
            "-dnsseed=0",
            "-discover=0",
        ];
        conf.args
            .push(if pruned { "-prune=550" } else { "-txindex=1" });
        let bitcoin = corepc_node::Node::with_conf(
            std::env::var("BITCOIND_EXE").expect("offline BITCOIND_EXE"),
            &conf,
        )
        .unwrap();
        let _: Value = bitcoin
            .client
            .call("createwallet", &[json!("chain-source")])
            .unwrap();
        let address: Value = bitcoin.client.call("getnewaddress", &[]).unwrap();
        let blocks: Value = bitcoin
            .client
            .call("generatetoaddress", &[json!(101), address])
            .unwrap();
        let block: Value = bitcoin
            .client
            .call("getblock", &[blocks[100].clone()])
            .unwrap();
        let txid = block["tx"][0].as_str().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut rpc = BitcoindConfig {
            rpc_host: "127.0.0.1".into(),
            rpc_port: bitcoin.params.rpc_socket.port(),
            cookie_file: Some(bitcoin.params.cookie_file.clone()),
            rpc_user: None,
            rpc_password_file: None,
        };
        if !pruned {
            let cookie = std::fs::read_to_string(&bitcoin.params.cookie_file).unwrap();
            let (user, password) = cookie.trim().split_once(':').unwrap();
            let path = dir.path().join("rpc.pass");
            std::fs::write(&path, password).unwrap();
            rpc.cookie_file = None;
            rpc.rpc_user = Some(user.into());
            rpc.rpc_password_file = Some(path);
        }
        let provider = BitcoindProvider::new(rpc.clone()).unwrap();
        assert_eq!(provider.get_block_height().await.unwrap(), 101);
        assert_eq!(provider.get_block_header(1).await.unwrap().height, 1);
        assert!(provider.is_synced().await);
        assert!(provider.is_tx_confirmed(txid, 1).await.unwrap());
        assert!(!provider.is_tx_confirmed(txid, 2).await.unwrap());
        assert_eq!(provider.chain_view().trust_level, "own_node");
        let ldk = LdkProvider::new(konsensus_lightning::LdkConfig {
            tower: Default::default(),
            forward_to_private_channels: false,
            our_to_self_delay_blocks: None,
            max_onchain_fee_rate_sat_per_vb: None,
            lsps2_service: Default::default(),
            channel_peers: None,
            channel_capacity_limits: Default::default(),
            esplora_sync_intervals: Default::default(),
            logging: Default::default(),
            electrum: None,
            bitcoind: Some(rpc), liquidity: Default::default(), storage_dir: dir.path().join("ldk"),
            scb_backup_dir: None, scb_rotation_count: 3,
            mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".into(),
            passphrase: None, network: "regtest".into(),
            // These must not even be validated/probed when Core is selected.
            esplora_url: "disabled".into(), esplora_url_fallback: Some("disabled".into()), credentials_file: None,
            rgs_url: None, lsp_node_id: None, lsp_address: None, lsp_token: None, listening_address: None,
        }).await.unwrap();
        assert!(ldk.is_available().await);
        wait("bitcoind LDK wallet synchronization", || ldk.money_ready()).await;
        assert_eq!(ldk.node().status().current_best_block.height, 101);
        let address: Value = bitcoin.client.call("getnewaddress", &[]).unwrap();
        let _: Value = bitcoin
            .client
            .call("generatetoaddress", &[json!(1), address])
            .unwrap();
        wait("bitcoind LDK follows new blocks", || async {
            ldk.node().status().current_best_block.height == 102
        })
        .await;
        assert!(provider.is_tx_confirmed(txid, 2).await.unwrap());
        ldk.shutdown().await.unwrap();
    }
}

/// Four production app nodes, with only A--B--C--D private Lightning channels.
/// Contact setup settles before the measured refusal and single-message send.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn real_ldk_regtest_three_hop_line() {
    three_hop_line(false).await;
}

/// The same line, but D's hops are lost to a failed payment instead of a
/// withdrawn proof. A must get them back from D's periodic re-share alone:
/// no reconnect, no topology change, no explicit frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn real_ldk_regtest_three_hop_line_recovers() {
    three_hop_line(true).await;
}

/// The same line, but A is a stranger to D: D never admitted A as a contact,
/// so no privileged A--D session forms and D never sends A its key proof.
/// A's paid first contact to D is the only way in, and it is paid over C's
/// share into the hint D's own invoice signs. The test ends with that first
/// contact: the rest of the line is never settled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn real_ldk_regtest_three_hop_first_contact_from_a_stranger() {
    let _line = three_hop_contacts(LineOptions {
        stranger: true,
        ..Default::default()
    })
    .await;
}

/// The private line A--B--C--D of four real LDK nodes (unannounced channels,
/// reverse liquidity), every pair an explicitly admitted, connected contact
/// with proven Lightning keys and one settled first contact each way, set up
/// as [`LineOptions`] asks.
///
/// Fields drop in declaration order, so a `Line` dropped whole stops the apps
/// and nodes before their data directories are removed and before the chain
/// they sync from stops. The other way round, LDK fails to persist during
/// shutdown and panics in its destructor.
struct Line {
    /// A's gate in front of D's messaging listener, D's in front of A's.
    ad_gates: Option<[Gate; 2]>,
    /// C's gate in front of D's Lightning listener.
    d_lightning_gate: Option<Gate>,
    apps: Vec<app::App>,
    wallets: Vec<Arc<LdkProvider>>,
    _dirs: [tempfile::TempDir; 4],
    _chain: infra::Chain,
}

#[derive(Default)]
struct LineOptions {
    /// Shortens the periodic route-hop re-share.
    reshare: Option<Duration>,
    /// D's work admission gate.
    d_admission: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    /// A and D reach each other's messaging listener only through a [`Gate`].
    gate_ad: bool,
    /// C reaches D's Lightning listener only through a [`Gate`]; C is D's only
    /// Lightning peer, so closing it takes D off Lightning.
    gate_d_lightning: bool,
    /// D's tariff instead of the fixture's static one.
    d_pricing: Option<Arc<dyn konsensus_core::traits::pricing::PricingEngine>>,
    /// D never admits A as a contact. The helper checks A's paid first contact
    /// to D and returns right after it, with no other contact settled.
    stranger: bool,
}

/// A loopback TCP gate in front of one node's messaging listener. Open, it
/// forwards each connection; closed, it cuts the live ones and drops new ones
/// at accept, so a dialer finds the node unreachable, as when it is offline.
struct Gate {
    addr: String,
    open: Arc<std::sync::atomic::AtomicBool>,
    live: Arc<std::sync::Mutex<Vec<tokio::task::AbortHandle>>>,
    accept: tokio::task::JoinHandle<()>,
}

impl Gate {
    async fn start(upstream: std::net::SocketAddr) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let open = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let live = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (is_open, tasks) = (open.clone(), live.clone());
        let accept = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                if !is_open.load(std::sync::atomic::Ordering::SeqCst) {
                    continue; // Dropped at accept: the dial fails.
                }
                let task = tokio::spawn(async move {
                    if let Ok(mut outbound) = tokio::net::TcpStream::connect(upstream).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
                tasks.lock().unwrap().push(task.abort_handle());
            }
        });
        Self {
            addr,
            open,
            live,
            accept,
        }
    }

    fn close(&self) {
        self.open.store(false, std::sync::atomic::Ordering::SeqCst);
        for task in self.live.lock().unwrap().drain(..) {
            task.abort();
        }
    }

    fn reopen(&self) {
        self.open.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.close();
        self.accept.abort();
    }
}

async fn three_hop_contacts(options: LineOptions) -> Line {
    let LineOptions {
        reshare,
        d_admission,
        gate_ad,
        gate_d_lightning,
        d_pricing,
        stranger,
    } = options;
    use axum::http::StatusCode;
    use konsensus_core::traits::transport::MessageTransport;
    let chain = infra::Chain::start().await;
    let dirs = [(); 4].map(|_| tempfile::tempdir().unwrap());
    let mut wallets = Vec::new();
    let mut addresses = Vec::new();
    for (i, dir) in dirs.iter().enumerate() {
        let mut config = infra::lightning_config(dir.path(), &chain.url);
        config.forward_to_private_channels = true;
        addresses.push(config.listening_address.clone().unwrap());
        let admission = if i == 3 { d_admission.clone() } else { None };
        // The stranger's first contact runs at the default routing fee policy
        // (5,000 msat floor per payment): its quote is over the 6,000 msat
        // messaging cap, inside the total the owner confirms for it.
        let provider = LdkProvider::new_with_work_admission(config, admission)
            .await
            .unwrap();
        let wallet = Arc::new(if stranger {
            provider
        } else {
            provider.with_routing_fee_policy(routed_fee_policy())
        });
        chain.fund(wallet.node()).await;
        wallets.push(wallet);
    }
    let nodes: Vec<_> = wallets.iter().map(|w| w.node()).collect();
    let d_lightning_gate = if gate_d_lightning {
        Some(Gate::start(addresses[3].parse().unwrap()).await)
    } else {
        None
    };
    for i in 0..3 {
        let address = match &d_lightning_gate {
            Some(gate) if i == 2 => gate.addr.clone(),
            _ => addresses[i + 1].clone(),
        };
        wallets[i]
            .open_channel(
                &nodes[i + 1].node_id().to_string(),
                &address,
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
        if let (3, Some(pricing)) = (i, &d_pricing) {
            apps.push(
                app::App::start_with_pricing(
                    dirs[i].path(),
                    &chain,
                    wallets[i].clone(),
                    reshare,
                    pricing.clone(),
                )
                .await,
            );
            continue;
        }
        apps.push(match reshare {
            Some(every) => {
                app::App::start_with_route_hop_reshare(
                    dirs[i].path(),
                    &chain,
                    wallets[i].clone(),
                    every,
                )
                .await
            }
            None => app::App::start(dirs[i].path(), &chain, wallets[i].clone()).await,
        });
    }
    // A's gate in front of D, D's gate in front of A.
    let ad_gates = if gate_ad {
        Some([
            Gate::start(apps[3].transport.listen_addr().unwrap()).await,
            Gate::start(apps[0].transport.listen_addr().unwrap()).await,
        ])
    } else {
        None
    };
    let addr_of = |i: usize, j: usize| match &ad_gates {
        Some([to_d, _]) if (i, j) == (0, 3) => to_d.addr.clone(),
        Some([_, to_a]) if (i, j) == (3, 0) => to_a.addr.clone(),
        _ => apps[j].transport.listen_addr().unwrap().to_string(),
    };
    // Explicit owner admission of all contact pairs, before dialing. The
    // measured path uses only privileged, mutually settled contacts below.
    for i in 0..4 {
        for j in 0..4 {
            // A stranger: D never admits A as a contact.
            if i == j || (stranger && i == 3 && j == 0) {
                continue;
            }
            let (status, body) = apps[i].post("/api/v1/peers", json!({
                "node_id": apps[j].state.identity.node_id().to_hex(),
                "addr": addr_of(i, j), "auto_connect": false,
            }), true).await;
            assert_eq!(status, StatusCode::OK, "contact setup: {body}");
        }
    }
    let mut ad_dialed = std::time::Instant::now();
    for i in 0..4 {
        for j in i + 1..4 {
            let addr = addr_of(i, j);
            if (i, j) == (0, 3) {
                ad_dialed = std::time::Instant::now();
            }
            apps[i]
                .transport
                .connect(apps[j].state.identity.node_id(), &addr)
                .await
                .unwrap();
        }
    }
    // Two waits, so a timeout names which one failed.
    // The directed links this line needs: every pair, except A--D in either
    // direction when A is a stranger to D (D never admits A; A may still list
    // D, which proves nothing either way).
    let needed = |i: usize, j: usize| i != j && !(stranger && i + j == 3 && (i == 0 || j == 0));
    const NAME: [&str; 4] = ["A", "B", "C", "D"];
    // Two waits, so a timeout names which one failed. Each needed link is
    // checked by identity, not by count: a count can be met by a link that is
    // not needed while a needed one is still missing.
    wait("every needed contact link is connected and privileged", || async {
        for i in 0..4 {
            let privileged = apps[i].transport.connected_privileged_peers().await;
            for (j, other) in apps.iter().enumerate() {
                if needed(i, j) && !privileged.contains(other.state.identity.node_id()) {
                    return false;
                }
            }
        }
        true
    })
    .await;
    // Same 60 s as `wait`, but a timeout names every missing proof, as
    // (holder, sharer, whether that link is privileged at the holder now,
    // whether the sharer lists the holder among the links it shares with).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let mut missing = Vec::new();
        for i in 0..4 {
            for (j, other) in apps.iter().enumerate() {
                if needed(i, j)
                    && apps[i]
                        .state
                        .proven_ln_key(other.state.identity.node_id())
                        .await
                        != Some(nodes[j].node_id().to_string())
                {
                    let privileged = apps[i]
                        .transport
                        .connected_privileged_peers()
                        .await
                        .contains(other.state.identity.node_id());
                    // Whether the sharer would send to the holder at all.
                    let shared_to = other
                        .transport
                        .privileged_connections()
                        .await
                        .iter()
                        .any(|(peer, _)| peer == apps[i].state.identity.node_id());
                    missing.push((NAME[i], NAME[j], privileged, shared_to));
                }
            }
        }
        if missing.is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timeout: all four nodes exchange proven Lightning keys; missing (holder, sharer, privileged at holder, holder in sharer's privileged_connections): {missing:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Settle every directed contact on the real messaging path before taking
    // the baseline. This also waits for each pair's E2EE session and hop share.
    // A--D goes first, before any session to D can form: the first contact to
    // a payee three private hops away is paid by its admission invoice, with
    // the hops its proven contacts shared chained onto the invoice's hints.
    let mut pairs: Vec<(usize, usize)> =
        (0..4).flat_map(|i| (i + 1..4).map(move |j| (i, j))).collect();
    pairs.sort_by_key(|&(i, j)| j - i != 3);
    for (i, j) in pairs {
        {
            if j - i == 3 {
                let d = apps[j].state.identity.node_id();
                let a = apps[i].state.identity.node_id();
                // A session forms while the line is set up (never with a
                // stranger: D answers it nothing before it pays). Let it
                // finish first: a SessionInit still on its way when both
                // halves are dropped would leave A holding a session it
                // cannot send on, and D none, until a self-heal tick.
                if !stranger {
                    let waited = std::time::Instant::now();
                    let ready = tokio::time::timeout(Duration::from_secs(60), async {
                        while !(apps[i].state.session_manager.can_send(d).await
                            && apps[j].state.session_manager.can_send(a).await)
                        {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    })
                    .await;
                    assert!(
                        ready.is_ok(),
                        "timeout: the A--D session did not finish forming in 60 s: \
                         A has a session={} and can send={}, D has a session={} and can send={}",
                        apps[i].state.session_manager.has_session(d).await,
                        apps[i].state.session_manager.can_send(d).await,
                        apps[j].state.session_manager.has_session(a).await,
                        apps[j].state.session_manager.can_send(a).await,
                    );
                    println!(
                        "A--D SESSION READY waited_ms={} after_dial_ms={}",
                        waited.elapsed().as_millis(),
                        ad_dialed.elapsed().as_millis(),
                    );
                }
                // Drop both halves so the compose is a fresh, sessionless
                // first contact paid by D's admission invoice.
                apps[i].state.session_manager.remove_session(d).await;
                apps[j].state.session_manager.remove_session(a).await;
                let sessionless = !apps[i].state.session_manager.has_session(d).await;
                println!("FIRST CONTACT A--D sessionless={sessionless}");
                assert!(sessionless, "A--D must be a sessionless first contact");
            }
            let (left, right) = apps.split_at_mut(j);
            // The first message to a new contact is a paid first contact:
            // the owner confirms it once, at the quoted total.
            let peer = right[0].state.identity.node_id().to_hex();
            // The target rate-limits admission quotes (one per 10 s): retry.
            let (status, quote) = loop {
                let answer = left[i]
                    .post("/api/v1/messages/first-contact/quote", json!({"recipient": peer}), false)
                    .await;
                if answer.0 != StatusCode::TOO_MANY_REQUESTS {
                    break answer;
                }
                tokio::time::sleep(Duration::from_secs(11)).await;
            };
            assert_eq!(status, StatusCode::OK, "first-contact quote {i}->{j}: {quote}");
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
            assert_eq!(status, StatusCode::OK, "first-contact grant {i}->{j}: {body}");
            let outgoing_before = outgoing_hashes(&wallets[i]).await;
            if stranger && j - i == 3 {
                let d = *right[0].state.identity.node_id();
                let proven = left[i].state.proven_ln_key(&d).await;
                println!("STRANGER A--D proven_ln_key(D) at A = {proven:?}");
                assert_eq!(proven, None, "A holds no verified binding for D: a stranger");
                let (status, body) = left[i]
                    .post(
                        "/api/v1/messages/compose",
                        json!({"recipient": peer, "kind": 0, "plaintext": "first contact from a stranger"}),
                        false,
                    )
                    .await;
                println!("STRANGER FIRST CONTACT status={status} quote_msat={} body={body}", quote["total_msat"]);
                // D's admission invoice carries its C->D hint, which starts at
                // C, a sharer: A reaches it over C's share (B->C) and pays.
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(body["delivered"], true, "{body}");
                assert_eq!(body["accepted"], true, "{body}");
                // Paid by D's invoice over C's share: at least one contact hop
                // was added to the invoice's own hints.
                let added = contact_hops_added_since(&wallets[i], &outgoing_before).await;
                println!("STRANGER FIRST CONTACT INVOICE hops_added={added:?}");
                assert!(
                    added.iter().any(|&n| n >= 1),
                    "the stranger's first contact was not an invoice paid with contact hops: {added:?}"
                );
                // A stranger's line ends here: the other contacts are never
                // settled, so the caller must not go on to the line test.
                return Line {
                    _chain: chain,
                    _dirs: dirs,
                    wallets,
                    apps,
                    ad_gates,
                    d_lightning_gate,
                };
            }
            left[i]
                .compose(&mut right[0], "settled contact fixture")
                .await;
            if j - i == 3 {
                // The sessionless first contact must have been paid by D's
                // invoice with contact hops added: delivery over three hops
                // alone would also pass a keysend that carried the hops.
                let added = contact_hops_added_since(&wallets[i], &outgoing_before).await;
                println!("FIRST CONTACT INVOICE hops_added={added:?}");
                assert!(
                    added.iter().any(|&n| n >= 1),
                    "A--D first contact was not an invoice paid with contact hops: {added:?}"
                );
            }
            right[0]
                .compose(&mut left[i], "settled contact fixture reply")
                .await;
        }
    }
    Line {
        _chain: chain,
        _dirs: dirs,
        wallets,
        apps,
        ad_gates,
        d_lightning_gate,
    }
}

async fn three_hop_line(recover: bool) {
    use konsensus_core::{lightning_binding, traits::lightning::LightningError};
    use konsensus_message::wire::Frame;
    // A reply on the same ordered control stream proves the previous
    // LightningInfo finished handling, including clearing/installing its hops.
    async fn flush_info(from: &app::App, to: &app::App) {
        let id = format!("hops-{}", uuid::Uuid::new_v4());
        let (sent, received) = tokio::sync::oneshot::channel();
        to.state
            .invoice_requests
            .lock()
            .await
            .insert(id.clone(), sent);
        from.transport
            .send_frame(
                to.state.identity.node_id(),
                &Frame::InvoiceError {
                    request_id: id,
                    reason: "regtest-control-barrier".into(),
                },
            )
            .await
            .unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(5), received)
            .await
            .expect("ordered control barrier")
            .unwrap()
            .is_err());
    }
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    // Short enough for the 60 s waits, long enough to fail a payment and check
    // the refusal between two re-shares.
    let reshare = Duration::from_secs(30);
    // D's existing disk/work admission gate. While closed, D's LDK fails an
    // incoming HTLC before releasing its preimage: a transient last-hop
    // refusal with no change to any channel, peer or transport.
    let d_admits = Arc::new(AtomicBool::new(true));
    let d_refused = Arc::new(AtomicUsize::new(0));
    let admission = recover.then(|| {
        let (admits, refused) = (d_admits.clone(), d_refused.clone());
        Arc::new(move || {
            let open = admits.load(Ordering::SeqCst);
            if !open {
                refused.fetch_add(1, Ordering::SeqCst);
            }
            open
        }) as Arc<dyn Fn() -> bool + Send + Sync>
    });
    let Line {
        _chain,
        _dirs,
        wallets,
        mut apps,
        ..
    } = three_hop_contacts(LineOptions {
        reshare: recover.then_some(reshare),
        d_admission: admission,
        ..Default::default()
    })
    .await;
    let nodes: Vec<_> = wallets.iter().map(|w| w.node()).collect();
    // Allow every initial watcher snapshot to finish before deliberately
    // withdrawing D's proof; the unchanged list must then stay withheld.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let d_id = *apps[3].state.identity.node_id();
    let a_id = *apps[0].state.identity.node_id();
    let d_key = nodes[3].node_id().to_string();
    let d_hops = wallets[3].inbound_route_hops().await;
    assert_eq!(d_hops.len(), 1);
    let binding = lightning_binding::sign(&apps[3].state.identity, &d_key).unwrap();
    let mut links = Vec::new();
    for app in &apps {
        let mut live = app.transport.privileged_connections().await;
        live.sort_unstable_by_key(|(id, _)| *id.as_bytes());
        assert_eq!(live.len(), 3);
        links.push(live);
    }
    let paid_before = settled_outgoing(&wallets[0]).await.len();
    let received_before = wallets[3]
        .list_payments(500)
        .await
        .unwrap()
        .into_iter()
        .filter(|p| p.direction == PaymentDirection::Incoming && p.status == PaymentStatus::Settled)
        .count();
    let used_before = apps[0].used();
    let c_id = *apps[2].state.identity.node_id();
    if recover {
        assert!(
            wallets[0].contact_route_generation(&d_id).is_some()
                && wallets[0].contact_route_generation(&c_id).is_some(),
            "A holds D's and C's hops after contact setup"
        );
        d_admits.store(false, Ordering::SeqCst);
        let failed = wallets[0]
            .keysend_with_fee_limit(&d_key, 2001, None, 100)
            .await
            .expect("dispatched over A--B--C--D with D's and C's shared hops");
        // A failed payment cools the contacts in between toward its payee
        // (C's share, toward D) and evicts nothing. The payee's own share is
        // not cooled: D's hops are D's to give.
        wait(
            "D refuses; A cools C's share toward D",
            || async {
                wallets[0]
                    .get_payment_status(&failed.payment_hash)
                    .await
                    .unwrap()
                    .status
                    == PaymentStatus::Failed
                    && wallets[0].contact_route_cooling(&d_key, &c_id)
            },
        )
        .await;
        assert!(
            !wallets[0].contact_route_cooling(&d_key, &d_id),
            "the payee's own share is not cooled"
        );
        assert!(
            d_refused.load(Ordering::SeqCst) > 0,
            "D's gate refused the HTLC"
        );
        assert_eq!(
            apps[0].state.proven_ln_key(&d_id).await,
            Some(d_key.clone()),
            "D's key proof is untouched; only C's hops cool"
        );
    } else {
        // Valid identity binding, but deliberately missing Lightning-key proof:
        // the authenticated announcement must withdraw D's previously stored hops.
        // D's proof of the same key stays (a failed signature must not unprove it);
        // the no-route checks below show the hops are gone.
        apps[3]
            .transport
            .send_frame(
                &a_id,
                &Frame::LightningInfo {
                    ln_pubkey: d_key.clone(),
                    ln_addr: None,
                    identity_sig: binding.clone(),
                    ln_key_sig: String::new(),
                    route_hops: d_hops.clone(),
                },
            )
            .await
            .unwrap();
        flush_info(&apps[3], &apps[0]).await;
        assert_eq!(
            apps[0].state.proven_ln_key(&d_id).await,
            Some(d_key.clone()),
            "D's proof of the same key is kept"
        );
    }
    match wallets[0]
        .keysend_with_fee_limit(&d_key, 2001, None, 100)
        .await
    {
        Err(LightningError::PaymentNotDispatched(_)) => {}
        other => panic!("without the B--C--D legs there is no route before dispatch: {other:?}"),
    }
    let (status, refusal) = apps[0]
        .post(
            "/api/v1/messages/compose",
            json!({
                "recipient": d_id.to_hex(), "kind": 0, "plaintext": "withheld D proof control",
            }),
            false,
        )
        .await;
    assert!(
        !status.is_success(),
        "missing D hop share must refuse: {refusal}"
    );
    assert_eq!(settled_outgoing(&wallets[0]).await.len(), paid_before);
    assert_eq!(apps[0].used(), used_before, "no debit on no-route refusal");
    assert_eq!(
        wallets[3]
            .list_payments(500)
            .await
            .unwrap()
            .into_iter()
            .filter(
                |p| p.direction == PaymentDirection::Incoming && p.status == PaymentStatus::Settled
            )
            .count(),
        received_before
    );
    if recover {
        d_admits.store(true, Ordering::SeqCst);
        // An identical periodic re-share keeps C's generation and so its
        // cooldown; the B--C leg comes back when the first-failure cooldown
        // (30 s) runs out. Nothing was evicted, so nothing has to be re-learned.
        wait("C's cooldown toward D runs out", || async {
            !wallets[0].contact_route_cooling(&d_key, &c_id)
        })
        .await;
        assert_eq!(
            wallets[3].inbound_route_hops().await,
            d_hops,
            "same topology"
        );
    } else {
        // D explicitly shares again with its node key's proof for its own identity.
        let proof = wallets[3]
            .sign_message(&konsensus_lightning::key_proof::signable_bytes(&d_id, &d_key).unwrap())
            .await
            .unwrap();
        apps[3]
            .transport
            .send_frame(
                &a_id,
                &Frame::LightningInfo {
                    ln_pubkey: d_key,
                    ln_addr: None,
                    identity_sig: binding,
                    ln_key_sig: proof,
                    route_hops: d_hops,
                },
            )
            .await
            .unwrap();
        flush_info(&apps[3], &apps[0]).await;
        wait("D proven again at A", || async {
            apps[0].state.proven_ln_key(&d_id).await.is_some()
        })
        .await;
    }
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
    // Let fixture commitment updates finish before measuring the one payment.
    let mut previous = outbound();
    let mut stable = std::time::Instant::now();
    wait("fixture channel balances stable", || {
        let current = outbound();
        if current != previous {
            previous = current;
            stable = std::time::Instant::now();
        }
        let ready = stable.elapsed() >= Duration::from_secs(1);
        async move { ready }
    })
    .await;
    let before = outbound();
    let mut acks = apps[0].state.ws_delivery_broadcast.subscribe();
    let (left, right) = apps.split_at_mut(3);
    right[0].received = right[0].state.ws_broadcast.subscribe();
    let receipt = left[0]
        .compose(&mut right[0], "three private hops, paid exactly once")
        .await;
    let hash = receipt["payment_hash"].as_str().expect("paid chat hash");
    settle(&wallets[0], hash).await;
    settle(&wallets[3], hash).await;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let ack = acks.recv().await.unwrap();
            if ack.message_id == receipt["message_id"].as_str().unwrap() {
                assert_eq!(ack.status, "delivered");
                break;
            }
        }
    })
    .await
    .expect("D acknowledges the paid chat");
    assert_eq!(receipt["amount_msat"], 2001);
    assert_eq!(
        settled_outgoing(&wallets[0]).await.len(),
        paid_before + 1,
        "one outgoing payment"
    );
    assert_eq!(
        wallets[3]
            .list_payments(500)
            .await
            .unwrap()
            .into_iter()
            .filter(
                |p| p.direction == PaymentDirection::Incoming && p.status == PaymentStatus::Settled
            )
            .count(),
        received_before + 1,
        "one received payment"
    );
    let b_fee = hop_fee(
        hop_policy(nodes[2], nodes[1]).unwrap(),
        2001 + hop_fee(hop_policy(nodes[3], nodes[2]).unwrap(), 2001),
    );
    let c_fee = hop_fee(hop_policy(nodes[3], nodes[2]).unwrap(), 2001);
    let expected = vec![2001 + b_fee + c_fee, 2001 + c_fee, 2001];
    wait("three settled channel debits", || async {
        before
            .iter()
            .zip(outbound())
            .map(|(before, after)| before.saturating_sub(after))
            .collect::<Vec<_>>()
            == expected
    })
    .await;
    // Assert the actual payment path by the reconciled debit on every channel,
    // rather than merely counting a constructed hint. No alternative channels exist.
    let payment_path: Vec<_> = before
        .iter()
        .zip(outbound())
        .enumerate()
        .filter(|(_, (before, after))| **before > *after)
        .map(|(i, _)| nodes[i + 1].node_id())
        .collect();
    assert_eq!(
        payment_path,
        vec![nodes[1].node_id(), nodes[2].node_id(), nodes[3].node_id()]
    );
    assert_eq!(payment_path.len(), 3);
    assert_eq!(
        wallets[0].get_payment_status(hash).await.unwrap().fee_msat,
        Some(b_fee + c_fee)
    );
    assert_eq!(apps[0].used() - used_before, 2001 + b_fee + c_fee);
    let delivered = apps[3]
        .state
        .storage
        .get_messages_for_recipient(&konsensus_core::Recipient::Node(d_id), 50, None)
        .await
        .unwrap();
    assert_eq!(
        delivered
            .iter()
            .filter(|message| hex::encode(message.payment_proof.payment_hash) == hash)
            .count(),
        1,
        "one paid envelope stored at D"
    );
    while let Ok(message) = apps[3].received.try_recv() {
        assert_ne!(
            hex::encode(message.envelope.payment_proof.payment_hash),
            hash,
            "no duplicate delivery of the measured chat"
        );
    }
    for (app, before) in apps.iter().zip(&links) {
        let mut live = app.transport.privileged_connections().await;
        live.sort_unstable_by_key(|(id, _)| *id.as_bytes());
        assert_eq!(
            &live, before,
            "no reconnect: the same transport sessions throughout"
        );
    }
    for app in apps {
        app.stop().await;
    }
    for wallet in &wallets {
        wallet.shutdown().await.unwrap();
    }
    if recover {
        println!("THREE-HOP RECOVERY PASS reshared=1 reconnects=0 hops=3");
    } else {
        println!("THREE-HOP LINE PASS delivered=1 hops=3");
    }
}

/// How D is away while A holds a message for it, and what it asks on return.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum HeldCase {
    /// D's messaging link to A is down; D's Lightning node stays up.
    MessagingOutage,
    /// As `MessagingOutage`, and D also drops off Lightning: C, its only
    /// Lightning peer, cannot reach it until it is back.
    LightningOutage,
    /// As `MessagingOutage`, and D raises its chat price above A's consented
    /// total while away.
    PriceAboveCap,
}

/// N5 held delivery over the private line A--B--C--D. D drops off A's
/// messaging transport; A holds a chat for D (sealed, unpaid, nothing sent)
/// and the hold survives recovery sweeps. D comes back: A's sweep re-quotes
/// D's fresh price and pays it once over the three private hops, and D
/// receives and acknowledges the message once. Later sweeps change nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn real_ldk_regtest_three_hop_held_delivery() {
    three_hop_held(HeldCase::MessagingOutage).await;
}

/// As the held delivery above, but D is off Lightning too while away (its
/// only Lightning peer cannot reach it). After D returns the message is still
/// paid once and delivered once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn real_ldk_regtest_three_hop_held_delivery_lightning_outage() {
    three_hop_held(HeldCase::LightningOutage).await;
}

/// D raises its price above the total A consented to while A holds the
/// message. On D's return the re-quote breaks the cap: the message ends
/// `abandoned`, unpaid and unsent, and stays so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn real_ldk_regtest_three_hop_held_price_above_cap() {
    three_hop_held(HeldCase::PriceAboveCap).await;
}

async fn three_hop_held(case: HeldCase) {
    use axum::http::StatusCode;
    use konsensus_core::traits::transport::MessageTransport;
    // The most A consents to pay for the held message, all in.
    const MAX_TOTAL_MSAT: u64 = 50_000;
    let d_pricing = Arc::new(app::AdjustableChatPricing::new(2_001));
    let Line {
        _chain,
        _dirs,
        wallets,
        mut apps,
        ad_gates,
        d_lightning_gate,
    } = three_hop_contacts(LineOptions {
        gate_ad: true,
        gate_d_lightning: case == HeldCase::LightningOutage,
        d_pricing: (case == HeldCase::PriceAboveCap)
            .then(|| d_pricing.clone() as Arc<dyn konsensus_core::traits::pricing::PricingEngine>),
        ..Default::default()
    })
    .await;
    let gates = ad_gates.expect("A and D reach each other through gates");
    let nodes: Vec<_> = wallets.iter().map(|w| w.node()).collect();
    let a_id = *apps[0].state.identity.node_id();
    let d_id = *apps[3].state.identity.node_id();
    async fn incoming(wallet: &LdkProvider) -> std::collections::HashSet<String> {
        wallet
            .list_payments(500)
            .await
            .unwrap()
            .into_iter()
            .filter(|p| p.direction == PaymentDirection::Incoming && p.status == PaymentStatus::Settled)
            .map(|p| p.payment_hash)
            .collect()
    }
    async fn outgoing(wallet: &LdkProvider) -> std::collections::HashSet<String> {
        settled_outgoing(wallet)
            .await
            .into_iter()
            .map(|p| p.payment_hash)
            .collect()
    }
    let c_to_d_usable = || {
        nodes[2]
            .list_channels()
            .iter()
            .any(|c| c.counterparty_node_id == nodes[3].node_id() && c.is_usable)
    };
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
    // Let fixture commitment updates finish before taking the baseline.
    let mut previous = outbound();
    let mut stable = std::time::Instant::now();
    wait("fixture channel balances stable", || {
        let current = outbound();
        if current != previous {
            previous = current;
            stable = std::time::Instant::now();
        }
        let ready = stable.elapsed() >= Duration::from_secs(1);
        async move { ready }
    })
    .await;
    let before = outbound();
    let paid_before = outgoing(&wallets[0]).await;
    let received_before = incoming(&wallets[3]).await;

    // A's outbox recovery, started as the node starts it (the regtest App does
    // not): the only path that pays a held message. It counts its sweeps.
    let (stop_recovery, stop) = tokio::sync::watch::channel(false);
    let sweeps = konsensus_api::spawn_operation_recovery(apps[0].state.clone(), stop);
    // Waits until `n` more sweeps have completed, so at least `n - 1` whole
    // sweeps ran after the call.
    let swept = |n: u64| {
        let mut sweeps = sweeps.clone();
        async move {
            let start = *sweeps.borrow_and_update();
            tokio::time::timeout(Duration::from_secs(60), sweeps.wait_for(|done| *done >= start + n))
                .await
                .expect("outbox recovery sweeps ran")
                .expect("outbox recovery running");
        }
    };

    // D goes offline to A: neither can reach the other's messaging endpoint.
    // Each transport supervisor keeps redialing and fails until D is back.
    assert!(
        gates
            .iter()
            .any(|g| g.live.lock().unwrap().iter().any(|t| !t.is_finished())),
        "the A--D link runs through the gates"
    );
    gates.iter().for_each(Gate::close);
    if let Some(gate) = &d_lightning_gate {
        assert!(c_to_d_usable(), "C--D usable before D leaves");
        gate.close();
        wait("D is off Lightning: C--D unusable", || {
            let down = !c_to_d_usable();
            async move { down }
        })
        .await;
    }
    wait("A sees D offline", || async {
        !apps[0].transport.is_connected(&d_id).await
    })
    .await;

    let op = uuid::Uuid::new_v4().to_string();
    let text = "held for D, paid once when D is back";
    let (status, held) = apps[0]
        .post(
            "/api/v1/messages/compose",
            json!({
                "operation_id": op, "recipient": d_id.to_hex(), "kind": 0, "plaintext": text,
                "max_total_msat": MAX_TOTAL_MSAT, "deliver_when_reachable": true, "wait_ack_ms": 0,
            }),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "held compose: {held}");
    assert_eq!(held["state"], "held", "{held}");
    assert_eq!(held["delivered"], false, "{held}");
    let message_id = held["message_id"].as_str().expect("message id fixed at hold").to_string();
    let uri = format!("/api/v1/messages/operations/{op}");
    if case == HeldCase::PriceAboveCap {
        // D's chat price, discount and all, now exceeds A's consented total.
        d_pricing.set_chat_msat(2 * MAX_TOTAL_MSAT);
    }

    // Recovery sweeps while D is away: still held, nothing paid.
    swept(3).await;
    assert!(!apps[0].transport.is_connected(&d_id).await, "D stayed away");
    let (status, view) = apps[0].get(&uri, true).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["state"], "held", "held while D is away: {view}");
    assert_eq!(outgoing(&wallets[0]).await, paid_before, "nothing paid while held");
    assert_eq!(outbound(), before, "no HTLC left A while held");

    let mut acks = apps[0].state.ws_delivery_broadcast.subscribe();
    apps[3].received = apps[3].state.ws_broadcast.subscribe();
    // D comes back: nothing is told to redial; the supervisors reconnect.
    let returned = std::time::Instant::now();
    gates.iter().for_each(Gate::reopen);
    if let Some(gate) = &d_lightning_gate {
        gate.reopen();
    }
    let end = if case == HeldCase::PriceAboveCap { "abandoned" } else { "acked" };
    // Every state the operation passes through after D returns.
    let mut states: Vec<String> = Vec::new();
    let view = tokio::time::timeout(Duration::from_secs(240), async {
        loop {
            let (status, view) = apps[0].get(&uri, true).await;
            assert_eq!(status, StatusCode::OK, "{view}");
            let state = view["state"].as_str().unwrap_or_default().to_string();
            if states.last() != Some(&state) {
                states.push(state.clone());
            }
            if state == end {
                break view;
            }
            assert!(
                !matches!(state.as_str(), "abandoned" | "expired_unpaid" | "failed_paid" | "acked"),
                "held message ended {state}, not {end}: {view}"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await;
    let view = match view {
        Ok(view) => view,
        Err(_) => {
            let (_, view) = apps[0].get(&uri, true).await;
            panic!(
                "held message did not end {end} after D returned: states={states:?} view={view} \
                 connected={} c_to_d_usable={} diag={}",
                apps[0].transport.is_connected(&d_id).await,
                c_to_d_usable(),
                apps[0].transport.reconnect_diagnostics(&d_id).await,
            );
        }
    };
    let elapsed_ms = returned.elapsed().as_millis();
    assert_eq!(view["message_id"], message_id.as_str(), "same message as at hold: {view}");

    let outcome = if case == HeldCase::PriceAboveCap {
        // Abandoned on the re-quote: unpaid, unsent, and A now knows D's price.
        let quoted = apps[0]
            .state
            .peer_prices
            .get_discounted_peer_price(&d_id, 0)
            .await
            .expect("D's fresh price at A");
        assert!(quoted > MAX_TOTAL_MSAT, "D's re-quoted price {quoted} breaks the cap");
        swept(2).await;
        let (_, view) = apps[0].get(&uri, true).await;
        assert_eq!(view["state"], "abandoned", "{view}");
        assert_eq!(outgoing(&wallets[0]).await, paid_before, "nothing paid");
        assert_eq!(incoming(&wallets[3]).await, received_before, "nothing received at D");
        assert_eq!(outbound(), before, "no HTLC left A");
        let stored = apps[3]
            .state
            .storage
            .get_messages_for_recipient(&konsensus_core::Recipient::Node(d_id), 50, None)
            .await
            .unwrap();
        assert!(
            stored.iter().all(|m| m.id.to_hex() != message_id),
            "the held message never reached D"
        );
        while let Ok(message) = apps[3].received.try_recv() {
            assert!(
                message.envelope.id.to_hex() != message_id,
                "the held message never reached D"
            );
        }
        format!(
            "THREE-HOP HELD ABOVE CAP PASS held=1 paid=0 delivered=0 quoted_msat={quoted} \
             cap_msat={MAX_TOTAL_MSAT} states={states:?} abandoned_ms={elapsed_ms}"
        )
    } else {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let ack = acks.recv().await.unwrap();
                if ack.message_id == message_id {
                    assert_eq!(ack.status, "delivered");
                    break;
                }
            }
        })
        .await
        .expect("A sees D's delivery ACK");

        // Paid once: one new payment at A, settled at D.
        let new_paid: Vec<_> = settled_outgoing(&wallets[0])
            .await
            .into_iter()
            .filter(|p| !paid_before.contains(&p.payment_hash))
            .collect();
        assert_eq!(new_paid.len(), 1, "one payment for the held message: {new_paid:?}");
        let hash = new_paid[0].payment_hash.clone();
        let received_new: Vec<_> = incoming(&wallets[3])
            .await
            .difference(&received_before)
            .cloned()
            .collect();
        assert_eq!(received_new, vec![hash.clone()], "D received exactly that payment");
        // Paid at D's fresh price as A re-quoted it on reconnect (D's signed
        // table, discount applied), never the compose-time one; D got exactly it.
        let quoted = apps[0]
            .state
            .peer_prices
            .get_discounted_peer_price(&d_id, 0)
            .await
            .expect("D's fresh price at A");
        let price = wallets[3].get_payment_status(&hash).await.unwrap().amount_msat;
        assert_eq!(price, quoted, "paid at D's re-quoted price");
        assert_eq!(new_paid[0].amount_msat, price, "A paid what D received");
        // Over the three private hops, by the reconciled debit on every channel.
        let b_fee = hop_fee(
            hop_policy(nodes[2], nodes[1]).unwrap(),
            price + hop_fee(hop_policy(nodes[3], nodes[2]).unwrap(), price),
        );
        let c_fee = hop_fee(hop_policy(nodes[3], nodes[2]).unwrap(), price);
        let expected = vec![price + b_fee + c_fee, price + c_fee, price];
        wait("three settled channel debits", || async {
            before
                .iter()
                .zip(outbound())
                .map(|(before, after)| before.saturating_sub(after))
                .collect::<Vec<_>>()
                == expected
        })
        .await;
        assert_eq!(
            wallets[0].get_payment_status(&hash).await.unwrap().fee_msat,
            Some(b_fee + c_fee)
        );
        assert!(price + b_fee + c_fee <= MAX_TOTAL_MSAT, "within the consented total");

        // Delivered once: one stored envelope at D, carrying that payment.
        let stored = apps[3]
            .state
            .storage
            .get_messages_for_recipient(&konsensus_core::Recipient::Node(d_id), 50, None)
            .await
            .unwrap();
        let ours: Vec<_> = stored
            .iter()
            .filter(|m| m.id.to_hex() == message_id)
            .collect();
        assert_eq!(ours.len(), 1, "one envelope for the held message at D");
        assert_eq!(hex::encode(ours[0].payment_proof.payment_hash), hash);
        let mut shown = 0;
        while let Ok(message) = apps[3].received.try_recv() {
            if message.envelope.sender == a_id && message.envelope.id.to_hex() == message_id {
                assert_eq!(message.plaintext.as_deref(), Some(text));
                shown += 1;
            }
        }
        assert_eq!(shown, 1, "D shows the held message once");

        // More sweeps with D connected: no second payment, no resend.
        swept(3).await;
        let (_, view) = apps[0].get(&uri, true).await;
        assert_eq!(view["state"], "acked", "{view}");
        assert_eq!(
            outgoing(&wallets[0]).await.difference(&paid_before).count(),
            1,
            "no second payment"
        );
        assert_eq!(incoming(&wallets[3]).await.difference(&received_before).count(), 1);
        while let Ok(message) = apps[3].received.try_recv() {
            assert!(
                message.envelope.id.to_hex() != message_id || message.envelope.sender != a_id,
                "no second delivery of the held message"
            );
        }
        format!(
            "THREE-HOP HELD PASS case={case:?} held=1 paid=1 delivered=1 hops=3 price_msat={price} \
             fee_msat={} states={states:?} delivered_ms={elapsed_ms}",
            b_fee + c_fee
        )
    };
    let _ = stop_recovery.send(true);
    for app in apps {
        app.stop().await;
    }
    for wallet in &wallets {
        wallet.shutdown().await.unwrap();
    }
    println!("{outcome}");
}
