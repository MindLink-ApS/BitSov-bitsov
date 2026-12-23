//! N4 hub stage 1 (docs/design/N-M7A-STARTER-REQUEST.md §10, "Regtest E2E"):
//! an invited newcomer with an empty wallet asks a `[starter_hub]` node for a
//! starter channel, the hub opens it zero-conf with a push, the newcomer
//! verifies it ready, and its first paid message to a third node settles at
//! that node's gate over the starter channel and the hub. No block is mined
//! from the request to the delivered message.
use super::super::local_owner::{set_up, side, Side};
use super::super::*;
use super::local_first_hour::{accept, in_a_day, mesh_address};
use super::lsps2_service::fee_source;
use super::{eventually, StatusCode};
use konsensus_api::handlers::starter_channel::{StarterConfig, StarterSettings};
use konsensus_core::traits::transport::MessageTransport;
use konsensus_lightning::liquidity::{LiquidityConfig, LspConfig};

const NAME: [&str; 3] = ["hub", "newcomer", "third"];

fn height(chain: &infra::Chain) -> u64 {
    chain.bitcoin.client.call("getblockcount", &[]).unwrap()
}

/// `from`'s first paid message to `to`: a first contact, confirmed by the owner
/// once at the quoted total. Returns what left the wallet (msat) and in how many
/// payments.
async fn first_paid_message(
    from: &app::App,
    from_wallet: &LdkProvider,
    to: &mut app::App,
    to_wallet: &LdkProvider,
    text: &str,
) -> (u64, usize) {
    wait("the payer holds the payee's proven Lightning key", || async {
        from.state.proven_ln_key(to.state.identity.node_id()).await
            == Some(to_wallet.node().node_id().to_string())
    })
    .await;
    let recipient = to.state.identity.node_id().to_hex();
    let (status, quote) = loop {
        let answer = from
            .post("/api/v1/messages/first-contact/quote", json!({"recipient": recipient}), false)
            .await;
        if answer.0 != StatusCode::TOO_MANY_REQUESTS {
            break answer;
        }
        tokio::time::sleep(Duration::from_secs(11)).await;
    };
    assert_eq!(status, StatusCode::OK, "first-contact quote: {quote}");
    let grant_view = from.service.grant_view_for(&from.client).unwrap();
    let (status, body) = from
        .post(
            "/api/v1/pair/first-contact-grant",
            json!({
                "client_id": from.client, "grant_op_id": grant_view.op_id, "recipient": recipient,
                "max_total_msat": quote["total_msat"], "contact_budget_msat": 100_000
            }),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "first-contact grant: {body}");
    paid_message(from, from_wallet, to, text).await
}

/// One message, delivered, and what it cost.
async fn paid_message(
    from: &app::App,
    from_wallet: &LdkProvider,
    to: &mut app::App,
    text: &str,
) -> (u64, usize) {
    let outgoing_before = outgoing_hashes(from_wallet).await;
    let spendable_before = capacity(from_wallet.node());
    let reply = from.compose(to, text).await;
    let paid: Vec<String> = outgoing_hashes(from_wallet)
        .await
        .difference(&outgoing_before)
        .cloned()
        .collect();
    assert!(!paid.is_empty(), "the message paid nothing: {reply}");
    for hash in &paid {
        settle(from_wallet, hash).await;
    }
    let spent = spendable_before - capacity(from_wallet.node());
    assert!(spent > 0, "the channel balance did not move");
    (spent, paid.len())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Core/electrs; scripts/regress/starter_hub_e2e.sh"]
async fn invited_newcomer_gets_a_starter_channel_and_pays_its_first_message() {
    for exe in ["BITCOIND_EXE", "ELECTRS_EXE"] {
        let path = std::env::var(exe).unwrap_or_else(|_| panic!("{exe} must be set"));
        assert!(std::path::Path::new(&path).exists(), "{exe}={path} does not exist");
    }
    let chain = infra::Chain::start().await;
    // A fresh regtest chain has no fee history; the hub's capped open needs an
    // estimate. Every other chain request still reaches Core/electrs.
    let (fee_url, _fees) = fee_source(chain.url.clone()).await;
    let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());

    // Hub: funded, forwards into its private channel to the third node.
    let mut hub_config = infra::lightning_config(dirs[0].path(), &fee_url);
    hub_config.forward_to_private_channels = true;
    let hub_ln_addr = hub_config.listening_address.clone().unwrap();
    let hub_wallet = Arc::new(
        LdkProvider::new(hub_config)
            .await
            .unwrap()
            .with_routing_fee_policy(routed_fee_policy()),
    );
    chain.fund(hub_wallet.node()).await;
    let hub_ln = hub_wallet.node().node_id().to_string();

    // Third node: the newcomer's first contact, one private hop past the hub.
    let third_config = infra::lightning_config(dirs[2].path(), &chain.url);
    let third_ln_addr = third_config.listening_address.clone().unwrap();
    let third_wallet = Arc::new(
        LdkProvider::new(third_config)
            .await
            .unwrap()
            .with_routing_fee_policy(routed_fee_policy()),
    );
    chain.fund(third_wallet.node()).await;
    hub_wallet
        .open_channel(
            &third_wallet.node().node_id().to_string(),
            &third_ln_addr,
            1_000_000,
            false,
            None,
        )
        .await
        .unwrap();
    chain
        .confirm_channel(
            hub_wallet.node(),
            third_wallet.node(),
            &[hub_wallet.node(), third_wallet.node()],
        )
        .await;

    // Newcomer: empty wallet, unreachable inbound, the hub as its selected
    // liquidity provider with trust_no_reserve (which also makes the hub a
    // trusted zero-conf peer).
    let mut newcomer_config = infra::lightning_config(dirs[1].path(), &fee_url);
    newcomer_config.listening_address = None;
    newcomer_config.liquidity = LiquidityConfig {
        enabled: true,
        selected_provider: Some(hub_ln.clone()),
        providers: vec![LspConfig {
            node_id: hub_ln.clone(),
            address: hub_ln_addr.clone(),
            token: None,
            trust_no_reserve: true,
        }],
    };
    let newcomer_wallet = Arc::new(
        LdkProvider::new(newcomer_config)
            .await
            .unwrap()
            .with_routing_fee_policy(routed_fee_policy()),
    );
    newcomer_wallet.node().sync_wallets().unwrap();
    assert_eq!(newcomer_wallet.node().list_balances().total_onchain_balance_sats, 0);
    assert!(newcomer_wallet.node().list_channels().is_empty());

    let hub = app::App::start_starter(
        dirs[0].path(),
        &chain,
        hub_wallet.clone(),
        app::StarterRole::Hub(crate::onboarding::starter_hub::StarterHubConfig {
            enabled: true,
            ..Default::default()
        }),
    )
    .await;
    let hub_id = hub.state.identity.node_id().to_hex();
    let newcomer = app::App::start_starter(
        dirs[1].path(),
        &chain,
        newcomer_wallet.clone(),
        app::StarterRole::Newcomer(StarterSettings {
            config: StarterConfig {
                enabled: true,
                hub_node_id: hub_id.clone(),
                hub_alias: None,
                allow_mainnet: false,
            },
            network: "regtest".into(),
            hub_ln_pubkey: hub_ln.clone(),
            hub_ln_address: hub_ln_addr.clone(),
            hub_whitelisted: true,
            trust_no_reserve: true,
        }),
    )
    .await;
    let mut third = app::App::start(dirs[2].path(), &chain, third_wallet.clone()).await;
    let apps = [&hub, &newcomer, &third];
    let mesh_addr = |a: &app::App| a.transport.listen_addr().unwrap().to_string();

    // The hub's operator invites the newcomer: this is the only admission the
    // hub accepts a starter request from.
    let expiry = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 86_400;
    let newcomer_id = newcomer.state.identity.node_id().to_hex();
    let (status, body) = hub
        .post(
            "/api/v1/invites",
            json!({"invitee_pubkey": newcomer_id, "expiry_unix": expiry, "addr": mesh_addr(&hub)}),
            true,
        )
        .await;
    assert!(status.is_success(), "hub invite: {status} {body}");
    // Every other contact is an owner admission, before any dial.
    for (i, j) in [(0, 2), (1, 0), (1, 2), (2, 0), (2, 1)] {
        let (status, body) = apps[i]
            .post(
                "/api/v1/peers",
                json!({
                    "node_id": apps[j].state.identity.node_id().to_hex(),
                    "addr": mesh_addr(apps[j]), "auto_connect": false,
                }),
                true,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{} admits {}: {body}", NAME[i], NAME[j]);
    }
    for (i, j) in [(1, 0), (1, 2), (0, 2)] {
        apps[i]
            .transport
            .connect(apps[j].state.identity.node_id(), &mesh_addr(apps[j]))
            .await
            .unwrap();
    }
    wait("every contact link is connected and privileged", || async {
        for (i, a) in apps.iter().enumerate() {
            let privileged = a.transport.connected_privileged_peers().await;
            for (j, b) in apps.iter().enumerate() {
                if i != j && !privileged.contains(b.state.identity.node_id()) {
                    return false;
                }
            }
        }
        true
    })
    .await;
    println!("STEP PASS invite and contacts: hub invited the newcomer; all links privileged");

    // A refused request waits out a 10-minute window, so start only once both
    // wallets are synced and ready to move money.
    eventually("hub and newcomer wallets ready", || async {
        hub.state.lightning.money_ready().await && newcomer.state.lightning.money_ready().await
    })
    .await;
    let height_before = height(&chain);
    let request_id = uuid::Uuid::new_v4().to_string();
    let (status, body) = newcomer
        .post(
            "/api/v1/onboarding/starter-channel",
            json!({"request_id": request_id}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "starter request: {body}");
    assert_eq!(body["state"], "requested", "{body}");

    // The newcomer reports ready only after verifying the channel itself.
    let status_uri = format!("/api/v1/onboarding/starter-channel/{request_id}");
    let started = std::time::Instant::now();
    eventually("starter channel ready at the newcomer", || async {
        let (status, body) = newcomer.get(&status_uri, false).await;
        assert_eq!(status, StatusCode::OK, "starter status: {body}");
        body["state"] == "ready"
    })
    .await;
    let (_, last) = newcomer.get(&status_uri, false).await;
    println!(
        "STARTER READY after {:?}: {last}",
        started.elapsed()
    );
    assert_eq!(last["verified"], true, "{last}");
    assert_eq!(last["capacity_sats"], 100_000, "{last}");
    assert_eq!(last["push_sats"], 10_000, "{last}");
    assert_eq!(last["hub_configured"], true, "{last}");
    let funding_txid = last["funding_txid"].as_str().expect("funding txid").to_string();

    // Zero-conf: nothing mined, the funding transaction still in the mempool,
    // and the channel usable at both ends.
    assert_eq!(height(&chain), height_before, "a block was mined before ready");
    let mempool: Vec<String> = chain.bitcoin.client.call("getrawmempool", &[]).unwrap();
    assert!(mempool.contains(&funding_txid), "funding tx not in the mempool: {mempool:?}");
    let channels = newcomer_wallet.node().list_channels();
    assert_eq!(channels.len(), 1, "the newcomer's only channel is the starter channel");
    let starter = &channels[0];
    assert!(!starter.is_outbound && !starter.is_announced);
    assert!(starter.is_channel_ready && starter.is_usable);
    assert_eq!(starter.confirmations_required, Some(0));
    assert_eq!(starter.channel_value_sats, 100_000);
    assert_eq!(starter.counterparty_node_id.to_string(), hub_ln);
    assert_eq!(starter.funding_txo.unwrap().txid.to_string(), funding_txid);
    assert_eq!(newcomer_wallet.node().list_balances().total_onchain_balance_sats, 0);
    let hub_side = hub_wallet
        .node()
        .list_channels()
        .into_iter()
        .find(|c| c.counterparty_node_id == newcomer_wallet.node().node_id())
        .expect("hub side of the starter channel");
    assert!(hub_side.is_outbound && hub_side.is_usable && !hub_side.is_announced);

    // The hub's records: one ready grant for this request, the open operation
    // under the same id, and the invite it was admitted under.
    // The hub marks its grant ready on its own 15 s reconcile tick, which can
    // come after the newcomer has verified the channel: wait for it, bounded.
    const HUB_GRANT_WAIT: Duration = Duration::from_secs(45);
    tokio::time::timeout(HUB_GRANT_WAIT, async {
        loop {
            let grants = hub.state.storage.starter_grants().await.unwrap();
            if grants.iter().any(|g| g.request_id == request_id && g.state == "ready") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("hub grant not ready after {}s", HUB_GRANT_WAIT.as_secs()));
    let grants = hub.state.storage.starter_grants().await.unwrap();
    assert_eq!(grants.len(), 1, "{grants:?}");
    let grant = &grants[0];
    assert_eq!(grant.request_id, request_id);
    assert_eq!(grant.requester_node_id, newcomer_id);
    assert_eq!(grant.ln_pubkey, newcomer_wallet.node().node_id().to_string());
    assert_eq!(grant.network, "regtest");
    assert_eq!(grant.state, "ready", "{grant:?}");
    assert_eq!((grant.capacity_sats, grant.push_sats), (100_000, 10_000));
    assert_eq!(grant.open_operation_id, request_id);
    assert_eq!(grant.funding_txid.as_deref(), Some(funding_txid.as_str()));
    let invites = hub.state.storage.list_invites_issued().await.unwrap();
    assert!(
        invites
            .iter()
            .any(|i| hex::encode(i.invitee_pubkey) == newcomer_id && i.id.to_string() == grant.invite_id),
        "the grant names the newcomer's invite: {invites:?}"
    );
    println!(
        "STEP PASS starter channel: ready in {:?}, zero-conf (height {height_before}, funding in mempool)",
        started.elapsed()
    );

    // The newcomer's first paid message: a first contact to the third node,
    // paid over the starter channel and the hub's private channel to that node.
    let (spent, payments) = first_paid_message(
        &newcomer,
        &newcomer_wallet,
        &mut third,
        &third_wallet,
        "first paid message over a starter channel",
    )
    .await;
    assert_eq!(newcomer_wallet.node().list_channels().len(), 1);
    assert_eq!(height(&chain), height_before, "a block was mined before the first message");
    println!(
        "STARTER HUB E2E PASS ready_secs={} first_message_msat={spent} payments={} height={height_before}",
        started.elapsed().as_secs(),
        payments
    );
    for app in [newcomer, third, hub] {
        app.stop_with_wallet().await;
    }
}

/// What the newcomer says about its own request.
async fn starter_ready(app: &app::App, id: &str) -> bool {
    let (status, body) = app
        .get(&format!("/api/v1/onboarding/starter-channel/{id}"), false)
        .await;
    assert_eq!(status, StatusCode::OK, "starter status: {body}");
    assert_ne!(body["state"], "refused", "{body}");
    body["state"] == "ready"
}

/// What one bill asks for: 500 sats.
const BILL_MSAT: u64 = 500_000;
/// The most a payment through the hub may cost on top: 5 sats.
const BILL_FEE_MSAT: u64 = 5_000;

/// `payee`'s box makes a bill as its app does (`POST /payments/invoice`), and the
/// bill has to name the way in through the hub: nobody can find a private channel.
/// A bill made before the box knows the hub's terms has no way in, and a friend who
/// paid that one would see the payment fail. So the time until the first bill that
/// can be paid is printed, never waited away in silence.
async fn bill_through_hub(
    payee: &Side,
    hub: &ldk_node::bitcoin::secp256k1::PublicKey,
    when: &str,
) -> (String, String) {
    let asked = std::time::Instant::now();
    let mut useless = 0u32;
    loop {
        let (status, bill) = payee
            .app
            .post(
                "/api/v1/payments/invoice",
                json!({"amount_msat": BILL_MSAT, "description": "please", "expiry_secs": 600}),
                false,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "bill {when}: {bill}");
        let bolt11 = bill["bolt11"].as_str().unwrap().to_owned();
        let parsed: lightning_invoice::Bolt11Invoice = bolt11.parse().unwrap();
        let through_hub = parsed
            .route_hints()
            .iter()
            .any(|hint| hint.0.iter().any(|hop| hop.src_node_id == *hub));
        if through_hub {
            println!(
                "BILL ROUTE HINT {when}: after {} ms, {useless} bills before it without one",
                asked.elapsed().as_millis()
            );
            return (bolt11, bill["payment_hash"].as_str().unwrap().to_owned());
        }
        if useless == 0 {
            println!("BILL WITHOUT A ROUTE HINT {when}: a payment of it would fail");
        }
        useless += 1;
        assert!(
            asked.elapsed() < Duration::from_secs(60),
            "bill {when}: no route hint through the hub for a minute"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// `payee` asks for 500 sats and `payer` pays, as two apps do it: the owner device
/// of `payer` approves that one bill (`pay_invoice`), with no other approval, no
/// budget and no owner console. Paid once, through the hub, for at most 5 sats.
async fn pays_a_bill(
    payer: &Side,
    payee: &Side,
    hub: &ldk_node::bitcoin::secp256k1::PublicKey,
    when: &str,
) {
    let (bolt11, hash) = bill_through_hub(payee, hub, when).await;
    let paid_before = outgoing_hashes(&payer.wallet).await;
    let (payer_before, payee_before) =
        (capacity(payer.wallet.node()), capacity(payee.wallet.node()));
    let started = std::time::Instant::now();
    let request = json!({"kind":"pay_invoice","terms":{"invoice": bolt11}});
    let done = payer.signed(request.clone()).await;
    assert_eq!(done["payment"]["amount_msat"], BILL_MSAT, "{done}");
    assert_eq!(done["result"]["payment_hash"], json!(hash), "{done}");
    settle(&payer.wallet, &hash).await;
    settle(&payee.wallet, &hash).await;
    let took = started.elapsed();
    let fee = payer
        .wallet
        .get_payment_status(&hash)
        .await
        .unwrap()
        .fee_msat
        .expect("the wallet knows what the route cost");
    assert!(fee > 0 && fee <= BILL_FEE_MSAT, "{when}: the hub took {fee} msat");

    // Both balances moved. A message that was still settling may add a few sats.
    wait("both balances moved by the bill", || async {
        let sent = payer_before.saturating_sub(capacity(payer.wallet.node()));
        let received = capacity(payee.wallet.node()).saturating_sub(payee_before);
        sent + BILL_FEE_MSAT >= BILL_MSAT + fee && received >= BILL_MSAT
    })
    .await;

    // Once: the same bill is refused, and nothing more left the wallet.
    let (status, again) = payer.app.post("/api/v1/pair/approval-request", request, false).await;
    assert_eq!(status, StatusCode::CONFLICT, "{again}");
    assert_eq!(again["reason"], "payment_already_made", "{again}");
    let paid: Vec<_> = outgoing_hashes(&payer.wallet)
        .await
        .difference(&paid_before)
        .cloned()
        .collect();
    assert_eq!(paid, [hash], "{when}: one payment for one bill");
    println!(
        "STEP PASS bill {when}: {BILL_MSAT} msat approved as pay_invoice and paid once through the hub, fee {fee} msat, {} ms, the app was told {}",
        took.as_millis(),
        done["result"]["status"]
    );
}

/// What is left to spend, as the wallet itself counts it.
fn print_can_send(who: &str, wallet: &LdkProvider) {
    let channels = wallet.node().list_channels();
    let channel = &channels[0];
    let reserve = channel.unspendable_punishment_reserve.unwrap_or(0) * 1_000;
    println!(
        "CAN STILL SEND {who}: {} msat in one payment, the hub's fee included; own balance {} msat, of which {reserve} msat is the channel reserve",
        channel.next_outbound_htlc_limit_msat,
        channel.outbound_capacity_msat + reserve,
    );
}

/// Five new boxes nobody invited ask one `admit_without_invite` hub in the same
/// moment. The hub holds a single confirmed coin, so every open after the first
/// can only be paid with the change of the one before, unconfirmed. Two of them are
/// boxes their own apps set up. Each has only its starter channel, 100,000 sats with
/// 10,000 of its own, so what they send each other goes through the hub: a bill
/// right after the channels are ready, a message each way, and a bill the other
/// way. No block is mined from the first request to the last payment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Core/electrs; scripts/regress/starter_hub_e2e.sh"]
async fn five_uninvited_newcomers_get_channels_and_two_pay_each_other_through_the_hub() {
    for exe in ["BITCOIND_EXE", "ELECTRS_EXE"] {
        let path = std::env::var(exe).unwrap_or_else(|_| panic!("{exe} must be set"));
        assert!(std::path::Path::new(&path).exists(), "{exe}={path} does not exist");
    }
    let chain = infra::Chain::start().await;
    let (fee_url, _fees) = fee_source(chain.url.clone()).await;
    let hub_dir = tempfile::tempdir().unwrap();
    let mut hub_config = infra::lightning_config(hub_dir.path(), &fee_url);
    hub_config.forward_to_private_channels = true;
    let hub_ln_addr = hub_config.listening_address.clone().unwrap();
    let hub_wallet = Arc::new(
        LdkProvider::new(hub_config)
            .await
            .unwrap()
            .with_routing_fee_policy(routed_fee_policy()),
    );
    // One transaction with one output to the hub.
    chain.fund(hub_wallet.node()).await;
    let hub_ln = hub_wallet.node().node_id().to_string();
    let hub = app::App::start_starter(
        hub_dir.path(),
        &chain,
        hub_wallet.clone(),
        app::StarterRole::Hub(crate::onboarding::starter_hub::StarterHubConfig {
            enabled: true,
            admit_without_invite: true,
            ..Default::default()
        }),
    )
    .await;
    let hub_id = *hub.state.identity.node_id();
    let hub_mesh = hub.transport.listen_addr().unwrap().to_string();

    // Every box has an empty wallet, cannot be dialed over Lightning, and names the
    // hub in its own config. The hub has never heard of any of them.
    let newcomer_config = |dir: &std::path::Path| {
        let mut config = infra::lightning_config(dir, &fee_url);
        config.listening_address = None;
        config.liquidity = LiquidityConfig {
            enabled: true,
            selected_provider: Some(hub_ln.clone()),
            providers: vec![LspConfig {
                node_id: hub_ln.clone(),
                address: hub_ln_addr.clone(),
                token: None,
                trust_no_reserve: true,
            }],
        };
        config
    };
    let newcomer = || {
        app::StarterRole::Newcomer(StarterSettings {
            config: StarterConfig {
                enabled: true,
                hub_node_id: hub_id.to_hex(),
                hub_alias: None,
                allow_mainnet: false,
            },
            network: "regtest".into(),
            hub_ln_pubkey: hub_ln.clone(),
            hub_ln_address: hub_ln_addr.clone(),
            hub_whitelisted: true,
            trust_no_reserve: true,
        })
    };
    // Two boxes as their own apps set them up, on the production fee policy.
    let mut own_boxes = Vec::new();
    for _ in 0..2 {
        let dir = tempfile::tempdir().unwrap();
        let own = set_up(dir.path()).await;
        let mut config = newcomer_config(dir.path());
        config.mnemonic = own.phrase.clone();
        let wallet = Arc::new(LdkProvider::new(config).await.unwrap());
        wallet.node().sync_wallets().unwrap();
        own_boxes.push((side(dir.path(), &chain, own, wallet, Some(newcomer())).await, dir));
    }
    let (mut b, _b_dir) = own_boxes.pop().unwrap();
    let (mut a, _a_dir) = own_boxes.pop().unwrap();
    let mut others = Vec::new();
    for _ in 0..3 {
        let dir = tempfile::tempdir().unwrap();
        let wallet = Arc::new(LdkProvider::new(newcomer_config(dir.path())).await.unwrap());
        wallet.node().sync_wallets().unwrap();
        let app = app::App::start_starter(dir.path(), &chain, wallet.clone(), newcomer()).await;
        others.push((app, wallet, dir));
    }
    let boxes: Vec<(&app::App, &Arc<LdkProvider>)> = [(&a.app, &a.wallet), (&b.app, &b.wallet)]
        .into_iter()
        .chain(others.iter().map(|(app, wallet, _)| (app, wallet)))
        .collect();
    for (app, wallet) in &boxes {
        assert!(wallet.node().list_channels().is_empty());
        app.transport.add_to_whitelist(&hub_id).await;
        app.transport.connect(&hub_id, &hub_mesh).await.unwrap();
    }
    eventually("hub and newcomer wallets ready", || async {
        for (app, _) in &boxes {
            if !app.state.lightning.money_ready().await {
                return false;
            }
        }
        hub.state.lightning.money_ready().await
    })
    .await;
    assert!(hub.state.storage.list_invites_issued().await.unwrap().is_empty());
    assert!(hub.transport.connected_privileged_peers().await.is_empty());

    let height_before = height(&chain);
    let started = std::time::Instant::now();
    let requests = boxes.iter().map(|(app, _)| async move {
        let id = uuid::Uuid::new_v4().to_string();
        let (status, body) = app
            .post("/api/v1/onboarding/starter-channel", json!({"request_id": id}), false)
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "starter request: {body}");
        id
    });
    let ids = futures::future::join_all(requests).await;
    // The moment two of them have their channel, one asks the other for money.
    eventually("the first two starter channels ready", || async {
        starter_ready(&a.app, &ids[0]).await && starter_ready(&b.app, &ids[1]).await
    })
    .await;
    let hub_node = hub_wallet.node().node_id();
    pays_a_bill(&a, &b, &hub_node, "right after ready, A pays B").await;
    eventually("all five starter channels ready", || async {
        for ((app, _), id) in boxes.iter().zip(&ids) {
            if !starter_ready(app, id).await {
                return false;
            }
        }
        true
    })
    .await;
    let ready = started.elapsed();

    assert_eq!(height(&chain), height_before, "a block was mined before ready");
    let mempool: Vec<String> = chain.bitcoin.client.call("getrawmempool", &[]).unwrap();
    let mut funding = std::collections::HashSet::new();
    for (_, wallet) in &boxes {
        let channels = wallet.node().list_channels();
        assert_eq!(channels.len(), 1);
        assert!(channels[0].is_usable, "usable before any confirmation");
        assert!(!channels[0].is_announced, "private");
        assert_eq!(channels[0].confirmations_required, Some(0));
        let txid = channels[0].funding_txo.unwrap().txid.to_string();
        assert!(mempool.contains(&txid), "funding tx not in the mempool: {mempool:?}");
        funding.insert(txid);
    }
    assert_eq!(funding.len(), 5, "five separate openings");
    eventually("the hub's five grants ready", || async {
        let grants = hub.state.storage.starter_grants().await.unwrap();
        grants.len() == 5 && grants.iter().all(|g| g.uninvited() && g.state == "ready")
    })
    .await;
    let counters = hub.state.storage.starter_counters().await.unwrap();
    assert_eq!((counters.inflight_count, counters.committed_sats), (0, 500_000));
    // Served, but not admitted to anything else.
    assert!(hub.transport.connected_privileged_peers().await.is_empty());
    println!("STEP PASS five boxes, no invite, one hub coin: ready in {ready:?}");

    // The first two become contacts by an invite, as in the app, and write to each
    // other, one message each way.
    a.budget().await;
    b.budget().await;
    let created = a
        .signed(json!({"kind":"invite_create","terms":{
            "invitee_pubkey": b.id().to_hex(), "addr": mesh_address(&a.app), "expiry_unix": in_a_day()}}))
        .await;
    accept(&b, &a.app, created["result"]["invite_token_b64"].as_str().unwrap()).await;
    let (a_id, b_id) = (a.id(), b.id());
    wait("both hold a session and each other's Lightning key", || async {
        a.app.state.session_manager.can_send(&b_id).await
            && b.app.state.session_manager.can_send(&a_id).await
            && !a.app.state.session_manager.awaiting_confirmation(&b_id).await
            && !b.app.state.session_manager.awaiting_confirmation(&a_id).await
            && a.app.state.proven_ln_key(&b_id).await.is_some()
            && b.app.state.proven_ln_key(&a_id).await.is_some()
    })
    .await;
    let received_before = capacity(b.wallet.node());
    let (first, _) = paid_message(&a.app, &a.wallet, &mut b.app, "hello through the hub").await;
    wait("the payee's own balance grew", || async {
        capacity(b.wallet.node()) > received_before
    })
    .await;
    let (reply, _) = paid_message(&b.app, &b.wallet, &mut a.app, "hello back through the hub").await;
    // Then a bill the other way. (A second one for A inside ten minutes would pass
    // the 1,000 sats a box may spend in that time.)
    pays_a_bill(&b, &a, &hub_node, "after the messages, B pays A").await;
    print_can_send("A", &a.wallet);
    print_can_send("B", &b.wallet);
    for wallet in [&a.wallet, &b.wallet] {
        let channels = wallet.node().list_channels();
        assert_eq!(channels.len(), 1, "only the starter channel");
        assert_eq!(channels[0].counterparty_node_id.to_string(), hub_ln);
    }
    assert_eq!(height(&chain), height_before, "a block was mined before the last payment");
    println!(
        "STARTER HUB OPEN PASS boxes=5 invites=0 hub_coins=1 blocks=0 ready_secs={} first_message_msat={first} reply_msat={reply} bills=2",
        ready.as_secs()
    );
    // Every node ends before its folder goes.
    a.app.stop_with_wallet().await;
    b.app.stop_with_wallet().await;
    for (app, _wallet, _dir) in others {
        app.stop_with_wallet().await;
    }
    hub.stop_with_wallet().await;
}
