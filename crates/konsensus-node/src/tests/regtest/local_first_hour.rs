//! The first hour of a box its own app set up, in one piece: empty wallet, an
//! invite from a hub, a starter channel from it, a friend by invite, a first
//! paid message each way and a first call. The newcomer runs on the Lightning
//! wrappers of a shipped node. Whatever the app does goes through its own local
//! API with its own token, and its one device key signs. The hub is run by its
//! operator, and the friend's box already has a channel to that hub.
use super::super::*;
use super::lsps2_service::fee_source;
use super::{eventually, StatusCode};
use konsensus_api::handlers::starter_channel::{StarterConfig, StarterSettings};
use konsensus_lightning::liquidity::{LiquidityConfig, LspConfig};
use super::super::local_owner::{call, set_up, side, Side};

pub(super) fn mesh_address(app: &app::App) -> String {
    app.transport.listen_addr().unwrap().to_string()
}

pub(super) fn in_a_day() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp()).unwrap() + 86_400
}

/// `to` accepts an invite with its device key's signature; the accept dials.
pub(super) async fn accept(to: &Side, from: &app::App, token: &str) {
    let done = to
        .signed(json!({"kind":"invite_accept","terms":{"token": token}}))
        .await;
    let (inviter, invitee) = (*from.state.identity.node_id(), to.id());
    assert_eq!(done["result"]["inviter_pubkey"], inviter.to_hex(), "{done}");
    wait("the accepted invite connects both nodes as contacts", || async {
        to.app.transport.connected_privileged_peers().await.contains(&inviter)
            && from.transport.connected_privileged_peers().await.contains(&invitee)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Core/electrs; scripts/regress/three_node_paid_e2e.sh"]
async fn own_box_gets_a_hub_channel_then_a_friend_a_message_and_a_call() {
    let started = std::time::Instant::now();
    let chain = infra::Chain::start().await;
    // A fresh regtest chain has no fee history; the hub's capped open needs one.
    let (fee_url, _fees) = fee_source(chain.url.clone()).await;
    let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());

    let mut hub_config = infra::lightning_config(dirs[0].path(), &fee_url);
    hub_config.forward_to_private_channels = true;
    let hub_ln_addr = hub_config.listening_address.clone().unwrap();
    let hub_wallet = Arc::new(LdkProvider::new(hub_config).await.unwrap());
    chain.fund(hub_wallet.node()).await;
    let hub_ln = hub_wallet.node().node_id().to_string();

    // The friend: its own app's box, one private hop past the hub, able to pay.
    let friend_own = set_up(dirs[2].path()).await;
    let mut friend_config = infra::lightning_config(dirs[2].path(), &chain.url);
    friend_config.mnemonic = friend_own.phrase.clone();
    let friend_ln_addr = friend_config.listening_address.clone().unwrap();
    let friend_wallet = Arc::new(LdkProvider::new(friend_config).await.unwrap());
    chain.fund(friend_wallet.node()).await;
    let friend_ln = friend_wallet.node().node_id().to_string();
    hub_wallet
        .open_channel(&friend_ln, &friend_ln_addr, 1_000_000, false, None)
        .await
        .unwrap();
    chain
        .confirm_channel(
            hub_wallet.node(),
            friend_wallet.node(),
            &[hub_wallet.node(), friend_wallet.node()],
        )
        .await;
    let liquidity = friend_wallet
        .create_invoice(50_000_000, "regtest liquidity", 600)
        .await
        .unwrap();
    hub_wallet.pay_invoice_with_fee_limit(&liquidity.bolt11, 0).await.unwrap();
    settle(&hub_wallet, &liquidity.payment_hash).await;
    settle(&friend_wallet, &liquidity.payment_hash).await;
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
    println!("STEP PASS hub and friend ready at {:?}", started.elapsed());

    // The newcomer: an app sets up a box. Its wallet is empty and nobody can
    // dial it over Lightning; the hub is its chosen provider.
    let first_hour = std::time::Instant::now();
    let own = set_up(dirs[1].path()).await;
    let mut config = infra::lightning_config(dirs[1].path(), &fee_url);
    config.mnemonic = own.phrase.clone();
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
    let wallet = Arc::new(LdkProvider::new(config).await.unwrap());
    wallet.node().sync_wallets().unwrap();
    assert!(wallet.node().list_channels().is_empty());
    let mut me = side(
        dirs[1].path(),
        &chain,
        own,
        wallet.clone(),
        Some(app::StarterRole::Newcomer(StarterSettings {
            config: StarterConfig {
                enabled: true,
                hub_node_id: hub.state.identity.node_id().to_hex(),
                hub_alias: None,
                allow_mainnet: false,
            },
            network: "regtest".into(),
            hub_ln_pubkey: hub_ln.clone(),
            hub_ln_address: hub_ln_addr.clone(),
            hub_whitelisted: true,
            trust_no_reserve: true,
        })),
    )
    .await;
    let mut friend = side(dirs[2].path(), &chain, friend_own, friend_wallet, None).await;

    // The hub's operator invites the newcomer, who accepts with one signature.
    let (status, invite) = hub
        .post(
            "/api/v1/invites",
            json!({"invitee_pubkey": me.id().to_hex(), "expiry_unix": in_a_day(), "addr": mesh_address(&hub)}),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "hub invite: {invite}");
    accept(&me, &hub, invite["invite_token_b64"].as_str().unwrap()).await;

    // A refused request waits out ten minutes: ask once both sides are ready.
    eventually("hub and newcomer wallets ready", || async {
        hub.state.lightning.money_ready().await && me.app.state.lightning.money_ready().await
    })
    .await;
    let request_id = uuid::Uuid::new_v4().to_string();
    let (status, body) = me
        .app
        .post(
            "/api/v1/onboarding/starter-channel",
            json!({"request_id": request_id}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "starter request: {body}");
    let uri = format!("/api/v1/onboarding/starter-channel/{request_id}");
    eventually("starter channel ready at the newcomer", || async {
        let (status, body) = me.app.get(&uri, false).await;
        assert_eq!(status, StatusCode::OK, "starter status: {body}");
        body["state"] == "ready"
    })
    .await;
    assert_eq!(wallet.node().list_channels().len(), 1);
    let channel_ready = first_hour.elapsed();
    println!("STEP PASS starter channel ready {channel_ready:?} after setup began");

    // The one approval at setup, then the friend: invite, accept, talk, call.
    me.budget().await;
    friend.budget().await;
    let created = me
        .signed(json!({"kind":"invite_create","terms":{
            "invitee_pubkey": friend.id().to_hex(), "addr": mesh_address(&me.app), "expiry_unix": in_a_day()}}))
        .await;
    accept(&friend, &me.app, created["result"]["invite_token_b64"].as_str().unwrap()).await;
    let (my_id, friend_id) = (me.id(), friend.id());
    wait("both hold a session and each other's Lightning key", || async {
        me.app.state.session_manager.can_send(&friend_id).await
            && friend.app.state.session_manager.can_send(&my_id).await
            && !me.app.state.session_manager.awaiting_confirmation(&friend_id).await
            && !friend.app.state.session_manager.awaiting_confirmation(&my_id).await
            && me.app.state.proven_ln_key(&friend_id).await.is_some()
            && friend.app.state.proven_ln_key(&my_id).await.is_some()
    })
    .await;
    me.app.compose(&mut friend.app, "my first message").await;
    let first_message = first_hour.elapsed();
    friend.app.compose(&mut me.app, "welcome").await;
    call(&mut me, &mut friend, "112233445566778899aabbccddeeff04").await;
    assert_eq!(wallet.node().list_channels().len(), 1, "all of it over the hub's channel");
    println!(
        "LOCAL FIRST HOUR PASS channel_secs={} first_message_secs={} call_secs={} scenario_secs={}",
        channel_ready.as_secs(),
        first_message.as_secs(),
        first_hour.elapsed().as_secs(),
        started.elapsed().as_secs()
    );
    for app in [me.app, friend.app, hub] {
        app.stop_with_wallet().await;
    }
}
