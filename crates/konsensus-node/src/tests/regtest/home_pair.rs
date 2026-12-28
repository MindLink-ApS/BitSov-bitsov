//! Two wallets with the channel partners a `--home` start allows them open a
//! channel only when each names the other in `[[lightning.liquidity.providers]]`.
//! The program itself and its API are not started here. The amounts are those of
//! a first small channel: 50,000 sats, and 26,000 sats on chain at the receiving
//! box for its reserve.
use super::{infra, wait};
use crate::config::LightningConfig;
use crate::PasswordSource;
use konsensus_core::traits::lightning::{LightningError, LightningProvider, PaymentStatus};
use konsensus_lightning::{LdkConfig, LdkProvider};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

const CHANNEL_SATS: u64 = 50_000;
const RECEIVER_ONCHAIN_SATS: u64 = 26_000;

/// The peers a `--home` start allows with this file, whatever it opts out of.
fn home_peers(partner: Option<(&str, &str)>) -> Option<Vec<String>> {
    let mut file = String::from("backend = 'ldk'\nhub_only_channels = false\n[liquidity]\nenabled = false\n");
    if let Some((node_id, address)) = partner {
        file += &format!("[[liquidity.providers]]\nnode_id = '{node_id}'\naddress = '{address}'\n");
    }
    let lightning: LightningConfig = toml::from_str(&file).unwrap();
    crate::channel_peers_for_start(&lightning, PasswordSource::RemoteUnlock)
        .unwrap()
        .allowlist()
}

async fn start(config: &LdkConfig, partner: Option<(&str, &str)>) -> Arc<LdkProvider> {
    let config = LdkConfig { channel_peers: home_peers(partner), ..config.clone() };
    Arc::new(
        LdkProvider::new(config)
            .await
            .unwrap()
            .with_routing_fee_policy(super::three_node::direct_channel_fee_policy()),
    )
}

/// The same box again, with another list of partners.
async fn restart(old: Arc<LdkProvider>, config: &LdkConfig, partner: (&str, &str)) -> Arc<LdkProvider> {
    old.shutdown().await.unwrap();
    drop(old);
    start(config, Some(partner)).await
}

fn mempool(chain: &infra::Chain) -> Vec<String> {
    chain.bitcoin.client.call("getrawmempool", &[]).unwrap()
}

/// What a box can send now, in msat. The partner's reserve is already taken off.
fn can_send(wallet: &LdkProvider) -> u64 {
    wallet.node().list_channels().iter().map(|c| c.next_outbound_htlc_limit_msat).sum()
}

/// Whether the box itself wrote that it refused this peer because it is not named.
fn refused_by_name(dir: &tempfile::TempDir, what: &str, peer: &str) -> bool {
    std::fs::read_to_string(dir.path().join("ldk/ldk_node.log"))
        .unwrap()
        .contains(&format!("HUB_ONLY_WHILE_LOCKABLE: refusing {what} peer {peer}"))
}

async fn pay(from: &LdkProvider, to: &LdkProvider, msat: u64) {
    let invoice = to.create_invoice(msat, "between two boxes", 600).await.unwrap();
    let hash = from.pay_invoice(&invoice.bolt11).await.unwrap_or_else(|e| panic!("{msat} msat: {e}")).payment_hash;
    wait("payment settled", || async {
        from.get_payment_status(&hash).await.unwrap().status == PaymentStatus::Settled
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local Bitcoin Core and electrs; scripts/regress/regtest_e2e.sh"]
async fn real_ldk_regtest_two_home_boxes_open_a_channel_only_when_each_names_the_other() {
    let chain = infra::Chain::start().await;
    let dirs = [(); 2].map(|_| tempfile::tempdir().unwrap());
    let configs = [
        infra::lightning_config(dirs[0].path(), &chain.url),
        infra::lightning_config(dirs[1].path(), &chain.url),
    ];
    let addr = [0, 1].map(|i: usize| configs[i].listening_address.clone().unwrap());

    // 1. Neither names anyone: the opener refuses before it connects.
    let mut a = start(&configs[0], None).await;
    let mut b = start(&configs[1], None).await;
    let id = [a.node().node_id().to_string(), b.node().node_id().to_string()];
    chain.fund(a.node()).await;
    let to_b = b.node().onchain_payment().new_address().unwrap().to_string();
    let amount = RECEIVER_ONCHAIN_SATS as f64 / 100_000_000.0;
    let _: Value = chain.bitcoin.client.call("sendtoaddress", &[json!(to_b), json!(amount)]).unwrap();
    chain.mine(&[a.node(), b.node()], 6).await;
    assert_eq!(b.node().list_balances().total_onchain_balance_sats, RECEIVER_ONCHAIN_SATS);
    let refused: LightningError =
        a.open_channel(&id[1], &addr[1], CHANNEL_SATS, false, None).await.expect_err("nobody is named");
    // The error only says that nothing was sent; the wallet's own log says why.
    assert!(matches!(refused, LightningError::PaymentNotDispatched(_)), "{refused}");
    wait("the opener refused an unnamed partner", || async {
        refused_by_name(&dirs[0], "to open a channel to", &id[1])
    })
    .await;
    assert!(!refused_by_name(&dirs[1], "inbound channel from", &id[0]), "the request never left the opener");
    assert!(a.node().list_channels().is_empty() && mempool(&chain).is_empty());

    // 2. Only the opener names the other: the receiving box refuses, no money moves.
    a = restart(a, &configs[0], (&id[1], &addr[1])).await;
    let one_sided = a.open_channel(&id[1], &addr[1], CHANNEL_SATS, false, None).await;
    println!("one-sided open: {one_sided:?}");
    // The request arrived and was refused for the name: not for the dial or the money.
    wait("the receiving box refused an unnamed opener", || async {
        refused_by_name(&dirs[1], "inbound channel from", &id[0])
    })
    .await;
    wait("the opener dropped it", || async { a.node().list_channels().is_empty() }).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(a.node().list_channels().is_empty() && b.node().list_channels().is_empty());
    assert!(mempool(&chain).is_empty(), "a refused channel sends nothing to the chain");
    println!("HOME PAIR PASS one_sided_refused");

    // 3. Each names the other: the channel opens and pays both ways.
    b = restart(b, &configs[1], (&id[0], &addr[0])).await;
    assert_eq!(b.node().node_id().to_string(), id[1]);
    a.open_channel(&id[1], &addr[1], CHANNEL_SATS, false, None).await.unwrap();
    chain.confirm_channel(a.node(), b.node(), &[]).await;
    for wallet in [&a, &b] {
        wait("money ready", || wallet.money_ready()).await;
    }
    // The receiving box starts with nothing to send. The first 1,000 sats it is
    // paid stay in the channel as its reserve; only what is above can go back.
    assert_eq!(can_send(&b), 0);
    pay(&a, &b, 1_000_000).await;
    wait("the receiving box holds the 1,000 sats", || async {
        b.node().list_balances().total_lightning_balance_sats >= 1_000
    })
    .await;
    assert_eq!(can_send(&b), 0, "the reserve cannot be sent");
    pay(&a, &b, 1_500_000).await;
    wait("the receiving box can send", || async { can_send(&b) >= 500_000 }).await;
    println!("receiver can send {} msat after 2,500 sats; opener {}", can_send(&b), can_send(&a));
    pay(&b, &a, 500_000).await;
    println!("HOME PAIR PASS named_both_ways channel_sats={CHANNEL_SATS}");
}
