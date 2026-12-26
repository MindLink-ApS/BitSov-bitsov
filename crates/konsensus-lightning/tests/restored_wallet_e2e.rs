//! A box restored from its words on Electrum and on Esplora: its on-chain money
//! is found although many addresses before it were never used.
//!
//! scripts/regress/restored_wallet_e2e.sh runs this with BITCOIND_EXE and
//! ELECTRS_EXE (the Esplora build serves both protocols). No downloads.
#![cfg(feature = "ldk-integration-test")]

use bitcoin::{Amount, Network};
use electrsd::{
    bitcoind::{self, BitcoinD},
    ElectrsD,
};
use konsensus_chain::{ElectrumConfig, ElectrumOperator};
use konsensus_core::traits::lightning::LightningProvider;
use konsensus_lightning::{
    liquidity::{LiquidityConfig, LspConfig},
    move_home::{node_id_from_seed, Plan},
    recover::{initialize, Job, RESTORED_WALLET_GAP},
    LdkConfig, LdkProvider,
};
use std::{path::Path, time::Duration};

/// Never contacted: the recovery only wants one to be named.
const HUB: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn start() -> (BitcoinD, ElectrsD) {
    let mut conf = bitcoind::Conf::default();
    conf.network = "regtest";
    conf.args.push("-rest");
    let core = BitcoinD::with_conf(std::env::var("BITCOIND_EXE").unwrap(), &conf).unwrap();
    let mut conf = electrsd::Conf::default();
    conf.http_enabled = true;
    conf.network = "regtest";
    let electrs = ElectrsD::with_conf(std::env::var("ELECTRS_EXE").unwrap(), &core, &conf).unwrap();
    (core, electrs)
}
async fn mine(core: &BitcoinD, electrs: &ElectrsD, blocks: usize) {
    let address = core.client.new_address().unwrap();
    core.client.generate_to_address(blocks, &address).unwrap();
    let tip = core
        .client
        .get_blockchain_info()
        .unwrap()
        .blocks
        .to_string();
    let url = format!(
        "http://{}/blocks/tip/height",
        electrs.esplora_url.as_ref().unwrap()
    );
    for _ in 0..100 {
        if let Ok(reply) = reqwest::get(&url).await {
            if reply.text().await.unwrap_or_default().trim() == tip {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("electrs did not catch up");
}
fn receive_address(seed: &[u8; 64], index: u32) -> bitcoin::Address {
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let path: bitcoin::bip32::DerivationPath = format!("m/84'/1'/0'/0/{index}").parse().unwrap();
    let key = bitcoin::bip32::Xpriv::new_master(Network::Regtest, seed)
        .unwrap()
        .derive_priv(&secp, &path)
        .unwrap();
    let key = bitcoin::bip32::Xpub::from_priv(&secp, &key).to_pub();
    bitcoin::Address::p2wpkh(&key, Network::Regtest)
}
fn config(storage: &Path, words: &str, esplora: &str, electrum: Option<&str>) -> LdkConfig {
    LdkConfig {
        tower: Default::default(),
        logging: Default::default(),
        electrum: electrum.map(|server| ElectrumConfig {
            server_url: format!("tcp://{server}"),
            operator: ElectrumOperator::Own,
        }),
        bitcoind: None,
        liquidity: LiquidityConfig {
            enabled: true,
            selected_provider: Some(HUB.into()),
            providers: vec![LspConfig {
                trust_no_reserve: false,
                node_id: HUB.into(),
                address: "127.0.0.1:9".into(),
                token: None,
            }],
        },
        lsps2_service: Default::default(),
        channel_peers: None,
        channel_capacity_limits: Default::default(),
        storage_dir: storage.to_path_buf(),
        scb_backup_dir: None,
        scb_rotation_count: 0,
        mnemonic: words.into(),
        passphrase: None,
        network: "regtest".into(),
        esplora_url: esplora.into(),
        esplora_url_fallback: None,
        esplora_sync_intervals: Default::default(),
        credentials_file: None,
        rgs_url: None,
        lsp_node_id: None,
        lsp_address: None,
        lsp_token: None,
        listening_address: None,
        forward_to_private_channels: false,
        our_to_self_delay_blocks: None,
        max_onchain_fee_rate_sat_per_vb: None,
    }
}
fn shown(provider: &LdkProvider) -> u64 {
    tokio::task::block_in_place(|| provider.node().sync_wallets()).unwrap();
    provider.node().list_balances().total_onchain_balance_sats
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_wallet_finds_coins_far_past_unused_addresses() {
    let (core, electrs) = start();
    mine(&core, &electrs, 101).await;
    let esplora = format!("http://{}", electrs.esplora_url.as_ref().unwrap());
    let electrum = electrs.electrum_url.replace("0.0.0.0", "127.0.0.1");
    for (n, index) in [(1u8, 25u32), (2, 400)] {
        let words = bip39::Mnemonic::from_entropy(&[n; 32]).unwrap().to_string();
        let seed = konsensus_lightning::scb_restore::derive_ldk_entropy_seed(&words, None).unwrap();
        core.client
            .send_to_address(&receive_address(&seed, index), Amount::from_sat(70_000))
            .unwrap();
        mine(&core, &electrs, 3).await;
        for (source, server) in [("electrum", Some(electrum.as_str())), ("esplora", None)] {
            let dir = tempfile::tempdir().unwrap();
            // What a box did until now, and still does with words of its own.
            let plain = dir.path().join("plain");
            let provider = LdkProvider::new(config(&plain, &words, &esplora, server))
                .await
                .unwrap();
            assert_eq!(shown(&provider), 0, "{source}: a gap of 20 misses it");
            provider.shutdown().await.unwrap();

            let store = dir.path().join("ldk");
            initialize(&store).unwrap();
            let own = receive_address(&seed, 0).to_string();
            let plan =
                Plan::new(node_id_from_seed(&seed).unwrap(), "regtest", &own, 2, None).unwrap();
            let mut job = Job::load_or_begin(&store, plan, vec![]).unwrap();
            job.begin_verification(HUB.into()).unwrap();
            let id = job.verification().unwrap().store_id.clone();
            for run in 1..=2 {
                let provider = LdkProvider::new_for_recovery_verification(
                    config(&store, &words, &esplora, server),
                    &id,
                    RESTORED_WALLET_GAP,
                )
                .await
                .unwrap();
                assert_eq!(shown(&provider), 70_000, "{source}, run {run}");
                if run == 2 {
                    let first = provider.node().first_onchain_address().unwrap();
                    assert_eq!(first.to_string(), own, "{source}");
                    let next = provider.node().onchain_payment().new_address().unwrap();
                    assert_eq!(next, receive_address(&seed, index + 1), "{source}");
                }
                provider.shutdown().await.unwrap();
            }
            println!("RESTORED WALLET PASS source={source} index={index} sats=70000");
        }
    }
}
