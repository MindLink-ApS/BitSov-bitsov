//! The on-chain coins of a restored box, shown in its new wallet.
use super::*;
use bitcoin::{
    bip32::{ChildNumber, Xpriv, Xpub},
    secp256k1::Secp256k1,
    Network,
};
use konsensus_core::traits::chain::ChainError;
use konsensus_recovery::OutputKind;
use std::time::Duration;

/// Receive and change addresses looked at first. Doubled while the upper half
/// of them is in use.
const FIRST_ADDRESSES: u32 = 1000;
const MOST_ADDRESSES: u32 = 16_000;
/// How often a read is repeated when a new block arrived in the middle of it.
const READS: usize = 5;

/// Public scripts of BIP84 account 0 of the wallet seed.
struct WalletKeys {
    count: u32,
    /// `count` receive addresses, then `count` change addresses.
    scripts: Vec<RecoveryScript>,
}
impl WalletKeys {
    fn new(seed: &[u8; 64], network: Network, count: u32) -> Result<Self> {
        let secp = Secp256k1::new();
        let mut master = Xpriv::new_master(network, seed)?;
        let mut account = master.derive_priv(
            &secp,
            &[
                ChildNumber::from_hardened_idx(84)?,
                ChildNumber::from_hardened_idx(u32::from(network != Network::Bitcoin))?,
                ChildNumber::from_hardened_idx(0)?,
            ],
        )?;
        master.private_key.non_secure_erase();
        let public = Xpub::from_priv(&secp, &account);
        account.private_key.non_secure_erase();
        let mut scripts = Vec::with_capacity(count as usize * 2);
        for keychain in 0..2 {
            let parent = public.derive_pub(&secp, &[ChildNumber::from_normal_idx(keychain)?])?;
            for index in 0..count {
                let key = parent.derive_pub(&secp, &[ChildNumber::from_normal_idx(index)?])?;
                scripts.push(RecoveryScript {
                    key_index: scripts.len() as u32,
                    kind: OutputKind::StaticRemoteKey,
                    script_pubkey: bitcoin::Address::p2wpkh(&key.to_pub(), network).script_pubkey(),
                });
            }
        }
        Ok(Self { count, scripts })
    }
    fn position(&self, output: &FoundOutput) -> Option<u32> {
        self.scripts
            .iter()
            .position(|s| s.script_pubkey == output.txout.script_pubkey)
            .map(|p| p as u32)
    }
    /// Highest receive and change index with a coin.
    fn last_used<'a>(&self, coins: impl Iterator<Item = &'a FoundOutput>) -> [Option<u32>; 2] {
        let mut last = [None, None];
        for position in coins.filter_map(|coin| self.position(coin)) {
            let last = &mut last[(position / self.count) as usize];
            *last = (*last).max(Some(position % self.count));
        }
        last
    }
    /// Coins in the upper half: there may be more beyond the end.
    fn too_few(&self, last: [Option<u32>; 2]) -> bool {
        self.count < MOST_ADDRESSES && last.iter().flatten().any(|index| *index >= self.count / 2)
    }
}
/// Core answers for one tip only and refuses when a block arrives while it
/// reads, which on a real network it often does. Ask again a few times.
macro_rules! patiently {
    ($read:expr) => {{
        let mut left = READS;
        loop {
            left -= 1;
            match $read.await {
                Err(ChainError::Backend(_)) if left > 0 => {
                    println!("The chain moved while it was read. Reading again.");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                result => break result,
            }
        }
    }};
}

/// Put every unspent coin of these words into the wallet of a restored box.
///
/// With Bitcoin Core as source a fresh wallet starts at the block of that day
/// and would show 0. Core's list of unspent coins knows no age, so no wallet
/// birthday is needed. Returns what was found; repeating it changes nothing.
/// Electrum and Esplora wallets read their history by address and do not need it.
pub async fn show_restored_coins(
    provider: &crate::LdkProvider,
    core: &konsensus_chain::BitcoindProvider,
    seed: &[u8; 64],
    network: Network,
) -> Result<u64> {
    println!("Looking for on-chain money of these words. Your Bitcoin Core reads its list of all unspent coins, so the age of a coin does not matter. On a real network this usually takes some minutes, on a small computer up to half an hour. Leave this running.");
    let started = std::time::Instant::now();
    for _ in 0..READS {
        let mut keys = WalletKeys::new(seed, network, FIRST_ADDRESSES)?;
        let (found, last) = loop {
            let found = patiently!(core.wallet_coins(&keys.scripts))?;
            let last = keys.last_used(found.coins.iter().map(|coin| &coin.output));
            if !keys.too_few(last) {
                break (found, last);
            }
            keys = WalletKeys::new(seed, network, keys.count * 2)?;
        };
        let coins: Vec<_> = found
            .coins
            .iter()
            .map(|coin| ldk_node::RestoredCoin {
                transaction: coin.transaction.clone(),
                height: coin.height,
                block_hash: coin.block_hash,
                block_time: coin.block_time,
            })
            .collect();
        let tip =
            tokio::task::block_in_place(|| provider.node().import_restored_coins(&coins, last))?;
        if tip > found.height {
            // The wallet went on while Core was reading: it may have passed a
            // coin at an address that it did not watch yet.
            continue;
        }
        let sats = found
            .coins
            .iter()
            .map(|coin| coin.output.txout.value.to_sat())
            .sum();
        match found.coins.iter().map(|coin| coin.height).min() {
            Some(oldest) => println!(
                "Found {sats} sats in {} coin(s), the oldest from block {oldest}, in {} s. This box shows them now.",
                found.coins.len(),
                started.elapsed().as_secs()
            ),
            None => println!(
                "Checked {} receive and {} change addresses in {} s: no on-chain money belongs to these words.",
                keys.count,
                keys.count,
                started.elapsed().as_secs()
            ),
        }
        return Ok(sats);
    }
    Err("new blocks kept arriving while the coins were read; run the same command again".into())
}
