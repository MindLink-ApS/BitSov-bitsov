//! The on-chain coins of a restored box: showing them in its new wallet, and
//! sending all of them to one address without a hub or any channel state.
//!
//! No LDK store is opened to send. The coins are found by their public scripts
//! and signed here, so an old channel state cannot be started on the way.
use super::*;
use bitcoin::{
    absolute,
    bip32::{ChildNumber, DerivationPath, Xpriv, Xpub},
    psbt::Psbt,
    secp256k1::Secp256k1,
    transaction, Amount, Network, Sequence, Transaction, TxIn, TxOut, Weight, Witness,
};
use konsensus_core::traits::chain::ChainError;
use konsensus_recovery::{OutputKind, RecoveryError};
use std::time::Duration;

/// Receive and change addresses looked at first. Doubled while the upper half
/// of them is in use.
const FIRST_ADDRESSES: u32 = 1000;
const MOST_ADDRESSES: u32 = 16_000;
/// More than this in one transaction would not be relayed; the rest follows.
const MOST_INPUTS: usize = 1000;
/// An input with the longest signature: P2WPKH, and an anchor channel's output.
const INPUT_WEIGHT: Weight = Weight::from_wu(277);
/// Receive addresses left out after the highest one with a coin. The list of
/// coins does not show an address that was used and emptied, and the old box may
/// have given out some of those. More than this many cannot be excluded.
const SKIPPED_ADDRESSES: u32 = 200;
/// How often a read is repeated when a new block arrived in the middle of it.
const READS: usize = 5;
/// Looks at the few new blocks while the wallet itself goes on.
const LOOKS: usize = 100;

/// BIP84 account 0 of the wallet seed. No Debug: it holds the account key.
struct WalletKeys {
    account: Xpriv,
    count: u32,
    /// `count` receive addresses, then `count` change addresses.
    scripts: Vec<RecoveryScript>,
}
impl Drop for WalletKeys {
    fn drop(&mut self) {
        self.account.private_key.non_secure_erase();
    }
}
impl WalletKeys {
    fn new(seed: &[u8; 64], network: Network, count: u32) -> Result<Self> {
        let secp = Secp256k1::new();
        let mut master = Xpriv::new_master(network, seed)?;
        let account = master.derive_priv(
            &secp,
            &[
                ChildNumber::from_hardened_idx(84)?,
                ChildNumber::from_hardened_idx(u32::from(network != Network::Bitcoin))?,
                ChildNumber::from_hardened_idx(0)?,
            ],
        )?;
        master.private_key.non_secure_erase();
        let public = Xpub::from_priv(&secp, &account);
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
        Ok(Self {
            account,
            count,
            scripts,
        })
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
    /// Everything in `coins`, less the fee, to `to`. One output, no change.
    fn sign_all(&self, coins: &[FoundOutput], to: &Plan) -> Result<Sweep> {
        let secp = Secp256k1::new();
        let mut tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: coins
                .iter()
                .map(|coin| TxIn {
                    previous_output: coin.outpoint,
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    // The longest it can be, so the fee is never too low.
                    witness: Witness::from_slice(&[vec![0; 72], vec![0; 33]]),
                    ..Default::default()
                })
                .collect(),
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: to.address()?.script_pubkey(),
            }],
        };
        let total: u64 = coins.iter().map(|coin| coin.txout.value.to_sat()).sum();
        let fee = rate(to)?
            .fee_wu(tx.weight())
            .ok_or("fee calculation overflow")?
            .to_sat();
        let amount = total
            .checked_sub(fee)
            .filter(|n| *n >= tx.output[0].script_pubkey.minimal_non_dust().to_sat())
            .ok_or(TooLittle)?;
        tx.output[0].value = Amount::from_sat(amount);
        for input in &mut tx.input {
            input.witness = Witness::new();
        }
        let mut psbt = Psbt::from_unsigned_tx(tx)?;
        let public = Xpub::from_priv(&secp, &self.account);
        for (input, coin) in psbt.inputs.iter_mut().zip(coins) {
            let position = self
                .position(coin)
                .ok_or("coin does not belong to these words")?;
            let path = [
                ChildNumber::from_normal_idx(position / self.count)?,
                ChildNumber::from_normal_idx(position % self.count)?,
            ];
            input.witness_utxo = Some(coin.txout.clone());
            input.bip32_derivation.insert(
                public.derive_pub(&secp, &path)?.public_key,
                (public.fingerprint(), DerivationPath::from(&path[..])),
            );
        }
        if psbt.sign(&self.account, &secp).is_err() {
            return Err("could not sign for these coins".into());
        }
        for input in &mut psbt.inputs {
            let (key, signature) = input.partial_sigs.pop_first().ok_or("signature missing")?;
            input.final_script_witness = Some(Witness::p2wpkh(&signature, &key.inner));
        }
        let sweep = Sweep {
            transaction: bitcoin::consensus::encode::serialize_hex(&psbt.extract_tx()?),
            fee_sats: fee,
        };
        sweep.validate(to)?;
        Ok(sweep)
    }
}
/// The coins together do not pay for their own transaction.
#[derive(Debug, thiserror::Error)]
#[error("too little to send at this fee rate")]
struct TooLittle;

fn rate(plan: &Plan) -> Result<FeeRate> {
    Ok(FeeRate::from_sat_per_vb(plan.fee_rate_sat_vb).ok_or("invalid fee rate")?)
}

/// Electrum answers for one tip only and is refused when a block arrives while
/// it is read. Ask again a few times. Core follows the new blocks by itself.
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
    let mut keys = WalletKeys::new(seed, network, FIRST_ADDRESSES)?;
    let mut found = loop {
        let found = core.wallet_coins(&keys.scripts, None).await?;
        if !keys.too_few(keys.last_used(found.coins.iter().map(|coin| &coin.output))) {
            break found;
        }
        keys = WalletKeys::new(seed, network, keys.count * 2)?;
    };
    let mut first_new = 0;
    for _ in 0..LOOKS {
        let mut known = keys.last_used(found.coins.iter().map(|coin| &coin.output));
        first_new = first_new.max(known[0].map_or(0, |index| index + 1) + SKIPPED_ADDRESSES);
        known[0] = Some(first_new - 1);
        // A coin spent since the last look comes with the spending transaction,
        // or the wallet, which passed that block unaware, would keep the coin.
        let coins: Vec<_> = found
            .coins
            .iter()
            .chain(&found.spent)
            .map(|coin| ldk_node::RestoredCoin {
                transaction: coin.transaction.clone(),
                height: coin.height,
                block_hash: coin.block_hash,
                block_time: coin.block_time,
            })
            .collect();
        let tip =
            tokio::task::block_in_place(|| provider.node().import_restored_coins(&coins, known))?;
        if tip > found.height {
            // The wallet went on meanwhile and passed blocks without watching
            // these addresses. Read just those blocks.
            found = core.wallet_coins(&keys.scripts, Some(found)).await?;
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
        println!("New receive addresses of this box begin at number {first_new}, so that one the old box used and emptied is not given out again. Only an old box that gave out more than {SKIPPED_ADDRESSES} addresses after its last coin can still repeat one.");
        return Ok(sats);
    }
    Err("the wallet did not keep up with the chain; run the same command again".into())
}

/// Coins that cost more to send than they are worth at the chosen fee rate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TooSmall {
    pub coins: usize,
    pub sats: u64,
}
#[derive(Clone, Debug)]
pub struct Send {
    pub sweep: Sweep,
    pub inputs: Vec<FoundOutput>,
    pub channel_money: bool,
}
#[derive(Debug)]
pub enum Leaving {
    /// An approved transaction is on its way and has no six confirmations yet:
    /// a send out of the box, or channel money when nothing else is left.
    Confirming {
        txid: String,
        confirmations: u32,
    },
    /// One transaction for the wallet's coins, one for channel money that a
    /// partner's close left on the scripts of these words. Each needs consent.
    Preview {
        sends: Vec<Send>,
        too_small: TooSmall,
    },
    /// All that is left is not in a block yet.
    Unconfirmed {
        sats: u64,
    },
    Empty {
        too_small: TooSmall,
    },
}

impl Job {
    /// One step of sending every on-chain coin of these words to `to`, also
    /// closed channel money that no recovery has swept yet. Needs no hub, no
    /// channel partner and no LDK store. Second value: approved
    /// transactions that this chain source can no longer show. Their coins are
    /// spent or unconfirmed and are never used again.
    pub async fn advance_leaving(
        &self,
        chain: &dyn RecoveryChain,
        seed: &[u8; 64],
        channel_keys: &RecoveryKeys,
        to: &Plan,
    ) -> Result<(Leaving, Vec<String>)> {
        self.check_leaving(to)?;
        let network: Network = to.network.parse()?;
        let mut unseen = Vec::new();
        // A sweep of channel money by the recovery spends none of these coins. It
        // is sent again if need be, and does not hold them back when its fee is
        // too low now. A send out of the box is finished first.
        let mut channel_money = None;
        let mut on_its_way = None;
        let mut refused = None;
        for (from_channel, sweep, inputs) in self.approved() {
            let confirmations = match settle(chain, sweep, inputs).await? {
                Settled::Final => continue,
                Settled::Unseen(_) => {
                    unseen.push(sweep.txid()?);
                    continue;
                }
                Settled::Refused(_) if from_channel => 0,
                Settled::Refused(reason) => {
                    refused = Some(reason);
                    continue;
                }
                Settled::Confirming(confirmations) => confirmations,
            };
            let step = Leaving::Confirming {
                txid: sweep.txid()?,
                confirmations,
            };
            if from_channel {
                channel_money = Some(step);
            } else {
                on_its_way = on_its_way.or(Some(step));
            }
        }
        if let Some(reason) = refused {
            return Err(reason.into());
        }
        if let Some(step) = on_its_way {
            return Ok((step, unseen));
        }
        let mut keys = WalletKeys::new(seed, network, FIRST_ADDRESSES)?;
        let coins = loop {
            let scripts = [&keys.scripts[..], channel_keys.scripts()].concat();
            let coins = patiently!(chain.scan(&scripts))?;
            if !keys.too_few(keys.last_used(coins.iter())) {
                break coins;
            }
            keys = WalletKeys::new(seed, network, keys.count * 2)?;
        };
        let destination = to.address()?.script_pubkey();
        if keys.scripts.iter().any(|s| s.script_pubkey == destination) {
            return Err("this address belongs to the box you are leaving; give one of your own wallet elsewhere".into());
        }
        let (mut inputs, waiting): (Vec<_>, Vec<_>) = coins
            .into_iter()
            .filter(|coin| !self.is_approved_input(coin))
            .partition(|coin| coin.confirmations > 0);
        let price = rate(to)?
            .fee_wu(INPUT_WEIGHT)
            .ok_or("fee calculation overflow")?;
        let mut too_small = TooSmall::default();
        let mut leave_behind = |coins: &[FoundOutput]| {
            too_small.coins += coins.len();
            too_small.sats += coins.iter().map(|c| c.txout.value.to_sat()).sum::<u64>();
        };
        let (kept, small): (Vec<_>, Vec<_>) = inputs
            .into_iter()
            .partition(|coin| coin.txout.value > price);
        leave_behind(&small);
        inputs = kept;
        inputs.sort_by_key(|coin| std::cmp::Reverse(coin.txout.value));
        inputs.truncate(MOST_INPUTS);
        inputs.sort_by_key(|coin| coin.outpoint);
        let (wallet, channels): (Vec<_>, Vec<_>) = inputs
            .into_iter()
            .partition(|coin| keys.position(coin).is_some());
        let mut sends = Vec::new();
        if !channels.is_empty() {
            match channel_keys.build_sweep(&channels, destination, rate(to)?) {
                Ok(signed) => {
                    let sweep = Sweep {
                        transaction: bitcoin::consensus::encode::serialize_hex(&signed.transaction),
                        fee_sats: signed.fee.to_sat(),
                    };
                    sweep.validate(to)?;
                    sends.push(Send {
                        sweep,
                        inputs: channels,
                        channel_money: true,
                    });
                }
                Err(RecoveryError::InsufficientFunds | RecoveryError::DustOutput) => {
                    leave_behind(&channels)
                }
                Err(error) => return Err(error.into()),
            }
        }
        if !wallet.is_empty() {
            match keys.sign_all(&wallet, to) {
                Ok(sweep) => sends.push(Send {
                    sweep,
                    inputs: wallet,
                    channel_money: false,
                }),
                Err(error) if error.is::<TooLittle>() => leave_behind(&wallet),
                Err(error) => return Err(error),
            }
        }
        if !sends.is_empty() {
            return Ok((Leaving::Preview { sends, too_small }, unseen));
        }
        let sats = waiting.iter().map(|coin| coin.txout.value.to_sat()).sum();
        Ok((
            if let Some(step) = channel_money {
                step
            } else if sats > 0 {
                Leaving::Unconfirmed { sats }
            } else {
                Leaving::Empty { too_small }
            },
            unseen,
        ))
    }

    /// The owner has approved exactly this transaction on the console. It is on
    /// disk when this returns, and is not broadcast before.
    pub async fn approve_leaving(
        &mut self,
        chain: &dyn RecoveryChain,
        to: &Plan,
        send: Send,
    ) -> Result<()> {
        self.check_leaving(to)?;
        self.check_consent(chain, to, &send.sweep, &send.inputs)
            .await?;
        self.save_leaving(to, send)
    }

    fn check_leaving(&self, to: &Plan) -> Result<()> {
        self.check()?;
        if self.done() {
            return Err("recovery is complete and this box starts normally; to leave it, use konsensus move-home".into());
        }
        if to.node_id != self.plan().node_id || to.network != self.plan().network {
            return Err("this recovery journal belongs to another node or network".into());
        }
        Ok(())
    }
}
