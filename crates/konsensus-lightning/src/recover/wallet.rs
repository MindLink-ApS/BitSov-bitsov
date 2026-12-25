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
/// The same width for the wallet itself on Electrum and Esplora, unless the look
/// at the start needed more: see [`OnchainMoney::addresses`].
pub const RESTORED_WALLET_GAP: usize = FIRST_ADDRESSES as usize;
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
    /// Highest receive and change index among these scripts.
    fn last_used<'a>(
        &self,
        used: impl Iterator<Item = &'a bitcoin::ScriptBuf>,
    ) -> [Option<u32>; 2] {
        let used: std::collections::HashSet<_> = used.collect();
        let mut last = [None, None];
        let positions = self.scripts.iter().enumerate();
        for (position, _) in positions.filter(|(_, s)| used.contains(&s.script_pubkey)) {
            let position = position as u32;
            let last = &mut last[(position / self.count) as usize];
            *last = (*last).max(Some(position % self.count));
        }
        last
    }
    /// What to count as given out: every address with a coin, also a coin that
    /// was spent while Core was read, and a margin after the receive addresses.
    fn given_out<'a>(
        &self,
        used: impl Iterator<Item = &'a bitcoin::ScriptBuf>,
    ) -> [Option<u32>; 2] {
        let [receive, change] = self.last_used(used);
        let next = receive.map_or(0, |index| index + 1);
        [Some(next + SKIPPED_ADDRESSES - 1), change]
    }
    /// Coins in the upper half: there may be more beyond the end.
    fn too_few(&self, last: [Option<u32>; 2]) -> bool {
        self.count < MOST_ADDRESSES && last.iter().flatten().any(|index| *index >= self.count / 2)
    }
    /// Everything in `coins`, less the fee and `kept`, to `to`. No other change.
    fn sign_all(&self, coins: &[FoundOutput], to: &Plan, kept: Option<&TxOut>) -> Result<Sweep> {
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
        tx.output.extend(kept.cloned());
        let total: u64 = coins.iter().map(|coin| coin.txout.value.to_sat()).sum();
        let fee = rate(to)?
            .fee_wu(tx.weight())
            .ok_or("fee calculation overflow")?
            .to_sat();
        let amount = total
            .checked_sub(fee)
            .and_then(|n| n.checked_sub(kept.map_or(0, |kept| kept.value.to_sat())))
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
        journal::leaves(&sweep, to, kept)?;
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
                    println!("The chain source gave no clear answer, perhaps because a block arrived meanwhile. Reading again.");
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
/// Electrum and Esplora wallets read the history of their addresses themselves,
/// for a restored one with a wide gap: see [`RESTORED_WALLET_GAP`].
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
        if !keys.too_few(keys.last_used(found.used.iter())) {
            break found;
        }
        keys = WalletKeys::new(seed, network, keys.count * 2)?;
    };
    for _ in 0..LOOKS {
        let known = keys.given_out(found.used.iter());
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
        let first_new = known[0].map_or(0, |index| index + 1);
        println!("New receive addresses of this box begin at number {first_new}, so that one the old box used and emptied is not given out again. Only an old box that gave out more than {SKIPPED_ADDRESSES} addresses after its last coin can still repeat one.");
        return Ok(sats);
    }
    Err("the wallet did not keep up with the chain; run the same command again".into())
}

/// What these words own on-chain besides channels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OnchainMoney {
    pub coins: usize,
    pub sats: u64,
    /// So many receive and so many change addresses were looked at. A wallet that
    /// goes on past as many unused addresses finds each of these coins, wherever
    /// among them it is.
    pub addresses: usize,
}

/// Looks for that money on any chain source, for the owner to read. Nothing is
/// imported or sent.
pub async fn onchain_money(
    chain: &dyn RecoveryChain,
    seed: &[u8; 64],
    network: Network,
) -> Result<OnchainMoney> {
    let mut keys = WalletKeys::new(seed, network, FIRST_ADDRESSES)?;
    loop {
        let coins = patiently!(chain.scan(&keys.scripts))?;
        if !keys.too_few(keys.last_used(coins.iter().map(|c| &c.txout.script_pubkey))) {
            let sats = coins.iter().map(|c| c.txout.value.to_sat()).sum();
            return Ok(OnchainMoney {
                coins: coins.len(),
                sats,
                addresses: keys.count as usize,
            });
        }
        keys = WalletKeys::new(seed, network, keys.count * 2)?;
    }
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
    /// Its second output, back to this box: see [`Keep`].
    pub kept: Option<TxOut>,
}
impl Send {
    /// What arrives at the owner's address.
    pub fn sats(&self, to: &Plan) -> Result<u64> {
        journal::leaves(&self.sweep, to, self.kept.as_ref())
    }
}
/// So much stays in the wallet of a box that is being emptied, while its Lightning
/// store may have to send a close: that takes a coin of this wallet for the fee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keep {
    pub sats: u64,
    /// Of this box, and known to that store.
    pub address: bitcoin::Address,
}
/// Coins to keep, coins to send, and whether the sats to keep must come back as
/// change. A coin much larger than needed is not held back for this.
fn hold_back(
    coins: Vec<FoundOutput>,
    keep: Option<&Keep>,
) -> (Vec<FoundOutput>, Vec<FoundOutput>, bool) {
    let Some(sats) = keep.map(|keep| keep.sats) else {
        return (vec![], coins, false);
    };
    let value = |coin: &FoundOutput| coin.txout.value.to_sat();
    if coins.iter().map(value).sum::<u64>() <= sats {
        return (coins, vec![], false);
    }
    let fits = |coin: &&FoundOutput| (sats..=sats * 2).contains(&value(coin));
    let best = coins.iter().filter(fits).min_by_key(|coin| value(coin));
    let Some(best) = best.map(|coin| coin.outpoint) else {
        return (vec![], coins, true);
    };
    let (kept, sent) = coins.into_iter().partition(|coin| coin.outpoint == best);
    (kept, sent, false)
}
#[derive(Debug)]
pub enum Leaving {
    /// Something approved is not at six confirmations yet: a send out of the
    /// box, or channel money when nothing else is left. The list says which.
    Waiting,
    /// One transaction for the wallet's coins, one for channel money that a
    /// partner's close left on the scripts of these words. Each needs consent.
    Preview {
        sends: Vec<Send>,
        too_small: TooSmall,
        /// Coins and sats beyond the 1,000 largest: offered after these have arrived.
        later: (usize, u64),
    },
    /// All that is left is not in a block yet.
    Unconfirmed { sats: u64 },
    Empty {
        too_small: TooSmall,
        /// Kept back for the fee of a close: see [`Keep`].
        kept: u64,
    },
}

impl Job {
    /// One step of sending every on-chain coin of these words to `to`, also
    /// closed channel money that no recovery has swept yet. Needs no hub, no
    /// channel partner and no LDK store. Second value: every approved transaction
    /// and where it is. Their coins are never chosen again.
    pub async fn advance_leaving(
        &mut self,
        chain: &dyn RecoveryChain,
        seed: &[u8; 64],
        channel_keys: &RecoveryKeys,
        to: &Plan,
    ) -> Result<(Leaving, Vec<Approved>)> {
        self.check_leaving(to)?;
        let network: Network = to.network.parse()?;
        let approved = self.settle_approved(chain).await?;
        let reason = |a: &Approved| match &a.fate {
            Fate::Unknown(reason) => Some(reason.clone()),
            _ => None,
        };
        let silent: Vec<_> = approved.iter().filter_map(reason).collect();
        if let (Some(first), true) = (silent.first(), silent.len() == approved.len()) {
            return Err(format!("the chain source gave no answer about any approved transaction ({first}). It is not known whether they were sent. Run the same command again: it never sends a second one for the same coins").into());
        }
        let refused = |a: &Approved| a.leaves_box && matches!(a.fate, Fate::Refused(_));
        let done = |a: &&Approved| matches!(a.fate, Fate::Final | Fate::Unseen | Fate::Overtaken);
        let open = |a: &&Approved| !done(a);
        // A sweep of the recovery spends none of these coins and does not hold
        // them back, nor does a send that no source takes. A send that is on its way
        // is followed to its end first.
        if approved
            .iter()
            .filter(open)
            .any(|a| a.leaves_box && !refused(a))
        {
            return Ok((Leaving::Waiting, approved));
        }
        let waits = approved.iter().any(|a| open(&a));
        let mut keys = WalletKeys::new(seed, network, FIRST_ADDRESSES)?;
        let coins = loop {
            let scripts = [&keys.scripts[..], channel_keys.scripts()].concat();
            let coins = patiently!(chain.scan(&scripts))?;
            if !keys.too_few(keys.last_used(coins.iter().map(|c| &c.txout.script_pubkey))) {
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
        // Chosen among all of them, also those that do not fit in this transaction.
        let (wallet, channels): (Vec<_>, Vec<_>) = kept
            .into_iter()
            .partition(|coin| keys.position(coin).is_some());
        let (mut kept, sent, change) = hold_back(wallet, self.keep.as_ref());
        let change = self.keep.as_ref().filter(|_| change).map(|keep| TxOut {
            value: Amount::from_sat(keep.sats),
            script_pubkey: keep.address.script_pubkey(),
        });
        inputs = [sent, channels].concat();
        inputs.sort_by_key(|coin| std::cmp::Reverse(coin.txout.value));
        let rest = inputs.split_off(inputs.len().min(MOST_INPUTS));
        let later = (
            rest.len(),
            rest.iter().map(|coin| coin.txout.value.to_sat()).sum(),
        );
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
                        kept: None,
                    });
                }
                Err(RecoveryError::InsufficientFunds | RecoveryError::DustOutput) => {
                    leave_behind(&channels)
                }
                Err(error) => return Err(error.into()),
            }
        }
        if !wallet.is_empty() {
            match keys.sign_all(&wallet, to, change.as_ref()) {
                Ok(sweep) => sends.push(Send {
                    sweep,
                    inputs: wallet,
                    channel_money: false,
                    kept: change,
                }),
                Err(error) if error.is::<TooLittle>() && change.is_some() => kept = wallet,
                Err(error) if error.is::<TooLittle>() => leave_behind(&wallet),
                Err(error) => return Err(error),
            }
        }
        // The same coins at the rate of this run, where that is more.
        let saved = approved.iter().filter(|a| a.leaves_box).zip(self.leaving());
        for (_, (old, fee, coins, channel_money, kept)) in saved.filter(|(a, _)| refused(a)) {
            if old.address()?.script_pubkey() != to.address()?.script_pubkey() {
                continue;
            }
            let sweep = if channel_money {
                channel_keys
                    .build_sweep(&coins, to.address()?.script_pubkey(), rate(to)?)
                    .map(|signed| Sweep {
                        transaction: bitcoin::consensus::encode::serialize_hex(&signed.transaction),
                        fee_sats: signed.fee.to_sat(),
                    })
                    .map_err(Into::into)
            } else {
                keys.sign_all(&coins, to, kept.as_ref())
            };
            match sweep {
                Ok(sweep) if sweep.fee_sats > fee => sends.push(Send {
                    sweep,
                    inputs: coins,
                    channel_money,
                    kept,
                }),
                Ok(_) => {}
                Err(error) if error.is::<TooLittle>() || costs_more(error.as_ref()) => {}
                Err(error) => return Err(error),
            }
        }
        if !sends.is_empty() {
            return Ok((
                Leaving::Preview {
                    sends,
                    too_small,
                    later,
                },
                approved,
            ));
        }
        let sats = waiting.iter().map(|coin| coin.txout.value.to_sat()).sum();
        Ok((
            if waits {
                Leaving::Waiting
            } else if sats > 0 {
                Leaving::Unconfirmed { sats }
            } else {
                let kept = kept.iter().map(|coin| coin.txout.value.to_sat()).sum();
                Leaving::Empty { too_small, kept }
            },
            approved,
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
        journal::leaves(&send.sweep, to, send.kept.as_ref())?;
        self.check_consent(chain, to, &send.sweep, &send.inputs)
            .await?;
        self.save_leaving(to, send)
    }

    fn check_leaving(&self, to: &Plan) -> Result<()> {
        self.check()?;
        if self.done() {
            return Err("recovery is complete and this box starts normally, perhaps with a new channel. To leave it: run konsensus recover --confirm once more for channels that closed late, then konsensus move-home".into());
        }
        if to.node_id != self.plan().node_id || to.network != self.plan().network {
            return Err("this recovery journal belongs to another node or network".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn an_address_whose_coin_went_during_the_scan_is_not_given_out_again() {
        let keys = WalletKeys::new(&[6; 64], Network::Regtest, 1000).unwrap();
        let receive = |i: usize| &keys.scripts[i].script_pubkey;
        let change = |i: usize| &keys.scripts[1000 + i].script_pubkey;
        // The scan's answer still has the coin at 40; the one at 310 was spent.
        let used = [receive(40), receive(310), change(7)];
        assert_eq!(keys.given_out(used.into_iter()), [Some(510), Some(7)]);
        assert_eq!(keys.given_out([].into_iter()), [Some(199), None]);
    }
}
