//! Seed-only owner-console recovery. Backups are immutable public indexes only.
mod journal;
mod last_test;
mod wallet;
use crate::move_home::{Plan, Result, Sweep, FINAL_CONFIRMATIONS};
use bitcoin::{FeeRate, OutPoint};
pub use journal::{
    ensure_normal_start, ensure_recovery_root, ensure_verification_store, initialize, status, Job,
    JournalState, Report, Status, Verification,
};
use konsensus_chain::recovery::{ChainTransaction, RecoveryChain};
use konsensus_recovery::{BackupIndex, FoundOutput, RecoveryError, RecoveryKeys, RecoveryScript};
pub use last_test::{LastTest, Store};
use std::borrow::Cow;
pub use wallet::{
    onchain_money, show_restored_coins, Keep, Leaving, OnchainMoney, Send, TooSmall,
    RESTORED_WALLET_GAP,
};

#[derive(Debug)]
pub enum Progress {
    /// None of the scripts holds anything, and nothing was swept before.
    WaitingForHub,
    /// Closes are found that are in no block yet. Nothing else can be done now.
    Unconfirmed {
        sats: u64,
    },
    /// A channel of the backup is still open, or its close has no six confirmations.
    WaitingForBackup,
    /// The only closed channel holds less than it costs to send. Others may come.
    TooSmall {
        sats: u64,
    },
    SweepPreview {
        sweep: Sweep,
        inputs: Vec<FoundOutput>,
    },
    Confirming {
        txid: String,
        confirmations: u32,
    },
    /// Approved and saved, not sent: a close that it spends, `parent`, is in no
    /// block, or was thrown out of one by a reorganisation.
    WaitsFor {
        txid: String,
        parent: String,
    },
    /// Approved and saved, not sent: the chain source did not take it.
    Refused {
        txid: String,
        reason: String,
    },
    SelfTest,
    Complete,
}

/// Where an approved transaction is now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fate {
    /// Six confirmations.
    Final,
    Confirming(u32),
    /// Not sent: a coin it spends, or this transaction that makes it, is in no
    /// block yet, or was thrown out of one by a reorganisation.
    WaitsFor(String),
    /// Not sent: the chain source did not take it, for example at a fee too low
    /// for now. Its coins are untouched.
    Refused(String),
    /// Its coins are spent and the chain source does not show it: it arrived long
    /// ago and was spent on, or another copy of the words spent the coins.
    Unseen,
    /// Another transaction spent one of its coins, so it cannot arrive. Others of its
    /// coins are unspent, or were approved again since: they are offered anew.
    Overtaken,
    /// The chain source gave no answer.
    Unknown(String),
}

fn at_depth(depth: u32) -> Fate {
    match depth {
        FINAL_CONFIRMATIONS.. => Fate::Final,
        depth => Fate::Confirming(depth),
    }
}
fn first_output(tx: &bitcoin::Transaction) -> FoundOutput {
    FoundOutput {
        outpoint: OutPoint::new(tx.compute_txid(), 0),
        txout: tx.output[0].clone(),
        confirmations: 0,
    }
}
/// Broadcasts exactly this transaction while its inputs are unspent; nothing
/// else here ever spends them. `was_final`: it had six confirmations before.
async fn settle(
    chain: &dyn RecoveryChain,
    sweep: &Sweep,
    inputs: &[FoundOutput],
    was_final: bool,
) -> Result<Fate> {
    use konsensus_core::traits::chain::ChainError;
    let tx = sweep.tx()?;
    let own = first_output(&tx);
    let seen = |current: ChainTransaction| -> Result<Fate> {
        match current {
            current if current.transaction != tx => {
                Err("chain transaction differs from approved sweep".into())
            }
            current => Ok(at_depth(current.confirmations)),
        }
    };
    if chain.recheck(inputs).await? {
        let Err(error) = chain.broadcast(&tx).await else {
            return Ok(Fate::Confirming(0));
        };
        // A lost answer, or a source whose list of coins is behind: look for it
        // before it is called not sent.
        return match (chain.transaction_of(&own).await, error) {
            (Ok(Some(current)), _) => seen(current),
            (_, ChainError::Connection(reason)) => Ok(Fate::Unknown(reason)),
            (_, error) => Ok(Fate::Refused(error.to_string())),
        };
    }
    let current = match chain.transaction_of(&own).await {
        Ok(current) => current,
        Err(ChainError::TxNotFound(_)) => None,
        // A pruned Core lists the output without the block that made it. And what
        // had six confirmations once is not in doubt because nobody can look it up.
        Err(error) => {
            if let Ok(Some(depth)) = chain.unspent_depth(&own).await {
                return Ok(at_depth(depth));
            }
            if was_final && !chain.unspent(inputs).await?.contains(&Some(0)) {
                return Ok(Fate::Final);
            }
            return Err(error.into());
        }
    };
    if let Some(current) = current {
        return seen(current);
    }
    let left = chain.unspent(inputs).await?;
    // A coin of it was in a block when it was approved and is not now. Asked first:
    // whatever was final before, a sweep of this coin is not.
    Ok(if left.contains(&Some(0)) {
        let mut parents = inputs.iter().map(|input| input.outpoint.txid.to_string());
        Fate::WaitsFor(parents.next().unwrap_or_default())
    } else if was_final {
        Fate::Final
    } else if left.contains(&None) && left.iter().any(Option::is_some) {
        // If it had arrived, all of them were spent.
        Fate::Overtaken
    } else {
        Fate::Unseen
    })
}

/// As [`settle`], for a transaction that took the place of `replaced`: the same
/// coins at a higher fee, because no source had taken them. One of all of them at
/// most can arrive, and that can still be an older one. The number says which.
async fn settle_versions(
    chain: &dyn RecoveryChain,
    sweep: &Sweep,
    replaced: &[Sweep],
    inputs: &[FoundOutput],
    was_final: bool,
    given_up: bool,
) -> Result<(Option<usize>, Fate)> {
    if given_up {
        // Only looked for, never sent: its coins belong to a later one.
        for (version, tx) in std::iter::once((None, sweep))
            .chain(replaced.iter().enumerate().map(|(i, s)| (Some(i), s)))
        {
            if let Some(depth) = depth_of(chain, &tx.tx()?).await {
                return Ok((version, at_depth(depth)));
            }
        }
        let fate = if was_final {
            Fate::Final
        } else {
            Fate::Overtaken
        };
        return Ok((None, fate));
    }
    let fate = settle(chain, sweep, inputs, was_final).await;
    if !matches!(fate, Ok(Fate::Final | Fate::Confirming(_))) {
        for (version, older) in replaced.iter().enumerate() {
            if let Some(depth) = depth_of(chain, &older.tx()?).await {
                return Ok((Some(version), at_depth(depth)));
            }
        }
    }
    Ok((None, fate?))
}
/// Confirmations of exactly this transaction, if the source shows it.
async fn depth_of(chain: &dyn RecoveryChain, tx: &bitcoin::Transaction) -> Option<u32> {
    let own = first_output(tx);
    match chain.transaction_of(&own).await {
        Ok(Some(found)) if found.transaction == *tx => Some(found.confirmations),
        _ => chain.unspent_depth(&own).await.ok().flatten(),
    }
}

/// A transaction the owner has approved, and where it is now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approved {
    pub txid: String,
    pub sats: u64,
    pub destination: String,
    /// A send out of the box, not a sweep of the recovery.
    pub leaves_box: bool,
    /// What such a send brings back to the box, for the fee of a close.
    pub kept: u64,
    pub fate: Fate,
}

/// Channel money that came after the recovery had gone on.
#[derive(Debug)]
pub enum Late {
    Nothing,
    /// A close that is in no block yet.
    Unconfirmed {
        sats: u64,
    },
    /// Costs more to send than it is worth at the plan's fee rate.
    TooSmall {
        sats: u64,
    },
    Sweep {
        sweep: Sweep,
        inputs: Vec<FoundOutput>,
    },
}

/// Metadata only. A stale snapshot cannot provide a transaction or a signer.
pub fn scripts(keys: &RecoveryKeys, index: Option<&BackupIndex>) -> Vec<RecoveryScript> {
    match index {
        None => keys.scripts().to_vec(),
        Some(index) => {
            let mut scripts: Vec<_> = index
                .channels()
                .iter()
                .filter(|c| !c.archived)
                .map(|c| c.to_remote.clone())
                .collect();
            scripts.sort_by_key(|s| (s.key_index, s.script_pubkey.clone()));
            scripts.dedup();
            scripts
        }
    }
}

/// Reject a copied live store *before* any LDK builder, including preview/resume.
/// The close/sweep phase uses a new private child directory on every invocation.
/// After sweeping, a journal-designated canonical store retains the self-test
/// channel and wallet for normal startup.
pub fn ensure_fresh_root(path: &std::path::Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().ok_or("invalid recovery directory entry")?;
        if name != "INSTANCE"
            && name != "recover.json"
            && !name.starts_with("recover-session-")
            && !name.starts_with(".recover-")
        {
            return Err("recovery requires a fresh data directory; never start or recover in a snapshot/live LDK store".into());
        }
        if entry.file_type()?.is_symlink() {
            return Err("symlink in recovery directory".into());
        }
    }
    Ok(())
}

/// A close can stay in no block for a long time, and other partners close
/// meanwhile: every so many looks at the found scripts alone, all are read.
const NARROW_LOOKS: u32 = 19;

fn costs_more(error: &(dyn std::error::Error + std::marker::Send + Sync + 'static)) -> bool {
    matches!(
        error.downcast_ref(),
        Some(RecoveryError::InsufficientFunds | RecoveryError::DustOutput)
    )
}

impl Job {
    pub async fn advance(
        &mut self,
        chain: &dyn RecoveryChain,
        keys: &RecoveryKeys,
        scripts: &[RecoveryScript],
    ) -> Result<Progress> {
        self.check()?;
        if self.done() {
            return Ok(Progress::Complete);
        }
        if let Some(progress) = self.resume_sweeps(chain).await? {
            if let Some((sweep, inputs)) = self.pay_more(keys, &progress)? {
                return Ok(Progress::SweepPreview { sweep, inputs });
            }
            // It can wait for a long time, perhaps for ever. What other partners
            // have closed is offered meanwhile, as soon as it is in a block.
            if self.look_meanwhile(&progress) {
                if let Late::Sweep { sweep, inputs } =
                    self.late_closes(chain, keys, scripts).await?
                {
                    return Ok(Progress::SweepPreview { sweep, inputs });
                }
            }
            return Ok(progress);
        }
        let mut targets = self.scan_targets(scripts);
        let mut unconfirmed: u64;
        loop {
            let mut outputs = chain.scan(&targets).await?;
            outputs.retain(|output| !self.is_approved_input(output));
            if outputs.is_empty() && matches!(&targets, Cow::Owned(_)) {
                // The focused outputs are gone (spent, replaced or reorged): decide
                // on a full scan in this same pass, never on a stale focus.
                targets = Cow::Borrowed(scripts);
                continue;
            }
            self.refocus(&outputs, matches!(&targets, Cow::Owned(_)));
            let (ready, later): (Vec<_>, Vec<_>) =
                outputs.into_iter().partition(|o| o.confirmations > 0);
            unconfirmed = later.iter().map(|o| o.txout.value.to_sat()).sum();
            if ready.is_empty() {
                break;
            }
            if matches!(&targets, Cow::Owned(_)) {
                // Other closes may have confirmed while we polled this focus.
                // Combine them before previewing, even if the focus alone can
                // pay: a small leftover might never fund its own sweep.
                targets = Cow::Borrowed(scripts);
                continue;
            }
            // What is in no block yet does not hold this back: that can last.
            self.authenticate_closes(chain, &ready).await?;
            match self.sweep_of(keys, &ready) {
                Ok(sweep) => {
                    return Ok(Progress::SweepPreview {
                        sweep,
                        inputs: ready,
                    })
                }
                Err(error) if costs_more(error.as_ref()) => {
                    let nothing_else = self.sweeps().is_empty() && self.funding().is_empty();
                    if nothing_else && unconfirmed == 0 {
                        let sats = ready.iter().map(|o| o.txout.value.to_sat()).sum();
                        return Ok(Progress::TooSmall { sats });
                    }
                    // It must not hold back a recovery that has the rest.
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        if unconfirmed > 0 {
            return Ok(Progress::Unconfirmed { sats: unconfirmed });
        }
        if self.sweeps().is_empty() && self.funding().is_empty() {
            return Ok(Progress::WaitingForHub);
        }
        if self.confirmed_closes(chain).await?.is_none() {
            return Ok(Progress::WaitingForBackup);
        }
        Ok(Progress::SelfTest)
    }

    fn sweep_of(&self, keys: &RecoveryKeys, outputs: &[FoundOutput]) -> Result<Sweep> {
        let signed = keys.build_sweep(
            outputs,
            self.plan().address()?.script_pubkey(),
            FeeRate::from_sat_per_vb(self.plan().fee_rate_sat_vb).ok_or("invalid fee rate")?,
        )?;
        let sweep = Sweep {
            transaction: bitcoin::consensus::encode::serialize_hex(&signed.transaction),
            fee_sats: signed.fee.to_sat(),
        };
        sweep.validate(self.plan())?;
        Ok(sweep)
    }

    /// A partner can close long after the first sweep, also when this recovery is
    /// complete: without a backup nothing says how many channels there were. Looks
    /// once at every script. Needs no LDK store and no hub; `approve` takes the
    /// sweep as before.
    pub async fn late_closes(
        &self,
        chain: &dyn RecoveryChain,
        keys: &RecoveryKeys,
        scripts: &[RecoveryScript],
    ) -> Result<Late> {
        self.check()?;
        let (outputs, waiting): (Vec<_>, Vec<_>) = chain
            .scan(scripts)
            .await?
            .into_iter()
            .filter(|output| !self.is_approved_input(output))
            .partition(|output| output.confirmations > 0);
        let sats = |outputs: &[FoundOutput]| outputs.iter().map(|o| o.txout.value.to_sat()).sum();
        if outputs.is_empty() {
            return Ok(if waiting.is_empty() {
                Late::Nothing
            } else {
                Late::Unconfirmed {
                    sats: sats(&waiting),
                }
            });
        }
        self.authenticate_closes(chain, &outputs).await?;
        match self.sweep_of(keys, &outputs) {
            Ok(sweep) => Ok(Late::Sweep {
                sweep,
                inputs: outputs,
            }),
            Err(error) if costs_more(error.as_ref()) => Ok(Late::TooSmall {
                sats: sats(&outputs),
            }),
            Err(error) => Err(error),
        }
    }

    /// Whether to look for other closes while an approved sweep is not final: at
    /// once if it cannot go out now, and then every so often. A look reads all
    /// scripts, which is thousands of requests on Esplora.
    pub fn look_meanwhile(&mut self, progress: &Progress) -> bool {
        let sent = matches!(progress, Progress::Confirming { .. });
        self.waiting_looks += 1;
        (self.waiting_looks - u32::from(!sent)).is_multiple_of(NARROW_LOOKS + 1)
    }

    /// The refused sweep again: the same coins to the same address, at the fee rate
    /// of this run. `None`: nothing was refused, or that would not pay more.
    pub fn pay_more(
        &self,
        keys: &RecoveryKeys,
        progress: &Progress,
    ) -> Result<Option<(Sweep, Vec<FoundOutput>)>> {
        if !matches!(progress, Progress::Refused { .. }) {
            return Ok(None);
        }
        for saved in self.sweeps() {
            if saved.given_up || !self.refused.contains(&saved.sweep.txid()?) {
                continue;
            }
            match self.sweep_of(keys, &saved.inputs) {
                Ok(sweep) if sweep.fee_sats > saved.sweep.fee_sats => {
                    return Ok(Some((sweep, saved.inputs.clone())))
                }
                Ok(_) => {}
                Err(error) if costs_more(error.as_ref()) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    /// Seed-only recovery scans every derived script until a pass discovers hub
    /// close outputs; later 30-second unconfirmed polls read only those outputs'
    /// scripts. Sweep previews, a vanished focus, and the post-sweep late-close
    /// check require a full scan. A backup index already bounds the
    /// scan to its active channels and is always scanned in full. An empty focus
    /// means a full scan.
    fn scan_targets<'a>(&self, scripts: &'a [RecoveryScript]) -> Cow<'a, [RecoveryScript]> {
        if self.focus.is_empty() || self.narrow_looks >= NARROW_LOOKS {
            return Cow::Borrowed(scripts);
        }
        let narrowed: Vec<_> = scripts
            .iter()
            .filter(|s| self.focus.contains(&s.script_pubkey))
            .cloned()
            .collect();
        if narrowed.is_empty() {
            Cow::Borrowed(scripts)
        } else {
            Cow::Owned(narrowed)
        }
    }

    /// Focus the next pass on the scripts just discovered; nothing found means
    /// the next pass is a full scan again.
    fn refocus(&mut self, outputs: &[FoundOutput], narrow: bool) {
        self.narrow_looks = if narrow { self.narrow_looks + 1 } else { 0 };
        self.focus.clear();
        if !self.funding().is_empty() {
            return;
        }
        for output in outputs {
            if !self.focus.contains(&output.txout.script_pubkey) {
                self.focus.push(output.txout.script_pubkey.clone());
            }
        }
    }

    /// Resume previously authorized sweeps without opening/replacing any LDK
    /// store. Also used during the canonical Lightning verification phase.
    /// `None`: every one of them has six confirmations, or, once the recovery is
    /// complete, the chain source does not show it: see [`Job::unseen`].
    pub async fn resume_sweeps(&mut self, chain: &dyn RecoveryChain) -> Result<Option<Progress>> {
        self.check()?;
        let (mut waits, mut on_its_way) = (None, None);
        self.unseen.clear();
        self.refused.clear();
        let mut overtaken = Vec::new();
        // Every saved transaction is rechecked on the current chain after restart.
        for (i, saved) in self.sweeps().to_vec().iter().enumerate() {
            let (version, fate) = saved.settle(chain).await?;
            let txid = saved.version(version).txid()?;
            overtaken.push(fate == Fate::Overtaken);
            match fate {
                Fate::Overtaken => {}
                Fate::Final => self.mark_final(i, version)?,
                // The others go on meanwhile.
                Fate::WaitsFor(parent) if self.refused.is_empty() => {
                    waits = Some(Progress::WaitsFor { txid, parent })
                }
                Fate::WaitsFor(_) => {}
                // The rest is not held back by a look into the past.
                Fate::Unseen if self.done() => self.unseen.push(txid),
                Fate::Unseen => return Err(format!(
                    "the inputs of the approved sweep {txid} are spent but the chain source does not show it. Recovery stays open. Use an Electrum server or a Bitcoin Core with a transaction index, or send everything out with --send-everything-to ADDRESS"
                )
                .into()),
                Fate::Unknown(reason) => return Err(format!(
                    "the approved sweep {txid} is saved, but the chain source gave no answer about it ({reason}). It is NOT known whether it was sent. Run the same command again: it looks, and never sends a second one"
                )
                .into()),
                Fate::Refused(reason) => {
                    self.refused.push(txid.clone());
                    waits = Some(Progress::Refused { txid, reason });
                }
                Fate::Confirming(confirmations) if on_its_way.is_none() => {
                    on_its_way = Some(Progress::Confirming {
                        txid,
                        confirmations,
                    })
                }
                Fate::Confirming(_) => {}
            }
        }
        self.release(&overtaken, None);
        // One that is refused needs the owner; the others go on by themselves.
        let waits = match waits {
            Some(Progress::Refused { .. }) => waits,
            _ => on_its_way.or(waits),
        };
        if waits.is_none() {
            self.waiting_looks = 0;
        }
        Ok(waits)
    }

    async fn authenticate_closes(
        &self,
        chain: &dyn RecoveryChain,
        outputs: &[FoundOutput],
    ) -> Result<Vec<(OutPoint, bitcoin::Txid)>> {
        let mut closes = Vec::new();
        for output in outputs {
            let close = match chain.transaction_of(output).await {
                // Its block is pruned. Core still lists the output as unspent, and
                // without a backup there is nothing else to compare.
                Err(_)
                    if self.funding().is_empty()
                        && matches!(chain.unspent_depth(output).await, Ok(Some(1..))) =>
                {
                    continue
                }
                close => close?.ok_or("closing transaction unavailable")?,
            };
            if close.confirmations == 0
                || close.transaction.output.get(output.outpoint.vout as usize)
                    != Some(&output.txout)
            {
                return Err("closing output is not confirmed/authenticated".into());
            }
            let funding = close
                .transaction
                .input
                .iter()
                .map(|i| i.previous_output)
                .find(|input| self.funding().contains(input));
            match funding {
                Some(funding) => closes.push((funding, output.outpoint.txid)),
                None if !self.funding().is_empty() => {
                    return Err(
                        "backup-index output does not spend a known funding outpoint".into(),
                    )
                }
                _ => {}
            }
        }
        Ok(closes)
    }

    /// Caller must display/confirm this exact transaction through /dev/tty first.
    pub async fn approve(
        &mut self,
        chain: &dyn RecoveryChain,
        sweep: Sweep,
        inputs: Vec<FoundOutput>,
    ) -> Result<()> {
        self.check()?;
        sweep.validate(self.plan())?;
        self.check_consent(chain, self.plan(), &sweep, &inputs)
            .await?;
        let closes = self.authenticate_closes(chain, &inputs).await?;
        // Persist before the first possible broadcast, including an interrupted command.
        self.save_sweep(sweep, inputs, closes)?;
        // The approved inputs are about to be spent: once the sweep confirms, the
        // next pass scans every script again so late hub closes are not missed.
        self.focus.clear();
        Ok(())
    }

    /// What the owner typed is exactly this transaction: these inputs and all of
    /// their value. The caller has checked where it goes. No input was approved
    /// before, unless this pays more for just the coins of one transaction that the
    /// chain source does not take.
    async fn check_consent(
        &self,
        chain: &dyn RecoveryChain,
        plan: &Plan,
        sweep: &Sweep,
        inputs: &[FoundOutput],
    ) -> Result<()> {
        let tx = sweep.tx()?;
        if inputs.iter().any(|input| self.is_approved_input(input))
            && !self.may_replace(chain, plan, sweep, inputs).await?
        {
            return Err("sweep input already authorized; resume the saved transaction".into());
        }
        if inputs.is_empty()
            || tx.input.len() != inputs.len()
            || tx
                .input
                .iter()
                .zip(inputs)
                .any(|(i, o)| i.previous_output != o.outpoint)
        {
            return Err("sweep inputs differ from preview".into());
        }
        let total = inputs
            .iter()
            .try_fold(0u64, |n, o| n.checked_add(o.txout.value.to_sat()))
            .ok_or("input overflow")?;
        let paid: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        if paid.checked_add(sweep.fee_sats) != Some(total) {
            return Err("sweep fee differs from preview".into());
        }
        if !chain.recheck(inputs).await? {
            return Err("inputs changed during consent; preview again".into());
        }
        Ok(())
    }
}

/// First external BIP84 address, matching the pinned ldk-node/BDK descriptors.
/// No wallet, storage, network, or channel state is opened.
pub fn wallet_address(seed: &[u8; 64], network: bitcoin::Network) -> Result<bitcoin::Address> {
    use bitcoin::bip32::{ChildNumber, Xpriv};
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let mut master = Xpriv::new_master(network, seed)?;
    let mut child = master.derive_priv(
        &secp,
        &[
            ChildNumber::from_hardened_idx(84)?,
            ChildNumber::from_hardened_idx(if network == bitcoin::Network::Bitcoin {
                0
            } else {
                1
            })?,
            ChildNumber::from_hardened_idx(0)?,
            ChildNumber::from_normal_idx(0)?,
            ChildNumber::from_normal_idx(0)?,
        ],
    )?;
    let public = bitcoin::CompressedPublicKey(bitcoin::secp256k1::PublicKey::from_secret_key(
        &secp,
        &child.private_key,
    ));
    master.private_key.non_secure_erase();
    child.private_key.non_secure_erase();
    Ok(bitcoin::Address::p2wpkh(&public, network))
}

/// On-chain continuity test while APIs/liquidity/channel acceptance remain disabled.
/// This deliberately reports only checks actually performed, not Lightning readiness.
pub async fn self_test(
    provider: &crate::LdkProvider,
    job: &Job,
    own_wallet: bool,
) -> Result<String> {
    use konsensus_core::traits::lightning::LightningProvider;
    let node = provider.node();
    tokio::task::block_in_place(|| node.sync_wallets())?;
    if node.node_id().to_string() != job.plan().node_id || !node.list_channels().is_empty() {
        return Err("self-test identity/channel isolation failed".into());
    }
    if !provider.money_ready().await {
        return Err("self-test chain synchronization incomplete".into());
    }
    if own_wallet {
        let expected: u64 = job.swept_sats()?;
        if node.list_balances().total_onchain_balance_sats < expected {
            return Err("self-test recovered wallet balance not yet synchronized".into());
        }
    }
    Ok(format!("identity and empty channel store verified; money_ready=true; own_wallet_balance_verified={own_wallet}; Lightning payment not tested"))
}

impl crate::LdkProvider {
    /// Console recovery's idempotent 1-sat direct-hub test, with zero routing-fee budget.
    pub fn send_recovery_self_test(&self, hub: &str, preimage: [u8; 32]) -> Result<()> {
        use ldk_node::lightning::{
            routing::router::RouteParametersConfig, types::payment::PaymentPreimage,
        };
        self.node().spontaneous_payment().send_with_preimage(
            1000,
            hub.parse()?,
            PaymentPreimage(preimage),
            Some(RouteParametersConfig {
                max_total_routing_fee_msat: Some(0),
                ..Default::default()
            }),
        )?;
        Ok(())
    }
}
