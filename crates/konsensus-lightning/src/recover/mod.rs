//! Seed-only owner-console recovery. Backups are immutable public indexes only.
mod journal;
mod wallet;
use crate::move_home::{Plan, Result, Sweep, FINAL_CONFIRMATIONS};
use bitcoin::{FeeRate, OutPoint};
pub use journal::{
    ensure_normal_start, ensure_recovery_root, ensure_verification_store, initialize, status, Job,
    JournalState, Report, Status, Verification,
};
use konsensus_chain::recovery::RecoveryChain;
use konsensus_recovery::{BackupIndex, FoundOutput, RecoveryKeys, RecoveryScript};
use std::borrow::Cow;
pub use wallet::{show_restored_coins, Leaving, Send, TooSmall};

#[derive(Debug)]
pub enum Progress {
    WaitingForHub,
    SweepPreview {
        sweep: Sweep,
        inputs: Vec<FoundOutput>,
    },
    Confirming {
        txid: String,
        confirmations: u32,
    },
    SelfTest,
    Complete,
}

/// Where an approved transaction is now.
enum Settled {
    /// Six confirmations.
    Final,
    Confirming(u32),
    /// Its inputs are gone, and the chain source does not show it.
    Unseen(String),
    /// Not taken by the chain source, for example at a fee too low for now.
    Refused(String),
}

/// Broadcasts exactly this transaction while its inputs are unspent; nothing
/// else ever spends them.
async fn settle(
    chain: &dyn RecoveryChain,
    sweep: &Sweep,
    inputs: &[FoundOutput],
) -> Result<Settled> {
    use konsensus_core::traits::chain::ChainError;
    let tx = sweep.tx()?;
    if chain.recheck(inputs).await? {
        if let Err(error) = chain.broadcast(&tx).await {
            return Ok(Settled::Refused(format!(
                "the approved transaction {} is saved, but the chain source did not take it ({error}). Nothing else was sent. Run the same command again later: it sends the same transaction",
                tx.compute_txid()
            )));
        }
        return Ok(Settled::Confirming(0));
    }
    let current = match chain.transaction(tx.compute_txid()).await {
        Ok(Some(current)) => current,
        Ok(None) => {
            return Ok(Settled::Unseen(
                "approved inputs are spent but sweep is unknown; journal remains open".into(),
            ))
        }
        Err(error @ ChainError::NotAvailable(_)) => return Ok(Settled::Unseen(error.to_string())),
        Err(error) => return Err(error.into()),
    };
    if current.transaction != tx {
        return Err("chain transaction differs from approved sweep".into());
    }
    Ok(if current.confirmations < FINAL_CONFIRMATIONS {
        Settled::Confirming(current.confirmations)
    } else {
        Settled::Final
    })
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
            return Ok(progress);
        }
        let mut targets = self.scan_targets(scripts);
        loop {
            let outputs = chain.scan(&targets).await?;
            if outputs.is_empty() && matches!(&targets, Cow::Owned(_)) {
                // The focused outputs are gone (spent, replaced or reorged): decide
                // on a full scan in this same pass, never on a stale focus.
                targets = Cow::Borrowed(scripts);
                continue;
            }
            self.refocus(&outputs);
            if outputs.iter().any(|o| o.confirmations == 0) {
                return Ok(Progress::WaitingForHub);
            }
            if outputs.is_empty() {
                break;
            }
            if matches!(&targets, Cow::Owned(_)) {
                // Other closes may have confirmed while we polled this focus.
                // Combine them before previewing, even if the focus alone can
                // pay: a small leftover might never fund its own sweep.
                targets = Cow::Borrowed(scripts);
                continue;
            }
            self.authenticate_closes(chain, &outputs).await?;
            let signed = keys.build_sweep(
                &outputs,
                self.plan().address()?.script_pubkey(),
                FeeRate::from_sat_per_vb(self.plan().fee_rate_sat_vb).ok_or("invalid fee rate")?,
            )?;
            let sweep = Sweep {
                transaction: bitcoin::consensus::encode::serialize_hex(&signed.transaction),
                fee_sats: signed.fee.to_sat(),
            };
            sweep.validate(self.plan())?;
            return Ok(Progress::SweepPreview {
                sweep,
                inputs: outputs,
            });
        }
        if self.sweeps().is_empty() && self.funding().is_empty() {
            return Ok(Progress::WaitingForHub);
        }
        if self.confirmed_closes(chain).await?.is_none() {
            return Ok(Progress::WaitingForHub);
        }
        Ok(Progress::SelfTest)
    }

    /// Seed-only recovery scans every derived script until a pass discovers hub
    /// close outputs; later 30-second unconfirmed polls read only those outputs'
    /// scripts. Sweep previews, a vanished focus, and the post-sweep late-close
    /// check require a full scan. A backup index already bounds the
    /// scan to its active channels and is always scanned in full. An empty focus
    /// means a full scan.
    fn scan_targets<'a>(&self, scripts: &'a [RecoveryScript]) -> Cow<'a, [RecoveryScript]> {
        if self.focus.is_empty() {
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
    fn refocus(&mut self, outputs: &[FoundOutput]) {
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
    pub async fn resume_sweeps(&self, chain: &dyn RecoveryChain) -> Result<Option<Progress>> {
        self.check()?;
        // Every saved transaction is rechecked on the current chain after restart.
        for saved in self.sweeps() {
            match settle(chain, &saved.sweep, &saved.inputs).await? {
                Settled::Final => {}
                Settled::Unseen(reason) | Settled::Refused(reason) => return Err(reason.into()),
                Settled::Confirming(confirmations) => {
                    return Ok(Some(Progress::Confirming {
                        txid: saved.sweep.txid()?,
                        confirmations,
                    }))
                }
            }
        }
        Ok(None)
    }

    async fn authenticate_closes(
        &self,
        chain: &dyn RecoveryChain,
        outputs: &[FoundOutput],
    ) -> Result<()> {
        for output in outputs {
            let close = chain
                .transaction(output.outpoint.txid)
                .await?
                .ok_or("closing transaction unavailable")?;
            if close.confirmations == 0
                || close.transaction.output.get(output.outpoint.vout as usize)
                    != Some(&output.txout)
            {
                return Err("closing output is not confirmed/authenticated".into());
            }
            if !self.funding().is_empty()
                && !close
                    .transaction
                    .input
                    .iter()
                    .any(|i| self.funding().contains(&i.previous_output))
            {
                return Err("backup-index output does not spend a known funding outpoint".into());
            }
        }
        Ok(())
    }

    /// Caller must display/confirm this exact transaction through /dev/tty first.
    pub async fn approve(
        &mut self,
        chain: &dyn RecoveryChain,
        sweep: Sweep,
        inputs: Vec<FoundOutput>,
    ) -> Result<()> {
        self.check()?;
        self.check_consent(chain, self.plan(), &sweep, &inputs)
            .await?;
        self.authenticate_closes(chain, &inputs).await?;
        // Persist before the first possible broadcast, including an interrupted command.
        self.save_sweep(sweep, inputs)?;
        // The approved inputs are about to be spent: once the sweep confirms, the
        // next pass scans every script again so late hub closes are not missed.
        self.focus.clear();
        Ok(())
    }

    /// What the owner typed is exactly this transaction: these inputs, all of
    /// their value, one address. No input was ever approved before.
    async fn check_consent(
        &self,
        chain: &dyn RecoveryChain,
        plan: &Plan,
        sweep: &Sweep,
        inputs: &[FoundOutput],
    ) -> Result<()> {
        sweep.validate(plan)?;
        let tx = sweep.tx()?;
        if inputs.iter().any(|input| self.is_approved_input(input)) {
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
        if tx.output[0].value.to_sat().checked_add(sweep.fee_sats) != Some(total) {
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
        let expected: u64 = job
            .sweeps()
            .iter()
            .map(|s| s.sweep.validate(job.plan()))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .sum();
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
