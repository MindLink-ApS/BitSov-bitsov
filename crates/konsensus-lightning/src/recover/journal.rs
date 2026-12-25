use super::*;
use konsensus_core::traits::chain::ChainError;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

pub const JOURNAL_FILE: &str = "recover.json";
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub node_id: String,
    pub closing_txids: Vec<String>,
    pub sweep_txids: Vec<String>,
    pub recovered_sats: u64,
    pub self_test: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SavedSweep {
    pub sweep: Sweep,
    pub inputs: Vec<FoundOutput>,
    /// It had six confirmations once. A source without an index stops showing it
    /// when its output is spent on, and that is then no reason for doubt.
    #[serde(default)]
    pub was_final: bool,
    /// Older versions with a lower fee, approved and never taken by a source. They
    /// spend the same coins, so one of all of them at most can arrive.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replaced: Vec<Sweep>,
    /// One of its coins was spent by a stranger, and others were approved again in
    /// another transaction. It is never sent after that.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub given_up: bool,
}
impl SavedSweep {
    pub async fn settle(&self, chain: &dyn RecoveryChain) -> Result<(Option<usize>, Fate)> {
        settle_versions(
            chain,
            &self.sweep,
            &self.replaced,
            &self.inputs,
            self.was_final,
            self.given_up,
        )
        .await
    }
    /// `None`: the newest.
    pub fn version(&self, version: Option<usize>) -> &Sweep {
        version.map_or(&self.sweep, |i| &self.replaced[i])
    }
}
/// The older version that arrived is the one that counts from now on.
fn arrived(sweep: &mut Sweep, replaced: &mut [Sweep], version: Option<usize>) {
    if let Some(i) = version {
        std::mem::swap(sweep, &mut replaced[i]);
    }
}
fn same_coins(a: &[FoundOutput], b: &[FoundOutput]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.outpoint == b.outpoint)
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    plan: Plan,
    funding: Vec<OutPoint>,
    closes: Vec<(OutPoint, bitcoin::Txid)>,
    sweeps: Vec<SavedSweep>,
    report: Option<Report>,
    #[serde(default)]
    verification: Option<Verification>,
    /// On-chain money sent out of a box that will not be used again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    leaving: Vec<SavedLeaving>,
}
impl Recovery {
    /// Before other transactions take these coins: what held them can not arrive any
    /// more, and is not sent again. Two of them would only be in each other's way.
    fn give_up(&mut self, coins: &[FoundOutput]) {
        let taken = |inputs: &[FoundOutput]| {
            let mut inputs = inputs.iter();
            inputs.any(|i| coins.iter().any(|coin| coin.outpoint == i.outpoint))
        };
        for s in &mut self.sweeps {
            s.given_up |= taken(&s.inputs);
        }
        for s in &mut self.leaving {
            s.given_up |= taken(&s.inputs);
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedLeaving {
    to: Plan,
    sweep: Sweep,
    inputs: Vec<FoundOutput>,
    /// From a closed channel, not from the wallet.
    #[serde(default)]
    channel_money: bool,
    /// As in `SavedSweep`.
    #[serde(default)]
    was_final: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    replaced: Vec<Sweep>,
    /// Comes back to this box, to pay the fee of a close that only it can send.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kept: Option<bitcoin::TxOut>,
    /// As in `SavedSweep`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    given_up: bool,
}
impl SavedLeaving {
    fn sats(&self, sweep: &Sweep) -> Result<u64> {
        leaves(sweep, &self.to, self.kept.as_ref())
    }
}
/// What arrives at `to`, and nothing else goes anywhere but back to this box.
pub(super) fn leaves(sweep: &Sweep, to: &Plan, kept: Option<&bitcoin::TxOut>) -> Result<u64> {
    let Some(kept) = kept else {
        return sweep.validate(to);
    };
    let mut outputs = sweep.tx()?.output;
    if outputs.len() != 2
        || outputs.pop().as_ref() != Some(kept)
        || outputs[0].script_pubkey != to.address()?.script_pubkey()
        || outputs[0].value.to_sat() == 0
    {
        return Err("a send must pay only the owner's destination and this box".into());
    }
    Ok(outputs[0].value.to_sat())
}
/// What the owner has approved so far.
pub struct Sent {
    /// Some of it, here or in a sweep of the recovery, was channel money.
    pub channel_money: bool,
    /// Amounts sent out of the box.
    pub sends: Vec<u64>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u32,
    state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<Recovery>,
}

fn read(path: &Path) -> Result<Option<Journal>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() || meta.len() > 16 * 1024 * 1024 {
        return Err("invalid recovery journal file".into());
    }
    let journal: Journal = serde_json::from_slice(&fs::read(path)?)?;
    if journal.version != 1 || !matches!(journal.state.as_str(), "open" | "done") {
        return Err("unsupported recovery journal".into());
    }
    Ok(Some(journal))
}
/// Sanitized diagnostics only: never serialize journal contents or parser/I/O errors.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JournalState {
    Absent,
    Open,
    Done,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Status {
    pub state: JournalState,
}

/// Read the same versioned journal used by the startup fence, without changing it.
/// Completion mirrors that fence, including its legacy `done` skeleton support.
pub fn status(storage: &Path) -> Status {
    let state = match read(&storage.join(JOURNAL_FILE)) {
        Ok(None) => JournalState::Absent,
        Ok(Some(journal)) if journal.state == "open" => JournalState::Open,
        Ok(Some(journal)) if journal.recovery.as_ref().is_none_or(|r| r.report.is_some()) => {
            JournalState::Done
        }
        Ok(Some(_)) | Err(_) => JournalState::Unavailable,
    };
    Status { state }
}

fn persist(path: &Path, state: &Journal) -> Result<()> {
    let parent = path.parent().ok_or("journal has no parent")?;
    let temp = parent.join(format!(".recover-{:016x}", rand::random::<u64>()));
    let result = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&temp)?;
        serde_json::to_writer(&mut f, state)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}
/// Caller holds the process lease. The fence is written before restored state/config.
pub fn initialize(storage: &Path) -> Result<()> {
    ensure_fresh_root(storage)?;
    fs::create_dir_all(storage)?;
    let path = storage.join(JOURNAL_FILE);
    if read(&path)?.is_some() {
        return Err("recovery journal already exists".into());
    }
    persist(
        &path,
        &Journal {
            version: 1,
            state: "open".into(),
            recovery: None,
        },
    )?;
    File::open(storage.parent().ok_or("storage has no parent")?)?.sync_all()?;
    Ok(())
}
pub fn ensure_normal_start(storage: &Path) -> Result<()> {
    if let Some(journal) = read(&storage.join(JOURNAL_FILE))? {
        if journal.state != "done"
            || journal
                .recovery
                .as_ref()
                .is_some_and(|r| r.report.is_none())
        {
            return Err(
                "recover.json is open; resume konsensus recover on the owner console. No hub for the last step? `konsensus recover --confirm --send-everything-to ADDRESS` sends the on-chain money out without one".into(),
            );
        }
    }
    Ok(())
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verification {
    pub store_id: String,
    pub hub: String,
    pub invoice: Option<String>,
    #[serde(default)]
    pub previous_invoices: Vec<String>,
    pub payment_id: Option<String>,
    #[serde(default)]
    pub payment_attempt: u32,
}

/// Accept only the brand-new canonical store designated by this recovery job.
/// A full pre-loss snapshot contains neither this random marker nor its journal.
pub fn ensure_recovery_root(storage: &Path) -> Result<()> {
    if let Some(journal) = read(&storage.join(JOURNAL_FILE))? {
        if let Some(verification) = journal.recovery.and_then(|r| r.verification) {
            return ensure_verification_store(storage, &verification.store_id);
        }
    }
    ensure_fresh_root(storage)
}
pub fn ensure_verification_store(storage: &Path, store_id: &str) -> Result<()> {
    let marker = storage.join("RECOVERY_STORE");
    if marker.exists() {
        if !fs::symlink_metadata(&marker)?.is_file() || fs::read_to_string(marker)? != store_id {
            return Err("recovery verification store marker mismatch".into());
        }
        let db = storage.join("ldk_node_data.sqlite");
        if db.exists() && !fs::symlink_metadata(db)?.is_file() {
            return Err("recovery verification database is not a regular file".into());
        }
        Ok(())
    } else {
        // Crash after journaling verification, before creating its store marker.
        ensure_fresh_root(storage)
    }
}

pub struct Job {
    path: PathBuf,
    journal: Journal,
    poisoned: bool,
    /// In-memory only: scripts the next seed-only pass polls instead of every
    /// derived script. Empty means a full scan; see `Job::advance`.
    pub(super) focus: Vec<bitcoin::ScriptBuf>,
    /// How many looks in a row read only the focus.
    pub(super) narrow_looks: u32,
    /// How many looks in a row found an approved sweep that is not final.
    pub(super) waiting_looks: u32,
    pub(super) unseen: Vec<String>,
    /// Txids of every sweep that the source did not take at the last look.
    pub(super) refused: Vec<String>,
    /// Txids of [`Fate::Overtaken`], as last looked at, and coins that only those held.
    overtaken: Vec<String>,
    freed: std::collections::HashSet<OutPoint>,
    pub(super) keep: Option<Keep>,
    pub(super) store: Option<Store>,
    /// Coins of sends that the source did not take at the last look.
    not_taken: std::collections::HashSet<OutPoint>,
}
impl Job {
    pub fn load_or_begin(storage: &Path, plan: Plan, funding: Vec<OutPoint>) -> Result<Self> {
        ensure_recovery_root(storage)?;
        let path = storage.join(JOURNAL_FILE);
        let mut journal = read(&path)?.ok_or("restore the seed into a fresh directory first")?;
        if let Some(r) = &mut journal.recovery {
            // For sweeps that are not approved yet. Approved ones are sent as they are.
            r.plan.fee_rate_sat_vb = plan.fee_rate_sat_vb;
            if r.plan != plan || r.funding != funding {
                return Err(format!(
                    "recovery plan changed; use the original node/network/destination/backup. It was begun with --destination {}",
                    r.plan.destination
                )
                .into());
            }
            for s in &r.sweeps {
                for sweep in s.replaced.iter().chain([&s.sweep]) {
                    sweep.validate(&plan)?;
                }
            }
            for s in &r.leaving {
                for sweep in s.replaced.iter().chain([&s.sweep]) {
                    s.sats(sweep)?;
                }
            }
            // The end of a recovery looked at each of these, also in a release that
            // did not write it here.
            if let Some(report) = &r.report {
                for s in &mut r.sweeps {
                    s.was_final |= report.sweep_txids.contains(&s.sweep.txid()?);
                }
            }
        } else {
            if journal.state != "open" {
                return Err("recovery already done".into());
            }
            journal.recovery = Some(Recovery {
                plan,
                funding,
                closes: vec![],
                sweeps: vec![],
                report: None,
                verification: None,
                leaving: vec![],
            });
        }
        persist(&path, &journal)?;
        Ok(Self {
            path,
            journal,
            poisoned: false,
            focus: Vec::new(),
            narrow_looks: 0,
            waiting_looks: 0,
            unseen: Vec::new(),
            refused: Vec::new(),
            overtaken: Vec::new(),
            freed: Default::default(),
            keep: None,
            store: None,
            not_taken: Default::default(),
        })
    }
    /// A recovery that was begun before, under the plan it was begun with.
    pub fn resume(storage: &Path) -> Result<Option<Self>> {
        let Some(recovery) = read(&storage.join(JOURNAL_FILE))?.and_then(|j| j.recovery) else {
            return Ok(None);
        };
        Self::load_or_begin(storage, recovery.plan, recovery.funding).map(Some)
    }
    /// Send every approved transaction that is not out yet, and say of each where
    /// it is. One that fails does not keep the others.
    pub async fn settle_approved(&mut self, chain: &dyn RecoveryChain) -> Result<Vec<Approved>> {
        self.check()?;
        let r = self.recovery().clone();
        let sweeps = r.sweeps.iter().map(|s| {
            (
                false,
                &r.plan,
                &s.sweep,
                &s.replaced,
                &s.inputs,
                s.was_final,
                s.given_up,
                None,
            )
        });
        let sends = r.leaving.iter().map(|s| {
            (
                true,
                &s.to,
                &s.sweep,
                &s.replaced,
                &s.inputs,
                s.was_final,
                s.given_up,
                s.kept.as_ref(),
            )
        });
        let mut approved: Vec<Approved> = Vec::new();
        let mut versions = Vec::new();
        for (leaves_box, plan, sweep, replaced, inputs, was_final, given_up, kept) in
            sweeps.chain(sends)
        {
            // Channel money swept to this box can be the coin of a later send.
            let parent = inputs
                .iter()
                .map(|i| i.outpoint.txid.to_string())
                .find(|id| {
                    approved.iter().any(|a| {
                        a.txid == *id
                            && !matches!(
                                a.fate,
                                Fate::Final
                                    | Fate::Unseen
                                    | Fate::Overtaken
                                    | Fate::Confirming(1..)
                            )
                    })
                });
            let settled =
                settle_versions(chain, sweep, replaced, inputs, was_final, given_up).await;
            let (version, fate) = match settled {
                Ok((None, Fate::Unseen)) => (None, parent.map_or(Fate::Unseen, Fate::WaitsFor)),
                Ok(settled) => settled,
                Err(error) => (None, Fate::Unknown(error.to_string())),
            };
            let sweep = version.map_or(sweep, |i| &replaced[i]);
            versions.push(version);
            approved.push(Approved {
                txid: sweep.txid()?,
                sats: leaves(sweep, plan, kept)?,
                destination: plan.destination.clone(),
                leaves_box,
                fate,
            });
        }
        let last = |i: usize| approved[i].fate == Fate::Final;
        let mut next = self.journal.clone();
        let saved = next.recovery.as_mut().ok_or("missing recovery")?;
        let sweeps = saved
            .sweeps
            .iter_mut()
            .map(|s| (&mut s.was_final, &mut s.sweep, &mut s.replaced));
        let sends = saved
            .leaving
            .iter_mut()
            .map(|s| (&mut s.was_final, &mut s.sweep, &mut s.replaced));
        let mut changed = false;
        for (i, (flag, sweep, replaced)) in sweeps.chain(sends).enumerate() {
            if last(i) {
                changed |= !*flag || versions[i].is_some();
                *flag = true;
                arrived(sweep, replaced, versions[i]);
            }
        }
        if changed {
            self.save(next)?;
        }
        let entries = r.sweeps.iter().map(|s| &s.inputs);
        let entries = entries.chain(r.leaving.iter().map(|s| &s.inputs));
        self.not_taken = entries
            .zip(&approved)
            .filter(|(_, a)| matches!(a.fate, Fate::Refused(_)))
            .flat_map(|(inputs, _)| inputs.iter().map(|input| input.outpoint))
            .collect();
        let overtaken: Vec<_> = approved.iter().map(|a| a.fate == Fate::Overtaken).collect();
        let (sweeps, leaving) = overtaken.split_at(r.sweeps.len());
        self.release(sweeps, Some(leaving));
        Ok(approved)
    }
    /// Which coins may be offered again. `leaving`: `None` if only the sweeps were
    /// looked at; then what the other sends hold stays held.
    pub(super) fn release(&mut self, sweeps: &[bool], leaving: Option<&[bool]>) {
        let r = self.recovery();
        let mut held = std::collections::HashSet::new();
        let mut freed = std::collections::HashSet::new();
        let mut overtaken = Vec::new();
        let all_held = vec![false; r.leaving.len()];
        let sends = leaving.unwrap_or(&all_held);
        let entries = r.sweeps.iter().map(|s| (&s.sweep, &s.inputs)).zip(sweeps);
        let others = r.leaving.iter().map(|s| (&s.sweep, &s.inputs)).zip(sends);
        for ((sweep, inputs), gone) in entries.chain(others) {
            let coins = inputs.iter().map(|input| input.outpoint);
            if *gone {
                freed.extend(coins);
                overtaken.extend(sweep.txid());
            } else {
                held.extend(coins);
            }
        }
        freed.retain(|coin| !held.contains(coin));
        self.freed = freed;
        self.overtaken = overtaken;
    }
    /// Approved transactions that cannot arrive any more, as last looked at.
    pub fn overtaken(&self) -> &[String] {
        &self.overtaken
    }
    /// Coins that belong to an approved transaction: the store of the last test leaves
    /// them alone. Not those of a send that no source took at the last look: a close of
    /// that store, which cannot wait, may need one. See [`Job::taken_by_store`].
    pub fn promised(&self) -> Vec<OutPoint> {
        let r = self.recovery();
        let sweeps = r.sweeps.iter().flat_map(|s| &s.inputs);
        let inputs = sweeps.chain(r.leaving.iter().flat_map(|s| &s.inputs));
        let mut coins: Vec<_> = inputs.map(|input| input.outpoint).collect();
        coins.sort_unstable();
        coins.dedup();
        coins.retain(|coin| !self.freed.contains(coin) && !self.not_taken.contains(coin));
        coins
    }
    /// Coins of every approved transaction, also those that are free again.
    pub fn approved_coins(&self) -> Vec<OutPoint> {
        let r = self.recovery();
        let sweeps = r.sweeps.iter().flat_map(|s| &s.inputs);
        let inputs = sweeps.chain(r.leaving.iter().flat_map(|s| &s.inputs));
        inputs.map(|input| input.outpoint).collect()
    }
    /// So much stays in the box when its money is sent out, until this is called
    /// with `None`: see [`Keep`].
    pub fn keep_for_close(&mut self, keep: Option<Keep>) {
        self.keep = keep;
    }
    /// What the store of the last test does by itself: see [`Store`]. Again after each
    /// time that it ran.
    pub fn know_store(&mut self, store: Option<Store>) {
        self.store = store;
    }
    /// `spends`: coins, and the transaction with which the last test's own store spent
    /// each. An approved transaction that needs one of them is not sent any more, and
    /// what is left of its money is offered again.
    pub fn taken_by_store(&mut self, spends: &[(OutPoint, bitcoin::Txid)]) -> Result<()> {
        let lost = |sweep: &Sweep, replaced: &[Sweep], inputs: &[FoundOutput]| -> Result<bool> {
            let versions = replaced.iter().chain([sweep]).map(Sweep::txid);
            let own = versions.collect::<Result<Vec<_>>>()?;
            Ok(spends.iter().any(|(coin, by)| {
                inputs.iter().any(|input| input.outpoint == *coin) && !own.contains(&by.to_string())
            }))
        };
        let mut next = self.journal.clone();
        let r = next.recovery.as_mut().ok_or("missing recovery")?;
        let mut changed = false;
        for s in &mut r.sweeps {
            if !s.was_final && !s.given_up && lost(&s.sweep, &s.replaced, &s.inputs)? {
                (s.given_up, changed) = (true, true);
            }
        }
        for s in &mut r.leaving {
            if !s.was_final && !s.given_up && lost(&s.sweep, &s.replaced, &s.inputs)? {
                (s.given_up, changed) = (true, true);
            }
        }
        if changed {
            self.save(next)?;
        }
        Ok(())
    }
    /// Six confirmations of this one sweep have just been seen.
    pub(super) fn mark_final(&mut self, sweep: usize, version: Option<usize>) -> Result<()> {
        if self.sweeps()[sweep].was_final && version.is_none() {
            return Ok(());
        }
        let mut next = self.journal.clone();
        let r = next.recovery.as_mut().ok_or("missing recovery")?;
        let saved = &mut r.sweeps[sweep];
        saved.was_final = true;
        arrived(&mut saved.sweep, &mut saved.replaced, version);
        self.save(next)
    }
    /// The approved transaction that spends exactly these coins, with its plan and
    /// its older versions.
    fn spends(&self, inputs: &[FoundOutput]) -> Option<(&Plan, &Sweep, &[Sweep], bool)> {
        let r = self.recovery();
        let sweeps = r.sweeps.iter();
        let mut sweeps = sweeps.filter(|s| !s.given_up && same_coins(&s.inputs, inputs));
        let sends = r.leaving.iter();
        let mut sends = sends.filter(|s| !s.given_up && same_coins(&s.inputs, inputs));
        let sweep = sweeps.next();
        sweep
            .map(|s| (&r.plan, &s.sweep, &s.replaced[..], s.was_final))
            .or_else(|| {
                let s = sends.next()?;
                Some((&s.to, &s.sweep, &s.replaced[..], s.was_final))
            })
    }
    /// What a preview of these coins would take the place of.
    pub fn instead_of(&self, inputs: &[FoundOutput]) -> Result<Option<String>> {
        self.spends(inputs)
            .map(|(_, sweep, _, _)| sweep.txid())
            .transpose()
    }
    /// Only while the source refuses all versions so far, for a higher fee, and to
    /// the same address.
    pub(super) async fn may_replace(
        &self,
        chain: &dyn RecoveryChain,
        plan: &Plan,
        sweep: &Sweep,
        inputs: &[FoundOutput],
    ) -> Result<bool> {
        let Some((to, old, replaced, was_final)) = self.spends(inputs) else {
            return Ok(false);
        };
        let script = |plan: &Plan| plan.address().map(|a| a.script_pubkey());
        if script(to)? != script(plan)? || sweep.fee_sats <= old.fee_sats {
            return Ok(false);
        }
        let settled = settle_versions(chain, old, replaced, inputs, was_final, false).await?;
        Ok(matches!(settled, (None, Fate::Refused(_))))
    }
    /// After [`Job::resume_sweeps`] on a completed recovery: sweeps whose coins are
    /// spent and that the chain source does not show. They arrived long ago and were
    /// spent on, or another copy of the words spent the coins.
    pub fn unseen(&self) -> &[String] {
        &self.unseen
    }
    /// Without a backup index nobody can say how many channels there were.
    pub fn knows_all_channels(&self) -> bool {
        !self.funding().is_empty()
    }
    /// Sends out of the box, in the order of [`Job::settle_approved`]: where each
    /// goes, its fee, its coins, and whether they are channel money.
    #[allow(clippy::type_complexity)]
    pub(super) fn leaving(
        &self,
    ) -> Vec<(Plan, u64, Vec<FoundOutput>, bool, Option<bitcoin::TxOut>)> {
        let saved = self.recovery().leaving.iter();
        saved
            .map(|s| {
                (
                    s.to.clone(),
                    s.sweep.fee_sats,
                    s.inputs.clone(),
                    s.channel_money,
                    s.kept.clone(),
                )
            })
            .collect()
    }
    /// Addresses of this wallet where money is, or will be, that this box has sent there
    /// or has promised. The look for coins must reach them, however far out they are.
    pub(super) fn own_scripts(&self) -> Vec<bitcoin::ScriptBuf> {
        let leaving = &self.recovery().leaving;
        let kept = leaving.iter().filter_map(|s| s.kept.as_ref());
        let open = leaving.iter().filter(|s| !s.was_final && !s.channel_money);
        let promised = open.flat_map(|s| &s.inputs).map(|input| &input.txout);
        let keep = self.keep.iter().map(|keep| keep.address.script_pubkey());
        let known = kept.chain(promised).map(|out| out.script_pubkey.clone());
        known.chain(keep).collect()
    }
    /// Sats in sends that no source took at the last look, for a close that needs them.
    pub(super) fn not_taken_sats(&self, but: &[Send]) -> u64 {
        let leaving = self.recovery().leaving.iter().filter(|s| !s.channel_money);
        let offered = |coin: &OutPoint| {
            let mut inputs = but.iter().flat_map(|send| &send.inputs);
            inputs.any(|input| input.outpoint == *coin)
        };
        let coins = leaving.flat_map(|s| &s.inputs);
        coins
            .filter(|c| self.not_taken.contains(&c.outpoint) && !offered(&c.outpoint))
            .map(|c| c.txout.value.to_sat())
            .sum()
    }
    pub(super) fn is_approved_input(&self, coin: &FoundOutput) -> bool {
        let r = self.recovery();
        !self.freed.contains(&coin.outpoint)
            && r.sweeps
                .iter()
                .flat_map(|s| &s.inputs)
                .chain(r.leaving.iter().flat_map(|s| &s.inputs))
                .any(|input| input.outpoint == coin.outpoint)
    }
    pub(super) fn save_leaving(&mut self, to: &Plan, send: Send) -> Result<()> {
        let mut next = self.journal.clone();
        let r = next.recovery.as_mut().ok_or("missing recovery")?;
        let script = to.address()?.script_pubkey();
        let same = |s: &&mut SavedLeaving| {
            !s.given_up
                && same_coins(&s.inputs, &send.inputs)
                && s.kept == send.kept
                && s.to.address().is_ok_and(|a| a.script_pubkey() == script)
        };
        if let Some(saved) = r.leaving.iter_mut().find(same) {
            let old = std::mem::replace(&mut saved.sweep, send.sweep);
            saved.replaced.push(old);
            return self.save(next);
        }
        r.give_up(&send.inputs);
        r.leaving.push(SavedLeaving {
            to: to.clone(),
            sweep: send.sweep,
            inputs: send.inputs,
            channel_money: send.channel_money,
            was_final: false,
            replaced: vec![],
            kept: send.kept,
            given_up: false,
        });
        self.save(next)
    }
    /// Channel money in the approved sweeps, less their fees.
    pub fn swept_sats(&self) -> Result<u64> {
        let mut sats = 0;
        for s in self.sweeps() {
            if !self.overtaken.contains(&s.sweep.txid()?) {
                sats += s.sweep.validate(self.plan())?;
            }
        }
        Ok(sats)
    }
    pub fn sent(&self) -> Result<Sent> {
        let r = self.recovery();
        Ok(Sent {
            channel_money: !r.sweeps.is_empty() || r.leaving.iter().any(|s| s.channel_money),
            sends: r
                .leaving
                .iter()
                .map(|s| s.sats(&s.sweep))
                .collect::<Result<_>>()?,
        })
    }
    /// Money was sent out of the box: it is not put back into use.
    pub fn leaves_box(&self) -> bool {
        !self.recovery().leaving.is_empty()
    }
    pub fn verification(&self) -> Option<&Verification> {
        self.recovery().verification.as_ref()
    }
    pub fn begin_verification(&mut self, hub: String) -> Result<()> {
        if self.leaves_box() {
            return Err("this box is being emptied and is not put back into use; go on with --send-everything-to. A new box needs new words: `konsensus init` in a new directory".into());
        }
        if let Some(v) = self.verification() {
            if v.hub != hub {
                return Err("verification hub changed".into());
            }
        } else {
            ensure_fresh_root(self.path.parent().ok_or("journal has no parent")?)?;
            let mut next = self.journal.clone();
            next.recovery
                .as_mut()
                .ok_or("missing recovery")?
                .verification = Some(Verification {
                store_id: hex::encode(rand::random::<[u8; 32]>()),
                hub,
                invoice: None,
                previous_invoices: vec![],
                payment_id: None,
                payment_attempt: 0,
            });
            self.save(next)?;
        }
        let storage = self.path.parent().ok_or("journal has no parent")?;
        let id = &self.verification().ok_or("missing verification")?.store_id;
        ensure_verification_store(storage, id)?;
        let marker = storage.join("RECOVERY_STORE");
        if !marker.exists() {
            let mut options = OpenOptions::new();
            options.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let temporary = storage.join(format!(".recover-store-{:016x}", rand::random::<u64>()));
            let mut file = options.open(&temporary)?;
            file.write_all(id.as_bytes())?;
            file.sync_all()?;
            fs::rename(&temporary, &marker)?;
        }
        File::open(&marker)?.sync_all()?;
        File::open(storage)?.sync_all()?;
        Ok(())
    }
    pub fn save_verification(&mut self, verification: Verification) -> Result<()> {
        let current = self.verification().ok_or("verification not begun")?;
        if current.store_id != verification.store_id || current.hub != verification.hub {
            return Err("verification identity changed".into());
        }
        let mut next = self.journal.clone();
        next.recovery
            .as_mut()
            .ok_or("missing recovery")?
            .verification = Some(verification);
        self.save(next)
    }
    fn recovery(&self) -> &Recovery {
        self.journal
            .recovery
            .as_ref()
            .expect("constructed recovery")
    }
    pub fn plan(&self) -> &Plan {
        &self.recovery().plan
    }
    pub fn done(&self) -> bool {
        self.journal.state == "done"
    }
    pub(super) fn sweeps(&self) -> &[SavedSweep] {
        &self.recovery().sweeps
    }
    pub(super) fn funding(&self) -> &[OutPoint] {
        &self.recovery().funding
    }
    pub(super) fn check(&self) -> Result<()> {
        if self.poisoned {
            Err("journal write failed; restart recovery".into())
        } else {
            Ok(())
        }
    }
    fn save(&mut self, next: Journal) -> Result<()> {
        self.check()?;
        self.poisoned = true;
        persist(&self.path, &next)?;
        self.journal = next;
        self.poisoned = false;
        Ok(())
    }
    /// `closes`: which channel of the backup each close belongs to. Kept now,
    /// because a source without an index cannot find it any more once swept.
    pub(super) fn save_sweep(
        &mut self,
        sweep: Sweep,
        inputs: Vec<FoundOutput>,
        closes: Vec<(OutPoint, bitcoin::Txid)>,
    ) -> Result<()> {
        let mut next = self.journal.clone();
        let r = next.recovery.as_mut().ok_or("missing recovery")?;
        for close in closes {
            if !r.closes.iter().any(|(funding, _)| *funding == close.0) {
                r.closes.push(close);
            }
        }
        let mut saved = r.sweeps.iter_mut();
        if let Some(saved) = saved.find(|s| !s.given_up && same_coins(&s.inputs, &inputs)) {
            let old = std::mem::replace(&mut saved.sweep, sweep);
            saved.replaced.push(old);
            return self.save(next);
        }
        r.give_up(&inputs);
        r.sweeps.push(SavedSweep {
            sweep,
            inputs,
            was_final: false,
            replaced: vec![],
            given_up: false,
        });
        self.save(next)
    }
    /// Keep authenticated close identifiers across long pauses, including zero-value
    /// channels, but recheck their actual funding inputs and depth on every use.
    pub(super) async fn confirmed_closes(
        &mut self,
        chain: &dyn RecoveryChain,
    ) -> Result<Option<Vec<bitcoin::Txid>>> {
        let mut ids = Vec::new();
        for funding in self.funding().to_vec() {
            let saved = self
                .recovery()
                .closes
                .iter()
                .find(|(o, _)| *o == funding)
                .map(|(_, id)| *id);
            let close = match saved {
                // Not in the last blocks any more. It was seen in a block, and our
                // sweep of it has six confirmations, or it had six itself when it
                // was saved: then it is deeper now, not gone.
                Some(id) => match chain.transaction(id).await {
                    Err(ChainError::TxNotFound(_)) if self.is_buried(id) => {
                        ids.push(id);
                        continue;
                    }
                    close => close?,
                },
                None => chain.funding_spend(funding).await?,
            };
            let Some(close) = close else {
                return Ok(None);
            };
            if !close
                .transaction
                .input
                .iter()
                .any(|i| i.previous_output == funding)
            {
                return Err(
                    "closing transaction does not spend the indexed funding outpoint".into(),
                );
            }
            if close.confirmations < FINAL_CONFIRMATIONS {
                return Ok(None);
            }
            let id = close.transaction.compute_txid();
            if saved.is_some_and(|saved| saved != id) {
                return Err("closing transaction identity changed".into());
            }
            if saved.is_none() {
                let mut next = self.journal.clone();
                next.recovery
                    .as_mut()
                    .ok_or("missing recovery")?
                    .closes
                    .push((funding, id));
                self.save(next)?;
            }
            ids.push(id);
        }
        Ok(Some(ids))
    }
    fn is_buried(&self, close: bitcoin::Txid) -> bool {
        let sweeps = self.sweeps().iter();
        let spends = |s: &&SavedSweep| s.inputs.iter().any(|i| i.outpoint.txid == close);
        let mut sweeps = sweeps.filter(spends).peekable();
        sweeps.peek().is_none() || sweeps.any(|sweep| sweep.was_final)
    }
    /// Recheck all six-confirmation receipts after the self-test, before unlocking start.
    pub async fn finish(&mut self, chain: &dyn RecoveryChain, self_test: String) -> Result<Report> {
        self.check()?;
        if (self.sweeps().is_empty() && self.funding().is_empty()) || self_test.is_empty() {
            return Err("recovery/self-test incomplete".into());
        }
        let mut report = Report {
            node_id: self.plan().node_id.clone(),
            closing_txids: vec![],
            sweep_txids: vec![],
            recovered_sats: 0,
            self_test,
        };
        report.closing_txids = self
            .confirmed_closes(chain)
            .await?
            .ok_or("funding close reorged, unknown or immature")?
            .into_iter()
            .map(|id| id.to_string())
            .collect();
        let mut overtaken = Vec::new();
        for saved in self.sweeps() {
            let (version, fate) = saved.settle(chain).await?;
            let sweep = saved.version(version);
            overtaken.push(fate == Fate::Overtaken);
            match fate {
                Fate::Overtaken => continue,
                Fate::Final => {}
                Fate::Unseen => return Err("sweep missing".into()),
                _ => return Err("sweep reorged; recovery remains open".into()),
            }
            report.sweep_txids.push(sweep.txid()?);
            report.recovered_sats += sweep.validate(self.plan())?;
            report
                .closing_txids
                .extend(saved.inputs.iter().map(|o| o.outpoint.txid.to_string()));
        }
        report.closing_txids.sort();
        report.closing_txids.dedup();
        let mut next = self.journal.clone();
        next.state = "done".into();
        let r = next.recovery.as_mut().ok_or("missing recovery")?;
        r.report = Some(report.clone());
        for (sweep, overtaken) in r.sweeps.iter_mut().zip(overtaken) {
            sweep.was_final = !overtaken;
        }
        self.save(next)?;
        Ok(report)
    }
}
