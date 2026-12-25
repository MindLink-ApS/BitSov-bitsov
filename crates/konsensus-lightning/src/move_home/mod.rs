//! Owner-console migration of a CURRENT live LDK store. Never accepts a backup.
//!
//! The caller must hold the node's process lease for the entire job and must
//! obtain console consent before begin/approve_force/approve_sweep. This module
//! is deliberately absent from LightningProvider and every device/API route.
mod ldk;
use bitcoin::{address::NetworkUnchecked, Address, Network, Transaction};
pub use ldk::{channel_id, parse_channel_id, LdkBackend};
pub use ldk_node::lightning::util::sweep::PRUNE_DELAY_BLOCKS;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    str::FromStr,
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub const JOURNAL_FILE: &str = "move-home.json";
pub const FINAL_CONFIRMATIONS: u32 = 6;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub node_id: String,
    pub network: String,
    pub destination: String,
    pub fee_rate_sat_vb: u64,
}
/// The most that a sweep may pay per vbyte: the node's own ceiling for on-chain fees,
/// `ldk_node::DEFAULT_MAX_FEE_RATE_SAT_PER_VB` unless the owner has set another one. A
/// rate typed a hundred times too high would else take most of the money.
pub fn check_fee_rate(sat_per_vb: u64, ceiling: Option<u64>) -> Result<()> {
    let ceiling = ceiling.unwrap_or(ldk_node::DEFAULT_MAX_FEE_RATE_SAT_PER_VB);
    if sat_per_vb > ceiling {
        return Err(format!("--fee-rate {sat_per_vb} is above this node's ceiling of {ceiling} sat/vB for on-chain fees. Nothing was sent. Take --fee-rate {ceiling} or a lower one. If you really want to pay so much, set max_onchain_fee_rate_sat_per_vb = {sat_per_vb} under [lightning] in the config, and run this again").into());
    }
    Ok(())
}
impl Plan {
    /// `max_fee_rate`: see [`check_fee_rate`]. Only for a new rate: a journal of an
    /// older release can hold a higher one, and is still read.
    pub fn new(
        node_id: String,
        network: &str,
        destination: &str,
        fee_rate_sat_vb: u64,
        max_fee_rate: Option<u64>,
    ) -> Result<Self> {
        check_fee_rate(fee_rate_sat_vb, max_fee_rate)?;
        let plan = Self {
            node_id,
            network: network.into(),
            destination: destination.into(),
            fee_rate_sat_vb,
        };
        plan.validate()?;
        Ok(plan)
    }
    pub fn address(&self) -> Result<Address> {
        let network = Network::from_str(&self.network)?;
        Address::<NetworkUnchecked>::from_str(&self.destination)
            .and_then(|address| address.require_network(network))
            .map_err(|_| format!("{} is not an address on {network}", self.destination).into())
    }
    fn validate(&self) -> Result<()> {
        self.address()?;
        if !(1..=10_000).contains(&self.fee_rate_sat_vb) || self.node_id.is_empty() {
            return Err("invalid move-home node or fee rate (must be 1..=10000 sat/vB)".into());
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct Channel {
    pub id: String,
    pub peer: String,
    pub connected: bool,
    pub shutting_down: bool,
    /// Blocks that our own money waits after a one-sided close by this box.
    pub close_delay_blocks: Option<u16>,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct Snapshot {
    pub channels: Vec<Channel>,
    pub onchain_sats: u64,
    pub spendable_sats: u64,
    pub lightning_sats: u64,
    pub lightning_claims: usize,
    pub pending_monitor_events: usize,
    pub pending_sweeps: usize,
    /// Closing money that is back in this wallet stays on LDK's list for
    /// `PRUNE_DELAY_BLOCKS`; blocks until the last one of them leaves it.
    pub blocks_until_released: Option<u32>,
    /// How many of `pending_sweeps` are in no block yet: no end can be named for them.
    pub unconfirmed_sweeps: usize,
    pub anchor_reserve_sats: u64,
    pub claim_details: Vec<String>,
    pub unresolved_local_spends: usize,
    pub unreadable_local_spends: u64,
    /// Illustrative fee range for our outbound channels at 200 vB per close,
    /// using LDK's current close rates and each channel's avoidance allowance.
    pub estimated_close_fee_min_sats: u64,
    pub estimated_close_fee_max_sats: u64,
}
impl Snapshot {
    pub fn waiting_for_channels(&self) -> bool {
        !self.channels.is_empty()
            || self.lightning_claims != 0
            || self.pending_monitor_events != 0
            || self.pending_sweeps != 0
            || self.anchor_reserve_sats != 0
            || self.unresolved_local_spends != 0
            || self.unreadable_local_spends != 0
    }
    /// Nothing is left to happen on the chain; only LDK's list has to run out.
    pub fn only_waits_for_release(&self) -> bool {
        self.blocks_until_released.is_some()
            && self.unconfirmed_sweeps == 0
            && !Self {
                pending_sweeps: 0,
                ..self.clone()
            }
            .waiting_for_channels()
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Sweep {
    pub transaction: String,
    pub fee_sats: u64,
}
impl Sweep {
    pub fn tx(&self) -> Result<Transaction> {
        Ok(bitcoin::consensus::deserialize(&hex::decode(
            &self.transaction,
        )?)?)
    }
    pub fn validate(&self, plan: &Plan) -> Result<u64> {
        let tx = self.tx()?;
        if tx.output.len() != 1
            || tx.output[0].script_pubkey != plan.address()?.script_pubkey()
            || tx.output[0].value.to_sat() == 0
        {
            return Err("move-home sweep must pay only the owner's destination".into());
        }
        Ok(tx.output[0].value.to_sat())
    }
    pub fn txid(&self) -> Result<String> {
        Ok(self.tx()?.compute_txid().to_string())
    }
}

pub trait Backend {
    fn snapshot(&self) -> Result<Snapshot>;
    fn close(&self, channel: &Channel, force: bool) -> Result<()>;
    /// Sign without reserving inputs, persisting or broadcasting. Caller owns the exclusive lease.
    fn prepare_sweep(&self, plan: &Plan) -> Result<Sweep>;
    /// Record and enqueue EXACTLY this previously approved transaction, idempotently.
    fn broadcast(&mut self, sweep: &Sweep, plan: &Plan) -> Result<()>;
    fn confirmations(&self, sweep: &Sweep) -> Result<u32>;
    /// Another transaction that spends a coin of this sweep, and its confirmations.
    fn overtaken(&self, sweep: &Sweep) -> Result<Option<(String, u32)>>;
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u32,
    plan: Plan,
    cooperative_attempted: BTreeSet<String>,
    force_approved: BTreeSet<String>,
    sweeps: Vec<Sweep>,
    /// Written before LDK is asked to close, taken back only when LDK refused.
    /// A crash in between leaves the id here: the close may have gone out.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    close_requested: BTreeSet<String>,
}
impl State {
    /// Releases up to v0.3.0-rc27 wrote channel ids as `UserChannelId(n)`.
    fn plain_ids(&mut self) {
        for ids in [
            &mut self.cooperative_attempted,
            &mut self.force_approved,
            &mut self.close_requested,
        ] {
            *ids = ids.iter().map(|id| plain_id(id)).collect();
        }
    }
}
/// `n` for `n` and for `UserChannelId(n)`. Anything else stays as it is and
/// then names no channel.
pub fn plain_id(id: &str) -> String {
    parse_channel_id(id).map_or_else(|_| id.to_string(), channel_id)
}
pub struct Job {
    path: PathBuf,
    state: State,
    /// Force consents that the file holds as `UserChannelId(n)`: their release
    /// could not read them back, so no close was ever asked for. They were typed
    /// long ago, before anybody was told how long such a close takes: asked again.
    lapsed: BTreeSet<String>,
    poisoned: bool,
}
#[derive(Debug)]
pub enum Progress {
    Waiting {
        snapshot: Snapshot,
        close_errors: Vec<String>,
    },
    SweepPreview(Sweep),
    Confirming {
        txid: String,
        confirmations: u32,
    },
    /// `by` spends a coin of the approved sweep `txid`, which can not arrive while that
    /// stands. The sweep is not sent now. After six confirmations it never is again, and
    /// what is left is offered anew.
    Overtaken {
        txid: String,
        by: String,
        confirmations: u32,
    },
    Complete,
}
impl Job {
    pub fn begin(path: &Path, plan: Plan) -> Result<Self> {
        plan.validate()?;
        if path.try_exists()? {
            return Err("migration journal already exists; resume it".into());
        }
        let mut job = Self {
            path: path.into(),
            state: State {
                version: 1,
                plan,
                cooperative_attempted: BTreeSet::new(),
                force_approved: BTreeSet::new(),
                sweeps: vec![],
                close_requested: BTreeSet::new(),
            },
            lapsed: BTreeSet::new(),
            poisoned: false,
        };
        job.persist(job.state.clone())?;
        Ok(job)
    }
    /// The fee rate may be another one than before: it counts for sweeps that are not
    /// approved yet. Approved ones are sent as they are. Without this, a rate typed by
    /// mistake could never be taken back once the channels are closed.
    pub fn load(path: &Path, plan: &Plan) -> Result<Option<Self>> {
        let Some(mut job) = Self::open(path)? else {
            return Ok(None);
        };
        job.state.plan.fee_rate_sat_vb = plan.fee_rate_sat_vb;
        if job.state.plan != *plan {
            return Err(format!(
                "move-home journal does not match node, network or destination; refusing to change the approved plan. It was begun with --destination {} on {}",
                job.state.plan.destination, job.state.plan.network
            )
            .into());
        }
        Ok(Some(job))
    }
    /// The journal with its own plan. The caller checks whose it is.
    pub fn open(path: &Path) -> Result<Option<Self>> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut state: State = serde_json::from_slice(&bytes)?;
        state.plan.validate()?;
        if state.version != 1 {
            return Err("unsupported move-home journal version".into());
        }
        for sweep in &state.sweeps {
            sweep.validate(&state.plan)?;
        }
        let (kept, wrapped): (BTreeSet<_>, BTreeSet<_>) = std::mem::take(&mut state.force_approved)
            .into_iter()
            .partition(|id| plain_id(id) == *id);
        let lapsed = wrapped.iter().map(|id| plain_id(id)).collect();
        state.force_approved = kept;
        state.plain_ids();
        // Also repair durability after a prior interrupted/failed directory sync.
        File::open(path)?.sync_all()?;
        File::open(path.parent().ok_or("journal has no parent")?)?.sync_all()?;
        Ok(Some(Self {
            path: path.into(),
            state,
            lapsed,
            poisoned: false,
        }))
    }
    pub fn plan(&self) -> &Plan {
        &self.state.plan
    }
    /// Channels whose one-sided close an earlier release approved and never asked
    /// for. Nothing is done with that until the owner gives the consent again.
    pub fn lapsed_force_consents(&self) -> &BTreeSet<String> {
        &self.lapsed
    }
    /// The approved sweep with this id.
    pub fn sweep(&self, txid: &str) -> Option<&Sweep> {
        let mut sweeps = self.state.sweeps.iter();
        sweeps.find(|sweep| sweep.txid().is_ok_and(|id| id == txid))
    }
    /// Read-only status; never rebroadcasts or requests closes.
    pub fn sweep_status(&self, backend: &impl Backend) -> Result<Vec<(String, u32)>> {
        self.state
            .sweeps
            .iter()
            .map(|sweep| Ok((sweep.txid()?, backend.confirmations(sweep)?)))
            .collect()
    }
    /// Approved sweeps that another transaction made impossible, that one, and its
    /// confirmations.
    pub fn overtaken(&self, backend: &impl Backend) -> Result<Vec<(String, String, u32)>> {
        let mut found = Vec::new();
        for sweep in &self.state.sweeps {
            if backend.confirmations(sweep)? == 0 {
                if let Some((by, confirmations)) = backend.overtaken(sweep)? {
                    found.push((sweep.txid()?, by, confirmations));
                }
            }
        }
        Ok(found)
    }
    fn persist(&mut self, next: State) -> Result<()> {
        if self.poisoned {
            return Err("journal write failed; restart before continuing".into());
        }
        let result = persist(&self.path, &next);
        if result.is_err() {
            self.poisoned = true;
        }
        result?;
        self.state = next;
        Ok(())
    }
    /// Take back a move-home that has closed and sent nothing, so the box can
    /// start again. Any request to close, any approved send and any channel
    /// that is already closing refuses: from there the only way is forward.
    ///
    /// Up to v0.3.0-rc27 no close ever reached LDK (the id could not be read
    /// back), so their journals hold at most a force consent that did nothing.
    /// The caller has shown this to the owner and has their typed consent.
    /// The journal is renamed, never deleted.
    pub fn cancel(self, backend: &impl Backend) -> Result<PathBuf> {
        if self.poisoned {
            return Err("journal write failed; restart before continuing".into());
        }
        if !self.state.sweeps.is_empty() {
            return Err(
                "a send home was already approved; finish move-home, it cannot be taken back"
                    .into(),
            );
        }
        if !self.state.cooperative_attempted.is_empty() || !self.state.close_requested.is_empty() {
            return Err(
                "a channel close was already requested; finish move-home, it cannot be taken back"
                    .into(),
            );
        }
        let snapshot = backend.snapshot()?;
        if let Some(channel) = snapshot.channels.iter().find(|c| c.shutting_down) {
            return Err(format!(
                "channel {} is already closing; finish move-home, it cannot be taken back",
                channel.id
            )
            .into());
        }
        if let Some(id) = self
            .state
            .force_approved
            .iter()
            .find(|id| !snapshot.channels.iter().any(|c| c.id == **id))
        {
            return Err(format!(
                "channel {id} was approved for a one-sided close and is no longer open; finish move-home, it cannot be taken back"
            )
            .into());
        }
        let seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let kept = self
            .path
            .with_file_name(format!("move-home.cancelled-{seconds}.json"));
        if kept.try_exists()? {
            return Err("a cancelled journal of this second exists; try again".into());
        }
        fs::rename(&self.path, &kept)?;
        File::open(self.path.parent().ok_or("journal has no parent")?)?.sync_all()?;
        Ok(kept)
    }
    pub fn approve_force(
        &mut self,
        selected: &BTreeSet<String>,
        backend: &impl Backend,
    ) -> Result<()> {
        let snapshot = backend.snapshot()?;
        let selected: BTreeSet<String> = selected.iter().map(|id| plain_id(id)).collect();
        for id in &selected {
            if !snapshot.channels.iter().any(|ch| &ch.id == id) {
                return Err(format!(
                    "force-close {id} requires a named live channel; use the \"id\" of a channel in the preview"
                )
                .into());
            }
        }
        let mut next = self.state.clone();
        next.force_approved.extend(selected.iter().cloned());
        self.persist(next)?;
        self.lapsed.retain(|id| !selected.contains(id));
        Ok(())
    }
    pub fn approve_sweep(&mut self, sweep: &Sweep, backend: &impl Backend) -> Result<()> {
        sweep.validate(&self.state.plan)?;
        if backend.snapshot()?.waiting_for_channels() {
            return Err("channel claims or reserves still pending".into());
        }
        if let Some(previous) = self.state.sweeps.last() {
            let gone = backend.overtaken(previous)?;
            if backend.confirmations(previous)? < FINAL_CONFIRMATIONS
                && gone.is_none_or(|(_, n)| n < FINAL_CONFIRMATIONS)
            {
                return Err("previous sweep is not final".into());
            }
        }
        // Rebuild before accepting consent: changed inputs/amounts require another preview.
        if backend.prepare_sweep(&self.state.plan)? != *sweep {
            return Err("wallet changed since preview; preview and confirm again".into());
        }
        let mut next = self.state.clone();
        next.sweeps.push(sweep.clone());
        self.persist(next) // No broadcast until the signed bytes and consent are durable.
    }
    pub fn advance(&mut self, backend: &mut impl Backend) -> Result<Progress> {
        if self.poisoned {
            return Err("journal write failed; restart before continuing".into());
        }
        // Replay a durable send before selecting any new inputs. A lost response,
        // restart or absent mempool transaction NEVER means a new send is safe.
        for sweep in &self.state.sweeps {
            let confirmations = backend.confirmations(sweep)?;
            if confirmations < FINAL_CONFIRMATIONS {
                if confirmations == 0 {
                    // Another copy of the words can have sent these coins. As deep as
                    // any other end here, that is one too.
                    if let Some((by, confirmations)) = backend.overtaken(sweep)? {
                        if confirmations >= FINAL_CONFIRMATIONS {
                            continue;
                        }
                        return Ok(Progress::Overtaken {
                            txid: sweep.txid()?,
                            by,
                            confirmations,
                        });
                    }
                    backend.broadcast(sweep, &self.state.plan)?;
                }
                return Ok(Progress::Confirming {
                    txid: sweep.txid()?,
                    confirmations,
                });
            }
        }
        let snapshot = backend.snapshot()?;
        let mut close_errors = vec![];
        for channel in &snapshot.channels {
            let force = self.state.force_approved.contains(&channel.id);
            // Read live LDK shutdown state, including after a crash between
            // dispatch and journal persistence. Old journals may have recorded
            // failed attempts, so the journal alone cannot suppress a retry.
            if !force && channel.shutting_down {
                continue;
            }
            // The request is on disk before LDK hears it. An unconnected
            // partner is not asked at all, so nothing is recorded for it.
            let first_request =
                (force || channel.connected) && !self.state.close_requested.contains(&channel.id);
            if first_request {
                let mut next = self.state.clone();
                next.close_requested.insert(channel.id.clone());
                self.persist(next)?;
            }
            match backend.close(channel, force) {
                Err(error) => {
                    if first_request {
                        let mut next = self.state.clone();
                        next.close_requested.remove(&channel.id);
                        self.persist(next)?;
                    }
                    close_errors.push(format!("{}: {error}", channel.id));
                }
                Ok(()) if !force && !self.state.cooperative_attempted.contains(&channel.id) => {
                    let mut next = self.state.clone();
                    next.cooperative_attempted.insert(channel.id.clone());
                    self.persist(next)?;
                }
                Ok(()) => {}
            }
        }
        if snapshot.waiting_for_channels() {
            return Ok(Progress::Waiting {
                snapshot,
                close_errors,
            });
        }
        if snapshot.onchain_sats == 0 {
            return Ok(Progress::Complete);
        }
        let sweep = backend.prepare_sweep(&self.state.plan)?;
        sweep.validate(&self.state.plan)?;
        Ok(Progress::SweepPreview(sweep))
    }
}
fn persist(path: &Path, state: &State) -> Result<()> {
    let temp = path.with_extension(format!("{}.tmp", rand::random::<u128>()));
    let result = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp)?;
        file.write_all(&serde_json::to_vec_pretty(state)?)?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(path.parent().ok_or("journal has no parent")?)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Mirrors the pinned LDK builder's master-key derivation without opening state.
pub fn node_id_from_seed(seed: &[u8; 64]) -> Result<String> {
    use ldk_node::lightning::sign::{KeysManager, NodeSigner, Recipient};
    // Network only changes extended-key serialization, not the private key.
    let master = bitcoin::bip32::Xpriv::new_master(Network::Bitcoin, seed)?;
    let key = zeroize::Zeroizing::new(master.private_key.secret_bytes());
    let keys = KeysManager::new(&key, 0, 0, true);
    Ok(keys
        .get_node_id(Recipient::Node)
        .map_err(|_| "could not derive LDK node id")?
        .to_string())
}
