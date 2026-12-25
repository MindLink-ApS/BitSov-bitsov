//! Owner console only: no HTTP route, stdin consent, or backup state startup.
#[path = "recover/leaving.rs"]
mod leaving;
#[path = "recover/verification.rs"]
mod verification;
use crate::config::{ChainConfig, LightningConfig, NodeConfig};
use anyhow::{Context, Result};
use bitcoin::{bip32::Xpriv, Network};
use clap::Args;
use konsensus_chain::recovery::RecoveryChain;
use konsensus_core::traits::{chain::TrustLevel, lightning::LightningProvider};
use konsensus_lightning::{
    liquidity::{LiquidityConfig, LspConfig},
    move_home::Plan,
    recover::{Job, Late, OnchainMoney, Progress},
    LdkConfig, LdkProvider,
};
use konsensus_recovery::{BackupIndex, RecoveryKeys, MAX_BACKUP_BYTES};
use std::{
    io::Read,
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(Args)]
pub struct RecoverArgs {
    #[arg(short, long, default_value = "konsensus.toml")]
    pub config: PathBuf,
    /// Encrypted SCB file, read only as a public index. Never a live store.
    #[arg(long)]
    pub backup: Option<PathBuf>,
    /// Default: this seed's own on-chain wallet. Must match the network.
    #[arg(long)]
    pub destination: Option<String>,
    /// Rate in sat/vB, at most the node's ceiling for on-chain fees (300 unless set).
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u64).range(1..=10000))]
    pub fee_rate: u64,
    /// Start/resume after typed owner-console consent. Default is offline preview.
    #[arg(long)]
    pub confirm: bool,
    #[arg(long, value_parser = clap::value_parser!(i32).range(0..))]
    pub password_fd: Option<i32>,
    /// Leave this box for good: send ALL its on-chain money, old and recovered, to this address. Needs no hub. Each send is shown and approved first. With this, --fee-rate is the rate of that send.
    #[arg(long, value_name = "ADDRESS")]
    pub send_everything_to: Option<String>,
    /// External funding invoice amount for the fresh LSPS2 self-test channel.
    #[arg(long, default_value_t = 20_000, value_parser = clap::value_parser!(u64).range(1..=10_000_000))]
    pub self_test_funding_sats: u64,
    /// Maximum LSPS2 fee; the exact quote still requires typed console consent.
    #[arg(long, default_value_t = 2_000, value_parser = clap::value_parser!(u64).range(0..=1_000_000))]
    pub self_test_max_fee_sats: u64,
}

/// The sweep's chain source, checked like a node start: another network
/// refuses recovery; one that has not answered yet serves nothing until it
/// answers on `network`.
pub(super) async fn chain(
    config: &ChainConfig,
    network: Network,
) -> Result<Box<dyn RecoveryChain>> {
    use crate::node::verify_chain_network;
    Ok(match config {
        ChainConfig::Bitcoind(rpc) => {
            let provider =
                konsensus_chain::BitcoindProvider::new(rpc.clone())?.with_network(network);
            verify_chain_network(provider.verify_network()).await?;
            Box::new(provider)
        }
        ChainConfig::Electrum(server) => {
            let provider =
                konsensus_chain::ElectrumProvider::new(server.clone())?.with_network(network);
            verify_chain_network(provider.verify_network()).await?;
            Box::new(provider)
        }
        ChainConfig::Esplora {
            api_url,
            esplora_url_fallback,
            credentials_file,
            ..
        } => {
            let mut provider = konsensus_chain::EsploraProvider::with_fallbacks(
                konsensus_chain::EsploraConfig::custom(api_url.clone(), TrustLevel::ServerTrust),
                esplora_url_fallback.iter().cloned().collect(),
            )?;
            if let Some(file) = credentials_file {
                provider =
                    provider.with_bearer(konsensus_chain::bearer::BearerAuth::from_file(file)?)?;
            }
            let provider = provider.with_network(network);
            verify_chain_network(provider.verify_network()).await?;
            Box::new(provider)
        }
        ChainConfig::Mock => anyhow::bail!("recovery requires bitcoind, Electrum or Esplora"),
    })
}

/// The box's own Bitcoin Core, when that is its chain source.
fn core(config: &LdkConfig) -> Result<Option<konsensus_chain::BitcoindProvider>> {
    let Some(rpc) = config.bitcoind.clone() else {
        return Ok(None);
    };
    let network = Network::from_str(&config.network)?;
    Ok(Some(
        konsensus_chain::BitcoindProvider::new(rpc)?.with_network(network),
    ))
}

/// Never go on with a wallet that hides money: a source that cannot show the
/// coins ends the run with the reason and the way that still works.
async fn show_coins(
    provider: &LdkProvider,
    core: &konsensus_chain::BitcoindProvider,
    seed: &[u8; 64],
) -> Result<()> {
    let network = provider.node().config().network;
    let _reading = StillReading::chain();
    konsensus_lightning::recover::show_restored_coins(provider, core, seed, network)
        .await
        .map_err(|e| anyhow::anyhow!("{e}. Recovery stays open. To send the money out as it is, without this box's wallet, run recover with --send-everything-to ADDRESS. To use it here, connect a Bitcoin Core that has all blocks, or an Electrum server, and run recover again"))?;
    Ok(())
}

/// Esplora costs at least one HTTP request per scanned script. A seed-only
/// pass scans every derived script until it finds hub close outputs. Only
/// unconfirmed-close polls stay narrowed; full-scan bursts still occur before
/// previews, when focus disappears, and after sweep confirmation. A backup
/// index bounds every pass to its active channels instead.
fn esplora_request_warning(scripts: usize, backup: bool) -> String {
    let bound = if backup {
        format!("at least {scripts} HTTP requests per 30-second pass (one per active backup channel script)")
    } else {
        format!("at least {scripts} HTTP requests per 30-second pass until a hub close output is found; unconfirmed-close polls use a few requests per discovered output, but a full scan of all {scripts} scripts runs if the focus disappears, before a sweep preview (including uneconomic focused sweeps), and after a sweep confirms; the rate limit must cover these full-scan bursts")
    };
    format!("Esplora recovery can cost {bound} and reveals these scripts to the configured service; rate limits apply.")
}

/// What the verification needs of the words.
#[derive(Clone, Copy)]
struct Words<'a> {
    keys: &'a RecoveryKeys,
    scripts: &'a [konsensus_recovery::RecoveryScript],
    /// What the look at the start found. `None`: it could not be read.
    owned: Option<OnchainMoney>,
}

/// Says once a minute that a long read goes on, until it is dropped.
struct StillReading(tokio::task::JoinHandle<()>);
impl Drop for StillReading {
    fn drop(&mut self) {
        self.0.abort();
    }
}
impl StillReading {
    fn start(how_far: impl Fn() -> String + Send + 'static) -> Self {
        Self(tokio::spawn(async move {
            let mut minutes = 0;
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                minutes += 1;
                println!("{}", still_reading(minutes, &how_far()));
            }
        }))
    }
    fn chain() -> Self {
        Self::start(|| "it reads the chain source for money of these words".into())
    }
}
fn still_reading(minutes: u64, how_far: &str) -> String {
    format!("Still reading after {minutes} min: {how_far}. This only reads. Nothing is sent, and no money is lost meanwhile. If it is cut off, the next run begins this reading again.")
}
fn scan_position(position: Option<(bool, u32)>, gap: usize) -> String {
    match position {
        None => "the reading of the wallet's addresses has not begun yet".into(),
        Some((change, number)) => format!(
            "it is at {} address number {number}, and looks at {gap} or more of the receive addresses, then at as many change addresses",
            if change { "change" } else { "receive" }
        ),
    }
}
/// The wallet's own amount is only the truth if it is not less than what the look
/// at the start found: the same words, a wide look, and nothing was sent since.
fn wallet_amount(shown: u64, owned: Option<u64>) -> Result<String> {
    match owned {
        Some(owned) if shown < owned => anyhow::bail!("the wallet of this box has found {shown} sats so far, but these words own {owned} sats on-chain. No money is lost: the wallet has not found all of it yet. Recovery stays open and does not go on with an amount that is too low. Run the same command again, or send everything out with --send-everything-to ADDRESS"),
        Some(_) => Ok(format!("This box shows {shown} sats on-chain now.")),
        None => Ok(format!("This box shows {shown} sats on-chain now. The look at the start did not succeed, so this amount is not checked against it.")),
    }
}
/// The look at the start, and what was swept to this wallet after it. Without the
/// second, swept money could make up for a coin that the wallet does not show.
fn owned_now(look: Option<OnchainMoney>, swept_since: u64) -> Option<OnchainMoney> {
    look.map(|look| OnchainMoney {
        sats: look.sats + swept_since,
        ..look
    })
}
/// Why the recovery waits. Only one of these means that nothing was found.
fn waiting(progress: &Progress) -> String {
    match progress {
        Progress::Unconfirmed { sats } => format!("{sats} sats of closed channels are FOUND. They belong to these words and are in no block yet. Waiting for that; nothing needs to be corrected. If it takes too long, --send-everything-to ADDRESS sends out what is in a block without waiting, and leaves this box for good."),
        Progress::WaitingForBackup => "Waiting for the channels of the backup: each must be closed, and its close needs six confirmations.".into(),
        _ => "Waiting for confirmed hub close outputs. No funds found does not mean recovery is complete.".into(),
    }
}
/// A completed recovery whose old sweep cannot be looked up any more.
fn sweep_unseen(txid: &str) -> String {
    format!("Sweep {txid}: its coins are spent, but this chain source does not show it. Either it arrived long ago and was spent on from there, or another copy of these words spent the coins. It is never sent a second time, and does not hold back what comes now.")
}
/// The way on when an approved transaction is in no mempool and does not get there.
const PAY_MORE: &str = "To pay more, run this same command again with a higher --fee-rate: it offers the same coins to the same address, with a line of its own to type. Only one of the two transactions can ever arrive";

/// Said before the consent to pay more.
fn instead(job: &Job, inputs: &[konsensus_recovery::FoundOutput]) -> Result<Option<String>> {
    let old = job.instead_of(inputs).map_err(anyhow::Error::msg)?;
    Ok(old.map(|txid| format!("This takes the place of transaction {txid}, which was approved before and which the chain source does not take. The same coins, the same address, a higher fee. Only one of the two can ever arrive.")))
}

/// Where an approved sweep is.
fn sweep_line(progress: &Progress) -> String {
    match progress {
        Progress::Confirming { txid, confirmations } => format!("Sweep {txid}: {confirmations}/6 confirmations"),
        Progress::WaitsFor { txid, parent } => sweep_waits(txid, parent),
        Progress::Refused { txid, reason } => format!("Sweep {txid} is approved and saved, but NOT sent: the chain source did not take it ({reason}). It is tried again while this runs, and at every later run. If its fee is too low for now, that can last until fees fall. Its coins are untouched. {PAY_MORE}."),
        other => format!("{other:?}"),
    }
}
/// Nothing is approved that could not go out: the coins would belong to it.
pub(super) async fn ensure_taken(
    chain: &dyn RecoveryChain,
    sweep: &konsensus_lightning::move_home::Sweep,
) -> Result<()> {
    let tx = sweep.tx().map_err(anyhow::Error::msg)?;
    if let Some(reason) = chain.refusal(&tx, sweep.fee_sats).await {
        anyhow::bail!("the chain source would not take this transaction now: {reason}. Its fee is {} sats. Nothing was approved or sent now. Run the same command again with a higher --fee-rate, or later", sweep.fee_sats);
    }
    Ok(())
}
/// A sweep that cannot go out now. The close it spends has left its block.
fn sweep_waits(txid: &str, parent: &str) -> String {
    format!("Sweep {txid} is approved and saved, but NOT sent yet. It spends money of the closed channel {parent}, which is in no block now. It is sent as soon as that is in a block. Waiting for it.")
}

/// How long a recovery from words alone looks for the close of a partner that it
/// has just met, before it goes on with what it has.
const BLOCKS_FOR_A_CLOSE: u32 = 6;

/// A limit of the words, said wherever this program could sound complete.
const OWN_CLOSE: &str = "One thing the words cannot find: if the OLD box itself closed a channel one-sided and stopped before that money was back in its wallet, its keys are only in the old box's own latest data, not in the words and not in a backup file. That money comes back only if that box runs again with that data; without it, never.";

/// Wrong words, a forgotten passphrase and the wrong network all look like an
/// empty wallet. The owner can tell; this program cannot.
fn nothing_found(node_id: &str, config: &NodeConfig) -> String {
    let network = match &config.lightning {
        LightningConfig::Ldk { network, .. } => network.as_str(),
        _ => "unknown",
    };
    let passphrase = if config.identity.passphrase.is_empty() {
        "no passphrase"
    } else {
        "a passphrase"
    };
    format!("NOTHING was found for these words. That is not proof that nothing is there. This looked on the network {network}, with {passphrase}, for the Lightning key {node_id}. If the old box had another Lightning key, was on another network or had a passphrase ([identity] passphrase in the config), these are not its words or not its settings: correct them and run this again.")
}

/// Whether this run goes on with the last test. If not, it meets the partners that
/// may still hold a channel: for a box that is being emptied, or whose hub is gone.
fn last_test_goes_on(hub_selected: bool, emptied: bool) -> bool {
    hub_selected && !emptied
}
/// Whether a last test begins now. Never on a box that is being emptied.
fn last_test_begins(hub_selected: bool, begun: bool, emptied: bool) -> bool {
    hub_selected && !begun && !emptied
}
/// Said when a run goes on or ends without some partners.
fn not_reached<'a>(partners: impl Iterator<Item = &'a str>) -> Option<String> {
    let mut partners: Vec<_> = partners.collect();
    partners.sort_unstable();
    (!partners.is_empty()).then(|| format!("NOT reached in this run: {}. A partner closes its channel only after it has met this box, and it is not tried again after this. If it may hold a channel, run this same command again when it is online.", partners.join(", ")))
}
/// Whom an empty session meets, and who is left out. Whoever it meets closes its
/// channel with these words, also the one that the last test opened. That one goes
/// only when its owner has left the box.
fn to_meet<'a>(
    liquidity: &'a LiquidityConfig,
    test_hub: Option<&str>,
    emptied: bool,
) -> (Vec<&'a LspConfig>, Option<&'a LspConfig>) {
    let (kept, others): (Vec<_>, Vec<_>) = liquidity
        .providers
        .iter()
        .partition(|p| !emptied && Some(p.node_id.as_str()) == test_hub);
    (others, kept.first().copied())
}

/// Said whenever a recovery from words alone goes on or ends.
fn maybe_more_channels(job: &Job, partners: usize) -> Option<String> {
    (!job.knows_all_channels()).then(|| format!("These words do not say how many channels the old box had. {partners} partner(s) are in the config. A partner that has not met this box yet may still hold a channel open, and that money is not here. If one closes later, stop this box and run the same recover command again, also when it says recovered: it looks for such closes every time and collects them. A backup file (--backup) says for certain."))
}

/// Collects closes that came after the recovery had gone on, and follows what it
/// sent to six confirmations. `false`: the owner paused.
async fn collect_late(
    job: &mut Job,
    chain: &dyn RecoveryChain,
    keys: &RecoveryKeys,
    scripts: &[konsensus_recovery::RecoveryScript],
) -> Result<bool> {
    println!("Looking for channels that closed later.");
    let mut told = std::collections::HashSet::new();
    loop {
        let progress = job.resume_sweeps(chain).await.map_err(anyhow::Error::msg)?;
        for txid in job.unseen() {
            if told.insert(txid.clone()) {
                println!("{}", sweep_unseen(txid));
            }
        }
        let waits = progress.is_some();
        if let Some(progress) = &progress {
            let more = job.pay_more(keys, progress).map_err(anyhow::Error::msg)?;
            if let Some((sweep, inputs)) = more {
                println!("{}", sweep_line(progress));
                approve_sweep(job, chain, sweep, inputs).await?;
                continue;
            }
        }
        let look = progress.as_ref().is_none_or(|progress| {
            println!("{}", sweep_line(progress));
            job.look_meanwhile(progress)
        });
        if look {
            // A sweep that waits does not hold back the money of other channels,
            // but this is not finished before it has arrived.
            match job
                .late_closes(chain, keys, scripts)
                .await
                .map_err(anyhow::Error::msg)?
            {
                Late::Nothing if waits => {}
                Late::Nothing => return Ok(true),
                Late::TooSmall { sats } => {
                    println!("{sats} sats of a closed channel cost more to send than they are worth. They stay.");
                    if !waits {
                        return Ok(true);
                    }
                }
                Late::Unconfirmed { sats } => println!(
                    "{sats} sats of a closed channel are not in a block yet. Waiting for them."
                ),
                Late::Sweep { sweep, inputs } => {
                    approve_sweep(job, chain, sweep, inputs).await?;
                    continue;
                }
            }
        }
        tokio::select! {
            _ = tokio::signal::ctrl_c() => { println!("Paused. Run the same command again to go on."); return Ok(false); }
            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
        }
    }
}

async fn approve_sweep(
    job: &mut Job,
    chain: &dyn RecoveryChain,
    sweep: konsensus_lightning::move_home::Sweep,
    inputs: Vec<konsensus_recovery::FoundOutput>,
) -> Result<()> {
    let amount = sweep.validate(job.plan()).map_err(anyhow::Error::msg)?;
    if let Some(text) = instead(job, &inputs)? {
        println!("{text}");
    }
    println!(
        "Sweep {}: {amount} sats, fee {} sats, one output to {}",
        sweep.txid().map_err(anyhow::Error::msg)?,
        sweep.fee_sats,
        job.plan().destination
    );
    ensure_taken(chain, &sweep).await?;
    crate::move_home_cmd::owner_confirm(&format!(
        "SEND {amount} FEE {} TO {}",
        sweep.fee_sats,
        job.plan().destination
    ))?;
    job.approve(chain, sweep, inputs)
        .await
        .map_err(anyhow::Error::msg)
}

/// A backup whose channels are all archived has no channel money to wait for.
/// Leaving the box does not need one: it looks at every script by itself.
fn ensure_scripts(scripts: &[konsensus_recovery::RecoveryScript], leaving: bool) -> Result<()> {
    anyhow::ensure!(
        leaving || !scripts.is_empty(),
        "backup has no active recoverable v2 channels; to send the on-chain money out, use --send-everything-to ADDRESS"
    );
    Ok(())
}

fn ldk_config(config: &NodeConfig, storage_dir: PathBuf, mnemonic: &str) -> Result<LdkConfig> {
    let LightningConfig::Ldk {
        network,
        esplora_url,
        esplora_url_fallback,
        credentials_file,
        rgs_url,
        max_onchain_fee_rate_sat_per_vb,
        ..
    } = &config.lightning
    else {
        anyhow::bail!("recover requires embedded LDK");
    };
    Ok(LdkConfig {
        tower: Default::default(),
        logging: config.logging,
        electrum: match &config.chain {
            ChainConfig::Electrum(server) => Some(server.clone()),
            _ => None,
        },
        bitcoind: match &config.chain {
            ChainConfig::Bitcoind(rpc) => Some(rpc.clone()),
            _ => None,
        },
        liquidity: Default::default(),
        lsps2_service: Default::default(),
        channel_peers: crate::guarded_lightning::ChannelPeers::from_config(&config.lightning)?
            .allowlist(),
        channel_capacity_limits: config
            .lightning
            .channel_capacity_limits()
            .expect("LDK config"),
        storage_dir,
        scb_backup_dir: None,
        scb_rotation_count: config.backup.rotation_count,
        mnemonic: mnemonic.to_string(),
        passphrase: Some(config.identity.passphrase.clone()).filter(|s| !s.is_empty()),
        network: network.clone(),
        esplora_url: esplora_url.clone(),
        esplora_url_fallback: esplora_url_fallback.clone(),
        esplora_sync_intervals: config.lightning.esplora_sync_intervals(),
        credentials_file: credentials_file.clone(),
        rgs_url: rgs_url.clone(),
        lsp_node_id: None,
        lsp_address: None,
        lsp_token: None,
        listening_address: None,
        forward_to_private_channels: false,
        our_to_self_delay_blocks: None,
        max_onchain_fee_rate_sat_per_vb: *max_onchain_fee_rate_sat_per_vb,
    })
}

pub async fn run(args: RecoverArgs) -> Result<()> {
    let config = NodeConfig::load(&args.config)?;
    crate::move_home_cmd::within_the_ceiling(&config.lightning, args.fee_rate)?;
    let LightningConfig::Ldk {
        network,
        liquidity,
        max_onchain_fee_rate_sat_per_vb,
        ..
    } = &config.lightning
    else {
        anyhow::bail!("recover requires embedded LDK");
    };
    let data_dir = config
        .identity
        .mnemonic_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let storage = data_dir.join("ldk");
    let _lease = crate::safety::ensure_generation(data_dir, crate::safety::STATE_GENERATION)?;
    konsensus_lightning::recover::ensure_recovery_root(&storage).map_err(anyhow::Error::msg)?;
    anyhow::ensure!(
        storage.join("recover.json").is_file(),
        "use konsensus restore into a fresh directory first"
    );
    crate::restore_fence::ensure_recovery_bound(data_dir)?;
    let password = if let Some(fd) = args.password_fd {
        Some(crate::password::read_password_fd(fd)?)
    } else if crate::mnemonic_crypto::is_encrypted_path(&config.identity.mnemonic_file) {
        Some(Zeroizing::new(rpassword::prompt_password(
            "Seed password: ",
        )?))
    } else {
        None
    };
    let mnemonic = crate::mnemonic_crypto::read_mnemonic(
        &config.identity.mnemonic_file,
        password.as_deref().map(String::as_str),
    )?;
    let seed = Zeroizing::new(konsensus_lightning::scb_restore::derive_ldk_entropy_seed(
        &mnemonic,
        Some(&config.identity.passphrase),
    )?);
    let mut master = Xpriv::new_master(Network::from_str(network)?, &*seed)?;
    let ldk_key = Zeroizing::new(master.private_key.secret_bytes());
    master.private_key.non_secure_erase();
    let keys = RecoveryKeys::from_ldk_seed(&ldk_key)?;
    let index = if let Some(path) = &args.backup {
        let mut bytes = Zeroizing::new(Vec::new());
        std::fs::File::open(path)?
            .take(MAX_BACKUP_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        anyhow::ensure!(
            bytes.len() <= MAX_BACKUP_BYTES,
            "backup exceeds resource limit"
        );
        let backup_key = Zeroizing::new(
            konsensus_lightning::scb_restore::derive_scb_master_key_from_ldk_seed(&seed),
        );
        Some(BackupIndex::decrypt(&bytes, &backup_key, &keys)?)
    } else {
        None
    };
    let scripts = konsensus_lightning::recover::scripts(&keys, index.as_ref());
    ensure_scripts(&scripts, args.send_everything_to.is_some())?;
    let node_id =
        konsensus_lightning::move_home::node_id_from_seed(&seed).map_err(anyhow::Error::msg)?;
    let destination = args.destination.clone().unwrap_or(
        konsensus_lightning::recover::wallet_address(&seed, Network::from_str(network)?)
            .map_err(anyhow::Error::msg)?
            .to_string(),
    );
    let plan = Plan::new(
        node_id,
        network,
        &destination,
        args.fee_rate,
        *max_onchain_fee_rate_sat_per_vb,
    )
    .map_err(anyhow::Error::msg)?;
    let funding = index
        .as_ref()
        .map(|i| {
            i.channels()
                .iter()
                .filter(|c| !c.archived)
                .map(|c| c.funding_outpoint)
                .collect()
        })
        .unwrap_or_default();
    println!("Recover node {} on {} to {} at {} sat/vB. {} public scripts. Backups provide historical hints only, never current balances.", plan.node_id, plan.network, plan.destination, plan.fee_rate_sat_vb, scripts.len());
    println!("The old node must be gone. The hub must be reachable and is trusted to close its latest state. In-flight HTLCs may be lost. Recovery never broadcasts a funding spend. A seed-only scan cannot prove that all old channels have closed; keep the seed for late closes.");
    if matches!(config.chain, ChainConfig::Esplora { .. }) {
        println!(
            "{}",
            esplora_request_warning(scripts.len(), index.is_some())
        );
    }
    if let Some(address) = &args.send_everything_to {
        let to = Plan::new(
            plan.node_id.clone(),
            network,
            address,
            args.fee_rate,
            *max_onchain_fee_rate_sat_per_vb,
        )
        .map_err(anyhow::Error::msg)?;
        // A recovery that already began keeps its plan. One that begins here
        // sends channel money to the same place if no other was named.
        let plan = if args.destination.is_some() {
            plan
        } else {
            to.clone()
        };
        println!("Leaving this box: ALL its on-chain money goes to {address} on {network}. The box is not used again afterwards.");
        if !args.confirm {
            println!("Offline preview only. With --confirm the amount and the fee are shown before anything is sent.");
            return Ok(());
        }
        crate::move_home_cmd::owner_confirm("OLD NODE IS GONE")?;
        let job = match Job::resume(&storage).map_err(anyhow::Error::msg)? {
            Some(job) => job,
            None => Job::load_or_begin(&storage, plan, funding).map_err(anyhow::Error::msg)?,
        };
        return leaving::run(job, to, &config, &storage, &mnemonic, &seed, &keys).await;
    }
    // No chain source or LDK construction in preview, including a resumed job.
    if !args.confirm {
        println!("Offline preview only. Use --confirm on the owner console to connect to the configured hubs.");
        return Ok(());
    }
    let chain = chain(&config.chain, Network::from_str(network)?).await?;
    // Said first, whatever the channels do: this money needs no partner.
    println!("Looking for on-chain money of these words. On a real network this usually takes some minutes, on a small computer up to half an hour. Leave this running.");
    let reading = StillReading::chain();
    let found = konsensus_lightning::recover::onchain_money(
        chain.as_ref(),
        &seed,
        Network::from_str(network)?,
    )
    .await;
    drop(reading);
    let owned = found.as_ref().ok().copied();
    match &found {
        Ok(OnchainMoney { coins: 0, .. }) => println!("No on-chain money of these words besides channels."),
        Ok(OnchainMoney { coins, sats, .. }) => println!("These words own {sats} sats on-chain in {coins} coin(s), whatever happens with the channels. To send them out at any time: --send-everything-to ADDRESS."),
        Err(error) => println!("The on-chain money could not be read ({error}). It is not shown here; that does not mean there is none. The channels go on."),
    }
    anyhow::ensure!(
        !liquidity.providers.is_empty(),
        "configure the original hub(s) in lightning.liquidity.providers. If the old box had no channel, there is nothing to wait for here: send its on-chain money out with --send-everything-to ADDRESS"
    );
    for channel in index
        .as_ref()
        .into_iter()
        .flat_map(|i| i.channels())
        .filter(|c| !c.archived)
    {
        anyhow::ensure!(
            liquidity
                .providers
                .iter()
                .any(|p| p.node_id == channel.counterparty_node_id.to_string()),
            "backup peer is not a configured hub"
        );
    }
    let hub_selected = liquidity.selected()?.is_some();
    // As it is on disk. The consents below come before anything is done.
    let begun = Job::resume(&storage).map_err(anyhow::Error::msg)?;
    let emptied = begun.as_ref().is_some_and(Job::leaves_box);
    if emptied {
        println!("This box is being emptied and is not put back into use. This run only brings home channels that partners still hold.");
    } else if !hub_selected {
        println!("No hub is selected. That is enough to bring the channel money home. It is not enough to put this box back into use: that needs a hub for a last test. Without one, send the on-chain money out afterwards with --send-everything-to.");
    }
    crate::move_home_cmd::owner_confirm("OLD NODE IS GONE")?;
    crate::move_home_cmd::owner_confirm("RECOVER FROM HUB CLOSE")?;
    let mut job = Job::load_or_begin(&storage, plan, funding).map_err(anyhow::Error::msg)?;
    let partners = liquidity.providers.len();
    // The look at the start has seen these, or they were not sent then.
    let swept_before = job.swept_sats().map_err(anyhow::Error::msg)?;
    let owned = |job: &Job| -> Result<Option<OnchainMoney>> {
        let swept = job
            .swept_sats()
            .map_err(anyhow::Error::msg)?
            .saturating_sub(swept_before);
        let home = args.destination.is_none();
        Ok(owned_now(owned, if home { swept } else { 0 }))
    };
    if job.done() {
        if collect_late(&mut job, chain.as_ref(), &keys, &scripts).await? {
            println!("Nothing more to collect now. This box can start normally.\n{OWN_CLOSE}");
            if let Some(text) = maybe_more_channels(&job, partners) {
                println!("{text}");
            }
        }
        return Ok(());
    }
    let session = storage.join(format!("recover-session-{}", uuid::Uuid::new_v4()));
    let ldk_config = ldk_config(&config, session, &mnemonic)?;
    let mut verification_config = ldk_config.clone();
    verification_config.storage_dir = storage;
    verification_config.liquidity = liquidity.clone();
    let test_hub = job.verification().map(|v| v.hub.clone());
    if test_hub.is_some() && last_test_goes_on(hub_selected, emptied) {
        // A channel can have closed while the last test waited.
        if !collect_late(&mut job, chain.as_ref(), &keys, &scripts).await? {
            return Ok(());
        }
        let owned = owned(&job)?;
        return verification::run(
            &args,
            &mut job,
            chain.as_ref(),
            verification_config,
            &seed,
            Words {
                keys: &keys,
                scripts: &scripts,
                owned,
            },
        )
        .await;
    }
    let (partners_now, left_out) = to_meet(liquidity, test_hub.as_deref(), emptied);
    if let Some(hub) = left_out {
        println!("Partner {} is not met now: it holds the channel of the last test, and would close it. To go on with that test, select it again.", hub.node_id);
    }
    let provider = LdkProvider::new_for_recovery(ldk_config).await?;
    let result = async {
        if args.destination.is_none() {
            anyhow::ensure!(
                provider.node().first_onchain_address()?.to_string() == job.plan().destination,
                "wallet derivation mismatch"
            );
        }
        anyhow::ensure!(provider.node().node_id().to_string() == job.plan().node_id, "recovered identity differs");
        let mut waited = false;
        let mut absent = std::collections::HashSet::new();
        let mut reached = std::collections::HashSet::new();
        // Height at which a partner was last met. Its close needs a block or more.
        let mut met: Option<u32> = None;
        loop {
            // One partner that is away must not hold back what the others, or the
            // chain, already give. It is tried again at every pass.
            for peer in partners_now.iter().copied() {
                let (id, address) = (peer.node_id.parse()?, peer.address.parse()?);
                if provider.node().list_peers().iter().any(|p| p.node_id == id && p.is_connected) {
                    continue;
                }
                let connected = tokio::task::block_in_place(|| provider.node().connect(id, address, true));
                match connected {
                    Ok(()) => {
                        absent.remove(&peer.node_id);
                        reached.insert(&peer.node_id);
                        println!("Partner {} is reached. If it still has a channel with the old box, it closes it now.", peer.node_id);
                        met = Some(provider.node().status().current_best_block.height);
                    }
                    Err(error) if !reached.contains(&peer.node_id) && absent.insert(&peer.node_id) => println!("Partner {} at {} is not reachable ({error}). A channel it still holds open cannot come home before it is reached. If this run goes on, it is tried again.", peer.node_id, peer.address),
                    Err(_) => {}
                }
            }
            tokio::task::block_in_place(|| provider.node().sync_wallets())?;
            match job.advance(chain.as_ref(), &keys, &scripts).await.map_err(anyhow::Error::msg)? {
                progress @ (Progress::WaitingForHub | Progress::Unconfirmed { .. } | Progress::WaitingForBackup) => {
                    println!("{}", waiting(&progress));
                    // A partner that was just met closes now, and what was found once
                    // in this run is not nothing.
                    let height = provider.node().status().current_best_block.height;
                    let just_met = met.is_some_and(|met| height < met + BLOCKS_FOR_A_CLOSE);
                    waited |= matches!(progress, Progress::Unconfirmed { .. });
                    if !waited && !just_met && matches!(progress, Progress::WaitingForHub) {
                        let sent = job.sent().map_err(anyhow::Error::msg)?;
                        let nothing = matches!(found, Ok(OnchainMoney { coins: 0, .. })) && sent.sends.is_empty() && !sent.channel_money;
                        if nothing {
                            println!("{}", nothing_found(&job.plan().node_id, &config));
                        } else {
                            println!("If the old box had no channel, nothing will come here. Its on-chain money goes out with --send-everything-to ADDRESS.");
                        }
                        waited = true;
                    }
                }
                Progress::SweepPreview { sweep, inputs } => approve_sweep(&mut job, chain.as_ref(), sweep, inputs).await?,
                Progress::TooSmall { sats } => println!("{sats} sats of a closed channel cost more to send than they are worth at this fee rate. Waiting for other channels to close. If there is none, send the on-chain money out with --send-everything-to ADDRESS."),
                progress @ (Progress::Confirming { .. } | Progress::WaitsFor { .. } | Progress::Refused { .. }) => println!("{}", sweep_line(&progress)),
                Progress::SelfTest
                    if !job.knows_all_channels()
                        && met.is_some_and(|height| provider.node().status().current_best_block.height < height + BLOCKS_FOR_A_CLOSE) =>
                {
                    println!("Nothing more is on-chain now. A partner was met less than {BLOCKS_FOR_A_CLOSE} blocks ago, and its close may still be on its way. Waiting for it.");
                }
                Progress::SelfTest if !last_test_begins(hub_selected, test_hub.is_some(), emptied) => {
                    if let Some(text) = not_reached(absent.iter().map(|id| id.as_str())) {
                        println!("{text}");
                    }
                    if let Some(text) = maybe_more_channels(&job, partners) {
                        println!("{text}");
                    }
                    println!("{OWN_CLOSE}");
                    println!("The money of the channels that closed is home at {}. This box stays closed. To send ALL on-chain money out, run:\nkonsensus recover --config {} --confirm --send-everything-to YOUR_ADDRESS --fee-rate N", job.plan().destination, args.config.display());
                    return Ok(false);
                }
                Progress::SelfTest => {
                    if let Some(text) = not_reached(absent.iter().map(|id| id.as_str())) {
                        println!("{text}");
                    }
                    if let Some(text) = maybe_more_channels(&job, partners) {
                        println!("{text}");
                    }
                    if let (true, Some(core)) = (args.destination.is_none(), core(&verification_config)?) {
                        // This session began at today's block. A sweep that
                        // confirmed before that is only in the list of coins.
                        show_coins(&provider, &core, &seed).await?;
                    }
                    let report = konsensus_lightning::recover::self_test(&provider, &job, args.destination.is_none()).await.map_err(anyhow::Error::msg)?;
                    println!("On-chain self-test: {report}. Next: fresh LSPS2 channel and 1-sat hub payment; normal start remains fenced.");
                    return Ok(true);
                }
                Progress::Complete => return Ok(false),
            }
            tokio::select! {
                _ = tokio::signal::ctrl_c() => { println!("Paused; journal remains open. Resume this command with the same plan."); return Ok(false); }
                _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
        }
    }.await;
    let shutdown = provider.shutdown().await;
    let verify = result?;
    shutdown?;
    if verify {
        let owned = owned(&job)?;
        verification::run(
            &args,
            &mut job,
            chain.as_ref(),
            verification_config,
            &seed,
            Words {
                keys: &keys,
                scripts: &scripts,
                owned,
            },
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    /// A loopback Core that reports `chain`.
    async fn core_on(chain: &'static str) -> (u16, tokio::task::JoinHandle<()>) {
        use axum::{routing::post, Json, Router};
        let app = Router::new().route(
            "/",
            post(move |Json(_): Json<serde_json::Value>| async move {
                Json(serde_json::json!({"result": {"chain": chain}, "error": null, "id": 1}))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        (
            port,
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() }),
        )
    }

    fn core_config(dir: &std::path::Path, port: u16) -> super::ChainConfig {
        let cookie = dir.join(".cookie");
        std::fs::write(&cookie, "user:pass").unwrap();
        super::ChainConfig::Bitcoind(
            serde_json::from_value(serde_json::json!({
                "rpc_host": "127.0.0.1", "rpc_port": port, "cookie_file": cookie,
            }))
            .unwrap(),
        )
    }

    #[tokio::test]
    async fn recovery_refuses_a_chain_source_on_another_network() {
        let dir = tempfile::tempdir().unwrap();
        let (port, server) = core_on("main").await;
        let err = super::chain(&core_config(dir.path(), port), bitcoin::Network::Signet)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("configured network is signet"), "{err}");
        assert!(
            err.contains("bitcoind chain source is on bitcoin (mainnet)"),
            "{err}"
        );
        server.abort();
        let (port, server) = core_on("signet").await;
        assert!(
            super::chain(&core_config(dir.path(), port), bitcoin::Network::Signet)
                .await
                .is_ok()
        );
        server.abort();
    }

    /// A reachable Core that names no chain (unverified) and counts every
    /// other call, which an ungated provider would make.
    #[tokio::test]
    async fn recovery_on_an_unverified_source_reads_nothing() {
        use axum::{routing::post, Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let reads = std::sync::Arc::new(AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&reads);
        let app = Router::new().route(
            "/",
            post(move |Json(request): Json<serde_json::Value>| {
                let counted = std::sync::Arc::clone(&counted);
                async move {
                    if request["method"] != "getblockchaininfo" {
                        counted.fetch_add(1, Ordering::SeqCst);
                    }
                    Json(serde_json::json!({"result": {"blocks": 1}, "error": null, "id": 1}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = tempfile::tempdir().unwrap();
        let chain = super::chain(&core_config(dir.path(), port), bitcoin::Network::Signet)
            .await
            .unwrap();
        assert!(chain
            .transaction("ab".repeat(32).parse().unwrap())
            .await
            .is_err());
        assert_eq!(reads.load(Ordering::SeqCst), 0, "only the network question");
        server.abort();
    }
    #[test]
    fn esplora_warning_states_the_seed_only_and_backup_read_bounds() {
        let seed_only = super::esplora_request_warning(2000, false);
        assert!(seed_only.contains(
            "at least 2000 HTTP requests per 30-second pass until a hub close output is found"
        ));
        assert!(
            seed_only.contains("unconfirmed-close polls use a few requests per discovered output")
        );
        for reason in [
            "focus disappears",
            "before a sweep preview",
            "after a sweep confirms",
        ] {
            assert!(
                seed_only.contains(reason),
                "missing full-scan reason: {reason}"
            );
        }
        assert!(seed_only.contains("full scan of all 2000 scripts"));
        assert!(seed_only.contains("rate limit must cover these full-scan bursts"));
        let backup = super::esplora_request_warning(3, true);
        assert!(backup.contains(
            "at least 3 HTTP requests per 30-second pass (one per active backup channel script)"
        ));
        assert!(!backup.contains("until a hub close"));
        for warning in [seed_only, backup] {
            assert!(warning
                .contains("reveals these scripts to the configured service; rate limits apply."));
        }
    }
    #[test]
    fn a_wallet_that_shows_less_than_the_words_own_is_not_said_as_the_truth() {
        for shown in [0, 84_057] {
            let error = super::wallet_amount(shown, Some(139_695)).unwrap_err();
            let error = error.to_string();
            for part in [
                &format!("found {shown} sats so far"),
                "own 139695 sats",
                "No money is lost",
                "--send-everything-to",
            ] {
                assert!(error.contains(part), "{error}");
            }
        }
        // Channel money that was swept after the look does not hide a missing coin.
        let look = super::OnchainMoney {
            coins: 3,
            sats: 279_695,
            addresses: 4_000,
        };
        let owned = super::owned_now(Some(look), 84_057).unwrap();
        assert_eq!((owned.sats, owned.addresses), (363_752, 4_000));
        assert!(super::wallet_amount(293_752, Some(owned.sats)).is_err());
        // More than expected is no reason to stop.
        for shown in [139_695, 223_752] {
            let text = super::wallet_amount(shown, Some(139_695)).unwrap();
            assert_eq!(text, format!("This box shows {shown} sats on-chain now."));
        }
        assert!(super::wallet_amount(0, None)
            .unwrap()
            .contains("not checked"));
    }
    #[test]
    fn a_refused_sweep_is_said_as_not_sent_with_the_way_on() {
        let refused = super::Progress::Refused {
            txid: "ab12".into(),
            reason: "RPC -26".into(),
        };
        let text = super::sweep_line(&refused);
        for part in [
            "ab12",
            "NOT sent",
            "RPC -26",
            "same command",
            "higher --fee-rate",
            "Only one of the two",
        ] {
            assert!(text.contains(part), "{text}");
        }
        // In a new directory, an empty box would make live channels close.
        assert!(!text.contains("directory"), "{text}");
    }
    #[test]
    fn nothing_found_is_not_said_of_a_close_on_its_way() {
        let found = super::waiting(&super::Progress::Unconfirmed { sats: 60_000 });
        for part in [
            "60000 sats",
            "FOUND",
            "belong to these words",
            "no block yet",
        ] {
            assert!(found.contains(part), "{found}");
        }
        for progress in [
            super::Progress::Unconfirmed { sats: 1 },
            super::Progress::WaitingForBackup,
        ] {
            let text = super::waiting(&progress);
            assert!(
                !text.contains("No funds") && !text.contains("NOTHING"),
                "{text}"
            );
        }
        assert!(super::waiting(&super::Progress::WaitingForHub).contains("does not mean"));
    }
    #[test]
    fn a_long_read_says_what_it_does_how_far_and_that_nothing_is_lost() {
        let text = super::still_reading(3, &super::scan_position(Some((false, 640)), 2000));
        for part in [
            "after 3 min",
            "receive address number 640",
            "2000 or more",
            "no money is lost",
        ] {
            assert!(text.contains(part), "{text}");
        }
        assert!(super::scan_position(Some((true, 7)), 1000).contains("change address number 7"));
        assert!(super::scan_position(None, 1000).contains("not begun"));
    }
    #[test]
    fn a_partner_can_be_met_after_the_last_test_began() {
        let hub = |id: &str| super::LspConfig {
            node_id: id.into(),
            address: "127.0.0.1:1".into(),
            token: None,
            trust_no_reserve: false,
        };
        let liquidity = super::LiquidityConfig {
            enabled: false,
            selected_provider: None,
            providers: vec![hub("test-hub"), hub("friend")],
        };
        let ids = |emptied| {
            let (met, left_out) = super::to_meet(&liquidity, Some("test-hub"), emptied);
            let met: Vec<_> = met.iter().map(|p| p.node_id.as_str()).collect();
            (met.join(" "), left_out.map(|p| p.node_id.clone()))
        };
        // The hub is gone: the friend is met, and the test's channel is not closed.
        assert!(!super::last_test_goes_on(false, false));
        assert_eq!(ids(false), ("friend".into(), Some("test-hub".into())));
        // The owner has left the box: whoever still holds a channel closes it now.
        assert!(!super::last_test_goes_on(true, true));
        assert_eq!(ids(true), ("test-hub friend".into(), None));
        assert!(super::last_test_goes_on(true, false));
        // Nor does a last test begin on a box that its owner has left.
        assert!(!super::last_test_begins(true, false, true));
        assert!(!super::last_test_begins(false, false, false));
        assert!(!super::last_test_begins(true, true, false));
        assert!(super::last_test_begins(true, false, false));
    }
    #[test]
    fn a_partner_that_was_not_reached_is_named_at_the_end() {
        assert_eq!(super::not_reached([].into_iter()), None);
        let text = super::not_reached(["friend", "aunt"].into_iter()).unwrap();
        for part in [
            "NOT reached",
            "aunt, friend",
            "not tried again",
            "same command again when it is online",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
    }
    #[test]
    fn a_backup_of_archived_channels_does_not_hold_the_onchain_money() {
        assert!(super::ensure_scripts(&[], false).is_err());
        super::ensure_scripts(&[], true).unwrap();
    }
    #[test]
    fn leaving_a_box_takes_an_address_and_nothing_else() {
        let parse = |extra: &[&str]| {
            crate::cli::Cli::try_parse_from([&["konsensus", "recover"], extra].concat())
        };
        assert!(parse(&["--send-everything-to"]).is_err());
        let crate::cli::Command::Recover(args) =
            parse(&["--confirm", "--send-everything-to", "a", "--fee-rate", "9"])
                .unwrap()
                .command
        else {
            panic!("wrong command");
        };
        assert_eq!(args.send_everything_to.as_deref(), Some("a"));
        assert_eq!(args.fee_rate, 9);
    }
    #[test]
    fn recover_preview_defaults_and_rejects_remote_consent() {
        let crate::cli::Command::Recover(args) =
            crate::cli::Cli::try_parse_from(["konsensus", "recover"])
                .unwrap()
                .command
        else {
            panic!("wrong command");
        };
        assert!(!args.confirm);
        assert!(args.destination.is_none());
        assert!(crate::cli::Cli::try_parse_from([
            "konsensus",
            "recover",
            "--owner-token",
            "device"
        ])
        .is_err());
        assert!(
            crate::cli::Cli::try_parse_from(["konsensus", "recover", "--fee-rate", "0"]).is_err()
        );
    }
}
