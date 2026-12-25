//! Local owner-console maintenance. No HTTP handler or device-grant authority.
use crate::config::{ChainConfig, LightningConfig, NodeConfig};
use anyhow::{Context, Result};
use clap::Args;
use konsensus_chain::recovery::RecoveryChain;
use konsensus_core::traits::lightning::LightningProvider;
use konsensus_lightning::{
    move_home::{
        plain_id, Backend, Job, LdkBackend, Plan, Progress, Snapshot, Sweep, JOURNAL_FILE,
        PRUNE_DELAY_BLOCKS,
    },
    LdkConfig, LdkProvider,
};
use std::{
    collections::BTreeSet,
    io::{BufRead, Write},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

#[derive(Args)]
pub struct MoveHomeArgs {
    #[arg(short, long, default_value = "konsensus.toml")]
    pub config: PathBuf,
    /// The ONLY destination of every migration sweep. Must match the node network.
    #[arg(long, required_unless_present = "cancel")]
    pub destination: Option<String>,
    /// Sweep rate in sat/vB, at most the node's ceiling for on-chain fees (300 unless set). Exact amount/fee needs separate console consent.
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u64).range(1..=10000))]
    pub fee_rate: u64,
    /// Begin/resume after a destination-bound owner-console confirmation. Default: preview.
    #[arg(long)]
    pub confirm: bool,
    /// Named user_channel_id to force-close with separate consent, regardless of peer connection.
    #[arg(long, requires_all = ["confirm", "confirm_force_close"])]
    pub force_close: Vec<String>,
    /// Additional authorization gate; also requires a separate typed console confirmation.
    #[arg(long, requires = "force_close")]
    pub confirm_force_close: bool,
    /// Take back a move-home that has closed and sent nothing, so that `start` works again. Refused once a close was requested or a send approved.
    #[arg(long, conflicts_with_all = ["confirm", "force_close", "destination"])]
    pub cancel: bool,
    /// Read encrypted-seed password from inherited descriptor (otherwise prompt on terminal).
    #[arg(long, value_parser = clap::value_parser!(i32).range(0..))]
    pub password_fd: Option<i32>,
}

/// Never accept stdin, a pipe, an API bearer, or a device budget as consent.
pub(super) fn owner_confirm(expected: &str) -> Result<()> {
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .context("maintenance requires the owner's controlling console (/dev/tty)")?;
    writeln!(tty, "Type exactly to authorize:\n{expected}")?;
    tty.flush()?;
    let mut response = String::new();
    std::io::BufReader::new(&tty).read_line(&mut response)?;
    validate_confirmation(expected, response.trim_end_matches(['\r', '\n']))
}
fn validate_confirmation(expected: &str, response: &str) -> Result<()> {
    anyhow::ensure!(
        response == expected,
        "owner confirmation did not match; no action authorized"
    );
    Ok(())
}
/// Who can say beforehand whether a transaction would be taken. Move-home needs
/// nothing else of it: the closes and the sweep go through the Lightning node's own
/// source. So a box without one here, or with one that fails, still gets home.
async fn source_to_ask(
    config: &crate::config::ChainConfig,
    network: bitcoin::Network,
) -> Option<Box<dyn konsensus_chain::recovery::RecoveryChain>> {
    if matches!(config, crate::config::ChainConfig::Mock) {
        return None;
    }
    match crate::recover_cmd::chain(config, network).await {
        Ok(chain) => Some(chain),
        Err(error) => {
            println!("The source in [chain] cannot be asked ({error}). Move-home goes on without it. Only one check is missing: whether a transaction would be refused for its fee.");
            None
        }
    }
}
/// Rounded up: at this rate nothing would pay more.
fn rate_of(sweep: &konsensus_lightning::move_home::Sweep) -> Result<u64> {
    let tx = sweep.tx().map_err(anyhow::Error::msg)?;
    Ok(sweep.fee_sats.div_ceil(tx.vsize() as u64))
}
/// The approved send is in no block, and the chain source was asked to take it.
fn not_taken(txid: &str, reason: &str, plan: &Plan, rate: u64) -> String {
    format!("Sweep {txid} is approved and saved, but NOT sent: the chain source did not take it ({reason}). It is tried again while this runs, and at every later run. If its fee is too low for now, that can last until fees fall. Nothing is lost. To pay more for the same coins: `konsensus restore` the words into a NEW directory, and there run `konsensus recover --confirm --send-everything-to {} --fee-rate N` with N above {}. That needs no partner, and only one of the two transactions can ever arrive. When the other one has 6 confirmations, run this same command again: it sees that, and this move ends.", plan.destination, rate)
}
fn overtaken(txid: &str, by: &str, confirmations: u32) -> String {
    format!("Sweep {txid} can not arrive: transaction {by} has spent its coins, {}/6 confirmations. This box does not send it while that stands. If you sent {by} yourself from another directory with the same words, the money is where you sent it. If you did not, somebody else has these words: do not use them again.", confirmations.min(6))
}
/// How long a number of blocks from now takes, with a date.
/// Rounded up: too early is worse than too late.
pub(super) fn about(blocks: u32, now: chrono::DateTime<chrono::Utc>) -> String {
    let days = blocks.div_ceil(144);
    let date = now + chrono::Duration::days(days.into());
    format!(
        "{blocks} blocks, about {days} day(s), until about {}",
        date.format("%-d %B %Y")
    )
}
/// Said before the consent: it is the longest wait, and it cannot be undone.
/// `delay`: the longest of the channels that would close.
fn one_sided_close_waits(delay: Option<u16>, now: chrono::DateTime<chrono::Utc>) -> String {
    let first = delay.map_or("the delay of the channel".into(), |blocks| {
        format!("the delay of the channel, {blocks} blocks")
    });
    let all = PRUNE_DELAY_BLOCKS + u32::from(delay.unwrap_or(0));
    format!("A one-sided close cannot be undone and is slow. First the money waits out {first}. After it is back in this wallet, Lightning keeps it on a list for {PRUNE_DELAY_BLOCKS} more. Together at least {}. Until then this box sends NOTHING home, also not the money that is in its wallet now; `konsensus start` and `--cancel` are refused. If the other box may still come back, wait for it: a close together has no such wait.", about(all, now))
}
fn release_line(snapshot: &Snapshot, now: chrono::DateTime<chrono::Utc>) -> Option<String> {
    let blocks = snapshot.blocks_until_released?;
    Some(format!(
        "Money of a one-sided close is back in this wallet. Lightning keeps it on a list for {} more; until then nothing is sent home, also not the other money in this wallet. Nothing is lost. {}",
        about(blocks, now),
        if snapshot.only_waits_for_release() {
            "Nothing else is open: you may stop this command with Ctrl-C and run the same one again then."
        } else if snapshot.unconfirmed_sweeps > 0 {
            "Money of another close is in no block yet, and has the same wait after that: keep this command running."
        } else {
            "Other closes or claims are still open: keep this command running."
        }
    ))
}
fn show_preview(plan: &Plan, snapshot: &Snapshot) -> Result<()> {
    println!(
        "Move home destination: {}\nNetwork: {}\nNode: {}",
        plan.destination, plan.network, plan.node_id
    );
    println!("{}", serde_json::to_string_pretty(snapshot)?);
    println!("Sweep rate: {} sat/vB. Estimated cooperative close fees paid by this node: ~{}..{} sats, at 200 vB per outbound channel using current LDK fee estimates plus the configured close-avoidance allowance. Peer negotiation, transaction size, and later fee changes affect the actual fees; this is NOT a quote or cap. Lightning balance above excludes some commitment fees and may change as HTLCs settle.", plan.fee_rate_sat_vb, snapshot.estimated_close_fee_min_sats, snapshot.estimated_close_fee_max_sats);
    println!("Channel funds/CSV delays must resolve first. Exact final sweep amount and fee will be previewed and separately confirmed on this console. Until then no destination sweep is authorized. Keep the current live data and seed until every sweep has 6 confirmations.");
    Ok(())
}

/// Said before a password or a connection is asked for. `--fee-rate` can be anything up
/// to the ceiling in the config.
pub(super) fn within_the_ceiling(lightning: &LightningConfig, fee_rate: u64) -> Result<()> {
    let LightningConfig::Ldk {
        max_onchain_fee_rate_sat_per_vb: ceiling,
        ..
    } = lightning
    else {
        return Ok(());
    };
    konsensus_lightning::move_home::check_fee_rate(fee_rate, *ceiling).map_err(anyhow::Error::msg)
}

pub async fn run(args: MoveHomeArgs) -> Result<()> {
    let config = NodeConfig::load(&args.config)?;
    // A move that is taken back sends nothing, so its rate is nobody's.
    if !args.cancel {
        within_the_ceiling(&config.lightning, args.fee_rate)?;
    }
    let LightningConfig::Ldk {
        network,
        esplora_url,
        esplora_url_fallback,
        credentials_file,
        rgs_url,
        listening_address,
        max_onchain_fee_rate_sat_per_vb,
        ..
    } = &config.lightning
    else {
        anyhow::bail!("move-home requires the current embedded LDK node");
    };
    // Validate destination/fee before state startup or opening any wallet.
    if let Some(destination) = &args.destination {
        Plan::new(
            "validation".into(),
            network,
            destination,
            args.fee_rate,
            *max_onchain_fee_rate_sat_per_vb,
        )
        .map_err(anyhow::Error::msg)?;
    }
    let data_dir = config
        .identity
        .mnemonic_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let storage_dir = data_dir.join("ldk");
    anyhow::ensure!(storage_dir.join("ldk_node_data.sqlite").is_file(), "move-home requires the original current live LDK store; it does not restore a backup or create a fresh wallet");
    let lease = Arc::new(crate::safety::ensure_generation(
        data_dir,
        crate::safety::STATE_GENERATION,
    )?);
    crate::restore_fence::ensure_bound(data_dir)?;
    let password = if let Some(fd) = args.password_fd {
        Some(crate::password::read_password_fd(fd)?)
    } else if crate::mnemonic_crypto::is_encrypted_path(&config.identity.mnemonic_file) {
        Some(zeroize::Zeroizing::new(rpassword::prompt_password(
            "Seed password: ",
        )?))
    } else {
        None
    };
    let mnemonic = crate::mnemonic_crypto::read_mnemonic(
        &config.identity.mnemonic_file,
        password.as_deref().map(String::as_str),
    )?;
    let ldk_config = LdkConfig {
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
        storage_dir: storage_dir.clone(),
        scb_backup_dir: Some(PathBuf::from(&config.backup.scb_dir)),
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
        listening_address: listening_address.clone(),
        forward_to_private_channels: false,
        our_to_self_delay_blocks: None,
        max_onchain_fee_rate_sat_per_vb: *max_onchain_fee_rate_sat_per_vb,
    };
    // Refuse a changed plan BEFORE constructing LDK, including reconnects.
    let seed = zeroize::Zeroizing::new(konsensus_lightning::scb_restore::derive_ldk_entropy_seed(
        &mnemonic,
        Some(&config.identity.passphrase),
    )?);
    drop(password);
    // Node id is verified below after construction. Check the other immutable
    // fields by loading the journal with the identity derived from the live seed.
    let node_id =
        konsensus_lightning::move_home::node_id_from_seed(&seed).map_err(anyhow::Error::msg)?;
    let journal = storage_dir.join(JOURNAL_FILE);
    let (plan, existing) = if let Some(destination) = &args.destination {
        let plan = Plan::new(
            node_id,
            network,
            destination,
            args.fee_rate,
            *max_onchain_fee_rate_sat_per_vb,
        )
        .map_err(anyhow::Error::msg)?;
        let existing = Job::load(&journal, &plan).map_err(anyhow::Error::msg)?;
        (plan, existing)
    } else {
        // --cancel: the journal knows its own destination and fee rate.
        let job = Job::open(&journal)
            .map_err(anyhow::Error::msg)?
            .context("there is no move-home to cancel; `konsensus start` works")?;
        anyhow::ensure!(
            job.plan().node_id == node_id && job.plan().network == *network,
            "this move-home journal belongs to another node or network"
        );
        (job.plan().clone(), Some(job))
    };
    let deny_work = Arc::new(move || {
        let _lease = &lease;
        false
    });
    // Asked before a consent, and what became of an approved send.
    let chain = if args.confirm {
        source_to_ask(&config.chain, network.parse()?).await
    } else {
        None
    };
    let provider = LdkProvider::new_for_move_home(ldk_config, deny_work).await?;
    let result = run_job(&args, &provider, chain.as_deref(), plan, journal, existing).await;
    let shutdown = provider.shutdown().await;
    result?;
    shutdown?;
    Ok(())
}
/// Sends this approved transaction once more, and says why the source does not take
/// it. `None`: it did, or gave no clear answer.
async fn refused(chain: &dyn RecoveryChain, sweep: &Sweep) -> Result<Option<String>> {
    use konsensus_core::traits::chain::ChainError;
    let tx = sweep.tx().map_err(anyhow::Error::msg)?;
    let Err(ChainError::Backend(reason)) = chain.broadcast(&tx).await else {
        return Ok(None);
    };
    // One that is in a block or a mempool already is refused by some sources too.
    let shown = chain.transaction(tx.compute_txid()).await;
    Ok((!matches!(shown, Ok(Some(_)))).then_some(reason))
}
async fn run_job(
    args: &MoveHomeArgs,
    provider: &LdkProvider,
    chain: Option<&dyn RecoveryChain>,
    plan: Plan,
    journal: PathBuf,
    existing: Option<Job>,
) -> Result<()> {
    let node = provider.node();
    anyhow::ensure!(
        node.node_id().to_string() == plan.node_id,
        "live node identity mismatch"
    );
    tokio::task::block_in_place(|| node.sync_wallets())?;
    let mut backend = LdkBackend { node };
    show_preview(&plan, &backend.snapshot().map_err(anyhow::Error::msg)?)?;
    if let Some(job) = &existing {
        for (txid, confirmations) in job.sweep_status(&backend).map_err(anyhow::Error::msg)? {
            println!("Saved sweep {txid}: {confirmations}/6 confirmations (zero is queued/unconfirmed/unknown).");
        }
        for (txid, by, n) in job.overtaken(&backend).map_err(anyhow::Error::msg)? {
            println!("{}", overtaken(&txid, &by, n));
        }
    }
    if args.cancel {
        let job = existing.context("there is no move-home to cancel")?;
        owner_confirm("CANCEL MOVE HOME")?;
        let kept = job.cancel(&backend).map_err(anyhow::Error::msg)?;
        println!("Move home cancelled. This box closed nothing and sent nothing. A channel that is no longer listed above was closed by the other side; its money comes to this wallet. The old journal is kept as {}. `konsensus start` works again.", kept.display());
        return Ok(());
    }
    if !args.confirm {
        if let Some(job) = existing {
            println!("Existing migration to {}. Resume with --confirm, the same destination and fee rate.", job.plan().destination);
        }
        if !backend
            .snapshot()
            .map_err(anyhow::Error::msg)?
            .waiting_for_channels()
        {
            match backend.prepare_sweep(&plan) {
                Ok(sweep) => println!(
                    "Current sweep preview: {} sats to destination; {} sats fee.",
                    sweep.validate(&plan).map_err(anyhow::Error::msg)?,
                    sweep.fee_sats
                ),
                Err(e) => println!("Sweep not currently constructible: {e}. No sweep authorized."),
            }
        }
        println!("Preview only: no close or destination sweep requested. Use --confirm on the owner console to begin/resume.");
        return Ok(());
    }
    owner_confirm(&format!("MOVE HOME {}", plan.destination))?;
    let mut job = match existing {
        Some(job) => job,
        None => Job::begin(&journal, plan).map_err(anyhow::Error::msg)?,
    };
    let lapsed = job.lapsed_force_consents();
    if !lapsed.is_empty() {
        println!("An earlier version saved a consent to close one-sided and never carried it out: {lapsed:?}. It does not count any more. This now closes together with the other box as soon as that is connected. If it will not come back, add --force-close and --confirm-force-close; what that means is said before you type it.");
    }
    if !args.force_close.is_empty() {
        let selected: BTreeSet<_> = args.force_close.iter().map(|id| plain_id(id)).collect();
        println!("Force-close spends CURRENT live state, costs more, and may lock funds for CSV/HTLC delays. Channels: {selected:?}");
        let channels = backend.snapshot().map_err(anyhow::Error::msg)?.channels;
        let delays = channels.iter().filter(|c| selected.contains(&c.id));
        let delay = delays.filter_map(|c| c.close_delay_blocks).max();
        println!("{}", one_sided_close_waits(delay, chrono::Utc::now()));
        owner_confirm(&format!(
            "FORCE CLOSE {}",
            selected.iter().cloned().collect::<Vec<_>>().join(",")
        ))?;
        job.approve_force(&selected, &backend)
            .map_err(anyhow::Error::msg)?;
    }
    loop {
        tokio::task::block_in_place(|| node.sync_wallets())
            .context("chain sync failed; migration retained, no new sweep attempted")?;
        let lock = node.onchain_operation_lock();
        let guard = lock.lock().await;
        let progress = job.advance(&mut backend).map_err(anyhow::Error::msg)?;
        match progress {
            Progress::Waiting {
                snapshot,
                close_errors,
            } => {
                println!(
                    "Waiting for channel closes/claims (not complete): {}",
                    serde_json::to_string(&snapshot)?
                );
                if let Some(line) = release_line(&snapshot, chrono::Utc::now()) {
                    println!("{line}");
                }
                for error in close_errors {
                    println!("Close pending/error: {error}");
                }
            }
            Progress::SweepPreview(sweep) => {
                let amount = sweep.validate(job.plan()).map_err(anyhow::Error::msg)?;
                println!(
                    "Sweep preview: {amount} sats to {}, fee {} sats; txid {}. No change output.",
                    job.plan().destination,
                    sweep.fee_sats,
                    sweep.txid().map_err(anyhow::Error::msg)?
                );
                if let Some(chain) = chain {
                    crate::recover_cmd::ensure_taken(chain, &sweep).await?;
                }
                owner_confirm(&format!(
                    "SEND {amount} FEE {} TO {}",
                    sweep.fee_sats,
                    job.plan().destination
                ))?;
                job.approve_sweep(&sweep, &backend)
                    .map_err(anyhow::Error::msg)?;
                println!("Sweep consent saved. Broadcast/confirmation is still pending.");
            }
            Progress::Confirming {
                txid,
                confirmations,
            } => {
                println!("Sweep {txid}: {confirmations}/6 confirmations. Zero means queued, unconfirmed or unknown; broadcast acceptance is not assumed.");
                if let (0, Some(chain), Some(sweep)) = (confirmations, chain, job.sweep(&txid)) {
                    if let Some(reason) = refused(chain, sweep).await? {
                        println!("{}", not_taken(&txid, &reason, job.plan(), rate_of(sweep)?));
                    }
                }
            }
            Progress::Overtaken {
                txid,
                by,
                confirmations,
            } => println!("{}", overtaken(&txid, &by, confirmations)),
            Progress::Complete => {
                for (txid, by, n) in job.overtaken(&backend).map_err(anyhow::Error::msg)? {
                    println!("{}", overtaken(&txid, &by, n));
                }
                println!("Move home complete in the current synced chain view: no channels, claims, pending sweeps or wallet balance; every migration sweep, or the transaction that spent its coins, has at least 6 confirmations. Retain the seed and live store for reorgs/late payments. Normal startup remains locked.");
                return Ok(());
            }
        }
        drop(guard);
        tokio::select! {
            _ = tokio::signal::ctrl_c() => { println!("Paused. Keep this live store; resume the same command with --confirm."); return Ok(()); }
            _ = tokio::time::sleep(Duration::from_secs(10)) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    #[test]
    fn consent_is_exact_and_destination_bound() {
        assert!(validate_confirmation("MOVE HOME a", "MOVE HOME b").is_err());
        assert!(validate_confirmation("MOVE HOME a", "yes").is_err());
        assert!(validate_confirmation("MOVE HOME a", "MOVE HOME a").is_ok());
        assert!(validate_confirmation("FORCE CLOSE 1", "MOVE HOME a").is_err());
    }
    #[test]
    fn the_four_weeks_are_said_before_the_consent_and_while_waiting() {
        let now = "2026-12-25T00:00:00Z".parse().unwrap();
        let text = one_sided_close_waits(Some(2016), now);
        for part in [
            "channel, 2016 blocks",
            "4038 more",
            "6054 blocks",
            "6 February 2027",
            "NOTHING home",
            "`--cancel` are refused",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        let mut snapshot = Snapshot::default();
        assert_eq!(release_line(&snapshot, now), None);
        snapshot.pending_sweeps = 1;
        snapshot.blocks_until_released = Some(150);
        let text = release_line(&snapshot, now).unwrap();
        assert!(
            text.contains("150 blocks") && text.contains("27 December 2026"),
            "{text}"
        );
        assert!(text.contains("you may stop"), "{text}");
        // A second close whose money is in no block yet has its whole wait ahead.
        snapshot.pending_sweeps = 2;
        snapshot.unconfirmed_sweeps = 1;
        let text = release_line(&snapshot, now).unwrap();
        assert!(
            text.contains("another close") && !text.contains("you may stop"),
            "{text}"
        );
        snapshot.unconfirmed_sweeps = 0;
        snapshot.lightning_claims = 1;
        let text = release_line(&snapshot, now).unwrap();
        assert!(text.contains("keep this command running"), "{text}");
    }
    #[test]
    fn a_rate_is_held_to_the_ceiling_in_the_config() {
        let config = |line: &str| -> LightningConfig {
            toml::from_str(&format!("backend = 'ldk'\n{line}")).unwrap()
        };
        let default = config("");
        assert!(within_the_ceiling(&default, 300).is_ok());
        let error = within_the_ceiling(&default, 301).unwrap_err().to_string();
        assert!(error.contains("ceiling of 300 sat/vB"), "{error}");
        let own = config("max_onchain_fee_rate_sat_per_vb = 20");
        assert!(within_the_ceiling(&own, 20).is_ok());
        let error = within_the_ceiling(&own, 21).unwrap_err().to_string();
        assert!(error.contains("--fee-rate 20"), "the way on: {error}");
    }
    #[test]
    fn a_send_that_nobody_takes_is_said_with_the_way_on() {
        let plan = Plan::new(
            "node".into(),
            "regtest",
            "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
            2,
            None,
        )
        .unwrap();
        let text = not_taken("ab12", "min relay fee not met", &plan, 5);
        for part in [
            "ab12",
            "NOT sent",
            "min relay fee not met",
            "NEW directory",
            "--send-everything-to mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
            "above 5",
            "this move ends",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        let text = overtaken("ab12", "cd34", 2);
        for part in ["ab12 can not arrive", "cd34", "2/6", "somebody else has"] {
            assert!(text.contains(part), "{part}: {text}");
        }
    }
    #[test]
    fn the_rate_to_beat_is_the_one_of_the_approved_sweep() {
        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![Default::default()],
            output: vec![],
        };
        let sweep = |fee_sats| konsensus_lightning::move_home::Sweep {
            transaction: bitcoin::consensus::encode::serialize_hex(&tx),
            fee_sats,
        };
        let size = tx.vsize() as u64;
        assert_eq!(rate_of(&sweep(5 * size)).unwrap(), 5);
        assert_eq!(rate_of(&sweep(5 * size + 1)).unwrap(), 6);
    }
    #[tokio::test]
    async fn a_box_whose_chain_source_cannot_be_asked_still_gets_home() {
        use crate::config::ChainConfig;
        let network = bitcoin::Network::Regtest;
        assert!(source_to_ask(&ChainConfig::Mock, network).await.is_none());
        let broken = ChainConfig::Bitcoind(konsensus_chain::BitcoindConfig {
            rpc_host: "not a host".into(),
            rpc_port: 1,
            cookie_file: None,
            rpc_user: None,
            rpc_password_file: None,
        });
        assert!(source_to_ask(&broken, network).await.is_none());
    }
    #[test]
    fn cancel_stands_alone_and_needs_no_destination() {
        use crate::cli::Cli;
        let parse = |extra: &[&str]| {
            Cli::try_parse_from([&["konsensus", "move-home"], extra].concat()).is_ok()
        };
        assert!(parse(&["--cancel"]));
        assert!(parse(&["--destination", "a"]));
        assert!(!parse(&[]), "a destination is still needed to move");
        assert!(!parse(&["--cancel", "--destination", "a"]));
        assert!(!parse(&["--cancel", "--confirm"]));
        assert!(!parse(&[
            "--cancel",
            "--confirm",
            "--force-close",
            "1",
            "--confirm-force-close"
        ]));
    }
    #[test]
    fn force_flag_requires_separate_confirmation_flag() {
        use crate::cli::Cli;
        assert!(Cli::try_parse_from([
            "konsensus",
            "move-home",
            "--destination",
            "a",
            "--confirm",
            "--force-close",
            "1"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "konsensus",
            "move-home",
            "--destination",
            "a",
            "--confirm",
            "--force-close",
            "1",
            "--confirm-force-close"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "konsensus",
            "move-home",
            "--destination",
            "a",
            "--owner-token",
            "device-budget"
        ])
        .is_err());
    }
}
