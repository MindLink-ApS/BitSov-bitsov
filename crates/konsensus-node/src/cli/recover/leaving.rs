//! Leave a restored box: every on-chain coin of its words goes to one address.
//! No hub, no channel partner. Only a store that this recovery itself created
//! is ever opened, and only for the money of a channel that its last test made.
use super::*;
use crate::move_home_cmd::about;
use konsensus_lightning::recover::{
    ensure_verification_store, Approved, Fate, Keep, LastTest, Leaving, Store,
};

pub(super) async fn run(
    mut job: Job,
    to: Plan,
    config: &NodeConfig,
    storage: &Path,
    mnemonic: &str,
    seed: &[u8; 64],
    channel_keys: &RecoveryKeys,
) -> Result<()> {
    anyhow::ensure!(
        !job.done(),
        "recovery is complete and this box starts normally, perhaps with a new channel. To leave it: run konsensus recover --confirm once more for channels that closed late, then konsensus move-home"
    );
    let chain = chain(&config.chain, Network::from_str(&to.network)?).await?;
    let nothing_sent = job.sent().map_err(anyhow::Error::msg)?.sends.is_empty();
    let mut told = std::collections::HashMap::new();
    // At every run: what this box closed itself comes home through its store alone.
    let words = (storage, mnemonic);
    let Some(mut last_test) = look(&mut job, config, words, chain.as_ref(), &mut told).await?
    else {
        return Ok(());
    };
    if let Some(text) = not_finished(&last_test) {
        println!("{text}");
    }
    if let (Some(consent), true) = (to_leave(&last_test.test), nothing_sent) {
        println!("{}", stays_behind(&last_test));
        crate::move_home_cmd::owner_confirm(&consent)?;
    }
    if matches!(config.chain, ChainConfig::Esplora { .. }) {
        println!("This asks your Esplora service about at least 4000 addresses each time, one request each. It learns them, and its rate limits apply.");
    }
    println!("Looking for all on-chain money of these words, closed channels included. On a real network this usually takes some minutes, on a small computer up to half an hour.");
    let mut passes = 0;
    let mut seen = Seen::default();
    loop {
        // First what is approved: this sends, and the reading after it does not.
        let approved = job
            .settle_approved(chain.as_ref())
            .await
            .map_err(anyhow::Error::msg)?;
        tell(&approved, &mut told);
        let reading = StillReading::chain();
        let (step, approved) = job
            .advance_leaving(chain.as_ref(), seed, channel_keys, &to)
            .await
            .map_err(anyhow::Error::msg)?;
        drop(reading);
        tell(&approved, &mut told);
        if look_again(&step, &last_test.test, passes, &mut seen) {
            passes += 1;
            match look(&mut job, config, words, chain.as_ref(), &mut told).await? {
                Some(left) => last_test = left,
                None => return Ok(()),
            }
            if let Some(text) = not_finished(&last_test) {
                println!("{text}");
            }
            continue;
        }
        match step {
            Leaving::Waiting => {
                if passes % SAY_AGAIN == 0 {
                    // Said a moment ago, if this is the first pass.
                    let refused = approved.iter().filter(|a| matches!(a.fate, Fate::Refused(_)));
                    for a in refused.filter(|_| passes > 0) {
                        println!("{}", line(a));
                    }
                    if let Some(text) = waits_for(&approved) {
                        println!("{text}");
                    }
                }
                passes += 1;
            }
            Leaving::Unconfirmed { sats } => println!("{sats} sats are on their way to this box and not in a block yet. Waiting for them."),
            Leaving::Preview { sends, too_small, later, kept: whole } => {
                let again = sends.iter().map(|send| job.instead_of(&send.inputs));
                let again: Vec<_> = again.collect::<Result<_, _>>().map_err(anyhow::Error::msg)?;
                let can_go = last_test.keep.as_ref().and_then(|_| can_still_go(&approved, &again));
                let back = sends.iter().filter_map(|send| send.kept.as_ref());
                let stays = whole + back.map(|kept| kept.value.to_sat()).sum::<u64>();
                if let Some(text) = comes_later(later) {
                    println!("{text}");
                }
                for send in sends {
                    let amount = send.sats(&to).map_err(anyhow::Error::msg)?;
                    let fee = send.sweep.fee_sats;
                    let kept = send.kept.as_ref().map_or(0, |kept| kept.value.to_sat());
                    let total = amount + fee + kept;
                    let txid = send.sweep.txid().map_err(anyhow::Error::msg)?;
                    if let Some(text) = instead(&job, &send.inputs)? {
                        println!("{text}");
                    }
                    println!("{} here: {total} sats in {} coin(s) on {}.\nYou receive {amount} sats at {}.\nFee {fee} sats, {:.1} % of it, at {} sat/vB.\nTransaction {txid}", if send.channel_money { "Money of closed channels" } else { "On-chain money" }, send.inputs.len(), to.network, to.destination, fee as f64 * 100.0 / total as f64, to.fee_rate_sat_vb);
                    if kept > 0 {
                        println!("{kept} sats of it come back to this box.");
                        if let Some(text) = instead_of_a_deposit(&last_test) {
                            println!("{text}");
                        }
                    }
                    for text in [for_the_fee(stays, &last_test), can_go.clone()].into_iter().flatten() {
                        println!("{text}");
                    }
                    ensure_taken(chain.as_ref(), &send.sweep).await?;
                    crate::move_home_cmd::owner_confirm(&format!("SEND {amount} FEE {fee} TO {}", to.destination))
                        .with_context(|| format!("transaction {txid} was not approved and is not sent. What you approved before stays approved; run the same command again to follow it"))?;
                    job.approve_leaving(chain.as_ref(), &to, send).await.map_err(|e| anyhow::anyhow!("transaction {txid} was not sent now: {e}. What you approved before stays approved. Run the same command again: it says where each one is"))?;
                    // Sent at once: the next question must not hold it back.
                    let approved = job.settle_approved(chain.as_ref()).await.map_err(anyhow::Error::msg)?;
                    tell(&approved, &mut told);
                }
                if too_small.coins > 0 {
                    println!("{} sats in {} coin(s) stay on this box: they cost more to send than they are worth.", too_small.sats, too_small.coins);
                }
            }
            Leaving::Empty { too_small, kept, store } => {
                let arrived: Vec<_> = approved.iter().filter(|a| a.leaves_box && a.fate == Fate::Final).map(|a| a.sats).collect();
                let doubtful: Vec<_> = approved.iter().filter(|a| a.leaves_box && a.fate == Fate::Unseen).map(|a| a.sats).collect();
                println!("{} sats have arrived in {} transaction(s). On-chain money left here: {} sats{}.", arrived.iter().sum::<u64>(), arrived.len(), too_small.sats, if too_small.coins > 0 { ", which cost more to send than they are worth at this fee rate" } else { "" });
                if let Some(text) = for_the_fee(kept, &last_test) {
                    println!("{text}{}", if kept > 0 { later_sent(&last_test.test) } else { "" });
                }
                if store > 0 {
                    println!("{store} sats of the channel of the last test are not part of that yet. This box collects them itself: run this same command again after some blocks, and it sends them out too. {KEEP_DIRECTORY}");
                }
                if !doubtful.is_empty() {
                    println!("Of {} sats in {} transaction(s) it is NOT known whether they arrived; see above.", doubtful.iter().sum::<u64>(), doubtful.len());
                }
                let sent = job.sent().map_err(anyhow::Error::msg)?;
                if sent.sends.is_empty() && !sent.channel_money && too_small.coins == 0 && kept + store == 0 {
                    println!("{}", nothing_found(&job.plan().node_id, config));
                }
                println!("{} A channel that a partner has not closed yet is not in these sums: to bring it home, run konsensus recover --confirm with the partners in the config and --destination {}{}.", if sent.channel_money { "Money of closed channels was sent too." } else { "No money of closed channels was found." }, job.plan().destination, if to.fee_rate_sat_vb == 2 { String::new() } else { format!(" --fee-rate {}", to.fee_rate_sat_vb) });
                if job.verification().is_some() && sent.sends.is_empty() {
                    println!("{HUB_FIRST_OFF}");
                }
                println!("{OWN_CLOSE}");
                if let Some(text) = not_finished(&last_test) {
                    println!("This is NOT finished. {text}");
                }
                println!("Keep the words: money that arrives later, also from a channel that closes later, can be sent with this same command. This box does not start again. {NEW_BOX}");
                return Ok(());
            }
        }
        tokio::select! {
            _ = tokio::signal::ctrl_c() => { println!("Paused. Run the same command again to go on; an approved transaction is sent again unchanged, never a second one."); return Ok(()); }
            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
        }
    }
}

/// While the hub of the last test is selected, that test comes before the partners.
const HUB_FIRST_OFF: &str = "If the hub of the last test is gone, first set `enabled = false` in [lightning.liquidity] of the config. Then the other partners are met.";

/// Words alone start a box again only after recovery brought channel money home.
const NEW_BOX: &str = "A new box needs new words: `konsensus init` in a new directory. These words cannot start one, unless a partner still holds a channel with them.";

/// Said before the consent, so that the sum below is not taken for everything.
fn comes_later((coins, sats): (usize, u64)) -> Option<String> {
    (coins > 0).then(|| format!("This is NOT everything yet. Only the 1,000 largest coins go now, because a larger transaction is not passed on. {sats} sats in {coins} more coin(s) stay here for now. They are offered after these have arrived; if you stop before that, run the same command again."))
}

/// A pass takes half a minute or more: about every ten minutes.
const SAY_AGAIN: u32 = 20;
/// Without one that is refused: it is not on its way to any confirmation.
fn waits_for(approved: &[Approved]) -> Option<String> {
    let done = |fate: &Fate| {
        matches!(
            fate,
            Fate::Final | Fate::Unseen | Fate::Overtaken | Fate::Refused(_)
        )
    };
    let open = approved.iter().filter(|a| !done(&a.fate));
    let ids: Vec<_> = open.map(|a| a.txid.as_str()).collect();
    (!ids.is_empty()).then(|| format!(
        "Waiting for {} approved transaction(s) to have 6 confirmations: {}. You may stop with Ctrl-C and run the same command again.",
        ids.len(),
        ids.join(", ")
    ))
}

/// One true line for each approved transaction, again when it changes.
fn tell(approved: &[Approved], told: &mut std::collections::HashMap<String, Fate>) {
    for a in approved {
        if told.insert(a.txid.clone(), a.fate.clone()).as_ref() != Some(&a.fate) {
            println!("{}", line(a));
        }
    }
}
fn line(a: &Approved) -> String {
    let what = format!(
        "Transaction {} ({} sats to {})",
        a.txid, a.sats, a.destination
    );
    match &a.fate {
        Fate::Final => format!("{what}: arrived, 6 confirmations or more."),
        Fate::Confirming(n) => format!("{what}: sent, {n}/6 confirmations."),
        Fate::WaitsFor(id) => format!("{what}: approved and saved, NOT sent yet. It spends money of transaction {id}, which is in no block now. It is sent as soon as that is in a block."),
        Fate::Refused(reason) => format!("{what}: approved and saved, NOT sent: the chain source did not take it ({reason}). It is tried again every 30 seconds while this runs, and when you run this again. If its fee is too low for now, that can last until fees fall. Its coins are untouched, and it does not hold back other money. {}.", if a.leaves_box { format!("To pay more, stop this and run it again with exactly --send-everything-to {} and a higher --fee-rate: it offers the same coins again, with a line of its own to type. Only one of the two transactions can ever arrive", a.destination) } else { "To pay more, run `konsensus recover --confirm` as before, without --send-everything-to, with a higher --fee-rate".into() }),
        Fate::Unseen => format!("{what}: its coins are spent, but this chain source does not show the transaction. Either it arrived long ago and was spent on from there, or another copy of these words spent the coins. Look in the wallet at that address. It is never sent a second time."),
        Fate::Overtaken => format!("{what}: can NOT arrive as long as another transaction holds one of its coins, perhaps the close of a channel by this box itself. What is still yours of it is offered again, with a new line to type. From then on this one is never sent."),
        Fate::Unknown(reason) => format!("{what}: approved and saved, but the chain source gave no answer about it ({reason}). It is NOT known whether it was sent. It is asked again."),
    }
}

/// What the store of the last test said, and when.
#[derive(Default)]
struct Left {
    test: LastTest,
    height: u32,
    at: chrono::DateTime<chrono::Utc>,
    keep: Option<Keep>,
    store: Option<Store>,
    /// Approved coins that this store itself has spent, and with what.
    spends: Vec<(bitcoin::OutPoint, bitcoin::Txid)>,
}

/// Runs the store of the last test, if there is one, and passes on what it says.
/// `None`: the owner paused.
async fn look(
    job: &mut Job,
    config: &NodeConfig,
    (storage, mnemonic): (&Path, &str),
    chain: &dyn RecoveryChain,
    told: &mut std::collections::HashMap<String, Fate>,
) -> Result<Option<Left>> {
    let Some(verification) = job.verification() else {
        return Ok(Some(Left::default()));
    };
    let store_id = verification.store_id.clone();
    // First what is approved. Its coins belong to it, also when it does not go
    // out now: that store must not pay the fee of a close with them.
    let approved = job
        .settle_approved(chain)
        .await
        .map_err(anyhow::Error::msg)?;
    tell(&approved, told);
    let promised = job.promised();
    let approved = job.approved_coins();
    let left = look_at_last_test(
        config, storage, mnemonic, &store_id, chain, promised, &approved,
    )
    .await?;
    match &left {
        Some(left) => {
            job.taken_by_store(&left.spends)
                .map_err(anyhow::Error::msg)?;
            job.know_store(left.store.clone());
            job.keep_for_close(left.keep.clone());
        }
        None => println!("Paused. Run the same command again to go on."),
    }
    Ok(left)
}

/// What was here at the last look.
#[derive(Default)]
struct Seen {
    /// Kept for a fee when nothing else was left.
    kept: u64,
    /// Collected by the store of the last test.
    store: u64,
    /// In the wallet before a preview.
    wallet: u64,
}
/// Whether that store has something to do now.
fn look_again(step: &Leaving, test: &LastTest, passes: u32, seen: &mut Seen) -> bool {
    match step {
        // A deposit of any size is first of all for the fee, before it is offered.
        Leaving::Preview { sends, kept, .. } => {
            let coins = sends.iter().filter(|send| !send.channel_money);
            let coins = coins.flat_map(|send| &send.inputs);
            let wallet = kept + coins.map(|coin| coin.txout.value.to_sat()).sum::<u64>();
            let more = (test.no_fee_coin || test.low_fee) && wallet > seen.wallet;
            seen.wallet = wallet;
            more
        }
        // A close in no block yet. Its fee only goes up while the store runs.
        Leaving::Waiting | Leaving::Unconfirmed { .. } if test.busy && !test.no_fee_coin => true,
        // The owner's deposit can have come meanwhile.
        Leaving::Waiting => test.no_fee_coin && passes % SAY_AGAIN == SAY_AGAIN - 1,
        Leaving::Empty { kept, store, .. } => {
            let more = test.no_fee_coin && *kept > seen.kept || *store > seen.store;
            (seen.kept, seen.store) = (*kept, *store);
            more
        }
        _ => false,
    }
}

/// Runs the store that the last test made while a close in it needs that: until
/// its money is in the wallet, or only waits for a delay. `None`: the owner paused.
/// `promised`: coins of transactions that are approved. That store leaves them alone.
async fn look_at_last_test(
    config: &NodeConfig,
    storage: &Path,
    mnemonic: &str,
    store_id: &str,
    chain: &dyn RecoveryChain,
    promised: Vec<bitcoin::OutPoint>,
    approved: &[bitcoin::OutPoint],
) -> Result<Option<Left>> {
    if !storage.join("ldk_node_data.sqlite").exists() {
        return Ok(Some(Left::default()));
    }
    ensure_verification_store(storage, store_id).map_err(anyhow::Error::msg)?;
    println!("Checking what the last test of this recovery left in this box.");
    let provider = LdkProvider::new_for_leaving(
        ldk_config(config, storage.to_path_buf(), mnemonic)?,
        std::sync::Arc::new(|| false),
        promised,
    )
    .await?;
    let result = async {
        let node = provider.node();
        let store = |left: Left| -> Result<Option<Left>> {
            let store = Store::of(node).map_err(anyhow::Error::msg)?;
            let spends = node.move_home_spends(approved);
            Ok(Some(Left { store: Some(store), spends, ..left }))
        };
        // Without a channel there is nothing to ask the chain source about, and
        // the first reading of a wallet can take very long.
        if LastTest::nothing_in(node).map_err(anyhow::Error::msg)? {
            return store(Left::default());
        }
        let mut until = None;
        loop {
            tokio::task::block_in_place(|| node.sync_wallets())
                .context("the channel of the last test could not be looked at. Nothing more was sent. Run the same command again")?;
            let test = LastTest::of(node, chain).await.map_err(anyhow::Error::msg)?;
            let height = node.status().current_best_block.height;
            // One that never gets into a block must not hold the other money for
            // ever. Without a coin for its fee it does not even go out.
            if !test.busy || test.no_fee_coin || height >= *until.get_or_insert(height + BLOCKS_FOR_A_CLOSE) {
                let keep = match test.fee_sats {
                    0 => None,
                    // The first one: the same at every run, and every look finds it.
                    sats => Some(Keep { sats, address: node.first_onchain_address()? }),
                };
                return store(Left { test, height, at: chrono::Utc::now(), keep, ..Default::default() });
            }
            println!("The channel of the last test is closed or closes now, and its {} sats are not back in a block yet. Waiting for that, for some blocks at most, before anything else is sent.", test.closed_sats + test.open_sats);
            tokio::select! {
                _ = tokio::signal::ctrl_c() => return Ok(None),
                _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
        }
    }
    .await;
    let shutdown = provider.shutdown().await;
    let left = result?;
    shutdown?;
    Ok(left)
}
/// The line to type for a channel that only the hub can still close. Money of a
/// channel that this box closed, or will close, is never left: nothing but this box
/// can claim it.
fn to_leave(left: &LastTest) -> Option<String> {
    (left.open_sats > 0 && left.closes_at.is_none())
        .then(|| format!("LEAVE {} SATS IN THE CHANNEL", left.open_sats))
}
const KEEP_DIRECTORY: &str = "KEEP THIS DIRECTORY until that is done: only its data can claim these sats, not the words alone.";
const WHY_KEPT: &str = "if this box has to close the channel of its last test, only a coin of this box can pay the fee of that.";

/// What this box itself still has to do for the money of the last test.
fn not_finished(left: &Left) -> Option<String> {
    let test = &left.test;
    if let Some(at) = test.closes_at {
        let blocks = at.saturating_sub(left.height).max(1);
        return Some(format!("A payment is still under way in the channel of the last test, with {} sats of yours. They are NOT part of what is sent now. If that payment does not end, this box itself closes the channel, but only while it runs, from block {at} on: in {}. Run this same command again then: it closes the channel, collects the sats and sends them out too. The fee of that can take {} sats, from a coin of this box.{} {KEEP_DIRECTORY}", test.open_sats, about(blocks, left.at), test.fee_sats, dear(test)));
    }
    let sats = test.closed_sats;
    let before = test.claim_before.map(|height| {
        let blocks = height.saturating_sub(left.height).max(1);
        format!(" That must be done before block {height}, in {}: from then on the hub can take a payment that is part of these sats.", about(blocks, left.at))
    });
    let before = before.unwrap_or_default();
    let doubtful = match test.doubtful_sats {
        0 => String::new(),
        sats => format!(" {sats} sats are on their way to this box, but they are too few, or their fee is low or not known here, so they can be too late. If you have just sent enough with a high fee, wait for that. If not:"),
    };
    let dear = dear(test);
    if let (true, Some(keep)) = (test.no_fee_coin, &left.keep) {
        let what = format!("This box closed the channel of the last test, but a transaction for that is NOT sent: its fee must be paid with a coin of this box, and there is none that is free for it and large enough. {sats} sats wait for this.");
        if test.arriving_sats > 0 {
            return Some(format!("{what} {} sats for it are on their way to this box, so do not send more. After one confirmation this same command sends that transaction.{before} {KEEP_DIRECTORY}", test.arriving_sats));
        }
        return Some(format!("{what}{doubtful} Send {} sats to {}, an address of this box, with a high fee, wait for one confirmation, and run this same command again: it sends that transaction, collects the sats and sends out what is left of your coin too.{before}{dear} {KEEP_DIRECTORY}", keep.sats, keep.address));
    }
    if let (true, Some(keep)) = (test.low_fee, &left.keep) {
        let what = format!("This box closed the channel of the last test. The transaction for that is sent, but with a low fee, because no coin of this box is free and large enough to add more. {sats} sats wait for it.");
        return Some(if test.arriving_sats > 0 {
            format!("{what} {} sats for it are on their way to this box, so do not send more. After one confirmation this same command raises the fee.{before} {KEEP_DIRECTORY}", test.arriving_sats)
        } else {
            let first = if before.is_empty() {
                " It can go into a block as it is: run this same command again later. If that takes too long:"
            } else {
                ""
            };
            format!("{what}{first}{doubtful} Send {} sats to {}, an address of this box, with a high fee, wait for one confirmation, and run this same command again: it raises the fee, collects the sats and sends out what is left of your coin too.{before}{dear} {KEEP_DIRECTORY}", keep.sats, keep.address)
        });
    }
    let free = match test.blocks.filter(|_| before.is_empty()) {
        Some(blocks) => format!("They are free in {}. Run this same command again then", about(blocks, left.at)),
        None => "A transaction for that is in no block yet, and this box can raise its fee only while this command runs. Run it again soon".into(),
    };
    (sats > 0).then(|| format!("A channel of the last test is closed, and {sats} sats of it are not back in the wallet of this box yet. They are NOT part of what is sent now. {free}: it collects them and sends them out too.{before} {KEEP_DIRECTORY}"))
}
/// The owner decides whether to pay more than it brings back.
fn dear(test: &LastTest) -> String {
    let sats = test.open_sats + test.closed_sats;
    if test.cost_sats <= sats {
        return String::new();
    }
    format!(" NOTE: at the fees of today it takes about {} sats, more than the {sats} sats that it is for. Fees can fall again; if you can wait, wait for that.", test.cost_sats)
}
/// Before a send that itself brings back the coin that [`not_finished`] asks for. It
/// has only the fee of the send, so it is no answer where the hub can be faster.
fn instead_of_a_deposit(left: &Left) -> Option<&'static str> {
    let test = &left.test;
    let missing = test.no_fee_coin || test.low_fee;
    (missing && test.claim_before.is_none()).then_some("They can pay the fee that is missing: if you approve this, do not send a coin to this box yourself, and run this same command again after one confirmation.")
}
/// Approved sends that no source takes now, for as long as that lasts. `again`: those
/// that are offered once more now.
fn can_still_go(approved: &[Approved], again: &[Option<String>]) -> Option<String> {
    let refused = approved.iter().filter(|a| {
        a.leaves_box
            && matches!(a.fate, Fate::Refused(_))
            && !again.iter().flatten().any(|id| *id == a.txid)
    });
    let lines: Vec<_> = refused
        .map(|a| {
            let stays = match a.kept {
                0 => "nothing of them stays here".into(),
                sats => format!("only {sats} sats of them stay here"),
            };
            format!("Transaction {} is still approved, although the chain source does not take it now. Its coins are not counted here: if it is taken, they go too, and {stays}.", a.txid)
        })
        .collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}
/// The way on when the hub went away after it opened the channel of the last test.
fn stays_behind(left: &Left) -> String {
    let fee = left.keep.as_ref().map(|keep| format!("\nA part of your on-chain money stays here too, {} to {} sats if there is so much: {WHY_KEPT} Before each transaction you see how much.", keep.sats, keep.sats * 2));
    format!("The last test of this recovery opened a channel in this box, and {} sats are in it. They are NOT part of what is sent now.\nIf the hub answers, better stop here: finish with `konsensus recover --confirm`, without --send-everything-to, then leave with konsensus move-home, which brings these sats too.\nIf the hub is gone, go on. When the hub closes that channel, the sats come to an address of these words, and this same command, run again, finds and sends them. If the hub never closes it, they stay there. Keep this directory: this box may have to close the channel itself.{}{}", left.test.open_sats, fee.unwrap_or_default(), dear(&left.test))
}
/// Said before each consent and at the end: what really stays here for the fee of a
/// close, and what the owner can do if that is too little.
fn for_the_fee(stays: u64, left: &Left) -> Option<String> {
    let keep = left.keep.as_ref()?;
    let here = (stays > 0)
        .then(|| format!("{stays} sats of yours stay in this box on purpose: {WHY_KEPT}"));
    // Said with the deposit it takes, in `not_finished`.
    if stays >= keep.sats || left.test.no_fee_coin || left.test.low_fee {
        return here;
    }
    let here = here.unwrap_or_else(|| format!("NOTHING stays in this box for a fee: {WHY_KEPT}"));
    let Some(at) = left.test.closes_at else {
        return Some(format!("{here} That can take {} sats. If it comes to that, this command says so, and where to send them.", keep.sats));
    };
    Some(format!("{here} That can take {} sats. So send {} sats to {}, an address of this box, before block {at}.", keep.sats, keep.sats, keep.address))
}
/// When the money that stays for a fee goes too.
fn later_sent(left: &LastTest) -> &'static str {
    if left.open_sats > 0 && left.closes_at.is_none() {
        " When that channel is closed, this same command sends them too. If the hub is gone for good and you want them now: `konsensus restore` the words into a NEW directory and run --send-everything-to there. After that this box cannot pay for a close any more."
    } else {
        " When that is done, this same command sends them too."
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn coins_that_do_not_fit_are_named_before_the_consent() {
        assert_eq!(comes_later((0, 0)), None);
        let text = comes_later((7, 9_100)).unwrap();
        for part in [
            "NOT everything",
            "9100 sats in 7 more",
            "same command again",
        ] {
            assert!(text.contains(part), "{text}");
        }
    }
    fn left(test: LastTest) -> Left {
        let keep = (test.fee_sats > 0).then(|| Keep {
            sats: test.fee_sats,
            address: "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"
                .parse::<bitcoin::Address<_>>()
                .unwrap()
                .assume_checked(),
        });
        Left {
            test,
            height: 1_000,
            at: "2026-12-25T00:00:00Z".parse().unwrap(),
            keep,
            ..Default::default()
        }
    }
    fn has(text: &str, parts: &[&str]) {
        for part in parts {
            assert!(text.contains(part), "{part}: {text}");
        }
    }
    #[test]
    fn money_that_only_this_box_can_claim_is_never_left_and_has_a_date() {
        let open = LastTest {
            open_sats: 18_000,
            fee_sats: 25_000,
            ..Default::default()
        };
        assert_eq!(
            to_leave(&open).as_deref(),
            Some("LEAVE 18000 SATS IN THE CHANNEL")
        );
        assert_eq!(not_finished(&left(open)), None);
        let own = LastTest {
            closed_sats: 18_000,
            blocks: Some(144),
            ..Default::default()
        };
        assert_eq!(to_leave(&own), None);
        let text = not_finished(&left(own)).unwrap();
        has(
            &text,
            &[
                "18000 sats",
                "144 blocks",
                "26 December 2026",
                "same command again",
                "KEEP THIS DIRECTORY",
            ],
        );
        assert!(!text.contains("hub"), "{text}");
    }
    #[test]
    fn a_payment_under_way_is_no_channel_to_leave() {
        let test = LastTest {
            open_sats: 18_000,
            closes_at: Some(1_144),
            fee_sats: 25_000,
            ..Default::default()
        };
        assert_eq!(to_leave(&test), None, "this box will close it itself");
        has(
            &not_finished(&left(test)).unwrap(),
            &[
                "18000 sats",
                "from block 1144",
                "26 December 2026",
                "same command again",
                "can take 25000 sats",
                "KEEP THIS DIRECTORY",
            ],
        );
    }
    #[test]
    fn a_close_without_a_coin_for_its_fee_names_the_deposit() {
        let test = LastTest {
            closed_sats: 18_000,
            busy: true,
            fee_sats: 25_000,
            no_fee_coin: true,
            ..Default::default()
        };
        let text = not_finished(&left(test)).unwrap();
        has(
            &text,
            &[
                "NOT sent",
                "18000 sats wait",
                "none that is free",
                "Send 25000 sats to bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
                "one confirmation",
                "same command again",
            ],
        );
        assert!(!text.contains("on their way"), "{text}");
    }
    #[test]
    fn a_close_with_a_low_fee_names_what_speeds_it_up() {
        let test = LastTest {
            closed_sats: 18_000,
            busy: true,
            fee_sats: 25_000,
            low_fee: true,
            ..Default::default()
        };
        let text = not_finished(&left(test)).unwrap();
        has(
            &text,
            &[
                "is sent, but with a low fee",
                "Send 25000 sats to bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
                "one confirmation",
            ],
        );
        let coming = LastTest {
            arriving_sats: 25_000,
            ..test
        };
        let text = not_finished(&left(coming)).unwrap();
        has(&text, &["25000 sats for it are on their way"]);
        assert!(!text.contains("Send 25000"), "{text}");
        assert!(look_again(
            &Leaving::Waiting,
            &test,
            0,
            &mut Seen::default()
        ));
    }
    #[test]
    fn a_payment_that_waits_for_a_fee_has_its_last_block() {
        let test = LastTest {
            closed_sats: 38_000,
            busy: true,
            fee_sats: 25_000,
            no_fee_coin: true,
            claim_before: Some(1_018),
            ..Default::default()
        };
        has(
            &not_finished(&left(test)).unwrap(),
            &[
                "38000 sats wait",
                "Send 25000 sats",
                "block 1018",
                "hub can take",
            ],
        );
    }
    #[test]
    fn the_last_block_is_named_whatever_else_is_true() {
        let test = LastTest {
            closed_sats: 38_000,
            busy: true,
            fee_sats: 25_000,
            claim_before: Some(1_018),
            ..Default::default()
        };
        for no_fee_coin in [true, false] {
            for arriving_sats in [0, 25_000] {
                let test = LastTest {
                    no_fee_coin,
                    low_fee: !no_fee_coin,
                    arriving_sats,
                    ..test
                };
                let text = not_finished(&left(test)).unwrap();
                has(&text, &["block 1018", "hub can take"]);
                assert!(!text.contains("as it is"), "not to be waited for: {text}");
            }
        }
        // A delay runs too, for another part of the money. That is no reason to wait.
        let test = LastTest {
            blocks: Some(144),
            ..test
        };
        let text = not_finished(&left(test)).unwrap();
        has(&text, &["block 1018", "again soon"]);
        assert!(!text.contains("144 blocks"), "{text}");
    }
    #[test]
    fn a_deposit_that_is_on_its_way_is_not_asked_for_again() {
        let test = LastTest {
            closed_sats: 18_000,
            busy: true,
            fee_sats: 25_000,
            no_fee_coin: true,
            arriving_sats: 25_000,
            ..Default::default()
        };
        let text = not_finished(&left(test)).unwrap();
        has(
            &text,
            &["25000 sats for it are on their way", "one confirmation"],
        );
        assert!(!text.contains("Send "), "{text}");
    }
    #[test]
    fn the_store_runs_again_when_it_has_something_to_do() {
        let empty = |kept, store| Leaving::Empty {
            too_small: Default::default(),
            kept,
            store,
        };
        let test = |busy, no_fee_coin| LastTest {
            busy,
            no_fee_coin,
            ..Default::default()
        };
        let again = |step: &Leaving, test: LastTest, passes| {
            look_again(step, &test, passes, &mut Seen::default())
        };
        // Its close is in no block after some blocks. Only while it runs, its fee rises.
        for step in [Leaving::Waiting, Leaving::Unconfirmed { sats: 7 }] {
            assert!(again(&step, test(true, false), 0), "{step:?}");
            assert!(!again(&step, test(false, false), 0), "{step:?}");
            assert!(!again(&step, test(true, true), 0), "it waits for a coin");
        }
        assert!(again(&Leaving::Waiting, test(true, true), SAY_AGAIN - 1));
        // The coin that it asked for is here: once for each.
        let mut seen = Seen::default();
        assert!(!look_again(&empty(0, 0), &test(true, true), 0, &mut seen));
        assert!(look_again(
            &empty(25_000, 0),
            &test(true, true),
            0,
            &mut seen
        ));
        assert!(!look_again(
            &empty(25_000, 0),
            &test(true, true),
            0,
            &mut seen
        ));
        // And so is money that it collects.
        assert!(look_again(
            &empty(25_000, 9),
            &test(false, false),
            0,
            &mut seen
        ));
        assert!(!look_again(
            &empty(25_000, 9),
            &test(false, false),
            0,
            &mut seen
        ));
        assert!(!again(&empty(25_000, 0), test(false, false), 0));
        // A deposit larger than the fee would be offered. The store sees it first, once.
        let deposit = |kept| Leaving::Preview {
            sends: vec![],
            too_small: Default::default(),
            later: (0, 0),
            kept,
        };
        let mut seen = Seen::default();
        let looks = [100_000, 100_000, 25_000, 90_000]
            .map(|sats| look_again(&deposit(sats), &test(true, true), 0, &mut seen));
        assert_eq!(looks, [true, false, false, true]);
        assert!(!again(&deposit(100_000), test(true, false), 0));
    }
    #[test]
    fn a_coin_that_may_come_too_late_does_not_silence_the_request() {
        let test = LastTest {
            closed_sats: 38_000,
            busy: true,
            fee_sats: 25_000,
            no_fee_coin: true,
            claim_before: Some(1_018),
            doubtful_sats: 40_000,
            ..Default::default()
        };
        let own_close = LastTest {
            no_fee_coin: false,
            low_fee: true,
            ..test
        };
        for test in [test, own_close] {
            has(
                &not_finished(&left(test)).unwrap(),
                &[
                    "40000 sats are on their way",
                    "too late",
                    "Send 25000 sats to bcrt1",
                    "with a high fee",
                    "block 1018",
                ],
            );
        }
    }
    #[test]
    fn a_fee_above_what_it_brings_back_is_said_before_it_is_paid() {
        let cheap = LastTest {
            closed_sats: 18_000,
            fee_sats: 25_000,
            cost_sats: 2_400,
            no_fee_coin: true,
            ..Default::default()
        };
        assert!(!not_finished(&left(cheap)).unwrap().contains("NOTE"));
        let dear = LastTest {
            fee_sats: 180_000,
            cost_sats: 180_000,
            ..cheap
        };
        let words = "180000 sats, more than the 18000 sats";
        has(&not_finished(&left(dear)).unwrap(), &[words]);
        let open = LastTest {
            closed_sats: 0,
            open_sats: 18_000,
            no_fee_coin: false,
            ..dear
        };
        has(&stays_behind(&left(open)), &[words]);
        let at = LastTest {
            closes_at: Some(1_144),
            ..open
        };
        has(&not_finished(&left(at)).unwrap(), &[words]);
    }
    #[test]
    fn a_send_that_no_source_takes_is_said_with_what_would_stay() {
        let refused = |txid: &str, kept| Approved {
            txid: txid.into(),
            sats: 273_000,
            destination: "bcrt1home".into(),
            leaves_box: true,
            kept,
            fate: Fate::Refused("fee".into()),
        };
        let approved = [
            refused("ab12", 25_000),
            refused("cd34", 0),
            Approved {
                fate: Fate::Final,
                ..refused("ef56", 0)
            },
        ];
        let text = can_still_go(&approved, &[None]).unwrap();
        for part in [
            "ab12 is still approved",
            "only 25000 sats of them stay",
            "cd34 is still approved",
            "nothing of them stays",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(!text.contains("ef56"), "{text}");
        let again = ["ab12", "cd34"].map(|id| Some(id.to_string()));
        assert_eq!(can_still_go(&approved, &again), None);
    }
    #[test]
    fn a_send_that_brings_the_missing_coin_back_makes_a_deposit_needless() {
        let test = LastTest {
            closed_sats: 18_000,
            fee_sats: 25_000,
            no_fee_coin: true,
            ..Default::default()
        };
        assert!(instead_of_a_deposit(&left(test)).is_some());
        // It has the fee of the send only. The hub can be faster.
        let late = LastTest {
            claim_before: Some(1_018),
            ..test
        };
        assert_eq!(instead_of_a_deposit(&left(late)), None);
        assert_eq!(instead_of_a_deposit(&left(LastTest::default())), None);
    }
    #[test]
    fn what_stays_for_a_fee_is_what_is_really_here() {
        let open = LastTest {
            open_sats: 18_000,
            fee_sats: 25_000,
            ..Default::default()
        };
        // Before the first consent, and before each of the others.
        has(
            &stays_behind(&left(open)),
            &["on-chain money stays here too", "25000 to 50000 sats"],
        );
        let text = for_the_fee(31_000, &left(open)).unwrap();
        has(&text, &["31000 sats", "on purpose"]);
        assert!(!text.contains("take"), "{text}");
        has(later_sent(&open), &["NEW directory"]);
        // Nothing, or too little, and a date by which it is needed.
        let at = LastTest {
            closes_at: Some(1_144),
            ..open
        };
        for (stays, words) in [(0, "NOTHING stays"), (8_000, "8000 sats of yours stay")] {
            let text = for_the_fee(stays, &left(at)).unwrap();
            has(
                &text,
                &[
                    words,
                    "send 25000 sats to bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
                    "before block 1144",
                ],
            );
            let text = for_the_fee(stays, &left(open)).unwrap();
            has(&text, &[words, "can take 25000 sats"]);
            assert!(!text.contains("bcrt1"), "nothing is due: {text}");
        }
        assert_eq!(for_the_fee(0, &left(LastTest::default())), None);
        let closed = LastTest {
            closed_sats: 18_000,
            open_sats: 0,
            ..open
        };
        has(later_sent(&closed), &["is done", "same command"]);
    }
    #[test]
    fn a_channel_without_its_hub_is_named_and_does_not_hold_the_rest() {
        let text = stays_behind(&left(LastTest {
            open_sats: 18_000,
            ..Default::default()
        }));
        for part in [
            "18000 sats",
            "NOT part",
            "`konsensus recover --confirm`",
            "same command, run again",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(NEW_BOX.contains("new words") && !NEW_BOX.contains("restore"));
    }
    #[test]
    fn each_transaction_has_its_own_true_line() {
        let say = |fate| {
            line(&Approved {
                txid: "ab12".into(),
                sats: 84_057,
                destination: "bcrt1home".into(),
                leaves_box: true,
                kept: 0,
                fate,
            })
        };
        for (fate, sent) in [
            (Fate::Final, true),
            (Fate::Confirming(0), true),
            (Fate::WaitsFor("cd34".into()), false),
            (Fate::Refused("min fee not met".into()), false),
        ] {
            let text = say(fate);
            assert!(text.contains("ab12") && text.contains("84057 sats to bcrt1home"));
            assert_eq!(text.contains("NOT sent"), !sent, "{text}");
            assert!(!text.contains("othing else"), "{text}");
        }
        assert!(say(Fate::Refused("fee".into())).contains("higher --fee-rate"));
        let open = [Fate::Final, Fate::Confirming(2)].map(|fate| Approved {
            txid: format!("{fate:?}"),
            sats: 1,
            destination: String::new(),
            leaves_box: true,
            kept: 0,
            fate,
        });
        let text = waits_for(&open).unwrap();
        assert!(text.contains("1 approved transaction(s)") && text.contains("Confirming(2)"));
        let refused = Approved {
            fate: Fate::Refused("fee".into()),
            ..open[0].clone()
        };
        assert_eq!(waits_for(&[refused]), None, "it waits for no confirmation");
        assert!(say(Fate::Refused("fee".into())).contains("--send-everything-to bcrt1home"));
        let text = say(Fate::Overtaken);
        assert!(text.contains("offered again") && !text.contains("another copy"));
        // It is sent again if that other one disappears before the coins are approved anew.
        assert!(
            text.contains("as long as") && !text.contains("any more"),
            "{text}"
        );
        assert!(say(Fate::Unknown("timeout".into())).contains("NOT known"));
        assert!(say(Fate::Unseen).contains("another copy of these words"));
    }
}
