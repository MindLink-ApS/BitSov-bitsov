//! Leave a restored box: every on-chain coin of its words goes to one address.
//! No hub, no channel partner. Only a store that this recovery itself created
//! is ever opened, and only for the money of a channel that its last test made.
use super::*;
use crate::move_home_cmd::about;
use konsensus_lightning::recover::{
    ensure_verification_store, Approved, Fate, Keep, LastTest, Leaving,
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
    let mut last_test = Left::default();
    if let Some(verification) = job.verification() {
        let store_id = verification.store_id.clone();
        // First what is approved. Its coins belong to it, also when it does not go
        // out now: that store must not pay the fee of a close with them.
        let approved = job
            .settle_approved(chain.as_ref())
            .await
            .map_err(anyhow::Error::msg)?;
        tell(&approved, &mut told);
        let promised = job.promised();
        match look_at_last_test(
            config,
            storage,
            mnemonic,
            &store_id,
            chain.as_ref(),
            promised,
        )
        .await?
        {
            Some(left) => last_test = left,
            None => {
                println!("Paused. Run the same command again to go on.");
                return Ok(());
            }
        }
    }
    if let Some(text) = not_finished(&last_test) {
        println!("{text}");
    }
    if let (Some(consent), true) = (to_leave(&last_test.test), nothing_sent) {
        println!("{}", stays_behind(last_test.test.open_sats));
        crate::move_home_cmd::owner_confirm(&consent)?;
    }
    job.keep_for_close(last_test.keep.clone());
    if matches!(config.chain, ChainConfig::Esplora { .. }) {
        println!("This asks your Esplora service about at least 4000 addresses each time, one request each. It learns them, and its rate limits apply.");
    }
    println!("Looking for all on-chain money of these words, closed channels included. On a real network this usually takes some minutes, on a small computer up to half an hour.");
    let mut passes = 0;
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
            Leaving::Preview { sends, too_small, later } => {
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
                        println!("{kept} sats of it come back to this box: {WHY_KEPT}");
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
            Leaving::Empty { too_small, kept } => {
                let arrived: Vec<_> = approved.iter().filter(|a| a.leaves_box && a.fate == Fate::Final).map(|a| a.sats).collect();
                let doubtful: Vec<_> = approved.iter().filter(|a| a.leaves_box && a.fate == Fate::Unseen).map(|a| a.sats).collect();
                println!("{} sats have arrived in {} transaction(s). On-chain money left here: {} sats{}.", arrived.iter().sum::<u64>(), arrived.len(), too_small.sats, if too_small.coins > 0 { ", which cost more to send than they are worth at this fee rate" } else { "" });
                if kept > 0 {
                    println!("{}", kept_back(kept, &last_test.test));
                }
                if !doubtful.is_empty() {
                    println!("Of {} sats in {} transaction(s) it is NOT known whether they arrived; see above.", doubtful.iter().sum::<u64>(), doubtful.len());
                }
                let sent = job.sent().map_err(anyhow::Error::msg)?;
                if sent.sends.is_empty() && !sent.channel_money && too_small.coins == 0 && kept == 0 {
                    println!("{}", nothing_found(&job.plan().node_id, config));
                }
                println!("{} A channel that a partner has not closed yet is not in these sums: to bring it home, run konsensus recover --confirm with the partners in the config and --destination {}{}.", if sent.channel_money { "Money of closed channels was sent too." } else { "No money of closed channels was found." }, job.plan().destination, if job.plan().fee_rate_sat_vb == 2 { String::new() } else { format!(" --fee-rate {}", job.plan().fee_rate_sat_vb) });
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
        Fate::Overtaken => format!("{what}: can NOT arrive any more. Another transaction took one of its coins, perhaps the close of a channel by this box itself. Its other coins are still yours: they are offered again, with a new line to type."),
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
        // Without a channel there is nothing to ask the chain source about, and
        // the first reading of a wallet can take very long.
        if LastTest::nothing_in(node).map_err(anyhow::Error::msg)? {
            return Ok(Some(Left::default()));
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
                    sats => Some(Keep { sats, address: node.onchain_payment().new_address()? }),
                };
                return anyhow::Ok(Some(Left { test, height, at: chrono::Utc::now(), keep }));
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
        return Some(format!("A payment is still under way in the channel of the last test, with {} sats of yours. They are NOT part of what is sent now. If that payment does not end, this box itself closes the channel, but only while it runs, from block {at} on: in {}. Run this same command again then: it closes the channel, collects the sats and sends them out too. {} sats stay here for the fee of that. {KEEP_DIRECTORY}", test.open_sats, about(blocks, left.at), test.fee_sats));
    }
    let sats = test.closed_sats;
    if let (true, Some(keep)) = (test.no_fee_coin, &left.keep) {
        return Some(format!("This box closed the channel of the last test, but that close is NOT sent: its fee must be paid with a coin of this box, and there is none that is free for it. {sats} sats wait for this. Send {} sats to {}, an address of this box, wait for one confirmation, and run this same command again: it sends the close, collects the sats and sends out what is left of your coin too. {KEEP_DIRECTORY}", keep.sats, keep.address));
    }
    let free = match test.blocks {
        Some(blocks) => format!("They are free in {}.", about(blocks, left.at)),
        None => "The transaction for that is in no block yet.".into(),
    };
    (sats > 0).then(|| format!("A channel of the last test is closed, and {sats} sats of it are not back in the wallet of this box yet. They are NOT part of what is sent now. {free} Run this same command again then: it collects them and sends them out too. {KEEP_DIRECTORY}"))
}
/// The way on when the hub went away after it opened the channel of the last test.
fn stays_behind(sats: u64) -> String {
    format!("The last test of this recovery opened a channel in this box, and {sats} sats are in it. They are NOT part of what is sent now.\nIf the hub answers, better stop here: finish with `konsensus recover --confirm`, without --send-everything-to, then leave with konsensus move-home, which brings these sats too.\nIf the hub is gone, go on. When the hub closes that channel, the sats come to an address of these words, and this same command, run again, finds and sends them. If the hub never closes it, they stay there. Keep this directory: this box may have to close the channel itself.")
}
/// Said at the end, so that nobody takes the rest for lost or for forgotten.
fn kept_back(kept: u64, left: &LastTest) -> String {
    let way = if left.open_sats > 0 && left.closes_at.is_none() {
        " When that channel is closed, this same command sends them too. If the hub is gone for good and you want them now: `konsensus restore` the words into a NEW directory and run --send-everything-to there. After that this box cannot pay for a close any more."
    } else {
        " When that close is in a block, this same command sends them too."
    };
    format!("{kept} sats of yours stay in this box on purpose: {WHY_KEPT}{way}")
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
                "25000 sats stay",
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
                "Send 25000 sats to bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
                "one confirmation",
                "same command again",
            ],
        );
        assert!(!text.contains("on their way"), "{text}");
    }
    #[test]
    fn sats_kept_for_a_fee_are_said_with_a_way_out() {
        let open = LastTest {
            open_sats: 18_000,
            fee_sats: 25_000,
            ..Default::default()
        };
        has(
            &kept_back(25_000, &open),
            &["25000 sats", "on purpose", "NEW directory"],
        );
        let closed = LastTest {
            closed_sats: 18_000,
            ..open
        };
        let closed = LastTest {
            open_sats: 0,
            ..closed
        };
        has(&kept_back(25_000, &closed), &["in a block", "same command"]);
    }
    #[test]
    fn a_channel_without_its_hub_is_named_and_does_not_hold_the_rest() {
        let text = stays_behind(18_000);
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
        assert!(say(Fate::Unknown("timeout".into())).contains("NOT known"));
        assert!(say(Fate::Unseen).contains("another copy of these words"));
    }
}
