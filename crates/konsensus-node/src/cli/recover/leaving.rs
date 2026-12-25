//! Leave a restored box: every on-chain coin of its words goes to one address.
//! No hub, no channel partner. Only a store that this recovery itself created
//! is ever opened, and only for the money of a channel that its last test made.
use super::*;
use crate::move_home_cmd::about;
use konsensus_lightning::recover::{ensure_verification_store, Approved, Fate, LastTest, Leaving};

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
    // At every run: what this box closed itself comes home through its store alone.
    let mut last_test = LastTest::default();
    if let Some(verification) = job.verification() {
        match look_at_last_test(config, storage, mnemonic, &verification.store_id).await? {
            Some(left) => last_test = left,
            None => {
                println!("Paused. Run the same command again to go on.");
                return Ok(());
            }
        }
    }
    if let Some(text) = closed_by_this_box(&last_test, chrono::Utc::now()) {
        println!("{text}");
    }
    if let (Some(consent), true) = (to_leave(&last_test), nothing_sent) {
        println!("{}", stays_behind(last_test.open_sats));
        crate::move_home_cmd::owner_confirm(&consent)?;
    }
    if matches!(config.chain, ChainConfig::Esplora { .. }) {
        println!("This asks your Esplora service about at least 4000 addresses each time, one request each. It learns them, and its rate limits apply.");
    }
    println!("Looking for all on-chain money of these words, closed channels included. On a real network this usually takes some minutes, on a small computer up to half an hour.");
    let mut told = std::collections::HashMap::new();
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
                    println!("{}", waits_for(&approved));
                }
                passes += 1;
            }
            Leaving::Unconfirmed { sats } => println!("{sats} sats are on their way to this box and not in a block yet. Waiting for them."),
            Leaving::Preview { sends, too_small, later } => {
                if let Some(text) = comes_later(later) {
                    println!("{text}");
                }
                for send in sends {
                    let amount = send.sweep.validate(&to).map_err(anyhow::Error::msg)?;
                    let fee = send.sweep.fee_sats;
                    let total = amount + fee;
                    let txid = send.sweep.txid().map_err(anyhow::Error::msg)?;
                    if let Some(text) = instead(&job, &send.inputs)? {
                        println!("{text}");
                    }
                    println!("{} here: {total} sats in {} coin(s) on {}.\nYou receive {amount} sats at {}.\nFee {fee} sats, {:.1} % of it, at {} sat/vB.\nTransaction {txid}", if send.channel_money { "Money of closed channels" } else { "On-chain money" }, send.inputs.len(), to.network, to.destination, fee as f64 * 100.0 / total as f64, to.fee_rate_sat_vb);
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
            Leaving::Empty { too_small } => {
                let arrived: Vec<_> = approved.iter().filter(|a| a.leaves_box && a.fate == Fate::Final).map(|a| a.sats).collect();
                let doubtful: Vec<_> = approved.iter().filter(|a| a.leaves_box && a.fate == Fate::Unseen).map(|a| a.sats).collect();
                println!("{} sats have arrived in {} transaction(s). On-chain money left here: {} sats{}.", arrived.iter().sum::<u64>(), arrived.len(), too_small.sats, if too_small.coins > 0 { ", which cost more to send than they are worth at this fee rate" } else { "" });
                if !doubtful.is_empty() {
                    println!("Of {} sats in {} transaction(s) it is NOT known whether they arrived; see above.", doubtful.iter().sum::<u64>(), doubtful.len());
                }
                let sent = job.sent().map_err(anyhow::Error::msg)?;
                if sent.sends.is_empty() && !sent.channel_money && too_small.coins == 0 {
                    println!("{}", nothing_found(&job.plan().node_id, config));
                }
                println!("{} A channel that a partner has not closed yet is not in these sums: to bring it home, run konsensus recover --confirm with the partners in the config and --destination {}{}.", if sent.channel_money { "Money of closed channels was sent too." } else { "No money of closed channels was found." }, job.plan().destination, if job.plan().fee_rate_sat_vb == 2 { String::new() } else { format!(" --fee-rate {}", job.plan().fee_rate_sat_vb) });
                if job.verification().is_some() && sent.sends.is_empty() {
                    println!("{HUB_FIRST_OFF}");
                }
                println!("{OWN_CLOSE}");
                if let Some(text) = closed_by_this_box(&last_test, chrono::Utc::now()) {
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
fn waits_for(approved: &[Approved]) -> String {
    let open = approved
        .iter()
        .filter(|a| !matches!(a.fate, Fate::Final | Fate::Unseen));
    let ids: Vec<_> = open.map(|a| a.txid.as_str()).collect();
    format!(
        "Waiting for {} approved transaction(s) to have 6 confirmations: {}. You may stop with Ctrl-C and run the same command again.",
        ids.len(),
        ids.join(", ")
    )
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
        Fate::Refused(reason) => format!("{what}: approved and saved, NOT sent: the chain source did not take it ({reason}). It is tried again every 30 seconds while this runs, and when you run this again. If its fee is too low for now, that can last until fees fall. Its coins are untouched, and it does not hold back other money. {}.", if a.leaves_box { PAY_MORE } else { "To pay more, run `konsensus recover --confirm` as before, without --send-everything-to, with a higher --fee-rate" }),
        Fate::Unseen => format!("{what}: its coins are spent, but this chain source does not show the transaction. Either it arrived long ago and was spent on from there, or another copy of these words spent the coins. Look in the wallet at that address. It is never sent a second time. If another copy spent only some of the coins, the others can be sent after restoring the words into a new directory."),
        Fate::Unknown(reason) => format!("{what}: approved and saved, but the chain source gave no answer about it ({reason}). It is NOT known whether it was sent. It is asked again."),
    }
}

/// Runs the store that the last test made while a close in it needs that: until
/// its money is in the wallet, or only waits for a delay. `None`: the owner paused.
async fn look_at_last_test(
    config: &NodeConfig,
    storage: &Path,
    mnemonic: &str,
    store_id: &str,
) -> Result<Option<LastTest>> {
    if !storage.join("ldk_node_data.sqlite").exists() {
        return Ok(Some(LastTest::default()));
    }
    ensure_verification_store(storage, store_id).map_err(anyhow::Error::msg)?;
    println!("Checking what the last test of this recovery left in this box.");
    let provider = LdkProvider::new_for_move_home(
        ldk_config(config, storage.to_path_buf(), mnemonic)?,
        std::sync::Arc::new(|| false),
    )
    .await?;
    let result = async {
        let node = provider.node();
        let look = || LastTest::of(node).map_err(anyhow::Error::msg);
        // Without a channel there is nothing to ask the chain source about, and
        // the first reading of a wallet can take very long.
        if look()?.is_nothing() {
            return Ok(Some(LastTest::default()));
        }
        let mut until = None;
        loop {
            tokio::task::block_in_place(|| node.sync_wallets())
                .context("the channel of the last test could not be looked at. Nothing was sent. Run the same command again")?;
            let left = look()?;
            let height = node.status().current_best_block.height;
            // One that never gets into a block must not hold the other money for ever.
            if !left.busy || height >= *until.get_or_insert(height + BLOCKS_FOR_A_CLOSE) {
                return anyhow::Ok(Some(left));
            }
            println!("A channel of the last test is closed, and its {} sats are on their way to this box. Waiting for that, for some blocks at most, before anything else is sent.", left.closed_sats);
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
/// The line to type for a channel that the hub still holds. Money of a channel that
/// this box closed is never left: nothing but this box can claim it.
fn to_leave(left: &LastTest) -> Option<String> {
    (left.open_sats > 0).then(|| format!("LEAVE {} SATS IN THE CHANNEL", left.open_sats))
}
fn closed_by_this_box(left: &LastTest, now: chrono::DateTime<chrono::Utc>) -> Option<String> {
    let sats = left.closed_sats;
    let free = match left.blocks {
        Some(blocks) => format!("They are free in {}.", about(blocks, now)),
        None => "Their transaction is in no block yet.".into(),
    };
    (sats > 0).then(|| format!("A channel of the last test is closed, and {sats} sats of it are not back in the wallet of this box yet. They are NOT part of what is sent now. {free} Run this same command again then: it collects them and sends them out too. KEEP THIS DIRECTORY until that is done: only its data can claim these sats, not the words alone."))
}
/// The way on when the hub went away after it opened the channel of the last test.
fn stays_behind(sats: u64) -> String {
    format!("The last test of this recovery opened a channel in this box, and {sats} sats are in it. They are NOT part of what is sent now.\nIf the hub answers, better stop here: finish with `konsensus recover --confirm`, without --send-everything-to, then leave with konsensus move-home, which brings these sats too.\nIf the hub is gone, go on. When the hub closes that channel, the sats come to an address of these words, and this same command, run again, finds and sends them. If the hub never closes it, they stay there.")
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
    #[test]
    fn money_that_only_this_box_can_claim_is_never_left_and_has_a_date() {
        let now = "2026-12-25T00:00:00Z".parse().unwrap();
        let open = LastTest {
            open_sats: 18_000,
            ..Default::default()
        };
        assert_eq!(
            to_leave(&open).as_deref(),
            Some("LEAVE 18000 SATS IN THE CHANNEL")
        );
        assert_eq!(closed_by_this_box(&open, now), None);
        let own = LastTest {
            closed_sats: 18_000,
            blocks: Some(144),
            ..Default::default()
        };
        assert_eq!(to_leave(&own), None);
        let text = closed_by_this_box(&own, now).unwrap();
        for part in [
            "18000 sats",
            "144 blocks",
            "26 December 2026",
            "same command again",
            "KEEP THIS DIRECTORY",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(!text.contains("hub"), "{text}");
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
        let text = waits_for(&open);
        assert!(text.contains("1 approved transaction(s)") && text.contains("Confirming(2)"));
        assert!(say(Fate::Unknown("timeout".into())).contains("NOT known"));
        assert!(say(Fate::Unseen).contains("another copy of these words"));
    }
}
