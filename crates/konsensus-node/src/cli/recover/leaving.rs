//! Leave a restored box: every on-chain coin of its words goes to one address.
//! No hub, no channel partner. Only a store that this recovery itself created
//! is ever opened, and only to see that no new channel lives in it.
use super::*;
use konsensus_lightning::recover::{ensure_verification_store, Leaving};

pub(super) async fn run(
    mut job: Job,
    to: Plan,
    config: &NodeConfig,
    storage: &Path,
    mnemonic: &str,
    seed: &[u8; 64],
) -> Result<()> {
    anyhow::ensure!(
        !job.done(),
        "recovery is complete and this box starts normally; to leave it, use konsensus move-home"
    );
    let chain = chain(&config.chain, Network::from_str(&to.network)?).await?;
    let nothing_sent = job.sent_sats().map_err(anyhow::Error::msg)?.1.is_empty();
    if let (Some(verification), true) = (job.verification(), nothing_sent) {
        ensure_no_new_channel(config, storage, mnemonic, &verification.store_id).await?;
    }
    println!("Looking for all on-chain money of these words. On a real network this usually takes some minutes, on a small computer up to half an hour.");
    let mut told = Vec::new();
    loop {
        let (step, unseen) = job
            .advance_leaving(chain.as_ref(), seed, &to)
            .await
            .map_err(anyhow::Error::msg)?;
        for txid in unseen
            .iter()
            .filter(|txid| !told.contains(*txid))
            .cloned()
            .collect::<Vec<_>>()
        {
            println!("The transaction {txid} was approved earlier and its coins are spent, but this chain source cannot show it any more. Look for it in the wallet it went to. It is never sent a second time.");
            told.push(txid);
        }
        match step {
            Leaving::Confirming { txid, confirmations } => println!("Transaction {txid}: {confirmations}/6 confirmations. Waiting until it has 6."),
            Leaving::Unconfirmed { sats } => println!("{sats} sats are on their way to this box and not in a block yet. Waiting for them."),
            Leaving::Preview { sweep, inputs, too_small } => {
                let amount = sweep.validate(&to).map_err(anyhow::Error::msg)?;
                let total = amount + sweep.fee_sats;
                println!("On-chain money here: {total} sats in {} coin(s) on {}.\nYou receive {amount} sats at {}.\nFee {} sats, {:.1} % of it, at {} sat/vB. Left on this box: {} sats{}.\nTransaction {}", inputs.len(), to.network, to.destination, sweep.fee_sats, sweep.fee_sats as f64 * 100.0 / total as f64, to.fee_rate_sat_vb, too_small.sats, if too_small.coins > 0 { " that cost more to send than they are worth" } else { "" }, sweep.txid().map_err(anyhow::Error::msg)?);
                crate::move_home_cmd::owner_confirm(&format!("SEND {amount} FEE {} TO {}", sweep.fee_sats, to.destination))?;
                job.approve_leaving(chain.as_ref(), &to, sweep, inputs).await.map_err(anyhow::Error::msg)?;
                println!("Approved and saved. Sending.");
                continue;
            }
            Leaving::Empty { too_small } => {
                let (channels, sends) = job.sent_sats().map_err(anyhow::Error::msg)?;
                println!("{} sats sent out in {} transaction(s). On-chain money left here: {} sats{}.", sends.iter().sum::<u64>(), sends.len(), too_small.sats, if too_small.coins > 0 { ", which cost more to send than they are worth at this fee rate" } else { "" });
                if channels.is_empty() {
                    println!("No channel money has come home through this recovery yet. If this box had channels, that money is still theirs to give back: run konsensus recover --confirm with the partners in the config and --destination {}{}.", job.plan().destination, if job.plan().fee_rate_sat_vb == 2 { String::new() } else { format!(" --fee-rate {}", job.plan().fee_rate_sat_vb) });
                }
                println!("Keep the words: money that arrives later can be sent with this same command. This box does not start again. To use these words in a new box, restore them into a new directory.");
                return Ok(());
            }
        }
        tokio::select! {
            _ = tokio::signal::ctrl_c() => { println!("Paused. Run the same command again to go on; an approved transaction is sent again unchanged, never a second one."); return Ok(()); }
            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
        }
    }
}

/// The last test may have opened a channel in the new store. Its money is not
/// on-chain, and its reserve is: then this is not the way out.
async fn ensure_no_new_channel(
    config: &NodeConfig,
    storage: &Path,
    mnemonic: &str,
    store_id: &str,
) -> Result<()> {
    if !storage.join("ldk_node_data.sqlite").exists() {
        return Ok(());
    }
    ensure_verification_store(storage, store_id).map_err(anyhow::Error::msg)?;
    println!("Checking that the last test of this recovery left no channel open.");
    let provider = LdkProvider::new_for_move_home(
        ldk_config(config, storage.to_path_buf(), mnemonic)?,
        std::sync::Arc::new(|| false),
    )
    .await?;
    let result = async {
        let node = provider.node();
        tokio::task::block_in_place(|| node.sync_wallets())?;
        let (balances, events) = node.move_home_balances()?;
        anyhow::ensure!(
            node.list_channels().is_empty()
                && events == 0
                && balances.lightning_balances.is_empty()
                && balances.pending_balances_from_channel_closures.is_empty(),
            "the last test of this recovery opened a channel in this box, and it holds {} sats. Finish the recovery with the hub (run recover --confirm without --send-everything-to), then leave with konsensus move-home",
            balances.total_lightning_balance_sats
        );
        Ok(())
    }
    .await;
    let shutdown = provider.shutdown().await;
    result?;
    shutdown?;
    Ok(())
}
