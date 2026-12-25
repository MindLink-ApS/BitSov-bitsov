use super::*;
use ldk_node::PendingSweepBalance;

/// The one written form of a channel id: the plain decimal number that
/// `--force-close`, the journal, the preview and the owner API all use.
/// `UserChannelId`'s own Display wraps it (`UserChannelId(n)`), which `close`
/// cannot read back.
pub fn channel_id(id: ldk_node::UserChannelId) -> String {
    id.0.to_string()
}
/// Reads the plain form and the wrapped form that earlier releases wrote.
pub fn parse_channel_id(text: &str) -> Result<ldk_node::UserChannelId> {
    Ok(crate::ldk::parse_user_channel_id(text.trim())?)
}

/// This closing money is in a block and on one of this wallet's own addresses.
fn back_in_wallet(sweep: &PendingSweepBalance) -> bool {
    matches!(
        sweep,
        PendingSweepBalance::AwaitingThresholdConfirmations { .. }
    )
}

/// Only constructed by the owner-console maintenance command (or regtest).
pub struct LdkBackend<'a> {
    pub node: &'a ldk_node::Node,
}
impl Backend for LdkBackend<'_> {
    fn snapshot(&self) -> Result<Snapshot> {
        let (balances, pending_monitor_events) = self.node.move_home_balances()?;
        let peers = self.node.list_peers();
        let closing = self.node.move_home_closing_channels();
        let (minimum, normal) = self.node.move_home_close_fee_rates();
        let height = self.node.status().current_best_block.height;
        let blocks_until_released = balances
            .pending_balances_from_channel_closures
            .iter()
            .filter_map(|b| match b {
                PendingSweepBalance::AwaitingThresholdConfirmations {
                    confirmation_height,
                    ..
                } => Some(
                    (confirmation_height + PRUNE_DELAY_BLOCKS)
                        .saturating_sub(height + 1)
                        .max(1),
                ),
                _ => None,
            })
            .max();
        let mut estimated_close_fee_min_sats = 0u64;
        let mut estimated_close_fee_max_sats = 0u64;
        for ch in self.node.list_channels().iter().filter(|ch| ch.is_outbound) {
            estimated_close_fee_min_sats =
                estimated_close_fee_min_sats.saturating_add(minimum.saturating_mul(200));
            estimated_close_fee_max_sats = estimated_close_fee_max_sats.saturating_add(
                normal
                    .saturating_mul(200)
                    .saturating_add(ch.config.force_close_avoidance_max_fee_satoshis),
            );
        }
        Ok(Snapshot {
            estimated_close_fee_min_sats,
            estimated_close_fee_max_sats,
            unresolved_local_spends: self.node.local_spend_reservations().len(),
            unreadable_local_spends: self.node.local_spend_unreadable_rows(),
            pending_monitor_events,
            channels: self
                .node
                .list_channels()
                .into_iter()
                .map(|ch| Channel {
                    id: channel_id(ch.user_channel_id),
                    peer: ch.counterparty_node_id.to_string(),
                    shutting_down: closing.contains(&ch.user_channel_id),
                    close_delay_blocks: ch.force_close_spend_delay,
                    connected: peers
                        .iter()
                        .any(|p| p.node_id == ch.counterparty_node_id && p.is_connected),
                })
                .collect(),
            onchain_sats: balances.total_onchain_balance_sats,
            spendable_sats: balances.spendable_onchain_balance_sats,
            lightning_sats: balances.total_lightning_balance_sats,
            lightning_claims: balances.lightning_balances.len(),
            pending_sweeps: balances.pending_balances_from_channel_closures.len(),
            blocks_until_released,
            unconfirmed_sweeps: balances
                .pending_balances_from_channel_closures
                .iter()
                .filter(|sweep| !back_in_wallet(sweep))
                .count(),
            anchor_reserve_sats: balances.total_anchor_channels_reserve_sats,
            claim_details: balances
                .lightning_balances
                .iter()
                .map(|b| format!("{b:?}"))
                .chain(
                    balances
                        .pending_balances_from_channel_closures
                        .iter()
                        .map(|b| format!("{b:?}")),
                )
                .collect(),
        })
    }
    fn close(&self, channel: &Channel, force: bool) -> Result<()> {
        let id = parse_channel_id(&channel.id)?;
        // LDK refuses this too, with a sentence that names no reason. Refusing
        // here also means nothing was asked of LDK, so nothing can be closing.
        if !force && !channel.connected {
            return Err(format!(
                "the other box ({}) is not connected, so the channel cannot be closed together yet. Leave this running and it is asked as soon as it is back. If it will not come back, see --force-close",
                channel.peer
            )
            .into());
        }
        let peer = channel.peer.parse()?;
        self.node.close_channel_for_move_home(&id, peer, force)?;
        Ok(())
    }
    fn prepare_sweep(&self, plan: &Plan) -> Result<Sweep> {
        let rate =
            bitcoin::FeeRate::from_sat_per_vb(plan.fee_rate_sat_vb).ok_or("invalid fee rate")?;
        let (tx, fee_sats) = self
            .node
            .prepare_move_home(&plan.address()?, rate)
            .map_err(|error| match error {
                // All channels are out by now; this is about what is left.
                ldk_node::NodeError::OnchainTxCreationFailed => format!(
                    "{} sats are left in this wallet and cannot be sent now. Either they are in no block yet: then run the same command again after the next block. Or they cost more to send than they are worth at {} sat/vB: then this move is as complete as it can be, and they stay",
                    self.node.list_balances().total_onchain_balance_sats,
                    plan.fee_rate_sat_vb
                )
                .into(),
                error => Box::<dyn std::error::Error + Send + Sync>::from(error),
            })?;
        let sweep = Sweep {
            transaction: bitcoin::consensus::encode::serialize_hex(&tx),
            fee_sats,
        };
        sweep.validate(plan)?;
        Ok(sweep)
    }
    fn broadcast(&mut self, sweep: &Sweep, plan: &Plan) -> Result<()> {
        sweep.validate(plan)?;
        let tx = sweep.tx()?;
        self.node
            .replay_move_home(&tx, &plan.address()?, sweep.fee_sats)
            .map_err(|error| format!("Sweep {}: {error}", tx.compute_txid()))?;
        Ok(())
    }
    fn confirmations(&self, sweep: &Sweep) -> Result<u32> {
        Ok(self
            .node
            .move_home_confirmations(sweep.tx()?.compute_txid()))
    }
    fn overtaken(&self, sweep: &Sweep) -> Result<Option<(String, u32)>> {
        let other = self.node.move_home_overtaken(&sweep.tx()?);
        Ok(other.map(|(txid, confirmations)| (txid.to_string(), confirmations)))
    }
}
