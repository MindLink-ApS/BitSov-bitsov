//! What the last test of a recovery left in the store that the test made.
//!
//! The money of a channel that this box closed one-sided can be claimed with this
//! store alone: neither the words nor the hub bring it back. So it is told apart
//! from a channel that is still open, whose money comes to the words when the hub
//! closes it.
use crate::move_home::Result;
use ldk_node::{
    lightning::{chain::channelmonitor::BalanceSource, ln::types::ChannelId},
    BalanceDetails, LightningBalance, PendingSweepBalance,
};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LastTest {
    /// In channels that are open on both sides.
    pub open_sats: u64,
    /// Of closed channels, and not in this wallet yet.
    pub closed_sats: u64,
    /// This store has something to do in the next blocks: a close or a claim of it
    /// is in no block yet, or needs only the usual six. Coins of the wallet can be
    /// needed to pay for that.
    pub busy: bool,
    /// Blocks until the last of the closed money is free. The rest of `closed_sats`
    /// waits for nothing else.
    pub blocks: Option<u32>,
}
impl LastTest {
    /// Of a store that was started for maintenance only; see
    /// [`crate::LdkProvider::new_for_move_home`].
    pub fn of(node: &ldk_node::Node) -> Result<Self> {
        let (balances, monitors) = node.move_home_balances()?;
        let open = node.list_channels().iter().map(|c| c.channel_id).collect();
        let height = node.status().current_best_block.height;
        Ok(Self::read(&open, &balances, monitors, height))
    }
    pub fn is_nothing(&self) -> bool {
        *self == Self::default()
    }

    /// `monitors`: how many have a claim, or an event nobody has taken up yet.
    pub fn read(
        open: &HashSet<ChannelId>,
        balances: &BalanceDetails,
        monitors: usize,
        height: u32,
    ) -> Self {
        let mut left = Self::default();
        let mut claims = HashSet::new();
        for balance in &balances.lightning_balances {
            let (id, sats) = claim(balance);
            claims.insert(id);
            if open.contains(&id) {
                left.open_sats += sats;
                continue;
            }
            left.closed_sats += sats;
            match balance {
                LightningBalance::ClaimableAwaitingConfirmations {
                    confirmation_height,
                    source: BalanceSource::HolderForceClosed,
                    ..
                } => {
                    let blocks = (confirmation_height + 1).saturating_sub(height).max(1);
                    left.blocks = left.blocks.max(Some(blocks));
                }
                _ => left.busy |= sats > 0,
            }
        }
        left.busy |= monitors > claims.len();
        for sweep in &balances.pending_balances_from_channel_closures {
            match sweep {
                PendingSweepBalance::PendingBroadcast {
                    amount_satoshis, ..
                }
                | PendingSweepBalance::BroadcastAwaitingConfirmation {
                    amount_satoshis, ..
                } => {
                    left.closed_sats += amount_satoshis;
                    left.busy = true;
                }
                // In a block, on an address of the words.
                PendingSweepBalance::AwaitingThresholdConfirmations { .. } => {}
            }
        }
        left
    }
}
/// Without what may never be ours: a payment that is not settled.
fn claim(balance: &LightningBalance) -> (ChannelId, u64) {
    use LightningBalance::*;
    match balance {
        ClaimableOnChannelClose {
            channel_id,
            amount_satoshis,
            ..
        }
        | ClaimableAwaitingConfirmations {
            channel_id,
            amount_satoshis,
            ..
        }
        | ContentiousClaimable {
            channel_id,
            amount_satoshis,
            ..
        }
        | CounterpartyRevokedOutputClaimable {
            channel_id,
            amount_satoshis,
            ..
        } => (*channel_id, *amount_satoshis),
        MaybeTimeoutClaimableHTLC { channel_id, .. }
        | MaybePreimageClaimableHTLC { channel_id, .. } => (*channel_id, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    const HEIGHT: u32 = 1_000;
    fn balances(
        lightning_balances: Vec<LightningBalance>,
        pending_balances_from_channel_closures: Vec<PendingSweepBalance>,
    ) -> BalanceDetails {
        BalanceDetails {
            total_onchain_balance_sats: 0,
            spendable_onchain_balance_sats: 0,
            total_anchor_channels_reserve_sats: 0,
            total_lightning_balance_sats: 0,
            lightning_balances,
            pending_balances_from_channel_closures,
        }
    }
    fn hub() -> bitcoin::secp256k1::PublicKey {
        FromStr::from_str("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .unwrap()
    }
    fn not_in_a_block(sats: u64) -> LightningBalance {
        LightningBalance::ClaimableOnChannelClose {
            channel_id: ChannelId([7; 32]),
            counterparty_node_id: hub(),
            amount_satoshis: sats,
            transaction_fee_satoshis: 0,
            outbound_payment_htlc_rounded_msat: 0,
            outbound_forwarded_htlc_rounded_msat: 0,
            inbound_claiming_htlc_rounded_msat: 0,
            inbound_htlc_rounded_msat: 0,
        }
    }
    fn waits(confirmation_height: u32, source: BalanceSource) -> LightningBalance {
        LightningBalance::ClaimableAwaitingConfirmations {
            channel_id: ChannelId([7; 32]),
            counterparty_node_id: hub(),
            amount_satoshis: 18_000,
            confirmation_height,
            source,
        }
    }
    fn read(open: bool, balances: &BalanceDetails) -> LastTest {
        let open = open.then_some(ChannelId([7; 32])).into_iter().collect();
        let monitors = balances.lightning_balances.len();
        LastTest::read(&open, balances, monitors, HEIGHT)
    }

    #[test]
    fn a_channel_this_box_closed_is_not_an_open_one() {
        let open = read(true, &balances(vec![not_in_a_block(18_000)], vec![]));
        assert_eq!((open.open_sats, open.closed_sats), (18_000, 0));
        assert!(!open.busy && open.blocks.is_none());

        // The same amount, and the channel is gone: its close is on its way.
        let closing = read(false, &balances(vec![not_in_a_block(18_000)], vec![]));
        assert_eq!((closing.open_sats, closing.closed_sats), (0, 18_000));
        assert!(closing.busy);

        // In a block. Only the delay is left, and nothing else is held back.
        let own = waits(HEIGHT + 143, BalanceSource::HolderForceClosed);
        let locked = read(false, &balances(vec![own], vec![]));
        assert_eq!((locked.open_sats, locked.closed_sats), (0, 18_000));
        assert_eq!((locked.busy, locked.blocks), (false, Some(144)));

        // The hub closed: six blocks, then this store claims it.
        let theirs = waits(HEIGHT + 5, BalanceSource::CounterpartyForceClosed);
        let theirs = read(false, &balances(vec![theirs], vec![]));
        assert!(theirs.busy && theirs.blocks.is_none());
    }
    #[test]
    fn closing_money_counts_until_it_is_back_in_a_block() {
        let on_its_way = PendingSweepBalance::PendingBroadcast {
            channel_id: None,
            amount_satoshis: 17_000,
        };
        let state = read(false, &balances(vec![], vec![on_its_way]));
        assert_eq!((state.closed_sats, state.busy), (17_000, true));
        let arrived = PendingSweepBalance::AwaitingThresholdConfirmations {
            channel_id: None,
            latest_spending_txid: bitcoin::Txid::from_raw_hash(
                bitcoin::hashes::Hash::from_byte_array([1; 32]),
            ),
            confirmation_hash: bitcoin::BlockHash::from_raw_hash(
                bitcoin::hashes::Hash::from_byte_array([2; 32]),
            ),
            confirmation_height: HEIGHT,
            amount_satoshis: 17_000,
        };
        assert!(read(false, &balances(vec![], vec![arrived])).is_nothing());
    }
    #[test]
    fn an_event_that_nobody_has_taken_up_is_not_nothing() {
        let none = balances(vec![], vec![]);
        assert!(LastTest::read(&HashSet::new(), &none, 0, HEIGHT).is_nothing());
        assert!(LastTest::read(&HashSet::new(), &none, 1, HEIGHT).busy);
    }
}
