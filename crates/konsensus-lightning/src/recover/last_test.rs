//! What the last test of a recovery left in the store that the test made.
//!
//! The money of a channel that this box closed one-sided can be claimed with this
//! store alone: neither the words nor the hub bring it back. So it is told apart
//! from a channel that is still open, whose money comes to the words when the hub
//! closes it.
use crate::move_home::Result;
use konsensus_chain::recovery::RecoveryChain;
use konsensus_recovery::FoundOutput;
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
    /// A payment is under way in an open channel, and this box closes the channel by
    /// itself at this height if that does not end before.
    pub closes_at: Option<u32>,
    /// So much must stay in the wallet: only this box can send its own close, and a
    /// coin of the wallet pays the fee of it. 0: no such close can come any more.
    pub fee_sats: u64,
    /// A close of this box is NOT sent, because the wallet has no such coin.
    pub no_fee_coin: bool,
}
/// A payment that has run out for so long did not make this box close.
const BLOCKS_TO_CLOSE: u32 = 6;
impl LastTest {
    /// Of a store that was started for maintenance only; see
    /// [`crate::LdkProvider::new_for_move_home`].
    pub async fn of(node: &ldk_node::Node, chain: &dyn RecoveryChain) -> Result<Self> {
        let (balances, monitors) = node.move_home_balances()?;
        let open = node.list_channels().iter().map(|c| c.channel_id).collect();
        let height = node.status().current_best_block.height;
        let own = node.move_home_own_closes()?;
        let mut left = Self::read(&open, &balances, monitors, height, own.at_height);
        if left.fee_sats > 0 {
            left.fee_sats = own.keep_sats;
        }
        for balance in &balances.lightning_balances {
            let LightningBalance::ClaimableOnChannelClose { channel_id, .. } = balance else {
                continue;
            };
            if open.contains(channel_id) || own.fee_coins_sats >= own.fee_sats {
                continue;
            }
            // Its close is on its way as soon as the channel's money is spent.
            let funding = own.fundings.iter().filter(|(id, ..)| id == channel_id);
            let funding: Vec<_> = funding
                .map(|(_, outpoint, txout)| FoundOutput {
                    outpoint: *outpoint,
                    txout: txout.clone(),
                    confirmations: 1,
                })
                .collect();
            left.no_fee_coin |= chain.unspent(&funding).await?.iter().any(Option::is_some);
        }
        Ok(left)
    }
    /// No channel and no claim. Asks the store alone.
    pub fn nothing_in(node: &ldk_node::Node) -> Result<bool> {
        let (balances, monitors) = node.move_home_balances()?;
        let open = node.list_channels().iter().map(|c| c.channel_id).collect();
        Ok(Self::read(&open, &balances, monitors, 0, None).is_nothing())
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
        closes_at: Option<u32>,
    ) -> Self {
        let mut left = Self {
            closes_at: closes_at.filter(|at| height < at.saturating_add(BLOCKS_TO_CLOSE)),
            fee_sats: u64::from(!open.is_empty()),
            ..Self::default()
        };
        // It closes in the block that comes next, or is just doing it.
        left.busy = left.closes_at.is_some_and(|at| at <= height);
        let mut claims = HashSet::new();
        for balance in &balances.lightning_balances {
            let (id, sats) = claim(balance);
            claims.insert(id);
            if open.contains(&id) {
                left.open_sats += sats;
                continue;
            }
            left.closed_sats += sats;
            if !matches!(
                balance,
                LightningBalance::ClaimableAwaitingConfirmations { .. }
                    | LightningBalance::CounterpartyRevokedOutputClaimable { .. }
            ) {
                left.fee_sats = 1;
            }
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
        LastTest::read(&open, balances, monitors, HEIGHT, None)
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
    fn what_a_close_of_this_box_needs_is_known_before_the_wallet_is_emptied() {
        let one = |balance| balances(vec![balance], vec![]);
        // Open: this box can still be the one that closes it.
        assert!(read(true, &one(not_in_a_block(18_000))).fee_sats > 0);
        // Closed, and not in a block.
        assert!(read(false, &one(not_in_a_block(18_000))).fee_sats > 0);
        // In a block. Nothing needs a coin of the wallet any more.
        let own = waits(HEIGHT + 143, BalanceSource::HolderForceClosed);
        assert_eq!(read(false, &one(own)).fee_sats, 0);

        let open = HashSet::from([ChannelId([7; 32])]);
        let under_way = one(not_in_a_block(18_000));
        let at = |closes_at| LastTest::read(&open, &under_way, 1, HEIGHT, Some(closes_at));
        let later = at(HEIGHT + 40);
        assert_eq!((later.closes_at, later.busy), (Some(HEIGHT + 40), false));
        assert!(at(HEIGHT).busy, "it closes now");
        // It did not. That is an open channel like any other.
        let over = at(HEIGHT - BLOCKS_TO_CLOSE);
        assert_eq!((over.closes_at, over.busy), (None, false));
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
        assert!(LastTest::read(&HashSet::new(), &none, 0, HEIGHT, None).is_nothing());
        assert!(LastTest::read(&HashSet::new(), &none, 1, HEIGHT, None).busy);
    }
}
