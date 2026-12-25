//! What the last test of a recovery left in the store that the test made.
//!
//! The money of a channel that this box closed one-sided can be claimed with this
//! store alone: neither the words nor the hub bring it back. So it is told apart
//! from a channel that is still open, whose money comes to the words when the hub
//! closes it.
use crate::move_home::{Result, FINAL_CONFIRMATIONS};
use bitcoin::OutPoint;
use konsensus_chain::recovery::RecoveryChain;
use konsensus_core::traits::chain::ChainError;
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
    /// A close of this box, or the claim of a payment in it, is NOT sent, because the
    /// wallet has no such coin.
    pub no_fee_coin: bool,
    /// It is sent, and in no block yet, with less than the fee that is usual now: the
    /// wallet has no coin to add more.
    pub low_fee: bool,
    /// Height at which the hub can take a payment of a closed channel, if this box has
    /// not claimed it in a block before.
    pub claim_before: Option<u32>,
    /// A coin that is enough for the fee is on its way to this wallet, in no block yet,
    /// and has the fee to be in one soon.
    pub arriving_sats: u64,
    /// On its way too, but too little, or with a low or unknown fee.
    pub doubtful_sats: u64,
    /// What this box would pay for its close and claims now. `fee_sats` is never below
    /// the usual reserve.
    pub cost_sats: u64,
}
/// What the store of the last test does by itself, for one that sends everything out.
#[derive(Clone, Debug, Default)]
pub struct Store {
    /// So many receive and change addresses it has given out. It sees no other coins.
    pub addresses: [u32; 2],
    /// Its channels that are not settled: where the hub's close pays this box, and the
    /// funding output. The words can spend that too, but the store does.
    pub channels: Vec<(bitcoin::ScriptBuf, FoundOutput)>,
    /// Outputs that it is spending now.
    pub outputs: Vec<OutPoint>,
}
impl Store {
    pub fn of(node: &ldk_node::Node) -> Result<Self> {
        let claims = node.move_home_own_claims()?;
        let channels = claims.channels.into_iter();
        Ok(Self {
            addresses: node.move_home_addresses(),
            channels: channels
                .map(|(script, outpoint, txout)| (script, funding(outpoint, txout)))
                .collect(),
            outputs: claims.outputs,
        })
    }
}
fn funding(outpoint: OutPoint, txout: bitcoin::TxOut) -> FoundOutput {
    FoundOutput {
        outpoint,
        txout,
        confirmations: 1,
    }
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
            left.cost_sats = own.fee_sats;
        }
        let claims = balances.lightning_balances.iter().map(claim);
        let claims: HashSet<_> = claims.map(|(id, _)| id).collect();
        let mut waits = own.waits;
        waits.retain(|wait| !open.contains(&wait.channel_id) && claims.contains(&wait.channel_id));
        left.claim_before = waits.iter().filter_map(|wait| wait.claim_before).min();
        if own.fee_coins_sats >= own.fee_sats {
            return Ok(left);
        }
        for wait in waits {
            // Its close, or its claim, is on its way as soon as that output is spent. A
            // close goes out without a coin too, with the little fee that it has itself.
            // The hub can have spent the funding output as well, or both together.
            let output = [funding(wait.outpoint, wait.txout)];
            if chain.unspent(&output).await?.iter().any(Option::is_some) {
                left.no_fee_coin = true;
                continue;
            }
            let mut own = wait.commitments.is_empty();
            for txid in wait.commitments {
                own = own
                    || match chain.transaction(txid).await {
                        Err(ChainError::TxNotFound(_)) => false,
                        shown => shown?.is_some(),
                    };
            }
            left.low_fee |= own;
        }
        left.low_fee &= !left.no_fee_coin;
        if left.no_fee_coin || left.low_fee {
            if own.fee_coins_sats + own.arriving_sats >= own.fee_sats {
                left.arriving_sats = own.arriving_sats;
            } else {
                left.doubtful_sats = own.arriving_sats + own.slow_sats;
            }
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
            let (id, mut sats) = claim(balance);
            // One that this box sent, and that has run out: it comes back to this box,
            // unless the hub is faster.
            if let LightningBalance::MaybeTimeoutClaimableHTLC {
                amount_satoshis,
                claimable_height,
                ..
            } = balance
            {
                if !open.contains(&id) && *claimable_height <= height {
                    sats = *amount_satoshis;
                }
            }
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
                // The delay of what this box closed or claimed itself. A few blocks are
                // the usual six.
                LightningBalance::ClaimableAwaitingConfirmations {
                    confirmation_height,
                    source,
                    ..
                } if *source == BalanceSource::HolderForceClosed
                    || *confirmation_height > height + FINAL_CONFIRMATIONS =>
                {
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
    fn a_payment_under_way_in_a_closed_channel_is_not_forgotten() {
        let one = |balance| read(false, &balances(vec![balance], vec![]));
        // Sent by this box. When it has run out, this box can take it back.
        let sent = |claimable_height| LightningBalance::MaybeTimeoutClaimableHTLC {
            channel_id: ChannelId([7; 32]),
            counterparty_node_id: hub(),
            amount_satoshis: 5_000,
            claimable_height,
            payment_hash: ldk_node::lightning_types::payment::PaymentHash([1; 32]),
            outbound_payment: true,
        };
        let later = one(sent(HEIGHT + 9));
        assert_eq!((later.closed_sats, later.busy), (0, false));
        let now = one(sent(HEIGHT));
        assert_eq!((now.closed_sats, now.busy), (5_000, true));
    }
    #[test]
    fn a_claimed_payment_only_waits_for_its_delay() {
        let one = |balance| read(false, &balances(vec![balance], vec![]));
        // In a block, on a commitment of this box: nothing else is held back for it.
        let own = one(waits(HEIGHT + 143, BalanceSource::Htlc));
        assert_eq!((own.busy, own.blocks), (false, Some(144)));
        // Claimed from a close of the hub: a few blocks, then the store sends it home.
        assert!(one(waits(HEIGHT + 5, BalanceSource::Htlc)).busy);
    }
    #[test]
    fn an_event_that_nobody_has_taken_up_is_not_nothing() {
        let none = balances(vec![], vec![]);
        assert!(LastTest::read(&HashSet::new(), &none, 0, HEIGHT, None).is_nothing());
        assert!(LastTest::read(&HashSet::new(), &none, 1, HEIGHT, None).busy);
    }
}
