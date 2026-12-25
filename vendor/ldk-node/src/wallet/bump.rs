//! Feed LDK's existing selector a claim-specific view of durable reservations.
use std::sync::Arc;

use bitcoin::{psbt::Psbt, OutPoint, ScriptBuf, Transaction, TxOut};
use lightning::chain::chaininterface::FEERATE_FLOOR_SATS_PER_KW;
use lightning::chain::ClaimId;
use lightning::events::bump_transaction::{
	BumpTransactionEvent, CoinSelection, CoinSelectionSource, Input, Utxo, Wallet as LdkWallet,
	WalletSource,
};
use lightning::ln::chan_utils::{
	aggregated_htlc_success_input_output_pair_weight, get_to_countersigner_keyed_anchor_redeemscript,
};
use lightning::util::async_poll::AsyncResult;

use super::Wallet;
use crate::fee_estimator::OnchainFeeEstimator;
use crate::logger::Logger;
use crate::types::BumpTransactionEventHandler;

/// The wallet's own input, the change and the frame around them, a little rounded up.
const CHILD_WEIGHT: u64 = 700;

/// What coin selection did during one run of LDK's bump handler. Runs hold the operation
/// lock, so there is one at a time.
#[derive(Default)]
pub(crate) struct BumpSelection {
	/// How many of the event's inputs got their coins and were sent on.
	served: usize,
	/// Whether the last selection failed, which is what makes LDK's handler give up.
	failed: bool,
}

/// Let LDK's handler pay for a claim from the wallet, within [`hold_bump_rate`], and a fifth
/// lower each time the coins cannot pay the rate. LDK sends nothing in that case, also not our
/// own commitment, and it never lowers the rate it once asked for: one absurd estimate would
/// keep our side of a closing channel off the chain for good.
pub(crate) async fn run(
	wallet: &Wallet,
	handler: &BumpTransactionEventHandler,
	mut event: BumpTransactionEvent,
) {
	hold_bump_rate(&mut event, &wallet.fee_estimator);
	loop {
		*wallet.bump_selection.lock().unwrap() = BumpSelection::default();
		handler.handle_event(&event).await;
		let selection = std::mem::take(&mut *wallet.bump_selection.lock().unwrap());
		if !selection.failed {
			return;
		}
		let rate = match &mut event {
			BumpTransactionEvent::ChannelClose {
				package_target_feerate_sat_per_1000_weight: rate, ..
			} => {
				if *rate <= FEERATE_FLOOR_SATS_PER_KW {
					// The coins can add nothing. Asked for no more than the commitment has
					// already, LDK broadcasts it on its own.
					*rate = 0;
					continue;
				}
				rate
			},
			BumpTransactionEvent::HTLCResolution {
				target_feerate_sat_per_1000_weight: rate,
				htlc_descriptors,
				..
			} => {
				// In order: the first ones are on their way.
				htlc_descriptors.drain(..selection.served);
				if *rate <= FEERATE_FLOOR_SATS_PER_KW || htlc_descriptors.is_empty() {
					// Without a fee of its own this claim cannot be relayed. LDK asks again.
					return;
				}
				rate
			},
		};
		*rate = (*rate - *rate / 5).max(FEERATE_FLOOR_SATS_PER_KW);
	}
}

/// Hold the rate the on-chain wallet pays for a claim: see
/// [`OnchainFeeEstimator::bump_rate`]. Never raises it.
fn hold_bump_rate(event: &mut BumpTransactionEvent, fees: &OnchainFeeEstimator) {
	match event {
		BumpTransactionEvent::ChannelClose {
			package_target_feerate_sat_per_1000_weight: rate,
			commitment_tx,
			anchor_descriptor,
			..
		} => {
			// Everything on our commitment but the output that is already the peer's.
			let parameters = &anchor_descriptor.channel_derivation_parameters.transaction_parameters;
			let theirs = parameters.counterparty_parameters.as_ref().map(|peer| {
				get_to_countersigner_keyed_anchor_redeemscript(&peer.pubkeys.payment_point)
					.to_p2wsh()
			});
			let value = commitment_tx
				.output
				.iter()
				.filter(|output| Some(&output.script_pubkey) != theirs.as_ref())
				.map(|output| output.value.to_sat())
				.sum();
			*rate = fees.bump_rate(*rate, value, commitment_tx.weight().to_wu() + CHILD_WEIGHT);
		},
		BumpTransactionEvent::HTLCResolution {
			target_feerate_sat_per_1000_weight: rate,
			htlc_descriptors,
			..
		} => {
			let value = htlc_descriptors.iter().map(|htlc| htlc.htlc.amount_msat / 1000).sum();
			let weight = htlc_descriptors.iter().fold(CHILD_WEIGHT, |sum, htlc| {
				let parameters = &htlc.channel_derivation_parameters.transaction_parameters;
				sum + aggregated_htlc_success_input_output_pair_weight(
					&parameters.channel_type_features,
				)
			});
			*rate = fees.bump_rate(*rate, value, weight);
		},
	}
}

pub(crate) struct BumpWallet {
	wallet: Arc<Wallet>,
	logger: Arc<Logger>,
}

impl BumpWallet {
	pub(crate) fn new(wallet: Arc<Wallet>, logger: Arc<Logger>) -> Self {
		Self { wallet, logger }
	}
}

struct ClaimSource<'a> {
	wallet: &'a Wallet,
	claim: Option<OutPoint>,
	allow_other_bumps: bool,
}

impl WalletSource for ClaimSource<'_> {
	fn list_confirmed_utxos<'a>(&'a self) -> AsyncResult<'a, Vec<Utxo>, ()> {
		Box::pin(async move {
			self.wallet.list_confirmed_utxos_for_claim(self.claim, self.allow_other_bumps)
		})
	}
	fn get_change_script<'a>(&'a self) -> AsyncResult<'a, ScriptBuf, ()> {
		self.wallet.get_change_script()
	}
	fn sign_psbt<'a>(&'a self, psbt: Psbt) -> AsyncResult<'a, Transaction, ()> {
		self.wallet.sign_psbt(psbt)
	}
}

impl CoinSelectionSource for BumpWallet {
	fn select_confirmed_utxos<'a>(
		&'a self,
		claim_id: ClaimId,
		must_spend: Vec<Input>,
		must_pay_to: &'a [TxOut],
		target_feerate_sat_per_1000_weight: u32,
		max_tx_weight: u64,
	) -> AsyncResult<'a, CoinSelection, ()> {
		Box::pin(async move {
			let inputs = must_spend.len();
			let record = |selected: Result<CoinSelection, ()>| {
				let mut selection = self.wallet.bump_selection.lock().unwrap();
				selection.failed = selected.is_err();
				if selected.is_ok() {
					selection.served += inputs;
				}
				selected
			};
			let source = ClaimSource {
				wallet: &self.wallet,
				claim: must_spend.first().map(|i| i.outpoint),
				allow_other_bumps: false,
			};
			// The shared node gate covers selection through signing. Persisted
			// ownership, not LDK's ephemeral locked_utxos map, supplies exclusions
			// after restart. Keep LDK's fee/weight/selection algorithm unchanged.
			let preferred = LdkWallet::new(&source, self.logger.as_ref())
				.select_confirmed_utxos(
					claim_id,
					must_spend.clone(),
					must_pay_to,
					target_feerate_sat_per_1000_weight,
					max_tx_weight,
				)
				.await;
			if preferred.is_ok() {
				return record(preferred);
			}
			// CoinSelectionSource requires deliberate bump-vs-bump conflicts as
			// a last resort when every fee UTXO belongs to another claim. Never
			// admit ordinary send/funding reservations into that fallback.
			let fallback = ClaimSource { allow_other_bumps: true, ..source };
			let selected = LdkWallet::new(&fallback, self.logger.as_ref())
				.select_confirmed_utxos(
					claim_id,
					must_spend,
					must_pay_to,
					target_feerate_sat_per_1000_weight,
					max_tx_weight,
				)
				.await;
			record(selected)
		})
	}
	fn sign_psbt<'a>(&'a self, psbt: Psbt) -> AsyncResult<'a, Transaction, ()> {
		self.wallet.sign_psbt(psbt)
	}
}
