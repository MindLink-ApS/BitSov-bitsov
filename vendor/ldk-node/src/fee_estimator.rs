// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};

use bitcoin::{FeeRate, Network};
use lightning::chain::chaininterface::{
	ConfirmationTarget as LdkConfirmationTarget, FeeEstimator as LdkFeeEstimator,
	FEERATE_FLOOR_SATS_PER_KW,
};

use crate::logger::{log_warn, LdkLogger, Logger};
use crate::Error;

/// BITSOV-PATCH: the most this node pays per vbyte when it chooses the fee itself,
/// unless the owner sets another ceiling. Six-block estimates on busy mainnet days
/// have been around 50 to 200 sat/vB; only a few extreme days went above 300, and
/// a wrong estimate is typically in the thousands.
pub const DEFAULT_MAX_FEE_RATE_SAT_PER_VB: u64 = 300;

/// 5 sat/vB, per kWU: a sweep at this rate or less goes out whatever share it takes.
const SWEEP_ALWAYS_RATE: u32 = 5 * 250;

const DEFAULT_MAX_RATE: FeeRate = FeeRate::from_sat_per_kwu(DEFAULT_MAX_FEE_RATE_SAT_PER_VB * 250);

// Rounded up. `FeeRate`'s own conversion overflows on the largest estimate a source can send.
fn sat_per_vb(rate: FeeRate) -> u64 {
    rate.to_sat_per_kwu().div_ceil(250)
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) enum ConfirmationTarget {
	/// The default target for onchain payments.
	OnchainPayment,
	/// The target used for funding transactions.
	ChannelFunding,
	/// Targets used by LDK.
	Lightning(LdkConfirmationTarget),
}

pub(crate) trait FeeEstimator {
	fn estimate_fee_rate(&self, confirmation_target: ConfirmationTarget) -> FeeRate;
}

impl From<LdkConfirmationTarget> for ConfirmationTarget {
	fn from(value: LdkConfirmationTarget) -> Self {
		Self::Lightning(value)
	}
}

#[derive(Clone)]
pub(crate) struct OnchainFeeEstimator {
	funding_max_age_secs: u64,
	max_rate: FeeRate,
	mainnet: bool,
	/// Set for the output sweeper's own view, see [`Self::for_sweeper`].
	sweeper: bool,
	logger: Option<Arc<Logger>>,
	fee_rate_cache: Arc<RwLock<HashMap<ConfirmationTarget, FeeRate>>>,
	updated_at: Arc<RwLock<Option<std::time::Instant>>>,
	funding_targets: Arc<RwLock<HashSet<ConfirmationTarget>>>,
	sweep_note: Arc<Mutex<Option<String>>>,
}

impl OnchainFeeEstimator {
	// W1 needs the one-block estimate without LDK's fee-inflation protection margin.
	pub(crate) fn tower_justice_rate(&self) -> u32 {
		let cache = self.fee_rate_cache.read().unwrap();
		let target = LdkConfirmationTarget::MaximumFeeEstimate;
		let Some(adjusted) = cache.get(&target.into()) else {
			return get_fallback_rate_for_ldk_target(target);
		};
		// All chain sources cache apply_post_estimation_adjustments below. Invert its
		// floor(raw * 11 / 10) + 2500 exactly for integer sat/kWU, without fetching
		// another estimate or changing the fee cache / disabled-node behavior.
		let raw = (u128::from(adjusted.to_sat_per_kwu().saturating_sub(2500)) * 10).div_ceil(11);
		// The lowest prepared penalty is held to the ceiling; the higher steps (4 and 16
		// times this rate) stay for a day when the estimate was right.
		let raw = raw.min(u128::from(self.peer_ceiling().to_sat_per_kwu()));
		raw.clamp(FEERATE_FLOOR_SATS_PER_KW as u128, u32::MAX as u128) as u32
	}

	pub(crate) fn new(fee_refresh_interval_secs: u64) -> Self {
		let fee_rate_cache = Arc::new(RwLock::new(HashMap::new()));
		Self {
			funding_max_age_secs: fee_refresh_interval_secs.saturating_mul(2).max(900),
			max_rate: DEFAULT_MAX_RATE,
			mainnet: false,
			sweeper: false,
			logger: None,
			fee_rate_cache,
			updated_at: Arc::new(RwLock::new(None)),
			funding_targets: Arc::new(RwLock::new(HashSet::new())),
			sweep_note: Arc::new(Mutex::new(None)),
		}
	}

	/// The same estimates for the output sweeper, which moves the coins of a closed channel.
	/// Only this node can spend them and no deadline runs, so OutputSpendingFee is held to the
	/// owner's ceiling here and nowhere else.
	pub(crate) fn for_sweeper(&self) -> Self {
		Self { sweeper: true, ..self.clone() }
	}

	pub(crate) fn with_ceiling(
		mut self, max_sat_per_vb: u64, network: Network, logger: Arc<Logger>,
	) -> Self {
		// Never below the lowest rate a transaction is built at: 1 sat/vB is 250 per kWU,
		// the floor 253.
		self.max_rate = FeeRate::from_sat_per_vb(max_sat_per_vb)
			.unwrap_or(FeeRate::MAX)
			.max(FeeRate::from_sat_per_kwu(FEERATE_FLOOR_SATS_PER_KW as u64));
		self.mainnet = network == Network::Bitcoin;
		self.logger = Some(logger);
		self
	}

	/// The rate for a transaction this wallet builds when the owner named none: a
	/// fresh estimate, never above the ceiling. Only a test network whose source has
	/// no estimate for `target` falls back to the built-in rate.
	pub(crate) fn wallet_rate(&self, target: ConfirmationTarget) -> Result<FeeRate, Error> {
		match self.funding_rate(target) {
			Err(Error::FeerateEstimationUpdateFailed)
				if !self.mainnet && !self.funding_targets.read().unwrap().contains(&target) =>
			{
				Ok(self.estimate_fee_rate(target))
			},
			result => result,
		}
	}

	/// Whether the estimates are old enough to read again although nothing else asks for it:
	/// half of the age at which they are refused.
	pub(crate) fn refresh_due(&self) -> bool {
		self.updated_at
			.read()
			.unwrap()
			.is_none_or(|time| time.elapsed().as_secs() >= self.funding_max_age_secs / 2)
	}

	/// Whether a rate the owner named is above the ceiling for the rates this node chooses.
	pub(crate) fn is_above_ceiling(&self, rate: FeeRate) -> bool {
		rate > self.max_rate
	}

	/// The ceiling where a low one would harm the owner: fees agreed with a peer, and
	/// claims against one.
	fn peer_ceiling(&self) -> FeeRate {
		self.max_rate.max(DEFAULT_MAX_RATE)
	}

	/// The ceiling for a fee LDK asks for on its own, where refusing is not possible.
	/// The rate is lowered to it and the transaction still goes out.
	fn automatic_ceiling(&self, target: ConfirmationTarget) -> FeeRate {
		use LdkConfirmationTarget as Ldk;
		match target {
			ConfirmationTarget::Lightning(Ldk::OutputSpendingFee) if self.sweeper => self.max_rate,
			// The channel monitor's claims race a deadline: a low fee loses the money. It asks
			// for OutputSpendingFee too, for a penalty when no payment is pending. What the
			// on-chain wallet adds to such a claim is held by bump_rate.
			// MaximumFeeEstimate is also LDK's own limit on exposure.
			ConfirmationTarget::Lightning(
				Ldk::UrgentOnChainSweep | Ldk::OutputSpendingFee | Ldk::MaximumFeeEstimate,
			) => FeeRate::MAX,
			ConfirmationTarget::OnchainPayment | ConfirmationTarget::ChannelFunding => {
				self.max_rate
			},
			// Agreed with the channel peer (commitment and cooperative-close fees). An owner's
			// low ceiling must not make the peer refuse them and close the channel by force.
			ConfirmationTarget::Lightning(_) => self.peer_ceiling(),
		}
	}

	/// The rate for a claim the on-chain wallet pays for: the bump of a one-sided close, or
	/// an HTLC claim. LDK never lowers a rate it has once asked for, so one absurd estimate
	/// would stay for as long as the claim is open. Up to the ceiling LDK's rate stands.
	/// Above it, only as far as today's estimate still supports it (the factor of five LDK
	/// itself allows) and at most half of `value_sats`, what the claim is worth.
	pub(crate) fn bump_rate(&self, asked: u32, value_sats: u64, weight: u64) -> u32 {
		let ceiling = self.peer_ceiling().to_sat_per_kwu();
		let today = self
			.estimate_fee_rate(LdkConfirmationTarget::UrgentOnChainSweep.into())
			.to_sat_per_kwu();
		let half_of_value = (value_sats / 2).saturating_mul(1000) / weight.max(1);
		let limit = today.saturating_mul(5).min(half_of_value).max(ceiling);
		asked.min(u32::try_from(limit).unwrap_or(u32::MAX))
	}

	/// Whether a sweep of `value_sats` may pay `fee_sats` now. Only this node can spend
	/// these coins and no deadline runs, so a fee above a tenth of them waits for a lower
	/// rate. At SWEEP_ALWAYS_RATE or less there is little to wait for.
	pub(crate) fn sweep_may_pay(&self, value_sats: u64, fee_sats: u64, rate: u32) -> bool {
		let fine = rate <= SWEEP_ALWAYS_RATE || fee_sats <= value_sats / 10;
		let estimate = self.estimate_fee_rate(LdkConfirmationTarget::OutputSpendingFee.into());
		let note = if !fine {
			Some(format!(
				"{value_sats} sats from a closed channel wait for a lower fee: moving them now would cost {fee_sats} sats ({} sat/vB), more than a tenth. The node keeps trying.",
				u64::from(rate).div_ceil(250),
			))
		} else if estimate > self.max_rate {
			Some(format!(
				"{value_sats} sats from a closed channel are offered at this node's fee ceiling of {} sat/vB while the estimate is {} sat/vB, and may wait until fees fall. Raise lightning.max_onchain_fee_rate_sat_per_vb to pay more.",
				sat_per_vb(self.max_rate),
				sat_per_vb(estimate),
			))
		} else {
			None
		};
		let mut last = self.sweep_note.lock().unwrap();
		if let (Some(logger), Some(note)) = (&self.logger, &note) {
			// The sweeper asks every half minute: say it once.
			if last.as_ref() != Some(note) {
				log_warn!(logger, "{}", note);
			}
		}
		*last = note;
		fine
	}

	/// Why the last sweep waits, or may wait, in words for the owner.
	pub(crate) fn sweep_note(&self) -> Option<String> {
		self.sweep_note.lock().unwrap().clone()
	}

	/// A fresh estimate from the chain source, never above the ceiling.
	pub(crate) fn funding_rate(&self, target: ConfirmationTarget) -> Result<FeeRate, Error> {
		let cache = self.fee_rate_cache.read().unwrap();
		if self
			.updated_at
			.read()
			.unwrap()
			.is_none_or(|time| time.elapsed().as_secs() > self.funding_max_age_secs)
		{
			return Err(Error::FeerateEstimationUpdateFailed);
		}
		if !self.funding_targets.read().unwrap().contains(&target) {
			return Err(Error::FeerateEstimationUpdateFailed);
		}
		let rate = cache
			.get(&target)
			.ok_or(Error::FeerateEstimationUpdateFailed)?;
		let rate =
			FeeRate::from_sat_per_kwu(rate.to_sat_per_kwu().max(FEERATE_FLOOR_SATS_PER_KW as u64));
		if rate > self.max_rate {
			return Err(Error::FeeRateAboveCeiling {
				sat_per_vb: sat_per_vb(rate),
				ceiling_sat_per_vb: sat_per_vb(self.max_rate),
			});
		}
		Ok(rate)
	}

	#[cfg(test)]
	pub(crate) fn age_estimates(&self, age: std::time::Duration) {
		*self.updated_at.write().unwrap() = Some(std::time::Instant::now() - age);
	}

	#[cfg(test)]
	pub(crate) fn set_test_fee_rate_cache(
		&self,
		rates: HashMap<ConfirmationTarget, FeeRate>,
	) -> bool {
		let targets = rates.keys().copied().collect();
		self.set_fee_rate_cache(rates, targets)
	}

	// Updates the fee rate cache and returns if the new values changed.
	pub(crate) fn set_fee_rate_cache(
		&self,
		fee_rate_cache_update: HashMap<ConfirmationTarget, FeeRate>,
		funding_targets: HashSet<ConfirmationTarget>,
	) -> bool {
		if let Some(logger) = &self.logger {
			let highest = funding_targets
				.iter()
				.filter(|target| self.automatic_ceiling(**target) < FeeRate::MAX)
				.filter_map(|target| fee_rate_cache_update.get(target))
				.max();
			if let Some(rate) = highest.filter(|rate| **rate > self.max_rate) {
				log_warn!(
					logger,
					"The chain source estimates {} sat/vB, above this node's fee ceiling of {} sat/vB: sends and channel opens without a named rate are refused; sweeps of closed channels are offered at the ceiling",
					sat_per_vb(*rate),
					sat_per_vb(self.max_rate)
				);
			}
		}
		let mut locked_fee_rate_cache = self.fee_rate_cache.write().unwrap();
		*self.updated_at.write().unwrap() = Some(std::time::Instant::now());
		*self.funding_targets.write().unwrap() = funding_targets;
		if fee_rate_cache_update != *locked_fee_rate_cache {
			*locked_fee_rate_cache = fee_rate_cache_update;
			true
		} else {
			false
		}
	}
}

impl FeeEstimator for OnchainFeeEstimator {
	fn estimate_fee_rate(&self, confirmation_target: ConfirmationTarget) -> FeeRate {
		let locked_fee_rate_cache = self.fee_rate_cache.read().unwrap();

		let fallback_sats_kwu = get_fallback_rate_for_target(confirmation_target);

		// We'll fall back on this, if we really don't have any other information.
		let fallback_rate = FeeRate::from_sat_per_kwu(fallback_sats_kwu as u64);

		let estimate = *locked_fee_rate_cache
			.get(&confirmation_target)
			.unwrap_or(&fallback_rate);

		// Currently we assume every transaction needs to at least be relayable, which is why we
		// enforce a lower bound of `FEERATE_FLOOR_SATS_PER_KW`.
		FeeRate::from_sat_per_kwu(
			estimate
				.to_sat_per_kwu()
				.max(FEERATE_FLOOR_SATS_PER_KW as u64),
		)
		.min(self.automatic_ceiling(confirmation_target))
	}
}

impl LdkFeeEstimator for OnchainFeeEstimator {
	fn get_est_sat_per_1000_weight(&self, confirmation_target: LdkConfirmationTarget) -> u32 {
		self.estimate_fee_rate(confirmation_target.into())
			.to_sat_per_kwu()
			.try_into()
			.unwrap_or_else(|_| get_fallback_rate_for_ldk_target(confirmation_target))
	}
}

pub(crate) fn get_num_block_defaults_for_target(target: ConfirmationTarget) -> usize {
	match target {
		ConfirmationTarget::OnchainPayment => 6,
		ConfirmationTarget::ChannelFunding => 12,
		ConfirmationTarget::Lightning(ldk_target) => match ldk_target {
			LdkConfirmationTarget::MaximumFeeEstimate => 1,
			LdkConfirmationTarget::UrgentOnChainSweep => 6,
			LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee => 1008,
			LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee => 144,
			LdkConfirmationTarget::AnchorChannelFee => 1008,
			LdkConfirmationTarget::NonAnchorChannelFee => 12,
			LdkConfirmationTarget::ChannelCloseMinimum => 144,
			LdkConfirmationTarget::OutputSpendingFee => 12,
		},
	}
}

pub(crate) fn get_fallback_rate_for_target(target: ConfirmationTarget) -> u32 {
	match target {
		ConfirmationTarget::OnchainPayment => 5000,
		ConfirmationTarget::ChannelFunding => 1000,
		ConfirmationTarget::Lightning(ldk_target) => get_fallback_rate_for_ldk_target(ldk_target),
	}
}

pub(crate) fn get_fallback_rate_for_ldk_target(target: LdkConfirmationTarget) -> u32 {
	match target {
		LdkConfirmationTarget::MaximumFeeEstimate => 8000,
		LdkConfirmationTarget::UrgentOnChainSweep => 5000,
		LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee => FEERATE_FLOOR_SATS_PER_KW,
		LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee => FEERATE_FLOOR_SATS_PER_KW,
		LdkConfirmationTarget::AnchorChannelFee => 500,
		LdkConfirmationTarget::NonAnchorChannelFee => 1000,
		LdkConfirmationTarget::ChannelCloseMinimum => 500,
		LdkConfirmationTarget::OutputSpendingFee => 1000,
	}
}

pub(crate) fn get_all_conf_targets() -> [ConfirmationTarget; 10] {
	[
		ConfirmationTarget::OnchainPayment,
		ConfirmationTarget::ChannelFunding,
		LdkConfirmationTarget::MaximumFeeEstimate.into(),
		LdkConfirmationTarget::UrgentOnChainSweep.into(),
		LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee.into(),
		LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee.into(),
		LdkConfirmationTarget::AnchorChannelFee.into(),
		LdkConfirmationTarget::NonAnchorChannelFee.into(),
		LdkConfirmationTarget::ChannelCloseMinimum.into(),
		LdkConfirmationTarget::OutputSpendingFee.into(),
	]
}

pub(crate) fn apply_post_estimation_adjustments(
	target: ConfirmationTarget,
	estimated_rate: FeeRate,
) -> FeeRate {
	match target {
		ConfirmationTarget::Lightning(
			LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee,
		) => {
			let slightly_less_than_background = estimated_rate
				.to_sat_per_kwu()
				.saturating_sub(250)
				.max(FEERATE_FLOOR_SATS_PER_KW as u64);
			FeeRate::from_sat_per_kwu(slightly_less_than_background)
		}
		ConfirmationTarget::Lightning(LdkConfirmationTarget::MaximumFeeEstimate) => {
			// MaximumFeeEstimate is mostly used for protection against fee-inflation attacks. As
			// users were previously impacted by this limit being too restrictive (read: too low),
			// we bump it here a bit to give them some leeway.
			let slightly_bump = estimated_rate
				.to_sat_per_kwu()
				.saturating_mul(11)
				.saturating_div(10)
				.saturating_add(2500);
			FeeRate::from_sat_per_kwu(slightly_bump)
		}
		_ => estimated_rate,
	}
}

// Chain-source fallbacks remain usable by LDK, but cannot be advertised as a
// confirmation-target estimate. Reject missing, nonfinite and nonpositive data.
pub(crate) fn usable_funding_estimate(rate: Option<f64>) -> bool {
	rate.is_some_and(|value| value.is_finite() && value > 0.0)
}

#[cfg(test)]
mod funding_tests {
	use super::*;
	use crate::funding::FundingPriority;
	#[test]
	fn funding_quote_expiry_tracks_configured_refresh_interval() {
		use crate::config::{BackgroundSyncConfig, EsploraSyncConfig};
		for (interval, max_age) in [(30, 900), (600, 1200), (1800, 3600), (3600, 7200)] {
			let dir = tempfile::tempdir().unwrap();
			let mut builder = crate::Builder::new();
			builder.set_network(bitcoin::Network::Regtest);
			builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
			builder.set_chain_source_esplora(
				"http://unused.invalid".into(),
				Some(EsploraSyncConfig {
					background_sync_config: Some(BackgroundSyncConfig {
						fee_rate_cache_update_interval_secs: interval,
						..Default::default()
					}),
				}),
			);
			let node = builder.build().unwrap();
			node.fee_estimator.set_test_fee_rate_cache(HashMap::from([(
				ConfirmationTarget::ChannelFunding,
				FeeRate::from_sat_per_kwu(1234),
			)]));
			for (age, allowed) in [(max_age, true), (max_age + 1, false)] {
				*node.fee_estimator.updated_at.write().unwrap() =
					Some(std::time::Instant::now() - std::time::Duration::from_secs(age));
				assert_eq!(
					node.funding_fee_quote(FundingPriority::Normal, None)
						.is_ok(),
					allowed,
					"refresh interval {interval}, estimate age {age}"
				);
			}
		}
	}

	#[test]
	fn funding_quotes_refuse_missing_and_stale_estimates() {
		let estimator = OnchainFeeEstimator::new(crate::config::BackgroundSyncConfig::default().fee_rate_cache_update_interval_secs);
		assert!(estimator
			.funding_rate(ConfirmationTarget::ChannelFunding)
			.is_err());
		estimator.set_test_fee_rate_cache(HashMap::from([(
			ConfirmationTarget::ChannelFunding,
			FeeRate::from_sat_per_kwu(1234),
		)]));
		assert_eq!(
			estimator
				.funding_rate(ConfirmationTarget::ChannelFunding)
				.unwrap()
				.to_sat_per_kwu(),
			1234
		);
		assert!(estimator
			.funding_rate(ConfirmationTarget::OnchainPayment)
			.is_err());
		// Default refresh waits 600s then makes a bounded request. It must not
		// create a periodic refusal window while that healthy request completes.
		*estimator.updated_at.write().unwrap() =
			Some(std::time::Instant::now() - std::time::Duration::from_secs(605));
		assert!(estimator
			.funding_rate(ConfirmationTarget::ChannelFunding)
			.is_ok());
		*estimator.updated_at.write().unwrap() =
			Some(std::time::Instant::now() - std::time::Duration::from_secs(1201));
		assert!(estimator
			.funding_rate(ConfirmationTarget::ChannelFunding)
			.is_err());
	}
	#[test]
	fn unavailable_source_estimates_never_qualify_for_funding_quotes() {
		for raw in [
			serde_json::json!(-1),
			serde_json::Value::Null,
			serde_json::json!(0),
			serde_json::json!("bad"),
		] {
			assert!(!usable_funding_estimate(raw.as_f64()));
		}
		assert!(!usable_funding_estimate(None)); // Esplora target conversion missing
		assert!(!usable_funding_estimate(Some(f64::INFINITY)));
		assert!(usable_funding_estimate(Some(0.00001)));
		let estimator = OnchainFeeEstimator::new(crate::config::BackgroundSyncConfig::default().fee_rate_cache_update_interval_secs);
		estimator.set_fee_rate_cache(
			HashMap::from([(
				ConfirmationTarget::ChannelFunding,
				FeeRate::from_sat_per_kwu(250),
			)]),
			HashSet::new(),
		);
		assert!(estimator
			.funding_rate(ConfirmationTarget::ChannelFunding)
			.is_err());
		assert_eq!(
			estimator
				.estimate_fee_rate(ConfirmationTarget::ChannelFunding)
				.to_sat_per_kwu(),
			253
		);
	}
	#[test]
	fn funding_priorities_select_distinct_estimates() {
		let estimator = OnchainFeeEstimator::new(crate::config::BackgroundSyncConfig::default().fee_rate_cache_update_interval_secs);
		estimator.set_test_fee_rate_cache(HashMap::from([
			(
				ConfirmationTarget::Lightning(LdkConfirmationTarget::ChannelCloseMinimum),
				FeeRate::from_sat_per_kwu(500),
			),
			(
				ConfirmationTarget::ChannelFunding,
				FeeRate::from_sat_per_kwu(1500),
			),
			(
				ConfirmationTarget::OnchainPayment,
				FeeRate::from_sat_per_kwu(3000),
			),
		]));
		for (priority, rate) in [
			(FundingPriority::Economy, 500),
			(FundingPriority::Normal, 1500),
			(FundingPriority::Fast, 3000),
		] {
			assert_eq!(
				estimator
					.funding_rate(priority.target())
					.unwrap()
					.to_sat_per_kwu(),
				rate
			);
		}
	}

	fn all_targets_at(sat_per_vb: u64) -> HashMap<ConfirmationTarget, FeeRate> {
		get_all_conf_targets()
			.map(|target| (target, FeeRate::from_sat_per_kwu(sat_per_vb.saturating_mul(250))))
			.into_iter()
			.collect()
	}

	/// Where nobody can be asked: a sweep of our own coins and the fees agreed with a
	/// peer go out at the ceiling, and a claim that races a deadline is not held back.
	/// The channel monitor asks for OutputSpendingFee when no payment is pending, also for
	/// a penalty; only the sweeper's own estimator holds that target.
	#[test]
	fn automatic_fees_are_lowered_to_the_ceiling_except_urgent_claims() {
		use LdkConfirmationTarget as Ldk;
		let dir = tempfile::tempdir().unwrap();
		for (ceiling, sweep, with_peer) in [(300, 300, 300), (20, 20, 300), (1_000, 1_000, 1_000)] {
			let mut config = crate::config::default_config();
			config.network = Network::Regtest;
			config.max_fee_rate_sat_per_vb = ceiling;
			let mut builder = crate::Builder::from_config(config);
			builder.set_storage_dir_path(
				dir.path().join(ceiling.to_string()).to_str().unwrap().into(),
			);
			let node = builder.build().unwrap();
			let estimator = &node.fee_estimator;
			estimator.set_test_fee_rate_cache(all_targets_at(5_000));
			for (target, sat_per_vb) in [
				(Ldk::OutputSpendingFee, 5_000),
				(Ldk::ChannelCloseMinimum, with_peer),
				(Ldk::NonAnchorChannelFee, with_peer),
				(Ldk::AnchorChannelFee, with_peer),
				(Ldk::MinAllowedAnchorChannelRemoteFee, with_peer),
				(Ldk::MinAllowedNonAnchorChannelRemoteFee, with_peer),
				(Ldk::UrgentOnChainSweep, 5_000),
				(Ldk::MaximumFeeEstimate, 5_000),
			] {
				assert_eq!(
					estimator.get_est_sat_per_1000_weight(target),
					sat_per_vb * 250,
					"{target:?} with a ceiling of {ceiling} sat/vB"
				);
			}
			let sweeper = estimator.for_sweeper();
			assert_eq!(
				sweeper.get_est_sat_per_1000_weight(Ldk::OutputSpendingFee),
				sweep * 250,
				"the sweeper with a ceiling of {ceiling} sat/vB"
			);
			// An ordinary day is untouched.
			estimator.set_test_fee_rate_cache(all_targets_at(12));
			assert_eq!(estimator.get_est_sat_per_1000_weight(Ldk::OutputSpendingFee), 12 * 250);
			assert_eq!(sweeper.get_est_sat_per_1000_weight(Ldk::OutputSpendingFee), 12 * 250);
			// The largest number a source can send is refused like any other.
			estimator.set_test_fee_rate_cache(all_targets_at(u64::MAX));
			assert!(matches!(
				estimator.wallet_rate(ConfirmationTarget::OnchainPayment),
				Err(Error::FeeRateAboveCeiling { .. })
			));
		}
	}

	fn node_on(network: Network, ceiling: u64) -> (crate::Node, tempfile::TempDir) {
		let dir = tempfile::tempdir().unwrap();
		let mut config = crate::config::default_config();
		config.network = network;
		config.max_fee_rate_sat_per_vb = ceiling;
		let mut builder = crate::Builder::from_config(config);
		builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
		(builder.build().unwrap(), dir)
	}

	/// A cheating peer publishes an old state on a day at 200 sat/vB, with no payment
	/// pending. The penalty starts at the estimate, also for an owner whose ceiling is 20.
	#[test]
	fn a_penalty_without_pending_payments_is_not_held_to_the_ceiling() {
		use lightning::ln::functional_test_utils::*;
		use lightning::ln::msgs::ChannelMessageHandler;
		use LdkConfirmationTarget as Ldk;
		let (node, _dir) = node_on(Network::Regtest, 20);
		node.fee_estimator.set_test_fee_rate_cache(all_targets_at(200));
		let cfg = create_chanmon_cfgs(2);
		let configs = create_node_cfgs(2, &cfg);
		let managers = create_node_chanmgrs(2, &configs, &[None, None]);
		let nodes = create_network(2, &configs, &managers);
		let (_, _, id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
		let revoked = lightning::get_local_commitment_txn!(nodes[0], id).remove(0);
		// A fee update revokes that state without a payment: LDK counts one that is still in
		// the last two commitments as pending, and then asks for UrgentOnChainSweep.
		*cfg[0].fee_estimator.sat_per_kw.lock().unwrap() += 2_000;
		nodes[0].node.timer_tick_occurred();
		check_added_monitors(&nodes[0], 1);
		let update = get_htlc_update_msgs(&nodes[0], &nodes[1].node.get_our_node_id());
		let from = nodes[0].node.get_our_node_id();
		nodes[1].node.handle_update_fee(from, update.update_fee.as_ref().unwrap());
		let signed = &update.commitment_signed;
		do_commitment_signed_dance(&nodes[1], &nodes[0], signed, false, false);
		for target in [Ldk::OutputSpendingFee, Ldk::UrgentOnChainSweep] {
			let rate = node.fee_estimator.get_est_sat_per_1000_weight(target);
			cfg[1].fee_estimator.target_override.lock().unwrap().insert(target, rate);
		}
		mine_transaction(&nodes[1], &revoked);
		let sent = cfg[1].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
		let txid = revoked.compute_txid();
		let penalty = sent
			.iter()
			.find(|tx| tx.input.iter().all(|input| input.previous_output.txid == txid))
			.expect("a penalty");
		let claimed: u64 = penalty
			.input
			.iter()
			.map(|input| revoked.output[input.previous_output.vout as usize].value.to_sat())
			.sum();
		let fee = claimed - penalty.output.iter().map(|out| out.value.to_sat()).sum::<u64>();
		let rate = fee * 1000 / penalty.weight().to_wu();
		assert!((48_000..=53_000).contains(&rate), "{} sat/vB", rate / 250);
		std::mem::forget(nodes);
	}

	/// Mainnet never pays a made-up rate. A test network without estimates still works.
	#[test]
	fn only_a_test_network_falls_back_to_a_built_in_rate() {
		let target = ConfirmationTarget::OnchainPayment;
		let (test, _dir) = node_on(Network::Signet, 300);
		assert_eq!(test.fee_estimator.wallet_rate(target).unwrap().to_sat_per_kwu(), 5000);
		let (main, _dir) = node_on(Network::Bitcoin, 300);
		assert!(matches!(
			main.fee_estimator.wallet_rate(target),
			Err(Error::FeerateEstimationUpdateFailed)
		));
	}

	/// The lowest ceiling the config accepts still lets transactions out when the network
	/// asks 1 sat/vB: the floor of 253 per kWU is above the 250 that 1 sat/vB comes to.
	#[test]
	fn a_ceiling_of_1_works_on_a_day_at_1() {
		let (node, _dir) = node_on(Network::Regtest, 1);
		let estimator = &node.fee_estimator;
		estimator.set_test_fee_rate_cache(all_targets_at(1));
		for target in [ConfirmationTarget::OnchainPayment, ConfirmationTarget::ChannelFunding] {
			let rate = estimator.wallet_rate(target).map(|rate| rate.to_sat_per_kwu());
			assert_eq!(rate, Ok(253), "{target:?}");
		}
		let sweeper = estimator.for_sweeper();
		let target = LdkConfirmationTarget::OutputSpendingFee;
		assert_eq!(sweeper.get_est_sat_per_1000_weight(target), 253);
		estimator.set_test_fee_rate_cache(all_targets_at(2));
		assert!(estimator.wallet_rate(ConfirmationTarget::OnchainPayment).is_err());
	}

	/// LDK keeps the highest rate it ever asked for. What the wallet pays for a claim
	/// follows today's estimate and the claim's worth instead, but only above the ceiling.
	#[test]
	fn an_absurd_estimate_does_not_stay_with_a_claim() {
		let (node, _dir) = node_on(Network::Regtest, 20);
		let estimator = &node.fee_estimator;
		let bump = |today: u64, asked: u32, value_sats: u64| {
			estimator.set_test_fee_rate_cache(all_targets_at(today));
			estimator.bump_rate(asked * 250, value_sats, 2_000) / 250
		};
		// 500 vbytes. The server said 5,000 once and is right again: the ceiling, not 5,000.
		assert_eq!(bump(12, 5_000, 1_000_000), 300);
		// A real spike is followed, as far as five times today's estimate...
		assert_eq!(bump(400, 500, 1_000_000), 500);
		assert_eq!(bump(100, 5_000, 1_000_000), 500);
		// ...and never past half of what the claim is worth.
		assert_eq!(bump(5_000, 5_000, 1_000_000), 1_000);
		// Up to the ceiling LDK's rate stands, whatever the claim is worth. An owner's low
		// ceiling does not hold a claim: this node's is 20.
		assert_eq!(bump(12, 200, 1_000), 200);
	}
}
