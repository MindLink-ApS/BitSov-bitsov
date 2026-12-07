//! Forwarding fee for private channels that still carry LDK's stock tariff.
//!
//! LDK's `ChannelConfig::default()` charges a flat 1,000 msat base fee per
//! forward with no proportional part. Neither the open path nor the accept
//! path sets a channel config, so every private channel ended up on that
//! tariff. Paid messages are priced around 1 sat, so a message routed through
//! one intermediate node cost the sender twice its price.
//!
//! Private channels that still carry exactly the stock tariff move to a small
//! base plus a proportional fee. Any other tariff, announced channels and the
//! hub service's zero-conf channels are left untouched. The forwarding node
//! sets the fee; the sender still pays it inside its own routing-fee ceiling.

use ldk_node::config::ChannelConfig;

/// Flat part of the forwarding fee on private channels, msat.
pub const DEFAULT_FORWARDING_FEE_BASE_MSAT: u32 = 10;
/// Proportional part, parts per million (1,000 = 0.1%).
pub const DEFAULT_FORWARDING_FEE_PPM: u32 = 1_000;

/// LDK's stock tariff (`ChannelConfig::default()`), which nobody chose.
const STOCK_BASE_MSAT: u32 = 1_000;
const STOCK_PPM: u32 = 0;

/// The channel facts the decision needs.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ChannelFacts {
    pub announced: bool,
    pub outbound: bool,
    pub confirmations_required: Option<u32>,
}

/// New config for a private channel still on LDK's stock tariff, else `None`.
pub(crate) fn default_tariff(
    facts: ChannelFacts,
    hub_service_enabled: bool,
    mut config: ChannelConfig,
) -> Option<ChannelConfig> {
    // A hub service prices its own zero-conf channels; never race it.
    let hub_channel =
        hub_service_enabled && facts.outbound && facts.confirmations_required == Some(0);
    if facts.announced
        || hub_channel
        || config.forwarding_fee_base_msat != STOCK_BASE_MSAT
        || config.forwarding_fee_proportional_millionths != STOCK_PPM
    {
        return None;
    }
    config.forwarding_fee_base_msat = DEFAULT_FORWARDING_FEE_BASE_MSAT;
    config.forwarding_fee_proportional_millionths = DEFAULT_FORWARDING_FEE_PPM;
    Some(config)
}

/// Channel config new channels start with (inbound and outbound), so a peer's
/// first channel_update and the invoices it issues already carry the small
/// fee. The reconciliation below covers channels opened before this existed.
pub fn default_channel_config() -> ChannelConfig {
    ChannelConfig {
        forwarding_fee_base_msat: DEFAULT_FORWARDING_FEE_BASE_MSAT,
        forwarding_fee_proportional_millionths: DEFAULT_FORWARDING_FEE_PPM,
        ..Default::default()
    }
}

/// Idempotent startup/ChannelReady reconciliation.
pub(crate) fn apply(
    node: &ldk_node::Node,
    hub_service_enabled: bool,
) -> Result<(), ldk_node::NodeError> {
    for channel in node.list_channels() {
        let facts = ChannelFacts {
            announced: channel.is_announced,
            outbound: channel.is_outbound,
            confirmations_required: channel.confirmations_required,
        };
        if let Some(config) = default_tariff(facts, hub_service_enabled, channel.config) {
            node.update_channel_config(
                &channel.user_channel_id,
                channel.counterparty_node_id,
                config,
            )?;
        }
    }
    Ok(())
}

/// Run the hub tariff step and the private-channel fee step independently:
/// an error in one never skips the other. The first error is returned so the
/// caller's retry still runs.
pub(crate) fn reconcile(
    hub: impl FnOnce() -> Result<(), ldk_node::NodeError>,
    private: impl FnOnce() -> Result<(), ldk_node::NodeError>,
) -> Result<(), ldk_node::NodeError> {
    let hub = hub();
    let private = private();
    hub.and(private)
}

/// Fee a forwarding node on this tariff charges for `amount_msat`.
pub fn default_fee_msat(amount_msat: u64) -> u64 {
    u64::from(DEFAULT_FORWARDING_FEE_BASE_MSAT)
        + amount_msat.saturating_mul(u64::from(DEFAULT_FORWARDING_FEE_PPM)) / 1_000_000
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIVATE: ChannelFacts = ChannelFacts {
        announced: false,
        outbound: true,
        confirmations_required: Some(6),
    };

    #[test]
    fn ldk_stock_tariff_is_what_made_a_routed_message_cost_double() {
        let stock = ChannelConfig::default();
        assert_eq!(stock.forwarding_fee_base_msat, STOCK_BASE_MSAT);
        assert_eq!(stock.forwarding_fee_proportional_millionths, STOCK_PPM);
    }

    #[test]
    fn private_channel_on_stock_tariff_moves_to_the_small_default() {
        let config = default_tariff(PRIVATE, false, ChannelConfig::default()).unwrap();
        assert_eq!(
            config.forwarding_fee_base_msat,
            DEFAULT_FORWARDING_FEE_BASE_MSAT
        );
        assert_eq!(
            config.forwarding_fee_proportional_millionths,
            DEFAULT_FORWARDING_FEE_PPM
        );
        // Every other channel parameter is preserved.
        let stock = ChannelConfig::default();
        assert_eq!(config.cltv_expiry_delta, stock.cltv_expiry_delta);
        assert_eq!(
            config.accept_underpaying_htlcs,
            stock.accept_underpaying_htlcs
        );
        // Idempotent: the new tariff is not rewritten again.
        assert!(default_tariff(PRIVATE, false, config).is_none());
    }

    #[test]
    fn a_routed_one_sat_message_costs_price_plus_a_small_fee() {
        assert_eq!(default_fee_msat(1_000), 11);
        assert!(
            default_fee_msat(1_000) * 10 < 1_000,
            "fee under 10% of a 1-sat message"
        );
    }

    #[test]
    fn chosen_announced_and_hub_tariffs_are_left_alone() {
        let chosen = ChannelConfig {
            forwarding_fee_base_msat: 1_000,
            forwarding_fee_proportional_millionths: 500,
            ..Default::default()
        };
        assert!(default_tariff(PRIVATE, false, chosen).is_none());
        let zero = ChannelConfig {
            forwarding_fee_base_msat: 0,
            ..Default::default()
        };
        assert!(default_tariff(PRIVATE, false, zero).is_none());
        let announced = ChannelFacts {
            announced: true,
            ..PRIVATE
        };
        assert!(default_tariff(announced, false, ChannelConfig::default()).is_none());
        let hub = ChannelFacts {
            confirmations_required: Some(0),
            ..PRIVATE
        };
        assert!(default_tariff(hub, true, ChannelConfig::default()).is_none());
        // Without the hub service, a zero-conf private channel is ordinary.
        assert!(default_tariff(hub, false, ChannelConfig::default()).is_some());
        // An inbound channel on a hub node is not the service's to price.
        let inbound = ChannelFacts {
            outbound: false,
            ..hub
        };
        assert!(default_tariff(inbound, true, ChannelConfig::default()).is_some());
    }

    #[test]
    fn private_fee_applies_even_when_the_hub_tariff_step_fails() {
        let mut private_ran = false;
        let result = reconcile(
            || Err(ldk_node::NodeError::ChannelConfigUpdateFailed),
            || {
                private_ran = true;
                Ok(())
            },
        );
        assert!(private_ran);
        assert!(result.is_err(), "the hub error still schedules a retry");
        let mut hub_ran = false;
        let result = reconcile(
            || {
                hub_ran = true;
                Ok(())
            },
            || Err(ldk_node::NodeError::ChannelConfigUpdateFailed),
        );
        assert!(hub_ran);
        assert!(result.is_err());
        assert!(reconcile(|| Ok(()), || Ok(())).is_ok());
    }

    #[test]
    fn new_channels_start_on_the_small_default_so_peers_never_see_the_stock_fee() {
        let config = default_channel_config();
        assert_eq!(
            config.forwarding_fee_base_msat,
            DEFAULT_FORWARDING_FEE_BASE_MSAT
        );
        assert_eq!(
            config.forwarding_fee_proportional_millionths,
            DEFAULT_FORWARDING_FEE_PPM
        );
        // Nothing left for the reconciliation to rewrite on a new channel.
        assert!(default_tariff(PRIVATE, false, config).is_none());
    }
}
