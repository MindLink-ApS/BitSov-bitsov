//! Static pricing engine — fixed msat prices per kind category.
//!
//! Reads prices from configuration. Maps each UKM kind to its category,
//! then returns the configured price for that category. Real-time signaling
//! kinds (400-499) are priceable and must use the normal payment gate.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use konsensus_core::kind::KindCategory;
use konsensus_core::traits::pricing::{PricingEngine, PricingError};

/// Kinds that can carry a tariff of their own, apart from their category's:
/// long-form mail, call setup and paid call blocks. A node publishes each
/// one whose tariff differs ([`PricingEngine::category_price_overrides`]).
/// A sender never prices one of these at its category's tariff: a contact
/// whose table lacks the kind's own key (an older node publishes categories
/// only) is asked for it, or the send is refused unpaid.
pub const OWN_TARIFF_KINDS: [u16; 3] = [
    konsensus_core::kind::KIND_LONGFORM,
    konsensus_core::kind::KIND_CALL_INVITE,
    konsensus_core::kind::KIND_CALL_BLOCK,
];

/// Static pricing configuration — fixed msat per kind category.
///
/// Matches the `[pricing]` section in `konsensus.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticPricingConfig {
    /// Price for chat messages (kinds 0-99) in millisatoshis.
    pub chat_msat: u64,
    /// Price for long-form messages (KIND_LONGFORM = 1, mail-style) in millisatoshis.
    pub longform_msat: u64,
    /// Price for calendar events (also covers structured data) in millisatoshis.
    pub calendar_msat: u64,
    /// Price for file references (kinds 200-299) in millisatoshis.
    pub file_ref_msat: u64,
    /// Price for control messages (kinds 900-999) in millisatoshis.
    pub control_msat: u64,
    /// Price for collaboration messages (kinds 300-399) in millisatoshis.
    #[serde(default = "default_collab_msat")]
    pub collaboration_msat: u64,
    /// Price for real-time signaling messages (kinds 400-499) in millisatoshis.
    #[serde(default = "default_realtime_signal_msat")]
    pub realtime_signal_msat: u64,
    /// Call setup: the price of a call offer (KIND_CALL_INVITE = 400)
    /// in millisatoshis. Answers, ICE and hangups keep `realtime_signal_msat`.
    #[serde(default = "default_call_msat")]
    pub call_msat: u64,
    /// Receiver-owned price of each 60-second CALL_BLOCK (404), in msat.
    #[serde(default = "default_call_msat")]
    pub call_block_msat: u64,
    /// Price for app extension messages (kinds 1000+) in millisatoshis.
    #[serde(default = "default_app_ext_msat")]
    pub app_ext_msat: u64,
    /// Price for web content messages (kinds 500-599) in millisatoshis.
    /// Used by the sovereign browser — page requests, responses, manifests.
    /// Default 1 sat: the porch read floor (BROWSE.md §3).
    #[serde(default = "default_web_content_msat")]
    pub web_content_msat: u64,
    /// Price for relay storage control kinds (600-699) in millisatoshis.
    /// Relay store-and-forward is a paid service, separate from the
    /// sender→recipient message payment (T2R3, ADR-034).
    #[serde(default = "default_relay_storage_msat")]
    pub relay_storage_msat: u64,
}

fn default_collab_msat() -> u64 {
    25
}

fn default_realtime_signal_msat() -> u64 {
    50
}

fn default_call_msat() -> u64 {
    10_000
}

fn default_app_ext_msat() -> u64 {
    10
}

fn default_web_content_msat() -> u64 {
    1_000
}

fn default_relay_storage_msat() -> u64 {
    100
}

impl Default for StaticPricingConfig {
    fn default() -> Self {
        Self {
            chat_msat: 10,
            longform_msat: 50,
            calendar_msat: 25,
            file_ref_msat: 100,
            control_msat: 1,
            collaboration_msat: 25,
            realtime_signal_msat: 50,
            call_msat: default_call_msat(),
            call_block_msat: default_call_msat(),
            app_ext_msat: 10,
            web_content_msat: default_web_content_msat(),
            relay_storage_msat: 100,
        }
    }
}

/// Static pricing engine implementing `PricingEngine`.
///
/// Returns fixed prices based on kind category. No chain data required.
pub struct StaticPricingEngine {
    config: StaticPricingConfig,
}

impl StaticPricingEngine {
    /// Create a new static pricing engine with the given config.
    pub fn new(config: StaticPricingConfig) -> Self {
        Self { config }
    }

    /// Get the price for a category.
    fn price_for_category(&self, category: KindCategory) -> Result<u64, PricingError> {
        match category {
            KindCategory::Communication => Ok(self.config.chat_msat),
            KindCategory::StructuredData => Ok(self.config.calendar_msat),
            KindCategory::FilesMedia => Ok(self.config.file_ref_msat),
            KindCategory::Collaboration => Ok(self.config.collaboration_msat),
            KindCategory::RealTimeSignaling => Ok(self.config.realtime_signal_msat),
            KindCategory::WebContent => Ok(self.config.web_content_msat),
            KindCategory::Storage => Ok(self.config.relay_storage_msat),
            KindCategory::Control => Ok(self.config.control_msat),
            KindCategory::AppExtension => Ok(self.config.app_ext_msat),
            KindCategory::Unknown => Err(PricingError::NotPriceable(0)),
        }
    }
}

impl StaticPricingEngine {
    /// The tariff of one of [`OWN_TARIFF_KINDS`]; `None` for any other kind.
    fn own_tariff(&self, kind: u16) -> Option<u64> {
        match kind {
            // Long-form mail carries more data than chat (email-style).
            konsensus_core::kind::KIND_LONGFORM => Some(self.config.longform_msat),
            // A call offer pays for setup; the rest of the call's signalling
            // stays at the realtime category price.
            konsensus_core::kind::KIND_CALL_INVITE => Some(self.config.call_msat),
            konsensus_core::kind::KIND_CALL_BLOCK => Some(self.config.call_block_msat),
            _ => None,
        }
    }
}

#[async_trait]
impl PricingEngine for StaticPricingEngine {
    fn category_price_overrides(&self) -> Option<Vec<u16>> {
        Some(
            OWN_TARIFF_KINDS
                .into_iter()
                .filter(|kind| self.own_tariff(*kind) != self.price_for_category(KindCategory::from_kind(*kind)).ok())
                .collect(),
        )
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    async fn get_price_msat(&self, kind: u16) -> Result<u64, PricingError> {
        let category = KindCategory::from_kind(kind);
        if matches!(category, KindCategory::Unknown) {
            return Err(PricingError::NotPriceable(kind));
        }
        match self.own_tariff(kind) {
            Some(price) => Ok(price),
            None => self.price_for_category(category),
        }
    }

    async fn get_category_price_msat(&self, category: KindCategory) -> Result<u64, PricingError> {
        self.price_for_category(category)
    }
}

#[cfg(test)]
#[path = "tests/static_pricing.rs"]
mod tests;
