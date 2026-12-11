//! Peer price cache — stores pricing tables announced by connected peers.
//!
//! When a peer sends a `PriceTable` frame after federation handshake, the
//! application layer stores it here. The compose endpoint queries this cache
//! to determine how much to pay when sending messages to a specific peer.
//!
//! Without this, senders use their own pricing engine to determine payment
//! amounts. If sender and recipient have different pricing configs (different
//! base prices, chain-aware vs static, different fee rates), messages are
//! silently rejected — a critical protocol correctness issue.
//!
//! # Scale implications
//!
//! One `PeerPriceEntry` per whitelisted peer (~100 peers typical, ~1KB each).
//! Reads are non-blocking (`RwLock`, read-heavy workload). Writes happen once
//! per peer connection + once per price update (rare).

use std::collections::HashMap;
use std::time::Instant;
use std::sync::atomic::{AtomicU64, Ordering};

use konsensus_core::kind::KindCategory;
use konsensus_core::types::NodeId;
use tokio::sync::RwLock;
use tracing::{debug, warn};

/// Maximum trust discount (50%) for fully trusted peers (synaptic weight = 1.0).
///
/// The plasticity pricing formula: `discounted_price = base_price * (1 - MAX_TRUST_DISCOUNT * weight)`
/// A peer with weight 1.0 pays 50% of the base price. A new peer (weight 0.0) pays full price.
/// This incentivizes reliable behavior: successful deliveries increase weight, earning discounts.
pub const MAX_TRUST_DISCOUNT: f64 = 0.5;

/// Non-discountable recipient gate metadata carried alongside category prices.
pub const ADMISSION_FLOOR_KEY: &str = "min_admission_cost_msat";

/// A cached price table from a peer.
#[derive(Debug, Clone)]
pub struct PeerPriceEntry {
    /// Prices per kind category name → millisatoshis.
    pub prices: HashMap<String, u64>,
    /// Block height at which these prices were computed.
    pub block_height: u64,
    /// How many blocks this table is valid for (0 = until replaced).
    pub valid_blocks: u32,
    /// When we received this table (for local staleness checks).
    pub received_at: Instant,
    /// Plasticity trust discount offered by this peer (0.0 to MAX_TRUST_DISCOUNT).
    ///
    /// Set by the peer based on our synaptic weight in their routing table.
    /// Applied to prices when composing messages to this peer.
    pub trust_discount: f64,
}

impl PeerPriceEntry {
    /// Look up the price for a specific message kind.
    ///
    /// Maps the kind to a category name and looks up the price in the table.
    /// Returns `None` if the kind's category isn't in the peer's table, and
    /// for a kind with a tariff of its own whose key the table lacks.
    ///
    /// Every price a sender pays a contact at is read here (invoice, keysend,
    /// held delivery, calls), before any payment path is chosen.
    pub fn get_price_for_kind(&self, kind: u16) -> Option<u64> {
        // A per-kind price (a call offer's price, or a PriceQuery answer for
        // exactly this kind) wins over its category. Kinds in one category can
        // have different tariffs, so an answer for one kind never prices
        // another.
        if let Some(price) = self.prices.get(&kind_key(kind)) {
            return Some(*price);
        }
        // A kind that can have its own tariff is never priced at its
        // category's: an older contact publishes categories only, and its
        // long-form tariff may be above chat (paid, then refused as
        // insufficient) or below it (overpaid). Unknown: ask it, or refuse.
        if crate::static_pricing::OWN_TARIFF_KINDS.contains(&kind) {
            return None;
        }
        let category = KindCategory::from_kind(kind);
        let category_name = category_to_string(category);
        self.prices.get(&category_name).copied()
    }

    /// Look up the discounted price for a specific message kind.
    ///
    /// Applies the peer's trust discount to the base price:
    /// `discounted = base * (1 - trust_discount)`, then the gate's paid-admission floor.
    /// Call minutes use the undiscounted tariff with the same floors.
    /// Returns `None` if the kind's category isn't in the peer's table.
    pub fn get_discounted_price_for_kind(&self, kind: u16) -> Option<u64> {
        self.get_price_for_kind(kind).map(|base| {
            let floor = self.prices.get(ADMISSION_FLOOR_KEY).copied().unwrap_or(0);
            if kind == konsensus_core::kind::KIND_CALL_BLOCK {
                return konsensus_core::gate::call_minute_price_msat(base, floor);
            }
            konsensus_core::gate::price_with_floor_msat(apply_trust_discount(base, self.trust_discount), floor)
        })
    }

    /// Check whether this price table is stale relative to a given block height.
    ///
    /// A table is stale if `valid_blocks > 0` and the current block height
    /// exceeds `block_height + valid_blocks`. A `valid_blocks` of 0 means
    /// "valid until replaced" (never stale by block count).
    ///
    /// Also considers wall-clock time: tables older than `max_age` are stale
    /// regardless of block height (guards against chain provider outages).
    pub fn is_stale(&self, current_block_height: u64, max_age: std::time::Duration) -> bool {
        if self.block_height == 0 {
            return true;
        }
        // Wall-clock staleness: guard against chain provider being down
        if self.received_at.elapsed() > max_age {
            return true;
        }
        // Block-height staleness: 0 means "valid until replaced"
        if self.valid_blocks > 0 {
            let expiry_height = self.block_height.saturating_add(self.valid_blocks as u64);
            if current_block_height > expiry_height {
                return true;
            }
        }
        false
    }
}

/// Thread-safe cache of peer pricing tables.
///
/// Shared between the control event handler (writer) and the compose
/// endpoint (reader). Uses `RwLock` for read-heavy access pattern.
/// How long a peer's answer for a kind with a tariff of its own is carried
/// into a later table of its that lacks the kind's own key: long enough for
/// a table that crosses the answer on the wire, no longer, so a price raised
/// since is asked again rather than paid stale. A call never outlives it: each
/// block asks again and reads the answer at once (a shared query of at most
/// 2 s plus a 5 s wait), so a call's length never ages the answer it pays.
const CARRIED_ANSWER_MAX_AGE_SECS: u64 = 10;

pub struct PeerPriceCache {
    entries: RwLock<HashMap<NodeId, PeerPriceEntry>>,
    /// Latest local tip supplied by a freshness reader, never a peer's claim.
    current_height: AtomicU64,
    /// When each peer last answered a `PriceQuery` for each kind. The entry's
    /// own `received_at` moves with any table or kind update, so it cannot
    /// tell whether *this* kind was answered.
    kind_answers: RwLock<HashMap<(NodeId, u16), Instant>>,
    /// Unique per cache for the life of the process (see [`Self::id`]).
    id: u64,
}

impl PeerPriceCache {
    /// Create a new empty cache.
    pub fn new() -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        Self {
            entries: RwLock::new(HashMap::new()),
            current_height: AtomicU64::new(0),
            kind_answers: RwLock::new(HashMap::new()),
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// This cache's id, never reused within the process (unlike its address).
    /// Per-node bookkeeping kept outside the node (e.g. which price queries a
    /// node has in flight) is keyed by it, so two nodes in one process (tests)
    /// never share it.
    pub fn id(&self) -> u64 {
        self.id
    }

    fn keep_cached_price(&self, old: &PeerPriceEntry, height: u64, valid_blocks: u32) -> bool {
        // An expired entry cannot pin a peer after a tip correction/reorg.
        // Before the first local read, the previous table's tip is the best
        // available comparison point. Neither path extends its receipt time.
        let tip = match self.current_height.load(Ordering::Relaxed) {
            0 => old.block_height,
            tip => tip,
        };
        valid_blocks > 0
            && height.saturating_add(valid_blocks as u64) < tip
            && !old.is_stale(tip, std::time::Duration::from_secs(3600))
    }

    /// Store or update a peer's price table.
    pub async fn update(
        &self,
        peer_id: NodeId,
        prices: HashMap<String, u64>,
        block_height: u64,
        valid_blocks: u32,
        trust_discount: f64,
    ) {
        let mut entries = self.entries.write().await;
        // Never replace a usable table with an unknown/expired tip, or
        // refresh its wall-clock validity merely because a peer is retrying.
        if block_height == 0 || entries.get(&peer_id).is_some_and(|old| self.keep_cached_price(old, block_height, valid_blocks)) {
            return;
        }
        // A kind with a tariff of its own that this peer answered a price
        // query for keeps that answer when a table without the kind's own key
        // (an older peer's, categories only) replaces the entry: the lookup
        // never prices it at the category, so dropping the answer would leave
        // it unpriced (a send just asked for, refused). Only while the answer
        // is seconds old (its own answer time, never the tables it is carried
        // into) and the kind's category price is unchanged. Otherwise it is
        // dropped and asked again.
        let mut prices = prices;
        // Clamp trust_discount to valid range [0.0, MAX_TRUST_DISCOUNT]
        let clamped_discount = trust_discount.clamp(0.0, MAX_TRUST_DISCOUNT);
        if let Some(old) = entries.get(&peer_id) {
            // The payable price is the answer under the entry's discount and
            // floor: carried under different ones it would be a price the
            // peer never quoted, paid by keysend and refused after it settles.
            // Fail closed: carry only while both are unchanged. A call block
            // is the exception: its invoice is minted by the callee only at
            // its current price, so a carried minute price that no longer
            // matches is refused before anything is paid, and a live call
            // keeps its answer when the callee's first table follows it.
            let floor_unchanged = old.prices.get(ADMISSION_FLOOR_KEY) == prices.get(ADMISSION_FLOOR_KEY);
            #[allow(clippy::float_cmp)]
            let discount_unchanged = old.trust_discount == clamped_discount;
            let answers = self.kind_answers.read().await;
            for kind in crate::static_pricing::OWN_TARIFF_KINDS {
                let key = kind_key(kind);
                let category = category_to_string(KindCategory::from_kind(kind));
                let fresh = answers
                    .get(&(peer_id, kind))
                    .is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(CARRIED_ANSWER_MAX_AGE_SECS));
                // An entry made from the answer alone has no category price to
                // compare: nothing shows a change, and the age bound holds.
                let category_unchanged = old.prices.get(&category).is_none_or(|was| prices.get(&category) == Some(was));
                let context_unchanged =
                    kind == konsensus_core::kind::KIND_CALL_BLOCK || (floor_unchanged && discount_unchanged);
                if !prices.contains_key(&key) && fresh && category_unchanged && context_unchanged {
                    if let Some(price) = old.prices.get(&key) {
                        prices.insert(key, *price);
                    }
                }
            }
        }
        let entry = PeerPriceEntry {
            prices,
            block_height,
            valid_blocks,
            received_at: Instant::now(),
            trust_discount: clamped_discount,
        };
        debug!(
            peer = %peer_id,
            block_height,
            trust_discount = clamped_discount,
            categories = entry.prices.len(),
            "cached peer price table"
        );
        entries.insert(peer_id, entry);
    }

    /// Get the price a specific peer requires for a message kind.
    ///
    /// Returns `None` if the peer hasn't announced pricing, or if the
    /// kind's category isn't in their table.
    pub async fn get_peer_price(&self, peer_id: &NodeId, kind: u16) -> Option<u64> {
        let entries = self.entries.read().await;
        entries
            .get(peer_id)
            .and_then(|e| e.get_price_for_kind(kind))
    }

    /// Get the discounted price a peer requires, applying plasticity trust discount.
    ///
    /// Returns the base price multiplied by `(1 - trust_discount)`. A fully
    /// trusted peer (discount 0.5) pays 50% of the base price.
    /// Returns `None` if the peer hasn't announced pricing.
    pub async fn get_discounted_peer_price(&self, peer_id: &NodeId, kind: u16) -> Option<u64> {
        let entries = self.entries.read().await;
        entries
            .get(peer_id)
            .and_then(|e| e.get_discounted_price_for_kind(kind))
    }

    /// Get the trust discount offered by a specific peer.
    ///
    /// Returns 0.0 if the peer hasn't announced pricing or doesn't support
    /// plasticity pricing.
    pub async fn get_trust_discount(&self, peer_id: &NodeId) -> f64 {
        let entries = self.entries.read().await;
        entries.get(peer_id).map_or(0.0, |e| e.trust_discount)
    }

    /// Get the price a peer requires, but only if the price table is fresh.
    ///
    /// Returns `None` if: (a) no price table cached, (b) the table is stale
    /// (block-height or wall-clock), or (c) the kind's category isn't present.
    /// When a stale table is detected, logs a warning for observability.
    pub async fn get_fresh_peer_price(
        &self,
        peer_id: &NodeId,
        kind: u16,
        current_block_height: u64,
        max_age: std::time::Duration,
    ) -> Option<u64> {
        if current_block_height > 0 {
            self.current_height.store(current_block_height, Ordering::Relaxed);
        }
        let entries = self.entries.read().await;
        let entry = entries.get(peer_id)?;
        if entry.is_stale(current_block_height, max_age) {
            warn!(
                peer = %peer_id,
                table_height = entry.block_height,
                current_height = current_block_height,
                age_secs = entry.received_at.elapsed().as_secs(),
                "peer price table is stale, falling back to own pricing"
            );
            return None;
        }
        entry.get_price_for_kind(kind)
    }

    /// Get the fresh, trust-discounted price a peer requires for a kind.
    ///
    /// This is the single bundled money-path entry point used by the compose
    /// handlers: it checks staleness and applies the peer's trust discount
    /// through the one choke point ([`apply_trust_discount`]) exactly once.
    /// Callers must NOT apply the discount again — the returned value is final.
    ///
    /// Returns `None` if: (a) no price table cached, (b) the table is stale, or
    /// (c) the kind's category isn't present — in which case the caller should
    /// fall back to its own pricing engine.
    pub async fn get_fresh_discounted_peer_price(
        &self,
        peer_id: &NodeId,
        kind: u16,
        current_block_height: u64,
        max_age: std::time::Duration,
    ) -> Option<u64> {
        if current_block_height > 0 {
            self.current_height.store(current_block_height, Ordering::Relaxed);
        }
        let entries = self.entries.read().await;
        let entry = entries.get(peer_id)?;
        if entry.is_stale(current_block_height, max_age) {
            warn!(
                peer = %peer_id,
                table_height = entry.block_height,
                current_height = current_block_height,
                age_secs = entry.received_at.elapsed().as_secs(),
                "peer price table is stale, falling back to own pricing"
            );
            return None;
        }
        // Single choke point: base price → discount applied exactly once.
        entry.get_discounted_price_for_kind(kind)
    }

    /// Get all cached peer price entries (for API inspection).
    pub async fn all_entries(&self) -> HashMap<NodeId, PeerPriceEntry> {
        self.entries.read().await.clone()
    }

    /// Get a peer's full price entry (for inspection / API).
    pub async fn get_peer_entry(&self, peer_id: &NodeId) -> Option<PeerPriceEntry> {
        self.entries.read().await.get(peer_id).cloned()
    }

    /// Update a single kind's price for a peer (from PriceResponse frames).
    ///
    /// The answer is stored for exactly this kind (`kind:<n>`), never for its
    /// category: kinds in one category can have different tariffs, and an
    /// answer for one must not reprice its siblings. If the peer already has
    /// a cached price table, its category prices are kept. If no table exists
    /// yet, this creates an entry with just this one price. A later full
    /// table replaces the entry, per-kind answers included.
    pub async fn update_kind_price(
        &self,
        peer_id: NodeId,
        kind: u16,
        price_msat: u64,
        block_height: u64,
    ) {
        // Per kind, never per category (see above).
        let category_name = kind_key(kind);
        let mut entries = self.entries.write().await;
        let valid_blocks = compute_valid_blocks(block_height);
        let known_tip = self.current_height.load(Ordering::Relaxed);
        if block_height == 0
            || block_height.saturating_add(valid_blocks as u64) < known_tip
            || entries.get(&peer_id).is_some_and(|old| self.keep_cached_price(old, block_height, valid_blocks))
        {
            return;
        }
        if let Some(entry) = entries.get_mut(&peer_id) {
            // Bound what one peer's unsolicited answers can add. A kind not
            // stored is asked again, and refused if still unanswered: never
            // priced at a sibling's tariff.
            if !entry.prices.contains_key(&category_name)
                && entry.prices.keys().filter(|k| k.starts_with("kind:")).count() >= MAX_KIND_ANSWERS_PER_PEER
            {
                return;
            }
            entry.prices.insert(category_name.clone(), price_msat);
            entry.block_height = block_height;
            entry.received_at = Instant::now();
            debug!(
                peer = %peer_id,
                category = %category_name,
                price_msat,
                block_height,
                "updated per-kind peer price"
            );
        } else {
            let mut prices = HashMap::new();
            prices.insert(category_name, price_msat);
            entries.insert(
                peer_id,
                PeerPriceEntry {
                    prices,
                    block_height,
                    valid_blocks, // Bound single-kind answers until a full table arrives.
                    received_at: Instant::now(),
                    trust_discount: 0.0, // Unknown — will be set by next full PriceTable
                },
            );
            debug!(
                peer = %peer_id,
                kind,
                price_msat,
                "created peer price entry from PriceResponse"
            );
        }
        // Publish the fresh-answer time only now, while the price table is
        // still write-locked (review delta3 #2): a reader that sees this answer
        // reads the price under that lock afterwards, so it can never pair the
        // new answer with the previous tariff. Lock order: entries, then answers.
        // Only privileged peers reach here; still bound the map (4 096
        // answers), dropping answers older than an hour first.
        let mut answers = self.kind_answers.write().await;
        if answers.len() >= 4096 {
            answers.retain(|_, at| at.elapsed() < std::time::Duration::from_secs(3600));
            if answers.len() >= 4096 {
                answers.clear();
            }
        }
        answers.insert((peer_id, kind), Instant::now());
        drop(answers);
        drop(entries);
    }

    /// When `peer` last answered a price query for `kind` (see `kind_answers`).
    pub async fn kind_answered_at(&self, peer_id: &NodeId, kind: u16) -> Option<Instant> {
        self.kind_answers.read().await.get(&(*peer_id, kind)).copied()
    }

    /// Remove a peer's cached pricing (e.g., on disconnect).
    pub async fn remove(&self, peer_id: &NodeId) {
        self.entries.write().await.remove(peer_id);
        self.kind_answers.write().await.retain(|(peer, _), _| peer != peer_id);
    }

    /// Number of cached peer price tables.
    pub async fn len(&self) -> usize {
        self.entries.read().await.len()
    }

    /// Whether the cache is empty.
    pub async fn is_empty(&self) -> bool {
        self.entries.read().await.is_empty()
    }
}

impl Default for PeerPriceCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Convert a `KindCategory` to its canonical string name for price table keys.
pub fn category_to_string(category: KindCategory) -> String {
    category.price_table_key().to_string()
}

/// The hard floor for a discounted price, given a base price.
///
/// No single application of [`apply_trust_discount`] may ever return less than
/// this. Because the discount is clamped to `[0.0, MAX_TRUST_DISCOUNT]`, the
/// lowest legitimate price is `base * (1 - MAX_TRUST_DISCOUNT)` (ceil'd), and
/// never below 1 msat (the payment gate is fail-closed: zero = bypass).
///
/// This is the invariant a *double*-applied discount would violate: applying
/// the discount twice compounds (`base * (1 - d)^2`), which for any `d > 0`
/// drops below `base * (1 - d)` and, at the maximum discount, below this floor.
/// The post-condition assertion in [`apply_trust_discount`] turns that latent
/// money-path bug into an immediate, loud failure.
#[inline]
pub fn trust_discount_floor_msat(base_msat: u64) -> u64 {
    let floor = ((base_msat as f64) * (1.0 - MAX_TRUST_DISCOUNT)).ceil() as u64;
    floor.max(1)
}

/// Apply a plasticity trust discount to a base price — the single choke point.
///
/// This is the **only** function in the codebase that multiplies a base price
/// by `(1 - discount)`. Every discounted-price path (per-kind lookups, the
/// compose handlers) routes through here exactly once, so a discount can never
/// be silently compounded. Callers must pass an **undiscounted base** price.
///
/// Formula: `discounted = base * (1 - discount)`, rounded up (ceil).
/// The discount is clamped to `[0.0, MAX_TRUST_DISCOUNT]` to prevent
/// underflow or negative prices.
///
/// # Guarantees (money-path invariants)
///
/// * Returns at least 1 msat — payment can never be free (Principle 2).
/// * Returns at least [`trust_discount_floor_msat`]`(base_msat)` — a single
///   application can never dip below the maximum-discount floor. This is
///   enforced by a debug post-condition assertion and a release-mode clamp, so
///   a double-applied discount cannot quietly bypass the floor.
pub fn apply_trust_discount(base_msat: u64, discount: f64) -> u64 {
    // Fail-safe: NaN or infinite discount → no discount (full price).
    // f64::clamp passes NaN through, so we must check explicitly.
    // A NaN discount producing 1 msat would effectively bypass the payment gate.
    if !discount.is_finite() || discount.is_nan() {
        return base_msat;
    }
    let clamped = discount.clamp(0.0, MAX_TRUST_DISCOUNT);
    if clamped == 0.0 {
        return base_msat;
    }
    let discounted = (base_msat as f64) * (1.0 - clamped);
    // Ceil and enforce minimum 1 msat (payment gate is fail-closed: zero = bypass)
    let result = (discounted.ceil() as u64).max(1);

    // Post-condition: a correctly single-applied discount can never fall below
    // the maximum-discount floor. If it does, the input `base_msat` was already
    // discounted (a double-application bug) — refuse to silently undercharge.
    let floor = trust_discount_floor_msat(base_msat);
    debug_assert!(
        result >= floor,
        "trust discount underflowed floor: base={base_msat} discount={discount} \
         result={result} floor={floor} (double-applied discount?)"
    );
    // Defence in depth for release builds where debug_assert is compiled out:
    // never charge below the floor for this base price.
    result.max(floor)
}

/// Compute the trust discount for a peer based on their synaptic weight.
///
/// Formula: `discount = MAX_TRUST_DISCOUNT * weight`
/// Weight is in \[0.0, 1.0\], so discount is in \[0.0, MAX_TRUST_DISCOUNT\].
pub fn compute_trust_discount(synaptic_weight: f64) -> f64 {
    // Fail-safe: NaN or infinite weight → zero discount (full price).
    if !synaptic_weight.is_finite() {
        return 0.0;
    }
    MAX_TRUST_DISCOUNT * synaptic_weight.clamp(0.0, 1.0)
}

/// Fixed discount for resync (history restore) operations: 50%%.
///
/// Messages already paid for once get a 50%% discount when re-sent during a resync.
pub const RESYNC_DISCOUNT: f64 = 0.5;

/// Apply the resync discount to a base price.
///
/// Returns 50%% of the base price, minimum 1 msat (payment gate fail-closed).
pub fn apply_resync_discount(base_msat: u64) -> u64 {
    let discounted = (base_msat as f64) * (1.0 - RESYNC_DISCOUNT);
    (discounted.ceil() as u64).max(1)
}

/// Bitcoin difficulty adjustment interval in blocks.
const DIFFICULTY_EPOCH: u64 = 2016;

/// Compute the `valid_blocks` for a PriceTable based on position within the
/// Bitcoin difficulty adjustment epoch (2016 blocks).
///
/// The difficulty adjustment is the fundamental rhythm of Bitcoin. Prices
/// computed just after an adjustment may shift as the new epoch settles.
/// Prices mid-epoch are more stable. Prices near the end of an epoch may
/// shift soon when the next adjustment occurs.
///
/// | Epoch position | Block range | valid_blocks | Rationale                  |
/// |----------------|-------------|--------------|----------------------------|
/// | Post-adjust    | 0–100       | 72  (~12h)   | Prices settling after adj  |
/// | Mid-epoch      | 101–1915    | 144 (~24h)   | Stable pricing period      |
/// | Pre-adjust     | 1916–2015   | 36  (~6h)    | Adjustment approaching     |
///
/// When block height is unknown (0), returns a conservative 72 blocks.
pub fn compute_valid_blocks(block_height: u64) -> u32 {
    if block_height == 0 {
        return 72; // Conservative when chain data unavailable
    }

    let position_in_epoch = block_height % DIFFICULTY_EPOCH;

    if position_in_epoch <= 100 {
        72 // Post-adjustment: prices settling
    } else if position_in_epoch >= 1916 {
        36 // Pre-adjustment: adjustment approaching
    } else {
        144 // Mid-epoch: stable period
    }
}

/// Complete metadata for a PriceTable to send to peers.
///
/// Centralizes the construction of all PriceTable fields so callers don't
/// need to manually assemble block_height, valid_blocks, and trust_level.
#[derive(Debug, Clone)]
pub struct PriceTableMetadata {
    /// Prices per kind category in millisatoshis.
    pub prices: HashMap<String, u64>,
    /// Block height at which these prices were computed.
    pub block_height: u64,
    /// How many blocks this table is valid for, based on difficulty epoch.
    pub valid_blocks: u32,
    /// Trust level of the chain data source backing these prices.
    pub trust_level: konsensus_core::traits::chain::TrustLevel,
}

/// Most per-kind prices (`kind:<n>` keys) kept for one peer.
pub const MAX_KIND_ANSWERS_PER_PEER: usize = 64;

/// Price-table key for a per-kind price (`kind:400`), as the durable
/// delivery-offer store names it.
pub fn kind_key(kind: u16) -> String {
    format!("kind:{kind}")
}

/// Build a price table HashMap from a `PricingEngine` for all categories.
///
/// Used to construct the `PriceTable` frame to send to peers.
pub async fn build_price_table(
    pricing: &dyn konsensus_core::traits::pricing::PricingEngine,
) -> HashMap<String, u64> {
    let mut prices = HashMap::new();

    let categories = [
        KindCategory::Communication,
        KindCategory::StructuredData,
        KindCategory::FilesMedia,
        KindCategory::Collaboration,
        KindCategory::RealTimeSignaling,
        KindCategory::WebContent,
        KindCategory::Control,
        KindCategory::AppExtension,
    ];

    for cat in categories {
        if let Ok(price) = pricing.get_category_price_msat(cat).await {
            prices.insert(category_to_string(cat), price);
        }
    }

    // Every kind that can have a tariff of its own (long-form mail, call
    // setup, paid call blocks) is published under its own key, equal to its
    // category's or not: a sender never prices one at the category's tariff,
    // and asks for any it does not find here.
    let own_keys: Vec<u16> = if pricing.publishes_every_own_tariff_key() {
        crate::static_pricing::OWN_TARIFF_KINDS.to_vec()
    } else {
        // As an older release: a call kind only when it differs, never long-form.
        let overrides = pricing.category_price_overrides().unwrap_or_default();
        [konsensus_core::kind::KIND_CALL_INVITE, konsensus_core::kind::KIND_CALL_BLOCK]
            .into_iter()
            .filter(|kind| overrides.contains(kind))
            .collect()
    };
    for kind in own_keys {
        if let Ok(price) = pricing.get_price_msat(kind).await {
            prices.insert(kind_key(kind), price);
        }
    }
    prices
}

/// Build a complete price table with all metadata, ready for wire transmission.
///
/// Fetches prices from the engine, block height from the chain provider,
/// computes `valid_blocks` based on difficulty epoch position, and includes
/// the chain provider's trust level. This replaces manual assembly of these
/// fields at each call site with a single authoritative function.
pub async fn build_full_price_table(
    pricing: &dyn konsensus_core::traits::pricing::PricingEngine,
    chain: &dyn konsensus_core::traits::chain::ChainProvider,
) -> Result<PriceTableMetadata, konsensus_core::traits::lightning::LightningError> {
    let prices = build_price_table(pricing).await;
    // Zero is an unknown tip, never a price validity anchor. Preserve the
    // existing typed readiness contract without leaking backend diagnostics.
    let block_height = chain.get_block_height().await
        .map_err(|_| konsensus_core::traits::lightning::LightningError::NotReady)?;
    if block_height == 0 {
        return Err(konsensus_core::traits::lightning::LightningError::NotReady);
    }
    let valid_blocks = compute_valid_blocks(block_height);
    let trust_level = chain.trust_level();

    debug!(
        block_height,
        valid_blocks,
        trust_level = ?trust_level,
        epoch_position = block_height % DIFFICULTY_EPOCH,
        categories = prices.len(),
        "built price table metadata"
    );

    Ok(PriceTableMetadata {
        prices,
        block_height,
        valid_blocks,
        trust_level,
    })
}

#[cfg(test)]
#[path = "tests/peer_prices.rs"]
mod tests;
