use super::*;

fn test_node_id(byte: u8) -> NodeId {
    NodeId::from_bytes([byte; 32])
}

#[tokio::test]
async fn cache_store_and_retrieve() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);

    let mut prices = HashMap::new();
    prices.insert("communication".to_string(), 15);
    prices.insert("files_media".to_string(), 150);

    cache.update(peer, prices, 886_000, 144, 0.0).await;

    // KIND_CHAT (0) maps to communication
    assert_eq!(cache.get_peer_price(&peer, 0).await, Some(15));
    // KIND_FILE_REF (200) maps to files_media
    assert_eq!(cache.get_peer_price(&peer, 200).await, Some(150));
    // Unknown peer returns None
    assert_eq!(cache.get_peer_price(&test_node_id(2), 0).await, None);
}

#[tokio::test]
async fn cache_update_replaces() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);

    let mut prices1 = HashMap::new();
    prices1.insert("communication".to_string(), 10);
    cache.update(peer, prices1, 886_000, 144, 0.0).await;

    let mut prices2 = HashMap::new();
    prices2.insert("communication".to_string(), 20);
    cache.update(peer, prices2, 886_100, 144, 0.0).await;

    assert_eq!(cache.get_peer_price(&peer, 0).await, Some(20));

    let entry = cache.get_peer_entry(&peer).await.unwrap();
    assert_eq!(entry.block_height, 886_100);
}

#[tokio::test]
async fn cache_remove() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);

    let mut prices = HashMap::new();
    prices.insert("communication".to_string(), 10);
    cache.update(peer, prices, 886_000, 0, 0.0).await;

    assert_eq!(cache.len().await, 1);
    cache.remove(&peer).await;
    assert_eq!(cache.len().await, 0);
    assert_eq!(cache.get_peer_price(&peer, 0).await, None);
}

#[test]
fn category_string_mapping() {
    assert_eq!(
        category_to_string(KindCategory::Communication),
        "communication"
    );
    assert_eq!(
        category_to_string(KindCategory::FilesMedia),
        "files_media"
    );
    assert_eq!(
        category_to_string(KindCategory::Control),
        "control"
    );
}

#[tokio::test]
async fn staleness_by_block_height() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);

    let mut prices = HashMap::new();
    prices.insert("communication".to_string(), 15);
    // Table computed at block 886_000, valid for 144 blocks
    cache.update(peer, prices, 886_000, 144, 0.0).await;

    let max_age = std::time::Duration::from_secs(86400);

    // Current height within validity window → fresh
    assert_eq!(
        cache.get_fresh_peer_price(&peer, 0, 886_100, max_age).await,
        Some(15)
    );
    // Current height at exact expiry → still valid (not strictly greater)
    assert_eq!(
        cache.get_fresh_peer_price(&peer, 0, 886_144, max_age).await,
        Some(15)
    );
    // Current height past expiry → stale, returns None
    assert_eq!(
        cache.get_fresh_peer_price(&peer, 0, 886_145, max_age).await,
        None
    );
}

#[tokio::test]
async fn staleness_zero_valid_blocks_never_stale_by_height() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);

    let mut prices = HashMap::new();
    prices.insert("communication".to_string(), 10);
    // valid_blocks = 0 means "valid until replaced"
    cache.update(peer, prices, 886_000, 0, 0.0).await;

    let max_age = std::time::Duration::from_secs(86400);

    // Even far in the future, not stale by block height
    assert_eq!(
        cache.get_fresh_peer_price(&peer, 0, 1_000_000, max_age).await,
        Some(10)
    );
}

#[test]
fn entry_staleness_wall_clock() {
    let entry = PeerPriceEntry {
        prices: {
            let mut p = HashMap::new();
            p.insert("communication".to_string(), 10);
            p
        },
        block_height: 886_000,
        valid_blocks: 0,
        // Use Instant::now() — it's always "just received"
        received_at: Instant::now(),
        trust_discount: 0.0,
    };
    // With a very long max_age, not stale
    assert!(!entry.is_stale(886_000, std::time::Duration::from_secs(86400)));
    // With zero max_age, always stale
    assert!(entry.is_stale(886_000, std::time::Duration::ZERO));
}

#[tokio::test]
async fn all_entries_returns_all() {
    let cache = PeerPriceCache::new();
    let peer1 = test_node_id(1);
    let peer2 = test_node_id(2);

    let mut p1 = HashMap::new();
    p1.insert("communication".to_string(), 10);
    cache.update(peer1, p1, 886_000, 144, 0.0).await;

    let mut p2 = HashMap::new();
    p2.insert("communication".to_string(), 20);
    cache.update(peer2, p2, 886_100, 72, 0.0).await;

    let all = cache.all_entries().await;
    assert_eq!(all.len(), 2);
    assert_eq!(
        all.get(&peer1).unwrap().prices.get("communication"),
        Some(&10)
    );
    assert_eq!(
        all.get(&peer2).unwrap().prices.get("communication"),
        Some(&20)
    );
}

#[tokio::test]
async fn missing_category_returns_none() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);

    // Only set communication pricing
    let mut prices = HashMap::new();
    prices.insert("communication".to_string(), 10);
    cache.update(peer, prices, 886_000, 0, 0.0).await;

    // KIND_FILE_REF (200) maps to files_media, which isn't in the table
    assert_eq!(cache.get_peer_price(&peer, 200).await, None);
}

#[tokio::test]
async fn update_kind_price_updates_existing_entry() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);

    // Start with a full price table
    let mut prices = HashMap::new();
    prices.insert("communication".to_string(), 10);
    prices.insert("files_media".to_string(), 100);
    cache.update(peer, prices, 886_000, 144, 0.0).await;

    // Update just the communication price via PriceResponse
    cache
        .update_kind_price(peer, 0, 25, 886_050)
        .await;

    // Communication should be updated
    assert_eq!(cache.get_peer_price(&peer, 0).await, Some(25));
    // Files should be unchanged
    assert_eq!(cache.get_peer_price(&peer, 200).await, Some(100));
    // Block height should be updated
    let entry = cache.get_peer_entry(&peer).await.unwrap();
    assert_eq!(entry.block_height, 886_050);
}

#[tokio::test]
async fn update_kind_price_creates_new_entry() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);

    // No existing entry — PriceResponse creates one
    cache
        .update_kind_price(peer, 0, 15, 886_000)
        .await;

    assert_eq!(cache.get_peer_price(&peer, 0).await, Some(15));
    assert_eq!(cache.len().await, 1);
    // Other categories should be None
    assert_eq!(cache.get_peer_price(&peer, 200).await, None);
}

// ── compute_valid_blocks tests ─────────────────────────────────────

#[test]
fn valid_blocks_zero_height_conservative() {
    // Unknown chain state → conservative validity
    assert_eq!(compute_valid_blocks(0), 72);
}

#[test]
fn valid_blocks_post_adjustment() {
    // Blocks 0–100 within a 2016-block epoch → post-adjustment (settling)
    assert_eq!(compute_valid_blocks(2016 * 10), 72); // Exactly at adjustment
    assert_eq!(compute_valid_blocks(2016 * 10 + 1), 72); // 1 block after
    assert_eq!(compute_valid_blocks(2016 * 10 + 50), 72); // 50 blocks after
    assert_eq!(compute_valid_blocks(2016 * 10 + 100), 72); // 100 blocks after
}

#[test]
fn valid_blocks_mid_epoch_stable() {
    // Blocks 101–1915 → mid-epoch, stable period, longest validity
    assert_eq!(compute_valid_blocks(2016 * 10 + 101), 144);
    assert_eq!(compute_valid_blocks(2016 * 10 + 500), 144);
    assert_eq!(compute_valid_blocks(2016 * 10 + 1000), 144);
    assert_eq!(compute_valid_blocks(2016 * 10 + 1915), 144);
}

#[test]
fn valid_blocks_pre_adjustment() {
    // Blocks 1916–2015 → pre-adjustment, shortest validity
    assert_eq!(compute_valid_blocks(2016 * 10 + 1916), 36);
    assert_eq!(compute_valid_blocks(2016 * 10 + 2000), 36);
    assert_eq!(compute_valid_blocks(2016 * 10 + 2015), 36);
}

#[test]
fn valid_blocks_at_current_bitcoin_height() {
    // Test with a realistic current block height (886,000)
    let pos = 886_000 % 2016; // = 1136, which is mid-epoch
    assert!(pos > 100 && pos < 1916);
    assert_eq!(compute_valid_blocks(886_000), 144);
}

#[test]
fn valid_blocks_boundary_transitions() {
    // Exact boundary: block 100 → still post-adjustment
    assert_eq!(compute_valid_blocks(100), 72);
    // Block 101 → transitions to mid-epoch
    assert_eq!(compute_valid_blocks(101), 144);
    // Block 1915 → still mid-epoch
    assert_eq!(compute_valid_blocks(1915), 144);
    // Block 1916 → transitions to pre-adjustment
    assert_eq!(compute_valid_blocks(1916), 36);
}

// ── build_full_price_table tests ───────────────────────────────────

#[tokio::test]
async fn full_price_table_metadata() {
    use konsensus_chain::MockChainProvider;
    use konsensus_core::traits::chain::TrustLevel;

    let pricing = crate::StaticPricingEngine::new(crate::StaticPricingConfig::default());
    let chain = MockChainProvider::new(); // height ~886,000

    let meta = build_full_price_table(&pricing, &chain).await.unwrap();

    // Should have all priceable categories
    assert!(meta.prices.contains_key("communication"));
    assert!(meta.prices.contains_key("files_media"));
    assert!(meta.prices.contains_key("control"));
    assert!(meta.prices.len() >= 6);

    // Block height should be near the mock's initial value
    assert!(meta.block_height >= 886_000);

    // valid_blocks should be computed from difficulty epoch
    let epoch_pos = meta.block_height % 2016;
    let expected = if epoch_pos <= 100 {
        72
    } else if epoch_pos >= 1916 {
        36
    } else {
        144
    };
    assert_eq!(meta.valid_blocks, expected);

    // Mock provider reports ServerTrust
    assert_eq!(meta.trust_level, TrustLevel::ServerTrust);
}

// ── apply_trust_discount NaN/Infinity safety tests ────────────────

#[test]
fn trust_discount_nan_returns_full_price() {
    // NaN discount must return full base price, not 1 msat.
    // A 1 msat result would effectively bypass the payment gate.
    assert_eq!(apply_trust_discount(1000, f64::NAN), 1000);
}

#[test]
fn trust_discount_positive_infinity_returns_full_price() {
    assert_eq!(apply_trust_discount(1000, f64::INFINITY), 1000);
}

#[test]
fn trust_discount_negative_infinity_returns_full_price() {
    assert_eq!(apply_trust_discount(1000, f64::NEG_INFINITY), 1000);
}

#[test]
fn trust_discount_normal_values() {
    // Zero discount → full price
    assert_eq!(apply_trust_discount(1000, 0.0), 1000);
    // 50% discount → ceil(500) = 500
    assert_eq!(apply_trust_discount(1000, 0.5), 500);
    // 25% discount → ceil(750) = 750
    assert_eq!(apply_trust_discount(1000, 0.25), 750);
    // Negative discount clamped to 0.0 → full price
    assert_eq!(apply_trust_discount(1000, -0.5), 1000);
    // Discount > MAX clamped to 0.5 → 500
    assert_eq!(apply_trust_discount(1000, 0.9), 500);
}

#[test]
fn trust_discount_minimum_1_msat() {
    // Even with maximum discount on tiny base, never returns 0
    assert_eq!(apply_trust_discount(1, 0.5), 1);
}

// ── HARD-13: double-discount / floor post-condition tests ─────────

#[test]
fn floor_is_max_discount_of_base() {
    // The floor for a base price is base * (1 - MAX_TRUST_DISCOUNT), ceil'd,
    // and never below 1 msat.
    assert_eq!(trust_discount_floor_msat(1000), 500);
    assert_eq!(trust_discount_floor_msat(3), 2); // ceil(1.5)
    assert_eq!(trust_discount_floor_msat(1), 1); // ceil(0.5) → 1, min 1
    assert_eq!(trust_discount_floor_msat(0), 1); // never free
}

#[test]
fn no_single_discount_path_falls_below_floor() {
    // For a representative spread of base prices, NO discount value — including
    // out-of-range, negative, and the maximum — may produce a price below the
    // per-base floor. This is the core money-path invariant.
    let bases = [1u64, 2, 3, 7, 10, 100, 999, 1000, 1_000_000, u64::MAX / 2];
    let discounts = [
        -1.0,
        0.0,
        0.1,
        0.25,
        0.5,
        0.9, // clamped to MAX_TRUST_DISCOUNT
        1.0, // clamped
        100.0, // clamped
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
    ];
    for &base in &bases {
        let floor = trust_discount_floor_msat(base);
        for &d in &discounts {
            let price = apply_trust_discount(base, d);
            assert!(
                price >= floor,
                "base={base} discount={d} price={price} dipped below floor={floor}"
            );
            // And never free.
            assert!(price >= 1, "base={base} discount={d} produced 0 msat");
        }
    }
}

#[test]
fn discount_applied_once_equals_half_at_max() {
    // A correct single application at the maximum discount equals the floor.
    assert_eq!(apply_trust_discount(1000, MAX_TRUST_DISCOUNT), 500);
    assert_eq!(apply_trust_discount(1000, MAX_TRUST_DISCOUNT), trust_discount_floor_msat(1000));
}

#[test]
fn double_applied_discount_breaches_original_floor() {
    // This is the harm the single-choke-point design prevents. If a caller
    // applied the discount TWICE on the same logical message (the HARD-13 bug),
    // the effective price compounds to base * (1 - d)^2, which falls strictly
    // below the original base's floor of base * (1 - d). We assert that the
    // compounded value WOULD breach the floor — documenting why no production
    // path may apply the discount more than once.
    let base = 1000u64;
    let floor = trust_discount_floor_msat(base); // 500

    let once = apply_trust_discount(base, MAX_TRUST_DISCOUNT); // 500
    assert_eq!(once, floor);

    // Compounding: feed the discounted price back through the choke point.
    let twice = apply_trust_discount(once, MAX_TRUST_DISCOUNT); // 250
    assert!(
        twice < floor,
        "double application ({twice}) must fall below the original floor ({floor}); \
         the single choke point is what prevents this in production"
    );
    assert_eq!(twice, 250);
}

#[test]
fn single_application_never_breaches_its_own_floor() {
    // The post-condition guarantee: for ANY base and ANY discount, a single
    // application stays at or above that base's floor. Exhaustively checked for
    // a representative spread; the function's debug_assert + release clamp make
    // this a hard invariant rather than an incidental property.
    for base in [1u64, 5, 999, 1000, 7_777, 1_000_000] {
        let floor = trust_discount_floor_msat(base);
        for d in [0.0, 0.25, 0.5, 0.499_999, MAX_TRUST_DISCOUNT] {
            assert!(apply_trust_discount(base, d) >= floor);
        }
    }
}

#[tokio::test]
async fn bundled_getter_applies_discount_exactly_once() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);

    let mut prices = HashMap::new();
    prices.insert("communication".to_string(), 4000);
    // Maximum trust discount.
    cache.update(peer, prices, 886_000, 144, MAX_TRUST_DISCOUNT).await;

    let max_age = std::time::Duration::from_secs(86400);

    // Bundled choke-point getter: base 4000 at 0.5 discount → 2000, applied once.
    let discounted = cache
        .get_fresh_discounted_peer_price(&peer, 0, 886_100, max_age)
        .await;
    assert_eq!(discounted, Some(2000));

    // The undiscounted base getter still returns the full price, proving the
    // discount lives only in the bundled path (no compounding).
    assert_eq!(
        cache.get_fresh_peer_price(&peer, 0, 886_100, max_age).await,
        Some(4000)
    );

    // The bundled result must never fall below the floor.
    let floor = trust_discount_floor_msat(4000);
    assert!(discounted.unwrap() >= floor);
}

#[tokio::test]
async fn bundled_getter_stale_table_returns_none() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);

    let mut prices = HashMap::new();
    prices.insert("communication".to_string(), 1000);
    cache.update(peer, prices, 886_000, 144, MAX_TRUST_DISCOUNT).await;

    let max_age = std::time::Duration::from_secs(86400);

    // Past block-height expiry → stale → None (caller falls back to own pricing).
    assert_eq!(
        cache
            .get_fresh_discounted_peer_price(&peer, 0, 886_145, max_age)
            .await,
        None
    );
}

// ── compute_trust_discount NaN/Infinity safety tests ──────────────

#[test]
fn compute_discount_nan_weight_returns_zero() {
    assert_eq!(compute_trust_discount(f64::NAN), 0.0);
}

#[test]
fn compute_discount_infinity_weight_returns_zero() {
    assert_eq!(compute_trust_discount(f64::INFINITY), 0.0);
    assert_eq!(compute_trust_discount(f64::NEG_INFINITY), 0.0);
}

#[test]
fn compute_discount_normal_weights() {
    assert_eq!(compute_trust_discount(0.0), 0.0);
    assert_eq!(compute_trust_discount(1.0), MAX_TRUST_DISCOUNT);
    assert_eq!(compute_trust_discount(0.5), MAX_TRUST_DISCOUNT * 0.5);
}

#[tokio::test]
async fn adverts_apply_floor_after_discount_to_all_web_kinds() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);
    for (base, discount, expected) in [
        (1, 0.0, 1000),
        (1000, 0.5, 1000),
        (1999, 0.5, 1000),
        (3000, 0.5, 1500),
    ] {
        cache
            .update(
                peer,
                HashMap::from([("web_content".into(), base)]),
                1,
                10,
                discount,
            )
            .await;
        for kind in [500, 501, 502, 510, 599] {
            assert_eq!(
                cache.get_discounted_peer_price(&peer, kind).await,
                Some(expected)
            );
            assert_eq!(
                cache
                    .get_fresh_discounted_peer_price(
                        &peer,
                        kind,
                        1,
                        std::time::Duration::from_secs(60)
                    )
                    .await,
                Some(expected)
            );
        }
    }
}

#[tokio::test]
async fn adverts_include_admission_floor() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);
    cache
        .update(
            peer,
            HashMap::from([
                ("web_content".into(), 1000),
                ("min_admission_cost_msat".into(), 2000),
            ]),
            1,
            10,
            0.5,
        )
        .await;
    for kind in [500, 501, 502, 510, 599] {
        assert_eq!(
            cache.get_discounted_peer_price(&peer, kind).await,
            Some(2000)
        );
    }
}

#[tokio::test]
async fn peer_exchange_cache_applies_advertised_admission_floor() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);
    cache
        .update(
            peer,
            HashMap::from([
                ("control".into(), 1000),
                (ADMISSION_FLOOR_KEY.into(), 2000),
            ]),
            1,
            10,
            0.5,
        )
        .await;
    let kind = konsensus_core::kind::KIND_PEER_EXCHANGE;
    assert_eq!(cache.get_discounted_peer_price(&peer, kind).await, Some(2000));
    assert_eq!(
        cache
            .get_fresh_discounted_peer_price(&peer, kind, 1, std::time::Duration::from_secs(60))
            .await,
        Some(2000)
    );
}

#[tokio::test]
async fn issue204_zero_height_cannot_build_a_price_table() {
    let pricing = crate::StaticPricingEngine::new(crate::StaticPricingConfig::default());
    let chain = konsensus_chain::MockChainProvider::with_config(konsensus_chain::MockChainConfig {
        initial_height: 0,
        ..Default::default()
    });
    let table = build_full_price_table(&pricing, &chain).await;
    assert!(matches!(table, Err(konsensus_core::traits::lightning::LightningError::NotReady)));
}

#[tokio::test]
async fn issue204_bad_updates_preserve_cached_good_price_and_age() {
    let cache = PeerPriceCache::new();
    let peer = NodeId::from_bytes([204; 32]);
    // Long-form (kind 1) has a tariff of its own: a table prices it only
    // under its own key.
    cache.update(peer, HashMap::from([("communication".into(), 2000), ("kind:1".into(), 2000)]), 850_000, 144, 0.25).await;
    let original = cache.get_peer_entry(&peer).await.unwrap();
    for bad_height in [0, 800_000] {
        cache.update(peer, HashMap::from([("communication".into(), 9000), ("kind:1".into(), 9000)]), bad_height, 72, 0.0).await;
        cache.update_kind_price(peer, 1, 8000, bad_height).await;
        assert_eq!(cache.get_fresh_discounted_peer_price(&peer, 1, 850_010, std::time::Duration::from_secs(3600)).await, Some(1500));
        assert_eq!(cache.get_peer_entry(&peer).await.unwrap().received_at, original.received_at);
    }
    assert_eq!(cache.get_fresh_discounted_peer_price(&peer, 1, 850_145, std::time::Duration::from_secs(3600)).await, None);
}

#[tokio::test]
async fn issue204_all_endpoints_down_refuses_price_table() {
    let pricing = crate::StaticPricingEngine::new(crate::StaticPricingConfig::default());
    // Unsupported schemes fail immediately, without opening sockets.
    let chain = konsensus_chain::EsploraProvider::with_fallbacks(
        konsensus_chain::EsploraConfig::custom("unsupported://primary".into(), konsensus_core::traits::chain::TrustLevel::ServerTrust),
        vec!["unsupported://fallback".into()],
    ).unwrap();
    assert!(matches!(build_full_price_table(&pricing, &chain).await, Err(konsensus_core::traits::lightning::LightningError::NotReady)));
}

#[tokio::test]
async fn issue204_zero_height_never_becomes_an_unlimited_cached_price() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(204);
    cache.update(peer, HashMap::from([("communication".into(), 1000)]), 0, 0, 0.0).await;
    cache.update_kind_price(peer, 1, 1000, 0).await;
    assert!(cache.get_peer_entry(&peer).await.is_none());
    assert!(cache.kind_answered_at(&peer, 1).await.is_none());
}

#[tokio::test]
async fn issue204_stale_updates_cannot_displace_valid_prices_but_rollbacks_recover() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(205);
    // Long-form (kind 1) is priced only under its own key.
    let prices = || HashMap::from([("communication".into(), 2000), ("kind:1".into(), 2000)]);
    cache.update(peer, prices(), 850_000, 144, 0.0).await;
    assert_eq!(cache.get_fresh_peer_price(&peer, 1, 850_100, std::time::Duration::from_secs(3600)).await, Some(2000));
    cache.update(peer, HashMap::from([("communication".into(), 9000), ("kind:1".into(), 9000)]), 850_010, 36, 0.0).await;
    assert_eq!(cache.get_fresh_peer_price(&peer, 1, 850_100, std::time::Duration::from_secs(3600)).await, Some(2000));
    // A fresh table at a lower tip after a short rollback is usable.
    cache.update(peer, prices(), 849_999, 144, 0.0).await;
    assert_eq!(cache.get_peer_entry(&peer).await.unwrap().block_height, 849_999);
    cache.entries.write().await.get_mut(&peer).unwrap().received_at = Instant::now() - std::time::Duration::from_secs(3601);
    cache.update_kind_price(peer, 1, 3000, 849_998).await;
    assert!(cache.kind_answered_at(&peer, 1).await.is_some());
    assert_eq!(cache.get_fresh_peer_price(&peer, 1, 850_000, std::time::Duration::from_secs(3600)).await, Some(3000));
}

#[tokio::test]
async fn issue204_stale_kind_response_without_prior_table_is_not_a_fresh_answer() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(206);
    assert!(cache.get_fresh_peer_price(&peer, 1, 850_000, std::time::Duration::from_secs(3600)).await.is_none());
    cache.update_kind_price(peer, 1, 9000, 800_000).await;
    assert!(cache.get_fresh_peer_price(&peer, 1, 850_000, std::time::Duration::from_secs(3600)).await.is_none());
    assert!(cache.kind_answered_at(&peer, 1).await.is_none());
    cache.update_kind_price(peer, 1, 2000, 850_000).await;
    assert_eq!(cache.get_fresh_peer_price(&peer, 1, 850_000, std::time::Duration::from_secs(3600)).await, Some(2000));
}


#[tokio::test]
async fn call_block_quote_uses_floors_without_the_cached_trust_discount() {
    use crate::peer_prices::ADMISSION_FLOOR_KEY;
    // 50_000 at the 0.5 discount would be 25_000, floored to 30_000; the quote
    // must keep the undiscounted tariff above the floor.
    for (tariff, floor, expected) in [
        (23_000, 30_000, 30_000), (500, 0, 1_000), (23_000, 0, 23_000), (50_000, 30_000, 50_000),
    ] {
        let cache = PeerPriceCache::new();
        let peer = NodeId::from_bytes([19; 32]);
        cache.update(peer, std::collections::HashMap::from([
            ("kind:404".into(), tariff), (ADMISSION_FLOOR_KEY.into(), floor),
        ]), 850_000, 0, 0.5).await;
        assert_eq!(cache.get_discounted_peer_price(&peer, 404).await, Some(expected));
        // A fresh payable response replaces an old tariff; the cached trust
        // discount must still not lower the next minute's quote.
        cache.update_kind_price(peer, 404, expected, 850_000).await;
        assert_eq!(cache.get_fresh_peer_price(&peer, 404, 850_000,
            std::time::Duration::from_secs(60)).await, Some(expected));
    }
}

// ── Per-kind answers never reprice a sibling kind ──────────────────

#[tokio::test]
async fn a_kind_answer_never_reprices_its_category_siblings() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);
    let mut prices = HashMap::new();
    prices.insert("communication".to_string(), 1_000);
    cache.update(peer, prices, 886_000, 144, 0.0).await;

    // A long-form answer (kind 1) is kept for kind 1 only.
    cache.update_kind_price(peer, 1, 9_000, 886_050).await;
    assert_eq!(cache.get_peer_price(&peer, 1).await, Some(9_000));
    assert_eq!(cache.get_peer_price(&peer, 0).await, Some(1_000), "chat keeps the category tariff");

    // A chat answer below it does not lower long-form.
    cache.update_kind_price(peer, 0, 500, 886_060).await;
    assert_eq!(cache.get_peer_price(&peer, 0).await, Some(500));
    assert_eq!(cache.get_peer_price(&peer, 1).await, Some(9_000));
}

#[tokio::test]
async fn a_kind_answer_alone_prices_no_other_kind() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);
    cache.update_kind_price(peer, 1, 9_000, 886_000).await;
    assert_eq!(cache.get_peer_price(&peer, 1).await, Some(9_000));
    assert_eq!(cache.get_peer_price(&peer, 0).await, None, "chat must be asked, not priced at long-form");
}

#[tokio::test]
async fn a_table_publishes_and_prices_kinds_with_their_own_tariff() {
    let engine = crate::StaticPricingEngine::new(crate::StaticPricingConfig {
        chat_msat: 1_000,
        longform_msat: 9_000,
        ..Default::default()
    });
    let table = build_price_table(&engine).await;
    assert_eq!(table.get(&kind_key(1)), Some(&9_000), "long-form is published under its own key");
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);
    cache.update(peer, table, 886_000, 144, 0.0).await;
    assert_eq!(cache.get_peer_price(&peer, 1).await, Some(9_000));
    assert_eq!(cache.get_peer_price(&peer, 0).await, Some(1_000));
}

#[tokio::test]
async fn per_kind_answers_per_peer_are_bounded() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);
    for kind in 0..(MAX_KIND_ANSWERS_PER_PEER as u16 + 10) {
        cache.update_kind_price(peer, 1_000 + kind, 5_000, 886_000).await;
    }
    let entry = cache.get_peer_entry(&peer).await.unwrap();
    assert_eq!(entry.prices.keys().filter(|k| k.starts_with("kind:")).count(), MAX_KIND_ANSWERS_PER_PEER);
    // A kind already held can still be updated.
    cache.update_kind_price(peer, 1_000, 6_000, 886_001).await;
    assert_eq!(cache.get_peer_price(&peer, 1_000).await, Some(6_000));
    // A kind over the bound is not stored, so it is asked again.
    assert_eq!(cache.get_peer_price(&peer, 1_000 + MAX_KIND_ANSWERS_PER_PEER as u16 + 5).await, None);
}

/// A table as an older contact publishes it: categories only, no key for a
/// kind with a tariff of its own.
fn categories_only() -> HashMap<String, u64> {
    HashMap::from([
        ("communication".to_string(), 2_000),
        ("realtime_signaling".to_string(), 50),
    ])
}

#[tokio::test]
async fn a_kind_with_its_own_tariff_is_never_priced_at_its_category() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(9);
    cache.update(peer, categories_only(), 886_000, 0, 0.0).await;
    let entry = cache.get_peer_entry(&peer).await.unwrap();
    for kind in crate::static_pricing::OWN_TARIFF_KINDS {
        assert_eq!(entry.get_price_for_kind(kind), None, "kind {kind}");
        assert_eq!(entry.get_discounted_price_for_kind(kind), None, "kind {kind}");
        assert_eq!(cache.get_peer_price(&peer, kind).await, None, "kind {kind}");
        assert_eq!(cache.get_discounted_peer_price(&peer, kind).await, None, "kind {kind}");
        let max_age = std::time::Duration::from_secs(3_600);
        assert_eq!(cache.get_fresh_peer_price(&peer, kind, 886_000, max_age).await, None, "kind {kind}");
        assert_eq!(cache.get_fresh_discounted_peer_price(&peer, kind, 886_000, max_age).await, None, "kind {kind}");
    }
    // Its siblings keep the category's price.
    assert_eq!(entry.get_price_for_kind(konsensus_core::kind::KIND_CHAT), Some(2_000));
    assert_eq!(entry.get_price_for_kind(konsensus_core::kind::KIND_CALL_ANSWER), Some(50));
}

#[tokio::test]
async fn a_kind_with_its_own_tariff_is_priced_at_its_own_key() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(10);
    let mut prices = categories_only();
    for (i, kind) in crate::static_pricing::OWN_TARIFF_KINDS.into_iter().enumerate() {
        prices.insert(kind_key(kind), 3_000 + i as u64);
    }
    cache.update(peer, prices, 886_000, 0, 0.0).await;
    for (i, kind) in crate::static_pricing::OWN_TARIFF_KINDS.into_iter().enumerate() {
        assert_eq!(cache.get_peer_price(&peer, kind).await, Some(3_000 + i as u64), "kind {kind}");
    }
    // A price query's answer is that key too.
    let answered = test_node_id(11);
    cache.update(answered, categories_only(), 886_000, 0, 0.0).await;
    cache.update_kind_price(answered, konsensus_core::kind::KIND_LONGFORM, 3_001, 886_000).await;
    assert_eq!(cache.get_peer_price(&answered, konsensus_core::kind::KIND_LONGFORM).await, Some(3_001));
}

#[tokio::test]
async fn an_answered_own_tariff_kind_survives_a_categories_only_table() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(12);
    cache.update(peer, categories_only(), 886_000, 0, 0.0).await;
    cache.update_kind_price(peer, konsensus_core::kind::KIND_CALL_BLOCK, 7_000, 886_000).await;
    // The same peer's next table, still without the kind's own key.
    cache.update(peer, categories_only(), 886_001, 0, 0.0).await;
    assert_eq!(cache.get_peer_price(&peer, konsensus_core::kind::KIND_CALL_BLOCK).await, Some(7_000), "its answer, never the category");
    // A kind it never answered is not invented from the category.
    assert_eq!(cache.get_peer_price(&peer, konsensus_core::kind::KIND_LONGFORM).await, None);
    // A table with the kind's own key wins over the earlier answer.
    let mut own = categories_only();
    own.insert(kind_key(konsensus_core::kind::KIND_CALL_BLOCK), 8_000);
    cache.update(peer, own, 886_002, 0, 0.0).await;
    assert_eq!(cache.get_peer_price(&peer, konsensus_core::kind::KIND_CALL_BLOCK).await, Some(8_000));
}

#[tokio::test]
async fn an_answer_is_not_carried_once_the_category_price_changed() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(13);
    cache.update(peer, categories_only(), 886_000, 0, 0.0).await;
    cache.update_kind_price(peer, konsensus_core::kind::KIND_CALL_BLOCK, 50, 886_000).await;
    // An older peer answers with its category price: a raised category
    // means that answer is outdated.
    let mut raised = categories_only();
    raised.insert("realtime_signaling".to_string(), 80);
    cache.update(peer, raised, 886_001, 0, 0.0).await;
    assert_eq!(cache.get_peer_price(&peer, konsensus_core::kind::KIND_CALL_BLOCK).await, None, "dropped: asked again");
}

#[tokio::test]
async fn an_answer_older_than_the_carry_bound_is_dropped() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(14);
    cache.update(peer, categories_only(), 886_000, 0, 0.0).await;
    cache.update_kind_price(peer, konsensus_core::kind::KIND_CALL_BLOCK, 50, 886_000).await;
    // Carried while fresh, by any number of tables...
    cache.update(peer, categories_only(), 886_001, 0, 0.0).await;
    assert_eq!(cache.get_peer_price(&peer, konsensus_core::kind::KIND_CALL_BLOCK).await, Some(50));
    // ...but never past its own answer time plus the max age.
    let past = Instant::now() - std::time::Duration::from_secs(CARRIED_ANSWER_MAX_AGE_SECS + 1);
    cache.kind_answers.write().await.insert((peer, konsensus_core::kind::KIND_CALL_BLOCK), past);
    cache.update(peer, categories_only(), 886_002, 0, 0.0).await;
    assert_eq!(cache.get_peer_price(&peer, konsensus_core::kind::KIND_CALL_BLOCK).await, None, "dropped: asked again");
}

#[tokio::test]
async fn an_answer_before_any_table_is_carried_into_the_first() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(15);
    cache.update_kind_price(peer, konsensus_core::kind::KIND_CALL_BLOCK, 50, 886_000).await;
    cache.update(peer, categories_only(), 886_001, 0, 0.0).await;
    assert_eq!(cache.get_peer_price(&peer, konsensus_core::kind::KIND_CALL_BLOCK).await, Some(50));
}

#[tokio::test]
async fn a_long_form_answer_is_carried_only_while_seconds_old() {
    // Long-form goes by keysend at the price the sender holds, and an older
    // peer's long-form tariff is not in its table: only a table crossing the
    // answer on the wire keeps it. Past that it is asked again.
    let cache = PeerPriceCache::new();
    let peer = test_node_id(16);
    cache.update(peer, categories_only(), 886_000, 0, 0.0).await;
    cache.update_kind_price(peer, konsensus_core::kind::KIND_LONGFORM, 3_000, 886_000).await;
    cache.update(peer, categories_only(), 886_001, 0, 0.0).await;
    assert_eq!(cache.get_peer_price(&peer, konsensus_core::kind::KIND_LONGFORM).await, Some(3_000), "crossed on the wire");
    let past = Instant::now() - std::time::Duration::from_secs(CARRIED_ANSWER_MAX_AGE_SECS + 1);
    cache.kind_answers.write().await.insert((peer, konsensus_core::kind::KIND_LONGFORM), past);
    cache.update(peer, categories_only(), 886_002, 0, 0.0).await;
    assert_eq!(cache.get_peer_price(&peer, konsensus_core::kind::KIND_LONGFORM).await, None, "asked again");
}

#[tokio::test]
async fn a_call_running_past_the_carry_bound_keeps_each_blocks_answer() {
    // Each block of a call asks again: its fresh answer survives a
    // categories-only table crossing it, however long the call has run.
    let cache = PeerPriceCache::new();
    let peer = test_node_id(17);
    let block = konsensus_core::kind::KIND_CALL_BLOCK;
    cache.update(peer, categories_only(), 886_000, 0, 0.0).await;
    cache.update_kind_price(peer, block, 10_000, 886_000).await;
    // The call's first answer is now past the bound...
    let past = Instant::now() - std::time::Duration::from_secs(CARRIED_ANSWER_MAX_AGE_SECS + 1);
    cache.kind_answers.write().await.insert((peer, block), past);
    for (seq, height) in [(1u64, 886_001u64), (2, 886_002), (3, 886_003)] {
        // ...and each later block's answer is crossed by a table.
        cache.update_kind_price(peer, block, 10_000, height).await;
        cache.update(peer, categories_only(), height, 0, 0.0).await;
        assert_eq!(cache.get_peer_price(&peer, block).await, Some(10_000), "block {seq}");
    }
}

#[tokio::test]
async fn an_answer_is_not_carried_under_a_new_trust_discount() {
    // The review probe: a 3,001-msat long-form answer under no discount must
    // not be carried into a table that offers 10%: paid at 2,701, an amount
    // the peer never quoted, it is refused after it settles. Asked again.
    let cache = PeerPriceCache::new();
    let peer = test_node_id(18);
    let longform = konsensus_core::kind::KIND_LONGFORM;
    let max_age = std::time::Duration::from_secs(60);
    cache.update(peer, categories_only(), 886_000, 0, 0.0).await;
    cache.update_kind_price(peer, longform, 3_001, 886_000).await;
    assert_eq!(cache.get_fresh_discounted_peer_price(&peer, longform, 886_000, max_age).await, Some(3_001));
    cache.update(peer, categories_only(), 886_001, 0, 0.10).await;
    assert_eq!(
        cache.get_fresh_discounted_peer_price(&peer, longform, 886_001, max_age).await,
        None,
        "asked again, never paid at 2,701"
    );
}

#[tokio::test]
async fn an_answer_under_the_same_discount_is_still_carried() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(19);
    let longform = konsensus_core::kind::KIND_LONGFORM;
    let max_age = std::time::Duration::from_secs(60);
    cache.update(peer, categories_only(), 886_000, 0, 0.10).await;
    cache.update_kind_price(peer, longform, 3_001, 886_000).await;
    let quoted = cache.get_fresh_discounted_peer_price(&peer, longform, 886_000, max_age).await;
    cache.update(peer, categories_only(), 886_001, 0, 0.10).await;
    assert_eq!(cache.get_fresh_discounted_peer_price(&peer, longform, 886_001, max_age).await, quoted);
}

#[tokio::test]
async fn a_long_form_answer_is_not_carried_under_a_new_floor() {
    // Long-form goes by keysend: its payable price is floored by the table's
    // admission floor, so a changed floor drops the answer.
    let cache = PeerPriceCache::new();
    let peer = test_node_id(20);
    let longform = konsensus_core::kind::KIND_LONGFORM;
    let max_age = std::time::Duration::from_secs(60);
    let with_floor = |floor: u64| {
        let mut table = categories_only();
        table.insert(ADMISSION_FLOOR_KEY.to_string(), floor);
        table
    };
    cache.update(peer, with_floor(1_000), 886_000, 0, 0.0).await;
    cache.update_kind_price(peer, longform, 3_001, 886_000).await;
    cache.update(peer, with_floor(1_000), 886_001, 0, 0.0).await;
    assert_eq!(cache.get_fresh_discounted_peer_price(&peer, longform, 886_001, max_age).await, Some(3_001));
    cache.update(peer, with_floor(3_500), 886_002, 0, 0.0).await;
    assert_eq!(cache.get_fresh_discounted_peer_price(&peer, longform, 886_002, max_age).await, None, "asked again");
}

#[tokio::test]
async fn a_call_block_answer_is_carried_whatever_the_new_context() {
    // A minute invoice is minted by the callee only at its current price, so
    // a carried minute price that no longer matches is refused before payment;
    // a live call keeps its answer when the callee's next table follows it.
    let cache = PeerPriceCache::new();
    let peer = test_node_id(21);
    let block = konsensus_core::kind::KIND_CALL_BLOCK;
    let max_age = std::time::Duration::from_secs(60);
    cache.update_kind_price(peer, block, 2_000, 886_000).await;
    let mut table = categories_only();
    table.insert(ADMISSION_FLOOR_KEY.to_string(), 1_000);
    cache.update(peer, table, 886_001, 0, 0.10).await;
    assert_eq!(cache.get_fresh_discounted_peer_price(&peer, block, 886_001, max_age).await, Some(2_000));
}

/// A new answer for the same kind replaces the cached one at the price
/// compose reads, so a lower quote is paid, never the stale higher one. An
/// answer of 0 is the gate's one-sat floor, never more.
#[tokio::test]
async fn a_new_quote_replaces_the_cached_one_and_zero_pays_the_one_sat_floor() {
    let cache = PeerPriceCache::new();
    let peer = test_node_id(1);
    let invite = konsensus_core::kind::KIND_CALL_INVITE;
    let max_age = std::time::Duration::from_secs(600);
    cache.update_kind_price(peer, invite, 5_000, 886_000).await;
    assert_eq!(cache.get_fresh_discounted_peer_price(&peer, invite, 886_000, max_age).await, Some(5_000));
    cache.update_kind_price(peer, invite, 2_000, 886_000).await;
    assert_eq!(cache.get_fresh_discounted_peer_price(&peer, invite, 886_000, max_age).await, Some(2_000), "the old 5000 was kept");
    cache.update_kind_price(peer, invite, 0, 886_000).await;
    assert_eq!(cache.get_fresh_discounted_peer_price(&peer, invite, 886_000, max_age).await, Some(1_000), "a 0 quote pays the one-sat floor only");
}
