use super::*;
use konsensus_core::kind::*;

fn engine() -> StaticPricingEngine {
    StaticPricingEngine::new(StaticPricingConfig::default())
}

#[tokio::test]
async fn chat_price() {
    let e = engine();
    assert_eq!(e.get_price_msat(KIND_CHAT).await.unwrap(), 10);
    assert_eq!(e.get_price_msat(KIND_REPLY).await.unwrap(), 10);
    assert_eq!(e.get_price_msat(KIND_REACTION).await.unwrap(), 10);
}

#[tokio::test]
async fn longform_price_uses_longform_msat() {
    let e = engine();
    // KIND_LONGFORM (1) is Communication but uses longform_msat (50), not chat_msat (10)
    assert_eq!(e.get_price_msat(KIND_LONGFORM).await.unwrap(), 50);
}

#[tokio::test]
async fn structured_data_price() {
    let e = engine();
    assert_eq!(e.get_price_msat(KIND_CALENDAR_EVENT).await.unwrap(), 25);
    assert_eq!(e.get_price_msat(KIND_RSVP).await.unwrap(), 25);
    assert_eq!(e.get_price_msat(KIND_CONTACT).await.unwrap(), 25);
    assert_eq!(e.get_price_msat(KIND_PROFILE).await.unwrap(), 25);
    assert_eq!(e.get_price_msat(KIND_CALENDAR_UPDATE).await.unwrap(), 25);
}

#[tokio::test]
async fn file_price() {
    let e = engine();
    assert_eq!(e.get_price_msat(KIND_FILE_REF).await.unwrap(), 100);
    assert_eq!(e.get_price_msat(KIND_INLINE_IMAGE).await.unwrap(), 100);
    assert_eq!(e.get_price_msat(KIND_VOICE_MEMO).await.unwrap(), 100);
}

#[tokio::test]
async fn collaboration_price() {
    let e = engine();
    assert_eq!(e.get_price_msat(KIND_CRDT_OP).await.unwrap(), 25);
    assert_eq!(e.get_price_msat(KIND_DOC_SNAPSHOT).await.unwrap(), 25);
}

#[tokio::test]
async fn control_price() {
    let e = engine();
    assert_eq!(e.get_price_msat(KIND_TYPING).await.unwrap(), 1);
    assert_eq!(e.get_price_msat(KIND_READ_RECEIPT).await.unwrap(), 1);
    assert_eq!(e.get_price_msat(KIND_MLS_WELCOME).await.unwrap(), 1);
    assert_eq!(e.get_price_msat(KIND_KEY_EXCHANGE).await.unwrap(), 1);
}

#[tokio::test]
async fn app_extension_price() {
    let e = engine();
    assert_eq!(e.get_price_msat(1000).await.unwrap(), 10);
    assert_eq!(e.get_price_msat(1500).await.unwrap(), 10);
}

#[tokio::test]
async fn realtime_signaling_price() {
    let e = engine();
    assert_eq!(e.get_price_msat(KIND_CALL_INVITE).await.unwrap(), 10_000);
    assert_eq!(e.get_price_msat(KIND_CALL_ANSWER).await.unwrap(), 50);
    assert_eq!(e.get_price_msat(KIND_ICE_CANDIDATE).await.unwrap(), 50);
}

#[tokio::test]
async fn web_content_price() {
    let e = engine();
    assert_eq!(e.get_price_msat(KIND_PAGE_REQUEST).await.unwrap(), 1_000);
    assert_eq!(e.get_price_msat(KIND_PAGE_RESPONSE).await.unwrap(), 1_000);
    assert_eq!(e.get_price_msat(KIND_WEB_MANIFEST).await.unwrap(), 1_000);
}

#[tokio::test]
async fn unknown_kind_not_priceable() {
    let e = engine();
    // 600-699 is now the relay Storage category (T2R3); 700-899 stays unknown.
    assert!(e.get_price_msat(700).await.is_err());
    assert!(e.get_price_msat(800).await.is_err());
}

#[tokio::test]
async fn content_categories_never_priced_zero() {
    // SEC3: a content-bearing kind must never be free, or the payment gate would
    // accept a zero-price / zero-payment message (Principle 2, complements the gate's
    // accept_zero_price_zero_payment baseline). The default pricing surface must price
    // every content category > 0. (config::validate() additionally rejects any 0
    // pricing config; this guards the engine's default output.)
    let e = engine();
    for cat in [
        KindCategory::Communication,
        KindCategory::FilesMedia,
        KindCategory::Collaboration,
    ] {
        let price = e.get_category_price_msat(cat).await.unwrap();
        assert!(
            price > 0,
            "content category {cat:?} must be priced > 0 (Principle 2), got {price}"
        );
    }
}

#[tokio::test]
async fn relay_storage_price() {
    let e = engine();
    // T2R3: relay control kinds (600-699) price as the Storage category — a paid
    // service, non-zero, separate from the sender→recipient message payment.
    assert_eq!(e.get_price_msat(KIND_RELAY_REGISTER).await.unwrap(), 100);
    assert_eq!(e.get_price_msat(KIND_RELAY_DEPOSIT).await.unwrap(), 100);
    assert_eq!(e.get_price_msat(KIND_RELAY_ACK).await.unwrap(), 100);
    assert_eq!(e.get_price_msat(KIND_RELAY_DRAIN).await.unwrap(), 100);
    assert_eq!(e.get_price_msat(KIND_RELAY_UNREGISTER).await.unwrap(), 100);
    let storage = e
        .get_category_price_msat(KindCategory::Storage)
        .await
        .unwrap();
    assert_eq!(storage, 100);
    assert!(storage > 0, "relay storage is a paid service — must be non-zero");
}

#[tokio::test]
async fn category_pricing() {
    let e = engine();
    assert_eq!(
        e.get_category_price_msat(KindCategory::Communication)
            .await
            .unwrap(),
        10
    );
    assert_eq!(
        e.get_category_price_msat(KindCategory::StructuredData)
            .await
            .unwrap(),
        25
    );
    assert_eq!(
        e.get_category_price_msat(KindCategory::FilesMedia)
            .await
            .unwrap(),
        100
    );
    assert_eq!(
        e.get_category_price_msat(KindCategory::RealTimeSignaling)
            .await
            .unwrap(),
        50
    );
}

#[tokio::test]
async fn custom_config() {
    let config = StaticPricingConfig {
        chat_msat: 50,
        longform_msat: 200,
        calendar_msat: 100,
        file_ref_msat: 500,
        control_msat: 5,
        collaboration_msat: 75,
        realtime_signal_msat: 90,
        app_ext_msat: 25,
        web_content_msat: 100,
        ..Default::default()
    };
    let e = StaticPricingEngine::new(config);

    assert_eq!(e.get_price_msat(KIND_CHAT).await.unwrap(), 50);
    assert_eq!(e.get_price_msat(KIND_LONGFORM).await.unwrap(), 200);
    assert_eq!(e.get_price_msat(KIND_FILE_REF).await.unwrap(), 500);
    assert_eq!(e.get_price_msat(KIND_TYPING).await.unwrap(), 5);
    // A call offer is the per-call admission (call_msat); the rest of the
    // call's signalling keeps the realtime category price.
    assert_eq!(e.get_price_msat(KIND_CALL_INVITE).await.unwrap(), 10_000);
    assert_eq!(e.get_price_msat(konsensus_core::kind::KIND_CALL_ANSWER).await.unwrap(), 90);
    assert_eq!(e.category_price_overrides(), Some(vec![KIND_LONGFORM, KIND_CALL_INVITE, KIND_CALL_BLOCK]));
}

#[tokio::test]
async fn call_offer_uses_call_msat_and_is_advertised_per_kind() {
    let e = StaticPricingEngine::new(StaticPricingConfig { call_msat: 25_000, ..Default::default() });
    assert_eq!(e.get_price_msat(KIND_CALL_INVITE).await.unwrap(), 25_000);
    for k in [401, 402, 403] {
        assert_eq!(e.get_price_msat(k).await.unwrap(), 50);
    }
    let table = crate::peer_prices::build_price_table(&e).await;
    assert_eq!(table["realtime_signaling"], 50);
    assert_eq!(table["kind:400"], 25_000);
    // Equal to its category's, it is still published under its own key: a
    // sender never prices a call offer at the category's tariff.
    let same = StaticPricingEngine::new(StaticPricingConfig { call_msat: 50, ..Default::default() });
    assert_eq!(crate::peer_prices::build_price_table(&same).await["kind:400"], 50);
    assert_eq!(same.category_price_overrides(), Some(vec![KIND_LONGFORM, KIND_CALL_BLOCK]));
}

/// One list: the kinds a sender never prices at its category's tariff are
/// exactly the kinds this engine can give a tariff of their own.
#[tokio::test]
async fn own_tariff_kinds_are_the_kinds_the_engine_can_override() {
    let every = StaticPricingEngine::new(StaticPricingConfig {
        chat_msat: 10, longform_msat: 11, realtime_signal_msat: 50, call_msat: 51, call_block_msat: 52,
        ..Default::default()
    });
    assert_eq!(every.category_price_overrides(), Some(OWN_TARIFF_KINDS.to_vec()));
    let none = StaticPricingEngine::new(StaticPricingConfig {
        chat_msat: 10, longform_msat: 10, realtime_signal_msat: 50, call_msat: 50, call_block_msat: 50,
        ..Default::default()
    });
    assert_eq!(none.category_price_overrides(), Some(vec![]));
    // Every one is published, overridden or not.
    for engine in [&every, &none] {
        let table = crate::peer_prices::build_price_table(engine).await;
        for kind in OWN_TARIFF_KINDS {
            assert_eq!(table[&crate::peer_prices::kind_key(kind)], engine.get_price_msat(kind).await.unwrap(), "kind {kind}");
        }
    }
}

#[test]
fn default_config_matches_toml_example() {
    let config = StaticPricingConfig::default();
    assert_eq!(config.chat_msat, 10);
    assert_eq!(config.longform_msat, 50);
    assert_eq!(config.calendar_msat, 25);
    assert_eq!(config.file_ref_msat, 100);
    assert_eq!(config.control_msat, 1);
    assert_eq!(config.realtime_signal_msat, 50);
    assert_eq!(config.call_msat, 10_000);
}

#[test]
fn deny_unknown_fields_rejects_typos() {
    let json = r#"{"chat_msat":10,"longform_msat":50,"calendar_msat":25,"file_ref_msat":100,"control_msat":1,"collaboration_msat":25,"app_ext_msat":10,"web_content_msat":50,"typo_field":999}"#;
    let result: Result<StaticPricingConfig, _> = serde_json::from_str(json);
    assert!(result.is_err(), "unknown fields should be rejected");
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("unknown field"),
        "error should mention unknown field: {err}"
    );
}

#[tokio::test]
async fn call_block_uses_receiver_tariff_and_advertises_kind_override() {
    let callee = StaticPricingEngine::new(serde_json::from_value(serde_json::json!({
        "chat_msat": 10, "longform_msat": 50, "calendar_msat": 25,
        "file_ref_msat": 100, "control_msat": 1, "call_block_msat": 23_000
    })).unwrap());
    assert_eq!(callee.get_price_msat(404).await.unwrap(), 23_000);
    assert!(callee.category_price_overrides().unwrap().contains(&404));
    let table = crate::peer_prices::build_price_table(&callee).await;
    assert_eq!(table.get("kind:404"), Some(&23_000));
    let cache = crate::peer_prices::PeerPriceCache::new();
    let peer = konsensus_core::NodeId::from_bytes([7; 32]);
    cache.update_kind_price(peer, 404, 23_000, 100).await;
    assert_eq!(cache.get_peer_price(&peer, 404).await, Some(23_000));
}
