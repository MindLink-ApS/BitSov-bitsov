use super::*;

#[test]
fn channel_funding_and_close_resolve_ldk_display_ids() {
    // Preserve old wrapped IDs as well as the canonical decimal form.
    // Include values beyond u64 so parsing cannot silently narrow the ID.
    for value in [0, 42, u128::MAX] {
        let id = ldk_node::UserChannelId(value);
        assert_eq!(parse_user_channel_id(&id.to_string()).unwrap(), id);
        assert_eq!(parse_user_channel_id(&value.to_string()).unwrap(), id);
    }
    for invalid in [
        "",
        "UserChannelId()",
        "UserChannelId(42",
        "42)",
        "-1",
        "340282366920938463463374607431768211456",
    ] {
        assert!(parse_user_channel_id(invalid).is_err(), "{invalid}");
    }
}

fn test_channel_details() -> ldk_node::ChannelDetails {
    ldk_node::ChannelDetails {
        initial_push_msat: Some(10_000_000),
        channel_id: ldk_node::lightning::ln::types::ChannelId::new_zero(),
        counterparty_node_id: bitcoin::secp256k1::PublicKey::from_slice(&[2; 33]).unwrap(),
        funding_txo: Some(bitcoin::OutPoint::null()),
        short_channel_id: None,
        outbound_scid_alias: None,
        inbound_scid_alias: None,
        channel_value_sats: 100_000,
        unspendable_punishment_reserve: None,
        user_channel_id: ldk_node::UserChannelId(1),
        feerate_sat_per_1000_weight: 253,
        outbound_capacity_msat: 0,
        inbound_capacity_msat: 0,
        confirmations_required: Some(6),
        confirmations: Some(6),
        is_outbound: true,
        is_channel_ready: true,
        is_usable: false,
        is_announced: false,
        cltv_expiry_delta: None,
        counterparty_unspendable_punishment_reserve: 0,
        counterparty_outbound_htlc_minimum_msat: None,
        counterparty_outbound_htlc_maximum_msat: None,
        counterparty_forwarding_info_fee_base_msat: None,
        counterparty_forwarding_info_fee_proportional_millionths: None,
        counterparty_forwarding_info_cltv_expiry_delta: None,
        next_outbound_htlc_limit_msat: 0,
        next_outbound_htlc_minimum_msat: 0,
        force_close_spend_delay: Some(144),
        counterparty_force_close_spend_delay: Some(2016),
        inbound_htlc_minimum_msat: 0,
        inbound_htlc_maximum_msat: None,
        config: Default::default(),
    }
}

#[test]
fn offline_safety_window_uses_our_to_self_delay() {
    let channel = test_channel_details();
    let windows = offline_channel_windows(vec![channel]);
    assert_eq!(windows.len(), 1);
    assert_eq!(windows[0].window_blocks, Some(2016));
}

#[test]
fn parse_network_variants() {
    assert_eq!(parse_network("bitcoin").unwrap(), bitcoin::Network::Bitcoin);
    assert_eq!(parse_network("mainnet").unwrap(), bitcoin::Network::Bitcoin);
    assert_eq!(parse_network("testnet").unwrap(), bitcoin::Network::Testnet);
    assert_eq!(parse_network("signet").unwrap(), bitcoin::Network::Signet);
    assert_eq!(parse_network("regtest").unwrap(), bitcoin::Network::Regtest);
    assert!(parse_network("invalid").is_err());
}

/// REAL-LATENCY: settle/fail events of outgoing payments wake settlement polls
/// by the hash `get_payment_status` is keyed on; inbound events do not.
#[test]
fn outgoing_update_hash_names_the_polled_payment() {
    use ldk_node::lightning::ln::channelmanager::PaymentId;
    use ldk_node::lightning_types::payment::PaymentHash;
    let hash = PaymentHash([7; 32]);
    let settled = ldk_node::Event::PaymentSuccessful {
        payment_id: Some(PaymentId([7; 32])),
        payment_hash: hash,
        payment_preimage: None,
        fee_paid_msat: Some(1000),
    };
    assert_eq!(outgoing_update_hash(&settled), Some("07".repeat(32)));
    let failed = ldk_node::Event::PaymentFailed {
        payment_id: Some(PaymentId([9; 32])),
        payment_hash: Some(hash),
        reason: None,
    };
    assert_eq!(outgoing_update_hash(&failed), Some("07".repeat(32)));
    let failed_unknown_hash = ldk_node::Event::PaymentFailed {
        payment_id: Some(PaymentId([9; 32])),
        payment_hash: None,
        reason: None,
    };
    assert_eq!(
        outgoing_update_hash(&failed_unknown_hash),
        Some("09".repeat(32))
    );
    let received = ldk_node::Event::PaymentReceived {
        payment_id: None,
        payment_hash: hash,
        amount_msat: 1,
        custom_records: vec![],
    };
    assert_eq!(outgoing_update_hash(&received), None);
}

#[test]
fn convert_status_mapping() {
    assert_eq!(
        convert_status(LdkPaymentStatus::Pending),
        PaymentStatus::Pending
    );
    assert_eq!(
        convert_status(LdkPaymentStatus::Succeeded),
        PaymentStatus::Settled
    );
    assert_eq!(
        convert_status(LdkPaymentStatus::Failed),
        PaymentStatus::Failed
    );
}

#[test]
fn convert_direction_mapping() {
    assert_eq!(
        convert_direction(ldk_node::payment::PaymentDirection::Inbound),
        PaymentDirection::Incoming
    );
    assert_eq!(
        convert_direction(ldk_node::payment::PaymentDirection::Outbound),
        PaymentDirection::Outgoing
    );
}

#[test]
fn ldk_config_construction() {
    let mut config = LdkConfig {
        tower: Default::default(),
        forward_to_private_channels: false,
        our_to_self_delay_blocks: None,
        max_onchain_fee_rate_sat_per_vb: None,
        lsps2_service: Default::default(),
        channel_peers: None,
        channel_capacity_limits: Default::default(),
        esplora_sync_intervals: Default::default(),
        logging: Default::default(),
        electrum: None,
        bitcoind: None,
        liquidity: Default::default(),
        storage_dir: PathBuf::from("/tmp/ldk_test"),
        scb_backup_dir: None,
        scb_rotation_count: 24,
        mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".to_string(),
        passphrase: None,
        network: "regtest".to_string(),
        esplora_url: "http://localhost:3002".to_string(),
        esplora_url_fallback: None, credentials_file: None,
        rgs_url: None,
        lsp_node_id: None,
        lsp_address: None,
        lsp_token: None,
        listening_address: None,
    };
    assert_eq!(config.network, "regtest");
    assert!(config.lsp_node_id.is_none());
    for enabled in [false, true] {
        config.forward_to_private_channels = enabled;
        let node_config = config.node_config(None);
        assert_eq!(node_config.accept_forwards_to_priv_channels, enabled);
        assert!(node_config.node_alias.is_none());
        assert!(node_config.announcement_addresses.is_none());
        // New channels, inbound or outbound, start on the small default fee.
        let seeded = node_config.default_channel_config.unwrap();
        assert_eq!(
            (seeded.forwarding_fee_base_msat, seeded.forwarding_fee_proportional_millionths),
            (
                crate::forwarding_fees::DEFAULT_FORWARDING_FEE_BASE_MSAT,
                crate::forwarding_fees::DEFAULT_FORWARDING_FEE_PPM
            )
        );
    }
    // Trust is scoped to the enabled, selected provider, never the registry.
    let other = "0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    for (enabled, selected, trust, other_trust, expected) in [
        (true, CHANNEL_PEER, false, false, vec![]),
        (true, CHANNEL_PEER, true, false, vec![CHANNEL_PEER]),
        (true, other, true, false, vec![]),
        (true, other, true, true, vec![other]),
        (false, CHANNEL_PEER, true, true, vec![]),
    ] {
        config.liquidity = serde_json::from_value(serde_json::json!({
            "enabled":enabled, "selected_provider":selected,
            "providers":[
                {"node_id":CHANNEL_PEER,"address":"127.0.0.1:9735","trust_no_reserve":trust},
                {"node_id":other,"address":"127.0.0.1:9736","trust_no_reserve":other_trust}
            ]
        }))
        .unwrap();
        let anchors = config.node_config(None).anchor_channels_config.unwrap();
        assert_eq!(anchors.per_channel_reserve_sats, 25_000);
        assert_eq!(
            anchors
                .trusted_peers_no_reserve
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            expected
        );
    }
    assert_eq!(config.node_config(None).our_to_self_delay, None);
    for delay in [288, 500, 2016] {
        config.our_to_self_delay_blocks = Some(delay);
        assert_eq!(config.node_config(None).our_to_self_delay, Some(delay));
    }
    // The owner's fee ceiling reaches the wallet; without one the default does.
    config.max_onchain_fee_rate_sat_per_vb = None;
    assert_eq!(config.node_config(None).max_fee_rate_sat_per_vb, 300);
    config.max_onchain_fee_rate_sat_per_vb = Some(50);
    assert_eq!(config.node_config(None).max_fee_rate_sat_per_vb, 50);
}

#[test]
fn our_to_self_delay_bounds() {
    assert_eq!(OUR_TO_SELF_DELAY_BLOCKS, 144..=2016);
    for accepted in [None, Some(144), Some(288), Some(2016)] {
        validate_our_to_self_delay(accepted).unwrap();
    }
    for refused in [0, 143, 2017, u16::MAX] {
        let error = validate_our_to_self_delay(Some(refused)).unwrap_err();
        assert!(matches!(error, LightningError::InvalidStartupConfig(_)));
        assert!(
            error.to_string().contains(&format!("got {refused}")),
            "{error}"
        );
    }
}

// ─── derive_ldk_entropy Tests ──────────────────────────────────────

#[test]
fn ldk_entropy_is_deterministic() {
    let mnemonic: Mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        .parse()
        .unwrap();
    let seed = mnemonic.to_seed("");

    let entropy1 = derive_ldk_entropy(&seed);
    let entropy2 = derive_ldk_entropy(&seed);
    assert_eq!(entropy1, entropy2, "same seed must produce same entropy");
}

#[test]
fn ldk_entropy_differs_from_identity_keys() {
    let mnemonic: Mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        .parse()
        .unwrap();
    let seed = mnemonic.to_seed("");

    let ldk_entropy = derive_ldk_entropy(&seed);

    // Identity keys use different context strings — verify no overlap
    let ed25519_key = blake3::derive_key("konsensus-v2 ed25519 signing key", &seed);
    let secp_key = blake3::derive_key("konsensus-v2 secp256k1 bitcoin key", &seed);

    assert_ne!(
        &ldk_entropy[..32],
        &ed25519_key[..],
        "LDK entropy must differ from ed25519 identity key"
    );
    assert_ne!(
        &ldk_entropy[..32],
        &secp_key[..],
        "LDK entropy must differ from secp256k1 identity key"
    );
}

#[test]
fn ldk_entropy_differs_with_passphrase() {
    let mnemonic: Mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        .parse()
        .unwrap();

    let seed_no_pass = mnemonic.to_seed("");
    let seed_with_pass = mnemonic.to_seed("my-passphrase");

    let entropy1 = derive_ldk_entropy(&seed_no_pass);
    let entropy2 = derive_ldk_entropy(&seed_with_pass);

    assert_ne!(
        entropy1, entropy2,
        "different passphrases must produce different LDK entropy"
    );
}

#[test]
fn ldk_entropy_is_64_bytes() {
    let mnemonic: Mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        .parse()
        .unwrap();
    let seed = mnemonic.to_seed("");
    let entropy = derive_ldk_entropy(&seed);
    assert_eq!(entropy.len(), 64);
    // Ensure it's not all zeros
    assert!(entropy.iter().any(|&b| b != 0));
}

#[tokio::test]
async fn invalid_mnemonic_errors() {
    let config = LdkConfig {
        tower: Default::default(),
        forward_to_private_channels: false,
        our_to_self_delay_blocks: None,
        max_onchain_fee_rate_sat_per_vb: None,
        lsps2_service: Default::default(),
        channel_peers: None,
        channel_capacity_limits: Default::default(),
        esplora_sync_intervals: Default::default(),
        logging: Default::default(),
        electrum: None,
        bitcoind: None,
        liquidity: Default::default(),
        storage_dir: PathBuf::from("/tmp/ldk_test"),
        scb_backup_dir: None,
        scb_rotation_count: 24,
        mnemonic: "not a valid mnemonic".to_string(),
        passphrase: None,
        network: "regtest".to_string(),
        esplora_url: "http://localhost:3002".to_string(),
        esplora_url_fallback: None,
        credentials_file: None,
        rgs_url: None,
        lsp_node_id: None,
        lsp_address: None,
        lsp_token: None,
        listening_address: None,
    };
    let result = LdkProvider::new(config).await;
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(err.to_string().contains("invalid mnemonic"));
}

#[tokio::test]
async fn out_of_range_our_to_self_delay_refuses_startup() {
    let config = LdkConfig {
        tower: Default::default(),
        forward_to_private_channels: false,
        our_to_self_delay_blocks: Some(143),
        max_onchain_fee_rate_sat_per_vb: None,
        lsps2_service: Default::default(),
        channel_peers: None,
        channel_capacity_limits: Default::default(),
        esplora_sync_intervals: Default::default(),
        logging: Default::default(),
        electrum: None,
        bitcoind: None,
        liquidity: Default::default(),
        storage_dir: PathBuf::from("/tmp/ldk_test"),
        scb_backup_dir: None,
        scb_rotation_count: 24,
        mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".to_string(),
        passphrase: None,
        network: "regtest".to_string(),
        esplora_url: "http://localhost:3002".to_string(),
        esplora_url_fallback: None, credentials_file: None,
        rgs_url: None,
        lsp_node_id: None,
        lsp_address: None,
        lsp_token: None,
        listening_address: None,
    };
    let err = LdkProvider::new(config).await.unwrap_err();
    assert!(matches!(err, LightningError::InvalidStartupConfig(_)));
    assert!(
        err.to_string().contains("our_to_self_delay_blocks"),
        "{err}"
    );
}

#[tokio::test]
async fn hub_only_allowlist_parses_hub_keys_and_refuses_the_hub_service() {
    use konsensus_core::traits::lightning::HUB_ONLY_WHILE_LOCKABLE;
    let hub = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".to_string();
    assert!(
        channel_peer_allowlist(None, true).unwrap().is_none(),
        "no allowlist leaves the service role unchanged"
    );
    let parsed = channel_peer_allowlist(Some(std::slice::from_ref(&hub)), false)
        .unwrap()
        .unwrap();
    assert_eq!(
        parsed.iter().map(|k| k.to_string()).collect::<Vec<_>>(),
        vec![hub.clone()]
    );
    assert_eq!(
        channel_peer_allowlist(Some(&[]), false).unwrap(),
        Some(vec![]),
        "no hub configured refuses every peer"
    );
    for error in [
        channel_peer_allowlist(Some(&["not-a-key".into()]), false).unwrap_err(),
        channel_peer_allowlist(Some(std::slice::from_ref(&hub)), true).unwrap_err(),
    ] {
        assert!(
            matches!(&error, LightningError::InvalidStartupConfig(m) if m.starts_with(HUB_ONLY_WHILE_LOCKABLE)),
            "{error}"
        );
    }
    // Wired before any key derivation or network work.
    let config = LdkConfig {
        tower: Default::default(),
        forward_to_private_channels: false,
        our_to_self_delay_blocks: None,
        max_onchain_fee_rate_sat_per_vb: None,
        lsps2_service: crate::lsps2_service::Lsps2ServiceConfig {
            enabled: true,
            require_token: Some("pilot".into()),
            ..Default::default()
        },
        channel_peers: Some(vec![hub]),
        channel_capacity_limits: Default::default(),
        esplora_sync_intervals: Default::default(),
        logging: Default::default(),
        electrum: None,
        bitcoind: None,
        liquidity: Default::default(),
        storage_dir: PathBuf::from("/tmp/ldk_test_hub_only"),
        scb_backup_dir: None,
        scb_rotation_count: 24,
        mnemonic: "not a valid mnemonic".to_string(),
        passphrase: None,
        network: "regtest".to_string(),
        esplora_url: "http://localhost:3002".to_string(),
        esplora_url_fallback: None,
        credentials_file: None,
        rgs_url: None,
        lsp_node_id: None,
        lsp_address: None,
        lsp_token: None,
        listening_address: None,
    };
    let error = LdkProvider::new(config).await.err().unwrap();
    assert!(
        error.to_string().contains(HUB_ONLY_WHILE_LOCKABLE),
        "{error}"
    );
}

#[test]
fn invalid_network_errors() {
    let result = parse_network("fakenet");
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("unknown network"));
}

// ─── payment_hash_from_kind Tests ──────────────────────────────────

#[test]
fn payment_hash_from_bolt11_kind() {
    use ldk_node::lightning_types::payment::{PaymentHash, PaymentSecret};

    let hash = PaymentHash([1u8; 32]);
    let kind = LdkPaymentKind::Bolt11 {
        hash,
        preimage: None,
        secret: Some(PaymentSecret([2u8; 32])),
    };
    let result = payment_hash_from_kind(&kind);
    assert_eq!(result, Some(hash));
}

#[test]
fn payment_hash_from_spontaneous_kind() {
    use ldk_node::lightning_types::payment::{PaymentHash, PaymentPreimage};

    let hash = PaymentHash([3u8; 32]);
    let kind = LdkPaymentKind::Spontaneous {
        hash,
        preimage: Some(PaymentPreimage([4u8; 32])),
    };
    let result = payment_hash_from_kind(&kind);
    assert_eq!(result, Some(hash));
}

#[test]
fn payment_hash_from_bolt12_offer() {
    use ldk_node::lightning_types::payment::{PaymentHash, PaymentSecret};

    let hash = PaymentHash([5u8; 32]);
    let kind = LdkPaymentKind::Bolt12Offer {
        hash: Some(hash),
        preimage: None,
        secret: Some(PaymentSecret([6u8; 32])),
        offer_id: ldk_node::lightning::offers::offer::OfferId([7u8; 32]),
        payer_note: None,
        quantity: None,
    };
    assert_eq!(payment_hash_from_kind(&kind), Some(hash));
}

#[test]
fn payment_hash_from_bolt12_offer_none() {
    use ldk_node::lightning_types::payment::PaymentSecret;

    let kind = LdkPaymentKind::Bolt12Offer {
        hash: None,
        preimage: None,
        secret: Some(PaymentSecret([8u8; 32])),
        offer_id: ldk_node::lightning::offers::offer::OfferId([9u8; 32]),
        payer_note: None,
        quantity: None,
    };
    assert_eq!(payment_hash_from_kind(&kind), None);
}

// ─── preimage_from_kind Tests ──────────────────────────────────────

#[test]
fn preimage_from_bolt11_with_preimage() {
    use ldk_node::lightning_types::payment::{PaymentHash, PaymentPreimage, PaymentSecret};

    let preimage = PaymentPreimage([10u8; 32]);
    let kind = LdkPaymentKind::Bolt11 {
        hash: PaymentHash([11u8; 32]),
        preimage: Some(preimage),
        secret: Some(PaymentSecret([12u8; 32])),
    };
    assert_eq!(preimage_from_kind(&kind), Some(preimage));
}

#[test]
fn preimage_from_bolt11_without_preimage() {
    use ldk_node::lightning_types::payment::{PaymentHash, PaymentSecret};

    let kind = LdkPaymentKind::Bolt11 {
        hash: PaymentHash([13u8; 32]),
        preimage: None,
        secret: Some(PaymentSecret([14u8; 32])),
    };
    assert_eq!(preimage_from_kind(&kind), None);
}

#[test]
fn preimage_from_spontaneous_with_preimage() {
    use ldk_node::lightning_types::payment::{PaymentHash, PaymentPreimage};

    let preimage = PaymentPreimage([15u8; 32]);
    let kind = LdkPaymentKind::Spontaneous {
        hash: PaymentHash([16u8; 32]),
        preimage: Some(preimage),
    };
    assert_eq!(preimage_from_kind(&kind), Some(preimage));
}

// ─── convert_payment_details Tests ─────────────────────────────────

#[test]
fn convert_bolt11_payment_details() {
    use ldk_node::lightning::ln::channelmanager::PaymentId;
    use ldk_node::lightning_types::payment::{PaymentHash, PaymentPreimage, PaymentSecret};

    let hash = PaymentHash([20u8; 32]);
    let preimage = PaymentPreimage([21u8; 32]);

    let ldk_details = ldk_node::payment::PaymentDetails {
        id: PaymentId([22u8; 32]),
        kind: LdkPaymentKind::Bolt11 {
            hash,
            preimage: Some(preimage),
            secret: Some(PaymentSecret([23u8; 32])),
        },
        amount_msat: Some(25_000),
        fee_paid_msat: Some(100),
        direction: ldk_node::payment::PaymentDirection::Outbound,
        status: LdkPaymentStatus::Succeeded,
        latest_update_timestamp: 1_700_000_000,
        recorded_before_send: false,
    };

    let result = convert_payment_details(&ldk_details);

    assert_eq!(result.payment_hash, hex::encode([20u8; 32]));
    assert_eq!(result.preimage, Some(hex::encode([21u8; 32])));
    assert_eq!(result.amount_msat, 25_000);
    assert_eq!(result.fee_msat, Some(100));
    assert_eq!(result.direction, PaymentDirection::Outgoing);
    assert_eq!(result.status, PaymentStatus::Settled);
    assert_eq!(result.timestamp, 1_700_000_000);
    assert!(result.memo.is_none());
}

/// After a crash the owner finds a send by its transaction: an on-chain row has no
/// payment hash.
#[test]
fn convert_onchain_payment_details_names_the_transaction() {
    let txid: bitcoin::Txid = "cd".repeat(32).parse().unwrap();
    let result = convert_payment_details(&ldk_node::payment::PaymentDetails {
        id: ldk_node::lightning::ln::channelmanager::PaymentId([22u8; 32]),
        kind: LdkPaymentKind::Onchain {
            txid,
            status: ldk_node::payment::ConfirmationStatus::Unconfirmed,
        },
        amount_msat: Some(50_000_000),
        fee_paid_msat: Some(705_000),
        direction: ldk_node::payment::PaymentDirection::Outbound,
        status: LdkPaymentStatus::Pending,
        latest_update_timestamp: 1_700_000_000,
        recorded_before_send: false,
    });
    let memo = format!("on-chain transaction {txid}");
    assert_eq!(result.memo.as_deref(), Some(memo.as_str()));
    assert_eq!(result.fee_msat, Some(705_000));
}

#[test]
fn convert_spontaneous_payment_details() {
    use ldk_node::lightning::ln::channelmanager::PaymentId;
    use ldk_node::lightning_types::payment::PaymentHash;

    let ldk_details = ldk_node::payment::PaymentDetails {
        id: PaymentId([30u8; 32]),
        kind: LdkPaymentKind::Spontaneous {
            hash: PaymentHash([31u8; 32]),
            preimage: None,
        },
        amount_msat: Some(5_000),
        fee_paid_msat: None,
        direction: ldk_node::payment::PaymentDirection::Inbound,
        status: LdkPaymentStatus::Pending,
        latest_update_timestamp: 1_700_000_100,
        recorded_before_send: false,
    };

    let result = convert_payment_details(&ldk_details);

    assert_eq!(result.payment_hash, hex::encode([31u8; 32]));
    assert!(
        result.preimage.is_none(),
        "pending payment should have no preimage"
    );
    assert_eq!(result.amount_msat, 5_000);
    assert!(result.fee_msat.is_none());
    assert_eq!(result.direction, PaymentDirection::Incoming);
    assert_eq!(result.status, PaymentStatus::Pending);
}

#[test]
fn convert_failed_payment_zero_amount() {
    use ldk_node::lightning::ln::channelmanager::PaymentId;
    use ldk_node::lightning_types::payment::PaymentHash;

    let ldk_details = ldk_node::payment::PaymentDetails {
        id: PaymentId([40u8; 32]),
        kind: LdkPaymentKind::Spontaneous {
            hash: PaymentHash([41u8; 32]),
            preimage: None,
        },
        amount_msat: None, // Unknown amount
        fee_paid_msat: None,
        direction: ldk_node::payment::PaymentDirection::Outbound,
        status: LdkPaymentStatus::Failed,
        latest_update_timestamp: 0,
        recorded_before_send: false,
    };

    let result = convert_payment_details(&ldk_details);

    assert_eq!(result.amount_msat, 0, "None amount should default to 0");
    assert_eq!(result.status, PaymentStatus::Failed);
}

// ─── R2 seam-2: binding-TLV extraction ───────────────────────────────────────

#[test]
fn extract_binding_tlv_picks_only_the_bitsov_record() {
    // The receiver pulls exactly the BitSov binding record out of the inbound
    // custom TLVs, ignoring unrelated records (e.g. the keysend preimage record
    // 5482373484). Proves seam-2 reads the right odd type_num.
    let records = vec![
        CustomTlvRecord {
            type_num: 5482373484,
            value: vec![0xAA; 32],
        },
        CustomTlvRecord {
            type_num: BITSOV_BINDING_TLV_TYPE,
            value: b"envelope-id-pointer".to_vec(),
        },
        CustomTlvRecord {
            type_num: 9999,
            value: vec![0xFF],
        },
    ];
    assert_eq!(
        extract_binding_tlv(&records),
        Ok(Some(b"envelope-id-pointer".to_vec()))
    );
}

#[test]
fn extract_binding_tlv_none_when_absent_and_type_is_odd() {
    // No BitSov record present → None (bare keysend / no binding).
    let records = vec![CustomTlvRecord {
        type_num: 5482373484,
        value: vec![0xAA; 32],
    }];
    assert_eq!(extract_binding_tlv(&records), Ok(None));
    assert_eq!(extract_binding_tlv(&[]), Ok(None));
    // Doctrine: the binding TLV type MUST be odd (BOLT-1 forward-compat).
    assert_eq!(
        BITSOV_BINDING_TLV_TYPE % 2,
        1,
        "BitSov binding TLV type must be odd"
    );
}

#[test]
fn extract_binding_tlv_rejects_duplicate_bitsov_records() {
    let records = vec![
        CustomTlvRecord {
            type_num: BITSOV_BINDING_TLV_TYPE,
            value: b"first-binding".to_vec(),
        },
        CustomTlvRecord {
            type_num: BITSOV_BINDING_TLV_TYPE,
            value: b"second-binding".to_vec(),
        },
    ];
    assert_eq!(
        extract_binding_tlv(&records),
        Err(BindingTlvError::Duplicate),
        "duplicate BitSov binding TLVs must fail loudly"
    );
}

#[test]
fn extract_binding_tlv_rejects_oversized_record() {
    let records = vec![CustomTlvRecord {
        type_num: BITSOV_BINDING_TLV_TYPE,
        value: vec![0xAB; BITSOV_BINDING_TLV_MAX_BYTES + 1],
    }];

    assert_eq!(
        extract_binding_tlv(&records),
        Err(BindingTlvError::TooLarge {
            len: BITSOV_BINDING_TLV_MAX_BYTES + 1
        }),
        "BitSov binding TLVs are pointers/digests and must stay bounded"
    );
}

#[test]
fn seam3b_send_record_round_trips_through_receive_extractor() {
    // R2 seam-3b CONTRACT (network-free): the single record the SEND-half
    // (`keysend_with_binding` → `binding_tlv_record`) attaches is EXACTLY what
    // the RECEIVE-half (`extract_binding_tlv`, seam-2) pulls back out, and a lone
    // send record is unambiguous (Ok(Some), never Err(Duplicate)). Proves
    // send↔receive agree on the wire shape without a running LDK node; the
    // on-wire send is the seam-3c regtest round-trip.
    let binding = b"envelope-id-pointer".to_vec();
    let sent = binding_tlv_record(&binding);

    // The send-side record carries the agreed odd type and the exact bytes.
    assert_eq!(sent.type_num, BITSOV_BINDING_TLV_TYPE);
    assert_eq!(sent.value, binding);

    // Round-trips through the receiver's (Result-returning) extractor verbatim,
    // and a single send record is never duplicate/oversized.
    assert_eq!(extract_binding_tlv(&[sent]), Ok(Some(binding)));
}

#[test]
fn seam3b_send_preflight_rejects_unbindable_binding() {
    // The send-half uses this exact preflight before invoking LDK, so an
    // over-cap binding returns before `send_with_custom_tlvs` can spend sats on
    // a payment the receive-half would reject as `BindingTooLarge`.
    match binding_tlv_record_for_send(&[]) {
        Err(LightningError::Backend(msg)) => {
            assert!(msg.contains("requires a non-empty binding"));
        }
        other => panic!("expected send preflight to reject empty binding, got {other:?}"),
    }

    let at_cap = vec![0xCD; BITSOV_BINDING_TLV_MAX_BYTES];
    assert_eq!(
        extract_binding_tlv(&[binding_tlv_record_for_send(&at_cap).unwrap()]),
        Ok(Some(at_cap)),
        "a binding exactly at the cap must round-trip"
    );

    let over_cap = vec![0xCD; BITSOV_BINDING_TLV_MAX_BYTES + 1];
    match binding_tlv_record_for_send(&over_cap) {
        Err(LightningError::Backend(msg)) => {
            assert!(msg.contains("binding TLV too large"));
            assert!(msg.contains("receiver would reject"));
        }
        other => panic!("expected send preflight to fail closed, got {other:?}"),
    }
}

#[test]
fn seam3b_inflight_fallback_preserves_payment_hash() {
    // LDK Node returns a PaymentId immediately for spontaneous/keysend sends,
    // while `node.payment(payment_id)` may lag. For spontaneous payments the
    // PaymentId bytes are the payment hash bytes, so the binding path must not
    // return an empty hash in that in-flight window.
    let payment_hash = [0x2A; 32];
    let details = in_flight_spontaneous_payment_details(payment_hash, 21_000, 42);

    assert_eq!(details.payment_hash, hex::encode(payment_hash));
    assert_eq!(details.amount_msat, 21_000);
    assert_eq!(details.status, PaymentStatus::InFlight);
    assert_eq!(details.direction, PaymentDirection::Outgoing);
    assert_eq!(details.timestamp, 42);
    assert!(details.preimage.is_none());
}

#[test]
fn keysend_inflight_hash_matches_settled_payment() {
    use ldk_node::lightning::ln::channelmanager::PaymentId;
    use ldk_node::lightning_types::payment::{PaymentHash, PaymentPreimage};

    let preimage = PaymentPreimage([42; 32]);
    let hash = PaymentHash::from(preimage);
    // Spontaneous sends use the hash as their PaymentId, even before a
    // payment-store record is available to the provider.
    let payment_id = PaymentId(hash.0);
    let inflight = in_flight_spontaneous_payment_details(payment_id.0, 21_000, 42);
    assert_eq!(inflight.status, PaymentStatus::InFlight);
    assert_eq!(inflight.payment_hash.len(), 64);
    assert!(inflight.preimage.is_none());

    let settled = convert_payment_details(&ldk_node::payment::PaymentDetails {
        id: payment_id,
        kind: LdkPaymentKind::Spontaneous {
            hash,
            preimage: Some(preimage),
        },
        amount_msat: Some(21_000),
        fee_paid_msat: Some(0),
        direction: ldk_node::payment::PaymentDirection::Outbound,
        status: LdkPaymentStatus::Succeeded,
        latest_update_timestamp: 43,
        recorded_before_send: false,
    });
    assert_eq!(settled.status, PaymentStatus::Settled);
    assert_eq!(inflight.payment_hash, settled.payment_hash);
    assert_eq!(settled.preimage, Some(hex::encode(preimage.0)));
}

fn inbound_payment_details(
    status: PaymentStatus,
    direction: PaymentDirection,
    preimage: Option<&str>,
) -> PaymentDetails {
    PaymentDetails {
        payment_hash: "00".repeat(32),
        preimage: preimage.map(str::to_owned),
        amount_msat: 1_000,
        status,
        direction,
        timestamp: 0,
        memo: None,
        fee_msat: None,
    }
}

fn inbound_payment_details_with_amount(
    status: PaymentStatus,
    direction: PaymentDirection,
    preimage: Option<&str>,
    amount_msat: u64,
) -> PaymentDetails {
    PaymentDetails {
        amount_msat,
        ..inbound_payment_details(status, direction, preimage)
    }
}

#[test]
fn inbound_stream_items_require_settled_incoming_preimage() {
    assert!(is_admittable_inbound_payment(&inbound_payment_details(
        PaymentStatus::Settled,
        PaymentDirection::Incoming,
        Some(&"11".repeat(32)),
    )));
    assert!(!is_admittable_inbound_payment(&inbound_payment_details(
        PaymentStatus::Settled,
        PaymentDirection::Incoming,
        None,
    )));
    assert!(!is_admittable_inbound_payment(&inbound_payment_details(
        PaymentStatus::Pending,
        PaymentDirection::Incoming,
        Some(&"11".repeat(32)),
    )));
    assert!(!is_admittable_inbound_payment(&inbound_payment_details(
        PaymentStatus::Settled,
        PaymentDirection::Outgoing,
        Some(&"11".repeat(32)),
    )));
    assert!(!is_admittable_inbound_payment(
        &inbound_payment_details_with_amount(
            PaymentStatus::Settled,
            PaymentDirection::Incoming,
            Some(&"11".repeat(32)),
            0,
        )
    ));
}

#[test]
fn inbound_payment_from_received_event_emits_single_binding() {
    let details = inbound_payment_details(
        PaymentStatus::Settled,
        PaymentDirection::Incoming,
        Some(&"11".repeat(32)),
    );
    let records = vec![CustomTlvRecord {
        type_num: BITSOV_BINDING_TLV_TYPE,
        value: b"envelope-id-pointer".to_vec(),
    }];

    let inbound = inbound_payment_from_received_event(
        [0u8; 32],
        details.amount_msat,
        Some(&details),
        &records,
    )
    .unwrap();

    assert_eq!(inbound.details.payment_hash, details.payment_hash);
    assert_eq!(inbound.binding_tlv, Some(b"envelope-id-pointer".to_vec()));
}

#[test]
fn inbound_payment_from_received_event_rejects_store_miss() {
    assert_eq!(
        inbound_payment_from_received_event([0u8; 32], 1_000, None, &[]).unwrap_err(),
        InboundPaymentRejection::MissingStoreRecord
    );
}

#[test]
fn inbound_payment_from_received_event_rejects_malformed_store_hash() {
    let mut details = inbound_payment_details(
        PaymentStatus::Settled,
        PaymentDirection::Incoming,
        Some(&"11".repeat(32)),
    );
    details.payment_hash = "not-hex".to_owned();

    assert_eq!(
        inbound_payment_from_received_event([0u8; 32], details.amount_msat, Some(&details), &[])
            .unwrap_err(),
        InboundPaymentRejection::MalformedStoreHash
    );
}

#[test]
fn inbound_payment_from_received_event_rejects_hash_mismatch() {
    let details = inbound_payment_details(
        PaymentStatus::Settled,
        PaymentDirection::Incoming,
        Some(&"11".repeat(32)),
    );

    assert_eq!(
        inbound_payment_from_received_event([0xff; 32], details.amount_msat, Some(&details), &[])
            .unwrap_err(),
        InboundPaymentRejection::HashMismatch
    );
}

#[test]
fn inbound_payment_from_received_event_rejects_amount_mismatch() {
    let details = inbound_payment_details(
        PaymentStatus::Settled,
        PaymentDirection::Incoming,
        Some(&"11".repeat(32)),
    );

    assert_eq!(
        inbound_payment_from_received_event(
            [0u8; 32],
            details.amount_msat + 1,
            Some(&details),
            &[],
        )
        .unwrap_err(),
        InboundPaymentRejection::EventStoreAmountMismatch
    );
}

#[test]
fn inbound_payment_from_received_event_rejects_non_admittable_record() {
    let details = inbound_payment_details(PaymentStatus::Pending, PaymentDirection::Incoming, None);

    assert_eq!(
        inbound_payment_from_received_event([0u8; 32], details.amount_msat, Some(&details), &[])
            .unwrap_err(),
        InboundPaymentRejection::NotAdmittableProof
    );
}

#[test]
fn inbound_payment_from_received_event_rejects_zero_amount() {
    let details = inbound_payment_details_with_amount(
        PaymentStatus::Settled,
        PaymentDirection::Incoming,
        Some(&"11".repeat(32)),
        0,
    );

    assert_eq!(
        inbound_payment_from_received_event([0u8; 32], 0, Some(&details), &[]).unwrap_err(),
        InboundPaymentRejection::NotAdmittableProof
    );
}

#[test]
fn inbound_payment_from_received_event_rejects_duplicate_binding() {
    let details = inbound_payment_details(
        PaymentStatus::Settled,
        PaymentDirection::Incoming,
        Some(&"11".repeat(32)),
    );
    let records = vec![
        CustomTlvRecord {
            type_num: BITSOV_BINDING_TLV_TYPE,
            value: b"first-binding".to_vec(),
        },
        CustomTlvRecord {
            type_num: BITSOV_BINDING_TLV_TYPE,
            value: b"second-binding".to_vec(),
        },
    ];

    assert_eq!(
        inbound_payment_from_received_event(
            [0u8; 32],
            details.amount_msat,
            Some(&details),
            &records,
        )
        .unwrap_err(),
        InboundPaymentRejection::DuplicateBinding
    );
}

#[test]
fn inbound_payment_from_received_event_rejects_oversized_binding() {
    let details = inbound_payment_details(
        PaymentStatus::Settled,
        PaymentDirection::Incoming,
        Some(&"11".repeat(32)),
    );
    let records = vec![CustomTlvRecord {
        type_num: BITSOV_BINDING_TLV_TYPE,
        value: vec![0xAB; BITSOV_BINDING_TLV_MAX_BYTES + 1],
    }];

    assert_eq!(
        inbound_payment_from_received_event(
            [0u8; 32],
            details.amount_msat,
            Some(&details),
            &records,
        )
        .unwrap_err(),
        InboundPaymentRejection::BindingTooLarge {
            len: BITSOV_BINDING_TLV_MAX_BYTES + 1
        }
    );
}

#[test]
fn wallet_sync_is_the_older_of_the_two_wallet_syncs() {
    assert_eq!(
        wallet_sync_from_timestamps(Some(1_700_000_100), Some(1_700_000_000)),
        WalletSync::SyncedAt(1_700_000_000)
    );
    assert_eq!(
        wallet_sync_from_timestamps(Some(1_700_000_000), Some(1_700_000_100)),
        WalletSync::SyncedAt(1_700_000_000)
    );
}

#[test]
fn wallet_sync_is_never_synced_until_both_wallets_have_synced() {
    assert_eq!(
        wallet_sync_from_timestamps(None, None),
        WalletSync::NeverSynced
    );
    assert_eq!(
        wallet_sync_from_timestamps(Some(1_700_000_000), None),
        WalletSync::NeverSynced
    );
    assert_eq!(
        wallet_sync_from_timestamps(None, Some(1_700_000_000)),
        WalletSync::NeverSynced
    );
}

#[test]
fn jit_purpose_fee_and_net_survive_ldk_serialization_without_admission_proof() {
    use ldk_node::lightning::ln::channelmanager::PaymentId;
    use ldk_node::lightning::util::ser::{Readable, Writeable};
    use ldk_node::lightning_types::payment::{PaymentHash, PaymentPreimage, PaymentSecret};
    use ldk_node::payment::{LSPFeeLimits, PaymentDetails as LdkDetails};
    for fee in [None, Some(2_000)] {
        let details = LdkDetails {
            id: PaymentId([70; 32]),
            kind: LdkPaymentKind::Bolt11Jit {
                hash: PaymentHash([70; 32]),
                preimage: Some(PaymentPreimage([71; 32])),
                secret: Some(PaymentSecret([72; 32])),
                counterparty_skimmed_fee_msat: fee,
                lsp_fee_limits: LSPFeeLimits {
                    max_total_opening_fee_msat: Some(2_000),
                    max_proportional_opening_fee_ppm_msat: None,
                },
            },
            amount_msat: Some(100_000 - fee.unwrap_or(0)),
            fee_paid_msat: None,
            direction: ldk_node::payment::PaymentDirection::Inbound,
            status: LdkPaymentStatus::Succeeded,
            latest_update_timestamp: 1_700_000_000,
            recorded_before_send: false,
        };
        let bytes = details.encode();
        let restored = LdkDetails::read(&mut &bytes[..]).unwrap();
        assert!(matches!(restored.kind, LdkPaymentKind::Bolt11Jit { .. }));
        let receipt = jit_receipt(&restored).unwrap().unwrap();
        assert_eq!(receipt.gross_msat, 100_000);
        assert_eq!(receipt.net_received_msat, 100_000 - fee.unwrap_or(0));
        assert_eq!(receipt.lsp_fee_msat, fee.unwrap_or(0));
        let public = convert_payment_details(&restored);
        assert!(public.preimage.is_none());
        assert!(!is_admittable_inbound_payment(&public));
    }
}

#[test]
fn invoice_and_keysend_ldk_call_arguments_include_exact_fee_ceiling() {
    use bitcoin::hashes::{sha256, Hash};
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
    let key = SecretKey::from_slice(&[42; 32]).unwrap();
    let secp = Secp256k1::new();
    let dest = key.public_key(&secp);
    let invoice = InvoiceBuilder::new(Currency::Regtest)
        .description("fee cap".into())
        .payment_hash(sha256::Hash::hash(&[7; 32]))
        .payment_secret(PaymentSecret([8; 32]))
        .current_timestamp()
        .min_final_cltv_expiry_delta(18)
        .amount_milli_satoshis(1000)
        .build_signed(|h| secp.sign_ecdsa_recoverable(h, &key))
        .unwrap();
    for ceiling in [0, 7, 1000, 100_000] {
        dispatch_invoice_with_fee_limit(&invoice, ceiling, |arg, route| {
            assert_eq!(arg, &invoice);
            assert_eq!(route.unwrap().max_total_routing_fee_msat, Some(ceiling));
        });
        let hints = crate::peer_route_hints::PeerRouteHints::default();
        let sent: Result<_, ()> = dispatch_keysend_with_fee_limit(
            1000,
            dest,
            ceiling,
            &hints,
            None,
            |amount, recipient, route, route_hints| {
                assert_eq!(amount, 1000);
                assert_eq!(recipient, dest);
                assert_eq!(route.unwrap().max_total_routing_fee_msat, Some(ceiling));
                assert!(route_hints.is_empty());
                Ok(ldk_node::lightning::ln::channelmanager::PaymentId([1; 32]))
            },
        );
        assert!(sent.is_ok());
    }
}

/// Mesh: a payee behind an unannounced channel is reachable by keysend once
/// one of its signed invoices was paid; the hints never widen the fee limit,
/// and a refused or failed hinted keysend forgets them.
#[test]
fn keysend_reuses_private_last_hops_from_the_payees_paid_invoice() {
    use bitcoin::hashes::{sha256, Hash};
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use ldk_node::lightning::ln::channelmanager::PaymentId;
    use ldk_node::lightning::routing::router::{RouteHint, RouteHintHop};
    use ldk_node::lightning_types::routing::RoutingFees;
    use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
    let secp = Secp256k1::new();
    let payee_key = SecretKey::from_slice(&[42; 32]).unwrap();
    let payee = payee_key.public_key(&secp);
    let router = SecretKey::from_slice(&[43; 32]).unwrap().public_key(&secp);
    let other = SecretKey::from_slice(&[44; 32]).unwrap().public_key(&secp);
    let hint = RouteHint(vec![RouteHintHop {
        src_node_id: router,
        short_channel_id: 118_747_255_930_881,
        fees: RoutingFees { base_msat: 10, proportional_millionths: 1000 },
        cltv_expiry_delta: 72,
        htlc_minimum_msat: None,
        htlc_maximum_msat: None,
    }]);
    let invoice = InvoiceBuilder::new(Currency::Regtest)
        .description("message".into())
        .payment_hash(sha256::Hash::hash(&[7; 32]))
        .payment_secret(PaymentSecret([8; 32]))
        .current_timestamp()
        .min_final_cltv_expiry_delta(18)
        .amount_milli_satoshis(1000)
        .private_route(hint.clone())
        .build_signed(|h| secp.sign_ecdsa_recoverable(h, &payee_key))
        .unwrap();
    let hints = crate::peer_route_hints::PeerRouteHints::default();
    super::learn_invoice_route_hints(&hints, &invoice);

    let id = PaymentId([5; 32]);
    let seen = std::cell::RefCell::new(Vec::new());
    let ok: Result<_, ()> = dispatch_keysend_with_fee_limit(1000, payee, 5000, &hints, None, |_, _, route, h| {
        assert_eq!(route.unwrap().max_total_routing_fee_msat, Some(5000));
        seen.borrow_mut().push(h);
        Ok(id)
    });
    assert_eq!(ok, Ok(id));
    assert_eq!(seen.borrow()[0], vec![hint.clone()], "payee's own hints reach the router");
    // Hints are filed under the signer only.
    let _: Result<_, ()> = dispatch_keysend_with_fee_limit(1000, other, 5000, &hints, None, |_, _, _, h| {
        assert!(h.is_empty());
        Ok(PaymentId([6; 32]))
    });
    // A successful hinted keysend keeps them; an async failure forgets them.
    hints.settled(&id.0, false);
    assert_eq!(hints.for_payee(&payee), vec![hint.clone()]);
    let _: Result<_, ()> = dispatch_keysend_with_fee_limit(1000, payee, 5000, &hints, None, |_, _, _, _| Ok(PaymentId([9; 32])));
    hints.settled(&[9; 32], true);
    assert!(hints.for_payee(&payee).is_empty());
    // The payment's terminal event can be consumed before dispatch returns:
    // the outcome still forgets the hints and leaves nothing pending.
    super::learn_invoice_route_hints(&hints, &invoice);
    let early: Result<_, ()> = dispatch_keysend_with_fee_limit(1000, payee, 5000, &hints, None, |_, _, _, _| {
        hints.settled(&[10; 32], true);
        Ok(PaymentId([10; 32]))
    });
    assert!(early.is_ok());
    assert!(hints.for_payee(&payee).is_empty());
    assert_eq!(hints.pending_len(), 0);
    // A refusal before dispatch also forgets them, so the invoice fallback
    // refreshes the route.
    super::learn_invoice_route_hints(&hints, &invoice);
    let refused: Result<PaymentId, &str> =
        dispatch_keysend_with_fee_limit(1000, payee, 5000, &hints, None, |_, _, _, _| Err("no route"));
    assert!(refused.is_err());
    assert!(hints.for_payee(&payee).is_empty());
}

#[test]
fn dispatch_error_classification_retains_ambiguous_liabilities() {
    use ldk_node::NodeError;
    for error in [
        NodeError::PaymentSendingFailed,
        NodeError::InvalidInvoice,
        NodeError::InvalidAmount,
        NodeError::InvalidCustomTlvs,
        NodeError::NotRunning,
    ] {
        let capable = std::sync::atomic::AtomicBool::new(true);
        assert!(matches!(
            super::classify_dispatch_error(error, &capable),
            LightningError::PaymentNotDispatched(_)
        ));
        assert!(capable.load(std::sync::atomic::Ordering::Relaxed));
    }
    for error in [NodeError::PersistenceFailed, NodeError::DuplicatePayment] {
        assert!(matches!(
            super::classify_dispatch_error(error, &std::sync::atomic::AtomicBool::new(true)),
            LightningError::PaymentFailed(_)
        ));
    }
}

#[test]
fn onchain_send_errors_before_the_broadcast_are_not_dispatched() {
    use ldk_node::NodeError;
    for error in [
        NodeError::NotRunning,
        NodeError::InvalidAddress,
        NodeError::InsufficientFunds,
        NodeError::OnchainTxCreationFailed,
        NodeError::OnchainTxSigningFailed,
        NodeError::WalletOperationFailed,
        NodeError::PersistenceFailed,
    ] {
        let result = super::classify_onchain_send_error(error);
        assert!(
            matches!(result, LightningError::PaymentNotDispatched(_)),
            "{result:?}"
        );
    }
    // Variants the pinned send path never returns stay ambiguous.
    for error in [
        NodeError::TxSyncFailed,
        NodeError::ChannelCreationFailed,
        NodeError::PaymentSendingFailed,
    ] {
        let result = super::classify_onchain_send_error(error);
        assert!(matches!(result, LightningError::Backend(_)), "{result:?}");
    }
}

const CHANNEL_PEER: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

#[test]
fn channel_fee_explicit_rate_never_dispatches() {
    for announce in [false, true] {
        for rate in [5.0, 1.5, 0.0, -1.0, f32::NAN, f32::INFINITY, f32::MAX] {
            let mut node = MockChannelOpener::new();
            node.expect_open_channel().never();
            node.expect_open_announced_channel().never();
            let result = open_ldk_channel(
                &node,
                CHANNEL_PEER,
                "127.0.0.1:9735",
                50_000,
                announce,
                Some(rate),
            );
            assert!(
                matches!(result, Err(LightningError::PaymentNotDispatched(_))),
                "fee {rate}: {result:?}"
            );
        }
    }
}

#[test]
fn channel_fee_announcement_selects_ldk_method_and_preserves_args() {
    for announce in [false, true] {
        let mut node = MockChannelOpener::new();
        let matches_args =
            |peer: &bitcoin::secp256k1::PublicKey,
             addr: &ldk_node::lightning::ln::msgs::SocketAddress,
             amount: &u64,
             push: &Option<u64>,
             config: &Option<ldk_node::config::ChannelConfig>| {
                peer.to_string() == CHANNEL_PEER
                    && *addr
                        == ldk_node::lightning::ln::msgs::SocketAddress::TcpIpV4 {
                            addr: [127, 0, 0, 1],
                            port: 9735,
                        }
                    && *amount == 50_000
                    && push.is_none()
                    && config.is_none()
            };
        if announce {
            node.expect_has_node_alias().return_const(true);
            node.expect_has_listening_addresses().return_const(true);
            node.expect_open_channel().never();
            node.expect_open_announced_channel()
                .times(1)
                .withf(matches_args)
                .returning(|_, _, _, _, _| Ok(ldk_node::UserChannelId(42)));
        } else {
            node.expect_open_announced_channel().never();
            node.expect_open_channel()
                .times(1)
                .withf(matches_args)
                .returning(|_, _, _, _, _| Ok(ldk_node::UserChannelId(42)));
        }
        let id = open_ldk_channel(
            &node,
            CHANNEL_PEER,
            "127.0.0.1:9735",
            50_000,
            announce,
            None,
        )
        .unwrap();
        assert_eq!(id.0.to_string(), "42");
    }
}

#[test]
fn channel_fee_real_provider_refuses_announcement_without_alias() {
    // Cover absent, empty, and nonempty listening addresses without an alias.
    // Alias-without-addresses is rejected at build time; the mock preflight
    // test below covers that combination.
    for addresses in [
        None,
        Some(Vec::new()),
        Some(vec!["127.0.0.1:19735".parse().unwrap()]),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let config = ldk_node::config::Config {
            network: bitcoin::Network::Regtest,
            storage_dir_path: dir.path().to_str().unwrap().to_owned(),
            listening_addresses: addresses,
            ..Default::default()
        };
        let mut builder = ldk_node::Builder::from_config(config);
        builder.set_entropy_seed_bytes([42; 64]);
        let node = Arc::new(builder.build().unwrap());
        let provider = LdkProvider::from_node(node.clone());
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let result = runtime.block_on(provider.open_channel(
            CHANNEL_PEER,
            "127.0.0.1:19736",
            50_000,
            true,
            None,
        ));
        assert!(
            matches!(&result, Err(LightningError::PaymentNotDispatched(reason))
                if reason.contains("announce_unavailable")),
            "addresses={:?}: {result:?}",
            node.listening_addresses()
        );
        assert!(node.node_alias().is_none());
        assert!(node.list_channels().is_empty());
    }
}

#[test]
fn channel_fee_creation_refusal_is_not_dispatched_but_persistence_is_ambiguous() {
    // LDK can fail peer persistence after create_channel succeeds. Never mark
    // that failure retry-safe alongside its pre-dispatch creation refusal.
    for announce in [false, true] {
        for creation_refused in [false, true] {
            let mut node = MockChannelOpener::new();
            let error = if creation_refused {
                ldk_node::NodeError::ChannelCreationFailed
            } else {
                ldk_node::NodeError::PersistenceFailed
            };
            if announce {
                node.expect_has_node_alias().return_const(true);
                node.expect_has_listening_addresses().return_const(true);
                node.expect_open_channel().never();
                node.expect_open_announced_channel()
                    .times(1)
                    .return_once(move |_, _, _, _, _| Err(error));
            } else {
                node.expect_open_announced_channel().never();
                node.expect_open_channel()
                    .times(1)
                    .return_once(move |_, _, _, _, _| Err(error));
            }
            let result = open_ldk_channel(
                &node,
                CHANNEL_PEER,
                "127.0.0.1:9735",
                50_000,
                announce,
                None,
            );
            if creation_refused {
                assert!(
                    matches!(result, Err(LightningError::PaymentNotDispatched(_))),
                    "{result:?}"
                );
            } else {
                assert!(
                    matches!(result, Err(LightningError::Backend(_))),
                    "{result:?}"
                );
            }
        }
    }
}

#[test]
fn channel_fee_announcement_preflight_never_calls_ldk_when_unavailable() {
    for (alias, addresses) in [(false, false), (false, true), (true, false)] {
        let mut node = MockChannelOpener::new();
        node.expect_has_node_alias().return_const(alias);
        node.expect_has_listening_addresses()
            .return_const(addresses);
        node.expect_open_channel().never();
        node.expect_open_announced_channel().never();
        let result = open_ldk_channel(&node, CHANNEL_PEER, "127.0.0.1:9735", 50_000, true, None);
        assert!(
            matches!(result, Err(LightningError::PaymentNotDispatched(reason))
            if reason.contains("announce_unavailable"))
        );
    }
}

/// API reports must preserve the distinction between a direct-channel zero
/// and missing LDK evidence. Both invoice and keysend use this conversion.
#[test]
fn actual_fee_conversion_preserves_zero_and_unknown() {
    use ldk_node::lightning::ln::channelmanager::PaymentId;
    use ldk_node::lightning_types::payment::{PaymentHash, PaymentPreimage};
    for fee in [Some(0), Some(400), None] {
        let details = ldk_node::payment::PaymentDetails {
            id: PaymentId([1; 32]),
            kind: LdkPaymentKind::Spontaneous {
                hash: PaymentHash([2; 32]),
                preimage: Some(PaymentPreimage([3; 32])),
            },
            amount_msat: Some(1000),
            fee_paid_msat: fee,
            direction: ldk_node::payment::PaymentDirection::Outbound,
            status: LdkPaymentStatus::Succeeded,
            latest_update_timestamp: 0,
            recorded_before_send: false,
        };
        let result = convert_payment_details(&details);
        assert_eq!(result.fee_msat, fee);
        assert_eq!(result.amount_msat, 1000);
        assert_eq!(result.status, PaymentStatus::Settled);
    }
}

fn ready_sync_status(now: u64) -> ldk_node::NodeStatus {
    ldk_node::NodeStatus {
        chain_sync_failure: None,
        is_running: true,
        current_best_block: ldk_node::lightning::chain::BestBlock::from_network(
            bitcoin::Network::Regtest,
        ),
        latest_lightning_wallet_sync_timestamp: Some(now),
        latest_lightning_wallet_sync: Some((0, now)),
        latest_onchain_wallet_sync_timestamp: Some(now),
        latest_fee_rate_cache_update_timestamp: Some(now),
        latest_rgs_snapshot_timestamp: None,
        latest_pathfinding_scores_sync_timestamp: None,
        latest_node_announcement_broadcast_timestamp: None,
        latest_channel_monitor_archival_height: None,
    }
}

#[test]
fn sync_readiness_uses_two_configured_periods_for_each_update() {
    let now = 10_000;
    for intervals in [
        BackgroundSyncConfig::default(),
        BackgroundSyncConfig {
            onchain_wallet_sync_interval_secs: 600,
            lightning_wallet_sync_interval_secs: 60,
            fee_rate_cache_update_interval_secs: 1800,
        },
    ] {
        for (wallet, period) in [
            (0, intervals.onchain_wallet_sync_interval_secs),
            (1, intervals.lightning_wallet_sync_interval_secs),
            (2, intervals.fee_rate_cache_update_interval_secs),
        ] {
            for (age, expected) in [(period, true), (period * 2, true), (period * 2 + 1, false)] {
                let mut status = ready_sync_status(now);
                let timestamp = match wallet {
                    0 => &mut status.latest_onchain_wallet_sync_timestamp,
                    1 => &mut status.latest_lightning_wallet_sync_timestamp,
                    _ => &mut status.latest_fee_rate_cache_update_timestamp,
                };
                *timestamp = Some(now - age);
                assert_eq!(
                    sync_status_is_ready(&status, (None, None), &intervals, now, None),
                    expected,
                    "wallet {wallet}, period {period}, age {age}"
                );
            }
        }
    }
}

#[test]
fn sync_readiness_still_requires_running_and_post_startup_syncs() {
    let now = 10_000;
    let intervals = BackgroundSyncConfig::default();
    let mut status = ready_sync_status(now);
    assert!(sync_status_is_ready(
        &status,
        (None, None),
        &intervals,
        now,
        None
    ));
    for baseline in [(Some(now), None), (None, Some(now))] {
        assert!(!sync_status_is_ready(
            &status, baseline, &intervals, now, None
        ));
    }
    status.is_running = false;
    assert!(!sync_status_is_ready(
        &status,
        (None, None),
        &intervals,
        now,
        None,
    ));
    for wallet in 0..3 {
        let mut status = ready_sync_status(now);
        match wallet {
            0 => status.latest_onchain_wallet_sync_timestamp = None,
            1 => status.latest_lightning_wallet_sync_timestamp = None,
            _ => status.latest_fee_rate_cache_update_timestamp = None,
        }
        assert!(!sync_status_is_ready(
            &status,
            (None, None),
            &intervals,
            now,
            None,
        ));
    }
}

/// A bitcoind node whose fees were last updated `fee_age` ago, with both
/// wallets synced just now, as the watch sees it after one read.
fn quiet_bitcoind(now: u64, fee_age: u64) -> (ldk_node::NodeStatus, QuietChain) {
    let mut status = ready_sync_status(now);
    status.latest_fee_rate_cache_update_timestamp = Some(now - fee_age);
    let watch = QuietChainWatch::for_source(true, None).expect("bitcoind watches");
    let quiet = watch.observe(&status);
    (status, quiet)
}

fn other_tip() -> bitcoin::BlockHash {
    use bitcoin::hashes::Hash;
    bitcoin::BlockHash::from_byte_array([7; 32])
}

#[test]
fn a_bitcoind_node_stays_ready_while_no_new_block_arrives() {
    // Box2 on signet: 1300 s with no block, so LDK did not refresh fees, while
    // both wallets kept syncing. It must stay ready.
    let now = 100_000;
    let intervals = BackgroundSyncConfig::default();
    for age in [1_201, 1_300, QUIET_CHAIN_MAX_SECS] {
        let (status, quiet) = quiet_bitcoind(now, age);
        assert!(
            sync_status_is_ready(&status, (None, None), &intervals, now, Some(&quiet)),
            "a quiet chain for {age} s must stay ready"
        );
    }
}

#[test]
fn a_quiet_chain_is_not_ready_past_the_ceiling_or_once_a_block_arrives() {
    let now = 100_000;
    let intervals = BackgroundSyncConfig::default();

    let (status, quiet) = quiet_bitcoind(now, QUIET_CHAIN_MAX_SECS + 1);
    assert!(
        !sync_status_is_ready(&status, (None, None), &intervals, now, Some(&quiet)),
        "no block for more than two hours points at the chain source"
    );

    // A new tip arrived but the fees were not refreshed for it.
    let (mut status, quiet) = quiet_bitcoind(now, 1_300);
    status.current_best_block.block_hash = other_tip();
    assert!(
        !sync_status_is_ready(&status, (None, None), &intervals, now, Some(&quiet)),
        "fees older than the tip are stale"
    );

    // The fee timestamp is the one from before this startup.
    let (status, mut quiet) = quiet_bitcoind(now, 1_300);
    quiet.fee_baseline = status.latest_fee_rate_cache_update_timestamp;
    assert!(
        !sync_status_is_ready(&status, (None, None), &intervals, now, Some(&quiet)),
        "fees never updated in this startup"
    );

    // A wallet stopped syncing: the quiet chain covers only the fees.
    let (mut status, quiet) = quiet_bitcoind(now, 1_300);
    status.latest_lightning_wallet_sync_timestamp =
        Some(now - intervals.lightning_wallet_sync_interval_secs * 2 - 1);
    assert!(
        !sync_status_is_ready(&status, (None, None), &intervals, now, Some(&quiet)),
        "a stale wallet is never ready"
    );

    // Esplora and Electrum refresh fees on a timer, so they have no watch.
    let (status, _) = quiet_bitcoind(now, 1_300);
    assert!(QuietChainWatch::for_source(false, None).is_none());
    assert!(!sync_status_is_ready(
        &status,
        (None, None),
        &intervals,
        now,
        None
    ));
}

#[test]
fn the_watch_pairs_each_fee_update_with_the_tip_it_first_saw() {
    let now = 100_000;
    let watch = QuietChainWatch::for_source(true, Some(1)).expect("bitcoind watches");
    let mut status = ready_sync_status(now);
    let first_tip = status.current_best_block.block_hash;
    status.latest_fee_rate_cache_update_timestamp = Some(now - 1_300);
    assert_eq!(watch.observe(&status).mark, Some((now - 1_300, first_tip)));

    // The tip moves before LDK refreshes fees: the old pairing stays.
    status.current_best_block.block_hash = other_tip();
    let quiet = watch.observe(&status);
    assert_eq!(
        quiet.mark,
        Some((now - 1_300, first_tip)),
        "a moved tip must not re-pair the old fee update"
    );
    assert_eq!(quiet.fee_baseline, Some(1));

    // LDK refreshes fees for the new tip: it is paired with that tip.
    status.latest_fee_rate_cache_update_timestamp = Some(now);
    assert_eq!(watch.observe(&status).mark, Some((now, other_tip())));
}

#[test]
fn owner_funding_priorities_reach_the_expected_ldk_targets() {
    use konsensus_core::traits::lightning::FundingPriority;
    for (priority, blocks) in [
        (FundingPriority::Economy, 144),
        (FundingPriority::Normal, 12),
        (FundingPriority::Fast, 6),
    ] {
        assert_eq!(
            super::ldk_funding_priority(priority).confirmation_target_blocks(),
            blocks
        );
    }
}

// A stopped real node lets us observe dispatch without opening sockets. Missing
// estimates must not replace LDK's specific NotRunning refusal with a quote
// refusal. Checking the reason (not just PaymentNotDispatched) proves dispatch
// reached the real open call even after pre-dispatch error reclassification.
#[tokio::test]
async fn default_open_reaches_ldk_without_fee_estimates() {
    for network in [
        bitcoin::Network::Regtest,
        bitcoin::Network::Signet,
        bitcoin::Network::Bitcoin,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut builder = ldk_node::Builder::new();
        builder.set_network(network);
        builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
        let node = Arc::new(builder.build().unwrap());
        let peer = node.node_id().to_string();
        let provider = LdkProvider::from_node(node);
        assert!(matches!(
            provider.funding_fee_quote(Default::default()).await,
            Err(LightningError::PaymentNotDispatched(_))
        ));
        let result = provider
            .open_channel_with_status(&peer, "127.0.0.1:9735", 100_000, false, None)
            .await;
        assert!(
            matches!(result, Err(LightningError::PaymentNotDispatched(ref reason))
            if reason.contains(&ldk_node::NodeError::NotRunning.to_string())),
            "{result:?}"
        );
    }
}

#[test]
fn offline_safety_checkpoint_never_uses_partial_best_block() {
    let mut status = ready_sync_status(10_000);
    status.latest_lightning_wallet_sync = Some((1000, 9_900));
    status.current_best_block.height = 1170;
    // The manager has advanced during scanning, but complete sync still stands at 1000.
    let checkpoint = offline_synced_block(&status).unwrap();
    assert_eq!((checkpoint.height, checkpoint.unix_secs), (1000, 9_900));
    // A loaded manager and persisted timestamps are not a sync in this process.
    status.latest_lightning_wallet_sync = None;
    assert!(offline_synced_block(&status).is_none());
    status.latest_lightning_wallet_sync = Some((1170, 10_000));
    assert_eq!(offline_synced_block(&status).unwrap().height, 1170);
    status.is_running = false;
    assert!(offline_synced_block(&status).is_none());
}

#[path = "ldk_late_failure.rs"]
mod late_failure;

/// A funding policy with a named fee limit of 1,000 sats, from the real estimator:
/// its fields are private.
fn policy_with_a_named_limit() -> ldk_node::funding::FundingPolicy {
    let mut server = mockito::Server::new();
    let _fees = server
        .mock("GET", "/fee-estimates")
        .with_body(r#"{"1":2.0,"6":2.0,"144":2.0}"#)
        .create();
    let dir = tempfile::tempdir().unwrap();
    let mut builder = ldk_node::Builder::new();
    builder.set_network(bitcoin::Network::Regtest);
    builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
    builder.set_chain_source_esplora(server.url(), None);
    let estimator = builder.build().unwrap();
    estimator.start().unwrap();
    let policy = estimator
        .funding_fee_quote(ldk_node::funding::FundingPriority::Economy, Some(1000))
        .unwrap();
    estimator.stop().unwrap();
    policy
}

/// The starter hub ends a request on this reason, so a limit the caller named is
/// refused with it, also before the dial. A larger channel would not help there.
#[test]
fn a_fee_above_a_named_limit_is_refused_with_the_reason_the_hub_reads() {
    let mut node = MockChannelOpener::new();
    node.expect_has_node_alias().return_const(true);
    node.expect_has_listening_addresses().return_const(true);
    node.expect_open_with_funding_policy()
        .times(1)
        .returning(|_, _, _, _, _, _| {
            Err(ldk_node::NodeError::OnchainFeeAboveLimit {
                fee_sats: 1_530,
                sat_per_vb: 10,
                limit_sats: 1_000,
            })
        });
    let result = open_ldk_channel_with_policy(
        &node,
        CHANNEL_PEER,
        "127.0.0.1:9735",
        100_000,
        false,
        Some(policy_with_a_named_limit()),
        None,
    );
    let Err(LightningError::PaymentNotDispatched(reason)) = &result else {
        panic!("{result:?}")
    };
    assert!(
        reason.starts_with("funding_fee_cap_exceeded: The miner fee would be 1530 sats"),
        "{reason}"
    );
    assert!(reason.contains("max_funding_fee_sats = 1530"), "{reason}");
    assert!(!reason.contains("make it larger"), "{reason}");
}

#[test]
fn channel_push_reaches_opener_with_and_without_funding_policy() {
    let funding_policy = policy_with_a_named_limit();
    for announce in [false, true] {
        for use_policy in [false, true] {
            let mut node = MockChannelOpener::new();
            node.expect_has_node_alias().return_const(true);
            node.expect_has_listening_addresses().return_const(true);
            let policy = use_policy.then(|| funding_policy.clone());
            if use_policy {
                node.expect_open_with_funding_policy()
                    .times(1)
                    .withf(move |peer, _, amount, public, policy, push| {
                        policy.priority() == ldk_node::funding::FundingPriority::Economy
                            && policy.max_fee_sats() == Some(1000)
                            && peer.to_string() == CHANNEL_PEER
                            && *amount == 50_000
                            && *public == announce
                            && *push == Some(10_000_000)
                    })
                    .returning(|_, _, _, _, _, _| Ok(ldk_node::UserChannelId(42)));
            } else if announce {
                node.expect_open_announced_channel()
                    .times(1)
                    .withf(|_, _, amount, push, _| *amount == 50_000 && *push == Some(10_000_000))
                    .returning(|_, _, _, _, _| Ok(ldk_node::UserChannelId(42)));
            } else {
                node.expect_open_channel()
                    .times(1)
                    .withf(|_, _, amount, push, _| *amount == 50_000 && *push == Some(10_000_000))
                    .returning(|_, _, _, _, _| Ok(ldk_node::UserChannelId(42)));
            }
            assert_eq!(
                open_ldk_channel_with_policy(
                    &node,
                    CHANNEL_PEER,
                    "127.0.0.1:9735",
                    50_000,
                    announce,
                    policy,
                    Some(10_000_000)
                )
                .unwrap()
                .0
                .to_string(),
                "42"
            );
        }
    }
}

#[test]
fn listed_ldk_ids_are_canonical_and_resolve_for_close() {
    let mut channel = test_channel_details();
    channel.user_channel_id = ldk_node::UserChannelId(u128::MAX);
    channel.channel_id = ldk_node::lightning::ln::types::ChannelId([0xab; 32]);
    channel.funding_txo = Some(bitcoin::OutPoint {
        txid: "cd".repeat(32).parse().unwrap(),
        vout: 1,
    });
    let listed = channel_info(channel.clone());
    assert_eq!(listed.outbound_capacity_msat, Some(channel.outbound_capacity_msat));
    assert_eq!(listed.initial_push_msat, Some(10_000_000));
    assert_eq!(listed.is_outbound, Some(true));
    assert_eq!(listed.is_channel_ready, Some(true));
    assert_eq!(listed.is_announced, Some(false));
    assert_eq!(listed.local_reserve_msat, None);
    assert_eq!(
        listed.user_channel_id.as_deref(),
        Some("340282366920938463463374607431768211455")
    );
    assert_eq!(listed.channel_id, "ab".repeat(32));
    assert_eq!(listed.funding_txo, Some(format!("{}:1", "cd".repeat(32))));
    assert!(listed.short_channel_id.is_none());
    for id in [
        listed.user_channel_id.unwrap(),
        listed.channel_id.clone(),
        listed.channel_id.to_uppercase(),
        "UserChannelId(340282366920938463463374607431768211455)".into(),
    ] {
        assert_eq!(
            resolve_channel_id(std::slice::from_ref(&channel), &id).unwrap(),
            channel.user_channel_id
        );
    }
    assert!(resolve_channel_id(std::slice::from_ref(&channel), &"ef".repeat(32)).is_err());
    channel.funding_txo = None;
    assert!(channel_info(channel).funding_txo.is_none());
}

#[tokio::test(start_paused = true)]
async fn successful_ldk_dispatch_reconciles_real_ids_without_502_parse_error() {
    // rc17 converted this returned ID to `UserChannelId(n)` then parsed it as
    // u128 AFTER dispatch. rc18 accepted that wrapper; keep the whole successful
    // dispatch -> pending -> broadcast-result path covered, including >u64 IDs.
    let mut opener = MockChannelOpener::new();
    opener
        .expect_open_channel()
        .times(1)
        .returning(|_, _, _, _, _| {
            Ok(ldk_node::UserChannelId(
                88160000000000000000000000000000000001,
            ))
        });
    let id = open_ldk_channel(
        &opener,
        CHANNEL_PEER,
        "127.0.0.1:9735",
        100_000,
        false,
        None,
    )
    .unwrap();
    let mut polls = 0;
    let result = finish_ldk_channel_open(
        id,
        |pending_id| {
            assert_eq!(pending_id.0, 88160000000000000000000000000000000001);
            polls += 1;
            let mut channel = test_channel_details();
            channel.user_channel_id = pending_id;
            channel.channel_id = ldk_node::lightning::ln::types::ChannelId([0xab; 32]);
            channel.funding_txo = (polls > 1).then(|| bitcoin::OutPoint {
                txid: "cd".repeat(32).parse().unwrap(),
                vout: 1,
            });
            Ok(channel)
        },
        |txid| async move {
            assert_eq!(txid, "cd".repeat(32));
            Ok(true)
        },
    )
    .await
    .unwrap();
    assert_eq!(
        result.user_channel_id.as_deref(),
        Some("88160000000000000000000000000000000001")
    );
    assert_eq!(result.channel_id, "ab".repeat(32));
    assert_eq!(result.funding_txo, Some(format!("{}:1", "cd".repeat(32))));
    assert_eq!(result.funding_txid, Some("cd".repeat(32)));
    assert_eq!(
        result.status,
        konsensus_core::traits::lightning::ChannelOpenStatus::Opening
    );
}

#[test]
fn channel_open_pre_dispatch_refusals_release_the_operation() {
    use ldk_node::NodeError as E;
    for error in [
        E::InsufficientFunds,
        E::ConnectionFailed,
        E::InvalidSocketAddress,
        E::NotRunning,
        E::ChannelCreationFailed,
        E::ChannelCapacityExceeded,
        E::TotalChannelCapacityExceeded,
        E::OnchainTxCreationFailed,
        E::OnchainFeeAboveLimit {
            fee_sats: 45_800,
            sat_per_vb: 299,
            limit_sats: 5_000,
        },
    ] {
        for announce in [false, true] {
            let mut node = MockChannelOpener::new();
            node.expect_has_node_alias().return_const(true);
            node.expect_has_listening_addresses().return_const(true);
            if announce {
                node.expect_open_announced_channel()
                    .times(1)
                    .return_once(move |_, _, _, _, _| Err(error));
            } else {
                node.expect_open_channel()
                    .times(1)
                    .return_once(move |_, _, _, _, _| Err(error));
            }
            let result = open_ldk_channel(
                &node,
                CHANNEL_PEER,
                "127.0.0.1:9735",
                50_000,
                announce,
                None,
            );
            assert!(
                matches!(&result, Err(LightningError::PaymentNotDispatched(reason)) if reason.contains(&error.to_string())),
                "{error:?}: {result:?}"
            );
        }
    }
}

#[test]
fn a_channel_fee_above_a_tenth_is_refused_with_the_way_to_accept_it() {
    let error = ldk_node::NodeError::OnchainFeeAboveLimit {
        fee_sats: 45_800,
        sat_per_vb: 299,
        limit_sats: 5_000,
    };
    let words = super::funding_rate_refusal(error).to_string();
    for part in [
        "45800 sats (299 sat/vB)",
        "5000 sats allowed",
        "max_funding_fee_sats = 45800",
    ] {
        assert!(words.contains(part), "{words}");
    }
}

#[test]
fn starter_open_and_ready_info_logs_exclude_lightning_identity_and_socket() {
    // Other tests execute these callsites without a subscriber. Isolate their
    // process-wide interest cache from this thread-local capture.
    const CHILD: &str = "BITSOV_STARTER_LOG_CAPTURE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "ldk::tests::starter_open_and_ready_info_logs_exclude_lightning_identity_and_socket", "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    #[derive(Clone)]
    struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let bytes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let writer = Capture(bytes.clone());
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let mut opener = MockChannelOpener::new();
        opener
            .expect_open_channel()
            .times(1)
            .returning(|_, _, _, _, _| Ok(ldk_node::UserChannelId(42)));
        open_ldk_channel_with_policy(
            &opener,
            CHANNEL_PEER,
            "192.0.2.23:9735",
            100_000,
            false,
            None,
            Some(10_000_000),
        )
        .unwrap();
        LdkProvider::log_event(&ldk_node::Event::ChannelReady {
            channel_id: ldk_node::lightning::ln::types::ChannelId([1; 32]),
            user_channel_id: ldk_node::UserChannelId(42),
            counterparty_node_id: Some(CHANNEL_PEER.parse().unwrap()),
            funding_txo: None,
        });
    });
    let log = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
    assert!(log.contains("opening initiated") && log.contains("channel ready"));
    assert!(!log.contains(CHANNEL_PEER));
    assert!(!log.contains("192.0.2.23"));
}

#[test]
fn gate_settlement_cutoff_follows_the_last_good_lightning_sync() {
    assert_eq!(gate_settlement_cutoff(None, 60), None, "never synced: confirms nothing");
    assert_eq!(gate_settlement_cutoff(Some(1_000), 60), Some(1_000 + 120 + GATE_SETTLEMENT_GRACE_SECS));
    assert_eq!(gate_settlement_cutoff(Some(u64::MAX), 60), Some(u64::MAX));
}

#[test]
fn chain_sync_status_names_a_credential_rejection() {
    use konsensus_core::traits::lightning::{ChainSyncErrorKind, ChainSyncStatus};
    let kind = |rate_limited, auth_failed| {
        match chain_sync_status_from(ldk_node::ChainSyncFailure {
            since: 42,
            rate_limited,
            auth_failed,
        }) {
            ChainSyncStatus::Stalled {
                since,
                last_error_kind,
            } => {
                assert_eq!(since, 42);
                last_error_kind
            }
        }
    };
    assert_eq!(kind(false, false), ChainSyncErrorKind::SyncFailed);
    assert_eq!(kind(true, false), ChainSyncErrorKind::RateLimited);
    assert_eq!(kind(false, true), ChainSyncErrorKind::AuthFailed);
    assert_eq!(kind(true, true), ChainSyncErrorKind::AuthFailed);
}

/// The window has to stay short against the time a channel's to_self_delay gives
/// this node to act on what it sees once sync returns.
#[test]
fn gate_settlement_cutoff_stays_far_inside_the_shortest_to_self_delay() {
    const LONGEST_SYNC_INTERVAL_SECS: u64 = 3_600; // `to_sync_config` refuses more.
    const SECS_PER_BLOCK: u64 = 600;
    let window = gate_settlement_cutoff(Some(0), LONGEST_SYNC_INTERVAL_SECS).unwrap();
    let shortest_delay = u64::from(*OUR_TO_SELF_DELAY_BLOCKS.start()) * SECS_PER_BLOCK;
    assert!(window * 10 < shortest_delay, "window {window}s, delay {shortest_delay}s");
}

#[test]
fn invoice_expiry_atomic_replace_failure_preserves_previous_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("expiry.tsv");
    let before = std::collections::HashMap::from([("11".repeat(32), 123)]);
    store_invoice_expiries(&path, &before).unwrap();
    // Fail creation of the same-directory staging file, before replacement.
    std::fs::create_dir(path.with_extension("tmp")).unwrap();
    let after = std::collections::HashMap::from([("22".repeat(32), 456)]);
    assert!(store_invoice_expiries(&path, &after).is_err());
    assert_eq!(load_invoice_expiries(&path).unwrap(), before);
    std::fs::remove_dir(path.with_extension("tmp")).unwrap();
    store_invoice_expiries(&path, &after).unwrap();
    assert_eq!(load_invoice_expiries(&path).unwrap(), after);
}

#[tokio::test]
async fn invoice_persistence_failure_refuses_and_removes_unpublished_invoice() {
    let dir = tempfile::tempdir().unwrap();
    let mut builder = ldk_node::Builder::new();
    builder.set_network(bitcoin::Network::Regtest);
    builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
    let node = Arc::new(builder.build().unwrap());
    let mut provider = LdkProvider::from_node(node.clone());
    let path = dir.path().join("expiry.tsv");
    std::fs::create_dir(path.with_extension("tmp")).unwrap();
    provider.invoice_expiry_path = Some(path);
    assert!(provider
        .create_invoice(1000, "unpublished", 120)
        .await
        .is_err());
    assert!(node.list_payments().is_empty());
    assert!(provider
        .pending_invoice_expiries()
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn invoice_restart_preserves_an_invoice_whose_expiry_is_unknown() {
    // A two-hour owner invoice with no sidecar row must not
    // be given a guessed one-hour lifetime and deleted.
    let dir = tempfile::tempdir().unwrap();
    let mut builder = ldk_node::Builder::new();
    builder.set_network(bitcoin::Network::Regtest);
    builder.set_entropy_seed_bytes([45; 64]);
    builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
    let node = Arc::new(builder.build().unwrap());
    let provider = LdkProvider::from_node(node.clone());
    let invoice = provider
        .create_invoice(1000, "owner invoice", 7_200)
        .await
        .unwrap();
    drop(provider);
    drop(node);
    let node = Arc::new(builder.build().unwrap());
    let path = dir.path().join("expiry.tsv");
    // Unrelated committed row and a truncated line. The live invoice has no row.
    std::fs::write(&path, format!("{} 10\npartial", "ff".repeat(32))).unwrap();
    let map = reconcile_invoice_expiries(&node, load_invoice_expiries(&path).unwrap());
    assert_eq!(map.len(), 1);
    assert_eq!(map[&invoice.payment_hash], super::UNKNOWN_INVOICE_EXPIRY);
    store_invoice_expiries(&path, &map).unwrap();
    assert_eq!(load_invoice_expiries(&path).unwrap(), map);
    let provider = LdkProvider::from_node(node);
    *provider.invoice_expiries.lock().unwrap() = map;
    let much_later = invoice.created_at + 30 * 24 * 3600;
    assert_eq!(provider.purge_expired_pending_invoices(much_later).await.unwrap(), 0);
    assert_eq!(
        provider
            .get_payment_status(&invoice.payment_hash)
            .await
            .unwrap()
            .status,
        PaymentStatus::Pending
    );
}

#[test]
fn review_regression_legacy_orphan_expiry_guess_is_never_shortened() {
    let timestamp = 1_700_000_000u64;
    let legacy = timestamp.saturating_add(u64::from(u32::MAX));
    assert_eq!(
        super::migrate_service_invoice_expiry(Some(legacy), timestamp),
        legacy
    );
}

#[test]
fn missing_invoice_expiry_is_recorded_as_unknown() {
    let created = 1_700_000_000u64;
    assert_eq!(super::migrate_service_invoice_expiry(None, created), super::UNKNOWN_INVOICE_EXPIRY);
    assert_eq!(
        super::migrate_service_invoice_expiry(Some(u64::MAX), created),
        super::UNKNOWN_INVOICE_EXPIRY
    );
    assert_eq!(super::migrate_service_invoice_expiry(Some(created + 60), created), created + 60);
}

#[tokio::test]
async fn legacy_pending_invoices_without_stored_expiry_are_kept_and_new_invoices_still_work() {
    let dir = tempfile::tempdir().unwrap();
    let mut builder = ldk_node::Builder::new();
    builder.set_network(bitcoin::Network::Regtest);
    builder.set_entropy_seed_bytes([46; 64]);
    builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
    let node = Arc::new(builder.build().unwrap());
    let provider = LdkProvider::from_node(node.clone());
    let count = 33usize;
    for i in 0..count {
        provider
            .create_invoice(1_000, &format!("legacy pending {i}"), 3_600)
            .await
            .unwrap();
    }
    drop(provider);
    drop(node);
    let node = Arc::new(builder.build().unwrap());
    let map = reconcile_invoice_expiries(&node, std::collections::HashMap::new());
    assert_eq!(map.len(), count);
    assert!(map.values().all(|expiry| *expiry == super::UNKNOWN_INVOICE_EXPIRY));
    let provider = LdkProvider::from_node(node);
    *provider.invoice_expiries.lock().unwrap() = map;
    assert_eq!(provider.purge_expired_pending_invoices(u64::MAX - 1).await.unwrap(), 0);
    assert_eq!(provider.list_payments(100).await.unwrap().len(), count);
    provider
        .create_invoice(1_000, "after restart", 120)
        .await
        .unwrap();
}

#[tokio::test]
async fn invoice_restart_does_not_trust_truncated_numeric_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let mut builder = ldk_node::Builder::new();
    builder.set_network(bitcoin::Network::Regtest);
    builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
    let node = Arc::new(builder.build().unwrap());
    let provider = LdkProvider::from_node(node.clone());
    let invoice = provider
        .create_invoice(1000, "truncated timestamp", 120)
        .await
        .unwrap();
    let path = dir.path().join("expiry.tsv");
    std::fs::write(&path, format!("{} 1792", invoice.payment_hash)).unwrap();
    let map = reconcile_invoice_expiries(&node, load_invoice_expiries(&path).unwrap());
    *provider.invoice_expiries.lock().unwrap() = map;
    assert_eq!(
        provider
            .purge_expired_pending_invoices(invoice.created_at + 121)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        provider
            .get_payment_status(&invoice.payment_hash)
            .await
            .unwrap()
            .status,
        PaymentStatus::Pending
    );
}

#[tokio::test]
async fn review_regression_known_invoice_expiry_is_preserved_exactly() {
    let dir = tempfile::tempdir().unwrap();
    let mut builder = ldk_node::Builder::new();
    builder.set_network(bitcoin::Network::Regtest);
    builder.set_storage_dir_path(dir.path().to_str().unwrap().into());
    let node = Arc::new(builder.build().unwrap());
    let provider = LdkProvider::from_node(node.clone());
    let invoice = provider
        .create_invoice(1000, "short expiry", 30)
        .await
        .unwrap();
    let recorded =
        std::collections::HashMap::from([(invoice.payment_hash.clone(), invoice.created_at + 30)]);
    let map = reconcile_invoice_expiries(&node, recorded);
    assert_eq!(map[&invoice.payment_hash], invoice.created_at + 30);
    *provider.invoice_expiries.lock().unwrap() = map;
    assert_eq!(
        provider
            .purge_expired_pending_invoices(invoice.created_at + 29)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        provider
            .purge_expired_pending_invoices(invoice.created_at + 30)
            .await
            .unwrap(),
        1
    );
}

/// A loopback explorer whose genesis network can be swapped or taken down.
async fn switchable_explorer(
    network: Arc<std::sync::Mutex<Option<bitcoin::Network>>>,
) -> (String, tokio::task::JoinHandle<()>) {
    use axum::{http::StatusCode, routing::get, Router};
    let current = move || {
        network
            .lock()
            .unwrap()
            .map(bitcoin::blockdata::constants::genesis_block)
    };
    let header_of = current.clone();
    let app = Router::new()
        .route(
            "/block-height/0",
            get(move || async move {
                current()
                    .map(|block| block.block_hash().to_string())
                    .ok_or(StatusCode::BAD_GATEWAY)
            }),
        )
        .route(
            "/block/:hash/header",
            get(move || async move {
                header_of()
                    .map(|block| bitcoin::consensus::encode::serialize_hex(&block.header))
                    .ok_or(StatusCode::BAD_GATEWAY)
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (
        url,
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() }),
    )
}

async fn settle(watch: &Arc<NetworkWatch>) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while watch.running.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn running_node_rechecks_its_source_and_refuses_another_network() {
    let network = Arc::new(std::sync::Mutex::new(Some(bitcoin::Network::Signet)));
    let (url, server) = switchable_explorer(Arc::clone(&network)).await;
    let interval = Duration::from_millis(100);
    let watch = Arc::new(NetworkWatch::new(
        bitcoin::Network::Signet,
        SourceProbe::Esplora {
            urls: vec![url],
            primary: None,
            failover: None,
        },
        interval,
    ));
    let recheck = || async {
        tokio::time::sleep(interval + Duration::from_millis(20)).await;
        watch.poll();
        settle(&watch).await;
    };
    assert!(watch.poll());
    recheck().await;
    assert!(watch.poll() && !watch.refused());
    // The source now answers on mainnet: refused for good.
    *network.lock().unwrap() = Some(bitcoin::Network::Bitcoin);
    recheck().await;
    assert!(watch.refused());
    assert!(!watch.poll());
    *network.lock().unwrap() = Some(bitcoin::Network::Signet);
    recheck().await;
    assert!(!watch.poll(), "a refusal never clears");
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn running_node_is_not_ready_while_its_source_stays_unverified() {
    let network = Arc::new(std::sync::Mutex::new(None));
    let (url, server) = switchable_explorer(Arc::clone(&network)).await;
    let interval = Duration::from_millis(50);
    let watch = Arc::new(NetworkWatch::new(
        bitcoin::Network::Signet,
        SourceProbe::Esplora {
            urls: vec![url],
            primary: None,
            failover: None,
        },
        interval,
    ));
    assert!(watch.poll(), "verified at start");
    tokio::time::sleep(interval * 4).await;
    watch.poll();
    settle(&watch).await;
    assert!(!watch.poll(), "no answer for three intervals");
    assert!(!watch.refused());
    // It answers on the configured network again: ready again.
    *network.lock().unwrap() = Some(bitcoin::Network::Signet);
    tokio::time::sleep(interval).await;
    watch.poll();
    settle(&watch).await;
    assert!(watch.poll());
    server.abort();
}

/// Without credentials, the watch asks only the URL startup selected. The
/// unused configured endpoint is never asked, so its outages or changes do
/// not touch readiness.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn running_node_watches_only_the_selected_esplora_url() {
    use std::sync::atomic::AtomicUsize;
    let network = Arc::new(std::sync::Mutex::new(Some(bitcoin::Network::Signet)));
    let (selected, server) = switchable_explorer(Arc::clone(&network)).await;
    let unused_requests = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&unused_requests);
    let app = axum::Router::new().fallback(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        async { (axum::http::StatusCode::BAD_GATEWAY, "down") }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unused = format!("http://{}", listener.local_addr().unwrap());
    let unused_server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let install = EsploraInstall {
        transport: None,
        urls: vec![selected.clone(), unused.clone()],
        primary_in_use: false,
    };
    let source = esplora_watch_source(install, None, &selected, selected.clone()).unwrap();
    let interval = Duration::from_millis(100);
    let watch = Arc::new(NetworkWatch::new(
        bitcoin::Network::Signet,
        source,
        interval,
    ));
    for _ in 0..2 {
        tokio::time::sleep(interval + Duration::from_millis(20)).await;
        watch.poll();
        settle(&watch).await;
    }
    assert!(watch.poll(), "the selected URL answers");
    assert_eq!(
        unused_requests.load(Ordering::SeqCst),
        0,
        "unused URL never asked"
    );
    server.abort();
    unused_server.abort();
}

/// The watch finds a source on another network while the other one is fine.
/// Money stops for good, and LDK's workers, which go on, must not read from the
/// wrong one again. The same for either source.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn running_node_takes_a_source_on_another_network_out_of_use() {
    for wrong in [0, 1] {
        let networks =
            [0, 1].map(|_| Arc::new(std::sync::Mutex::new(Some(bitcoin::Network::Signet))));
        let (first, server_1) = switchable_explorer(Arc::clone(&networks[0])).await;
        let (second, server_2) = switchable_explorer(Arc::clone(&networks[1])).await;
        let failover = konsensus_chain::bearer::BearerFailover::without_credentials(
            &first,
            &second,
            [true, true],
        )
        .unwrap();
        let install = EsploraInstall {
            transport: Some(Arc::clone(&failover)),
            urls: vec![first.clone(), second],
            primary_in_use: false,
        };
        let interval = Duration::from_millis(50);
        let watch = Arc::new(NetworkWatch::new(
            bitcoin::Network::Signet,
            esplora_watch_source(install, None, &first, first.clone()).unwrap(),
            interval,
        ));
        let recheck = || async {
            tokio::time::sleep(interval + Duration::from_millis(20)).await;
            watch.poll();
            settle(&watch).await;
        };
        recheck().await;
        assert!(watch.poll() && failover.can_switch());
        *networks[wrong].lock().unwrap() = Some(bitcoin::Network::Bitcoin);
        recheck().await;
        assert!(!watch.poll());
        assert!(!failover.can_switch(), "the wrong one is out");
        *networks[wrong].lock().unwrap() = Some(bitcoin::Network::Signet);
        recheck().await;
        assert!(!watch.poll() && !failover.can_switch(), "for good");
        server_1.abort();
        server_2.abort();
    }
}

/// One Esplora endpoint answers slowly (within each request's bound) and the
/// other accepts connections and never replies. Together they take longer
/// than one check's bound, but the answer that came in is kept: the start
/// and the running watch both use the endpoint that answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_answer_is_kept_while_another_esplora_endpoint_is_silent() {
    use axum::{routing::get, Router};
    let block = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Signet);
    let hash = block.block_hash().to_string();
    let header = bitcoin::consensus::encode::serialize_hex(&block.header);
    // Below the four-second request bound; two of these, plus a silent
    // endpoint's four seconds, are more than ten seconds in all.
    let delay = Duration::from_millis(3_300);
    let app = Router::new()
        .route(
            "/block-height/0",
            get(move || async move {
                tokio::time::sleep(delay).await;
                hash
            }),
        )
        .route(
            "/block/:hash/header",
            get(move || async move {
                tokio::time::sleep(delay).await;
                header
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent = format!("http://{}", listener.local_addr().unwrap());
    let hold = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });

    let mut config = LdkConfig {
        tower: Default::default(),
        forward_to_private_channels: false,
        our_to_self_delay_blocks: None,
        max_onchain_fee_rate_sat_per_vb: None,
        lsps2_service: Default::default(),
        channel_peers: None,
        channel_capacity_limits: Default::default(),
        esplora_sync_intervals: Default::default(),
        logging: Default::default(),
        electrum: None,
        bitcoind: None,
        liquidity: Default::default(),
        storage_dir: PathBuf::from("/tmp/ldk_test"),
        scb_backup_dir: None,
        scb_rotation_count: 24,
        mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".to_string(),
        passphrase: None,
        network: "signet".to_string(),
        esplora_url: slow.clone(),
        esplora_url_fallback: Some(silent.clone()),
        credentials_file: None,
        rgs_url: None,
        lsp_node_id: None,
        lsp_address: None,
        lsp_token: None,
        listening_address: None,
    };
    let probe = SourceProbe::Esplora {
        urls: vec![slow.clone(), silent.clone()],
        primary: None,
        failover: None,
    };
    let (install, check) = tokio::join!(
        select_verified_esplora_urls(bitcoin::Network::Signet, &mut config, None),
        probe.check(bitcoin::Network::Signet),
    );
    let install = install.expect("the endpoint that answered is used");
    // The silent one stays configured and watched, but serves nothing yet.
    assert_eq!(install.urls, [slow.clone(), silent]);
    assert_eq!(config.esplora_url, slow);
    assert!(!install.transport.unwrap().can_switch());
    assert_eq!(check, konsensus_chain::NetworkCheck::Verified);
    server.abort();
    hold.abort();
}

#[test]
fn contact_hops_track_only_dispatched_hints_alongside_invoice_lifecycle() {
    use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
    use konsensus_core::{traits::lightning::RouteHop, types::NodeId};
    use ldk_node::lightning::{ln::channelmanager::PaymentId, routing::router::RouteHint};
    let key = |n| {
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[n; 32]).unwrap())
    };
    let contacts = crate::contact_hops::ContactHops::default();
    let invoices = crate::peer_route_hints::PeerRouteHints::default();
    let hop = RouteHop {
        src: key(2).to_string(),
        scid: 23,
        fee_base_msat: 10,
        fee_ppm: 1000,
        cltv_expiry_delta: 72,
        htlc_minimum_msat: None,
        htlc_maximum_msat: None,
    };
    contacts.learn(
        NodeId::from_bytes([3; 32]),
        Some(key(3)),
        std::slice::from_ref(&hop),
    );
    let build = || {
        contacts.hints_to(
            &key(3),
            &key(1),
            &[key(2)],
            1000,
            invoices.for_payee(&key(3)),
        )
    };
    let expected = build().hints;
    invoices.learn(key(3), &expected);
    let refused: Result<PaymentId, ()> = dispatch_keysend_with_fee_limit(
        1000,
        key(3),
        100,
        &invoices,
        Some((&contacts, key(1), &[key(2)])),
        |_, _, _, carried| {
            assert_eq!(carried, expected);
            Err(())
        },
    );
    assert!(refused.is_err());
    assert!(
        invoices.for_payee(&key(3)).is_empty(),
        "refusal forgets invoice hints while preserving contact hops"
    );
    contacts.settled(&[1; 32], true);
    assert_eq!(
        build().hints,
        expected,
        "refusal before dispatch preserves contact hops"
    );
    // Eight unrelated invoice hints fill the router's cap: built contact hops
    // do not make the dispatch and must never be blamed for its failure.
    let signed = crate::contact_hops::to_hint_hop(&key(3), &hop).unwrap();
    let many: Vec<_> = (50..58)
        .map(|scid| {
            let mut h = signed.clone();
            h.short_channel_id = scid;
            RouteHint(vec![h])
        })
        .collect();
    invoices.learn(key(3), &many);
    let built = build();
    assert!(built.carried.is_empty());
    dispatch_keysend_with_fee_limit(
        1000,
        key(3),
        100,
        &invoices,
        Some((&contacts, key(1), &[key(2)])),
        |_, _, _, carried| {
            assert_eq!(carried, many);
            Ok::<_, ()>(PaymentId([2; 32]))
        },
    )
    .unwrap();
    contacts.settled(&[2; 32], true);
    invoices.settled(&[2; 32], true);
    assert!(invoices.for_payee(&key(3)).is_empty());
    assert_eq!(
        build().hints,
        expected,
        "hops discarded by cap were not tracked"
    );
    // An invoice policy supersedes a contact copy, which is still carried by
    // the dispatch and is withdrawn even if the outcome arrives before return.
    invoices.learn(key(3), &[RouteHint(vec![signed])]);
    let built = build();
    assert!(!built.carried.is_empty());
    dispatch_keysend_with_fee_limit(
        1000,
        key(3),
        100,
        &invoices,
        Some((&contacts, key(1), &[key(2)])),
        |_, _, _, _| {
            contacts.settled(&[3; 32], true);
            invoices.settled(&[3; 32], true);
            Ok::<_, ()>(PaymentId([3; 32]))
        },
    )
    .unwrap();
    assert!(
        invoices.for_payee(&key(3)).is_empty(),
        "failure also forgets the carried invoice generation"
    );
    assert!(build().hints.is_empty());
    assert!(contacts
        .hints_to(&key(3), &key(1), &[key(2)], 1000, vec![])
        .hints
        .is_empty());
}

#[test]
fn invoice_and_contact_generations_settle_independently_for_carried_sharers() {
    use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
    use konsensus_core::{traits::lightning::RouteHop, types::NodeId};
    use ldk_node::lightning::{ln::channelmanager::PaymentId, routing::router::RouteHint};
    let key = |n| {
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[n; 32]).unwrap())
    };
    let hop = |src: u8, scid| RouteHop {
        src: key(src).to_string(),
        scid,
        fee_base_msat: 10,
        fee_ppm: 1000,
        cltv_expiry_delta: 72,
        htlc_minimum_msat: None,
        htlc_maximum_msat: None,
    };
    for (failed, early, refresh) in [
        (false, false, false),
        (false, true, false),
        (true, false, false),
        (true, true, false),
        (true, false, true),
        (true, true, true),
    ] {
        let contacts = crate::contact_hops::ContactHops::default();
        let invoices = crate::peer_route_hints::PeerRouteHints::default();
        for (dest, src, scid) in [(3, 2, 23), (4, 3, 34), (5, 2, 25)] {
            contacts.learn(
                NodeId::from_bytes([dest; 32]),
                Some(key(dest)),
                &[hop(src, scid)],
            );
        }
        let mut signed = crate::contact_hops::to_hint_hop(&key(4), &hop(3, 34)).unwrap();
        signed.fees.base_msat = 20;
        let invoice = vec![RouteHint(vec![signed])];
        invoices.learn(key(4), &invoice);
        dispatch_keysend_with_fee_limit(
            1000,
            key(4),
            100,
            &invoices,
            Some((&contacts, key(1), &[key(2)])),
            |_, _, _, hints| {
                assert_eq!(hints.len(), 2);
                assert_eq!(hints[1].0[0].short_channel_id, 23);
                assert_eq!(hints[1].0[1].short_channel_id, 34);
                assert_eq!(hints[1].0[1].fees.base_msat, 20, "invoice policy wins");
                if early {
                    invoices.settled(&[7; 32], failed);
                    contacts.settled(&[7; 32], failed);
                }
                if refresh {
                    // An identical invoice refresh is a new invoice generation;
                    // an identical contact refresh keeps its generation, so the
                    // failure below still cools it.
                    invoices.learn(key(4), &invoice);
                    contacts.learn(NodeId::from_bytes([4; 32]), Some(key(4)), &[hop(3, 34)]);
                }
                Ok::<_, ()>(PaymentId([7; 32]))
            },
        )
        .unwrap();
        if !early {
            invoices.settled(&[7; 32], failed);
            contacts.settled(&[7; 32], failed);
        }
        assert_eq!(invoices.for_payee(&key(4)).is_empty(), failed && !refresh);
        assert_eq!(invoices.pending_len(), 0);
        let direct = |dest, src| contacts.hints_to(&key(dest), &key(1), &[key(src)], 1000, vec![]);
        // Cooldowns are per payee: the failed payment went to 4, so the
        // carried upstream share 2->3 cools toward 4 only.
        assert_eq!(
            direct(4, 2).hints.is_empty(),
            failed,
            "carried upstream sharer, toward the failed payee"
        );
        assert_eq!(
            direct(3, 2).hints.len(),
            1,
            "carried upstream sharer, toward another payee"
        );
        // The payee's own share ended a hint that also carried 2->3: the
        // contact in between is blamed, the payee's channels stay offered.
        assert_eq!(direct(4, 3).hints.len(), 1, "payee sharer");
        assert_eq!(direct(5, 2).hints.len(), 1, "uncarried sharer survives");
    }
}

#[test]
fn route_hop_share_only_describes_usable_private_inbound_channels() {
    let mut channel = test_channel_details();
    channel.is_usable = true;
    channel.short_channel_id = Some(42);
    channel.inbound_scid_alias = Some(99);
    channel.counterparty_forwarding_info_fee_base_msat = Some(10);
    channel.counterparty_forwarding_info_fee_proportional_millionths = Some(1000);
    channel.counterparty_forwarding_info_cltv_expiry_delta = Some(144);
    channel.inbound_htlc_minimum_msat = 12;
    channel.inbound_htlc_maximum_msat = Some(50000);
    channel.inbound_capacity_msat = 1_000;
    let got = inbound_route_hops(&[channel.clone()]);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].scid, 99, "use the peer's inbound alias");
    assert_eq!(got[0].htlc_minimum_msat, Some(12));
    assert_eq!(got[0].htlc_maximum_msat, Some(50000));
    assert_eq!(got[0].cltv_expiry_delta, 144);
    for variant in 0..6 {
        let mut bad = channel.clone();
        match variant {
            0 => bad.is_usable = false,
            1 => bad.is_channel_ready = false,
            2 => bad.is_announced = true,
            3 => bad.counterparty_forwarding_info_fee_base_msat = None,
            4 => bad.inbound_capacity_msat = 999,
            _ => bad.counterparty_forwarding_info_cltv_expiry_delta = Some(145),
        }
        assert!(inbound_route_hops(&[bad]).is_empty());
    }
}

#[test]
fn route_hop_share_keeps_the_largest_inbound_channels_under_the_cap() {
    let mut base = test_channel_details();
    base.is_usable = true;
    base.counterparty_forwarding_info_fee_base_msat = Some(10);
    base.counterparty_forwarding_info_fee_proportional_millionths = Some(1000);
    base.counterparty_forwarding_info_cltv_expiry_delta = Some(72);
    let cap = crate::contact_hops::MAX_HOPS_PER_CONTACT as u64;
    // scid i has inbound capacity i * 1000 msat; scid 0 cannot take 1 sat.
    let channels: Vec<_> = (0..cap + 8)
        .map(|i| {
            let mut c = base.clone();
            c.short_channel_id = Some(i + 1);
            c.inbound_scid_alias = None;
            c.inbound_capacity_msat = i * 1_000;
            c
        })
        .collect();
    let got = inbound_route_hops(&channels);
    assert_eq!(got.len() as u64, cap);
    let scids: Vec<u64> = got.iter().map(|h| h.scid).collect();
    let want: Vec<u64> = (9..=cap + 8).collect();
    assert_eq!(scids, want, "the largest inbound channels, in channel order");
    // A payment that only reorders the kept channels' inbound room leaves the
    // shared list unchanged, so nothing is re-shared.
    let mut swapped = channels.clone();
    let (hi, lo) = (swapped.len() - 1, swapped.len() - 2);
    let (a, b) = (swapped[hi].inbound_capacity_msat, swapped[lo].inbound_capacity_msat);
    swapped[hi].inbound_capacity_msat = b;
    swapped[lo].inbound_capacity_msat = a;
    assert_eq!(inbound_route_hops(&swapped), got);
}

#[test]
fn saturated_tracking_never_dispatches_untracked_contact_hops() {
    use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
    use konsensus_core::{traits::lightning::RouteHop, types::NodeId};
    use ldk_node::lightning::ln::channelmanager::PaymentId;
    let key = |n| {
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[n; 32]).unwrap())
    };
    let contacts = crate::contact_hops::ContactHops::default();
    let invoices = crate::peer_route_hints::PeerRouteHints::default();
    contacts.learn(
        NodeId::from_bytes([3; 32]),
        Some(key(3)),
        &[RouteHop {
            src: key(2).to_string(),
            scid: 23,
            fee_base_msat: 10,
            fee_ppm: 1000,
            cltv_expiry_delta: 72,
            htlc_minimum_msat: None,
            htlc_maximum_msat: None,
        }],
    );
    let build = || contacts.hints_to(&key(3), &key(1), &[key(2)], 1000, vec![]);
    for i in 0u32..1025 {
        let mut hash = [0; 32];
        hash[..4].copy_from_slice(&i.to_be_bytes());
        dispatch_keysend_with_fee_limit(
            1000,
            key(3),
            100,
            &invoices,
            Some((&contacts, key(1), &[key(2)])),
            |_, _, _, hints| {
                assert_eq!(
                    hints.is_empty(),
                    i == 1024,
                    "only tracked contact hints may dispatch"
                );
                Ok::<_, ()>(PaymentId(hash))
            },
        )
        .unwrap();
    }
    // Contact tracking saturation must not disable invoice failure tracking.
    let invoice = build().hints;
    invoices.learn(key(3), &invoice);
    dispatch_keysend_with_fee_limit(
        1000,
        key(3),
        100,
        &invoices,
        Some((&contacts, key(1), &[key(2)])),
        |_, _, _, hints| {
            assert_eq!(hints, invoice);
            Ok::<_, ()>(PaymentId([255; 32]))
        },
    )
    .unwrap();
    contacts.settled(&[255; 32], true);
    invoices.settled(&[255; 32], true);
    assert!(invoices.for_payee(&key(3)).is_empty());
    assert_eq!(
        build().hints,
        invoice,
        "no contact hops were carried at capacity"
    );
    contacts.settled(&[0; 32], true);
    assert!(
        build().hints.is_empty(),
        "every admitted hinted send retains failure tracking"
    );
}

/// First contact over three private hops: A pays D's invoice, A–B is the only
/// channel A's router knows, B–C is private and only C's proven share names
/// it, C–D is private and D's invoice signs it. Before chaining, the parameters
/// handed to LDK hold D's hint alone and no route exists.
mod bolt11_contact_hops {
    use super::*;
    use bitcoin::constants::ChainHash;
    use bitcoin::hashes::{sha256, Hash};
    use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
    use bitcoin::Network;
    use konsensus_core::{traits::lightning::RouteHop, types::NodeId};
    use ldk_node::payment::Bolt11Payment;
    use lightning::ln::channelmanager::PaymentId;
    use lightning::ln::msgs::UnsignedChannelUpdate;
    use lightning::routing::gossip::{NetworkGraph, NodeId as GraphNode};
    use lightning::routing::router::{
        find_route, Payee, RouteHint, RouteHintHop, RouteParameters, RouteParametersConfig,
    };
    use lightning::routing::scoring::FixedPenaltyScorer;
    use lightning::types::features::ChannelFeatures;
    use lightning::types::routing::RoutingFees;
    use lightning::util::test_utils::TestLogger;
    use lightning_invoice::{Bolt11Invoice, Currency, InvoiceBuilder, PaymentSecret};
    use std::sync::Arc;

    const AMOUNT: u64 = 50_000;

    fn secret(n: u8) -> SecretKey {
        SecretKey::from_slice(&[n; 32]).unwrap()
    }
    fn key(n: u8) -> PublicKey {
        PublicKey::from_secret_key(&Secp256k1::new(), &secret(n))
    }
    // A=1, B=2, C=3, D=4, E=5 (a stranger).
    fn invoice_from(payee: u8, final_cltv: u64) -> Bolt11Invoice {
        let secp = Secp256k1::new();
        InvoiceBuilder::new(Currency::Regtest)
            .description("first contact".into())
            .payment_hash(sha256::Hash::hash(&[payee; 32]))
            .payment_secret(PaymentSecret([9; 32]))
            .current_timestamp()
            .min_final_cltv_expiry_delta(final_cltv)
            .amount_milli_satoshis(AMOUNT)
            .private_route(RouteHint(vec![RouteHintHop {
                src_node_id: key(3),
                short_channel_id: 34,
                fees: RoutingFees { base_msat: 1000, proportional_millionths: 0 },
                cltv_expiry_delta: 40,
                htlc_minimum_msat: None,
                htlc_maximum_msat: None,
            }]))
            .build_signed(|h| secp.sign_ecdsa_recoverable(h, &secret(payee)))
            .unwrap()
    }
    /// The proven shares: C's private channel from B, D's from C.
    fn contacts() -> crate::contact_hops::ContactHops {
        let contacts = crate::contact_hops::ContactHops::default();
        for (contact, src, scid) in [(3, 2, 23), (4, 3, 34)] {
            contacts.learn(
                NodeId::from_bytes([contact; 32]),
                Some(key(contact)),
                &[RouteHop {
                    src: key(src).to_string(),
                    scid,
                    fee_base_msat: 1000,
                    fee_ppm: 0,
                    cltv_expiry_delta: 40,
                    htlc_minimum_msat: None,
                    htlc_maximum_msat: None,
                }],
            );
        }
        contacts
    }
    /// A's graph: only the public A–B channel.
    fn graph() -> NetworkGraph<Arc<TestLogger>> {
        let graph = NetworkGraph::new(Network::Regtest, Arc::new(TestLogger::new()));
        let (a, b) = (GraphNode::from_pubkey(&key(1)), GraphNode::from_pubkey(&key(2)));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        graph
            .add_channel_from_partial_announcement(12, Some(1_000_000), now, ChannelFeatures::empty(), a.min(b), a.max(b))
            .unwrap();
        for direction in [0, 1] {
            graph
                .update_channel_unsigned(&UnsignedChannelUpdate {
                    chain_hash: ChainHash::using_genesis_block(Network::Regtest),
                    short_channel_id: 12,
                    timestamp: now as u32,
                    message_flags: 1,
                    channel_flags: direction,
                    cltv_expiry_delta: 40,
                    htlc_minimum_msat: 1,
                    htlc_maximum_msat: 1_000_000_000,
                    fee_base_msat: 1000,
                    fee_proportional_millionths: 0,
                    excess_data: Vec::new(),
                })
                .unwrap();
        }
        graph
    }
    fn route(graph: &NetworkGraph<Arc<TestLogger>>, params: &RouteParameters) -> Result<u64, String> {
        find_route(
            &key(1),
            params,
            graph,
            None,
            Arc::new(TestLogger::new()),
            &FixedPenaltyScorer::with_penalty(0),
            &(),
            &[7; 32],
        )
        .map(|route| route.get_total_fees())
        .map_err(|e| e.to_string())
    }
    /// The extra hints the contact dispatch hands LDK, or None when it uses
    /// the plain invoice send.
    fn dispatched(
        invoice: &Bolt11Invoice,
        max_fee: u64,
        contacts: &crate::contact_hops::ContactHops,
        paying_contact: bool,
    ) -> Option<(Option<RouteParametersConfig>, Vec<RouteHint>)> {
        let peers = [key(2)];
        let mut seen = None;
        let sent: Result<PaymentId, ()> = dispatch_contact_invoice_with_fee_limit(
            invoice,
            max_fee,
            paying_contact.then(|| (contacts, key(1), &peers[..])),
            |_| false,
            |_, route, extra| {
                seen = Some((route, extra));
                Ok(PaymentId([1; 32]))
            },
            |_, _| Ok(PaymentId([1; 32])),
        );
        assert!(sent.is_ok());
        seen
    }
    /// (hints, payee, final CLTV delta, features) of clear-payee parameters.
    fn payee(
        params: &RouteParameters,
    ) -> (Vec<RouteHint>, PublicKey, u32, Option<lightning::types::features::Bolt11InvoiceFeatures>) {
        match &params.payment_params.payee {
            Payee::Clear { route_hints, node_id, features, final_cltv_expiry_delta } => {
                (route_hints.clone(), *node_id, *final_cltv_expiry_delta, features.clone())
            }
            Payee::Blinded { .. } => panic!("a bolt11 payee is clear"),
        }
    }
    fn params(invoice: &Bolt11Invoice, route: Option<RouteParametersConfig>, extra: Vec<RouteHint>) -> RouteParameters {
        Bolt11Payment::route_params_with_extra_hints(invoice, route.unwrap(), extra).unwrap()
    }

    #[test]
    fn bolt11_chains_contact_hops() {
        let invoice = invoice_from(4, 18);
        let graph = graph();
        let max_fee = 10_000;
        // Without chaining: the invoice's own parameters find no route.
        let own = params(&invoice, Some(routing_fee_parameters(max_fee)), Vec::new());
        assert_eq!(payee(&own).0, invoice.route_hints());
        assert!(route(&graph, &own).is_err(), "the invoice alone reaches D");
        // With chaining: D's signed hint stays, C's share is appended, A pays
        // D over A–B–C–D within the same ceiling.
        let contacts = contacts();
        let (route_cfg, extra) = dispatched(&invoice, max_fee, &contacts, true).expect("hinted send");
        assert_eq!(route_cfg.unwrap().max_total_routing_fee_msat, Some(max_fee));
        assert!(!extra.is_empty());
        assert!(extra.iter().all(|hint| !invoice.route_hints().contains(hint)));
        let chained = params(&invoice, route_cfg, extra.clone());
        let hints = payee(&chained).0;
        assert_eq!(&hints[..1], &invoice.route_hints()[..], "invoice hints first and unchanged");
        assert_eq!(&hints[1..], &extra[..]);
        assert_eq!(chained.final_value_msat, AMOUNT);
        assert_eq!(chained.max_total_routing_fee_msat, Some(max_fee));
        assert_eq!(route(&graph, &chained), Ok(2000), "A–B–C–D: B and C each charge 1000");
    }

    /// A stranger's invoice: payee `payee`, with an optional signed hint from
    /// `hint_src` into it at `hint_fee` base msat.
    fn stranger_invoice(payee: u8, hint: Option<(u8, u64, u32)>) -> Bolt11Invoice {
        let secp = Secp256k1::new();
        let builder = InvoiceBuilder::new(Currency::Regtest)
            .description("first contact".into())
            .payment_hash(sha256::Hash::hash(&[payee; 32]))
            .payment_secret(PaymentSecret([9; 32]))
            .current_timestamp()
            .min_final_cltv_expiry_delta(18)
            .amount_milli_satoshis(AMOUNT);
        let builder = match hint {
            Some((src, scid, fee)) => builder.private_route(RouteHint(vec![RouteHintHop {
                src_node_id: key(src),
                short_channel_id: scid,
                fees: RoutingFees { base_msat: fee, proportional_millionths: 0 },
                cltv_expiry_delta: 40,
                htlc_minimum_msat: None,
                htlc_maximum_msat: None,
            }])),
            None => builder,
        };
        builder.build_signed(|h| secp.sign_ecdsa_recoverable(h, &secret(payee))).unwrap()
    }
    /// Only C's share (B->C): the payee D is no contact of ours.
    fn c_share_only(extra: &[(u8, u64)]) -> crate::contact_hops::ContactHops {
        let contacts = crate::contact_hops::ContactHops::default();
        let mut hops: Vec<RouteHop> = [(2u8, 23u64)]
            .iter()
            .chain(extra)
            .map(|&(src, scid)| RouteHop {
                src: key(src).to_string(),
                scid,
                fee_base_msat: 1000,
                fee_ppm: 0,
                cltv_expiry_delta: 40,
                htlc_minimum_msat: None,
                htlc_maximum_msat: None,
            })
            .collect();
        hops.reverse();
        contacts.learn(NodeId::from_bytes([3; 32]), Some(key(3)), &hops);
        contacts
    }
    /// What an anchored (unbound payee) dispatch hands LDK: Some((route
    /// config, extra hints)) for a hinted send, None for the plain send.
    fn anchored_dispatch(
        invoice: &Bolt11Invoice,
        max_fee: u64,
        contacts: &crate::contact_hops::ContactHops,
    ) -> Option<(Option<RouteParametersConfig>, Vec<RouteHint>)> {
        let peers = [key(2)];
        let mut seen = None;
        let sent: Result<PaymentId, ()> = dispatch_hinted_invoice_with_fee_limit(
            invoice,
            max_fee,
            Some((contacts, key(1), &peers[..])),
            true,
            |_| false,
            |_, route, extra| {
                seen = Some((route, extra));
                Ok(PaymentId([1; 32]))
            },
            |_, _| Ok(PaymentId([2; 32])),
        );
        assert!(sent.is_ok());
        seen
    }

    #[test]
    fn bolt11_stranger_invoice_without_a_hint_into_the_graph_is_not_routed_over_contact_hops() {
        let graph = graph();
        let contacts = c_share_only(&[]);
        // An unrelated payee, no hint: no free search toward its key.
        let invoice = stranger_invoice(9, None);
        assert!(anchored_dispatch(&invoice, 10_000, &contacts).is_none(), "plain send only");
        let own = params(&invoice, Some(routing_fee_parameters(10_000)), Vec::new());
        assert!(route(&graph, &own).is_err(), "and the plain invoice has no route");
        // D's own key, no hint: still nothing toward it.
        let invoice = stranger_invoice(4, None);
        assert!(anchored_dispatch(&invoice, 10_000, &contacts).is_none());
    }

    #[test]
    fn bolt11_stranger_invoice_with_a_hint_from_a_sharer_is_paid_over_that_share() {
        let graph = graph();
        let contacts = c_share_only(&[]);
        // D is a stranger: its invoice's signed C->D hint, C's share B->C.
        let invoice = stranger_invoice(4, Some((3, 34, 1000)));
        let (route_cfg, extra) = anchored_dispatch(&invoice, 10_000, &contacts).expect("hinted send");
        assert_eq!(route_cfg.unwrap().max_total_routing_fee_msat, Some(10_000));
        assert_eq!(
            extra.iter().map(|h| h.0.iter().map(|hop| hop.short_channel_id).collect::<Vec<_>>()).collect::<Vec<_>>(),
            vec![vec![23, 34]],
            "C's share, then D's signed hint",
        );
        let chained = params(&invoice, route_cfg, extra);
        assert_eq!(chained.final_value_msat, AMOUNT);
        assert_eq!(route(&graph, &chained), Ok(2000), "A-B-C-D within the ceiling");
    }

    #[test]
    fn bolt11_stranger_hint_from_a_node_inside_a_share_is_not_anchored() {
        // Node 5 forwards inside C's share (5->C) but is no sharer: a hint the
        // stranger starts there gets no contact hops.
        let contacts = c_share_only(&[(5, 53)]);
        let invoice = stranger_invoice(9, Some((5, 59, 1000)));
        assert!(anchored_dispatch(&invoice, 10_000, &contacts).is_none(), "plain send only");
        // And the plain invoice alone has no route: not dispatched.
        let own = params(&invoice, Some(routing_fee_parameters(10_000)), Vec::new());
        assert!(route(&graph(), &own).is_err());
    }

    #[test]
    fn bolt11_stranger_hint_fee_above_the_ceiling_is_refused_before_anything_is_paid() {
        let graph = graph();
        let contacts = c_share_only(&[]);
        // The stranger sets its hint's fee: 50_000 msat over C->D.
        let invoice = stranger_invoice(4, Some((3, 34, 50_000)));
        let (route_cfg, extra) = anchored_dispatch(&invoice, 10_000, &contacts).expect("hinted send");
        assert_eq!(route_cfg.unwrap().max_total_routing_fee_msat, Some(10_000));
        assert!(
            route(&graph, &params(&invoice, route_cfg, extra.clone())).is_err(),
            "the ceiling bounds the whole route, the payee-set hint fee included"
        );
        // At a ceiling that covers it, the same route is found.
        assert_eq!(
            route(&graph, &params(&invoice, Some(routing_fee_parameters(51_000)), extra)),
            Ok(51_000)
        );
    }

    #[test]
    fn bolt11_chained_route_above_the_fee_cap_is_refused() {
        let invoice = invoice_from(4, 18);
        let graph = graph();
        let contacts = contacts();
        // The chained route costs 2000 msat: one msat less is refused before
        // anything is sent, by the same ceiling the plain path uses.
        let (route_cfg, extra) = dispatched(&invoice, 1999, &contacts, true).expect("hinted send");
        assert_eq!(route_cfg.unwrap().max_total_routing_fee_msat, Some(1999));
        assert!(route(&graph, &params(&invoice, route_cfg, extra)).is_err());
        let (route_cfg, extra) = dispatched(&invoice, 2000, &contacts, true).expect("hinted send");
        assert_eq!(route(&graph, &params(&invoice, route_cfg, extra)), Ok(2000));
        // A refusal before dispatch falls back once to the invoice's own
        // hints, which also cannot route: nothing is sent and no share is
        // tracked against a payment.
        let mut plain = 0;
        let refused: Result<PaymentId, &str> = dispatch_contact_invoice_with_fee_limit(
            &invoice,
            1999,
            Some((&contacts, key(1), &[key(2)])),
            |e| *e == "route not found",
            |_, _, _| Err("route not found"),
            |_, route| {
                plain += 1;
                assert_eq!(route.unwrap().max_total_routing_fee_msat, Some(1999));
                Err("route not found")
            },
        );
        assert_eq!(refused, Err("route not found"));
        assert_eq!(plain, 1, "one retry with the invoice's own hints");
    }

    #[test]
    fn bolt11_hinted_send_failure_after_dispatch_is_not_retried() {
        let invoice = invoice_from(4, 18);
        let contacts = contacts();
        let sent: Result<PaymentId, &str> = dispatch_contact_invoice_with_fee_limit(
            &invoice,
            10_000,
            Some((&contacts, key(1), &[key(2)])),
            |e| *e == "route not found",
            |_, _, _| Err("duplicate"),
            |_, _| panic!("a non-refusal error must not be paid again"),
        );
        assert_eq!(sent, Err("duplicate"));
    }

    #[test]
    fn bolt11_keeps_the_invoice_final_cltv_and_expiry() {
        let invoice = invoice_from(4, 80);
        let contacts = contacts();
        let (route_cfg, extra) = dispatched(&invoice, 10_000, &contacts, true).expect("hinted send");
        let chained = params(&invoice, route_cfg, extra);
        let plain = params(&invoice, Some(routing_fee_parameters(10_000)), Vec::new());
        let (_, node, final_cltv, features) = payee(&chained);
        let (_, plain_node, plain_cltv, plain_features) = payee(&plain);
        assert_eq!((node, final_cltv), (key(4), 80));
        assert_eq!((plain_node, plain_cltv), (key(4), 80));
        assert_eq!(features, plain_features, "the invoice's MPP features");
        assert_eq!(chained.payment_params.expiry_time, plain.payment_params.expiry_time);
        assert!(chained.payment_params.expiry_time.is_some());
        assert_eq!(chained.payment_params.max_total_cltv_expiry_delta, plain.payment_params.max_total_cltv_expiry_delta);
        let graph = graph();
        let route = find_route(
            &key(1),
            &chained,
            &graph,
            None,
            Arc::new(TestLogger::new()),
            &FixedPenaltyScorer::with_penalty(0),
            &(),
            &[7; 32],
        )
        .unwrap();
        let last = route.paths[0].hops.last().unwrap();
        assert_eq!(last.pubkey, key(4));
        // LDK may add a shadow offset on top, never less than the invoice's.
        assert!(last.cltv_expiry_delta >= 80, "D's final CLTV is the invoice's");
    }

    #[test]
    fn bolt11_adds_no_contact_hops_unless_paying_that_contact() {
        let contacts = contacts();
        // Not the contact being paid (a pasted, wallet, LSP or hub invoice):
        // the plain send, with no shares.
        assert!(dispatched(&invoice_from(4, 18), 10_000, &contacts, false).is_none());
        // The payee check the provider applies before passing contacts.
        let invoice = invoice_from(4, 18);
        assert!(invoice_is_from(&invoice, &key(4).to_string()));
        assert!(!invoice_is_from(&invoice, &key(5).to_string()));
        assert!(!invoice_is_from(&invoice, "not a key"));
    }
}
