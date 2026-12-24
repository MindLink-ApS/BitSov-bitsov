use super::*;

#[test]
fn deserialize_minimal_config() {
    let toml = r#"
[identity]
mnemonic_file = "/var/konsensus/mnemonic.txt"

[network]
listen_addr = "0.0.0.0:9735"

[lightning]
backend = "lnbits"
api_url = "http://localhost:5000"
admin_key = "test-key"

[chain]
backend = "esplora"

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert!(config.tower.clients.is_empty());
    assert_eq!(config.disk_free_floor_bytes, 2147483648);
    assert_eq!(config.logging.max_file_size_bytes.get(), 10 * 1024 * 1024);
    assert_eq!(config.logging.max_files.get(), 5);
    let override_config: NodeConfig =
        toml::from_str(&format!("disk_free_floor_bytes = 4096\n{toml}")).unwrap();
    assert_eq!(override_config.disk_free_floor_bytes, 4096);
    assert_eq!(
        config.identity.mnemonic_file,
        PathBuf::from("/var/konsensus/mnemonic.txt")
    );
    assert_eq!(config.network.tier, SovereigntyTier::T1);
    assert_eq!(config.pricing.chat_msat, 10);
    assert_eq!(config.api.listen_addr.port(), 3141);
    assert!(matches!(
        config.storage,
        StorageConfig::Sqlite {
            encrypted: true,
            ..
        }
    ));
    // M1a: omitting `admission_mode` parses (deny_unknown_fields + #[serde(default)])
    // and resolves to the closed-mesh default — existing live-mesh configs keep
    // parsing and stay closed (fail-closed, off-by-default).
    assert_eq!(
        config.admission_mode,
        konsensus_message::ReachabilityMode::Whitelist,
        "omitted admission_mode must default to Whitelist (closed mesh)"
    );
    // R1-a OFF-BY-DEFAULT: omitting [onboarding_subsidy] must parse and yield a
    // fully fail-closed, disabled subsidy so existing configs spend nothing.
    assert!(
        !config.onboarding_subsidy.enabled,
        "omitted onboarding_subsidy must be disabled (off-by-default)"
    );
    // T2R8 OFF-BY-DEFAULT: ordinary nodes must not advertise relay capability
    // unless the operator explicitly opts in with [relay] enabled=true.
    assert!(
        !config.relay.enabled,
        "omitted relay config must be disabled (off-by-default)"
    );
    assert!(config.remote_access.listen_addr.is_none());
}

#[test]
fn remote_access_requires_loopback_api_but_allows_auto_endpoints() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.remote_access.listen_addr = Some("0.0.0.0:18443".parse().unwrap());
    config
        .validate()
        .expect("automatic endpoints need no configured override");

    config.remote_access.advertised_endpoint = Some("node.example:18443".into());
    config.api.listen_addr = "0.0.0.0:18080".parse().unwrap();
    let error = config.validate().unwrap_err().to_string();
    assert!(error.contains("must be loopback"), "{error}");

    // The non-loopback opt-in does not waive the remote-access loopback rule.
    config.api.allow_non_loopback_bind = true;
    let error = config.validate().unwrap_err().to_string();
    assert!(error.contains("must be loopback"), "{error}");
    assert!(
        error.contains("plaintext HTTP"),
        "opt-in must not replace the remote-access refusal: {error}"
    );
}

fn api_bind_config(listen_addr: &str, opt_in: Option<bool>) -> NodeConfig {
    let flag = match opt_in {
        Some(true) => "allow_non_loopback_bind = true\n",
        Some(false) => "allow_non_loopback_bind = false\n",
        None => "",
    };
    let toml = format!(
        r#"
[identity]
mnemonic_file = "/dev/null"

[network]
listen_addr = "0.0.0.0:9736"

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"

[api]
listen_addr = "{listen_addr}"
{flag}"#
    );
    toml::from_str(&toml).unwrap_or_else(|error| panic!("parse {listen_addr}: {error}"))
}

fn assert_api_bind_rejected(listen_addr: &str) {
    for opt_in in [None, Some(false)] {
        let config = api_bind_config(listen_addr, opt_in);
        assert!(
            !config.api.allow_non_loopback_bind,
            "{listen_addr} opt_in={opt_in:?} must stay opted out"
        );
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("must be loopback")
                && error.contains("allow_non_loopback_bind = true")
                && error.contains("[api]"),
            "{listen_addr} opt_in={opt_in:?}: {error}"
        );
    }
}

#[test]
fn validate_rejects_unspecified_ipv4_api_bind_without_opt_in() {
    assert_api_bind_rejected("0.0.0.0:3141");
}

#[test]
fn validate_rejects_lan_api_bind_without_opt_in() {
    assert_api_bind_rejected("192.168.1.20:3141");
}

#[test]
fn validate_rejects_unspecified_ipv6_api_bind_without_opt_in() {
    assert_api_bind_rejected("[::]:3141");
}

#[test]
fn validate_accepts_non_loopback_api_bind_with_opt_in() {
    for listen_addr in ["0.0.0.0:3141", "192.168.1.20:3141", "[::]:3141"] {
        let config = api_bind_config(listen_addr, Some(true));
        assert!(config.api.allow_non_loopback_bind);
        config
            .validate()
            .unwrap_or_else(|error| panic!("{listen_addr} with opt-in must validate: {error}"));
    }
}

#[test]
fn validate_accepts_default_loopback_api_bind() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    assert_eq!(
        config.api.listen_addr,
        "127.0.0.1:3141".parse().unwrap(),
        "the owner API default stays loopback"
    );
    assert!(!config.api.allow_non_loopback_bind);
    config
        .validate()
        .expect("default loopback API must validate without the opt-in");

    // Remote access already requires loopback and must not need the new flag.
    config.remote_access.listen_addr = Some("127.0.0.1:18443".parse().unwrap());
    config
        .validate()
        .expect("remote access on a loopback API needs no extra flag");

    let ipv6_loopback = api_bind_config("[::1]:3141", None);
    assert!(!ipv6_loopback.api.allow_non_loopback_bind);
    ipv6_loopback
        .validate()
        .expect("IPv6 loopback must validate without the opt-in");
}

#[test]
fn init_output_validates_with_loopback_api() {
    let dir = tempfile::tempdir().unwrap();
    let mnemonic_path = dir.path().join("mnemonic.txt");
    std::fs::write(&mnemonic_path, "test-mnemonic").unwrap();

    for tier in [NodeTier::Cloud, NodeTier::Light, NodeTier::Full] {
        let config = NodeConfig::default_for_tier(tier, mnemonic_path.clone(), dir.path());
        assert!(
            config.api.listen_addr.ip().is_loopback(),
            "{tier:?} init must keep the API on loopback"
        );
        assert!(!config.api.allow_non_loopback_bind);

        let path = dir.path().join(format!("{tier:?}.toml"));
        config.save(&path).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            raw.contains("allow_non_loopback_bind = false"),
            "{tier:?} init output must document the default opt-in: {raw}"
        );
        let loaded = NodeConfig::load(&path)
            .unwrap_or_else(|error| panic!("{tier:?} init output must validate: {error}"));
        assert!(loaded.api.listen_addr.ip().is_loopback());
        assert!(!loaded.api.allow_non_loopback_bind);
    }
}

#[test]
fn network_tier_must_match_node_tier() {
    for tier in [NodeTier::Cloud, NodeTier::Light, NodeTier::Full] {
        let mut config =
            NodeConfig::default_for_tier(tier, PathBuf::from("/dev/null"), Path::new("/tmp"));
        config
            .validate()
            .unwrap_or_else(|error| panic!("fresh {tier} config should validate: {error}"));

        config.network.tier = match tier.to_sovereignty_tier() {
            SovereigntyTier::T1 => SovereigntyTier::T2,
            _ => SovereigntyTier::T1,
        };
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("[network].tier") && error.contains(&format!("tier = \"{tier}\"")),
            "{tier}: {error}"
        );
    }
}

#[test]
fn mismatched_tier_fixture_is_rejected() {
    let fixture = r#"
tier = "full"

[identity]
mnemonic_file = "/dev/null"

[network]
listen_addr = "0.0.0.0:9736"
tier = "T1"

[lightning]
backend = "lnbits"
api_url = "http://localhost:5000"
admin_key = "test-key"

[chain]
backend = "esplora"

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(fixture).unwrap();
    let error = config.validate().unwrap_err().to_string();
    assert!(
        error.contains("disagrees") && error.contains("set [network].tier = \"T2\""),
        "{error}"
    );

    // An omitted [network].tier defaults to T1, which a full node contradicts.
    let config: NodeConfig = toml::from_str(&fixture.replace("tier = \"T1\"\n", "")).unwrap();
    let error = config.validate().unwrap_err().to_string();
    assert!(error.contains("disagrees"), "{error}");
}

#[test]
fn hosted_by_is_bounded_trimmed_and_printable() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    for label in [
        None,
        Some("Alice's Pi".to_string()),
        Some("Øresund-boks 🟠".to_string()),
        Some("𝔅".repeat(64)),
    ] {
        config.node.hosted_by = label.clone();
        config
            .validate()
            .unwrap_or_else(|error| panic!("{label:?} should be accepted: {error}"));
    }
    for (label, reason) in [
        ("", "empty"),
        ("   ", "empty"),
        (" Pi", "whitespace"),
        ("Pi\n", "whitespace"),
        ("Alice\u{7}Pi", "printable"),
        ("Alice\u{1b}[31mPi", "printable"),
        ("Pi\u{202E}kcab", "printable"),
        ("Pi\u{200B}", "printable"),
        ("Pi\u{2066}x\u{2069}", "printable"),
        ("Pi\u{206A}", "printable"),
        ("Pi\u{206F}", "printable"),
        ("Pi\u{E0020}", "printable"),
        ("Pi\u{E0041}\u{E007F}", "printable"),
    ] {
        config.node.hosted_by = Some(label.into());
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("hosted_by") && error.contains(reason),
            "{label:?}: {error}"
        );
    }
    config.node.hosted_by = Some("x".repeat(65));
    let error = config.validate().unwrap_err().to_string();
    assert!(error.contains("at most 64"), "{error}");
}

#[test]
fn remote_access_rejects_tcp_port_collisions() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.remote_access.listen_addr = Some(
        format!("0.0.0.0:{}", config.network.listen_addr.port())
            .parse()
            .unwrap(),
    );
    config.remote_access.advertised_endpoint = Some("node.example:18443".into());
    let error = config.validate().unwrap_err().to_string();
    assert!(error.contains("same TCP port"), "{error}");
}

#[test]
fn remote_access_endpoint_uses_the_apps_host_grammar() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.remote_access.listen_addr = Some("0.0.0.0:18443".parse().unwrap());

    for endpoint in [
        "bad_name.example:18443",
        "-bad.example:18443",
        "bad-.example:18443",
        "bad..example:18443",
    ] {
        config.remote_access.advertised_endpoint = Some(endpoint.into());
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("host:port"), "{endpoint}: {error}");
    }

    for endpoint in [
        "node.example:18443",
        "203.0.113.8:18443",
        "[2001:db8::8]:18443",
    ] {
        config.remote_access.advertised_endpoint = Some(endpoint.into());
        config.validate().unwrap_or_else(|error| {
            panic!("{endpoint} should match the app host grammar: {error}")
        });
    }
}

#[test]
fn onboarding_subsidy_defaults_to_disabled_when_omitted() {
    // Explicit regression for the R1-a OFF-BY-DEFAULT invariant: a config that
    // never mentions [onboarding_subsidy] yields a disabled subsidy with all
    // spend caps at their fail-closed defaults and an empty allowlist.
    let toml = r#"
[identity]
mnemonic_file = "/var/konsensus/mnemonic.txt"

[network]
listen_addr = "0.0.0.0:9735"

[lightning]
backend = "mock"

[chain]
backend = "esplora"

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert!(!config.onboarding_subsidy.enabled);
    assert_eq!(config.onboarding_subsidy.max_channel_sats, 0);
    assert_eq!(config.onboarding_subsidy.max_total_budget_sats, 0);
    assert_eq!(config.onboarding_subsidy.per_peer_max_opens, 1);
    assert!(config.onboarding_subsidy.allowlist.is_empty());
}

#[test]
fn relay_config_defaults_to_disabled_when_omitted() {
    // Existing live-mesh configs do not include [relay]. They must continue to
    // parse and stay non-relay by default.
    let toml = r#"
[identity]
mnemonic_file = "/var/konsensus/mnemonic.txt"

[network]
listen_addr = "0.0.0.0:9735"

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert!(!config.relay.enabled);
}

#[test]
fn relay_config_enabled_parses() {
    // Operator opt-in: the relay advertisement bit is explicit and isolated to
    // the [relay] block.
    let toml = r#"
[identity]
mnemonic_file = "/var/konsensus/mnemonic.txt"

[network]
listen_addr = "0.0.0.0:9735"

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"

[relay]
enabled = true
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert!(config.relay.enabled);
}

#[test]
fn relay_durable_db_path_defaults_none_and_parses_when_set() {
    // P8.1: the durable-store backend selector. Omitted ⇒ None (non-durable
    // in-memory store, current behaviour). Set ⇒ the operator's durable DB path.
    let base = r#"
[identity]
mnemonic_file = "/var/konsensus/mnemonic.txt"

[network]
listen_addr = "0.0.0.0:9735"

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"

[relay]
enabled = true
"#;
    let omitted: NodeConfig = toml::from_str(base).unwrap();
    assert!(
        omitted.relay.durable_db_path.is_none(),
        "omitted durable_db_path must default to None (in-memory store)"
    );

    let toml_with_path = format!("{base}durable_db_path = \"/var/konsensus/relay.db\"\n");
    let with_path: NodeConfig = toml::from_str(&toml_with_path).unwrap();
    assert_eq!(
        with_path.relay.durable_db_path.as_deref(),
        Some(std::path::Path::new("/var/konsensus/relay.db"))
    );
}

/// The relay client is off unless a relay is named, and only for the contacts
/// the owner lists.
#[test]
fn relay_client_is_off_by_default_and_refuses_unclear_settings() {
    let id = |byte: &str| byte.repeat(32);
    let parse = |relay: Option<String>, contacts: Vec<String>| {
        RelayConfig { client_relay: relay, client_contacts: contacts, ..Default::default() }.client()
    };
    assert!(RelayConfig::default().client().unwrap().is_none());
    let client = parse(Some(id("aa")), vec![id("bb")]).unwrap().unwrap();
    assert_eq!(client.contacts().len(), 1);
    assert!(parse(None, vec![id("bb")]).is_err(), "contacts without a relay");
    assert!(parse(Some("relay".into()), vec![]).is_err(), "not a node id");
    assert!(parse(Some(id("aa")), vec![id("aa")]).is_err(), "the relay as its own contact");
    assert!(parse(Some(id("aa")), vec![id("bb"); 65]).is_err(), "too many");
}

/// Only a backend that says it is on a test network may use the relay client.
/// LND and LNbits do not say, so they are refused like mainnet.
#[test]
fn relay_client_starts_only_on_a_known_test_network() {
    let on = |lightning: &str| {
        let mut config = NodeConfig::default_for_tier(NodeTier::Full, PathBuf::from("/dev/null"), Path::new("/tmp"));
        config.lightning = toml::from_str(lightning).unwrap();
        config.chain = ChainConfig::Mock;
        config.node.allow_mainnet = true;
        config
    };
    let cln = |network: &str| {
        format!("backend = \"cln\"\nrest_url = \"https://127.0.0.1:3010\"\nca_cert_path = \"/tmp/ca.pem\"\nrune_file = \"/tmp/rune\"\nnetwork = \"{network}\"\n")
    };
    let ldk = |network: &str| {
        let mut config = NodeConfig::default_for_tier(NodeTier::Full, PathBuf::from("/dev/null"), Path::new("/tmp"));
        if let LightningConfig::Ldk { network: configured, .. } = &mut config.lightning {
            *configured = network.into();
        }
        config.chain = ChainConfig::Mock;
        config.node.allow_mainnet = true;
        config
    };
    let lnd = "backend = \"lnd\"\napi_url = \"https://127.0.0.1:8080\"\nmacaroon_hex = \"00\"\n";
    let lnbits = "backend = \"lnbits\"\napi_url = \"http://127.0.0.1:5000\"\nadmin_key = \"k\"\n";
    for (name, mut config, starts) in [
        ("ldk signet", ldk("signet"), true),
        ("ldk regtest", ldk("regtest"), true),
        ("ldk mainnet", ldk("bitcoin"), false),
        ("ldk mainnet alias", ldk("Mainnet"), false),
        ("ldk unknown", ldk("mutinynet"), false),
        ("cln signet", on(&cln("signet")), true),
        ("cln mainnet", on(&cln("bitcoin")), false),
        ("cln unknown", on(&cln("other")), false),
        ("lnd", on(lnd), false),
        ("lnbits", on(lnbits), false),
        ("mock", on("backend = \"mock\"\n"), true),
    ] {
        let before = config.validate_bitcoin_network().err().map(|e| e.to_string()).unwrap_or_default();
        assert!(!before.contains("client_relay"), "{name}: {before}");
        config.relay.client_relay = Some("aa".repeat(32));
        let refused = config.validate_bitcoin_network().err().map(|e| e.to_string()).unwrap_or_default();
        assert_eq!(refused.contains("client_relay"), !starts, "{name}: {refused:?}");
    }
}

#[test]
fn relay_config_unknown_field_errors_not_silent_enable_or_default() {
    // The relay advertisement gate is fail-closed: a typo in [relay] must reject
    // the config instead of silently defaulting to disabled or accepting an
    // operator's intended enablement under the wrong key.
    let toml = r#"
[identity]
mnemonic_file = "/var/konsensus/mnemonic.txt"

[network]
listen_addr = "0.0.0.0:9735"

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"

[relay]
enabld = true
"#;
    let parsed = toml::from_str::<NodeConfig>(toml);
    assert!(
        parsed.is_err(),
        "unknown [relay] field must error, never silently enable or default"
    );
    let err = parsed.unwrap_err().to_string();
    assert!(
        err.contains("unknown field"),
        "error should mention unknown field, got: {err}"
    );
}

#[test]
fn onboarding_subsidy_field_defaults_when_block_present() {
    // With the block present but only `enabled` set, the remaining fields fall
    // back to their fail-closed defaults: zero spend caps keep every open
    // suppressed, and per_peer_max_opens defaults to 1.
    let toml = r#"
[identity]
mnemonic_file = "/var/konsensus/mnemonic.txt"

[network]
listen_addr = "0.0.0.0:9735"

[lightning]
backend = "mock"

[chain]
backend = "esplora"

[storage]
backend = "sqlite"

[onboarding_subsidy]
enabled = true
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert!(config.onboarding_subsidy.enabled);
    assert_eq!(
        config.onboarding_subsidy.max_channel_sats, 0,
        "unset per-channel cap stays fail-closed"
    );
    assert_eq!(config.onboarding_subsidy.max_total_budget_sats, 0);
    assert_eq!(
        config.onboarding_subsidy.per_peer_max_opens, 1,
        "per_peer_max_opens default is 1"
    );
    assert!(config.onboarding_subsidy.allowlist.is_empty());
}

#[test]
fn admission_mode_defaults_to_whitelist_when_omitted() {
    // Explicit regression for the M1a OFF-BY-DEFAULT invariant: a config that does
    // not mention admission_mode at all yields Whitelist, never PriceOpen.
    let toml = r#"
[identity]
mnemonic_file = "/var/konsensus/mnemonic.txt"

[network]
listen_addr = "0.0.0.0:9735"

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert_eq!(
        config.admission_mode,
        konsensus_message::ReachabilityMode::Whitelist
    );
}

#[test]
fn admission_mode_price_open_parses() {
    // The operator opts into price-admission with `admission_mode = "price_open"`
    // (token pinned by the per-variant `#[serde(rename = "price_open")]` on
    // `ReachabilityMode`).
    let toml = r#"
admission_mode = "price_open"

[identity]
mnemonic_file = "/var/konsensus/mnemonic.txt"

[network]
listen_addr = "0.0.0.0:9735"

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert_eq!(
        config.admission_mode,
        konsensus_message::ReachabilityMode::PriceOpen
    );
}

#[test]
fn cookie_mode_defaults_to_adaptive_when_omitted() {
    // Old configuration files get adaptive cookies without changing idle handshakes.
    let toml = r#"
[identity]
mnemonic_file = "/var/konsensus/mnemonic.txt"

[network]
listen_addr = "0.0.0.0:9735"

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert_eq!(config.cookie_mode, konsensus_message::CookieMode::Adaptive);
}

#[test]
fn cookie_mode_required_parses() {
    // The operator opts into the pre-Noise cookie with `cookie_mode = "required"`
    // (snake_case token from `#[serde(rename_all = "snake_case")]` on CookieMode).
    let toml = r#"
cookie_mode = "required"

[identity]
mnemonic_file = "/var/konsensus/mnemonic.txt"

[network]
listen_addr = "0.0.0.0:9735"

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert_eq!(config.cookie_mode, konsensus_message::CookieMode::Required);
}

#[test]
fn admission_mode_unknown_token_errors_not_silent_whitelist() {
    // Doctrine (renames fail loud, never silent-default): `NodeConfig`
    // carries `deny_unknown_fields` and `admission_mode` carries `#[serde(default)]`.
    // `#[serde(default)]` only fills an ABSENT field — a PRESENT-but-unknown token
    // must FAIL the whole parse, never fall back to the Whitelist default, which
    // would re-install membership-as-admission invisibly. This is the config-wire
    // counterpart of the enum-level `unknown_token_errors_never_silent_default`.
    let toml = r#"
admission_mode = "admission"

[identity]
mnemonic_file = "/var/konsensus/mnemonic.txt"

[network]
listen_addr = "0.0.0.0:9735"

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"
"#;
    let parsed = toml::from_str::<NodeConfig>(toml);
    assert!(
        parsed.is_err(),
        "unknown admission_mode token must error, not silently default to Whitelist"
    );
}

#[test]
fn deserialize_full_config() {
    let toml = r#"
[identity]
mnemonic_file = "/keys/mnemonic.txt"
passphrase = "secret"

[network]
listen_addr = "0.0.0.0:9000"
tier = "T2"

[lightning]
backend = "lnbits"
api_url = "https://ln.example.com"
admin_key = "admin123"

[chain]
backend = "esplora"
api_url = "https://mempool.example.com"

[pricing]
chat_msat = 20
longform_msat = 100
file_ref_msat = 200

[payment_gate]
verify_lightning_settlement = true

[storage]
backend = "postgres"
url = "postgres://user:pass@localhost/konsensus"
encrypted = true

[api]
listen_addr = "0.0.0.0:8080"
jwt_secret = "my-jwt-secret"
rate_limit_rps = 120
cors_enabled = false

[[peers]]
node_id = "aaaa"
addr = "10.0.0.1:9735"
label = "Alice"
auto_connect = true

[[peers]]
node_id = "bbbb"
addr = "10.0.0.2:9735"
auto_connect = false
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert_eq!(config.identity.passphrase, "secret");
    assert_eq!(config.network.tier, SovereigntyTier::T2);
    assert_eq!(config.pricing.chat_msat, 20);
    assert_eq!(config.pricing.file_ref_msat, 200);
    // Default values for unset fields
    assert_eq!(config.pricing.control_msat, 1);
    assert_eq!(config.pricing.realtime_signal_msat, 50);
    assert_eq!(config.pricing.call_msat, 10_000);
    assert_eq!(config.pricing.call_block_msat, 10_000);
    assert_eq!(config.payment_gate.verify_lightning_settlement, Some(true));
    assert_eq!(config.peers.len(), 2);
    assert_eq!(config.peers[0].label.as_deref(), Some("Alice"));
    assert!(!config.peers[1].auto_connect);
    assert!(matches!(
        config.storage,
        StorageConfig::Postgres {
            encrypted: true,
            ..
        }
    ));
}

#[test]
fn default_config_serializes() {
    let config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/tmp/mnemonic.txt"),
        Path::new("/tmp"),
    );
    let toml_str = toml::to_string_pretty(&config).unwrap();
    assert!(toml_str.contains("mnemonic_file"));
    assert!(
        toml_str.contains("mock"),
        "default config should use mock backends for out-of-box experience"
    );
}

#[test]
fn operator_probes_default_by_node_tier() {
    let cloud = NodeConfig::default_for_tier(
        NodeTier::Cloud,
        PathBuf::from("/tmp/cloud-mnemonic.txt"),
        Path::new("/tmp/cloud"),
    );
    let light = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/tmp/light-mnemonic.txt"),
        Path::new("/tmp/light"),
    );
    let full = NodeConfig::default_for_tier(
        NodeTier::Full,
        PathBuf::from("/tmp/full-mnemonic.txt"),
        Path::new("/tmp/full"),
    );

    assert_eq!(cloud.api.operator_probes_enabled, Some(true));
    assert_eq!(light.api.operator_probes_enabled, Some(false));
    assert_eq!(full.api.operator_probes_enabled, Some(false));
}

#[test]
fn payment_gate_settlement_verification_infers_from_lightning_backend() {
    let ldk_toml = r#"
[identity]
mnemonic_file = "m.txt"

[network]

[lightning]
backend = "ldk"

[chain]
backend = "mock"

[storage]
backend = "sqlite"
"#;
    let ldk_config: NodeConfig = toml::from_str(ldk_toml).unwrap();
    assert!(
        ldk_config
            .payment_gate_runtime_config()
            .verify_lightning_settlement,
        "real Lightning backends must default to strict settlement verification"
    );

    let mock_toml = r#"
[identity]
mnemonic_file = "m.txt"

[network]

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"
"#;
    let mock_config: NodeConfig = toml::from_str(mock_toml).unwrap();
    assert!(
        !mock_config
            .payment_gate_runtime_config()
            .verify_lightning_settlement,
        "mock Lightning stays loose for local/dev tests unless explicitly overridden"
    );
}

#[test]
fn payment_gate_settlement_verification_override_wins() {
    let toml = r#"
[identity]
mnemonic_file = "m.txt"

[network]

[lightning]
backend = "ldk"

[chain]
backend = "mock"

[payment_gate]
verify_lightning_settlement = false

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert!(
        !config
            .payment_gate_runtime_config()
            .verify_lightning_settlement,
        "explicit operator override must be honored for staging/debug rollbacks"
    );
}

#[test]
fn payment_gate_min_admission_cost_reaches_runtime_config() {
    // Doorway hardening #4: the operator cost-floor knob must parse from TOML and
    // reach the runtime GateConfig the gate actually enforces — money-path knob,
    // so guard the wiring with a focused regression test.
    let toml = r#"
[identity]
mnemonic_file = "m.txt"

[network]

[lightning]
backend = "mock"

[chain]
backend = "mock"

[payment_gate]
min_admission_cost_msat = 50

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert_eq!(
        config.payment_gate.min_admission_cost_msat,
        Some(50),
        "TOML min_admission_cost_msat must deserialize into the config field"
    );
    assert_eq!(
        config.payment_gate_runtime_config().min_admission_cost_msat,
        50,
        "configured cost floor must reach the runtime GateConfig the gate enforces"
    );
}

#[test]
fn payment_gate_min_admission_cost_defaults_to_zero_when_omitted() {
    // Omitted knob => floor off (0): pricing byte-identical to pre-#4 behaviour.
    let toml = r#"
[identity]
mnemonic_file = "m.txt"

[network]

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert_eq!(config.payment_gate.min_admission_cost_msat, None);
    assert_eq!(
        config.payment_gate_runtime_config().min_admission_cost_msat,
        0,
        "omitted cost floor must resolve to 0 (off) — byte-identical to pre-#4 pricing"
    );
}

#[test]
fn deserialize_mock_backends() {
    let toml = r#"
[identity]
mnemonic_file = "m.txt"

[network]

[lightning]
backend = "mock"
initial_balance_msat = 50000000000

[chain]
backend = "mock"

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    match &config.lightning {
        LightningConfig::Mock {
            initial_balance_msat,
        } => {
            assert_eq!(*initial_balance_msat, 50_000_000_000);
        }
        _ => panic!("expected mock lightning"),
    }
    assert!(matches!(config.chain, ChainConfig::Mock));
}

#[test]
fn mock_lightning_default_balance() {
    let toml = r#"
[identity]
mnemonic_file = "m.txt"

[network]

[lightning]
backend = "mock"

[chain]
backend = "esplora"

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    match &config.lightning {
        LightningConfig::Mock {
            initial_balance_msat,
        } => {
            assert_eq!(*initial_balance_msat, 100_000_000_000); // 1 BTC default
        }
        _ => panic!("expected mock lightning"),
    }
}

#[test]
fn sqlite_storage_config() {
    let toml = r#"
[identity]
mnemonic_file = "m.txt"

[network]
[lightning]
backend = "lnbits"
api_url = "http://localhost:5000"
admin_key = "key"

[chain]
backend = "esplora"

[storage]
backend = "sqlite"
path = "/data/node.db"
encrypted = true
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    match config.storage {
        StorageConfig::Sqlite {
            path,
            encrypted,
            retention_days,
        } => {
            assert_eq!(path, "/data/node.db");
            assert!(encrypted);
            assert_eq!(retention_days, 0);
        }
        _ => panic!("expected sqlite"),
    }
}

#[test]
fn deserialize_backup_config() {
    let toml = r#"
[identity]
mnemonic_file = "m.txt"

[network]
[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"

[backup]
scb_dir = "/var/lib/bitsov/backups"
rotation_count = 12
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert_eq!(config.backup.scb_dir, "/var/lib/bitsov/backups");
    assert_eq!(config.backup.rotation_count, 12);
}

#[test]
fn default_backup_config_uses_node_dir() {
    let config = NodeConfig::default_for_tier(
        NodeTier::Full,
        PathBuf::from("/tmp/mnemonic.txt"),
        Path::new("/tmp/konsensus-test-node"),
    );
    assert!(config
        .backup
        .scb_dir
        .ends_with("/tmp/konsensus-test-node/backups"));
    assert_eq!(config.backup.rotation_count, 24);
}

/// RV-RESTORE durability guard: a config that omits `[backup]` (so `scb_dir`
/// falls back to the relative `"backups"` default) must, after `load()`, hold an
/// ABSOLUTE path anchored to the config file's own directory — never a
/// CWD-relative one. A relative path resolved against the process working
/// directory would put a node's only recovery material (SCB + whitelist sidecar)
/// wherever the service was launched (e.g. `/tmp`), where it vanishes on reboot
/// and silently defeats disaster recovery while the node looks healthy.
#[test]
fn load_anchors_relative_scb_dir_to_config_dir() {
    let dir = tempfile::tempdir().unwrap();
    let mnemonic_path = dir.path().join("mnemonic.txt");
    std::fs::write(&mnemonic_path, "abandon ".repeat(24).trim()).unwrap();

    // Build a valid config, then strip scb_dir down to the relative default that
    // a hand-written / upgraded config (no [backup] section) would deserialize to.
    let mut config =
        NodeConfig::default_for_tier(NodeTier::Light, mnemonic_path.clone(), dir.path());
    config.backup.scb_dir = "backups".to_string();

    let config_path = dir.path().join("konsensus.toml");
    config.save(&config_path).unwrap();
    let loaded = NodeConfig::load(&config_path).unwrap();

    let scb = Path::new(&loaded.backup.scb_dir);
    assert!(
        scb.is_absolute(),
        "relative scb_dir must be anchored to an absolute path, got {:?}",
        loaded.backup.scb_dir
    );
    // Anchored to the config file's directory (canonicalized), not the CWD.
    let expected = std::fs::canonicalize(dir.path()).unwrap().join("backups");
    assert_eq!(scb, expected.as_path());
}

/// Counterpart to the durability guard: an ABSOLUTE `scb_dir` (what
/// `konsensus init` writes) is preserved verbatim — `load()` only rewrites the
/// relative fallback, never an operator's explicit absolute choice.
#[test]
fn load_preserves_absolute_scb_dir() {
    let dir = tempfile::tempdir().unwrap();
    let mnemonic_path = dir.path().join("mnemonic.txt");
    std::fs::write(&mnemonic_path, "abandon ".repeat(24).trim()).unwrap();

    let mut config =
        NodeConfig::default_for_tier(NodeTier::Light, mnemonic_path.clone(), dir.path());
    config.backup.scb_dir = "/var/lib/bitsov/backups".to_string();

    let config_path = dir.path().join("konsensus.toml");
    config.save(&config_path).unwrap();
    let loaded = NodeConfig::load(&config_path).unwrap();

    assert_eq!(loaded.backup.scb_dir, "/var/lib/bitsov/backups");
}

#[test]
fn validate_port_collision() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.network.listen_addr = "0.0.0.0:3141".parse().unwrap();
    config.api.listen_addr = "127.0.0.1:3141".parse().unwrap();
    let err = config.validate().unwrap_err();
    assert!(err.to_string().contains("same port"), "got: {err}");
}

/// An operator who hand-edits BOTH the P2P network listener and the LDK Lightning
/// listener onto 0.0.0.0:9735 must be rejected at validation — at runtime the
/// collision silently hangs the node (LDK shuts down + the transport listener never
/// returns + the API never binds). Reproduced on 2 hosts during R4.5 staging. Until
/// genome #56 this was also what `default_for_tier(Full)` produced; the defaults no
/// longer collide (see `default_for_tier_defaults_validate_for_every_tier`).
#[test]
fn validate_p2p_lightning_port_collision() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Full,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    // Force the collision explicitly (the defaults are distinct since #56).
    config.network.listen_addr = "0.0.0.0:9735".parse().unwrap();
    if let LightningConfig::Ldk {
        listening_address, ..
    } = &mut config.lightning
    {
        *listening_address = Some("0.0.0.0:9735".to_string());
    } else {
        panic!("full tier should default to an LDK Lightning backend");
    }
    // Keep the API off 9735 so this test isolates the P2P-vs-Lightning guard.
    config.api.listen_addr = "127.0.0.1:3141".parse().unwrap();

    let err = config.validate().unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("same port"), "got: {msg}");
    assert!(msg.contains("Lightning listening address"), "got: {msg}");
}

/// Control: separating the P2P and Lightning ports (the fix operators apply,
/// e.g. alpha runs P2P 9736 / Lightning 9735) validates cleanly.
#[test]
fn validate_p2p_lightning_distinct_ports_ok() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Full,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.network.listen_addr = "0.0.0.0:9736".parse().unwrap();
    config.api.listen_addr = "127.0.0.1:3141".parse().unwrap();
    if let LightningConfig::Ldk {
        listening_address, ..
    } = &mut config.lightning
    {
        *listening_address = Some("0.0.0.0:9735".to_string());
    } else {
        panic!("full tier should default to an LDK Lightning backend");
    }

    config
        .validate()
        .expect("distinct P2P/Lightning ports must validate");
}

/// Genome #56: a fresh `init` for every tier must produce a config that `start` accepts
/// with zero edits — the P2P, API and (Full tier) Lightning listeners all default to
/// distinct ports.
#[test]
fn default_for_tier_defaults_validate_for_every_tier() {
    for tier in [NodeTier::Cloud, NodeTier::Light, NodeTier::Full] {
        let config =
            NodeConfig::default_for_tier(tier, PathBuf::from("/dev/null"), Path::new("/tmp"));
        assert_ne!(
            config.network.listen_addr.port(),
            config.api.listen_addr.port(),
            "{tier:?}: P2P and API defaults must differ"
        );
        if let LightningConfig::Ldk {
            listening_address: Some(addr),
            ..
        } = &config.lightning
        {
            let ln_port: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();
            assert_ne!(
                config.network.listen_addr.port(),
                ln_port,
                "{tier:?}: P2P and Lightning defaults must differ"
            );
        }
        config
            .validate()
            .unwrap_or_else(|e| panic!("{tier:?}: fresh defaults must validate: {e}"));
    }
}

#[test]
fn validate_invalid_peer_node_id() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.push(PeerConfigEntry {
        node_id: "not-valid-hex".into(),
        addr: "10.0.0.1:9735".parse().unwrap(),
        label: None,
        auto_connect: true,
    });
    let err = config.validate().unwrap_err();
    assert!(err.to_string().contains("invalid node_id"), "got: {err}");
}

#[test]
fn validate_zero_pricing_rejected() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear(); // Clear bootstrap peers so validation reaches pricing check
    config.pricing.chat_msat = 0;
    let err = config.validate().unwrap_err();
    assert!(err.to_string().contains("pricing"), "got: {err}");
}

#[test]
fn validate_web_content_below_one_sat_rejected() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    for amount in [999, 500, 1, 0] {
        config.pricing.web_content_msat = amount;
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("pricing.web_content_msat") && err.contains("1000"),
            "amount={amount}: {err}"
        );
    }
}

#[test]
fn validate_web_content_at_or_above_one_sat_accepts_other_subsat_prices() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    config.pricing.chat_msat = 1;
    config.pricing.control_msat = 1;
    for amount in [1_000, 1_001, 2_000] {
        config.pricing.web_content_msat = amount;
        config.validate().unwrap();
    }
}

#[test]
fn validate_zero_backup_rotation_rejected() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    config.backup.rotation_count = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.to_string().contains("backup.rotation_count"),
        "got: {err}"
    );
}

#[test]
fn validate_relay_enabled_requires_durable_on_real_backend() {
    // A real (non-Mock) Lightning backend with [relay].enabled but no
    // durable_db_path would silently use the in-memory store and lose held mail
    // on restart. validate() must fail closed.
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Full, // Full => Ldk (non-Mock) backend, settlement-verify on
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    // Avoid #321's P2P/LDK default port-collision guard so this test reaches
    // the durable-relay validation path it is actually asserting.
    config.network.listen_addr = "0.0.0.0:9736".parse().unwrap();
    config.peers.clear();
    config.relay.enabled = true;
    config.relay.durable_db_path = None;
    let err = config.validate().unwrap_err();
    assert!(
        err.to_string().contains("durable_db_path"),
        "expected the live-tier durable-relay guard, got: {err}"
    );
}

#[test]
fn validate_relay_enabled_inmemory_ok_on_mock_dev_smoke() {
    // The smoke/dev escape must keep working: on the Mock backend the in-memory
    // relay store is allowed (it is explicitly smoke-test only). The guard keys
    // on a *real* backend, so it must NOT fire here. (verify_lightning_settlement
    // is opted on so the separate settlement-gated 2d guard passes.)
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light, // Light => Mock backend
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    config.relay.enabled = true;
    config.relay.durable_db_path = None;
    config.payment_gate.verify_lightning_settlement = Some(true);
    assert!(
        config.validate().is_ok(),
        "Mock-backend in-memory relay (dev/smoke) must remain allowed"
    );
}

#[test]
fn validate_missing_mnemonic_file() {
    let config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/nonexistent/path/mnemonic.txt"),
        Path::new("/nonexistent/path"),
    );
    let err = config.validate().unwrap_err();
    assert!(
        err.to_string().contains("mnemonic file not found"),
        "got: {err}"
    );
}

#[test]
fn validate_empty_jwt_secret_rejected() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    config.api.jwt_secret = Some(String::new());
    let err = config.validate().unwrap_err();
    assert!(err.to_string().contains("api.jwt_secret"), "got: {err}");
    assert!(err.to_string().contains("empty"), "got: {err}");
}

#[test]
fn validate_short_jwt_secret_rejected() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    config.api.jwt_secret = Some("too-short".into());
    let err = config.validate().unwrap_err();
    assert!(err.to_string().contains("api.jwt_secret"), "got: {err}");
    assert!(err.to_string().contains("too short"), "got: {err}");
}

#[test]
fn validate_strong_jwt_secret_accepted() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    config.api.jwt_secret = Some("a".repeat(32));
    assert!(config.validate().is_ok());
}

#[test]
fn validate_unset_jwt_secret_accepted() {
    // Omitting the secret is fine — the node derives one from its identity.
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    config.api.jwt_secret = None;
    assert!(config.validate().is_ok());
}

#[test]
fn deserialize_chain_aware_pricing() {
    let toml = r#"
[identity]
mnemonic_file = "m.txt"

[network]

[lightning]
backend = "mock"

[chain]
backend = "esplora"
api_url = "https://mempool.space"

[pricing]
mode = "chain_aware"
fee_target_blocks = 3
fee_cache_secs = 30
chat_msat = 15

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert_eq!(config.pricing.mode, PricingMode::ChainAware);
    assert_eq!(config.pricing.fee_target_blocks, 3);
    assert_eq!(config.pricing.fee_cache_secs, 30);
    assert_eq!(config.pricing.chat_msat, 15);
    // Defaults for unset fields
    assert_eq!(config.pricing.control_msat, 1);
}

#[test]
fn default_pricing_mode_is_static() {
    let toml = r#"
[identity]
mnemonic_file = "m.txt"

[network]

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert_eq!(config.pricing.mode, PricingMode::Static);
    assert_eq!(config.pricing.fee_target_blocks, 6);
    assert_eq!(config.pricing.fee_cache_secs, 60);
}

#[test]
fn default_tier_is_light() {
    let toml = r#"
[identity]
mnemonic_file = "m.txt"

[network]

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert_eq!(config.tier, NodeTier::Light);
}

#[test]
fn deserialize_cloud_tier() {
    let toml = r#"
tier = "cloud"

[identity]
mnemonic_file = "m.txt"

[network]

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert_eq!(config.tier, NodeTier::Cloud);
    assert_eq!(config.tier.to_sovereignty_tier(), SovereigntyTier::T1);
}

#[test]
fn deserialize_full_tier_with_hosted_url() {
    let toml = r#"
tier = "full"

[identity]
mnemonic_file = "m.txt"

[network]
tier = "T2"

[lightning]
backend = "mock"

[chain]
backend = "esplora"

[storage]
backend = "sqlite"
encrypted = true
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    assert_eq!(config.tier, NodeTier::Full);
    assert_eq!(config.network.tier, SovereigntyTier::T2);
}

#[test]
fn default_for_tier_cloud() {
    let config = NodeConfig::default_for_tier(
        NodeTier::Cloud,
        PathBuf::from("/tmp/mnemonic.txt"),
        Path::new("/tmp"),
    );
    assert_eq!(config.tier, NodeTier::Cloud);
    assert_eq!(config.network.tier, SovereigntyTier::T1);
}

#[test]
fn default_for_tier_light() {
    let config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/tmp/mnemonic.txt"),
        Path::new("/tmp"),
    );
    assert_eq!(config.tier, NodeTier::Light);
    assert_eq!(config.network.tier, SovereigntyTier::T1);
}

#[test]
fn default_for_tier_full() {
    let config = NodeConfig::default_for_tier(
        NodeTier::Full,
        PathBuf::from("/tmp/mnemonic.txt"),
        Path::new("/tmp"),
    );
    assert_eq!(config.tier, NodeTier::Full);
    assert_eq!(config.network.tier, SovereigntyTier::T2);
    // Full tier defaults to encrypted storage
    assert!(matches!(
        config.storage,
        StorageConfig::Sqlite {
            encrypted: true,
            ..
        }
    ));
    // Full tier starts with the operator's Core, shared with embedded LDK.
    assert!(matches!(config.chain, ChainConfig::Bitcoind(_)));
}

#[test]
fn node_tier_display() {
    assert_eq!(NodeTier::Cloud.to_string(), "cloud");
    assert_eq!(NodeTier::Light.to_string(), "light");
    assert_eq!(NodeTier::Full.to_string(), "full");
}

#[test]
fn default_config_ships_no_bootstrap_peers() {
    // Boundary invariant (PUB-1): the open-core binary must not embed any live
    // mesh topology. Bootstrap peers are supplied by operator config or
    // environment at deploy time, never compiled into the published source.
    // Asserted for every tier so a public download ships an empty peer list.
    for tier in [NodeTier::Light, NodeTier::Full, NodeTier::Cloud] {
        let label = tier.to_string();
        let config = NodeConfig::default_for_tier(
            tier,
            PathBuf::from("/tmp/mnemonic.txt"),
            Path::new("/tmp"),
        );
        assert!(
            config.peers.is_empty(),
            "{label} tier must ship no compiled-in bootstrap peers (PUB-1 boundary)"
        );
    }
}

// ─── Config validation hardening tests ──────────────────────────────────

#[test]
fn validate_zero_longform_pricing_rejected() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    config.pricing.longform_msat = 0;
    let err = config.validate().unwrap_err();
    assert!(err.to_string().contains("pricing"), "got: {err}");
}

#[test]
fn validate_zero_file_ref_pricing_rejected() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    config.pricing.file_ref_msat = 0;
    let err = config.validate().unwrap_err();
    assert!(err.to_string().contains("pricing"), "got: {err}");
}

#[test]
fn validate_zero_control_pricing_rejected() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    config.pricing.control_msat = 0;
    let err = config.validate().unwrap_err();
    assert!(err.to_string().contains("pricing"), "got: {err}");
}

#[test]
fn validate_zero_realtime_pricing_rejected() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    config.pricing.realtime_signal_msat = 0;
    let err = config.validate().unwrap_err();
    assert!(err.to_string().contains("pricing"), "got: {err}");
}

#[test]
fn validate_zero_call_pricing_rejected() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    config.pricing.call_msat = 0;
    let err = config.validate().unwrap_err();
    assert!(err.to_string().contains("pricing"), "got: {err}");
}

#[test]
fn validate_zero_call_block_pricing_rejected() {
    let mnemonic = tempfile::NamedTempFile::new().unwrap();
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        mnemonic.path().to_path_buf(),
        mnemonic.path().parent().unwrap(),
    );
    config.peers.clear();
    config.pricing.call_block_msat = 0;
    let err = config.validate().unwrap_err();
    assert!(err.to_string().contains("pricing"), "got: {err}");
}

#[test]
fn validate_different_ports_ok() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    config.network.listen_addr = "0.0.0.0:9735".parse().unwrap();
    config.api.listen_addr = "127.0.0.1:3141".parse().unwrap();
    assert!(config.validate().is_ok());
}

#[test]
fn validate_same_port_different_specific_ips_ok() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    // Two distinct specific IPs on same port should not collide. The LAN API
    // address is legal only with the explicit non-loopback opt-in.
    config.network.listen_addr = "10.0.0.1:3141".parse().unwrap();
    config.api.listen_addr = "10.0.0.2:3141".parse().unwrap();
    config.api.allow_non_loopback_bind = true;
    assert!(config.validate().is_ok());
}

#[test]
fn validate_peer_short_node_id_rejected() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    config.peers.push(PeerConfigEntry {
        node_id: "abcdef".into(), // Too short — need 64 hex chars
        addr: "10.0.0.1:9735".parse().unwrap(),
        label: None,
        auto_connect: true,
    });
    let err = config.validate().unwrap_err();
    assert!(err.to_string().contains("invalid node_id"), "got: {err}");
}

#[test]
fn validate_peer_odd_length_hex_rejected() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    config.peers.push(PeerConfigEntry {
        node_id: "a".repeat(63), // Odd length
        addr: "10.0.0.1:9735".parse().unwrap(),
        label: None,
        auto_connect: true,
    });
    let err = config.validate().unwrap_err();
    assert!(err.to_string().contains("invalid node_id"), "got: {err}");
}

#[test]
fn validate_valid_peer_node_id_ok() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    // Valid 64-char hex (32 bytes)
    config.peers.push(PeerConfigEntry {
        node_id: "ab".repeat(32),
        addr: "10.0.0.1:9735".parse().unwrap(),
        label: None,
        auto_connect: true,
    });
    assert!(config.validate().is_ok());
}

#[test]
fn default_config_for_each_tier() {
    // Verify all tiers produce valid configs (except mnemonic existence check)
    for tier in [NodeTier::Cloud, NodeTier::Light, NodeTier::Full] {
        let config = NodeConfig::default_for_tier(
            tier,
            PathBuf::from("/dev/null"), // exists
            Path::new("/tmp"),
        );
        // Skip peers validation (bootstrap peers have generated IDs)
        // Just verify the config is well-formed
        assert!(config.pricing.chat_msat > 0);
        assert!(config.pricing.longform_msat > 0);
        assert!(config.pricing.file_ref_msat > 0);
        assert!(config.pricing.control_msat > 0);
        assert!(config.pricing.realtime_signal_msat > 0);
        assert!(
            !config.relay.enabled,
            "generated {tier:?} config must keep relay advertisement disabled by default"
        );
    }
}

#[test]
fn tier_serialization_roundtrip() {
    for tier in [NodeTier::Cloud, NodeTier::Light, NodeTier::Full] {
        let serialized = serde_json::to_string(&tier).unwrap();
        let deserialized: NodeTier = serde_json::from_str(&serialized).unwrap();
        assert_eq!(tier, deserialized);
    }
}

// ── Tier conversion tests ──────────────────────────────────────────

#[test]
fn node_tier_to_sovereignty_tier_mapping() {
    assert_eq!(
        NodeTier::Cloud.to_sovereignty_tier(),
        SovereigntyTier::T1,
        "Cloud must map to T1"
    );
    assert_eq!(
        NodeTier::Light.to_sovereignty_tier(),
        SovereigntyTier::T1,
        "Light must map to T1"
    );
    assert_eq!(
        NodeTier::Full.to_sovereignty_tier(),
        SovereigntyTier::T2,
        "Full must map to T2"
    );
}

#[test]
fn node_tier_descriptions_are_non_empty() {
    for tier in [NodeTier::Cloud, NodeTier::Light, NodeTier::Full] {
        let desc = tier.description();
        assert!(!desc.is_empty(), "{tier:?} description must not be empty");
    }
}

#[test]
fn node_tier_description_contains_tier_name() {
    assert!(NodeTier::Cloud
        .description()
        .to_lowercase()
        .contains("cloud"));
    assert!(NodeTier::Light
        .description()
        .to_lowercase()
        .contains("light"));
    assert!(NodeTier::Full.description().to_lowercase().contains("full"));
}

// ── LightningConfig tests ──────────────────────────────────────────

#[test]
fn lightning_config_is_mock() {
    let mock = LightningConfig::Mock {
        initial_balance_msat: 1000,
    };
    assert!(mock.is_mock());

    let lnbits = LightningConfig::Lnbits {
        api_url: "http://localhost:5000".into(),
        admin_key: "key".into(),
    };
    assert!(!lnbits.is_mock());
}

#[test]
fn lightning_config_backend_name() {
    let mock = LightningConfig::Mock {
        initial_balance_msat: 1000,
    };
    assert_eq!(mock.backend_name(), "mock");

    let lnbits = LightningConfig::Lnbits {
        api_url: "http://localhost:5000".into(),
        admin_key: "key".into(),
    };
    assert_eq!(lnbits.backend_name(), "lnbits");
}

// ── Config load/save roundtrip tests ───────────────────────────────

#[test]
fn generated_config_documents_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    for tier in [NodeTier::Cloud, NodeTier::Light, NodeTier::Full] {
        let config = NodeConfig::default_for_tier(tier, PathBuf::from("/dev/null"), dir.path());
        let path = dir.path().join("konsensus.toml");
        config.save(&path).unwrap();

        let content = std::fs::read_to_string(&path).unwrap();
        let document: toml::Table = content.parse().unwrap();
        assert_eq!(document["tier"].as_str(), Some(tier.to_string().as_str()));
        assert_eq!(document["pricing"]["chat_msat"].as_integer(), Some(10));
        assert_eq!(document["relay"]["enabled"].as_bool(), Some(false));

        let parsed: NodeConfig = toml::from_str(&content).unwrap();
        assert_eq!(
            serde_json::to_value(&parsed).unwrap(),
            serde_json::to_value(&config).unwrap()
        );
        let loaded = NodeConfig::load(&path).unwrap();
        assert_eq!(
            serde_json::to_value(&loaded).unwrap(),
            serde_json::to_value(&config).unwrap()
        );
        loaded.save(&path).unwrap();
        let saved: toml::Table = std::fs::read_to_string(&path).unwrap().parse().unwrap();
        assert_eq!(saved, document);
    }
}

#[test]
fn edited_config_document_preserves_fields_on_reload() {
    let dir = tempfile::tempdir().unwrap();
    let config =
        NodeConfig::default_for_tier(NodeTier::Light, PathBuf::from("/dev/null"), dir.path());
    let mut document: toml::Table = toml::to_string_pretty(&config).unwrap().parse().unwrap();
    document["node"]
        .as_table_mut()
        .unwrap()
        .insert("hosted_by".into(), "Workshop \"box\" \\ shelf".into());
    document["pricing"]["chat_msat"] = 1234.into();
    let path = dir.path().join("konsensus.toml");
    std::fs::write(&path, toml::to_string_pretty(&document).unwrap()).unwrap();

    let loaded = NodeConfig::load(&path).unwrap();
    assert_eq!(
        loaded.node.hosted_by.as_deref(),
        Some("Workshop \"box\" \\ shelf")
    );
    assert_eq!(loaded.pricing.chat_msat, 1234);
    assert_eq!(loaded.tier, NodeTier::Light);
    assert!(!loaded.relay.enabled);
    loaded.save(&path).unwrap();
    let reloaded = NodeConfig::load(&path).unwrap();
    assert_eq!(
        serde_json::to_value(&reloaded).unwrap(),
        serde_json::to_value(&loaded).unwrap()
    );
}

#[test]
fn config_save_and_load_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let mnemonic_path = dir.path().join("mnemonic.txt");
    std::fs::write(&mnemonic_path, "abandon ".repeat(24).trim()).unwrap();

    let config = NodeConfig::default_for_tier(NodeTier::Light, mnemonic_path.clone(), dir.path());

    let config_path = dir.path().join("konsensus.toml");
    config.save(&config_path).unwrap();

    // The saved file should be valid TOML
    let content = std::fs::read_to_string(&config_path).unwrap();
    assert!(!content.is_empty());
    assert!(content.contains("[identity]"));
    assert!(content.contains("[network]"));
    assert!(content.contains("[lightning]"));

    // Load should succeed and produce equivalent config
    let loaded = NodeConfig::load(&config_path).unwrap();
    assert_eq!(loaded.tier, config.tier);
    assert_eq!(loaded.pricing.chat_msat, config.pricing.chat_msat);
    assert_eq!(
        loaded.network.listen_addr.port(),
        config.network.listen_addr.port()
    );
}

#[test]
fn config_load_nonexistent_file_fails() {
    let result = NodeConfig::load(Path::new("/nonexistent/path/konsensus.toml"));
    assert!(result.is_err());
}

#[test]
fn config_load_invalid_toml_fails() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad.toml");
    std::fs::write(&path, "this is [not valid toml {{{{").unwrap();

    let result = NodeConfig::load(&path);
    assert!(result.is_err());
}

#[test]
fn config_load_missing_required_fields_fails() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("partial.toml");
    // Missing identity, network, etc.
    std::fs::write(&path, "[pricing]\nchat_msat = 10\n").unwrap();

    let result = NodeConfig::load(&path);
    assert!(result.is_err());
}

#[test]
fn config_save_to_readonly_dir_fails() {
    // Use a path inside a non-existent directory
    let result = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    )
    .save(Path::new("/nonexistent/deep/path/konsensus.toml"));
    assert!(result.is_err());
}

#[test]
fn config_save_atomic_replace_leaves_no_tmp_and_survives_reread() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("custom.toml");
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Full,
        dir.path().join("first-mnemonic.txt"),
        dir.path(),
    );
    config.save(&path).unwrap();

    config.identity.mnemonic_file = dir.path().join("aligned-mnemonic.txt");
    config.save(&path).unwrap();

    assert!(
        !path.with_extension("toml.tmp").exists(),
        "durable save must not leave a sibling temp file after publish"
    );
    let loaded = NodeConfig::load_before_identity_validation(&path).unwrap();
    assert_eq!(
        loaded.identity.mnemonic_file,
        dir.path().join("aligned-mnemonic.txt")
    );
}

#[test]
fn config_save_dir_sync_failure_propagates() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("custom.toml");
    let config =
        NodeConfig::default_for_tier(NodeTier::Full, dir.path().join("mnemonic.txt"), dir.path());
    config.save(&path).unwrap();

    super::fail_next_config_dir_sync();
    let err = config
        .save(&path)
        .expect_err("injected directory sync failure must surface");
    assert!(
        err.to_string().contains("sync"),
        "expected sync error, got: {err}"
    );
    assert!(
        !path.with_extension("toml.tmp").exists(),
        "failed sync after rename must not leave a temp sibling"
    );
}

// ── Validation edge cases ──────────────────────────────────────────

#[test]
fn validate_rejects_missing_mnemonic() {
    let toml = r#"
[identity]
mnemonic_file = "/definitely/does/not/exist/mnemonic.txt"

[network]
listen_addr = "0.0.0.0:9735"

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"
"#;
    let config: NodeConfig = toml::from_str(toml).unwrap();
    let result = config.validate();
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("mnemonic file not found"));
}

#[test]
fn validate_rejects_colliding_ports() {
    let dir = tempfile::tempdir().unwrap();
    let mnemonic_path = dir.path().join("mnemonic.txt");
    std::fs::write(&mnemonic_path, "test").unwrap();

    let toml = format!(
        r#"
[identity]
mnemonic_file = "{}"

[network]
listen_addr = "0.0.0.0:3141"

[api]
listen_addr = "0.0.0.0:3141"

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"
"#,
        mnemonic_path.display()
    );
    let config: NodeConfig = toml::from_str(&toml).unwrap();
    let result = config.validate();
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("same port"));
}

#[test]
fn validate_rejects_zero_longform_price() {
    let dir = tempfile::tempdir().unwrap();
    let mnemonic_path = dir.path().join("mnemonic.txt");
    std::fs::write(&mnemonic_path, "test").unwrap();

    let toml = format!(
        r#"
[identity]
mnemonic_file = "{}"

[network]
listen_addr = "0.0.0.0:9735"

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"

[pricing]
chat_msat = 10
longform_msat = 0
file_ref_msat = 50
control_msat = 1
"#,
        mnemonic_path.display()
    );
    let config: NodeConfig = toml::from_str(&toml).unwrap();
    let result = config.validate();
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("pricing values must be > 0"));
}

#[test]
fn validate_rejects_invalid_peer_node_id() {
    let dir = tempfile::tempdir().unwrap();
    let mnemonic_path = dir.path().join("mnemonic.txt");
    std::fs::write(&mnemonic_path, "test").unwrap();

    let toml = format!(
        r#"
[identity]
mnemonic_file = "{}"

[network]
listen_addr = "0.0.0.0:9735"

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"

[[peers]]
node_id = "not-valid-hex"
addr = "127.0.0.1:9736"
"#,
        mnemonic_path.display()
    );
    let config: NodeConfig = toml::from_str(&toml).unwrap();
    let result = config.validate();
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("invalid node_id"));
}

// ── Default tier config assertions ─────────────────────────────────

#[test]
fn full_tier_uses_encrypted_storage() {
    let config = NodeConfig::default_for_tier(
        NodeTier::Full,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    match &config.storage {
        StorageConfig::Sqlite { encrypted, .. } => {
            assert!(encrypted, "Full tier must use encrypted storage");
        }
        _ => panic!("Full tier must use SQLite"),
    }
}

#[test]
fn cloud_tier_uses_encrypted_storage() {
    let config = NodeConfig::default_for_tier(
        NodeTier::Cloud,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    match &config.storage {
        StorageConfig::Sqlite { encrypted, .. } => {
            assert!(encrypted, "Cloud tier must use encrypted storage");
        }
        _ => panic!("Cloud tier must use SQLite"),
    }
}

#[test]
fn cloud_tier_rejects_unencrypted_storage() {
    let dir = tempfile::tempdir().unwrap();
    let mnemonic = dir.path().join("mnemonic.txt");
    std::fs::write(
        &mnemonic,
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )
    .unwrap();
    let config_path = dir.path().join("konsensus.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
tier = "cloud"

[identity]
mnemonic_file = "{}"

[network]

[lightning]
backend = "mock"

[chain]
backend = "mock"

[storage]
backend = "sqlite"
path = "{}"
encrypted = false
"#,
            mnemonic.display(),
            dir.path().join("konsensus.db").display(),
        ),
    )
    .unwrap();

    let err = NodeConfig::load(&config_path).unwrap_err().to_string();
    assert!(
        err.contains("cloud tier requires encrypted storage"),
        "unexpected error: {err}"
    );
}

#[test]
fn light_tier_uses_encrypted_storage() {
    let config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    match &config.storage {
        StorageConfig::Sqlite { encrypted, .. } => {
            assert!(encrypted, "Light tier must use encrypted storage");
        }
        _ => panic!("Light tier must use SQLite"),
    }
}

#[test]
fn default_tier_is_cloud() {
    let tier: NodeTier = serde_json::from_str(r#""cloud""#).unwrap();
    assert_eq!(tier, NodeTier::Cloud);
}

#[test]
fn tier_display_lowercase() {
    assert_eq!(format!("{}", NodeTier::Cloud), "cloud");
    assert_eq!(format!("{}", NodeTier::Light), "light");
    assert_eq!(format!("{}", NodeTier::Full), "full");
}

// ═══════════════════════════════════════════════════════════
// deny_unknown_fields: typo protection on tagged enums
// ═══════════════════════════════════════════════════════════

#[test]
fn lightning_config_rejects_typo_in_ldk_field() {
    // A typo like "lsp_nod_id" instead of "lsp_node_id" must fail, not silently default.
    let toml = r#"
backend = "ldk"
lsp_nod_id = "02abc123"
"#;
    let result: Result<LightningConfig, _> = toml::from_str(toml);
    assert!(result.is_err(), "Typo in LDK field must be rejected");
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("unknown field"),
        "Error should mention unknown field, got: {err}"
    );
}

#[test]
fn lightning_config_rejects_typo_in_mock_field() {
    let toml = r#"
backend = "mock"
initial_balace_msat = 5000
"#;
    let result: Result<LightningConfig, _> = toml::from_str(toml);
    assert!(result.is_err(), "Typo in mock field must be rejected");
}

#[test]
fn lightning_config_accepts_valid_ldk_fields() {
    let toml = r#"
backend = "ldk"
network = "testnet"
esplora_url = "https://mempool.space/testnet/api"
lsp_node_id = "02abc123"
lsp_address = "127.0.0.1:9735"
lsp_token = "mytoken"
"#;
    let config: LightningConfig = toml::from_str(toml).unwrap();
    assert!(matches!(config, LightningConfig::Ldk { .. }));
}

#[test]
fn storage_config_rejects_typo_in_encrypted() {
    // "encrypred" instead of "encrypted" must fail, not silently use a default.
    let toml = r#"
backend = "sqlite"
encrypred = true
"#;
    let result: Result<StorageConfig, _> = toml::from_str(toml);
    assert!(result.is_err(), "Typo in storage field must be rejected");
}

#[test]
fn storage_config_rejects_typo_in_retention() {
    let toml = r#"
backend = "sqlite"
retension_days = 30
"#;
    let result: Result<StorageConfig, _> = toml::from_str(toml);
    assert!(result.is_err(), "Typo in retention field must be rejected");
}

#[test]
fn storage_config_accepts_valid_sqlite_fields() {
    let toml = r#"
backend = "sqlite"
path = "/data/konsensus.db"
encrypted = true
retention_days = 30
"#;
    let config: StorageConfig = toml::from_str(toml).unwrap();
    assert!(matches!(config, StorageConfig::Sqlite { .. }));
    assert_eq!(config.retention_days(), 30);
}

#[test]
fn chain_config_rejects_typo_in_esplora() {
    let toml = r#"
backend = "esplora"
api_ulr = "https://example.com"
"#;
    let result: Result<ChainConfig, _> = toml::from_str(toml);
    assert!(result.is_err(), "Typo in chain field must be rejected");
}

#[test]
fn chain_config_accepts_primary_and_fallback() {
    let toml = r#"
backend = "esplora"
esplora_url_primary = "https://primary.example.com"
esplora_url_fallback = "https://fallback.example.com"
"#;
    let config: ChainConfig = toml::from_str(toml).unwrap();
    match config {
        ChainConfig::Esplora {
            api_url,
            esplora_url_fallback,
            ..
        } => {
            assert_eq!(api_url, "https://primary.example.com");
            assert_eq!(
                esplora_url_fallback,
                Some("https://fallback.example.com".to_string())
            );
        }
        ChainConfig::Mock | ChainConfig::Bitcoind(_) | ChainConfig::Electrum(_) => {
            panic!("expected esplora config")
        }
    }
}

/// genome #66 round 2 (review R2): an EXISTING config that omits the primary URL
/// must keep resolving to the provider it resolved to before. The first attempt
/// at #66 changed the `#[serde(default = ...)]` helpers, which would have moved
/// every such config from mempool.space to Blockstream on upgrade — the same
/// silent-provider-change the fallback decision was written to prevent, one line
/// away. The deserialization defaults are frozen; only construction paths carry
/// the new pair.
#[test]
fn issue66_existing_config_omitting_primary_keeps_its_provider() {
    // [chain] stanza present, api_url omitted -> legacy default, no fallback.
    let chain: ChainConfig = toml::from_str("backend = \"esplora\"\n").unwrap();
    match chain {
        ChainConfig::Esplora {
            api_url,
            esplora_url_fallback,
            ..
        } => {
            assert_eq!(
                api_url, "https://mempool.space",
                "upgrading the binary must not move an existing config's chain provider"
            );
            assert_eq!(
                esplora_url_fallback, None,
                "and must not inject a third-party fallback it never chose"
            );
        }
        ChainConfig::Mock | ChainConfig::Bitcoind(_) | ChainConfig::Electrum(_) => {
            panic!("expected esplora")
        }
    }

    // [lightning] backend = "ldk", esplora_url omitted -> legacy default, no fallback.
    let ldk: LightningConfig = toml::from_str("backend = \"ldk\"\n").unwrap();
    match ldk {
        LightningConfig::Ldk {
            esplora_url,
            esplora_url_fallback,
            ..
        } => {
            assert_eq!(
                esplora_url, "https://mempool.space/api",
                "upgrading the binary must not move an existing config's LDK provider"
            );
            assert_eq!(esplora_url_fallback, None);
        }
        other => panic!("expected ldk, got {other:?}"),
    }
}

/// An explicit primary is always honoured, with or without a fallback.
#[test]
fn issue66_explicit_primary_is_never_overridden() {
    let chain: ChainConfig =
        toml::from_str("backend = \"esplora\"\napi_url = \"https://esplora.mine.internal\"\n")
            .unwrap();
    match chain {
        ChainConfig::Esplora {
            api_url,
            esplora_url_fallback,
            ..
        } => {
            assert_eq!(api_url, "https://esplora.mine.internal");
            assert_eq!(
                esplora_url_fallback, None,
                "an operator running their own Esplora must not silently gain a public one"
            );
        }
        ChainConfig::Mock | ChainConfig::Bitcoind(_) | ChainConfig::Electrum(_) => {
            panic!("expected esplora")
        }
    }
}

/// Fresh Full configs own the tip without retaining public explorer fallbacks.
/// Existing configs still use the frozen #66 deserialization defaults above.
#[test]
fn fresh_full_tier_config_owns_tip_without_public_explorers() {
    let dir = tempfile::tempdir().unwrap();
    let config =
        NodeConfig::default_for_tier(NodeTier::Full, dir.path().join("mnemonic.txt"), dir.path());

    match &config.lightning {
        LightningConfig::Ldk {
            esplora_url,
            esplora_url_fallback,
            ..
        } => {
            assert!(esplora_url.is_empty());
            assert!(esplora_url_fallback.is_none());
        }
        other => panic!("full tier must use LDK, got {other:?}"),
    }

    match &config.chain {
        ChainConfig::Bitcoind(rpc) => {
            rpc.validate().unwrap();
            assert_eq!(rpc.rpc_host, "127.0.0.1");
            assert_eq!(rpc.rpc_port, 8332);
            assert_eq!(
                rpc.cookie_file.as_deref(),
                Some(
                    default_core_data_dir(
                        CoreDataDirOs::current(),
                        std::env::var_os("HOME").as_deref(),
                        std::env::var_os("APPDATA").as_deref(),
                    )
                    .join(".cookie")
                    .as_path()
                )
            );
            assert!(rpc.rpc_user.is_none());
            assert!(rpc.rpc_password_file.is_none());
        }
        other => panic!("full tier must use bitcoind, got {other:?}"),
    }
    assert_eq!(
        config.lightning.bitcoin_network().as_deref(),
        Some("bitcoin")
    );
    let text = toml::to_string(&config).unwrap();
    assert!(!text.contains("blockstream.info"));
    assert!(!text.contains("mempool.space"));
    let loaded: NodeConfig = toml::from_str(&text).unwrap();
    assert!(matches!(loaded.chain, ChainConfig::Bitcoind(_)));
    assert!(
        matches!(loaded.lightning, LightningConfig::Ldk { esplora_url, esplora_url_fallback: None, .. } if esplora_url.is_empty())
    );
}

/// genome #66, half two: parsing an EXISTING config that names no fallback must
/// leave it unset. Injecting one would silently point an operator's node at a
/// third-party endpoint they never chose, disclosing its existence and query
/// pattern to a public service behind their back. Resilience is offered at
/// `init`, never imposed on a configuration already in service.
#[test]
fn chain_config_backcompat_api_url_only() {
    let toml = r#"
backend = "esplora"
api_url = "https://legacy.example.com"
"#;
    let config: ChainConfig = toml::from_str(toml).unwrap();
    match config {
        ChainConfig::Esplora {
            api_url,
            esplora_url_fallback,
            ..
        } => {
            assert_eq!(api_url, "https://legacy.example.com");
            assert_eq!(esplora_url_fallback, None);
        }
        ChainConfig::Mock | ChainConfig::Bitcoind(_) | ChainConfig::Electrum(_) => {
            panic!("expected esplora config")
        }
    }
}

#[test]
fn full_config_rejects_typo_in_nested_lightning() {
    // End-to-end: typo in a nested section within a full NodeConfig.
    let toml = r#"
[identity]
mnemonic_file = "m.txt"

[network]

[lightning]
backend = "lnbits"
api_url = "http://localhost:5000"
admin_kee = "deadbeef"

[chain]
backend = "mock"

[storage]
backend = "sqlite"
"#;
    let result: Result<NodeConfig, _> = toml::from_str(toml);
    assert!(
        result.is_err(),
        "Typo in nested lightning config must be rejected"
    );
}

// ── SEC3: settlement-verification boot assertion ──────────────────────────

#[test]
fn validate_rejects_settlement_off_on_non_mock_backend() {
    // A real (non-Mock) backend with verify_lightning_settlement = Some(false) must be
    // rejected — it silently downgrades the payment gate to preimage-only (Principle 2).
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Full, // Full tier uses a non-Mock Ldk backend
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    // Full tier defaults P2P and Lightning both to 0.0.0.0:9735; separate them
    // so this test isolates the settlement guard, not the port-collision guard.
    config.network.listen_addr = "0.0.0.0:9736".parse().unwrap();
    assert!(
        !matches!(config.lightning, LightningConfig::Mock { .. }),
        "precondition: Full tier must use a non-Mock backend"
    );
    config.payment_gate.verify_lightning_settlement = Some(false);

    let err = config.validate().unwrap_err();
    assert!(
        err.to_string().contains("verify_lightning_settlement"),
        "got: {err}"
    );
}

#[test]
fn validate_allows_settlement_off_on_mock_backend() {
    // Mock backend may disable settlement verification — there is no real Lightning
    // payment to settle, so this is not a downgrade.
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light, // Light tier uses a Mock backend
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    assert!(matches!(config.lightning, LightningConfig::Mock { .. }));
    config.payment_gate.verify_lightning_settlement = Some(false);

    assert!(
        config.validate().is_ok(),
        "Mock + settlement-off must be allowed"
    );
}

// 2d (review #3): relay/price-open admission is settlement-gated, so it must fail
// closed on a Mock backend (settlement resolves off by default) unless the
// operator explicitly opts in. A Mock relay/price-open node that silently ran
// would admit unsettled/forged proofs.
#[test]
fn validate_rejects_relay_enabled_with_mock_settlement_off() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    assert!(matches!(config.lightning, LightningConfig::Mock { .. }));
    config.relay.enabled = true; // settlement defaults OFF for Mock → must bail
    let err = config.validate().unwrap_err();
    assert!(
        err.to_string().contains("verify_lightning_settlement"),
        "got: {err}"
    );
    assert!(err.to_string().contains("relay"), "got: {err}");
}

#[test]
fn validate_rejects_price_open_with_mock_settlement_off() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    assert!(matches!(config.lightning, LightningConfig::Mock { .. }));
    config.admission_mode = konsensus_message::ReachabilityMode::PriceOpen;
    let err = config.validate().unwrap_err();
    assert!(
        err.to_string().contains("verify_lightning_settlement"),
        "got: {err}"
    );
    assert!(err.to_string().contains("price_open"), "got: {err}");
}

#[test]
fn validate_allows_relay_on_mock_with_explicit_settlement_on() {
    // The explicit dev/smoke escape: setting verify_lightning_settlement = true
    // on a Mock backend opts into the settlement-verification path (the mock's
    // own settled-keysend path), so relay/price-open may be mounted for testing.
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    assert!(matches!(config.lightning, LightningConfig::Mock { .. }));
    config.relay.enabled = true;
    config.admission_mode = konsensus_message::ReachabilityMode::PriceOpen;
    config.payment_gate.verify_lightning_settlement = Some(true);
    assert!(
        config.validate().is_ok(),
        "Mock + relay/price_open + explicit settlement-on must be allowed (dev escape)"
    );
}

#[test]
fn validate_allows_settlement_on_with_non_mock_backend() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Full,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    // Full tier defaults P2P and Lightning both to 0.0.0.0:9735; separate them
    // so a clean settlement-on config validates without tripping the
    // port-collision guard.
    config.network.listen_addr = "0.0.0.0:9736".parse().unwrap();
    config.payment_gate.verify_lightning_settlement = Some(true);

    assert!(
        config.validate().is_ok(),
        "non-Mock + settlement-on must be allowed"
    );
}

#[test]
fn configured_endpoint_reports_its_source_and_blank_advertised_is_unset() {
    let mut net = NetworkConfig {
        listen_addr: "0.0.0.0:9000".parse().unwrap(),
        ..Default::default()
    };
    assert_eq!(
        net.configured_endpoint(),
        None,
        "wildcard alone needs discovery"
    );
    net.advertised_addr = Some("   ".into());
    assert_eq!(
        net.configured_endpoint(),
        None,
        "a blank advertised_addr is unset"
    );
    net.listen_addr = "192.168.1.5:9000".parse().unwrap();
    assert_eq!(
        net.configured_endpoint(),
        Some(("192.168.1.5:9000".into(), "listen"))
    );
    net.advertised_addr = Some(" node.example.org:9000 ".into());
    assert_eq!(
        net.configured_endpoint(),
        Some(("node.example.org:9000".into(), "advertised"))
    );
    // A stun_server never changes the configured endpoint.
    net.stun_server = Some("stun:stun.example.org:3478".into());
    assert_eq!(
        net.configured_endpoint(),
        Some(("node.example.org:9000".into(), "advertised"))
    );
}

#[test]
fn stun_server_is_parsed_and_validated() {
    use crate::config::parse_stun_server;
    assert_eq!(
        parse_stun_server("stun:stun.example.org:3478").unwrap(),
        "stun.example.org:3478"
    );
    assert_eq!(
        parse_stun_server(" 203.0.113.7:3478 ").unwrap(),
        "203.0.113.7:3478"
    );
    assert_eq!(
        parse_stun_server("stun:[2001:db8::1]:3478").unwrap(),
        "[2001:db8::1]:3478"
    );
    for bad in [
        "",
        "stun:",
        "stun:host",
        "host:0",
        "host:99999",
        "host:x",
        ":3478",
        "bad host:3478",
        "[nope]:3478",
        "a/b:1",
        "stuns:stun.example.org:5349",
        "STUNS:stun.example.org:5349",
        "stuns:[2001:db8::1]:3478",
    ] {
        assert!(parse_stun_server(bad).is_err(), "{bad:?} must be rejected");
    }
    let stuns_err = parse_stun_server("stuns:stun.example.org:5349").unwrap_err();
    assert!(
        stuns_err.contains("stuns:") && stuns_err.contains("not supported"),
        "clear reason, got {stuns_err}"
    );
    let mut net = NetworkConfig::default();
    assert_eq!(net.stun_server_addr(), Ok(None));
    net.stun_server = Some("  ".into());
    assert_eq!(net.stun_server_addr(), Ok(None));
    net.stun_server = Some("stun:h.example:3478".into());
    assert_eq!(net.stun_server_addr(), Ok(Some("h.example:3478".into())));
    net.stun_server = Some("stuns:h.example:5349".into());
    assert!(net.stun_server_addr().unwrap_err().contains("stuns:"));
    net.stun_server = Some("h.example".into());
    assert!(net.stun_server_addr().is_err());
    let toml_net: NetworkConfig = toml::from_str("stun_server = \"stun:h.example:3478\"").unwrap();
    assert_eq!(toml_net.stun_server.as_deref(), Some("stun:h.example:3478"));
}

#[test]
fn introduction_endpoint_prefers_advertised_and_skips_wildcards() {
    let mut net = NetworkConfig {
        listen_addr: "0.0.0.0:9000".parse().unwrap(),
        ..Default::default()
    };
    assert_eq!(
        net.configured_endpoint(),
        None,
        "a wildcard bind is not dialable"
    );
    net.listen_addr = "192.168.1.5:9000".parse().unwrap();
    assert_eq!(
        net.configured_endpoint().map(|e| e.0).as_deref(),
        Some("192.168.1.5:9000")
    );
    net.advertised_addr = Some(" node.example.org:9000 ".into());
    assert_eq!(
        net.configured_endpoint().map(|e| e.0).as_deref(),
        Some("node.example.org:9000")
    );
    let toml_net: NetworkConfig = toml::from_str("advertised_addr = \"n.example:1\"").unwrap();
    assert_eq!(toml_net.advertised_addr.as_deref(), Some("n.example:1"));
}

#[test]
fn introduction_network_normalizes_ldk_names() {
    for (configured, canonical) in [
        ("mainnet", Some("bitcoin")),
        ("BITCOIN", Some("bitcoin")),
        ("testnet3", Some("testnet")),
        ("Testnet", Some("testnet")),
        ("Signet", Some("signet")),
        ("Regtest", Some("regtest")),
        ("unknown", None),
    ] {
        let config: LightningConfig =
            toml::from_str(&format!("backend = \"ldk\"\nnetwork = \"{configured}\"\n")).unwrap();
        assert_eq!(
            config.bitcoin_network().as_deref(),
            canonical,
            "{configured}"
        );
    }
}

/// `network` as published by `GET /api/v1/bootstrap/state` for this
/// `[lightning]` section, built the way bootstrap mode builds it.
async fn bootstrap_state_network(lightning_toml: &str) -> Option<String> {
    use tower::ServiceExt;
    let lightning: LightningConfig = toml::from_str(lightning_toml).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let pairing = std::sync::Arc::new(
        konsensus_api::pairing::PairingService::open(dir.path(), String::new(), false)
            .unwrap()
            .without_stdout_code(),
    );
    let state = std::sync::Arc::new(
        konsensus_api::bootstrap::BootstrapState::new(
            konsensus_api::bootstrap::DataDirLayout::new(dir.path()),
            pairing,
        )
        .with_network(lightning.bitcoin_network()),
    );
    let response = konsensus_api::bootstrap::build_bootstrap_router(state)
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/bootstrap/state")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 8192)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    body.get("network").map(|network| {
        network
            .as_str()
            .expect("network is a string when present")
            .to_owned()
    })
}

#[tokio::test]
async fn bootstrap_state_publishes_the_canonical_network_for_each_backend() {
    let cln = |network: &str| {
        format!(
            "backend = \"cln\"\nrest_url = \"https://127.0.0.1:3010\"\n\
             ca_cert_path = \"/tmp/ca.pem\"\nrune_file = \"/tmp/rune\"\n\
             network = \"{network}\"\n"
        )
    };
    let ldk = |network: &str| format!("backend = \"ldk\"\nnetwork = \"{network}\"\n");
    // LDK and CLN state a network: canonical names, the `mainnet` and
    // `testnet3` aliases and any letter case all publish the canonical name.
    for (configured, canonical) in [
        ("bitcoin", Some("bitcoin")),
        ("mainnet", Some("bitcoin")),
        ("Bitcoin", Some("bitcoin")),
        ("MAINNET", Some("bitcoin")),
        ("testnet", Some("testnet")),
        ("testnet3", Some("testnet")),
        ("Testnet3", Some("testnet")),
        ("signet", Some("signet")),
        ("Signet", Some("signet")),
        ("SIGNET", Some("signet")),
        ("regtest", Some("regtest")),
        ("Regtest", Some("regtest")),
        // Not one of the four published names: the field is left out.
        ("testnet4", None),
        ("my custom chain", None),
        ("", None),
    ] {
        for (backend, section) in [("ldk", ldk(configured)), ("cln", cln(configured))] {
            assert_eq!(
                bootstrap_state_network(&section).await.as_deref(),
                canonical,
                "{backend} network = {configured:?}"
            );
        }
    }
    // LND and LNbits do not state a network: the field is left out.
    for section in [
        "backend = \"lnd\"\napi_url = \"https://127.0.0.1:8080\"\nmacaroon_hex = \"00\"\n",
        "backend = \"lnbits\"\napi_url = \"https://127.0.0.1:5000\"\nadmin_key = \"k\"\n",
    ] {
        assert_eq!(bootstrap_state_network(section).await, None, "{section}");
    }
    // Mock backends pay on regtest.
    for section in [
        "backend = \"mock\"\n",
        "backend = \"shared_mock\"\nledger_path = \"/tmp/ledger\"\n",
    ] {
        assert_eq!(
            bootstrap_state_network(section).await.as_deref(),
            Some("regtest"),
            "{section}"
        );
    }
}

#[test]
fn sponsor_is_off_by_default_and_clamped_to_the_spec() {
    let cfg: SponsorConfig = toml::from_str("").unwrap();
    assert!(!cfg.enabled);
    assert!(!cfg.policy().unwrap().enabled);
    let on: SponsorConfig = toml::from_str(
        "enabled = true\ngift_sats = 20000\nfee_sats = 100\npurse_sats = 100000\nkits_per_day = 2",
    )
    .unwrap();
    let p = on.policy().unwrap();
    assert_eq!(
        (p.gift_msat, p.fee_msat, p.purse_msat, p.kits_per_day),
        (20_000_000, 100_000, 100_000_000, 2)
    );
    for bad in [
        "enabled = true\ngift_sats = 50000\nfee_sats = 100",
        "enabled = true\npurse_sats = 200000",
        "enabled = true\nkits_per_day = 5",
        "enabled = true\nfee_sats = 1000",
    ] {
        let cfg: SponsorConfig = toml::from_str(bad).unwrap();
        assert!(cfg.policy().is_err(), "{bad}");
    }
    assert!(
        toml::from_str::<SponsorConfig>("enabled = true\nfree_lane = true").is_err(),
        "unknown keys refused"
    );
}

#[test]
fn channel_fee_subsidy_defaults_to_zero_ceiling() {
    let default = serde_json::to_value(crate::config::SubsidyConfig::default()).unwrap();
    assert_eq!(default["max_funding_fee_rate_sat_per_vb"], 0);
    let old_config: crate::config::SubsidyConfig = serde_json::from_value(serde_json::json!({
        "enabled": true, "max_channel_sats": 50_000, "max_total_budget_sats": 100_000,
        "allowlist": ["01".repeat(32)]
    }))
    .unwrap();
    assert_eq!(
        serde_json::to_value(old_config).unwrap()["max_funding_fee_rate_sat_per_vb"],
        0
    );
}

#[test]
fn calls_stun_listen_is_off_by_default_and_parses() {
    let base = r#"
[identity]
mnemonic_file = "/tmp/m.txt"
[network]
[lightning]
backend = "mock"
[chain]
backend = "mock"
[storage]
backend = "sqlite"
"#;
    let off: NodeConfig = toml::from_str(base).unwrap();
    assert!(
        off.calls.stun_listen.is_none(),
        "no STUN socket unless the owner sets one"
    );

    let on: NodeConfig = toml::from_str(&format!(
        "{base}\n[calls]\nstun_listen = \"0.0.0.0:3478\"\n"
    ))
    .unwrap();
    assert_eq!(on.calls.stun_listen, Some("0.0.0.0:3478".parse().unwrap()));

    assert!(toml::from_str::<NodeConfig>(&format!(
        "{base}\n[calls]\nturn_listen = \"0.0.0.0:3478\"\n"
    ))
    .is_err());
    assert!(toml::from_str::<NodeConfig>(&format!(
        "{base}\n[calls]\nstun_listen = \"not-an-addr\"\n"
    ))
    .is_err());
}

#[test]
fn call_media_limits_default_to_the_fixed_limits_and_stay_in_bounds() {
    let base = r#"
[identity]
mnemonic_file = "/tmp/m.txt"
[network]
[lightning]
backend = "mock"
[chain]
backend = "mock"
[storage]
backend = "sqlite"
"#;
    let unset: NodeConfig = toml::from_str(base).unwrap();
    assert_eq!(unset.calls.media_limits(), konsensus_api::call_media::MediaLimits::default());
    assert_eq!(unset.calls.media_max_frames_per_second, 100);
    assert_eq!(unset.calls.media_max_bytes_per_second, 65536);
    assert!(!unset.calls.media_drop_bulk_over_share);
    assert_eq!(crate::config::CallsConfig::default().media_limits(), unset.calls.media_limits());

    let tier: NodeConfig = toml::from_str(&format!(
        "{base}\n[calls]\nmedia_max_frames_per_second = 160\nmedia_max_bytes_per_second = 262144\nmedia_drop_bulk_over_share = true\n"
    ))
    .unwrap();
    assert!(tier.calls.media_limits().drop_bulk_over_share);
    assert_eq!(tier.calls.media_limits().max_frames_per_second, 160);
    assert_eq!(tier.calls.media_limits().max_bytes_per_second, 262_144);

    for bad in [
        "media_max_frames_per_second = 99",
        "media_max_frames_per_second = 1001",
        "media_max_bytes_per_second = 65535",
        "media_max_bytes_per_second = 1048577",
    ] {
        assert!(toml::from_str::<NodeConfig>(&format!("{base}\n[calls]\n{bad}\n")).is_err(), "{bad} must be refused");
    }
}

#[test]
fn bitcoind_config_accepts_file_auth_and_rejects_inline_secrets() {
    for auth in [
        "cookie_file = '/tmp/bitcoin.cookie'",
        "rpc_user = 'bitsov'\nrpc_password_file = '/tmp/rpc.pass'",
    ] {
        let parsed: ChainConfig = toml::from_str(&format!(
            "backend = 'bitcoind'\nrpc_host = '127.0.0.1'\nrpc_port = 18443\n{auth}"
        ))
        .expect("file-authenticated Bitcoin Core must be supported");
        assert_eq!(parsed.backend_name(), "bitcoind");
    }
    for auth in [
        "rpc_user = 'bitsov'\nrpc_password = 'INLINE_SECRET'",
        "cookie = 'user:INLINE_SECRET'",
        "rpc_url = 'http://user:INLINE_SECRET@localhost:18443'",
    ] {
        assert!(toml::from_str::<ChainConfig>(&format!(
            "backend = 'bitcoind'\nrpc_host = '127.0.0.1'\nrpc_port = 18443\n{auth}"
        ))
        .is_err());
    }
}

#[test]
fn rejected_inline_rpc_secret_is_absent_from_startup_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.toml");
    let mut config =
        NodeConfig::default_for_tier(NodeTier::Full, dir.path().join("mnemonic"), dir.path());
    config.chain = ChainConfig::Mock;
    let content = toml::to_string(&config).unwrap().replace(
        "backend = \"mock\"",
        "backend = \"bitcoind\"\nrpc_password = \"NEVER_LOG_THIS_PASSWORD\"",
    );
    std::fs::write(&path, content).unwrap();
    let error = NodeConfig::load(&path).unwrap_err();
    assert!(!format!("{error:?}").contains("NEVER_LOG_THIS_PASSWORD"));
    assert!(!format!("{error:#}").contains("NEVER_LOG_THIS_PASSWORD"));
}

#[test]
fn electrum_config_accepts_explicit_servers_and_operator() {
    for (url, operator) in [
        ("tcp://127.0.0.1:50001", ""),
        ("tcp://192.168.1.2:50001", "operator = 'own'"),
        ("tcp://[::1]:50001", ""),
        ("ssl://electrum.example:50002", "operator = 'third_party'"),
    ] {
        let parsed: ChainConfig = toml::from_str(&format!(
            "backend = 'electrum'\nserver_url = '{url}'\n{operator}"
        ))
        .unwrap();
        assert_eq!(parsed.backend_name(), "electrum");
    }
}

#[test]
fn electrum_config_rejects_onion_servers_without_a_proxy_setting() {
    for scheme in ["tcp", "ssl"] {
        for host in ["server.onion", "SERVER.ONION", "server.OnIoN"] {
            let url = format!("{scheme}://{host}:50001");
            let error = toml::from_str::<ChainConfig>(&format!(
                "backend = 'electrum'\nserver_url = '{url}'"
            ))
            .expect_err(&format!("accepted {url}"));
            assert!(
                error.to_string().contains(
                    "Tor/.onion Electrum servers are not supported yet: no proxy setting"
                ),
                "{url}: {error}"
            );
        }
    }
}

#[test]
fn electrum_config_rejects_missing_invalid_or_fallback_settings() {
    for fields in [
        "",
        "server_url = ''",
        "server_url = 'tcp://8.8.8.8:50001'",
        "server_url = 'tcp://electrum.example:50001'",
        "server_url = 'http://127.0.0.1:50001'",
        "server_url = 'ssl://user:secret@electrum.example:50002'",
        "server_url = 'ssl://electrum.example:0'",
        "server_url = 'ssl://electrum.example'",
        "server_url = 'ssl://electrum.example:50002/path'",
        "server_url = 'ssl://electrum.example:50002'\noperator = 'trusted'",
        "server_url = 'tcp://127.0.0.1:50001'\nesplora_url_fallback = 'https://example.invalid'",
    ] {
        assert!(
            toml::from_str::<ChainConfig>(&format!("backend = 'electrum'\n{fields}")).is_err(),
            "accepted {fields}"
        );
    }
}

#[test]
fn logging_config_accepts_bounded_rotation_settings() {
    let config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    let mut value = toml::Value::try_from(config).unwrap();
    value.as_table_mut().unwrap().insert(
        "logging".into(),
        toml::from_str::<toml::Value>("max_file_size_bytes = 128\nmax_files = 3").unwrap(),
    );
    let parsed: Result<NodeConfig, _> = value.try_into();
    let parsed = parsed.expect("logging rotation settings must be accepted");
    assert_eq!(parsed.logging.max_file_size_bytes.get(), 128);
    assert_eq!(parsed.logging.max_files.get(), 3);
}

#[test]
fn logging_config_defaults_partial_sections_and_rejects_invalid_limits() {
    use konsensus_core::logging::LoggingConfig;
    let config: LoggingConfig = toml::from_str("max_files = 2").unwrap();
    assert_eq!(config.max_files.get(), 2);
    assert_eq!(config.max_file_size_bytes.get(), 10 * 1024 * 1024);
    let config: LoggingConfig = toml::from_str("max_file_size_bytes = 128").unwrap();
    assert_eq!(config.max_files.get(), 5);
    for invalid in [
        "max_files = 0",
        "max_file_size_bytes = 0",
        "max_files = -1",
        "max_size = 128",
    ] {
        assert!(toml::from_str::<LoggingConfig>(invalid).is_err());
    }
}

#[test]
fn issue204_chain_accepts_api_url_fallback_alias() {
    let chain: ChainConfig = toml::from_str(
        r#"
backend = "esplora"
api_url = "https://primary.invalid"
api_url_fallback = "https://fallback.invalid/api"
"#,
    )
    .unwrap();
    assert!(
        matches!(chain, ChainConfig::Esplora { esplora_url_fallback: Some(url), .. } if url == "https://fallback.invalid/api")
    );
}

#[test]
fn issue204_chain_fallback_resolution_keeps_primary_and_reuses_ldk() {
    let chain: ChainConfig =
        toml::from_str("backend = 'esplora'\napi_url = 'https://chain.invalid'\n").unwrap();
    let ldk: LightningConfig = toml::from_str("backend = 'ldk'\nesplora_url = 'https://ldk.invalid/api'\nesplora_url_fallback = 'https://backup.invalid/api'\n").unwrap();
    assert_eq!(
        chain.esplora_fallbacks(&ldk),
        vec!["https://ldk.invalid/api", "https://backup.invalid/api"]
    );
    let explicit: ChainConfig =
        toml::from_str("backend = 'esplora'\napi_url_fallback = 'https://explicit.invalid'\n")
            .unwrap();
    assert_eq!(
        explicit.esplora_fallbacks(&ldk),
        vec!["https://explicit.invalid"]
    );
    assert!(chain
        .esplora_fallbacks(&LightningConfig::Mock {
            initial_balance_msat: 0
        })
        .is_empty());
}

#[test]
fn oauth_credentials_files_are_explicit_and_optional() {
    let chain: ChainConfig = toml::from_str("backend = 'esplora'\napi_url = 'https://paid.invalid/api'\ncredentials_file = '/private/chain.toml'").unwrap();
    assert!(
        matches!(chain, ChainConfig::Esplora { credentials_file: Some(path), .. } if path == std::path::Path::new("/private/chain.toml"))
    );
    let ldk: LightningConfig =
        toml::from_str("backend = 'ldk'\ncredentials_file = '/private/ldk.toml'").unwrap();
    assert!(
        matches!(ldk, LightningConfig::Ldk { credentials_file: Some(path), .. } if path == std::path::Path::new("/private/ldk.toml"))
    );
    let chain: ChainConfig = toml::from_str("backend = 'esplora'").unwrap();
    assert!(matches!(
        chain,
        ChainConfig::Esplora {
            credentials_file: None,
            ..
        }
    ));
    let ldk: LightningConfig = toml::from_str("backend = 'ldk'").unwrap();
    assert!(matches!(
        ldk,
        LightningConfig::Ldk {
            credentials_file: None,
            ..
        }
    ));
}

#[test]
fn ldk_sync_intervals_parse_and_round_trip() {
    let input = r#"
backend = "ldk"
onchain_wallet_sync_interval_secs = 600
lightning_wallet_sync_interval_secs = 60
fee_rate_cache_update_interval_secs = 1800
"#;
    let lightning: LightningConfig = toml::from_str(input).expect("accept optional sync intervals");
    let output = toml::to_string(&lightning).unwrap();
    for setting in [
        "onchain_wallet_sync_interval_secs = 600",
        "lightning_wallet_sync_interval_secs = 60",
        "fee_rate_cache_update_interval_secs = 1800",
    ] {
        assert!(output.contains(setting), "missing {setting}: {output}");
    }
}

#[test]
fn ldk_sync_intervals_validate_each_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let mnemonic = dir.path().join("mnemonic");
    std::fs::write(&mnemonic, "test mnemonic").unwrap();
    for field in [
        "onchain_wallet_sync_interval_secs",
        "lightning_wallet_sync_interval_secs",
        "fee_rate_cache_update_interval_secs",
    ] {
        for value in [0, 9, 10, 3600, 3601, i64::MAX] {
            let mut config =
                NodeConfig::default_for_tier(NodeTier::Full, mnemonic.clone(), dir.path());
            config.lightning =
                toml::from_str(&format!("backend = \"ldk\"\n{field} = {value}\n")).unwrap();
            let result = config.validate();
            if (10..=3600).contains(&value) {
                result.unwrap_or_else(|e| panic!("{field}={value}: {e}"));
            } else {
                let error = result.unwrap_err().to_string();
                assert!(error.contains(field), "{field}={value}: {error}");
                assert!(error.contains("10") && error.contains("3600"), "{error}");
            }
        }
    }
}

#[test]
fn ldk_sync_intervals_reject_bad_types_and_unknown_keys() {
    for field in [
        "onchain_wallet_sync_interval_secs",
        "lightning_wallet_sync_interval_secs",
        "fee_rate_cache_update_interval_secs",
    ] {
        for value in ["-1", "10.5", "true", "\"600\""] {
            assert!(toml::from_str::<LightningConfig>(&format!(
                "backend = \"ldk\"\n{field} = {value}\n"
            ))
            .is_err());
        }
        assert!(toml::from_str::<LightningConfig>(&format!(
            "backend = \"ldk\"\n{field}_typo = 600\n"
        ))
        .is_err());
    }
}

#[test]
fn ldk_sync_intervals_reach_esplora_config_with_independent_defaults() {
    use ldk_node::config::{BackgroundSyncConfig, EsploraSyncConfig};
    let omitted: LightningConfig = toml::from_str("backend = 'ldk'").unwrap();
    assert_eq!(
        omitted.esplora_sync_intervals().to_sync_config().unwrap(),
        EsploraSyncConfig::default()
    );
    let serialized = toml::to_string(&omitted).unwrap();
    assert!(!serialized.contains("_interval_secs"));
    for (settings, expected) in [
        ("", (80, 30, 600)),
        ("onchain_wallet_sync_interval_secs = 600", (600, 30, 600)),
        ("lightning_wallet_sync_interval_secs = 60", (80, 60, 600)),
        ("fee_rate_cache_update_interval_secs = 1800", (80, 30, 1800)),
        ("onchain_wallet_sync_interval_secs = 600\nlightning_wallet_sync_interval_secs = 60\nfee_rate_cache_update_interval_secs = 1800", (600, 60, 1800)),
    ] {
        let lightning: LightningConfig = toml::from_str(&format!("backend = 'ldk'\n{settings}")).unwrap();
        assert_eq!(lightning.esplora_sync_intervals().to_sync_config().unwrap(), EsploraSyncConfig {
            background_sync_config: Some(BackgroundSyncConfig {
                onchain_wallet_sync_interval_secs: expected.0,
                lightning_wallet_sync_interval_secs: expected.1,
                fee_rate_cache_update_interval_secs: expected.2,
            }),
        });
    }
}

#[test]
fn private_forwarding_is_opt_in_and_round_trips() {
    for (setting, expected) in [
        ("", false),
        ("forward_to_private_channels = false", false),
        ("forward_to_private_channels = true", true),
    ] {
        let config: LightningConfig =
            toml::from_str(&format!("backend = 'ldk'\n{setting}")).unwrap();
        let serialized = toml::to_string(&config).unwrap();
        let table: toml::Value = toml::from_str(&serialized).unwrap();
        assert_eq!(
            table["forward_to_private_channels"].as_bool(),
            Some(expected)
        );
        let round_trip: LightningConfig = toml::from_str(&serialized).unwrap();
        assert_eq!(toml::to_string(&round_trip).unwrap(), serialized);
    }
}

#[test]
fn private_forwarding_rejects_non_boolean_values() {
    for value in ["1", "'true'", "[]"] {
        assert!(toml::from_str::<LightningConfig>(&format!(
            "backend = 'ldk'\nforward_to_private_channels = {value}"
        ))
        .is_err());
    }
}

#[test]
fn our_to_self_delay_is_omitted_by_default_and_round_trips() {
    let omitted: LightningConfig = toml::from_str("backend = 'ldk'").unwrap();
    assert!(matches!(
        omitted,
        LightningConfig::Ldk {
            our_to_self_delay_blocks: None,
            ..
        }
    ));
    assert!(!toml::to_string(&omitted)
        .unwrap()
        .contains("our_to_self_delay"));
    let full = NodeConfig::default_for_tier(
        NodeTier::Full,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    assert!(!toml::to_string(&full)
        .unwrap()
        .contains("our_to_self_delay"));

    let config: LightningConfig =
        toml::from_str("backend = 'ldk'\nour_to_self_delay_blocks = 288").unwrap();
    assert!(matches!(
        config,
        LightningConfig::Ldk {
            our_to_self_delay_blocks: Some(288),
            ..
        }
    ));
    let serialized = toml::to_string(&config).unwrap();
    let round_trip: LightningConfig = toml::from_str(&serialized).unwrap();
    assert_eq!(toml::to_string(&round_trip).unwrap(), serialized);
}

#[test]
fn our_to_self_delay_rejects_non_u16_values_at_parse() {
    for value in ["-1", "65536", "288.0", "'288'", "true"] {
        assert!(
            toml::from_str::<LightningConfig>(&format!(
                "backend = 'ldk'\nour_to_self_delay_blocks = {value}"
            ))
            .is_err(),
            "{value}"
        );
    }
    assert!(toml::from_str::<LightningConfig>("backend = 'ldk'\nour_to_self_delay = 288").is_err());
}

#[test]
fn our_to_self_delay_validation_bounds_precede_node_startup() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    config.payment_gate.verify_lightning_settlement = Some(true);
    for (setting, accepted) in [
        ("", true),
        ("our_to_self_delay_blocks = 0", false),
        ("our_to_self_delay_blocks = 143", false),
        ("our_to_self_delay_blocks = 144", true),
        ("our_to_self_delay_blocks = 288", true),
        ("our_to_self_delay_blocks = 2016", true),
        ("our_to_self_delay_blocks = 2017", false),
        ("our_to_self_delay_blocks = 65535", false),
    ] {
        config.lightning = toml::from_str(&format!("backend = 'ldk'\n{setting}")).unwrap();
        match config.validate() {
            Ok(()) => assert!(accepted, "{setting} must be refused"),
            Err(error) => {
                assert!(!accepted, "{setting}: {error}");
                assert!(
                    error
                        .to_string()
                        .contains("our_to_self_delay_blocks must be between 144 and 2016"),
                    "{setting}: {error}"
                );
            }
        }
    }
}

#[test]
fn home_to_self_delay_defaults_and_explicit_values() {
    for (setting, expected) in [
        ("", 2016),
        ("our_to_self_delay_blocks = 288", 288),
        ("our_to_self_delay_blocks = 500", 500),
        ("our_to_self_delay_blocks = 2016", 2016),
    ] {
        let mut config: LightningConfig =
            toml::from_str(&format!("backend = 'ldk'\n{setting}")).unwrap();
        config.apply_home_to_self_delay(true).unwrap();
        assert!(
            matches!(config, LightningConfig::Ldk { our_to_self_delay_blocks: Some(value), .. } if value == expected)
        );
    }
}

#[test]
fn home_to_self_delay_refuses_below_floor_and_above_peer_limit() {
    for value in [0, 143, 144, 200, 287, 2017, u16::MAX] {
        let mut config: LightningConfig = toml::from_str(&format!(
            "backend = 'ldk'\nour_to_self_delay_blocks = {value}"
        ))
        .unwrap();
        let error = config
            .apply_home_to_self_delay(true)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("lightning.our_to_self_delay_blocks"),
            "{error}"
        );
        assert!(error.contains("288") && error.contains("2016"), "{error}");
    }
}

#[test]
fn non_home_and_hub_service_to_self_delay_keep_w0_policy() {
    for (home, service) in [(false, false), (false, true), (true, true)] {
        for (setting, expected) in [
            ("", None),
            ("our_to_self_delay_blocks = 200", Some(200)),
            ("our_to_self_delay_blocks = 500", Some(500)),
        ] {
            let mut config: LightningConfig = toml::from_str(&format!("backend = 'ldk'\n{setting}\n[lsps2_service]\nenabled = {service}\nrequire_token = 'test'")).unwrap();
            config.apply_home_to_self_delay(home).unwrap();
            assert!(
                matches!(config, LightningConfig::Ldk { our_to_self_delay_blocks, .. } if our_to_self_delay_blocks == expected)
            );
        }
    }
}

#[test]
fn lsps2_service_is_opt_in_and_round_trips() {
    let omitted: LightningConfig = toml::from_str("backend = 'ldk'").unwrap();
    let table: toml::Value = toml::from_str(&toml::to_string(&omitted).unwrap()).unwrap();
    assert_eq!(table["lsps2_service"]["enabled"].as_bool(), Some(false));
    let config: LightningConfig = toml::from_str("backend = 'ldk'\n[lsps2_service]\nenabled = true\nrequire_token = 'pilot-secret'\nforwarding_fee_ppm = 500\nforwarding_fee_base_msat = 1000").unwrap();
    let serialized = toml::to_string(&config).unwrap();
    let round_trip: LightningConfig = toml::from_str(&serialized).unwrap();
    assert_eq!(toml::to_string(&round_trip).unwrap(), serialized);
    assert!(!format!("{config:?}").contains("pilot-secret"));
}

#[test]
fn lsps2_service_rejects_unknown_or_mistyped_fields() {
    for settings in [
        "enabled = 'true'",
        "forwarding_fee_ppm = -1",
        "forwarding_fee_base_msat = 4294967296",
        "advertise_service = true",
        "client_trusts_lsp = true",
        "require_tokne = 'secret'",
    ] {
        assert!(
            toml::from_str::<LightningConfig>(&format!(
                "backend = 'ldk'\n[lsps2_service]\n{settings}"
            ))
            .is_err(),
            "{settings}"
        );
    }
}

#[test]
fn lsps2_service_validation_precedes_node_startup() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/nonexistent-mnemonic"),
        Path::new("/tmp"),
    );
    config.lightning = toml::from_str("backend = 'ldk'\n[lsps2_service]\nenabled = true\nrequire_token = 'secret'\n[liquidity]\nenabled = true").unwrap();
    assert!(config
        .validate()
        .unwrap_err()
        .to_string()
        .contains("mutually exclusive"));
}

#[test]
fn dos_edge_partial_config_uses_defaults_and_rejects_typos() {
    let limits: konsensus_message::DosEdgeConfig =
        toml::from_str("max_handshakes = 16\ncookie_threshold = 8\nconnections_per_second = 3.0")
            .unwrap();
    assert_eq!(limits.max_handshakes, 16);
    assert_eq!(limits.cookie_threshold, 8);
    assert_eq!(limits.connection_burst, 40);
    assert!(limits.validate().is_ok());
    assert!(toml::from_str::<konsensus_message::DosEdgeConfig>("max_handshake = 16").is_err());
}

#[test]
fn node_validation_rejects_unsafe_dos_edge_before_startup() {
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/tmp/unused-mnemonic"),
        std::path::Path::new("/tmp/unused-dos-edge"),
    );
    config.dos_edge.cookie_threshold = config.dos_edge.max_handshakes;
    assert!(config
        .validate()
        .unwrap_err()
        .to_string()
        .contains("dos_edge"));
}

#[test]
fn tower_clients_default_off_and_strict_decision_neutral_config() {
    let base = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    assert!(base.tower.clients.is_empty());
    let text = toml::to_string(&base).unwrap();
    let key = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    let configured = format!(
        "{text}\n[tower.clients.friend]\nnode_id = '{key}'\nendpoint = 'guard.example:9736'\n"
    );
    let parsed: NodeConfig = toml::from_str(&configured).unwrap();
    assert_eq!(parsed.tower.clients.len(), 1);
    parsed.tower.validate().unwrap();
    for field in [
        "unknown = true",
        "price_msat = 1",
        "max_spend_msat_per_day = 10",
    ] {
        assert!(toml::from_str::<NodeConfig>(&format!("{configured}\n{field}\n")).is_err());
    }
    assert!(toml::from_str::<konsensus_lightning::tower::TowerConfig>("unknown = true").is_err());
    let mut bad = parsed.tower.clone();
    bad.clients.get_mut("friend").unwrap().node_id = "not-a-key".into();
    assert!(bad.validate().is_err());
    bad = parsed.tower.clone();
    bad.clients.get_mut("friend").unwrap().endpoint = "https://guard.example:9736".into();
    assert!(bad.validate().is_err());
    bad = parsed.tower.clone();
    bad.clients
        .insert("duplicate".into(), bad.clients["friend"].clone());
    assert!(bad.validate().is_err());
}

#[test]
fn tower_clients_reject_unsupported_backend_and_more_than_five() {
    let mut base = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    let entry = konsensus_lightning::tower::TowerEndpoint {
        node_id: "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5".into(),
        endpoint: "guard.example:9736".into(),
    };
    base.tower.clients.insert("friend".into(), entry.clone());
    let error = base.validate().unwrap_err().to_string();
    assert!(error.contains("embedded LDK"), "{error}");
    for n in 0..5 {
        base.tower
            .clients
            .insert(format!("friend-{n}"), entry.clone());
    }
    assert!(base
        .tower
        .validate()
        .unwrap_err()
        .to_string()
        .contains("at most five"));
}

fn assert_debug_redacted(value: &impl std::fmt::Debug, secrets: &[&str], visible: &[&str]) {
    for output in [format!("{value:?}"), format!("{value:#?}")] {
        for secret in secrets {
            assert!(!output.contains(secret), "credential leaked through Debug");
        }
        assert!(output.contains("<redacted>"));
        for field in visible {
            assert!(output.contains(field), "missing diagnostic field: {field}");
        }
    }
}

#[test]
fn lightning_debug_redacts_credentials_for_all_real_backends() {
    for (input, secrets, visible) in [
        (
            r#"backend = "lnd"
api_url = "https://localhost:8080"
macaroon_hex = "deadbeef0123456789"
tls_cert_path = "/certs/lnd.pem""#,
            vec!["deadbeef0123456789"],
            vec!["macaroon_hex", "https://localhost:8080", "/certs/lnd.pem"],
        ),
        (
            r#"backend = "lnbits"
api_url = "http://localhost:5000"
admin_key = "private-admin-key""#,
            vec!["private-admin-key"],
            vec!["admin_key", "http://localhost:5000"],
        ),
        (
            r#"backend = "ldk"
network = "regtest"
lsp_token = "private-legacy-token"
[liquidity]
[[liquidity.providers]]
node_id = "public-node-id"
address = "localhost:9735"
token = "private-provider-token"
[lsps2_service]
require_token = "private-service-token""#,
            vec![
                "private-legacy-token",
                "private-provider-token",
                "private-service-token",
            ],
            vec!["lsp_token", "regtest", "public-node-id", "localhost:9735"],
        ),
    ] {
        let config: LightningConfig = toml::from_str(input).unwrap();
        assert_debug_redacted(&config, &secrets, &visible);
    }
}

#[test]
fn identity_and_api_debug_redact_secrets() {
    let identity = IdentityConfig {
        mnemonic_file: "/data/mnemonic.enc".into(),
        passphrase: "private-identity-passphrase".into(),
        hosted: false,
    };
    assert_debug_redacted(
        &identity,
        &[&identity.passphrase],
        &["passphrase", "/data/mnemonic.enc", "hosted"],
    );
    let api = ApiConfig {
        jwt_secret: Some("private-jwt-secret".into()),
        ..Default::default()
    };
    assert_debug_redacted(
        &api,
        &["private-jwt-secret"],
        &[
            "jwt_secret",
            "listen_addr",
            "rate_limit_rps",
            "audit_log_path",
        ],
    );
}

#[test]
fn postgres_debug_redacts_connection_credentials() {
    // URL userinfo and query parameters can both contain credentials.
    for url in [
        "postgres://alice:private-db-password@localhost/bitsov",
        "postgres://localhost/bitsov?password=private-db-password&sslkey=private-tls-key",
        "invalid-url-with-private-db-password",
    ] {
        let config = StorageConfig::Postgres {
            url: url.into(),
            encrypted: true,
            retention_days: 7,
        };
        assert_debug_redacted(
            &config,
            &["private-db-password", "private-tls-key"],
            &["url", "encrypted", "retention_days", "7"],
        );
    }
}

#[test]
fn node_debug_redacts_nested_credentials() {
    let config: NodeConfig = toml::from_str(
        r#"
[identity]
mnemonic_file = "/data/mnemonic.enc"
passphrase = "private-identity-passphrase"
[network]
listen_addr = "127.0.0.1:9735"
[lightning]
backend = "lnd"
api_url = "https://localhost:8080"
macaroon_hex = "deadbeef0123456789"
[chain]
backend = "mock"
[storage]
backend = "postgres"
url = "postgres://alice:private-db-password@localhost/bitsov"
[api]
jwt_secret = "private-jwt-secret"
"#,
    )
    .unwrap();
    assert_debug_redacted(
        &config,
        &[
            "private-identity-passphrase",
            "deadbeef0123456789",
            "private-db-password",
            "private-jwt-secret",
        ],
        &[
            "NodeConfig",
            "127.0.0.1:9735",
            "https://localhost:8080",
            "/data/mnemonic.enc",
        ],
    );
}

#[test]
fn endpoint_debug_redacts_url_credentials() {
    for url in [
        "https://alice:private-url-password@localhost:8080",
        "https://localhost:8080?api_key=private-url-password",
        "https://localhost:8080#private-url-password",
    ] {
        for input in [
            format!("backend = \"lnd\"\napi_url = {url:?}\nmacaroon_hex = \"test\""),
            format!("backend = \"lnbits\"\napi_url = {url:?}\nadmin_key = \"test\""),
            format!("backend = \"ldk\"\nesplora_url = {url:?}\nesplora_url_fallback = {url:?}\nrgs_url = {url:?}"),
        ] {
            let config: LightningConfig = toml::from_str(&input).unwrap();
            assert_debug_redacted(&config, &["private-url-password"], &[]);
        }
        let config = ChainConfig::Esplora {
            api_url: url.into(),
            esplora_url_fallback: Some(url.into()),
            credentials_file: None,
            accept_third_party_tip: false,
        };
        assert_debug_redacted(
            &config,
            &["private-url-password"],
            &["api_url", "esplora_url_fallback"],
        );
    }
}

#[test]
fn channel_capacity_config_defaults_overrides_and_invalid_values() {
    let config: LightningConfig = toml::from_str("backend = 'ldk'").unwrap();
    let limits = config.channel_capacity_limits().unwrap();
    assert_eq!(limits.max_channel_capacity_sats, 1_000_000);
    assert_eq!(limits.max_total_channel_capacity_sats, 2_000_000);
    let config: LightningConfig = toml::from_str("backend = 'ldk'\nmax_channel_capacity_sats = 50000\nmax_total_channel_capacity_sats = 0\nhub_only_channels = false").unwrap();
    let roundtrip: LightningConfig = toml::from_str(&toml::to_string(&config).unwrap()).unwrap();
    assert_eq!(
        roundtrip
            .channel_capacity_limits()
            .unwrap()
            .max_channel_capacity_sats,
        50_000
    );
    assert_eq!(
        roundtrip
            .channel_capacity_limits()
            .unwrap()
            .max_total_channel_capacity_sats,
        0
    );
    for invalid in [
        "max_channel_capacity_sats = -1",
        "max_total_channel_capacity_sats = 0.5",
        "hub_only_channels = 'false'",
        "max_channel_capcity_sats = 1",
    ] {
        assert!(
            toml::from_str::<LightningConfig>(&format!("backend = 'ldk'\n{invalid}")).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn ldk_debug_redacts_token_and_keeps_channel_safety_config() {
    for (hub_only, expected) in [
        ("", "hub_only_channels: None"),
        ("hub_only_channels = true", "hub_only_channels: Some(true)"),
        (
            "hub_only_channels = false",
            "hub_only_channels: Some(false)",
        ),
    ] {
        let config: LightningConfig = toml::from_str(&format!(
            "backend = 'ldk'\nmax_channel_capacity_sats = 50000\nmax_total_channel_capacity_sats = 125000\nlsp_token = 'private-legacy-token'\n{hub_only}"
        ))
        .unwrap();
        assert_debug_redacted(
            &config,
            &["private-legacy-token"],
            &[
                "max_channel_capacity_sats: 50000",
                "max_total_channel_capacity_sats: 125000",
                "hub_only_channels",
            ],
        );
        for output in [format!("{config:?}"), format!("{config:#?}")] {
            // Pretty Debug adds whitespace and a trailing comma inside Some.
            let normalized: String = output
                .chars()
                .filter(|c| !c.is_whitespace() && *c != ',')
                .collect();
            assert!(normalized.contains(&expected.replace(' ', "")));
        }
    }
}

#[test]
fn cln_config_preview_and_guards() {
    let text = r#"backend = "cln"
rest_url = "https://localhost:2107"
ca_cert_path = "/cln/ca.pem"
rune_file = "/secrets/bitsov.rune"
network = "regtest"
"#;
    let lightning: LightningConfig = toml::from_str(text).unwrap();
    assert_eq!(lightning.backend_name(), "cln");
    assert_eq!(lightning.bitcoin_network().as_deref(), Some("regtest"));
    assert!(toml::from_str::<LightningConfig>(&format!("{text}rune = 'inline-secret'\n")).is_err());
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.peers.clear();
    config.lightning = lightning;
    config.payment_gate.verify_lightning_settlement = None;
    assert!(
        config
            .payment_gate_runtime_config()
            .verify_lightning_settlement
    );
    config.validate_routing_fee_backend().unwrap();
    config.validate().unwrap();
    config.payment_gate.verify_lightning_settlement = Some(false);
    assert!(config
        .validate()
        .unwrap_err()
        .to_string()
        .contains("verify_lightning_settlement"));
}

#[test]
fn cln_config_tower_and_debug_guards() {
    let text = r#"backend = "cln"
rest_url = "https://user:DO_NOT_LOG@localhost/?rune=DO_NOT_LOG#DO_NOT_LOG"
ca_cert_path = "/cln/ca.pem"
rune_file = "/secrets/bitsov.rune"
network = "regtest"
minimum_version = "v26.06"
"#;
    let mut config = NodeConfig::default_for_tier(
        NodeTier::Light,
        PathBuf::from("/dev/null"),
        Path::new("/tmp"),
    );
    config.lightning = toml::from_str(text).unwrap();
    for debug in [
        format!("{:?}", config.lightning),
        format!("{:#?}", config.lightning),
        format!("{config:?}"),
        format!("{config:#?}"),
    ] {
        assert!(!debug.contains("DO_NOT_LOG"));
    }
    config.tower.clients.insert(
        "friend".into(),
        konsensus_lightning::tower::TowerEndpoint {
            node_id: "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5".into(),
            endpoint: "guard.example:9736".into(),
        },
    );
    assert!(config
        .validate()
        .unwrap_err()
        .to_string()
        .contains("embedded LDK"));
}

#[test]
fn provider_reserve_trust_is_opt_in_and_round_trips_toml() {
    for (setting, expected) in [
        ("", false),
        ("trust_no_reserve = false", false),
        ("trust_no_reserve = true", true),
    ] {
        let config: LightningConfig = toml::from_str(&format!(
            "backend = 'ldk'\n[liquidity]\nenabled = true\nselected_provider = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'\n[[liquidity.providers]]\nnode_id = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'\naddress = '127.0.0.1:9735'\n{setting}"
        )).unwrap();
        let LightningConfig::Ldk { liquidity, .. } = &config else {
            panic!("expected LDK config");
        };
        assert_eq!(liquidity.providers[0].trust_no_reserve, expected);
        let restored: LightningConfig = toml::from_str(&toml::to_string(&config).unwrap()).unwrap();
        let LightningConfig::Ldk { liquidity, .. } = restored else {
            panic!("expected LDK config after round trip");
        };
        assert_eq!(
            liquidity.selected().unwrap().unwrap().trust_no_reserve,
            expected
        );
    }
}

#[test]
fn config_load_bounds_advertised_lightning_address() {
    let dir = tempfile::tempdir().unwrap();
    let mnemonic = dir.path().join("mnemonic.txt");
    std::fs::write(&mnemonic, "abandon ".repeat(24).trim()).unwrap();
    let mut config = NodeConfig::default_for_tier(NodeTier::Light, mnemonic, dir.path());
    config.payment_gate.verify_lightning_settlement = Some(true);
    let host = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61),
    ]
    .join(".");
    let path = dir.path().join("konsensus.toml");
    for field in ["advertised_address", "listening_address"] {
        for (address, accepted) in [
            (format!("{host}:65535"), true),
            ("a".repeat(konsensus_message::wire::MAX_LN_ADDR_BYTES), true),
            (
                "a".repeat(konsensus_message::wire::MAX_LN_ADDR_BYTES + 1),
                false,
            ),
        ] {
            config.lightning =
                toml::from_str(&format!("backend = \"ldk\"\n{field} = \"{address}\"\n")).unwrap();
            config.save(&path).unwrap();
            let result = NodeConfig::load(&path);
            if accepted {
                let loaded = result.unwrap();
                assert_eq!(
                    loaded.lightning.advertised_lightning_addr().as_deref(),
                    Some(address.as_str())
                );
            } else {
                let error = result.unwrap_err().to_string();
                assert!(
                    error.contains("Lightning")
                        && error.contains("byte")
                        && error.contains(&konsensus_message::wire::MAX_LN_ADDR_BYTES.to_string()),
                    "{error}"
                );
                assert!(NodeConfig::load_before_identity_validation(&path).is_err());
            }
        }
    }
}

#[test]
fn privacy_node_ids_still_deserialize_from_toml() {
    let id = "ab".repeat(32);
    let config: crate::config::PrivacyConfig = toml::from_str(&format!(
        "shareable_peers = [\"{id}\"]\nshare_peer_labels = [\"{id}\"]\n"
    ))
    .unwrap();
    assert_eq!(config.shareable_peers[0].to_hex(), id);
    assert_eq!(config.share_peer_labels[0].to_hex(), id);
}

#[test]
fn load_rejects_oversized_starter_hub_alias() {
    let dir = tempfile::tempdir().unwrap();
    let mnemonic_path = dir.path().join("mnemonic.txt");
    std::fs::write(&mnemonic_path, "abandon ".repeat(24).trim()).unwrap();
    let mut config = NodeConfig::default_for_tier(NodeTier::Light, mnemonic_path, dir.path());
    let path = dir.path().join("konsensus.toml");
    for alias in ["a".repeat(128), "é".repeat(64)] {
        config.starter.hub_alias = Some(alias);
        config.save(&path).unwrap();
        assert!(NodeConfig::load(&path).is_ok());
    }
    for alias in ["a".repeat(129), "é".repeat(65)] {
        config.starter.hub_alias = Some(alias);
        config.save(&path).unwrap();
        let error = NodeConfig::load(&path).unwrap_err().to_string();
        assert!(
            error.contains("starter.hub_alias must be at most 128 bytes"),
            "{error}"
        );
    }
}

#[cfg(unix)]
#[test]
fn validate_tightens_mnemonic_permissions_and_continues() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty-test-mnemonic");
    std::fs::File::create(&path).unwrap();
    let config = NodeConfig::default_for_tier(NodeTier::Light, path.clone(), dir.path());
    for mode in [0o644, 0o640, 0o604, 0o622, 0o700, 0o400, 0o600] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        config.validate().unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
            0o600
        );
    }
}

#[cfg(unix)]
#[test]
fn mnemonic_chmod_failure_refuses_only_group_or_world_readable_files() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("PRIVATE_PATH_MARKER");
    std::fs::File::create(&path).unwrap();
    for (mode, refuses) in [
        (0o644, true),
        (0o640, true),
        (0o604, true),
        (0o622, false),
        (0o611, false),
        (0o400, false),
    ] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let result = super::tighten_mnemonic_permissions(&path, |_, _| {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "PRIVATE_OS_ERROR",
            ))
        });
        if refuses {
            let error = result.unwrap_err().to_string();
            assert!(error.contains("refusing to start"));
            assert!(error.contains("group- or world-readable"));
            assert!(error.contains("chmod to 0600 failed"));
            assert!(error.contains("Fix ownership or filesystem permissions"));
            assert!(!error.contains("PRIVATE_"));
        } else {
            result.unwrap();
        }
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            mode
        );
    }
}

#[cfg(unix)]
#[test]
fn mnemonic_secure_and_special_files_do_not_attempt_chmod() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty-test-mnemonic");
    std::fs::File::create(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    for path in [path.as_path(), Path::new("/dev/null")] {
        super::tighten_mnemonic_permissions(path, |_, _| panic!("must not chmod")).unwrap();
    }
}

#[test]
fn calls_duration_setting_defaults_and_rejects_out_of_bounds() {
    let default: crate::config::CallsConfig = toml::from_str("").unwrap();
    assert_eq!(serde_json::to_value(default).unwrap()["max_call_minutes"], 60);
    for minutes in [1, 60, 240] {
        let parsed: crate::config::CallsConfig = toml::from_str(&format!("max_call_minutes = {minutes}")).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap()["max_call_minutes"], minutes);
    }
    for minutes in [0, 241, -1] {
        assert!(toml::from_str::<crate::config::CallsConfig>(&format!("max_call_minutes = {minutes}")).is_err());
    }
}

#[test]
fn call_continuity_is_off_unless_set_to_true() {
    let base = r#"
[identity]
mnemonic_file = "/tmp/m.txt"
[network]
[lightning]
backend = "mock"
[chain]
backend = "mock"
[storage]
backend = "sqlite"
"#;
    let unset: NodeConfig = toml::from_str(base).unwrap();
    assert!(!unset.calls.call_continuity_v1);
    assert!(!crate::config::CallsConfig::default().call_continuity_v1);
    let on: NodeConfig = toml::from_str(&format!("{base}\n[calls]\ncall_continuity_v1 = true\n")).unwrap();
    assert!(on.calls.call_continuity_v1);
    for value in ["false", "\"true\"", "\"yes\"", "1", "0", "1.0", "[true]", "{ on = true }"] {
        let parsed: NodeConfig = toml::from_str(&format!("{base}\n[calls]\ncall_continuity_v1 = {value}\n"))
            .unwrap_or_else(|e| panic!("{value}: {e}"));
        assert!(!parsed.calls.call_continuity_v1, "{value} must leave continuity off");
    }
    // A misspelled switch is refused like every other unknown key.
    assert!(toml::from_str::<NodeConfig>(&format!("{base}\n[calls]\ncall_continuity = true\n")).is_err());
    // Off is not written back out.
    assert!(!toml::to_string(&unset.calls).unwrap().contains("call_continuity_v1"));
}

#[test]
fn call_reply_free_is_off_unless_set_to_true() {
    let base = r#"
[identity]
mnemonic_file = "/tmp/m.txt"
[network]
[lightning]
backend = "mock"
[chain]
backend = "mock"
[storage]
backend = "sqlite"
"#;
    let unset: NodeConfig = toml::from_str(base).unwrap();
    assert!(!unset.calls.call_reply_free_v1);
    assert!(!crate::config::CallsConfig::default().call_reply_free_v1);
    let on: NodeConfig = toml::from_str(&format!("{base}\n[calls]\ncall_reply_free_v1 = true\n")).unwrap();
    assert!(on.calls.call_reply_free_v1);
    for value in ["false", "\"true\"", "\"yes\"", "1", "0", "1.0", "[true]", "{ on = true }"] {
        let parsed: NodeConfig = toml::from_str(&format!("{base}\n[calls]\ncall_reply_free_v1 = {value}\n"))
            .unwrap_or_else(|e| panic!("{value}: {e}"));
        assert!(!parsed.calls.call_reply_free_v1, "{value} must leave free replies off");
    }
    assert!(toml::from_str::<NodeConfig>(&format!("{base}\n[calls]\ncall_reply_free = true\n")).is_err());
    assert!(!toml::to_string(&unset.calls).unwrap().contains("call_reply_free_v1"));
}

#[test]
fn call_hangup_invoice_is_off_unless_set_to_true() {
    let base = r#"
[identity]
mnemonic_file = "/tmp/m.txt"
[network]
[lightning]
backend = "mock"
[chain]
backend = "mock"
[storage]
backend = "sqlite"
"#;
    let unset: NodeConfig = toml::from_str(base).unwrap();
    assert!(!unset.calls.call_hangup_invoice_v1);
    assert!(!crate::config::CallsConfig::default().call_hangup_invoice_v1);
    let on: NodeConfig = toml::from_str(&format!("{base}\n[calls]\ncall_hangup_invoice_v1 = true\n")).unwrap();
    assert!(on.calls.call_hangup_invoice_v1);
    for value in ["false", "\"true\"", "\"yes\"", "1", "0", "[true]", "{ on = true }"] {
        let parsed: NodeConfig = toml::from_str(&format!("{base}\n[calls]\ncall_hangup_invoice_v1 = {value}\n"))
            .unwrap_or_else(|e| panic!("{value}: {e}"));
        assert!(!parsed.calls.call_hangup_invoice_v1, "{value} must leave call-bound hangups off");
    }
    assert!(!toml::to_string(&unset.calls).unwrap().contains("call_hangup_invoice_v1"));
}

#[test]
fn unbound_invoice_payee_is_refused_unless_set_to_true() {
    let base = r#"
[identity]
mnemonic_file = "/tmp/m.txt"
[network]
[lightning]
backend = "mock"
[chain]
backend = "mock"
[storage]
backend = "sqlite"
"#;
    let unset: NodeConfig = toml::from_str(base).unwrap();
    assert!(!unset.payments.allow_unbound_invoice_payee);
    assert!(!crate::config::PaymentsConfig::default().allow_unbound_invoice_payee);
    let on: NodeConfig = toml::from_str(&format!("{base}\n[payments]\nallow_unbound_invoice_payee = true\n")).unwrap();
    assert!(on.payments.allow_unbound_invoice_payee);
    for value in ["false", "\"true\"", "\"yes\"", "1", "[true]", "{ on = true }"] {
        let parsed: NodeConfig = toml::from_str(&format!("{base}\n[payments]\nallow_unbound_invoice_payee = {value}\n"))
            .unwrap_or_else(|e| panic!("{value}: {e}"));
        assert!(!parsed.payments.allow_unbound_invoice_payee, "{value} must keep unbound invoices refused");
    }
    assert!(toml::from_str::<NodeConfig>(&format!("{base}\n[payments]\nallow_unbound = true\n")).is_err());
    assert!(!toml::to_string(&unset.payments).unwrap().contains("allow_unbound_invoice_payee"));
}

#[test]
fn standing_allowance_is_off_unless_set_to_true() {
    let base = r#"
[identity]
mnemonic_file = "/tmp/m.txt"
[network]
[lightning]
backend = "mock"
[chain]
backend = "mock"
[storage]
backend = "sqlite"
"#;
    let unset: NodeConfig = toml::from_str(base).unwrap();
    assert!(!unset.pairing.standing_allowance_v1);
    assert!(!crate::config::PairingConfig::default().standing_allowance_v1);
    let on: NodeConfig = toml::from_str(&format!("{base}\n[pairing]\nstanding_allowance_v1 = true\n")).unwrap();
    assert!(on.pairing.standing_allowance_v1);
    for value in ["false", "\"true\"", "\"yes\"", "1", "0", "1.0", "[true]", "{ on = true }"] {
        let parsed: NodeConfig = toml::from_str(&format!("{base}\n[pairing]\nstanding_allowance_v1 = {value}\n"))
            .unwrap_or_else(|e| panic!("{value}: {e}"));
        assert!(!parsed.pairing.standing_allowance_v1, "{value} must leave the allowance off");
    }
    // A misspelled switch is refused like every other unknown key.
    assert!(toml::from_str::<NodeConfig>(&format!("{base}\n[pairing]\nstanding_allowance = true\n")).is_err());
    // Off is not written back out.
    assert!(!toml::to_string(&unset.pairing).unwrap().contains("standing_allowance_v1"));
}

/// Fresh owned-Core configs name the cookie where Bitcoin Core itself puts
/// its default data directory on each platform. Bases are absolute on any
/// build host, so every platform's rule is checked on every host.
#[test]
fn core_data_dir_follows_the_platform_default() {
    let home = std::env::temp_dir().join("you");
    let appdata = std::env::temp_dir().join("AppData").join("Roaming");
    let (home, appdata) = (Some(home.as_os_str()), Some(appdata.as_os_str()));
    let dir = |os| default_core_data_dir(os, home, appdata);
    assert_eq!(
        dir(CoreDataDirOs::MacOs),
        std::env::temp_dir().join("you").join("Library").join("Application Support").join("Bitcoin")
    );
    assert_eq!(dir(CoreDataDirOs::Unix), std::env::temp_dir().join("you").join(".bitcoin"));
    assert_eq!(
        dir(CoreDataDirOs::Windows),
        std::env::temp_dir().join("AppData").join("Roaming").join("Bitcoin")
    );
}

/// A missing or relative base is written as a placeholder the docs tell the
/// owner to replace, never as a path relative to the working directory.
#[test]
fn core_data_dir_without_a_usable_base_is_a_placeholder() {
    use std::ffi::OsStr;
    let home = std::env::temp_dir().join("you");
    for base in [None, Some(OsStr::new("relative"))] {
        assert_eq!(
            default_core_data_dir(CoreDataDirOs::MacOs, base, None),
            PathBuf::from("$HOME").join("Library").join("Application Support").join("Bitcoin")
        );
        assert_eq!(
            default_core_data_dir(CoreDataDirOs::Unix, base, None),
            PathBuf::from("$HOME").join(".bitcoin")
        );
        // Windows reads APPDATA, never HOME.
        assert_eq!(
            default_core_data_dir(CoreDataDirOs::Windows, Some(home.as_os_str()), base),
            PathBuf::from("%APPDATA%").join("Bitcoin")
        );
    }
}

#[test]
fn the_build_platform_picks_its_own_core_data_dir() {
    let expected = if cfg!(target_os = "macos") {
        CoreDataDirOs::MacOs
    } else if cfg!(windows) {
        CoreDataDirOs::Windows
    } else {
        CoreDataDirOs::Unix
    };
    assert_eq!(CoreDataDirOs::current(), expected);
}

#[test]
fn renewed_call_cap_defaults_to_120_and_rejects_out_of_bounds() {
    let default: crate::config::CallsConfig = toml::from_str("").unwrap();
    assert_eq!(serde_json::to_value(&default).unwrap()["max_renewed_call_minutes"], 120);
    assert_eq!(serde_json::to_value(crate::config::CallsConfig::default()).unwrap()["max_renewed_call_minutes"], 120);
    for minutes in [1, 120, 240] {
        let parsed: crate::config::CallsConfig = toml::from_str(&format!("max_renewed_call_minutes = {minutes}")).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap()["max_renewed_call_minutes"], minutes);
    }
    for minutes in [0, 241, -1] {
        assert!(toml::from_str::<crate::config::CallsConfig>(&format!("max_renewed_call_minutes = {minutes}")).is_err(), "{minutes}");
    }
}

fn spend_config(lightning: &str, spend: &str) -> NodeConfig {
    let toml = format!(
        r#"
[identity]
mnemonic_file = "/dev/null"

[network]

[lightning]
{lightning}

[chain]
backend = "mock"

[storage]
backend = "sqlite"

[spend]
{spend}
"#
    );
    toml::from_str(&toml).unwrap_or_else(|error| panic!("parse [spend] {spend}: {error}"))
}

const BETA_SPEND: &str = "max_per_payment_sats = 6010\nmax_daily_sats = 25000\n\
                          max_weekly_sats = 25000\nbreaker_sats_per_10_minutes = 12100";

#[test]
fn spend_bounds_default_to_this_versions_numbers() {
    let config = spend_config("backend = \"mock\"", "");
    config.validate().unwrap();
    assert_eq!(config.spend.bounds().unwrap(), konsensus_api::spend_budget::SpendBounds::default());
    // The numbers themselves, not only equality with the default.
    let bounds = config.spend.bounds().unwrap();
    assert_eq!(bounds.daily_msat(), 2_500_000);
    assert_eq!(bounds.per_payment_msat(u64::MAX), 2_500_000);
    assert_eq!(bounds.weekly_msat(u64::MAX, 7), 17_500_000);
    assert_eq!(bounds.breakers().max_msat_per_10_minutes, 1_000_000);
    let omitted: NodeConfig = toml::from_str(
        "[identity]\nmnemonic_file = \"/dev/null\"\n[network]\n[lightning]\nbackend = \"mock\"\n\
         [chain]\nbackend = \"mock\"\n[storage]\nbackend = \"sqlite\"\n",
    )
    .unwrap();
    assert!(!omitted.spend.bounds().unwrap().raised());
}

#[test]
fn beta_spend_bounds_load_on_a_test_network() {
    let config = spend_config("backend = \"mock\"", BETA_SPEND);
    config.validate().unwrap();
    let bounds = config.spend.bounds().unwrap();
    assert_eq!(bounds.per_payment_msat(bounds.daily_msat()), 6_010_000);
    assert_eq!(bounds.weekly_msat(bounds.daily_msat(), 7), 25_000_000);
    assert_eq!(bounds.breakers().max_msat_per_10_minutes, 12_100_000);
}

#[test]
fn spend_bounds_above_a_hard_maximum_refuse_to_load() {
    for (key, too_high) in [
        ("max_per_payment_sats", "max_daily_sats = 25000\nmax_per_payment_sats = 6011"),
        ("max_daily_sats", "max_daily_sats = 25001"),
        ("max_weekly_sats", "max_weekly_sats = 25001"),
        ("breaker_sats_per_10_minutes", "breaker_sats_per_10_minutes = 12101"),
        ("breaker_sats_per_10_minutes", "breaker_sats_per_10_minutes = 0"),
    ] {
        let error = spend_config("backend = \"mock\"", too_high).validate().unwrap_err().to_string();
        assert!(error.contains(&format!("spend.{key}")), "{too_high}: {error}");
    }
    assert!(toml::from_str::<NodeConfig>(
        "[identity]\nmnemonic_file = \"/dev/null\"\n[network]\n[lightning]\nbackend = \"mock\"\n\
         [chain]\nbackend = \"mock\"\n[storage]\nbackend = \"sqlite\"\n[spend]\nbeta = true\n",
    )
    .is_err(), "an unknown [spend] key is refused");
}

#[test]
fn raised_spend_bounds_need_an_explicit_mainnet_switch() {
    let mainnet = "backend = \"ldk\"\nnetwork = \"bitcoin\"";
    let error = spend_config(mainnet, BETA_SPEND).validate_spend().unwrap_err().to_string();
    assert!(error.contains("allow_on_mainnet = true"), "{error}");
    // A backend that states no network counts as mainnet.
    let unstated = "backend = \"lnbits\"\napi_url = \"https://lnbits.example\"\nadmin_key = \"k\"";
    assert!(spend_config(unstated, BETA_SPEND).validate_spend().is_err());
    // Only the value `true` turns it on.
    let not_true = format!("{BETA_SPEND}\nallow_on_mainnet = \"yes\"");
    assert!(spend_config(mainnet, &not_true).validate_spend().is_err());
    let on = format!("{BETA_SPEND}\nallow_on_mainnet = true");
    spend_config(mainnet, &on).validate_spend().unwrap();
    // Unset bounds need nothing on mainnet.
    spend_config(mainnet, "").validate_spend().unwrap();
    spend_config("backend = \"ldk\"\nnetwork = \"signet\"", BETA_SPEND).validate_spend().unwrap();
}

/// Only a bound above its default is a raise: a mainnet node may narrow
/// any bound without `allow_on_mainnet`, but any bound above its default,
/// also next to a narrowed one, needs the switch.
#[test]
fn only_a_bound_above_its_default_needs_the_mainnet_switch() {
    let mainnet = "backend = \"ldk\"\nnetwork = \"bitcoin\"";
    // The default daily cap is the per-payment cap, so a lower day needs a
    // per-payment cap no higher than it to load at all.
    for reduced in [
        "max_per_payment_sats = 2000",
        "max_daily_sats = 2000\nmax_per_payment_sats = 2000",
        "max_weekly_sats = 5000",
        "breaker_sats_per_10_minutes = 500",
        "max_per_payment_sats = 1000\nmax_daily_sats = 2000\nmax_weekly_sats = 5000\n\
         breaker_sats_per_10_minutes = 500",
    ] {
        let config = spend_config(mainnet, reduced);
        assert!(!config.spend.bounds().unwrap().raised(), "{reduced}");
        config
            .validate_spend()
            .unwrap_or_else(|e| panic!("{reduced}: {e}"));
    }
    // A per-payment cap above 2,500 also needs a day and a breaker that hold it.
    for raised in [
        "max_per_payment_sats = 3000\nmax_daily_sats = 3000\nbreaker_sats_per_10_minutes = 3000",
        "max_daily_sats = 5000",
        "max_weekly_sats = 20000",
        "breaker_sats_per_10_minutes = 2000",
        "max_daily_sats = 5000\nbreaker_sats_per_10_minutes = 500",
        "max_weekly_sats = 20000\nmax_per_payment_sats = 2000",
    ] {
        let config = spend_config(mainnet, raised);
        assert!(config.spend.bounds().unwrap().raised(), "{raised}");
        let error = config.validate_spend().unwrap_err().to_string();
        assert!(
            error.contains("allow_on_mainnet = true"),
            "{raised}: {error}"
        );
        let on = format!("{raised}\nallow_on_mainnet = true");
        spend_config(mainnet, &on)
            .validate_spend()
            .unwrap_or_else(|e| panic!("{on}: {e}"));
    }
}

#[test]
fn a_raised_per_payment_bound_with_the_default_breaker_refuses_to_load() {
    let raised = "max_per_payment_sats = 6000\nmax_daily_sats = 25000\nmax_weekly_sats = 25000";
    let error = spend_config("backend = \"mock\"", raised).validate().unwrap_err().to_string();
    assert!(
        error.contains("spend.breaker_sats_per_10_minutes") && error.contains("spend.max_per_payment_sats"),
        "{error}"
    );
    spend_config("backend = \"mock\"", &format!("{raised}\nbreaker_sats_per_10_minutes = 6000"))
        .validate()
        .unwrap();
    // A box without the section keeps 2,500 per payment against 1,000.
    spend_config("backend = \"mock\"", "").validate().unwrap();
}

#[test]
fn a_raised_daily_cap_alone_does_not_lift_the_week() {
    // The week keeps its 17,500 default, below a 25,000 daily cap.
    let error = spend_config("backend = \"mock\"", "max_daily_sats = 25000")
        .validate()
        .unwrap_err()
        .to_string();
    assert!(error.contains("spend.max_weekly_sats"), "{error}");
    spend_config("backend = \"mock\"", "max_daily_sats = 25000\nmax_weekly_sats = 25000")
        .validate()
        .unwrap();
}
