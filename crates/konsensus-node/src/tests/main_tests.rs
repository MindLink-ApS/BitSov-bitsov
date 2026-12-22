use super::*;
use std::path::PathBuf;

use ed25519_dalek::Verifier;
use tempfile::TempDir;

/// A well-known BIP-39 test mnemonic (12 words for brevity in tests).
const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// Helper: write a plaintext mnemonic file.
fn write_test_mnemonic(dir: &Path) -> Result<PathBuf> {
    let path = dir.join("mnemonic.txt");
    std::fs::write(&path, TEST_MNEMONIC)?;
    Ok(path)
}

// ── cmd_init tests ─────────────────────────────────────────────────

#[test]
fn init_light_tier_creates_config_and_mnemonic() -> Result<()> {
    let tmp = TempDir::new()?;
    let dir = tmp.path().join("node");

    cmd_init(&dir, true, Some("light"), None, None, Default::default(), "signet")?;

    let config_path = dir.join("konsensus.toml");
    let mnemonic_path = dir.join("mnemonic.txt");
    assert!(config_path.exists(), "config file must exist");
    assert!(mnemonic_path.exists(), "mnemonic file must exist");

    // Config must parse cleanly
    let config = crate::config::NodeConfig::load(&config_path)?;
    assert_eq!(config.tier, crate::config::NodeTier::Light);

    // Mnemonic must be 24 words
    let mnemonic = std::fs::read_to_string(&mnemonic_path)?;
    assert_eq!(mnemonic.split_whitespace().count(), 24);
    Ok(())
}

#[test]
fn init_full_tier_creates_config() -> Result<()> {
    let tmp = TempDir::new()?;
    let dir = tmp.path().join("node");

    cmd_init(&dir, true, Some("full"), None, None, Default::default(), "signet")?;
    let config_path = dir.join("konsensus.toml");
    assert!(
        config_path.exists(),
        "full-tier config file must be written"
    );

    // Genome #56: a fresh full-tier init must LOAD — `NodeConfig::load` runs
    // `validate()`, which fail-closes on a P2P/Lightning port collision. Until #56
    // the defaults put both listeners on 0.0.0.0:9735 and this test asserted the
    // rejection; the P2P default is now 9736, so the generated config loads.
    // Starting Full also requires the operator's configured Core/Electrum.
    let config = crate::config::NodeConfig::load(&config_path)?;
    assert_eq!(config.tier, crate::config::NodeTier::Full);
    let p2p_port = config.network.listen_addr.port();
    assert_ne!(p2p_port, config.api.listen_addr.port(), "P2P vs API");
    match &config.lightning {
        crate::config::LightningConfig::Ldk {
            listening_address: Some(addr),
            ..
        } => {
            let ln_port: u16 = addr.rsplit(':').next().unwrap().parse()?;
            assert_ne!(p2p_port, ln_port, "P2P vs Lightning must not collide (#56)");
        }
        other => panic!("full tier must default to an LDK listener, got {other:?}"),
    }

    // The raw TOML parses to a Full-tier config too.
    let raw = std::fs::read_to_string(&config_path)?;
    let parsed: crate::config::NodeConfig = toml::from_str(&raw)?;
    assert_eq!(parsed.tier, crate::config::NodeTier::Full);
    Ok(())
}

#[test]
fn init_cloud_tier_creates_config() -> Result<()> {
    let tmp = TempDir::new()?;
    let dir = tmp.path().join("node");

    cmd_init(&dir, true, Some("cloud"), None, None, Default::default(), "signet")?;

    let config = crate::config::NodeConfig::load(&dir.join("konsensus.toml"))?;
    assert_eq!(config.tier, crate::config::NodeTier::Cloud);
    Ok(())
}

#[test]
fn init_rejects_already_initialized() -> Result<()> {
    let tmp = TempDir::new()?;
    let dir = tmp.path().join("node");

    cmd_init(&dir, true, Some("light"), None, None, Default::default(), "signet")?;

    // Second init must fail
    let err = cmd_init(&dir, true, Some("light"), None, None, Default::default(), "signet").unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("already initialized"),
        "expected 'already initialized' error, got: {msg}"
    );
    Ok(())
}

#[test]
fn init_rejects_unknown_tier() -> Result<()> {
    let tmp = TempDir::new()?;
    let dir = tmp.path().join("node");

    let err = cmd_init(&dir, true, Some("enterprise"), None, None, Default::default(), "signet").unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("unknown tier"),
        "expected 'unknown tier' error, got: {msg}"
    );
    Ok(())
}

#[test]
fn init_non_interactive_defaults_to_light() -> Result<()> {
    let tmp = TempDir::new()?;
    let dir = tmp.path().join("node");

    // non_interactive=true, tier_arg=None → defaults to Light
    cmd_init(&dir, true, None, None, None, Default::default(), "signet")?;

    let config = crate::config::NodeConfig::load(&dir.join("konsensus.toml"))?;
    assert_eq!(config.tier, crate::config::NodeTier::Light);
    Ok(())
}

#[test]
fn init_with_encryption_creates_enc_file() -> Result<()> {
    let tmp = TempDir::new()?;
    let dir = tmp.path().join("node");

    cmd_init(
        &dir,
        true,
        Some("light"),
        Some(Some("test-pw".to_string())),
        None,
        Default::default(),
        "signet",
    )?;

    let enc_path = dir.join("mnemonic.enc");
    let plain_path = dir.join("mnemonic.txt");
    assert!(enc_path.exists(), "encrypted mnemonic file must exist");
    assert!(
        !plain_path.exists(),
        "plaintext mnemonic should not exist when encrypted"
    );

    // Verify it's actually encrypted (not valid UTF-8 plaintext)
    let raw = std::fs::read(&enc_path)?;
    assert!(raw[0] == 0x01, "first byte must be format version 0x01");

    // Round-trip: decrypt and verify it's a valid mnemonic
    let decrypted = mnemonic_crypto::read_mnemonic(&enc_path, Some("test-pw"))?;
    assert_eq!(decrypted.split_whitespace().count(), 24);
    Ok(())
}

// ── cmd_restore tests ──────────────────────────────────────────────

#[test]
fn restore_creates_config_and_mnemonic() -> Result<()> {
    let tmp = TempDir::new()?;
    let dir = tmp.path().join("node");

    cmd_restore(&dir, Some(TEST_MNEMONIC), Some("light"), None, "signet")?;

    let config_path = dir.join("konsensus.toml");
    let mnemonic_path = dir.join("mnemonic.txt");
    assert!(config_path.exists());
    assert!(mnemonic_path.exists());

    let stored = std::fs::read_to_string(&mnemonic_path)?;
    assert_eq!(stored.trim(), TEST_MNEMONIC);
    Ok(())
}

#[test]
fn restore_fences_embedded_lightning_without_blocking_identity_only_tiers() -> Result<()> {
    let tmp = TempDir::new()?;
    let full = tmp.path().join("full");
    cmd_restore(&full, Some(TEST_MNEMONIC), Some("full"), None, "signet")?;
    assert!(konsensus_lightning::recover::ensure_normal_start(&full.join("ldk")).is_err());
    for tier in ["light", "cloud"] {
        let dir = tmp.path().join(tier);
        cmd_restore(&dir, Some(TEST_MNEMONIC), Some(tier), None, "signet")?;
        konsensus_lightning::recover::ensure_normal_start(&dir.join("ldk"))
            .map_err(anyhow::Error::msg)?;
    }
    Ok(())
}

#[test]
fn restore_rejects_already_initialized() -> Result<()> {
    let tmp = TempDir::new()?;
    let dir = tmp.path().join("node");

    cmd_restore(&dir, Some(TEST_MNEMONIC), Some("light"), None, "signet")?;

    let err = cmd_restore(&dir, Some(TEST_MNEMONIC), Some("light"), None, "signet").unwrap_err();
    assert!(format!("{err}").contains("restore requires an empty directory"));
    Ok(())
}

#[test]
fn restore_rejects_invalid_mnemonic() -> Result<()> {
    let tmp = TempDir::new()?;
    let dir = tmp.path().join("node");

    let err = cmd_restore(
        &dir,
        Some("invalid mnemonic words that are not bip39"),
        Some("light"),
        None,
        "signet",
    )
    .unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("invalid mnemonic") || msg.contains("could not derive"),
        "expected mnemonic error, got: {msg}"
    );
    Ok(())
}

#[test]
fn restore_with_encryption() -> Result<()> {
    let tmp = TempDir::new()?;
    let dir = tmp.path().join("node");

    cmd_restore(
        &dir,
        Some(TEST_MNEMONIC),
        Some("full"),
        Some(Some("secret".to_string())),
        "signet",
    )?;

    let enc_path = dir.join("mnemonic.enc");
    assert!(enc_path.exists(), "encrypted mnemonic file must exist");

    let decrypted = mnemonic_crypto::read_mnemonic(&enc_path, Some("secret"))?;
    assert_eq!(decrypted.as_str(), TEST_MNEMONIC);
    Ok(())
}

#[test]
fn restore_into_empty_dir_prepares_initialized_start() -> Result<()> {
    let tmp = TempDir::new()?;
    let dir = tmp.path().join("node");

    cmd_restore(&dir, Some(TEST_MNEMONIC), Some("light"), None, "signet")?;

    assert!(
        dir.join("NODE_INITIALIZED").exists(),
        "restore must write NODE_INITIALIZED so start does not need a separate repair"
    );
    let (mode, _config) = owner_cmd::prepare_start(&dir.join("konsensus.toml"), false)?;
    assert_eq!(
        mode,
        konsensus_api::bootstrap::StartupMode::Initialized,
        "CLI restore into an empty directory must classify as Initialized"
    );
    Ok(())
}

// ── cmd_node_id tests ──────────────────────────────────────────────

#[test]
fn node_id_prints_hex() -> Result<()> {
    let tmp = TempDir::new()?;
    let mnemonic_path = write_test_mnemonic(tmp.path())?;

    // cmd_node_id prints to stdout — just verify it doesn't error
    cmd_node_id(&mnemonic_path, "", None)?;
    Ok(())
}

#[test]
fn node_id_is_deterministic() -> Result<()> {
    // Same mnemonic + passphrase must always produce the same node ID
    let identity1 = konsensus_core::NodeIdentity::from_mnemonic(TEST_MNEMONIC, "")?;
    let identity2 = konsensus_core::NodeIdentity::from_mnemonic(TEST_MNEMONIC, "")?;
    assert_eq!(identity1.node_id(), identity2.node_id());
    Ok(())
}

#[test]
fn node_id_passphrase_changes_identity() -> Result<()> {
    let id_no_pass = konsensus_core::NodeIdentity::from_mnemonic(TEST_MNEMONIC, "")?;
    let id_with_pass = konsensus_core::NodeIdentity::from_mnemonic(TEST_MNEMONIC, "secret")?;
    assert_ne!(
        id_no_pass.node_id(),
        id_with_pass.node_id(),
        "different passphrases must produce different identities"
    );
    Ok(())
}

#[test]
fn node_id_missing_file_errors() {
    let err = cmd_node_id(Path::new("/nonexistent/mnemonic.txt"), "", None).unwrap_err();
    assert!(
        format!("{err}").contains("failed to read mnemonic"),
        "expected file read error"
    );
}

// ── cmd_sign_challenge tests ───────────────────────────────────────

#[test]
fn sign_challenge_produces_valid_signature() -> Result<()> {
    let tmp = TempDir::new()?;
    let mnemonic_path = write_test_mnemonic(tmp.path())?;
    let challenge = "bitsov-auth-v1:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff:1700000000";
    let hex_sig = sign_auth_challenge(&mnemonic_path, "", challenge, None)?;
    assert_eq!(hex_sig.len(), 128, "ed25519 signature is 64 bytes hex");
    cmd_sign_challenge(&mnemonic_path, "", challenge, None)?;
    Ok(())
}

#[test]
fn sign_challenge_signature_verifies() -> Result<()> {
    let tmp = TempDir::new()?;
    let mnemonic_path = write_test_mnemonic(tmp.path())?;
    let challenge = "bitsov-auth-v1:ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100:1700000001";
    let hex_sig = sign_auth_challenge(&mnemonic_path, "", challenge, None)?;
    let identity = konsensus_core::NodeIdentity::from_mnemonic(TEST_MNEMONIC, "")?;
    let signature = ed25519_dalek::Signature::from_slice(&hex::decode(hex_sig)?)?;
    use ed25519_dalek::Verifier;
    assert!(
        identity
            .ed25519_verifying_key()
            .verify(challenge.as_bytes(), &signature)
            .is_ok(),
        "CLI signature must verify over the challenge bytes"
    );
    Ok(())
}

#[test]
fn sign_challenge_rejects_legacy_static_string() {
    let tmp = TempDir::new().unwrap();
    let mnemonic_path = write_test_mnemonic(tmp.path()).unwrap();
    let err = sign_auth_challenge(&mnemonic_path, "", "konsensus-auth", None).unwrap_err();
    assert!(
        format!("{err}").contains("bitsov-auth-v1"),
        "expected format refusal, got {err}"
    );
}

#[test]
fn sign_challenge_rejects_malformed_challenge() {
    let tmp = TempDir::new().unwrap();
    let mnemonic_path = write_test_mnemonic(tmp.path()).unwrap();
    for bad in [
        "bitsov-auth-v1:",
        "bitsov-auth-v1:aa:1",
        "bitsov-auth-v1:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        // uppercase hex refused (server emits lowercase)
        "bitsov-auth-v1:00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF:1",
        "bitsov-auth-v1:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff:1:extra",
        "  bitsov-auth-v1:zz:1  ",
    ] {
        let err = sign_auth_challenge(&mnemonic_path, "", bad, None).unwrap_err();
        assert!(
            format!("{err}").contains("bitsov-auth-v1"),
            "expected format refusal for {bad:?}, got {err}"
        );
    }
}

#[test]
fn sign_challenge_missing_file_errors() {
    let err = cmd_sign_challenge(
        Path::new("/nonexistent/mnemonic.txt"),
        "",
        "bitsov-auth-v1:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff:1",
        None,
    )
    .unwrap_err();
    assert!(
        format!("{err}").contains("failed to read mnemonic"),
        "expected file read error"
    );
}

#[test]
fn sign_challenge_encrypted_mnemonic_wrong_password_is_a_clear_error() -> Result<()> {
    let tmp = TempDir::new()?;
    let plain = tmp.path().join("mnemonic.txt");
    let enc = mnemonic_crypto::write_mnemonic(&plain, TEST_MNEMONIC, Some("correct horse"))?;
    let challenge = "bitsov-auth-v1:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff:1700000002";
    let hex_sig = sign_auth_challenge(&enc, "", challenge, Some("correct horse"))?;
    assert_eq!(hex_sig.len(), 128);
    let identity = konsensus_core::NodeIdentity::from_mnemonic(TEST_MNEMONIC, "")?;
    let signature = ed25519_dalek::Signature::from_slice(&hex::decode(&hex_sig)?)?;
    identity
        .ed25519_verifying_key()
        .verify(challenge.as_bytes(), &signature)
        .context("signature over the decrypted seed must verify")?;

    let err = sign_auth_challenge(&enc, "", challenge, Some("wrong-password")).unwrap_err();
    let msg = format!("{err:?}");
    assert!(
        msg.contains("decryption failed"),
        "wrong password must say so, got {msg}"
    );
    assert!(
        !msg.to_lowercase().contains("panic"),
        "wrong password must not panic: {msg}"
    );
    assert!(!msg.contains("correct horse"), "password leaked into {msg}");
    assert!(
        !msg.contains("wrong-password"),
        "password leaked into {msg}"
    );
    Ok(())
}

#[test]
fn sign_challenge_plaintext_drops_unused_password_and_keeps_signature() -> Result<()> {
    let tmp = TempDir::new()?;
    let mnemonic_path = write_test_mnemonic(tmp.path())?;
    let challenge = "bitsov-auth-v1:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff:1700000003";
    let without = sign_auth_challenge(&mnemonic_path, "", challenge, None)?;
    let (dropped, prompted) = mnemonic_password(
        &mnemonic_path,
        Some(Zeroizing::new("unused-password".to_string())),
    )?;
    assert!(dropped.is_none(), "plaintext must not keep a seed password");
    assert!(!prompted);
    let with_ignored = sign_auth_challenge(&mnemonic_path, "", challenge, Some("unused-password"))?;
    assert_eq!(without, with_ignored);
    Ok(())
}

// ── init + node-id consistency ─────────────────────────────────────

#[test]
fn init_then_node_id_matches() -> Result<()> {
    let tmp = TempDir::new()?;
    let dir = tmp.path().join("node");

    cmd_init(&dir, true, Some("light"), None, None, Default::default(), "signet")?;

    // Read the generated mnemonic
    let mnemonic = std::fs::read_to_string(dir.join("mnemonic.txt"))?;
    let identity = konsensus_core::NodeIdentity::from_mnemonic(mnemonic.trim(), "")?;

    // Verify the config's mnemonic_file points to the right identity
    let config = crate::config::NodeConfig::load(&dir.join("konsensus.toml"))?;
    let stored_mnemonic = mnemonic_crypto::read_mnemonic(&config.identity.mnemonic_file, None)?;
    let stored_identity = konsensus_core::NodeIdentity::from_mnemonic(&stored_mnemonic, "")?;

    assert_eq!(
        identity.node_id(),
        stored_identity.node_id(),
        "node ID from mnemonic file must match"
    );
    Ok(())
}

#[test]
fn restore_produces_same_identity_as_original() -> Result<()> {
    // Init a node
    let tmp1 = TempDir::new()?;
    let dir1 = tmp1.path().join("node");
    cmd_init(&dir1, true, Some("light"), None, None, Default::default(), "signet")?;

    // Read the generated mnemonic
    let mnemonic = std::fs::read_to_string(dir1.join("mnemonic.txt"))?;
    let original_id = konsensus_core::NodeIdentity::from_mnemonic(mnemonic.trim(), "")?;

    // Restore in a new directory using the same mnemonic
    let tmp2 = TempDir::new()?;
    let dir2 = tmp2.path().join("node");
    cmd_restore(&dir2, Some(mnemonic.trim()), Some("light"), None, "signet")?;

    let restored_mnemonic = std::fs::read_to_string(dir2.join("mnemonic.txt"))?;
    let restored_id = konsensus_core::NodeIdentity::from_mnemonic(restored_mnemonic.trim(), "")?;

    assert_eq!(
        original_id.node_id(),
        restored_id.node_id(),
        "restored identity must match original"
    );
    Ok(())
}

// ── StorageSessionAdapter tests ────────────────────────────────────

#[tokio::test]
async fn session_adapter_save_load_roundtrip() -> Result<()> {
    let storage = Arc::new(konsensus_storage::SqliteStorage::in_memory().await?);
    let adapter = StorageSessionAdapter {
        storage: storage as Arc<dyn konsensus_storage::Storage>,
    };

    let peer_id =
        NodeId::from_hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")?;
    let state = b"test-session-state-bytes";

    // Save
    konsensus_crypto::SessionStore::save_session(&adapter, &peer_id, state)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;

    // Load
    let loaded = konsensus_crypto::SessionStore::load_session(&adapter, &peer_id)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    assert_eq!(loaded.as_deref(), Some(state.as_slice()));
    Ok(())
}

#[tokio::test]
async fn session_adapter_delete() -> Result<()> {
    let storage = Arc::new(konsensus_storage::SqliteStorage::in_memory().await?);
    let adapter = StorageSessionAdapter {
        storage: storage as Arc<dyn konsensus_storage::Storage>,
    };

    let peer_id =
        NodeId::from_hex("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")?;

    // Save then delete
    konsensus_crypto::SessionStore::save_session(&adapter, &peer_id, b"data")
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    konsensus_crypto::SessionStore::delete_session(&adapter, &peer_id)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;

    // Should be gone
    let loaded = konsensus_crypto::SessionStore::load_session(&adapter, &peer_id)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    assert!(loaded.is_none(), "deleted session must not be found");
    Ok(())
}

#[tokio::test]
async fn session_adapter_list() -> Result<()> {
    let storage = Arc::new(konsensus_storage::SqliteStorage::in_memory().await?);
    let adapter = StorageSessionAdapter {
        storage: storage as Arc<dyn konsensus_storage::Storage>,
    };

    let peer1 =
        NodeId::from_hex("1111111111111111111111111111111111111111111111111111111111111111")?;
    let peer2 =
        NodeId::from_hex("2222222222222222222222222222222222222222222222222222222222222222")?;

    konsensus_crypto::SessionStore::save_session(&adapter, &peer1, b"s1")
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    konsensus_crypto::SessionStore::save_session(&adapter, &peer2, b"s2")
        .await
        .map_err(|e| anyhow::anyhow!(e))?;

    let sessions = konsensus_crypto::SessionStore::list_sessions(&adapter)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    assert_eq!(sessions.len(), 2);
    assert!(sessions.contains(&peer1));
    assert!(sessions.contains(&peer2));
    Ok(())
}

#[tokio::test]
async fn session_adapter_load_nonexistent_returns_none() -> Result<()> {
    let storage = Arc::new(konsensus_storage::SqliteStorage::in_memory().await?);
    let adapter = StorageSessionAdapter {
        storage: storage as Arc<dyn konsensus_storage::Storage>,
    };

    let peer_id =
        NodeId::from_hex("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")?;

    let loaded = konsensus_crypto::SessionStore::load_session(&adapter, &peer_id)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    assert!(loaded.is_none());
    Ok(())
}

#[tokio::test]
async fn session_adapter_overwrite() -> Result<()> {
    let storage = Arc::new(konsensus_storage::SqliteStorage::in_memory().await?);
    let adapter = StorageSessionAdapter {
        storage: storage as Arc<dyn konsensus_storage::Storage>,
    };

    let peer_id =
        NodeId::from_hex("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd")?;

    // Save initial state
    konsensus_crypto::SessionStore::save_session(&adapter, &peer_id, b"version1")
        .await
        .map_err(|e| anyhow::anyhow!(e))?;

    // Overwrite with new state
    konsensus_crypto::SessionStore::save_session(&adapter, &peer_id, b"version2")
        .await
        .map_err(|e| anyhow::anyhow!(e))?;

    let loaded = konsensus_crypto::SessionStore::load_session(&adapter, &peer_id)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    assert_eq!(
        loaded.as_deref(),
        Some(b"version2".as_slice()),
        "overwritten session must return latest data"
    );
    Ok(())
}

// ── Mnemonic encryption round-trip via cmd_init ────────────────────

#[test]
fn init_encrypted_then_read_with_wrong_password_fails() -> Result<()> {
    let tmp = TempDir::new()?;
    let dir = tmp.path().join("node");

    cmd_init(
        &dir,
        true,
        Some("light"),
        Some(Some("correct-pw".to_string())),
        None,
        Default::default(),
        "signet",
    )?;

    let enc_path = dir.join("mnemonic.enc");
    let err = mnemonic_crypto::read_mnemonic(&enc_path, Some("wrong-pw"));
    assert!(err.is_err(), "wrong password must fail decryption");
    Ok(())
}

// ── [spend] bounds reach the pairing service a start builds ─────────

/// Load `spend` as a start does, build the pairing service the way a start
/// does, and ask for a weekly budget with `per_call_max_msat`.
fn ask_weekly_on_started_node(spend: &str, weekly_msat: u64, per_call_max_msat: u64) -> bool {
    let tmp = TempDir::new().unwrap();
    let config_path = tmp.path().join("konsensus.toml");
    std::fs::write(
        &config_path,
        format!(
            "[identity]\nmnemonic_file = \"/dev/null\"\n[network]\n[lightning]\nbackend = \"mock\"\n\
             [chain]\nbackend = \"mock\"\n[storage]\nbackend = \"sqlite\"\n{spend}"
        ),
    )
    .unwrap();
    let config = NodeConfig::load(&config_path).unwrap();
    let service = konsensus_api::pairing::PairingService::open(tmp.path(), "node-test".into(), true).unwrap();
    let service = pairing_from_config(service, &config).unwrap();
    // What the running service holds is what the config said.
    let view = service.spend_bounds().view();
    if spend.is_empty() {
        assert_eq!(view.per_payment_max_msat, 2_500_000);
    } else {
        assert_eq!(view.per_payment_max_msat, 6_010_000);
        assert_eq!(view.max_msat_per_10_minutes, 12_100_000);
    }
    let client = service
        .create_ticket_remote_pairing(
            "mac",
            &hex::encode(ed25519_dalek::SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes()),
            &[4; 32],
        )
        .unwrap();
    service
        .request_owner_approval(
            &client.client_id,
            client.epoch,
            konsensus_api::pairing::approval::ApprovalRequest::WeeklyBudget {
                weekly_msat,
                daily_msat: None,
                per_call_max_msat: Some(per_call_max_msat),
                days: None,
            },
        )
        .is_ok()
}

#[test]
fn a_started_node_enforces_the_spend_bounds_of_its_config() {
    let beta = "[spend]\nmax_per_payment_sats = 6010\nmax_daily_sats = 25000\n\
                max_weekly_sats = 25000\nbreaker_sats_per_10_minutes = 12100\n";
    assert!(ask_weekly_on_started_node(beta, 25_000_000, 6_010_000), "6,010 allowed");
    assert!(!ask_weekly_on_started_node(beta, 25_000_000, 6_011_000), "6,011 refused");
    // Without the section: the defaults, 2,500 per payment.
    assert!(ask_weekly_on_started_node("", 17_500_000, 2_500_000), "2,500 allowed");
    assert!(!ask_weekly_on_started_node("", 17_500_000, 2_501_000), "2,501 refused");
}

/// One warning line at start when a `[spend]` section leaves the ten-minute
/// breaker below the per-payment maximum; none when the breaker lets a whole
/// payment through, and none on this version's own numbers (no section).
#[test]
fn a_breaker_below_the_per_payment_maximum_warns_at_start() {
    let spend = |per_payment, breaker| crate::config::SpendConfig {
        max_per_payment_sats: per_payment,
        breaker_sats_per_10_minutes: breaker,
        ..Default::default()
    };
    let low = spend(Some(2_000), Some(500));
    let line = spend_breaker_warning(&low, &low.bounds().unwrap()).expect("warned");
    assert!(
        line.contains("500 sats") && line.contains("2000-sat"),
        "{line}"
    );
    assert!(!line.contains('\n'), "one line: {line}");
    let whole = spend(Some(2_000), Some(2_000));
    assert_eq!(
        spend_breaker_warning(&whole, &whole.bounds().unwrap()),
        None
    );
    let defaults = crate::config::SpendConfig::default();
    let bounds = defaults.bounds().unwrap();
    assert!(
        bounds.breaker_below_per_payment(),
        "the defaults alone would warn"
    );
    assert_eq!(spend_breaker_warning(&defaults, &bounds), None);
}
