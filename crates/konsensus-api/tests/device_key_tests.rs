//! Paired device keys and device-signed relation intents (relation ladder
//! steps 1–2), and approvals that survive a restart (step 3).
//!
//! A `ring` P-256 key stands in for the Secure Enclave key: the node sees the
//! same thing either way, a public key and DER signatures over exact bytes.
//! Every refusal asserts its **effect** (no grant, no key, no debit) and sits
//! beside a positive control.

use std::sync::Arc;

#[path = "common/owner_console.rs"]
mod owner_console;
use owner_console::OwnerConsole;

use ed25519_dalek::{Signer, SigningKey};
use rand::Rng;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

use konsensus_api::auth::Scope;
use konsensus_api::control::{self, ControlContext, ControlRequest, ControlResponse};
use konsensus_api::pairing::device::{
    self, intent_message, owner_approval_message, registration_message,
};
use konsensus_api::pairing::PendingDeviceKey;
use konsensus_api::pairing::{
    self, DeviceKeyStatus, PairedClient, PairingError, PairingService, RelationIntent,
};
use konsensus_api::spend_budget::{BudgetRefusal, Charge};
use konsensus_core::OwnerApprovalKey;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PEER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn fingerprint() -> String {
    let id = konsensus_core::NodeIdentity::from_mnemonic(MNEMONIC, "").unwrap();
    pairing::identity_fingerprint(&id.node_id().to_hex())
}

fn owner_key() -> OwnerApprovalKey {
    OwnerApprovalKey::from_mnemonic(MNEMONIC, "", &[9u8; 32]).unwrap()
}

/// What the owner CLI signs for a pending registration.
fn owner_sig(op: &PendingDeviceKey) -> String {
    let msg = owner_approval_message(&fingerprint(), &op.client_pubkey, op.epoch, &op.public_key);
    hex::encode(owner_key().sign(msg.as_bytes()).to_bytes())
}

fn owner_run(dir: &std::path::Path) -> (Arc<PairingService>, OwnerConsole) {
    let console = OwnerConsole::default();
    let service = Arc::new(
        PairingService::open(dir, fingerprint(), true)
            .unwrap()
            .with_owner_approval_key(owner_key().verifying_key())
            .with_owner_console(Box::new(console.clone()))
            .without_stdout_code(),
    );
    (service, console)
}

fn pair(service: &PairingService, seed: u8) -> (PairedClient, SigningKey) {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let pubkey = hex::encode(key.verifying_key().to_bytes());
    service.open_pairing_window(std::time::Duration::from_secs(60));
    let outcome = service.request_pairing("desktop app", &pubkey).unwrap();
    let challenge =
        std::fs::read(service.dir().join(format!("challenge-{}", outcome.pair_id))).unwrap();
    let msg = PairingService::proof_message(&outcome.pair_id, &pubkey, &challenge);
    let sig = hex::encode(key.sign(&msg).to_bytes());
    let client = service
        .confirm_pairing(&outcome.pair_id, &sig, pairing::default_pairing_scopes())
        .unwrap();
    (client, key)
}

fn ctx(service: &Arc<PairingService>, dir: &std::path::Path) -> ControlContext {
    ControlContext {
        service: Arc::clone(service),
        identity_fingerprint: fingerprint(),
        data_dir: dir.to_path_buf(),
        mnemonic_path: dir.join("mnemonic.txt"),
        replacement_guard: control::ReplacementGuard {
            layout: konsensus_api::bootstrap::DataDirLayout::new(dir),
            uses_identity_derived_keys: false,
            has_identity_passphrase: false,
        },
    }
}

/// The device: a P-256 key that signs exact bytes (the Secure Enclave's role).
struct Device {
    key: EcdsaKeyPair,
}

impl Device {
    fn new() -> Self {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        Self {
            key: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap(),
        }
    }
    fn public_hex(&self) -> String {
        hex::encode(self.key.public_key().as_ref())
    }
    fn sign(&self, msg: &str) -> String {
        let rng = ring::rand::SystemRandom::new();
        hex::encode(self.key.sign(&rng, msg.as_bytes()).unwrap().as_ref())
    }
    fn proof(&self, client_id: &str) -> String {
        self.sign(&registration_message(
            &fingerprint(),
            client_id,
            &self.public_hex(),
        ))
    }
}

fn nonce() -> String {
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}

fn intent(key_id: &str, peer: &str, budget_msat: u64, per_act_max_msat: u64) -> RelationIntent {
    RelationIntent {
        device_key_id: key_id.to_string(),
        peer: peer.to_string(),
        level: device::LEVEL_CONTACT,
        budget_msat,
        per_act_max_msat,
        window_secs: 86_400,
        issued_at: chrono::Utc::now().timestamp(),
        nonce: nonce(),
    }
}

/// Pair, request a device key and have the owner approve it with the code.
fn registered(
    dir: &std::path::Path,
) -> (
    Arc<PairingService>,
    OwnerConsole,
    PairedClient,
    Device,
    String,
) {
    let (service, console) = owner_run(dir);
    let (client, _) = pair(&service, 1);
    let device = Device::new();
    let op = service
        .request_device_key(
            &client.client_id,
            &device.public_hex(),
            "Alice's MacBook",
            &device.proof(&client.client_id),
        )
        .unwrap();
    let key = service
        .approve_device_key(&op.op_id, &console.owner_code(&op.op_id), &owner_sig(&op))
        .unwrap();
    (service, console, client, device, key.key_id)
}

// Retain a separate console-enrolled owner when testing legacy epoch/rotation
// invalidation. These cases must not depend on unreviewed zero-owner removal.
fn add_recovery_owner(service: &PairingService, console: &OwnerConsole) {
    let (client, _) = pair(service, 201);
    let device = Device::new();
    let op = service
        .request_device_key(
            &client.client_id,
            &device.public_hex(),
            "recovery",
            &device.proof(&client.client_id),
        )
        .unwrap();
    service
        .approve_device_key(&op.op_id, &console.owner_code(&op.op_id), &owner_sig(&op))
        .unwrap();
}

fn reviewed_remove(service: &PairingService, key_id: &str, with_pairing: bool) {
    let options = pairing::console::RevokeOptions {
        root: key_id.into(),
        cascade: false,
        with_pairing,
        keep: vec![],
        allow_zero_owner: true,
    };
    let plan = service.console_revoke_devices(&options, None).unwrap();
    service
        .console_revoke_devices(&options, Some(&plan.confirmation))
        .unwrap();
}

fn charge(recipient: &str, msat: u64) -> Vec<Charge> {
    vec![Charge {
        recipient: recipient.to_string(),
        amount_msat: msat,
    }]
}

// ─── Step 1: registration ──────────────────────────────────────────

#[test]
fn a_device_key_is_registered_only_with_proof_and_the_owner_code() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, console) = owner_run(tmp.path());
    let (client, _) = pair(&service, 1);
    let device = Device::new();
    let other = Device::new();

    // A key the client does not hold cannot even be requested.
    let err = service
        .request_device_key(
            &client.client_id,
            &device.public_hex(),
            "mac",
            &other.proof(&client.client_id),
        )
        .unwrap_err();
    assert!(matches!(err, PairingError::BadProof), "{err}");
    // A proof made for another pairing does not transfer.
    let err = service
        .request_device_key(
            &client.client_id,
            &device.public_hex(),
            "mac",
            &device.proof("someone-else"),
        )
        .unwrap_err();
    assert!(matches!(err, PairingError::BadProof), "{err}");
    assert!(service.pending_device_keys().is_empty());

    let op = service
        .request_device_key(
            &client.client_id,
            &device.public_hex(),
            "mac",
            &device.proof(&client.client_id),
        )
        .unwrap();
    assert_eq!(
        service.device_key_status(&client.client_id, &op.op_id),
        DeviceKeyStatus::Pending
    );
    // The owner console names the device command and shows the fingerprint.
    let text = console.text();
    assert!(
        text.contains(&format!("konsensus device approve --op {}", op.op_id)),
        "{text}"
    );
    assert!(
        text.contains(&format!("REGISTER DEVICE {} TO {}", op.key_id, op.op_id)),
        "{text}"
    );

    // Wrong code: nothing registered.
    let err = service
        .approve_device_key(&op.op_id, "AAAA-AAAA", &owner_sig(&op))
        .unwrap_err();
    assert!(matches!(err, PairingError::WrongOwnerCode(_)), "{err}");
    assert!(service.device_keys().is_empty());

    // POSITIVE CONTROL: the owner's code registers it, once.
    let key = service
        .approve_device_key(&op.op_id, &console.owner_code(&op.op_id), &owner_sig(&op))
        .unwrap();
    assert_eq!(key.client_id, client.client_id);
    assert_eq!(
        service.device_key_status(&client.client_id, &op.op_id),
        DeviceKeyStatus::Registered
    );
    assert_eq!(service.device_keys_for(&client.client_id).len(), 1);
    // Registering the same key again is refused.
    let err = service
        .request_device_key(
            &client.client_id,
            &device.public_hex(),
            "mac",
            &device.proof(&client.client_id),
        )
        .unwrap_err();
    assert!(matches!(err, PairingError::Malformed(_)), "{err}");
}

#[test]
fn a_node_without_an_owner_channel_registers_no_device_key() {
    let tmp = tempfile::tempdir().unwrap();
    let service = PairingService::open(tmp.path(), fingerprint(), false)
        .unwrap()
        .without_stdout_code();
    let (client, _) = pair(&service, 1);
    let device = Device::new();
    let err = service
        .request_device_key(
            &client.client_id,
            &device.public_hex(),
            "mac",
            &device.proof(&client.client_id),
        )
        .unwrap_err();
    assert!(
        matches!(err, PairingError::OwnerChannelUnavailable),
        "{err}"
    );
}

#[test]
fn malformed_keys_and_names_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, _) = owner_run(tmp.path());
    let (client, _) = pair(&service, 1);
    let device = Device::new();
    let proof = device.proof(&client.client_id);
    for bad in ["04", "zz", &format!("02{}", "11".repeat(32))] {
        let err = service
            .request_device_key(&client.client_id, bad, "mac", &proof)
            .unwrap_err();
        assert!(matches!(err, PairingError::Malformed(_)), "{bad}: {err}");
    }
    for name in ["", "a\u{202E}b", "line\nbreak", &"x".repeat(65)] {
        let err = service
            .request_device_key(&client.client_id, &device.public_hex(), name, &proof)
            .unwrap_err();
        assert!(matches!(err, PairingError::Malformed(_)), "{name:?}: {err}");
    }
}

// ─── Step 2: signed relation intents ───────────────────────────────

// IDs must identify an accepted approval, not the reusable grant or its terms.
#[test]
fn relation_envelope_identity_replaces_only_its_recipient_and_survives_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, _, client, device, key_id) = registered(tmp.path());
    let apply = |peer| {
        let i = intent(&key_id, peer, 80_000, 20_000);
        let sig = device.sign(&intent_message(
            &fingerprint(),
            &client.client_id,
            client.epoch,
            &i,
        ));
        service
            .apply_relation_intent(&client.client_id, client.epoch, &i, &sig)
            .unwrap()
    };
    let a = serde_json::to_value(apply(PEER)).unwrap();
    let a_id = a["envelope_id"]
        .as_str()
        .expect("accepted approval has an ID");
    assert!(!a_id.is_empty());
    let other = serde_json::to_value(apply(OTHER)).unwrap();
    let b = serde_json::to_value(apply(PEER)).unwrap();
    assert_ne!(b["envelope_id"], a["envelope_id"]);
    assert_ne!(b["envelope_id"], other["envelope_id"]);
    assert_eq!(a["grant"]["op_id"], b["grant"]["op_id"]);
    assert_eq!(
        b["grant"]["envelope_id_by_recipient"][PEER],
        b["envelope_id"]
    );
    assert_eq!(
        b["grant"]["envelope_id_by_recipient"][OTHER],
        other["envelope_id"]
    );
    drop(service);
    let (restarted, _) = owner_run(tmp.path());
    let view = serde_json::to_value(restarted.grant_view_for(&client.client_id).unwrap()).unwrap();
    assert_eq!(
        view["envelope_id_by_recipient"],
        b["grant"]["envelope_id_by_recipient"]
    );
}

#[test]
fn relation_envelope_identity_legacy_migration_keeps_unknown_ids_null() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, _, client, device, key_id) = registered(tmp.path());
    for peer in [PEER, OTHER] {
        let i = intent(&key_id, peer, 80_000, 20_000);
        let sig = device.sign(&intent_message(
            &fingerprint(),
            &client.client_id,
            client.epoch,
            &i,
        ));
        service
            .apply_relation_intent(&client.client_id, client.epoch, &i, &sig)
            .unwrap();
    }
    drop(service);
    let path = tmp.path().join("pairing/clients.json");
    let mut file: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    file["version"] = 7.into();
    file["grants"][0]["budget"]
        .as_object_mut()
        .unwrap()
        .remove("envelope_id_by_recipient");
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    let (service, _) = owner_run(tmp.path());
    let view = serde_json::to_value(service.grant_view_for(&client.client_id).unwrap()).unwrap();
    assert_eq!(
        view["envelope_id_by_recipient"],
        serde_json::json!({PEER: null, OTHER: null})
    );
    // A new approval gives only this recipient an identity; write upgrades to v8.
    let i = intent(&key_id, PEER, 80_000, 20_000);
    let sig = device.sign(&intent_message(
        &fingerprint(),
        &client.client_id,
        client.epoch,
        &i,
    ));
    let accepted = serde_json::to_value(
        service
            .apply_relation_intent(&client.client_id, client.epoch, &i, &sig)
            .unwrap(),
    )
    .unwrap();
    assert!(accepted["envelope_id"].is_string());
    let file: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(file["version"], konsensus_api::pairing::PAIRING_FILE_VERSION);
    drop(service);
    let (restarted, _) = owner_run(tmp.path());
    let view = serde_json::to_value(restarted.grant_view_for(&client.client_id).unwrap()).unwrap();
    assert_eq!(
        view["envelope_id_by_recipient"][PEER],
        accepted["envelope_id"]
    );
    assert_eq!(
        view["envelope_id_by_recipient"].get(OTHER),
        Some(&serde_json::Value::Null)
    );
}

#[test]
fn relation_envelope_identity_failed_write_and_replay_preserve_current_approval() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, _, client, device, key_id) = registered(tmp.path());
    let a = intent(&key_id, PEER, 80_000, 20_000);
    let a_sig = device.sign(&intent_message(
        &fingerprint(),
        &client.client_id,
        client.epoch,
        &a,
    ));
    let accepted = serde_json::to_value(
        service
            .apply_relation_intent(&client.client_id, client.epoch, &a, &a_sig)
            .unwrap(),
    )
    .unwrap();
    assert!(accepted["envelope_id"].is_string());
    let before = std::fs::read(service.dir().join("clients.json")).unwrap();
    let b = intent(&key_id, PEER, 80_000, 20_000);
    let b_sig = device.sign(&intent_message(
        &fingerprint(),
        &client.client_id,
        client.epoch,
        &b,
    ));
    // A directory at the temp-file path forces persistence to fail before rename.
    let blocked = service.dir().join("clients.json.tmp");
    std::fs::create_dir(&blocked).unwrap();
    assert!(matches!(
        service.apply_relation_intent(&client.client_id, client.epoch, &b, &b_sig),
        Err(PairingError::Io(_))
    ));
    std::fs::remove_dir(&blocked).unwrap();
    assert_eq!(
        std::fs::read(service.dir().join("clients.json")).unwrap(),
        before
    );
    let current = serde_json::to_value(service.grant_view_for(&client.client_id).unwrap()).unwrap();
    assert_eq!(
        current["envelope_id_by_recipient"][PEER],
        accepted["envelope_id"]
    );
    assert!(matches!(
        service.apply_relation_intent(&client.client_id, client.epoch, &a, &a_sig),
        Err(PairingError::BadProof)
    ));
    // A failed write did not consume B's nonce; retry accepts a new ID.
    let b = serde_json::to_value(
        service
            .apply_relation_intent(&client.client_id, client.epoch, &b, &b_sig)
            .unwrap(),
    )
    .unwrap();
    assert_ne!(b["envelope_id"], accepted["envelope_id"]);
    drop(service);
    let (restarted, _) = owner_run(tmp.path());
    assert!(matches!(
        restarted.apply_relation_intent(&client.client_id, client.epoch, &a, &a_sig),
        Err(PairingError::BadProof)
    ));
    let current =
        serde_json::to_value(restarted.grant_view_for(&client.client_id).unwrap()).unwrap();
    assert_eq!(current["envelope_id_by_recipient"][PEER], b["envelope_id"]);
}

#[test]
fn relation_envelope_identity_console_recipient_has_no_approval_identity() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, console, client, _, _) = registered(tmp.path());
    let op = service
        .create_elevation_request(&client.client_id, vec![Scope::Spend])
        .unwrap();
    service
        .grant_elevation(
            &op.op_id,
            &console.owner_code(&op.op_id),
            konsensus_api::spend_budget::GrantTerms::new(100_000).recipient(PEER, 80_000),
        )
        .unwrap();
    let view = serde_json::to_value(service.grant_view_for(&client.client_id).unwrap()).unwrap();
    assert_eq!(
        view["envelope_id_by_recipient"],
        serde_json::json!({PEER: null})
    );
}

#[test]
fn a_signed_intent_opens_a_recipient_bound_envelope() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, _, client, device, key_id) = registered(tmp.path());
    let i = intent(&key_id, PEER, 24_000, 20_000);
    let sig = device.sign(&intent_message(
        &fingerprint(),
        &client.client_id,
        client.epoch,
        &i,
    ));
    let view = service
        .apply_relation_intent(&client.client_id, client.epoch, &i, &sig)
        .unwrap()
        .grant;
    assert!(view.recipients_only);
    assert_eq!(view.per_call_max_msat, 6_000);
    assert_eq!(view.per_recipient_msat.get(PEER), Some(&24_000));
    assert_eq!(view.per_act_max_by_recipient.get(PEER), Some(&20_000));

    // The pairing's token now carries spend.
    let key = SigningKey::from_bytes(&[1; 32]);
    let challenge = service.issue_token_challenge(&client.client_id).unwrap();
    let sig_tok = hex::encode(key.sign(challenge.as_bytes()).to_bytes());
    let issued = service
        .issue_token(
            "node",
            "test-secret-at-least-32-bytes-long!",
            &client.client_id,
            &challenge,
            &sig_tok,
        )
        .unwrap();
    assert!(issued.scopes.contains(&Scope::Spend));

    // Within the envelope: paid. Above the per-call max, another peer, or
    // past the budget: refused before anything is debited.
    service
        .reserve_spend(&client.client_id, client.epoch, charge(PEER, 6_000))
        .unwrap();
    let per_act = service
        .reserve_spend(&client.client_id, client.epoch, charge(PEER, 7_000))
        .unwrap_err();
    assert!(
        matches!(per_act, BudgetRefusal::PerCall { max_msat: 6_000 }),
        "{per_act:?}"
    );
    let other = service
        .reserve_spend(&client.client_id, client.epoch, charge(OTHER, 1))
        .unwrap_err();
    assert!(
        matches!(other, BudgetRefusal::Recipient { .. }),
        "{other:?}"
    );
    // Stay below breaker limits so this test isolates recipient exhaustion.
    for _ in 0..3 {
        service
            .reserve_spend(&client.client_id, client.epoch, charge(PEER, 6_000))
            .unwrap();
    }
    let spent = service
        .reserve_spend(&client.client_id, client.epoch, charge(PEER, 1))
        .unwrap_err();
    assert!(
        matches!(
            spent,
            BudgetRefusal::Recipient { .. } | BudgetRefusal::Total { .. }
        ),
        "{spent:?}"
    );
    let used = service
        .grant_view_for(&client.client_id)
        .unwrap()
        .used_by_recipient[PEER];
    assert_eq!(used, 24_000, "exactly the envelope, never more");

    // A new tap renews the envelope on top of what was used.
    let again = intent(&key_id, PEER, 50_000, 20_000);
    let sig = device.sign(&intent_message(
        &fingerprint(),
        &client.client_id,
        client.epoch,
        &again,
    ));
    service
        .apply_relation_intent(&client.client_id, client.epoch, &again, &sig)
        .unwrap();
    service
        .reserve_spend(&client.client_id, client.epoch, charge(PEER, 6_000))
        .unwrap();
}

#[test]
fn a_second_peer_gets_its_own_envelope_without_touching_the_first() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, _, client, device, key_id) = registered(tmp.path());
    for (peer, budget) in [(PEER, 100_000), (OTHER, 30_000)] {
        let i = intent(&key_id, peer, budget, 10_000);
        let sig = device.sign(&intent_message(
            &fingerprint(),
            &client.client_id,
            client.epoch,
            &i,
        ));
        service
            .apply_relation_intent(&client.client_id, client.epoch, &i, &sig)
            .unwrap();
    }
    let view = service.grant_view_for(&client.client_id).unwrap();
    assert_eq!(view.budget_msat, 130_000);
    assert_eq!(view.per_call_max_msat, 6_000);
    assert_eq!(view.per_recipient_msat[PEER], 100_000);
    assert_eq!(view.per_recipient_msat[OTHER], 30_000);
    // A room act paying both, each within its own per-act max, is one call.
    service
        .reserve_spend(
            &client.client_id,
            client.epoch,
            vec![
                Charge {
                    recipient: PEER.into(),
                    amount_msat: 3_000,
                },
                Charge {
                    recipient: OTHER.into(),
                    amount_msat: 3_000,
                },
            ],
        )
        .unwrap();
}

#[test]
fn a_tampered_replayed_stale_or_misbound_intent_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, _, client, device, key_id) = registered(tmp.path());
    let fp = fingerprint();
    let no_grant =
        |service: &PairingService| assert!(service.grant_view_for(&client.client_id).is_none());

    // Tampered terms: signed 1,000, sent 100,000.
    let signed = intent(&key_id, PEER, 1_000, 1_000);
    let sig = device.sign(&intent_message(
        &fp,
        &client.client_id,
        client.epoch,
        &signed,
    ));
    let tampered = RelationIntent {
        budget_msat: 100_000,
        per_act_max_msat: 100_000,
        ..signed.clone()
    };
    let err = service
        .apply_relation_intent(&client.client_id, client.epoch, &tampered, &sig)
        .unwrap_err();
    assert!(matches!(err, PairingError::BadProof), "{err}");
    // Another peer under the same signature.
    let moved = RelationIntent {
        peer: OTHER.into(),
        ..signed.clone()
    };
    assert!(matches!(
        service
            .apply_relation_intent(&client.client_id, client.epoch, &moved, &sig)
            .unwrap_err(),
        PairingError::BadProof
    ));
    // Signed for another node or another pairing.
    for (node, cid) in [
        ("0".repeat(64), client.client_id.clone()),
        (fp.clone(), "other-client".into()),
    ] {
        let s = device.sign(&intent_message(&node, &cid, client.epoch, &signed));
        assert!(matches!(
            service
                .apply_relation_intent(&client.client_id, client.epoch, &signed, &s)
                .unwrap_err(),
            PairingError::BadProof
        ));
    }
    // A key that is not registered, even with a valid signature of its own.
    let stranger = Device::new();
    let foreign = RelationIntent {
        device_key_id: device::key_id_for(&hex::decode(stranger.public_hex()).unwrap()),
        ..signed.clone()
    };
    let s = stranger.sign(&intent_message(
        &fp,
        &client.client_id,
        client.epoch,
        &foreign,
    ));
    assert!(matches!(
        service
            .apply_relation_intent(&client.client_id, client.epoch, &foreign, &s)
            .unwrap_err(),
        PairingError::NotGrantable(_)
    ));
    // Too old, or from the future.
    for skew in [
        -(device::INTENT_MAX_SKEW_SECS + 5),
        device::INTENT_MAX_SKEW_SECS + 5,
    ] {
        let stale = RelationIntent {
            issued_at: chrono::Utc::now().timestamp() + skew,
            nonce: nonce(),
            ..signed.clone()
        };
        let s = device.sign(&intent_message(
            &fp,
            &client.client_id,
            client.epoch,
            &stale,
        ));
        assert!(matches!(
            service
                .apply_relation_intent(&client.client_id, client.epoch, &stale, &s)
                .unwrap_err(),
            PairingError::Expired
        ));
    }
    // Out of bounds, even when signed.
    for bad in [
        RelationIntent {
            level: 0,
            ..signed.clone()
        },
        RelationIntent {
            level: 2,
            ..signed.clone()
        },
        RelationIntent {
            window_secs: 86_401,
            ..signed.clone()
        },
        RelationIntent {
            window_secs: 59,
            ..signed.clone()
        },
        RelationIntent {
            budget_msat: device::RELATION_MAX_BUDGET_MSAT + 1,
            ..signed.clone()
        },
        RelationIntent {
            per_act_max_msat: 1_001,
            ..signed.clone()
        },
        RelationIntent {
            budget_msat: 0,
            ..signed.clone()
        },
        RelationIntent {
            peer: PEER.to_uppercase(),
            ..signed.clone()
        },
        RelationIntent {
            nonce: "short".into(),
            ..signed.clone()
        },
    ] {
        let s = device.sign(&intent_message(&fp, &client.client_id, client.epoch, &bad));
        let err = service
            .apply_relation_intent(&client.client_id, client.epoch, &bad, &s)
            .unwrap_err();
        assert!(
            matches!(
                err,
                PairingError::Malformed(_) | PairingError::NotGrantable(_)
            ),
            "{bad:?}: {err}"
        );
    }
    // A stale token epoch.
    assert!(matches!(
        service
            .apply_relation_intent(&client.client_id, client.epoch + 1, &signed, &sig)
            .unwrap_err(),
        PairingError::PairingInvalid(_)
    ));
    no_grant(&service);

    // POSITIVE CONTROL, then a replay of the same signed intent.
    service
        .apply_relation_intent(&client.client_id, client.epoch, &signed, &sig)
        .unwrap();
    let err = service
        .apply_relation_intent(&client.client_id, client.epoch, &signed, &sig)
        .unwrap_err();
    assert!(
        matches!(err, PairingError::BadProof),
        "a replay must not renew the envelope: {err}"
    );
    assert_eq!(
        service
            .grant_view_for(&client.client_id)
            .unwrap()
            .budget_msat,
        1_000
    );

    // The replay record is durable: a restart does not forget it.
    drop(service);
    let (service, _) = owner_run(tmp.path());
    let err = service
        .apply_relation_intent(&client.client_id, client.epoch, &signed, &sig)
        .unwrap_err();
    assert!(matches!(err, PairingError::BadProof), "{err}");
}

#[test]
fn a_v1_signature_or_a_previous_epoch_does_not_open_a_grant() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, console, client, device, key_id) = registered(tmp.path());
    let fp = fingerprint();
    let no_grant =
        |service: &PairingService| assert!(service.grant_view_for(&client.client_id).is_none());
    let signed = intent(&key_id, PEER, 1_000, 1_000);

    // The historical v1 domain, signed by the live key. Verification rebuilds
    // v2 only, so this signature is not a grant.
    let v1 = format!(
        "bitsov-relation-intent-v1\nnode:{fp}\nclient:{}\ndevice:{}\npeer:{}\nlevel:{}\n\
         budget_msat:{}\nper_act_max_msat:{}\nwindow_secs:{}\nissued_at:{}\nnonce:{}",
        client.client_id,
        signed.device_key_id,
        signed.peer,
        signed.level,
        signed.budget_msat,
        signed.per_act_max_msat,
        signed.window_secs,
        signed.issued_at,
        signed.nonce
    );
    let err = service
        .apply_relation_intent(&client.client_id, client.epoch, &signed, &device.sign(&v1))
        .unwrap_err();
    assert!(matches!(err, PairingError::BadProof), "{err}");
    no_grant(&service);

    // Epoch is inside the verified bytes. Applying at the live epoch with a
    // signature over the next epoch fails the signature, not the key lookup.
    let err = service
        .apply_relation_intent(
            &client.client_id,
            client.epoch,
            &signed,
            &device.sign(&intent_message(
                &fp,
                &client.client_id,
                client.epoch + 1,
                &signed,
            )),
        )
        .unwrap_err();
    assert!(matches!(err, PairingError::BadProof), "{err}");
    no_grant(&service);

    // Captured before the bump. Re-approving the same public key at the new
    // epoch must not make this signature verify.
    let captured = device.sign(&intent_message(
        &fp,
        &client.client_id,
        client.epoch,
        &signed,
    ));
    add_recovery_owner(&service, &console);
    let new_epoch = service.bump_epoch(&client.client_id).unwrap();
    assert_eq!(new_epoch, client.epoch + 1);
    let op = service
        .request_device_key(
            &client.client_id,
            &device.public_hex(),
            "Alice's MacBook",
            &device.proof(&client.client_id),
        )
        .unwrap();
    assert_eq!(op.epoch, new_epoch);
    let key = service
        .approve_device_key(&op.op_id, &console.owner_code(&op.op_id), &owner_sig(&op))
        .unwrap();
    assert_eq!(key.key_id, key_id);
    assert_eq!(key.epoch, new_epoch);
    let err = service
        .apply_relation_intent(&client.client_id, new_epoch, &signed, &captured)
        .unwrap_err();
    assert!(matches!(err, PairingError::BadProof), "{err}");
    no_grant(&service);

    let fresh = intent(&key_id, PEER, 1_000, 1_000);
    service
        .apply_relation_intent(
            &client.client_id,
            new_epoch,
            &fresh,
            &device.sign(&intent_message(&fp, &client.client_id, new_epoch, &fresh)),
        )
        .unwrap();
    assert_eq!(
        service
            .grant_view_for(&client.client_id)
            .unwrap()
            .budget_msat,
        1_000
    );
}

#[test]
fn intents_are_rate_limited_per_client() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, _, client, device, key_id) = registered(tmp.path());
    for _ in 0..device::RELATION_INTENTS_PER_HOUR {
        let i = intent(&key_id, PEER, 1_000, 1_000);
        let s = device.sign(&intent_message(
            &fingerprint(),
            &client.client_id,
            client.epoch,
            &i,
        ));
        service
            .apply_relation_intent(&client.client_id, client.epoch, &i, &s)
            .unwrap();
    }
    let i = intent(&key_id, PEER, 1_000, 1_000);
    let s = device.sign(&intent_message(
        &fingerprint(),
        &client.client_id,
        client.epoch,
        &i,
    ));
    let err = service
        .apply_relation_intent(&client.client_id, client.epoch, &i, &s)
        .unwrap_err();
    assert!(matches!(err, PairingError::TooManyPending), "{err}");
}

#[test]
fn revoking_the_key_or_the_pairing_ends_the_envelopes() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, _, client, device, key_id) = registered(tmp.path());
    let open = |service: &PairingService| {
        let i = intent(&key_id, PEER, 10_000, 10_000);
        let s = device.sign(&intent_message(
            &fingerprint(),
            &client.client_id,
            client.epoch,
            &i,
        ));
        service.apply_relation_intent(&client.client_id, client.epoch, &i, &s)
    };
    open(&service).unwrap();
    service
        .revoke_device_key(&key_id, Some("someone-else"))
        .unwrap_err();
    reviewed_remove(&service, &key_id, false);
    assert!(matches!(
        service
            .reserve_spend(&client.client_id, client.epoch, charge(PEER, 1))
            .unwrap_err(),
        BudgetRefusal::NoGrant
    ));
    assert!(matches!(
        open(&service).unwrap_err(),
        PairingError::NotGrantable(_)
    ));

    // An epoch bump retires every key of the pairing.
    let tmp = tempfile::tempdir().unwrap();
    let (service, console, client, device, key_id) = registered(tmp.path());
    add_recovery_owner(&service, &console);
    service.bump_epoch(&client.client_id).unwrap();
    let i = intent(&key_id, PEER, 10_000, 10_000);
    let s = device.sign(&intent_message(
        &fingerprint(),
        &client.client_id,
        client.epoch,
        &i,
    ));
    let err = service
        .apply_relation_intent(&client.client_id, client.epoch + 1, &i, &s)
        .unwrap_err();
    assert!(matches!(err, PairingError::NotGrantable(_)), "{err}");
    assert!(service.device_keys_for(&client.client_id).is_empty());
}

#[test]
fn a_relation_grant_requires_console_revocation_before_replacing_its_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, console, client, device, key_id) = registered(tmp.path());
    let op = service
        .create_elevation_request(&client.client_id, vec![Scope::Spend])
        .unwrap();
    service
        .grant_elevation(
            &op.op_id,
            &console.owner_code(&op.op_id),
            konsensus_api::spend_budget::GrantTerms::new(1_000_000),
        )
        .unwrap();
    // The console grant pays anyone within its total...
    service
        .reserve_spend(&client.client_id, client.epoch, charge(OTHER, 1_000))
        .unwrap();
    // A device intent must not erase the console grant's breaker history,
    // limits or unresolved outcomes. Only an owner console revocation permits it.
    let i = intent(&key_id, PEER, 10_000, 10_000);
    let s = device.sign(&intent_message(
        &fingerprint(),
        &client.client_id,
        client.epoch,
        &i,
    ));
    let before = service.grant_views();
    assert!(service
        .apply_relation_intent(&client.client_id, client.epoch, &i, &s)
        .is_err());
    assert_eq!(service.grant_views(), before);
    service.revoke_grants(Some(&client.client_id)).unwrap();
    service
        .apply_relation_intent(&client.client_id, client.epoch, &i, &s)
        .unwrap();
    assert!(service
        .reserve_spend(&client.client_id, client.epoch, charge(OTHER, 1_000))
        .is_err());
    service
        .reserve_spend(&client.client_id, client.epoch, charge(PEER, 1_000))
        .unwrap();
}

#[test]
fn http_cannot_reach_the_owner_approval_and_the_signature_is_the_only_way_in() {
    // Structural: see handlers/device_routes.rs tests. Here: the control
    // socket is where a device key is approved.
    let tmp = tempfile::tempdir().unwrap();
    let (service, console) = owner_run(tmp.path());
    let (client, _) = pair(&service, 1);
    let device = Device::new();
    let op = service
        .request_device_key(
            &client.client_id,
            &device.public_hex(),
            "mac",
            &device.proof(&client.client_id),
        )
        .unwrap();
    let ctx = ctx(&service, tmp.path());
    match control::handle(
        &ctx,
        ControlRequest::Describe {
            op_id: op.op_id.clone(),
        },
    ) {
        ControlResponse::Describe { summary, .. } => {
            assert!(
                summary.contains(&device::key_fingerprint(&op.key_id)),
                "{summary}"
            );
            assert!(!summary.contains(&console.owner_code(&op.op_id)));
        }
        other => panic!("{other:?}"),
    }
    let reply = control::handle(
        &ctx,
        ControlRequest::ApproveDeviceKey {
            op_id: op.op_id.clone(),
            confirmation: console.owner_code(&op.op_id),
            owner_signature: owner_sig(&op),
        },
    );
    assert!(matches!(reply, ControlResponse::Ok { .. }), "{reply:?}");
    match control::handle(&ctx, ControlRequest::Status) {
        ControlResponse::Status { device_keys, .. } => assert_eq!(device_keys.len(), 1),
        other => panic!("{other:?}"),
    }
}

// ─── Step 3: approvals survive a restart; the client can cancel ────

#[test]
fn a_restart_reissues_codes_instead_of_losing_the_approval() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, console) = owner_run(tmp.path());
    let (client, _) = pair(&service, 1);
    let device = Device::new();
    let reg = service
        .request_device_key(
            &client.client_id,
            &device.public_hex(),
            "mac",
            &device.proof(&client.client_id),
        )
        .unwrap();
    let grant = service
        .create_elevation_request(&client.client_id, vec![Scope::Spend])
        .unwrap();
    let old_reg_code = console.owner_code(&reg.op_id);
    let old_grant_code = console.owner_code(&grant.op_id);
    drop(service);

    let (service, console) = owner_run(tmp.path());
    // Before re-issue the codes are gone: the client would see "lost".
    assert_eq!(
        service.device_key_status(&client.client_id, &reg.op_id),
        DeviceKeyStatus::Lost
    );
    assert_eq!(service.reissue_owner_challenges().unwrap(), 2);
    assert_eq!(
        service.device_key_status(&client.client_id, &reg.op_id),
        DeviceKeyStatus::Pending
    );
    assert_eq!(
        service
            .elevation_status(&client.client_id, &grant.op_id)
            .unwrap(),
        pairing::ElevationStatus::Pending
    );

    // The old codes do not carry over; the new ones approve.
    assert!(service
        .approve_device_key(&reg.op_id, &old_reg_code, &owner_sig(&reg))
        .is_err());
    service
        .approve_device_key(
            &reg.op_id,
            &console.owner_code(&reg.op_id),
            &owner_sig(&reg),
        )
        .unwrap();
    assert!(service
        .grant_elevation(
            &grant.op_id,
            &old_grant_code,
            konsensus_api::spend_budget::GrantTerms::new(1_000)
        )
        .is_err());
    service
        .grant_elevation(
            &grant.op_id,
            &console.owner_code(&grant.op_id),
            konsensus_api::spend_budget::GrantTerms::new(1_000),
        )
        .unwrap();
    // Re-issuing twice prints nothing new for a live code.
    assert_eq!(service.reissue_owner_challenges().unwrap(), 0);
}

#[test]
fn a_client_cancels_only_its_own_pending_request() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, console) = owner_run(tmp.path());
    let (a, _) = pair(&service, 1);
    let (b, _) = pair(&service, 2);
    let op = service
        .create_elevation_request(&a.client_id, vec![Scope::Spend])
        .unwrap();
    let code = console.owner_code(&op.op_id);
    assert!(matches!(
        service.cancel_pending(&b.client_id, &op.op_id),
        Err(PairingError::UnknownOperation)
    ));
    service.cancel_pending(&a.client_id, &op.op_id).unwrap();
    assert!(matches!(
        service.elevation_status(&a.client_id, &op.op_id),
        Err(PairingError::UnknownOperation)
    ));
    assert!(service
        .grant_elevation(
            &op.op_id,
            &code,
            konsensus_api::spend_budget::GrantTerms::new(1_000)
        )
        .is_err());
    assert!(service.reload_from_disk().unwrap().grants.is_empty());
}

#[test]
fn a_client_cannot_cancel_another_clients_pending_device_key() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, _) = owner_run(tmp.path());
    let (a, _) = pair(&service, 1);
    let (b, _) = pair(&service, 2);
    let device = Device::new();
    let op = service
        .request_device_key(
            &a.client_id,
            &device.public_hex(),
            "mac",
            &device.proof(&a.client_id),
        )
        .unwrap();
    assert_eq!(
        service.device_key_status(&a.client_id, &op.op_id),
        DeviceKeyStatus::Pending
    );

    assert!(matches!(
        service.cancel_pending(&b.client_id, &op.op_id),
        Err(PairingError::UnknownOperation)
    ));
    assert_eq!(
        service.device_key_status(&a.client_id, &op.op_id),
        DeviceKeyStatus::Pending
    );
}

#[test]
fn a_rotated_pairing_can_register_the_same_device_again() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, console, client, device, _) = registered(tmp.path());
    add_recovery_owner(&service, &console);
    let old_key = SigningKey::from_bytes(&[1; 32]);
    let new_key = SigningKey::from_bytes(&[7; 32]);
    let new_pub = hex::encode(new_key.verifying_key().to_bytes());
    let msg = format!("bitsov-pair-rotate-v1:{}:{new_pub}", client.client_id);
    let sig = hex::encode(old_key.sign(msg.as_bytes()).to_bytes());
    let rotated = service
        .rotate_client_key(&client.client_id, &new_pub, &sig)
        .unwrap();
    assert!(
        service
            .device_keys()
            .iter()
            .all(|key| key.client_id != client.client_id),
        "keys of the old pairing id are retired"
    );
    let op = service
        .request_device_key(
            &rotated.client_id,
            &device.public_hex(),
            "mac",
            &device.proof(&rotated.client_id),
        )
        .unwrap();
    service
        .approve_device_key(&op.op_id, &console.owner_code(&op.op_id), &owner_sig(&op))
        .unwrap();
}

#[test]
fn registration_requests_are_rate_limited_per_client() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, _) = owner_run(tmp.path());
    let (client, _) = pair(&service, 1);
    let (a, b) = (Device::new(), Device::new());
    service
        .request_device_key(
            &client.client_id,
            &a.public_hex(),
            "mac",
            &a.proof(&client.client_id),
        )
        .unwrap();
    let err = service
        .request_device_key(
            &client.client_id,
            &b.public_hex(),
            "mac",
            &b.proof(&client.client_id),
        )
        .unwrap_err();
    assert!(matches!(err, PairingError::TooManyPending), "{err}");
}

#[test]
fn an_absurd_issued_at_is_refused_not_a_panic() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, _, client, device, key_id) = registered(tmp.path());
    let i = RelationIntent {
        issued_at: i64::MIN,
        ..intent(&key_id, PEER, 1_000, 1_000)
    };
    let s = device.sign(&intent_message(
        &fingerprint(),
        &client.client_id,
        client.epoch,
        &i,
    ));
    assert!(matches!(
        service.apply_relation_intent(&client.client_id, client.epoch, &i, &s),
        Err(PairingError::Expired)
    ));
}

// ─── The owner-approval key (identity model v2) ────────────────────

#[test]
fn registration_needs_the_owner_key_signature_over_this_exact_tuple() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, console) = owner_run(tmp.path());
    let (client, _) = pair(&service, 1);
    let device = Device::new();
    let op = service
        .request_device_key(
            &client.client_id,
            &device.public_hex(),
            "mac",
            &device.proof(&client.client_id),
        )
        .unwrap();
    let code = console.owner_code(&op.op_id);
    let sign =
        |key: &OwnerApprovalKey, msg: String| hex::encode(key.sign(msg.as_bytes()).to_bytes());
    let other_owner = OwnerApprovalKey::from_mnemonic(MNEMONIC, "", &[1u8; 32]).unwrap();
    let other_device = Device::new();
    for bad in [
        String::new(),
        "zz".into(),
        // Another seed's owner key.
        sign(
            &other_owner,
            owner_approval_message(&fingerprint(), &op.client_pubkey, op.epoch, &op.public_key),
        ),
        // The right key over a different device, epoch, pairing or node.
        sign(
            &owner_key(),
            owner_approval_message(
                &fingerprint(),
                &op.client_pubkey,
                op.epoch,
                &other_device.public_hex(),
            ),
        ),
        sign(
            &owner_key(),
            owner_approval_message(
                &fingerprint(),
                &op.client_pubkey,
                op.epoch + 1,
                &op.public_key,
            ),
        ),
        sign(
            &owner_key(),
            owner_approval_message(&fingerprint(), &"11".repeat(32), op.epoch, &op.public_key),
        ),
        sign(
            &owner_key(),
            owner_approval_message(&"0".repeat(32), &op.client_pubkey, op.epoch, &op.public_key),
        ),
    ] {
        let err = service
            .approve_device_key(&op.op_id, &code, &bad)
            .unwrap_err();
        assert!(matches!(err, PairingError::BadProof), "{err}");
    }
    assert!(service.device_keys().is_empty());
    // A bad signature spends none of the owner's code attempts.
    service
        .approve_device_key(&op.op_id, &code, &owner_sig(&op))
        .unwrap();
    assert_eq!(service.device_keys()[0].owner_approval, owner_sig(&op));
}

#[test]
fn a_device_key_written_into_data_dir_authorizes_nothing() {
    // Write access to data_dir is no longer the root of the chain: a record
    // added to the pairing store without the owner key's signature (or with
    // a signature for another key) is refused on every use.
    let tmp = tempfile::tempdir().unwrap();
    let (service, _, client, device, key_id) = registered(tmp.path());
    let attacker = Device::new();
    let attacker_id = device::key_id_for(&hex::decode(attacker.public_hex()).unwrap());
    drop(service);
    let path = tmp.path().join("pairing").join("clients.json");
    let mut file: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let genuine = file["device_keys"][0].clone();
    for approval in [
        String::new(),
        genuine["owner_approval"].as_str().unwrap().to_string(),
    ] {
        let mut forged = genuine.clone();
        forged["key_id"] = attacker_id.clone().into();
        forged["public_key"] = attacker.public_hex().into();
        forged["owner_approval"] = approval.into();
        file["device_keys"].as_array_mut().unwrap().push(forged);
    }
    std::fs::write(&path, serde_json::to_vec_pretty(&file).unwrap()).unwrap();
    let (service, _) = owner_run(tmp.path());
    let i = intent(&attacker_id, PEER, 10_000, 10_000);
    let s = attacker.sign(&intent_message(
        &fingerprint(),
        &client.client_id,
        client.epoch,
        &i,
    ));
    let err = service
        .apply_relation_intent(&client.client_id, client.epoch, &i, &s)
        .unwrap_err();
    assert!(matches!(err, PairingError::NotGrantable(_)), "{err}");
    assert!(service.grant_view_for(&client.client_id).is_none());

    // POSITIVE CONTROL: the owner-approved key still works after the reload.
    let i = intent(&key_id, PEER, 10_000, 10_000);
    let s = device.sign(&intent_message(
        &fingerprint(),
        &client.client_id,
        client.epoch,
        &i,
    ));
    service
        .apply_relation_intent(&client.client_id, client.epoch, &i, &s)
        .unwrap();
}

#[test]
fn a_node_started_without_an_owner_key_honours_no_device_key() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, _, client, device, key_id) = registered(tmp.path());
    // Same data_dir, but the node was not given the owner-approval public key.
    let service = PairingService::open(tmp.path(), fingerprint(), true)
        .unwrap()
        .without_stdout_code();
    let i = intent(&key_id, PEER, 10_000, 10_000);
    let s = device.sign(&intent_message(
        &fingerprint(),
        &client.client_id,
        client.epoch,
        &i,
    ));
    assert!(matches!(
        service
            .apply_relation_intent(&client.client_id, client.epoch, &i, &s)
            .unwrap_err(),
        PairingError::DeviceApprovalsDisabled(device::OWNER_KEY_UNAVAILABLE)
    ));
}

#[test]
fn a_node_running_from_a_plaintext_seed_disables_device_authority_node_wide() {
    // Review #147 delta repro: a same-user process reads the plaintext seed,
    // derives an owner key and writes a correctly signed device record. With
    // the node started from a plaintext seed, nothing device-signed works.
    let tmp = tempfile::tempdir().unwrap();
    let (_, _, client, device, key_id) = registered(tmp.path());
    let service = PairingService::open(tmp.path(), fingerprint(), true)
        .unwrap()
        .without_stdout_code()
        .with_owner_approval_key(owner_key().verifying_key())
        .with_device_authority_disabled(device::SEED_NOT_ENCRYPTED);
    assert_eq!(
        service.device_authority_off(),
        Some(device::SEED_NOT_ENCRYPTED)
    );
    let i = intent(&key_id, PEER, 10_000, 10_000);
    let s = device.sign(&intent_message(
        &fingerprint(),
        &client.client_id,
        client.epoch,
        &i,
    ));
    let err = service
        .apply_relation_intent(&client.client_id, client.epoch, &i, &s)
        .unwrap_err();
    assert!(
        matches!(
            err,
            PairingError::DeviceApprovalsDisabled(device::SEED_NOT_ENCRYPTED)
        ),
        "{err}"
    );
    assert!(
        err.to_string()
            .contains("Encrypt your recovery phrase to enable Touch ID approvals"),
        "{err}"
    );
    assert!(service.grant_view_for(&client.client_id).is_none());
    // Registration is off too, before any proof is even checked.
    let other = Device::new();
    let err = service
        .request_device_key(
            &client.client_id,
            &other.public_hex(),
            "mac",
            &other.proof(&client.client_id),
        )
        .unwrap_err();
    assert!(
        matches!(
            err,
            PairingError::DeviceApprovalsDisabled(device::SEED_NOT_ENCRYPTED)
        ),
        "{err}"
    );
    // POSITIVE CONTROL: the same state with the node started from the encrypted seed.
    let (service, _) = owner_run(tmp.path());
    service
        .apply_relation_intent(&client.client_id, client.epoch, &i, &s)
        .unwrap();
}

fn local_run(dir: &std::path::Path) -> PairingService {
    PairingService::open(dir, fingerprint(), false)
        .unwrap()
        .with_local_owner_device()
        .with_owner_approval_key(owner_key().verifying_key())
        .without_stdout_code()
}

fn token_scopes(service: &PairingService, client: &PairedClient) -> Vec<Scope> {
    let challenge = service.issue_token_challenge(&client.client_id).unwrap();
    let signature = hex::encode(
        SigningKey::from_bytes(&[1; 32])
            .sign(challenge.as_bytes())
            .to_bytes(),
    );
    service
        .issue_token(
            "node",
            "test-secret-at-least-32-bytes-long!",
            &client.client_id,
            &challenge,
            &signature,
        )
        .unwrap()
        .scopes
}

#[test]
fn local_owner_without_verifier_cannot_spend_stored_device_grants() {
    let tmp = tempfile::tempdir().unwrap();
    let (console, _, client, device, key_id) = registered(tmp.path());
    drop(console);
    let local = local_run(tmp.path());
    let i = intent(&key_id, PEER, 10_000, 1_000);
    let sig = device.sign(&intent_message(
        &fingerprint(),
        &client.client_id,
        client.epoch,
        &i,
    ));
    local
        .apply_relation_intent(&client.client_id, client.epoch, &i, &sig)
        .unwrap();
    assert!(token_scopes(&local, &client).contains(&Scope::Spend));
    drop(local);

    // Exercise both a missing verifier and one explicitly disabled after installation.
    for disabled in [false, true] {
        let service = PairingService::open(tmp.path(), fingerprint(), false)
            .unwrap()
            .with_local_owner_device()
            .without_stdout_code();
        let service = if disabled {
            service
                .with_owner_approval_key(owner_key().verifying_key())
                .with_device_authority_disabled(device::OWNER_KEY_UNAVAILABLE)
        } else {
            service
        };
        let reservation = service.reserve_spend(&client.client_id, client.epoch, charge(PEER, 1));
        let scopes = token_scopes(&service, &client);
        assert!(
            matches!(reservation, Err(BudgetRefusal::NoGrant)) && !scopes.contains(&Scope::Spend),
            "unavailable verifier must block reservation and spend scope: {reservation:?}, {scopes:?}"
        );
    }
}

#[test]
fn local_owner_accepts_console_enrolled_key_but_restart_without_flag_refuses() {
    let tmp = tempfile::tempdir().unwrap();
    let (console, _, client, device, key_id) = registered(tmp.path());
    assert_eq!(console.device_keys()[0].enrolled_by, "console");
    drop(console);
    let local = local_run(tmp.path());
    assert!(!local.owner_control_enabled());
    let i = intent(&key_id, PEER, 10_000, 1_000);
    let sig = device.sign(&intent_message(
        &fingerprint(),
        &client.client_id,
        client.epoch,
        &i,
    ));
    local
        .apply_relation_intent(&client.client_id, client.epoch, &i, &sig)
        .unwrap();
    assert!(token_scopes(&local, &client).contains(&Scope::Spend));
    local
        .reserve_spend(&client.client_id, client.epoch, charge(PEER, 1_000))
        .unwrap();
    assert!(matches!(
        local.reserve_spend(&client.client_id, client.epoch, charge(OTHER, 1)),
        Err(BudgetRefusal::Recipient { .. })
    ));
    drop(local);
    let local = local_run(tmp.path());
    assert!(
        local
            .apply_relation_intent(&client.client_id, client.epoch, &i, &sig)
            .is_err(),
        "nonce survives restart"
    );
    drop(local);
    let restarted = PairingService::open(tmp.path(), fingerprint(), false)
        .unwrap()
        .with_device_authority_disabled(device::SEED_PASSWORD_NOT_TYPED)
        .without_stdout_code();
    assert_eq!(
        restarted.device_authority_off(),
        Some(device::SEED_PASSWORD_NOT_TYPED)
    );
    assert!(matches!(
        restarted.apply_relation_intent(&client.client_id, client.epoch, &i, &sig),
        Err(PairingError::OwnerChannelUnavailable)
    ));
    assert!(!token_scopes(&restarted, &client).contains(&Scope::Spend));
    assert!(matches!(
        restarted.reserve_spend(&client.client_id, client.epoch, charge(PEER, 1)),
        Err(BudgetRefusal::NoGrant)
    ));
}

#[test]
fn local_owner_reverifies_approval_client_epoch_and_revocation() {
    for mutation in [
        "owner_approval",
        "client_pubkey",
        "epoch",
        "revoked",
        "legacy",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (service, _, client, device, key_id) = registered(tmp.path());
        drop(service);
        let path = tmp.path().join("pairing/clients.json");
        let mut file: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        match mutation {
            "owner_approval" => file["device_keys"][0][mutation] = "00".repeat(64).into(),
            "client_pubkey" => file["device_keys"][0][mutation] = "ff".repeat(32).into(),
            "epoch" => file["device_keys"][0][mutation] = (client.epoch + 1).into(),
            "revoked" => file["device_keys"] = serde_json::json!([]),
            "legacy" => {
                file["device_keys"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("enrolled_by");
            }
            _ => unreachable!(),
        }
        std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        let local = local_run(tmp.path());
        let i = intent(&key_id, PEER, 10_000, 1_000);
        let sig = device.sign(&intent_message(
            &fingerprint(),
            &client.client_id,
            client.epoch,
            &i,
        ));
        let result = local.apply_relation_intent(&client.client_id, client.epoch, &i, &sig);
        if mutation == "legacy" {
            result.unwrap();
            assert_eq!(local.device_keys()[0].enrolled_by, "console");
        } else {
            assert!(
                matches!(result, Err(PairingError::NotGrantable(_))),
                "{mutation}: {result:?}"
            );
            assert!(local.grant_view_for(&client.client_id).is_none());
            assert!(matches!(
                local.reserve_spend(&client.client_id, client.epoch, charge(PEER, 1)),
                Err(BudgetRefusal::NoGrant)
            ));
        }
    }
}

#[test]
fn local_owner_honours_only_recipient_bound_device_grants_from_disk() {
    for (granted_by, recipients_only, allowed) in [
        ("cli", true, false),
        ("device:test", false, false),
        ("device:test", true, true),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (service, _, client, device, key_id) = registered(tmp.path());
        let i = intent(&key_id, PEER, 10_000, 1_000);
        service
            .apply_relation_intent(
                &client.client_id,
                client.epoch,
                &i,
                &device.sign(&intent_message(
                    &fingerprint(),
                    &client.client_id,
                    client.epoch,
                    &i,
                )),
            )
            .unwrap();
        drop(service);
        let path = tmp.path().join("pairing/clients.json");
        let mut file: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        file["grants"][0]["granted_by"] = granted_by.into();
        file["grants"][0]["budget"]["recipients_only"] = recipients_only.into();
        file["grants"][0]["scopes"] = serde_json::json!(["spend", "front_door"]);
        file["clients"][0]["scopes"] =
            serde_json::json!(["read", "receive", "spend", "front_door"]);
        std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        let local = local_run(tmp.path());
        let scopes = token_scopes(&local, &client);
        assert_eq!(scopes.contains(&Scope::Spend), allowed);
        assert!(!scopes.contains(&Scope::FrontDoor));
        let result = local.reserve_spend(&client.client_id, client.epoch, charge(PEER, 1));
        if allowed {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(BudgetRefusal::NoGrant)));
        }
        assert_eq!(local.grant_view_for(&client.client_id).is_some(), allowed);
        let disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(disk["grants"][0]["budget"]["used_msat"], u64::from(allowed));
    }
}

#[test]
fn local_owner_cannot_use_console_only_authority() {
    let tmp = tempfile::tempdir().unwrap();
    let (service, _, client, _, _) = registered(tmp.path());
    drop(service);
    let local = local_run(tmp.path());
    assert!(matches!(
        local.approve_device_key("op", "code", "sig"),
        Err(PairingError::OwnerChannelUnavailable)
    ));
    assert!(matches!(
        local.create_elevation_request(&client.client_id, vec![Scope::Spend]),
        Err(PairingError::OwnerApprovalUnavailable)
    ));
    assert!(matches!(
        local.grant_elevation(
            "op",
            "code",
            konsensus_api::spend_budget::GrantTerms::new(1000)
        ),
        Err(PairingError::OwnerChannelUnavailable)
    ));
    assert!(matches!(
        local.grant_front_door("op", "code", 60),
        Err(PairingError::OwnerChannelUnavailable)
    ));
    assert!(matches!(
        local.approve_replacement("op", "code"),
        Err(PairingError::OwnerChannelUnavailable)
    ));
    assert!(matches!(
        local.grant_first_contact(&client.client_id, "op", PEER, 1, None),
        Err(BudgetRefusal::NoGrant)
    ));
    assert_eq!(local.reissue_owner_challenges().unwrap(), 0);
    assert!(local.pending_device_keys().is_empty());
    assert!(local.grant_view_for(&client.client_id).is_none());
}

// PR C: the signed bytes are built independently here to pin the wire contract.
fn delegation_bytes(op: &PendingDeviceKey) -> String {
    format!(
        "bitsov-owner-delegation-v1\nnode:{}\nclient_pubkey:{}\nepoch:{}\ndevice_key:{}\nop_id:{}\nnonce:{}",
        fingerprint(), op.client_pubkey, op.epoch, op.public_key, op.op_id, op.delegation_nonce
    )
}

fn delegation_run(dir: &std::path::Path) -> PairingService {
    PairingService::open(dir, fingerprint(), false)
        .unwrap()
        .with_local_owner_device()
        .with_owner_signing_key(owner_key())
        .without_stdout_code()
}

#[test]
fn delegation_binds_every_tuple_field_and_is_single_use_across_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let (svc, _, approver, device, key_id) = registered(tmp.path());
    let (target, _) = pair(&svc, 2);
    drop(svc);
    let svc = delegation_run(tmp.path());
    let new = Device::new();
    let op = svc
        .request_device_key(
            &target.client_id,
            &new.public_hex(),
            "phone",
            &new.proof(&target.client_id),
        )
        .unwrap();
    assert_eq!(
        svc.device_key_status(&target.client_id, &op.op_id),
        DeviceKeyStatus::Pending
    );
    assert_eq!(op.delegation_nonce.len(), 32);
    assert_eq!(svc.owner_device_count(), 1);
    let msg = delegation_bytes(&op);
    for (from, to) in [
        (fingerprint(), "0".repeat(32)),
        (op.client_pubkey.clone(), "1".repeat(64)),
        (
            format!("epoch:{}", op.epoch),
            format!("epoch:{}", op.epoch + 1),
        ),
        (op.public_key.clone(), device.public_hex()),
        (op.op_id.clone(), "2".repeat(24)),
        (op.delegation_nonce.clone(), "3".repeat(32)),
        (
            "bitsov-owner-delegation-v1".into(),
            "bitsov-owner-delegation-v2".into(),
        ),
    ] {
        assert!(
            matches!(
                svc.delegate_device_key(
                    &approver.client_id,
                    approver.epoch,
                    &op.op_id,
                    &key_id,
                    &device.sign(&msg.replace(&from, &to))
                ),
                Err(PairingError::BadProof)
            ),
            "{from}"
        );
        assert!(svc.device_keys_for(&target.client_id).is_empty());
    }
    let sig = device.sign(&msg);
    assert!(svc
        .delegate_device_key(
            &approver.client_id,
            approver.epoch,
            "wrong-op",
            &key_id,
            &sig
        )
        .is_err());
    assert!(
        svc.delegate_device_key(&target.client_id, target.epoch, &op.op_id, &key_id, &sig)
            .is_err(),
        "token must belong to approver"
    );
    drop(svc);
    let svc = delegation_run(tmp.path());
    assert_eq!(
        svc.device_key_status(&target.client_id, &op.op_id),
        DeviceKeyStatus::Pending
    );
    let record = svc
        .delegate_device_key(
            &approver.client_id,
            approver.epoch,
            &op.op_id,
            &key_id,
            &sig,
        )
        .unwrap();
    assert_eq!(record.enrolled_by, format!("device:{key_id}"));
    device::verify_owner_approval(
        &owner_key().verifying_key(),
        &owner_approval_message(
            &fingerprint(),
            &target.client_pubkey,
            target.epoch,
            &new.public_hex(),
        ),
        &record.owner_approval,
    )
    .unwrap();
    assert_eq!(svc.owner_device_count(), 2);
    let i = intent(&record.key_id, PEER, 200_000, 20_000);
    svc.apply_relation_intent(
        &target.client_id,
        target.epoch,
        &i,
        &new.sign(&intent_message(
            &fingerprint(),
            &target.client_id,
            target.epoch,
            &i,
        )),
    )
    .unwrap();
    drop(svc);
    let svc = delegation_run(tmp.path());
    assert!(svc
        .delegate_device_key(
            &approver.client_id,
            approver.epoch,
            &op.op_id,
            &key_id,
            &sig
        )
        .is_err());
    assert_eq!(svc.owner_device_count(), 2);
    assert_eq!(
        svc.device_key_status(&target.client_id, &op.op_id),
        DeviceKeyStatus::Registered
    );
}

#[test]
fn delegation_refuses_non_local_mode_and_missing_signer() {
    let tmp = tempfile::tempdir().unwrap();
    let (svc, _, client, device, key_id) = registered(tmp.path());
    let new = Device::new();
    let op = svc
        .request_device_key(
            &client.client_id,
            &new.public_hex(),
            "phone",
            &new.proof(&client.client_id),
        )
        .unwrap();
    let sig = device.sign(&delegation_bytes(&op));
    drop(svc);
    for console in [false, true] {
        let svc = PairingService::open(tmp.path(), fingerprint(), console)
            .unwrap()
            .with_owner_signing_key(owner_key())
            .without_stdout_code();
        assert!(matches!(
            svc.delegate_device_key(&client.client_id, client.epoch, &op.op_id, &key_id, &sig),
            Err(PairingError::OwnerChannelUnavailable)
        ));
        assert_eq!(svc.device_keys().len(), 1);
    }
    let svc = local_run(tmp.path());
    assert!(svc
        .delegate_device_key(&client.client_id, client.epoch, &op.op_id, &key_id, &sig)
        .is_err());
    assert_eq!(svc.device_keys().len(), 1);
}

#[test]
fn delegation_rechecks_approver_approval_revocation_and_both_epochs() {
    for mutation in [
        "revoked",
        "approver_epoch",
        "target_epoch",
        "owner_approval",
        "client_pubkey",
        "expired",
        "cancelled",
        "legacy_nonce",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (svc, console, approver, device, key_id) = registered(tmp.path());
        add_recovery_owner(&svc, &console);
        let (target, _) = pair(&svc, 2);
        drop(svc);
        let svc = delegation_run(tmp.path());
        let new = Device::new();
        let op = svc
            .request_device_key(
                &target.client_id,
                &new.public_hex(),
                "phone",
                &new.proof(&target.client_id),
            )
            .unwrap();
        let sig = device.sign(&delegation_bytes(&op));
        match mutation {
            "revoked" => svc.revoke_device_key(&key_id, None).unwrap(),
            "approver_epoch" => {
                svc.bump_epoch(&approver.client_id).unwrap();
            }
            "target_epoch" => {
                svc.bump_epoch(&target.client_id).unwrap();
            }
            "cancelled" => svc.cancel_pending(&target.client_id, &op.op_id).unwrap(),
            _ => {}
        }
        drop(svc);
        if ["owner_approval", "client_pubkey", "expired", "legacy_nonce"].contains(&mutation) {
            let path = tmp.path().join("pairing/clients.json");
            let mut file: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            match mutation {
                "owner_approval" => file["device_keys"][0][mutation] = "00".repeat(64).into(),
                "client_pubkey" => file["device_keys"][0][mutation] = "00".repeat(32).into(),
                "expired" => file["pending_device_keys"][0]["expires_at"] = 0.into(),
                "legacy_nonce" => {
                    file["pending_device_keys"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("delegation_nonce");
                }
                _ => unreachable!(),
            }
            std::fs::write(path, serde_json::to_vec_pretty(&file).unwrap()).unwrap();
        }
        let svc = delegation_run(tmp.path());
        assert!(
            svc.delegate_device_key(
                &approver.client_id,
                approver.epoch,
                &op.op_id,
                &key_id,
                &sig
            )
            .is_err(),
            "{mutation}"
        );
        assert!(
            svc.device_keys_for(&target.client_id).is_empty(),
            "{mutation}"
        );
        if [
            "revoked",
            "approver_epoch",
            "owner_approval",
            "client_pubkey",
        ]
        .contains(&mutation)
        {
            assert_eq!(
                svc.owner_device_count(),
                1,
                "recovery owner remains: {mutation}"
            );
        }
    }
}

#[test]
fn console_revoke_and_epoch_bump_retire_delegated_keys_and_envelopes() {
    for epoch_bump in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let (svc, _, approver, device, key_id) = registered(tmp.path());
        let (target, _) = pair(&svc, 2);
        drop(svc);
        let svc = delegation_run(tmp.path());
        let new = Device::new();
        let op = svc
            .request_device_key(
                &target.client_id,
                &new.public_hex(),
                "phone",
                &new.proof(&target.client_id),
            )
            .unwrap();
        let record = svc
            .delegate_device_key(
                &approver.client_id,
                approver.epoch,
                &op.op_id,
                &key_id,
                &device.sign(&delegation_bytes(&op)),
            )
            .unwrap();
        let i = intent(&record.key_id, PEER, 200_000, 20_000);
        svc.apply_relation_intent(
            &target.client_id,
            target.epoch,
            &i,
            &new.sign(&intent_message(
                &fingerprint(),
                &target.client_id,
                target.epoch,
                &i,
            )),
        )
        .unwrap();
        drop(svc);
        let (svc, _) = owner_run(tmp.path());
        if epoch_bump {
            svc.bump_epoch(&target.client_id).unwrap();
        } else {
            let result = control::handle(
                &ctx(&svc, tmp.path()),
                ControlRequest::RevokeDeviceKey {
                    key_id: record.key_id.clone(),
                },
            );
            assert!(matches!(result, ControlResponse::Ok { .. }), "{result:?}");
        }
        assert_eq!(svc.owner_device_count(), 1);
        let fresh = intent(&record.key_id, PEER, 200_000, 20_000);
        assert!(svc
            .apply_relation_intent(
                &target.client_id,
                target.epoch,
                &fresh,
                &new.sign(&intent_message(
                    &fingerprint(),
                    &target.client_id,
                    target.epoch,
                    &fresh
                ))
            )
            .is_err());
        assert!(svc
            .reserve_spend(&target.client_id, target.epoch, charge(PEER, 1))
            .is_err());
        drop(svc);
        assert_eq!(delegation_run(tmp.path()).owner_device_count(), 1);
    }
}

#[test]
fn owner_device_count_does_not_count_forged_aliases_of_the_same_key() {
    let tmp = tempfile::tempdir().unwrap();
    let (svc, _, _, _, _) = registered(tmp.path());
    assert_eq!(svc.owner_device_count(), 1);
    drop(svc);
    let path = tmp.path().join("pairing/clients.json");
    let mut file: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let mut alias = file["device_keys"][0].clone();
    alias["key_id"] = "00".repeat(16).into();
    file["device_keys"].as_array_mut().unwrap().push(alias);
    std::fs::write(path, serde_json::to_vec_pretty(&file).unwrap()).unwrap();
    assert_eq!(delegation_run(tmp.path()).owner_device_count(), 1);
}

#[test]
fn sas_device_requires_confirmed_digest_and_keeps_console_authority() {
    let tmp = tempfile::tempdir().unwrap();
    let (code, _) = konsensus_api::sas::initialize(tmp.path()).unwrap();
    let (svc, console) = owner_run(tmp.path());
    let client_key = SigningKey::from_bytes(&[77; 32]);
    let client = svc
        .create_ticket_remote_pairing(
            "SAS app",
            &hex::encode(client_key.verifying_key().to_bytes()),
            &[88; 32],
        )
        .unwrap();
    let binding = konsensus_api::sas::NoiseBinding {
        handshake_hash: [99; 32],
        box_public_key: svc.box_transport_pubkey(),
        client_static: [88; 32],
    };
    let device = Device::new();
    assert!(svc
        .request_device_key_with_sas(
            &client.client_id,
            &device.public_hex(),
            "phone",
            "bad",
            Some(binding)
        )
        .is_err());
    assert!(svc.pending_device_keys().is_empty());
    let op = svc
        .request_device_key_with_sas(
            &client.client_id,
            &device.public_hex(),
            "phone",
            &device.proof(&client.client_id),
            Some(binding),
        )
        .unwrap();
    assert!(svc
        .request_device_key(
            &client.client_id,
            &device.public_hex(),
            "replacement",
            &device.proof(&client.client_id)
        )
        .is_err());
    assert!(svc
        .approve_device_key(&op.op_id, &console.owner_code(&op.op_id), &owner_sig(&op))
        .is_err());
    let digest = konsensus_api::sas::digest(
        &binding,
        &hex::decode(device.public_hex())
            .unwrap()
            .try_into()
            .unwrap(),
        &hex::decode(op.box_nonce().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        &code.commitment(),
    );
    let message = device::sas_registration_message(
        &fingerprint(),
        &client.client_id,
        &device.public_hex(),
        &digest,
    );
    // Knowing the digest still requires the committed key's possession proof.
    assert!(svc
        .confirm_device_sas(
            &client.client_id,
            &op.op_id,
            &binding,
            digest.to_hex().as_str(),
            &device.proof(&client.client_id)
        )
        .is_err());
    svc.confirm_device_sas(
        &client.client_id,
        &op.op_id,
        &binding,
        digest.to_hex().as_str(),
        &device.sign(&message),
    )
    .unwrap();
    assert!(svc.device_keys().is_empty(), "SAS is not owner approval");
    let key = svc
        .approve_device_key(&op.op_id, &console.owner_code(&op.op_id), &owner_sig(&op))
        .unwrap();
    assert_eq!(key.public_key, device.public_hex());
    assert!(svc
        .confirm_device_sas(
            &client.client_id,
            &op.op_id,
            &binding,
            digest.to_hex().as_str(),
            &device.sign(&message)
        )
        .is_err());
    let mut secret = Vec::new();
    code.write_local(&mut secret).unwrap();
    for text in [
        format!("{op:?}"),
        serde_json::to_string(&op).unwrap(),
        console.text(),
    ] {
        assert!(!text.contains(std::str::from_utf8(&secret).unwrap()));
        assert!(!text.contains(digest.to_hex().as_str()));
        assert!(!text.contains(&hex::encode(code.commitment())));
    }
}

#[test]
fn sas_device_cancels_and_mismatches_share_budget_and_restart_cannot_approve_old_op() {
    let tmp = tempfile::tempdir().unwrap();
    konsensus_api::sas::initialize(tmp.path()).unwrap();
    let (svc, _) = owner_run(tmp.path());
    let key = SigningKey::from_bytes(&[77; 32]);
    let client = svc
        .create_ticket_remote_pairing(
            "SAS app",
            &hex::encode(key.verifying_key().to_bytes()),
            &[88; 32],
        )
        .unwrap();
    let binding = konsensus_api::sas::NoiseBinding {
        handshake_hash: [99; 32],
        box_public_key: svc.box_transport_pubkey(),
        client_static: [88; 32],
    };
    let device = Device::new();
    for i in 0..3 {
        let op = svc
            .request_device_key_with_sas(
                &client.client_id,
                &device.public_hex(),
                "phone",
                &device.proof(&client.client_id),
                Some(binding),
            )
            .unwrap();
        if i % 2 == 0 {
            svc.cancel_pending(&client.client_id, &op.op_id).unwrap();
        } else {
            assert!(svc
                .confirm_device_sas(&client.client_id, &op.op_id, &binding, &"00".repeat(32), "")
                .is_err());
        }
    }
    assert!(matches!(
        svc.request_device_key_with_sas(
            &client.client_id,
            &device.public_hex(),
            "phone",
            &device.proof(&client.client_id),
            Some(binding)
        ),
        Err(PairingError::Closed)
    ));
    drop(svc);
    let (svc, _) = owner_run(tmp.path());
    let op = svc
        .request_device_key_with_sas(
            &client.client_id,
            &device.public_hex(),
            "phone",
            &device.proof(&client.client_id),
            Some(binding),
        )
        .unwrap();
    drop(svc);
    let (restarted, console) = owner_run(tmp.path());
    restarted.reissue_owner_challenges().unwrap();
    assert!(restarted
        .approve_device_key(&op.op_id, &console.owner_code(&op.op_id), &owner_sig(&op))
        .is_err());
    assert!(restarted.device_keys().is_empty());
}

// Removing owner-key verification, nonce consumption, or issuer revalidation
// must make these ticket authority tests fail.
#[test]
fn owner_ticket_signature_single_use_and_revocation() {
    for revoke in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let (svc, console, client, device, key_id) = registered(tmp.path());
        add_recovery_owner(&svc, &console);
        drop(svc);
        let svc = delegation_run(tmp.path());
        let identity = konsensus_core::NodeIdentity::from_mnemonic(MNEMONIC, "").unwrap();
        svc.configure_owner_tickets(&identity, vec!["127.0.0.1:9737".into()])
            .unwrap();
        let nonce = svc
            .owner_ticket_challenge(&client.client_id, client.epoch, &key_id)
            .unwrap();
        let message = format!("bitsov-ticket-v1\nnode:{}\nnonce:{}", fingerprint(), nonce);
        assert!(svc
            .mint_owner_ticket(
                &client.client_id,
                client.epoch,
                &key_id,
                &nonce,
                &device.sign("wrong")
            )
            .is_err());
        let ticket = svc
            .mint_owner_ticket(
                &client.client_id,
                client.epoch,
                &key_id,
                &nonce,
                &device.sign(&message),
            )
            .unwrap();
        assert!(ticket.expires_at <= chrono::Utc::now().timestamp() + 300);
        assert!(svc
            .mint_owner_ticket(
                &client.client_id,
                client.epoch,
                &key_id,
                &nonce,
                &device.sign(&message)
            )
            .is_err());
        if revoke {
            // A removal whose write fails is in force at once, says it is not
            // saved, and is written by the next access.
            let blocked = svc.dir().join("clients.json.tmp");
            std::fs::create_dir(&blocked).unwrap();
            assert!(matches!(
                svc.revoke_device_key(&key_id, Some(&client.client_id)),
                Err(PairingError::NotSaved(_))
            ));
            assert!(svc.store_unsaved());
            let on_disk = || {
                let file: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(svc.dir().join("clients.json")).unwrap()).unwrap();
                file["device_keys"].as_array().unwrap().iter().any(|k| k["key_id"] == key_id.as_str())
            };
            assert!(on_disk(), "the named residual: a restart now would bring the key back");
            std::fs::remove_dir(&blocked).unwrap();
            svc.prune_expired_grants().unwrap();
            assert!(!svc.store_unsaved());
            assert!(!on_disk(), "the next access saved the removal");
        }
        let target = SigningKey::from_bytes(&[93; 32]);
        let result = svc.consume_owner_ticket(
            &ticket.code,
            "phone",
            &hex::encode(target.verifying_key().to_bytes()),
            &[94; 32],
        );
        assert_eq!(result.is_ok(), !revoke);
        assert!(svc
            .consume_owner_ticket(
                &ticket.code,
                "other",
                &hex::encode(SigningKey::from_bytes(&[95; 32]).verifying_key().to_bytes()),
                &[96; 32]
            )
            .is_err());
        assert!(!svc.pairing_open());
    }
}

#[test]
fn owner_tickets_refuse_unenrolled_clients_wrong_epoch_and_rate_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let (svc, _, client, device, key_id) = registered(tmp.path());
    let (ai, _) = pair(&svc, 98);
    drop(svc);
    let svc = delegation_run(tmp.path());
    let identity = konsensus_core::NodeIdentity::from_mnemonic(MNEMONIC, "").unwrap();
    svc.configure_owner_tickets(&identity, vec!["127.0.0.1:9737".into()])
        .unwrap();
    assert!(svc
        .owner_ticket_challenge(&ai.client_id, ai.epoch, &key_id)
        .is_err());
    assert!(svc
        .owner_ticket_challenge(&client.client_id, client.epoch + 1, &key_id)
        .is_err());
    for _ in 0..5 {
        let nonce = svc
            .owner_ticket_challenge(&client.client_id, client.epoch, &key_id)
            .unwrap();
        let message = format!("bitsov-ticket-v1\nnode:{}\nnonce:{}", fingerprint(), nonce);
        svc.mint_owner_ticket(
            &client.client_id,
            client.epoch,
            &key_id,
            &nonce,
            &device.sign(&message),
        )
        .unwrap();
    }
    let nonce = svc
        .owner_ticket_challenge(&client.client_id, client.epoch, &key_id)
        .unwrap();
    let message = format!("bitsov-ticket-v1\nnode:{}\nnonce:{}", fingerprint(), nonce);
    assert!(matches!(
        svc.mint_owner_ticket(
            &client.client_id,
            client.epoch,
            &key_id,
            &nonce,
            &device.sign(&message)
        ),
        Err(PairingError::TooManyPending)
    ));
    drop(svc);
    assert!(delegation_run(tmp.path())
        .mint_owner_ticket(
            &client.client_id,
            client.epoch,
            &key_id,
            &nonce,
            &device.sign(&message)
        )
        .is_err());
}

#[test]
fn tunnel_delegation_requires_confirmed_claim_sas_and_v2_signature() {
    let tmp = tempfile::tempdir().unwrap();
    let (svc, _, client, device, key_id) = registered(tmp.path());
    drop(svc);
    let svc = delegation_run(tmp.path());
    let target = svc
        .create_ticket_remote_pairing(
            "phone",
            &hex::encode(SigningKey::from_bytes(&[78; 32]).verifying_key().to_bytes()),
            &[79; 32],
        )
        .unwrap();
    let new = Device::new();
    let (claim, _) = konsensus_api::sas::initialize(tmp.path()).unwrap();
    let binding = konsensus_api::sas::NoiseBinding {
        handshake_hash: [80; 32],
        box_public_key: svc.box_transport_pubkey(),
        client_static: [79; 32],
    };
    let op = svc
        .request_device_key_with_sas(
            &target.client_id,
            &new.public_hex(),
            "phone",
            &new.proof(&target.client_id),
            Some(binding),
        )
        .unwrap();
    let digest = konsensus_api::sas::digest(
        &binding,
        &new.key.public_key().as_ref().try_into().unwrap(),
        &hex::decode(op.box_nonce().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        &claim.commitment(),
    );
    let message = format!("bitsov-owner-delegation-v2\nnode:{}\nclient_pubkey:{}\nepoch:{}\ndevice_key:{}\nop_id:{}\nnonce:{}\nsas_digest:{}",fingerprint(),op.client_pubkey,op.epoch,op.public_key,op.op_id,op.delegation_nonce,digest.to_hex());
    let delegate = |signature: &str| {
        svc.delegate_device_key_over_tunnel(
            &client.client_id,
            client.epoch,
            &op.op_id,
            &key_id,
            signature,
        )
    };
    assert!(delegate(&device.sign(&message)).is_err());
    assert!(svc
        .owner_pending_device(&target.client_id, target.epoch, &key_id, &op.op_id)
        .is_err());
    let view = svc
        .owner_pending_device(&client.client_id, client.epoch, &key_id, &op.op_id)
        .unwrap();
    assert_eq!(
        view["sas_words"],
        serde_json::json!(konsensus_api::sas::words(&digest))
    );
    assert!(view["delegation_message"].is_null());
    assert_eq!(
        svc.owner_pending_devices(&client.client_id, client.epoch, &key_id)
            .unwrap()
            .len(),
        1
    );
    let restarted = delegation_run(tmp.path());
    assert!(restarted
        .owner_pending_devices(&client.client_id, client.epoch, &key_id)
        .unwrap()
        .is_empty());
    assert!(restarted
        .delegate_device_key_over_tunnel(
            &client.client_id,
            client.epoch,
            &op.op_id,
            &key_id,
            &device.sign(&message)
        )
        .is_err());

    svc.confirm_device_sas(
        &target.client_id,
        &op.op_id,
        &binding,
        &digest.to_hex(),
        &new.sign(&device::sas_registration_message(
            &fingerprint(),
            &target.client_id,
            &new.public_hex(),
            &digest,
        )),
    )
    .unwrap();
    for invalid in [
        delegation_bytes(&op),
        message.replace(&digest.to_hex().to_string(), &"00".repeat(32)),
        message.replace(&op.op_id, &"00".repeat(12)),
    ] {
        assert!(delegate(&device.sign(&invalid)).is_err());
        assert_eq!(svc.device_keys().len(), 1);
    }
    let view = svc
        .owner_pending_device(&client.client_id, client.epoch, &key_id, &op.op_id)
        .unwrap();
    assert_eq!(view["delegation_message"], message);
    assert!(delegate(&new.sign(&message)).is_err());
    delegate(&device.sign(&message)).unwrap();
    assert!(delegate(&device.sign(&message)).is_err());
    assert_eq!(svc.device_keys_for(&target.client_id).len(), 1);
}

#[tokio::test(start_paused = true)]
async fn owner_ticket_and_nonce_expire_and_rate_window_recovers() {
    let tmp = tempfile::tempdir().unwrap();
    let (svc, _, client, device, key_id) = registered(tmp.path());
    drop(svc);
    let svc = delegation_run(tmp.path());
    let identity = konsensus_core::NodeIdentity::from_mnemonic(MNEMONIC, "").unwrap();
    svc.configure_owner_tickets(&identity, vec!["127.0.0.1:9737".into()])
        .unwrap();
    let mint = |nonce: &str| {
        svc.mint_owner_ticket(
            &client.client_id,
            client.epoch,
            &key_id,
            nonce,
            &device.sign(&format!(
                "bitsov-ticket-v1\nnode:{}\nnonce:{nonce}",
                fingerprint()
            )),
        )
    };
    let nonce = svc
        .owner_ticket_challenge(&client.client_id, client.epoch, &key_id)
        .unwrap();
    tokio::time::advance(std::time::Duration::from_secs(300)).await;
    assert!(mint(&nonce).is_err(), "expired challenge must not mint");
    let nonce = svc
        .owner_ticket_challenge(&client.client_id, client.epoch, &key_id)
        .unwrap();
    let ticket = mint(&nonce).unwrap();
    tokio::time::advance(std::time::Duration::from_secs(300)).await;
    assert!(svc
        .consume_owner_ticket(
            &ticket.code,
            "phone",
            &hex::encode(SigningKey::from_bytes(&[97; 32]).verifying_key().to_bytes()),
            &[98; 32]
        )
        .is_err());
    for _ in 0..4 {
        let n = svc
            .owner_ticket_challenge(&client.client_id, client.epoch, &key_id)
            .unwrap();
        mint(&n).unwrap();
    }
    let nonce = svc
        .owner_ticket_challenge(&client.client_id, client.epoch, &key_id)
        .unwrap();
    assert!(matches!(mint(&nonce), Err(PairingError::TooManyPending)));
    tokio::time::advance(std::time::Duration::from_secs(900)).await;
    let nonce = svc
        .owner_ticket_challenge(&client.client_id, client.epoch, &key_id)
        .unwrap();
    mint(&nonce).unwrap();
}

#[test]
fn owner_ticket_rechecks_mode_signer_approval_pairing_epoch_and_restart() {
    for refusal in ["mode", "signer", "approval", "pairing", "epoch", "restart"] {
        let tmp = tempfile::tempdir().unwrap();
        let (svc, console, client, device, key_id) = registered(tmp.path());
        add_recovery_owner(&svc, &console);
        drop(svc);
        let mut svc = delegation_run(tmp.path());
        let identity = konsensus_core::NodeIdentity::from_mnemonic(MNEMONIC, "").unwrap();
        svc.configure_owner_tickets(&identity, vec!["127.0.0.1:9737".into()])
            .unwrap();
        let nonce = svc
            .owner_ticket_challenge(&client.client_id, client.epoch, &key_id)
            .unwrap();
        let sig = device.sign(&format!(
            "bitsov-ticket-v1\nnode:{}\nnonce:{nonce}",
            fingerprint()
        ));
        let ticket = svc
            .mint_owner_ticket(&client.client_id, client.epoch, &key_id, &nonce, &sig)
            .unwrap();
        match refusal {
            "mode" => {
                svc = PairingService::open(tmp.path(), fingerprint(), true)
                    .unwrap()
                    .with_owner_approval_key(owner_key().verifying_key());
            }
            "signer" => {
                svc = local_run(tmp.path());
            }
            "approval" => {
                svc = svc.with_owner_signing_key(
                    OwnerApprovalKey::from_mnemonic(MNEMONIC, "", &[8; 32]).unwrap(),
                );
            }
            "pairing" => svc.revoke(&client.client_id).unwrap(),
            "epoch" => {
                svc.bump_epoch(&client.client_id).unwrap();
            }
            "restart" => {
                svc = delegation_run(tmp.path());
            }
            _ => unreachable!(),
        }
        assert!(
            svc.mint_owner_ticket(&client.client_id, client.epoch, &key_id, &nonce, &sig)
                .is_err(),
            "{refusal}"
        );
        assert!(
            svc.consume_owner_ticket(
                &ticket.code,
                "phone",
                &hex::encode(SigningKey::from_bytes(&[97; 32]).verifying_key().to_bytes()),
                &[98; 32]
            )
            .is_err(),
            "{refusal}"
        );
    }
}

#[test]
fn tunnel_delegation_cannot_downgrade_a_legacy_operation() {
    let tmp = tempfile::tempdir().unwrap();
    let (svc, _, client, device, key_id) = registered(tmp.path());
    let (target, _) = pair(&svc, 99);
    drop(svc);
    let svc = delegation_run(tmp.path());
    let new = Device::new();
    let op = svc
        .request_device_key(
            &target.client_id,
            &new.public_hex(),
            "phone",
            &new.proof(&target.client_id),
        )
        .unwrap();
    let sig = device.sign(&delegation_bytes(&op));
    assert!(svc
        .delegate_device_key_over_tunnel(&client.client_id, client.epoch, &op.op_id, &key_id, &sig)
        .is_err());
    assert!(svc.device_keys_for(&target.client_id).is_empty());
    svc.delegate_device_key(&client.client_id, client.epoch, &op.op_id, &key_id, &sig)
        .unwrap();
}
