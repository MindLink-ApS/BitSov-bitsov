//! N-2DEV contract tests. Real P-256 signatures and durable pairing state.
use super::*;
use super::device::{
    key_id_for, owner_approval_message, registration_message, sas_registration_message,
};
use crate::owner_console;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

fn key() -> EcdsaKeyPair {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap()
}
fn sign(k: &EcdsaKeyPair, message: &str) -> String {
    hex::encode(
        k.sign(&ring::rand::SystemRandom::new(), message.as_bytes())
            .unwrap()
            .as_ref(),
    )
}
pub(super) struct Fixture {
    dir: tempfile::TempDir,
    svc: PairingService,
    owner: PairedClient,
    key: EcdsaKeyPair,
    key_id: String,
    console: owner_console::OwnerConsole,
}
impl Fixture {
    pub(super) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let console = owner_console::OwnerConsole::default();
        let signer = konsensus_core::OwnerApprovalKey::from_seed(&[7; 64], &[9; 32]).unwrap();
        let identity=konsensus_core::NodeIdentity::from_mnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "").unwrap();
        let svc = PairingService::open(
            dir.path(),
            identity_fingerprint(&identity.node_id().to_hex()),
            true,
        )
        .unwrap()
        .with_owner_console(Box::new(console.clone()))
        .without_stdout_code()
        .with_local_owner_device()
        .with_second_device_enrollment(true);
        let owner = svc
            .create_ticket_remote_pairing("Mac", &pubkey(1), &[1; 32])
            .unwrap();
        let key = key();
        let public = hex::encode(key.public_key().as_ref());
        let key_id = key_id_for(key.public_key().as_ref());
        let fingerprint = svc.bound_fingerprint();
        svc.lock().file.device_keys.push(DeviceKey {
            key_id: key_id.clone(),
            client_id: owner.client_id.clone(),
            public_key: public.clone(),
            name: "Mac".into(),
            registered_at: 1,
            epoch: owner.epoch,
            client_pubkey: owner.client_pubkey.clone(),
            enrolled_by: "console".into(),
            owner_approval: hex::encode(
                signer
                    .sign(
                        owner_approval_message(
                            &fingerprint,
                            &owner.client_pubkey,
                            owner.epoch,
                            &public,
                        )
                        .as_bytes(),
                    )
                    .to_bytes(),
            ),
        });
        let svc = svc.with_owner_signing_key(signer);
        svc.configure_owner_tickets(&identity, vec!["127.0.0.1:9737".into()])
            .unwrap();
        Self {
            dir,
            svc,
            owner,
            key,
            key_id,
            console,
        }
    }
    fn provisional(&self, n: u8) -> PairedClient {
        self.svc
            .create_second_device_pairing(
                &format!("second_{n}"),
                "iPhone",
                &pubkey(n),
                &[n; 32],
                "console",
            )
            .unwrap()
    }
    fn request(
        &self,
        client: &PairedClient,
        k: &EcdsaKeyPair,
    ) -> Result<PendingDeviceKey, PairingError> {
        let public = hex::encode(k.public_key().as_ref());
        self.svc.request_device_key_versioned(
            &client.client_id,
            &public,
            "iPhone",
            &sign(
                k,
                &registration_message(&self.svc.bound_fingerprint(), &client.client_id, &public),
            ),
            Some(2),
            Some(binding(&self.svc, client)),
        )
    }
    fn confirmed(&self, n: u8) -> (PairedClient, PendingDeviceKey) {
        let c = self.provisional(n);
        let k = key();
        let op = self.request(&c, &k).unwrap();
        let digest = op.sas.as_ref().unwrap().digest;
        self.svc
            .confirm_device_sas(
                &c.client_id,
                &op.op_id,
                &binding(&self.svc, &c),
                &digest.to_hex(),
                &sign(
                    &k,
                    &sas_registration_message(
                        &self.svc.bound_fingerprint(),
                        &c.client_id,
                        &op.public_key,
                        &digest,
                    ),
                ),
            )
            .unwrap();
        (c, self.svc.pending_device_key(&op.op_id).unwrap())
    }
    fn message(&self, op: &PendingDeviceKey, reject: bool) -> String {
        self.svc
            .second_device_message(
                &self.owner.client_id,
                self.owner.epoch,
                &self.key_id,
                &op.op_id,
                reject,
            )
            .unwrap()
    }
    fn approve(&self, op: &PendingDeviceKey, sig: &str) -> Result<DeviceKey, PairingError> {
        self.svc.approve_second_device(
            &self.owner.client_id,
            self.owner.epoch,
            &op.op_id,
            &self.key_id,
            sig,
        )
    }
}
fn pubkey(n: u8) -> String {
    hex::encode(
        ed25519_dalek::SigningKey::from_bytes(&[n; 32])
            .verifying_key()
            .to_bytes(),
    )
}
fn binding(svc: &PairingService, c: &PairedClient) -> crate::sas::NoiseBinding {
    crate::sas::NoiseBinding {
        handshake_hash: [42; 32],
        box_public_key: svc.box_transport_pubkey(),
        client_static: hex::decode(c.remote_transport_pubkey.as_ref().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    }
}
#[test]
fn t3_approve_completes_provisional_and_t5_replay_fails() {
    let f = Fixture::new();
    let (c, op) = f.confirmed(2);
    let sig = sign(&f.key, &f.message(&op, false));
    let enrolled = f.approve(&op, &sig).unwrap();
    assert_eq!(enrolled.enrolled_by, format!("second_device:{}", f.key_id));
    assert_eq!(
        f.svc.device_key_status(&c.client_id, &op.op_id),
        DeviceKeyStatus::Registered
    );
    assert_eq!(
        f.svc.validate_remote_transport(&[2; 32]).unwrap().scopes,
        vec![Scope::Read, Scope::Receive]
    );
    f.svc.sweep_provisional_pairings().unwrap();
    assert!(f.svc.validate_remote_transport(&[2; 32]).is_ok());
    assert!(matches!(
        f.approve(&op, &sig),
        Err(PairingError::UnknownOperation)
    ));
}
#[test]
fn t4_t22_every_signed_field_mutation_refused_without_consuming() {
    let f = Fixture::new();
    let (_, op) = f.confirmed(2);
    let message = f.message(&op, false);
    assert!(message.contains("\nissuer:console\n"));
    assert!(message.contains("\ndevice_name:iPhone\n"));
    for i in 0..message.lines().count() {
        let mut lines: Vec<_> = message.lines().map(str::to_owned).collect();
        lines[i].push('x');
        assert!(matches!(
            f.approve(&op, &sign(&f.key, &lines.join("\n"))),
            Err(PairingError::BadProof)
        ));
        // Isolate each mutation from the independent bad-signature limit.
        f.svc.lock().second_device.bad_signatures.clear();
        assert!(f.svc.pending_device_key(&op.op_id).is_some());
    }
    f.approve(&op, &sign(&f.key, &message)).unwrap();
}
#[test]
fn t6_delegate_refuses_v2_even_without_require_sas() {
    let f = Fixture::new();
    let (_, op) = f.confirmed(2);
    let sig = sign(
        &f.key,
        &device::delegation_message(&f.svc.bound_fingerprint(), &op),
    );
    assert!(matches!(
        f.svc.delegate_device_key(
            &f.owner.client_id,
            f.owner.epoch,
            &op.op_id,
            &f.key_id,
            &sig
        ),
        Err(PairingError::BadProof)
    ));
    assert!(matches!(
        f.svc.delegate_device_key_over_tunnel(
            &f.owner.client_id,
            f.owner.epoch,
            &op.op_id,
            &f.key_id,
            &sig
        ),
        Err(PairingError::BadProof)
    ));
    let approval = sign(&f.key, &f.message(&op, false));
    // The converse domain/version boundary: v2 signatures cannot enroll v1 ops.
    f.svc.lock().file.pending_device_keys[0].sas_version = Some(1);
    assert!(matches!(
        f.approve(&op, &approval),
        Err(PairingError::UnknownOperation)
    ));
    assert!(f.svc.pending_device_key(&op.op_id).is_some());
}
#[test]
fn t8_reject_revokes_and_reports_lost() {
    let f = Fixture::new();
    let (c, op) = f.confirmed(2);
    f.svc
        .reject_second_device(
            &f.owner.client_id,
            f.owner.epoch,
            &op.op_id,
            &f.key_id,
            &sign(&f.key, &f.message(&op, true)),
        )
        .unwrap();
    assert!(f.svc.validate_remote_transport(&[2; 32]).is_err());
    assert_eq!(
        f.svc.device_key_status(&c.client_id, &op.op_id),
        DeviceKeyStatus::Lost
    );
    assert_eq!(f.svc.lock().sas_failures, 0);
}
#[test]
fn t13_contested_before_and_after_enrollment() {
    for enrolled in [false, true] {
        let f = Fixture::new();
        let (_, op) = f.confirmed(2);
        if enrolled {
            f.approve(&op, &sign(&f.key, &f.message(&op, false)))
                .unwrap();
        }
        assert!(f
            .svc
            .check_second_device_rescan("second_2", &pubkey(3), &[3; 32])
            .is_err());
        assert_eq!(f.svc.validate_remote_transport(&[2; 32]).is_ok(), enrolled);
        assert!(f.svc.pending_device_key(&op.op_id).is_none());
        assert_eq!(!f.svc.second_device_alerts().is_empty(), enrolled);
    }
}
#[test]
fn contested_approval_retains_reason_and_audits_once() {
    let mut f = Fixture::new();
    let path = f.dir.path().join("audit.jsonl");
    f.svc = f.svc.with_enrollment_audit(std::sync::Arc::new(
        crate::audit::AuditLog::open(&path).unwrap(),
    ));
    let (client, op) = f.confirmed(2);
    let signature = sign(&f.key, &f.message(&op, false));
    // A failed durable kill must retain the op and produce no contest audit.
    let blocker = f.svc.file_path.with_extension("json.tmp");
    std::fs::create_dir(&blocker).unwrap();
    assert!(matches!(
        f.svc
            .check_second_device_rescan("second_2", &pubkey(3), &[3; 32]),
        Err(PairingError::Io(_))
    ));
    assert!(f.svc.is_provisional(&client.client_id));
    assert!(f.svc.pending_device_key(&op.op_id).is_some());
    f.message(&op, false);
    std::fs::remove_dir(&blocker).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            f.svc.check_second_device_rescan("second_2", &pubkey(3), &[3; 32]),
            Err(PairingError::PairingInvalid(reason)) if reason == "contested"
        ));
        assert!(matches!(
            f.approve(&op, &signature),
            Err(PairingError::PairingInvalid(reason)) if reason == "contested"
        ));
    }
    assert!(f.svc.pending_device_key(&op.op_id).is_none());
    assert!(f.svc.validate_remote_transport(&[2; 32]).is_err());
    let events: Vec<serde_json::Value> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|event: &serde_json::Value| event["event"] == "pair.second_device_contested")
        .collect();
    assert_eq!(events.len(), 1);
    assert!(events[0].to_string().contains(&client.client_id));
    assert!(!events[0].to_string().contains("second_2"));
}

#[test]
fn v1_failure_gate_precedes_unknown_op_but_does_not_block_v2() {
    let f = Fixture::new();
    f.svc.lock().sas_failures = 3;
    assert!(matches!(
        f.svc.confirm_device_sas(
            &f.owner.client_id,
            "unknown",
            &binding(&f.svc, &f.owner),
            "",
            ""
        ),
        Err(PairingError::Closed)
    ));
    // Both request and finalize for v2 ignore the v1 counter.
    f.confirmed(2);
    assert_eq!(f.svc.lock().sas_failures, 3);
}

#[test]
fn t10_restart_sweeps_zero_scope_pairing() {
    let f = Fixture::new();
    f.provisional(2);
    let durable: PairingFile =
        serde_json::from_slice(&std::fs::read(f.svc.dir().join("clients.json")).unwrap()).unwrap();
    assert_eq!(durable.version, super::PAIRING_FILE_VERSION);
    let stored = durable
        .clients
        .iter()
        .find(|c| c.remote_transport_pubkey.as_deref() == Some(&hex::encode([2; 32])))
        .unwrap();
    assert!(
        stored.scopes.is_empty(),
        "the existing pairing-file reader sees no authority"
    );
    let reopened = PairingService::open(f.dir.path(), f.svc.bound_fingerprint(), true).unwrap();
    assert!(reopened.validate_remote_transport(&[2; 32]).is_err());
    assert!(reopened.validate_remote_transport(&[1; 32]).is_ok());
}
#[test]
fn t19_version_matrix_and_t20_rotate_provisional() {
    let f = Fixture::new();
    let c = f.provisional(2);
    let k = key();
    let public = hex::encode(k.public_key().as_ref());
    let sig = sign(
        &k,
        &registration_message(&f.svc.bound_fingerprint(), &c.client_id, &public),
    );
    assert!(f
        .svc
        .request_device_key(&c.client_id, &public, "iPhone", &sig)
        .is_err());
    assert!(f
        .svc
        .request_device_key_with_sas(
            &c.client_id,
            &public,
            "iPhone",
            &sig,
            Some(binding(&f.svc, &c))
        )
        .is_err());
    assert!(f.request(&f.owner, &k).is_err());
    assert!(f
        .svc
        .create_second_device_pairing("second_other", "phone", &pubkey(2), &[3; 32], "console")
        .is_err());
    use ed25519_dalek::Signer;
    let msg = format!("bitsov-pair-rotate-v1:{}:{}", c.client_id, pubkey(4));
    assert!(f
        .svc
        .rotate_client_key(
            &c.client_id,
            &pubkey(4),
            &hex::encode(
                ed25519_dalek::SigningKey::from_bytes(&[2; 32])
                    .sign(msg.as_bytes())
                    .to_bytes()
            )
        )
        .is_err());
}

#[test]
fn t2_claim_file_is_never_read_by_v2() {
    for state in ["absent", "unreadable", "symlink"] {
        let f = Fixture::new();
        let path = f.dir.path().join("claim-code");
        match state {
            "unreadable" => {
                std::fs::write(&path, b"not a valid claim").unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o0)).unwrap();
                }
            }
            "symlink" => {
                #[cfg(unix)]
                std::os::unix::fs::symlink("missing-claim", &path).unwrap();
            }
            _ => {}
        }
        let c = f.provisional(2);
        assert!(f.request(&c, &key()).is_ok(), "{state}");
    }
}
#[test]
fn t7_failure_counts_are_per_pairing_and_v1_closure_does_not_block() {
    for mismatch in [false, true] {
        let f = Fixture::new();
        let c = f.provisional(2);
        f.svc.lock().sas_failures = 3;
        for attempt in 1..=3 {
            let op = f.request(&c, &key()).unwrap();
            if mismatch {
                assert!(matches!(
                    f.svc.confirm_device_sas(
                        &c.client_id,
                        &op.op_id,
                        &binding(&f.svc, &c),
                        &"00".repeat(32),
                        ""
                    ),
                    Err(PairingError::BadProof)
                ));
            } else {
                f.svc.cancel_pending(&c.client_id, &op.op_id).unwrap();
            }
            assert_eq!(
                f.svc.validate_remote_transport(&[2; 32]).is_ok(),
                attempt < 3
            );
            assert_eq!(f.svc.lock().sas_failures, 3);
        }
        let fresh = f.provisional(3);
        assert!(f.request(&fresh, &key()).is_ok());
        assert_eq!(
            f.svc.lock().second_device.mismatches.len(),
            if mismatch { 3 } else { 0 }
        );
    }
}
#[test]
fn t7_node_window_decays_and_reset_clears_both_counters() {
    let f = Fixture::new();
    for n in 2..=5 {
        let c = f.provisional(n);
        for _ in 0..if n == 5 { 1 } else { 3 } {
            let op = f.request(&c, &key()).unwrap();
            assert!(f
                .svc
                .confirm_device_sas(
                    &c.client_id,
                    &op.op_id,
                    &binding(&f.svc, &c),
                    &"00".repeat(32),
                    ""
                )
                .is_err());
        }
    }
    let c = f.svc.validate_remote_transport(&[5; 32]).unwrap();
    assert!(matches!(
        f.request(&c, &key()),
        Err(PairingError::TooManyPending)
    ));
    for t in &mut f.svc.lock().second_device.mismatches {
        *t -= std::time::Duration::from_secs(3600);
    }
    let op = f.request(&c, &key()).unwrap();
    f.svc.cancel_pending(&c.client_id, &op.op_id).unwrap();
    f.svc.lock().sas_failures = 3;
    f.svc
        .lock()
        .second_device
        .mismatches
        .push(std::time::Instant::now());
    f.svc.reset_sas_failures();
    assert_eq!(f.svc.lock().sas_failures, 0);
    assert!(f.svc.lock().second_device.mismatches.is_empty());
}
#[test]
fn t7_v1_takeover_never_charges_v1_and_confirmed_slot_is_preserved() {
    for state in ["unconfirmed", "confirmed", "lost"] {
        let confirmed = state == "confirmed";
        let f = Fixture::new();
        crate::sas::initialize(f.dir.path()).unwrap();
        let k = key();
        let public = hex::encode(k.public_key().as_ref());
        let old = f
            .svc
            .request_device_key_with_sas(
                &f.owner.client_id,
                &public,
                "legacy",
                &sign(
                    &k,
                    &registration_message(&f.svc.bound_fingerprint(), &f.owner.client_id, &public),
                ),
                Some(binding(&f.svc, &f.owner)),
            )
            .unwrap();
        if confirmed {
            f.svc.lock().file.pending_device_keys[0]
                .sas
                .as_mut()
                .unwrap()
                .confirmed = true;
        }
        if state == "lost" {
            f.svc.lock().file.pending_device_keys[0].sas = None;
        }
        let c = f.provisional(2);
        let result = f.request(&c, &key());
        assert_eq!(result.is_ok(), !confirmed);
        assert_eq!(
            f.svc.lock().sas_failures,
            0,
            "pre-emption must not call cancel_pending"
        );
        assert_eq!(f.svc.pending_device_key(&old.op_id).is_some(), confirmed);
        if !confirmed {
            assert_eq!(
                f.svc.device_key_status(&f.owner.client_id, &old.op_id),
                DeviceKeyStatus::Lost
            );
        }
    }
}
#[test]
fn t11_all_v2_expiry_checks_and_created_at_rate_limit() {
    for monotonic in [false, true] {
        let f = Fixture::new();
        let (c, op) = f.confirmed(2);
        assert_eq!(op.expires_at - op.created_at, 300);
        let message = f.message(&op, false);
        {
            let mut i = f.svc.lock();
            let p = i
                .file
                .pending_device_keys
                .iter_mut()
                .find(|p| p.op_id == op.op_id)
                .unwrap();
            if monotonic {
                p.sas.as_mut().unwrap().created_at -= std::time::Duration::from_secs(300);
            } else {
                p.expires_at = chrono::Utc::now().timestamp();
            }
        }
        let expired = f.svc.pending_device_key(&op.op_id).unwrap();
        if monotonic {
            assert!(expired.require_sas_confirmed().is_err());
        }
        assert!(matches!(
            f.svc.confirm_device_sas(
                &c.client_id,
                &op.op_id,
                &binding(&f.svc, &c),
                &op.sas.as_ref().unwrap().digest.to_hex(),
                ""
            ),
            Err(PairingError::Expired)
        ));
        assert!(f
            .svc
            .owner_pending_device(&f.owner.client_id, f.owner.epoch, &f.key_id, &op.op_id)
            .is_err());
        assert!(matches!(
            f.approve(&op, &sign(&f.key, &message)),
            Err(PairingError::Expired)
        ));
    }
    // Expired slot cannot bypass the per-client request interval; legacy zero never blocks.
    for version in [None, Some(1), Some(2)] {
        let f = Fixture::new();
        crate::sas::initialize(f.dir.path()).unwrap();
        if version.is_none() {
            std::fs::remove_file(f.dir.path().join("claim-code")).unwrap();
        }
        let c = if version == Some(2) {
            f.provisional(2)
        } else {
            f.owner.clone()
        };
        let k = key();
        let public = hex::encode(k.public_key().as_ref());
        let proof = sign(
            &k,
            &registration_message(&f.svc.bound_fingerprint(), &c.client_id, &public),
        );
        let request = || {
            f.svc.request_device_key_versioned(
                &c.client_id,
                &public,
                "phone",
                &proof,
                version,
                version.map(|_| binding(&f.svc, &c)),
            )
        };
        let op = request().unwrap();
        assert_eq!(
            op.expires_at - op.created_at,
            if version == Some(2) { 300 } else { 900 }
        );
        f.svc.lock().file.pending_device_keys[0].expires_at = 0;
        assert!(matches!(request(), Err(PairingError::TooManyPending)));
        f.svc.lock().file.pending_device_keys[0].created_at = 0;
        assert!(request().is_ok());
    }
}
#[test]
fn t12_concurrent_approval_consumes_exactly_once() {
    let f = Fixture::new();
    let (_, op) = f.confirmed(2);
    let sig = sign(&f.key, &f.message(&op, false));
    std::thread::scope(|scope| {
        let jobs: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| f.approve(&op, &sig)))
            .collect();
        assert_eq!(
            jobs.into_iter()
                .map(|j| j.join().unwrap())
                .filter(Result::is_ok)
                .count(),
            1
        );
    });
}
#[test]
fn t15_provisional_sas_and_signature_limits() {
    let f = Fixture::new();
    let (_, op) = f.confirmed(2);
    let other = f.provisional(3);
    assert!(matches!(
        f.provisional_result(4),
        Err(PairingError::TooManyPending)
    ));
    assert!(matches!(
        f.request(&other, &key()),
        Err(PairingError::TooManyPending)
    ));
    for _ in 0..10 {
        assert!(matches!(f.approve(&op, "00"), Err(PairingError::BadProof)));
    }
    let sig = sign(&f.key, &f.message(&op, false));
    assert!(matches!(
        f.approve(&op, &sig),
        Err(PairingError::TooManyPending)
    ));
    for times in f.svc.lock().second_device.bad_signatures.values_mut() {
        for t in times {
            *t -= std::time::Duration::from_secs(3600);
        }
    }
    assert!(f.approve(&op, &sig).is_ok());
}
impl Fixture {
    fn provisional_result(&self, n: u8) -> Result<PairedClient, PairingError> {
        self.svc.create_second_device_pairing(
            &format!("second_{n}"),
            "phone",
            &pubkey(n),
            &[n; 32],
            "console",
        )
    }
}
#[test]
fn t5_approver_epoch_revocation_chronology_and_node_binding() {
    for mutation in ["epoch", "revoke", "after", "self", "node"] {
        let f = Fixture::new();
        let (c, op) = f.confirmed(2);
        let message = f.message(&op, false);
        let sig = sign(&f.key, &message);
        match mutation {
            "epoch" => {
                f.svc
                    .lock()
                    .file
                    .clients
                    .iter_mut()
                    .find(|c| c.client_id == f.owner.client_id)
                    .unwrap()
                    .epoch += 1
            }
            "revoke" => {
                let options = super::console::RevokeOptions {
                    root: f.key_id.clone(),
                    cascade: false,
                    with_pairing: false,
                    keep: vec![],
                    allow_zero_owner: true,
                };
                let plan = f.svc.console_revoke_devices(&options, None).unwrap();
                f.svc
                    .console_revoke_devices(&options, Some(&plan.confirmation))
                    .unwrap();
            }
            "after" => f.svc.lock().file.device_keys[0].registered_at = op.created_at,
            "node" => f.svc.lock().identity_fingerprint = "e".repeat(32),
            "self" => {
                f.svc.lock().file.pending_device_keys[0].client_id = f.owner.client_id.clone()
            }
            _ => unreachable!(),
        }
        assert!(f.approve(&op, &sig).is_err(), "{mutation}");
        assert!(f.svc.pending_device_key(&op.op_id).is_some());
        assert!(f.svc.device_keys_for(&c.client_id).is_empty());
    }
}
#[test]
fn d2_console_v2_completion_survives_sweep() {
    let mut f = Fixture::new();
    let audit_path = f.dir.path().join("console-audit.jsonl");
    f.svc = f.svc.with_enrollment_audit(std::sync::Arc::new(
        crate::audit::AuditLog::open(&audit_path).unwrap(),
    ));
    let (_, op) = f.confirmed(2);
    let signer = konsensus_core::OwnerApprovalKey::from_seed(&[7; 64], &[9; 32]).unwrap();
    let approval = hex::encode(
        signer
            .sign(
                owner_approval_message(
                    &f.svc.bound_fingerprint(),
                    &op.client_pubkey,
                    op.epoch,
                    &op.public_key,
                )
                .as_bytes(),
            )
            .to_bytes(),
    );
    f.svc
        .approve_device_key(&op.op_id, &f.console.owner_code(&op.op_id), &approval)
        .unwrap();
    assert!(std::fs::read_to_string(audit_path)
        .unwrap()
        .contains("pair.second_device_enrolled"));
    f.svc.sweep_provisional_pairings().unwrap();
    assert_eq!(
        f.svc.validate_remote_transport(&[2; 32]).unwrap().scopes,
        vec![Scope::Read, Scope::Receive]
    );
    assert!(!f
        .svc
        .lock()
        .second_device
        .provisional
        .contains_key(&op.client_id));
}
#[test]
fn t10_t20_deadline_sweep_uses_client_id() {
    let f = Fixture::new();
    let c = f.provisional(2);
    f.svc
        .lock()
        .second_device
        .provisional
        .get_mut(&c.client_id)
        .unwrap()
        .deadline -= std::time::Duration::from_secs(900);
    assert!(f.svc.validate_remote_transport(&[2; 32]).is_err());
    assert_eq!(f.svc.sweep_provisional_pairings().unwrap(), 1);
    assert!(!f
        .svc
        .lock()
        .file
        .clients
        .iter()
        .any(|p| p.client_id == c.client_id));
}

impl Fixture {
    fn ticket(&self) -> Result<crate::remote_access::PairLink, PairingError> {
        let nonce = self.svc.owner_ticket_challenge(
            &self.owner.client_id,
            self.owner.epoch,
            &self.key_id,
        )?;
        self.svc.mint_owner_ticket_with_purpose(
            &self.owner.client_id,
            self.owner.epoch,
            &self.key_id,
            &nonce,
            &sign(
                &self.key,
                &format!(
                    "bitsov-ticket-v2\nnode:{}\nnonce:{nonce}\npurpose:second_device",
                    self.svc.bound_fingerprint()
                ),
            ),
            Some("second_device"),
        )
    }
}
#[tokio::test(start_paused = true)]
async fn t21_unconsumed_ticket_refund_and_consumed_slot_retained() {
    let f = Fixture::new();
    for _ in 0..5 {
        f.ticket().unwrap();
    }
    assert!(matches!(f.ticket(), Err(PairingError::TooManyPending)));
    tokio::time::advance(std::time::Duration::from_secs(300)).await;
    for n in 2..=6 {
        let ticket = f.ticket().unwrap();
        let c = f
            .svc
            .consume_owner_ticket(&ticket.code, "phone", &pubkey(n), &[n; 32])
            .unwrap();
        {
            let mut i = f.svc.lock();
            PairingService::remove_provisional_locked(&mut i, &c.client_id);
        }
    }
    tokio::time::advance(std::time::Duration::from_secs(300)).await;
    assert!(
        matches!(f.ticket(), Err(PairingError::TooManyPending)),
        "consumed slots must not be refunded"
    );
}
#[test]
fn t19_existing_scanner_does_not_consume_owner_ticket_and_issuer_is_exposed() {
    let f = Fixture::new();
    let ticket = f.ticket().unwrap();
    assert!(
        matches!(f.svc.consume_owner_ticket(&ticket.code,"Mac",&f.owner.client_pubkey,&[9;32]),Err(PairingError::PairingInvalid(s)) if s=="already_paired")
    );
    assert!(
        matches!(f.svc.consume_owner_ticket(&ticket.code,"Mac",&pubkey(9),&[1;32]),Err(PairingError::PairingInvalid(s)) if s=="already_paired")
    );
    let c = f
        .svc
        .consume_owner_ticket(&ticket.code, "phone", &pubkey(2), &[2; 32])
        .unwrap();
    let op = f.request(&c, &key()).unwrap();
    let view = f
        .svc
        .owner_pending_device(&f.owner.client_id, f.owner.epoch, &f.key_id, &op.op_id)
        .unwrap();
    assert_eq!(view["issuer"], f.key_id);
    assert!(view["approval_message"].is_null());
    assert!(!view.to_string().contains(&ticket.code));
}
#[test]
fn t14_gates_and_t3_atomic_persistence_rollback() {
    for gate in ["flag", "mode", "signer", "no_owner"] {
        let mut f = Fixture::new();
        match gate {
            "flag" => f.svc.second_device_enrollment = false,
            "mode" => f.svc.local_owner_device = false,
            "signer" => f.svc.owner_signing_key = None,
            _ => f.svc.lock().file.device_keys.clear(),
        }
        assert!(f.provisional_result(2).is_err(), "{gate}");
        assert!(f.svc.lock().second_device.provisional.is_empty());
    }
    let f = Fixture::new();
    let (c, op) = f.confirmed(2);
    let sig = sign(&f.key, &f.message(&op, false));
    let path = f.svc.file_path.with_extension("json.tmp");
    std::fs::create_dir(&path).unwrap();
    assert!(matches!(f.approve(&op, &sig), Err(PairingError::Io(_))));
    assert!(f.svc.is_provisional(&c.client_id));
    assert!(f.svc.device_keys_for(&c.client_id).is_empty());
    assert!(f.svc.pending_device_key(&op.op_id).is_some());
    std::fs::remove_dir(&path).unwrap();
    f.approve(&op, &sig).unwrap();
}

#[test]
fn rollback_keeps_console_confirmation_and_token_challenge() {
    let f = Fixture::new();
    let (c, op) = f.confirmed(2);
    let challenge = f.svc.issue_token_challenge(&c.client_id).unwrap();
    let code = f.console.owner_code(&op.op_id);
    let fail = f.svc.file_path.with_extension("json.tmp");
    std::fs::create_dir(&fail).unwrap();
    assert!(f.svc.cancel_pending(&c.client_id, &op.op_id).is_err());
    assert!(f.svc.lock().owner_confirmations.contains_key(&op.op_id));
    // A rejected operation must be wholly rolled back too, including token challenges.
    assert!(f
        .svc
        .reject_second_device(
            &f.owner.client_id,
            f.owner.epoch,
            &op.op_id,
            &f.key_id,
            &sign(&f.key, &f.message(&op, true))
        )
        .is_err());
    assert!(f.svc.lock().token_challenges.contains_key(&challenge));
    std::fs::remove_dir(fail).unwrap();
    let signer = konsensus_core::OwnerApprovalKey::from_seed(&[7; 64], &[9; 32]).unwrap();
    let approval = hex::encode(
        signer
            .sign(
                owner_approval_message(
                    &f.svc.bound_fingerprint(),
                    &op.client_pubkey,
                    op.epoch,
                    &op.public_key,
                )
                .as_bytes(),
            )
            .to_bytes(),
    );
    f.svc
        .approve_device_key(&op.op_id, &code, &approval)
        .unwrap();
}

#[test]
fn t10_startup_sweep_is_audited_when_sink_is_attached() {
    let f = Fixture::new();
    let c = f.provisional(2);
    let path = f.dir.path().join("audit.jsonl");
    let audit = std::sync::Arc::new(crate::audit::AuditLog::open(&path).unwrap());
    let _reopened = PairingService::open(f.dir.path(), f.svc.bound_fingerprint(), false)
        .unwrap()
        .with_enrollment_audit(audit);
    let log = std::fs::read_to_string(path).unwrap();
    assert!(log.contains("pair.provisional_swept"));
    assert!(log.contains(&c.client_id));
}

#[test]
fn t15_expired_provisional_does_not_hold_capacity() {
    let f = Fixture::new();
    let first = f.provisional(2);
    f.provisional(3);
    f.svc
        .lock()
        .second_device
        .provisional
        .get_mut(&first.client_id)
        .unwrap()
        .deadline -= std::time::Duration::from_secs(900);
    assert!(f.provisional_result(4).is_ok());
}

#[test]
fn t14_no_owner_ticket_refusal_does_not_consume_challenge() {
    let f = Fixture::new();
    let nonce = f
        .svc
        .owner_ticket_challenge(&f.owner.client_id, f.owner.epoch, &f.key_id)
        .unwrap();
    let keys = std::mem::take(&mut f.svc.lock().file.device_keys);
    let signature = sign(
        &f.key,
        &format!(
            "bitsov-ticket-v2\nnode:{}\nnonce:{nonce}\npurpose:second_device",
            f.svc.bound_fingerprint()
        ),
    );
    let mint = || {
        f.svc.mint_owner_ticket_with_purpose(
            &f.owner.client_id,
            f.owner.epoch,
            &f.key_id,
            &nonce,
            &signature,
            Some("second_device"),
        )
    };
    assert!(matches!(mint(),Err(PairingError::PairingInvalid(s)) if s=="no_owner_device"));
    f.svc.lock().file.device_keys = keys;
    assert!(mint().is_ok());
}

#[test]
fn t13_old_ticket_cannot_contest_a_later_pairing_of_the_same_keys() {
    let f = Fixture::new();
    let c = f.provisional(2);
    f.svc.revoke(&c.client_id).unwrap();
    let replacement = f
        .svc
        .create_second_device_pairing(
            "second_replacement",
            "replacement",
            &pubkey(2),
            &[9; 32],
            "console",
        )
        .unwrap();
    assert!(f
        .svc
        .check_second_device_rescan("second_2", &pubkey(3), &[3; 32])
        .is_err());
    assert!(f.svc.is_provisional(&replacement.client_id));
    assert!(f.svc.validate_remote_transport(&[9; 32]).is_ok());
}
#[test]
fn t15_console_revoke_releases_provisional_capacity() {
    let f = Fixture::new();
    let first = f.provisional(2);
    f.provisional(3);
    f.svc.revoke(&first.client_id).unwrap();
    assert!(f.provisional_result(4).is_ok());
}

#[tokio::test(start_paused = true)]
async fn t21_mixed_expiry_never_refunds_a_consumed_ticket() {
    let f = Fixture::new();
    let used = f.ticket().unwrap();
    let c = f
        .svc
        .consume_owner_ticket(&used.code, "phone", &pubkey(2), &[2; 32])
        .unwrap();
    f.svc.revoke(&c.client_id).unwrap();
    for _ in 0..4 {
        f.ticket().unwrap();
    }
    tokio::time::advance(std::time::Duration::from_secs(300)).await;
    for _ in 0..4 {
        f.ticket().unwrap();
    }
    assert!(
        matches!(f.ticket(), Err(PairingError::TooManyPending)),
        "only the four unconsumed tickets refund slots, even with equal issue times"
    );
}

// T16: console revocation follows provenance, including missing roots and cycles.
#[test]
fn console_revocation_chain_keep_and_zero_owner_guard() {
    use super::console::RevokeOptions;
    let f = Fixture::new();
    let (_, b_op) = f.confirmed(2);
    let b = f
        .approve(&b_op, &sign(&f.key, &f.message(&b_op, false)))
        .unwrap();
    let (_, c_op) = f.confirmed(3);
    let c = f
        .approve(&c_op, &sign(&f.key, &f.message(&c_op, false)))
        .unwrap();
    f.svc
        .lock()
        .file
        .device_keys
        .iter_mut()
        .find(|k| k.key_id == c.key_id)
        .unwrap()
        .enrolled_by = format!("device:{}", b.key_id);
    let mut options = RevokeOptions {
        root: f.key_id.clone(),
        cascade: true,
        with_pairing: true,
        keep: vec![],
        allow_zero_owner: false,
    };
    let plan = f.svc.console_revoke_devices(&options, None).unwrap();
    assert_eq!(plan.keys.len(), 3);
    assert_eq!(plan.owner_device_count, 0);
    assert!(f
        .svc
        .console_revoke_devices(&options, Some(&plan.confirmation))
        .is_err());
    assert_eq!(f.svc.owner_device_count(), 3);
    options.keep.push(b.key_id.clone());
    let plan = f.svc.console_revoke_devices(&options, None).unwrap();
    assert_eq!(plan.owner_device_count, 1);
    f.svc
        .console_revoke_devices(&options, Some(&plan.confirmation))
        .unwrap();
    assert_eq!(f.svc.device_keys()[0].key_id, b.key_id);
    assert_eq!(f.svc.snapshot().clients.len(), 1);
    // The deleted root still reaches B through its provenance string.
    options.keep.clear();
    let plan = f.svc.console_revoke_devices(&options, None).unwrap();
    assert_eq!(plan.keys.len(), 1);
    options.allow_zero_owner = true;
    let plan = f.svc.console_revoke_devices(&options, None).unwrap();
    f.svc
        .console_revoke_devices(&options, Some(&plan.confirmation))
        .unwrap();
    assert!(f.svc.snapshot().clients.is_empty());
}

#[test]
fn console_revocation_cycle_and_stale_confirmation() {
    use super::console::RevokeOptions;
    let f = Fixture::new();
    let (_, op) = f.confirmed(2);
    let b = f
        .approve(&op, &sign(&f.key, &f.message(&op, false)))
        .unwrap();
    f.svc.lock().file.device_keys[0].enrolled_by = format!("second_device:{}", b.key_id);
    let options = RevokeOptions {
        root: f.key_id.clone(),
        cascade: true,
        with_pairing: true,
        keep: vec![],
        allow_zero_owner: true,
    };
    let plan = f.svc.console_revoke_devices(&options, None).unwrap();
    assert_eq!(plan.keys.len(), 2);
    f.svc.lock().file.device_keys[1].name = "changed since preview".into();
    assert!(f
        .svc
        .console_revoke_devices(&options, Some(&plan.confirmation))
        .is_err());
    assert_eq!(f.svc.owner_device_count(), 2);
    let plan = f.svc.console_revoke_devices(&options, None).unwrap();
    f.svc
        .console_revoke_devices(&options, Some(&plan.confirmation))
        .unwrap();
    assert_eq!(f.svc.owner_device_count(), 0);
}

#[test]
fn console_cancel_removes_pairing_and_status_hides_unconfirmed_words() {
    let f = Fixture::new();
    let c = f.provisional(2);
    let op = f.request(&c, &key()).unwrap();
    let status = f.svc.console_enrollment_status();
    assert_eq!(status.provisional.len(), 1);
    assert!(status.words.is_empty());
    f.svc.console_cancel_second_device(&op.op_id).unwrap();
    assert!(!f
        .svc
        .snapshot()
        .clients
        .iter()
        .any(|p| p.client_id == c.client_id));
    assert!(f.svc.pending_device_keys().is_empty());
    assert!(f.svc.console_enrollment_status().provisional.is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn t16_console_socket_approve_status_revoke_cancel_and_reset() {
    use super::console::RevokeOptions;
    use crate::control::{
        self, ControlContext, ControlRequest as Q, ControlResponse as R, ControlServer,
    };
    let f = Fixture::new();
    let (client, op) = f.confirmed(2);
    let signer = konsensus_core::OwnerApprovalKey::from_seed(&[7; 64], &[9; 32]).unwrap();
    let signature = hex::encode(
        signer
            .sign(
                owner_approval_message(
                    &f.svc.bound_fingerprint(),
                    &op.client_pubkey,
                    op.epoch,
                    &op.public_key,
                )
                .as_bytes(),
            )
            .to_bytes(),
    );
    let confirmation = f.console.owner_code(&op.op_id);
    let pending = f.svc.console_enrollment_status();
    assert_eq!(pending.words[&op.op_id].split_whitespace().count(), 4);
    let service = std::sync::Arc::new(f.svc);
    let ctx = std::sync::Arc::new(ControlContext {
        service: service.clone(),
        identity_fingerprint: service.bound_fingerprint(),
        data_dir: f.dir.path().into(),
        mnemonic_path: f.dir.path().join("mnemonic.enc"),
        replacement_guard: control::ReplacementGuard {
            layout: crate::bootstrap::DataDirLayout::new(f.dir.path()),
            uses_identity_derived_keys: true,
            has_identity_passphrase: false,
        },
    });
    let server = ControlServer::bind(f.dir.path(), ctx).unwrap();
    let path = server.path().to_path_buf();
    let (stop, rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(server.serve(rx));
    assert!(matches!(
        control::send(&path, &Q::SecondDeviceTicketReady)
            .await
            .unwrap(),
        R::Ok { .. }
    ));
    let status = control::send(&path, &Q::Status).await.unwrap();
    let json = serde_json::to_string(&status).unwrap();
    for forbidden in [
        "ticket_commitment",
        "delegation_nonce",
        "owner_approval",
        "box_nonce",
        "sas_digest",
        "second_2",
    ] {
        // pending_owner_approvals is an existing public status field.
        if forbidden == "owner_approval" {
            assert!(!json.contains("\"owner_approval\":"));
        } else {
            assert!(!json.contains(forbidden), "{forbidden}");
        }
    }
    assert!(!json.contains(&confirmation));
    assert!(matches!(
        control::send(
            &path,
            &Q::ApproveDeviceKey {
                op_id: op.op_id.clone(),
                confirmation,
                owner_signature: signature
            }
        )
        .await
        .unwrap(),
        R::Ok { .. }
    ));
    service.sweep_provisional_pairings().unwrap();
    assert_eq!(
        service.validate_remote_transport(&[2; 32]).unwrap().scopes,
        vec![Scope::Read, Scope::Receive]
    );
    assert!(service.console_enrollment_status().provisional.is_empty());
    // A late QR rescan must survive transport serialization without deleting the device.
    assert!(service
        .check_second_device_rescan("second_2", &pubkey(9), &[9; 32])
        .is_err());
    let status = control::send(&path, &Q::Status).await.unwrap();
    assert!(
        matches!(status, R::Status { second_device_alerts, .. } if second_device_alerts.len() == 1)
    );
    let options = RevokeOptions {
        root: op.key_id,
        cascade: false,
        with_pairing: true,
        keep: vec![],
        allow_zero_owner: false,
    };
    let R::RevokePlan { plan } = control::send(
        &path,
        &Q::RevokeDevices {
            options: options.clone(),
            confirmation: None,
        },
    )
    .await
    .unwrap() else {
        panic!("preview");
    };
    assert_eq!(plan.owner_device_count, 1);
    assert!(matches!(
        control::send(
            &path,
            &Q::RevokeDevices {
                options,
                confirmation: Some(plan.confirmation)
            }
        )
        .await
        .unwrap(),
        R::RevokePlan { .. }
    ));
    assert!(service.validate_remote_transport(&[2; 32]).is_err());
    assert!(service.device_keys_for(&client.client_id).is_empty());
    service.lock().sas_failures = 3;
    service.lock().second_device.mismatches = vec![std::time::Instant::now(); 10];
    assert!(matches!(
        control::send(&path, &Q::ResetSas).await.unwrap(),
        R::Ok { .. }
    ));
    assert_eq!(service.lock().sas_failures, 0);
    assert!(service.lock().second_device.mismatches.is_empty());
    let c = service
        .create_second_device_pairing("second_cancel", "new", &pubkey(4), &[4; 32], "console")
        .unwrap();
    let k = key();
    let public = hex::encode(k.public_key().as_ref());
    let op = service
        .request_device_key_versioned(
            &c.client_id,
            &public,
            "new",
            &sign(
                &k,
                &registration_message(&service.bound_fingerprint(), &c.client_id, &public),
            ),
            Some(2),
            Some(binding(&service, &c)),
        )
        .unwrap();
    assert!(matches!(
        control::send(&path, &Q::CancelSecondDevice { op_id: op.op_id })
            .await
            .unwrap(),
        R::Ok { .. }
    ));
    assert!(service.validate_remote_transport(&[4; 32]).is_err());
    stop.send(true).unwrap();
    task.await.unwrap();
}

#[test]
fn console_flag_off_and_no_owner_ticket_refusal() {
    let mut f = Fixture::new();
    f.svc.lock().file.device_keys.clear();
    assert!(f
        .svc
        .console_second_ticket_ready()
        .unwrap_err()
        .to_string()
        .contains("no_owner_device"));
    f.svc.second_device_enrollment = false;
    assert!(f.svc.console_second_ticket_ready().is_err());
    assert!(f.svc.console_cancel_second_device("missing").is_err());
    assert!(f.svc.console_reset_sas().is_err());
    assert_eq!(
        f.svc.console_enrollment_status(),
        super::console::EnrollmentStatus::default()
    );
}

#[test]
fn console_revocation_walks_approvals_by_pairing_siblings() {
    use super::console::RevokeOptions;
    let f = Fixture::new();
    // K1 and K2 share a pairing, but K2 was independently console-enrolled.
    let sibling = key();
    let sibling_id = key_id_for(sibling.public_key().as_ref());
    let mut k2 = f.svc.device_keys()[0].clone();
    k2.key_id = sibling_id.clone();
    k2.public_key = hex::encode(sibling.public_key().as_ref());
    let signer = konsensus_core::OwnerApprovalKey::from_seed(&[7; 64], &[9; 32]).unwrap();
    k2.owner_approval = hex::encode(
        signer
            .sign(
                owner_approval_message(
                    &f.svc.bound_fingerprint(),
                    &k2.client_pubkey,
                    k2.epoch,
                    &k2.public_key,
                )
                .as_bytes(),
            )
            .to_bytes(),
    );
    f.svc.lock().file.device_keys.push(k2);
    let (_, op) = f.confirmed(2);
    let child = f
        .approve(&op, &sign(&f.key, &f.message(&op, false)))
        .unwrap();
    f.svc
        .lock()
        .file
        .device_keys
        .iter_mut()
        .find(|k| k.key_id == child.key_id)
        .unwrap()
        .enrolled_by = format!("device:{sibling_id}");
    let (_, op) = f.confirmed(3);
    let grandchild = f
        .approve(&op, &sign(&f.key, &f.message(&op, false)))
        .unwrap();
    f.svc
        .lock()
        .file
        .device_keys
        .iter_mut()
        .find(|k| k.key_id == grandchild.key_id)
        .unwrap()
        .enrolled_by = format!("second_device:{}", child.key_id);
    let mut options = RevokeOptions {
        root: f.key_id.clone(),
        cascade: true,
        with_pairing: false,
        keep: vec![],
        allow_zero_owner: true,
    };
    options.cascade = false;
    options.with_pairing = true;
    let preview = f.svc.console_revoke_devices(&options, None).unwrap();
    assert_eq!(preview.keys.len(), 2);
    assert_eq!(preview.pairings.len(), 1);
    assert_eq!(preview.owner_device_count, 2);
    for id in [&child.key_id, &grandchild.key_id] {
        assert!(
            preview.descendants.iter().any(|k| &k.key_id == id),
            "sibling approvals must be visible without cascade"
        );
        assert!(!preview.keys.iter().any(|k| &k.key_id == id));
    }
    options.cascade = true;
    options.with_pairing = false;
    let plan = f.svc.console_revoke_devices(&options, None).unwrap();
    assert_eq!(
        plan.keys.len(),
        4,
        "pairing siblings' approvals must join the cascade"
    );
    assert_eq!(plan.pairings.len(), 3);
    assert_eq!(plan.owner_device_count, 0);
    for id in [&sibling_id, &child.key_id, &grandchild.key_id] {
        assert!(plan.descendants.iter().any(|k| &k.key_id == id));
    }
    options.keep = vec![sibling_id.clone()];
    assert!(f.svc.console_revoke_devices(&options, None).is_err());
    // Keeping the whole parent pairing must not revoke independent siblings
    // or start walking their approvals.
    options.keep.push(f.key_id.clone());
    let kept = f.svc.console_revoke_devices(&options, None);
    // K2 isn't provenance-linked to K1; preserving P must not start a K2 cascade.
    assert!(matches!(kept, Err(PairingError::UnknownOperation)));
    options.keep.clear();
    f.svc
        .console_revoke_devices(&options, Some(&plan.confirmation))
        .unwrap();
    assert!(f.svc.device_keys().is_empty());
    assert!(f.svc.snapshot().clients.is_empty());
}

#[test]
fn console_revocation_audit_sanitizes_device_names() {
    for (hostile, expected) in [
        (format!(" \n\u{001b}\u{200b}\u{202e}\u{feff}\u{206a}\u{206f}\u{fff9}\u{fffb}\u{e0020}\u{e007f}{} ", "é".repeat(80)), "é".repeat(64)),
        (" \u{206b}\u{fffa}\u{e0061} ".into(), "unnamed device".into()),
        ("\u{0600}\u{0605}\u{06dd}\u{070f}\u{0890}\u{0891}\u{08e2}\u{110bd}\u{110cd}\u{13430}\u{1343f}\u{1bca0}\u{1bca3}\u{1d173}\u{1d17a}\u{e0001}\u{034f}\u{061c}\u{115f}\u{1160}\u{3164}\u{ffa0}\u{2800}\u{180b}\u{180d}\u{180f}\u{fe00}\u{fe0f}\u{e0100}\u{e01ef}".into(), "unnamed device".into()),
        ("  Alice’s 日本語 phone  ".into(), "Alice’s 日本語 phone".into()),
    ] {
        let mut f = Fixture::new();
        let path = f.dir.path().join("revoke-audit.jsonl");
        f.svc = f.svc.with_enrollment_audit(std::sync::Arc::new(
            crate::audit::AuditLog::open(&path).unwrap(),
        ));
        f.svc.lock().file.device_keys[0].name = hostile.clone();
        let options = super::console::RevokeOptions {
            root: f.key_id.clone(),
            cascade: false,
            with_pairing: false,
            keep: vec![],
            allow_zero_owner: true,
        };
        let plan = f.svc.console_revoke_devices(&options, None).unwrap();
        f.svc
            .console_revoke_devices(&options, Some(&plan.confirmation))
            .unwrap();
        let events: Vec<serde_json::Value> = std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let event = events
            .iter()
            .find(|e| e["event"] == "pair.device_revoked")
            .unwrap();
        assert_eq!(event["detail"]["keys"][0]["name"], expected);
        assert_eq!(
            plan.keys[0].name, hostile,
            "confirmation binds the original record"
        );
    }
}

#[test]
fn console_legacy_revocations_refused_with_last_owner_even_when_flag_is_off() {
    use crate::control::{self, ControlContext, ControlRequest as Q, ControlResponse as R};
    for enabled in [true, false] {
        for operation in 0..3 {
            let mut f = Fixture::new();
            f.svc = f.svc.with_second_device_enrollment(enabled);
            let service = std::sync::Arc::new(f.svc);
            let ctx = ControlContext {
                service: service.clone(),
                identity_fingerprint: service.bound_fingerprint(),
                data_dir: f.dir.path().into(),
                mnemonic_path: f.dir.path().join("mnemonic.enc"),
                replacement_guard: control::ReplacementGuard {
                    layout: crate::bootstrap::DataDirLayout::new(f.dir.path()),
                    uses_identity_derived_keys: true,
                    has_identity_passphrase: false,
                },
            };
            let before = serde_json::to_value(service.snapshot()).unwrap();
            let request = if operation == 0 {
                Q::RevokeDeviceKey { key_id: f.key_id }
            } else {
                Q::Revoke {
                    client_id: f.owner.client_id,
                    keep_pairing: operation == 2,
                }
            };
            let response = control::handle(&ctx, request);
            assert!(
                matches!(
                    control::handle(&ctx, Q::Status),
                    R::Status {
                        enrollment: Some(_),
                        ..
                    }
                ),
                "stored device keys must route the CLI through preview after restart"
            );
            assert!(
                matches!(response, R::Error { ref message } if message.contains("device revoke")),
                "{response:?}"
            );
            assert_eq!(serde_json::to_value(service.snapshot()).unwrap(), before);
            assert_eq!(service.owner_device_count(), 1);
        }
    }
}

// Exercise the real local ceremony, including consumption of a refused attempt.
fn re_pair(svc: &PairingService, seed: u8) -> Result<PairedClient, PairingError> {
    use ed25519_dalek::Signer;
    svc.open_pairing_window(Duration::from_secs(60));
    let public = pubkey(seed);
    let pending = svc.request_pairing("re-paired device", &public).unwrap();
    let path = svc.challenge_path(&pending.pair_id);
    let challenge = std::fs::read(&path).unwrap();
    let signature = hex::encode(
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .sign(&PairingService::proof_message(
                &pending.pair_id,
                &public,
                &challenge,
            ))
            .to_bytes(),
    );
    let result = svc.confirm_pairing(&pending.pair_id, &signature, default_pairing_scopes());
    assert!(!path.exists());
    assert!(matches!(
        svc.confirm_pairing(&pending.pair_id, &signature, default_pairing_scopes()),
        Err(PairingError::UnknownPending)
    ));
    result
}

// Each case must fail if its service entry point loses the locked guard.
#[test]
fn unreviewed_removal_refuses_stored_approvals_and_zero_owners() {
    use ed25519_dalek::Signer;
    for enabled in [true, false] {
        for provenance in [None, Some("device:"), Some("second_device:")] {
            for operation in [
                "key",
                "pairing",
                "epoch",
                "rotation",
                "rotation_destination",
                "re_pairing",
            ] {
                let mut f = Fixture::new();
                if let Some(prefix) = provenance {
                    let (_, op) = f.confirmed(2);
                    let child = f
                        .approve(&op, &sign(&f.key, &f.message(&op, false)))
                        .unwrap();
                    f.svc
                        .lock()
                        .file
                        .device_keys
                        .iter_mut()
                        .find(|k| k.key_id == child.key_id)
                        .unwrap()
                        .enrolled_by = format!("{prefix}{}", f.key_id);
                }
                let source = if operation == "rotation_destination" {
                    f.svc
                        .create_ticket_remote_pairing("source", &pubkey(4), &[4; 32])
                        .unwrap()
                } else {
                    f.owner.clone()
                };
                // Persist and reopen: a rollout flag is not durable authority.
                {
                    let mut inner = f.svc.lock();
                    f.svc.persist(&mut inner.file).unwrap();
                }
                let signer =
                    konsensus_core::OwnerApprovalKey::from_seed(&[7; 64], &[9; 32]).unwrap();
                f.svc = PairingService::open(f.dir.path(), f.svc.bound_fingerprint(), true)
                    .unwrap()
                    .with_local_owner_device()
                    .with_owner_signing_key(signer)
                    .with_second_device_enrollment(enabled);
                let before = serde_json::to_value(f.svc.snapshot()).unwrap();
                let disk = std::fs::read(f.svc.dir().join("clients.json")).unwrap();
                let result = match operation {
                    "key" => f.svc.revoke_device_key(&f.key_id, Some(&f.owner.client_id)),
                    "pairing" => f.svc.revoke(&f.owner.client_id),
                    "epoch" => f.svc.bump_epoch(&f.owner.client_id).map(|_| ()),
                    "re_pairing" => re_pair(&f.svc, 1).map(|_| ()),
                    _ => {
                        let (seed, dest) = if operation == "rotation_destination" {
                            (4, pubkey(1))
                        } else {
                            (1, pubkey(4))
                        };
                        let msg = format!("bitsov-pair-rotate-v1:{}:{dest}", source.client_id);
                        let sig =
                            ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).sign(msg.as_bytes());
                        f.svc
                            .rotate_client_key(
                                &source.client_id,
                                &dest,
                                &hex::encode(sig.to_bytes()),
                            )
                            .map(|_| ())
                    }
                };
                assert!(matches!(result, Err(PairingError::NotGrantable(ref reason)) if reason.contains("device revoke")),
                    "enabled={enabled}, provenance={provenance:?}, operation={operation}: {result:?}");
                assert_eq!(serde_json::to_value(f.svc.snapshot()).unwrap(), before);
                assert_eq!(
                    std::fs::read(f.svc.dir().join("clients.json")).unwrap(),
                    disk
                );
            }
        }
    }
}

#[test]
fn console_revocation_after_flag_off_restart_preserves_review_and_cascade() {
    let mut f = Fixture::new();
    let (_, op) = f.confirmed(2);
    f.approve(&op, &sign(&f.key, &f.message(&op, false)))
        .unwrap();
    let signer = konsensus_core::OwnerApprovalKey::from_seed(&[7; 64], &[9; 32]).unwrap();
    f.svc = PairingService::open(f.dir.path(), f.svc.bound_fingerprint(), true)
        .unwrap()
        .with_local_owner_device()
        .with_owner_signing_key(signer);
    assert!(!f.svc.second_device_enrollment_enabled());
    let mut options = super::console::RevokeOptions {
        root: f.key_id,
        cascade: true,
        with_pairing: true,
        keep: vec![],
        allow_zero_owner: false,
    };
    let plan = f.svc.console_revoke_devices(&options, None).unwrap();
    assert_eq!(plan.keys.len(), 2);
    assert_eq!(plan.owner_device_count, 0);
    assert!(f
        .svc
        .console_revoke_devices(&options, Some(&plan.confirmation))
        .is_err());
    options.allow_zero_owner = true;
    assert!(f
        .svc
        .console_revoke_devices(&options, Some(&plan.confirmation))
        .is_err());
    let reviewed = f.svc.console_revoke_devices(&options, None).unwrap();
    f.svc
        .console_revoke_devices(&options, Some(&reviewed.confirmation))
        .unwrap();
    assert!(f.svc.snapshot().device_keys.is_empty());
    assert!(f.svc.snapshot().clients.is_empty());
}

#[test]
fn console_revocation_audit_sanitizes_missing_root() {
    let mut f = Fixture::new();
    let path = f.dir.path().join("root-audit.jsonl");
    f.svc = f.svc.with_enrollment_audit(std::sync::Arc::new(
        crate::audit::AuditLog::open(&path).unwrap(),
    ));
    let root = format!(" \n\u{202e}\u{e0001}{} ", "r".repeat(80));
    f.svc.lock().file.device_keys[0].enrolled_by = format!("device:{root}");
    let options = super::console::RevokeOptions {
        root,
        cascade: true,
        with_pairing: true,
        keep: vec![],
        allow_zero_owner: true,
    };
    let plan = f.svc.console_revoke_devices(&options, None).unwrap();
    f.svc
        .console_revoke_devices(&options, Some(&plan.confirmation))
        .unwrap();
    let events: Vec<serde_json::Value> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let event = events
        .iter()
        .find(|e| e["event"] == "pair.device_revoked")
        .unwrap();
    assert_eq!(event["actor"], "r".repeat(64));
    assert_eq!(
        event["detail"]["keys"][0]["enrolled_by"],
        format!("device:{}", "r".repeat(64))
    );
    assert_eq!(plan.keys[0].enrolled_by, format!("device:{}", options.root));
}

#[test]
fn leaf_retirement_requires_review_only_while_enrollment_is_on() {
    let mut f = Fixture::new();
    let (_, op) = f.confirmed(2);
    let child = f
        .approve(&op, &sign(&f.key, &f.message(&op, false)))
        .unwrap();
    assert_eq!(f.svc.owner_device_count(), 2);
    let before = serde_json::to_value(f.svc.snapshot()).unwrap();
    let disk = std::fs::read(f.svc.dir().join("clients.json")).unwrap();
    // This leaf approved nobody, has a verifiable signature, and leaves an owner.
    // Only the enrollment-on term can refuse its retirement.
    assert!(matches!(
        f.svc
            .revoke_device_key(&child.key_id, Some(&child.client_id)),
        Err(PairingError::NotGrantable(_))
    ));
    assert_eq!(serde_json::to_value(f.svc.snapshot()).unwrap(), before);
    assert_eq!(
        std::fs::read(f.svc.dir().join("clients.json")).unwrap(),
        disk
    );
    f.svc.second_device_enrollment = false;
    // Refusing the approver must not turn into a blanket ban on safe leaf retirement.
    assert!(f
        .svc
        .revoke_device_key(&f.key_id, Some(&f.owner.client_id))
        .is_err());
    assert!(f
        .svc
        .revoke_device_key(&child.key_id, Some(&f.owner.client_id))
        .is_err());
    f.svc
        .revoke_device_key(&child.key_id, Some(&child.client_id))
        .unwrap();
    assert_eq!(f.svc.owner_device_count(), 1);
    assert_eq!(f.svc.device_keys()[0].key_id, f.key_id);
}

#[test]
fn restart_without_owner_verifier_still_protects_stored_signed_keys() {
    for operation in ["key", "pairing", "epoch", "rotation", "re_pairing"] {
        let mut f = Fixture::new();
        {
            let mut inner = f.svc.lock();
            f.svc.persist(&mut inner.file).unwrap();
        }
        f.svc = PairingService::open(f.dir.path(), f.svc.bound_fingerprint(), true).unwrap();
        assert_eq!(f.svc.owner_device_count(), 0, "no verifier loaded");
        let before = serde_json::to_value(f.svc.snapshot()).unwrap();
        let result = match operation {
            "key" => f.svc.revoke_device_key(&f.key_id, Some(&f.owner.client_id)),
            "pairing" => f.svc.revoke(&f.owner.client_id),
            "epoch" => f.svc.bump_epoch(&f.owner.client_id).map(|_| ()),
            "re_pairing" => re_pair(&f.svc, 1).map(|_| ()),
            _ => {
                use ed25519_dalek::Signer;
                let dest = pubkey(4);
                let msg = format!("bitsov-pair-rotate-v1:{}:{dest}", f.owner.client_id);
                let sig = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).sign(msg.as_bytes());
                f.svc
                    .rotate_client_key(&f.owner.client_id, &dest, &hex::encode(sig.to_bytes()))
                    .map(|_| ())
            }
        };
        assert!(
            matches!(result, Err(PairingError::NotGrantable(_))),
            "{operation}: {result:?}"
        );
        assert_eq!(serde_json::to_value(f.svc.snapshot()).unwrap(), before);
    }
}

#[test]
fn re_pairing_without_device_keys_is_allowed_with_enrollment_on_or_off() {
    for enabled in [true, false] {
        let mut f = Fixture::new();
        let client = f
            .svc
            .create_ticket_remote_pairing("leaf", &pubkey(4), &[4; 32])
            .unwrap();
        f.svc.second_device_enrollment = enabled;
        let paired = re_pair(&f.svc, 4).unwrap();
        assert_eq!(paired.client_id, client.client_id);
        assert_eq!(paired.epoch, client.epoch + 1);
        assert_eq!(f.svc.owner_device_count(), 1);
    }
}

#[test]
fn re_pairing_a_leaf_requires_review_only_while_enrollment_is_on() {
    let mut f = Fixture::new();
    let (client, op) = f.confirmed(2);
    f.approve(&op, &sign(&f.key, &f.message(&op, false)))
        .unwrap();
    assert_eq!(f.svc.owner_device_count(), 2);
    let before = serde_json::to_value(f.svc.snapshot()).unwrap();
    let disk = std::fs::read(f.svc.dir().join("clients.json")).unwrap();
    assert!(matches!(
        re_pair(&f.svc, 2),
        Err(PairingError::NotGrantable(_))
    ));
    assert_eq!(serde_json::to_value(f.svc.snapshot()).unwrap(), before);
    assert_eq!(
        std::fs::read(f.svc.dir().join("clients.json")).unwrap(),
        disk
    );
    f.svc.second_device_enrollment = false;
    let paired = re_pair(&f.svc, 2).unwrap();
    assert_eq!(paired.client_id, client.client_id);
    assert_eq!(paired.epoch, client.epoch + 1);
    assert_eq!(f.svc.owner_device_count(), 1);
    assert!(f.svc.device_keys().iter().any(|key| key.key_id == f.key_id));
}

#[test]
fn sas_digest_confirmation_checks_every_byte_and_rejects_invalid_hex() {
    // Separate operations keep mismatch accounting from closing later cases.
    for case in 0..36 {
        let f = Fixture::new();
        let c = f.provisional(2);
        let k = key();
        let op = f.request(&c, &k).unwrap();
        let digest = op.sas.as_ref().unwrap().digest;
        let proof = sign(
            &k,
            &sas_registration_message(
                &f.svc.bound_fingerprint(),
                &c.client_id,
                &op.public_key,
                &digest,
            ),
        );
        let submitted = match case {
            0..=31 => {
                let mut bytes = *digest.as_bytes();
                bytes[case] ^= 1;
                hex::encode(bytes)
            }
            32 => "not-hex".into(),
            33 => digest.to_hex()[..62].to_string(),
            34 => digest.to_hex().to_string(),
            _ => digest.to_hex().to_uppercase(),
        };
        let result = f.svc.confirm_device_sas(
            &c.client_id,
            &op.op_id,
            &binding(&f.svc, &c),
            &submitted,
            &proof,
        );
        if case < 34 {
            assert!(matches!(result, Err(PairingError::BadProof)), "case {case}");
            assert!(f.svc.pending_device_key(&op.op_id).is_none());
            assert_eq!(f.svc.lock().second_device.mismatches.len(), 1);
        } else {
            result.unwrap();
            assert!(f
                .svc
                .pending_device_key(&op.op_id)
                .unwrap()
                .require_sas_confirmed()
                .is_ok());
        }
    }
}

fn stop_after_rename() {
    PERSIST_FAULT.with(|f| f.set(Some(PersistFault::AfterRename)));
}

fn on_disk(svc: &PairingService) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(svc.dir().join("clients.json")).unwrap()).unwrap()
}

/// A second device's provisional pairing whose write stopped after its
/// rename is kept, as the disk has it.
#[test]
fn a_second_device_pairing_stopped_after_its_rename_is_kept() {
    let f = Fixture::new();
    let before = f.svc.snapshot().clients.len();
    stop_after_rename();
    let result = f.provisional_result(3);
    assert!(matches!(result, Err(PairingError::MaybeSaved(_))), "{result:?}");
    assert_eq!(f.svc.snapshot().clients.len(), before + 1, "kept here");
    let on_file = on_disk(&f.svc)["clients"].as_array().unwrap().len();
    assert_eq!(on_file, before + 1, "as the disk has it");
}

/// A second device's key whose write stopped after its rename is kept as
/// registered, as the disk has it, so a restart enrolls nothing unreported.
#[test]
fn a_second_device_key_stopped_after_its_rename_is_kept() {
    let f = Fixture::new();
    let (c, op) = f.confirmed(2);
    let sig = sign(&f.key, &f.message(&op, false));
    stop_after_rename();
    let result = f.approve(&op, &sig);
    assert!(matches!(result, Err(PairingError::MaybeSaved(_))), "{result:?}");
    assert_eq!(f.svc.device_key_status(&c.client_id, &op.op_id), DeviceKeyStatus::Registered);
    let disk = on_disk(&f.svc);
    assert!(
        disk["device_keys"].as_array().unwrap().iter().any(|k| k["key_id"] == op.key_id.as_str()),
        "on disk too"
    );
}
/// The enrollment's write failed after its rename: the key may be on disk, so
/// it stays, and the enrollment must finish in memory too. The old code
/// returned before clearing the provisional entry, so the enrolled device
/// could not decide on other devices until a restart.
#[test]
fn an_enrollment_that_may_have_been_saved_is_not_left_provisional() {
    let f = Fixture::new();
    let (c, op) = f.confirmed(2);
    let sig = sign(&f.key, &f.message(&op, false));
    PERSIST_FAULT.with(|x| x.set(Some(PersistFault::AfterRename)));
    let result = f.approve(&op, &sig);
    assert!(PERSIST_FAULT.with(|x| x.get()).is_none(), "the fault fired, on the enrollment's write");
    assert!(matches!(result, Err(PairingError::MaybeSaved(_))), "{result:?}");
    let inner = f.svc.lock_without_cleanup();
    assert!(
        inner.file.device_keys.iter().any(|k| k.client_id == c.client_id),
        "the key that may be on disk is kept"
    );
    assert!(
        !inner.second_device.provisional.contains_key(&c.client_id),
        "no longer provisional"
    );
    assert!(!inner.owner_confirmations.contains_key(&op.op_id), "its confirmation is used");
}
