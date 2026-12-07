//! Owner-present self grants: the single owner device approves its own daily
//! budget on the box's own app, inside the node's ceiling.
use super::self_grant::{
    SelfGrantRefusal, SelfGrantTerms, COOLDOWN_SECS, DEFAULT_CEILING_MSAT, DEFAULT_PER_PAYMENT_MSAT,
};
use super::*;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

const NODE: &str = "node-self-grant-test";

struct Fixture {
    _dir: tempfile::TempDir,
    svc: PairingService,
    root: konsensus_core::OwnerApprovalKey,
    app: PairedClient,
    key: EcdsaKeyPair,
    key_id: String,
}

fn p256() -> (EcdsaKeyPair, String, String) {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let public = hex::encode(key.public_key().as_ref());
    let key_id = device::key_id_for(key.public_key().as_ref());
    (key, public, key_id)
}

fn sign(key: &EcdsaKeyPair, message: &str) -> String {
    hex::encode(
        key.sign(&ring::rand::SystemRandom::new(), message.as_bytes())
            .unwrap()
            .as_ref(),
    )
}

impl Fixture {
    /// A box set up by its own app: one pairing, its key enrolled at identity
    /// creation, device approvals on and explicit local owner authority.
    fn new() -> Self {
        Self::with(true)
    }
    fn with(local_owner: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = konsensus_core::OwnerApprovalKey::from_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
            &[9; 32],
        )
        .unwrap();
        let svc = PairingService::open(dir.path(), NODE.into(), true)
            .unwrap()
            .with_owner_approval_key(root.verifying_key());
        let svc = if local_owner {
            svc.with_local_owner_device()
        } else {
            svc
        };
        let app = svc
            .create_ticket_remote_pairing(
                "This Mac",
                &hex::encode(
                    ed25519_dalek::SigningKey::from_bytes(&[1; 32])
                        .verifying_key()
                        .to_bytes(),
                ),
                &[2; 32],
            )
            .unwrap();
        let (key, public, key_id) = p256();
        let f = Self {
            _dir: dir,
            svc,
            root,
            app,
            key,
            key_id,
        };
        f.install(&f.app.clone(), &public, "local_first_run");
        f
    }
    fn install(&self, client: &PairedClient, public: &str, enrolled_by: &str) {
        let raw = hex::decode(public).unwrap();
        let mut inner = self.svc.lock();
        inner.file.device_keys.push(DeviceKey {
            key_id: device::key_id_for(&raw),
            client_id: client.client_id.clone(),
            public_key: public.into(),
            name: "device".into(),
            registered_at: chrono::Utc::now().timestamp(),
            epoch: client.epoch,
            client_pubkey: client.client_pubkey.clone(),
            owner_approval: hex::encode(
                self.root
                    .sign(
                        device::owner_approval_message(
                            NODE,
                            &client.client_pubkey,
                            client.epoch,
                            public,
                        )
                        .as_bytes(),
                    )
                    .to_bytes(),
            ),
            enrolled_by: enrolled_by.into(),
        });
        self.svc.persist(&mut inner.file).unwrap();
    }
    fn second_owner(&self) {
        let phone = self
            .svc
            .create_ticket_remote_pairing(
                "phone",
                &hex::encode(
                    ed25519_dalek::SigningKey::from_bytes(&[3; 32])
                        .verifying_key()
                        .to_bytes(),
                ),
                &[4; 32],
            )
            .unwrap();
        let (_, public, _) = p256();
        self.install(&phone, &public, "console");
    }
    fn terms(budget_sats: u64, per_call_sats: u64) -> SelfGrantTerms {
        SelfGrantTerms {
            budget_msat: budget_sats * 1000,
            per_call_max_msat: per_call_sats * 1000,
            window_secs: 86_400,
        }
    }
    fn request(
        &self,
        terms: SelfGrantTerms,
    ) -> Result<self_grant::SelfGrantView, SelfGrantRefusal> {
        self.svc
            .request_self_grant(&self.app.client_id, self.app.epoch, terms)
    }
    fn approve(
        &self,
        view: &self_grant::SelfGrantView,
    ) -> Result<self_grant::SelfGrantView, SelfGrantRefusal> {
        self.approve_with(view, &sign(&self.key, &view.approval_message))
    }
    fn approve_with(
        &self,
        view: &self_grant::SelfGrantView,
        signature: &str,
    ) -> Result<self_grant::SelfGrantView, SelfGrantRefusal> {
        self.svc.approve_self_grant(
            &self.app.client_id,
            self.app.epoch,
            &view.operation.op_id,
            &self.key_id,
            signature,
        )
    }
    fn grant(&self) -> Option<SpendGrant> {
        self.svc
            .lock()
            .file
            .grants
            .iter()
            .find(|g| {
                g.client_id == self.app.client_id && g.is_live(chrono::Utc::now().timestamp())
            })
            .cloned()
    }
    fn honoured(&self) -> bool {
        self.svc.grant_view_for(&self.app.client_id).is_some()
    }
    fn age_self_grants(&self, secs: i64) {
        let mut inner = self.svc.lock();
        for record in &mut inner.file.self_grants {
            record.granted_at -= secs;
            record.expires_at -= secs;
        }
        for grant in &mut inner.file.grants {
            grant.granted_at -= secs;
            grant.expires_at -= secs;
        }
    }
}

fn reason(result: Result<self_grant::SelfGrantView, SelfGrantRefusal>) -> &'static str {
    result.expect_err("refused").code()
}

#[test]
fn the_box_own_app_approves_its_first_daily_amount_with_its_enrolled_key() {
    let f = Fixture::new();
    let status = f
        .svc
        .self_grant_status(&f.app.client_id, f.app.epoch)
        .unwrap();
    assert!(status.available, "{status:?}");
    assert_eq!(status.ceiling_msat, DEFAULT_CEILING_MSAT);
    assert_eq!(status.per_payment_max_msat, DEFAULT_PER_PAYMENT_MSAT);
    assert_eq!(status.available_msat, 2_500_000);
    let view = f.request(Fixture::terms(2_500, 50)).unwrap();
    // Asking writes nothing.
    assert!(f.grant().is_none());
    let message = &view.approval_message;
    assert!(
        message.starts_with("bitsov-owner-present-grant-v1\nkind:spend_grant\nmessage_version:1\n")
    );
    for line in [
        format!("client:{}", f.app.client_id),
        format!("device:{}", f.key_id),
        format!("epoch:{}", f.app.epoch),
        format!("op:{}", view.operation.op_id),
        "budget_msat:2500000".into(),
        "per_call_max_msat:50000".into(),
        "window_secs:86400".into(),
        "recipient:-".into(),
    ] {
        assert!(message.lines().any(|l| l == line), "{line} in {message}");
    }
    f.approve(&view).unwrap();
    let grant = f.grant().unwrap();
    assert_eq!(grant.granted_by, format!("device:{}", f.key_id));
    assert!(grant.owner_approval.is_none());
    assert!(grant.self_approval.is_some());
    let budget = grant.budget.as_ref().unwrap();
    assert_eq!(budget.budget_msat, 2_500_000);
    assert_eq!(budget.per_call_max_msat, 50_000);
    // Breakers are the console's defaults, unchanged.
    assert_eq!(
        budget.breakers,
        crate::spend_budget::BreakerLimits::default()
    );
    assert!(!budget.recipients_only && !budget.allow_liquidity_fees);
    assert_eq!(grant.expires_at - grant.granted_at, 86_400);
    assert!(f.honoured());
    // Durable and honoured after a restart.
    let reopened = PairingService::open(f._dir.path(), NODE.into(), true)
        .unwrap()
        .with_owner_approval_key(f.root.verifying_key())
        .with_local_owner_device();
    assert!(reopened.grant_view_for(&f.app.client_id).is_some());
    // The audit list shows it to the requester.
    let status = f
        .svc
        .self_grant_status(&f.app.client_id, f.app.epoch)
        .unwrap();
    assert_eq!(status.recent.len(), 1);
    assert_eq!(status.used_msat, 2_500_000);
    assert!(!status.available);
    assert_eq!(status.reason, Some("approval_self_grant_live"));
}

#[test]
fn a_node_without_local_owner_authority_or_device_approvals_offers_nothing() {
    let f = Fixture::with(false);
    assert!(!f.svc.self_grant_offered());
    assert_eq!(
        reason(f.request(Fixture::terms(100, 50))),
        "owner_present_unavailable"
    );
    let f = Fixture::new();
    assert!(f.svc.self_grant_offered());
    let view = f.request(Fixture::terms(100, 50)).unwrap();
    let off = PairingService::open(f._dir.path(), NODE.into(), true)
        .unwrap()
        .with_local_owner_device()
        .with_device_authority_disabled(device::SEED_PASSWORD_NOT_TYPED);
    assert!(!off.self_grant_offered());
    let refused = off.approve_self_grant(
        &f.app.client_id,
        f.app.epoch,
        &view.operation.op_id,
        &f.key_id,
        &sign(&f.key, &view.approval_message),
    );
    assert_eq!(reason(refused), device::SEED_PASSWORD_NOT_TYPED);
}

#[test]
fn a_second_owner_device_turns_self_grants_off_even_between_request_and_approve() {
    let f = Fixture::new();
    f.second_owner();
    assert_eq!(
        reason(f.request(Fixture::terms(100, 50))),
        "approval_not_single_owner"
    );
    let f = Fixture::new();
    let view = f.request(Fixture::terms(100, 50)).unwrap();
    f.second_owner();
    assert_eq!(reason(f.approve(&view)), "approval_not_single_owner");
    assert!(f.grant().is_none());
}

#[test]
fn a_revoked_key_cannot_self_grant_and_its_self_grant_ends() {
    let f = Fixture::new();
    let view = f.request(Fixture::terms(100, 50)).unwrap();
    f.approve(&view).unwrap();
    assert!(f.honoured());
    // A lost device revoked at the console (or by a later revoke route).
    let options = crate::pairing::console::RevokeOptions {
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
    assert!(!f.honoured());
    assert_eq!(
        reason(f.request(Fixture::terms(100, 50))),
        "approval_not_single_owner"
    );
}

#[test]
fn any_later_owner_key_change_starts_a_three_day_cooldown() {
    let f = Fixture::new();
    // The key enrolled with the new identity is the baseline, not a change.
    assert!(f.request(Fixture::terms(100, 50)).is_ok());
    // A re-enrolment: the old key goes, a new one arrives.
    {
        let mut inner = f.svc.lock();
        inner.file.device_keys.clear();
        f.svc.persist(&mut inner.file).unwrap();
    }
    let (key, public, key_id) = p256();
    f.install(&f.app, &public, "console");
    let refused = f
        .svc
        .request_self_grant(&f.app.client_id, f.app.epoch, Fixture::terms(100, 50));
    let SelfGrantRefusal::KeyCooldown { until } = refused.err().unwrap() else {
        panic!("cooldown")
    };
    let now = chrono::Utc::now().timestamp();
    assert!((now + COOLDOWN_SECS - until).abs() <= 5);
    assert_eq!(COOLDOWN_SECS, 3 * 86_400);
    // Just under three days: still refused. Past it: allowed.
    for (age, ok) in [(COOLDOWN_SECS - 60, false), (COOLDOWN_SECS + 1, true)] {
        f.svc.lock().file.owner_keys.as_mut().unwrap().changed_at =
            Some(chrono::Utc::now().timestamp() - age);
        let result =
            f.svc
                .request_self_grant(&f.app.client_id, f.app.epoch, Fixture::terms(100, 50));
        assert_eq!(result.is_ok(), ok, "age {age}");
        if let Ok(view) = result {
            f.svc
                .approve_self_grant(
                    &f.app.client_id,
                    f.app.epoch,
                    &view.operation.op_id,
                    &key_id,
                    &sign(&key, &view.approval_message),
                )
                .unwrap();
        }
    }
}

#[test]
fn a_store_from_before_this_feature_with_keys_starts_in_cooldown() {
    let f = Fixture::new();
    {
        let mut inner = f.svc.lock();
        inner.file.owner_keys = None;
        let path = f.svc.file_path.clone();
        std::fs::write(path, serde_json::to_vec(&inner.file).unwrap()).unwrap();
    }
    let reopened = PairingService::open(f._dir.path(), NODE.into(), true)
        .unwrap()
        .with_owner_approval_key(f.root.verifying_key())
        .with_local_owner_device();
    let refused =
        reopened.request_self_grant(&f.app.client_id, f.app.epoch, Fixture::terms(100, 50));
    assert_eq!(reason(refused), "approval_key_cooldown");
}

#[test]
fn the_ceiling_counts_every_self_grant_of_the_last_day() {
    let f = Fixture::new();
    // One of exactly 2,500 sats is allowed.
    let view = f.request(Fixture::terms(2_500, 50)).unwrap();
    f.approve(&view).unwrap();
    // A second live self grant is refused.
    assert_eq!(
        reason(f.request(Fixture::terms(1, 1))),
        "approval_self_grant_live"
    );
    // A shorter grant that has expired still counts toward the 24-hour total.
    f.age_self_grants(86_400 - 3_600);
    {
        let mut inner = f.svc.lock();
        for grant in &mut inner.file.grants {
            grant.expires_at = chrono::Utc::now().timestamp() - 1;
        }
    }
    assert_eq!(
        reason(f.request(Fixture::terms(1, 1))),
        "approval_over_ceiling"
    );
    // Older than a day: the room comes back.
    f.age_self_grants(3_601);
    let status = f
        .svc
        .self_grant_status(&f.app.client_id, f.app.epoch)
        .unwrap();
    assert_eq!(status.available_msat, 2_500_000, "{status:?}");
    assert!(f.request(Fixture::terms(2_500, 50)).is_ok());
}

#[test]
fn terms_above_the_ceiling_or_the_per_payment_limit_are_refused() {
    let f = Fixture::new();
    assert_eq!(
        reason(f.request(Fixture::terms(2_501, 50))),
        "approval_over_ceiling"
    );
    assert_eq!(
        reason(f.request(Fixture::terms(2_500, 51))),
        "approval_over_ceiling"
    );
    let mut long = Fixture::terms(100, 50);
    long.window_secs = 86_401;
    assert_eq!(reason(f.request(long)), "approval_invalid");
    // Partly used: only the rest of the day's ceiling may be asked for.
    let view = f.request(Fixture::terms(1_000, 50)).unwrap();
    f.approve(&view).unwrap();
    {
        let mut inner = f.svc.lock();
        for grant in &mut inner.file.grants {
            grant.ended = Some(GrantEnd::Expired);
        }
    }
    assert_eq!(
        reason(f.request(Fixture::terms(1_501, 50))),
        "approval_over_ceiling"
    );
    assert!(f.request(Fixture::terms(1_500, 50)).is_ok());
}

#[test]
fn signatures_are_bound_to_one_operation_once_and_to_the_stored_bytes() {
    let f = Fixture::new();
    let first = f.request(Fixture::terms(100, 50)).unwrap();
    let second = f.request(Fixture::terms(200, 50)).unwrap();
    // Same signature on another op.
    let signature = sign(&f.key, &first.approval_message);
    assert_eq!(
        reason(f.approve_with(&second, &signature)),
        "approval_signature"
    );
    // A v1-domain signature over the same terms is not a self approval.
    let v1 = first.approval_message.replacen(
        "bitsov-owner-present-grant-v1",
        "bitsov-owner-approval-v1",
        1,
    );
    assert_eq!(
        reason(f.approve_with(&first, &sign(&f.key, &v1))),
        "approval_signature"
    );
    // Another key (not the box's single owner key).
    let (other, _, _) = p256();
    assert_eq!(
        reason(f.approve_with(&first, &sign(&other, &first.approval_message))),
        "approval_signature"
    );
    f.approve_with(&first, &signature).unwrap();
    // Replay of the used signature.
    {
        let mut inner = f.svc.lock();
        for grant in &mut inner.file.grants {
            grant.ended = Some(GrantEnd::Expired);
        }
    }
    assert_eq!(
        reason(f.approve_with(&first, &signature)),
        "approval_expired"
    );
    // Terms changed in the store after they were shown: the signature fails.
    let changed = f.request(Fixture::terms(300, 50)).unwrap();
    f.svc
        .lock()
        .self_grant_pending
        .get_mut(&changed.operation.op_id)
        .unwrap()
        .operation
        .budget_msat = 299_000;
    assert_eq!(
        reason(f.approve_with(&changed, &sign(&f.key, &changed.approval_message))),
        "approval_signature"
    );
    let inner = f.svc.lock();
    assert!(inner
        .file
        .grants
        .iter()
        .all(|g| g.op_id != changed.operation.op_id && g.op_id != second.operation.op_id));
    // Exactly one self grant was ever written: the first, as signed.
    let ledger: Vec<_> = inner
        .file
        .self_grants
        .iter()
        .map(|r| (r.op_id.clone(), r.budget_msat))
        .collect();
    assert_eq!(ledger, vec![(first.operation.op_id.clone(), 100_000)]);
}

#[test]
fn an_expired_request_or_another_pairings_request_never_grants() {
    let f = Fixture::new();
    let view = f.request(Fixture::terms(100, 50)).unwrap();
    f.svc
        .lock()
        .self_grant_pending
        .get_mut(&view.operation.op_id)
        .unwrap()
        .operation
        .expires_at = chrono::Utc::now().timestamp();
    assert_eq!(reason(f.approve(&view)), "approval_expired");
    let view = f.request(Fixture::terms(100, 50)).unwrap();
    // A pairing epoch change between request and approve.
    f.svc
        .lock()
        .file
        .clients
        .iter_mut()
        .find(|c| c.client_id == f.app.client_id)
        .unwrap()
        .epoch += 1;
    assert!(f.approve(&view).is_err());
    assert!(f.grant().is_none());
}

#[test]
fn a_tampered_receipt_is_not_honoured() {
    let f = Fixture::new();
    let view = f.request(Fixture::terms(100, 50)).unwrap();
    f.approve(&view).unwrap();
    assert!(f.honoured());
    for change in 0..3 {
        let mut grant = f.grant().unwrap();
        match change {
            0 => grant.budget.as_mut().unwrap().budget_msat = 2_000_000,
            1 => grant.budget.as_mut().unwrap().per_call_max_msat = 60_000,
            _ => grant.expires_at += 60,
        }
        assert!(!f.svc.permits_spend_grant(&grant), "change {change}");
    }
}

#[test]
fn messages_under_a_self_grant_keep_the_six_sat_cap() {
    let f = Fixture::new();
    let view = f.request(Fixture::terms(2_500, 50)).unwrap();
    f.approve(&view).unwrap();
    let grant = f.svc.grant_view_for(&f.app.client_id).unwrap();
    let grant = serde_json::to_value(grant).unwrap();
    assert_eq!(grant["per_call_max_msat"], 50_000);
    assert_eq!(grant["message_per_payment_max_msat"], 6_000);
    assert_eq!(grant["call_per_payment_max_msat"], 50_000);
}

#[test]
fn the_record_cap_never_forgets_a_grant_still_inside_the_ceiling_window() {
    let f = Fixture::new();
    let end_live = |f: &Fixture| {
        let mut inner = f.svc.lock();
        for grant in &mut inner.file.grants {
            grant.ended = Some(GrantEnd::Expired);
        }
    };
    // One near-full grant, then many tiny ones the same day.
    let big = f
        .request(SelfGrantTerms {
            budget_msat: 2_499_000,
            per_call_max_msat: 50_000,
            window_secs: 60,
        })
        .unwrap();
    f.approve(&big).unwrap();
    end_live(&f);
    let mut refused = None;
    for i in 0..300 {
        let tiny = SelfGrantTerms {
            budget_msat: 1,
            per_call_max_msat: 1,
            window_secs: 60,
        };
        match f.request(tiny).and_then(|view| f.approve(&view)) {
            Ok(_) => end_live(&f),
            Err(e) => {
                refused = Some((i, e.code()));
                break;
            }
        }
    }
    // Tiny grants stop at the record cap; they never push the big one out.
    let (_, code) = refused.expect("the cap refuses before evicting");
    assert_eq!(code, "approval_rate_limited");
    let inner = f.svc.lock();
    assert!(inner
        .file
        .self_grants
        .iter()
        .any(|r| r.op_id == big.operation.op_id));
    drop(inner);
    let status = f
        .svc
        .self_grant_status(&f.app.client_id, f.app.epoch)
        .unwrap();
    assert!(status.used_msat >= 2_499_000, "{status:?}");
    // No second near-full budget the same day.
    assert!(f.request(Fixture::terms(2_000, 50)).is_err());
}

#[test]
fn a_store_holding_self_grants_is_refused_by_a_node_from_before_them() {
    let f = Fixture::new();
    let view = f.request(Fixture::terms(100, 50)).unwrap();
    f.approve(&view).unwrap();
    let path = f._dir.path().join("pairing/clients.json");
    let mut raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    // A node that does not know self grants reads at most version 8 and
    // refuses anything newer, so it can neither honour the grant as a console
    // grant nor drop the receipt by writing the store back.
    const LAST_WITHOUT_SELF_GRANTS: u64 = 8;
    assert!(
        raw["version"].as_u64().unwrap() > LAST_WITHOUT_SELF_GRANTS,
        "{}",
        raw["version"]
    );
    assert_eq!(raw["version"], serde_json::json!(PAIRING_FILE_VERSION));
    // The same refusal, seen from this node: a store one version ahead.
    raw["version"] = serde_json::json!(PAIRING_FILE_VERSION + 1);
    std::fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
    let refused = PairingService::open(f._dir.path(), NODE.into(), true);
    assert!(matches!(refused, Err(PairingError::Io(ref m)) if m.contains("newer node")));
}
