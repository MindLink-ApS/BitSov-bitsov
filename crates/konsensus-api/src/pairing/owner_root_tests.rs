//! Owner devices as the approval root on a box that restarts by itself, and
//! the weekly budget an owner device approves.
use super::allowance::{NoWindow, ALLOWANCE_GRANTED_BY, WEEKLY_MAX_DAILY_MSAT};
use super::approval::{ApprovalError, ApprovalRequest, ApprovalView};
use super::owner_keys::{self, OwnerKeyHistory, COOLDOWN_SECS};
use super::*;
use crate::spend_budget::SpendBounds;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

const NODE: &str = "node-test";
const WEEK: i64 = 7 * 86_400;

fn root() -> konsensus_core::OwnerApprovalKey {
    konsensus_core::OwnerApprovalKey::from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "",
        &[9; 32],
    )
    .unwrap()
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

struct Fixture {
    dir: tempfile::TempDir,
    svc: PairingService,
    owner: PairedClient,
    requester: PairedClient,
    key: EcdsaKeyPair,
    key_id: String,
}

/// Open the store in `dir` the way a start does: owner console on, the owner
/// verifier loaded, and, with `device_root`, the owner devices as the root.
fn open(dir: &std::path::Path, device_root: bool) -> PairingService {
    open_with(dir, device_root, SpendBounds::default())
}

/// [`open`] with `[spend]` bounds.
fn open_with(dir: &std::path::Path, device_root: bool, bounds: SpendBounds) -> PairingService {
    let svc = PairingService::open_sealed(dir, NODE.into(), true, Some(root().state_seal_key()))
        .unwrap()
        .with_owner_approval_key(root().verifying_key())
        .with_spend_bounds(bounds);
    if device_root {
        svc.with_owner_device_root()
    } else {
        svc
    }
}

impl Fixture {
    /// A box with one owner device (enrolled `enrolled_by`) on one pairing
    /// and a second pairing that asks.
    fn new(device_root: bool, enrolled_by: &str) -> Self {
        Self::with_bounds(device_root, enrolled_by, SpendBounds::default())
    }

    /// [`Self::new`] on a node with `[spend]` bounds.
    fn with_bounds(device_root: bool, enrolled_by: &str, bounds: SpendBounds) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let svc = open_with(dir.path(), device_root, bounds);
        let pairing = |name: &str, seed: u8| {
            svc.create_ticket_remote_pairing(
                name,
                &hex::encode(
                    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
                        .verifying_key()
                        .to_bytes(),
                ),
                &[seed + 1; 32],
            )
            .unwrap()
        };
        let owner = pairing("owner phone", 1);
        let requester = pairing("mac", 3);
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let public = hex::encode(key.public_key().as_ref());
        let key_id = device::key_id_for(key.public_key().as_ref());
        svc.lock().file.device_keys.push(DeviceKey {
            key_id: key_id.clone(),
            client_id: owner.client_id.clone(),
            public_key: public.clone(),
            name: "owner phone".into(),
            registered_at: now(),
            epoch: owner.epoch,
            client_pubkey: owner.client_pubkey.clone(),
            owner_approval: hex::encode(
                root()
                    .sign(
                        device::owner_approval_message(
                            NODE,
                            &owner.client_pubkey,
                            owner.epoch,
                            &public,
                        )
                        .as_bytes(),
                    )
                    .to_bytes(),
            ),
            enrolled_by: enrolled_by.into(),
        });
        Self {
            dir,
            svc,
            owner,
            requester,
            key,
            key_id,
        }
    }

    fn persist(&self) {
        let mut inner = self.svc.lock();
        self.svc.persist(&mut inner.file).unwrap();
    }

    fn ask(&self, request: ApprovalRequest) -> Result<ApprovalView, PairingError> {
        self.svc
            .request_owner_approval(&self.requester.client_id, self.requester.epoch, request)
    }

    fn spend() -> ApprovalRequest {
        ApprovalRequest::SpendGrant {
            budget_msat: 100_000,
            per_call_max_msat: Some(10_000),
            window_secs: 600,
            recipient: None,
        }
    }

    fn sign(&self, op: &ApprovalView) -> String {
        hex::encode(
            self.key
                .sign(
                    &ring::rand::SystemRandom::new(),
                    op.approval_message.as_bytes(),
                )
                .unwrap()
                .as_ref(),
        )
    }

    fn approve(&self, op: &ApprovalView) -> Result<ApprovalView, ApprovalError> {
        self.svc.approve_owner_request(
            &self.owner.client_id,
            self.owner.epoch,
            &op.operation.op_id,
            &self.key_id,
            &self.sign(op),
        )
    }

    /// Set the history in memory, with `pause_left` seconds of the pause
    /// still to run (none: no pause running), counted from now.
    fn set_history(&self, keys: &[&str], pause_left: Option<i64>) {
        self.svc.lock().file.owner_keys = Some(OwnerKeyHistory {
            keys: keys.iter().map(|k| k.to_string()).collect(),
            changed_at: pause_left.map(|_| now()),
            pause_left_secs: pause_left,
            counted_from: Some(std::time::Instant::now()),
            ..Default::default()
        });
    }

    fn revoke_owner_key(&self) {
        let options = console::RevokeOptions {
            root: self.key_id.clone(),
            cascade: false,
            with_pairing: false,
            keep: vec![],
            allow_zero_owner: true,
        };
        let plan = self.svc.console_revoke_devices(&options, None).unwrap();
        self.svc
            .console_revoke_devices(&options, Some(&plan.confirmation))
            .unwrap();
    }

    fn granted(&self) -> bool {
        self.svc.grant_view_for(&self.requester.client_id).is_some()
    }

    fn allowance(&self) -> Option<allowance::StandingAllowance> {
        self.svc.lock().file.allowances.get(&self.requester.client_id).cloned()
    }

    /// The requester asks for a spend window, as the app does when it needs
    /// one. Returns whether a window opened from its allowance.
    fn window(&self, budget_msat: u64) -> bool {
        let terms = GrantTerms::new(budget_msat)
            .per_call(budget_msat.min(10_000))
            .for_secs(3_600);
        let op = self.svc.create_budget_elevation_request(
            &self.requester.client_id,
            vec![Scope::Spend],
            Some(terms),
        );
        op.is_ok_and(|op| {
            self.svc
                .lock()
                .file
                .grants
                .iter()
                .any(|g| g.op_id == op.op_id && g.granted_by == ALLOWANCE_GRANTED_BY)
        })
    }

    fn open_window_at(&self, budget_msat: u64, at: i64) -> Result<String, NoWindow> {
        let mut inner = self.svc.lock();
        let client = inner
            .file
            .clients
            .iter()
            .find(|c| c.client_id == self.requester.client_id)
            .unwrap()
            .clone();
        let terms = GrantTerms::new(budget_msat)
            .per_call(budget_msat.min(10_000))
            .for_secs(3_600);
        self.svc
            .open_allowance_window(&mut inner, &client, &[Scope::Spend], &terms, at)
            .unwrap()
            .map(|op| op.op_id)
    }
}

fn cooldown(result: Result<ApprovalView, ApprovalError>) -> Option<i64> {
    match result {
        Err(ApprovalError::Pairing(PairingError::OwnerKeyCooldown { until })) => Some(until),
        _ => None,
    }
}

fn weekly(weekly_msat: u64) -> ApprovalRequest {
    ApprovalRequest::WeeklyBudget {
        weekly_msat,
        daily_msat: None,
        per_call_max_msat: None,
        days: None,
    }
}

// ---- Owner devices as the approval root -----------------------------------

/// A key enrolled at the console on a box that restarts by itself: whoever
/// holds the stored password could have added it, so it waits three days,
/// and nothing is granted meanwhile.
#[test]
fn a_console_enrolled_key_waits_out_the_cooldown_on_a_device_root_start() {
    let f = Fixture::new(true, "console");
    let op = f.ask(Fixture::spend()).unwrap();
    let until = cooldown(f.approve(&op)).expect("refused for the cooldown");
    assert!((until - (now() + COOLDOWN_SECS)).abs() <= 5, "until {until}");
    assert!(!f.granted());
    assert_eq!(f.svc.owner_key_cooldown_until(), Some(until));
}

/// The key enrolled together with a new identity, on the box's computer or
/// over the box tunnel, is the starting point and approves at once.
#[test]
fn the_setup_key_approves_at_once() {
    for setup in ["local_first_run", "remote_first_run"] {
        let f = Fixture::new(true, setup);
        let op = f.ask(Fixture::spend()).unwrap();
        f.approve(&op).unwrap_or_else(|e| panic!("{setup}: {e}"));
        assert!(f.granted(), "{setup}");
        assert_eq!(f.svc.owner_key_cooldown_until(), None);
        // Written down as the starting point, not as a change.
        f.persist();
        let history = f.svc.lock().file.owner_keys.clone().unwrap();
        assert_eq!(history.changed_at, None, "{setup}");
    }
}

#[test]
fn approvals_resume_exactly_when_the_cooldown_ends() {
    let f = Fixture::new(true, "console");
    let key = f.key_id.clone();
    f.set_history(&[&key], Some(60));
    let op = f.ask(Fixture::spend()).unwrap();
    assert!(cooldown(f.approve(&op)).is_some());
    f.set_history(&[&key], None);
    let op = f.ask(Fixture::spend()).unwrap();
    f.approve(&op).unwrap();
    assert!(f.granted());
}

/// Removing an owner key is a change too: a swap (remove one, add another)
/// must not dodge the cooldown.
#[test]
fn removing_an_owner_key_starts_the_cooldown() {
    let f = Fixture::new(true, "local_first_run");
    let key = f.key_id.clone();
    f.set_history(&[&key, "a-removed-key"], None);
    let op = f.ask(Fixture::spend()).unwrap();
    assert!(cooldown(f.approve(&op)).is_some());
    // The write records it, at that time.
    f.persist();
    let history = f.svc.lock().file.owner_keys.clone().unwrap();
    assert_eq!(history.keys.len(), 1);
    assert!(history.changed_at.is_some_and(|at| (at - now()).abs() <= 5));
}

/// The pause counts the node's running time: a clock moved forward past
/// its end, or back before it began, neither ends nor shortens it.
#[test]
fn a_clock_moved_forward_or_back_does_not_end_the_cooldown() {
    let f = Fixture::new(true, "console");
    f.persist();
    let inner = f.svc.lock();
    let left = |at: i64| owner_keys::cooldown_until(&inner.file, at).map(|until| until - at);
    let here = left(now()).expect("a change pause is running");
    assert!(here > COOLDOWN_SECS - 60, "{here}");
    for moved in [COOLDOWN_SECS + 86_400, 30 * 86_400, -COOLDOWN_SECS, -30 * 86_400] {
        let there = left(now() + moved).expect("still running after the clock moved");
        assert!((there - here).abs() <= 5, "moved {moved}: {there} vs {here}");
    }
}

/// What is left of the pause is counted down by running time, and a restart
/// picks up from what was written, not from a fresh pause.
#[test]
fn the_cooldown_counts_running_time_across_a_restart() {
    let f = Fixture::new(true, "console");
    f.persist();
    {
        let mut inner = f.svc.lock();
        let history = inner.file.owner_keys.as_mut().unwrap();
        history.pause_left_secs = Some(100);
        history.counted_from = std::time::Instant::now().checked_sub(std::time::Duration::from_secs(40));
    }
    f.persist();
    let written = f.svc.lock().file.owner_keys.clone().unwrap();
    assert!(written.pause_left_secs.is_some_and(|left| (55..=60).contains(&left)), "{written:?}");
    let Fixture { dir, svc, owner, requester, key, key_id } = f;
    drop(svc);
    let f = Fixture { svc: open(dir.path(), true), dir, owner, requester, key, key_id };
    let until = f.svc.owner_key_cooldown_until().expect("still running");
    assert!((until - now() - 60).abs() <= 5, "{until}");
    // Once the rest has run, approvals resume.
    f.svc.lock().file.owner_keys.as_mut().unwrap().counted_from =
        std::time::Instant::now().checked_sub(std::time::Duration::from_secs(61));
    let op = f.ask(Fixture::spend()).unwrap();
    f.approve(&op).unwrap();
    assert!(f.granted());
}

/// An edit to the store on disk.
type StoreEdit = fn(&mut serde_json::Value);

/// Reopen `f`'s store after `edit` changed it on disk, as someone holding the
/// disk could while the node is stopped.
fn edited(f: Fixture, device_root: bool, edit: impl FnOnce(&mut serde_json::Value)) -> Fixture {
    f.persist();
    let path = f.svc.file_path.clone();
    let mut raw: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    edit(&mut raw);
    std::fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
    let Fixture { dir, svc, owner, requester, key, key_id } = f;
    drop(svc);
    Fixture { svc: open(dir.path(), device_root), dir, owner, requester, key, key_id }
}

/// Taking the pause out of the store on disk does not end it: the record no
/// longer carries the node's seal, and the start pauses in full again.
#[test]
fn a_pause_edited_out_of_the_store_runs_in_full_again() {
    let edits: [(&str, StoreEdit); 3] = [
        ("cleared", |raw| {
            let h = &mut raw["owner_keys"];
            h["changed_at"] = serde_json::Value::Null;
            h.as_object_mut().unwrap().remove("pause_left_secs");
        }),
        ("almost over", |raw| raw["owner_keys"]["pause_left_secs"] = 1.into()),
        ("seal dropped", |raw| {
            raw["owner_keys"].as_object_mut().unwrap().remove("seal");
            raw["owner_keys"].as_object_mut().unwrap().remove("pause_left_secs");
        }),
    ];
    for (name, edit) in edits {
        let f = edited(Fixture::new(true, "console"), true, edit);
        let op = f.ask(Fixture::spend()).unwrap();
        let until = cooldown(f.approve(&op)).unwrap_or_else(|| panic!("{name}: approved"));
        assert!((until - now() - COOLDOWN_SECS).abs() <= 5, "{name}: {until}");
        assert!(!f.granted(), "{name}");
        // Not an upgrade pause: the console cannot confirm it away.
        let review = f.svc.console_confirm_owner_devices(None).unwrap();
        assert!(!review.upgrade_pause, "{name}");
    }
}

/// Relabelling a console-enrolled key as the setup key, with the history
/// rewritten to "no key before", does not make it the starting point.
#[test]
fn a_key_relabelled_as_the_setup_key_on_disk_still_waits() {
    let f = edited(Fixture::new(true, "console"), true, |raw| {
        raw["device_keys"][0]["enrolled_by"] = "local_first_run".into();
        raw["owner_keys"] = serde_json::json!({"keys": [], "changed_at": null});
    });
    let op = f.ask(Fixture::spend()).unwrap();
    assert!(cooldown(f.approve(&op)).is_some());
    assert!(!f.granted());
}

/// The seal alone is not enough to read the record: a start without the
/// seal key cannot check it, so on an owner-device-root start it pauses.
#[test]
fn a_device_root_start_without_the_seal_key_pauses() {
    let f = Fixture::new(true, "local_first_run");
    f.persist();
    let Fixture { dir, svc, .. } = f;
    drop(svc);
    let svc = PairingService::open(dir.path(), NODE.into(), true)
        .unwrap()
        .with_owner_approval_key(root().verifying_key())
        .with_owner_device_root();
    assert!(svc.owner_key_cooldown_until().is_some());
}

/// A store written before the history existed holds keys whose history is
/// unknown: the upgraded box starts with a cooldown, even for a setup key.
#[test]
fn an_upgraded_store_starts_in_a_cooldown() {
    let f = Fixture::new(true, "local_first_run");
    f.persist();
    let path = f.dir.path().join("pairing").join("clients.json");
    let path = if path.exists() { path } else { f.dir.path().join("clients.json") };
    let mut raw: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(raw.get("owner_keys").is_some());
    raw.as_object_mut().unwrap().remove("owner_keys");
    raw["version"] = 8.into();
    std::fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
    let Fixture { dir, svc, owner, requester, key, key_id } = f;
    drop(svc);
    let f = Fixture { svc: open(dir.path(), true), dir, owner, requester, key, key_id };
    let op = f.ask(Fixture::spend()).unwrap();
    assert!(cooldown(f.approve(&op)).is_some());
    // The start wrote the history down, so a restart does not renew it.
    let raw: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(raw["version"], PAIRING_FILE_VERSION);
    assert!(raw["owner_keys"]["changed_at"].as_i64().is_some());
}

/// A one-Mac box set up before the key history existed cannot confirm its key
/// at a console. Its first start with this build writes the history down, once:
/// it waits three days in all, over any number of restarts, and then pays. A
/// key changed after that waits again.
#[test]
fn a_box_from_before_the_history_waits_once_then_pays() {
    fn start(f: Fixture) -> Fixture {
        let Fixture { dir, svc, owner, requester, key, key_id } = f;
        drop(svc);
        let svc = open(dir.path(), false).with_local_owner_device();
        Fixture { dir, svc, owner, requester, key, key_id }
    }
    /// The node ran for `secs`, as a checkpoint writes it down.
    fn ran(f: &Fixture, secs: i64) {
        let mut inner = f.svc.lock();
        let history = inner.file.owner_keys.as_mut().unwrap();
        *history.pause_left_secs.as_mut().unwrap() -= secs;
        f.svc.persist(&mut inner.file).unwrap();
    }
    let ask = |f: &Fixture| {
        f.svc.request_payment_approval(
            &f.owner.client_id,
            f.owner.epoch,
            ApprovalRequest::PayInvoice { invoice: "an invoice".into(), max_fee_msat: None },
            super::approved_payment::PaymentTerms {
                payment_hash: "ab".repeat(32),
                payee: "02".repeat(33),
                amount_msat: 1_000,
                max_fee_msat: 0,
                max_total_msat: 1_000,
                invoice_expires_at: now() + 600,
            },
        )
    };
    let waits = |f: &Fixture| match ask(f) {
        Err(PairingError::OwnerKeyCooldown { until }) => Some(until - now()),
        Err(other) => panic!("{other:?}"),
        Ok(_) => None,
    };
    let f = Fixture::new(false, "local_first_run");
    for client in &mut f.svc.lock().file.clients {
        client.remote_transport_pubkey = None;
    }
    let f = start(upgraded(f, false));
    assert!(waits(&f).is_some_and(|left| left > COOLDOWN_SECS - 60));
    ran(&f, 2 * 86_400);
    let f = start(f);
    assert!(waits(&f).is_some_and(|left| (86_400 - 60..=86_400).contains(&left)), "not counted anew");
    ran(&f, 86_400 - 120);
    let f = start(f);
    assert!(waits(&f).is_some_and(|left| left <= 120), "two minutes left");
    ran(&f, 180);
    let f = start(f);
    assert_eq!(waits(&f), None, "three days and one minute");
    let f = start(f);
    assert_eq!(waits(&f), None);

    // Another key today.
    {
        let mut inner = f.svc.lock();
        inner.file.device_keys[0].key_id = "another".into();
        f.svc.persist(&mut inner.file).unwrap();
    }
    assert!(waits(&f).is_some_and(|left| left > COOLDOWN_SECS - 60));
    assert!(waits(&start(f)).is_some_and(|left| left > COOLDOWN_SECS - 60));
}

/// Starts with the password typed, or with local owner authority, are
/// unchanged: no cooldown.
#[test]
fn other_starts_have_no_cooldown() {
    let f = Fixture::new(false, "console");
    assert_eq!(f.svc.owner_key_cooldown_until(), None);
    // Self-approved weekly budgets still wait it out there.
    assert!(f.svc.self_approval_cooldown_until().is_some());
    let op = f.ask(Fixture::spend()).unwrap();
    f.approve(&op).unwrap();
    assert!(f.granted());
}

/// Relation envelopes are device approvals too.
#[test]
fn a_relation_intent_waits_out_the_cooldown() {
    let f = Fixture::new(true, "console");
    let intent = RelationIntent {
        device_key_id: f.key_id.clone(),
        peer: "ab".repeat(32),
        level: 1,
        budget_msat: 10_000,
        per_act_max_msat: 1_000,
        window_secs: 600,
        issued_at: now(),
        nonce: "cd".repeat(16),
    };
    let message = device::intent_message(NODE, &f.owner.client_id, f.owner.epoch, &intent);
    let signature = hex::encode(
        f.key
            .sign(&ring::rand::SystemRandom::new(), message.as_bytes())
            .unwrap()
            .as_ref(),
    );
    let result = f
        .svc
        .apply_relation_intent(&f.owner.client_id, f.owner.epoch, &intent, &signature);
    assert!(
        matches!(result, Err(PairingError::OwnerKeyCooldown { .. })),
        "{result:?}"
    );
    // Without the cooldown the same intent opens the envelope.
    let key = f.key_id.clone();
    f.set_history(&[&key], None);
    f.svc
        .apply_relation_intent(&f.owner.client_id, f.owner.epoch, &intent, &signature)
        .unwrap();
}

#[test]
fn the_history_marks_setup_and_later_changes() {
    let mut file = PairingFile::default();
    assert!(owner_keys::note_owner_keys(&mut file, 100, true));
    assert_eq!(file.owner_keys.clone().unwrap().changed_at, None);
    let key = |id: &str, by: &str| DeviceKey {
        key_id: id.into(),
        client_id: "c".into(),
        public_key: String::new(),
        name: String::new(),
        registered_at: 0,
        epoch: 0,
        client_pubkey: String::new(),
        owner_approval: String::new(),
        enrolled_by: by.into(),
    };
    let mut before_setup = file.clone();
    file.device_keys.push(key("a", "remote_first_run"));
    assert!(owner_keys::note_owner_keys(&mut file, 200, true));
    assert_eq!(file.owner_keys.clone().unwrap().changed_at, None, "setup");
    assert_eq!(owner_keys::cooldown_until(&file, 200), None, "setup");
    assert!(!owner_keys::note_owner_keys(&mut file, 300, true), "no change");
    file.device_keys.push(key("b", "console"));
    assert!(owner_keys::note_owner_keys(&mut file, 400, true));
    let history = file.owner_keys.clone().unwrap();
    assert_eq!(history.changed_at, Some(400));
    assert_eq!(history.pause_left_secs, Some(COOLDOWN_SECS));
    assert_eq!(owner_keys::cooldown_until(&file, 500), Some(500 + COOLDOWN_SECS));
    // A first key from the console is not the setup key.
    let mut file = PairingFile::default();
    owner_keys::note_owner_keys(&mut file, 100, true);
    file.device_keys.push(key("a", "console"));
    owner_keys::note_owner_keys(&mut file, 200, true);
    assert_eq!(file.owner_keys.unwrap().changed_at, Some(200));
    // Read from disk, even a setup-labelled key that the history does not
    // know is a change: only the node's own write marks the setup key.
    before_setup.device_keys.push(key("a", "local_first_run"));
    assert!(owner_keys::note_owner_keys(&mut before_setup, 200, false));
    assert_eq!(before_setup.owner_keys.unwrap().pause_left_secs, Some(COOLDOWN_SECS));
}

// ---- Weekly budget ----------------------------------------------------------

#[test]
fn a_weekly_request_shows_and_signs_every_number_the_node_enforces() {
    let f = Fixture::new(false, "console");
    let op = f.ask(weekly(10_000_000)).unwrap();
    assert_eq!(
        op.operation.request,
        ApprovalRequest::WeeklyBudget {
            weekly_msat: 10_000_000,
            daily_msat: Some(WEEKLY_MAX_DAILY_MSAT),
            per_call_max_msat: Some(700_000),
            days: Some(7),
        }
    );
    let message = &op.approval_message;
    for line in [
        "\nkind:weekly_budget\n",
        "\nrecipient:-\n",
        "\nmax_total_msat:10000000\n",
        "\nbudget_msat:10000000\n",
        "\nper_call_max_msat:700000\n",
        "\nwindow_secs:604800\n",
    ] {
        assert!(message.contains(line), "{line:?} in {message}");
    }
    assert!(message.ends_with("\ndaily_msat:2500000"), "{message}");
    assert!(!message.ends_with('\n'));
}

#[test]
fn a_weekly_request_outside_the_bounds_is_refused() {
    let f = Fixture::new(false, "console");
    let bad = |weekly_msat, daily_msat, per_call_max_msat, days| {
        f.ask(ApprovalRequest::WeeklyBudget {
            weekly_msat,
            daily_msat,
            per_call_max_msat,
            days,
        })
    };
    for (case, result) in [
        ("zero days", bad(1_000_000, None, None, Some(0))),
        ("eight days", bad(1_000_000, None, None, Some(8))),
        ("daily above the ceiling", bad(5_000_000, Some(2_500_001), None, None)),
        ("weekly below daily", bad(1_000_000, Some(2_000_000), None, None)),
        ("weekly above days times daily", bad(5_000_001, Some(1_000_000), None, Some(5))),
        ("per call above daily", bad(2_000_000, Some(1_000_000), Some(1_000_001), None)),
        ("zero per call", bad(2_000_000, Some(1_000_000), Some(0), None)),
        ("zero", bad(0, None, None, None)),
    ] {
        assert!(matches!(result, Err(PairingError::Malformed(_))), "{case}: {result:?}");
    }
    assert!(bad(1_000_000, None, None, Some(1)).is_ok());
}

/// Approved once by another owner device: the node then opens the app's
/// windows by itself, without the console's allowance switch, and they pay
/// messages and calls only.
#[test]
fn an_approved_weekly_budget_opens_the_apps_windows() {
    let f = Fixture::new(false, "console");
    assert!(!f.svc.standing_allowance_enabled());
    assert!(!f.window(1_000_000), "nothing before the approval");
    let op = f.ask(weekly(10_000_000)).unwrap();
    f.approve(&op).unwrap();
    let allowance = f.allowance().expect("set");
    assert_eq!(allowance.set_by, format!("device:{}", f.key_id));
    assert_eq!(allowance.weekly_msat, Some(10_000_000));
    assert_eq!(allowance.terms.daily_msat, 2_500_000);
    assert!((allowance.terms.until - (now() + WEEK)).abs() <= 5);
    assert!(f.window(1_000_000));
    assert!(f.granted());
    let view = f.svc.allowance_view(&f.requester.client_id).unwrap();
    assert_eq!(view.weekly_msat, Some(10_000_000));
    assert_eq!(view.weekly_remaining_msat, Some(9_000_000));
    assert_eq!(view.set_by, format!("device:{}", f.key_id));
    let inner = f.svc.lock();
    let grant = inner
        .file
        .grants
        .iter()
        .find(|g| g.client_id == f.requester.client_id && g.budget.is_some())
        .unwrap();
    assert!(grant.is_messaging(), "never an invoice or a keysend");
    assert!(grant.expires_at - grant.granted_at <= MAX_SPEND_GRANT_TTL_SECS);
}

#[test]
fn a_device_cannot_approve_its_own_weekly_budget() {
    let f = Fixture::new(false, "console");
    let op = f
        .svc
        .request_owner_approval(&f.owner.client_id, f.owner.epoch, weekly(10_000_000))
        .unwrap();
    assert!(f.approve(&op).is_err());
    assert!(f.svc.lock().file.allowances.is_empty());
}

/// The weekly total binds across days, after the daily cap has room again.
#[test]
fn the_weekly_total_binds_when_the_daily_cap_has_room() {
    let f = Fixture::new(false, "console");
    let op = f
        .ask(ApprovalRequest::WeeklyBudget {
            weekly_msat: 3_000_000,
            daily_msat: Some(2_500_000),
            per_call_max_msat: Some(10_000),
            days: None,
        })
        .unwrap();
    f.approve(&op).unwrap();
    let set_at = f.allowance().unwrap().set_at;
    // A window opened under this budget used 2,400 sats and ended long ago.
    f.svc
        .lock()
        .file
        .allowances
        .get_mut(&f.requester.client_id)
        .unwrap()
        .windows
        .push(allowance::AllowanceWindow {
            op_id: "used".into(),
            opened_at: set_at,
            committed_msat: 2_400_000,
            ended_at: Some(set_at + 60),
            weekly: true,
        });
    let day_three = set_at + 3 * 86_400;
    assert_eq!(
        f.open_window_at(1_000_000, day_three),
        Err(NoWindow::OverWeeklyCap { remaining_msat: 600_000 })
    );
    assert!(f.open_window_at(600_000, day_three).is_ok());
    // Kept apart from older windows, so the total cannot be forgotten.
    let mut book = f.allowance().unwrap();
    book.forget_old_windows(day_three + 86_400 * 2);
    assert!(book.windows.iter().any(|w| w.op_id == "used"));
    assert_eq!(book.weekly_room(&Default::default()), Some(0));
}

#[test]
fn the_weekly_budget_ends_after_its_days() {
    let f = Fixture::new(false, "console");
    let op = f
        .ask(ApprovalRequest::WeeklyBudget {
            weekly_msat: 2_000_000,
            daily_msat: Some(1_000_000),
            per_call_max_msat: None,
            days: Some(2),
        })
        .unwrap();
    f.approve(&op).unwrap();
    let until = f.allowance().unwrap().terms.until;
    assert_eq!(f.open_window_at(1_000, until), Err(NoWindow::Ended));
}

/// Revoking the approving device ends what it approved: the budget, and the
/// window open under it.
#[test]
fn revoking_the_approving_key_ends_the_weekly_budget() {
    let f = Fixture::new(false, "console");
    let op = f.ask(weekly(10_000_000)).unwrap();
    f.approve(&op).unwrap();
    assert!(f.window(1_000_000));
    f.revoke_owner_key();
    assert!(f.allowance().is_none());
    assert!(!f.granted());
    assert!(!f.window(1_000_000));
}

#[test]
fn revoking_the_apps_grants_ends_the_weekly_budget() {
    let f = Fixture::new(false, "console");
    let op = f.ask(weekly(10_000_000)).unwrap();
    f.approve(&op).unwrap();
    assert!(f.window(1_000_000));
    f.svc.revoke_grants(Some(&f.requester.client_id)).unwrap();
    assert!(f.allowance().is_none());
    assert!(!f.granted());
    assert!(!f.window(1_000_000));
}

/// Terms changed on disk after the approval authorize nothing.
#[test]
fn changed_weekly_terms_open_no_window() {
    let f = Fixture::new(false, "console");
    let op = f.ask(weekly(10_000_000)).unwrap();
    f.approve(&op).unwrap();
    for change in 0..4 {
        let mut inner = f.svc.lock();
        let saved = inner.file.allowances[&f.requester.client_id].clone();
        let a = inner.file.allowances.get_mut(&f.requester.client_id).unwrap();
        match change {
            0 => a.terms.daily_msat += 1,
            1 => a.weekly_msat = Some(20_000_000),
            2 => a.terms.until += 86_400,
            _ => a.terms.per_call_max_msat += 1,
        }
        drop(inner);
        assert!(!f.window(1_000_000), "change {change}");
        f.svc
            .lock()
            .file
            .allowances
            .insert(f.requester.client_id.clone(), saved);
    }
    assert!(f.window(1_000_000));
    // A window widened on disk is not honoured either.
    f.svc
        .lock()
        .file
        .grants
        .iter_mut()
        .filter(|g| g.client_id == f.requester.client_id && g.budget.is_some())
        .for_each(|g| g.budget.as_mut().unwrap().budget_msat = 2_500_001);
    assert!(!f.granted());
}

/// The weekly budget follows device authority: a start without the owner
/// verifier honours neither it nor its windows.
#[test]
fn a_start_without_device_authority_honours_no_weekly_budget() {
    let f = Fixture::new(false, "console");
    let op = f.ask(weekly(10_000_000)).unwrap();
    f.approve(&op).unwrap();
    assert!(f.window(1_000_000));
    f.persist();
    let Fixture { dir, svc, owner, requester, key, key_id } = f;
    drop(svc);
    let svc = PairingService::open(dir.path(), NODE.into(), true)
        .unwrap()
        .with_device_authority_disabled(device::SEED_PASSWORD_NOT_TYPED);
    let f = Fixture { svc, dir, owner, requester, key, key_id };
    assert!(!f.granted());
    assert!(!f.window(1_000_000));
}

/// On a device-root start, an owner key change also stops new windows from
/// opening under a weekly budget until the cooldown ends.
#[test]
fn a_key_change_pauses_the_weekly_budget_on_a_device_root_start() {
    let f = Fixture::new(true, "local_first_run");
    let op = f.ask(weekly(10_000_000)).unwrap();
    f.approve(&op).unwrap();
    let key = f.key_id.clone();
    f.set_history(&[&key, "added-later"], None);
    assert!(!f.window(1_000_000));
    f.set_history(&[&key], None);
    assert!(f.window(1_000_000));
}

/// Device approvals during a cooldown cover the weekly budget too.
#[test]
fn a_weekly_budget_waits_out_the_cooldown() {
    let f = Fixture::new(true, "console");
    let op = f.ask(weekly(10_000_000)).unwrap();
    assert!(cooldown(f.approve(&op)).is_some());
    assert!(f.allowance().is_none());
}

// ---- Confirming the owner devices after an upgrade --------------------------

/// Reopen `f`'s store as written before the key history existed.
fn upgraded(f: Fixture, device_root: bool) -> Fixture {
    f.persist();
    let path = f.svc.file_path.clone();
    let mut raw: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    raw.as_object_mut().unwrap().remove("owner_keys");
    raw["version"] = 8.into();
    std::fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
    let Fixture { dir, svc, owner, requester, key, key_id } = f;
    drop(svc);
    Fixture { svc: open(dir.path(), device_root), dir, owner, requester, key, key_id }
}

#[test]
fn confirming_the_listed_owner_devices_ends_the_upgrade_pause() {
    let mut f = upgraded(Fixture::new(true, "console"), true);
    let audit = f.dir.path().join("audit.jsonl");
    f.svc = f.svc.with_enrollment_audit(std::sync::Arc::new(
        crate::audit::AuditLog::open(&audit).unwrap(),
    ));
    let review = f.svc.console_confirm_owner_devices(None).unwrap();
    assert!(review.upgrade_pause && !review.confirmed);
    assert!(review.cooldown_until.is_some());
    assert_eq!(review.keys.len(), 1);
    assert_eq!(review.keys[0].key_id, f.key_id);
    // Listing changes nothing.
    let op = f.ask(Fixture::spend()).unwrap();
    assert!(cooldown(f.approve(&op)).is_some());
    let done = f.svc.console_confirm_owner_devices(Some(&review.confirmation)).unwrap();
    assert!(done.confirmed && !done.upgrade_pause);
    assert_eq!(done.cooldown_until, None);
    let op = f.ask(Fixture::spend()).unwrap();
    f.approve(&op).unwrap();
    assert!(f.granted());
    // Durable, and audited without secrets.
    let Fixture { dir, svc, .. } = f;
    drop(svc);
    assert_eq!(open(dir.path(), true).owner_key_cooldown_until(), None);
    let log = std::fs::read_to_string(&audit).unwrap();
    assert!(log.contains("pair.owner_devices_confirmed"), "{log}");
}

/// A pause from an owner device added or removed after the upgrade cannot be
/// confirmed away: that is the case the pause exists for.
#[test]
fn a_key_change_pause_cannot_be_confirmed_away() {
    // Enrolled at the console on a store that tracks history: a change.
    let f = Fixture::new(true, "console");
    f.persist();
    let review = f.svc.console_confirm_owner_devices(None).unwrap();
    assert!(!review.upgrade_pause);
    assert!(review.cooldown_until.is_some());
    assert!(matches!(
        f.svc.console_confirm_owner_devices(Some(&review.confirmation)),
        Err(PairingError::NotGrantable(_))
    ));
    assert!(f.svc.owner_key_cooldown_until().is_some());
    // An upgrade pause followed by a key change is a key-change pause.
    let f = upgraded(Fixture::new(true, "console"), true);
    f.svc.lock().file.device_keys[0].key_id = "replaced".into();
    f.persist();
    let review = f.svc.console_confirm_owner_devices(None).unwrap();
    assert!(!review.upgrade_pause);
    assert!(f.svc.console_confirm_owner_devices(Some(&review.confirmation)).is_err());
}

#[test]
fn a_confirmation_binds_the_list_it_showed() {
    let f = upgraded(Fixture::new(true, "console"), true);
    let review = f.svc.console_confirm_owner_devices(None).unwrap();
    assert!(matches!(
        f.svc.console_confirm_owner_devices(Some("0000000000000000")),
        Err(PairingError::NotGrantable(_))
    ));
    assert!(f.svc.owner_key_cooldown_until().is_some());
    assert!(f.svc.console_confirm_owner_devices(Some(&review.confirmation)).is_ok());
}

#[test]
fn only_the_owner_console_confirms() {
    let f = upgraded(Fixture::new(true, "console"), true);
    let Fixture { dir, svc, .. } = f;
    drop(svc);
    let svc = PairingService::open(dir.path(), NODE.into(), false)
        .unwrap()
        .with_owner_approval_key(root().verifying_key())
        .with_owner_device_root();
    assert!(matches!(
        svc.console_confirm_owner_devices(None),
        Err(PairingError::OwnerChannelUnavailable)
    ));
}

// ---- One owner device approves its own weekly budget ------------------------

impl Fixture {
    /// Enroll another owner device key on `client`.
    fn add_owner_key(&self, client: &PairedClient) -> (EcdsaKeyPair, String) {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let public = hex::encode(key.public_key().as_ref());
        let key_id = device::key_id_for(key.public_key().as_ref());
        self.svc.lock().file.device_keys.push(DeviceKey {
            key_id: key_id.clone(),
            client_id: client.client_id.clone(),
            public_key: public.clone(),
            name: "second".into(),
            registered_at: now(),
            epoch: client.epoch,
            client_pubkey: client.client_pubkey.clone(),
            owner_approval: hex::encode(
                root()
                    .sign(
                        device::owner_approval_message(NODE, &client.client_pubkey, client.epoch, &public)
                            .as_bytes(),
                    )
                    .to_bytes(),
            ),
            enrolled_by: "console".into(),
        });
        (key, key_id)
    }

    /// The owner pairing asks for itself.
    fn ask_self(&self, request: ApprovalRequest) -> ApprovalView {
        self.svc
            .request_owner_approval(&self.owner.client_id, self.owner.epoch, request)
            .unwrap()
    }

    fn owner_window(&self, budget_msat: u64) -> bool {
        let terms = GrantTerms::new(budget_msat).per_call(10_000).for_secs(3_600);
        self.svc
            .create_budget_elevation_request(&self.owner.client_id, vec![Scope::Spend], Some(terms))
            .is_ok_and(|op| {
                self.svc
                    .lock()
                    .file
                    .grants
                    .iter()
                    .any(|g| g.op_id == op.op_id && g.granted_by == ALLOWANCE_GRANTED_BY)
            })
    }
}

#[test]
fn the_only_owner_device_approves_its_own_weekly_budget() {
    for device_root in [false, true] {
        let f = Fixture::new(device_root, "local_first_run");
        let op = f.ask_self(weekly(10_000_000));
        assert!(op.operation.self_approval);
        assert!(op.approval_message.ends_with("\ndaily_msat:2500000\nself_approval:true"));
        f.approve(&op).unwrap();
        let allowance = f.svc.lock().file.allowances.get(&f.owner.client_id).cloned().unwrap();
        assert_eq!(allowance.weekly_msat, Some(10_000_000));
        assert_eq!(allowance.terms.daily_msat, 2_500_000);
        assert_eq!(allowance.terms.per_call_max_msat, 700_000);
        assert!(f.owner_window(1_000_000), "device_root={device_root}");
    }
}

/// With two owner devices, approval still needs the other one.
#[test]
fn with_two_owner_devices_a_device_cannot_approve_its_own_weekly_budget() {
    let f = Fixture::new(false, "local_first_run");
    let (other, other_id) = f.add_owner_key(&f.requester);
    f.set_history(&[&f.key_id.clone(), &other_id], None);
    let op = f.ask_self(weekly(10_000_000));
    assert!(!op.operation.self_approval);
    assert!(!op.approval_message.contains("self_approval"));
    assert!(matches!(f.approve(&op), Err(ApprovalError::Pairing(PairingError::BadProof))));
    // The other owner device approves it as before.
    let signature = hex::encode(
        other
            .sign(&ring::rand::SystemRandom::new(), op.approval_message.as_bytes())
            .unwrap()
            .as_ref(),
    );
    f.svc
        .approve_owner_request(&f.requester.client_id, f.requester.epoch, &op.operation.op_id, &other_id, &signature)
        .unwrap();
    assert!(f.owner_window(1_000_000));
}

/// The self approval keeps the self grant's key-change cooldown on every
/// start, not only on boxes whose root is their owner devices.
#[test]
fn a_self_approval_waits_out_a_key_change_on_any_start() {
    let f = Fixture::new(false, "console");
    let op = f.ask_self(weekly(10_000_000));
    assert!(op.operation.self_approval);
    assert!(cooldown(f.approve(&op)).is_some());
    assert!(f.svc.lock().file.allowances.is_empty());
}

/// A self-approved budget holds only while its device is the only one.
#[test]
fn a_self_approved_budget_stops_when_another_owner_device_is_enrolled() {
    let f = Fixture::new(false, "local_first_run");
    let op = f.ask_self(weekly(10_000_000));
    f.approve(&op).unwrap();
    assert!(f.owner_window(1_000_000));
    let (_, other_id) = f.add_owner_key(&f.requester);
    // Even past the cooldown, a second owner device ends it.
    f.set_history(&[&f.key_id.clone(), &other_id], None);
    assert!(!f.owner_window(1_000_000));
}

/// The window a self-approved budget already opened stops paying with the
/// write that enrolls a second owner device, not when it expires.
#[test]
fn a_second_owner_device_ends_the_open_self_approved_window() {
    let f = Fixture::new(false, "local_first_run");
    let op = f.ask_self(weekly(10_000_000));
    f.approve(&op).unwrap();
    assert!(f.owner_window(1_000_000));
    assert!(f.svc.grant_view_for(&f.owner.client_id).is_some());
    let (_, other_id) = f.add_owner_key(&f.requester);
    // Past any cooldown: only the second device decides here.
    f.set_history(&[&f.key_id.clone(), &other_id], None);
    f.persist();
    assert!(f.svc.grant_view_for(&f.owner.client_id).is_none());
    let inner = f.svc.lock();
    assert!(inner.file.grants.iter().filter(|g| g.client_id == f.owner.client_id).all(|g| g.budget.is_none()));
    // The allowance records the window as ended, still counted.
    let book = inner.file.allowances.get(&f.owner.client_id).unwrap();
    assert!(!book.windows.is_empty() && book.windows.iter().all(|w| w.ended_at.is_some()));
}

/// An owner key change ends the open self-approved window too, on a start
/// whose root is not the owner devices.
#[test]
fn an_owner_key_change_ends_the_open_self_approved_window() {
    let f = Fixture::new(false, "local_first_run");
    let op = f.ask_self(weekly(10_000_000));
    f.approve(&op).unwrap();
    assert!(f.owner_window(1_000_000));
    // A key was removed: the write records the change and the cooldown.
    f.set_history(&[&f.key_id.clone(), "a-removed-key"], None);
    f.persist();
    assert!(f.svc.self_approval_cooldown_until().is_some());
    assert_eq!(f.svc.owner_key_cooldown_until(), None);
    assert!(f.svc.grant_view_for(&f.owner.client_id).is_none());
}

/// A window another owner device approved is not touched by either.
#[test]
fn a_second_owner_device_leaves_a_cross_device_window_open() {
    let f = Fixture::new(false, "local_first_run");
    let op = f.ask(weekly(10_000_000)).unwrap();
    assert!(!op.operation.self_approval);
    f.approve(&op).unwrap();
    assert!(f.window(1_000_000));
    let (_, other_id) = f.add_owner_key(&f.owner);
    f.set_history(&[&f.key_id.clone(), &other_id], None);
    f.persist();
    assert!(f.granted());
}

/// Only a weekly budget and a first contact are ever self-approved; a
/// self-marked signature does not carry over to another kind, and a spend
/// grant keeps the different-device rule.
#[test]
fn other_kinds_are_never_self_approved() {
    let f = Fixture::new(false, "local_first_run");
    let op = f.ask_self(Fixture::spend());
    assert!(!op.operation.self_approval);
    assert!(matches!(f.approve(&op), Err(ApprovalError::Pairing(PairingError::BadProof))));
    // A self op signed without the marker line does not verify.
    let op = f.ask_self(weekly(10_000_000));
    let mut unmarked = op.operation.clone();
    unmarked.self_approval = false;
    let signature = hex::encode(
        f.key
            .sign(&ring::rand::SystemRandom::new(), unmarked.message().as_bytes())
            .unwrap()
            .as_ref(),
    );
    assert!(f
        .svc
        .approve_owner_request(&f.owner.client_id, f.owner.epoch, &op.operation.op_id, &f.key_id, &signature)
        .is_err());
    assert!(f.svc.lock().file.allowances.is_empty());
}

/// Re-keying the approving device's pairing (an epoch bump) retires its key
/// at the epoch it approved with, so the weekly budget and its open window
/// end with it, as on revocation.
#[test]
fn re_keying_the_approving_pairing_ends_the_weekly_budget() {
    // The console refuses a plain epoch bump of an owner pairing (it needs the
    // reviewed device revocation); the store can still move to a new epoch
    // by other paths, and either way the budget must not survive it.
    for rotate in [false, true] {
        let f = Fixture::new(false, "console");
        let op = f.ask(weekly(10_000_000)).unwrap();
        f.approve(&op).unwrap();
        assert!(f.window(1_000_000));
        if rotate {
            assert!(f.svc.bump_epoch(&f.owner.client_id).is_err());
            let options = console::RevokeOptions {
                root: f.key_id.clone(),
                cascade: false,
                with_pairing: true,
                keep: vec![],
                allow_zero_owner: true,
            };
            let plan = f.svc.console_revoke_devices(&options, None).unwrap();
            f.svc
                .console_revoke_devices(&options, Some(&plan.confirmation))
                .unwrap();
        } else {
            f.svc
                .lock()
                .file
                .clients
                .iter_mut()
                .find(|c| c.client_id == f.owner.client_id)
                .unwrap()
                .epoch += 1;
            f.persist();
        }
        assert!(f.allowance().is_none(), "rotate={rotate}");
        assert!(!f.granted(), "rotate={rotate}");
        assert!(!f.window(1_000_000), "rotate={rotate}");
    }
}

/// Every window opened under a weekly approval counts against its total,
/// whatever the clock says: a clock set back after the approval must not
/// open windows the total forgets.
#[test]
fn windows_opened_after_a_clock_set_back_still_count_against_the_week() {
    let f = Fixture::new(false, "console");
    let op = f
        .ask(ApprovalRequest::WeeklyBudget {
            weekly_msat: 3_000_000,
            daily_msat: Some(2_500_000),
            per_call_max_msat: Some(10_000),
            days: None,
        })
        .unwrap();
    f.approve(&op).unwrap();
    let set_at = f.allowance().unwrap().set_at;
    // Ten minutes back: the one-hour window is still live in real time.
    assert!(f.open_window_at(10_000, set_at - 600).is_ok());
    let book = f.allowance().unwrap();
    assert_eq!(book.weekly_room(&Default::default()), Some(2_990_000), "{:?}", book.windows);
    // The window it opened pays, up to its budget and no further, and never
    // outlives what it was opened for.
    let grant = f.window_grant();
    assert!(grant.expires_at <= set_at - 600 + 3_600);
    assert!(f.admits(&grant));
    let pay = |amount_msat| {
        f.svc.reserve_spend(
            &f.requester.client_id,
            f.requester.epoch,
            vec![Charge {
                recipient: "aa".repeat(32),
                amount_msat,
            }],
        )
    };
    assert!(pay(5_000).is_ok());
    assert!(pay(5_000).is_ok());
    assert!(matches!(pay(1), Err(BudgetRefusal::Total { remaining_msat: 0 })));
    // And it stays counted once the daily ledger has forgotten it.
    let mut aged = book.clone();
    for w in &mut aged.windows {
        w.ended_at = Some(set_at);
    }
    aged.forget_old_windows(set_at + 5 * 86_400);
    assert_eq!(aged.weekly_room(&Default::default()), Some(2_990_000));
}

/// A request the sole owner device may approve itself shows up in its own
/// pending discovery, and approving it from there works.
#[test]
fn a_self_approval_request_is_discoverable_by_its_device() {
    let f = Fixture::new(false, "local_first_run");
    let op = f.ask_self(weekly(10_000_000));
    assert!(op.operation.self_approval);
    let pending = f
        .svc
        .owner_pending_approvals(&f.owner.client_id, f.owner.epoch, &f.key_id)
        .unwrap();
    let found = pending
        .iter()
        .find(|v| v.operation.op_id == op.operation.op_id)
        .expect("listed for its own device");
    f.approve(found).unwrap();
    // A cross-device request from the same pairing stays hidden from it.
    let spend = f.ask_self(Fixture::spend());
    assert!(f
        .svc
        .owner_pending_approvals(&f.owner.client_id, f.owner.epoch, &f.key_id)
        .unwrap()
        .iter()
        .all(|v| v.operation.op_id != spend.operation.op_id));
}

// ---- The weekly total at every use of a window ------------------------------

impl Fixture {
    /// A weekly budget another owner device approved, with one window open.
    fn weekly_with_window(device_root: bool, weekly_msat: u64) -> Self {
        let f = Fixture::new(device_root, "local_first_run");
        let op = f.ask(weekly(weekly_msat)).unwrap();
        f.approve(&op).unwrap();
        assert!(f.window(1_000_000));
        f
    }

    fn window_grant(&self) -> SpendGrant {
        self.svc
            .lock()
            .file
            .grants
            .iter()
            .find(|g| g.client_id == self.requester.client_id && g.granted_by == ALLOWANCE_GRANTED_BY)
            .cloned()
            .unwrap()
    }

    fn admits(&self, grant: &SpendGrant) -> bool {
        let inner = self.svc.lock();
        self.svc.permits_spend_grant(&inner, grant)
    }
}

/// A copy of a window grant carries the same valid receipt; the gate admits
/// only the grant the ledger stands behind, once.
#[test]
fn a_copied_window_grant_is_refused() {
    let f = Fixture::weekly_with_window(false, 10_000_000);
    let grant = f.window_grant();
    assert!(f.admits(&grant));
    // Under its own id: no window of the ledger stands behind it.
    let mut copy = grant.clone();
    copy.op_id = "0123456789abcdef01234567".into();
    f.svc.lock().file.grants.push(copy.clone());
    assert!(!f.admits(&copy));
    assert!(f.admits(&grant));
    // Under the same id: neither is admitted.
    f.svc.lock().file.grants.retain(|g| g.op_id != copy.op_id);
    f.svc.lock().file.grants.push(grant.clone());
    assert!(!f.admits(&grant));
}

/// The gate adds up every window opened under the approval: a ledger that
/// counts more than the weekly total refuses spend from any of them.
#[test]
fn the_gate_refuses_a_window_once_the_week_adds_up_past_its_total() {
    let f = Fixture::weekly_with_window(false, 3_000_000);
    let grant = f.window_grant();
    assert!(f.admits(&grant));
    f.svc
        .lock()
        .file
        .allowances
        .get_mut(&f.requester.client_id)
        .unwrap()
        .windows
        .push(allowance::AllowanceWindow {
            op_id: "an-earlier-window".into(),
            opened_at: now() - 60,
            committed_msat: 2_500_000,
            ended_at: Some(now() - 30),
            weekly: true,
        });
    assert!(!f.admits(&grant));
    assert!(!f.granted());
}

/// A window whose ledger entry counts less than its grant's budget is not
/// one the node opened: refused.
#[test]
fn the_gate_refuses_a_window_its_ledger_counts_below_its_budget() {
    let f = Fixture::weekly_with_window(false, 10_000_000);
    let grant = f.window_grant();
    for w in &mut f.svc.lock().file.allowances.get_mut(&f.requester.client_id).unwrap().windows {
        w.committed_msat = 0;
    }
    assert!(!f.admits(&grant));
}

/// A ledger reset or edited on disk (windows zeroed, taken out of the week,
/// or removed) does not carry the node's seal: the start drops the budget,
/// so nothing opens or pays on top of what was already spent.
#[test]
fn a_weekly_ledger_edited_on_disk_drops_the_budget() {
    let edits: [(&str, StoreEdit); 4] = [
        ("zeroed", |raw| {
            for (_, a) in raw["allowances"].as_object_mut().unwrap() {
                for w in a["windows"].as_array_mut().unwrap() {
                    w["committed_msat"] = 0.into();
                }
            }
        }),
        ("out of the week", |raw| {
            for (_, a) in raw["allowances"].as_object_mut().unwrap() {
                for w in a["windows"].as_array_mut().unwrap() {
                    w.as_object_mut().unwrap().remove("weekly");
                }
            }
        }),
        ("removed", |raw| {
            for (_, a) in raw["allowances"].as_object_mut().unwrap() {
                a["windows"] = serde_json::json!([]);
            }
        }),
        ("grant copied", |raw| {
            let grants = raw["grants"].as_array_mut().unwrap();
            let mut copy = grants[0].clone();
            copy["op_id"] = "0123456789abcdef01234567".into();
            grants.push(copy);
        }),
    ];
    for (name, edit) in edits {
        let f = Fixture::weekly_with_window(false, 1_500_000);
        let f = edited(f, false, edit);
        assert!(f.allowance().is_none(), "{name}");
        assert!(!f.granted(), "{name}");
        assert!(!f.window(1_000_000), "{name}");
        let inner = f.svc.lock();
        assert!(
            inner.file.grants.iter().all(|g| !f.svc.permits_spend_grant(&inner, g)),
            "{name}"
        );
    }
    // Unedited, the same store reopens with its budget and its window.
    let f = Fixture::weekly_with_window(false, 1_500_000);
    let f = edited(f, false, |_| {});
    assert!(f.allowance().is_some());
    assert!(f.granted());
}

/// On an owner-device-root start, a key change stops a window a weekly
/// budget already opened, not only new ones.
#[test]
fn a_key_change_stops_an_open_weekly_window_on_a_device_root_start() {
    let f = Fixture::weekly_with_window(true, 10_000_000);
    assert!(f.granted());
    let key = f.key_id.clone();
    f.set_history(&[&key, "added-later"], None);
    assert!(!f.granted());
    let grant = f.window_grant();
    assert!(!f.admits(&grant));
    // When the pause is over the window pays again, until it expires.
    f.set_history(&[&key], None);
    assert!(f.granted());
}

fn visible(f: &Fixture, viewer: ListViewer<'_>) -> Vec<String> {
    let mut ids: Vec<String> = f
        .svc
        .clients_visible_to(viewer)
        .into_iter()
        .map(|c| c.client_id)
        .collect();
    ids.sort();
    ids
}

/// A device-key record that does not verify (no owner signature for this
/// pairing) does not make its pairing the owner's.
#[test]
fn a_forged_owner_device_record_does_not_widen_the_device_list() {
    let f = Fixture::new(false, "local_first_run");
    let mut all = vec![f.owner.client_id.clone(), f.requester.client_id.clone()];
    all.sort();
    let mut forged = f.svc.lock().file.device_keys[0].clone();
    forged.client_id = f.requester.client_id.clone();
    forged.epoch = f.requester.epoch;
    f.svc.lock().file.device_keys.push(forged);
    assert_eq!(visible(&f, ListViewer::Pairing(&f.requester.client_id)), vec![f.requester.client_id.clone()]);
    assert_eq!(visible(&f, ListViewer::Pairing(&f.owner.client_id)), all);
    assert_eq!(visible(&f, ListViewer::Owner), all);
}

/// A key retired by its pairing's epoch is no owner device: with no other key
/// the box is one without owner devices, and every pairing sees the list.
#[test]
fn a_retired_owner_device_key_counts_as_none() {
    let f = Fixture::new(false, "local_first_run");
    let mut all = vec![f.owner.client_id.clone(), f.requester.client_id.clone()];
    all.sort();
    assert_eq!(visible(&f, ListViewer::Pairing(&f.requester.client_id)), vec![f.requester.client_id.clone()]);
    f.svc.lock().file.device_keys[0].epoch += 1;
    assert_eq!(visible(&f, ListViewer::Pairing(&f.requester.client_id)), all);
    assert_eq!(visible(&f, ListViewer::Pairing(&f.owner.client_id)), all);
}

/// An unknown caller (a pairing no longer on the box) is shown nothing.
#[test]
fn an_unknown_pairing_sees_no_row() {
    let f = Fixture::new(false, "local_first_run");
    assert!(visible(&f, ListViewer::Pairing("not-a-pairing")).is_empty());
}

/// A loopback token bound to no pairing is no owner: with an owner device on
/// the box it sees no row; without one it keeps the whole list.
#[test]
fn an_unbound_loopback_token_sees_no_row_once_an_owner_device_exists() {
    let f = Fixture::new(false, "local_first_run");
    let mut all = vec![f.owner.client_id.clone(), f.requester.client_id.clone()];
    all.sort();
    assert!(visible(&f, ListViewer::Unbound).is_empty());
    f.svc.lock().file.device_keys.clear();
    assert_eq!(visible(&f, ListViewer::Unbound), all);
}

/// One rule for every owner-only surface: the owner and an owner-key pairing
/// read as the owner; another pairing and an unbound loopback token do not;
/// on a box with no verified owner device key everyone does.
#[test]
fn the_owner_view_is_the_owner_and_owner_key_pairings_only() {
    let f = Fixture::new(false, "local_first_run");
    assert!(f.svc.is_owner_view(ListViewer::Owner));
    assert!(f.svc.is_owner_view(ListViewer::Pairing(&f.owner.client_id)));
    assert!(!f.svc.is_owner_view(ListViewer::Pairing(&f.requester.client_id)));
    assert!(!f.svc.is_owner_view(ListViewer::Unbound));
    assert!(!f.svc.is_owner_view(ListViewer::Pairing("not-a-pairing")));
    // A retired key is none: the no-key fallback.
    f.svc.lock().file.device_keys[0].epoch += 1;
    assert!(f.svc.is_owner_view(ListViewer::Pairing(&f.requester.client_id)));
    assert!(f.svc.is_owner_view(ListViewer::Unbound));
    assert!(f.svc.is_owner_view(ListViewer::Owner));
}

// ---- A write that may have been saved -----------------------------------

/// The approval's write failed after its rename: the grant may be on disk, so
/// it stays. The old code kept the grant but left the signed approval
/// unconsumed, so once that short grant ran out the same signature granted a
/// fresh full budget, past what the owner approved.
#[test]
fn a_spend_approval_that_may_have_been_saved_cannot_be_applied_again() {
    let f = Fixture::new(false, "console");
    let op = f.ask(Fixture::spend()).unwrap();
    PERSIST_FAULT.with(|x| x.set(Some(PersistFault::AfterRename)));
    let first = f.approve(&op);
    assert!(PERSIST_FAULT.with(|x| x.get()).is_none(), "the fault fired, on the approval's write");
    assert!(
        matches!(first, Err(ApprovalError::Pairing(PairingError::MaybeSaved(_)))),
        "{first:?}"
    );
    assert!(f.granted(), "the grant that may be on disk is kept");
    // The short grant runs out.
    for grant in f.svc.lock().file.grants.iter_mut() {
        grant.expires_at = now() - 1;
    }
    assert!(!f.granted());
    let again = f.approve(&op);
    assert!(
        matches!(again, Err(ApprovalError::Pairing(PairingError::BadProof))),
        "the same approval again: {again:?}"
    );
    assert!(!f.granted(), "no fresh budget from the used approval");
}

/// The same for a weekly budget: once the pairing has no live grant, applying
/// the used approval again restarted the weekly total from zero, so windows
/// could spend past the signed weekly limit.
#[test]
fn a_weekly_approval_that_may_have_been_saved_cannot_be_applied_again() {
    let f = Fixture::new(false, "console");
    let op = f.ask(weekly(10_000_000)).unwrap();
    PERSIST_FAULT.with(|x| x.set(Some(PersistFault::AfterRename)));
    let first = f.approve(&op);
    assert!(PERSIST_FAULT.with(|x| x.get()).is_none(), "the fault fired, on the approval's write");
    assert!(
        matches!(first, Err(ApprovalError::Pairing(PairingError::MaybeSaved(_)))),
        "{first:?}"
    );
    assert!(f.allowance().is_some(), "the allowance that may be on disk is kept");
    assert!(f.window(1_000_000), "and it opens windows");
    assert_eq!(f.allowance().unwrap().weekly_room(&Default::default()), Some(9_000_000));
    // That window runs out, so the pairing has no live grant again, as when
    // the approval was asked for: only the used approval stands in the way.
    // (Closing the unspent window gives its commitment back to the week.)
    for grant in f.svc.lock().file.grants.iter_mut() {
        grant.expires_at = now() - 1;
    }
    assert!(!f.granted());
    let kept = f.allowance().unwrap();
    let again = f.approve(&op);
    assert!(
        matches!(again, Err(ApprovalError::Pairing(PairingError::BadProof))),
        "the same approval again: {again:?}"
    );
    assert_eq!(f.allowance().unwrap(), kept, "terms and weekly ledger untouched");
}

/// With the standing-allowance switch off, a weekly budget an owner device
/// approved still opens windows, so the spend view must show it. The old
/// view checked the switch and showed `spend: null`.
#[test]
fn an_approved_weekly_budget_shows_in_the_spend_view_with_the_switch_off() {
    let f = Fixture::new(false, "console");
    assert!(!f.svc.standing_allowance_enabled());
    let row = || f.svc.spend_for_row(ListViewer::Owner, &f.requester.client_id).flatten();
    assert!(row().is_none(), "nothing before the approval");
    let op = f.ask(weekly(10_000_000)).unwrap();
    f.approve(&op).unwrap();
    assert!(f.window(1_000_000), "it authorizes windows with the switch off");
    let room = row().and_then(|v| v.allowance).expect("shown with the switch off");
    assert_eq!(room.room_msat, 10_000_000 - 1_000_000, "the weekly room left");
    assert_eq!(room.ends_at, f.allowance().unwrap().terms.until);
}

// ---- The only owner device approves its own first contact -------------------

const CONTACT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn first_contact(max_total_msat: u64) -> ApprovalRequest {
    ApprovalRequest::FirstContact {
        recipient: CONTACT.into(),
        max_total_msat,
        budget_msat: None,
    }
}

impl Fixture {
    /// The box's only owner device, with the weekly budget it approved itself
    /// and one window open under it: 10 sats per payment.
    fn only_owner_with_window() -> Self {
        let f = Fixture::new(false, "local_first_run");
        let op = f.ask_self(weekly(10_000_000));
        f.approve(&op).unwrap();
        assert!(f.owner_window(1_000_000));
        f
    }

    /// Spend the owner pairing's first-contact authority for `CONTACT`.
    fn take_contact(&self) -> Option<u64> {
        self.svc
            .take_first_contact(&self.owner.client_id, self.owner.epoch, CONTACT)
            .map(|authority| authority.max_total_msat)
    }
}

/// One owner device: writing to a new contact is approved on that device, for
/// that contact, once.
#[test]
fn the_only_owner_device_approves_its_own_first_contact_once() {
    let f = Fixture::only_owner_with_window();
    let op = f.ask_self(first_contact(5_000));
    assert!(op.operation.self_approval);
    assert!(op.approval_message.contains("\nkind:first_contact\n"));
    assert!(op.approval_message.ends_with("\nself_approval:true"));
    // Its own device finds it, as it finds its weekly budget.
    assert!(f
        .svc
        .owner_pending_approvals(&f.owner.client_id, f.owner.epoch, &f.key_id)
        .unwrap()
        .iter()
        .any(|v| v.operation.op_id == op.operation.op_id));
    assert_eq!(f.take_contact(), None, "nothing before the signature");
    assert_eq!(f.approve(&op).unwrap().status, "consumed");
    {
        let inner = f.svc.lock();
        let contact = inner.first_contact.get(&f.owner.client_id).unwrap();
        assert_eq!(contact.grant.recipient, CONTACT);
        assert_eq!(contact.grant.granted_by, Some(format!("device:{}", f.key_id)));
        assert!(contact.grant.expires_at <= now() + 120);
        assert!(contact.owner_approval.is_some(), "the signed receipt is kept");
    }
    // Another contact gets nothing from it, and this one is paid once.
    assert!(f
        .svc
        .take_first_contact(&f.owner.client_id, f.owner.epoch, &"bb".repeat(32))
        .is_none());
    let f = Fixture::only_owner_with_window();
    f.approve(&f.ask_self(first_contact(5_000))).unwrap();
    assert_eq!(f.take_contact(), Some(5_000));
    assert_eq!(f.take_contact(), None);
}

/// The signature approves one operation once. Neither it nor the spent
/// authority comes back.
#[test]
fn a_first_contact_self_approval_cannot_be_replayed() {
    let f = Fixture::only_owner_with_window();
    let op = f.ask_self(first_contact(5_000));
    let signature = f.sign(&op);
    let approve = |op_id: &str, signature: &str| {
        f.svc
            .approve_owner_request(&f.owner.client_id, f.owner.epoch, op_id, &f.key_id, signature)
    };
    approve(&op.operation.op_id, &signature).unwrap();
    assert_eq!(f.take_contact(), Some(5_000));
    // The same signed approval again: refused, and it re-arms nothing.
    assert!(matches!(
        approve(&op.operation.op_id, &signature),
        Err(ApprovalError::Pairing(PairingError::BadProof))
    ));
    assert_eq!(f.take_contact(), None);
    // A new request for the same contact and amount has its own nonce: the
    // old signature does not approve it.
    let next = f.ask_self(first_contact(5_000));
    assert!(next.operation.self_approval);
    assert_ne!(next.approval_message, op.approval_message);
    assert!(approve(&next.operation.op_id, &signature).is_err());
    assert_eq!(f.take_contact(), None);
    assert_eq!(
        f.svc
            .owner_approval_status(&f.owner.client_id, f.owner.epoch, &next.operation.op_id)
            .unwrap()
            .status,
        "pending"
    );
    // Signed without the marker line, it does not verify either.
    let mut unmarked = next.operation.clone();
    unmarked.self_approval = false;
    let forged = hex::encode(
        f.key
            .sign(&ring::rand::SystemRandom::new(), unmarked.message().as_bytes())
            .unwrap()
            .as_ref(),
    );
    assert!(approve(&next.operation.op_id, &forged).is_err());
    assert_eq!(f.take_contact(), None);
}

/// A pairing that does not hold the box's only owner device key never
/// approves its own first contact; the owner device approves it for it, as
/// before.
#[test]
fn a_device_without_the_only_owner_key_cannot_approve_its_own_first_contact() {
    // The control: the owner device itself may.
    let f = Fixture::only_owner_with_window();
    assert!(f.ask_self(first_contact(5_000)).operation.self_approval);

    // A paired device with no owner key, spending under a budget the owner
    // device approved for it.
    let f = Fixture::new(false, "local_first_run");
    f.approve(&f.ask(weekly(10_000_000)).unwrap()).unwrap();
    assert!(f.window(1_000_000));
    let op = f.ask(first_contact(5_000)).unwrap();
    assert!(!op.operation.self_approval);
    assert!(!op.approval_message.contains("self_approval"));
    let take = || f.svc.take_first_contact(&f.requester.client_id, f.requester.epoch, CONTACT);
    // It cannot use the owner's key as its own, nor a key of its own that no
    // owner approved, nor sign a self-marked copy of the operation.
    let mut marked = op.operation.clone();
    marked.self_approval = true;
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let own = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let own_id = device::key_id_for(own.public_key().as_ref());
    for message in [op.approval_message.clone(), marked.message()] {
        let by_own = hex::encode(own.sign(&rng, message.as_bytes()).unwrap().as_ref());
        let by_owner = hex::encode(f.key.sign(&rng, message.as_bytes()).unwrap().as_ref());
        for (key_id, signature) in [(&own_id, &by_own), (&f.key_id, &by_owner), (&f.key_id, &by_own)] {
            assert!(f
                .svc
                .approve_owner_request(
                    &f.requester.client_id,
                    f.requester.epoch,
                    &op.operation.op_id,
                    key_id,
                    signature
                )
                .is_err());
            assert!(take().is_none());
        }
    }
    // The owner device approves it from its own pairing.
    f.approve(&op).unwrap();
    assert!(take().is_some());

    // Two owner devices: neither approves its own; the other one does.
    let f = Fixture::new(false, "local_first_run");
    let (other, other_id) = f.add_owner_key(&f.requester);
    f.set_history(&[&f.key_id.clone(), &other_id], None);
    let by_other = |op: &ApprovalView| {
        let signature = hex::encode(
            other
                .sign(&ring::rand::SystemRandom::new(), op.approval_message.as_bytes())
                .unwrap()
                .as_ref(),
        );
        f.svc.approve_owner_request(
            &f.requester.client_id,
            f.requester.epoch,
            &op.operation.op_id,
            &other_id,
            &signature,
        )
    };
    by_other(&f.ask_self(weekly(10_000_000))).unwrap();
    assert!(f.owner_window(1_000_000));
    let op = f.ask_self(first_contact(5_000));
    assert!(!op.operation.self_approval);
    assert!(matches!(f.approve(&op), Err(ApprovalError::Pairing(PairingError::BadProof))));
    assert_eq!(f.take_contact(), None);
    by_other(&op).unwrap();
    assert_eq!(f.take_contact(), Some(5_000));
}

/// A second owner device enrolled, or an owner key change, between the
/// request and the signature: the self approval no longer applies.
#[test]
fn a_first_contact_self_approval_is_rechecked_when_it_is_signed() {
    let f = Fixture::only_owner_with_window();
    let op = f.ask_self(first_contact(5_000));
    assert!(op.operation.self_approval);
    f.set_history(&[&f.key_id.clone()], Some(100));
    assert!(cooldown(f.approve(&op)).is_some());
    assert_eq!(f.take_contact(), None);

    let f = Fixture::only_owner_with_window();
    let op = f.ask_self(first_contact(5_000));
    let (_, other_id) = f.add_owner_key(&f.requester);
    f.set_history(&[&f.key_id.clone(), &other_id], None);
    assert!(matches!(f.approve(&op), Err(ApprovalError::Pairing(PairingError::BadProof))));
    assert_eq!(f.take_contact(), None);
}

/// The caps a first contact already has hold for a self approval: the
/// approved total, 100 sats, and the per-payment term of the open window.
#[test]
fn a_first_contact_self_approval_cannot_exceed_the_caps() {
    let f = Fixture::only_owner_with_window();
    // Above 100 sats: not even a request.
    assert!(matches!(
        f.svc
            .request_owner_approval(&f.owner.client_id, f.owner.epoch, first_contact(100_001)),
        Err(PairingError::Malformed(_))
    ));
    // Above the window's 10 sats per payment: signed, still refused, nothing
    // issued and the request left pending.
    for above in [10_001, 50_000, 100_000] {
        let op = f.ask_self(first_contact(above));
        assert!(op.operation.self_approval);
        assert!(matches!(
            f.approve(&op),
            Err(ApprovalError::Budget(BudgetRefusal::PerCall { max_msat: 10_000 }))
        ));
        assert_eq!(f.take_contact(), None);
    }
    // Above what the window has left.
    let f = Fixture::only_owner_with_window();
    let op = f.ask_self(first_contact(10_000));
    {
        let mut inner = f.svc.lock();
        let budget = inner
            .file
            .grants
            .iter_mut()
            .filter(|g| g.client_id == f.owner.client_id)
            .filter_map(|g| g.budget.as_mut())
            .next_back()
            .unwrap();
        budget.used_msat = budget.budget_msat - 9_999;
    }
    assert!(matches!(
        f.approve(&op),
        Err(ApprovalError::Budget(BudgetRefusal::Total { remaining_msat: 9_999 }))
    ));
    assert_eq!(f.take_contact(), None);
    // At the cap: issued for exactly the signed total, never more.
    let f = Fixture::only_owner_with_window();
    f.approve(&f.ask_self(first_contact(10_000))).unwrap();
    assert_eq!(f.take_contact(), Some(10_000));
    // No live window: no first contact to approve at all.
    let f = Fixture::new(false, "local_first_run");
    assert!(matches!(
        f.svc
            .request_owner_approval(&f.owner.client_id, f.owner.epoch, first_contact(5_000)),
        Err(PairingError::NotGrantable(_))
    ));
}

// ---- Spend bounds raised by `[spend]` (the beta limits) ----------------------

/// The owner's beta numbers: 6,010 sats per payment all-in, 25,000 a week
/// (and a day), the breaker at 12,100 sats per 10 minutes.
fn beta() -> SpendBounds {
    SpendBounds::from_sats(Some(6_010), Some(25_000), Some(25_000), Some(12_100)).unwrap()
}

fn beta_weekly(weekly_msat: u64, per_call_max_msat: u64) -> ApprovalRequest {
    ApprovalRequest::WeeklyBudget {
        weekly_msat,
        daily_msat: None,
        per_call_max_msat: Some(per_call_max_msat),
        days: None,
    }
}

#[test]
fn without_spend_bounds_the_beta_numbers_are_refused() {
    let f = Fixture::new(false, "console");
    for (case, request) in [
        ("weekly 25,000", beta_weekly(25_000_000, 700_000)),
        ("per payment 6,010", beta_weekly(10_000_000, 6_010_000)),
        ("daily 2,501", ApprovalRequest::WeeklyBudget {
            weekly_msat: 5_000_000,
            daily_msat: Some(2_500_001),
            per_call_max_msat: None,
            days: None,
        }),
    ] {
        assert!(matches!(f.ask(request), Err(PairingError::Malformed(_))), "{case}");
    }
    // The default numbers still ask and sign as before.
    let op = f.ask(weekly(17_500_000)).unwrap();
    assert!(op.approval_message.ends_with("\ndaily_msat:2500000"));
}

#[test]
fn beta_bounds_permit_6010_per_payment_and_refuse_6011() {
    let f = Fixture::with_bounds(false, "console", beta());
    assert!(f.ask(beta_weekly(25_000_000, 6_010_000)).is_ok());
    assert!(matches!(
        f.ask(beta_weekly(25_000_000, 6_011_000)),
        Err(PairingError::Malformed(_))
    ));
}

#[test]
fn beta_bounds_refuse_a_week_above_25000() {
    let f = Fixture::with_bounds(false, "console", beta());
    assert!(matches!(
        f.ask(beta_weekly(25_001_000, 6_010_000)),
        Err(PairingError::Malformed(_))
    ));
    // Not even by naming a smaller daily cap over seven days.
    assert!(matches!(
        f.ask(ApprovalRequest::WeeklyBudget {
            weekly_msat: 25_001_000,
            daily_msat: Some(10_000_000),
            per_call_max_msat: Some(6_010_000),
            days: Some(7),
        }),
        Err(PairingError::Malformed(_))
    ));
}

/// What the app signs for the beta (6,000 sats plus routing per payment,
/// 25,000 a week) verifies: the node installs it, opens windows from it, and
/// the windows carry the beta breaker.
#[test]
fn an_app_signed_beta_weekly_budget_verifies() {
    let f = Fixture::with_bounds(false, "console", beta());
    let op = f.ask(beta_weekly(25_000_000, 6_010_000)).unwrap();
    let message = &op.approval_message;
    for line in [
        "\nmax_total_msat:25000000\n",
        "\nper_call_max_msat:6010000\n",
        "\nwindow_secs:604800\n",
    ] {
        assert!(message.contains(line), "{line:?} in {message}");
    }
    assert!(message.ends_with("\ndaily_msat:25000000"), "{message}");
    f.approve(&op).unwrap();
    let allowance = f.allowance().expect("set");
    assert_eq!(allowance.weekly_msat, Some(25_000_000));
    assert_eq!(allowance.terms.per_call_max_msat, 6_010_000);
    assert_eq!(allowance.terms.breakers, beta().breakers());
    assert!(f.window(6_010_000), "the approval verifies and opens a window");
    let inner = f.svc.lock();
    let grant = inner
        .file
        .grants
        .iter()
        .find(|g| g.client_id == f.requester.client_id && g.budget.is_some())
        .unwrap();
    assert_eq!(grant.budget.as_ref().unwrap().breakers.max_msat_per_10_minutes, 12_100_000);
}

/// The weekly total holds at 25,000 across windows, as the node counts it.
#[test]
fn beta_weekly_total_refuses_above_25000() {
    let f = Fixture::with_bounds(false, "console", beta());
    let op = f.ask(beta_weekly(25_000_000, 6_010_000)).unwrap();
    f.approve(&op).unwrap();
    let set_at = f.allowance().unwrap().set_at;
    f.svc
        .lock()
        .file
        .allowances
        .get_mut(&f.requester.client_id)
        .unwrap()
        .windows
        .push(allowance::AllowanceWindow {
            op_id: "used".into(),
            opened_at: set_at,
            committed_msat: 20_000_000,
            ended_at: Some(set_at + 60),
            weekly: true,
        });
    let day_three = set_at + 3 * 86_400;
    assert_eq!(
        f.open_window_at(5_000_001, day_three),
        Err(NoWindow::OverWeeklyCap { remaining_msat: 5_000_000 })
    );
    assert!(f.open_window_at(5_000_000, day_three).is_ok());
}

/// A spend grant an owner device approves carries the configured breaker;
/// once the config no longer raises it, the lower breaker applies to it.
#[test]
fn a_device_spend_grant_carries_the_beta_breaker_until_the_config_lowers_it() {
    let f = Fixture::with_bounds(false, "console", beta());
    let op = f
        .ask(ApprovalRequest::SpendGrant {
            budget_msat: 25_000_000,
            per_call_max_msat: Some(6_010_000),
            window_secs: 3_600,
            recipient: None,
        })
        .unwrap();
    f.approve(&op).unwrap();
    assert!(f.granted());
    let breakers = f
        .svc
        .grant_view_for(&f.requester.client_id)
        .and_then(|_| {
            let inner = f.svc.lock();
            inner.file.grants.iter().find_map(|g| g.budget.as_ref().map(|b| b.breakers.clone()))
        })
        .unwrap();
    assert_eq!(breakers, beta().breakers());
    f.persist();
    let reopened = open(f.dir.path(), false);
    assert_eq!(
        breaker_on(&reopened, &f.requester.client_id),
        Some(1_000_000),
        "on a node without [spend] the grant keeps counting, at the default breaker"
    );
}

/// A key left unset keeps its default: raising the daily and weekly caps does
/// not lift the per-payment bound with them.
#[test]
fn a_partial_spend_config_never_lifts_an_unset_bound() {
    let bounds = SpendBounds::from_sats(None, Some(25_000), Some(25_000), None).unwrap();
    let f = Fixture::with_bounds(false, "console", bounds);
    for per_call in [2_500_001, 6_011_000, 25_000_000] {
        assert!(
            matches!(f.ask(beta_weekly(25_000_000, per_call)), Err(PairingError::Malformed(_))),
            "per call {per_call}"
        );
    }
    assert!(f.ask(beta_weekly(25_000_000, 2_500_000)).is_ok());
}

/// A device spend grant approved on a node with `bounds`, and the dir it
/// lives in, saved.
fn spend_grant_under(bounds: SpendBounds) -> Fixture {
    let f = Fixture::with_bounds(false, "console", bounds);
    let op = f
        .ask(ApprovalRequest::SpendGrant {
            budget_msat: 2_500_000,
            per_call_max_msat: Some(2_500_000),
            window_secs: 3_600,
            recipient: None,
        })
        .unwrap();
    f.approve(&op).unwrap();
    assert!(f.granted());
    f.persist();
    f
}

/// The stored grant's 10-minute amount as `svc` holds it, if it verifies.
fn breaker_on(svc: &PairingService, client_id: &str) -> Option<u64> {
    svc.grant_view_for(client_id)?;
    let inner = svc.lock();
    inner
        .file
        .grants
        .iter()
        .find(|g| g.client_id == client_id && g.owner_approval.is_some())
        .and_then(|g| g.budget.as_ref().map(|b| b.breakers.max_msat_per_10_minutes))
}

fn breaker_only(sats: u64) -> SpendBounds {
    SpendBounds::from_sats(None, None, None, Some(sats)).unwrap()
}

/// Raised further: a grant approved under the earlier, lower raise still
/// verifies, and keeps its own lower breaker.
#[test]
fn a_further_raise_keeps_earlier_grants_at_their_lower_breaker() {
    let f = spend_grant_under(breaker_only(6_000));
    let raised = open_with(f.dir.path(), false, breaker_only(12_100));
    assert_eq!(breaker_on(&raised, &f.requester.client_id), Some(6_000_000));
}

/// Lowered below the default: a grant stored with the default still
/// verifies, and the tighter configured breaker applies to it.
#[test]
fn a_lowered_breaker_applies_to_grants_stored_with_the_default() {
    let f = spend_grant_under(SpendBounds::default());
    let lowered = open_with(f.dir.path(), false, breaker_only(500));
    assert_eq!(breaker_on(&lowered, &f.requester.client_id), Some(500_000));
    // Lowered below a raised grant's breaker: the lower breaker applies to
    // it; the approval is not voided.
    let g = spend_grant_under(breaker_only(12_100));
    let lower = open_with(g.dir.path(), false, breaker_only(6_000));
    assert_eq!(breaker_on(&lower, &g.requester.client_id), Some(6_000_000));
}

/// The section removed: a grant stored above what is now allowed keeps
/// counting at the default breaker, and a default one is unchanged.
#[test]
fn removing_the_section_never_lets_a_stored_breaker_lift_anything() {
    let f = spend_grant_under(breaker_only(12_100));
    let removed = open(f.dir.path(), false);
    assert_eq!(
        breaker_on(&removed, &f.requester.client_id),
        Some(1_000_000)
    );
    let g = spend_grant_under(SpendBounds::default());
    let plain = open(g.dir.path(), false);
    assert_eq!(breaker_on(&plain, &g.requester.client_id), Some(1_000_000));
}

/// A box whose per-payment bound is below the 700-sat default still takes the
/// documented request that names only the weekly total: the default per-call
/// cap is the bound in effect.
#[test]
fn a_per_payment_bound_below_700_caps_the_default_per_call() {
    let f = Fixture::with_bounds(
        false,
        "console",
        SpendBounds::from_sats(Some(300), None, None, None).unwrap(),
    );
    let op = f.ask(weekly(10_000_000)).unwrap();
    assert!(matches!(
        op.operation.request,
        ApprovalRequest::WeeklyBudget { per_call_max_msat: Some(300_000), .. }
    ));
    assert!(op.approval_message.contains("\nper_call_max_msat:300000\n"), "{}", op.approval_message);
    // Without the section the default stays 700 sats.
    let plain = Fixture::new(false, "console");
    assert!(matches!(
        plain.ask(weekly(10_000_000)).unwrap().operation.request,
        ApprovalRequest::WeeklyBudget { per_call_max_msat: Some(700_000), .. }
    ));
}

/// A one-minute call of `msat` in all, to `"aa" * 32`.
fn hold(id: &str, msat: u64) -> crate::spend_budget::CallSpendTerms {
    crate::spend_budget::CallSpendTerms::new(&"aa".repeat(32), id, msat - 500, 500, 1).unwrap()
}

/// A weekly budget approved under the beta bounds (25,000 a week, 6,000 per
/// payment), with a window it opened, on a box restarted with lower bounds
/// (5,000 a week, 2,000 per payment, the default 2,500 a day): every message,
/// call and invoice is held to the lower numbers, what was already spent
/// counts, nothing is raised or voided, and the grant status reports what
/// applies. The same after a second restart.
#[test]
fn lowered_bounds_reach_a_stored_weekly_budget_at_every_payment() {
    let f = Fixture::with_bounds(false, "console", beta());
    f.approve(&f.ask(beta_weekly(25_000_000, 6_000_000)).unwrap())
        .unwrap();
    let (client, epoch) = (f.requester.client_id.clone(), f.requester.epoch);
    let terms = GrantTerms::new(20_000_000)
        .per_call(6_000_000)
        .for_secs(3_600);
    f.svc
        .create_budget_elevation_request(&client, vec![Scope::Spend], Some(terms))
        .unwrap();
    // Under the bounds it was approved with, its own numbers apply; a
    // 1,000-sat call is held.
    assert_eq!(
        f.svc.grant_view_for(&client).unwrap().per_call_max_msat,
        6_000_000
    );
    assert!(f
        .svc
        .reserve_call_spend(&client, epoch, hold("first", 1_000_000), u64::MAX / 4)
        .is_ok());
    f.persist();
    let message = |svc: &PairingService, msat: u64| {
        svc.reserve_spend(
            &client,
            epoch,
            vec![Charge {
                recipient: "bb".repeat(32),
                amount_msat: msat,
            }],
        )
    };
    // The breaker is set too, so it is not what refuses below.
    let lowered = SpendBounds::from_sats(Some(2_000), None, Some(5_000), Some(5_000)).unwrap();

    let svc = open_with(f.dir.path(), false, lowered);
    let view = svc
        .allowance_view(&client)
        .expect("the approval still counts");
    assert_eq!(
        (view.daily_msat, view.per_call_max_msat, view.weekly_msat),
        (2_500_000, 2_000_000, Some(5_000_000))
    );
    let grant = svc
        .grant_view_for(&client)
        .expect("its window still counts");
    assert_eq!(grant.per_call_max_msat, 2_000_000);
    assert_eq!(
        grant.remaining_msat, 1_500_000,
        "2,500 a day less the 1,000 already used"
    );
    // Call: above the lowered per-payment limit, then above the day's room.
    assert_eq!(
        svc.reserve_call_spend(
            &client,
            epoch,
            hold("above-per-payment", 2_001_000),
            u64::MAX / 4
        ),
        Err(BudgetRefusal::PerCall {
            max_msat: 2_000_000
        })
    );
    assert_eq!(
        svc.reserve_call_spend(&client, epoch, hold("above-room", 1_500_001), u64::MAX / 4),
        Err(BudgetRefusal::Total {
            remaining_msat: 1_500_000
        })
    );
    // Message: within the room it is paid as before.
    assert!(message(&svc, 6_000).is_ok());
    // Invoice: a weekly budget's window never pays one, lowered or not.
    assert_eq!(
        svc.reserve_payment(
            &client,
            epoch,
            vec![Charge {
                recipient: "bb".repeat(32),
                amount_msat: 1
            }],
            vec!["h".into()],
        ),
        Err(BudgetRefusal::MessagingGrant)
    );
    let remaining = svc.grant_view_for(&client).unwrap().remaining_msat;
    assert_eq!(remaining, 1_494_000);
    {
        let mut inner = svc.lock();
        let stored = inner.file.allowances.get(&client).unwrap().clone();
        assert_eq!(
            stored.weekly_msat,
            Some(25_000_000),
            "the approval itself is kept as signed"
        );
        assert_eq!(stored.terms.per_call_max_msat, 6_000_000);
        svc.persist(&mut inner.file).unwrap();
    }

    let again = open_with(f.dir.path(), false, lowered);
    assert_eq!(
        again.grant_view_for(&client).unwrap().remaining_msat,
        1_494_000,
        "spent money counts after a restart"
    );
    assert_eq!(message(&again, 6_000).map(|_| ()), Ok(()));
    assert!(again
        .reserve_call_spend(&client, epoch, hold("rest", 1_488_000), u64::MAX / 4)
        .is_ok());
    assert_eq!(
        message(&again, 1),
        Err(BudgetRefusal::Total { remaining_msat: 0 })
    );
    // Raised back: the approval's own numbers apply again, never more.
    let raised = open_with(f.dir.path(), false, beta());
    let view = raised.allowance_view(&client).unwrap();
    assert_eq!(
        (view.per_call_max_msat, view.weekly_msat),
        (6_000_000, Some(25_000_000))
    );
}

/// A message and the admission it turns out to need are one payment: under a
/// lowered per-payment bound they are held to it together, whether or not the
/// message itself was repriced.
#[test]
fn a_lowered_bound_holds_a_message_and_its_admission_together() {
    let f = Fixture::with_bounds(false, "console", beta());
    f.approve(&f.ask(beta_weekly(25_000_000, 6_000_000)).unwrap())
        .unwrap();
    let (client, epoch) = (f.requester.client_id.clone(), f.requester.epoch);
    let contact = "bb".repeat(32);
    let terms = GrantTerms::new(1_000_000)
        .per_call(1_000_000)
        .recipient(&contact, 1_000_000)
        .for_secs(3_600);
    f.svc
        .create_budget_elevation_request(&client, vec![Scope::Spend], Some(terms))
        .unwrap();
    f.persist();
    // Five sats per payment: below the 6-sat cap every message already has.
    let lowered = SpendBounds::from_sats(Some(5), None, None, None).unwrap();
    let svc = open_with(f.dir.path(), false, lowered);
    let used = || svc.grant_view_for(&client).unwrap().used_msat;
    let parent = svc
        .reserve_spend(
            &client,
            epoch,
            vec![Charge {
                recipient: contact.clone(),
                amount_msat: 4_000,
            }],
        )
        .unwrap();
    let refused = Err(BudgetRefusal::PerCall { max_msat: 5_000 });
    // The message keeps its price: 4,000 and 1,001 more.
    assert_eq!(
        svc.reserve_readmission(&parent, &contact, 1_001, 4_000)
            .map(|_| ()),
        refused
    );
    // The message is repriced to 4,500: with 501 more, one msat too much.
    assert_eq!(
        svc.reserve_quoted_readmission(
            &parent,
            &contact,
            4_500,
            501,
            4_000,
            None,
            ReadmissionBasis::Send
        )
        .map(|_| ()),
        refused
    );
    assert_eq!(used(), 4_000, "a refusal reserves nothing");
    svc.reserve_readmission(&parent, &contact, 1_000, 4_000)
        .unwrap();
    assert_eq!(used(), 5_000);
}

/// A call held before the bounds were lowered keeps its hold, but a renewal
/// is held to the lower numbers: the call in all per payment, and what it
/// adds within what is left of the day.
#[test]
fn a_renewal_of_a_call_held_before_the_bounds_were_lowered_obeys_them() {
    let f = Fixture::with_bounds(false, "console", beta());
    f.approve(&f.ask(beta_weekly(25_000_000, 6_000_000)).unwrap())
        .unwrap();
    let (client, epoch) = (f.requester.client_id.clone(), f.requester.epoch);
    let terms = GrantTerms::new(20_000_000)
        .per_call(6_000_000)
        .for_secs(3_600);
    f.svc
        .create_budget_elevation_request(&client, vec![Scope::Spend], Some(terms))
        .unwrap();
    let capacity = u64::MAX / 4;
    for (id, msat) in [("long", 1_500_000), ("short", 800_000)] {
        f.svc
            .reserve_call_spend(&client, epoch, hold(id, msat), capacity)
            .unwrap();
    }
    f.persist();
    let lowered =
        SpendBounds::from_sats(Some(2_000), Some(3_000), None, Some(12_000)).unwrap();
    let svc = open_with(f.dir.path(), false, lowered);
    let renew = |id: &str| {
        svc.renew_call_spend(&client, epoch, &"aa".repeat(32), id, 1, 1, u64::MAX, capacity)
            .map(|_| ())
    };
    let refused = |refusal| Err(super::call_spend::CallRenewRefusal::Budget(refusal));
    // 1,500 twice is above 2,000 per payment.
    assert_eq!(
        renew("long"),
        refused(BudgetRefusal::PerCall {
            max_msat: 2_000_000
        })
    );
    // 800 twice is within it, but only 700 are left of the day's 3,000.
    assert_eq!(
        renew("short"),
        refused(BudgetRefusal::Total {
            remaining_msat: 700_000
        })
    );
    let view = svc.grant_view_for(&client).unwrap();
    assert_eq!((view.used_msat, view.remaining_msat), (2_300_000, 700_000));
}

/// Under the raised beta numbers (6,010 sats per payment, 12,100 per ten
/// minutes) a call of 6,010 sats in all meets the breaker, whether its hold
/// is taken at once or reached by a renewal: two such calls fit in ten
/// minutes. A renewal past 6,010 is refused per payment, before the breaker
/// counts it, and the breaker stops the first sat above 12,100.
#[test]
fn a_6010_sat_call_and_its_renewal_meet_the_beta_breaker() {
    let f = Fixture::with_bounds(false, "console", beta());
    f.approve(&f.ask(beta_weekly(25_000_000, 6_010_000)).unwrap())
        .unwrap();
    let (client, epoch) = (f.requester.client_id.clone(), f.requester.epoch);
    let terms = GrantTerms::new(25_000_000)
        .per_call(6_010_000)
        .for_secs(3_600);
    f.svc
        .create_budget_elevation_request(&client, vec![Scope::Spend], Some(terms))
        .unwrap();
    let peer = "aa".repeat(32);
    let call = |id: &str, per_minute_msat: u64| {
        crate::spend_budget::CallSpendTerms::new(&peer, id, per_minute_msat - 500, 500, 1).unwrap()
    };
    let capacity = u64::MAX / 4;
    f.svc
        .reserve_call_spend(&client, epoch, call("whole", 6_010_000), capacity)
        .unwrap();
    f.svc
        .reserve_call_spend(&client, epoch, call("renewed", 3_005_000), capacity)
        .unwrap();
    f.svc
        .renew_call_spend(&client, epoch, &peer, "renewed", 1, 1, u64::MAX, capacity)
        .unwrap();
    assert_eq!(
        f.svc
            .renew_call_spend(&client, epoch, &peer, "renewed", 2, 1, u64::MAX, capacity)
            .map(|_| ()),
        Err(super::call_spend::CallRenewRefusal::Budget(
            BudgetRefusal::PerCall {
                max_msat: 6_010_000
            }
        ))
    );
    // 12,020 sats held in these ten minutes: 80 more fit, then one more does not.
    f.svc
        .reserve_call_spend(&client, epoch, call("within-breaker", 80_000), capacity)
        .unwrap();
    assert_eq!(
        f.svc
            .reserve_call_spend(&client, epoch, call("past-breaker", 1_000), capacity)
            .map(|_| ()),
        Err(BudgetRefusal::VelocityLimit)
    );
}

/// An approved payment, a message and a call count against the same bounds:
/// those of `[spend]` when it is set (here what the app writes for the beta),
/// the defaults without it. A day that is used up stops all three while the
/// week still has room, and they work again when that day is over.
#[test]
fn payments_messages_and_calls_share_the_box_bounds() {
    use super::approved_payment::{
        PaymentState, PaymentTerms, LIMIT_DAILY, LIMIT_PER_PAYMENT, LIMIT_TEN_MINUTES, LIMIT_WEEKLY,
    };
    use crate::spend_budget::{BoxPeriod, CallSpendTerms};
    let peer = "aa".repeat(32);
    let hour = 3_600;
    // Per payment, then ten minutes, day, week.
    for (bounds, per_payment, limits) in [
        (
            SpendBounds::from_sats(Some(6_010), Some(12_500), Some(25_000), Some(12_100)).unwrap(),
            6_010_000,
            [12_100_000, 12_500_000, 25_000_000],
        ),
        (SpendBounds::default(), 2_500_000, [1_000_000, 2_500_000, 17_500_000]),
    ] {
        for (period, limit, ago, refused) in [
            (BoxPeriod::TenMinutes, limits[0], 60, LIMIT_TEN_MINUTES),
            (BoxPeriod::Day, limits[1], 2 * hour, LIMIT_DAILY),
            (BoxPeriod::Week, limits[2], 50 * hour, LIMIT_WEEKLY),
        ] {
            let mut f = Fixture::with_bounds(false, "local_first_run", bounds);
            f.svc = f.svc.with_local_owner_device();
            for client in &mut f.svc.lock().file.clients {
                client.remote_transport_pubkey = None;
            }
            let ask = |amount_msat: u64| {
                f.svc.request_payment_approval(
                    &f.owner.client_id,
                    f.owner.epoch,
                    ApprovalRequest::PayInvoice { invoice: "an invoice".into(), max_fee_msat: None },
                    PaymentTerms {
                        payment_hash: format!("{amount_msat:064x}"),
                        payee: "02".repeat(33),
                        amount_msat,
                        max_fee_msat: 0,
                        max_total_msat: amount_msat,
                        invoice_expires_at: now() + 600,
                    },
                )
            };
            let reason = |amount_msat| match ask(amount_msat) {
                Err(PairingError::PaymentRefused(reason)) => Some(reason),
                Err(other) => panic!("{other:?}"),
                Ok(_) => None,
            };
            assert_eq!(reason(per_payment + 1), Some(LIMIT_PER_PAYMENT));
            assert_eq!(reason(per_payment.min(limits[0])), None);

            // A budget for messages and calls, inside the same bounds.
            let op = f
                .ask(ApprovalRequest::WeeklyBudget {
                    weekly_msat: 2_000_000,
                    daily_msat: Some(2_000_000),
                    per_call_max_msat: Some(100_000),
                    days: None,
                })
                .unwrap();
            f.approve(&op).unwrap();
            assert!(f.window(1_000_000));

            // A payment that settled leaves room for one message and one call.
            let call = |id: &str| CallSpendTerms::new(&peer, id, 1_000, 0, 3).unwrap();
            let paid = limit - 6_000 - call("a").reserved_msat;
            let op = ask(1_000).unwrap();
            f.svc
                .approve_own_request_locally(
                    &f.owner.client_id,
                    f.owner.epoch,
                    &op.operation.op_id,
                    &f.key_id,
                    &f.sign(&op),
                )
                .unwrap();
            f.svc
                .resolve_payment_record(
                    &op.operation.op_id,
                    PaymentState::Settled { spent_msat: paid, at: now() - ago },
                )
                .unwrap();
            let message = |amount_msat| {
                f.svc.reserve_spend(
                    &f.requester.client_id,
                    f.requester.epoch,
                    vec![Charge { recipient: peer.clone(), amount_msat }],
                )
            };
            let hold = |id: &str| {
                f.svc.reserve_call_spend(&f.requester.client_id, f.requester.epoch, call(id), 1_000_000)
            };
            message(6_000).unwrap();
            hold("a").unwrap();
            let full = BudgetRefusal::BoxLimit {
                period,
                held_msat: if period == BoxPeriod::TenMinutes { 0 } else { f.svc.box_room().held_msat },
            };
            assert_eq!(message(1).unwrap_err(), full, "{bounds:?}");
            assert_eq!(hold("b").unwrap_err(), full, "{bounds:?}");
            assert_eq!(reason(1), Some(refused), "{bounds:?}");

            if period == BoxPeriod::Day {
                // The next day: the same spending is in the week, not the day.
                for payment in &mut f.svc.lock().file.approved_payments {
                    payment.outcome = PaymentState::Settled { spent_msat: paid, at: now() - 25 * hour };
                }
                message(1).unwrap();
                hold("b").unwrap();
                assert_eq!(reason(1), None, "{bounds:?}");
            }
        }
    }
}

/// A spend grant is asked for inside the `[spend]` amounts, as a weekly budget
/// is, and what is signed names the number the box will hold it to.
#[test]
fn a_spend_grant_outside_the_spend_amounts_is_refused() {
    for (bounds, daily, per_payment) in
        [(SpendBounds::default(), 2_500_000, 2_500_000), (beta(), 25_000_000, 6_010_000)]
    {
        let f = Fixture::with_bounds(false, "console", bounds);
        let grant = |budget_msat, per_call_max_msat| {
            f.ask(ApprovalRequest::SpendGrant { budget_msat, per_call_max_msat, window_secs: 3_600, recipient: None })
        };
        for (budget, per_call) in [(daily + 1, Some(1_000)), (100_000_000_000, None), (daily, Some(per_payment + 1))] {
            assert!(
                matches!(grant(budget, per_call), Err(PairingError::Malformed(_))),
                "{budget} {per_call:?} under {bounds:?}"
            );
        }
        let op = grant(daily, None).unwrap();
        assert!(op.approval_message.contains(&format!("\nper_call_max_msat:{per_payment}\n")), "{}", op.approval_message);
        f.approve(&op).unwrap();
        let view = f.svc.grant_view_for(&f.requester.client_id).unwrap();
        assert_eq!((view.budget_msat, view.per_call_max_msat), (daily, per_payment));
        assert!(grant(daily, Some(per_payment)).is_ok());
    }
}

/// A grant approved under higher bounds, or before there were any for it, is
/// held to the ones in effect from the next start on. It is not voided, and
/// once it was used under them a later raise does not give it more back.
#[test]
fn a_spend_grant_is_held_to_the_amounts_in_effect() {
    let f = Fixture::with_bounds(false, "console", beta());
    let op = f
        .ask(ApprovalRequest::SpendGrant {
            budget_msat: 25_000_000,
            per_call_max_msat: Some(6_010_000),
            window_secs: 3_600,
            recipient: Some("aa".repeat(32)),
        })
        .unwrap();
    f.approve(&op).unwrap();
    f.persist();
    let (client, epoch) = (f.requester.client_id.clone(), f.requester.epoch);
    let lowered = SpendBounds::from_sats(Some(100), Some(500), Some(800), Some(300)).unwrap();
    for (id, bounds) in [("lowered", lowered), ("raised", beta())] {
        let svc = open_with(f.dir.path(), false, bounds);
        let view = svc.grant_view_for(&client).expect("the approval still counts");
        assert_eq!((view.budget_msat, view.per_call_max_msat), (500_000, 100_000), "{bounds:?}");
        let pay = |msat| {
            svc.reserve_payment(&client, epoch, vec![Charge { recipient: "aa".repeat(32), amount_msat: msat }], vec![])
        };
        let call = |msat| {
            let terms = crate::spend_budget::CallSpendTerms::new(&"aa".repeat(32), id, msat, 0, 1).unwrap();
            svc.reserve_call_spend(&client, epoch, terms, 100_000_000)
        };
        // It pays messages and calls only, as before.
        assert_eq!(pay(1).unwrap_err(), BudgetRefusal::MessagingGrant);
        assert_eq!(call(100_001).unwrap_err(), BudgetRefusal::PerCall { max_msat: 100_000 });
        let hold = call(100_000).unwrap();
        svc.close_call_spend(&hold).unwrap();
    }
}

/// A call hold above the lowered per-payment amount never pays again, so it is
/// closed at the start that lowers it: the box gets back what the call had not
/// drawn, and not the minute that is still on its way.
#[test]
fn a_hold_above_the_lowered_amount_is_closed_at_start() {
    let f = Fixture::with_bounds(false, "console", beta());
    let op = f
        .ask(ApprovalRequest::SpendGrant {
            budget_msat: 25_000_000,
            per_call_max_msat: Some(6_010_000),
            window_secs: 3_600,
            recipient: None,
        })
        .unwrap();
    f.approve(&op).unwrap();
    let (client, epoch, peer) = (f.requester.client_id.clone(), f.requester.epoch, "aa".repeat(32));
    let block = |svc: &PairingService, call: &str, seq: u32, price: u64| {
        let link = crate::spend_budget::OperationReservationLink {
            operation_id: format!("{call}{seq}"),
            execution_id: "attempt".into(),
            readmission: false,
        };
        svc.draw_call_spend(&client, epoch, &peer, call, seq, price, 0, link)
    };
    // One call above the new amount, and one within it.
    for (call, price, minutes) in [("dear", 1_000_000, 5), ("cheap", 50_000, 4)] {
        let terms = crate::spend_budget::CallSpendTerms::new(&peer, call, price, 0, minutes).unwrap();
        f.svc.reserve_call_spend(&client, epoch, terms, 100_000_000).unwrap();
    }
    let on_its_way = block(&f.svc, "dear", 0, 1_000_000).unwrap();
    assert_eq!(f.svc.box_room().daily_remaining_msat, 25_000_000 - 5_200_000);

    let lowered = SpendBounds::from_sats(Some(100), Some(2_500), Some(2_500), None).unwrap();
    let svc = open_with(f.dir.path(), false, lowered);
    let day = || 2_500_000 - svc.box_room().daily_remaining_msat;
    assert_eq!(day(), 1_200_000, "the minute on its way, and the other call");
    assert!(block(&svc, "dear", 1, 1_000_000).is_err(), "the closed call pays no more");
    block(&svc, "cheap", 0, 50_000).unwrap();
    svc.try_resolve_spend(&on_its_way, &peer, 1_000_000).unwrap();
    assert_eq!(day(), 1_200_000, "it was paid after all");
}

/// The window of a self-approved budget ends with a new owner device. What it
/// had on its way settles as usual: given back if it failed, counted for what
/// it cost if it did not. The budget itself keeps counting the whole window.
#[test]
fn payments_on_their_way_settle_after_a_self_approved_window_ends() {
    let f = Fixture::new(false, "local_first_run");
    f.approve(&f.ask_self(weekly(10_000_000))).unwrap();
    assert!(f.owner_window(1_000_000));
    let peer = "aa".repeat(32);
    let pay = |msat| {
        f.svc.reserve_spend(&f.owner.client_id, f.owner.epoch, vec![Charge { recipient: peer.clone(), amount_msat: msat }])
    };
    let (failed, dearer) = (pay(5_000).unwrap(), pay(6_000).unwrap());
    f.add_owner_key(&f.requester);
    f.persist();
    assert_eq!(pay(1).unwrap_err(), BudgetRefusal::NoGrant, "the window pays no more");
    let day = || 2_500_000 - f.svc.box_room().daily_remaining_msat;
    assert_eq!(day(), 11_000);
    f.svc.try_resolve_spend(&failed, &peer, 0).unwrap();
    assert_eq!(day(), 6_000);
    f.svc.try_resolve_spend(&dearer, &peer, 7_000).unwrap();
    assert_eq!(day(), 7_000);
    f.persist();
    assert_eq!(day(), 7_000);
    let inner = f.svc.lock();
    assert!(inner.file.grants.iter().all(|g| g.client_id != f.owner.client_id), "nothing left to settle");
    let windows = &inner.file.allowances[&f.owner.client_id].windows;
    assert_eq!(windows.iter().map(|w| w.committed_msat).sum::<u64>(), 1_000_000);
}
