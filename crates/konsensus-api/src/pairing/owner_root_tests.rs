//! Owner devices as the approval root on a box that restarts by itself, and
//! the weekly budget an owner device approves.
use super::allowance::{NoWindow, ALLOWANCE_GRANTED_BY, WEEKLY_MAX_DAILY_MSAT};
use super::approval::{ApprovalError, ApprovalRequest, ApprovalView};
use super::owner_keys::{self, OwnerKeyHistory, COOLDOWN_SECS};
use super::*;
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
    let svc = PairingService::open_sealed(dir, NODE.into(), true, Some(root().state_seal_key()))
        .unwrap()
        .with_owner_approval_key(root().verifying_key());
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
        let dir = tempfile::tempdir().unwrap();
        let svc = open(dir.path(), device_root);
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

/// Only a weekly budget is ever self-approved; a self-marked signature does
/// not carry over to another kind, and v1 kinds keep the different-device rule.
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

// ---- Writes the pause and the weekly ledger survive -------------------------

/// Store writes less than a second apart still wear the pause down: the
/// part of a second one write did not count carries into the next, so a busy
/// node's pause ends on time instead of restarting its count at every write.
#[test]
fn writes_less_than_a_second_apart_still_count_down_the_pause() {
    let f = Fixture::new(true, "console");
    f.persist();
    {
        let mut inner = f.svc.lock();
        let history = inner.file.owner_keys.as_mut().unwrap();
        history.pause_left_secs = Some(100);
        history.counted_from = Some(std::time::Instant::now());
    }
    // Ten writes, 300 ms of running time apart: three seconds in all.
    for _ in 0..10 {
        {
            let mut inner = f.svc.lock();
            let history = inner.file.owner_keys.as_mut().unwrap();
            history.counted_from = history
                .counted_from
                .and_then(|t| t.checked_sub(std::time::Duration::from_millis(300)));
        }
        f.persist();
    }
    let written = f.svc.lock().file.owner_keys.clone().unwrap();
    assert!(
        written.pause_left_secs.is_some_and(|left| (96..=97).contains(&left)),
        "three seconds of writes must count: {written:?}"
    );
    let until = f.svc.owner_key_cooldown_until().expect("still running");
    assert!((until - now() - 97).abs() <= 2, "{until}");
}

/// A start that cannot seal (no device authority) honours no weekly budget,
/// and the store it writes keeps every device-approved budget as it read it:
/// the next start that checks seals keeps the budget and what the week
/// already spent, instead of dropping it so that a new approval starts the
/// weekly total from zero.
#[test]
fn a_start_that_cannot_seal_leaves_the_weekly_budget_and_its_total_intact() {
    let f = Fixture::weekly_with_window(false, 3_000_000);
    f.persist();
    let remaining =
        |f: &Fixture| f.svc.allowance_view(&f.requester.client_id).and_then(|v| v.weekly_remaining_msat);
    assert_eq!(remaining(&f), Some(2_000_000));
    let Fixture { dir, svc, owner, requester, key, key_id } = f;
    drop(svc);
    let unsealed = PairingService::open(dir.path(), NODE.into(), true)
        .unwrap()
        .with_device_authority_disabled(device::SEED_PASSWORD_NOT_TYPED);
    {
        // Two hours on: the window has expired, and this start's writes
        // settle the store as they always do.
        let mut inner = unsealed.lock();
        let later = now() + 2 * 3_600;
        unsealed.persist_with_clock(&mut inner.file, || later).unwrap();
        unsealed.persist(&mut inner.file).unwrap();
    }
    drop(unsealed);
    let f = Fixture { svc: open(dir.path(), false), dir, owner, requester, key, key_id };
    let allowance = f.allowance().expect("the budget survives a start that could not seal it");
    assert_eq!(allowance.weekly_msat, Some(3_000_000));
    assert_eq!(remaining(&f), Some(2_000_000), "what the week spent still counts");
}

/// Only expiry settling is tolerated: an unsealed start that also removed a
/// window grant still live writes the budget as it now is, so its original
/// seal no longer holds and the next sealed start drops it (fail closed).
#[test]
fn a_start_that_cannot_seal_and_removes_a_live_window_still_fails_closed() {
    let f = Fixture::weekly_with_window(false, 3_000_000);
    f.persist();
    let Fixture { dir, svc, owner, requester, key, key_id } = f;
    drop(svc);
    let unsealed = PairingService::open(dir.path(), NODE.into(), true)
        .unwrap()
        .with_device_authority_disabled(device::SEED_PASSWORD_NOT_TYPED);
    {
        let mut inner = unsealed.lock();
        let client = requester.client_id.clone();
        let before = inner.file.grants.len();
        inner
            .file
            .grants
            .retain(|g| !(g.client_id == client && g.granted_by == ALLOWANCE_GRANTED_BY && g.is_live(now())));
        assert_eq!(inner.file.grants.len(), before - 1, "one live window grant removed");
        unsealed.persist(&mut inner.file).unwrap();
    }
    drop(unsealed);
    let f = Fixture { svc: open(dir.path(), false), dir, owner, requester, key, key_id };
    assert!(f.allowance().is_none(), "a budget changed beyond expiry settling is dropped");
    assert!(!f.granted());
    assert!(!f.window(1_000_000));
}

/// A window grant kept on disk for the next sealed start is no work for the
/// cleanup of a start that cannot seal: reads and the expiry sweep leave the
/// store alone, the sweep does not wake at once for it, and the next sealed
/// start still finds the budget intact.
#[test]
fn a_start_that_cannot_seal_does_not_rewrite_a_kept_window_again_and_again() {
    let f = Fixture::weekly_with_window(false, 3_000_000);
    let client = f.requester.client_id.clone();
    {
        // The window ended a minute ago, written by the sealed start that
        // opened it before it ended.
        let mut inner = f.svc.lock();
        for grant in inner
            .file
            .grants
            .iter_mut()
            .filter(|g| g.client_id == client && g.granted_by == ALLOWANCE_GRANTED_BY)
        {
            let length = grant.expires_at - grant.granted_at;
            grant.expires_at = now() - 60;
            grant.granted_at = grant.expires_at - length;
        }
        let then = now() - 120;
        f.svc.persist_with_clock(&mut inner.file, || then).unwrap();
    }
    let Fixture { dir, svc, owner, requester, key, key_id } = f;
    drop(svc);
    let unsealed = PairingService::open(dir.path(), NODE.into(), true)
        .unwrap()
        .with_device_authority_disabled(device::SEED_PASSWORD_NOT_TYPED);
    let store = unsealed.file_path.clone();
    let kept_on_disk = |store: &std::path::Path| {
        let file: PairingFile = serde_json::from_slice(&std::fs::read(store).unwrap()).unwrap();
        file.grants
            .iter()
            .any(|g| g.client_id == client && g.granted_by == ALLOWANCE_GRANTED_BY && !g.is_live(now()))
    };
    assert!(kept_on_disk(&store), "the ended window is kept on disk for the sealed start");
    let written = || {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&store).unwrap().ino()
    };
    let before = written();
    for _ in 0..3 {
        unsealed.prune_expired_grants().unwrap();
        drop(unsealed.lock());
        assert!(
            unsealed.grant_cleanup_delay() > std::time::Duration::ZERO,
            "the sweep must not wake at once for a kept window"
        );
    }
    assert_eq!(written(), before, "cleanup must not rewrite the store for a kept window");
    assert!(unsealed.grant_view_for(&client).is_none());
    // A real write still keeps the window on disk as it was read.
    unsealed.persist(&mut unsealed.lock().file).unwrap();
    assert!(kept_on_disk(&store));
    drop(unsealed);
    let f = Fixture { svc: open(dir.path(), false), dir, owner, requester, key, key_id };
    let allowance = f.allowance().expect("the sealed start still verifies the kept budget");
    assert_eq!(allowance.weekly_msat, Some(3_000_000));
    assert!(!f.granted(), "the ended window authorises nothing");
}

/// A payment resolved on an ended window by a start that cannot seal is an
/// accounting change, not expiry settling: the write keeps the resolution
/// and drops the pending link, instead of putting the window back as read
/// with the link that recovery would find and resolve again without end.
/// The budget no longer matches its seal, so the next sealed start drops it
/// (fail closed).
#[test]
fn a_start_that_cannot_seal_keeps_a_resolution_on_an_ended_window() {
    let f = Fixture::weekly_with_window(false, 3_000_000);
    let client = f.requester.client_id.clone();
    let recipient = "bb".repeat(32);
    let link = crate::spend_budget::OperationReservationLink {
        operation_id: "payment-1".into(),
        execution_id: "attempt".into(),
        readmission: false,
    };
    let reservation = f
        .svc
        .reserve_operation_spend(
            &client,
            f.requester.epoch,
            vec![Charge { recipient: recipient.clone(), amount_msat: 5_000 }],
            link,
        )
        .unwrap();
    {
        // The window ended a minute ago, written by the sealed start that
        // opened it before it ended, the payment still open.
        let mut inner = f.svc.lock();
        for grant in inner
            .file
            .grants
            .iter_mut()
            .filter(|g| g.client_id == client && g.granted_by == ALLOWANCE_GRANTED_BY)
        {
            let length = grant.expires_at - grant.granted_at;
            grant.expires_at = now() - 60;
            grant.granted_at = grant.expires_at - length;
        }
        let then = now() - 120;
        f.svc.persist_with_clock(&mut inner.file, || then).unwrap();
    }
    let Fixture { dir, svc, owner, requester, key, key_id } = f;
    drop(svc);
    let unsealed = PairingService::open(dir.path(), NODE.into(), true)
        .unwrap()
        .with_device_authority_disabled(device::SEED_PASSWORD_NOT_TYPED);
    let store = unsealed.file_path.clone();
    let link_on_disk = |store: &std::path::Path| {
        let file: PairingFile = serde_json::from_slice(&std::fs::read(store).unwrap()).unwrap();
        file.grants.iter().any(|g| {
            g.budget.as_ref().is_some_and(|b| b.operation_links.contains_key(&reservation.id))
        })
    };
    assert!(link_on_disk(&store));
    assert_eq!(unsealed.pending_operation_reservations().len(), 1);
    unsealed.try_resolve_spend(&reservation, &recipient, 1_000).unwrap();
    assert!(
        unsealed.pending_operation_reservations().is_empty(),
        "a resolved payment must not be found pending again"
    );
    assert!(!link_on_disk(&store), "the resolution is on disk");
    // Resolving again changes nothing and finds nothing pending.
    unsealed.try_resolve_spend(&reservation, &recipient, 1_000).unwrap();
    assert!(unsealed.pending_operation_reservations().is_empty());
    // A later write of this start does not put the window back as read.
    unsealed.persist(&mut unsealed.lock().file).unwrap();
    assert!(!link_on_disk(&store), "a later write must not undo the resolution");
    assert!(unsealed.pending_operation_reservations().is_empty());
    let written = || {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&store).unwrap().ino()
    };
    let before = written();
    for _ in 0..3 {
        unsealed.prune_expired_grants().unwrap();
        assert!(unsealed.pending_operation_reservations().is_empty());
        assert!(unsealed.grant_cleanup_delay() > std::time::Duration::ZERO);
    }
    assert_eq!(written(), before, "nothing left to rewrite");
    drop(unsealed);
    let f = Fixture { svc: open(dir.path(), false), dir, owner, requester, key, key_id };
    assert!(f.allowance().is_none(), "a budget changed beyond expiry settling is dropped");
    assert!(!f.granted());
    assert!(!f.window(1_000_000));
}

/// A console allowance turned into a device-approved weekly budget keeps its
/// open console window, which carries no device receipt. A start that cannot
/// seal keeps that budget as read; checking the written store must not read
/// the live console window as orphaned, or the write retries until the
/// window ends, holding the pairing store the whole time.
#[test]
fn a_start_that_cannot_seal_writes_once_with_a_console_window_on_a_weekly_budget() {
    let f = Fixture::new(false, "local_first_run");
    f.persist();
    let Fixture { dir, svc, owner, requester, key, key_id } = f;
    drop(svc);
    let f = Fixture {
        svc: open(dir.path(), false).with_standing_allowance(true),
        dir,
        owner,
        requester,
        key,
        key_id,
    };
    let client = f.requester.client_id.clone();
    f.svc.lock().file.allowances.insert(
        client.clone(),
        allowance::StandingAllowance::new(
            allowance::AllowanceTerms::owner_defaults(now()),
            allowance::SET_BY_CLI,
            None,
            f.requester.epoch,
            &f.requester.identity_fingerprint,
            now(),
        ),
    );
    f.persist();
    assert!(f.window(1_000_000), "the console allowance opens a window");
    let op = f.ask(weekly(3_000_000)).unwrap();
    f.approve(&op).unwrap();
    {
        let inner = f.svc.lock();
        assert!(inner.file.allowances[&client].owner_approval.is_some(), "now a weekly budget");
        assert!(
            inner.file.grants.iter().any(|g| g.client_id == client
                && g.granted_by == ALLOWANCE_GRANTED_BY
                && g.owner_approval.is_none()
                && g.is_live(now())),
            "the console window is still open"
        );
    }
    let Fixture { dir, svc, .. } = f;
    drop(svc);
    let unsealed = PairingService::open(dir.path(), NODE.into(), true)
        .unwrap()
        .with_standing_allowance(true)
        .with_device_authority_disabled(device::SEED_PASSWORD_NOT_TYPED);
    // Count the clock reads of one write. A write that keeps retrying is
    // let go after many reads, by moving the clock past every window.
    let reads = std::cell::Cell::new(0u32);
    let clock = || {
        reads.set(reads.get() + 1);
        if reads.get() > 200 { now() + 30 * 86_400 } else { now() }
    };
    {
        let mut inner = unsealed.lock();
        unsealed.persist_with_clock(&mut inner.file, clock).unwrap();
        assert!(reads.get() < 20, "one write, not a retry loop: {} clock reads", reads.get());
        assert!(
            !inner.file.grants.iter().any(|g| inner.file.is_orphan_allowance_window(g)),
            "the console window is not an orphan"
        );
    }
    let store = unsealed.file_path.clone();
    let written = || {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&store).unwrap().ino()
    };
    let before = written();
    for _ in 0..3 {
        unsealed.prune_expired_grants().unwrap();
        assert!(unsealed.grant_cleanup_delay() > std::time::Duration::ZERO);
    }
    assert_eq!(written(), before, "cleanup finds nothing to rewrite");
}

/// A pairing whose console allowance opened a window (budget 1,000,000 msat,
/// whole-call cap `per_call`), then became a device-approved weekly budget,
/// reopened by a start that cannot seal (owner control and standing
/// allowances on). Returns the store's directory, the pairing and the start.
fn converted_console_window(per_call: u64) -> (tempfile::TempDir, String, PairingService) {
    let f = Fixture::new(false, "local_first_run");
    f.persist();
    let Fixture { dir, svc, owner, requester, key, key_id } = f;
    drop(svc);
    let f = Fixture {
        svc: open(dir.path(), false).with_standing_allowance(true),
        dir,
        owner,
        requester,
        key,
        key_id,
    };
    let client = f.requester.client_id.clone();
    f.svc.lock().file.allowances.insert(
        client.clone(),
        allowance::StandingAllowance::new(
            allowance::AllowanceTerms::owner_defaults(now()),
            allowance::SET_BY_CLI,
            None,
            f.requester.epoch,
            &f.requester.identity_fingerprint,
            now(),
        ),
    );
    f.persist();
    let console_window = f
        .svc
        .create_budget_elevation_request(
            &client,
            vec![Scope::Spend],
            Some(GrantTerms::new(1_000_000).per_call(per_call).for_secs(3_600)),
        )
        .unwrap();
    assert!(f.svc.lock().file.grants.iter().any(|g| g.op_id == console_window.op_id
        && g.granted_by == ALLOWANCE_GRANTED_BY
        && g.owner_approval.is_none()));
    let op = f
        .ask(ApprovalRequest::WeeklyBudget {
            weekly_msat: 3_000_000,
            daily_msat: None,
            per_call_max_msat: Some(per_call),
            days: None,
        })
        .unwrap();
    f.approve(&op).unwrap();
    assert!(f.allowance().unwrap().owner_approval.is_some(), "now a weekly budget");
    let Fixture { dir, svc, .. } = f;
    drop(svc);
    let unsealed = PairingService::open(dir.path(), NODE.into(), true)
        .unwrap()
        .with_standing_allowance(true)
        .with_device_authority_disabled(device::SEED_PASSWORD_NOT_TYPED);
    (dir, client, unsealed)
}

/// A console window on a budget converted to a weekly one keeps paying on a
/// start that cannot seal, and what it counts against the allowance record
/// (here the whole-call offers) is accounting: no write of that start may
/// put the record back as read and forget it, or one call could pay past
/// its cap.
#[test]
fn a_start_that_cannot_seal_keeps_call_offers_counted_on_a_converted_budget() {
    const PER_CALL: u64 = 700_000;
    let (_dir, client, unsealed) = converted_console_window(PER_CALL);
    let store = unsealed.file_path.clone();
    let peer = "aa".repeat(32);
    let offer = |msat| vec![Charge { recipient: peer.clone(), amount_msat: msat }];
    let link = |id: &str| crate::spend_budget::OperationReservationLink {
        operation_id: id.into(),
        execution_id: "attempt".into(),
        readmission: false,
    };
    let hold = crate::spend_budget::CallSpendTerms::new(&peer, "call", 3_000, 500, 199).unwrap();
    let left = PER_CALL - hold.reserved_msat;
    let key = format!("{peer}:call");
    unsealed
        .reserve_call_with_offer(&client, 1, hold, u64::MAX / 4, offer(left), None, link("offer-1"))
        .expect("this start pays from the console window");
    let counted = |file: &PairingFile| file.allowances.get(&client).and_then(|a| a.call_offers_msat.get(&key).copied());
    let on_disk = || counted(&serde_json::from_slice(&std::fs::read(&store).unwrap()).unwrap());
    assert_eq!(counted(&unsealed.lock().file), Some(left), "the offer is counted");
    assert_eq!(on_disk(), Some(left), "and written");
    // Any later write keeps it.
    unsealed.persist(&mut unsealed.lock().file).unwrap();
    unsealed.prune_expired_grants().unwrap();
    assert_eq!(counted(&unsealed.lock().file), Some(left));
    assert_eq!(on_disk(), Some(left));
    // The call is at its cap: one more msat is refused.
    let again = unsealed.reserve_call_offer_spend(&client, 1, offer(1), "call", None, link("offer-2"));
    assert!(matches!(again, Err(BudgetRefusal::PerCall { max_msat: PER_CALL })), "{again:?}");
}

/// A payment the console window makes on a start that cannot seal is
/// recorded in the shared allowance record. No write of that start may put
/// the record back as read and forget the payment identity: the same
/// payment is refused again.
#[test]
fn a_start_that_cannot_seal_and_spends_on_a_console_window_keeps_that_spend() {
    let (_dir, client, unsealed) = converted_console_window(700_000);
    let store = unsealed.file_path.clone();
    let pay = |id: &str| {
        unsealed.reserve_payment(
            &client,
            1,
            vec![Charge { recipient: "bb".repeat(33), amount_msat: 2_000 }],
            vec![id.into()],
        )
    };
    let payment = pay("payment-1").expect("this start pays from the console window");
    unsealed.try_resolve_spend(&payment, &"bb".repeat(33), 2_000).unwrap();
    let consumed = |file: &PairingFile| {
        file.allowances.get(&client).is_some_and(|a| a.consumed_payment_ids.contains_key("payment-1"))
    };
    let on_disk = || consumed(&serde_json::from_slice(&std::fs::read(&store).unwrap()).unwrap());
    assert!(consumed(&unsealed.lock().file), "the record remembers the payment");
    assert!(on_disk(), "and it is written");
    unsealed.persist(&mut unsealed.lock().file).unwrap();
    unsealed.prune_expired_grants().unwrap();
    assert!(consumed(&unsealed.lock().file));
    assert!(on_disk());
    assert!(matches!(pay("payment-1"), Err(BudgetRefusal::DuplicatePayment)));
}

/// A budget dropped because a start that could not seal changed it beyond
/// expiry settling must not let a new approval forget what the week already
/// spent. Open: a dropped budget keeps no record of its week today, and
/// which record to keep is still to be decided.
#[test]
#[ignore = "open design question: a new approval after a dropped budget starts the week again"]
fn a_new_approval_after_a_dropped_budget_does_not_restart_the_week() {
    let f = Fixture::weekly_with_window(false, 3_000_000);
    f.persist();
    let remaining =
        |f: &Fixture| f.svc.allowance_view(&f.requester.client_id).and_then(|v| v.weekly_remaining_msat);
    assert_eq!(remaining(&f), Some(2_000_000));
    let Fixture { dir, svc, owner, requester, key, key_id } = f;
    drop(svc);
    let unsealed = PairingService::open(dir.path(), NODE.into(), true)
        .unwrap()
        .with_device_authority_disabled(device::SEED_PASSWORD_NOT_TYPED);
    {
        let mut inner = unsealed.lock();
        let client = requester.client_id.clone();
        inner
            .file
            .grants
            .retain(|g| !(g.client_id == client && g.granted_by == ALLOWANCE_GRANTED_BY && g.is_live(now())));
        unsealed.persist(&mut inner.file).unwrap();
    }
    drop(unsealed);
    let f = Fixture { svc: open(dir.path(), false), dir, owner, requester, key, key_id };
    assert!(f.allowance().is_none(), "dropped: fail closed");
    let op = f.ask(weekly(3_000_000)).unwrap();
    f.approve(&op).unwrap();
    assert!(
        remaining(&f).is_some_and(|left| left <= 2_000_000),
        "the week already spent 1,000,000 msat: {:?}",
        remaining(&f)
    );
}
