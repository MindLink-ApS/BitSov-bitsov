//! The node-wide daily total: one rolling 24-hour total of 2,500 sats that
//! every allowance window, on every pairing, draws from. Console grants the
//! owner typed stay outside it.
use super::allowance::*;
use super::node_total::*;
use super::*;

const DAY_CAP: u64 = 2_500_000;

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

struct Fixture {
    dir: tempfile::TempDir,
    svc: PairingService,
}

/// An owner-run node with console allowances on.
fn node() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let svc = open_svc(dir.path());
    Fixture { dir, svc }
}

fn open_svc(dir: &std::path::Path) -> PairingService {
    PairingService::open(dir, "identity".into(), true)
        .unwrap()
        .with_standing_allowance(true)
}

impl Fixture {
    /// Pair an app through a ticket carrying the owner's default allowance
    /// (2,500 sats a day, 700 a call) or `terms`.
    fn app(&self, seed: u8, terms: Option<AllowanceTerms>) -> String {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let terms = terms.unwrap_or_else(|| AllowanceTerms::owner_defaults(now()));
        self.svc
            .create_ticket_remote_pairing_with_allowance(
                &format!("app {seed}"),
                &hex::encode(key.verifying_key().to_bytes()),
                &[seed.wrapping_add(1); 32],
                &format!("ticket-{seed}"),
                Some(&terms),
            )
            .unwrap()
            .client_id
    }

    /// The app asks for a window of `budget_msat` at `at`, straight against
    /// its allowance.
    fn window_at(&self, client_id: &str, budget_msat: u64, at: i64) -> Result<String, NoWindow> {
        let mut inner = self.svc.lock();
        let client = inner.file.clients.iter().find(|c| c.client_id == client_id).unwrap().clone();
        let terms = GrantTerms::new(budget_msat)
            .per_call(budget_msat.min(PER_CALL))
            .for_secs(3_600);
        self.svc
            .open_allowance_window(&mut inner, &client, &[Scope::Spend], &terms, at)
            .unwrap()
            .map(|op| op.op_id)
    }

    fn window(&self, client_id: &str, budget_msat: u64) -> Result<String, NoWindow> {
        self.window_at(client_id, budget_msat, now())
    }

    /// The app reserves a payment of `msat` from its live window.
    fn pay(&self, client_id: &str, msat: u64, id: &str) -> Result<Reservation, BudgetRefusal> {
        let epoch = self.svc.lock().file.clients.iter().find(|c| c.client_id == client_id).unwrap().epoch;
        let charge = Charge { recipient: "bb".repeat(33), amount_msat: msat };
        self.svc.reserve_payment(client_id, epoch, vec![charge], vec![id.into()])
    }

    fn room(&self) -> u64 {
        self.svc.lock().file.node_total_room(now())
    }

    fn reopen(self) -> Self {
        let Fixture { dir, svc } = self;
        drop(svc);
        let svc = open_svc(dir.path());
        Fixture { dir, svc }
    }
}

const PER_CALL: u64 = 700_000;

fn full(remaining_msat: u64) -> Result<String, NoWindow> {
    Err(NoWindow::NodeDailyTotal { remaining_msat })
}

#[test]
fn two_apps_share_one_daily_total() {
    let f = node();
    let a = f.app(1, None);
    let b = f.app(3, None);
    assert_eq!(f.room(), DAY_CAP);
    f.window(&a, 2_000_000).expect("app A opens a window inside its own cap");
    assert_eq!(f.room(), 500_000);
    // App B has its own cap of 2,500 untouched, but the node has 500 left.
    assert_eq!(f.window(&b, 1_000_000), full(500_000));
    f.window(&b, 500_000).expect("what is left of the total");
    assert_eq!(f.room(), 0);
    // A renewal counts what the earlier window used (nothing here), so app
    // B gets its 500 again, and no more.
    assert_eq!(f.window(&b, 600_000), full(500_000));
    // Both pairings' own ledgers still show their own room.
    let inner = f.svc.lock();
    assert_eq!(inner.file.allowances[&b].remaining_msat(now()), 2_000_000);
}

#[test]
fn the_total_holds_across_a_restart() {
    let f = node();
    let a = f.app(1, None);
    let b = f.app(3, None);
    f.window(&a, 2_000_000).unwrap();
    let f = f.reopen();
    assert_eq!(f.window(&b, 1_000_000), full(500_000));
    let raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(f.dir.path().join("pairing/clients.json")).unwrap()).unwrap();
    assert_eq!(raw["version"], PAIRING_FILE_VERSION);
    assert_eq!(raw["daily_total"]["entries"].as_array().map(Vec::len), Some(1));
}

/// A fresh pairing starts a fresh ledger of its own; revoking the old one,
/// or pairing again, never gives back what its windows spent.
#[test]
fn revoking_or_re_pairing_keeps_what_was_spent() {
    let f = node();
    let a = f.app(1, None);
    f.window(&a, 2_000_000).unwrap();
    f.svc.revoke(&a).unwrap();
    let again = f.app(5, None);
    assert_eq!(f.window(&again, 1_000_000), full(500_000));
    f.window(&again, 500_000).unwrap();
}

/// Renewing a window counts what the earlier window kept, not both budgets.
#[test]
fn renewing_a_window_does_not_count_it_twice() {
    let f = node();
    let a = f.app(1, None);
    f.window(&a, 1_000_000).unwrap();
    f.window(&a, 1_000_000).expect("the earlier window used nothing");
    assert_eq!(f.room(), 1_500_000);
}

/// A console grant is the owner's own decision at the box: it neither draws
/// from the total nor is refused by it.
#[test]
fn a_console_grant_stays_outside_the_total() {
    let f = node();
    let a = f.app(1, None);
    let b = f.app(3, None);
    {
        let mut inner = f.svc.lock();
        let epoch = inner.file.clients.iter().find(|c| c.client_id == a).unwrap().epoch;
        let at = now();
        inner.file.grants.push(SpendGrant {
            owner_approval: None,
            op_id: "console-window".into(),
            client_id: a.clone(),
            scopes: vec![Scope::Spend],
            granted_at: at,
            expires_at: at + 3_600,
            identity_fingerprint: "identity".into(),
            epoch,
            granted_by: "cli".into(),
            budget: Some(GrantBudget::from_terms(&GrantTerms::new(10_000_000))),
            ended: None,
        });
        f.svc.persist(&mut inner.file).unwrap();
    }
    assert_eq!(f.room(), DAY_CAP, "10,000 sats typed at the console draw nothing");
    f.window(&b, DAY_CAP).expect("the other app still has the whole total");
    assert_eq!(f.room(), 0);
    // The console grant is untouched by a full total.
    let inner = f.svc.lock();
    let console = inner.file.grants.iter().find(|g| g.op_id == "console-window").unwrap();
    assert!(console.is_live(now()));
    assert_eq!(console.budget.as_ref().unwrap().budget_msat, 10_000_000);
}

/// A window opened while the clock was set back still counts: it joins the
/// total when it opens, never by comparing its time with the clock.
#[test]
fn a_window_opened_with_the_clock_set_back_still_counts() {
    let f = node();
    let a = f.app(1, None);
    let b = f.app(3, None);
    let t = now();
    f.window_at(&a, 2_000_000, t - 3_000).expect("clock fifty minutes behind");
    assert_eq!(f.window_at(&b, 1_000_000, t), full(500_000));
    let f = f.reopen();
    assert_eq!(f.window_at(&b, 1_000_000, t), full(500_000), "and after a restart");
}

/// Ended entries are merged once they stop counting, at the latest of their
/// ends: a clock that jumped forward and comes back finds them counting.
#[test]
fn a_clock_that_jumps_forward_and_back_forgets_nothing() {
    let t = now();
    let mut file = PairingFile {
        daily_total: Some(NodeDailyTotal {
            entries: vec![
                TotalEntry { op_id: "a".into(), client_id: "x".into(), opened_at: t - 600, committed_msat: 1_500_000, ended_at: Some(t - 60) },
                TotalEntry { op_id: "b".into(), client_id: "y".into(), opened_at: t - 300, committed_msat: 900_000, ended_at: Some(t) },
            ],
            seal: None,
        }),
        ..PairingFile::default()
    };
    file.settle_node_total(t + 3 * 86_400);
    let total = file.daily_total.clone().unwrap();
    assert_eq!(total.entries.len(), 1, "merged, not dropped");
    assert_eq!(total.room(&Default::default(), t + 3 * 86_400), DAY_CAP);
    assert_eq!(total.room(&Default::default(), t + 60), 100_000, "the clock came back");
}

/// What `#693`'s self grant and any other non-console grant call: draw
/// under the pairing lock, then publish. The entry follows the grant.
#[test]
fn another_grant_draws_through_the_hook_and_shares_the_total() {
    let f = node();
    let a = f.app(1, None);
    let b = f.app(3, None);
    let at = now();
    {
        let mut inner = f.svc.lock();
        let epoch = inner.file.clients.iter().find(|c| c.client_id == b).unwrap().epoch;
        inner.file.draw_node_total("self-grant", &b, 2_000_000, at).unwrap();
        inner.file.grants.push(SpendGrant {
            owner_approval: None,
            op_id: "self-grant".into(),
            client_id: b.clone(),
            scopes: vec![Scope::Spend],
            granted_at: at,
            expires_at: at + 3_600,
            identity_fingerprint: "identity".into(),
            epoch,
            granted_by: "device:self".into(),
            budget: Some(GrantBudget::from_terms(&GrantTerms::new(2_000_000))),
            ended: None,
        });
        assert_eq!(
            inner.file.draw_node_total("second", &b, 600_000, at),
            Err(TotalRefusal::Full { remaining_msat: 500_000 })
        );
        f.svc.persist(&mut inner.file).unwrap();
    }
    assert_eq!(f.window(&a, 1_000_000), full(500_000));
    // The grant is revoked: what it could have spent keeps counting.
    f.svc.revoke(&b).unwrap();
    assert_eq!(f.window(&a, 1_000_000), full(500_000));
    let f = f.reopen();
    assert_eq!(f.window(&a, 1_000_000), full(500_000));
}

/// An entry whose grant expired counts what that grant used, not its budget.
#[test]
fn an_expired_grant_counts_what_it_used() {
    let at = now();
    let mut file = PairingFile::default();
    file.draw_node_total("g", "c", 2_000_000, at - 7_200).unwrap();
    let mut budget = GrantBudget::from_terms(&GrantTerms::new(2_000_000));
    budget.used_msat = 300_000;
    file.grants.push(SpendGrant {
        owner_approval: None,
        op_id: "g".into(),
        client_id: "c".into(),
        scopes: vec![Scope::Spend],
        granted_at: at - 7_200,
        expires_at: at - 3_600,
        identity_fingerprint: "identity".into(),
        epoch: 1,
        granted_by: "device:self".into(),
        budget: Some(budget),
        ended: None,
    });
    assert_eq!(file.node_total_room(at), DAY_CAP - 300_000);
}

/// A store from before the total starts from every allowance window that
/// still counts, windows its ledger already merged included.
#[test]
fn an_upgraded_store_starts_from_the_allowance_ledgers() {
    let f = node();
    let a = f.app(1, None);
    let b = f.app(3, None);
    let t = now();
    {
        let mut inner = f.svc.lock();
        inner.file.daily_total = None;
        let book = inner.file.allowances.get_mut(&a).unwrap();
        book.windows.push(AllowanceWindow { op_id: "earlier-windows".into(), opened_at: t - 7_200, committed_msat: 800_000, ended_at: Some(t - 3_600), weekly: false });
        book.windows.push(AllowanceWindow { op_id: "open".into(), opened_at: t - 60, committed_msat: 1_000_000, ended_at: None, weekly: false });
    }
    assert_eq!(f.window(&b, 1_000_000), full(700_000));
    {
        let mut inner = f.svc.lock();
        f.svc.persist(&mut inner.file).unwrap();
    }
    let f = f.reopen();
    assert_eq!(f.window(&b, 1_000_000), full(700_000), "durable after the first write");
}

/// An upgrade that runs while the clock is ahead imports the allowance
/// ledger's merged spending too, even though it does not count then: once
/// the clock is corrected, the shared total counts it again together with
/// the allowance's own cap.
#[test]
fn an_upgrade_with_the_clock_ahead_still_counts_merged_spending_after_a_rollback() {
    let t = now();
    let mut book = StandingAllowance::new(AllowanceTerms::owner_defaults(t - 7_200), SET_BY_CLI, None, 1, "identity", t - 7_200);
    book.windows.push(AllowanceWindow {
        op_id: AGGREGATE_WINDOW.into(),
        opened_at: t - 7_200,
        committed_msat: 2_000_000,
        ended_at: Some(t - 60),
        weekly: false,
    });
    let mut file = PairingFile { daily_total: None, ..PairingFile::default() };
    file.allowances.insert("c".into(), book);
    // The first write after the upgrade, with the clock three days ahead.
    file.settle_node_total(t + 3 * 86_400);
    assert!(file.daily_total.is_some());
    // The clock is corrected.
    let back = t + 60;
    assert_eq!(file.allowances["c"].remaining_msat(back), 500_000);
    assert_eq!(file.node_total_room(back), 500_000);
}

/// On an owner-run node the request still reaches the owner, who may write a
/// console grant outside the total; the app is told why no window opened.
#[test]
fn an_owner_run_node_says_why_and_keeps_the_owner_path() {
    let f = node();
    let a = f.app(1, None);
    let b = f.app(3, None);
    f.window(&a, 2_000_000).unwrap();
    let terms = GrantTerms::new(1_000_000).per_call(PER_CALL).for_secs(3_600);
    let (op, refused) = f
        .svc
        .create_budget_elevation_request_with_refusal(&b, vec![Scope::Spend], Some(terms))
        .unwrap();
    assert_eq!(refused, Some(NoWindow::NodeDailyTotal { remaining_msat: 500_000 }));
    assert!(f.svc.snapshot().pending_elevations.iter().any(|e| e.op_id == op.op_id));
}

#[test]
fn the_refusal_has_its_own_reason() {
    let refusal = PairingRefusal::from(PairingError::NodeDailyTotal { remaining_msat: 1 });
    assert_eq!(refusal.reason, REASON);
    assert_eq!(REASON, "node_daily_total");
}

/// A provider can report a settlement above what was reserved. The live
/// window then counts what it spent, never less: windows that filled the
/// total leave no room for another pairing after the overrun.
#[test]
fn a_settlement_above_its_reservation_raises_a_live_window() {
    let f = node();
    let a = f.app(1, None);
    let b = f.app(3, None);
    f.window(&a, 6_000).unwrap();
    f.window(&b, DAY_CAP - 6_000).unwrap();
    assert_eq!(f.room(), 0);
    let payee = "bb".repeat(33);
    let paid = f.pay(&a, 6_000, "overrun").unwrap();
    f.svc.try_resolve_spend(&paid, &payee, 7_000).unwrap();
    let ledger = f.svc.lock().file.node_total_at(now());
    let window = ledger.entries.iter().find(|e| e.op_id == paid.op_id).unwrap();
    assert_eq!((window.ended_at, window.committed_msat), (None, 7_000), "a live window counts what it spent");
    assert_eq!(ledger.committed_msat(&Default::default(), now()), DAY_CAP + 1_000);
    // App B's own window still has room, but the node is over its total.
    assert!(f.pay(&b, 1_000, "after").is_err());
    let f = f.reopen();
    assert!(f.pay(&b, 1_000, "after restart").is_err());
}

/// A renewal keeps what the earlier window spent, a settlement above its
/// reservation included: the overrun is not handed back to the total, so
/// another pairing cannot spend it again, before or after a restart.
#[test]
fn a_renewal_keeps_a_settled_overrun_in_the_total() {
    let f = node();
    let a = f.app(1, None);
    let b = f.app(3, None);
    let c = f.app(5, None);
    let first = f.window(&a, 6_000).unwrap();
    f.window(&b, DAY_CAP - 9_000).unwrap();
    assert_eq!(f.room(), 3_000);
    let payee = "bb".repeat(33);
    let paid = f.pay(&a, 6_000, "overrun").unwrap();
    f.svc.try_resolve_spend(&paid, &payee, 7_000).unwrap();
    assert_eq!(f.room(), 2_000);
    // A's next window renews the first one, which keeps all 7,000 it spent.
    let renewed = f.window(&a, 1_000).unwrap();
    assert_ne!(renewed, first);
    let counted = |f: &Fixture| {
        let ledger = f.svc.lock().file.node_total_at(now());
        ledger.entries.iter().find(|e| e.op_id == first).map(|e| e.committed_msat)
    };
    assert_eq!(counted(&f), Some(7_000), "the renewal reset the overrun");
    assert_eq!(f.room(), 1_000);
    // Another pairing cannot take the overrun back.
    assert_eq!(f.window(&c, 2_000), full(1_000));
    let f = f.reopen();
    assert_eq!(counted(&f), Some(7_000), "restart");
    assert_eq!(f.room(), 1_000);
    assert_eq!(f.window(&c, 2_000), full(1_000));
}

/// A window that ends with a settlement above its reservation keeps the
/// overrun in the total once its grant is gone, across a restart.
#[test]
fn an_ended_window_keeps_a_settled_overrun_in_the_total() {
    let f = node();
    let a = f.app(1, None);
    let first = f.window(&a, 6_000).unwrap();
    let payee = "bb".repeat(33);
    let paid = f.pay(&a, 6_000, "overrun").unwrap();
    f.svc.try_resolve_spend(&paid, &payee, 7_000).unwrap();
    {
        let mut inner = f.svc.lock();
        let past = now() - 10;
        for g in inner.file.grants.iter_mut().filter(|g| g.op_id == first) {
            g.expires_at = past;
        }
        f.svc.persist(&mut inner.file).unwrap();
        inner.file.grants.retain(|g| g.op_id != first);
        f.svc.persist(&mut inner.file).unwrap();
    }
    assert_eq!(f.room(), DAY_CAP - 7_000);
    let f = f.reopen();
    assert_eq!(f.room(), DAY_CAP - 7_000, "restart");
}

/// With the total used up, a 1-sat window does not open: not on a pairing
/// without a window, nor on one whose window spent all it had, before or
/// after a restart. Only a pairing whose own live window still holds unspent
/// budget can renew it, and the renewal moves that budget, never adds to
/// the total.
#[test]
fn no_window_opens_with_the_total_used_up() {
    let f = node();
    let a = f.app(1, None);
    let ai = f.app(3, None);
    let fresh = f.app(5, None);
    f.window(&a, DAY_CAP - PER_CALL).unwrap();
    f.window(&ai, PER_CALL).unwrap();
    assert_eq!(f.room(), 0);
    let payee = "bb".repeat(33);
    let paid = f.pay(&ai, PER_CALL, "all of it").unwrap();
    f.svc.try_resolve_spend(&paid, &payee, PER_CALL).unwrap();
    assert_eq!(f.window(&ai, 1_000), full(0), "spent window renewed past the total");
    assert_eq!(f.window(&fresh, 1_000), full(0), "new pairing opened past the total");
    assert_eq!(f.room(), 0);
    let f = f.reopen();
    assert_eq!(f.window(&ai, 1_000), full(0), "restart");
    assert_eq!(f.window(&fresh, 1_000), full(0), "restart");
    // The pairing with unspent budget renews within it: the total is unchanged.
    f.window(&a, 1_000).expect("renews its own unspent window");
    let ledger = f.svc.lock().file.node_total_at(now());
    assert_eq!(ledger.committed_msat(&Default::default(), now()), PER_CALL + 1_000);
    assert!(ledger.committed_msat(&Default::default(), now()) <= DAY_CAP);
}
