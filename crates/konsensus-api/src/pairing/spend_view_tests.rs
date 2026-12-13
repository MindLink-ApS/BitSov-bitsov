//! The `spend` of a device-list row (`PairingService::spend_for_row`): who
//! sees it, and that every figure is an upper bound that counts each msat once.
use super::spend_view::{SpendSource, SpendView};
use super::*;
use crate::spend_budget::{CallSpendTerms, OperationReservationLink};

#[derive(Clone, Default)]
struct Console(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl io::Write for Console {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Console {
    fn confirmation(&self, label: &str) -> String {
        let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        text.lines()
            .rfind(|line| line.starts_with(&format!("{label} CODE ")))
            .expect("owner confirmation")
            .to_owned()
    }
}

const BUDGET: u64 = 100_000;
const PRICE: u64 = 1_000;

struct Fx {
    _dir: tempfile::TempDir,
    service: PairingService,
    console: Console,
    client: String,
    other: String,
    epoch: u64,
}

fn peer() -> String {
    "aa".repeat(32)
}

fn fixture(continuity: bool) -> Fx {
    fixture_with(continuity, false)
}

/// With `allowance`, windows opened from a console allowance authorize spend.
fn fixture_with(continuity: bool, allowance: bool) -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let console = Console::default();
    let service = PairingService::open(dir.path(), "identity".into(), true)
        .unwrap()
        .with_owner_console(Box::new(console.clone()))
        .without_stdout_code()
        .with_call_continuity(continuity)
        .with_standing_allowance(allowance);
    let key = ed25519_dalek::SigningKey::from_bytes(&[12; 32]);
    let client = service
        .create_verified_remote_pairing("app", &hex::encode(key.verifying_key().to_bytes()), &[13; 32])
        .unwrap();
    // The remote window takes one pairing; a second row goes straight into
    // the store, as another device approved earlier would be.
    let other = {
        let mut inner = service.lock_without_cleanup();
        let mut row = client.clone();
        row.client_id = "other-device".into();
        row.name = "other".into();
        inner.file.clients.push(row.clone());
        row.client_id
    };
    Fx { _dir: dir, service, console, client: client.client_id, other, epoch: client.epoch }
}

fn grant(fx: &Fx) -> SpendGrant {
    let op = fx.service.create_elevation_request(&fx.client, vec![Scope::Spend]).unwrap();
    let phrase = fx.console.confirmation(&grant_confirmation_phrase(&op));
    fx.service.grant_elevation(&op.op_id, &phrase, GrantTerms::new(BUDGET)).unwrap()
}

fn link(id: &str) -> OperationReservationLink {
    OperationReservationLink { operation_id: id.into(), execution_id: "attempt".into(), readmission: false }
}

fn own(fx: &Fx) -> SpendView {
    fx.service
        .spend_for_row(ListViewer::Pairing(&fx.client), &fx.client)
        .expect("own row shows spend")
        .expect("a live grant")
}

fn used(fx: &Fx) -> u64 {
    let inner = fx.service.lock_without_cleanup();
    inner.file.grants.iter().filter(|g| g.client_id == fx.client).filter_map(|g| g.budget.as_ref()).map(|b| b.used_msat).sum()
}

#[test]
fn spend_shows_on_own_row_and_to_the_owner_only() {
    let fx = fixture(false);
    grant(&fx);
    // Preconditions: a box with no owner device key, where the other device
    // is a plain pairing that still sees the whole list, and the app holds a
    // live grant.
    {
        let inner = fx.service.lock_without_cleanup();
        assert_eq!(fx.service.owner_device_keys(&inner).count(), 0);
        assert!(inner.file.clients.iter().any(|c| c.client_id == fx.other));
        let now = chrono::Utc::now().timestamp();
        assert!(inner.file.grants.iter().any(|g| g.client_id == fx.client && g.is_live(now)));
        assert!(!inner.file.grants.iter().any(|g| g.client_id == fx.other));
    }
    assert!(fx.service.is_owner_view(ListViewer::Pairing(&fx.other)), "no key: the list stays open");
    assert!(fx.service.spend_for_row(ListViewer::Pairing(&fx.client), &fx.client).is_some());
    assert!(fx.service.spend_for_row(ListViewer::Owner, &fx.client).is_some());
    // A box with no owner device key: the list stays open, the spend does not.
    assert_eq!(fx.service.spend_for_row(ListViewer::Pairing(&fx.other), &fx.client), None);
    assert_eq!(fx.service.spend_for_row(ListViewer::Unbound, &fx.client), None);
    // Shown but nothing to pay: null, not absent.
    assert_eq!(fx.service.spend_for_row(ListViewer::Pairing(&fx.other), &fx.other), Some(None));
}

#[test]
fn a_fresh_grant_shows_its_whole_budget_and_nothing_held() {
    let fx = fixture(false);
    let g = grant(&fx);
    let view = own(&fx);
    assert_eq!(view.remaining_msat, Some(BUDGET));
    assert_eq!(view.held_msat, Some(0));
    assert_eq!(view.expires_at, Some(g.expires_at));
    assert_eq!(view.continues_call_until, None);
    assert_eq!(view.allowance, None);
}

#[test]
fn a_pending_payment_is_held_and_no_longer_remaining() {
    let fx = fixture(false);
    grant(&fx);
    fx.service
        .reserve_operation_spend(&fx.client, fx.epoch, vec![Charge { recipient: peer(), amount_msat: 10 }], link("m"))
        .unwrap();
    let view = own(&fx);
    assert_eq!(view.held_msat, Some(10));
    assert_eq!(view.remaining_msat, Some(BUDGET - used(&fx)));
    assert!(view.held_msat.unwrap() <= used(&fx));
}

#[test]
fn a_call_block_in_flight_is_held_once() {
    let fx = fixture(true);
    grant(&fx);
    let terms = CallSpendTerms::new(&peer(), "c1", PRICE, 0, 5).unwrap();
    fx.service.reserve_call_spend(&fx.client, fx.epoch, terms, 1_000_000).unwrap();
    let admitted = own(&fx).held_msat.unwrap();
    assert!(admitted > 0);
    assert_eq!(admitted, used(&fx), "nothing settled yet: all of it is held");
    let block0 = fx.service.draw_call_spend(&fx.client, fx.epoch, &peer(), "c1", 0, PRICE, 0, link("c1-0")).unwrap();
    assert_eq!(own(&fx).held_msat, Some(admitted), "a block in flight is part of its hold, not extra");
    assert!(own(&fx).continues_call_until.is_some());
    // Block 0 settles at its price and leaves the hold. `held` is now below
    // `used`, so the cap no longer hides a block in flight counted twice.
    fx.service.with_call_spend_authority(&block0, Some((&peer(), "c1")), || ()).unwrap();
    fx.service.try_resolve_spend(&block0, &peer(), PRICE).unwrap();
    let settled = own(&fx).held_msat.unwrap();
    assert_eq!(settled + PRICE, admitted, "the paid block left the hold once");
    fx.service.draw_call_spend(&fx.client, fx.epoch, &peer(), "c1", 1, PRICE, 0, link("c1-1")).unwrap();
    assert_eq!(own(&fx).held_msat, Some(settled), "the next block in flight is still counted once");
    assert!(settled < used(&fx));
}

#[test]
fn a_call_past_its_grant_shows_only_what_it_still_holds() {
    for continuity in [true, false] {
        let fx = fixture(continuity);
        let g = grant(&fx);
        let terms = CallSpendTerms::new(&peer(), "c1", PRICE, 0, 5).unwrap();
        fx.service.reserve_call_spend(&fx.client, fx.epoch, terms, 1_000_000).unwrap();
        let held = own(&fx).held_msat.unwrap();
        let expires_at;
        {
            let mut inner = fx.service.lock_without_cleanup();
            let now = chrono::Utc::now().timestamp();
            let grant = inner.file.grants.iter_mut().find(|x| x.op_id == g.op_id).unwrap();
            let length = grant.expires_at - grant.granted_at;
            grant.expires_at = now - 1;
            grant.granted_at = grant.expires_at - length;
            expires_at = grant.expires_at;
        }
        let row = fx.service.spend_for_row(ListViewer::Pairing(&fx.client), &fx.client).unwrap();
        if continuity {
            let view = row.expect("the call still holds");
            assert_eq!(view.remaining_msat, Some(0));
            assert_eq!(view.held_msat, Some(held));
            assert_eq!(view.expires_at, None);
            assert_eq!(view.continues_call_until, Some(expires_at + CALL_CONTINUITY_MAX_SECS));
        } else {
            assert_eq!(row, None, "without continuity an expired grant pays nothing");
        }
    }
}

#[test]
fn two_live_grants_are_summed() {
    let fx = fixture(false);
    let g = grant(&fx);
    {
        let mut inner = fx.service.lock_without_cleanup();
        let mut second = g.clone();
        second.op_id = "second".into();
        second.expires_at = g.expires_at - 60;
        inner.file.grants.push(second);
    }
    let view = own(&fx);
    assert_eq!(view.remaining_msat, Some(2 * BUDGET));
    assert_eq!(view.expires_at, Some(g.expires_at), "the latest end");
}

#[test]
fn an_owner_grant_and_an_allowance_window_are_two_parts_that_make_the_sum() {
    let fx = fixture_with(false, true);
    let g = grant(&fx);
    fx.service
        .reserve_operation_spend(&fx.client, fx.epoch, vec![Charge { recipient: peer(), amount_msat: 10 }], link("m"))
        .unwrap();
    {
        let mut inner = fx.service.lock_without_cleanup();
        let mut window = g.clone();
        window.op_id = "window".into();
        window.granted_by = allowance::ALLOWANCE_GRANTED_BY.into();
        window.owner_approval = None;
        window.expires_at = g.expires_at - 60;
        let budget = window.budget.as_mut().unwrap();
        budget.budget_msat = 3_000;
        budget.used_msat = 0;
        budget.pending.clear();
        budget.operation_links.clear();
        inner.file.grants.push(window);
    }
    assert!(fx.service.allowance_windows_honoured(), "precondition: open windows authorize spend");
    let view = own(&fx);
    let sources: Vec<_> = view.parts.iter().map(|p| p.source).collect();
    assert_eq!(view.parts.len(), 2, "{view:?}");
    assert!(sources.contains(&SpendSource::Grant) && sources.contains(&SpendSource::Allowance), "{sources:?}");
    let window = view.parts.iter().find(|p| p.source == SpendSource::Allowance).unwrap();
    assert_eq!((window.remaining_msat, window.held_msat, window.expires_at), (3_000, 0, g.expires_at - 60));
    let owner = view.parts.iter().find(|p| p.source == SpendSource::Grant).unwrap();
    assert_eq!((owner.held_msat, owner.expires_at), (10, g.expires_at));
    assert_eq!(view.remaining_msat, Some(view.parts.iter().map(|p| p.remaining_msat).sum()));
    assert_eq!(view.held_msat, Some(view.parts.iter().map(|p| p.held_msat).sum()));
}
