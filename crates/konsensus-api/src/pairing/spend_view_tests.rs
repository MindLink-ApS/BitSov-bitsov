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
    let dir = tempfile::tempdir().unwrap();
    let console = Console::default();
    let service = PairingService::open(dir.path(), "identity".into(), true)
        .unwrap()
        .with_owner_console(Box::new(console.clone()))
        .without_stdout_code()
        .with_call_continuity(continuity);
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
    grant_with(fx, GrantTerms::new(BUDGET))
}

/// The owner writes a spend grant on `terms`, replacing any earlier one.
fn grant_with(fx: &Fx, terms: GrantTerms) -> SpendGrant {
    let op = fx.service.create_elevation_request(&fx.client, vec![Scope::Spend]).unwrap();
    let phrase = fx.console.confirmation(&grant_confirmation_phrase(&op));
    fx.service.grant_elevation(&op.op_id, &phrase, terms).unwrap()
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

/// Two grants pay at once only one way: a live owner grant blocks windows
/// (`NoWindow::OwnerWindow`) and replaces every earlier grant, so the second
/// part is an owner grant that expired while its call still holds (continuity
/// on), next to a window the app opened from its standing allowance after.
#[test]
fn a_call_still_held_by_an_expired_grant_and_an_allowance_window_are_two_parts_that_make_the_sum() {
    let dir = tempfile::tempdir().unwrap();
    let console = Console::default();
    let service = PairingService::open(dir.path(), "identity".into(), true)
        .unwrap()
        .with_owner_console(Box::new(console.clone()))
        .without_stdout_code()
        .with_call_continuity(true)
        .with_standing_allowance(true);
    let key = ed25519_dalek::SigningKey::from_bytes(&[31; 32]);
    let terms = allowance::AllowanceTerms::owner_defaults(chrono::Utc::now().timestamp());
    let client = service
        .create_ticket_remote_pairing_with_allowance(
            "app",
            &hex::encode(key.verifying_key().to_bytes()),
            &[32; 32],
            "ticket-code",
            Some(&terms),
        )
        .unwrap();
    let fx = Fx { _dir: dir, service, console, client: client.client_id, other: String::new(), epoch: client.epoch };
    let g = grant(&fx);
    let call = CallSpendTerms::new(&peer(), "c1", PRICE, 0, 5).unwrap();
    fx.service.reserve_call_spend(&fx.client, fx.epoch, call, 1_000_000).unwrap();
    let held = own(&fx).held_msat.unwrap();
    assert!(held > 0);
    // The owner grant runs out while the call still holds.
    let expired_at = {
        let mut inner = fx.service.lock_without_cleanup();
        let now = chrono::Utc::now().timestamp();
        let grant = inner.file.grants.iter_mut().find(|x| x.op_id == g.op_id).unwrap();
        let length = grant.expires_at - grant.granted_at;
        grant.expires_at = now - 1;
        grant.granted_at = grant.expires_at - length;
        grant.expires_at
    };
    let ask = GrantTerms::new(3_000).per_call(3_000).for_secs(MAX_SPEND_GRANT_TTL_SECS);
    let op = fx.service.create_budget_elevation_request(&fx.client, vec![Scope::Spend], Some(ask)).unwrap();
    let window = {
        let inner = fx.service.lock();
        let mine: Vec<_> = inner.file.grants.iter().filter(|x| x.client_id == fx.client).cloned().collect();
        let now = chrono::Utc::now().timestamp();
        let owner = mine.iter().find(|x| x.op_id == g.op_id).expect("precondition: the expired grant is kept");
        assert!(owner.continues_call(now), "precondition: it still funds the call");
        let window = mine.into_iter().find(|x| x.op_id == op.op_id).expect("precondition: a window opened at once");
        assert!(window.is_live(now));
        assert_eq!(window.granted_by, allowance::ALLOWANCE_GRANTED_BY);
        window
    };
    let view = own(&fx);
    assert_eq!(view.parts.len(), 2, "{view:?}");
    let part = view.parts.iter().find(|p| p.source == SpendSource::Allowance).expect("the window");
    assert_eq!((part.remaining_msat, part.held_msat, part.expires_at), (3_000, 0, window.expires_at));
    let owner = view.parts.iter().find(|p| p.source == SpendSource::Grant).expect("the owner grant");
    assert_eq!((owner.remaining_msat, owner.held_msat, owner.expires_at), (0, held, expired_at));
    assert_eq!(view.remaining_msat, Some(view.parts.iter().map(|p| p.remaining_msat).sum()));
    assert_eq!(view.held_msat, Some(view.parts.iter().map(|p| p.held_msat).sum()));
    assert_eq!(view.expires_at, Some(window.expires_at), "only the window is live");
    assert_eq!(view.continues_call_until, Some(expired_at + CALL_CONTINUITY_MAX_SECS));
}

/// A grant replaced while a call block was in flight, by one too small to
/// carry the call, stays only to settle that block. What it still has
/// reserved can leave until then, so it is held, and goes when it settles.
#[test]
fn a_block_in_flight_on_a_replaced_grant_is_held_until_it_settles() {
    let fx = fixture(true);
    let first = grant(&fx);
    let call = CallSpendTerms::new(&peer(), "c1", PRICE, 0, 5).unwrap();
    fx.service.reserve_call_spend(&fx.client, fx.epoch, call, 1_000_000).unwrap();
    let in_flight = fx.service.draw_call_spend(&fx.client, fx.epoch, &peer(), "c1", 0, PRICE, 0, link("c1-0")).unwrap();
    let next = grant_with(&fx, GrantTerms::new(PRICE));
    // Preconditions: the old grant is kept only to settle its block.
    {
        let inner = fx.service.lock();
        let now = chrono::Utc::now().timestamp();
        let old = inner.file.grants.iter().find(|g| g.op_id == first.op_id).expect("kept to settle");
        assert_eq!(old.ended, Some(GrantEnd::Replaced));
        assert!(!old.is_live(now) && old.settles_replaced_call(now));
        let new = inner.file.grants.iter().find(|g| g.op_id == next.op_id).unwrap();
        assert!(new.is_live(now));
        assert!(new.budget.as_ref().unwrap().call_reservations.is_empty(), "the call did not fit the successor");
    }
    let view = own(&fx);
    assert_eq!(view.parts.len(), 2, "{view:?}");
    let settling = view.parts.iter().find(|p| p.remaining_msat == 0).expect("the settling part");
    assert_eq!(settling.held_msat, PRICE);
    let live = view.parts.iter().find(|p| p.remaining_msat > 0).expect("the new grant");
    assert_eq!((live.remaining_msat, live.held_msat, live.expires_at), (PRICE, 0, next.expires_at));
    assert_eq!(view.held_msat, Some(PRICE), "the block in flight can still leave");
    assert_eq!(view.remaining_msat, Some(PRICE), "only the new grant can still reserve");
    assert_eq!(view.expires_at, Some(next.expires_at));
    assert_eq!(view.continues_call_until, None, "its call was closed");
    // The block settles unpaid: the old grant goes, and nothing is held.
    fx.service.try_resolve_spend(&in_flight, &peer(), 0).unwrap();
    fx.service.try_resolve_spend(&in_flight, &peer(), 0).unwrap();
    let view = own(&fx);
    assert_eq!(view.parts.len(), 1, "{view:?}");
    assert_eq!(view.held_msat, Some(0));
    assert_eq!(view.remaining_msat, Some(PRICE));
}
