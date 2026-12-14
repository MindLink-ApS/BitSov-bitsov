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
    // With a block of that call already sent, the grant still continues the
    // call: it is not merely settling, so the call's end is still shown.
    for (continuity, block_sent) in [(true, false), (true, true), (false, false)] {
        let fx = fixture(continuity);
        let g = grant(&fx);
        let terms = CallSpendTerms::new(&peer(), "c1", PRICE, 0, 5).unwrap();
        fx.service.reserve_call_spend(&fx.client, fx.epoch, terms, 1_000_000).unwrap();
        if block_sent {
            fx.service.draw_call_spend(&fx.client, fx.epoch, &peer(), "c1", 0, PRICE, 0, link("c1-0")).unwrap();
        }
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
            assert_eq!(view.continues_call_until, Some(expires_at + CALL_CONTINUITY_MAX_SECS), "block sent: {block_sent}");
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
        assert!(!old.is_live(now) && old.settles_in_flight_block(now));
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

/// How a grant ends while a block of its call is already on its way.
#[derive(Debug, Clone, Copy)]
enum EndWith {
    /// A new owner grant, with continuity off: nothing is carried.
    Replace,
    /// The owner revokes the pairing's grants.
    Revoke,
}

/// With continuity off a replace, and with or without it a revoke, used to
/// drop the old budget and with it the block already sent: it could still
/// settle and pay, booked on nothing, and `held` read low. Now that block
/// stays reserved on the grant that reserved it, which authorizes nothing
/// else, and is booked there once when it settles.
#[test]
fn a_block_already_sent_stays_booked_on_its_grant_through_replace_and_revoke() {
    for how in [EndWith::Replace, EndWith::Revoke] {
        let fx = fixture(false);
        let first = grant(&fx);
        let call = CallSpendTerms::new(&peer(), "c1", PRICE, 0, 5).unwrap();
        fx.service.reserve_call_spend(&fx.client, fx.epoch, call, 1_000_000).unwrap();
        let in_flight = fx.service.draw_call_spend(&fx.client, fx.epoch, &peer(), "c1", 0, PRICE, 0, link("c1-0")).unwrap();
        let next = match how {
            EndWith::Replace => Some(grant_with(&fx, GrantTerms::new(PRICE))),
            EndWith::Revoke => {
                fx.service.revoke_grants(Some(&fx.client)).unwrap();
                None
            }
        };
        let case = format!("{how:?}");
        // The old grant is kept only to settle the block: its call is
        // closed, nothing new is drawn or dispatched on it.
        {
            let inner = fx.service.lock();
            let now = chrono::Utc::now().timestamp();
            let old = inner.file.grants.iter().find(|g| g.op_id == first.op_id).expect("kept to settle");
            assert!(!old.is_live(now) && old.settles_in_flight_block(now), "{case}");
            let budget = old.budget.as_ref().unwrap();
            assert!(budget.call_reservations.values().all(|c| c.closed), "{case}: its call is closed");
            assert_eq!(budget.pending.keys().collect::<Vec<_>>(), vec![&in_flight.id], "{case}: only the block");
        }
        assert!(fx.service.draw_call_spend(&fx.client, fx.epoch, &peer(), "c1", 1, PRICE, 0, link("c1-1")).is_err(), "{case}");
        assert!(fx.service.with_call_spend_authority(&in_flight, Some((&peer(), "c1")), || ()).is_err(), "{case}");
        let view = own(&fx);
        assert_eq!(view.held_msat, Some(PRICE), "{case}: the block already sent can still leave");
        let settling = view.parts.iter().find(|p| p.held_msat == PRICE).expect("the settling part");
        assert_eq!(settling.remaining_msat, 0, "{case}");
        assert_eq!(view.remaining_msat, Some(if next.is_some() { PRICE } else { 0 }), "{case}");
        // The block is counted in `used` on the grant that reserved it from
        // its draw, and nowhere else.
        {
            let inner = fx.service.lock_without_cleanup();
            let used = |op: &str| inner.file.grants.iter().find(|g| g.op_id == op).and_then(|g| g.budget.as_ref()).map(|b| b.used_msat);
            assert_eq!(used(&first.op_id), Some(PRICE), "{case}: the block is booked on the old grant");
            if let Some(next) = &next {
                assert_eq!(used(&next.op_id), Some(0), "{case}: and not on the new one");
            }
        }
        // It settles at its price, once, on that grant: the settle clears its
        // only reservation, so the grant goes at once; the new one is untouched.
        fx.service.try_resolve_spend(&in_flight, &peer(), PRICE).unwrap();
        fx.service.try_resolve_spend(&in_flight, &peer(), PRICE).unwrap();
        {
            let inner = fx.service.lock_without_cleanup();
            assert!(inner.file.grants.iter().filter_map(|g| g.budget.as_ref()).all(|b| !b.pending.contains_key(&in_flight.id)),
                "{case}: the block is in no pending entry anywhere");
            if let Some(next) = &next {
                let used = inner.file.grants.iter().find(|g| g.op_id == next.op_id).and_then(|g| g.budget.as_ref()).map(|b| b.used_msat);
                assert_eq!(used, Some(0), "{case}: the settle never lands on the new grant");
            }
        }
        // Settled, the old grant goes and nothing is held.
        let view = fx.service.spend_for_row(ListViewer::Pairing(&fx.client), &fx.client).unwrap();
        assert!(fx.service.lock().file.grants.iter().all(|g| g.op_id != first.op_id), "{case}: the ended grant went");
        assert_eq!(view.map(|v| v.held_msat), match how {
            EndWith::Replace => Some(Some(0)),
            EndWith::Revoke => None,
        }, "{case}");
    }
}

/// A payment already sent can stay unresolved far past the longest call (an
/// HTLC lives to its CLTV expiry). The ended grant that reserved it stays
/// until it settles, however late, so the late outcome is still booked once.
#[test]
fn a_block_that_settles_after_the_longest_call_is_still_booked_on_its_grant() {
    let fx = fixture(false);
    let first = grant(&fx);
    let call = CallSpendTerms::new(&peer(), "c1", PRICE, 0, 5).unwrap();
    fx.service.reserve_call_spend(&fx.client, fx.epoch, call, 1_000_000).unwrap();
    let in_flight = fx.service.draw_call_spend(&fx.client, fx.epoch, &peer(), "c1", 0, PRICE, 0, link("c1-0")).unwrap();
    fx.service.revoke_grants(Some(&fx.client)).unwrap();
    {
        let mut inner = fx.service.lock_without_cleanup();
        let now = chrono::Utc::now().timestamp();
        let old = inner.file.grants.iter_mut().find(|g| g.op_id == first.op_id).expect("kept to settle");
        let length = old.expires_at - old.granted_at;
        old.expires_at = now - CALL_CONTINUITY_MAX_SECS - 3_600;
        old.granted_at = old.expires_at - length;
    }
    assert!(fx.service.lock().file.grants.iter().any(|g| g.op_id == first.op_id), "kept past the longest call");
    assert_eq!(own_or_none(&fx).map(|v| v.held_msat), Some(Some(PRICE)));
    {
        let inner = fx.service.lock_without_cleanup();
        let old = inner.file.grants.iter().find(|g| g.op_id == first.op_id).and_then(|g| g.budget.as_ref());
        assert_eq!(old.map(|b| b.used_msat), Some(PRICE), "the block is still booked on the grant that reserved it");
    }
    // The late settle finds it and clears its only reservation: it goes.
    fx.service.try_resolve_spend(&in_flight, &peer(), PRICE).unwrap();
    assert!(fx.service.lock_without_cleanup().file.grants.iter().filter_map(|g| g.budget.as_ref())
        .all(|b| !b.pending.contains_key(&in_flight.id)),
        "the block is in no pending entry anywhere");
    assert!(fx.service.lock().file.grants.iter().all(|g| g.op_id != first.op_id), "then it goes");
}

fn own_or_none(fx: &Fx) -> Option<SpendView> {
    fx.service.spend_for_row(ListViewer::Pairing(&fx.client), &fx.client).flatten()
}

/// A grant that simply runs out (continuity off) while a block of its call is
/// already on its way: kept, inert, until that block settles, booked there
/// once; its call is closed, so nothing new is drawn. One that runs out with
/// nothing in flight goes as before.
#[test]
fn a_grant_that_expires_with_a_block_already_sent_keeps_it_until_it_settles() {
    for in_flight in [true, false] {
        let fx = fixture(false);
        let first = grant(&fx);
        let call = CallSpendTerms::new(&peer(), "c1", PRICE, 0, 5).unwrap();
        fx.service.reserve_call_spend(&fx.client, fx.epoch, call, 1_000_000).unwrap();
        let block = in_flight.then(|| {
            fx.service.draw_call_spend(&fx.client, fx.epoch, &peer(), "c1", 0, PRICE, 0, link("c1-0")).unwrap()
        });
        {
            let mut inner = fx.service.lock_without_cleanup();
            let now = chrono::Utc::now().timestamp();
            let g = inner.file.grants.iter_mut().find(|g| g.op_id == first.op_id).unwrap();
            let length = g.expires_at - g.granted_at;
            g.expires_at = now - 1;
            g.granted_at = g.expires_at - length;
        }
        let case = format!("in_flight={in_flight}");
        let Some(block) = block else {
            assert!(fx.service.lock().file.grants.is_empty(), "{case}: nothing in flight, it goes as before");
            assert!(fx.service.reload_from_disk().unwrap().grants.is_empty(), "{case}");
            continue;
        };
        {
            let inner = fx.service.lock();
            let now = chrono::Utc::now().timestamp();
            let kept = inner.file.grants.iter().find(|g| g.op_id == first.op_id).expect("kept to settle");
            assert!(!kept.is_live(now) && kept.settles_in_flight_block(now), "{case}");
            assert_eq!(kept.ended, Some(GrantEnd::Expired), "{case}");
            let budget = kept.budget.as_ref().unwrap();
            assert!(budget.call_reservations.values().all(|c| c.closed), "{case}: its call is closed");
            assert_eq!(budget.pending.keys().collect::<Vec<_>>(), vec![&block.id], "{case}: only the block");
            assert_eq!(budget.used_msat, PRICE, "{case}: the block is booked here");
        }
        let on_disk = fx.service.reload_from_disk().unwrap().grants;
        assert!(on_disk.iter().any(|g| g.op_id == first.op_id), "{case}: the kept state is on disk");
        assert!(fx.service.draw_call_spend(&fx.client, fx.epoch, &peer(), "c1", 1, PRICE, 0, link("c1-1")).is_err(), "{case}");
        assert!(fx.service.with_call_spend_authority(&block, Some((&peer(), "c1")), || ()).is_err(), "{case}");
        let view = own(&fx);
        assert_eq!((view.held_msat, view.remaining_msat, view.continues_call_until), (Some(PRICE), Some(0), None), "{case}");
        fx.service.try_resolve_spend(&block, &peer(), PRICE).unwrap();
        fx.service.try_resolve_spend(&block, &peer(), PRICE).unwrap();
        assert!(fx.service.lock().file.grants.iter().all(|g| g.op_id != first.op_id), "{case}: pruned only after the settle");
    }
}

/// An allowance window renewed while a block of its call is on its way: the
/// payment is reserved on exactly one window, before and after the renewal,
/// and settles once; the donor ends up holding nothing.
#[test]
fn a_window_renewed_mid_block_holds_the_payment_on_exactly_one_window() {
    for continuity in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let console = Console::default();
        let service = PairingService::open(dir.path(), "identity".into(), true)
            .unwrap()
            .with_owner_console(Box::new(console.clone()))
            .without_stdout_code()
            .with_call_continuity(continuity)
            .with_standing_allowance(true);
        let key = ed25519_dalek::SigningKey::from_bytes(&[31; 32]);
        let terms = allowance::AllowanceTerms::owner_defaults(chrono::Utc::now().timestamp());
        let client = service
            .create_ticket_remote_pairing_with_allowance(
                "app", &hex::encode(key.verifying_key().to_bytes()), &[32; 32], "ticket-code", Some(&terms))
            .unwrap();
        let fx = Fx { _dir: dir, service, console, client: client.client_id, other: String::new(), epoch: client.epoch };
        let case = format!("continuity={continuity}");
        let ask = || GrantTerms::new(10_000).per_call(10_000).for_secs(MAX_SPEND_GRANT_TTL_SECS);
        let donor = fx.service.create_budget_elevation_request(&fx.client, vec![Scope::Spend], Some(ask())).unwrap();
        let call = CallSpendTerms::new(&peer(), "c1", PRICE, 0, 5).unwrap();
        fx.service.reserve_call_spend(&fx.client, fx.epoch, call, 1_000_000).unwrap();
        let block = fx.service.draw_call_spend(&fx.client, fx.epoch, &peer(), "c1", 0, PRICE, 0, link("c1-0")).unwrap();
        let renewed = fx.service.create_budget_elevation_request(&fx.client, vec![Scope::Spend], Some(ask())).unwrap();
        assert_ne!(renewed.op_id, donor.op_id, "{case}: precondition, a new window");
        let holders = |fx: &Fx| -> Vec<String> {
            fx.service.lock().file.grants.iter()
                .filter(|g| g.budget.as_ref().is_some_and(|b| b.pending.contains_key(&block.id)))
                .map(|g| g.op_id.clone()).collect()
        };
        let on = holders(&fx);
        assert_eq!(on.len(), 1, "{case}: the block is reserved on exactly one window: {on:?}");
        {
            let inner = fx.service.lock();
            let now = chrono::Utc::now().timestamp();
            // Without continuity the call stays on the donor, which keeps the
            // block; with it, the call may move to the new window, and a
            // donor that handed everything on holds nothing (or is gone).
            let old = inner.file.grants.iter().find(|g| g.op_id == donor.op_id);
            assert!(old.is_some() || on[0] != donor.op_id, "{case}");
            assert!(!continuity || old.is_none_or(|g| !g.is_live(now)), "{case}");
            if !continuity {
                assert_eq!(on[0], donor.op_id, "{case}: without continuity the block stays on the donor");
            }
            if on[0] != donor.op_id {
                let budget = old.and_then(|g| g.budget.as_ref());
                assert!(budget.is_none_or(|b| b.pending.is_empty()), "{case}: the donor holds nothing it handed on");
            }
            exact_ledger(&inner.file, &case);
            // Before the settle, exactly: without continuity the donor's call
            // is closed and only the block (PRICE) stays on it; the new
            // window has nothing. With it, the whole hold moved with the call.
            let used = |op: &str| inner.file.grants.iter().find(|g| g.op_id == op).and_then(|g| g.budget.as_ref()).map(|b| b.used_msat);
            if continuity {
                assert_eq!(used(&renewed.op_id), Some(5 * PRICE), "{case}: the moved hold, block included");
                assert!(used(&donor.op_id).is_none_or(|u| u == 0), "{case}: nothing left on the donor");
            } else {
                assert_eq!(used(&donor.op_id), Some(PRICE), "{case}: only the block, on the donor");
                assert_eq!(used(&renewed.op_id), Some(0), "{case}: nothing on the new window");
            }
        }
        fx.service.try_resolve_spend(&block, &peer(), PRICE).unwrap();
        fx.service.try_resolve_spend(&block, &peer(), PRICE).unwrap();
        assert!(holders(&fx).is_empty(), "{case}: settled once, held nowhere");
        // Read before taking the lock below: the service lock is not reentrant.
        let status = fx.service.call_spend_status(&peer(), "c1");
        {
            let inner = fx.service.lock();
            exact_ledger(&inner.file, &case);
            let used = |op: &str| inner.file.grants.iter().find(|g| g.op_id == op).and_then(|g| g.budget.as_ref()).map(|b| b.used_msat);
            // Paid once at PRICE: with continuity it is the hold's spent part
            // on the new window; without, it went with the donor it settled on.
            assert_eq!(used(&renewed.op_id), Some(if continuity { 5 * PRICE } else { 0 }), "{case}");
            if continuity {
                assert_eq!(status.map(|s| s.spent_msat), Some(PRICE), "{case}: paid once");
            }
        }
        let inner = fx.service.lock();
        if let Some(old) = inner.file.grants.iter().find(|g| g.op_id == donor.op_id) {
            assert!(old.budget.as_ref().is_none_or(|b| !b.has_payment_in_flight()), "{case}: nothing left to settle on the donor");
        }
    }
}

/// An allowance dropped from the record (a weekly budget whose seal fails, or
/// whose approving owner device is gone) leaves its window an orphan. A block
/// of that window's call already sent stays booked on it until it settles.
#[test]
fn an_orphaned_allowance_window_keeps_its_block_already_sent() {
    for continuity in [false, true] {
        let case = format!("continuity={continuity}");
        let dir = tempfile::tempdir().unwrap();
        let console = Console::default();
        let service = PairingService::open(dir.path(), "identity".into(), true)
            .unwrap()
            .with_owner_console(Box::new(console.clone()))
            .without_stdout_code()
            .with_call_continuity(continuity)
            .with_standing_allowance(true);
        let key = ed25519_dalek::SigningKey::from_bytes(&[31; 32]);
        let terms = allowance::AllowanceTerms::owner_defaults(chrono::Utc::now().timestamp());
        let client = service
            .create_ticket_remote_pairing_with_allowance(
                "app", &hex::encode(key.verifying_key().to_bytes()), &[32; 32], "ticket-code", Some(&terms))
            .unwrap();
        let fx = Fx { _dir: dir, service, console, client: client.client_id, other: String::new(), epoch: client.epoch };
        let ask = GrantTerms::new(10_000).per_call(10_000).for_secs(MAX_SPEND_GRANT_TTL_SECS);
        let window = fx.service.create_budget_elevation_request(&fx.client, vec![Scope::Spend], Some(ask)).unwrap();
        let call = CallSpendTerms::new(&peer(), "c1", PRICE, 0, 5).unwrap();
        fx.service.reserve_call_spend(&fx.client, fx.epoch, call, 1_000_000).unwrap();
        let block = fx.service.draw_call_spend(&fx.client, fx.epoch, &peer(), "c1", 0, PRICE, 0, link("c1-0")).unwrap();
        // What both removal paths do to the record.
        assert!(fx.service.lock_without_cleanup().file.allowances.remove(&fx.client).is_some(), "precondition");
        {
            let inner = fx.service.lock();
            let kept = inner.file.grants.iter().find(|g| g.op_id == window.op_id).expect("kept to settle");
            let budget = kept.budget.as_ref().expect("its budget is kept");
            assert!(budget.call_reservations.values().all(|c| c.closed), "its call is closed");
            assert_eq!(budget.pending.keys().collect::<Vec<_>>(), vec![&block.id], "only the block");
            assert!(!inner.file.has_orphan_allowance_window(), "no longer counted as an orphan to clean");
            // Its allowance is gone: revoked, so never read as still funding the
            // call, with continuity or without.
            let now = chrono::Utc::now().timestamp();
            assert_eq!(kept.ended, Some(GrantEnd::Revoked), "{case}");
            assert!(!kept.continues_call(now), "{case}: not a continuing grant");
        }
        let view = own(&fx);
        assert_eq!((view.held_msat, view.continues_call_until), (Some(PRICE), None), "{case}: settling, not continuing");
        assert!(fx.service.draw_call_spend(&fx.client, fx.epoch, &peer(), "c1", 1, PRICE, 0, link("c1-1")).is_err());
        assert!(fx.service.with_call_spend_authority(&block, Some((&peer(), "c1")), || ()).is_err());
        fx.service.try_resolve_spend(&block, &peer(), PRICE).unwrap();
        assert!(fx.service.lock().file.grants.iter().all(|g| g.op_id != window.op_id), "settled, then it goes");
    }
}

/// Every grant's `used` is exactly what its calls still commit (reserved less
/// released, which is spent plus still held) and its ordinary payments in
/// flight; and the sum over grants is the sum of those parts.
fn exact_ledger(file: &PairingFile, case: &str) {
    let mut total_used = 0u64;
    let mut total_parts = 0u64;
    for grant in &file.grants {
        let Some(budget) = grant.budget.as_ref() else { continue };
        let calls: u64 = budget.call_reservations.values()
            .map(|call| { let s = call.status(); s.reserved_msat - s.released_msat }).sum();
        let ordinary: u64 = budget.pending.iter()
            .filter(|(id, _)| !budget.call_reservations.contains_key(*id) && !budget.holds_draw(id))
            .flat_map(|(_, r)| r.values()).sum();
        assert_eq!(budget.used_msat, calls + ordinary, "{case}: grant {} used", grant.op_id);
        total_used += budget.used_msat;
        total_parts += calls + ordinary;
    }
    assert_eq!(total_used, total_parts, "{case}: the sum of used is the sum of holds and payments");
}

/// An ordinary payment (not a call's) already sent when the grant ends, by a
/// revoke or by its allowance leaving the record: kept on that grant, with
/// nothing new reserved or dispatched, held, and booked there once.
#[test]
fn an_ordinary_payment_already_sent_stays_booked_on_its_grant_through_revoke_and_orphan() {
    for orphan in [false, true] {
        let case = format!("orphan={orphan}");
        let fx = if orphan {
            let dir = tempfile::tempdir().unwrap();
            let console = Console::default();
            let service = PairingService::open(dir.path(), "identity".into(), true)
                .unwrap()
                .with_owner_console(Box::new(console.clone()))
                .without_stdout_code()
                .with_call_continuity(false)
                .with_standing_allowance(true);
            let key = ed25519_dalek::SigningKey::from_bytes(&[31; 32]);
            let terms = allowance::AllowanceTerms::owner_defaults(chrono::Utc::now().timestamp());
            let client = service
                .create_ticket_remote_pairing_with_allowance(
                    "app", &hex::encode(key.verifying_key().to_bytes()), &[32; 32], "ticket-code", Some(&terms))
                .unwrap();
            Fx { _dir: dir, service, console, client: client.client_id, other: String::new(), epoch: client.epoch }
        } else {
            fixture(false)
        };
        let first = if orphan {
            let ask = GrantTerms::new(10_000).per_call(10_000).for_secs(MAX_SPEND_GRANT_TTL_SECS);
            fx.service.create_budget_elevation_request(&fx.client, vec![Scope::Spend], Some(ask)).unwrap().op_id
        } else {
            grant(&fx).op_id
        };
        let charge = || vec![Charge { recipient: peer(), amount_msat: 10 }];
        let payment = fx.service.reserve_operation_spend(&fx.client, fx.epoch, charge(), link("m")).unwrap();
        if orphan {
            assert!(fx.service.lock_without_cleanup().file.allowances.remove(&fx.client).is_some(), "{case}: precondition");
        } else {
            fx.service.revoke_grants(Some(&fx.client)).unwrap();
        }
        {
            let inner = fx.service.lock();
            let now = chrono::Utc::now().timestamp();
            let kept = inner.file.grants.iter().find(|g| g.op_id == first).expect("kept to settle");
            assert!(!kept.is_live(now) && kept.settles_in_flight_block(now), "{case}");
            let budget = kept.budget.as_ref().unwrap();
            assert_eq!(budget.pending.keys().collect::<Vec<_>>(), vec![&payment.id], "{case}: only the payment");
            assert_eq!(budget.used_msat, 10, "{case}: booked here, exactly");
            assert!(!inner.file.has_orphan_allowance_window(), "{case}");
            exact_ledger(&inner.file, &case);
        }
        assert!(fx.service.reserve_operation_spend(&fx.client, fx.epoch, charge(), link("m2")).is_err(), "{case}: nothing new");
        assert!(fx.service.with_spend_authority(&payment, || ()).is_err(), "{case}: no dispatch");
        let view = fx.service.spend_for_row(ListViewer::Pairing(&fx.client), &fx.client).flatten();
        assert_eq!(view.and_then(|v| v.held_msat), Some(10), "{case}: held");
        fx.service.try_resolve_spend(&payment, &peer(), 10).unwrap();
        fx.service.try_resolve_spend(&payment, &peer(), 10).unwrap();
        let inner = fx.service.lock();
        assert!(inner.file.grants.iter().filter_map(|g| g.budget.as_ref()).all(|b| !b.pending.contains_key(&payment.id)),
            "{case}: settled, held nowhere");
        assert!(inner.file.grants.iter().all(|g| g.op_id != first), "{case}: then it goes");
    }
}

/// A settle whose write fails (as when cleanup cannot converge) keeps the
/// payment booked in flight, records nothing as unpaid, and books it exactly
/// once when retried.
#[test]
fn a_settle_that_cannot_be_written_stays_in_flight_and_books_once_on_retry() {
    let fx = fixture(false);
    let g = grant(&fx);
    let charge = vec![Charge { recipient: peer(), amount_msat: 10 }];
    let payment = fx.service.reserve_operation_spend(&fx.client, fx.epoch, charge, link("m")).unwrap();
    let pending = |fx: &Fx| {
        let inner = fx.service.lock_without_cleanup();
        let b = inner.file.grants.iter().find(|x| x.op_id == g.op_id).unwrap().budget.clone().unwrap();
        (b.pending.contains_key(&payment.id), b.used_msat)
    };
    PERSIST_FAULT.with(|f| f.set(Some(PersistFault::BeforeWrite)));
    assert!(fx.service.try_resolve_spend(&payment, &peer(), 7).is_err());
    assert_eq!(pending(&fx), (true, 10), "still in flight, nothing booked or released");
    fx.service.try_resolve_spend(&payment, &peer(), 7).unwrap();
    assert_eq!(pending(&fx), (false, 7), "booked once at what it cost");
    fx.service.try_resolve_spend(&payment, &peer(), 7).unwrap();
    assert_eq!(pending(&fx), (false, 7), "a repeat books nothing more");
}

/// A revoke whose write fails is refused to its caller, ends the grant in
/// memory at once (no draw), and is written by the very next access. Only a
/// restart before that access would find the grant live on disk, as with any
/// write that fails; the owner was told the revoke failed.
#[test]
fn a_revoke_whose_write_fails_fails_closed_and_is_written_by_the_next_access() {
    let fx = fixture(false);
    let g = grant(&fx);
    let on_disk = |fx: &Fx| {
        let raw = std::fs::read(fx._dir.path().join("pairing").join("clients.json")).unwrap();
        let file: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        file["grants"].as_array().unwrap().iter().any(|x| x["op_id"] == g.op_id.as_str())
    };
    assert!(on_disk(&fx));
    PERSIST_FAULT.with(|f| f.set(Some(PersistFault::BeforeWrite)));
    assert!(fx.service.revoke_grants(Some(&fx.client)).is_err(), "the caller is told it failed");
    assert!(on_disk(&fx), "the window: the disk still has the grant until the next write");
    let charge = vec![Charge { recipient: peer(), amount_msat: 1 }];
    assert_eq!(
        fx.service.reserve_operation_spend(&fx.client, fx.epoch, charge, link("after")).map(|_| ()),
        Err(BudgetRefusal::NoGrant),
        "ended in memory: no draw"
    );
    assert!(!on_disk(&fx), "that access wrote the revocation");
}

/// The store's write retries only while time passes: a prune at `now` clears
/// every flag `has_dead_grant` raises at that same `now`, so the write's
/// "did not converge" refusal is unreachable. Each flag alone and all at once,
/// with and without continuity: a dead grant, a settling grant whose call must
/// close, an orphaned allowance window, an expired front-door grant.
#[test]
fn a_prune_at_an_instant_clears_every_dead_grant_flag_at_that_instant() {
    for continuity in [false, true] {
        let fx = fixture(continuity);
        let g = grant(&fx);
        let terms = CallSpendTerms::new(&peer(), "c1", PRICE, 0, 5).unwrap();
        fx.service.reserve_call_spend(&fx.client, fx.epoch, terms, 1_000_000).unwrap();
        fx.service.draw_call_spend(&fx.client, fx.epoch, &peer(), "c1", 0, PRICE, 0, link("c1-0")).unwrap();
        let now = chrono::Utc::now().timestamp();
        let base = fx.service.lock_without_cleanup().file.clone();
        let call_grant = {
            // Past any continuation: its open call must close, its block in flight keeps it.
            let mut x = base.grants.iter().find(|x| x.op_id == g.op_id).unwrap().clone();
            x.expires_at = now - CALL_CONTINUITY_MAX_SECS - 10;
            x.granted_at = x.expires_at - 60;
            x
        };
        let fresh = |op: &str, expires_at: i64, by: &str| SpendGrant {
            op_id: op.into(),
            granted_by: by.into(),
            granted_at: expires_at - 60,
            expires_at,
            budget: Some(GrantBudget::from_terms(&GrantTerms::new(1000))),
            ended: None,
            ..call_grant.clone()
        };
        let dead = fresh("dead", now - 1, "cli");
        let orphan = fresh("orphan", now + 600, super::allowance::ALLOWANCE_GRANTED_BY);
        let front_door = FrontDoorGrant {
            op_id: "fd".into(),
            client_id: fx.client.clone(),
            granted_at: now - 120,
            expires_at: now - 60,
            identity_fingerprint: call_grant.identity_fingerprint.clone(),
            epoch: fx.epoch,
            granted_by: "cli".into(),
            revoked: false,
        };
        let cases: [(&str, Vec<SpendGrant>, Vec<FrontDoorGrant>); 5] = [
            ("dead grant", vec![dead.clone()], vec![]),
            ("call to close", vec![call_grant.clone()], vec![]),
            ("orphan window", vec![orphan.clone()], vec![]),
            ("front door", vec![], vec![front_door.clone()]),
            ("all", vec![dead, call_grant, orphan], vec![front_door]),
        ];
        for (name, grants, doors) in cases {
            let mut file = base.clone();
            file.grants = grants;
            file.front_door_grants = doors;
            let case = format!("{name}, continuity {continuity}");
            assert!(file.has_dead_grant(now, continuity), "{case}: flagged before the prune");
            file.retain_live_grants(now, continuity);
            assert!(!file.has_dead_grant(now, continuity), "{case}: the prune at that instant clears it");
        }
    }
}
