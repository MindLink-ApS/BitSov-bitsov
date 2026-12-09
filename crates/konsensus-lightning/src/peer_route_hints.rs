//! Last-hop route hints learned from invoices this node paid.
//!
//! A recipient behind an unannounced channel is invisible to our router, so a
//! keysend to it fails before dispatch with no route. Every BOLT11 invoice the
//! recipient signs carries its private last hops. Remembering those hints per
//! payee lets a later keysend to the same payee find the same route the
//! invoice used, without asking for another invoice.
//!
//! Hints only help the router find a path. They never change the destination,
//! the amount or the routing-fee limit of a payment. They are taken only from
//! signature-checked invoices and are filed under the key that signed them,
//! so one payee cannot plant hints for another. The store is in memory and
//! bounded; after a restart the first payment falls back to an invoice and
//! fills it again. A hinted keysend that fails forgets that payee's hints, so
//! the next payment falls back to a fresh invoice instead of reusing stale
//! hints.
//!
//! Every learn starts a new generation. A send remembers the generation it
//! used, and its failure forgets only that generation, so hints refreshed
//! while it was in flight survive. A terminal outcome that arrives before the
//! send is registered is kept briefly and applied on registration. Such
//! outcomes are only kept while a hinted send is being dispatched; outcomes
//! of other payments are not ours and are not stored.
//!
//! A send that also carried hints built from contacts' shared channels
//! cannot tell whose hop failed, so its failure never drops these
//! payee-signed hints: it only withholds the contact hints from later sends
//! of that generation. If the payee's own hints then fail alone, they are
//! forgotten as usual.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use bitcoin::secp256k1::PublicKey;
use ldk_node::lightning::routing::router::RouteHint;

/// Payees remembered at once; the least recently learned one is evicted.
pub(crate) const MAX_PAYEES: usize = 256;
/// Hints kept per payee (LDK invoices carry a handful).
pub(crate) const MAX_HINTS_PER_PAYEE: usize = 8;
/// Hops accepted per hint. LDK's own invoices use single-hop hints.
pub(crate) const MAX_HOPS_PER_HINT: usize = 3;
/// Hinted keysends awaiting a terminal outcome.
pub(crate) const MAX_PENDING: usize = 1024;
/// Terminal outcomes kept for sends not yet registered (oldest dropped).
pub(crate) const MAX_EARLY_OUTCOMES: usize = 1024;

#[derive(Default)]
struct Inner {
    /// Payee → its signed hints, their generation, and whether contact-built
    /// hints are withheld from sends of that generation.
    hints: HashMap<PublicKey, (Vec<RouteHint>, u64, bool)>,
    /// Payment hash of a hinted keysend in flight → its payee, the hint
    /// generation it used and the contact-built hints it carried.
    pending: HashMap<[u8; 32], (PublicKey, u64, Vec<RouteHint>)>,
    /// Recent terminal outcomes (hash, failed) of payments not registered yet.
    early: VecDeque<([u8; 32], bool)>,
    /// Hashes whose terminal outcome was already applied (oldest dropped). A
    /// repeated terminal event for one of them is ignored.
    done: VecDeque<[u8; 32]>,
    /// Hinted sends between dispatch and registration. Early outcomes are
    /// only kept while this is non-zero and cleared when it drops to zero.
    dispatching: usize,
    seq: u64,
}

/// A tracked hinted keysend that failed.
#[derive(Debug, PartialEq)]
pub(crate) struct FailedSend {
    pub(crate) payee: PublicKey,
    /// Contact-built hints the send carried (empty when it carried none).
    pub(crate) contact: Vec<RouteHint>,
    /// The send also carried the payee's own invoice hints, so every contact
    /// hint in it ended in a channel the payee signed.
    pub(crate) payee_signed: bool,
}

impl FailedSend {
    fn new(payee: PublicKey, generation: u64, contact: Vec<RouteHint>) -> Self {
        // Generation 0 is never a learned one: the send had no invoice hints.
        Self {
            payee,
            contact,
            payee_signed: generation != 0,
        }
    }
}

#[derive(Default)]
pub(crate) struct PeerRouteHints {
    inner: Mutex<Inner>,
}

impl PeerRouteHints {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// File the invoice's hints under the key that signed it. An invoice with
    /// no usable hints clears the payee's entry: the payee no longer needs one.
    pub(crate) fn learn(&self, payee: PublicKey, hints: &[RouteHint]) {
        let kept: Vec<RouteHint> = hints
            .iter()
            .filter(|hint| !hint.0.is_empty() && hint.0.len() <= MAX_HOPS_PER_HINT)
            .take(MAX_HINTS_PER_PAYEE)
            .cloned()
            .collect();
        let mut inner = self.lock();
        if kept.is_empty() {
            inner.hints.remove(&payee);
            return;
        }
        inner.seq += 1;
        let seq = inner.seq;
        if !inner.hints.contains_key(&payee) && inner.hints.len() >= MAX_PAYEES {
            if let Some(oldest) = inner
                .hints
                .iter()
                .min_by_key(|(_, (_, s, _))| *s)
                .map(|(k, _)| *k)
            {
                inner.hints.remove(&oldest);
            }
        }
        inner.hints.insert(payee, (kept, seq, false));
    }

    /// Hints for a keysend to `payee`; empty when none are known.
    #[cfg(test)]
    pub(crate) fn for_payee(&self, payee: &PublicKey) -> Vec<RouteHint> {
        self.snapshot(payee).map(|(h, _)| h).unwrap_or_default()
    }

    /// Hints for a keysend to `payee` and their generation.
    #[cfg(test)]
    pub(crate) fn snapshot(&self, payee: &PublicKey) -> Option<(Vec<RouteHint>, u64)> {
        self.send_snapshot(payee).map(|(h, g, _)| (h, g))
    }

    /// Hints for a keysend to `payee`, their generation, and whether
    /// contact-built hints are withheld from it.
    pub(crate) fn send_snapshot(&self, payee: &PublicKey) -> Option<(Vec<RouteHint>, u64, bool)> {
        self.lock().hints.get(payee).cloned()
    }

    /// Forget `payee`'s hints if they are still the generation a send used.
    #[cfg(test)]
    pub(crate) fn forget(&self, payee: &PublicKey, generation: u64) {
        Self::forget_locked(&mut self.lock(), payee, generation);
    }

    fn forget_locked(inner: &mut Inner, payee: &PublicKey, generation: u64) {
        if inner
            .hints
            .get(payee)
            .is_some_and(|(_, g, _)| *g == generation)
        {
            inner.hints.remove(payee);
        }
    }

    /// A send to `payee` with hints of `generation` failed or was refused.
    /// When it also carried contact-built hints, the payee's own hints are
    /// kept and contact hints are withheld from later sends of that
    /// generation; otherwise the payee's hints are forgotten.
    pub(crate) fn failed(&self, payee: &PublicKey, generation: u64, carried_contact: bool) {
        Self::failed_locked(&mut self.lock(), payee, generation, carried_contact);
    }

    fn failed_locked(inner: &mut Inner, payee: &PublicKey, generation: u64, carried_contact: bool) {
        if !carried_contact {
            Self::forget_locked(inner, payee, generation);
            return;
        }
        if let Some((_, g, withheld)) = inner.hints.get_mut(payee) {
            if *g == generation {
                *withheld = true;
            }
        }
    }

    /// Mark a hinted send as dispatching until the guard is dropped. Take it
    /// before the send and drop it after `track` or `forget`: an outcome
    /// consumed in between is kept for `track`.
    pub(crate) fn begin_dispatch(&self) -> DispatchGuard<'_> {
        self.lock().dispatching += 1;
        DispatchGuard { store: self }
    }

    /// [`Self::track_carrying`] for a send without contact-built hints.
    #[cfg(test)]
    pub(crate) fn track(
        &self,
        payment_hash: [u8; 32],
        payee: PublicKey,
        generation: u64,
    ) -> Option<FailedSend> {
        self.track_carrying(payment_hash, payee, generation, Vec::new())
    }

    /// Remember a dispatched hinted keysend, and the contact-built hints it
    /// carried, until it settles or fails. An outcome that already arrived is
    /// applied now instead and returned when it was a failure.
    pub(crate) fn track_carrying(
        &self,
        payment_hash: [u8; 32],
        payee: PublicKey,
        generation: u64,
        contact: Vec<RouteHint>,
    ) -> Option<FailedSend> {
        let mut inner = self.lock();
        let early = inner
            .early
            .iter()
            .position(|(h, _)| *h == payment_hash)
            .and_then(|i| inner.early.remove(i));
        // Only an outcome actually taken from the queue is applied. If none
        // is found the send is tracked and waits for its event as usual.
        if let Some((_, failed)) = early {
            if failed {
                Self::failed_locked(&mut inner, &payee, generation, !contact.is_empty());
            }
            Self::mark_done(&mut inner, payment_hash);
            return failed.then(|| FailedSend::new(payee, generation, contact));
        }
        if inner.pending.len() < MAX_PENDING || inner.pending.contains_key(&payment_hash) {
            inner.pending.insert(payment_hash, (payee, generation, contact));
        }
        None
    }

    /// Terminal outcome of an outgoing payment. A failed hinted keysend drops
    /// its payee's hints of the generation it used (see [`Self::failed`]); a
    /// successful one keeps them. An outcome for a send not registered yet is
    /// kept for `track`. Returns a tracked send that failed.
    pub(crate) fn settled(&self, payment_hash: &[u8; 32], failed: bool) -> Option<FailedSend> {
        let mut inner = self.lock();
        match inner.pending.remove(payment_hash) {
            Some((payee, generation, contact)) => {
                if failed {
                    Self::failed_locked(&mut inner, &payee, generation, !contact.is_empty());
                }
                Self::mark_done(&mut inner, *payment_hash);
                failed.then(|| FailedSend::new(payee, generation, contact))
            }
            None => {
                // With no hinted send dispatching this is some other
                // payment. A repeat of an outcome already applied or already
                // queued is not a new outcome.
                if inner.dispatching == 0
                    || inner.done.contains(payment_hash)
                    || inner.early.iter().any(|(h, _)| h == payment_hash)
                {
                    return None;
                }
                if inner.early.len() >= MAX_EARLY_OUTCOMES {
                    inner.early.pop_front();
                }
                inner.early.push_back((*payment_hash, failed));
                None
            }
        }
    }

    fn mark_done(inner: &mut Inner, payment_hash: [u8; 32]) {
        if inner.done.len() >= MAX_EARLY_OUTCOMES {
            inner.done.pop_front();
        }
        inner.done.push_back(payment_hash);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().hints.len()
    }

    #[cfg(test)]
    pub(crate) fn pending_len(&self) -> usize {
        self.lock().pending.len()
    }

    #[cfg(test)]
    pub(crate) fn early_len(&self) -> usize {
        self.lock().early.len()
    }
}

/// A hinted send in dispatch; see [`PeerRouteHints::begin_dispatch`].
pub(crate) struct DispatchGuard<'a> {
    store: &'a PeerRouteHints,
}

impl Drop for DispatchGuard<'_> {
    fn drop(&mut self) {
        let mut inner = self.store.lock();
        inner.dispatching = inner.dispatching.saturating_sub(1);
        if inner.dispatching == 0 {
            // Every hinted send has registered: what is left belongs to
            // other payments.
            inner.early.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldk_node::lightning::routing::router::RouteHintHop;
    use ldk_node::lightning_types::routing::RoutingFees;

    fn key(byte: u8) -> PublicKey {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[byte; 32]).unwrap();
        PublicKey::from_secret_key(&secp, &sk)
    }

    fn hop(src: PublicKey, scid: u64) -> RouteHintHop {
        RouteHintHop {
            src_node_id: src,
            short_channel_id: scid,
            fees: RoutingFees {
                base_msat: 10,
                proportional_millionths: 1000,
            },
            cltv_expiry_delta: 72,
            htlc_minimum_msat: None,
            htlc_maximum_msat: None,
        }
    }

    #[test]
    fn learned_hints_are_returned_for_that_payee_only() {
        let store = PeerRouteHints::default();
        let hint = RouteHint(vec![hop(key(3), 42)]);
        store.learn(key(1), std::slice::from_ref(&hint));
        assert_eq!(store.for_payee(&key(1)), vec![hint]);
        assert!(store.for_payee(&key(2)).is_empty());
    }

    #[test]
    fn invoice_without_hints_clears_the_entry() {
        let store = PeerRouteHints::default();
        store.learn(key(1), &[RouteHint(vec![hop(key(3), 42)])]);
        store.learn(key(1), &[]);
        assert!(store.for_payee(&key(1)).is_empty());
    }

    #[test]
    fn oversized_hints_are_dropped_and_count_is_capped() {
        let store = PeerRouteHints::default();
        let long = RouteHint(
            (0..=MAX_HOPS_PER_HINT as u64)
                .map(|i| hop(key(3), i))
                .collect(),
        );
        let empty = RouteHint(vec![]);
        let mut hints = vec![long, empty];
        hints.extend((0..20).map(|i| RouteHint(vec![hop(key(3), 100 + i)])));
        store.learn(key(1), &hints);
        let kept = store.for_payee(&key(1));
        assert_eq!(kept.len(), MAX_HINTS_PER_PAYEE);
        assert!(kept.iter().all(|h| h.0.len() == 1));
    }

    #[test]
    fn store_is_bounded_and_evicts_the_oldest_payee() {
        let store = PeerRouteHints::default();
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let keys: Vec<PublicKey> = (0..=MAX_PAYEES as u32)
            .map(|i| {
                let mut b = [7u8; 32];
                b[..4].copy_from_slice(&(i + 1).to_be_bytes());
                PublicKey::from_secret_key(
                    &secp,
                    &bitcoin::secp256k1::SecretKey::from_slice(&b).unwrap(),
                )
            })
            .collect();
        for k in &keys {
            store.learn(*k, &[RouteHint(vec![hop(key(3), 1)])]);
        }
        assert_eq!(store.len(), MAX_PAYEES);
        assert!(store.for_payee(&keys[0]).is_empty(), "oldest evicted");
        assert!(!store.for_payee(&keys[MAX_PAYEES]).is_empty());
    }

    #[test]
    fn failed_hinted_keysend_forgets_hints_success_keeps_them() {
        let store = PeerRouteHints::default();
        let hint = RouteHint(vec![hop(key(3), 42)]);
        store.learn(key(1), std::slice::from_ref(&hint));
        store.learn(key(2), std::slice::from_ref(&hint));
        let (_, g1) = store.snapshot(&key(1)).unwrap();
        let (_, g2) = store.snapshot(&key(2)).unwrap();
        store.track([1; 32], key(1), g1);
        store.track([2; 32], key(2), g2);
        store.settled(&[1; 32], false);
        store.settled(&[2; 32], true);
        assert_eq!(store.for_payee(&key(1)), vec![hint]);
        assert!(store.for_payee(&key(2)).is_empty());
        // An untracked hash changes nothing.
        store.settled(&[9; 32], true);
        assert!(!store.for_payee(&key(1)).is_empty());
    }

    #[test]
    fn older_failure_keeps_hints_learned_while_it_was_in_flight() {
        let store = PeerRouteHints::default();
        let old = RouteHint(vec![hop(key(3), 42)]);
        let new = RouteHint(vec![hop(key(3), 43)]);
        store.learn(key(1), std::slice::from_ref(&old));
        let (_, used) = store.snapshot(&key(1)).unwrap();
        store.track([1; 32], key(1), used);
        // A fresh invoice refreshes the route while the keysend is in flight.
        store.learn(key(1), std::slice::from_ref(&new));
        store.settled(&[1; 32], true);
        assert_eq!(store.for_payee(&key(1)), vec![new.clone()]);
        // Same for a refusal before dispatch that used the older generation.
        store.forget(&key(1), used);
        assert_eq!(store.for_payee(&key(1)), vec![new]);
        assert_eq!(store.pending_len(), 0);
    }

    #[test]
    fn refreshing_with_identical_hints_is_a_new_generation() {
        let store = PeerRouteHints::default();
        let hint = RouteHint(vec![hop(key(3), 42)]);
        store.learn(key(1), std::slice::from_ref(&hint));
        let (_, used) = store.snapshot(&key(1)).unwrap();
        store.learn(key(1), std::slice::from_ref(&hint));
        let (_, now) = store.snapshot(&key(1)).unwrap();
        assert_ne!(used, now);
        store.forget(&key(1), now);
        assert!(store.for_payee(&key(1)).is_empty());
    }

    #[test]
    fn terminal_outcome_before_registration_is_reconciled() {
        let store = PeerRouteHints::default();
        let hint = RouteHint(vec![hop(key(3), 42)]);
        store.learn(key(1), std::slice::from_ref(&hint));
        store.learn(key(2), std::slice::from_ref(&hint));
        let (_, g1) = store.snapshot(&key(1)).unwrap();
        let (_, g2) = store.snapshot(&key(2)).unwrap();
        let dispatching = store.begin_dispatch();
        // The event consumer sees the outcome before dispatch returns.
        store.settled(&[1; 32], true);
        store.settled(&[2; 32], false);
        store.track([1; 32], key(1), g1);
        store.track([2; 32], key(2), g2);
        assert!(store.for_payee(&key(1)).is_empty(), "early failure forgets");
        assert_eq!(store.for_payee(&key(2)), vec![hint], "early success keeps");
        assert_eq!(store.pending_len(), 0, "nothing left waiting");
        // The early outcome is consumed once.
        store.learn(key(1), &[RouteHint(vec![hop(key(3), 44)])]);
        let (_, g) = store.snapshot(&key(1)).unwrap();
        store.track([1; 32], key(1), g);
        assert_eq!(store.pending_len(), 1);
        drop(dispatching);
    }

    #[test]
    fn early_outcomes_are_bounded() {
        let store = PeerRouteHints::default();
        let _dispatching = store.begin_dispatch();
        for i in 0..(MAX_EARLY_OUTCOMES as u32 + 10) {
            let mut h = [0u8; 32];
            h[..4].copy_from_slice(&i.to_be_bytes());
            store.settled(&h, true);
        }
        assert_eq!(store.early_len(), MAX_EARLY_OUTCOMES);
    }

    #[test]
    fn duplicate_terminal_outcome_is_not_kept_as_early() {
        let store = PeerRouteHints::default();
        let hint = RouteHint(vec![hop(key(3), 42)]);
        store.learn(key(1), std::slice::from_ref(&hint));
        let (_, g) = store.snapshot(&key(1)).unwrap();
        // Another hinted send is dispatching, so untracked outcomes are kept.
        let _other = store.begin_dispatch();
        store.track([1; 32], key(1), g);
        store.settled(&[1; 32], false);
        // The same terminal event delivered again is ignored, not queued.
        store.settled(&[1; 32], true);
        assert_eq!(store.early_len(), 0);
        // So a later send under the same hash is tracked, not settled by it.
        store.track([1; 32], key(1), g);
        assert_eq!(store.pending_len(), 1);
        assert_eq!(store.for_payee(&key(1)), vec![hint]);
    }

    #[test]
    fn outcomes_of_unrelated_payments_are_not_kept() {
        let store = PeerRouteHints::default();
        // No hinted send is dispatching: an untracked outcome is not ours.
        for i in 0..10u8 {
            store.settled(&[i; 32], true);
        }
        assert_eq!(store.early_len(), 0);
        // During a hinted dispatch they are kept, and dropped once every
        // hinted send has registered.
        let first = store.begin_dispatch();
        let second = store.begin_dispatch();
        store.settled(&[20; 32], true);
        store.settled(&[21; 32], false);
        drop(first);
        assert_eq!(store.early_len(), 2, "a send is still dispatching");
        drop(second);
        assert_eq!(store.early_len(), 0);
    }
}
