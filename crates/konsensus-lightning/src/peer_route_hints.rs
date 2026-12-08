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
//! fills it again. Failures withdraw carried contact shares, preserving these
//! signed invoice policies until a newer invoice replaces them.
//!
use std::collections::HashMap;
use std::sync::Mutex;

use bitcoin::secp256k1::PublicKey;
use ldk_node::lightning::routing::router::RouteHint;

/// Payees remembered at once; the least recently learned one is evicted.
pub(crate) const MAX_PAYEES: usize = 256;
/// Hints kept per payee (LDK invoices carry a handful).
pub(crate) const MAX_HINTS_PER_PAYEE: usize = 8;
/// Hops accepted per hint. LDK's own invoices use single-hop hints.
pub(crate) const MAX_HOPS_PER_HINT: usize = 3;
#[derive(Default)]
struct Inner {
    hints: HashMap<PublicKey, (Vec<RouteHint>, u64)>,
    seq: u64,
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
                .min_by_key(|(_, (_, s))| *s)
                .map(|(k, _)| *k)
            {
                inner.hints.remove(&oldest);
            }
        }
        inner.hints.insert(payee, (kept, seq));
    }

    /// Hints for a keysend to `payee`; empty when none are known.
    pub(crate) fn for_payee(&self, payee: &PublicKey) -> Vec<RouteHint> {
        self.snapshot(payee).map(|(h, _)| h).unwrap_or_default()
    }

    /// Hints for a keysend to `payee` and their generation.
    pub(crate) fn snapshot(&self, payee: &PublicKey) -> Option<(Vec<RouteHint>, u64)> {
        self.lock().hints.get(payee).cloned()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().hints.len()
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
}
