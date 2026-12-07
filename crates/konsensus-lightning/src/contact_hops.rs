//! Multi-hop route hints built from the private channels settled contacts
//! share with us.
//!
//! Every channel in a BitSov mesh is unannounced, so a sender's router sees
//! only its own channels plus the last hop in the payee's invoice. A payee
//! three or more hops away is then unreachable: the middle channels are
//! invisible. Each node already tells its settled contacts about its private
//! channels inside every invoice it issues to them (one hint per channel into
//! the node). Sharing that same list ahead of time lets a sender chain them:
//! for a line `us – C – D – B`, D's list holds `C → D` and B's list holds
//! `D → B`, which together form the hint `C → D → B`. Our own channel to C is
//! the first hop.
//!
//! Hops are filed under the contact's authenticated identity together with
//! the Lightning key that identity signed, and a contact can only describe
//! channels **into itself**: the hop's destination is always that key. A
//! share replaces or clears only the sharing identity's own entry, so a
//! contact that signs someone else's Lightning key can add hops toward it but
//! never clear or replace the hops another contact shared. A contact that lies
//! about its hops can make our routes through it fail, never move a payment's
//! destination, amount or fee limit. The store is in memory and bounded; contacts send
//! their list again after a restart and whenever it changes.
//!
//! When several identities sign the same Lightning key, the one that has
//! claimed it longest is its owner; the others are third parties. Hints made
//! only of hops shared by the owners of the keys they lead into are used, and
//! third-party hops are withheld whenever such a hint exists, so a contact
//! that signs a payee's key cannot put a short bogus hop in front of the
//! payee's own. A failed or refused send to a payee moves the owner of every
//! contested key on the way to it behind the other claimants, so a third
//! party that claimed first costs at most one failed send before the next
//! claimant's hops are used. Keys only one identity claims are unaffected.
//!
//! Shared CLTV deltas above [`MAX_HOP_CLTV_EXPIRY_DELTA`] are dropped, so a
//! contact cannot make us lock an HTLC for longer than our own settings would.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use bitcoin::secp256k1::PublicKey;
use konsensus_core::traits::lightning::RouteHop;
use ldk_node::lightning::routing::router::{RouteHint, RouteHintHop};
use ldk_node::lightning_types::routing::RoutingFees;

/// Contacts whose hops are remembered at once; the least recently updated
/// contact is evicted.
pub(crate) const MAX_CONTACTS: usize = 256;
/// Hops kept per contact (one per private channel into it).
pub const MAX_HOPS_PER_CONTACT: usize = 16;
/// Channels in a built hint, so routes reach at most this many hops past our
/// own first hop (3 → four-hop routes).
pub(crate) const MAX_HINT_HOPS: usize = crate::peer_route_hints::MAX_HOPS_PER_HINT;
/// Hints handed to the router per payment.
pub(crate) const MAX_HINTS: usize = crate::peer_route_hints::MAX_HINTS_PER_PAYEE;
/// Largest CLTV delta accepted for one shared hop (one day of blocks). Our
/// own channels forward at LDK's default of 72 and at most 144 (the LSPS2
/// service), so 144 covers every BitSov node. With [`MAX_HINT_HOPS`] such hops
/// plus the 144-block final delta a hinted route needs at most 576 blocks,
/// inside LDK's 1008-block default total that every send keeps.
pub const MAX_HOP_CLTV_EXPIRY_DELTA: u16 = 144;

/// What one contact identity shared: channels into the Lightning key it signed.
struct Entry {
    ln: PublicKey,
    hops: Vec<RouteHintHop>,
    seq: u64,
    /// When this identity's claim on `ln` started (or when it was last moved
    /// behind the other claimants). The lowest value among the identities
    /// claiming one key is that key's owner.
    since: u64,
}

#[derive(Default)]
struct Inner {
    /// Contact identity → its signed Lightning key and the channels into it.
    entries: HashMap<String, Entry>,
    seq: u64,
}

impl Inner {
    /// Channels into each Lightning key, across every identity that shared
    /// hops into it, each marked `true` when shared by the key's owner. The
    /// owner's hops come first and win over another identity's version of the
    /// same channel; the rest follow by claim age (duplicates dropped).
    fn inbound(&self) -> HashMap<PublicKey, Vec<(bool, &RouteHintHop)>> {
        let mut entries: Vec<&Entry> = self.entries.values().collect();
        entries.sort_by_key(|e| (e.since, e.seq));
        let mut into: HashMap<PublicKey, Vec<(bool, &RouteHintHop)>> = HashMap::new();
        let mut owned: HashSet<PublicKey> = HashSet::new();
        for entry in entries {
            // Sorted by claim age, so the first identity seen per key owns it.
            let owner = owned.insert(entry.ln);
            let list = into.entry(entry.ln).or_default();
            for hop in &entry.hops {
                if !list.iter().any(|(_, h)| {
                    h.src_node_id == hop.src_node_id && h.short_channel_id == hop.short_channel_id
                }) {
                    list.push((owner, hop));
                }
            }
        }
        into
    }
}

#[derive(Default)]
pub(crate) struct ContactHops {
    inner: Mutex<Inner>,
}

/// Convert a shared hop into a router hint hop. `None` for a malformed key,
/// a hop that claims to start at the contact itself, or a CLTV delta above
/// [`MAX_HOP_CLTV_EXPIRY_DELTA`].
pub(crate) fn to_hint_hop(contact: &PublicKey, hop: &RouteHop) -> Option<RouteHintHop> {
    let src: PublicKey = hop.src.parse().ok()?;
    if &src == contact || hop.scid == 0 || hop.cltv_expiry_delta > MAX_HOP_CLTV_EXPIRY_DELTA {
        return None;
    }
    Some(RouteHintHop {
        src_node_id: src,
        short_channel_id: hop.scid,
        fees: RoutingFees {
            base_msat: hop.fee_base_msat,
            proportional_millionths: hop.fee_ppm,
        },
        cltv_expiry_delta: hop.cltv_expiry_delta,
        htlc_minimum_msat: hop.htlc_minimum_msat,
        htlc_maximum_msat: hop.htlc_maximum_msat,
    })
}

impl ContactHops {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Replace what the identity `contact_id` shared with the hops into
    /// `contact`, the Lightning key that identity signed. Malformed hops are
    /// dropped, the list is capped, and an empty result forgets the identity's
    /// entry. Entries of other identities are never touched, even when they
    /// claim the same Lightning key.
    pub(crate) fn learn(&self, contact_id: &str, contact: PublicKey, hops: &[RouteHop]) {
        let mut seen = HashSet::new();
        let kept: Vec<RouteHintHop> = hops
            .iter()
            .filter_map(|hop| to_hint_hop(&contact, hop))
            .filter(|hop| seen.insert((hop.src_node_id, hop.short_channel_id)))
            .take(MAX_HOPS_PER_CONTACT)
            .collect();
        let mut inner = self.lock();
        if kept.is_empty() {
            inner.entries.remove(contact_id);
            return;
        }
        inner.seq += 1;
        let seq = inner.seq;
        // A re-share of the same key keeps the claim's age; a new or moved
        // claim starts now, behind every identity already claiming that key.
        let since = inner
            .entries
            .get(contact_id)
            .filter(|e| e.ln == contact)
            .map_or(seq, |e| e.since);
        if !inner.entries.contains_key(contact_id) && inner.entries.len() >= MAX_CONTACTS {
            if let Some(oldest) = inner
                .entries
                .iter()
                .min_by_key(|(_, e)| e.seq)
                .map(|(k, _)| k.clone())
            {
                inner.entries.remove(&oldest);
            }
        }
        inner.entries.insert(
            contact_id.to_owned(),
            Entry {
                ln: contact,
                hops: kept,
                seq,
                since,
            },
        );
    }

    /// A send to `payee` failed or was refused. Every key on the way to it
    /// (the payee and the nodes up to [`MAX_HINT_HOPS`] channels back) that
    /// several identities claim gets its owner moved behind the other
    /// claimants, so the next send uses another claimant's hops. Keys only one
    /// identity claims are left as they are.
    pub(crate) fn send_failed(&self, payee: &PublicKey) {
        let mut inner = self.lock();
        let mut keys: Vec<PublicKey> = vec![*payee];
        {
            let inbound = inner.inbound();
            let mut frontier = vec![*payee];
            for _ in 1..MAX_HINT_HOPS {
                let mut next = Vec::new();
                for node in &frontier {
                    for (_, hop) in inbound.get(node).into_iter().flatten() {
                        if !keys.contains(&hop.src_node_id) {
                            keys.push(hop.src_node_id);
                            next.push(hop.src_node_id);
                        }
                    }
                }
                frontier = next;
            }
        }
        for key in keys {
            let mut claims: Vec<(u64, u64, &String)> = inner
                .entries
                .iter()
                .filter(|(_, e)| e.ln == key)
                .map(|(id, e)| (e.since, e.seq, id))
                .collect();
            if claims.len() < 2 {
                continue;
            }
            claims.sort();
            let owner = claims[0].2.clone();
            inner.seq += 1;
            let seq = inner.seq;
            if let Some(entry) = inner.entries.get_mut(&owner) {
                entry.since = seq;
            }
        }
    }

    /// Hints that reach `payee` from one of our channel peers over contacts'
    /// shared channels, shortest first. Paths never pass through `us` or
    /// visit a node twice, and use at most [`MAX_HINT_HOPS`] channels. Hints
    /// made only of hops shared by the owners of the keys they lead into are
    /// returned when there are any; hints with a third-party hop only when
    /// there are none.
    pub(crate) fn hints_to(
        &self,
        payee: &PublicKey,
        us: &PublicKey,
        first_hop_peers: &[PublicKey],
    ) -> Vec<RouteHint> {
        if payee == us || first_hop_peers.is_empty() {
            return Vec::new();
        }
        let inner = self.lock();
        let inbound = inner.inbound();
        let mut found: Vec<Vec<RouteHintHop>> = Vec::new();
        let mut third_party: Vec<Vec<RouteHintHop>> = Vec::new();
        // Breadth-first from the payee backwards, so shorter hints come first.
        // Each path carries whether every hop in it came from a key's owner.
        let mut frontier: Vec<(PublicKey, Vec<RouteHintHop>, bool)> =
            vec![(*payee, Vec::new(), true)];
        for _ in 0..MAX_HINT_HOPS {
            let mut next = Vec::new();
            for (node, path, owned) in &frontier {
                let Some(into) = inbound.get(node) else {
                    continue;
                };
                for &(by_owner, hop) in into {
                    let src = hop.src_node_id;
                    if &src == us
                        || &src == payee
                        || path.iter().any(|h| h.src_node_id == src)
                    {
                        continue;
                    }
                    let mut longer = Vec::with_capacity(path.len() + 1);
                    longer.push(hop.clone());
                    longer.extend(path.iter().cloned());
                    let owned = *owned && by_owner;
                    if first_hop_peers.contains(&src) {
                        if owned {
                            found.push(longer.clone());
                            if found.len() >= MAX_HINTS {
                                return found.into_iter().map(RouteHint).collect();
                            }
                        } else if third_party.len() < MAX_HINTS {
                            third_party.push(longer.clone());
                        }
                    }
                    next.push((src, longer, owned));
                }
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
        }
        if found.is_empty() {
            found = third_party;
        }
        found.into_iter().map(RouteHint).collect()
    }

    #[cfg(test)]
    pub(crate) fn contacts(&self) -> usize {
        self.lock().entries.len()
    }
}

/// Invoice-learned hints first (they come from the payee's own signature),
/// then contact-built ones not already present, capped at [`MAX_HINTS`].
pub(crate) fn merge_hints(mut learned: Vec<RouteHint>, built: Vec<RouteHint>) -> Vec<RouteHint> {
    for hint in built {
        if learned.len() >= MAX_HINTS {
            break;
        }
        if !learned.contains(&hint) {
            learned.push(hint);
        }
    }
    learned.truncate(MAX_HINTS);
    learned
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> PublicKey {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[byte; 32]).unwrap();
        PublicKey::from_secret_key(&secp, &sk)
    }

    fn shared(src: PublicKey, scid: u64) -> RouteHop {
        RouteHop {
            src: src.to_string(),
            scid,
            fee_base_msat: 10,
            fee_ppm: 1_000,
            cltv_expiry_delta: 72,
            htlc_minimum_msat: Some(1),
            htlc_maximum_msat: None,
        }
    }

    /// The authenticated identity a contact's share arrives under.
    fn id(ln: PublicKey) -> String {
        format!("id-{ln}")
    }

    fn scids(hint: &RouteHint) -> Vec<u64> {
        hint.0.iter().map(|h| h.short_channel_id).collect()
    }

    /// Line us(1) – c(2) – d(3) – e(4) – b(5); scid n = channel into node n.
    fn line() -> (ContactHops, [PublicKey; 5]) {
        let k = [key(1), key(2), key(3), key(4), key(5)];
        let store = ContactHops::default();
        store.learn(&id(k[1]), k[1], &[shared(k[0], 2)]);
        store.learn(&id(k[2]), k[2], &[shared(k[1], 3)]);
        store.learn(&id(k[3]), k[3], &[shared(k[2], 4)]);
        store.learn(&id(k[4]), k[4], &[shared(k[3], 5)]);
        (store, k)
    }

    #[test]
    fn three_hop_payee_gets_a_two_channel_hint_from_our_channel_peer() {
        let (store, k) = line();
        let hints = store.hints_to(&k[3], &k[0], &[k[1]]);
        assert_eq!(hints.len(), 1);
        assert_eq!(scids(&hints[0]), vec![3, 4]);
        assert_eq!(hints[0].0[0].src_node_id, k[1]);
        assert_eq!(hints[0].0[1].src_node_id, k[2]);
        assert_eq!(hints[0].0[0].fees.base_msat, 10);
    }

    #[test]
    fn four_hop_payee_gets_a_three_channel_hint() {
        let (store, k) = line();
        let hints = store.hints_to(&k[4], &k[0], &[k[1]]);
        assert_eq!(hints.len(), 1);
        assert_eq!(scids(&hints[0]), vec![3, 4, 5]);
    }

    #[test]
    fn hints_stop_at_three_channels() {
        let k: Vec<PublicKey> = (1..=6).map(key).collect();
        let store = ContactHops::default();
        for i in 1..6 {
            store.learn(&id(k[i]), k[i], &[shared(k[i - 1], i as u64 + 1)]);
        }
        // Payee five hops away: the hint would need four channels.
        assert!(store.hints_to(&k[5], &k[0], &[k[1]]).is_empty());
    }

    #[test]
    fn hints_need_one_of_our_channel_peers_at_the_start() {
        let (store, k) = line();
        assert!(store.hints_to(&k[3], &k[0], &[]).is_empty());
        assert!(store.hints_to(&k[3], &k[0], &[key(9)]).is_empty());
    }

    #[test]
    fn hints_never_route_through_us_or_loop() {
        // Ring us(1) – c(2) – b(3) – d(4) – us(1).
        let k = [key(1), key(2), key(3), key(4)];
        let store = ContactHops::default();
        store.learn(&id(k[1]), k[1], &[shared(k[0], 12), shared(k[2], 23)]);
        store.learn(&id(k[2]), k[2], &[shared(k[1], 23), shared(k[3], 34)]);
        store.learn(&id(k[3]), k[3], &[shared(k[2], 34), shared(k[0], 41)]);
        let hints = store.hints_to(&k[2], &k[0], &[k[1], k[3]]);
        let mut got: Vec<Vec<u64>> = hints.iter().map(scids).collect();
        got.sort();
        assert_eq!(got, vec![vec![23], vec![34]]);
        for hint in &hints {
            assert!(hint.0.iter().all(|h| h.src_node_id != k[0]));
        }
    }

    #[test]
    fn shortest_hints_come_first_and_count_is_capped() {
        let us = key(1);
        let payee = key(2);
        let store = ContactHops::default();
        // 12 peers, each with a channel straight into the payee.
        let peers: Vec<PublicKey> = (10..22).map(key).collect();
        let mut into_payee: Vec<RouteHop> = peers
            .iter()
            .enumerate()
            .map(|(i, p)| shared(*p, 100 + i as u64))
            .collect();
        into_payee.truncate(MAX_HOPS_PER_CONTACT);
        store.learn(&id(payee), payee, &into_payee);
        let hints = store.hints_to(&payee, &us, &peers);
        assert_eq!(hints.len(), MAX_HINTS);
        assert!(hints.iter().all(|h| h.0.len() == 1));
    }

    #[test]
    fn a_contact_cannot_describe_a_hop_out_of_itself_or_garbage() {
        let store = ContactHops::default();
        let c = key(2);
        let bad_key = RouteHop {
            src: "zz".into(),
            ..shared(key(1), 7)
        };
        store.learn(&id(c), c, &[shared(c, 5), bad_key, shared(key(1), 0)]);
        assert_eq!(store.contacts(), 0, "nothing usable, nothing kept");
    }

    #[test]
    fn per_contact_list_is_capped_deduplicated_and_replaced() {
        let store = ContactHops::default();
        let c = key(2);
        let many: Vec<RouteHop> = (0..40).map(|i| shared(key(3), 1 + (i % 20))).collect();
        store.learn(&id(c), c, &many);
        let hints = store.hints_to(&c, &key(1), &[key(3)]);
        assert_eq!(hints.len(), MAX_HINTS);
        let kept = store.lock().entries.get(&id(c)).unwrap().hops.len();
        assert_eq!(kept, MAX_HOPS_PER_CONTACT);
        // A fresh empty share forgets the contact.
        store.learn(&id(c), c, &[]);
        assert_eq!(store.contacts(), 0);
    }

    #[test]
    fn contact_store_is_bounded_and_evicts_the_oldest() {
        let store = ContactHops::default();
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let keys: Vec<PublicKey> = (0..=MAX_CONTACTS as u32)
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
            store.learn(&id(*k), *k, &[shared(key(3), 1)]);
        }
        assert_eq!(store.contacts(), MAX_CONTACTS);
        assert!(store.hints_to(&keys[0], &key(1), &[key(3)]).is_empty());
        assert_eq!(store.hints_to(&keys[MAX_CONTACTS], &key(1), &[key(3)]).len(), 1);
    }

    /// A settled contact may sign any Lightning key with its own identity.
    /// Signing another contact's key must not let it clear or replace the
    /// routes that contact shared into itself.
    #[test]
    fn a_contact_cannot_clear_or_replace_another_contacts_hops() {
        let (store, k) = line();
        let b = k[3];
        let attacker = "id-attacker";
        let own = |store: &ContactHops| {
            store
                .hints_to(&b, &k[0], &[k[1]])
                .iter()
                .any(|h| scids(h) == vec![3, 4])
        };
        assert!(own(&store));
        // A clears "its" hops under B's key: B's own hops stay.
        store.learn(attacker, b, &[]);
        assert!(own(&store), "another contact cleared B's routes");
        // A replaces the hops under B's key: B's own hops stay.
        store.learn(attacker, b, &[shared(key(9), 99)]);
        assert!(own(&store), "another contact replaced B's routes");
        // A's later clear removes only what A shared.
        store.learn(attacker, b, &[]);
        assert!(own(&store));
        // B's own empty share clears B's routes.
        store.learn(&id(b), b, &[]);
        assert!(store.hints_to(&b, &k[0], &[k[1]]).is_empty());
    }

    /// A bogus one-hop hint from one of our channel peers straight into B,
    /// shared cheaply by another identity that signed B's key.
    fn injected(from: PublicKey) -> RouteHop {
        RouteHop {
            fee_base_msat: 0,
            fee_ppm: 0,
            ..shared(from, 99)
        }
    }

    /// Another settled identity signs B's Lightning key after B and shares a
    /// cheap one-hop channel from our channel peer into B. It must not reach
    /// the router while B's own route exists, however short and cheap it is.
    #[test]
    fn a_third_party_hop_into_the_payee_cannot_outrank_the_payees_own() {
        let (store, k) = line();
        let b = k[3];
        store.learn("id-attacker", b, &[injected(k[1])]);
        let hints = store.hints_to(&b, &k[0], &[k[1]]);
        let got: Vec<Vec<u64>> = hints.iter().map(scids).collect();
        assert_eq!(got, vec![vec![3, 4]], "only B's own route is offered");
        // Re-sharing does not make the attacker's claim older.
        store.learn("id-attacker", b, &[injected(k[1])]);
        assert_eq!(store.hints_to(&b, &k[0], &[k[1]]), hints);
        // B refreshing its own share keeps B the owner.
        store.learn(&id(b), b, &[shared(k[2], 4)]);
        assert_eq!(store.hints_to(&b, &k[0], &[k[1]]), hints);
    }

    /// The same, when the other identity claimed B's key before B did: its
    /// bogus hop is used once, and the failed send moves it behind B for good.
    #[test]
    fn a_failed_send_moves_a_third_party_that_claimed_first_behind_the_payee() {
        let k = [key(1), key(2), key(3), key(4)];
        let b = k[3];
        let store = ContactHops::default();
        store.learn("id-attacker", b, &[injected(k[1])]);
        store.learn(&id(k[1]), k[1], &[shared(k[0], 2)]);
        store.learn(&id(k[2]), k[2], &[shared(k[1], 3)]);
        store.learn(&id(b), b, &[shared(k[2], 4)]);
        let first: Vec<Vec<u64>> = store.hints_to(&b, &k[0], &[k[1]]).iter().map(scids).collect();
        assert_eq!(first, vec![vec![99]]);
        store.send_failed(&b);
        let own = vec![vec![3, 4]];
        let after: Vec<Vec<u64>> = store.hints_to(&b, &k[0], &[k[1]]).iter().map(scids).collect();
        assert_eq!(after, own, "the failed claimant's hop is withheld");
        // Clearing and re-sharing starts a new claim behind B.
        store.learn("id-attacker", b, &[]);
        store.learn("id-attacker", b, &[injected(k[1])]);
        let again: Vec<Vec<u64>> = store.hints_to(&b, &k[0], &[k[1]]).iter().map(scids).collect();
        assert_eq!(again, own);
    }

    /// An injected hop into a node in the middle of the route is withheld the
    /// same way, and a failed send reaches contested keys behind the payee.
    #[test]
    fn a_third_party_hop_into_a_middle_node_is_withheld() {
        let (store, k) = line();
        let (d, b) = (k[2], k[3]);
        // Another identity signs D's key and shares a cheaper channel into D.
        store.learn("id-attacker", d, &[RouteHop { fee_base_msat: 0, ..shared(k[1], 77) }]);
        let got: Vec<Vec<u64>> = store.hints_to(&b, &k[0], &[k[1]]).iter().map(scids).collect();
        assert_eq!(got, vec![vec![3, 4]]);
        // A failed send to B moves D's owner behind the other claimant.
        store.send_failed(&b);
        let got: Vec<Vec<u64>> = store.hints_to(&b, &k[0], &[k[1]]).iter().map(scids).collect();
        assert_eq!(got, vec![vec![77, 4]]);
    }

    /// Failed sends never reorder keys that only one identity claims.
    #[test]
    fn a_failed_send_leaves_uncontested_routes_alone() {
        let (store, k) = line();
        let before = store.hints_to(&k[4], &k[0], &[k[1]]);
        for _ in 0..3 {
            store.send_failed(&k[4]);
        }
        assert_eq!(store.hints_to(&k[4], &k[0], &[k[1]]), before);
        assert_eq!(before.len(), 1);
    }

    /// A contact's CLTV delta is capped: anything above one day of blocks is
    /// dropped instead of reaching the router.
    #[test]
    fn a_shared_hop_above_the_cltv_cap_is_dropped() {
        let c = key(2);
        let with = |delta: u16| RouteHop {
            cltv_expiry_delta: delta,
            ..shared(key(3), 5)
        };
        assert!(to_hint_hop(&c, &with(MAX_HOP_CLTV_EXPIRY_DELTA)).is_some());
        assert!(to_hint_hop(&c, &with(MAX_HOP_CLTV_EXPIRY_DELTA + 1)).is_none());
        assert!(to_hint_hop(&c, &with(u16::MAX)).is_none());
        let store = ContactHops::default();
        store.learn(&id(c), c, &[with(u16::MAX)]);
        assert_eq!(store.contacts(), 0, "nothing usable, nothing kept");
        store.learn(&id(c), c, &[with(u16::MAX), RouteHop { scid: 6, ..with(144) }]);
        let hints = store.hints_to(&c, &key(1), &[key(3)]);
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].0[0].short_channel_id, 6);
        assert_eq!(hints[0].0[0].cltv_expiry_delta, 144);
    }

    /// One identity holds one entry: a contact that moves to a new Lightning
    /// key leaves nothing behind under the old one.
    #[test]
    fn a_contact_that_rotates_its_key_keeps_one_entry() {
        let store = ContactHops::default();
        let (old, new) = (key(2), key(4));
        store.learn("id-c", old, &[shared(key(3), 5)]);
        store.learn("id-c", new, &[shared(key(3), 6)]);
        assert!(store.hints_to(&old, &key(1), &[key(3)]).is_empty());
        assert_eq!(store.hints_to(&new, &key(1), &[key(3)]).len(), 1);
        assert_eq!(store.contacts(), 1);
    }

    #[test]
    fn merge_keeps_invoice_hints_first_and_drops_duplicates() {
        let (store, k) = line();
        let built = store.hints_to(&k[3], &k[0], &[k[1]]);
        let learned = vec![RouteHint(vec![to_hint_hop(&k[3], &shared(k[2], 4)).unwrap()])];
        let merged = merge_hints(learned.clone(), built.clone());
        assert_eq!(merged[0], learned[0]);
        assert_eq!(merged.len(), 2);
        assert_eq!(merge_hints(built.clone(), built.clone()), built);
    }
}
