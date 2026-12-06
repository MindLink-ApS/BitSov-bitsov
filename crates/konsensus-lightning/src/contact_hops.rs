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
/// Unfinished paths kept per search depth: one per node, cheapest first.
const MAX_FRONTIER: usize = 64;
/// Shared channels a single route search may examine in total. Settled
/// identities can all claim the same Lightning keys, so the graph is not
/// trusted to be small; payment dispatch waits on this search.
const MAX_SEARCH_EDGES: usize = 8_192;

/// What one contact identity shared: channels into the Lightning key it signed.
struct Entry {
    ln: PublicKey,
    hops: Vec<RouteHintHop>,
    seq: u64,
}

#[derive(Default)]
struct Inner {
    /// Contact identity → its signed Lightning key and the channels into it.
    entries: HashMap<String, Entry>,
    seq: u64,
}

impl Inner {
    /// Channels into each Lightning key, across every identity that shared
    /// hops into it (oldest share first, duplicates dropped).
    fn inbound(&self) -> HashMap<PublicKey, Vec<&RouteHintHop>> {
        let mut entries: Vec<&Entry> = self.entries.values().collect();
        entries.sort_by_key(|e| e.seq);
        let mut into: HashMap<PublicKey, Vec<&RouteHintHop>> = HashMap::new();
        for entry in entries {
            let list = into.entry(entry.ln).or_default();
            for hop in &entry.hops {
                if !list.iter().any(|h| {
                    h.src_node_id == hop.src_node_id && h.short_channel_id == hop.short_channel_id
                }) {
                    list.push(hop);
                }
            }
        }
        into
    }
}

/// Work one route search did, for bounding it in tests.
#[derive(Default, Debug)]
struct SearchStats {
    /// Edges examined.
    edges: usize,
    /// Largest set of unfinished paths held at once.
    peak_frontier: usize,
}

#[derive(Default)]
pub(crate) struct ContactHops {
    inner: Mutex<Inner>,
}

/// Fee a hop charges on a 1,000 sat payment, in msat: the yardstick for
/// keeping the cheapest path into each node.
fn hop_cost(hop: &RouteHintHop) -> u64 {
    u64::from(hop.fees.base_msat).saturating_add(u64::from(hop.fees.proportional_millionths))
}

fn cost(path: &[RouteHintHop]) -> u64 {
    path.iter().fold(0, |sum, hop| sum.saturating_add(hop_cost(hop)))
}

/// Convert a shared hop into a router hint hop. `None` for a malformed key or
/// a hop that claims to start at the contact itself.
pub(crate) fn to_hint_hop(contact: &PublicKey, hop: &RouteHop) -> Option<RouteHintHop> {
    let src: PublicKey = hop.src.parse().ok()?;
    if &src == contact || hop.scid == 0 {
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
            },
        );
    }

    /// Hints that reach `payee` from one of our channel peers over contacts'
    /// shared channels, shortest first. Paths never pass through `us` or
    /// visit a node twice, and use at most [`MAX_HINT_HOPS`] channels. The
    /// search is bounded in memory and work whatever contacts shared.
    pub(crate) fn hints_to(
        &self,
        payee: &PublicKey,
        us: &PublicKey,
        first_hop_peers: &[PublicKey],
    ) -> Vec<RouteHint> {
        self.search(payee, us, first_hop_peers).0
    }

    fn search(
        &self,
        payee: &PublicKey,
        us: &PublicKey,
        first_hop_peers: &[PublicKey],
    ) -> (Vec<RouteHint>, SearchStats) {
        let mut stats = SearchStats::default();
        if payee == us || first_hop_peers.is_empty() {
            return (Vec::new(), stats);
        }
        let inner = self.lock();
        let inbound = inner.inbound();
        let mut found: Vec<Vec<RouteHintHop>> = Vec::new();
        let done = |found: Vec<Vec<RouteHintHop>>, stats| {
            (found.into_iter().map(RouteHint).collect(), stats)
        };
        // Breadth-first from the payee backwards, so shorter hints come first.
        // Each depth keeps one path per node (the cheapest) and at most
        // MAX_FRONTIER of them, and the whole search examines at most
        // MAX_SEARCH_EDGES shared channels: parallel channels or many
        // identities claiming the same keys cannot multiply the paths held.
        let mut frontier: Vec<(PublicKey, Vec<RouteHintHop>)> = vec![(*payee, Vec::new())];
        for depth in 0..MAX_HINT_HOPS {
            let last_depth = depth + 1 == MAX_HINT_HOPS;
            let mut next: HashMap<PublicKey, (u64, Vec<RouteHintHop>)> = HashMap::new();
            for (node, path) in &frontier {
                let Some(into) = inbound.get(node) else {
                    continue;
                };
                let path_cost = cost(path);
                for &hop in into {
                    if stats.edges >= MAX_SEARCH_EDGES {
                        return done(found, stats);
                    }
                    stats.edges += 1;
                    let src = hop.src_node_id;
                    if &src == us
                        || &src == payee
                        || path.iter().any(|h| h.src_node_id == src)
                    {
                        continue;
                    }
                    let extend = || {
                        let mut longer = Vec::with_capacity(path.len() + 1);
                        longer.push(hop.clone());
                        longer.extend(path.iter().cloned());
                        longer
                    };
                    if first_hop_peers.contains(&src) {
                        found.push(extend());
                        if found.len() >= MAX_HINTS {
                            return done(found, stats);
                        }
                    }
                    // Paths at the last depth can only end as hints.
                    if last_depth {
                        continue;
                    }
                    let total = path_cost.saturating_add(hop_cost(hop));
                    if next.get(&src).is_some_and(|(kept, _)| *kept <= total) {
                        continue;
                    }
                    next.insert(src, (total, extend()));
                }
            }
            if next.is_empty() {
                break;
            }
            let mut next: Vec<(PublicKey, (u64, Vec<RouteHintHop>))> = next.into_iter().collect();
            next.sort_by_key(|(node, (total, _))| (*total, node.serialize()));
            next.truncate(MAX_FRONTIER);
            stats.peak_frontier = stats.peak_frontier.max(next.len());
            frontier = next.into_iter().map(|(node, (_, path))| (node, path)).collect();
        }
        done(found, stats)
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

    /// `per_layer` identities claim each key of a three-layer chain from the
    /// payee that never reaches our channel peers, each sharing the cap of
    /// parallel channels.
    fn layered_flood(per_layer: usize) -> ContactHops {
        let layers = [key(2), key(3), key(4), key(5)];
        let store = ContactHops::default();
        let mut scid = 1_000u64;
        let mut ident = 0;
        for w in layers.windows(2) {
            let (into, from) = (w[0], w[1]);
            for _ in 0..per_layer {
                let hops: Vec<RouteHop> = (0..MAX_HOPS_PER_CONTACT)
                    .map(|_| {
                        scid += 1;
                        shared(from, scid)
                    })
                    .collect();
                ident += 1;
                store.learn(&format!("id-flood-{ident}"), into, &hops);
            }
        }
        assert_eq!(store.contacts(), 3 * per_layer);
        store
    }

    /// Settled identities may all claim the same Lightning keys, each with
    /// its own parallel channels. Twelve such identities used to grow
    /// 64^3 = 262,144 unfinished paths (48 identities: gigabytes) during
    /// payment dispatch; the search must stay small and still end empty.
    #[test]
    fn parallel_claims_on_shared_keys_cannot_blow_up_the_search() {
        for per_layer in [4, 16] {
            let store = layered_flood(per_layer);
            let started = std::time::Instant::now();
            let (hints, stats) = store.search(&key(2), &key(1), &[key(9)]);
            assert!(hints.is_empty());
            assert!(
                stats.peak_frontier <= MAX_FRONTIER,
                "frontier grew to {}",
                stats.peak_frontier
            );
            assert!(stats.edges <= MAX_SEARCH_EDGES, "examined {} edges", stats.edges);
            assert!(started.elapsed() < std::time::Duration::from_millis(500));
        }
    }

    /// The same flood beside an honest line: the honest hint is still found.
    #[test]
    fn a_flood_on_shared_keys_does_not_hide_an_honest_route() {
        let (store, k) = line();
        let mut scid = 1_000u64;
        for i in 0..8 {
            let hops: Vec<RouteHop> = (0..MAX_HOPS_PER_CONTACT)
                .map(|_| {
                    scid += 1;
                    shared(key(40 + (i % 2) as u8), scid)
                })
                .collect();
            store.learn(&format!("id-flood-{i}"), k[3], &hops);
        }
        let hints = store.hints_to(&k[3], &k[0], &[k[1]]);
        assert!(hints.iter().any(|h| scids(h) == vec![3, 4]));
    }
}
