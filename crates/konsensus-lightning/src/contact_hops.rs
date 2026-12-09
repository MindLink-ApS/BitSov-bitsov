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
//! share replaces or clears only the sharing identity's own hops, so a
//! contact that signs someone else's Lightning key can add hops toward it but
//! never clear or replace the hops another contact shared. A contact that lies
//! about its hops can make our routes through it fail, never move a payment's
//! destination, amount or fee limit. The store is in memory and bounded; contacts send
//! their list again after a restart and whenever it changes.
//!
//! Every share is also a claim on the Lightning key it was signed for, and
//! the claim is kept when the list is empty: an empty list (every peer that
//! predates hop sharing, or a node whose channels are briefly unusable) clears
//! that identity's hops but never hands its key to another claimant. When
//! several identities claim one key, the one that has claimed it longest is
//! its owner; the others are third parties. Hints made only of owners' hops
//! are used when there are any; hints with a third-party hop are only a
//! fallback when there are none. Next to the payee's own invoice hints (signed
//! by the payee's Lightning key) only owner-built hints that end in a channel
//! the payee itself signed are added, after them; third-party hints never.
//!
//! A failed send blames only the contact hops it carried. An owner whose hops
//! were carried is moved behind the other claimants of its key when there are
//! any, so a third party that claimed first costs at most one failed send. A
//! third party whose hops were carried loses them until it shares again.
//! Failures of sends that carried no contact hops change nothing here.
//!
//! Shared CLTV deltas above [`MAX_HOP_CLTV_EXPIRY_DELTA`] are dropped, so a
//! contact cannot make us lock an HTLC for longer than our own settings would.
//!
//! The route search runs during payment dispatch under the store lock, and
//! every settled identity may claim the same keys with its own parallel
//! channels, so its memory and work are capped: one path per node and kind
//! (owner-built or fallback) per depth, `MAX_FRONTIER` paths per depth and
//! `MAX_SEARCH_EDGES` channels examined per search, owner-built ones first.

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
/// Unfinished paths kept per search depth: at most one owner-built and one
/// fallback path per node, the cheapest, owner-built ones first.
const MAX_FRONTIER: usize = 64;
/// Shared channels one route search may examine in total. Settled identities
/// can all claim the same Lightning keys, so the graph is not trusted to be
/// small; payment dispatch waits on this search under the store lock.
const MAX_SEARCH_EDGES: usize = 8_192;
// Owner-built work (one owner per key, at most MAX_HOPS_PER_CONTACT channels
// into it) always fits in its half of the budget.
const _: () = assert!(MAX_HINT_HOPS * MAX_FRONTIER * MAX_HOPS_PER_CONTACT <= MAX_SEARCH_EDGES / 2);

/// What one contact identity shared: its claim on the Lightning key it
/// signed, and the channels into that key (possibly none).
struct Entry {
    ln: PublicKey,
    hops: Vec<RouteHintHop>,
    seq: u64,
    /// When this identity's claim on `ln` started (or when it was last moved
    /// behind the other claimants). The lowest value among the identities
    /// claiming one key is that key's owner, whether or not it has hops.
    since: u64,
}

#[derive(Default)]
struct Inner {
    /// Contact identity → its claimed Lightning key and the channels into it.
    entries: HashMap<String, Entry>,
    seq: u64,
}

impl Inner {
    /// The identity that has claimed `key` longest.
    fn owner_of(&self, key: &PublicKey) -> Option<&String> {
        self.entries
            .iter()
            .filter(|(_, e)| &e.ln == key)
            .min_by_key(|(_, e)| (e.since, e.seq))
            .map(|(id, _)| id)
    }

    /// Channels into each Lightning key, across every identity that shared
    /// hops into it, each marked `true` when shared by the key's owner. The
    /// owner's hops come first and win over another identity's version of the
    /// same channel; the rest follow by claim age (duplicates dropped).
    fn inbound(&self) -> HashMap<PublicKey, Vec<(bool, &RouteHintHop)>> {
        let mut entries: Vec<&Entry> = self.entries.values().collect();
        entries.sort_by_key(|e| (e.since, e.seq));
        let mut into: HashMap<PublicKey, Vec<(bool, &RouteHintHop)>> = HashMap::new();
        let mut owned: HashSet<PublicKey> = HashSet::new();
        let mut seen: HashSet<(PublicKey, PublicKey, u64)> = HashSet::new();
        for entry in entries {
            // Sorted by claim age, so the first identity seen per key owns
            // it, even when it currently shares no hops.
            let owner = owned.insert(entry.ln);
            if entry.hops.is_empty() {
                continue;
            }
            let list = into.entry(entry.ln).or_default();
            for hop in &entry.hops {
                if seen.insert((entry.ln, hop.src_node_id, hop.short_channel_id)) {
                    list.push((owner, hop));
                }
            }
        }
        into
    }
}

/// Work one route search did, for bounding it in tests.
#[derive(Default, Debug)]
struct SearchStats {
    /// Shared channels examined.
    edges: usize,
    /// Largest set of unfinished paths held at once.
    peak_frontier: usize,
}

/// Fee a hop charges on a 1,000 sat payment, in msat: the yardstick for
/// keeping the cheapest path into each node.
fn hop_cost(hop: &RouteHintHop) -> u64 {
    u64::from(hop.fees.base_msat).saturating_add(u64::from(hop.fees.proportional_millionths))
}

fn cost(path: &[RouteHintHop]) -> u64 {
    path.iter().fold(0, |sum, hop| sum.saturating_add(hop_cost(hop)))
}

/// Hints built from contacts' shared channels for one payee.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct ContactHints {
    pub(crate) hints: Vec<RouteHint>,
    /// The hints carry a hop shared by a third party: no hint made only of
    /// owners' hops exists. Such hints are a fallback only.
    pub(crate) third_party: bool,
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

    /// Record what the identity `contact_id` shared for `contact`, the
    /// Lightning key that identity signed. Malformed hops are dropped and the
    /// list is capped. The identity's claim on the key is kept even when no
    /// hops are left, and keeps its age while the key stays the same. Entries
    /// of other identities are never touched, even when they claim the same
    /// Lightning key.
    pub(crate) fn learn(&self, contact_id: &str, contact: PublicKey, hops: &[RouteHop]) {
        let mut seen = HashSet::new();
        let kept: Vec<RouteHintHop> = hops
            .iter()
            .filter_map(|hop| to_hint_hop(&contact, hop))
            .filter(|hop| seen.insert((hop.src_node_id, hop.short_channel_id)))
            .take(MAX_HOPS_PER_CONTACT)
            .collect();
        let mut inner = self.lock();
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

    /// A send to `payee` that carried the contact-built hints `carried`
    /// failed or was refused. Only the identities whose hops were carried are
    /// touched: an owner is moved behind the other claimants of its key when
    /// there are any, and a third party loses its hops until it shares again.
    /// Owners of keys nobody else claims, and every identity whose hops the
    /// send did not carry, are left as they are. With `payee_signed` the send
    /// also carried the payee's invoice hints and every carried channel into
    /// the payee is one the payee signed, so those channels blame no one.
    pub(crate) fn send_failed(&self, payee: &PublicKey, carried: &[RouteHint], payee_signed: bool) {
        let mut inner = self.lock();
        let mut demote: HashSet<String> = HashSet::new();
        let mut clear: HashSet<String> = HashSet::new();
        for hint in carried {
            for (i, hop) in hint.0.iter().enumerate() {
                // The key this channel leads into: the next hop's source, or
                // the payee for the last one.
                let into = hint.0.get(i + 1).map_or(*payee, |next| next.src_node_id);
                if payee_signed && &into == payee {
                    continue;
                }
                let sharers: Vec<&String> = inner
                    .entries
                    .iter()
                    .filter(|(_, e)| {
                        e.ln == into
                            && e.hops.iter().any(|h| {
                                h.src_node_id == hop.src_node_id
                                    && h.short_channel_id == hop.short_channel_id
                            })
                    })
                    .map(|(id, _)| id)
                    .collect();
                if sharers.is_empty() {
                    continue;
                }
                let owner = inner.owner_of(&into);
                if owner.is_some_and(|o| sharers.contains(&o)) {
                    // Built from the owner's version of the channel.
                    let contested = inner.entries.values().filter(|e| e.ln == into).count() > 1;
                    if contested {
                        demote.extend(owner.cloned());
                    }
                } else {
                    clear.extend(sharers.into_iter().cloned());
                }
            }
        }
        for id in demote {
            inner.seq += 1;
            let seq = inner.seq;
            if let Some(entry) = inner.entries.get_mut(&id) {
                entry.since = seq;
            }
        }
        for id in clear {
            if let Some(entry) = inner.entries.get_mut(&id) {
                entry.hops.clear();
            }
        }
    }

    /// Hints that reach `payee` from one of our channel peers over contacts'
    /// shared channels, shortest first. Paths never pass through `us` or
    /// visit a node twice, and use at most [`MAX_HINT_HOPS`] channels. Hints
    /// made only of hops shared by the owners of the keys they lead into are
    /// returned when there are any; hints with a third-party hop only when
    /// there are none, marked as such. The search is bounded in memory and
    /// work whatever contacts shared.
    pub(crate) fn build(
        &self,
        payee: &PublicKey,
        us: &PublicKey,
        first_hop_peers: &[PublicKey],
    ) -> ContactHints {
        self.search(payee, us, first_hop_peers).0
    }

    fn search(
        &self,
        payee: &PublicKey,
        us: &PublicKey,
        first_hop_peers: &[PublicKey],
    ) -> (ContactHints, SearchStats) {
        let mut stats = SearchStats::default();
        if payee == us || first_hop_peers.is_empty() {
            return (ContactHints::default(), stats);
        }
        let inner = self.lock();
        let inbound = inner.inbound();
        let mut found: Vec<Vec<RouteHintHop>> = Vec::new();
        let mut third_party: Vec<Vec<RouteHintHop>> = Vec::new();
        // Breadth-first from the payee backwards, so shorter hints come first.
        // Each path carries whether every hop in it came from a key's owner.
        // Each depth keeps one owner-built and one fallback path per node (the
        // cheapest), at most MAX_FRONTIER of them with owner-built ones first,
        // and paths at the last depth only end as hints. Owner-built
        // extensions are examined before fallback ones, each against half of
        // MAX_SEARCH_EDGES: an owner shares at most MAX_HOPS_PER_CONTACT
        // channels into its key, so owner-built work stays far below its half,
        // and however many identities claim the same keys, their channels can
        // only use up the fallback half. Memory and work are bounded whatever
        // contacts shared, and a flood never hides the owners' routes.
        const BUDGET: usize = MAX_SEARCH_EDGES / 2;
        let (mut owner_edges, mut fallback_edges) = (0usize, 0usize);
        let mut frontier: Vec<(PublicKey, Vec<RouteHintHop>, bool)> =
            vec![(*payee, Vec::new(), true)];
        for depth in 0..MAX_HINT_HOPS {
            let last_depth = depth + 1 == MAX_HINT_HOPS;
            let mut next: HashMap<(PublicKey, bool), (u64, Vec<RouteHintHop>)> = HashMap::new();
            'pass: for fallback in [false, true] {
                for (node, path, owned) in &frontier {
                    let Some(into) = inbound.get(node) else {
                        continue;
                    };
                    // The owner's channels lead each list.
                    let split = into.iter().take_while(|(by_owner, _)| *by_owner).count();
                    let edges = match (fallback, *owned) {
                        (false, true) => &into[..split],
                        (false, false) => continue,
                        (true, true) => &into[split..],
                        (true, false) => &into[..],
                    };
                    let path_cost = cost(path);
                    for &(_, hop) in edges {
                        let spent = if fallback {
                            &mut fallback_edges
                        } else {
                            &mut owner_edges
                        };
                        if *spent >= BUDGET {
                            break 'pass;
                        }
                        *spent += 1;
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
                        let owned = !fallback;
                        if first_hop_peers.contains(&src) {
                            if owned {
                                found.push(extend());
                                if found.len() >= MAX_HINTS {
                                    return (
                                        ContactHints {
                                            hints: found.into_iter().map(RouteHint).collect(),
                                            third_party: false,
                                        },
                                        stats,
                                    );
                                }
                            } else if third_party.len() < MAX_HINTS {
                                third_party.push(extend());
                            }
                        }
                        if last_depth {
                            continue;
                        }
                        let total = path_cost.saturating_add(hop_cost(hop));
                        if next
                            .get(&(src, owned))
                            .is_some_and(|(kept, _)| *kept <= total)
                        {
                            continue;
                        }
                        next.insert((src, owned), (total, extend()));
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            let mut next: Vec<_> = next.into_iter().collect();
            next.sort_by_key(|((node, owned), (total, _))| (!*owned, *total, node.serialize()));
            next.truncate(MAX_FRONTIER);
            stats.peak_frontier = stats.peak_frontier.max(next.len());
            frontier = next
                .into_iter()
                .map(|((node, owned), (_, path))| (node, path, owned))
                .collect();
        }
        if found.is_empty() {
            return (
                ContactHints {
                    third_party: !third_party.is_empty(),
                    hints: third_party.into_iter().map(RouteHint).collect(),
                },
                stats,
            );
        }
        (
            ContactHints {
                hints: found.into_iter().map(RouteHint).collect(),
                third_party: false,
            },
            stats,
        )
    }

    /// The hints of [`Self::build`] alone.
    #[cfg(test)]
    pub(crate) fn hints_to(
        &self,
        payee: &PublicKey,
        us: &PublicKey,
        first_hop_peers: &[PublicKey],
    ) -> Vec<RouteHint> {
        self.build(payee, us, first_hop_peers).hints
    }

    /// Identities currently sharing at least one hop.
    #[cfg(test)]
    pub(crate) fn contacts(&self) -> usize {
        self.lock().entries.values().filter(|e| !e.hops.is_empty()).count()
    }

    /// Identities claiming a Lightning key, with or without hops.
    #[cfg(test)]
    pub(crate) fn claims(&self) -> usize {
        self.lock().entries.len()
    }

    /// The identity that owns `key`.
    #[cfg(test)]
    pub(crate) fn owner(&self, key: &PublicKey) -> Option<String> {
        self.lock().owner_of(key).cloned()
    }
}

/// The contact-built hints a keysend to a payee may carry next to the
/// payee's own invoice hints `learned`. With no invoice hints every built
/// hint is allowed (third-party ones are already only a fallback). With
/// invoice hints, third-party hints are never added, and an owner-built hint
/// only when its last channel into the payee is one the payee itself signed
/// in an invoice: the payee's signature, not a contact's claim, decides which
/// channels lead into it.
pub(crate) fn admissible(learned: &[RouteHint], built: ContactHints) -> Vec<RouteHint> {
    if learned.is_empty() {
        return built.hints;
    }
    if built.third_party {
        return Vec::new();
    }
    let signed: HashSet<(PublicKey, u64)> = learned
        .iter()
        .filter_map(|hint| hint.0.last())
        .map(|hop| (hop.src_node_id, hop.short_channel_id))
        .collect();
    built
        .hints
        .into_iter()
        .filter(|hint| {
            hint.0
                .last()
                .is_some_and(|hop| signed.contains(&(hop.src_node_id, hop.short_channel_id)))
        })
        .collect()
}

/// Invoice-learned hints first (they come from the payee's own signature),
/// then contact-built ones not already present, capped at [`MAX_HINTS`].
#[cfg(test)]
pub(crate) fn merge_hints(learned: Vec<RouteHint>, built: Vec<RouteHint>) -> Vec<RouteHint> {
    merge_carrying(learned, built).0
}

/// [`merge_hints`], also returning the contact-built hints that made it in:
/// the only ones a send carries as contact hops. A built hint cut by the cap
/// or identical to an invoice hint is not among them.
pub(crate) fn merge_carrying(
    mut learned: Vec<RouteHint>,
    built: Vec<RouteHint>,
) -> (Vec<RouteHint>, Vec<RouteHint>) {
    learned.truncate(MAX_HINTS);
    let mut carried = Vec::new();
    for hint in built {
        if learned.len() >= MAX_HINTS {
            break;
        }
        if !learned.contains(&hint) {
            learned.push(hint.clone());
            carried.push(hint);
        }
    }
    (learned, carried)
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
        // A fresh empty share forgets the contact's hops, not its claim.
        store.learn(&id(c), c, &[]);
        assert_eq!(store.contacts(), 0);
        assert_eq!(store.claims(), 1);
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
        let carried = store.hints_to(&b, &k[0], &[k[1]]);
        let first: Vec<Vec<u64>> = carried.iter().map(scids).collect();
        assert_eq!(first, vec![vec![99]]);
        store.send_failed(&b, &carried, false);
        let own = vec![vec![3, 4]];
        let after: Vec<Vec<u64>> = store.hints_to(&b, &k[0], &[k[1]]).iter().map(scids).collect();
        assert_eq!(after, own, "the failed claimant's hop is withheld");
        // Clearing and re-sharing keeps the claim behind B.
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
        let carried = store.hints_to(&b, &k[0], &[k[1]]);
        let got: Vec<Vec<u64>> = carried.iter().map(scids).collect();
        assert_eq!(got, vec![vec![3, 4]]);
        // A failed send to B moves D's owner behind the other claimant.
        store.send_failed(&b, &carried, false);
        let got: Vec<Vec<u64>> = store.hints_to(&b, &k[0], &[k[1]]).iter().map(scids).collect();
        assert_eq!(got, vec![vec![77, 4]]);
    }

    /// Failed sends never reorder keys that only one identity claims.
    #[test]
    fn a_failed_send_leaves_uncontested_routes_alone() {
        let (store, k) = line();
        let before = store.hints_to(&k[4], &k[0], &[k[1]]);
        for _ in 0..3 {
            store.send_failed(&k[4], &before, false);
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

    fn all_scids(hints: &[RouteHint]) -> Vec<Vec<u64>> {
        hints.iter().map(scids).collect()
    }

    /// B's invoice hint: the channel `D → B` (scid 4), signed by B.
    fn invoice_into(b: PublicKey, d: PublicKey) -> Vec<RouteHint> {
        vec![RouteHint(vec![to_hint_hop(&b, &shared(d, 4)).unwrap()])]
    }

    /// Attack: empty-share takeover. A third party claims B's key after B and
    /// shares a cheap hop into it; B then shares an empty list (its channels
    /// are briefly unusable, or it predates hop sharing). B must stay the
    /// owner: the third party's hop is only a fallback, failures never hand it
    /// the key, and once B shares again only B's route is used.
    #[test]
    fn attack_empty_share_does_not_hand_the_payees_key_to_a_third_party() {
        let (store, k) = line();
        let b = k[3];
        store.learn("id-attacker", b, &[injected(k[1])]);
        store.learn(&id(b), b, &[]);
        assert_eq!(store.owner(&b), Some(id(b)), "an empty share keeps the claim");
        let built = store.build(&b, &k[0], &[k[1]]);
        assert!(built.third_party, "the third party's hop is only a fallback");
        assert_eq!(all_scids(&built.hints), vec![vec![99]]);
        // Failures that carried no contact hops, and the failed fallback
        // itself, never make the third party the owner.
        store.send_failed(&b, &[], false);
        store.send_failed(&b, &built.hints, false);
        assert_eq!(store.owner(&b), Some(id(b)));
        assert!(
            store.hints_to(&b, &k[0], &[k[1]]).is_empty(),
            "a failed third-party hop is dropped until shared again"
        );
        // The third party shares again, B comes back: only B's own route.
        store.learn("id-attacker", b, &[injected(k[1])]);
        store.learn(&id(b), b, &[shared(k[2], 4)]);
        let built = store.build(&b, &k[0], &[k[1]]);
        assert!(!built.third_party);
        assert_eq!(all_scids(&built.hints), vec![vec![3, 4]]);
        // A payee that only ever sent empty lists owns its key all the same.
        let store = ContactHops::default();
        store.learn(&id(b), b, &[]);
        store.learn("id-attacker", b, &[injected(k[1])]);
        assert_eq!(store.owner(&b), Some(id(b)));
        assert!(store.build(&b, &k[0], &[k[1]]).third_party);
        assert_eq!(store.claims(), 2);
    }

    /// Attack: merge with invoice hints. Next to the payee's own invoice
    /// hints a third-party hint is never added, and an owner-built hint only
    /// when its last channel is one the payee signed, so a third party that
    /// claimed B's key first cannot add its hop either. Invoice hints stay
    /// first.
    #[test]
    fn attack_contact_hints_never_join_invoice_hints_unless_the_payee_signed_them() {
        let (store, k) = line();
        let (d, b) = (k[2], k[3]);
        let invoice = invoice_into(b, d);
        // Third party with B's own hops cleared: fallback only, not merged.
        store.learn("id-attacker", b, &[injected(k[1])]);
        store.learn(&id(b), b, &[]);
        let built = store.build(&b, &k[0], &[k[1]]);
        assert!(built.third_party);
        assert_eq!(admissible(&[], built.clone()), built.hints, "fallback with nothing else");
        assert!(admissible(&invoice, built).is_empty());
        // B's own route ends in the channel B signed: added after the invoice.
        store.learn(&id(b), b, &[shared(d, 4)]);
        let merged = merge_hints(invoice.clone(), admissible(&invoice, store.build(&b, &k[0], &[k[1]])));
        assert_eq!(merged[0], invoice[0], "the payee's own hints come first");
        assert_eq!(all_scids(&merged), vec![vec![4], vec![3, 4]]);

        // The third party claimed B's key first, so it is the owner: its
        // hop into B is not one B signed and is dropped next to the invoice.
        let store = ContactHops::default();
        store.learn("id-attacker", b, &[injected(k[1])]);
        store.learn(&id(k[1]), k[1], &[shared(k[0], 2)]);
        store.learn(&id(d), d, &[shared(k[1], 3)]);
        store.learn(&id(b), b, &[shared(d, 4)]);
        let built = store.build(&b, &k[0], &[k[1]]);
        assert!(!built.third_party);
        assert_eq!(all_scids(&built.hints), vec![vec![99]]);
        assert!(admissible(&invoice, built).is_empty());
        let merged = merge_hints(invoice.clone(), admissible(&invoice, store.build(&b, &k[0], &[k[1]])));
        assert_eq!(merged, invoice, "only the payee-signed hints reach the router");
    }

    /// Attack: unrelated failures demoting the payee. Sends that carried no
    /// contact hops, hops that are not in the store, or hops toward another
    /// payee never move B behind a third party, and a failure of B's own
    /// route next to B's invoice hints does not blame B for the channel B
    /// signed.
    #[test]
    fn attack_unrelated_failures_never_demote_the_payee() {
        let (store, k) = line();
        let (d, b) = (k[2], k[3]);
        store.learn("id-attacker", b, &[injected(k[1])]);
        let own = store.hints_to(&b, &k[0], &[k[1]]);
        assert_eq!(all_scids(&own), vec![vec![3, 4]]);
        for _ in 0..3 {
            store.send_failed(&b, &[], false);
        }
        store.send_failed(&b, &invoice_into(b, k[1]), false);
        let to_d = store.hints_to(&d, &k[0], &[k[1]]);
        store.send_failed(&d, &to_d, false);
        assert_eq!(store.owner(&b), Some(id(b)));
        assert_eq!(store.hints_to(&b, &k[0], &[k[1]]), own);
        // B's route failed while B's invoice hints rode along: the channel
        // into B is B's own signed one, so B stays the owner.
        store.send_failed(&b, &own, true);
        assert_eq!(store.owner(&b), Some(id(b)));
        assert_eq!(store.hints_to(&b, &k[0], &[k[1]]), own);
        // Without invoice hints the same failure is B's to answer for: B is
        // moved behind the other claimant, and its hop is then tried once.
        store.send_failed(&b, &own, false);
        assert_eq!(store.owner(&b).as_deref(), Some("id-attacker"));
        let carried = store.hints_to(&b, &k[0], &[k[1]]);
        assert_eq!(all_scids(&carried), vec![vec![99]]);
        store.send_failed(&b, &carried, false);
        assert_eq!(store.owner(&b), Some(id(b)));
        assert_eq!(store.hints_to(&b, &k[0], &[k[1]]), own);
    }

    /// MAX_HINTS and the frontier bounds hold with claims that have no hops.
    #[test]
    fn hopless_claims_keep_the_bounds() {
        let us = key(1);
        let payee = key(2);
        let store = ContactHops::default();
        let peers: Vec<PublicKey> = (10..30).map(key).collect();
        for (i, p) in peers.iter().enumerate() {
            store.learn(&format!("id-{i}"), payee, &[shared(*p, 100 + i as u64)]);
            store.learn(&format!("empty-{i}"), payee, &[]);
        }
        let built = store.build(&payee, &us, &peers);
        assert!(built.hints.len() <= MAX_HINTS);
        assert!(built.hints.iter().all(|h| h.0.len() <= MAX_HINT_HOPS));
        assert_eq!(store.claims(), 40);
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
    /// payment dispatch, under the store lock; the search must stay small
    /// and still end empty when our channel peer is unreachable.
    #[test]
    fn parallel_claims_on_shared_keys_cannot_blow_up_the_search() {
        for per_layer in [4, 16] {
            let store = layered_flood(per_layer);
            let started = std::time::Instant::now();
            let (built, stats) = store.search(&key(2), &key(1), &[key(9)]);
            assert!(built.hints.is_empty());
            assert!(
                stats.peak_frontier <= MAX_FRONTIER,
                "frontier grew to {}",
                stats.peak_frontier
            );
            assert!(stats.edges <= MAX_SEARCH_EDGES, "examined {} edges", stats.edges);
            assert!(started.elapsed() < std::time::Duration::from_millis(500));
        }
    }

    /// The same flood beside an honest line, by third parties claiming the
    /// payee's and a middle node's keys: the owners' hint is still found and
    /// still the only one offered.
    #[test]
    fn a_flood_on_shared_keys_does_not_hide_an_honest_route() {
        let (store, k) = line();
        let mut scid = 1_000u64;
        for i in 0..8 {
            let into = if i % 2 == 0 { k[3] } else { k[2] };
            let hops: Vec<RouteHop> = (0..MAX_HOPS_PER_CONTACT)
                .map(|_| {
                    scid += 1;
                    shared(key(40 + (i % 2) as u8), scid)
                })
                .collect();
            store.learn(&format!("id-flood-{i}"), into, &hops);
        }
        let (built, stats) = store.search(&k[3], &k[0], &[k[1]]);
        assert!(!built.third_party);
        assert_eq!(all_scids(&built.hints), vec![vec![3, 4]]);
        assert!(stats.peak_frontier <= MAX_FRONTIER);
        assert!(stats.edges <= MAX_SEARCH_EDGES);
    }

    /// Every other identity the store holds claims the payee's key with the
    /// cap of channels from distinct nodes, a dense fallback layer that
    /// exhausts the search budget. The owners' route is examined first and is
    /// still found; the work stays within the budget.
    #[test]
    fn a_dense_fallback_flood_cannot_crowd_out_the_owners_route() {
        let (store, k) = line();
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let node = |i: u32| {
            let mut b = [9u8; 32];
            b[..4].copy_from_slice(&(i + 1).to_be_bytes());
            PublicKey::from_secret_key(&secp, &bitcoin::secp256k1::SecretKey::from_slice(&b).unwrap())
        };
        let mut n = 0u32;
        for i in 0..(MAX_CONTACTS - 4) {
            // Half on the payee, half on the middle node D.
            let into = if i % 2 == 0 { k[3] } else { k[2] };
            let hops: Vec<RouteHop> = (0..MAX_HOPS_PER_CONTACT)
                .map(|_| {
                    n += 1;
                    shared(node(n), 10_000 + u64::from(n))
                })
                .collect();
            store.learn(&format!("id-dense-{i}"), into, &hops);
        }
        assert_eq!(store.claims(), MAX_CONTACTS);
        let (built, stats) = store.search(&k[3], &k[0], &[k[1]]);
        assert!(!built.third_party);
        assert_eq!(all_scids(&built.hints), vec![vec![3, 4]]);
        assert!(stats.peak_frontier <= MAX_FRONTIER, "frontier grew to {}", stats.peak_frontier);
        assert!(stats.edges <= MAX_SEARCH_EDGES, "examined {} edges", stats.edges);
    }
}
