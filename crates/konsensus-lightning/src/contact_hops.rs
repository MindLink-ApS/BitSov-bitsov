//! Bounded routes over private channels shared by proven, settled contacts.
//! Each stored hop ends at its sharer's proven key. No ownership inference or
//! third-party fallback is needed. A failure cools down the carried shares toward
//! that payee: the entry stays and is skipped until its backoff ends, so one
//! failed payment does not black out a contact's route until the next reconnect.
//! Failures toward a payee are counted per contact, across its shares: an
//! identical re-announcement keeps its generation (and cooldown), a changed one
//! is offered again but after contacts with fewer failures toward that payee.
//! A record is forgotten a day after its last failure.
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bitcoin::secp256k1::PublicKey;
use konsensus_core::{traits::lightning::RouteHop, types::NodeId};
use ldk_node::lightning::routing::router::{RouteHint, RouteHintHop};
use ldk_node::lightning_types::routing::RoutingFees;

pub(crate) const MAX_CONTACTS: usize = 256;
pub const MAX_HOPS_PER_CONTACT: usize = 16;
const MAX_FRONTIER: usize = 64;
const MAX_SEARCH_EDGES: usize = 8_192;
/// Contact hints one intermediate contact's share may appear in, per payment.
/// One contact (honest with depleted parallel channels, or one advertising
/// channels that do not exist) cannot fill every slot and keep another
/// contact's working route out of the payment.
const MAX_HINTS_PER_SHARER: usize = 2;
/// Contact hints over the same sequence of nodes (parallel channels), per payment.
const MAX_HINTS_PER_NODE_PATH: usize = 2;
const MAX_PENDING: usize = 1024;
/// First cooldown after a carried share's payment fails; doubles per failure.
const COOLDOWN_BASE: Duration = Duration::from_secs(30);
const COOLDOWN_MAX: Duration = Duration::from_secs(600);
/// A failure record is forgotten this long after its last failure, so one
/// outage costs an honest contact its rank toward that payee for at most this.
const FORGET_AFTER: Duration = Duration::from_secs(24 * 60 * 60);
/// Failures counted toward a path's rank, per contact.
const MAX_PENALTY: u32 = 8;
/// Bound on failure records. A full map drops records past their cooldown, then
/// the one whose cooldown ends soonest: losing a record only ends that cooldown
/// (and its count) early.
const MAX_COOLING: usize = 1024;
/// Of those, at most this many toward payees that are not a contact's proven
/// key (an unbound payee, such as a stranger's admission invoice): strangers
/// cannot push contacts' cooldowns out of the table.
const MAX_COOLING_UNBOUND: usize = 128;
type Share = (NodeId, u64);
/// Failures are counted per sharer toward ONE payee: a failure toward D1 must
/// not hide the same share from a payment to D2, or a contact that fails its
/// own HTLCs (or claims another node's channel) could starve everyone else's
/// routes.
type CoolKey = (PublicKey, NodeId);
type Pending = (PublicKey, Vec<Share>, Vec<NodeId>);
#[derive(Clone, Copy)]
struct Cooling {
    /// Failed payments to this payee that carried this sharer, across its
    /// generations. A success carries no path, so it clears only sharers that
    /// had no failure when it was sent: an honest route's success cannot wash
    /// out the failures of contacts carried alongside it.
    failures: u32,
    /// The generation that last failed. It is skipped until `until`; a new
    /// generation (changed hops) is offered at once, behind unfailed sharers.
    generation: u64,
    until: Instant,
    /// Last failure plus [`FORGET_AFTER`]: the record is dropped from then on.
    forget_at: Instant,
}

struct Entry {
    key: PublicKey,
    hops: Vec<RouteHintHop>,
    generation: u64,
}
#[derive(Default)]
struct Inner {
    entries: HashMap<NodeId, Entry>,
    generation: u64,
    cooling: HashMap<CoolKey, Cooling>,
    /// Payee, carried shares, and the sharers among them that had already
    /// failed toward the payee when the payment was dispatched.
    pending: HashMap<[u8; 32], Pending>,
    early: VecDeque<([u8; 32], bool)>,
    done: VecDeque<[u8; 32]>,
    dispatching: usize,
}
#[derive(Default)]
pub(crate) struct ContactHops {
    inner: Mutex<Inner>,
    /// Contact hint hops each dispatched invoice payment carried, by payment
    /// hash. Read-only evidence for regtests.
    #[cfg(feature = "regtest-e2e")]
    invoice_hops: Mutex<HashMap<[u8; 32], usize>>,
}
#[derive(Default)]
pub(crate) struct BuiltHints {
    pub(crate) hints: Vec<RouteHint>,
    pub(crate) carried: Vec<Share>,
    edges: usize,
    peak_frontier: usize,
}

pub(crate) fn to_hint_hop(contact: &PublicKey, hop: &RouteHop) -> Option<RouteHintHop> {
    let src = hop.src.parse().ok()?;
    if &src == contact || hop.scid == 0 || hop.cltv_expiry_delta > 144 {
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
    /// Generation of `identity`'s stored share, if any; a new share bumps it.
    #[cfg(feature = "regtest-e2e")]
    pub(crate) fn generation_of(&self, identity: &NodeId) -> Option<u64> {
        self.lock().entries.get(identity).map(|e| e.generation)
    }

    /// Records that the invoice payment `hash` was dispatched with `hops`
    /// contact hint hops added to the invoice's own hints.
    #[cfg(feature = "regtest-e2e")]
    pub(crate) fn record_invoice_hops(&self, hash: [u8; 32], hops: usize) {
        self.invoice_hops.lock().unwrap_or_else(|e| e.into_inner()).insert(hash, hops);
    }

    /// Contact hint hops added to the invoice payment `hash`, if it was
    /// dispatched with any.
    #[cfg(feature = "regtest-e2e")]
    pub(crate) fn invoice_hops(&self, hash: &[u8; 32]) -> Option<usize> {
        self.invoice_hops.lock().unwrap_or_else(|e| e.into_inner()).get(hash).copied()
    }

    /// Whether `identity`'s current share is cooling toward `payee`.
    #[cfg(feature = "regtest-e2e")]
    pub(crate) fn cooling_toward(&self, payee: &PublicKey, identity: &NodeId) -> bool {
        let inner = self.lock();
        inner.entries.get(identity).is_some_and(|e| {
            inner
                .cooling
                .get(&(*payee, *identity))
                .is_some_and(|c| c.generation == e.generation && c.until > Instant::now())
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    /// Drop failure records past their window before any of them is read.
    fn forget_stale(inner: &mut Inner, now: Instant) {
        inner.cooling.retain(|_, c| c.forget_at > now);
    }

    /// `proven` comes ONLY from AppState::proven_ln_key at the session boundary.
    /// A missing proof, an empty share or a rotated key clears this identity's
    /// old entry; none can consume a slot or mutate another identity's entry.
    pub(crate) fn learn(&self, identity: NodeId, proven: Option<PublicKey>, hops: &[RouteHop]) {
        let mut inner = self.lock();
        let Some(key) = proven else {
            inner.entries.remove(&identity);
            return;
        };
        let mut seen = HashSet::new();
        let hops: Vec<_> = hops
            .iter()
            .take(MAX_HOPS_PER_CONTACT)
            .filter_map(|h| to_hint_hop(&key, h))
            .filter(|h| seen.insert((h.src_node_id, h.short_channel_id)))
            .collect();
        if hops.is_empty() {
            inner.entries.remove(&identity);
            return;
        }
        // An identical re-announcement is the same share: it keeps its
        // generation, so a cooldown on it is not reset by re-sending it.
        if inner
            .entries
            .get(&identity)
            .is_some_and(|e| e.key == key && e.hops == hops)
        {
            return;
        }
        if inner.entries.len() >= MAX_CONTACTS && !inner.entries.contains_key(&identity) {
            // Make room from a contact that has failed toward some payee, else
            // from the newest share: long-standing contacts are not pushed out
            // by a run of new identities.
            Self::forget_stale(&mut inner, Instant::now());
            let failed: HashSet<NodeId> = inner.cooling.keys().map(|(_, id)| *id).collect();
            if let Some(victim) = inner
                .entries
                .iter()
                .max_by_key(|(id, e)| (failed.contains(*id), e.generation))
                .map(|(id, _)| *id)
            {
                inner.entries.remove(&victim);
            }
        }
        inner.generation += 1;
        let generation = inner.generation;
        inner.entries.insert(
            identity,
            Entry {
                key,
                hops,
                generation,
            },
        );
    }

    /// Invoice policy replaces the ENTIRE matching directed channel before
    /// amount pruning. Channel identity includes its destination, not just
    /// (source, SCID). A copied contact policy cannot cheapen a signed one.
    pub(crate) fn hints_to(
        &self,
        payee: &PublicKey,
        us: &PublicKey,
        first_peers: &[PublicKey],
        amount: u64,
        invoices: Vec<RouteHint>,
    ) -> BuiltHints {
        self.build_hints(payee, us, first_peers, amount, invoices, false)
    }

    /// Hints for an invoice whose payee is not bound to a contact (a
    /// stranger's admission invoice). The payee names its own route hints, so
    /// contact hops may only lead INTO one of those hints, and only into one
    /// that starts at a sharer's own proven key: the contact path ends at that
    /// sharer, followed by the invoice's signed hint. Never a free search
    /// toward the payee's key, and never anchored at a node inside someone's
    /// share: a stranger cannot use our contacts' private hops to reach, or
    /// probe, any node it chooses. No invoice hint, no contact hops.
    pub(crate) fn anchored_hints_to(
        &self,
        payee: &PublicKey,
        us: &PublicKey,
        first_peers: &[PublicKey],
        amount: u64,
        invoices: Vec<RouteHint>,
    ) -> BuiltHints {
        self.build_hints(payee, us, first_peers, amount, invoices, true)
    }

    fn build_hints(
        &self,
        payee: &PublicKey,
        us: &PublicKey,
        first_peers: &[PublicKey],
        amount: u64,
        invoices: Vec<RouteHint>,
        anchored: bool,
    ) -> BuiltHints {
        let mut result = BuiltHints {
            hints: invoices.clone(),
            ..Default::default()
        };
        result
            .hints
            .truncate(crate::peer_route_hints::MAX_HINTS_PER_PAYEE);
        if payee == us || first_peers.is_empty() {
            return result;
        }
        let mut signed = HashMap::new();
        for hint in &invoices {
            for (i, hop) in hint.0.iter().enumerate() {
                let dest = hint.0.get(i + 1).map_or(*payee, |h| h.src_node_id);
                signed
                    .entry((dest, hop.src_node_id, hop.short_channel_id))
                    .or_insert(hop);
            }
        }
        let mut graph: HashMap<PublicKey, Vec<(RouteHintHop, Share)>> = HashMap::new();
        // The payee's own shares: its hops end every hint, so they are exempt
        // from the per-sharer cap.
        let mut own = HashSet::new();
        // Failures toward this payee per sharer (cooling or not), capped.
        let mut failed: HashMap<NodeId, usize> = HashMap::new();
        {
            let mut inner = self.lock();
            let now = Instant::now();
            Self::forget_stale(&mut inner, now);
            let mut entries: Vec<_> = inner
                .entries
                .iter()
                .filter(|(id, e)| {
                    inner
                        .cooling
                        .get(&(*payee, **id))
                        .is_none_or(|c| c.generation != e.generation || c.until <= now)
                })
                .collect();
            entries.sort_by_key(|(id, _)| *id.as_bytes());
            failed.extend(
                inner
                    .cooling
                    .iter()
                    .filter(|((to, _), _)| to == payee)
                    .map(|((_, id), c)| (*id, c.failures.min(MAX_PENALTY) as usize)),
            );
            for (id, entry) in entries {
                if entry.key == *payee {
                    own.insert((*id, entry.generation));
                }
                for hop in &entry.hops {
                    let policy = signed
                        .get(&(entry.key, hop.src_node_id, hop.short_channel_id))
                        .filter(|invoice| ***invoice != *hop)
                        .map_or(hop, |invoice| *invoice);
                    graph
                        .entry(entry.key)
                        .or_default()
                        .push((policy.clone(), (*id, entry.generation)));
                }
            }
        }
        #[derive(Clone)]
        struct Path {
            node: PublicKey,
            hops: Vec<RouteHintHop>,
            shares: Vec<Share>,
            needed: u64,
            /// Failures toward this payee of the sharers on this path, each
            /// capped at [`MAX_PENALTY`]: fewer failures rank first.
            penalty: usize,
        }
        /// Fair order: paths without failed sharers first, then round-robin by
        /// the sharer of the path's first hop (each sharer's best, then each
        /// one's second best ...), cheapest first within a round. Cheap paths
        /// from many sharers cannot crowd out another sharer's route.
        fn fair_order(paths: &mut Vec<Path>) {
            paths.sort_by_key(|p| (p.penalty, p.needed, p.node.serialize()));
            let mut seen: HashMap<Share, usize> = HashMap::new();
            let mut ranked: Vec<(usize, Path)> = paths
                .drain(..)
                .map(|p| {
                    let n = seen.entry(p.shares[0]).or_default();
                    *n += 1;
                    (*n, p)
                })
                .collect();
            ranked.sort_by_key(|(rank, p)| (p.penalty, *rank, p.needed, p.node.serialize()));
            paths.extend(ranked.into_iter().map(|(_, p)| p));
        }
        let mut candidates = Vec::<Path>::new();
        let mut frontier = if anchored {
            // Start at each signed hint whose first node is a sharer's own
            // key (the graph is keyed by sharer key), with the amount that
            // hint needs to deliver `amount`. Contact shares into the payee
            // itself are never used: the payee is not a contact here.
            graph.remove(payee);
            let mut starts = Vec::new();
            for hint in &invoices {
                let Some(first) = hint.0.first() else { continue };
                let x = first.src_node_id;
                if x == *us
                    || x == *payee
                    || !graph.contains_key(&x)
                    || hint.0.len() >= crate::peer_route_hints::MAX_HOPS_PER_HINT
                {
                    continue;
                }
                let needed = hint.0.iter().rev().try_fold(amount, |needed, hop| {
                    needed
                        .checked_mul(u64::from(hop.fees.proportional_millionths))
                        .map(|n| n / 1_000_000)
                        .and_then(|n| n.checked_add(u64::from(hop.fees.base_msat)))
                        .and_then(|fee| needed.checked_add(fee))
                });
                if let Some(needed) = needed {
                    starts.push(Path {
                        node: x,
                        hops: hint.0.clone(),
                        shares: vec![],
                        needed,
                        penalty: 0,
                    });
                }
            }
            starts
        } else {
            vec![Path {
                node: *payee,
                hops: vec![],
                shares: vec![],
                needed: amount,
                penalty: 0,
            }]
        };
        'search: for depth in 0..crate::peer_route_hints::MAX_HOPS_PER_HINT {
            let mut next = Vec::<Path>::new();
            for path in &frontier {
                for (hop, share) in graph.get(&path.node).into_iter().flatten() {
                    if result.edges == MAX_SEARCH_EDGES {
                        break 'search;
                    }
                    result.edges += 1;
                    let src = hop.src_node_id;
                    if src == *us
                        || src == *payee
                        || path.hops.len() >= crate::peer_route_hints::MAX_HOPS_PER_HINT
                        || path.hops.iter().any(|h| h.src_node_id == src)
                        || hop.htlc_minimum_msat.is_some_and(|min| path.needed < min)
                        || hop.htlc_maximum_msat.is_some_and(|max| path.needed > max)
                    {
                        continue;
                    }
                    let Some(fee) = path
                        .needed
                        .checked_mul(u64::from(hop.fees.proportional_millionths))
                        .map(|n| n / 1_000_000)
                        .and_then(|n| n.checked_add(u64::from(hop.fees.base_msat)))
                    else {
                        continue;
                    };
                    let Some(needed) = path.needed.checked_add(fee) else {
                        continue;
                    };
                    let mut longer = Path {
                        node: src,
                        hops: vec![hop.clone()],
                        shares: vec![*share],
                        needed,
                        penalty: path.penalty + failed.get(&share.0).copied().unwrap_or(0),
                    };
                    longer.hops.extend(path.hops.iter().cloned());
                    longer.shares.extend(path.shares.iter().copied());
                    // A channel peer ends a hint, and the path also keeps
                    // expanding: our channel to that peer may be inbound-only,
                    // so a longer path through another channel peer must still
                    // be offered (A-C inbound-only, A-B funded: B->C->D).
                    if first_peers.contains(&src) {
                        candidates.push(longer.clone());
                    }
                    if depth + 1 < crate::peer_route_hints::MAX_HOPS_PER_HINT
                        && longer.hops.len() < crate::peer_route_hints::MAX_HOPS_PER_HINT
                    {
                        next.push(longer);
                        // Bound the frontier while building it, including
                        // parallel channels, fairly across sharers.
                        if next.len() >= 2 * MAX_FRONTIER {
                            fair_order(&mut next);
                            next.truncate(MAX_FRONTIER);
                        }
                    }
                }
            }
            fair_order(&mut next);
            next.truncate(MAX_FRONTIER);
            result.peak_frontier = result.peak_frontier.max(next.len());
            if next.is_empty() {
                break;
            }
            frontier = next;
        }
        // Fill the slots in fair order, under the per-sharer and per-node-path
        // caps. The payee's own share ends every hint and is exempt.
        fair_order(&mut candidates);
        let mut per_sharer: HashMap<Share, usize> = HashMap::new();
        let mut per_path: HashMap<Vec<PublicKey>, usize> = HashMap::new();
        for path in candidates {
            let hint = RouteHint(path.hops.clone());
            if !result.hints.contains(&hint) {
                let nodes: Vec<PublicKey> = path.hops.iter().map(|h| h.src_node_id).collect();
                let diverse = per_path.get(&nodes).copied().unwrap_or(0) < MAX_HINTS_PER_NODE_PATH
                    && path
                        .shares
                        .iter()
                        .filter(|share| !own.contains(*share))
                        .all(|share| per_sharer.get(share).copied().unwrap_or(0) < MAX_HINTS_PER_SHARER);
                if !diverse
                    || result.hints.len() >= crate::peer_route_hints::MAX_HINTS_PER_PAYEE
                {
                    continue;
                }
                result.hints.push(hint);
                *per_path.entry(nodes).or_default() += 1;
                for share in path.shares.iter().filter(|s| !own.contains(*s)) {
                    *per_sharer.entry(*share).or_default() += 1;
                }
            }
            for share in &path.shares {
                if !result.carried.contains(share) {
                    result.carried.push(*share);
                }
            }
        }
        result
    }

    /// Cool down toward this payee only, never evict: the carried shares
    /// include every hint built, not only the path that failed, and the sharer
    /// re-sends only when its hops change. An evicted working route would stay
    /// gone until reconnect.
    ///
    /// The payee's own share ends every hint, so it cools only when it was all
    /// that was carried. Otherwise the contacts in between are blamed: a contact
    /// that fails payments cannot make the payee's channels cool and wake in
    /// lockstep with its own.
    fn fail(inner: &mut Inner, payee: &PublicKey, shares: &[Share]) {
        let now = Instant::now();
        Self::forget_stale(inner, now);
        // A sharer that has since changed (or withdrawn) its hops still failed:
        // the count is per identity, so re-announcing cannot shed it.
        let own = |inner: &Inner, id: &NodeId| inner.entries.get(id).is_some_and(|e| e.key == *payee);
        let only_own = shares.iter().all(|(id, _)| own(inner, id));
        for (id, generation) in shares {
            if own(inner, id) && !only_own {
                continue;
            }
            let key = (*payee, *id);
            let failures = inner
                .cooling
                .get(&key)
                .map_or(0, |c| c.failures)
                .saturating_add(1);
            let bound = |inner: &Inner, to: &PublicKey| inner.entries.values().any(|e| e.key == *to);
            if !inner.cooling.contains_key(&key) && !bound(inner, payee) {
                let unbound: Vec<(CoolKey, Instant)> = inner
                    .cooling
                    .iter()
                    .filter(|((to, _), _)| !bound(inner, to))
                    .map(|(k, c)| (*k, c.until))
                    .collect();
                if unbound.len() >= MAX_COOLING_UNBOUND {
                    if let Some((soonest, _)) = unbound.iter().min_by_key(|(_, until)| *until) {
                        inner.cooling.remove(soonest);
                    }
                }
            }
            if !inner.cooling.contains_key(&key) && inner.cooling.len() >= MAX_COOLING {
                inner.cooling.retain(|_, c| c.until > now);
                if inner.cooling.len() >= MAX_COOLING {
                    if let Some(soonest) = inner
                        .cooling
                        .iter()
                        .min_by_key(|(_, c)| c.until)
                        .map(|(k, _)| *k)
                    {
                        inner.cooling.remove(&soonest);
                    }
                }
            }
            let backoff = COOLDOWN_BASE
                .saturating_mul(1u32 << (failures - 1).min(5))
                .min(COOLDOWN_MAX);
            inner.cooling.insert(
                key,
                Cooling {
                    failures,
                    generation: *generation,
                    until: now + backoff,
                    forget_at: now + FORGET_AFTER,
                },
            );
        }
    }
    fn succeed(inner: &mut Inner, payee: &PublicKey, shares: &[Share], failed_before: &[NodeId]) {
        for (id, _) in shares {
            if !failed_before.contains(id) {
                inner.cooling.remove(&(*payee, *id));
            }
        }
    }
    /// Carried sharers that have already failed toward `payee`.
    fn failed_before(inner: &mut Inner, payee: &PublicKey, shares: &[Share]) -> Vec<NodeId> {
        Self::forget_stale(inner, Instant::now());
        shares
            .iter()
            .map(|(id, _)| *id)
            .filter(|id| inner.cooling.contains_key(&(*payee, *id)))
            .collect()
    }
    pub(crate) fn begin_dispatch(&self) -> Option<DispatchGuard<'_>> {
        let mut inner = self.lock();
        if inner.pending.len() + inner.dispatching >= MAX_PENDING {
            return None;
        }
        inner.dispatching += 1;
        Some(DispatchGuard(self))
    }
    /// Called only after dispatch succeeded, with only shares actually carried.
    pub(crate) fn track(&self, hash: [u8; 32], payee: PublicKey, carried: Vec<Share>) {
        if carried.is_empty() {
            return;
        }
        let mut inner = self.lock();
        let failed_before = Self::failed_before(&mut inner, &payee, &carried);
        if let Some(i) = inner.early.iter().position(|(h, _)| *h == hash) {
            let (_, failed) = inner.early.remove(i).unwrap();
            if failed {
                Self::fail(&mut inner, &payee, &carried);
            } else {
                Self::succeed(&mut inner, &payee, &carried, &failed_before);
            }
            Self::done(&mut inner, hash);
        } else if inner.pending.len() < MAX_PENDING {
            inner.pending.insert(hash, (payee, carried, failed_before));
        }
    }
    pub(crate) fn settled(&self, hash: &[u8; 32], failed: bool) {
        let mut inner = self.lock();
        if let Some((payee, carried, failed_before)) = inner.pending.remove(hash) {
            if failed {
                Self::fail(&mut inner, &payee, &carried);
            } else {
                Self::succeed(&mut inner, &payee, &carried, &failed_before);
            }
            Self::done(&mut inner, *hash);
        } else if inner.dispatching > 0
            && !inner.done.contains(hash)
            && !inner.early.iter().any(|(h, _)| h == hash)
        {
            if inner.early.len() == MAX_PENDING {
                inner.early.pop_front();
            }
            inner.early.push_back((*hash, failed));
        }
    }
    fn done(inner: &mut Inner, hash: [u8; 32]) {
        if inner.done.len() == MAX_PENDING {
            inner.done.pop_front();
        }
        inner.done.push_back(hash);
    }
}
pub(crate) struct DispatchGuard<'a>(&'a ContactHops);
impl Drop for DispatchGuard<'_> {
    fn drop(&mut self) {
        let mut inner = self.0.lock();
        inner.dispatching -= 1;
        if inner.dispatching == 0 {
            inner.early.clear();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn key(n: u8) -> PublicKey {
        PublicKey::from_secret_key(
            &bitcoin::secp256k1::Secp256k1::new(),
            &bitcoin::secp256k1::SecretKey::from_slice(&[n; 32]).unwrap(),
        )
    }
    fn id(n: u8) -> NodeId {
        NodeId::from_bytes([n; 32])
    }
    fn hop(src: u8, scid: u64) -> RouteHop {
        RouteHop {
            src: key(src).to_string(),
            scid,
            fee_base_msat: 10,
            fee_ppm: 1000,
            cltv_expiry_delta: 72,
            htlc_minimum_msat: Some(1),
            htlc_maximum_msat: None,
        }
    }
    fn search(s: &ContactHops, dest: u8, invoice: Vec<RouteHint>, amount: u64) -> BuiltHints {
        s.hints_to(&key(dest), &key(1), &[key(2)], amount, invoice)
    }
    /// Whether contact `sharer`'s current generation is cooling toward `payee`.
    fn cooling(s: &ContactHops, payee: u8, sharer: u8) -> bool {
        let inner = s.lock();
        let generation = inner.entries[&id(sharer)].generation;
        inner
            .cooling
            .get(&(key(payee), id(sharer)))
            .is_some_and(|c| c.generation == generation && c.until > Instant::now())
    }
    /// Pay `dest` once over the contact hints and settle it as `failed`.
    fn pay(s: &ContactHops, dest: u8, hash: u8, failed: bool) -> BuiltHints {
        let _guard = s.begin_dispatch().unwrap();
        let built = search(s, dest, vec![], 1000);
        s.track([hash; 32], key(dest), built.carried.clone());
        s.settled(&[hash; 32], failed);
        built
    }
    fn line() -> ContactHops {
        let s = ContactHops::default();
        s.learn(id(3), Some(key(3)), &[hop(2, 23)]);
        s.learn(id(4), Some(key(4)), &[hop(3, 34)]);
        s
    }
    /// A one-hop hint from `src` into `payee`, as `payee`'s invoice signs it.
    fn signed(src: u8, scid: u64, payee: u8) -> RouteHint {
        RouteHint(vec![to_hint_hop(&key(payee), &hop(src, scid)).unwrap()])
    }
    fn anchored(s: &ContactHops, payee: u8, invoice: Vec<RouteHint>) -> BuiltHints {
        s.anchored_hints_to(&key(payee), &key(1), &[key(2)], 1000, invoice)
    }
    fn scids(hint: &RouteHint) -> Vec<u64> {
        hint.0.iter().map(|h| h.short_channel_id).collect()
    }
    #[test]
    fn an_unbound_payee_without_invoice_hints_gets_no_contact_hops() {
        let s = line();
        let got = anchored(&s, 9, vec![]);
        assert!(got.hints.is_empty() && got.carried.is_empty());
        // Not even toward a sharer's own key: no free search in this mode.
        let got = anchored(&s, 4, vec![]);
        assert!(got.hints.is_empty() && got.carried.is_empty());
    }
    #[test]
    fn an_unbound_payees_hint_from_a_sharer_is_reached_over_that_sharers_share() {
        let s = line();
        let generation = |n| s.lock().entries[&id(n)].generation;
        let invoice = vec![signed(3, 39, 9)];
        let got = anchored(&s, 9, invoice.clone());
        assert_eq!(got.hints.len(), 2);
        assert_eq!(got.hints[0], invoice[0], "the invoice's own hint is kept as signed");
        assert_eq!(scids(&got.hints[1]), vec![23, 39], "C's share, then the signed C->payee hint");
        assert_eq!(got.carried, vec![(id(3), generation(3))]);
        // Two contact hops back from a hint at D: C's share, then D's share.
        let got = anchored(&s, 9, vec![signed(4, 49, 9)]);
        assert_eq!(scids(&got.hints[1]), vec![23, 34, 49]);
        assert_eq!(got.carried.len(), 2);
    }
    #[test]
    fn an_unbound_payees_hint_from_a_node_inside_a_share_is_not_anchored() {
        let s = ContactHops::default();
        // Node 5 is a hop source inside sharer 3's share, not a sharer itself.
        s.learn(id(3), Some(key(3)), &[hop(5, 53), hop(2, 23)]);
        s.learn(id(6), Some(key(6)), &[hop(2, 26)]);
        let got = anchored(&s, 9, vec![signed(5, 59, 9)]);
        assert_eq!(got.hints, vec![signed(5, 59, 9)], "only the invoice's own hint");
        assert!(got.carried.is_empty());
        // The same store does extend a hint that starts at a sharer.
        let got = anchored(&s, 9, vec![signed(3, 39, 9)]);
        assert_eq!(scids(&got.hints[1]), vec![23, 39]);
    }
    #[test]
    fn unbound_payees_cannot_push_a_contacts_cooldown_out() {
        let s = line();
        let generation = s.lock().entries[&id(3)].generation;
        // A failure toward contact 4 (a sharer's key: a bound payee).
        ContactHops::fail(&mut s.lock(), &key(4), &[(id(3), generation)]);
        for i in 0..1000u32 {
            let mut secret = [7u8; 32];
            secret[..4].copy_from_slice(&i.to_be_bytes());
            let payee = PublicKey::from_secret_key(
                &bitcoin::secp256k1::Secp256k1::new(),
                &bitcoin::secp256k1::SecretKey::from_slice(&secret).unwrap(),
            );
            ContactHops::fail(&mut s.lock(), &payee, &[(id(3), generation)]);
        }
        let inner = s.lock();
        assert!(inner.cooling.contains_key(&(key(4), id(3))), "the contact's record stays");
        assert_eq!(inner.cooling.len(), MAX_COOLING_UNBOUND + 1);
    }
    #[test]
    fn three_hop_line_starts_at_our_channel_peer_and_preserves_policy() {
        let s = line();
        let got = search(&s, 4, vec![], 1000);
        assert_eq!(got.hints.len(), 1);
        assert_eq!(
            got.hints[0]
                .0
                .iter()
                .map(|h| h.short_channel_id)
                .collect::<Vec<_>>(),
            vec![23, 34]
        );
        assert_eq!(got.hints[0].0[0].fees.base_msat, 10);
        assert_eq!(got.carried.len(), 2);
        assert!(s
            .hints_to(&key(4), &key(1), &[key(9)], 1000, vec![])
            .hints
            .is_empty());
    }
    #[test]
    fn unproven_shares_never_change_output_or_consume_a_slot() {
        for seed in 5..60 {
            let s = line();
            let before = search(&s, 4, vec![], 1000).hints;
            let bogus = [hop(2, 99)];
            for i in 0..50 {
                s.learn(id(seed), None, if i % 2 == 0 { &[] } else { &bogus });
                assert_eq!(search(&s, 4, vec![], 1000).hints, before);
                assert_eq!(s.lock().entries.len(), 2);
            }
        }
    }
    #[test]
    fn empty_owner_and_unproven_impersonator_leave_no_route() {
        let s = line();
        s.learn(id(4), Some(key(4)), &[]);
        s.learn(id(5), None, &[hop(2, 99)]);
        assert!(search(&s, 4, vec![], 1000).hints.is_empty());
        s.learn(id(3), None, &[hop(2, 23)]);
        assert!(s.lock().entries.is_empty());
    }
    #[test]
    fn cltv_cap_and_malformed_hops_are_dropped() {
        let s = ContactHops::default();
        let mut h = hop(2, 23);
        h.cltv_expiry_delta = 145;
        s.learn(id(3), Some(key(3)), &[h.clone(), hop(3, 1), hop(2, 0)]);
        assert!(search(&s, 3, vec![], 1000).hints.is_empty());
        h.cltv_expiry_delta = 144;
        s.learn(id(3), Some(key(3)), &[h]);
        assert_eq!(search(&s, 3, vec![], 1000).hints.len(), 1);
    }
    #[test]
    fn invoice_policy_wins_and_failed_carried_copy_is_cleared() {
        for variant in 0..4 {
            let s = line();
            let mut copy = hop(3, 34);
            match variant {
                0 => copy.fee_base_msat = 0,
                1 => copy.cltv_expiry_delta = 144,
                2 => copy.htlc_maximum_msat = Some(1),
                _ => copy.htlc_minimum_msat = Some(10000),
            }
            s.learn(id(4), Some(key(4)), &[copy]);
            let invoice = vec![RouteHint(vec![to_hint_hop(&key(4), &hop(3, 34)).unwrap()])];
            let got = search(&s, 4, invoice.clone(), 1000);
            assert_eq!(got.hints.len(), 2);
            assert_eq!(got.hints[1].0[1], invoice[0].0[0]);
            let _guard = s.begin_dispatch().unwrap();
            s.track([1; 32], key(4), got.carried);
            s.settled(&[1; 32], true);
            assert_eq!(search(&s, 4, invoice.clone(), 1000).hints, invoice);
        }
    }
    #[test]
    fn failures_without_carried_hops_do_not_change_contact_or_invoice_hints() {
        let s = line();
        let invoice = vec![RouteHint(vec![to_hint_hop(&key(4), &hop(3, 34)).unwrap()])];
        let before = search(&s, 4, invoice.clone(), 1000).hints;
        let _guard = s.begin_dispatch().unwrap();
        s.track([2; 32], key(4), vec![]);
        s.settled(&[2; 32], true);
        assert_eq!(search(&s, 4, invoice, 1000).hints, before);
    }
    #[test]
    fn failures_only_clear_dispatched_generations_and_reconcile_early_outcomes() {
        let s = line();
        let _guard = s.begin_dispatch().unwrap();
        let used = search(&s, 4, vec![], 1000).carried;
        s.settled(&[1; 32], true);
        s.learn(id(4), Some(key(4)), &[hop(3, 34), hop(3, 35)]);
        s.track([1; 32], key(4), used);
        assert!(
            cooling(&s, 4, 3),
            "the failed generation cools down instead of being evicted"
        );
        assert!(!cooling(&s, 4, 4), "fresh share survives old failure");
    }
    #[test]
    fn amount_pruning_keeps_the_usable_parallel_channel_and_includes_downstream_fees() {
        let s = line();
        let mut cheap = hop(3, 34);
        cheap.fee_base_msat = 0;
        cheap.htlc_maximum_msat = Some(999);
        s.learn(id(4), Some(key(4)), &[cheap, hop(3, 35)]);
        let got = search(&s, 4, vec![], 1000);
        assert_eq!(got.hints.len(), 1);
        assert_eq!(got.hints[0].0[1].short_channel_id, 35);
        let mut upstream = hop(2, 23);
        upstream.htlc_maximum_msat = Some(1010);
        s.learn(id(3), Some(key(3)), &[upstream]);
        assert!(
            search(&s, 4, vec![], 1000).hints.is_empty(),
            "upstream must carry 1011 msat"
        );
    }
    #[test]
    fn search_caps_paths_loops_frontier_and_edges_under_shared_key_floods() {
        for identities in [12, 48] {
            let s = ContactHops::default();
            for i in 0..identities {
                let layer = 3 + i % 3;
                let hops: Vec<_> = (0..16)
                    .map(|j| hop(3 + (layer - 2) % 3, 1 + u64::from(i) * 16 + j))
                    .collect();
                s.learn(id(i + 10), Some(key(layer)), &hops);
            }
            let got = search(&s, 3, vec![], 1000);
            assert!(got.edges <= 8192);
            assert!(got.peak_frontier <= 64);
            assert!(got.hints.is_empty());
        }
        let s = line();
        s.learn(id(5), Some(key(5)), &[hop(4, 45)]);
        s.learn(id(6), Some(key(6)), &[hop(5, 56)]);
        assert_eq!(search(&s, 5, vec![], 1000).hints[0].0.len(), 3);
        assert!(search(&s, 6, vec![], 1000).hints.is_empty());
    }
    #[test]
    fn hints_never_revisit_the_payee_or_our_own_node() {
        let s = ContactHops::default();
        s.learn(id(3), Some(key(3)), &[hop(2, 23), hop(4, 43), hop(1, 13)]);
        s.learn(id(4), Some(key(4)), &[hop(3, 34)]);
        s.learn(id(9), Some(key(1)), &[hop(2, 21)]);
        let got = search(&s, 3, vec![], 1000);
        assert_eq!(
            got.hints.len(),
            1,
            "no route may cycle through the payee or us"
        );
        assert_eq!(got.hints[0].0.len(), 1);
        assert_eq!(got.hints[0].0[0].short_channel_id, 23);
    }
    #[test]
    fn invoice_channel_matching_includes_its_destination() {
        let s = line();
        let mut signed = hop(2, 23);
        signed.fee_base_msat = 2000;
        let invoice = vec![RouteHint(vec![to_hint_hop(&key(4), &signed).unwrap()])];
        let got = search(&s, 4, invoice, 1000);
        assert_eq!(got.hints.len(), 2);
        assert_eq!(
            got.hints[1].0[0].fees.base_msat, 10,
            "B->D's same source/SCID must not replace B->C's policy"
        );
    }
    #[test]
    fn one_failure_cools_down_a_working_contact_instead_of_evicting_it() {
        let s = line();
        let _guard = s.begin_dispatch().unwrap();
        let first = search(&s, 4, vec![], 1000);
        assert_eq!(first.hints.len(), 1);
        s.track([7; 32], key(4), first.carried);
        s.settled(&[7; 32], true);
        assert!(search(&s, 4, vec![], 1000).hints.is_empty(), "skipped while cooling");
        assert!(s.lock().entries.contains_key(&id(3)) && s.lock().entries.contains_key(&id(4)));
        for c in s.lock().cooling.values_mut() {
            c.until = Instant::now() - Duration::from_secs(1);
        }
        let again = search(&s, 4, vec![], 1000);
        assert_eq!(again.hints, first.hints, "the route returns without a reconnect");
        s.track([8; 32], key(4), again.carried);
        s.settled(&[8; 32], false);
        assert_eq!(
            s.lock().cooling[&(key(4), id(3))].failures,
            1,
            "a success does not forgive a failure recorded before it was sent"
        );
        assert_eq!(search(&s, 4, vec![], 1000).hints, first.hints, "and the route stays offered");
    }
    #[test]
    fn an_inbound_only_first_peer_still_yields_the_longer_path() {
        // We are 1. Channel peers 2 (funded) and 3 (inbound-only). Shares:
        // 2->3 from contact 3, 3->4 from contact 4. Payee 4.
        let s = line();
        let got = s.hints_to(&key(4), &key(1), &[key(2), key(3)], 1000, vec![]);
        let srcs: Vec<Vec<PublicKey>> = got
            .hints
            .iter()
            .map(|h| h.0.iter().map(|hop| hop.src_node_id).collect())
            .collect();
        assert!(srcs.contains(&vec![key(3)]), "the short hint stays");
        assert!(srcs.contains(&vec![key(2), key(3)]), "and 2->3->4 is offered too");
    }
    /// We are 1, channel peer 2. Contact 3 shares 2->3; contacts 4 and 5 each
    /// share a channel from 3. Payees D1 = 4 and D2 = 5 both need 2->3.
    fn fork() -> ContactHops {
        let s = line();
        s.learn(id(5), Some(key(5)), &[hop(3, 35)]);
        s
    }
    #[test]
    fn a_failure_toward_one_payee_leaves_the_shared_hop_for_another() {
        let s = fork();
        let to_d2 = search(&s, 5, vec![], 1000).hints;
        assert_eq!(to_d2.len(), 1);
        pay(&s, 4, 1, true);
        assert!(search(&s, 4, vec![], 1000).hints.is_empty(), "D1 cools");
        assert!(cooling(&s, 4, 3) && !cooling(&s, 5, 3));
        assert_eq!(search(&s, 5, vec![], 1000).hints, to_d2, "D2 keeps B->C");
    }
    #[test]
    fn a_contact_failing_its_own_payments_cannot_starve_other_payees() {
        // M = 6 shares a channel it claims runs from 3 (unverifiable) and
        // fails every HTLC sent to it.
        let s = fork();
        s.learn(id(6), Some(key(6)), &[hop(3, 36)]);
        let (to_d1, to_d2) = (search(&s, 4, vec![], 1000).hints, search(&s, 5, vec![], 1000).hints);
        for round in 0..10u8 {
            for c in s.lock().cooling.values_mut() {
                c.until = Instant::now() - Duration::from_secs(1);
            }
            assert!(!pay(&s, 6, 100 + round, true).carried.is_empty());
        }
        assert_eq!(search(&s, 4, vec![], 1000).hints, to_d1);
        assert_eq!(search(&s, 5, vec![], 1000).hints, to_d2);
        assert!(s.lock().cooling.keys().all(|(payee, _)| *payee == key(6)));
    }
    #[test]
    fn expiry_and_success_clear_only_that_payee() {
        let s = fork();
        let to_d1 = pay(&s, 4, 1, true).hints;
        let to_d2 = pay(&s, 5, 2, true);
        assert!(search(&s, 4, vec![], 1000).hints.is_empty());
        assert!(search(&s, 5, vec![], 1000).hints.is_empty());
        for ((payee, _), c) in s.lock().cooling.iter_mut() {
            if *payee == key(4) {
                c.until = Instant::now() - Duration::from_secs(1);
            }
        }
        assert_eq!(search(&s, 4, vec![], 1000).hints, to_d1, "D1's cooldown expired");
        assert!(search(&s, 5, vec![], 1000).hints.is_empty(), "D2 still cooling");
        {
            let _guard = s.begin_dispatch().unwrap();
            s.track([3; 32], key(5), to_d2.carried.clone());
            s.settled(&[3; 32], false);
        }
        assert!(
            search(&s, 5, vec![], 1000).hints.is_empty(),
            "a success does not lift a failure recorded before it was sent"
        );
        assert!(
            s.lock().cooling.contains_key(&(key(4), id(3))),
            "D1's expired record is untouched by D2's success"
        );
    }
    fn free(src: u8, scid: u64) -> RouteHop {
        RouteHop { fee_base_msat: 0, fee_ppm: 0, ..hop(src, scid) }
    }
    fn node_paths(hints: &[RouteHint]) -> Vec<Vec<PublicKey>> {
        hints.iter().map(|h| h.0.iter().map(|hop| hop.src_node_id).collect()).collect()
    }
    /// We are 1, channel peer 2, payee 4. Honest: 2->3 (contact 3), 3->4.
    /// M = 6 has a real channel into 4 and claims eight free channels from 2.
    fn flooded() -> ContactHops {
        let s = line();
        s.learn(id(4), Some(key(4)), &[hop(3, 34), hop(6, 64)]);
        s.learn(id(6), Some(key(6)), &(60..68).map(|scid| free(2, scid)).collect::<Vec<_>>());
        s
    }
    #[test]
    fn one_contact_cannot_fill_every_hint_slot() {
        let s = flooded();
        let got = search(&s, 4, vec![], 1000);
        let paths = node_paths(&got.hints);
        assert!(paths.contains(&vec![key(2), key(3)]), "the honest route is offered: {paths:?}");
        assert!(paths.iter().filter(|p| p.contains(&key(6))).count() <= MAX_HINTS_PER_SHARER);
        // The same contact reached through several of our channel peers.
        let s = line();
        let peers = [key(2), key(7), key(8), key(9), key(10)];
        s.learn(id(4), Some(key(4)), &[hop(3, 34), hop(6, 64)]);
        s.learn(id(6), Some(key(6)), &[2u8, 7, 8, 9, 10].map(|p| free(p, u64::from(p) * 10)));
        let got = s.hints_to(&key(4), &key(1), &peers, 1000, vec![]);
        let paths = node_paths(&got.hints);
        assert!(paths.contains(&vec![key(2), key(3)]), "{paths:?}");
        assert!(paths.iter().filter(|p| p.contains(&key(6))).count() <= MAX_HINTS_PER_SHARER);
    }
    #[test]
    fn parallel_channels_share_a_node_path_cap() {
        let s = line();
        s.learn(id(3), Some(key(3)), &(20..28).map(|scid| hop(2, scid)).collect::<Vec<_>>());
        s.learn(id(5), Some(key(5)), &[hop(2, 52)]);
        s.learn(id(4), Some(key(4)), &[hop(3, 34), hop(5, 54)]);
        let paths = node_paths(&search(&s, 4, vec![], 1000).hints);
        assert!(paths.iter().filter(|p| **p == vec![key(2), key(3)]).count() <= MAX_HINTS_PER_NODE_PATH);
        assert!(paths.contains(&vec![key(2), key(5)]), "{paths:?}");
    }
    #[test]
    fn a_failure_cools_the_contacts_in_between_not_the_payees_own_share() {
        let s = flooded();
        assert!(!pay(&s, 4, 1, true).carried.is_empty());
        assert!(cooling(&s, 4, 6) && cooling(&s, 4, 3));
        assert!(!cooling(&s, 4, 4), "the payee's channels do not cool with M's");
        // M and the payee no longer wake in lockstep: once the honest contact's
        // cooldown ends it is offered while M still cools.
        s.lock().cooling.get_mut(&(key(4), id(3))).unwrap().until =
            Instant::now() - Duration::from_secs(1);
        assert_eq!(node_paths(&search(&s, 4, vec![], 1000).hints), vec![vec![key(2), key(3)]]);
        // Only the payee's own hops carried: they are what failed, so they cool.
        let s = ContactHops::default();
        s.learn(id(4), Some(key(4)), &[hop(2, 24)]);
        pay(&s, 4, 2, true);
        assert!(cooling(&s, 4, 4));
    }
    #[test]
    fn an_identical_reannouncement_after_a_failure_still_cools_and_escalates() {
        let s = flooded();
        let fake: Vec<_> = (60..68).map(|scid| free(2, scid)).collect();
        let before = s.lock().entries[&id(6)].generation;
        pay(&s, 4, 1, true);
        s.learn(id(6), Some(key(6)), &fake);
        assert_eq!(s.lock().entries[&id(6)].generation, before, "identical refresh keeps its generation");
        assert!(cooling(&s, 4, 6), "identical refresh keeps the cooldown");
        assert!(node_paths(&search(&s, 4, vec![], 1000).hints).iter().all(|p| !p.contains(&key(6))));
        for c in s.lock().cooling.values_mut() {
            c.until = Instant::now() - Duration::from_secs(1);
        }
        pay(&s, 4, 2, true);
        let second = s.lock().cooling[&(key(4), id(6))];
        assert_eq!(second.failures, 2, "the count builds across payments");
        assert!(second.until > Instant::now() + COOLDOWN_BASE, "and the backoff with it");
    }
    /// We are 1, channel peer 2, payee 4. Honest: 2->3->4 (fee). Each sybil in
    /// `sybils` has a real channel into 4 and claims two free channels from 2.
    fn sybil_line(sybils: std::ops::RangeInclusive<u8>) -> ContactHops {
        let s = line();
        let mut into_payee = vec![hop(3, 34)];
        for n in sybils.clone() {
            into_payee.push(hop(n, 400 + u64::from(n)));
            s.learn(id(n), Some(key(n)), &[free(2, u64::from(n) * 10), free(2, u64::from(n) * 10 + 1)]);
        }
        s.learn(id(4), Some(key(4)), &into_payee);
        s
    }
    #[test]
    fn free_sybils_cannot_crowd_out_an_honest_route() {
        let s = sybil_line(6..=9);
        let paths = node_paths(&search(&s, 4, vec![], 1000).hints);
        assert!(paths.contains(&vec![key(2), key(3)]), "{paths:?}");
    }
    #[test]
    fn failed_sybils_rank_behind_unfailed_routes_even_with_new_hops() {
        // Eight free sybils fill a fresh search; once they fail toward the
        // payee, the honest route comes first even after they re-announce.
        let s = sybil_line(6..=13);
        let honest = vec![key(2), key(3)];
        let first = pay(&s, 4, 1, true);
        assert!(!node_paths(&first.hints).contains(&honest), "free sybils win a fresh search");
        for n in 6..=13u8 {
            s.learn(id(n), Some(key(n)), &[free(2, u64::from(n) * 10 + 5)]);
            assert!(!cooling(&s, 4, n), "a changed share is offered again");
        }
        let paths = node_paths(&search(&s, 4, vec![], 1000).hints);
        assert_eq!(paths.first(), Some(&honest), "{paths:?}");
    }
    #[test]
    fn an_honest_success_does_not_wash_out_the_sybils_carried_with_it() {
        // Nine free sybils and one honest route to 4. The first payment is
        // filled by eight sybils and fails. The second puts the honest route
        // and the unfailed ninth sybil first and succeeds; it carried failed
        // sybils too, and they must stay failed.
        let s = sybil_line(6..=14);
        let honest = vec![key(2), key(3)];
        let first = pay(&s, 4, 1, true);
        assert!(!node_paths(&first.hints).contains(&honest));
        for c in s.lock().cooling.values_mut() {
            c.until = Instant::now() - Duration::from_secs(1);
        }
        let failed: Vec<NodeId> = s.lock().cooling.keys().map(|(_, id)| *id).collect();
        assert_eq!(failed.len(), 8);
        let second = pay(&s, 4, 2, false);
        assert!(node_paths(&second.hints).contains(&honest));
        assert!(second.carried.iter().any(|(id, _)| failed.contains(id)), "failed sybils rode along");
        for id in &failed {
            assert!(s.lock().cooling.contains_key(&(key(4), *id)), "still failed after the success");
        }
        let third = search(&s, 4, vec![], 1000);
        let paths = node_paths(&third.hints);
        let at = paths.iter().position(|p| *p == honest).expect("honest route offered");
        for path in &paths[..at] {
            let sharer = path.iter().find(|n| **n != key(2)).unwrap();
            assert!(
                !failed.iter().any(|id| *id == id_of(sharer)),
                "only unfailed contacts rank ahead of the honest route: {paths:?}"
            );
        }
    }
    /// The test identity whose proven key is `key`.
    fn id_of(k: &PublicKey) -> NodeId {
        (1..=20u8).find(|n| key(*n) == *k).map(id).unwrap()
    }
    #[test]
    fn a_full_table_evicts_a_failed_or_the_newest_share_not_the_oldest() {
        let s = ContactHops::default();
        let ident = |i: u16| {
            let mut b = [0u8; 32];
            b[..2].copy_from_slice(&(i + 1).to_be_bytes());
            NodeId::from_bytes(b)
        };
        for i in 0..MAX_CONTACTS as u16 {
            s.learn(ident(i), Some(key(3)), &[hop(2, 1 + u64::from(i))]);
        }
        let newest = ident(MAX_CONTACTS as u16 - 1);
        s.learn(ident(1000), Some(key(3)), &[hop(2, 5000)]);
        assert!(s.lock().entries.contains_key(&ident(0)), "the oldest stable share stays");
        assert!(!s.lock().entries.contains_key(&newest), "the newest share made room");
        let middle = ident(7);
        let generation = s.lock().entries[&middle].generation;
        ContactHops::fail(&mut s.lock(), &key(9), &[(middle, generation)]);
        s.learn(ident(1001), Some(key(3)), &[hop(2, 5001)]);
        assert!(!s.lock().entries.contains_key(&middle), "a failed contact made room first");
        assert!(s.lock().entries.contains_key(&ident(1000)));
        assert_eq!(s.lock().entries.len(), MAX_CONTACTS);
    }
    /// Record `times` failures toward 4 for each contact in `ids`, then end
    /// every cooldown (as if it had run out).
    fn failed_toward_4(s: &ContactHops, ids: impl IntoIterator<Item = u8>, times: u32) {
        let mut inner = s.lock();
        for n in ids {
            let generation = inner.entries[&id(n)].generation;
            for _ in 0..times {
                ContactHops::fail(&mut inner, &key(4), &[(id(n), generation)]);
            }
        }
        for c in inner.cooling.values_mut() {
            c.until = Instant::now() - Duration::from_secs(1);
        }
    }
    #[test]
    fn a_contact_that_failed_once_ranks_ahead_of_contacts_that_failed_more() {
        // One outage must not put an honest contact level with sybils that
        // keep failing.
        let s = sybil_line(6..=14);
        failed_toward_4(&s, 6..=14, 3);
        failed_toward_4(&s, [3], 1);
        assert_eq!(s.lock().cooling[&(key(4), id(3))].failures, 1);
        let paths = node_paths(&search(&s, 4, vec![], 1000).hints);
        assert_eq!(paths.first(), Some(&vec![key(2), key(3)]), "{paths:?}");
    }
    #[test]
    fn a_failure_is_forgotten_after_its_window() {
        let s = sybil_line(6..=13);
        let honest = vec![key(2), key(3)];
        failed_toward_4(&s, 6..=13, 1);
        failed_toward_4(&s, [3], 2);
        assert!(
            !node_paths(&search(&s, 4, vec![], 1000).hints).contains(&honest),
            "two failures rank behind eight contacts with one"
        );
        s.lock().cooling.get_mut(&(key(4), id(3))).unwrap().forget_at =
            Instant::now() - Duration::from_secs(1);
        let paths = node_paths(&search(&s, 4, vec![], 1000).hints);
        assert_eq!(paths.first(), Some(&honest), "a forgotten record no longer penalises: {paths:?}");
        assert!(!s.lock().cooling.contains_key(&(key(4), id(3))));
        failed_toward_4(&s, [3], 1);
        assert_eq!(s.lock().cooling[&(key(4), id(3))].failures, 1, "the count starts again");
    }
    #[test]
    fn cooldown_records_stay_bounded() {
        let s = line();
        let generation = s.lock().entries[&id(3)].generation;
        for i in 0..(MAX_COOLING as u32 + 50) {
            let mut secret = [7u8; 32];
            secret[..4].copy_from_slice(&i.to_be_bytes());
            let payee = PublicKey::from_secret_key(
                &bitcoin::secp256k1::Secp256k1::new(),
                &bitcoin::secp256k1::SecretKey::from_slice(&secret).unwrap(),
            );
            ContactHops::fail(&mut s.lock(), &payee, &[(id(3), generation)]);
            assert!(s.lock().cooling.len() <= MAX_COOLING);
        }
        // Every payee above is unbound (no contact's key): its own sub-cap.
        assert_eq!(s.lock().cooling.len(), MAX_COOLING_UNBOUND);
    }
}
