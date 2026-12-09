//! Bound how often this node answers `PriceQuery`.
//!
//! Each answer is a stored price send (a full table first on a fresh
//! connection, then the response), so a peer that may ask, including one
//! admitted only by its E2EE session on an unpaid connection, must not be
//! able to drive storage writes without limit. A refused query is dropped
//! silently: the asker asks once more, and with no answer refuses its own
//! send (`peer_price_unknown`), paying nothing.
//!
//! The global cap must not starve a quiet contact: a few busy peers could
//! otherwise use the whole shared budget. Every peer is answered up to
//! [`FAIR_FLOOR`] times a window whatever the global count; the global cap
//! only refuses a peer that already got that many.
//!
//! Worst case per second: every tracked peer gets its floor, and the global
//! budget goes on top, so at most `FAIR_FLOOR * MAX_PEERS + GLOBAL_BURST` =
//! 2 × 1,024 + 256 = 2,304 answers. Each answer is at most two stored price
//! sends (a full table, then the response), so at most about 4,600 stored
//! sends a second. Only peers we hold an E2EE session with are answered, so
//! reaching that takes over a thousand paid contacts querying at once.
use std::{collections::HashMap, time::Duration};

use konsensus_core::types::NodeId;
use tokio::time::Instant;

const WINDOW: Duration = Duration::from_secs(1);
/// Answers per peer per second. An asker sends one query per kind per send
/// (and at most one per kind every 2 s, plus one re-send), so 16 covers a
/// burst of distinct kinds from a real client (chat, call tariffs, files,
/// calendar). It is not tied to the 64 per-kind answers an asker keeps per
/// peer: that bounds the asker's cache, and 64 kinds still fit in 4 s.
pub(crate) const PEER_BURST: usize = 16;
/// Answers to all peers per second, beyond each peer's fair floor.
const GLOBAL_BURST: usize = 256;
/// Answers per peer per second that the global cap never refuses.
pub(crate) const FAIR_FLOOR: usize = 2;
/// Peers tracked in one window. Only peers we hold a session with are
/// answered at all, so reaching this takes that many paid contacts querying
/// within one second; past it, a new peer waits for the next window.
const MAX_PEERS: usize = 1024;

#[derive(Default)]
pub(crate) struct PriceAnswerLimits {
    peers: HashMap<NodeId, (Instant, usize)>,
    global: Option<(Instant, usize)>,
}

impl PriceAnswerLimits {
    pub(crate) fn permit(&mut self, peer: &NodeId, now: Instant) -> bool {
        self.peers
            .retain(|_, (start, _)| now.duration_since(*start) < WINDOW);
        let global = self.global.get_or_insert((now, 0));
        if now.duration_since(global.0) >= WINDOW {
            *global = (now, 0);
        }
        if !self.peers.contains_key(peer) && self.peers.len() >= MAX_PEERS {
            return false;
        }
        let count = self.peers.entry(*peer).or_insert((now, 0));
        if count.1 >= PEER_BURST || (count.1 >= FAIR_FLOOR && global.1 >= GLOBAL_BURST) {
            return false;
        }
        count.1 += 1;
        global.1 += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(n: u32) -> NodeId {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&n.to_be_bytes());
        NodeId::from_bytes(bytes)
    }

    #[test]
    fn one_peer_gets_its_burst_per_window_and_others_are_unaffected() {
        let mut limits = PriceAnswerLimits::default();
        let now = Instant::now();
        for _ in 0..PEER_BURST {
            assert!(limits.permit(&peer(1), now));
        }
        assert!(!limits.permit(&peer(1), now), "over the per-peer burst");
        assert!(limits.permit(&peer(2), now), "another peer is still answered");
        assert!(limits.permit(&peer(1), now + WINDOW), "a new window");
    }

    /// 16 busy peers using the whole global budget do not starve a 17th.
    #[test]
    fn busy_peers_cannot_starve_a_quiet_contact() {
        let mut limits = PriceAnswerLimits::default();
        let now = Instant::now();
        let busy = GLOBAL_BURST / PEER_BURST;
        for p in 0..busy as u32 {
            for _ in 0..PEER_BURST {
                assert!(limits.permit(&peer(p), now));
            }
        }
        assert_eq!(limits.global.unwrap().1, GLOBAL_BURST, "the shared budget is used up");
        let quiet = peer(busy as u32);
        for _ in 0..FAIR_FLOOR {
            assert!(limits.permit(&quiet, now), "a quiet contact keeps its fair floor");
        }
        assert!(!limits.permit(&quiet, now), "past its floor the global cap applies");
        assert!(limits.permit(&quiet, now + WINDOW));
    }

    /// Many peers: memory stays bounded at MAX_PEERS, which is reachable, and
    /// a tracked peer above its floor is refused once the global budget is used.
    #[test]
    fn many_peers_are_bounded_in_rate_and_memory() {
        let mut limits = PriceAnswerLimits::default();
        let now = Instant::now();
        let mut answered = 0;
        for i in 0..5_000u32 {
            if limits.permit(&peer(i), now) {
                answered += 1;
            }
        }
        assert_eq!(answered, MAX_PEERS, "one answer each, up to the tracked peers");
        assert_eq!(limits.peers.len(), MAX_PEERS);
        assert!(!limits.permit(&peer(5_001), now), "a new peer past MAX_PEERS waits");
        assert!(limits.permit(&peer(0), now), "a tracked peer keeps its floor");
        assert!(!limits.permit(&peer(0), now), "above its floor, past the global cap");
    }
}
