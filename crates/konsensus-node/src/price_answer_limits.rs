//! Bound how often this node answers `PriceQuery`.
//!
//! Each answer is a stored price send (a full table first on a fresh
//! connection, then the response), so a peer that may ask, including one
//! admitted only by its E2EE session on an unpaid connection, must not be
//! able to drive storage writes without limit. A refused query is dropped
//! silently: the asker sees no answer and refuses its own send
//! (`peer_price_unknown`), paying nothing.
use std::{collections::HashMap, time::Duration};

use konsensus_core::types::NodeId;
use tokio::time::Instant;

const WINDOW: Duration = Duration::from_secs(1);
/// Answers per peer per second (the porch quote budget).
pub(crate) const PEER_BURST: usize = 16;
/// Answers to all peers per second.
const GLOBAL_BURST: usize = 256;
/// Peers tracked in one window.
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
        if global.1 >= GLOBAL_BURST
            || (!self.peers.contains_key(peer) && self.peers.len() >= MAX_PEERS)
        {
            return false;
        }
        let count = self.peers.entry(*peer).or_insert((now, 0));
        if count.1 >= PEER_BURST {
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

    fn peer(n: u8) -> NodeId {
        NodeId::from_bytes([n; 32])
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

    #[test]
    fn many_peers_are_bounded_in_rate_and_memory() {
        let mut limits = PriceAnswerLimits::default();
        let now = Instant::now();
        let mut answered = 0;
        for i in 0..5_000u32 {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&i.to_be_bytes());
            if limits.permit(&NodeId::from_bytes(bytes), now) {
                answered += 1;
            }
        }
        assert_eq!(answered, GLOBAL_BURST);
        assert!(limits.peers.len() <= MAX_PEERS);
    }
}
