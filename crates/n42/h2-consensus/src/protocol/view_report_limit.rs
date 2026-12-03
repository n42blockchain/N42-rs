// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-1 serve load (`docs/V14_SPEC_DRAFT.md`, "Serve load", n42-90
//! 2026-12-01): a responder answers each peer at most once per interval
//! (default one second); a request inside the interval gets no reply.
//!
//! There is deliberately **no global limit**: one would let a stranger
//! minting peer ids crowd out the one requester that matters (a restarting
//! member collecting 2f + 1 reports), turning a cost limit into a liveness
//! hole. The server's work is bounded by (connected peers) x 1 report per
//! interval instead, one BLS signature each.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

/// The default per-peer reply interval.
pub const VIEW_REPORT_REPLY_INTERVAL: Duration = Duration::from_secs(1);

/// Per-peer reply limit for view reports. `P` is the peer identity the
/// transport authenticates (a libp2p peer id).
#[derive(Debug)]
pub struct PerPeerReplyLimit<P> {
    interval: Duration,
    last_reply: HashMap<P, Instant>,
}

impl<P: Eq + Hash + Clone> Default for PerPeerReplyLimit<P> {
    fn default() -> Self {
        Self::new(VIEW_REPORT_REPLY_INTERVAL)
    }
}

impl<P: Eq + Hash + Clone> PerPeerReplyLimit<P> {
    /// A limit of one reply per `interval` per peer.
    pub fn new(interval: Duration) -> Self {
        Self { interval, last_reply: HashMap::new() }
    }

    /// Whether `peer` may be answered at `now`; records the reply when it
    /// may. Only `peer`'s own earlier replies count: no other peer's
    /// requests, however many, can refuse it.
    pub fn admit(&mut self, peer: &P, now: Instant) -> bool {
        if let Some(last) = self.last_reply.get(peer) {
            if now.saturating_duration_since(*last) < self.interval {
                return false;
            }
        }
        // Entries older than the interval admit anyway; drop them so the
        // map holds only peers answered within the last interval.
        if self.last_reply.len() >= 1024 {
            let interval = self.interval;
            self.last_reply.retain(|_, last| now.saturating_duration_since(*last) < interval);
        }
        self.last_reply.insert(peer.clone(), now);
        true
    }

    /// Peers answered within the last interval (bounded by the peers that
    /// asked in it, never by a global cap).
    pub fn tracked(&self) -> usize {
        self.last_reply.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_reply_per_peer_per_interval() {
        let mut limit = PerPeerReplyLimit::default();
        let t0 = Instant::now();
        assert!(limit.admit(&1u32, t0));
        assert!(!limit.admit(&1u32, t0 + Duration::from_millis(999)), "inside the interval: no reply");
        assert!(limit.admit(&1u32, t0 + Duration::from_millis(1000)));
    }

    /// The serve-load MUST NOT: a flood of distinct peer ids (a stranger
    /// minting identities) never starves a member asking once a second.
    #[test]
    fn a_flood_of_peer_ids_never_starves_a_member() {
        let mut limit = PerPeerReplyLimit::default();
        let member = u64::MAX;
        let t0 = Instant::now();
        for second in 0..5u64 {
            let now = t0 + Duration::from_secs(second);
            for stranger in 0..10_000u64 {
                limit.admit(&(second * 10_000 + stranger), now);
            }
            assert!(limit.admit(&member, now + Duration::from_millis(1)), "second {second}: the member is answered");
            // And the same stranger asking again inside its second is not.
            assert!(!limit.admit(&(second * 10_000), now + Duration::from_millis(2)));
        }
        assert!(limit.tracked() <= 20_002, "the map holds about one interval of askers");
    }
}
