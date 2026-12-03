// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-1 serve load (`docs/V14_SPEC_DRAFT.md`, "Serve load", n42-90
//! 2026-12-01): a responder answers each peer at most once per interval
//! (default one second); a request inside the interval gets no reply.
//!
//! Only members are answered: the peers the operator configured as the
//! validator set's (a requester counts only members' replies, so a
//! non-member has no use for one). The per-peer map therefore holds at most
//! one entry per member, capped besides at [`MAX_TRACKED_PEERS`]. There is
//! deliberately **no global rate limit**: one would let a flood crowd out
//! the one requester that matters (a restarting member collecting 2f + 1
//! reports), turning a cost limit into a liveness hole. The server's work is
//! bounded by (members) x 1 report per interval, one BLS signature each.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::time::{Duration, Instant};

/// The default per-peer reply interval.
pub const VIEW_REPORT_REPLY_INTERVAL: Duration = Duration::from_secs(1);

/// The most peers the limiter tracks: the codec's validator-set cap.
pub const MAX_TRACKED_PEERS: usize = 4096;

/// Per-peer reply limit for view reports, members only. `P` is the peer
/// identity the transport authenticates (a libp2p peer id).
#[derive(Debug)]
pub struct PerPeerReplyLimit<P> {
    interval: Duration,
    members: HashSet<P>,
    last_reply: HashMap<P, Instant>,
}

impl<P: Eq + Hash + Clone> PerPeerReplyLimit<P> {
    /// One reply per `interval` per member of `members` (at most
    /// [`MAX_TRACKED_PEERS`] of them are kept).
    pub fn new(interval: Duration, members: impl IntoIterator<Item = P>) -> Self {
        let members: HashSet<P> = members.into_iter().take(MAX_TRACKED_PEERS).collect();
        Self { interval, last_reply: HashMap::with_capacity(members.len()), members }
    }

    /// [`Self::new`] at the default interval.
    pub fn for_members(members: impl IntoIterator<Item = P>) -> Self {
        Self::new(VIEW_REPORT_REPLY_INTERVAL, members)
    }

    /// Adds a member learned after start (a peer a verified vote hello
    /// mapped to a validator), within [`MAX_TRACKED_PEERS`]. Returns whether
    /// it is a member now.
    pub fn add_member(&mut self, peer: P) -> bool {
        if self.members.contains(&peer) {
            return true;
        }
        if self.members.len() >= MAX_TRACKED_PEERS {
            return false;
        }
        self.members.insert(peer);
        true
    }

    /// Whether `peer` is a member.
    pub fn is_member(&self, peer: &P) -> bool {
        self.members.contains(peer)
    }

    /// Whether `peer` may be answered at `now`; records the reply when it
    /// may. A non-member never is, and leaves no trace. Only `peer`'s own
    /// earlier replies count: no other peer's requests can refuse it.
    pub fn admit(&mut self, peer: &P, now: Instant) -> bool {
        if !self.members.contains(peer) {
            return false;
        }
        if self.last_reply.get(peer).is_some_and(|last| now.saturating_duration_since(*last) < self.interval) {
            return false;
        }
        self.last_reply.insert(peer.clone(), now);
        true
    }

    /// Peers tracked: at most the members.
    pub fn tracked(&self) -> usize {
        self.last_reply.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_reply_per_member_per_interval() {
        let mut limit = PerPeerReplyLimit::for_members([1u32, 2]);
        let t0 = Instant::now();
        assert!(limit.admit(&1, t0));
        assert!(!limit.admit(&1, t0 + Duration::from_millis(999)), "inside the interval: no reply");
        assert!(limit.admit(&1, t0 + Duration::from_millis(1000)));
        assert!(limit.admit(&2, t0), "another member is not refused by the first");
    }

    /// Members only, and the map stays bounded by them: a flood of minted
    /// peer ids is never answered, never tracked, and never starves a member.
    #[test]
    fn a_flood_of_non_members_is_not_answered_nor_tracked() {
        let members: Vec<u64> = (0..5).collect();
        let mut limit = PerPeerReplyLimit::for_members(members.clone());
        let t0 = Instant::now();
        for second in 0..5u64 {
            let now = t0 + Duration::from_secs(second);
            for stranger in 0..10_000u64 {
                assert!(!limit.admit(&(1_000 + second * 10_000 + stranger), now));
            }
            for member in &members {
                assert!(limit.admit(member, now + Duration::from_millis(1)), "second {second}: member {member}");
            }
        }
        assert_eq!(limit.tracked(), members.len());
    }

    #[test]
    fn the_member_set_is_capped() {
        let mut limit: PerPeerReplyLimit<usize> = PerPeerReplyLimit::for_members(0..10_000);
        assert_eq!(limit.members.len(), MAX_TRACKED_PEERS);
        assert!(!limit.add_member(20_000), "full: not added");
        assert!(limit.add_member(1), "already a member");
        let mut small = PerPeerReplyLimit::for_members([1usize]);
        assert!(!small.admit(&2, Instant::now()));
        assert!(small.add_member(2));
        assert!(small.admit(&2, Instant::now()), "a member learned later is answered");
    }
}
