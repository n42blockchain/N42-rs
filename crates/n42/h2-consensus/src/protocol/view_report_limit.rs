// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-1 serve load (`docs/V14_SPEC_DRAFT.md`, "Serve load", n42-90
//! 2026-12-01; any-peer ruling 2026-12-03): a responder answers any peer at
//! most once per interval (default one second); a request inside the
//! interval gets no reply.
//!
//! Two maps keep the last reply per peer:
//! - **members** (the configured fleet's peers, peers a verified vote hello
//!   or the validator set's `p2p_peer_id` names; at most
//!   [`MAX_TRACKED_PEERS`]) are always tracked and never evicted;
//! - **strangers** sit in a map bounded at [`MAX_TRACKED_STRANGERS`]: entries
//!   older than the interval are pruned, and when the map is still full the
//!   oldest entry is evicted to make room (never a refusal). A flood of
//!   minted peer ids therefore costs at most one report per id it mints and
//!   can neither evict nor starve a member.
//!
//! There is deliberately **no global rate limit**: one would let a flood
//! crowd out the one requester that matters (a restarting member collecting
//! 2f + 1 reports), turning a cost limit into a liveness hole.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::time::{Duration, Instant};

/// The default per-peer reply interval.
pub const VIEW_REPORT_REPLY_INTERVAL: Duration = Duration::from_secs(1);

/// The most members the limiter tracks: the codec's validator-set cap.
pub const MAX_TRACKED_PEERS: usize = 4096;

/// The most strangers (non-members) the limiter tracks at once.
pub const MAX_TRACKED_STRANGERS: usize = 4096;

/// Per-peer reply limit for view reports. `P` is the peer identity the
/// transport authenticates (a libp2p peer id).
#[derive(Debug)]
pub struct PerPeerReplyLimit<P> {
    interval: Duration,
    members: HashSet<P>,
    member_replies: HashMap<P, Instant>,
    stranger_cap: usize,
    strangers: HashMap<P, Instant>,
    /// Strangers in reply order (oldest first); an entry whose time no
    /// longer matches the map is a leftover and skipped.
    stranger_order: VecDeque<(P, Instant)>,
}

impl<P: Eq + Hash + Clone> PerPeerReplyLimit<P> {
    /// One reply per `interval` per peer; `members` (at most
    /// [`MAX_TRACKED_PEERS`] of them) are never evicted.
    pub fn new(interval: Duration, members: impl IntoIterator<Item = P>) -> Self {
        Self::with_stranger_cap(interval, members, MAX_TRACKED_STRANGERS)
    }

    /// [`Self::new`] with the stranger map bounded at `stranger_cap` (at
    /// least one).
    pub fn with_stranger_cap(interval: Duration, members: impl IntoIterator<Item = P>, stranger_cap: usize) -> Self {
        let members: HashSet<P> = members.into_iter().take(MAX_TRACKED_PEERS).collect();
        Self {
            interval,
            member_replies: HashMap::with_capacity(members.len()),
            members,
            stranger_cap: stranger_cap.max(1),
            strangers: HashMap::new(),
            stranger_order: VecDeque::new(),
        }
    }

    /// [`Self::new`] at the default interval.
    pub fn for_members(members: impl IntoIterator<Item = P>) -> Self {
        Self::new(VIEW_REPORT_REPLY_INTERVAL, members)
    }

    /// Adds a member learned after start (a verified vote hello), within
    /// [`MAX_TRACKED_PEERS`]. Returns whether it is a member now; a peer
    /// left out is still answered as a stranger.
    pub fn add_member(&mut self, peer: P) -> bool {
        if self.members.contains(&peer) {
            return true;
        }
        if self.members.len() >= MAX_TRACKED_PEERS {
            return false;
        }
        if let Some(last) = self.strangers.remove(&peer) {
            self.member_replies.insert(peer.clone(), last);
        }
        self.members.insert(peer);
        true
    }

    /// Whether `peer` is a member.
    pub fn is_member(&self, peer: &P) -> bool {
        self.members.contains(peer)
    }

    /// Whether `peer` may be answered at `now`; records the reply when it
    /// may. Only `peer`'s own earlier reply refuses it: no other peer's
    /// requests can, and a full stranger map evicts its oldest entry.
    pub fn admit(&mut self, peer: &P, now: Instant) -> bool {
        let interval = self.interval;
        let recent = |last: &Instant| now.saturating_duration_since(*last) < interval;
        if self.members.contains(peer) {
            if self.member_replies.get(peer).is_some_and(recent) {
                return false;
            }
            self.member_replies.insert(peer.clone(), now);
            return true;
        }
        if self.strangers.get(peer).is_some_and(recent) {
            return false;
        }
        self.prune_strangers(now);
        while self.strangers.len() >= self.stranger_cap {
            let Some((oldest, at)) = self.stranger_order.pop_front() else { break };
            if self.strangers.get(&oldest) == Some(&at) {
                self.strangers.remove(&oldest);
            }
        }
        self.strangers.insert(peer.clone(), now);
        self.stranger_order.push_back((peer.clone(), now));
        true
    }

    /// Drops strangers whose last reply is an interval old or more.
    fn prune_strangers(&mut self, now: Instant) {
        while let Some((peer, at)) = self.stranger_order.front() {
            let current = self.strangers.get(peer) == Some(at);
            if current && now.saturating_duration_since(*at) < self.interval {
                break;
            }
            if current {
                self.strangers.remove(peer);
            }
            self.stranger_order.pop_front();
        }
    }

    /// Peers tracked: the members answered plus the strangers held.
    pub fn tracked(&self) -> usize {
        self.member_replies.len() + self.strangers.len()
    }

    /// Strangers held (at most the stranger cap).
    pub fn strangers_tracked(&self) -> usize {
        self.strangers.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_reply_per_peer_per_interval() {
        let mut limit = PerPeerReplyLimit::for_members([1u32, 2]);
        let t0 = Instant::now();
        assert!(limit.admit(&1, t0));
        assert!(!limit.admit(&1, t0 + Duration::from_millis(999)), "inside the interval: no reply");
        assert!(limit.admit(&1, t0 + Duration::from_millis(1000)));
        assert!(limit.admit(&2, t0), "another member is not refused by the first");
        assert!(limit.admit(&7, t0), "a stranger is answered");
        assert!(!limit.admit(&7, t0 + Duration::from_millis(999)), "once per interval");
        assert!(limit.admit(&7, t0 + Duration::from_millis(1000)));
    }

    /// A flood of minted peer ids is answered once each, the stranger map
    /// stays within its bound, and every member is answered every second.
    #[test]
    fn a_flood_of_strangers_neither_evicts_nor_starves_a_member() {
        let members: Vec<u64> = (0..5).collect();
        let mut limit = PerPeerReplyLimit::for_members(members.clone());
        let t0 = Instant::now();
        for second in 0..5u64 {
            let now = t0 + Duration::from_secs(second);
            for member in &members {
                assert!(limit.admit(member, now), "second {second}: member {member}");
            }
            for stranger in 0..10_000u64 {
                assert!(limit.admit(&(1_000 + second * 10_000 + stranger), now + Duration::from_millis(1)));
                assert!(limit.strangers_tracked() <= MAX_TRACKED_STRANGERS, "the bound holds");
            }
            for member in &members {
                assert!(
                    !limit.admit(member, now + Duration::from_millis(2)),
                    "second {second}: member {member} still remembered (not evicted)"
                );
            }
        }
        assert_eq!(limit.strangers_tracked(), MAX_TRACKED_STRANGERS);
        assert_eq!(limit.tracked(), members.len() + MAX_TRACKED_STRANGERS);
    }

    /// A full map evicts its oldest stranger: the newcomer is answered, never
    /// refused, and stale entries are pruned first.
    #[test]
    fn a_full_stranger_map_evicts_the_oldest() {
        let mut limit = PerPeerReplyLimit::with_stranger_cap(VIEW_REPORT_REPLY_INTERVAL, [0u32], 3);
        let t0 = Instant::now();
        for (i, peer) in [1u32, 2, 3].iter().enumerate() {
            assert!(limit.admit(peer, t0 + Duration::from_millis(i as u64)));
        }
        assert!(limit.admit(&4, t0 + Duration::from_millis(10)), "full: the oldest is evicted, not the newcomer refused");
        assert_eq!(limit.strangers_tracked(), 3);
        assert!(limit.admit(&1, t0 + Duration::from_millis(11)), "1 was the oldest, evicted");
        assert!(!limit.admit(&3, t0 + Duration::from_millis(12)), "3 is still held");
        assert!(limit.admit(&5, t0 + Duration::from_millis(1_005)), "after the interval");
        assert!(limit.strangers_tracked() <= 3);
        assert!(limit.admit(&0, t0 + Duration::from_millis(1_006)), "the member is answered");
        assert!(!limit.admit(&0, t0 + Duration::from_millis(1_007)));
    }

    #[test]
    fn the_member_set_is_capped() {
        let mut limit: PerPeerReplyLimit<usize> = PerPeerReplyLimit::for_members(0..10_000);
        assert_eq!(limit.members.len(), MAX_TRACKED_PEERS);
        assert!(!limit.add_member(20_000), "full: not added");
        assert!(limit.add_member(1), "already a member");
        let mut small = PerPeerReplyLimit::for_members([1usize]);
        let t0 = Instant::now();
        assert!(small.admit(&2, t0), "a stranger is answered");
        assert!(small.add_member(2));
        assert!(small.is_member(&2));
        assert!(!small.admit(&2, t0 + Duration::from_millis(1)), "its reply time carries over");
    }
}
