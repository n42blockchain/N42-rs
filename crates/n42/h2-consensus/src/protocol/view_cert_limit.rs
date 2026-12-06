// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `/rpc/view_cert/1` serve load (`docs/spec/VIEW_CERT_V1.md` R2, draft 6):
//! the server answers any connected peer, within two limits.
//!
//! - **Per peer**: at most one reply per transport (libp2p) peer id per
//!   second.
//! - **Global**: at most `G = 2 * (n - 1) + 8` replies per second in total
//!   to peers **not mapped to a member** (at decision time), `n` the
//!   validator count of the set of the server's current view
//!   ([`view_cert_global_limit`]: 14 at n = 4, 20 at n = 7). A mapped peer
//!   is limited only per peer, so strangers cannot crowd out a member.
//!
//! One map holds each peer's last reply and whether that peer was mapped
//! when it was answered. Only an allowed reply is recorded, and an entry
//! older than the interval limits nothing, so it is evicted before every
//! decision. A peer gets at most one reply per interval, so the entries
//! left are exactly the replies of the last interval: those to unmapped
//! peers are the global count (at most `G`), those to mapped peers at most
//! one per member. The capacity is at least `G + n` for every set the codec
//! admits ([`VIEW_CERT_LIMITER_CAPACITY`]), so a full map never refuses a
//! request the two limits would not.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::time::{Duration, Instant};

use super::view_report_limit::MAX_TRACKED_PEERS;

/// The per-peer reply interval, and the window of the global limit.
pub const VIEW_CERT_REPLY_INTERVAL: Duration = Duration::from_secs(1);

/// R2's global limit for a set of `n` validators: `2 * (n - 1) + 8`
/// replies per second (`n` taken within 1..=4096, the codec's set cap).
pub const fn view_cert_global_limit(n: usize) -> usize {
    let n = if n == 0 {
        1
    } else if n > MAX_TRACKED_PEERS {
        MAX_TRACKED_PEERS
    } else {
        n
    };
    2 * (n - 1) + 8
}

/// The limiter map's capacity: the global limit of the largest set plus
/// that set's size (also the most members the node maps), so at least
/// `G + n` for every set.
pub const VIEW_CERT_LIMITER_CAPACITY: usize = view_cert_global_limit(MAX_TRACKED_PEERS) + MAX_TRACKED_PEERS;

/// Why a request got no reply from the limiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewCertRefusal {
    /// This peer was answered within the last second.
    PeerLimit,
    /// `G` replies to unmapped peers already went out within the last
    /// second.
    GlobalLimit,
    /// The map is full of fresh entries (only with a capacity below
    /// `G + n`; never with the default).
    Full,
}

/// The R2 limiter. `P` is the peer identity the transport authenticates.
#[derive(Debug)]
pub struct ViewCertReplyLimit<P> {
    capacity: usize,
    /// Each tracked peer's last reply.
    last: HashMap<P, Instant>,
    /// The same entries in reply order (oldest first), with whether the
    /// peer was mapped to a member when answered.
    order: VecDeque<(P, Instant, bool)>,
    /// Fresh entries of unmapped peers: the global count.
    unmapped: usize,
}

impl<P: Eq + Hash + Clone> Default for ViewCertReplyLimit<P> {
    fn default() -> Self {
        Self::with_capacity(VIEW_CERT_LIMITER_CAPACITY)
    }
}

impl<P: Eq + Hash + Clone> ViewCertReplyLimit<P> {
    /// A limiter whose map holds at most `capacity` (at least one) peers.
    /// R2 needs `capacity >= G`; [`Self::default`] meets it for every set.
    pub fn with_capacity(capacity: usize) -> Self {
        Self { capacity: capacity.max(1), last: HashMap::new(), order: VecDeque::new(), unmapped: 0 }
    }

    /// Whether `peer` may be answered at `now`; records the reply when it
    /// may. `mapped`: the peer is mapped to a member now, so only the
    /// per-peer limit applies; otherwise the reply also counts against
    /// `global` replies per second to unmapped peers. A refusal records
    /// nothing.
    pub fn admit(&mut self, peer: &P, now: Instant, global: usize, mapped: bool) -> Result<(), ViewCertRefusal> {
        self.evict_stale(now);
        if self.last.contains_key(peer) {
            return Err(ViewCertRefusal::PeerLimit);
        }
        // Every entry left is a reply of the last second.
        if !mapped && self.unmapped >= global {
            return Err(ViewCertRefusal::GlobalLimit);
        }
        if self.last.len() >= self.capacity {
            return Err(ViewCertRefusal::Full);
        }
        self.last.insert(peer.clone(), now);
        self.order.push_back((peer.clone(), now, mapped));
        self.unmapped += usize::from(!mapped);
        Ok(())
    }

    /// Evicts every entry an interval old or more: only those, and they
    /// limit nothing.
    fn evict_stale(&mut self, now: Instant) {
        while let Some((_, at, _)) = self.order.front() {
            if now.saturating_duration_since(*at) < VIEW_CERT_REPLY_INTERVAL {
                break;
            }
            if let Some((peer, at, mapped)) = self.order.pop_front()
                && self.last.get(&peer) == Some(&at)
            {
                self.last.remove(&peer);
                self.unmapped -= usize::from(!mapped);
            }
        }
    }

    /// Peers tracked now (at most the capacity).
    pub fn tracked(&self) -> usize {
        self.last.len()
    }

    /// The map's capacity.
    pub const fn capacity(&self) -> usize {
        self.capacity
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn the_global_limit_is_2_n_minus_1_plus_8() {
        assert_eq!(view_cert_global_limit(4), 14);
        assert_eq!(view_cert_global_limit(7), 20);
        assert_eq!(view_cert_global_limit(0), 8);
        assert_eq!(view_cert_global_limit(1_000_000), view_cert_global_limit(MAX_TRACKED_PEERS));
        assert_eq!(VIEW_CERT_LIMITER_CAPACITY, 2 * 4095 + 8 + 4096);
    }

    #[test]
    fn one_reply_per_peer_per_second() {
        let mut limit = ViewCertReplyLimit::default();
        let t0 = Instant::now();
        assert_eq!(limit.admit(&1u32, t0, 14, false), Ok(()));
        assert_eq!(limit.admit(&1, t0 + ms(999), 14, false), Err(ViewCertRefusal::PeerLimit));
        assert_eq!(limit.admit(&2, t0 + ms(999), 14, false), Ok(()), "another peer is not refused by the first");
        assert_eq!(limit.admit(&1, t0 + ms(1_000), 14, false), Ok(()));
    }

    /// Test 2: more than G distinct peers asking within one second get at
    /// most G replies; the next second serves again.
    #[test]
    fn more_than_g_distinct_peers_in_a_second_get_at_most_g_replies() {
        let g = view_cert_global_limit(4);
        let mut limit = ViewCertReplyLimit::default();
        let t0 = Instant::now();
        let served = (0..100u32).filter(|peer| limit.admit(peer, t0 + ms(u64::from(*peer) * 5), g, false).is_ok()).count();
        assert_eq!(served, g);
        assert_eq!(limit.admit(&1_000, t0 + ms(999), g, false), Err(ViewCertRefusal::GlobalLimit));
        assert_eq!(limit.admit(&1_000, t0 + ms(1_000), g, false), Ok(()), "the first reply left the window");
    }

    /// Test 3: many distinct peers never grow the map beyond its capacity,
    /// and a full map evicts only stale entries.
    #[test]
    fn the_map_is_bounded_and_a_full_map_evicts_only_stale_entries() {
        let mut limit = ViewCertReplyLimit::with_capacity(20);
        let t0 = Instant::now();
        // A flood of distinct peers, far over the global limit, over 5 s.
        for i in 0..50_000u64 {
            let _ = limit.admit(&i, t0 + Duration::from_micros(i * 100), 1_000, false);
            assert!(limit.tracked() <= limit.capacity(), "the bound holds");
        }
        let mut limit = ViewCertReplyLimit::with_capacity(4);
        // Full: two entries at t0, two at t0 + 600 ms.
        for (peer, at) in [(1u32, 0), (2, 0), (3, 600), (4, 600)] {
            assert_eq!(limit.admit(&peer, t0 + ms(at), 4, false), Ok(()));
        }
        assert_eq!(limit.tracked(), 4);
        // Full of fresh entries: nothing is evicted, the newcomer refused.
        assert_eq!(limit.admit(&5, t0 + ms(900), 4, false), Err(ViewCertRefusal::GlobalLimit));
        assert_eq!(limit.admit(&5, t0 + ms(900), 4, true), Err(ViewCertRefusal::Full), "full: not even a member");
        assert_eq!(limit.tracked(), 4, "a refusal records nothing");
        // At t0 + 1 s the two stale entries go, and only they.
        assert_eq!(limit.admit(&5, t0 + ms(1_000), 4, false), Ok(()));
        assert_eq!(limit.tracked(), 3);
        assert_eq!(limit.admit(&3, t0 + ms(1_000), 4, false), Err(ViewCertRefusal::PeerLimit), "fresh: kept");
        assert_eq!(limit.admit(&4, t0 + ms(1_001), 4, false), Err(ViewCertRefusal::PeerLimit), "fresh: kept");
        assert_eq!(limit.admit(&1, t0 + ms(1_002), 4, false), Ok(()), "stale: evicted");
    }

    /// Draft 6, test 1: with G strangers saturating G, a mapped member is
    /// still served, once a second; strangers alone still get at most G.
    #[test]
    fn a_mapped_member_is_served_while_strangers_saturate_g() {
        let g = view_cert_global_limit(4);
        let mut limit = ViewCertReplyLimit::default();
        let t0 = Instant::now();
        for second in 0..3u64 {
            let now = t0 + Duration::from_secs(second);
            let served = (0..100u64).filter(|i| limit.admit(&(1_000 * (second + 1) + i), now, g, false).is_ok()).count();
            assert_eq!(served, g, "second {second}: strangers get G");
            for member in 0..3u64 {
                assert_eq!(limit.admit(&member, now + ms(1), g, true), Ok(()), "second {second}: member {member}");
                assert_eq!(limit.admit(&member, now + ms(2), g, true), Err(ViewCertRefusal::PeerLimit));
            }
            assert_eq!(limit.admit(&99_999, now + ms(3), g, false), Err(ViewCertRefusal::GlobalLimit));
        }
    }

    /// Draft 6, test 3: a peer answered while unmapped counts against G for
    /// that second, even if it is mapped by the next request.
    #[test]
    fn a_reply_to_a_peer_unmapped_at_the_time_counts_against_g() {
        let mut limit = ViewCertReplyLimit::default();
        let t0 = Instant::now();
        // G = 3: the future member and two strangers fill it.
        assert_eq!(limit.admit(&7u32, t0, 3, false), Ok(()));
        assert_eq!(limit.admit(&1, t0, 3, false), Ok(()));
        assert_eq!(limit.admit(&2, t0, 3, false), Ok(()));
        assert_eq!(limit.admit(&3, t0 + ms(10), 3, false), Err(ViewCertRefusal::GlobalLimit));
        // 7 is mapped now: its own limit holds, its earlier reply still counts.
        assert_eq!(limit.admit(&7, t0 + ms(20), 3, true), Err(ViewCertRefusal::PeerLimit));
        assert_eq!(limit.admit(&3, t0 + ms(30), 3, false), Err(ViewCertRefusal::GlobalLimit));
        // Next second, mapped, it no longer counts.
        assert_eq!(limit.admit(&7, t0 + ms(1_000), 3, true), Ok(()));
        for stranger in [4, 5, 6] {
            assert_eq!(limit.admit(&stranger, t0 + ms(1_001), 3, false), Ok(()));
        }
    }
}
