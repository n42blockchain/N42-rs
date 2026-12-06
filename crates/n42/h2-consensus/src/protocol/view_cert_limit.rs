// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `/rpc/view_cert/1` serve load (`docs/spec/VIEW_CERT_V1.md` R2, draft 5):
//! the server answers any connected peer, within two limits.
//!
//! - **Per peer**: at most one reply per transport (libp2p) peer id per
//!   second.
//! - **Global**: at most `G = 2 * (n - 1) + 8` replies per second in total,
//!   `n` the validator count of the set of the server's current view
//!   ([`view_cert_global_limit`]: 14 at n = 4, 20 at n = 7).
//!
//! One map holds the time of each peer's last reply. Only an allowed reply
//! is recorded, and an entry older than the interval limits nothing, so it
//! is evicted before every decision. A peer gets at most one reply per
//! interval, so the entries left are exactly the replies of the last
//! interval: their count is the global count, and the map never holds more
//! than `G` of them. Its capacity is at least `G` for every set the codec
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

/// The limiter map's capacity: the global limit of the largest set, so at
/// least `G` for every set.
pub const VIEW_CERT_LIMITER_CAPACITY: usize = view_cert_global_limit(MAX_TRACKED_PEERS);

/// Why a request got no reply from the limiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewCertRefusal {
    /// This peer was answered within the last second.
    PeerLimit,
    /// `G` replies already went out within the last second.
    GlobalLimit,
}

/// The R2 limiter. `P` is the peer identity the transport authenticates.
#[derive(Debug)]
pub struct ViewCertReplyLimit<P> {
    capacity: usize,
    /// Each tracked peer's last reply.
    last: HashMap<P, Instant>,
    /// The same entries in reply order (oldest first).
    order: VecDeque<(P, Instant)>,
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
        Self { capacity: capacity.max(1), last: HashMap::new(), order: VecDeque::new() }
    }

    /// Whether `peer` may be answered at `now` under a global limit of
    /// `global` replies per second; records the reply when it may. A
    /// refusal records nothing.
    pub fn admit(&mut self, peer: &P, now: Instant, global: usize) -> Result<(), ViewCertRefusal> {
        self.evict_stale(now);
        if self.last.contains_key(peer) {
            return Err(ViewCertRefusal::PeerLimit);
        }
        // Every entry left is a reply of the last second.
        if self.last.len() >= global.min(self.capacity) {
            return Err(ViewCertRefusal::GlobalLimit);
        }
        self.last.insert(peer.clone(), now);
        self.order.push_back((peer.clone(), now));
        Ok(())
    }

    /// Evicts every entry an interval old or more: only those, and they
    /// limit nothing.
    fn evict_stale(&mut self, now: Instant) {
        while let Some((_, at)) = self.order.front() {
            if now.saturating_duration_since(*at) < VIEW_CERT_REPLY_INTERVAL {
                break;
            }
            if let Some((peer, at)) = self.order.pop_front()
                && self.last.get(&peer) == Some(&at)
            {
                self.last.remove(&peer);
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
        assert_eq!(VIEW_CERT_LIMITER_CAPACITY, 2 * 4095 + 8);
    }

    #[test]
    fn one_reply_per_peer_per_second() {
        let mut limit = ViewCertReplyLimit::default();
        let t0 = Instant::now();
        assert_eq!(limit.admit(&1u32, t0, 14), Ok(()));
        assert_eq!(limit.admit(&1, t0 + ms(999), 14), Err(ViewCertRefusal::PeerLimit));
        assert_eq!(limit.admit(&2, t0 + ms(999), 14), Ok(()), "another peer is not refused by the first");
        assert_eq!(limit.admit(&1, t0 + ms(1_000), 14), Ok(()));
    }

    /// Test 2: more than G distinct peers asking within one second get at
    /// most G replies; the next second serves again.
    #[test]
    fn more_than_g_distinct_peers_in_a_second_get_at_most_g_replies() {
        let g = view_cert_global_limit(4);
        let mut limit = ViewCertReplyLimit::default();
        let t0 = Instant::now();
        let served = (0..100u32).filter(|peer| limit.admit(peer, t0 + ms(u64::from(*peer) * 5), g).is_ok()).count();
        assert_eq!(served, g);
        assert_eq!(limit.admit(&1_000, t0 + ms(999), g), Err(ViewCertRefusal::GlobalLimit));
        assert_eq!(limit.admit(&1_000, t0 + ms(1_000), g), Ok(()), "the first reply left the window");
    }

    /// Test 3: many distinct peers never grow the map beyond its capacity,
    /// and a full map evicts only stale entries.
    #[test]
    fn the_map_is_bounded_and_a_full_map_evicts_only_stale_entries() {
        let mut limit = ViewCertReplyLimit::with_capacity(20);
        let t0 = Instant::now();
        // A flood of distinct peers, far over the global limit, over 5 s.
        for i in 0..50_000u64 {
            let _ = limit.admit(&i, t0 + Duration::from_micros(i * 100), 1_000);
            assert!(limit.tracked() <= limit.capacity(), "the bound holds");
        }
        let mut limit = ViewCertReplyLimit::with_capacity(4);
        // Full: two entries at t0, two at t0 + 600 ms.
        for (peer, at) in [(1u32, 0), (2, 0), (3, 600), (4, 600)] {
            assert_eq!(limit.admit(&peer, t0 + ms(at), 4), Ok(()));
        }
        assert_eq!(limit.tracked(), 4);
        // Full of fresh entries: nothing is evicted, the newcomer refused.
        assert_eq!(limit.admit(&5, t0 + ms(900), 4), Err(ViewCertRefusal::GlobalLimit));
        assert_eq!(limit.tracked(), 4, "a refusal records nothing");
        // At t0 + 1 s the two stale entries go, and only they.
        assert_eq!(limit.admit(&5, t0 + ms(1_000), 4), Ok(()));
        assert_eq!(limit.tracked(), 3);
        assert_eq!(limit.admit(&3, t0 + ms(1_000), 4), Err(ViewCertRefusal::PeerLimit), "fresh: kept");
        assert_eq!(limit.admit(&4, t0 + ms(1_001), 4), Err(ViewCertRefusal::PeerLimit), "fresh: kept");
        assert_eq!(limit.admit(&1, t0 + ms(1_002), 4), Ok(()), "stale: evicted");
    }
}
