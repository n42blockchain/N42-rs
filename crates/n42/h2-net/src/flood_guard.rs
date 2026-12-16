// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The transport's half of the consensus-gossip flood fix (open issue "One
//! unauthenticated peer can halt the chain while it floods"; design note
//! `perf/rs/DESIGN-GOSSIP-FLOOD-FIX.md`, phase 1, adopted for all three
//! clients).
//!
//! Phase 1 is *verify before forward*: a consensus message is forwarded when
//! its signature verifies, whoever relayed it (the node's
//! `gossip_verify`). Nothing here refuses gossip for who delivered it. This
//! module keeps only what the transport needs around that:
//!
//! * **Configured members**: the peer ids of the static `--peer` list plus the
//!   ids the validator set names -- never by IP, never by what a peer relays.
//!   Membership decides only who may be *cut*: a non-member over its failure
//!   budget is disconnected, GossipSub-blacklisted and blocked for
//!   [`NON_MEMBER_BAN`]; a member never is. With no configured member nothing
//!   is cut (no peer could be told apart from a member).
//! * **Inbound connection bounds**: fresh peer ids cost nothing, addresses do.
//!   At most [`MAX_NON_MEMBER_INBOUND`] non-member inbound peers at once, and
//!   at most [`MAX_NEW_NON_MEMBER_PER_IP`] new non-member inbound connections
//!   per source IP per [`NEW_CONNECTION_WINDOW`]. Members are exempt by peer
//!   id, so the n7 fleet (every peer on 127.0.0.1) is never throttled.
//! * **The refusal log**: refused messages counted per peer and reason, at
//!   most one line per peer per interval.
//!
//! Every verdict is Ignore, never Reject. Nothing on the wire changes; the
//! constants are code, not knobs.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use libp2p::PeerId;

/// How long a cut non-member stays blacklisted and blocked.
pub const NON_MEMBER_BAN: Duration = Duration::from_secs(600);

/// Non-member peers that may hold an inbound connection at once. The n7
/// launcher's fleet has seven members (exempt) and one gov5 follower: four
/// leaves room for the follower, an observer and a reconnect overlap.
pub const MAX_NON_MEMBER_INBOUND: usize = 4;

/// New non-member inbound connections one source IP may open per
/// [`NEW_CONNECTION_WINDOW`]: enough for a follower to reconnect after a
/// restart, too few to cycle fresh peer ids.
pub const MAX_NEW_NON_MEMBER_PER_IP: usize = 2;

/// The window [`MAX_NEW_NON_MEMBER_PER_IP`] counts in.
pub const NEW_CONNECTION_WINDOW: Duration = Duration::from_secs(10);

/// Why an inbound consensus message was not accepted, for the per-peer
/// refusal log ([`RefusalLog`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Its signature did not verify, or its signer is not in the set.
    Invalid = 0,
    /// Dropped for capacity before it was checked (pending caps).
    Capacity = 1,
    /// Still not checkable at its hold deadline (not forwarded).
    Expired = 2,
    /// Judged Ignore by the stateless checks (stale, unknown topic).
    Ignored = 3,
    /// Judged Reject by the stateless checks (undecodable, out of range).
    Rejected = 4,
}

/// How many [`Refusal`] kinds there are.
pub const REFUSAL_KINDS: usize = 5;

/// Refused inbound messages per peer, logged at most once per peer per
/// [`n42_h2_primitives::log_gate::LOG_GATE_INTERVAL`] with the counts per
/// reason since its last line -- never one line per message.
#[derive(Debug, Default)]
pub struct RefusalLog {
    peers: HashMap<PeerId, (Option<Instant>, [u64; REFUSAL_KINDS])>,
    totals: [u64; REFUSAL_KINDS],
}

impl RefusalLog {
    /// Counts one refusal of `reason` from `peer` at `now`; `Some(counts)`
    /// (per reason, since the peer's last line, this one included) when a
    /// line for the peer is due.
    pub fn note(&mut self, peer: PeerId, reason: Refusal, now: Instant) -> Option<[u64; REFUSAL_KINDS]> {
        self.totals[reason as usize] += 1;
        let (last, counts) = self.peers.entry(peer).or_insert((None, [0; REFUSAL_KINDS]));
        counts[reason as usize] += 1;
        let due = last.is_none_or(|at| {
            now.saturating_duration_since(at) >= n42_h2_primitives::log_gate::LOG_GATE_INTERVAL
        });
        if !due {
            return None;
        }
        *last = Some(now);
        Some(std::mem::take(counts))
    }

    /// Forgets `peer` (its last connection closed).
    pub fn forget(&mut self, peer: &PeerId) {
        self.peers.remove(peer);
    }

    /// Refusals per reason since start.
    pub const fn totals(&self) -> [u64; REFUSAL_KINDS] {
        self.totals
    }
}

/// The guard's counters since start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FloodGuardStats {
    /// Non-members cut (disconnected, blacklisted, blocked).
    pub cut: u64,
    /// Non-member inbound connections closed for the concurrent cap.
    pub inbound_over_cap: u64,
    /// Non-member inbound connections closed for the per-IP rate.
    pub inbound_over_rate: u64,
}

/// Why an inbound connection was closed at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundRefusal {
    /// [`MAX_NON_MEMBER_INBOUND`] non-members are connected already.
    OverCap,
    /// Its IP opened [`MAX_NEW_NON_MEMBER_PER_IP`] in the window already.
    OverRate,
}

/// See the module docs.
#[derive(Debug, Default)]
pub struct FloodGuard {
    /// Members by configuration: static `--peer` ids and validator-set ids.
    configured: HashSet<PeerId>,
    banned: HashMap<PeerId, Instant>,
    /// Non-members holding an admitted inbound connection, with its count.
    inbound_non_members: HashMap<PeerId, usize>,
    /// New non-member inbound connections per source IP, by time.
    new_by_ip: HashMap<IpAddr, VecDeque<Instant>>,
    stats: FloodGuardStats,
}

impl FloodGuard {
    /// A guard whose configured members are `configured`.
    pub fn new(configured: impl IntoIterator<Item = PeerId>) -> Self {
        Self { configured: configured.into_iter().collect(), ..Self::default() }
    }

    /// Whether any member is configured: only then can a non-member be told
    /// apart, so only then is anyone cut or any inbound connection bounded.
    pub fn membership_configured(&self) -> bool {
        !self.configured.is_empty()
    }

    /// Adds configured members; a ban on any of them is lifted (the caller
    /// unblocks them).
    pub fn add_configured(&mut self, peers: impl IntoIterator<Item = PeerId>) {
        for peer in peers {
            self.banned.remove(&peer);
            self.inbound_non_members.remove(&peer);
            self.configured.insert(peer);
        }
    }

    /// Whether `peer` is a configured member.
    pub fn is_member(&self, peer: &PeerId) -> bool {
        self.configured.contains(peer)
    }

    /// The configured members.
    pub fn members(&self) -> impl Iterator<Item = &PeerId> {
        self.configured.iter()
    }

    /// The counters.
    pub const fn stats(&self) -> FloodGuardStats {
        self.stats
    }

    /// Records that `peer` is cut at `now`. Members are never cut, nor is
    /// anyone while no member is configured; returns whether the cut took.
    pub fn ban(&mut self, peer: PeerId, now: Instant) -> bool {
        if self.is_member(&peer) || !self.membership_configured() {
            return false;
        }
        let fresh = self.banned.insert(peer, now + NON_MEMBER_BAN).is_none();
        if fresh {
            self.stats.cut += 1;
        }
        fresh
    }

    /// Whether `peer` is cut at `now`.
    pub fn is_banned(&self, peer: &PeerId, now: Instant) -> bool {
        self.banned.get(peer).is_some_and(|until| now < *until)
    }

    /// The bans that expired at `now`, removed; the caller lifts them.
    pub fn expired_bans(&mut self, now: Instant) -> Vec<PeerId> {
        let expired: Vec<PeerId> = self.banned.iter().filter(|(_, until)| now >= **until).map(|(p, _)| *p).collect();
        for peer in &expired {
            self.banned.remove(peer);
        }
        expired
    }

    /// An inbound connection from `peer` at `ip` was established at `now`:
    /// `Err` when it must be closed at once. Members (and everyone while no
    /// member is configured) are always admitted.
    pub fn admit_inbound(&mut self, peer: PeerId, ip: Option<IpAddr>, now: Instant) -> Result<(), InboundRefusal> {
        if !self.membership_configured() || self.is_member(&peer) {
            return Ok(());
        }
        if let Some(count) = self.inbound_non_members.get_mut(&peer) {
            // Another connection of a peer already admitted.
            *count += 1;
            return Ok(());
        }
        if self.inbound_non_members.len() >= MAX_NON_MEMBER_INBOUND {
            self.stats.inbound_over_cap += 1;
            return Err(InboundRefusal::OverCap);
        }
        if let Some(ip) = ip {
            let opened = self.new_by_ip.entry(ip).or_default();
            while opened.front().is_some_and(|at| now.saturating_duration_since(*at) >= NEW_CONNECTION_WINDOW) {
                opened.pop_front();
            }
            if opened.len() >= MAX_NEW_NON_MEMBER_PER_IP {
                self.stats.inbound_over_rate += 1;
                return Err(InboundRefusal::OverRate);
            }
            opened.push_back(now);
        }
        self.inbound_non_members.insert(peer, 1);
        Ok(())
    }

    /// An admitted inbound connection of `peer` closed.
    pub fn inbound_closed(&mut self, peer: &PeerId) {
        if let Some(count) = self.inbound_non_members.get_mut(peer) {
            *count -= 1;
            if *count == 0 {
                self.inbound_non_members.remove(peer);
            }
        }
    }

    /// Drops per-IP history older than the window (housekeeping).
    pub fn prune(&mut self, now: Instant) {
        self.new_by_ip.retain(|_, opened| {
            opened.back().is_some_and(|at| now.saturating_duration_since(*at) < NEW_CONNECTION_WINDOW)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> PeerId {
        PeerId::random()
    }

    const LOCAL: Option<IpAddr> = Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));

    fn ip(s: &str) -> Option<IpAddr> {
        s.parse().ok()
    }

    #[test]
    fn only_configured_non_members_are_cut_and_members_never() {
        let member = peer();
        let flooder = peer();
        let now = Instant::now();
        let mut open = FloodGuard::new([]);
        assert!(!open.ban(flooder, now), "nothing is cut without a configured member");
        let mut guard = FloodGuard::new([member]);
        assert!(!guard.ban(member, now));
        assert!(guard.ban(flooder, now));
        assert!(!guard.ban(flooder, now), "one cut, counted once");
        assert_eq!(guard.stats().cut, 1);
        assert!(guard.is_banned(&flooder, now + NON_MEMBER_BAN - Duration::from_secs(1)));
        assert!(guard.expired_bans(now + Duration::from_secs(1)).is_empty());
        assert_eq!(guard.expired_bans(now + NON_MEMBER_BAN), vec![flooder]);
        assert!(!guard.is_banned(&flooder, now + NON_MEMBER_BAN));
    }

    #[test]
    fn a_member_gained_after_a_ban_is_unbanned() {
        let flooder = peer();
        let mut guard = FloodGuard::new([peer()]);
        let now = Instant::now();
        assert!(guard.ban(flooder, now));
        guard.add_configured([flooder]);
        assert!(!guard.is_banned(&flooder, now));
    }

    #[test]
    fn non_member_inbound_is_capped_and_rate_limited_per_ip_and_members_are_exempt() {
        let now = Instant::now();
        let members: Vec<PeerId> = (0..7).map(|_| peer()).collect();
        let mut guard = FloodGuard::new(members.iter().copied());
        // The n7 fleet: every member on 127.0.0.1, any number of times.
        for _ in 0..3 {
            for member in &members {
                assert_eq!(guard.admit_inbound(*member, LOCAL, now), Ok(()));
            }
        }
        // Two new non-members per IP per window.
        assert_eq!(guard.admit_inbound(peer(), LOCAL, now), Ok(()));
        assert_eq!(guard.admit_inbound(peer(), LOCAL, now), Ok(()));
        assert_eq!(guard.admit_inbound(peer(), LOCAL, now), Err(InboundRefusal::OverRate));
        // A fresh window, and the concurrent cap after it.
        let later = now + NEW_CONNECTION_WINDOW;
        let third = peer();
        assert_eq!(guard.admit_inbound(third, LOCAL, later), Ok(()));
        assert_eq!(guard.admit_inbound(peer(), ip("10.0.0.1"), later), Ok(()));
        assert_eq!(guard.admit_inbound(peer(), ip("10.0.0.2"), later), Err(InboundRefusal::OverCap));
        // A second connection of an admitted peer is not a new one.
        assert_eq!(guard.admit_inbound(third, LOCAL, later), Ok(()));
        guard.inbound_closed(&third);
        guard.inbound_closed(&third);
        assert_eq!(guard.admit_inbound(peer(), ip("10.0.0.2"), later), Ok(()));
        // Members still pass with the cap full.
        assert_eq!(guard.admit_inbound(members[0], LOCAL, later), Ok(()));
        assert_eq!(guard.stats().inbound_over_cap, 1);
        assert_eq!(guard.stats().inbound_over_rate, 1);
    }

    #[test]
    fn without_a_configured_member_every_inbound_is_admitted() {
        let mut guard = FloodGuard::new([]);
        let now = Instant::now();
        for _ in 0..20 {
            assert_eq!(guard.admit_inbound(peer(), LOCAL, now), Ok(()));
        }
    }

    #[test]
    fn ten_thousand_refusals_from_one_peer_make_one_line_per_interval() {
        let mut log = RefusalLog::default();
        let (flooder, other) = (peer(), peer());
        let t0 = Instant::now();
        let mut lines = 0;
        for i in 0..10_000u64 {
            let reason = if i % 2 == 0 { Refusal::Invalid } else { Refusal::Capacity };
            if log.note(flooder, reason, t0 + Duration::from_micros(i * 200)).is_some() {
                lines += 1;
            }
        }
        assert_eq!(lines, 1, "10,000 refusals in 2 s: one line");
        // Another peer has its own line.
        assert_eq!(log.note(other, Refusal::Rejected, t0), Some([0, 0, 0, 0, 1]));
        // The next interval's line carries what was held back, per reason.
        let next = log.note(flooder, Refusal::Ignored, t0 + Duration::from_secs(10)).expect("due");
        assert_eq!(next, [4_999, 5_000, 0, 1, 0]);
        assert_eq!(log.totals(), [5_000, 5_000, 0, 1, 1]);
    }
}
