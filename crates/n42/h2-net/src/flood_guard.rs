// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The consensus-gossip flood guard (open issue "One unauthenticated peer can
//! halt the chain while it floods"; design note
//! `perf/rs/DESIGN-GOSSIP-FLOOD-FIX.md`, items 4, 2 and 3).
//!
//! Three local checks on what arrives on the two consensus topics (gov5's
//! native `hotstuff_consensus` topic and the v4 envelope topic), in this order,
//! all before a message is decoded:
//!
//! 1. **Members only.** When this node has a configured member set (the static
//!    `--peer` list's peer ids, plus any peer ids the validator set names), a
//!    consensus message whose *propagation source* (the peer that delivered it,
//!    not its anonymous author) is not a member is Ignored: one set lookup, no
//!    decode, no engine hand-off, never forwarded. Phase 1 (cross-client
//!    ruling 2026-12-16): a peer is a member only by its peer id in that
//!    configuration (never by IP, never by a hello, never by what it relays);
//!    admission by a signed hello is phase 2, under a cross-client spec.
//!    Non-members still *receive* consensus gossip: only what they deliver is
//!    refused. With no configured member the gate is off (an open devnet).
//! 2. **Per-peer token bucket.** Every peer's consensus messages draw from its
//!    own bucket ([`bucket_rate_per_sec`], burst [`BUCKET_BURST_SECS`] seconds
//!    of it, both scaled by the validator count so an honest member never comes
//!    near it). Over it, a message is Ignored before decode. A non-member that
//!    stays over it for [`NON_MEMBER_OVER_BUDGET_GRACE`] is disconnected and
//!    blocked for [`NON_MEMBER_BAN`]; a member is never disconnected for its
//!    rate (a gov5 or n42-26 member still relays what it cannot verify).
//! 3. **Forward budget.** At most [`forward_budget_per_window`] consensus
//!    messages are reported Accept (and so forwarded by GossipSub) per
//!    [`FORWARD_WINDOW`] (one heartbeat). Over it, a message that passed every
//!    check is still handed to the engine but reported Ignore: relayed traffic
//!    is what gives way, so this node's own publishes keep GossipSub's shared
//!    per-peer send queue (libp2p-gossipsub 0.50.1 `queue.rs`: publish and
//!    forward share one bounded non-priority queue). Own publishes never pass
//!    through here.
//!
//! Every verdict here is Ignore, never Reject: no peer-score effect on gov5,
//! whose P4 counts Rejects only. Nothing on the wire changes (topics, message
//! ids, encodings, GossipSub parameters); the constants are code, not knobs.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use libp2p::PeerId;

/// The bucket's rate floor, in consensus messages a second per peer.
pub const BUCKET_RATE_FLOOR: u32 = 64;

/// The bucket's rate per validator, in consensus messages a second per peer.
/// A view carries one proposal and at most three messages per validator
/// (vote, commit vote, timeout); a peer delivers first copies of a share of
/// them. Sixteen per validator a second is several views a second of the
/// whole committee's traffic from one peer.
pub const BUCKET_RATE_PER_VALIDATOR: u32 = 16;

/// The bucket's depth, in seconds of its rate: room for a reconnect's or an
/// IWANT's burst of cached messages (GossipSub keeps 6 heartbeats, 4.2 s).
pub const BUCKET_BURST_SECS: u32 = 4;

/// How long a non-member may stay over its bucket before it is disconnected.
pub const NON_MEMBER_OVER_BUDGET_GRACE: Duration = Duration::from_secs(1);

/// Refusals further apart than this start a new streak over the bucket.
pub const OVER_BUDGET_STREAK_GAP: Duration = Duration::from_millis(250);

/// How long a disconnected flooding non-member stays blocked.
pub const NON_MEMBER_BAN: Duration = Duration::from_secs(600);

/// The window the forward budget counts in: one GossipSub heartbeat.
pub const FORWARD_WINDOW: Duration = crate::config::GOSSIP_SUB_HEARTBEAT;

/// The forward budget's floor, in consensus messages a second.
pub const FORWARD_BUDGET_FLOOR_PER_SEC: u32 = 300;

/// The forward budget per validator, in consensus messages a second.
pub const FORWARD_BUDGET_PER_VALIDATOR_PER_SEC: u32 = 48;

/// How often the guard's counters are logged while anything was refused.
pub const SUMMARY_INTERVAL: Duration = Duration::from_secs(10);

/// A peer's bucket rate for a committee of `validators`.
pub fn bucket_rate_per_sec(validators: usize) -> u32 {
    let scaled = u32::try_from(validators).unwrap_or(u32::MAX).saturating_mul(BUCKET_RATE_PER_VALIDATOR);
    scaled.max(BUCKET_RATE_FLOOR)
}

/// Consensus messages reported Accept per [`FORWARD_WINDOW`] for a committee
/// of `validators`.
pub fn forward_budget_per_window(validators: usize) -> u32 {
    let per_sec = u32::try_from(validators)
        .unwrap_or(u32::MAX)
        .saturating_mul(FORWARD_BUDGET_PER_VALIDATOR_PER_SEC)
        .max(FORWARD_BUDGET_FLOOR_PER_SEC);
    let per_window = u64::from(per_sec) * FORWARD_WINDOW.as_millis() as u64 / 1000;
    u32::try_from(per_window).unwrap_or(u32::MAX).max(1)
}

/// What the guard says about one inbound consensus message, before decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inbound {
    /// Decode and judge it as before.
    Pass,
    /// Ignore it: its propagation source is not a member.
    NotMember,
    /// Ignore it: its propagation source is over its bucket.
    OverBudget,
    /// Ignore it, and disconnect and block the source: a non-member that
    /// stayed over its bucket for the grace period.
    Disconnect,
}

/// Why an inbound consensus message was not accepted, for the per-peer
/// refusal log ([`RefusalLog`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The gate: not a member.
    NotMember = 0,
    /// Over the peer's bucket.
    OverBudget = 1,
    /// Judged Ignore after decode (stale, unknown topic, forward budget).
    Ignored = 2,
    /// Judged Reject after decode (undecodable, out of range).
    Rejected = 3,
}

/// How many [`Refusal`] kinds there are.
pub const REFUSAL_KINDS: usize = 4;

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
    /// Consensus messages Ignored because their source is not a member.
    pub non_member_ignored: u64,
    /// Consensus messages Ignored because their source was over its bucket.
    pub over_budget_ignored: u64,
    /// Non-members disconnected and blocked.
    pub disconnected: u64,
    /// Consensus messages reported Accept (forwarded).
    pub forwarded: u64,
    /// Consensus messages handed to the engine but reported Ignore because the
    /// forward budget was spent.
    pub forward_budget_ignored: u64,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: Instant,
    /// When this peer's current streak over its bucket began, and its last
    /// refusal.
    over_since: Option<(Instant, Instant)>,
}

/// The guard's state; see the module docs.
#[derive(Debug)]
pub struct FloodGuard {
    /// Members by configuration: static `--peer` ids and validator-set ids.
    configured: HashSet<PeerId>,
    validators: usize,
    buckets: HashMap<PeerId, Bucket>,
    banned: HashMap<PeerId, Instant>,
    window_start: Option<Instant>,
    window_forwarded: u32,
    stats: FloodGuardStats,
    logged: FloodGuardStats,
    logged_at: Option<Instant>,
}

impl FloodGuard {
    /// A guard whose configured members are `configured`.
    pub fn new(configured: impl IntoIterator<Item = PeerId>) -> Self {
        Self {
            configured: configured.into_iter().collect(),
            validators: 0,
            buckets: HashMap::new(),
            banned: HashMap::new(),
            window_start: None,
            window_forwarded: 0,
            stats: FloodGuardStats::default(),
            logged: FloodGuardStats::default(),
            logged_at: None,
        }
    }

    /// Whether the members-only gate is on: there is a configured member.
    pub fn gate_active(&self) -> bool {
        !self.configured.is_empty()
    }

    /// Adds configured members (peer ids the validator set names).
    pub fn add_configured(&mut self, peers: impl IntoIterator<Item = PeerId>) {
        for peer in peers {
            self.configured.insert(peer);
            self.unban(&peer);
        }
    }

    /// Whether `peer` is a member.
    pub fn is_member(&self, peer: &PeerId) -> bool {
        self.configured.contains(peer)
    }

    /// The committee size the bucket and the forward budget scale with.
    pub const fn set_validators(&mut self, validators: usize) {
        self.validators = validators;
    }

    /// The committee size in use.
    pub const fn validators(&self) -> usize {
        self.validators
    }

    /// The counters since start.
    pub const fn stats(&self) -> FloodGuardStats {
        self.stats
    }

    /// Judges one inbound consensus message from `source` at `now`, before
    /// it is decoded. Charges `source`'s bucket.
    pub fn inbound(&mut self, source: &PeerId, now: Instant) -> Inbound {
        let member = self.is_member(source);
        let rate = f64::from(bucket_rate_per_sec(self.validators));
        let burst = rate * f64::from(BUCKET_BURST_SECS);
        let bucket = self.buckets.entry(*source).or_insert(Bucket { tokens: burst, at: now, over_since: None });
        let elapsed = now.saturating_duration_since(bucket.at).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
        bucket.at = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
        } else {
            // A streak over the bucket is a run of refusals less than
            // [`OVER_BUDGET_STREAK_GAP`] apart: a flooder gets a token back
            // every 1/rate s and must not restart its grace with each one.
            let since = match bucket.over_since {
                Some((since, last)) if now.saturating_duration_since(last) < OVER_BUDGET_STREAK_GAP => since,
                _ => now,
            };
            bucket.over_since = Some((since, now));
            self.stats.over_budget_ignored += 1;
            if !member && now.saturating_duration_since(since) >= NON_MEMBER_OVER_BUDGET_GRACE {
                return Inbound::Disconnect;
            }
            return Inbound::OverBudget;
        }
        if self.gate_active() && !member {
            self.stats.non_member_ignored += 1;
            return Inbound::NotMember;
        }
        Inbound::Pass
    }

    /// Whether a consensus message from `source` judged Accept may be
    /// reported Accept (and so forwarded) at `now`, charging the forward
    /// budget if so. False: hand it to the engine, report Ignore. A source in
    /// a streak over its bucket (a refusal less than
    /// [`OVER_BUDGET_STREAK_GAP`] ago) has nothing forwarded: what a flooding
    /// member relays goes no further than this node's engine.
    pub fn forward(&mut self, source: &PeerId, now: Instant) -> bool {
        let flooding = self
            .buckets
            .get(source)
            .and_then(|b| b.over_since)
            .is_some_and(|(_, last)| now.saturating_duration_since(last) < OVER_BUDGET_STREAK_GAP);
        if flooding {
            self.stats.forward_budget_ignored += 1;
            return false;
        }
        let start = *self.window_start.get_or_insert(now);
        if now.saturating_duration_since(start) >= FORWARD_WINDOW {
            self.window_start = Some(now);
            self.window_forwarded = 0;
        }
        if self.window_forwarded >= forward_budget_per_window(self.validators) {
            self.stats.forward_budget_ignored += 1;
            return false;
        }
        self.window_forwarded += 1;
        self.stats.forwarded += 1;
        true
    }

    /// Records that `peer` was disconnected and blocked at `now`. Members are
    /// never banned; returns whether the ban took.
    pub fn ban(&mut self, peer: PeerId, now: Instant) -> bool {
        if self.is_member(&peer) {
            return false;
        }
        self.buckets.remove(&peer);
        self.stats.disconnected += 1;
        self.banned.insert(peer, now + NON_MEMBER_BAN);
        true
    }

    /// Whether `peer` is blocked at `now`.
    pub fn is_banned(&self, peer: &PeerId, now: Instant) -> bool {
        self.banned.get(peer).is_some_and(|until| now < *until)
    }

    fn unban(&mut self, peer: &PeerId) {
        self.banned.remove(peer);
    }

    /// The bans that expired at `now`, removed; the caller unblocks them.
    pub fn expired_bans(&mut self, now: Instant) -> Vec<PeerId> {
        let expired: Vec<PeerId> = self.banned.iter().filter(|(_, until)| now >= **until).map(|(p, _)| *p).collect();
        for peer in &expired {
            self.banned.remove(peer);
        }
        expired
    }

    /// Peers a member gained since a ban: they must be unblocked at once.
    pub fn banned_members(&self) -> Vec<PeerId> {
        self.banned.keys().filter(|p| self.is_member(p)).copied().collect()
    }

    /// Forgets a peer's bucket (its last connection closed). A ban is kept.
    pub fn forget(&mut self, peer: &PeerId) {
        self.buckets.remove(peer);
    }

    /// The counters, when anything was refused since the last summary and
    /// [`SUMMARY_INTERVAL`] has passed; for one log line.
    pub fn summary_due(&mut self, now: Instant) -> Option<FloodGuardStats> {
        if self.logged_at.is_some_and(|at| now.saturating_duration_since(at) < SUMMARY_INTERVAL) {
            return None;
        }
        let s = self.stats;
        let l = self.logged;
        let refused = s.non_member_ignored != l.non_member_ignored
            || s.over_budget_ignored != l.over_budget_ignored
            || s.disconnected != l.disconnected
            || s.forward_budget_ignored != l.forward_budget_ignored;
        if !refused {
            return None;
        }
        self.logged = s;
        self.logged_at = Some(now);
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> PeerId {
        PeerId::random()
    }

    #[test]
    fn the_gate_is_off_without_configured_members_and_admits_configured_ids() {
        let member = peer();
        let stranger = peer();
        let now = Instant::now();
        let mut open = FloodGuard::new([]);
        assert!(!open.gate_active());
        assert_eq!(open.inbound(&stranger, now), Inbound::Pass, "an open devnet keeps its gossip");

        let mut guard = FloodGuard::new([member]);
        assert!(guard.gate_active());
        assert_eq!(guard.inbound(&member, now), Inbound::Pass);
        assert_eq!(guard.inbound(&stranger, now), Inbound::NotMember);
        assert_eq!(guard.stats().non_member_ignored, 1);

        let named = peer();
        assert_eq!(guard.inbound(&named, now), Inbound::NotMember);
        guard.add_configured([named]);
        assert_eq!(guard.inbound(&named, now), Inbound::Pass, "a peer id the genesis names is a member");
    }

    #[test]
    fn a_peer_over_its_bucket_is_ignored_and_refilled_at_its_rate() {
        let member = peer();
        let mut guard = FloodGuard::new([member]);
        guard.set_validators(4);
        let rate = bucket_rate_per_sec(4);
        assert_eq!(rate, BUCKET_RATE_FLOOR, "four validators sit on the floor");
        let burst = rate * BUCKET_BURST_SECS;
        let t0 = Instant::now();
        for _ in 0..burst {
            assert_eq!(guard.inbound(&member, t0), Inbound::Pass);
        }
        assert_eq!(guard.inbound(&member, t0), Inbound::OverBudget);
        // A member is never disconnected, however long it stays over.
        assert_eq!(guard.inbound(&member, t0 + Duration::from_millis(1)), Inbound::OverBudget);
        let later = t0 + Duration::from_secs(10);
        let mut passed = 0;
        for _ in 0..burst + 10 {
            if guard.inbound(&member, later) == Inbound::Pass {
                passed += 1;
            }
        }
        assert_eq!(passed, burst, "refilled to the burst, no further");
        // A second later, one second's worth.
        let mut passed = 0;
        for _ in 0..rate * 2 {
            if guard.inbound(&member, later + Duration::from_secs(1)) == Inbound::Pass {
                passed += 1;
            }
        }
        assert_eq!(passed, rate);
        assert!(guard.stats().over_budget_ignored > 0);
        assert_eq!(guard.stats().disconnected, 0);
    }

    #[test]
    fn the_bucket_scales_with_the_committee_and_keeps_honest_rates_clear() {
        assert_eq!(bucket_rate_per_sec(0), 64);
        assert_eq!(bucket_rate_per_sec(7), 112);
        assert_eq!(bucket_rate_per_sec(99), 1584);
        // n = 7 at four views a second: all of the committee's traffic from
        // one peer is (1 + 3 * 7) * 4 = 88 a second, under the bucket.
        assert!((1 + 3 * 7) * 4 < bucket_rate_per_sec(7));
    }

    #[test]
    fn a_flooding_non_member_is_disconnected_after_the_grace_and_members_never() {
        let member = peer();
        let flooder = peer();
        let mut guard = FloodGuard::new([member]);
        let t0 = Instant::now();
        let mut at = t0;
        let step = Duration::from_micros(200); // 5,000 msg/s
        let disconnect_at = loop {
            match guard.inbound(&flooder, at) {
                Inbound::Disconnect => break at,
                Inbound::NotMember | Inbound::OverBudget => {}
                Inbound::Pass => panic!("a non-member's consensus message passed the gate"),
            }
            at += step;
            assert!(at < t0 + Duration::from_secs(5), "never disconnected");
        };
        let took = disconnect_at - t0;
        assert!(took < Duration::from_secs(5), "disconnected within 5 s at 5,000 msg/s: {took:?}");
        assert!(guard.ban(flooder, disconnect_at));
        assert!(guard.is_banned(&flooder, disconnect_at + Duration::from_secs(60)));
        assert!(guard.expired_bans(disconnect_at + Duration::from_secs(60)).is_empty());
        assert_eq!(guard.expired_bans(disconnect_at + NON_MEMBER_BAN), vec![flooder]);
        assert!(!guard.is_banned(&flooder, disconnect_at + NON_MEMBER_BAN));
        assert!(!guard.ban(member, t0), "a member is never banned");
        assert_eq!(guard.stats().disconnected, 1);
    }

    #[test]
    fn a_non_member_under_its_bucket_is_never_disconnected() {
        // A follower relaying honest traffic: ignored, kept connected.
        let mut guard = FloodGuard::new([peer()]);
        let follower = peer();
        let t0 = Instant::now();
        for i in 0..600u32 {
            let at = t0 + Duration::from_millis(u64::from(i) * 50); // 20 msg/s for 30 s
            assert_eq!(guard.inbound(&follower, at), Inbound::NotMember);
        }
    }

    #[test]
    fn short_streaks_over_the_bucket_with_pauses_do_not_disconnect() {
        let mut guard = FloodGuard::new([peer()]);
        let relay = peer();
        let t0 = Instant::now();
        // Drain the burst at once.
        for _ in 0..bucket_rate_per_sec(0) * BUCKET_BURST_SECS {
            assert_eq!(guard.inbound(&relay, t0), Inbound::NotMember);
        }
        // Then 0.6 s over its rate, a 0.5 s pause, 0.6 s over again.
        for leg in 0..2u64 {
            let start = t0 + Duration::from_millis(leg * 1100);
            for i in 0..600u64 {
                let verdict = guard.inbound(&relay, start + Duration::from_millis(i));
                assert_ne!(verdict, Inbound::Disconnect, "leg {leg} message {i}");
            }
        }
    }

    #[test]
    fn ten_thousand_refusals_from_one_peer_make_one_line_per_interval() {
        let mut log = RefusalLog::default();
        let (flooder, other) = (peer(), peer());
        let t0 = Instant::now();
        let mut lines = 0;
        for i in 0..10_000u64 {
            let reason = if i % 2 == 0 { Refusal::NotMember } else { Refusal::OverBudget };
            if log.note(flooder, reason, t0 + Duration::from_micros(i * 200)).is_some() {
                lines += 1;
            }
        }
        assert_eq!(lines, 1, "10,000 refusals in 2 s: one line");
        // Another peer has its own line.
        assert_eq!(log.note(other, Refusal::Rejected, t0), Some([0, 0, 0, 1]));
        // The next interval's line carries what was held back, per reason.
        let next = log.note(flooder, Refusal::Ignored, t0 + Duration::from_secs(10)).expect("due");
        assert_eq!(next, [4_999, 5_000, 1, 0]);
        assert_eq!(log.totals(), [5_000, 5_000, 1, 1]);
    }

    #[test]
    fn the_forward_budget_caps_accepts_per_heartbeat_and_resets() {
        let src = peer();
        let mut guard = FloodGuard::new([src]);
        guard.set_validators(4);
        let budget = forward_budget_per_window(4);
        assert_eq!(budget, 210, "300 a second over a 700 ms heartbeat");
        let t0 = Instant::now();
        for _ in 0..budget {
            assert!(guard.forward(&src, t0));
        }
        assert!(!guard.forward(&src, t0), "the relay over the budget gives way");
        assert!(!guard.forward(&src, t0 + Duration::from_millis(699)));
        assert!(guard.forward(&src, t0 + FORWARD_WINDOW), "the next heartbeat has a fresh budget");
        let stats = guard.stats();
        assert_eq!(stats.forwarded, u64::from(budget) + 1);
        assert_eq!(stats.forward_budget_ignored, 2);
        assert_eq!(forward_budget_per_window(7), 235);
        assert_eq!(forward_budget_per_window(99), 3326);
    }

    #[test]
    fn nothing_is_forwarded_from_a_source_in_a_streak_over_its_bucket() {
        let flooder = peer();
        let honest = peer();
        let mut guard = FloodGuard::new([flooder, honest]);
        let t0 = Instant::now();
        let burst = bucket_rate_per_sec(0) * BUCKET_BURST_SECS;
        for _ in 0..burst {
            assert_eq!(guard.inbound(&flooder, t0), Inbound::Pass);
            assert!(guard.forward(&flooder, t0), "under its bucket: forwarded");
        }
        assert_eq!(guard.inbound(&flooder, t0), Inbound::OverBudget);
        // A token back later, inside the streak: handed up, not forwarded.
        let later = t0 + Duration::from_millis(100);
        assert_eq!(guard.inbound(&flooder, later), Inbound::Pass);
        assert!(!guard.forward(&flooder, later));
        // Another member is unaffected.
        assert_eq!(guard.inbound(&honest, later), Inbound::Pass);
        assert!(guard.forward(&honest, later));
        // The streak over, forwarding resumes.
        assert!(guard.forward(&flooder, later + OVER_BUDGET_STREAK_GAP));
    }

    #[test]
    fn a_member_gained_after_a_ban_is_unbanned() {
        let flooder = peer();
        let mut guard = FloodGuard::new([peer()]);
        let now = Instant::now();
        assert!(guard.ban(flooder, now));
        guard.add_configured([flooder]);
        assert!(!guard.is_banned(&flooder, now));
        assert!(guard.banned_members().is_empty());
    }

    #[test]
    fn the_summary_is_due_only_after_a_refusal_and_at_most_every_interval() {
        let member = peer();
        let mut guard = FloodGuard::new([member]);
        let t0 = Instant::now();
        assert_eq!(guard.inbound(&member, t0), Inbound::Pass);
        assert!(guard.summary_due(t0).is_none(), "nothing refused");
        assert_eq!(guard.inbound(&peer(), t0), Inbound::NotMember);
        assert!(guard.summary_due(t0).is_some());
        assert_eq!(guard.inbound(&peer(), t0), Inbound::NotMember);
        assert!(guard.summary_due(t0 + Duration::from_secs(1)).is_none());
        assert!(guard.summary_due(t0 + SUMMARY_INTERVAL).is_some());
    }
}
