// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify before forward on the consensus topics (P2P-OPEN phase 1; design
//! note `perf/rs/DESIGN-GOSSIP-FLOOD-FIX.md`, adopted for all three clients).
//!
//! The transport hands every decoded consensus message up unreported
//! (`TransportEvent::Unvalidated`). This module holds it until its signature
//! is checked off the consensus loop, then says Accept (forward, hand to the
//! engine) or Ignore (never Reject). Its bounds are per LAST HOP only --
//! nothing is charged to a signer before its signature verifies:
//!
//! * pending (queued + held) per last hop <= [`MAX_PENDING_PER_HOP`], total
//!   <= [`MAX_PENDING_TOTAL`]; beyond it the oldest pending of that hop (for
//!   the total: of the longest queue) is dropped -- a *capacity* drop, counted
//!   apart from verify failures;
//! * a pool of [`VERIFY_THREADS`] OS threads, at most [`MAX_IN_FLIGHT`] checks
//!   in flight, queues served round-robin per last hop;
//! * failures counted per last hop over [`FAILURE_WINDOW`]; a NON-member over
//!   [`MAX_FAILURES_NON_MEMBER`] is to be cut (the caller disconnects and
//!   blocks it); a member is only counted.
//!
//! A message that cannot be checked YET is held and asked about again
//! every step until [`HOLD_DEADLINE`], then reported Ignore and still handed to
//! the engine (which verifies on its own path): never dropped for "unknown yet".

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use n42_h2_consensus::protocol::GossipSignatureCheck;
use n42_h2_net::{PeerId, TransportEvent};

/// Pending messages one last hop may have at once.
pub const MAX_PENDING_PER_HOP: usize = 64;
/// Pending messages in all.
pub const MAX_PENDING_TOTAL: usize = 512;
/// Verification threads, off the consensus loop.
pub const VERIFY_THREADS: usize = 4;
/// Checks handed to the pool and not yet answered.
pub const MAX_IN_FLIGHT: usize = 8;
/// The window failures are counted in.
pub const FAILURE_WINDOW: Duration = Duration::from_secs(10);
/// Failures a non-member may cause per window; one more and it is cut.
pub const MAX_FAILURES_NON_MEMBER: u32 = 32;
/// How long a message that cannot be checked yet is held: inside gossipsub's
/// mcache window (6 heartbeats of 700 ms = 4.2 s), after which a report
/// forwards nothing.
pub const HOLD_DEADLINE: Duration = Duration::from_millis(4_000);
/// How often the loop wakes to look at held messages when nothing else
/// happens.
pub const HELD_RECHECK: Duration = Duration::from_millis(100);
/// How often the verify rate and the counters are logged.
pub const REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// The gossip identity of a pending message: what the transport reports on.
#[derive(Debug)]
pub struct Pending {
    /// gossipsub's message id.
    pub message_id: n42_h2_net::MessageId,
    /// The peer that delivered it (the last hop, not the signer).
    pub source: PeerId,
    /// The decoded message (`Native` or `Envelope`).
    pub event: TransportEvent,
    /// When it arrived.
    pub arrived: Instant,
    /// Already reported to gossipsub by the stateless checks.
    pub reported: bool,
}

/// Why a pending message was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Verified good: Accept, hand to the engine.
    Valid,
    /// Verified bad (a pairing failed, or bad without one): Ignore.
    Invalid,
    /// Dropped for capacity: Ignore.
    Capacity,
    /// Still not checkable at its deadline: Ignore, but hand to the engine.
    Expired,
    /// Its last hop was cut: Ignore.
    Cut,
}

/// One answer for the caller to act on.
#[derive(Debug)]
pub struct Verdict {
    /// The message.
    pub pending: Pending,
    /// What happened to it.
    pub outcome: Outcome,
}

/// Counters since start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VerifyStats {
    /// Pairings run.
    pub verified: u64,
    /// Accepted.
    pub valid: u64,
    /// Verified bad.
    pub invalid: u64,
    /// Capacity drops.
    pub capacity: u64,
    /// Held past the deadline.
    pub expired: u64,
    /// Non-members cut.
    pub cut: u64,
}

struct Job {
    pending: Pending,
    check: GossipSignatureCheck,
}

struct Queued {
    pending: Pending,
    /// `None`: held (not checkable yet).
    check: Option<GossipSignatureCheck>,
}

/// A job's answer from the pool.
#[derive(Debug)]
pub struct Done {
    pending: Pending,
    valid: bool,
    /// A failure only means "not yet": hold it again.
    provisional: bool,
}

#[derive(Default)]
struct HopState {
    queue: VecDeque<Queued>,
    in_flight: usize,
    failures: VecDeque<Instant>,
}

/// The verifier; see the module docs.
pub struct GossipVerifier {
    hops: HashMap<PeerId, HopState>,
    /// Last hops with queued checks, served round-robin.
    ring: VecDeque<PeerId>,
    total: usize,
    in_flight: usize,
    jobs: Option<std::sync::mpsc::Sender<Job>>,
    /// Where the pool's answers come back; the service selects on it.
    pub done_rx: tokio::sync::mpsc::UnboundedReceiver<Done>,
    stats: VerifyStats,
    reported: (Instant, u64),
    /// Last hops cut, until when: what they still deliver (already in the
    /// swarm's queue when the cut was made) is dropped unchecked.
    cut_until: HashMap<PeerId, Instant>,
}

impl std::fmt::Debug for GossipVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GossipVerifier").field("total", &self.total).field("in_flight", &self.in_flight).finish()
    }
}

impl Default for GossipVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl GossipVerifier {
    /// A verifier with its pool started.
    pub fn new() -> Self {
        let (done_tx, done_rx) = tokio::sync::mpsc::unbounded_channel();
        let (jobs_tx, jobs_rx) = std::sync::mpsc::channel::<Job>();
        let jobs_rx = Arc::new(Mutex::new(jobs_rx));
        for i in 0..VERIFY_THREADS {
            let jobs_rx = Arc::clone(&jobs_rx);
            let done_tx = done_tx.clone();
            let spawned = std::thread::Builder::new().name(format!("n42-gossip-verify-{i}")).spawn(move || loop {
                let job = match jobs_rx.lock() {
                    Ok(rx) => rx.recv(),
                    Err(_) => return,
                };
                let Ok(job) = job else { return };
                let valid = job.check.verify();
                let provisional = job.check.is_provisional();
                if done_tx.send(Done { pending: job.pending, valid, provisional }).is_err() {
                    return;
                }
            });
            if let Err(err) = spawned {
                tracing::error!(target: "n42.h2.net.guard", %err, "could not start a gossip verify thread");
            }
        }
        Self {
            hops: HashMap::new(),
            ring: VecDeque::new(),
            total: 0,
            in_flight: 0,
            jobs: Some(jobs_tx),
            done_rx,
            stats: VerifyStats::default(),
            reported: (Instant::now(), 0),
            cut_until: HashMap::new(),
        }
    }

    /// The counters since start.
    pub const fn stats(&self) -> VerifyStats {
        self.stats
    }

    /// Pending messages (queued, held, in flight).
    pub const fn pending(&self) -> usize {
        self.total
    }

    /// Checks handed to the pool and not answered yet.
    pub const fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Queued messages that can be checked now (not held).
    pub fn queued_checks(&self) -> usize {
        self.hops.values().map(|h| h.queue.iter().filter(|q| q.check.is_some()).count()).sum()
    }

    /// Pending messages of `source`.
    pub fn pending_of(&self, source: &PeerId) -> usize {
        self.hops.get(source).map_or(0, |h| h.queue.len() + h.in_flight)
    }

    /// Takes a message to check (`check`) or to hold (`None`). Returns the
    /// capacity drops it caused (Ignore them).
    pub fn admit(&mut self, pending: Pending, check: Option<GossipSignatureCheck>) -> Vec<Verdict> {
        let mut dropped = Vec::new();
        let source = pending.source;
        if let Some(until) = self.cut_until.get(&source) {
            if pending.arrived < *until {
                dropped.push(Verdict { pending, outcome: Outcome::Cut });
                return dropped;
            }
            self.cut_until.remove(&source);
        }
        let hop = self.hops.entry(source).or_default();
        if hop.queue.len() + hop.in_flight >= MAX_PENDING_PER_HOP {
            // The oldest of this hop's own queue gives way.
            if let Some(old) = hop.queue.pop_front() {
                self.total -= 1;
                dropped.push(Verdict { pending: old.pending, outcome: Outcome::Capacity });
            } else {
                // Every slot of this hop is in flight: the newcomer is the drop.
                self.stats.capacity += 1;
                dropped.push(Verdict { pending, outcome: Outcome::Capacity });
                return dropped;
            }
        }
        let hop = self.hops.entry(source).or_default();
        hop.queue.push_back(Queued { pending, check });
        self.total += 1;
        if !self.ring.contains(&source) {
            self.ring.push_back(source);
        }
        while self.total > MAX_PENDING_TOTAL {
            // The longest queue gives way, its oldest first.
            let Some((&longest, _)) = self.hops.iter().filter(|(_, h)| !h.queue.is_empty()).max_by_key(|(_, h)| h.queue.len())
            else {
                break;
            };
            if let Some(old) = self.hops.get_mut(&longest).and_then(|h| h.queue.pop_front()) {
                self.total -= 1;
                dropped.push(Verdict { pending: old.pending, outcome: Outcome::Capacity });
            }
        }
        self.stats.capacity += dropped.len() as u64;
        dropped
    }

    /// Hands checks to the pool, round-robin per last hop, up to
    /// [`MAX_IN_FLIGHT`]. Held entries are skipped.
    pub fn dispatch(&mut self) {
        let Some(jobs) = self.jobs.clone() else { return };
        let mut idle_rounds = 0;
        while self.in_flight < MAX_IN_FLIGHT && !self.ring.is_empty() && idle_rounds < self.ring.len() {
            let Some(source) = self.ring.pop_front() else { break };
            let Some(hop) = self.hops.get_mut(&source) else { continue };
            let position = hop.queue.iter().position(|q| q.check.is_some());
            match position.and_then(|at| hop.queue.remove(at)) {
                Some(Queued { pending, check: Some(check) }) => {
                    idle_rounds = 0;
                    hop.in_flight += 1;
                    self.in_flight += 1;
                    self.stats.verified += 1;
                    if !hop.queue.is_empty() {
                        self.ring.push_back(source);
                    }
                    if jobs.send(Job { pending, check }).is_err() {
                        self.jobs = None;
                        return;
                    }
                }
                _ => {
                    // Only held entries: keep the hop for its held ones,
                    // without counting it as served.
                    idle_rounds += 1;
                    if !hop.queue.is_empty() {
                        self.ring.push_back(source);
                    }
                }
            }
        }
    }

    /// Takes the pool's answer for one job: its verdict, and whether its last
    /// hop is now over the non-member failure budget (`is_member` says who is
    /// exempt). `None` when a provisional check failed: the message is held
    /// again (it still counts as pending).
    pub fn finish(
        &mut self,
        done: Done,
        now: Instant,
        is_member: impl Fn(&PeerId) -> bool,
    ) -> Option<(Verdict, bool)> {
        let source = done.pending.source;
        self.in_flight = self.in_flight.saturating_sub(1);
        let hop = self.hops.entry(source).or_default();
        hop.in_flight = hop.in_flight.saturating_sub(1);
        if !done.valid && done.provisional {
            hop.queue.push_back(Queued { pending: done.pending, check: None });
            return None;
        }
        self.total = self.total.saturating_sub(1);
        if done.valid {
            self.stats.valid += 1;
            self.cleanup(&source);
            return Some((Verdict { pending: done.pending, outcome: Outcome::Valid }, false));
        }
        let cut = self.failed(source, now, is_member);
        Some((Verdict { pending: done.pending, outcome: Outcome::Invalid }, cut))
    }

    /// Counts a failure of `source` (also one found without a pairing);
    /// true when a non-member just went over its budget.
    pub fn failed(&mut self, source: PeerId, now: Instant, is_member: impl Fn(&PeerId) -> bool) -> bool {
        self.stats.invalid += 1;
        let hop = self.hops.entry(source).or_default();
        hop.failures.push_back(now);
        while hop.failures.front().is_some_and(|at| now.saturating_duration_since(*at) >= FAILURE_WINDOW) {
            hop.failures.pop_front();
        }
        let over = hop.failures.len() > MAX_FAILURES_NON_MEMBER as usize;
        let cut = over && !is_member(&source);
        self.cleanup(&source);
        cut
    }

    /// `source` is cut: its queued and held entries are dropped (Ignore).
    pub fn cut(&mut self, source: &PeerId) -> Vec<Verdict> {
        self.stats.cut += 1;
        self.cut_until.insert(*source, Instant::now() + n42_h2_net::flood_guard::NON_MEMBER_BAN);
        let Some(hop) = self.hops.get_mut(source) else { return Vec::new() };
        let dropped: Vec<Verdict> =
            hop.queue.drain(..).map(|q| Verdict { pending: q.pending, outcome: Outcome::Cut }).collect();
        self.total -= dropped.len();
        self.ring.retain(|p| p != source);
        dropped
    }

    /// Asks again about every held entry (`check` answers as the engine
    /// does): newly checkable ones are queued, bad ones and the ones past
    /// [`HOLD_DEADLINE`] are returned (`Invalid` / `Expired`).
    pub fn recheck_held(
        &mut self,
        now: Instant,
        mut check: impl FnMut(&Pending) -> HeldAnswer,
    ) -> Vec<Verdict> {
        let mut out = Vec::new();
        let mut requeue = Vec::new();
        for (source, hop) in &mut self.hops {
            let mut kept = VecDeque::with_capacity(hop.queue.len());
            for queued in hop.queue.drain(..) {
                if queued.check.is_some() {
                    kept.push_back(queued);
                    continue;
                }
                match check(&queued.pending) {
                    HeldAnswer::Verify(c) => {
                        kept.push_back(Queued { pending: queued.pending, check: Some(*c) });
                        requeue.push(*source);
                    }
                    HeldAnswer::Bad => out.push(Verdict { pending: queued.pending, outcome: Outcome::Invalid }),
                    HeldAnswer::NotYet => {
                        if now.saturating_duration_since(queued.pending.arrived) >= HOLD_DEADLINE {
                            out.push(Verdict { pending: queued.pending, outcome: Outcome::Expired });
                        } else {
                            kept.push_back(queued);
                        }
                    }
                }
            }
            hop.queue = kept;
        }
        self.total -= out.len();
        for verdict in &out {
            match verdict.outcome {
                Outcome::Expired => self.stats.expired += 1,
                Outcome::Invalid => self.stats.invalid += 1,
                _ => {}
            }
        }
        for source in requeue {
            if !self.ring.contains(&source) {
                self.ring.push_back(source);
            }
        }
        out
    }

    /// Whether any entry is held.
    pub fn has_held(&self) -> bool {
        self.hops.values().any(|h| h.queue.iter().any(|q| q.check.is_none()))
    }

    fn cleanup(&mut self, source: &PeerId) {
        if self.hops.get(source).is_some_and(|h| h.queue.is_empty() && h.in_flight == 0 && h.failures.is_empty()) {
            self.hops.remove(source);
        }
    }

    /// The verify rate since the last report, when [`REPORT_INTERVAL`] has
    /// passed: (verifies a second, counters).
    pub fn report_due(&mut self, now: Instant) -> Option<(f64, VerifyStats)> {
        let (at, verified) = self.reported;
        let elapsed = now.saturating_duration_since(at);
        if elapsed < REPORT_INTERVAL {
            return None;
        }
        let rate = (self.stats.verified - verified) as f64 / elapsed.as_secs_f64();
        self.reported = (now, self.stats.verified);
        Some((rate, self.stats))
    }
}

/// The engine's answer about a held entry.
#[derive(Debug)]
pub enum HeldAnswer {
    /// Checkable now.
    Verify(Box<GossipSignatureCheck>),
    /// Still not.
    NotYet,
    /// Bad.
    Bad,
}
