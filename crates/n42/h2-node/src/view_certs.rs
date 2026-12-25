// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `/rpc/view_cert/1` in the node (`docs/spec/VIEW_CERT_V1.md`, the TC-gap
//! rule, draft 5): serving this node's highest entering certificate to any
//! connected peer, and asking peers for one while stuck in a view.
//!
//! **Serving (R2).** Any connected peer, whether or not it is mapped to a
//! member: the reply is an unsigned certificate that verifies on its own.
//! At most one reply per transport peer per second, and at most
//! `G = 2(n - 1) + 8` replies per second in total to peers not mapped to a
//! member at the time (draft 6: a mapped member is limited only per peer),
//! `n` the size of the set of the current view ([`ViewCertReplyLimit`]). A refused request is
//! dropped (no reply). Refusals and served replies (peer, asked view,
//! kind, certificate view) are each logged at debug, at most once a second
//! with the count suppressed since. The E < S silence does not apply. The answer is
//! [`ConsensusEngine::view_cert_reply`]: the highest-ranked held
//! certificate when it enters above the asked view, else
//! `RESOURCE_UNAVAILABLE`.
//!
//! **Asking (R3).** [`ViewCertSchedule`] decides when: (a) in the start view
//! once an own Timeout went out, each peer once as its connection comes
//! up; when AM42 announces no Timeout in the start view (a CP1 anchor start
//! below its floor, a restart that already voted), every peer already
//! connected at once, and each later one as it comes up; (b) after each own Timeout, at 1 s, 3 s, 7 s and then every 8 s
//! while still in the view, bounded by the armed timer. Each step asks
//! every connected member (the configured fleet's peers, the set's
//! `p2p_peer_id`s and peers a verified vote hello maps to a validator) plus
//! at most `n` connected peers not yet mapped, rotating through them across
//! steps ([`UnmappedRotation`]). Any view change cancels every pending ask.
//!
//! **Receipt (R4).** [`ConsensusEngine::process_view_cert`]: the gossip
//! verification and processing path, whatever the sender. A reply that
//! fails it counts one misbehaviour of the transport peer that sent it (a
//! per-peer penalty count, as for V14-1: this build's `GossipSub` runs
//! without peer scoring; keyed by peer id, so an unmapped peer is counted
//! too); one that cannot be checked yet or does not enter above the view is
//! dropped without penalty.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use n42_h2_consensus::protocol::view_cert::{CertAdoption, UnmappedRotation, ViewCertSchedule};
use n42_h2_consensus::protocol::view_cert_limit::{view_cert_global_limit, ViewCertRefusal, ViewCertReplyLimit};
use n42_h2_consensus::protocol::view_report_limit::MAX_TRACKED_PEERS;
use n42_h2_consensus::ConsensusEngine;
use n42_h2_net::{PeerId, ViewCertResponse};
use tracing::{debug, info, warn};

/// Why a request got no reply (for logs and tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoReply {
    /// The feature is off (not Profile 1).
    NotServing,
    /// This peer was answered within the last second.
    PeerLimit,
    /// `G` replies to unmapped peers went out within the last second.
    GlobalLimit,
    /// The limiter map is full of fresh entries (not with its default
    /// capacity).
    Full,
}

impl From<ViewCertRefusal> for NoReply {
    fn from(refusal: ViewCertRefusal) -> Self {
        match refusal {
            ViewCertRefusal::PeerLimit => Self::PeerLimit,
            ViewCertRefusal::GlobalLimit => Self::GlobalLimit,
            ViewCertRefusal::Full => Self::Full,
        }
    }
}

/// Counters (tests, diagnostics).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ViewCertStats {
    /// Requests sent.
    pub asked: u64,
    /// Requests sent to peers not mapped to a member.
    pub asked_unmapped: u64,
    /// Replies that took this node out of its view.
    pub entered: u64,
    /// Replies that verified but did not enter above the view.
    pub not_ahead: u64,
    /// `RESOURCE_UNAVAILABLE` replies.
    pub unavailable: u64,
    /// Requests answered with a certificate.
    pub served: u64,
    /// Requests answered `RESOURCE_UNAVAILABLE`.
    pub served_unavailable: u64,
    /// Requests refused (no reply).
    pub refused: u64,
}

/// The least time between two serve, or two refusal, log lines.
const SERVER_LOG_EVERY: Duration = Duration::from_secs(1);

/// Rate-limited server logging: the first event of a window is logged with
/// the count suppressed since the previous line.
#[derive(Debug, Default)]
struct LogLimit {
    last: Option<Instant>,
    suppressed: u64,
}

impl LogLimit {
    /// `Some(suppressed since the last line)` when a line may be logged now.
    fn admit(&mut self, now: Instant) -> Option<u64> {
        if self.last.is_some_and(|last| now.saturating_duration_since(last) < SERVER_LOG_EVERY) {
            self.suppressed += 1;
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.suppressed))
    }
}

/// What the node does with view certificates.
#[derive(Debug)]
pub struct ViewCerts {
    enabled: bool,
    /// Peers mapped to a member (asked every step).
    members: HashSet<PeerId>,
    limit: ViewCertReplyLimit<PeerId>,
    refusals: LogLimit,
    serves: LogLimit,
    schedule: ViewCertSchedule<PeerId>,
    rotation: UnmappedRotation<PeerId>,
    penalties: HashMap<PeerId, u32>,
    stats: ViewCertStats,
}

impl Default for ViewCerts {
    fn default() -> Self {
        Self {
            enabled: false,
            members: HashSet::new(),
            limit: ViewCertReplyLimit::default(),
            refusals: LogLimit::default(),
            serves: LogLimit::default(),
            schedule: ViewCertSchedule::new(0),
            rotation: UnmappedRotation::default(),
            penalties: HashMap::new(),
            stats: ViewCertStats::default(),
        }
    }
}

impl ViewCerts {
    /// Turns the rule on for a node starting in `start_view`; `members` are
    /// the peers mapped to members so far, more come from
    /// [`Self::add_member`].
    pub fn enable(&mut self, start_view: u64, members: impl IntoIterator<Item = PeerId>) {
        self.enabled = true;
        self.members = members.into_iter().take(MAX_TRACKED_PEERS).collect();
        self.limit = ViewCertReplyLimit::default();
        self.schedule = ViewCertSchedule::new(start_view);
        self.rotation = UnmappedRotation::default();
    }

    /// Whether the rule is on.
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// A peer mapped to a member. Returns whether it is mapped now.
    pub fn add_member(&mut self, peer: PeerId) -> bool {
        if self.members.len() >= MAX_TRACKED_PEERS && !self.members.contains(&peer) {
            return false;
        }
        self.members.insert(peer);
        true
    }

    /// Whether `peer` is mapped to a member.
    pub fn is_member(&self, peer: &PeerId) -> bool {
        self.members.contains(peer)
    }

    /// Forged replies counted against transport peer `peer`.
    pub fn penalty(&self, peer: &PeerId) -> u32 {
        self.penalties.get(peer).copied().unwrap_or(0)
    }

    /// The counters.
    pub const fn stats(&self) -> ViewCertStats {
        self.stats
    }

    /// Peers the reply limiter tracks now.
    pub fn limiter_tracked(&self) -> usize {
        self.limit.tracked()
    }

    /// R2: the answer to `peer`'s request for `view`, or why there is none
    /// (the channel is then dropped; the refusal is logged, rate-limited).
    pub fn answer(
        &mut self,
        engine: &ConsensusEngine,
        peer: &PeerId,
        view: u64,
        now: Instant,
    ) -> Result<ViewCertResponse, NoReply> {
        let admitted = if self.enabled {
            let n = engine.epoch_manager().validator_set_for_view(engine.current_view()).len() as usize;
            // Draft 6: G applies only to peers not mapped to a member now.
            let mapped = self.members.contains(peer);
            self.limit.admit(peer, now, view_cert_global_limit(n), mapped).map_err(NoReply::from)
        } else {
            Err(NoReply::NotServing)
        };
        if let Err(why) = admitted {
            self.stats.refused += 1;
            if let Some(suppressed) = self.refusals.admit(now) {
                debug!(target: "n42.h2.node", %peer, view, ?why, suppressed, "view_cert request refused: no reply");
            }
            return Err(why);
        }
        let reply = engine.view_cert_reply(view);
        if let Some(suppressed) = self.serves.admit(now) {
            match &reply {
                Some(reply) => {
                    let cert_view = reply.decode_cert().map(|cert| cert.view()).ok();
                    debug!(target: "n42.h2.node", %peer, asked = view, kind = reply.cert_kind, ?cert_view,
                        suppressed, "view_cert request served");
                }
                None => debug!(target: "n42.h2.node", %peer, asked = view, suppressed,
                    "view_cert request served: RESOURCE_UNAVAILABLE"),
            }
        }
        Ok(match reply {
            Some(reply) => {
                self.stats.served += 1;
                ViewCertResponse::Cert(reply.encode())
            }
            None => {
                self.stats.served_unavailable += 1;
                ViewCertResponse::Unavailable
            }
        })
    }

    /// R4: a reply arrived for `view` from transport peer `peer` (mapped to
    /// a member or not). Returns the engine's adoption; an error is the
    /// engine's (a local fault), for the caller to report as the gossip
    /// paths do.
    pub fn on_reply(
        &mut self,
        engine: &mut ConsensusEngine,
        peer: PeerId,
        view: u64,
        reply: Result<ViewCertResponse, String>,
    ) -> Result<Option<CertAdoption>, n42_h2_consensus::ConsensusError> {
        let body = match reply {
            Ok(ViewCertResponse::Cert(body)) => body,
            Ok(ViewCertResponse::Unavailable) => {
                self.stats.unavailable += 1;
                return Ok(None);
            }
            Err(reason) => {
                debug!(target: "n42.h2.node", %peer, view, reason, "view_cert: no reply");
                return Ok(None);
            }
        };
        let adoption = engine.process_view_cert(&body)?;
        match &adoption {
            CertAdoption::Entered => {
                self.stats.entered += 1;
                info!(target: "n42.h2.node", %peer, asked = view, now = engine.current_view(),
                    "view_cert: left the view on a peer's certificate");
            }
            // UnknownSet: cannot be checked yet; dropped, never a penalty.
            CertAdoption::NotAhead | CertAdoption::UnknownSet | CertAdoption::Void => {
                self.stats.not_ahead += 1;
                debug!(target: "n42.h2.node", %peer, view, ?adoption, "view_cert: reply does not enter above the view");
            }
            CertAdoption::Forged(reason) => {
                let strikes = self.penalties.entry(peer).or_default();
                *strikes += 1;
                warn!(target: "n42.h2.node", %peer, view, reason, strikes = *strikes,
                    mapped = self.members.contains(&peer),
                    "view_cert: reply failed verification: penalised as one gossip Reject");
            }
        }
        Ok(Some(adoption))
    }

    /// AM42 announced the node's entry into `view`: R3(a) is bound to it
    /// (unless it already ran).
    pub fn on_announce(&mut self, view: u64) {
        if self.enabled {
            self.schedule.on_announce(view);
        }
    }

    /// The node is in `view`: any change cancels every pending ask.
    pub fn on_view(&mut self, view: u64) {
        if self.enabled && self.schedule.on_view(view) {
            debug!(target: "n42.h2.node", view, "view_cert: view advanced, pending asks cancelled");
        }
    }

    /// An own Timeout for `view` went out, the view's timer armed to
    /// `deadline`; `n` is the set's size. Returns the peers to ask at once
    /// (R3(a)).
    pub fn on_own_timeout(
        &mut self,
        view: u64,
        now: Instant,
        deadline: Instant,
        connected: &[PeerId],
        n: usize,
    ) -> Vec<PeerId> {
        if !self.enabled {
            return Vec::new();
        }
        let offered = self.offer(connected, n);
        let ask = self.schedule.on_own_timeout(view, now, deadline, &offered);
        self.record(&ask);
        ask
    }

    /// The node settled in its start `view` and AM42 announced no Timeout
    /// there (a CP1 anchor start below its floor, a restart that already
    /// voted in the view): R3(a) opens without one. Returns the peers to ask
    /// at once: every connected member plus at most `n` unmapped connected
    /// peers, each once; later connections are asked by
    /// [`Self::on_peer_up`]. Nothing outside the start view, nor once R3(a)
    /// opened (an own Timeout there).
    pub fn on_start_without_timeout(&mut self, view: u64, now: Instant, connected: &[PeerId], n: usize) -> Vec<PeerId> {
        if !self.enabled {
            return Vec::new();
        }
        let offered = self.offer(connected, n);
        let ask = self.schedule.on_start_without_timeout(view, now, &offered);
        self.record(&ask);
        ask
    }

    /// A peer's connection is up, or it became mapped to a member: whether
    /// to ask it now (R3(a): each peer once, mapped or not).
    pub fn on_peer_up(&mut self, peer: &PeerId, now: Instant) -> bool {
        let ask = self.enabled && self.schedule.on_member_up(peer, now);
        if ask {
            self.record(std::slice::from_ref(peer));
        }
        ask
    }

    /// When the next scheduled ask is due.
    pub fn next_due(&self) -> Option<Instant> {
        self.enabled.then(|| self.schedule.next_due()).flatten()
    }

    /// The scheduled ask due at `now`: the connected peers to ask, `n` the
    /// set's size.
    pub fn due(&mut self, now: Instant, connected: &[PeerId], n: usize) -> Vec<PeerId> {
        if !self.enabled {
            return Vec::new();
        }
        let (members, unmapped): (Vec<PeerId>, Vec<PeerId>) =
            connected.iter().partition(|peer| self.members.contains(*peer));
        // Every unmapped peer in rotation order; the schedule takes at most
        // `n` of them per step, ripened delayed asks counted first.
        let order = self.rotation.pick(&unmapped, unmapped.len());
        let ask = self.schedule.due(now, &members, &order, n);
        self.record(&ask);
        ask
    }

    /// `peer`'s connection went: its R3(a) mark, any delayed ask to it and
    /// its penalty count are dropped, so nothing grows with peer-id churn.
    pub fn forget_peer(&mut self, peer: &PeerId) {
        self.schedule.forget_peer(peer);
        self.penalties.remove(peer);
    }

    /// Entries held per peer (tests): R3(a)'s asked set, the gap map, the
    /// delayed asks and the penalty counts.
    #[cfg(test)]
    fn held(&self) -> (usize, usize) {
        (self.schedule.held(), self.penalties.len())
    }

    /// The view asks are for.
    pub const fn view(&self) -> u64 {
        self.schedule.view()
    }

    /// One ask step's peers: every connected member, then at most `n`
    /// connected unmapped peers in rotation.
    fn offer(&mut self, connected: &[PeerId], n: usize) -> Vec<PeerId> {
        let (mut offered, unmapped): (Vec<PeerId>, Vec<PeerId>) =
            connected.iter().partition(|peer| self.members.contains(*peer));
        offered.extend(self.rotation.pick(&unmapped, n));
        offered
    }

    /// Counts the asks made and moves the rotation past the unmapped ones.
    fn record(&mut self, ask: &[PeerId]) {
        let unmapped: Vec<&PeerId> = ask.iter().filter(|peer| !self.members.contains(*peer)).collect();
        self.stats.asked += ask.len() as u64;
        self.stats.asked_unmapped += unmapped.len() as u64;
        self.rotation.asked(unmapped);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peers(n: usize) -> Vec<PeerId> {
        (0..n).map(|_| PeerId::random()).collect()
    }

    /// Test 1 (unit): an empty member map serves a fresh asker (the B /
    /// Q4 cold start); one reply per peer per second; off, nobody.
    #[test]
    fn an_empty_member_map_serves_a_fresh_asker_once_a_second() {
        let (engine, _rx) = crate::view_certs::tests_support::engine();
        let askers = peers(2);
        let mut off = ViewCerts::default();
        let t0 = Instant::now();
        assert_eq!(off.answer(&engine, &askers[0], 0, t0), Err(NoReply::NotServing));

        let mut certs = ViewCerts::default();
        certs.enable(engine.current_view(), std::iter::empty());
        assert!(!certs.is_member(&askers[0]));
        // The genesis QC enters view 1: above view 0, so a certificate; at
        // view 5 nothing enters above, so RESOURCE_UNAVAILABLE.
        assert!(matches!(certs.answer(&engine, &askers[0], 0, t0), Ok(ViewCertResponse::Cert(_))));
        assert_eq!(certs.answer(&engine, &askers[0], 0, t0 + Duration::from_millis(999)), Err(NoReply::PeerLimit));
        assert_eq!(certs.answer(&engine, &askers[1], 5, t0), Ok(ViewCertResponse::Unavailable));
        assert!(matches!(certs.answer(&engine, &askers[0], 0, t0 + Duration::from_secs(1)), Ok(ViewCertResponse::Cert(_))));
        let stats = certs.stats();
        assert_eq!((stats.served, stats.served_unavailable, stats.refused), (2, 1, 1));
    }

    /// Serve and refusal lines: at most one a second, carrying the count
    /// suppressed since the previous one.
    #[test]
    fn server_log_lines_are_rate_limited_with_the_suppressed_count() {
        let mut log = LogLimit::default();
        let t0 = Instant::now();
        assert_eq!(log.admit(t0), Some(0));
        assert_eq!(log.admit(t0 + Duration::from_millis(10)), None);
        assert_eq!(log.admit(t0 + Duration::from_millis(999)), None);
        assert_eq!(log.admit(t0 + Duration::from_secs(1)), Some(2));
        assert_eq!(log.admit(t0 + Duration::from_millis(2_500)), Some(0));
    }

    /// Test 2 (node): more than G = 14 distinct peers asking a four-member
    /// node within a second get at most 14 replies; the map stays within G.
    #[test]
    fn more_than_g_distinct_askers_in_a_second_get_at_most_g_replies() {
        let (engine, _rx) = crate::view_certs::tests_support::engine();
        let mut certs = ViewCerts::default();
        certs.enable(engine.current_view(), std::iter::empty());
        let t0 = Instant::now();
        let mut served = 0;
        let mut global = 0;
        for (i, peer) in peers(40).iter().enumerate() {
            match certs.answer(&engine, peer, 0, t0 + Duration::from_millis(i as u64 * 20)) {
                Ok(_) => served += 1,
                Err(NoReply::GlobalLimit) => global += 1,
                Err(other) => panic!("{other:?}"),
            }
        }
        assert_eq!(view_cert_global_limit(4), 14);
        assert_eq!((served, global), (14, 26));
        assert!(certs.limiter_tracked() <= 14);
    }

    /// Draft 6 (node): with G strangers saturating G, a mapped member is
    /// still served; a peer unmapped when it asks counts against G.
    #[test]
    fn members_are_served_past_g_and_an_unmapped_asker_counts_against_it() {
        let (engine, _rx) = crate::view_certs::tests_support::engine();
        let members = peers(3);
        let mut certs = ViewCerts::default();
        certs.enable(engine.current_view(), members.clone());
        let t0 = Instant::now();
        let late = PeerId::random();
        // The future member asks first, unmapped: one of the 14.
        assert!(certs.answer(&engine, &late, 0, t0).is_ok());
        let served = peers(40).iter().filter(|p| certs.answer(&engine, p, 0, t0 + Duration::from_millis(1)).is_ok()).count();
        assert_eq!(served, 13, "G = 14 counts the unmapped asker");
        for member in &members {
            assert!(certs.answer(&engine, member, 0, t0 + Duration::from_millis(2)).is_ok(), "a member past G");
        }
        assert!(certs.add_member(late));
        assert_eq!(certs.answer(&engine, &late, 0, t0 + Duration::from_millis(3)), Err(NoReply::PeerLimit));
        assert!(certs.answer(&engine, &late, 0, t0 + Duration::from_secs(1)).is_ok(), "mapped now");
    }

    /// R3: connected members and unmapped peers are asked; (a) each once
    /// in the start view; (b) on the schedule; a view change cancels.
    #[test]
    fn asks_peers_on_the_schedule_and_cancels_on_a_view_change() {
        let members = peers(3);
        let stranger = PeerId::random();
        let mut certs = ViewCerts::default();
        certs.enable(4, members[..2].to_vec());
        let t0 = Instant::now();
        let deadline = t0 + Duration::from_secs(60);
        let connected = vec![members[0], stranger];
        // R3(a): the connected member and the unmapped peer at once.
        assert_eq!(certs.on_own_timeout(4, t0, deadline, &connected, 4), vec![members[0], stranger]);
        assert!(certs.on_peer_up(&members[1], t0), "a member coming up is asked once");
        assert!(!certs.on_peer_up(&members[1], t0));
        assert!(certs.on_peer_up(&members[2], t0), "an unmapped peer coming up is asked too");
        // R3(b) at 1 s, then 3 s.
        assert_eq!(certs.next_due(), Some(t0 + Duration::from_secs(1)));
        assert!(certs.due(t0 + Duration::from_millis(999), &connected, 4).is_empty());
        // Asked at t0 under (a): the 1 s ask waits out the 1.05 s gap.
        assert!(certs.due(t0 + Duration::from_secs(1), &connected, 4).is_empty());
        // The delayed asks ripen together (in no particular order).
        let ripe: HashSet<PeerId> = certs.due(t0 + Duration::from_millis(1_050), &connected, 4).into_iter().collect();
        assert_eq!(ripe, HashSet::from([members[0], stranger]));
        assert_eq!(certs.next_due(), Some(t0 + Duration::from_secs(3)));
        // A view change cancels it all.
        certs.on_view(5);
        assert_eq!(certs.next_due(), None);
        assert!(certs.due(t0 + Duration::from_secs(3), &connected, 4).is_empty());
        assert!(!certs.on_peer_up(&members[1], t0));
        assert_eq!((certs.stats().asked, certs.stats().asked_unmapped), (6, 3));
        // Off: nothing is ever asked.
        let mut off = ViewCerts::default();
        assert!(off.on_own_timeout(4, t0, deadline, &connected, 4).is_empty());
        assert_eq!(off.next_due(), None);
    }

    /// The start ask (no own Timeout in the start view): every connected
    /// member plus at most `n` unmapped peers, once; off, nothing.
    #[test]
    fn the_start_ask_takes_every_member_and_at_most_n_unmapped_peers_once() {
        let members = peers(2);
        let unmapped = peers(6);
        let connected: Vec<PeerId> = members.iter().chain(&unmapped).copied().collect();
        let t0 = Instant::now();
        let mut off = ViewCerts::default();
        assert!(off.on_start_without_timeout(7, t0, &connected, 4).is_empty());
        let mut certs = ViewCerts::default();
        certs.enable(7, members.clone());
        certs.on_announce(7);
        let ask = certs.on_start_without_timeout(7, t0, &connected, 4);
        assert!(members.iter().all(|m| ask.contains(m)), "every member: {ask:?}");
        assert_eq!(ask.iter().filter(|p| unmapped.contains(p)).count(), 4, "at most n unmapped");
        assert_eq!((certs.stats().asked, certs.stats().asked_unmapped), (6, 4));
        assert!(certs.on_start_without_timeout(7, t0, &connected, 4).is_empty(), "once");
        assert!(!certs.on_peer_up(&members[0], t0), "asked at start");
    }

    /// Test 4: with more than n unmapped peers, each step asks every member
    /// and at most n unmapped peers, and successive steps cover them all.
    #[test]
    fn each_step_asks_at_most_n_unmapped_peers_rotating_through_all() {
        let n = 4;
        let members = peers(2);
        let unmapped = peers(10);
        let mut certs = ViewCerts::default();
        certs.enable(1, members.clone());
        certs.on_view(9); // not the start view: (b) only
        let connected: Vec<PeerId> = members.iter().chain(&unmapped).copied().collect();
        let t0 = Instant::now();
        assert!(certs.on_own_timeout(9, t0, t0 + Duration::from_secs(60), &connected, n).is_empty());
        let mut seen = HashSet::new();
        for at in [1, 3, 7] {
            let ask = certs.due(t0 + Duration::from_secs(at), &connected, n);
            assert!(members.iter().all(|m| ask.contains(m)), "every member, every step");
            let asked: Vec<&PeerId> = ask.iter().filter(|p| unmapped.contains(p)).collect();
            assert_eq!(asked.len(), n, "at most n unmapped per step");
            seen.extend(asked.into_iter().copied());
        }
        assert_eq!(seen.len(), unmapped.len(), "three steps of four cover all ten");
    }

    /// R4: a forged reply counts one misbehaviour of the sender; an
    /// unavailable reply and a low one count nothing.
    #[test]
    fn a_forged_reply_is_penalised_and_a_low_one_is_not() {
        let (mut engine, _rx) = crate::view_certs::tests_support::engine();
        let mut certs = ViewCerts::default();
        let peer = PeerId::random();
        certs.enable(engine.current_view(), [peer]);
        assert!(matches!(certs.on_reply(&mut engine, peer, 0, Ok(ViewCertResponse::Unavailable)), Ok(None)));
        assert!(matches!(
            certs.on_reply(&mut engine, peer, 0, Ok(ViewCertResponse::Cert(vec![9, 9]))),
            Ok(Some(CertAdoption::Forged(_)))
        ));
        assert_eq!(certs.penalty(&peer), 1);
        // The genesis QC, sent back: it does not enter above the view.
        let low = engine.view_cert_reply(0).expect("genesis").encode();
        let adoption = certs.on_reply(&mut engine, peer, 0, Ok(ViewCertResponse::Cert(low)));
        assert!(matches!(adoption, Ok(Some(CertAdoption::NotAhead))), "{adoption:?}");
        assert_eq!(certs.penalty(&peer), 1, "a low reply costs nothing");
        assert!(matches!(certs.on_reply(&mut engine, peer, 0, Err("timeout".into())), Ok(None)));
        assert_eq!(certs.penalty(&peer), 1);
    }

    /// Penalty counts and the schedule's per-peer entries are dropped when
    /// a peer's connection goes: 10,000 forging peers that come and go
    /// leave nothing behind.
    #[test]
    fn penalties_and_schedule_entries_of_departed_peers_are_dropped() {
        let (mut engine, _rx) = crate::view_certs::tests_support::engine();
        let mut certs = ViewCerts::default();
        certs.enable(engine.current_view(), std::iter::empty());
        let t0 = Instant::now();
        assert!(certs.on_own_timeout(engine.current_view(), t0, t0 + Duration::from_secs(3_600), &[], 4).is_empty());
        for i in 0..10_000u64 {
            let peer = PeerId::random();
            let now = t0 + Duration::from_millis(i * 2);
            assert!(certs.on_peer_up(&peer, now));
            let forged = certs.on_reply(&mut engine, peer, 0, Ok(ViewCertResponse::Cert(vec![9, 9])));
            assert!(matches!(forged, Ok(Some(CertAdoption::Forged(_)))));
            assert_eq!(certs.penalty(&peer), 1);
            certs.forget_peer(&peer);
            let (schedule, penalties) = certs.held();
            assert_eq!(penalties, 0);
            assert!(schedule <= 530, "schedule entries {schedule}");
        }
    }

    /// Test 5: an invalid reply from a peer not mapped to any member
    /// penalises that transport peer and changes no consensus state; a low
    /// one from it costs nothing.
    #[test]
    fn an_invalid_reply_from_an_unmapped_peer_penalises_it_and_changes_nothing() {
        let (mut engine, _rx) = crate::view_certs::tests_support::vector_engine(0);
        let mut certs = ViewCerts::default();
        certs.enable(engine.current_view(), std::iter::empty());
        let stranger = PeerId::random();
        assert!(!certs.is_member(&stranger));
        let state = |e: &ConsensusEngine| {
            (e.current_view(), e.locked_qc().view, e.view_cert_reply(0).map(|r| r.encode()))
        };
        let before = state(&engine);
        let view = engine.current_view();
        let forged = crate::view_certs::tests_support::vector_body("verify_fail_tc_bad_aggregate");
        let adoption = certs.on_reply(&mut engine, stranger, view, Ok(ViewCertResponse::Cert(forged)));
        assert!(matches!(adoption, Ok(Some(CertAdoption::Forged(_)))), "{adoption:?}");
        assert_eq!(certs.penalty(&stranger), 1, "the transport peer is penalised");
        assert_eq!(state(&engine), before, "no state changed");
        let low = engine.view_cert_reply(0).expect("genesis").encode();
        let adoption = certs.on_reply(&mut engine, stranger, view, Ok(ViewCertResponse::Cert(low)));
        assert!(matches!(adoption, Ok(Some(CertAdoption::NotAhead))), "{adoption:?}");
        assert_eq!(certs.penalty(&stranger), 1, "a low reply costs nothing");
    }
}

#[cfg(test)]
mod gap_tests {
    use super::*;
    use std::time::Duration;

    /// Finding 1, end to end over the real limiter: the R3(a) ask, sent
    /// 0.3 s after the own Timeout, loses (the server holds no TC yet:
    /// `RESOURCE_UNAVAILABLE`). The 1 s R3(b) ask would fall inside the
    /// server's one reply per member per second and be dropped; the client
    /// delays it to 1.35 s instead, and it brings the TC.
    #[test]
    fn the_r3b_ask_after_a_lost_r3a_ask_is_answered() {
        let (mut client_engine, _rx_c) = tests_support::vector_engine(0);
        let (mut server_engine, _rx_s) = tests_support::vector_engine(1);
        let (client_peer, server_peer) = (PeerId::random(), PeerId::random());
        let mut client = ViewCerts::default();
        client.enable(client_engine.current_view(), [server_peer]);
        let mut server = ViewCerts::default();
        server.enable(server_engine.current_view(), [client_peer]);
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let view = client_engine.current_view();

        assert!(client.on_own_timeout(view, t0, t0 + Duration::from_secs(60), &[], 4).is_empty());
        assert!(client.on_peer_up(&server_peer, t0 + ms(300)), "R3(a)");
        let lost = server.answer(&server_engine, &client_peer, view, t0 + ms(300)).expect("answered");
        assert_eq!(lost, ViewCertResponse::Unavailable, "the R3(a) ask loses");
        assert!(matches!(client.on_reply(&mut client_engine, server_peer, view, Ok(lost)), Ok(None)));

        // The others form the TC (here: the server takes it).
        let tc = tests_support::vector_body("kind3_tc_epoch_boundary");
        assert_eq!(server_engine.process_view_cert(&tc).expect("adopt"), CertAdoption::Entered);
        // Asked at 1 s, the server would drop it.
        let mut probe = ViewCerts::default();
        probe.enable(0, [client_peer]);
        assert!(probe.answer(&server_engine, &client_peer, view, t0 + ms(300)).is_ok());
        assert_eq!(probe.answer(&server_engine, &client_peer, view, t0 + ms(1_000)), Err(NoReply::PeerLimit));

        assert!(client.due(t0 + ms(1_000), &[server_peer], 4).is_empty(), "delayed, not sent into the limit");
        let at = client.next_due().expect("the delayed ask");
        assert_eq!(at, t0 + ms(1_350));
        assert_eq!(client.due(at, &[server_peer], 4), vec![server_peer]);
        let reply = server.answer(&server_engine, &client_peer, view, at).expect("within the limit");
        assert!(matches!(reply, ViewCertResponse::Cert(_)));
        assert!(matches!(client.on_reply(&mut client_engine, server_peer, view, Ok(reply)), Ok(Some(CertAdoption::Entered))));
        assert_eq!(client_engine.current_view(), 201, "VAT(200)");
    }
}

#[cfg(test)]
mod tests_support {
    use n42_h2_consensus::{ConsensusEngine, EngineOutput, ValidatorInfo, ValidatorSet, VoteRules};
    use n42_h2_primitives::consensus::H2V4ChainIdentity;
    use n42_h2_primitives::BlsSecretKey;

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../../h2-wire/testdata/view_cert_vectors.json")).expect("vectors")
    }

    /// A response vector's body.
    pub(super) fn vector_body(name: &str) -> Vec<u8> {
        let v = vectors();
        hex::decode(v["responses"][name]["body"].as_str().expect("body").trim_start_matches("0x")).expect("hex")
    }

    /// Member `me` of the `view_cert` vectors' set (their keys, identity and
    /// rules: tenure 8, rotate-on-timeout, epoch 200), Profile 1.
    pub(super) fn vector_engine(me: u32) -> (ConsensusEngine, tokio::sync::mpsc::Receiver<EngineOutput>) {
        let v = vectors();
        let keys: Vec<BlsSecretKey> = (0..4u8)
            .map(|i| {
                let ikm = alloy_primitives::keccak256([b"n42-v14-vector-key".as_slice(), &[i]].concat());
                BlsSecretKey::key_gen(&ikm.0).expect("key")
            })
            .collect();
        let infos: Vec<ValidatorInfo> = keys
            .iter()
            .enumerate()
            .map(|(i, key)| ValidatorInfo {
                address: alloy_primitives::Address::with_last_byte(i as u8),
                bls_public_key: key.public_key(),
                p2p_peer_id: None,
            })
            .collect();
        let (tx, rx) = tokio::sync::mpsc::channel(1024);
        let mut engine = ConsensusEngine::new(me, keys[me as usize].clone(), ValidatorSet::new(&infos, 1), 60_000, 120_000, tx);
        let genesis = hex::decode(v["genesis_hash"].as_str().expect("genesis").trim_start_matches("0x")).expect("hex");
        engine.enable_h2_v4_signing(H2V4ChainIdentity {
            chain_id: v["chain_id"].as_u64().expect("chain"),
            genesis_hash: alloy_primitives::B256::from_slice(&genesis),
        });
        engine.set_vote_rules(VoteRules::PROFILE1);
        engine.set_leader_tenure(v["rules"]["leader_tenure"].as_u64().expect("tenure"));
        engine.set_rotate_on_timeout(Some(0), v["rules"]["epoch_length"].as_u64().expect("epoch"));
        (engine, rx)
    }

    /// A Profile-1 engine of a four-member set at its start (view 0 or 1),
    /// with its output receiver.
    pub(super) fn engine() -> (ConsensusEngine, tokio::sync::mpsc::Receiver<EngineOutput>) {
        let keys: Vec<BlsSecretKey> =
            (1..=4u8).map(|seed| BlsSecretKey::key_gen(&[seed; 32]).expect("key")).collect();
        let infos: Vec<ValidatorInfo> = keys
            .iter()
            .enumerate()
            .map(|(i, key)| ValidatorInfo {
                address: alloy_primitives::Address::with_last_byte(i as u8 + 1),
                bls_public_key: key.public_key(),
                p2p_peer_id: None,
            })
            .collect();
        let set = ValidatorSet::new(&infos, 1);
        let (tx, rx) = tokio::sync::mpsc::channel(1024);
        let identity = H2V4ChainIdentity { chain_id: 1143, genesis_hash: alloy_primitives::B256::repeat_byte(7) };
        let mut engine = ConsensusEngine::new(0, keys[0].clone(), set, 1000, 4000, tx);
        engine.enable_h2_v4_signing(identity);
        engine.set_vote_rules(VoteRules::PROFILE1);
        (engine, rx)
    }
}
