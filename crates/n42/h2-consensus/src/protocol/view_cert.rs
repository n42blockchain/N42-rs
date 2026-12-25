// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The TC-gap rule (`docs/spec/VIEW_CERT_V1.md`, `/rpc/view_cert/1`): a
//! member whose own Timeout(v) completed TC(v) on the others is never sent
//! that TC, so it pulls the certificate by request/response.
//!
//! - **Server** ([`ConsensusEngine::view_cert_reply`], R2): the highest
//!   certificate this node holds as valid, a QC or a TC, ranked by the view
//!   it lets the asker enter (`enter`: QC(v) → v + 1, TC(v) → VAT(v)), the
//!   QC on a tie; returned only when it enters above the asked view, else
//!   RESOURCE_UNAVAILABLE. Answered even under the E < S silence: the reply
//!   carries no new signature. Whom to answer is the node's: any connected
//!   peer, within the limits of [`super::view_cert_limit`].
//! - **Receipt** ([`ConsensusEngine::process_view_cert`], R4): the
//!   certificate goes through the functions gossip uses, not a copy: a QC
//!   through the QC view jump of a future-view message
//!   (`jump_by_carried_qc`: the Vote domain for kind 1 as a PrepareQC, the
//!   Commit domain over the carried changes_hash for kind 2 as a Decide),
//!   a TC through the road of a piggybacked TC (`adopt_tc_certificate`:
//!   its exact view's set, its high QC, lock, highest TC, `VAT`). Both
//!   verify only what would move the view, raise the lock and enter the
//!   view journalled with the certificate; neither signs anything. A reply
//!   that does not move the view only raises the lock (AM38 item 1, as a
//!   stale NewView or PrepareQC does) and costs its sender nothing; one
//!   that fails decoding or verification against a known set is
//!   [`CertAdoption::Forged`], one misbehaviour of its sender.
//! - **Asking** ([`ViewCertSchedule`], R3): (a) while still in its start
//!   view, once AM42 has announced its Timeout there, each peer as soon as
//!   its connection is up, once; when AM42 announces nothing there (a CP1
//!   anchor start below its floor, a restart that already voted), every
//!   peer already connected at once and each later one as it comes up
//!   ([`ViewCertSchedule::on_start_without_timeout`]); (b) after each own Timeout(v), every
//!   connected peer offered at 1 s, 3 s and 7 s, then every 8 s, while
//!   still in `v` and before the armed timeout of `v`. Any view advance
//!   cancels every pending ask. The peers offered are every connected
//!   member plus at most `n` connected peers not yet mapped to a member,
//!   rotating across steps ([`UnmappedRotation`], draft 5).

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use n42_h2_primitives::consensus::{EntryCertificate, ViewNumber};
use n42_h2_wire::view_cert::ViewCertReply;
use n42_h2_wire::view_report::ViewReportCert;

use super::state_machine::ConsensusEngine;
use crate::wire_bridge;

/// What a certificate received outside the normal message flow did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertAdoption {
    /// It verified and the node entered the view it leads to.
    Entered,
    /// It cannot move the view (`enter(cert) <= current view`): ignored
    /// without penalty (its QC may still raise the lock, AM38 item 1).
    NotAhead,
    /// No validator set is known for its view: unchecked, not the sender's
    /// fault.
    UnknownSet,
    /// Its QC (a TC's HighQC) is of a view inside `--consensus.void-views`:
    /// unused, and not the sender's fault.
    Void,
    /// It does not decode canonically, or does not verify against its
    /// view's known set: one misbehaviour of the sender.
    Forged(String),
}

impl CertAdoption {
    /// Whether the node entered a later view.
    pub const fn entered(&self) -> bool {
        matches!(self, Self::Entered)
    }
}

/// The signing domain a carried QC is checked in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CarriedQc {
    /// The Vote domain (a PrepareQC; a `view_cert/1` kind 1).
    Vote,
    /// The Commit domain over this changes hash (a Decide; a kind 2).
    Commit(B256),
    /// Either domain, the Commit one under the cached changes hash (a
    /// proposal's justify, a Timeout's or NewView's high QC).
    AnyDomain,
}

impl ConsensusEngine {
    /// R2: the reply to a `view_cert/1` request for `view`: the maximal
    /// QC or TC this node holds (`enter()`, then the view, then the QC) when
    /// it enters above `view`; `None` is RESOURCE_UNAVAILABLE. A
    /// certificate whose QC (a TC's HighQC) verifies in no domain cannot be
    /// sent as a kind and is passed over for the next best. Not silenced by
    /// E < S, and records nothing. A restored entry certificate that is held
    /// back ([`Self::withheld_entry`]) is not among those held. A reply need
    /// not move the asker: see [`Self::can_lead_out_of`].
    pub fn view_cert_reply(&self, view: ViewNumber) -> Option<ViewCertReply> {
        self.best_view_cert(view).map(|(_, reply)| reply)
    }

    /// Whether the reply this node gives a member in `view` takes it out of
    /// `view`. This is the question for whoever stays silent because a
    /// certificate is the answer: with a TC whose HighQC is of
    /// exactly `view` there is a reply, and the member stays where it is.
    pub fn can_lead_out_of(&self, view: ViewNumber) -> bool {
        self.best_view_cert(view).is_some_and(|(cert, _)| cert.leads_out_of(view, self.vat()))
    }

    /// The certificate of [`Self::view_cert_reply`] and its reply.
    fn best_view_cert(&self, view: ViewNumber) -> Option<(EntryCertificate, ViewCertReply)> {
        #[cfg(test)]
        self.entry.replies_looked_for.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let vat = self.vat();
        let mut held: Vec<EntryCertificate> =
            self.held_certificates().into_iter().filter(|cert| !matches!(cert, EntryCertificate::Jc(_))).collect();
        while !held.is_empty() {
            let index = (0..held.len()).reduce(|best, i| if held[i].ranks_above(&held[best], vat) { i } else { best })?;
            let best = held.swap_remove(index);
            if best.enter(vat) <= view {
                return None;
            }
            if let Some((wire, changes_hash)) = self.report_wire_cert(&best)
                && let Ok(reply) = ViewCertReply::new(&wire, changes_hash)
            {
                return Some((best, reply));
            }
            tracing::warn!(target: "n42::cl::view_cert", kind = best.kind_name(), view = best.view(),
                "a held certificate cannot be sent; answering with the next best");
        }
        None
    }

    /// R4: a `view_cert/1` reply body, through the gossip functions (see
    /// the module). Returns what it did; an error is a local fault only
    /// (the journal write of the view entry).
    pub fn process_view_cert(&mut self, body: &[u8]) -> crate::ConsensusResult<CertAdoption> {
        let decoded = ViewCertReply::decode(body).and_then(|reply| reply.decode_cert().map(|cert| (reply, cert)));
        let (reply, cert) = match decoded {
            Ok(decoded) => decoded,
            Err(err) => return Ok(CertAdoption::Forged(format!("{}: {err}", err.check()))),
        };
        let named = match &cert {
            ViewReportCert::VoteQc(qc) | ViewReportCert::CommitQc(qc) => qc.view,
            ViewReportCert::Tc(tc) => tc.high_qc.view,
            ViewReportCert::Jc(_) => 0,
        };
        if self.refuses_view(named) {
            return Ok(CertAdoption::Void);
        }
        let adoption = match &cert {
            ViewReportCert::VoteQc(wire) | ViewReportCert::CommitQc(wire) => {
                // Decoded against the set of the QC's own view; with none
                // known the reply cannot be checked yet: dropped, never a
                // penalty (the next ask retries).
                if matches!(cert, ViewReportCert::CommitQc(_))
                    && let Err(err) = self.signing_profile.check_changes_hash(reply.changes_hash)
                {
                    return Ok(CertAdoption::Forged(format!("changes_hash: {err}")));
                }
                let Some(set) = self.epoch_manager.known_validator_set_for_view(wire.view) else {
                    return Ok(CertAdoption::UnknownSet);
                };
                let n = set.len() as usize;
                let qc = match wire_bridge::qc_to_engine(wire, n, "view_cert QC") {
                    Ok(qc) => qc,
                    Err(err) => return Ok(CertAdoption::Forged(format!("QC: {err}"))),
                };
                if qc.view == 0 {
                    return Ok(CertAdoption::NotAhead);
                }
                let carried = if matches!(cert, ViewReportCert::CommitQc(_)) {
                    // The hash was checked above (H2-v4: zero only).
                    CarriedQc::Commit(reply.changes_hash)
                } else {
                    CarriedQc::Vote
                };
                let adoption = self.jump_by_carried_qc(&qc, carried, qc.view, "view_cert QC")?;
                self.unauthenticated = None;
                if adoption == CertAdoption::NotAhead {
                    // AM38 item 1: a QC that cannot move the view (below it)
                    // may still raise the lock, as a late PrepareQC's does.
                    self.adopt_qc_by(&qc, super::adoption::QcCarrier::AboveView)?;
                }
                adoption
            }
            ViewReportCert::Tc(wire) => {
                // Before any decode against a set and any pairing.
                if let Err(err) = self.signing_profile.check_changes_hash(reply.changes_hash) {
                    return Ok(CertAdoption::Forged(format!("changes_hash: {err}")));
                }
                let Some(set) = self.epoch_manager.known_validator_set_for_view(wire.view) else {
                    return Ok(CertAdoption::UnknownSet);
                };
                let n = set.len() as usize;
                let tc = match wire_bridge::tc_to_engine(wire, n) {
                    Ok(tc) => tc,
                    // The HighQC is decoded at the TC's set size: when its own
                    // view's set is unknown or of another size the failure is
                    // this node's uncertainty, not the sender's fault.
                    Err(_)
                        if wire.high_qc.view != 0
                            && self
                                .epoch_manager
                                .known_validator_set_for_view(wire.high_qc.view)
                                .is_none_or(|high| high.len() as usize != n) =>
                    {
                        return Ok(CertAdoption::UnknownSet);
                    }
                    Err(err) => return Ok(CertAdoption::Forged(format!("TC: {err}"))),
                };
                let adoption = self.adopt_tc_certificate(&tc, Some(reply.changes_hash), "view_cert TC")?;
                if adoption == CertAdoption::NotAhead {
                    // AM38 item 1: as a stale NewView's TC, its high QC may
                    // still raise the lock. AM48 1.3: a stale TC (VAT <= V)
                    // moves no view by itself; its HighQC is a 1.2 source
                    // judged by the TC's own view (the TC's signature does
                    // not cover the HighQC): in place at or below the view,
                    // the view after it above. The reply moves the node only
                    // by a fresh TC or a QC above the view.
                    if self.adopt_qc_by(&tc.high_qc, super::adoption::QcCarrier::AtOrBelowView)?
                        == super::adoption::QcAdoption::Entered
                    {
                        return Ok(CertAdoption::Entered);
                    }
                }
                adoption
            }
            ViewReportCert::Jc(_) => CertAdoption::Forged("unknown_kind: cert_kind 4".into()),
        };
        Ok(adoption)
    }
}

/// When to ask after an own Timeout (R3(b)): 1 s, 3 s, 7 s after it.
pub const VIEW_CERT_ASK_AT: [Duration; 3] = [Duration::from_secs(1), Duration::from_secs(3), Duration::from_secs(7)];
/// Then every 8 s while still in the view.
pub const VIEW_CERT_ASK_EVERY: Duration = Duration::from_secs(8);
/// The least time between two asks to one member: the server answers each
/// member at most once a second (R2), so an ask sooner than that would be
/// dropped. An early ask is delayed to this point, never skipped (gov5
/// uses the same 1.05 s).
pub const VIEW_CERT_MIN_GAP: Duration = Duration::from_millis(1_050);

/// The offset of scheduled ask `step` from the own Timeout.
fn ask_offset(step: u32) -> Duration {
    match VIEW_CERT_ASK_AT.get(step as usize) {
        Some(at) => *at,
        None => VIEW_CERT_ASK_AT[2] + VIEW_CERT_ASK_EVERY * (step - 2),
    }
}

/// The R3 client schedule. `P` is the transport's peer identity. Pure: the
/// caller tells it the view, its own Timeouts and members coming up, and
/// asks it what is due; at most one request per member per scheduled ask
/// comes out of it.
#[derive(Debug)]
pub struct ViewCertSchedule<P> {
    /// The view the node is in, as last told.
    view: ViewNumber,
    /// R3(a): the start view, until the node leaves it.
    start_view: Option<ViewNumber>,
    /// R3(a) is open: AM42 announced an own Timeout in the start view.
    start_open: bool,
    /// Peers asked under R3(a); a peer leaves it when its connection goes
    /// ([`Self::forget_peer`]), so it is bounded by the connections.
    start_asked: HashSet<P>,
    /// R3(a) has opened once: it never runs again.
    start_ran: bool,
    /// R3(b): the own Timeout the asks count from.
    timeout_at: Option<Instant>,
    /// R3(b): the armed timeout of the view at that Timeout.
    deadline: Option<Instant>,
    /// R3(b): scheduled asks made since `timeout_at`.
    step: u32,
    /// When each peer was last asked (any view): asks to one peer are at
    /// least [`VIEW_CERT_MIN_GAP`] apart. An entry that old constrains
    /// nothing and is pruned on every call that carries the time, so the map
    /// holds only the peers asked within the gap.
    last_asked: HashMap<P, Instant>,
    /// Asks delayed to keep that gap, and when each is due. Dropped on a
    /// view change, or when the peer is no longer connected.
    delayed: HashMap<P, Instant>,
}

impl<P: Eq + Hash + Clone> ViewCertSchedule<P> {
    /// A schedule for a node starting in `start_view`.
    pub fn new(start_view: ViewNumber) -> Self {
        Self {
            view: start_view,
            start_view: Some(start_view),
            start_open: false,
            start_asked: HashSet::new(),
            start_ran: false,
            timeout_at: None,
            deadline: None,
            step: 0,
            last_asked: HashMap::new(),
            delayed: HashMap::new(),
        }
    }

    /// R3(a) is bound to the view AM42 announces in, not to the view the
    /// schedule was built in: a node may enter another view first (the
    /// catch-up's lock-based entry). Restarts R3(a) for `view` unless it
    /// already ran.
    pub fn on_announce(&mut self, view: ViewNumber) {
        self.on_view(view);
        if !self.start_ran {
            self.start_view = Some(view);
        }
    }

    /// Drops the gap entries that no longer constrain anything.
    fn prune(&mut self, now: Instant) {
        self.last_asked.retain(|_, last| now.saturating_duration_since(*last) < VIEW_CERT_MIN_GAP);
    }

    /// A peer's connection went: it leaves R3(a)'s asked set (asked again
    /// under R3(a) if it comes back while that is open) and any delayed ask
    /// to it is dropped.
    pub fn forget_peer(&mut self, peer: &P) {
        self.start_asked.remove(peer);
        self.delayed.remove(peer);
    }

    /// Asks `peer` at `now` if the gap allows (recording it), else delays
    /// the ask to the end of the gap. Returns whether it is asked now.
    fn ask_or_delay(&mut self, peer: &P, now: Instant) -> bool {
        if let Some(at) = self.last_asked.get(peer).map(|last| *last + VIEW_CERT_MIN_GAP)
            && at > now
        {
            let due = self.delayed.entry(peer.clone()).or_insert(at);
            *due = (*due).min(at);
            return false;
        }
        self.delayed.remove(peer);
        self.last_asked.insert(peer.clone(), now);
        true
    }

    /// The node is in `view`. Any change cancels every pending ask (R3) and
    /// closes R3(a) for good. Returns whether anything was cancelled.
    pub fn on_view(&mut self, view: ViewNumber) -> bool {
        if view == self.view {
            return false;
        }
        self.view = view;
        let pending = self.timeout_at.is_some() || self.start_open;
        self.timeout_at = None;
        self.deadline = None;
        self.step = 0;
        self.start_view = None;
        self.start_open = false;
        self.start_asked.clear();
        let pending = pending || !self.delayed.is_empty();
        self.delayed.clear();
        pending
    }

    /// An own Timeout for `view` went out at `now` (the local timer, the
    /// AM33(b) f + 1 join, AM42, or a repeat), with the view's timer armed
    /// to `deadline`. Starts R3(b) over from `now`; in the start view it
    /// also opens R3(a). Returns the members of `connected` to ask at once
    /// under R3(a) (each once).
    pub fn on_own_timeout(&mut self, view: ViewNumber, now: Instant, deadline: Instant, connected: &[P]) -> Vec<P> {
        self.on_view(view);
        self.prune(now);
        self.timeout_at = Some(now);
        self.deadline = Some(deadline);
        self.step = 0;
        if self.start_view == Some(view) {
            return self.open_start(now, connected);
        }
        Vec::new()
    }

    /// R3(a) without an own Timeout: the node settled in its start `view`
    /// and AM42 announced nothing there (a CP1 anchor start below the vote
    /// floor, or a restart that already voted in the view: "already voted
    /// in this view; no Timeout"). Peers whose connection came up before
    /// this were not asked ([`Self::on_member_up`] waits for R3(a) to
    /// open), so every peer of `connected` is asked now, each once, and
    /// R3(a) stays open for peers that come up later. Does nothing unless
    /// the node is still in its start view and R3(a) never opened (an own
    /// Timeout in the start view opens it through [`Self::on_own_timeout`]).
    pub fn on_start_without_timeout(&mut self, view: ViewNumber, now: Instant, connected: &[P]) -> Vec<P> {
        if self.start_ran || self.view != view || self.start_view != Some(view) {
            return Vec::new();
        }
        self.prune(now);
        self.open_start(now, connected)
    }

    /// Opens R3(a) and asks every peer of `connected` not yet asked under it.
    fn open_start(&mut self, now: Instant, connected: &[P]) -> Vec<P> {
        self.start_open = true;
        self.start_ran = true;
        let fresh: Vec<P> =
            connected.iter().filter(|peer| self.start_asked.insert((*peer).clone())).cloned().collect();
        fresh.into_iter().filter(|peer| self.ask_or_delay(peer, now)).collect()
    }

    /// R3(a): a member's connection came up (or it became known as a
    /// member). Whether to ask it now: R3(a) is open and it was not asked
    /// under it yet.
    pub fn on_member_up(&mut self, peer: &P, now: Instant) -> bool {
        self.prune(now);
        self.start_open
            && self.start_view == Some(self.view)
            && self.start_asked.insert(peer.clone())
            && self.ask_or_delay(peer, now)
    }

    /// When the next R3(b) ask is due: the scheduled one, or a delayed one.
    pub fn next_due(&self) -> Option<Instant> {
        let scheduled = self.next_scheduled();
        let delayed = self.delayed.values().min().copied().filter(|at| self.deadline.is_none_or(|end| *at < end));
        match (scheduled, delayed) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn next_scheduled(&self) -> Option<Instant> {
        let at = self.timeout_at? + ask_offset(self.step);
        (at < self.deadline?).then_some(at)
    }

    /// The asks due at `now`, one ask step. `members` are the connected
    /// members; `unmapped` the connected peers not mapped to a member, in
    /// the order to offer them (the rotation's). On a scheduled R3(b) ask
    /// every member is asked once (advancing to the next ask); any delayed
    /// ask whose gap has passed goes out if its peer is still connected
    /// (one that is not is dropped). At most `n` unmapped peers are asked
    /// per step: ripened delayed ones first, then, on a scheduled ask, the
    /// next of `unmapped`; a ripened one over the budget is deferred to the
    /// next scheduled ask (dropped when there is none). A peer asked less
    /// than [`VIEW_CERT_MIN_GAP`] ago is delayed, not skipped.
    pub fn due(&mut self, now: Instant, members: &[P], unmapped: &[P], n: usize) -> Vec<P> {
        self.prune(now);
        let scheduled = self.next_scheduled().is_some_and(|at| at <= now);
        if scheduled {
            // A late wake-up skips the asks it slept through: one request
            // per peer per ask, never a burst.
            while self.next_scheduled().is_some_and(|at| at <= now) {
                self.step += 1;
            }
        }
        let mut candidates: Vec<P> = if scheduled { members.to_vec() } else { Vec::new() };
        let mut budget = n;
        let mut ripe: Vec<(P, Instant)> =
            self.delayed.iter().filter(|(_, at)| **at <= now).map(|(peer, at)| (peer.clone(), *at)).collect();
        // Oldest first, so a deferral falls on the youngest.
        ripe.sort_by_key(|(_, at)| *at);
        let next = self.next_scheduled();
        for (peer, _) in ripe {
            self.delayed.remove(&peer);
            if members.contains(&peer) {
                if !candidates.contains(&peer) {
                    candidates.push(peer);
                }
            } else if unmapped.contains(&peer) {
                if budget > 0 {
                    budget -= 1;
                    candidates.push(peer);
                } else if let Some(at) = next {
                    self.delayed.insert(peer, at);
                }
            }
            // Neither: no longer connected; dropped.
        }
        if scheduled {
            for peer in unmapped {
                if budget == 0 {
                    break;
                }
                if !candidates.contains(peer) {
                    budget -= 1;
                    candidates.push(peer.clone());
                }
            }
        }
        candidates.into_iter().filter(|peer| self.ask_or_delay(peer, now)).collect()
    }

    /// Entries held per peer: R3(a)'s asked set, the gap map and the
    /// delayed asks (diagnostics, tests).
    pub fn held(&self) -> usize {
        self.start_asked.len() + self.last_asked.len() + self.delayed.len()
    }

    /// The view the schedule is for.
    pub const fn view(&self) -> ViewNumber {
        self.view
    }
}

/// R3 (draft 5): each ask step also goes to at most `n` connected peers
/// not yet mapped to a member, rotating through them across steps: the
/// least recently asked first (never asked before all), ties in the
/// caller's order.
#[derive(Debug)]
pub struct UnmappedRotation<P> {
    /// Ask steps that asked an unmapped peer so far.
    step: u64,
    /// The step each unmapped peer was last asked in.
    last: HashMap<P, u64>,
}

impl<P> Default for UnmappedRotation<P> {
    fn default() -> Self {
        Self { step: 0, last: HashMap::new() }
    }
}

impl<P: Eq + Hash + Clone> UnmappedRotation<P> {
    /// The unmapped peers to offer one ask step: at most `n` of `unmapped`
    /// (the connected peers not mapped to a member), least recently asked
    /// first. Forgets peers no longer in `unmapped`, so the memory is
    /// bounded by the connections.
    pub fn pick(&mut self, unmapped: &[P], n: usize) -> Vec<P> {
        self.last.retain(|peer, _| unmapped.contains(peer));
        let mut order: Vec<&P> = unmapped.iter().collect();
        order.sort_by_key(|peer| self.last.get(*peer).copied().unwrap_or(0));
        order.into_iter().take(n).cloned().collect()
    }

    /// The unmapped peers one ask step actually asked.
    pub fn asked<'a>(&mut self, peers: impl IntoIterator<Item = &'a P>)
    where
        P: 'a,
    {
        let mut peers = peers.into_iter().peekable();
        if peers.peek().is_none() {
            return;
        }
        self.step += 1;
        for peer in peers {
            self.last.insert(peer.clone(), self.step);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    /// Every ask over a 60 s armed timeout: 1, 3, 7, 15, 23, 31, 39, 47, 55
    /// -- nine, at most one per member each, never two within a second.
    #[test]
    fn the_r3b_schedule_is_1_3_7_then_every_8_bounded_by_the_armed_timeout() {
        let mut s = ViewCertSchedule::<u32>::new(1);
        s.on_view(5);
        let t0 = Instant::now();
        assert!(s.on_own_timeout(5, t0, t0 + secs(60), &[1, 2]).is_empty(), "not the start view: no R3(a)");
        let mut asked_at = Vec::new();
        let mut now = t0;
        while now < t0 + secs(70) {
            let asks = s.due(now, &[1, 2, 3], &[], 0);
            if !asks.is_empty() {
                assert_eq!(asks, vec![1, 2, 3], "one request per member per ask");
                asked_at.push((now - t0).as_millis() as u64);
            }
            now += Duration::from_millis(100);
        }
        assert_eq!(asked_at, vec![1_000, 3_000, 7_000, 15_000, 23_000, 31_000, 39_000, 47_000, 55_000]);
        assert!(asked_at.len() <= 10, "at most ten per member over a 60 s view");
        assert_eq!(s.next_due(), None, "nothing past the armed timeout");
    }

    #[test]
    fn a_short_armed_timeout_bounds_the_asks() {
        let mut s = ViewCertSchedule::<u32>::new(3);
        let t0 = Instant::now();
        s.on_own_timeout(3, t0, t0 + secs(4), &[]);
        assert!(s.due(t0 + Duration::from_millis(999), &[1], &[], 0).is_empty(), "not before 1 s");
        assert_eq!(s.due(t0 + secs(1), &[1], &[], 0), vec![1]);
        assert_eq!(s.due(t0 + secs(3), &[1], &[], 0), vec![1]);
        assert_eq!(s.next_due(), None, "7 s is past the 4 s timer");
        // The timer fires and the Timeout repeats: the schedule starts over.
        let t1 = t0 + secs(4);
        s.on_own_timeout(3, t1, t1 + secs(8), &[]);
        assert_eq!(s.next_due(), Some(t1 + secs(1)));
    }

    #[test]
    fn a_view_advance_cancels_every_pending_ask() {
        let mut s = ViewCertSchedule::<u32>::new(7);
        let t0 = Instant::now();
        s.on_own_timeout(7, t0, t0 + secs(60), &[1]);
        assert!(s.next_due().is_some());
        assert!(s.on_view(8), "a pending ask was cancelled");
        assert_eq!(s.next_due(), None);
        assert!(s.due(t0 + secs(1), &[1, 2], &[], 0).is_empty(), "no retry after the advance");
        assert!(!s.on_member_up(&5, t0), "R3(a) closed with the start view");
        assert!(!s.on_view(8), "same view: nothing to cancel");
    }

    #[test]
    fn a_late_wake_up_sends_one_ask_not_a_burst() {
        let mut s = ViewCertSchedule::<u32>::new(2);
        let t0 = Instant::now();
        s.on_own_timeout(2, t0, t0 + secs(60), &[]);
        assert_eq!(s.due(t0 + secs(8), &[1], &[], 0), vec![1], "1, 3 and 7 s all slept through: one ask");
        assert_eq!(s.next_due(), Some(t0 + secs(15)));
    }

    /// R3(a): nothing before AM42's Timeout; then every connected member at
    /// once and each later member as it comes up, each once, only while
    /// still in the start view.
    #[test]
    fn r3a_asks_each_member_once_as_it_comes_up_after_the_am42_timeout() {
        let mut s = ViewCertSchedule::<u32>::new(12);
        let t0 = Instant::now();
        assert!(!s.on_member_up(&1, t0), "AM42 has not announced a Timeout yet");
        assert_eq!(s.on_own_timeout(12, t0, t0 + secs(30), &[2, 3]), vec![2, 3]);
        assert!(s.on_member_up(&1, t0), "a member whose connection comes up later");
        assert!(!s.on_member_up(&1, t0), "once per member");
        assert!(!s.on_member_up(&2, t0), "already asked");
        // A repeat Timeout in the start view asks no one twice under (a).
        assert!(s.on_own_timeout(12, t0 + secs(30), t0 + secs(60), &[1, 2, 3]).is_empty());
        s.on_view(13);
        assert!(!s.on_member_up(&4, t0), "left the start view: (a) is over");
        assert!(s.on_own_timeout(13, t0, t0 + secs(30), &[4]).is_empty(), "(a) never reopens");
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// Asks to one member are at least 1.05 s apart: an R3(a) ask 0.3 s
    /// after the Timeout delays the 1 s R3(b) ask to 1.35 s (the server
    /// would drop it as within its 1/s), it is not skipped, and the 3 s ask
    /// keeps its time.
    #[test]
    fn an_ask_within_the_gap_is_delayed_not_skipped() {
        let mut s = ViewCertSchedule::<u32>::new(4);
        let t0 = Instant::now();
        assert!(s.on_own_timeout(4, t0, t0 + secs(60), &[]).is_empty());
        assert!(s.on_member_up(&1, t0 + ms(300)));
        assert_eq!(s.due(t0 + secs(1), &[1, 2], &[], 0), vec![2], "member 1 waits out its gap");
        assert_eq!(s.next_due(), Some(t0 + ms(1_350)));
        assert!(s.due(t0 + ms(1_349), &[1, 2], &[], 0).is_empty());
        assert_eq!(s.due(t0 + ms(1_350), &[1, 2], &[], 0), vec![1]);
        assert_eq!(s.next_due(), Some(t0 + secs(3)));
        assert_eq!(s.due(t0 + secs(3), &[1, 2], &[], 0), vec![1, 2]);
        // A repeat Timeout at 3 s restarts (b): its 1 s ask (4 s) is within
        // member 1's gap and is delayed to 4.05 s, then a view advance
        // drops the delayed ask.
        s.on_own_timeout(4, t0 + secs(3), t0 + secs(60), &[]);
        assert!(s.due(t0 + secs(4), &[1], &[], 0).is_empty(), "1 was asked at 3 s");
        assert_eq!(s.next_due(), Some(t0 + ms(4_050)));
        assert!(s.on_view(5), "a delayed ask counts as pending");
        assert_eq!(s.next_due(), None, "a delayed ask is dropped on a view advance");
    }

    /// 10,000 distinct peers come up in the start view, are asked under
    /// R3(a) and go again: the gap map keeps only the last 1.05 s and the
    /// R3(a) set only the connected peers.
    #[test]
    fn peer_id_churn_leaves_the_schedule_maps_bounded() {
        let mut s = ViewCertSchedule::<u32>::new(4);
        let t0 = Instant::now();
        assert!(s.on_own_timeout(4, t0, t0 + secs(3_600), &[]).is_empty());
        let mut most = 0;
        for i in 0..10_000u32 {
            let now = t0 + ms(u64::from(i));
            assert!(s.on_member_up(&i, now), "peer {i} asked under R3(a)");
            if i >= 50 {
                s.forget_peer(&(i - 50)); // connected for 50 ms
            }
            most = most.max(s.held());
        }
        // Peers asked within the last 1.05 s, plus the 50 still connected.
        assert!(most <= 1_050 + 51, "held {most}");
        assert!(s.start_asked.len() <= 50 && s.last_asked.len() <= 1_050);
    }

    /// Ripened delayed asks to unmapped peers count against the step's `n`
    /// (the excess deferred to the next scheduled ask), and one to a peer
    /// no longer connected is dropped.
    #[test]
    fn ripened_unmapped_asks_count_against_n_and_disconnected_ones_drop() {
        let (a, b, c, d, e, x) = (1u32, 2, 3, 4, 5, 9);
        let mut s = ViewCertSchedule::<u32>::new(4);
        let t0 = Instant::now();
        assert!(s.on_own_timeout(4, t0, t0 + secs(60), &[]).is_empty());
        for peer in [a, b, c, x] {
            assert!(s.on_member_up(&peer, t0 + ms(500)));
        }
        // The 1 s step offers all four: all inside their gap, delayed.
        assert!(s.due(t0 + secs(1), &[], &[a, b, c, x], 4).is_empty());
        assert_eq!(s.delayed.len(), 4);
        // Slept until the 3 s step: a, b, c ripe (x is gone), n = 2.
        let ask = s.due(t0 + secs(3), &[], &[d, e, a, b, c], 2);
        assert_eq!(ask.len(), 2, "at most n unmapped per step: {ask:?}");
        assert!(ask.iter().all(|p| [a, b, c].contains(p)), "ripened first: {ask:?}");
        assert!(!s.delayed.contains_key(&x), "not connected: dropped");
        let deferred: Vec<u32> = s.delayed.keys().copied().collect();
        assert_eq!(deferred.len(), 1);
        assert_eq!(s.delayed[&deferred[0]], t0 + secs(7), "deferred to the next scheduled ask");
        // At 7 s the deferred one goes first, then one more of the offer.
        let ask = s.due(t0 + secs(7), &[], &[d, e, deferred[0]], 2);
        assert_eq!(ask, vec![deferred[0], d]);
    }

    /// Draft 5 rotation: at most `n` unmapped peers per step, least
    /// recently asked first, so successive steps cover every one.
    #[test]
    fn the_unmapped_rotation_offers_at_most_n_and_covers_all() {
        let mut r = UnmappedRotation::<u32>::default();
        let unmapped: Vec<u32> = (0..10).collect();
        let mut seen = HashSet::new();
        for _ in 0..3 {
            let pick = r.pick(&unmapped, 4);
            assert_eq!(pick.len(), 4);
            r.asked(&pick);
            seen.extend(pick);
        }
        assert_eq!(seen.len(), 10, "three steps of four cover ten");
        // A peer that left is forgotten; a new one comes first.
        let pick = r.pick(&[3, 11], 1);
        assert_eq!(pick, vec![11]);
        assert!(r.pick(&[], 4).is_empty());
    }

    /// R3(a) is bound to the view AM42 announces in: a node that entered
    /// another view first (catch-up) still asks under (a) there, once.
    #[test]
    fn r3a_is_bound_to_the_view_am42_announces_in() {
        let mut s = ViewCertSchedule::<u32>::new(5);
        let t0 = Instant::now();
        s.on_view(9);
        s.on_announce(9);
        assert_eq!(s.on_own_timeout(9, t0, t0 + secs(30), &[1]), vec![1]);
        assert!(s.on_member_up(&2, t0));
        s.on_view(10);
        s.on_announce(10);
        assert!(s.on_own_timeout(10, t0 + secs(2), t0 + secs(30), &[3]).is_empty(), "(a) runs once");
    }

    /// mxv2 Q3/Q6: a CP1 cold start whose AM42 announces no Timeout (below
    /// its floor). Its peers came up before R3(a) opened, so none was asked
    /// on connection; the start ask takes every one of them, once, and
    /// later connections are still asked under (a). A Timeout later in the
    /// start view asks nobody twice.
    #[test]
    fn a_start_without_an_own_timeout_asks_the_peers_already_connected_once() {
        let mut s = ViewCertSchedule::<u32>::new(281);
        let t0 = Instant::now();
        assert!(!s.on_member_up(&1, t0), "connection up before the start view settled");
        assert!(!s.on_member_up(&2, t0));
        s.on_announce(281);
        assert_eq!(s.on_start_without_timeout(281, t0 + ms(5), &[1, 2]), vec![1, 2]);
        assert!(!s.on_member_up(&1, t0 + ms(6)), "already asked at start");
        assert!(s.on_member_up(&3, t0 + ms(7)), "a later connection is asked under (a)");
        assert!(s.on_start_without_timeout(281, t0 + secs(2), &[1, 2, 3, 4]).is_empty(), "it runs once");
        // The timer's own Timeout later in the start view: (b) only.
        assert!(s.on_own_timeout(281, t0 + secs(12), t0 + secs(60), &[1, 2, 3]).is_empty());
        assert_eq!(s.next_due(), Some(t0 + secs(13)));
    }

    /// The start ask does nothing outside the start view, or once R3(a)
    /// opened on an own Timeout (an AM42 announcement that sent one).
    #[test]
    fn the_start_ask_runs_only_in_the_start_view_and_never_after_an_announced_timeout() {
        let t0 = Instant::now();
        let mut moved = ViewCertSchedule::<u32>::new(281);
        moved.on_view(282);
        assert!(moved.on_start_without_timeout(282, t0, &[1]).is_empty(), "left the start view");
        let mut stale = ViewCertSchedule::<u32>::new(281);
        assert!(stale.on_start_without_timeout(280, t0, &[1]).is_empty(), "not the view the node is in");
        let mut announced = ViewCertSchedule::<u32>::new(112);
        announced.on_announce(112);
        assert_eq!(announced.on_own_timeout(112, t0, t0 + secs(60), &[1, 2]), vec![1, 2]);
        assert!(announced.on_start_without_timeout(112, t0, &[1, 2, 3]).is_empty(), "AM42 already asked");
        assert!(announced.on_member_up(&3, t0), "3 is still asked once on its connection");
    }
}
