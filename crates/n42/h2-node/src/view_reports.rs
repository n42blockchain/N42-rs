// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-1 in the node (`docs/V14_SPEC_DRAFT.md`): serving signed view
//! reports, and, on a Profile-1 start with no journal and no operator floor,
//! collecting them until 2f + 1 counted replies of one round give N0 and the
//! vote floor `VAT(N0)` (`W0 + 2` at tenure 1).
//!
//! **Serving.** A request gets no reply at all (the channel is dropped, as
//! a v1.3 member's would be) unless: this node serves (Profile 1), it does
//! not abstain, it is not under the E < S silence, and the asking peer was not answered within the
//! last second (`PerPeerReplyLimit`). Any peer is answered; members (the
//! configured fleet's peers, the validator set's `p2p_peer_id`s and peers a
//! verified vote hello maps to a validator) are always tracked, strangers in
//! a bounded map that evicts its oldest entry, so a flood can neither evict
//! nor starve a member. No global limit ("Serve load"). The silence is
//! looked at before the limiter, so a silent node spends no peer's turn.
//!
//! After the safety halt (`crate::safety_halt`) the service answers none, also
//! after a restart: two conflicting commits prove that the quorum rules were
//! broken or that this node's chain is wrong, so its certificates are no base
//! for another member's floor. A halt because the own execution layer refuses
//! a committed block (`commit_invalid`) silences nothing: the certificates are
//! valid and S still holds.
//!
//! **Collecting.** Until a round completes the node keeps the v1.3
//! behaviour (Timeouts only). The floor goes through
//! `ConsensusEngine::set_vote_floor`, which persists it before it takes
//! effect and never lowers a floor in force; once set it is final for this
//! datadir (no later round runs). A reply that fails a forged check (1, 3,
//! 4) counts against the peer with the weight of one gossip Reject; this
//! build keeps that as a per-peer penalty count (logged,
//! [`ViewReports::penalty`]), since its `GossipSub` runs without peer scoring.

use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

use alloy_primitives::B256;
use n42_h2_consensus::protocol::view_report::{W0Collector, W0Outcome, VIEW_REPORT_ROUND_INTERVAL};
use n42_h2_consensus::protocol::view_report_limit::PerPeerReplyLimit;
use n42_h2_consensus::ConsensusEngine;
use n42_h2_net::PeerId;
use tracing::{debug, info, warn};

/// Why a request got no reply (for logs and tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoReply {
    /// Not serving (not Profile 1).
    NotServing,
    /// No vote record and no floor: nothing bounds what this key signed.
    Abstaining,
    /// The E < S silence: no journalled certificate enters the highest view
    /// this key may have signed in (the vote record's, or the vote floor).
    Silenced,
    /// The safety halt: a conflicting commit is proven here.
    SafetyHalt,
    /// Answered within the last second.
    Limited,
    /// Nothing the engine can report (off H2-v4, or a certificate it cannot
    /// encode).
    NothingToReport,
}

/// What the node does with view reports.
#[derive(Debug)]
pub struct ViewReports {
    /// Answer requests (a Profile-1 chain).
    serve: bool,
    /// One reply per peer per interval; members never evicted.
    limit: PerPeerReplyLimit<PeerId>,
    /// Collecting W0 (a Profile-1 start without journal or floor).
    collecting: Option<Collecting>,
    /// Forged replies per peer, each the weight of one gossip Reject.
    penalties: HashMap<PeerId, u32>,
    /// A completed round whose floor is not in force yet.
    due: Option<DueFloor>,
    /// The completed round, once its floor is in force.
    outcome: Option<W0Outcome>,
}

#[derive(Debug)]
struct DueFloor {
    outcome: W0Outcome,
    responders: String,
    round: u64,
}

impl Default for ViewReports {
    fn default() -> Self {
        Self {
            serve: false,
            limit: PerPeerReplyLimit::for_members(std::iter::empty()),
            collecting: None,
            penalties: HashMap::new(),
            due: None,
            outcome: None,
        }
    }
}

#[derive(Debug)]
struct Collecting {
    w0: W0Collector,
    next_round: Instant,
    /// The current round's counted members and the peers they answered on.
    responders: BTreeMap<u32, PeerId>,
    /// The highest view a counted report's certificate enters, over all rounds.
    reported_enter: u64,
}

impl ViewReports {
    /// Serves reports (Profile 1) to any peer; `members` (the configured
    /// fleet's peers, the set's `p2p_peer_id`s) are never evicted from the
    /// limiter; more are added by [`Self::add_member`].
    pub fn serve(&mut self, members: impl IntoIterator<Item = PeerId>) {
        self.serve = true;
        self.limit = PerPeerReplyLimit::for_members(members);
    }

    /// A peer known to be a member (a verified vote hello). Returns whether
    /// it is a member now (the set is capped at 4,096).
    pub fn add_member(&mut self, peer: PeerId) -> bool {
        self.limit.add_member(peer)
    }

    /// Whether `peer` is tracked as a member.
    pub fn is_member(&self, peer: &PeerId) -> bool {
        self.limit.is_member(peer)
    }

    /// Collects W0 from the peers: the node abstains until a round completes.
    pub fn collect(&mut self, engine: &ConsensusEngine) {
        self.collecting =
            Some(Collecting { w0: engine.w0_collector(), next_round: Instant::now(), responders: BTreeMap::new(), reported_enter: 0 });
    }

    /// Whether W0 is still being collected.
    pub const fn is_collecting(&self) -> bool {
        self.collecting.is_some()
    }

    /// When the next round is due, while collecting.
    pub fn next_round_at(&self) -> Option<Instant> {
        self.collecting.as_ref().map(|c| c.next_round)
    }

    /// The completed round, if any.
    pub const fn outcome(&self) -> Option<&W0Outcome> {
        self.outcome.as_ref()
    }

    /// Forged replies counted against `peer`.
    pub fn penalty(&self, peer: &PeerId) -> u32 {
        self.penalties.get(peer).copied().unwrap_or(0)
    }

    /// Starts a round when one is due: a fresh nonce from the CSPRNG, to
    /// every connected peer (a non-member's reply fails check 2). Returns the
    /// requests to send.
    pub fn due_round(&mut self, now: Instant, peers: &[PeerId]) -> Vec<(PeerId, B256)> {
        if self.due.is_some() {
            return Vec::new();
        }
        let Some(c) = self.collecting.as_mut().filter(|c| c.next_round <= now) else {
            return Vec::new();
        };
        if peers.len() < c.w0.needed() {
            // A round to fewer peers than it needs cannot complete: look
            // again shortly rather than spend a round interval on it.
            c.next_round = now + std::time::Duration::from_millis(250);
            return Vec::new();
        }
        let nonce = B256::from(rand::random::<[u8; 32]>());
        c.w0.start_round(nonce);
        c.responders.clear();
        c.next_round = now + VIEW_REPORT_ROUND_INTERVAL;
        info!(target: "n42.h2.node", round = c.w0.rounds(), peers = peers.len(), needed = c.w0.needed(),
            "journal missing: asking peers for signed view reports (V14-1)");
        peers.iter().map(|peer| (*peer, nonce)).collect()
    }

    /// Answers `peer`'s request for `nonce`: the engine's signed report, or
    /// why there is none (the channel is then dropped: no reply at all).
    pub fn answer(
        &mut self,
        engine: &mut ConsensusEngine,
        peer: &PeerId,
        nonce: B256,
        now: Instant,
    ) -> Result<Vec<u8>, NoReply> {
        if !self.serve {
            return Err(NoReply::NotServing);
        }
        if engine.vote_floor().is_abstaining() {
            return Err(NoReply::Abstaining);
        }
        if engine.view_report_silenced() {
            return Err(NoReply::Silenced);
        }
        if !self.limit.admit(peer, now) {
            return Err(NoReply::Limited);
        }
        engine.view_report(nonce).ok_or(NoReply::NothingToReport)
    }

    /// A reply arrived. Checks it and counts it. Returns the outcome when this
    /// reply completed a round; its floor `VAT(N0)` is put in force by
    /// [`Self::settle`], once what else has arrived is handled.
    pub fn on_reply(
        &mut self,
        engine: &mut ConsensusEngine,
        peer: PeerId,
        nonce: B256,
        reply: Result<Vec<u8>, String>,
    ) -> Option<W0Outcome> {
        let c = self.collecting.as_mut()?;
        if c.w0.nonce() != Some(nonce) {
            debug!(target: "n42.h2.node", %peer, "a view report for an earlier round; not counted");
            return None;
        }
        let body = match reply {
            Ok(body) => body,
            Err(reason) => {
                debug!(target: "n42.h2.node", %peer, reason, "no view report");
                return None;
            }
        };
        let counted = match engine.check_view_report(&body, nonce) {
            Ok(counted) => counted,
            Err(refusal) if refusal.is_forged() => {
                let strikes = self.penalties.entry(peer).or_default();
                *strikes += 1;
                warn!(target: "n42.h2.node", %peer, %refusal, check = refusal.check(), strikes = *strikes,
                    "forged view report: penalised as one gossip Reject");
                return None;
            }
            Err(refusal) => {
                debug!(target: "n42.h2.node", %peer, %refusal, check = refusal.check(),
                    "view report not counted (stale or misaddressed)");
                return None;
            }
        };
        match engine.adopt_view_report(&counted) {
            Ok(true) => info!(target: "n42.h2.node", member = counted.member, view = counted.cert_view,
                "a view report's QC is above the view: locked, jumped, sync requested"),
            Ok(false) => {}
            Err(err) => warn!(target: "n42.h2.node", %err, "a view report's QC jump failed"),
        }
        c.responders.insert(counted.member, peer);
        c.reported_enter = c.reported_enter.max(counted.enter);
        debug!(target: "n42.h2.node", %peer, member = counted.member, cert_view = counted.cert_view,
            enter = counted.enter, counted = c.w0.counted() + 1, "view report counted");
        let outcome = engine.count_view_report(&mut c.w0, nonce, &counted)?;
        let responders: Vec<String> = c.responders.iter().map(|(member, peer)| format!("{member}@{peer}")).collect();
        self.due = Some(DueFloor { outcome: outcome.clone(), responders: responders.join(","), round: c.w0.rounds() as u64 });
        Some(outcome)
    }

    /// Whether a completed round waits for [`Self::settle`].
    pub const fn floor_due(&self) -> bool {
        self.due.is_some()
    }

    /// Puts the floor of a completed round in force on `engine` (persisted;
    /// never lowering one), raised to every view the engine could be in by
    /// then (`ConsensusEngine::take_collected_floor`).
    pub fn settle(&mut self, engine: &mut ConsensusEngine) {
        let Some(DueFloor { outcome, responders, round }) = self.due.take() else { return };
        let reported_enter = self.collecting.as_ref().map_or(0, |c| c.reported_enter);
        match engine.take_collected_floor(outcome.floor, reported_enter) {
            Ok(floor) => {
                info!(target: "n42.h2.node", w0 = outcome.w0, n0 = outcome.n0, floor, collected = outcome.floor,
                    members = outcome.members.len(), responders, round,
                    "journal missing, vote floor {floor} (W0 {}, N0 {} from {} members)",
                    outcome.w0, outcome.n0, outcome.members.len());
                self.collecting = None;
                self.outcome = Some(outcome);
            }
            // Not persisted, so not in force: the node keeps abstaining and
            // the next round tries again.
            Err(err) => {
                warn!(target: "n42.h2.node", %err, w0 = outcome.w0, "the V14-1 floor could not be persisted; still abstaining");
            }
        }
    }
}
