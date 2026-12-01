// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-1 in the node (`docs/V14_SPEC_DRAFT.md`): serving signed view
//! reports, and, on a Profile-1 start with no journal and no operator floor,
//! collecting them until 2f + 1 counted replies of one round give W0 and the
//! vote floor W0 + 2.
//!
//! Until a round completes the node keeps the v1.3 behaviour (Timeouts
//! only). The floor goes through `ConsensusEngine::set_vote_floor`, which
//! persists it before it takes effect and never lowers a floor in force; once
//! set it is final for this datadir (no later round runs). A reply that fails
//! a forged check (1, 3, 4) counts against the peer with the weight of one
//! gossip Reject; this build keeps that as a per-peer penalty count (logged,
//! [`ViewReports::penalty`]), since its `GossipSub` runs without peer scoring.

use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

use alloy_primitives::B256;
use n42_h2_consensus::protocol::view_report::{W0Collector, W0Outcome, VIEW_REPORT_ROUND_INTERVAL};
use n42_h2_consensus::ConsensusEngine;
use n42_h2_net::PeerId;
use tracing::{debug, info, warn};

/// What the node does with view reports.
#[derive(Debug, Default)]
pub struct ViewReports {
    /// Answer requests (a Profile-1 chain).
    serve: bool,
    /// Collecting W0 (a Profile-1 start without journal or floor).
    collecting: Option<Collecting>,
    /// Forged replies per peer, each the weight of one gossip Reject.
    penalties: HashMap<PeerId, u32>,
    /// The completed round, once there is one.
    outcome: Option<W0Outcome>,
    /// When the V14-3 cache's counters were last logged, and what they read.
    cache_logged: Option<(Instant, n42_h2_consensus::protocol::failed_aggregate::FailedAggregateStats)>,
}

#[derive(Debug)]
struct Collecting {
    w0: W0Collector,
    next_round: Instant,
    /// The current round's counted members and the peers they answered on.
    responders: BTreeMap<u32, PeerId>,
}

impl ViewReports {
    /// Serves reports (Profile 1).
    pub const fn serve(&mut self) {
        self.serve = true;
    }

    /// Collects W0 from the peers: the node abstains until a round completes.
    pub fn collect(&mut self, engine: &ConsensusEngine) {
        self.collecting =
            Some(Collecting { w0: engine.w0_collector(), next_round: Instant::now(), responders: BTreeMap::new() });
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

    /// Answers a request: the engine's signed report, or no reply (`None`:
    /// not serving, or nothing to report; the channel is dropped).
    pub fn answer(&self, engine: &mut ConsensusEngine, nonce: B256) -> Option<Vec<u8>> {
        if !self.serve {
            return None;
        }
        engine.view_report(nonce)
    }

    /// A reply arrived. Checks it, counts it, and when the round completes
    /// sets the floor W0 + 2 on `engine` (persisted; never lowering one).
    /// Returns the outcome when this reply completed a round.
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
                warn!(target: "n42.h2.node", %peer, %refusal, strikes = *strikes, "forged view report: penalised as one gossip Reject");
                return None;
            }
            Err(refusal) => {
                debug!(target: "n42.h2.node", %peer, %refusal, "view report not counted (stale or misaddressed)");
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
        debug!(target: "n42.h2.node", %peer, member = counted.member, cert_view = counted.cert_view, counted = c.w0.counted() + 1, "view report counted");
        let outcome = c.w0.count(nonce, &counted)?;
        let responders: Vec<String> =
            c.responders.iter().map(|(member, peer)| format!("{member}@{peer}")).collect();
        match engine.set_vote_floor(outcome.floor) {
            Ok(()) => {
                let floor = engine.vote_floor().floor().unwrap_or(outcome.floor);
                info!(target: "n42.h2.node", w0 = outcome.w0, floor, members = outcome.members.len(),
                    responders = %responders.join(","), round = c.w0.rounds(),
                    "journal missing, vote floor {floor} (W0 {} from {} members)", outcome.w0, outcome.members.len());
                self.collecting = None;
                self.outcome = Some(outcome.clone());
                Some(outcome)
            }
            Err(err) => {
                // Not persisted, so not in force: the node keeps abstaining
                // and the next round tries again.
                warn!(target: "n42.h2.node", %err, w0 = outcome.w0, "the V14-1 floor could not be persisted; still abstaining");
                None
            }
        }
    }

    /// Logs the V14-3 failed-aggregate cache's counters every 30 s when they
    /// moved: what the checks decided (valid / invalid), how many of the
    /// invalid ones a hit decided, and the BLS checks actually run. Two runs,
    /// one with `N42_FAILED_AGGREGATE_CACHE=off`, compare on these.
    pub fn log_cache_stats(&mut self, now: Instant) {
        if self.cache_logged.is_some_and(|(at, _)| now.duration_since(at) < std::time::Duration::from_secs(30)) {
            return;
        }
        let stats = n42_h2_consensus::protocol::failed_aggregate::stats();
        if self.cache_logged.is_none_or(|(_, last)| last != stats) {
            info!(target: "n42.h2.node", valid = stats.valid, invalid = stats.invalid, hits = stats.hits,
                bls_checks = stats.bls_checks, enabled = stats.enabled, "failed-aggregate cache (V14-3)");
        }
        self.cache_logged = Some((now, stats));
    }
}
