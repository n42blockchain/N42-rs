// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `/rpc/view_cert/1` in the node (`docs/spec/VIEW_CERT_V1.md`, the TC-gap
//! rule): serving this node's highest entering certificate to members, and
//! asking members for one while stuck in a view.
//!
//! **Serving (R2).** Members only (the configured fleet's peers, the set's
//! `p2p_peer_id`s and peers a verified vote hello maps to a validator); a
//! stranger's request is dropped (no reply). At most one reply per member
//! per second (`PerPeerReplyLimit`). The E < S silence does not apply. The
//! answer is [`ConsensusEngine::view_cert_reply`]: the highest-ranked held
//! certificate when it enters above the asked view, else
//! `RESOURCE_UNAVAILABLE`.
//!
//! **Asking (R3).** [`ViewCertSchedule`] decides when: (a) in the start view
//! once an own Timeout went out, each member once as its connection comes
//! up; (b) after each own Timeout, every connected member at 1 s, 3 s, 7 s
//! and then every 8 s while still in the view, bounded by the armed timer.
//! Any view change cancels every pending ask.
//!
//! **Receipt (R4).** [`ConsensusEngine::process_view_cert`]: the gossip
//! verification and processing path. A reply that fails it counts one
//! misbehaviour of the sender (a per-peer penalty count, as for V14-1: this
//! build's `GossipSub` runs without peer scoring); one that does not enter
//! above the view is ignored without penalty.

use std::collections::HashMap;
use std::time::Instant;

use n42_h2_consensus::protocol::view_cert::{CertAdoption, ViewCertSchedule};
use n42_h2_consensus::protocol::view_report_limit::PerPeerReplyLimit;
use n42_h2_consensus::ConsensusEngine;
use n42_h2_net::{PeerId, ViewCertResponse};
use tracing::{debug, info, warn};

/// Why a request got no reply (for logs and tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoReply {
    /// The feature is off (not Profile 1).
    NotServing,
    /// The asking peer is not known as a member.
    NotAMember,
    /// This member was answered within the last second.
    Limited,
}

/// Counters (tests, diagnostics).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ViewCertStats {
    /// Requests sent.
    pub asked: u64,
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
}

/// What the node does with view certificates.
#[derive(Debug)]
pub struct ViewCerts {
    enabled: bool,
    limit: PerPeerReplyLimit<PeerId>,
    schedule: ViewCertSchedule<PeerId>,
    penalties: HashMap<PeerId, u32>,
    stats: ViewCertStats,
}

impl Default for ViewCerts {
    fn default() -> Self {
        Self {
            enabled: false,
            limit: PerPeerReplyLimit::for_members(std::iter::empty()),
            schedule: ViewCertSchedule::new(0),
            penalties: HashMap::new(),
            stats: ViewCertStats::default(),
        }
    }
}

impl ViewCerts {
    /// Turns the rule on for a node starting in `start_view`; `members` are
    /// served and asked, more come from [`Self::add_member`].
    pub fn enable(&mut self, start_view: u64, members: impl IntoIterator<Item = PeerId>) {
        self.enabled = true;
        self.limit = PerPeerReplyLimit::for_members(members);
        self.schedule = ViewCertSchedule::new(start_view);
    }

    /// Whether the rule is on.
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// A peer known to be a member. Returns whether it is a member now.
    pub fn add_member(&mut self, peer: PeerId) -> bool {
        self.limit.add_member(peer)
    }

    /// Whether `peer` is a member.
    pub fn is_member(&self, peer: &PeerId) -> bool {
        self.limit.is_member(peer)
    }

    /// Forged replies counted against `peer`.
    pub fn penalty(&self, peer: &PeerId) -> u32 {
        self.penalties.get(peer).copied().unwrap_or(0)
    }

    /// The counters.
    pub const fn stats(&self) -> ViewCertStats {
        self.stats
    }

    /// R2: the answer to `peer`'s request for `view`, or why there is none
    /// (the channel is then dropped).
    pub fn answer(
        &mut self,
        engine: &ConsensusEngine,
        peer: &PeerId,
        view: u64,
        now: Instant,
    ) -> Result<ViewCertResponse, NoReply> {
        if !self.enabled {
            return Err(NoReply::NotServing);
        }
        if !self.limit.is_member(peer) {
            return Err(NoReply::NotAMember);
        }
        if !self.limit.admit(peer, now) {
            return Err(NoReply::Limited);
        }
        Ok(match engine.view_cert_reply(view) {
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

    /// R4: a reply arrived for `view`. Returns the engine's adoption.
    pub fn on_reply(
        &mut self,
        engine: &mut ConsensusEngine,
        peer: PeerId,
        view: u64,
        reply: Result<ViewCertResponse, String>,
    ) -> Option<CertAdoption> {
        let body = match reply {
            Ok(ViewCertResponse::Cert(body)) => body,
            Ok(ViewCertResponse::Unavailable) => {
                self.stats.unavailable += 1;
                return None;
            }
            Err(reason) => {
                debug!(target: "n42.h2.node", %peer, view, reason, "view_cert: no reply");
                return None;
            }
        };
        let adoption = match engine.process_view_cert(&body) {
            Ok(adoption) => adoption,
            Err(err) => {
                warn!(target: "n42.h2.node", %peer, view, %err, "view_cert: processing failed");
                return None;
            }
        };
        match &adoption {
            CertAdoption::Entered => {
                self.stats.entered += 1;
                info!(target: "n42.h2.node", %peer, asked = view, now = engine.current_view(),
                    "view_cert: left the view on a member's certificate");
            }
            CertAdoption::NotAhead | CertAdoption::UnknownSet => {
                self.stats.not_ahead += 1;
                debug!(target: "n42.h2.node", %peer, view, ?adoption, "view_cert: reply does not enter above the view");
            }
            CertAdoption::Forged(reason) => {
                let strikes = self.penalties.entry(peer).or_default();
                *strikes += 1;
                warn!(target: "n42.h2.node", %peer, view, reason, strikes = *strikes,
                    "view_cert: reply failed verification: penalised as one gossip Reject");
            }
        }
        Some(adoption)
    }

    /// The node is in `view`: any change cancels every pending ask.
    pub fn on_view(&mut self, view: u64) {
        if self.enabled && self.schedule.on_view(view) {
            debug!(target: "n42.h2.node", view, "view_cert: view advanced, pending asks cancelled");
        }
    }

    /// An own Timeout for `view` went out, the view's timer armed to
    /// `deadline`. Returns the members to ask at once (R3(a)).
    pub fn on_own_timeout(&mut self, view: u64, now: Instant, deadline: Instant, connected: &[PeerId]) -> Vec<PeerId> {
        if !self.enabled {
            return Vec::new();
        }
        let members = self.members_of(connected);
        let ask = self.schedule.on_own_timeout(view, now, deadline, &members);
        self.stats.asked += ask.len() as u64;
        ask
    }

    /// A member's connection is up (or it became known as one): whether to
    /// ask it now (R3(a)).
    pub fn on_member_up(&mut self, peer: &PeerId) -> bool {
        let ask = self.enabled && self.limit.is_member(peer) && self.schedule.on_member_up(peer);
        self.stats.asked += u64::from(ask);
        ask
    }

    /// When the next scheduled ask is due.
    pub fn next_due(&self) -> Option<Instant> {
        self.enabled.then(|| self.schedule.next_due()).flatten()
    }

    /// The scheduled ask due at `now`: the connected members to ask.
    pub fn due(&mut self, now: Instant, connected: &[PeerId]) -> Vec<PeerId> {
        if !self.enabled {
            return Vec::new();
        }
        let members = self.members_of(connected);
        let ask = self.schedule.due(now, &members);
        self.stats.asked += ask.len() as u64;
        ask
    }

    /// The view asks are for.
    pub const fn view(&self) -> u64 {
        self.schedule.view()
    }

    fn members_of(&self, connected: &[PeerId]) -> Vec<PeerId> {
        connected.iter().filter(|peer| self.limit.is_member(peer)).copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn peers(n: usize) -> Vec<PeerId> {
        (0..n).map(|_| PeerId::random()).collect()
    }

    /// Members only; a stranger gets no reply; one reply per member per
    /// second; off, nobody is answered.
    #[test]
    fn serving_is_members_only_and_rate_limited() {
        let (engine, _rx) = crate::view_certs::tests_support::engine();
        let members = peers(2);
        let stranger = PeerId::random();
        let mut off = ViewCerts::default();
        let t0 = Instant::now();
        assert_eq!(off.answer(&engine, &members[0], 0, t0), Err(NoReply::NotServing));

        let mut certs = ViewCerts::default();
        certs.enable(engine.current_view(), members.clone());
        assert_eq!(certs.answer(&engine, &stranger, 0, t0), Err(NoReply::NotAMember));
        // The genesis QC enters view 1: above view 0, so a certificate; at
        // view 5 nothing enters above, so RESOURCE_UNAVAILABLE.
        assert!(matches!(certs.answer(&engine, &members[0], 0, t0), Ok(ViewCertResponse::Cert(_))));
        assert_eq!(certs.answer(&engine, &members[0], 0, t0 + Duration::from_millis(999)), Err(NoReply::Limited));
        assert_eq!(certs.answer(&engine, &members[1], 5, t0), Ok(ViewCertResponse::Unavailable));
        assert!(matches!(certs.answer(&engine, &members[0], 0, t0 + Duration::from_secs(1)), Ok(ViewCertResponse::Cert(_))));
        // A member learnt later is served too.
        assert!(certs.add_member(stranger));
        assert!(certs.answer(&engine, &stranger, 0, t0).is_ok());
        assert_eq!((certs.stats().served, certs.stats().served_unavailable), (3, 1));
    }

    /// R3: only connected members are asked; (a) each once in the start
    /// view; (b) on the schedule; a view change cancels.
    #[test]
    fn asks_members_on_the_schedule_and_cancels_on_a_view_change() {
        let members = peers(3);
        let stranger = PeerId::random();
        let mut certs = ViewCerts::default();
        certs.enable(4, members[..2].to_vec());
        let t0 = Instant::now();
        let deadline = t0 + Duration::from_secs(60);
        let connected = vec![members[0], stranger];
        // R3(a): the connected member at once, the stranger never.
        assert_eq!(certs.on_own_timeout(4, t0, deadline, &connected), vec![members[0]]);
        assert!(certs.on_member_up(&members[1]), "a member coming up is asked once");
        assert!(!certs.on_member_up(&members[1]));
        assert!(!certs.on_member_up(&members[2]), "not a member");
        // R3(b) at 1 s, then 3 s.
        assert_eq!(certs.next_due(), Some(t0 + Duration::from_secs(1)));
        assert!(certs.due(t0 + Duration::from_millis(999), &connected).is_empty());
        assert_eq!(certs.due(t0 + Duration::from_secs(1), &connected), vec![members[0]]);
        assert_eq!(certs.next_due(), Some(t0 + Duration::from_secs(3)));
        // A view change cancels it all.
        certs.on_view(5);
        assert_eq!(certs.next_due(), None);
        assert!(certs.due(t0 + Duration::from_secs(3), &connected).is_empty());
        assert!(!certs.on_member_up(&members[1]));
        assert_eq!(certs.stats().asked, 3);
        // Off: nothing is ever asked.
        let mut off = ViewCerts::default();
        assert!(off.on_own_timeout(4, t0, deadline, &connected).is_empty());
        assert_eq!(off.next_due(), None);
    }

    /// R4: a forged reply counts one misbehaviour of the sender; an
    /// unavailable reply and a low one count nothing.
    #[test]
    fn a_forged_reply_is_penalised_and_a_low_one_is_not() {
        let (mut engine, _rx) = crate::view_certs::tests_support::engine();
        let mut certs = ViewCerts::default();
        let peer = PeerId::random();
        certs.enable(engine.current_view(), [peer]);
        assert_eq!(certs.on_reply(&mut engine, peer, 0, Ok(ViewCertResponse::Unavailable)), None);
        assert!(matches!(
            certs.on_reply(&mut engine, peer, 0, Ok(ViewCertResponse::Cert(vec![9, 9]))),
            Some(CertAdoption::Forged(_))
        ));
        assert_eq!(certs.penalty(&peer), 1);
        // The genesis QC, sent back: it does not enter above the view.
        let low = engine.view_cert_reply(0).expect("genesis").encode();
        let adoption = certs.on_reply(&mut engine, peer, 0, Ok(ViewCertResponse::Cert(low)));
        assert!(matches!(adoption, Some(CertAdoption::NotAhead)), "{adoption:?}");
        assert_eq!(certs.penalty(&peer), 1, "a low reply costs nothing");
        assert_eq!(certs.on_reply(&mut engine, peer, 0, Err("timeout".into())), None);
        assert_eq!(certs.penalty(&peer), 1);
    }
}

#[cfg(test)]
mod tests_support {
    use n42_h2_consensus::{ConsensusEngine, EngineOutput, ValidatorInfo, ValidatorSet, VoteRules};
    use n42_h2_primitives::consensus::H2V4ChainIdentity;
    use n42_h2_primitives::BlsSecretKey;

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
