// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-1 (`docs/V14_SPEC_DRAFT.md`, AM43's deferred extension): signed
//! view reports, so a Profile-1 validator that starts without its consensus
//! journal takes its vote floor from its peers instead of an operator.
//!
//! - **Responder** ([`ConsensusEngine::view_report`]): every member answers
//!   a nonce with its highest verified certificate (QC or TC; on a tie the
//!   QC), `v_m = min(current view, cert.view + 1)`, signed with its
//!   consensus key over `base(7, v_m) ‖ "N42VIEWRPT" ‖ nonce ‖ digest`. A
//!   journal-less member answers too, with what it verified.
//! - **Requester** ([`check_view_report`]): a reply counts if it decodes (1),
//!   comes from another member of the set (2), carries that member's
//!   signature over this round's nonce (3), a canonical certificate that
//!   verifies (4), and `cert.view + 1 >= v_m` (5). Failing 1, 3 or 4 is
//!   forged (the peer is penalised as for a gossip Reject); failing only 2
//!   or 5 is dropped without penalty.
//! - **Rounds** ([`W0Collector`]): one nonce to every member; W0 is the
//!   highest certificate view among 2f + 1 counted replies of one round, the
//!   floor W0 + 2 always (a genesis-only W0 gives 2). Replies never combine
//!   across rounds.

use std::collections::BTreeMap;
use std::time::Duration;

use alloy_primitives::B256;
use n42_h2_primitives::consensus::{
    h2_v4_commit_signing_message, h2_v4_timeout_signing_message, h2_v4_vote_signing_message, H2V4ChainIdentity,
    QuorumCertificate, ViewNumber,
};
use n42_h2_primitives::BlsSignature;
use n42_h2_wire::h2_wire::H2QuorumCertificate;
use n42_h2_wire::view_report::{
    ViewReport, ViewReportCert, ViewReportError, CERT_KIND_COMMIT_QC, CERT_KIND_TC, CERT_KIND_VOTE_QC,
};

use super::quorum::{verify_h2_v4_certificate_over, ConsensusSigningProfile};
use super::state_machine::ConsensusEngine;
use crate::validator::ValidatorSet;
use crate::wire_bridge;

/// How long a requester waits for one reply (round 3, item C; unmeasured).
pub const VIEW_REPORT_REPLY_TIMEOUT: Duration = Duration::from_secs(5);
/// A new round, with a fresh nonce, while none completed (unmeasured).
pub const VIEW_REPORT_ROUND_INTERVAL: Duration = Duration::from_secs(2);
/// A responder answers one peer at most this often (unmeasured).
pub const VIEW_REPORT_REPLY_INTERVAL: Duration = Duration::from_secs(1);

/// Why a reply does not count.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ViewReportRefusal {
    /// Check 1: the body (or, after the signature, its kind or
    /// certificate's shape).
    #[error("{0}")]
    Decode(ViewReportError),
    /// Check 2: not a member of the set.
    #[error("not a member: {0}")]
    NotMember(u32),
    /// Check 2: this node's own index.
    #[error("this node's own index {0}")]
    OwnIndex(u32),
    /// Check 3.
    #[error("signature")]
    Signature,
    /// Check 4: the certificate does not verify.
    #[error("certificate: {0}")]
    Certificate(String),
    /// Check 5.
    #[error("bound: {cert_view} + 1 < {v_m}")]
    Bound {
        /// The certificate's view.
        cert_view: ViewNumber,
        /// The responder's view.
        v_m: ViewNumber,
    },
}

impl ViewReportRefusal {
    /// A provably bad reply (checks 1, 3, 4): counts against the peer with
    /// the weight of one gossip Reject. Checks 2 and 5 are stale or
    /// misaddressed, not forged.
    pub const fn is_forged(&self) -> bool {
        !matches!(self, Self::NotMember(_) | Self::OwnIndex(_) | Self::Bound { .. })
    }
}

/// A reply that counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountedViewReport {
    /// The responder.
    pub member: u32,
    /// The responder's `v_m`.
    pub v_m: ViewNumber,
    /// The certificate's view: the W0 candidate.
    pub cert_view: ViewNumber,
    /// The certificate, verified.
    pub cert: ViewReportCert,
    /// The changes_hash it carried.
    pub changes_hash: B256,
}

fn certificate(reason: impl std::fmt::Display) -> ViewReportRefusal {
    ViewReportRefusal::Certificate(reason.to_string())
}

/// The canonical genesis QC on the wire.
fn is_wire_genesis(qc: &H2QuorumCertificate) -> bool {
    qc.view == 0 && qc.block_hash == B256::ZERO && qc.aggregate_signature.is_empty() && qc.signers_bitmap.is_empty()
}

/// A QC's aggregate over `message`; `Ok` for the canonical genesis QC only
/// when `genesis_ok`.
fn verify_wire_qc(
    qc: &H2QuorumCertificate,
    set: &ValidatorSet,
    identity: H2V4ChainIdentity,
    message: &[u8],
) -> Result<(), ViewReportRefusal> {
    let engine_qc = wire_bridge::qc_to_engine(qc, set.len() as usize, "view report QC").map_err(certificate)?;
    verify_h2_v4_certificate_over(
        engine_qc.view,
        &engine_qc.signers,
        &engine_qc.aggregate_signature,
        set,
        identity,
        message,
        false,
    )
    .map_err(certificate)
}

/// An embedded QC (a TC's HighQC): genesis, else the Vote domain, else the
/// Commit domain under the carried changes_hash; refused only when every
/// admissible domain failed.
fn verify_embedded(
    qc: &H2QuorumCertificate,
    set: &ValidatorSet,
    identity: H2V4ChainIdentity,
    changes_hash: B256,
) -> Result<(), ViewReportRefusal> {
    if qc.view == 0 {
        return if is_wire_genesis(qc) { Ok(()) } else { Err(certificate("a view-0 HighQC that is not the genesis QC")) };
    }
    verify_wire_qc(qc, set, identity, &h2_v4_vote_signing_message(identity, qc.view, qc.block_hash)).or_else(|_| {
        verify_wire_qc(qc, set, identity, &h2_v4_commit_signing_message(identity, qc.view, qc.block_hash, changes_hash))
    })
}

/// The requester's acceptance check (checks 1-5, in the spec's order; the
/// kind and the certificate's shape are read after the signature, which
/// covers them). `own_index` is this node's index when it is a member.
pub fn check_view_report(
    body: &[u8],
    nonce: B256,
    identity: H2V4ChainIdentity,
    set: &ValidatorSet,
    own_index: Option<u32>,
) -> Result<CountedViewReport, ViewReportRefusal> {
    let report = ViewReport::decode(body).map_err(ViewReportRefusal::Decode)?;
    if own_index == Some(report.member) {
        return Err(ViewReportRefusal::OwnIndex(report.member));
    }
    let public_key = set.get_public_key(report.member).map_err(|_| ViewReportRefusal::NotMember(report.member))?;
    let signature = BlsSignature::from_bytes(&report.signature).map_err(|_| ViewReportRefusal::Signature)?;
    if !public_key.verify_h2_v4_prevalidated(&report.signing_message(identity, nonce), &signature).is_ok() {
        return Err(ViewReportRefusal::Signature);
    }
    let cert = report.decode_cert().map_err(ViewReportRefusal::Decode)?;
    match (&cert, report.cert_kind) {
        (ViewReportCert::Qc(qc), CERT_KIND_VOTE_QC) => {
            if qc.view == 0 {
                if !is_wire_genesis(qc) {
                    return Err(certificate("a view-0 QC that is not the genesis QC"));
                }
            } else {
                verify_wire_qc(qc, set, identity, &h2_v4_vote_signing_message(identity, qc.view, qc.block_hash))?;
            }
        }
        (ViewReportCert::Qc(qc), CERT_KIND_COMMIT_QC) => {
            if qc.view == 0 {
                return Err(certificate("a Commit-domain QC at view 0"));
            }
            let message = h2_v4_commit_signing_message(identity, qc.view, qc.block_hash, report.changes_hash);
            verify_wire_qc(qc, set, identity, &message)?;
        }
        (ViewReportCert::Tc(tc), CERT_KIND_TC) => {
            let engine_tc = wire_bridge::tc_to_engine(tc, set.len() as usize).map_err(certificate)?;
            verify_h2_v4_certificate_over(
                engine_tc.view,
                &engine_tc.signers,
                &engine_tc.aggregate_signature,
                set,
                identity,
                &h2_v4_timeout_signing_message(identity, tc.view),
                true,
            )
            .map_err(certificate)?;
            if tc.high_qc.view >= tc.view {
                return Err(certificate("the TC's HighQC is not below it"));
            }
            verify_embedded(&tc.high_qc, set, identity, report.changes_hash)?;
        }
        (_, other) => return Err(ViewReportRefusal::Decode(ViewReportError::UnknownKind(other))),
    }
    let cert_view = cert.view();
    if cert_view.saturating_add(1) < report.v_m {
        return Err(ViewReportRefusal::Bound { cert_view, v_m: report.v_m });
    }
    Ok(CountedViewReport { member: report.member, v_m: report.v_m, cert_view, cert, changes_hash: report.changes_hash })
}

/// The result of a completed round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct W0Outcome {
    /// The highest certificate view among the counted replies.
    pub w0: ViewNumber,
    /// `W0 + 2`.
    pub floor: ViewNumber,
    /// The members whose replies counted, ascending.
    pub members: Vec<u32>,
}

/// One round's counted replies.
#[derive(Debug, Clone)]
struct Round {
    nonce: B256,
    counted: BTreeMap<u32, ViewNumber>,
}

/// The requester's rounds: W0 from 2f + 1 counted replies of one round.
#[derive(Debug, Clone)]
pub struct W0Collector {
    needed: usize,
    round: Option<Round>,
    rounds: u64,
}

impl W0Collector {
    /// A collector for `set`: 2f + 1 counted replies from other members.
    pub fn new(set: &ValidatorSet) -> Self {
        Self { needed: 2 * set.fault_tolerance() as usize + 1, round: None, rounds: 0 }
    }

    /// Replies a round needs.
    pub const fn needed(&self) -> usize {
        self.needed
    }

    /// Rounds started so far.
    pub const fn rounds(&self) -> u64 {
        self.rounds
    }

    /// Starts a round under a fresh `nonce`, discarding the previous one.
    pub fn start_round(&mut self, nonce: B256) {
        self.round = Some(Round { nonce, counted: BTreeMap::new() });
        self.rounds += 1;
    }

    /// The current round's nonce.
    pub fn nonce(&self) -> Option<B256> {
        self.round.as_ref().map(|round| round.nonce)
    }

    /// Counted replies in the current round.
    pub fn counted(&self) -> usize {
        self.round.as_ref().map_or(0, |round| round.counted.len())
    }

    /// Counts a checked reply to `nonce`; a reply to another round's nonce
    /// is ignored. Returns the outcome once the round has 2f + 1 distinct
    /// members.
    pub fn count(&mut self, nonce: B256, report: &CountedViewReport) -> Option<W0Outcome> {
        let round = self.round.as_mut().filter(|round| round.nonce == nonce)?;
        round.counted.insert(report.member, report.cert_view);
        if round.counted.len() < self.needed {
            return None;
        }
        let w0 = round.counted.values().copied().max().unwrap_or_default();
        Some(W0Outcome { w0, floor: w0.saturating_add(2), members: round.counted.keys().copied().collect() })
    }
}

/// The responder's chosen certificate, kept so a repeated request costs a
/// signature and no aggregate check.
#[derive(Debug, Clone)]
pub struct ReportMemo {
    key: (ViewNumber, bool, B256),
    cert: ViewReportCert,
    commit_domain: bool,
}

impl ConsensusEngine {
    /// The H2-v4 identity this engine signs under, if any.
    fn h2_v4_identity(&self) -> Option<H2V4ChainIdentity> {
        match self.signing_profile {
            ConsensusSigningProfile::H2V4(identity) => Some(identity),
            _ => None,
        }
    }

    /// V14-1 responder: the body answering `nonce`, signed with this node's
    /// key over its highest verified certificate. `None` off H2-v4 or when
    /// no certificate can be encoded.
    pub fn view_report(&mut self, nonce: B256) -> Option<Vec<u8>> {
        let identity = self.h2_v4_identity()?;
        let set = self.validator_set().clone();
        let lock = self.round_state.locked_qc().clone();
        let committed = self.round_state.last_committed_qc().clone();
        let best_qc = if committed.view > lock.view { committed } else { lock };
        // On a tie the QC: one aggregate check fewer for the requester.
        let use_tc = self.high_tc.as_ref().is_some_and(|tc| tc.view > best_qc.view);
        let key = match (&self.high_tc, use_tc) {
            (Some(tc), true) => (tc.view, true, tc.high_qc.block_hash),
            _ => (best_qc.view, false, best_qc.block_hash),
        };
        let memo = match self.view_report_memo.take() {
            Some(memo) if memo.key == key => Some(memo),
            _ => self.choose_report_cert(identity, &set, key, use_tc, &best_qc),
        };
        let memo = memo?;
        let v_m = self.round_state.current_view().min(memo.cert.view().saturating_add(1));
        let mut report = ViewReport::unsigned(self.my_index, v_m, &memo.cert, memo.commit_domain, B256::ZERO).ok()?;
        report.signature = self.secret_key.sign_h2_v4(&report.signing_message(identity, nonce)).to_bytes();
        self.view_report_memo = Some(memo);
        Some(report.encode())
    }

    /// The certificate to report and its domain: a TC as held (verified
    /// when it was taken), the genesis QC as is, any other QC checked in the
    /// Vote domain and then the Commit domain (zero changes_hash, Profile 1).
    fn choose_report_cert(
        &self,
        identity: H2V4ChainIdentity,
        set: &ValidatorSet,
        key: (ViewNumber, bool, B256),
        use_tc: bool,
        qc: &QuorumCertificate,
    ) -> Option<ReportMemo> {
        if use_tc {
            let tc = wire_bridge::tc_to_wire(self.high_tc.as_ref()?).ok()?;
            return Some(ReportMemo { key, cert: ViewReportCert::Tc(tc), commit_domain: false });
        }
        let wire = wire_bridge::qc_to_wire(qc).ok()?;
        if qc.view == 0 {
            return Some(ReportMemo { key, cert: ViewReportCert::Qc(wire), commit_domain: false });
        }
        let over = |message: &[u8]| {
            verify_h2_v4_certificate_over(qc.view, &qc.signers, &qc.aggregate_signature, set, identity, message, false)
                .is_ok()
        };
        let commit_domain = if over(&h2_v4_vote_signing_message(identity, qc.view, qc.block_hash)) {
            false
        } else if over(&h2_v4_commit_signing_message(identity, qc.view, qc.block_hash, B256::ZERO)) {
            true
        } else {
            tracing::warn!(target: "n42::cl::view_report", view = qc.view, "the held QC verifies in no domain; not reported");
            return None;
        };
        Some(ReportMemo { key, cert: ViewReportCert::Qc(wire), commit_domain })
    }

    /// V14-1 requester check against this engine's set and identity.
    pub fn check_view_report(&self, body: &[u8], nonce: B256) -> Result<CountedViewReport, ViewReportRefusal> {
        let identity = self
            .h2_v4_identity()
            .ok_or_else(|| certificate("this node does not sign under H2-v4"))?;
        check_view_report(body, nonce, identity, self.validator_set(), Some(self.my_index))
    }

    /// A W0 collector for this engine's set.
    pub fn w0_collector(&self) -> W0Collector {
        W0Collector::new(self.validator_set())
    }

    /// A counted report's certificate is a verified certificate (AM44 item
    /// 2, AM38 item 1): its QC (a TC's HighQC) above the lock is adopted as
    /// the lock, and a QC at or above the current view takes the normal QC
    /// jump: the node moves to `qc.view + 1` and asks for sync
    /// ([`super::EngineOutput::SyncRequired`]). The vote floor is untouched,
    /// so a journal-less node keeps abstaining until its floor is set.
    /// Returns whether the view moved.
    pub fn adopt_view_report(&mut self, report: &CountedViewReport) -> crate::ConsensusResult<bool> {
        let set_len = self.validator_set().len() as usize;
        let wire = match &report.cert {
            ViewReportCert::Qc(qc) => qc,
            ViewReportCert::Tc(tc) => &tc.high_qc,
        };
        let Ok(qc) = wire_bridge::qc_to_engine(wire, set_len, "view report QC") else {
            return Ok(false);
        };
        if qc.view == 0 {
            return Ok(false);
        }
        self.adopt_verified_qc(&qc);
        let current_view = self.round_state.current_view();
        let target_view = qc.view.saturating_add(1);
        if target_view <= current_view {
            return Ok(false);
        }
        tracing::info!(target: "n42::cl::view_report", current_view, target_view, qc_view = qc.view,
            member = report.member, "a view report's QC is above the view: QC jump");
        self.round_state.reset_consecutive_timeouts();
        self.emit(super::EngineOutput::SyncRequired { local_view: current_view, target_view })?;
        self.advance_to_view(target_view)?;
        let new_view = self.round_state.current_view();
        self.emit(super::EngineOutput::ViewChanged { new_view })?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ValidatorInfo;
    use alloy_primitives::Address;
    use n42_h2_primitives::BlsPublicKey;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../../h2-wire/testdata/v14_draft_vectors.json")).expect("vectors")
    }

    fn hex_bytes(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().expect("hex").trim_start_matches("0x")).expect("hex")
    }

    fn vector_set(v: &Value) -> ValidatorSet {
        let infos: Vec<ValidatorInfo> = v["pubkeys"]
            .as_array()
            .expect("keys")
            .iter()
            .enumerate()
            .map(|(i, k)| ValidatorInfo {
                address: Address::with_last_byte(i as u8),
                bls_public_key: BlsPublicKey::from_bytes(&hex_bytes(k).try_into().expect("48")).expect("key"),
                p2p_peer_id: None,
            })
            .collect();
        ValidatorSet::new(&infos, 1)
    }

    /// The category of the generator's reason string, and of a refusal.
    fn category_of_reason(reason: &str) -> &'static str {
        if reason == "signature" {
            "signature"
        } else if reason.starts_with("bound") {
            "bound"
        } else if reason.starts_with("body") || ["version", "truncated", "trailing"].iter().any(|p| reason.starts_with(p)) {
            "decode"
        } else {
            // "certificate does not verify", "TC aggregate", "TC HighQC",
            // "cert: …", "changes_hash must be zero …", "cert_kind 4".
            "certificate"
        }
    }

    fn category_of(refusal: &ViewReportRefusal) -> &'static str {
        match refusal {
            ViewReportRefusal::Signature => "signature",
            ViewReportRefusal::Bound { .. } => "bound",
            ViewReportRefusal::Decode(
                ViewReportError::OverCap { .. }
                | ViewReportError::Truncated
                | ViewReportError::Version(_)
                | ViewReportError::TrailingBytes,
            ) => "decode",
            ViewReportRefusal::NotMember(_) | ViewReportRefusal::OwnIndex(_) => "member",
            _ => "certificate",
        }
    }

    /// Every V14-1 vector: the accepts count with their certificate view,
    /// the refusals refuse at the vector's check, with the vector's reason
    /// where the wording is the codec's.
    #[test]
    fn every_view_report_vector() {
        let v = vectors();
        let set = vector_set(&v);
        let identity = H2V4ChainIdentity {
            chain_id: v["chain_id"].as_u64().expect("chain"),
            genesis_hash: B256::from_slice(&hex_bytes(&v["genesis_hash"])),
        };
        let item = &v["item1_view_report"];
        let nonce = B256::from_slice(&hex_bytes(&item["nonce"]));
        let (mut accepts, mut refusals) = (0, 0);
        for (name, entry) in item.as_object().expect("object") {
            let Some(result) = entry.get("result") else { continue };
            let nonce = entry.get("checked_against_nonce").map_or(nonce, |n| B256::from_slice(&hex_bytes(n)));
            let got = check_view_report(&hex_bytes(&entry["response_body"]), nonce, identity, &set, None);
            if result["accept"].as_bool() == Some(true) {
                accepts += 1;
                let counted = got.unwrap_or_else(|e| panic!("{name}: refused: {e}"));
                assert_eq!(counted.cert_view, result["cert_view"].as_u64().expect("view"), "{name}");
            } else {
                refusals += 1;
                let reason = result["reason"].as_str().expect("reason");
                let refusal = got.expect_err(name);
                assert_eq!(category_of(&refusal), category_of_reason(reason), "{name}: {refusal} vs {reason}");
                assert!(refusal.is_forged() || matches!(refusal, ViewReportRefusal::Bound { .. }), "{name}");
                if let ViewReportRefusal::Decode(_) | ViewReportRefusal::Signature | ViewReportRefusal::Bound { .. } =
                    refusal
                {
                    assert_eq!(refusal.to_string(), reason, "{name}: the reason");
                }
            }
        }
        assert_eq!((accepts, refusals), (5, 15));
    }

    #[test]
    fn check_two_refuses_own_index_and_non_members_without_penalty() {
        let v = vectors();
        let set = vector_set(&v);
        let identity = H2V4ChainIdentity {
            chain_id: v["chain_id"].as_u64().expect("chain"),
            genesis_hash: B256::from_slice(&hex_bytes(&v["genesis_hash"])),
        };
        let item = &v["item1_view_report"];
        let nonce = B256::from_slice(&hex_bytes(&item["nonce"]));
        let body = hex_bytes(&item["accept_qc"]["response_body"]);
        let own = check_view_report(&body, nonce, identity, &set, Some(2)).expect_err("own");
        assert_eq!(own, ViewReportRefusal::OwnIndex(2));
        assert!(!own.is_forged());
        let mut stranger = body.clone();
        stranger[1] = 9;
        let refusal = check_view_report(&stranger, nonce, identity, &set, None).expect_err("stranger");
        assert_eq!(refusal, ViewReportRefusal::NotMember(9));
        assert!(!refusal.is_forged());
        let low = check_view_report(&hex_bytes(&item["refuse_low_qc"]["response_body"]), nonce, identity, &set, None)
            .expect_err("low");
        assert!(!low.is_forged(), "a stale reply costs nothing");
    }

    fn counted(member: u32, cert_view: u64) -> CountedViewReport {
        CountedViewReport {
            member,
            v_m: cert_view + 1,
            cert_view,
            cert: ViewReportCert::Qc(H2QuorumCertificate {
                view: 0,
                block_hash: B256::ZERO,
                aggregate_signature: Vec::new(),
                signers_bitmap: Vec::new(),
            }),
            changes_hash: B256::ZERO,
        }
    }

    #[test]
    fn w0_needs_two_f_plus_one_of_one_round() {
        let set = vector_set(&vectors());
        let mut w = W0Collector::new(&set);
        assert_eq!(w.needed(), 3);
        let (a, b) = (B256::repeat_byte(1), B256::repeat_byte(2));
        w.start_round(a);
        assert_eq!(w.count(a, &counted(1, 40)), None);
        assert_eq!(w.count(a, &counted(1, 41)), None, "a member counts once");
        assert_eq!(w.count(a, &counted(2, 39)), None);
        w.start_round(b);
        assert_eq!(w.count(a, &counted(3, 99)), None, "a reply to the old round is not counted");
        assert_eq!(w.counted(), 0, "the old round's nonce counts nothing in the new one");
        assert_eq!(w.count(b, &counted(3, 40)), None, "replies never combine across rounds");
        assert_eq!(w.count(b, &counted(1, 7)), None);
        assert_eq!(
            w.count(b, &counted(2, 12)),
            Some(W0Outcome { w0: 40, floor: 42, members: vec![1, 2, 3] })
        );
    }

    #[test]
    fn a_genesis_only_w0_gives_floor_two() {
        let set = vector_set(&vectors());
        let mut w = W0Collector::new(&set);
        let n = B256::repeat_byte(3);
        w.start_round(n);
        for m in 1..3 {
            assert_eq!(w.count(n, &counted(m, 0)), None);
        }
        assert_eq!(w.count(n, &counted(3, 0)).map(|o| (o.w0, o.floor)), Some((0, 2)));
    }
}
