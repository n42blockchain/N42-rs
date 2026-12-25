// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-1 (`docs/V14_SPEC_DRAFT.md`, "Semantics"): signed view reports,
//! so a Profile-1 validator that starts without its consensus journal takes
//! its vote floor from its peers instead of an operator.
//!
//! - **Responder** ([`ConsensusEngine::view_report`]): the certificate is
//!   [`ConsensusEngine::view_report_certificate`]'s, the maximal `enter()`
//!   one this node holds (QC, TC or JC; never lower than one reported
//!   before), with `v_m = min(current view, enter(cert))`; none under the
//!   E < S silence. A QC's kind (1 Vote, 2 Commit) is its recorded signing
//!   domain ([`super::qc_domain`]), found by verification when unrecorded; a
//!   TC carries its HighQC's changes_hash; a JC is kind 4. Signed with the
//!   consensus key over `base(7, v_m) ‖ "N42VIEWRPT" ‖ nonce ‖ digest`.
//!   Whom to answer (members only, once a second per member) is the node's
//!   ([`super::view_report_limit::PerPeerReplyLimit`]).
//! - **Requester** ([`check_view_report`]): checks 1-5 in the reference
//!   order (decode, member, signature, certificate, bound), each refusal
//!   with its check id ([`ViewReportRefusal::check`]); the bound is
//!   `enter(cert) >= v_m` under the chain's `ViewAfterTimeout`. Failing 1, 3
//!   or 4 is forged (one gossip Reject); failing only 2 or 5 is dropped.
//! - **Rounds** ([`W0Collector`]): one nonce to every member; W0 the highest
//!   certificate view and N0 the highest `enter()` among 2f + 1 counted
//!   replies of one round, the floor `VAT(N0)` (`W0 + 2` at tenure 1, 2 for
//!   a genesis-only round). Replies never combine across rounds.

use std::collections::BTreeMap;
use std::time::Duration;

use alloy_primitives::B256;
use n42_h2_primitives::consensus::{
    EntryCertificate, H2V4ChainIdentity, QcDomain,
    ViewNumber,
};
use n42_h2_primitives::BlsSignature;
use n42_h2_wire::view_report::{ViewReport, ViewReportCert, ViewReportError, CERT_KIND_COMMIT_QC, CERT_KIND_TC};

use super::quorum::ConsensusSigningProfile;
use super::state_machine::ConsensusEngine;
use crate::validator::ValidatorSet;
use crate::wire_bridge;

/// How long a requester waits for one reply (round 3, item C; unmeasured).
pub const VIEW_REPORT_REPLY_TIMEOUT: Duration = Duration::from_secs(5);
/// A new round, with a fresh nonce, while none completed (unmeasured).
pub const VIEW_REPORT_ROUND_INTERVAL: Duration = Duration::from_secs(2);

/// Why a reply does not count. `Display` is the vectors' informative reason.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ViewReportRefusal {
    /// Check 1, or check 4's kind and canonical-encoding part: the body,
    /// the kind, the changes_hash rule or the certificate's bytes.
    #[error("{0}")]
    Decode(ViewReportError),
    /// Check 2: not a member of the set.
    #[error("not a member: {0}")]
    NotMember(u32),
    /// Check 2: this node's own index.
    #[error("this node's own index {0}")]
    OwnIndex(u32),
    /// Check 3: the signature bytes are not a G2 point.
    #[error("bad signature encoding")]
    SignatureEncoding,
    /// Check 3.
    #[error("signature")]
    Signature,
    /// Check 4, kinds 1-2: neither the genesis QC (kind 1) nor verifying in
    /// its kind's domain.
    #[error("certificate does not verify")]
    QcAggregate,
    /// Check 4, kind 3: the TC's aggregate.
    #[error("TC aggregate")]
    TcAggregate,
    /// Check 4, kind 3: a HighQC not below the TC, or admissible in no domain.
    #[error("TC HighQC")]
    TcHighQc,
    /// Check 4, kind 4: the JC's aggregate.
    #[error("JC aggregate")]
    JcAggregate,
    /// Its QC (a TC's HighQC) is of a view inside `--consensus.void-views`.
    #[error("certificate of view {0}, which is void on this chain")]
    VoidView(ViewNumber),
    /// Check 5: `enter(cert) < v_m`.
    #[error("{}", bound_text(*cert_view, *enter, *v_m))]
    Bound {
        /// The certificate's view.
        cert_view: ViewNumber,
        /// `enter(cert)`.
        enter: ViewNumber,
        /// The responder's view.
        v_m: ViewNumber,
    },
}

/// The schema-3 text where `enter(cert) = cert.view + 1`, else the
/// tenure-amendment one.
fn bound_text(cert_view: ViewNumber, enter: ViewNumber, v_m: ViewNumber) -> String {
    if enter == cert_view.saturating_add(1) {
        format!("bound: {cert_view} + 1 < {v_m}")
    } else {
        format!("bound: enter {enter} < {v_m}")
    }
}

impl ViewReportRefusal {
    /// A provably bad reply (checks 1, 3, 4): counts against the peer with
    /// the weight of one gossip Reject. Checks 2 and 5 are stale or
    /// misaddressed, not forged.
    pub const fn is_forged(&self) -> bool {
        !matches!(self, Self::NotMember(_) | Self::OwnIndex(_) | Self::VoidView(_) | Self::Bound { .. })
    }

    /// The draft's check id.
    pub const fn check(&self) -> &'static str {
        match self {
            Self::Decode(e) => e.check(),
            Self::NotMember(_) | Self::OwnIndex(_) => "non_member",
            Self::SignatureEncoding | Self::Signature => "signature",
            Self::QcAggregate => "qc_aggregate",
            Self::TcAggregate => "tc_aggregate",
            Self::TcHighQc => "tc_high_qc",
            Self::JcAggregate => "jc_aggregate",
            Self::VoidView(_) => "void_view",
            Self::Bound { .. } => "bound",
        }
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
    /// `enter(cert)`: the N0 candidate.
    pub enter: ViewNumber,
    /// The certificate, verified.
    pub cert: ViewReportCert,
    /// The changes_hash it carried.
    pub changes_hash: B256,
    /// The domain its QC (a TC's HighQC) verified in, recorded when the QC
    /// is adopted; Unknown for a JC.
    pub qc_domain: QcDomain,
}

/// The requester's acceptance check (checks 1-5) for a reply to `nonce`,
/// against `set` under `identity`, with `vat` the chain's
/// `ViewAfterTimeout`. `own_index` is this node's index when it is a member.
pub fn check_view_report(
    body: &[u8],
    nonce: B256,
    identity: H2V4ChainIdentity,
    set: &ValidatorSet,
    own_index: Option<u32>,
    vat: impl Fn(ViewNumber) -> ViewNumber,
) -> Result<CountedViewReport, ViewReportRefusal> {
    // Check 1.
    let report = ViewReport::decode(body).map_err(ViewReportRefusal::Decode)?;
    // Check 2.
    if own_index == Some(report.member) {
        return Err(ViewReportRefusal::OwnIndex(report.member));
    }
    let public_key = set.get_public_key(report.member).map_err(|_| ViewReportRefusal::NotMember(report.member))?;
    // Check 3: over this round's nonce; covers the kind, changes_hash and
    // certificate, so they are read after it.
    let signature = BlsSignature::from_bytes(&report.signature).map_err(|_| ViewReportRefusal::SignatureEncoding)?;
    if public_key.verify_h2_v4_prevalidated(&report.signing_message(identity, nonce), &signature).is_err() {
        return Err(ViewReportRefusal::Signature);
    }
    // Check 4.
    let n = set.len() as usize;
    let profile = ConsensusSigningProfile::H2V4(identity);
    let cert = report.decode_cert(n).map_err(ViewReportRefusal::Decode)?;
    let (enter, qc_domain) = match &cert {
        ViewReportCert::VoteQc(wire) | ViewReportCert::CommitQc(wire) => {
            let commit = matches!(cert, ViewReportCert::CommitQc(_));
            // H2-v4: a kind 2 with a non-zero changes_hash, before any
            // pairing (the one rule, `check_changes_hash`).
            if commit {
                profile.check_changes_hash(report.changes_hash).map_err(|_| {
                    ViewReportRefusal::Decode(ViewReportError::NonZeroChangesHash(CERT_KIND_COMMIT_QC))
                })?;
            }
            if wire.view == 0 {
                // Only kind 1 may carry view 0, and only the genesis QC.
                if commit || !wire_bridge::is_genesis_qc(wire) {
                    return Err(ViewReportRefusal::QcAggregate);
                }
            } else {
                let qc = wire_bridge::qc_to_engine(wire, n, "view report QC")
                    .map_err(|_| ViewReportRefusal::QcAggregate)?;
                // The verification gossip uses: a PrepareQC's (Vote) or a
                // Decide's (Commit, which refuses a non-zero changes_hash on
                // H2-v4: `check_changes_hash`).
                if commit {
                    super::quorum::verify_commit_qc_with_profile(&qc, set, &report.changes_hash, profile)
                } else {
                    super::quorum::verify_qc_with_profile(&qc, set, profile)
                }
                .map_err(|_| ViewReportRefusal::QcAggregate)?;
            }
            let domain = if commit { profile.commit_domain(report.changes_hash) } else { QcDomain::Vote };
            (wire.view.saturating_add(1), domain)
        }
        ViewReportCert::Tc(wire) => {
            let tc = wire_bridge::tc_to_engine(wire, n).map_err(|_| ViewReportRefusal::TcAggregate)?;
            // H2-v4: a non-zero changes_hash, whatever the HighQC's domain,
            // before any pairing (the one rule, `check_changes_hash`).
            profile
                .check_changes_hash(report.changes_hash)
                .map_err(|_| ViewReportRefusal::Decode(ViewReportError::NonZeroChangesHash(CERT_KIND_TC)))?;
            super::quorum::verify_tc_with_profile(&tc, set, profile).map_err(|_| ViewReportRefusal::TcAggregate)?;
            // No relation between the HighQC's view and the TC's;
            // a TC of view 0 is refused by a check of its own.
            if wire.view == 0 {
                return Err(ViewReportRefusal::TcHighQc);
            }
            let domain = if wire_bridge::is_genesis_qc(&wire.high_qc) {
                QcDomain::Vote
            } else if wire.high_qc.view == 0 {
                return Err(ViewReportRefusal::TcHighQc);
            } else {
                // An embedded QC, verified as gossip verifies a TC's HighQC:
                // the Vote domain, else the Commit domain under the carried
                // changes_hash.
                super::quorum::verify_qc_domain_with_profile(&tc.high_qc, set, &report.changes_hash, profile)
                    .map_err(|_| ViewReportRefusal::TcHighQc)?
            };
            (vat(wire.view).max(wire.high_qc.view.saturating_add(1)), domain)
        }
        ViewReportCert::Jc(jc) => {
            super::quorum::verify_jc_with_profile(jc, set, profile).map_err(|_| ViewReportRefusal::JcAggregate)?;
            (jc.min_view(), QcDomain::Unknown)
        }
    };
    // Check 5.
    let cert_view = cert.view();
    if enter < report.v_m {
        return Err(ViewReportRefusal::Bound { cert_view, enter, v_m: report.v_m });
    }
    Ok(CountedViewReport {
        member: report.member,
        v_m: report.v_m,
        cert_view,
        enter,
        cert,
        changes_hash: report.changes_hash,
        qc_domain,
    })
}

/// The result of a completed round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct W0Outcome {
    /// The highest certificate view among the counted replies.
    pub w0: ViewNumber,
    /// The highest `enter()` among them (`W0 + 1` at tenure 1).
    pub n0: ViewNumber,
    /// `VAT(N0)`: the vote floor.
    pub floor: ViewNumber,
    /// The members whose replies counted, ascending.
    pub members: Vec<u32>,
}

/// One round's counted replies: (cert view, enter) per member.
#[derive(Debug, Clone)]
struct Round {
    nonce: B256,
    counted: BTreeMap<u32, (ViewNumber, ViewNumber)>,
}

/// The requester's rounds: W0 and N0 from 2f + 1 counted replies of one
/// round.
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
    /// is ignored. Returns the outcome, with the floor `vat(N0)`, once the
    /// round has 2f + 1 distinct members.
    pub fn count(
        &mut self,
        nonce: B256,
        report: &CountedViewReport,
        vat: impl Fn(ViewNumber) -> ViewNumber,
    ) -> Option<W0Outcome> {
        let round = self.round.as_mut().filter(|round| round.nonce == nonce)?;
        round.counted.insert(report.member, (report.cert_view, report.enter));
        if round.counted.len() < self.needed {
            return None;
        }
        let w0 = round.counted.values().map(|&(view, _)| view).max().unwrap_or_default();
        // N0 >= 1: the genesis QC enters 1.
        let n0 = round.counted.values().map(|&(_, enter)| enter).max().unwrap_or(1).max(1);
        Some(W0Outcome { w0, n0, floor: vat(n0), members: round.counted.keys().copied().collect() })
    }
}

impl ConsensusEngine {
    /// The H2-v4 identity this engine signs under, if any.
    pub(crate) fn h2_v4_identity(&self) -> Option<H2V4ChainIdentity> {
        match self.signing_profile {
            ConsensusSigningProfile::H2V4(identity) => Some(identity),
            _ => None,
        }
    }

    /// The wire form of a reported certificate and the changes_hash it
    /// carries: a QC's kind from its signing domain (resolved by
    /// verification when unrecorded), a TC with its HighQC's changes_hash
    /// (zero for a Vote-domain or genesis HighQC), a JC as is. `None` when a
    /// QC, or a TC's HighQC, verifies in no domain: such a report would fail
    /// check 4 at every requester and cost this node a forged-report penalty,
    /// so it is not served (the responder falls back to the next-best
    /// certificate) rather than the requester being made lenient.
    pub(super) fn report_wire_cert(&self, cert: &EntryCertificate) -> Option<(ViewReportCert, B256)> {
        match cert {
            EntryCertificate::Qc(qc) => {
                let wire = wire_bridge::qc_to_wire(qc).ok()?;
                match self.resolve_qc_domain(qc) {
                    QcDomain::Vote => Some((ViewReportCert::VoteQc(wire), B256::ZERO)),
                    QcDomain::Commit(changes_hash) => Some((ViewReportCert::CommitQc(wire), changes_hash)),
                    QcDomain::Unknown => None,
                }
            }
            EntryCertificate::Tc(tc) => {
                let changes_hash = match self.resolve_qc_domain(&tc.high_qc) {
                    QcDomain::Commit(changes_hash) => changes_hash,
                    QcDomain::Vote => B256::ZERO,
                    QcDomain::Unknown => return None,
                };
                Some((ViewReportCert::Tc(wire_bridge::tc_to_wire(tc).ok()?), changes_hash))
            }
            EntryCertificate::Jc(jc) => Some((ViewReportCert::Jc(jc.clone()), B256::ZERO)),
        }
    }

    /// V14-1 responder: the body answering `nonce`, signed with this node's
    /// key. `None` (no reply at all) off H2-v4 or under the E < S silence.
    /// The certificate is the best one that can be reported (see
    /// [`Self::view_report_certificate`]); only a reply actually built
    /// counts as reported (the "never goes down" floor).
    pub fn view_report(&mut self, nonce: B256) -> Option<Vec<u8>> {
        let identity = self.h2_v4_identity()?;
        if self.committed_head_conflict().is_some() {
            return None;
        }
        let (cert, v_m) = self.view_report_certificate()?;
        let (wire, changes_hash) = self.report_wire_cert(&cert)?;
        let mut report = ViewReport::unsigned(self.my_index, v_m, &wire, changes_hash).ok()?;
        // A signature like any other: the lock is on the disk before it.
        let lock = self.lock_for_log();
        if let Err(error) = self.vote_log.record_lock(&lock) {
            tracing::warn!(target: "n42::cl::view_report", %error, "the lock is not on the disk: no view report");
            return None;
        }
        report.signature = self.secret_key.sign_h2_v4(&report.signing_message(identity, nonce)).to_bytes();
        self.note_view_reported(cert);
        Some(report.encode())
    }

    /// V14-1 requester check against this engine's set, identity and
    /// `ViewAfterTimeout`.
    pub fn check_view_report(&self, body: &[u8], nonce: B256) -> Result<CountedViewReport, ViewReportRefusal> {
        let identity = self.h2_v4_identity().ok_or(ViewReportRefusal::Signature)?;
        // Before a signature is looked at, and so no word on the sender.
        if self.void_gate().is_some()
            && let Ok(cert) = ViewReport::decode(body).and_then(|report| report.decode_cert(self.validator_set().len() as usize))
        {
            let named = match &cert {
                ViewReportCert::VoteQc(qc) | ViewReportCert::CommitQc(qc) => qc.view,
                ViewReportCert::Tc(tc) => tc.high_qc.view,
                ViewReportCert::Jc(_) => 0,
            };
            if self.refuses_view(named) {
                return Err(ViewReportRefusal::VoidView(named));
            }
        }
        check_view_report(body, nonce, identity, self.validator_set(), Some(self.my_index), |t| self.view_after_tc(t))
    }

    /// A W0 collector for this engine's set.
    pub fn w0_collector(&self) -> W0Collector {
        W0Collector::new(self.validator_set())
    }

    /// Counts `report` in `collector`'s round under this engine's
    /// `ViewAfterTimeout`: the outcome's floor is `VAT(N0)`.
    pub fn count_view_report(
        &self,
        collector: &mut W0Collector,
        nonce: B256,
        report: &CountedViewReport,
    ) -> Option<W0Outcome> {
        collector.count(nonce, report, |t| self.view_after_tc(t))
    }

    /// A counted report's certificate is a verified certificate (AM44 item
    /// 2, AM38 item 1): its QC (a TC's HighQC) is recorded in the domain it
    /// verified in and, above the lock, adopted as the lock; a QC at or above
    /// the current view takes the normal QC jump: the node moves to
    /// `qc.view + 1` (journalled with the QC) and asks for sync. A JC is used
    /// for W0 only. The vote floor is untouched, so a journal-less node keeps
    /// abstaining until its floor is set. Returns whether the view moved.
    pub fn adopt_view_report(&mut self, report: &CountedViewReport) -> crate::ConsensusResult<bool> {
        let set_len = self.validator_set().len() as usize;
        let wire = match &report.cert {
            ViewReportCert::VoteQc(qc) | ViewReportCert::CommitQc(qc) => qc,
            ViewReportCert::Tc(tc) => &tc.high_qc,
            ViewReportCert::Jc(_) => return Ok(false),
        };
        let Ok(qc) = wire_bridge::qc_to_engine(wire, set_len, "view report QC") else {
            return Ok(false);
        };
        if let ViewReportCert::Tc(tc) = &report.cert
            && let Ok(tc) = wire_bridge::tc_to_engine(tc, set_len)
        {
            self.note_own_timeouts(&tc);
        }
        if qc.view == 0 {
            return Ok(false);
        }
        self.note_qc_domain(&qc, report.qc_domain);
        let current_view = self.round_state.current_view();
        let target_view = qc.view.saturating_add(1);
        if target_view > current_view {
            tracing::info!(target: "n42::cl::view_report", current_view, target_view, qc_view = qc.view,
                member = report.member, "a view report's QC is at or above the view: QC jump");
        }
        // AM48 1.2: a view-report result is a quorum-derived carrier: a QC
        // at the view moves it, like one above; below it, in place.
        let adoption = self.adopt_verified_qc_by(&qc, super::adoption::QcCarrier::AboveView)?;
        Ok(adoption == super::adoption::QcAdoption::Entered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validator::LeaderSelector;
    use crate::ValidatorInfo;
    use alloy_primitives::Address;
    use n42_h2_primitives::BlsPublicKey;
    use n42_h2_wire::view_report::{CERT_KIND_JC, CERT_KIND_TC};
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

    fn identity(v: &Value) -> H2V4ChainIdentity {
        H2V4ChainIdentity {
            chain_id: v["chain_id"].as_u64().expect("chain"),
            genesis_hash: B256::from_slice(&hex_bytes(&v["genesis_hash"])),
        }
    }

    fn vat1(t: u64) -> u64 {
        LeaderSelector::view_after_timeout(t, 1, 0, true)
    }

    fn vat8(t: u64) -> u64 {
        LeaderSelector::view_after_timeout(t, 8, 200, true)
    }

    /// Every V14-1 vector of both tables (tenure 1 and tenure 8, each under
    /// its own VAT): an accept counts with its certificate view (and its
    /// `enter` where the vector gives one), a refusal refuses with a check id
    /// of the vector's set, and the reason text where it is the codec's.
    #[test]
    fn every_view_report_vector_by_outcome_and_check_id() {
        let v = vectors();
        let set = vector_set(&v);
        let identity = identity(&v);
        let (mut accepts, mut refusals, mut kinds) = (0, 0, std::collections::BTreeSet::new());
        for (table, vat) in [("item1_view_report", vat1 as fn(u64) -> u64), ("item1_view_report_tenure8", vat8)] {
            let item = &v[table];
            let nonce = B256::from_slice(&hex_bytes(&item["nonce"]));
            for (name, entry) in item.as_object().expect("object") {
                let Some(result) = entry.get("result") else { continue };
                let nonce = entry.get("checked_against_nonce").map_or(nonce, |n| B256::from_slice(&hex_bytes(n)));
                let got = check_view_report(&hex_bytes(&entry["response_body"]), nonce, identity, &set, None, vat);
                if result["accept"].as_bool() == Some(true) {
                    accepts += 1;
                    let counted = got.unwrap_or_else(|e| panic!("{table}.{name}: refused: {e}"));
                    assert_eq!(counted.cert_view, result["cert_view"].as_u64().expect("view"), "{name}");
                    if let Some(enter) = result["enter"].as_u64() {
                        assert_eq!(counted.enter, enter, "{name}: enter");
                    }
                    kinds.insert(counted.cert.kind());
                } else {
                    refusals += 1;
                    let refusal = got.expect_err(name);
                    let ids: Vec<String> = match &result["check"] {
                        Value::String(id) => vec![id.clone()],
                        Value::Array(ids) => ids.iter().map(|id| id.as_str().expect("id").to_owned()).collect(),
                        other => panic!("{name}: check {other}"),
                    };
                    assert!(ids.iter().any(|id| id == refusal.check()), "{table}.{name}: {} ({refusal}) not in {ids:?}", refusal.check());
                    if ids.len() == 1 && matches!(refusal, ViewReportRefusal::Bound { .. } | ViewReportRefusal::Signature) {
                        assert_eq!(refusal.to_string(), result["reason"].as_str().expect("reason"), "{name}: reason");
                    }
                }
            }
        }
        assert!(accepts >= 9 && refusals >= 26, "{accepts} accepts, {refusals} refusals");
        // The one kind-2 accept carried a non-zero changes_hash and became a
        // refusal under n42-b2's ruling (option A); the view_cert vectors
        // carry a kind-2 accept over zero.
        assert_eq!(kinds.into_iter().collect::<Vec<_>>(), vec![1, 3, 4], "accepts of every other kind");
    }

    /// Check 2 and 5 are not forged; the rest of the refusals are.
    #[test]
    fn check_two_refuses_own_index_and_non_members_without_penalty() {
        let v = vectors();
        let set = vector_set(&v);
        let identity = identity(&v);
        let item = &v["item1_view_report"];
        let nonce = B256::from_slice(&hex_bytes(&item["nonce"]));
        let body = hex_bytes(&item["accept_qc"]["response_body"]);
        let own = check_view_report(&body, nonce, identity, &set, Some(2), vat1).expect_err("own");
        assert_eq!(own, ViewReportRefusal::OwnIndex(2));
        assert!(!own.is_forged());
        let mut stranger = body.clone();
        stranger[1] = 9;
        let refusal = check_view_report(&stranger, nonce, identity, &set, None, vat1).expect_err("stranger");
        assert_eq!(refusal, ViewReportRefusal::NotMember(9));
        assert!(!refusal.is_forged());
        let low = check_view_report(&hex_bytes(&item["refuse_low_qc"]["response_body"]), nonce, identity, &set, None, vat1)
            .expect_err("low");
        assert!(!low.is_forged(), "a stale reply costs nothing");
        let forged = check_view_report(&body, B256::repeat_byte(1), identity, &set, None, vat1).expect_err("nonce");
        assert!(forged.is_forged());
    }

    /// Kind 4 counts with `enter = min(view_i)`; a JC whose aggregate does
    /// not verify is forged; a mid-window JC is not rounded at tenure 8.
    #[test]
    fn kind_four_counts_with_enter_min_view() {
        let v = vectors();
        let set = vector_set(&v);
        let identity = identity(&v);
        let item = &v["item1_view_report"];
        let nonce = B256::from_slice(&hex_bytes(&item["nonce"]));
        let counted =
            check_view_report(&hex_bytes(&item["accept_jc_mixed_views"]["response_body"]), nonce, identity, &set, None, vat1)
                .expect("counts");
        assert_eq!((counted.cert.kind(), counted.cert_view, counted.enter), (CERT_KIND_JC, 40, 41));
        let bad = check_view_report(&hex_bytes(&item["refuse_jc_bad_aggregate"]["response_body"]), nonce, identity, &set, None, vat1)
            .expect_err("bad");
        assert_eq!(bad, ViewReportRefusal::JcAggregate);
        assert!(bad.is_forged());
        let t8 = &v["item1_view_report_tenure8"];
        let counted =
            check_view_report(&hex_bytes(&t8["accept_jc_mid_window"]["response_body"]), nonce, identity, &set, None, vat8)
                .expect("counts");
        assert_eq!((counted.cert_view, counted.enter), (42, 43));
        let tc = check_view_report(&hex_bytes(&t8["accept_tc_rotated"]["response_body"]), nonce, identity, &set, None, vat8)
            .expect("counts");
        assert_eq!((tc.cert.kind(), tc.enter), (CERT_KIND_TC, 48));
        // The same TC at tenure 1 enters 41 < v_m 48.
        let refused =
            check_view_report(&hex_bytes(&t8["accept_tc_rotated"]["response_body"]), nonce, identity, &set, None, vat1)
                .expect_err("tenure 1");
        assert_eq!(refused.check(), "bound");
    }

    fn counted(member: u32, cert_view: u64, enter: u64) -> CountedViewReport {
        CountedViewReport {
            member,
            v_m: enter,
            cert_view,
            enter,
            cert: ViewReportCert::VoteQc(n42_h2_wire::h2_wire::H2QuorumCertificate {
                view: 0,
                block_hash: B256::ZERO,
                aggregate_signature: Vec::new(),
                signers_bitmap: Vec::new(),
            }),
            changes_hash: B256::ZERO,
            qc_domain: QcDomain::Vote,
        }
    }

    #[test]
    fn w0_needs_two_f_plus_one_of_one_round() {
        let set = vector_set(&vectors());
        let mut w = W0Collector::new(&set);
        assert_eq!(w.needed(), 3);
        let (a, b) = (B256::repeat_byte(1), B256::repeat_byte(2));
        w.start_round(a);
        assert_eq!(w.count(a, &counted(1, 40, 41), vat1), None);
        assert_eq!(w.count(a, &counted(1, 41, 42), vat1), None, "a member counts once");
        assert_eq!(w.count(a, &counted(2, 39, 40), vat1), None);
        w.start_round(b);
        assert_eq!(w.count(a, &counted(3, 99, 100), vat1), None, "a reply to the old round is not counted");
        assert_eq!(w.counted(), 0, "the old round's nonce counts nothing in the new one");
        assert_eq!(w.count(b, &counted(3, 40, 41), vat1), None, "replies never combine across rounds");
        assert_eq!(w.count(b, &counted(1, 7, 8), vat1), None);
        assert_eq!(
            w.count(b, &counted(2, 12, 13), vat1),
            Some(W0Outcome { w0: 40, n0: 41, floor: 42, members: vec![1, 2, 3] })
        );
    }

    #[test]
    fn a_genesis_only_round_gives_floor_two() {
        let set = vector_set(&vectors());
        let mut w = W0Collector::new(&set);
        let n = B256::repeat_byte(3);
        w.start_round(n);
        for m in 1..3 {
            assert_eq!(w.count(n, &counted(m, 0, 1), vat1), None);
        }
        assert_eq!(w.count(n, &counted(3, 0, 1), vat1).map(|o| (o.w0, o.n0, o.floor)), Some((0, 1, 2)));
    }

    /// The tenure amendment: N0 is the highest `enter()`, not W0 + 1, and
    /// the floor is VAT(N0). A TC(40) at tenure 8 enters 48: floor 56, where
    /// the highest view (a QC of 41) would give 48.
    #[test]
    fn the_floor_is_vat_of_the_highest_enter() {
        let set = vector_set(&vectors());
        let mut w = W0Collector::new(&set);
        let n = B256::repeat_byte(4);
        w.start_round(n);
        assert_eq!(w.count(n, &counted(1, 41, 42), vat8), None);
        assert_eq!(w.count(n, &counted(2, 40, vat8(40)), vat8), None);
        let outcome = w.count(n, &counted(3, 0, 1), vat8).expect("complete");
        assert_eq!((outcome.w0, outcome.n0, outcome.floor), (41, 48, 56));
    }
}
