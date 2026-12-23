// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-1 on the wire: the QC signing-domain tag (Q4) from where QCs
//! are formed, verified and journalled to the report's kind.

use std::sync::{Arc, Mutex};

use super::profile1_tests::{engine, follower_of, prepare_qc, Keys};
use super::*;
use crate::VoteRules;
use n42_h2_primitives::consensus::{Decide, EntryCertificate, QcDomain, TimeoutCertificate};

/// A Commit-domain QC for `(view, block)` under `changes_hash`, signed by
/// three validators.
pub(super) fn commit_qc(
    engine: &ConsensusEngine,
    sks: &Keys,
    vs: &ValidatorSet,
    view: u64,
    block: B256,
    changes_hash: B256,
) -> QuorumCertificate {
    let message = engine.signing_profile.commit_message(view, block, changes_hash);
    let mut collector = VoteCollector::new(view, block, vs.len());
    for i in 0..3u32 {
        collector.add_vote(i, engine.signing_profile.sign(&sks[i as usize], &message)).expect("a vote");
    }
    collector.build_qc_with_profile_message(vs, &message, engine.signing_profile).expect("a QC")
}

/// A TC of `view` signed by validators 1-3 over `high_qc`.
pub(super) fn tc(engine: &ConsensusEngine, sks: &Keys, view: u64, high_qc: QuorumCertificate) -> TimeoutCertificate {
    let message = engine.signing_profile.timeout_message(view);
    let sigs: Vec<_> = (1..4).map(|i| engine.signing_profile.sign(&sks[i], &message)).collect();
    let refs: Vec<_> = sigs.iter().collect();
    let aggregate = n42_h2_primitives::bls::AggregateSignature::aggregate(&refs).expect("aggregate");
    let mut signers = bitvec::bitvec![u8, bitvec::order::Msb0; 0; 4];
    for i in 1..4 {
        signers.set(i, true);
    }
    TimeoutCertificate { view, aggregate_signature: aggregate, signers, high_qc }
}

/// A vote log that keeps the domain of every entry it was handed.
#[derive(Debug, Default)]
struct DomainLog {
    entries: Mutex<Vec<(u64, &'static str, QcDomain)>>,
}

impl VoteLogWriter for DomainLog {
    fn record_vote(&self, _: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
    }
    fn record_commit_vote(&self, _: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
    }
    fn record_view_entry_with_domain(&self, view: u64, entry: &EntryCertificate, domain: QcDomain) -> ConsensusResult<()> {
        self.entries.lock().expect("entries").push((view, entry.kind_name(), domain));
        Ok(())
    }
}

/// The any-domain check (a justify, a HighQC, a jump QC) records the domain
/// that verified: a Prepare QC is the Vote domain, a Commit QC the Commit
/// domain under its changes_hash; a QC never seen reads Unknown.
#[test]
fn the_any_domain_check_records_the_domain_that_verified() {
    let (e, sks, vs, _rx) = engine(0, true, VoteRules::PROFILE1);
    let prepare = prepare_qc(&e, &sks, &vs, 5, B256::repeat_byte(0x51));
    let commit = commit_qc(&e, &sks, &vs, 5, B256::repeat_byte(0x51), B256::ZERO);
    assert_eq!(e.qc_domain(&prepare), QcDomain::Unknown);
    e.verify_qc_any_domain_or_known(&prepare).expect("verifies");
    e.verify_qc_any_domain_or_known(&commit).expect("verifies");
    assert_eq!(e.qc_domain(&prepare), QcDomain::Vote);
    assert_eq!(e.qc_domain(&commit), QcDomain::Commit(B256::ZERO), "same view and block, the other domain");
    assert_eq!(e.qc_domain(&QuorumCertificate::genesis()), QcDomain::Vote, "the genesis QC is kind 1");
}

/// A Decide's Commit QC and a PrepareQC message's QC are recorded in the
/// domain their message fixes, also when they arrive late.
#[test]
fn decide_and_prepare_qc_messages_record_their_fixed_domain() {
    use n42_h2_primitives::consensus::PrepareQC;
    let me = follower_of(&[5, 6, 10]);
    let (mut e, sks, vs, _rx) = engine(me, true, VoteRules::PROFILE1);
    e.advance_to_view(10).expect("view 10");
    let block = B256::repeat_byte(0x52);
    let commit = commit_qc(&e, &sks, &vs, 5, block, B256::ZERO);
    let decide = Decide { view: 5, block_hash: block, commit_qc: commit.clone(), validator_changes_hash: B256::ZERO };
    let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(decide)));
    assert_eq!(e.qc_domain(&commit), QcDomain::Commit(B256::ZERO));
    let prepare = prepare_qc(&e, &sks, &vs, 6, B256::repeat_byte(0x53));
    let msg = PrepareQC { view: 6, block_hash: prepare.block_hash, qc: prepare.clone() };
    let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(msg)));
    assert_eq!(e.qc_domain(&prepare), QcDomain::Vote);
}

/// The safe reading of a missing tag: the domain is found by verification
/// and recorded; a QC that verifies in neither domain stays Unknown.
#[test]
fn an_unknown_domain_is_resolved_by_verification_never_assumed() {
    let (e, sks, vs, _rx) = engine(0, true, VoteRules::PROFILE1);
    let commit = commit_qc(&e, &sks, &vs, 7, B256::repeat_byte(0x54), B256::ZERO);
    assert_eq!(e.qc_domain(&commit), QcDomain::Unknown);
    assert_eq!(e.resolve_qc_domain(&commit), QcDomain::Commit(B256::ZERO));
    assert_eq!(e.qc_domain(&commit), QcDomain::Commit(B256::ZERO), "recorded");
    let mut junk = commit;
    junk.view = 8;
    assert_eq!(e.resolve_qc_domain(&junk), QcDomain::Unknown, "not mislabelled as the Vote domain");
}

/// The journal gets the domain of the entry's QC (a TC's HighQC's); a
/// restore records the domain that verifies, whatever the tag.
#[test]
fn entries_are_journalled_and_restored_with_their_qc_domain() {
    let (mut e, sks, vs, _rx) = engine(0, true, VoteRules::PROFILE1);
    let log = Arc::new(DomainLog::default());
    e.vote_log = log.clone();
    let commit = commit_qc(&e, &sks, &vs, 9, B256::repeat_byte(0x55), B256::ZERO);
    e.verify_qc_any_domain_or_known(&commit).expect("verifies");
    e.journal_view_entry(10, Some(EntryCertificate::Qc(commit.clone()))).expect("written");
    let timeout_cert = tc(&e, &sks, 12, commit.clone());
    e.journal_view_entry(13, Some(EntryCertificate::Tc(timeout_cert))).expect("written");
    let unseen = prepare_qc(&e, &sks, &vs, 20, B256::repeat_byte(0x56));
    e.journal_view_entry(21, Some(EntryCertificate::Qc(unseen.clone()))).expect("written");
    assert_eq!(
        *log.entries.lock().expect("entries"),
        vec![
            (10, "QC", QcDomain::Commit(B256::ZERO)),
            (13, "TC", QcDomain::Commit(B256::ZERO)),
            (21, "QC", QcDomain::Unknown),
        ]
    );

    // A restart: verified, and recorded in the domain that verified,
    // whatever the journal's tag says (none in an old journal).
    for tag in [QcDomain::Vote, QcDomain::Unknown, QcDomain::Commit(B256::ZERO)] {
        let (mut restarted, ..) = engine(0, true, VoteRules::PROFILE1);
        restarted.restore_entry_certificates_with_domains(vec![(EntryCertificate::Qc(unseen.clone()), tag)]);
        assert_eq!(restarted.qc_domain(&unseen), QcDomain::Vote, "tagged {tag:?}");
    }
    // One that does not verify leaves no record at all.
    let (mut restarted, ..) = engine(0, true, VoteRules::PROFILE1);
    let mut forged = unseen;
    forged.view = 30;
    restarted.restore_entry_certificates_with_domains(vec![(EntryCertificate::Qc(forged.clone()), QcDomain::Vote)]);
    assert_eq!(restarted.qc_domain(&forged), QcDomain::Unknown);
    assert!(restarted.journalled_entry().is_none());
}

/// Under H2-v4 every Commit QC signs the zero changes_hash
/// (`ConsensusSigningProfile::commit_message`), so its domain is
/// `Commit(0)`, and a non-zero changes_hash is refused before any pairing
/// on every Commit-domain path (`check_changes_hash`, n42-b2's ruling,
/// option A): reporting one as kind 2 would make the report fail at every
/// requester.
#[test]
fn an_h2_v4_commit_qc_is_in_the_zero_changes_hash_domain() {
    let (e, sks, vs, _rx) = engine(0, true, VoteRules::PROFILE1);
    let cached = B256::repeat_byte(9);
    let commit = commit_qc(&e, &sks, &vs, 7, B256::repeat_byte(0x57), cached);
    let domain = crate::protocol::quorum::verify_qc_domain_with_profile(&commit, &vs, &B256::ZERO, e.signing_profile)
        .expect("verifies");
    assert_eq!(domain, QcDomain::Commit(B256::ZERO));
    for refused in [
        crate::protocol::quorum::verify_qc_domain_with_profile(&commit, &vs, &cached, e.signing_profile).map(|_| ()),
        crate::protocol::quorum::verify_commit_qc_with_profile(&commit, &vs, &cached, e.signing_profile),
    ] {
        assert!(matches!(refused, Err(crate::ConsensusError::H2V4ValidatorChangesUnsupported)), "{refused:?}");
    }
    assert_eq!(e.signing_profile.commit_domain(cached), QcDomain::Commit(B256::ZERO));
    let (native, ..) = engine(0, false, VoteRules::TODAY);
    assert_eq!(native.signing_profile.commit_domain(cached), QcDomain::Commit(cached), "the native profile signs it");
}

// ---------------------------------------------------------------------------
// Q5: the responder's report through the requester's check
// ---------------------------------------------------------------------------

use crate::protocol::view_report::{ViewReportRefusal, W0Outcome};
use crate::protocol::vote_floor::VoteFloor;
use n42_h2_wire::view_report::{ViewReport, CERT_KIND_COMMIT_QC, CERT_KIND_JC, CERT_KIND_TC, CERT_KIND_VOTE_QC};

/// Four engines of one set, with their output receivers kept open.
fn engines() -> (Vec<ConsensusEngine>, Keys, ValidatorSet, Vec<mpsc::Receiver<EngineOutput>>) {
    let mut out = Vec::new();
    let mut rxs = Vec::new();
    let mut keys = Vec::new();
    let mut set = None;
    for me in 0..4 {
        let (e, sks, vs, rx) = engine(me, true, VoteRules::PROFILE1);
        out.push(e);
        rxs.push(rx);
        keys = sks;
        set = Some(vs);
    }
    (out, keys, set.expect("a set"), rxs)
}

fn kind_and_v_m(body: &[u8]) -> (u8, u64) {
    let report = ViewReport::decode(body).expect("decode");
    (report.cert_kind, report.v_m)
}

/// The one signature a member still gives after its execution layer refused
/// a committed block: its view report. After the safety halt the service
/// answers none (`h2-node`, `service_view_report_tests`); the engine keeps
/// only the first halt's reason, so it does not decide that.
#[test]
fn a_member_halted_on_an_invalid_commit_still_reports_its_view() {
    let (mut es, _sks, _vs, _rxs) = engines();
    let nonce = B256::repeat_byte(0x12);
    es[1].halt_voting("commit_invalid");
    let body = es[1].view_report(nonce).expect("a report");
    assert!(es[0].check_view_report(&body, nonce).is_ok(), "it counts");
}

#[test]
fn fresh_members_report_the_genesis_qc() {
    let (mut es, _sks, _vs, _rxs) = engines();
    let nonce = B256::repeat_byte(0x11);
    let body = es[1].view_report(nonce).expect("a report");
    let report = ViewReport::decode(&body).expect("decode");
    assert_eq!((report.member, report.v_m, report.cert_kind), (1, 1, CERT_KIND_VOTE_QC), "view 1, genesis enters 1");
    let counted = es[0].check_view_report(&body, nonce).expect("counts");
    assert_eq!((counted.cert_view, counted.enter), (0, 1));
    assert_eq!(es[0].check_view_report(&body, B256::repeat_byte(0x12)), Err(ViewReportRefusal::Signature));
    assert_eq!(es[1].check_view_report(&body, nonce), Err(ViewReportRefusal::OwnIndex(1)), "not this node");
}

/// The kind tag on the wire: a Prepare QC is reported as kind 1, a Commit
/// QC (its domain recorded where it was verified) as kind 2 with the zero
/// changes_hash, a TC as kind 3, a JC as kind 4; each counts at a peer.
#[test]
fn each_held_certificate_is_reported_under_its_kind() {
    let (mut es, sks, vs, _rxs) = engines();
    let nonce = B256::repeat_byte(0x21);
    let qc = prepare_qc(&es[2], &sks, &vs, 5, B256::repeat_byte(0x55));
    es[2].verify_qc_any_domain_or_known(&qc).expect("verifies");
    es[2].advance_to_view(9).expect("view 9");
    assert!(es[2].adopt_verified_qc(&qc), "below the view: in place (AM48 1.2)");
    let body = es[2].view_report(nonce).expect("a report");
    assert_eq!(kind_and_v_m(&body), (CERT_KIND_VOTE_QC, 6), "v_m = min(view, enter)");
    assert_eq!(es[0].check_view_report(&body, nonce).expect("counts").cert_view, 5);

    let commit = commit_qc(&es[2], &sks, &vs, 7, B256::repeat_byte(0x66), B256::ZERO);
    es[2].verify_qc_any_domain_or_known(&commit).expect("verifies");
    assert!(es[2].adopt_verified_qc(&commit));
    let body = es[2].view_report(nonce).expect("a report");
    let report = ViewReport::decode(&body).expect("decode");
    assert_eq!((report.cert_kind, report.changes_hash), (CERT_KIND_COMMIT_QC, B256::ZERO));
    assert_eq!(es[1].check_view_report(&body, nonce).expect("counts").cert_view, 7);

    let timeout_cert = tc(&es[2], &sks, 8, commit);
    es[2].high_tc = Some(timeout_cert);
    let body = es[2].view_report(nonce).expect("a report");
    assert_eq!(kind_and_v_m(&body), (CERT_KIND_TC, 9));
    assert_eq!(es[3].check_view_report(&body, nonce).expect("counts").cert_view, 8);
}

/// A JC built from two members' Timeouts at views 11 and 12 (f + 1 = 2).
fn jc_of(e: &ConsensusEngine, sks: &Keys) -> n42_h2_primitives::consensus::JoinCertificate {
    let sigs = [e.signing_profile.sign(&sks[1], &e.signing_profile.timeout_message(11)),
        e.signing_profile.sign(&sks[3], &e.signing_profile.timeout_message(12))];
    let refs: Vec<_> = sigs.iter().collect();
    let aggregate = n42_h2_primitives::bls::AggregateSignature::aggregate(&refs).expect("aggregate");
    n42_h2_primitives::consensus::JoinCertificate::new(vec![(1, 11), (3, 12)], aggregate)
}

#[test]
fn a_member_that_joined_by_a_jc_reports_kind_four() {
    let (mut es, sks, _vs, _rxs) = engines();
    let jc = jc_of(&es[2], &sks);
    es[2].advance_to_view_by(11, EntryCertificate::Jc(jc)).expect("joined 11");
    let nonce = B256::repeat_byte(0x23);
    let body = es[2].view_report(nonce).expect("a report");
    assert_eq!(kind_and_v_m(&body), (CERT_KIND_JC, 11), "v_m = min(view 11, enter 11)");
    let counted = es[0].check_view_report(&body, nonce).expect("counts");
    assert_eq!((counted.cert_view, counted.enter), (10, 11));
    assert!(!es[0].adopt_view_report(&counted).expect("adopt"), "a JC is used for W0 only");
    assert_eq!(es[0].current_view(), 1);
}

/// The kind tag decides: a Commit QC whose recorded domain says Vote would
/// be refused by every requester (the mutation this pins). Here the tag is
/// right because it came from the verification.
#[test]
fn a_wrong_kind_is_refused_as_forged() {
    let (mut es, sks, vs, _rxs) = engines();
    let commit = commit_qc(&es[2], &sks, &vs, 7, B256::repeat_byte(0x67), B256::ZERO);
    // A memo that (wrongly) says Vote.
    es[2].note_qc_domain(&commit, QcDomain::Vote);
    es[2].entry_journal_for_tests(EntryCertificate::Qc(commit));
    es[2].advance_to_view(8).expect("view 8");
    let nonce = B256::repeat_byte(0x24);
    let body = es[2].view_report(nonce).expect("a report");
    assert_eq!(kind_and_v_m(&body).0, CERT_KIND_VOTE_QC);
    let refusal = es[0].check_view_report(&body, nonce).expect_err("refused");
    assert_eq!(refusal.check(), "qc_aggregate");
    assert!(refusal.is_forged());
}

/// A journal whose tag is wrong is put right by the check at start: the
/// report carries the kind that verifies, and it counts.
#[test]
fn a_wrong_tag_in_the_journal_is_corrected_at_start() {
    let (mut es, sks, vs, _rxs) = engines();
    let commit = commit_qc(&es[2], &sks, &vs, 7, B256::repeat_byte(0x67), B256::ZERO);
    es[2].restore_entry_certificates_with_domains(vec![(EntryCertificate::Qc(commit), QcDomain::Vote)]);
    es[2].advance_to_view(8).expect("view 8");
    let nonce = B256::repeat_byte(0x26);
    let body = es[2].view_report(nonce).expect("a report");
    assert_eq!(kind_and_v_m(&body), (CERT_KIND_COMMIT_QC, 8));
    es[0].check_view_report(&body, nonce).expect("counts");
}

/// The E < S silence on the responder: no body at all, then a body once an
/// entry reaches S.
#[test]
fn a_silenced_member_sends_no_report() {
    let (mut es, sks, vs, _rxs) = engines();
    es[2].round_state.record_vote(10);
    assert!(es[2].view_report_silenced());
    assert!(es[2].view_report(B256::repeat_byte(0x25)).is_none(), "no reply at all");
    let commit = commit_qc(&es[2], &sks, &vs, 10, B256::repeat_byte(0x68), B256::ZERO);
    es[2].verify_qc_any_domain_or_known(&commit).expect("verifies");
    es[2].advance_to_view_by(11, EntryCertificate::Qc(commit)).expect("entered 11");
    assert!(!es[2].view_report_silenced());
    let body = es[2].view_report(B256::repeat_byte(0x25)).expect("answers now");
    assert_eq!(kind_and_v_m(&body), (CERT_KIND_COMMIT_QC, 11));
}

/// The journal-less member: abstains until 2f + 1 counted replies of one
/// round, then takes VAT(N0) (W0 + 2 at tenure 1) and adopts the reported
/// QC as a lock.
#[test]
fn a_journal_less_member_takes_its_floor_from_its_peers() {
    let (mut es, sks, vs, _rxs) = engines();
    let qc = prepare_qc(&es[1], &sks, &vs, 12, B256::repeat_byte(0x77));
    es[1].verify_qc_any_domain_or_known(&qc).expect("verifies");
    es[1].advance_to_view(13).expect("view 13");
    assert!(es[1].adopt_verified_qc(&qc), "below the view: in place (AM48 1.2)");
    es[0].abstain_without_floor();
    assert!(es[0].vote_floor().is_abstaining());

    let mut w0 = es[0].w0_collector();
    let nonce = B256::repeat_byte(0x31);
    w0.start_round(nonce);
    let mut outcome = None;
    for m in 1..4 {
        let body = es[m].view_report(nonce).expect("a report");
        let counted = es[0].check_view_report(&body, nonce).expect("counts");
        es[0].adopt_view_report(&counted).expect("adopt");
        outcome = es[0].count_view_report(&mut w0, nonce, &counted);
    }
    let outcome = outcome.expect("complete");
    assert_eq!(outcome, W0Outcome { w0: 12, n0: 13, floor: 14, members: vec![1, 2, 3] });
    es[0].set_vote_floor(outcome.floor).expect("floor");
    assert_eq!(*es[0].vote_floor(), VoteFloor::At(14));
    assert_eq!(es[0].locked_qc().view, 12, "the reported QC above the lock is adopted");
    assert_eq!(es[0].current_view(), 13, "and the view jumped to qc.view + 1");
    assert_eq!(es[0].journalled_enter(), 13, "the jump is journalled with its QC");
}

/// V14-1 only raises: an operator floor above the reported one is kept.
#[test]
fn an_operator_floor_above_the_reported_one_wins() {
    let (mut es, _sks, _vs, _rxs) = engines();
    es[0].set_vote_floor(30).expect("operator");
    es[0].set_vote_floor(2).expect("v14-1");
    assert_eq!(*es[0].vote_floor(), VoteFloor::At(30));
}

/// n42-26's `v14_1_view_report_qc_above_the_view_jumps_and_locks`: a
/// verified QC in a view report above the node's view takes the normal QC
/// jump (lock, view `qc.view + 1`, a sync request); the node still abstains.
#[test]
fn v14_1_view_report_qc_above_the_view_jumps_and_locks() {
    use super::profile1_tests::{outputs, propose, votes_for};
    let (mut es, sks, vs, _rxs) = engines();
    let (mut me, _, _, mut rx) = engine(0, true, VoteRules::PROFILE1);
    me.abstain_without_floor();
    let _ = outputs(&mut rx);
    assert_eq!(me.current_view(), 1);

    let block = B256::repeat_byte(0x99);
    let qc = prepare_qc(&es[1], &sks, &vs, 12, block);
    es[1].advance_to_view(13).expect("view 13");
    assert!(es[1].adopt_verified_qc(&qc), "below the view: in place (AM48 1.2)");
    let nonce = B256::repeat_byte(0x41);
    let body = es[1].view_report(nonce).expect("a report");
    let counted = me.check_view_report(&body, nonce).expect("counts");
    assert!(me.adopt_view_report(&counted).expect("adopt"), "the view moved");

    assert_eq!(me.locked_qc().view, 12, "locked on the reported QC");
    assert_eq!(me.locked_qc().block_hash, block);
    assert_eq!(me.current_view(), 13, "qc.view + 1");
    assert_eq!(me.qc_domain(&qc), QcDomain::Vote, "recorded in the domain it verified in");
    let out = outputs(&mut rx);
    assert!(
        out.iter().any(|o| matches!(o, EngineOutput::SyncRequired { local_view: 1, target_view: 13 })),
        "a sync request for the reported block"
    );
    assert!(me.vote_floor().is_abstaining(), "still abstaining: no floor yet");

    let next = B256::repeat_byte(0x9a);
    let _ = propose(&mut me, &sks, 13, next, qc);
    me.remember_test_block(next, block, 13);
    let _ = me.process_event(ConsensusEvent::BlockChecked(next));
    assert_eq!(votes_for(&outputs(&mut rx), next), 0, "no vote before the floor is set");
}

// ---------------------------------------------------------------------------
// Follow-up: certificates that embed a QC of no known domain
// ---------------------------------------------------------------------------

/// A Commit QC signed over a non-zero changes_hash under H2-v4 (a QC an old
/// journal could hold untagged): it verifies in neither the Vote domain nor
/// the H2-v4 Commit domain (zero changes_hash), so its domain stays Unknown.
fn no_domain_qc(e: &ConsensusEngine, sks: &Keys, vs: &ValidatorSet, view: u64, block: B256) -> QuorumCertificate {
    let identity = e.h2_v4_identity().expect("h2-v4");
    let message =
        n42_h2_primitives::consensus::h2_v4_commit_signing_message(identity, view, block, B256::repeat_byte(0x77)).to_vec();
    let mut collector = VoteCollector::new(view, block, vs.len());
    for i in 0..3u32 {
        collector.add_vote(i, e.signing_profile.sign(&sks[i as usize], &message)).expect("a vote");
    }
    let qc = collector.build_qc_with_profile_message(vs, &message, e.signing_profile).expect("a QC");
    assert_eq!(e.resolve_qc_domain(&qc), QcDomain::Unknown, "no known domain");
    qc
}

/// A TC whose HighQC has no known domain is not served (it would fail check
/// 4 at every requester and cost this honest node a forged-report penalty):
/// the responder reports the next best certificate, which counts.
#[test]
fn a_tc_embedding_a_qc_of_no_known_domain_is_not_served() {
    let (mut es, sks, vs, _rxs) = engines();
    let qc = prepare_qc(&es[2], &sks, &vs, 5, B256::repeat_byte(0x55));
    es[2].verify_qc_any_domain_or_known(&qc).expect("verifies");
    let high = no_domain_qc(&es[2], &sks, &vs, 6, B256::repeat_byte(0x56));
    es[2].high_tc = Some(tc(&es[2], &sks, 8, high));
    es[2].advance_to_view(9).expect("view 9");
    assert!(es[2].adopt_verified_qc(&qc), "below the view: in place (AM48 1.2)");
    let nonce = B256::repeat_byte(0x61);
    let body = es[2].view_report(nonce).expect("a report");
    assert_eq!(kind_and_v_m(&body), (CERT_KIND_VOTE_QC, 6), "QC(5), not TC(8)");
    let counted = es[0].check_view_report(&body, nonce).expect("an honest node's report counts");
    assert_eq!(counted.cert_view, 5);
}

/// The best certificate a QC of no known domain: the responder falls back
/// to the next best instead of not replying, and only a reply actually
/// built is recorded as reported.
#[test]
fn the_responder_falls_back_and_records_only_what_it_sent() {
    let (mut es, sks, vs, _rxs) = engines();
    let qc = prepare_qc(&es[2], &sks, &vs, 5, B256::repeat_byte(0x55));
    es[2].verify_qc_any_domain_or_known(&qc).expect("verifies");
    es[2].advance_to_view(9).expect("view 9");
    assert!(es[2].adopt_verified_qc(&qc), "below the view: in place (AM48 1.2)");
    es[2].prepare_qc = Some(no_domain_qc(&es[2], &sks, &vs, 7, B256::repeat_byte(0x57)));
    let nonce = B256::repeat_byte(0x62);
    let body = es[2].view_report(nonce).expect("falls back, still replies");
    assert_eq!(kind_and_v_m(&body), (CERT_KIND_VOTE_QC, 6));
    assert_eq!(es[0].check_view_report(&body, nonce).expect("counts").cert_view, 5);

    // A better certificate chosen but never sent is not recorded: once it
    // is gone, the report is what was really sent before, QC(5).
    let higher = prepare_qc(&es[2], &sks, &vs, 8, B256::repeat_byte(0x58));
    es[2].verify_qc_any_domain_or_known(&higher).expect("verifies");
    es[2].prepare_qc = Some(higher);
    let (chosen, _) = es[2].view_report_certificate().expect("a choice");
    assert_eq!(chosen.view(), 8);
    es[2].prepare_qc = None;
    let body = es[2].view_report(B256::repeat_byte(0x63)).expect("a report");
    assert_eq!(ViewReport::decode(&body).expect("decode").v_m, 6, "QC(5): the unsent QC(8) was not recorded");
}

/// The journalled certificate enters S but cannot be sent, and the next best
/// enters below S: no reply, rather than a report below a signed view. The
/// next entry by a certificate that can be sent ends it.
#[test]
fn a_fallback_certificate_below_the_signed_view_is_not_sent() {
    let (mut es, sks, vs, _rxs) = engines();
    let qc = prepare_qc(&es[2], &sks, &vs, 5, B256::repeat_byte(0x55));
    es[2].verify_qc_any_domain_or_known(&qc).expect("verifies");
    let high = no_domain_qc(&es[2], &sks, &vs, 6, B256::repeat_byte(0x56));
    let unsendable = tc(&es[2], &sks, 8, high);
    es[2].advance_to_view_by(9, EntryCertificate::Tc(unsendable)).expect("entered 9");
    assert!(es[2].adopt_verified_qc(&qc), "below the view: in place (AM48 1.2)");
    let nonce = B256::repeat_byte(0x64);
    es[2].round_state.record_vote(6);
    let body = es[2].view_report(nonce).expect("QC(5) enters 6, the highest signed view");
    assert_eq!(kind_and_v_m(&body), (CERT_KIND_VOTE_QC, 6));
    es[2].round_state.record_vote(9);
    assert!(!es[2].view_report_silenced(), "the journal enters 9");
    assert!(es[2].view_report(nonce).is_none(), "QC(5) enters 6 < 9");
    let tc9 = tc(&es[2], &sks, 9, QuorumCertificate::genesis());
    es[2].advance_to_view_by(10, EntryCertificate::Tc(tc9)).expect("entered 10");
    assert_eq!(kind_and_v_m(&es[2].view_report(nonce).expect("answers")), (CERT_KIND_TC, 10));
}

// ---------------------------------------------------------------------------
// A QC adopted by catch-up enters the view after it, journalled first
// ---------------------------------------------------------------------------

/// A vote log that keeps every write in order: journal entries (with the
/// view, the certificate's kind and domain) and the signatures.
#[derive(Debug, Default)]
struct OrderLog {
    writes: Mutex<Vec<(&'static str, u64)>>,
    entries: Mutex<Vec<(u64, &'static str, QcDomain)>>,
}

impl VoteLogWriter for OrderLog {
    fn record_vote(&self, view: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        self.writes.lock().expect("writes").push(("vote", view));
        Ok(())
    }
    fn record_commit_vote(&self, view: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        self.writes.lock().expect("writes").push(("commit vote", view));
        Ok(())
    }
    fn record_view(&self, view: u64) -> ConsensusResult<()> {
        self.writes.lock().expect("writes").push(("view", view));
        Ok(())
    }
    fn record_view_entry_with_domain(&self, view: u64, entry: &EntryCertificate, domain: QcDomain) -> ConsensusResult<()> {
        self.writes.lock().expect("writes").push(("entry", view));
        self.entries.lock().expect("entries").push((view, entry.kind_name(), domain));
        Ok(())
    }
    fn record_timeout(&self, view: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        self.writes.lock().expect("writes").push(("timeout", view));
        Ok(())
    }
}

/// A sync anchor (a Commit QC over the zero changes_hash, fetched by
/// `commit_qc/1` or with a range reply) adopted at view 1: the lock moves,
/// the engine enters `qc.view + 1` journalled with the QC in its domain
/// before anything is signed there (E >= S), sync is asked for, and the
/// floor still refuses a vote at or below it. A QC at or below the view
/// does not move it again.
#[test]
fn an_adopted_catch_up_qc_enters_the_next_view_journalled() {
    use super::profile1_tests::{outputs, propose, votes_for};
    const V: u64 = 14_701_376;
    let floor = V + 8;
    let (mut e, sks, vs, mut rx) = engine(0, true, VoteRules::PROFILE1);
    let log = Arc::new(OrderLog::default());
    e.vote_log = log.clone();
    e.set_vote_floor(floor).expect("operator floor");
    let _ = outputs(&mut rx);
    assert_eq!(e.current_view(), 1);

    let block = B256::repeat_byte(0xA1);
    let anchor = commit_qc(&e, &sks, &vs, V, block, B256::ZERO);
    let anchor_domain = QcDomain::Commit(B256::ZERO);
    assert_eq!(e.adopt_verified_qc_and_enter(&anchor, Some(anchor_domain)).expect("adopted"), (true, true));
    assert_eq!(e.locked_qc().view, V);
    assert_eq!(e.current_view(), V + 1, "qc.view + 1");
    assert_eq!(e.journalled_enter(), V + 1, "the entry is journalled with the QC");
    assert!(matches!(e.journalled_entry(), Some(EntryCertificate::Qc(qc)) if *qc == anchor));
    assert_eq!(*log.entries.lock().expect("entries"), vec![(V + 1, "QC", anchor_domain)], "in its domain");
    let out = outputs(&mut rx);
    assert!(out.iter().any(|o| matches!(o, EngineOutput::SyncRequired { local_view: 1, target_view } if *target_view == V + 1)));
    assert!(out.iter().any(|o| matches!(o, EngineOutput::ViewChanged { new_view } if *new_view == V + 1)));

    // Entering is not signing: a proposal in the entered view gets no vote
    // under the floor; a Timeout goes out, after the entry write.
    let next = B256::repeat_byte(0xA2);
    let _ = propose(&mut e, &sks, V + 1, next, anchor.clone());
    e.remember_test_block(next, block, V + 1);
    let _ = e.process_event(ConsensusEvent::BlockChecked(next));
    assert_eq!(votes_for(&outputs(&mut rx), next), 0, "no vote at or below the floor");
    e.on_timeout().expect("a timeout");
    let writes = log.writes.lock().expect("writes").clone();
    let entry_at = writes.iter().position(|w| *w == ("entry", V + 1)).expect("an entry write");
    let timeout_at = writes.iter().position(|w| *w == ("timeout", V + 1)).expect("a timeout write");
    assert!(entry_at < timeout_at, "the entry is durable before the signature: {writes:?}");
    assert!(e.journalled_enter() >= e.highest_signed_view(), "the entry covers the record");
    assert!(e.view_report_silenced(), "but not the operator's floor above it");

    // A QC at or below the view (the same one, an older one) moves nothing.
    assert_eq!(e.adopt_verified_qc_and_enter(&anchor, Some(anchor_domain)).expect("no-op"), (false, false));
    let older = prepare_qc(&e, &sks, &vs, V - 5, B256::repeat_byte(0xA3));
    assert_eq!(e.adopt_verified_qc_and_enter(&older, None).expect("no-op"), (false, false));
    assert_eq!(e.current_view(), V + 1);
}
