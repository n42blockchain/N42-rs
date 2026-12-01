// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-1 through the engine: a member's view report is what another
//! member's check counts, and a journal-less member takes the floor W0 + 2
//! from 2f + 1 of them; V14-3 through the engine's QC checks.

use super::profile1_tests::{engine, outputs, prepare_qc, propose, votes_for, Keys};
use super::*;
use crate::protocol::view_report::{ViewReportRefusal, W0Outcome};
use crate::protocol::vote_floor::VoteFloor;
use crate::VoteRules;
use n42_h2_wire::view_report::{ViewReport, CERT_KIND_COMMIT_QC, CERT_KIND_TC, CERT_KIND_VOTE_QC};

/// The receivers are returned so the engines can emit (a QC jump does).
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

#[test]
fn fresh_members_report_the_genesis_qc() {
    let (mut es, _sks, _vs, _rxs) = engines();
    let nonce = B256::repeat_byte(0x11);
    let body = es[1].view_report(nonce).expect("a report");
    let report = ViewReport::decode(&body).expect("decode");
    assert_eq!((report.member, report.v_m, report.cert_kind), (1, 1, CERT_KIND_VOTE_QC), "view 1, genesis + 1");
    let counted = es[0].check_view_report(&body, nonce).expect("counts");
    assert_eq!(counted.cert_view, 0);
    assert_eq!(es[0].check_view_report(&body, B256::repeat_byte(0x12)), Err(ViewReportRefusal::Signature));
    assert_eq!(es[1].check_view_report(&body, nonce), Err(ViewReportRefusal::OwnIndex(1)), "not this node");
}

#[test]
fn a_member_reports_its_highest_qc_or_tc() {
    let (mut es, sks, vs, _rxs) = engines();
    let block = B256::repeat_byte(0x55);
    let qc = prepare_qc(&es[2], &sks, &vs, 5, block);
    assert!(es[2].adopt_verified_qc(&qc));
    es[2].advance_to_view(9).expect("view 9");
    let nonce = B256::repeat_byte(0x21);
    let body = es[2].view_report(nonce).expect("a report");
    let report = ViewReport::decode(&body).expect("decode");
    assert_eq!((report.v_m, report.cert_kind), (6, CERT_KIND_VOTE_QC), "v_m = min(view, cert + 1)");
    assert_eq!(es[0].check_view_report(&body, nonce).expect("counts").cert_view, 5);
    // A second request reuses the chosen certificate and signs the new nonce.
    let again = B256::repeat_byte(0x22);
    let body = es[2].view_report(again).expect("a report");
    assert_eq!(es[0].check_view_report(&body, again).expect("counts").cert_view, 5);

    // A Commit-domain QC above it is reported as kind 2.
    let commit_block = B256::repeat_byte(0x66);
    let message = es[2].signing_profile.commit_message(7, commit_block, B256::ZERO);
    let mut collector = VoteCollector::new(7, commit_block, vs.len());
    for i in 0..3u32 {
        collector.add_vote(i, es[2].signing_profile.sign(&sks[i as usize], &message)).expect("vote");
    }
    let commit_qc = collector.build_qc_with_profile_message(&vs, &message, es[2].signing_profile).expect("qc");
    assert!(es[2].adopt_verified_qc(&commit_qc));
    let body = es[2].view_report(nonce).expect("a report");
    let report = ViewReport::decode(&body).expect("decode");
    assert_eq!(report.cert_kind, CERT_KIND_COMMIT_QC);
    assert_eq!(es[1].check_view_report(&body, nonce).expect("counts").cert_view, 7);

    // A TC above every QC is reported as kind 3.
    let timeout_message = es[2].signing_profile.timeout_message(8);
    let sigs: Vec<_> = (1..4).map(|i| es[2].signing_profile.sign(&sks[i], &timeout_message)).collect();
    let refs: Vec<_> = sigs.iter().collect();
    let aggregate = n42_h2_primitives::bls::AggregateSignature::aggregate(&refs).expect("agg");
    let mut signers = bitvec::bitvec![u8, bitvec::order::Msb0; 0; 4];
    for i in 1..4 {
        signers.set(i, true);
    }
    es[2].high_tc = Some(n42_h2_primitives::consensus::TimeoutCertificate {
        view: 8,
        aggregate_signature: aggregate,
        signers,
        high_qc: commit_qc,
    });
    let body = es[2].view_report(nonce).expect("a report");
    let report = ViewReport::decode(&body).expect("decode");
    assert_eq!((report.cert_kind, report.v_m), (CERT_KIND_TC, 9));
    assert_eq!(es[3].check_view_report(&body, nonce).expect("counts").cert_view, 8);
}

/// The journal-less member: abstains until 2f + 1 counted replies of one
/// round, then takes W0 + 2 and adopts the reported QC as a lock.
#[test]
fn a_journal_less_member_takes_w0_plus_two_from_its_peers() {
    let (mut es, sks, vs, _rxs) = engines();
    let block = B256::repeat_byte(0x77);
    let qc = prepare_qc(&es[1], &sks, &vs, 12, block);
    assert!(es[1].adopt_verified_qc(&qc));
    es[1].advance_to_view(13).expect("view 13");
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
        outcome = w0.count(nonce, &counted);
    }
    let outcome = outcome.expect("complete");
    assert_eq!(outcome, W0Outcome { w0: 12, floor: 14, members: vec![1, 2, 3] });
    es[0].set_vote_floor(outcome.floor).expect("floor");
    assert_eq!(*es[0].vote_floor(), VoteFloor::At(14));
    assert_eq!(es[0].locked_qc().view, 12, "the reported QC above the lock is adopted");
    assert_eq!(es[0].current_view(), 13, "and the view jumped to qc.view + 1");
}

/// V14-1 only raises: an operator floor above W0 + 2 is kept.
#[test]
fn an_operator_floor_above_w0_plus_two_wins() {
    let (mut es, _sks, _vs, _rxs) = engines();
    es[0].set_vote_floor(30).expect("operator");
    es[0].set_vote_floor(2).expect("v14-1");
    assert_eq!(*es[0].vote_floor(), VoteFloor::At(30));
}

/// V14-3 through the engine: a junk QC is refused, again with no outcome
/// change; a genuine QC on the same view and block with another bitmap is
/// not blocked.
#[test]
fn a_junk_qc_does_not_block_a_valid_one_with_the_same_view_and_block() {
    let (es, sks, vs, _rxs) = engines();
    let profile = es[0].signing_profile;
    let block = B256::repeat_byte(0x88);
    let good = prepare_qc(&es[0], &sks, &vs, 20, block);
    let mut junk = good.clone();
    junk.aggregate_signature = profile.sign(&sks[0], b"junk");
    for _ in 0..2 {
        assert!(crate::protocol::quorum::verify_qc_with_profile(&junk, &vs, profile).is_err());
    }
    let message = profile.vote_message(20, block);
    let mut collector = VoteCollector::new(20, block, vs.len());
    for i in 1..4u32 {
        collector.add_vote(i, profile.sign(&sks[i as usize], &message)).expect("vote");
    }
    let other_bitmap = collector.build_qc_with_profile_message(&vs, &message, profile).expect("qc");
    assert!(crate::protocol::quorum::verify_qc_with_profile(&other_bitmap, &vs, profile).is_ok());
    assert!(crate::protocol::quorum::verify_qc_with_profile(&good, &vs, profile).is_ok());
    assert!(crate::protocol::quorum::verify_qc_with_profile(&junk, &vs, profile).is_err());
}

/// The coordinator's must-check (n42-26's
/// `v14_1_view_report_qc_above_the_view_jumps_and_locks`): a verified QC in a
/// view report above the node's view takes the normal QC jump (AM38 item 1):
/// lock, view `qc.view + 1`, a sync request; the node still abstains until
/// its floor is set.
#[test]
fn v14_1_view_report_qc_above_the_view_jumps_and_locks() {
    let (mut es, sks, vs, _rxs) = engines();
    let (mut me, _, _, mut rx) = engine(0, true, VoteRules::PROFILE1);
    me.abstain_without_floor();
    let _ = outputs(&mut rx);
    assert_eq!(me.current_view(), 1);

    let block = B256::repeat_byte(0x99);
    let qc = prepare_qc(&es[1], &sks, &vs, 12, block);
    assert!(es[1].adopt_verified_qc(&qc));
    es[1].advance_to_view(13).expect("view 13");
    let nonce = B256::repeat_byte(0x41);
    let body = es[1].view_report(nonce).expect("a report");
    let counted = me.check_view_report(&body, nonce).expect("counts");
    assert!(me.adopt_view_report(&counted).expect("adopt"), "the view moved");

    assert_eq!(me.locked_qc().view, 12, "locked on the reported QC");
    assert_eq!(me.locked_qc().block_hash, block);
    assert_eq!(me.current_view(), 13, "qc.view + 1");
    let out = outputs(&mut rx);
    assert!(
        out.iter().any(|o| matches!(o, EngineOutput::SyncRequired { local_view: 1, target_view: 13 })),
        "a sync request for the reported block"
    );
    assert!(me.vote_floor().is_abstaining(), "still abstaining: no floor yet");

    // A proposal in view 13 extending the reported QC gets no vote.
    let next = B256::repeat_byte(0x9a);
    let _ = propose(&mut me, &sks, 13, next, qc);
    me.remember_parent(next, block);
    let _ = me.process_event(ConsensusEvent::BlockChecked(next));
    assert_eq!(votes_for(&outputs(&mut rx), next), 0, "no vote before the floor is set");
}
