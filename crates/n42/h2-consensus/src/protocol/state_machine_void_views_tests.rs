// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! [`crate::protocol::void_views`]: every road of the engine a certificate can
//! come by, at the borders of the range; and the list of those roads itself.

use super::profile1_tests::{engine, outputs, prepare_qc, proposal, proposed_justify, timeout, votes_for, Keys};
use super::v14_wire_tests::{commit_qc, tc};
use super::*;
use crate::protocol::adoption::QcCarrier;
use crate::protocol::view_cert::CertAdoption;
use crate::protocol::VoteFloor;
use crate::{VoidGate, VoidViews, VoteRules};
use n42_h2_primitives::consensus::{CommitVote, Decide, EntryCertificate, NewView, PrepareQC, QcDomain, Vote};
use n42_h2_wire::view_cert::ViewCertReply;
use n42_h2_wire::view_report::ViewReportCert;

/// The last view that counts, and the last void one.
const L: u64 = 5;
const F: u64 = 10;
const BLOCK: B256 = B256::repeat_byte(0x61);

type Rig = (ConsensusEngine, Keys, ValidatorSet, mpsc::Receiver<EngineOutput>);

fn range() -> VoidViews {
    VoidViews::new(3, B256::repeat_byte(0x33), L, F).expect("a range")
}

/// Member 0 on profile 1, with the range or without it.
fn rig(with: bool) -> Rig {
    let mut rig = engine(0, true, VoteRules::PROFILE1);
    if with {
        rig.0.set_void_views(Arc::new(VoidGate::new(range()))).expect("nothing of it is held");
    }
    rig
}

/// One road: `true` when the certificate of view `v` was taken.
type Road = fn(&mut Rig, u64) -> bool;

fn wire(qc: &QuorumCertificate) -> n42_h2_wire::h2_wire::H2QuorumCertificate {
    crate::wire_bridge::qc_to_wire(qc).expect("wire")
}

fn prepared((e, sks, set, _): &Rig, v: u64) -> QuorumCertificate {
    prepare_qc(e, sks, set, v, BLOCK)
}

fn committed((e, sks, set, _): &Rig, v: u64) -> QuorumCertificate {
    commit_qc(e, sks, set, v, BLOCK, B256::ZERO)
}

/// Whether anything of view `v` stands in the engine after a message.
fn send(rig: &mut Rig, v: u64, message: ConsensusMessage) -> bool {
    let _ = rig.0.process_event(ConsensusEvent::Message(message));
    rig.0.locked_qc().view == v || rig.0.current_view() == v + 1
}

fn new_view(rig: &Rig, v: u64) -> ConsensusMessage {
    let (e, sks, ..) = rig;
    let leader = e.leader_index_for_view(v + 1);
    let signature = e.signing_profile.sign(&sks[leader as usize], &e.signing_profile.new_view_message(v + 1));
    ConsensusMessage::NewView(NewView { view: v + 1, timeout_cert: tc(e, sks, v, prepared(rig, v)), leader, signature })
}

fn cert_reply(rig: &mut Rig, cert: ViewReportCert) -> bool {
    let body = ViewCertReply::new(&cert, B256::ZERO).expect("a reply").encode();
    match rig.0.process_view_cert(&body).expect("no fault") {
        CertAdoption::Entered => true,
        CertAdoption::Void => false,
        other => panic!("{other:?}"),
    }
}

/// The engine's functions that take a certificate or a message, by the name in
/// the source, each with the road through it.
const ROADS: &[(&str, Road)] = &[
    ("adopt_qc", |r, v| {
        r.0.advance_to_view(v + 1).expect("a view");
        let qc = prepared(r, v);
        r.0.adopt_qc(&qc)
    }),
    ("adopt_qc_by", |r, v| {
        let qc = prepared(r, v);
        let _ = r.0.adopt_qc_by(&qc, QcCarrier::AboveView);
        r.0.locked_qc().view == v
    }),
    ("adopt_verified_qc", |r, v| {
        let qc = prepared(r, v);
        r.0.adopt_verified_qc(&qc)
    }),
    ("adopt_verified_qc_by", |r, v| {
        let qc = committed(r, v);
        let _ = r.0.adopt_verified_qc_by(&qc, QcCarrier::AboveView);
        r.0.locked_qc().view == v
    }),
    ("adopt_verified_qc_and_enter", |r, v| {
        let qc = committed(r, v);
        r.0.adopt_verified_qc_and_enter(&qc, Some(QcDomain::Commit(B256::ZERO))).expect("no fault").1
    }),
    ("adopt_embedded_tc", |r, v| {
        let tc = tc(&r.0, &r.1, v, prepared(r, v));
        r.0.adopt_embedded_tc(&tc).expect("no fault")
    }),
    ("high_tc_check", |r, v| {
        let tc = tc(&r.0, &r.1, v, prepared(r, v));
        r.0.high_tc_check(&tc).is_some()
    }),
    ("process_view_cert", |r, v| {
        let qc = wire(&prepared(r, v));
        cert_reply(r, ViewReportCert::VoteQc(qc))
    }),
    ("process_view_cert", |r, v| {
        let qc = wire(&committed(r, v));
        cert_reply(r, ViewReportCert::CommitQc(qc))
    }),
    ("process_view_cert", |r, v| {
        let tc = tc(&r.0, &r.1, v, prepared(r, v));
        cert_reply(r, ViewReportCert::Tc(crate::wire_bridge::tc_to_wire(&tc).expect("wire")))
    }),
    ("verify_header_qc", |r, v| r.0.verify_header_qc(&wire(&committed(r, v))).is_ok()),
    ("verify_sync_anchor_qc", |r, v| matches!(r.0.verify_sync_anchor_qc(&wire(&committed(r, v))), SyncQcVerdict::Anchor(_))),
    ("sync_anchor_qc_job", |r, v| !matches!(r.0.sync_anchor_qc_job(&wire(&committed(r, v))).verify(), SyncQcVerdict::Void)),
    ("verify_commit_qc_strict", |r, v| r.0.verify_commit_qc_strict(&committed(r, v)).is_ok()),
    ("note_verified_commit", |r, v| {
        let qc = committed(r, v);
        r.0.enable_committed_head_rule();
        r.0.note_verified_commit(BLOCK, qc).expect("no fault");
        r.0.durable_lock.view == v
    }),
    ("message_check", |r, v| {
        let qc = prepared(r, v);
        r.0.message_check(&ConsensusMessage::PrepareQC(PrepareQC { view: v, block_hash: BLOCK, qc })).is_some()
    }),
    ("certificates_check", |r, v| r.0.certificates_check(&new_view(r, v)).is_some()),
    ("process_event", |r, v| {
        let qc = prepared(r, v);
        send(r, v, ConsensusMessage::PrepareQC(PrepareQC { view: v, block_hash: BLOCK, qc }))
    }),
    ("process_event", |r, v| {
        let commit_qc = committed(r, v);
        send(r, v, ConsensusMessage::Decide(Decide { view: v, block_hash: BLOCK, commit_qc, validator_changes_hash: B256::ZERO }))
    }),
    ("process_event", |r, v| {
        let message = new_view(r, v);
        send(r, v, message)
    }),
    ("process_event", |r, v| {
        let ConsensusEvent::Message(message) = timeout(&r.0, &r.1, v + 1, 2, prepared(r, v)) else { unreachable!() };
        send(r, v, message)
    }),
    ("process_event", |r, v| {
        // A proposal far enough above that only its justify is in question.
        let proposal = proposal(&r.0, &r.1, F + 2, B256::repeat_byte(0x62), prepared(r, v));
        send(r, v, ConsensusMessage::Proposal(proposal))
    }),
];

/// Functions with such an argument that take nothing from outside: they compare,
/// record what another road verified, or restore what the start looked at.
const NO_ROADS: &[(&str, &str)] = &[
    ("tc_entry_target", "a view computed"),
    ("tc_leads_on", "a view computed"),
    ("justify_cannot_fit", "compares"),
    ("certificates_name_own_key_above", "reads the signers"),
    ("note_own_certificates", "reads the signers"),
    ("note_own_quorum", "reads the signers"),
    ("name_certified", "the hash only"),
    ("note_verified_qc_domain", "after a verification"),
    ("correct_qc_domain", "after a verification"),
    ("offer_pulled_commit", "after verify_sync_anchor_qc"),
    ("qc_domain", "a lookup"),
    ("resolve_qc_domain", "a lookup"),
    ("restore_entry_certificates", "the start's own record, looked at by the start"),
    ("restore_entry_certificates_with_domains", "the start's own record, looked at by the start"),
    ("restore_placed_commit", "the start's own marker, looked at by the start"),
    ("place_commit", "after a verification"),
    ("take_handed_lock", "the handover file, looked at by the start"),
    ("note_shown", "raises a floor only"),
    ("own_signature_check", "this key's signature only"),
    ("note_own_message", "this key's signature only"),
    ("sign_equivocating_twin", "a test tool"),
    ("with_recovered_state", "the start's own record, looked at by the start"),
    ("with_recovered_state_and_vote_log", "the start's own record, looked at by the start"),
    ("authenticated_signer", "a signature only; the message goes through process_event's check"),
    ("authenticate_vote_batch", "a signature only; the message goes through process_event's check"),
    ("process_authenticated_message", "the same check as process_event"),
    ("queue_vote", "tested below"),
    ("refuses_message", "the check itself"),
];

#[test]
fn every_road_refuses_the_range_and_nothing_else() {
    for (name, road) in ROADS {
        for v in [L, L + 1, F, F + 1] {
            assert!(road(&mut rig(false), v), "{name} at view {v}: taken without the setting");
            let mut with = rig(true);
            let taken = road(&mut with, v);
            assert_eq!(taken, !range().contains(v), "{name} at view {v}");
            if !taken {
                assert_eq!((with.0.locked_qc().view, with.0.high_tc().is_none()), (0, true), "{name} at view {v}: nothing kept");
            }
        }
    }
}

/// The list above against the source: a new function of the engine that takes a
/// certificate or a message is in one of the two lists, or this fails.
#[test]
fn no_road_is_missing_from_the_list() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/protocol");
    let mut missing = Vec::new();
    for file in std::fs::read_dir(dir).expect("the sources").flatten() {
        let name = file.file_name().into_string().expect("a name");
        if !name.ends_with(".rs") || name.ends_with("_tests.rs") {
            continue;
        }
        let text = std::fs::read_to_string(file.path()).expect("a source");
        let code = text.split("\n#[cfg(test)]\nmod ").next().unwrap_or_default();
        for engine in code.split("\nimpl ConsensusEngine {").skip(1) {
            let body = engine.split("\n}\n").next().unwrap_or_default();
            for function in body.split("\n    pub fn ").skip(1) {
                let signature = function.split(" {\n").next().unwrap_or_default();
                let arguments = signature.split("->").next().unwrap_or_default();
                let takes = ["QuorumCertificate", "TimeoutCertificate", "EntryCertificate", "ConsensusMessage"];
                let function = signature.split(['(', '<']).next().unwrap_or_default();
                let known = ROADS.iter().any(|(road, _)| *road == function) || NO_ROADS.iter().any(|(road, _)| *road == function);
                if takes.iter().any(|kind| arguments.contains(kind)) && !known {
                    missing.push(format!("{name}: {function}"));
                }
            }
        }
    }
    assert!(missing.is_empty(), "say in ROADS or NO_ROADS what these do with a void view: {missing:?}");
}

#[test]
fn single_votes_and_proposals_of_the_range_are_refused() {
    let (e, sks, ..) = rig(true);
    let gate = Arc::clone(e.void_gate().expect("set"));
    for (count, v) in [(0, L), (1, L + 1), (2, F), (2, F + 1)] {
        let void = range().contains(v);
        let signature = e.signing_profile.sign(&sks[1], b"not looked at");
        let vote = ConsensusMessage::Vote(Vote { view: v, block_hash: BLOCK, voter: 1, signature: signature.clone() });
        let commit = ConsensusMessage::CommitVote(CommitVote { view: v, block_hash: BLOCK, voter: 1, signature });
        let proposal = ConsensusMessage::Proposal(proposal(&e, &sks, v, BLOCK, QuorumCertificate::genesis()));
        assert_eq!(range().in_message(&commit).is_some(), void, "commit vote {v}");
        assert_eq!(range().in_message(&proposal).is_some(), void, "proposal {v}");
        assert_eq!(e.refuses_message(&vote), void, "vote {v}");
        assert_eq!(gate.refused(), count, "counted once each");
    }
}

/// The batch takes none of them either.
#[test]
fn a_vote_of_the_range_does_not_wait_in_the_batch() {
    let view = L + 2;
    let leader = engine(0, true, VoteRules::TODAY).0.leader_index_for_view(view);
    for with in [false, true] {
        let (mut e, sks, _, _rx) = engine(leader, true, VoteRules::TODAY);
        e.vote_aggregate = true;
        if with {
            e.set_void_views(Arc::new(VoidGate::new(range()))).expect("set");
        }
        e.advance_to_view(view).expect("the view");
        e.process_event(ConsensusEvent::BlockReady(BLOCK, None)).or_else(|err| if with { Ok(()) } else { Err(err) }).expect("proposed");
        let voter = (leader + 1) % 4;
        let signature = e.signing_profile.sign(&sks[voter as usize], &e.signing_profile.vote_message(view, BLOCK));
        assert!(e.queue_vote(ConsensusMessage::Vote(Vote { view, block_hash: BLOCK, voter, signature })).is_none());
        assert_eq!(e.queued_votes(), usize::from(!with));
    }
}

/// A Timeout, a TC and a NewView of the range only move the view on when their
/// high QC counts.
#[test]
fn the_view_still_moves_through_the_range() {
    for v in [L + 1, F] {
        let mut rig = rig(true);
        let high = prepared(&rig, L);
        let tc = tc(&rig.0, &rig.1, v, high.clone());
        assert!(rig.0.high_tc_check(&tc).is_some());
        assert!(rig.0.adopt_embedded_tc(&tc).expect("no fault"));
        assert_eq!((rig.0.current_view(), rig.0.locked_qc().view), (v + 1, L));
        let ConsensusEvent::Message(message) = timeout(&rig.0, &rig.1, v, 2, high) else { unreachable!() };
        assert!(!rig.0.refuses_message(&message));
    }
}

/// Votes of a void view make no certificate here, not even in a leader.
#[test]
fn a_leader_forms_nothing_in_the_range() {
    let formed = |with: bool| {
        let view = L + 2;
        let leader = engine(0, true, VoteRules::TODAY).0.leader_index_for_view(view);
        let (mut e, sks, _, mut rx) = engine(leader, true, VoteRules::TODAY);
        if with {
            e.set_void_views(Arc::new(VoidGate::new(range()))).expect("set");
        }
        e.advance_to_view(view).expect("the view");
        let _ = e.process_event(ConsensusEvent::BlockReady(BLOCK, None));
        let message = e.signing_profile.vote_message(view, BLOCK);
        for voter in (0..4u32).filter(|i| *i != leader) {
            let signature = e.signing_profile.sign(&sks[voter as usize], &message);
            let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::Vote(Vote { view, block_hash: BLOCK, voter, signature })));
        }
        outputs(&mut rx).iter().any(|o| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::PrepareQC(_))))
    };
    assert!(formed(false), "without the setting the votes make a QC");
    assert!(!formed(true));
}

/// Above the range the leader does not propose a block whose header is of a
/// view inside it, and nobody votes for one.
#[test]
fn a_block_with_a_void_header_view_is_neither_proposed_nor_voted_for() {
    let view = F + 1;
    let leader = engine(0, true, VoteRules::TODAY).0.leader_index_for_view(view);
    let (old, fresh) = (B256::repeat_byte(0xF3), B256::repeat_byte(0xF4));
    let entered = |me: u32| {
        let mut rig = engine(me, true, VoteRules::PROFILE1);
        rig.0.set_void_views(Arc::new(VoidGate::new(range()))).expect("set");
        let tc = tc(&rig.0, &rig.1, F, prepared(&rig, L));
        assert!(rig.0.adopt_embedded_tc(&tc).expect("no fault"));
        let _ = outputs(&mut rig.3);
        rig.0.remember_header_view(old, F);
        rig.0.remember_header_view(fresh, view);
        for block in [old, fresh] {
            rig.0.remember_parent(block, BLOCK);
        }
        rig
    };
    let mut leads = entered(leader);
    let refused = leads.0.process_event(ConsensusEvent::BlockReady(old, None));
    assert!(matches!(refused, Err(ConsensusError::HeaderViewOutOfRange { header_view: F, .. })), "{refused:?}");
    assert_eq!(proposed_justify(&outputs(&mut leads.3)), None);
    leads.0.process_event(ConsensusEvent::BlockReady(fresh, None)).expect("the block");
    assert_eq!(proposed_justify(&outputs(&mut leads.3)), Some((L, BLOCK)));

    for (block, votes) in [(old, 0), (fresh, 1)] {
        let mut member = entered((leader + 1) % 4);
        let justify = prepared(&member, L);
        let proposal = proposal(&member.0, &member.1, view, block, justify);
        let _ = member.0.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal)));
        let _ = member.0.process_event(ConsensusEvent::BlockImported(block));
        assert_eq!(votes_for(&outputs(&mut member.3), block), votes);
    }
}

#[test]
fn the_floor_is_at_least_the_last_void_view() {
    for (given, want) in [(0, F), (F, F), (F + 7, F + 7)] {
        let (mut e, ..) = rig(true);
        e.set_vote_floor(given).expect("a floor");
        assert!(matches!(e.vote_floor(), VoteFloor::At(floor) if *floor == want), "{given}: {:?}", e.vote_floor());
        assert!(!e.floor_is_below_void_views());
    }
    let (mut e, ..) = rig(false);
    e.set_vote_floor(3).expect("a floor");
    assert!(matches!(e.vote_floor(), VoteFloor::At(3)));
}

/// An engine that already holds one of the range does not take the setting.
#[test]
fn an_engine_that_holds_a_void_certificate_refuses_the_range() {
    for (v, refused) in [(L, false), (L + 1, true), (F, true), (F + 1, false)] {
        let mut rig = rig(false);
        let qc = prepared(&rig, v);
        rig.0.adopt_qc_by(&qc, QcCarrier::AboveView).expect("no fault");
        assert_eq!(rig.0.set_void_views(Arc::new(VoidGate::new(range()))).is_err(), refused, "a lock of view {v}");

        let (mut e, sks, set, _rx) = engine(0, true, VoteRules::PROFILE1);
        e.restore_entry_certificates([EntryCertificate::Qc(prepare_qc(&e, &sks, &set, v, BLOCK))]);
        assert_eq!(e.set_void_views(Arc::new(VoidGate::new(range()))).is_err(), refused, "an entry certificate of view {v}");
    }
}

#[test]
fn the_value_reads_as_it_prints_and_nothing_else_does() {
    let text = range().to_string();
    assert_eq!(text.parse(), Ok(range()));
    assert_eq!(range().start_line(), format!("void views 6 to 10 after head 3:{:#x}", range().hash));
    let hash = format!("{:#x}", range().hash);
    for bad in [
        String::new(),
        format!("3:{hash}:5"),
        format!("3:{hash}:5:10:11"),
        format!("+3:{hash}:5:10"),
        format!("3:{hash}:5:5"),
        format!("3:{hash}:0:5"),
        format!("3:{hash}:10:5"),
        format!("0:{hash}:5:10"),
        format!("3:{}:5:10", &hash[2..]),
        format!("3:{}:5:10", &hash[..64]),
        format!("3:{:#x}:5:10", B256::ZERO),
        format!("3:{hash}:5:{}", u64::MAX),
    ] {
        assert!(bad.parse::<VoidViews>().is_err(), "{bad}");
    }
}

/// The setting's texts and the borders of the vectors all clients share; the
/// messages of them are run in `n42-h2-node`, on the wire's form.
#[test]
fn the_shared_vectors_hold() {
    let v: serde_json::Value = serde_json::from_str(include_str!("../../testdata/void_views_vectors.json")).expect("json");
    let texts = |name: &str| -> Vec<String> {
        v["setting"][name].as_array().expect("a list").iter().map(|t| t.as_str().expect("a text").to_owned()).collect()
    };
    for good in texts("good") {
        assert_eq!(good.parse::<VoidViews>().expect(&good).to_string(), good);
    }
    for bad in texts("bad") {
        assert!(bad.parse::<VoidViews>().is_err(), "{bad}");
    }
    let range: VoidViews = texts("good")[0].parse().expect("the range of all cases");
    for case in v["views"].as_array().expect("a list") {
        assert_eq!(range.contains(case["view"].as_u64().expect("a view")), case["void"] == true, "{case}");
    }
}

#[test]
fn a_refusal_is_said_once_a_minute_with_the_count() {
    let gate = VoidGate::new(range());
    let start = std::time::Instant::now();
    assert_eq!(gate.due_warning(start), None, "nothing refused");
    gate.from_now(Some("a peer".to_owned()));
    assert!(gate.refuses(F));
    assert!(!gate.refuses(F + 1));
    assert_eq!(
        gate.due_warning(start).as_deref(),
        Some("void views: refused 1 certificates or blocks of views 6 to 10, the last of view 10 from a peer")
    );
    assert!(gate.refuses(L + 1));
    assert_eq!(gate.due_warning(start + std::time::Duration::from_secs(59)), None);
    assert!(gate.due_warning(start + std::time::Duration::from_secs(60)).expect("due").contains("refused 2 "));
    assert_eq!(gate.due_warning(start + std::time::Duration::from_secs(200)), None, "none since");
}
