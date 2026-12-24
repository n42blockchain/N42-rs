// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Two verified commits on different chains, at the engine: whatever message
//! brings the second one, the committed-head rule has it before the view
//! moves, and from there until the service halts this node the engine enters
//! no view, replays nothing and signs nothing.

use super::profile1_tests::{engine, follower_of, outputs, prepare_qc, proposal, timeout, Keys};
use super::v14_wire_tests::{commit_qc, tc};
use super::*;
use crate::protocol::committed_head::ChVerdict;
use crate::VoteRules;
use n42_h2_primitives::consensus::{Decide, NewView, QcDomain};

const fn b(byte: u8) -> B256 {
    B256::repeat_byte(byte)
}

/// The committed head, at height 1.
const C: B256 = b(0x11);
/// Another block at height 1.
const S: B256 = b(0x21);

struct Member {
    e: ConsensusEngine,
    sks: Keys,
    vs: ValidatorSet,
    rx: mpsc::Receiver<EngineOutput>,
}

/// A profile-1 member in view 5 whose committed head is [`C`], certified in
/// view 2, the header of [`S`] known.
fn member(me: u32) -> Member {
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.set_genesis_block(b(0x01));
    e.enable_committed_head_rule();
    e.note_header_link(C, 1, b(0x01)).expect("link");
    e.note_header_link(S, 1, b(0x01)).expect("link");
    let qc = commit_qc(&e, &sks, &vs, 2, C, B256::ZERO);
    e.note_verified_commit(C, qc).expect("C");
    e.advance_to_view(5).expect("view 5");
    outputs(&mut rx);
    Member { e, sks, vs, rx }
}

impl Member {
    fn commit(&self, view: u64, block: B256) -> QuorumCertificate {
        commit_qc(&self.e, &self.sks, &self.vs, view, block, B256::ZERO)
    }

    fn give(&mut self, message: ConsensusMessage) {
        let _ = self.e.process_event(ConsensusEvent::Message(message));
    }

    fn new_view(&self, view: u64, high_qc: QuorumCertificate) -> ConsensusMessage {
        let leader = self.e.leader_index_for_view(view);
        let message = self.e.signing_profile.new_view_message(view);
        let signature = self.e.signing_profile.sign(&self.sks[leader as usize], &message);
        ConsensusMessage::NewView(NewView { view, timeout_cert: tc(&self.e, &self.sks, view - 1, high_qc), leader, signature })
    }
}

fn decide(qc: QuorumCertificate) -> ConsensusMessage {
    ConsensusMessage::Decide(Decide { view: qc.view, block_hash: qc.block_hash, commit_qc: qc, validator_changes_hash: B256::ZERO })
}

/// Messages and votes the engine signed or passed on.
fn sent(out: &[EngineOutput]) -> usize {
    out.iter().filter(|o| matches!(o, EngineOutput::BroadcastMessage(_) | EngineOutput::SendToValidator(..))).count()
}

type Road = (&'static str, u64, fn(&mut Member, QuorumCertificate));

/// Every road a verified commit certificate comes by, and the view of it.
const ROADS: [Road; 13] = [
    ("the Decide of an earlier view", 4, |m, qc| m.give(decide(qc))),
    ("the Decide of this view", 5, |m, qc| m.give(decide(qc))),
    ("the Decide of a later view", 9, |m, qc| m.give(decide(qc))),
    ("a Timeout of this view", 4, |m, qc| {
        let event = timeout(&m.e, &m.sks, 5, 3, qc);
        let _ = m.e.process_event(event);
    }),
    ("a Timeout of a later view", 4, |m, qc| {
        let event = timeout(&m.e, &m.sks, 8, 3, qc);
        let _ = m.e.process_event(event);
    }),
    ("a later Timeout whose certificate is above the view", 7, |m, qc| {
        let event = timeout(&m.e, &m.sks, 8, 3, qc);
        let _ = m.e.process_event(event);
    }),
    ("the TC beside a message", 4, |m, qc| {
        let tc = tc(&m.e, &m.sks, 6, qc);
        let _ = m.e.adopt_embedded_tc(&tc);
    }),
    ("a NewView", 4, |m, qc| {
        let message = m.new_view(8, qc);
        m.give(message);
    }),
    ("a NewView whose certificate is above its TC", 7, |m, qc| {
        let message = m.new_view(8, qc);
        m.give(message);
    }),
    ("a proposal's justify", 4, |m, qc| {
        let message = proposal(&m.e, &m.sks, 5, b(0x33), qc);
        m.give(ConsensusMessage::Proposal(message));
    }),
    ("the justify of a later proposal", 7, |m, qc| {
        let message = proposal(&m.e, &m.sks, 8, b(0x33), qc);
        m.give(ConsensusMessage::Proposal(message));
    }),
    ("an answer", 8, |m, qc| {
        let _ = m.e.adopt_verified_qc_and_enter(&qc, Some(QcDomain::Commit(B256::ZERO)));
    }),
    ("a header", 4, |m, qc| {
        let wire = crate::wire_bridge::qc_to_wire(&qc).expect("wire");
        assert_eq!(m.e.verify_header_qc(&wire).expect("verifies"), Some(qc));
        m.e.offer_verified_commits();
    }),
];

#[test]
fn a_commit_on_another_chain_is_found_before_the_view_moves_whatever_brings_it() {
    for (road, view, give) in ROADS {
        // By height, by one view for two blocks, and without a conflict.
        for (case, block, found) in [("another block at C's height", S, true), ("C itself", C, false)] {
            let what = format!("{road}, {case}");
            let mut m = member(follower_of(&[5, 6, 8]));
            let qc = m.commit(view, block);
            let lock = m.e.locked_qc().clone();
            give(&mut m, qc.clone());
            assert_eq!(m.e.committed_head_conflict().is_some(), found, "{what}");
            if !found {
                continue;
            }
            assert_eq!(m.e.committed_head_conflict().map(|c| c.other_qc.clone()), Some(qc), "{what}");
            assert_eq!(m.e.current_view(), 5, "{what}: no view is entered");
            assert!(m.e.last_committed_qc().block_hash != S, "{what}: not committed");
            assert!(m.e.locked_qc() == &lock || view < 5, "{what}: the lock moves with an entry only");
            assert_eq!(sent(&outputs(&mut m.rx)), 0, "{what}");
        }
    }
}

/// The certificate comes as the `HighQC` of the TC that ends the view while
/// the next view's proposal is held: neither is the view entered nor the
/// proposal replayed. Its block is on C's chain, so that nothing else keeps
/// a control member from its vote.
#[test]
fn a_tcs_high_qc_goes_to_the_rule_before_the_view_and_the_buffered_proposal() {
    for by_timeouts in [false, true] {
        for block in [S, C] {
            let what = format!("by Timeouts {by_timeouts}, conflict {}", block == S);
            let mut m = member(follower_of(&[5, 6]));
            let high = m.commit(4, block);
            let next = b(0x12);
            m.e.note_header_link(next, 2, C).expect("link");
            m.e.remember_header_view(next, 6);
            m.e.header_known(next, C).expect("header");
            m.e.process_event(ConsensusEvent::BlockImported(next)).expect("import");
            let justify = m.commit(4, C);
            let held = proposal(&m.e, &m.sks, 6, next, justify);
            if by_timeouts {
                // The buffered proposal's own certificate moves no view.
                m.give(ConsensusMessage::Proposal(proposal(&m.e, &m.sks, 6, next, QuorumCertificate::genesis())));
                let me = m.e.my_index();
                for sender in (0..4).filter(|sender| *sender != me) {
                    let event = timeout(&m.e, &m.sks, 5, sender, high.clone());
                    let _ = m.e.process_event(event);
                }
            } else {
                m.give(ConsensusMessage::Proposal(held));
                assert_eq!(m.e.current_view(), 5, "{what}: held for view 6");
                let tc = tc(&m.e, &m.sks, 5, high);
                let _ = m.e.adopt_embedded_tc(&tc);
            }
            let conflict = block == S;
            assert_eq!(m.e.committed_head_conflict().is_some(), conflict, "{what}");
            assert_eq!(m.e.current_view(), if conflict { 5 } else { 6 }, "{what}");
            let signed = if conflict { 0 } else if by_timeouts { 5 } else { 6 };
            assert_eq!(m.e.last_voted_view(), signed, "{what}: its Timeout of view 5, the vote for the held proposal");
            if conflict {
                assert_eq!(sent(&outputs(&mut m.rx)), 0, "{what}");
            }
        }
    }
}

/// From the finding until the halt: no Timeout, vote, proposal, reservation,
/// announcement or view report, and nothing written for one. A member halted
/// for an invalid commit alone still reports its view.
#[test]
fn nothing_is_signed_between_the_finding_and_the_halt() {
    let leader = engine(0, true, VoteRules::PROFILE1).0.leader_index_for_view(5);
    for me in [leader, follower_of(&[5, 6])] {
        let mut m = member(me);
        let block = b(0x12);
        m.e.note_header_link(block, 2, C).expect("link");
        m.e.remember_header_view(block, 5);
        assert!(m.e.view_report(b(0x71)).is_some(), "control: it reports");
        let qc = m.commit(4, S);
        m.e.note_verified_commit(S, qc).expect("the second commit");
        assert!(m.e.committed_head_conflict().is_some());
        let before = (m.e.last_voted_view(), m.e.last_commit_voted_view(), m.e.view_report_signed());
        assert!(!m.e.may_propose_in(5));
        m.e.process_event(ConsensusEvent::BlockImported(block)).expect("import");
        m.e.process_event(ConsensusEvent::BlockReady(block, None)).expect("ready");
        let justify = m.commit(2, C);
        let message = proposal(&m.e, &m.sks, 5, block, justify);
        m.give(ConsensusMessage::Proposal(message));
        let qc = prepare_qc(&m.e, &m.sks, &m.vs, 5, block);
        m.give(ConsensusMessage::PrepareQC(n42_h2_primitives::consensus::PrepareQC { view: 5, block_hash: block, qc }));
        m.give(decide(m.commit(5, block)));
        for (view, sender) in [(3, 1), (3, 2), (5, 1), (5, 2), (5, 3), (9, 1), (9, 2), (9, 3)] {
            let event = timeout(&m.e, &m.sks, view, sender, QuorumCertificate::genesis());
            let _ = m.e.process_event(event);
        }
        m.e.on_timeout().expect("timer");
        assert!(!m.e.announce_view().expect("announcement"));
        assert!(m.e.view_report(b(0x72)).is_none(), "no view report");
        assert_eq!((m.e.last_voted_view(), m.e.last_commit_voted_view(), m.e.view_report_signed()), before, "nothing written");
        assert_eq!(m.e.current_view(), 5);
        assert_eq!(sent(&outputs(&mut m.rx)), 0, "nothing sent");
    }
}

/// Two commit certificates of one view for two blocks contradict each other
/// without either header; two of different views, or a Prepare QC beside a
/// commit, do not.
#[test]
fn two_commits_of_one_view_need_no_header() {
    let (x, y) = (b(0x91), b(0x92));
    for (case, second_view, commit, found) in
        [("one view", 4, true, true), ("two views", 3, true, false), ("a Prepare QC", 4, false, false)]
    {
        let mut m = member(follower_of(&[5]));
        let first = m.commit(4, x);
        m.e.adopt_verified_qc_and_enter(&first, Some(QcDomain::Commit(B256::ZERO))).expect("first");
        let second = if commit { m.commit(second_view, y) } else { prepare_qc(&m.e, &m.sks, &m.vs, second_view, y) };
        let event = timeout(&m.e, &m.sks, 5, 3, second);
        let _ = m.e.process_event(event);
        let conflict = m.e.committed_head_conflict().map(|c| (c.head, c.other));
        assert_eq!(conflict, found.then_some(((x, None), (y, None))), "{case}");
    }
}

/// A lock of an earlier view than the commit's on another chain is ordinary,
/// at any place of the commit; one of the same or a later view is not.
#[test]
fn an_earlier_lock_on_another_chain_is_no_conflict() {
    for (view, found) in [(1, false), (2, true), (4, true)] {
        let mut m = member(follower_of(&[5]));
        let lock = prepare_qc(&m.e, &m.sks, &m.vs, view, S);
        m.e.adopt_qc(&lock);
        assert_eq!(m.e.locked_qc(), &lock);
        m.e.check_lock_against_committed_head();
        assert_eq!(m.e.committed_head_conflict().is_some(), found, "lock of view {view}");
    }
}

/// Another block at a commit's height on the execution layer's chain proves
/// nothing: votes wait until the headers from the committed head down show
/// the commit itself or another block in its place.
#[test]
fn a_row_of_the_execution_layer_only_ends_a_wait() {
    // C2 at height 4 above blocks at 3 and 2, on C or on S.
    let (two, three, four, five) = (b(0x42), b(0x43), b(0x44), b(0x45));
    for (base, rows, found) in [(C, false, false), (S, false, true), (C, true, false)] {
        let what = format!("on C {}, the layer says {rows}", base == C);
        let mut m = member(follower_of(&[5]));
        m.e.note_header_link(four, 4, three).expect("link");
        m.e.note_header_link(five, 5, four).expect("link");
        let qc = m.commit(4, four);
        m.e.note_verified_commit(four, qc).expect("commit");
        assert_eq!(m.e.committed_head_aside(), vec![(C, Some(1))], "{what}");
        assert_eq!(m.e.committed_head_verdict(five), ChVerdict::Allow, "{what}");
        m.e.settle_committed_head_aside(C, rows).expect("settled");
        assert!(m.e.committed_head_conflict().is_none(), "{what}: a row is no proof");
        assert_eq!(m.e.committed_head_verdict(five) == ChVerdict::Allow, rows, "{what}");
        assert_eq!(m.e.committed_head_apart(), !rows, "{what}");
        if rows {
            continue;
        }
        for (hash, height, parent) in [(three, 3, two), (two, 2, base)] {
            assert_eq!(m.e.committed_head_missing_links().0, vec![hash], "{what}: the way down is asked for");
            assert!(m.e.committed_head_conflict().is_none(), "{what}");
            m.e.note_header_link(hash, height, parent).expect("link");
        }
        assert_eq!(m.e.committed_head_conflict().is_some(), found, "{what}");
        assert_eq!(m.e.committed_head_verdict(five) == ChVerdict::Allow, !found, "{what}");
        assert!(m.e.committed_head_aside().is_empty(), "{what}");
    }
}
