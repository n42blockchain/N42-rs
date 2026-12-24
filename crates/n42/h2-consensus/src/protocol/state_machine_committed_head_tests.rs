// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The committed-head vote rule at every gate of the engine
//! ([`super::super::committed_head`]): Round 1 (the import-gated path and
//! its hold), the follower's commit vote, the leader's reservation, proposal
//! and own commit vote, the vote re-send on a repeated timeout. Every gate
//! sits before the vote-log record (a refused or waiting vote leaves
//! `last_voted_view` / `last_commit_voted_view` untouched); a held vote is
//! released in its view only; Timeouts are never gated.

use super::profile1_tests::{engine, follower_of, outputs, prepare_qc, propose, votes_for, Keys};
use super::v14_wire_tests::commit_qc;
use super::*;
use crate::protocol::committed_head::{ChVerdict, CommittedHead};
use crate::VoteRules;
use n42_h2_primitives::consensus::{Decide, PrepareQC, Vote};

const fn g() -> B256 {
    B256::repeat_byte(0x01)
}

fn some_qc(view: u64, block: B256) -> QuorumCertificate {
    let mut qc = QuorumCertificate::genesis();
    qc.view = view;
    qc.block_hash = block;
    qc
}

/// A profile-1 engine with the rule on (C unavailable until seeded).
fn ruled(me: u32) -> (ConsensusEngine, Keys, ValidatorSet, mpsc::Receiver<EngineOutput>) {
    let (mut e, sks, vs, rx) = engine(me, true, VoteRules::PROFILE1);
    e.set_genesis_block(g());
    e.enable_committed_head_rule();
    (e, sks, vs, rx)
}

/// Proposal of `block` (height 1 on genesis) in view 1, its header known
/// and executed: everything Round 1 needs but the rule.
fn take_and_execute(e: &mut ConsensusEngine, sks: &Keys, block: B256) {
    e.note_header_link(block, 1, g()).expect("link");
    propose(e, sks, 1, block, QuorumCertificate::genesis()).expect("the proposal");
    e.remember_header_view(block, 1);
    e.header_known(block, g()).expect("the header");
    e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
}

fn commit_votes(out: &[EngineOutput]) -> usize {
    out.iter().filter(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::CommitVote(_)))).count()
}

fn timeouts(out: &[EngineOutput]) -> usize {
    out.iter().filter(|o| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(_)))).count()
}

/// R2 (design f.1, f.8): C is block c at height 1; a sibling s of c with
/// the genesis justify (valid by every other rule) gets no Round-1 vote and
/// no vote-log record.
#[test]
fn ch_round1_refuses_a_sibling_of_the_committed_head_before_the_record() {
    let me = follower_of(&[1]);
    let (c, s) = (B256::repeat_byte(0x11), B256::repeat_byte(0x21));
    let (mut e, sks, _, mut rx) = ruled(me);
    e.note_header_link(c, 1, g()).expect("link");
    e.note_verified_commit(c, some_qc(3, c)).expect("C");
    assert_eq!(e.committed_head(), CommittedHead::Known { hash: c, height: 1 });
    take_and_execute(&mut e, &sks, s);
    assert_eq!(votes_for(&outputs(&mut rx), s), 0, "a sibling of C is never voted for");
    assert_eq!(e.last_voted_view(), 0, "nothing recorded for a refused vote");
    assert!(matches!(e.committed_head_verdict(s), ChVerdict::Refuse(_)));

    // Control: the same block on an empty store (C = genesis) is voted for.
    let (mut e, sks, _, mut rx) = ruled(me);
    e.set_committed_head_genesis().expect("genesis");
    take_and_execute(&mut e, &sks, s);
    assert_eq!(votes_for(&outputs(&mut rx), s), 1);
    assert_eq!(e.last_voted_view(), 1);
}

/// Condition 5 / design f.9: a Round-1 vote that waits (no C yet) leaves no
/// record, the Timeout is not gated, and the vote is released by C in its
/// view only -- never after a view change and never after this node's own
/// Timeout.
#[test]
fn ch_a_waiting_round1_vote_is_released_in_view_and_never_across_a_view() {
    let me = follower_of(&[1, 2]);
    let b = B256::repeat_byte(0x12);

    let (mut e, sks, _, mut rx) = ruled(me);
    take_and_execute(&mut e, &sks, b);
    assert_eq!(votes_for(&outputs(&mut rx), b), 0, "waits: no committed head yet");
    assert_eq!(e.last_voted_view(), 0, "a waiting vote leaves no record");
    e.set_committed_head_genesis().expect("genesis");
    assert_eq!(votes_for(&outputs(&mut rx), b), 1, "released in its view");
    assert_eq!(e.last_voted_view(), 1);

    // The Timeout goes out while the vote waits; the hold is then dead.
    let (mut e, sks, _, mut rx) = ruled(me);
    take_and_execute(&mut e, &sks, b);
    e.on_timeout().expect("timeout");
    assert_eq!(timeouts(&outputs(&mut rx)), 1, "Timeouts are not gated");
    e.set_committed_head_genesis().expect("genesis");
    assert_eq!(votes_for(&outputs(&mut rx), b), 0, "no vote after this node's Timeout (E7a)");

    // A view change drops the hold.
    let (mut e, sks, _, mut rx) = ruled(me);
    take_and_execute(&mut e, &sks, b);
    e.advance_to_view(2).expect("view 2");
    e.set_committed_head_genesis().expect("genesis");
    assert_eq!(votes_for(&outputs(&mut rx), b), 0, "a held vote never crosses a view");
    assert_eq!(e.last_voted_view(), 0);
}

/// Condition 3 + 5: the follower's commit vote waits while the marker write
/// failed (fail closed) and goes, in view, once a write succeeds.
#[test]
fn ch_the_commit_vote_waits_while_the_marker_write_failed() {
    let me = follower_of(&[1]);
    let b = B256::repeat_byte(0x13);
    let (mut e, sks, vs, mut rx) = ruled(me);
    e.set_committed_head_genesis().expect("genesis");
    take_and_execute(&mut e, &sks, b);
    e.process_event(ConsensusEvent::BlockDurable(b)).expect("durable");
    assert_eq!(votes_for(&outputs(&mut rx), b), 1);
    e.set_committed_head_write_blocked(true).expect("blocked");
    let qc = prepare_qc(&e, &sks, &vs, 1, b);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: b, qc })))
        .expect("the PrepareQC");
    assert_eq!(commit_votes(&outputs(&mut rx)), 0, "no commit vote while the marker is not written");
    assert_eq!(e.last_commit_voted_view(), 0, "nothing recorded");
    e.set_committed_head_write_blocked(false).expect("unblocked");
    assert_eq!(commit_votes(&outputs(&mut rx)), 1, "released in its view");
    assert_eq!(e.last_commit_voted_view(), 1);
}

/// Condition 5: the leader's reservation (before the seal), its proposal
/// and self-vote, and its own commit vote are each gated before their
/// record.
#[test]
fn ch_the_leaders_reservation_proposal_and_commit_vote_are_gated() {
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let me = probe.leader_index_for_view(1);
    let b = B256::repeat_byte(0x14);
    let (mut e, sks, _, mut rx) = ruled(me);

    // No C: no reservation, nothing recorded (no seal follows).
    assert!(!e.reserve_proposal().expect("reserve"));
    assert_eq!(e.last_voted_view(), 0);
    e.set_committed_head_genesis().expect("genesis");
    assert!(e.reserve_proposal().expect("reserve"));

    // The built block, the marker write failed: no proposal; released when
    // a write succeeds.
    e.note_header_link(b, 1, g()).expect("link");
    e.remember_parent(b, g());
    e.remember_header_view(b, 1);
    e.set_committed_head_write_blocked(true).expect("blocked");
    e.process_event(ConsensusEvent::BlockReady(b, None)).expect("ready");
    let proposed = |out: &[EngineOutput]| {
        out.iter().filter(|o| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::Proposal(p)) if p.block_hash == b)).count()
    };
    assert_eq!(proposed(&outputs(&mut rx)), 0, "no proposal signed while waiting");
    e.set_committed_head_write_blocked(false).expect("unblocked");
    assert_eq!(proposed(&outputs(&mut rx)), 1, "proposed in its view once allowed");

    // The leader's own commit vote: held while the write failed.
    e.process_event(ConsensusEvent::BlockDurable(b)).expect("durable");
    e.process_event(ConsensusEvent::OwnBlockVerdict { block_hash: b, valid: true }).expect("the own verdict");
    e.set_committed_head_write_blocked(true).expect("blocked");
    let others: Vec<u32> = (0..4).filter(|&i| i != me).collect();
    for &i in &others[..2] {
        let message = e.signing_profile.vote_message(1, b);
        let vote = Vote { view: 1, block_hash: b, voter: i, signature: e.signing_profile.sign(&sks[i as usize], &message) };
        e.process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote))).expect("a vote");
    }
    let out = outputs(&mut rx);
    assert!(out.iter().any(|o| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::PrepareQC(_)))));
    assert_eq!(e.last_commit_voted_view(), 0, "no leader commit vote while waiting");
    e.set_committed_head_write_blocked(false).expect("unblocked");
    assert_eq!(e.last_commit_voted_view(), 1, "the leader's commit vote is cast in its view");
}

/// Every member starts without a commit source: no vote and no commit vote for
/// the block proposed, and the views change by the Timeouts all the same.
#[test]
fn ch_members_without_a_commit_source_change_views_by_timeouts_and_vote_for_nothing() {
    let b = B256::repeat_byte(0x12);
    let mut members: Vec<_> = (0..4).map(ruled).collect();
    let leader = members[0].0.leader_index_for_view(1) as usize;
    for (e, sks, ..) in members.iter_mut().enumerate().filter(|(at, _)| *at != leader).map(|(_, member)| member) {
        take_and_execute(e, sks, b);
        assert_eq!(e.committed_head(), CommittedHead::Unavailable);
    }
    for view in [1, 2] {
        let mut sent = Vec::new();
        for (e, _, _, rx) in &mut members {
            assert_eq!(e.current_view(), view);
            e.on_timeout().expect("timeout");
            let out = outputs(rx);
            assert_eq!(timeouts(&out), 1, "view {view}: a Timeout goes");
            assert_eq!((votes_for(&out, b), commit_votes(&out)), (0, 0), "view {view}");
            sent.extend(out.into_iter().filter_map(|out| match out {
                EngineOutput::BroadcastMessage(message @ ConsensusMessage::Timeout(_)) => Some(message),
                _ => None,
            }));
        }
        for (e, _, _, rx) in &mut members {
            for message in &sent {
                let _ = e.process_event(ConsensusEvent::Message(message.clone()));
            }
            assert_eq!(e.current_view(), view + 1, "by the Timeouts of view {view}");
            let out = outputs(rx);
            assert_eq!((votes_for(&out, b), commit_votes(&out)), (0, 0), "view {view}");
        }
    }
}

/// Condition 5: on a repeated timeout the view's vote is re-sent only while
/// the rule still allows its block; the Timeout itself always goes.
#[test]
fn ch_the_vote_resend_is_gated_the_timeout_is_not() {
    let me = follower_of(&[1]);
    let (b, s) = (B256::repeat_byte(0x15), B256::repeat_byte(0x25));
    for refuse in [false, true] {
        let (mut e, sks, _, mut rx) = ruled(me);
        e.set_committed_head_genesis().expect("genesis");
        take_and_execute(&mut e, &sks, b);
        assert_eq!(votes_for(&outputs(&mut rx), b), 1);
        e.on_timeout().expect("first timeout");
        assert_eq!(timeouts(&outputs(&mut rx)), 1);
        if refuse {
            // A verified commit of a sibling: b no longer extends C.
            e.note_header_link(s, 1, g()).expect("link");
            e.note_verified_commit(s, some_qc(4, s)).expect("C");
        }
        e.on_timeout().expect("repeat timeout");
        let out = outputs(&mut rx);
        assert_eq!(timeouts(&out), 1, "the Timeout is re-broadcast either way");
        assert_eq!(votes_for(&out, b), usize::from(!refuse), "re-sent only while allowed (refuse {refuse})");
    }
}

/// The engine's own commit moves C at once (in memory): a later block is
/// judged against it, not against the older head.
#[test]
fn ch_the_engines_own_commit_moves_the_committed_head() {
    let me = follower_of(&[1]);
    let b = B256::repeat_byte(0x16);
    let (mut e, sks, _, _rx) = ruled(me);
    e.set_committed_head_genesis().expect("genesis");
    e.note_header_link(b, 1, g()).expect("link");
    let _ = sks;
    e.note_own_commit(&some_qc(1, b));
    assert_eq!(e.committed_head(), CommittedHead::Known { hash: b, height: 1 });
    let sibling = B256::repeat_byte(0x26);
    e.note_header_link(sibling, 1, g()).expect("link");
    assert!(matches!(e.committed_head_verdict(sibling), ChVerdict::Refuse(_)));
}

/// A Round-1 vote held by the rule, or kept for a vote-log retry, does not go
/// once the execution layer has refused the block or found it not includable.
#[test]
fn ch_a_kept_round1_vote_needs_the_execution_still_there() {
    let b = B256::repeat_byte(0x12);
    for retry in [false, true] {
        for withdrawn in [None, Some(ConsensusEvent::BlockRejected(b)), Some(ConsensusEvent::BlockNotIncludable(b))] {
            let case = format!("retry {retry}, {withdrawn:?}");
            let votes = usize::from(withdrawn.is_none());
            let (mut e, sks, _, mut rx) = ruled(follower_of(&[1]));
            take_and_execute(&mut e, &sks, b);
            if let Some(event) = withdrawn {
                e.process_event(event).expect("the execution layer's answer");
                e.remember_parent(b, g());
            }
            assert_eq!(votes_for(&outputs(&mut rx), b), 0, "{case}: waits for C");
            if retry {
                e.committed_head.hold = None;
                e.set_committed_head_genesis().expect("genesis");
                e.vote_log_retry = Some(VoteLogRetry::Round1Vote { view: 1, block_hash: b });
                e.process_event(ConsensusEvent::BlockDurable(b)).expect("the next event");
            } else {
                e.set_committed_head_genesis().expect("genesis");
            }
            assert_eq!(votes_for(&outputs(&mut rx), b), votes, "{case}");
        }
    }
}

/// The first block has a Round-1 certificate and no commit: in view 2 a
/// member votes for the child of block 1 and commit-votes for it, and the
/// leader reserves it.
#[test]
fn ch_the_child_of_a_certified_first_block_goes_on_without_a_commit() {
    let (one, two) = (B256::repeat_byte(0x31), B256::repeat_byte(0x32));
    // As a member of view 2.
    let me = follower_of(&[1, 2]);
    let (mut e, sks, vs, mut rx) = ruled(me);
    e.set_committed_head_genesis().expect("genesis");
    take_and_execute(&mut e, &sks, one);
    assert_eq!(votes_for(&outputs(&mut rx), one), 1);
    let certified = prepare_qc(&e, &sks, &vs, 1, one);
    e.advance_to_view(2).expect("view 2");
    e.note_header_link(two, 2, one).expect("link");
    propose(&mut e, &sks, 2, two, certified.clone()).expect("the proposal");
    e.remember_header_view(two, 2);
    e.header_known(two, one).expect("the header");
    e.process_event(ConsensusEvent::BlockImported(two)).expect("the import");
    assert_eq!(votes_for(&outputs(&mut rx), two), 1, "the Round-1 vote for block 2");
    e.process_event(ConsensusEvent::BlockDurable(two)).expect("durable");
    let qc = prepare_qc(&e, &sks, &vs, 2, two);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 2, block_hash: two, qc })))
        .expect("the PrepareQC");
    assert_eq!(commit_votes(&outputs(&mut rx)), 1, "and its commit vote");
    assert_eq!(e.committed_head(), CommittedHead::Genesis, "still no commit");

    // As the leader of view 2.
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let (mut e, sks, vs, _rx) = ruled(probe.leader_index_for_view(2));
    e.set_committed_head_genesis().expect("genesis");
    take_and_execute(&mut e, &sks, one);
    let qc = prepare_qc(&e, &sks, &vs, 1, one);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: one, qc })))
        .expect("the PrepareQC");
    e.advance_to_view(2).expect("view 2");
    assert_eq!(e.locked_qc().block_hash, one);
    assert!(e.reserve_proposal().expect("reserve"), "a proposal on the certified block 1");
}

/// The commit QC of a Decide below the view counts like the view's own: it
/// waits for its header, a block not shown to extend it waits, and it is the
/// committed head once the links are here. One that does not verify does not.
#[test]
fn ch_the_commit_of_a_stale_decide_counts() {
    let (b1, b2, fork) = (B256::repeat_byte(0xB1), B256::repeat_byte(0xB2), B256::repeat_byte(0xF2));
    for verifies in [true, false] {
        let (mut e, sks, vs, _rx) = ruled(follower_of(&[1, 5]));
        e.note_verified_commit(b1, some_qc(1, b1)).expect("commit");
        e.note_header_link(b1, 1, B256::repeat_byte(0x44)).expect("link");
        e.note_header_link(fork, 2, b1).expect("link");
        e.advance_to_view(5).expect("view 5");
        assert_eq!(e.committed_head_verdict(fork), ChVerdict::Allow);
        let commit_qc = commit_qc(&e, &sks, &vs, 4, if verifies { b2 } else { fork }, B256::ZERO);
        let commit_qc = QuorumCertificate { block_hash: b2, ..commit_qc };
        let decide = Decide { view: 4, block_hash: b2, commit_qc, validator_changes_hash: B256::ZERO };
        let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(decide)));
        assert_eq!(e.committed_head_pending(), usize::from(verifies));
        assert_eq!(matches!(e.committed_head_verdict(fork), ChVerdict::Wait(_)), verifies);
        e.note_header_link(b2, 2, b1).expect("link");
        let head = if verifies { CommittedHead::Known { hash: b2, height: 2 } } else { CommittedHead::Known { hash: b1, height: 1 } };
        assert_eq!(e.committed_head(), head);
    }
}
