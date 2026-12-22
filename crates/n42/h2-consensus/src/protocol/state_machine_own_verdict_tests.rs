// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The leader's own commit vote and its own execution layer's verdict on the
//! block it proposed (`VoteRules::leader_commit_needs_own_verdict`).

use super::profile1_tests::{engine, outputs, prepare_qc, propose, votes_for, Keys};
use super::*;
use crate::VoteRules;
use n42_h2_primitives::consensus::{CommitVote, Decide, PrepareQC, Vote};

const BLOCK: B256 = B256::repeat_byte(0xC1);

fn verdict(e: &mut ConsensusEngine, valid: bool) {
    e.process_event(ConsensusEvent::OwnBlockVerdict { block_hash: BLOCK, valid }).expect("the verdict");
}

fn durable(e: &mut ConsensusEngine) {
    e.process_event(ConsensusEvent::BlockDurable(BLOCK)).expect("durable");
}

/// The leader of view 1, its block proposed.
fn leader(rules: VoteRules) -> (ConsensusEngine, Keys, ValidatorSet, mpsc::Receiver<EngineOutput>) {
    let (probe, ..) = engine(0, true, rules);
    let (mut e, sks, vs, rx) = engine(probe.leader_index_for_view(1), true, rules);
    e.process_event(ConsensusEvent::BlockReady(BLOCK, None)).expect("the leader's block");
    assert_eq!(e.last_voted_view(), 1, "the Round-1 vote goes with the proposal, before any verdict");
    (e, sks, vs, rx)
}

/// The followers' Round-1 votes: the PrepareQC forms.
fn round1(e: &mut ConsensusEngine, sks: &Keys) {
    let message = e.signing_profile.vote_message(1, BLOCK);
    for voter in (0..4u32).filter(|i| *i != e.my_index()).collect::<Vec<_>>() {
        let vote = Vote { view: 1, block_hash: BLOCK, voter, signature: e.signing_profile.sign(&sks[voter as usize], &message) };
        e.process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote))).expect("a vote");
    }
}

/// `count` followers' commit votes.
fn commit_round(e: &mut ConsensusEngine, sks: &Keys, count: usize) {
    let message = e.signing_profile.commit_message(1, BLOCK, B256::ZERO);
    for voter in (0..4u32).filter(|i| *i != e.my_index()).take(count).collect::<Vec<_>>() {
        let vote = CommitVote { view: 1, block_hash: BLOCK, voter, signature: e.signing_profile.sign(&sks[voter as usize], &message) };
        e.process_event(ConsensusEvent::Message(ConsensusMessage::CommitVote(vote))).expect("a commit vote");
    }
}

fn commits(rx: &mut mpsc::Receiver<EngineOutput>) -> usize {
    outputs(rx).iter().filter(|o| matches!(o, EngineOutput::BlockCommitted { block_hash, .. } if *block_hash == BLOCK)).count()
}

/// The central rule: durable alone does not release the vote, VALID does.
#[test]
fn the_leaders_commit_vote_is_held_until_its_own_execution_layer_says_valid() {
    let (mut e, sks, _, mut rx) = leader(VoteRules::PROFILE1);
    round1(&mut e, &sks);
    durable(&mut e);
    assert_eq!(e.last_commit_voted_view(), 0, "durable without a verdict: held");
    // No verdict for as long as it takes: other events release nothing.
    commit_round(&mut e, &sks, 1);
    durable(&mut e);
    assert_eq!(e.last_commit_voted_view(), 0, "still no verdict: still held");
    // Two followers and the leader make the quorum of three.
    commit_round(&mut e, &sks, 2);
    assert_eq!(commits(&mut rx), 0);
    verdict(&mut e, true);
    assert_eq!(e.last_commit_voted_view(), 1, "the late VALID releases it");
    assert_eq!(commits(&mut rx), 1, "and the commit QC forms in the same step");
}

/// The good path: with VALID there first, the vote goes in the very call
/// that brings the last of the PrepareQC and the durable write.
#[test]
fn a_verdict_already_there_costs_the_commit_vote_nothing() {
    let (mut e, sks, _, _rx) = leader(VoteRules::PROFILE1);
    verdict(&mut e, true);
    round1(&mut e, &sks);
    assert_eq!(e.last_commit_voted_view(), 0, "not durable yet");
    durable(&mut e);
    assert_eq!(e.last_commit_voted_view(), 1, "cast by the durable report itself");

    let (mut e, sks, _, _rx) = leader(VoteRules::PROFILE1);
    durable(&mut e);
    verdict(&mut e, true);
    round1(&mut e, &sks);
    assert_eq!(e.last_commit_voted_view(), 1, "cast by the vote that forms the PrepareQC");
}

/// An INVALID, before the PrepareQC, while the vote is held, or after the
/// block became durable: no commit vote, then or later, not even after a
/// VALID that contradicts it.
#[test]
fn an_invalid_verdict_ends_every_vote_on_the_block() {
    for before_qc in [true, false] {
        let (mut e, sks, _, mut rx) = leader(VoteRules::PROFILE1);
        if before_qc {
            verdict(&mut e, false);
        }
        round1(&mut e, &sks);
        let out = outputs(&mut rx);
        assert!(out.iter().any(|o| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::PrepareQC(_)))), "the others' QC still goes out");
        assert_eq!(out.iter().any(|o| matches!(o, EngineOutput::DurabilityWanted(_))), !before_qc);
        if !before_qc {
            verdict(&mut e, false);
        }
        assert!(e.held_leader_commit.is_none(), "dropped, not held");
        durable(&mut e);
        verdict(&mut e, true);
        e.process_event(ConsensusEvent::BlockImported(BLOCK)).expect("an import");
        assert_eq!(e.last_commit_voted_view(), 0, "before_qc={before_qc}: no commit vote");
        assert!(e.own_block_refused(&BLOCK));
    }
}

/// After a new execution accepted a block once called INVALID, the leader
/// proposes it again, without a vote of its own in either round: the three
/// others make the quorums.
#[test]
fn a_revalidated_block_is_proposed_without_the_leaders_votes() {
    let (probe, ..) = engine(0, true, VoteRules::PROFILE1);
    let (mut e, sks, _, mut rx) = engine(probe.leader_index_for_view(1), true, VoteRules::PROFILE1);
    let proposals = |out: &[EngineOutput]| out.iter().filter(|o| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::Proposal(_)))).count();
    verdict(&mut e, false);
    e.process_event(ConsensusEvent::BlockReady(BLOCK, None)).expect("refused quietly");
    verdict(&mut e, true);
    e.process_event(ConsensusEvent::BlockReady(BLOCK, None)).expect("refused quietly");
    assert_eq!(proposals(&outputs(&mut rx)), 0, "a VALID answer alone brings no proposal back");
    e.own_block_revalidated(&BLOCK);
    e.process_event(ConsensusEvent::BlockReady(BLOCK, None)).expect("the block");
    assert_eq!(proposals(&outputs(&mut rx)), 1);
    assert_eq!(e.vote_collector.as_ref().map(|votes| votes.vote_count()), Some(0), "no own Round-1 vote");
    durable(&mut e);
    round1(&mut e, &sks);
    assert!(e.prepare_qc.is_some(), "the others' three votes are a quorum");
    verdict(&mut e, true);
    commit_round(&mut e, &sks, 2);
    assert_eq!((e.last_commit_voted_view(), commits(&mut rx)), (0, 0), "no own commit vote either");
    commit_round(&mut e, &sks, 3);
    assert_eq!(commits(&mut rx), 1);
    assert!(e.own_block_barred(&BLOCK) && !e.own_block_refused(&BLOCK));
}

/// An INVALID outlives any number of later own blocks that were VALID.
#[test]
fn an_invalid_is_not_forgotten_for_later_valid_blocks() {
    let (mut e, ..) = leader(VoteRules::PROFILE1);
    verdict(&mut e, false);
    for n in 0..200u64 {
        let block_hash = B256::from(alloy_primitives::U256::from(n + 1));
        e.process_event(ConsensusEvent::OwnBlockVerdict { block_hash, valid: true }).expect("the verdict");
    }
    assert!(e.own_block_barred(&BLOCK));
}

/// The vote-log retry is a road to the vote of its own: it obeys the verdict.
#[test]
fn the_vote_log_retry_obeys_the_verdict() {
    let (mut e, sks, _, _rx) = leader(VoteRules::PROFILE1);
    round1(&mut e, &sks);
    e.vote_log_retry = Some(VoteLogRetry::LeaderCommitVote { view: 1, block_hash: BLOCK });
    durable(&mut e);
    assert_eq!(e.last_commit_voted_view(), 0, "no verdict: the retry holds the vote again");
    verdict(&mut e, false);
    e.vote_log_retry = Some(VoteLogRetry::LeaderCommitVote { view: 1, block_hash: BLOCK });
    durable(&mut e);
    assert_eq!(e.last_commit_voted_view(), 0, "INVALID: the retry casts nothing");
}

/// The block proposed again by another leader: its INVALID holds there too.
#[test]
fn a_refused_own_block_gets_no_vote_in_another_leaders_view() {
    for refused in [true, false] {
        let (mut e, sks, vs, mut rx) = leader(VoteRules::PROFILE1);
        verdict(&mut e, !refused);
        e.process_event(ConsensusEvent::BlockImported(BLOCK)).expect("the import");
        durable(&mut e);
        e.advance_to_view(2).expect("view 2");
        let _ = outputs(&mut rx);
        e.remember_parent(BLOCK, B256::repeat_byte(0x01));
        e.remember_header_view(BLOCK, 2);
        propose(&mut e, &sks, 2, BLOCK, QuorumCertificate::genesis()).expect("the proposal");
        assert_eq!(votes_for(&outputs(&mut rx), BLOCK), usize::from(!refused), "refused={refused}: Round 1");
        let qc = prepare_qc(&e, &sks, &vs, 2, BLOCK);
        e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 2, block_hash: BLOCK, qc }))).expect("the PrepareQC");
        assert_eq!(e.last_commit_voted_view(), if refused { 0 } else { 2 }, "refused={refused}: Round 2");
        assert_eq!(e.locked_qc().view, 2, "the lock follows the QC either way");
    }
}

/// A verdict that arrives after its view ended casts nothing, whether the
/// view moved or this node sent its Timeout (E7a).
#[test]
fn a_late_verdict_casts_nothing_once_the_view_is_over() {
    for moved in [true, false] {
        let (mut e, sks, _, _rx) = leader(VoteRules::PROFILE1);
        round1(&mut e, &sks);
        durable(&mut e);
        if moved {
            e.advance_to_view(2).expect("view 2");
        } else {
            e.on_timeout().expect("the timeout");
        }
        let watermark = e.last_commit_voted_view();
        verdict(&mut e, true);
        assert_eq!(e.last_commit_voted_view(), watermark, "moved={moved}: no vote");
        assert_eq!(e.commit_collector.as_ref().map_or(0, |c| c.vote_count()), 0, "moved={moved}: none collected");
    }
}

/// A quorum that did not need this leader commits the refused block here
/// too, by the votes it collects or by a Decide; the lock stays on it and
/// this node proposes nothing in place of it.
#[test]
fn a_refused_block_still_commits_by_the_others_and_stays_the_parent() {
    let (mut e, sks, _, mut rx) = leader(VoteRules::PROFILE1);
    verdict(&mut e, false);
    round1(&mut e, &sks);
    commit_round(&mut e, &sks, 3);
    assert_eq!(commits(&mut rx), 1, "three followers are a quorum");
    assert_eq!(e.last_committed_qc().block_hash, BLOCK);

    let (mut e, sks, vs, mut rx) = leader(VoteRules::PROFILE1);
    verdict(&mut e, false);
    round1(&mut e, &sks);
    let commit_qc = super::v14_wire_tests::commit_qc(&e, &sks, &vs, 1, BLOCK, B256::ZERO);
    let decide = Decide { view: 1, block_hash: BLOCK, commit_qc, validator_changes_hash: B256::ZERO };
    e.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(decide))).expect("the Decide");
    assert_eq!(e.last_committed_qc().block_hash, BLOCK, "committed by the Decide");
    assert_eq!(commits(&mut rx), 1);

    // This leader's next view: nothing on the refused parent, nothing on
    // another one.
    assert_eq!(e.proposal_parent(), BLOCK, "the lock is still the only parent");
    let view = (2..6).find(|v| e.leader_index_for_view(*v) == e.my_index()).expect("a view it leads");
    if e.current_view() < view {
        e.advance_to_view(view).expect("its view");
    }
    let _ = outputs(&mut rx);
    for (child, parent) in [(0xC2, BLOCK), (0xC3, B256::repeat_byte(0x01))] {
        let child = B256::repeat_byte(child);
        e.remember_parent(child, parent);
        e.process_event(ConsensusEvent::BlockReady(child, None)).expect("refused quietly");
        assert!(
            !outputs(&mut rx).iter().any(|o| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::Proposal(_)))),
            "no proposal on {parent}"
        );
    }
    assert!(e.last_voted_view() < view, "and no vote recorded for one");
}

/// A single validator is its own quorum: the commit waits for both, in
/// either order, and an INVALID commits nothing.
#[test]
fn a_single_validator_commits_on_valid_and_durable() {
    for (first_valid, valid) in [(true, true), (false, true), (true, false)] {
        let sk = super::profile1_tests::key(0x71);
        let info = crate::ValidatorInfo { address: alloy_primitives::Address::with_last_byte(1), bls_public_key: sk.public_key(), p2p_peer_id: None };
        let (tx, mut rx) = mpsc::channel(64);
        let mut e = ConsensusEngine::new(0, sk, ValidatorSet::new(&[info], 0), 60_000, 120_000, tx);
        e.set_vote_rules(VoteRules::PROFILE1);
        e.process_event(ConsensusEvent::BlockReady(BLOCK, None)).expect("the block");
        assert_eq!(commits(&mut rx), 0, "nothing before the verdict");
        if first_valid {
            verdict(&mut e, valid);
            durable(&mut e);
        } else {
            durable(&mut e);
            verdict(&mut e, valid);
        }
        assert_eq!(commits(&mut rx), usize::from(valid), "first_valid={first_valid} valid={valid}");
    }
}

/// Off profile 1 the verdict changes nothing.
#[test]
fn other_chains_do_not_wait_for_the_verdict() {
    let (mut e, sks, _, _rx) = leader(VoteRules::TODAY);
    verdict(&mut e, false);
    assert!(!e.own_block_refused(&BLOCK));
    round1(&mut e, &sks);
    assert_eq!(e.last_commit_voted_view(), 1, "cast with the PrepareQC, as before");
}
