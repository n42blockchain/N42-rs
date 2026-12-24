// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The leader's own commit vote and its own execution layer's verdict on the
//! block it proposed (`VoteRules::leader_commit_needs_own_verdict`).

use super::profile1_tests::{engine, outputs, prepare_qc, propose, votes_for, Keys};
use super::*;
use crate::protocol::own_verdict::OwnChainBar;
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
    e.own_block_revalidated(&BLOCK).expect("lifted");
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

/// Genesis, the committed block at height 1; `BLOCK` is its child, `CHILD`
/// and `GRANDCHILD` follow, `OTHER` is `BLOCK`'s sibling.
const GENESIS: B256 = B256::repeat_byte(0x01);
const COMMITTED: B256 = B256::repeat_byte(0x02);
const CHILD: B256 = B256::repeat_byte(0xC2);
const GRANDCHILD: B256 = B256::repeat_byte(0xC3);
const OTHER: B256 = B256::repeat_byte(0xD1);

struct Member {
    e: ConsensusEngine,
    sks: Keys,
    vs: ValidatorSet,
    rx: mpsc::Receiver<EngineOutput>,
}

/// The leader of views 1 and 5 with the committed-head rule on, `COMMITTED`
/// committed and `BLOCK` its own.
fn member() -> Member {
    let (probe, ..) = engine(0, true, VoteRules::PROFILE1);
    let (mut e, sks, vs, rx) = engine(probe.leader_index_for_view(1), true, VoteRules::PROFILE1);
    e.set_genesis_block(GENESIS);
    e.enable_committed_head_rule();
    for (block, height, parent) in [(COMMITTED, 1, GENESIS), (BLOCK, 2, COMMITTED), (CHILD, 3, BLOCK), (GRANDCHILD, 4, CHILD), (OTHER, 2, COMMITTED)] {
        e.note_header_link(block, height, parent).expect("a link");
        e.remember_parent(block, parent);
    }
    // Below view 1, whose certificate the tests give to `BLOCK`.
    let mut qc = QuorumCertificate::genesis();
    qc.block_hash = COMMITTED;
    e.note_verified_commit(COMMITTED, qc).expect("the commit");
    Member { e, sks, vs, rx }
}

impl Member {
    fn out(&mut self) -> Vec<EngineOutput> {
        outputs(&mut self.rx)
    }

    /// Another leader's proposal of `block` in `view`, executed and durable
    /// here; the Round-1 votes for it.
    fn offered(&mut self, view: u64, block: B256, parent: B256) -> usize {
        if self.e.current_view() < view {
            self.e.advance_to_view(view).expect("the view");
        }
        let _ = self.out();
        self.e.remember_header_view(block, view);
        self.e.remember_parent(block, parent);
        let justify = prepare_qc(&self.e, &self.sks, &self.vs, view - 1, parent);
        propose(&mut self.e, &self.sks, view, block, justify).expect("the proposal");
        self.e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
        self.e.process_event(ConsensusEvent::BlockDurable(block)).expect("durable");
        votes_for(&self.out(), block)
    }

    /// The PrepareQC of `block` in `view`; the commit votes for it.
    fn certified(&mut self, view: u64, block: B256) -> usize {
        let qc = prepare_qc(&self.e, &self.sks, &self.vs, view, block);
        self.e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view, block_hash: block, qc }))).expect("the PrepareQC");
        commit_votes_for(&self.out(), block)
    }

    fn lifted(&mut self) {
        self.e.own_block_revalidated(&BLOCK).expect("lifted");
    }
}

fn commit_votes_for(out: &[EngineOutput], block: B256) -> usize {
    out.iter().filter(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::CommitVote(v)) if v.block_hash == block)).count()
}

fn proposals(out: &[EngineOutput]) -> usize {
    out.iter().filter(|o| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::Proposal(_)))).count()
}

/// No vote in either round on a child or grandchild of an own block that
/// stands INVALID, also after a VALID that lifts nothing. The lift lets the
/// held signature go in its view, and the later views vote as ever. The same
/// chain without the INVALID, and another branch with it, are voted for.
#[test]
fn no_vote_on_a_descendant_of_a_standing_invalid_until_it_is_lifted() {
    for (view, block, parent, height) in [(2, CHILD, BLOCK, 3), (3, GRANDCHILD, CHILD, 4)] {
        let mut m = member();
        assert_eq!((m.offered(view, block, parent), m.certified(view, block)), (1, 1), "the control: no INVALID");

        let mut m = member();
        verdict(&mut m.e, false);
        verdict(&mut m.e, true);
        assert_eq!(m.offered(view, block, parent), 0, "{block}: Round 1");
        assert_eq!(m.certified(view, block), 0, "{block}: Round 2");
        durable(&mut m.e);
        assert_eq!((m.e.last_voted_view(), m.e.last_commit_voted_view()), (0, 0), "{block}: nothing recorded");
        assert_eq!(m.e.refused_own_ancestor(block), Some(BLOCK));
        m.lifted();
        assert_eq!(commit_votes_for(&m.out(), block), 1, "{block}: the held commit vote");
        let next = B256::repeat_byte(0xE1);
        m.e.note_header_link(next, height + 1, block).expect("a link");
        assert_eq!((m.offered(view + 1, next, block), m.certified(view + 1, next)), (1, 1), "{block}: the next view");

        // The Round-1 vote alone was held.
        let mut m = member();
        verdict(&mut m.e, false);
        assert_eq!(m.offered(view, block, parent), 0);
        m.lifted();
        assert_eq!(votes_for(&m.out(), block), 1, "{block}: the held Round-1 vote");
        assert_eq!(m.certified(view, block), 1);
    }

    let mut m = member();
    verdict(&mut m.e, false);
    assert_eq!((m.offered(2, OTHER, COMMITTED), m.certified(2, OTHER)), (1, 1), "another branch is not barred");
    let nephew = B256::repeat_byte(0xD2);
    m.e.note_header_link(nephew, 3, OTHER).expect("a link");
    assert_eq!((m.offered(3, nephew, OTHER), m.certified(3, nephew)), (1, 1), "nor its next block, at CHILD's height");
}

/// A chain with a parent not known here waits only while a block that stands
/// INVALID may be among its ancestors: its height above the last commit and
/// below the block voted on, or a height not known.
#[test]
fn a_gap_in_the_parents_is_judged_by_height() {
    let (refused, voted) = (B256::repeat_byte(0xB1), B256::repeat_byte(0xB2));
    // The refused block's height (`None`: not known), the voted block's.
    for (standing, height, waits) in [
        (Some(2), Some(9), true),
        (Some(8), Some(9), true),
        (Some(9), Some(9), false),
        (Some(10), Some(9), false),
        (Some(1), Some(9), false),
        (None, Some(9), true),
        (Some(5), None, true),
    ] {
        let mut m = member();
        if let Some(standing) = standing {
            m.e.note_header_link(refused, standing, B256::repeat_byte(0xB3)).expect("a link");
        }
        match height {
            Some(height) => m.e.note_header_link(voted, height, B256::repeat_byte(0xB4)).expect("a link"),
            None => m.e.remember_parent(voted, B256::repeat_byte(0xB4)),
        }
        assert_eq!(m.e.own_chain_bar(voted), None, "no INVALID: no bar");
        m.e.process_event(ConsensusEvent::OwnBlockVerdict { block_hash: refused, valid: false }).expect("the verdict");
        let bar = waits.then_some(OwnChainBar::Unknown);
        assert_eq!(m.e.own_chain_bar(voted), bar, "refused at {standing:?}, voted on at {height:?}");
    }
}

/// A member whose Round-1 vote on `CHILD` waits in view 2 because the header
/// of `CHILD`'s parent, `OTHER`, is missing while `BLOCK` stands INVALID. The
/// committed-head rule is off: it would wait for the header by itself. So no
/// height is known.
fn waiting_for_a_header(stands: bool) -> Member {
    let (probe, ..) = engine(0, true, VoteRules::PROFILE1);
    let (mut e, sks, vs, rx) = engine(probe.leader_index_for_view(1), true, VoteRules::PROFILE1);
    e.set_genesis_block(GENESIS);
    let mut m = Member { e, sks, vs, rx };
    if stands {
        verdict(&mut m.e, false);
    }
    assert_eq!(m.offered(2, CHILD, OTHER), usize::from(!stands), "OTHER's parent is unknown");
    assert_eq!(m.e.refused_own_ancestor(CHILD), None);
    m
}

/// The held vote goes when the header arrives.
#[test]
fn a_vote_held_for_a_missing_header_goes_when_it_arrives() {
    for stands in [false, true] {
        let mut m = waiting_for_a_header(stands);
        m.e.remember_parent(OTHER, GENESIS);
        durable(&mut m.e);
        assert_eq!(votes_for(&m.out(), CHILD), usize::from(stands), "not on the refused block");
    }
}

/// A held vote ends with its view and with a voting halt, in both rounds.
#[test]
fn a_held_vote_outlives_neither_its_view_nor_a_halt() {
    for (certified, halt) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut m = waiting_for_a_header(true);
        if certified {
            assert_eq!(m.certified(2, CHILD), 0);
        }
        assert!(m.e.committed_head.hold.is_some());
        if halt {
            m.e.halt_voting("commit_invalid");
        } else {
            m.e.advance_to_view(3).expect("view 3");
        }
        m.e.remember_parent(OTHER, GENESIS);
        let voted = (m.e.last_voted_view(), m.e.last_commit_voted_view());
        m.lifted();
        durable(&mut m.e);
        let out = m.out();
        assert_eq!((votes_for(&out, CHILD), commit_votes_for(&out, CHILD)), (0, 0), "certified {certified}, halt {halt}");
        assert_eq!((m.e.last_voted_view(), m.e.last_commit_voted_view()), voted);
        assert!(m.e.committed_head.hold.is_none(), "dropped");
    }
}

/// A held vote whose ancestor still stands INVALID is dropped after a halt by
/// the first re-check, not kept waiting.
#[test]
fn a_vote_that_still_waits_is_dropped_after_a_halt() {
    for halt in [false, true] {
        let mut m = member();
        verdict(&mut m.e, false);
        assert_eq!(m.offered(2, CHILD, BLOCK), 0);
        assert!(m.e.committed_head.hold.is_some());
        if halt {
            m.e.halt_voting("commit_invalid");
        }
        m.e.note_header_link(B256::repeat_byte(0x55), 40, B256::repeat_byte(0x56)).expect("a link");
        assert_eq!(m.e.committed_head.hold.is_none(), halt);
        assert_eq!(votes_for(&m.out(), CHILD), 0);
    }
}

/// A verified commit the committed head cannot be moved to yet, for want of a
/// link, is a known commit all the same.
#[test]
fn a_commit_not_placed_yet_is_known() {
    let unlinked = B256::repeat_byte(0x99);
    let mut m = member();
    let mut qc = QuorumCertificate::genesis();
    (qc.view, qc.block_hash) = (9, unlinked);
    assert!(!m.e.known_commits().contains(&unlinked));
    m.e.note_verified_commit(unlinked, qc).expect("the commit");
    assert_eq!(m.e.committed_head_pending(), 1);
    assert!(m.e.known_commits().contains(&unlinked));
}

/// The header's arrival re-runs every check of the vote, not this one alone:
/// what has become false since refuses it.
#[test]
fn a_held_vote_passes_every_check_again_when_the_header_arrives() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Since {
        Nothing,
        ExecutionWithdrawn,
        LockRose,
        TimedOut,
        OnTheRefusedBlock,
    }
    use Since::*;
    for since in [Nothing, ExecutionWithdrawn, LockRose, TimedOut, OnTheRefusedBlock] {
        let mut m = waiting_for_a_header(true);
        match since {
            Nothing | OnTheRefusedBlock => {}
            ExecutionWithdrawn => m.e.process_event(ConsensusEvent::BlockRejected(CHILD)).expect("rejected"),
            LockRose => {
                let qc = prepare_qc(&m.e, &m.sks, &m.vs, 2, B256::repeat_byte(0x77));
                m.e.round_state.update_locked_qc(&qc);
            }
            TimedOut => m.e.on_timeout().expect("the timeout"),
        }
        m.e.remember_parent(CHILD, OTHER);
        m.e.remember_parent(OTHER, if since == OnTheRefusedBlock { BLOCK } else { GENESIS });
        durable(&mut m.e);
        assert_eq!(votes_for(&m.out(), CHILD), usize::from(since == Nothing), "{since:?}");
    }
}

/// A commit above the refused block ends the bar for what follows it: the
/// walk stops at the last commit. (The service halts on that commit: before the
/// engine hears of it when a pull brings it, after it on the other roads.)
#[test]
fn a_commit_above_the_refused_block_releases_the_held_vote() {
    let mut m = member();
    verdict(&mut m.e, false);
    assert_eq!(m.offered(3, GRANDCHILD, CHILD), 0);
    let mut qc = QuorumCertificate::genesis();
    (qc.view, qc.block_hash) = (2, CHILD);
    m.e.note_verified_commit(CHILD, qc).expect("the commit");
    assert_eq!(votes_for(&m.out(), GRANDCHILD), 1);
}

/// A repeated timeout sends the view's Round-1 vote again, but not for an own
/// block once INVALID, nor for a descendant of one that stands INVALID.
#[test]
fn a_timeout_does_not_resend_a_barred_round1_vote() {
    for (block, parent) in [(BLOCK, COMMITTED), (CHILD, BLOCK)] {
        for (invalid, lift, resent) in [(false, false, true), (true, false, false), (true, true, block == CHILD)] {
            let mut m = member();
            assert_eq!(m.offered(2, block, parent), 1, "voted before the verdict");
            if invalid {
                verdict(&mut m.e, false);
            }
            if lift {
                m.lifted();
            }
            m.e.on_timeout().expect("the timeout");
            let _ = m.out();
            m.e.on_timeout().expect("the repeat");
            let out = m.out();
            assert!(out.iter().any(|o| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(_)))), "the Timeout goes");
            assert_eq!(votes_for(&out, block), usize::from(resent), "{block}: invalid {invalid}, lifted {lift}");
        }
    }
}

/// The leader reserves and proposes nothing on a descendant of a standing
/// INVALID, and its proposal goes once the INVALID is lifted.
#[test]
fn no_proposal_on_a_descendant_of_a_standing_invalid_until_it_is_lifted() {
    for (parent, height) in [(CHILD, 4), (GRANDCHILD, 5)] {
        let mut m = member();
        verdict(&mut m.e, false);
        m.e.advance_to_view(5).expect("view 5");
        assert!(m.e.is_current_leader());
        let qc = prepare_qc(&m.e, &m.sks, &m.vs, 4, parent);
        m.e.round_state.update_locked_qc(&qc);
        assert!(!m.e.reserve_proposal().expect("no reservation"));
        let next = B256::repeat_byte(0xE1);
        m.e.note_header_link(next, height, parent).expect("a link");
        m.e.remember_parent(next, parent);
        m.e.remember_header_view(next, 5);
        m.e.process_event(ConsensusEvent::BlockReady(next, None)).expect("held");
        assert_eq!((proposals(&m.out()), m.e.last_voted_view()), (0, 0));
        m.lifted();
        assert_eq!((proposals(&m.out()), m.e.last_voted_view()), (1, 5));
    }
}

/// The leader's own commit vote obeys an ancestor's INVALID that came after
/// its proposal, and goes with the lift.
#[test]
fn the_leaders_commit_vote_waits_for_an_ancestors_lift() {
    let mut m = member();
    m.e.advance_to_view(5).expect("view 5");
    let qc = prepare_qc(&m.e, &m.sks, &m.vs, 4, BLOCK);
    m.e.round_state.update_locked_qc(&qc);
    m.e.remember_header_view(CHILD, 5);
    m.e.process_event(ConsensusEvent::BlockReady(CHILD, None)).expect("proposed");
    assert_eq!(proposals(&m.out()), 1);
    verdict(&mut m.e, false);
    m.e.process_event(ConsensusEvent::OwnBlockVerdict { block_hash: CHILD, valid: true }).expect("the verdict");
    let message = m.e.signing_profile.vote_message(5, CHILD);
    for voter in (0..4u32).filter(|i| *i != m.e.my_index()).collect::<Vec<_>>() {
        let vote = Vote { view: 5, block_hash: CHILD, voter, signature: m.e.signing_profile.sign(&m.sks[voter as usize], &message) };
        m.e.process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote))).expect("a vote");
    }
    m.e.process_event(ConsensusEvent::BlockDurable(CHILD)).expect("durable");
    assert!(m.e.prepare_qc.is_some());
    assert_eq!(m.e.last_commit_voted_view(), 0, "held");
    m.lifted();
    assert_eq!(m.e.last_commit_voted_view(), 5, "cast");
}
