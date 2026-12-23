// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What only the loop moves on ([`H2Service::drain_unwoken`]): nothing of it is
//! left when a drain is over, for nothing would wake the loop for it.

use std::time::{Duration, Instant};

use super::checks_tests::{envelope, genesis_qc, member, p1_node, qc, tc, timeout, vote};
use super::net_tests::{anchored_chain, block_with_extra};
use super::*;
use crate::service::checks::Road;
use n42_h2_primitives::bls::AggregateSignature;
use n42_h2_primitives::consensus::{CommitVote, ConsensusMessage, Vote};
use n42_h2_wire::h2_v4::{commit_signing_message, vote_signing_message};
use n42_h2_wire::h2_wire::H2Decide;

type Block = (B256, Header, alloy_primitives::Bytes);

async fn drain(rig: &mut Rig) {
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
}

/// Until `count` checks are done; none is settled.
async fn checked(rig: &Rig, count: usize) {
    let end = Instant::now() + Duration::from_secs(30);
    while rig.svc.checks.back.1.len() < count {
        assert!(Instant::now() < end, "the checks do not end");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Member `index` with a chain of `count` blocks at hand, the first imported.
async fn with_chain(index: usize, count: u64) -> (Rig, Vec<Block>) {
    let mut rig = p1_node(index).await;
    let blocks = anchored_chain(&rig, count);
    for (hash, header, body) in &blocks {
        rig.svc.remember_block(*hash, header);
        rig.svc.accept_body_once(body.clone()).expect("a body");
        rig.svc.engine.remember_parent(*hash, header.parent_hash);
    }
    rig.svc.remember_imported(blocks[0].0);
    rig.svc.note_imported(1);
    rig.svc.ready_bodies.clear();
    (rig, blocks)
}

fn executed(rig: &Rig, block: &Block) -> bool {
    rig.el.calls().iter().any(|call| matches!(call, ElCall::NewPayload(hash) | ElCall::NewPayloadBody(hash) if *hash == block.0))
}

/// Votes whose checks end behind the transport's drain.
#[tokio::test]
async fn a_vote_checked_behind_the_transports_drain_is_counted_in_the_same_step() {
    let mut rig = p1_node(1).await;
    rig.svc.engine.set_vote_aggregate(true);
    assert!(rig.svc.engine.is_current_leader());
    let view = rig.svc.engine.current_view();
    for voter in [0, 2, 3] {
        let peer = member(&mut rig);
        let vote = vote(&rig, voter, voter as usize, view, B256::repeat_byte(0x51), None);
        rig.svc.message_arrived(peer, Road::Direct, vote);
    }
    checked(&rig, 3).await;
    drain(&mut rig).await;
    assert!(rig.svc.checks.under_way.is_empty(), "the results were taken");
    assert_eq!(rig.svc.engine.queued_votes(), 0, "votes are left for the next event");
}

/// Two commit votes are too few and wait; the leader's own, cast later in the
/// same drain, makes the quorum.
#[tokio::test]
async fn votes_that_waited_for_the_leaders_own_are_counted_with_it() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = p1_node(1).await;
    let (block, header, body) = block_with_extra(1, ID.genesis_hash, 1, Vec::new());
    rig.svc.remember_block(block, &header);
    rig.svc.accept_body_once(body).expect("a body");
    rig.svc.remember_imported(block);
    let journal = crate::block_journal::BlockJournal::open(dir.path()).expect("journal");
    rig.svc = rig.svc.with_block_journal(journal).with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1);
    let engine = &mut rig.svc.engine;
    engine.remember_parent(block, ID.genesis_hash);
    engine.note_header_link(ID.genesis_hash, 0, B256::ZERO).expect("linked");
    engine.note_header_link(block, 1, ID.genesis_hash).expect("linked");
    engine.note_verified_commit(ID.genesis_hash, QuorumCertificate::genesis()).expect("the head");
    engine.set_vote_aggregate(true);
    assert!(engine.is_current_leader());
    let view = engine.current_view();
    engine.process_event(ConsensusEvent::BlockReady(block, None)).expect("proposed");
    engine.process_event(ConsensusEvent::OwnBlockVerdict { block_hash: block, valid: true }).expect("valid");
    for commit in [false, true] {
        for voter in [0u32, 2] {
            let key = &rig.keys[voter as usize];
            let vote = if commit {
                let signature = key.sign_h2_v4(&commit_signing_message(ID, view, block, B256::ZERO));
                ConsensusMessage::CommitVote(CommitVote { view, block_hash: block, voter, signature })
            } else {
                let signature = key.sign_h2_v4(&vote_signing_message(ID, view, block));
                ConsensusMessage::Vote(Vote { view, block_hash: block, voter, signature })
            };
            assert!(rig.svc.engine.queue_vote(vote).is_none(), "queued");
        }
        rig.svc.engine.flush_votes().expect("flushed");
    }
    assert_eq!(rig.svc.engine.queued_votes(), 2, "the commit votes wait for one more");
    drain(&mut rig).await;
    assert_eq!((rig.svc.engine.queued_votes(), rig.svc.engine.last_committed_qc().view), (0, view));
}

/// The commit of a block that is here and not imported.
#[tokio::test]
async fn an_import_a_late_commit_asks_for_starts_in_that_drain() {
    let (mut rig, blocks) = with_chain(0, 2).await;
    let block = blocks[1].0;
    let mut commit_qc = qc(&rig, 2, block);
    let message = commit_signing_message(ID, 2, block, B256::ZERO);
    let signatures: Vec<_> = rig.keys[..3].iter().map(|key| key.sign_h2_v4(&message)).collect();
    commit_qc.aggregate_signature =
        AggregateSignature::aggregate(&signatures.iter().collect::<Vec<_>>()).expect("aggregate").to_bytes().to_vec();
    let decide = envelope(H2Message::Decide(H2Decide { view: 2, block_hash: block, commit_qc }));
    rig.svc.message_arrived(PeerId::random(), Road::Direct, decide);
    checked(&rig, 1).await;
    drain(&mut rig).await;
    assert_eq!(rig.svc.engine.last_committed_qc().view, 2);
    assert!(rig.svc.ready_bodies.is_empty(), "left for the next event");
    assert!(executed(&rig, &blocks[1]));
}

/// A block too far ahead, when the drain's own import makes room: one held
/// back before, and one that is asked for in that very drain.
#[tokio::test]
async fn a_held_block_that_has_room_starts_in_that_drain() {
    let count = (2..).find(|number| runs_far_ahead(*number, 1)).expect("some height");
    for before in [true, false] {
        let (mut rig, blocks) = with_chain(0, count).await;
        let last = &blocks[count as usize - 1];
        assert!(rig.svc.holds_far_ahead(last.0));
        if before { &mut rig.svc.held_bodies } else { &mut rig.svc.ready_bodies }.push(last.0);
        rig.svc.ready_bodies.push(blocks[1].0);
        drain(&mut rig).await;
        assert!(executed(&rig, &blocks[1]) && !rig.svc.holds_far_ahead(last.0), "there is room now");
        assert!(rig.svc.held_bodies.is_empty() && rig.svc.ready_bodies.is_empty(), "left for the next event ({before})");
    }
}

/// A message that waited as too far ahead, once its view is near.
#[tokio::test]
async fn a_far_message_that_is_near_now_goes_at_once() {
    let mut rig = p1_node(0).await;
    let peer = PeerId::random();
    // The first is this connection's one a second, the other waits.
    for view in [100, 60] {
        let message = timeout(&rig, 1, 1, view, genesis_qc());
        rig.svc.message_arrived(peer, Road::Direct, message);
    }
    checked(&rig, 1).await;
    drain(&mut rig).await;
    assert_eq!(rig.svc.checks.far.waiting(), 1);
    let near = wire_bridge::tc_to_engine(&tc(&rig, 40), 4).expect("a TC");
    rig.svc.engine.adopt_embedded_tc(&near).expect("adopted");
    drain(&mut rig).await;
    assert_eq!(rig.svc.checks.far.waiting(), 0);
}

/// A block asked for again and again runs once in a drain, and stays queued.
#[tokio::test]
async fn a_block_runs_once_in_a_drain() {
    let (mut rig, blocks) = with_chain(0, 2).await;
    let block = blocks[1].0;
    let (mut tried, mut events) = (HashSet::new(), Vec::new());
    rig.svc.ready_bodies.push(block);
    while within(rig.svc.drain_unwoken(&mut tried, &mut events)).await.expect("a round") {}
    rig.svc.ready_bodies.push(block);
    assert!(!within(rig.svc.drain_unwoken(&mut tried, &mut events)).await.expect("a round"), "nothing moved");
    assert_eq!(rig.svc.ready_bodies, [block]);
}

/// A vote log whose disk is gone.
#[derive(Debug)]
struct NoDisk;

impl n42_h2_consensus::VoteLogWriter for NoDisk {
    fn record_vote(&self, _: u64, _: &QuorumCertificate) -> n42_h2_consensus::ConsensusResult<()> {
        Err(n42_h2_consensus::ConsensusError::VoteLogFsync("no disk".into()))
    }

    fn record_commit_vote(&self, _: u64, _: &QuorumCertificate) -> n42_h2_consensus::ConsensusResult<()> {
        Err(n42_h2_consensus::ConsensusError::VoteLogFsync("no disk".into()))
    }

    fn record_timeout(&self, _: u64, _: &QuorumCertificate) -> n42_h2_consensus::ConsensusResult<()> {
        Err(n42_h2_consensus::ConsensusError::VoteLogFsync("no disk".into()))
    }

    fn record_view(&self, _: u64) -> n42_h2_consensus::ConsensusResult<()> {
        Err(n42_h2_consensus::ConsensusError::VoteLogFsync("no disk".into()))
    }
}

/// A fatal fault met before the wait ends the step without an event.
#[tokio::test]
async fn a_fatal_fault_ends_the_step_before_the_wait() {
    set_profile1(true);
    let mut rig = node_with_vote_log(4, 0, Arc::new(NoDisk)).await;
    set_profile1(false);
    rig.svc.engine.set_vote_log_fatal_after(1);
    // Two Timeouts of others: this member joins them, and cannot write it down.
    for sender in [1, 2] {
        let message = timeout(&rig, sender, sender as usize, 1, genesis_qc());
        rig.svc.message_arrived(PeerId::random(), Road::Direct, message);
    }
    checked(&rig, 2).await;
    let step = tokio::time::timeout(Duration::from_millis(500), rig.svc.step()).await;
    assert!(matches!(step, Ok(Err(ServiceError::Fatal { .. }))), "{step:?}");
}
