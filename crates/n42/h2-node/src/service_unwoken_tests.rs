// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What only the loop moves on ([`H2Service::drain_unwoken`]): nothing of it is
//! left when a drain is over, for nothing would wake the loop for it.

use std::time::{Duration, Instant};

use super::checks_tests::{envelope, genesis_qc, member, p1_node, pump_all, qc, tc, timeout, timeout_of, vote};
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
    let blocks = give_chain(&mut rig, count);
    (rig, blocks)
}

fn give_chain(rig: &mut Rig, count: u64) -> Vec<Block> {
    let blocks = anchored_chain(rig, count);
    for (hash, header, body) in &blocks {
        rig.svc.remember_block(*hash, header);
        rig.svc.accept_body_once(body.clone(), None).expect("a body");
        rig.svc.engine.remember_parent(*hash, header.parent_hash);
    }
    rig.svc.remember_imported(blocks[0].0);
    rig.svc.note_imported(1);
    rig.svc.ready_bodies.clear();
    blocks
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
    rig.svc.accept_body_once(body, None).expect("a body");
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
    let signatures: Vec<_> = rig.keys[1..4].iter().map(|key| key.sign_h2_v4(&message)).collect();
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
        // One import a drain: the other is next, and nothing is waited for.
        assert_eq!((rig.svc.held_bodies.len(), &rig.svc.ready_bodies[..]), (0, &[last.0][..]), "{before}");
        steps_until(&mut rig, |rig| rig.svc.ready_bodies.is_empty()).await;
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
    // On a task, which does not use up the drain's one awaited import.
    rig.svc.driver.set_spawn_imports(true);
    let (mut ran, mut events) = (DrainRan::new(0), Vec::new());
    rig.svc.ready_bodies.push(block);
    while within(rig.svc.drain_unwoken(&mut ran, &mut events)).await.expect("a round") {}
    assert!(ran.blocks.contains(&block));
    rig.svc.ready_bodies.push(block);
    assert!(!within(rig.svc.drain_unwoken(&mut ran, &mut events)).await.expect("a round"), "nothing moved");
    assert_eq!(rig.svc.ready_bodies, [block]);
}

/// An ask that ran nothing (an own block still without its layer's answer) does
/// not count as a run: asked again in that drain, the block runs.
#[tokio::test]
async fn a_block_that_was_only_noted_runs_when_it_is_asked_for_again() {
    let (mut rig, blocks) = with_chain(0, 2).await;
    let block = blocks[1].0;
    let (mut ran, mut events) = (DrainRan::new(0), Vec::new());
    rig.svc.own_unanswered.insert(block, false);
    rig.svc.ready_bodies.push(block);
    assert!(!within(rig.svc.drain_unwoken(&mut ran, &mut events)).await.expect("a round"), "nothing moved");
    assert!(ran.blocks.is_empty() && !executed(&rig, &blocks[1]));
    let end = n42_h2_execution::OwnImportEnd { block_hash: block, refused: None };
    rig.svc.on_own_import_end(end, &mut events).await.expect("ended");
    while within(rig.svc.drain_unwoken(&mut ran, &mut events)).await.expect("a round") {}
    assert!(executed(&rig, &blocks[1]) && rig.svc.ready_bodies.is_empty());
}

/// Steps with no event from outside until `done`. A lone rig's transport wakes
/// it about once in 1.2 s, too seldom to get far in this time.
async fn steps_until(rig: &mut Rig, mut done: impl FnMut(&Rig) -> bool) {
    let end = Instant::now() + Duration::from_secs(3);
    while !done(rig) {
        let left = end.saturating_duration_since(Instant::now());
        tokio::time::timeout(left, rig.svc.step()).await.expect("the loop sleeps with work left").expect("a step");
    }
}

/// Blocks held back, each making room for the next: one import a drain, every
/// one without an event from outside, and a view timer that is due and a message
/// that arrives meanwhile get their turn between two imports. Counted in steps
/// and imports: how long either takes on this machine must not matter.
#[tokio::test]
async fn a_chain_of_held_blocks_does_not_hold_the_loop() {
    const LAST: usize = 40;
    set_profile1(true);
    let (keys, set) = keys(4);
    let mut a = node_in(&keys, &set, 0, None).await;
    let mut b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
    set_profile1(false);
    pump_all(&mut [&mut a, &mut b], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0)).await;
    let other = ExecutionDriver::new(b.el.clone(), ID.genesis_hash);
    b.svc.driver = std::mem::replace(&mut b.svc.driver, other).with_max_cached_payloads(LAST + 1);
    let blocks = give_chain(&mut b, LAST as u64 + 1);
    let slow = MockBehaviour { new_payload_delay: Some(Duration::from_millis(10)), ..Default::default() };
    b.el.set_behaviour(slow);
    let imports = |rig: &Rig| blocks.iter().filter(|block| executed(rig, block)).count();
    b.svc.ready_bodies.extend(blocks[1..].iter().map(|block| block.0));
    let mut counts = Vec::new();
    for _ in 0..2 {
        drain(&mut b).await;
        counts.push(imports(&b));
    }
    assert_eq!(counts, [1, 2], "one import a drain");

    b.svc.meshed = true;
    *b.svc.engine.pacemaker_mut() = n42_h2_consensus::Pacemaker::new(60, 60_000);
    let sent = timeout(&a, 0, 0, 1, genesis_qc());
    a.svc.transport.publish(&sent).expect("sent");
    // The sender's own swarm moves on whenever this node waits.
    let sender = tokio::spawn(async move { while a.svc.transport.next_event().await.is_some() {} });
    let heard = |rig: &Rig| rig.svc.checks.ledger.holds_block(&timeout_of(0, 1), &B256::ZERO);
    let (mut timer_at, mut heard_at) = (None, None);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(b.svc.engine.pacemaker().is_timed_out());
    assert_eq!(b.svc.engine.pacemaker().armed_deadline_ms(), None, "not handled yet");
    while imports(&b) < LAST {
        let before = imports(&b);
        within(b.svc.step()).await.expect("a step");
        let now = imports(&b);
        assert!(now > before && now <= before + 3, "one a drain: {before} -> {now}");
        // Handled, it is armed anew. Whether it is due says nothing: the new
        // one may have run out within the same step.
        if b.svc.engine.pacemaker().armed_deadline_ms().is_some() {
            timer_at.get_or_insert(now);
        }
        if heard(&b) {
            heard_at.get_or_insert(now);
        }
        // How long a signature takes beside the loop is not the loop's.
        checked(&b, b.svc.checks.under_way.len()).await;
    }
    sender.abort();
    println!("timer handled at import {timer_at:?}, message at {heard_at:?}");
    assert!(timer_at.is_some_and(|at| at < LAST), "the timer waited for the chain: {timer_at:?}");
    assert!(heard_at.is_some_and(|at| at < LAST), "the message waited for the chain: {heard_at:?}");
}

/// The same chain with nothing else to wake the loop.
#[tokio::test]
async fn a_chain_of_held_blocks_goes_through_by_itself() {
    let (mut rig, blocks) = with_chain(0, 13).await;
    rig.svc.ready_bodies.extend(blocks[1..].iter().map(|block| block.0));
    steps_until(&mut rig, |rig| blocks[1..].iter().all(|block| executed(rig, block))).await;
    assert!(rig.svc.held_bodies.is_empty() && rig.svc.ready_bodies.is_empty());
}

/// Blocks that cannot go now do not keep the loop awake.
#[tokio::test]
async fn blocks_that_cannot_go_let_the_loop_sleep() {
    let far = (2..).find(|number| runs_far_ahead(*number, 1)).expect("some height");
    let (mut rig, blocks) = with_chain(0, far + 1).await;
    let (noted, far) = (blocks[far as usize - 1].0, blocks[far as usize].0);
    // One too far ahead, one noted for its layer's answer, one that ends
    // without a verdict and has its pause.
    rig.svc.own_unanswered.insert(noted, false);
    rig.svc.driver.set_import_retry_backoff(vec![Duration::from_secs(60)]);
    rig.el.set_behaviour(MockBehaviour { new_payload_error: Some("no answer".into()), ..Default::default() });
    rig.svc.ready_bodies.extend([far, noted, blocks[1].0]);
    let end = Instant::now() + Duration::from_millis(600);
    let mut steps = 0;
    while Instant::now() < end {
        let left = end.saturating_duration_since(Instant::now());
        let Ok(step) = tokio::time::timeout(left, rig.svc.step()).await else { break };
        step.expect("a step");
        steps += 1;
    }
    assert!(executed(&rig, &blocks[1]), "it was tried");
    assert!(rig.svc.own_unanswered[&noted], "noted");
    assert_eq!(rig.svc.held_bodies, [far]);
    assert!(steps < 10, "{steps} steps in 600 ms");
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
