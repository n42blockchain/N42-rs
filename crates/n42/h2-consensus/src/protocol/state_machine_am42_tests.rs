// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! E7a and AM42 (`docs/MIXED_PRODUCTION_STANDARD.md`): no vote in a view
//! after this node's Timeout for it; rejoin view sync -- the announcement on
//! entry (timer to base, a standing proposal first, a Timeout only when no
//! vote is cast), the answer to a stale Timeout, and the rejoiner moving
//! only on a certificate -- the TC that answer carries. Item 2, the re-send at
//! the base rate (in force since n42-b2's ruling of 2026-12-06; its transport is
//! still v1.4), is `state_machine_rebroadcast_tests.rs`.

use super::profile1_tests::{engine, follower_of, outputs, propose, timeout, votes_for};
use super::*;
use crate::VoteRules;
use std::time::Duration;

/// The engines here run a 60 s base timeout.
const BASE: Duration = Duration::from_millis(60_000);

fn own_timeouts(out: &[EngineOutput], view: u64) -> usize {
    out.iter()
        .filter(|o| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(t)) if t.view == view))
        .count()
}

fn commit_votes(out: &[EngineOutput]) -> usize {
    out.iter().filter(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::CommitVote(_)))).count()
}

/// E7a: once this node sent Timeout(v), a valid proposal for v that arrives
/// after it gets no Round-1 vote -- optimistic (native) or gated, checked or
/// not -- and both watermarks stand at v, which is what the vote log keeps
/// across a restart.
#[test]
fn no_vote_in_a_view_after_its_timeout() {
    let block = B256::repeat_byte(0xC1);
    let me = follower_of(&[1]);
    for rules in [VoteRules::TODAY, VoteRules::PROFILE1] {
        for h2 in [false, true] {
            let (mut e, sks, _, mut rx) = engine(me, h2, rules);
            e.on_timeout().expect("the timeout");
            let out = outputs(&mut rx);
            assert_eq!(own_timeouts(&out, 1), 1, "Timeout(1) sent");
            assert_eq!((e.last_voted_view(), e.last_commit_voted_view()), (1, 1), "E7a watermarks at the timed-out view");
            propose(&mut e, &sks, 1, block, QuorumCertificate::genesis()).expect("a valid proposal");
            e.remember_test_block(block, B256::repeat_byte(0x01), 1);
            e.process_event(ConsensusEvent::BlockImported(block)).expect("the check");
            e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
            let out = outputs(&mut rx);
            assert_eq!(votes_for(&out, block), 0, "no vote after Timeout(1) (rules {rules:?}, h2 {h2})");
            assert_eq!(commit_votes(&out), 0);
            assert!(e.standing_proposal_block().is_none(), "a timed-out view has no standing proposal");
        }
    }
}

/// AM42 item 1 (b) and item 3: on entry a proposal this node may still vote
/// for is evaluated first; its check outstanding, no Timeout goes out (it
/// would forbid the vote), the timer is at the base, and the check, when it
/// comes, releases the vote.
#[test]
fn announce_leaves_a_standing_proposal_to_its_vote() {
    let block = B256::repeat_byte(0xC2);
    let me = follower_of(&[1]);
    let (mut e, sks, _, mut rx) = engine(me, true, VoteRules::PROFILE1);
    propose(&mut e, &sks, 1, block, QuorumCertificate::genesis()).expect("the proposal");
    assert_eq!(votes_for(&outputs(&mut rx), block), 0, "waiting for the check");
    assert_eq!(e.standing_proposal_block(), Some(block));
    assert!(!e.announce_view().expect("the announcement"), "no Timeout");
    assert_eq!(own_timeouts(&outputs(&mut rx), 1), 0);
    assert!(e.pacemaker().remaining() <= BASE);
    e.remember_test_block(block, B256::repeat_byte(0x01), 1);
    e.process_event(ConsensusEvent::BlockImported(block)).expect("the check");
    assert_eq!(votes_for(&outputs(&mut rx), block), 1, "the standing proposal is voted for");
}

/// AM42 item 1 (c): with nothing to vote for, the node announces its view
/// with Timeout(v) at once; a view it already timed out is announced with
/// the same Timeout again and nothing new is signed.
#[test]
fn announce_sends_a_timeout_only_with_nothing_to_vote_for() {
    let me = follower_of(&[1]);
    let (mut e, _, _, mut rx) = engine(me, true, VoteRules::PROFILE1);
    assert!(e.announce_view().expect("the announcement"));
    assert_eq!(own_timeouts(&outputs(&mut rx), 1), 1, "Timeout(1) at once");
    assert_eq!(e.consecutive_timeouts(), 1);
    assert!(e.announce_view().expect("again"));
    assert_eq!(own_timeouts(&outputs(&mut rx), 1), 1, "the same Timeout again");
    assert_eq!(e.consecutive_timeouts(), 1, "not a second timeout of the view");
}

/// AM42 item 1, the answer: a Timeout for a view this node left is answered
/// once, to its sender, with this node's own last Timeout; the highest TC
/// (which the service attaches) is the one that moved this node.
#[test]
fn a_stale_timeout_is_answered_once_with_ours() {
    let (probe, ..) = engine(0, true, VoteRules::PROFILE1);
    let next = probe.view_after_tc(1);
    let me = (0..4).find(|i| *i != probe.leader_index_for_view(next)).expect("a member");
    let others: Vec<u32> = (0..4).filter(|i| *i != me).collect();
    let (mut e, sks, _, mut rx) = engine(me, true, VoteRules::PROFILE1);
    for sender in &others[..2] {
        e.process_event(timeout(&e, &sks, 1, *sender, QuorumCertificate::genesis())).expect("a timeout");
    }
    e.on_timeout().expect("ours");
    assert_eq!(e.current_view(), next, "the TC moved this node");
    assert_eq!(e.high_tc().map(|tc| tc.view), Some(1));
    e.on_timeout().expect("ours at the next view");
    let _ = outputs(&mut rx);

    let laggard = others[2];
    e.process_event(timeout(&e, &sks, 1, laggard, QuorumCertificate::genesis())).expect("the stale timeout");
    let out = outputs(&mut rx);
    let answers: Vec<u64> = out
        .iter()
        .filter_map(|o| match o {
            EngineOutput::SendToValidator(to, ConsensusMessage::Timeout(t)) if *to == laggard && t.sender == me => Some(t.view),
            _ => None,
        })
        .collect();
    assert_eq!(answers, vec![next], "answered with our Timeout for the view we are in");
    e.process_event(timeout(&e, &sks, 1, laggard, QuorumCertificate::genesis())).expect("again");
    assert!(
        !outputs(&mut rx).iter().any(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::Timeout(_)))),
        "once per sender and view"
    );
}

/// AM42 item 1, the rejoiner: one peer's Timeout, for its view or a later
/// one, neither moves it nor makes it time out; the TC a stale-Timeout answer
/// carries moves it to the view after.
#[test]
fn a_rejoiner_moves_on_the_answers_tc_not_on_one_timeout() {
    // A member of the fleet that formed TC(1).
    let (probe, ..) = engine(0, true, VoteRules::PROFILE1);
    let next = probe.view_after_tc(1);
    let fleet_member = (0..4).find(|i| *i != probe.leader_index_for_view(next)).expect("a member");
    let others: Vec<u32> = (0..4).filter(|i| *i != fleet_member).collect();
    let (mut fleet, sks, _, _rx) = engine(fleet_member, true, VoteRules::PROFILE1);
    for sender in &others[..2] {
        fleet.process_event(timeout(&fleet, &sks, 1, *sender, QuorumCertificate::genesis())).expect("a timeout");
    }
    fleet.on_timeout().expect("its own");
    let tc = fleet.high_tc().cloned().expect("TC(1)");

    // The rejoiner, still at view 1, announced.
    let me = others[2];
    let (mut e, sks, _, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.announce_view().expect("the announcement");
    let _ = outputs(&mut rx);
    for view in [1, next] {
        e.process_event(timeout(&e, &sks, view, fleet_member, QuorumCertificate::genesis())).expect("one peer's timeout");
        assert_eq!(e.current_view(), 1, "one Timeout (view {view}) does not move it");
        assert_eq!(own_timeouts(&outputs(&mut rx), next), 0, "nor make it time out (view {view})");
    }
    assert!(e.adopt_embedded_tc(&tc).expect("the answer's TC"), "the TC is verified");
    assert_eq!(e.current_view(), next, "the TC moves it");
}

/// TC(1) formed by a fleet member that is not `me`, and the members other
/// than `me` and that one.
fn tc_one_without(me: u32) -> (n42_h2_primitives::consensus::TimeoutCertificate, Vec<u32>) {
    let others: Vec<u32> = (0..4).filter(|i| *i != me).collect();
    let fleet_member = others[0];
    let (mut fleet, sks, _, _rx) = engine(fleet_member, true, VoteRules::PROFILE1);
    for sender in &others[1..] {
        fleet.process_event(timeout(&fleet, &sks, 1, *sender, QuorumCertificate::genesis())).expect("a timeout");
    }
    if fleet.current_view() == 1 {
        fleet.on_timeout().expect("its own");
    }
    (fleet.high_tc().cloned().expect("TC(1)"), others[1..].to_vec())
}

/// AM33 clarification (b): a member that entered view v by a TC and then
/// holds f+1 valid Timeout(v) times v out at once -- its own Timeout(v) goes
/// out on the (f+1)-th, not when its timer fires -- and counts it as a timer
/// timeout (c += 1) under E7a (both watermarks at v). With only f Timeouts
/// nothing is sent. An abstaining member (AM43) signs none at all.
#[test]
fn f_plus_one_timeouts_time_out_the_current_view_at_once() {
    for abstaining in [false, true] {
        let me = 0;
        let (tc, senders) = tc_one_without(me);
        let (mut e, sks, _, mut rx) = engine(me, true, VoteRules::PROFILE1);
        if abstaining {
            e.abstain_without_floor();
        }
        assert!(e.adopt_embedded_tc(&tc).expect("the TC"), "entered by the TC");
        let v = e.current_view();
        assert!(v > 1);
        let _ = outputs(&mut rx);
        assert_eq!(e.consecutive_timeouts(), 0);

        // f = 1: one Timeout(v) is not enough.
        e.process_event(timeout(&e, &sks, v, senders[0], QuorumCertificate::genesis())).expect("the first");
        assert_eq!(own_timeouts(&outputs(&mut rx), v), 0, "f Timeouts: nothing sent (abstaining {abstaining})");
        assert_eq!(e.consecutive_timeouts(), 0);
        assert!(e.pacemaker().remaining() > Duration::from_secs(1), "the timer has not fired");

        // f + 1: our Timeout(v) at once.
        e.process_event(timeout(&e, &sks, v, senders[1], QuorumCertificate::genesis())).expect("the second");
        let out = outputs(&mut rx);
        if abstaining {
            assert_eq!(own_timeouts(&out, v), 0, "it signs none");
            assert_eq!((e.consecutive_timeouts(), e.last_voted_view(), e.last_commit_voted_view()), (0, 0, 0));
            continue;
        }
        assert_eq!(own_timeouts(&out, v), 1, "f+1 Timeouts: ours at once (abstaining {abstaining})");
        assert_eq!(e.consecutive_timeouts(), 1, "counted as one timeout");
        assert!(e.last_voted_view() >= v && e.last_commit_voted_view() >= v, "E7a watermarks");
    }
}
