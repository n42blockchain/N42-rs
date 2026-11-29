// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! E7a and AM42 (`docs/MIXED_PRODUCTION_STANDARD.md`): no vote in a view
//! after this node's Timeout for it; rejoin view sync -- the announcement on
//! entry (timer to base, a standing proposal first, a Timeout only when no
//! vote is cast), the re-broadcast at the base rate, the answer to a stale
//! Timeout, and a rejoiner joining a view the fleet is timing out.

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
            e.remember_parent(block, B256::repeat_byte(0x01));
            e.process_event(ConsensusEvent::BlockChecked(block)).expect("the check");
            e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
            let out = outputs(&mut rx);
            assert_eq!(votes_for(&out, block), 0, "no vote after Timeout(1) (rules {rules:?}, h2 {h2})");
            assert_eq!(commit_votes(&out), 0);
            assert!(e.standing_proposal_block().is_none(), "a timed-out view has no standing proposal");
        }
    }
}

/// AM42 item 2: in back-off a timed-out view still re-broadcasts its Timeout
/// once per base timeout, while a view not yet timed out keeps the back-off.
#[test]
fn a_timed_out_view_rebroadcasts_at_the_base_rate() {
    let me = follower_of(&[1]);
    let (mut e, _, _, mut rx) = engine(me, true, VoteRules::PROFILE1);
    for _ in 0..6 {
        e.round_state.timeout();
    }
    e.round_state.enter_voting();
    assert!(e.pacemaker().timeout_duration(7) > BASE, "seven timeouts back off past the base");
    e.on_timeout().expect("the timeout");
    assert_eq!(own_timeouts(&outputs(&mut rx), 1), 1);
    assert!(e.pacemaker().remaining() <= BASE, "re-broadcast within one base timeout: {:?}", e.pacemaker().remaining());
    e.on_timeout().expect("the repeat");
    assert_eq!(own_timeouts(&outputs(&mut rx), 1), 1, "the repeat re-broadcasts");
    assert!(e.pacemaker().remaining() <= BASE);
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
    e.remember_parent(block, B256::repeat_byte(0x01));
    e.process_event(ConsensusEvent::BlockChecked(block)).expect("the check");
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

/// AM42 item 1, the rejoiner: having announced itself at a stale view and
/// been moved up to the fleet's, a peer's Timeout for that view makes it time
/// the view out at once. A node that announced nothing waits for its timer.
#[test]
fn a_rejoiner_joins_a_view_the_fleet_is_timing_out() {
    let me = follower_of(&[1, 3]);
    let peer = (0..4).find(|i| *i != me).expect("a peer");
    for announced in [true, false] {
        let (mut e, sks, _, mut rx) = engine(me, true, VoteRules::PROFILE1);
        if announced {
            assert!(e.announce_view().expect("the announcement"));
        }
        e.advance_to_view(3).expect("moved to the fleet's view");
        let _ = outputs(&mut rx);
        e.process_event(timeout(&e, &sks, 3, peer, QuorumCertificate::genesis())).expect("the fleet's timeout");
        let out = outputs(&mut rx);
        assert_eq!(own_timeouts(&out, 3), usize::from(announced), "announced {announced}");
    }
}
