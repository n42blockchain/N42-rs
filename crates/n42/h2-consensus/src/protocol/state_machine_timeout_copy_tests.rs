// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Copies of one Timeout with different high QCs: the sender is counted once
//! and the highest QC that verifies is the one used.

use super::profile1_tests::{engine, follower_of, outputs, prepare_qc, timeout};
use super::*;
use crate::VoteRules;

const OLD: B256 = B256::repeat_byte(0xA3);
const HIGH: B256 = B256::repeat_byte(0xA5);

/// How many senders a collector has counted.
fn collected(collector: Option<&TimeoutCollector>) -> usize {
    collector.map_or(0, TimeoutCollector::timeout_count)
}

/// The TC this node formed, read from its NewView.
fn new_view_tc(out: &[EngineOutput]) -> Option<(u64, u64)> {
    out.iter().find_map(|o| match o {
        EngineOutput::BroadcastMessage(ConsensusMessage::NewView(nv)) => {
            Some((nv.timeout_cert.view, nv.timeout_cert.high_qc.view))
        }
        _ => None,
    })
}

/// How many Timeouts of `sender` this node passed on to a validator.
fn relayed(out: &[EngineOutput], sender: u32) -> usize {
    out.iter()
        .filter(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::Timeout(t)) if t.sender == sender))
        .count()
}

/// The current view: the second copy raises the lock and the TC names its QC,
/// though every other member reports genesis; a lower copy changes nothing.
#[test]
fn a_second_copy_in_the_view_brings_its_higher_qc_into_the_lock_and_the_tc() {
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let leader = probe.leader_index_for_view(probe.view_after_tc(6));
    let (mut e, sks, vs, mut rx) = engine(leader, true, VoteRules::PROFILE1);
    e.advance_to_view(6).expect("view 6");
    let (old, high) = (prepare_qc(&e, &sks, &vs, 3, OLD), prepare_qc(&e, &sks, &vs, 5, HIGH));
    let peers: Vec<u32> = (0..4).filter(|i| *i != leader).collect();
    for (qc, lock) in [(&old, 3), (&high, 5), (&old, 5)] {
        e.process_event(timeout(&e, &sks, 6, peers[0], qc.clone())).expect("a true Timeout");
        assert_eq!(e.locked_qc().view, lock);
        assert_eq!(collected(e.timeout_collector.as_ref()), 1, "counted once");
        assert_eq!(e.current_view(), 6);
    }
    // The other two peers; this node's own Timeout follows the f+1st.
    drop(outputs(&mut rx));
    for sender in &peers[1..] {
        if e.current_view() == 6 {
            e.process_event(timeout(&e, &sks, 6, *sender, QuorumCertificate::genesis())).expect("a Timeout");
        }
    }
    assert_eq!(new_view_tc(&outputs(&mut rx)), Some((6, 5)), "the TC names the higher QC");
}

/// A later view: the QC takes the place in that view's collector and in the
/// buffered copy, so it is still there once the node has entered the view by
/// another road; and the copy is relayed once.
#[test]
fn a_second_copy_for_a_later_view_brings_its_higher_qc_to_that_view() {
    let me = follower_of(&[6, 8, 9]);
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.advance_to_view(6).expect("view 6");
    let (old, high) = (prepare_qc(&e, &sks, &vs, 3, OLD), prepare_qc(&e, &sks, &vs, 5, HIGH));
    let peer = (0..4u32).find(|i| *i != me && *i != e.leader_index_for_view(9)).expect("a peer");
    drop(outputs(&mut rx));
    for (qc, lock) in [(&old, 3), (&high, 5)] {
        e.process_event(timeout(&e, &sks, 8, peer, qc.clone())).expect("a true Timeout");
        assert_eq!(e.locked_qc().view, lock);
    }
    assert_eq!((e.current_view(), collected(e.future_timeout_collectors.get(&8))), (6, 1));
    assert_eq!(relayed(&outputs(&mut rx), peer), 1, "relayed once");
    let signature = match timeout(&e, &sks, 8, peer, old.clone()) {
        ConsensusEvent::Message(ConsensusMessage::Timeout(t)) => t.signature,
        other => panic!("not a Timeout: {other:?}"),
    };
    // 5 is held: a QC of view 5 is not higher, one of view 6 would be.
    let holds_five = |c: Option<&TimeoutCollector>| {
        c.is_some_and(|c| !c.has_lower_qc_than(peer, &signature, 5) && c.has_lower_qc_than(peer, &signature, 6))
    };
    assert!(holds_five(e.future_timeout_collectors.get(&8)), "the collector of view 8");
    e.advance_to_view(8).expect("view 8");
    assert!(holds_five(e.timeout_collector.as_ref()), "and the replay of the buffered copy");
}

/// A copy that is counted but no longer buffered goes the long way and is
/// buffered again; the collector takes its higher QC too.
#[test]
fn a_copy_buffered_again_brings_its_higher_qc_into_the_collector() {
    let me = follower_of(&[6, 8]);
    let (mut e, sks, vs, _rx) = engine(me, true, VoteRules::PROFILE1);
    e.advance_to_view(6).expect("view 6");
    let (old, high) = (prepare_qc(&e, &sks, &vs, 3, OLD), prepare_qc(&e, &sks, &vs, 5, HIGH));
    let peer = (0..4u32).find(|i| *i != me).expect("a peer");
    e.process_event(timeout(&e, &sks, 8, peer, old)).expect("a true Timeout");
    e.future_msg_buffer.clear();
    let second = timeout(&e, &sks, 8, peer, high);
    let ConsensusEvent::Message(ConsensusMessage::Timeout(t)) = &second else { panic!("not a Timeout") };
    let signature = t.signature.clone();
    e.process_event(second).expect("a true Timeout");
    let collector = e.future_timeout_collectors.get(&8).expect("the collector of view 8");
    assert!(!collector.has_lower_qc_than(peer, &signature, 5), "holds the QC of view 5");
    assert_eq!((collector.timeout_count(), e.future_msg_buffer.len()), (1, 1));
}

/// A higher QC that does not verify, and a true one beside a signature that is
/// not the sender's, take no place: neither in the lock nor in the collector.
#[test]
fn a_false_copy_takes_no_place() {
    let me = follower_of(&[6, 8]);
    for view in [6, 8] {
        let (mut e, sks, vs, _rx) = engine(me, true, VoteRules::PROFILE1);
        e.advance_to_view(6).expect("view 6");
        let (old, high) = (prepare_qc(&e, &sks, &vs, 3, OLD), prepare_qc(&e, &sks, &vs, 5, HIGH));
        let peer = (0..4u32).find(|i| *i != me).expect("a peer");
        let first = timeout(&e, &sks, view, peer, old);
        let ConsensusEvent::Message(ConsensusMessage::Timeout(t)) = &first else { panic!("not a Timeout") };
        let signature = t.signature.clone();
        e.process_event(first).expect("a true Timeout");

        let mut forged = high.clone();
        forged.block_hash = OLD;
        assert!(e.process_event(timeout(&e, &sks, view, peer, forged)).is_err(), "the QC does not verify");
        let ConsensusEvent::Message(ConsensusMessage::Timeout(mut other)) = timeout(&e, &sks, view, peer, high) else {
            panic!("not a Timeout")
        };
        other.signature = sks[peer as usize].sign(b"another message");
        e.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(other))).expect("dropped as a copy");

        assert_eq!(e.locked_qc().view, 3);
        let collector = if view == 6 { e.timeout_collector.as_ref() } else { e.future_timeout_collectors.get(&view) };
        let collector = collector.expect("the collector");
        assert!(collector.has_lower_qc_than(peer, &signature, 4), "still the QC of view 3");
        assert_eq!(collector.timeout_count(), 1);
    }
}

/// The high QC views of the buffered Timeouts, by view and sender.
fn buffered(e: &ConsensusEngine) -> Vec<(u64, u32, u64)> {
    let mut out: Vec<_> = e
        .future_msg_buffer
        .iter()
        .filter_map(|(view, m)| match m {
            ConsensusMessage::Timeout(t) => Some((*view, t.sender, t.high_qc.view)),
            _ => None,
        })
        .collect();
    out.sort_unstable();
    out
}

/// The current view's TC names the QC a copy brought though this node's own
/// Timeout, sent before, stands beside genesis: it comes from the collector.
#[test]
fn the_tc_names_the_qc_of_a_copy_that_came_after_the_own_timeout() {
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let leader = probe.leader_index_for_view(probe.view_after_tc(6));
    let (mut e, sks, vs, mut rx) = engine(leader, true, VoteRules::PROFILE1);
    e.advance_to_view(6).expect("view 6");
    e.on_timeout().expect("the own Timeout, beside genesis");
    let (old, high) = (prepare_qc(&e, &sks, &vs, 3, OLD), prepare_qc(&e, &sks, &vs, 5, HIGH));
    let peers: Vec<u32> = (0..4).filter(|i| *i != leader).collect();
    for qc in [old, high] {
        e.process_event(timeout(&e, &sks, 6, peers[0], qc)).expect("a true Timeout");
    }
    drop(outputs(&mut rx));
    e.process_event(timeout(&e, &sks, 6, peers[1], QuorumCertificate::genesis())).expect("the third Timeout");
    assert_eq!(new_view_tc(&outputs(&mut rx)), Some((6, 5)));
}

/// A copy's QC of the current view: beside a Timeout of this view it raises
/// the lock in place, beside one of a later view it ends the view (AM48 1.2).
#[test]
fn a_copys_qc_of_the_current_view_is_adopted_by_what_carries_it() {
    let me = follower_of(&[6, 7]);
    for (view, entered) in [(6, 6), (9, 7)] {
        let (mut e, sks, vs, _rx) = engine(me, true, VoteRules::PROFILE1);
        e.advance_to_view(6).expect("view 6");
        let (old, high) = (prepare_qc(&e, &sks, &vs, 3, OLD), prepare_qc(&e, &sks, &vs, 6, HIGH));
        let peer = (0..4u32).find(|i| *i != me).expect("a peer");
        for qc in [old, high] {
            e.process_event(timeout(&e, &sks, view, peer, qc)).expect("a true Timeout");
        }
        assert_eq!((e.current_view(), e.locked_qc().view), (entered, 6), "a Timeout of view {view}");
    }
}

/// Only the buffered copy of the same sender and view takes the QC, and no
/// copy is buffered beside it, whichever comes last.
#[test]
fn a_higher_qc_goes_to_the_same_senders_buffered_copy_alone() {
    let me = follower_of(&[6, 7]);
    let (mut e, sks, vs, _rx) = engine(me, true, VoteRules::PROFILE1);
    e.advance_to_view(6).expect("view 6");
    let (old, high) = (prepare_qc(&e, &sks, &vs, 3, OLD), prepare_qc(&e, &sks, &vs, 5, HIGH));
    let peer = (0..4u32).find(|i| *i != me).expect("a peer");
    // The same sender's Timeouts for two later views; one sender moves no view.
    for view in [8, 9] {
        e.process_event(timeout(&e, &sks, view, peer, old.clone())).expect("a true Timeout");
    }
    let other = (0..4u32).find(|i| *i != me && *i != peer).expect("another peer");
    let ConsensusEvent::Message(theirs) = timeout(&e, &sks, 8, other, old.clone()) else { panic!("not a message") };
    e.future_msg_buffer.push((8, theirs));
    for qc in [&high, &old] {
        e.process_event(timeout(&e, &sks, 8, peer, qc.clone())).expect("a true Timeout");
        let mut want = vec![(8, peer, 5), (8, other, 3), (9, peer, 3)];
        want.sort_unstable();
        assert_eq!(buffered(&e), want);
    }
}

/// A lower copy that comes the long way, no longer buffered, does not take
/// the higher QC out of the collector.
#[test]
fn a_lower_copy_buffered_again_leaves_the_collector_its_qc() {
    let me = follower_of(&[6, 8]);
    let (mut e, sks, vs, _rx) = engine(me, true, VoteRules::PROFILE1);
    e.advance_to_view(6).expect("view 6");
    let (old, high) = (prepare_qc(&e, &sks, &vs, 3, OLD), prepare_qc(&e, &sks, &vs, 5, HIGH));
    let peer = (0..4u32).find(|i| *i != me).expect("a peer");
    e.process_event(timeout(&e, &sks, 8, peer, high)).expect("a true Timeout");
    e.future_msg_buffer.clear();
    let second = timeout(&e, &sks, 8, peer, old);
    let ConsensusEvent::Message(ConsensusMessage::Timeout(t)) = &second else { panic!("not a Timeout") };
    let signature = t.signature.clone();
    e.process_event(second).expect("a true Timeout");
    let collector = e.future_timeout_collectors.get(&8).expect("the collector of view 8");
    assert!(!collector.has_lower_qc_than(peer, &signature, 5), "still the QC of view 5");
}
