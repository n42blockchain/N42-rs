// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM38 (`docs/MIXED_PRODUCTION_STANDARD.md`): the lock (which is also the
//! highQC) is raised by every verified QC, a single Timeout's included, so a
//! lock no TC carried -- the hidden lock -- still reaches the next leader.

use super::profile1_tests::{engine, follower_of, outputs, prepare_qc, proposed_justify, timeout, votes_for};
use super::*;
use crate::VoteRules;
use n42_h2_primitives::consensus::PrepareQC;

fn proposal_out(out: &[EngineOutput]) -> Option<n42_h2_primitives::consensus::Proposal> {
    out.iter().find_map(|o| match o {
        EngineOutput::BroadcastMessage(ConsensusMessage::Proposal(p)) => Some(p.clone()),
        _ => None,
    })
}

/// AM38 D1, the hidden lock: member A alone holds view 1's PrepareQC; the TC
/// for view 1 is formed from the other three timeouts (genesis high QCs),
/// and A's timeout reaches the next leader only after it. The leader adopts
/// A's QC from that late timeout, justifies its proposal with it, and A --
/// whose lock refuses anything lower -- votes for the proposal.
#[test]
fn a_hidden_lock_reported_after_the_tc_justifies_the_next_proposal() {
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let next = probe.view_after_tc(1);
    let leader = probe.leader_index_for_view(next);
    let locked = (0..4u32)
        .find(|i| *i != leader && *i != probe.leader_index_for_view(1))
        .expect("a member that leads neither view");
    let others: Vec<u32> = (0..4).filter(|i| *i != locked).collect();
    let (x, y) = (B256::repeat_byte(0xE1), B256::repeat_byte(0xE2));

    // The next leader: the TC from the three members holding only genesis.
    let (mut l, sks, vs, mut lrx) = engine(leader, true, VoteRules::PROFILE1);
    let qc1 = prepare_qc(&l, &sks, &vs, 1, x);
    for sender in &others {
        l.process_event(timeout(&l, &sks, 1, *sender, QuorumCertificate::genesis())).expect("a timeout");
    }
    assert_eq!(l.current_view(), next, "the TC moved the leader on");
    assert_eq!(l.locked_qc().view, 0, "the TC carried genesis only");
    // A's timeout, late: for a view this node has already left.
    l.process_event(timeout(&l, &sks, 1, locked, qc1.clone())).expect("the late timeout");
    assert_eq!((l.locked_qc().view, l.locked_qc().block_hash), (1, x), "the late timeout's QC is adopted");
    // Not durable here: held in memory, never written (AM35 item 6).
    assert_eq!(l.persistable_lock().view, 0, "a lock on a block not durable here is not persisted");
    assert_eq!(l.proposal_parent(), x, "the leader builds on (and so fetches) the locked block");
    let _ = outputs(&mut lrx);
    l.process_event(ConsensusEvent::BlockReady(y, None)).expect("the block");
    let out = outputs(&mut lrx);
    assert_eq!(proposed_justify(&out), Some((1, x)), "justified by the hidden lock");
    let proposal = proposal_out(&out).expect("a proposal");

    // A: locked on view 1, moved on by the same TC.
    let (mut a, sks, vs, mut arx) = engine(locked, true, VoteRules::PROFILE1);
    let qc1 = prepare_qc(&a, &sks, &vs, 1, x);
    a.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: x, qc: qc1 })))
        .expect("the PrepareQC only A saw");
    for sender in &others {
        a.process_event(timeout(&a, &sks, 1, *sender, QuorumCertificate::genesis())).expect("a timeout");
    }
    assert_eq!(a.current_view(), next);
    assert_eq!(a.locked_qc().view, 1, "A keeps its lock");
    let _ = outputs(&mut arx);
    a.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal))).expect("A takes the proposal");
    a.remember_parent(y, x);
    a.process_event(ConsensusEvent::BlockChecked(y)).expect("the check");
    assert_eq!(votes_for(&outputs(&mut arx), y), 1, "A votes: the hidden lock is released");
}

/// The same adoption from a current-view timeout (before any TC) and from a
/// future-view one; and never downwards: a timeout carrying a QC below the
/// lock leaves it where it is, in the current view and in a past one.
#[test]
fn a_timeout_qc_raises_the_lock_and_never_lowers_it() {
    let me = follower_of(&[1]);
    let peer = (0..4u32).find(|i| *i != me).expect("a peer");
    let (x, z) = (B256::repeat_byte(0xE5), B256::repeat_byte(0xE7));

    // Current view, no TC: adopted.
    let (mut e, sks, vs, _rx) = engine(me, true, VoteRules::PROFILE1);
    let qc1 = prepare_qc(&e, &sks, &vs, 1, x);
    e.process_event(timeout(&e, &sks, 1, peer, qc1.clone())).expect("a timeout");
    assert_eq!(e.current_view(), 1, "one timeout moves no view");
    assert_eq!(e.locked_qc().view, 1);

    // A higher lock is kept against a lower timeout QC, current and past view.
    let (mut e, sks, vs, _rx) = engine(me, true, VoteRules::PROFILE1);
    let qc1 = prepare_qc(&e, &sks, &vs, 1, x);
    let qc3 = prepare_qc(&e, &sks, &vs, 3, z);
    e.advance_to_view(4).expect("view 4");
    e.process_event(timeout(&e, &sks, 4, peer, qc3)).expect("a timeout");
    assert_eq!((e.locked_qc().view, e.locked_qc().block_hash), (3, z));
    let other = (0..4u32).find(|i| *i != me && *i != peer).expect("another peer");
    e.process_event(timeout(&e, &sks, 4, other, qc1.clone())).expect("a lower timeout QC");
    assert_eq!(e.locked_qc().view, 3, "a lower timeout QC does not lower the lock");
    e.process_event(timeout(&e, &sks, 2, peer, qc1)).expect("a past, lower timeout QC");
    assert_eq!(e.locked_qc().view, 3, "nor does a past view's");

    // A QC that does not verify is not adopted (current view: refused; past view: ignored).
    let (mut e, sks, vs, _rx) = engine(me, true, VoteRules::PROFILE1);
    let mut forged = prepare_qc(&e, &sks, &vs, 1, x);
    forged.block_hash = z;
    e.advance_to_view(3).expect("view 3");
    assert!(e.process_event(timeout(&e, &sks, 3, peer, forged.clone())).is_err(), "current view: refused");
    let _ = e.process_event(timeout(&e, &sks, 2, peer, forged));
    assert_eq!(e.locked_qc().view, 0, "a forged QC is never adopted");
}
