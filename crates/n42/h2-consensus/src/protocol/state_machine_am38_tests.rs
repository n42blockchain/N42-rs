// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM38 (`docs/MIXED_PRODUCTION_STANDARD.md`): the lock (which is also the
//! highQC) is raised by every verified QC, a single Timeout's included, so a
//! lock no TC carried -- the hidden lock -- still reaches the next leader.

use super::profile1_tests::{engine, follower_of, outputs, prepare_qc, propose, proposed_justify, timeout, votes_for};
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
    a.remember_test_block(y, x, next);
    a.process_event(ConsensusEvent::BlockImported(y)).expect("the check");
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

/// AM38 item 6 as amended: a proposal is voted for only when its block's
/// header view `h` satisfies `justify.view < h <= proposal.view`. Equal
/// views pass; an identical block re-proposed in a later view (its header,
/// and so its hash, unchanged) passes; a header claiming a future view, or
/// built no later than its justify QC, is refused -- on arrival when the
/// header is known, at the vote when it is learned after the proposal.
#[test]
fn the_header_view_lies_between_the_justify_and_the_proposal() {
    let me = follower_of(&[2, 4, 6]);
    let (x, y) = (B256::repeat_byte(0xF1), B256::repeat_byte(0xF2));
    let run = |proposal_view: u64, header_view: u64, header_first: bool| {
        let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
        let qc1 = prepare_qc(&e, &sks, &vs, 1, x);
        e.advance_to_view(proposal_view).expect("the view");
        if header_first {
            e.remember_header_view(y, header_view);
        }
        let taken = propose(&mut e, &sks, proposal_view, y, qc1);
        if !header_first {
            e.remember_header_view(y, header_view);
        }
        e.remember_parent(y, x);
        let _ = e.process_event(ConsensusEvent::BlockImported(y));
        (taken, votes_for(&outputs(&mut rx), y))
    };

    let (taken, votes) = run(2, 2, true);
    assert!(taken.is_ok() && votes == 1, "header view == proposal view: {taken:?}, {votes}");
    // The block of view 2 re-proposed unchanged in view 6, by the same
    // leader (tenure 1, four validators: views 2 and 6 share a leader).
    let (taken, votes) = run(6, 2, true);
    assert!(taken.is_ok() && votes == 1, "an identical re-proposal in a later view: {taken:?}, {votes}");
    // A future header view.
    let (taken, votes) = run(2, 3, true);
    assert!(
        matches!(taken, Err(ConsensusError::HeaderViewOutOfRange { view: 2, header_view: 3, justify_view: 1 })) && votes == 0,
        "a future header view: {taken:?}"
    );
    // A header no later than its justify QC's view.
    let (taken, votes) = run(4, 1, true);
    assert!(
        matches!(taken, Err(ConsensusError::HeaderViewOutOfRange { header_view: 1, .. })) && votes == 0,
        "header view == justify view: {taken:?}"
    );
    // Learned after the proposal: the vote is withheld.
    let (taken, votes) = run(2, 3, false);
    assert!(taken.is_ok() && votes == 0, "a future header view learned late: {taken:?}, {votes}");
    let (taken, votes) = run(6, 2, false);
    assert!(taken.is_ok() && votes == 1, "a re-proposal learned late: {taken:?}, {votes}");
}

/// AM38 item 6, proposer binding (`not_proposer_block`): the leader of the
/// proposal's view proposes only a block it built, i.e. one whose header view
/// it led. Tenure 4: views 4-7 are one leader's, views 0-3 another's. Its own
/// block of view 5 re-proposed in view 6 is voted for; a block whose header
/// view (3) belongs to the previous leader is refused on arrival, and its vote
/// withheld when the header is learned after the proposal.
#[test]
fn a_proposal_carrying_another_leaders_block_is_refused() {
    let (x, y) = (B256::repeat_byte(0xF5), B256::repeat_byte(0xF6));
    let run = |header_view: u64, header_first: bool| {
        // Leaders at tenure 4 are `(view / 4) % 4`.
        let leaders = [0u32, 1];
        let me = (0..4u32).find(|i| !leaders.contains(i)).expect("a follower");
        let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
        e.set_leader_tenure(4);
        assert_eq!(e.leader_index_for_view(5), e.leader_index_for_view(6));
        assert_ne!(e.leader_index_for_view(3), e.leader_index_for_view(6));
        let qc1 = prepare_qc(&e, &sks, &vs, 1, x);
        e.advance_to_view(6).expect("the view");
        if header_first {
            e.remember_header_view(y, header_view);
        }
        let taken = propose(&mut e, &sks, 6, y, qc1);
        if !header_first {
            e.remember_header_view(y, header_view);
        }
        e.remember_parent(y, x);
        let _ = e.process_event(ConsensusEvent::BlockImported(y));
        (taken, votes_for(&outputs(&mut rx), y))
    };

    let (taken, votes) = run(5, true);
    assert!(taken.is_ok() && votes == 1, "the leader's own block from an earlier view of its tenure: {taken:?}, {votes}");
    let (taken, votes) = run(3, true);
    assert!(
        matches!(taken, Err(ConsensusError::NotProposerBlock { view: 6, header_view: 3, .. })) && votes == 0,
        "another leader's block: {taken:?}, {votes}"
    );
    let refused = run(3, true).0.expect_err("refused");
    assert!(refused.to_string().contains("not_proposer_block"), "{refused}");
    let (taken, votes) = run(3, false);
    assert!(taken.is_ok() && votes == 0, "another leader's block learned late: {taken:?}, {votes}");
}

/// The leader's own block: one whose header view is outside (lock view,
/// view] is reported and not proposed; the view it was built for is.
#[test]
fn the_leader_does_not_propose_its_block_with_a_header_view_out_of_range() {
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let leader = probe.leader_index_for_view(2);
    let (y, z) = (B256::repeat_byte(0xF3), B256::repeat_byte(0xF4));
    let (mut e, _, _, mut rx) = engine(leader, true, VoteRules::PROFILE1);
    e.advance_to_view(2).expect("view 2");
    e.remember_header_view(y, 3);
    let refused = e.process_event(ConsensusEvent::BlockReady(y, None));
    assert!(matches!(refused, Err(ConsensusError::HeaderViewOutOfRange { view: 2, header_view: 3, .. })), "{refused:?}");
    assert_eq!(proposed_justify(&outputs(&mut rx)), None, "not proposed");
    e.remember_header_view(z, 2);
    e.process_event(ConsensusEvent::BlockReady(z, None)).expect("the block");
    assert!(proposed_justify(&outputs(&mut rx)).is_some(), "proposed");
}

/// AM38 item 6 as clarified (2026-11-29): the leader checks the header range
/// against the justify it actually sends, read when the proposal is built.
/// The leader of the view after view 1's TC holds only the genesis lock and
/// chooses to re-propose x, view 1's block (header view 1): in range then,
/// `0 < 1 <= next`. Before the proposal is built, a late Timeout's high QC
/// for x (view 1) is adopted (item 1), which moves the lock without a view
/// change. x's header no longer lies above the justify; the leader must not
/// send it. It proposes a fresh block on x instead, and a member locked on
/// view 1 votes for that.
#[test]
fn the_leader_checks_the_header_range_against_the_justify_it_sends() {
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let next = probe.view_after_tc(1);
    let leader = probe.leader_index_for_view(next);
    let locked = (0..4u32)
        .find(|i| *i != leader && *i != probe.leader_index_for_view(1))
        .expect("a member that leads neither view");
    let others: Vec<u32> = (0..4).filter(|i| *i != locked).collect();
    let (x, y) = (B256::repeat_byte(0xF5), B256::repeat_byte(0xF6));

    let (mut l, sks, vs, mut lrx) = engine(leader, true, VoteRules::PROFILE1);
    let qc1 = prepare_qc(&l, &sks, &vs, 1, x);
    for sender in &others {
        l.process_event(timeout(&l, &sks, 1, *sender, QuorumCertificate::genesis())).expect("a timeout");
    }
    assert_eq!((l.current_view(), l.locked_qc().view), (next, 0));
    // The re-propose decision: x's header view against the lock of that moment.
    l.remember_header_view(x, 1);
    assert_eq!(l.header_view_out_of_range(&x, l.locked_qc().view, next), None, "in range when chosen");

    // A late timeout raises the lock in the same view, before the build.
    l.process_event(timeout(&l, &sks, 1, locked, qc1.clone())).expect("the late timeout");
    assert_eq!((l.current_view(), l.locked_qc().view, l.locked_qc().block_hash), (next, 1, x));
    let _ = outputs(&mut lrx);

    // The re-proposal, built now: refused, never sent.
    let refused = l.process_event(ConsensusEvent::BlockReady(x, None));
    assert!(
        matches!(refused, Err(ConsensusError::HeaderViewOutOfRange { header_view: 1, justify_view: 1, .. })),
        "the stale re-proposal is not proposed: {refused:?}"
    );
    let out = outputs(&mut lrx);
    assert!(proposal_out(&out).is_none(), "no proposal sent for the violating block");
    // Below `next`: the leader's own Timeout(1) (AM33(b), sent on the f+1
    // timeouts) raised the watermark to 1, never to the view proposed in.
    assert!(l.last_voted_view() < next, "the refused block used no vote in the view");

    // The fresh block on the justify's block, header view = the view.
    assert_eq!(l.proposal_parent(), x, "the fresh block is built on the justify's block");
    l.remember_header_view(y, next);
    l.process_event(ConsensusEvent::BlockReady(y, None)).expect("the fresh block");
    let proposal = proposal_out(&outputs(&mut lrx)).expect("a proposal");
    assert_eq!((proposal.view, proposal.block_hash), (next, y));
    assert!(
        proposal.justify_qc.view < next && next <= proposal.view,
        "justify.view < header.view <= view on what was sent"
    );
    assert_eq!((proposal.justify_qc.view, proposal.justify_qc.block_hash), (1, x));

    // An honest member locked on view 1 votes for what was sent.
    let (mut a, sks, vs, mut arx) = engine(locked, true, VoteRules::PROFILE1);
    let qc1 = prepare_qc(&a, &sks, &vs, 1, x);
    a.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: x, qc: qc1 })))
        .expect("the PrepareQC only A saw");
    for sender in &others {
        a.process_event(timeout(&a, &sks, 1, *sender, QuorumCertificate::genesis())).expect("a timeout");
    }
    assert_eq!((a.current_view(), a.locked_qc().view), (next, 1));
    let _ = outputs(&mut arx);
    a.remember_header_view(y, next);
    a.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal))).expect("A takes the proposal");
    a.remember_parent(y, x);
    a.process_event(ConsensusEvent::BlockImported(y)).expect("the check");
    assert_eq!(votes_for(&outputs(&mut arx), y), 1, "A votes for the fresh proposal");
}

/// AM38 item 6 fails closed on profile 1, as in gov5
/// (`profile1HeaderViewInRange`) and n42-26 (`check_vote_view`): a block
/// whose parent is known but whose header view is not gets no Round-1 vote.
/// The proposal itself is taken (the header may still come); once the header
/// view is known, in range, the block's next import event casts the vote.
/// Out of range, it stays withheld. Off profile 1 an unknown header view
/// still passes, as before.
#[test]
fn an_unknown_header_view_withholds_the_profile1_vote() {
    let me = follower_of(&[2]);
    let (x, y) = (B256::repeat_byte(0xF7), B256::repeat_byte(0xF8));
    let run = |rules: VoteRules, learned: Option<u64>| {
        let (mut e, sks, vs, mut rx) = engine(me, true, rules);
        let qc1 = prepare_qc(&e, &sks, &vs, 1, x);
        e.advance_to_view(2).expect("view 2");
        propose(&mut e, &sks, 2, y, qc1).expect("the proposal is taken without its header view");
        e.remember_parent(y, x);
        e.process_event(ConsensusEvent::BlockImported(y)).expect("the import");
        let before = votes_for(&outputs(&mut rx), y);
        if let Some(header_view) = learned {
            e.remember_header_view(y, header_view);
        }
        // The service re-drives the import of a block it already holds.
        e.process_event(ConsensusEvent::BlockImported(y)).expect("the import again");
        (before, votes_for(&outputs(&mut rx), y), e.standing_proposal_block())
    };

    let (before, after, standing) = run(VoteRules::PROFILE1, None);
    assert_eq!((before, after), (0, 0), "profile 1: no vote without the header view");
    assert_eq!(standing, Some(y), "the proposal still stands, waiting for the header");
    let (before, after, _) = run(VoteRules::PROFILE1, Some(2));
    assert_eq!((before, after), (0, 1), "profile 1: the vote once the header view is known and in range");
    let (before, after, _) = run(VoteRules::PROFILE1, Some(3));
    assert_eq!((before, after), (0, 0), "profile 1: a header view learned out of range keeps it withheld");
    let (before, _, _) = run(VoteRules::TODAY, None);
    assert_eq!(before, 1, "off profile 1 an unknown header view passes, as before");
}
