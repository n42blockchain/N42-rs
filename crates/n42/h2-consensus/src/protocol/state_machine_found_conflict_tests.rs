// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Two verified commits on different chains, at the engine: whatever message
//! brings the second one, the committed-head rule has it before the view
//! moves, and from there until the service halts this node the engine enters
//! no view, replays nothing and signs nothing.

use super::profile1_tests::{engine, follower_of, outputs, prepare_qc, proposal, propose, timeout, votes_for, Keys};
use super::v14_wire_tests::{commit_qc, tc};
use super::*;
use crate::protocol::committed_head::ChVerdict;
use crate::VoteRules;
use n42_h2_primitives::consensus::{Decide, NewView, QcDomain};

const fn b(byte: u8) -> B256 {
    B256::repeat_byte(byte)
}

/// The committed head, at height 1.
const C: B256 = b(0x11);
/// Another block at height 1.
const S: B256 = b(0x21);

struct Member {
    e: ConsensusEngine,
    sks: Keys,
    vs: ValidatorSet,
    rx: mpsc::Receiver<EngineOutput>,
}

/// A profile-1 member in view 5 whose committed head is [`C`], certified in
/// view 2, the header of [`S`] known.
fn member(me: u32) -> Member {
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.set_genesis_block(b(0x01));
    e.enable_committed_head_rule();
    e.note_header_link(C, 1, b(0x01)).expect("link");
    e.note_header_link(S, 1, b(0x01)).expect("link");
    let qc = commit_qc(&e, &sks, &vs, 2, C, B256::ZERO);
    e.note_verified_commit(C, qc).expect("C");
    e.advance_to_view(5).expect("view 5");
    outputs(&mut rx);
    Member { e, sks, vs, rx }
}

impl Member {
    fn commit(&self, view: u64, block: B256) -> QuorumCertificate {
        commit_qc(&self.e, &self.sks, &self.vs, view, block, B256::ZERO)
    }

    fn give(&mut self, message: ConsensusMessage) {
        let _ = self.e.process_event(ConsensusEvent::Message(message));
    }

    fn new_view(&self, view: u64, high_qc: QuorumCertificate) -> ConsensusMessage {
        let leader = self.e.leader_index_for_view(view);
        let message = self.e.signing_profile.new_view_message(view);
        let signature = self.e.signing_profile.sign(&self.sks[leader as usize], &message);
        ConsensusMessage::NewView(NewView { view, timeout_cert: tc(&self.e, &self.sks, view - 1, high_qc), leader, signature })
    }
}

fn decide(qc: QuorumCertificate) -> ConsensusMessage {
    ConsensusMessage::Decide(Decide { view: qc.view, block_hash: qc.block_hash, commit_qc: qc, validator_changes_hash: B256::ZERO })
}

/// Messages and votes the engine signed or passed on.
fn sent(out: &[EngineOutput]) -> usize {
    out.iter().filter(|o| matches!(o, EngineOutput::BroadcastMessage(_) | EngineOutput::SendToValidator(..))).count()
}

type Road = (&'static str, u64, fn(&mut Member, QuorumCertificate));

/// Every road a verified commit certificate comes by, and the view of it.
const ROADS: [Road; 13] = [
    ("the Decide of an earlier view", 4, |m, qc| m.give(decide(qc))),
    ("the Decide of this view", 5, |m, qc| m.give(decide(qc))),
    ("the Decide of a later view", 9, |m, qc| m.give(decide(qc))),
    ("a Timeout of this view", 4, |m, qc| {
        let event = timeout(&m.e, &m.sks, 5, 3, qc);
        let _ = m.e.process_event(event);
    }),
    ("a Timeout of a later view", 4, |m, qc| {
        let event = timeout(&m.e, &m.sks, 8, 3, qc);
        let _ = m.e.process_event(event);
    }),
    ("a later Timeout whose certificate is above the view", 7, |m, qc| {
        let event = timeout(&m.e, &m.sks, 8, 3, qc);
        let _ = m.e.process_event(event);
    }),
    ("the TC beside a message", 4, |m, qc| {
        let tc = tc(&m.e, &m.sks, 6, qc);
        let _ = m.e.adopt_embedded_tc(&tc);
    }),
    ("a NewView", 4, |m, qc| {
        let message = m.new_view(8, qc);
        m.give(message);
    }),
    ("a NewView whose certificate is above its TC", 7, |m, qc| {
        let message = m.new_view(8, qc);
        m.give(message);
    }),
    ("a proposal's justify", 4, |m, qc| {
        let message = proposal(&m.e, &m.sks, 5, b(0x33), qc);
        m.give(ConsensusMessage::Proposal(message));
    }),
    ("the justify of a later proposal", 7, |m, qc| {
        let message = proposal(&m.e, &m.sks, 8, b(0x33), qc);
        m.give(ConsensusMessage::Proposal(message));
    }),
    ("an answer", 8, |m, qc| {
        let _ = m.e.adopt_verified_qc_and_enter(&qc, Some(QcDomain::Commit(B256::ZERO)));
    }),
    ("a header", 4, |m, qc| {
        let wire = crate::wire_bridge::qc_to_wire(&qc).expect("wire");
        assert_eq!(m.e.verify_header_qc(&wire).expect("verifies"), Some(qc));
        m.e.offer_verified_commits();
    }),
];

#[test]
fn a_commit_on_another_chain_is_found_before_the_view_moves_whatever_brings_it() {
    for (road, view, give) in ROADS {
        // By height, by one view for two blocks, and without a conflict.
        for (case, block, found) in [("another block at C's height", S, true), ("C itself", C, false)] {
            let what = format!("{road}, {case}");
            let mut m = member(follower_of(&[5, 6, 8]));
            let qc = m.commit(view, block);
            let lock = m.e.locked_qc().clone();
            give(&mut m, qc.clone());
            assert_eq!(m.e.committed_head_conflict().is_some(), found, "{what}");
            if !found {
                continue;
            }
            assert_eq!(m.e.committed_head_conflict().map(|c| c.other_qc.clone()), Some(qc), "{what}");
            assert_eq!(m.e.current_view(), 5, "{what}: no view is entered");
            assert!(m.e.last_committed_qc().block_hash != S, "{what}: not committed");
            assert!(m.e.locked_qc() == &lock || view < 5, "{what}: the lock moves with an entry only");
            assert_eq!(sent(&outputs(&mut m.rx)), 0, "{what}");
        }
    }
}

/// The certificate comes as the `HighQC` of the TC that ends the view while
/// the next view's proposal is held: neither is the view entered nor the
/// proposal replayed. Its block is on C's chain, so that nothing else keeps
/// a control member from its vote.
#[test]
fn a_tcs_high_qc_goes_to_the_rule_before_the_view_and_the_buffered_proposal() {
    for by_timeouts in [false, true] {
        for block in [S, C] {
            let what = format!("by Timeouts {by_timeouts}, conflict {}", block == S);
            let mut m = member(follower_of(&[5, 6]));
            let high = m.commit(4, block);
            let next = b(0x12);
            m.e.note_header_link(next, 2, C).expect("link");
            m.e.remember_header_view(next, 6);
            m.e.header_known(next, C).expect("header");
            m.e.process_event(ConsensusEvent::BlockImported(next)).expect("import");
            let justify = m.commit(4, C);
            let held = proposal(&m.e, &m.sks, 6, next, justify);
            if by_timeouts {
                // The buffered proposal's own certificate moves no view.
                m.give(ConsensusMessage::Proposal(proposal(&m.e, &m.sks, 6, next, QuorumCertificate::genesis())));
                let me = m.e.my_index();
                for sender in (0..4).filter(|sender| *sender != me) {
                    let event = timeout(&m.e, &m.sks, 5, sender, high.clone());
                    let _ = m.e.process_event(event);
                }
            } else {
                m.give(ConsensusMessage::Proposal(held));
                assert_eq!(m.e.current_view(), 5, "{what}: held for view 6");
                let tc = tc(&m.e, &m.sks, 5, high);
                let _ = m.e.adopt_embedded_tc(&tc);
            }
            let conflict = block == S;
            assert_eq!(m.e.committed_head_conflict().is_some(), conflict, "{what}");
            assert_eq!(m.e.current_view(), if conflict { 5 } else { 6 }, "{what}");
            let signed = if conflict { 0 } else if by_timeouts { 5 } else { 6 };
            assert_eq!(m.e.last_voted_view(), signed, "{what}: its Timeout of view 5, the vote for the held proposal");
            if conflict {
                assert_eq!(sent(&outputs(&mut m.rx)), 0, "{what}");
            }
        }
    }
}

/// From the finding until the halt: no Timeout, vote, proposal, reservation,
/// announcement or view report, and nothing written for one. A member halted
/// for an invalid commit alone still reports its view.
#[test]
fn nothing_is_signed_between_the_finding_and_the_halt() {
    let leader = engine(0, true, VoteRules::PROFILE1).0.leader_index_for_view(5);
    for me in [leader, follower_of(&[5, 6])] {
        let mut m = member(me);
        let block = b(0x12);
        m.e.note_header_link(block, 2, C).expect("link");
        m.e.remember_header_view(block, 5);
        assert!(m.e.view_report(b(0x71)).is_some(), "control: it reports");
        let qc = m.commit(4, S);
        m.e.note_verified_commit(S, qc).expect("the second commit");
        assert!(m.e.committed_head_conflict().is_some());
        let before = (m.e.last_voted_view(), m.e.last_commit_voted_view(), m.e.view_report_signed());
        assert!(!m.e.may_propose_in(5));
        m.e.process_event(ConsensusEvent::BlockImported(block)).expect("import");
        m.e.process_event(ConsensusEvent::BlockReady(block, None)).expect("ready");
        let justify = m.commit(2, C);
        let message = proposal(&m.e, &m.sks, 5, block, justify);
        m.give(ConsensusMessage::Proposal(message));
        let qc = prepare_qc(&m.e, &m.sks, &m.vs, 5, block);
        m.give(ConsensusMessage::PrepareQC(n42_h2_primitives::consensus::PrepareQC { view: 5, block_hash: block, qc }));
        m.give(decide(m.commit(5, block)));
        for (view, sender) in [(3, 1), (3, 2), (5, 1), (5, 2), (5, 3), (9, 1), (9, 2), (9, 3)] {
            let event = timeout(&m.e, &m.sks, view, sender, QuorumCertificate::genesis());
            let _ = m.e.process_event(event);
        }
        m.e.on_timeout().expect("timer");
        assert!(!m.e.announce_view().expect("announcement"));
        assert!(m.e.view_report(b(0x72)).is_none(), "no view report");
        assert_eq!((m.e.last_voted_view(), m.e.last_commit_voted_view(), m.e.view_report_signed()), before, "nothing written");
        assert_eq!(m.e.current_view(), 5);
        assert_eq!(sent(&outputs(&mut m.rx)), 0, "nothing sent");
    }
}

/// Two certificates of one view for two blocks contradict each other without
/// either header, also a Prepare QC beside a commit, whichever comes first;
/// two commits of different views do not.
#[test]
fn two_certificates_of_one_view_need_no_header() {
    let (x, y) = (b(0x91), b(0x92));
    for (case, first_commit, second_view, second_commit, found) in [
        ("one view", true, 4, true, true),
        ("two views", true, 3, true, false),
        ("a Prepare QC after a commit", true, 4, false, true),
        ("a commit after a Prepare QC", false, 4, true, true),
        ("two Prepare QCs", false, 4, false, true),
        ("a Prepare QC of an earlier view", true, 3, false, false),
    ] {
        let mut m = member(follower_of(&[5]));
        let make = |m: &Member, commit, view, block| {
            if commit { m.commit(view, block) } else { prepare_qc(&m.e, &m.sks, &m.vs, view, block) }
        };
        let first = make(&m, first_commit, 4, x);
        assert!(m.e.adopt_qc(&first), "{case}");
        let second = make(&m, second_commit, second_view, y);
        let event = timeout(&m.e, &m.sks, 5, 3, second);
        let _ = m.e.process_event(event);
        let conflict = m.e.committed_head_conflict().map(|c| (c.head, c.other));
        assert_eq!(conflict, found.then_some(((x, None), (y, None))), "{case}");
    }
}

/// A lock of an earlier view than the commit's on another chain is ordinary,
/// at any place of the commit; one of the same or a later view is not.
#[test]
fn an_earlier_lock_on_another_chain_is_no_conflict() {
    for (view, found) in [(1, false), (2, true), (4, true)] {
        let mut m = member(follower_of(&[5]));
        let lock = prepare_qc(&m.e, &m.sks, &m.vs, view, S);
        m.e.adopt_qc(&lock);
        assert_eq!(m.e.locked_qc(), &lock);
        m.e.check_lock_against_committed_head();
        assert_eq!(m.e.committed_head_conflict().is_some(), found, "lock of view {view}");
    }
}

/// Another block at a commit's height on the execution layer's chain proves
/// nothing: votes wait until the headers from the committed head down show
/// the commit itself or another block in its place.
#[test]
fn a_row_of_the_execution_layer_only_ends_a_wait() {
    // C2 at height 4 above blocks at 3 and 2, on C or on S.
    let (two, three, four, five) = (b(0x42), b(0x43), b(0x44), b(0x45));
    for (base, rows, found) in [(C, false, false), (S, false, true), (C, true, false)] {
        let what = format!("on C {}, the layer says {rows}", base == C);
        let mut m = member(follower_of(&[5]));
        m.e.note_header_link(four, 4, three).expect("link");
        m.e.note_header_link(five, 5, four).expect("link");
        let qc = m.commit(4, four);
        m.e.note_verified_commit(four, qc).expect("commit");
        assert_eq!(m.e.committed_head_aside(), vec![(C, Some(1))], "{what}");
        assert_eq!(m.e.committed_head_verdict(five), ChVerdict::Allow, "{what}");
        m.e.settle_committed_head_aside(C, rows).expect("settled");
        assert!(m.e.committed_head_conflict().is_none(), "{what}: a row is no proof");
        assert_eq!(m.e.committed_head_verdict(five) == ChVerdict::Allow, rows, "{what}");
        assert_eq!(m.e.committed_head_apart(), !rows, "{what}");
        if rows {
            continue;
        }
        for (hash, height, parent) in [(three, 3, two), (two, 2, base)] {
            assert_eq!(m.e.committed_head_missing_links().0, vec![hash], "{what}: the way down is asked for");
            assert!(m.e.committed_head_conflict().is_none(), "{what}");
            m.e.note_header_link(hash, height, parent).expect("link");
        }
        assert_eq!(m.e.committed_head_conflict().is_some(), found, "{what}");
        assert_eq!(m.e.committed_head_verdict(five) == ChVerdict::Allow, !found, "{what}");
        assert!(m.e.committed_head_aside().is_empty(), "{what}");
    }
}

/// The chain of the lock's block, on [`C`].
const A2: B256 = b(0x12);
const A3: B256 = b(0x13);
const A4: B256 = b(0x14);
/// A commit of view 3 whose header is missing.
const X: B256 = b(0x61);

fn commit_votes(out: &[EngineOutput]) -> usize {
    out.iter().filter(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::CommitVote(_)))).count()
}

/// Round 1 on `A4` in view 5, on a certificate of view 4 for `A3`.
fn round1(m: &mut Member, justify: QuorumCertificate) -> usize {
    m.e.remember_header_view(A4, 5);
    m.e.remember_parent(A4, A3);
    propose(&mut m.e, &m.sks, 5, A4, justify).expect("the proposal");
    m.e.process_event(ConsensusEvent::BlockImported(A4)).expect("the import");
    m.e.process_event(ConsensusEvent::BlockDurable(A4)).expect("durable");
    votes_for(&outputs(&mut m.rx), A4)
}

fn round2(m: &mut Member) -> usize {
    let qc = prepare_qc(&m.e, &m.sks, &m.vs, 5, A4);
    m.give(ConsensusMessage::PrepareQC(n42_h2_primitives::consensus::PrepareQC { view: 5, block_hash: A4, qc }));
    commit_votes(&outputs(&mut m.rx))
}

/// Whether a member signs on the lock's chain while a commit of view `view`
/// on `block` has no header here, `links` of the chain known: Round 1 and
/// Round 2 together, Round 2 when the commit comes between, and a leader's
/// reservation.
fn signs(view: u64, block: B256, links: &[(B256, u64, B256)]) -> [usize; 4] {
    let linked = |me| {
        let mut m = member(me);
        for (hash, height, parent) in links {
            m.e.note_header_link(*hash, *height, *parent).expect("link");
        }
        m
    };
    let mut m = linked(follower_of(&[5]));
    let (justify, qc) = (prepare_qc(&m.e, &m.sks, &m.vs, 4, A3), m.commit(view, block));
    m.e.note_verified_commit(block, qc.clone()).expect("the commit");
    let first = round1(&mut m, justify.clone());
    let second = round2(&mut m);
    let mut late = linked(follower_of(&[5]));
    let whole = links.last().is_some_and(|(_, _, parent)| *parent == C);
    assert_eq!(round1(&mut late, justify.clone()), usize::from(whole), "control: no commit without a header");
    late.e.note_verified_commit(block, qc.clone()).expect("the commit");
    let third = round2(&mut late);
    let mut leader = linked(engine(0, true, VoteRules::PROFILE1).0.leader_index_for_view(5));
    assert!(leader.e.adopt_qc(&justify));
    leader.e.note_verified_commit(block, qc).expect("the commit");
    let reserved = leader.e.reserve_proposal().expect("a reservation");
    assert_eq!(leader.e.last_voted_view() == 5, reserved, "nothing is recorded without one");
    [first, second, third, usize::from(reserved)]
}

/// A commit without its header, later than the committed head and earlier
/// than the lock: on the lock's chain a member signs while that chain meets
/// the commit or a link is missing on the way down, and nothing once the chain
/// leads down to the committed head without it.
#[test]
fn the_locks_chain_has_to_meet_a_commit_whose_header_is_missing() {
    let whole = [(A4, 4, A3), (A3, 3, A2), (A2, 2, C)];
    assert_eq!(signs(3, X, &whole), [0; 4], "the chain leads down to C without it");
    assert_eq!(signs(3, A2, &whole[..2]), [1; 4], "it is on the chain");
    assert_eq!(signs(3, X, &whole[..2]), [1; 4], "a link is missing");
    assert_eq!(signs(4, A3, &whole[..1]), [1; 4], "the block that carries its certificate");
    assert_eq!(signs(1, X, &whole), [1; 4], "a commit below the committed head's view holds nothing");
}

/// The missing link of the lock's chain comes and leads to C without the
/// commit: from then on nothing is signed. The commit's header decides.
#[test]
fn the_header_of_an_unmet_commit_decides() {
    let mut m = member(follower_of(&[5]));
    for (hash, height, parent) in [(A4, 4, A3), (A3, 3, A2)] {
        m.e.note_header_link(hash, height, parent).expect("link");
    }
    let (justify, qc) = (prepare_qc(&m.e, &m.sks, &m.vs, 4, A3), m.commit(3, X));
    m.e.note_verified_commit(X, qc).expect("the commit");
    assert_eq!(round1(&mut m, justify), 1, "a link is missing");
    assert_eq!(m.e.commit_not_on_the_locks_chain(), None);
    m.e.note_header_link(A2, 2, C).expect("link");
    assert_eq!(m.e.commit_not_on_the_locks_chain(), Some((X, 3)));
    assert_eq!(round2(&mut m), 0);
    assert!(m.e.committed_head_conflict().is_none(), "no header, no proof");
    assert_eq!(m.e.committed_head_missing_link(), Some(X), "asked for");
    m.e.note_header_link(X, 2, C).expect("link");
    let conflict = m.e.committed_head_conflict().expect("the header shows it");
    assert_eq!((conflict.head.0, conflict.other.0), (X, A4), "the commit and the lock");
    assert_eq!(sent(&outputs(&mut m.rx)), 0);
}

/// A member that is only behind: a proposal above a commit whose header it
/// lacks waits, and the header that joins the two lets the held vote go in
/// the same call.
#[test]
fn a_late_header_lets_the_held_vote_go() {
    let mut m = member(follower_of(&[5]));
    m.e.note_header_link(A4, 4, A3).expect("link");
    let qc = m.commit(4, A2);
    m.e.note_verified_commit(A2, qc).expect("the commit");
    let justify = prepare_qc(&m.e, &m.sks, &m.vs, 3, A3);
    assert_eq!(round1(&mut m, justify), 0, "A3 is not known to stand on the commit");
    m.e.note_header_link(A3, 3, A2).expect("link");
    assert_eq!(votes_for(&outputs(&mut m.rx), A4), 1, "its header is still missing");
    m.e.note_header_link(A2, 2, C).expect("link");
    assert_eq!(m.e.committed_head(), crate::CommittedHead::Known { hash: A2, height: 2 });
    assert_eq!(round2(&mut m), 1);
    assert!(m.e.committed_head_conflict().is_none());
}

/// The lock is judged against the committed head whenever one of them moves,
/// also when a header that was missing decides it; a lock that does not
/// verify is not.
#[test]
fn a_moving_lock_is_judged_against_the_committed_head() {
    for (view, verifies, found) in [(4, true, true), (1, true, false), (4, false, false)] {
        for linked in [true, false] {
            let what = format!("view {view}, verifies {verifies}, its header here {linked}");
            let mut m = member(follower_of(&[5]));
            let block = if linked { S } else { X };
            let mut lock = prepare_qc(&m.e, &m.sks, &m.vs, view, block);
            if !verifies {
                lock.aggregate_signature = prepare_qc(&m.e, &m.sks, &m.vs, view, b(0x77)).aggregate_signature;
            }
            m.e.round_state.update_locked_qc(&lock);
            m.e.offer_verified_commits();
            assert_eq!(m.e.committed_head_conflict().is_some(), found && linked, "{what}");
            if !linked {
                m.e.note_header_link(X, 1, b(0x01)).expect("link");
                assert_eq!(m.e.committed_head_conflict().is_some(), found, "{what}: the header came");
            }
        }
    }
}

/// The way down from the committed head to the commit in question may be
/// longer than the links kept: it is followed as the headers come.
#[test]
fn a_way_down_longer_than_the_links_kept_decides() {
    let height = crate::protocol::committed_head::MAX_LINKS as u64 + 100;
    let at = |height: u64| B256::from(alloy_primitives::U256::from(height + 0x1000));
    for (base, found) in [(C, false), (S, true)] {
        let mut m = member(follower_of(&[5]));
        m.e.note_header_link(at(height), height, at(height - 1)).expect("link");
        let qc = m.commit(4, at(height));
        m.e.note_verified_commit(at(height), qc).expect("commit");
        m.e.settle_committed_head_aside(C, false).expect("settled");
        // Every header asked for comes, one that is no longer kept again.
        let number = |hash: B256| hash.0[24..].iter().fold(0u64, |n, byte| n << 8 | u64::from(*byte)) - 0x1000;
        for _ in 0..2 * height {
            let (waited_for, aside) = m.e.committed_head_missing_links();
            let Some(wanted) = waited_for.first().or_else(|| aside.first()).copied() else { break };
            assert!(m.e.committed_head_conflict().is_none());
            let (height, parent) = match wanted {
                C => (1, b(0x01)),
                hash if number(hash) == 2 => (2, base),
                hash => (number(hash), at(number(hash) - 1)),
            };
            m.e.note_header_link(wanted, height, parent).expect("link");
        }
        assert_eq!(m.e.committed_head_conflict().is_some(), found);
        assert!(!m.e.committed_head_apart(), "nothing is left to wait for");
    }
}
