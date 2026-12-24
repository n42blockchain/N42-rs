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
use crate::{ValidatorInfo, VoteRules};
use alloy_primitives::Address;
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
        assert!(matches!(m.e.committed_head_verdict(five), ChVerdict::Wait(_)), "{what}: not shown on C");
        m.e.settle_committed_head_aside(C, rows).expect("settled");
        if rows {
            m.e.join_passed_commit(four, C).expect("the rows");
        }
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
/// than the lock: on the lock's chain a member signs where that chain meets
/// the commit and the committed head below it, and nothing while a link is
/// missing on the way down or once the chain leads down without the commit.
#[test]
fn the_locks_chain_has_to_meet_a_commit_whose_header_is_missing() {
    let whole = [(A4, 4, A3), (A3, 3, A2), (A2, 2, C)];
    assert_eq!(signs(3, X, &whole), [0; 4], "the chain leads down to C without it");
    assert_eq!(signs(3, A2, &whole), [1; 4], "it is on the chain");
    assert_eq!(signs(3, A2, &whole[..2]), [0; 4], "and nothing shows it on C");
    assert_eq!(signs(3, X, &whole[..2]), [0; 4], "a link is missing");
    assert_eq!(signs(4, A3, &whole), [1; 4], "the block that carries its certificate");
    assert_eq!(signs(4, A3, &whole[..1]), [0; 4], "nothing shows that one on C");
    assert_eq!(signs(1, X, &whole), [0; 4], "certified before the committed head, which stands on genesis without it");
}

/// A link of the lock's chain is missing: nothing is signed on it, and both
/// ways down are asked for. The link comes and leads to C without the commit:
/// the lock, certified later, and the commit are the conflict.
#[test]
fn the_first_way_down_that_is_whole_decides_on_an_unmet_commit() {
    let mut m = member(follower_of(&[5]));
    for (hash, height, parent) in [(A4, 4, A3), (A3, 3, A2)] {
        m.e.note_header_link(hash, height, parent).expect("link");
    }
    let (justify, qc) = (prepare_qc(&m.e, &m.sks, &m.vs, 4, A3), m.commit(3, X));
    m.e.note_verified_commit(X, qc).expect("the commit");
    assert_eq!(round1(&mut m, justify), 0, "a link is missing");
    assert_eq!(m.e.commit_not_on_the_locks_chain(), Some((X, 3)));
    let (wanted, _) = m.e.committed_head_missing_links();
    assert!(wanted.contains(&X) && wanted.contains(&A2), "{wanted:?}");
    assert_eq!(round2(&mut m), 0);
    assert!(m.e.committed_head_conflict().is_none(), "nothing is shown yet");
    m.e.note_header_link(A2, 2, C).expect("link");
    let conflict = m.e.committed_head_conflict().expect("the lock's headers show it");
    assert_eq!((conflict.head.0, conflict.other.0), (A3, X), "the lock and the commit");
    assert_eq!(sent(&outputs(&mut m.rx)), 0);
}

/// A member that is only behind: a proposal above a commit whose header it
/// lacks waits, and the header that joins the two to the committed head lets
/// the held vote go in the same call.
#[test]
fn a_late_header_lets_the_held_vote_go() {
    let mut m = member(follower_of(&[5]));
    m.e.note_header_link(A4, 4, A3).expect("link");
    let qc = m.commit(4, A2);
    m.e.note_verified_commit(A2, qc).expect("the commit");
    let justify = prepare_qc(&m.e, &m.sks, &m.vs, 3, A3);
    assert_eq!(round1(&mut m, justify), 0, "A3 is not known to stand on the commit");
    m.e.note_header_link(A3, 3, A2).expect("link");
    assert_eq!(votes_for(&outputs(&mut m.rx), A4), 0, "its header is still missing");
    m.e.note_header_link(A2, 2, C).expect("link");
    assert_eq!(votes_for(&outputs(&mut m.rx), A4), 1);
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
            if found && m.e.committed_head_conflict().is_some() {
                break;
            }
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

/// A member that started without a commit, its lock (view 4) on [`A4`], and
/// got the commit of view 2 on [`C`] joined to it by the execution layer's
/// chain, no header between the two here.
fn joined_by_rows(me: u32, verifies: bool) -> Member {
    let (mut e, sks, vs, rx) = engine(me, true, VoteRules::PROFILE1);
    e.set_genesis_block(b(0x01));
    e.enable_committed_head_rule();
    let mut lock = prepare_qc(&e, &sks, &vs, 4, A4);
    if !verifies {
        lock.aggregate_signature = prepare_qc(&e, &sks, &vs, 4, b(0x77)).aggregate_signature;
    }
    e.round_state.update_locked_qc(&lock);
    assert_eq!(e.await_first_commit().is_ok(), verifies);
    e.note_header_link(C, 1, b(0x01)).expect("link");
    e.note_header_link(A4, 4, A3).expect("link");
    let qc = commit_qc(&e, &sks, &vs, 2, C, B256::ZERO);
    e.note_verified_commit(C, qc).expect("the commit");
    assert_eq!(e.committed_head(), crate::CommittedHead::Unavailable, "links decide nothing");
    e.admit_first_commit(C).expect("the rows");
    assert_eq!(e.committed_head(), crate::CommittedHead::Known { hash: C, height: 1 });
    e.advance_to_view(5).expect("view 5");
    let mut m = Member { e, sks, vs, rx };
    outputs(&mut m.rx);
    m
}

/// The proposal of a child of `parent` in `view`, on a certificate of the view
/// before; the Round-1 votes for it. Then its own certificate; the commit
/// votes.
fn extend(m: &mut Member, view: u64, height: u64, parent: B256) -> (B256, [usize; 2]) {
    let block = B256::from(alloy_primitives::U256::from(view));
    if m.e.current_view() < view {
        m.e.advance_to_view(view).expect("the view");
    }
    outputs(&mut m.rx);
    m.e.note_header_link(block, height, parent).expect("link");
    m.e.remember_header_view(block, view);
    m.e.remember_parent(block, parent);
    let justify = prepare_qc(&m.e, &m.sks, &m.vs, view - 1, parent);
    propose(&mut m.e, &m.sks, view, block, justify).expect("the proposal");
    m.e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
    m.e.process_event(ConsensusEvent::BlockDurable(block)).expect("durable");
    let first = votes_for(&outputs(&mut m.rx), block);
    let qc = prepare_qc(&m.e, &m.sks, &m.vs, view, block);
    m.give(ConsensusMessage::PrepareQC(n42_h2_primitives::consensus::PrepareQC { view, block_hash: block, qc }));
    (block, [first, commit_votes(&outputs(&mut m.rx))])
}

/// The first commit after a start, joined to the lock by the execution
/// layer's chain: the member signs in every later view, and the one header
/// below the lock stays asked for as one nothing waits for, while the lock and
/// the commits move on. Links to the same commit end it, links to another
/// block in its place are the conflict, whatever moved meanwhile.
#[test]
fn a_first_commit_joined_by_rows_stays_compared_by_links() {
    for commits in [false, true] {
        for (base, found) in [(C, false), (S, true)] {
            let what = format!("later commits {commits}, conflict {found}");
            let mut m = joined_by_rows(1, true);
            let (mut parent, mut signed) = (A4, 0);
            for view in 5..45u64 {
                if m.e.leader_index_for_view(view) == m.e.my_index() {
                    // Its own proposal is another test's.
                    let block = B256::from(alloy_primitives::U256::from(view));
                    m.e.note_header_link(block, view, parent).expect("link");
                    parent = block;
                    continue;
                }
                let (block, votes) = extend(&mut m, view, view, parent);
                assert_eq!(votes, [1, 1], "{what}: view {view}");
                (parent, signed) = (block, signed + 1);
                assert_eq!(m.e.committed_head_missing_links(), (vec![], vec![A3]), "{what}: view {view}");
                assert_eq!(m.e.committed_head.open_ways(), 1, "{what}: a lock that stands on the first adds none");
                if commits && view % 10 == 0 {
                    let qc = m.commit(view, block);
                    m.e.note_verified_commit(block, qc).expect("a later commit");
                    // The layer's rows settle the older ones, as they do.
                    for (aside, _) in m.e.committed_head_aside() {
                        m.e.settle_committed_head_aside(aside, true).expect("settled");
                    }
                }
            }
            assert!(signed > 25, "{what}");
            assert!(m.e.committed_head_conflict().is_none(), "{what}");
            m.e.note_wanted_header(A3, 3, A2).expect("link");
            assert_eq!(m.e.committed_head_missing_links().1, vec![A2], "{what}: the next one");
            m.e.note_wanted_header(A2, 2, base).expect("link");
            if found && m.e.committed_head_conflict().is_none() {
                assert_eq!(m.e.committed_head_missing_links().1, vec![S], "{what}");
                m.e.note_wanted_header(S, 1, b(0x01)).expect("link");
            }
            let conflict = m.e.committed_head_conflict().map(|c| (c.head, c.other.0));
            if found {
                let (head, other) = conflict.expect("the headers show it");
                // The lowest certified block on the way, or the commit placed there.
                assert!([head.0, other].contains(&C) && [head.0, other].contains(&A4), "{what}: {head:?} {other}");
                assert_eq!(extend(&mut m, 62, 45, parent).1, [0, 0], "{what}: nothing is signed");
            } else {
                assert_eq!(conflict, None, "{what}");
                assert_eq!(m.e.committed_head.open_ways(), 0, "{what}: off the list");
                assert_eq!(m.e.committed_head_missing_links(), (vec![], vec![]), "{what}: no more asking");
                assert_eq!(extend(&mut m, 62, 45, parent).1, [1, 1], "{what}");
            }
        }
    }
}

/// A leader builds on the joined lock, before and after the headers came.
#[test]
fn a_leader_builds_on_a_lock_joined_by_rows() {
    let leader = engine(0, true, VoteRules::PROFILE1).0.leader_index_for_view(5);
    let mut m = joined_by_rows(leader, true);
    assert_eq!(m.e.committed_head_child_verdict(A4), ChVerdict::Allow);
    assert!(m.e.reserve_proposal().expect("a reservation"));
    assert!(matches!(m.e.committed_head_verdict(S), ChVerdict::Wait(_) | ChVerdict::Refuse(_)));
    for (hash, height, parent) in [(A3, 3, A2), (A2, 2, C)] {
        m.e.note_wanted_header(hash, height, parent).expect("link");
        assert_eq!(m.e.committed_head_child_verdict(A4), ChVerdict::Allow);
    }
    // A header-less commit the whole chain does not hold still counts.
    let qc = m.commit(3, X);
    m.e.note_verified_commit(X, qc).expect("the commit");
    assert!(matches!(m.e.committed_head_child_verdict(A4), ChVerdict::Wait(_)));
}

/// A later lock whose header is missing has a way of its own; the one that
/// leads to another block is the conflict, also when the first led to the
/// commit and both the lock and the commits have moved on.
#[test]
fn a_later_lock_is_compared_with_the_first_commit_too() {
    let (y, z) = (b(0x71), b(0x72));
    let mut m = joined_by_rows(follower_of(&[5]), true);
    for (view, block) in [(6, y), (7, z)] {
        let lock = prepare_qc(&m.e, &m.sks, &m.vs, view, block);
        m.e.adopt_verified_qc_and_enter(&lock, Some(QcDomain::Vote)).expect("the lock");
        m.e.offer_verified_commits();
    }
    assert_eq!(m.e.committed_head.open_ways(), 3);
    for (hash, height, parent) in [(z, 5, A4), (A3, 3, A2), (A2, 2, C)] {
        m.e.note_wanted_header(hash, height, parent).expect("link");
    }
    assert_eq!(m.e.committed_head.open_ways(), 1, "the lock in between");
    let qc = m.commit(8, z);
    m.e.note_verified_commit(z, qc).expect("a later commit");
    assert!(m.e.committed_head_conflict().is_none());
    assert!(m.e.committed_head_missing_links().1.contains(&y));
    m.e.note_wanted_header(y, 2, S).expect("link");
    m.e.note_header_link(S, 1, b(0x01)).expect("link");
    let conflict = m.e.committed_head_conflict().expect("the headers show it");
    assert_eq!((conflict.head.0, conflict.other.0), (y, C));
}

/// A lock that does not verify proves nothing; headers that show it on
/// another chain end the votes on it.
#[test]
fn a_joined_lock_that_does_not_verify_is_no_proof() {
    let mut m = joined_by_rows(follower_of(&[5]), false);
    assert_eq!(m.e.committed_head_child_verdict(A4), ChVerdict::Allow);
    for (hash, height, parent) in [(A3, 3, A2), (A2, 2, S), (S, 1, b(0x01))] {
        m.e.note_header_link(hash, height, parent).expect("link");
    }
    assert!(m.e.committed_head_conflict().is_none());
    assert!(matches!(m.e.committed_head_child_verdict(A4), ChVerdict::Refuse(_)));
}

/// More headers between the lock and the first commit than links are kept:
/// followed to the end, none of the links votes need lost, no vote held.
#[test]
fn a_long_way_to_the_first_commit_costs_no_link() {
    let top = crate::protocol::committed_head::MAX_LINKS as u64 + 200;
    let at = |height: u64| B256::from(alloy_primitives::U256::from(height + 0x1000));
    for (base, found) in [(C, false), (S, true)] {
        let (mut e, sks, vs, _rx) = engine(follower_of(&[5]), true, VoteRules::PROFILE1);
        e.set_genesis_block(b(0x01));
        e.enable_committed_head_rule();
        let lock = prepare_qc(&e, &sks, &vs, 4, at(top));
        e.round_state.update_locked_qc(&lock);
        e.await_first_commit().expect("verifies");
        e.note_header_link(C, 1, b(0x01)).expect("link");
        e.note_header_link(at(top), top, at(top - 1)).expect("link");
        let child = b(0x55);
        e.note_header_link(child, top + 1, at(top)).expect("link");
        let qc = commit_qc(&e, &sks, &vs, 2, C, B256::ZERO);
        e.note_verified_commit(C, qc).expect("the commit");
        e.admit_first_commit(C).expect("the rows");
        for height in (2..top).rev() {
            assert_eq!(e.committed_head_missing_links(), (vec![], vec![at(height)]));
            e.note_wanted_header(at(height), height, if height == 2 { base } else { at(height - 1) }).expect("link");
            assert!(e.header_link(&child).is_some());
        }
        if found {
            e.note_wanted_header(S, 1, b(0x01)).expect("link");
        }
        assert_eq!(e.committed_head_conflict().is_some(), found);
        assert_eq!(e.committed_head_verdict(child) == ChVerdict::Allow, !found, "shown by the whole way");
        assert!(found || e.committed_head_missing_links() == (vec![], vec![]));
    }
}

/// The locks compared are bounded. One more that stands on another by links
/// takes no place; else the second oldest goes, the first and the newest stay.
/// All of them are what a later start is given back.
#[test]
fn the_locks_compared_are_bounded() {
    let at = |view: u64| B256::repeat_byte(0x80 + view as u8);
    let lock_on = |m: &mut Member, view: u64, block: B256| {
        let lock = prepare_qc(&m.e, &m.sks, &m.vs, view, block);
        m.e.adopt_verified_qc_and_enter(&lock, Some(QcDomain::Vote)).expect("the lock");
        m.e.offer_verified_commits();
    };
    let locks = |m: &Member| -> Vec<B256> {
        m.e.compared_first_commit().expect("compared").2.iter().map(|(lock, _)| lock.block_hash).collect()
    };
    let mut m = joined_by_rows(follower_of(&[5]), true);
    for view in 6..13 {
        lock_on(&mut m, view, at(view));
    }
    let full: Vec<B256> = std::iter::once(A4).chain((6..13).map(at)).collect();
    assert_eq!(locks(&m), full);
    // The header of the next shows it on the third.
    m.e.note_header_link(at(13), 30, at(7)).expect("link");
    lock_on(&mut m, 13, at(13));
    assert_eq!(locks(&m), full, "it adds nothing, none goes");
    // A header shows one kept on another, which makes room.
    m.e.note_header_link(at(12), 31, at(9)).expect("link");
    assert_eq!(locks(&m), full[..7], "the last stands on another");
    lock_on(&mut m, 14, at(14));
    lock_on(&mut m, 15, at(15));
    let left = [A4, at(7), at(8), at(9), at(10), at(11), at(14), at(15)];
    assert_eq!(locks(&m), left, "the second oldest went");

    let compared = m.e.compared_first_commit().expect("compared");
    let mut later = member(follower_of(&[5]));
    later.e.resume_first_commit(compared.clone());
    assert_eq!(later.e.compared_first_commit(), Some(compared));
    for m in [&mut m, &mut later] {
        for (hash, height, parent) in [(at(8), 2, S), (S, 1, b(0x01))] {
            m.e.note_wanted_header(hash, height, parent).expect("link");
        }
        assert_eq!(m.e.committed_head_conflict().map(|c| c.other.0), Some(at(8)), "one in the middle decides too");
    }
}

/// The lock a start finds above its committed head, headers missing between
/// the two: compared as these come, also after the lock has moved.
#[test]
fn a_starts_lock_stays_compared_when_it_moves() {
    for (base, found) in [(C, false), (S, true)] {
        let mut m = member(follower_of(&[5]));
        m.e.note_header_link(A4, 4, A3).expect("link");
        let lock = prepare_qc(&m.e, &m.sks, &m.vs, 4, A4);
        m.e.round_state.update_locked_qc(&lock);
        m.e.check_lock_against_committed_head();
        assert!(matches!(m.e.committed_head_child_verdict(A4), ChVerdict::Wait(_)), "no rows were asked: links alone join them");
        let qc = m.commit(6, X);
        m.e.adopt_verified_qc_and_enter(&qc, Some(QcDomain::Commit(B256::ZERO))).expect("a later commit");
        m.e.note_header_link(X, 40, b(0x62)).expect("link");
        m.e.note_header_link(A3, 3, A2).expect("link");
        m.e.note_header_link(A2, 2, base).expect("link");
        assert_eq!(m.e.committed_head_conflict().is_some(), found);
    }
}

/// A later lock that verifies and stands on one that does not is compared all
/// the way itself.
#[test]
fn a_verified_lock_above_one_that_does_not_verify_is_proof() {
    let mut m = joined_by_rows(follower_of(&[5]), false);
    let above = b(0x15);
    m.e.note_header_link(above, 5, A4).expect("link");
    let lock = prepare_qc(&m.e, &m.sks, &m.vs, 6, above);
    m.e.adopt_verified_qc_and_enter(&lock, Some(QcDomain::Vote)).expect("the lock");
    m.e.offer_verified_commits();
    let qc = m.commit(8, X);
    m.e.adopt_verified_qc_and_enter(&qc, Some(QcDomain::Commit(B256::ZERO))).expect("a later commit");
    m.e.note_header_link(X, 40, b(0x62)).expect("link");
    for (hash, height, parent) in [(A3, 3, A2), (A2, 2, S), (S, 1, b(0x01))] {
        m.e.note_wanted_header(hash, height, parent).expect("link");
    }
    let conflict = m.e.committed_head_conflict().expect("the headers show it");
    assert_eq!((conflict.head.0, conflict.other.0), (above, C));
}

/// A commit on another chain stages none of the validator changes it
/// certifies, asks for no sync and is announced to nobody, whether a Decide
/// brings it or this node's own votes make it; one on the committed chain
/// does all of that.
#[test]
fn a_commit_on_another_chain_stages_no_validator_change() {
    // A child of the committed head, and another block at the head's height.
    const NEXT: B256 = b(0x12);
    for own_votes in [false, true] {
        for block in [S, NEXT] {
            let what = format!("own votes {own_votes}, {block}");
            let (mut e, sks, vs, mut rx) = engine(0, false, VoteRules::PROFILE1);
            e.epoch_manager = EpochManager::with_epoch_length(vs.clone(), 1_000);
            e.set_genesis_block(b(0x01));
            e.enable_committed_head_rule();
            for (hash, height, parent) in [(C, 1, b(0x01)), (S, 1, b(0x01)), (NEXT, 2, C)] {
                e.note_header_link(hash, height, parent).expect("link");
            }
            let first = commit_qc(&e, &sks, &vs, 2, C, B256::ZERO);
            e.note_verified_commit(C, first).expect("C");
            let view = (5..40).find(|view| e.leader_index_for_view(*view) == 0).expect("a view to lead");
            e.advance_to_view(if own_votes { view } else { 5 }).expect("entered");
            let info = crate::validator_info::ValidatorInfo {
                address: alloy_primitives::Address::repeat_byte(0x77),
                bls_public_key: super::profile1_tests::key(0x77).public_key(),
                p2p_peer_id: None,
            };
            e.epoch_manager.propose_add_validator(info).expect("queued");
            let changes = e.epoch_manager.pending_changes_hash();
            outputs(&mut rx);
            let lock = e.locked_qc().clone();
            if own_votes {
                e.pending_changes_hashes.insert(block, changes);
                e.commit_collector = Some(crate::protocol::quorum::VoteCollector::new(view, block, 4));
                let message = e.signing_profile.commit_message(view, block, changes);
                for voter in 1..4u32 {
                    let signature = e.signing_profile.sign(&sks[voter as usize], &message);
                    let vote = n42_h2_primitives::consensus::CommitVote { view, block_hash: block, voter, signature };
                    let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::CommitVote(vote)));
                }
            } else {
                let commit_qc = commit_qc(&e, &sks, &vs, 12, block, changes);
                let decide = Decide { view: 12, block_hash: block, commit_qc, validator_changes_hash: changes };
                e.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(decide))).expect("a true Decide");
            }
            let out = outputs(&mut rx);
            let own_chain = block == NEXT;
            assert_eq!(e.committed_head_conflict().is_some(), !own_chain, "{what}");
            assert_eq!(e.epoch_manager.has_staged_next(), own_chain, "{what}");
            assert_eq!(e.epoch_manager.has_pending_changes(), !own_chain, "{what}: still queued");
            assert_eq!(e.last_committed_qc().block_hash == block, own_chain, "{what}");
            assert_eq!(*e.locked_qc() == lock, !own_chain, "{what}");
            assert_eq!(e.placed_commit().map(|(hash, ..)| hash), Some(if own_chain { NEXT } else { C }), "{what}");
            let told = |o: &EngineOutput| {
                matches!(o, EngineOutput::BlockCommitted { .. } | EngineOutput::SyncRequired { .. } | EngineOutput::BroadcastMessage(_))
            };
            assert_eq!(out.iter().any(told), own_chain, "{what}: {out:?}");
        }
    }
}

/// A Prepare QC and a commit certificate of one view for two blocks: the
/// member finds them before it records or signs the commit vote, as a
/// follower and as the leader whose votes make the Prepare QC. Without the
/// other certificate it votes.
#[test]
fn a_prepare_qc_is_compared_before_the_commit_vote_is_recorded() {
    let leader = engine(0, true, VoteRules::PROFILE1).0.leader_index_for_view(5);
    for (me, forked) in [(follower_of(&[5]), true), (follower_of(&[5]), false), (leader, true), (leader, false)] {
        let what = format!("leader {}, forked {forked}", me == leader);
        let mut m = member(me);
        for (hash, height, parent) in [(A2, 2, C), (A3, 3, A2), (A4, 4, A3)] {
            m.e.note_header_link(hash, height, parent).expect("link");
        }
        if forked {
            let qc = m.commit(5, A3);
            m.e.note_verified_commit(A3, qc).expect("the commit");
        }
        let lock = m.e.locked_qc().clone();
        if me == leader {
            m.e.executed_blocks.insert(A4);
            m.e.process_event(ConsensusEvent::BlockImported(A4)).expect("the import");
            m.e.process_event(ConsensusEvent::BlockDurable(A4)).expect("durable");
            m.e.vote_collector = Some(crate::protocol::quorum::VoteCollector::new(5, A4, 4));
            let message = m.e.signing_profile.vote_message(5, A4);
            for voter in (0..4u32).filter(|voter| *voter != me) {
                let signature = m.e.signing_profile.sign(&m.sks[voter as usize], &message);
                let vote = n42_h2_primitives::consensus::Vote { view: 5, block_hash: A4, voter, signature };
                m.give(ConsensusMessage::Vote(vote));
            }
        } else {
            let justify = prepare_qc(&m.e, &m.sks, &m.vs, 4, A3);
            assert_eq!(round1(&mut m, justify), 1, "{what}");
            let _ = round2(&mut m);
        }
        assert_eq!(m.e.last_commit_voted_view() == 5, !forked, "{what}: the record");
        assert_eq!(m.e.committed_head_conflict().is_some(), forked, "{what}");
        if forked {
            assert!(m.e.locked_qc().block_hash != A4 && m.e.locked_qc().view <= lock.view.max(4), "{what}: the lock");
        }
    }
}

/// The commit certificates of pulled blocks count at once: without its
/// header nothing is signed on a chain that does not hold one. Its header
/// decides, or before that a higher one whose headers leave it out.
#[test]
fn a_pulled_certificate_is_offered_before_the_lock_follows_it() {
    for higher in [false, true] {
        let mut m = member(follower_of(&[5]));
        for (hash, height, parent) in [(A4, 4, A3), (A3, 3, A2), (A2, 2, C)] {
            m.e.note_header_link(hash, height, parent).expect("link");
        }
        let qc = m.commit(3, X);
        m.e.note_verified_qc_domain(&qc, QcDomain::Commit(B256::ZERO));
        assert!(!m.e.offer_pulled_commit(&qc));
        assert!(m.e.adopt_verified_qc(&qc));
        if higher {
            let qc = m.commit(4, A3);
            m.e.note_verified_qc_domain(&qc, QcDomain::Commit(B256::ZERO));
            assert!(m.e.offer_pulled_commit(&qc));
            assert_eq!(m.e.placed_commit().map(|(hash, ..)| hash), Some(C), "the higher one is not placed");
        } else {
            let justify = prepare_qc(&m.e, &m.sks, &m.vs, 4, A3);
            assert_eq!((round1(&mut m, justify), round2(&mut m)), (0, 0));
            m.e.note_header_link(X, 2, S).expect("link");
        }
        assert!(m.e.committed_head_conflict().is_some(), "higher {higher}");
    }
}

/// A commit without its header is left out only by a commit of a later view
/// whose links are whole down to the last placed one: not by an earlier one, not
/// when it was certified before that placed one, not over a gap, not by a pulled block whose certificate names one above it,
/// and not when the links meet it.
#[test]
fn a_commit_is_left_out_only_by_whole_links_of_a_later_one() {
    let give = |m: &mut Member, links: &[(B256, u64, B256)], commits: &[(u64, B256)]| {
        for (hash, height, parent) in links {
            m.e.note_header_link(*hash, *height, *parent).expect("link");
        }
        for (view, block) in commits {
            let qc = m.commit(*view, *block);
            m.e.note_verified_commit(*block, qc).expect("the commit");
        }
        m.e.committed_head_conflict().map(|found| (found.head.0, found.other))
    };
    let whole = [(A4, 4, A3), (A3, 3, A2), (A2, 2, C)];
    let found = Some((A4, (X, None)));
    assert_eq!(give(&mut member(1), &whole, &[(5, X), (6, A4)]), found);
    assert_eq!(give(&mut member(1), &whole, &[(7, X), (6, A4)]), None, "an earlier one");
    assert_eq!(give(&mut member(1), &whole, &[(1, X), (6, A4)]), Some((C, (X, None))), "certified before the last placed one, which stands on genesis");
    let mut m = member(1);
    assert_eq!(give(&mut m, &whole[..2], &[(5, X), (6, A4)]), None, "a gap");
    assert_eq!(give(&mut m, &whole[2..], &[]), found, "closed");
    let mut m = member(1);
    assert_eq!(give(&mut m, &whole[..1], &[(5, A2), (6, A4)]), None);
    assert_eq!(give(&mut m, &whole[1..], &[]), None, "met on the way");
    assert_eq!(m.e.placed_commit().map(|(hash, ..)| hash), Some(A4));
    let mut m = member(1);
    assert_eq!(give(&mut m, &whole, &[(5, X)]), None);
    let anchor = m.commit(9, b(0x5a));
    m.e.note_verified_commit(A4, anchor).expect("a pulled block");
    assert!(m.e.committed_head_conflict().is_none(), "X may be above it");
    assert_eq!(m.e.placed_commit().map(|(hash, ..)| hash), Some(A4));
}

/// A commit without its header is met on the way down also where the link
/// from it is only the parent the import recorded.
#[test]
fn a_commit_met_through_an_imported_parent_holds_no_vote() {
    let mut m = member(follower_of(&[5]));
    m.e.note_header_link(A3, 3, A2).expect("link");
    m.e.remember_parent(A2, C);
    let qc = m.commit(3, A2);
    m.e.note_verified_commit(A2, qc).expect("the commit");
    assert_eq!(m.e.committed_head_verdict(A3), ChVerdict::Allow);
    m.e.round_state.update_locked_qc(&prepare_qc(&m.e, &m.sks, &m.vs, 4, A3));
    assert_eq!(m.e.commit_not_on_the_locks_chain(), None);
}

/// A lock that does not verify, shown on another chain than the first commit
/// by a way too long for its links to be kept: nothing on it is signed for,
/// also while a commit has no header here.
#[test]
fn nothing_is_signed_on_a_lock_without_proof_shown_on_another_chain() {
    let top = crate::protocol::committed_head::MAX_LINKS as u64 / 2 + 200;
    let at = |height: u64| B256::from(alloy_primitives::U256::from(height + 0x1000));
    let (mut e, sks, vs, _rx) = engine(follower_of(&[5]), true, VoteRules::PROFILE1);
    e.set_genesis_block(b(0x01));
    e.enable_committed_head_rule();
    let mut lock = prepare_qc(&e, &sks, &vs, 4, at(top));
    lock.aggregate_signature = prepare_qc(&e, &sks, &vs, 4, b(0x77)).aggregate_signature;
    e.round_state.update_locked_qc(&lock);
    assert!(e.await_first_commit().is_err());
    let child = b(0x55);
    for (hash, height, parent) in [(C, 1, b(0x01)), (at(top), top, at(top - 1)), (child, top + 1, at(top))] {
        e.note_header_link(hash, height, parent).expect("link");
    }
    let qc = commit_qc(&e, &sks, &vs, 2, C, B256::ZERO);
    e.note_verified_commit(C, qc).expect("the commit");
    e.admit_first_commit(C).expect("the rows");
    assert_eq!(e.committed_head_verdict(child), ChVerdict::Allow, "control: by the rows");
    for height in (2..top).rev() {
        e.note_wanted_header(at(height), height, if height == 2 { S } else { at(height - 1) }).expect("link");
    }
    e.note_wanted_header(S, 1, b(0x01)).expect("link");
    assert!(e.committed_head_conflict().is_none(), "no proof");
    for pending in [false, true] {
        if pending {
            let qc = commit_qc(&e, &sks, &vs, 3, X, B256::ZERO);
            e.note_verified_commit(X, qc).expect("a commit without a header");
        }
        assert!(matches!(e.committed_head_verdict(child), ChVerdict::Refuse(_)), "pending {pending}");
        assert!(matches!(e.committed_head_child_verdict(at(top)), ChVerdict::Refuse(_)), "pending {pending}");
    }
}

/// The first commit is a pulled block's, certified by one above it: the pair
/// is not kept for a later start, whose certificate would name another block
/// than the height is of. Once its own certificate is here it is.
#[test]
fn a_first_commit_is_kept_only_with_its_own_certificate() {
    let (mut e, sks, vs, _rx) = engine(follower_of(&[5]), true, VoteRules::PROFILE1);
    e.set_genesis_block(b(0x01));
    e.enable_committed_head_rule();
    e.round_state.update_locked_qc(&prepare_qc(&e, &sks, &vs, 4, A4));
    e.await_first_commit().expect("verifies");
    e.note_header_link(C, 1, b(0x01)).expect("link");
    e.note_header_link(A4, 4, A3).expect("link");
    let anchor = commit_qc(&e, &sks, &vs, 3, A2, B256::ZERO);
    e.note_verified_commit(C, anchor).expect("a pulled block");
    e.admit_first_commit(C).expect("the rows");
    assert_eq!(e.committed_head(), crate::CommittedHead::Known { hash: C, height: 1 });
    assert_eq!(e.compared_first_commit(), None);
    let own = commit_qc(&e, &sks, &vs, 2, C, B256::ZERO);
    e.note_verified_commit(C, own.clone()).expect("its own");
    let kept = e.compared_first_commit().expect("kept");
    assert_eq!((kept.0, kept.1), ((C, 1), own));
}

/// A later commit whose links lead down to a lock that the execution layer's
/// chain joined to the first commit is placed, and a block above it is on the
/// placed chain, with the headers below the lock still missing. Without such a
/// lock neither is.
#[test]
fn a_commit_above_a_lock_joined_by_rows_is_placed() {
    let (five, six, seven) = (b(0x55), b(0x56), b(0x57));
    for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
        for joined in [true, false] {
            let mut m = joined_by_rows(1, true);
            let base = if joined { A4 } else { b(0x54) };
            assert_eq!(m.e.placed_commit().map(|(hash, ..)| hash), Some(C));
            for step in order {
                match step {
                    0 => m.e.note_header_link(five, 5, base).expect("link"),
                    1 => m.e.note_header_link(six, 6, five).expect("link"),
                    _ => {
                        let qc = m.commit(6, six);
                        m.e.note_verified_commit(six, qc).expect("a later commit");
                    }
                }
            }
            m.e.note_header_link(seven, 7, six).expect("link");
            assert_eq!(m.e.placed_commit().map(|(hash, ..)| hash), Some(if joined { six } else { C }), "{order:?}");
            assert_eq!(m.e.on_placed_chain(seven), joined, "{order:?}");
        }
        let mut m = joined_by_rows(1, true);
        m.e.note_header_link(five, 5, A4).expect("link");
        assert!(m.e.on_placed_chain(five), "no commit itself");
    }
}

/// Gives `m` the links and then the commits, each with its own certificate.
fn learn(m: &mut Member, links: &[(B256, u64, B256)], commits: &[(u64, B256)]) {
    for (hash, height, parent) in links {
        m.e.note_header_link(*hash, *height, *parent).expect("link");
    }
    for (view, block) in commits {
        let qc = m.commit(*view, *block);
        m.e.note_verified_commit(*block, qc).expect("the commit");
    }
}

fn placed(m: &Member) -> Option<B256> {
    m.e.placed_commit().map(|(hash, ..)| hash)
}

const FIVE: B256 = b(0x15);

/// A commit without its header, a later one with its header and a link
/// missing below that: nothing on the later one is signed for and it is not
/// placed. Both ways down are asked for, and the first that is whole decides:
/// met, the votes go on; not met, the conflict. The view moves meanwhile.
#[test]
fn a_commit_the_later_one_does_not_show_yet_holds_the_votes_until_the_headers_decide() {
    let gap = [(FIVE, 5, A4), (A4, 4, A3)];
    for (known, order) in [(A2, [0, 1]), (A2, [1, 0]), (X, [0, 1]), (X, [1, 0])] {
        let mut m = member(1);
        learn(&mut m, &gap, &[(3, known), (4, A4)]);
        assert_eq!(m.e.committed_head(), crate::CommittedHead::Known { hash: A4, height: 4 });
        assert!(matches!(m.e.committed_head_verdict(FIVE), ChVerdict::Wait(_)), "a vote");
        assert!(matches!(m.e.committed_head_child_verdict(A4), ChVerdict::Wait(_)), "a proposal");
        assert_eq!((m.e.commit_passed_over(), placed(&m)), (Some((known, 3)), Some(C)));
        let (wanted, _) = m.e.committed_head_missing_links();
        assert!(wanted.contains(&known) && wanted.contains(&A3), "{wanted:?}");
        m.e.advance_to_view(7).expect("the view moves");
        for step in order {
            m.e.note_header_link([A3, A2][step], [3, 2][step], [A2, C][step]).expect("link");
        }
        if known == A2 {
            assert_eq!(m.e.committed_head_verdict(FIVE), ChVerdict::Allow, "{order:?}");
            assert_eq!((m.e.commit_passed_over(), placed(&m)), (None, Some(A4)), "{order:?}");
        } else {
            let found = m.e.committed_head_conflict().expect("not on the way down");
            assert_eq!((found.head.0, found.other.0, placed(&m)), (A4, X, Some(C)), "{order:?}");
        }
    }
}

/// What holds no vote once the links are whole: a commit they meet, and a lock
/// that is no commit. Before that the later commit is not shown on the last
/// placed one.
#[test]
fn a_commit_met_by_whole_links_or_a_lock_holds_nothing() {
    let below = [(A3, 3, A2), (A2, 2, C)];
    let mut m = member(1);
    learn(&mut m, &[(FIVE, 5, A4), (A4, 4, A3)], &[(3, A3), (4, A4)]);
    assert!(matches!(m.e.committed_head_verdict(FIVE), ChVerdict::Wait(_)), "met by its hash alone");
    assert_eq!(m.e.commit_passed_over(), None);
    learn(&mut m, &below, &[]);
    assert_eq!(m.e.committed_head_verdict(FIVE), ChVerdict::Allow);
    let mut m = member(1);
    let prepared = prepare_qc(&m.e, &m.sks, &m.vs, 3, X);
    m.e.round_state.update_locked_qc(&prepared);
    learn(&mut m, &[(FIVE, 5, A4), (A4, 4, A3)], &[(4, A4)]);
    assert!(matches!(m.e.committed_head_verdict(FIVE), ChVerdict::Wait(_)), "the gap below the commit");
    learn(&mut m, &below, &[]);
    assert_eq!(m.e.committed_head_verdict(FIVE), ChVerdict::Allow, "a PrepareQC is no commit");
}

/// A block placed under a later one's certificate and then certified itself
/// is placed with its own only where the headers hold the earlier commits.
#[test]
fn a_placed_blocks_own_certificate_is_compared_with_the_commits_before_it() {
    let whole = [(A4, 4, A3), (A3, 3, A2), (A2, 2, C)];
    for (known, by) in [(X, A4), (X, FIVE), (A2, A4)] {
        let mut m = member(1);
        learn(&mut m, &whole, &[(3, known)]);
        let anchor = m.commit(9, b(0x5a));
        m.e.note_verified_commit(A4, anchor).expect("a pulled block");
        assert_eq!((placed(&m), m.e.committed_head_conflict().is_some()), (Some(A4), false));
        learn(&mut m, &[(FIVE, 5, A4)], &[(4, A4), (5, by)][..if by == A4 { 1 } else { 2 }]);
        assert_eq!(m.e.committed_head_conflict().map(|found| found.other.0), (known == X).then_some(X), "{known} {by}");
    }
}

/// A link missing between the placed commit and the last one placed with its
/// own certificate shows nothing: no conflict, and nothing is placed past the
/// commit whose header is missing.
#[test]
fn a_commit_is_not_left_out_across_a_missing_header() {
    let six = b(0x56);
    for known in [X, A3] {
        let mut m = joined_by_rows(1, true);
        learn(&mut m, &[(FIVE, 5, A4)], &[]);
        let anchor = m.commit(9, b(0x5a));
        m.e.note_verified_commit(FIVE, anchor).expect("a pulled block");
        assert_eq!(placed(&m), Some(FIVE), "by the rows");
        learn(&mut m, &[(six, 6, FIVE)], &[(3, known), (6, six)]);
        assert!(m.e.committed_head_conflict().is_none(), "{known}: nothing is shown");
        assert_eq!(placed(&m), Some(if known == X { FIVE } else { six }), "{known}");
        assert_eq!(m.e.on_placed_chain(six), known == A3, "{known}: carried out only once it is placed");
        assert!(m.e.on_placed_chain(FIVE), "{known}");
    }
}

/// What a checkpoint names: the lowest of the commits that wait, while the
/// lock is the last commit or a verified commit above it. Under a lock that is
/// a `PrepareQC` the last commit stays, and a start doesn't take such a lock
/// for a commit.
#[test]
fn a_checkpoint_names_the_lowest_waiting_commit_only_beside_a_lock_that_is_one() {
    let mut m = member(1);
    for (view, block) in [(5, A4), (3, X), (4, A3)] {
        learn(&mut m, &[], &[(view, block)]);
    }
    let last = m.commit(5, A4);
    m.e.round_state.update_locked_qc(&last);
    m.e.round_state.restore_last_commit(last.clone());
    assert_eq!(m.e.checkpoint_commit().block_hash, X, "the lowest of three");
    // Above the last one: that is the committed head of this member.
    let mut m = member(1);
    let commit = m.commit(2, C);
    m.e.round_state.restore_last_commit(commit.clone());
    learn(&mut m, &[], &[(5, A4), (3, X), (4, A3)]);
    m.e.round_state.update_locked_qc(&last);
    assert_eq!(m.e.last_committed_qc(), &commit);
    assert_eq!(m.e.checkpoint_commit().block_hash, X, "the lock is a commit above the last one");

    let mut m = member(1);
    let prepared = prepare_qc(&m.e, &m.sks, &m.vs, 5, A4);
    m.e.round_state.update_locked_qc(&prepared);
    m.e.round_state.restore_last_commit(commit.clone());
    learn(&mut m, &[], &[(3, X)]);
    m.e.durable_lock = prepared.clone();
    assert_eq!(m.e.persistable_lock(), &prepared);
    assert_eq!(m.e.checkpoint_commit().block_hash, C, "the lock is no commit");
    assert!(!m.e.take_lock_as_last_commit());
    assert_eq!(m.e.last_committed_qc(), &commit);
}

/// A commit counts by the committee of its own epoch: one the committee of
/// that time signed holds the votes, one signed by today's for that view is
/// refused before it gets to the rule.
#[test]
fn a_commit_of_an_earlier_epoch_is_verified_against_its_own_committee() {
    let mut m = member(1);
    let old: Keys = m.sks.iter().rev().cloned().collect();
    let infos: Vec<_> = (0..4)
        .map(|i| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: old[i].public_key(), p2p_peer_id: None })
        .collect();
    let old_set = ValidatorSet::new(&infos, 1);
    let today: Vec<_> = (0..4)
        .map(|i| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: m.sks[i].public_key(), p2p_peer_id: None })
        .collect();
    let mut epochs = EpochManager::with_epoch_length(old_set.clone(), 10);
    epochs.stage_next_epoch(&today, 1).expect("staged");
    assert!(epochs.advance_epoch());
    m.e.epoch_manager = epochs;
    let theirs = commit_qc(&m.e, &old, &old_set, 4, X, B256::ZERO);
    let wrong = m.commit(4, X);
    let later = m.commit(12, A4);
    assert!(m.e.verify_commit_qc_strict(&wrong).is_err(), "today's committee did not sit in view 4");
    for qc in [theirs, later] {
        m.e.verify_commit_qc_strict(&qc).expect("by the set of its view");
        m.e.note_header_link(A4, 4, A3).expect("link");
        m.e.note_verified_commit(qc.block_hash, qc).expect("noted");
    }
    assert!(matches!(m.e.committed_head_child_verdict(A4), ChVerdict::Wait(_)));
    assert_eq!(m.e.commit_passed_over(), Some((X, 4)));
}

/// A verified commit without its header under a lock that is only a
/// `PrepareQC`: the same hold as under a commit, and the links decide it.
#[test]
fn a_prepared_lock_above_a_commit_without_its_header_waits_like_a_commit() {
    for known in [A2, X] {
        let mut m = member(1);
        learn(&mut m, &[(FIVE, 5, A4), (A4, 4, A3)], &[(3, known)]);
        let lock = prepare_qc(&m.e, &m.sks, &m.vs, 4, A4);
        assert!(m.e.adopt_qc(&lock));
        assert!(matches!(m.e.committed_head_verdict(FIVE), ChVerdict::Wait(_)), "{known}");
        assert!(matches!(m.e.committed_head_child_verdict(A4), ChVerdict::Wait(_)), "{known}");
        m.e.note_header_link(A3, 3, A2).expect("link");
        assert!(matches!(m.e.committed_head_child_verdict(A4), ChVerdict::Wait(_)), "{known}: met by its hash or not");
        m.e.note_header_link(A2, 2, C).expect("link");
        assert_eq!(m.e.committed_head_verdict(FIVE) == ChVerdict::Allow, known == A2);
        assert_eq!(m.e.committed_head_conflict().map(|found| (found.head.0, found.other.0)), (known == X).then_some((A4, X)));
    }
}

/// A block that is only proposed on a chain without the commit gets no vote
/// and is no conflict, whatever certificate its proposal carries: an older one,
/// or one that does not verify.
#[test]
fn a_bare_proposal_beside_a_commit_gets_no_vote_and_halts_nobody() {
    for forged in [false, true] {
        let mut m = member(follower_of(&[5]));
        learn(&mut m, &[(A4, 4, A3), (A3, 3, A2), (A2, 2, C)], &[(3, X)]);
        let (lock, parent) = (m.e.locked_qc().clone(), if forged { A3 } else { C });
        let justify = if forged {
            QuorumCertificate { block_hash: A3, ..prepare_qc(&m.e, &m.sks, &m.vs, 4, b(0x77)) }
        } else {
            prepare_qc(&m.e, &m.sks, &m.vs, 2, C)
        };
        let block = if forged { A4 } else { A2 };
        m.e.remember_header_view(block, 5);
        m.e.remember_parent(block, parent);
        let answer = propose(&mut m.e, &m.sks, 5, block, justify);
        assert!(!forged || answer.is_err(), "refused with its certificate");
        m.e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
        m.e.process_event(ConsensusEvent::BlockDurable(block)).expect("durable");
        assert_eq!(votes_for(&outputs(&mut m.rx), block), 0, "forged {forged}");
        assert!(m.e.committed_head_conflict().is_none(), "forged {forged}");
        assert!(m.e.locked_qc().view <= lock.view.max(2), "forged {forged}");
        assert_eq!(m.e.current_view(), 5);
    }
}

/// No commit placed yet: the first one is measured from genesis, on an
/// imported chain from the anchor.
#[test]
fn the_first_commits_are_measured_from_genesis_or_the_anchor() {
    for anchored in [false, true] {
        for known in [A2, X] {
            let what = format!("anchored {anchored}, {known}");
            let mut m = if anchored {
                member(1)
            } else {
                let (mut e, sks, vs, mut rx) = engine(1, true, VoteRules::PROFILE1);
                e.set_genesis_block(b(0x01));
                e.enable_committed_head_rule();
                e.set_committed_head_genesis().expect("genesis");
                e.advance_to_view(5).expect("view 5");
                outputs(&mut rx);
                Member { e, sks, vs, rx }
            };
            if anchored {
                m.e.set_genesis_block(b(0xee));
            }
            learn(&mut m, &[(FIVE, 5, A4), (A4, 4, A3)], &[(3, known), (4, A4)]);
            assert!(matches!(m.e.committed_head_verdict(FIVE), ChVerdict::Wait(_)), "{what}");
            assert_eq!(placed(&m), anchored.then_some(C), "{what}: not placed past it");
            let (wanted, _) = m.e.committed_head_missing_links();
            assert!(wanted.contains(&known) && wanted.contains(&A3), "{what}: {wanted:?}");
            learn(&mut m, &[(A3, 3, A2), (A2, 2, C)], &[]);
            if !anchored {
                assert_eq!(m.e.committed_head_conflict(), None, "{what}: not down to genesis yet");
                m.e.note_header_link(C, 1, b(0x01)).expect("link");
            }
            assert_eq!(m.e.committed_head_conflict().map(|found| found.other.0), (known == X).then_some(X), "{what}");
            assert_eq!(m.e.committed_head_verdict(FIVE) == ChVerdict::Allow, known == A2, "{what}");
            if known == A2 {
                assert_eq!(placed(&m), Some(A4), "{what}");
            }
        }
    }
}

/// The execution layer's chain joins a lock to the placed commit: a commit
/// above it is not placed past one that waits, until the links meet that one.
#[test]
fn a_commit_joined_by_rows_is_not_placed_past_one_that_waits() {
    let mut m = joined_by_rows(1, true);
    learn(&mut m, &[(FIVE, 5, A4)], &[(3, X), (6, FIVE)]);
    assert_eq!(placed(&m), Some(C));
    assert!(!m.e.on_placed_chain(FIVE), "nor carried out");
    m.e.note_header_link(A3, 3, X).expect("link");
    assert_eq!(placed(&m), Some(FIVE), "met");
    assert!(m.e.on_placed_chain(FIVE));
}

/// A commit whose own header came first is placed when the last header below
/// it comes. A later commit is signed for once the headers show it on that one.
#[test]
fn a_waiting_commit_is_placed_when_the_last_header_below_it_comes() {
    let six = b(0x56);
    let mut m = member(1);
    learn(&mut m, &[(six, 6, FIVE), (A3, 3, A2)], &[(3, A3), (4, six)]);
    assert!(matches!(m.e.committed_head_child_verdict(six), ChVerdict::Wait(_)));
    m.e.note_header_link(A2, 2, C).expect("link");
    assert_eq!(placed(&m), Some(A3));
    assert!(matches!(m.e.committed_head_child_verdict(six), ChVerdict::Wait(_)));
    learn(&mut m, &[(FIVE, 5, A4), (A4, 4, A3)], &[]);
    assert_eq!(placed(&m), Some(six));
    assert_eq!(m.e.committed_head_child_verdict(six), ChVerdict::Allow);
}

/// The leader of the view learns the commit of its parent's parent by a
/// message, before or after the headers between them are here: it proposes in
/// that view as soon as they are, on a parent known by the import alone too.
#[test]
fn a_leader_that_learns_a_commit_by_message_proposes_in_the_same_view() {
    for (by_import, late) in [(false, false), (true, false), (false, true)] {
        let mut m = member(engine(0, true, VoteRules::PROFILE1).0.leader_index_for_view(5));
        learn(&mut m, &[(A2, 2, C)], &[]);
        if by_import {
            m.e.remember_parent(A3, A2);
            m.e.remember_parent(A4, A3);
        } else if !late {
            learn(&mut m, &[(A4, 4, A3)], &[]);
        }
        let lock = prepare_qc(&m.e, &m.sks, &m.vs, 4, A4);
        assert!(m.e.adopt_qc(&lock));
        let commit = m.commit(3, A3);
        m.give(decide(commit));
        if !by_import {
            assert!(!m.e.reserve_proposal().expect("no error"), "late {late}: the way down is not here");
            learn(&mut m, &[(A4, 4, A3), (A3, 3, A2)], &[]);
        }
        assert!(m.e.reserve_proposal().expect("a reservation"), "by the import {by_import}, late {late}");
        let own = b(0x5b);
        m.e.remember_parent(own, A4);
        m.e.remember_header_view(own, 5);
        m.e.note_header_link(A3, 3, A2).expect("link");
        m.e.note_header_link(A4, 4, A3).expect("link");
        outputs(&mut m.rx);
        m.e.process_event(ConsensusEvent::BlockReady(own, None)).expect("ready");
        let out = outputs(&mut m.rx);
        let proposed = |o: &EngineOutput| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::Proposal(p)) if p.view == 5);
        assert!(out.iter().any(proposed), "by the import {by_import}, late {late}: {out:?}");
    }
}

/// The execution layer's chain holds a commit that waits, above the committed
/// head or below it, under a block of the lock's chain: what stands on that
/// block is signed for, and the headers decide all the same.
#[test]
fn rows_that_hold_a_waiting_commit_let_the_votes_go_and_the_headers_decide() {
    for known in [A2, X] {
        for below in [false, true] {
            let what = format!("{known}, below {below}");
            let mut m = member(1);
            // Its header is here, the one below it is not.
            learn(&mut m, &[(FIVE, 7, A4), (A4, 6, A3), (known, 3, b(0x71))], &[(3, known)]);
            let lock = prepare_qc(&m.e, &m.sks, &m.vs, 4, A4);
            assert!(m.e.adopt_qc(&lock), "{what}");
            if below {
                learn(&mut m, &[], &[(4, A4)]);
            }
            assert!(matches!(m.e.committed_head_verdict(FIVE), ChVerdict::Wait(_)), "{what}");
            assert_eq!(m.e.commits_to_join(), Some((A4, vec![(known, Some(3)), (C, Some(1))])), "{what}");
            m.e.join_passed_commit(A4, known).expect("the rows");
            assert!(matches!(m.e.committed_head_verdict(FIVE), ChVerdict::Wait(_)), "{what}: C is not shown");
            m.e.join_passed_commit(A4, C).expect("the rows");
            assert_eq!(m.e.commits_to_join(), None, "{what}");
            assert_eq!(m.e.commit_not_on_the_locks_chain(), None, "{what}");
            assert!(m.e.committed_head_conflict().is_none(), "{what}: no proof");
            assert_eq!(m.e.committed_head_verdict(FIVE), ChVerdict::Allow, "{what}: a vote");
            assert_eq!(m.e.committed_head_child_verdict(A4), ChVerdict::Allow, "{what}: a proposal");
        }
    }
}

/// A round-1 certificate for a block beside a commit is ordinary when its view
/// is the lower one, as the lock of a start or a message's: nothing halts or
/// waits for it. As a commit it is the conflict.
#[test]
fn a_prepared_sibling_of_a_lower_view_is_no_conflict() {
    for commit in [false, true] {
        let mut m = member(1);
        let qc = if commit { m.commit(1, S) } else { prepare_qc(&m.e, &m.sks, &m.vs, 1, S) };
        m.e.round_state.update_locked_qc(&qc);
        if commit {
            m.e.note_verified_commit(S, qc).expect("noted");
        }
        m.e.check_lock_against_committed_head();
        m.e.offer_verified_commits();
        assert_eq!(m.e.committed_head_conflict().is_some(), commit, "commit {commit}");
        assert_eq!(m.e.committed_head_child_verdict(C) == ChVerdict::Allow, !commit, "commit {commit}");
    }
}

/// A member whose marker names A4, committed in view 6, with no header below A3.
fn marked() -> Member {
    let (mut e, sks, vs, rx) = engine(1, true, VoteRules::PROFILE1);
    e.set_genesis_block(b(0x01));
    e.enable_committed_head_rule();
    let mut m = Member { e, sks, vs, rx };
    let marker = m.commit(6, A4);
    m.e.restore_placed_commit(A4, 4, marker);
    learn(&mut m, &[(FIVE, 5, A4), (A4, 4, A3)], &[(6, A4)]);
    m
}

/// A verified commit without its header, certified in a lower view than the
/// last placed one, holds nothing: it is kept and asked for. The placed
/// commit's chain decides on it when its headers reach a commit certified
/// earlier still, without its own header.
#[test]
fn an_older_commit_without_its_header_holds_nothing_and_the_placed_chain_decides() {
    for known in [A2, C, X] {
        for pulled in [false, true] {
            let what = format!("{known}, pulled {pulled}");
            let mut m = marked();
            if pulled {
                let anchor = m.commit(9, b(0x5a));
                m.e.note_verified_commit(FIVE, anchor).expect("a pulled block");
            }
            learn(&mut m, &[], &[(4, known)]);
            let top = if pulled { FIVE } else { A4 };
            assert_eq!(m.e.committed_head_child_verdict(top), ChVerdict::Allow, "{what}: holds nothing");
            assert_eq!((m.e.commit_passed_over(), m.e.commit_not_on_the_locks_chain()), (None, None), "{what}");
            assert!(m.e.committed_head_missing_links().1.contains(&known), "{what}: asked for");
            learn(&mut m, &[(A3, 3, A2), (A2, 2, C)], &[]);
            assert!(m.e.committed_head_conflict().is_none(), "{what}: the headers end above an earlier commit");
            learn(&mut m, &[], &[(2, C)]);
            assert_eq!(m.e.committed_head_conflict().map(|found| found.other.0), (known == X).then_some(X), "{what}");
            assert_eq!(m.e.committed_head_child_verdict(top) == ChVerdict::Allow, known != X, "{what}");
        }
    }
}

/// The same with the headers there before the older commit is.
#[test]
fn an_older_commit_is_compared_with_the_headers_held_when_it_comes() {
    for known in [A3, X] {
        let mut m = member(1);
        learn(&mut m, &[(A4, 4, A3), (A3, 3, A2), (A2, 2, C)], &[(6, A4), (4, known)]);
        assert_eq!(m.e.committed_head_conflict().is_some(), known == X, "{known}");
        assert_eq!(m.e.committed_head_child_verdict(A4) == ChVerdict::Allow, known == A3, "{known}");
    }
}

/// A block proposed again in a later view: its certificate is of view 5, its
/// header of view 3 and its child's of view 4. It is found by its hash and
/// holds nothing before.
#[test]
fn a_commit_of_a_block_proposed_again_is_found_by_its_hash() {
    let mut m = marked();
    m.e.remember_header_view(A4, 4);
    learn(&mut m, &[], &[(5, A3)]);
    m.e.remember_header_view(A3, 3);
    assert_eq!(m.e.committed_head_child_verdict(A4), ChVerdict::Allow);
    learn(&mut m, &[(A3, 3, A2), (A2, 2, C)], &[(2, C)]);
    assert!(m.e.committed_head_conflict().is_none());
    assert!(!m.e.committed_head_aside().iter().any(|(hash, _)| *hash == A3), "met");
}

/// The commit that was waited for is placed while a header is still missing
/// below the later one: nothing on that one is signed for until its headers
/// lead down to the placed commit, or past it: then it is the conflict.
#[test]
fn a_placed_commit_holds_the_votes_until_the_later_one_is_shown_on_it() {
    for (known, committed) in [(A2, true), (A2, false), (X, true), (X, false)] {
        let what = format!("{known}, the later one committed {committed}");
        let mut m = member(1);
        learn(&mut m, &[(FIVE, 5, A4), (A4, 4, A3)], &[(3, known)]);
        if committed {
            learn(&mut m, &[], &[(4, A4)]);
        } else {
            let lock = prepare_qc(&m.e, &m.sks, &m.vs, 4, A4);
            assert!(m.e.adopt_qc(&lock), "{what}");
        }
        m.e.note_header_link(known, 2, C).expect("link");
        assert_eq!(placed(&m), Some(known), "{what}");
        assert!(matches!(m.e.committed_head_verdict(FIVE), ChVerdict::Wait(_)), "{what}: a vote");
        assert!(matches!(m.e.committed_head_child_verdict(A4), ChVerdict::Wait(_)), "{what}: a proposal");
        assert!(m.e.committed_head_missing_links().0.contains(&A3), "{what}: asked for");
        learn(&mut m, &[(A3, 3, A2), (A2, 2, C)], &[]);
        assert_eq!(m.e.committed_head_conflict().is_some(), known == X, "{what}");
        assert_eq!(m.e.committed_head_verdict(FIVE) == ChVerdict::Allow, known == A2, "{what}");
    }
}

/// A commit placed while no other was known, then a later one above a gap,
/// with its header: its child is voted for in the running node, since it is
/// shown to stand on that commit. After a start it waits: the marker alone does
/// not say how its commit was placed. In both the missing headers are asked for
/// and decide: another chain below the later commit is the conflict.
#[test]
fn a_later_commit_above_a_gap_holds_the_votes_until_it_is_shown() {
    for (start, below) in [(false, C), (false, b(0x02)), (true, C), (true, b(0x02))] {
        let what = format!("after a start {start}, below it {below}");
        let gap = [(FIVE, 5, A4), (A4, 4, A3)];
        let mut m = member(1);
        assert_eq!(placed(&m), Some(C), "{what}");
        if start {
            m = restarted(&m, &[(C, 1, b(0x01))]);
            // What the service says at a start.
            m.e.show_placed_commit();
        }
        learn(&mut m, &gap, &[(4, A4)]);
        assert_eq!(m.e.committed_head(), crate::CommittedHead::Known { hash: A4, height: 4 }, "{what}");
        assert_eq!(placed(&m), Some(C), "{what}");
        assert!(matches!(m.e.committed_head_verdict(FIVE), ChVerdict::Wait(_)), "{what}: a vote");
        assert!(matches!(m.e.committed_head_child_verdict(A4), ChVerdict::Wait(_)), "{what}: a proposal");
        for (hash, height, parent) in [(A3, 3, A2), (A2, 2, below)] {
            assert_eq!(m.e.committed_head_missing_link(), Some(hash), "{what}: asked for");
            assert!(m.e.committed_head_conflict().is_none(), "{what}");
            m.e.note_header_link(hash, height, parent).expect("link");
        }
        assert_eq!(m.e.committed_head_conflict().is_some(), below != C, "{what}");
        assert_eq!(m.e.committed_head_verdict(FIVE) == ChVerdict::Allow, below == C, "{what}");
        assert_eq!(placed(&m), Some(if below == C { A4 } else { C }), "{what}");
    }
}

/// A placed commit without a certificate of its own counts with the view of the
/// later one that covers it, not with its header's: a commit certified between
/// the two holds nothing, one certified after both does. The headers from a
/// later commit down to it decide on that one.
#[test]
fn a_covered_commit_counts_with_the_view_of_the_certificate_that_covers_it() {
    for (view, holds) in [(7, false), (10, true)] {
        let six = b(0x56);
        let (mut e, sks, vs, rx) = engine(1, true, VoteRules::PROFILE1);
        e.set_genesis_block(b(0x01));
        e.enable_committed_head_rule();
        let mut m = Member { e, sks, vs, rx };
        m.e.remember_header_view(FIVE, 5);
        learn(&mut m, &[(FIVE, 5, A4)], &[]);
        let anchor = m.commit(9, b(0x5a));
        m.e.note_verified_commit(FIVE, anchor).expect("the block the anchor covers");
        assert_eq!(placed(&m), Some(FIVE));
        learn(&mut m, &[], &[(view, X)]);
        assert_eq!(m.e.committed_head_child_verdict(FIVE) == ChVerdict::Allow, !holds, "view {view}");
        assert!(m.e.committed_head_conflict().is_none(), "view {view}");
        learn(&mut m, &[(six, 6, FIVE)], &[(12, six)]);
        assert_eq!(m.e.committed_head_conflict().is_some(), holds, "view {view}: not between them");
        assert_eq!(placed(&m), Some(if holds { FIVE } else { six }), "view {view}");
    }
}

/// Nothing placed and no certificate that covers anything here: a commit
/// without its header holds the votes, also for a later commit, until its own
/// header or those below the later one decide. The views go on.
#[test]
fn without_a_placed_commit_a_waiting_one_holds_the_votes_until_a_header_decides() {
    for known in [A4, X] {
        let (mut e, sks, vs, rx) = engine(1, true, VoteRules::PROFILE1);
        e.set_genesis_block(b(0x01));
        e.enable_committed_head_rule();
        let mut m = Member { e, sks, vs, rx };
        learn(&mut m, &[(FIVE, 5, b(0x72))], &[(7, known), (9, FIVE)]);
        assert!(matches!(m.e.committed_head_child_verdict(FIVE), ChVerdict::Wait(_)), "{known}");
        assert_eq!(placed(&m), None, "{known}");
        assert!(m.e.committed_head_missing_links().0.contains(&known), "{known}: asked for");
        m.e.advance_to_view(12).expect("the views go on");
        assert!(m.e.committed_head_conflict().is_none(), "{known}");
        // At the later one's height: another chain. Below it: placed first.
        m.e.note_header_link(known, if known == X { 5 } else { 3 }, C).expect("link");
        assert_eq!(m.e.committed_head_conflict().is_some(), known == X, "{known}");
    }
}

/// The certificate that covers a placed commit stands in only while its own is
/// not here. A commit certified between the two is kept without holding
/// anything; when the own certificate comes it holds the votes, and the later
/// commit, linked down to the placed one without it, is the conflict. The same
/// in every order.
#[test]
fn the_own_certificate_of_a_placed_commit_counts_as_soon_as_it_is_here() {
    let anchor = b(0x5a);
    for order in [["known", "own", "header"], ["own", "known", "header"], ["header", "own", "known"], ["known", "header", "own"]] {
        let (mut e, sks, vs, rx) = engine(1, true, VoteRules::PROFILE1);
        e.set_genesis_block(b(0x01));
        e.enable_committed_head_rule();
        let mut m = Member { e, sks, vs, rx };
        learn(&mut m, &[(FIVE, 5, A4)], &[]);
        let covers = m.commit(9, anchor);
        m.e.note_verified_commit(FIVE, covers.clone()).expect("the block it covers");
        m.e.note_verified_commit(anchor, covers).expect("noted");
        for (at, step) in order.into_iter().enumerate() {
            assert!(m.e.committed_head_conflict().is_none(), "{order:?} before {step}");
            match step {
                "known" => learn(&mut m, &[], &[(7, X)]),
                "own" => learn(&mut m, &[], &[(5, FIVE)]),
                _ => learn(&mut m, &[(anchor, 6, FIVE)], &[]),
            }
            if at == 0 && step == "known" {
                assert_eq!(m.e.commit_passed_over(), None, "{order:?}: holds nothing");
            }
            if at == 1 && order[2] == "header" {
                assert!(matches!(m.e.committed_head_child_verdict(FIVE), ChVerdict::Wait(_)), "{order:?}: holds");
            }
        }
        assert_eq!(m.e.committed_head_conflict().map(|found| found.other.0), Some(X), "{order:?}");
    }
}

/// What a member has after a restart: the marker's commit, the checkpoint's and
/// the lock, and the headers its execution layer holds.
fn restarted(m: &Member, links: &[(B256, u64, B256)]) -> Member {
    let (mut e, sks, vs, rx) = engine(1, true, VoteRules::PROFILE1);
    e.set_genesis_block(b(0x01));
    e.enable_committed_head_rule();
    if let Some((hash, height, qc)) = m.e.placed_commit().filter(|(hash, _, qc)| qc.block_hash == *hash) {
        e.restore_placed_commit(hash, height, qc.clone());
        e.note_verified_commit(hash, qc.clone()).expect("the marker's");
    }
    let (kept, lock) = (m.e.checkpoint_commit().clone(), m.e.persistable_lock().clone());
    e.round_state.update_locked_qc(&lock);
    for qc in [kept, lock].into_iter().filter(|qc| qc.view > 0) {
        e.note_verified_commit(qc.block_hash, qc).expect("the checkpoint's");
    }
    let mut m = Member { e, sks, vs, rx };
    learn(&mut m, links, &[]);
    m
}

/// A block committed in view 5 has a certificate of view 12, another one was
/// committed in view 10: the conflict, with a restart after the first of the
/// three or before the last. Where the header shows that one above the block its
/// commit of view 5 is not needed.
#[test]
fn a_commit_between_two_certificates_of_one_block_is_found_over_a_restart() {
    let base = (C, 3, b(0x02));
    for (order, stop) in [([5, 10, 12], 1), ([5, 12, 10], 1), ([5, 10, 12], 2), ([5, 12, 10], 2), ([12, 5, 10], 2)] {
        for header in [false, true] {
            let what = format!("{order:?}, stopped after {stop}, header {header}");
            let links = [base, (A2, 4, C)];
            let links = &links[..if header { 2 } else { 1 }];
            let (mut e, sks, vs, rx) = engine(1, true, VoteRules::PROFILE1);
            e.set_genesis_block(b(0x01));
            e.enable_committed_head_rule();
            let mut m = Member { e, sks, vs, rx };
            learn(&mut m, links, &[]);
            let mut seen = Vec::new();
            for (at, view) in order.into_iter().enumerate() {
                if at == stop {
                    m = restarted(&m, links);
                }
                let block = if view == 10 { A2 } else { C };
                learn(&mut m, &[], &[(view, block)]);
                let qc = m.commit(view, block);
                m.e.round_state.update_locked_qc(&qc);
                m.e.round_state.restore_last_commit(qc);
                seen.push(view);
                let shown = seen.contains(&10) && seen.contains(&12) && (header || seen.contains(&5));
                assert_eq!(m.e.committed_head_conflict().is_some(), shown, "{what}, after {view}");
            }
            let found = m.e.committed_head_conflict().expect(&what);
            let mut sides = [(found.head.0, found.head_qc.as_ref().map_or(0, |qc| qc.view)), (found.other.0, found.other_qc.view)];
            sides.sort_by_key(|(_, view)| *view);
            assert_eq!(sides, [(A2, 10), (C, 12)], "{what}");
            assert_eq!(found.first_view, (!header).then_some((C, 5)), "{what}");
        }
    }
}

/// A verified commit whose header is missing raises the lock that goes to the
/// disk with the next signature: a member that has forgotten the commit itself
/// after a restart gives no vote for a block beside it on an earlier certificate.
#[test]
fn a_commit_without_its_header_is_covered_by_the_lock_on_disk() {
    for learned in [true, false] {
        let me = follower_of(&[5]);
        let mut before = member(me);
        if learned {
            learn(&mut before, &[], &[(4, X)]);
        }
        let lock = before.e.lock_for_log();
        assert_eq!(lock.view, if learned { 4 } else { 2 });
        let mut m = member(me);
        m.e.round_state.update_locked_qc(&lock);
        m.e.note_header_link(A2, 2, C).expect("link");
        m.e.remember_header_view(A2, 5);
        m.e.remember_parent(A2, C);
        let justify = prepare_qc(&m.e, &m.sks, &m.vs, 2, C);
        let _ = propose(&mut m.e, &m.sks, 5, A2, justify);
        m.e.process_event(ConsensusEvent::BlockImported(A2)).expect("the import");
        m.e.process_event(ConsensusEvent::BlockDurable(A2)).expect("durable");
        assert_eq!(votes_for(&outputs(&mut m.rx), A2), usize::from(!learned), "learned {learned}");
    }
}

/// A block certified again with no other commit between is ordinary, and so is
/// a later commit above it.
#[test]
fn a_block_certified_again_is_no_conflict() {
    for views in [[5, 12], [12, 5]] {
        let mut m = member(1);
        learn(&mut m, &[(A2, 2, C)], &[(views[0], C), (views[1], C)]);
        assert!(m.e.committed_head_conflict().is_none(), "{views:?}");
        assert_eq!(m.e.committed_head_child_verdict(C), ChVerdict::Allow, "{views:?}");
        learn(&mut m, &[], &[(14, A2)]);
        assert!(m.e.committed_head_conflict().is_none(), "{views:?}");
        assert_eq!(m.e.committed_head(), crate::CommittedHead::Known { hash: A2, height: 2 }, "{views:?}");
    }
}

/// An anchor above the marker, its headers whole: no vote on it waits, a block
/// on a branch that leaves below it is refused, and a commit there is the
/// conflict. The same when a start finds the two.
#[test]
fn an_anchor_above_the_marker_counts_as_any_verified_commit() {
    let (branch, on_branch) = (b(0x63), b(0x64));
    for start in [false, true] {
        let mut m = if start {
            let (mut e, sks, vs, rx) = engine(1, true, VoteRules::PROFILE1);
            e.set_genesis_block(b(0x01));
            e.enable_committed_head_rule();
            let mut m = Member { e, sks, vs, rx };
            let marker = m.commit(2, C);
            m.e.restore_placed_commit(C, 1, marker);
            learn(&mut m, &[(C, 1, b(0x01))], &[(2, C)]);
            m
        } else {
            member(1)
        };
        learn(&mut m, &[(A4, 4, A3), (A3, 3, A2), (A2, 2, C)], &[(6, A4)]);
        if start {
            m.e.show_placed_commit();
        }
        assert_eq!(m.e.committed_head_child_verdict(A4), ChVerdict::Allow, "start {start}");
        learn(&mut m, &[(branch, 3, A2), (on_branch, 4, branch)], &[]);
        for block in [branch, on_branch] {
            assert!(matches!(m.e.committed_head_verdict(block), ChVerdict::Refuse(_)), "start {start}: a vote");
            assert!(matches!(m.e.committed_head_child_verdict(block), ChVerdict::Refuse(_)), "start {start}: a proposal");
        }
        assert!(m.e.committed_head_conflict().is_none(), "start {start}: only blocks");
        learn(&mut m, &[], &[(9, on_branch)]);
        assert!(m.e.committed_head_conflict().is_some(), "start {start}");
    }
}
