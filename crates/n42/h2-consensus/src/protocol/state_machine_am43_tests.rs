// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM43 (`docs/MIXED_PRODUCTION_STANDARD.md`), interim rule 1: a validator
//! without its consensus journal votes and proposes only above an operator
//! floor (`--consensus.vote-floor`, 0 allowed); without one it abstains, and
//! either way its Timeouts still go out.

use std::sync::{Arc, Mutex};

use super::profile1_tests::{engine, follower_of, key, outputs, propose, timeout, votes_for, Keys};
use crate::protocol::vote_floor::VoteFloor;
use super::*;
use crate::protocol::quorum::VoteCollector;
use crate::{ValidatorInfo, VoteRules};
use alloy_primitives::Address;

/// A vote log that remembers the floors it was asked to persist.
#[derive(Debug, Default)]
struct FloorLog {
    floors: Mutex<Vec<u64>>,
    fail: std::sync::atomic::AtomicBool,
}

impl VoteLogWriter for FloorLog {
    fn record_vote(&self, _view: u64, _locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
    }

    fn record_commit_vote(&self, _view: u64, _locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
    }

    fn record_vote_floor(&self, floor: u64) -> ConsensusResult<()> {
        if self.fail.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(ConsensusError::VoteLogFsync("disk full".into()));
        }
        self.floors.lock().expect("floors").push(floor);
        Ok(())
    }
}

/// [`engine`] with a [`FloorLog`], Profile-1 rules, H2-v4 signing.
fn engine_with_log(me: u32) -> (ConsensusEngine, Keys, ValidatorSet, mpsc::Receiver<EngineOutput>, Arc<FloorLog>) {
    let sks: Keys = (0..4).map(|i| key(0x90 + i as u8)).collect();
    let infos: Vec<_> = sks
        .iter()
        .enumerate()
        .map(|(i, sk)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: sk.public_key(), p2p_peer_id: None })
        .collect();
    let vs = ValidatorSet::new(&infos, 1);
    let (tx, rx) = mpsc::channel(1024);
    let log = Arc::new(FloorLog::default());
    let mut e = ConsensusEngine::with_epoch_manager_and_vote_log(
        me,
        sks[me as usize].clone(),
        EpochManager::new(vs.clone()),
        60_000,
        120_000,
        tx,
        log.clone(),
    );
    e.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) });
    e.set_vote_rules(VoteRules::PROFILE1);
    (e, sks, vs, rx, log)
}

/// A prepare-domain QC for `(view, block)` signed by `signers`.
fn qc_by(e: &ConsensusEngine, sks: &Keys, vs: &ValidatorSet, view: u64, block: B256, signers: &[u32]) -> QuorumCertificate {
    let message = e.signing_profile.vote_message(view, block);
    let mut collector = VoteCollector::new(view, block, vs.len());
    for i in signers {
        collector.add_vote(*i, e.signing_profile.sign(&sks[*i as usize], &message)).expect("a vote");
    }
    collector.build_qc_with_profile_message(vs, &message, e.signing_profile).expect("a QC")
}

fn timeouts_sent(out: &[EngineOutput], view: u64) -> usize {
    out.iter()
        .filter(|o| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(t)) if t.view == view))
        .count()
}

fn sent_timeout(out: &[EngineOutput]) -> Option<n42_h2_primitives::consensus::TimeoutMessage> {
    out.iter().find_map(|o| match o {
        EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(t)) => Some(t.clone()),
        _ => None,
    })
}

/// Proposes `block` (child of `parent`) in `view`, has it checked, and
/// returns how many Round-1 votes this node sent for it.
fn vote_count(e: &mut ConsensusEngine, rx: &mut mpsc::Receiver<EngineOutput>, sks: &Keys, view: u64, block: B256, parent: B256, justify: QuorumCertificate) -> usize {
    let _ = outputs(rx);
    let _ = propose(e, sks, view, block, justify);
    e.remember_test_block(block, parent, view);
    let _ = e.process_event(ConsensusEvent::BlockImported(block));
    votes_for(&outputs(rx), block)
}

fn no_proposal(out: &[EngineOutput]) -> bool {
    !out.iter().any(|o| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::Proposal(_))))
}

/// Test (a): no journal and no floor. The node abstains: no vote, no
/// proposal even as the leader, and no Timeout, in any view.
#[test]
fn no_journal_and_no_floor_abstains_and_signs_nothing() {
    let me = follower_of(&[1, 7]);
    let others: Vec<u32> = (0..4).filter(|i| *i != me).collect();
    let x = B256::repeat_byte(0xA1);
    let (mut e, sks, vs, mut rx, log) = engine_with_log(me);
    e.abstain_without_floor();
    assert!(e.vote_floor().is_abstaining());
    assert_eq!(vote_count(&mut e, &mut rx, &sks, 1, B256::repeat_byte(0xA2), B256::ZERO, QuorumCertificate::genesis()), 0, "no vote in view 1");
    e.on_timeout().expect("the timer");
    assert!(outputs(&mut rx).is_empty(), "nothing goes out");
    assert!(!e.pacemaker().remaining().is_zero(), "the timer is armed again");

    let qc6 = qc_by(&e, &sks, &vs, 6, x, &others);
    e.advance_to_view(7).expect("view 7");
    assert_eq!(vote_count(&mut e, &mut rx, &sks, 7, B256::repeat_byte(0xA3), x, qc6), 0, "nor at a high view");
    e.on_timeout().expect("the timer");
    assert!(outputs(&mut rx).is_empty());
    assert!(log.floors.lock().expect("floors").is_empty(), "no floor recorded");

    // As the leader: no proposal.
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let (mut l, _, _, mut lrx, _) = engine_with_log(probe.leader_index_for_view(1));
    l.abstain_without_floor();
    l.process_event(ConsensusEvent::BlockReady(B256::repeat_byte(0xA4), None)).expect("the block");
    assert!(no_proposal(&outputs(&mut lrx)), "no proposal while abstaining");
}

/// Test (b): no journal with floor 0 (a key that never signed, a fresh
/// fleet): votes from view 1, and the leader of view 1 proposes.
#[test]
fn no_journal_with_floor_zero_votes_from_view_one() {
    let me = follower_of(&[1]);
    let (mut e, sks, _, mut rx, log) = engine_with_log(me);
    e.abstain_without_floor();
    e.set_vote_floor(0).expect("floor 0");
    assert_eq!(*e.vote_floor(), VoteFloor::At(0));
    assert_eq!(*log.floors.lock().expect("floors"), vec![0], "persisted");
    assert_eq!(vote_count(&mut e, &mut rx, &sks, 1, B256::repeat_byte(0xB1), B256::ZERO, QuorumCertificate::genesis()), 1);

    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let (mut l, _, _, mut lrx, _) = engine_with_log(probe.leader_index_for_view(1));
    l.set_vote_floor(0).expect("floor 0");
    l.process_event(ConsensusEvent::BlockReady(B256::repeat_byte(0xB2), None)).expect("the block");
    assert!(!no_proposal(&outputs(&mut lrx)), "the view-1 leader proposes");
}

/// Test (c): no journal with floor F: no vote and no proposal at or below
/// F, Timeouts all the same; a vote at F + 1. A floor whose write fails does
/// not take effect.
#[test]
fn no_journal_with_floor_f_votes_nowhere_at_or_below_it() {
    const F: u64 = 6;
    let me = follower_of(&[F, F + 1]);
    let others: Vec<u32> = (0..4).filter(|i| *i != me).collect();
    let x = B256::repeat_byte(0xC1);
    let (mut e, sks, vs, mut rx, log) = engine_with_log(me);
    log.fail.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(e.set_vote_floor(F).is_err());
    assert_eq!(*e.vote_floor(), VoteFloor::Off, "not in effect unpersisted");
    e.abstain_without_floor();
    log.fail.store(false, std::sync::atomic::Ordering::Relaxed);
    e.set_vote_floor(F).expect("the floor");

    let qc = qc_by(&e, &sks, &vs, F - 2, x, &others);
    e.advance_to_view(F).expect("view F");
    assert_eq!(vote_count(&mut e, &mut rx, &sks, F, B256::repeat_byte(0xC2), x, qc.clone()), 0, "no vote at F");
    e.on_timeout().expect("the timer");
    assert_eq!(timeouts_sent(&outputs(&mut rx), F), 1, "the Timeout goes out at the floor");
    for sender in &others {
        let _ = e.process_event(timeout(&e, &sks, F, *sender, qc.clone()));
    }
    assert_eq!(e.current_view(), F + 1, "the TC moves it past the floor");
    assert_eq!(vote_count(&mut e, &mut rx, &sks, F + 1, B256::repeat_byte(0xC3), x, qc), 1, "a vote at F + 1");

    // The leader of a view at or below its floor proposes nothing.
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let (mut l, _, _, mut lrx, _) = engine_with_log(probe.leader_index_for_view(1));
    l.set_vote_floor(1).expect("floor 1");
    l.process_event(ConsensusEvent::BlockReady(B256::repeat_byte(0xC4), None)).expect("the block");
    assert!(no_proposal(&outputs(&mut lrx)), "no proposal at the floor");
}

/// Test (d): a higher floor wins: a lower one never replaces it, abstaining
/// does not replace it, and the journal's voted views bind beside it.
#[test]
fn a_higher_floor_wins_and_composes_with_the_watermarks() {
    let me = follower_of(&[4, 9]);
    let x = B256::repeat_byte(0xD1);
    let (mut e, sks, vs, mut rx, log) = engine_with_log(me);
    e.set_vote_floor(8).expect("the journal's floor");
    e.set_vote_floor(3).expect("a lower operator floor");
    assert_eq!(*e.vote_floor(), VoteFloor::At(8), "never lowered");
    e.abstain_without_floor();
    assert_eq!(*e.vote_floor(), VoteFloor::At(8), "abstaining does not replace a floor");
    assert_eq!(*log.floors.lock().expect("floors"), vec![8, 8]);

    let qc = super::profile1_tests::prepare_qc(&e, &sks, &vs, 1, x);
    e.advance_to_view(4).expect("view 4");
    assert_eq!(vote_count(&mut e, &mut rx, &sks, 4, B256::repeat_byte(0xD2), x, qc.clone()), 0, "4 <= floor 8");
    e.advance_to_view(9).expect("view 9");
    assert_eq!(vote_count(&mut e, &mut rx, &sks, 9, B256::repeat_byte(0xD3), x, qc), 1, "9 > floor 8");

    // A recovered watermark above the floor still binds: may_vote_in needs both.
    let mut round = RoundState::from_snapshot(12, QuorumCertificate::genesis(), QuorumCertificate::genesis(), 0, 11, 11);
    *round.vote_floor_mut() = VoteFloor::At(5);
    assert!(!round.may_vote_in(11) && !round.may_commit_vote_in(11), "the watermark binds above the floor");
    assert!(round.may_vote_in(12) && round.may_commit_vote_in(12));
}

/// n = 4 with this node needed for quorum: one member is down, so the
/// fleet is two journalled members and this one. While it abstains no TC forms,
/// collected floor or not. An operator's floor is the way out: under it the
/// node casts no vote, and its Timeout completes the TC.
#[test]
fn more_than_f_abstaining_or_stopped_members_form_no_tc_until_an_operators_floor() {
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let view = 5u64;
    let (w_idx, d_idx) = (0..4u32)
        .flat_map(|w| (0..4u32).map(move |d| (w, d)))
        .find(|(w, d)| w != d && ![*w, *d].contains(&probe.leader_index_for_view(view)))
        .expect("a W and a D leading neither view");
    let live: Vec<u32> = (0..4).filter(|i| *i != w_idx && *i != d_idx).collect();
    let (a_idx, b_idx) = (live[0], live[1]);
    let x = B256::repeat_byte(0xE1);

    let (mut w, sks, vs, mut wrx, _) = engine_with_log(w_idx);
    w.abstain_without_floor();
    w.advance_to_view(view).expect("the fleet's view");
    let qc = qc_by(&w, &sks, &vs, view - 1, x, &live.iter().copied().chain([d_idx]).collect::<Vec<_>>());

    let (mut a, _, _, _arx) = engine(a_idx, true, VoteRules::PROFILE1);
    // AM48 1.1: the lock is raised once the node is above it.
    a.advance_to_view(view).expect("view");
    assert!(a.adopt_qc(&qc));
    a.on_timeout().expect("A's timer");
    a.process_event(timeout(&a, &sks, view, b_idx, qc)).expect("B's timeout");
    assert_eq!(a.current_view(), view, "A and B alone form no TC");

    let _ = outputs(&mut wrx);
    w.on_timeout().expect("W's timer");
    assert!(sent_timeout(&outputs(&mut wrx)).is_none(), "abstaining");
    w.set_vote_floor(view + 1).expect("the operator's floor");
    w.on_timeout().expect("W's timer");
    let w_timeout = sent_timeout(&outputs(&mut wrx)).expect("W's Timeout");
    a.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(w_timeout))).expect("W's timeout");
    assert_eq!(a.current_view(), view + 1, "the TC formed with W's Timeout");
}

/// Every other road a member signs by without being asked for a vote: the
/// leader of the next view on a TC it formed, the announcement of its view, and
/// the answer to a Timeout of a view that is over.
#[test]
fn an_abstaining_member_signs_on_no_road() {
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let me = probe.leader_index_for_view(2);
    let others: Vec<u32> = (0..4).filter(|i| *i != me).collect();
    let own = |out: &[EngineOutput]| {
        out.iter()
            .filter(|out| match out {
                EngineOutput::BroadcastMessage(message) | EngineOutput::SendToValidator(_, message) => match message {
                    ConsensusMessage::Timeout(m) => m.sender == me,
                    ConsensusMessage::NewView(m) => m.leader == me,
                    ConsensusMessage::Vote(m) => m.voter == me,
                    ConsensusMessage::CommitVote(m) => m.voter == me,
                    ConsensusMessage::Proposal(m) => m.proposer == me,
                    _ => false,
                },
                _ => false,
            })
            .count()
    };
    for abstaining in [false, true] {
        let (mut e, sks, _, mut rx, _) = engine_with_log(me);
        if abstaining {
            e.abstain_without_floor();
        }
        for i in &others {
            e.process_event(timeout(&e, &sks, 1, *i, QuorumCertificate::genesis())).expect("a Timeout");
        }
        assert_eq!(e.current_view(), 2, "by the others' TC");
        assert_eq!(own(&outputs(&mut rx)) > 0, !abstaining, "as the leader of view 2");
        assert_eq!(e.announce_view().expect("announced"), !abstaining);
        assert_eq!(own(&outputs(&mut rx)) > 0, !abstaining, "its view");
        e.process_event(timeout(&e, &sks, 1, others[0], QuorumCertificate::genesis())).expect("a late one");
        e.on_timeout().expect("the timer");
        assert_eq!(own(&outputs(&mut rx)) > 0, !abstaining, "a late Timeout and the timer");
    }
    // A view it timed out in before: its Timeout does not go out again.
    let (mut e, _, _, mut rx, _) = engine_with_log(me);
    e.on_timeout().expect("the timer");
    assert_eq!(own(&outputs(&mut rx)), 1, "its Timeout");
    e.abstain_without_floor();
    assert!(!e.announce_view().expect("announced"));
    assert_eq!(own(&outputs(&mut rx)), 0, "nothing again");
}

/// A vote log that does not know collected floors keeps its member abstaining.
#[test]
fn a_vote_log_that_cannot_record_a_collected_floor_ends_no_abstention() {
    let (mut engine, _, _, _rx, log) = engine_with_log(1);
    engine.abstain_without_floor();
    assert!(engine.take_collected_floor(30, 0).is_err());
    assert!(engine.vote_floor().is_abstaining());
    assert!(log.floors.lock().expect("floors").is_empty(), "nothing recorded");
}
