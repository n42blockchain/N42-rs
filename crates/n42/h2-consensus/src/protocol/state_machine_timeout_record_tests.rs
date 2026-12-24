// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! An own Timeout goes out only once it is recorded, and a view this node
//! timed out of takes no vote from it, recorded or not.

use super::profile1_tests::{engine, follower_of, outputs, prepare_qc, propose, timeout, votes_for, Keys};
use super::*;
use crate::VoteRules;
use n42_h2_primitives::consensus::{PrepareQC, Vote};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

const VIEW: u64 = 6;
const BLOCK: B256 = B256::repeat_byte(0xB6);

/// A vote log whose Timeout records fail while told to.
#[derive(Debug, Default)]
struct Log {
    fails: AtomicBool,
    timeout: AtomicU64,
    lock: AtomicU64,
}

impl crate::vote_log::VoteLogWriter for Log {
    fn record_vote(&self, _view: u64, _lock: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
    }

    fn record_commit_vote(&self, _view: u64, _lock: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
    }

    fn record_timeout(&self, view: u64, _lock: &QuorumCertificate) -> ConsensusResult<()> {
        if self.fails.load(SeqCst) {
            return Err(ConsensusError::VoteLogFsync("injected".into()));
        }
        self.timeout.fetch_max(view, SeqCst);
        Ok(())
    }

    fn record_lock(&self, lock: &QuorumCertificate) -> ConsensusResult<()> {
        if self.fails.load(SeqCst) {
            return Err(ConsensusError::VoteLogFsync("injected".into()));
        }
        self.lock.fetch_max(lock.view, SeqCst);
        Ok(())
    }
}

struct Member {
    e: ConsensusEngine,
    sks: Keys,
    vs: ValidatorSet,
    rx: mpsc::Receiver<EngineOutput>,
    log: Arc<Log>,
}

/// Member `me`, in [`VIEW`], with nothing voted.
fn member(me: u32) -> Member {
    let (_, sks, vs, _) = engine(me, true, VoteRules::PROFILE1);
    let (tx, rx) = mpsc::channel(1024);
    let log = Arc::new(Log::default());
    let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
        me,
        sks[me as usize].clone(),
        EpochManager::new(vs.clone()),
        60_000,
        120_000,
        tx,
        VIEW,
        QuorumCertificate::genesis(),
        QuorumCertificate::genesis(),
        0,
        0,
        0,
        Arc::clone(&log) as Arc<dyn crate::vote_log::VoteLogWriter>,
    );
    e.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) });
    e.set_vote_rules(VoteRules::PROFILE1);
    Member { e, sks, vs, rx, log }
}

fn leader() -> u32 {
    (0..4).find(|i| *i != follower_of(&[VIEW]) && member(*i).e.is_current_leader()).expect("a leader")
}

impl Member {
    /// Two peers' Timeouts make this member join; the record does not hold.
    fn join_unrecorded(&mut self) {
        self.log.fails.store(true, SeqCst);
        let peers: Vec<u32> = (0..4).filter(|i| *i != self.e.my_index).collect();
        for (at, peer) in peers.into_iter().take(2).enumerate() {
            let joined = self.e.process_event(timeout(&self.e, &self.sks, VIEW, peer, QuorumCertificate::genesis()));
            assert_eq!(joined.is_err(), at == 1, "the second one joins, and its write fails");
        }
        self.log.fails.store(false, SeqCst);
        assert_eq!(self.e.round_state.phase(), Phase::TimedOut);
    }

    fn timeouts(&mut self) -> usize {
        let own = self.e.my_index;
        let sent = |o: &&EngineOutput| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(t)) if t.view == VIEW && t.sender == own);
        outputs(&mut self.rx).iter().filter(sent).count()
    }

    /// Whether the member votes for a proposal of `view` it can check.
    fn first_votes(&mut self, view: u64, block: B256) -> usize {
        self.e.remember_test_block(block, B256::repeat_byte(0x01), view);
        let _ = propose(&mut self.e, &self.sks, view, block, QuorumCertificate::genesis());
        let _ = self.e.process_event(ConsensusEvent::BlockChecked(block));
        let _ = self.e.process_event(ConsensusEvent::BlockImported(block));
        votes_for(&outputs(&mut self.rx), block)
    }

    fn commit_votes(&mut self) -> usize {
        let _ = self.e.process_event(ConsensusEvent::BlockImported(BLOCK));
        let _ = self.e.process_event(ConsensusEvent::BlockDurable(BLOCK));
        let qc = prepare_qc(&self.e, &self.sks, &self.vs, VIEW, BLOCK);
        let _ = self.e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: VIEW, block_hash: BLOCK, qc })));
        assert_eq!(self.e.locked_qc().view, VIEW, "the certificate is adopted either way");
        outputs(&mut self.rx).iter().filter(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::CommitVote(_)))).count()
    }

    /// As leader: proposes [`BLOCK`] and forms its PrepareQC; the own commit
    /// vote waits for the block to be durable.
    fn certify_own_block(&mut self) {
        self.e.remember_test_block(BLOCK, B256::repeat_byte(0x01), VIEW);
        self.e.process_event(ConsensusEvent::BlockReady(BLOCK, None)).expect("proposed");
        self.e.process_event(ConsensusEvent::OwnBlockVerdict { block_hash: BLOCK, valid: true }).expect("the own verdict");
        let message = self.e.signing_profile.vote_message(VIEW, BLOCK);
        let peers: Vec<u32> = (0..4).filter(|i| *i != self.e.my_index).collect();
        for voter in peers.into_iter().take(2) {
            let signature = self.e.signing_profile.sign(&self.sks[voter as usize], &message);
            let vote = Vote { view: VIEW, block_hash: BLOCK, voter, signature };
            self.e.process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote))).expect("a vote");
        }
        assert!(self.e.prepare_qc.is_some() && self.e.held_leader_commit.is_some());
    }
}

/// Announced again on leaving catch-up, the Timeout of a view already timed
/// out goes out only once its record holds.
#[test]
fn an_announced_timeout_is_recorded_before_it_is_sent() {
    let mut m = member(follower_of(&[VIEW]));
    m.join_unrecorded();
    m.log.fails.store(true, SeqCst);
    assert!(m.e.announce_view().is_err());
    assert_eq!((m.timeouts(), m.e.last_voted_view()), (0, 0));
    m.log.fails.store(false, SeqCst);
    assert!(m.e.announce_view().expect("the record holds"));
    assert_eq!((m.timeouts(), m.log.timeout.load(SeqCst)), (1, VIEW));
    assert_eq!((m.e.last_voted_view(), m.e.last_commit_voted_view()), (VIEW, VIEW));
}

#[test]
fn a_timed_out_view_takes_no_first_vote() {
    let me = follower_of(&[VIEW, VIEW + 1]);
    assert_eq!(member(me).first_votes(VIEW, BLOCK), 1, "it votes before the timeout");
    let mut m = member(me);
    m.join_unrecorded();
    assert_eq!((m.first_votes(VIEW, BLOCK), m.e.last_voted_view()), (0, 0));
    m.e.advance_to_view(VIEW + 1).expect("the next view");
    assert_eq!(m.first_votes(VIEW + 1, B256::repeat_byte(0xB7)), 1, "only the timed-out view is closed");
}

#[test]
fn a_timed_out_view_takes_no_commit_vote() {
    let me = follower_of(&[VIEW]);
    assert_eq!(member(me).commit_votes(), 1, "it votes before the timeout");
    let mut m = member(me);
    m.join_unrecorded();
    assert_eq!((m.commit_votes(), m.e.last_commit_voted_view()), (0, 0));
}

#[test]
fn a_timed_out_view_takes_no_commit_vote_of_its_leader() {
    let me = leader();
    for timed_out in [false, true] {
        let mut m = member(me);
        m.certify_own_block();
        if timed_out {
            m.join_unrecorded();
        }
        m.e.process_event(ConsensusEvent::BlockDurable(BLOCK)).expect("durable");
        assert_eq!(m.e.last_commit_voted_view(), if timed_out { 0 } else { VIEW });
    }
}

#[test]
fn a_timed_out_view_takes_no_proposal_reservation() {
    let me = leader();
    assert!(member(me).e.reserve_proposal().expect("the record holds"));
    let mut m = member(me);
    m.join_unrecorded();
    assert!(!m.e.reserve_proposal().expect("nothing to write"));
    assert_eq!(m.e.last_voted_view(), 0);
}

/// The answer to a Timeout of a view left goes out once the lock is on the disk;
/// where that write fails it is not used up.
#[test]
fn a_stale_timeout_is_answered_after_the_lock_is_written() {
    let me = follower_of(&[VIEW]);
    let mut m = member(me);
    m.e.on_timeout().expect("the record holds");
    assert_eq!(m.commit_votes(), 0, "timed out; the block of the lock is durable");
    m.log.lock.store(0, SeqCst);
    let peer = (0..4).find(|i| *i != me).expect("a peer");
    for fails in [true, false] {
        m.log.fails.store(fails, SeqCst);
        let answered = m.e.process_event(timeout(&m.e, &m.sks, VIEW - 1, peer, QuorumCertificate::genesis()));
        assert_eq!(answered.is_err(), fails);
        let sent = |o: &&EngineOutput| matches!(o, EngineOutput::SendToValidator(to, ConsensusMessage::Timeout(t)) if *to == peer && t.high_qc.view == VIEW);
        assert_eq!(outputs(&mut m.rx).iter().filter(sent).count(), usize::from(!fails), "fails: {fails}");
        assert_eq!(m.log.lock.load(SeqCst), if fails { 0 } else { VIEW });
    }
}

/// A halt after the reservation: the block of the view is not sealed.
#[test]
fn a_halted_leader_has_no_reservation() {
    let mut m = member(leader());
    assert!(m.e.reserve_proposal().expect("the record holds") && m.e.proposal_reserved(VIEW));
    m.e.halt_voting("test");
    assert!(!m.e.proposal_reserved(VIEW));
    assert!(!m.e.reserve_proposal().expect("nothing to write"));
}

/// The timer's next firing records the Timeout and sends it.
#[test]
fn the_next_firing_records_and_sends_the_timeout() {
    let mut m = member(follower_of(&[VIEW]));
    m.join_unrecorded();
    assert_eq!(m.timeouts(), 0);
    m.e.on_timeout().expect("the record holds");
    assert_eq!((m.timeouts(), m.log.timeout.load(SeqCst)), (1, VIEW));
}
