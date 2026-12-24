// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The lock on disk. Each signer of a commit holds a lock at or above it on
//! disk before its commit vote leaves:
//!
//! - the signers' locks keep a sibling of the commit below a quorum;
//! - a lock below the recorded commit-vote number is normal here (a Timeout
//!   raises that number, and an operator's floor stands beside it): such a
//!   member starts, and votes in both rounds.
//!
//! That a failed write lets no vote leave is in `state_machine_vote_retry_tests`
//! of the consensus crate; what a record without a readable lock does at the
//! start is in `persistence.rs`.

use std::path::Path;
use std::sync::Arc;

use alloy_primitives::{Address, B256};
use n42_h2_consensus::{
    ConsensusEngine, ConsensusEvent, EngineOutput, EpochManager, NoopVoteLog, TimeoutCollector, ValidatorInfo, ValidatorSet,
    VoteCollector, VoteLogWriter, VoteRules,
};
use n42_h2_node::start_rules::ElHead;
use n42_h2_node::{ConsensusStore, FloorStart};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_primitives::consensus::{ConsensusMessage, H2V4ChainIdentity, PrepareQC, Proposal, QuorumCertificate};
use tokio::sync::mpsc;

const ID: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x48) };
const K: B256 = B256::repeat_byte(0xA1);
const S: B256 = B256::repeat_byte(0xB1);

fn members(count: u8, faults: u32) -> (Vec<BlsSecretKey>, ValidatorSet) {
    let keys: Vec<BlsSecretKey> = (0..count).map(|i| BlsSecretKey::key_gen(&[0x30 + i; 32]).expect("key")).collect();
    let infos: Vec<ValidatorInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: key.public_key(), p2p_peer_id: None })
        .collect();
    (keys, ValidatorSet::new(&infos, faults))
}

struct Member {
    engine: ConsensusEngine,
    rx: mpsc::Receiver<EngineOutput>,
}

fn member(
    me: usize,
    keys: &[BlsSecretKey],
    set: &ValidatorSet,
    view: u64,
    lock: QuorumCertificate,
    (voted, commit_voted): (u64, u64),
    log: Arc<dyn VoteLogWriter>,
) -> Member {
    let (tx, rx) = mpsc::channel(4096);
    let mut engine = ConsensusEngine::with_recovered_state_and_vote_log(
        me as u32,
        keys[me].clone(),
        EpochManager::new(set.clone()),
        60_000,
        120_000,
        tx,
        view,
        lock,
        QuorumCertificate::genesis(),
        0,
        voted,
        commit_voted,
        log,
    );
    engine.enable_h2_v4_signing(ID);
    engine.set_vote_rules(VoteRules::PROFILE1);
    engine.set_genesis_block(ID.genesis_hash);
    Member { engine, rx }
}

impl Member {
    fn sent(&mut self) -> Vec<EngineOutput> {
        std::iter::from_fn(|| self.rx.try_recv().ok()).collect()
    }

    /// The first-round votes sent for `block` once it holds it and gets the
    /// proposal of `view`.
    fn votes(&mut self, keys: &[BlsSecretKey], view: u64, block: B256, parent: B256, justify: QuorumCertificate) -> usize {
        let e = &mut self.engine;
        let leader = e.leader_public_key_for_view(view).expect("a leader");
        let proposer = keys.iter().position(|key| key.public_key() == leader).expect("in the set");
        let message = e.signing_profile().proposal_message(view, block, &None);
        let proposal = Proposal {
            view,
            block_hash: block,
            justify_qc: justify,
            proposer: proposer as u32,
            signature: e.signing_profile().sign(&keys[proposer], &message),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };
        let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal)));
        e.remember_header_view(block, view);
        let _ = e.header_known(block, parent);
        let _ = e.process_event(ConsensusEvent::BlockImported(block));
        let _ = e.process_event(ConsensusEvent::BlockDurable(block));
        let is_vote = |o: &EngineOutput| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::Vote(v)) if v.block_hash == block);
        self.sent().iter().filter(|o| is_vote(o)).count()
    }
}

fn round1_qc(e: &ConsensusEngine, keys: &[BlsSecretKey], set: &ValidatorSet, view: u64, block: B256) -> QuorumCertificate {
    let message = e.signing_profile().vote_message(view, block);
    let mut votes = VoteCollector::new(view, block, set.len());
    for (i, key) in keys.iter().enumerate().take(set.quorum_size()) {
        votes.add_vote(i as u32, e.signing_profile().sign(key, &message)).expect("a vote");
    }
    votes.build_qc_with_profile_message(set, &message, e.signing_profile()).expect("a QC")
}

/// Seven members, two of them counted as voting for anything. K was committed
/// in view 1 with the locks of three others; two never heard of it. A sibling
/// S of K gets four votes, one below the quorum: each of the three refuses it
/// by its lock.
#[test]
fn the_signers_locks_keep_a_sibling_of_their_commit_below_the_quorum() {
    let (keys, set) = members(7, 2);
    assert_eq!(set.quorum_size(), 5);
    let (probe, view) = {
        let probe = member(0, &keys, &set, 1, QuorumCertificate::genesis(), (0, 0), Arc::new(NoopVoteLog));
        let view = probe.engine.view_after_tc(1);
        (probe, view)
    };
    let lock = round1_qc(&probe.engine, &keys, &set, 1, K);
    // Honest members that do not lead `view` (a leader votes by proposing).
    let leader = probe.engine.leader_public_key_for_view(view).expect("a leader");
    let honest: Vec<usize> = (0..7).filter(|i| keys[*i].public_key() != leader).take(5).collect();
    let (signers, unaware) = honest.split_at(3);
    let votes = |without: usize| -> usize {
        let of = |me: usize, lock: QuorumCertificate, voted: u64| {
            member(me, &keys, &set, view, lock, (voted, voted), Arc::new(NoopVoteLog)).votes(
                &keys,
                view,
                S,
                ID.genesis_hash,
                QuorumCertificate::genesis(),
            )
        };
        let any = 2;
        let signed: usize = signers
            .iter()
            .enumerate()
            .map(|(at, me)| of(*me, if at < without { QuorumCertificate::genesis() } else { lock.clone() }, 1))
            .sum();
        any + signed + unaware.iter().map(|me| of(*me, QuorumCertificate::genesis(), 0)).sum::<usize>()
    };
    assert_eq!(votes(0), 4, "below the quorum by the signers' locks");
    assert_eq!(votes(1), set.quorum_size(), "each of the three locks counts");
}

/// Several Timeouts put the recorded commit-vote number above the lock, an
/// operator's floor stands above it too. The member restarts from its files and votes in
/// both rounds in the next view.
#[test]
fn a_lock_below_the_commit_vote_number_starts_and_votes() {
    let (keys, set) = members(4, 1);
    for floor in [None, Some(9)] {
        let dir = tempfile::tempdir().expect("a dir");
        // A member that leads none of the views it votes in below.
        let probe = member(0, &keys, &set, 1, QuorumCertificate::genesis(), (0, 0), Arc::new(NoopVoteLog)).engine;
        let next = 12;
        let leader = probe.leader_public_key_for_view(next).expect("a leader");
        let me = (0..4).find(|i| keys[*i].public_key() != leader).expect("a follower");
        let lock = round1_qc(&probe, &keys, &set, 1, K);

        // First life: the lock of view 1, then Timeouts only, or the floor.
        {
            let store = open(dir.path());
            assert!(store.load().expect("load").is_none());
            let decided = store.floor_start(Some(floor.unwrap_or(0)), ElHead::GENESIS).expect("floor");
            let log: Arc<dyn VoteLogWriter> = Arc::new(store.vote_log().expect("log"));
            log.record_commit_vote(1, &lock).expect("the commit vote of view 1");
            let mut one = member(me, &keys, &set, 2, lock.clone(), (1, 1), Arc::clone(&log));
            if let (FloorStart::Floor(at), true) = (decided, floor.is_some()) {
                one.engine.set_vote_floor(at).expect("the floor");
            } else {
                for _ in 0..4 {
                    one.engine.on_timeout().expect("a Timeout");
                    let view = one.engine.current_view();
                    let tc = timeout_certificate(&one.engine, &keys, &set, view, &lock);
                    assert!(one.engine.adopt_embedded_tc(&tc).expect("the TC"));
                }
            }
        }

        // Second life, from the files alone.
        let store = open(dir.path());
        let back = store.load().expect("it starts").expect("a record");
        assert_eq!(back.locked_qc.view, 1);
        assert!(back.last_commit_voted_view.max(floor.unwrap_or(0)) > 1, "above the lock: {}", back.last_commit_voted_view);
        let log = Arc::new(store.vote_log().expect("log"));
        let voted = (back.last_voted_view, back.last_commit_voted_view);
        let mut two = member(me, &keys, &set, back.view, back.locked_qc, voted, log);
        // As every start does: the floor on disk applies again.
        if let FloorStart::Floor(at) = store.floor_start(None, ElHead::GENESIS).expect("floor") {
            two.engine.set_vote_floor(at).expect("the floor");
        }
        let tc = timeout_certificate(&two.engine, &keys, &set, next - 1, &lock);
        assert!(two.engine.adopt_embedded_tc(&tc).expect("the TC"));
        assert_eq!(two.engine.current_view(), next);
        let block = B256::repeat_byte(0xC1);
        assert_eq!(two.votes(&keys, next, block, K, lock.clone()), 1, "floor {floor:?}: the first-round vote");
        let qc = round1_qc(&two.engine, &keys, &set, next, block);
        let prepare = PrepareQC { view: next, block_hash: block, qc };
        two.engine.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(prepare))).expect("the PrepareQC");
        let commit_votes =
            two.sent().iter().filter(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::CommitVote(_)))).count();
        assert_eq!(commit_votes, 1, "floor {floor:?}: the commit vote");
        let record = store.vote_log().expect("log").read_record().expect("record");
        assert_eq!(record.locked_qc.map(|qc| qc.view), Some(next), "its lock went to disk with it");
    }
}

fn open(dir: &Path) -> ConsensusStore {
    ConsensusStore::open(dir).expect("a store")
}

fn timeout_certificate(
    e: &ConsensusEngine,
    keys: &[BlsSecretKey],
    set: &ValidatorSet,
    view: u64,
    high: &QuorumCertificate,
) -> n42_h2_primitives::consensus::TimeoutCertificate {
    let mut timeouts = TimeoutCollector::new(view, set.len());
    for (i, key) in keys.iter().enumerate().take(set.quorum_size()) {
        let signature = e.signing_profile().sign(key, &e.signing_profile().timeout_message(view));
        timeouts.add_timeout(i as u32, signature, high.clone()).expect("a timeout");
    }
    timeouts.build_tc_with_profile(set, e.signing_profile()).expect("a TC")
}
