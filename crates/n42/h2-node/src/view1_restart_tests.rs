// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A restart while the chain is still in view 1 of a fresh genesis restores
//! the lock and both vote watermarks.
//!
//! gov5 had the defect this pins: its restore ran only when the persisted
//! view was above the engine's start view (1), so a member that had voted
//! and commit-voted in view 1 came back unlocked with both watermarks at 0,
//! free to vote for a conflicting block. Here the journal is written by a
//! real engine voting in view 1, the store is reopened as a restart reopens
//! it, and the engine is rebuilt the way `h2_validator` builds it.

use std::sync::Arc;

use alloy_primitives::{Address, B256};
use n42_h2_consensus::{
    ConsensusEngine, ConsensusError, ConsensusEvent, ConsensusResult, EngineOutput, EpochManager, ValidatorInfo, ValidatorSet, VoteCollector,
    VoteLogWriter, VoteRules,
};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_primitives::consensus::{
    ConsensusMessage, H2V4ChainIdentity, PrepareQC, Proposal, QuorumCertificate, TimeoutMessage,
};
use tokio::sync::mpsc;

use crate::persistence::{ConsensusCheckpoint, ConsensusStore};

const ID: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 1143, genesis_hash: B256::repeat_byte(0x43) };
const BASE_TIMEOUT_MS: u64 = 60_000;
const MAX_TIMEOUT_MS: u64 = 120_000;
/// Block A, voted and commit-voted in view 1.
const A: B256 = B256::repeat_byte(0xA1);
/// A', a second view-1 block.
const A_PRIME: B256 = B256::repeat_byte(0xA2);
/// B, a next-view block that does not extend A.
const B: B256 = B256::repeat_byte(0xB2);

fn keys() -> (Vec<BlsSecretKey>, ValidatorSet) {
    let keys: Vec<BlsSecretKey> = (0..4u8).map(|i| BlsSecretKey::key_gen(&[0x60 + i; 32]).expect("key")).collect();
    let infos: Vec<ValidatorInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: k.public_key(), p2p_peer_id: None })
        .collect();
    (keys, ValidatorSet::new(&infos, 1))
}

fn leader_of(e: &ConsensusEngine, keys: &[BlsSecretKey], view: u64) -> usize {
    let leader = e.leader_public_key_for_view(view).expect("a leader");
    keys.iter().position(|k| k.public_key() == leader).expect("the leader is in the set")
}

/// A validator that leads neither view 1 nor the view after view 1's TC.
fn follower(keys: &[BlsSecretKey], set: &ValidatorSet) -> u32 {
    let (tx, _rx) = mpsc::channel(16);
    let mut probe = ConsensusEngine::new(0, keys[0].clone(), set.clone(), BASE_TIMEOUT_MS, MAX_TIMEOUT_MS, tx);
    probe.enable_h2_v4_signing(ID);
    let leaders = [leader_of(&probe, keys, 1), leader_of(&probe, keys, probe.view_after_tc(1))];
    (0..4u32).find(|i| !leaders.contains(&(*i as usize))).expect("a follower of views 1 and 2")
}

/// A prepare-domain QC for `(view, block)` signed by three of the four.
fn prepare_qc(e: &ConsensusEngine, keys: &[BlsSecretKey], set: &ValidatorSet, view: u64, block: B256) -> QuorumCertificate {
    let profile = e.signing_profile();
    let message = profile.vote_message(view, block);
    let mut collector = VoteCollector::new(view, block, set.len());
    for i in 0..3u32 {
        collector.add_vote(i, profile.sign(&keys[i as usize], &message)).expect("a vote");
    }
    collector.build_qc_with_profile_message(set, &message, profile).expect("a QC")
}

/// The view's leader's proposal of `block` justified by `justify`.
fn proposal(e: &ConsensusEngine, keys: &[BlsSecretKey], view: u64, block: B256, justify: QuorumCertificate) -> ConsensusMessage {
    let proposer = leader_of(e, keys, view);
    let message = e.signing_profile().proposal_message(view, block, &None);
    ConsensusMessage::Proposal(Proposal {
        view,
        block_hash: block,
        justify_qc: justify,
        proposer: proposer as u32,
        signature: e.signing_profile().sign(&keys[proposer], &message),
        prepare_qc: None,
        tx_root_hash: None,
        validator_changes: None,
    })
}

/// Delivers `block`'s proposal, its import and its durability (parent
/// `parent`, header view `view`). Returns how the engine took the proposal:
/// refusals are what some cases expect.
fn deliver(
    e: &mut ConsensusEngine,
    keys: &[BlsSecretKey],
    view: u64,
    block: B256,
    parent: B256,
    justify: QuorumCertificate,
) -> ConsensusResult<()> {
    let message = proposal(e, keys, view, block, justify);
    let taken = e.process_event(ConsensusEvent::Message(message));
    e.remember_parent(block, parent);
    e.remember_header_view(block, view);
    let _ = e.process_event(ConsensusEvent::BlockImported(block));
    // Profile 1 commit-votes only on a block durable here.
    let _ = e.process_event(ConsensusEvent::BlockDurable(block));
    taken
}

/// `sender`'s Timeout for `view` carrying `high_qc`.
fn timeout(e: &ConsensusEngine, keys: &[BlsSecretKey], view: u64, sender: u32, high_qc: QuorumCertificate) -> ConsensusEvent {
    let message = e.signing_profile().timeout_message(view);
    ConsensusEvent::Message(ConsensusMessage::Timeout(TimeoutMessage {
        view,
        high_qc,
        sender,
        signature: e.signing_profile().sign(&keys[sender as usize], &message),
    }))
}

fn outputs(rx: &mut mpsc::Receiver<EngineOutput>) -> Vec<EngineOutput> {
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

fn votes_for(out: &[EngineOutput], block: B256) -> usize {
    out.iter()
        .filter(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::Vote(v)) if v.block_hash == block))
        .count()
}

fn commit_votes_for(out: &[EngineOutput], block: B256) -> usize {
    out.iter()
        .filter(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::CommitVote(v)) if v.block_hash == block))
        .count()
}

/// The first life: a fresh store, a real engine journalling through the
/// store's vote log votes for A in view 1 and, on A's `PrepareQC`, commit-votes
/// and locks on it. Then the process dies (everything is dropped) before any
/// checkpoint is written. Returns the view-1 lock.
fn first_life(dir: &std::path::Path, keys: &[BlsSecretKey], set: &ValidatorSet, me: u32, rules: VoteRules) -> QuorumCertificate {
    let store = ConsensusStore::open(dir).expect("open a fresh store");
    assert_eq!(store.load().expect("load"), None, "a fresh directory recovers nothing");
    let vote_log: Arc<dyn VoteLogWriter> = Arc::new(store.vote_log().expect("the vote log"));
    let (tx, mut rx) = mpsc::channel(1024);
    let mut e = ConsensusEngine::with_epoch_manager_and_vote_log(
        me,
        keys[me as usize].clone(),
        EpochManager::new(set.clone()),
        BASE_TIMEOUT_MS,
        MAX_TIMEOUT_MS,
        tx,
        vote_log,
    );
    e.enable_h2_v4_signing(ID);
    e.set_vote_rules(rules);
    assert_eq!(e.current_view(), 1, "a fresh engine starts in view 1");

    deliver(&mut e, keys, 1, A, B256::ZERO, QuorumCertificate::genesis()).expect("A's proposal");
    assert_eq!(votes_for(&outputs(&mut rx), A), 1, "{rules:?}: the R1 vote for A in view 1");
    assert_eq!(e.last_voted_view(), 1);

    let lock = prepare_qc(&e, keys, set, 1, A);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: A, qc: lock.clone() })))
        .expect("A's PrepareQC");
    assert_eq!(commit_votes_for(&outputs(&mut rx), A), 1, "{rules:?}: the commit vote for A in view 1");
    assert_eq!(e.last_commit_voted_view(), 1);
    assert_eq!((e.locked_qc().view, e.locked_qc().block_hash), (1, A), "locked on A");
    lock
}

/// The restart: reopen the store, load, check the recovered state, build the
/// engine as `h2_validator` does and check that it keeps view 1's promises.
fn restart(dir: &std::path::Path, keys: &[BlsSecretKey], set: &ValidatorSet, me: u32, rules: VoteRules, lock: &QuorumCertificate) {
    let store = ConsensusStore::open(dir).expect("reopen the store");
    let vote_log: Arc<dyn VoteLogWriter> = Arc::new(store.vote_log().expect("the vote log"));
    let recovered = store.load().expect("load").expect("a journal that voted in view 1 is recovered");
    assert_eq!(recovered.last_voted_view, 1, "{rules:?}: R1 watermark");
    assert_eq!(recovered.last_commit_voted_view, 1, "{rules:?}: R2 watermark");
    assert_eq!((recovered.locked_qc.view, recovered.locked_qc.block_hash), (1, A), "{rules:?}: the view-1 lock");
    assert_eq!(&recovered.locked_qc, lock, "{rules:?}: the very QC that was locked on");
    assert!(recovered.view >= 1, "{rules:?}: view {}", recovered.view);

    let (tx, mut rx) = mpsc::channel(1024);
    let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
        me,
        keys[me as usize].clone(),
        EpochManager::new(set.clone()),
        BASE_TIMEOUT_MS,
        MAX_TIMEOUT_MS,
        tx,
        recovered.view,
        recovered.locked_qc,
        recovered.last_committed_qc,
        recovered.consecutive_timeouts,
        recovered.last_voted_view,
        recovered.last_commit_voted_view,
        vote_log,
    );
    e.enable_h2_v4_signing(ID);
    e.set_vote_rules(rules);
    assert_eq!((e.locked_qc().view, e.locked_qc().block_hash), (1, A), "{rules:?}: the engine holds the view-1 lock");
    assert_eq!(e.last_voted_view(), 1, "{rules:?}: the engine's R1 watermark");
    assert_eq!(e.last_commit_voted_view(), 1, "{rules:?}: the engine's R2 watermark");
    assert!(e.current_view() >= 1);
    let _ = outputs(&mut rx);

    // (a) A second view-1 block: no second view-1 vote, no second commit vote.
    let _ = deliver(&mut e, keys, 1, A_PRIME, B256::ZERO, QuorumCertificate::genesis());
    let qc_a_prime = prepare_qc(&e, keys, set, 1, A_PRIME);
    let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC {
        view: 1,
        block_hash: A_PRIME,
        qc: qc_a_prime,
    })));
    let out = outputs(&mut rx);
    assert_eq!(votes_for(&out, A_PRIME), 0, "{rules:?}: no second R1 vote in view 1: {out:?}");
    assert_eq!(commit_votes_for(&out, A_PRIME), 0, "{rules:?}: no second commit vote in view 1: {out:?}");
    assert_eq!(e.last_voted_view(), 1);

    // (b) The next view, reached the way a member reaches it without a
    // commit: a timeout certificate from the other three, carrying genesis
    // as their high QC. B on genesis, justified by the genesis QC (below the
    // lock), conflicts with the lock and is not voted for.
    let next = e.view_after_tc(1);
    for sender in (0..4u32).filter(|i| *i != me) {
        e.process_event(timeout(&e, keys, 1, sender, QuorumCertificate::genesis())).expect("a timeout");
    }
    assert_eq!(e.current_view(), next, "{rules:?}: the TC moved the member on");
    assert_eq!((e.locked_qc().view, e.locked_qc().block_hash), (1, A), "{rules:?}: a genesis TC does not lower the lock");
    let taken = deliver(&mut e, keys, next, B, B256::ZERO, QuorumCertificate::genesis());
    assert!(
        matches!(taken, Err(ConsensusError::SafetyViolation { qc_view: 0, locked_view: 1 })),
        "{rules:?}: refused by the view-1 lock: {taken:?}",
    );
    let out = outputs(&mut rx);
    assert_eq!(votes_for(&out, B), 0, "{rules:?}: no vote for a block that conflicts with the lock: {out:?}");
    assert_eq!(commit_votes_for(&out, B), 0, "{rules:?}: and no commit vote: {out:?}");
    assert_eq!((e.locked_qc().view, e.locked_qc().block_hash), (1, A), "{rules:?}: the lock holds");
    assert!(e.last_voted_view() < next, "{rules:?}: nothing signed in the next view");
}

fn scratch(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new().prefix(&format!("n42-view1-restart-{name}-")).tempdir().expect("scratch dir")
}

/// Crash after the view-1 votes, before any checkpoint: the vote log alone
/// restores the lock and both watermarks.
#[test]
fn view_1_restart_restores_lock_and_watermarks() {
    let (keys, set) = keys();
    let me = follower(&keys, &set);
    for rules in [VoteRules::TODAY, VoteRules::PROFILE1] {
        let dir = scratch("nocp");
        let lock = first_life(dir.path(), &keys, &set, me, rules);
        assert!(!dir.path().join("consensus-checkpoint.json").exists(), "no checkpoint in this variant");
        restart(dir.path(), &keys, &set, me, rules, &lock);
    }
}

/// A checkpoint at view 1 still holding the genesis lock (written before the
/// commit vote): the log's view-1 lock wins over it.
#[test]
fn view_1_restart_with_an_older_checkpoint_takes_the_logged_lock() {
    let (keys, set) = keys();
    let me = follower(&keys, &set);
    for rules in [VoteRules::TODAY, VoteRules::PROFILE1] {
        let dir = scratch("oldcp");
        let lock = first_life(dir.path(), &keys, &set, me, rules);
        let store = ConsensusStore::open(dir.path()).expect("open");
        store
            .save(&ConsensusCheckpoint {
                view: 1,
                locked_qc: QuorumCertificate::genesis(),
                last_committed_qc: QuorumCertificate::genesis(),
                consecutive_timeouts: 0,
                last_voted_view: 1,
                last_commit_voted_view: 0,
            })
            .expect("an older checkpoint");
        drop(store);
        restart(dir.path(), &keys, &set, me, rules, &lock);
    }
}
