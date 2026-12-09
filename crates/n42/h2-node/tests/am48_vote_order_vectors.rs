// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The shared AM48 vote-order table
//! (`crates/n42/h2-consensus/testdata/profile1/AM48/vote_order.json`, DRAFT)
//! run against this client.
//!
//! - `sign_rows`: against the engine itself (`ConsensusEngine`), restored at
//!   the row's `node_view` with the row's watermarks; a Round-1 row delivers
//!   a proposal, a commit row a PrepareQC, and the row's `signs` is whether a
//!   new vote comes out. This client has no separate timeout watermark: E7a
//!   (`RoundState::record_timeout`) raises both vote watermarks to the
//!   timeout view, so a row's `timeout_view` is folded into both.
//! - `restart_rows`: through `ConsensusStore` (vote log + checkpoint) and
//!   `load()`, the restart path `h2_validator` takes. The rows that need the
//!   5b L/C re-verification repair are listed in [`PENDING_AM48`] and assert
//!   nothing: that repair is held with the rest of the AM48 code.
//! - `merge_rows`: this client's merges are the vote log's `advance` (a
//!   per-field max) and `load()`'s reconciliation of checkpoint and log.

use std::path::PathBuf;
use std::sync::Arc;

use alloy_primitives::{Address, B256};
use n42_h2_consensus::{
    ConsensusEngine, ConsensusEvent, EngineOutput, EpochManager, NoopVoteLog, ValidatorInfo, ValidatorSet,
    VoteCollector, VoteLogWriter, VoteRules,
};
use n42_h2_node::{ConsensusCheckpoint, ConsensusStore};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_primitives::consensus::{ConsensusMessage, H2V4ChainIdentity, PrepareQC, Proposal, QuorumCertificate};
use serde_json::Value;
use tokio::sync::mpsc;

const TABLE: &str = include_str!("../../h2-consensus/testdata/profile1/AM48/vote_order.json");
const ID: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 1143, genesis_hash: B256::repeat_byte(0x48) };
const BASE_TIMEOUT_MS: u64 = 60_000;
const MAX_TIMEOUT_MS: u64 = 120_000;
const BLOCK: B256 = B256::repeat_byte(0xA4);

/// Restart rows that need the 5b repair (resume at max(L, C) + 1 after
/// re-verifying the lock / committed QC, or refuse to start when it does not
/// verify). Not implemented in this client yet (AM48 code is held): these
/// rows are skipped and assert nothing until it lands.
const PENDING_AM48: &[&str] = &[
    "restart_lock_above_view_verified",
    "restart_lock_above_view_unverifiable",
    "restart_committed_above_view_verified",
    "restart_committed_above_view_unverifiable",
    "restart_lock_and_committed_above",
];

fn table() -> Value {
    serde_json::from_str(TABLE).expect("the AM48 table parses")
}

fn u(v: &Value, key: &str) -> u64 {
    v[key].as_u64().unwrap_or_else(|| panic!("{key} in {v}"))
}

/// `(last_voted_view, last_commit_voted_view)` with the timeout view folded
/// into both, as `record_timeout` does.
fn fold(w: &Value) -> (u64, u64) {
    let tv = u(w, "timeout_view");
    (u(w, "last_voted_view").max(tv), u(w, "last_commit_voted_view").max(tv))
}

fn keys() -> (Vec<BlsSecretKey>, ValidatorSet) {
    let keys: Vec<BlsSecretKey> = (0..4u8).map(|i| BlsSecretKey::key_gen(&[0x70 + i; 32]).expect("key")).collect();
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

/// A member leading none of `views`.
fn follower(keys: &[BlsSecretKey], set: &ValidatorSet, views: &[u64]) -> u32 {
    let (tx, _rx) = mpsc::channel(16);
    let mut probe = ConsensusEngine::new(0, keys[0].clone(), set.clone(), BASE_TIMEOUT_MS, MAX_TIMEOUT_MS, tx);
    probe.enable_h2_v4_signing(ID);
    let leaders: Vec<usize> = views.iter().map(|v| leader_of(&probe, keys, *v)).collect();
    (0..4u32).find(|i| !leaders.contains(&(*i as usize))).expect("a follower")
}

fn prepare_qc(e: &ConsensusEngine, keys: &[BlsSecretKey], set: &ValidatorSet, me: u32, view: u64) -> QuorumCertificate {
    let profile = e.signing_profile();
    let message = profile.vote_message(view, BLOCK);
    let mut collector = VoteCollector::new(view, BLOCK, set.len());
    for i in (0..4u32).filter(|i| *i != me) {
        collector.add_vote(i, profile.sign(&keys[i as usize], &message)).expect("a vote");
    }
    collector.build_qc_with_profile_message(set, &message, profile).expect("a QC")
}

fn proposal(e: &ConsensusEngine, keys: &[BlsSecretKey], view: u64) -> ConsensusMessage {
    let proposer = leader_of(e, keys, view);
    let message = e.signing_profile().proposal_message(view, BLOCK, &None);
    ConsensusMessage::Proposal(Proposal {
        view,
        block_hash: BLOCK,
        justify_qc: QuorumCertificate::genesis(),
        proposer: proposer as u32,
        signature: e.signing_profile().sign(&keys[proposer], &message),
        prepare_qc: None,
        tx_root_hash: None,
        validator_changes: None,
    })
}

/// This member holds the block (imported and durable).
fn hold(e: &mut ConsensusEngine, view: u64) {
    e.remember_parent(BLOCK, B256::ZERO);
    e.remember_header_view(BLOCK, view);
    let _ = e.process_event(ConsensusEvent::BlockImported(BLOCK));
    let _ = e.process_event(ConsensusEvent::BlockDurable(BLOCK));
}

fn sent(o: &EngineOutput, round1: bool, view: u64) -> bool {
    let m = match o {
        EngineOutput::SendToValidator(_, m) | EngineOutput::BroadcastMessage(m) => m,
        _ => return false,
    };
    match m {
        ConsensusMessage::Vote(v) => round1 && v.view == view,
        ConsensusMessage::CommitVote(v) => !round1 && v.view == view,
        _ => false,
    }
}

#[test]
fn am48_sign_rows_against_the_engine() {
    let t = table();
    let (keys, set) = keys();
    let rows = t["sign_rows"].as_array().expect("sign_rows");
    assert_eq!(rows.len(), 16);
    for row in rows {
        let name = row["name"].as_str().expect("name");
        let node_view = u(row, "node_view");
        let view = u(&row["incoming"], "view");
        let round1 = match row["incoming"]["kind"].as_str() {
            Some("round1") => true,
            Some("commit") => false,
            other => panic!("{name}: kind {other:?}"),
        };
        let expected = row["signs"].as_bool().expect("signs");
        let (lvv, lcvv) = fold(&row["watermarks"]);
        let me = follower(&keys, &set, &[view, node_view]);
        for rules in [VoteRules::TODAY, VoteRules::PROFILE1] {
            let (tx, mut rx) = mpsc::channel(4096);
            let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
                me,
                keys[me as usize].clone(),
                EpochManager::new(set.clone()),
                BASE_TIMEOUT_MS,
                MAX_TIMEOUT_MS,
                tx,
                node_view,
                QuorumCertificate::genesis(),
                QuorumCertificate::genesis(),
                0,
                lvv,
                lcvv,
                Arc::new(NoopVoteLog),
            );
            e.enable_h2_v4_signing(ID);
            e.set_vote_rules(rules);
            assert_eq!(e.current_view(), node_view, "{name}");
            if round1 {
                let message = proposal(&e, &keys, view);
                let _ = e.process_event(ConsensusEvent::Message(message));
                hold(&mut e, view);
            } else {
                hold(&mut e, view);
                let qc = prepare_qc(&e, &keys, &set, me, view);
                let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC {
                    view,
                    block_hash: BLOCK,
                    qc,
                })));
            }
            let signed = outputs(&mut rx).iter().any(|o| sent(o, round1, view));
            assert_eq!(signed, expected, "AM48 sign row {name} ({rules:?}): lvv {lvv}, lcvv {lcvv}, node view {node_view}");
        }
    }
}

fn outputs(rx: &mut mpsc::Receiver<EngineOutput>) -> Vec<EngineOutput> {
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("n42-am48-vectors-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("scratch dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn qc_at(view: u64) -> QuorumCertificate {
    let mut qc = QuorumCertificate::genesis();
    qc.view = view;
    qc
}

/// Journals the watermarks in the vote log as the signing path does.
fn journal(store: &ConsensusStore, w: &Value, lock: &QuorumCertificate) {
    let log = store.vote_log().expect("vote log");
    let (lvv, lcvv, tv) = (u(w, "last_voted_view"), u(w, "last_commit_voted_view"), u(w, "timeout_view"));
    if lvv > 0 {
        log.record_vote(lvv, lock).expect("vote");
    }
    if lcvv > 0 {
        log.record_commit_vote(lcvv, lock).expect("commit vote");
    }
    if tv > 0 {
        log.record_timeout(tv, lock).expect("timeout");
    }
}

#[test]
fn am48_restart_rows_through_the_store() {
    let t = table();
    let rows = t["restart_rows"].as_array().expect("restart_rows");
    assert_eq!(rows.len(), 10);
    let mut ran = 0;
    for row in rows {
        let name = row["name"].as_str().expect("name");
        if PENDING_AM48.contains(&name) {
            // Pending AM48: the 5b L/C re-verification repair.
            continue;
        }
        let dir = TempDir::new(name);
        let store = ConsensusStore::open(&dir.0).expect("open");
        let lock = qc_at(u(row, "lock_view"));
        let persisted = u(row, "persisted_view");
        journal(&store, &row["watermarks"], &lock);
        store.vote_log().expect("vote log").record_view(u(row, "entry_view")).expect("entry");
        // The checkpoint lags: it holds the watermarks only up to its view.
        let (lvv, lcvv) = fold(&row["watermarks"]);
        store
            .save(&ConsensusCheckpoint {
                view: persisted,
                locked_qc: lock.clone(),
                last_committed_qc: qc_at(u(row, "committed_view")),
                consecutive_timeouts: 0,
                last_voted_view: lvv.min(persisted),
                last_commit_voted_view: lcvv.min(persisted),
            })
            .expect("checkpoint");
        drop(store);
        let loaded = ConsensusStore::open(&dir.0).expect("reopen").load().expect("load").expect("a checkpoint");
        let expected = row["restart_view"].as_u64().expect("a restart view");
        assert_eq!(loaded.view, expected, "AM48 restart row {name}");
        assert_eq!((loaded.last_voted_view, loaded.last_commit_voted_view), (lvv, lcvv), "{name}: watermarks restored");
        ran += 1;
    }
    assert_eq!(ran, rows.len() - PENDING_AM48.len());
}

#[test]
fn am48_merge_rows_never_lower() {
    let t = table();
    let rows = t["merge_rows"].as_array().expect("merge_rows");
    assert_eq!(rows.len(), 3);
    for row in rows {
        let name = row["name"].as_str().expect("name");
        let (a, b, result) = (&row["a"], &row["b"], &row["result"]);
        for (first, second) in [(a, b), (b, a)] {
            if result.get("entry_view").is_some() {
                // The entry view: the log keeps the higher one; `load` takes
                // the higher of the checkpoint's view and the entry view.
                let dir = TempDir::new(&format!("{name}-entry"));
                let store = ConsensusStore::open(&dir.0).expect("open");
                let log = store.vote_log().expect("vote log");
                log.record_view(u(first, "entry_view")).expect("entry");
                log.record_view(u(second, "entry_view")).expect("entry");
                assert_eq!(log.read_record().expect("read").current_view, u(result, "entry_view"), "{name}: entry view");
                store
                    .save(&ConsensusCheckpoint {
                        view: u(first, "persisted_view"),
                        locked_qc: QuorumCertificate::genesis(),
                        last_committed_qc: QuorumCertificate::genesis(),
                        consecutive_timeouts: 0,
                        last_voted_view: 0,
                        last_commit_voted_view: 0,
                    })
                    .expect("checkpoint");
                drop((log, store));
                let dir2 = TempDir::new(&format!("{name}-view"));
                let store2 = ConsensusStore::open(&dir2.0).expect("open");
                store2.vote_log().expect("vote log").record_view(u(second, "entry_view")).expect("entry");
                store2
                    .save(&ConsensusCheckpoint {
                        view: u(first, "persisted_view"),
                        locked_qc: QuorumCertificate::genesis(),
                        last_committed_qc: QuorumCertificate::genesis(),
                        consecutive_timeouts: 0,
                        last_voted_view: 0,
                        last_commit_voted_view: 0,
                    })
                    .expect("checkpoint");
                drop(store2);
                let loaded = ConsensusStore::open(&dir2.0).expect("reopen").load().expect("load").expect("a checkpoint");
                assert_eq!(loaded.view, u(result, "persisted_view"), "{name}: view from checkpoint and entry");
                continue;
            }
            let want = fold(result);
            // The vote log alone: a later, lower record never lowers it.
            let dir = TempDir::new(&format!("{name}-log"));
            let store = ConsensusStore::open(&dir.0).expect("open");
            journal(&store, first, &QuorumCertificate::genesis());
            journal(&store, second, &QuorumCertificate::genesis());
            assert_eq!(store.vote_log().expect("vote log").read().expect("read"), want, "{name}: vote log merge");
            drop(store);
            // Checkpoint holds one record, the log the other: `load` takes
            // the max of each watermark.
            let dir2 = TempDir::new(&format!("{name}-load"));
            let store2 = ConsensusStore::open(&dir2.0).expect("open");
            journal(&store2, second, &QuorumCertificate::genesis());
            let (lvv, lcvv) = fold(first);
            store2
                .save(&ConsensusCheckpoint {
                    view: lvv.max(lcvv),
                    locked_qc: QuorumCertificate::genesis(),
                    last_committed_qc: QuorumCertificate::genesis(),
                    consecutive_timeouts: 0,
                    last_voted_view: lvv,
                    last_commit_voted_view: lcvv,
                })
                .expect("checkpoint");
            drop(store2);
            let loaded = ConsensusStore::open(&dir2.0).expect("reopen").load().expect("load").expect("a checkpoint");
            assert_eq!((loaded.last_voted_view, loaded.last_commit_voted_view), want, "{name}: checkpoint/log merge");
        }
    }
}
