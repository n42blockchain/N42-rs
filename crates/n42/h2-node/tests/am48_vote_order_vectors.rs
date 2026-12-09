// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The shared AM48 vote-order table
//! (`crates/n42/h2-consensus/testdata/profile1/AM48/vote_order.json`, DRAFT)
//! run against this client.
//!
//! - `sign_rows`: against the engine itself (`ConsensusEngine`), restored at
//!   the row's `node_view` with the row's watermarks; a Round-1 row delivers
//!   a proposal, a commit row a PrepareQC, and the row's `signs` is whether a
//!   new vote comes out. A `timeout_view` equal to `node_view` is reached
//!   through the engine itself (`on_timeout`, E7a's `record_timeout`). A
//!   timeout view above `node_view` cannot be reached by a running engine
//!   (it never times out a view it has not entered, and its view never goes
//!   back), so for those rows the runner folds it into both watermarks, as
//!   `record_timeout` and the vote log's `record_timeout` do.
//! - `restart_rows`: through `ConsensusStore` (vote log + checkpoint),
//!   `load()` and, for the rows naming a re-verification, the engine's
//!   1.5b repair (`repair_restart_view`), the restart path `h2_validator`
//!   takes. A repair row's checkpoint is written as a binary without the
//!   AM48 SAVE guard writes it (an n42-26 / pin-style L or C above the view);
//!   a QC that verifies is signed by the set, one that does not carries a
//!   signature over another message. After a repair the store is loaded
//!   again: the repaired view is durable.
//! - `merge_rows`: this client's merges are the vote log's `advance` (a
//!   per-field max) and `load()`'s reconciliation of checkpoint and log.
//!   `restore_never_lowers_memory` has no in-memory counterpart here: a
//!   running engine is never restored into (its `RoundState` is built only
//!   at construction, and the in-memory watermarks only rise, apart from a
//!   rollback of a raise whose vote-log write failed). The row runs as the
//!   log and checkpoint/log merges.
//!
//! The table is parsed into typed rows that refuse unknown fields, and its
//! SHA-256 is checked against the `SHA256SUMS` next to it.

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
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

const TABLE: &str = include_str!("../../h2-consensus/testdata/profile1/AM48/vote_order.json");
const SUMS: &str = include_str!("../../h2-consensus/testdata/profile1/AM48/SHA256SUMS");
const ID: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 1143, genesis_hash: B256::repeat_byte(0x48) };
const BASE_TIMEOUT_MS: u64 = 60_000;
const MAX_TIMEOUT_MS: u64 = 120_000;
const BLOCK: B256 = B256::repeat_byte(0xA4);

/// Restart rows that need the 5b repair (resume at max(L, C) + 1 after
/// re-verifying the lock / committed QC, or refuse to start when it does not
/// verify). Run through the engine's repair since AM48 step 3.
const REPAIR_ROWS: &[&str] = &[
    "restart_lock_above_view_verified",
    "restart_lock_above_view_unverifiable",
    "restart_committed_above_view_verified",
    "restart_committed_above_view_unverifiable",
    "restart_lock_and_committed_above",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Table {
    amendment: String,
    status: String,
    #[serde(rename = "abstract")]
    abstract_: String,
    sign_rows: Vec<SignRow>,
    restart_rows: Vec<RestartRow>,
    merge_rows: Vec<MergeRow>,
    readme: Vec<String>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct Watermarks {
    last_voted_view: u64,
    last_commit_voted_view: u64,
    timeout_view: u64,
}

impl Watermarks {
    /// `(last_voted_view, last_commit_voted_view)` with the timeout view
    /// folded into both, as `record_timeout` does.
    fn folded(&self) -> (u64, u64) {
        let tv = self.timeout_view;
        (self.last_voted_view.max(tv), self.last_commit_voted_view.max(tv))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Incoming {
    kind: String,
    view: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignRow {
    name: String,
    watermarks: Watermarks,
    node_view: u64,
    incoming: Incoming,
    signs: bool,
    note: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestartRow {
    name: String,
    persisted_view: u64,
    lock_view: u64,
    committed_view: u64,
    entry_view: u64,
    watermarks: Watermarks,
    #[serde(default)]
    lock_verifies: Option<bool>,
    #[serde(default)]
    committed_verifies: Option<bool>,
    restart_view: Option<u64>,
    note: String,
}

/// One side of a merge row: watermarks, or a persisted view and entry view.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct MergeSide {
    last_voted_view: Option<u64>,
    last_commit_voted_view: Option<u64>,
    timeout_view: Option<u64>,
    persisted_view: Option<u64>,
    entry_view: Option<u64>,
}

impl MergeSide {
    fn watermarks(&self) -> Option<Watermarks> {
        Some(Watermarks {
            last_voted_view: self.last_voted_view?,
            last_commit_voted_view: self.last_commit_voted_view?,
            timeout_view: self.timeout_view?,
        })
    }

    /// `(persisted_view, entry_view)`.
    fn views(&self) -> Option<(u64, u64)> {
        Some((self.persisted_view?, self.entry_view?))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MergeRow {
    name: String,
    a: MergeSide,
    b: MergeSide,
    result: MergeSide,
    note: String,
}

fn table() -> Table {
    let digest = hex::encode(Sha256::digest(TABLE.as_bytes()));
    let listed = SUMS
        .lines()
        .find_map(|line| line.strip_suffix("  vote_order.json"))
        .expect("vote_order.json in SHA256SUMS");
    assert_eq!(digest, listed, "vote_order.json does not match SHA256SUMS");
    assert_eq!(digest, "a1138061a7e40e8f180648d56ee699747af4dfce9c5448aaaad4bf243b7f761b", "the AM48 draft-3 table");
    let t: Table = serde_json::from_str(TABLE).expect("the AM48 table parses");
    assert!(t.amendment.contains("AM48") && !t.status.is_empty() && !t.abstract_.is_empty() && !t.readme.is_empty());
    assert_eq!((t.sign_rows.len(), t.restart_rows.len(), t.merge_rows.len()), (16, 10, 3), "row counts");
    t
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
    let (mut through_engine, mut folded) = (0, 0);
    for row in &t.sign_rows {
        let name = row.name.as_str();
        let (node_view, view) = (row.node_view, row.incoming.view);
        let round1 = match row.incoming.kind.as_str() {
            "round1" => true,
            "commit" => false,
            other => panic!("{name}: kind {other:?}"),
        };
        let w = row.watermarks;
        // A timeout in the node's own view goes through the engine; one
        // above it is folded (see the module docs).
        let engine_timeout = w.timeout_view != 0 && w.timeout_view == node_view;
        let (lvv, lcvv) = if engine_timeout {
            (w.last_voted_view, w.last_commit_voted_view)
        } else {
            assert!(w.timeout_view == 0 || w.timeout_view > node_view, "{name}: a timeout view below the node's view");
            w.folded()
        };
        if w.timeout_view != 0 {
            if engine_timeout { through_engine += 1 } else { folded += 1 }
        }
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
            if engine_timeout {
                e.on_timeout().expect("the view times out");
                assert!(outputs(&mut rx).iter().any(|o| is_timeout(o, w.timeout_view)), "{name}: Timeout sent");
                assert_eq!(
                    (e.last_voted_view(), e.last_commit_voted_view()),
                    w.folded(),
                    "{name} ({rules:?}): E7a raised both watermarks"
                );
            }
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
            assert_eq!(
                signed, row.signs,
                "AM48 sign row {name} ({rules:?}, {}): lvv {lvv}, lcvv {lcvv}, tv {}, node view {node_view}",
                row.note, w.timeout_view
            );
        }
    }
    println!("AM48 sign rows: {} run, timeout view through the engine in {through_engine}, folded in {folded}", t.sign_rows.len());
    assert_eq!((through_engine, folded), (2, 2));
}

fn is_timeout(o: &EngineOutput, view: u64) -> bool {
    matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::Timeout(t)) if t.view == view)
        || matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(t)) if t.view == view)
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
fn journal(store: &ConsensusStore, w: Watermarks, lock: &QuorumCertificate) {
    let log = store.vote_log().expect("vote log");
    if w.last_voted_view > 0 {
        log.record_vote(w.last_voted_view, lock).expect("vote");
    }
    if w.last_commit_voted_view > 0 {
        log.record_commit_vote(w.last_commit_voted_view, lock).expect("commit vote");
    }
    if w.timeout_view > 0 {
        log.record_timeout(w.timeout_view, lock).expect("timeout");
    }
}

fn checkpoint(view: u64, lock: QuorumCertificate, committed: QuorumCertificate, (lvv, lcvv): (u64, u64)) -> ConsensusCheckpoint {
    ConsensusCheckpoint {
        view,
        locked_qc: lock,
        last_committed_qc: committed,
        consecutive_timeouts: 0,
        last_voted_view: lvv,
        last_commit_voted_view: lcvv,
    }
}

/// A QC of `view` on `block`, in the Vote domain (`commit` false) or the
/// H2-v4 Commit domain (zero changes hash), signed by validators 1-3; when
/// `verifies` is false the signature is over another block.
fn signed_qc(keys: &[BlsSecretKey], set: &ValidatorSet, view: u64, block: B256, commit: bool, verifies: bool) -> QuorumCertificate {
    let (tx, _rx) = mpsc::channel(16);
    let mut probe = ConsensusEngine::new(0, keys[0].clone(), set.clone(), BASE_TIMEOUT_MS, MAX_TIMEOUT_MS, tx);
    probe.enable_h2_v4_signing(ID);
    let profile = probe.signing_profile();
    let signed_block = if verifies { block } else { B256::repeat_byte(0xEE) };
    let message = if commit { profile.commit_message(view, signed_block, B256::ZERO) } else { profile.vote_message(view, signed_block) };
    let mut collector = VoteCollector::new(view, signed_block, set.len());
    for i in 1..4u32 {
        collector.add_vote(i, profile.sign(&keys[i as usize], &message)).expect("a vote");
    }
    let mut qc = collector.build_qc_with_profile_message(set, &message, profile).expect("a QC");
    qc.block_hash = block;
    qc
}

/// Writes a checkpoint file as a pin binary without the AM48 SAVE guard
/// does: `ConsensusStore::save` refuses (does not write) a lock above the
/// view, per AM48 FINAL, so a lock above the view on disk comes only from such
/// a binary or tampering.
fn write_raw_checkpoint(dir: &std::path::Path, checkpoint: &ConsensusCheckpoint) {
    let raw = serde_json::to_vec_pretty(checkpoint).expect("encode");
    std::fs::write(dir.join("consensus-checkpoint.json"), raw).expect("write");
}

/// The restart `h2_validator` takes: load, restore the engine, H2-v4
/// signing, the entry certificates, then the 1.5b repair.
fn restart(dir: &std::path::Path, keys: &[BlsSecretKey], set: &ValidatorSet) -> (Result<ConsensusEngine, String>, ConsensusCheckpoint) {
    let store = ConsensusStore::open(dir).expect("reopen");
    let loaded = store.load().expect("load").expect("a checkpoint");
    let (tx, _rx) = mpsc::channel(4096);
    let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
        0,
        keys[0].clone(),
        EpochManager::new(set.clone()),
        BASE_TIMEOUT_MS,
        MAX_TIMEOUT_MS,
        tx,
        loaded.view,
        loaded.locked_qc.clone(),
        loaded.last_committed_qc.clone(),
        loaded.consecutive_timeouts,
        loaded.last_voted_view,
        loaded.last_commit_voted_view,
        Arc::new(store.vote_log().expect("vote log")),
    );
    e.enable_h2_v4_signing(ID);
    e.restore_entry_certificates_with_domains(store.entry_certificates_with_domains().expect("entries"));
    let repaired = e.repair_restart_view().map(|_| e).map_err(|err| err.to_string());
    (repaired, loaded)
}

#[test]
fn am48_restart_rows_through_the_store() {
    let t = table();
    let (keys, set) = keys();
    // The rows needing the 5b repair are exactly those naming a re-verification.
    let verifying: Vec<&str> = t
        .restart_rows
        .iter()
        .filter(|r| r.lock_verifies.is_some() || r.committed_verifies.is_some())
        .map(|r| r.name.as_str())
        .collect();
    assert_eq!(verifying, REPAIR_ROWS, "the repair rows are the rows with lock_verifies / committed_verifies");
    let (mut ran, mut repaired, mut refused) = (0, 0, 0);
    for row in &t.restart_rows {
        let name = row.name.as_str();
        let dir = TempDir::new(name);
        let store = ConsensusStore::open(&dir.0).expect("open");
        let (lvv, lcvv) = row.watermarks.folded();
        let p = row.persisted_view;
        if !REPAIR_ROWS.contains(&name) {
            assert!(row.lock_view <= row.persisted_view && row.committed_view <= row.persisted_view, "{name}: no repair needed");
            let lock = qc_at(row.lock_view);
            journal(&store, row.watermarks, &lock);
            store.vote_log().expect("vote log").record_view(row.entry_view).expect("entry");
            // The checkpoint lags: it holds the watermarks only up to its view.
            store
                .save(&checkpoint(p, lock.clone(), qc_at(row.committed_view), (lvv.min(p), lcvv.min(p))))
                .expect("checkpoint");
            drop(store);
            let loaded = ConsensusStore::open(&dir.0).expect("reopen").load().expect("load").expect("a checkpoint");
            let expected = row.restart_view.expect("a restart view");
            assert_eq!(loaded.view, expected, "AM48 restart row {name} ({})", row.note);
            assert_eq!((loaded.last_voted_view, loaded.last_commit_voted_view), (lvv, lcvv), "{name}: watermarks restored");
            assert_eq!(loaded.locked_qc.view, row.lock_view, "{name}: lock");
            assert_eq!(loaded.last_committed_qc.view, row.committed_view, "{name}: committed QC");
            // No repair, nothing re-verified: the engine does not move.
            let (engine, _) = restart(&dir.0, &keys, &set);
            assert_eq!(engine.expect("starts").current_view(), expected, "{name}: no repair");
            ran += 1;
            continue;
        }
        // A pin-style state: L or C above the persisted view.
        let lock = if row.lock_view > p {
            signed_qc(&keys, &set, row.lock_view, B256::repeat_byte(0xA8), false, row.lock_verifies.unwrap_or(true))
        } else {
            qc_at(row.lock_view)
        };
        let committed = if row.committed_view > p {
            signed_qc(&keys, &set, row.committed_view, B256::repeat_byte(0xC9), true, row.committed_verifies.unwrap_or(true))
        } else {
            qc_at(row.committed_view)
        };
        journal(&store, row.watermarks, &qc_at(row.lock_view.min(p)));
        store.vote_log().expect("vote log").record_view(row.entry_view).expect("entry");
        write_raw_checkpoint(&dir.0, &checkpoint(p, lock, committed, (lvv.min(p), lcvv.min(p))));
        drop(store);
        let (engine, loaded) = restart(&dir.0, &keys, &set);
        assert_eq!(loaded.view, p, "{name}: load alone does not repair");
        match row.restart_view {
            None => {
                let err = engine.expect_err("refuses to start");
                assert!(err.contains("1.5b"), "AM48 restart row {name} ({}): {err}", row.note);
                // Fail closed every time: nothing was journalled.
                let (again, reloaded) = restart(&dir.0, &keys, &set);
                assert!(again.is_err() && reloaded.view == p, "{name}: still refused, view not moved");
                refused += 1;
            }
            Some(expected) => {
                let engine = engine.expect("starts");
                assert_eq!(engine.current_view(), expected, "AM48 restart row {name} ({})", row.note);
                assert_eq!(engine.consecutive_timeouts(), 0, "{name}: L or C set the view: c reset (1.6)");
                drop(engine);
                // Durable: the next load takes the journalled entry.
                let reloaded = ConsensusStore::open(&dir.0).expect("reopen").load().expect("load").expect("a checkpoint");
                assert_eq!((reloaded.view, reloaded.consecutive_timeouts), (expected, 0), "{name}: the repair is persisted");
                repaired += 1;
            }
        }
        ran += 1;
    }
    println!("AM48 restart rows: {ran} run ({repaired} repaired, {refused} refused), 0 pending");
    assert_eq!((ran, repaired, refused), (10, 3, 2));
}

#[test]
fn am48_merge_rows_never_lower() {
    let t = table();
    let mut ran = 0;
    for row in &t.merge_rows {
        let name = row.name.as_str();
        let (a, b, result) = (row.a, row.b, row.result);
        for (first, second) in [(a, b), (b, a)] {
            if let Some((want_view, want_entry)) = result.views() {
                let (first_view, first_entry) = first.views().expect("views in a");
                let (second_view, second_entry) = second.views().expect("views in b");
                assert!(first.watermarks().is_none() && second.watermarks().is_none(), "{name}: one kind per row");
                // The entry view: the log keeps the higher one.
                let dir = TempDir::new(&format!("{name}-entry"));
                let store = ConsensusStore::open(&dir.0).expect("open");
                let log = store.vote_log().expect("vote log");
                log.record_view(first_entry).expect("entry");
                log.record_view(second_entry).expect("entry");
                assert_eq!(log.read_record().expect("read").current_view, want_entry, "{name}: entry view ({})", row.note);
                drop((log, store));
                // `load` takes the higher of the checkpoint's view and the
                // entry view; this client keeps one checkpoint, rewritten
                // whole, so the two-store view merge is that one.
                let dir2 = TempDir::new(&format!("{name}-view"));
                let store2 = ConsensusStore::open(&dir2.0).expect("open");
                store2.vote_log().expect("vote log").record_view(second_entry.max(second_view)).expect("entry");
                store2
                    .save(&checkpoint(first_view, QuorumCertificate::genesis(), QuorumCertificate::genesis(), (0, 0)))
                    .expect("checkpoint");
                drop(store2);
                let loaded = ConsensusStore::open(&dir2.0).expect("reopen").load().expect("load").expect("a checkpoint");
                assert_eq!(loaded.view, want_view, "{name}: view from checkpoint and entry");
                continue;
            }
            let want = result.watermarks().expect("watermarks in result").folded();
            let (first, second) = (first.watermarks().expect("watermarks"), second.watermarks().expect("watermarks"));
            // The vote log alone: a later, lower record never lowers it.
            let dir = TempDir::new(&format!("{name}-log"));
            let store = ConsensusStore::open(&dir.0).expect("open");
            journal(&store, first, &QuorumCertificate::genesis());
            journal(&store, second, &QuorumCertificate::genesis());
            assert_eq!(store.vote_log().expect("vote log").read().expect("read"), want, "{name}: vote log merge ({})", row.note);
            drop(store);
            // Checkpoint holds one record, the log the other: `load` takes
            // the max of each watermark.
            let dir2 = TempDir::new(&format!("{name}-load"));
            let store2 = ConsensusStore::open(&dir2.0).expect("open");
            journal(&store2, second, &QuorumCertificate::genesis());
            let (lvv, lcvv) = first.folded();
            store2
                .save(&checkpoint(lvv.max(lcvv), QuorumCertificate::genesis(), QuorumCertificate::genesis(), (lvv, lcvv)))
                .expect("checkpoint");
            drop(store2);
            let loaded = ConsensusStore::open(&dir2.0).expect("reopen").load().expect("load").expect("a checkpoint");
            assert_eq!((loaded.last_voted_view, loaded.last_commit_voted_view), want, "{name}: checkpoint/log merge");
        }
        ran += 1;
    }
    assert_eq!(ran, 3);
}
