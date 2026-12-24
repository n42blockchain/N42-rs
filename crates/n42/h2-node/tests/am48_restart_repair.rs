// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM48 1.5b on the restart path `h2_validator` takes (`ConsensusStore::load`,
//! the restored commit check `persistence::check_restored_commit`, the engine
//! restore, `repair_restart_view`): each source of the restart view wins
//! once, the c rule (ruling 4), the SAVE guard, the LOAD tripwires (a
//! checkpoint commit QC that does not verify, at any view, refuses the start
//! as corrupt local consensus state, exit 4; an unverifiable lock above the
//! view refuses it in the repair), a repair that is durable, and the step-2
//! follow-up: a Decide above the view whose entry write failed leaves C
//! above V, which is checkpointed and repaired.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use alloy_primitives::{Address, B256};
use n42_h2_consensus::{
    ConsensusEngine, ConsensusError, ConsensusEvent, ConsensusResult, EngineOutput, EpochManager, TimeoutCollector,
    ValidatorInfo, ValidatorSet, VoteCollector, VoteLogWriter,
};
use n42_h2_node::{ConsensusCheckpoint, ConsensusStore, StoreError};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_primitives::consensus::{
    ConsensusMessage, Decide, EntryCertificate, H2V4ChainIdentity, QcDomain, QuorumCertificate,
};
use tokio::sync::mpsc;

const ID: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 1143, genesis_hash: B256::repeat_byte(0x48) };
const BASE: u64 = 60_000;
const MAX: u64 = 120_000;

fn keys() -> (Vec<BlsSecretKey>, ValidatorSet) {
    let keys: Vec<BlsSecretKey> = (0..4u8).map(|i| BlsSecretKey::key_gen(&[0x70 + i; 32]).expect("key")).collect();
    let infos: Vec<ValidatorInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: k.public_key(), p2p_peer_id: None })
        .collect();
    (keys, ValidatorSet::new(&infos, 1))
}

/// A QC of `view` (Vote domain, or the H2-v4 Commit domain when `commit`)
/// by validators 1-3; `verifies` false signs another block and relabels.
fn qc(keys: &[BlsSecretKey], set: &ValidatorSet, view: u64, commit: bool, verifies: bool) -> QuorumCertificate {
    let (tx, _rx) = mpsc::channel(16);
    let mut probe = ConsensusEngine::new(0, keys[0].clone(), set.clone(), BASE, MAX, tx);
    probe.enable_h2_v4_signing(ID);
    let profile = probe.signing_profile();
    let block = B256::repeat_byte(view as u8);
    let signed = if verifies { block } else { B256::repeat_byte(0xEE) };
    let message = if commit { profile.commit_message(view, signed, B256::ZERO) } else { profile.vote_message(view, signed) };
    let mut collector = VoteCollector::new(view, signed, set.len());
    for i in 1..4u32 {
        collector.add_vote(i, profile.sign(&keys[i as usize], &message)).expect("a vote");
    }
    let mut qc = collector.build_qc_with_profile_message(set, &message, profile).expect("a QC");
    qc.block_hash = block;
    qc
}

fn fake(view: u64) -> QuorumCertificate {
    QuorumCertificate { view, ..QuorumCertificate::genesis() }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("n42-am48-restart-{name}-{}", std::process::id()));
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

fn checkpoint(view: u64, lock: QuorumCertificate, committed: QuorumCertificate, c: u32, (lvv, lcvv): (u64, u64)) -> ConsensusCheckpoint {
    ConsensusCheckpoint {
        view,
        locked_qc: lock,
        last_committed_qc: committed,
        consecutive_timeouts: c,
        last_voted_view: lvv,
        last_commit_voted_view: lcvv,
    }
}

/// As a binary without the AM48 SAVE guard writes it (`save` refuses a
/// lock above the view).
fn write_raw(dir: &Path, cp: &ConsensusCheckpoint) {
    std::fs::write(dir.join("consensus-checkpoint.json"), serde_json::to_vec_pretty(cp).expect("encode")).expect("write");
}

/// Why the restart path refused the start.
#[derive(Debug)]
enum Refused {
    /// The checkpoint's last committed QC does not verify (`h2_validator`
    /// exits 4 before anything is written).
    CorruptCommit(String),
    /// The AM48 1.5b repair refused (an unverifiable QC above the view).
    Repair(ConsensusError),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CorruptCommit(err) => write!(f, "corrupt restored commit QC: {err}"),
            Self::Repair(err) => write!(f, "{err}"),
        }
    }
}

/// `h2_validator`'s restart: load, the restored commit check (H2-v4), restore,
/// H2-v4 signing, entry certificates, the 1.5b repair.
fn restart(dir: &Path, keys: &[BlsSecretKey], set: &ValidatorSet) -> (Result<ConsensusEngine, Refused>, ConsensusCheckpoint) {
    let store = ConsensusStore::open(dir).expect("open");
    let loaded = store.load().expect("load").expect("a checkpoint");
    let profile = n42_h2_consensus::protocol::quorum::ConsensusSigningProfile::H2V4(ID);
    if let Err(err) = n42_h2_node::persistence::check_restored_commit(&loaded, set, profile) {
        return (Err(Refused::CorruptCommit(err)), loaded);
    }
    let (tx, _rx) = mpsc::channel(4096);
    let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
        0,
        keys[0].clone(),
        EpochManager::new(set.clone()),
        BASE,
        MAX,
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
    (e.repair_restart_view().map(|_| e).map_err(Refused::Repair), loaded)
}

/// A valid H2-v4 commit QC of `view`, or the genesis sentinel at view 0:
/// what a healthy checkpoint holds as its last committed QC.
fn committed(keys: &[BlsSecretKey], set: &ValidatorSet, view: u64) -> QuorumCertificate {
    if view == 0 { QuorumCertificate::genesis() } else { qc(keys, set, view, true, true) }
}

fn reload(dir: &Path) -> ConsensusCheckpoint {
    ConsensusStore::open(dir).expect("open").load().expect("load").expect("a checkpoint")
}

/// Each source of the restart view wins once; c is kept when the persisted
/// view, a watermark or the entry record sets it, and reset only when L or
/// C does (ruling 4).
#[test]
fn each_source_wins_once_and_the_c_rule() {
    let (keys, set) = keys();
    // (source, persisted V, entry, lvv, lcvv, tv, L, C) -> (restart view, c)
    struct Case {
        name: &'static str,
        entry: u64,
        lvv: u64,
        lcvv: u64,
        tv: u64,
        lock: u64,
        committed: u64,
        view: u64,
        c: u32,
    }
    let cases = [
        Case { name: "persisted", entry: 0, lvv: 9, lcvv: 9, tv: 0, lock: 9, committed: 8, view: 10, c: 3 },
        Case { name: "entry", entry: 14, lvv: 9, lcvv: 9, tv: 0, lock: 9, committed: 8, view: 14, c: 5 },
        Case { name: "lvv", entry: 0, lvv: 12, lcvv: 9, tv: 0, lock: 9, committed: 8, view: 12, c: 3 },
        Case { name: "lcvv", entry: 0, lvv: 9, lcvv: 12, tv: 0, lock: 9, committed: 8, view: 12, c: 3 },
        Case { name: "tv", entry: 0, lvv: 9, lcvv: 9, tv: 13, lock: 9, committed: 8, view: 13, c: 3 },
        Case { name: "lock", entry: 0, lvv: 9, lcvv: 9, tv: 0, lock: 15, committed: 8, view: 16, c: 0 },
        Case { name: "committed", entry: 0, lvv: 9, lcvv: 9, tv: 0, lock: 9, committed: 17, view: 18, c: 0 },
    ];
    for case in cases {
        let dir = TempDir::new(case.name);
        let store = ConsensusStore::open(&dir.0).expect("open");
        let log = store.vote_log().expect("vote log");
        let low = fake(9);
        log.record_vote(case.lvv, &low).expect("vote");
        log.record_commit_vote(case.lcvv, &low).expect("commit vote");
        if case.tv > 0 {
            log.record_timeout(case.tv, &low).expect("timeout");
        }
        if case.entry > 0 {
            log.record_view_with_timeouts(case.entry, 5).expect("entry");
        }
        let lock = if case.lock > 10 { qc(&keys, &set, case.lock, false, true) } else { fake(case.lock) };
        let committed = committed(&keys, &set, case.committed);
        write_raw(&dir.0, &checkpoint(10, lock, committed, 3, (9, 9)));
        drop((log, store));
        let (engine, _) = restart(&dir.0, &keys, &set);
        let engine = engine.unwrap_or_else(|err| panic!("{}: starts: {err}", case.name));
        assert_eq!(
            (engine.current_view(), engine.consecutive_timeouts()),
            (case.view, case.c),
            "{}: the restart view and c",
            case.name
        );
        assert!(engine.locked_qc().view <= engine.current_view(), "{}: L <= V after the restart", case.name);
        drop(engine);
        let again = reload(&dir.0);
        assert!(again.view >= case.view, "{}: never below the restart view on the next load", case.name);
        if case.c == 0 {
            assert_eq!((again.view, again.consecutive_timeouts), (case.view, 0), "{}: the repair is persisted", case.name);
        }
    }
}

/// The LOAD tripwires: a planted lock above the view that does not verify
/// refuses the start in the repair; a committed QC that does not verify, at
/// any view, refuses it before (corrupt local consensus state, exit 4).
/// Every time, and nothing moves.
#[test]
fn an_unverifiable_qc_above_the_view_refuses_the_start() {
    let (keys, set) = keys();
    for (name, lock, committed, corrupt_commit) in [
        ("lock", qc(&keys, &set, 8, false, false), committed(&keys, &set, 4), false),
        ("committed", fake(4), qc(&keys, &set, 8, true, false), true),
        // One verifies, the other does not: still refused.
        ("both", qc(&keys, &set, 8, false, true), qc(&keys, &set, 9, true, false), true),
        // A lock whose bitmap names no quorum (a fake view-8 genesis-shaped QC).
        ("no-quorum", fake(8), committed(&keys, &set, 4), false),
        // A committed QC below the view that does not verify: refused too.
        ("committed-below", fake(4), qc(&keys, &set, 3, true, false), true),
        // A genesis-shaped committed QC at a non-zero view (no quorum).
        ("committed-no-quorum", fake(4), fake(4), true),
    ] {
        let dir = TempDir::new(&format!("tripwire-{name}"));
        let store = ConsensusStore::open(&dir.0).expect("open");
        store.vote_log().expect("vote log").record_view(5).expect("entry");
        write_raw(&dir.0, &checkpoint(5, lock, committed, 2, (5, 5)));
        drop(store);
        for attempt in 0..2 {
            let (engine, loaded) = restart(&dir.0, &keys, &set);
            let Err(err) = engine else { panic!("{name}: refused (attempt {attempt})") };
            match (&err, corrupt_commit) {
                (Refused::CorruptCommit(_), true) => {}
                (Refused::Repair(inner), false) => {
                    assert!(matches!(inner, ConsensusError::InvalidQC { .. }), "{name}: {err}");
                    assert!(err.to_string().contains("1.5b"), "{name}: {err}");
                }
                _ => panic!("{name}: refused by the wrong check: {err}"),
            }
            assert_eq!(loaded.view, 5, "{name}: nothing moved");
            assert_eq!(reload(&dir.0), loaded, "{name}: nothing written back");
        }
    }
}

/// The SAVE guard in a release build (AM48 FINAL): a checkpoint whose lock
/// is above its view is refused (ERROR, the counter, no panic); nothing is
/// lowered (the previous checkpoint stays on disk) and the next save whose
/// lock is at or below its view writes.
#[cfg(not(debug_assertions))]
#[test]
fn the_save_guard_refuses_a_lock_above_the_view() {
    let (keys, set) = keys();
    let dir = TempDir::new("save-guard");
    let store = ConsensusStore::open(&dir.0).expect("open");
    store.vote_log().expect("vote log").record_view(5).expect("entry");
    let before = n42_h2_node::persistence::checkpoint_lock_above_view_refusals();
    // A committed QC above the view is written, without a refusal.
    store.save(&checkpoint(5, fake(4), fake(8), 2, (5, 5))).expect("C above V is written");
    assert_eq!(n42_h2_node::persistence::checkpoint_lock_above_view_refusals(), before);
    drop(store);
    let written = reload(&dir.0);
    let store = ConsensusStore::open(&dir.0).expect("open");
    let lock = qc(&keys, &set, 8, false, true);
    let err = store.save(&checkpoint(5, lock.clone(), fake(4), 2, (5, 5))).expect_err("refused");
    assert!(matches!(err, StoreError::LockAboveView { view: 5, lock_view: 8 }), "{err}");
    assert_eq!(n42_h2_node::persistence::checkpoint_lock_above_view_refusals(), before + 1, "counted");
    drop(store);
    assert_eq!(reload(&dir.0), written, "the refused save changed nothing on disk");
    let store = ConsensusStore::open(&dir.0).expect("open");
    // The next save with the lock at or below its view writes.
    store.save(&checkpoint(9, lock, fake(4), 0, (8, 8))).expect("the next save writes");
    drop(store);
    let after = reload(&dir.0);
    assert_eq!((after.view, after.locked_qc.view), (9, 8));
    assert_eq!(n42_h2_node::persistence::checkpoint_lock_above_view_refusals(), before + 1);
}

/// The SAVE guard in a debug build: the debug assertion fires (a committed
/// QC above the view is written without one).
#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "AM48 1.1")]
fn the_save_guard_refuses_a_lock_above_the_view() {
    let dir = TempDir::new("save-guard");
    let store = ConsensusStore::open(&dir.0).expect("open");
    store.save(&checkpoint(5, fake(4), fake(8), 0, (5, 5))).expect("C above V is written");
    let _ = StoreError::LockAboveView { view: 0, lock_view: 0 };
    let _ = store.save(&checkpoint(5, fake(8), fake(4), 0, (5, 5)));
}

/// A native-profile engine restored from `dir` (its commit signatures
/// cover the validator-changes hash, which is not persisted).
fn restart_native(dir: &Path, keys: &[BlsSecretKey], set: &ValidatorSet) -> ConsensusResult<ConsensusEngine> {
    let store = ConsensusStore::open(dir).expect("open");
    let loaded = store.load().expect("load").expect("a checkpoint");
    let (tx, _rx) = mpsc::channel(4096);
    let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
        0,
        keys[0].clone(),
        EpochManager::new(set.clone()),
        BASE,
        MAX,
        tx,
        loaded.view,
        loaded.locked_qc.clone(),
        loaded.last_committed_qc.clone(),
        loaded.consecutive_timeouts,
        loaded.last_voted_view,
        loaded.last_commit_voted_view,
        Arc::new(store.vote_log().expect("vote log")),
    );
    e.restore_entry_certificates_with_domains(store.entry_certificates_with_domains().expect("entries"));
    e.repair_restart_view().map(|_| e)
}

/// A native-profile QC of `view`: Commit over `changes_hash`, or Vote when
/// `changes_hash` is `None`.
fn native_qc(keys: &[BlsSecretKey], set: &ValidatorSet, view: u64, changes_hash: Option<B256>) -> QuorumCertificate {
    let (tx, _rx) = mpsc::channel(16);
    let probe = ConsensusEngine::new(0, keys[0].clone(), set.clone(), BASE, MAX, tx);
    let profile = probe.signing_profile();
    let block = B256::repeat_byte(view as u8);
    let message = match changes_hash {
        Some(changes_hash) => profile.commit_message(view, block, changes_hash),
        None => profile.vote_message(view, block),
    };
    let mut collector = VoteCollector::new(view, block, set.len());
    for i in 1..4u32 {
        collector.add_vote(i, profile.sign(&keys[i as usize], &message)).expect("a vote");
    }
    collector.build_qc_with_profile_message(set, &message, profile).expect("a QC")
}

/// C above V that cannot be re-checked because the data is missing (a
/// native-profile chain whose commit signatures cover a changes hash that
/// was not kept) falls back to the persisted view and starts; one that can
/// be checked is used (verifies) or refuses the start (fails, the H2-v4
/// tripwire above). The lock is unaffected by the fallback.
#[test]
fn c_above_v_without_the_data_falls_back_and_with_it_is_checked() {
    let (keys, set) = keys();
    // Data missing: the changes hash is non-zero and not cached.
    let dir = TempDir::new("c-data-missing");
    let store = ConsensusStore::open(&dir.0).expect("open");
    store.vote_log().expect("vote log").record_view(5).expect("entry");
    let missing = native_qc(&keys, &set, 9, Some(B256::repeat_byte(0xC4)));
    write_raw(&dir.0, &checkpoint(5, fake(4), missing.clone(), 2, (5, 5)));
    drop(store);
    for attempt in 0..2 {
        let engine = restart_native(&dir.0, &keys, &set).unwrap_or_else(|err| panic!("starts ({attempt}): {err}"));
        assert_eq!((engine.current_view(), engine.consecutive_timeouts()), (5, 2), "the persisted view, c kept");
    }
    // Data missing for C, but a verifiable lock above V still repairs.
    let dir = TempDir::new("c-data-missing-lock");
    let store = ConsensusStore::open(&dir.0).expect("open");
    store.vote_log().expect("vote log").record_view(5).expect("entry");
    write_raw(&dir.0, &checkpoint(5, native_qc(&keys, &set, 7, None), missing, 2, (5, 5)));
    drop(store);
    let engine = restart_native(&dir.0, &keys, &set).expect("starts");
    assert_eq!((engine.current_view(), engine.consecutive_timeouts()), (8, 0), "the lock sets it, not C");
    // The data present (a zero changes hash): C is checked and used.
    let dir = TempDir::new("c-native-verifies");
    let store = ConsensusStore::open(&dir.0).expect("open");
    store.vote_log().expect("vote log").record_view(5).expect("entry");
    write_raw(&dir.0, &checkpoint(5, fake(4), native_qc(&keys, &set, 9, Some(B256::ZERO)), 2, (5, 5)));
    drop(store);
    let engine = restart_native(&dir.0, &keys, &set).expect("starts");
    assert_eq!((engine.current_view(), engine.consecutive_timeouts()), (10, 0), "C sets it");
    // Checkable and failing (H2-v4 needs no stored data): refused.
    let dir = TempDir::new("c-h2v4-fails");
    let store = ConsensusStore::open(&dir.0).expect("open");
    store.vote_log().expect("vote log").record_view(5).expect("entry");
    write_raw(&dir.0, &checkpoint(5, fake(4), qc(&keys, &set, 9, true, false), 2, (5, 5)));
    drop(store);
    let (engine, _) = restart(&dir.0, &keys, &set);
    let Err(err) = engine else { panic!("a checkable C that fails refuses the start") };
    assert!(matches!(err, Refused::CorruptCommit(_)), "refused at load, before the repair: {err}");
}

/// A C above V whose signer bitmap does not match the known set's length is
/// a verification failure, not missing data: refused on both profiles.
#[test]
fn a_c_with_a_wrong_bitmap_length_refuses_the_start() {
    let (keys, set) = keys();
    for native in [false, true] {
        let dir = TempDir::new(&format!("c-bitmap-{native}"));
        let store = ConsensusStore::open(&dir.0).expect("open");
        store.vote_log().expect("vote log").record_view(5).expect("entry");
        let mut bad = if native { native_qc(&keys, &set, 9, Some(B256::ZERO)) } else { qc(&keys, &set, 9, true, true) };
        bad.signers.push(true);
        write_raw(&dir.0, &checkpoint(5, fake(4), bad, 2, (5, 5)));
        drop(store);
        let err = if native {
            restart_native(&dir.0, &keys, &set).err().map(|err| err.to_string())
        } else {
            restart(&dir.0, &keys, &set).0.err().map(|err| err.to_string())
        };
        let Some(err) = err else { panic!("native {native}: a malformed C refuses the start") };
        assert!(err.contains("signer bitmap length") || err.contains("bitmap"), "native {native}: {err}");
    }
}

/// A vote log whose view entries fail while `fail` is set.
#[derive(Debug, Default)]
struct FailingEntries {
    fail: AtomicBool,
}

impl VoteLogWriter for FailingEntries {
    fn record_vote(&self, _: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
    }
    fn record_commit_vote(&self, _: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
    }
    fn record_view(&self, _: u64) -> ConsensusResult<()> {
        if self.fail.load(Ordering::Relaxed) {
            return Err(ConsensusError::VoteLogFsync("injected".into()));
        }
        Ok(())
    }
    fn record_view_entry_with_domain(&self, view: u64, _: &EntryCertificate, _: QcDomain) -> ConsensusResult<()> {
        self.record_view(view)
    }
}

/// The step-2 follow-up: at view 6 a Decide(9) commits, its entry write
/// fails, so C = 9 stays above the view in memory with the lock below it.
/// The checkpoint taken then is written (C above V is allowed), and the
/// restart re-verifies C and enters 10, durably, with c reset.
#[test]
fn a_failed_decide_entry_leaves_c_above_v_and_the_restart_repairs_it() {
    let (keys, set) = keys();
    let (tx, _rx) = mpsc::channel::<EngineOutput>(4096);
    let log = Arc::new(FailingEntries::default());
    let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
        0,
        keys[0].clone(),
        EpochManager::new(set.clone()),
        BASE,
        MAX,
        tx,
        6,
        fake(5),
        fake(5),
        2,
        5,
        5,
        log.clone(),
    );
    e.enable_h2_v4_signing(ID);
    let c9 = qc(&keys, &set, 9, true, true);
    log.fail.store(true, Ordering::Relaxed);
    let decided = e.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
        view: 9,
        block_hash: c9.block_hash,
        commit_qc: c9,
        validator_changes_hash: B256::ZERO,
    })));
    assert!(decided.is_err(), "the entry write failed");
    assert_eq!((e.current_view(), e.locked_qc().view, e.last_committed_qc().view), (6, 5, 9), "C above V, L not");

    let dir = TempDir::new("decide-c-above-v");
    let store = ConsensusStore::open(&dir.0).expect("open");
    store.vote_log().expect("vote log").record_vote(5, &fake(5)).expect("vote");
    let cp = n42_h2_node::persistence::checkpoint_from(&e);
    assert_eq!((cp.view, cp.last_committed_qc.view), (6, 9));
    store.save(&cp).expect("C above V is checkpointed");
    drop(store);

    let (engine, loaded) = restart(&dir.0, &keys, &set);
    assert_eq!(loaded.view, 6, "load alone keeps the checkpoint's view");
    let engine = engine.expect("C re-verifies");
    assert_eq!((engine.current_view(), engine.consecutive_timeouts()), (10, 0), "C + 1, c reset");
    assert_eq!(engine.last_committed_qc().view, 9);
    drop(engine);
    assert_eq!(reload(&dir.0).view, 10, "the repair is durable");
}

/// The log names view 10, and the journalled TC enters 12 by its
/// HighQC (11). The start enters 12, log first, and leaves the lock; with the
/// HighQC's block journalled after that, no later start calls the log an older
/// one, and nothing is signed twice.
#[test]
fn a_view_entered_by_vat_alone_is_made_up_for_once() {
    let (keys, set) = keys();
    let dir = TempDir::new("vat-alone");
    let (tx, _rx) = mpsc::channel(16);
    let mut probe = ConsensusEngine::new(0, keys[0].clone(), set.clone(), BASE, MAX, tx);
    probe.enable_h2_v4_signing(ID);
    let profile = probe.signing_profile();
    let mut timeouts = TimeoutCollector::new(9, set.len());
    for i in 1..4u32 {
        let signature = profile.sign(&keys[i as usize], &profile.timeout_message(9));
        timeouts.add_timeout(i, signature, QuorumCertificate::genesis()).expect("a timeout");
    }
    let mut tc = timeouts.build_tc_with_profile(&set, profile).expect("a TC");
    tc.high_qc = qc(&keys, &set, 11, false, true);
    let store = ConsensusStore::open(&dir.0).expect("open");
    let log = store.vote_log().expect("vote log");
    log.record_view_entry(10, &EntryCertificate::Tc(tc)).expect("entry");
    log.record_vote(10, &QuorumCertificate::genesis()).expect("vote");
    drop((log, store));

    let whole = |when: &str| {
        let store = ConsensusStore::open(&dir.0).expect("open").for_member(n42_h2_node::persistence::StoreMember {
            key: keys[0].public_key(),
            tenure: 1,
            rotate_from: Some(0),
            epoch_length: 0,
            profile1: true,
            only_validator: false,
        });
        let plan = store.check_start_rules(None, n42_h2_node::start_rules::ElHead::GENESIS).expect("starts");
        assert_eq!((plan.floor, plan.evidence.stale), (n42_h2_node::FloorStart::None, None), "{when}");
    };
    whole("before the first start");
    for (start, signs) in [(1, true), (2, false), (3, false)] {
        let (engine, _) = restart(&dir.0, &keys, &set);
        let mut engine = engine.expect("starts");
        assert_eq!((engine.current_view(), engine.locked_qc().view), (12, 0), "start {start}");
        // The member leads view 12: its own vote there is recorded once.
        assert_eq!(engine.reserve_proposal().expect("written"), signs, "start {start}");
        drop(engine);
        assert_eq!(ConsensusStore::open(&dir.0).expect("open").load().expect("load").expect("a record").view, 12, "start {start}: on disk");
        if start == 1 {
            whole("the view entered, its block not here");
            let header = alloy_consensus::Header {
                number: 1,
                extra_data: n42_h2_consensus::HeaderExtra::for_view(11).encode(),
                ..Default::default()
            };
            let header = n42_h2_consensus::N42Header::from(header);
            let body = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
            let blocks = dir.0.join(n42_h2_node::block_journal::JOURNAL_DIR);
            n42_h2_node::block_journal::BlockJournal::open(blocks)
                .expect("journal")
                .append(1, header.hash_slow(), B256::ZERO, &body)
                .expect("append");
        }
        whole("after a start");
    }
}
