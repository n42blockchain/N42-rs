// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM43: an operator vote floor survives a SIGKILL before the first
//! signature.
//!
//! A node with an existing journal (it voted up to view 6) is started with
//! `--consensus.vote-floor 100`. The start runs as `h2_validator` does it:
//! `ConsensusStore::open` + `load()`, `floor_start(loaded, Some(100))`, the
//! engine built from the recovered state, `set_vote_floor(100)`. The process
//! then signs nothing and is killed with SIGKILL. The restart passes no
//! operator floor: `floor_start(loaded, None)` must still give `Floor(100)`
//! from `vote-floor.bin`, and the restarted engine must refuse to vote in a
//! view in (6, 100].
//!
//! The first life runs in a child process (this test binary re-executed on
//! one test, marked by an environment variable), so the kill is a real
//! process death with no destructors and no buffered state flushed.
//!
//! Control: the child is killed before the start wrote anything (before
//! the vote floor request). The restart without a floor then gives
//! `FloorStart::None` (the journal's watermarks only), and the same engine
//! votes in view 7.
//!
//! Amendment O: a child killed after `begin_vote_floor_request(Some(100))`
//! (the request is written before the vote log is opened) and before
//! `floor_start` leaves `vote-floor-request`; a restart with no floor or a
//! lower one is refused, the same floor is accepted and removes the request.

use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use std::sync::Arc;

use alloy_primitives::{Address, B256};
use n42_h2_consensus::{
    ConsensusEngine, ConsensusEvent, EngineOutput, EpochManager, ValidatorInfo, ValidatorSet, VoteFloor, VoteLogWriter as _,
};
use n42_h2_node::start_rules::ElHead;
use n42_h2_node::{ConsensusCheckpoint, ConsensusStore, FloorStart, StoreError, VoteFloorRecord};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_primitives::consensus::{ConsensusMessage, H2V4ChainIdentity, Proposal, QuorumCertificate};
use tokio::sync::mpsc;

const ID: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 1143, genesis_hash: B256::repeat_byte(0x43) };
const BASE_TIMEOUT_MS: u64 = 60_000;
const MAX_TIMEOUT_MS: u64 = 120_000;
/// The last view the node voted in before the floor start.
const VOTED: u64 = 6;
/// The view the journal resumes at (entered after the vote in 6).
const RESUME: u64 = 7;
/// The operator's floor (`--consensus.vote-floor 100`).
const FLOOR: u64 = 100;
/// The block proposed in view 7 after the restart.
const BLOCK: B256 = B256::repeat_byte(0x7B);

/// Marks the child process; its value is the store directory.
const CHILD_DIR_ENV: &str = "N42_FLOOR_CRASH_CHILD_DIR";
/// `floor` (kill after the floor start) or `before` (kill before it).
const CHILD_MODE_ENV: &str = "N42_FLOOR_CRASH_CHILD_MODE";
/// The child's READY marker, a file in the store directory (the child's
/// stdout is not used: libtest may capture it).
const READY_FILE: &str = "child-ready";
/// How long the parent waits for READY, and the child for its kill.
const CHILD_DEADLINE: Duration = Duration::from_secs(120);

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("n42-floor-crash-{name}-{}", std::process::id()));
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

/// Throwaway BLS keys from fixed test seeds (the same in parent and child).
fn keys() -> (Vec<BlsSecretKey>, ValidatorSet) {
    let keys: Vec<BlsSecretKey> = (0..4u8).map(|i| BlsSecretKey::key_gen(&[0x43 + i; 32]).expect("key")).collect();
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

/// A member that does not lead view 7.
fn follower(keys: &[BlsSecretKey], set: &ValidatorSet) -> u32 {
    let (tx, _rx) = mpsc::channel(16);
    let mut probe = ConsensusEngine::new(0, keys[0].clone(), set.clone(), BASE_TIMEOUT_MS, MAX_TIMEOUT_MS, tx);
    probe.enable_h2_v4_signing(ID);
    let leader = leader_of(&probe, keys, RESUME);
    (0..4u32).find(|i| *i as usize != leader).expect("a follower of view 7")
}

/// The engine as `h2_validator` builds it from a recovered journal.
fn engine_from(
    store: &ConsensusStore,
    recovered: ConsensusCheckpoint,
    keys: &[BlsSecretKey],
    set: &ValidatorSet,
    me: u32,
) -> (ConsensusEngine, mpsc::Receiver<EngineOutput>) {
    let (tx, rx) = mpsc::channel(4096);
    let e = ConsensusEngine::with_recovered_state_and_vote_log(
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
        Arc::new(store.vote_log().expect("the vote log")),
    );
    (e, rx)
}

/// `h2_validator`'s floor step: `(Floor(f), _) | (None, Some(f))` sets the
/// floor, `Abstain` abstains, `(None, None)` leaves the watermarks alone.
fn apply_floor(e: &mut ConsensusEngine, start: FloorStart, operator: Option<u64>) {
    match (start, operator) {
        (FloorStart::Floor(floor), _) | (FloorStart::None, Some(floor)) => e.set_vote_floor(floor).expect("set the floor"),
        (FloorStart::Abstain | FloorStart::AbstainAfterLoss(_), _) => e.abstain_without_floor(),
        (FloorStart::AbstainUnder(floor), _) => e.abstain_under_given_floor(floor).expect("set the floor"),
        (FloorStart::AbstainForLock(floor), _) => e.wait_for_handed_lock(floor).expect("set the floor"),
        (FloorStart::None, None) => {}
    }
}

/// The existing journal: a vote in view 6 in the vote log, and a checkpoint
/// at view 7 with last voted 6.
fn write_journal(dir: &Path) {
    let store = ConsensusStore::open(dir).expect("open a fresh store");
    assert_eq!(store.load().expect("load"), None);
    let log = store.vote_log().expect("the vote log");
    log.record_vote(VOTED, &QuorumCertificate::genesis()).expect("the vote in 6");
    store
        .save(&ConsensusCheckpoint {
            view: RESUME,
            locked_qc: QuorumCertificate::genesis(),
            last_committed_qc: QuorumCertificate::genesis(),
            consecutive_timeouts: 0,
            last_voted_view: VOTED,
            last_commit_voted_view: 0,
        })
        .expect("checkpoint");
    assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::Absent, "no floor file before the floor start");
}

/// The first life, in the child. Modes:
/// * `floor`: the start with `--consensus.vote-floor 100` on the journal,
///   through the engine and `set_vote_floor` as `h2_validator` does it;
/// * `before`: the same start, killed before `floor_start`;
/// * `refloor-before` / `refloor-after`: a journal that already holds a
///   floor; the request for 100 is written and the store and the vote log are
///   opened (as `h2_validator` does), killed before / after
///   `floor_start(Some(100))` (store level);
/// * `request`: the journal without a floor; the request for 100 is written,
///   the vote log opened and the journal loaded, killed before `floor_start`;
/// * `bundle`: an empty datadir; the store and the vote log are opened (the
///   log file is created, as `h2_validator` does), killed before
///   `floor_start`;
/// * `bundle-request`: the same with `--consensus.vote-floor 100`: the
///   request is written before the vote log is created.
///
/// Writes the READY marker and sleeps until killed; never signs. Exits on its
/// own after [`CHILD_DEADLINE`], so a failed parent leaves no orphan.
fn child_life(dir: &Path, mode: &str) {
    let store = ConsensusStore::open(dir).expect("open the store");
    match mode {
        "floor" | "before" => {
            let (keys, set) = keys();
            let me = follower(&keys, &set);
            let loaded = store.load().expect("load").expect("the existing journal");
            assert_eq!(loaded.last_voted_view, VOTED);
            if mode == "floor" {
                let start = store.floor_start(Some(FLOOR), ElHead::GENESIS).expect("floor start");
                assert_eq!(start, FloorStart::Floor(FLOOR));
                let (mut e, mut rx) = engine_from(&store, loaded, &keys, &set, me);
                apply_floor(&mut e, start, Some(FLOOR));
                e.enable_h2_v4_signing(ID);
                assert_eq!(*e.vote_floor(), VoteFloor::At(FLOOR));
                assert!(rx.try_recv().is_err(), "nothing signed or sent");
                // Keep the engine alive across the kill.
                std::mem::forget(e);
            }
        }
        "refloor-before" | "refloor-after" | "request" => {
            store.begin_vote_floor_request(Some(FLOOR)).expect("the request");
            assert_eq!(store.vote_floor_request().expect("request"), Some(FLOOR), "on disk before the vote log is opened");
            let log = store.vote_log().expect("the vote log");
            let loaded = store.load().expect("load").expect("the existing journal");
            assert_eq!(loaded.last_voted_view, VOTED);
            if mode == "refloor-after" {
                assert_eq!(store.floor_start(Some(FLOOR), ElHead::GENESIS).expect("floor start"), FloorStart::Floor(FLOOR));
            }
            std::mem::forget(log);
        }
        "bundle" | "bundle-request" => {
            if mode == "bundle-request" {
                store.begin_vote_floor_request(Some(FLOOR)).expect("the request");
                assert!(!dir.join("vote-log.bin").exists(), "the request comes before the vote log");
            }
            let log = store.vote_log().expect("the vote log");
            assert_eq!(store.load().expect("load"), None, "an empty datadir");
            std::mem::forget(log);
        }
        other => panic!("unknown child mode {other}"),
    }
    std::fs::write(dir.join(READY_FILE), b"ready").expect("the READY marker");
    std::thread::sleep(CHILD_DEADLINE);
    eprintln!("floor-crash child ({mode}): never killed, exiting");
    std::process::exit(3);
}

/// Re-runs this binary on [`floor_crash_child`] in `mode`, waits for READY,
/// then SIGKILLs it.
fn run_and_kill_child(dir: &Path, mode: &str) {
    let exe = std::env::current_exe().expect("the test binary");
    let mut child = Command::new(exe)
        .args(["--exact", "floor_crash_child", "--nocapture", "--test-threads", "1"])
        .env(CHILD_DIR_ENV, dir)
        .env(CHILD_MODE_ENV, mode)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn the child");
    let ready = dir.join(READY_FILE);
    let started = Instant::now();
    while !ready.exists() {
        if let Some(status) = child.try_wait().expect("poll the child") {
            panic!("{mode}: the child exited before READY: {status:?}");
        }
        if started.elapsed() > CHILD_DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{mode}: no READY from the child within {CHILD_DEADLINE:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    std::fs::remove_file(&ready).expect("remove the READY marker");
    let pid = i32::try_from(child.id()).expect("pid");
    // SAFETY: kill(2) on our own child's pid, which has not been reaped.
    let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
    assert_eq!(rc, 0, "kill -9 {pid}");
    let status = child.wait().expect("wait for the killed child");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{mode}: the child died by SIGKILL ({status:?})");
    println!("floor-crash {mode}: child {pid} killed by SIGKILL after READY");
}

/// Restarts with no operator floor. Returns the floor start, the engine's
/// floor and the votes for BLOCK out of a view-7 proposal.
fn restart_with_none(dir: &Path) -> (FloorStart, VoteFloorRecord, VoteFloor, usize) {
    let (keys, set) = keys();
    let me = follower(&keys, &set);
    let store = ConsensusStore::open(dir).expect("reopen the store");
    let loaded = store.load().expect("load").expect("the journal");
    assert_eq!(loaded.last_voted_view, VOTED, "the journal's R1 watermark");
    let start = store.floor_start(None, ElHead::GENESIS).expect("floor start with none");
    let record = store.vote_floor().expect("the floor file");
    let (mut e, mut rx) = engine_from(&store, loaded, &keys, &set, me);
    apply_floor(&mut e, start, None);
    e.enable_h2_v4_signing(ID);
    let floor = *e.vote_floor();
    assert_eq!(e.current_view(), RESUME);

    // View 7, a view in (6, 100]: its leader proposes BLOCK on genesis.
    let proposer = leader_of(&e, &keys, RESUME);
    let message = e.signing_profile().proposal_message(RESUME, BLOCK, &None);
    let proposal = ConsensusMessage::Proposal(Proposal {
        view: RESUME,
        block_hash: BLOCK,
        justify_qc: QuorumCertificate::genesis(),
        proposer: proposer as u32,
        signature: e.signing_profile().sign(&keys[proposer], &message),
        prepare_qc: None,
        tx_root_hash: None,
        validator_changes: None,
    });
    let _ = e.process_event(ConsensusEvent::Message(proposal));
    e.remember_parent(BLOCK, B256::ZERO);
    e.remember_header_view(BLOCK, RESUME);
    let _ = e.process_event(ConsensusEvent::BlockImported(BLOCK));
    let _ = e.process_event(ConsensusEvent::BlockDurable(BLOCK));
    let votes = std::iter::from_fn(|| rx.try_recv().ok())
        .filter(|o| {
            matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::Vote(v)) if v.block_hash == BLOCK)
                || matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::Vote(v)) if v.block_hash == BLOCK)
        })
        .count();
    println!("floor-crash restart: start {start:?}, file {record:?}, engine {floor:?}, votes in view {RESUME}: {votes}");
    (start, record, floor, votes)
}

/// The child's entry point. A no-op unless run as the child.
#[test]
fn floor_crash_child() {
    if let Ok(dir) = std::env::var(CHILD_DIR_ENV) {
        let mode = std::env::var(CHILD_MODE_ENV).expect("child mode");
        child_life(Path::new(&dir), &mode);
    }
}

#[test]
fn an_operator_floor_survives_a_kill_before_the_first_signature() {
    let dir = TempDir::new("floor");
    write_journal(&dir.0);
    run_and_kill_child(&dir.0, "floor");

    let (start, record, floor, votes) = restart_with_none(&dir.0);
    assert_eq!(start, FloorStart::Floor(FLOOR), "the persisted floor applies without the flag");
    assert_eq!(record, VoteFloorRecord::Set(FLOOR), "vote-floor.bin holds 100");
    assert_eq!(floor, VoteFloor::At(FLOOR), "the engine runs under the floor");
    assert!(!floor.permits(RESUME) && !floor.permits(50) && !floor.permits(FLOOR), "no vote in (6, 100]");
    assert!(floor.permits(FLOOR + 1), "votes above the floor are allowed");
    assert_eq!(votes, 0, "no vote in view {RESUME} under the floor");
}

#[test]
fn control_a_kill_before_the_floor_start_leaves_only_the_watermarks() {
    let dir = TempDir::new("before");
    write_journal(&dir.0);
    run_and_kill_child(&dir.0, "before");

    let (start, record, floor, votes) = restart_with_none(&dir.0);
    assert_eq!(start, FloorStart::None, "no floor file: the journal's watermarks only");
    assert_eq!(record, VoteFloorRecord::Absent, "no floor written");
    assert_eq!(floor, VoteFloor::Off);
    assert_eq!(votes, 1, "control: the same harness votes in view {RESUME} without a floor");
}

/// An earlier floored start (store level): `vote-floor.bin` holds `floor`.
fn write_old_floor(dir: &Path, floor: u64) {
    let store = ConsensusStore::open(dir).expect("open");
    assert!(store.load().expect("load").is_some(), "the journal");
    assert_eq!(store.floor_start(Some(floor), ElHead::GENESIS).expect("floor start"), FloorStart::Floor(floor));
    assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::Set(floor));
}

/// The store-level restart with no operator floor.
fn store_restart_with_none(dir: &Path) -> (FloorStart, VoteFloorRecord) {
    let store = ConsensusStore::open(dir).expect("reopen the store");
    let loaded = store.load().expect("load");
    let start = store.floor_start(None, ElHead::GENESIS).expect("floor start with none");
    let record = store.vote_floor().expect("the floor file");
    println!("floor-crash store restart: journal {}, start {start:?}, file {record:?}", loaded.is_some());
    (start, record)
}

/// A store-level start as `h2_validator` runs it: the checks, `load`, and
/// what the checks decided is written. `Err` is a refusal, before any write.
fn store_start(dir: &Path, operator: Option<u64>) -> Result<(FloorStart, VoteFloorRecord), StoreError> {
    let store = ConsensusStore::open(dir).expect("reopen the store");
    let plan = store.check_start_rules(operator, ElHead::GENESIS)?;
    let loaded = store.load().expect("load");
    store.begin_start(&plan).expect("begin the start");
    let start = plan.floor;
    let record = store.vote_floor().expect("the floor file");
    println!("floor-crash store start {operator:?}: journal {}, start {start:?}, file {record:?}", loaded.is_some());
    Ok((start, record))
}

/// The restart is refused by the request for [`FLOOR`]; nothing is written.
fn assert_refused(dir: &Path, operator: Option<u64>, journal: Option<u64>) {
    let before = std::fs::read(dir.join("vote-floor.bin")).ok();
    let err = store_start(dir, operator).expect_err("refused by the request");
    println!("floor-crash refusal {operator:?}: {err}");
    assert!(
        matches!(err, StoreError::VoteFloorRequestRefused { requested: FLOOR, given, journal: j, .. } if given == operator && j == journal),
        "{err}"
    );
    assert!(err.to_string().contains(&format!("--consensus.vote-floor {FLOOR}")), "{err}");
    assert_eq!(std::fs::read(dir.join("vote-floor.bin")).ok(), before, "{operator:?}: the journal's floor is unchanged");
    assert_eq!(read_request(dir), Some(FLOOR), "{operator:?}: the request stays");
}

fn read_request(dir: &Path) -> Option<u64> {
    ConsensusStore::open(dir).expect("open").vote_floor_request().expect("the request file")
}

/// (R) A journal (votes to 6) with an older floor 40 from an earlier floored
/// start. A kill after the request for 100 and before
/// `floor_start(Some(100))` no longer loses the new floor: the restart
/// without the flag, or with the old floor 40, is refused; the same floor is
/// accepted and drops the request. A kill after it keeps 100.
#[test]
fn refloor_a_kill_before_the_floor_start_is_refused_without_the_floor_and_after_it_keeps_the_new() {
    const OLD: u64 = 40;
    let dir = TempDir::new("refloor");
    write_journal(&dir.0);
    write_old_floor(&dir.0, OLD);

    run_and_kill_child(&dir.0, "refloor-before");
    assert_eq!(ConsensusStore::open(&dir.0).expect("open").vote_floor().expect("floor"), VoteFloorRecord::Set(OLD));
    assert_refused(&dir.0, None, Some(OLD));
    assert_refused(&dir.0, Some(OLD), Some(OLD));
    assert_refused(&dir.0, Some(FLOOR - 1), Some(OLD));
    assert_eq!(store_start(&dir.0, Some(FLOOR)).expect("the same floor"), (FloorStart::Floor(FLOOR), VoteFloorRecord::Set(FLOOR)));
    assert_eq!(read_request(&dir.0), None, "the request is gone once journalled");

    let dir = TempDir::new("refloor-after");
    write_journal(&dir.0);
    write_old_floor(&dir.0, OLD);
    run_and_kill_child(&dir.0, "refloor-after");
    assert_eq!(read_request(&dir.0), None, "floor_start removed it before the kill");
    assert_eq!(store_restart_with_none(&dir.0), (FloorStart::Floor(FLOOR), VoteFloorRecord::Set(FLOOR)), "the new floor survives");
}

/// (O) The journal without a floor (votes to 6), a start with
/// `--consensus.vote-floor 100` killed after the request and before
/// `floor_start`: no floor or a lower one is refused, the same floor is
/// accepted, removes the request and holds in the engine; a later plain
/// restart keeps it.
#[test]
fn request_a_kill_before_the_floor_start_refuses_a_lower_or_no_floor() {
    let dir = TempDir::new("request");
    write_journal(&dir.0);
    run_and_kill_child(&dir.0, "request");
    assert_eq!(ConsensusStore::open(&dir.0).expect("open").vote_floor().expect("floor"), VoteFloorRecord::Absent);
    assert_refused(&dir.0, None, None);
    // Passed by the record (view 7): the request stands in its way all the same.
    assert_refused(&dir.0, Some(VOTED), None);
    assert_eq!(read_request(&dir.0), Some(FLOOR), "the request stays");
    assert_refused(&dir.0, Some(RESUME), None);
    assert_refused(&dir.0, Some(FLOOR - 1), None);
    assert_eq!(store_start(&dir.0, Some(FLOOR)).expect("the same floor"), (FloorStart::Floor(FLOOR), VoteFloorRecord::Set(FLOOR)));
    assert_eq!(read_request(&dir.0), None, "the request is gone once journalled");
    assert!(!dir.0.join("vote-floor-request").exists());

    let (start, record, floor, votes) = restart_with_none(&dir.0);
    assert_eq!((start, record), (FloorStart::Floor(FLOOR), VoteFloorRecord::Set(FLOOR)));
    assert_eq!(floor, VoteFloor::At(FLOOR));
    assert_eq!(votes, 0, "no vote in view {RESUME} under the floor");
}

/// (B) A first start on an empty datadir (from a bundle): the vote log is
/// created with the empty record, then the kill comes before the floor is
/// recorded. That log stays (20 bytes, so a script's `[ -s vote-log.bin ]`
/// does not tell it from a journal); the restart without a floor abstains and records `NoFloor`.
#[test]
fn bundle_first_start_killed_before_the_floor_start_abstains() {
    let dir = TempDir::new("bundle");
    run_and_kill_child(&dir.0, "bundle");
    let log = dir.0.join("vote-log.bin");
    let size = std::fs::metadata(&log).expect("vote-log.bin exists after the kill").len();
    assert_eq!(size, 20, "a vote log holding the empty record, not 0 bytes");
    assert!(!dir.0.join("vote-floor.bin").exists(), "no floor file before the floor start");
    assert_eq!(store_restart_with_none(&dir.0), (FloorStart::Abstain, VoteFloorRecord::NoFloor));
}

/// (B+O) A first start on an empty datadir with `--consensus.vote-floor 100`:
/// the request is written before the vote log is created, then the kill
/// comes before `floor_start`. The restart without a floor no longer
/// abstains (nor takes a floor from view reports): it is refused, as is a
/// lower floor; the same floor is accepted and drops the request.
#[test]
fn bundle_first_start_with_a_floor_killed_before_the_floor_start_is_refused_without_it() {
    let dir = TempDir::new("bundle-request");
    run_and_kill_child(&dir.0, "bundle-request");
    let size = std::fs::metadata(dir.0.join("vote-log.bin")).expect("vote-log.bin exists after the kill").len();
    assert_eq!(size, 20, "a vote log holding the empty record, not 0 bytes");
    assert!(!dir.0.join("vote-floor.bin").exists(), "no floor file before the floor start");
    assert_refused(&dir.0, None, None);
    assert!(!dir.0.join("vote-floor.bin").exists(), "the refusal wrote no NoFloor");
    assert_refused(&dir.0, Some(0), None);
    assert_refused(&dir.0, Some(FLOOR - 1), None);
    assert_eq!(store_start(&dir.0, Some(FLOOR)).expect("the same floor"), (FloorStart::Floor(FLOOR), VoteFloorRecord::Set(FLOOR)));
    assert_eq!(read_request(&dir.0), None, "the request is gone once journalled");
    assert_eq!(store_start(&dir.0, None).expect("a plain restart"), (FloorStart::Floor(FLOOR), VoteFloorRecord::Set(FLOOR)));
}
