// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-1 (`docs/V14_SPEC_DRAFT.md`, "Durability", "Consistency test at
//! start", "Rollback v1.4 -> v1.3"): the entry-certificate journal across
//! crashes, and its compatibility with the v1.3 pin.
//!
//! A real engine runs on the real file vote log through a fixed scenario
//! (four validators, this node is 2):
//!
//! | op | what | why |
//! |---|---|---|
//! | 0 | entry(5, JC) | weak-sync join on Timeouts of 0 and 1 at view 5 |
//! | 1 | Timeout(5) | E7a: it times the joined view out at once |
//! | 2 | entry(6, TC(5)) | its own Timeout completes TC(5); it leads 6, `NewView` after the write |
//! | 3 | Vote(6) | votes for view 6's proposal |
//! | 4 | Timeout(6) | times view 6 out |
//! | 5 | entry(7, TC(6)) | TC(6) adopted: the third entry flips back to slot A |
//!
//! A crash is the process dying at an op: before it (the op and all later
//! ones fail: nothing more is durable) or after it. Each restart reopens the
//! store, seeds the engine from the journal and is checked against the
//! start rule: E (the maximal journalled enter, at least 1) against S (the
//! highest signed view). Torn writes are injected into the file after the
//! crash: the read is fail-closed per slot and never refuses a start.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use alloy_primitives::B256;
use n42_h2_consensus::{
    ConsensusEngine, ConsensusError, ConsensusEvent, ConsensusResult, EngineOutput, EpochManager, TimeoutCollector,
    ValidatorInfo, ValidatorSet, VoteLogWriter, VoteRules,
};
use n42_h2_node::{ConsensusStore, FileVoteLog};
use n42_h2_primitives::consensus::{
    ConsensusMessage, EntryCertificate, H2V4ChainIdentity, Proposal, QcDomain, QuorumCertificate,
    TimeoutCertificate, TimeoutMessage,
};
use n42_h2_primitives::BlsSecretKey;
use tokio::sync::mpsc;

const ME: u32 = 2;
const IDENTITY: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) };

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("n42-v14-entry-{name}-{}", std::process::id()));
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

fn keys() -> Vec<BlsSecretKey> {
    (0..4u8).map(|i| BlsSecretKey::key_gen(&[0x90 + i; 32]).expect("key")).collect()
}

fn set(keys: &[BlsSecretKey]) -> ValidatorSet {
    let infos: Vec<ValidatorInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, sk)| ValidatorInfo {
            address: alloy_primitives::Address::with_last_byte(i as u8),
            bls_public_key: sk.public_key(),
            p2p_peer_id: None,
        })
        .collect();
    ValidatorSet::new(&infos, 1)
}

/// Where the process dies.
#[derive(Clone, Copy, Debug)]
enum Crash {
    /// Op `n` and every later op fail.
    Before(usize),
    /// Op `n` is durable; every later op fails.
    After(usize),
}

/// The file vote log, dying at a crash point.
#[derive(Debug)]
struct CrashLog {
    inner: FileVoteLog,
    crash: Crash,
    ops: AtomicUsize,
    dead: AtomicBool,
}

impl CrashLog {
    fn op(&self, write: impl FnOnce() -> ConsensusResult<()>) -> ConsensusResult<()> {
        let dead = || Err(ConsensusError::VoteLogFsync("crashed".into()));
        if self.dead.load(Ordering::SeqCst) {
            return dead();
        }
        let n = self.ops.fetch_add(1, Ordering::SeqCst);
        match self.crash {
            Crash::Before(at) if n >= at => {
                self.dead.store(true, Ordering::SeqCst);
                dead()
            }
            Crash::After(at) if n >= at => {
                self.dead.store(true, Ordering::SeqCst);
                write()
            }
            _ => write(),
        }
    }
}

impl VoteLogWriter for CrashLog {
    fn record_vote(&self, view: u64, lock: &QuorumCertificate) -> ConsensusResult<()> {
        self.op(|| self.inner.record_vote(view, lock))
    }
    fn record_commit_vote(&self, view: u64, lock: &QuorumCertificate) -> ConsensusResult<()> {
        self.op(|| self.inner.record_commit_vote(view, lock))
    }
    fn record_timeout(&self, view: u64, lock: &QuorumCertificate) -> ConsensusResult<()> {
        self.op(|| self.inner.record_timeout(view, lock))
    }
    fn record_view(&self, view: u64) -> ConsensusResult<()> {
        self.op(|| self.inner.record_view(view))
    }
    fn record_view_entry(&self, view: u64, entry: &EntryCertificate) -> ConsensusResult<()> {
        self.op(|| self.inner.record_view_entry(view, entry))
    }
    fn record_view_with_timeouts(&self, view: u64, timeouts: u32) -> ConsensusResult<()> {
        self.op(|| self.inner.record_view_with_timeouts(view, timeouts))
    }
    fn record_view_entry_with_timeouts(
        &self,
        view: u64,
        entry: &EntryCertificate,
        domain: QcDomain,
        timeouts: u32,
    ) -> ConsensusResult<()> {
        self.op(|| self.inner.record_view_entry_with_timeouts(view, entry, domain, timeouts))
    }
    fn record_vote_floor(&self, floor: u64) -> ConsensusResult<()> {
        self.op(|| self.inner.record_vote_floor(floor))
    }
    fn record_collected_floor(&self, floor: u64) -> ConsensusResult<()> {
        self.op(|| self.inner.record_collected_floor(floor))
    }
    fn record_given_floor(&self, floor: u64) -> ConsensusResult<()> {
        self.op(|| self.inner.record_given_floor(floor))
    }
    fn record_own_key(&self, record: &n42_h2_consensus::OwnKeyRecord) -> ConsensusResult<()> {
        self.op(|| self.inner.record_own_key(record))
    }
    fn record_floor_barred(&self) -> ConsensusResult<()> {
        self.op(|| self.inner.record_floor_barred())
    }
}

fn configure(e: &mut ConsensusEngine) {
    e.enable_h2_v4_signing(IDENTITY);
    e.set_vote_rules(VoteRules::TODAY);
    e.set_rotate_on_timeout(Some(0), 10_800);
}

fn timeout_event(e: &ConsensusEngine, sks: &[BlsSecretKey], view: u64, sender: u32) -> ConsensusEvent {
    let profile = e.signing_profile();
    ConsensusEvent::Message(ConsensusMessage::Timeout(TimeoutMessage {
        view,
        high_qc: QuorumCertificate::genesis(),
        sender,
        signature: profile.sign(&sks[sender as usize], &profile.timeout_message(view)),
    }))
}

fn tc(e: &ConsensusEngine, sks: &[BlsSecretKey], vs: &ValidatorSet, view: u64, signers: &[u32]) -> TimeoutCertificate {
    let profile = e.signing_profile();
    let mut collector = TimeoutCollector::new(view, vs.len());
    for &i in signers {
        collector
            .add_timeout(i, profile.sign(&sks[i as usize], &profile.timeout_message(view)), QuorumCertificate::genesis())
            .expect("a timeout");
    }
    collector.build_tc_with_profile(vs, profile).expect("a TC")
}

fn drain(rx: &mut mpsc::Receiver<EngineOutput>) -> Vec<EngineOutput> {
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

/// What the scenario observed before the crash.
#[derive(Debug, Default)]
struct Run {
    new_views: usize,
    voted_6: bool,
}

/// Runs the scenario on the store at `dir` until the crash.
fn run(dir: &Path, crash: Crash) -> Run {
    let sks = keys();
    let vs = set(&sks);
    let store = ConsensusStore::open(dir).expect("open");
    assert!(store.load().expect("load").is_none(), "the scenario starts fresh");
    let log = Arc::new(CrashLog { inner: store.vote_log().expect("log"), crash, ops: AtomicUsize::new(0), dead: AtomicBool::new(false) });
    let (tx, mut rx) = mpsc::channel(4096);
    let mut e = ConsensusEngine::with_epoch_manager_and_vote_log(
        ME,
        sks[ME as usize].clone(),
        EpochManager::new(vs.clone()),
        60_000,
        120_000,
        tx,
        log,
    );
    configure(&mut e);
    let mut seen = Run::default();
    // ops 0-2: the join to 5 on Timeouts of 0 and 1, then TC(5) with its own.
    let _ = e.process_event(timeout_event(&e, &sks, 5, 0));
    let _ = e.process_event(timeout_event(&e, &sks, 5, 1));
    let out = drain(&mut rx);
    seen.new_views = out.iter().filter(|o| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::NewView(_)))).count();
    if e.current_view() == 6 {
        // op 3: view 6's proposal (this node leads it; a follower's vote is
        // the same record, so the test proposes as the leader would).
        let block = B256::repeat_byte(6);
        let profile = e.signing_profile();
        let proposal = Proposal {
            view: 6,
            block_hash: block,
            justify_qc: QuorumCertificate::genesis(),
            proposer: ME,
            signature: profile.sign(&sks[ME as usize], &profile.proposal_message(6, block, &None)),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };
        let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal)));
        e.remember_parent(block, B256::ZERO);
        let _ = e.process_event(ConsensusEvent::BlockImported(block));
        seen.voted_6 = e.last_voted_view() >= 6;
        // op 4: the view times out.
        let _ = e.on_timeout();
        // op 5: TC(6) adopted, entered 7.
        let tc6 = tc(&e, &sks, &vs, 6, &[0, 1, 3]);
        let _ = e.adopt_embedded_tc(&tc6);
    }
    seen
}

/// The restarted node.
struct Restart {
    engine: ConsensusEngine,
    sks: Vec<BlsSecretKey>,
    vs: ValidatorSet,
    _rx: mpsc::Receiver<EngineOutput>,
}

fn restart(dir: &Path) -> Option<Restart> {
    restart_with_base(dir, 60_000)
}

/// [`restart`] with the base view timeout `base_ms`.
fn restart_with_base(dir: &Path, base_ms: u64) -> Option<Restart> {
    let sks = keys();
    let vs = set(&sks);
    let store = ConsensusStore::open(dir).expect("reopen");
    let loaded = store.load().expect("a v1.4 journal always loads")?;
    let (tx, rx) = mpsc::channel(4096);
    let mut engine = ConsensusEngine::with_recovered_state_and_vote_log(
        ME,
        sks[ME as usize].clone(),
        EpochManager::new(vs.clone()),
        base_ms,
        120_000,
        tx,
        loaded.view,
        loaded.locked_qc,
        loaded.last_committed_qc,
        loaded.consecutive_timeouts,
        loaded.last_voted_view,
        loaded.last_commit_voted_view,
        Arc::new(store.vote_log().expect("log")),
    );
    configure(&mut engine);
    engine.restore_entry_certificates(store.entry_certificates().expect("never an error"));
    Some(Restart { engine, sks, vs, _rx: rx })
}

impl Restart {
    fn e_s(&self) -> (u64, u64) {
        (self.engine.journalled_enter(), self.engine.highest_signed_view())
    }
}

fn vote_log_path(dir: &Path) -> PathBuf {
    dir.join("vote-log.bin")
}

/// Slot A's and slot B's fixed offsets in the vote log (after the
/// record's 4096-byte sector, 64 KiB each), and the end of slot B's bytes.
const SLOT_A: usize = 4096;
const SLOT_B: usize = 4096 + 64 * 1024;

fn slots(dir: &Path) -> (usize, usize, usize) {
    let buf = std::fs::read(vote_log_path(dir)).expect("read");
    assert_eq!(&buf[SLOT_B..SLOT_B + 8], b"N42ENTS1", "slot B written");
    let len_b = u32::from_le_bytes(buf[SLOT_B + 17..SLOT_B + 21].try_into().expect("4")) as usize;
    (SLOT_A, SLOT_B, SLOT_B + 21 + len_b + 4)
}

fn flip_byte(dir: &Path, at: usize) {
    let path = vote_log_path(dir);
    let mut buf = std::fs::read(&path).expect("read");
    buf[at] ^= 0x5a;
    std::fs::write(&path, buf).expect("write");
}

// ---------------------------------------------------------------- crashes --

/// 1. Before the first entry write (the JC of the join): nothing durable,
///    a fresh start.
#[test]
fn crash_before_the_jc_write_is_a_fresh_start() {
    let dir = TempDir::new("c1");
    run(&dir.0, Crash::Before(0));
    assert!(restart(&dir.0).is_none(), "an empty vote log is a fresh datadir");
}

/// 2. After the JC write, before the E7a Timeout record: E = 5, S = 0.
#[test]
fn crash_after_the_jc_write_before_the_timeout_record() {
    let dir = TempDir::new("c2");
    run(&dir.0, Crash::After(0));
    let r = restart(&dir.0).expect("a journal");
    assert_eq!(r.e_s(), (5, 0));
    assert!(!r.engine.view_report_silenced());
    assert_eq!(r.engine.current_view(), 5);
}

/// 3. After the Timeout record of the joined view, before the TC write:
///    E = 5 = S, consistent.
#[test]
fn crash_after_the_timeout_record_before_the_tc_write() {
    let dir = TempDir::new("c3");
    run(&dir.0, Crash::After(1));
    let r = restart(&dir.0).expect("a journal");
    assert_eq!(r.e_s(), (5, 5));
    assert!(!r.engine.view_report_silenced());
}

/// 4. The TC write itself fails: the view is not entered and no `NewView`
///    goes out; the restart is the state of point 3.
#[test]
fn crash_at_the_tc_write_sends_no_new_view() {
    let dir = TempDir::new("c4");
    let seen = run(&dir.0, Crash::Before(2));
    assert_eq!(seen.new_views, 0, "no NewView without the entry write");
    let r = restart(&dir.0).expect("a journal");
    assert_eq!(r.e_s(), (5, 5));
    assert_eq!(r.engine.current_view(), 5);
}

/// 5. After the TC write, around the `NewView` send (the `NewView` is the next
///    thing the process does): E = 6, S = 5, and the `NewView` went out only
///    after the write.
#[test]
fn crash_after_the_tc_write_around_the_new_view() {
    let dir = TempDir::new("c5");
    let seen = run(&dir.0, Crash::After(2));
    assert_eq!(seen.new_views, 1, "the NewView follows the durable write");
    let r = restart(&dir.0).expect("a journal");
    assert_eq!(r.e_s(), (6, 5));
    assert_eq!(r.engine.current_view(), 6);
    assert!(!r.engine.view_report_silenced());
}

/// 6. The vote record fails (crash before it): no vote went out, S stays 5.
#[test]
fn crash_before_the_vote_record() {
    let dir = TempDir::new("c6");
    let seen = run(&dir.0, Crash::Before(3));
    assert!(!seen.voted_6);
    let r = restart(&dir.0).expect("a journal");
    assert_eq!(r.e_s(), (6, 5));
}

/// 7. After the vote record: E = 6 = S.
#[test]
fn crash_after_the_vote_record() {
    let dir = TempDir::new("c7");
    let seen = run(&dir.0, Crash::After(3));
    assert!(seen.voted_6, "the scenario voted in view 6");
    let r = restart(&dir.0).expect("a journal");
    assert_eq!(r.e_s(), (6, 6));
    assert!(!r.engine.view_report_silenced());
}

/// 8. After the slot flip back to A (the third entry, TC(6) into the slot
///    of the JC): E = 7, S = 6; the previous TC(5) is still in slot B.
#[test]
fn crash_after_the_slot_flip() {
    let dir = TempDir::new("c8");
    run(&dir.0, Crash::After(5));
    let store = ConsensusStore::open(&dir.0).expect("open");
    let certs = store.entry_certificates().expect("certs");
    let views: Vec<(&str, u64)> = certs.iter().map(|c| (c.kind_name(), c.view())).collect();
    assert_eq!(views, vec![("TC", 6), ("TC", 5)], "A holds the newest, B the previous");
    drop(store);
    let r = restart(&dir.0).expect("a journal");
    assert_eq!(r.e_s(), (7, 6));
}

/// 9. A torn slot flip (the newest slot A damaged): fail-closed fallback to
///    slot B. E = 6 = S: consistent, as nothing was signed in 7.
#[test]
fn a_torn_slot_flip_falls_back_to_the_other_slot() {
    let dir = TempDir::new("c9");
    run(&dir.0, Crash::After(5));
    let (a, _, _) = slots(&dir.0);
    flip_byte(&dir.0, a + 20);
    let r = restart(&dir.0).expect("never refuses a start");
    assert_eq!(r.e_s(), (6, 6));
    assert!(!r.engine.view_report_silenced());
}

/// 10. A torn newest slot after the TC write (slot B, TC(5), damaged in its
///     checksum): the JC in slot A counts, E = 5 = S.
#[test]
fn a_torn_tc_slot_falls_back_to_the_jc() {
    let dir = TempDir::new("c10");
    run(&dir.0, Crash::After(2));
    let (_, b, end) = slots(&dir.0);
    flip_byte(&dir.0, end - 1);
    assert!(b < end);
    let r = restart(&dir.0).expect("never refuses a start");
    assert_eq!(r.e_s(), (5, 5));
    assert!(!r.engine.view_report_silenced());
}

/// 11. Both slots torn after the vote in 6: no entry record, E = 1 < S = 6.
///     The node does not abstain and does not refuse to start: it signs by
///     its vote record (no second vote in 6) and answers no view request
///     until an entry reaches 6.
#[test]
fn both_slots_torn_is_silent_until_the_next_entry() {
    let dir = TempDir::new("c11");
    run(&dir.0, Crash::After(3));
    let (a, b, _) = slots(&dir.0);
    flip_byte(&dir.0, a + 20);
    flip_byte(&dir.0, b + 20);
    let mut r = restart(&dir.0).expect("never refuses a start");
    assert_eq!(r.e_s(), (1, 6));
    assert!(r.engine.view_report_silenced());
    assert!(r.engine.view_report_certificate().is_none());
    assert!(!r.engine.vote_floor().is_abstaining(), "not the no-journal case");
    assert_eq!(r.engine.last_voted_view(), 6, "the vote record still binds");
    let tc6 = tc(&r.engine, &r.sks, &r.vs, 6, &[0, 1, 3]);
    assert!(r.engine.adopt_embedded_tc(&tc6).expect("adopt"));
    assert_eq!(r.e_s(), (7, 6));
    assert!(r.engine.view_report_certificate().is_some(), "answers after the entry");
}

/// 12. A file cut inside slot B (a torn tail) after the Timeout of 6: slot A
///     still counts (the JC, E = 5), S = 6: silent, still signing; the core
///     record and the view are intact.
#[test]
fn a_truncated_slot_b_keeps_slot_a() {
    let dir = TempDir::new("c12");
    run(&dir.0, Crash::After(4));
    let (_, b, _) = slots(&dir.0);
    let path = vote_log_path(&dir.0);
    let buf = std::fs::read(&path).expect("read");
    std::fs::write(&path, &buf[..b + 30]).expect("truncate");
    let r = restart(&dir.0).expect("never refuses a start");
    assert_eq!(r.e_s(), (5, 6));
    assert!(r.engine.view_report_silenced());
    assert_eq!(r.engine.current_view(), 6);
}

// ------------------------------------------------------ v1.3 compatibility --

/// The v1.3 pin's vote-log reader (`crates/n42/h2-node/src/persistence.rs`
/// at `cc2b119c3`, `FileVoteLog::decode` and `decode_view_ext`, identical on
/// main before v1.4), frozen here: `(vote, commit, lock view, current view)`.
mod v13_pin {
    use n42_h2_primitives::consensus::QuorumCertificate;

    const LEGACY_RECORD_LEN: usize = 8 + 8 + 4;
    const VIEW_EXT_MAGIC: &[u8; 8] = b"N42VIEW1";
    const VIEW_EXT_LEN: usize = 8 + 8 + 4;

    pub(super) fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = u32::MAX;
        for &byte in bytes {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    fn decode_view_ext(buf: &[u8], at: usize) -> u64 {
        let Some(ext) = buf.get(at..at + VIEW_EXT_LEN) else { return 0 };
        if &ext[..8] != VIEW_EXT_MAGIC {
            return 0;
        }
        let stored = u32::from_le_bytes(ext[16..20].try_into().expect("4 bytes"));
        if stored != crc32(&buf[..at + 16]) {
            return 0;
        }
        u64::from_le_bytes(ext[8..16].try_into().expect("8 bytes"))
    }

    /// `Err(())` is the pin's `CorruptVoteLog`, which stops the node.
    pub(super) fn decode(buf: &[u8]) -> Result<(u64, u64, Option<u64>, u64), ()> {
        if buf.is_empty() {
            return Ok((0, 0, None, 0));
        }
        let u64_at = |at: usize| buf.get(at..at + 8).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes);
        let u32_at = |at: usize| buf.get(at..at + 4).and_then(|b| b.try_into().ok()).map(u32::from_le_bytes);
        if buf.len() == LEGACY_RECORD_LEN {
            return match (u64_at(0), u64_at(8), u32_at(16)) {
                (Some(vote), Some(commit), Some(stored)) if stored == crc32(&buf[..16]) => Ok((vote, commit, None, 0)),
                _ => Err(()),
            };
        }
        let (Some(vote), Some(commit), Some(qc_len)) = (u64_at(0), u64_at(8), u32_at(16)) else { return Err(()) };
        let qc_end = 20usize.checked_add(qc_len as usize).ok_or(())?;
        let Some(stored) = u32_at(qc_end) else { return Err(()) };
        if stored != crc32(&buf[..qc_end]) {
            return Err(());
        }
        let lock: QuorumCertificate = bincode::deserialize(&buf[20..qc_end]).map_err(|_| ())?;
        Ok((vote, commit, Some(lock.view), decode_view_ext(buf, qc_end + 4)))
    }

    /// The pin's writer (`FileVoteLog::write`): rewritten in place from
    /// offset 0, never truncated.
    pub(super) fn write_in_place(old: &[u8], vote: u64, commit: u64, lock: &QuorumCertificate, view: u64) -> Vec<u8> {
        let encoded = bincode::serialize(lock).expect("lock");
        let mut buf = Vec::new();
        buf.extend_from_slice(&vote.to_le_bytes());
        buf.extend_from_slice(&commit.to_le_bytes());
        buf.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        buf.extend_from_slice(&encoded);
        let crc = crc32(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());
        if view > 0 {
            buf.extend_from_slice(VIEW_EXT_MAGIC);
            buf.extend_from_slice(&view.to_le_bytes());
            let crc = crc32(&buf);
            buf.extend_from_slice(&crc.to_le_bytes());
        }
        let mut file = old.to_vec();
        if file.len() < buf.len() {
            file.resize(buf.len(), 0);
        }
        file[..buf.len()].copy_from_slice(&buf);
        file
    }
}

/// Downgrade v1.4 -> v1.3 -> v1.4. The pin starts on a v1.4 journal with
/// every v1.3 field intact (no journal action, nothing cleared); it signs in
/// view 7 and rewrites its record; the re-upgraded v1.4 starts, keeps every
/// field, and counts as a first upgrade: E < S, silent, still signing.
#[test]
fn v13_pin_starts_on_a_v14_journal_and_a_reupgrade_is_a_first_upgrade() {
    let dir = TempDir::new("down");
    run(&dir.0, Crash::After(5));
    let path = vote_log_path(&dir.0);
    let v14 = std::fs::read(&path).expect("read");
    // The pin reads it: the same watermarks, lock and view v1.4 reads.
    let (vote, commit, lock, view) = v13_pin::decode(&v14).expect("the pin starts");
    let r = restart(&dir.0).expect("v1.4 reads it");
    assert_eq!((vote, commit, view), (r.engine.last_voted_view(), r.engine.last_commit_voted_view(), 7));
    assert_eq!(lock, Some(r.engine.locked_qc().view));
    drop(r);
    // On v1.3 it times out view 7 (record_timeout raises both watermarks)
    // and rewrites the record in place, dropping nothing it reads.
    let lock_qc = QuorumCertificate::genesis();
    let rewritten = v13_pin::write_in_place(&v14, 7, 7, &lock_qc, 7);
    assert_eq!(v13_pin::decode(&rewritten).expect("the pin re-reads"), (7, 7, Some(0), 7));
    std::fs::write(&path, &rewritten).expect("write");
    // Re-upgrade: v1.4 starts (never refuses), S = 7; whatever entry
    // certificates survive behind the pin's record enter at most 7, and
    // with any of them below S the node is silent until its next entry.
    let mut r = restart(&dir.0).expect("v1.4 starts after the interlude");
    assert_eq!(r.engine.highest_signed_view(), 7);
    let (e, s) = r.e_s();
    assert!(e <= 7);
    assert_eq!(r.engine.view_report_silenced(), e < s);
    // The pin's record is the same length as the v1.4 core record here, so
    // the slots behind it are the v1.4 ones: TC(6) enters 7 = S. Damage
    // them (as a pin whose lock grew would misplace them) and it is the
    // first-upgrade state: E = 1 < S, silent, until an entry reaches S.
    let (a, b, _) = slots(&dir.0);
    flip_byte(&dir.0, a + 20);
    flip_byte(&dir.0, b + 20);
    drop(r);
    r = restart(&dir.0).expect("starts");
    assert_eq!(r.e_s(), (1, 7));
    assert!(r.engine.view_report_certificate().is_none());
    let tc7 = tc(&r.engine, &r.sks, &r.vs, 7, &[0, 1, 3]);
    assert!(r.engine.adopt_embedded_tc(&tc7).expect("adopt"));
    assert_eq!(r.e_s(), (8, 7));
    assert!(r.engine.view_report_certificate().is_some());
}

/// Upgrade v1.3 -> v1.4: a record written by the pin's writer (no entry
/// entry slots) loads in v1.4 with every field and no entry certificate; a
/// node that signed is at E < S and silent, one that never signed is
/// consistent; the first v1.4 entry write keeps the pin-readable prefix.
#[test]
fn v14_starts_on_a_v13_pin_journal() {
    let dir = TempDir::new("up");
    let path = vote_log_path(&dir.0);
    let lock = QuorumCertificate::genesis();
    std::fs::write(&path, v13_pin::write_in_place(&[], 12, 11, &lock, 13)).expect("a v1.3 record");
    let mut r = restart(&dir.0).expect("v1.4 starts on a v1.3 journal");
    assert_eq!(r.engine.current_view(), 13);
    assert_eq!((r.engine.last_voted_view(), r.engine.last_commit_voted_view()), (12, 11));
    assert!(r.engine.journalled_entry().is_none());
    assert_eq!(r.e_s(), (1, 12));
    assert!(r.engine.view_report_silenced(), "first upgrade: no reply");
    // Its first entry: v1.4 writes slot A; the pin still reads the
    // record in front of it unchanged.
    let tc13 = tc(&r.engine, &r.sks, &r.vs, 13, &[0, 1, 3]);
    assert!(r.engine.adopt_embedded_tc(&tc13).expect("adopt"));
    assert!(!r.engine.view_report_silenced());
    drop(r);
    let v14 = std::fs::read(&path).expect("read");
    assert_eq!(v13_pin::decode(&v14).expect("the pin reads it"), (12, 11, Some(0), 14));
    assert_eq!(&v14[SLOT_A..SLOT_A + 8], b"N42ENTS1");
}

/// 13. A torn slot write leaves the vote record intact: half of slot B's
///     new bytes reach the disk (the rest is garbage). The record reads the
///     same in v1.4 and in the v1.3 pin, slot A is untouched, and E falls
///     back to slot A's certificate.
#[test]
fn a_torn_slot_write_leaves_the_vote_record_intact() {
    let dir = TempDir::new("c13");
    run(&dir.0, Crash::After(3));
    let path = vote_log_path(&dir.0);
    let before = std::fs::read(&path).expect("read");
    let (a, b, end) = slots(&dir.0);
    let mut torn = before.clone();
    for byte in &mut torn[b + (end - b) / 2..end] {
        *byte = 0xA5;
    }
    std::fs::write(&path, &torn).expect("write");
    assert_eq!(&torn[..a], &before[..a], "the record's sector untouched");
    assert_eq!(&torn[a..b], &before[a..b], "slot A untouched");
    assert_eq!(v13_pin::decode(&torn).expect("the pin reads the record"), (6, 5, Some(0), 6));
    let r = restart(&dir.0).expect("starts");
    assert_eq!((r.engine.last_voted_view(), r.engine.current_view()), (6, 6));
    assert_eq!(r.e_s(), (5, 6), "slot A's JC; slot B's TC(5) lost");
    assert!(r.engine.view_report_silenced());
}

/// The v1.4 vote record is the v1.3 record byte for byte, at offset 0; the
/// entry slots live only in their own regions past the record's sector.
/// AM33: the only bytes after the pin's record are the timeout-counter
/// extension (here the scenario entered view 7 after two Timeouts), which
/// the pin ignores.
#[test]
fn the_vote_record_bytes_are_the_v13_bytes() {
    let dir = TempDir::new("bytes");
    run(&dir.0, Crash::After(5));
    let v14 = std::fs::read(vote_log_path(&dir.0)).expect("read");
    let (vote, commit, _, view) = v13_pin::decode(&v14).expect("the pin reads it");
    let pin = v13_pin::write_in_place(&[], vote, commit, &QuorumCertificate::genesis(), view);
    assert_eq!(&v14[..pin.len()], pin.as_slice(), "the record is the pin's");
    let ext = &v14[pin.len()..pin.len() + TIMEOUTS_EXT_LEN];
    assert_eq!(&ext[..8], TIMEOUTS_EXT_MAGIC, "the timeout counter follows the view");
    assert_eq!(u32::from_le_bytes(ext[8..12].try_into().expect("4")), 2, "entered 7 after Timeouts in 5 and 6");
    assert_eq!(u32::from_le_bytes(ext[12..16].try_into().expect("4")), v13_pin::crc32(&v14[..pin.len() + 12]));
    let end = pin.len() + TIMEOUTS_EXT_LEN;
    assert!(v14[end..SLOT_A].iter().all(|b| *b == 0), "nothing else between the record and slot A");
    // The full size, zeros behind slot B's certificate: the pin reads it as it
    // reads the file cut behind the record.
    assert_eq!(v14.len(), SLOT_B + 64 * 1024);
    assert_eq!(v13_pin::decode(&v14), v13_pin::decode(&v14[..end]));
    assert!(end <= SLOT_A, "the record keeps one sector");
}

// ------------------------------------------- AM33 timeout counter journal --

/// The AM33 timeout-counter extension (`persistence.rs`): magic, count u32
/// LE, crc32 over everything before it.
const TIMEOUTS_EXT_MAGIC: &[u8; 8] = b"N42TOUT1";
const TIMEOUTS_EXT_LEN: usize = 8 + 4 + 4;

/// Times the current view out and adopts its TC from the other three: the
/// next view is entered after this node's own Timeout, so with one more
/// consecutive timeout.
fn time_out_and_advance(e: &mut ConsensusEngine, sks: &[BlsSecretKey], vs: &ValidatorSet) {
    let view = e.current_view();
    e.on_timeout().expect("timeout");
    let certificate = tc(e, sks, vs, view, &[0, 1, 3]);
    assert!(e.adopt_embedded_tc(&certificate).expect("adopt"), "the TC moves the view");
    assert_eq!(e.current_view(), view + 1);
}

/// A member restarted after consecutive timeouts arms the view it resumes
/// with the backoff it had before the restart, not the base timeout (the
/// counter rides in the view-entry record; the checkpoint is written only
/// at a commit, where the count is 0). Its count after the next Timeout,
/// and so the next view's timer, backs off from the restored count, as its
/// peers' do; the timed-out view itself re-sends at the base (AM42 item 2).
#[test]
fn a_restart_keeps_the_timeout_backoff_of_the_view_it_resumes() {
    let dir = TempDir::new("am33");
    let sks = keys();
    let vs = set(&sks);
    let base = 1_000;
    let (armed_before, next_before, view_before, count_before) = {
        let store = ConsensusStore::open(&dir.0).expect("open");
        let (tx, _rx) = mpsc::channel(4096);
        let mut e = ConsensusEngine::with_epoch_manager_and_vote_log(
            ME,
            sks[ME as usize].clone(),
            EpochManager::new(vs.clone()),
            base,
            120_000,
            tx,
            Arc::new(store.vote_log().expect("log")),
        );
        configure(&mut e);
        for _ in 0..3 {
            time_out_and_advance(&mut e, &sks, &vs);
        }
        let count = e.consecutive_timeouts();
        assert_eq!(count, 3);
        let armed = e.pacemaker().timeout_duration(count);
        // What the view timer armed with on entry: 2^floor(3/2) x base.
        assert_eq!(armed, std::time::Duration::from_millis(2 * base));
        assert!(e.pacemaker().remaining() > armed / 2 && e.pacemaker().remaining() <= armed);
        (armed, e.pacemaker().timeout_duration(count + 1), e.current_view(), count)
    };
    // No checkpoint was ever written: the journal alone carries the count.
    let mut r = restart_with_base(&dir.0, base).expect("restarts");
    assert_eq!(r.engine.current_view(), view_before);
    assert_eq!(r.engine.consecutive_timeouts(), count_before);
    assert_eq!(r.engine.pacemaker().timeout_duration(r.engine.consecutive_timeouts()), armed_before);
    // Its next Timeout arms what the pre-restart engine's would have.
    r.engine.on_timeout().expect("timeout");
    assert_eq!(r.engine.consecutive_timeouts(), count_before + 1);
    let next_after = r.engine.pacemaker().timeout_duration(r.engine.consecutive_timeouts());
    assert_eq!(next_after, next_before);
    // AM42 item 2: the timed-out view's own timer now paces its re-sends at
    // the base; the back-off above is the next view's.
    let rebroadcast = std::time::Duration::from_millis(base);
    assert!(r.engine.pacemaker().remaining() > rebroadcast / 2 && r.engine.pacemaker().remaining() <= rebroadcast);
}

/// The count comes back capped, whichever record holds it.
#[test]
fn a_restored_timeout_count_is_capped() {
    let dir = TempDir::new("am33cap");
    let store = ConsensusStore::open(&dir.0).expect("open");
    let log = store.vote_log().expect("log");
    let cert = EntryCertificate::Tc(tc_for_cap());
    log.record_view_entry_with_timeouts(9, &cert, QcDomain::Unknown, 10_000).expect("written");
    let loaded = store.load().expect("load").expect("a journal");
    assert_eq!(loaded.view, 9);
    assert_eq!(loaded.consecutive_timeouts, n42_h2_consensus::MAX_RECOVERED_CONSECUTIVE_TIMEOUTS);
}

/// A checkpoint at or above the journalled entry view was written after
/// that entry (a commit there resets the count), so its count wins over the
/// entry record's stale one; a checkpoint below the entry view does not.
#[test]
fn a_newer_checkpoint_overrides_a_stale_journalled_count() {
    let dir = TempDir::new("am33stale");
    let store = ConsensusStore::open(&dir.0).expect("open");
    let log = store.vote_log().expect("log");
    log.record_view_with_timeouts(9, 3).expect("entry of view 9 with c=3");
    let mut checkpoint = store.load().expect("load").expect("a journal");
    assert_eq!((checkpoint.view, checkpoint.consecutive_timeouts), (9, 3), "the journal alone");
    for view in [9, 10] {
        checkpoint.view = view;
        checkpoint.consecutive_timeouts = 0;
        store.save(&checkpoint).expect("checkpoint");
        let loaded = store.load().expect("load").expect("a journal");
        assert_eq!(loaded.consecutive_timeouts, 0, "checkpoint at view {view} >= entry 9");
    }
    checkpoint.view = 8;
    checkpoint.consecutive_timeouts = 1;
    store.save(&checkpoint).expect("checkpoint");
    drop((store, log));
    let loaded = ConsensusStore::open(&dir.0).expect("open").load().expect("load").expect("a journal");
    assert_eq!((loaded.view, loaded.consecutive_timeouts), (9, 3), "an older checkpoint: the entry's count");
}

fn tc_for_cap() -> TimeoutCertificate {
    let sks = keys();
    let vs = set(&sks);
    let (tx, _rx) = mpsc::channel(16);
    let mut e = ConsensusEngine::with_epoch_manager_and_vote_log(
        ME,
        sks[ME as usize].clone(),
        EpochManager::new(vs.clone()),
        60_000,
        120_000,
        tx,
        Arc::new(n42_h2_consensus::NoopVoteLog),
    );
    configure(&mut e);
    tc(&e, &sks, &vs, 8, &[0, 1, 3])
}

/// A record written before the counter (the v1.3 pin's, with a view
/// extension and nothing after it) reads as a count of 0, and so does one
/// whose counter extension fails its checksum.
#[test]
fn an_old_format_record_reads_as_no_timeouts() {
    let dir = TempDir::new("am33old");
    let path = vote_log_path(&dir.0);
    let lock = QuorumCertificate::genesis();
    let old = v13_pin::write_in_place(&[], 12, 11, &lock, 13);
    std::fs::write(&path, &old).expect("a v1.3 record");
    let loaded = ConsensusStore::open(&dir.0).expect("open").load().expect("load").expect("a journal");
    assert_eq!((loaded.view, loaded.consecutive_timeouts), (13, 0));

    // A counter extension whose checksum does not cover this record (stale
    // bytes past a rewritten record) is not read.
    let mut stale = old;
    stale.extend_from_slice(TIMEOUTS_EXT_MAGIC);
    stale.extend_from_slice(&5u32.to_le_bytes());
    stale.extend_from_slice(&0xdead_beefu32.to_le_bytes());
    std::fs::write(&path, &stale).expect("write");
    let loaded = ConsensusStore::open(&dir.0).expect("open").load().expect("load").expect("a journal");
    assert_eq!(loaded.consecutive_timeouts, 0);

    // The same bytes with the right checksum are read; the pin still reads
    // the record in front of them unchanged.
    let at = stale.len() - 4;
    let crc = v13_pin::crc32(&stale[..at]);
    stale[at..].copy_from_slice(&crc.to_le_bytes());
    std::fs::write(&path, &stale).expect("write");
    let loaded = ConsensusStore::open(&dir.0).expect("open").load().expect("load").expect("a journal");
    assert_eq!(loaded.consecutive_timeouts, 5);
    assert_eq!(v13_pin::decode(&stale).expect("the pin reads it"), (12, 11, Some(0), 13));
}

// ------------------------------------------------------------ rule S --

/// A view reserved for an own block, and the process dies before the
/// proposal: the reservation is in the vote record, so the restarted node
/// counts it in S. The entry record is lost too, so nothing enters that view
/// and no report goes out.
#[test]
fn a_reserved_view_still_silences_after_a_restart() {
    let dir = TempDir::new("reserved");
    // Resumed in view 6, nothing signed yet, no entry certificate (the
    // record of a v1.3 build); ME leads view 6.
    std::fs::write(vote_log_path(&dir.0), v13_pin::write_in_place(&[], 0, 0, &QuorumCertificate::genesis(), 6))
        .expect("a v1.3 record");
    let mut r = restart(&dir.0).expect("starts");
    assert_eq!(r.e_s(), (1, 0));
    assert!(!r.engine.view_report_silenced());
    assert_eq!((r.engine.current_view(), r.engine.current_leader_index()), (6, ME));
    assert!(r.engine.reserve_proposal().expect("reserved"));
    assert!(r.engine.view_report_silenced(), "before the proposal");
    drop(r);
    let r = restart(&dir.0).expect("starts again");
    assert_eq!(r.engine.view_report_signed(), 6);
    assert!(r.engine.view_report_silenced(), "after the restart too");
}
