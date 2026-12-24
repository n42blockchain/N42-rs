// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Consensus state across a restart.
//!
//! The property that matters is narrow and absolute: a validator that has signed
//! a vote in view N must never sign another one in view N, no matter what
//! happened in between. Everything else here — the checkpoint, the view, the
//! backoff — is convenience that costs a resync when it is lost.
//!
//! So the tests are about the crash window: what the node believes after a
//! restart that landed between signing and checkpointing, and what it does when
//! the file it needs to answer that is unreadable.

use std::path::PathBuf;

use n42_h2_consensus::VoteLogWriter;
use n42_h2_node::start_rules::ElHead;
use n42_h2_node::{ConsensusCheckpoint, ConsensusStore, FloorStart, StoreError, VoteFloorRecord};
use n42_h2_primitives::consensus::QuorumCertificate;

/// A scratch directory that cleans up after itself.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!("n42-persistence-{name}-{}", std::process::id()));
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

fn checkpoint(view: u64, voted: u64) -> ConsensusCheckpoint {
    ConsensusCheckpoint {
        view,
        locked_qc: QuorumCertificate::genesis(),
        last_committed_qc: QuorumCertificate::genesis(),
        consecutive_timeouts: 0,
        last_voted_view: voted,
        last_commit_voted_view: voted,
    }
}

#[test]
fn a_fresh_directory_has_nothing_to_recover() {
    let dir = TempDir::new("fresh");
    let store = ConsensusStore::open(&dir.0).expect("open");
    assert!(store.load().expect("load").is_none());
    assert_eq!(store.vote_log().expect("log").read().expect("read"), (0, 0));
}

#[test]
fn a_checkpoint_survives_a_restart() {
    let dir = TempDir::new("roundtrip");
    let store = ConsensusStore::open(&dir.0).expect("open");
    // As a node does: the log exists (and holds the votes) before a checkpoint.
    store.vote_log().expect("log").record_vote(41, &QuorumCertificate::genesis()).expect("record");
    store.vote_log().expect("log").record_commit_vote(41, &QuorumCertificate::genesis()).expect("record");
    let saved = checkpoint(42, 41);
    store.save(&saved).expect("save");

    drop(store);
    // A second process opening the same directory.
    let reopened = ConsensusStore::open(&dir.0).expect("reopen");
    assert_eq!(reopened.load().expect("load"), Some(saved));
}

/// The crash window this whole file exists for. The vote log is written before
/// the signature and the checkpoint after it, so a crash in between leaves the
/// log ahead. Recovering from the checkpoint alone would put the node back in a
/// view it had already signed — equivocation, indistinguishable to everyone else
/// from a validator deliberately signing two conflicting values.
#[test]
fn a_vote_logged_after_the_last_checkpoint_still_binds_the_restarted_node() {
    let dir = TempDir::new("crash-window");
    let store = ConsensusStore::open(&dir.0).expect("open");
    let log = store.vote_log().expect("log");
    store.save(&checkpoint(10, 10)).expect("save");

    // Signed view 11, then the process died before checkpointing.
    log.record_vote(11, &QuorumCertificate::genesis()).expect("record");
    log.record_commit_vote(11, &QuorumCertificate::genesis()).expect("record");

    drop((store, log));
    let recovered = ConsensusStore::open(&dir.0)
        .expect("reopen")
        .load()
        .expect("load")
        .expect("a checkpoint");

    assert_eq!(recovered.last_voted_view, 11, "the log must win over the checkpoint");
    assert_eq!(recovered.last_commit_voted_view, 11);
    assert!(
        recovered.view > 10,
        "and the node must not resume in a view it already voted in",
    );
}

#[test]
fn the_vote_watermark_only_moves_forward() {
    let dir = TempDir::new("monotonic");
    let store = ConsensusStore::open(&dir.0).expect("open");
    let log = store.vote_log().expect("log");

    log.record_vote(7, &QuorumCertificate::genesis()).expect("record");
    // A stale message, a replayed event, a bug upstream — none of them may lower
    // the watermark, because the only thing it protects is "have I signed here".
    log.record_vote(3, &QuorumCertificate::genesis()).expect("record");
    assert_eq!(log.read().expect("read").0, 7);

    log.record_vote(9, &QuorumCertificate::genesis()).expect("record");
    assert_eq!(log.read().expect("read").0, 9);
}

#[test]
fn the_two_watermarks_are_independent() {
    let dir = TempDir::new("independent");
    let store = ConsensusStore::open(&dir.0).expect("open");
    let log = store.vote_log().expect("log");

    // R2 lags R1 by a phase, so recording one must not clear the other.
    log.record_vote(9, &QuorumCertificate::genesis()).expect("record");
    log.record_commit_vote(8, &QuorumCertificate::genesis()).expect("record");
    assert_eq!(log.read().expect("read"), (9, 8));

    log.record_vote(10, &QuorumCertificate::genesis()).expect("record");
    assert_eq!(log.read().expect("read"), (10, 8), "R1 must not reset R2");
}

/// A torn record and a whole one look identical without a checksum, and one of
/// them causes a double vote. Refusing to start is the only safe answer:
/// anything else is guessing which views were signed.
#[test]
fn a_corrupt_vote_log_stops_the_node_rather_than_guessing() {
    let dir = TempDir::new("corrupt");
    let store = ConsensusStore::open(&dir.0).expect("open");
    store.vote_log().expect("log").record_vote(5, &QuorumCertificate::genesis()).expect("record");

    let path = dir.0.join("vote-log.bin");
    let mut bytes = std::fs::read(&path).expect("read");
    bytes[0] ^= 0xFF; // a flipped bit in the recorded view
    std::fs::write(&path, &bytes).expect("write");

    drop(store);
    match ConsensusStore::open(&dir.0).expect("open").vote_log() {
        Err(StoreError::CorruptVoteLog { .. }) => {}
        other => panic!("expected the node to refuse to start, got {other:?}"),
    }
}

/// The checkpoint is written to a temporary file and renamed, so a crash during
/// the write leaves the previous one intact. Reading a half-written checkpoint
/// would resume the node on a QC that was never whole.
#[test]
fn a_half_written_checkpoint_does_not_replace_a_good_one() {
    let dir = TempDir::new("atomic");
    let store = ConsensusStore::open(&dir.0).expect("open");
    // The votes the checkpoint records are in the log first, as on a node.
    store.vote_log().expect("log").record_vote(10, &QuorumCertificate::genesis()).expect("record");
    store.save(&checkpoint(10, 10)).expect("save");

    // What a crash mid-write leaves behind: a stray temp file. It must not be
    // mistaken for the checkpoint.
    std::fs::write(dir.0.join("consensus-checkpoint.json.tmp"), b"{ truncated")
        .expect("write");

    let recovered = store.load().expect("load").expect("still there");
    assert_eq!(recovered.view, 10);
}

#[test]
fn an_unreadable_checkpoint_is_reported_rather_than_silently_ignored() {
    let dir = TempDir::new("unreadable");
    let store = ConsensusStore::open(&dir.0).expect("open");
    std::fs::write(dir.0.join("consensus-checkpoint.json"), b"not json").expect("write");

    // Losing a checkpoint costs a resync, not safety — but it must not read as
    // "this node has never run", which would hide a filesystem problem.
    match store.load() {
        Err(StoreError::CorruptCheckpoint { .. }) => {}
        other => panic!("expected a corrupt-checkpoint error, got {other:?}"),
    }
}

/// A QC for a view other than genesis; the bytes need not verify, the store
/// only carries it.
fn lock_at(view: u64) -> QuorumCertificate {
    let mut qc = QuorumCertificate::genesis();
    qc.view = view;
    qc.block_hash = alloy_primitives::B256::repeat_byte(view as u8);
    qc
}

/// The lock is the second half of what a vote promises. The checkpoint is only
/// written at commit, so a crash between a commit vote and the commit leaves it
/// stale; the log, written in the same fsync as the vote, must win.
#[test]
fn a_lock_logged_after_the_last_checkpoint_survives_a_stale_checkpoint() {
    let dir = TempDir::new("lock-wins");
    let store = ConsensusStore::open(&dir.0).expect("open");
    let log = store.vote_log().expect("log");
    store.save(&checkpoint(10, 10)).expect("save"); // genesis lock

    log.record_vote(11, &lock_at(10)).expect("record");
    log.record_commit_vote(11, &lock_at(11)).expect("record");

    drop((store, log));
    let recovered = ConsensusStore::open(&dir.0).expect("reopen").load().expect("load").expect("a checkpoint");
    assert_eq!(recovered.locked_qc, lock_at(11));
    assert_eq!(recovered.last_voted_view, 11);
}

#[test]
fn the_logged_lock_never_goes_backwards() {
    let dir = TempDir::new("lock-monotonic");
    let store = ConsensusStore::open(&dir.0).expect("open");
    let log = store.vote_log().expect("log");
    log.record_vote(9, &lock_at(8)).expect("record");
    log.record_vote(10, &lock_at(5)).expect("record");
    assert_eq!(log.read_record().expect("read").locked_qc, Some(lock_at(8)));

    // A checkpoint with a higher lock than the log keeps its own.
    let mut saved = checkpoint(10, 10);
    saved.locked_qc = lock_at(9);
    store.save(&saved).expect("save");
    let recovered = store.load().expect("load").expect("a checkpoint");
    assert_eq!(recovered.locked_qc, lock_at(9));

    // And the lock survives a reopen of the log.
    drop((store, log));
    let reopened = ConsensusStore::open(&dir.0).expect("reopen").vote_log().expect("log");
    assert_eq!(reopened.read_record().expect("read").locked_qc, Some(lock_at(8)));
}

#[test]
fn a_corrupt_lock_in_the_vote_log_stops_the_node() {
    let dir = TempDir::new("lock-corrupt");
    let store = ConsensusStore::open(&dir.0).expect("open");
    store.vote_log().expect("log").record_vote(5, &lock_at(4)).expect("record");

    let path = dir.0.join("vote-log.bin");
    let mut bytes = std::fs::read(&path).expect("read");
    bytes[24] ^= 0xFF; // inside the QC
    std::fs::write(&path, &bytes).expect("write");

    drop(store);
    match ConsensusStore::open(&dir.0).expect("open").vote_log() {
        Err(StoreError::CorruptVoteLog { .. }) => {}
        other => panic!("expected the node to refuse to start, got {other:?}"),
    }
}

/// A node that signed but never checkpointed is still bound by what it signed.
#[test]
fn a_vote_log_without_a_checkpoint_still_binds() {
    let dir = TempDir::new("log-only");
    let store = ConsensusStore::open(&dir.0).expect("open");
    store.vote_log().expect("log").record_vote(6, &lock_at(5)).expect("record");

    drop(store);
    let recovered = ConsensusStore::open(&dir.0).expect("reopen").load().expect("load").expect("bound by the log");
    assert_eq!(recovered.last_voted_view, 6);
    assert_eq!(recovered.locked_qc, lock_at(5));
    assert_eq!(recovered.view, 6);
    assert_eq!(recovered.last_committed_qc, QuorumCertificate::genesis());
}

/// The lock has to be readable beside a commit vote. With a record of the old form without one, and one whose lock
/// does not decode under a sound checksum, the member signs nothing;
/// first-round votes alone are no reason.
/// Checked with and without a checkpoint beside it.
#[test]
fn without_a_readable_lock_beside_a_commit_vote_the_member_signs_nothing() {
    // Whether a member started on `dir` can sign a vote or a proposal.
    let signs = |dir: &std::path::Path| {
        let store = ConsensusStore::open(dir).expect("open");
        store
            .load()
            .and_then(|_| store.floor_start(None, n42_h2_node::start_rules::ElHead::GENESIS))
            .is_ok_and(|floor| !floor.abstains())
    };
    let old_form = |vote: u64, commit: u64| {
        let mut bytes = [vote.to_le_bytes(), commit.to_le_bytes()].concat();
        bytes.extend_from_slice(&crc32fast_free(&bytes).to_le_bytes());
        bytes
    };
    let broken_lock = {
        let lock = [0xffu8; 24];
        let mut bytes = [7u64.to_le_bytes(), 6u64.to_le_bytes()].concat();
        bytes.extend_from_slice(&(lock.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&lock);
        bytes.extend_from_slice(&crc32fast_free(&bytes).to_le_bytes());
        bytes
    };
    for (name, bytes, votes) in
        [("old-commit", old_form(7, 6), false), ("old-round1", old_form(7, 0), true), ("broken", broken_lock, false)]
    {
        for with_checkpoint in [false, true] {
            let dir = TempDir::new(&format!("lock-{name}-{with_checkpoint}"));
            if with_checkpoint {
                let store = ConsensusStore::open(&dir.0).expect("open");
                store.vote_log().expect("log").record_vote(5, &lock_at(4)).expect("record");
                // No commit vote the log would lack.
                store.save(&ConsensusCheckpoint { last_commit_voted_view: 0, ..checkpoint(5, 5) }).expect("save");
            }
            std::fs::write(dir.0.join("vote-log.bin"), &bytes).expect("write");
            assert_eq!(signs(&dir.0), votes, "{name}, checkpoint {with_checkpoint}");
        }
    }
}

/// A log written before the lock was recorded is still read.
#[test]
fn a_pre_lock_vote_log_is_still_read() {
    let dir = TempDir::new("legacy");
    let store = ConsensusStore::open(&dir.0).expect("open");
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&7u64.to_le_bytes());
    bytes.extend_from_slice(&6u64.to_le_bytes());
    bytes.extend_from_slice(&crc32fast_free(&bytes).to_le_bytes());
    std::fs::write(dir.0.join("vote-log.bin"), &bytes).expect("write");
    let log = store.vote_log().expect("a legacy record is not corruption");
    assert_eq!(log.read().expect("read"), (7, 6));
}

/// Where the record in a vote log ends: behind its checksum, before the view.
fn record_end(log: &[u8]) -> usize {
    24 + u32::from_le_bytes(log[16..20].try_into().expect("4 bytes")) as usize
}

/// CRC-32 (IEEE), the same as the log's.
fn crc32fast_free(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// The in-place rewrite relies on the record fitting one sector.
#[test]
fn a_512_signer_lock_fits_one_sector() {
    let dir = TempDir::new("size");
    let store = ConsensusStore::open(&dir.0).expect("open");
    let mut qc = lock_at(3);
    qc.signers.resize(512, true);
    store.vote_log().expect("log").record_vote(3, &qc).expect("record");
    let log = std::fs::read(dir.0.join("vote-log.bin")).expect("read");
    let len = log.iter().rposition(|byte| *byte != 0).expect("a record") + 1;
    eprintln!("record bytes: {len}");
    assert!(len <= 4096, "{len}");
}

// ---- AM43: a missing journal takes a vote floor; a partial one is refused ----

/// Test (a), store side: no journal and no floor. The node abstains, and
/// records that it has no floor before anything is signed, so a restart
/// abstains again even when its Timeouts have since reached the vote log
/// (the empty vote log this client creates is still "no journal").
#[test]
fn no_journal_and_no_floor_abstains_and_a_restart_still_does() {
    let dir = TempDir::new("am43-fresh");
    let store = ConsensusStore::open(&dir.0).expect("open");
    let log = store.vote_log().expect("log");
    let loaded = store.load().expect("load");
    assert!(loaded.is_none());
    assert_eq!(store.floor_start(None, ElHead::GENESIS).expect("start"), FloorStart::Abstain);
    assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::NoFloor);
    // A Timeout recorded as both watermarks (E7a), then a crash.
    log.record_vote(4, &QuorumCertificate::genesis()).expect("timeout");
    drop((store, log));

    let store = ConsensusStore::open(&dir.0).expect("reopen");
    let loaded = store.load().expect("load");
    assert!(loaded.is_some(), "the log holds the Timeout");
    assert_eq!(store.floor_start(None, ElHead::GENESIS).expect("start"), FloorStart::Abstain, "still no floor source");
    // The operator's floor ends it, above every view the log names.
    for floor in [0, 4] {
        let err = store.floor_start(Some(floor), ElHead::GENESIS).expect_err("the Timeout of view 4");
        assert!(matches!(err, StoreError::FloorTooLow { view: 4, .. }), "{err}");
        assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::NoFloor);
    }
    assert_eq!(store.floor_start(Some(5), ElHead::GENESIS).expect("start"), FloorStart::Floor(5));
    assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::Set(5));
}

/// Tests (b), (c), store side: no journal with an operator floor (0 for a
/// key that never signed): taken at once and persisted; a crash after it is
/// persisted keeps it, and votes above it bind beside it.
#[test]
fn an_operator_floor_is_persisted_and_survives_a_restart() {
    let dir = TempDir::new("am43-crash");
    let store = ConsensusStore::open(&dir.0).expect("open");
    let log = store.vote_log().expect("log");
    assert_eq!(store.load().expect("load"), None);
    assert_eq!(store.floor_start(Some(7), ElHead::GENESIS).expect("start"), FloorStart::Floor(7));
    assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::Set(7), "persisted before anything is signed");
    drop((store, log));

    let store = ConsensusStore::open(&dir.0).expect("reopen");
    let loaded = store.load().expect("load");
    assert!(loaded.is_none(), "nothing voted yet");
    assert_eq!(store.floor_start(None, ElHead::GENESIS).expect("start"), FloorStart::Floor(7), "kept without the flag");

    let log = store.vote_log().expect("log");
    log.record_vote(9, &QuorumCertificate::genesis()).expect("vote");
    log.record_commit_vote(9, &QuorumCertificate::genesis()).expect("commit vote");
    log.record_vote_floor(3).expect("a lower floor is not written");
    store.save(&checkpoint(9, 9)).expect("save");
    drop((store, log));
    let store = ConsensusStore::open(&dir.0).expect("reopen");
    let loaded = store.load().expect("load").expect("a journal");
    assert_eq!(loaded.last_voted_view, 9);
    assert_eq!(store.floor_start(None, ElHead::GENESIS).expect("start"), FloorStart::Floor(7));
    assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::Set(7), "never lowered");

    let dir = TempDir::new("am43-zero");
    let store = ConsensusStore::open(&dir.0).expect("open");
    let _log = store.vote_log().expect("log");
    assert_eq!(store.floor_start(Some(0), ElHead::GENESIS).expect("start"), FloorStart::Floor(0), "0: a key that never signed");
}

/// Test (d), store side: a journal's higher floor wins over the operator's;
/// a higher operator floor raises it; an intact journal with no floor file
/// gets a floor only from the operator.
#[test]
fn the_operator_floor_is_taken_directly_and_never_lowers_a_journal_floor() {
    let dir = TempDir::new("am43-operator");
    let store = ConsensusStore::open(&dir.0).expect("open");
    let log = store.vote_log().expect("log");
    assert_eq!(store.floor_start(Some(40), ElHead::GENESIS).expect("start"), FloorStart::Floor(40));
    assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::Set(40), "persisted at once");
    drop((store, log));

    let store = ConsensusStore::open(&dir.0).expect("reopen");
    assert_eq!(store.floor_start(Some(10), ElHead::GENESIS).expect("start"), FloorStart::Floor(40), "not lowered");
    assert_eq!(store.floor_start(Some(50), ElHead::GENESIS).expect("start"), FloorStart::Floor(50), "raised");
    assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::Set(50));

    // An intact journal and no floor file: no floor unless the operator gives one.
    let dir = TempDir::new("am43-journal");
    let store = ConsensusStore::open(&dir.0).expect("open");
    store.vote_log().expect("log").record_vote(6, &QuorumCertificate::genesis()).expect("vote");
    drop(store);
    let store = ConsensusStore::open(&dir.0).expect("reopen");
    let loaded = store.load().expect("load");
    assert!(loaded.is_some());
    assert_eq!(store.floor_start(None, ElHead::GENESIS).expect("start"), FloorStart::None);
    assert_eq!(store.floor_start(Some(2), ElHead::GENESIS).expect("left out"), FloorStart::None, "passed by the vote in view 6");
    assert_eq!(store.floor_start(Some(6), ElHead::GENESIS).expect("start"), FloorStart::Floor(6));
}

/// Test (c): a journal that is only partly there takes no operator floor and
/// is not treated as missing; the cases proven safe are still accepted.
#[test]
fn a_partial_journal_is_refused() {
    let refused = |name: &str, setup: &dyn Fn(&std::path::Path)| {
        let dir = TempDir::new(name);
        setup(&dir.0);
        // Without a floor: a damaged log is refused as well, a lost one
        // abstains and stays lost at the next start.
        let copy = TempDir::new(&format!("{name}-no-floor"));
        std::fs::create_dir_all(&copy.0).expect("dir");
        for file in std::fs::read_dir(&dir.0).expect("read").map(|entry| entry.expect("an entry").path()) {
            std::fs::copy(&file, copy.0.join(file.file_name().expect("a name"))).expect("copy");
        }
        for _ in 0..2 {
            let started = ConsensusStore::open(&copy.0).expect("open").floor_start(None, ElHead::GENESIS);
            match (name, started) {
                ("am43-cut-log", Err(StoreError::CorruptVoteLog { .. })) => {}
                (_, Ok(FloorStart::AbstainAfterLoss(_))) if name != "am43-cut-log" => {}
                (_, other) => panic!("{name} without a floor: {other:?}"),
            }
        }
        match ConsensusStore::open(&dir.0).expect("open").floor_start(Some(1_000), ElHead::GENESIS) {
            Err(StoreError::FloorAfterLoss { .. } | StoreError::CorruptVoteLog { .. }) => {}
            other => panic!("{name}: expected a refusal, got {other:?}"),
        }
    };
    let voted = |dir: &std::path::Path| {
        let store = ConsensusStore::open(dir).expect("open");
        store.vote_log().expect("log").record_vote(8, &QuorumCertificate::genesis()).expect("vote");
        store.save(&checkpoint(8, 8)).expect("save");
    };

    // A checkpoint whose vote log is gone.
    refused("am43-no-log", &|dir| {
        voted(dir);
        std::fs::remove_file(dir.join("vote-log.bin")).expect("rm");
    });
    // A checkpoint recording votes over a truncated (empty) log.
    refused("am43-empty-log", &|dir| {
        voted(dir);
        std::fs::write(dir.join("vote-log.bin"), b"").expect("truncate");
    });
    // A log cut mid-record.
    refused("am43-cut-log", &|dir| {
        voted(dir);
        let path = dir.join("vote-log.bin");
        let bytes = std::fs::read(&path).expect("read");
        std::fs::write(&path, &bytes[..record_end(&bytes) / 2]).expect("cut");
    });
    // A floor file whose vote log is gone.
    refused("am43-floor-no-log", &|dir| {
        let store = ConsensusStore::open(dir).expect("open");
        store.vote_log().expect("log").record_vote_floor(5).expect("floor");
        std::fs::remove_file(dir.join("vote-log.bin")).expect("rm");
    });

    // A torn floor file is refused where the floor is read.
    let dir = TempDir::new("am43-torn-floor");
    let store = ConsensusStore::open(&dir.0).expect("open");
    store.vote_log().expect("log").record_vote_floor(5).expect("floor");
    let path = dir.0.join("vote-floor.bin");
    let bytes = std::fs::read(&path).expect("read");
    std::fs::write(&path, &bytes[..10]).expect("cut");
    assert!(matches!(store.vote_floor(), Err(StoreError::CorruptVoteFloor { .. })));
    assert!(matches!(store.floor_start(None, ElHead::GENESIS), Err(StoreError::CorruptVoteFloor { .. })));

    // Accepted: the empty log this client created under a checkpoint that
    // records no vote (a node that committed under its floor), and a log
    // without a checkpoint.
    let dir = TempDir::new("am43-ok-empty");
    let store = ConsensusStore::open(&dir.0).expect("open");
    let log = store.vote_log().expect("log");
    store.save(&checkpoint(12, 0)).expect("save");
    drop((store, log));
    let reopened = ConsensusStore::open(&dir.0).expect("reopen").load().expect("accepted");
    assert_eq!(reopened.map(|c| c.view), Some(12));
}

// ---- AM38 item 9: the current view is persisted on entry ----

/// A view entered (by a TC, before any vote or Timeout in it) survives a
/// restart: the restored view is the one entered, not the checkpoint's older
/// one, and the record keeps the watermarks and the lock it was written over.
#[test]
fn the_view_entered_survives_a_restart() {
    let dir = TempDir::new("view-entry");
    let store = ConsensusStore::open(&dir.0).expect("open");
    let log = store.vote_log().expect("log");
    log.record_vote(9, &lock_at(8)).expect("a vote");
    store.save(&checkpoint(9, 9)).expect("save");
    log.record_view(10).expect("entered view 10");
    log.record_view(12).expect("entered view 12 by a TC");
    log.record_view(11).expect("a lower view lowers nothing");
    drop((store, log));

    let reopened = ConsensusStore::open(&dir.0).expect("reopen");
    let recovered = reopened.load().expect("load").expect("recovered");
    assert_eq!(recovered.view, 12, "the view entered, not the checkpoint's");
    assert_eq!((recovered.last_voted_view, recovered.last_commit_voted_view), (9, 9), "no vote implied");
    assert_eq!(recovered.locked_qc, lock_at(8), "the lock kept");
    // A later vote rewrites the record and keeps the view.
    reopened.vote_log().expect("log").record_vote(12, &lock_at(11)).expect("a vote");
    drop(reopened);
    let again = ConsensusStore::open(&dir.0).expect("reopen").load().expect("load").expect("recovered");
    assert_eq!((again.view, again.last_voted_view, again.locked_qc), (12, 12, lock_at(11)));
}

/// The view record round-trips on its own (no checkpoint, no vote), and an
/// older build's record (no view extension) still reads, as view 0.
#[test]
fn a_view_record_round_trips_and_an_older_record_reads_without_it() {
    let dir = TempDir::new("view-roundtrip");
    let store = ConsensusStore::open(&dir.0).expect("open");
    store.vote_log().expect("log").record_view(7).expect("entered view 7");
    drop(store);
    let record = ConsensusStore::open(&dir.0).expect("reopen").vote_log().expect("log").read_record().expect("read");
    assert_eq!(record.current_view, 7);
    assert_eq!((record.last_vote_view, record.last_commit_vote_view), (0, 0));
    let recovered = ConsensusStore::open(&dir.0).expect("reopen").load().expect("load").expect("bound by the log");
    assert_eq!(recovered.view, 7);

    // The same record without its extension: what a build before the view
    // record wrote. It reads, with view 0; a torn extension reads the same.
    let path = dir.0.join("vote-log.bin");
    let bytes = std::fs::read(&path).expect("read");
    let base = record_end(&bytes);
    std::fs::write(&path, &bytes[..base]).expect("write");
    let old = ConsensusStore::open(&dir.0).expect("reopen").vote_log().expect("log").read_record().expect("read");
    assert_eq!(old.current_view, 0);
    let mut torn = bytes;
    torn[base + 19] ^= 0xFF;
    std::fs::write(&path, &torn).expect("write");
    let torn = ConsensusStore::open(&dir.0).expect("reopen").vote_log().expect("log").read_record().expect("not corruption");
    assert_eq!(torn.current_view, 0);
}

/// AM38 item 9 end to end: an engine on the file-backed log enters view v by
/// a TC and is killed before it votes or times out in v (the engine is
/// dropped, nothing is checkpointed). The reopened store restores v, not the
/// view before it.
#[test]
fn an_engine_that_entered_a_view_by_a_tc_restarts_in_it() {
    use n42_h2_consensus::{ConsensusEngine, EpochManager, TimeoutCollector, ValidatorInfo, ValidatorSet};
    use n42_h2_primitives::BlsSecretKey;

    let dir = TempDir::new("view-entry-engine");
    let keys: Vec<BlsSecretKey> =
        (0..4u8).map(|i| BlsSecretKey::key_gen(&[0xA0 + i; 32]).expect("a key")).collect();
    let infos: Vec<ValidatorInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| ValidatorInfo {
            address: alloy_primitives::Address::with_last_byte(i as u8),
            bls_public_key: key.public_key(),
            p2p_peer_id: None,
        })
        .collect();
    let set = ValidatorSet::new(&infos, 1);
    let entered = {
        let store = ConsensusStore::open(&dir.0).expect("open");
        let (tx, _rx) = tokio::sync::mpsc::channel(1024);
        let mut engine = ConsensusEngine::with_epoch_manager_and_vote_log(
            0,
            keys[0].clone(),
            EpochManager::new(set.clone()),
            60_000,
            120_000,
            tx,
            std::sync::Arc::new(store.vote_log().expect("log")),
        );
        let profile = engine.signing_profile();
        let mut collector = TimeoutCollector::new(1, set.len());
        for sender in 1..4u32 {
            let signature = profile.sign(&keys[sender as usize], &profile.timeout_message(1));
            collector.add_timeout(sender, signature, QuorumCertificate::genesis()).expect("distinct senders");
        }
        let tc = collector.build_tc_with_profile(&set, profile).expect("TC(1)");
        assert!(engine.adopt_embedded_tc(&tc).expect("the TC"), "entered by the TC");
        let entered = engine.current_view();
        assert!(entered > 1);
        assert_eq!((engine.last_voted_view(), engine.last_commit_voted_view()), (0, 0), "no vote, no Timeout");
        entered
    };
    let recovered = ConsensusStore::open(&dir.0).expect("reopen").load().expect("load").expect("bound by the log");
    assert!(recovered.view >= entered, "restored view {} below the view entered {entered}", recovered.view);
}

/// A checkpoint whose directory cannot be synced is not reported as written.
/// The directory can be written to here and not be opened, so the file and its
/// rename go through and the sync alone fails.
#[cfg(unix)]
#[test]
fn a_checkpoint_without_its_directory_sync_is_an_error() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = TempDir::new("save-dir-sync");
    let store = ConsensusStore::open(&dir.0).expect("open");
    let mode = |mode| std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(mode)).expect("chmod");
    mode(0o300);
    if std::fs::File::open(&dir.0).is_ok() {
        // Root opens it all the same: nothing to test.
        return mode(0o700);
    }
    let saved = store.save(&checkpoint(12, 0));
    mode(0o700);
    assert!(matches!(saved, Err(StoreError::Io { .. })), "{saved:?}");
    store.save(&checkpoint(12, 0)).expect("again");
}

// ---- one store to a directory ----

/// The directory stays taken for as long as its store or its vote log lives,
/// whichever goes first, and a refused open changes nothing in it.
#[test]
fn a_directory_is_taken_until_its_store_and_its_vote_log_are_gone() {
    let dir = TempDir::new("taken");
    let files = || {
        let mut all: Vec<_> = std::fs::read_dir(&dir.0)
            .expect("read")
            .map(|entry| entry.expect("an entry").path())
            .map(|path| (path.clone(), std::fs::read(&path).expect("bytes")))
            .collect();
        all.sort();
        all
    };
    let refused = |what: &str| {
        let before = files();
        match ConsensusStore::open(&dir.0) {
            Err(StoreError::InUse { dir: named, holder }) => {
                assert_eq!((named, holder), (dir.0.clone(), format!("last holder: process {}", std::process::id())), "{what}");
            }
            other => panic!("{what}: {other:?}"),
        }
        assert_eq!(files(), before, "{what}: unchanged");
    };
    let store = ConsensusStore::open(&dir.0).expect("open");
    refused("the store lives");
    let log = store.vote_log().expect("log");
    drop(store);
    refused("its vote log lives");
    drop(log);

    // The file that stays is no journal: this member never ran.
    assert!(dir.0.join("consensus.lock").exists());
    std::fs::remove_file(dir.0.join("vote-log.bin")).expect("rm");
    let store = ConsensusStore::open(&dir.0).expect("free again");
    assert!(store.load().expect("no part of a journal").is_none());
    let log = store.vote_log().expect("log");
    drop(log);
    refused("the store outlives its vote log");
}
