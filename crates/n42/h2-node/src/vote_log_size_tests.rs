// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The size of the vote log: 20 bytes while it holds the empty record, the full
//! size from the first record on. A shorter file is replaced as a whole.

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use super::*;

/// A log of 4,300 bytes that ends behind slot A, as an earlier build left it.
const SHORT: &[u8] = include_bytes!("../testdata/start_files/vote-log.bin");

fn lock(view: u64, signers: usize) -> QuorumCertificate {
    let mut qc = QuorumCertificate::genesis();
    (qc.view, qc.block_hash) = (view, B256::with_last_byte(view as u8));
    qc.signers.resize(signers, true);
    qc
}

fn entry(view: u64) -> EntryCertificate {
    EntryCertificate::Qc(lock(view, 4))
}

/// A member's directory after its first start, nothing recorded.
fn new_member() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a dir");
    let store = ConsensusStore::open(dir.path()).expect("open");
    assert_eq!(store.floor_start(Some(0), ElHead::GENESIS).expect("a new chain"), FloorStart::Floor(0));
    assert_eq!(log_bytes(dir.path()).len(), LEGACY_RECORD_LEN);
    dir
}

fn log_path(dir: &Path) -> PathBuf {
    dir.join(VOTE_LOG_FILE)
}

fn log_bytes(dir: &Path) -> Vec<u8> {
    std::fs::read(log_path(dir)).expect("the log")
}

/// The size of the log and the file it is.
fn size_and_file(dir: &Path) -> (u64, u64) {
    let meta = std::fs::metadata(log_path(dir)).expect("the log");
    (meta.len(), meta.ino())
}

/// Where the record of `log` ends: with its checksum, before any extension.
fn record_end(log: &[u8]) -> usize {
    24 + u32::from_le_bytes(log[16..20].try_into().expect("4 bytes")) as usize
}

type First = fn(&FileVoteLog) -> ConsensusResult<()>;

/// Each kind of record, as the first one.
const FIRST: [(&str, First); 6] = [
    ("vote", |log| log.record_vote(5, &lock(4, 4))),
    ("commit vote", |log| log.record_commit_vote(5, &lock(5, 4))),
    ("timeout", |log| log.record_timeout(5, &lock(4, 4))),
    ("lock", |log| log.record_lock(&lock(4, 4))),
    ("view", |log| log.record_view_with_timeouts(5, 2)),
    ("entry", |log| log.record_view_entry_with_timeouts(5, &entry(4), QcDomain::Vote, 2)),
];

/// The first record is a file of the full size in the place of the empty one,
/// and no later record changes the size or the file.
#[test]
fn the_first_record_brings_the_full_size_and_no_later_one_changes_it() {
    for (what, first) in FIRST {
        let dir = new_member();
        let (_, empty) = size_and_file(dir.path());
        let log = ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log");
        first(&log).expect("recorded");
        let (size, file) = size_and_file(dir.path());
        assert_eq!(size, VOTE_LOG_LEN as u64, "{what}");
        assert_ne!(file, empty, "{what}: a file of its own, not the old one made longer");
        assert!(!log_path(dir.path()).with_extension("tmp").exists(), "{what}");

        log.record_view_entry_with_timeouts(7, &entry(6), QcDomain::Vote, 0).expect("the first slot");
        log.record_view_entry_with_timeouts(8, &entry(7), QcDomain::Vote, 9).expect("the second slot");
        log.record_vote(8, &lock(7, 512)).expect("a longer lock");
        log.record_timeout(9, &lock(8, 512)).expect("a timeout");
        assert_eq!(size_and_file(dir.path()), (size, file), "{what}: written in place");
        let held = log.read_record().expect("read");
        assert_eq!((held.last_vote_view, held.last_commit_vote_view, held.lock_view()), (9, 9, Some(8)), "{what}");
        assert_eq!(held.entry_certificates().len(), 2, "{what}");
        drop(log);
        let read = ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log").read_record().expect("read");
        assert_eq!(read, held, "{what}: the name leads to the file that was written");
        assert!(!has_damaged_part(&log_bytes(dir.path())), "{what}");
    }
}

/// What a start makes of the log in `dir`: refused, or the votes it reads.
fn started(dir: &Path) -> Option<(FloorStart, LogState, u64)> {
    let store = ConsensusStore::open(dir).expect("open");
    match store.check_start_rules(None, ElHead::GENESIS) {
        Ok(plan) => Some((plan.floor, plan.evidence.log, plan.evidence.signed)),
        Err(StoreError::CorruptVoteLog { .. }) => None,
        Err(other) => panic!("{other}"),
    }
}

/// The first record cut at every length between the size of the empty log and the
/// full one, and below it, under the name of the log: a start reads the votes
/// of the record or is refused. It never takes the log for an empty one.
#[test]
fn a_cut_record_is_never_read_as_an_empty_log() {
    for (what, first) in &FIRST[..3] {
        let dir = new_member();
        first(&ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log")).expect("recorded");
        let whole = log_bytes(dir.path());
        let end = record_end(&whole);
        for len in 0..=end + 2 {
            std::fs::write(log_path(dir.path()), &whole[..len]).expect("cut");
            let read = started(dir.path());
            match len {
                // 0 bytes beside a floor file: a loss, on record before.
                0 => assert_eq!(read.map(|(floor, log, _)| (floor, log)), Some((FloorStart::AbstainAfterLoss(0), LogState::Cut)), "{what}"),
                _ if len < end => assert_eq!(read, None, "{what}, {len} bytes"),
                _ => assert_eq!(read, Some((FloorStart::Floor(0), LogState::Records, 5)), "{what}, {len} bytes"),
            }
        }
    }
    // With extensions and a slot behind the record: the same record at each
    // length from its end on, whatever is missing behind it.
    let dir = new_member();
    let log = ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log");
    log.record_timeout(5, &lock(4, 4)).expect("a timeout");
    log.record_view_entry_with_timeouts(6, &entry(5), QcDomain::Vote, 2).expect("entered");
    drop(log);
    let whole = log_bytes(dir.path());
    let end = record_end(&whole);
    let head = &whole[ENTRY_SLOT_BASE..ENTRY_SLOT_BASE + ENTRY_SLOT_HEAD];
    let cert = u32::from_le_bytes(head[17..].try_into().expect("4 bytes")) as usize;
    let slot_end = ENTRY_SLOT_BASE + ENTRY_SLOT_HEAD + cert + 4;
    let path = log_path(dir.path());
    for len in (1..=slot_end + 1).chain((slot_end..VOTE_LOG_LEN).step_by(SECTOR_BYTES)).chain([VOTE_LOG_LEN - 1, VOTE_LOG_LEN]) {
        match decode_record(&path, &whole[..len]) {
            Err(_) => assert!(len < end, "{len} bytes"),
            Ok(read) => {
                assert!(len >= end, "{len} bytes");
                assert_eq!((read.last_vote_view, read.last_commit_vote_view, read.lock_view()), (5, 5, Some(4)), "{len} bytes");
                assert_eq!(read.entry_certificates().len(), usize::from(len >= slot_end), "{len} bytes");
            }
        }
    }
}

/// The first 20 bytes of a record have the size of the earliest form and not its
/// checksum: refused at a start, with a floor and without one.
#[test]
fn twenty_bytes_of_a_record_refuse_the_start() {
    let dir = new_member();
    ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log").record_vote(5, &lock(4, 4)).expect("a vote");
    let whole = log_bytes(dir.path());
    std::fs::write(log_path(dir.path()), &whole[..LEGACY_RECORD_LEN]).expect("cut");
    let store = ConsensusStore::open(dir.path()).expect("open");
    for floor in [None, Some(0), Some(100)] {
        let err = store.check_start_rules(floor, ElHead::GENESIS).expect_err("refused");
        assert!(matches!(err, StoreError::CorruptVoteLog { .. }), "{floor:?}: {err}");
    }
    assert_eq!(log_bytes(dir.path()), &whole[..LEGACY_RECORD_LEN], "nothing was written");
}

/// A stop while the first record is written, at any length: the log is the one
/// before, a start goes on from it, and the record is made again.
#[test]
fn a_stop_before_the_new_file_has_its_name_leaves_the_old_log() {
    let whole = {
        let dir = new_member();
        ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log").record_vote(5, &lock(4, 4)).expect("a vote");
        log_bytes(dir.path())
    };
    let dir = new_member();
    let empty = log_bytes(dir.path());
    let begun = log_path(dir.path()).with_extension("tmp");
    let lengths = (0..=record_end(&whole)).chain([SECTOR_BYTES, VOTE_LOG_LEN - 1, VOTE_LOG_LEN]);
    for len in lengths {
        std::fs::write(&begun, &whole[..len]).expect("begun");
        assert_eq!(started(dir.path()), Some((FloorStart::Floor(0), LogState::Empty, 0)), "{len} bytes");
        assert_eq!(log_bytes(dir.path()), empty);
    }
    ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log").record_vote(5, &lock(4, 4)).expect("a vote");
    assert_eq!(log_bytes(dir.path()), whole);
    assert!(!begun.exists());
}

/// Files of an earlier build, each shorter than the full size: they are read as
/// they are, and the next record replaces them with what they held, a damaged
/// part included.
#[test]
fn a_short_log_gets_the_full_size_with_its_next_record() {
    let end = record_end(SHORT);
    let mut damaged = SHORT.to_vec();
    damaged[ENTRY_SLOT_BASE + ENTRY_SLOT_HEAD] ^= 1;
    for (what, short, slots) in [("whole", SHORT, 1), ("the record alone", &SHORT[..end], 0), ("a damaged slot", &damaged[..], 0)] {
        let dir = tempfile::tempdir().expect("a dir");
        std::fs::write(log_path(dir.path()), short).expect("written");
        let log = ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log");
        let before = log.read_record().expect("read");
        assert_eq!(log_bytes(dir.path()), short, "{what}: opening it changes nothing");
        let view = before.last_vote_view + 1;
        log.record_vote(view, &lock(1, 4)).expect("a vote");
        let after = log_bytes(dir.path());
        assert_eq!(after.len(), VOTE_LOG_LEN, "{what}");
        let read = decode_record(&log_path(dir.path()), &after).expect("read");
        assert_eq!(read, VoteRecord { last_vote_view: view, ..before.clone() }, "{what}: the rest is kept");
        assert_eq!(read.entry_certificates().len(), slots, "{what}");
        assert_eq!(has_damaged_part(&after), what == "a damaged slot", "{what}");

        // The other slot: in place, the first one kept.
        let (_, file) = size_and_file(dir.path());
        log.record_view_entry_with_timeouts(view + 9, &entry(view + 8), QcDomain::Vote, 0).expect("entered");
        assert_eq!(size_and_file(dir.path()), (VOTE_LOG_LEN as u64, file), "{what}");
        assert_eq!(log.read_record().expect("read").entry_certificates().len(), slots + 1, "{what}");
    }
}

/// Where the new file cannot be made the record is not there, and the caller is
/// told; the log goes on from what it held.
#[test]
fn a_new_file_that_cannot_be_made_records_nothing() {
    let dir = new_member();
    let empty = log_bytes(dir.path());
    let log = ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).expect("mode");
    let refused = log.record_vote(5, &lock(4, 4));
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).expect("mode");
    refused.expect_err("no new file");
    assert_eq!((log_bytes(dir.path()), log.read().expect("read")), (empty, (0, 0)));
    log.record_vote(5, &lock(4, 4)).expect("a vote");
    assert_eq!((log_bytes(dir.path()).len(), log.read().expect("read")), (VOTE_LOG_LEN, (5, 0)));
}
