// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The start table row by row, over real store files.

use std::collections::BTreeMap;
use std::path::Path;

use alloy_primitives::B256;
use n42_h2_consensus::{committed_head_marker, HeaderExtra, VoteLogWriter as _};
use n42_h2_primitives::consensus::QuorumCertificate;

use super::*;
use crate::block_journal::{BlockJournal, JOURNAL_DIR};
use crate::persistence::{ConsensusCheckpoint, ConsensusStore};

const LOG: &str = "vote-log.bin";
const FLOOR: &str = "vote-floor.bin";
const ABSTAIN: &str = "vote-abstain.bin";
const GENESIS: ElHead = ElHead::GENESIS;

fn head(number: u64, view: u64) -> ElHead {
    ElHead { number, view: Some(view) }
}

fn dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("a dir")
}

/// One start, as a new process makes it.
fn start(dir: &Path, operator: Option<u64>, el: ElHead) -> Result<FloorStart, StoreError> {
    ConsensusStore::open(dir).expect("open").floor_start(operator, el)
}

/// Every file below `dir` with its bytes.
fn files(dir: &Path) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(dir).expect("read") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            out.extend(files(&path));
        } else {
            out.insert(path.clone(), std::fs::read(&path).expect("bytes"));
        }
    }
    out
}

/// Refused, twice in a row and for the same reason, with nothing written.
fn refused(dir: &Path, operator: u64, el: ElHead) -> StoreError {
    let before = files(dir);
    let errs: Vec<StoreError> = (0..2).map(|_| start(dir, Some(operator), el).expect_err("refused")).collect();
    assert_eq!(files(dir), before, "a refused start changes nothing");
    assert_eq!(errs[0].to_string(), errs[1].to_string());
    errs.into_iter().next().expect("two")
}

fn checkpoint(view: u64) -> ConsensusCheckpoint {
    ConsensusCheckpoint {
        view,
        locked_qc: QuorumCertificate::genesis(),
        last_committed_qc: QuorumCertificate::genesis(),
        consecutive_timeouts: 0,
        last_voted_view: 0,
        last_commit_voted_view: 0,
    }
}

fn journal(dir: &Path, view: Option<u64>) {
    let header = alloy_consensus::Header {
        number: 1,
        extra_data: view.map_or_else(Default::default, |view| HeaderExtra::for_view(view).encode()),
        ..Default::default()
    };
    let header = n42_h2_consensus::N42Header::from(header);
    let body = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
    BlockJournal::open(dir.join(JOURNAL_DIR)).expect("journal").append(1, header.hash_slow(), B256::ZERO, &body).expect("append");
}

fn vote(dir: &Path, view: u64) {
    let log = ConsensusStore::open(dir).expect("open").vote_log().expect("log");
    log.record_vote(view, &QuorumCertificate::genesis()).expect("vote");
}

fn marker(dir: &Path) {
    let marker = committed_head_marker::Marker { hash: B256::repeat_byte(9), height: Some(7), qc: vec![1] };
    committed_head_marker::write(&committed_head_marker::marker_path(dir), &marker).expect("marker");
}

/// A trace alone: what it writes, and the view the refusal names for it.
type Trace = (&'static str, fn(&Path), Option<u64>);

const TRACES: [Trace; 4] = [
    ("checkpoint", |dir| ConsensusStore::open(dir).expect("open").save(&checkpoint(12)).expect("save"), Some(12)),
    ("marker", marker, None),
    ("journal", |dir| journal(dir, Some(16)), Some(16)),
    ("floor", |dir| {
        start(dir, Some(5), GENESIS).expect("a new chain");
        std::fs::remove_file(dir.join(LOG)).expect("the log");
    }, None),
];

/// A and C: a new chain, whatever its start was cut off after. The new log
/// holds a record from the first moment.
#[test]
fn a_new_member_keeps_its_floor_through_restarts() {
    let dir = dir();
    drop(ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log"));
    assert_eq!(std::fs::metadata(dir.path().join(LOG)).expect("log").len(), 20, "not 0 bytes");
    assert_eq!(start(dir.path(), Some(0), GENESIS).expect("cut off after the log"), FloorStart::Floor(0));
    for operator in [None, Some(0), None] {
        assert_eq!(start(dir.path(), operator, GENESIS).expect("nothing signed yet"), FloorStart::Floor(0));
    }
    assert_eq!(start(dir.path(), Some(9), GENESIS).expect("raised"), FloorStart::Floor(9));
    assert_eq!(start(dir.path(), Some(3), GENESIS).expect("never lowered"), FloorStart::Floor(9));
    assert_eq!(start(dir.path(), None, head(4, 8)).expect("a head below it"), FloorStart::Floor(9));

    // A lone 0-byte log says nothing.
    let lone = self::dir();
    std::fs::write(lone.path().join(LOG), b"").expect("log");
    assert_eq!(start(lone.path(), Some(0), GENESIS).expect("a new chain"), FloorStart::Floor(0));
}

/// A with an execution layer that has blocks: a snapshot, or a directory
/// lost as a whole.
#[test]
fn a_floor_without_a_record_is_above_the_execution_head() {
    let dir = dir();
    for floor in [0, 39, 40] {
        let err = refused(dir.path(), floor, head(30, 40));
        assert!(matches!(err, StoreError::FloorTooLow { view: 40, .. }), "{err}");
    }
    let err = refused(dir.path(), 1_000, ElHead { number: 30, view: None });
    assert!(matches!(err, StoreError::FloorNotChecked { .. }), "{err}");
    assert_eq!(start(dir.path(), Some(41), head(30, 40)).expect("above it"), FloorStart::Floor(41));
    assert_eq!(start(self::dir().path(), None, head(30, 40)).expect("no floor"), FloorStart::Abstain);
}

/// B, D and F: every operator floor is refused, a start without one abstains
/// and records the loss, and only a collected floor ends it.
#[test]
fn a_lost_vote_record_takes_no_operator_floor() {
    for (name, write, names) in TRACES {
        for loss in ["missing", "cut", "empty"] {
            let dir = dir();
            write(dir.path());
            let log = dir.path().join(LOG);
            match loss {
                "missing" => {}
                "cut" => std::fs::write(&log, b"").expect("cut"),
                _ if name == "floor" => continue, // C: a member that signed nothing yet
                _ => drop(crate::persistence::FileVoteLog::open(&log).expect("an old empty log")),
            }
            for floor in [0, 17, 1_000] {
                let err = refused(dir.path(), floor, GENESIS);
                assert!(matches!(err, StoreError::FloorAfterLoss { .. }), "{name} {loss}: {err}");
                if let Some(view) = names {
                    assert!(err.to_string().contains(&format!("name view {view} at least")), "{name}: {err}");
                }
            }
            let held = if name == "floor" { 5 } else { 0 };
            for _ in 0..2 {
                assert_eq!(start(dir.path(), None, GENESIS).expect("abstains"), FloorStart::AbstainAfterLoss(held), "{name} {loss}");
            }
            assert!(matches!(refused(dir.path(), 1_000, GENESIS), StoreError::FloorAfterLoss { .. }), "{name} {loss}: still lost");

            // What the engine writes when it collected its floor.
            let store = ConsensusStore::open(dir.path()).expect("open");
            store.vote_log().expect("log").record_vote_floor(3).expect("floor");
            assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::Set(3.max(held)), "{name} {loss}");
            assert!(!dir.path().join(ABSTAIN).exists());
        }
    }
}

/// D by the execution layer alone: an old empty log, a head from k on.
#[test]
fn an_empty_log_below_the_execution_head_is_a_lost_one() {
    for el in [head(30, 5), head(30, 40), ElHead { number: 30, view: None }] {
        let dir = dir();
        start(dir.path(), Some(5), GENESIS).expect("a new chain");
        assert!(matches!(refused(dir.path(), 100, el), StoreError::FloorAfterLoss { .. }), "{el:?}");
        assert_eq!(start(dir.path(), None, el).expect("abstains"), FloorStart::AbstainAfterLoss(5), "{el:?}");
    }
}

/// E: a member that abstained takes a floor above every view its log, its
/// journalled headers and the execution layer name.
#[test]
fn a_floor_after_an_abstention_is_above_every_view_here() {
    let dir = dir();
    assert_eq!(start(dir.path(), None, GENESIS).expect("abstains"), FloorStart::Abstain);
    let copy = |name: &str| {
        let to = self::dir();
        for file in [LOG, FLOOR, ABSTAIN] {
            std::fs::copy(dir.path().join(file), to.path().join(file)).unwrap_or_else(|err| panic!("{name}: {err}"));
        }
        to
    };
    let unsigned = copy("nothing signed");
    assert_eq!(start(unsigned.path(), Some(0), GENESIS).expect("nothing signed"), FloorStart::Floor(0));
    assert_eq!(start(unsigned.path(), None, GENESIS).expect("kept"), FloorStart::Floor(0));

    let log = ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log");
    log.record_timeout(4, &QuorumCertificate::genesis()).expect("a Timeout");
    for floor in [0, 4] {
        assert!(matches!(refused(dir.path(), floor, GENESIS), StoreError::FloorTooLow { view: 4, .. }));
    }
    let journalled = copy("journalled");
    journal(journalled.path(), Some(16));
    assert!(matches!(refused(journalled.path(), 16, GENESIS), StoreError::FloorTooLow { view: 16, .. }));
    let unreadable = copy("unreadable");
    journal(unreadable.path(), None);
    assert!(matches!(refused(unreadable.path(), 1_000, GENESIS), StoreError::FloorNotChecked { .. }));
    assert_eq!(start(unreadable.path(), None, GENESIS).expect("goes on"), FloorStart::Abstain);
    assert!(matches!(refused(dir.path(), 9, head(3, 9)), StoreError::FloorTooLow { view: 9, .. }));
    assert_eq!(start(dir.path(), Some(5), GENESIS).expect("above all"), FloorStart::Floor(5));
}

/// 5e (v): with a log that has records, a floor file that is gone, or an
/// older one put back, does not end an abstention.
#[test]
fn an_abstention_outlives_its_floor_file() {
    let dir = dir();
    start(dir.path(), Some(2), GENESIS).expect("a new chain");
    let older = std::fs::read(dir.path().join(FLOOR)).expect("the older floor");
    std::fs::remove_dir_all(dir.path()).expect("lost");
    std::fs::create_dir(dir.path()).expect("dir");
    assert_eq!(start(dir.path(), None, GENESIS).expect("abstains"), FloorStart::Abstain);
    vote(dir.path(), 8);
    for put_back in [None, Some(&older)] {
        match put_back {
            None => std::fs::remove_file(dir.path().join(FLOOR)).expect("gone"),
            Some(bytes) => std::fs::write(dir.path().join(FLOOR), bytes).expect("put back"),
        }
        for _ in 0..2 {
            assert_eq!(start(dir.path(), None, GENESIS).expect("starts"), FloorStart::Abstain, "{put_back:?}");
        }
        assert!(matches!(refused(dir.path(), 8, GENESIS), StoreError::FloorTooLow { view: 8, .. }));
    }
    // And the other way round, for a directory of an older build.
    std::fs::remove_file(dir.path().join(ABSTAIN)).expect("the mark");
    std::fs::remove_file(dir.path().join(FLOOR)).expect("the older floor");
    let _ = start(dir.path(), None, GENESIS);
    assert_eq!(start(dir.path(), None, GENESIS).expect("starts"), FloorStart::None, "it never abstained, as far as it shows");
}

/// G: a whole record binds by itself; a floor left in a script does no harm.
#[test]
fn a_whole_record_starts_as_before() {
    let dir = dir();
    start(dir.path(), Some(0), GENESIS).expect("a new chain");
    vote(dir.path(), 8);
    assert_eq!(start(dir.path(), None, head(5, 7)).expect("restart"), FloorStart::Floor(0));
    assert_eq!(start(dir.path(), Some(0), head(5, 7)).expect("restart"), FloorStart::Floor(0));
    std::fs::remove_file(dir.path().join(FLOOR)).expect("an older build's directory");
    assert_eq!(start(dir.path(), None, head(5, 7)).expect("restart"), FloorStart::None);
}

/// The request of an earlier start does not block the way out after a loss,
/// and only the start that abstains removes it.
#[test]
fn a_leftover_request_does_not_block_the_abstention_after_a_loss() {
    let dir = dir();
    ConsensusStore::open(dir.path()).expect("open").begin_vote_floor_request(Some(30)).expect("request");
    assert!(matches!(start(dir.path(), None, GENESIS), Err(StoreError::VoteFloorRequestRefused { .. })), "nothing lost");
    journal(dir.path(), Some(16));
    refused(dir.path(), 40, GENESIS);
    let store = ConsensusStore::open(dir.path()).expect("open");
    assert_eq!(store.vote_floor_request().expect("request"), Some(30));
    assert_eq!(start(dir.path(), None, GENESIS).expect("abstains"), FloorStart::AbstainAfterLoss(0));
    assert_eq!(store.vote_floor_request().expect("request"), None);
}

/// What a collected floor is raised to, and the warning for an old directory
/// beside a newer execution layer: both heights, no abstention.
#[test]
fn an_older_directory_is_named_and_not_refused() {
    let dir = dir();
    start(dir.path(), Some(0), GENESIS).expect("a new chain");
    vote(dir.path(), 8);
    marker(dir.path());
    let store = ConsensusStore::open(dir.path()).expect("open");
    let evidence = store.start_evidence().expect("evidence");
    assert_eq!((evidence.behind(head(9, 8)), evidence.behind(GENESIS)), (None, None));
    let warning = evidence.behind(head(90, 60)).expect("older");
    assert!(warning.contains("committed height 7") && warning.contains("block 90 of view 60"), "{warning}");
    assert_eq!(start(dir.path(), None, head(90, 60)).expect("a warning only"), FloorStart::Floor(0));
    assert_eq!((evidence.least_floor(GENESIS), evidence.least_floor(head(90, 60))), (8, 60));
}

/// An observer is refused nothing, and leaves an abstention behind it: its
/// directory shows no record of a key that signs.
#[test]
fn an_observer_start_refuses_nothing() {
    let dir = dir();
    journal(dir.path(), Some(16));
    let store = ConsensusStore::open(dir.path()).expect("open");
    let plan = store.observer_start().expect("starts");
    store.begin_start(&plan).expect("written");
    assert_eq!(plan.floor, FloorStart::AbstainAfterLoss(0));
}
