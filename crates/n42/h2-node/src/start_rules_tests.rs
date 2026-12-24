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
use crate::persistence::{write_cut, ConsensusCheckpoint, ConsensusStore};

pub(crate) const LOG: &str = "vote-log.bin";
const FLOOR: &str = "vote-floor.bin";
const ABSTAIN: &str = "vote-abstain.bin";
pub(super) const GENESIS: ElHead = ElHead::GENESIS;

pub(super) fn head(number: u64, view: u64) -> ElHead {
    ElHead { number, view: Some(view) }
}

fn dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("a dir")
}

/// One start, as a new process makes it.
fn start(dir: &Path, operator: Option<u64>, el: ElHead) -> Result<FloorStart, StoreError> {
    ConsensusStore::open(dir).expect("open").floor_start(operator, el)
}

/// Every file below `dir` with its bytes, but for `consensus.lock`: opening the
/// directory makes it, it says nothing of what the member did.
pub(crate) fn files(dir: &Path) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(dir).expect("read") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            out.extend(files(&path));
        } else if path != dir.join("consensus.lock") {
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

pub(crate) fn checkpoint(view: u64) -> ConsensusCheckpoint {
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

pub(crate) fn marker(dir: &Path) {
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

/// The name of a new consensus directory is synced in its parent: where the
/// parent cannot be opened for it there is no store, at the next start neither.
/// A directory that was there already is opened all the same.
#[test]
fn a_new_directory_needs_a_durable_name_and_an_old_one_opens_without() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = dir();
    let parent = dir.path().join("a/b");
    drop(ConsensusStore::open(parent.join("consensus")).expect("two directories above it are new as well"));
    let mode = |mode| std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(mode)).expect("mode");
    mode(0o300);
    let old = ConsensusStore::open(parent.join("consensus")).map(drop);
    let new = [0, 1].map(|_| ConsensusStore::open(parent.join("c/another")).map(drop));
    mode(0o700);
    old.expect("in use before");
    // "c" can be opened, its own parent cannot.
    for new in new {
        assert!(matches!(new, Err(StoreError::Io { path, .. }) if path == parent));
    }
    assert!(!parent.join("c").exists(), "nothing stays that a later start would take for an old one");
    crate::persistence::sync_parent(Path::new("consensus")).expect("a name in the working directory");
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

            // What the engine writes when it collected its floor: the loss
            // stays on record, with the floor as the least one.
            let store = ConsensusStore::open(dir.path()).expect("open");
            store.vote_log().expect("log").record_collected_floor(3).expect("floor");
            assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::Lost(3.max(held)), "{name} {loss}");
            drop(store);
            assert_eq!(start(dir.path(), None, GENESIS).expect("abstains"), FloorStart::AbstainAfterLoss(3.max(held)), "{name} {loss}");
            let store = ConsensusStore::open(dir.path()).expect("open");
            // What ends it: the floor in both files.
            store.vote_log().expect("log").record_vote_floor(3).expect("floor");
            assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::Set(3.max(held)), "{name} {loss}");
            // S1: the floor is kept twice; a floor file that is lost, or an
            // older one put back, does not lower it.
            for older in [None, Some(0u64)] {
                if older.is_none() {
                    std::fs::remove_file(dir.path().join(FLOOR)).expect("the floor file");
                }
                if let Some(floor) = older {
                    let other = self::dir();
                    start(other.path(), Some(floor), GENESIS).expect("a new chain");
                    std::fs::copy(other.path().join(FLOOR), dir.path().join(FLOOR)).expect("put back");
                }
                assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::Set(3.max(held)), "{name} {loss} {older:?}");
            }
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
    drop(log);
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
    // And the other way round, for a directory without a mark.
    std::fs::remove_file(dir.path().join(ABSTAIN)).expect("the mark");
    std::fs::remove_file(dir.path().join(FLOOR)).expect("the older floor");
    let _ = start(dir.path(), None, GENESIS);
    assert_eq!(start(dir.path(), None, GENESIS).expect("starts"), FloorStart::None, "it never abstained, as far as it shows");
}

/// G: a whole record binds by itself. A floor that it has passed is left out; one
/// above binds.
#[test]
fn a_whole_record_starts_as_before() {
    let dir = dir();
    start(dir.path(), Some(0), GENESIS).expect("a new chain");
    vote(dir.path(), 8);
    assert_eq!(start(dir.path(), None, head(5, 7)).expect("restart"), FloorStart::Floor(0));
    for floor in [0, 7] {
        assert_eq!(left_out(dir.path(), floor), (FloorStart::Floor(0), Some(floor)));
    }
    assert_eq!(left_out(dir.path(), 8), (FloorStart::Floor(8), None), "it may still vote in view 8");
    assert_eq!(start(dir.path(), Some(8), head(5, 7)).expect("not below it"), FloorStart::Floor(8));
    assert_eq!(start(dir.path(), Some(30), head(5, 7)).expect("above it"), FloorStart::Floor(30));
    assert_eq!(left_out(dir.path(), 29), (FloorStart::Floor(30), Some(29)));
    assert_eq!(left_out(dir.path(), 30), (FloorStart::Floor(30), None));

    let old = self::dir();
    vote(old.path(), 8);
    assert_eq!(start(old.path(), None, head(5, 7)).expect("a directory without a mark"), FloorStart::None);
    assert_eq!(left_out(old.path(), 7), (FloorStart::None, Some(7)));
}

/// The start of a member with a floor in its command: what it does, and the floor
/// if that is left out. Nothing of a floor left out reaches the disk.
#[track_caller]
fn left_out(dir: &Path, floor: u64) -> (FloorStart, Option<u64>) {
    let store = ConsensusStore::open(dir).expect("open");
    let plan = store.check_start_rules(Some(floor), GENESIS).expect("starts");
    if plan.left_out.is_some() {
        let before = store.vote_floor().expect("record");
        store.begin_start(&plan).expect("written");
        assert_eq!((store.vote_floor().expect("record"), store.vote_floor_request().expect("request")), (before, None));
    }
    (plan.floor, plan.left_out)
}

/// A record that names a view above the floor without having passed it: neither
/// taken nor left out.
#[test]
fn a_floor_between_the_views_passed_and_named_is_refused() {
    let dir = dir();
    let log = ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log");
    let lock = QuorumCertificate { view: 20, ..QuorumCertificate::genesis() };
    log.record_vote(8, &lock).expect("a vote");
    drop(log);
    assert_eq!(left_out(dir.path(), 7), (FloorStart::None, Some(7)));
    for floor in [8, 19] {
        assert!(matches!(refused(dir.path(), floor, GENESIS), StoreError::FloorBelowRecord { view: 20, .. }));
    }
    assert_eq!(left_out(dir.path(), 20), (FloorStart::Floor(20), None));
}

pub(crate) fn key(seed: u8) -> n42_h2_primitives::BlsSecretKey {
    n42_h2_primitives::BlsSecretKey::key_gen(&[seed; 32]).expect("key")
}

/// The member with key 1, at a tenure of 8 that rotates on timeout.
fn member_store(dir: &Path) -> ConsensusStore {
    let member = crate::persistence::StoreMember { key: key(1).public_key(), tenure: 8, rotate_from: Some(0), epoch_length: 0, profile1: false, only_validator: false };
    ConsensusStore::open(dir).expect("open").for_member(member)
}

/// Journals a block of `view` sealed by the member `sealer`.
pub(super) fn sealed(dir: &Path, view: u64, sealer: u8) {
    let header = alloy_consensus::Header { number: view, extra_data: HeaderExtra::for_view(view).encode(), ..Default::default() };
    let mut header = n42_h2_consensus::N42Header::from(header);
    n42_h2_consensus::seal_header(&mut header, &key(sealer)).expect("sealed");
    let body = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
    BlockJournal::open(dir.join(JOURNAL_DIR)).expect("journal").append(view, header.hash_slow(), B256::ZERO, &body).expect("append");
}

/// H, the loss that the vote mark and the view alone do not both show: view 9
/// commits, the member leads view 10, and only the vote log is put back.
/// `copied` is what the older log held.
#[test]
fn an_older_vote_log_put_back_is_a_lost_record() {
    type Write = fn(&Path);
    let entered_10: Write = |dir| member_store(dir).vote_log().expect("log").record_view(10).expect("entry");
    let own_vote_10: Write = |dir| vote(dir, 10);
    let checkpoint_10: Write = |dir| {
        let held = ConsensusCheckpoint { last_voted_view: 9, last_commit_voted_view: 9, ..checkpoint(10) };
        member_store(dir).save(&held).expect("save");
    };
    for (what, copied, then, reason) in [
        // (a) copied in view 5: the checkpoint names later votes.
        ("copied in view 5", vec![], vec![own_9, entered_10, checkpoint_10], "names a vote in view 9"),
        // (b) copied in view 10 before the own vote there: nothing else tells.
        ("copied before the own vote", vec![own_9 as Write, entered_10], vec![checkpoint_10, own_vote_10, own_block_10], "has this key's seal"),
        // (c) copied in view 5, no vote since: a block another member leads.
        ("copied before the last views", vec![], vec![entered_10, other_block_10], "the block journal names view 10"),
        ("a checkpoint alone", vec![], vec![entered_10, bare_checkpoint_10], "the checkpoint names view 10"),
    ] {
        let dir = dir();
        start(dir.path(), Some(0), GENESIS).expect("a new chain");
        let log = member_store(dir.path()).vote_log().expect("log");
        log.record_view(5).expect("entry");
        log.record_vote(5, &QuorumCertificate::genesis()).expect("vote");
        drop(log);
        copied.iter().for_each(|write| write(dir.path()));
        let copy = std::fs::read(dir.path().join(LOG)).expect("the copy");
        then.iter().for_each(|write| write(dir.path()));
        let plan = member_store(dir.path()).check_start_rules(None, GENESIS).expect("a whole record");
        assert_eq!((plan.floor, plan.evidence.stale), (FloorStart::Floor(0), None), "{what}: nothing was put back yet");

        std::fs::write(dir.path().join(LOG), copy).expect("put back");
        let before = files(dir.path());
        let err = member_store(dir.path()).floor_start(Some(1_000), GENESIS).expect_err("refused");
        assert!(matches!(err, StoreError::FloorAfterLoss { .. }) && err.to_string().contains(reason), "{what}: {err}");
        assert_eq!(files(dir.path()), before, "{what}");
        for _ in 0..2 {
            assert_eq!(member_store(dir.path()).floor_start(None, GENESIS).expect("abstains"), FloorStart::AbstainAfterLoss(0), "{what}");
        }
        // The collected floor stands for the views that the log lacks, once
        // the abstention has ended.
        member_store(dir.path()).vote_log().expect("log").record_vote_floor(16).expect("floor");
        assert_eq!(member_store(dir.path()).floor_start(None, GENESIS).expect("goes on"), FloorStart::Floor(16), "{what}");
    }
}

fn own_9(dir: &Path) {
    let log = member_store(dir).vote_log().expect("log");
    log.record_vote(9, &QuorumCertificate::genesis()).expect("vote");
    log.record_commit_vote(9, &QuorumCertificate::genesis()).expect("commit vote");
}

fn own_block_10(dir: &Path) {
    sealed(dir, 10, 1);
}

fn other_block_10(dir: &Path) {
    sealed(dir, 10, 2);
}

fn bare_checkpoint_10(dir: &Path) {
    member_store(dir).save(&checkpoint(10)).expect("save");
}

/// A crash after any write of a road that journals a block or writes a
/// checkpoint is not called a loss: the log has the view, and the own vote,
/// first.
#[test]
fn a_crash_between_two_writes_is_not_a_loss() {
    type Write = fn(&Path);
    fn enter<const VIEW: u64>(dir: &Path) {
        member_store(dir).vote_log().expect("log").record_view(VIEW).expect("entry");
    }
    fn commit_at_10(dir: &Path) {
        member_store(dir).save(&ConsensusCheckpoint { last_voted_view: 9, last_commit_voted_view: 9, ..checkpoint(10) }).expect("save");
    }
    /// A commit of view 30 whose entry of view 31 could not be written.
    fn commit_30_in_view_10(dir: &Path) {
        let last_committed_qc = QuorumCertificate { view: 30, ..QuorumCertificate::genesis() };
        member_store(dir).save(&ConsensusCheckpoint { last_committed_qc, ..checkpoint(10) }).expect("save");
    }
    fn vote_10(dir: &Path) {
        vote(dir, 10);
    }
    fn block_of_an_earlier_view(dir: &Path) {
        sealed(dir, 8, 2);
    }
    let roads: [(&str, Vec<Write>); 6] = [
        ("a follower's PrepareQC", vec![enter::<9>, own_9, enter::<10>, commit_at_10, other_block_10]),
        ("the leader's own block", vec![enter::<9>, own_9, enter::<10>, commit_at_10, vote_10, own_block_10]),
        ("a commit of a later view", vec![enter::<10>, bare_checkpoint_10]),
        ("a later commit whose entry failed", vec![enter::<10>, commit_30_in_view_10]),
        ("a restored entry certificate's block", vec![enter::<11>, block_of_an_earlier_view, other_block_10]),
        ("the CP1 anchor", vec![enter::<11>, block_of_an_earlier_view]),
    ];
    for (road, writes) in roads {
        let dir = dir();
        start(dir.path(), Some(0), GENESIS).expect("a new chain");
        for (at, write) in writes.iter().enumerate() {
            write(dir.path());
            let plan = member_store(dir.path()).check_start_rules(None, GENESIS).expect("starts");
            assert_eq!((plan.floor, plan.evidence.stale), (FloorStart::Floor(0), None), "{road}: crash after write {at}");
        }
    }
}

/// (c) needs a readable view in the log: a log written before AM38 item 9 has
/// none.
#[test]
fn a_log_without_a_view_is_not_called_older_by_its_view() {
    let dir = dir();
    vote(dir.path(), 5);
    other_block_10(dir.path());
    assert_eq!(member_store(dir.path()).check_start_rules(None, GENESIS).expect("starts").floor, FloorStart::None);
}

/// S3: the operator's floor is compared with the view that a journalled
/// certificate enters: TC(9) enters 16.
#[test]
fn a_floor_is_above_the_view_a_journalled_certificate_enters() {
    use n42_h2_primitives::consensus::{EntryCertificate, TimeoutCertificate};
    let dir = dir();
    assert_eq!(member_store(dir.path()).floor_start(None, GENESIS).expect("abstains"), FloorStart::Abstain);
    let high_qc = QuorumCertificate::genesis();
    let tc = TimeoutCertificate { view: 9, aggregate_signature: high_qc.aggregate_signature.clone(), signers: Default::default(), high_qc };
    // The view is written as 10: only the certificate tells of 16.
    member_store(dir.path()).vote_log().expect("log").record_view_entry(10, &EntryCertificate::Tc(tc)).expect("entry");
    let err = member_store(dir.path()).check_start_rules(Some(16), GENESIS).expect_err("not above 16");
    assert!(matches!(err, StoreError::FloorTooLow { view: 16, .. }), "{err}");
    member_store(dir.path()).check_start_rules(Some(17), GENESIS).expect("above it");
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
    drop(store);
    assert_eq!(start(dir.path(), None, GENESIS).expect("abstains"), FloorStart::AbstainAfterLoss(0));
    let store = ConsensusStore::open(dir.path()).expect("open");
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
    drop(store);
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

/// An observer on a member's directory with an older vote log records the
/// loss. The views it then writes to the log would hide it from the member.
#[test]
fn an_observer_start_does_not_hide_an_older_vote_log() {
    let dir = dir();
    start(dir.path(), Some(0), GENESIS).expect("a new chain");
    vote(dir.path(), 5);
    member_store(dir.path()).vote_log().expect("log").record_view(5).expect("entry");
    other_block_10(dir.path());
    let store = ConsensusStore::open(dir.path()).expect("open");
    let plan = store.observer_start().expect("refused nothing");
    assert!(plan.evidence.stale.is_some(), "named in the start's lines");
    store.begin_start(&plan).expect("written");
    store.vote_log().expect("log").record_view(11).expect("the observer enters view 11");
    drop(store);

    assert!(matches!(member_store(dir.path()).floor_start(Some(1_000), GENESIS), Err(StoreError::FloorAfterLoss { .. })));
    assert_eq!(member_store(dir.path()).floor_start(None, GENESIS).expect("abstains"), FloorStart::AbstainAfterLoss(0));
}

/// The start of `plan` cut off after `writes` durable writes, or after all of
/// them; whether it was cut off.
fn cut_off(dir: &Path, operator: Option<u64>, writes: usize) -> bool {
    let store = ConsensusStore::open(dir).expect("open");
    let plan = store.check_start_rules(operator, GENESIS).expect("not refused");
    write_cut::after(Some(writes));
    let done = store.begin_start(&plan);
    write_cut::after(None);
    done.is_err()
}

/// The order of the writes of a start after a loss: wherever it is cut off,
/// the next one still sees the loss.
#[test]
fn a_start_after_a_loss_cut_off_anywhere_is_still_a_loss() {
    for (name, write, _) in TRACES {
        let mut cuts = 0;
        loop {
            let dir = dir();
            write(dir.path());
            let cut = cut_off(dir.path(), None, cuts);
            let held = if name == "floor" { 5 } else { 0 };
            assert!(matches!(refused(dir.path(), 1_000, GENESIS), StoreError::FloorAfterLoss { .. }), "{name}: cut after {cuts}");
            assert_eq!(start(dir.path(), None, GENESIS).expect("abstains"), FloorStart::AbstainAfterLoss(held), "{name}: cut after {cuts}");
            if !cut {
                break;
            }
            cuts += 1;
        }
        assert_eq!(cuts, 4, "{name}: the mark, the floor file, the log, the request");
    }
}

/// The order of the writes that end an abstention with an operator's floor:
/// the floor file, then the mark. Until the last one the record abstains, and
/// the request holds the operator to its floor.
#[test]
fn an_operator_floor_cut_off_anywhere_ends_no_abstention_early() {
    let mut cuts = 0;
    loop {
        let dir = dir();
        assert_eq!(start(dir.path(), None, GENESIS).expect("abstains"), FloorStart::Abstain);
        let cut = cut_off(dir.path(), Some(9), cuts);
        let store = ConsensusStore::open(dir.path()).expect("open");
        let file = |name: &str| crate::persistence::read_vote_floor(&dir.path().join(name)).expect("readable");
        let settled = file(ABSTAIN) == VoteFloorRecord::Set(9);
        assert_eq!(store.vote_floor().expect("record"), if settled { VoteFloorRecord::Set(9) } else { VoteFloorRecord::NoFloor }, "cut after {cuts}");
        assert!(!settled || file(FLOOR) == VoteFloorRecord::Set(9), "cut after {cuts}: the floor file comes first");
        if cut && cuts > 0 {
            assert_eq!(store.vote_floor_request().expect("request"), Some(9), "cut after {cuts}");
        }
        drop(store);
        assert_eq!(start(dir.path(), Some(9), GENESIS).expect("again"), FloorStart::Floor(9), "cut after {cuts}");
        assert_eq!(start(dir.path(), None, GENESIS).expect("kept"), FloorStart::Floor(9), "cut after {cuts}");
        if !cut {
            break;
        }
        cuts += 1;
    }
    assert_eq!(cuts, 4, "the request, the floor file, the mark, the request's end");
}

/// The same with an operator's floor raised over one in force.
#[test]
fn a_raised_floor_reaches_the_floor_file_first() {
    let dir = dir();
    start(dir.path(), Some(2), GENESIS).expect("a new chain");
    assert!(cut_off(dir.path(), Some(9), 2), "after the request and one floor write");
    let file = |name: &str| crate::persistence::read_vote_floor(&dir.path().join(name)).expect("readable");
    assert_eq!((file(FLOOR), file(ABSTAIN)), (VoteFloorRecord::Set(9), VoteFloorRecord::Set(2)));
    assert_eq!(ConsensusStore::open(dir.path()).expect("open").vote_floor().expect("record"), VoteFloorRecord::Set(9));
}

/// Row E with a floor in the abstention mark alone: the floor stays, over every
/// start, and an operator's floor is never taken below it.
#[test]
fn a_floor_in_the_mark_is_kept_by_an_abstaining_start() {
    let dir = dir();
    start(dir.path(), None, GENESIS).expect("abstains");
    let no_floor = std::fs::read(dir.path().join(FLOOR)).expect("the floor file");
    ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log").record_view(8).expect("view 8");
    assert_eq!(start(dir.path(), Some(20), GENESIS).expect("taken"), FloorStart::Floor(20));
    std::fs::write(dir.path().join(FLOOR), no_floor).expect("no floor");
    for round in 0..3 {
        assert_eq!(start(dir.path(), None, GENESIS).expect("abstains"), FloorStart::Abstain, "start {round}");
        let evidence = ConsensusStore::open(dir.path()).expect("open").start_evidence().expect("read");
        assert_eq!((evidence.record, evidence.least_floor(GENESIS)), (VoteFloorRecord::NoFloor, 20), "start {round}");
    }
    for file in [FLOOR, ABSTAIN] {
        let copy = tempfile::tempdir().expect("a dir");
        for (path, bytes) in files(dir.path()) {
            std::fs::write(copy.path().join(path.file_name().expect("a name")), bytes).expect("copied");
        }
        std::fs::remove_file(copy.path().join(file)).expect("removed");
        assert_eq!(start(copy.path(), None, GENESIS).expect("abstains"), FloorStart::Abstain, "{file} gone");
    }
    assert_eq!(start(dir.path(), Some(9), GENESIS).expect("taken"), FloorStart::Floor(20));
}

/// A record of the first commit, damaged too, is a trace of an earlier life: a
/// start without its vote log abstains. A temporary file alone is not.
#[test]
fn a_record_of_the_first_commit_shows_an_earlier_life() {
    for (name, trace) in [("first-commit.bin", true), ("first-commit.bin.tmp", false)] {
        let dir = dir();
        std::fs::write(dir.path().join(name), b"cut").expect("write");
        let evidence = ConsensusStore::open(dir.path()).expect("open").start_evidence().expect("evidence");
        assert_eq!(evidence.traces.contains(&"the record of the first commit"), trace, "{name}");
    }
}

/// The floor that a member abstains under, given again: it goes on abstaining,
/// also in a view above it, and the operator is told. A higher one, one given
/// anew after a lost message, and no floor at all say nothing.
#[test]
fn a_floor_given_again_to_an_abstaining_member_is_named() {
    let dir = dir();
    let member = crate::persistence::StoreMember { key: key(1).public_key(), tenure: 8, rotate_from: Some(0), epoch_length: 0, profile1: true, only_validator: false };
    let store = ConsensusStore::open(dir.path()).expect("open").for_member(member);
    store.floor_start(Some(17), GENESIS).expect("given");
    store.vote_log().expect("log").record_view(32).expect("a view");
    let plan = |floor| store.check_start_rules(floor, GENESIS).expect("starts");
    for floor in [17, 9] {
        let again = plan(Some(floor));
        assert_eq!(again.floor, FloorStart::AbstainUnder(17));
        let warning = again.floor_warning().expect("a warning");
        assert!(warning.contains(&format!("vote-floor {floor} is left out")) && warning.contains("under the vote floor 17"), "{warning}");
    }
    assert_eq!(plan(None).floor_warning(), None);
    let higher = plan(Some(40));
    assert_eq!((higher.floor, higher.floor_warning()), (FloorStart::AbstainUnder(40), None));
    store.vote_log().expect("log").record_floor_barred().expect("barred");
    assert_eq!(plan(Some(40)).floor_warning(), None);
}

/// A floor beside an ordinary record is named with the highest view signed on it
/// where it binds, and only there: not one the record has passed or holds
/// already, not one of a new directory, and not without a floor.
#[test]
fn a_floor_that_binds_beside_a_record_is_named() {
    let named = |dir: &Path, floor| {
        let plan = ConsensusStore::open(dir).expect("open").check_start_rules(floor, GENESIS).expect("starts");
        plan.floor_warning().filter(|warning| warning.contains("binds beside"))
    };
    let dir = dir();
    for floor in [None, Some(0), Some(20)] {
        assert_eq!(named(dir.path(), floor), None, "a new directory, {floor:?}");
    }
    start(dir.path(), Some(0), GENESIS).expect("a new chain");
    vote(dir.path(), 8);
    // It has passed view 7, and may still vote in view 8.
    for floor in [None, Some(0), Some(7)] {
        assert_eq!(named(dir.path(), floor), None, "{floor:?}");
    }
    for floor in [8, 20] {
        let warning = named(dir.path(), Some(floor)).expect("a warning");
        for part in [format!("vote-floor {floor} binds"), "signed on this record: 8.".into(), "stop this member".into(), "LOST".into()] {
            assert!(warning.contains(&part), "{part:?} is not in {warning:?}");
        }
    }
    start(dir.path(), Some(20), GENESIS).expect("in force");
    assert_eq!(named(dir.path(), Some(20)), None, "the record holds it already");
    assert!(named(dir.path(), Some(21)).is_some());

    // A record without a floor file.
    let old = self::dir();
    vote(old.path(), 8);
    assert!(named(old.path(), Some(20)).is_some());
}

/// The files a halt leaves, each alone.
const HALT_FILES: [&str; 8] = [
    "safety-halt.json",
    "safety-halt.json.tmp",
    "fork-evidence.json",
    "fork-evidence.json.tmp",
    "execution-halt.json",
    "execution-halt.json.tmp",
    "refused-commit.json",
    "refused-commit.json.tmp",
];

/// A halt refuses every start of a member that has a floor to take, with one in
/// the command or without, on a new directory and on a member's. An observer
/// starts, and a plain start goes on halted (`member_start`).
#[test]
fn a_halt_in_the_directory_refuses_a_start_that_takes_a_floor() {
    for file in HALT_FILES {
        for signed in [false, true] {
            let dir = dir();
            if signed {
                start(dir.path(), Some(0), GENESIS).expect("a new chain");
                vote(dir.path(), 5);
            }
            std::fs::write(dir.path().join(file), b"").expect("a halt");
            for operator in [0, 9] {
                let err = refused(dir.path(), operator, GENESIS);
                assert!(matches!(err, StoreError::HaltStands { .. } | StoreError::ExecutionHaltStands { .. }), "{file}, signed {signed}: {err}");
            }
            let before = files(dir.path());
            let err = start(dir.path(), None, GENESIS).expect_err("refused");
            assert!(matches!(err, StoreError::HaltStands { .. } | StoreError::ExecutionHaltStands { .. }), "{file}, signed {signed}: {err}");
            assert_eq!(files(dir.path()), before, "nothing was written");
            ConsensusStore::open(dir.path()).expect("open").observer_start().expect("it signs nothing");
            std::fs::remove_file(dir.path().join(file)).expect("removed");
            start(dir.path(), None, GENESIS).expect("without it");
        }
    }
}

/// The only validator of a chain, on `dir`.
fn alone(dir: &Path, only_validator: bool) -> ConsensusStore {
    let member = crate::persistence::StoreMember { key: key(1).public_key(), tenure: 8, rotate_from: Some(0), epoch_length: 0, profile1: true, only_validator };
    ConsensusStore::open(dir).expect("open").for_member(member)
}

/// Nobody else makes the commit that the only validator would wait for: where its
/// record does not say what its key signed it is refused, and the directory stays
/// as it was. With more members it waits or is told of another way.
#[test]
fn the_only_validator_does_not_wait_for_a_commit() {
    type Write = fn(&Path);
    let head = |number| ElHead { number, view: Some(number) };
    let nothing: Write = |_| {};
    let block: Write = |dir| journal(dir, Some(16));
    let snapshot: Write = |dir| std::fs::write(dir.join(crate::cp1_anchor::ANCHOR_QC_FILE), b"a commit").expect("written");
    let moved: Write = |dir| alone(dir, true).vote_log().expect("log").record_view(9).expect("entered");
    let mut cases = vec![
        ("a floor beside nothing", nothing, Some(20), GENESIS),
        ("a block", block, None, GENESIS),
        ("a block and a floor", block, Some(17), GENESIS),
        ("a snapshot", snapshot, None, GENESIS),
        ("a snapshot and the floor 0", snapshot, Some(0), GENESIS),
        ("a head", nothing, None, head(5)),
        ("a head and the floor 0", nothing, Some(0), head(5)),
        ("a record that has moved, without a signature", moved, None, GENESIS),
        ("a record that has moved and the floor 0", moved, Some(0), GENESIS),
    ];
    for (what, write, floor, el) in cases.drain(..) {
        let dir = dir();
        std::fs::create_dir_all(dir.path()).expect("a directory");
        write(dir.path());
        let before = files(dir.path());
        for _ in 0..2 {
            let err = alone(dir.path(), true).check_plain_start(floor, el).map(|plan| plan.floor).expect_err(what);
            assert!(matches!(err, StoreError::OnlyValidator { .. }), "{what}: {err}");
            for part in ["the only validator", "nothing is signed", "a new genesis"] {
                assert!(err.to_string().contains(part), "{what}: {err}");
            }
            assert!(!what.starts_with("a record") || !err.to_string().contains("is lost"), "{what}: {err}");
        }
        assert_eq!(files(dir.path()), before, "{what}");
        let other = alone(dir.path(), false).check_plain_start(floor, el);
        assert!(!matches!(other, Err(StoreError::OnlyValidator { .. })), "{what}: {other:?}");
    }
}

/// A first start of the only validator, and one that was stopped before its first
/// signature, sign. Without the floor 0 it waits to be given it.
#[test]
fn the_only_validator_starts_a_new_chain() {
    let new = dir();
    let store = alone(new.path(), true);
    for _ in 0..2 {
        let plan = store.check_plain_start(None, GENESIS).expect("starts");
        assert_eq!(plan.floor, FloorStart::Abstain);
        store.begin_start(&plan).expect("written");
    }
    let plan = store.check_plain_start(Some(0), GENESIS).expect("starts");
    store.begin_start(&plan).expect("written");
    assert_eq!(plan.floor, FloorStart::Floor(0));
    // By its own mark it goes on, whatever block the execution layer has by now.
    let head = ElHead { number: 5, view: Some(5) };
    assert_eq!(store.check_plain_start(None, head).expect("goes on").floor, FloorStart::Floor(0));
    // It has entered a view and signed nothing: its own mark is there.
    store.vote_log().expect("log").record_view(9).expect("entered");
    assert_eq!(store.check_plain_start(None, GENESIS).expect("goes on").floor, FloorStart::Floor(0));
    // A complete record binds, and a floor on it as with more members.
    store.vote_log().expect("log").record_vote(9, &QuorumCertificate::genesis()).expect("vote");
    assert_eq!(store.check_plain_start(None, GENESIS).expect("goes on").floor, FloorStart::Floor(0));
    assert_eq!(store.check_plain_start(Some(20), GENESIS).expect("goes on").floor, FloorStart::Floor(20));
}

/// A floor that was collected in an earlier run is the least one for the next,
/// and no floor by itself: the start has none in force and names no kind of one.
#[test]
fn a_collected_floor_is_collected_anew_after_a_restart() {
    let dir = dir();
    assert_eq!(start(dir.path(), None, GENESIS).expect("abstains"), FloorStart::Abstain);
    member_store(dir.path()).vote_log().expect("log").record_collected_floor(24).expect("collected");
    let plan = member_store(dir.path()).check_start_rules(None, GENESIS).expect("starts");
    assert_eq!((plan.floor, plan.least_floor()), (FloorStart::Abstain, 24));
}

/// The mark of a handover start is known by its first bytes as well, whatever its
/// checksum says.
#[test]
fn a_mark_of_another_form_is_not_read() {
    use crate::persistence::{crc32, write_handover_mark, HandoverMark, HandoverStep, HANDOVER_START_FILE};
    let dir = dir();
    let mark = HandoverMark { file: B256::ZERO, token: B256::ZERO, floor: 9, signed_up_to: 5, step: HandoverStep::Begun, ended_under: None };
    write_handover_mark(dir.path(), mark).expect("written");
    assert!(member_store(dir.path()).handover_mark().expect("readable").is_some());
    let path = dir.path().join(HANDOVER_START_FILE);
    let mut bytes = std::fs::read(&path).expect("bytes");
    bytes[7] = b'3';
    let end = bytes.len() - 4;
    let sum = crc32(&bytes[..end]).to_le_bytes();
    bytes[end..].copy_from_slice(&sum);
    std::fs::write(&path, bytes).expect("written");
    member_store(dir.path()).handover_mark().expect_err("not read");
}

/// A vote log of 32 zero bytes is not an empty one: the start is refused, with or
/// without a floor, names the way out, and leaves the directory as it was.
#[test]
fn a_log_of_zero_bytes_is_refused_and_names_the_way_out() {
    let dir = dir();
    drop(ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log"));
    std::fs::write(dir.path().join("vote-log.bin"), [0; 32]).expect("written");
    let before = files(dir.path());
    for floor in [None, Some(0), Some(100)] {
        let err = start(dir.path(), floor, GENESIS).expect_err("refused");
        assert!(matches!(err, StoreError::CorruptVoteLog { .. }), "{err}");
        assert!(err.to_string().contains("a new directory with an operator's floor"), "{err}");
        assert_eq!(files(dir.path()), before);
    }
}

/// Beside a collected floor and a view that the key was heard in: an operator's
/// floor above both is taken and stays, one that is not is refused, and what the
/// start says fits. A barred floor takes none, and no way out is named there but a
/// new directory.
#[test]
fn an_operator_s_floor_is_taken_beside_a_collected_one_and_a_view_that_was_heard() {
    use super::given_tests::store;
    use n42_h2_consensus::{OwnKeyRecord, OwnKeyState};
    let heard = |dir: &Path, view, floor_lost| {
        let record = OwnKeyRecord { state: OwnKeyState::Waits, view, counted: false, messages: Vec::new(), floor_lost };
        store(dir).vote_log().expect("log").record_own_key(&record).expect("written");
    };
    let says = |plan: &crate::persistence::StartPlan| plan.own_key_warning().expect("a warning");
    for view in [10, 90] {
        let dir = dir();
        store(dir.path()).floor_start(None, GENESIS).expect("abstains");
        store(dir.path()).vote_log().expect("log").record_collected_floor(24).expect("collected");
        heard(dir.path(), view, false);
        let least = 24.max(view + 1);
        let plan = store(dir.path()).check_start_rules(None, GENESIS).expect("starts");
        assert_eq!(plan.floor, FloorStart::Abstain);
        assert!(says(&plan).contains(&format!("--consensus.vote-floor, at least {}", plan.least_floor().max(view + 1))), "{}", says(&plan));
        assert!(!says(&plan).contains("does nothing here"));
        let err = store(dir.path()).floor_start(Some(least - 1), GENESIS).expect_err("too low");
        assert!(matches!(err, StoreError::FloorTooLow { .. }), "{err}");
        let plan = store(dir.path()).check_start_rules(Some(least + 4), GENESIS).expect("starts");
        assert_eq!(plan.floor, FloorStart::AbstainUnder(least + 4), "heard in {view}");
        assert!(says(&plan).contains(&format!("a commit above view {}", least + 4)) && !says(&plan).contains("remove the flag"), "{}", says(&plan));
        store(dir.path()).begin_start(&plan).expect("begun");
        for again in [None, Some(least + 4)] {
            assert_eq!(store(dir.path()).floor_start(again, GENESIS).expect("goes on"), FloorStart::AbstainUnder(least + 4));
        }
    }
    for barred in [true, false] {
        let dir = dir();
        store(dir.path()).floor_start(barred.then_some(9), GENESIS).expect("starts");
        if barred {
            store(dir.path()).vote_log().expect("log").record_floor_barred().expect("barred");
        } else {
            store(dir.path()).vote_log().expect("log").record_collected_floor(24).expect("collected");
        }
        heard(dir.path(), 30, !barred);
        for operator in [None, Some(50)] {
            let plan = store(dir.path()).check_start_rules(operator, GENESIS).expect("starts");
            assert_eq!(plan.floor, FloorStart::Abstain);
            let said = says(&plan);
            assert!(said.contains("a new import into a new directory") && !said.contains("until a commit"), "{said}");
        }
    }
}
