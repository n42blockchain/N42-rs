// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The rows of the start table that only profile 1 has, over real store files.

use super::tests::{files, head, key, marker, GENESIS, LOG};
use super::*;
use crate::persistence::{an_earlier_build_refuses, read_vote_floor, write_cut, write_floor_state, ConsensusStore, StoreMember};
use n42_h2_consensus::{OwnKeyRecord, OwnKeyState, VoteLogWriter as _};
use n42_h2_primitives::consensus::QuorumCertificate;
use std::path::Path;

const FLOOR: &str = "vote-floor.bin";
const MARK: &str = "vote-abstain.bin";

pub(crate) fn store(dir: &Path) -> ConsensusStore {
    let member = StoreMember { key: key(1).public_key(), tenure: 8, rotate_from: Some(0), epoch_length: 0, profile1: true, only_validator: false };
    ConsensusStore::open(dir).expect("open").for_member(member)
}

fn start(dir: &Path, operator: Option<u64>) -> Result<FloorStart, StoreError> {
    store(dir).floor_start(operator, GENESIS)
}

/// Refused, with nothing written.
fn refused(dir: &Path, operator: u64) -> StoreError {
    let before = files(dir);
    let err = start(dir, Some(operator)).expect_err("refused");
    assert_eq!(files(dir), before, "a refused start changes nothing");
    err
}

fn new_dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("a dir")
}

/// Rows A and I: a floor above 0 is given once and holds over every later
/// start; it is raised and never lowered, and 0 is refused beside it.
#[test]
fn a_given_floor_holds_over_every_start_and_only_rises() {
    let dir = new_dir();
    assert_eq!(start(dir.path(), Some(9)).expect("given"), FloorStart::AbstainUnder(9));
    assert_eq!(store(dir.path()).vote_floor().expect("record"), VoteFloorRecord::Given { floor: 9, barred: false });
    assert_eq!(store(dir.path()).vote_floor_request().expect("read"), None, "a given floor needs no request");
    assert_eq!(start(dir.path(), None).expect("a plain start"), FloorStart::AbstainUnder(9));
    assert_eq!(start(dir.path(), Some(3)).expect("nothing new"), FloorStart::AbstainUnder(9));
    assert!(matches!(refused(dir.path(), 0), StoreError::ZeroBesideFloor { held: 9, .. }));

    // It follows the others above the floor: the same floor is still taken.
    store(dir.path()).vote_log().expect("log").record_view(14).expect("a view");
    assert_eq!(start(dir.path(), Some(9)).expect("left in the command"), FloorStart::AbstainUnder(9));
    assert!(matches!(refused(dir.path(), 14), StoreError::FloorTooLow { view: 14, .. }), "a new floor is above every view");
    assert_eq!(start(dir.path(), Some(15)).expect("raised"), FloorStart::AbstainUnder(15));
    assert_eq!(start(dir.path(), None).expect("kept"), FloorStart::AbstainUnder(15));

    // The commit above it settles it.
    store(dir.path()).vote_log().expect("log").record_vote_floor(16).expect("settled");
    assert_eq!(start(dir.path(), None).expect("votes again"), FloorStart::Floor(16));
}

/// A refusal prints the least floor that is accepted: the one before it is not.
#[test]
fn a_refusal_names_the_least_floor() {
    let given = |floor| {
        let dir = new_dir();
        start(dir.path(), Some(floor)).expect("given");
        dir
    };
    let moved = |dir: &std::path::Path, view| store(dir).vote_log().expect("log").record_view(view).expect("a view");
    let named = given(9);
    moved(named.path(), 14);
    let barred = given(9);
    store(barred.path()).vote_log().expect("log").record_floor_barred().expect("barred");
    let barred_moved = given(9);
    moved(barred_moved.path(), 30);
    store(barred_moved.path()).vote_log().expect("log").record_floor_barred().expect("barred");
    for (dir, offered, least) in [(&named, 12, 15), (&named, 0, 15), (&barred, 5, 9), (&barred, 0, 9), (&barred_moved, 5, 31), (&barred_moved, 30, 31)] {
        let err = refused(dir.path(), offered).to_string();
        assert!(err.contains(&format!("accepted here is {least}")), "{offered}: {err}");
        if least > 9 {
            refused(dir.path(), least - 1);
        }
    }
    for (dir, least) in [(named, 15), (barred, 9), (barred_moved, 31)] {
        assert_eq!(start(dir.path(), Some(least)).expect("the least one"), FloorStart::AbstainUnder(least));
    }
    // The execution layer's head names the higher view.
    let dir = new_dir();
    let head = ElHead { number: 3, view: Some(40) };
    let err = store(dir.path()).floor_start(Some(40), head).expect_err("refused").to_string();
    assert!(err.contains("accepted here is 41"), "{err}");
    assert_eq!(store(dir.path()).floor_start(Some(41), head).expect("taken"), FloorStart::AbstainUnder(41));
}

/// The row E of a member that abstained before the floor came.
#[test]
fn a_floor_given_to_an_abstaining_member_does_not_end_the_abstention() {
    let dir = new_dir();
    assert_eq!(start(dir.path(), None).expect("abstains"), FloorStart::Abstain);
    store(dir.path()).vote_log().expect("log").record_collected_floor(20).expect("collected");
    assert_eq!(start(dir.path(), None).expect("abstains"), FloorStart::Abstain);
    assert!(matches!(refused(dir.path(), 0), StoreError::ZeroBesideFloor { held: 20, .. }));
    assert!(matches!(refused(dir.path(), 19), StoreError::FloorTooLow { floor: 19, view: 20, least: 20, .. }));
    assert_eq!(start(dir.path(), Some(20)).expect("given"), FloorStart::AbstainUnder(20));
}

/// Wherever the start that takes a floor is cut off, the next one abstains.
#[test]
fn a_given_floor_cut_off_anywhere_leaves_an_abstaining_member() {
    for abstained in [false, true] {
        let mut cuts = 0;
        loop {
            let dir = new_dir();
            if abstained {
                start(dir.path(), None).expect("abstains");
            }
            let held = store(dir.path());
            let plan = held.check_start_rules(Some(9), GENESIS).expect("not refused");
            write_cut::after(Some(cuts));
            let cut = held.begin_start(&plan).is_err();
            write_cut::after(None);
            drop(held);
            let copy = new_dir();
            for (path, bytes) in files(dir.path()) {
                std::fs::write(copy.path().join(path.file_name().expect("a name")), bytes).expect("copied");
            }
            let plain = start(copy.path(), None).expect("starts");
            assert!(plain.abstains(), "cut after {cuts}: {plain:?}");
            assert_eq!(start(dir.path(), Some(9)).expect("again"), FloorStart::AbstainUnder(9), "cut after {cuts}");
            assert_eq!(start(dir.path(), None).expect("kept"), FloorStart::AbstainUnder(9), "cut after {cuts}");
            if !cut {
                break;
            }
            cuts += 1;
        }
        assert_eq!(cuts, if abstained { 1 } else { 4 }, "the first write, the log, the floor file, the mark");
    }
}

/// Floor 0 is one in force from its first start: a member that signed nothing
/// and followed the others is a member as before at its next start.
#[test]
fn floor_0_is_in_force_from_the_first_start() {
    let dir = new_dir();
    assert_eq!(start(dir.path(), Some(0)).expect("a new key"), FloorStart::Floor(0));
    store(dir.path()).vote_log().expect("log").record_view(12).expect("follows");
    assert_eq!(start(dir.path(), None).expect("a plain start"), FloorStart::Floor(0));
}

/// Writes both floor files as an earlier build did: floor `floor`, with no sign
/// of a lock.
pub(crate) fn as_an_earlier_build(dir: &Path, floor: u64) {
    for file in [FLOOR, MARK] {
        crate::persistence::write_vote_floor(&dir.join(file), VoteFloorRecord::SetAlone(floor)).expect("written");
    }
}

/// The mark of a new key holds while its log is empty, whatever blocks have
/// come, also after its floor was raised. A block with this key's seal, any
/// journalled block of a view above 1 (the log names that view first), a
/// checkpoint that names a vote, a message of the key, or a log that is cut or
/// gone is a loss.
#[test]
fn a_new_key_that_only_followed_is_no_loss() {
    let new_key = || {
        let dir = new_dir();
        assert_eq!(start(dir.path(), Some(0)).expect("a new key"), FloorStart::Floor(0));
        dir
    };
    let ahead = head(30, 40);
    let dir = new_key();
    marker(dir.path());
    assert_eq!(store(dir.path()).floor_start(None, ahead).expect("starts"), FloorStart::Floor(0));

    type Left = fn(&Path);
    let lost: [(&str, Left); 6] = [
        ("a journalled block", |dir| super::tests::sealed(dir, 3, 2)),
        ("an own seal", |dir| super::tests::sealed(dir, 3, 1)),
        ("a checkpoint that names a vote", |dir| {
            let held = crate::persistence::ConsensusCheckpoint { last_voted_view: 3, ..super::tests::checkpoint(3) };
            store(dir).save(&held).expect("save");
        }),
        ("a message of the key", |dir| {
            let record = OwnKeyRecord { state: OwnKeyState::CameBack, view: 3, counted: false, messages: Vec::new(), floor_lost: false };
            std::fs::write(dir.join("own-key.json"), serde_json::to_vec(&record).expect("json")).expect("written");
        }),
        ("a log cut", |dir| std::fs::write(dir.join(LOG), b"").expect("cut")),
        ("no log", |dir| std::fs::remove_file(dir.join(LOG)).expect("gone")),
    ];
    for (what, left) in lost {
        let dir = new_key();
        left(dir.path());
        assert_eq!(store(dir.path()).floor_start(None, ahead).expect("abstains"), FloorStart::AbstainAfterLoss(0), "{what}");
    }

    // A floor raised beside it keeps the sign.
    let dir = new_key();
    store(dir.path()).vote_log().expect("log").record_view(12).expect("follows");
    assert_eq!(start(dir.path(), Some(20)).expect("raised"), FloorStart::Floor(20));
    assert_eq!(start(dir.path(), None).expect("kept"), FloorStart::Floor(20));
}

/// A floor that came from view reports is known as such after every start, until a
/// higher one is given. One that an operator gave never is, also where reports have
/// raised it.
#[test]
fn a_floor_from_reports_is_known_as_one_until_it_is_raised() {
    let from_reports = |dir: &std::path::Path| store(dir).start_evidence().expect("readable").from_reports;
    let log = |dir: &std::path::Path| store(dir).vote_log().expect("log");
    let dir = new_dir();
    assert_eq!(start(dir.path(), None).expect("starts"), FloorStart::Abstain);
    log(dir.path()).record_collected_floor(20).expect("collected");
    assert_eq!(from_reports(dir.path()), None, "not in force");
    log(dir.path()).record_vote_floor_from_reports(21).expect("in force");
    log(dir.path()).record_vote(30, &QuorumCertificate::genesis()).expect("a vote");
    for floor in [None, None, Some(21), Some(5)] {
        assert_eq!(start(dir.path(), floor).expect("goes on"), FloorStart::Floor(21));
        log(dir.path()).record_vote_floor(21).expect("again, as at every start");
        assert_eq!(from_reports(dir.path()), Some(21), "{floor:?}");
        assert_eq!(store(dir.path()).vote_floor().expect("record"), VoteFloorRecord::Set(21));
    }
    assert_eq!(start(dir.path(), Some(40)).expect("raised"), FloorStart::Floor(40));
    assert_eq!((from_reports(dir.path()), store(dir.path()).vote_floor().expect("record")), (None, VoteFloorRecord::Set(40)));

    let dir = new_dir();
    assert_eq!(start(dir.path(), Some(9)).expect("given"), FloorStart::AbstainUnder(9));
    log(dir.path()).record_collected_floor(11).expect("raised by reports");
    log(dir.path()).record_vote_floor(12).expect("in force");
    assert_eq!((from_reports(dir.path()), store(dir.path()).vote_floor().expect("record")), (None, VoteFloorRecord::Set(12)));
}

/// A floor of an earlier build says nothing of a lock. Beside a signature of
/// this key the record is an ordinary one, whichever came first; without one a
/// floor above 0 is a loss, and the floor 0 of a member that followed abstains.
#[test]
fn a_floor_of_an_earlier_build_needs_a_signature_beside_it() {
    for floor in [0, 200] {
        let dir = new_dir();
        let log = store(dir.path()).vote_log().expect("log");
        log.record_vote(100, &QuorumCertificate::genesis()).expect("a vote below it");
        log.record_view(210).expect("a view");
        drop(log);
        as_an_earlier_build(dir.path(), floor);
        assert_eq!(start(dir.path(), None).expect("ordinary"), FloorStart::Floor(floor));
        assert_eq!(read_vote_floor(&dir.path().join(FLOOR)).expect("read"), VoteFloorRecord::Set(floor));
    }
    for moved in [true, false] {
        let dir = new_dir();
        let log = store(dir.path()).vote_log().expect("log");
        if moved {
            log.record_view(210).expect("a view");
        }
        drop(log);
        as_an_earlier_build(dir.path(), 200);
        assert!(matches!(refused(dir.path(), 300), StoreError::FloorAfterLoss { .. }), "moved {moved}");
        assert_eq!(start(dir.path(), None).expect("abstains"), FloorStart::AbstainAfterLoss(200), "moved {moved}");
    }

    let dir = new_dir();
    store(dir.path()).vote_log().expect("log").record_view(12).expect("followed");
    as_an_earlier_build(dir.path(), 0);
    assert!(matches!(refused(dir.path(), 0), StoreError::FloorTooLow { view: 12, .. }));
    assert_eq!(start(dir.path(), None).expect("abstains"), FloorStart::Abstain);
    assert_eq!(start(dir.path(), None).expect("abstains"), FloorStart::Abstain);
    assert_eq!(start(dir.path(), Some(13)).expect("it is no loss"), FloorStart::AbstainUnder(13));

    // Never moved: the first start of a new key, which marks it now.
    let dir = new_dir();
    drop(store(dir.path()).vote_log().expect("log"));
    as_an_earlier_build(dir.path(), 0);
    assert_eq!(start(dir.path(), None).expect("starts"), FloorStart::Floor(0));
    assert_eq!(read_vote_floor(&dir.path().join(FLOOR)).expect("read"), VoteFloorRecord::Set(0));
    // One file of an earlier build beside one of this: no sign.
    for file in [FLOOR, MARK] {
        let dir = new_dir();
        store(dir.path()).vote_log().expect("log").record_view(12).expect("followed");
        as_an_earlier_build(dir.path(), 0);
        crate::persistence::write_vote_floor(&dir.path().join(file), VoteFloorRecord::Set(0)).expect("written");
        assert_eq!(store(dir.path()).vote_floor().expect("record"), VoteFloorRecord::SetAlone(0), "{file}");
    }
}

/// Row J: a record that has moved and shows no signature of this key abstains;
/// one that shows any signature, of a vote of either round, goes on.
#[test]
fn a_moved_record_without_a_signature_abstains() {
    let moved = |dir: &Path| store(dir).vote_log().expect("log").record_view(12).expect("a view");
    let dir = new_dir();
    moved(dir.path());
    let plan = store(dir.path()).check_start_rules(None, GENESIS).expect("not refused");
    assert_eq!((plan.floor, plan.evidence.shows_no_signature(true)), (FloorStart::Abstain, true));
    assert!(matches!(refused(dir.path(), 0), StoreError::FloorTooLow { view: 12, .. }));
    assert!(matches!(refused(dir.path(), 12), StoreError::FloorTooLow { view: 12, .. }));
    assert_eq!(start(dir.path(), None).expect("abstains"), FloorStart::Abstain);
    assert_eq!(start(dir.path(), Some(13)).expect("given"), FloorStart::AbstainUnder(13), "it is no loss");

    type Sign = fn(&dyn n42_h2_consensus::VoteLogWriter);
    let signs: [(&str, Sign); 3] = [
        ("a vote", |log| log.record_vote(12, &QuorumCertificate::genesis()).expect("written")),
        ("a commit vote", |log| log.record_commit_vote(12, &QuorumCertificate::genesis()).expect("written")),
        ("a Timeout", |log| log.record_timeout(12, &QuorumCertificate::genesis()).expect("written")),
    ];
    for (what, sign) in signs {
        let dir = new_dir();
        moved(dir.path());
        sign(&store(dir.path()).vote_log().expect("log"));
        assert_eq!(start(dir.path(), None).expect("starts"), FloorStart::None, "{what}");
    }
}

/// A barred floor ends nothing: without a floor the member abstains and
/// collects, a floor given again is not lower than before, and lifts the bar.
#[test]
fn a_barred_floor_is_given_again_and_never_lower() {
    let dir = new_dir();
    start(dir.path(), Some(9)).expect("given");
    let log = store(dir.path()).vote_log().expect("log");
    log.record_floor_barred().expect("barred");
    log.record_collected_floor(11).expect("a later collection raises it");
    drop(log);
    assert_eq!(store(dir.path()).vote_floor().expect("record"), VoteFloorRecord::Given { floor: 11, barred: true });
    assert_eq!(start(dir.path(), None).expect("abstains"), FloorStart::Abstain);
    assert_eq!(store(dir.path()).check_start_rules(None, GENESIS).expect("reads").least_floor(), 11, "it bounds the next one");
    assert!(matches!(refused(dir.path(), 10), StoreError::FloorBelowGiven { floor: 10, held: 11, .. }));
    assert_eq!(start(dir.path(), Some(11)).expect("worked out again"), FloorStart::AbstainUnder(11));
    assert_eq!(start(dir.path(), None).expect("kept"), FloorStart::AbstainUnder(11));
}

/// A lost vote log under a given floor is a loss like any other, and the mark
/// gone or an older one put back does not end the abstention.
#[test]
fn a_given_floor_does_not_hide_a_loss() {
    let dir = new_dir();
    start(dir.path(), Some(9)).expect("given");
    let settled = new_dir();
    start(settled.path(), Some(0)).expect("a new key");
    std::fs::copy(settled.path().join(MARK), dir.path().join(MARK)).expect("an older mark");
    assert_eq!(start(dir.path(), None).expect("abstains"), FloorStart::AbstainUnder(9));
    std::fs::remove_file(dir.path().join(MARK)).expect("gone");
    assert_eq!(start(dir.path(), None).expect("abstains"), FloorStart::AbstainUnder(9));

    std::fs::remove_file(dir.path().join(LOG)).expect("lost");
    assert!(matches!(refused(dir.path(), 100), StoreError::FloorAfterLoss { .. }));
    assert_eq!(start(dir.path(), None).expect("abstains"), FloorStart::AbstainAfterLoss(9));
    assert!(store(dir.path()).vote_log().expect("log").record_given_floor(100).is_err(), "nor later");
    assert_eq!(read_vote_floor(&dir.path().join(FLOOR)).expect("read"), VoteFloorRecord::Lost(9));

    // A trace beside an empty log.
    let dir = new_dir();
    start(dir.path(), Some(9)).expect("given");
    marker(dir.path());
    assert_eq!(start(dir.path(), None).expect("abstains"), FloorStart::AbstainAfterLoss(9));
}

/// The execution layer's head bounds a given floor as it does every other.
#[test]
fn a_given_floor_is_above_the_execution_layer_s_head() {
    let dir = new_dir();
    let err = store(dir.path()).floor_start(Some(40), head(30, 40)).expect_err("refused");
    assert!(matches!(err, StoreError::FloorTooLow { view: 40, .. }));
    assert_eq!(store(dir.path()).floor_start(Some(41), head(30, 40)).expect("given"), FloorStart::AbstainUnder(41));
}

/// A barred floor beside a view that the own key was heard in: the member
/// collects, whatever floor is in the command, and none is below that view.
#[test]
fn a_barred_floor_stays_barred_once_the_key_was_heard_elsewhere() {
    let dir = new_dir();
    start(dir.path(), Some(9)).expect("given");
    let log = store(dir.path()).vote_log().expect("log");
    log.record_floor_barred().expect("barred");
    let heard = OwnKeyRecord { state: OwnKeyState::Waits, view: 30, counted: true, messages: Vec::new(), floor_lost: false };
    log.record_own_key(&heard).expect("written");
    drop(log);
    assert_eq!(store(dir.path()).vote_floor().expect("record"), VoteFloorRecord::Given { floor: 30, barred: true });
    for floor in [None, Some(12), Some(50)] {
        let plan = store(dir.path()).check_start_rules(floor, GENESIS).expect("starts");
        assert_eq!((plan.floor, plan.least_floor()), (FloorStart::Abstain, 30), "{floor:?}");
    }
}

fn state(dir: &Path) -> Option<u8> {
    std::fs::read(dir.join(FLOOR)).ok().map(|raw| raw[8])
}

/// Both floor files as an earlier build leaves them for "no floor".
fn no_floor_of_an_earlier_build(dir: &Path) {
    for file in [FLOOR, MARK] {
        write_floor_state(&dir.join(file), 0, 0).expect("written");
    }
}

/// What a directory holds before a start, the floor of its command, the state
/// the start leaves in the floor file, and what it does about the floor.
pub(crate) type Road = (&'static str, fn(&Path), Option<u64>, u8, FloorStart);

pub(crate) const ROADS: [Road; 14] = [
    ("a new key", |_| {}, Some(0), 8, FloorStart::Floor(0)),
    ("empty, no floor", |_| {}, None, 10, FloorStart::Abstain),
    ("empty, a floor", |_| {}, Some(9), 5, FloorStart::AbstainUnder(9)),
    ("an ordinary record", |dir| signed(dir, 100), None, 9, FloorStart::None),
    ("an ordinary record, a floor", |dir| signed(dir, 100), Some(200), 8, FloorStart::Floor(200)),
    ("moved, no signature", |dir| entered(dir, 12), None, 10, FloorStart::Abstain),
    ("no floor of an earlier build", |dir| {
        entered(dir, 12);
        no_floor_of_an_earlier_build(dir);
    }, None, 10, FloorStart::Abstain),
    ("a floor of an earlier build, signed", |dir| {
        signed(dir, 100);
        as_an_earlier_build(dir, 50);
    }, None, 8, FloorStart::Floor(50)),
    ("the floor 0 of an earlier build, moved", |dir| {
        entered(dir, 12);
        as_an_earlier_build(dir, 0);
    }, None, 3, FloorStart::Abstain),
    ("the same, a floor", |dir| {
        entered(dir, 12);
        as_an_earlier_build(dir, 0);
    }, Some(13), 5, FloorStart::AbstainUnder(13)),
    ("a floor of an earlier build, not signed", |dir| {
        entered(dir, 210);
        as_an_earlier_build(dir, 200);
    }, None, 2, FloorStart::AbstainAfterLoss(200)),
    ("lost, no floor file", |dir| marker(dir), None, 2, FloorStart::AbstainAfterLoss(0)),
    ("collected", |dir| {
        start(dir, None).expect("abstains");
        store(dir).vote_log().expect("log").record_collected_floor(20).expect("collected");
    }, None, 3, FloorStart::Abstain),
    ("a message of the key, waiting", |dir| {
        signed(dir, 100);
        let record = OwnKeyRecord { state: OwnKeyState::Waits, view: 140, counted: true, messages: Vec::new(), floor_lost: false };
        std::fs::write(dir.join("own-key.json"), serde_json::to_vec(&record).expect("json")).expect("written");
    }, None, 5, FloorStart::AbstainUnder(140)),
];

pub(crate) fn signed(dir: &Path, view: u64) {
    store(dir).vote_log().expect("log").record_vote(view, &QuorumCertificate::genesis()).expect("a vote");
}

pub(crate) fn entered(dir: &Path, view: u64) {
    store(dir).vote_log().expect("log").record_view(view).expect("a view");
}

/// Every start leaves a floor file that no earlier build takes, and the next
/// start decides as this one did.
#[test]
fn every_start_leaves_a_directory_that_no_earlier_build_takes() {
    for (what, before, operator, left, floor) in ROADS {
        let dir = new_dir();
        before(dir.path());
        assert_eq!(start(dir.path(), operator).expect("starts"), floor, "{what}");
        assert_eq!(state(dir.path()), Some(left), "{what}");
        assert!(an_earlier_build_refuses(dir.path()), "{what}");
        let record = store(dir.path()).vote_floor().expect("the record");
        assert_eq!(start(dir.path(), None).expect("starts"), floor, "{what}: again");
        assert_eq!((state(dir.path()), store(dir.path()).vote_floor().expect("the record")), (Some(left), record), "{what}: again");
    }
}

/// It is the first write of the start: cut off after it, or after any later
/// one, no earlier build takes the directory, and the same start decides the
/// same. Where it fails the start ends and has written nothing.
#[test]
fn the_first_write_of_a_start_keeps_earlier_builds_out() {
    for (what, before, operator, left, floor) in ROADS {
        let dir = new_dir();
        before(dir.path());
        if an_earlier_build_refuses(dir.path()) {
            continue;
        }
        for writes in 0.. {
            let dir = new_dir();
            before(dir.path());
            let there = files(dir.path());
            let held = store(dir.path());
            let plan = held.check_start_rules(operator, GENESIS).expect("not refused");
            assert_eq!(plan.floor, floor, "{what}");
            write_cut::after(Some(writes));
            let done = held.begin_start(&plan);
            write_cut::after(None);
            drop(held);
            if writes == 0 {
                assert!(done.is_err(), "{what}: the start ends");
                assert_eq!(files(dir.path()), there, "{what}: nothing was written");
            }
            assert_eq!(an_earlier_build_refuses(dir.path()), writes > 0, "{what}: cut after {writes}");
            assert_eq!(start(dir.path(), operator).expect("starts"), floor, "{what}: cut after {writes}");
            assert_eq!(state(dir.path()), Some(left), "{what}: cut after {writes}");
            if done.is_ok() {
                break;
            }
        }
    }
}

/// The file that a start wrote beside a log with records shows that there was
/// one: without it, or with an empty one in its place, the record is lost, with
/// no other trace, and over every stop of the start that notes it.
#[test]
fn an_ordinary_record_without_its_log_is_lost() {
    let losses: [fn(&Path); 3] = [
        |log| std::fs::remove_file(log).expect("gone"),
        |log| std::fs::write(log, b"").expect("cut"),
        |log| {
            std::fs::remove_file(log).expect("gone");
            drop(crate::persistence::FileVoteLog::open(log).expect("a new log"));
        },
    ];
    for (which, loss) in losses.into_iter().enumerate() {
        for writes in 0.. {
            let dir = new_dir();
            signed(dir.path(), 100);
            assert_eq!(start(dir.path(), None).expect("ordinary"), FloorStart::None);
            assert_eq!(state(dir.path()), Some(9));
            loss(&dir.path().join(LOG));
            for floor in [0, 1_000] {
                assert!(matches!(refused(dir.path(), floor), StoreError::FloorAfterLoss { .. }), "{which}, floor {floor}");
            }
            assert_eq!(store(dir.path()).vote_log().is_err(), which == 0, "{which}: no log is made in its place");
            let held = store(dir.path());
            let plan = held.check_start_rules(None, GENESIS).expect("not refused");
            assert_eq!(plan.floor, FloorStart::AbstainAfterLoss(0), "{which}");
            write_cut::after(Some(writes));
            let done = held.begin_start(&plan).is_ok();
            write_cut::after(None);
            drop(held);
            assert!(matches!(refused(dir.path(), 0), StoreError::FloorAfterLoss { .. }), "{which}: cut after {writes}");
            assert_eq!(start(dir.path(), None).expect("abstains"), FloorStart::AbstainAfterLoss(0), "{which}: cut after {writes}");
            assert_eq!(state(dir.path()), Some(2), "{which}: cut after {writes}");
            if done {
                break;
            }
        }
    }
}

/// A start that was cut off in an empty directory leaves it empty for the next
/// one, with its log or without, and a finished one never leaves it so.
#[test]
fn a_start_begun_in_an_empty_directory_is_no_record() {
    for (operator, floor) in [(Some(0), FloorStart::Floor(0)), (Some(9), FloorStart::AbstainUnder(9)), (None, FloorStart::Abstain)] {
        let mut begun = 0;
        for writes in 1.. {
            let dir = new_dir();
            let held = store(dir.path());
            let plan = held.check_start_rules(operator, GENESIS).expect("not refused");
            write_cut::after(Some(writes));
            let done = held.begin_start(&plan).is_ok();
            write_cut::after(None);
            drop(held);
            if done {
                assert_ne!(state(dir.path()), Some(11), "{operator:?}: finished");
                break;
            }
            if state(dir.path()) == Some(11) && !dir.path().join(MARK).exists() && !dir.path().join("vote-floor-request").exists() {
                begun += 1;
                for log in [true, false] {
                    if !log && dir.path().join(LOG).exists() {
                        std::fs::remove_file(dir.path().join(LOG)).expect("gone");
                    }
                    let plan = |operator| store(dir.path()).check_start_rules(operator, GENESIS).expect("not refused").floor;
                    assert_eq!(plan(Some(0)), FloorStart::Floor(0), "{operator:?}: cut after {writes}, log {log}");
                    assert_eq!(plan(None), FloorStart::Abstain, "{operator:?}: cut after {writes}, log {log}");
                }
            }
            assert_eq!(start(dir.path(), operator).expect("again"), floor, "{operator:?}: cut after {writes}");
        }
        assert!(begun > 0, "{operator:?}");
    }
}

/// Beside a log with records the state of an empty directory says nothing: the
/// record is read as without a floor file, the start says so in the file, and
/// from then on a missing log is a loss.
#[test]
fn a_log_with_records_is_never_read_as_an_empty_directory() {
    let begun = |write: fn(&Path)| {
        let dir = new_dir();
        write(dir.path());
        write_floor_state(&dir.path().join(FLOOR), 11, 0).expect("written");
        dir
    };
    let dir = begun(|dir| signed(dir, 100));
    assert!(matches!(store(dir.path()).check_start_rules(Some(0), GENESIS).expect("left out"), plan if plan.floor == FloorStart::None && plan.left_out == Some(0)));
    assert_eq!(start(dir.path(), None).expect("ordinary"), FloorStart::None);
    assert_eq!(state(dir.path()), Some(9));
    std::fs::remove_file(dir.path().join(LOG)).expect("gone");
    assert!(matches!(refused(dir.path(), 0), StoreError::FloorAfterLoss { .. }));

    let dir = begun(|dir| entered(dir, 12));
    assert!(matches!(refused(dir.path(), 0), StoreError::FloorTooLow { view: 12, .. }));
    assert_eq!(start(dir.path(), None).expect("abstains"), FloorStart::Abstain);
    assert_eq!(state(dir.path()), Some(10));
}

/// A member that has halted is kept from earlier builds as well.
#[test]
fn a_halted_start_keeps_earlier_builds_out() {
    let ordinary: fn(&Path) = |dir| signed(dir, 100);
    let earlier: fn(&Path) = |dir| {
        signed(dir, 100);
        as_an_earlier_build(dir, 50);
    };
    for (before, left) in [(ordinary, 9), (earlier, 8)] {
        let dir = new_dir();
        before(dir.path());
        std::fs::write(dir.path().join("safety-halt.json"), b"{").expect("a halt");
        let plan = store(dir.path()).check_plain_start(None, GENESIS).expect("runs halted");
        assert!(plan.is_halted());
        store(dir.path()).begin_start(&plan).expect("written");
        assert_eq!(state(dir.path()), Some(left));
        assert!(an_earlier_build_refuses(dir.path()));
    }
}

/// The states without a floor read as before: two as no file, one as "no floor".
/// None names a floor.
#[test]
fn the_states_without_a_floor_read_as_before() {
    let dir = new_dir();
    let path = dir.path().join(FLOOR);
    for (state, read) in [(9, VoteFloorRecord::Absent), (11, VoteFloorRecord::Absent), (0, VoteFloorRecord::NoFloor), (10, VoteFloorRecord::NoFloor)] {
        write_floor_state(&path, state, 0).expect("written");
        assert_eq!(read_vote_floor(&path).expect("read"), read, "{state}");
        write_floor_state(&path, state, 7).expect("written");
        assert!(matches!(read_vote_floor(&path), Err(StoreError::CorruptVoteFloor { .. })), "{state} with a floor");
    }
    write_floor_state(&path, 13, 0).expect("written");
    assert!(matches!(read_vote_floor(&path), Err(StoreError::CorruptVoteFloor { .. })));

    // Beside no log only a start begun in an empty directory shows no earlier life.
    for state in [9, 10] {
        write_floor_state(&path, state, 0).expect("written");
        assert!(matches!(store(dir.path()).vote_log(), Err(StoreError::PartialJournal { .. })), "{state}");
    }
    write_floor_state(&path, 11, 0).expect("written");
    drop(store(dir.path()).vote_log().expect("a new log"));
}

/// The vote log of a member is gone, or a log of 0 bytes was made in its place:
/// that counts as lost whatever the floor file says, now and at later starts.
#[test]
fn a_lost_log_counts_as_lost_beside_an_empty_one_too() {
    for cut in [false, true] {
        for (what, before, _, left, _) in ROADS {
            let dir = new_dir();
            before(dir.path());
            start(dir.path(), None).expect("starts");
            marker(dir.path());
            let gone = || {
                let log = dir.path().join(LOG);
                if cut { std::fs::write(&log, b"").expect("cut") } else { std::fs::remove_file(&log).expect("gone") }
            };
            for round in 0..2 {
                gone();
                // Beside a message of the key a floor in the command does nothing.
                if store(dir.path()).start_evidence().expect("read").own_key.is_none() {
                    assert!(matches!(refused(dir.path(), 1_000), StoreError::FloorAfterLoss { .. }), "{what} ({left}), cut {cut}, {round}");
                }
                let floor = start(dir.path(), None).expect("abstains");
                assert!(matches!(floor, FloorStart::AbstainAfterLoss(_)), "{what} ({left}), cut {cut}, {round}: {floor:?}");
                assert_eq!(state(dir.path()), Some(2), "{what}, cut {cut}, {round}");
            }
        }
    }
}
