// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What `look` says beside what a start does, over real store files.

use std::path::Path;
use std::sync::Arc;

use alloy_primitives::{Address, B256};
use n42_h2_consensus::committed_head_marker::Marker;
use n42_h2_consensus::protocol::quorum::ConsensusSigningProfile;
use n42_h2_consensus::{OwnKeyRecord, ValidatorInfo, ValidatorSet, VoteCollector, VoteLogWriter as _};
use n42_h2_primitives::consensus::{H2V4ChainIdentity, QuorumCertificate};

use super::*;
use crate::execution_halt::RefusedCommit;
use crate::handover::halt::TakenHalt;
use crate::member_start::{engine, EngineParts, MemberStart, StartAs};
use crate::persistence::{write_floor_state, write_handover_mark, HandoverMark};
use crate::start_rules::given_tests::{as_an_earlier_build, entered, signed, store, ROADS};
use crate::start_rules::tests::{checkpoint, files, key, marker, LOG};

const FLOOR: &str = "vote-floor.bin";
const ABSTAIN: &str = "vote-abstain.bin";
const GENESIS: ElHead = ElHead::GENESIS;

/// The member with key 1 on a profile 1 chain, as the stores of the start table
/// have it.
fn member() -> Member {
    let info = |seed: u8| ValidatorInfo { address: Address::with_last_byte(seed), bls_public_key: key(seed).public_key(), p2p_peer_id: None };
    let identity = H2V4ChainIdentity { chain_id: 1143, genesis_hash: B256::repeat_byte(0x48) };
    Member {
        identity,
        signing: ConsensusSigningProfile::H2V4(identity),
        validators: ValidatorSet::new(&[info(1), info(2), info(3), info(4)], 1),
        index: 0,
        tenure: 8,
        rotate_from: Some(0),
        epoch_length: 0,
        profile1: true,
        frame_blocks: false,
    }
}

fn qc(view: u64, commit: bool) -> QuorumCertificate {
    let (member, block) = (member(), B256::repeat_byte(view as u8));
    let message = if commit { member.signing.commit_message(view, block, B256::ZERO) } else { member.signing.vote_message(view, block) };
    let mut collector = VoteCollector::new(view, block, 4);
    for seed in 1..=3u8 {
        collector.add_vote(u32::from(seed) - 1, member.signing.sign(&key(seed), &message)).expect("a vote");
    }
    collector.build_qc_with_profile_message(&member.validators, &message, member.signing).expect("a QC")
}

fn new_dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("a dir")
}

/// A look, which changes no file and makes none.
fn seen(dir: &Path) -> Look {
    let names = || {
        let mut names: Vec<_> = std::fs::read_dir(dir).expect("read").map(|entry| entry.expect("an entry").file_name()).collect();
        names.sort();
        names
    };
    let before = (names(), files(dir));
    let seen = look_in(ConsensusStore::existing(dir).expect("free"), &member(), false).expect("a look");
    assert_eq!((names(), files(dir)), before, "nothing is written");
    seen
}

fn both_floor_files(dir: &Path, state: u8, floor: u64) {
    for file in [FLOOR, ABSTAIN] {
        write_floor_state(&dir.join(file), state, floor).expect("written");
    }
}

/// One start with this floor in its command.
fn begun(dir: &Path, operator: Option<u64>) {
    store(dir).floor_start(operator, GENESIS).expect("starts");
}

fn empty_log(dir: &Path) {
    drop(crate::persistence::FileVoteLog::open(dir.join(LOG)).expect("a new log"));
}

fn own_key(dir: &Path, name: &str, state: OwnKeyState, view: u64) {
    let record = OwnKeyRecord { state, view, counted: true, messages: Vec::new(), floor_lost: false };
    std::fs::write(dir.join(name), serde_json::to_vec(&record).expect("json")).expect("written");
}

fn refused_commit(dir: &Path) {
    let refused = RefusedCommit {
        holder: member().holder().expect("a member"),
        block: B256::repeat_byte(5),
        number: Some(10),
        reason: "state root mismatch".to_owned(),
        own_block: false,
        commit_qc: None,
        halted_at_ms: 1,
        executed_at_ms: None,
    };
    crate::execution_halt::persist(dir, &refused).expect("written");
}

/// The same once people have moved the halt file away.
fn moved_refused_commit(dir: &Path) {
    refused_commit(dir);
    std::fs::remove_file(crate::execution_halt::halt_path(dir)).expect("moved");
}

fn handed_halt(dir: &Path) {
    TakenHalt { file: B256::repeat_byte(1), block: B256::repeat_byte(5), height: 10, qc: None }.take(dir).expect("written");
}

/// What a real plain start does in `dir`: it signs, it abstains, or it is no
/// routine start (refused, halted, a lost record, a first start).
fn the_start(dir: &Path, looked: &Look) -> Restart {
    let member = member();
    let store = store(dir);
    let Ok(start) = MemberStart::check(&store, StartAs::Plain(None), GENESIS) else { return Restart::No };
    let Ok(begun) = start.begin(&store, &member.validators, member.signing, &member) else { return Restart::No };
    let plan = start.plan();
    let first = plan.evidence.log != LogState::Records && plan.evidence.record == VoteFloorRecord::Absent && plan.floor.abstains();
    if plan.is_halted() || matches!(plan.floor, FloorStart::AbstainAfterLoss(_)) || first {
        return Restart::No;
    }
    let (output, _sent) = tokio::sync::mpsc::channel(64);
    let parts = EngineParts { index: 0, key: key(1), set: member.validators, base_timeout_ms: 60_000, max_timeout_ms: 120_000, output };
    let mut engine = engine(parts, begun.loaded, Arc::new(begun.vote_log));
    start.set_floor(&mut engine).expect("in force");
    if let Some(signed) = looked.signed {
        assert!(engine.last_voted_view().max(engine.last_commit_voted_view()) <= signed, "{looked:?}");
    }
    assert!(engine.voting_halted().is_none());
    if engine.vote_floor().is_abstaining() {
        return Restart::Waits;
    }
    assert_eq!(engine.vote_floor().floor().unwrap_or(0), looked.floor, "{looked:?}");
    Restart::Yes
}

/// What lies beside a record: what it writes, and the file whose end the execution
/// layer or a bundle gives, for a halt that only waits.
type Beside = (&'static str, fn(&Path), Option<&'static str>);

const BESIDE: [Beside; 13] = [
    ("nothing", |_| {}, None),
    ("a safety halt", |dir| std::fs::write(dir.join("safety-halt.json"), b"{").expect("written"), None),
    ("a begun safety halt", |dir| std::fs::write(dir.join("safety-halt.json.tmp"), b"").expect("written"), None),
    ("fork evidence", |dir| std::fs::write(dir.join("fork-evidence.json"), b"{").expect("written"), None),
    ("an execution halt", refused_commit, None),
    ("an execution halt whose file was moved", moved_refused_commit, Some("refused-commit.json")),
    ("the halt of a handover file", handed_halt, Some("handover-halt.json")),
    ("a second signer", |dir| own_key(dir, "own-key-halt.json", OwnKeyState::SecondSigner, 150), None),
    ("two signatures", |dir| own_key(dir, "own-key.json", OwnKeyState::DoubleSigned, 150), None),
    ("a handover file given by n42-26", |dir| std::fs::write(dir.join("handed_over"), b"x").expect("written"), None),
    ("a handover file given", |dir| std::fs::write(dir.join("handed-over"), b"x").expect("written"), None),
    ("a floor request", |dir| std::fs::write(dir.join("vote-floor-request"), b"N42-VOTE-FLOOR-REQUEST 5000\n").expect("written"), None),
    ("a damaged floor file", |dir| std::fs::write(dir.join(FLOOR), b"x").expect("written"), None),
];

/// `look` says "yes" where the start signs, "waits" where it abstains and "no"
/// where it is refused, halted or no routine start: for every road of the start
/// table, before its start and after it, with every halt and mark beside it.
#[test]
fn look_and_the_start_agree_on_every_road() {
    let mut told = std::collections::BTreeSet::new();
    for (road, before, operator, _, _) in ROADS {
        for started in [false, true] {
            for (what, write, ends) in BESIDE {
                let dir = new_dir();
                before(dir.path());
                if started {
                    store(dir.path()).floor_start(operator, GENESIS).expect("starts");
                }
                write(dir.path());
                let looked = seen(dir.path());
                // The start asks the execution layer first, which agrees here.
                if let Some(file) = ends {
                    std::fs::remove_file(dir.path().join(file)).expect("ended");
                }
                let least = if ends.is_some() { Restart::Waits } else { Restart::Yes };
                let start = the_start(dir.path(), &looked).max(least);
                assert_eq!(looked.restart, start, "{road}, started {started}, {what}: {looked:?}");
                assert_eq!(looked.exit_code(), u8::from(start == Restart::No));
                told.insert((looked.restart, looked.reason));
            }
        }
    }
    // The table is not empty on any side.
    for reason in [
        (Restart::Yes, "ok"),
        (Restart::Waits, "collecting"),
        (Restart::Waits, "commit"),
        (Restart::Waits, "check-again"),
        (Restart::No, "halted"),
        (Restart::No, "lost"),
        (Restart::No, "no-record"),
        (Restart::No, "retired"),
        (Restart::No, "floor-unfinished"),
        (Restart::No, "record-damaged"),
    ] {
        assert!(told.contains(&reason), "{reason:?} is not in {told:?}");
    }
}

/// What a directory holds, and the second and the third line for it.
type State = (&'static str, fn(&Path), &'static str, &'static str);

const STATES: [State; 23] = [
    ("nothing", |_| {}, "no reason=no-record", "unknown floor=0 given=0 needs=0"),
    ("0 bytes", |dir| std::fs::write(dir.join(LOG), b"").expect("cut"), "no reason=no-record", "unknown floor=0 given=0 needs=0"),
    ("votes, no floor file", |dir| signed(dir, 100), "yes reason=ok", "100 floor=0 given=0 needs=0"),
    ("0", |dir| { entered(dir, 12); both_floor_files(dir, 0, 0) }, "waits reason=collecting", "unknown floor=0 given=0 needs=0"),
    ("1", |dir| { signed(dir, 100); as_an_earlier_build(dir, 50) }, "yes reason=ok", "100 floor=50 given=50 needs=0"),
    ("1, no signature", |dir| { entered(dir, 210); as_an_earlier_build(dir, 200) }, "no reason=lost", "unknown floor=0 given=200 needs=0"),
    ("2", |dir| { signed(dir, 100); both_floor_files(dir, 2, 40) }, "no reason=lost", "unknown floor=0 given=40 needs=0"),
    ("3", |dir| {
        store(dir).floor_start(None, GENESIS).expect("abstains");
        store(dir).vote_log().expect("log").record_collected_floor(20).expect("collected");
    }, "waits reason=collecting", "unknown floor=0 given=20 needs=0"),
    ("4", |dir| { entered(dir, 12); write_floor_state(&dir.join(FLOOR), 4, 20).expect("written") }, "no reason=lost", "unknown floor=0 given=20 needs=0"),
    ("5", |dir| begun(dir, Some(9)), "waits reason=commit", "9 floor=9 given=9 needs=9"),
    ("5, a later view", |dir| {
        store(dir).floor_start(Some(9), GENESIS).expect("given");
        entered(dir, 14);
    }, "waits reason=commit", "9 floor=9 given=9 needs=9"),
    ("6", |dir| {
        store(dir).floor_start(Some(9), GENESIS).expect("given");
        store(dir).vote_log().expect("log").record_floor_barred().expect("barred");
    }, "waits reason=collecting", "unknown floor=0 given=9 needs=0"),
    ("7", |dir| {
        store(dir).vote_log().expect("log").record_vote(30, &qc(30, false)).expect("a lock");
        write_floor_state(&dir.join(FLOOR), 7, 33).expect("written");
        write_handover_mark(dir, handed_over(HandoverStep::Noted, 33, 31)).expect("written");
    }, "waits reason=lock", "33 floor=33 given=33 needs=0"),
    ("8, a new key", |dir| begun(dir, Some(0)), "yes reason=ok", "0 floor=0 given=0 needs=0"),
    ("8", |dir| {
        signed(dir, 100);
        store(dir).floor_start(Some(200), GENESIS).expect("raised");
    }, "yes reason=ok", "200 floor=200 given=200 needs=0"),
    ("8, votes above", |dir| {
        signed(dir, 100);
        store(dir).floor_start(Some(200), GENESIS).expect("raised");
        signed(dir, 230);
    }, "yes reason=ok", "230 floor=200 given=200 needs=0"),
    ("9", |dir| { signed(dir, 100); write_floor_state(&dir.join(FLOOR), 9, 0).expect("written") }, "yes reason=ok", "100 floor=0 given=0 needs=0"),
    ("9, no log", |dir| write_floor_state(&dir.join(FLOOR), 9, 0).expect("written"), "no reason=lost", "unknown floor=0 given=0 needs=0"),
    ("10", |dir| begun(dir, None), "waits reason=collecting", "unknown floor=0 given=0 needs=0"),
    ("11", |dir| write_floor_state(&dir.join(FLOOR), 11, 0).expect("written"), "no reason=no-record", "unknown floor=0 given=0 needs=0"),
    ("an older log", |dir| {
        signed(dir, 100);
        let mut held = checkpoint(120);
        held.last_voted_view = 120;
        store(dir).save(&held).expect("saved");
    }, "no reason=older-record", "unknown floor=0 given=0 needs=0"),
    ("heard elsewhere", |dir| { signed(dir, 100); own_key(dir, "own-key.json", OwnKeyState::Waits, 140) }, "waits reason=commit", "140 floor=140 given=0 needs=140"),
    ("a floor request", |dir| {
        signed(dir, 100);
        std::fs::write(dir.join("vote-floor-request"), b"N42-VOTE-FLOOR-REQUEST 5000\n").expect("written");
    }, "no reason=floor-unfinished", "unknown floor=0 given=5000 needs=0"),
];

/// The mark of a start with a handover file that has come as far as `step`.
fn handed_over(step: HandoverStep, floor: u64, signed_up_to: u64) -> HandoverMark {
    let ended_under = (step == HandoverStep::Finished).then_some(floor);
    HandoverMark { file: B256::repeat_byte(1), token: B256::repeat_byte(2), floor, signed_up_to, step, ended_under }
}

#[test]
fn each_state_of_the_floor_file_has_its_lines() {
    for (state, write, restart, numbers) in STATES {
        let dir = new_dir();
        write(dir.path());
        let looked = seen(dir.path());
        let handover = if state == "7" { "noted" } else { "none" };
        let head = format!("look=1 client=rs chain=1143 key={}", &alloy_primitives::hex::encode(key(1).public_key().to_bytes())[..8]);
        assert_eq!(
            looked.lines(),
            [head, format!("restart={restart}"), format!("signed={numbers}"), format!("halt=none handover={handover}")],
            "{state}: {:?}",
            looked.notes
        );
    }
}

/// Where the record does not show what the key signed, no number is given out, and
/// the notes name the highest view that any file has.
#[test]
fn an_unknown_view_comes_with_the_least_one_that_is_known() {
    let dir = new_dir();
    signed(dir.path(), 100);
    own_key(dir.path(), "own-key.json", OwnKeyState::Waits, 9_000);
    std::fs::remove_file(dir.path().join(LOG)).expect("lost");
    both_floor_files(dir.path(), 8, 50);
    let looked = seen(dir.path());
    assert_eq!((looked.restart, looked.reason, looked.signed), (Restart::No, "lost", None));
    assert!(looked.notes.iter().any(|note| note.contains("at least view 9000")), "{:?}", looked.notes);

    // Also where the record cannot be judged at all.
    std::fs::write(dir.path().join(FLOOR), b"x").expect("damaged");
    let looked = seen(dir.path());
    assert_eq!((looked.restart, looked.reason, looked.signed), (Restart::No, "record-damaged", None));
    assert!(looked.notes.iter().any(|note| note.contains("at least view 9000")), "{:?}", looked.notes);
}

/// A view that was heard of the key and has been settled since still counts.
#[test]
fn a_view_heard_elsewhere_stays_in_the_highest_signed_one() {
    let dir = new_dir();
    signed(dir.path(), 100);
    own_key(dir.path(), "own-key.json", OwnKeyState::CameBack, 140);
    let looked = seen(dir.path());
    assert_eq!((looked.restart, looked.signed), (Restart::Yes, Some(140)));
}

/// A floor that an unfinished start asked for counts beside a halt too: the
/// highest signed view is not below the floor given.
#[test]
fn a_floor_asked_for_counts_in_a_halted_directory() {
    let dir = new_dir();
    signed(dir.path(), 100);
    refused_commit(dir.path());
    assert_eq!((seen(dir.path()).signed, seen(dir.path()).given), (Some(100), 0));
    std::fs::write(dir.path().join("vote-floor-request"), b"N42-VOTE-FLOOR-REQUEST 5000\n").expect("written");
    let looked = seen(dir.path());
    assert_eq!((looked.restart, looked.signed, looked.given), (Restart::No, Some(5000), 5000), "{:?}", looked.notes);
}

/// Each halt is seen by any of its files, the gravest one is named, and the notes
/// name all of them.
#[test]
fn every_halt_is_seen_and_the_gravest_is_named() {
    let write = |name: &'static str| move |dir: &Path| std::fs::write(dir.join(name), b"{").expect("written");
    let one = |write: &dyn Fn(&Path)| {
        let dir = new_dir();
        signed(dir.path(), 100);
        write(dir.path());
        let looked = seen(dir.path());
        (looked.halt, looked.restart, looked.reason)
    };
    for name in ["safety-halt.json", "safety-halt.json.tmp", "fork-evidence.json", "fork-evidence.json.tmp"] {
        assert_eq!(one(&write(name)), (Some(HaltKind::Fork), Restart::No, "halted"), "{name}");
    }
    for name in ["execution-halt.json", "execution-halt.json.tmp", "refused-commit.json", "refused-commit.json.tmp", "handover-halt.json"] {
        // None of them names a block here, so none can end by itself.
        assert_eq!(one(&write(name)), (Some(HaltKind::Execution), Restart::No, "halted"), "{name}");
    }
    assert_eq!(one(&refused_commit), (Some(HaltKind::Execution), Restart::No, "halted"));
    assert_eq!(one(&moved_refused_commit), (Some(HaltKind::Execution), Restart::Waits, "check-again"));
    assert_eq!(one(&handed_halt), (Some(HaltKind::Execution), Restart::Waits, "check-again"));
    assert_eq!(one(&write("own-key-halt.json")), (Some(HaltKind::SecondSigner), Restart::No, "halted"));
    // Moving the halt file ends the first of these two, not the second.
    assert_eq!(one(&|dir| own_key(dir, "own-key.json", OwnKeyState::Waits, 150)), (None, Restart::Waits, "commit"));
    assert_eq!(one(&|dir| own_key(dir, "own-key.json", OwnKeyState::DoubleSigned, 150)), (Some(HaltKind::DoubleSignature), Restart::No, "halted"));

    let dir = new_dir();
    signed(dir.path(), 100);
    moved_refused_commit(dir.path());
    let mut words = vec!["execution"];
    let mut named = |kind: HaltKind| {
        if words[0] != kind.word() {
            words.insert(0, kind.word());
        }
        let looked = seen(dir.path());
        assert_eq!(looked.halt, Some(kind));
        assert!(looked.notes.contains(&format!("halted: {}", words.join(", "))), "{:?}", looked.notes);
        assert_eq!(looked.restart, if kind == HaltKind::Execution { Restart::Waits } else { Restart::No });
    };
    named(HaltKind::Execution);
    write("safety-halt.json")(dir.path());
    named(HaltKind::Fork);
    own_key(dir.path(), "own-key-halt.json", OwnKeyState::SecondSigner, 150);
    named(HaltKind::SecondSigner);
    // The record says two signatures: the kind changes, it is no further halt.
    own_key(dir.path(), "own-key.json", OwnKeyState::DoubleSigned, 150);
    let looked = seen(dir.path());
    assert_eq!((looked.halt, looked.restart), (Some(HaltKind::DoubleSignature), Restart::No));
    assert!(looked.notes.contains(&"halted: double-signature, fork, execution".to_owned()), "{:?}", looked.notes);
}

/// A halt beside a record that cannot be judged is named all the same.
#[test]
fn a_halt_beside_a_damaged_record_is_named() {
    let dir = new_dir();
    own_key(dir.path(), "own-key-halt.json", OwnKeyState::DoubleSigned, 150);
    std::fs::write(dir.path().join(FLOOR), b"x").expect("damaged");
    let looked = seen(dir.path());
    assert_eq!((looked.halt, looked.restart, looked.reason), (Some(HaltKind::DoubleSignature), Restart::No, "halted"));
}

/// How far a handover has come, on both sides.
#[test]
fn the_steps_of_a_handover_are_told() {
    let steps = [
        (HandoverStep::Begun, HandoverSeen::Begun, "handover-begun"),
        (HandoverStep::Noted, HandoverSeen::Noted, "commit"),
        (HandoverStep::Finished, HandoverSeen::Finished, "commit"),
        (HandoverStep::FinishedByCommit, HandoverSeen::Finished, "commit"),
    ];
    for (step, handover, reason) in steps {
        let dir = new_dir();
        store(dir.path()).floor_start(Some(70), GENESIS).expect("given");
        write_handover_mark(dir.path(), handed_over(step, 80, 70)).expect("written");
        let looked = seen(dir.path());
        assert_eq!((looked.handover, looked.restart, looked.reason), (handover, Restart::Waits, reason), "{step:?}");
        // The floor of the command is there before the floor file has it.
        assert_eq!((looked.signed, looked.given), (Some(80), 80), "{step:?}");
        std::fs::write(dir.path().join("handed-over"), b"x").expect("written");
        let looked = seen(dir.path());
        assert_eq!((looked.handover, looked.restart, looked.reason), (HandoverSeen::Retired, Restart::No, "retired"), "{step:?}");
        assert_eq!(looked.signed, Some(80), "what it signed is still told");
    }
    let dir = new_dir();
    signed(dir.path(), 100);
    std::fs::write(dir.path().join("handover-start.bin"), b"x").expect("damaged");
    assert_eq!(seen(dir.path()).reason, "record-damaged");
}

/// An empty log beside a floor: the head of the execution layer decides, which a
/// look does not know, and the start takes both roads.
#[test]
fn what_the_execution_layer_decides_is_left_open() {
    let dir = new_dir();
    empty_log(dir.path());
    both_floor_files(dir.path(), 8, 9);
    let looked = seen(dir.path());
    assert_eq!((looked.restart, looked.reason, looked.signed, looked.floor), (Restart::Waits, "needs-layer", None, 9));
    let start = |view| store(dir.path()).check_plain_start(None, ElHead { number: 30, view: Some(view) }).expect("starts").floor;
    assert_eq!((start(8), start(9)), (FloorStart::Floor(9), FloorStart::AbstainAfterLoss(9)));
}

/// A commit that is not placed yet holds votes back, and is no abstention.
#[test]
fn an_unplaced_commit_is_told() {
    let commit = qc(40, true);
    let with_marker = |view: u64| {
        let dir = new_dir();
        signed(dir.path(), 100);
        let mut held = checkpoint(100);
        held.last_committed_qc = commit.clone();
        store(dir.path()).save(&held).expect("saved");
        let placed = qc(view, true);
        let marker = Marker { hash: placed.block_hash, height: Some(7), qc: crate::handover::format::encode_qc(&placed).expect("encode").to_vec() };
        committed_head_marker::write(&committed_head_marker::marker_path(dir.path()), &marker).expect("marker");
        dir
    };
    assert_eq!(seen(with_marker(39).path()).reason, "unplaced");
    let placed = with_marker(40);
    assert_eq!(seen(placed.path()).reason, "ok");
    std::fs::write(placed.path().join("first-commit.bin"), b"x").expect("written");
    let looked = seen(placed.path());
    assert_eq!((looked.restart, looked.reason), (Restart::Yes, "unplaced"));
}

/// A checkpoint whose last commit does not verify ends the start.
#[test]
fn a_commit_that_does_not_verify_is_damage() {
    let dir = new_dir();
    signed(dir.path(), 100);
    let mut held = checkpoint(100);
    held.last_committed_qc = qc(40, false);
    store(dir.path()).save(&held).expect("saved");
    let looked = seen(dir.path());
    assert_eq!((looked.restart, looked.reason), (Restart::No, "record-damaged"));
    assert_eq!(the_start(dir.path(), &looked), Restart::No);
}

/// A node without a key: only what ends an observer's start is a "no", and a halt
/// that is there is named.
#[test]
fn a_follower_has_no_key_and_no_abstention() {
    let look = |dir: &Path| look_in(ConsensusStore::existing(dir).expect("free"), &member(), true).expect("a look");
    let dir = new_dir();
    marker(dir.path());
    let looked = look(dir.path());
    assert_eq!((looked.restart, looked.reason, looked.halt), (Restart::Yes, "follower", None));
    assert_eq!(looked.lines()[0], "look=1 client=rs chain=1143 key=none");
    std::fs::write(dir.path().join("safety-halt.json"), b"{").expect("written");
    assert_eq!((look(dir.path()).reason, look(dir.path()).halt), ("follower", Some(HaltKind::Fork)));
    std::fs::write(dir.path().join("handed-over"), b"x").expect("written");
    assert_eq!((look(dir.path()).restart, look(dir.path()).reason), (Restart::No, "retired"));
}

/// Beside a running member there is no answer, and neither where a file or the
/// directory cannot be read.
#[test]
fn a_look_that_cannot_be_taken_is_an_error() {
    let dir = new_dir();
    signed(dir.path(), 100);
    look(dir.path(), &member(), false).expect("nobody has it");
    let running = store(dir.path());
    assert!(matches!(look(dir.path(), &member(), false), Err(LookError::Running(_))));
    drop(running);
    assert!(matches!(look(&dir.path().join("none"), &member(), false), Err(LookError::NotRead(_))));

    // SAFETY: geteuid only reads the caller's credentials and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    use std::os::unix::fs::PermissionsExt as _;
    for name in [LOG, "safety-halt.json", "own-key.json", "handover-start.bin"] {
        let path = dir.path().join(name);
        if !path.exists() {
            std::fs::write(&path, b"x").expect("written");
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).expect("mode");
        assert!(matches!(look(dir.path(), &member(), false), Err(LookError::NotRead(_))), "{name}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
        if name != LOG {
            std::fs::remove_file(&path).expect("removed");
        }
    }
}

/// The note on earlier builds: one start of this build ends it.
#[test]
fn a_directory_that_an_earlier_build_would_start_is_named_in_the_notes() {
    let dir = new_dir();
    signed(dir.path(), 100);
    let named = |looked: Look| looked.notes.iter().any(|note| note.contains("would still start here"));
    assert!(named(seen(dir.path())));
    store(dir.path()).floor_start(None, GENESIS).expect("starts");
    assert!(!named(seen(dir.path())));
}

/// The start of an only validator is refused where another one would wait. Its
/// record is lost then and not damaged, and nothing says that it would abstain.
#[test]
fn a_lost_record_of_the_only_validator_is_not_called_damaged() {
    let mut alone = member();
    alone.validators = ValidatorSet::new(&alone.validators.validator_infos()[..1], 0);
    let lost: fn(&Path) = |dir| {
        begun(dir, Some(9));
        std::fs::remove_file(dir.join(LOG)).expect("lost");
    };
    for (write, reason) in [(lost, "lost"), (|dir| entered(dir, 12), "no-record")] {
        let dir = tempfile::tempdir().expect("a dir");
        write(dir.path());
        let of = |member: &Member| look_in(ConsensusStore::existing(dir.path()).expect("free"), member, false).expect("a look");
        let looked = of(&alone);
        assert_eq!((looked.restart, looked.reason), (Restart::No, reason));
        let notes = looked.notes.join("\n");
        assert!(notes.contains("the only validator") && !notes.contains("would not be refused"), "{notes}");
        assert!(!of(&member()).notes.join("\n").contains("the only validator"));
    }
}
