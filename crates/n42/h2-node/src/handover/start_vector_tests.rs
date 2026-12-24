// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The shared vectors on a handover in the start command
//! (`testdata/v14-start-commands`). Their floors and views are moved to those of
//! [`Move`]'s file: 50 stands for [`TOP`], and the rest lies as far from it as in
//! the vectors. The other vectors of these files: `tests/v14_start_commands`.

use super::*;

const COMMANDS_1: &[u8] = include_bytes!("../../testdata/v14-start-commands/start-commands-1.json");
const COMMANDS_2: &[u8] = include_bytes!("../../testdata/v14-start-commands/start-commands-2.json");
const COMMANDS_3: &[u8] = include_bytes!("../../testdata/v14-start-commands/start-commands-3.json");

fn cases(file: &[u8], name: &str) -> Vec<Value> {
    let file: Value = serde_json::from_slice(file).expect("json");
    let vector = file["vectors"].as_array().expect("vectors").iter().find(|vector| vector["name"] == name).expect("the vector");
    vector["cases"].as_array().expect("cases").clone()
}

/// A floor or a view of the vectors, here.
fn at(value: &Value) -> u64 {
    value.as_u64().expect("a view") + TOP - 50
}

/// What went otherwise than the vectors say.
#[derive(Default)]
struct Notes(Vec<String>);

impl Notes {
    fn is(&mut self, what: &str, got: &Value, wanted: &Value) {
        if got != wanted {
            self.0.push(format!("{what}: {got}, the vector says {wanted}"));
        }
    }

    fn end(self) {
        assert!(self.0.is_empty(), "{} differences:\n{}", self.0.len(), self.0.join("\n"));
    }
}

/// A directory in which the start was cut off after `writes` writes.
fn cut_off(writes: usize) -> Move {
    let moved = Move::new();
    let (_, start) = moved.check(TOP).expect("starts");
    write_cut::after(Some(writes));
    moved.store().begin_start(&start.plan).expect_err("cut off");
    write_cut::after(None);
    moved
}

fn step(moved: &Move) -> HandoverStep {
    moved.store().handover_mark().expect("read").expect("a mark").step
}

/// A member whose end was cut off after the sign that the handover is finished.
fn ended_but_not_written() -> Run {
    let mut run = member_that("waits");
    let lock = run.moved.whole.lock.block_hash;
    run.engine().process_event(ConsensusEvent::BlockDurable(lock)).expect("noted");
    write_cut::after(Some(1));
    run.engine().settle_collected_floor().expect_err("cut off");
    write_cut::after(None);
    run.durable.push(lock);
    run.stop();
    run
}

/// `the_floor_of_a_handover_that_was_begun`.
#[test]
fn the_floor_of_a_handover_that_was_begun() {
    let mut notes = Notes::default();
    for case in cases(COMMANDS_3, "the_floor_of_a_handover_that_was_begun") {
        for writes in 2..6 {
            let mut moved = cut_off(writes);
            assert_eq!((at(&case["floor_of_the_handover"]), step(&moved)), (TOP, HandoverStep::Begun));
            if case["command_names_the_same_file"] == false {
                moved.file = another_file(&moved);
            }
            let floor = at(&case["floor_in_the_command"]);
            let before = records(&moved.new);
            let start = moved.check(floor);
            let what = format!("{case}, cut after {writes}");
            notes.is(&format!("{what}: starts"), &json!(start.is_ok()), &case["starts"]);
            match start {
                Ok((_, start)) => {
                    moved.store().begin_start(&start.plan).expect("written");
                    let mark = moved.store().handover_mark().expect("read").expect("a mark");
                    assert_eq!(moved.record(), VoteFloorRecord::Given { floor: mark.floor, barred: false }, "{what}");
                    notes.is(&format!("{what}: the floor"), &json!(mark.floor), &json!(at(&case["floor_on_disk_afterwards"])));
                }
                Err(_) => {
                    assert_eq!(records(&moved.new), before, "{what}: a refused start leaves the directory as it was");
                    let mark = moved.store().handover_mark().expect("read").expect("a mark");
                    notes.is(&format!("{what}: the floor"), &json!(mark.floor), &json!(at(&case["floor_on_disk_afterwards"])));
                }
            }
        }
    }
    notes.end();
}

/// `the_stages_of_a_handover`.
#[test]
fn the_stages_of_a_handover() {
    let mut notes = Notes::default();
    for case in cases(COMMANDS_3, "the_stages_of_a_handover") {
        let what = case.to_string();
        let mut run = match case["on_disk"].as_str().expect("a stage") {
            "begun" => Run::new(cut_off(5)),
            "begun, note written" => {
                let moved = Move::new();
                let (_, start) = moved.check(TOP).expect("starts");
                moved.store().begin_start(&start.plan).expect("written");
                Run::new(moved)
            }
            "finished, the end of the wait not written" => ended_but_not_written(),
            "finished, the end of the wait written" => {
                let mut run = member_that("signs");
                run.stop();
                run
            }
            other => panic!("the stage {other}"),
        };
        let away = run.moved.whole.sealed.root.path().join("away");
        if case["file_is_readable"] == false {
            std::fs::remove_file(&run.moved.file).expect("gone");
        }
        if case["sealed_directory_is_readable"] == false {
            std::fs::rename(&run.moved.sealed, &away).expect("away");
        }
        let handover = case["command"] == "the handover";
        let before = records(&run.moved.new);
        let mut warned = false;
        let starts = if handover {
            let plan = run.moved.plan(TOP);
            warned = matches!(plan, Ok(HandoverStartPlan::LeftOut { .. }));
            plan.is_ok()
        } else {
            run.moved.store().check_start_rules(None, EL).is_ok()
        };
        assert_eq!(records(&run.moved.new), before, "{what}: a check writes nothing");
        notes.is(&format!("{what}: starts"), &json!(starts), &case["starts"]);
        notes.is(&format!("{what}: left out"), &json!(warned), &case["command_left_out_with_a_warning"]);
        let ended = |run: &Run| matches!(run.moved.record(), VoteFloorRecord::Set(_));
        if starts {
            let had_ended = ended(&run);
            let written = |run: &mut Run| {
                run.stop();
                match (step(&run.moved), ended(run)) {
                    (HandoverStep::Begun, false) => "begun",
                    (HandoverStep::Noted, false) => "begun, note written",
                    (HandoverStep::Finished, false) => "finished, the end of the wait not written",
                    (HandoverStep::Finished, true) => "finished, the end of the wait written",
                    (HandoverStep::FinishedByCommit, true) => "finished, by a commit",
                    (step, ended) => panic!("{step:?}, ended {ended}"),
                }
            };
            run.start(if handover { With::File } else { With::Nothing });
            let by_the_start = !had_ended && !run.engine().vote_floor().is_abstaining();
            notes.is(&format!("{what}: the start ends the wait"), &json!(by_the_start), &case["the_start_ends_the_wait"]);
            let waited = run.engine().vote_floor().is_abstaining();
            if waited {
                run.commit(TOP + 1);
            }
            let by_a_commit = waited && !run.engine().vote_floor().is_abstaining();
            notes.is(&format!("{what}: a commit ends the wait"), &json!(by_a_commit), &case["a_commit_above_the_floor_ends_the_wait"]);
            notes.is(&format!("{what}: afterwards"), &json!(written(&mut run)), &case["on_disk_afterwards"]);
        }
    }
    notes.end();
}

/// `a_handover_left_in_the_command`. The record's lock covers that of the file.
#[test]
fn a_handover_left_in_the_command() {
    let mut notes = Notes::default();
    for case in cases(COMMANDS_1, "a_handover_left_in_the_command") {
        let what = case.to_string();
        let moved = Move::new();
        let view = at(&case["record_in_view"]);
        moved.log().record_vote(view, &qc(view - 10, B256::repeat_byte(5), Domain::Prepare)).expect("a vote");
        if case["floor_in_the_record"] != 0 {
            let floor = at(&case["floor_in_the_record"]);
            assert_eq!(moved.store().floor_start(Some(floor), EL).expect("taken"), FloorStart::Floor(floor));
        }
        let mut of = profile1();
        if case["same_key"] == false {
            of.index = (ME + 1) % 4;
        }
        if case["same_chain"] == false {
            of.identity.chain_id += 1;
            of.signing = n42_h2_consensus::protocol::quorum::ConsensusSigningProfile::H2V4(of.identity);
        }
        let before = records(&moved.new);
        let start = moved.store().check_handover_start(&of, &moved.file, &moved.sealed, at(&case["handover_floor"]), None, EL);
        println!("{what}: {:?}", start.as_ref().map(|plan| matches!(plan, HandoverStartPlan::LeftOut { .. })).map_err(ToString::to_string));
        assert_eq!(records(&moved.new), before, "{what}");
        notes.is(&format!("{what}: starts"), &json!(start.is_ok()), &case["starts"]);
        let left_out = matches!(start, Ok(HandoverStartPlan::LeftOut { .. }));
        notes.is(&format!("{what}: left out"), &json!(left_out), &case["left_out_with_a_warning"]);
    }
    notes.end();
}

/// `a_handover_start_that_was_interrupted`. The file goes into an empty directory
/// only, so that is the record that could take it.
#[test]
fn a_handover_start_that_was_interrupted() {
    let mut notes = Notes::default();
    for case in cases(COMMANDS_2, "a_handover_start_that_was_interrupted") {
        let what = case.to_string();
        let mut moved = match (case["taken_over"].as_str().expect("a part"), case["second_sign_is_there"] == true) {
            ("nothing", false) => cut_off(2),
            ("half", false) => {
                let moved = Move::new();
                let (handover, start) = moved.check(TOP).expect("starts");
                moved.store().begin_start(&start.plan).expect("written");
                store_blocks(&handover, &profile1(), &moved.new).expect("the blocks");
                let block = moved.new.join(HANDED_DIR).join(format!("{:x}.block", moved.whole.top.hash));
                std::fs::rename(&block, block.with_extension("tmp")).expect("not there yet");
                moved
            }
            ("all", second) => {
                let mut run = member_that(if second { "signs" } else { "waits" });
                run.stop();
                run.moved
            }
            other => panic!("taken over {other:?}"),
        };
        if case["command_names_the_same_file"] == false {
            moved.file = another_file(&moved);
        }
        let before = records(&moved.new);
        let plan = moved.plan(TOP);
        assert_eq!(records(&moved.new), before, "{what}");
        notes.is(&format!("{what}: starts"), &json!(plan.is_ok()), &case["starts"]);
        let left_out = matches!(plan, Ok(HandoverStartPlan::LeftOut { .. }));
        notes.is(&format!("{what}: left out"), &json!(left_out), &case["left_out_with_a_warning"]);
        let again = matches!(plan, Ok(HandoverStartPlan::Counts(_)));
        notes.is(&format!("{what}: taken over again"), &json!(again), &case["takes_over_again"]);
        if plan.is_ok() {
            let mut run = Run::new(moved);
            run.start(With::File);
            if again {
                // Nothing is signed before the second sign, and the start ends as one
                // that was never stopped.
                assert!(run.engine().vote_floor().is_abstaining(), "{what}");
                run.engine().on_timeout().expect("the timer");
                let signed = std::iter::from_fn(|| run.sent.as_mut().and_then(|sent| sent.try_recv().ok()))
                    .filter(|out| matches!(out, EngineOutput::BroadcastMessage(_) | EngineOutput::SendToValidator(..)))
                    .count();
                notes.is(&format!("{what}: signed"), &json!(signed), &case["signed_between_the_two_signs"]);
                assert_eq!(run.moved.lock_on_disk(), run.moved.whole.lock, "{what}");
                assert_eq!(HandedBlocks::load(&run.moved.new, &profile1()).len(), Handover::read(&run.moved.file).expect("read").file.blocks.len(), "{what}");
                let lock = run.moved.whole.lock.block_hash;
                run.is_durable(lock);
            }
            assert_eq!(run.engine().vote_floor(), &VoteFloor::At(TOP), "{what}");
        }
    }
    notes.end();
}

/// `a_lock_below_that_of_the_handover`.
#[test]
fn a_lock_below_that_of_the_handover() {
    let mut notes = Notes::default();
    for case in cases(COMMANDS_2, "a_lock_below_that_of_the_handover") {
        let what = case.to_string();
        let moved = Move::new();
        let handed = moved.whole.lock.view;
        let view = case["lock_of_the_record"].as_u64().expect("a view") + handed - case["lock_of_the_handover"].as_u64().expect("a view");
        let block = if case["same_block"] == true { moved.whole.lock.block_hash } else { B256::repeat_byte(4) };
        moved.log().record_vote(at(&case["record_in_view"]), &qc(view, block, Domain::Prepare)).expect("a vote");
        let before = records(&moved.new);
        let start = moved.plan(at(&case["handover_floor"]));
        assert_eq!(records(&moved.new), before, "{what}");
        notes.is(&format!("{what}: starts"), &json!(start.is_ok()), &case["starts"]);
        notes.is(&format!("{what}: left out"), &json!(matches!(start, Ok(HandoverStartPlan::LeftOut { .. }))), &case["left_out_with_a_warning"]);
        let why = start.map(drop).err().map(|err| err.to_string()).unwrap_or_default();
        notes.is(&format!("{what}: counts as lost"), &json!(why.contains("counts as LOST")), &case["record_counts_as_lost"]);
        if !why.is_empty() {
            assert!(why.contains(&format!("view {view}")) && why.contains(&format!("view {handed}")), "both locks: {why}");
        }
    }
    notes.end();
}
