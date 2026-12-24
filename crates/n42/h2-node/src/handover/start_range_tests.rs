// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The views between those that a handover file names and its floor, over the
//! whole life of the new directory: the shared vectors
//! (`testdata/v14-handover`), and what the disk holds of them.

use n42_h2_consensus::{EngineOutput, OwnKeyState};
use n42_h2_primitives::consensus::{CommitVote, Decide, NewView, TimeoutCertificate, Vote};

use super::*;
use crate::member_start::{engine, EngineParts, MemberStart, StartAs};
use crate::persistence::{checkpoint_from, crc32, write_cut, write_handover_mark, HandoverMark};

const VECTORS: &[u8] = include_bytes!("../../testdata/v14-handover/handed-floor-1.json");
/// The highest view that the file of [`Move`] names, and a floor above it.
const S: u64 = 565;
const TOP: u64 = 580;

/// The member of a [`Move`] while it runs, with what is durable at its
/// execution layer.
struct Run {
    moved: Move,
    engine: Option<ConsensusEngine>,
    sent: Option<tokio::sync::mpsc::Receiver<EngineOutput>>,
    store: Option<ConsensusStore>,
    durable: Vec<B256>,
    /// The highest floor of a command so far.
    floor: u64,
}

/// How a member is started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum With {
    File,
    Nothing,
    Floor,
}

impl Run {
    fn new(moved: Move) -> Self {
        Self { moved, engine: None, sent: None, store: None, durable: Vec::new(), floor: TOP }
    }

    /// Stops the member, if it runs: it leaves its directory.
    fn stop(&mut self) {
        (self.engine, self.store) = (None, None);
    }

    /// Stops the member, if it runs, and starts it as `h2_validator` does.
    fn start(&mut self, with: With) {
        self.stop();
        let (member, store) = (profile1(), self.moved.store());
        let floor = self.floor;
        let handover = StartAs::Handover { member: &member, file: &self.moved.file, sealed: &self.moved.sealed, floor, replacement: None };
        let how = match with {
            With::File => handover,
            With::Nothing => StartAs::Plain(None),
            With::Floor => StartAs::Plain(Some(floor)),
        };
        let start = MemberStart::check(&store, how, EL).expect("not refused");
        let begun = start.begin(&store, &member.validators, member.signing, &member).expect("written");
        let (output, sent) = tokio::sync::mpsc::channel(256);
        let (key, set) = (keys()[ME as usize].clone(), member.validators.clone());
        let parts = EngineParts { index: ME, key, set, base_timeout_ms: 1_000, max_timeout_ms: 4_000, output };
        let mut engine = engine(parts, begun.loaded, Arc::new(begun.vote_log));
        engine.enable_h2_v4_signing(member.identity);
        engine.set_vote_rules(n42_h2_consensus::VoteRules::PROFILE1);
        start.set_floor(&mut engine).expect("in force");
        start.take_lock(&mut engine, false).expect("the lock");
        (self.engine, self.sent, self.store) = (Some(engine), Some(sent), Some(store));
        for block in self.durable.clone() {
            self.is_durable(block);
        }
    }

    fn engine(&mut self) -> &mut ConsensusEngine {
        self.engine.as_mut().expect("it runs")
    }

    /// The block is durable, and the member looks whether its wait ends.
    fn is_durable(&mut self, block: B256) {
        self.engine().process_event(ConsensusEvent::BlockDurable(block)).expect("noted");
        // As the service does: written right before the wait ends, and after a commit.
        let by_a_commit = self.engine().last_committed_qc().block_hash == block;
        if by_a_commit || self.engine().collected_floor_secured().is_some() {
            let checkpoint = checkpoint_from(self.engine());
            self.store.as_ref().expect("it runs").save(&checkpoint).expect("saved");
        }
        self.engine().settle_collected_floor().expect("settled");
        if !self.durable.contains(&block) {
            self.durable.push(block);
        }
    }

    fn commit(&mut self, view: u64) {
        let block = B256::from(alloy_primitives::U256::from(view));
        let decide = Decide { view, block_hash: block, commit_qc: qc_of_others(view, block, Domain::Commit), validator_changes_hash: B256::ZERO };
        self.engine().process_event(ConsensusEvent::Message(ConsensusMessage::Decide(decide))).expect("the commit");
        self.is_durable(block);
    }

    /// Enters `view` by a certificate and signs its Timeout there.
    fn times_out_in(&mut self, view: u64) {
        let entry = qc_of_others(view - 1, B256::repeat_byte(0x61), Domain::Prepare);
        self.engine().adopt_verified_qc_and_enter(&entry, Some(QcDomain::Vote)).expect("entered");
        assert_eq!(self.engine().current_view(), view);
        self.engine().on_timeout().expect("the timer");
        assert_eq!(self.engine().last_voted_view(), view);
    }

    /// Enters `view`, which the member leads, by a TC of the others and signs its
    /// NewView.
    fn leads_into(&mut self, view: u64) {
        let signing = member().signing;
        for sender in (0..4).filter(|sender| *sender != ME) {
            let signature = signing.sign(&keys()[sender as usize], &signing.timeout_message(view - 1));
            let timeout = TimeoutMessage { view: view - 1, high_qc: QuorumCertificate::genesis(), sender, signature };
            // The one that comes after the view has ended is late.
            let _ = self.engine().process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout)));
        }
        assert_eq!(self.engine().current_view(), view);
        let sent = self.sent.as_mut().expect("it runs");
        let mut signed = false;
        while let Ok(output) = sent.try_recv() {
            signed |= matches!(output, EngineOutput::BroadcastMessage(ConsensusMessage::NewView(own)) if (own.view, own.leader) == (view, ME));
        }
        assert!(signed, "a NewView of view {view}");
    }

    fn hears(&mut self, kind: &str, view: u64) {
        let message = own(kind, view, B256::repeat_byte(0x44));
        self.engine().note_shown(&message, None);
    }

    /// What the vectors say of a member.
    fn is(&mut self) -> Value {
        let own_key = self.store.as_ref().expect("it runs").start_evidence().expect("read").own_key;
        let counted = own_key.as_ref().is_some_and(|heard| heard.counted);
        if self.halted() {
            assert_eq!(self.engine().vote_floor(), &VoteFloor::Abstaining);
            return json!({"state": "halted", "counted": counted});
        }
        let engine = self.engine();
        assert_eq!(engine.own_key_record(), own_key.as_ref(), "the disk has what the engine has");
        if !engine.vote_floor().is_abstaining() {
            return json!({"state": "signs", "counted": counted});
        }
        let lock = engine.waits_for_handed_lock();
        let above = if lock { None } else { engine.collected_floor() };
        json!({"state": "waits", "by_the_lock": lock, "commit_above": above, "counted": counted})
    }

    fn halted(&self) -> bool {
        self.moved.new.join("own-key-halt.json").exists()
    }
}

fn own(kind: &str, view: u64, block: B256) -> ConsensusMessage {
    let (key, signing) = (&keys()[ME as usize], member().signing);
    let vote = |message: Vec<u8>| Vote { view, block_hash: block, voter: ME, signature: signing.sign(key, &message) };
    match kind {
        "vote" => ConsensusMessage::Vote(vote(signing.vote_message(view, block).to_vec())),
        "commit_vote" => {
            let Vote { view, block_hash, voter, signature } = vote(signing.commit_message(view, block, B256::ZERO).to_vec());
            ConsensusMessage::CommitVote(CommitVote { view, block_hash, voter, signature })
        }
        "proposal" => {
            let signature = signing.sign(key, &signing.vote_message(view, block));
            let justify_qc = QuorumCertificate::genesis();
            let (prepare_qc, tx_root_hash, validator_changes) = (None, None, None);
            let proposal = Proposal { view, block_hash: block, justify_qc, proposer: ME, signature, prepare_qc, tx_root_hash, validator_changes };
            ConsensusMessage::Proposal(proposal)
        }
        "timeout" => {
            let signature = signing.sign(key, &signing.timeout_message(view));
            ConsensusMessage::Timeout(TimeoutMessage { view, high_qc: QuorumCertificate::genesis(), sender: ME, signature })
        }
        "new_view" => {
            let signature = signing.sign(key, &signing.new_view_message(view));
            // The engine is given messages whose certificates were checked.
            let QuorumCertificate { aggregate_signature, signers, .. } = QuorumCertificate::genesis();
            let timeout_cert = TimeoutCertificate { view: view - 1, aggregate_signature, signers, high_qc: QuorumCertificate::genesis() };
            ConsensusMessage::NewView(NewView { view, timeout_cert, leader: ME, signature })
        }
        kind => panic!("the kind {kind}"),
    }
}

/// A member in the state that the vectors call `state`.
fn member_that(state: &str) -> Run {
    let mut run = Run::new(Move::new());
    if state == "begun" {
        let (_, start) = run.moved.check(TOP).expect("starts");
        write_cut::after(Some(5));
        run.moved.store().begin_start(&start.plan).expect_err("cut off");
        write_cut::after(None);
        run.start(With::Nothing);
        return run;
    }
    run.start(With::File);
    if state == "signs" {
        let lock = run.moved.whole.lock.block_hash;
        run.is_durable(lock);
        assert_eq!(run.engine().vote_floor(), &VoteFloor::At(TOP));
    }
    run
}

/// Every case of the shared vectors, as it stands and with a restart after each
/// event: without the file, and with the same command again.
#[test]
fn the_shared_vectors_hold() {
    let vectors: Value = serde_json::from_slice(VECTORS).expect("json");
    assert_eq!(vectors["schema"], "n42-v14-handed-floor-1");
    let inputs = &vectors["inputs"];
    let whole = whole();
    assert_eq!((inputs["signed_up_to"].as_u64(), inputs["floor"].as_u64()), (Some(S), Some(TOP)));
    assert_eq!(inputs["lock_view"].as_u64(), Some(whole.lock.view));
    assert_eq!((inputs["members"].as_u64(), inputs["member_index"].as_u64()), (Some(4), Some(u64::from(ME))));
    let cases = vectors["cases"].as_array().expect("cases");
    assert!(cases.len() >= 43, "{} cases", cases.len());
    for case in cases {
        for restart in [None, Some(With::Nothing), Some(With::File)] {
            // The same command goes on with a start that has only begun: an event of its own.
            if restart == Some(With::File) && case["start"] == "begun" {
                continue;
            }
            let mut run = member_that(case["start"].as_str().expect("a state"));
            for step in case["steps"].as_array().expect("steps") {
                let event = &step["event"];
                if let Some(view) = event["commit_durable"].as_u64() {
                    run.commit(view);
                } else if let Some(message) = event.get("own_message") {
                    run.hears(message["kind"].as_str().expect("a kind"), message["view"].as_u64().expect("a view"));
                } else if let Some(view) = event["enters_and_signs_a_timeout_in"].as_u64() {
                    run.times_out_in(view);
                } else if let Some(view) = event["enters_by_a_tc_and_signs_a_new_view_in"].as_u64() {
                    run.leads_into(view);
                } else if event.get("lock_block_durable").is_some() {
                    let lock = run.moved.whole.lock.block_hash;
                    run.is_durable(lock);
                } else if let Some(floor) = event["starts_again_without_the_file_and_with_the_floor"].as_u64() {
                    run.floor = floor;
                    run.start(With::Floor);
                } else if step["then"] == json!({"state": "refused"}) {
                    run.stop();
                    match event.as_str().expect("a start") {
                        "a_start_beside_a_record_without_signed_up_to" => refuses_without_the_view(&run.moved),
                        "a_start_without_the_record_of_the_file" => refuses_without_the_mark(&run.moved),
                        "a_start_beside_a_record_without_the_floor_of_the_return" => refuses_without_the_end(&run.moved),
                        event => panic!("the event {event}"),
                    }
                    break;
                } else {
                    assert_eq!(event, "the_same_start_again");
                    run.start(With::File);
                }
                assert_eq!(run.is(), step["then"], "{}, {restart:?}: {event}", case["name"]);
                // The one command that a halted member refuses is the one with the file.
                let with = if run.halted() { restart.map(|_| With::Nothing) } else { restart };
                if let Some(with) = with {
                    run.start(with);
                    assert_eq!(run.is(), step["then"], "{}, {restart:?}: started again after {event}", case["name"]);
                }
            }
        }
    }
}

/// A Timeout that this member signs at or below its floor after the return shows
/// nothing when it comes back, after a restart either. One of a later view than
/// it has signed in does.
#[test]
fn an_own_timeout_below_the_floor_shows_nothing() {
    let mut run = member_that("signs");
    run.times_out_in(S + 2);
    for _ in 0..2 {
        run.hears("timeout", S + 2);
        assert_eq!(run.is(), json!({"state": "signs", "counted": false}));
        run.start(With::Nothing);
    }
    run.hears("timeout", S + 3);
    assert_eq!(run.is(), json!({"state": "waits", "by_the_lock": false, "commit_above": TOP, "counted": true}));
}

/// The message is on the disk before anything else. Wherever its writes are cut
/// off, the next start waits for the commit, or has not heard it and shows the
/// state before.
#[test]
fn a_stop_after_each_write_of_the_message_leaves_the_wait() {
    for (state, view) in [("waits", S + 1), ("waits", TOP), ("begun", S + 1), ("signs", TOP)] {
        for writes in 0..4 {
            let mut run = member_that(state);
            let before = run.is();
            write_cut::after(Some(writes));
            run.hears("vote", view);
            write_cut::after(None);
            assert!(run.engine().vote_floor().is_abstaining(), "{state}: {writes}");
            run.start(With::Nothing);
            let turned = json!({"state": "waits", "by_the_lock": false, "commit_above": TOP, "counted": true});
            assert_eq!(run.is(), if writes == 0 { before } else { turned }, "{state}: {writes}");
        }
    }
}

/// The first write that says anything of the file holds the highest view that it
/// names; before it there is only the mark that every start leaves. It is there after the end too, and no start changes it.
#[test]
fn the_views_of_the_file_are_there_from_the_first_write_on() {
    let moved = Move::new();
    let (_, start) = moved.check(TOP).expect("starts");
    for writes in [1, 1] {
        assert_eq!(moved.store().handover_mark().expect("read"), None);
        write_cut::after(Some(writes));
        moved.store().begin_start(&start.plan).expect_err("cut off");
        write_cut::after(None);
    }
    assert_eq!(moved.record(), VoteFloorRecord::Absent);
    let mark = |moved: &Move| moved.store().handover_mark().expect("read").expect("a mark");
    assert_eq!((mark(&moved).signed_up_to, mark(&moved).floor, mark(&moved).step), (S, TOP, HandoverStep::Begun));

    let mut run = member_that("signs");
    run.start(With::Nothing);
    run.stop();
    assert_eq!((mark(&run.moved).signed_up_to, mark(&run.moved).step), (S, HandoverStep::Finished));
    let handed = run.moved.plain(None).evidence.handed.expect("the views");
    assert_eq!((handed.signed_up_to, handed.up_to), (S, Some(TOP)));

    let other = HandoverMark { signed_up_to: S - 1, ..mark(&moved) };
    write_handover_mark(&moved.new, other).expect("written");
    let (_, start) = moved.check(TOP).expect("starts");
    moved.store().begin_start(&start.plan).expect_err("another view for the same file");
    assert_eq!(mark(&moved), other);
}

fn sum_of(bytes: &[u8]) -> [u8; 4] {
    crc32(bytes).to_le_bytes()
}

/// No start beside a mark of the file that names no highest view.
fn refuses_without_the_view(moved: &Move) {
    let path = moved.new.join("handover-start.bin");
    let whole = std::fs::read(&path).expect("a mark");
    // The same without the view, with a sum that is right.
    let mut without = whole[..whole.len() - 12].to_vec();
    without.extend_from_slice(&sum_of(&without));
    let mut earlier = without.clone();
    let at = earlier.len() - 4;
    earlier[7] = b'3';
    let sum = sum_of(&earlier[..at]);
    earlier[at..].copy_from_slice(&sum);
    for bytes in [without, earlier, whole[..whole.len() - 1].to_vec(), Vec::new()] {
        std::fs::write(&path, &bytes).expect("write");
        not_started(moved);
    }
    std::fs::write(&path, &whole).expect("write");
}

/// No start of the directory as it is, with the file or without it.
fn not_started(moved: &Move) {
    for floor in [None, Some(TOP + 9)] {
        assert!(moved.store().check_start_rules(floor, EL).is_err(), "{floor:?}");
    }
    moved.refused(TOP);
}

/// No start where the mark of the file is gone: not while the floor file or the
/// file's blocks show that there was one.
fn refuses_without_the_mark(moved: &Move) {
    let (path, aside) = (moved.new.join("handover-start.bin"), moved.new.join("aside"));
    std::fs::rename(&path, &aside).expect("aside");
    not_started(moved);
    let (blocks, kept) = (moved.new.join(HANDED_DIR), moved.new.join("kept"));
    std::fs::rename(&blocks, &kept).expect("aside");
    if matches!(moved.record(), VoteFloorRecord::Handed(_)) {
        not_started(moved);
    }
    std::fs::rename(&kept, &blocks).expect("back");
    std::fs::rename(&aside, &path).expect("back");
}

/// No start beside a mark that says the wait has ended and not under which floor,
/// or the other way round.
fn refuses_without_the_end(moved: &Move) {
    let mark = moved.store().handover_mark().expect("read").expect("a mark");
    assert_eq!(mark.step, HandoverStep::Finished);
    for (step, ended_under) in [(HandoverStep::Finished, None), (HandoverStep::Noted, Some(TOP)), (HandoverStep::FinishedByCommit, Some(TOP))] {
        write_handover_mark(&moved.new, HandoverMark { step, ended_under, ..mark }).expect("written");
        not_started(moved);
    }
    write_handover_mark(&moved.new, mark).expect("written");
}

/// The floor that the wait for the lock ended under, on the disk.
fn ended_under(run: &Run) -> Option<u64> {
    let store = run.store.as_ref().expect("it runs");
    store.handover_mark().expect("read").expect("a mark").ended_under
}

/// The views that others have shown raise the floor that the wait ends under, and
/// that floor is the upper end: with the end on the disk, and as it is after a
/// higher floor and after a second wait.
#[test]
fn the_floor_of_the_first_end_is_kept() {
    let mut run = member_that("waits");
    assert_eq!(ended_under(&run), None);
    run.engine().note_shown_view(TOP + 5);
    let lock = run.moved.whole.lock.block_hash;
    run.is_durable(lock);
    assert_eq!((run.engine().vote_floor().clone(), ended_under(&run)), (VoteFloor::At(TOP + 5), Some(TOP + 5)));
    run.floor = TOP + 9;
    run.start(With::Floor);
    assert_eq!((run.engine().vote_floor().clone(), ended_under(&run)), (VoteFloor::At(TOP + 9), Some(TOP + 5)));
    run.hears("vote", TOP + 6);
    assert_eq!(run.is(), json!({"state": "signs", "counted": false}));
    run.hears("vote", TOP + 5);
    assert_eq!(run.is(), json!({"state": "waits", "by_the_lock": false, "commit_above": TOP + 9, "counted": true}));
    run.commit(TOP + 10);
    run.start(With::Nothing);
    assert_eq!((run.is(), ended_under(&run)), (json!({"state": "signs", "counted": true}), Some(TOP + 5)));
}

/// Wherever the end by the lock is cut off, the next one is made with the floor of
/// then, and what is on the disk is the floor that the member signs above.
#[test]
fn an_end_that_was_cut_off_is_made_again_with_the_floor_of_then() {
    for again in [None, Some(With::Nothing), Some(With::File)] {
        let mut cut = 0;
        for writes in 0.. {
            let mut run = member_that("waits");
            let lock = run.moved.whole.lock.block_hash;
            run.engine().process_event(ConsensusEvent::BlockDurable(lock)).expect("noted");
            write_cut::after(Some(writes));
            let ended = run.engine().settle_collected_floor();
            write_cut::after(None);
            if ended.is_ok() {
                break;
            }
            cut += 1;
            assert_eq!(run.engine().vote_floor(), &VoteFloor::Handed(TOP), "{writes}");
            if let Some(again) = again {
                // Both floor files are not there yet: the member waits or collects.
                run.stop();
                if again == With::File && run.moved.record() == VoteFloorRecord::NoFloor {
                    assert!(run.moved.refused(TOP).contains("was finished here"), "{writes}");
                    continue;
                }
                run.start(again);
                if !run.engine().waits_for_handed_lock() {
                    assert!(run.engine().vote_floor().is_abstaining(), "{again:?}: {writes}");
                    continue;
                }
            }
            run.engine().note_shown_view(TOP + 5);
            run.is_durable(lock);
            assert_eq!((run.engine().vote_floor().clone(), ended_under(&run)), (VoteFloor::At(TOP + 5), Some(TOP + 5)), "{again:?}: {writes}");
            run.hears("vote", TOP + 5);
            assert_eq!(run.engine().own_key_record().map(|heard| heard.view), Some(TOP + 5), "{again:?}: {writes}");
        }
        assert!(cut >= 3, "{cut} writes");
    }
}

/// A start that was stopped before it took the lock, ended by a commit: its lock is
/// above the floor, and no message from below that is a new one.
#[test]
fn an_end_by_a_commit_leaves_no_such_views() {
    let moved = Move::new();
    let (_, start) = moved.check(TOP).expect("starts");
    moved.store().begin_start(&start.plan).expect("written");
    let mut run = Run::new(moved);
    run.start(With::Nothing);
    assert_eq!(run.is(), json!({"state": "waits", "by_the_lock": false, "commit_above": TOP, "counted": false}));
    run.commit(TOP + 1);
    for _ in 0..2 {
        run.hears("vote", TOP);
        assert_eq!((run.is(), ended_under(&run)), (json!({"state": "signs", "counted": false}), None));
        // The record says so itself, not only the engine.
        run.stop();
        assert_eq!(run.moved.plain(None).evidence.handed, None);
        run.start(With::Nothing);
    }
}

/// The end by a commit is on the disk in two parts. After a stop between them the
/// member waits still, and what it hears from between the views counts.
#[test]
fn an_end_by_a_commit_that_was_cut_off_still_has_the_views() {
    let moved = Move::new();
    let (_, start) = moved.check(TOP).expect("starts");
    moved.store().begin_start(&start.plan).expect("written");
    let mut run = Run::new(moved);
    run.start(With::Nothing);
    let (view, block) = (TOP + 1, B256::repeat_byte(0x71));
    let decide = Decide { view, block_hash: block, commit_qc: qc_of_others(view, block, Domain::Commit), validator_changes_hash: B256::ZERO };
    run.engine().process_event(ConsensusEvent::Message(ConsensusMessage::Decide(decide))).expect("the commit");
    run.engine().process_event(ConsensusEvent::BlockDurable(block)).expect("noted");
    write_cut::after(Some(1));
    run.engine().settle_collected_floor().expect_err("cut off");
    write_cut::after(None);
    run.stop();
    let mark = run.moved.store().handover_mark().expect("read").expect("a mark");
    assert_eq!((mark.step, run.moved.record()), (HandoverStep::FinishedByCommit, VoteFloorRecord::Given { floor: TOP, barred: false }));
    run.start(With::Nothing);
    run.hears("vote", S + 1);
    let turned = run.is();
    assert_eq!((&turned["state"], &turned["counted"]), (&json!("waits"), &json!(true)));
}

/// The end by the lock is on the disk in parts as well: until the floor is, the
/// record names no upper end.
#[test]
fn an_end_by_the_lock_that_was_cut_off_has_no_upper_end() {
    let mut run = member_that("waits");
    let lock = run.moved.whole.lock.block_hash;
    run.engine().process_event(ConsensusEvent::BlockDurable(lock)).expect("noted");
    write_cut::after(Some(1));
    run.engine().settle_collected_floor().expect_err("cut off");
    write_cut::after(None);
    run.stop();
    assert_eq!(run.moved.record(), VoteFloorRecord::Handed(TOP));
    assert_eq!(run.moved.store().handover_mark().expect("read").expect("a mark").ended_under, Some(TOP));
    let handed = run.moved.plain(None).evidence.handed.expect("the views");
    assert_eq!((handed.signed_up_to, handed.up_to), (S, None));
}

/// A vote of this key from above the floor that could not be written down: the
/// block of the lock ends no wait all the same.
#[test]
fn a_vote_that_is_not_written_down_keeps_the_lock_from_ending_the_wait() {
    let mut run = member_that("waits");
    write_cut::after(Some(0));
    run.hears("vote", TOP + 3);
    write_cut::after(None);
    assert!(!run.engine().waits_for_handed_lock());
    let lock = run.moved.whole.lock.block_hash;
    run.engine().process_event(ConsensusEvent::BlockDurable(lock)).expect("noted");
    let _ = run.engine().settle_collected_floor();
    assert!(run.engine().vote_floor().is_abstaining());
}

/// A start that is made again after a stop at any write of the first one is refused
/// for no mark, and neither is one under a floor that an operator gave alone.
#[test]
fn no_stop_of_a_start_leaves_a_directory_without_its_mark() {
    for writes in 0..40 {
        let moved = Move::new();
        let (_, start) = moved.check(TOP).expect("starts");
        write_cut::after(Some(writes));
        let begun = moved.store().begin_start(&start.plan);
        write_cut::after(None);
        moved.plain(None);
        moved.check(TOP).expect("the same start");
        if begun.is_ok() {
            break;
        }
        assert!(writes < 39);
    }
    let moved = Move::new();
    let given = moved.plain(Some(TOP));
    moved.store().begin_start(&given).expect("written");
    assert_eq!(moved.plain(None).floor, FloorStart::AbstainUnder(TOP));
}

/// A directory that names its handover file without those views is not started,
/// with the file or without it, waiting or signing.
#[test]
fn a_mark_without_the_views_of_the_file_refuses_the_start() {
    for state in ["begun", "waits", "signs"] {
        let mut run = member_that(state);
        run.stop();
        refuses_without_the_view(&run.moved);
        run.start(With::Nothing);
    }
}

/// A given floor that a lost message has barred, and a member that starts halted
/// on a refused commit: the message counts above the views of the file as well.
#[test]
fn a_barred_and_a_halted_member_hear_it_too() {
    let mut run = member_that("waits");
    assert!(run.engine().drop_collected_floor());
    run.start(With::Nothing);
    run.hears("vote", S);
    assert_eq!(run.engine().own_key_record(), None);
    run.hears("vote", S + 1);
    assert_eq!(run.engine().own_key_record().map(|heard| (heard.state, heard.view)), Some((OwnKeyState::Waits, S + 1)));

    for (state, view) in [("waits", S + 1), ("signs", TOP)] {
        let mut run = member_that(state);
        run.stop();
        std::fs::write(run.moved.new.join("execution-halt.json"), b"{}").expect("a halt");
        run.start(With::Nothing);
        run.hears("vote", S);
        assert_eq!(run.engine().own_key_record(), None, "{state}");
        run.hears("vote", S + 1);
        assert_eq!(run.engine().own_key_record().map(|heard| (heard.state, heard.view)), Some((OwnKeyState::Waits, view)), "{state}");
        run.stop();
        std::fs::remove_file(run.moved.new.join("execution-halt.json")).expect("over");
        assert_eq!(run.moved.plain(None).floor, FloorStart::AbstainUnder(TOP), "{state}");
    }
}

/// The file of a member that was itself started with one: the highest view that
/// it names is not below the floor of that start, and so never below the first.
#[test]
fn a_second_handover_names_no_lower_view() {
    let whole = whole();
    let mark = HandoverMark {
        file: B256::repeat_byte(1),
        token: B256::repeat_byte(2),
        floor: 562,
        signed_up_to: 555,
        step: HandoverStep::Noted,
        ended_under: None,
    };
    write_handover_mark(&whole.sealed.dir, mark).expect("written");
    whole.sealed.store().vote_log().expect("log").record_vote_floor(562).expect("in force");
    let file = whole.sealed.export().expect("export").file;
    assert_eq!((file.signed_parts.floor, file.signed_up_to), (Some(562), 565));
    assert!(file.signed_up_to >= mark.floor);

    // One that has signed nothing since is not given out.
    let mut run = member_that("signs");
    run.stop();
    let err = export(&run.moved.new, &run.moved.whole.sealed.root.path().join("again"), &profile1(), &run.moved.whole.sealed.logs(), 1);
    assert!(err.is_err(), "{err:?}");
}

#[path = "start_vector_tests.rs"]
mod start_vector_tests;
