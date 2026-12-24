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
}

/// How a member is started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum With {
    File,
    Nothing,
}

impl Run {
    fn new(moved: Move) -> Self {
        Self { moved, engine: None, sent: None, store: None, durable: Vec::new() }
    }

    /// Stops the member, if it runs: it leaves its directory.
    fn stop(&mut self) {
        (self.engine, self.store) = (None, None);
    }

    /// Stops the member, if it runs, and starts it as `h2_validator` does.
    fn start(&mut self, with: With) {
        self.stop();
        let (member, store) = (profile1(), self.moved.store());
        let handover = StartAs::Handover { member: &member, file: &self.moved.file, sealed: &self.moved.sealed, floor: TOP, replacement: None };
        let how = if with == With::File { handover } else { StartAs::Plain(None) };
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
        let decide = Decide { view, block_hash: block, commit_qc: qc(view, block, Domain::Commit), validator_changes_hash: B256::ZERO };
        self.engine().process_event(ConsensusEvent::Message(ConsensusMessage::Decide(decide))).expect("the commit");
        self.is_durable(block);
    }

    /// Enters `view` by a certificate and signs its Timeout there.
    fn times_out_in(&mut self, view: u64) {
        let entry = qc(view - 1, B256::repeat_byte(0x61), Domain::Prepare);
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
    assert!(cases.len() >= 33, "{} cases", cases.len());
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
                } else if event == "a_start_beside_a_record_without_signed_up_to" {
                    assert_eq!(step["then"], json!({"state": "refused"}));
                    run.stop();
                    refuses_without_the_view(&run.moved);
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
    assert_eq!((handed.signed_up_to, handed.floor), (S, TOP));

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
    let mut without = whole[..81].to_vec();
    without.extend_from_slice(&sum_of(&without));
    let mut earlier = without.clone();
    earlier[7] = b'2';
    let sum = sum_of(&earlier[..81]);
    earlier[81..].copy_from_slice(&sum);
    for bytes in [without, earlier, whole[..whole.len() - 1].to_vec(), Vec::new()] {
        std::fs::write(&path, &bytes).expect("write");
        assert!(moved.store().check_start_rules(None, EL).is_err(), "{} bytes", bytes.len());
        assert!(moved.store().check_start_rules(Some(TOP + 9), EL).is_err(), "{} bytes", bytes.len());
        moved.refused(TOP);
    }
    std::fs::write(&path, &whole).expect("write");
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
