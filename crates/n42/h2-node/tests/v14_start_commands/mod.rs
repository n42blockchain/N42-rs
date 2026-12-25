// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The shared vectors on start commands and on messages of the own key
//! (`testdata/v14-start-commands`), on the real engine over the real store
//! files. The cases of a handover are in `src/handover/start_vector_tests.rs`.
//!
//! Every case is run to its end, and a test fails with all differences together.

use n42_h2_consensus::protocol::quorum::ConsensusSigningProfile;
use n42_h2_consensus::{OwnKeyState, VoteFloor};
use n42_h2_node::first_start::{FirstStart, FirstStartHead};
use n42_h2_node::member_start::{engine, EngineParts, MemberStart, MemberStartError, StartAs};
use n42_h2_primitives::consensus::{CommitVote, NewView, Vote};
use serde_json::json;

use super::*;

const COMMANDS_1: &[u8] = include_bytes!("../../testdata/v14-start-commands/start-commands-1.json");
const COMMANDS_1_SHA: &str = "bc3b56eca1814ed74776dc93b8015b85711002f8023bc5a06e40d4167c7e64bb";
const COMMANDS_2: &[u8] = include_bytes!("../../testdata/v14-start-commands/start-commands-2.json");
const COMMANDS_2_SHA: &str = "dc7db0e9a49c4b2cef36cbd0d5c2f56d032ed397afff6186866b4ed5b06ba579";
const COMMANDS_3: &[u8] = include_bytes!("../../testdata/v14-start-commands/start-commands-3.json");
const COMMANDS_3_SHA: &str = "bd6be9c5f3f6fd610847f1758395a24a6eb4f4994fa100a4a8720d36e5e53537";
const OWN_1: &[u8] = include_bytes!("../../testdata/v14-start-commands/own-messages-1.json");
const OWN_1_SHA: &str = "616cbeb42b3be464116eeb33c61d33f5c3d05e24361b138c01b3743b01d17f37";
const OWN_2: &[u8] = include_bytes!("../../testdata/v14-start-commands/own-messages-2.json");
const OWN_2_SHA: &str = "e72261b7b3aafc4fece767e0f44ceb25371e3e526c30207e99e6cca1f0e4128b";
const OWN_BIT: &[u8] = include_bytes!("../../testdata/v14-start-commands/own-bit-1.json");
const OWN_BIT_SHA: &str = "d6582a7633c28b65a9cc24446a4c22d6fbbae274332c628adb8163678c757086";

const L: B256 = B256::repeat_byte(0x1C);
const D: B256 = B256::repeat_byte(0x1D);
const E: B256 = B256::repeat_byte(0x1E);
const F: B256 = B256::repeat_byte(0x1F);
/// The member of the vectors.
const ME: u32 = 1;

fn vector(file: &[u8], sha: &str, name: &str) -> Value {
    let file = parse(file, sha);
    file["vectors"].as_array().expect("vectors").iter().find(|vector| vector["name"] == name).expect("the vector").clone()
}

fn cases(vector: &Value) -> Vec<Value> {
    vector["cases"].as_array().expect("cases").clone()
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

/// The members and their keys.
struct Chain {
    scratch: TempDir,
    keys: Vec<BlsSecretKey>,
    set: ValidatorSet,
    /// A member that is in no certificate either, where there are enough.
    without: std::cell::Cell<u32>,
}

impl Chain {
    fn new(name: &str, members: usize) -> Self {
        let keys: Vec<BlsSecretKey> = (0..members as u8).map(|i| BlsSecretKey::key_gen(&[0xC0 + i; 32]).expect("key")).collect();
        let info = |(i, key): (usize, &BlsSecretKey)| ValidatorInfo {
            address: alloy_primitives::Address::with_last_byte(i as u8),
            bls_public_key: key.public_key(),
            p2p_peer_id: None,
        };
        let infos: Vec<ValidatorInfo> = keys.iter().enumerate().map(info).collect();
        Self { scratch: TempDir::new(name), set: ValidatorSet::new(&infos, (members as u32 - 1) / 3), keys, without: std::cell::Cell::new(ME) }
    }

    /// 2f+1 members, the member of the vectors only where it takes all.
    fn signers(&self) -> Vec<u32> {
        let all = self.keys.len() as u32;
        (0..all).filter(|i| (*i != ME && *i != self.without.get()) || all == 1).take((2 * ((all - 1) / 3) + 1) as usize).collect()
    }

    fn qc(&self, view: u64, block: B256, message: &[u8]) -> QuorumCertificate {
        let mut votes = VoteCollector::new(view, block, self.keys.len() as u32);
        for i in self.signers() {
            votes.add_vote(i, PROFILE.sign(&self.keys[i as usize], message)).expect("a vote");
        }
        votes.build_qc_with_profile_message(&self.set, message, PROFILE).expect("a QC")
    }

    fn prepare_qc(&self, view: u64, block: B256) -> QuorumCertificate {
        self.qc(view, block, &PROFILE.vote_message(view, block))
    }

    fn decide(&self, view: u64, block: B256) -> ConsensusMessage {
        let commit_qc = self.qc(view, block, &PROFILE.commit_message(view, block, B256::ZERO));
        ConsensusMessage::Decide(Decide { view, block_hash: block, commit_qc, validator_changes_hash: B256::ZERO })
    }

    fn tc(&self, view: u64) -> TimeoutCertificate {
        let mut timeouts = TimeoutCollector::new(view, self.keys.len() as u32);
        for i in self.signers() {
            timeouts.add_timeout(i, PROFILE.sign(&self.keys[i as usize], &PROFILE.timeout_message(view)), self.prepare_qc(8, P)).expect("a timeout");
        }
        timeouts.build_tc_with_profile(&self.set, PROFILE).expect("a TC")
    }

    fn timeout(&self, view: u64, sender: u32) -> ConsensusMessage {
        let signature = PROFILE.sign(&self.keys[sender as usize], &PROFILE.timeout_message(view));
        ConsensusMessage::Timeout(TimeoutMessage { view, high_qc: self.prepare_qc(8, P), sender, signature })
    }

    fn proposal(&self, view: u64, block: B256, justify: QuorumCertificate) -> ConsensusMessage {
        let proposer = (view / TENURE) as u32 % self.keys.len() as u32;
        ConsensusMessage::Proposal(Proposal {
            view,
            block_hash: block,
            justify_qc: justify,
            proposer,
            signature: PROFILE.sign(&self.keys[proposer as usize], &PROFILE.proposal_message(view, block, &None)),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        })
    }

    /// A message of the member's key, `kind` as the vectors have it.
    fn own(&self, kind: &str, view: u64, block: B256) -> ConsensusMessage {
        let key = &self.keys[ME as usize];
        let sign = |message: &[u8]| PROFILE.sign(key, message);
        match kind.to_ascii_lowercase().as_str() {
            "vote" => ConsensusMessage::Vote(Vote { view, block_hash: block, voter: ME, signature: sign(&PROFILE.vote_message(view, block)) }),
            "commit_vote" => {
                let signature = sign(&PROFILE.commit_message(view, block, B256::ZERO));
                ConsensusMessage::CommitVote(CommitVote { view, block_hash: block, voter: ME, signature })
            }
            "proposal" => ConsensusMessage::Proposal(Proposal {
                view,
                block_hash: block,
                justify_qc: QuorumCertificate::genesis(),
                proposer: ME,
                signature: sign(&PROFILE.proposal_message(view, block, &None)),
                prepare_qc: None,
                tx_root_hash: None,
                validator_changes: None,
            }),
            "timeout" => self.timeout(view, ME),
            "new_view" => {
                let signature = sign(&PROFILE.new_view_message(view));
                ConsensusMessage::NewView(NewView { view, timeout_cert: self.tc(view - 1), leader: ME, signature })
            }
            other => panic!("the kind {other}"),
        }
    }
}

const PROFILE: ConsensusSigningProfile = ConsensusSigningProfile::H2V4(IDENTITY);

/// A command.
#[derive(Clone, Copy, Debug)]
struct Command {
    first: bool,
    floor: Option<u64>,
}

const fn plain(floor: Option<u64>) -> Command {
    Command { first: false, floor }
}

/// One member over all its starts.
struct Life<'a> {
    chain: &'a Chain,
    dir: PathBuf,
    me: u32,
    node: Option<Node>,
    durable: Vec<B256>,
    warnings: Vec<String>,
    floor: FloorStart,
}

impl<'a> Life<'a> {
    fn new(chain: &'a Chain, name: &str, me: u32) -> Self {
        let dir = chain.scratch.0.join(name);
        Self { chain, dir, me, node: None, durable: Vec::new(), warnings: Vec::new(), floor: FloorStart::None }
    }

    /// The same record in another directory.
    fn copy(&self, name: &str) -> Self {
        assert!(self.node.is_none(), "it has stopped");
        let copy = Self { durable: self.durable.clone(), ..Self::new(self.chain, name, self.me) };
        copy_dir(&self.dir, &copy.dir);
        copy
    }

    fn stop(&mut self) {
        self.node = None;
    }

    /// Starts as `h2_validator` does.
    fn start(&mut self, command: Command) -> Result<(), MemberStartError> {
        self.stop();
        let store = ConsensusStore::open(&self.dir)?.for_member(StoreMember {
            key: self.chain.keys[self.me as usize].public_key(),
            tenure: TENURE,
            rotate_from: Some(0),
            epoch_length: EPOCH_LENGTH,
            profile1: true,
            only_validator: self.chain.keys.len() == 1,
        });
        let first = FirstStart {
            head: FirstStartHead { number: 1, hash: P },
            floor: command.floor,
            el_head: (0, B256::ZERO),
            el: ElHead::GENESIS,
            set: &self.chain.set,
            profile: PROFILE,
        };
        let how = if command.first { StartAs::AllNew(first) } else { StartAs::Plain(command.floor) };
        let start = MemberStart::check(&store, how, ElHead::GENESIS)?;
        let member = n42_h2_node::handover::Member {
            identity: IDENTITY,
            signing: PROFILE,
            validators: self.chain.set.clone(),
            index: self.me,
            tenure: TENURE,
            rotate_from: Some(0),
            epoch_length: EPOCH_LENGTH,
            profile1: true,
            frame_blocks: false,
        };
        let begun = start.begin(&store, &self.chain.set, PROFILE, &member)?;
        let (output, rx) = mpsc::channel(4096);
        let (key, set) = (self.chain.keys[self.me as usize].clone(), self.chain.set.clone());
        let parts = EngineParts { index: self.me, key, set, base_timeout_ms: 60_000, max_timeout_ms: 120_000, output };
        let mut engine = engine(parts, begun.loaded, Arc::new(begun.vote_log));
        Fleet::configure(&mut engine);
        engine.set_vote_rules(VoteRules::PROFILE1);
        start.set_floor(&mut engine)?;
        engine.restore_entry_certificates_with_domains(store.entry_certificates_with_domains()?);
        start.take_lock(&mut engine, false)?;
        // As `h2_validator` prints them.
        self.floor = start.plan().floor;
        self.warnings = start.warnings().iter().cloned().chain(start.plan().own_key_warning()).collect();
        let saved = engine.last_committed_qc().view;
        self.node = Some(Node { engine, rx, store: Some(store), saved, blocks: BTreeSet::new() });
        for block in self.durable.clone() {
            self.durable(block);
        }
        Ok(())
    }

    fn started(&mut self, floor: Option<u64>) -> &mut Self {
        self.start(plain(floor)).expect("starts");
        self
    }

    /// Whether a warning says that the floor of the command is left out.
    fn floor_left_out(&self) -> bool {
        self.warnings.iter().any(|line| line.contains("--consensus.vote-floor") && (line.contains("left out") || line.contains("does nothing") || line.contains("ends nothing")))
    }

    fn node(&mut self) -> &mut Node {
        self.node.as_mut().expect("it runs")
    }

    fn hears(&mut self, message: ConsensusMessage) {
        self.node().engine.note_shown(&message, None);
    }

    /// `message` as the service hands it on: looked at, then to the engine.
    fn receives(&mut self, message: ConsensusMessage) {
        self.hears(message.clone());
        let _ = self.node().engine.process_event(ConsensusEvent::Message(message));
        self.node().save_as_the_node();
    }

    /// The block is durable here, with every one before it.
    fn durable(&mut self, block: B256) {
        self.node().engine.process_event(ConsensusEvent::BlockDurable(block)).expect("noted");
        self.node().save_as_the_node();
        if !self.durable.contains(&block) {
            self.durable.push(block);
        }
    }

    /// A commit of `view` with its block.
    fn commits(&mut self, view: u64) {
        let block = B256::from(alloy_primitives::U256::from(view));
        self.receives(self.chain.decide(view, block));
        self.durable(block);
    }

    fn enters_by_tc(&mut self, view: u64) {
        let tc = self.chain.tc(view);
        self.node().engine.adopt_embedded_tc(&tc).expect("the TC");
    }

    /// The first-round votes for `block`, on `parent`, offered in `view`.
    fn offered(&mut self, view: u64, block: B256, justify: QuorumCertificate) -> usize {
        let _ = self.node().sent();
        let parent = justify.block_hash;
        let proposal = self.chain.proposal(view, block, justify);
        self.receives(proposal);
        self.node().engine.remember_parent(block, parent);
        self.node().engine.header_known(block, parent).ok();
        self.node().engine.remember_header_view(block, view);
        let _ = self.node().engine.process_event(ConsensusEvent::BlockChecked(block));
        let _ = self.node().engine.process_event(ConsensusEvent::BlockImported(block));
        votes_in(self.node(), view).0
    }

    /// The timer of the present view, which is `view`, ends: whether a Timeout of
    /// it is signed.
    fn timer(&mut self, view: u64) -> bool {
        let _ = self.node().sent();
        assert_eq!(self.node().engine.current_view(), view);
        self.node().engine.on_timeout().expect("the timer");
        self.node().sent().iter().any(|out| matches!(out, EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(own)) if own.view == view))
    }

    /// Timeouts of `view` come from `senders`: whether a NewView goes out.
    fn timeouts(&mut self, view: u64, senders: &[u32]) -> bool {
        let _ = self.node().sent();
        for sender in senders {
            self.receives(self.chain.timeout(view, *sender));
        }
        self.node().sent().iter().any(|out| matches!(out, EngineOutput::BroadcastMessage(ConsensusMessage::NewView(_))))
    }

    fn halted(&self) -> bool {
        self.dir.join("own-key-halt.json").exists()
    }

    fn waits(&mut self) -> bool {
        self.node().engine.vote_floor().is_abstaining() && !self.halted()
    }

    /// What the member does after a message, as the vectors name it, beside what
    /// it did before.
    fn follows(&mut self, message: ConsensusMessage) -> &'static str {
        let state = |life: &mut Self| (life.node().engine.own_key_record().cloned(), *life.node().engine.vote_floor(), life.halted());
        let before = state(self);
        self.hears(message);
        let after = state(self);
        match () {
            () if before == after => "nothing",
            () if after.2 => "halts",
            () => "waits",
        }
    }
}

/// The complete record of `a_floor_left_in_the_command`: floor 0, a vote for A in
/// view 16.
fn voted_in_16<'a>(chain: &'a Chain, name: &str) -> Life<'a> {
    let mut life = Life::new(chain, name, ME);
    life.started(Some(0)).durable(P);
    life.enters_by_tc(9);
    assert_eq!(life.offered(16, block("A"), chain.prepare_qc(8, P)), 1, "the vote for A");
    life.stop();
    life
}

/// `a_floor_left_in_the_command` and `a_first_start_flag_left_beside_a_floor`.
#[test]
fn floors_beside_a_complete_record() {
    let mut notes = Notes::default();
    let chain = Chain::new("commands-complete", 4);
    let record = voted_in_16(&chain, "record");
    let all = [(COMMANDS_1, COMMANDS_1_SHA, "a_floor_left_in_the_command"), (COMMANDS_2, COMMANDS_2_SHA, "a_first_start_flag_left_beside_a_floor")];
    for (file, sha, name) in all {
        for (number, case) in cases(&vector(file, sha, name)).iter().enumerate() {
            for starts in [1, 2] {
                let what = format!("{name}, floor {}, {starts} starts", case["operator_floor"]);
                let mut life = record.copy(&format!("{name}-{number}-{starts}"));
                let command = Command { first: case["first_start_flag"] == true, floor: case["operator_floor"].as_u64() };
                if let Err(err) = (0..starts).try_for_each(|_| life.start(command)) {
                    println!("{what}: refused: {err}");
                    notes.is(&format!("{what}: refused ({err})"), &json!(true), &case["may_be_refused"]);
                    // Without the flag the numbers hold as well.
                    life.started(None);
                }
                println!("{what}: {:?}", life.warnings);
                notes.is(&format!("{what}: left out"), &json!(life.floor_left_out()), &case["left_out_with_a_warning"]);
                if case["first_start_flag"].is_boolean() {
                    let said = life.warnings.iter().any(|line| line.contains("first-start"));
                    notes.is(&format!("{what}: the flag left out"), &json!(said), &case["first_start_flag_left_out_with_a_warning"]);
                }
                life.enters_by_tc(16);
                let on_p = || chain.prepare_qc(8, P);
                notes.is(&format!("{what}: votes in 24"), &json!(life.offered(24, block("C"), on_p())), &case["votes_in_view_24"]);
                notes.is(&format!("{what}: Timeout in 24"), &json!(life.timer(24)), &case["timeout_in_view_24"]);
                life.enters_by_tc(40);
                notes.is(&format!("{what}: votes in 48"), &json!(life.offered(48, F, on_p())), &case["votes_in_view_48"]);
            }
        }
    }
    notes.end();
}

/// `timeouts_below_the_floor`. The first case begins with the floor in force,
/// which is what the flag of a first start gives (`first_start_tests`).
#[test]
fn timeouts_below_the_floor() {
    let mut notes = Notes::default();
    let chain = Chain::new("commands-timeouts", 4);
    for (number, case) in cases(&vector(COMMANDS_1, COMMANDS_1_SHA, "timeouts_below_the_floor")).iter().enumerate() {
        let what = case["start"].as_str().expect("a start");
        let floor = case["operator_floor"].as_u64();
        let mut life = Life::new(&chain, &format!("case-{number}"), 3);
        if number == 0 {
            life.started(Some(0)).node().engine.set_vote_floor(floor.expect("a floor")).expect("in force");
        } else {
            life.started(floor);
        }
        life.durable(P);
        notes.is(&format!("{what}: abstains"), &json!(life.waits()), &case["abstains"]);
        life.enters_by_tc(9);
        notes.is(&format!("{what}: votes"), &json!(life.offered(16, block("A"), chain.prepare_qc(8, P))), &case["votes_in_view_16"]);
        notes.is(&format!("{what}: Timeout"), &json!(life.timer(16)), &case["timeout_in_view_16"]);
        notes.is(&format!("{what}: NewView"), &json!(life.timeouts(16, &[0, 1, 2])), &case["new_view_24"]);
    }
    notes.end();
}

/// `nothing_before_the_block_of_the_lock`, the second case after the steps of the
/// first one. The same with a handover: `start_range_tests`.
#[test]
fn nothing_before_the_block_of_the_lock() {
    let mut notes = Notes::default();
    let chain = Chain::new("commands-lock", 4);
    let cases = cases(&vector(COMMANDS_1, COMMANDS_1_SHA, "nothing_before_the_block_of_the_lock"));
    let mut life = Life::new(&chain, "member", ME);
    life.started(Some(17));
    life.receives(chain.decide(32, L));
    let votes = life.offered(33, D, chain.prepare_qc(32, L));
    let timeout = life.timer(33);
    let new_view = life.timeouts(33, &[0, 2, 3]);
    let got = json!({"block_of_the_lock_is_here": false, "abstains": life.waits(), "votes": votes, "timeout": timeout, "new_view": new_view});
    notes.is("the block is not here", &got, &cases[0]);
    let _ = life.node().sent();
    life.durable(P);
    life.durable(L);
    let more = life.node().sent();
    let new_view = more.iter().any(|out| matches!(out, EngineOutput::BroadcastMessage(ConsensusMessage::NewView(_))));
    let abstains = life.waits();
    let timeout = life.timer(40);
    let got = json!({"block_of_the_lock_is_here": true, "abstains": abstains, "votes": 0, "timeout": timeout, "new_view": new_view});
    notes.is("the block is here", &got, &cases[1]);
    notes.end();
}

/// `a_floor_left_in_the_command_of_an_abstaining_member` and
/// `a_first_start_flag_at_an_abstaining_member`.
#[test]
fn commands_of_an_abstaining_member() {
    let mut notes = Notes::default();
    let chain = Chain::new("commands-abstaining", 4);
    let mut record = Life::new(&chain, "record", ME);
    record.started(Some(17));
    record.enters_by_tc(9);
    record.enters_by_tc(24);
    record.stop();
    for name in ["a_floor_left_in_the_command_of_an_abstaining_member", "a_first_start_flag_at_an_abstaining_member"] {
        let first = name.starts_with("a_first");
        for (number, case) in cases(&vector(COMMANDS_2, COMMANDS_2_SHA, name)).iter().enumerate() {
            for starts in [1, 2] {
                let what = format!("{name}, floor {}, {starts} starts", case["operator_floor"]);
                let mut life = record.copy(&format!("{first}-{number}-{starts}"));
                let command = Command { first, floor: case["operator_floor"].as_u64() };
                if let Err(err) = (0..starts).try_for_each(|_| life.start(command)) {
                    println!("{what}: refused: {err}");
                    notes.is(&format!("{what}: refused ({err})"), &json!(true), &case["may_be_refused"]);
                    life.started(None);
                }
                println!("{what}: {:?} {:?}", life.floor, life.warnings);
                notes.is(&format!("{what}: left out"), &json!(life.floor_left_out()), &case["left_out_with_a_warning"]);
                if first {
                    let said = life.warnings.iter().any(|line| line.contains("first-start"));
                    notes.is(&format!("{what}: the flag left out"), &json!(said), &case["first_start_flag_left_out_with_a_warning"]);
                }
                notes.is(&format!("{what}: abstains"), &json!(life.waits()), &case["abstains"]);
                let votes = life.offered(32, L, chain.prepare_qc(8, P));
                notes.is(&format!("{what}: votes in 32"), &json!(votes), &case["votes_in_view_32"]);
                notes.is(&format!("{what}: Timeout in 32"), &json!(life.timer(32)), &case["timeout_in_view_32"]);
                notes.is(&format!("{what}: NewView 40"), &json!(life.timeouts(32, &[0, 2, 3])), &case["new_view_40"]);
                life.durable(P);
                life.durable(E);
                life.receives(chain.decide(41, E));
                life.durable(E);
                notes.is(&format!("{what}: abstains after the commit"), &json!(life.waits()), &case["abstains_after_the_commit"]);
                notes.is(&format!("{what}: Timeout in 42"), &json!(life.timer(42)), &case["timeout_in_view_42"]);
            }
        }
    }
    notes.end();
}

/// `a_collected_floor_covers_the_key`: the reports of real engines, each brought to
/// where the vector has it, and the floor that member 1 takes from them. How the
/// lost member came to its last view is taken from the vector.
#[test]
fn a_collected_floor_covers_the_key() {
    let mut notes = Notes::default();
    let chain = Chain::new("commands-collected", 7);
    for case in cases(&vector(COMMANDS_3, COMMANDS_3_SHA, "a_collected_floor_covers_the_key")) {
        let what = case["name"].as_str().expect("a name").to_owned();
        let mut lost = Life::new(&chain, &what, ME);
        lost.started(None);
        let nonce = B256::repeat_byte(0x4E);
        let mut collector = lost.node().engine.w0_collector();
        collector.start_round(nonce);
        let mut collected = None;
        for other in case["others_that_are_asked"].as_array().expect("others") {
            let index = other["member"].as_u64().expect("a member") as u32;
            chain.without.set(index);
            let mut life = Life::new(&chain, &format!("{what}-{index}"), index);
            life.started(Some(0));
            if other["reports_genesis_falsely"] != true {
                let view = other["of_view"].as_u64().expect("a view");
                if let Some(floor) = other["holds_floor"].as_u64() {
                    life.node().engine.set_vote_floor(floor).expect("in force");
                }
                match other["entered_by"].as_str().expect("a certificate") {
                    "PrepareQC" => {
                        let qc = chain.prepare_qc(view, P);
                        life.durable(P);
                        life.node().engine.adopt_verified_qc_and_enter(&qc, Some(QcDomain::Vote)).expect("the QC");
                    }
                    "TC" => life.enters_by_tc(view),
                    "head" => {
                        life.receives(chain.decide(view, P));
                        life.durable(P);
                    }
                    other => panic!("no certificate {other}"),
                }
                if let Some(signed) = other["signed_in_view"].as_u64() {
                    assert!(life.timer(signed), "{what}: member {index} signs");
                }
                if other["restarted_right_after"] == true {
                    life.started(None);
                }
            }
            let body = life.node().engine.view_report(nonce);
            let report = body.map(|body| lost.node().engine.check_view_report(&body, nonce).expect("an honest report counts"));
            notes.is(&format!("{what}: member {index} enters"), &json!(report.as_ref().map(|report| report.enter)), &other["report_enters"]);
            let Some(report) = report else { continue };
            lost.node().engine.adopt_view_report(&report).expect("counted");
            if let Some(outcome) = lost.node().engine.count_view_report(&mut collector, nonce, &report) {
                collected = Some(outcome.floor);
            }
        }
        let wanted = case["collected_floor"].as_u64();
        // A higher floor is right too.
        if collected.is_none() != wanted.is_none() || collected < wanted {
            notes.0.push(format!("{what}: the floor {collected:?}, the vector says {wanted:?}"));
        }
        let old = chain.own(case["lost_member_signed"].as_str().expect("a kind"), case["in_view"].as_u64().expect("a view"), block("A"));
        if let Some(floor) = collected {
            let floor = lost.node().engine.take_collected_floor(floor).expect("taken");
            lost.commits(floor + 1);
            notes.is(&format!("{what}: waits after the commit"), &json!(lost.waits()), &json!(false));
            notes.is(&format!("{what}: the old message"), &json!(lost.follows(old)), &case["old_message_heard_after_the_return"]);
            let view = lost.node().engine.current_view();
            assert!(lost.timer(view), "{what}: it goes on signing");
        } else {
            lost.follows(old);
            notes.is(&format!("{what}: it still waits"), &json!(if lost.waits() { "it still waits" } else { "it signs" }), &case["old_message_heard_after_the_return"]);
        }
    }
    notes.end();
}

/// Brings a member to the start that the vectors name, and says how it collects a
/// floor again where a restart asks for that.
fn began<'a>(chain: &'a Chain, name: &str, start: &str) -> Life<'a> {
    let mut life = Life::new(chain, name, ME);
    match start {
        "lost record, collected floor" => {
            life.started(None);
            life.node().engine.take_collected_floor(24).expect("a floor");
        }
        // Without a record it is given into a new and empty directory.
        "lost record, given floor" => {
            life.started(Some(24));
        }
        "complete record" | "second signer halt that people have ended" => {
            life.started(Some(0));
            life.commits(30);
        }
        other => panic!("the start {other}"),
    }
    if start.starts_with("second") {
        life.hears(chain.own("vote", 40, block("A")));
        life.commits(41);
        assert!(!life.waits());
        life.hears(chain.own("vote", 50, block("A")));
        assert!(life.halted());
        life.stop();
        std::fs::rename(life.dir.join("own-key-halt.json"), life.dir.join("looked-at")).expect("ended by people");
        life.started(None);
        assert!(life.waits());
    }
    life
}

/// `own_messages_and_the_count`, as it is and with a restart after each step.
#[test]
fn own_messages_and_the_count() {
    let mut notes = Notes::default();
    let chain = Chain::new("commands-count", 4);
    for (number, case) in cases(&vector(COMMANDS_3, COMMANDS_3_SHA, "own_messages_and_the_count")).iter().enumerate() {
        for restarts in [false, true] {
            let start = case["start"].as_str().expect("a start");
            let messages = case["own_messages_above_the_floor_in_the_wait"].as_u64().expect("a count");
            let what = format!("{start}, {messages} in the wait, restarts {restarts}");
            let mut life = began(&chain, &format!("{number}-{restarts}"), start);
            let again = |life: &mut Life<'_>| {
                if restarts && !life.halted() {
                    life.started(None);
                    if matches!(life.node().engine.vote_floor(), VoteFloor::Abstaining) {
                        life.node().engine.take_collected_floor(24).expect("collected anew");
                    }
                }
            };
            let mut view = 100;
            again(&mut life);
            for _ in 0..messages {
                view += 1;
                life.hears(chain.own("vote", view, block("A")));
                notes.is(&format!("{what}: halted in the wait"), &json!(life.halted()), &json!(false));
                again(&mut life);
            }
            for step in ["first_one_above_the_base_after_the_return", "first_one_after_the_next_return"] {
                if case[step] == "" {
                    break;
                }
                if life.waits() {
                    view += 1;
                    life.commits(view);
                    again(&mut life);
                }
                notes.is(&format!("{what}: {step}: waits before"), &json!(life.waits()), &json!(false));
                view += 10;
                life.hears(chain.own("vote", view, block("A")));
                again(&mut life);
                let got = if life.halted() { "halts" } else if life.waits() { "waits" } else { "nothing" };
                notes.is(&format!("{what}: {step}"), &json!(got), &case[step]);
            }
        }
    }
    notes.end();
}

/// `a_loss_while_it_waits_above_an_own_message`.
#[test]
fn a_loss_while_it_waits_above_an_own_message() {
    let mut notes = Notes::default();
    let chain = Chain::new("commands-loss", 4);
    for (number, case) in cases(&vector(COMMANDS_3, COMMANDS_3_SHA, "a_loss_while_it_waits_above_an_own_message")).iter().enumerate() {
        let what = format!("case {number}");
        let mut life = began(&chain, &what, case["member_before"].as_str().expect("a start"));
        life.hears(chain.own("vote", case["own_message_heard_of_view"].as_u64().expect("a view"), block("A")));
        if case["then_a_message_is_lost_unchecked"] == true {
            assert!(life.node().engine.drop_collected_floor(), "{what}: a floor was there");
        }
        life.stop();
        let floor = case["floor_in_the_command_of_the_next_start"].as_u64();
        match life.start(plain(floor)) {
            Ok(()) => {
                println!("{what}: starts: {:?} {:?}", life.floor, life.warnings);
                notes.is(&format!("{what}: a warning for the floor"), &json!(life.warnings.iter().any(|line| line.contains("does nothing"))), &json!(floor.is_some()));
            }
            Err(err) => {
                notes.is(&format!("{what}: refused ({err})"), &json!(true), &case["that_start_may_be_refused"]);
                life.started(None);
            }
        }
        if let Some(floor) = case["floor_collected_after_that"].as_u64() {
            // Before a round is complete no commit ends the wait.
            let before = life.waits();
            notes.is(&format!("{what}: waits before the round"), &json!(before), &json!(true));
            life.node().engine.take_collected_floor(floor).expect("a floor");
        }
        let above = case["commit_must_be_above"].as_u64().expect("a view");
        life.commits(above);
        notes.is(&format!("{what}: waits after a commit of view {above}"), &json!(life.waits()), &json!(true));
        life.commits(above + 1);
        notes.is(&format!("{what}: waits after a commit of view {}", above + 1), &json!(life.waits()), &json!(false));
    }
    notes.end();
}

/// `a_floor_that_an_operator_works_out`, as `docs/OPERATOR_FAULTS.md` has it, and
/// the start under it: what the lost member signed last shows nothing then.
#[test]
fn a_floor_that_an_operator_works_out() {
    let mut notes = Notes::default();
    let chain = Chain::new("commands-recipe", 7);
    for (number, case) in cases(&vector(COMMANDS_3, COMMANDS_3_SHA, "a_floor_that_an_operator_works_out")).iter().enumerate() {
        let what = case["what"].as_str().expect("a text");
        let read = case["other_members_read"].as_array().expect("others");
        let of = |value: &Value| value.as_u64().expect("a view");
        let highest = read.iter().map(|one| of(&one["present_view"]).max(of(&one["highest_certificate_enters"]))).max().unwrap_or(0);
        let mut life = Life::new(&chain, &format!("case-{number}"), ME);
        let after = life.started(None).node().engine.view_after_tc(highest);
        life.stop();
        let bounds = [
            after,
            highest + TENURE,
            of(&case["highest_view_found_for_the_key"]) + 1,
            of(&case["highest_floor_ever_given_to_the_key"]),
            of(&case["view_entered_without_a_certificate"]),
        ];
        let least = (read.len() >= 5).then(|| bounds.into_iter().max().unwrap_or(0));
        notes.is(&format!("{what}: the least floor"), &json!(least), &case["least_floor"]);
        let Some(least) = least else { continue };
        assert!(case["too_low"].as_array().expect("floors").iter().all(|floor| of(floor) < least), "{what}");
        life.started(Some(least)).commits(least + 1);
        assert!(!life.waits(), "{what}");
        if let Some(view) = case["lost_member_signed_in_view"].as_u64() {
            let got = life.follows(chain.own("vote", view, block("A")));
            notes.is(&format!("{what}: its last message"), &json!(got), &json!("nothing"));
        }
    }
    notes.end();
}

/// `the_only_validator`.
#[test]
fn the_only_validator() {
    let mut notes = Notes::default();
    let vector = vector(COMMANDS_3, COMMANDS_3_SHA, "the_only_validator");
    let chain = {
        let mut chain = Chain::new("commands-only", 2);
        chain.keys.remove(0);
        let key = chain.keys[0].public_key();
        chain.set = ValidatorSet::new(&[ValidatorInfo { address: alloy_primitives::Address::ZERO, bls_public_key: key, p2p_peer_id: None }], 0);
        chain
    };
    for (number, case) in cases(&vector).iter().enumerate() {
        let what = format!("record {}, beside it {}, floor {}", case["record"], case["beside_it"], case["operator_floor"]);
        let mut life = Life::new(&chain, &format!("case-{number}"), 0);
        std::fs::create_dir_all(&life.dir).expect("a directory");
        match case["record"].as_str().expect("a record") {
            "lost" => {}
            "after a first start with its own mark, stopped before the first signature" => {
                life.started(Some(0));
            }
            "moved, without a signature and without an own mark" => {
                life.started(None).node().engine.adopt_embedded_tc(&chain.tc(9)).expect("the TC");
                for file in ["vote-floor.bin", "vote-abstain.bin"] {
                    let _ = std::fs::remove_file(life.dir.join(file));
                }
            }
            "complete" => {
                let view = life.started(Some(0)).node().engine.current_view();
                assert!(life.timer(view));
            }
            other => panic!("the record {other}"),
        }
        life.stop();
        match case["beside_it"].as_str().expect("a text") {
            "nothing" => {}
            "a block of view 16" => journal_block(&life.dir, 16),
            "a snapshot" => std::fs::write(life.dir.join(n42_h2_node::cp1_anchor::ANCHOR_QC_FILE), b"a commit").expect("written"),
            other => panic!("beside it {other}"),
        }
        let start = life.start(plain(case["operator_floor"].as_u64()));
        println!("{what}: {start:?} {:?}", life.floor);
        notes.is(&format!("{what}: starts"), &json!(start.is_ok()), &case["starts"]);
        if start.is_ok() && !(life.waits() && case["may_wait_for_floor_0"] == true) {
            notes.is(&format!("{what}: signs"), &json!(!life.waits()), &case["signs_at_once"]);
        }
    }
    notes.end();
}

/// A member that lost its record, collected a floor and is back: no message of its
/// key was counted. It has entered `view`, which it leads, and signed its NewView
/// there and nothing else.
fn back_and_in<'a>(chain: &'a Chain, name: &str, view: u64) -> Life<'a> {
    let mut life = Life::new(chain, name, ME);
    life.started(None);
    life.node().engine.take_collected_floor(24).expect("a floor");
    life.commits(25);
    assert!(!life.waits());
    life.enters_by_tc(view - TENURE);
    life
}

fn handed_back(vector: &Value) -> Vec<String> {
    vector["handed_back"].as_array().expect("moments").iter().map(|moment| moment.as_str().expect("a moment").to_owned()).collect()
}

/// The vectors on messages of a view that is entered or far away. A view report
/// and a header reach the service only: `service_own_key_tests`.
#[test]
fn own_messages_of_views_without_a_signature() {
    let mut notes = Notes::default();
    let chain = Chain::new("commands-own", 4);
    let all = [
        (OWN_1, OWN_1_SHA, "own_new_view_handed_back"),
        (OWN_1, OWN_1_SHA, "own_timeout_above_the_record"),
        (OWN_2, OWN_2_SHA, "own_message_of_a_view_that_was_only_entered"),
        (OWN_2, OWN_2_SHA, "own_new_view_of_a_view_that_was_only_entered"),
    ];
    for (file, sha, name) in all {
        let vector = vector(file, sha, name);
        let kinds = vector["messages"].as_array().cloned().unwrap_or_else(|| vec![vector["message"].clone()]);
        for (kind, moment) in kinds.iter().flat_map(|kind| handed_back(&vector).into_iter().map(move |moment| (kind.as_str().expect("a kind"), moment))) {
            let what = format!("{name}: {kind} {moment}");
            let mut life = back_and_in(&chain, &format!("{name}-{kind}-{moment}"), 40);
            assert_eq!(life.node().engine.current_view(), 40);
            let view = if name == "own_timeout_above_the_record" { 200 } else { 40 };
            match moment.as_str() {
                "after_the_return" => {}
                "after_a_restart" => {
                    life.started(None);
                    assert!(!life.waits(), "{what}");
                }
                "during_the_wait" => {
                    life.hears(chain.own("timeout", 60, B256::ZERO));
                    assert!(life.waits(), "{what}");
                }
                other => panic!("the moment {other}"),
            }
            let got = json!(life.follows(chain.own(kind, view, block("A"))));
            println!("{what}: {got}");
            let one_of = vector["follows_one_of"].as_array().cloned().unwrap_or_else(|| vec![vector["follows"].clone()]);
            if !one_of.contains(&got) {
                notes.0.push(format!("{what}: {got}, the vector says {one_of:?}"));
            }
        }
    }
    notes.end();
}

/// `own_message_for_another_block`, and the same after a restart: the member has
/// signed the message of that view and kind for its own block.
#[test]
fn own_messages_for_another_block() {
    let mut notes = Notes::default();
    let chain = Chain::new("commands-other-block", 4);
    for name in ["own_message_for_another_block", "own_message_for_another_block_after_a_restart"] {
        let vector = vector(OWN_2, OWN_2_SHA, name);
        for (kind, moment) in vector["messages"].as_array().expect("kinds").iter().flat_map(|kind| handed_back(&vector).into_iter().map(move |moment| (kind.as_str().expect("a kind"), moment))) {
            let what = format!("{name}: {kind} {moment}");
            let mut life = back_and_in(&chain, &format!("{name}-{kind}-{moment}"), 40);
            let (committed, mine) = (B256::from(alloy_primitives::U256::from(25)), block("D"));
            let _ = life.node().sent();
            let view = if kind == "proposal" {
                life.node().engine.remember_parent(mine, committed);
                life.node().engine.process_event(ConsensusEvent::BlockReady(mine, None)).expect("ready");
                let sent = life.node().sent();
                assert!(sent.iter().any(|out| matches!(out, EngineOutput::BroadcastMessage(ConsensusMessage::Proposal(own)) if own.block_hash == mine)), "{what}: {sent:?}");
                40
            } else {
                life.enters_by_tc(40);
                assert_eq!(life.offered(48, mine, chain.prepare_qc(25, committed)), 1, "{what}: a vote");
                let prepared = PrepareQC { view: 48, block_hash: mine, qc: chain.prepare_qc(48, mine) };
                life.receives(ConsensusMessage::PrepareQC(prepared));
                let _ = life.node().engine.process_event(ConsensusEvent::BlockDurable(mine));
                assert_eq!(votes_in(life.node(), 48).1, 1, "{what}: a commit vote");
                48
            };
            match moment.as_str() {
                "after_the_return" => {}
                "after_a_restart" => {
                    life.started(None);
                }
                "during_the_wait" => {
                    life.hears(chain.own("timeout", 60, B256::ZERO));
                    assert!(life.waits(), "{what}");
                }
                other => panic!("the moment {other}"),
            }
            let got = json!(life.follows(chain.own(kind, view, block("B"))));
            println!("{what}: {got}");
            if got == "halts" {
                assert_eq!(life.node().engine.own_key_record().map(|record| record.state), Some(OwnKeyState::DoubleSigned), "{what}");
            }
            let one_of = vector["follows_one_of"].as_array().expect("answers");
            if !one_of.contains(&got) {
                notes.0.push(format!("{what}: {got}, the vector says {one_of:?}"));
            }
        }
    }
    notes.end();
}

/// Every vector of the six files is read, here or where the list says.
#[test]
fn no_vector_of_the_commands_is_left_out() {
    let texts = [
        include_str!("mod.rs"),
        include_str!("../../src/handover/start_vector_tests.rs"),
        include_str!("../../src/service_own_key_tests.rs"),
        include_str!("../../src/service_wait_vector_tests.rs"),
    ];
    let files =
        [(COMMANDS_1, COMMANDS_1_SHA), (COMMANDS_2, COMMANDS_2_SHA), (COMMANDS_3, COMMANDS_3_SHA), (OWN_1, OWN_1_SHA), (OWN_2, OWN_2_SHA), (OWN_BIT, OWN_BIT_SHA)];
    for (file, sha) in files {
        for vector in parse(file, sha)["vectors"].as_array().expect("vectors") {
            let name = format!("\"{}\"", vector["name"].as_str().expect("a name"));
            assert!(texts.iter().any(|text| text.contains(&name)), "{name}");
        }
    }
}
