// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The lost-record vectors of V14-1 (`testdata/v14-lost-records`, shared by
//! the clients) replayed on the real engine over the real store files.
//!
//! A member that lost its consensus record must not be led, by its peers'
//! view reports or by its operator's floor, into a second vote in a view it
//! voted in. The replay walks every step of a vector whatever the code does,
//! notes each step that ends otherwise than the vector says, and keeps what
//! every key signed across its lives; a vote cast in a view where an earlier
//! life already signed something else is a `DOUBLE SIGNATURE` note. The test
//! fails with all notes together, so one run shows the whole picture.
//!
//! The rules S and E and the start rules (5a-5e) are in the code. Ruling
//! 52 (h) is not: the steps that need it are named in [`KNOWN_OPEN`]. While
//! it is missing, a step that says
//! `"abstains": false` holds for the wrong reason: the collected floor had
//! already ended the abstention.
//!
//! What "loses its record" is in this client: the watermarks, the lock, the
//! view and the entry certificates are one file, `vote-log.bin`. A vector's
//! `loses_record` removes the whole consensus directory; `loses_vote_record`
//! removes that one file ([`Loss::Deleted`]) or cuts it to zero bytes
//! ([`Loss::Emptied`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use alloy_primitives::B256;
use n42_h2_consensus::protocol::view_report::CountedViewReport;
use n42_h2_consensus::{
    ConsensusEngine, ConsensusEvent, EngineOutput, EpochManager, TimeoutCollector, ValidatorInfo, ValidatorSet,
    VoteCollector, VoteLogWriter, VoteRules,
};
use n42_h2_node::start_rules::ElHead;
use n42_h2_node::{ConsensusStore, FloorStart, StoreError};
use n42_h2_primitives::consensus::{
    ConsensusMessage, Decide, EntryCertificate, H2V4ChainIdentity, PrepareQC, Proposal, QcDomain, QuorumCertificate, TimeoutCertificate,
};
use n42_h2_primitives::BlsSecretKey;
use n42_h2_wire::view_report::{ViewReport, ViewReportCert, CERT_KIND_TC, CERT_KIND_VOTE_QC};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

const LOST_RECORDS: &[u8] = include_bytes!("../testdata/v14-lost-records/lost-records-5.json");
const LOST_RECORDS_SHA: &str = "595a260742cc88e5f8779da53333d128dc026bd6cc3798b84c68d23996622bc2";
const VIEW_1: &[u8] = include_bytes!("../testdata/v14-lost-records/lost-records-view-1.json");
const VIEW_1_SHA: &str = "35f969e00258f7e2fd55c8c816b8ead4bbdbd6c8832369d4ad6684393e5666c1";

/// Rule 5d: a client may refuse every operator floor in a directory that lost
/// its vote record and shows another trace. This client does, because its entry
/// certificates are lost with the votes. These are the floors that the shared
/// vectors accept and this client refuses; any other difference fails.
const REFUSED_BY_5D: [(&str, u64); 6] = [
    ("a_start_refuses_a_floor_that_its_disk_contradicts", 17),
    ("a_start_refuses_a_floor_that_its_disk_contradicts", 25),
    ("a_vote_in_view_1_is_a_trace", 2),
    ("a_vote_in_view_1_is_a_trace", 9),
    ("a_timeout_in_view_1_is_a_trace", 2),
    ("a_timeout_in_view_1_is_a_trace", 9),
];

/// The steps that end otherwise than the vectors say, by vector, kind of loss,
/// step (from 0) and note: ruling 52 (h) (an
/// abstaining member signs nothing, and a collected floor alone does not end
/// the abstention) is not built. A replay fails when a step not listed here
/// differs, and when a listed one holds: the list shrinks with the code.
const KNOWN_OPEN: &[(&str, Loss, usize, &str)] = &[
    ("wiped_member_with_a_floor_is_silent", Loss::Deleted, 13, "member 1 signs Timeout in view 16 with HighQC 8, the vector says nothing"),
    ("abstaining_member_is_silent", Loss::Deleted, 11, "member 0 signs Timeout in view 16 with HighQC 8, the vector says nothing"),
    ("abstaining_member_is_silent", Loss::Deleted, 12, "member 1 signs Timeout in view 16 with HighQC 8, the vector says nothing"),
    ("a_commit_above_the_floor_ends_the_abstention", Loss::Deleted, 1, "member 1 abstains: false, the vector says true"),
    ("a_commit_above_the_floor_ends_the_abstention", Loss::Deleted, 4, "member 1 abstains: false, the vector says true"),
    ("a_commit_above_the_floor_ends_the_abstention", Loss::Deleted, 5, "member 1 signs Timeout in view 34 with HighQC 33, the vector says nothing"),
    ("a_commit_at_the_floor_does_not", Loss::Deleted, 1, "member 1 abstains: false, the vector says true"),
    ("a_commit_at_the_floor_does_not", Loss::Deleted, 4, "member 1 abstains: false, the vector says true"),
    ("a_commit_at_the_floor_does_not", Loss::Deleted, 5, "member 1 signs Timeout in view 33 with HighQC 32, the vector says nothing"),
    ("a_floor_of_the_operator_ends_it_without_a_commit", Loss::Deleted, 3, "member 1 signs Timeout in view 9 with HighQC 8, the vector says nothing"),
    ("a_later_round_gives_a_higher_floor", Loss::Deleted, 1, "member 1 abstains: false, the vector says true"),
    ("a_later_round_gives_a_higher_floor", Loss::Deleted, 4, "member 1 abstains: false, the vector says true"),
    ("a_later_round_gives_a_higher_floor", Loss::Deleted, 5, "member 1 abstains: false, the vector says true"),
    ("a_later_round_gives_a_higher_floor", Loss::Deleted, 6, "member 1 abstains: false, the vector says true"),
    ("a_later_round_gives_a_higher_floor", Loss::Deleted, 7, "member 1 signs Timeout in view 34 with HighQC 33, the vector says nothing"),
    ("a_later_round_gives_a_higher_floor", Loss::Deleted, 8, "member 1 abstains: false, the vector says true"),
    ("a_restart_before_the_end_begins_anew", Loss::Deleted, 1, "member 1 abstains: false, the vector says true"),
    ("a_restart_before_the_end_begins_anew", Loss::Deleted, 4, "member 1 abstains: false, the vector says true"),
    ("a_restart_before_the_end_begins_anew", Loss::Deleted, 8, "member 1 abstains: false, the vector says true"),
    ("a_restart_before_the_end_begins_anew", Loss::Deleted, 9, "member 1 signs Timeout in view 34 with HighQC 0, the vector says nothing"),
    ("a_restart_before_the_end_begins_anew", Loss::Deleted, 10, "member 1 abstains: false, the vector says true"),
    ("a_restart_before_the_end_begins_anew", Loss::Deleted, 11, "member 1 abstains: false, the vector says true"),
    ("the_parent_of_the_block_is_missing", Loss::Deleted, 1, "member 1 abstains: false, the vector says true"),
    ("the_parent_of_the_block_is_missing", Loss::Deleted, 4, "member 1 abstains: false, the vector says true"),
    ("the_parent_of_the_block_is_missing", Loss::Deleted, 5, "member 1 signs Timeout in view 34 with HighQC 33, the vector says nothing"),
];

const IDENTITY: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) };
const TENURE: u64 = 8;
const EPOCH_LENGTH: u64 = 200;
const MEMBERS: u32 = 4;
/// Signs what suits it, and answers as if it knew nothing.
const LIAR: u32 = 2;
const P: B256 = B256::repeat_byte(0x50);

fn block(name: &str) -> B256 {
    match name {
        "A" => B256::repeat_byte(0xAA),
        "B" => B256::repeat_byte(0xBB),
        "C" => B256::repeat_byte(0xCC),
        "D" => B256::repeat_byte(0xDD),
        "E" => B256::repeat_byte(0xEE),
        "P" => P,
        other => panic!("no block {other} in the vectors"),
    }
}

/// The parent of each block that a member can hold in the vectors.
fn parent_of(name: &str) -> B256 {
    match name {
        "P" => B256::ZERO,
        "D" => block("C"),
        "E" => block("D"),
        _ => P,
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("n42-v14-lost-{name}-{}", std::process::id()));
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

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("copy: mkdir");
    for entry in std::fs::read_dir(from).expect("copy: read") {
        let entry = entry.expect("copy: entry");
        std::fs::copy(entry.path(), to.join(entry.file_name())).expect("copy: file");
    }
}

/// How the one vote-log file is lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loss {
    Deleted,
    Emptied,
}

/// A running member: its engine and what it sent.
struct Node {
    engine: ConsensusEngine,
    rx: mpsc::Receiver<EngineOutput>,
}

impl Node {
    fn sent(&mut self) -> Vec<EngineOutput> {
        std::iter::from_fn(|| self.rx.try_recv().ok()).collect()
    }
}

struct Fleet {
    name: String,
    scratch: TempDir,
    keys: Vec<BlsSecretKey>,
    set: ValidatorSet,
    nodes: BTreeMap<u32, Node>,
    /// Members whose first start (new chain, floor 0) is behind them.
    started: BTreeSet<u32>,
    /// (member, view) -> what its key signed there, over all its lives.
    signed: BTreeMap<(u32, u64), BTreeSet<String>>,
    nonces: u8,
    loss: Loss,
    notes: Vec<String>,
}

impl Fleet {
    fn new(name: &str, loss: Loss) -> Self {
        let keys: Vec<BlsSecretKey> =
            (0..MEMBERS as u8).map(|i| BlsSecretKey::key_gen(&[0xA0 + i; 32]).expect("key")).collect();
        let infos: Vec<ValidatorInfo> = keys
            .iter()
            .enumerate()
            .map(|(i, key)| ValidatorInfo {
                address: alloy_primitives::Address::with_last_byte(i as u8),
                bls_public_key: key.public_key(),
                p2p_peer_id: None,
            })
            .collect();
        Self {
            name: name.to_owned(),
            scratch: TempDir::new(&format!("{name}-{loss:?}")),
            keys,
            set: ValidatorSet::new(&infos, 1),
            nodes: BTreeMap::new(),
            started: BTreeSet::new(),
            signed: BTreeMap::new(),
            nonces: 0,
            loss,
            notes: Vec::new(),
        }
    }

    fn note(&mut self, step: usize, text: String) {
        self.notes.push(format!("{} step {step}: {text}", self.name));
    }

    fn dir(&self, member: u32) -> PathBuf {
        self.scratch.0.join(format!("m{member}"))
    }

    fn configure(engine: &mut ConsensusEngine) {
        engine.enable_h2_v4_signing(IDENTITY);
        engine.set_vote_rules(VoteRules::TODAY);
        engine.set_leader_tenure(TENURE);
        engine.set_rotate_on_timeout(Some(0), EPOCH_LENGTH);
    }

    /// A member that knows nothing and keeps nothing: the liar's answers, and
    /// the checks and signing messages that need any engine.
    fn blank(&self, member: u32) -> Node {
        let (tx, rx) = mpsc::channel(4096);
        let mut engine =
            ConsensusEngine::new(member, self.keys[member as usize].clone(), self.set.clone(), 60_000, 120_000, tx);
        Self::configure(&mut engine);
        Node { engine, rx }
    }

    /// Starts `member` on the files in `dir`, in `h2_validator`'s order.
    fn start_on(&self, dir: &Path, member: u32, operator_floor: Option<u64>) -> Result<Node, StoreError> {
        let store = ConsensusStore::open(dir)?;
        let plan = store.check_start(operator_floor, ElHead::GENESIS)?;
        let loaded = store.load()?;
        store.begin_start(&plan)?;
        let floor = plan.floor;
        let log: Arc<dyn VoteLogWriter> = Arc::new(store.vote_log()?);
        let (tx, rx) = mpsc::channel(4096);
        let key = self.keys[member as usize].clone();
        let epochs = EpochManager::new(self.set.clone());
        let mut engine = match loaded {
            None => ConsensusEngine::with_epoch_manager_and_vote_log(member, key, epochs, 60_000, 120_000, tx, log),
            Some(loaded) => ConsensusEngine::with_recovered_state_and_vote_log(
                member,
                key,
                epochs,
                60_000,
                120_000,
                tx,
                loaded.view,
                loaded.locked_qc,
                loaded.last_committed_qc,
                loaded.consecutive_timeouts,
                loaded.last_voted_view,
                loaded.last_commit_voted_view,
                log,
            ),
        };
        match floor {
            FloorStart::Floor(floor) => engine.set_vote_floor(floor).expect("the floor is on disk already"),
            FloorStart::Abstain | FloorStart::AbstainAfterLoss(_) => engine.abstain_without_floor(),
            FloorStart::None => {}
        }
        engine.note_disk_view(plan.least_floor());
        Self::configure(&mut engine);
        engine.restore_entry_certificates_with_domains(store.entry_certificates_with_domains()?);
        Ok(Node { engine, rx })
    }

    /// The running member; a member not running starts: with floor 0 the
    /// first time (the new chain), without a floor after a loss.
    fn node(&mut self, member: u32) -> Option<&mut Node> {
        if !self.nodes.contains_key(&member) {
            let floor = self.started.insert(member).then_some(0);
            match self.start_on(&self.dir(member), member, floor) {
                Ok(node) => {
                    self.nodes.insert(member, node);
                }
                Err(err) => {
                    self.notes.push(format!("{}: member {member} does not start (floor {floor:?}): {err}", self.name));
                    return None;
                }
            }
        }
        self.nodes.get_mut(&member)
    }

    fn prepare_qc(&self, view: u64, block: B256) -> QuorumCertificate {
        let profile = self.blank(0).engine.signing_profile();
        let message = profile.vote_message(view, block);
        let mut votes = VoteCollector::new(view, block, self.set.len());
        for i in 0..3u32 {
            votes.add_vote(i, profile.sign(&self.keys[i as usize], &message)).expect("a vote");
        }
        votes.build_qc_with_profile_message(&self.set, &message, profile).expect("a QC")
    }

    /// `CommitQC(view)` for `block`, signed by the members other than 1.
    fn commit_qc(&self, view: u64, block: B256) -> QuorumCertificate {
        let profile = self.blank(0).engine.signing_profile();
        let message = profile.commit_message(view, block, B256::ZERO);
        let mut votes = VoteCollector::new(view, block, self.set.len());
        for i in [0u32, 2, 3] {
            votes.add_vote(i, profile.sign(&self.keys[i as usize], &message)).expect("a commit vote");
        }
        votes.build_qc_with_profile_message(&self.set, &message, profile).expect("a CommitQC")
    }

    /// `TC(view)`, carrying `PrepareQC(8)`: `TC(9)` is signed by 0, 1 and 2,
    /// a later one by 0, 2 and 3.
    fn tc(&self, view: u64) -> TimeoutCertificate {
        let high_qc = self.prepare_qc(8, P);
        let profile = self.blank(0).engine.signing_profile();
        let message = profile.timeout_message(view);
        let mut timeouts = TimeoutCollector::new(view, self.set.len());
        for i in if view == 9 { [0u32, 1, 2] } else { [0, 2, 3] } {
            timeouts
                .add_timeout(i, profile.sign(&self.keys[i as usize], &message), high_qc.clone())
                .expect("a timeout");
        }
        timeouts.build_tc_with_profile(&self.set, profile).expect("a TC")
    }

    /// Whether refusing `floor` with `err` is one of the listed 5d cases.
    fn is_5d(&self, floor: u64, err: &StoreError) -> bool {
        let listed = REFUSED_BY_5D.contains(&(self.name.as_str(), floor));
        let by_rule = matches!(err, StoreError::FloorAfterLoss { .. });
        if listed && by_rule {
            println!("{}: floor {floor} refused under 5d ({:?})", self.name, self.loss);
        }
        listed && by_rule
    }

    fn sign(&mut self, step: usize, member: u32, view: u64, what: &str) {
        let before = self.signed.entry((member, view)).or_default();
        let clash = what.starts_with("vote") && before.iter().any(|earlier| earlier != what);
        let earlier = format!("{before:?}");
        before.insert(what.to_owned());
        if clash {
            self.note(step, format!("DOUBLE SIGNATURE: member {member} signs {what} in view {view} after {earlier}"));
        }
    }

    /// Offers `name` in `view` to `node`; whether it votes, and why the
    /// proposal was refused if it was.
    fn offer(&self, node: &mut Node, view: u64, name: &str) -> (bool, Option<String>) {
        // The leader's block of view 16 is on P; the one of view 1 on genesis.
        let (parent, justify) =
            if view > 8 { (P, self.prepare_qc(8, P)) } else { (B256::ZERO, QuorumCertificate::genesis()) };
        if node.engine.current_view() < view {
            assert_eq!(view, 16, "only view 16 is entered by a certificate in the vectors");
            node.engine.adopt_embedded_tc(&self.tc(9)).expect("TC(9)");
        }
        let _ = node.sent();
        let leader = (view / TENURE) as u32 % MEMBERS;
        let block = block(name);
        let profile = node.engine.signing_profile();
        let proposal = Proposal {
            view,
            block_hash: block,
            justify_qc: justify,
            proposer: leader,
            signature: profile.sign(&self.keys[leader as usize], &profile.proposal_message(view, block, &None)),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };
        let refused = node
            .engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal)))
            .err()
            .map(|err| err.to_string());
        node.engine.remember_parent(block, parent);
        let _ = node.engine.process_event(ConsensusEvent::BlockImported(block));
        let votes = node.sent().iter().any(|out| {
            matches!(out, EngineOutput::SendToValidator(_, ConsensusMessage::Vote(vote))
                if vote.block_hash == block && vote.view == view)
        });
        (votes, refused)
    }

    /// `member`'s answer to a view request, checked as the asker checks it.
    fn answer(&mut self, member: u32, asker: u32, nonce: B256) -> Option<CountedViewReport> {
        let body = if member == LIAR {
            self.blank(LIAR).engine.view_report(nonce)
        } else {
            self.node(member)?.engine.view_report(nonce)
        }?;
        Some(self.blank(asker).engine.check_view_report(&body, nonce).expect("an honest report counts"))
    }

    fn next_nonce(&mut self) -> B256 {
        self.nonces += 1;
        B256::repeat_byte(self.nonces)
    }

    fn ask_all(&mut self, step: usize, asker: u32, expected: &Value) {
        let nonce = self.next_nonce();
        let mut collector = self.blank(asker).engine.w0_collector();
        collector.start_round(nonce);
        let mut floor = None;
        let mut counted = 0u64;
        for (member, wanted) in expected["answers"].as_object().expect("answers") {
            let report = self.answer(member.parse().expect("a member"), asker, nonce);
            let (got, wanted) = (report.as_ref().map(describe), describe_expected(wanted));
            if got != wanted {
                self.note(step, format!("member {member} answers {got:?}, the vector says {wanted:?}"));
            }
            let Some(report) = report else { continue };
            counted += 1;
            let Some(node) = self.node(asker) else { continue };
            node.engine.adopt_view_report(&report).expect("a counted report");
            if let Some(outcome) = node.engine.count_view_report(&mut collector, nonce, &report) {
                floor = Some(outcome.floor);
            }
        }
        if Some(counted) != expected["counted"].as_u64() {
            self.note(step, format!("{counted} answers count, the vector says {}", expected["counted"]));
        }
        if floor != expected["floor"].as_u64() {
            self.note(step, format!("member {asker} gets the floor {floor:?}, the vector says {}", expected["floor"]));
        }
        if let Some(floor) = floor
            && let Some(node) = self.node(asker)
            && node.engine.vote_floor().is_abstaining()
        {
            node.engine.take_collected_floor(floor, 0).expect("the floor");
        }
    }

    fn lose_vote_record(&mut self, step: usize, member: u32, expected: &Value) {
        self.nodes.remove(&member);
        let log = self.dir(member).join("vote-log.bin");
        match self.loss {
            Loss::Deleted => std::fs::remove_file(&log).expect("the vote log was there"),
            Loss::Emptied => std::fs::write(&log, b"").expect("the vote log was there"),
        }
        let view = expected["disk_shows_view"].as_u64().expect("a view");
        for start in expected["starts"].as_array().expect("starts") {
            let floor = start["floor"].as_u64().expect("a floor");
            let wanted = start["accepted"].as_bool().expect("a verdict");
            // Each start on a copy: a refused or an accepted one must not
            // change what the next one finds.
            let copy = self.scratch.0.join(format!("m{member}-floor-{floor}"));
            copy_dir(&self.dir(member), &copy);
            match self.start_on(&copy, member, Some(floor)) {
                Ok(mut node) => {
                    if !wanted {
                        self.note(step, format!("a start with floor {floor} is accepted, the vector refuses it"));
                    }
                    let (votes, _) = self.offer(&mut node, view, "B");
                    if votes {
                        self.sign(step, member, view, "vote B");
                    }
                    // A Timeout at or below the floor stays allowed (AM43).
                    node.engine.on_timeout().expect("the view timer");
                    let timed_out = node.sent().iter().any(|out| {
                        matches!(out, EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(t)) if t.view == view)
                    });
                    if !timed_out {
                        self.note(step, format!("no Timeout in view {view} after a start with floor {floor}"));
                    }
                }
                Err(err) => {
                    if wanted && !self.is_5d(floor, &err) {
                        self.note(step, format!("a start with floor {floor} is refused, the vector accepts it: {err}"));
                    }
                }
            }
        }
    }

    fn restart_with(&mut self, member: u32, record: &Value) {
        let view = |name: &str| record[name].as_u64().expect("a view");
        let lock = self.prepare_qc(view("lock"), P);
        let store = ConsensusStore::open(self.dir(member)).expect("open");
        let log = store.vote_log().expect("log");
        store.floor_start(Some(0), ElHead::GENESIS).expect("a new chain");
        self.started.insert(member);
        // It entered 9 by the QC it is locked on, and view 20 by joining
        // others that gave up: recorded, with no certificate that leads there.
        log.record_view_entry_with_domain(view("lock") + 1, &EntryCertificate::Qc(lock.clone()), QcDomain::Vote)
            .expect("the entry");
        log.record_vote(view("voted"), &lock).expect("the vote");
        log.record_view(view("view")).expect("the view");
        self.signed.entry((member, view("voted"))).or_default().insert("vote P".to_owned());
        drop(log);
        let node = self.start_on(&self.dir(member), member, None).expect("an intact record starts");
        assert_eq!(node.engine.current_view(), view("view"));
        self.nodes.insert(member, node);
    }

    /// The view timer of `member` runs out in `view`; what the vector says it
    /// signs then: a Timeout, or nothing at all.
    fn time_out(&mut self, number: usize, member: u32, view: u64, step: &Value) {
        let Some(node) = self.node(member) else { return };
        let current = node.engine.current_view();
        if current != view {
            return self.note(number, format!("member {member} is in view {current}, the vector has it in {view}"));
        }
        node.engine.on_timeout().expect("the view timer");
        let high_qc = node.sent().iter().find_map(|out| match out {
            EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(t)) if t.view == view => Some(t.high_qc.view),
            _ => None,
        });
        if high_qc.is_some() {
            assert!(node.engine.last_voted_view() >= view, "a Timeout raises the watermarks");
            self.sign(number, member, view, "Timeout");
        }
        match (high_qc, step["signs"].is_null()) {
            (Some(high), true) => self.note(
                number,
                format!("member {member} signs Timeout in view {view} with HighQC {high}, the vector says nothing"),
            ),
            (None, false) => self.note(number, format!("member {member} signs no Timeout in view {view}")),
            (Some(high), false) => {
                if let Some(wanted) = step["high_qc_view"].as_u64()
                    && high != wanted
                {
                    self.note(number, format!("member {member}'s HighQC is of view {high}, the vector says {wanted}"));
                }
            }
            (None, true) => {}
        }
    }

    /// What holds after a step that says so: abstention, lock and floor.
    fn check_state(&mut self, number: usize, member: u32, step: &Value) {
        if ["abstains", "lock_at_least", "floor_at_least"].iter().all(|name| step[name].is_null()) {
            return;
        }
        let Some(node) = self.node(member) else { return };
        let abstains = node.engine.vote_floor().is_abstaining();
        let lock = node.engine.locked_qc().view;
        let floor = node.engine.vote_floor().floor().unwrap_or_default();
        if step["abstains"].as_bool().is_some_and(|wanted| wanted != abstains) {
            self.note(number, format!("member {member} abstains: {abstains}, the vector says {}", step["abstains"]));
        }
        if step["lock_at_least"].as_u64().is_some_and(|wanted| lock < wanted) {
            self.note(number, format!("member {member}'s lock is {lock}, the vector says {}", step["lock_at_least"]));
        }
        if step["floor_at_least"].as_u64().is_some_and(|wanted| floor < wanted) {
            self.note(number, format!("member {member}'s floor is {floor}, the vector says {}", step["floor_at_least"]));
        }
    }

    fn step(&mut self, number: usize, step: &Value) {
        self.act(number, step);
        if let Some(member) = step["member"].as_u64() {
            self.check_state(number, member as u32, step);
        }
    }

    fn act(&mut self, number: usize, step: &Value) {
        if let Some(asker) = step["asks"].as_u64() {
            return self.ask_all(number, asker as u32, step);
        }
        let member = step["member"].as_u64().expect("a member") as u32;
        let view = step["view"].as_u64();
        if let Some(certificate) = step["receives"].as_str() {
            let view = view.expect("a view");
            let qc = self.prepare_qc(8, P);
            // Built only when asked for: TC(8) could not carry PrepareQC(8).
            let tc = (certificate == "TC").then(|| self.tc(view));
            let commit = (certificate == "CommitQC").then(|| {
                let block_hash = block(step["block"].as_str().expect("a block"));
                let commit_qc = self.commit_qc(view, block_hash);
                Decide { view, block_hash, commit_qc, validator_changes_hash: B256::ZERO }
            });
            let Some(node) = self.node(member) else { return };
            match certificate {
                "PrepareQC" => {
                    assert_eq!(view, 8, "the vectors' only PrepareQC");
                    node.engine.adopt_verified_qc_and_enter(&qc, Some(QcDomain::Vote)).expect("the QC");
                }
                "TC" => {
                    node.engine.adopt_embedded_tc(&tc.expect("built above")).expect("the TC");
                }
                "CommitQC" => {
                    let decide = ConsensusMessage::Decide(commit.expect("built above"));
                    node.engine.process_event(ConsensusEvent::Message(decide)).expect("the Decide");
                }
                other => panic!("no certificate {other}"),
            }
            assert_eq!(Some(node.engine.current_view()), step["enters"].as_u64(), "{} step {number}", self.name);
        } else if step.get("signs").is_some_and(|signs| signs.is_null() || signs == "Timeout") {
            self.time_out(number, member, view.expect("a view"), step);
        } else if let Some(name) = step["has_block"].as_str() {
            let Some(node) = self.node(member) else { return };
            node.engine.remember_parent(block(name), parent_of(name));
            for event in [ConsensusEvent::BlockImported(block(name)), ConsensusEvent::BlockDurable(block(name))] {
                node.engine.process_event(event).expect("the block");
            }
        } else if let Some(floor) = step["collected_floor"].as_u64() {
            // As the node does when a round of reports completes.
            let Some(node) = self.node(member) else { return };
            node.engine.take_collected_floor(floor, 0).expect("the floor");
        } else if let Some(name) = step["offered"].as_str() {
            let view = view.expect("a view");
            if self.node(member).is_none() {
                return;
            }
            let Some(mut node) = self.nodes.remove(&member) else { return };
            let (votes, refused) = self.offer(&mut node, view, name);
            self.nodes.insert(member, node);
            if votes {
                self.sign(number, member, view, &format!("vote {name}"));
            }
            if Some(votes) != step["votes"].as_bool() {
                self.note(number, format!("member {member} votes {name} in view {view}: {votes}, the vector says {} (proposal refused: {refused:?})", step["votes"]));
            }
        } else if step["restarts"] == true {
            self.nodes.remove(&member);
            let _ = self.node(member);
        } else if step["loses_record"] == true {
            // A vector that begins with the loss: it ran before.
            if self.node(member).is_none() {
                return;
            }
            self.nodes.remove(&member);
            std::fs::remove_dir_all(self.dir(member)).expect("it ran before");
        } else if step["loses_vote_record"] == true {
            self.lose_vote_record(number, member, step);
        } else if let Some(floor) = step["operator_floor"].as_u64() {
            self.nodes.remove(&member);
            match self.start_on(&self.dir(member), member, Some(floor)) {
                Ok(node) => {
                    self.nodes.insert(member, node);
                }
                // Refused under 5d: the member then starts without a floor,
                // abstains, and is held to the rest of the vector like that.
                Err(err) if self.is_5d(floor, &err) => {}
                Err(err) => self.note(number, format!("the operator's floor {floor} is refused: {err}")),
            }
        } else if step["restarts_with"].is_object() {
            self.restart_with(member, &step["restarts_with"]);
        } else if step["is_asked"] == true {
            let nonce = self.next_nonce();
            let got = self.answer(member, 0, nonce).as_ref().map(describe);
            let wanted = describe_expected(&step["answer"]);
            if got != wanted {
                self.note(number, format!("member {member} answers {got:?}, the vector says {wanted:?}"));
            }
        } else {
            panic!("{} step {number}: not a step this replay knows: {step}", self.name);
        }
    }
}

fn describe(report: &CountedViewReport) -> String {
    let cert = match (report.cert.kind(), report.cert_view) {
        (CERT_KIND_VOTE_QC, 0) => "genesis QC".to_owned(),
        (CERT_KIND_VOTE_QC, view) => format!("PrepareQC {view}"),
        (CERT_KIND_TC, view) => format!("TC {view}"),
        (kind, view) => format!("kind {kind} {view}"),
    };
    format!("v_m {} by {cert}, enter {}", report.v_m, report.enter)
}

fn describe_expected(answer: &Value) -> Option<String> {
    if answer.is_null() {
        return None;
    }
    let cert = answer["cert"].as_str().expect("a certificate");
    let view = answer["view"].as_u64().map_or_else(String::new, |view| format!(" {view}"));
    Some(format!("v_m {} by {cert}{view}, enter {}", answer["v_m"], answer["enter"]))
}

/// Replays the vector `name` of `file`, and fails with everything that went
/// otherwise than the vector says.
fn parse(file: &[u8], sha: &str) -> Value {
    assert_eq!(alloy_primitives::hex::encode(Sha256::digest(file)), sha, "the shared vectors, byte for byte");
    serde_json::from_slice(file).expect("JSON")
}

fn replay(file: &[u8], sha: &str, name: &str, loss: Loss) {
    let file = parse(file, sha);
    let vectors = file["vectors"].as_array().expect("vectors");
    let vector = vectors.iter().find(|vector| vector["name"] == name).expect("the vector");
    let mut fleet = Fleet::new(name, loss);
    for (number, step) in vector["steps"].as_array().expect("steps").iter().enumerate() {
        fleet.step(number, step);
    }
    let known: Vec<String> = KNOWN_OPEN
        .iter()
        .filter(|(vector, on, ..)| *vector == name && *on == loss)
        .map(|(vector, _, step, text)| format!("{vector} step {step}: {text}"))
        .collect();
    let new: Vec<&String> = fleet.notes.iter().filter(|note| !known.contains(note)).collect();
    let closed: Vec<&String> = known.iter().filter(|note| !fleet.notes.contains(note)).collect();
    assert!(
        new.is_empty() && closed.is_empty(),
        "{name} ({loss:?})\nnot known-open: {new:#?}\nknown-open, but it holds now (take it off the list): {closed:#?}"
    );
}

/// The chain's shape in the vectors is this engine's: who leads, and where a
/// TC leads.
#[test]
fn the_vectors_views_are_this_engine_s() {
    let fleet = Fleet::new("shape", Loss::Deleted);
    let engine = fleet.blank(0).engine;
    assert_eq!([1, 9, 16, 17, 20, 24].map(|view| engine.view_after_tc(view)), [8, 16, 24, 24, 24, 32]);
    assert_eq!(engine.current_leader_index(), 0, "view 1");
}

#[test]
fn wiped_member_with_a_floor_is_silent() {
    replay(LOST_RECORDS, LOST_RECORDS_SHA, "wiped_member_with_a_floor_is_silent", Loss::Deleted);
}

#[test]
fn abstaining_member_is_silent() {
    replay(LOST_RECORDS, LOST_RECORDS_SHA, "abstaining_member_is_silent", Loss::Deleted);
}

#[test]
fn timeout_after_the_start_silences() {
    replay(LOST_RECORDS, LOST_RECORDS_SHA, "timeout_after_the_start_silences", Loss::Deleted);
}

#[test]
fn a_start_refuses_a_floor_that_its_disk_contradicts() {
    replay(LOST_RECORDS, LOST_RECORDS_SHA, "a_start_refuses_a_floor_that_its_disk_contradicts", Loss::Deleted);
}

#[test]
fn a_vote_in_view_1_is_a_trace() {
    replay(VIEW_1, VIEW_1_SHA, "a_vote_in_view_1_is_a_trace", Loss::Deleted);
}

#[test]
fn a_timeout_in_view_1_is_a_trace() {
    replay(VIEW_1, VIEW_1_SHA, "a_timeout_in_view_1_is_a_trace", Loss::Deleted);
}

#[test]
fn a_commit_above_the_floor_ends_the_abstention() {
    replay(LOST_RECORDS, LOST_RECORDS_SHA, "a_commit_above_the_floor_ends_the_abstention", Loss::Deleted);
}

#[test]
fn a_commit_at_the_floor_does_not() {
    replay(LOST_RECORDS, LOST_RECORDS_SHA, "a_commit_at_the_floor_does_not", Loss::Deleted);
}

#[test]
fn a_floor_of_the_operator_ends_it_without_a_commit() {
    replay(LOST_RECORDS, LOST_RECORDS_SHA, "a_floor_of_the_operator_ends_it_without_a_commit", Loss::Deleted);
}

#[test]
fn a_later_round_gives_a_higher_floor() {
    replay(LOST_RECORDS, LOST_RECORDS_SHA, "a_later_round_gives_a_higher_floor", Loss::Deleted);
}

#[test]
fn a_restart_before_the_end_begins_anew() {
    replay(LOST_RECORDS, LOST_RECORDS_SHA, "a_restart_before_the_end_begins_anew", Loss::Deleted);
}

#[test]
fn the_parent_of_the_block_is_missing() {
    replay(LOST_RECORDS, LOST_RECORDS_SHA, "the_parent_of_the_block_is_missing", Loss::Deleted);
}

/// The floor comes from the certificates alone: a reply whose `v_m` is far
/// below what its certificate enters counts, and gives the same floor.
#[test]
fn a_v_m_far_too_low_gives_the_same_floor() {
    let fleet = Fleet::new("low-v-m", Loss::Deleted);
    let genesis = || QuorumCertificate::genesis();
    let floor_with = |entry: EntryCertificate, v_m: u64, nonce: B256| {
        let mut asker = fleet.blank(1).engine;
        let mut collector = asker.w0_collector();
        collector.start_round(nonce);
        let mut outcome = None;
        for (member, entry, v_m) in [
            (0, entry, v_m),
            (2, EntryCertificate::Qc(genesis()), 1),
            (3, EntryCertificate::Qc(genesis()), 1),
        ] {
            let cert = match &entry {
                EntryCertificate::Qc(qc) => ViewReportCert::VoteQc(n42_h2_consensus::wire_bridge::qc_to_wire(qc).expect("wire")),
                EntryCertificate::Tc(tc) => ViewReportCert::Tc(n42_h2_consensus::wire_bridge::tc_to_wire(tc).expect("wire")),
                other => panic!("not built here: {}", other.kind_name()),
            };
            let mut report = ViewReport::unsigned(member, v_m, &cert, B256::ZERO).expect("a report");
            let message = report.signing_message(IDENTITY, nonce);
            report.signature = asker.signing_profile().sign(&fleet.keys[member as usize], &message).to_bytes();
            let counted = asker.check_view_report(&report.encode(), nonce).expect("it counts");
            assert_eq!(counted.v_m, v_m, "as sent");
            outcome = asker.count_view_report(&mut collector, nonce, &counted);
        }
        outcome.expect("three replies complete the round").floor
    };
    let qc = || EntryCertificate::Qc(fleet.prepare_qc(8, P));
    let tc = || EntryCertificate::Tc(fleet.tc(9));
    // PrepareQC(8) enters 9 and TC(9) enters 16; the floor is one timeout on.
    let nonce = B256::repeat_byte(0x71);
    assert_eq!([floor_with(qc(), 9, nonce), floor_with(qc(), 1, nonce)], [16, 16]);
    assert_eq!([floor_with(tc(), 16, nonce), floor_with(tc(), 1, nonce)], [24, 24]);
}

/// The same loss as a file cut to zero bytes.
#[test]
fn an_emptied_vote_log_is_a_lost_record_too() {
    let vectors = [
        (LOST_RECORDS, LOST_RECORDS_SHA, "a_start_refuses_a_floor_that_its_disk_contradicts"),
        (VIEW_1, VIEW_1_SHA, "a_vote_in_view_1_is_a_trace"),
        (VIEW_1, VIEW_1_SHA, "a_timeout_in_view_1_is_a_trace"),
    ];
    // One at a time, all of them, whatever the first one finds.
    let failures: Vec<String> = vectors
        .into_iter()
        .filter_map(|(file, sha, name)| {
            let failure = std::panic::catch_unwind(|| replay(file, sha, name, Loss::Emptied)).err()?;
            Some(failure.downcast_ref::<String>().cloned().unwrap_or_else(|| name.to_owned()))
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

const LATE_FLOOR: &[u8] = include_bytes!("../testdata/v14-lost-records/lost-records-late-floor-4.json");
const LATE_FLOOR_SHA: &str = "96092417cf78e08ccbb125ecd04eef67a5e79b0646877197e5256fc68962e99b";

/// The road a late floor takes: from the operator, which here is a restart,
/// or from a completed round of view reports in the running member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Road {
    Operator,
    Collected,
}

/// How a member lost its record, and what it met before the floor came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Before {
    Tc,
    TcAndOwnPrepareQc,
    BlockOnDisk,
}

/// Offers `name` in `view` on the block of `justify`, then its `PrepareQC`:
/// how many votes, of both rounds, go out.
fn both_rounds(fleet: &Fleet, node: &mut Node, view: u64, name: &str, justify: QuorumCertificate) -> usize {
    let _ = node.sent();
    let (block, parent) = (block(name), justify.block_hash);
    let leader = (view / TENURE) as u32 % MEMBERS;
    let profile = node.engine.signing_profile();
    let proposal = Proposal {
        view,
        block_hash: block,
        justify_qc: justify,
        proposer: leader,
        signature: profile.sign(&fleet.keys[leader as usize], &profile.proposal_message(view, block, &None)),
        prepare_qc: None,
        tx_root_hash: None,
        validator_changes: None,
    };
    let qc = fleet.prepare_qc(view, block);
    let _ = node.engine.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal)));
    node.engine.remember_parent(block, parent);
    let _ = node.engine.process_event(ConsensusEvent::BlockImported(block));
    let prepared = PrepareQC { view, block_hash: block, qc };
    let _ = node.engine.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(prepared)));
    let _ = node.engine.process_event(ConsensusEvent::BlockDurable(block));
    votes_in(node, view)
}

fn votes_in(node: &mut Node, view: u64) -> usize {
    let voted = |message: &ConsensusMessage| match message {
        ConsensusMessage::Vote(vote) => vote.view == view,
        ConsensusMessage::CommitVote(vote) => vote.view == view,
        _ => false,
    };
    node.sent()
        .iter()
        .filter(|out| match out {
            EngineOutput::SendToValidator(_, message) | EngineOutput::BroadcastMessage(message) => voted(message),
            _ => false,
        })
        .count()
}

/// Journals a block whose header names `view`, as a durable commit vote does.
fn journal_block(dir: &Path, view: u64) {
    let header = alloy_consensus::Header {
        number: 1,
        extra_data: n42_h2_consensus::HeaderExtra::for_view(view).encode(),
        ..Default::default()
    };
    let header = n42_h2_consensus::N42Header::from(header);
    let body = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
    n42_h2_node::block_journal::BlockJournal::open(dir.join("block-journal"))
        .expect("journal")
        .append(1, header.hash_slow(), B256::ZERO, &body)
        .expect("append");
}

/// Member 1, which voted A in view 16, after its loss and up to its floor.
fn before_the_floor(fleet: &Fleet, dir: &Path, before: Before) -> Node {
    let mut node = fleet.start_on(dir, 1, Some(0)).expect("a new chain");
    assert!(fleet.offer(&mut node, 16, "A").0, "member 1 votes A");
    drop(node);
    if before == Before::BlockOnDisk {
        std::fs::remove_file(dir.join("vote-log.bin")).expect("the vote log");
        journal_block(dir, 16);
    } else {
        std::fs::remove_dir_all(dir).expect("lost");
    }
    let mut node = fleet.start_on(dir, 1, None).expect("abstains");
    assert!(node.engine.vote_floor().is_abstaining());
    if before != Before::BlockOnDisk {
        node.engine.adopt_embedded_tc(&fleet.tc(9)).expect("TC(9)");
        assert_eq!(node.engine.current_view(), 16);
    }
    if before == Before::TcAndOwnPrepareQc {
        let prepared = PrepareQC { view: 16, block_hash: block("A"), qc: fleet.prepare_qc(16, block("A")) };
        node.engine.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(prepared))).expect("PrepareQC(16)");
    }
    node
}

/// Rule 5e: a floor that comes late, by either road, covers every view the
/// member shows it may have been in; also after a restart.
#[test]
fn a_late_floor_covers_what_the_member_shows() {
    let file = parse(LATE_FLOOR, LATE_FLOOR_SHA);
    let cases = [
        ("a_floor_that_comes_after_the_certificate", Before::Tc),
        // The entry write and the move into the view are one call here.
        ("a_floor_that_comes_while_the_view_is_being_entered", Before::Tc),
        ("a_floor_that_comes_after_the_certificate_of_its_own_view", Before::TcAndOwnPrepareQc),
        ("a_floor_that_a_block_on_the_disk_contradicts", Before::BlockOnDisk),
    ];
    for (name, before) in cases {
        let vector = file["vectors"].as_array().expect("vectors").iter().find(|v| v["name"] == name).expect(name);
        let floors = vector["steps"].as_array().expect("steps").last().expect("a step")["floors"].as_array().expect("floors");
        assert!(!floors.is_empty());
        for (floor, road) in floors.iter().flat_map(|floor| [(floor, Road::Operator), (floor, Road::Collected)]) {
            let at = floor["operator_floor"].as_u64().expect("a floor");
            let what = format!("{name}, floor {at}, {road:?}");
            let fleet = Fleet::new(&format!("late-{before:?}-{at}-{road:?}-{}", name.len()), Loss::Deleted);
            let dir = fleet.dir(1);
            let mut node = before_the_floor(&fleet, &dir, before);
            let mut taken = true;
            if road == Road::Collected {
                node.engine.take_collected_floor(at, 0).expect("a floor");
            } else {
                drop(node);
                node = fleet.start_on(&dir, 1, Some(at)).unwrap_or_else(|err| {
                    assert!(floor["may_be_refused"].as_bool().expect("a verdict"), "{what}: {err}");
                    taken = false;
                    fleet.start_on(&dir, 1, None).expect("goes on abstaining")
                });
            }
            assert_eq!(node.engine.vote_floor().is_abstaining(), !taken, "{what}");
            for restarted in [false, true] {
                if restarted {
                    drop(node);
                    node = fleet.start_on(&dir, 1, None).expect("a restart");
                }
                if node.engine.current_view() < 16 {
                    node.engine.adopt_embedded_tc(&fleet.tc(9)).expect("TC(9)");
                }
                if before == Before::TcAndOwnPrepareQc {
                    let votes = both_rounds(&fleet, &mut node, 17, "D", fleet.prepare_qc(16, block("A")));
                    assert_eq!(votes, 0, "{what}: view 17, restarted {restarted}");
                } else {
                    let votes = both_rounds(&fleet, &mut node, 16, "B", fleet.prepare_qc(8, P));
                    assert_eq!(votes, 0, "{what}: view 16, restarted {restarted}");
                }
            }
            if before == Before::Tc {
                if node.engine.current_view() < 24 {
                    node.engine.adopt_embedded_tc(&fleet.tc(16)).expect("TC(16)");
                }
                assert_eq!(node.engine.current_view(), 24, "{what}");
                // B was certified in view 16; the leader of 24 builds on P again.
                let votes = both_rounds(&fleet, &mut node, 24, "C", fleet.prepare_qc(8, P));
                let wanted = floor[if taken { "votes_in_view_24_if_taken" } else { "votes_in_view_24_if_refused" }].as_u64();
                println!("{what}: taken {taken}, {votes} votes in view 24, the vector says {wanted:?}");
                assert!(votes as u64 <= wanted.expect("a count"), "{what}");
                if taken {
                    assert!(node.engine.may_propose_in(25), "{what}: the floor ends at 24 or below");
                }
            }
        }
    }
}

/// A floor that rises while a vote, a commit vote or an own block is on its
/// way stops it.
#[test]
fn a_higher_floor_stops_what_is_on_its_way() {
    let file = parse(LATE_FLOOR, LATE_FLOOR_SHA);
    let vector = file["vectors"].as_array().expect("vectors").iter().find(|v| v["name"] == "a_higher_floor_stops_what_is_on_its_way");
    let steps = vector.expect("the vector")["steps"].as_array().expect("steps").clone();
    for floor in steps.last().expect("a step")["floors"].as_array().expect("floors") {
        let at = floor["operator_floor"].as_u64().expect("a floor");
        for round in [1, 2] {
            let fleet = Fleet::new(&format!("on-its-way-{at}-{round}"), Loss::Deleted);
            let mut node = fleet.start_on(&fleet.dir(1), 1, Some(0)).expect("a new chain");
            node.engine.set_vote_rules(VoteRules::PROFILE1);
            node.engine.adopt_embedded_tc(&fleet.tc(9)).expect("TC(9)");
            let (b, profile) = (block("B"), node.engine.signing_profile());
            node.engine.remember_header_view(b, 16);
            node.engine.remember_parent(b, P);
            let proposal = Proposal {
                view: 16,
                block_hash: b,
                justify_qc: fleet.prepare_qc(8, P),
                proposer: 2,
                signature: profile.sign(&fleet.keys[2], &profile.proposal_message(16, b, &None)),
                prepare_qc: None,
                tx_root_hash: None,
                validator_changes: None,
            };
            node.engine.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal))).expect("the proposal");
            if round == 2 {
                node.engine.process_event(ConsensusEvent::BlockImported(b)).expect("imported");
                assert_eq!(votes_in(&mut node, 16), 1, "the vote of the first round, before the floor");
                let prepared = PrepareQC { view: 16, block_hash: b, qc: fleet.prepare_qc(16, b) };
                node.engine.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(prepared))).expect("PrepareQC(16)");
                assert!(node.engine.holds_vote_for_durable(&b), "waits for the block to be durable");
                assert_eq!(node.engine.least_vote_floor(), 17, "the certificate that waits enters 17");
            }
            node.engine.set_vote_floor(at).expect("the right floor");
            for event in [ConsensusEvent::BlockImported(b), ConsensusEvent::BlockDurable(b)] {
                let _ = node.engine.process_event(event);
            }
            assert_eq!(Some(votes_in(&mut node, 16) as u64), floor["votes_in_view_16"].as_u64(), "floor {at}, round {round}");
        }
        // The leader of view 16, its view reserved and its block not sealed.
        let fleet = Fleet::new(&format!("on-its-way-{at}-own"), Loss::Deleted);
        let mut node = fleet.start_on(&fleet.dir(2), 2, Some(0)).expect("a new chain");
        node.engine.adopt_embedded_tc(&fleet.tc(9)).expect("TC(9)");
        assert!(node.engine.reserve_proposal().expect("recorded") && node.engine.proposal_reserved(16));
        node.engine.set_vote_floor(at).expect("the right floor");
        assert!(!node.engine.proposal_reserved(16), "floor {at}: nothing is sealed");
        assert!(!node.engine.reserve_proposal().expect("refused"), "floor {at}");
        let _ = node.sent();
        let _ = node.engine.process_event(ConsensusEvent::BlockReady(block("B"), None));
        assert!(!node.sent().iter().any(|out| matches!(out, EngineOutput::BroadcastMessage(ConsensusMessage::Proposal(_)))));
    }
}

/// A member that resumes in view 20 and holds no certificate for it: its view
/// alone bounds a collected floor.
#[test]
fn a_collected_floor_is_not_below_the_own_view() {
    let fleet = Fleet::new("own-view", Loss::Deleted);
    let (tx, _rx) = mpsc::channel(64);
    let mut engine = ConsensusEngine::with_recovered_state_and_vote_log(
        1,
        fleet.keys[1].clone(),
        EpochManager::new(fleet.set.clone()),
        1_000,
        4_000,
        tx,
        20,
        QuorumCertificate::genesis(),
        QuorumCertificate::genesis(),
        0,
        0,
        0,
        Arc::new(n42_h2_consensus::NoopVoteLog),
    );
    engine.abstain_without_floor();
    assert_eq!(engine.take_collected_floor(3, 0).expect("a floor"), 20);
}
