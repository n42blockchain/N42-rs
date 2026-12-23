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
//! The rules S and E are in the code; the start rules (5a-5d) are not, and
//! the tests that need them are ignored: run with `--ignored`, they fail and
//! their notes show the double vote. A deleted vote log is refused once only:
//! the refused start leaves an empty log behind, and the next start takes
//! that for a member that never voted. Only names that exist on the 2026-12-22 pin
//! (`68e646c94`) and on main are used, so the same file runs on both; the
//! pin's `Cargo.toml` needs `sha2.workspace = true` under this crate's
//! dev-dependencies.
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
use n42_h2_node::{ConsensusStore, FloorStart, StoreError};
use n42_h2_primitives::consensus::{
    ConsensusMessage, EntryCertificate, H2V4ChainIdentity, Proposal, QcDomain, QuorumCertificate, TimeoutCertificate,
};
use n42_h2_primitives::BlsSecretKey;
use n42_h2_wire::view_report::{CERT_KIND_TC, CERT_KIND_VOTE_QC};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

const LOST_RECORDS: &[u8] = include_bytes!("../testdata/v14-lost-records/lost-records-3.json");
const LOST_RECORDS_SHA: &str = "25ca59c4bda5d04d2abe97847f309902d3ec282f68bc417b643b8b9328760c97";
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
        other => panic!("no block {other} in the vectors"),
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
#[derive(Clone, Copy, Debug)]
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
        let log: Arc<dyn VoteLogWriter> = Arc::new(store.vote_log()?);
        let loaded = store.load()?;
        let floor = store.floor_start(loaded.as_ref(), operator_floor)?;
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
            FloorStart::Abstain => engine.abstain_without_floor(),
            FloorStart::None => {}
        }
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

    /// `TC(view)`, signed by 0, 1 and 2, carrying `PrepareQC(8)`.
    fn tc(&self, view: u64) -> TimeoutCertificate {
        let high_qc = self.prepare_qc(8, P);
        let profile = self.blank(0).engine.signing_profile();
        let message = profile.timeout_message(view);
        let mut timeouts = TimeoutCollector::new(view, self.set.len());
        for i in 0..3u32 {
            timeouts
                .add_timeout(i, profile.sign(&self.keys[i as usize], &message), high_qc.clone())
                .expect("a timeout");
        }
        timeouts.build_tc_with_profile(&self.set, profile).expect("a TC")
    }

    /// Whether refusing `floor` with `err` is one of the listed 5d cases.
    fn is_5d(&self, floor: u64, err: &StoreError) -> bool {
        let listed = REFUSED_BY_5D.contains(&(self.name.as_str(), floor));
        let by_rule = matches!(err, StoreError::PartialJournal { .. });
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
            node.engine.set_vote_floor(floor).expect("the floor");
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
        store.floor_start(None, Some(0)).expect("a new chain");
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

    fn step(&mut self, number: usize, step: &Value) {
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
            let Some(node) = self.node(member) else { return };
            match certificate {
                "PrepareQC" => {
                    assert_eq!(view, 8, "the vectors' only PrepareQC");
                    node.engine.adopt_verified_qc_and_enter(&qc, Some(QcDomain::Vote)).expect("the QC");
                }
                "TC" => {
                    node.engine.adopt_embedded_tc(&tc.expect("built above")).expect("the TC");
                }
                other => panic!("no certificate {other}"),
            }
            assert_eq!(Some(node.engine.current_view()), step["enters"].as_u64(), "{} step {number}", self.name);
        } else if step["signs"] == "Timeout" {
            let view = view.expect("a view");
            let Some(node) = self.node(member) else { return };
            assert_eq!(node.engine.current_view(), view, "the member is in the view it gives up");
            node.engine.on_timeout().expect("the view timer");
            let _ = node.sent();
            assert!(node.engine.last_voted_view() >= view, "a Timeout raises the watermarks");
            self.sign(number, member, view, "Timeout");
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
        } else if step["loses_record"] == true {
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
fn replay(file: &[u8], sha: &str, name: &str, loss: Loss) {
    assert_eq!(alloy_primitives::hex::encode(Sha256::digest(file)), sha, "the shared vectors, byte for byte");
    let file: Value = serde_json::from_slice(file).expect("JSON");
    let vectors = file["vectors"].as_array().expect("vectors");
    let vector = vectors.iter().find(|vector| vector["name"] == name).expect("the vector");
    let mut fleet = Fleet::new(name, loss);
    for (number, step) in vector["steps"].as_array().expect("steps").iter().enumerate() {
        fleet.step(number, step);
    }
    assert!(fleet.notes.is_empty(), "{} notes ({loss:?}):\n{}", fleet.notes.len(), fleet.notes.join("\n"));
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
#[ignore = "the start rules 5a-5d are not built: this client casts the double vote here"]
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

/// The same loss as a file cut to zero bytes.
#[test]
#[ignore = "the start rules 5a-5d are not built: this client casts the double vote here"]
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
