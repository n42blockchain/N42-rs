// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The lost-record vectors of V14-1 (`testdata/v14-lost-records`, shared by
//! the clients) replayed on the real engine over the real store files.
//!
//! The replay walks every step of a vector whatever the code does, notes each
//! step that ends otherwise than the vector says, and keeps what every key
//! signed: a vote in a view where the key signed something else before is a
//! note too. The test fails with all notes together, so one run shows the
//! whole picture. Checkpoints are written where the service writes them.
//!
//! No step is skipped or answered in another way, but for a floor that a vector
//! marks as one that may be refused. What the disk holds after a step is checked too.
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
use n42_h2_node::persistence::{checkpoint_from, StartPlan, StoreMember};
use n42_h2_node::start_rules::ElHead;
use n42_h2_node::{ConsensusStore, FileVoteLog, FloorStart, StoreError, VoteFloorRecord};
use n42_h2_primitives::consensus::{
    ConsensusMessage, Decide, EntryCertificate, H2V4ChainIdentity, PrepareQC, Proposal, QcDomain, QuorumCertificate, TimeoutCertificate,
    TimeoutMessage,
};
use n42_h2_primitives::BlsSecretKey;
use n42_h2_wire::view_report::{ViewReport, ViewReportCert, CERT_KIND_TC, CERT_KIND_VOTE_QC};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

#[path = "v14_start_commands/mod.rs"]
mod start_commands;

const LOST_RECORDS: &[u8] = include_bytes!("../testdata/v14-lost-records/lost-records-7.json");
const LOST_RECORDS_SHA: &str = "f1964ea84b107506414637eb70cf71d387bc7d618f84f9eafc22a0e0706a41d3";
const VIEW_1: &[u8] = include_bytes!("../testdata/v14-lost-records/lost-records-view-1-2.json");
const VIEW_1_SHA: &str = "fa693fd06c3d841d2d664fc8d8edd12c195fd3cf9f94ac48e3baf9215cea1b03";

const IDENTITY: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) };
const TENURE: u64 = 8;
const EPOCH_LENGTH: u64 = 200;
const MEMBERS: u32 = 4;
/// Answers view requests from an empty record.
const BLANK: u32 = 2;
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

/// A running member: its engine, what it sent, and its store.
struct Node {
    engine: ConsensusEngine,
    rx: mpsc::Receiver<EngineOutput>,
    /// `None` for a member that keeps nothing.
    store: Option<ConsensusStore>,
    /// The last commit whose checkpoint was written.
    saved: u64,
    /// The blocks it holds, by name.
    blocks: BTreeSet<String>,
}

impl Node {
    fn sent(&mut self) -> Vec<EngineOutput> {
        std::iter::from_fn(|| self.rx.try_recv().ok()).collect()
    }

    /// Writes the checkpoint where the service does: at a commit, whether its
    /// block is here or not, and again once it secures a collected floor.
    fn save_as_the_node(&mut self) {
        let Some(store) = &self.store else { return };
        let committed = self.engine.last_committed_qc().view;
        if committed > self.saved || self.engine.collected_floor_secured().is_some() {
            store.save(&checkpoint_from(&self.engine)).expect("the checkpoint");
            self.engine.settle_collected_floor().expect("the mark");
            self.saved = committed;
        }
    }

    /// Takes the block `name`. As the service does, a block is reported
    /// durable only with every block before it.
    fn take_block(&mut self, name: &str) {
        self.blocks.insert(name.to_owned());
        self.engine.remember_parent(block(name), parent_of(name));
        self.engine.process_event(ConsensusEvent::BlockImported(block(name))).expect("the block");
        let complete = |blocks: &BTreeSet<String>, name: &str| {
            let mut at = block(name);
            while at != B256::ZERO {
                match blocks.iter().find(|held| block(held) == at) {
                    Some(held) => at = parent_of(held),
                    None => return false,
                }
            }
            true
        };
        for held in self.blocks.clone().iter().filter(|held| complete(&self.blocks, held)) {
            self.engine.process_event(ConsensusEvent::BlockDurable(block(held))).expect("durable");
        }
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

    /// A member that knows nothing and keeps nothing: its answers, and
    /// the checks and signing messages that need any engine.
    fn blank(&self, member: u32) -> Node {
        let (tx, rx) = mpsc::channel(4096);
        let mut engine =
            ConsensusEngine::new(member, self.keys[member as usize].clone(), self.set.clone(), 60_000, 120_000, tx);
        Self::configure(&mut engine);
        Node { engine, rx, store: None, saved: 0, blocks: BTreeSet::new() }
    }

    /// Starts `member` on the files in `dir`, in `h2_validator`'s order.
    fn start_on(&self, dir: &Path, member: u32, operator_floor: Option<u64>) -> Result<Node, StoreError> {
        self.start_with(dir, member, operator_floor, |log| Arc::new(log))
    }

    /// [`Self::start_on`] with the vote log inside another writer.
    fn start_with(
        &self,
        dir: &Path,
        member: u32,
        operator_floor: Option<u64>,
        wrap: impl FnOnce(FileVoteLog) -> Arc<dyn VoteLogWriter>,
    ) -> Result<Node, StoreError> {
        self.start_as(dir, member, operator_floor, true, wrap)
    }

    /// A member that votes above `floor`: what a floor of the operator is off
    /// profile 1, and what one that a commit has settled leaves behind.
    fn start_settled(&self, dir: &Path, member: u32, floor: u64) -> Node {
        self.start_as(dir, member, Some(floor), false, |log| Arc::new(log)).expect("a new chain")
    }

    fn start_as(
        &self,
        dir: &Path,
        member: u32,
        operator_floor: Option<u64>,
        profile1: bool,
        wrap: impl FnOnce(FileVoteLog) -> Arc<dyn VoteLogWriter>,
    ) -> Result<Node, StoreError> {
        let check = |store: &ConsensusStore| store.check_start_rules(operator_floor, ElHead::GENESIS);
        self.start_by(dir, member, profile1, check, wrap)
    }

    /// Starts by the plan that `check` makes.
    fn start_by<E: From<StoreError>>(
        &self,
        dir: &Path,
        member: u32,
        profile1: bool,
        check: impl FnOnce(&ConsensusStore) -> Result<StartPlan, E>,
        wrap: impl FnOnce(FileVoteLog) -> Arc<dyn VoteLogWriter>,
    ) -> Result<Node, E> {
        let store = ConsensusStore::open(dir)?.for_member(StoreMember {
            key: self.keys[member as usize].public_key(),
            tenure: TENURE,
            rotate_from: Some(0),
            epoch_length: EPOCH_LENGTH,
            profile1,
            only_validator: false,
        });
        let plan = check(&store)?;
        let loaded = store.load()?;
        store.begin_start(&plan)?;
        let floor = plan.floor;
        let log = wrap(store.vote_log()?);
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
            FloorStart::AbstainUnder(floor) => engine.abstain_under_given_floor(floor).expect("the floor is on disk already"),
            FloorStart::AbstainForLock(floor) => engine.wait_for_handed_lock(floor).expect("the floor is on disk already"),
            FloorStart::None => {}
        }
        engine.note_disk_view(plan.least_floor());
        Self::configure(&mut engine);
        engine.restore_entry_certificates_with_domains(store.entry_certificates_with_domains()?);
        let saved = engine.last_committed_qc().view;
        Ok(Node { engine, rx, store: Some(store), saved, blocks: BTreeSet::new() })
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

    /// Whether the vector allows in `at` that `floor` is refused, and `err` is the
    /// refusal of rule 5d.
    fn is_5d(&self, floor: u64, at: &Value, err: &StoreError) -> bool {
        let listed = at["may_be_refused"] == true;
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
            self.note(step, format!("member {member} signs {what} in view {view}, where it signed {earlier}"));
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
        let body = if member == BLANK {
            self.blank(BLANK).engine.view_report(nonce)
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
            node.engine.take_collected_floor(floor).expect("the floor");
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
                    if wanted && !self.is_5d(floor, start, &err) {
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
        drop((log, store));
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
        // What a restart after this step would find: the file record.
        let record = node.store.as_ref().expect("it keeps a store").vote_floor().expect("the floor record");
        let on_disk = matches!(record, VoteFloorRecord::NoFloor | VoteFloorRecord::Lost(_) | VoteFloorRecord::Given { .. });
        if step["abstains"].as_bool().is_some_and(|wanted| wanted != on_disk) {
            self.note(number, format!("member {member}'s disk abstains: {on_disk} ({record:?}), the vector says {}", step["abstains"]));
        }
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
            if let Some(node) = self.nodes.get_mut(&(member as u32)) {
                node.save_as_the_node();
            }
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
            node.take_block(name);
        } else if let Some(floor) = step["collected_floor"].as_u64() {
            // As the node does when a round of reports completes.
            let Some(node) = self.node(member) else { return };
            node.engine.take_collected_floor(floor).expect("the floor");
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
                Err(err) if self.is_5d(floor, step, &err) => {}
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
    assert!(fleet.notes.is_empty(), "{name} ({loss:?}): {:#?}", fleet.notes);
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
fn a_floor_of_the_operator_needs_a_commit_too() {
    replay(LOST_RECORDS, LOST_RECORDS_SHA, "a_floor_of_the_operator_needs_a_commit_too", Loss::Deleted);
}

#[test]
fn the_floor_of_the_reports_is_the_higher_one() {
    replay(LOST_RECORDS, LOST_RECORDS_SHA, "the_floor_of_the_reports_is_the_higher_one", Loss::Deleted);
}

#[test]
fn the_floor_of_the_operator_is_the_higher_one() {
    replay(LOST_RECORDS, LOST_RECORDS_SHA, "the_floor_of_the_operator_is_the_higher_one", Loss::Deleted);
}

/// Every vector of the file is replayed above, by name.
#[test]
fn no_vector_is_left_out() {
    let here = include_str!("v14_lost_records.rs");
    for (file, sha) in [(LOST_RECORDS, LOST_RECORDS_SHA), (VIEW_1, VIEW_1_SHA), (LATE_FLOOR, LATE_FLOOR_SHA)] {
        for vector in parse(file, sha)["vectors"].as_array().expect("vectors") {
            let name = vector["name"].as_str().expect("a name");
            // The pull is the service's: its test reads the vector there.
            let elsewhere = name == "a_child_without_a_view_lifts_no_bound";
            assert!(elsewhere || here.contains(&format!("\"{name}\"")), "{name}");
        }
    }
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
        let asker = fleet.blank(1).engine;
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

const LATE_FLOOR: &[u8] = include_bytes!("../testdata/v14-lost-records/lost-records-late-floor-6.json");
const LATE_FLOOR_SHA: &str = "285d32cb4ef851e2dbdbf563f9f601b3237c1cea509f4614f9d75cd567ebf342";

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
/// how many votes and how many commit votes go out.
fn both_rounds(fleet: &Fleet, node: &mut Node, view: u64, name: &str, justify: QuorumCertificate) -> (usize, usize) {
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

fn votes_in(node: &mut Node, view: u64) -> (usize, usize) {
    let (mut votes, mut commit_votes) = (0, 0);
    for out in node.sent() {
        match out {
            EngineOutput::SendToValidator(_, message) | EngineOutput::BroadcastMessage(message) => match message {
                ConsensusMessage::Vote(vote) => votes += usize::from(vote.view == view),
                ConsensusMessage::CommitVote(vote) => commit_votes += usize::from(vote.view == view),
                _ => {}
            },
            _ => {}
        }
    }
    (votes, commit_votes)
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
                node.engine.take_collected_floor(at).expect("a floor");
            } else {
                drop(node);
                node = fleet.start_on(&dir, 1, Some(at)).unwrap_or_else(|err| {
                    assert!(floor["may_be_refused"].as_bool().expect("a verdict"), "{what}: {err}");
                    taken = false;
                    fleet.start_on(&dir, 1, None).expect("goes on abstaining")
                });
            }
            // Neither floor ends the abstention by itself.
            assert!(node.engine.vote_floor().is_abstaining(), "{what}");
            assert_ne!(floor["abstains"].as_bool(), Some(false), "{what}");
            if taken && road == Road::Operator {
                assert!(node.engine.vote_floor().floor().is_some_and(|given| given >= at.max(17)), "{what}");
            }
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
                    assert_eq!(votes, (0, 0), "{what}: view 17, restarted {restarted}");
                } else {
                    let votes = both_rounds(&fleet, &mut node, 16, "B", fleet.prepare_qc(8, P));
                    assert_eq!(votes, (0, 0), "{what}: view 16, restarted {restarted}");
                }
            }
            if road == Road::Collected {
                // No commit above the floor yet: the restarted member abstains
                // and collects anew (`a_restart_before_the_end_begins_anew`).
                assert!(node.engine.vote_floor().is_abstaining(), "{what}");
                assert!(node.engine.take_collected_floor(at).expect("a floor") >= 16, "{what}");
            }
            if before == Before::Tc {
                let copy = fleet.scratch.0.join("restarted");
                copy_dir(&dir, &copy);
                let mut restarted = fleet.start_on(&copy, 1, None).expect("a restart");
                for (node, course) in [(&mut node, "running"), (&mut restarted, "restarted")] {
                    let bound = &floor["votes_in_view_24"][course];
                    let bound = [&bound["first_round"], &bound["second_round"]].map(|votes| votes.as_u64().expect("a count") as usize);
                    if node.engine.current_view() < 24 {
                        node.engine.adopt_embedded_tc(&fleet.tc(16)).expect("TC(16)");
                    }
                    assert_eq!(node.engine.current_view(), 24, "{what}");
                    let votes = both_rounds(&fleet, node, 24, "C", fleet.prepare_qc(8, P));
                    assert_eq!([votes.0, votes.1], bound, "{what}, {course}");
                }
            }
        }
    }
}

/// The fifth vector as it is written: the higher floor comes with a restart,
/// to a member with a complete record.
#[test]
fn a_higher_floor_at_a_restart_leaves_the_later_views() {
    let vector = late_floor_vector("a_higher_floor_stops_what_is_on_its_way");
    for floor in vector["steps"].as_array().expect("steps").last().expect("a step")["floors"].as_array().expect("floors") {
        let at = floor["operator_floor"].as_u64().expect("a floor");
        for view in [16, 24] {
            let fleet = Fleet::new(&format!("higher-at-restart-{at}-{view}"), Loss::Deleted);
            let dir = fleet.dir(1);
            let mut node = fleet.start_on(&dir, 1, Some(0)).expect("a new chain");
            node.engine.adopt_embedded_tc(&fleet.tc(9)).expect("TC(9)");
            assert!(fleet.offer(&mut node, 16, "B").0, "votes B");
            drop(node);
            let mut node = fleet.start_on(&dir, 1, Some(at)).expect("not refused");
            assert_eq!(Some(node.engine.vote_floor().is_abstaining()), floor["abstains"].as_bool());
            let name = if view == 16 { "B" } else { "C" };
            if view == 24 {
                node.engine.adopt_embedded_tc(&fleet.tc(16)).expect("TC(16)");
            }
            let votes = both_rounds(&fleet, &mut node, view, name, fleet.prepare_qc(8, P));
            let wanted = &floor[format!("votes_in_view_{view}")];
            assert_eq!([votes.0 as u64, votes.1 as u64], [&wanted["first_round"], &wanted["second_round"]].map(|n| n.as_u64().expect("a count")), "floor {at}, view {view}");
        }
    }
}

/// The seventh vector: a member that does not abstain keeps the lock of
/// view 16 when it runs on into view 24.
#[test]
fn a_running_member_with_a_lock_keeps_it() {
    let vector = late_floor_vector("a_running_member_with_a_lock_keeps_it");
    for (number, case) in vector["steps"].as_array().expect("steps").last().expect("a step")["cases"].as_array().expect("cases").iter().enumerate() {
        let fleet = Fleet::new(&format!("keeps-lock-{number}"), Loss::Deleted);
        let mut node = fleet.start_on(&fleet.dir(1), 1, Some(0)).expect("a new chain");
        assert!(!node.engine.vote_floor().is_abstaining());
        node.take_block("P");
        node.engine.adopt_embedded_tc(&fleet.tc(9)).expect("TC(9)");
        if case["votes_for_B"] == true {
            assert!(fleet.offer(&mut node, 16, "B").0, "case {number}: votes B");
        }
        if case["has_block_B"] == true {
            node.take_block("B");
        }
        let prepared = PrepareQC { view: 16, block_hash: block("B"), qc: fleet.prepare_qc(16, block("B")) };
        node.engine.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(prepared))).expect("PrepareQC(16)");
        node.take_block("C");
        node.engine.adopt_embedded_tc(&fleet.tc(16)).expect("TC(16)");
        assert_eq!((node.engine.current_view(), node.engine.locked_qc().view), (24, 16), "case {number}");
        let votes = both_rounds(&fleet, &mut node, 24, "C", fleet.prepare_qc(8, P));
        let wanted = &case["votes_in_view_24"];
        assert_eq!(Some(votes.0 as u64), wanted["first_round"].as_u64(), "case {number}");
        assert!(wanted["second_round_one_of"].as_array().expect("counts").contains(&Value::from(votes.1)), "case {number}: {votes:?}");
        assert_eq!(Some(node.engine.locked_qc().view), case["lock_at_the_end"].as_u64(), "case {number}");
    }
}

fn late_floor_vector(name: &str) -> Value {
    let file = parse(LATE_FLOOR, LATE_FLOOR_SHA);
    file["vectors"].as_array().expect("vectors").iter().find(|v| v["name"] == name).expect("the vector").clone()
}

/// A floor that rises while a vote, a commit vote or an own block is on its
/// way stops it.
#[test]
fn a_higher_floor_stops_what_is_on_its_way() {
    let steps = late_floor_vector("a_higher_floor_stops_what_is_on_its_way")["steps"].as_array().expect("steps").clone();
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
                assert_eq!(votes_in(&mut node, 16), (1, 0), "the vote of the first round, before the floor");
                let prepared = PrepareQC { view: 16, block_hash: b, qc: fleet.prepare_qc(16, b) };
                node.engine.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(prepared))).expect("PrepareQC(16)");
                assert!(node.engine.holds_vote_for_durable(&b), "waits for the block to be durable");
                assert_eq!(node.engine.least_vote_floor(), 17, "the certificate that waits enters 17");
            }
            node.engine.set_vote_floor(at).expect("the right floor");
            for event in [ConsensusEvent::BlockImported(b), ConsensusEvent::BlockDurable(b)] {
                let _ = node.engine.process_event(event);
            }
            assert_eq!(floor["votes_in_view_16"]["first_round"].as_u64(), Some(0));
            assert_eq!(votes_in(&mut node, 16), (0, 0), "floor {at}, round {round}");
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
    assert_eq!(engine.take_collected_floor(3).expect("a floor"), 20);
}

/// Member 1 lost everything and abstains; block P is here, view 24 entered.
fn lost_and_in_view_24(fleet: &Fleet, dir: &Path) -> Node {
    let mut node = fleet.start_on(dir, 1, None).expect("abstains");
    node.take_block("P");
    node.engine.adopt_embedded_tc(&fleet.tc(16)).expect("TC(16)");
    assert_eq!(node.engine.current_view(), 24);
    node
}

fn decide(fleet: &Fleet, view: u64, name: &str) -> ConsensusEvent {
    let commit_qc = fleet.commit_qc(view, block(name));
    let decide = Decide { view, block_hash: block(name), commit_qc, validator_changes_hash: B256::ZERO };
    ConsensusEvent::Message(ConsensusMessage::Decide(decide))
}

/// A collected floor and no commit above it: a proposal above the floor that
/// is otherwise fine gets no vote, running and after a cut at each step in
/// between, and the least floor of the next collection is not forgotten. With
/// the commit and its blocks the abstention ends, and the next proposal gets
/// its votes.
#[test]
fn a_collected_floor_needs_a_commit_above_it_before_any_vote() {
    let fleet = Fleet::new("floor-on-disk", Loss::Deleted);
    let dir = fleet.dir(1);
    let restart = |cut: &str| {
        let copy = fleet.scratch.0.join(cut);
        copy_dir(&dir, &copy);
        fleet.start_on(&copy, 1, None).expect("starts")
    };
    let begins_anew = |cut: &str, least: u64| {
        let mut node = restart(cut);
        assert!(node.engine.vote_floor().is_abstaining(), "{cut}");
        assert_eq!(node.engine.take_collected_floor(1).expect("a floor"), least, "{cut}: the least floor");
    };

    // The floor 30 is above the view: nothing but the record tells of it.
    let mut node = lost_and_in_view_24(&fleet, &dir);
    assert_eq!(node.engine.take_collected_floor(30).expect("a floor"), 30);
    assert_eq!(node.engine.collected_floor(), Some(30));
    begins_anew("after the floor", 30);

    node.engine.adopt_embedded_tc(&fleet.tc(40)).expect("TC(40)");
    let view = node.engine.current_view();
    assert!(view > 32);
    assert_eq!(both_rounds(&fleet, &mut node, view, "C", fleet.prepare_qc(8, P)), (0, 0), "above the floor, no commit yet");
    node.engine.on_timeout().expect("the view timer");
    assert!(node.sent().iter().all(|out| !matches!(out, EngineOutput::BroadcastMessage(_) | EngineOutput::SendToValidator(..))), "nor anything else");
    begins_anew("after the proposal", view + 1);

    // The commit, and its checkpoint without the mark.
    node.engine.process_event(decide(&fleet, view, "C")).expect("the Decide");
    begins_anew("before the checkpoint", view + 1);
    node.store.as_ref().expect("a store").save(&checkpoint_from(&node.engine)).expect("the checkpoint");
    begins_anew("between the checkpoint and the mark", view + 1);
    assert_eq!(node.engine.collected_floor_secured(), Some(30));

    node.save_as_the_node();
    let floor = node.engine.current_view();
    assert_eq!((node.engine.collected_floor(), node.engine.vote_floor().floor()), (None, Some(floor)), "over every view shown");
    let after = restart("after the mark");
    assert_eq!(after.engine.vote_floor(), &n42_h2_consensus::VoteFloor::At(floor));
    assert!(after.engine.locked_qc().view >= view, "with a lock above the collected floor");
    let next = floor + 1;
    node.engine.adopt_verified_qc_and_enter(&fleet.prepare_qc(floor, block("D")), Some(QcDomain::Vote)).expect("the QC");
    assert_eq!(node.engine.current_view(), next);
    assert_eq!(both_rounds(&fleet, &mut node, next, "E", fleet.prepare_qc(floor, block("D"))), (1, 1), "the next one");
}

/// A collected floor that is on the disk is after a restart only the least value
/// of the next one. A commit above it, durable here with its lock, ends nothing
/// until a floor was collected again; then a commit above that one does.
#[test]
fn a_commit_above_the_floor_of_an_earlier_life_ends_nothing() {
    let fleet = Fleet::new("earlier-life", Loss::Deleted);
    let dir = fleet.dir(1);
    let mut node = lost_and_in_view_24(&fleet, &dir);
    assert_eq!(node.engine.take_collected_floor(30).expect("a floor"), 30);
    drop(node);

    let mut node = fleet.start_on(&dir, 1, None).expect("starts");
    assert_eq!(node.engine.vote_floor(), &n42_h2_consensus::VoteFloor::Abstaining);
    node.take_block("P");
    node.take_block("C");
    node.engine.process_event(decide(&fleet, 41, "C")).expect("the Decide");
    node.save_as_the_node();
    assert_eq!(node.engine.vote_floor(), &n42_h2_consensus::VoteFloor::Abstaining);
    assert_eq!(both_rounds(&fleet, &mut node, 42, "D", fleet.prepare_qc(41, block("C"))), (0, 0));

    let least = node.engine.take_collected_floor(1).expect("a floor");
    assert!(least >= 42, "{least}: not below the view entered");
    node.save_as_the_node();
    assert!(node.engine.vote_floor().is_abstaining(), "the commit of view 41 is not above {least}");
}

/// A commit whose block, or a block before it, is not here does not end the
/// abstention on the disk; the block alone does then, without a later commit.
#[test]
fn a_commit_without_its_blocks_does_not_end_it_and_the_blocks_do() {
    for last in ["C", "D"] {
        let mut fleet = Fleet::new(&format!("without-{last}"), Loss::Deleted);
        let on_disk = |fleet: &mut Fleet| {
            let node = fleet.node(1).expect("runs");
            node.save_as_the_node();
            node.store.as_ref().expect("a store").vote_floor().expect("the record")
        };
        fleet.started.insert(1);
        fleet.node(1).expect("abstains").engine.take_collected_floor(32).expect("a floor");
        for name in ["P", "C", "D"].into_iter().filter(|name| *name != last) {
            fleet.node(1).expect("runs").take_block(name);
        }
        let commit = decide(&fleet, 33, "D");
        fleet.node(1).expect("runs").engine.process_event(commit).expect("the Decide");
        assert_eq!(on_disk(&mut fleet), VoteFloorRecord::NoFloor, "{last} is missing");
        fleet.node(1).expect("runs").take_block(last);
        assert_eq!(on_disk(&mut fleet), VoteFloorRecord::Set(34), "{last} came");
    }
}

/// An older floor file under an abstention: a commit above that floor does not
/// end the abstention of a member that has collected none.
#[test]
fn a_commit_above_an_older_floor_ends_no_abstention() {
    let fleet = Fleet::new("older-floor", Loss::Deleted);
    let dir = fleet.dir(1);
    drop(fleet.start_settled(&dir, 1, 2));
    let older = std::fs::read(dir.join("vote-floor.bin")).expect("the older floor");
    std::fs::remove_dir_all(&dir).expect("lost");
    drop(fleet.start_on(&dir, 1, None).expect("abstains"));
    std::fs::write(dir.join("vote-floor.bin"), older).expect("put back");

    let mut node = lost_and_in_view_24(&fleet, &dir);
    node.take_block("C");
    node.engine.process_event(decide(&fleet, 32, "C")).expect("the Decide");
    store_and_check(&mut node);
    drop(node);
    let node = fleet.start_on(&dir, 1, None).expect("starts");
    assert!(node.engine.vote_floor().is_abstaining(), "still without a floor");
}

/// An older settled mark beside a floor file that says "no floor" does not end
/// the abstention.
#[test]
fn an_older_mark_before_any_collection_ends_no_abstention() {
    let fleet = Fleet::new("older-mark-early", Loss::Deleted);
    let (dir, mark) = (fleet.dir(1), fleet.dir(1).join("vote-abstain.bin"));
    let mut node = fleet.start_settled(&dir, 1, 12);
    assert!(fleet.offer(&mut node, 16, "A").0, "votes A in view 16");
    drop(node);
    let older = std::fs::read(&mark).expect("the settled mark");
    std::fs::remove_dir_all(&dir).expect("lost");
    let mut node = fleet.start_on(&dir, 1, None).expect("abstains");
    node.engine.adopt_embedded_tc(&fleet.tc(9)).expect("TC(9)");
    drop(node);
    std::fs::write(&mark, older).expect("put back");

    let mut node = fleet.start_on(&dir, 1, None).expect("starts");
    assert_eq!(both_rounds(&fleet, &mut node, 16, "B", fleet.prepare_qc(8, P)), (0, 0), "no vote in view 16");
    assert!(node.engine.vote_floor().is_abstaining());
    assert!(node.engine.take_collected_floor(1).expect("a floor") >= 16, "above every view the disk shows");
}

fn store_and_check(node: &mut Node) {
    assert_eq!(node.engine.last_committed_qc().view, 32);
    node.save_as_the_node();
    assert_eq!(node.saved, 32, "the checkpoint is written");
    assert_eq!(node.engine.collected_floor_secured(), None);
}

/// A reader of `vote-floor.bin` that knows the states "no floor" and "settled"
/// only, and refuses any other.
fn two_state_reader(dir: &Path) -> Result<Option<u64>, ()> {
    let raw = std::fs::read(dir.join("vote-floor.bin")).expect("the floor file");
    assert_eq!((raw.len(), &raw[..8]), (21, b"N42VFLR1".as_slice()));
    let floor = u64::from_le_bytes(raw[9..17].try_into().expect("8 bytes"));
    match raw[8] {
        0 if floor == 0 => Ok(None),
        1 => Ok(Some(floor)),
        _ => Err(()),
    }
}

/// Between a collected floor and the commit above it, `vote-floor.bin` alone
/// carries the abstention as well: the mark removed, or an older one put back,
/// does not end it, a loss stays a loss, and a reader that does not know the
/// state refuses the file.
#[test]
fn the_floor_file_alone_keeps_the_abstention_of_a_collected_floor() {
    for (older, lost) in [(false, false), (true, false), (false, true), (true, true)] {
        let what = format!("an older mark {older}, a lost record {lost}");
        let fleet = Fleet::new(&format!("mark-{older}-{lost}"), Loss::Deleted);
        let (dir, mark) = (fleet.dir(1), fleet.dir(1).join("vote-abstain.bin"));
        drop(fleet.start_settled(&dir, 1, 2));
        let settled = std::fs::read(&mark).expect("the settled mark");
        assert_eq!(two_state_reader(&dir), Err(()), "{what}: settled together with its lock");
        if lost {
            std::fs::remove_file(dir.join("vote-log.bin")).expect("lost");
        } else {
            std::fs::remove_dir_all(&dir).expect("a new directory");
        }
        let mut node = lost_and_in_view_24(&fleet, &dir);
        assert_eq!(node.engine.take_collected_floor(30).expect("a floor"), 30);
        drop(node);

        assert_eq!(two_state_reader(&dir), Err(()), "{what}: read without the state");
        if older {
            std::fs::write(&mark, &settled).expect("put back");
        } else {
            std::fs::remove_file(&mark).expect("removed");
        }
        let record = ConsensusStore::open(&dir).expect("open").vote_floor().expect("the record");
        assert_eq!(record, if lost { VoteFloorRecord::Lost(30) } else { VoteFloorRecord::NoFloor }, "{what}");
        let copy = fleet.scratch.0.join("operator");
        copy_dir(&dir, &copy);
        assert_eq!(fleet.start_on(&copy, 1, Some(100)).is_err(), lost, "{what}: an operator's floor");

        let mut node = fleet.start_on(&dir, 1, None).expect("starts");
        assert!(node.engine.vote_floor().is_abstaining(), "{what}");
        assert_eq!(two_state_reader(&dir), Err(()), "{what}: after the restart");
        assert_eq!(node.engine.take_collected_floor(1).expect("a floor"), 30, "{what}: the least floor");
        assert_eq!(two_state_reader(&dir), Err(()), "{what}: after the next collection");
    }
}

/// The member's log on a disk that takes no view entry while the switch is on.
#[derive(Debug)]
struct NoEntries(FileVoteLog, Arc<std::sync::atomic::AtomicBool>);

impl NoEntries {
    fn check(&self) -> n42_h2_consensus::ConsensusResult<()> {
        if self.1.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(n42_h2_consensus::ConsensusError::VoteLogFsync("the disk is full".into()));
        }
        Ok(())
    }
}

impl VoteLogWriter for NoEntries {
    fn record_vote(&self, view: u64, lock: &QuorumCertificate) -> n42_h2_consensus::ConsensusResult<()> {
        self.0.record_vote(view, lock)
    }
    fn record_commit_vote(&self, view: u64, lock: &QuorumCertificate) -> n42_h2_consensus::ConsensusResult<()> {
        self.0.record_commit_vote(view, lock)
    }
    fn record_timeout(&self, view: u64, lock: &QuorumCertificate) -> n42_h2_consensus::ConsensusResult<()> {
        self.0.record_timeout(view, lock)
    }
    fn record_vote_floor(&self, floor: u64) -> n42_h2_consensus::ConsensusResult<()> {
        self.0.record_vote_floor(floor)
    }
    fn record_collected_floor(&self, floor: u64) -> n42_h2_consensus::ConsensusResult<()> {
        self.0.record_collected_floor(floor)
    }
    fn record_view_with_timeouts(&self, view: u64, timeouts: u32) -> n42_h2_consensus::ConsensusResult<()> {
        self.check()?;
        self.0.record_view_with_timeouts(view, timeouts)
    }
    fn record_view_entry_with_timeouts(
        &self,
        view: u64,
        entry: &EntryCertificate,
        domain: QcDomain,
        timeouts: u32,
    ) -> n42_h2_consensus::ConsensusResult<()> {
        self.check()?;
        self.0.record_view_entry_with_timeouts(view, entry, domain, timeouts)
    }
}

/// Member 1 with the collected floor 30 and a saved commit of view 33 whose
/// view entry was not written, so that the lock is below the floor; then
/// `TC(40)`.
fn committed_without_its_entry(fleet: &Fleet, dir: &Path) -> Node {
    let disk_full = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let switch = disk_full.clone();
    let mut node = fleet.start_with(dir, 1, None, |log| Arc::new(NoEntries(log, switch))).expect("abstains");
    node.take_block("P");
    node.engine.adopt_embedded_tc(&fleet.tc(16)).expect("TC(16)");
    assert_eq!(node.engine.take_collected_floor(30).expect("a floor"), 30);
    node.take_block("C");

    disk_full.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = node.engine.process_event(decide(fleet, 33, "C"));
    node.save_as_the_node();
    assert_eq!((node.engine.last_committed_qc().view, node.engine.current_view()), (33, 24), "committed, not entered");
    assert!(node.engine.locked_qc().view < 30);
    disk_full.store(false, std::sync::atomic::Ordering::SeqCst);
    node.engine.adopt_embedded_tc(&fleet.tc(40)).expect("TC(40)");
    node.save_as_the_node();
    node
}

/// The abstention ends only with a lock above the collected floor: a commit
/// above it whose view entry is not written does not end it, a later commit with
/// its entry does.
#[test]
fn a_commit_that_leaves_the_lock_below_the_floor_does_not_end_the_abstention() {
    let fleet = Fleet::new("entry-write-fails", Loss::Deleted);
    let dir = fleet.dir(1);
    let mut node = committed_without_its_entry(&fleet, &dir);

    let copy = fleet.scratch.0.join("restart");
    copy_dir(&dir, &copy);
    let mut after = fleet.start_on(&copy, 1, None).expect("starts");
    after.engine.repair_restart_view().expect("the repair");
    let view = after.engine.current_view();
    assert_eq!(both_rounds(&fleet, &mut after, view, "B", fleet.prepare_qc(8, P)), (0, 0), "no vote for a sibling of the committed block");
    assert!(after.engine.vote_floor().is_abstaining());

    let view = node.engine.current_view();
    node.take_block("D");
    node.engine.process_event(decide(&fleet, view, "D")).expect("the Decide");
    node.save_as_the_node();
    assert_eq!(node.store.as_ref().expect("a store").vote_floor().expect("the record"), VoteFloorRecord::Set(view + 1));
}

/// The committed-head rule by itself, on a member with a settled floor and a
/// lock below its last commit: no vote for a sibling of the committed block.
#[test]
fn the_committed_head_rule_alone_refuses_a_sibling_of_the_last_commit() {
    for (rule, votes) in [(false, (1, 1)), (true, (0, 0))] {
        let fleet = Fleet::new(&format!("entry-write-fails-rule-{rule}"), Loss::Deleted);
        let dir = fleet.dir(1);
        drop(committed_without_its_entry(&fleet, &dir));
        let ended = ConsensusStore::open(&dir).expect("open").vote_log().expect("the log");
        ended.record_vote_floor(30).expect("ended");
        drop(ended);

        let mut after = fleet.start_on(&dir, 1, None).expect("starts");
        assert!(!after.engine.vote_floor().is_abstaining());
        after.engine.repair_restart_view().expect("the repair");
        if rule {
            after.engine.enable_committed_head_rule();
            let (parent, committed) = (P, after.engine.last_committed_qc().clone());
            for (name, number) in [("C", 2), ("B", 2)] {
                after.engine.note_header_link(block(name), number, parent).expect("a link");
            }
            after.engine.note_verified_commit(block("C"), committed).expect("the committed head");
        }
        let view = after.engine.current_view();
        assert_eq!(both_rounds(&fleet, &mut after, view, "B", fleet.prepare_qc(8, P)), votes, "the rule is on: {rule}");
    }
}

/// How member 1 lost its vote record, and what is still there.
#[derive(Clone, Copy, Debug)]
enum LostRecord {
    /// No log, a checkpoint.
    CheckpointLeft,
    /// No log, a floor.
    FloorLeft,
    /// An empty log, a checkpoint that records votes.
    EmptyLog,
}

/// The views of the Timeouts that `node` signs when its view timer runs out.
fn timeouts_in(node: &mut Node) -> Vec<u64> {
    let _ = node.sent();
    node.engine.on_timeout().expect("the view timer");
    let sent = node.sent();
    sent.iter()
        .filter_map(|out| match out {
            EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(timeout)) => Some(timeout.view),
            _ => None,
        })
        .collect()
}

/// Member 1 in view 16, whose leader is another member, and in view 40, which
/// it leads: the votes of both rounds, whether it reserves its own proposal,
/// the proposals it sends, and the views of its Timeouts.
fn what_it_signs(fleet: &Fleet, node: &mut Node) -> (usize, bool, usize, Vec<u64>) {
    if node.engine.current_view() < 16 {
        node.engine.adopt_embedded_tc(&fleet.tc(9)).expect("TC(9)");
    }
    assert_eq!(node.engine.current_view(), 16);
    let (first, second) = both_rounds(fleet, node, 16, "B", fleet.prepare_qc(8, P));
    let mut votes = first + second;
    let mut timeouts = timeouts_in(node);
    node.engine.adopt_embedded_tc(&fleet.tc(33)).expect("TC(33)");
    assert_eq!((node.engine.current_view(), node.engine.current_leader_index()), (40, 1));
    let reserved = node.engine.reserve_proposal().unwrap_or(false);
    let _ = node.sent();
    let parent = node.engine.locked_qc().block_hash;
    node.engine.remember_parent(block("C"), parent);
    let _ = node.engine.process_event(ConsensusEvent::BlockReady(block("C"), None));
    let sent = node.sent();
    let proposals = sent
        .iter()
        .filter(|out| matches!(out, EngineOutput::BroadcastMessage(ConsensusMessage::Proposal(_))))
        .count();
    votes += sent
        .iter()
        .filter(|out| {
            matches!(
                out,
                EngineOutput::BroadcastMessage(ConsensusMessage::Vote(_) | ConsensusMessage::CommitVote(_))
                    | EngineOutput::SendToValidator(_, ConsensusMessage::Vote(_) | ConsensusMessage::CommitVote(_))
            )
        })
        .count();
    timeouts.extend(timeouts_in(node));
    (votes, reserved, proposals, timeouts)
}

/// A member with a lost vote record starts and signs nothing: no vote of either
/// round, no proposal, no Timeout.
#[test]
fn a_member_with_a_lost_record_signs_nothing() {
    // The same steps by a member with a whole record.
    let fleet = Fleet::new("whole-record", Loss::Deleted);
    let mut whole = fleet.start_on(&fleet.dir(1), 1, Some(0)).expect("a new chain");
    assert_eq!(what_it_signs(&fleet, &mut whole), (2, true, 1, vec![16, 40]));

    for lost in [LostRecord::CheckpointLeft, LostRecord::FloorLeft, LostRecord::EmptyLog] {
        let fleet = Fleet::new(&format!("signs-nothing-{lost:?}"), Loss::Deleted);
        let (dir, new) = (fleet.dir(1), fleet.dir(2));
        let mut node = fleet.start_settled(&dir, 1, 2);
        assert!(fleet.offer(&mut node, 16, "A").0, "{lost:?}: a vote before the loss");
        let checkpoint = checkpoint_from(&node.engine);
        assert_eq!(checkpoint.last_voted_view, 16);
        if !matches!(lost, LostRecord::FloorLeft) {
            node.store.as_ref().expect("a store").save(&checkpoint).expect("the checkpoint");
        }
        drop(node);
        let log = dir.join("vote-log.bin");
        std::fs::remove_file(&log).expect("the vote log");
        if !matches!(lost, LostRecord::FloorLeft) {
            for file in ["vote-floor.bin", "vote-abstain.bin"] {
                std::fs::remove_file(dir.join(file)).expect("a floor file");
            }
        }
        if matches!(lost, LostRecord::EmptyLog) {
            drop(fleet.start_on(&new, 1, Some(0)).expect("a new directory"));
            std::fs::copy(new.join("vote-log.bin"), &log).expect("an empty log");
        }

        let mut node = fleet.start_on(&dir, 1, None).expect("starts");
        let record = node.store.as_ref().expect("a store").vote_floor().expect("the record");
        assert!(matches!(record, VoteFloorRecord::Lost(_)), "{lost:?}: {record:?}");
        assert_eq!(what_it_signs(&fleet, &mut node), (0, false, 0, vec![]), "{lost:?}");
    }
}

/// A record of view 16 with a lock of that view, and a restart with a floor of
/// 33, with `--consensus.first-start-head` left in the command and without it:
/// up to the floor no vote but Timeouts, above it votes under the own lock.
#[test]
fn a_floor_beside_the_left_in_flag_binds_and_the_lock_stays() {
    use n42_h2_node::first_start::{FirstStart, FirstStartHead, FirstStartPlan};
    for flag in [true, false] {
        for on_the_lock in [true, false] {
            let fleet = Fleet::new(&format!("left-in-flag-{flag}-{on_the_lock}"), Loss::Deleted);
            let dir = fleet.dir(1);
            let mut node = fleet.start_on(&dir, 1, Some(0)).expect("a new chain");
            node.take_block("P");
            node.engine.adopt_embedded_tc(&fleet.tc(9)).expect("TC(9)");
            assert_eq!(both_rounds(&fleet, &mut node, 16, "A", fleet.prepare_qc(8, P)), (1, 1));
            assert_eq!(node.engine.locked_qc().view, 16);
            drop(node);

            let profile = fleet.blank(1).engine.signing_profile();
            let start = FirstStart {
                head: FirstStartHead { number: 1, hash: P },
                floor: Some(33),
                el_head: (0, B256::ZERO),
                el: ElHead::GENESIS,
                set: &fleet.set,
                profile,
            };
            let mut node = if flag {
                let check = |store: &ConsensusStore| {
                    let first = store.check_first_start(&start)?;
                    assert!(matches!(first, FirstStartPlan::Ignored(_)));
                    Ok::<_, n42_h2_node::first_start::FirstStartError>(first.plan().clone())
                };
                fleet.start_by(&dir, 1, true, check, |log| Arc::new(log)).expect("starts")
            } else {
                fleet.start_on(&dir, 1, Some(33)).expect("starts")
            };
            assert!(!node.engine.vote_floor().is_abstaining());
            assert_eq!((node.engine.current_view(), node.engine.locked_qc().view), (16, 16));
            assert_eq!(timeouts_in(&mut node), [16], "flag {flag}");
            node.take_block("P");
            node.take_block("A");
            node.engine.adopt_embedded_tc(&fleet.tc(16)).expect("TC(16)");
            assert_eq!(both_rounds(&fleet, &mut node, 24, "C", fleet.prepare_qc(16, block("A"))), (0, 0), "flag {flag}");
            assert_eq!(timeouts_in(&mut node), [24], "flag {flag}");
            node.engine.adopt_embedded_tc(&fleet.tc(40)).expect("TC(40)");
            assert_eq!(node.engine.current_view(), 48);
            let lock = node.engine.locked_qc().clone();
            let justify = if on_the_lock { lock } else { fleet.prepare_qc(8, P) };
            let first = both_rounds(&fleet, &mut node, 48, "B", justify).0;
            assert_eq!(first, usize::from(on_the_lock), "flag {flag}, on the lock {on_the_lock}");
        }
    }
}

/// `reporters` answer member 1 in one round: the floor if it is complete.
fn collected_by_member_1(fleet: &mut Fleet, reporters: &mut [&mut Node]) -> Option<u64> {
    let asker = fleet.blank(1).engine;
    let nonce = fleet.next_nonce();
    let mut collector = asker.w0_collector();
    collector.start_round(nonce);
    let mut floor = None;
    for reporter in reporters {
        let Some(body) = reporter.engine.view_report(nonce) else { continue };
        let report = asker.check_view_report(&body, nonce).expect("an honest report counts");
        floor = asker.count_view_report(&mut collector, nonce, &report).or(floor);
    }
    floor.map(|outcome| outcome.floor)
}

/// Member 1 joins view 44 on two Timeouts, of 48 and of 44, signs a Timeout
/// there and loses its record. The others signed in 41 at least, so what they
/// report covers it.
#[test]
fn a_collected_floor_covers_a_view_that_was_joined() {
    let mut fleet = Fleet::new("joined", Loss::Deleted);
    let mut lost = fleet.start_on(&fleet.dir(1), 1, Some(0)).expect("a new chain");
    let qc = fleet.prepare_qc(40, block("A"));
    lost.engine.adopt_verified_qc_and_enter(&qc, Some(QcDomain::Vote)).expect("the QC");
    assert_eq!(lost.engine.current_view(), 41);
    let profile = lost.engine.signing_profile();
    for (sender, view) in [(0u32, 48), (2, 44)] {
        let signature = profile.sign(&fleet.keys[sender as usize], &profile.timeout_message(view));
        let timeout = TimeoutMessage { view, high_qc: fleet.prepare_qc(8, P), sender, signature };
        lost.engine.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout))).expect("a Timeout");
    }
    assert_eq!(lost.engine.current_view(), 44, "the lower of the two");
    if lost.engine.last_voted_view() < 44 {
        assert_eq!(timeouts_in(&mut lost), [44]);
    }
    assert_eq!(lost.engine.last_voted_view(), 44);

    let mut others: Vec<Node> = [0, 2, 3].map(|member| fleet.start_on(&fleet.dir(member), member, Some(0)).expect("a new chain")).into();
    for other in &mut others {
        other.engine.adopt_verified_qc_and_enter(&qc, Some(QcDomain::Vote)).expect("the QC");
        assert_eq!(timeouts_in(other), [41]);
    }
    let mut others: Vec<&mut Node> = others.iter_mut().collect();
    let floor = collected_by_member_1(&mut fleet, &mut others).expect("three reports");
    assert_eq!(floor, 48, "above view 44");
}

/// A member with a floor sends no view report until a certificate leads it to
/// that floor, running and restarted.
#[test]
fn a_member_with_a_floor_reports_nothing_below_it() {
    let mut fleet = Fleet::new("reports-from-its-floor", Loss::Deleted);
    let dir = fleet.dir(2);
    for restarted in [false, true] {
        let mut node = if restarted { fleet.start_on(&dir, 2, None).expect("starts") } else { fleet.start_settled(&dir, 2, 32) };
        assert!(!node.engine.vote_floor().is_abstaining());
        node.engine.adopt_embedded_tc(&fleet.tc(16)).expect("TC(16)");
        assert_eq!(node.engine.current_view(), 24);
        let nonce = fleet.next_nonce();
        assert!(node.engine.view_report(nonce).is_none(), "restarted {restarted}: view 24 is below its floor");
    }
    let mut node = fleet.start_on(&dir, 2, None).expect("starts");
    node.engine.adopt_embedded_tc(&fleet.tc(24)).expect("TC(24)");
    assert_eq!(node.engine.current_view(), 32);
    let nonce = fleet.next_nonce();
    assert!(node.engine.view_report(nonce).is_some(), "its certificate enters the floor");
}

/// All members start new with the floor 1000: until a certificate leads there
/// nobody reports, and a member that loses its record collects no low floor.
#[test]
fn members_that_start_new_with_a_floor_report_nothing_below_it() {
    let mut fleet = Fleet::new("all-new", Loss::Deleted);
    let mut others: Vec<Node> = [0, 2, 3].map(|member| fleet.start_settled(&fleet.dir(member), member, 1000)).into();
    let mut others: Vec<&mut Node> = others.iter_mut().collect();
    assert_eq!(collected_by_member_1(&mut fleet, &mut others), None, "in view 1");
    for other in &mut others {
        other.engine.adopt_embedded_tc(&fleet.tc(9)).expect("TC(9)");
    }
    assert_eq!(collected_by_member_1(&mut fleet, &mut others), None, "in view 16");
    for other in &mut others {
        other.engine.adopt_embedded_tc(&fleet.tc(1000)).expect("TC(1000)");
    }
    assert!(collected_by_member_1(&mut fleet, &mut others).expect("three reports") > 1000);
}

/// The floor that `docs/OPERATOR_FAULTS.md` has the operator work out: N is the
/// highest single value of all members read, so with 10, 10, 10, 10 and 20 it is
/// 28, not the 18 that the view of four of them gives. The member signs again
/// only above it.
#[test]
fn a_floor_worked_out_by_the_recipe_covers_the_last_view() {
    let equal: ([u64; 5], u64) = ([10; 5], 18);
    let unequal = ([10, 10, 10, 10, 20], 28);
    let cases = [
        (equal, 12, false), (equal, 16, false), (equal, 18, false), (equal, 19, true),
        (unequal, 19, false), (unequal, 24, false), (unequal, 28, false), (unequal, 29, true),
    ];
    for ((shown, least), view, ends) in cases {
        let highest = shown.into_iter().max().expect("five others");
        let fleet = Fleet::new(&format!("recipe-{highest}-{view}"), Loss::Deleted);
        let floor = fleet.blank(1).engine.view_after_tc(highest).max(highest + TENURE);
        assert_eq!(floor, least);
        let mut node = fleet.start_on(&fleet.dir(1), 1, Some(floor)).expect("a new directory");
        node.take_block("P");
        node.take_block("C");
        node.engine.process_event(decide(&fleet, view, "C")).expect("the Decide");
        node.save_as_the_node();
        assert_eq!(!node.engine.vote_floor().is_abstaining(), ends, "a commit in view {view}");
        assert!(node.engine.vote_floor().floor().is_some_and(|floor| floor >= least));
    }
}

/// A commit above the floor ends the abstention, and does not where this start
/// may not end it.
#[test]
fn a_held_abstention_has_no_end() {
    for held in [false, true] {
        let fleet = Fleet::new(&format!("held-{held}"), Loss::Deleted);
        let mut node = fleet.start_on(&fleet.dir(1), 1, Some(18)).expect("a new directory");
        if held {
            node.engine.hold_abstention();
        }
        node.take_block("P");
        node.take_block("C");
        node.engine.process_event(decide(&fleet, 19, "C")).expect("the Decide");
        node.save_as_the_node();
        assert_eq!(node.engine.vote_floor().is_abstaining(), held);
    }
}
