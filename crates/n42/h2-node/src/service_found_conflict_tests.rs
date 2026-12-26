// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Two verified commits on different chains, at the service: the halt is on
//! disk when the call that found them returns, whatever brought the second
//! one; a member started again after it signs nothing, also with the halt file
//! moved away.

use std::sync::Mutex;

use super::net_tests::{catching_up, header_qc, prepare_qc};
use super::*;
use n42_h2_consensus::{ConsensusResult, VoteLogWriter};
use n42_h2_execution::{ChainBlock, ElError, ExecutionLayer};
use n42_h2_primitives::consensus::{
    CommitVote, ConsensusMessage, Decide, EntryCertificate, NewView, PrepareQC, Proposal, QuorumCertificate, TimeoutCertificate,
    TimeoutMessage,
};

/// Every record a member writes before a signature or an entry.
#[derive(Debug, Default)]
struct Records(Mutex<Vec<(&'static str, u64)>>);

impl Records {
    fn note(&self, what: &'static str, view: u64) -> ConsensusResult<()> {
        self.0.lock().expect("records").push((what, view));
        Ok(())
    }
    fn take(&self) -> Vec<(&'static str, u64)> {
        std::mem::take(&mut *self.0.lock().expect("records"))
    }
}

impl VoteLogWriter for Records {
    fn record_vote(&self, view: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        self.note("vote", view)
    }
    fn record_commit_vote(&self, view: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        self.note("commit vote", view)
    }
    fn record_timeout(&self, view: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        self.note("timeout", view)
    }
    fn record_view(&self, view: u64) -> ConsensusResult<()> {
        self.note("view", view)
    }
    fn record_view_entry(&self, view: u64, _: &EntryCertificate) -> ConsensusResult<()> {
        self.note("entry", view)
    }
}

/// A member in view 5 with block 1 committed in view 2 by its rule.
struct Member {
    rig: Rig,
    records: Arc<Records>,
    path: std::path::PathBuf,
    dir: std::path::PathBuf,
    /// Block 1, committed.
    ours: (B256, Header),
    /// Another block 1.
    theirs: (B256, Header),
    /// The lock and the last commit of the checkpoint a restart reads, where
    /// they are not the last ones.
    kept: Option<(QuorumCertificate, QuorumCertificate)>,
}

/// The member of index `me` as a start leaves it: no header and no block here
/// or at the execution layer, the halt file of `dir` read.
async fn started(keys: &[BlsSecretKey], set: &ValidatorSet, me: usize, path: &std::path::Path) -> (Rig, Arc<Records>) {
    let records = Arc::new(Records::default());
    let mut rig = node_in_with_vote_log(keys, set, me, None, records.clone()).await;
    rig.svc = rig.svc.with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1).with_safety_halt_file(path.to_owned());
    (rig, records)
}

async fn member(name: &str, me: usize) -> Member {
    let (keys, set) = keys(4);
    let dir = std::env::temp_dir().join(format!("n42-found-{name}-{me}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let path = crate::safety_halt::evidence_path(&dir);
    let (mut rig, records) = started(&keys, &set, me, &path).await;
    (rig.svc.committed_head_started, rig.svc.layer_patient) = (true, false);
    let (hash, header, _) = block(1, ID.genesis_hash);
    let mut other = header.clone();
    other.timestamp += 1;
    let theirs = (other.hash_slow(), other);
    for (hash, header) in [(hash, &header), (theirs.0, &theirs.1)] {
        rig.svc.engine.note_header_link(hash, 1, header.parent_hash).expect("link");
    }
    let qc = commit_qc(&rig, 2, hash);
    rig.svc.engine.note_verified_commit(hash, qc).expect("commit");
    let tc = tc(&rig, 4, QuorumCertificate::genesis());
    rig.svc.engine.adopt_embedded_tc(&tc).expect("view 5");
    assert_eq!(rig.svc.engine.current_view(), 5);
    while rig.svc.outputs.try_recv().is_ok() {}
    records.take();
    Member { rig, records, path, dir, ours: (hash, header), theirs, kept: None }
}

fn engine_qc(wire: &[u8]) -> QuorumCertificate {
    let decoded = n42_h2_wire::h2_wire::decode_h2_qc(wire).expect("a QC");
    wire_bridge::qc_to_engine(&decoded, 4, "test").expect("an engine QC")
}

fn commit_qc(rig: &Rig, view: u64, block: B256) -> QuorumCertificate {
    engine_qc(&header_qc(&rig.svc, &rig.keys, &[0, 1, 2], view, block, block))
}

fn decide(qc: QuorumCertificate) -> ConsensusMessage {
    ConsensusMessage::Decide(Decide { view: qc.view, block_hash: qc.block_hash, commit_qc: qc, validator_changes_hash: B256::ZERO })
}

fn timeout(rig: &Rig, view: u64, sender: u32, high_qc: QuorumCertificate) -> ConsensusMessage {
    let profile = rig.svc.engine.signing_profile();
    let signature = profile.sign(&rig.keys[sender as usize], &profile.timeout_message(view));
    ConsensusMessage::Timeout(TimeoutMessage { view, high_qc, sender, signature })
}

fn tc(rig: &Rig, view: u64, high_qc: QuorumCertificate) -> TimeoutCertificate {
    let profile = rig.svc.engine.signing_profile();
    let sigs: Vec<_> = (1..4).map(|i| profile.sign(&rig.keys[i], &profile.timeout_message(view))).collect();
    let refs: Vec<_> = sigs.iter().collect();
    TimeoutCertificate {
        view,
        aggregate_signature: n42_h2_primitives::bls::AggregateSignature::aggregate(&refs).expect("aggregate"),
        signers: [false, true, true, true].into_iter().collect(),
        high_qc,
    }
}

fn new_view(rig: &Rig, view: u64, high_qc: QuorumCertificate) -> ConsensusMessage {
    let profile = rig.svc.engine.signing_profile();
    let leader = rig.svc.engine.leader_of_view(view);
    let signature = profile.sign(&rig.keys[leader as usize], &profile.new_view_message(view));
    ConsensusMessage::NewView(NewView { view, timeout_cert: tc(rig, view - 1, high_qc), leader, signature })
}

fn proposal(rig: &Rig, view: u64, block_hash: B256, justify_qc: QuorumCertificate) -> ConsensusMessage {
    let profile = rig.svc.engine.signing_profile();
    let proposer = rig.svc.engine.leader_of_view(view);
    let signature = profile.sign(&rig.keys[proposer as usize], &profile.proposal_message(view, block_hash, &None));
    ConsensusMessage::Proposal(Proposal {
        view,
        block_hash,
        justify_qc,
        proposer,
        signature,
        prepare_qc: None,
        tx_root_hash: None,
        validator_changes: None,
    })
}

/// A header naming `qc` as gov5's layout does, at `number` on `parent`.
fn header_with(rig: &Rig, number: u64, parent: B256, view: u64, block: B256) -> (B256, Header) {
    let qc = header_qc(&rig.svc, &rig.keys, &[0, 1, 2], view, block, block);
    let (_, mut header, _) = self::block(number, parent);
    header.extra_data =
        n42_h2_consensus::HeaderExtra { view: view + 1, qc, seal: Some([0; n42_h2_consensus::EXTRA_SEAL_LEN]) }.encode();
    (header.hash_slow(), header)
}

/// The messages signed here that the engine has put out since the last look;
/// another member's Timeout passed on is none.
fn signed(rig: &mut Rig) -> usize {
    let me = rig.svc.engine.my_index();
    std::iter::from_fn(|| rig.svc.outputs.try_recv().ok())
        .filter(|out| match out {
            EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(t))
            | EngineOutput::SendToValidator(_, ConsensusMessage::Timeout(t)) => t.sender == me,
            EngineOutput::BroadcastMessage(_) | EngineOutput::SendToValidator(..) => true,
            _ => false,
        })
        .count()
}

/// The halt with its evidence is on disk, nothing was signed or written for a
/// signature or an entry, and a view request is not answered.
fn assert_found(m: &mut Member, what: &str) {
    assert_eq!(m.records.take(), vec![], "{what}: nothing recorded");
    assert_eq!(m.rig.svc.engine.current_view(), 5, "{what}: no view entered");
    assert_silent(m, what);
}

/// As [`assert_found`] of a member halted before: it follows the views, and
/// writes only that.
fn assert_silent(m: &mut Member, what: &str) {
    let written = m.records.take();
    assert!(written.iter().all(|(kind, _)| *kind == "entry"), "{what}: {written:?}");
    let halt = crate::safety_halt::load(&m.path);
    assert!(halt.is_some_and(|halt| halt.evidence().is_some()), "{what}: on disk when the call returns");
    assert_eq!(m.rig.svc.voting_halted(), Some("commit_conflict"), "{what}");
    assert_eq!(signed(&mut m.rig), 0, "{what}: nothing signed");
    let answer = m.rig.svc.answer_view_report(&PeerId::random(), B256::repeat_byte(0x31));
    assert_eq!(answer, Err(crate::view_reports::NoReply::Halted), "{what}");
}

/// Everything that makes a member sign: a proposal, a Prepare QC, votes, its
/// timer, other members' Timeouts of a past, this and a later view, a view
/// request, its own turn to lead.
async fn provoke(rig: &mut Rig) {
    let view = rig.svc.engine.current_view();
    let (child, header, _) = block(2, B256::repeat_byte(0x61));
    rig.svc.remember_block(child, &header);
    let _ = rig.svc.tell_engine(ConsensusEvent::BlockImported(child));
    let message = proposal(rig, view, child, QuorumCertificate::genesis());
    rig.svc.accept_message(message);
    let qc = engine_qc(&prepare_qc(&rig.svc, &rig.keys, &[0, 1, 2], view, child));
    rig.svc.accept_message(ConsensusMessage::PrepareQC(PrepareQC { view, block_hash: child, qc }));
    let profile = rig.svc.engine.signing_profile();
    for voter in 1..4u32 {
        let signature = profile.sign(&rig.keys[voter as usize], &profile.commit_message(view, child, B256::ZERO));
        rig.svc.accept_message(ConsensusMessage::CommitVote(CommitVote { view, block_hash: child, voter, signature }));
    }
    rig.svc.accept_message(decide(commit_qc(rig, view, child)));
    for (view, sender) in [(1, 1), (view, 1), (view, 2), (view, 3), (view + 3, 1), (view + 3, 2), (view + 3, 3)] {
        let message = timeout(rig, view, sender, QuorumCertificate::genesis());
        rig.svc.accept_message(message);
    }
    let _ = rig.svc.engine.on_timeout();
    let _ = rig.svc.engine.announce_view();
    let _ = rig.svc.tell_engine(ConsensusEvent::BlockReady(child, None));
    within(rig.svc.propose_if_leader(&mut Vec::new())).await.expect("no proposal");
}

type Road = (&'static str, fn(&mut Member));

const ROADS: [Road; 10] = [
    ("the Decide of an earlier view", |m| {
        let qc = commit_qc(&m.rig, 4, m.theirs.0);
        m.rig.svc.accept_message(decide(qc));
    }),
    ("the Decide of a later view", |m| {
        let qc = commit_qc(&m.rig, 9, m.theirs.0);
        m.rig.svc.accept_message(decide(qc));
    }),
    ("a Timeout", |m| {
        let message = timeout(&m.rig, 5, 3, commit_qc(&m.rig, 4, m.theirs.0));
        m.rig.svc.accept_message(message);
    }),
    ("a NewView", |m| {
        let message = new_view(&m.rig, 8, commit_qc(&m.rig, 4, m.theirs.0));
        m.rig.svc.accept_message(message);
    }),
    ("a proposal", |m| {
        let message = proposal(&m.rig, 5, B256::repeat_byte(0x33), commit_qc(&m.rig, 4, m.theirs.0));
        m.rig.svc.accept_message(message);
    }),
    ("a view certificate", |m| {
        let (tx, _outputs) = mpsc::channel(64);
        let mut peer = n42_h2_consensus::ConsensusEngine::new(
            1,
            m.rig.keys[1].clone(),
            m.rig.svc.engine.epoch_manager().current_validator_set().clone(),
            1_000,
            4_000,
            tx,
        );
        peer.enable_h2_v4_signing(ID);
        let qc = commit_qc(&m.rig, 9, m.theirs.0);
        peer.adopt_verified_qc_and_enter(&qc, Some(QcDomain::Commit(B256::ZERO))).expect("enters 10");
        let body = peer.view_cert_reply(5).expect("a certificate").encode();
        let reply = Ok(n42_h2_net::view_cert::ViewCertResponse::Cert(body));
        let event = TransportEvent::ViewCertFetched { peer: PeerId::random(), view: 5, reply };
        m.rig.svc.handle_transport_event(event).expect("handled");
    }),
    ("the header of a block asked for by hash", |m| {
        let (hash, header) = header_with(&m.rig, 2, m.theirs.0, 9, m.theirs.0);
        m.rig.svc.awaiting_bodies.insert(hash);
        m.rig.svc.remember_block(hash, &header);
    }),
    ("a header only checked", |m| {
        let (_, header) = header_with(&m.rig, 2, m.theirs.0, 4, m.theirs.0);
        assert!(m.rig.svc.check_header_qc(&header).expect("verifies").is_some());
        m.rig.svc.halt_on_found_conflict();
    }),
    ("a pulled block", |m| {
        let qc = commit_qc(&m.rig, 9, m.theirs.0);
        m.rig.svc.note_committed_head_sync(m.theirs.0, &m.theirs.1.clone(), qc);
    }),
    ("the TC beside a message", |m| {
        let tc = tc(&m.rig, 5, commit_qc(&m.rig, 4, m.theirs.0));
        let _ = m.rig.svc.engine.adopt_embedded_tc(&tc);
        // As a message in the same drain finds it.
        let message = timeout(&m.rig, 3, 1, QuorumCertificate::genesis());
        m.rig.svc.accept_message(message);
    }),
];

#[tokio::test]
async fn the_halt_is_on_disk_when_the_call_that_found_it_returns() {
    for (at, (road, give)) in ROADS.into_iter().enumerate() {
        let mut m = member(&format!("road-{at}"), 0).await;
        assert!(crate::safety_halt::load(&m.path).is_none());
        give(&mut m);
        assert_found(&mut m, road);
        provoke(&mut m.rig).await;
        assert_silent(&mut m, road);
        let _ = std::fs::remove_dir_all(&m.dir);
    }
}

/// The stop after a finding and the start after it, in every order that can
/// be: a later commit on this member's own chain before the stop, the first
/// write of the halt failed. No header is here after the start and no peer
/// answers. Whatever asks for a signature gets none, and the vote record is
/// not touched. The same with the halt file moved away: the record beside it
/// halts the start with the same two certificates, and the file is there again.
#[tokio::test]
async fn a_member_started_after_a_finding_signs_nothing_also_when_the_file_is_moved() {
    fn fails(_: &std::path::Path, _: &crate::safety_halt::SafetyEvidence) -> std::io::Result<()> {
        Err(std::io::Error::other("injected"))
    }
    for me in 0..4 {
        for (later_commit, first_write_fails) in [(false, false), (true, false), (false, true), (true, true)] {
            let what = format!("member {me}, later commit {later_commit}, first write fails {first_write_fails}");
            let mut m = member("restart", me).await;
            if first_write_fails {
                m.rig.svc = m
                    .rig
                    .svc
                    .with_safety_halt_persist_for_tests(fails)
                    .with_halt_persist_retry_for_tests(Duration::ZERO);
            }
            let qc = commit_qc(&m.rig, 4, m.theirs.0);
            m.rig.svc.accept_message(decide(qc));
            assert!(m.rig.svc.safety_halt().is_some(), "{what}");
            assert_eq!(crate::safety_halt::load(&m.path).is_none(), first_write_fails, "{what}");
            assert!(crate::safety_halt::record_path(&m.path).exists(), "{what}: the record all the same");
            if later_commit {
                let (next, header, _) = block(2, m.ours.0);
                m.rig.svc.remember_block(next, &header);
                let qc = commit_qc(&m.rig, 6, next);
                m.rig.svc.accept_message(decide(qc));
                within(m.rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
            }
            if first_write_fails {
                m.rig.svc = m.rig.svc.with_safety_halt_persist_for_tests(crate::safety_halt::persist);
                m.rig.svc.retry_halt_persist();
            }
            assert_silent(&mut m, &what);

            let keys = m.rig.keys.clone();
            let set = m.rig.svc.engine.epoch_manager().current_validator_set().clone();
            let (path, dir) = (m.path.clone(), m.dir.clone());
            drop(m);
            let found = crate::safety_halt::load(&path);
            assert!(found.as_ref().is_some_and(|halt| halt.evidence().is_some()), "{what}");
            for moved in [false, true, true] {
                let what = format!("{what}, the halt file moved {moved}");
                if moved {
                    std::fs::rename(&path, dir.join("kept.json")).expect("moved");
                }
                let (mut rig, records) = started(&keys, &set, me, &path).await;
                assert_eq!(rig.svc.voting_halted(), Some("commit_conflict"), "{what}: halted before the first step");
                assert_eq!(rig.svc.safety_halt(), found.as_ref(), "{what}: the same two certificates");
                assert_eq!(crate::safety_halt::load(&path), found, "{what}: written again");
                within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
                provoke(&mut rig).await;
                within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
                assert_eq!(signed(&mut rig), 0, "{what}: nothing signed");
                let written = records.take();
                assert!(written.iter().all(|(kind, _)| !kind.contains("vote")), "{what}: {written:?}");
                assert_eq!((rig.svc.engine.last_voted_view(), rig.svc.engine.last_commit_voted_view()), (0, 0), "{what}");
                assert!(rig.svc.outbox.is_empty(), "{what}");
                let answer = rig.svc.answer_view_report(&PeerId::random(), B256::repeat_byte(0x32));
                assert_eq!(answer, Err(crate::view_reports::NoReply::Halted), "{what}");
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// The record cannot be written: an ERROR names it, the halt file is written
/// all the same, the member signs nothing, and the write is tried again.
#[tokio::test]
async fn a_record_that_cannot_be_written_leaves_the_halt_and_its_file() {
    fn fails(_: &std::path::Path, _: &crate::safety_halt::ForkRecord) -> std::io::Result<()> {
        Err(std::io::Error::other("injected"))
    }
    for me in 0..4 {
        let mut m = member("no-record", me).await;
        let record = crate::safety_halt::record_path(&m.path);
        m.rig.svc = m.rig.svc.with_fork_record_persist_for_tests(fails).with_halt_persist_retry_for_tests(Duration::ZERO);
        let qc = commit_qc(&m.rig, 4, m.theirs.0);
        let ((), said) = logged(|| m.rig.svc.accept_message(decide(qc)));
        assert_eq!(said.matches("could not write the fork evidence").count(), 1, "member {me}: {said}");
        assert!(said.contains("fork-evidence.json"), "member {me}: {said}");
        assert!(!record.exists() && m.rig.svc.safety_halt_unpersisted(), "member {me}");
        assert_found(&mut m, "the record is not written");
        provoke(&mut m.rig).await;
        assert_silent(&mut m, "the record is not written");
        m.rig.svc = m.rig.svc.with_fork_record_persist_for_tests(crate::safety_halt::persist_record);
        m.rig.svc.retry_halt_persist();
        assert!(record.exists() && !m.rig.svc.safety_halt_unpersisted(), "member {me}");
        let _ = std::fs::remove_dir_all(&m.dir);
    }
}

/// The record is on the disk before the halt file's write begins.
#[tokio::test]
async fn the_record_is_written_before_the_halt_file() {
    fn after_the_record(path: &std::path::Path, evidence: &crate::safety_halt::SafetyEvidence) -> std::io::Result<()> {
        assert!(crate::safety_halt::record_path(path).exists());
        crate::safety_halt::persist(path, evidence)
    }
    let mut m = member("record-first", 0).await;
    m.rig.svc = m.rig.svc.with_safety_halt_persist_for_tests(after_the_record);
    let qc = commit_qc(&m.rig, 4, m.theirs.0);
    m.rig.svc.accept_message(decide(qc));
    assert_found(&mut m, "both files");
    let _ = std::fs::remove_dir_all(&m.dir);
}

/// What a start does with each state of the two files but both whole: it is
/// halted in all of them, and signs nothing.
#[tokio::test]
async fn a_start_is_halted_by_whatever_is_left_of_the_two_files() {
    let mut m = member("left", 0).await;
    let qc = commit_qc(&m.rig, 4, m.theirs.0);
    m.rig.svc.accept_message(decide(qc));
    let keys = m.rig.keys.clone();
    let set = m.rig.svc.engine.epoch_manager().current_validator_set().clone();
    let (path, dir) = (m.path.clone(), m.dir.clone());
    drop(m);
    let record = crate::safety_halt::record_path(&path);
    let (halt_bytes, record_bytes) = (std::fs::read(&path).expect("the halt"), std::fs::read(&record).expect("the record"));
    let mut foreign: serde_json::Value = serde_json::from_slice(&record_bytes).expect("JSON");
    foreign["holder"]["genesis_hash"] = serde_json::to_value(B256::repeat_byte(0x77)).expect("a hash");
    let foreign = serde_json::to_vec(&foreign).expect("JSON");
    let (whole, cut) = (Some(halt_bytes.as_slice()), Some(b"{".as_slice()));
    for (what, halt, kept, reason, said_so) in [
        ("an older version's halt file alone", whole, None, "conflict", None),
        ("a halt file that is cut, the record whole", cut, Some(record_bytes.as_slice()), "conflict", None),
        ("the record cut, the halt file whole", whole, cut, "conflict", Some("cannot be read or is not this validator's")),
        ("the record cut, no halt file", None, cut, "unreadable", Some("SAFETY HALT")),
        ("another chain's record, no halt file", None, Some(foreign.as_slice()), "foreign", Some("of another chain or validator")),
        ("another chain's record, the halt file whole", whole, Some(foreign.as_slice()), "conflict", Some("cannot be read or is not this validator's")),
    ] {
        for (file, bytes) in [(&path, halt), (&record, kept)] {
            let _ = std::fs::remove_file(file);
            if let Some(bytes) = bytes {
                std::fs::write(file, bytes).expect("written");
            }
        }
        let records = Arc::new(Records::default());
        let mut rig = node_in_with_vote_log(&keys, &set, 0, None, records.clone()).await;
        let (svc, said) = logged(|| rig.svc.with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1).with_safety_halt_file(path.clone()));
        rig.svc = svc;
        assert_eq!(rig.svc.safety_halt().map(|halt| halt.reason()), Some(reason), "{what}");
        assert_eq!(rig.svc.voting_halted(), Some("commit_conflict"), "{what}");
        assert!(said_so.is_none_or(|line| said.contains("ERROR") && said.contains(line)), "{what}: {said}");
        // What was there is not written over; what was missing is written from
        // the other.
        let now = |file: &std::path::Path| std::fs::read(file).ok();
        assert_eq!(now(&path), halt.map(<[u8]>::to_vec), "{what}");
        assert_eq!(now(&record).is_some(), kept.is_some() || reason == "conflict", "{what}");
        assert!(kept.is_none() || now(&record).as_deref() == kept, "{what}");
        provoke(&mut rig).await;
        assert_eq!(signed(&mut rig), 0, "{what}");
        assert!(rig.svc.outbox.is_empty() && records.take().iter().all(|(kind, _)| *kind == "entry"), "{what}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Either file is there and the read itself fails (a directory in its place):
/// whatever the other one says, the start is refused, nothing is signed and
/// nothing written.
#[tokio::test]
async fn a_start_that_cannot_read_either_file_is_refused() {
    let mut m = member("not-read", 0).await;
    let qc = commit_qc(&m.rig, 4, m.theirs.0);
    m.rig.svc.accept_message(decide(qc));
    let keys = m.rig.keys.clone();
    let set = m.rig.svc.engine.epoch_manager().current_validator_set().clone();
    let (path, dir) = (m.path.clone(), m.dir.clone());
    drop(m);
    let record = crate::safety_halt::record_path(&path);
    let whole = [std::fs::read(&path).expect("the halt"), std::fs::read(&record).expect("the record")];
    for (at, other) in [(0, None), (0, Some(1)), (1, None), (1, Some(0))] {
        let files = [&path, &record];
        for file in files {
            let _ = std::fs::remove_file(file);
            let _ = std::fs::remove_dir(file);
        }
        std::fs::create_dir(files[at]).expect("in its place");
        if let Some(other) = other {
            std::fs::write(files[other], &whole[other]).expect("written");
        }
        let (mut rig, records) = started(&keys, &set, 0, &path).await;
        assert!(rig.svc.voting_halted().is_some() && rig.svc.safety_halt().is_none(), "{at} {other:?}");
        provoke(&mut rig).await;
        assert_eq!(signed(&mut rig), 0, "{at} {other:?}");
        assert!(records.take().iter().all(|(kind, _)| *kind == "entry"), "{at} {other:?}");
        let (mut rig, _) = started(&keys, &set, 0, &path).await;
        match rig.svc.step().await {
            Err(crate::ServiceError::Fatal { reason, .. }) => assert_eq!(reason, crate::service::SAFETY_HALT_NOT_READ),
            told => panic!("{at} {other:?}: {told:?}"),
        }
        assert!(files[at].is_dir());
        assert_eq!(files[1 - at].exists(), other.is_some(), "{at} {other:?}: nothing is written");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A halt file that cannot be read, and no record: what is left of the file is
/// kept in the record, which halts the start after the file is moved.
#[tokio::test]
async fn an_unreadable_halt_file_that_is_moved_does_not_free_the_member() {
    let (keys, set) = keys(4);
    for left in [b"{ cut".as_slice(), b"", &[0xff; 70_000]] {
        let dir = std::env::temp_dir().join(format!("n42-found-cut-{}-{}", left.len(), std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let path = crate::safety_halt::evidence_path(&dir);
        std::fs::write(&path, left).expect("written");
        for moved in [false, true] {
            if moved {
                std::fs::rename(&path, dir.join("kept.json")).expect("moved");
            }
            let (mut rig, _) = started(&keys, &set, 0, &path).await;
            assert_eq!(rig.svc.safety_halt().map(|halt| halt.reason()), Some("unreadable"), "moved {moved}");
            provoke(&mut rig).await;
            assert_eq!(signed(&mut rig), 0, "moved {moved}");
        }
        let kept = std::fs::read_to_string(crate::safety_halt::record_path(&path)).expect("the record");
        assert!(kept.contains(&alloy_primitives::hex::encode(&left[..left.len().min(64 * 1024)])));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A pull that ends on a contradiction while a certificate above the view is
/// held and the proposal of the view after it waits: the halt is written
/// first, no view is entered and nothing replayed.
#[tokio::test]
async fn a_pull_that_finds_a_conflict_enters_no_view() {
    let mut m = member("pull", 0).await;
    let high = commit_qc(&m.rig, 9, m.ours.0);
    m.rig.svc.adopt_pulled_qc(&high);
    let message = proposal(&m.rig, 10, B256::repeat_byte(0x44), high);
    catching_up(&mut m.rig, PeerId::random(), 2, 5);
    let ours = crate::sync_safety::Certified {
        hash: m.ours.0,
        number: Some(1),
        qc: commit_qc(&m.rig, 2, m.ours.0),
        origin: crate::sync_safety::Origin::Committed,
    };
    let first = ours.clone();
    let theirs = crate::sync_safety::Certified { hash: m.theirs.0, qc: commit_qc(&m.rig, 3, m.theirs.0), ..ours };
    let halt = crate::sync_safety::SyncHalt { kind: crate::sync_safety::HaltKind::Conflict, first, second: theirs };
    let mut events = Vec::new();
    m.rig.svc.halt_sync(halt, &mut events);
    assert_eq!(events, vec![ServiceEvent::Synced { height: 1, complete: false }], "the pull is ended");
    assert!(m.rig.svc.catch_up.is_none());
    assert_found(&mut m, "a pull");
    m.rig.svc.accept_message(message);
    assert_silent(&mut m, "the proposal after it");
    let _ = std::fs::remove_dir_all(&m.dir);
}

/// A view request handled right after the finding, by an engine call the
/// service has not looked at yet, is not answered, and the halt is written.
#[tokio::test]
async fn a_view_request_in_the_same_drain_finds_the_halt() {
    let mut m = member("report", 0).await;
    let before = m.rig.svc.answer_view_report(&PeerId::random(), B256::repeat_byte(0x30));
    assert!(!matches!(before, Err(crate::view_reports::NoReply::Halted)), "control");
    let qc = commit_qc(&m.rig, 4, m.theirs.0);
    let _ = m.rig.svc.engine.process_event(ConsensusEvent::Message(decide(qc)));
    assert!(m.rig.svc.safety_halt().is_none());
    assert_found_by_report(&mut m);
    let _ = std::fs::remove_dir_all(&m.dir);
}

fn assert_found_by_report(m: &mut Member) {
    let answer = m.rig.svc.answer_view_report(&PeerId::random(), B256::repeat_byte(0x31));
    assert_eq!(answer, Err(crate::view_reports::NoReply::Halted));
    assert_found(m, "a view request");
}

/// The execution layer's row at the old head's height names another block,
/// but the headers from the new head down lead to the old one: votes wait for
/// the headers and there is no halt.
#[tokio::test]
async fn rows_that_contradict_the_headers_never_halt() {
    let mut m = member("rows", 0).await;
    let mut parent = m.ours.0;
    let chain: Vec<_> = (2..=6)
        .map(|number| {
            let (hash, header, _) = block(number, parent);
            parent = hash;
            (hash, header)
        })
        .collect();
    let hold = |rig: &Rig, header: &Header| {
        rig.el.hold_block(ChainBlock { header: header.clone(), transactions: Vec::new(), withdrawals: None });
    };
    for header in std::iter::once(&m.ours.1).chain(chain.iter().map(|(_, header)| header)).chain([&m.theirs.1]) {
        hold(&m.rig, header);
    }
    let (top, child) = (&chain[3], &chain[4]);
    m.rig.svc.remember_block(top.0, &top.1);
    m.rig.svc.remember_block(child.0, &child.1);
    let qc = commit_qc(&m.rig, 4, top.0);
    m.rig.svc.engine.note_verified_commit(top.0, qc).expect("commit");
    assert_eq!(m.rig.svc.engine.committed_head_aside(), vec![(m.ours.0, Some(1))]);
    m.rig.svc.settle_committed_head_aside().await;
    assert!(m.rig.svc.engine.committed_head_apart() && m.rig.svc.safety_halt().is_none());
    assert_ne!(m.rig.svc.engine.committed_head_verdict(child.0), n42_h2_consensus::ChVerdict::Allow, "votes wait");
    for _ in 0..4 {
        m.rig.svc.committed_head_link_miss = None;
        m.rig.svc.fill_committed_head_links().await;
    }
    assert!(m.rig.svc.safety_halt().is_none() && crate::safety_halt::load(&m.path).is_none());
    assert!(m.rig.svc.engine.committed_head_aside().is_empty(), "the headers lead to it");
    assert_eq!(m.rig.svc.engine.committed_head_verdict(child.0), n42_h2_consensus::ChVerdict::Allow);
    let _ = std::fs::remove_dir_all(&m.dir);
}

/// An execution layer whose chain is another one from its second read on.
#[derive(Debug)]
struct Moving {
    first: MockExecutionLayer,
    then: MockExecutionLayer,
    reads: std::sync::atomic::AtomicUsize,
    after: usize,
    /// The reads it answers from the first chain all the same.
    back: &'static [usize],
    /// The reads from here on fail.
    fails: usize,
}

#[async_trait::async_trait]
impl ExecutionLayer for Moving {
    async fn block_by_number(&self, number: u64) -> Result<Option<ChainBlock>, ElError> {
        let read = self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if read >= self.fails {
            return Err(ElError::new("no answer"));
        }
        if read < self.after || self.back.contains(&read) { self.first.block_by_number(number).await } else { self.then.block_by_number(number).await }
    }
    async fn new_payload(&self, _: alloy_rpc_types_engine::ExecutionData) -> Result<alloy_rpc_types_engine::PayloadStatus, ElError> {
        Err(ElError::new("not here"))
    }
    async fn fork_choice_updated(
        &self,
        _: alloy_rpc_types_engine::ForkchoiceState,
    ) -> Result<alloy_rpc_types_engine::ForkchoiceUpdated, ElError> {
        Err(ElError::new("not here"))
    }
    async fn fork_choice_updated_with_attrs(
        &self,
        _: alloy_rpc_types_engine::ForkchoiceState,
        _: PayloadAttributes,
    ) -> Result<alloy_rpc_types_engine::ForkchoiceUpdated, ElError> {
        Err(ElError::new("not here"))
    }
    async fn resolve_payload(
        &self,
        _: alloy_rpc_types_engine::PayloadId,
        _: n42_h2_execution::ResolveKind,
    ) -> Option<Result<n42_h2_execution::BuiltBlock, ElError>> {
        None
    }
}

/// Two rows of two chains say nothing: neither that a commit is on the
/// head's chain nor that it is not. Nor do the rows of a layer that stays on
/// another chain than the head's (after 0 reads).
#[tokio::test]
async fn rows_read_while_the_chain_moves_say_nothing() {
    let layer = |blocks: &[&Header]| {
        let el = MockExecutionLayer::new();
        for header in blocks {
            el.hold_block(ChainBlock { header: (*header).clone(), transactions: Vec::new(), withdrawals: None });
        }
        el
    };
    let (low, low_header, _) = block(1, ID.genesis_hash);
    let mut other = low_header.clone();
    other.timestamp += 1;
    let (top, top_header, _) = block(2, low);
    let (_, other_top, _) = block(2, other.hash_slow());
    for (after, expected) in [(usize::MAX, Some(true)), (1, None), (2, None), (3, None), (4, None), (0, None)] {
        let el = Arc::new(Moving {
            first: layer(&[&low_header, &top_header]),
            then: layer(&[&other, &other_top]),
            reads: std::sync::atomic::AtomicUsize::new(0),
            after,
            back: &[],
            fails: usize::MAX,
        });
        assert_eq!(committed_head::Layer { el, pace: None }.joins((low, 1), (top, 2)).await, expected, "after {after} reads");
    }
    // Alternating replies leave each height stable, but on different chains.
    let (third, third_header, _) = block(3, top);
    let (_, other_third, _) = block(3, other_top.hash_slow());
    let stable = committed_head::Layer { el: Arc::new(layer(&[&low_header, &top_header, &third_header])), pace: None };
    assert_eq!(stable.joins((low, 1), (third, 3)).await, Some(true));
    assert_eq!(stable.joins((other.hash_slow(), 1), (third, 3)).await, Some(false));
    for (back, upper) in [(&[2][..], (top, 2)), (&[2, 4][..], (top, 2)), (&[2, 4][..], (low, 1)), (&[2, 4][..], (third, 3))] {
        let el = Arc::new(Moving {
            first: layer(&[&low_header, &top_header, &third_header]),
            then: layer(&[&other, &other_top, &other_third]),
            reads: std::sync::atomic::AtomicUsize::new(0),
            after: 1,
            back,
            fails: usize::MAX,
        });
        assert_eq!(committed_head::Layer { el, pace: None }.joins((other.hash_slow(), 1), upper).await, None);
    }
    // A read that fails says nothing either, whichever it is; nor does a
    // height the layer has no block at.
    for (fails, gap) in [(0, false), (1, false), (2, false), (3, false), (4, false), (usize::MAX, true)] {
        let el = Arc::new(Moving {
            first: if gap { layer(&[&top_header]) } else { layer(&[&low_header, &top_header]) },
            then: layer(&[]),
            reads: std::sync::atomic::AtomicUsize::new(0),
            after: usize::MAX,
            back: &[],
            fails,
        });
        assert_eq!(committed_head::Layer { el, pace: None }.joins((low, 1), (top, 2)).await, None, "fails from {fails}, gap {gap}");
    }
}

/// Two commits wait for their headers and nobody serves the first one's: the
/// second one's is looked for all the same, and places it.
#[tokio::test]
async fn a_header_nobody_serves_keeps_no_other_back() {
    let mut m = member("turns", 0).await;
    let (second, header, _) = block(2, m.ours.0);
    m.rig.el.hold_block(ChainBlock { header, transactions: Vec::new(), withdrawals: None });
    let first = B256::repeat_byte(0x99);
    for (view, hash) in [(4, first), (3, second)] {
        let qc = commit_qc(&m.rig, view, hash);
        m.rig.svc.engine.note_verified_commit(hash, qc).expect("commit");
    }
    assert_eq!(m.rig.svc.engine.committed_head_missing_links().0, vec![first, second]);
    m.rig.svc.fill_committed_head_links().await;
    let head = n42_h2_consensus::CommittedHead::Known { hash: second, height: 2 };
    assert_eq!(m.rig.svc.committed_head(), head, "the second is placed");
    // Neither served: one question a second, each in its turn.
    let third = B256::repeat_byte(0x9A);
    let qc = commit_qc(&m.rig, 6, third);
    m.rig.svc.engine.note_verified_commit(third, qc).expect("commit");
    m.rig.svc.fill_committed_head_links().await;
    assert_eq!(m.rig.svc.next_missing_link(), None, "within the second");
    let mut asked = Vec::new();
    for _ in 0..4 {
        m.rig.svc.committed_head_link_miss = None;
        let (hash, again) = m.rig.svc.next_missing_link().expect("a turn");
        assert!(again);
        m.rig.svc.link_missed(hash, std::time::Instant::now());
        asked.push(hash);
    }
    assert_eq!(asked, vec![first, third, first, third]);
    let _ = std::fs::remove_dir_all(&m.dir);
}

/// The commit certificate in the header of an imported block counts although
/// the block it names is not here: that block is asked for, and nothing is
/// signed on the lock's chain while a header of that is missing. The first that
/// comes, its own or the lock's chain's, ends that in the halt, on disk when
/// the call returns.
#[tokio::test]
async fn a_commit_named_by_a_header_is_looked_for_and_decides() {
    for own in [true, false] {
        let mut m = member("named", 0).await;
        let block_with_qc = super::committed_head_tests::block_with_qc;
        let missing = block_with_qc(2, m.ours.0, 9, Vec::new());
        let wire = header_qc(&m.rig.svc, &m.rig.keys, &[0, 1, 2], 3, missing.0, missing.0);
        let carrier = block_with_qc(3, missing.0, 4, wire);
        let two = block_with_qc(2, m.ours.0, 2, Vec::new());
        let three = block_with_qc(3, two.0, 4, Vec::new());
        m.rig.svc.remember_block(three.0, &three.1);
        let lock = engine_qc(&prepare_qc(&m.rig.svc, &m.rig.keys, &[0, 1, 2], 4, three.0));
        assert!(m.rig.svc.engine.adopt_qc(&lock));
        m.rig.svc.remember_block(carrier.0, &carrier.1);
        assert!(m.rig.svc.check_header_qc(&carrier.1).expect("verifies").is_some());
        assert!(!m.rig.svc.halt_on_found_conflict());
        let engine = &m.rig.svc.engine;
        assert_eq!(engine.committed_head_pending_commits().iter().map(|(hash, _)| *hash).collect::<Vec<_>>(), vec![missing.0]);
        assert_eq!(engine.commit_not_on_the_locks_chain(), Some((missing.0, 3)));
        assert!(matches!(engine.committed_head_child_verdict(three.0), n42_h2_consensus::ChVerdict::Wait(_)));
        m.rig.svc.committed_head_looked = None;
        m.rig.svc.fill_committed_head_links().await;
        assert_eq!(m.rig.svc.committed_head_unmet, Some((missing.0, 3)), "reported");
        assert!(m.rig.svc.committed_head_missed.contains_key(&missing.0), "looked for");
        assert!(m.rig.svc.safety_halt().is_none());
        // Its own shows it at the height of the block the lock's names below it.
        let comes = if own { &missing } else { &two };
        m.rig.svc.remember_block(comes.0, &comes.1);
        assert!(crate::safety_halt::load(&m.path).is_some_and(|halt| halt.evidence().is_some()), "on disk");
        let _ = std::fs::remove_dir_all(&m.dir);
    }
}

/// A running member, a later commit above a gap: votes on it wait, and the
/// headers of the gap are asked for, again when nobody served them. They show
/// it on the last placed one, and the votes go; or another chain: the halt.
#[tokio::test]
async fn votes_on_a_later_commit_wait_for_the_headers_below_it() {
    for beside in [false, true] {
        let mut m = member(&format!("gap-{beside}"), 0).await;
        let first = if beside { m.theirs.0 } else { m.ours.0 };
        let (two, two_header, _) = block(2, first);
        let (three, three_header, _) = block(3, two);
        let (four, four_header, _) = block(4, three);
        let (five, five_header, _) = block(5, four);
        for (hash, header) in [(four, &four_header), (five, &five_header)] {
            m.rig.svc.remember_block(hash, header);
        }
        let qc = commit_qc(&m.rig, 4, four);
        m.rig.svc.engine.note_verified_commit(four, qc).expect("commit");
        for (hash, header) in [(three, &three_header), (two, &two_header)] {
            assert_eq!(m.rig.svc.next_missing_link(), Some((hash, false)), "{beside}");
            m.rig.svc.committed_head_link_miss = None;
            m.rig.svc.fill_committed_head_links().await;
            m.rig.svc.committed_head_link_miss = None;
            assert_eq!(m.rig.svc.next_missing_link(), Some((hash, true)), "{beside}: again");
            assert!(m.rig.svc.safety_halt().is_none(), "{beside}");
            assert!(matches!(m.rig.svc.engine.committed_head_verdict(five), n42_h2_consensus::ChVerdict::Wait(_)), "{beside}");
            m.rig.svc.remember_block(hash, header);
            m.rig.svc.check_committed_head_conflict();
        }
        assert_eq!(m.rig.svc.safety_halt().is_some(), beside);
        assert_eq!(m.rig.svc.engine.committed_head_verdict(five) == n42_h2_consensus::ChVerdict::Allow, !beside);
        let _ = std::fs::remove_dir_all(&m.dir);
    }
}

/// A header votes wait for and nobody served is asked for again after its
/// second, before the next of those nothing waits for.
#[tokio::test]
async fn headers_nothing_waits_for_come_after_the_missed_ones() {
    let (keys, set) = keys(4);
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, _) = started(&keys, &set, 0, &crate::safety_halt::evidence_path(dir.path())).await;
    let (waited, aside) = (B256::repeat_byte(0x99), B256::repeat_byte(0x9B));
    // The own header of the placed commit a marker names, and a later commit.
    let placed = commit_qc(&rig, 1, aside);
    rig.svc.engine.restore_placed_commit(aside, 1, placed);
    let qc = commit_qc(&rig, 4, waited);
    rig.svc.engine.note_verified_commit(waited, qc).expect("commit");
    assert_eq!(rig.svc.engine.committed_head_missing_links(), (vec![waited], vec![aside]));
    assert_eq!(rig.svc.next_missing_link(), Some((waited, false)));
    rig.svc.link_missed(waited, std::time::Instant::now());
    assert_eq!(rig.svc.next_missing_link(), Some((aside, false)), "within the second");
    rig.svc.committed_head_link_miss = None;
    assert_eq!(rig.svc.next_missing_link(), Some((waited, true)), "after it");
}

#[path = "service_other_chain_tests.rs"]
mod other_chain;
use other_chain::logged;

/// The member 0 on the consensus files of `dir`, in the view they name, block 1
/// committed in view 2 by its rule, as its marker would have it.
async fn on_disk(keys: &[BlsSecretKey], set: &ValidatorSet, dir: &std::path::Path) -> Rig {
    let store = crate::persistence::ConsensusStore::open(dir).expect("store");
    let log: Arc<dyn VoteLogWriter> = Arc::new(store.vote_log().expect("vote log"));
    let mut rig = node_in_with_vote_log(keys, set, 0, None, log.clone()).await;
    if let Some(kept) = store.load().expect("readable") {
        let (tx, rx) = mpsc::channel(256);
        let mut engine = n42_h2_consensus::ConsensusEngine::with_recovered_state_and_vote_log(
            0,
            keys[0].clone(),
            n42_h2_consensus::EpochManager::new(set.clone()),
            1_000,
            4_000,
            tx,
            kept.view,
            kept.locked_qc,
            kept.last_committed_qc,
            kept.consecutive_timeouts,
            kept.last_voted_view,
            kept.last_commit_voted_view,
            log,
        );
        engine.enable_h2_v4_signing(ID);
        engine.set_genesis_block(ID.genesis_hash);
        rig.svc.engine = engine;
        rig.svc.outputs = rx;
    }
    rig.svc = rig.svc.with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1);
    let (hash, header, _) = block(1, ID.genesis_hash);
    rig.svc.engine.note_header_link(hash, 1, header.parent_hash).expect("link");
    let qc = commit_qc(&rig, 2, hash);
    rig.svc.engine.note_verified_commit(hash, qc).expect("commit");
    rig
}

/// The stop of a halted member whose halt is not on the disk yet: that is tried
/// once more, and the lock on the disk stays the one of before.
#[tokio::test]
async fn a_halted_member_writes_its_halt_and_no_lock_at_a_stop() {
    fn fails(_: &std::path::Path, _: &crate::safety_halt::SafetyEvidence) -> std::io::Result<()> {
        Err(std::io::Error::other("injected"))
    }
    let (keys, set) = keys(4);
    let dir = std::env::temp_dir().join(format!("n42-found-stop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let path = crate::safety_halt::evidence_path(&dir);
    let mut rig = on_disk(&keys, &set, &dir).await;
    rig.svc = rig
        .svc
        .with_safety_halt_file(path.clone())
        .with_safety_halt_persist_for_tests(fails)
        .with_halt_persist_retry_for_tests(Duration::from_secs(3_600));
    let (_, mut header, _) = block(1, ID.genesis_hash);
    header.timestamp += 1;
    let theirs = header.hash_slow();
    rig.svc.remember_block(theirs, &header);
    let qc = commit_qc(&rig, 4, theirs);
    rig.svc.accept_message(decide(qc));
    assert!(rig.svc.safety_halt().is_some() && crate::safety_halt::load(&path).is_none());
    assert!(rig.svc.write_lock_at_stop().is_err(), "the disk is still sick");
    rig.svc = rig.svc.with_safety_halt_persist_for_tests(crate::safety_halt::persist);
    rig.svc.write_lock_at_stop().expect("written");
    assert!(crate::safety_halt::load(&path).is_some_and(|halt| halt.evidence().is_some()));
    drop(rig);
    let kept = crate::persistence::ConsensusStore::open(&dir).expect("store").load().expect("readable");
    assert!(kept.is_none_or(|kept| kept.locked_qc.view < 2), "no lock is written");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A commit learned without its header, and then a kill. What was signed after
/// it, of whatever kind, went out with the lock on the disk: the member votes for
/// no block beside that commit. An orderly stop writes the lock too. With
/// nothing signed the member goes on as if it had never heard of the commit, and
/// takes it when it comes again.
#[tokio::test]
async fn a_lock_learned_is_on_the_disk_before_the_next_signature_and_at_a_stop() {
    let (keys, set) = keys(4);
    let known = B256::repeat_byte(0x4b);
    let beside = B256::repeat_byte(0x2b);
    let (one, ..) = block(1, ID.genesis_hash);
    for (last, written) in [("a Timeout", true), ("a view report", true), ("a stop", true), ("nothing", false)] {
        let dir = std::env::temp_dir().join(format!("n42-found-lock-{}-{}", last.len(), std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let mut rig = on_disk(&keys, &set, &dir).await;
        let entered = tc(&rig, 4, QuorumCertificate::genesis());
        rig.svc.engine.adopt_embedded_tc(&entered).expect("view 5");
        let qc = commit_qc(&rig, 4, known);
        rig.svc.engine.note_verified_commit(known, qc.clone()).expect("a commit without its header");
        match last {
            "a Timeout" => rig.svc.engine.on_timeout().expect("a Timeout"),
            "a view report" => assert!(rig.svc.engine.view_report(B256::repeat_byte(1)).is_some(), "a report"),
            "a stop" => rig.svc.write_lock_at_stop().expect("written"),
            _ => {}
        }
        drop(rig);

        let mut rig = on_disk(&keys, &set, &dir).await;
        assert_eq!(rig.svc.engine.persistable_lock().view, if written { 4 } else { 2 }, "{last}");
        let view = (6..10).find(|view| rig.svc.engine.leader_of_view(*view) != 0).expect("a view of another leader");
        let entered = tc(&rig, view - 1, QuorumCertificate::genesis());
        rig.svc.engine.adopt_embedded_tc(&entered).expect("a later view");
        assert_eq!(rig.svc.engine.current_view(), view, "{last}");
        while rig.svc.outputs.try_recv().is_ok() {}
        rig.svc.engine.note_header_link(beside, 2, one).expect("link");
        rig.svc.engine.remember_header_view(beside, view);
        rig.svc.engine.remember_parent(beside, one);
        let message = proposal(&rig, view, beside, commit_qc(&rig, 2, one));
        let _ = rig.svc.engine.process_event(ConsensusEvent::Message(message));
        rig.svc.engine.process_event(ConsensusEvent::BlockImported(beside)).expect("the import");
        rig.svc.engine.process_event(ConsensusEvent::BlockDurable(beside)).expect("durable");
        let votes = std::iter::from_fn(|| rig.svc.outputs.try_recv().ok())
            .filter(|out| matches!(out, EngineOutput::SendToValidator(_, ConsensusMessage::Vote(vote)) if vote.block_hash == beside))
            .count();
        assert_eq!(votes, usize::from(!written), "{last}");
        if !written {
            rig.svc.engine.note_verified_commit(known, qc).expect("the commit again");
            assert!(matches!(rig.svc.engine.committed_head_child_verdict(beside), n42_h2_consensus::ChVerdict::Wait(_)), "held");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
