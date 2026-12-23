// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM48 design review F1: "an honest node casts votes in increasing view
//! order across restarts, both phases together".
//!
//! The scenario of F1, step 4-5, as a single member sees it: it R1-voted for
//! B in view 15 and holds B; it never timed out 15; it entered 16 on a TC(15)
//! formed by the others and R1-voted (and/or sent a Timeout) there; the
//! checkpoint for 16 never reached the disk, so the persisted view is 15;
//! it crashed. After the restart a Byzantine member sends it PrepareQC(15)
//! for B. A CommitVote(15) here would be a vote in 15 cast after a vote in
//! 16, which is exactly the step F1's conflicting-commit run needs.
//!
//! The restart goes through the real path: `ConsensusStore::open` +
//! `load()` and `ConsensusEngine::with_recovered_state_and_vote_log`, as
//! `h2_validator` builds it. Each case runs twice: with the full vote log
//! (the view-entry record of 16 is durable), and with the view-entry writes
//! lost, so that the only record of view 16 is the vote watermark.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use alloy_primitives::{Address, B256};
use n42_h2_consensus::{
    ConsensusEngine, ConsensusEvent, ConsensusResult, EngineOutput, EpochManager, NoopVoteLog, TimeoutCollector, ValidatorInfo,
    ValidatorSet, VoteCollector, VoteLogWriter, VoteRules,
};
use n42_h2_node::{ConsensusCheckpoint, ConsensusStore, FileVoteLog};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_primitives::consensus::{
    ConsensusMessage, H2V4ChainIdentity, PrepareQC, Proposal, QuorumCertificate, TimeoutCertificate,
};
use tokio::sync::mpsc;

const ID: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 1143, genesis_hash: B256::repeat_byte(0x48) };
const BASE_TIMEOUT_MS: u64 = 60_000;
const MAX_TIMEOUT_MS: u64 = 120_000;
/// The view whose checkpoint is the last one on disk.
const V: u64 = 15;
/// B, voted in view 15 (its PrepareQC is withheld from this member).
const B: B256 = B256::repeat_byte(0xB1);
/// C, a sibling of B proposed in the view after TC(15).
const C: B256 = B256::repeat_byte(0xC1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("n42-f1-vote-order-{name}-{}", std::process::id()));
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

fn keys() -> (Vec<BlsSecretKey>, ValidatorSet) {
    let keys: Vec<BlsSecretKey> = (0..4u8).map(|i| BlsSecretKey::key_gen(&[0x70 + i; 32]).expect("key")).collect();
    let infos: Vec<ValidatorInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: k.public_key(), p2p_peer_id: None })
        .collect();
    (keys, ValidatorSet::new(&infos, 1))
}

fn leader_of(e: &ConsensusEngine, keys: &[BlsSecretKey], view: u64) -> usize {
    let leader = e.leader_public_key_for_view(view).expect("a leader");
    keys.iter().position(|k| k.public_key() == leader).expect("the leader is in the set")
}

/// A member that leads neither view 15 nor the view after TC(15).
fn follower(keys: &[BlsSecretKey], set: &ValidatorSet) -> u32 {
    let (tx, _rx) = mpsc::channel(16);
    let mut probe = ConsensusEngine::new(0, keys[0].clone(), set.clone(), BASE_TIMEOUT_MS, MAX_TIMEOUT_MS, tx);
    probe.enable_h2_v4_signing(ID);
    let leaders = [leader_of(&probe, keys, V), leader_of(&probe, keys, probe.view_after_tc(V))];
    (0..4u32).find(|i| !leaders.contains(&(*i as usize))).expect("a follower of views 15 and 16")
}

/// A prepare-domain QC for `(view, block)` signed by the three members other
/// than `me` (the member under test did not need to be in it).
fn prepare_qc(e: &ConsensusEngine, keys: &[BlsSecretKey], set: &ValidatorSet, me: u32, view: u64, block: B256) -> QuorumCertificate {
    let profile = e.signing_profile();
    let message = profile.vote_message(view, block);
    let mut collector = VoteCollector::new(view, block, set.len());
    for i in (0..4u32).filter(|i| *i != me) {
        collector.add_vote(i, profile.sign(&keys[i as usize], &message)).expect("a vote");
    }
    collector.build_qc_with_profile_message(set, &message, profile).expect("a QC")
}

fn proposal(e: &ConsensusEngine, keys: &[BlsSecretKey], view: u64, block: B256, justify: QuorumCertificate) -> ConsensusMessage {
    let proposer = leader_of(e, keys, view);
    let message = e.signing_profile().proposal_message(view, block, &None);
    ConsensusMessage::Proposal(Proposal {
        view,
        block_hash: block,
        justify_qc: justify,
        proposer: proposer as u32,
        signature: e.signing_profile().sign(&keys[proposer], &message),
        prepare_qc: None,
        tx_root_hash: None,
        validator_changes: None,
    })
}

/// The block's proposal, its import and its durability.
fn deliver(e: &mut ConsensusEngine, keys: &[BlsSecretKey], view: u64, block: B256) -> ConsensusResult<()> {
    let message = proposal(e, keys, view, block, QuorumCertificate::genesis());
    let taken = e.process_event(ConsensusEvent::Message(message));
    hold(e, view, block);
    taken
}

/// This member holds `block` (imported and durable).
fn hold(e: &mut ConsensusEngine, view: u64, block: B256) {
    e.remember_parent(block, B256::ZERO);
    e.remember_header_view(block, view);
    let _ = e.process_event(ConsensusEvent::BlockImported(block));
    let _ = e.process_event(ConsensusEvent::BlockDurable(block));
}

/// TC(view) signed by the three members other than `me`, high QC genesis.
fn tc(e: &ConsensusEngine, keys: &[BlsSecretKey], set: &ValidatorSet, me: u32, view: u64) -> TimeoutCertificate {
    let profile = e.signing_profile();
    let mut collector = TimeoutCollector::new(view, set.len());
    for i in (0..4u32).filter(|i| *i != me) {
        collector
            .add_timeout(i, profile.sign(&keys[i as usize], &profile.timeout_message(view)), QuorumCertificate::genesis())
            .expect("a timeout");
    }
    collector.build_tc_with_profile(set, profile).expect("a TC")
}

fn outputs(rx: &mut mpsc::Receiver<EngineOutput>) -> Vec<EngineOutput> {
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

fn is_vote(o: &EngineOutput, block: B256) -> bool {
    matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::Vote(v)) if v.block_hash == block)
        || matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::Vote(v)) if v.block_hash == block)
}

fn is_commit_vote(o: &EngineOutput, view: u64) -> bool {
    matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::CommitVote(v)) if v.view == view)
        || matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::CommitVote(v)) if v.view == view)
}

fn is_timeout(o: &EngineOutput, view: u64) -> bool {
    matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::Timeout(t)) if t.view == view)
        || matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(t)) if t.view == view)
}

/// What this member signed in the view after 15 before it crashed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signed {
    /// An R1 vote for C.
    Vote,
    /// A Timeout.
    Timeout,
    /// An R1 vote for C, then a Timeout.
    Both,
}

/// The file vote log with every view-entry write lost: the record of the
/// view after 15 is only the vote watermark (a stricter crash than any the
/// fsync'd log allows, used to isolate the watermark half of the rule).
#[derive(Debug)]
struct EntryWritesLost(FileVoteLog);

impl VoteLogWriter for EntryWritesLost {
    fn record_vote(&self, view: u64, lock: &QuorumCertificate) -> ConsensusResult<()> {
        self.0.record_vote(view, lock)
    }
    fn record_commit_vote(&self, view: u64, lock: &QuorumCertificate) -> ConsensusResult<()> {
        self.0.record_commit_vote(view, lock)
    }
    fn record_timeout(&self, view: u64, lock: &QuorumCertificate) -> ConsensusResult<()> {
        self.0.record_timeout(view, lock)
    }
    fn record_vote_floor(&self, floor: u64) -> ConsensusResult<()> {
        self.0.record_vote_floor(floor)
    }
    fn record_collected_floor(&self, floor: u64) -> ConsensusResult<()> {
        self.0.record_collected_floor(floor)
    }
    // record_view and every entry write keep the trait's no-op default.
}

fn configure(e: &mut ConsensusEngine, rules: VoteRules) {
    e.enable_h2_v4_signing(ID);
    e.set_vote_rules(rules);
}

/// The first life, up to the crash. Returns the view it signed in after 15.
fn first_life(dir: &Path, keys: &[BlsSecretKey], set: &ValidatorSet, me: u32, rules: VoteRules, signed: Signed, lose_entries: bool) -> u64 {
    let store = ConsensusStore::open(dir).expect("open a fresh store");
    assert_eq!(store.load().expect("load"), None);
    let file_log = store.vote_log().expect("the vote log");
    let vote_log: Arc<dyn VoteLogWriter> =
        if lose_entries { Arc::new(EntryWritesLost(file_log)) } else { Arc::new(file_log) };
    let (tx, mut rx) = mpsc::channel(4096);
    // The node runs at view 15 (as resumed from an earlier checkpoint).
    let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
        me,
        keys[me as usize].clone(),
        EpochManager::new(set.clone()),
        BASE_TIMEOUT_MS,
        MAX_TIMEOUT_MS,
        tx,
        V,
        QuorumCertificate::genesis(),
        QuorumCertificate::genesis(),
        0,
        0,
        0,
        vote_log,
    );
    configure(&mut e, rules);
    assert_eq!(e.current_view(), V);

    // View 15: R1 vote for B. Its PrepareQC never reaches this member.
    deliver(&mut e, keys, V, B).expect("B's proposal");
    assert_eq!(outputs(&mut rx).iter().filter(|o| is_vote(o, B)).count(), 1, "{rules:?}: the R1 vote for B in 15");
    assert_eq!(e.last_voted_view(), V);
    // The checkpoint of view 15 reaches the disk (after the vote, as the
    // service writes it).
    store
        .save(&ConsensusCheckpoint {
            view: V,
            locked_qc: QuorumCertificate::genesis(),
            last_committed_qc: QuorumCertificate::genesis(),
            consecutive_timeouts: 0,
            last_voted_view: V,
            last_commit_voted_view: 0,
        })
        .expect("checkpoint at 15");

    // TC(15) from the other three, adopted as a piggybacked certificate:
    // this member never timed 15 out (delivering the Timeouts one by one
    // would make it join at f+1 with its own Timeout(15), E7a).
    let w = e.view_after_tc(V);
    let tc15 = tc(&e, keys, set, me, V);
    assert!(e.adopt_embedded_tc(&tc15).expect("TC(15)"), "{rules:?}: TC(15) entered");
    assert_eq!(e.current_view(), w, "{rules:?}: TC(15) moved the member on");
    assert_eq!(e.last_commit_voted_view(), 0, "{rules:?}: no E7a record for 15");
    let _ = outputs(&mut rx);

    if matches!(signed, Signed::Vote | Signed::Both) {
        // C, a sibling of B (justified by genesis, below no lock).
        deliver(&mut e, keys, w, C).expect("C's proposal");
        assert_eq!(outputs(&mut rx).iter().filter(|o| is_vote(o, C)).count(), 1, "{rules:?}: the R1 vote for C in {w}");
        assert_eq!(e.last_voted_view(), w);
    }
    if matches!(signed, Signed::Timeout | Signed::Both) {
        e.on_timeout().expect("the view times out");
        assert!(outputs(&mut rx).iter().any(|o| is_timeout(o, w)), "{rules:?}: Timeout({w}) sent");
        assert_eq!(e.last_commit_voted_view(), w, "{rules:?}: E7a raised the commit watermark");
    }
    // The checkpoint for w fails to save; the process dies.
    w
}

/// The restart through the real restore path, then PrepareQC(15) for B.
/// Returns (restarted view, commit votes for 15).
fn restart_and_offer(dir: &Path, keys: &[BlsSecretKey], set: &ValidatorSet, me: u32, rules: VoteRules, w: u64, lose_entries: bool) -> (u64, usize) {
    let store = ConsensusStore::open(dir).expect("reopen the store");
    let checkpoint: ConsensusCheckpoint =
        serde_json::from_slice(&std::fs::read(dir.join("consensus-checkpoint.json")).expect("checkpoint")).expect("json");
    assert_eq!(checkpoint.view, V, "{rules:?}: the persisted checkpoint view lags at 15");
    let entered = store.vote_log().expect("the vote log").read_record().expect("record").current_view;
    if lose_entries {
        assert!(entered < w, "{rules:?}: the entry record of {w} is lost (entered {entered})");
    }
    let recovered = store.load().expect("load").expect("a journal");
    assert!(recovered.last_voted_view >= w, "{rules:?}: the log's R1 watermark binds");
    let (tx, mut rx) = mpsc::channel(4096);
    let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
        me,
        keys[me as usize].clone(),
        EpochManager::new(set.clone()),
        BASE_TIMEOUT_MS,
        MAX_TIMEOUT_MS,
        tx,
        recovered.view,
        recovered.locked_qc,
        recovered.last_committed_qc,
        recovered.consecutive_timeouts,
        recovered.last_voted_view,
        recovered.last_commit_voted_view,
        Arc::new(store.vote_log().expect("the vote log")),
    );
    configure(&mut e, rules);
    e.restore_entry_certificates(store.entry_certificates().expect("entries"));
    let restarted_view = e.current_view();
    let _ = outputs(&mut rx);

    // It holds B (imported and durable again after the restart).
    hold(&mut e, V, B);
    let pqc = prepare_qc(&e, keys, set, me, V, B);
    let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: V, block_hash: B, qc: pqc })));
    let commit_votes = outputs(&mut rx).iter().filter(|o| is_commit_vote(o, V)).count();
    assert!(e.last_commit_voted_view() != V, "{rules:?}: no commit-vote record for 15");
    (restarted_view, commit_votes)
}

fn run_case(name: &str, signed: Signed, lose_entries: bool) {
    let (keys, set) = keys();
    let me = follower(&keys, &set);
    for rules in [VoteRules::TODAY, VoteRules::PROFILE1] {
        let dir = TempDir::new(&format!("{name}-{rules:?}"));
        let w = first_life(&dir.0, &keys, &set, me, rules, signed, lose_entries);
        let (view, commit_votes) = restart_and_offer(&dir.0, &keys, &set, me, rules, w, lose_entries);
        println!("F1 {name} {rules:?}: signed {signed:?} in {w}, restarted at view {view}, CommitVote(15) x{commit_votes}");
        assert!(view >= w, "{rules:?}: restarted at {view}, below the view {w} it signed in");
        assert_eq!(commit_votes, 0, "{rules:?}: CommitVote(15) after signing in {w} (F1)");
    }
}

#[test]
fn f1_no_commit_vote_15_after_vote_16_and_lagging_checkpoint() {
    run_case("vote", Signed::Vote, false);
}

#[test]
fn f1_no_commit_vote_15_after_timeout_16_and_lagging_checkpoint() {
    run_case("timeout", Signed::Timeout, false);
}

#[test]
fn f1_no_commit_vote_15_after_vote_and_timeout_16_and_lagging_checkpoint() {
    run_case("both", Signed::Both, false);
}

#[test]
fn f1_no_commit_vote_15_after_vote_16_with_entry_record_lost() {
    run_case("vote-noentry", Signed::Vote, true);
}

#[test]
fn f1_no_commit_vote_15_after_timeout_16_with_entry_record_lost() {
    run_case("timeout-noentry", Signed::Timeout, true);
}

#[test]
fn f1_no_commit_vote_15_after_vote_and_timeout_16_with_entry_record_lost() {
    run_case("both-noentry", Signed::Both, true);
}

/// The engine alone, without the store's restart rule: started at view 15
/// with the R1 watermark at 16 and the commit watermark below 15 -- a state
/// the real restore path never builds (`ConsensusStore::load` resumes at or
/// above both watermarks). This checks whether the engine itself refuses a
/// commit vote below its R1 watermark (AM48 F1's proposed rule 1.5a).
///
/// With 1.5a it does: `may_commit_vote_in` refuses a view below the R1
/// watermark, so the restart view rule is no longer the only guard. The
/// positive control (R1 watermark at 15, the node's own Round-1 vote in the
/// view) runs the same harness and must CommitVote once, so the refusal is
/// not the harness failing to produce a vote at all.
#[test]
fn f1_engine_refuses_commit_vote_below_r1_watermark_without_restart_rule() {
    assert_eq!(engine_alone_commit_votes(V), [1, 1], "control: R1 vote in 15 then PrepareQC(15) commit-votes");
    assert_eq!(engine_alone_commit_votes(16), [0, 0], "R1 vote in 16 then PrepareQC(15): no CommitVote(15)");
}

/// CommitVote(15)s out of an engine restored at view 15 with the R1
/// watermark at `w` and the commit watermark at 0, then given PrepareQC(15),
/// for TODAY and PROFILE1.
fn engine_alone_commit_votes(w: u64) -> [usize; 2] {
    let (keys, set) = keys();
    let me = follower(&keys, &set);
    let mut counts = [0; 2];
    for (slot, rules) in [VoteRules::TODAY, VoteRules::PROFILE1].into_iter().enumerate() {
        let (tx, mut rx) = mpsc::channel(4096);
        let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
            me,
            keys[me as usize].clone(),
            EpochManager::new(set.clone()),
            BASE_TIMEOUT_MS,
            MAX_TIMEOUT_MS,
            tx,
            V,
            QuorumCertificate::genesis(),
            QuorumCertificate::genesis(),
            0,
            w,
            0,
            Arc::new(NoopVoteLog),
        );
        configure(&mut e, rules);
        assert_eq!(e.current_view(), V);
        hold(&mut e, V, B);
        let pqc = prepare_qc(&e, &keys, &set, me, V, B);
        let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: V, block_hash: B, qc: pqc })));
        let commit_votes = outputs(&mut rx).iter().filter(|o| is_commit_vote(o, V)).count();
        println!("F1 engine-only {rules:?}: view {V}, lvv {w}, lcvv 0: CommitVote(15) x{commit_votes}");
        counts[slot] = commit_votes;
    }
    counts
}
