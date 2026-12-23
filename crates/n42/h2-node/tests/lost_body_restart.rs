// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ruling 49 on a whole set of seven, quorum five: a power cut after
//! a `PrepareQC` and before its block's body was durable anywhere. The QC
//! survives in the entry journal of the members that entered the next view
//! by it (alone, or as the HighQC of a TC); every lock on disk is the block
//! below. The set restarts together and has to commit again. If the QC became
//! the lock again, the next leaders would have to extend a block nobody has.
//! Without a holder of the body this is shown for all seven members in one
//! view, entered by the QC, only: it covers a member's own restart. A restored
//! certificate can still reach other members through view_cert replies and
//! view reports; that sending side is ruling 52 and is not tested here.
//!
//! The opposite form: one member holds the body durably. Then its QC is
//! sent, everybody locks on it, and the block becomes part of the chain.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256};
use alloy_rpc_types_engine::PayloadAttributes;
use n42_h2_consensus::{
    ConsensusEngine, EngineOutput, EpochManager, TimeoutCollector, ValidatorInfo, ValidatorSet, VoteCollector,
    VoteLogWriter,
};
use n42_h2_execution::{ChainBlock, ExecutionLayer, MockExecutionLayer, PersistedHeight};
use n42_h2_net::{H2V4Transport, TransportConfig, TransportEvent};
use n42_h2_node::block_journal::{BlockJournal, JOURNAL_DIR};
use n42_h2_node::persistence::{checkpoint_from, ConsensusCheckpoint, ConsensusStore};
use n42_h2_node::settlement_start::{decide_start, start_driver, StartRetry};
use n42_h2_node::{H2Service, ProposalContext, ServiceEvent};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_primitives::consensus::{EntryCertificate, H2V4ChainIdentity, QcDomain, QuorumCertificate, TimeoutCertificate};
use tokio::sync::mpsc;

const VALIDATORS: usize = 7;
const QUORUM: usize = 5;
/// The view block 1 was committed in: the lock on every disk.
const COMMITTED: u64 = 10;
/// The view of the `PrepareQC` on the lost block.
const LOST: u64 = 20;

/// How a member is in its view after the restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entered {
    /// In `LOST + 1`, by the `PrepareQC` on the lost block.
    ByQc,
    /// In `LOST + 1`, by the TC of `LOST` with that QC as its HighQC.
    ByTc,
    /// Still in `LOST`, by the TC of `LOST - 1` with the committed QC.
    Behind,
}

const fn identity() -> H2V4ChainIdentity {
    H2V4ChainIdentity { chain_id: 98, genesis_hash: B256::repeat_byte(0x44) }
}

fn attributes(context: ProposalContext) -> Option<PayloadAttributes> {
    Some(PayloadAttributes {
        timestamp: 1_700_000_000 + context.view,
        prev_randao: B256::ZERO,
        suggested_fee_recipient: Address::ZERO,
        withdrawals: Some(Vec::new()),
        parent_beacon_block_root: Some(B256::ZERO),
        target_gas_limit: None,
        slot_number: None,
        mobile_registry_root: None,
    })
}

fn validator_keys() -> (Vec<BlsSecretKey>, ValidatorSet) {
    let keys: Vec<BlsSecretKey> = (0..VALIDATORS).map(|_| BlsSecretKey::random().expect("bls keygen")).collect();
    let validators: Vec<ValidatorInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| ValidatorInfo { address: Address::with_last_byte(i as u8 + 1), bls_public_key: key.public_key(), p2p_peer_id: None })
        .collect();
    (keys, ValidatorSet::new(&validators, (VALIDATORS - QUORUM) as u32))
}

/// A QC on `block` at `view` by the first five members, in the commit or vote domain.
fn qc(keys: &[BlsSecretKey], set: &ValidatorSet, view: u64, block: B256, commit: bool) -> QuorumCertificate {
    let mut probe = ConsensusEngine::new(0, keys[0].clone(), set.clone(), 1_000, 4_000, mpsc::channel(1).0);
    probe.enable_h2_v4_signing(identity());
    let profile = probe.signing_profile();
    let message = if commit { profile.commit_message(view, block, B256::ZERO) } else { profile.vote_message(view, block) };
    let mut collector = VoteCollector::new(view, block, set.len());
    for (i, key) in keys.iter().enumerate().take(QUORUM) {
        collector.add_vote(i as u32, profile.sign(key, &message)).expect("a vote");
    }
    collector.build_qc_with_profile_message(set, &message, profile).expect("a QC")
}

/// The header of block `number` on `parent`, as the mock layer builds it.
fn header(number: u64, parent: B256) -> n42_h2_consensus::N42Header {
    let built = MockExecutionLayer::built_block_on(number, parent);
    n42_h2_consensus::N42Header::from(built.execution_data.into_block_raw().expect("raw block").header)
}

/// The TC of `view` by the first five members, all carrying `high`.
fn tc(keys: &[BlsSecretKey], set: &ValidatorSet, view: u64, high: &QuorumCertificate) -> TimeoutCertificate {
    let mut probe = ConsensusEngine::new(0, keys[0].clone(), set.clone(), 1_000, 4_000, mpsc::channel(1).0);
    probe.enable_h2_v4_signing(identity());
    let profile = probe.signing_profile();
    let mut collector = TimeoutCollector::new(view, set.len());
    for (i, key) in keys.iter().enumerate().take(QUORUM) {
        collector.add_timeout(i as u32, profile.sign(key, &profile.timeout_message(view)), high.clone()).expect("a timeout");
    }
    collector.build_tc_with_profile(set, profile).expect("a TC")
}

/// What the power cut left in `dir`: the checkpoint of block 1's commit, the
/// Round-1 vote for the lost block, then the entry of the member's view.
fn after_the_power_cut(dir: &Path, committed: &QuorumCertificate, view: u64, entry: &EntryCertificate) {
    let store = ConsensusStore::open(dir).expect("store");
    let log = store.vote_log().expect("vote log");
    log.record_vote(COMMITTED, committed).expect("vote");
    log.record_commit_vote(COMMITTED, committed).expect("commit vote");
    store
        .save(&ConsensusCheckpoint {
            view: COMMITTED + 1,
            locked_qc: committed.clone(),
            last_committed_qc: committed.clone(),
            consecutive_timeouts: 0,
            last_voted_view: COMMITTED,
            last_commit_voted_view: COMMITTED,
        })
        .expect("checkpoint");
    log.record_vote(LOST, committed).expect("vote");
    let domain = match entry {
        EntryCertificate::Tc(tc) if tc.high_qc == *committed => QcDomain::Commit(B256::ZERO),
        _ => QcDomain::Vote,
    };
    log.record_view_entry_with_domain(view, entry, domain).expect("entry");
}

/// One member started from `dir` as `h2_validator` starts it.
async fn member(
    index: usize,
    key: BlsSecretKey,
    set: &ValidatorSet,
    peers: &[libp2p::Multiaddr],
    dir: &Path,
    el: MockExecutionLayer,
) -> (H2Service<MockExecutionLayer>, libp2p::Multiaddr) {
    let identity = identity();
    let mut config = TransportConfig::new(identity).with_listen_addr("/ip4/127.0.0.1/tcp/0".parse().expect("addr"));
    for peer in peers {
        config = config.with_peer(peer.clone());
    }
    let mut transport = H2V4Transport::new(config).expect("transport");
    let listen = loop {
        match transport.next_event().await {
            Some(TransportEvent::Listening(addr)) => break addr,
            Some(_) => {}
            None => panic!("transport ended before listening"),
        }
    };
    let addr = listen.with(libp2p::multiaddr::Protocol::P2p(*transport.local_peer_id()));

    let store = ConsensusStore::open(dir).expect("store");
    let vote_log: Arc<dyn VoteLogWriter> = Arc::new(store.vote_log().expect("vote log"));
    let r = store.load().expect("a readable store").expect("a journal");
    let committed = r.last_committed_qc.block_hash;
    let (output_tx, output_rx) = mpsc::channel::<EngineOutput>(256);
    let mut engine = ConsensusEngine::with_recovered_state_and_vote_log(
        index as u32,
        key,
        EpochManager::new(set.clone()),
        1_000,
        4_000,
        output_tx,
        r.view,
        r.locked_qc,
        r.last_committed_qc,
        r.consecutive_timeouts,
        r.last_voted_view,
        r.last_commit_voted_view,
        vote_log,
    );
    engine.enable_h2_v4_signing(identity);
    engine.restore_entry_certificates_with_domains(store.entry_certificates_with_domains().expect("entries"));
    engine.repair_restart_view().expect("nothing to repair");
    let entry = engine.journalled_entry().expect("the entry certificate survived the cut");
    assert_eq!(engine.current_view(), entry.view() + 1);

    let start = decide_start(&el, &mut engine, Some(committed), true, Some(dir), StartRetry::default()).await.expect("a start");
    let mut driver = start_driver(el, start.start);
    driver.set_persisted_height(Arc::new(|| PersistedHeight::Known(1)));
    let mut service = H2Service::new(transport, engine, driver, output_rx, VALIDATORS)
        .with_view_reports(true, false)
        .with_view_certs(true)
        // As in committed_head_fleet.rs: the mock layer cannot build profile-1
        // headers, so the committed-head rule runs without the other vote
        // rules. What the restart locks on does not depend on them.
        .with_committed_head_rule_for_tests()
        .with_committed_head_file(n42_h2_consensus::committed_head_marker::marker_path(dir))
        .with_checkpoint(move |engine| store.save(&checkpoint_from(engine)).map_err(|e| e.to_string()))
        .with_payload_attributes(attributes)
        .with_block_journal(BlockJournal::open(dir.join(JOURNAL_DIR)).expect("block journal"));
    service.restore_block_journal().await.expect("restore");
    (service, addr)
}

/// Whether `ancestor` is on the chain of `head`, by parent hash (the mock
/// layer's block at a height is the last one executed, not the canonical one).
async fn descends_from(el: &MockExecutionLayer, head: B256, ancestor: B256) -> bool {
    let mut current = head;
    while current != ancestor {
        match el.block_by_hash(current).await.expect("answers") {
            Some(block) => current = block.header.parent_hash,
            None => return false,
        }
    }
    true
}

/// Restarts the whole set, member `i` in its view by `entered[i]`, with the
/// body durable at `holder` (nobody: `None`). Returns once every member has
/// committed twice, and fails when that takes over a minute; every member
/// then has the lost block below its head exactly when somebody held it.
async fn restarted_set_goes_on(entered: [Entered; VALIDATORS], holder: Option<usize>) {
    let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_test_writer().try_init();
    let (keys, set) = validator_keys();
    let first = header(1, identity().genesis_hash);
    let committed = qc(&keys, &set, COMMITTED, first.hash_slow(), true);
    let mut lost_header = header(2, first.hash_slow());
    lost_header.gas_limit += 1;
    let lost_hash = lost_header.hash_slow();
    let lost_body = n42_h2_net::encode_block_rlp_raw(&lost_header, &[], &[], None);
    let lost = qc(&keys, &set, LOST, lost_hash, false);

    let root = tempfile::tempdir().expect("a dir");
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut handles = Vec::new();
    let mut addrs = Vec::new();
    let mut layers = Vec::new();
    for (index, key) in keys.iter().enumerate() {
        let dir = root.path().join(format!("node{index}"));
        let (view, entry) = match entered[index] {
            Entered::ByQc => (LOST + 1, EntryCertificate::Qc(lost.clone())),
            Entered::ByTc => (LOST + 1, EntryCertificate::Tc(tc(&keys, &set, LOST, &lost))),
            Entered::Behind => (LOST, EntryCertificate::Tc(tc(&keys, &set, LOST - 1, &committed))),
        };
        after_the_power_cut(&dir, &committed, view, &entry);
        if holder == Some(index) {
            let mut journal = BlockJournal::open(dir.join(JOURNAL_DIR)).expect("block journal");
            journal.append(2, lost_hash, first.hash_slow(), &lost_body).expect("append");
        }
        let el = MockExecutionLayer::new();
        el.hold_block(ChainBlock { header: first.clone(), transactions: Vec::new(), withdrawals: None });
        assert!(el.block_by_hash(lost_hash).await.expect("answers").is_none(), "no layer holds the lost block");
        layers.push(el.clone());
        let (mut service, addr) = member(index, key.clone(), &set, &addrs, &dir, el).await;
        let lock = if holder == Some(index) { LOST } else { COMMITTED };
        assert_eq!(service.engine().locked_qc().view, lock, "member {index}: the lock after the restart");
        addrs.push(addr);
        let tx = tx.clone();
        handles.push(tokio::spawn(async move {
            while let Ok(events) = service.step().await {
                for event in events {
                    if tx.send((index, event)).is_err() {
                        return;
                    }
                }
            }
        }));
    }
    drop(tx);

    let mut commits = [0usize; VALIDATORS];
    let mut heads = [B256::ZERO; VALIDATORS];
    let went_on = tokio::time::timeout(Duration::from_secs(60), async {
        while let Some((index, event)) = rx.recv().await {
            if let ServiceEvent::Committed { view, block_hash, .. } = event {
                assert!(view > LOST, "a new view: {view}");
                assert!(holder.is_some() || block_hash != lost_hash);
                commits[index] += 1;
                heads[index] = block_hash;
                if commits.iter().all(|count| *count >= 2) {
                    return true;
                }
            }
        }
        false
    })
    .await;
    for handle in handles {
        handle.abort();
    }
    assert_eq!(went_on, Ok(true), "the set commits again; commits per member {commits:?}");
    for (index, el) in layers.iter().enumerate() {
        assert_eq!(descends_from(el, heads[index], lost_hash).await, holder.is_some(), "member {index}");
    }
}

/// The certificate entries of members 0-2, one view above the others.
const fn three_ahead(by: Entered) -> [Entered; VALIDATORS] {
    [by, by, by, Entered::Behind, Entered::Behind, Entered::Behind, Entered::Behind]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_set_restarted_in_one_view_with_the_body_lost_everywhere_commits_again() {
    restarted_set_goes_on([Entered::ByQc; VALIDATORS], None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_block_commits_when_one_member_holds_its_body() {
    for by in [Entered::ByQc, Entered::ByTc] {
        restarted_set_goes_on(three_ahead(by), Some(1)).await;
    }
}
