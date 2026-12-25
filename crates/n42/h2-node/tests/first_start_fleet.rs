// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Seven members started from one snapshot bundle over loopback, each with its
//! own consensus directory as the bundle's import leaves it and its own mock
//! execution layer at the pivot P. The start is that of `h2_validator`
//! (`n42_h2_node::member_start`). The mock layer cannot build profile 1 headers, so the
//! committed-head rule runs without the other vote rules.
//!
//! * with `--consensus.first-start-head` and the body of P + 1 the chain goes
//!   on above the floor;
//! * without the flag every member abstains and none signs;
//! * three that start new with the flag beside two that go on in their old
//!   directories, two others being off, go on as well, and with the floor alone
//!   those three sign nothing;
//! * where the two that go on hold commits above P + 1, the new ones take those
//!   over, and the last two join later with the floor alone: one chain;
//! * members of that chain that go on and new ones that abstain under a floor
//!   run together, and the new ones sign after a commit above it;
//! * members that all move to new directories with their handover files go on
//!   from the lock in them, also where one file lacks the lock's block;
//! * where the views after P + 1 are void, an old directory that holds blocks of
//!   them does not start with the setting, and beside one that runs without it
//!   the six others go on from P + 1;
//! * members that go on and too many moved ones for a quorum without them do
//!   the same.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use alloy_primitives::{Address, B256};
use alloy_rpc_types_engine::PayloadAttributes;
use n42_h2_consensus::committed_head_marker::{self, Marker};
use n42_h2_consensus::protocol::quorum::ConsensusSigningProfile;
use n42_h2_consensus::{
    ConsensusEngine, ConsensusResult, EngineOutput, N42Header, ValidatorInfo, ValidatorSet, VoidGate, VoidViews, VoteCollector,
    VoteLogWriter,
};
use n42_h2_execution::{ChainBlock, ExecutionLayer, MockExecutionLayer, PersistedHeight};
use n42_h2_net::{H2V4Transport, TransportConfig, TransportEvent};
use n42_h2_node::block_journal::{BlockJournal, JOURNAL_DIR};
use n42_h2_node::cp1_anchor::{encode_anchor_payload, ANCHOR_QC_FILE};
use n42_h2_node::first_start::{journal_next_block, FirstStart, FirstStartHead, NEXT_BLOCK_FILE};
use n42_h2_node::handover::start::HandedBlocks;
use n42_h2_node::handover::{export, Member};
use n42_h2_node::member_start::{self, EngineParts, MemberStart, StartAs};
use n42_h2_node::persistence::{checkpoint_from, ConsensusStore, FileVoteLog, StoreMember};
use n42_h2_node::settlement_start::{decide_start, start_driver, StartRetry};
use n42_h2_node::start_rules::ElHead;
use n42_h2_node::void_views::{write_range, VoidStart};
use n42_h2_node::{FloorStart, H2Service, ProposalContext, ServiceEvent};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_primitives::consensus::{EntryCertificate, H2V4ChainIdentity, QcDomain, QuorumCertificate};
use tokio::sync::mpsc;

const VALIDATORS: usize = 7;
const QUORUM: usize = 5;
/// The pivot P.
const PIVOT: u64 = 4;
/// The view of the `CommitQC` on P + 1.
const V: u64 = 20;
/// The floor all members are given.
const FLOOR: u64 = V + 4;

const fn identity() -> H2V4ChainIdentity {
    H2V4ChainIdentity { chain_id: 99, genesis_hash: B256::repeat_byte(0x45) }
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

/// The replay's output: the chain up to P, and P + 1 with its `CommitQC`.
struct Replay {
    keys: Vec<BlsSecretKey>,
    set: ValidatorSet,
    pivot: N42Header,
    head: FirstStartHead,
    anchor: Vec<u8>,
    /// The same `CommitQC` alone, as the marker holds it.
    commit_qc: Vec<u8>,
    next_block: Vec<u8>,
}

fn replay() -> Replay {
    let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_test_writer().try_init();
    let keys: Vec<BlsSecretKey> = (0..VALIDATORS as u8).map(|i| BlsSecretKey::key_gen(&[i + 1; 32]).expect("key")).collect();
    let validators: Vec<ValidatorInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| ValidatorInfo { address: Address::with_last_byte(i as u8 + 1), bls_public_key: key.public_key(), p2p_peer_id: None })
        .collect();
    let set = ValidatorSet::new(&validators, (VALIDATORS - QUORUM) as u32);

    let mut headers: Vec<N42Header> = Vec::new();
    for number in 1..=PIVOT + 1 {
        let parent = headers.last().map_or(identity().genesis_hash, |header| header.hash_slow());
        let built = MockExecutionLayer::built_block_on(number, parent).execution_data.into_block_raw().expect("raw block");
        let view = V - (PIVOT + 1 - number);
        let sealer = &keys[(view % VALIDATORS as u64) as usize];
        let header = n42_h2_consensus::gov5_h2_header_for_view(N42Header::from(built.header), &[], view, Some(sealer)).expect("a header");
        headers.push(header);
    }
    headers.reverse();
    let hash = headers[0].hash_slow();
    let mut probe = ConsensusEngine::new(0, keys[0].clone(), set.clone(), 1_000, 4_000, mpsc::channel(1).0);
    probe.enable_h2_v4_signing(identity());
    let profile = probe.signing_profile();
    let message = profile.commit_message(V, hash, B256::ZERO);
    let mut collector = VoteCollector::new(V, hash, set.len());
    for (i, key) in keys.iter().enumerate().take(QUORUM) {
        collector.add_vote(i as u32, profile.sign(key, &message)).expect("a vote");
    }
    let qc = collector.build_qc_with_profile_message(&set, &message, profile).expect("a QC");
    let rlps = headers.iter().map(|header| alloy_rlp::encode(header).into()).collect();
    Replay {
        pivot: headers[1].clone(),
        head: FirstStartHead { number: PIVOT + 1, hash },
        commit_qc: n42_h2_wire::h2_wire::encode_h2_qc(&n42_h2_consensus::wire_bridge::qc_to_wire(&qc).expect("wire")).expect("encodes"),
        anchor: encode_anchor_payload(&qc, rlps).expect("payload"),
        next_block: n42_h2_net::encode_block_rlp_raw(&headers[0], &[], &[], None),
        keys,
        set,
    }
}

impl Replay {
    fn member(&self, index: usize) -> Member {
        Member {
            identity: identity(),
            signing: ConsensusSigningProfile::H2V4(identity()),
            validators: self.set.clone(),
            index: index as u32,
            tenure: 1,
            rotate_from: None,
            epoch_length: 0,
            profile1: true,
            frame_blocks: false,
        }
    }

    /// The first `PrepareQC` of `block` in `view`.
    fn prepare_qc(&self, view: u64, block: B256) -> QuorumCertificate {
        let profile = ConsensusSigningProfile::H2V4(identity());
        let message = profile.vote_message(view, block);
        let mut collector = VoteCollector::new(view, block, self.set.len());
        for (i, key) in self.keys.iter().enumerate().take(QUORUM) {
            collector.add_vote(i as u32, profile.sign(key, &message)).expect("a vote");
        }
        collector.build_qc_with_profile_message(&self.set, &message, profile).expect("a QC")
    }

    /// What the bundle's import leaves: the consensus directory, and an
    /// execution layer at P.
    fn import(&self, dir: &Path, body: bool) -> MockExecutionLayer {
        std::fs::create_dir_all(dir).expect("a dir");
        if body {
            std::fs::write(dir.join(NEXT_BLOCK_FILE), &self.next_block).expect("the block");
        }
        std::fs::write(dir.join(ANCHOR_QC_FILE), &self.anchor).expect("the anchor");
        let marker = Marker { hash: self.head.hash, height: Some(self.head.number), qc: self.commit_qc.clone() };
        committed_head_marker::write(&committed_head_marker::marker_path(dir), &marker).expect("the marker");
        let el = MockExecutionLayer::on_genesis(identity().genesis_hash);
        el.hold_block(ChainBlock { header: self.pivot.clone(), transactions: Vec::new(), withdrawals: Some(Vec::new()) });
        el
    }
}

/// The views a member recorded a signature in. A proposal's view is recorded as
/// a Round-1 vote.
#[derive(Debug, Default)]
struct SignedViews {
    votes: Vec<u64>,
    timeouts: Vec<u64>,
}

/// The member's vote log, with what it recorded.
#[derive(Debug)]
struct Signed {
    inner: FileVoteLog,
    views: Views,
}

impl VoteLogWriter for Signed {
    fn record_vote(&self, view: u64, lock: &QuorumCertificate) -> ConsensusResult<()> {
        self.views.lock().expect("views").votes.push(view);
        self.inner.record_vote(view, lock)
    }
    fn record_commit_vote(&self, view: u64, lock: &QuorumCertificate) -> ConsensusResult<()> {
        self.views.lock().expect("views").votes.push(view);
        self.inner.record_commit_vote(view, lock)
    }
    fn record_timeout(&self, view: u64, lock: &QuorumCertificate) -> ConsensusResult<()> {
        self.views.lock().expect("views").timeouts.push(view);
        self.inner.record_timeout(view, lock)
    }
    fn record_view(&self, view: u64) -> ConsensusResult<()> {
        self.inner.record_view(view)
    }
    fn record_lock(&self, lock: &QuorumCertificate) -> ConsensusResult<()> {
        self.inner.record_lock(lock)
    }
    fn record_vote_floor(&self, floor: u64) -> ConsensusResult<()> {
        self.inner.record_vote_floor(floor)
    }
    fn record_collected_floor(&self, floor: u64) -> ConsensusResult<()> {
        self.inner.record_collected_floor(floor)
    }
    fn record_given_floor(&self, floor: u64) -> ConsensusResult<()> {
        self.inner.record_given_floor(floor)
    }
    fn record_handed_floor(&self, floor: u64) -> ConsensusResult<()> {
        self.inner.record_handed_floor(floor)
    }
    fn record_own_key(&self, record: &n42_h2_consensus::OwnKeyRecord) -> ConsensusResult<()> {
        self.inner.record_own_key(record)
    }
    fn record_floor_barred(&self) -> ConsensusResult<()> {
        self.inner.record_floor_barred()
    }
    fn record_view_entry(&self, view: u64, entry: &EntryCertificate) -> ConsensusResult<()> {
        self.inner.record_view_entry(view, entry)
    }
    fn record_view_entry_with_domain(&self, view: u64, entry: &EntryCertificate, domain: QcDomain) -> ConsensusResult<()> {
        self.inner.record_view_entry_with_domain(view, entry, domain)
    }
}

/// How a member is started.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Start {
    /// With the floor and `--consensus.first-start-head`.
    AllNew(u64),
    /// With the floor alone.
    Given(u64),
    /// With the floor and a handover file.
    Handed(u64, PathBuf),
    /// With neither.
    Plain,
}

type Views = Arc<Mutex<SignedViews>>;

/// One member started from `dir` as `h2_validator` starts it, or its refusal.
async fn member(
    replay: &Replay,
    index: usize,
    peers: &[libp2p::Multiaddr],
    dir: &Path,
    el: MockExecutionLayer,
    how: Start,
) -> Result<(H2Service<MockExecutionLayer>, libp2p::Multiaddr, Views, FloorStart), String> {
    member_with(replay, index, peers, dir, el, how, None).await
}

/// [`member`] with `--consensus.void-views`, if it is given or held.
async fn member_with(
    replay: &Replay,
    index: usize,
    peers: &[libp2p::Multiaddr],
    dir: &Path,
    el: MockExecutionLayer,
    how: Start,
    void: Option<VoidViews>,
) -> Result<(H2Service<MockExecutionLayer>, libp2p::Multiaddr, Views, FloorStart), String> {
    let identity = identity();
    let key = replay.keys[index].clone();
    let public = key.public_key();
    let member = StoreMember { key: public.clone(), tenure: 1, rotate_from: None, epoch_length: 0, profile1: true, only_validator: false };
    let store = ConsensusStore::open(dir).expect("store").for_member(member);
    let number = el.latest_block_number().await.expect("answers").expect("a head");
    let block = el.block_by_number(number).await.expect("answers").expect("the head");
    let head = ElHead { number, view: n42_h2_consensus::header_view(&block.header).ok() };
    let mut probe = ConsensusEngine::new(0, key.clone(), replay.set.clone(), 1_000, 4_000, mpsc::channel(1).0);
    probe.enable_h2_v4_signing(identity);
    let handover_member = replay.member(index);
    let (given, first) = match &how {
        Start::AllNew(floor) => (Some(*floor), Some(replay.head)),
        Start::Given(floor) | Start::Handed(floor, _) => (Some(*floor), None),
        Start::Plain => (None, None),
    };
    let void = VoidStart::check(Some(dir), Some(&store), void, given, first.as_ref(), &el).await.map_err(|err| err.to_string())?;
    let sealed;
    let how = match &how {
        Start::Handed(floor, file) => {
            // As `hand_over` names them: `<sealed>.handover/handover.json`.
            sealed = file.parent().expect("a directory").with_extension("");
            StartAs::Handover { member: &handover_member, file, sealed: &sealed, floor: *floor, replacement: None }
        }
        Start::AllNew(floor) => StartAs::AllNew(FirstStart {
            head: replay.head,
            floor: Some(*floor),
            el_head: (number, block.header.hash_slow()),
            el: head,
            set: &replay.set,
            profile: probe.signing_profile(),
        }),
        Start::Given(floor) => StartAs::Plain(Some(*floor)),
        Start::Plain => StartAs::Plain(None),
    };
    let start = MemberStart::check(&store, how, head).map_err(|err| err.to_string())?;
    if let Some(void) = &void {
        write_range(dir, &void.range).expect("written");
    }
    let begun = start.begin(&store, &replay.set, probe.signing_profile(), &handover_member).expect("written");
    let views = Views::default();
    let log: Arc<dyn VoteLogWriter> = Arc::new(Signed { inner: begun.vote_log, views: views.clone() });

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

    let (output_tx, output_rx) = mpsc::channel::<EngineOutput>(256);
    let loaded = begun.loaded;
    let journal_present = loaded.is_some();
    let committed = loaded.as_ref().filter(|r| r.last_committed_qc.view > 0).map(|r| r.last_committed_qc.block_hash);
    let parts = EngineParts {
        index: index as u32,
        key: key.clone(),
        set: replay.set.clone(),
        base_timeout_ms: 1_000,
        max_timeout_ms: 4_000,
        output: output_tx,
    };
    let mut engine = member_start::engine(parts, loaded, log);
    if let Some(void) = &void {
        engine.set_void_views(Arc::new(VoidGate::new(void.range)))?;
    }
    start.set_floor(&mut engine).expect("the floor");
    engine.enable_h2_v4_signing(identity);
    engine.restore_entry_certificates_with_domains(store.entry_certificates_with_domains().expect("entries"));
    engine.repair_restart_view().expect("nothing to repair");

    let begin = decide_start(&el, &mut engine, committed, journal_present, Some(dir), StartRetry::default()).await.expect("a start");
    let anchor = begin.anchor_commit.clone();
    start.take_lock(&mut engine, anchor.is_some()).map_err(|err| err.to_string())?;
    let mut driver = start_driver(el, begin.start);
    // The snapshot is on the disk; the blocks above it are held by the journal.
    driver.set_persisted_height(Arc::new(|| PersistedHeight::Known(PIVOT)));
    let mut service = H2Service::new(transport, engine, driver, output_rx, VALIDATORS);
    if let Some((qc, headers)) = anchor.clone() {
        service = service.with_start_anchor(qc, headers);
    }
    let mut service = service
        .with_view_reports(true, start.plan().floor.abstains(), true)
        .with_view_certs(true)
        .with_committed_head_rule_for_tests()
        .with_committed_head_file(committed_head_marker::marker_path(dir))
        .with_checkpoint(move |engine| store.save(&checkpoint_from(engine)).map_err(|e| e.to_string()))
        .with_gov5_h2_profile(key)
        .with_payload_attributes(attributes)
        .with_void_views(false);
    if service.engine().waits_for_handed_lock() {
        service = service.with_handed_blocks(HandedBlocks::load(dir, &handover_member));
    }
    let mut journal = BlockJournal::open(dir.join(JOURNAL_DIR)).expect("block journal");
    if let Some((qc, _)) = &anchor {
        let floor = service.engine().vote_floor().floor().unwrap_or(0);
        journal_next_block(dir, qc.block_hash, floor, &public, &mut journal)?;
    }
    service = service.with_block_journal(journal);
    service.restore_block_journal().await.expect("restore");
    Ok((service, addr, views, start.plan().floor))
}

type Seen = (usize, u64, B256);

fn run(index: usize, mut service: H2Service<MockExecutionLayer>, tx: mpsc::UnboundedSender<Seen>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok(events) = service.step().await {
            for event in events {
                if let ServiceEvent::Committed { view, block_hash, .. } = event
                    && tx.send((index, view, block_hash)).is_err()
                {
                    return;
                }
            }
        }
    })
}

/// Waits until every member committed twice above `floor`.
async fn commits_above(rx: &mut mpsc::UnboundedReceiver<Seen>, floor: u64) -> [usize; VALIDATORS] {
    let mut commits = [0usize; VALIDATORS];
    let _ = tokio::time::timeout(Duration::from_secs(120), async {
        while let Some((index, view, _)) = rx.recv().await {
            commits[index] += usize::from(view > floor);
            if commits.iter().all(|count| *count >= 2) {
                return;
            }
        }
    })
    .await;
    commits
}

/// The lowest view voted or proposed in.
fn first_vote(views: &Views) -> Option<u64> {
    views.lock().expect("views").votes.iter().copied().min()
}

/// The lowest view signed in at all.
fn first_view(views: &Views) -> Option<u64> {
    let views = views.lock().expect("views");
    views.votes.iter().chain(&views.timeouts).copied().min()
}

/// Seven members, one bundle, one floor and the flag: nobody is ahead and the
/// chain goes on. Then five of them go on in their directories and two are new
/// ones under a floor above the tip: these sign after a commit above it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seven_new_members_go_on_and_later_ones_join_them() {
    let replay = replay();
    let root = tempfile::tempdir().expect("a dir");
    let dirs: Vec<_> = (0..VALIDATORS).map(|i| root.path().join(format!("node{i}"))).collect();
    let mut layers: Vec<_> = dirs.iter().map(|dir| replay.import(dir, true)).collect();

    let (tx, mut rx) = mpsc::unbounded_channel();
    let (mut handles, mut addrs, mut views) = (Vec::new(), Vec::new(), Vec::new());
    for index in 0..VALIDATORS {
        let (service, addr, signed, floor) =
            member(&replay, index, &addrs, &dirs[index], layers[index].clone(), Start::AllNew(FLOOR)).await.expect("starts");
        assert_eq!(floor, FloorStart::Floor(FLOOR));
        assert_eq!((service.engine().current_view(), service.engine().locked_qc().view), (V + 1, V), "member {index}");
        assert!(layers[index].block_by_hash(replay.head.hash).await.expect("answers").is_some(), "member {index} executed P + 1");
        addrs.push(addr);
        views.push(signed);
        handles.push(run(index, service, tx.clone()));
    }
    let commits = commits_above(&mut rx, FLOOR).await;
    for handle in handles {
        handle.abort();
        let _ = handle.await;
    }
    assert!(commits.iter().all(|count| *count >= 2), "the chain goes on; commits per member {commits:?}");
    for (index, signed) in views.iter().enumerate() {
        // Up to the floor the members walk through the views by Timeouts, which
        // sign the view alone.
        assert!(first_vote(signed).is_some_and(|view| view > FLOOR), "member {index} voted at or below the floor: {signed:?}");
    }
    // Members 5 and 6 are new ones of the same bundle. Member 0 is started by
    // the command of its first start.
    let voted = views.iter().flat_map(|signed| signed.lock().expect("views").votes.clone());
    let tip = views.iter().flat_map(|signed| signed.lock().expect("views").timeouts.clone()).chain(voted).max().expect("signatures");
    let later = tip + 6;
    for index in 5..VALIDATORS {
        std::fs::remove_dir_all(&dirs[index]).expect("removed");
        layers[index] = replay.import(&dirs[index], true);
    }
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (mut handles, mut addrs, mut views) = (Vec::new(), Vec::new(), Vec::new());
    for index in 0..VALIDATORS {
        let how = match index {
            0 => Start::AllNew(FLOOR),
            1..5 => Start::Plain,
            _ => Start::Given(later),
        };
        let (service, addr, signed, floor) =
            member(&replay, index, &addrs, &dirs[index], layers[index].clone(), how).await.expect("starts");
        assert_eq!(floor, if index < 5 { FloorStart::Floor(FLOOR) } else { FloorStart::AbstainUnder(later) }, "member {index}");
        addrs.push(addr);
        views.push(signed);
        handles.push(run(index, service, tx.clone()));
    }
    let commits = commits_above(&mut rx, later).await;
    // Their first signature may follow the commit that ends the wait.
    for _ in 0..200 {
        if views[5..].iter().all(|signed| first_view(signed).is_some()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for handle in handles {
        handle.abort();
    }
    assert!(commits.iter().all(|count| *count >= 2), "the mixed set goes on; commits per member {commits:?}");
    for (index, signed) in views.iter().enumerate().skip(5) {
        let first = first_view(signed);
        assert!(first.is_some_and(|view| view > later), "new member {index} signed first in {first:?}, its floor is {later}");
    }
}

/// Seven members with records of their own, all started again by the command of
/// a first start with one floor above every record: nobody waits for another's
/// commit, and the chain goes on above the floor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_that_all_get_one_later_floor_go_on() {
    let replay = replay();
    let root = tempfile::tempdir().expect("a dir");
    let dirs: Vec<_> = (0..VALIDATORS).map(|i| root.path().join(format!("node{i}"))).collect();
    let layers: Vec<_> = dirs.iter().map(|dir| replay.import(dir, true)).collect();
    let mut given = FLOOR;
    for round in 0..2 {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut handles, mut addrs, mut views) = (Vec::new(), Vec::new(), Vec::new());
        for index in 0..VALIDATORS {
            let (service, addr, signed, floor) =
                member(&replay, index, &addrs, &dirs[index], layers[index].clone(), Start::AllNew(given)).await.expect("starts");
            assert_eq!(floor, FloorStart::Floor(given), "round {round}, member {index}");
            addrs.push(addr);
            views.push(signed);
            handles.push(run(index, service, tx.clone()));
        }
        let commits = commits_above(&mut rx, given).await;
        for handle in handles {
            handle.abort();
            let _ = handle.await;
        }
        assert!(commits.iter().all(|count| *count >= 2), "round {round}: commits per member {commits:?}");
        for (index, signed) in views.iter().enumerate() {
            assert!(first_vote(signed).is_some_and(|view| view > given), "round {round}, member {index}: {signed:?}");
        }
        if round == 1 {
            assert!(views.iter().all(|signed| first_view(signed).is_some_and(|view| view <= given)), "Timeouts up to the floor");
        }
        let signed = |signed: &Views| {
            let views = signed.lock().expect("views");
            views.votes.iter().chain(&views.timeouts).copied().max()
        };
        given = views.iter().filter_map(signed).max().expect("signatures") + 6;
    }
}

/// The chain stands at P + 1. Members 0 and 1 go on in their old directories, which
/// show nothing above that block but Timeouts. Members 2, 3 and 4 start in new ones,
/// their old ones being sealed, and 5 and 6 are off. With the flag the five go on,
/// on one chain, and no new member votes at or below its floor. With the floor alone
/// the three sign nothing and nothing is committed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_new_members_beside_two_that_go_on() {
    let replay = replay();
    for flag in [true, false] {
        let root = tempfile::tempdir().expect("a dir");
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut handles, mut addrs, mut views) = (Vec::new(), Vec::new(), Vec::new());
        for index in 0..QUORUM {
            let dir = root.path().join(format!("node{index}"));
            let el = replay.import(&dir, true);
            let goes_on = index < 2;
            if goes_on {
                let lock = replay.prepare_qc(V, replay.head.hash);
                let log = ConsensusStore::open(&dir).expect("store").vote_log().expect("log");
                log.record_view_entry_with_domain(V + 1, &EntryCertificate::Qc(lock.clone()), QcDomain::Vote).expect("entry");
                log.record_commit_vote(V, &lock).expect("commit vote");
                log.record_timeout(V + 2, &lock).expect("timeout");
            }
            let how = if goes_on { Start::Plain } else if flag { Start::AllNew(FLOOR) } else { Start::Given(FLOOR) };
            let (service, addr, signed, floor) = member(&replay, index, &addrs, &dir, el, how).await.expect("starts");
            let expected = if goes_on { FloorStart::None } else if flag { FloorStart::Floor(FLOOR) } else { FloorStart::AbstainUnder(FLOOR) };
            assert_eq!(floor, expected, "member {index}, the flag {flag}");
            addrs.push(addr);
            views.push(signed);
            handles.push(run(index, service, tx.clone()));
        }
        let mut commits = [0usize; QUORUM];
        let mut chain = std::collections::BTreeMap::new();
        let wait = Duration::from_secs(if flag { 120 } else { 15 });
        let _ = tokio::time::timeout(wait, async {
            while let Some((index, view, hash)) = rx.recv().await {
                assert_eq!(*chain.entry(view).or_insert(hash), hash, "one block for each view");
                commits[index] += usize::from(view > V);
                if commits.iter().all(|count| *count >= 3) {
                    return;
                }
            }
        })
        .await;
        for handle in handles {
            assert!(!handle.is_finished(), "a member's task ended");
            handle.abort();
            let _ = handle.await;
        }
        assert_eq!(commits.iter().all(|count| *count >= 3), flag, "commits per member {commits:?}");
        for (index, signed) in views.iter().enumerate().skip(2) {
            if flag {
                assert!(first_vote(signed).is_some_and(|view| view > FLOOR), "member {index} voted at or below the floor: {signed:?}");
            } else {
                assert_eq!((first_view(signed), commits[index]), (None, 0), "member {index} signed: {signed:?}");
            }
        }
        if !flag {
            assert!(views[..2].iter().all(|signed| first_view(signed).is_some()), "the two that go on sign Timeouts");
        }
    }
}

/// The blocks above the pivot from the lowest one up to `tip`, as this layer holds them.
async fn chain_to(layer: &MockExecutionLayer, replay: &Replay, tip: B256) -> Vec<B256> {
    let (mut chain, mut next) = (Vec::new(), tip);
    while next != replay.pivot.hash_slow() {
        let block = layer.block_by_hash(next).await.expect("answers").unwrap_or_else(|| panic!("block {next} is missing"));
        assert!(block.header.number > PIVOT, "{next} is beside the pivot");
        chain.push(next);
        next = block.header.parent_hash;
    }
    chain.reverse();
    chain
}

/// Members 0 and 1 go on in their old directories, which hold commits above the
/// block P + 1 of the bundle: all seven made them. Members 2, 3 and 4 start in new
/// directories from the bundle, with the flag and one floor above every signature.
/// When all five hold commits above that floor, 5 and 6 start in new directories
/// with the floor alone. The last block of the old directories stays on every
/// member's chain, the chain is one, and no certificate names a block beside it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_members_take_over_the_blocks_above_the_bundle_from_those_that_go_on() {
    let replay = replay();
    let root = tempfile::tempdir().expect("a dir");
    let mut dirs: Vec<_> = (0..VALIDATORS).map(|i| root.path().join(format!("old{i}"))).collect();
    let mut layers: Vec<_> = dirs.iter().map(|dir| replay.import(dir, true)).collect();

    // The old set runs on above the bundle's block, and is stopped one after the other.
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (mut handles, mut addrs) = (Vec::new(), Vec::new());
    for index in 0..VALIDATORS {
        let (service, addr, ..) =
            member(&replay, index, &addrs, &dirs[index], layers[index].clone(), Start::AllNew(FLOOR)).await.expect("starts");
        addrs.push(addr);
        handles.push(run(index, service, tx.clone()));
    }
    let commits = commits_above(&mut rx, FLOOR).await;
    assert!(commits.iter().all(|count| *count >= 2), "the old set commits: {commits:?}");
    for index in [4, 3, 2, 6, 5, 1, 0] {
        handles[index].abort();
        let _ = (&mut handles[index]).await;
        if index == 2 {
            // Four are left: what is on its way arrives, nothing new is certified.
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    }

    // What all seven old directories show.
    let (mut signed, mut committed, mut locks) = (0, Vec::new(), Vec::new());
    for dir in &dirs {
        let store = ConsensusStore::open(dir).expect("store");
        let record = store.load().expect("reads").expect("a record");
        signed = signed.max(store.start_evidence().expect("reads").signed).max(record.view);
        committed.push((record.last_committed_qc.view, record.last_committed_qc.block_hash));
        locks.push(record.locked_qc.view);
    }
    let last = *committed.iter().max().expect("seven");
    let last_number = layers[0].block_by_hash(last.1).await.expect("answers").expect("member 0 holds the last commit").header.number;
    assert!(last_number > replay.head.number, "the old directories hold commits above the bundle's block: {committed:?}");
    assert!(locks[..2].iter().all(|lock| *lock >= last.0), "0 and 1 are locked at or above the last commit {last:?}: {locks:?}");
    assert!(locks[2..].iter().all(|lock| *lock <= locks[0].max(locks[1])), "no other lock is higher: {locks:?}");
    let old_chain = chain_to(&layers[0], &replay, last.1).await;
    assert_eq!(chain_to(&layers[1], &replay, last.1).await, old_chain, "0 and 1 hold one chain");
    let floor = signed + 6;

    for index in 2..VALIDATORS {
        dirs[index] = root.path().join(format!("new{index}"));
        layers[index] = replay.import(&dirs[index], true);
    }
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (mut handles, mut addrs, mut views) = (Vec::new(), Vec::new(), Vec::new());
    let mut by_view = std::collections::BTreeMap::new();
    let mut tips = [B256::ZERO; VALIDATORS];
    for (from, to) in [(0, QUORUM), (QUORUM, VALIDATORS)] {
        for index in from..to {
            let (how, expected) = match index {
                0 | 1 => (Start::Plain, FloorStart::Floor(FLOOR)),
                2..QUORUM => (Start::AllNew(floor), FloorStart::Floor(floor)),
                _ => (Start::Given(floor), FloorStart::AbstainUnder(floor)),
            };
            let (service, addr, signed, start) =
                member(&replay, index, &addrs, &dirs[index], layers[index].clone(), how).await.expect("starts");
            assert_eq!(start, expected, "member {index}");
            addrs.push(addr);
            views.push(signed);
            handles.push(run(index, service, tx.clone()));
        }
        let mut commits = vec![0usize; to];
        let _ = tokio::time::timeout(Duration::from_secs(120), async {
            while let Some((index, view, hash)) = rx.recv().await {
                assert_eq!(*by_view.entry(view).or_insert(hash), hash, "one block for each view");
                commits[index] += usize::from(view > floor);
                tips[index] = hash;
                if commits.iter().all(|count| *count >= 3) {
                    return;
                }
            }
        })
        .await;
        assert!(commits.iter().all(|count| *count >= 3), "{to} members run; commits above {floor} per member {commits:?}");
    }
    // The first signature of 5 and 6 may follow the commit that ends their wait.
    for _ in 0..200 {
        if views[QUORUM..].iter().all(|signed| first_view(signed).is_some()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for handle in handles {
        assert!(!handle.is_finished(), "a member's task ended");
        handle.abort();
        let _ = handle.await;
    }

    // One chain, with the old one below it.
    let mut chains = Vec::new();
    for (index, layer) in layers.iter().enumerate() {
        let chain = chain_to(layer, &replay, tips[index]).await;
        assert!(chain.starts_with(&old_chain), "member {index} has another chain than the old directories: {chain:?}");
        chains.push(chain);
    }
    let longest = chains.iter().max_by_key(|chain| chain.len()).expect("seven").clone();
    assert!(chains.iter().all(|chain| longest.starts_with(chain)), "one chain: {chains:?}");
    // Every certificate the members hold names a block of the old chain or one above it.
    let mut certificates = 0;
    for (index, dir) in dirs.iter().enumerate() {
        let store = ConsensusStore::open(dir).expect("store");
        let entries = store.entry_certificates().expect("reads").into_iter().filter_map(|entry| match entry {
            EntryCertificate::Qc(qc) => Some(qc),
            _ => None,
        });
        for qc in entries.chain(store.recorded_locks().expect("reads")).filter(|qc| qc.view > V) {
            let chain = chain_to(&layers[index], &replay, qc.block_hash).await;
            assert!(chain.starts_with(&old_chain) || old_chain.starts_with(&chain), "member {index} holds {qc:?} beside the chain");
            certificates += 1;
        }
    }
    assert!(certificates >= VALIDATORS, "certificates were looked at: {certificates}");
    for (index, signed) in views.iter().enumerate().skip(2) {
        let first = if index < QUORUM { first_vote(signed) } else { first_view(signed) };
        assert!(first.is_some_and(|view| view > floor), "new member {index} signed in {first:?}, its floor is {floor}");
    }
}

/// The same bundle and floor without the flag: every member waits for a commit
/// above its floor and nobody makes one. No signature, and none after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seven_new_members_without_the_flag_are_silent() {
    let replay = replay();
    let root = tempfile::tempdir().expect("a dir");
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (mut handles, mut addrs, mut views) = (Vec::new(), Vec::new(), Vec::new());
    for index in 0..VALIDATORS {
        let dir = root.path().join(format!("node{index}"));
        let el = replay.import(&dir, true);
        let (service, addr, signed, floor) = member(&replay, index, &addrs, &dir, el, Start::Given(FLOOR)).await.expect("starts");
        assert_eq!(floor, FloorStart::AbstainUnder(FLOOR));
        addrs.push(addr);
        views.push(signed);
        handles.push(run(index, service, tx.clone()));
    }
    // More than ten base timeouts.
    tokio::time::sleep(Duration::from_secs(12)).await;
    for handle in handles {
        assert!(!handle.is_finished(), "a member's task ended");
        handle.abort();
        let _ = handle.await;
    }
    assert!(rx.try_recv().is_err(), "nothing was committed");
    assert!(views.iter().all(|signed| first_view(signed).is_none()), "nobody signed: {views:?}");
}

/// Without the body of P + 1 nobody could serve it: each start is refused.
#[tokio::test]
async fn seven_new_members_without_the_body_are_refused() {
    let replay = replay();
    let root = tempfile::tempdir().expect("a dir");
    for index in 0..VALIDATORS {
        let dir = root.path().join(format!("node{index}"));
        let el = replay.import(&dir, false);
        let err = member(&replay, index, &[], &dir, el, Start::AllNew(FLOOR)).await.expect_err("refused");
        assert!(err.contains("without the body of block 5"), "{err}");
        assert!(!dir.join("vote-log.bin").exists() && !dir.join("vote-floor.bin").exists(), "nothing was written");
    }
}

/// Writes the handover file of the sealed directory `dir` and returns its path.
fn hand_over(replay: &Replay, index: usize, dir: &Path) -> PathBuf {
    let log = dir.with_extension("log");
    std::fs::write(&log, format!("validator    : index {index} of {VALIDATORS}\nstate        : /x, fresh\n")).expect("a log");
    let out = dir.with_extension("handover");
    export(dir, &out, &replay.member(index), &[log], 1).expect("a handover file").path
}

/// Seven members stopped with a lock on a block above the committed head, their
/// Round 2 votes sent. All move to new directories of the replay's bundle. The
/// files of two lack the lock's block. The chain goes on from that lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seven_moved_members_go_on_from_their_lock() {
    let replay = replay();
    let root = tempfile::tempdir().expect("a dir");
    let (lock_view, signed_up_to) = (V + 1, V + 2);
    let built = MockExecutionLayer::built_block_on(PIVOT + 2, replay.head.hash).execution_data.into_block_raw().expect("raw block");
    let sealer = &replay.keys[(lock_view % VALIDATORS as u64) as usize];
    let header = n42_h2_consensus::gov5_h2_header_for_view(N42Header::from(built.header), &[], lock_view, Some(sealer)).expect("a header");
    let block = header.hash_slow();
    let body = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
    let lock = replay.prepare_qc(lock_view, block);

    let (tx, mut rx) = mpsc::unbounded_channel();
    let (mut handles, mut addrs, mut views, mut layers) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for index in 0..VALIDATORS {
        let sealed = root.path().join(format!("old{index}"));
        drop(replay.import(&sealed, false));
        let log = ConsensusStore::open(&sealed).expect("store").vote_log().expect("log");
        log.record_view_entry_with_domain(lock_view + 1, &EntryCertificate::Qc(lock.clone()), QcDomain::Vote).expect("entry");
        log.record_commit_vote(lock_view, &lock).expect("commit vote");
        log.record_timeout(signed_up_to, &lock).expect("timeout");
        drop(log);
        if index < 5 {
            let mut journal = BlockJournal::open(sealed.join(JOURNAL_DIR)).expect("journal");
            journal.append(PIVOT + 2, block, replay.head.hash, &body).expect("appended");
        }
        let file = hand_over(&replay, index, &sealed);

        let dir = root.path().join(format!("new{index}"));
        let el = replay.import(&dir, true);
        let (mut service, mut addr, mut signed, floor) =
            member(&replay, index, &addrs, &dir, el.clone(), Start::Handed(FLOOR, file)).await.expect("starts");
        assert_eq!(floor, FloorStart::AbstainUnder(FLOOR));
        if index % 5 == 0 {
            // Stopped before it did anything, and started without the file.
            drop(service);
            let floor;
            (service, addr, signed, floor) = member(&replay, index, &addrs, &dir, el.clone(), Start::Plain).await.expect("starts");
            assert_eq!(floor, FloorStart::AbstainForLock(FLOOR));
        }
        assert_eq!((service.engine().locked_qc().view, service.engine().locked_qc().block_hash), (lock_view, block));
        layers.push(el);
        addrs.push(addr);
        views.push(signed);
        handles.push(run(index, service, tx.clone()));
    }
    let commits = commits_above(&mut rx, FLOOR).await;
    for handle in handles {
        handle.abort();
        let _ = handle.await;
    }
    assert!(commits.iter().all(|count| *count >= 2), "the chain goes on; commits per member {commits:?}");
    for (index, signed) in views.iter().enumerate() {
        assert!(first_vote(signed).is_some_and(|view| view > FLOOR), "member {index} voted at or below the floor: {signed:?}");
        // The lock's block is in the chain.
        let el = &layers[index];
        assert_eq!(el.block_by_number(PIVOT + 2).await.expect("answers").map(|block| block.header.hash_slow()), Some(block), "member {index}");
    }
}

/// Four members go on, three move with their files: without them there is no
/// quorum, so nobody makes a commit above a floor for them to wait for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn moved_members_that_the_quorum_needs_go_on() {
    let replay = replay();
    let root = tempfile::tempdir().expect("a dir");
    let mut dirs: Vec<_> = (0..VALIDATORS).map(|i| root.path().join(format!("node{i}"))).collect();
    let mut layers: Vec<_> = dirs.iter().map(|dir| replay.import(dir, true)).collect();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (mut handles, mut addrs, mut views) = (Vec::new(), Vec::new(), Vec::new());
    for index in 0..VALIDATORS {
        let (service, addr, signed, _) =
            member(&replay, index, &addrs, &dirs[index], layers[index].clone(), Start::AllNew(FLOOR)).await.expect("starts");
        addrs.push(addr);
        views.push(signed);
        handles.push(run(index, service, tx.clone()));
    }
    let commits = commits_above(&mut rx, FLOOR).await;
    for handle in handles {
        handle.abort();
        let _ = handle.await;
    }
    assert!(commits.iter().all(|count| *count >= 2), "commits per member {commits:?}");
    let mut floor = 0;
    for signed in &views {
        let signed = signed.lock().expect("views");
        floor = signed.votes.iter().chain(&signed.timeouts).copied().fold(floor, u64::max);
    }
    let floor = floor + 3;

    let (tx, mut rx) = mpsc::unbounded_channel();
    let (mut handles, mut addrs, mut views) = (Vec::new(), Vec::new(), Vec::new());
    for index in 0..VALIDATORS {
        let how = if (2..5).contains(&index) {
            let file = hand_over(&replay, index, &dirs[index]);
            dirs[index] = root.path().join(format!("moved{index}"));
            layers[index] = replay.import(&dirs[index], true);
            Start::Handed(floor, file)
        } else {
            Start::Plain
        };
        let (service, addr, signed, _) =
            member(&replay, index, &addrs, &dirs[index], layers[index].clone(), how).await.expect("starts");
        addrs.push(addr);
        views.push(signed);
        handles.push(run(index, service, tx.clone()));
    }
    let commits = commits_above(&mut rx, floor).await;
    for handle in handles {
        handle.abort();
        let _ = handle.await;
    }
    assert!(commits.iter().all(|count| *count >= 2), "the set goes on; commits per member {commits:?}");
    for (index, signed) in views.iter().enumerate().take(5).skip(2) {
        assert!(first_vote(signed).is_some_and(|view| view > floor), "moved member {index} voted at or below {floor}: {signed:?}");
    }
}

/// Seven members go on above P + 1; then those views are made void. An old
/// directory with the setting does not start and is left as it is. Six new ones
/// with it go on from P + 1 while the seventh runs its old directory without it:
/// they take none of its blocks. One of them, killed and started without the
/// flag, still holds the value.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn six_members_go_on_from_the_block_before_the_void_views_beside_an_old_one() {
    let replay = replay();
    let root = tempfile::tempdir().expect("a dir");
    let old: Vec<_> = (0..VALIDATORS).map(|i| root.path().join(format!("old{i}"))).collect();
    let old_layers: Vec<_> = old.iter().map(|dir| replay.import(dir, true)).collect();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (mut handles, mut addrs, mut views) = (Vec::new(), Vec::new(), Vec::new());
    for index in 0..VALIDATORS {
        let (service, addr, signed, _) =
            member(&replay, index, &addrs, &old[index], old_layers[index].clone(), Start::AllNew(V + 1)).await.expect("starts");
        addrs.push(addr);
        views.push(signed);
        handles.push(run(index, service, tx.clone()));
    }
    let commits = commits_above(&mut rx, V + 1).await;
    for handle in handles {
        handle.abort();
        let _ = handle.await;
    }
    assert!(commits.iter().all(|count| *count >= 2), "the old set commits: {commits:?}");
    let signed = views.iter().flat_map(|signed| {
        let views = signed.lock().expect("views");
        views.votes.iter().chain(&views.timeouts).copied().collect::<Vec<_>>()
    });
    let last_void = signed.max().expect("signatures") + 1;
    let range = VoidViews::new(replay.head.number, replay.head.hash, V, last_void).expect("a range");
    let left = old_layers[6].latest_block_number().await.expect("answers").expect("a head");
    let left_child = old_layers[6].block_by_number(PIVOT + 2).await.expect("answers").expect("on the old chain").header.hash_slow();
    assert!(left > PIVOT + 2);

    // With the setting an old directory is refused, whatever floor is given.
    for how in [Start::Plain, Start::Given(last_void + 5)] {
        let err = member_with(&replay, 6, &[], &old[6], old_layers[6].clone(), how, Some(range)).await.err().expect("refused");
        assert!(err.contains("inside the void views") && err.contains("nothing was changed"), "{err}");
    }

    // The six in new directories, the seventh in its old one without the setting.
    let dirs: Vec<_> = (0..VALIDATORS).map(|i| if i == 6 { old[6].clone() } else { root.path().join(format!("new{i}")) }).collect();
    let layers: Vec<_> = (0..VALIDATORS).map(|i| if i == 6 { old_layers[6].clone() } else { replay.import(&dirs[i], true) }).collect();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (mut handles, mut addrs, mut views) = (Vec::new(), Vec::new(), Vec::new());
    for index in [6, 0, 1, 2, 3, 4, 5] {
        let (how, void) = if index == 6 { (Start::Plain, None) } else { (Start::AllNew(last_void), Some(range)) };
        let (service, addr, signed, _) =
            member_with(&replay, index, &addrs, &dirs[index], layers[index].clone(), how, void).await.expect("starts");
        addrs.push(addr);
        if index < 6 {
            views.push(signed);
        }
        handles.push((index, run(index, service, tx.clone())));
    }
    let mut commits = [0usize; 6];
    let mut chain = std::collections::BTreeMap::new();
    let wait = Duration::from_secs(60 + 5 * (last_void - V));
    let _ = tokio::time::timeout(wait, async {
        while let Some((index, view, hash)) = rx.recv().await {
            if index == 6 {
                continue;
            }
            assert!(view > last_void, "member {index} committed in view {view}");
            assert_eq!(*chain.entry(view).or_insert(hash), hash, "one block for each view");
            commits[index] += 1;
            if commits.iter().all(|count| *count >= 3) {
                return;
            }
        }
    })
    .await;
    for (_, handle) in &handles {
        handle.abort();
    }
    for (_, handle) in handles {
        let _ = handle.await;
    }
    assert!(commits.iter().all(|count| *count >= 3), "void up to {last_void}: commits per member {commits:?}");
    for index in 0..6 {
        let child = layers[index].block_by_number(PIVOT + 2).await.expect("answers").expect("the chain goes on").header;
        assert_eq!(child.parent_hash, replay.head.hash);
        assert_ne!(child.hash_slow(), left_child, "member {index} is on the old chain");
        assert!(first_vote(&views[index]).is_some_and(|view| view > last_void), "member {index}: {:?}", views[index]);
    }

    // Without the flag it holds, and another value is refused.
    let (service, ..) = member(&replay, 0, &[], &dirs[0], layers[0].clone(), Start::Plain).await.expect("starts");
    assert_eq!(service.engine().void_gate().map(|gate| *gate.range()), Some(range));
    drop(service);
    let other = VoidViews { to: last_void + 1, ..range };
    let err = member_with(&replay, 0, &[], &dirs[0], layers[0].clone(), Start::Plain, Some(other)).await.err().expect("refused");
    assert!(err.contains("does not change"), "{err}");
}
