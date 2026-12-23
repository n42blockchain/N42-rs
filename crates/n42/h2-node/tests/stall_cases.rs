// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Cases asked for about the stall of ruling 52 (e), on the pin: does a set
//! of seven with two members away and one of the others a view ahead go on,
//! with nothing lost (`q1_*`) and with the certified body lost everywhere
//! (`q2_*`: what brings it on again)? Every run prints commits, views and
//! locks per member. Not for merge.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256};
use alloy_rpc_types_engine::PayloadAttributes;
use n42_h2_consensus::wire_bridge::{qc_to_wire, tc_to_wire};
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
use n42_h2_wire::view_cert::ViewCertReply;
use n42_h2_wire::view_report::ViewReportCert;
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
    /// In `LOST` as [`Self::Behind`], and it lost nothing: it sent the commit
    /// vote for the block, holds the body and is locked on the QC.
    Intact,
    /// Lost nothing, but was away from `COMMITTED + 1` on: it never saw the block.
    EarlyAway,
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

    let start = decide_start(&el, &mut engine, Some(committed), true, Some(dir), StartRetry::default()).await.expect("a start");
    let mut driver = start_driver(el, start.start);
    driver.set_persisted_height(Arc::new(|| PersistedHeight::Known(1)));
    let mut service = H2Service::new(transport, engine, driver, output_rx, VALIDATORS)
        .with_view_reports(true, false)
        .with_view_certs(true)
        // As in committed_head_fleet.rs: the mock layer cannot build profile-1
        // headers, so the committed-head rule runs without the other vote
        // rules. What the restart locks on does not depend on them.
        .with_checkpoint(move |engine| store.save(&checkpoint_from(engine)).map_err(|e| e.to_string()))
        .with_payload_attributes(attributes)
        .with_block_journal(BlockJournal::open(dir.join(JOURNAL_DIR)).expect("block journal"));
    service.restore_block_journal().await.expect("restore");
    (service, addr)
}

/// What a member shows after each step.
#[derive(Debug, Clone, Copy, Default)]
struct Seen {
    view: u64,
    lock: u64,
    committed: u64,
    commits: usize,
}

/// A member's task, and the way to hand it a certificate.
struct Running {
    handle: tokio::task::JoinHandle<()>,
    inbox: mpsc::UnboundedSender<Vec<u8>>,
}

/// The leader that crashes when it has sent its `PrepareQC`.
#[derive(Default)]
struct Crash {
    armed: AtomicBool,
    /// The leader, the view and the block.
    taken: Mutex<Option<(usize, u64, B256)>>,
}

struct Fleet {
    keys: Vec<BlsSecretKey>,
    set: ValidatorSet,
    root: tempfile::TempDir,
    layers: Vec<MockExecutionLayer>,
    addrs: Vec<libp2p::Multiaddr>,
    running: Vec<Option<Running>>,
    seen: Arc<Mutex<[Seen; VALIDATORS]>>,
    /// Every commit: the block by its view. Two blocks in one view fail.
    committed: Arc<Mutex<std::collections::BTreeMap<u64, B256>>>,
    crash: Arc<Crash>,
    from: Instant,
    first: n42_h2_consensus::N42Header,
    first_qc: QuorumCertificate,
}

impl Fleet {
    fn new() -> Self {
        let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_test_writer().try_init();
        let (keys, set) = validator_keys();
        let first = header(1, identity().genesis_hash);
        let first_qc = qc(&keys, &set, COMMITTED, first.hash_slow(), true);
        let layers = (0..VALIDATORS)
            .map(|_| {
                let el = MockExecutionLayer::new();
                el.hold_block(ChainBlock { header: first.clone(), transactions: Vec::new(), withdrawals: None });
                el
            })
            .collect();
        Self {
            keys,
            set,
            root: tempfile::tempdir().expect("a dir"),
            layers,
            addrs: Vec::new(),
            running: (0..VALIDATORS).map(|_| None).collect(),
            seen: Arc::default(),
            committed: Arc::default(),
            crash: Arc::default(),
            from: Instant::now(),
            first,
            first_qc,
        }
    }

    fn dir(&self, index: usize) -> std::path::PathBuf {
        self.root.path().join(format!("node{index}"))
    }

    /// Starts member `index` from its directory and its execution layer.
    async fn start(&mut self, index: usize) {
        let (mut service, addr) =
            member(index, self.keys[index].clone(), &self.set, &self.addrs, &self.dir(index), self.layers[index].clone()).await;
        self.addrs.push(addr);
        let (inbox, mut certs) = mpsc::unbounded_channel::<Vec<u8>>();
        let (seen, committed, crash) = (self.seen.clone(), self.committed.clone(), self.crash.clone());
        let look = |service: &H2Service<MockExecutionLayer>, commits: usize| Seen {
            view: service.engine().current_view(),
            lock: service.engine().locked_qc().view,
            committed: service.engine().last_committed_qc().view,
            commits,
        };
        let before = self.seen.lock().unwrap()[index].commits;
        let now = look(&service, before);
        self.seen.lock().unwrap()[index] = now;
        println!("  [{:6.2}s] member {index} starts: {now:?}", self.from.elapsed().as_secs_f64());
        let handle = tokio::spawn(async move {
            let mut commits = before;
            loop {
                for event in service.step().await.expect("a step") {
                    if let ServiceEvent::Committed { view, block_hash, .. } = event {
                        commits += 1;
                        let known = *committed.lock().unwrap().entry(view).or_insert(block_hash);
                        assert_eq!(known, block_hash, "FORK in view {view}");
                    }
                }
                while let Ok(body) = certs.try_recv() {
                    let did = service.deliver_view_cert_for_tests(&body);
                    println!("  member {index} is handed the certificate: {did}, view {}", service.engine().current_view());
                }
                let now = look(&service, commits);
                seen.lock().unwrap()[index] = now;
                // The leader locked on its own block: its `PrepareQC` is out,
                // the commit votes are not all in. It crashes here.
                if now.lock == now.view
                    && now.committed < now.view
                    && now.view % VALIDATORS as u64 == index as u64
                    && crash.armed.swap(false, Ordering::SeqCst)
                {
                    *crash.taken.lock().unwrap() = Some((index, now.view, service.engine().locked_qc().block_hash));
                    return;
                }
            }
        });
        self.running[index] = Some(Running { handle, inbox });
    }

    /// Stops members where they are (as a kill does: what is on disk stays)
    /// and waits until each is gone.
    async fn stop(&mut self, members: &[usize]) {
        for index in members {
            self.running[*index].as_ref().expect("runs").handle.abort();
        }
        for index in members {
            let ended = self.running[*index].take().expect("runs").handle.await;
            assert!(ended.is_ok() || ended.is_err_and(|err| err.is_cancelled()), "member {index} panicked");
        }
    }

    fn seen(&self) -> [Seen; VALIDATORS] {
        *self.seen.lock().unwrap()
    }

    fn print(&self, what: &str) {
        println!("  [{:6.2}s] {what}", self.from.elapsed().as_secs_f64());
        for (index, seen) in self.seen().iter().enumerate() {
            let state = if self.running[index].is_some() { "running" } else { "away" };
            println!("    member {index} {state}: commits {} view {} lock {} committed view {}", seen.commits, seen.view, seen.lock, seen.committed);
        }
    }

    /// Whether every running member commits `more` further blocks in `limit`.
    async fn goes_on(&self, more: usize, limit: Duration) -> bool {
        let before = self.seen();
        let since = Instant::now();
        while since.elapsed() < limit {
            for member in self.running.iter().flatten() {
                assert!(!member.handle.is_finished(), "a member's task ended");
            }
            let now = self.seen();
            if (0..VALIDATORS).all(|i| self.running[i].is_none() || now[i].commits >= before[i].commits + more) {
                println!("  [{:6.2}s] GOES ON after {:.2} s", self.from.elapsed().as_secs_f64(), since.elapsed().as_secs_f64());
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        println!("  [{:6.2}s] STANDS for {:.0} s", self.from.elapsed().as_secs_f64(), limit.as_secs_f64());
        false
    }

    /// Prints whether `block` is on the committed chain, by parent hash from
    /// the last commit, in each running member's execution layer.
    async fn print_below(&self, name: &str, block: B256) {
        let head = self.committed.lock().unwrap().values().last().copied();
        for index in (0..VALIDATORS).filter(|i| self.running[*i].is_some()) {
            let mut current = head;
            while let Some(hash) = current.filter(|hash| *hash != block) {
                current = self.layers[index].block_by_hash(hash).await.expect("answers").map(|found| found.header.parent_hash);
            }
            println!("    member {index}: the {name} block is on its committed chain: {}", current.is_some());
        }
    }

    async fn end(mut self) {
        let left: Vec<usize> = (0..VALIDATORS).filter(|i| self.running[*i].is_some()).collect();
        self.stop(&left).await;
    }
}

/// How the member ahead got there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum By {
    Qc,
    Tc,
}

const GOES_ON_WITHIN: Duration = Duration::from_secs(120);

/// All seven commit, then two go away and one of the five left is one view
/// ahead of the other four; nothing is lost.
///
/// By the QC: the leader of `v` crashes after its `PrepareQC`; the five left
/// lock on it and send their commit votes, and one member gets the commit QC
/// made of such votes (as if the leader's `Decide` had reached it alone). By a TC: the leader of `v` is away, and
/// one member gets a TC of `v` before anybody's own timeout. The leader of
/// `v + 1` is away as well. With `restart` the five stop there and start
/// again with their data.
async fn nothing_lost(by: By, restart: bool) {
    let mut fleet = Fleet::new();
    for index in 0..VALIDATORS {
        let store = ConsensusStore::open(fleet.dir(index)).expect("store");
        let log = store.vote_log().expect("vote log");
        log.record_vote(COMMITTED, &fleet.first_qc).expect("vote");
        log.record_commit_vote(COMMITTED, &fleet.first_qc).expect("commit vote");
        store.save(&checkpoint(&fleet.first_qc)).expect("checkpoint");
        drop((log, store));
        fleet.start(index).await;
    }
    assert!(fleet.goes_on(5, GOES_ON_WITHIN).await, "the full set commits before the case begins");

    let (view, body, away) = match by {
        By::Qc => {
            fleet.crash.armed.store(true, Ordering::SeqCst);
            let (leader, view, block) = loop {
                let taken = fleet.crash.taken.lock().unwrap().take();
                if let Some(taken) = taken {
                    break taken;
                }
                tokio::time::sleep(Duration::from_micros(200)).await;
            };
            let next = (leader + 1) % VALIDATORS;
            fleet.stop(&[leader, next]).await;
            let left: Vec<usize> = (0..VALIDATORS).filter(|i| *i != leader && *i != next).collect();
            let since = Instant::now();
            while !left.iter().all(|i| fleet.seen()[*i].lock == view) {
                assert!(since.elapsed() < Duration::from_millis(900), "SHAPE NOT REACHED: not every member locked: {:?}", fleet.seen());
                tokio::time::sleep(Duration::from_micros(200)).await;
            }
            let commit_qc = qc(&fleet.keys, &fleet.set, view, block, true);
            let wire = qc_to_wire(&commit_qc).expect("wire");
            (view, Some(ViewCertReply::new(&ViewReportCert::CommitQc(wire), B256::ZERO).expect("a reply").encode()), [leader, next])
        }
        By::Tc => {
            fleet.stop(&[2, 3]).await;
            let view = loop {
                let seen = fleet.seen();
                let view = seen[4].view;
                if view % VALIDATORS as u64 == 2 && [0, 1, 5, 6].iter().all(|i| seen[*i].view == view) {
                    break view;
                }
                tokio::time::sleep(Duration::from_micros(200)).await;
            };
            (view, None, [2, 3])
        }
    };
    let ahead = (away[1] + 2) % VALIDATORS;
    let body = body.unwrap_or_else(|| {
        // Its HighQC is the lock on a member's disk.
        let store = ConsensusStore::open(fleet.dir(ahead)).expect("store").load().expect("readable").expect("a checkpoint");
        println!("  the TC of view {view} carries the QC of view {} (lock of member {ahead}: {})", store.locked_qc.view, fleet.seen()[ahead].lock);
        let tc = tc(&fleet.keys, &fleet.set, view, &store.locked_qc);
        ViewCertReply::new(&ViewReportCert::Tc(tc_to_wire(&tc).expect("wire")), B256::ZERO).expect("a reply").encode()
    });
    fleet.running[ahead].as_ref().expect("runs").inbox.send(body).expect("alive");
    let handed = Instant::now();
    while fleet.seen()[ahead].view <= view {
        assert!(handed.elapsed() < Duration::from_secs(5), "SHAPE NOT REACHED: the certificate did not move member {ahead}");
        tokio::time::sleep(Duration::from_micros(200)).await;
    }
    fleet.print(&format!("nothing lost, {by:?}, restart {restart}: {away:?} away, member {ahead} handed the certificate of view {view}"));
    for (index, seen) in fleet.seen().iter().enumerate() {
        if !away.contains(&index) {
            let expected = if index == ahead { view + 1 } else { view };
            assert_eq!(seen.view, expected, "SHAPE NOT REACHED: member {index}");
        }
    }
    if restart {
        let left: Vec<usize> = (0..VALIDATORS).filter(|i| !away.contains(i)).collect();
        fleet.stop(&left).await;
        for index in left {
            fleet.start(index).await;
        }
        fleet.print("the five restarted with their data");
    }
    let went_on = fleet.goes_on(3, GOES_ON_WITHIN).await;
    fleet.print("at the end");
    assert!(went_on, "STANDS");
    fleet.end().await;
}

/// The checkpoint every disk has: block 1 committed.
fn checkpoint(committed: &QuorumCertificate) -> ConsensusCheckpoint {
    ConsensusCheckpoint {
        view: COMMITTED + 1,
        locked_qc: committed.clone(),
        last_committed_qc: committed.clone(),
        consecutive_timeouts: 0,
        last_voted_view: COMMITTED,
        last_commit_voted_view: COMMITTED,
    }
}

struct Lost {
    header: n42_h2_consensus::N42Header,
    hash: B256,
    parent: B256,
    body: Vec<u8>,
    qc: QuorumCertificate,
}

/// The set after a power cut: member 0 is ahead by the `PrepareQC` of
/// [`LOST`], 1 to 4 are in `LOST`, 5 and 6 are away. The body is journalled
/// at the first `holders` members.
async fn power_cut(by: By, holders: usize) -> (Fleet, Lost) {
    let mut fleet = Fleet::new();
    let parent = fleet.first.hash_slow();
    let mut lost_header = header(2, parent);
    lost_header.gas_limit += 1;
    let hash = lost_header.hash_slow();
    let lost = Lost {
        header: lost_header.clone(),
        hash,
        parent,
        body: n42_h2_net::encode_block_rlp_raw(&lost_header, &[], &[], None),
        qc: qc(&fleet.keys, &fleet.set, LOST, hash, false),
    };
    let ahead = if by == By::Qc { Entered::ByQc } else { Entered::ByTc };
    for index in 0..QUORUM {
        disk(&fleet, &lost, index, if index == 0 { ahead } else { Entered::Behind }, index < holders);
        fleet.start(index).await;
    }
    (fleet, lost)
}

/// Writes what member `index` has on disk.
fn disk(fleet: &Fleet, lost: &Lost, index: usize, entered: Entered, body: bool) {
    let dir = fleet.dir(index);
    let committed = &fleet.first_qc;
    let behind = EntryCertificate::Tc(tc(&fleet.keys, &fleet.set, LOST - 1, committed));
    let (view, entry) = match entered {
        Entered::ByQc => (LOST + 1, EntryCertificate::Qc(lost.qc.clone())),
        Entered::ByTc => (LOST + 1, EntryCertificate::Tc(tc(&fleet.keys, &fleet.set, LOST, &lost.qc))),
        Entered::Behind | Entered::Intact => (LOST, behind),
        Entered::EarlyAway => {
            let store = ConsensusStore::open(&dir).expect("store");
            let log = store.vote_log().expect("vote log");
            log.record_vote(COMMITTED, committed).expect("vote");
            log.record_commit_vote(COMMITTED, committed).expect("commit vote");
            store.save(&checkpoint(committed)).expect("checkpoint");
            return;
        }
    };
    after_the_power_cut(&dir, committed, view, &entry);
    if entered == Entered::Intact {
        let store = ConsensusStore::open(&dir).expect("store");
        store.vote_log().expect("vote log").record_commit_vote(LOST, &lost.qc).expect("commit vote");
    }
    if body || entered == Entered::Intact {
        let mut journal = BlockJournal::open(dir.join(JOURNAL_DIR)).expect("block journal");
        journal.append(2, lost.hash, lost.parent, &lost.body).expect("append");
    }
}

/// The same shape as the stall, with the block durable at all five.
async fn held_by_the_quorum(by: By) {
    let (fleet, lost) = power_cut(by, QUORUM).await;
    fleet.print(&format!("power cut, {by:?}, the certified block durable at members 0 to 4"));
    let went_on = fleet.goes_on(3, GOES_ON_WITHIN).await;
    fleet.print("at the end");
    fleet.print_below("certified", lost.hash).await;
    assert!(went_on, "STANDS");
    fleet.end().await;
}

/// The one change made to a standing set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    /// An absent member comes back in this state.
    Back(Entered),
    /// The absent holder comes back with its journal, and its execution
    /// layer still has the block too.
    BackLayerHolds,
    /// The member ahead is restarted with its data.
    RestartAhead,
    /// All five are restarted with their data.
    RestartAll,
    /// Five minutes more.
    Nothing,
}

/// The stall: the body is lost everywhere. Prints what a change does; the
/// answer is the outcome, so neither outcome fails the test. That the set
/// stands before the change is asserted.
async fn lost_everywhere(by: By, change: Change) {
    let (mut fleet, lost) = power_cut(by, 0).await;
    let stood = !fleet.goes_on(1, Duration::from_secs(60)).await;
    fleet.print(&format!("body lost everywhere, {by:?}: before {change:?}"));
    assert!(stood && fleet.seen().iter().all(|seen| seen.commits == 0), "SHAPE NOT REACHED: the set does not stand");
    println!("CHANGE {change:?}");
    let limit = match change {
        Change::Back(entered) => {
            disk(&fleet, &lost, 5, entered, false);
            fleet.start(5).await;
            GOES_ON_WITHIN
        }
        Change::BackLayerHolds => {
            disk(&fleet, &lost, 5, Entered::Intact, false);
            fleet.layers[5].hold_block(ChainBlock { header: lost.header.clone(), transactions: Vec::new(), withdrawals: None });
            fleet.start(5).await;
            GOES_ON_WITHIN
        }
        Change::RestartAhead => {
            fleet.stop(&[0]).await;
            fleet.start(0).await;
            GOES_ON_WITHIN
        }
        Change::RestartAll => {
            fleet.stop(&[0, 1, 2, 3, 4]).await;
            for index in 0..QUORUM {
                fleet.start(index).await;
            }
            GOES_ON_WITHIN
        }
        Change::Nothing => Duration::from_secs(300),
    };
    let went_on = fleet.goes_on(3, limit).await;
    fleet.print("at the end");
    fleet.print_below("lost", lost.hash).await;
    println!("OUTCOME {by:?} {change:?}: {}", if went_on { "GOES ON" } else { "STANDS" });
    fleet.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q1_live_no_restart_by_qc() {
    nothing_lost(By::Qc, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q1_live_then_restarted_with_data_by_qc() {
    nothing_lost(By::Qc, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q1_power_cut_block_held_by_qc() {
    held_by_the_quorum(By::Qc).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q2a_back_with_the_same_loss_by_qc() {
    lost_everywhere(By::Qc, Change::Back(Entered::Behind)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q2a_back_intact_by_qc() {
    lost_everywhere(By::Qc, Change::Back(Entered::Intact)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q2a_back_intact_never_saw_the_block_by_qc() {
    lost_everywhere(By::Qc, Change::Back(Entered::EarlyAway)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q2b_restart_ahead_by_qc() {
    lost_everywhere(By::Qc, Change::RestartAhead).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q2c_restart_all_by_qc() {
    lost_everywhere(By::Qc, Change::RestartAll).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q2d_nothing_by_qc() {
    lost_everywhere(By::Qc, Change::Nothing).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q1_live_no_restart_by_tc() {
    nothing_lost(By::Tc, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q1_live_then_restarted_with_data_by_tc() {
    nothing_lost(By::Tc, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q1_power_cut_block_held_by_tc() {
    held_by_the_quorum(By::Tc).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q2a_back_with_the_same_loss_by_tc() {
    lost_everywhere(By::Tc, Change::Back(Entered::Behind)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q2a_back_intact_by_tc() {
    lost_everywhere(By::Tc, Change::Back(Entered::Intact)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q2a_back_intact_never_saw_the_block_by_tc() {
    lost_everywhere(By::Tc, Change::Back(Entered::EarlyAway)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q2b_restart_ahead_by_tc() {
    lost_everywhere(By::Tc, Change::RestartAhead).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q2c_restart_all_by_tc() {
    lost_everywhere(By::Tc, Change::RestartAll).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q2d_nothing_by_tc() {
    lost_everywhere(By::Tc, Change::Nothing).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q3_holder_back_with_the_block_in_its_layer_by_qc() {
    lost_everywhere(By::Qc, Change::BackLayerHolds).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q3_holder_back_with_the_block_in_its_layer_by_tc() {
    lost_everywhere(By::Tc, Change::BackLayerHolds).await;
}
