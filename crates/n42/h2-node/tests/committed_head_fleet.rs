// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The committed-head vote rule on a four-member fleet over loopback (the
//! rule alone: the mock execution layer cannot build Profile-1 headers) (each member with a real `ConsensusStore`, a marker file and a
//! mock execution layer kept across its restarts):
//!
//! - the fleet commits under the rule and every member's marker names its
//!   committed head (written at the commit step);
//! - upgrade in place: members that ran a binary without the rule (no
//!   `committed-head.bin`) restart on this one -- all four together, then
//!   one by one -- take C from their checkpoint's verified
//!   `last_committed_qc`, and the fleet keeps committing: never all waiting;
//! - three of seven that find no commit at all at the same start: no new
//!   commit is possible until one of them votes again, and an old commit of
//!   their peers is enough for that.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256};
use alloy_rpc_types_engine::PayloadAttributes;
use n42_h2_consensus::{CommittedHead, ConsensusEngine, EngineOutput, ValidatorInfo, ValidatorSet};
use n42_h2_execution::{ExecutionDriver, MockExecutionLayer};
use n42_h2_net::{H2V4Transport, TransportConfig, TransportEvent};
use n42_h2_node::persistence::ConsensusStore;
use n42_h2_node::{H2Service, ProposalContext, ServiceEvent};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_primitives::consensus::H2V4ChainIdentity;
use tokio::sync::mpsc;

const VALIDATORS: usize = 4;

const fn identity() -> H2V4ChainIdentity {
    H2V4ChainIdentity { chain_id: 97, genesis_hash: B256::repeat_byte(0x43) }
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

fn validator_keys(count: usize) -> (Vec<BlsSecretKey>, ValidatorSet) {
    let keys: Vec<BlsSecretKey> = (0..count).map(|_| BlsSecretKey::random().expect("bls keygen")).collect();
    let validators: Vec<ValidatorInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| ValidatorInfo { address: Address::with_last_byte(i as u8 + 1), bls_public_key: key.public_key(), p2p_peer_id: None })
        .collect();
    let set = ValidatorSet::new(&validators, (count as u32 - 1) / 3);
    (keys, set)
}

fn marker(dir: &Path) -> PathBuf {
    n42_h2_consensus::committed_head_marker::marker_path(dir)
}

/// One Profile-1 member from its store at `dir`, on `el`.
async fn member(
    index: usize,
    key: BlsSecretKey,
    set: &ValidatorSet,
    peers: &[libp2p::Multiaddr],
    dir: &Path,
    el: MockExecutionLayer,
) -> (H2Service<MockExecutionLayer>, libp2p::Multiaddr) {
    member_with(index, key, set, peers, dir, el, 1_000).await
}

/// [`member`] with a base timeout of `base` ms.
async fn member_with(
    index: usize,
    key: BlsSecretKey,
    set: &ValidatorSet,
    peers: &[libp2p::Multiaddr],
    dir: &Path,
    el: MockExecutionLayer,
    base: u64,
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
    let (output_tx, output_rx) = mpsc::channel::<EngineOutput>(256);
    let store = ConsensusStore::open(dir).expect("store");
    let vote_log: Arc<dyn n42_h2_consensus::VoteLogWriter> = Arc::new(store.vote_log().expect("vote log"));
    let epochs = n42_h2_consensus::EpochManager::new(set.clone());
    let loaded = store.load().expect("a readable store");
    // As `decide_start`: the driver starts at the journal's committed block
    // (the execution layer holds it), else at genesis.
    let head = loaded.as_ref().map_or(identity.genesis_hash, |r| {
        if r.last_committed_qc.view > 0 { r.last_committed_qc.block_hash } else { identity.genesis_hash }
    });
    let mut engine = match loaded {
        Some(r) => ConsensusEngine::with_recovered_state_and_vote_log(
            index as u32,
            key,
            epochs,
            base,
            4 * base,
            output_tx,
            r.view,
            r.locked_qc,
            r.last_committed_qc,
            r.consecutive_timeouts,
            r.last_voted_view,
            r.last_commit_voted_view,
            vote_log,
        ),
        None => ConsensusEngine::with_epoch_manager_and_vote_log(index as u32, key, epochs, base, 4 * base, output_tx, vote_log),
    };
    engine.enable_h2_v4_signing(identity);
    let mut driver = ExecutionDriver::new(el, head);
    driver.set_last_committed(head);
    let service = H2Service::new(transport, engine, driver, output_rx, set.len() as usize)
        .with_committed_head_rule_for_tests()
        .with_committed_head_file(marker(dir))
        .with_checkpoint(move |engine| store.save(&n42_h2_node::persistence::checkpoint_from(engine)).map_err(|e| e.to_string()))
        .with_payload_attributes(attributes);
    assert!(service.engine().committed_head_rule_active());
    (service, addr)
}

type Seen = (usize, ServiceEvent);

struct Running {
    stop: Arc<std::sync::atomic::AtomicBool>,
    handle: tokio::task::JoinHandle<H2Service<MockExecutionLayer>>,
}

impl Running {
    /// Stops the member after its current step; its service back.
    async fn stop(self) -> Option<H2Service<MockExecutionLayer>> {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        match tokio::time::timeout(Duration::from_secs(20), self.handle).await {
            Ok(Ok(service)) => Some(service),
            _ => None,
        }
    }
}

fn spawn(index: usize, mut service: H2Service<MockExecutionLayer>, tx: mpsc::UnboundedSender<Seen>) -> Running {
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = stop.clone();
    let handle = tokio::spawn(async move {
        loop {
            if flag.load(std::sync::atomic::Ordering::Relaxed) {
                return service;
            }
            match service.step().await {
                Ok(events) => {
                    for event in events {
                        if tx.send((index, event)).is_err() {
                            return service;
                        }
                    }
                }
                Err(_) => return service,
            }
        }
    });
    Running { stop, handle }
}

/// Waits until every member in `who` committed `count` more blocks.
async fn commits(rx: &mut mpsc::UnboundedReceiver<Seen>, who: &[usize], count: usize, budget: Duration) -> bool {
    let mut seen = vec![0usize; who.iter().max().map_or(0, |last| last + 1)];
    tokio::time::timeout(budget, async {
        while let Some((index, event)) = rx.recv().await {
            if matches!(event, ServiceEvent::Committed { .. }) {
                if let Some(seen) = seen.get_mut(index) {
                    *seen += 1;
                }
                if who.iter().all(|&i| seen[i] >= count) {
                    return true;
                }
            }
        }
        false
    })
    .await
    .unwrap_or(false)
}

fn drain(rx: &mut mpsc::UnboundedReceiver<Seen>) {
    while rx.try_recv().is_ok() {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_profile1_fleet_commits_under_the_rule_and_upgraded_members_without_a_marker_never_all_wait() {
    let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_test_writer().try_init();
    let (keys, set) = validator_keys(VALIDATORS);
    let root = std::env::temp_dir().join(format!("h2-chrule-fleet-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let dirs: Vec<PathBuf> = (0..VALIDATORS).map(|i| root.join(format!("node{i}"))).collect();
    let els: Vec<MockExecutionLayer> = (0..VALIDATORS).map(|_| MockExecutionLayer::new()).collect();

    let start_all = |tx: mpsc::UnboundedSender<Seen>| {
        let (keys, set, dirs, els) = (keys.clone(), set.clone(), dirs.clone(), els.clone());
        async move {
            let mut handles = Vec::new();
            let mut addrs: Vec<libp2p::Multiaddr> = Vec::new();
            for index in 0..VALIDATORS {
                let (svc, addr) = member(index, keys[index].clone(), &set, &addrs, &dirs[index], els[index].clone()).await;
                addrs.push(addr);
                handles.push(spawn(index, svc, tx.clone()));
            }
            (handles, addrs)
        }
    };

    // 1. A fresh fleet (empty stores, layers at genesis: C = genesis)
    //    commits under the rule; every member's marker is written.
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (handles, _) = start_all(tx.clone()).await;
    assert!(commits(&mut rx, &[0, 1, 2, 3], 4, Duration::from_secs(90)).await, "the fleet commits under the rule");
    for running in handles {
        let svc = running.stop().await.expect("stops");
        assert!(matches!(svc.committed_head(), CommittedHead::Known { .. }), "C moved off genesis");
    }
    for dir in &dirs {
        let marker = n42_h2_consensus::committed_head_marker::read(&marker(dir)).expect("readable").expect("written at the commit step");
        assert_ne!(marker.hash, B256::ZERO);
        let checkpoint = ConsensusStore::open(dir).expect("store").load().expect("load").expect("checkpoint");
        assert!(checkpoint.last_committed_qc.view > 0);
    }

    // 2. Upgrade in place, all four together: the pin wrote no marker.
    //    Each takes C from its checkpoint's verified last committed QC.
    for dir in &dirs {
        std::fs::remove_file(marker(dir)).expect("marker removed");
    }
    drain(&mut rx);
    let (handles, mut addrs) = start_all(tx.clone()).await;
    assert!(commits(&mut rx, &[0, 1, 2, 3], 3, Duration::from_secs(90)).await, "upgraded together: the fleet keeps committing");

    // 3. One by one: each member stops, loses its marker, restarts on the
    //    running fleet, and the fleet (it included) keeps committing.
    let mut handles: Vec<Option<_>> = handles.into_iter().map(Some).collect();
    for index in 0..VALIDATORS {
        if let Some(running) = handles[index].take() {
            let _ = running.stop().await;
        }
        std::fs::remove_file(marker(&dirs[index])).expect("marker removed");
        let checkpoint = ConsensusStore::open(&dirs[index]).expect("store").load().expect("load").expect("checkpoint");
        let others: Vec<_> = addrs.iter().enumerate().filter(|(i, _)| *i != index).map(|(_, a)| a.clone()).collect();
        let (svc, addr) = member(index, keys[index].clone(), &set, &others, &dirs[index], els[index].clone()).await;
        addrs[index] = addr;
        drain(&mut rx);
        let committed_before = checkpoint.last_committed_qc.block_hash;
        handles[index] = Some(spawn(index, svc, tx.clone()));
        assert!(
            commits(&mut rx, &[0, 1, 2, 3], 2, Duration::from_secs(90)).await,
            "member {index} upgraded alone: the fleet and it keep committing (its checkpoint head {committed_before})"
        );
    }
    for running in handles.into_iter().flatten() {
        let svc = running.stop().await.expect("stops");
        assert!(matches!(svc.committed_head(), CommittedHead::Known { .. }), "C known after the upgrade");
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Three of seven start with an unreadable marker and no other source (the
/// vote record alone): they ask their peers, take an old commit that agrees
/// with their lock, and the chain goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_of_seven_without_a_committed_head_take_a_peers_commit() {
    let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_test_writer().try_init();
    const SEVEN: usize = 7;
    let (keys, set) = validator_keys(SEVEN);
    let root = std::env::temp_dir().join(format!("h2-chrule-seven-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let dirs: Vec<PathBuf> = (0..SEVEN).map(|i| root.join(format!("node{i}"))).collect();
    let els: Vec<MockExecutionLayer> = (0..SEVEN).map(|_| MockExecutionLayer::new()).collect();
    let all: Vec<usize> = (0..SEVEN).collect();
    let (tx, mut rx) = mpsc::unbounded_channel();
    for life in 0..2 {
        drain(&mut rx);
        let mut handles = Vec::new();
        let mut addrs: Vec<libp2p::Multiaddr> = Vec::new();
        for index in 0..SEVEN {
            let (svc, addr) = member(index, keys[index].clone(), &set, &addrs, &dirs[index], els[index].clone()).await;
            addrs.push(addr);
            handles.push(spawn(index, svc, tx.clone()));
        }
        assert!(commits(&mut rx, &all, 3, Duration::from_secs(120)).await, "life {life}: all seven commit");
        for running in handles {
            let svc = running.stop().await.expect("stops");
            assert!(svc.safety_halt().is_none());
        }
        for dir in &dirs[..3] {
            std::fs::write(marker(dir), b"N42CHD02 of a later version").expect("the marker");
            std::fs::remove_file(dir.join("consensus-checkpoint.json")).expect("the checkpoint");
            let left = ConsensusStore::open(dir).expect("store").load().expect("the vote record alone").expect("a record");
            assert_eq!(left.last_committed_qc.view, 0, "no commit left");
            assert!(left.locked_qc.view > 0, "but the lock");
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Healthy fleets of four and of seven commit a block in every view: no
/// member waits for a commit it could have shown. A lost view would cost the
/// base timeout, which is far longer than a view takes here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_healthy_fleet_commits_a_block_in_every_view() {
    const BLOCKS: usize = 24;
    for count in [4, 7] {
        let (keys, set) = validator_keys(count);
        let root = tempfile::tempdir().expect("a dir");
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut handles, mut addrs) = (Vec::new(), Vec::<libp2p::Multiaddr>::new());
        for (index, key) in keys.iter().enumerate() {
            let dir = root.path().join(format!("node{index}"));
            let (svc, addr) = member_with(index, key.clone(), &set, &addrs, &dir, MockExecutionLayer::new(), 15_000).await;
            addrs.push(addr);
            handles.push(spawn(index, svc, tx.clone()));
        }
        let mut views = Vec::new();
        let done = tokio::time::timeout(Duration::from_secs(120), async {
            while let Some((index, event)) = rx.recv().await {
                if let (0, ServiceEvent::Committed { view, .. }) = (index, event) {
                    views.push(view);
                    if views.len() == BLOCKS {
                        break;
                    }
                }
            }
        })
        .await;
        for running in handles {
            running.stop().await.expect("stops");
        }
        println!("{count} members: {} blocks in views {:?}..{:?}", views.len(), views.first(), views.last());
        assert!(done.is_ok(), "{count} members: {views:?}");
        // The mesh forms in the first view, which may be lost.
        assert!(views.windows(2).all(|pair| pair[1] == pair[0] + 1), "{count} members: {views:?}");
    }
}
