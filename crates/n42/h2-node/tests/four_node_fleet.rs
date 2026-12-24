// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Four Rust nodes, one real gossip mesh, one committed block.
//!
//! Every piece under this test already had its own coverage — the transport
//! publishes, the engine reaches quorum, the driver calls an execution layer,
//! the bridge round-trips gov5's bytes. None of that proves they work when
//! connected, which is the only property that matters for joining a fleet.
//!
//! So this runs the actual thing: four `H2Service`s over TCP, gov5's router
//! parameters, gov5's v4 envelope format, BLS signatures verified by the same
//! code path a Go node uses, and a mock execution layer standing in for reth.
//! A commit here means proposal, votes, quorum, commit votes, and decide all
//! crossed a socket in gov5's wire format and came back as agreement.
//!
//! It does not prove interoperability with gov5 itself — that needs a Go node,
//! and `docs/N42_26_PORT.md` records how far that got. It proves the Rust half
//! is a working fleet rather than a pile of working parts.

use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256};
use alloy_rpc_types_engine::PayloadAttributes;
use n42_h2_consensus::{ConsensusEngine, EngineOutput, ValidatorInfo, ValidatorSet};
use n42_h2_execution::{ExecutionDriver, MockExecutionLayer};
use n42_h2_net::{H2V4Transport, TransportConfig, TransportEvent};
use n42_h2_node::{H2Service, ProposalContext, ServiceEvent};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_primitives::consensus::H2V4ChainIdentity;
use tokio::sync::mpsc;

const VALIDATORS: usize = 4;
/// n - f with n = 4, f = 1 is a quorum of 3, so one node can be silent and the
/// fleet still commits. That is the configuration worth testing: a fleet that
/// only works when everyone answers is not fault tolerant.
const FAULT_TOLERANCE: u32 = 1;

const fn identity() -> H2V4ChainIdentity {
    H2V4ChainIdentity {
        chain_id: 96,
        genesis_hash: B256::repeat_byte(0x42),
    }
}

fn attributes(context: ProposalContext) -> Option<PayloadAttributes> {
    Some(PayloadAttributes {
        // Deterministic rather than wall-clock: a test that depends on the
        // clock fails on a loaded machine for reasons unrelated to consensus.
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

thread_local! {
    /// Whether the members built next on this thread run a Profile-1
    /// transport: consensus gossip is held until its signatures were checked.
    static PROFILE1_TRANSPORT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct Node {
    service: H2Service<MockExecutionLayer>,
    /// The member's execution layer: a handle on the record of every Engine
    /// API call its driver made.
    el: MockExecutionLayer,
}

/// Builds `VALIDATORS` services sharing one validator set, all listening on
/// loopback, all signing under the v4 profile so their messages are the bytes
/// gov5 would verify.
///
/// `proposers` names the nodes given a payload builder. A node not in it votes
/// but never proposes, which is how a member joining someone else's fleet
/// usually starts.
async fn build_fleet(proposers: &[usize]) -> Vec<Node> {
    build_fleet_with(proposers, false).await
}

/// `gov5_profile` runs every node under gov5's `HotStuff` header profile:
/// built blocks are finished with the view and a BLS seal, and bodies are
/// decoded under that profile.
async fn build_fleet_with(proposers: &[usize], gov5_profile: bool) -> Vec<Node> {
    // Off unless RUST_LOG asks for it; a failing fleet test is otherwise silent
    // about which of the three layers stopped.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();

    let identity = identity();
    let (keys, validator_set) = validator_keys();

    let mut nodes = Vec::with_capacity(VALIDATORS);
    let mut first_addr: Option<libp2p::Multiaddr> = None;
    for (index, key) in keys.into_iter().enumerate() {
        let (node, addr) = build_node(
            index,
            key,
            &validator_set,
            identity,
            first_addr.clone(),
            proposers.contains(&index),
            gov5_profile,
        )
        .await;
        if first_addr.is_none() {
            first_addr = Some(addr);
        }
        nodes.push(node);
    }
    nodes
}

/// One member: its transport listening on loopback (dialing `peer` if
/// given, star topology onto node 0), its engine, a mock execution layer.
/// Returns the node and the address others can dial it at.
async fn build_node(
    index: usize,
    key: BlsSecretKey,
    validator_set: &ValidatorSet,
    identity: H2V4ChainIdentity,
    peer: Option<libp2p::Multiaddr>,
    propose: bool,
    gov5_profile: bool,
) -> (Node, libp2p::Multiaddr) {
    build_node_with_store(index, key, validator_set, identity, peer, propose, gov5_profile, None, false).await
}

/// A vote log that forwards to the real file and remembers every R1 view the
/// engine asked to record, i.e. every R1 vote it was about to sign.
#[derive(Debug)]
struct TapLog {
    inner: n42_h2_node::persistence::FileVoteLog,
    r1_views: std::sync::Mutex<Vec<u64>>,
}

impl n42_h2_consensus::VoteLogWriter for TapLog {
    fn record_vote(&self, view: u64, locked_qc: &n42_h2_primitives::consensus::QuorumCertificate) -> n42_h2_consensus::ConsensusResult<()> {
        self.r1_views.lock().expect("tap").push(view);
        self.inner.record_vote(view, locked_qc)
    }

    fn record_commit_vote(&self, view: u64, locked_qc: &n42_h2_primitives::consensus::QuorumCertificate) -> n42_h2_consensus::ConsensusResult<()> {
        self.inner.record_commit_vote(view, locked_qc)
    }

    // A Timeout is not an R1 signature: a member that voted in a view may
    // still time it out (AM33(b) does so at once on f+1 Timeouts). Forwarded
    // untapped, as the view record is, so the file log sees both as
    // h2_validator's does.
    fn record_timeout(&self, view: u64, locked_qc: &n42_h2_primitives::consensus::QuorumCertificate) -> n42_h2_consensus::ConsensusResult<()> {
        self.inner.record_timeout(view, locked_qc)
    }

    fn record_view(&self, view: u64) -> n42_h2_consensus::ConsensusResult<()> {
        self.inner.record_view(view)
    }

    fn record_vote_floor(&self, floor: u64) -> n42_h2_consensus::ConsensusResult<()> {
        self.inner.record_vote_floor(floor)
    }

    fn record_collected_floor(&self, floor: u64) -> n42_h2_consensus::ConsensusResult<()> {
        self.inner.record_collected_floor(floor)
    }

    fn record_given_floor(&self, floor: u64) -> n42_h2_consensus::ConsensusResult<()> {
        self.inner.record_given_floor(floor)
    }

    fn record_own_key(&self, record: &n42_h2_consensus::OwnKeyRecord) -> n42_h2_consensus::ConsensusResult<()> {
        self.inner.record_own_key(record)
    }

    fn record_floor_barred(&self) -> n42_h2_consensus::ConsensusResult<()> {
        self.inner.record_floor_barred()
    }

    // The entry certificate a view is entered by (V14-1): without these the
    // file never holds one and the member stays under the E < S silence.
    fn record_view_entry(&self, view: u64, entry: &n42_h2_primitives::consensus::EntryCertificate) -> n42_h2_consensus::ConsensusResult<()> {
        self.inner.record_view_entry(view, entry)
    }

    fn record_view_entry_with_domain(
        &self,
        view: u64,
        entry: &n42_h2_primitives::consensus::EntryCertificate,
        domain: n42_h2_primitives::consensus::QcDomain,
    ) -> n42_h2_consensus::ConsensusResult<()> {
        self.inner.record_view_entry_with_domain(view, entry, domain)
    }
}

/// `build_node`, optionally backed by a `ConsensusStore` wired the way
/// `examples/h2_validator.rs` does: the file vote log in the engine, the
/// checkpoint written inside the service, and the engine recovered from
/// `load()` when the directory has run before.
#[allow(clippy::too_many_arguments)]
async fn build_node_with_store(
    index: usize,
    key: BlsSecretKey,
    validator_set: &ValidatorSet,
    identity: H2V4ChainIdentity,
    peer: Option<libp2p::Multiaddr>,
    propose: bool,
    gov5_profile: bool,
    store: Option<(Arc<n42_h2_node::persistence::ConsensusStore>, Arc<TapLog>)>,
    journal_less: bool,
) -> (Node, libp2p::Multiaddr) {
    build_node_prepared(index, key, validator_set, identity, peer, propose, gov5_profile, store, journal_less, &|_| {}).await
}

/// [`build_node_with_store`] with `prepare` run on the configured engine
/// before the service takes it, where `h2_validator` seeds the CP1 anchor.
#[allow(clippy::too_many_arguments)]
async fn build_node_prepared(
    index: usize,
    key: BlsSecretKey,
    validator_set: &ValidatorSet,
    identity: H2V4ChainIdentity,
    peer: Option<libp2p::Multiaddr>,
    propose: bool,
    gov5_profile: bool,
    store: Option<(Arc<n42_h2_node::persistence::ConsensusStore>, Arc<TapLog>)>,
    journal_less: bool,
    prepare: &dyn Fn(&mut ConsensusEngine),
) -> (Node, libp2p::Multiaddr) {
    let mut config = TransportConfig::new(identity)
        .with_listen_addr("/ip4/127.0.0.1/tcp/0".parse().unwrap());
    if let Some(addr) = peer {
        config = config.with_peer(addr);
    }
    if PROFILE1_TRANSPORT.with(std::cell::Cell::get) {
        let profile = if gov5_profile { n42_h2_net::HeaderProfile::Gov5H2 } else { n42_h2_net::HeaderProfile::default() };
        config = config.with_profile1(n42_h2_net::Profile1Gossip::new(VALIDATORS, profile));
    }
    // `N42_GOSSIP_OFF_LOOP=1` runs the same fleet with every swarm on its
    // own task (the service reads `N42_VOTE_AGGREGATE_VERIFY` itself).
    let mut transport = if std::env::var("N42_GOSSIP_OFF_LOOP").is_ok_and(|v| v == "1") {
        H2V4Transport::with_keypair_off_loop(config, libp2p::identity::Keypair::generate_ed25519())
            .expect("transport")
    } else {
        H2V4Transport::new(config).expect("transport")
    };

    let listen_addr = loop {
        match transport.next_event().await {
            Some(TransportEvent::Listening(addr)) => break addr,
            Some(_) => {}
            None => panic!("transport ended before listening"),
        }
    };
    let addr = listen_addr.with(libp2p::multiaddr::Protocol::P2p(*transport.local_peer_id()));

    let (output_tx, output_rx) = mpsc::channel::<EngineOutput>(256);
    let seal_key = key.clone();
    let recovered = match &store {
        Some((store, _)) => store.load().expect("a readable store"),
        None => None,
    };
    // Short enough that a stuck view recovers inside the test's budget, long
    // enough that a slow machine does not time out a healthy view.
    let mut engine = match (&store, recovered) {
        (Some((_, tap)), Some(r)) => ConsensusEngine::with_recovered_state_and_vote_log(
            index as u32,
            key,
            n42_h2_consensus::EpochManager::new(validator_set.clone()),
            1_000,
            4_000,
            output_tx,
            r.view,
            r.locked_qc,
            r.last_committed_qc,
            r.consecutive_timeouts,
            r.last_voted_view,
            r.last_commit_voted_view,
            tap.clone(),
        ),
        (Some((_, tap)), None) => ConsensusEngine::with_epoch_manager_and_vote_log(
            index as u32,
            key,
            n42_h2_consensus::EpochManager::new(validator_set.clone()),
            1_000,
            4_000,
            output_tx,
            tap.clone(),
        ),
        (None, _) => ConsensusEngine::new(index as u32, key, validator_set.clone(), 1_000, 4_000, output_tx),
    };
    engine.enable_h2_v4_signing(identity);
    if journal_less {
        // AM43: started without its journal and without an operator floor.
        engine.abstain_without_floor();
    }
    prepare(&mut engine);

    let el = MockExecutionLayer::on_genesis(identity.genesis_hash);
    let mut driver = ExecutionDriver::new(el.clone(), identity.genesis_hash);
    if journal_less {
        // The mock persists nothing and says so: the journal below holds all.
        driver.set_persisted_height(Arc::new(|| n42_h2_execution::PersistedHeight::Known(0)));
    }
    let mut service = H2Service::new(transport, engine, driver, output_rx, VALIDATORS);
    if store.is_some() {
        // v1.4 V14-1: every member with a store serves view reports (to any
        // peer, once a second each); a journal-less one collects W0 from them.
        service = service.with_view_reports(true, journal_less, true);
    }
    if gov5_profile {
        service = service.with_gov5_h2_profile(seal_key);
    }
    if let Some((writer, _)) = store {
        let journal_dir = writer.checkpoint_path().with_file_name("block-journal");
        service = service.with_checkpoint(move |engine| {
            writer
                .save(&n42_h2_node::persistence::checkpoint_from(engine))
                .map_err(|error| error.to_string())
        });
        if journal_less {
            // A collected floor is settled only on a commit that is proven
            // durable here with its ancestors.
            let journal = n42_h2_node::block_journal::BlockJournal::open(journal_dir).expect("journal");
            service = service.with_block_journal(journal);
        }
    }
    if propose {
        service = service.with_payload_attributes(attributes);
    }
    (Node { service, el }, addr)
}

/// The dev validator set: keys and the set built from them.
fn validator_keys() -> (Vec<BlsSecretKey>, ValidatorSet) {
    let keys: Vec<BlsSecretKey> = (0..VALIDATORS)
        .map(|_| BlsSecretKey::random().expect("bls keygen"))
        .collect();
    let validators: Vec<ValidatorInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| ValidatorInfo {
            address: Address::with_last_byte(i as u8 + 1),
            bls_public_key: key.public_key(),
            p2p_peer_id: None,
        })
        .collect();
    let set = ValidatorSet::new(&validators, FAULT_TOLERANCE);
    (keys, set)
}

/// Runs a node in its own task, forwarding its events. See [`run_until`]
/// for why a task each and not one `select_all`.
fn spawn_node(index: usize, mut node: Node, tx: mpsc::UnboundedSender<(usize, ServiceEvent)>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match node.service.step().await {
                Ok(events) => {
                    for event in events {
                        if tx.send((index, event)).is_err() {
                            return;
                        }
                    }
                }
                Err(_) => return,
            }
        }
    })
}

/// Drives every node concurrently until `stop` accepts an event, or the
/// deadline passes. Returns the accepted event.
///
/// Each node gets its own task rather than being polled from one `select_all`.
/// That is not a style choice: `select_all` drops the futures that did not
/// finish, so every round would cancel the other three nodes mid-step and throw
/// away whatever they had just received. A fleet driven that way makes no
/// progress at all, which is exactly what it did.
async fn run_until(
    nodes: Vec<Node>,
    budget: Duration,
    mut stop: impl FnMut(usize, &ServiceEvent) -> bool,
) -> Option<(usize, ServiceEvent)> {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let handles: Vec<_> = nodes
        .into_iter()
        .enumerate()
        .map(|(index, mut node)| {
            let tx = tx.clone();
            let trace = std::env::var_os("H2_TRACE").is_some();
            tokio::spawn(async move {
                let mut steps = 0u64;
                loop {
                    let result = node.service.step().await;
                    steps += 1;
                    if trace && steps.is_multiple_of(20) {
                        println!("node {index} after {steps} steps: {:?} mesh={}", node.service, node.service.transport().mesh_size());
                    }
                    match result {
                        Ok(events) => {
                            for event in events {
                                if tx.send((index, event)).is_err() {
                                    return;
                                }
                            }
                        }
                        Err(err) => {
                            if trace {
                                println!("node {index} stopped: {err}");
                            }
                            return;
                        }
                    }
                }
            })
        })
        .collect();
    drop(tx);

    let trace = std::env::var_os("H2_TRACE").is_some();
    let found = tokio::time::timeout(budget, async {
        while let Some((index, event)) = rx.recv().await {
            if trace {
                println!("node {index}: {event:?}");
            }
            if stop(index, &event) {
                return Some((index, event));
            }
        }
        None
    })
    .await
    .ok()
    .flatten();

    for handle in handles {
        handle.abort();
    }
    found
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_node_recognises_itself_as_a_member_of_the_set() {
    // An engine that cannot find its own public key in the validator set runs
    // as an observer: it never proposes, never votes, and never broadcasts a
    // timeout, while looking perfectly healthy from the outside. That failure
    // is silent, so it is asserted before anything that depends on it.
    let nodes = build_fleet(&[0, 1, 2, 3]).await;
    let leaders = nodes
        .iter()
        .filter(|node| node.service.engine().is_current_leader())
        .count();
    for (index, node) in nodes.iter().enumerate() {
        assert_eq!(
            node.service.engine().my_index() as usize,
            index,
            "node {index} does not know its own index",
        );
    }
    assert_eq!(leaders, 1, "view 1 must have exactly one leader");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_rust_nodes_reach_agreement_over_a_real_gossip_mesh() {
    let nodes = build_fleet(&[0, 1, 2, 3]).await;

    let committed = run_until(nodes, Duration::from_secs(60), |_, event| {
        matches!(event, ServiceEvent::Committed { .. })
    })
    .await;

    let Some((index, ServiceEvent::Committed { view, block_hash, .. })) = committed else {
        panic!("no node committed a block within the budget");
    };
    assert!(view > 0, "commit must be in a real view");
    assert_ne!(block_hash, B256::ZERO, "commit must name a real block");
    assert!(index < VALIDATORS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn followers_commit_only_after_bodies_arrive_over_the_block_topic() {
    // The proposal names a hash; the body has to reach the followers some
    // other way, and gov5's way is the fork-scoped block topic. With one
    // proposer, nobody else ever builds the block, so a follower that commits
    // has necessarily received the body over gossip, executed it, and voted.
    //
    // This is what `four_rust_nodes_reach_agreement` cannot show: there every
    // node proposes, and the mock builds the same block for each of them.
    let nodes = build_fleet(&[0]).await;

    let mut bodies_at = std::collections::HashSet::new();
    let committed = run_until(nodes, Duration::from_secs(60), |index, event| {
        if matches!(event, ServiceEvent::BodyReceived { .. }) {
            bodies_at.insert(index);
        }
        index > 0 && matches!(event, ServiceEvent::Committed { .. })
    })
    .await;

    let Some((index, ServiceEvent::Committed { block_hash, .. })) = committed else {
        panic!("no follower committed a block within the budget");
    };
    assert!(
        bodies_at.contains(&index),
        "follower {index} committed {block_hash} without ever receiving a body",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_fleet_commits_under_gov5s_header_profile() {
    // Same fleet, gov5's header profile: the leader finishes each block with
    // the view and its BLS seal before proposing, so the hash consensus
    // agrees on is not the hash the execution layer built. Followers decode
    // bodies under the same profile. A follower commit proves the finished
    // block travelled, reconstructed, and executed on the far side.
    let nodes = build_fleet_with(&[0], true).await;

    let mut bodies_at = std::collections::HashSet::new();
    let committed = run_until(nodes, Duration::from_secs(60), |index, event| {
        if matches!(event, ServiceEvent::BodyReceived { .. }) {
            bodies_at.insert(index);
        }
        index > 0 && matches!(event, ServiceEvent::Committed { .. })
    })
    .await;

    let Some((index, ServiceEvent::Committed { .. })) = committed else {
        panic!("no follower committed a gov5-profile block within the budget");
    };
    assert!(bodies_at.contains(&index), "follower {index} committed without a body");
}

/// The same with every consensus message held until its signatures were
/// checked beside the loop: each member commits, view after view.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_fleet_commits_with_every_message_checked_before_it_is_used() {
    PROFILE1_TRANSPORT.with(|on| on.set(true));
    let nodes = build_fleet_with(&[0, 1, 2, 3], true).await;
    PROFILE1_TRANSPORT.with(|on| on.set(false));
    let mut commits = [0u32; VALIDATORS];
    let done = run_until(nodes, Duration::from_secs(60), |index, event| {
        commits[index] += u32::from(matches!(event, ServiceEvent::Committed { .. }));
        commits.iter().all(|count| *count >= 8)
    })
    .await;
    assert!(done.is_some(), "commits by member: {commits:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_with_no_payload_builder_still_votes() {
    // A fleet member that does not produce blocks is a valid configuration, and
    // the one most likely to be deployed first when joining someone else's
    // fleet. It must still participate — a node that goes quiet because it has
    // no builder is worse than useless, because it counts against quorum.
    //
    // Only node 0 can propose; the other three can do nothing but vote.
    let nodes = build_fleet(&[0]).await;

    let spoke = run_until(nodes, Duration::from_secs(60), |index, event| {
        index > 0 && matches!(event, ServiceEvent::Published { .. })
    })
    .await;

    assert!(
        spoke.is_some(),
        "a non-proposing node never spoke; it would count against quorum"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_starts_behind_pulls_the_chain_from_its_peers() {
    // Three members run and commit; the fourth arrives with an empty
    // execution layer. Its peers' status shows them ahead, it pulls the gap
    // by range, imports each block through its execution layer, and ends
    // level with them. Views are the engine's problem and not asserted here.
    //
    // Under gov5's header profile, so every header embeds its parent's
    // commit QC and the pull runs the anchor rule as a node does by default
    // (`N42_SYNC_ANCHOR=enforce`): only blocks those QCs authenticate are
    // executed.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let identity = identity();
    let (mut keys, validator_set) = validator_keys();
    let late_key = keys.pop().expect("four keys");

    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut handles = Vec::new();
    let mut first_addr = None;
    for (index, key) in keys.into_iter().enumerate() {
        let (node, addr) = build_node(index, key, &validator_set, identity, first_addr.clone(), true, true).await;
        if first_addr.is_none() {
            first_addr = Some(addr);
        }
        handles.push(spawn_node(index, node, tx.clone()));
    }

    // Let the three build a chain worth pulling.
    let mut commits = 0;
    let started = tokio::time::timeout(Duration::from_secs(60), async {
        while let Some((index, event)) = rx.recv().await {
            if index == 0 && matches!(event, ServiceEvent::Committed { .. }) {
                commits += 1;
                if commits >= 5 {
                    return;
                }
            }
        }
    })
    .await;
    started.expect("the three-member fleet commits five blocks");

    let (mut late, _) = build_node(3, late_key, &validator_set, identity, first_addr, false, true).await;
    late.service = late.service.with_sync_anchor_mode(n42_h2_node::sync_anchor::SyncAnchorMode::Enforce);
    handles.push(spawn_node(3, late, tx.clone()));

    let synced = tokio::time::timeout(Duration::from_secs(60), async {
        while let Some((index, event)) = rx.recv().await {
            if index == 3
                && let ServiceEvent::Synced { height, complete } = event
            {
                return (height, complete);
            }
        }
        panic!("event channel closed");
    })
    .await;
    for handle in handles {
        handle.abort();
    }
    let (height, complete) = synced.expect("the late member syncs within the budget");
    assert!(complete, "the pull stopped short at {height}");
    assert!(height >= 3, "synced only to {height}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_restarted_from_its_store_rejoins_and_never_revotes_a_logged_view() {
    // Four members, each with a real ConsensusStore. After the first commit
    // member 3 is stopped, rebuilt from its store directory (file vote log and
    // checkpoint, as h2_validator does), and rejoins. Every R1 view its new
    // engine asks to sign must lie above the view it had already voted in.
    use n42_h2_node::persistence::ConsensusStore;
    let identity = identity();
    let (keys, validator_set) = validator_keys();
    let root = std::env::temp_dir().join(format!("h2-fleet-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let tap_for = |store: &ConsensusStore| {
        Arc::new(TapLog { inner: store.vote_log().expect("vote log"), r1_views: Default::default() })
    };

    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut handles = Vec::new();
    let mut first_addr = None;
    let mut stores = Vec::new();
    for (index, key) in keys.iter().cloned().enumerate() {
        let dir = root.join(format!("node{index}"));
        let store = Arc::new(ConsensusStore::open(&dir).expect("store"));
        let tap = tap_for(&store);
        let (node, addr) = build_node_with_store(index, key, &validator_set, identity, first_addr.clone(), true, false, Some((store.clone(), tap)), false).await;
        if first_addr.is_none() {
            first_addr = Some(addr);
        }
        handles.push(spawn_node(index, node, tx.clone()));
        stores.push(store);
    }

    let first_view = tokio::time::timeout(Duration::from_secs(60), async {
        while let Some((index, event)) = rx.recv().await {
            if index == 3
                && let ServiceEvent::Committed { view, .. } = event
            {
                return view;
            }
        }
        panic!("event channel closed");
    })
    .await
    .expect("member 3 commits before the restart");

    let victim = handles.remove(3);
    victim.abort();
    let _ = victim.await;

    let persisted = stores[3].load().expect("load").expect("member 3 persisted state before stopping");
    assert!(persisted.last_voted_view >= 1, "member 3 had voted before the restart");
    let tap = tap_for(&stores[3]);
    let (node, _) = build_node_with_store(3, keys[3].clone(), &validator_set, identity, first_addr, true, false, Some((stores[3].clone(), tap.clone())), false).await;
    assert!(node.service.engine().last_voted_view() >= persisted.last_voted_view, "the engine starts at or above the persisted vote watermark");
    assert!(node.service.engine().locked_qc().view >= persisted.locked_qc.view, "the engine keeps the persisted lock");
    handles.push(spawn_node(3, node, tx.clone()));

    let later = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some((index, event)) = rx.recv().await {
            if index == 3
                && let ServiceEvent::Committed { view, .. } = event
                && view > first_view
            {
                return view;
            }
        }
        panic!("event channel closed");
    })
    .await;
    for handle in handles {
        handle.abort();
    }
    let revotes: Vec<u64> = tap.r1_views.lock().expect("tap").iter().copied().filter(|v| *v <= persisted.last_voted_view).collect();
    let _ = std::fs::remove_dir_all(&root);
    assert!(revotes.is_empty(), "the restarted engine tried to sign R1 in already-voted views {revotes:?} (persisted {})", persisted.last_voted_view);
    let later = later.expect("the restarted member commits a later block");
    assert!(later > first_view);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_whose_journal_was_wiped_takes_w0_plus_two_from_signed_view_reports() {
    // v1.4 V14-1. Four members with stores. After a commit member 3 is
    // stopped, its consensus datadir wiped, and it restarts journal-less with
    // no operator floor: it abstains, asks its peers for signed view reports
    // until 2f + 1 of one round count, and persists the floor W0 + 2. W0 is at
    // least the view the fleet had committed when it stopped, and the
    // rejoined member never signs a Round-1 vote at or below its floor.
    use n42_h2_node::persistence::{ConsensusStore, VoteFloorRecord};
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let identity = identity();
    let (keys, validator_set) = validator_keys();
    let root = std::env::temp_dir().join(format!("h2-fleet-v14-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let tap_for = |store: &ConsensusStore| {
        Arc::new(TapLog { inner: store.vote_log().expect("vote log"), r1_views: Default::default() })
    };

    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut handles = Vec::new();
    let mut first_addr = None;
    let mut addrs = Vec::new();
    for (index, key) in keys.iter().cloned().enumerate() {
        let dir = root.join(format!("node{index}"));
        let store = Arc::new(ConsensusStore::open(&dir).expect("store"));
        let tap = tap_for(&store);
        let (node, addr) =
            build_node_with_store(index, key, &validator_set, identity, first_addr.clone(), true, false, Some((store.clone(), tap)), false)
                .await;
        if first_addr.is_none() {
            first_addr = Some(addr.clone());
        }
        addrs.push(addr);
        handles.push(spawn_node(index, node, tx.clone()));
    }

    let committed = tokio::time::timeout(Duration::from_secs(60), async {
        let mut highest = 0;
        while let Some((_, event)) = rx.recv().await {
            if let ServiceEvent::Committed { view, .. } = event {
                highest = highest.max(view);
                if highest >= 3 {
                    return highest;
                }
            }
        }
        panic!("event channel closed");
    })
    .await
    .expect("the fleet commits before the wipe");

    let victim = handles.remove(3);
    victim.abort();
    let _ = victim.await;
    let dir3 = root.join("node3");
    std::fs::remove_dir_all(&dir3).expect("wipe member 3's consensus datadir");
    let store3 = Arc::new(ConsensusStore::open(&dir3).expect("a fresh store"));
    assert!(store3.load().expect("load").is_none(), "no journal");
    let tap = tap_for(&store3);
    let (node, _) =
        build_node_with_store(3, keys[3].clone(), &validator_set, identity, first_addr, true, false, Some((store3.clone(), tap.clone())), true)
            .await;
    // A fleet is a static full mesh: the rejoining member asks every member
    // it is connected to, so it dials the other two as well.
    let mut node = node;
    for addr in &addrs[1..3] {
        node.service.transport_mut().dial(addr.clone()).expect("dial");
    }
    assert!(node.service.engine().vote_floor().is_abstaining(), "abstains until W0");
    assert!(node.service.view_reports().is_collecting());
    handles.push(spawn_node(3, node, tx.clone()));

    let floor = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let Ok(VoteFloorRecord::Set(floor)) = store3.vote_floor() {
                return floor;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the journal-less member persists a floor from its peers' reports, and a commit above it");
    // The peers held a certificate of at least the committed view: W0 >= it.
    assert!(floor >= committed + 2, "floor {floor} = W0 + 2 with W0 >= {committed}");

    let later = tokio::time::timeout(Duration::from_secs(60), async {
        while let Some((index, event)) = rx.recv().await {
            if index == 3
                && let ServiceEvent::Committed { view, .. } = event
                && view > floor
            {
                return view;
            }
        }
        panic!("event channel closed");
    })
    .await;
    for handle in handles {
        handle.abort();
    }
    let below: Vec<u64> = tap.r1_views.lock().expect("tap").iter().copied().filter(|v| *v <= floor).collect();
    let _ = std::fs::remove_dir_all(&root);
    assert!(below.is_empty(), "R1 votes at or below the floor {floor}: {below:?}");
    let later = later.expect("the rejoined member commits above its floor");
    assert!(later > floor);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fleet_started_from_one_bundle_with_nobody_ahead_commits_above_its_floor() {
    // CP1 cold start: four members with fresh journals, every one started
    // from the same bundle (its anchor CommitQC at a far view on the block
    // every member holds), an operator floor eight views above the anchor,
    // and no peer ahead to pull a QC from. Each seeds its lock and view
    // from the anchor at start (h2_validator's order: after the engine is
    // configured, before the service runs), so the fleet leaves the
    // anchor's view by timeouts and commits above the floor; nobody signs a
    // Round-1 vote at or below it.
    use n42_h2_node::cp1_anchor::{encode_anchor_payload, seed_from_anchor, AnchorSeed};
    use n42_h2_node::persistence::ConsensusStore;
    const V: u64 = 14_701_376;
    let floor = V + 8;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let identity = identity();
    let (keys, validator_set) = validator_keys();
    let root = std::env::temp_dir().join(format!("h2-fleet-cp1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);

    // The bundle: a CommitQC at V on the head (genesis here), zero changes
    // hash under H2-v4, signed by three of the four.
    let mut probe = ConsensusEngine::new(0, keys[0].clone(), validator_set.clone(), 1_000, 4_000, mpsc::channel(1).0);
    probe.enable_h2_v4_signing(identity);
    let profile = probe.signing_profile();
    let message = profile.commit_message(V, identity.genesis_hash, B256::ZERO);
    let mut collector = n42_h2_consensus::VoteCollector::new(V, identity.genesis_hash, validator_set.len());
    for (i, key) in keys.iter().enumerate().take(3) {
        collector.add_vote(i as u32, profile.sign(key, &message)).expect("a vote");
    }
    let qc = collector.build_qc_with_profile_message(&validator_set, &message, profile).expect("a QC");
    let payload = encode_anchor_payload(&qc, Vec::new()).expect("payload");

    let seeded = std::sync::Mutex::new(Vec::new());
    let prepare = |engine: &mut ConsensusEngine| {
        engine.set_vote_floor(floor).expect("operator floor");
        seeded.lock().expect("seeded").push(seed_from_anchor(engine, Some(&payload), false, Some((0, identity.genesis_hash))));
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut handles = Vec::new();
    let mut taps = Vec::new();
    let mut first_addr = None;
    for (index, key) in keys.iter().cloned().enumerate() {
        let dir = root.join(format!("node{index}"));
        let store = Arc::new(ConsensusStore::open(&dir).expect("store"));
        assert!(store.load().expect("load").is_none(), "a fresh journal");
        let tap = Arc::new(TapLog { inner: store.vote_log().expect("vote log"), r1_views: Default::default() });
        taps.push(tap.clone());
        let (node, addr) = build_node_prepared(
            index, key, &validator_set, identity, first_addr.clone(), true, false, Some((store.clone(), tap)), false, &prepare,
        )
        .await;
        assert_eq!(node.service.engine().current_view(), V + 1, "member {index} starts at the anchor's view + 1");
        assert_eq!(node.service.engine().journalled_enter(), V + 1, "member {index}: the entry is journalled");
        if first_addr.is_none() {
            first_addr = Some(addr);
        }
        handles.push(spawn_node(index, node, tx.clone()));
    }
    assert!(
        seeded.lock().expect("seeded").iter().all(|s| *s == AnchorSeed::Seeded { qc_view: V, view: V + 1 }),
        "every member seeded"
    );

    let committed = tokio::time::timeout(Duration::from_secs(90), async {
        while let Some((_, event)) = rx.recv().await {
            if let ServiceEvent::Committed { view, .. } = event
                && view > floor
            {
                return view;
            }
        }
        panic!("event channel closed");
    })
    .await;
    for handle in handles {
        handle.abort();
    }
    let below: Vec<u64> =
        taps.iter().flat_map(|tap| tap.r1_views.lock().expect("tap").clone()).filter(|v| *v <= floor).collect();
    let _ = std::fs::remove_dir_all(&root);
    let committed = committed.expect("the fleet commits a block above its floor");
    assert!(committed > floor);
    assert!(below.is_empty(), "R1 votes at or below the floor {floor}: {below:?}");
}

/// Only committed blocks are named safe or finalized. Under leader tenures
/// with the build ahead on, a leader asks for the next build when its own
/// block's import lands, which is before that block's `CommitQC`. The head of
/// a build's forkchoice is its parent, and that one may be certified alone: a
/// view that ends between `PrepareQC` and `CommitQC` is followed by a block on
/// it. Safe and finalized stay on blocks this member's driver has sent a
/// commit forkchoice for, and every one of those is a commit of the fleet:
/// the test waits until each was told of.
/// That a build *ahead* waits for its parent's commit is shown in
/// `n42-h2-execution`'s `latest_is_committed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn under_leader_tenures_only_committed_blocks_are_safe_or_finalized() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let identity = identity();
    let (keys, validator_set) = validator_keys();
    let tenure = |engine: &mut ConsensusEngine| engine.set_leader_tenure(4);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut handles = Vec::new();
    let mut els = Vec::new();
    let mut first_addr = None;
    for (index, key) in keys.into_iter().enumerate() {
        let (node, addr) =
            build_node_prepared(index, key, &validator_set, identity, first_addr.clone(), true, false, None, false, &tenure)
                .await;
        let Node { service, el } = node;
        els.push(el.clone());
        if first_addr.is_none() {
            first_addr = Some(addr);
        }
        handles.push(spawn_node(index, Node { service: service.with_build_ahead(true), el }, tx.clone()));
    }
    // Past a tenure handover and well into the second tenure, and until the
    // members have told of every commit those calls name: the event comes
    // after the forkchoice.
    let mut commits = std::collections::HashSet::new();
    let calls = tokio::time::timeout(Duration::from_secs(90), async {
        let mut calls: Vec<Vec<n42_h2_execution::ElCall>> = Vec::new();
        while let Some((_, event)) = rx.recv().await {
            if let ServiceEvent::Committed { view, block_hash, .. } = event {
                commits.insert(block_hash);
                if view >= 10 && calls.is_empty() {
                    calls = els.iter().map(|el| el.calls()).collect();
                }
                let told = |call: &n42_h2_execution::ElCall| match call {
                    n42_h2_execution::ElCall::ForkchoiceUpdated(state) => commits.contains(&state.head_block_hash),
                    _ => true,
                };
                if !calls.is_empty() && calls.iter().flatten().all(told) {
                    return calls;
                }
            }
        }
        panic!("event channel closed");
    })
    .await;
    for handle in handles {
        handle.abort();
    }
    let calls = calls.expect("the fleet commits through two tenures");

    let mut builds = 0;
    for (index, calls) in calls.into_iter().enumerate() {
        // Zero says "unchanged".
        let mut committed = std::collections::HashSet::from([identity.genesis_hash, B256::ZERO]);
        for call in calls {
            let (state, build) = match call {
                n42_h2_execution::ElCall::ForkchoiceUpdated(state) => (state, false),
                n42_h2_execution::ElCall::ForkchoiceUpdatedWithAttrs(state) => (state, true),
                _ => continue,
            };
            if build {
                builds += 1;
            } else {
                committed.insert(state.head_block_hash);
            }
            for tag in [state.safe_block_hash, state.finalized_block_hash] {
                assert!(committed.contains(&tag), "member {index}: safe or finalized before its commit: {state:?}");
            }
        }
    }
    assert!(builds >= 8, "the leaders built ({builds} build forkchoices)");
}

/// A member for the TC-gap tests: no store, no payload builder, a base view
/// timeout of `base_ms`, `/rpc/view_cert/1` on or off, and the other
/// members' peer ids known out of band (a static mesh).
#[allow(clippy::too_many_arguments)]
async fn build_gap_node(
    index: usize,
    key: BlsSecretKey,
    validator_set: &ValidatorSet,
    peer: Option<libp2p::Multiaddr>,
    keypair: libp2p::identity::Keypair,
    base_ms: u64,
    view_certs: bool,
    members: &[libp2p::PeerId],
) -> (Node, libp2p::Multiaddr) {
    build_gap_node_prepared(index, key, validator_set, peer.as_slice(), keypair, base_ms, view_certs, members, &|_| {}).await
}

/// [`build_gap_node`] dialling every one of `peers`, with `prepare` run on
/// the configured engine before the service takes it (where `h2_validator`
/// seeds the CP1 anchor and sets the operator floor).
#[allow(clippy::too_many_arguments)]
async fn build_gap_node_prepared(
    index: usize,
    key: BlsSecretKey,
    validator_set: &ValidatorSet,
    peers: &[libp2p::Multiaddr],
    keypair: libp2p::identity::Keypair,
    base_ms: u64,
    view_certs: bool,
    members: &[libp2p::PeerId],
    prepare: &dyn Fn(&mut ConsensusEngine),
) -> (Node, libp2p::Multiaddr) {
    let identity = identity();
    let mut config = TransportConfig::new(identity).with_listen_addr("/ip4/127.0.0.1/tcp/0".parse().unwrap());
    for addr in peers {
        config = config.with_peer(addr.clone());
    }
    let mut transport = H2V4Transport::with_keypair(config, keypair).expect("transport");
    let listen_addr = loop {
        match transport.next_event().await {
            Some(TransportEvent::Listening(addr)) => break addr,
            Some(_) => {}
            None => panic!("transport ended before listening"),
        }
    };
    let addr = listen_addr.with(libp2p::multiaddr::Protocol::P2p(*transport.local_peer_id()));
    let (output_tx, output_rx) = mpsc::channel::<EngineOutput>(256);
    let mut engine =
        ConsensusEngine::new(index as u32, key, validator_set.clone(), base_ms, base_ms * 4, output_tx);
    engine.enable_h2_v4_signing(identity);
    prepare(&mut engine);
    let el = MockExecutionLayer::on_genesis(identity.genesis_hash);
    let driver = ExecutionDriver::new(el.clone(), identity.genesis_hash);
    // Gossip-only votes: no vote hello, so no mapping is learned beyond
    // `members` (empty for the cold-start case).
    let mut service = H2Service::new(transport, engine, driver, output_rx, VALIDATORS)
        .with_vote_transport(n42_h2_node::direct_votes::VoteTransport::Gossip)
        .with_view_certs(view_certs);
    for member in members {
        service.add_view_report_member(*member);
    }
    (Node { service, el }, addr)
}

/// mxb3 case N, and case B under it. Members 0 and 1 time out view 1 and
/// wait for a third Timeout (member 2 is down). Member 3 then (re)starts
/// fresh: its own Timeout(1) completes TC(1) on 0 and 1, which enter
/// VAT(1) = 2. Nothing reaches 3: the others' Timeouts(1) went out before it
/// connected and their repeats are byte-identical, so gossipsub drops them
/// as duplicates (case B); view 2's `NewView` goes to its leader, member 2.
/// Returns how long after the TC entered 2 at member 0 or 1 member 3 left
/// view 1 (`None`: not within `wait`).
async fn tc_gap(view_certs: bool, wait: Duration) -> Option<Duration> {
    tc_gap_with(view_certs, true, wait).await.0
}

/// Drives `node` until `stop` turns true, then hands it back.
fn spawn_stoppable(
    index: usize,
    node: Node,
    tx: mpsc::UnboundedSender<(usize, ServiceEvent)>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<Node> {
    spawn_counted(index, node, tx, stop, tokio::sync::watch::channel(Default::default()).0)
}

/// [`spawn_stoppable`], with the node's `view_cert` counters told after each
/// step.
fn spawn_counted(
    index: usize,
    mut node: Node,
    tx: mpsc::UnboundedSender<(usize, ServiceEvent)>,
    mut stop: tokio::sync::watch::Receiver<bool>,
    counters: tokio::sync::watch::Sender<n42_h2_node::view_certs::ViewCertStats>,
) -> tokio::task::JoinHandle<Node> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop.changed() => return node,
                stepped = node.service.step() => match stepped {
                    Ok(events) => {
                        for event in events {
                            let _ = tx.send((index, event));
                        }
                        counters.send_replace(node.service.view_certs().stats());
                    }
                    Err(_) => return node,
                },
            }
        }
    })
}

/// [`tc_gap`]; `mapped` false starts every node with an empty member map
/// (no fleet peer ids, no vote hellos): nothing maps a peer to a member.
/// Also returns the `view_cert` counters of members 0, 1 and 3.
async fn tc_gap_with(
    view_certs: bool,
    mapped: bool,
    wait: Duration,
) -> (Option<Duration>, Vec<n42_h2_node::view_certs::ViewCertStats>) {
    const BASE_MS: u64 = 3_000;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let (keys, validator_set) = validator_keys();
    let keypairs: Vec<_> = (0..3).map(|_| libp2p::identity::Keypair::generate_ed25519()).collect();
    let ids: Vec<libp2p::PeerId> =
        if mapped { keypairs.iter().map(|k| k.public().to_peer_id()).collect() } else { Vec::new() };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let (n0, addr0) =
        build_gap_node(0, keys[0].clone(), &validator_set, None, keypairs[0].clone(), BASE_MS, view_certs, &ids).await;
    // Unmapped: dial member 0 by address alone, so it is no fleet peer.
    let addr0: libp2p::Multiaddr = if mapped {
        addr0
    } else {
        addr0.iter().filter(|p| !matches!(p, libp2p::multiaddr::Protocol::P2p(_))).collect()
    };
    let (n1, _) = build_gap_node(1, keys[1].clone(), &validator_set, Some(addr0.clone()), keypairs[1].clone(), BASE_MS, view_certs, &ids)
        .await;
    let mut handles =
        vec![spawn_stoppable(0, n0, tx.clone(), stop_rx.clone()), spawn_stoppable(1, n1, tx.clone(), stop_rx.clone())];
    // 0 and 1 mesh, then time out view 1 (one base timeout).
    tokio::time::sleep(Duration::from_millis(BASE_MS + 2_000)).await;
    let (n3, _) = build_gap_node(3, keys[3].clone(), &validator_set, Some(addr0), keypairs[2].clone(), BASE_MS, view_certs, &ids)
        .await;
    handles.push(spawn_stoppable(3, n3, tx.clone(), stop_rx));
    drop(tx);
    let outcome = tokio::time::timeout(Duration::from_secs(40), async {
        let mut tc_at = None;
        loop {
            let deadline = tc_at.map(|at: tokio::time::Instant| at + wait);
            let next = match deadline {
                Some(deadline) => match tokio::time::timeout_at(deadline, rx.recv()).await {
                    Ok(next) => next,
                    Err(_) => return None,
                },
                None => rx.recv().await,
            };
            match next {
                Some((index, ServiceEvent::ViewChanged { new_view })) if new_view >= 2 => {
                    if index == 3 {
                        return Some(tc_at.map_or(Duration::ZERO, |at| at.elapsed()));
                    }
                    tc_at.get_or_insert_with(tokio::time::Instant::now);
                }
                Some(_) => {}
                None => return None,
            }
        }
    })
    .await
    .expect("TC(1) never formed on members 0 and 1");
    let _ = stop_tx.send(true);
    let mut stats = Vec::new();
    for handle in handles {
        stats.push(handle.await.expect("node task").service.view_certs().stats());
    }
    (outcome, stats)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_member_leaves_the_view_its_timeout_completed_within_a_second_or_two_via_view_cert() {
    // R3(a) asks at once, racing the Timeout gossip; if it loses, the R3(b)
    // ask at 1 s (delayed to 1.05 s after the (a) ask) brings the TC.
    let left = tc_gap(true, Duration::from_secs(6)).await.expect("member 3 never left view 1");
    println!("member 3 left view 1 {left:?} after the TC formed");
    // Without the rule it leaves at 3.0 s (the others time out view 2).
    assert!(left <= Duration::from_millis(1_500), "left {left:?} after the TC formed");
}

/// Test 1 (draft 5, the B / Q4 cold start): no node maps any peer to a
/// member (no fleet peer ids, no vote hellos). The restarted member still
/// asks its unmapped peers, they still serve it, and it leaves the view.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_no_mapping_learned_a_restarted_member_is_still_asked_and_served() {
    let (left, stats) = tc_gap_with(true, false, Duration::from_secs(6)).await;
    println!("member 3 left view 1 {left:?} after the TC formed; stats {stats:?}");
    let (n0, n1, n3) = (stats[0], stats[1], stats[2]);
    assert!(n3.asked > 0 && n3.asked_unmapped == n3.asked, "member 3 asked its unmapped peers: {n3:?}");
    assert!(n0.served + n1.served > 0, "an unmapped asker was served: {n0:?} {n1:?}");
    assert!(n3.entered > 0, "member 3 left the view on a served certificate: {n3:?}");
    let left = left.expect("member 3 never left view 1");
    assert!(left <= Duration::from_millis(1_500), "left {left:?} after the TC formed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_view_cert_a_restarted_member_stays_in_the_view_its_timeout_completed() {
    // The contrast: without the rule nothing brings TC(1) to member 3 before
    // the others time out view 2 (a full base timeout or more).
    assert_eq!(tc_gap(false, Duration::from_secs(2)).await, None, "left without view_cert");
}

/// A CP1 anchor payload: a `CommitQC` at `view` on the genesis block (every
/// member's execution-layer head here), zero changes hash, signed by three
/// of the four.
fn genesis_anchor(view: u64, keys: &[BlsSecretKey], validator_set: &ValidatorSet) -> Vec<u8> {
    let identity = identity();
    let mut probe = ConsensusEngine::new(0, keys[0].clone(), validator_set.clone(), 1_000, 4_000, mpsc::channel(1).0);
    probe.enable_h2_v4_signing(identity);
    let profile = probe.signing_profile();
    let message = profile.commit_message(view, identity.genesis_hash, B256::ZERO);
    let mut collector = n42_h2_consensus::VoteCollector::new(view, identity.genesis_hash, validator_set.len());
    for (i, key) in keys.iter().enumerate().take(3) {
        collector.add_vote(i as u32, profile.sign(key, &message)).expect("a vote");
    }
    let qc = collector.build_qc_with_profile_message(validator_set, &message, profile).expect("a QC");
    n42_h2_node::cp1_anchor::encode_anchor_payload(&qc, Vec::new()).expect("payload")
}

/// What the cold-start tests saw of member 3.
#[derive(Debug)]
struct ColdStart {
    /// How long after member 3's service started it left its start view
    /// (`None`: not within the budget).
    left: Option<Duration>,
    /// The view it left for.
    entered_view: Option<u64>,
    /// Its `view_cert` counters at the end.
    stats: n42_h2_node::view_certs::ViewCertStats,
}

/// mxv2 Q3/Q6: members 0 and 1 run from a CP1 anchor at `HIGH` (view
/// `HIGH + 1`, locked on its `CommitQC`), with a 30 s base timeout so they
/// stay silent after their one AM42 Timeout. Six seconds later member 3
/// cold-starts from an older anchor at `LOW`, with its own 30 s timer,
/// dialling both; `floor` is its operator vote floor (`None`: none). With a
/// floor above its start view AM42 sends no Timeout ("already voted in this
/// view; no Timeout") and its peers' connections came up before R3(a)
/// opened, so only the start ask can bring it the `CommitQC` of `HIGH`.
async fn cold_start(floor: Option<u64>, budget: Duration) -> ColdStart {
    use n42_h2_node::cp1_anchor::{seed_from_anchor, AnchorSeed};
    const HIGH: u64 = 10;
    const LOW: u64 = 5;
    const BASE_MS: u64 = 30_000;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let genesis = identity().genesis_hash;
    let (keys, validator_set) = validator_keys();
    let keypairs: Vec<_> = (0..3).map(|_| libp2p::identity::Keypair::generate_ed25519()).collect();
    let ids: Vec<libp2p::PeerId> = keypairs.iter().map(|k| k.public().to_peer_id()).collect();
    let high = genesis_anchor(HIGH, &keys, &validator_set);
    let low = genesis_anchor(LOW, &keys, &validator_set);
    let seed_high = |engine: &mut ConsensusEngine| {
        let seeded = seed_from_anchor(engine, Some(&high), false, Some((0, genesis)));
        assert_eq!(seeded, AnchorSeed::Seeded { qc_view: HIGH, view: HIGH + 1 });
    };
    let seed_low = |engine: &mut ConsensusEngine| {
        if let Some(floor) = floor {
            engine.set_vote_floor(floor).expect("operator floor");
        }
        let seeded = seed_from_anchor(engine, Some(&low), false, Some((0, genesis)));
        assert_eq!(seeded, AnchorSeed::Seeded { qc_view: LOW, view: LOW + 1 });
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let (n0, addr0) =
        build_gap_node_prepared(0, keys[0].clone(), &validator_set, &[], keypairs[0].clone(), BASE_MS, true, &ids, &seed_high)
            .await;
    let (n1, addr1) = build_gap_node_prepared(
        1, keys[1].clone(), &validator_set, std::slice::from_ref(&addr0), keypairs[1].clone(), BASE_MS, true, &ids, &seed_high,
    )
    .await;
    let mut handles =
        vec![spawn_stoppable(0, n0, tx.clone(), stop_rx.clone()), spawn_stoppable(1, n1, tx.clone(), stop_rx.clone())];
    // 0 and 1 mesh and announce view HIGH + 1 once; then they are silent,
    // and their Timeouts leave the gossip caches.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let (n3, _) = build_gap_node_prepared(
        3, keys[3].clone(), &validator_set, &[addr0, addr1], keypairs[2].clone(), BASE_MS, true, &ids, &seed_low,
    )
    .await;
    assert_eq!(n3.service.engine().current_view(), LOW + 1, "member 3 starts at its anchor's view + 1");
    let started = tokio::time::Instant::now();
    let (counters, mut counted) = tokio::sync::watch::channel(Default::default());
    handles.push(spawn_counted(3, n3, tx.clone(), stop_rx, counters));
    drop(tx);
    let left = tokio::time::timeout(budget, async {
        while let Some((index, event)) = rx.recv().await {
            if index == 3
                && let ServiceEvent::ViewChanged { new_view } = event
                && new_view > LOW + 1
            {
                return Some((started.elapsed(), new_view));
            }
        }
        None
    })
    .await
    .ok()
    .flatten();
    // The peers' Timeouts may take it on before a reply is read; the reply
    // still comes, and the test is about it.
    let _ = tokio::time::timeout(budget, counted.wait_for(|stats| stats.entered + stats.not_ahead > 0)).await;
    let _ = stop_tx.send(true);
    let mut stats = Vec::new();
    for handle in handles {
        stats.push(handle.await.expect("node task").service.view_certs().stats());
    }
    ColdStart { left: left.map(|(at, _)| at), entered_view: left.map(|(_, view)| view), stats: stats[2] }
}

/// mxv2 Q3/Q6 (the fix): a CP1 cold start below its floor sends no Timeout
/// on entry, and its peers came up before R3(a) could open. It still asks
/// every connected peer once at start, and the reply (the `CommitQC` of view
/// 10) moves it to view 11, long before its own 30 s timer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cp1_cold_start_below_its_floor_asks_its_connected_peers_at_start() {
    let seen = cold_start(Some(40), Duration::from_secs(8)).await;
    println!("cold start below the floor: {seen:?}");
    assert!(seen.stats.asked > 0, "asked at start: {:?}", seen.stats);
    assert!(seen.stats.asked <= 2, "at most once per peer: {:?}", seen.stats);
    assert!(seen.stats.entered > 0, "a reply moved it on: {:?}", seen.stats);
    assert_eq!(seen.entered_view, Some(11), "entered on the CommitQC of view 10");
    assert!(seen.left.is_some_and(|at| at < Duration::from_secs(1)), "left at start, not on a timer: {seen:?}");
}

/// The AM42 path unchanged: a CP1 cold start with no floor announces a
/// Timeout on entry, and R3(a) asks each connected peer once off that
/// Timeout (the start ask does not run a second time), and it moves on well
/// before the first R3(b) step could. Which message moves it is a race: the
/// peers answer the stale Timeout with their own as well
/// (`answer_stale_timeout`), and when both of those land before the first
/// reply the replies find it in view 11 already (`not_ahead`; 1 run in 5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_am42_announced_start_asks_each_peer_exactly_once_at_start() {
    let seen = cold_start(None, Duration::from_secs(8)).await;
    println!("cold start with an AM42 Timeout: {seen:?}");
    assert!(seen.stats.asked > 0 && seen.stats.asked <= 2, "each peer at most once: {:?}", seen.stats);
    assert!(seen.stats.entered + seen.stats.not_ahead > 0, "a certificate came back: {:?}", seen.stats);
    assert_eq!(seen.entered_view, Some(11));
    // The first R3(b) step is 1 s after the Timeout: leaving sooner is R3(a).
    assert!(seen.left.is_some_and(|at| at < Duration::from_secs(1)), "left on the start ask: {seen:?}");
}
