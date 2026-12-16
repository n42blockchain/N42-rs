// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unit tests for the service loop's private bookkeeping.
//!
//! Each test builds one real [`H2Service`] (a libp2p transport listening on
//! `127.0.0.1:0`, a real consensus engine, the mock execution layer) and calls
//! the loop's private steps directly with synthetic transport events, so what
//! is asserted is the state the step leaves behind and the calls it makes on
//! the execution layer, not that a function ran. Nothing here waits on the
//! network without a bound.

use super::*;
use alloy_primitives::Address;
use n42_h2_consensus::{ValidatorInfo, ValidatorSet};
use n42_h2_execution::{ElCall, MockBehaviour, MockExecutionLayer};
use n42_h2_net::{BlockChunk, TransportConfig};
use n42_h2_primitives::bls::BlsSecretKey;

const ID: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 96, genesis_hash: B256::repeat_byte(0x42) };

/// Everything a test needs around one service.
struct Rig {
    svc: H2Service<MockExecutionLayer>,
    el: MockExecutionLayer,
    addr: libp2p::Multiaddr,
    /// The kind of every transport event a pump handed to the service.
    seen: Vec<&'static str>,
    /// The validator keys of the rig's set, to sign certificates with.
    keys: Vec<BlsSecretKey>,
}

fn keys(count: usize) -> (Vec<BlsSecretKey>, ValidatorSet) {
    let keys: Vec<BlsSecretKey> = (0..count).map(|_| BlsSecretKey::random().expect("bls keygen")).collect();
    let infos: Vec<ValidatorInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| ValidatorInfo {
            address: Address::with_last_byte(i as u8 + 1),
            bls_public_key: key.public_key(),
            p2p_peer_id: None,
        })
        .collect();
    let faults = u32::from(count >= 4);
    (keys, ValidatorSet::new(&infos, faults))
}

/// One member of `count` validators, optionally dialing `dial`.
async fn node(count: usize, index: usize, dial: Option<libp2p::Multiaddr>) -> Rig {
    let (keys, set) = keys(count);
    node_in(&keys, &set, index, dial).await
}

async fn node_in(keys: &[BlsSecretKey], set: &ValidatorSet, index: usize, dial: Option<libp2p::Multiaddr>) -> Rig {
    node_in_with_vote_log(keys, set, index, dial, Arc::new(n42_h2_consensus::NoopVoteLog)).await
}

/// One member of `count` validators whose engine records votes in `vote_log`.
async fn node_with_vote_log(count: usize, index: usize, vote_log: Arc<dyn n42_h2_consensus::VoteLogWriter>) -> Rig {
    let (keys, set) = keys(count);
    node_in_with_vote_log(&keys, &set, index, None, vote_log).await
}

thread_local! {
    /// Whether the next rig built on this thread asks (client) and serves
    /// sync v1.1; both on, as a node runs, unless a test says otherwise.
    static SYNC_V11: std::cell::Cell<(bool, bool)> = const { std::cell::Cell::new((true, true)) };
}

/// Sets whether the rigs built next on this thread ask and serve sync v1.1.
fn set_sync_v11(client: bool, serve: bool) {
    SYNC_V11.with(|c| c.set((client, serve)));
}

thread_local! {
    /// Whether the next rig built on this thread runs a profile-1 transport
    /// (AM36 gossip validation, the AM42 transport); off unless a test says
    /// otherwise.
    static PROFILE1: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Sets whether the rigs built next on this thread run a profile-1 transport.
fn set_profile1(on: bool) {
    PROFILE1.with(|c| c.set(on));
}

async fn node_in_with_vote_log(
    keys: &[BlsSecretKey],
    set: &ValidatorSet,
    index: usize,
    dial: Option<libp2p::Multiaddr>,
    vote_log: Arc<dyn n42_h2_consensus::VoteLogWriter>,
) -> Rig {
    let (v11_client, v11_serve) = SYNC_V11.with(std::cell::Cell::get);
    let mut config = TransportConfig::new(ID)
        .with_listen_addr("/ip4/127.0.0.1/tcp/0".parse().expect("addr"))
        .with_sync_v11_client(v11_client)
        .with_sync_v11_serve(v11_serve);
    if let Some(addr) = dial {
        config = config.with_peer(addr);
    }
    if PROFILE1.with(std::cell::Cell::get) {
        config = config.with_profile1(n42_h2_net::Profile1Gossip::new(keys.len(), n42_h2_net::HeaderProfile::default()));
    }
    let mut transport = H2V4Transport::new(config).expect("transport");
    let listen = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match transport.next_event().await {
                Some(TransportEvent::Listening(addr)) => return addr,
                Some(_) => {}
                None => panic!("transport ended before listening"),
            }
        }
    })
    .await
    .expect("the transport starts listening");
    let addr = listen.with(libp2p::multiaddr::Protocol::P2p(*transport.local_peer_id()));
    let (tx, rx) = mpsc::channel::<EngineOutput>(256);
    let mut engine = ConsensusEngine::with_epoch_manager_and_vote_log(
        index as u32,
        keys[index].clone(),
        n42_h2_consensus::EpochManager::new(set.clone()),
        1_000,
        4_000,
        tx,
        vote_log,
    );
    engine.enable_h2_v4_signing(ID);
    let el = MockExecutionLayer::new();
    let driver = ExecutionDriver::new(el.clone(), ID.genesis_hash);
    let svc = H2Service::new(transport, engine, driver, rx, keys.len());
    Rig { svc, el, addr, seen: Vec::new(), keys: keys.to_vec() }
}

/// A block of the mock's shape and the gov5 RLP it travels as.
fn block(number: u64, parent: B256) -> (B256, Header, alloy_primitives::Bytes) {
    let built = MockExecutionLayer::built_block_on(number, parent);
    let header = n42_h2_consensus::N42Header::from(built.execution_data.into_block_raw().expect("raw block").header);
    let rlp = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
    (header.hash_slow(), header, alloy_primitives::Bytes::from(rlp))
}

fn chunk(rlp: &alloy_primitives::Bytes) -> BlockChunk {
    BlockChunk { fork_digest: [0; 4], rlp: rlp.clone() }
}

async fn within<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(30), f).await.expect("timed out")
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

#[test]
fn the_loop_spend_window_sums_per_kind_and_only_reports_slow_views() {
    let mut spend = LoopSpend::default();
    // Nothing is recorded before a commit opened a window.
    spend.note("body_in", std::time::Instant::now());
    assert!(spend.spent.is_empty());

    spend.open(3);
    spend.note("body_in", std::time::Instant::now());
    spend.note("body_in", std::time::Instant::now());
    spend.note("range", std::time::Instant::now());
    assert_eq!(spend.spent.len(), 2, "one entry per kind");
    assert_eq!(spend.spent[0].0, "body_in");
    assert_eq!(spend.spent[0].1, 2, "two body_in notes are counted together");
    assert_eq!((spend.spent[1].0, spend.spent[1].1), ("range", 1));
    // A window that closed at once is not worth a line.
    assert!(spend.close(4).is_none());
    assert!(spend.since.is_none(), "closing consumes the window");
    spend.spent.clear();

    // A slow window for the next view is reported, with what it holds.
    let long_ago = std::time::Instant::now().checked_sub(Duration::from_millis(80)).expect("clock");
    spend.since = Some((7, long_ago));
    spend.spent.push(("tx_gossip", 5, 1234));
    let (gap_us, parts) = spend.close(8).expect("an 80 ms window is reported");
    assert!(gap_us >= 80_000);
    assert_eq!(parts, vec![("tx_gossip", 5, 1234)]);
    assert!(spend.spent.is_empty(), "the parts are handed over");

    // A window that belongs to another view is dropped without a report.
    spend.since = Some((7, long_ago));
    assert!(spend.close(9).is_none());
    assert!(spend.since.is_none());
}

#[test]
fn a_fill_is_the_named_transactions_of_a_body_and_names_a_missing_index() {
    let (_, header, _) = block(1, B256::ZERO);
    let txs = vec![
        alloy_primitives::Bytes::from_static(&[0x01, 0xaa]),
        alloy_primitives::Bytes::from_static(&[0x02, 0xbb, 0xcc]),
        alloy_primitives::Bytes::from_static(&[0x03]),
    ];
    let body = n42_h2_net::encode_block_rlp_raw(&header, &txs, &[], None);
    let hash = header.hash_slow();

    let request = n42_h2_net::BlockTxnsRequest { hash, indices: vec![0, 2] };
    let fill = fill_from_body(&body, HeaderProfile::Ethereum, false, &request).expect("both positions exist");
    assert_eq!(fill, vec![txs[0].clone(), txs[2].clone()], "answered in the order asked");

    let request = n42_h2_net::BlockTxnsRequest { hash, indices: vec![1, 3] };
    let err = fill_from_body(&body, HeaderProfile::Ethereum, false, &request).expect_err("index 3 is past the end");
    assert_eq!(err, format!("block {hash} has no index 3"));

    let err = fill_from_body(&[0xde, 0xad], HeaderProfile::Ethereum, false, &request).expect_err("not a body");
    assert!(!err.is_empty(), "an unreadable body is refused with the decoder's reason");
}

#[tokio::test]
async fn a_range_is_served_from_the_start_until_the_first_missing_block() {
    let el = MockExecutionLayer::new();
    // Blocks 1..=3 are in the execution layer; 4 is not.
    let mut parent = B256::ZERO;
    for number in 1..=3 {
        let built = MockExecutionLayer::built_block_on(number, parent);
        parent = built.hash;
        use n42_h2_execution::ExecutionLayer;
        within(el.new_payload(built.execution_data)).await.expect("accepted");
    }
    let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(1 << 20));
    let served = within(serve_range(&el, n42_h2_net::RangeRequest { start: 2, count: 10, step: 1 }, &budget, ServeCeiling::Height(u64::MAX))).await.rlps;
    assert_eq!(served.len(), 2, "blocks 2 and 3, then block 4 is missing");
    for (rlp, number) in served.iter().zip([2u64, 3]) {
        let (_, header) = n42_h2_consensus::decode_block_body_header(rlp, HeaderProfile::Ethereum).expect("a body");
        assert_eq!(header.number, number);
    }
    let none = within(serve_range(&el, n42_h2_net::RangeRequest { start: 50, count: 5, step: 1 }, &budget, ServeCeiling::Height(u64::MAX))).await;
    assert!(none.rlps.is_empty() && !none.short_of_budget, "nothing past the head");
    let capped = within(serve_range(&el, n42_h2_net::RangeRequest { start: 1, count: 1, step: 1 }, &budget, ServeCeiling::Height(u64::MAX))).await;
    assert_eq!(capped.rlps.len(), 1, "count bounds the answer");
}

/// Audit 2026-10 B-4: range replies draw on one byte budget for every peer,
/// held until the reply is dropped (by the transport, once sent). A reply
/// the budget cannot cover in full is cut short; one it cannot start is
/// empty and says so, for the caller to answer "server busy".
#[tokio::test]
async fn range_replies_draw_on_one_byte_budget_held_until_dropped() {
    use n42_h2_execution::ExecutionLayer;
    let el = MockExecutionLayer::new();
    let mut parent = B256::ZERO;
    for number in 1..=3 {
        let built = MockExecutionLayer::built_block_on(number, parent);
        parent = built.hash;
        within(el.new_payload(built.execution_data)).await.expect("accepted");
    }
    // One KiB: one small block's worth.
    let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let request = n42_h2_net::RangeRequest { start: 1, count: 3, step: 1 };
    let first = within(serve_range(&el, request, &budget, ServeCeiling::Height(u64::MAX))).await;
    assert_eq!((first.rlps.len(), first.short_of_budget), (1, true), "cut short where the budget ends");
    assert_eq!(budget.available_permits(), 0, "held while the reply is");
    let second = within(serve_range(&el, request, &budget, ServeCeiling::Height(u64::MAX))).await;
    assert!(second.rlps.is_empty() && second.short_of_budget, "nothing left to start another");
    drop(first);
    assert_eq!(budget.available_permits(), 1, "given back with the reply");
}

/// Sync standard Q-S5 (B4): v1 serves committed blocks only. The execution
/// layer holds blocks 1..=5, three of them committed: a request inside the
/// committed height is served whole, one straddling it the committed prefix,
/// one beyond it nothing.
#[tokio::test]
async fn a_range_is_served_up_to_the_committed_height_only() {
    use n42_h2_execution::ExecutionLayer;
    let el = MockExecutionLayer::new();
    let mut hashes = vec![B256::ZERO];
    for number in 1..=5 {
        let built = MockExecutionLayer::built_block_on(number, hashes[number as usize - 1]);
        hashes.push(built.hash);
        within(el.new_payload(built.execution_data)).await.expect("accepted");
    }
    let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(1 << 20));
    let serve = |start, count, ceiling| {
        let (el, budget) = (&el, &budget);
        async move { within(serve_range(el, n42_h2_net::RangeRequest { start, count, step: 1 }, budget, ceiling)).await }
    };
    let numbers = |served: &ServedRange| -> Vec<u64> {
        served
            .rlps
            .iter()
            .map(|rlp| n42_h2_consensus::decode_block_body_header(rlp, HeaderProfile::Ethereum).expect("a body").1.number)
            .collect()
    };
    let committed = ServeCeiling::Height(3);
    assert_eq!(numbers(&serve(2, 2, committed).await), vec![2, 3], "inside");
    let straddling = serve(2, 10, committed).await;
    assert_eq!(numbers(&straddling), vec![2, 3], "straddling: the committed prefix");
    assert!(!straddling.short_of_budget);
    assert_eq!(straddling.ceiling, 3);
    assert!(serve(4, 10, committed).await.rlps.is_empty(), "beyond: nothing, though the layer holds 4 and 5");
    assert!(serve(1, 3, ServeCeiling::Height(0)).await.rlps.is_empty(), "nothing committed: nothing served");

    // After a restart, before a live commit: the restored commit's block,
    // numbered by the execution layer, and the number comes back to be kept.
    let restored = serve(1, 10, ServeCeiling::Block(hashes[2])).await;
    assert_eq!(numbers(&restored), vec![1, 2]);
    assert_eq!(restored.restored, Some((hashes[2], 2)));
    // A restored block the layer does not hold: fail closed.
    let unknown = serve(1, 10, ServeCeiling::Block(B256::repeat_byte(9))).await;
    assert!(unknown.rlps.is_empty() && unknown.restored.is_none());
}

/// `docs/P1_CATCHUP_PERF.md`: an execution layer that reads a range in one
/// call serves byte for byte what the block-by-block road serves, under the
/// same committed ceiling and up to the same first missing block.
#[tokio::test]
async fn a_bulk_range_read_serves_what_the_block_by_block_read_does() {
    use n42_h2_execution::ExecutionLayer;
    let el = MockExecutionLayer::new();
    let mut parent = B256::ZERO;
    for number in 1..=6 {
        let built = MockExecutionLayer::built_block_on(number, parent);
        parent = built.hash;
        within(el.new_payload(built.execution_data)).await.expect("accepted");
    }
    let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(1 << 20));
    let cases = [(1, 10, 6), (2, 3, 6), (3, 10, 4), (7, 5, 6), (1, 10, 0)];
    let v2 = |start, count, flags| n42_h2_net::sync_v11::bodies::RangeV2Request { start, count, max_bytes: 0, flags };
    let v2_bytes = |reply: &n42_h2_net::sync_v11::bodies::RangeV2Reply| {
        n42_h2_net::sync_v11::bodies::encode_range_v2_reply(reply, &[0; 4])
    };
    let mut by_block = Vec::new();
    for (start, count, ceiling) in cases {
        let served = within(serve_range(&el, n42_h2_net::RangeRequest { start, count, step: 1 }, &budget, ServeCeiling::Height(ceiling))).await;
        let mut replies = Vec::new();
        for flags in [0, 1] {
            let (reply, _) =
                within(serve_range_v2_metered(&el, v2(start, count, flags), &budget, ServeCeiling::Height(ceiling), None)).await;
            replies.push(v2_bytes(&reply));
        }
        by_block.push((served.rlps.clone(), replies));
    }
    el.set_behaviour(n42_h2_execution::MockBehaviour { bulk_ranges: true, ..Default::default() });
    for ((start, count, ceiling), (want, want_v2)) in cases.into_iter().zip(by_block) {
        let served = within(serve_range(&el, n42_h2_net::RangeRequest { start, count, step: 1 }, &budget, ServeCeiling::Height(ceiling))).await;
        assert_eq!(served.rlps, want, "start {start} count {count} ceiling {ceiling}");
        for (flags, want) in [0, 1].into_iter().zip(want_v2) {
            let (reply, _) =
                within(serve_range_v2_metered(&el, v2(start, count, flags), &budget, ServeCeiling::Height(ceiling), None)).await;
            assert_eq!(v2_bytes(&reply), want, "/2 start {start} count {count} ceiling {ceiling} flags {flags}");
        }
    }
}

/// CP1 section 7: below the execution layer's lowest available block (H+1
/// on a snapshot-initialised layer, whose blocks below are placeholders) a
/// peer's range or by-hash request is answered as for an unknown block, on
/// both range protocols and with or without the bulk read.
#[tokio::test]
async fn nothing_below_the_snapshot_is_served_to_peers() {
    use n42_h2_execution::ExecutionLayer;
    let el = MockExecutionLayer::new();
    let mut hashes = vec![B256::ZERO];
    for number in 1..=6 {
        let built = MockExecutionLayer::built_block_on(number, hashes[number as usize - 1]);
        hashes.push(built.hash);
        within(el.new_payload(built.execution_data)).await.expect("accepted");
    }
    let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(1 << 20));
    let numbers = |rlps: &[Vec<u8>]| -> Vec<u64> {
        rlps.iter()
            .map(|rlp| n42_h2_consensus::decode_block_body_header(rlp, HeaderProfile::Ethereum).expect("a body").1.number)
            .collect()
    };
    let v2 = |start, count| n42_h2_net::sync_v11::bodies::RangeV2Request { start, count, max_bytes: 0, flags: 0 };
    let v2_items = |reply: &n42_h2_net::sync_v11::bodies::RangeV2Reply| match reply {
        n42_h2_net::sync_v11::bodies::RangeV2Reply::Served { payloads, .. } => payloads.len(),
        n42_h2_net::sync_v11::bodies::RangeV2Reply::Refused(_) => 0,
    };
    for bulk in [false, true] {
        // H = 3: blocks 1..=3 are placeholders, 4 is the first served.
        el.set_behaviour(n42_h2_execution::MockBehaviour { bulk_ranges: bulk, lowest_available: 4, ..Default::default() });
        let ceiling = ServeCeiling::Height(6);
        let range = |start, count| within(serve_range(&el, n42_h2_net::RangeRequest { start, count, step: 1 }, &budget, ceiling));
        assert!(range(1, 10).await.rlps.is_empty(), "bulk {bulk}: a range starting below H+1 is unknown");
        assert!(range(3, 10).await.rlps.is_empty(), "bulk {bulk}");
        assert_eq!(numbers(&range(4, 10).await.rlps), vec![4, 5, 6], "bulk {bulk}");
        let (reply, _) = within(serve_range_v2_metered(&el, v2(2, 10), &budget, ceiling, None)).await;
        assert_eq!(v2_items(&reply), 0, "bulk {bulk}: /2 below H+1");
        let (reply, _) = within(serve_range_v2_metered(&el, v2(4, 10), &budget, ceiling, None)).await;
        assert_eq!(v2_items(&reply), 3, "bulk {bulk}: /2 from H+1");
    }
    // By hash: a block below H+1 is not here; one above is.
    assert!(block_from_execution_layer(&el, hashes[3]).await.is_none());
    assert!(block_from_execution_layer(&el, hashes[4]).await.is_some());
    let txns = |hash| n42_h2_net::BlockTxnsRequest { hash, indices: Vec::new() };
    assert!(txns_from_execution_layer(&el, &txns(hashes[2])).await.is_err());
    assert!(txns_from_execution_layer(&el, &txns(hashes[5])).await.is_ok());
    // A layer synced from genesis serves everything, as before.
    el.set_behaviour(n42_h2_execution::MockBehaviour::default());
    let served = within(serve_range(&el, n42_h2_net::RangeRequest { start: 1, count: 10, step: 1 }, &budget, ServeCeiling::Height(6))).await;
    assert_eq!(numbers(&served.rlps), vec![1, 2, 3, 4, 5, 6]);
    assert!(block_from_execution_layer(&el, hashes[3]).await.is_some());
}

#[test]
fn transport_event_kinds_name_what_the_loop_logs() {
    assert_eq!(transport_event_kind(&TransportEvent::Rejected { from: None, reason: "x".into() }), "rejected");
    assert_eq!(transport_event_kind(&TransportEvent::Transactions { from: None, data: Vec::new() }), "transactions");
    assert_eq!(transport_event_kind(&TransportEvent::Block { from: None, data: Vec::new() }), "block");
    assert_eq!(transport_event_kind(&TransportEvent::Subscribed), "other");
}

// ---------------------------------------------------------------------------
// Builders and configuration
// ---------------------------------------------------------------------------

#[tokio::test]
async fn block_pacing_sizes_the_re_ask_and_zero_turns_it_off() {
    let mut rig = node(1, 0, None).await;
    assert_eq!(rig.svc.propose_retry, PROPOSE_RETRY, "unconfigured: the default re-ask");

    rig.svc = rig.svc.with_block_pacing(Duration::from_millis(3_200));
    assert_eq!(rig.svc.propose_retry, Duration::from_millis(100), "a thirty-second of the pacing");
    assert_eq!(rig.svc.block_pacing, Some(Duration::from_millis(3_200)));

    rig.svc = rig.svc.with_block_pacing(Duration::from_secs(60));
    assert_eq!(rig.svc.propose_retry, PROPOSE_RETRY, "capped at the default");

    rig.svc = rig.svc.with_block_pacing(Duration::from_millis(100));
    assert_eq!(rig.svc.propose_retry, PROPOSE_RETRY_FLOOR, "a short pacing hits the floor");

    rig.svc = rig.svc.with_block_pacing(Duration::ZERO);
    assert_eq!(rig.svc.block_pacing, None, "a zero pacing is no pacing");
}

#[tokio::test]
async fn the_straggler_grace_is_off_at_zero_and_arms_progress_votes_otherwise() {
    let mut rig = node(1, 0, None).await;
    rig.svc = rig.svc.with_straggler_grace(Duration::ZERO);
    assert_eq!(rig.svc.straggler_grace, None);
    rig.svc = rig.svc.with_straggler_grace(Duration::from_millis(600));
    assert_eq!(rig.svc.straggler_grace, Some(Duration::from_millis(600)));
}

#[tokio::test]
async fn the_gov5_profile_switches_the_wire_and_keeps_the_seal_key() {
    let rig = node(1, 0, None).await;
    assert_eq!(rig.svc.header_profile, HeaderProfile::Ethereum);
    assert!(!rig.svc.native_wire);
    assert!(rig.svc.chain_seal_key.is_none());
    let svc = rig.svc.with_gov5_h2_profile(BlsSecretKey::random().expect("key"));
    assert_eq!(svc.header_profile, HeaderProfile::Gov5H2);
    assert!(svc.native_wire, "gov5 members read consensus on the native topic");
    assert!(svc.chain_seal_key.is_some(), "the build chain seals with this key");

    let rig = node(1, 0, None).await;
    let svc = rig.svc.with_header_profile(HeaderProfile::Gov5H2).with_direct_block_push(true).with_build_ahead(true);
    assert_eq!(svc.header_profile, HeaderProfile::Gov5H2);
    assert!(!svc.native_wire, "the profile alone does not change the topic");
    assert!(svc.direct_push);
    assert!(svc.prepare_ahead);
}

#[tokio::test]
async fn a_service_describes_itself_for_logs() {
    let rig = node(1, 0, None).await;
    let text = format!("{:?}", rig.svc);
    assert!(text.contains("H2Service"));
    assert!(text.contains("validator_count: 1"));
    assert!(text.contains("proposes: false"), "no builder was given");
    assert!(rig.svc.time_to_timeout() <= Duration::from_millis(1_000), "the view clock is the pacemaker's");
    assert!(rig.svc.time_to_timeout() > Duration::ZERO);
}

#[tokio::test]
async fn the_pacing_tick_is_the_head_seen_plus_the_pacing() {
    let mut rig = node(1, 0, None).await;
    let head = B256::repeat_byte(9);
    assert_eq!(rig.svc.pacing_tick(&head, 1), None, "no pacing is configured");
    rig.svc = rig.svc.with_block_pacing(Duration::from_millis(400));
    assert_eq!(rig.svc.pacing_tick(&head, 1), None, "the head has not been seen");
    let seen = std::time::Instant::now();
    rig.svc.block_seen.insert(head, seen);
    assert_eq!(rig.svc.pacing_tick(&head, 1), Some(seen + Duration::from_millis(400)));
}

#[tokio::test]
async fn on_a_slot_grid_the_tick_is_the_remembered_slot_boundary() {
    // A17 / AM27: the slot is chosen once per (parent, view) and kept, so a
    // build prepared ahead and the proposal at the boundary stamp the same
    // slot; the pacing tick is that slot's start.
    let mut rig = node(1, 0, None).await;
    let now_secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let grid = n42_h2_consensus::SlotGrid { genesis_time: now_secs - 800, interval_ms: 8_000 };
    rig.svc.header_rules = n42_h2_consensus::HeaderRules::profile1(1, 1, None).with_slot_grid(Some(grid));
    rig.svc = rig.svc.with_block_pacing(Duration::from_millis(8_000));
    let head = B256::repeat_byte(9);
    assert_eq!(rig.svc.pacing_tick(&head, 7), None, "no slot chosen yet");
    // A parent of the slot just begun or ending: the slot after it.
    let parent_time = grid.slot_start((now_secs - grid.genesis_time) / 8);
    let slots = rig.svc.proposal_slots.clone();
    let start = slots.slot_start_ms(Some(grid), head, 7, Some(parent_time), None).expect("a slot");
    assert_eq!(start, (parent_time + 8) * 1000);
    assert_eq!(slots.slot_start_ms(Some(grid), head, 7, Some(parent_time), None), Some(start), "kept");
    let tick = rig.svc.pacing_tick(&head, 7).expect("the boundary");
    let ahead = tick.saturating_duration_since(std::time::Instant::now());
    assert!(ahead <= Duration::from_secs(8), "{ahead:?}");
    // Another view on the same parent chooses afresh.
    assert_eq!(slots.slot_start_ms(None, head, 8, Some(parent_time), None), None, "no grid, no slot");
    assert_eq!(rig.svc.pacing_tick(&head, 8), None);
}

#[tokio::test]
async fn on_a_sub_second_grid_the_parent_slot_is_tracked_in_milliseconds() {
    // AM27a: at 30 ms a second holds ~33 slots, so a block this node built
    // names its slot only locally. A chained build sealed before its own
    // slot began must still take the slot after it, not one read from the
    // parent's seconds.
    let now_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let grid = n42_h2_consensus::SlotGrid { genesis_time: now_ms / 1000 - 100, interval_ms: 30 };
    let slots = ProposalSlots::default();
    let (grandparent, parent) = (B256::repeat_byte(1), B256::repeat_byte(2));
    // The slot this node proposes the parent in, chosen as usual: the first
    // slot not in the past, on the millisecond grid.
    let first = slots.slot_start_ms(Some(grid), grandparent, 4, Some(now_ms / 1000), None).expect("a slot");
    assert!(first >= now_ms && first < now_ms + 30 + 1_000, "{first} vs {now_ms}");
    assert_eq!((first - grid.genesis_time * 1000) % 30, 0, "on the ms grid");
    // A parent the chain sealed for a slot 2 s ahead (a pipelined build),
    // in the middle of its second: the child is the very next slot, 30 ms
    // later, not one derived from the parent's seconds or from now.
    let genesis_ms = grid.genesis_time * 1000;
    let slot = (now_ms + 2_000 - genesis_ms) / 30;
    let slot = if (genesis_ms + slot * 30) % 1000 < 30 { slot + 2 } else { slot };
    let parent_start = genesis_ms + slot * 30;
    slots.0.lock().unwrap().insert((grandparent, 5), parent_start);
    let parent_stamp = parent_start / 1000;
    let child = slots.slot_start_ms(Some(grid), parent, 6, Some(parent_stamp), Some(grandparent)).expect("a slot");
    assert_eq!(child, parent_start + 30);
    assert!(child / 1000 >= parent_stamp, "B4: non-decreasing seconds");
    // Without the local slot only the seconds bound it: still never before
    // the parent's second.
    let blind = ProposalSlots::default()
        .slot_start_ms(Some(grid), parent, 6, Some(parent_stamp), None)
        .expect("a slot");
    assert!(blind / 1000 >= parent_stamp);
}

#[tokio::test]
async fn a_deferred_proposal_waits_for_the_tick_only_when_the_builder_declined_this_view() {
    let mut rig = node(1, 0, None).await;
    rig.svc = rig.svc.with_block_pacing(Duration::from_secs(30));
    let head = rig.svc.driver.head();
    let view = rig.svc.engine().current_view();
    rig.svc.block_seen.insert(head, std::time::Instant::now());
    assert!(rig.svc.deferred_pacing_tick().is_none(), "nothing is deferred");

    rig.svc.proposal_deferred = true;
    rig.svc.declined_view = Some(view);
    rig.svc.defer_reason = Some("the attribute builder declined");
    let tick = rig.svc.deferred_pacing_tick().expect("a tick 30 s ahead");
    assert!(tick > tokio::time::Instant::now() + Duration::from_secs(25));

    rig.svc.declined_view = Some(view + 1);
    assert!(rig.svc.deferred_pacing_tick().is_none(), "a decline for another view");
    rig.svc.declined_view = Some(view);
    rig.svc.defer_reason = Some("the parent is still importing");
    assert!(rig.svc.deferred_pacing_tick().is_none(), "another reason is not a pacing wait");
    rig.svc.defer_reason = Some("the attribute builder declined");
    rig.svc.block_seen.insert(head, std::time::Instant::now().checked_sub(Duration::from_secs(60)).expect("clock"));
    assert!(rig.svc.deferred_pacing_tick().is_none(), "a tick already in the past is not waited for");
}

// ---------------------------------------------------------------------------
// Per-block bookkeeping and its bounds
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_body_request_is_rate_limited_per_block_and_the_memory_is_bounded() {
    let mut rig = node(1, 0, None).await;
    let hash = B256::repeat_byte(1);
    assert!(rig.svc.body_request_due(hash), "the first ask goes out");
    assert!(!rig.svc.body_request_due(hash), "the second, at once, does not");
    rig.svc.body_requested_at.insert(hash, std::time::Instant::now().checked_sub(BODY_REQUEST_INTERVAL).expect("clock"));
    assert!(rig.svc.body_request_due(hash), "after the interval it may be asked again");
    assert_eq!(rig.svc.body_requested_order.len(), 1, "a re-ask is not a new entry");

    for i in 0..(MAX_BODY_REQUEST_TIMES as u64 + 10) {
        rig.svc.body_request_due(B256::left_padding_from(&(i + 100).to_be_bytes()));
    }
    assert_eq!(rig.svc.body_requested_order.len(), MAX_BODY_REQUEST_TIMES);
    assert_eq!(rig.svc.body_requested_at.len(), MAX_BODY_REQUEST_TIMES, "the oldest are forgotten");
    assert!(!rig.svc.body_requested_at.contains_key(&hash), "the first hash was the first out");
}

#[tokio::test]
async fn the_body_store_keeps_the_most_recent_bodies_only() {
    let mut rig = node(1, 0, None).await;
    let limit = remembered_bodies();
    let hashes: Vec<B256> = (0..limit as u64 + 3).map(|i| B256::left_padding_from(&(i + 1).to_be_bytes())).collect();
    for hash in &hashes {
        rig.svc.remember_body(*hash, alloy_primitives::Bytes::from_static(b"body"));
    }
    assert_eq!(rig.svc.body_store.len(), limit);
    assert_eq!(rig.svc.body_store_order.len(), limit);
    for gone in &hashes[..3] {
        assert!(!rig.svc.body_store.contains_key(gone), "the oldest three went");
    }
    assert!(rig.svc.body_store.contains_key(hashes.last().expect("some")));
    // Storing the same block again neither grows the store nor reorders it.
    rig.svc.remember_body(hashes[5], alloy_primitives::Bytes::from_static(b"again"));
    assert_eq!(rig.svc.body_store_order.len(), limit);
}

#[tokio::test]
async fn remembered_blocks_are_bounded_and_carry_their_number_and_stamp() {
    let mut rig = node(1, 0, None).await;
    let (hash, header, _) = block(7, B256::repeat_byte(3));
    rig.svc.remember_block(hash, &header);
    assert_eq!(rig.svc.block_numbers.get(&hash), Some(&7));
    assert_eq!(rig.svc.block_timestamps.get(&hash), Some(&header.timestamp));
    assert_eq!(rig.svc.block_headers.get(&hash), Some(&header));
    assert!(rig.svc.block_seen.contains_key(&hash));
    let first_seen = rig.svc.block_seen[&hash];
    rig.svc.remember_block(hash, &header);
    assert_eq!(rig.svc.timestamp_order.len(), 1, "a block seen twice is one entry");
    assert_eq!(rig.svc.block_seen[&hash], first_seen, "and keeps its first arrival");

    for i in 0..REMEMBERED_TIMESTAMPS as u64 {
        let h = Header::from(alloy_consensus::Header { number: 100 + i, ..Default::default() });
        rig.svc.remember_block(B256::left_padding_from(&(i + 1000).to_be_bytes()), &h);
    }
    assert_eq!(rig.svc.timestamp_order.len(), REMEMBERED_TIMESTAMPS);
    assert!(!rig.svc.block_headers.contains_key(&hash), "the first block was pushed out of every map");
    assert!(!rig.svc.block_numbers.contains_key(&hash));
    assert!(!rig.svc.block_seen.contains_key(&hash));
    assert!(!rig.svc.block_timestamps.contains_key(&hash));
}

#[tokio::test]
async fn imported_blocks_are_remembered_to_a_bound_and_heights_only_move_forward() {
    let mut rig = node(1, 0, None).await;
    let first = B256::repeat_byte(0xaa);
    rig.svc.remember_imported(first);
    rig.svc.remember_imported(first);
    assert_eq!(rig.svc.imported_order.len(), 1, "a hash twice is one entry");
    for i in 0..MAX_IMPORTED as u64 {
        rig.svc.remember_imported(B256::left_padding_from(&(i + 1).to_be_bytes()));
    }
    assert_eq!(rig.svc.imported.len(), MAX_IMPORTED);
    assert!(!rig.svc.imported.contains(&first), "the oldest import is forgotten");

    assert_eq!(rig.svc.imported_height, None);
    rig.svc.note_imported(10);
    rig.svc.note_imported(7);
    assert_eq!(rig.svc.imported_height, Some(10), "a lower height does not move the tip back");
    rig.svc.note_imported(11);
    assert_eq!(rig.svc.imported_height, Some(11));

    let peer = PeerId::random();
    rig.svc.note_peer_height(peer, 5);
    rig.svc.note_peer_height(peer, 3);
    assert_eq!(rig.svc.peer_heights[&peer], 5);
    rig.svc.note_peer_height(peer, 9);
    assert_eq!(rig.svc.peer_heights[&peer], 9);
}

#[tokio::test]
async fn far_ahead_is_judged_by_the_known_parent_then_by_height() {
    let mut rig = node(1, 0, None).await;
    let (parent_hash, parent, _) = block(5, B256::ZERO);
    let (child_hash, child, _) = block(7, parent_hash);
    // No header, or no tip: not far.
    assert!(!rig.svc.far_ahead(child_hash));
    rig.svc.remember_block(child_hash, &child);
    assert!(!rig.svc.far_ahead(child_hash), "no tip is known");
    rig.svc.note_imported(parent.number);
    assert!(rig.svc.far_ahead(child_hash), "7 is two past a tip of 5");
    // An imported parent overrides the height rule.
    rig.svc.remember_imported(parent_hash);
    assert!(!rig.svc.far_ahead(child_hash), "its parent is imported: it can be executed here");
}

#[tokio::test]
async fn a_held_block_is_logged_once_then_released_when_the_tip_catches_up() {
    let mut rig = node(1, 0, None).await;
    let (_, parent, _) = block(5, B256::ZERO);
    let (hash, child, _) = block(8, B256::repeat_byte(5));
    rig.svc.remember_block(hash, &child);
    rig.svc.note_imported(parent.number);

    let mut events = Vec::new();
    within(rig.svc.handle_output(EngineOutput::ExecuteBlock(hash), &mut events)).await.expect("held, not an error");
    assert_eq!(rig.svc.held_bodies, vec![hash], "the far-ahead block is held");
    assert!(rig.svc.held_since.contains_key(&hash));
    assert!(rig.svc.last_held_log.is_some(), "the first hold is announced");
    assert!(rig.el.calls().is_empty(), "nothing reached the execution layer");

    // Held a second time: still one entry.
    within(rig.svc.handle_output(EngineOutput::ExecuteBlock(hash), &mut events)).await.expect("ok");
    assert_eq!(rig.svc.held_bodies, vec![hash]);

    // Held "too long": exactly one warning is recorded for the block.
    rig.svc.held_since.insert(hash, std::time::Instant::now().checked_sub(HELD_TOO_LONG * 2).expect("clock"));
    rig.svc.say_held(hash);
    assert!(rig.svc.held_warned.contains(&hash));
    let warned_at = rig.svc.last_held_warn;
    rig.svc.say_held(hash);
    assert_eq!(rig.svc.last_held_warn, warned_at, "the warning is not repeated");

    // The tip catches up: the next drain releases it to the execution path.
    rig.svc.note_imported(7);
    within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
    assert!(rig.svc.held_bodies.is_empty(), "released");
    assert!(!rig.svc.held_since.contains_key(&hash));
    assert!(!rig.svc.held_warned.contains(&hash));
}

/// E=1: one execution layer shared by many keys, and this key's driver is
/// still at genesis because it missed the view-1 block. The layer is at 5.
async fn rig_at_genesis_with_a_layer_at_five() -> Rig {
    use n42_h2_execution::ExecutionLayer;
    let mut rig = node(1, 0, None).await;
    let mut parent = B256::ZERO;
    for number in 1..=5 {
        let built = MockExecutionLayer::built_block_on(number, parent);
        parent = built.hash;
        within(rig.el.new_payload(built.execution_data)).await.expect("accepted");
    }
    // The genesis header is always known to a real node.
    let genesis = Header::from(alloy_consensus::Header { number: 0, ..Default::default() });
    rig.svc.block_headers.insert(ID.genesis_hash, genesis);
    rig
}

#[tokio::test]
async fn a_layer_ahead_of_the_driver_releases_a_block_whose_parent_was_never_seen() {
    let mut rig = rig_at_genesis_with_a_layer_at_five().await;
    let (hash, _, rlp) = block(2, B256::repeat_byte(9));
    rig.svc.handle_direct_body(rlp.into());
    let mut events = Vec::new();
    // What `consider_catch_up` records when it reads the layer.
    rig.svc.imported_height = Some(5);
    within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
    within(rig.svc.handle_output(EngineOutput::ExecuteBlock(hash), &mut events)).await.expect("ok");
    within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
    assert!(rig.svc.held_bodies.is_empty(), "the layer is at 5; block 2 is not far ahead");
    assert!(
        rig.el.calls().iter().any(|c| matches!(c, ElCall::NewPayload(h) | ElCall::NewPayloadBody(h) if *h == hash)),
        "ExecuteBlock ran: {:?}",
        rig.el.calls()
    );
}

/// Nothing prompts a read of the layer (no peer is ahead of it): a block held
/// past `HELD_TOO_LONG` asks the layer itself, and is released.
#[tokio::test]
async fn a_block_held_too_long_reads_the_layer_and_is_released() {
    let mut rig = rig_at_genesis_with_a_layer_at_five().await;
    let (hash, _, rlp) = block(2, B256::repeat_byte(9));
    rig.svc.handle_direct_body(rlp.into());
    let mut events = Vec::new();
    within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
    within(rig.svc.handle_output(EngineOutput::ExecuteBlock(hash), &mut events)).await.expect("ok");
    assert_eq!(rig.svc.held_bodies, vec![hash], "held while the layer's height is unread");
    within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
    assert_eq!(rig.svc.held_bodies, vec![hash], "not yet overdue: no read forced");
    rig.svc.held_since.insert(hash, std::time::Instant::now().checked_sub(HELD_TOO_LONG * 2).expect("clock"));
    within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
    assert!(rig.svc.held_bodies.is_empty(), "the forced read lifted the tip to 5");
    assert_eq!(rig.svc.imported_height, Some(5));
    assert!(
        rig.el.calls().iter().any(|c| matches!(c, ElCall::NewPayload(h) | ElCall::NewPayloadBody(h) if *h == hash)),
        "ExecuteBlock ran: {:?}",
        rig.el.calls()
    );
}

/// E>1 is unchanged: a validator whose own layer lags still holds, even after
/// the forced read, and leaves the catch-up pull to bring the chain.
#[tokio::test]
async fn a_lagging_layer_still_holds_a_far_ahead_block_after_the_forced_read() {
    let mut rig = node(1, 0, None).await;
    let genesis = Header::from(alloy_consensus::Header { number: 0, ..Default::default() });
    rig.svc.block_headers.insert(ID.genesis_hash, genesis);
    let (hash, _, rlp) = block(4, B256::repeat_byte(9));
    rig.svc.handle_direct_body(rlp.into());
    let mut events = Vec::new();
    within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
    within(rig.svc.handle_output(EngineOutput::ExecuteBlock(hash), &mut events)).await.expect("ok");
    rig.svc.held_since.insert(hash, std::time::Instant::now().checked_sub(HELD_TOO_LONG * 2).expect("clock"));
    within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
    assert!(rig.svc.last_forced_layer_read.is_some(), "the layer was read");
    assert_eq!(rig.svc.imported_height, Some(0), "and it is empty");
    assert_eq!(rig.svc.held_bodies, vec![hash], "still held: the pull has to bring the gap");
    assert!(rig.el.calls().is_empty(), "nothing reached the execution layer");
}

#[tokio::test]
async fn the_held_list_is_bounded_and_drops_the_oldest() {
    let mut rig = node(1, 0, None).await;
    let (_, parent, _) = block(2, B256::ZERO);
    rig.svc.note_imported(parent.number);
    let mut hashes = Vec::new();
    for i in 0..(MAX_HELD_BODIES as u64 + 2) {
        let header = Header::from(alloy_consensus::Header { number: 500 + i, parent_hash: B256::repeat_byte(1), ..Default::default() });
        let hash = B256::left_padding_from(&(i + 1).to_be_bytes());
        rig.svc.remember_block(hash, &header);
        hashes.push(hash);
        if hashes.len() > REMEMBERED_TIMESTAMPS {
            // Keep the header of every block this test holds.
            rig.svc.block_headers.insert(hash, header);
        }
    }
    // The bound on remembered headers dropped the early ones; give them back.
    for (i, hash) in hashes.iter().enumerate() {
        let header = Header::from(alloy_consensus::Header { number: 500 + i as u64, parent_hash: B256::repeat_byte(1), ..Default::default() });
        rig.svc.block_headers.insert(*hash, header);
    }
    let mut events = Vec::new();
    for hash in &hashes {
        within(rig.svc.handle_output(EngineOutput::ExecuteBlock(*hash), &mut events)).await.expect("held");
    }
    assert_eq!(rig.svc.held_bodies.len(), MAX_HELD_BODIES);
    assert!(!rig.svc.held_bodies.contains(&hashes[0]), "the oldest was dropped to make room");
    assert!(!rig.svc.held_since.contains_key(&hashes[0]));
    assert!(rig.svc.held_bodies.contains(hashes.last().expect("some")));
}

// ---------------------------------------------------------------------------
// Bodies: whole, header-only and compact
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_body_taken_once_is_idempotent_and_handed_to_the_driver_as_bytes() {
    let mut rig = node(1, 0, None).await;
    let (hash, header, rlp) = block(4, B256::repeat_byte(2));
    let (got, got_header, fresh) = rig.svc.accept_body_once(rlp.clone()).expect("a readable body");
    assert_eq!((got, fresh), (hash, true));
    assert_eq!(got_header, header);
    assert!(rig.svc.driver.has_body(&hash), "the execution layer will be sent the bytes");
    assert!(rig.svc.body_store.contains_key(&hash), "and peers can be served them");
    assert_eq!(rig.svc.block_numbers.get(&hash), Some(&4));

    let (_, _, fresh) = rig.svc.accept_body_once(rlp).expect("the same body again");
    assert!(!fresh, "a second copy is not imported again");

    let err = rig.svc.accept_body_once(alloy_primitives::Bytes::from_static(&[1, 2, 3])).expect_err("garbage");
    assert!(matches!(err, n42_h2_consensus::BlockBodyError::InvalidRlp), "got {err:?}");
}

#[tokio::test]
async fn a_whole_body_after_its_compact_twin_is_stored_but_not_imported_twice() {
    let mut rig = node(1, 0, None).await;
    let (hash, _, rlp) = block(4, B256::repeat_byte(2));
    let compact = n42_h2_consensus::encode_compact_body(&rlp, &[], HeaderProfile::Ethereum).expect("compact");
    let from = PeerId::random();
    let (got, _, fresh) =
        rig.svc.accept_compact_body(alloy_primitives::Bytes::from(compact.clone()), Some(from)).expect("compact");
    assert_eq!((got, fresh), (hash, true));
    assert_eq!(rig.svc.body_from.get(&hash), Some(&from), "who pushed it is remembered");
    assert!(rig.svc.compact_bodies.contains_key(&hash));
    assert!(!rig.svc.body_store.contains_key(&hash), "a compact frame is never served as a gov5 body");

    // The same compact frame again does not replace the frame of record.
    let (_, _, fresh) = rig.svc.accept_compact_body(alloy_primitives::Bytes::from(compact), None).expect("again");
    assert!(!fresh);

    // The whole body arrives later: kept for peers, not imported again.
    let (_, _, fresh) = rig.svc.accept_body_once(rlp).expect("whole");
    assert!(!fresh, "the compact copy's import is under way");
    assert!(rig.svc.body_store.contains_key(&hash), "but the bytes are now servable");
}

#[tokio::test]
async fn compact_bodies_are_remembered_to_a_bound() {
    let mut rig = node(1, 0, None).await;
    let mut first = None;
    for number in 1..=(REMEMBERED_COMPACT_BODIES as u64 + 2) {
        let (hash, _, rlp) = block(number, B256::repeat_byte(number as u8));
        let compact = n42_h2_consensus::encode_compact_body(&rlp, &[], HeaderProfile::Ethereum).expect("compact");
        rig.svc.accept_compact_body(alloy_primitives::Bytes::from(compact), Some(PeerId::random())).expect("ok");
        rig.svc.fill_rounds.insert(hash, FillRounds::default());
        first.get_or_insert(hash);
    }
    assert_eq!(rig.svc.compact_bodies.len(), REMEMBERED_COMPACT_BODIES);
    let first = first.expect("one");
    assert!(!rig.svc.compact_bodies.contains_key(&first));
    assert!(!rig.svc.body_from.contains_key(&first), "the push's sender goes with it");
    assert!(!rig.svc.fill_rounds.contains_key(&first), "and so do its fill rounds");

    let err = rig.svc.accept_compact_body(alloy_primitives::Bytes::from_static(&[0xc0]), None).expect_err("not compact");
    assert!(!err.to_string().is_empty());
}

#[tokio::test]
async fn giving_up_on_a_compact_body_asks_for_the_whole_one_once() {
    let mut rig = node(1, 0, None).await;
    let (hash, _, rlp) = block(4, B256::repeat_byte(2));
    let compact = n42_h2_consensus::encode_compact_body(&rlp, &[], HeaderProfile::Ethereum).expect("compact");
    rig.svc.accept_compact_body(alloy_primitives::Bytes::from(compact), None).expect("compact");
    rig.svc.fill_rounds.insert(hash, FillRounds::default());
    assert!(rig.svc.compact_order.contains(&hash));

    rig.svc.forget_compact_body(hash);
    assert!(!rig.svc.compact_bodies.contains_key(&hash), "the frame is dropped");
    assert!(!rig.svc.compact_order.contains(&hash));
    assert!(!rig.svc.fill_rounds.contains_key(&hash));
    assert!(rig.svc.awaiting_bodies.contains(&hash), "the whole body is awaited");
    assert!(rig.svc.body_requested_at.contains_key(&hash), "and the ask is on record");

    // A second give-up inside the interval does not ask again.
    rig.svc.awaiting_bodies.remove(&hash);
    rig.svc.forget_compact_body(hash);
    assert!(!rig.svc.awaiting_bodies.contains(&hash), "rate limited");
}

#[tokio::test]
async fn an_unanswerable_fill_falls_back_to_the_whole_body_when_no_peer_is_left() {
    let mut rig = node(1, 0, None).await;
    let hash = B256::repeat_byte(0x77);
    let request = n42_h2_net::BlockTxnsRequest { hash, indices: vec![1, 2] };
    rig.svc.fill_rounds.insert(hash, FillRounds::default());
    rig.svc.ask_next_for_fill(request, "the peer has none");
    assert!(rig.svc.awaiting_bodies.contains(&hash), "no peer left: the whole body is asked for");
    assert!(!rig.svc.fill_rounds.contains_key(&hash));

    // With a peer queued behind, the next one is tried and the queue shrinks.
    let hash = B256::repeat_byte(0x78);
    let (a, b) = (PeerId::random(), PeerId::random());
    rig.svc.fill_peers.insert(hash, vec![a, b]);
    rig.svc.ask_next_for_fill(n42_h2_net::BlockTxnsRequest { hash, indices: vec![0] }, "refused");
    assert_eq!(rig.svc.fill_peers[&hash], vec![a], "the last queued peer was taken");
    assert!(!rig.svc.awaiting_bodies.contains(&hash), "the compact road is still open");
}

// ---------------------------------------------------------------------------
// Transport events that carry no channel
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gossiped_transactions_are_queued_remembered_and_capped() {
    let mut rig = node(1, 0, None).await;
    let txs = vec![alloy_primitives::Bytes::from_static(&[1, 1]), alloy_primitives::Bytes::from_static(&[2, 2, 2])];
    let data = compress_block_rlp(&encode_tx_batch(&txs).expect("batch")).expect("snappy");
    rig.svc.handle_transport_event(TransportEvent::Transactions { from: None, data }).expect("ok");
    assert_eq!(Vec::from(rig.svc.inbound_transactions.clone()), txs);
    let remembered: Vec<B256> = rig.svc.gossiped_transactions.iter().copied().collect();
    assert_eq!(remembered, vec![keccak256(&txs[0]), keccak256(&txs[1])], "echoes will be recognised");

    // Garbage is dropped without touching the queues.
    rig.svc
        .handle_transport_event(TransportEvent::Transactions { from: None, data: vec![0xff, 0xff, 0xff] })
        .expect("a bad payload is not an error");
    assert_eq!(rig.svc.inbound_transactions.len(), 2);

    // The inbound queue is capped, oldest out.
    let mut n = 0u32;
    while rig.svc.inbound_transactions.len() < INBOUND_TX_CAP || n < 3 {
        let batch: Vec<alloy_primitives::Bytes> = (0..200)
            .map(|_| {
                n += 1;
                alloy_primitives::Bytes::from(n.to_be_bytes().to_vec())
            })
            .collect();
        let data = compress_block_rlp(&encode_tx_batch(&batch).expect("batch")).expect("snappy");
        rig.svc.handle_transport_event(TransportEvent::Transactions { from: None, data }).expect("ok");
        if n > INBOUND_TX_CAP as u32 + 400 {
            break;
        }
    }
    assert_eq!(rig.svc.inbound_transactions.len(), INBOUND_TX_CAP);
    assert!(!rig.svc.inbound_transactions.contains(&txs[0]), "the first transaction was pushed out");
    assert!(
        !rig.svc.gossiped_transactions.contains(&keccak256(&txs[0])),
        "and was forgotten by the ring before that: a drop at the cap needs no unmarking"
    );
    assert!(rig.svc.gossiped_transactions.len() <= REMEMBERED_TIMESTAMPS * 16);
}

#[tokio::test]
async fn inbound_transactions_go_to_the_forwarder_without_waiting_for_it() {
    let mut rig = node(1, 0, None).await;
    // No forwarder: what was heard is dropped, not kept for ever.
    rig.svc.inbound_transactions.push_back(alloy_primitives::Bytes::from_static(&[1]));
    rig.svc.forward_inbound_transactions();
    assert!(rig.svc.inbound_transactions.is_empty());

    // A forwarder with room takes the whole queue in order.
    let (tx, mut rx) = mpsc::channel(TX_FORWARD_QUEUE);
    rig.svc.inbound_forward = Some(tx);
    let txs: Vec<alloy_primitives::Bytes> = (1..=3u8).map(|i| alloy_primitives::Bytes::from(vec![i])).collect();
    rig.svc.inbound_transactions.extend(txs.clone());
    rig.svc.forward_inbound_transactions();
    assert!(rig.svc.inbound_transactions.is_empty());
    assert_eq!(rx.try_recv().expect("one handoff"), txs);

    // A forwarder that is full: the batch is kept, in order, for the next step.
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(Vec::new()).expect("fills the queue");
    rig.svc.inbound_forward = Some(tx);
    rig.svc.inbound_transactions.extend(txs.clone());
    rig.svc.forward_inbound_transactions();
    assert_eq!(Vec::from(rig.svc.inbound_transactions.clone()), txs, "kept, same order");
    assert!(rig.svc.inbound_forward.is_some());

    // A forwarder that went away is dropped along with the queue.
    drop(rx);
    rig.svc.forward_inbound_transactions();
    assert!(rig.svc.inbound_forward.is_none());
    assert!(rig.svc.inbound_transactions.is_empty());
}

#[tokio::test]
async fn a_status_is_queued_only_when_the_peer_is_on_our_chain() {
    let mut rig = node(1, 0, None).await;
    let peer = PeerId::random();
    let status = |fork_matches| TransportEvent::StatusExchanged {
        peer,
        genesis_hash: B256::ZERO,
        height: 12,
        fork_matches,
    };
    rig.svc.handle_transport_event(status(false)).expect("ok");
    assert!(rig.svc.pending_status.is_empty(), "a peer on another chain is never pulled from");
    rig.svc.handle_transport_event(status(true)).expect("ok");
    assert_eq!(rig.svc.pending_status, vec![(peer, 12)]);

    // The remaining informational events change nothing.
    rig.svc.handle_transport_event(TransportEvent::PeerConnected(peer)).expect("ok");
    rig.svc.handle_transport_event(TransportEvent::Rejected { from: None, reason: "bad".into() }).expect("ok");
    rig.svc.handle_transport_event(TransportEvent::DialFailed { peer: None, reason: "refused".into() }).expect("ok");
    rig.svc.handle_transport_event(TransportEvent::Subscribed).expect("ok");
    assert_eq!(rig.svc.pending_status.len(), 1);
}

#[tokio::test]
async fn a_range_reply_is_queued_and_a_refusal_is_handed_on_only_to_the_running_catch_up() {
    let mut rig = node(1, 0, None).await;
    let peer = PeerId::random();
    let request = n42_h2_net::RangeRequest { start: 4, count: 8, step: 1 };

    rig.svc
        .handle_transport_event(TransportEvent::RangeFetched { peer, request, reply: Ok(vec![chunk(&block(4, B256::ZERO).2)]) })
        .expect("ok");
    assert_eq!(rig.svc.pending_imports.len(), 1);
    assert_eq!(rig.svc.pending_imports[0].2.len(), 1);

    // A refusal with no catch-up is only logged.
    rig.svc.pending_imports.clear();
    rig.svc
        .handle_transport_event(TransportEvent::RangeFetched { peer, request, reply: Err("nope".into()) })
        .expect("ok");
    assert!(rig.svc.pending_imports.is_empty());

    // With this peer's catch-up running it becomes an empty reply for the import loop.
    rig.svc.catch_up = Some(CatchUp::new(peer, 3, 20));
    rig.svc
        .handle_transport_event(TransportEvent::RangeFetched { peer, request, reply: Err("nope".into()) })
        .expect("ok");
    assert_eq!(rig.svc.pending_imports.len(), 1);
    assert!(rig.svc.pending_imports[0].2.is_empty());
}

#[tokio::test]
async fn a_fetched_block_is_cached_only_when_it_is_the_block_asked_for() {
    let mut rig = node(1, 0, None).await;
    let peer = PeerId::random();
    let (hash, _, rlp) = block(3, B256::repeat_byte(1));

    // The wrong block under the right name.
    let (_, _, other) = block(9, B256::repeat_byte(1));
    rig.svc
        .handle_transport_event(TransportEvent::BlockFetched { peer, hash, reply: Ok(chunk(&other)) })
        .expect("ok");
    assert!(!rig.svc.driver.has_payload(&hash));
    assert!(rig.svc.received_bodies.is_empty());

    // Unreadable bytes.
    rig.svc
        .handle_transport_event(TransportEvent::BlockFetched { peer, hash, reply: Ok(chunk(&alloy_primitives::Bytes::from_static(&[1, 2]))) })
        .expect("ok");
    assert!(rig.svc.received_bodies.is_empty());

    // A refusal.
    rig.svc.handle_transport_event(TransportEvent::BlockFetched { peer, hash, reply: Err("not here".into()) }).expect("ok");
    rig.svc.handle_transport_event(TransportEvent::BlockFetchFailed { peer, hash, reason: "timeout".into() }).expect("ok");
    assert!(rig.svc.received_bodies.is_empty());

    // The right block.
    rig.svc.awaiting_bodies.insert(hash);
    rig.svc
        .handle_transport_event(TransportEvent::BlockFetched { peer, hash, reply: Ok(chunk(&rlp)) })
        .expect("ok");
    assert!(rig.svc.driver.has_payload(&hash), "the payload is cached for the engine's execute request");
    assert!(rig.svc.body_store.contains_key(&hash));
    assert_eq!(rig.svc.received_bodies, vec![hash]);
    assert_eq!(rig.svc.ready_bodies, vec![hash], "and its import is queued");
    assert!(!rig.svc.awaiting_bodies.contains(&hash), "no longer awaited");

    // The same answer again, from another peer: a decode for nothing, skipped.
    rig.svc.received_bodies.clear();
    rig.svc
        .handle_transport_event(TransportEvent::BlockFetched { peer: PeerId::random(), hash, reply: Ok(chunk(&rlp)) })
        .expect("ok");
    assert!(rig.svc.received_bodies.is_empty());
}

#[tokio::test]
async fn a_pushed_body_is_imported_once_whoever_sends_it() {
    let mut rig = node(1, 0, None).await;
    let peer = PeerId::random();
    let (hash, header, rlp) = block(6, B256::repeat_byte(4));

    rig.svc
        .handle_transport_event(TransportEvent::BlockPushed { peer, chunk: chunk(&alloy_primitives::Bytes::from_static(&[9])) })
        .expect("ok");
    assert!(rig.svc.received_bodies.is_empty(), "an unreadable push introduces nothing");

    rig.svc.handle_transport_event(TransportEvent::BlockPushed { peer, chunk: chunk(&rlp) }).expect("ok");
    assert_eq!(rig.svc.received_bodies, vec![hash]);
    assert_eq!(rig.svc.ready_bodies, vec![hash]);
    assert!(rig.svc.driver.has_payload(&hash));
    assert_eq!(rig.svc.block_headers.get(&hash), Some(&header));
    assert_eq!(rig.svc.peer_heights[&peer], 6, "pushes refresh peer height for range catchup");

    rig.svc.handle_transport_event(TransportEvent::BlockPushed { peer, chunk: chunk(&rlp) }).expect("ok");
    assert_eq!(rig.svc.received_bodies, vec![hash], "the copy that follows is recognised");
}

/// Audit 2026-10 round 3 (R3-P5): the validator told the mobile service a
/// committed block's view as its number and no receipts root, so a phone's
/// receipt could never be attested. The held header gives both; under
/// deferred execution a header carries its parent's execution, so no root
/// is offered for it rather than the wrong one.
#[tokio::test]
async fn a_committed_block_gives_phones_its_number_and_receipts_root() {
    let mut rig = node(1, 0, None).await;
    let (hash, header, _) = block(12, B256::repeat_byte(4));
    assert_eq!(rig.svc.mobile_commit_facts(&hash), None, "a block this node holds no header for");
    rig.svc.remember_block(hash, &header);
    assert_eq!(rig.svc.mobile_commit_facts(&hash), Some((12, Some(header.receipts_root))));

    rig.svc.driver.set_deferred_execution_time(Some(header.timestamp));
    assert_eq!(rig.svc.mobile_commit_facts(&hash), Some((12, None)), "its own receipts are in its child's header");
}

/// Audit 2026-10 B-3: only the first body nobody asked for at a height is
/// imported at once. A sibling is kept, not imported, until consensus asks
/// for it; one consensus already waits for is imported whatever came first.
#[tokio::test]
async fn a_second_unsolicited_body_at_a_height_waits_until_consensus_asks_for_it() {
    let mut rig = node(1, 0, None).await;
    let (first, _, first_rlp) = block(11, B256::repeat_byte(4));
    let (sibling, _, sibling_rlp) = block(11, B256::repeat_byte(5));
    let (wanted, _, wanted_rlp) = block(11, B256::repeat_byte(6));
    rig.svc.awaiting_bodies.insert(wanted);
    for rlp in [&first_rlp, &sibling_rlp, &wanted_rlp] {
        let data = compress_block_rlp(rlp).expect("snappy");
        rig.svc.handle_transport_event(TransportEvent::Block { from: None, data }).expect("ok");
    }
    assert_eq!(rig.svc.ready_bodies, vec![first, wanted], "the sibling nobody asked for is not imported");
    assert!(rig.svc.body_store.contains_key(&sibling) && rig.svc.driver.has_payload(&sibling), "but it is kept");
    assert_eq!(rig.svc.received_bodies, vec![first, sibling, wanted]);
}

/// Audit 2026-10 round 2 (R2-I1): a body nobody asked for is imported at
/// once only in the window just above the execution layer's tip. Below it the
/// height is settled, and far above it the body would only be held; either
/// way it waits for a proposal to name it. A height below every remembered one
/// is not "first" either: it used to be inserted, read as first and evicted,
/// so a stream of low heights took one import each.
#[tokio::test]
async fn an_unsolicited_body_outside_the_tips_window_waits_for_a_proposal() {
    let mut rig = node(1, 0, None).await;
    let gossip = |rig: &mut Rig, rlp: &alloy_primitives::Bytes| {
        let data = compress_block_rlp(rlp).expect("snappy");
        rig.svc.handle_transport_event(TransportEvent::Block { from: None, data }).expect("ok");
    };
    // No tip known yet: the remembered heights are full and a lower one comes.
    for number in 1000..1256u64 {
        rig.svc.unsolicited_heights.insert(number, B256::with_last_byte(1));
    }
    let (low, _, low_rlp) = block(5, B256::repeat_byte(3));
    gossip(&mut rig, &low_rlp);
    assert!(!rig.svc.ready_bodies.contains(&low), "below every remembered height");

    rig.svc.unsolicited_heights.clear();
    rig.svc.note_imported(10);
    let (below, _, below_rlp) = block(8, B256::repeat_byte(4));
    let (next, _, next_rlp) = block(11, B256::repeat_byte(5));
    let (far, _, far_rlp) = block(40, B256::repeat_byte(6));
    let (wanted, _, wanted_rlp) = block(7, B256::repeat_byte(7));
    rig.svc.awaiting_bodies.insert(wanted);
    for rlp in [&below_rlp, &next_rlp, &far_rlp, &wanted_rlp] {
        gossip(&mut rig, rlp);
    }
    assert_eq!(rig.svc.ready_bodies, vec![next, wanted], "only the window, and what consensus waits for");
    assert!(rig.svc.body_store.contains_key(&below) && rig.svc.body_store.contains_key(&far), "the rest is kept");
}

#[tokio::test]
async fn a_gossiped_block_is_decoded_cached_and_raises_the_senders_height() {
    let mut rig = node(1, 0, None).await;
    let peer = PeerId::random();
    let (hash, _, rlp) = block(11, B256::repeat_byte(4));
    let data = compress_block_rlp(&rlp).expect("snappy");
    rig.svc.handle_transport_event(TransportEvent::Block { from: Some(peer), data }).expect("ok");
    assert_eq!(rig.svc.peer_heights.get(&peer), Some(&11), "the block tells how far the sender is");
    assert!(rig.svc.body_store.contains_key(&hash));
    assert!(rig.svc.body_arrived.contains_key(&hash), "for the import timing line");
    assert_eq!(rig.svc.received_bodies, vec![hash]);

    rig.svc.received_bodies.clear();
    rig.svc.handle_transport_event(TransportEvent::Block { from: None, data: vec![1, 2, 3, 4] }).expect("ok");
    assert!(rig.svc.received_bodies.is_empty(), "an undecodable body is dropped");
}

#[tokio::test]
async fn a_body_from_the_direct_channel_is_taken_like_a_pushed_one() {
    let mut rig = node(1, 0, None).await;
    let (hash, _, rlp) = block(6, B256::repeat_byte(4));
    rig.svc.handle_direct_body(rlp.clone().into());
    assert_eq!(rig.svc.received_bodies, vec![hash]);
    assert!(rig.svc.driver.has_payload(&hash));
    assert!(rig.svc.body_arrived.contains_key(&hash));

    rig.svc.received_bodies.clear();
    rig.svc.handle_direct_body(rlp.into());
    assert!(rig.svc.received_bodies.is_empty(), "a duplicate costs nothing");
    rig.svc.handle_direct_body(vec![0u8, 1, 2].into());
    assert!(rig.svc.received_bodies.is_empty(), "an unreadable body is dropped");
}

#[tokio::test]
async fn bodies_that_arrived_are_reported_and_executed_on_the_next_drain() {
    let mut rig = node(1, 0, None).await;
    let (hash, _, rlp) = block(1, ID.genesis_hash);
    rig.svc.handle_direct_body(rlp.into());
    let mut events = Vec::new();
    within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
    assert!(events.contains(&ServiceEvent::BodyReceived { block_hash: hash }));
    assert!(rig.svc.ready_bodies.is_empty(), "the queued import ran");
    assert!(
        rig.el.calls().iter().any(|c| matches!(c, ElCall::NewPayload(h) if *h == hash)),
        "the body went to the execution layer: {:?}",
        rig.el.calls()
    );
}

#[tokio::test]
async fn blocks_the_execution_layer_already_has_are_answered_without_asking_it_again() {
    let mut rig = node(1, 0, None).await;
    let hash = B256::repeat_byte(0x31);
    rig.svc.remember_imported(hash);
    let mut events = Vec::new();
    within(rig.svc.handle_output(EngineOutput::ExecuteBlock(hash), &mut events)).await.expect("ok");
    assert!(rig.el.calls().is_empty(), "no round trip for a block it holds");
    assert!(events.is_empty());
}

/// Audit 2026-10 round 2 (R2-R1): a block the pull already imported is
/// proposed afterwards. The engine is told it is imported straight away, and
/// it must also learn the block's parent first: without it the import-gated
/// vote is withheld (A-2's unknown-parent rule).
#[tokio::test]
async fn a_proposed_block_the_pull_imported_has_its_parent_recorded() {
    let mut rig = node(1, 0, None).await;
    let (hash, header, _) = block(1, ID.genesis_hash);
    rig.svc.block_headers.insert(hash, header);
    rig.svc.remember_imported(hash);
    let mut events = Vec::new();
    within(rig.svc.handle_output(EngineOutput::ExecuteBlock(hash), &mut events)).await.expect("ok");
    assert!(rig.svc.engine.knows_parent(&hash), "the parent of a block imported by the pull");
}

/// Audit 2026-10 round 2 (R2-I3): a body filed under a block's hash is not
/// proven by it -- the hash covers the header, not the transactions. A body
/// the execution layer rejected is forgotten, so the honest copy that comes
/// next is taken and imported rather than dropped as a duplicate.
#[tokio::test]
async fn a_rejected_body_is_forgotten_so_the_next_copy_is_taken() {
    let mut rig = node(1, 0, None).await;
    let (hash, _, rlp) = block(4, B256::repeat_byte(2));
    let (_, _, fresh) = rig.svc.accept_body_once(rlp.clone()).expect("a readable body");
    assert!(fresh);
    let mut events = Vec::new();
    rig.svc
        .apply_driver_action(DriverAction::Rejected { block_hash: hash, reason: "transactions root mismatch".into() }, &mut events)
        .expect("applied");
    assert!(!rig.svc.body_store.contains_key(&hash), "the rejected bytes are not served or kept");
    let (_, _, fresh) = rig.svc.accept_body_once(rlp).expect("the next copy");
    assert!(fresh, "the next copy is imported");
}

#[path = "service_loop_tests.rs"]
mod loop_tests;

#[path = "service_net_tests.rs"]
mod net_tests;

#[path = "service_mesh_tests.rs"]
mod mesh_tests;

#[path = "service_halt_tests.rs"]
mod halt_tests;

#[path = "service_restore_tests.rs"]
mod restore_tests;

#[path = "service_view_report_tests.rs"]
mod view_report_tests;

// ---------------------------------------------------------------------------
// Blocks taken without their transactions (N42_TAKE_COMPACT)
// ---------------------------------------------------------------------------

/// A built block with withdrawals (rewards) and a header to match, as the
/// payload a whole answer gives and the one an elided answer gives.
fn whole_and_elided() -> (alloy_rpc_types_engine::ExecutionData, alloy_rpc_types_engine::ExecutionData, Header, Vec<B256>) {
    let withdrawals = vec![alloy_eips::eip4895::Withdrawal { index: 0, validator_index: 0, address: Address::repeat_byte(3), amount: 1_000_000_000 }];
    let header = Header::from(alloy_consensus::Header {
        number: 9,
        base_fee_per_gas: Some(7),
        gas_limit: 30_000_000,
        withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH),
        ..Default::default()
    });
    let block = alloy_consensus::Block::<alloy_consensus::TxEnvelope, Header> {
        header: header.clone(),
        body: alloy_consensus::BlockBody {
            transactions: Vec::new(),
            ommers: Vec::new(),
            withdrawals: Some(alloy_eips::eip4895::Withdrawals::new(withdrawals)),
        },
    };
    let elided = alloy_rpc_types_engine::ExecutionData::from_block_unchecked(header.hash_slow(), &block);
    let transactions: Vec<alloy_primitives::Bytes> =
        (0..5u8).map(|i| alloy_primitives::Bytes::from(vec![0x02, 0xc1, i])).collect();
    let hashes = transactions.iter().map(keccak256).collect();
    let mut whole = elided.clone();
    whole.payload.as_v1_mut().transactions = transactions;
    (whole, elided, header, hashes)
}

#[test]
fn an_elided_blocks_compact_body_is_byte_for_byte_the_whole_blocks() {
    let (whole, elided, header, hashes) = whole_and_elided();
    // What `publish_body` makes of the whole block.
    let full = encode_own_body(&whole, &header, false);
    let from_whole = n42_h2_consensus::encode_compact_body(&full, &hashes, HeaderProfile::Ethereum).expect("compact");
    // What the elided road makes without a single transaction byte.
    let from_elided = elided_compact_body(&elided, &header, hashes.len(), &hashes, &[], HeaderProfile::Ethereum).expect("compact");
    assert_eq!(from_elided, from_whole);
    // And a follower that rebuilds the gov5 body from it gets the whole one.
    let decoded = n42_h2_consensus::decode_compact_body(&from_elided, HeaderProfile::Ethereum).expect("decodes");
    assert_eq!(decoded.hashes, hashes);
    assert_eq!(
        n42_h2_consensus::rebuild_gov5_body(&decoded, &whole.payload.as_v1().transactions),
        full
    );
}

/// `N42_ANSWER_LAYOUT_ONLY`: under frame blocks the compact body is made of
/// the layout alone, so an answer without the hash list gives exactly the
/// bytes the full one does.
#[test]
fn a_layout_only_answers_compact_body_is_byte_for_byte_the_full_ones() {
    let (_, elided, header, hashes) = whole_and_elided();
    let layout = vec![(B256::repeat_byte(0xf1), 3), (B256::repeat_byte(0xf2), 2)];
    let with_hashes =
        elided_compact_body_with(true, &elided, &header, hashes.len(), &hashes, &layout, HeaderProfile::Ethereum)
            .expect("compact");
    let layout_only =
        elided_compact_body_with(true, &elided, &header, hashes.len(), &[], &layout, HeaderProfile::Ethereum)
            .expect("compact");
    assert_eq!(layout_only, with_hashes);
    let decoded = n42_h2_consensus::decode_compact_body(&layout_only, HeaderProfile::Ethereum).expect("decodes");
    assert!(decoded.hashes.is_empty(), "a frame description names no hashes");
    // Without frame blocks the hashes are the body: a short list is refused.
    assert!(elided_compact_body_with(false, &elided, &header, hashes.len(), &[], &layout, HeaderProfile::Ethereum).is_err());
    assert!(elided_compact_body_with(false, &elided, &header, hashes.len(), &hashes, &layout, HeaderProfile::Ethereum).is_ok());
}

#[tokio::test]
async fn a_block_taken_elided_is_served_from_the_execution_layer_on_demand() {
    let mut rig = node(1, 0, None).await;
    // The mock files the block it builds, as an execution layer that built
    // it holds it.
    let built = rig
        .el
        .resolve_payload(alloy_rpc_types_engine::PayloadId::new([1; 8]), n42_h2_execution::ResolveKind::WaitForPending)
        .await
        .expect("a job")
        .expect("built");
    let header = n42_h2_consensus::N42Header::from(built.execution_data.clone().into_block_raw().expect("raw block").header);
    let hash = header.hash_slow();
    assert!(rig.svc.elided_body(hash).await.is_none(), "a block not taken elided is not fetched this way");

    rig.svc.remember_elided(hash, header.clone(), None);
    assert!(!rig.svc.body_store.contains_key(&hash), "nothing is stored until a peer asks");
    let body = rig.svc.elided_body(hash).await.expect("fetched on demand");
    assert_eq!(&body[..], &n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None)[..]);
    assert!(rig.svc.body_store.contains_key(&hash), "kept for the next peer that asks");
    assert!(!rig.svc.elided_own.contains_key(&hash));
    // A fill is served from it like any stored body.
    let request = n42_h2_net::BlockTxnsRequest { hash, indices: Vec::new() };
    assert_eq!(fill_from_body(&body, HeaderProfile::Ethereum, false, &request).expect("served"), Vec::<alloy_primitives::Bytes>::new());
}

/// Audit 2026-10 B-2: a queued request for a block taken elided is answered
/// from the body store when an earlier request already fetched it -- the
/// first fetch moves the block out of `elided_own`, and the requests behind
/// it in the same drain used to fall through to a whole-block lookup on the
/// loop -- and a block held nowhere costs no further lookup.
#[tokio::test]
async fn a_queued_request_is_answered_from_the_store_before_the_execution_layer() {
    let mut rig = node(1, 0, None).await;
    let (hash, _, rlp) = block(4, B256::repeat_byte(2));
    assert!(rig.svc.queued_body(hash).await.is_none(), "held nowhere");
    rig.svc.remember_body(hash, rlp.clone());
    assert_eq!(rig.svc.queued_body(hash).await, Some(rlp), "from the store, not the layer");
}

#[tokio::test]
async fn a_block_taken_elided_that_the_execution_layer_lost_stays_unserved() {
    let mut rig = node(1, 0, None).await;
    let (hash, header, _) = block(4, B256::repeat_byte(2));
    rig.svc.remember_elided(hash, header, None);
    assert!(rig.svc.elided_body(hash).await.is_none());
    assert!(!rig.svc.body_store.contains_key(&hash));
    assert!(rig.svc.elided_own.contains_key(&hash), "asked again next time");
}

#[tokio::test]
async fn blocks_taken_elided_are_remembered_to_a_bound() {
    let mut rig = node(1, 0, None).await;
    let bound = remembered_bodies();
    for i in 0..bound + 3 {
        let (hash, header, _) = block(i as u64 + 1, B256::repeat_byte(2));
        rig.svc.remember_elided(hash, header, None);
    }
    assert_eq!(rig.svc.elided_own.len(), bound);
    assert_eq!(rig.svc.elided_order.len(), bound);
}

// ---------------------------------------------------------------------------
// Direct votes (`N42_VOTE_TRANSPORT`)
// ---------------------------------------------------------------------------

fn test_vote(keys: &[BlsSecretKey], voter: u32) -> n42_h2_primitives::consensus::ConsensusMessage {
    n42_h2_primitives::consensus::ConsensusMessage::Vote(n42_h2_primitives::consensus::Vote {
        view: 1,
        block_hash: B256::repeat_byte(0x5a),
        voter,
        signature: keys[voter as usize].sign(b"a vote"),
    })
}

fn some_peer() -> PeerId {
    libp2p::identity::Keypair::generate_ed25519().public().to_peer_id()
}

/// A leader that never announced itself (it does not speak the protocol)
/// still gets the vote, by gossip; once its hello verifies, `direct` sends
/// straight to it and not to the mesh. A hello signed by the wrong key names
/// no one.
#[tokio::test]
async fn a_direct_vote_falls_back_to_gossip_until_the_leader_announces_itself() {
    let (keys, set) = keys(4);
    let mut rig = node_in(&keys, &set, 0, None).await;
    rig.svc = rig.svc.with_vote_transport(crate::direct_votes::VoteTransport::Direct);
    let mut events = Vec::new();

    rig.svc.send_to_validator(1, test_vote(&keys, 0), &mut events);
    assert_eq!(rig.svc.direct_votes.fallbacks, 1);
    assert_eq!(rig.svc.direct_votes.sent, 0);
    assert_eq!(rig.svc.outbox.len(), 1, "by gossip: queued until the mesh forms");

    let peer = some_peer();
    // The node-side hello bytes are the transport's: one definition each side.
    let hello = n42_h2_net::vote_hello_message(ID.genesis_hash, &peer);
    let forged = keys[3].sign(&hello);
    rig.svc
        .handle_transport_event(TransportEvent::VoteHello { peer, index: 2, signature: forged.to_bytes() })
        .expect("handled");
    assert_eq!(rig.svc.direct_votes.peer_of(2), None, "validator 3's key cannot announce validator 2");
    let genuine = keys[1].sign(&hello);
    rig.svc
        .handle_transport_event(TransportEvent::VoteHello { peer, index: 1, signature: genuine.to_bytes() })
        .expect("handled");
    assert_eq!(rig.svc.direct_votes.peer_of(1), Some(peer));

    rig.svc.send_to_validator(1, test_vote(&keys, 0), &mut events);
    assert_eq!(rig.svc.direct_votes.sent, 1);
    assert_eq!(rig.svc.outbox.len(), 1, "direct only: nothing more for the mesh");

    rig.svc.handle_transport_event(TransportEvent::PeerDisconnected(peer)).expect("handled");
    assert_eq!(rig.svc.direct_votes.peer_of(1), None, "a peer that left routes nothing");
}

/// `both` sends directly and to the mesh; the default sends nothing new.
#[tokio::test]
async fn both_sends_by_both_paths_and_gossip_by_one() {
    let (keys, set) = keys(4);
    let mut rig = node_in(&keys, &set, 0, None).await;
    let peer = some_peer();
    let mut events = Vec::new();

    assert_eq!(rig.svc.direct_votes.mode(), crate::direct_votes::VoteTransport::Gossip);
    rig.svc.direct_votes.learn(1, peer);
    rig.svc.send_to_validator(1, test_vote(&keys, 0), &mut events);
    assert_eq!(rig.svc.direct_votes.sent, 0, "gossip mode never sends directly");
    assert_eq!(rig.svc.outbox.len(), 1);

    rig.svc = rig.svc.with_vote_transport(crate::direct_votes::VoteTransport::Both);
    rig.svc.direct_votes.learn(1, peer);
    rig.svc.send_to_validator(1, test_vote(&keys, 2), &mut events);
    assert_eq!(rig.svc.direct_votes.sent, 1);
    assert_eq!(rig.svc.outbox.len(), 2, "and by gossip");
}

/// E16 under profile 1: every vote is published on the consensus topic and
/// none goes by `/n42/vote/1`, whether direct votes were asked for before the
/// rules or after them; the engine and the driver take the rules too.
#[tokio::test]
async fn profile1_publishes_every_vote_on_the_consensus_topic() {
    let (keys, set) = keys(4);
    for rules_first in [false, true] {
        let mut rig = node_in(&keys, &set, 0, None).await;
        rig.svc = if rules_first {
            rig.svc
                .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1)
                .with_vote_transport(crate::direct_votes::VoteTransport::Direct)
        } else {
            rig.svc
                .with_vote_transport(crate::direct_votes::VoteTransport::Direct)
                .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1)
        };
        assert_eq!(rig.svc.engine.vote_rules(), n42_h2_consensus::VoteRules::PROFILE1);
        assert_eq!(rig.svc.driver.vote_rules(), n42_h2_consensus::VoteRules::PROFILE1);
        assert_eq!(rig.svc.direct_votes.mode(), crate::direct_votes::VoteTransport::Gossip);
        if std::env::var_os("N42_VOTE_AGGREGATE_VERIFY").is_none() {
            assert!(rig.svc.engine.vote_aggregate(), "gate 5: batched vote verification is profile 1's default");
        }
        rig.svc.direct_votes.learn(1, some_peer());
        let mut events = Vec::new();
        rig.svc.send_to_validator(1, test_vote(&keys, 0), &mut events);
        assert_eq!(rig.svc.direct_votes.sent, 0, "rules first {rules_first}: nothing direct");
        assert_eq!(rig.svc.outbox.len(), 1, "rules first {rules_first}: published");
    }
}

/// One vote arriving directly and then by gossip reaches the engine once.
#[tokio::test]
async fn a_vote_by_gossip_and_directly_reaches_the_engine_once() {
    let (keys, set) = keys(4);
    let mut rig = node_in(&keys, &set, 1, None).await;
    let envelope = wire_bridge::to_wire(&test_vote(&keys, 2), ID, B256::ZERO).expect("to wire");
    let peer = some_peer();
    let direct = TransportEvent::DirectVote {
        peer,
        inner: Box::new(TransportEvent::Envelope { from: Some(peer), envelope: Box::new(envelope.clone()) }),
    };
    rig.svc.handle_transport_event(direct).expect("handled");
    rig.svc
        .handle_transport_event(TransportEvent::Envelope { from: None, envelope: Box::new(envelope) })
        .expect("handled");
    assert_eq!(rig.svc.direct_votes.received, 1);
    assert_eq!(rig.svc.direct_votes.duplicates, 1, "the gossip copy is dropped before the engine");
}

/// `N42_CHECK_AHEAD_UNHELD`: with one import slot busy and the next block
/// queued, the block after it is two past the tip. Off, it is held as far
/// ahead (today's behaviour) and no check reaches the layer. On, the driver
/// admits it (its parent is queued, the pipeline is under the cap plus the
/// queue bound), so it is not held and its check-only request goes out at
/// once; the block after that, past the bound, is still held.
#[tokio::test]
async fn check_ahead_unheld_hands_a_far_ahead_block_to_the_driver_up_to_the_queue_bound() {
    for unheld in [false, true] {
        let mut rig = node(1, 0, None).await;
        let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
        rig.el.set_behaviour(MockBehaviour {
            take_bodies: true,
            body_gate: Some(std::sync::Arc::clone(&gate)),
            check_only: Some(None),
            ..Default::default()
        });
        rig.svc.driver.set_deferred_execution_time(Some(0));
        rig.svc.driver.set_check_before_slot(true);
        rig.svc.driver.set_deferred_in_flight(1).expect("cap");
        rig.svc.driver.set_check_ahead_queue(2).expect("queue bound");
        rig.svc.check_ahead_unheld = unheld;
        rig.svc.note_imported(0);

        let mut parent = ID.genesis_hash;
        let mut hashes = Vec::new();
        for number in 1..=4 {
            let built = MockExecutionLayer::built_block_on(number, parent);
            let header = n42_h2_consensus::N42Header::from(built.execution_data.clone().into_block_raw().expect("raw block").header);
            let rlp = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
            rig.svc.remember_block(built.hash, &header);
            rig.svc.driver.cache_payload(built.hash, built.execution_data.clone());
            rig.svc.driver.cache_body(n42_h2_execution::ForeignBody {
                block_hash: built.hash,
                number,
                timestamp: built.timestamp,
                profile: n42_h2_consensus::N42HeaderProfile::Ethereum,
                rlp: rlp.into(),
                compact: false,
                source: None,
            });
            parent = built.hash;
            hashes.push(built.hash);
        }
        let mut events = Vec::new();
        for hash in &hashes {
            within(rig.svc.handle_output(EngineOutput::ExecuteBlock(*hash), &mut events)).await.expect("ok");
        }
        // Block 1 imports, block 2 is queued and checked ahead: neither is far.
        let checks = |el: &MockExecutionLayer| -> Vec<B256> {
            el.calls().into_iter().filter_map(|call| match call { ElCall::CheckOnly(h) => Some(h), _ => None }).collect()
        };
        let want_checks = if unheld { vec![hashes[1], hashes[2]] } else { vec![hashes[1]] };
        within(async {
            while checks(&rig.el).len() < want_checks.len() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        let mut seen = checks(&rig.el);
        seen.sort();
        let mut want = want_checks.clone();
        want.sort();
        assert_eq!(seen, want, "unheld={unheld}: the check-only requests");
        if unheld {
            assert_eq!(rig.svc.held_bodies, vec![hashes[3]], "only the block past the queue bound is held");
            assert!(rig.svc.driver.is_importing(&hashes[2]), "block 3 is queued in the driver");
        } else {
            assert_eq!(rig.svc.held_bodies, vec![hashes[2], hashes[3]], "switch off: both far-ahead blocks held");
        }
        // The release filter decides the same way on the next drain.
        within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
        let held = if unheld { vec![hashes[3]] } else { vec![hashes[2], hashes[3]] };
        assert_eq!(rig.svc.held_bodies, held, "unheld={unheld}: unchanged by a drain");
        gate.add_permits(16);
    }
}

/// C17's bounded part: awaited and held blocks age out, the awaited set is
/// capped oldest-first, and a held block whose body is evicted from the
/// store (and is not in the driver) is no longer held.
#[tokio::test]
async fn awaited_and_held_blocks_are_bounded_aged_out_and_dropped_with_their_evicted_body() {
    let mut rig = node(1, 0, None).await;
    let Some(long_ago) = std::time::Instant::now().checked_sub(BODY_BOOKKEEPING_TTL + Duration::from_secs(1)) else {
        return;
    };
    let numbered = |n: u64| B256::left_padding_from(&n.to_be_bytes());

    // Aged out past the limit; a fresh entry stays.
    let stale = B256::repeat_byte(0xA1);
    let fresh = B256::repeat_byte(0xA2);
    assert!(rig.svc.await_body(stale));
    assert!(!rig.svc.await_body(stale), "already awaited");
    assert!(rig.svc.await_body(fresh));
    rig.svc.awaiting_since.insert(stale, long_ago);
    let held_stale = B256::repeat_byte(0xB1);
    let held_fresh = B256::repeat_byte(0xB2);
    rig.svc.held_bodies.extend([held_stale, held_fresh]);
    rig.svc.held_since.insert(held_stale, long_ago);
    rig.svc.held_since.insert(held_fresh, std::time::Instant::now());
    rig.svc.age_out_body_bookkeeping();
    assert!(!rig.svc.awaiting_bodies.contains(&stale));
    assert!(!rig.svc.awaiting_since.contains_key(&stale));
    assert!(rig.svc.awaiting_bodies.contains(&fresh));
    assert_eq!(rig.svc.held_bodies, vec![held_fresh]);
    assert!(!rig.svc.held_since.contains_key(&held_stale));

    // Capped: past the bound the oldest awaited block is forgotten.
    rig.svc.awaiting_since.insert(fresh, long_ago);
    for n in 1..=MAX_AWAITING_BODIES as u64 {
        rig.svc.await_body(numbered(n));
    }
    assert_eq!(rig.svc.awaiting_bodies.len(), MAX_AWAITING_BODIES);
    assert!(!rig.svc.awaiting_bodies.contains(&fresh), "the oldest goes first");
    assert!(rig.svc.awaiting_bodies.contains(&numbered(MAX_AWAITING_BODIES as u64)));

    // A held block whose body leaves the store, with no copy in the driver.
    rig.svc.held_bodies.push(held_stale);
    rig.svc.held_since.insert(held_stale, std::time::Instant::now());
    rig.svc.remember_body(held_stale, Bytes::from_static(&[1]));
    for n in 1..=remembered_bodies() as u64 {
        rig.svc.remember_body(numbered(n), Bytes::from_static(&[2]));
    }
    assert!(!rig.svc.body_store.contains_key(&held_stale));
    assert_eq!(rig.svc.held_bodies, vec![held_fresh], "the evicted body is no longer held");
    assert!(!rig.svc.held_since.contains_key(&held_stale));
}

/// Audit 2026-10 R2-I6: fill and block-by-hash replies draw on their own
/// byte budget, held until the reply is dropped (by the transport, once
/// sent); a reply the budget cannot cover now is refused, not queued.
#[test]
fn fill_and_block_replies_draw_on_a_byte_budget_held_until_dropped() {
    let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(30 << 10));
    let body = reply_permit(&budget, 26 << 20).expect("one 26 MB body fits");
    assert_eq!(budget.available_permits(), 4 << 10, "held while the reply is");
    assert!(reply_permit(&budget, 26 << 20).is_none(), "a second does not, while the first is held");
    let small = reply_permit(&budget, 100).expect("a small fill still fits");
    drop(body);
    assert_eq!(budget.available_permits(), (30 << 10) - 1, "given back with the reply");
    drop(small);
    let whole = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_FILL_SERVE_BYTES >> 10));
    assert!(reply_permit(&whole, usize::MAX).is_some(), "a reply larger than the budget takes all of it, once");
}

/// Audit 2026-10 round 3 (R3-G2): the fill budget was one pool, so a single
/// peer asking for large bodies faster than libp2p sent them held all of it
/// and every other peer's fill was refused. Each peer draws on a share.
#[test]
fn one_peer_cannot_hold_the_whole_fill_budget() {
    let mut budget = FillBudget::new(64 << 10);
    let (greedy, other) = (PeerId::random(), PeerId::random());
    let first = budget.permit(greedy, 6 << 20).expect("one body within the peer's share");
    assert!(budget.permit(greedy, 6 << 20).is_none(), "a second passes the share, though the pool has room");
    let served = budget.permit(other, 6 << 20).expect("another peer is still served");
    drop(first);
    assert!(budget.permit(greedy, 6 << 20).is_some(), "given back with the reply");
    drop(served);
    assert!(budget.permit(other, usize::MAX).is_some(), "a reply larger than a share takes all of it, once");
    budget.forget(&greedy);
    assert!(!budget.per_peer.contains_key(&greedy), "a gone peer's share is dropped");
}

/// Audit 2026-10 round 2 (R2-R5): while pulled blocks wait for a proof
/// (`unproven_from`), the height last read from the execution layer still
/// answers "is any peer past what is held": no peer is past the unproven
/// start, so the layer is not read again on every drain.
#[tokio::test]
async fn no_peer_past_the_unproven_start_reads_the_layer_once_not_every_drain() {
    let mut rig = node(1, 0, None).await;
    // A sentinel: the mock layer is empty, so a read would set it to 0.
    rig.svc.imported_height = Some(10);
    rig.svc.unproven_checked = true;
    rig.svc.unproven_from = Some(8);
    rig.svc.peer_heights.insert(PeerId::random(), 5);
    let mut events = Vec::new();
    within(rig.svc.consider_catch_up(&mut events)).await;
    assert_eq!(rig.svc.imported_height, Some(10), "no peer past block 7: the layer is not read");
    assert!(rig.svc.catch_up.is_none());
}

/// Audit 2026-10 round 3 (R3-N2): a peer could name one large transaction a
/// million times; the reply was copied out in full before any byte limit
/// applied (a 24 KB transaction asked 2^20 times is 24 GiB). The positions
/// must be in block order with none repeated -- as this node asks for them
/// -- and the reply is refused before copying once it would pass the
/// reader's own limit.
#[test]
fn a_fill_request_cannot_name_more_than_a_reply_may_carry() {
    let (_, header, _) = block(1, B256::ZERO);
    let big = alloy_primitives::Bytes::from(vec![0x02; 1 << 20]);
    let txs: Vec<_> = (0..40).map(|_| big.clone()).collect();
    let body = n42_h2_net::encode_block_rlp_raw(&header, &txs, &[], None);
    let hash = header.hash_slow();
    // Lengths only: a failure must not print megabytes of reply.
    let ask = |indices: Vec<u32>| {
        fill_from_body(&body, HeaderProfile::Ethereum, false, &n42_h2_net::BlockTxnsRequest { hash, indices }).map(|txs| txs.len())
    };

    let err = ask(vec![1; 10_000]).expect_err("a repeated position");
    assert!(err.contains("ascending"), "{err}");
    let err = ask(vec![2, 1]).expect_err("out of block order");
    assert!(err.contains("ascending"), "{err}");
    let err = ask((0..40).collect()).expect_err("40 MiB is past the reply limit");
    assert!(err.contains("exceed"), "{err}");
    assert_eq!(ask((0..20).collect()).expect("20 MiB fits"), 20);
}

/// A profile-1 genesis (`n42Profile: 1`) maps onto the profile-1 vote rules
/// as `h2_validator` maps it, and a service given them behaves as profile 1:
/// the engine's and driver's gates, gossip-only votes, `split` tags that a
/// later `legacy` does not undo, no progress votes, and gov5's two-phase
/// header vote left off so the two gates cannot disagree.
#[tokio::test]
async fn a_profile1_genesis_yields_the_profile1_vote_rules() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../chainspec/res/genesis");
    let genesis = serde_json::from_str(&std::fs::read_to_string(dir.join("n42_profile1_draft.json")).expect("draft"))
        .expect("a genesis");
    let hotstuff = n42_qmdb_reth::HotStuffGenesisConfig::from_genesis(&genesis).expect("a hotstuff block");
    assert!(hotstuff.profile1().is_some());
    assert!(!hotstuff.two_phase_vote_gate, "VoteRules, not twoPhaseVoteGate, gates profile 1");
    let rules = hotstuff.vote_rules();
    assert_eq!(rules, n42_h2_consensus::VoteRules::PROFILE1);

    let rig = node(4, 0, None).await;
    let mut svc = rig
        .svc
        .with_vote_transport(crate::direct_votes::VoteTransport::Direct)
        .with_vote_rules(rules)
        .with_vote_transport(crate::direct_votes::VoteTransport::Direct);
    assert_eq!(svc.vote_rules(), rules);
    assert_eq!(svc.engine().vote_rules(), rules);
    assert!(!svc.engine().two_phase_vote_gate());
    assert_eq!(svc.driver.vote_rules(), rules);
    assert_eq!(svc.direct_votes.mode(), crate::direct_votes::VoteTransport::Gossip);
    svc.driver.set_settlement_tags(n42_h2_execution::SettlementTags::Legacy);
    assert_eq!(svc.driver.settlement_tags(), n42_h2_execution::SettlementTags::Split);
    svc.driver.set_vote_before_slot(true);
    svc = svc.with_straggler_grace(Duration::from_millis(600));
    assert!(!svc.engine().vote_rules().progress_votes_allowed());

    // A pre-profile genesis keeps today's rules.
    let devnet = serde_json::from_str(&std::fs::read_to_string(dir.join("n42_devnet.json")).expect("devnet"))
        .expect("a genesis");
    let today = n42_qmdb_reth::HotStuffGenesisConfig::from_genesis(&devnet).expect("a hotstuff block");
    assert_eq!(today.vote_rules(), n42_h2_consensus::VoteRules::TODAY);
}

fn journal_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("n42-am35-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// AM35: a durability request journals the block and every ancestor above
/// the persisted height that is not journalled yet, ancestors first, synced,
/// before the engine is told; a block whose ancestor's body is not here
/// stays pending (and is tried again) instead of being reported durable.
#[tokio::test]
async fn a_durability_request_journals_the_block_and_its_unjournalled_ancestors() {
    let dir = journal_dir("walk");
    let rig = node(4, 0, None).await;
    let rig_el = rig.el.clone();
    let mut svc = rig
        .svc
        .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1)
        .with_block_journal(crate::block_journal::BlockJournal::open(&dir).expect("journal"));
    let (a, header_a, body_a) = block(1, ID.genesis_hash);
    let (b, header_b, body_b) = block(2, a);
    svc.remember_block(a, &header_a);
    svc.remember_block(b, &header_b);
    svc.remember_body(b, body_b.clone());

    // A's body is not here: B is not durable, and is kept to try again.
    svc.make_durable(b).await;
    assert!(!svc.block_journal().expect("journal").contains(&b));
    assert_eq!(svc.durability_pending, vec![b]);

    // With A's body the retry journals both.
    svc.remember_body(a, body_a.clone());
    svc.make_durable(b).await;
    let journal = svc.block_journal().expect("journal");
    assert_eq!(journal.get(&a), Some((1, ID.genesis_hash)));
    assert_eq!(journal.get(&b), Some((2, a)));
    let entries = journal.entries().expect("entries");
    assert_eq!(entries.iter().map(|e| e.hash).collect::<Vec<_>>(), vec![a, b]);
    assert_eq!(entries[1].body, body_b);

    // A block on a persisted parent journals only itself.
    svc.driver.set_persisted_height(Arc::new(|| n42_h2_execution::PersistedHeight::Known(2)));
    let el = rig_el.clone();
    let (c, header_c, body_c) = block(3, b);
    svc.remember_block(c, &header_c);
    svc.remember_body(c, body_c);
    // A sibling of B (same height, another hash): journalled while it was
    // proposed, dropped by hash once B is committed.
    let (side, header_side, body_side) = block(2, ID.genesis_hash);
    svc.remember_block(side, &header_side);
    svc.remember_body(side, body_side);
    svc.make_durable(side).await;
    assert!(svc.block_journal().expect("journal").contains(&side));
    svc.prune_block_journal(b);
    assert!(svc.block_journal().expect("journal").is_empty(), "the committed chain at the persisted height and its sibling pruned");
    // Persisted by hash: the layer's canonical a, b end the walk at b.
    for data in [MockExecutionLayer::built_block_on(1, ID.genesis_hash).execution_data, MockExecutionLayer::built_block_on(2, a).execution_data] {
        n42_h2_execution::ExecutionDriver::pulled_new_payload(&el, data).await.expect("a, b");
    }
    svc.make_durable(c).await;
    assert_eq!(svc.block_journal().expect("journal").len(), 1);
    // A height alone ends nothing: a child of the pruned sibling walks on
    // past height 2, whose canonical block there is b, not the sibling.
    let (side2, header_side2, body_side2) = block(3, side);
    svc.remember_block(side2, &header_side2);
    svc.remember_body(side2, body_side2);
    svc.make_durable(side2).await;
    let journal = svc.block_journal().expect("journal");
    assert!(journal.contains(&side2) && journal.contains(&side), "the sibling is journalled again, by hash");
    assert_eq!(journal.len(), 3);
    let _ = std::fs::remove_dir_all(&dir);
}

/// AM35 at restart: a journalled block the execution layer does not hold is
/// imported again and kept to serve; one it holds is only kept. A block
/// the restored commit does not reach is executed back in without a
/// forkchoice (AM37: an uncommitted lock is not made the head); the
/// committed case is `restore_tests`.
#[tokio::test]
async fn a_restart_reimports_the_journalled_blocks_the_execution_layer_lost() {
    let dir = journal_dir("restore");
    let (a, header_a, body_a) = block(1, ID.genesis_hash);
    {
        let mut journal = crate::block_journal::BlockJournal::open(&dir).expect("journal");
        journal.append(1, a, ID.genesis_hash, &body_a).expect("append");
    }
    let rig = node(4, 0, None).await;
    let el = rig.el.clone();
    let mut svc = rig
        .svc
        .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1)
        .with_block_journal(crate::block_journal::BlockJournal::open(&dir).expect("journal"));
    assert_eq!(svc.restore_block_journal().await.expect("restore"), 1);
    let calls = el.calls();
    assert!(calls.iter().any(|c| matches!(c, ElCall::NewPayload(h) if *h == a)), "{calls:?}");
    assert!(
        !calls.iter().any(|c| matches!(c, ElCall::ForkchoiceUpdated(state) if state.head_block_hash == a)),
        "nothing committed it: not made the head: {calls:?}"
    );
    assert!(svc.imported.contains(&a));
    assert_eq!(svc.block_headers.get(&a), Some(&header_a));
    assert!(svc.body_store.contains_key(&a), "served from the store");
    assert!(svc.engine.has_imported_block(&a), "the engine's vote gates see the restored block as imported");
    let _ = std::fs::remove_dir_all(&dir);
}

/// AM35 pitfall (b): replay is keyed by hash, not height. The execution
/// layer holds a different block at the journalled block's height (its
/// canonical one): the journalled block is still executed back in (served
/// and voted on by hash), but no forkchoice names it -- that would move the
/// layer's head back.
#[tokio::test]
async fn a_restart_replays_a_journalled_block_by_hash_when_the_layer_has_another_at_its_height() {
    let dir = journal_dir("restore-by-hash");
    let (a, _header_a, body_a) = block(1, ID.genesis_hash);
    let other = MockExecutionLayer::built_block_on(1, B256::repeat_byte(0x99));
    assert_ne!(other.execution_data.block_hash(), a);
    {
        let mut journal = crate::block_journal::BlockJournal::open(&dir).expect("journal");
        journal.append(1, a, ID.genesis_hash, &body_a).expect("append");
    }
    let rig = node(4, 0, None).await;
    let el = rig.el.clone();
    n42_h2_execution::ExecutionDriver::pulled_new_payload(&el, other.execution_data.clone()).await.expect("the layer's own block 1");
    assert_eq!(el.latest_block_number().await.expect("head"), Some(1));
    let before = el.calls().len();
    let mut svc = rig
        .svc
        .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1)
        .with_block_journal(crate::block_journal::BlockJournal::open(&dir).expect("journal"));
    assert_eq!(svc.restore_block_journal().await.expect("restore"), 1);
    let calls = el.calls()[before..].to_vec();
    assert!(calls.iter().any(|c| matches!(c, ElCall::NewPayload(h) if *h == a)), "re-executed by hash: {calls:?}");
    assert!(
        !calls.iter().any(|c| matches!(c, ElCall::ForkchoiceUpdated(state) if state.head_block_hash == a)),
        "no forkchoice to a block below the layer's head: {calls:?}"
    );
    assert!(svc.body_store.contains_key(&a), "served from the store by hash");
    let _ = std::fs::remove_dir_all(&dir);
}

/// AM42 item 6: this node's answer to a member's stale Timeout (its own
/// Timeout addressed to that member) is sent to the member directly when
/// gossip refuses it as a duplicate -- to its peer when known, to every
/// connected peer otherwise; a relay of a peer's Timeout and a vote are
/// left to gossip; this node's broadcast re-sends still go to every peer.
#[test]
fn a_duplicate_stale_timeout_answer_goes_to_the_asking_member() {
    use n42_h2_primitives::consensus::{ConsensusMessage, QuorumCertificate, TimeoutMessage};
    let timeout = |sender| {
        ConsensusMessage::Timeout(TimeoutMessage {
            view: 7,
            high_qc: QuorumCertificate::genesis(),
            sender,
            signature: BlsSecretKey::key_gen(&[1; 32]).expect("key").sign(b"any"),
        })
    };
    assert_eq!(addressed_duplicate_timeout(&timeout(0), 0, 3), DuplicateTimeout::Validator(3));
    assert_eq!(addressed_duplicate_timeout(&timeout(2), 0, 3), DuplicateTimeout::Drop, "a relay");

    let (asking, other) = (PeerId::random(), PeerId::random());
    let connected = vec![asking, other];
    let known = |index: u32| (index == 3).then_some(asking);
    assert_eq!(duplicate_timeout_peers(DuplicateTimeout::Validator(3), known, connected.clone()), vec![asking]);
    assert_eq!(duplicate_timeout_peers(DuplicateTimeout::Validator(2), known, connected.clone()), connected);
    assert_eq!(duplicate_timeout_peers(DuplicateTimeout::AllPeers, known, connected.clone()), connected);
    assert!(duplicate_timeout_peers(DuplicateTimeout::Drop, known, connected).is_empty());
}

/// AM42 transport, sender side: only this node's own Timeout goes over
/// `consensus_msg` -- a re-send of the view's Timeout and the entry announce
/// to every peer, an item-6 answer to the asking member; a first send, a
/// relay and a vote do not.
#[tokio::test]
async fn consensus_msg_carries_re_sends_announces_and_item6_answers_only() {
    set_profile1(true);
    use n42_h2_primitives::consensus::{ConsensusMessage, QuorumCertificate, TimeoutMessage, Vote};
    let mut rig = node(4, 0, None).await;
    let sig = BlsSecretKey::key_gen(&[1; 32]).expect("key").sign(b"any");
    let timeout = |sender, view| {
        ConsensusMessage::Timeout(TimeoutMessage { view, high_qc: QuorumCertificate::genesis(), sender, signature: sig.clone() })
    };
    let svc = &mut rig.svc;
    assert_eq!(svc.consensus_msg_targets(&timeout(0, 7), DuplicateTimeout::AllPeers), None, "first send: gossip only");
    assert_eq!(
        svc.consensus_msg_targets(&timeout(0, 7), DuplicateTimeout::AllPeers),
        Some(DuplicateTimeout::AllPeers),
        "a re-send"
    );
    assert_eq!(svc.consensus_msg_targets(&timeout(0, 8), DuplicateTimeout::AllPeers), None, "a new view's first send");
    svc.announce_timeout_view = Some(9);
    assert_eq!(
        svc.consensus_msg_targets(&timeout(0, 9), DuplicateTimeout::AllPeers),
        Some(DuplicateTimeout::AllPeers),
        "the entry announce"
    );
    assert_eq!(svc.announce_timeout_view, None);
    assert_eq!(
        svc.consensus_msg_targets(&timeout(0, 5), DuplicateTimeout::Validator(3)),
        Some(DuplicateTimeout::Validator(3)),
        "an item-6 answer"
    );
    assert_eq!(svc.consensus_msg_targets(&timeout(2, 9), DuplicateTimeout::Drop), None, "a relay");
    assert_eq!(svc.consensus_msg_targets(&timeout(2, 9), DuplicateTimeout::AllPeers), None, "not this node's");
    let vote = ConsensusMessage::Vote(Vote { view: 9, block_hash: B256::ZERO, voter: 0, signature: sig.clone() });
    assert_eq!(svc.consensus_msg_targets(&vote, DuplicateTimeout::AllPeers), None, "a vote");
}

/// Re-review #3: a member's stale Timeout that arrives over
/// `/rpc/consensus_msg/1` goes through the ruled order to the engine like
/// any other, and the engine answers it (AM42 item 6) with this node's own
/// Timeout, addressed to that member.
#[tokio::test]
async fn a_stale_timeout_over_consensus_msg_reaches_the_engine_and_is_answered() {
    set_profile1(true);
    use n42_h2_primitives::consensus::{ConsensusMessage, QuorumCertificate, TimeoutMessage};
    let mut rig = node(4, 0, None).await;
    let keys = rig.keys.clone();
    let svc = &mut rig.svc;
    let profile = svc.engine.signing_profile();
    let timeout = |sender: usize, view: u64| {
        ConsensusMessage::Timeout(TimeoutMessage {
            view,
            high_qc: QuorumCertificate::genesis(),
            sender: sender as u32,
            signature: profile.sign(&keys[sender], &profile.timeout_message(view)),
        })
    };
    // This node times out its view and leaves it on a TC with members 1, 2.
    let mut events = Vec::new();
    svc.engine.on_timeout().expect("times out");
    within(svc.drain_outputs(&mut events)).await.expect("drains");
    let own_view = svc.engine.current_view();
    for sender in [1, 2] {
        let _ = svc.engine.process_event(ConsensusEvent::Message(timeout(sender, own_view)));
        within(svc.drain_outputs(&mut events)).await.expect("drains");
    }
    assert!(svc.engine.current_view() > own_view, "the TC moved the view");
    // Member 3, behind, sends its Timeout of an earlier view over rpc.
    let stale_view = own_view.checked_sub(1).expect("a view below");
    let envelope = wire_bridge::to_wire(&timeout(3, stale_view), svc.identity, B256::ZERO).expect("wire");
    let bytes = n42_h2_wire::h2_v4::encode_envelope(&envelope).expect("encode");
    let judged = svc.receive_consensus_msg(PeerId::random(), &bytes, std::time::Instant::now());
    assert_eq!(judged.code, n42_h2_net::consensus_msg::RESULT_TAKEN);
    let envelope = judged.envelope.expect("handed to the engine");
    let queued = svc.outbox.len();
    svc.accept_envelope(&envelope);
    within(svc.drain_outputs(&mut events)).await.expect("drains");
    let answer = svc.outbox[queued..].iter().find_map(|message| match message {
        ConsensusMessage::Timeout(t) if t.sender == 0 => Some(t.view),
        _ => None,
    });
    assert_eq!(answer, Some(own_view), "item 6: answered with this node's own Timeout");
}

/// Fifth review pass, #4: BLS checks of the rpc path in flight are bounded.
/// With every slot taken, the next request is answered 2 and nothing is
/// spawned; its rate-limit entry stays recorded.
#[tokio::test]
async fn a_consensus_msg_with_every_bls_slot_busy_is_answered_two_and_spawns_nothing() {
    set_profile1(true);
    use n42_h2_primitives::consensus::{ConsensusMessage, QuorumCertificate, TimeoutMessage};
    let mut rig = node(4, 0, None).await;
    let keys = rig.keys.clone();
    let svc = &mut rig.svc;
    let profile = svc.engine.signing_profile();
    let view = svc.engine.current_view();
    let timeout = ConsensusMessage::Timeout(TimeoutMessage {
        view,
        high_qc: QuorumCertificate::genesis(),
        sender: 1,
        signature: profile.sign(&keys[1], &profile.timeout_message(view)),
    });
    let envelope = wire_bridge::to_wire(&timeout, svc.identity, B256::ZERO).expect("wire");
    let bytes = n42_h2_wire::h2_v4::encode_envelope(&envelope).expect("encode");
    let held = svc
        .consensus_msg_bls
        .clone()
        .acquire_many_owned(crate::consensus_msgs::MAX_BLS_IN_FLIGHT as u32)
        .await
        .expect("every slot");
    let now = std::time::Instant::now();
    let prepared = svc.prepare_consensus_msg(PeerId::random(), &bytes, now);
    assert!(matches!(prepared, PreparedConsensusMsg::Answer(n42_h2_net::consensus_msg::RESULT_RATE_LIMITED)));
    assert_eq!(svc.consensus_msgs.answered[2], 1);
    assert_eq!(svc.consensus_msgs.rate_limit_entries(), 1, "the budget entry stays recorded");
    assert_eq!(svc.consensus_msg_bls.available_permits(), 0, "no check took a slot");
    // A slot comes back: the next request is checked.
    drop(held);
    let prepared = svc.prepare_consensus_msg(PeerId::random(), &bytes, now);
    assert!(matches!(prepared, PreparedConsensusMsg::Check(..)));
    assert_eq!(svc.consensus_msg_bls.available_permits(), crate::consensus_msgs::MAX_BLS_IN_FLIGHT - 1);
    drop(prepared);
    assert_eq!(svc.consensus_msg_bls.available_permits(), crate::consensus_msgs::MAX_BLS_IN_FLIGHT, "released");
}

/// F2: off profile 1 no Timeout of this node goes over the AM42 transport,
/// re-send, announce or item-6 answer alike, and the re-send bookkeeping is
/// not touched.
#[tokio::test]
async fn off_profile1_nothing_goes_over_consensus_msg() {
    use n42_h2_primitives::consensus::{ConsensusMessage, QuorumCertificate, TimeoutMessage};
    set_profile1(false);
    let mut rig = node(4, 0, None).await;
    let sig = BlsSecretKey::key_gen(&[1; 32]).expect("key").sign(b"any");
    let timeout = |view| {
        ConsensusMessage::Timeout(TimeoutMessage { view, high_qc: QuorumCertificate::genesis(), sender: 0, signature: sig.clone() })
    };
    let svc = &mut rig.svc;
    assert!(!svc.consensus_msg_on);
    for _ in 0..2 {
        assert_eq!(svc.consensus_msg_targets(&timeout(7), DuplicateTimeout::AllPeers), None);
    }
    svc.announce_timeout_view = Some(9);
    assert_eq!(svc.consensus_msg_targets(&timeout(9), DuplicateTimeout::AllPeers), None);
    assert_eq!(svc.consensus_msg_targets(&timeout(5), DuplicateTimeout::Validator(3)), None);
    assert_eq!(svc.last_own_timeout_view, None, "as before AM42");
}

// ---------------------------------------------------------------------------
// Flood guard, phase 1: members are the configured peer ids only
// ---------------------------------------------------------------------------

/// A static `--peer` entry with a peer id makes that id a member with no
/// hello (a gov5 / n42-26 member sends none); a peer not listed is not one,
/// and a genuine vote hello admits nobody in this phase.
#[tokio::test]
async fn members_are_the_configured_peer_ids_and_a_hello_admits_nobody() {
    let (keys, set) = keys(4);
    let listed = some_peer();
    let addr: libp2p::Multiaddr = format!("/ip4/127.0.0.1/tcp/9/p2p/{listed}").parse().expect("addr");
    let mut rig = node_in(&keys, &set, 0, Some(addr)).await;
    assert!(rig.svc.transport.membership_configured());
    assert!(rig.svc.transport.is_member(&listed), "a static peer id is a member, no hello needed");
    let stranger = some_peer();
    assert!(!rig.svc.transport.is_member(&stranger));
    let signature = keys[1].sign(&n42_h2_net::vote_hello_message(ID.genesis_hash, &stranger)).to_bytes();
    rig.svc.handle_transport_event(TransportEvent::VoteHello { peer: stranger, index: 1, signature }).expect("handled");
    assert!(!rig.svc.transport.is_member(&stranger), "a hello is phase 2: it admits nobody here");
}

/// Without a configured member nobody can be told from a member, so nobody
/// is cut (an open devnet).
#[tokio::test]
async fn without_a_configured_member_nobody_is_cut() {
    let (keys, set) = keys(4);
    let rig = node_in(&keys, &set, 0, None).await;
    assert!(!rig.svc.transport.membership_configured());
}

/// A validator set whose genesis names peer ids makes them members.
#[tokio::test]
async fn peer_ids_the_genesis_set_names_are_members() {
    let (keys, _) = keys(4);
    let named = some_peer();
    let infos: Vec<ValidatorInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| ValidatorInfo {
            address: Address::with_last_byte(i as u8 + 1),
            bls_public_key: key.public_key(),
            p2p_peer_id: (i == 1).then(|| named.to_string()),
        })
        .collect();
    let set = ValidatorSet::new(&infos, 1);
    let rig = node_in(&keys, &set, 0, None).await;
    assert!(rig.svc.transport.membership_configured());
    assert!(rig.svc.transport.is_member(&named));
    assert!(!rig.svc.transport.is_member(&some_peer()));
}

/// A profile-1 member with no member peer id starts (it is not refused): the
/// start-up logs its one error line and the member-list gauge reads 0.
#[tokio::test]
async fn a_profile1_member_without_member_ids_starts() {
    set_profile1(true);
    let rig = node(4, 0, None).await;
    set_profile1(false);
    assert!(rig.svc.transport.speaks_consensus_msg());
    assert_eq!(rig.svc.transport.configured_member_count(), 0);
    assert!(!rig.svc.transport.membership_configured());
}

// ---------------------------------------------------------------------------
// Verify before forward (phase 1)
// ---------------------------------------------------------------------------

/// A gossiped vote from `source` as the transport hands it up: unreported,
/// signed by `signer` (a forgery when that is not the voter's key).
fn unvalidated_vote(svc: &H2Service<MockExecutionLayer>, keys: &[BlsSecretKey], voter: u32, signer: usize, nonce: u64, source: PeerId) -> TransportEvent {
    let profile = svc.engine.signing_profile();
    let view = svc.engine.current_view();
    let block_hash = B256::left_padding_from(&nonce.to_be_bytes());
    let vote = n42_h2_primitives::consensus::ConsensusMessage::Vote(n42_h2_primitives::consensus::Vote {
        view,
        block_hash,
        voter,
        signature: profile.sign(&keys[signer], &profile.vote_message(view, block_hash)),
    });
    let envelope = wire_bridge::to_wire(&vote, svc.identity, B256::ZERO).expect("wire");
    TransportEvent::Unvalidated {
        message_id: n42_h2_net::MessageId::new(&nonce.to_be_bytes()),
        source,
        event: Box::new(TransportEvent::Envelope { from: None, envelope: Box::new(envelope) }),
        reported: false,
    }
}

/// Waits for every pool answer in flight and applies it.
async fn settle_gossip_verify(svc: &mut H2Service<MockExecutionLayer>) {
    for _ in 0..2_000 {
        svc.drain_gossip_verify().expect("drained");
        if svc.gossip_verify.pending() == 0 || (svc.gossip_verify.in_flight() == 0 && svc.gossip_verify.queued_checks() == 0) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    panic!("the verify pool did not settle: {:?}", svc.gossip_verify.stats());
}

/// A non-member flooding forged votes at 5,000 a second (here: as fast as
/// the loop takes them) is cut within the bound of the design note: at most
/// 32 failures + 64 pending = 96 pairings; nothing of it reaches the engine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_non_member_flooding_forgeries_is_cut_within_96_verifies() {
    let (keys, set) = keys(4);
    let listed = some_peer();
    let addr: libp2p::Multiaddr = format!("/ip4/127.0.0.1/tcp/9/p2p/{listed}").parse().expect("addr");
    let mut rig = node_in(&keys, &set, 0, Some(addr)).await;
    let svc = &mut rig.svc;
    let flooder = some_peer();
    let mut nonce = 0;
    // 5,000 messages in 1 s: 50 every 10 ms.
    for _ in 0..100 {
        for _ in 0..50 {
            nonce += 1;
            // Voter 1's slot, signed with key 2: a forgery.
            let event = unvalidated_vote(svc, &keys, 1, 2, nonce, flooder);
            svc.handle_transport_event(event).expect("handled");
        }
        svc.drain_gossip_verify().expect("drained");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    settle_gossip_verify(svc).await;
    let stats = svc.gossip_verify.stats();
    assert_eq!(stats.cut, 1, "the flooder was cut: {stats:?}");
    assert_eq!(stats.valid, 0, "nothing of it was accepted: {stats:?}");
    assert!(stats.verified <= 96, "at most 32 + 64 pairings before the cut: {stats:?}");
    assert_eq!(svc.transport.guard_stats().map(|g| g.cut), Some(1));
    assert_eq!(svc.gossip_verify.pending_of(&flooder), 0, "its pending dropped at the cut");
}

/// A member relaying forgeries (a gov5 / n42-26 member relays what it cannot
/// verify) is never cut; none is accepted (so none forwarded); its own 64
/// slots saturate (capacity drops, counted apart), and a genuine vote another
/// member relays meanwhile is still accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_relaying_forgeries_is_never_cut_and_an_honest_vote_still_gets_through() {
    let (keys, set) = keys(4);
    let relay = some_peer();
    let honest = some_peer();
    let mut rig = node_in(&keys, &set, 0, None).await;
    rig.svc.transport.add_configured_members(vec![relay, honest]);
    let svc = &mut rig.svc;
    let mut nonce = 0;
    for round in 0..100 {
        for _ in 0..50 {
            nonce += 1;
            let event = unvalidated_vote(svc, &keys, 1, 2, nonce, relay);
            svc.handle_transport_event(event).expect("handled");
        }
        assert!(svc.gossip_verify.pending_of(&relay) <= crate::gossip_verify::MAX_PENDING_PER_HOP);
        if round == 50 {
            let event = unvalidated_vote(svc, &keys, 2, 2, 9_000_000, honest);
            svc.handle_transport_event(event).expect("handled");
        }
        svc.drain_gossip_verify().expect("drained");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    settle_gossip_verify(svc).await;
    let stats = svc.gossip_verify.stats();
    assert_eq!(stats.cut, 0, "a member is never cut: {stats:?}");
    assert_eq!(svc.transport.guard_stats().map(|g| g.cut), Some(0));
    assert_eq!(stats.valid, 1, "only the honest vote was accepted: {stats:?}");
    assert!(stats.invalid > 32, "the member's forgeries were counted: {stats:?}");
    assert!(stats.capacity > 0, "its own slots saturated: {stats:?}");
    assert_eq!(stats.invalid + stats.capacity + stats.valid, nonce + 1, "every message answered: {stats:?}");
}

/// No attack: a genuine vote relayed by a non-member subscriber is accepted
/// (forwarded) like any other; nothing is lost or counted as a failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn honest_votes_relayed_by_a_non_member_are_all_accepted() {
    let (keys, set) = keys(4);
    let mut rig = node_in(&keys, &set, 0, None).await;
    rig.svc.transport.add_configured_members(vec![some_peer()]);
    let svc = &mut rig.svc;
    let relay = some_peer();
    for nonce in 0..200u64 {
        let voter = 1 + (nonce % 3) as u32;
        let event = unvalidated_vote(svc, &keys, voter, voter as usize, nonce, relay);
        svc.handle_transport_event(event).expect("handled");
        if nonce % 20 == 0 {
            settle_gossip_verify(svc).await;
        }
    }
    settle_gossip_verify(svc).await;
    let stats = svc.gossip_verify.stats();
    assert_eq!(stats.valid + stats.capacity, 200, "{stats:?}");
    assert_eq!(stats.valid, 200, "no honest message lost: {stats:?}");
    assert_eq!(stats.invalid, 0);
    assert_eq!(stats.cut, 0);
}

/// A lagging node: a timeout for a view in an epoch whose validator set it
/// does not know yet is held (no pairing, no verdict), and verified and
/// accepted as soon as the set is staged; one never resolvable is reported
/// at its deadline (not forwarded) and still handed to the engine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_future_epoch_message_is_held_then_delivered_when_its_set_is_known() {
    let (keys, set) = keys(4);
    let mut rig = node_in(&keys, &set, 0, None).await;
    rig.svc.transport.add_configured_members(vec![some_peer()]);
    let svc = &mut rig.svc;
    *svc.engine.epoch_manager_mut() = n42_h2_consensus::EpochManager::with_epoch_length(set.clone(), 10);
    let profile = svc.engine.signing_profile();
    let view = 15; // epoch 1, not staged
    assert!(svc.engine.epoch_manager().known_validator_set_for_view(view).is_none());
    let timeout = n42_h2_primitives::consensus::ConsensusMessage::Timeout(n42_h2_primitives::consensus::TimeoutMessage {
        view,
        high_qc: n42_h2_primitives::consensus::QuorumCertificate::genesis(),
        sender: 1,
        signature: profile.sign(&keys[1], &profile.timeout_message(view)),
    });
    let envelope = wire_bridge::to_wire(&timeout, svc.identity, B256::ZERO).expect("wire");
    let relay = some_peer();
    svc.handle_transport_event(TransportEvent::Unvalidated {
        message_id: n42_h2_net::MessageId::new(b"future"),
        source: relay,
        event: Box::new(TransportEvent::Envelope { from: None, envelope: Box::new(envelope) }),
        reported: false,
    })
    .expect("handled");
    for _ in 0..5 {
        svc.drain_gossip_verify().expect("drained");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let stats = svc.gossip_verify.stats();
    assert!(svc.gossip_verify.has_held(), "held, not ignored: {stats:?}");
    assert_eq!((stats.verified, stats.invalid, stats.expired), (0, 0, 0));
    // The set becomes known (the epoch is staged).
    let infos: Vec<ValidatorInfo> = (0..4).map(|i| set.validator_infos()[i].clone()).collect();
    svc.engine.epoch_manager_mut().stage_next_epoch(&infos, 1).expect("staged");
    svc.drain_gossip_verify().expect("drained");
    settle_gossip_verify(svc).await;
    let stats = svc.gossip_verify.stats();
    assert!(!svc.gossip_verify.has_held());
    assert_eq!((stats.verified, stats.valid, stats.invalid), (1, 1, 0), "delivered once verifiable: {stats:?}");
}
