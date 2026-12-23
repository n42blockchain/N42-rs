// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `N42_IMPORT_ONCE` on the raw payload channel: several validator keys on one
//! execution layer, each on its own connection, with a scripted engine, a
//! scripted direct import and the real build registry behind them.

use super::*;
use n42_header::N42Header as Header;
use alloy_primitives::{Address, U256};
use alloy_rpc_types_engine::{
    ExecutionData, ExecutionPayload, ExecutionPayloadSidecar, ExecutionPayloadV1, PayloadStatus, PayloadStatusEnum,
};
use n42_engine_types::N42EngineTypes;
use reth_engine_primitives::BeaconEngineMessage;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// The build registry is process-wide and keeps three builds: the tests that
/// file builds run one at a time.
static BUILDS: Mutex<()> = Mutex::new(());

/// What the execution layer behind the channel did.
#[derive(Default)]
struct Seen {
    /// `engine_newPayload` calls.
    new_payloads: AtomicUsize,
    /// Executed blocks handed to the engine (own hand-offs and direct imports).
    inserts: AtomicUsize,
    /// Direct imports run (executions).
    executions: AtomicUsize,
}

struct El {
    addr: std::net::SocketAddr,
    seen: Arc<Seen>,
    registry: Arc<crate::import_once::Registry>,
}

/// How the scripted parts behave.
#[derive(Clone, Copy)]
struct Script {
    /// The direct import is configured (a CHECKED frame, then the execution).
    direct_import: bool,
    /// How long an execution, a hand-off and an engine call each take: long
    /// enough that every key's request arrives while the first is working.
    work: std::time::Duration,
    /// The engine fails this many `newPayload` calls first.
    engine_failures: usize,
    /// The import-once registry is on.
    once: bool,
}

impl Default for Script {
    fn default() -> Self {
        Self { direct_import: false, work: std::time::Duration::from_millis(150), engine_failures: 0, once: true }
    }
}

/// An empty block for the executed insert.
fn executed(header: &Header) -> Box<reth_payload_primitives::BuiltPayloadExecutedBlock<n42_tx_types::N42Primitives>> {
    let block = n42_tx_types::Block {
        header: header.clone(),
        body: n42_tx_types::BlockBody {
            transactions: Vec::new(),
            ommers: Vec::new(),
            withdrawals: header.withdrawals_root.map(|_| Vec::new().into()),
        },
    };
    Box::new(reth_payload_primitives::BuiltPayloadExecutedBlock {
        recovered_block: Arc::new(reth_primitives_traits::RecoveredBlock::new_sealed(SealedBlock::seal_slow(block), Vec::new())),
        execution_output: Arc::new(reth_provider::BlockExecutionOutput { result: Default::default(), state: Default::default() }),
        hashed_state: Arc::new(reth_trie::HashedPostState::default()),
        trie_updates: Arc::new(reth_trie::updates::TrieUpdates::default()),
    })
}

/// An execution layer with one registry and a connection per key.
async fn execution_layer(script: Script) -> El {
    let seen = Arc::new(Seen::default());
    let (service_tx, mut service_rx) = mpsc::unbounded_channel::<reth_payload_builder::PayloadServiceCommand<N42EngineTypes>>();
    tokio::spawn(async move { while service_rx.recv().await.is_some() {} });
    let (engine_tx, mut engine_rx) = mpsc::unbounded_channel::<BeaconEngineMessage<N42EngineTypes>>();
    {
        let seen = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut failures = script.engine_failures;
            while let Some(message) = engine_rx.recv().await {
                if let BeaconEngineMessage::NewPayload { tx, .. } = message {
                    seen.new_payloads.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(script.work).await;
                    if failures > 0 {
                        failures -= 1;
                        // Dropped unanswered: the engine is unavailable.
                        drop(tx);
                    } else {
                        let _ = tx.send(Ok(PayloadStatus::from_status(PayloadStatusEnum::Valid)));
                    }
                }
            }
        });
    }
    let (inserts_tx, mut inserts_rx) = mpsc::unbounded_channel::<reth_node_builder::executed_inserts::ExecutedInsert>();
    {
        let seen = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Some(insert) = inserts_rx.recv().await {
                seen.inserts.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(script.work).await;
                let _ = insert.done.send(true);
            }
        });
    }
    let chain_spec = std::sync::Arc::new(n42_header::N42ChainSpec::from(reth_chainspec::MAINNET.clone()));
    let profile = n42_engine_types::engine_validator::header_profile_for(&chain_spec);
    let import_foreign = script.direct_import.then(|| {
        let seen = Arc::clone(&seen);
        Arc::new(
            move |block: crate::follower_import::ForeignBlock,
                  _senders: Option<Vec<Address>>,
                  checked: Option<tokio::sync::oneshot::Sender<()>>,
                  _road: crate::follower_import::VoteRoad| {
                seen.executions.fetch_add(1, Ordering::SeqCst);
                let header = match block {
                    crate::follower_import::ForeignBlock::Sealed(sealed) => sealed.header().clone(),
                    _ => return Err("not a sealed block".to_owned()),
                };
                if let Some(checked) = checked {
                    let _ = checked.send(());
                }
                std::thread::sleep(script.work);
                Ok((executed(&header), [0u64; crate::follower_import::IMPORT_TIMES]))
            },
        ) as Arc<ForeignImport>
    });
    let reuse = OwnBlockReuse {
        validator: Arc::new(n42_engine_types::engine_validator::N42EngineValidator::new(chain_spec, profile)),
        qmdb: None,
        inserts: inserts_tx,
        prune_pool: None,
        exec_probe: None,
        import_foreign,
        canonical_head: None,
    };
    let registry = Arc::new(crate::import_once::Registry::new(crate::import_once::DEFAULT_CAP));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let payloads = PayloadBuilderHandle::new(service_tx);
    let engine = ConsensusEngineHandle::new(engine_tx);
    {
        let registry = script.once.then(|| Arc::clone(&registry));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (payloads, engine, reuse, registry) = (payloads.clone(), engine.clone(), reuse.clone(), registry.clone());
                tokio::spawn(async move {
                    let _ = serve_connection::<N42EngineTypes>(stream, payloads, engine, Some(reuse), registry).await;
                });
            }
        });
    }
    El { addr, seen, registry }
}

/// A block header the Ethereum profile converts back from its payload.
fn header(number: u64, tag: u8) -> Header {
    n42_header::N42Header::from(alloy_consensus::Header {
        number,
        parent_hash: B256::repeat_byte(tag),
        beneficiary: Address::repeat_byte(4),
        state_root: B256::repeat_byte(tag.wrapping_add(1)),
        receipts_root: B256::repeat_byte(tag.wrapping_add(2)),
        transactions_root: alloy_consensus::EMPTY_ROOT_HASH,
        ommers_hash: alloy_consensus::EMPTY_OMMER_ROOT_HASH,
        gas_used: 0,
        timestamp: 1_000 + number,
        gas_limit: 30_000_000,
        base_fee_per_gas: Some(7),
        ..Default::default()
    })
}

/// The block's payload, under the hash the engine's conversion gives it.
fn payload(header: &Header) -> ExecutionData {
    let v1 = ExecutionPayloadV1 {
        parent_hash: header.parent_hash,
        fee_recipient: header.beneficiary,
        state_root: header.state_root,
        receipts_root: header.receipts_root,
        logs_bloom: header.logs_bloom,
        prev_randao: header.mix_hash,
        block_number: header.number,
        gas_limit: header.gas_limit,
        gas_used: header.gas_used,
        timestamp: header.timestamp,
        extra_data: header.extra_data.clone(),
        base_fee_per_gas: U256::from(header.base_fee_per_gas.unwrap_or_default()),
        block_hash: header.hash_slow(),
        transactions: Vec::new(),
        difficulty: header.difficulty,
        nonce: header.nonce,
    };
    ExecutionData::new(ExecutionPayload::V1(v1), ExecutionPayloadSidecar::none())
}

/// What a key's validator heard back.
#[derive(Debug, PartialEq, Eq)]
struct Heard {
    checked: bool,
    status: Result<PayloadStatusEnum, String>,
}

async fn connect(el: &El) -> tokio::net::TcpStream {
    let stream = tokio::net::TcpStream::connect(el.addr).await.expect("connect");
    stream.set_nodelay(true).expect("nodelay");
    stream
}

async fn send(client: &mut tokio::net::TcpStream, kind: u8, frame: &[u8]) {
    let mut request = vec![kind];
    request.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    request.extend_from_slice(frame);
    client.write_all(&request).await.expect("send");
}

/// Reads frames until the final answer, as the validator's client does.
async fn hear(client: &mut tokio::net::TcpStream) -> Heard {
    let mut checked = false;
    loop {
        let kind = client.read_u8().await.expect("kind");
        let len = client.read_u32_le().await.expect("len") as usize;
        let mut buf = vec![0u8; len];
        client.read_exact(&mut buf).await.expect("frame");
        match kind {
            raw_engine::reply::CHECKED => checked = true,
            raw_engine::reply::VALUE => {
                let status = raw_engine::decode_payload_status(&buf).expect("status");
                return Heard { checked, status: Ok(status.status) };
            }
            raw_engine::reply::ERROR => return Heard { checked, status: Err(String::from_utf8_lossy(&buf).into_owned()) },
            other => panic!("unexpected frame {other}"),
        }
    }
}

/// `k` keys, each on its own connection, send the same payload at once.
async fn keys_send_payload(el: &El, data: &ExecutionData, k: usize) -> Vec<Heard> {
    let frame = raw_engine::encode_execution_data(data);
    let mut tasks = Vec::new();
    for _ in 0..k {
        let mut client = connect(el).await;
        let frame = frame.clone();
        tasks.push(tokio::spawn(async move {
            send(&mut client, request::NEW_PAYLOAD, &frame).await;
            hear(&mut client).await
        }));
    }
    let mut heard = Vec::new();
    for task in tasks {
        heard.push(task.await.expect("key"));
    }
    heard
}

fn valid(checked: bool) -> Heard {
    Heard { checked, status: Ok(PayloadStatusEnum::Valid) }
}

/// Files `header` as one of this node's own builds.
fn file_build(header: &Header) -> B256 {
    let hash = executed(header).recovered_block.hash();
    file_build_under(header, hash)
}

/// The same with the build filed under `hash`, as a leader's own build whose
/// sealed header has another hash than the builder's.
fn file_build_under(header: &Header, hash: B256) -> B256 {
    let execution = executed(header);
    let built = n42_engine_types::built_executions::BuiltExecution {
        block: Arc::clone(&execution.recovered_block),
        execution_output: Arc::clone(&execution.execution_output),
        hashed_state: Arc::clone(&execution.hashed_state),
        trie_updates: Arc::clone(&execution.trie_updates),
    };
    n42_engine_types::built_executions::remember(hash, built);
    hash
}

/// Seven keys bring one block at once: it is executed once, every key hears
/// CHECKED and then VALID, and the counters say one import for one block.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seven_keys_import_a_block_once_and_all_hear_checked_then_valid() {
    let el = execution_layer(Script { direct_import: true, ..Default::default() }).await;
    let data = payload(&header(301, 0x31));
    let heard = keys_send_payload(&el, &data, 7).await;
    assert!(heard.iter().all(|h| *h == valid(true)), "{heard:?}");
    assert_eq!(el.seen.executions.load(Ordering::SeqCst), 1, "one execution");
    assert_eq!(el.seen.inserts.load(Ordering::SeqCst), 1, "one executed insert");
    assert_eq!(el.seen.new_payloads.load(Ordering::SeqCst), 1, "one engine pass");
}

/// A key whose request arrives after the import is answered from the
/// registry: VALID at once, nothing executed again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_after_the_import_is_answered_from_the_registry() {
    let el = execution_layer(Script { direct_import: true, ..Default::default() }).await;
    let data = payload(&header(302, 0x32));
    assert_eq!(keys_send_payload(&el, &data, 1).await, vec![valid(true)]);
    let at = std::time::Instant::now();
    assert_eq!(keys_send_payload(&el, &data, 3).await, vec![valid(false), valid(false), valid(false)]);
    assert!(at.elapsed() < std::time::Duration::from_millis(100), "answered without waiting: {:?}", at.elapsed());
    assert_eq!(el.seen.executions.load(Ordering::SeqCst), 1);
    assert_eq!(el.seen.new_payloads.load(Ordering::SeqCst), 1);
}

/// The first request's work ends without a status (the engine failed it):
/// another key's request takes the import over, and the keys still waiting
/// hear its answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_work_is_taken_over_when_the_first_request_ends_without_a_status() {
    let el = execution_layer(Script { engine_failures: 1, ..Default::default() }).await;
    let data = payload(&header(303, 0x33));
    let heard = keys_send_payload(&el, &data, 4).await;
    let failed = heard.iter().filter(|h| h.status.is_err()).count();
    assert_eq!(failed, 1, "only the first request hears the engine's failure: {heard:?}");
    assert_eq!(heard.iter().filter(|h| **h == valid(false)).count(), 3);
    assert_eq!(el.seen.new_payloads.load(Ordering::SeqCst), 2, "one failed pass, one taken over");
}

/// The leader key's own block: its `OWN_BLOCK` and six other keys' payloads
/// of it resolve to one hand-off of the build -- no execution, one insert,
/// one engine pass -- and every key hears VALID.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_leaders_own_build_is_shared_by_every_key() {
    let _builds = BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let el = execution_layer(Script { direct_import: true, ..Default::default() }).await;
    let block = header(304, 0x34);
    file_build(&block);
    let mut leader = connect(&el).await;
    send(&mut leader, request::OWN_BLOCK, &alloy_rlp::encode(&block)).await;
    let leader = tokio::spawn(async move { hear(&mut leader).await });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let followers = keys_send_payload(&el, &payload(&block), 6).await;
    assert_eq!(leader.await.expect("leader"), valid(false));
    // The build was found before the hand-off: the followers vote on CHECKED.
    assert!(followers.iter().all(|h| *h == valid(true)), "{followers:?}");
    assert_eq!(el.seen.executions.load(Ordering::SeqCst), 0, "the own block is not executed");
    assert_eq!(el.seen.inserts.load(Ordering::SeqCst), 1, "one hand-off of the build");
    assert_eq!(el.seen.new_payloads.load(Ordering::SeqCst), 1);
}

/// A tenure handover between two keys on one execution layer. The outgoing
/// leader's last block reaches the execution layer first as the incoming
/// leader's follower request: it is imported from the build (not executed),
/// the outgoing leader's own `OWN_BLOCK` is answered from it, and the build
/// stays findable for the incoming leader's first build on it -- the chain
/// of builds goes on across the handover.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handover_on_one_execution_layer_keeps_the_build_chain() {
    let _builds = BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let el = execution_layer(Script { direct_import: true, ..Default::default() }).await;
    let (from_build, again) = crate::import_once::own_counts();
    // The outgoing leader built N-1 and N, chained.
    let before = header(305, 0x35);
    file_build(&before);
    let last = n42_header::N42Header::from(alloy_consensus::Header { parent_hash: before.hash_slow(), ..header(306, 0x36).inner });
    file_build(&last);
    for block in [&before, &last] {
        // The incoming leader's follower request first, the outgoing
        // leader's own import second.
        let mut incoming = connect(&el).await;
        send(&mut incoming, request::NEW_PAYLOAD, &raw_engine::encode_execution_data(&payload(block))).await;
        let incoming = tokio::spawn(async move { hear(&mut incoming).await });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let mut outgoing = connect(&el).await;
        send(&mut outgoing, request::OWN_BLOCK, &alloy_rlp::encode(block)).await;
        assert_eq!(hear(&mut outgoing).await, valid(false));
        // The incoming key votes on CHECKED as soon as the build is found.
        assert_eq!(incoming.await.expect("incoming"), valid(true));
    }
    assert_eq!(el.seen.executions.load(Ordering::SeqCst), 0, "neither block executed");
    assert_eq!(el.seen.inserts.load(Ordering::SeqCst), 2, "one hand-off each");
    assert_eq!(el.seen.new_payloads.load(Ordering::SeqCst), 2);
    let (from_build_now, again_now) = crate::import_once::own_counts();
    assert_eq!(from_build_now - from_build, 2, "both own blocks served from their builds");
    assert_eq!(again_now, again, "no own block executed again");
    // The incoming leader's first build on the last block finds it (what
    // `BUILD_ON_OWN` on a sealed parent looks up), as the outgoing leader's
    // next build would have.
    let found = n42_engine_types::built_executions::find_kept_at_key(
        n42_engine_types::built_executions::BuildKey::of_sealed(&last),
        n42_engine_types::built_executions::Stage::StateReady,
    );
    assert_eq!(found.map(|(hash, _)| hash), Some(last.hash_slow()), "the build chain goes on across the handover");
}

/// A build refused at the handover (the execution layer no longer keeps it):
/// the outgoing leader's `OWN_BLOCK` is refused as before, and the refusal
/// is not kept for the block: the incoming leader's request for it (and the
/// outgoing leader's own fallback payload) does the import.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_own_block_leaves_the_import_to_the_next_request() {
    let el = execution_layer(Script::default()).await;
    let block = header(307, 0x37);
    let mut outgoing = connect(&el).await;
    send(&mut outgoing, request::OWN_BLOCK, &alloy_rlp::encode(&block)).await;
    let refused = hear(&mut outgoing).await;
    assert_eq!(refused.status, Err("unknown build".to_owned()));
    let heard = keys_send_payload(&el, &payload(&block), 2).await;
    assert_eq!(heard, vec![valid(false), valid(false)]);
    assert_eq!(el.seen.new_payloads.load(Ordering::SeqCst), 1);
    assert_eq!(el.seen.inserts.load(Ordering::SeqCst), 0, "no hand-off of a build that is not kept");
}

/// One key per execution layer: the answers are the bytes the channel gives
/// without the registry, and every request is its own block's only one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_single_key_hears_what_it_hears_without_the_registry() {
    let mut answers = Vec::new();
    for once in [false, true] {
        let el = execution_layer(Script { direct_import: true, once, work: std::time::Duration::from_millis(5), ..Default::default() }).await;
        let mut client = connect(&el).await;
        let mut bytes = Vec::new();
        for n in 0..3u8 {
            let data = payload(&header(310 + u64::from(n), 0x40 + n));
            send(&mut client, request::NEW_PAYLOAD, &raw_engine::encode_execution_data(&data)).await;
            let mut kind = [0u8; 1];
            loop {
                client.read_exact(&mut kind).await.expect("kind");
                let len = client.read_u32_le().await.expect("len");
                let mut frame = vec![0u8; len as usize];
                client.read_exact(&mut frame).await.expect("frame");
                bytes.push((kind[0], frame));
                if kind[0] != raw_engine::reply::CHECKED {
                    break;
                }
            }
        }
        assert_eq!(el.seen.executions.load(Ordering::SeqCst), 3);
        if once {
            assert_eq!(el.registry.len(), 3);
        }
        answers.push(bytes);
    }
    assert_eq!(answers[0], answers[1]);
}

/// The hash a later key's request is registered under is read straight out
/// of its frame, and is the payload's own.
#[test]
fn the_payload_hash_is_read_without_decoding_the_payload() {
    let mut block = header(320, 0x50);
    for extra in [Vec::new(), vec![0xAB; 97]] {
        block.extra_data = extra.into();
        let data = payload(&block);
        let frame = raw_engine::encode_execution_data(&data);
        assert_eq!(peek_payload_hash(&frame), Some(data.payload.block_hash()));
    }
    assert_eq!(peek_payload_hash(&[1, 2, 3]), None, "a short frame names no hash");
}

// ---- the layer's own blocks reaching it on a follower key's road first ----

/// How far the layer's build of the block has come when the requests arrive.
#[derive(Clone, Copy, Debug)]
enum Stage {
    /// Sealed and published, still finishing behind its seal.
    InFlight,
    /// Its post-state is filed, its receipts not yet.
    StateFiled,
    /// Finished.
    Done,
    /// Sealed, then its finish failed.
    Abandoned,
}

/// Which road the follower key brings the block on.
#[derive(Clone, Copy, Debug)]
enum Road {
    CompactBody,
    ForeignBody,
    Payload,
}

/// A block as the layer built it (Ethereum-shaped withdrawals root) and as
/// consensus sealed it (gov5's: the rewards commitment, zero ommers hash, the
/// view in the extra data) -- the seal the recognition used to miss.
fn own_block(number: u64, tag: u8) -> (Header, Header) {
    let built = n42_header::N42Header::from(alloy_consensus::Header {
        withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH),
        ..header(number, tag).inner
    });
    let sealed = n42_h2_consensus::gov5_h2_header_for_view(built.clone(), &[], number + 7, None).expect("sealed");
    assert_ne!(built.withdrawals_root, sealed.withdrawals_root, "the seal moves the withdrawals root");
    (built, sealed)
}

/// The build's execution, as the store files it.
fn build_of(built: &Header) -> n42_engine_types::built_executions::BuiltExecution {
    let execution = executed(built);
    n42_engine_types::built_executions::BuiltExecution {
        block: Arc::clone(&execution.recovered_block),
        execution_output: Arc::clone(&execution.execution_output),
        hashed_state: Arc::clone(&execution.hashed_state),
        trie_updates: Arc::clone(&execution.trie_updates),
    }
}

/// The follower key's request for the sealed block on `road`.
fn follower_request(road: Road, sealed: &Header) -> (u8, Vec<u8>) {
    let hash = sealed.hash_slow();
    let profile = n42_h2_consensus::N42HeaderProfile::Gov5H2;
    let body = n42_h2_consensus::encode_block_rlp_raw(sealed, &[], &[], None);
    match road {
        Road::CompactBody => {
            let compact = n42_h2_consensus::encode_compact_body(&body, &[], profile).expect("compact body");
            (request::COMPACT_BODY, raw_engine::encode_foreign_body(hash, profile, &compact))
        }
        Road::ForeignBody => (request::FOREIGN_BODY, raw_engine::encode_foreign_body(hash, profile, &body)),
        Road::Payload => {
            let data = n42_h2_consensus::execution_data_from_raw_parts(hash, sealed, Vec::new(), Vec::new(), None);
            (request::NEW_PAYLOAD, raw_engine::encode_execution_data(&data))
        }
    }
}

/// One race: the layer's build at `stage`, the follower key's request on
/// `road` and the leader key's `OWN_BLOCK`, in the order given. Returns what
/// the leader and the follower heard.
async fn own_block_race(el: &El, road: Road, follower_first: bool, stage: Stage, number: u64, tag: u8) -> (Heard, Heard) {
    let (built, sealed) = own_block(number, tag);
    let execution = build_of(&built);
    let built_hash = execution.block.hash();
    match stage {
        Stage::Done => n42_engine_types::built_executions::remember(built_hash, execution.clone()),
        Stage::InFlight | Stage::StateFiled | Stage::Abandoned => {
            n42_engine_types::built_executions::remember_pending(built_hash, Arc::clone(&execution.block));
            if matches!(stage, Stage::StateFiled) {
                n42_engine_types::built_executions::state_ready(built_hash, execution.clone());
            }
        }
    }
    let (kind, frame) = follower_request(road, &sealed);
    let mut follower = connect(el).await;
    let mut leader = connect(el).await;
    let leader_frame = alloy_rlp::encode(&sealed);
    if follower_first {
        send(&mut follower, kind, &frame).await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        send(&mut leader, request::OWN_BLOCK, &leader_frame).await;
    } else {
        send(&mut leader, request::OWN_BLOCK, &leader_frame).await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        send(&mut follower, kind, &frame).await;
    }
    let follower = tokio::spawn(async move { hear(&mut follower).await });
    let leader = tokio::spawn(async move { hear(&mut leader).await });
    // The build's finish (or its failure) lands while both are waiting.
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    match stage {
        Stage::InFlight | Stage::StateFiled => n42_engine_types::built_executions::complete(built_hash, execution),
        Stage::Abandoned => n42_engine_types::built_executions::fail(built_hash),
        Stage::Done => {}
    }
    (leader.await.expect("leader"), follower.await.expect("follower"))
}

/// Every road, both orders, a build in flight, filed but unfinished, and done:
/// the block is imported from the build once, never executed again, and both
/// keys hear VALID; the follower key, whose road speaks it, hears CHECKED
/// first. Fails without the fix: the seal's withdrawals root kept the body
/// roads from recognising the build at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_own_block_on_a_follower_road_is_served_from_the_build_never_executed() {
    let _builds = BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut tag = 0x60u8;
    for road in [Road::CompactBody, Road::ForeignBody, Road::Payload] {
        for follower_first in [true, false] {
            for stage in [Stage::InFlight, Stage::StateFiled, Stage::Done] {
                let el = execution_layer(Script { direct_import: true, work: std::time::Duration::from_millis(30), ..Default::default() }).await;
                let (from_build, again) = crate::import_once::own_counts();
                tag = tag.wrapping_add(3);
                let case = format!("{road:?}, follower first {follower_first}, {stage:?}");
                let (leader, follower) = own_block_race(&el, road, follower_first, stage, 400 + u64::from(tag), tag).await;
                assert_eq!(leader.status, Ok(PayloadStatusEnum::Valid), "{case}: leader {leader:?}");
                assert_eq!(follower, valid(true), "{case}: follower");
                assert_eq!(el.seen.executions.load(Ordering::SeqCst), 0, "{case}: never executed again");
                assert_eq!(el.seen.inserts.load(Ordering::SeqCst), 1, "{case}: one hand-off of the build");
                assert_eq!(el.seen.new_payloads.load(Ordering::SeqCst), 1, "{case}: one engine pass");
                let (from_build_now, again_now) = crate::import_once::own_counts();
                assert_eq!(from_build_now - from_build, 1, "{case}: counted as served from the build");
                assert_eq!(again_now, again, "{case}: nothing executed again");
            }
        }
    }
}

/// A build abandoned behind its seal: the follower key's payload falls
/// through to the ordinary import and both keys hear its
/// status; nothing is counted as an own block executed again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_abandoned_build_falls_through_to_an_ordinary_import() {
    let _builds = BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let el = execution_layer(Script { direct_import: true, work: std::time::Duration::from_millis(30), ..Default::default() }).await;
    let (_, again) = crate::import_once::own_counts();
    let (leader, follower) = own_block_race(&el, Road::Payload, true, Stage::Abandoned, 480, 0xA0).await;
    assert_eq!(follower.status, Ok(PayloadStatusEnum::Valid), "{follower:?}");
    assert_eq!(leader.status, Ok(PayloadStatusEnum::Valid), "{leader:?}");
    // The ordinary road: no hand-off of the abandoned build, the engine's own
    // pass once (the scripted chain's profile cannot convert a gov5 payload
    // for the direct import, so the engine's pass is the import here).
    assert_eq!(el.seen.inserts.load(Ordering::SeqCst), 0, "the abandoned build is not handed off");
    assert_eq!(el.seen.new_payloads.load(Ordering::SeqCst), 1, "imported once, the ordinary way");
    assert_eq!(crate::import_once::own_counts().1, again, "an abandoned build is no own block executed again");
}

/// Reads the single frame a check-only request is answered with.
async fn hear_one(client: &mut tokio::net::TcpStream) -> (u8, Vec<u8>) {
    let kind = client.read_u8().await.expect("kind");
    let len = client.read_u32_le().await.expect("len") as usize;
    let mut buf = vec![0u8; len];
    client.read_exact(&mut buf).await.expect("frame");
    (kind, buf)
}

/// `N42_CHECK_BEFORE_SLOT`: a check-only request for one of this layer's kept
/// builds (by the sealed header a follower key holds) is answered with one
/// CHECKED frame naming exactly that header's hash, and nothing is imported,
/// executed or claimed; a sibling's header (same parent and number, another
/// state root), an unknown block and bytes that are no header get one ERROR
/// frame. A block whose check another request's import already made is
/// vouched for from the registry. The connection serves every answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_only_request_vouches_for_a_kept_build_and_nothing_else() {
    let _builds = BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let el = execution_layer(Script { direct_import: true, work: std::time::Duration::from_millis(30), ..Default::default() }).await;
    let (built, sealed) = own_block(611, 0xB1);
    let execution = build_of(&built);
    n42_engine_types::built_executions::remember(execution.block.hash(), execution);
    let mut client = connect(&el).await;
    let (vouched_before, declined_before) = crate::import_once::check_only_counts();

    send(&mut client, request::CHECK_ONLY, &alloy_rlp::encode(&sealed)).await;
    let (kind, buf) = hear_one(&mut client).await;
    assert_eq!(kind, raw_engine::reply::CHECKED, "{}", String::from_utf8_lossy(&buf));
    let status = raw_engine::decode_payload_status(&buf).expect("status");
    assert!(n42_h2_execution::vouches_for(sealed.hash_slow(), &status), "{status:?}");

    let sibling = n42_header::N42Header::from(alloy_consensus::Header { state_root: B256::repeat_byte(0xEE), ..sealed.inner.clone() });
    send(&mut client, request::CHECK_ONLY, &alloy_rlp::encode(&sibling)).await;
    assert_eq!(hear_one(&mut client).await.0, raw_engine::reply::ERROR, "a sibling of the build");
    send(&mut client, request::CHECK_ONLY, &alloy_rlp::encode(header(612, 0xB5))).await;
    assert_eq!(hear_one(&mut client).await.0, raw_engine::reply::ERROR, "an unknown block");
    send(&mut client, request::CHECK_ONLY, &[0xc0, 0x01]).await;
    assert_eq!(hear_one(&mut client).await.0, raw_engine::reply::ERROR, "no header");

    assert_eq!(el.seen.executions.load(Ordering::SeqCst), 0, "nothing executed");
    assert_eq!(el.seen.inserts.load(Ordering::SeqCst), 0, "nothing handed to the engine");
    assert_eq!(el.seen.new_payloads.load(Ordering::SeqCst), 0, "no engine pass");
    assert!(el.registry.is_empty(), "nothing registered");

    // A block another key's import checked: vouched for from the registry.
    let data = payload(&header(613, 0xB9));
    let heard = keys_send_payload(&el, &data, 1).await;
    assert_eq!(heard, vec![valid(true)]);
    let checked = header(613, 0xB9);
    send(&mut client, request::CHECK_ONLY, &alloy_rlp::encode(&checked)).await;
    let (kind, buf) = hear_one(&mut client).await;
    assert_eq!(kind, raw_engine::reply::CHECKED);
    assert!(n42_h2_execution::vouches_for(checked.hash_slow(), &raw_engine::decode_payload_status(&buf).expect("status")));
    let (vouched, declined) = crate::import_once::check_only_counts();
    assert!(vouched - vouched_before >= 2 && declined - declined_before >= 3);
}

/// The scripted engine of [`own_block_answered_at_insert`]: every
/// `newPayload` is parked until the test answers it.
fn parked_engine() -> (ConsensusEngineHandle<N42EngineTypes>, mpsc::UnboundedReceiver<BeaconEngineMessage<N42EngineTypes>>) {
    let (engine_tx, engine_rx) = mpsc::unbounded_channel::<BeaconEngineMessage<N42EngineTypes>>();
    (ConsensusEngineHandle::new(engine_tx), engine_rx)
}

/// A reuse whose executed inserts are taken at once.
fn instant_reuse() -> OwnBlockReuse {
    let (inserts_tx, mut inserts_rx) = mpsc::unbounded_channel::<reth_node_builder::executed_inserts::ExecutedInsert>();
    tokio::spawn(async move {
        while let Some(insert) = inserts_rx.recv().await {
            let _ = insert.done.send(true);
        }
    });
    let chain_spec = std::sync::Arc::new(n42_header::N42ChainSpec::from(reth_chainspec::MAINNET.clone()));
    let profile = n42_engine_types::engine_validator::header_profile_for(&chain_spec);
    OwnBlockReuse {
        validator: Arc::new(n42_engine_types::engine_validator::N42EngineValidator::new(chain_spec, profile)),
        qmdb: None,
        inserts: inserts_tx,
        prune_pool: None,
        exec_probe: None,
        import_foreign: None,
        canonical_head: None,
    }
}

/// `N42_ANSWER_AT_INSERT`: an own block is answered VALID while its header
/// `newPayload` is still parked in the engine (but already on its channel),
/// and a pass that comes back INVALID makes the next own block's answer fail.
/// Without the switch the same call waits for the engine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_block_answered_at_insert() {
    let _builds = BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let reuse = instant_reuse();
    let (engine, mut engine_rx) = parked_engine();
    let deferred = Arc::new(crate::answer_at_insert::Deferred::default());

    let first = header(520, 0x52);
    file_build(&first);
    let (status, number, _, _) =
        own_block_by_header_with(Some(&reuse), &engine, &alloy_rlp::encode(&first), None, Some(&deferred))
            .await
            .expect("answered at insert");
    assert_eq!((status.status, number), (PayloadStatusEnum::Valid, 520));
    assert_eq!(status.latest_valid_hash, Some(first.hash_slow()));
    // The pass is on the engine's channel, unanswered.
    let Ok(BeaconEngineMessage::NewPayload { tx: first_pass, .. }) = engine_rx.try_recv() else {
        panic!("the header newPayload was not dispatched before the answer");
    };
    let _ = first_pass.send(Ok(PayloadStatus::from_status(PayloadStatusEnum::Invalid { validation_error: "bad".to_owned() })));

    let second = header(521, 0x53);
    file_build(&second);
    let err = own_block_by_header_with(Some(&reuse), &engine, &alloy_rlp::encode(&second), None, Some(&deferred))
        .await
        .expect_err("the next answer fails after an INVALID pass");
    assert!(err.contains("own block 520"), "{err}");

    // Switch off: the answer is the engine's.
    let third = header(522, 0x54);
    file_build(&third);
    let call = tokio::spawn({
        let reuse = reuse.clone();
        let engine = engine.clone();
        let frame = alloy_rlp::encode(&third);
        async move { own_block_by_header_with(Some(&reuse), &engine, &frame, None, None).await }
    });
    loop {
        match engine_rx.recv().await.expect("message") {
            BeaconEngineMessage::NewPayload { payload, tx, .. } if payload.payload.block_number() == 522 => {
                assert!(!call.is_finished(), "answered before the engine without the switch");
                let _ = tx.send(Ok(PayloadStatus::from_status(PayloadStatusEnum::Valid)));
                break;
            }
            // The second block's pass, still parked.
            _ => {}
        }
    }
    let (status, _, _, _) = call.await.expect("task").expect("answered");
    assert_eq!(status.status, PayloadStatusEnum::Valid);
}

/// Depth 2: a header names its grandparent by the sealed hash. The own-block
/// hand-off files the result under that hash itself, so the head's result
/// does not hang on the sealed-to-built alias, of which only 16 are kept:
/// builds that nothing commits push that one out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_own_heads_result_outlives_its_alias() {
    use n42_engine_types::executed_fields::{built_of, get, note_built, remember, ExecutedFields};
    let _builds = BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let reuse = instant_reuse();
    let (engine, _engine_rx) = parked_engine();
    let deferred = Arc::new(crate::answer_at_insert::Deferred::default());

    let head = header(530, 0x5a);
    let sealed = head.hash_slow();
    // The builder's hash is another one than the sealed one.
    let built = file_build_under(&head, B256::repeat_byte(0x5b));
    let fields = ExecutedFields {
        state_root: B256::repeat_byte(0x5c),
        receipts_root: B256::repeat_byte(0x5d),
        logs_bloom: Default::default(),
        gas_used: 21_000,
        requests_hash: B256::ZERO,
    };
    remember(built, fields);
    note_built(sealed, built);
    let (status, ..) = own_block_by_header_with(Some(&reuse), &engine, &alloy_rlp::encode(&head), None, Some(&deferred))
        .await
        .expect("handed off");
    assert_eq!(status.status, PayloadStatusEnum::Valid);

    // Seventeen own builds on own blocks, none of them committed.
    for i in 0..17u8 {
        note_built(B256::repeat_byte(0x60 + i), B256::repeat_byte(0x80 + i));
    }
    assert_eq!(built_of(&sealed), None, "the alias is gone");
    assert_eq!(get(&sealed), Some(fields), "the result is not");
}

/// What a [`recording_reuse`] was handed: per executed insert, the block's
/// hash and the execution's `gas_used` (the tests' marker for which build's
/// execution it carries).
type Inserted = Arc<Mutex<Vec<(B256, u64)>>>;

/// A reuse whose executed inserts are taken at once and recorded.
fn recording_reuse() -> (OwnBlockReuse, Inserted) {
    let inserted: Inserted = Arc::default();
    let (inserts_tx, mut inserts_rx) = mpsc::unbounded_channel::<reth_node_builder::executed_inserts::ExecutedInsert>();
    {
        let inserted = Arc::clone(&inserted);
        tokio::spawn(async move {
            while let Some(insert) = inserts_rx.recv().await {
                if let Some(executed) =
                    insert.block.downcast_ref::<reth_payload_primitives::BuiltPayloadExecutedBlock<n42_tx_types::N42Primitives>>()
                {
                    inserted
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push((executed.recovered_block.hash(), executed.execution_output.result.gas_used));
                }
                let _ = insert.done.send(true);
            }
        });
    }
    let reuse = OwnBlockReuse { inserts: inserts_tx, ..instant_reuse() };
    (reuse, inserted)
}

/// An engine that answers every `newPayload` VALID and counts them.
fn valid_engine() -> (ConsensusEngineHandle<N42EngineTypes>, Arc<AtomicUsize>) {
    let (engine, mut engine_rx) = parked_engine();
    let new_payloads = Arc::new(AtomicUsize::new(0));
    {
        let new_payloads = Arc::clone(&new_payloads);
        tokio::spawn(async move {
            while let Some(message) = engine_rx.recv().await {
                if let BeaconEngineMessage::NewPayload { tx, .. } = message {
                    new_payloads.fetch_add(1, Ordering::SeqCst);
                    let _ = tx.send(Ok(PayloadStatus::from_status(PayloadStatusEnum::Valid)));
                }
            }
        });
    }
    (engine, new_payloads)
}

/// A build of `header` whose execution carries `marker` as its `gas_used`.
fn marked_build(header: &Header, marker: u64) -> n42_engine_types::built_executions::BuiltExecution {
    let execution = executed(header);
    let mut output = (*execution.execution_output).clone();
    output.result.gas_used = marker;
    n42_engine_types::built_executions::BuiltExecution {
        block: Arc::clone(&execution.recovered_block),
        execution_output: Arc::new(output),
        hashed_state: Arc::clone(&execution.hashed_state),
        trie_updates: Arc::clone(&execution.trie_updates),
    }
}

/// `N42_STATE_READY_WITHOUT_MERGE`: the own block is answered on its build's
/// published fields, and a sibling -- same parent, number, roots, gas and
/// transactions root, another beneficiary (another key's build on a shared
/// layer, holding the transactions the queue gave back) -- is filed after
/// the answer and never finishes. The deferred insert still hands the
/// engine the answered build, as soon as it completes. Before the fix it
/// searched by the fields, found the newer sibling, waited for it until the
/// store's deadline and dropped the insert (loop351 FVAa: block 1023, the
/// deferred newPayload then failed and latched the stall).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_block_before_merge_inserts_the_answered_build_not_its_sibling() {
    use n42_engine_types::built_executions as builds;
    let _builds = BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let (reuse, inserted) = recording_reuse();
    let (engine, new_payloads) = valid_engine();
    let deferred = Arc::new(crate::answer_at_insert::Deferred::default());

    let answered = header(530, 0x5A);
    let sibling = n42_header::N42Header::from(alloy_consensus::Header {
        beneficiary: Address::repeat_byte(5),
        ..answered.inner.clone()
    });
    let answered_build = marked_build(&answered, 1);
    let sibling_build = marked_build(&sibling, 2);
    let (answered_hash, sibling_hash) = (answered_build.block.hash(), sibling_build.block.hash());
    assert_ne!(answered_hash, sibling_hash);

    builds::remember_pending(answered_hash, Arc::clone(&answered_build.block));
    builds::answerable(answered_hash);
    let (status, number, _, _) = own_block_before_merge::<N42EngineTypes>(
        &reuse,
        &engine,
        answered.clone(),
        &deferred,
        crate::follower_import::HandoffStage(530),
    )
    .await
    .expect("answered on the published fields");
    assert_eq!((status.status, number), (PayloadStatusEnum::Valid, 530));

    // The sibling is filed behind the answer, then the answered build lands.
    builds::remember_pending(sibling_hash, Arc::clone(&sibling_build.block));
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    builds::complete(answered_hash, answered_build);

    let started = std::time::Instant::now();
    while inserted.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty()
        && started.elapsed() < std::time::Duration::from_secs(2)
    {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let got = inserted.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    builds::fail(sibling_hash);
    assert_eq!(got, vec![(answered.hash_slow(), 1)], "the answered build's execution, under the sealed header, at once");
    assert!(deferred.failure().is_none());
    let _ = new_payloads;
}

/// The ordinary own-block road (merge first): a sibling of the sealed build
/// with the same fields (another beneficiary, the queue's give-back of the
/// same transactions), filed and finished after it, is not what is handed
/// to the engine under the sealed header. Before the fix the field search
/// returned the newer sibling and its execution was inserted as the sealed
/// block's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_block_hands_off_the_sealed_build_not_its_sibling() {
    use n42_engine_types::built_executions as builds;
    let _builds = BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let (reuse, inserted) = recording_reuse();
    let (engine, _new_payloads) = valid_engine();

    let sealed = header(540, 0x5C);
    let sibling = n42_header::N42Header::from(alloy_consensus::Header {
        beneficiary: Address::repeat_byte(5),
        ..sealed.inner.clone()
    });
    let sealed_build = marked_build(&sealed, 1);
    let sibling_build = marked_build(&sibling, 2);
    builds::remember(sealed_build.block.hash(), sealed_build);
    builds::remember(sibling_build.block.hash(), sibling_build);

    let (status, number, _, _) = own_block_by_header_with(Some(&reuse), &engine, &alloy_rlp::encode(&sealed), None, None)
        .await
        .expect("imported by header");
    assert_eq!((status.status, number), (PayloadStatusEnum::Valid, 540));
    let got = inserted.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    assert_eq!(got, vec![(sealed.hash_slow(), 1)], "the sealed build's execution, not its sibling's");
}

/// The own-block roads file the block's transactions root under its sealed
/// hash from the layout the seal filed, so the engine's conversion of the
/// block's payload -- the fallback when the executed insert does not land
/// -- roots the body by that layout rather than the queue's frame index
/// (loop351 FVAa: the index had let go of block 1023's frames, the MPT root
/// came out, "no gov5 header variant hashes to the payload's block hash").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_block_files_its_root_for_the_fallback_conversion() {
    let _builds = BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let (reuse, _inserted) = recording_reuse();
    let (engine, _new_payloads) = valid_engine();
    let root = B256::repeat_byte(0x9C);
    let sealed = n42_header::N42Header::from(alloy_consensus::Header { transactions_root: root, ..header(550, 0x5E).inner });
    // The seal's layout for the root, as `frame_blocks` files it.
    n42_engine_types::frame_blocks::remember_verified(B256::repeat_byte(0x9D), root, &[(B256::repeat_byte(0x9E), 1)]);
    file_build(&sealed);
    assert_eq!(n42_engine_types::frame_blocks::root_of_block(&sealed.hash_slow()), None);
    own_block_by_header_with(Some(&reuse), &engine, &alloy_rlp::encode(&sealed), None, None).await.expect("imported by header");
    assert_eq!(n42_engine_types::frame_blocks::root_of_block(&sealed.hash_slow()), Some(root));
}

/// A builder that records which parent build it was asked to build on.
struct RecordingBuilder(Mutex<Vec<B256>>);

impl n42_engine_types::direct_build::DirectBuilder for RecordingBuilder {
    fn build_on_own(&self, request: n42_engine_types::direct_build::BuildOnOwnRequest) -> Result<N42BuiltPayload, String> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(request.parent_execution.built_hash());
        Err("recorded".to_owned())
    }
}

/// `N42_BUILD_ON_OUTPUT`: the build on a sealed own block opens on the
/// sealed build's output, never a sibling's with the same fields (another
/// key's build, or this node's rebuild for another view). Before the fix the
/// field search named the newer sibling: the next block would have built on
/// its post-state and its tree been filed under the sealed hash.
async fn build_on_output_names(sibling_of: impl Fn(&Header) -> Header) {
    let _builds = BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let reuse = instant_reuse();
    let sealed = header(560, 0x5F);
    let sibling = sibling_of(&sealed);
    let sealed_hash = file_build(&sealed);
    let sibling_hash = file_build(&sibling);
    assert_ne!(sealed_hash, sibling_hash);
    let builder = Arc::new(RecordingBuilder(Mutex::new(Vec::new())));
    let result = build_on_sealed_output(
        &reuse,
        builder.clone(),
        sealed.clone(),
        alloy_rpc_types_engine::PayloadAttributes {
            timestamp: sealed.timestamp + 1,
            suggested_fee_recipient: sealed.beneficiary,
            ..Default::default()
        },
        None,
        false,
        BuildOnOwnTimes::default(),
    )
    .await;
    assert!(result.is_err(), "the recording builder builds nothing");
    let asked = builder.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    assert_eq!(asked, vec![sealed_hash], "built on the sealed build, not its sibling");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn build_on_output_opens_the_sealed_build_not_another_keys_sibling() {
    build_on_output_names(|sealed| {
        n42_header::N42Header::from(alloy_consensus::Header { beneficiary: Address::repeat_byte(5), ..sealed.inner.clone() })
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn build_on_output_opens_the_sealed_build_not_a_rebuild_for_another_view() {
    build_on_output_names(|sealed| {
        n42_header::N42Header::from(alloy_consensus::Header { timestamp: sealed.timestamp + 2, ..sealed.inner.clone() })
    })
    .await;
}

/// A kept build that matches the sealed header's key but not the rest of
/// what the block executes with (here the gas limit) is not handed off on
/// either own-block road: the import is refused, so the block is imported
/// the ordinary way, and the before-merge road never answers it VALID.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_block_refuses_a_build_that_does_not_execute_as_sealed() {
    let _builds = BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let (reuse, inserted) = recording_reuse();
    let (engine, new_payloads) = valid_engine();
    let deferred = Arc::new(crate::answer_at_insert::Deferred::default());

    for (number, before_merge) in [(570u64, false), (571, true)] {
        let sealed = header(number, 0x60 + number as u8);
        let kept = n42_header::N42Header::from(alloy_consensus::Header { gas_limit: sealed.gas_limit - 1, ..sealed.inner.clone() });
        file_build(&kept);
        let result = if before_merge {
            own_block_before_merge::<N42EngineTypes>(&reuse, &engine, sealed.clone(), &deferred, crate::follower_import::HandoffStage(number))
                .await
        } else {
            own_block_by_header_with(Some(&reuse), &engine, &alloy_rlp::encode(&sealed), None, None).await
        };
        let err = result.expect_err("a build that does not execute as sealed is refused");
        assert!(err.contains("does not execute as the sealed header"), "{err}");
    }
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(inserted.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty(), "nothing handed off");
    assert_eq!(new_payloads.load(Ordering::SeqCst), 0, "no newPayload for a refused block");
    assert!(deferred.failure().is_none());
}

/// A rebuild of the sealed block for another view: same parent, number,
/// roots, gas, transactions and beneficiary, another timestamp -- what a
/// single node with its own execution layer files when it builds again on
/// the same parent after a view change (the queue gives the first build's
/// take to the second).
fn rebuild_for_another_view(sealed: &Header) -> Header {
    n42_header::N42Header::from(alloy_consensus::Header { timestamp: sealed.timestamp + 2, ..sealed.inner.clone() })
}

/// The ordinary road with a timestamp-only sibling filed after the build.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_block_hands_off_the_sealed_build_not_a_rebuild_for_another_view() {
    use n42_engine_types::built_executions as builds;
    let _builds = BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let (reuse, inserted) = recording_reuse();
    let (engine, _new_payloads) = valid_engine();
    let sealed = header(580, 0x6A);
    let sealed_build = marked_build(&sealed, 1);
    let rebuild = marked_build(&rebuild_for_another_view(&sealed), 2);
    builds::remember(sealed_build.block.hash(), sealed_build);
    builds::remember(rebuild.block.hash(), rebuild);
    own_block_by_header_with(Some(&reuse), &engine, &alloy_rlp::encode(&sealed), None, None).await.expect("imported by header");
    let got = inserted.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    assert_eq!(got, vec![(sealed.hash_slow(), 1)]);
}

/// The before-merge road: answered on the sealed build, a timestamp-only
/// rebuild filed after it and never finishing; the deferred insert is the
/// answered build's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_block_before_merge_answers_and_inserts_the_sealed_build_not_a_rebuild() {
    use n42_engine_types::built_executions as builds;
    let _builds = BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let (reuse, inserted) = recording_reuse();
    let (engine, _new_payloads) = valid_engine();
    let deferred = Arc::new(crate::answer_at_insert::Deferred::default());
    let sealed = header(581, 0x6B);
    let sealed_build = marked_build(&sealed, 1);
    let rebuild = marked_build(&rebuild_for_another_view(&sealed), 2);
    let (sealed_hash, rebuild_hash) = (sealed_build.block.hash(), rebuild.block.hash());
    // The rebuild is filed after the sealed build and published too: a
    // field search answers the newer one.
    builds::remember_pending(sealed_hash, Arc::clone(&sealed_build.block));
    builds::answerable(sealed_hash);
    builds::remember_pending(rebuild_hash, Arc::clone(&rebuild.block));
    builds::answerable(rebuild_hash);
    let call = own_block_before_merge::<N42EngineTypes>(&reuse, &engine, sealed.clone(), &deferred, crate::follower_import::HandoffStage(581));
    let (status, _, _, _) = call.await.expect("answered");
    assert_eq!(status.status, PayloadStatusEnum::Valid);
    builds::complete(sealed_hash, sealed_build);
    let started = std::time::Instant::now();
    while inserted.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty()
        && started.elapsed() < std::time::Duration::from_secs(2)
    {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let got = inserted.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    builds::fail(rebuild_hash);
    assert_eq!(got, vec![(sealed.hash_slow(), 1)]);
}

/// The payload road (`reuse_own_build`): keyed by the payload's own fee
/// recipient, timestamp, prevRandao and beacon root, it takes the sealed
/// build, not a timestamp-only rebuild filed after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reuse_own_build_takes_the_sealed_build_not_a_rebuild_for_another_view() {
    use n42_engine_types::built_executions as builds;
    let _builds = BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let (reuse, inserted) = recording_reuse();
    let sealed = header(582, 0x6C);
    let sealed_build = marked_build(&sealed, 1);
    let sealed_hash = sealed_build.block.hash();
    let rebuild = marked_build(&rebuild_for_another_view(&sealed), 2);
    builds::remember(sealed_hash, sealed_build);
    builds::remember(rebuild.block.hash(), rebuild);
    let reused = reuse_own_build::<N42EngineTypes>(&reuse, &payload(&sealed), false).await;
    assert_eq!(reused, Some(sealed_hash), "the sealed build went in");
    let got = inserted.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    assert_eq!(got, vec![(sealed.hash_slow(), 1)]);
}
