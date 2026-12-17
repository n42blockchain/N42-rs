// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A loopback TCP channel that hands a built block to the validator as bytes.
//!
//! `n42Engine_getPayloadRaw` took the transactions out of the JSON but left
//! the block in it: a 12 MB RLP became a 24 MB hex string, serialised on this
//! side, parsed and decoded on the other. Measured at the 163,000-transaction
//! tier the validator saw a build take about 150 ms longer than the builder
//! spent on it, and this hop is most of that.
//!
//! This is the same block over a socket, length-prefixed, nothing encoded
//! twice. The RLP is produced with the transactions encoded in parallel, which
//! `alloy_rlp::encode` on a block does not do. The validator learns the address
//! from `n42Engine_payloadEndpoint` on the auth transport, so the channel needs
//! no flag on its side; on this side it is `N42_PAYLOAD_SERVE=<addr>`, loopback
//! only, because it is unauthenticated and answers with whatever this node has
//! built.
//!
//! # Wire
//!
//! ```text
//! request  := u8 kind (n42_h2_execution::raw_engine::request), then:
//!   GET_PAYLOAD: u64 payload id (the Engine API's 8 bytes, little-endian)
//!   reply    := u8 status            0 = unknown build, 1 = block follows, 2 = error (u32 len + message)
//!               u32 len, block RLP   [header, transactions, ommers, withdrawals]
//!               u8 has_requests, [u32 n, n x (u32 len, bytes)]
//!               u8 has_bal, [u32 len, bytes]
//!   NEW_PAYLOAD: u32 len, encoded ExecutionData (raw_engine::encode_execution_data)
//!   reply    := u8 status            1 = payload status follows, 2 = error (u32 len + message)
//!               u32 len, encoded PayloadStatus
//!   HOLD_EXECUTION: nothing; prefixes a FOREIGN_BODY / COMPACT_BODY request,
//!               whose CHECKED frame the caller answers with one byte
//!               (raw_engine::release: 1 = execute, 0 = drop) before its
//!               execution starts
//!   CHECK_ONLY: u32 len, a sealed header's RLP (N42_CHECK_BEFORE_SLOT)
//!   reply    := one frame: CHECKED (u32 len, VALID status naming the
//!               header's hash) when the block is a kept build of this
//!               layer or its check is in the import-once registry, else
//!               ERROR (u32 len + message); nothing is imported
//! ```
//!
//! `NEW_PAYLOAD` is the follower's half: the same `engine_newPayload`, handed
//! to the engine as the [`ExecutionData`] it wants without 39 MB of hex on the
//! way. Measured before it existed: ~285 ms between a body arriving at the
//! validator and its vote that the execution layer's own import (637 ms) did
//! not account for.

use std::net::SocketAddr;

use alloy_consensus::BlockHeader as _;
use alloy_primitives::B256;
use alloy_eips::Encodable2718;
use n42_h2_execution::raw_engine::{self, request};
use reth_engine_primitives::ConsensusEngineHandle;
use n42_engine_types::N42BuiltPayload;
use reth_primitives_traits::transaction::TxHashRef as _;
use reth_payload_builder::PayloadBuilderHandle;
use reth_payload_primitives::{BuiltPayload, PayloadKind, PayloadTypes};
use reth_primitives_traits::{BlockBody as _, SealedBlock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use n42_engine_types::engine_validator::CompactBodyError;
use tracing::{debug, info, warn};

/// A length-prefixed field's length as written on the channel: refused as a
/// protocol error past [`raw_engine::MAX_FRAME`], which the validator would
/// refuse on read and drop the connection for, or past `u32`.
fn frame_len(len: usize) -> std::io::Result<[u8; 4]> {
    if len > raw_engine::MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("a frame of {len} bytes exceeds the channel's {} byte limit", raw_engine::MAX_FRAME),
        ));
    }
    u32::try_from(len).map(u32::to_le_bytes).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("a frame of {len} bytes does not fit a u32 length"))
    })
}

/// A count of `item`-byte entries as written on the channel: refused past
/// what [`raw_engine::MAX_FRAME`] holds of them, the validator's read limit.
fn frame_count(count: usize, item: usize) -> std::io::Result<[u8; 4]> {
    if count > raw_engine::MAX_FRAME / item.max(1) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{count} entries of {item} bytes exceed the channel's {} byte limit", raw_engine::MAX_FRAME),
        ));
    }
    frame_len(count)
}

/// The largest header-sized request (a header, a build request).
const MAX_SMALL_FRAME: usize = 1 << 20;

/// How long the rest of a request may take to arrive once its kind byte has.
/// The wait for the kind byte itself is not bounded: these connections are
/// long-lived and idle between blocks. A frame is ~25 MB at the bench tier
/// over loopback, far inside this.
const FRAME_BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// `read`, a read of a request's body, under [`FRAME_BODY_TIMEOUT`].
async fn within_frame_deadline<R>(read: impl std::future::Future<Output = std::io::Result<R>>) -> std::io::Result<R> {
    within_deadline(FRAME_BODY_TIMEOUT, read).await
}

/// `read` under `deadline`: `TimedOut` when it has not finished by then.
async fn within_deadline<R>(
    deadline: std::time::Duration,
    read: impl std::future::Future<Output = std::io::Result<R>>,
) -> std::io::Result<R> {
    match tokio::time::timeout(deadline, read).await {
        Ok(read) => read,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("a request's body did not arrive within {deadline:?} of its kind byte"),
        )),
    }
}

/// Connections the channel serves at once; the accept loop waits for a free
/// slot beyond it. A validator opens a handful per key.
const MAX_CONNECTIONS: usize = 64;

/// The pause after a failed `accept()` (EMFILE and the like fail at once).
const ACCEPT_RETRY: std::time::Duration = std::time::Duration::from_millis(50);

/// The block's RLP, `[header, transactions, ommers, withdrawals]`, with the
/// transactions encoded on the worker pool.
///
/// Byte-identical to `alloy_rlp::encode(block)`: a typed transaction is an
/// RLP string wrapping its EIP-2718 bytes, a legacy one is its own RLP list.
pub fn encode_block_parallel<B>(block: &SealedBlock<B>) -> Vec<u8>
where
    B: reth_primitives_traits::Block,
    B::Body: reth_primitives_traits::BlockBody<Transaction: Encodable2718 + Sync>,
{
    encode_block_parallel_keeping_transactions(block).0
}

/// [`encode_block_parallel`], handing back the EIP-2718 encoding of each
/// transaction as well -- the bytes it makes on the way to the block's RLP and
/// used to drop. A payload lists transactions in exactly that form, so the
/// leader's own block is served from these instead of encoding its 163,000
/// transactions a second time a few milliseconds later (`request::OWN_BLOCK`).
pub fn encode_block_parallel_keeping_transactions<B>(block: &SealedBlock<B>) -> (Vec<u8>, Vec<alloy_primitives::Bytes>)
where
    B: reth_primitives_traits::Block,
    B::Body: reth_primitives_traits::BlockBody<Transaction: Encodable2718 + Sync>,
{
    use rayon::prelude::*;
    let header = alloy_rlp::encode(block.header());
    let (transactions, listed): (Vec<Vec<u8>>, Vec<alloy_primitives::Bytes>) = block
        .body()
        .transactions()
        .par_iter()
        .map(|tx| {
            let inner = tx.encoded_2718();
            let listed = alloy_primitives::Bytes::from(inner.clone());
            let encoded = if tx.type_flag().is_some() {
                let mut out = Vec::with_capacity(inner.len() + 4);
                alloy_rlp::Header { list: false, payload_length: inner.len() }.encode(&mut out);
                out.extend_from_slice(&inner);
                out
            } else {
                inner
            };
            (encoded, listed)
        })
        .unzip();
    let transactions_len: usize = transactions.iter().map(Vec::len).sum();
    let transactions_header = alloy_rlp::Header { list: true, payload_length: transactions_len };
    let ommers: &[u8] = &[0xc0];
    let withdrawals = block.body().withdrawals().map(alloy_rlp::encode);
    let payload_length = header.len()
        + transactions_header.length_with_payload()
        + ommers.len()
        + withdrawals.as_ref().map_or(0, Vec::len);
    let mut out = Vec::with_capacity(payload_length + 8);
    alloy_rlp::Header { list: true, payload_length }.encode(&mut out);
    out.extend_from_slice(&header);
    transactions_header.encode(&mut out);
    for tx in &transactions {
        out.extend_from_slice(tx);
    }
    out.extend_from_slice(ommers);
    if let Some(withdrawals) = withdrawals {
        out.extend_from_slice(&withdrawals);
    }
    (out, listed)
}

/// Serves built blocks and imports on `addr` until the process ends.
/// What importing our own sealed block without re-executing it needs: the
/// validator that turns a payload into the sealed block, the QMDB state the
/// builder filed the block's root in (under the builder's hash), and the way
/// into the engine loop. See `n42_engine_types::built_executions`.
#[derive(Clone)]
pub struct OwnBlockReuse {
    /// Converts a payload into the sealed block, exactly as the engine would.
    pub validator: std::sync::Arc<n42_engine_types::engine_validator::N42EngineValidator<n42_header::N42ChainSpec>>,
    /// The QMDB state, on a chain that declares one.
    pub qmdb: Option<n42_qmdb_reth::QmdbNodeState>,
    /// Into the engine loop.
    pub inserts: tokio::sync::mpsc::UnboundedSender<reth_node_builder::executed_inserts::ExecutedInsert>,
    /// Takes the block's transactions out of the pool the moment the block is
    /// in the tree, so the next build does not select them again. Opt-in.
    ///
    /// The pool learns of a canonical block through its maintenance task,
    /// asynchronously, and at 163,000 transactions a block that lags behind
    /// a leader that builds every view: a tenure leader's builder was
    /// measured pulling 327,000 transactions a build of which 163,000 were
    /// the previous block's, paying the pool iteration twice and an account
    /// read per stale transaction. Pruning here made `stale` zero and the
    /// round slower: reth removes transactions one at a time under the
    /// pool's write lock, 260-293 ms for a block's worth, and that is the
    /// same cost the maintenance pays later -- so on the import path it is
    /// on the critical path instead of beside it. The pool's per-transaction
    /// removal is the wall, not when it happens.
    pub prune_pool: Option<std::sync::Arc<dyn Fn(Vec<alloy_primitives::B256>) + Send + Sync>>,
    /// `N42_FOLLOWER_EXEC_PROBE=1`: after the engine has imported a block of
    /// another node's, execute it once more with the plain block executor on
    /// the parent's state and log how long that takes -- the time an import
    /// without the engine's payload-processor plumbing would cost. An
    /// instrument: it adds its own time to the import, and a leg run with it
    /// is not a measurement of the chain. Returns (ms, gas used, receipts).
    #[allow(clippy::type_complexity)] // hot-path callback field; its type is kept inline
    pub exec_probe: Option<
        std::sync::Arc<
            dyn Fn(reth_primitives_traits::RecoveredBlock<n42_tx_types::Block>) -> Result<(u64, u64, usize), String>
                + Send
                + Sync,
        >,
    >,
    /// `N42_FOLLOWER_DIRECT_IMPORT=1`: another node's block is executed here
    /// with the plain block executor, checked against its header by the
    /// consensus rules and the QMDB root, and handed to the engine as
    /// executed -- the leader's own-block mechanism, for every block. The
    /// engine's `newPayload` still follows, finds the block in its tree and
    /// answers; it is the proof the insert landed and the fallback when it
    /// did not. Round 38 measured the plain executor at 121 ms a block
    /// against ~340 ms in the engine's payload-processor path.
    pub import_foreign: Option<std::sync::Arc<ForeignImport>>,
    /// The engine's canonical head, for the own block that forks from it.
    ///
    /// reth's tree drops an executed insert whose number is not above its
    /// canonical block number ("outdated block"): a sibling the leader
    /// re-proposes after a TC, at the height of the own block it already
    /// made canonical, was skipped, and the header-only `newPayload` that
    /// followed executed the sibling on the fork path -- on QMDB, against
    /// the wrong state (loop147-152: every header after it rejected). The
    /// head is moved to the sibling's parent first, so the insert extends it.
    /// The head's hash and number.
    #[allow(clippy::type_complexity)] // hot-path callback field; its type is kept inline
    pub canonical_head: Option<std::sync::Arc<dyn Fn() -> Option<(B256, u64)> + Send + Sync>>,
}

/// Executes and checks another node's block; see [`OwnBlockReuse::import_foreign`].
/// Returns the executed block for the engine and the phase timings in
/// milliseconds: header checks, senders, execution, post-execution checks,
/// state root, hashed state, then the senders served from the cache, the
/// parent-state lookup, the carry, the wait for the parent to be canonical in
/// the engine, the wait for the execution gate, and the wait for the parent's
/// own QMDB root.
/// The compact body road's block for the import: owned, or described with
/// its owned block made aside (`N42_FOLLOWER_COPY_ASIDE=1`), and what the
/// assembly cost.
struct RoadBlock {
    number: u64,
    txs: usize,
    block: crate::follower_import::ForeignBlock,
    payload: alloy_rpc_types_engine::ExecutionData,
    /// The queue's senders; `None` when the block carries them (aside).
    senders: Option<Vec<alloy_primitives::Address>>,
    assemble_us: u64,
    root_us: u64,
    miss_wait_us: u64,
    misses: usize,
    fill_us: u64,
    filled: usize,
    total_us: u64,
}

impl RoadBlock {
    fn assembled(assembled: n42_engine_types::engine_validator::AssembledBlock) -> Self {
        Self {
            number: assembled.block.number,
            txs: assembled.block.body().transactions.len(),
            block: crate::follower_import::ForeignBlock::Sealed(assembled.block),
            payload: assembled.payload,
            senders: Some(assembled.senders),
            assemble_us: assembled.assemble_us,
            root_us: assembled.root_us,
            miss_wait_us: assembled.miss_wait_us,
            misses: assembled.misses,
            fill_us: assembled.fill_us,
            filled: assembled.filled,
            total_us: assembled.total_us,
        }
    }
}

/// Callback that imports a block fetched from a peer and returns its executed block and the import result.
pub type ForeignImport = dyn Fn(
        crate::follower_import::ForeignBlock,
        // The senders, when the caller already has them: the compact body
        // road assembles the block out of this node's own queue, which holds
        // each transaction with the sender its ingest recovered.
        Option<Vec<alloy_primitives::Address>>,
        Option<tokio::sync::oneshot::Sender<()>>,
        crate::follower_import::VoteRoad,
    ) -> Result<
        (
            Box<reth_payload_primitives::BuiltPayloadExecutedBlock<n42_tx_types::N42Primitives>>,
            [u64; crate::follower_import::IMPORT_TIMES],
        ),
        String,
    > + Send
    + Sync;

impl std::fmt::Debug for OwnBlockReuse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnBlockReuse").field("qmdb", &self.qmdb.is_some()).finish_non_exhaustive()
    }
}

/// Imports a payload that is one of our own builds under consensus's seal by
/// handing the engine the build's execution, so `newPayload` for it finds
/// the block already in the tree.
///
/// Returns `Some(built hash)` when the block went in that way. `None` means
/// the payload is not a build this node kept, or the sealed header did not
/// hash to the payload's hash, or the engine refused it -- and the caller
/// imports it the ordinary way, so nothing here can make a block invalid,
/// only slow.
async fn reuse_own_build<T>(
    reuse: &OwnBlockReuse,
    data: &alloy_rpc_types_engine::ExecutionData,
    // Under `N42_IMPORT_ONCE` a follower key's request may be the one that
    // imports the leader's own block on a shared execution layer: then the
    // build is left in the registry exactly as the header-only import leaves
    // it when the validators build on seal, for the `BUILD_ON_OWN` racing it.
    shared: bool,
) -> Option<B256>
where
    T: PayloadTypes<ExecutionData = alloy_rpc_types_engine::ExecutionData> + 'static,
{
    
    let v1 = data.payload.as_v1();
    let (parent_hash, number, state_root, receipts_root, gas_used) =
        (v1.parent_hash, v1.block_number, v1.state_root, v1.receipts_root, v1.gas_used);
    let keep = shared && build_on_seal();
    // The payload carries no transactions root; the fields that tell a
    // sibling on the same parent apart it does carry.
    let key = n42_engine_types::built_executions::BuildKey::of_payload(
        parent_hash,
        number,
        state_root,
        receipts_root,
        gas_used,
        as_sealed_of_payload(data),
    );
    let lookup_at = std::time::Instant::now();
    // On a thread: a build sealed before its finish is waited for.
    let (built_hash, built) = tokio::task::spawn_blocking(move || {
        if keep {
            n42_engine_types::built_executions::find_key(key)
        } else {
            n42_engine_types::built_executions::take_key(key)
        }
    })
    .await
    .ok()??;
    let waits = AnswerWaits::after_take(built_hash, lookup_at);
    let started = std::time::Instant::now();
    let expected_hash = data.payload.block_hash();
    // The sealed header, first from the fields alone: the payload carries
    // everything the seal may have changed, the build carries everything it
    // cannot, and the hash says whether the pairing is right. That is a
    // few microseconds; the full conversion below decodes 163,000
    // transactions to reach the same header, 50-100 ms, and is kept for the
    // day a profile changes a field this does not expect.
    let sealed_header = match sealed_header_from_fields(data, built.block.header()) {
        Some(header) if header.hash() == expected_hash => header,
        _ => {
            let sealed = match <n42_engine_types::engine_validator::N42EngineValidator<n42_header::N42ChainSpec> as reth_engine_primitives::PayloadValidator<T>>::convert_payload_to_block(&reuse.validator, data.clone()) {
                Ok(sealed) => sealed,
                Err(err) => {
                    debug!(target: "n42.payload_serve", %err, "own build's payload did not convert; importing it the ordinary way");
                    return None;
                }
            };
            if sealed.hash() != expected_hash
                || sealed.header().transactions_root != built.block.header().transactions_root
                || sealed.body().transactions.len() != built.block.body().transactions.len()
            {
                return None;
            }
            sealed.split_sealed_header_body().0
        }
    };
    let converted = started.elapsed();
    if v1.transactions.len() != built.block.body().transactions.len() {
        return None;
    }
    let payload_withdrawals = data.payload.as_v2().map(|v2| v2.withdrawals.as_slice());
    if !build_executes_as_sealed(built.block.header(), built.block.body().withdrawals.as_ref().map(|w| w.as_slice()), &sealed_header, payload_withdrawals) {
        debug!(target: "n42.payload_serve", number, "a build on the same parent is not this block; importing it the ordinary way");
        return None;
    }
    hand_off_own_build::<T>(reuse, built_hash, built, sealed_header, converted, waits).await
}

/// Imports that found their block's own-block insert pending
/// (`N42_STATE_READY_WITHOUT_MERGE`) and waited for it, and how long, us;
/// reported and reset by the "own block inserted behind its answer" line.
static DIRECT_IMPORT_WAITED_INSERT_N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static DIRECT_IMPORT_WAITED_INSERT_US: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Waits (bounded by `executed_inserts::pending::WAIT`) for the executed
/// insert of `hash` when it was answered before its insert. `true` when it
/// waited and the insert is no longer pending: the engine then holds the
/// block, or the block's own deferred `newPayload` executes it.
async fn wait_for_own_insert(hash: B256) -> bool {
    use reth_node_builder::executed_inserts::pending;
    let Some(waited) = pending::wait_for_insert(hash).await else { return false };
    DIRECT_IMPORT_WAITED_INSERT_N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    DIRECT_IMPORT_WAITED_INSERT_US.fetch_add(waited.as_micros() as u64, std::sync::atomic::Ordering::Relaxed);
    !pending::is_pending(hash)
}

/// Who waited on the build's merged post-state map, us
/// (`docs/DELTA_LOG_DESIGN.md` stage 0): the answer path's lookup beyond the
/// moment the build's fields were published, and the executed insert's.
/// While the answer path carries the insert (every road but
/// `N42_STATE_READY_WITHOUT_MERGE`) the two are the same wait.
#[derive(Debug, Default, Clone, Copy)]
struct AnswerWaits {
    answer_wait_merge_us: u64,
    insert_wait_merge_us: u64,
}

impl AnswerWaits {
    /// The lookup started at `lookup_at` has just returned the build
    /// `built_hash` at `Complete`: the part of its wait after the fields were
    /// published was the merge (0 when the fields' time is unknown).
    fn after_take(built_hash: B256, lookup_at: std::time::Instant) -> Self {
        let us = merge_wait_us(built_hash, lookup_at);
        Self { answer_wait_merge_us: us, insert_wait_merge_us: us }
    }
}

/// How long a wait that started at `since` and ends now outlasted the
/// publication of `built_hash`'s fields, us; 0 when they were not recorded.
fn merge_wait_us(built_hash: B256, since: std::time::Instant) -> u64 {
    n42_engine_types::built_executions::answerable_at(built_hash).map_or(0, |at| {
        std::time::Instant::now().saturating_duration_since(at.max(since)).as_micros() as u64
    })
}

/// The transactions of the last blocks this node served, in the form a payload
/// lists them, kept from the encoding the service already did for the block's
/// RLP. Two entries: the own-block import follows its `getPayload` by a few
/// milliseconds, and a build ahead may put one more block in between.
static LISTED_TRANSACTIONS: std::sync::Mutex<Vec<(alloy_primitives::B256, std::sync::Arc<Vec<alloy_primitives::Bytes>>)>> =
    std::sync::Mutex::new(Vec::new());

/// Keeps `listed` for `block`, dropping all but the last two.
fn remember_listed(block: alloy_primitives::B256, listed: Vec<alloy_primitives::Bytes>) {
    let mut kept = LISTED_TRANSACTIONS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    kept.retain(|(held, _)| *held != block);
    kept.push((block, std::sync::Arc::new(listed)));
    if kept.len() > 2 {
        kept.remove(0);
    }
}

/// What [`remember_listed`] kept for `block`, if it is still held.
fn listed_for(block: alloy_primitives::B256) -> Option<std::sync::Arc<Vec<alloy_primitives::Bytes>>> {
    let kept = LISTED_TRANSACTIONS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    kept.iter().find(|(held, _)| *held == block).map(|(_, listed)| std::sync::Arc::clone(listed))
}

/// A block's transactions in their EIP-2718 encoding, as a payload lists them,
/// encoded on the worker pool.
fn encoded_transactions(block: &reth_primitives_traits::RecoveredBlock<n42_tx_types::Block>) -> Vec<alloy_primitives::Bytes> {
    use rayon::prelude::*;
    block
        .body()
        .transactions
        .par_iter()
        .map(|tx| alloy_primitives::Bytes::from(alloy_eips::eip2718::Encodable2718::encoded_2718(tx)))
        .collect()
}

/// Whether a build this node kept executes as the sealed block does. The
/// build is found by its parent, number and -- under deferred execution --
/// the parent's result, all of which a sibling on the same parent shares,
/// and the sealed header takes the payload's beneficiary, timestamp, randao,
/// gas limit and base fee; so two blocks of equal transactions (two empty
/// ones, typically after a view change) matched, and the build's execution
/// was filed under the other block's hash (loop157 W: node4 filed its own
/// empty block 183's state root under node2's, and refused block 184). The
/// seal changes none of these fields -- only the view in the extra data --
/// so a block of ours always passes, and a block whose fields differ from the
/// build's is never executed as the build.
fn build_executes_as_sealed(
    built: &n42_header::N42Header,
    built_withdrawals: Option<&[alloy_eips::eip4895::Withdrawal]>,
    sealed: &n42_header::N42Header,
    payload_withdrawals: Option<&[alloy_eips::eip4895::Withdrawal]>,
) -> bool {
    built.beneficiary == sealed.beneficiary
        && built.timestamp == sealed.timestamp
        && built.mix_hash == sealed.mix_hash
        && built.gas_limit == sealed.gas_limit
        && built.base_fee_per_gas == sealed.base_fee_per_gas
        && built.parent_beacon_block_root == sealed.parent_beacon_block_root
        && built.excess_blob_gas == sealed.excess_blob_gas
        && built.blob_gas_used == sealed.blob_gas_used
        && built.transactions_root == sealed.transactions_root
        && built_withdrawals.unwrap_or_default() == payload_withdrawals.unwrap_or_default()
}

/// When the `request::OWN_BLOCK` path moves the engine's head to the own
/// block's parent before the executed insert (`N42_HANDOFF_HEAD_MOVE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandoffHeadMove {
    /// Whenever the head is not the parent (the default, today's behaviour).
    NotParent,
    /// Only when the head's number is at or above the block's
    /// (`N42_HANDOFF_HEAD_MOVE=number`).
    Number,
}

/// Parses `N42_HANDOFF_HEAD_MOVE`: `number` selects [`HandoffHeadMove::Number`];
/// anything else (or nothing) keeps the default.
fn handoff_head_move_from(raw: Option<&str>) -> HandoffHeadMove {
    match raw {
        Some("number") => HandoffHeadMove::Number,
        _ => HandoffHeadMove::NotParent,
    }
}

/// `N42_HANDOFF_HEAD_MOVE`, read once.
///
/// The head move exists for one case: reth's tree drops an executed insert
/// whose number is at or below its canonical block number as outdated
/// (engine/tree `InsertExecutedBlock`: `number <= canonical_block_number`),
/// which is a sibling re-proposed after a TC at the height of an own block
/// already canonical (see [`OwnBlockReuse::canonical_head`]). A head that is
/// an ancestor of the parent (below the block's number) does not drop the
/// insert: the tree files it (only a known hash is skipped besides), and the
/// header-only `newPayload` that follows finds the hash in the tree and is
/// answered `AlreadySeen(Valid)` before any execution, its conversion served
/// from the remembered sealed block (`built_executions::find_sealed`). At E=1
/// under depth 2 the head is n-1..n-4 at hand-off time, so the default moves
/// it on most blocks (loop351: `moved_ms` 13-71, `Syncing` -- a no-op of
/// 6 ms -- on 57%). Under `number` the head is moved only when its number is
/// at or above the block's. The switch must stay off if a head below the
/// block can be on a fork that does not contain the parent and the chain
/// relies on the engine reorging before the insert: the later FCU to the
/// block then walks back through the tree (`on_new_head`), and a parent that
/// is not in the tree yet is the `Sidechain block not found in TreeState`
/// WARN and a `Syncing` answer until the parent lands -- the same answer the
/// default's head move gets today when the parent is not in the tree.
fn handoff_head_move() -> HandoffHeadMove {
    static MODE: std::sync::OnceLock<HandoffHeadMove> = std::sync::OnceLock::new();
    *MODE.get_or_init(|| handoff_head_move_from(std::env::var("N42_HANDOFF_HEAD_MOVE").ok().as_deref()))
}

/// Whether the engine's head (`head`, at `head_number`) has to be moved to
/// the own block's parent before the executed insert of block `number`.
fn head_move_needed(mode: HandoffHeadMove, head: B256, head_number: u64, parent: B256, number: u64) -> bool {
    if head == parent {
        return false;
    }
    match mode {
        HandoffHeadMove::NotParent => true,
        HandoffHeadMove::Number => head_number >= number,
    }
}

/// The build's block under the sealed header for the hand-off, and whether
/// its body was moved rather than copied: with `move_body`
/// (`N42_HANDOFF_MOVE_BODY`) the stores give the build up and the body moves
/// (`built_executions::reseal_moving`), else -- or when a holder outside the
/// stores keeps the build -- it is moved only if `block` is its last holder
/// and copied otherwise. The sealed block is remembered for the engine's own
/// `newPayload` either way: shared under `no_clone` or `move_body`, as a
/// second copy otherwise.
fn resealed_for_handoff(
    built_hash: B256,
    block: std::sync::Arc<reth_primitives_traits::RecoveredBlock<n42_tx_types::Block>>,
    sealed_header: reth_primitives_traits::SealedHeader<n42_header::N42Header>,
    move_body: bool,
    no_clone: bool,
) -> (std::sync::Arc<reth_primitives_traits::RecoveredBlock<n42_tx_types::Block>>, bool) {
    let sealed_hash = sealed_header.hash();
    let mut moved_body = false;
    let kept = if move_body {
        match n42_engine_types::built_executions::reseal_moving(built_hash, block, sealed_header.clone()) {
            Ok(moved) => {
                moved_body = true;
                Ok(moved)
            }
            Err(shared) => Err(shared),
        }
    } else {
        Err(block)
    };
    let recovered = match kept {
        Ok(moved) => {
            // For the engine's newPayload of this block, which follows the
            // hand-off: the very block the insert carries.
            n42_engine_types::built_executions::remember_sealed_shared(sealed_hash, std::sync::Arc::clone(&moved));
            moved
        }
        Err(block) => {
            let (body, senders) = match std::sync::Arc::try_unwrap(block) {
                Ok(block) => {
                    let (sealed, senders) = block.split_sealed();
                    (sealed.split_sealed_header_body().1, senders)
                }
                Err(shared) => (shared.body().clone(), shared.senders().to_vec()),
            };
            // For the engine's newPayload of this block, which follows the
            // hand-off: its conversion finds the block here instead of
            // decoding the payload. `N42_HANDOFF_NO_CLONE=1` keeps the
            // executed block's own `Arc` there instead of a second copy of
            // the body (`built_executions::handoff_no_clone_enabled`).
            if !no_clone && !move_body {
                n42_engine_types::built_executions::remember_sealed(
                    sealed_hash,
                    SealedBlock::from_sealed_parts(sealed_header.clone(), body.clone()),
                );
            }
            let recovered = std::sync::Arc::new(reth_primitives_traits::RecoveredBlock::<n42_tx_types::Block>::new_sealed(
                SealedBlock::from_sealed_parts(sealed_header, body),
                senders,
            ));
            if no_clone || move_body {
                n42_engine_types::built_executions::remember_sealed_shared(sealed_hash, std::sync::Arc::clone(&recovered));
            }
            recovered
        }
    };
    (recovered, moved_body)
}

/// The hand-off of a build this node kept, under the sealed header consensus
/// gave it: the sealed block registered for the engine's own conversion, the
/// build's execution inserted as executed, the QMDB root filed under the
/// sealed hash, the queue told, the pool pruned. Shared by the payload path
/// (`reuse_own_build`) and the header-only path (`request::OWN_BLOCK`).
#[allow(clippy::extra_unused_type_parameters)] // signature kept; callers name the type
async fn hand_off_own_build<T>(
    reuse: &OwnBlockReuse,
    built_hash: B256,
    built: n42_engine_types::built_executions::BuiltExecution,
    sealed_header: reth_primitives_traits::SealedHeader<n42_header::N42Header>,
    converted: std::time::Duration,
    waits: AnswerWaits,
) -> Option<B256>
where
    T: PayloadTypes<ExecutionData = alloy_rpc_types_engine::ExecutionData> + 'static,
{
    let started = std::time::Instant::now();
    let block_number = sealed_header.number;
    let sealed_hash = sealed_header.hash();
    // The build's block is moved out when this is its last holder (the
    // registry gave it up in `take`): one clone of the 163,000-transaction
    // body for the engine's copy instead of two. The handed store
    // (`built_executions::take`) still holds the build, so in practice the
    // body is cloned here; `clone_ms` on the hand-off line is both copies.
    // `N42_HANDOFF_MOVE_BODY=1` takes the build out of every store first and
    // moves the body under the sealed header, the new block shared with the
    // stores, the sealed store and the engine's insert: no copy at all unless
    // a holder outside the stores keeps the build (`moved_body=false`;
    // `built_executions::handoff_move_body_enabled`).
    let clone_at = std::time::Instant::now();
    let (recovered, moved_body) = resealed_for_handoff(
        built_hash,
        built.block,
        sealed_header,
        n42_engine_types::built_executions::handoff_move_body_enabled(),
        n42_engine_types::built_executions::handoff_no_clone_enabled(),
    );
    let clone_ms = clone_at.elapsed().as_millis() as u64;
    // For the pool prune below, taken now: the block moves into the engine's
    // insert.
    let pool_prune_hashes: Option<Vec<B256>> = reuse
        .prune_pool
        .is_some()
        .then(|| recovered.body().transactions().map(|tx| *tx.tx_hash()).collect::<Vec<B256>>());
    let (rename_wait_ms, rename_deferred) = file_root_and_fields(reuse, built_hash, sealed_hash)?;
    let executed = reth_payload_primitives::BuiltPayloadExecutedBlock::<n42_tx_types::N42Primitives> {
        recovered_block: recovered,
        execution_output: built.execution_output,
        hashed_state: built.hashed_state,
        trie_updates: built.trie_updates,
    };
    // The block's transactions leave the queue before this returns, as a
    // foreign block's do: the build ahead starts on the return, and a queue
    // that still lists this build as the last one gives its 163,000
    // transactions back to the lanes at the next build's start (57 ms of a
    // full block's build, under the lock) for the canonical pruner to take
    // out again 100 ms later (78 ms, waiting on the same lock).
    //
    // Not by removing them from the lanes (`remove_mined_batch`: 39-51 ms
    // here, most of it freeing the 163,000 transactions its retain drops)
    // but by forgetting the mined part of the build's taken list, with the
    // drop on a blocking thread. Forgetting the *whole* list lost the
    // puller's batches in flight when the block filled -- a few thousand
    // transactions across every sender -- and every sender's lane then
    // started above the chain's nonce (loop29E400a: 7% occupancy).
    let queue_prune_ms = forget_own_block(&executed.recovered_block, executed.recovered_block.hash());
    let line = HandoffLine { block_number, converted, queue_prune_ms, rename_wait_ms, rename_deferred, clone_ms, moved_body, started, waits };
    insert_handed_off(reuse, built_hash, executed, pool_prune_hashes, line).await
}

/// The hand-off's filings under the sealed hash: the build's QMDB root (the
/// rename) and its execution fields. Returns the rename's wait (ms) and
/// whether it was deferred; `None` when the root could not be filed.
fn file_root_and_fields(reuse: &OwnBlockReuse, built_hash: B256, sealed_hash: B256) -> Option<(u64, bool)> {
    // The rename takes the forest's lock, which the next block's root holds
    // for ~30 ms on a quarter of the blocks; `N42_QMDB_RENAME_DEFER=1` queues
    // it for the lock's next holder instead of waiting
    // (`chain_alias::rename_defer_enabled`).
    let rename_at = std::time::Instant::now();
    let mut rename_deferred = false;
    if let Some(qmdb) = &reuse.qmdb {
        match n42_engine_types::chain_alias::rename_for_handoff(qmdb, built_hash, sealed_hash) {
            Ok(deferred) => rename_deferred = deferred,
            Err(err) => {
                warn!(target: "n42.payload_serve", %err, %built_hash, %sealed_hash, "could not file the build's QMDB root under the sealed hash; importing the ordinary way");
                return None;
            }
        }
    }
    let rename_wait_ms = rename_at.elapsed().as_millis() as u64;
    // The build's own execution result, recorded by the builder under the
    // build's hash: under deferred execution the next block's header is
    // checked against it under the sealed hash.
    if built_hash != sealed_hash
        && let Some(fields) = n42_engine_types::executed_fields::get(&built_hash) {
            n42_engine_types::executed_fields::remember(sealed_hash, fields);
        }
    Some((rename_wait_ms, rename_deferred))
}

/// The own block's transactions forgotten by the queue and held under
/// `hash` until the chain settles its height; the time it took, ms.
fn forget_own_block(block: &reth_primitives_traits::RecoveredBlock<n42_tx_types::Block>, hash: B256) -> Option<u64> {
    n42_tx_queue::global::<n42_engine_types::N42PooledTransaction>().map(|queue| {
        let at = std::time::Instant::now();
        let mined = block
            .transactions_with_sender()
            .map(|(sender, tx)| (*sender, alloy_consensus::Transaction::nonce(tx)));
        let dropped = queue.forget_mined(block.header().parent_hash, mined);
        debug!(target: "n42.payload_serve", forgotten = dropped.len(), "own block's transactions forgotten by the queue");
        // Held, not dropped, until the chain settles this height: a block
        // consensus never commits gives them back (round 43).
        queue.hold_own_block(block.number(), hash, dropped);
        at.elapsed().as_millis() as u64
    })
}

/// What the hand-off line reports beside the insert.
#[derive(Debug, Clone, Copy)]
struct HandoffLine {
    block_number: u64,
    converted: std::time::Duration,
    queue_prune_ms: Option<u64>,
    rename_wait_ms: u64,
    rename_deferred: bool,
    clone_ms: u64,
    moved_body: bool,
    started: std::time::Instant,
    waits: AnswerWaits,
}

/// The executed insert of an own block and what follows it landing: the
/// build's pin released, the pool pruned, the hand-off line. `Some` with the
/// build's hash once the engine took the block.
async fn insert_handed_off(
    reuse: &OwnBlockReuse,
    built_hash: B256,
    executed: reth_payload_primitives::BuiltPayloadExecutedBlock<n42_tx_types::N42Primitives>,
    pool_prune_hashes: Option<Vec<B256>>,
    line: HandoffLine,
) -> Option<B256> {
    let HandoffLine { block_number, converted, queue_prune_ms, rename_wait_ms, rename_deferred, clone_ms, moved_body, started, waits } = line;
    let (done, handed) = tokio::sync::oneshot::channel();
    let insert_sent_at = std::time::Instant::now();
    if reuse
        .inserts
        .send(reth_node_builder::executed_inserts::ExecutedInsert { block: Box::new(executed), done })
        .is_err()
    {
        return None;
    }
    // The insert channel is unbounded: the send does not wait.
    let handed = tokio::time::timeout(std::time::Duration::from_secs(2), handed).await;
    let insert_wait_ms = insert_sent_at.elapsed().as_millis() as u64;
    match handed {
        Ok(Ok(true)) => {
            crate::follower_import::note_import_landed();
            // The hand-off took the build: its pin (`pin_sealed`, set when
            // its sealed header arrived) is released.
            n42_engine_types::built_executions::handed_off(built_hash);
            if let (Some(prune), Some(hashes)) = (reuse.prune_pool.clone(), pool_prune_hashes) {
                let count = hashes.len();
                let pruned_at = std::time::Instant::now();
                // Synchronous, on a blocking thread: the removal holds the
                // pool's write lock, and it has to be done before this returns
                // so the next build, armed by this import, starts on a pool
                // without them.
                let _ = tokio::task::spawn_blocking(move || prune(hashes)).await;
                info!(
                    target: "n42.payload_serve",
                    count,
                    prune_ms = pruned_at.elapsed().as_millis() as u64,
                    "own block's transactions taken out of the pool"
                );
            }
            let (tree_exec_cache_updates, tree_exec_cache_skips) = n42_qmdb_reth::exec_cache_insert_counts();
            info!(
                target: "n42.payload_serve",
                number = block_number,
                convert_ms = converted.as_millis() as u64,
                queue_prune_ms,
                insert_wait_ms,
                rename_wait_ms,
                rename_deferred,
                clone_ms,
                moved_body,
                total_ms = started.elapsed().as_millis() as u64,
                // Who waited on the merged map (DELTA_LOG_DESIGN stage 0),
                // and the engine tree's executed inserts that wrote reth's
                // cross-block cache / skipped it since start-up (the first
                // stays 0 on a QMDB chain unless N42_ENGINE_EXEC_CACHE=on).
                answer_wait_merge_us = waits.answer_wait_merge_us,
                insert_wait_merge_us = waits.insert_wait_merge_us,
                tree_exec_cache_updates,
                tree_exec_cache_skips,
                "own block handed to the engine as executed"
            );
            Some(built_hash)
        }
        other => {
            warn!(target: "n42.payload_serve", ?other, "the engine did not take our executed block; importing the ordinary way");
            None
        }
    }
}

/// A block this node built, imported by its sealed header alone
/// (`request::OWN_BLOCK`): the build is found by the header's parent, number
/// and roots, handed to the engine as executed under the sealed hash, and
/// the engine's `newPayload` then runs on a payload assembled here from the
/// build's own transactions -- 19 MB that no longer cross the wire twice.
/// Returns the status, the block number, and the hand-off and payload
/// assembly times in milliseconds; an `Err` is the message to send back
/// (`unknown build`), on which the caller sends the payload the old way.
/// Under `N42_ANSWER_AT_INSERT` the status is VALID at the hand-off and the
/// `newPayload` runs behind the answer (see [`crate::answer_at_insert`]).
async fn own_block_by_header<T>(
    reuse: Option<&OwnBlockReuse>,
    engine: &ConsensusEngineHandle<T>,
    frame: &[u8],
    // The import-once owner of this block (`N42_IMPORT_ONCE`): told the block
    // is checked as soon as the build is known to be this block's.
    once: Option<&crate::import_once::Owner>,
) -> Result<(alloy_rpc_types_engine::PayloadStatus, u64, u64, u64), String>
where
    T: PayloadTypes<BuiltPayload = N42BuiltPayload, ExecutionData = alloy_rpc_types_engine::ExecutionData> + 'static,
{
    own_block_by_header_with(reuse, engine, frame, once, crate::answer_at_insert::active()).await
}

/// [`own_block_by_header`] with the deferred `newPayload` tracker given:
/// `Some` answers at the hand-off (`N42_ANSWER_AT_INSERT`), `None` answers
/// with the engine's `newPayload` status as before.
async fn own_block_by_header_with<T>(
    reuse: Option<&OwnBlockReuse>,
    engine: &ConsensusEngineHandle<T>,
    frame: &[u8],
    once: Option<&crate::import_once::Owner>,
    deferred: Option<&std::sync::Arc<crate::answer_at_insert::Deferred>>,
) -> Result<(alloy_rpc_types_engine::PayloadStatus, u64, u64, u64), String>
where
    T: PayloadTypes<BuiltPayload = N42BuiltPayload, ExecutionData = alloy_rpc_types_engine::ExecutionData> + 'static,
{
    use alloy_rlp::Decodable;
    let reuse = reuse.ok_or("no own-block reuse on this node")?;
    let header = n42_header::N42Header::decode(&mut &frame[..]).map_err(|e| format!("header: {e}"))?;
    if header.block_access_list_hash.is_some() {
        // The build registry does not keep the access list the payload
        // carries; the payload path does.
        return Err("unknown build: block access list".to_owned());
    }
    // Taken out of the registry, so the hand-off can move the body instead
    // of cloning it -- unless the validator builds on seal: then a
    // `BUILD_ON_OWN` for this same block is on another connection at this
    // very moment and must still find it (loop110 S1: taking it here won
    // the race on 383 of 384 blocks, every build on seal was refused, and the
    // leader fell back to building on its critical path). Left in place, the
    // registry's own bound (two builds) retires it two blocks later; the
    // hand-off clones the body once (~10 ms, beside the leader's chain now).
    // On a thread: a build that sealed before its finish is waited for
    // (docs/PHASE_D_DEFERRED_EXECUTION.md section 13), and that wait must
    // not hold a runtime worker.
    let number = header.number;
    let stage = crate::follower_import::HandoffStage(number);
    stage.at(1);
    // Other keys on this execution layer vote on this block once it is
    // checked. It is this node's own build -- filed before its seal was
    // handed out, found by the fields a seal cannot change, transactions root
    // included -- so the header's fields are this execution layer's own
    // result: the check a follower's import makes holds by construction,
    // without waiting for a build sealed before its finish.
    if let Some(once) = once
        && n42_engine_types::built_executions::find_kept_sealed_header_key(n42_engine_types::built_executions::BuildKey::of_sealed(&header)).is_some()
    {
        once.checked();
    }
    if let Some(deferred) = deferred
        && n42_engine_types::built_executions::state_ready_without_merge()
    {
        return own_block_before_merge::<T>(reuse, engine, header, deferred, stage).await;
    }
    let lookup_at = std::time::Instant::now();
    // By every field the seal leaves, the sibling-separating ones included:
    // a sibling on the same parent with the same transactions matches the
    // rest, and its execution would be handed off under this header.
    let key = n42_engine_types::built_executions::BuildKey::of_sealed(&header);
    let (built_hash, built) = tokio::task::spawn_blocking(move || {
        if build_on_seal() {
            n42_engine_types::built_executions::find_key(key)
        } else {
            n42_engine_types::built_executions::take_key(key)
        }
    })
    .await
    .map_err(|err| format!("build lookup: {err}"))?
    .ok_or("unknown build")?;
    // The key holds what tells siblings apart; the rest of what the block
    // executes with (gas limit, base fee, blob fields, withdrawals) must
    // match too, or the block is imported the ordinary way.
    if !block_is_sealed_as(&built.block, &header) {
        return Err("the kept build does not execute as the sealed header".to_owned());
    }
    let waits = AnswerWaits::after_take(built_hash, lookup_at);
    let sealed_hash = header.hash_slow();
    // What the engine's conversion of this block's payload needs when the
    // executed insert does not land: the transactions root by the layout the
    // seal filed, not the queue's frame index, which may have let go of the
    // block's frames by then (loop351 FVAa: "no gov5 header variant").
    n42_engine_types::frame_blocks::file_own_block_root(sealed_hash, header.transactions_root);
    let sealed_header = reth_primitives_traits::SealedHeader::new(header.clone(), sealed_hash);
    let withdrawals = built.block.body().withdrawals.clone().map(|w| w.to_vec()).unwrap_or_default();
    // The transactions travel with the `newPayload` below. reth executes a
    // payload for as many transactions as the payload itself lists, whatever
    // block its conversion returns, and it executes this one whenever the
    // executed insert did not land first -- dropped as outdated when a sibling
    // was made canonical a moment before, which no check of the head here can
    // rule out. An empty list then executed a full block as empty: no receipts,
    // none of its state changes in the tree, and every block this node built
    // on it carried nonces the chain had mined (loop157 V3/C4/V4, loop158 V5).
    // Encoded on the worker pool, a few milliseconds at 163,000.
    let raw_transactions = match listed_for(built_hash) {
        // Kept from the `getPayload` that served this very block a few
        // milliseconds ago: the same 163,000 encodings, and the leader's
        // worker pool is wanted by the next build by now.
        Some(listed) => listed.as_ref().clone(),
        None => {
            let block = std::sync::Arc::clone(&built.block);
            tokio::task::spawn_blocking(move || encoded_transactions(&block))
                .await
                .map_err(|err| format!("encoding the transactions: {err}"))?
        }
    };
    move_head_to_parent_if_forked(reuse, engine, &header, number).await;
    let handoff_at = std::time::Instant::now();
    stage.at(2);
    hand_off_own_build::<T>(reuse, built_hash, built, sealed_header, std::time::Duration::ZERO, waits)
        .await
        .ok_or("the engine did not take the executed block")?;
    let handoff_ms = handoff_at.elapsed().as_millis() as u64;
    // The payload for the engine's `newPayload`: its conversion takes the
    // sealed block registered above by the payload's block hash before it
    // looks at anything else, so nothing is decoded; the transactions are
    // there for the execution that follows a dropped insert (see above). If
    // the engine ever answered other than Valid, the validator's fallback
    // sends the whole payload and the engine converts it the ordinary way.
    let payload_at = std::time::Instant::now();
    stage.at(3);
    let data = n42_h2_consensus::execution_data_from_raw_parts(sealed_hash, &header, raw_transactions, withdrawals, None);
    let payload_ms = payload_at.elapsed().as_millis() as u64;
    stage.at(4);
    if let Some(deferred) = deferred {
        // `N42_ANSWER_AT_INSERT`: the header-only `newPayload` goes on the
        // engine's channel now, behind the insert and ahead of whatever the
        // validator sends once it hears the answer (its commit forkchoice),
        // and only its reply is left for later. The answer waits for the
        // previous own block's deferred pass and fails if any pass failed
        // (crate::answer_at_insert, "Ordering" and "Failure").
        let reply = crate::answer_at_insert::dispatch(engine, data);
        let previous = deferred.track(number, sealed_hash, reply);
        drop(stage);
        deferred.settle(previous).await?;
        let status = alloy_rpc_types_engine::PayloadStatus::new(
            alloy_rpc_types_engine::PayloadStatusEnum::Valid,
            Some(sealed_hash),
        );
        return Ok((status, header.number, handoff_ms, payload_ms));
    }
    let status = engine.new_payload(data).await.map(pending_for_missing_layout).map_err(|e| format!("engine: {e}"))?;
    drop(stage);
    if !status.status.is_valid() {
        return Err(format!("engine answered {:?} to the header-only payload", status.status));
    }
    Ok((status, header.number, handoff_ms, payload_ms))
}

/// A block that forks from the engine's head (a sibling re-proposed after a
/// TC): the head goes back to the parent first, or the tree drops the
/// executed insert as outdated and executes the payload itself, on the fork
/// path. See `OwnBlockReuse::canonical_head`.
async fn move_head_to_parent_if_forked<T>(
    reuse: &OwnBlockReuse,
    engine: &ConsensusEngineHandle<T>,
    header: &n42_header::N42Header,
    number: u64,
) where
    T: PayloadTypes<ExecutionData = alloy_rpc_types_engine::ExecutionData> + 'static,
{
    if let Some((head, head_number)) = reuse.canonical_head.as_ref().and_then(|current| current())
        && head_move_needed(handoff_head_move(), head, head_number, header.parent_hash, number) {
            let moved_at = std::time::Instant::now();
            // Under the split settlement tags (`n42_h2_execution::settlement`)
            // the parent is committed, not certified or persisted: this head
            // move leaves safe and finalized where the validator's driver put
            // them (zero is "unchanged" to the engine).
            let tag = match n42_h2_execution::settlement_tags() {
                n42_h2_execution::SettlementTags::Legacy => header.parent_hash,
                n42_h2_execution::SettlementTags::Split => alloy_primitives::B256::ZERO,
            };
            let state = alloy_rpc_types_engine::ForkchoiceState {
                head_block_hash: header.parent_hash,
                safe_block_hash: tag,
                finalized_block_hash: tag,
            };
            match engine.fork_choice_updated(state, None).await {
                Ok(updated) => info!(
                    target: "n42.payload_serve",
                    number, parent = ?header.parent_hash, engine_head = ?head, status = ?updated.payload_status.status,
                    head_number = number.saturating_sub(1),
                    engine_head_number = head_number,
                    moved_ms = moved_at.elapsed().as_millis() as u64,
                    "own block forks from the engine's head; the head was moved to its parent first"
                ),
                Err(err) => warn!(
                    target: "n42.payload_serve",
                    number, parent = ?header.parent_hash, engine_head = ?head, %err,
                    "own block forks from the engine's head and the head could not be moved to its parent"
                ),
            }
        }
}

/// [`own_block_by_header_with`] under `N42_STATE_READY_WITHOUT_MERGE`
/// (`docs/DELTA_LOG_DESIGN.md` stage 1): answered VALID once the build's fields
/// are published, before its merged post-state map lands. What the next
/// block needs from this one is done before the answer, as on the ordinary
/// road: the QMDB root and the fields filed under the sealed hash, the queue
/// told. The executed insert, the pool prune and the header-only
/// `newPayload` follow on a task once the merge files `Complete`; until the
/// insert is forwarded, a forkchoice naming the block (or a payload on top
/// of it) waits in the engine's stream (`executed_inserts::pending`). The
/// deferred `newPayload`'s outcome is latched as under
/// `N42_ANSWER_AT_INSERT`; a build whose merge failed is executed by that
/// `newPayload` itself (it carries the transactions).
async fn own_block_before_merge<T>(
    reuse: &OwnBlockReuse,
    engine: &ConsensusEngineHandle<T>,
    header: n42_header::N42Header,
    deferred: &std::sync::Arc<crate::answer_at_insert::Deferred>,
    stage: crate::follower_import::HandoffStage,
) -> Result<(alloy_rpc_types_engine::PayloadStatus, u64, u64, u64), String>
where
    T: PayloadTypes<BuiltPayload = N42BuiltPayload, ExecutionData = alloy_rpc_types_engine::ExecutionData> + 'static,
{
    use reth_node_builder::executed_inserts::pending;
    let (parent_hash, number) = (header.parent_hash, header.number);
    let key = n42_engine_types::built_executions::BuildKey::of_sealed(&header);
    let lookup_at = std::time::Instant::now();
    let (built_hash, block) = tokio::task::spawn_blocking(move || {
        n42_engine_types::built_executions::find_answerable_key(key)
    })
    .await
    .map_err(|err| format!("build lookup: {err}"))?
    .ok_or("unknown build")?;
    // As on the ordinary road: checked before the answer, so a mismatch is
    // imported the ordinary way and never answered VALID.
    if !block_is_sealed_as(&block, &header) {
        return Err("the kept build does not execute as the sealed header".to_owned());
    }
    let answer_wait_merge_us = merge_wait_us(built_hash, lookup_at);
    let sealed_hash = header.hash_slow();
    // What the engine's conversion of this block's payload needs when the
    // executed insert does not land: the transactions root by the layout the
    // seal filed, not the queue's frame index, which may have let go of the
    // block's frames by then (loop351 FVAa: "no gov5 header variant").
    n42_engine_types::frame_blocks::file_own_block_root(sealed_hash, header.transactions_root);
    let sealed_header = reth_primitives_traits::SealedHeader::new(header.clone(), sealed_hash);
    let withdrawals = block.body().withdrawals.clone().map(|w| w.to_vec()).unwrap_or_default();
    // The transactions travel with the deferred `newPayload`, for the same
    // reason as on the ordinary road (an insert dropped as outdated).
    let raw_transactions = match listed_for(built_hash) {
        Some(listed) => listed.as_ref().clone(),
        None => {
            let block = std::sync::Arc::clone(&block);
            tokio::task::spawn_blocking(move || encoded_transactions(&block))
                .await
                .map_err(|err| format!("encoding the transactions: {err}"))?
        }
    };
    move_head_to_parent_if_forked(reuse, engine, &header, number).await;
    let handoff_at = std::time::Instant::now();
    stage.at(2);
    let started = std::time::Instant::now();
    let (rename_wait_ms, rename_deferred) =
        file_root_and_fields(reuse, built_hash, sealed_hash).ok_or("the engine did not take the executed block")?;
    let queue_prune_ms = forget_own_block(&block, sealed_hash);
    drop(block);
    // From here until its insert is forwarded the tree does not hold the
    // block: what needs it waits.
    pending::expect(sealed_hash);
    let handoff_ms = handoff_at.elapsed().as_millis() as u64;
    let payload_at = std::time::Instant::now();
    stage.at(3);
    let data = n42_h2_consensus::execution_data_from_raw_parts(sealed_hash, &header, raw_transactions, withdrawals, None);
    let payload_ms = payload_at.elapsed().as_millis() as u64;
    stage.at(4);
    let answered_at = std::time::Instant::now();
    let reuse = reuse.clone();
    let engine = engine.clone();
    let job = async move {
        // The sealed block stays kept until this block's `newPayload` below
        // has been converted: the blocks answered behind it would otherwise
        // retire it first (`built_executions::hold_sealed`).
        let sealed_hold = n42_engine_types::built_executions::hold_sealed(sealed_hash);
        let waited_at = std::time::Instant::now();
        // By the build hash the answer was given for, never by the fields
        // again: a sibling on the same parent with the same transactions
        // (the queue's give-back) shares them all, and a field search returns
        // the newer one -- the insert then waited for the sibling's finish
        // and was dropped as the wrong build (loop351 FVAa stall).
        let built = tokio::task::spawn_blocking(move || {
            if build_on_seal() {
                n42_engine_types::built_executions::find_by_hash(built_hash)
            } else {
                n42_engine_types::built_executions::take_by_hash(built_hash)
            }
        })
        .await
        .ok()
        .flatten();
        let insert_wait_merge_us = waited_at.elapsed().as_micros() as u64;
        let merge_behind_answer_us = answered_at.elapsed().as_micros() as u64;
        // The parent's insert first, if it is still to come: the tree gets
        // the chain in order.
        let parent_wait_us = pending::wait_for_insert(parent_hash).await.map_or(0, |w| w.as_micros() as u64);
        let insert_sent_at = std::time::Instant::now();
        let inserted = match built {
            Some((built_hash, built)) => {
                let clone_at = std::time::Instant::now();
                let (recovered, moved_body) = resealed_for_handoff(
                    built_hash,
                    built.block,
                    sealed_header,
                    n42_engine_types::built_executions::handoff_move_body_enabled(),
                    n42_engine_types::built_executions::handoff_no_clone_enabled(),
                );
                let clone_ms = clone_at.elapsed().as_millis() as u64;
                let pool_prune_hashes: Option<Vec<B256>> = reuse
                    .prune_pool
                    .is_some()
                    .then(|| recovered.body().transactions().map(|tx| *tx.tx_hash()).collect::<Vec<B256>>());
                let executed = reth_payload_primitives::BuiltPayloadExecutedBlock::<n42_tx_types::N42Primitives> {
                    recovered_block: recovered,
                    execution_output: built.execution_output,
                    hashed_state: built.hashed_state,
                    trie_updates: built.trie_updates,
                };
                let waits = AnswerWaits { answer_wait_merge_us, insert_wait_merge_us };
                let line = HandoffLine {
                    block_number: number,
                    converted: std::time::Duration::ZERO,
                    queue_prune_ms,
                    rename_wait_ms,
                    rename_deferred,
                    clone_ms,
                    moved_body,
                    started,
                    waits,
                };
                insert_handed_off(&reuse, built_hash, executed, pool_prune_hashes, line).await.is_some()
            }
            None => false,
        };
        // Forwarded (or given up: the `newPayload` below then executes the
        // block itself): the held messages go on.
        pending::landed(sealed_hash);
        let insert_after_answer_us = answered_at.elapsed().as_micros() as u64;
        let held = pending::take_counts();
        info!(
            target: "n42.payload_serve",
            number,
            inserted,
            answer_wait_merge_us,
            merge_behind_answer_us,
            insert_wait_merge_us,
            insert_parent_wait_us = parent_wait_us,
            insert_after_answer_us,
            fcu_wait_insert_n = held.held,
            fcu_wait_insert_us = held.held_us,
            fcu_wait_insert_max_us = held.held_max_us,
            fcu_wait_insert_timeouts = held.timeouts,
            direct_import_waited_insert_n = DIRECT_IMPORT_WAITED_INSERT_N.swap(0, std::sync::atomic::Ordering::Relaxed),
            direct_import_waited_insert_us = DIRECT_IMPORT_WAITED_INSERT_US.swap(0, std::sync::atomic::Ordering::Relaxed),
            "own block inserted behind its answer (N42_STATE_READY_WITHOUT_MERGE)"
        );
        if !inserted {
            warn!(target: "n42.payload_serve", number, %sealed_hash, "own block answered before its merge was not inserted as executed; its newPayload executes it");
        }
        // Sent, or skipped once the tree has said it kept the insert
        // (`N42_SKIP_OWN_NEW_PAYLOAD`); either way the engine thread's steps
        // for this block are printed (`crate::own_new_payload`).
        let status = crate::own_new_payload::settle(
            &engine,
            data,
            number,
            sealed_hash,
            inserted,
            insert_sent_at,
            crate::own_new_payload::skip_enabled(),
        )
        .await;
        drop(sealed_hold);
        status
    };
    // Tracked as `N42_ANSWER_AT_INSERT` tracks its deferred pass; the answer
    // does not wait for the previous block's (that one waits for its own
    // merge), only fails on a latched failure.
    let _previous = deferred.track(number, sealed_hash, Box::pin(job));
    drop(stage);
    if let Some(failure) = deferred.failure() {
        return Err(failure);
    }
    let status = alloy_rpc_types_engine::PayloadStatus::new(alloy_rpc_types_engine::PayloadStatusEnum::Valid, Some(sealed_hash));
    Ok((status, number, handoff_ms, payload_ms))
}

/// Where a build on an own block spent its time, for the log line.
///
/// `decode_ms` .. `spawn_ms` are the road from the request landing to the
/// builder actually starting, which loop190/191 measured at 33-42 ms without
/// naming it: `queue_ms` was the only piece with a name and the rest was read
/// off the difference between two other lines. With `frame_ms` (added in the
/// serving arm, from the request's first byte) they sum to exactly that road,
/// so a leg can say where it went instead of inferring it.
#[derive(Debug, Default, Clone, Copy)]
struct BuildOnOwnTimes {
    decode_ms: u64,
    find_ms: u64,
    queue_ms: u64,
    rename_ms: u64,
    spawn_ms: u64,
    build_ms: u64,
    /// Built at the parent's seal (`N42_BUILD_ON_OUTPUT`): `queue_ms` ran
    /// beside the build then, not ahead of it.
    on_output: bool,
    /// `queue_ms` split: the fold of the block's nonces, the lock waits, the
    /// partition under the lock (`TxQueue::forget_mined_timed`).
    queue_fold_us: u64,
    queue_lock_us: u64,
    queue_partition_us: u64,
    /// The taken list was the block's body position by position and went
    /// whole (`ForgetTimes::whole`): no fold, `queue_partition_us` is the
    /// comparison.
    queue_whole: bool,
    queue_taken_len: usize,
    queue_first_miss: usize,
}

/// The next block, built on a block this node built and consensus has just
/// sealed (`request::BUILD_ON_OWN`) -- before the engine has imported that
/// block, and without the forkchoice and the payload service that used to
/// stand between the seal and the build (own import 62 ms + forkchoice 72 +
/// service ~35 on the leader's chain, loop108; `docs/FLEET7_PLAN_V2.md`).
///
/// The parent is found in the build registry by the sealed header's parent,
/// number, roots and gas, exactly as the header-only import finds it, and is
/// *not* taken out: that import follows and takes it. What this does first is
/// what the import's hand-off would otherwise do before the next build could
/// start: the queue forgets the parent's mined transactions (or the build
/// would select them again), and the QMDB tree moves to the sealed hash (the
/// hand-off's later rename finds it there and is content). Then the builder
/// runs on a blocking thread with the parent's bundle laid over the chain's
/// state. An `Err` is the message sent back, on which the validator builds
/// ahead the ordinary way.
async fn build_on_own_block(
    reuse: Option<&OwnBlockReuse>,
    frame: &[u8],
) -> Result<(N42BuiltPayload, BuildOnOwnTimes, Option<raw_engine::ChainHint>, bool), String> {
    let decode_at = std::time::Instant::now();
    let reuse = reuse.ok_or("no own-block reuse on this node")?;
    let builder = n42_engine_types::direct_build::get().ok_or("no direct builder")?;
    let (header, attributes, chain, want_hashes) = raw_engine::decode_build_on_own(frame)?;
    if header.block_access_list_hash.is_some() {
        return Err("unknown build: block access list".to_owned());
    }
    let mut times = BuildOnOwnTimes { decode_ms: decode_at.elapsed().as_millis() as u64, ..Default::default() };
    // Consensus has sealed the parent: if it is one of this layer's builds it
    // is pinned in the build store until its own import hands it off, so the
    // builds that follow cannot evict it first (loop351 stage aj).
    n42_engine_types::built_executions::pin_key(n42_engine_types::built_executions::BuildKey::of_sealed(&header));
    // A parent this node did not build -- the previous leader's last block,
    // at a tenure's first build -- is not in the build registry; with the
    // flag it is built on the output this node's follower execution of it
    // published, instead of the request being refused and the leader going
    // through the forkchoice and the payload job.
    if tenure_first_on_output()
        && n42_engine_types::built_executions::find_kept_sealed_header_key(n42_engine_types::built_executions::BuildKey::of_sealed(&header)).is_none()
    {
        return build_on_published_output(builder, header, attributes, chain, want_hashes, times).await;
    }
    if build_on_output() {
        return build_on_sealed_output(reuse, builder, header, attributes, chain, want_hashes, times).await;
    }
    let at = std::time::Instant::now();
    // The parent's post-state is what the build needs (`StateReady`); a
    // parent sealed before its finish is waited for, on a thread.
    let key = n42_engine_types::built_executions::BuildKey::of_sealed(&header);
    let (built_hash, built) = tokio::task::spawn_blocking(move || {
        n42_engine_types::built_executions::find_kept_at_key(key, n42_engine_types::built_executions::Stage::StateReady)
    })
    .await
    .map_err(|err| format!("build lookup: {err}"))?
    .ok_or("unknown build")?;
    times.find_ms = at.elapsed().as_millis() as u64;
    let sealed_hash = header.hash_slow();
    let parent = reth_primitives_traits::SealedHeader::new(header, sealed_hash);
    // The parent's transactions leave the build's taken list now, held until
    // the chain settles the height -- the same bookkeeping as the hand-off,
    // which finds nothing left to forget when it runs.
    if let Some(queue) = n42_tx_queue::global::<n42_engine_types::N42PooledTransaction>() {
        let at = std::time::Instant::now();
        let txs = built.block.body().transactions().count();
        let (dropped, forget) = if build_start_async() {
            let (body, senders): (&[_], &[_]) = (&built.block.body().transactions, built.block.senders());
            queue.forget_mined_parallel(built.block.header().parent_hash, body.len().min(senders.len()), |i| {
                (senders[i], alloy_consensus::Transaction::nonce(&body[i]))
            })
        } else {
            let mined = built
                .block
                .transactions_with_sender()
                .map(|(sender, tx)| (*sender, alloy_consensus::Transaction::nonce(tx)));
            queue.forget_mined_timed(built.block.header().parent_hash, mined)
        };
        (times.queue_fold_us, times.queue_lock_us, times.queue_partition_us, times.queue_whole) =
            (forget.fold_us, forget.lock_us, forget.partition_us, forget.whole);
        // At info: `forgotten` far below `txs` is the shape of the queue
        // defect this pairs with -- the build's take was already given back
        // to the lanes by a second build on the same parent, so there is
        // nothing left here to forget and nothing to hold (round 44).
        info!(
            target: "n42.payload_serve",
            number = built.block.number(),
            txs,
            forgotten = dropped.len(),
            parent = ?built.block.header().parent_hash,
            "own block's transactions forgotten by the queue ahead of the build"
        );
        queue.hold_own_block(built.block.number(), sealed_hash, dropped);
        times.queue_ms = at.elapsed().as_millis() as u64;
    }
    if let Some(qmdb) = &reuse.qmdb {
        let at = std::time::Instant::now();
        // A parent still finishing behind its seal has no tree yet; the
        // build renames it under the sealed hash when it needs it.
        // A parent still behind its seal is computing its root under the
        // forest's lock right now, and has filed nothing yet: asking would
        // wait out that computation for an answer of `None`.
        use n42_engine_types::built_executions::{stage_of, Stage};
        let finishing = matches!(stage_of(built_hash), Some(Stage::Sealed | Stage::StateReady));
        if !finishing && qmdb.root_of(&built_hash).is_some() {
            n42_engine_types::chain_alias::rename(qmdb, built_hash, sealed_hash)
                .map_err(|err| format!("qmdb rename: {err}"))?;
        }
        times.rename_ms = at.elapsed().as_millis() as u64;
    }
    let at = std::time::Instant::now();
    let request = n42_engine_types::direct_build::BuildOnOwnRequest {
        parent,
        parent_execution: n42_engine_types::direct_build::ParentExecution::Ready(built),
        attributes,
        before_pull: None,
    };
    // `spawn_ms` is the hop onto the blocking pool. Named because it was the
    // last unnamed piece of the request-to-start road, and because a blocking
    // pool with every thread busy is somewhere a leader's build can wait with
    // nothing saying so.
    let handle = tokio::task::spawn_blocking(move || builder.build_on_own(request));
    times.spawn_ms = at.elapsed().as_millis() as u64;
    let payload = handle.await.map_err(|err| format!("build task: {err}"))??;
    times.build_ms = at.elapsed().as_millis() as u64;
    Ok((payload, times, chain, want_hashes))
}

/// `N42_BUILD_START_ASYNC=1` (plan v6, the seal gap's first term): the
/// queue's hand-off of an own block -- the fold of its nonces and the
/// partition of the build's taken list -- runs on the queue's own pool
/// (`TxQueue::forget_mined_parallel`) instead of on one thread. A chained
/// build's first pull waits for that hand-off, and it was all of the
/// 19-21 ms before the build's parallel step (loop239: `queue_ms` 19-21
/// against `par_start_ms` 19-21; `start_handoff_ms` on the build's line
/// now says so directly). Off by default.
fn build_start_async() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_BUILD_START_ASYNC", false))
}

/// An own block's hand-off ends: the block's transactions held until the
/// chain settles its height, and the next build's selector told it may go
/// (`done`, which it waits on as `start_handoff_ms`). By default the hold
/// comes first. With `N42_HANDOFF_DONE_FIRST=1` the selector is told first:
/// the one thing it reads of the hold -- the block named as the hand-off's
/// (`TxQueue::mark_handed_block`, what a plan prepared ahead is accepted
/// against) -- is set before the signal, and the hold itself (an eviction of
/// a 200,000-transaction block on every hold once the pruner falls behind)
/// runs after it. The hold's times go to the next build's line.
fn hold_and_signal(
    queue: &n42_tx_queue::TxQueue<n42_engine_types::N42PooledTransaction>,
    number: u64,
    sealed_hash: alloy_primitives::B256,
    transactions: Vec<std::sync::Arc<reth_transaction_pool::ValidPoolTransaction<n42_engine_types::N42PooledTransaction>>>,
    done: &std::sync::mpsc::SyncSender<()>,
) {
    let times = if n42_tx_queue::handoff_done_first() {
        queue.mark_handed_block(sealed_hash);
        let _ = done.send(());
        queue.hold_own_block_timed(number, sealed_hash, transactions)
    } else {
        let times = queue.hold_own_block_timed(number, sealed_hash, transactions);
        let _ = done.send(());
        times
    };
    n42_engine_types::frame_blocks::note_handoff_hold(times.hold_us, times.evict_free_us);
}

/// `N42_BUILD_ON_OUTPUT=1`: a build on an own block starts at the parent's
/// seal instead of at its `StateReady` (plan v6 attempt J). Off by default.
fn build_on_output() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_BUILD_ON_OUTPUT", false))
}

/// `N42_TENURE_FIRST_ON_OUTPUT=1` (defect 18b, `docs/FLEET7_PLAN_V4.md`
/// 7.13): a build request on a sealed parent this node did not build is served
/// on the parent's published follower output ([`build_on_published_output`])
/// instead of being refused. The validator sends such a request for the first
/// build of its tenure. Off by default.
fn tenure_first_on_output() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_TENURE_FIRST_ON_OUTPUT", false))
}

/// How long the first build of a tenure waits for this node's follower
/// execution of the parent to publish its output. The execution runs beside
/// the vote and ends ~80-160 ms after it on a full block; a parent not
/// executed by then is refused, and the leader builds the ordinary way.
const PUBLISHED_OUTPUT_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

/// The first build of a tenure: the next block on a peer's block this node
/// executed as a follower (`N42_TENURE_FIRST_ON_OUTPUT`).
///
/// The new leader's engine may not hold the parent yet -- a follower's
/// import runs behind its votes -- and the forkchoice the ordinary path
/// starts its build with is answered SYNCING until it does (loop251: 5.3-9.1 s
/// at every tenure handover, the view timing out). This node has already
/// executed the parent, though: its import published the output for the
/// child's check (`follower_import::publish_parent_output`). The build reads
/// that output (and any unimported ancestors' outputs) laid over the chain's
/// state at the nearest ancestor below them -- the follower's own overlay --
/// and the header's parent fields come from the follower's filed execution
/// fields under the parent's sealed hash, as for any parent.
///
/// The queue learns of the parent's transactions from its bundle: every
/// account in it whose nonce moved has its lane cut below its post-state
/// nonce (the follower's own hand-off, which follows, finds nothing left),
/// and the cut transactions are held until the chain settles the height.
async fn build_on_published_output(
    builder: std::sync::Arc<dyn n42_engine_types::direct_build::DirectBuilder>,
    header: n42_header::N42Header,
    attributes: alloy_rpc_types_engine::PayloadAttributes,
    chain: Option<raw_engine::ChainHint>,
    want_hashes: bool,
    mut times: BuildOnOwnTimes,
) -> Result<(N42BuiltPayload, BuildOnOwnTimes, Option<raw_engine::ChainHint>, bool), String> {
    times.on_output = true;
    let at = std::time::Instant::now();
    let sealed_hash = header.hash_slow();
    let number = header.number;
    let ancestry = tokio::task::spawn_blocking(move || {
        crate::follower_import::published_ancestry(sealed_hash, PUBLISHED_OUTPUT_WAIT)
    })
    .await
    .map_err(|err| format!("published output lookup: {err}"))?
    .map_err(|why| {
        info!(target: "n42.payload_serve", number, parent = ?sealed_hash, why, "first build of the tenure not on the parent's published output");
        format!("unknown build: no published output for the parent ({why})")
    })?;
    times.find_ms = at.elapsed().as_millis() as u64;
    info!(
        target: "n42.payload_serve",
        number,
        parent = ?sealed_hash,
        waited_ms = ancestry.waited.as_millis() as u64,
        depth = ancestry.executed.len(),
        anchor = ?ancestry.anchor,
        "first build of the tenure on the parent's published output"
    );
    let (hand_off, before_pull) = match n42_tx_queue::global::<n42_engine_types::N42PooledTransaction>() {
        Some(queue) => {
            let (done, handed) = std::sync::mpsc::sync_channel::<()>(1);
            let output = std::sync::Arc::clone(&ancestry.output);
            let task = tokio::task::spawn_blocking(move || {
                let at = std::time::Instant::now();
                let mined = output.state.state.iter().filter_map(|(sender, account)| {
                    account.info.as_ref().filter(|info| info.nonce > 0).map(|info| (*sender, info.nonce - 1))
                });
                let removed = queue.remove_mined_batch_collecting(mined);
                let forgotten = removed.len();
                hold_and_signal(&queue, number, sealed_hash, removed, &done);
                info!(
                    target: "n42.payload_serve",
                    number,
                    forgotten,
                    queue_ms = at.elapsed().as_millis() as u64,
                    "the parent's transactions taken out of the queue from its published bundle"
                );
                at.elapsed().as_millis() as u64
            });
            (Some(task), Some(handed))
        }
        None => (None, None),
    };
    let parent = reth_primitives_traits::SealedHeader::new(header, sealed_hash);
    let at = std::time::Instant::now();
    let request = n42_engine_types::direct_build::BuildOnOwnRequest {
        parent,
        parent_execution: n42_engine_types::direct_build::ParentExecution::Published {
            parent_hash: sealed_hash,
            executed: ancestry.executed,
            anchor: ancestry.anchor,
        },
        attributes,
        before_pull,
    };
    let handle = tokio::task::spawn_blocking(move || builder.build_on_own(request));
    times.spawn_ms = at.elapsed().as_millis() as u64;
    let payload = handle.await.map_err(|err| format!("build task: {err}"));
    times.build_ms = at.elapsed().as_millis() as u64;
    if let Some(task) = hand_off
        && let Ok(queue_ms) = task.await
    {
        times.queue_ms = queue_ms;
    }
    Ok((payload??, times, chain, want_hashes))
}

/// [`build_on_own_block`] started at the parent's seal (`N42_BUILD_ON_OUTPUT`).
///
/// The chained request arrives a few ms after the parent's early seal, and
/// the parent's finish then still has 15-19 ms to go before its post-state
/// is filed (`state_ready_ms`, the ~147,000 reverts appended), which the
/// ordinary path waited out (`find_ms` 15-20 on chained builds, loop223)
/// before the queue's hand-off (`queue_ms` 13-16) and only then the build.
/// Here the parent is found at its seal without waiting, the hand-off runs
/// on a thread of its own, and the build starts at once: it waits for the
/// parent's output where it opens its state (`opener_on_sealed_parent`, the
/// same overlay on the same output) and for the hand-off before its first
/// pull, so the queue's order is the ordinary path's. The build's root
/// still stands on the parent's installed tree: its finish waits for that
/// behind its own seal, as before.
async fn build_on_sealed_output(
    reuse: &OwnBlockReuse,
    builder: std::sync::Arc<dyn n42_engine_types::direct_build::DirectBuilder>,
    header: n42_header::N42Header,
    attributes: alloy_rpc_types_engine::PayloadAttributes,
    chain: Option<raw_engine::ChainHint>,
    want_hashes: bool,
    mut times: BuildOnOwnTimes,
) -> Result<(N42BuiltPayload, BuildOnOwnTimes, Option<raw_engine::ChainHint>, bool), String> {
    use n42_engine_types::built_executions::{find_kept_sealed_key, stage_of, BuildKey, Stage};
    times.on_output = true;
    let at = std::time::Instant::now();
    // By the sealed header's seal-invariant fields too: the build found here
    // is the parent the next block builds on, whose tree is filed under the
    // sealed hash and whose take the queue forgets -- a sibling with the
    // same fields would put its post-state under this block.
    let (built_hash, block, _) = find_kept_sealed_key(BuildKey::of_sealed(&header)).ok_or("unknown build")?;
    times.find_ms = at.elapsed().as_millis() as u64;
    let sealed_hash = header.hash_slow();
    let parent = reth_primitives_traits::SealedHeader::new(header, sealed_hash);
    // The parent's transactions leave the build's taken list, held until the
    // chain settles the height -- the ordinary path's bookkeeping, beside the
    // build rather than ahead of it; the build's pull waits for `handed`.
    let (hand_off, before_pull) = match n42_tx_queue::global::<n42_engine_types::N42PooledTransaction>() {
        Some(queue) => {
            let (done, handed) = std::sync::mpsc::sync_channel::<()>(1);
            let task = tokio::task::spawn_blocking(move || {
                let at = std::time::Instant::now();
                let txs = block.body().transactions().count();
                // `N42_PLAN_AHEAD_BODY=1`: a block its builder sealed as its
                // whole take is forgotten in O(1); anything else, or a take
                // that does not match, by the full hand-off.
                let whole = n42_engine_types::frame_blocks::take_whole_take(built_hash)
                    .filter(|take| take.parent == block.header().parent_hash && take.len == txs)
                    .and_then(|take| queue.forget_whole_take(take.parent, take.len, &take.checks));
                let (dropped, forget) = if let Some(whole) = whole {
                    whole
                } else if build_start_async() {
                    let (body, senders): (&[_], &[_]) = (&block.body().transactions, block.senders());
                    queue.forget_mined_parallel(block.header().parent_hash, body.len().min(senders.len()), |i| {
                        (senders[i], alloy_consensus::Transaction::nonce(&body[i]))
                    })
                } else {
                    let mined = block
                        .transactions_with_sender()
                        .map(|(sender, tx)| (*sender, alloy_consensus::Transaction::nonce(tx)));
                    queue.forget_mined_timed(block.header().parent_hash, mined)
                };
                info!(
                    target: "n42.payload_serve",
                    number = block.number(),
                    txs,
                    forgotten = dropped.len(),
                    parent = ?block.header().parent_hash,
                    "own block's transactions forgotten by the queue beside the build"
                );
                hold_and_signal(&queue, block.number(), sealed_hash, dropped, &done);
                (at.elapsed().as_millis() as u64, forget)
            });
            (Some(task), Some(handed))
        }
        None => (None, None),
    };
    if let Some(qmdb) = &reuse.qmdb {
        let at = std::time::Instant::now();
        // As the ordinary path: a parent still behind its seal has filed no
        // tree yet, and its successor's finish renames it when it needs it.
        let finishing = matches!(stage_of(built_hash), Some(Stage::Sealed | Stage::StateReady));
        if !finishing && qmdb.root_of(&built_hash).is_some() {
            n42_engine_types::chain_alias::rename(qmdb, built_hash, sealed_hash)
                .map_err(|err| format!("qmdb rename: {err}"))?;
        }
        times.rename_ms = at.elapsed().as_millis() as u64;
    }
    let at = std::time::Instant::now();
    let request = n42_engine_types::direct_build::BuildOnOwnRequest {
        parent,
        parent_execution: n42_engine_types::direct_build::ParentExecution::Sealed { built_hash },
        attributes,
        before_pull,
    };
    let handle = tokio::task::spawn_blocking(move || builder.build_on_own(request));
    times.spawn_ms = at.elapsed().as_millis() as u64;
    let payload = handle.await.map_err(|err| format!("build task: {err}"));
    times.build_ms = at.elapsed().as_millis() as u64;
    // The hand-off ended before the build pulled; its times are for the line.
    if let Some(task) = hand_off
        && let Ok((queue_ms, forget)) = task.await
    {
        times.queue_ms = queue_ms;
        times.queue_fold_us = forget.fold_us;
        times.queue_lock_us = forget.lock_us;
        times.queue_partition_us = forget.partition_us;
        times.queue_whole = forget.whole;
        times.queue_taken_len = forget.taken_len;
        times.queue_first_miss = forget.first_miss;
    }
    Ok((payload??, times, chain, want_hashes))
}

/// Writes a built payload in the channel's answer shape (status 1, the
/// block's RLP, the requests, the access list); returns the block's size and
/// how long the encoding took.
/// [`push_built_payload`] with the block's transaction hashes appended, for
/// a caller that will build a compact body out of them
/// (`request::GET_PAYLOAD_HASHED`, `BUILD_ON_OWN`'s hash tail).
///
/// The hashes are the ones already cached on the transactions the builder
/// selected -- `tx_hash()` is a read, not a keccak -- so this is 32 bytes a
/// transaction copied, against a keccak over the block's 26 MB if the
/// caller had to find them for itself on its proposal path.
fn push_built_payload_hashed(
    out: &mut Vec<u8>,
    payload: &N42BuiltPayload,
    with_hashes: bool,
) -> std::io::Result<(usize, std::time::Duration)> {
    let answer = push_built_payload(out, payload)?;
    if with_hashes {
        use alloy_consensus::transaction::TxHashRef as _;
        let transactions = &payload.block().body().transactions;
        // A block built from whole frames (`N42_FRAME_BLOCKS=1`): marker 2,
        // the hashes as ever and the frame layout after them, for the frame
        // description (`n42_h2_consensus::encode_compact_frame_body`).
        let layout = n42_engine_types::frame_blocks::active()
            .then(|| n42_engine_types::frame_blocks::layout_by_root(&payload.block().header().transactions_root))
            .flatten()
            .filter(|layout| !layout.is_empty());
        out.push(if layout.is_some() { 2 } else { 1 });
        out.extend_from_slice(&frame_count(transactions.len(), 32)?);
        for tx in transactions {
            out.extend_from_slice(tx.tx_hash().as_slice());
        }
        if let Some(layout) = layout {
            out.extend_from_slice(&frame_count(layout.len(), 36)?);
            for (id, count) in &layout {
                out.extend_from_slice(id.as_slice());
                out.extend_from_slice(&count.to_le_bytes());
            }
        }
    }
    Ok(answer)
}

/// Whether the built block holds a blob transaction, which the compact
/// answer cannot describe (the proposer would need its sidecar).
fn has_blob_transactions(payload: &N42BuiltPayload) -> bool {
    use alloy_consensus::Typed2718 as _;
    payload.block().body().transactions.iter().any(|tx| tx.is_eip4844())
}

/// The block without its transactions, as a [`raw_engine::reply::COMPACT_BUILT`]
/// frame: the header, the withdrawals, the requests and access list, the
/// transaction hashes (cached on the transactions: a read, not a keccak) and
/// the frame layout. Nothing of the transactions is encoded. Returns the
/// encoded answer's size, how long it took, and whether the hash list was
/// left out.
///
/// With `layout_only` (the request's mark, `N42_ANSWER_LAYOUT_ONLY`) and a
/// non-empty frame layout that sums to the block's transaction count, the
/// hash list is empty and the hash vector is not computed at all; a block
/// without such a layout gets its hashes as ever.
fn push_compact_answer(
    out: &mut Vec<u8>,
    payload: &N42BuiltPayload,
    layout_only: bool,
) -> std::io::Result<(usize, std::time::Duration, bool)> {
    use alloy_consensus::transaction::TxHashRef as _;
    let encode_at = std::time::Instant::now();
    let block = payload.block();
    let transactions = &block.body().transactions;
    let frame_layout = n42_engine_types::frame_blocks::active()
        .then(|| n42_engine_types::frame_blocks::layout_by_root(&block.header().transactions_root))
        .flatten()
        .filter(|layout| !layout.is_empty())
        .unwrap_or_default();
    let covered = layout_only
        && !frame_layout.is_empty()
        && frame_layout.iter().map(|(_, count)| *count as usize).sum::<usize>() == transactions.len();
    let answer = raw_engine::CompactAnswer {
        header: block.header().clone(),
        tx_count: transactions.len() as u32,
        withdrawals: block.body().withdrawals.clone().map(|w| w.to_vec()).unwrap_or_default(),
        requests: payload.requests().map(|requests| requests.take()),
        block_access_list: payload.block_access_list().cloned(),
        tx_hashes: if covered { Vec::new() } else { transactions.iter().map(|tx| *tx.tx_hash()).collect() },
        frame_layout,
    };
    let encoded = raw_engine::encode_compact_answer(&answer);
    out.reserve(encoded.len() + 5);
    out.push(raw_engine::reply::COMPACT_BUILT);
    out.extend_from_slice(&frame_len(encoded.len())?);
    out.extend_from_slice(&encoded);
    Ok((encoded.len(), encode_at.elapsed(), covered))
}

/// The body of a block this node built, by its sealed header
/// (`request::OWN_BODY`): the build is found by the fields a seal cannot
/// change, among the kept builds and the ones the own import already took,
/// else among the sealed blocks the import registered; its block RLP is
/// returned (the *built* header in it). An `Err` is the message sent back.
async fn own_block_body(frame: &[u8]) -> Result<Vec<u8>, String> {
    use alloy_rlp::Decodable;
    let header = n42_header::N42Header::decode(&mut &frame[..]).map_err(|e| format!("header: {e}"))?;
    if header.block_access_list_hash.is_some() {
        return Err("unknown build: block access list".to_owned());
    }
    let sealed_hash = header.hash_slow();
    tokio::task::spawn_blocking(move || {
        if let Some((_, block, _)) = n42_engine_types::built_executions::find_kept_sealed_key(n42_engine_types::built_executions::BuildKey::of_sealed(&header)) {
            return Ok(encode_block_parallel(block.sealed_block()));
        }
        n42_engine_types::built_executions::find_sealed(sealed_hash)
            .map(|block| encode_block_parallel(&block))
            .ok_or_else(|| "unknown build".to_owned())
    })
    .await
    .map_err(|err| format!("own body task: {err}"))?
}

fn push_built_payload(out: &mut Vec<u8>, payload: &N42BuiltPayload) -> std::io::Result<(usize, std::time::Duration)> {
    let encode_at = std::time::Instant::now();
    let (block, listed) = encode_block_parallel_keeping_transactions(payload.block());
    remember_listed(payload.block().hash(), listed);
    let encoded = encode_at.elapsed();
    out.reserve(block.len() + 64);
    out.push(1);
    out.extend_from_slice(&frame_len(block.len())?);
    out.extend_from_slice(&block);
    match payload.requests() {
        Some(requests) => {
            let requests = requests.take();
            out.push(1);
            out.extend_from_slice(&frame_len(requests.len())?);
            for request in &requests {
                out.extend_from_slice(&frame_len(request.len())?);
                out.extend_from_slice(request);
            }
        }
        None => out.push(0),
    }
    match payload.block_access_list() {
        Some(bal) => {
            out.push(1);
            out.extend_from_slice(&frame_len(bal.len())?);
            out.extend_from_slice(bal);
        }
        None => out.push(0),
    }
    Ok((block.len(), encoded))
}

/// The sealed header a payload describes, given the build it came from: the
/// payload's fields where the seal may have touched them, the build's where it
/// cannot. `None` if the shapes disagree; the caller checks the hash.
#[allow(clippy::suspicious_operation_groupings)] // the comparison is intentional
fn sealed_header_from_fields(
    data: &alloy_rpc_types_engine::ExecutionData,
    built: &n42_header::N42Header,
) -> Option<reth_primitives_traits::SealedHeader<n42_header::N42Header>> {
    let v1 = data.payload.as_v1();
    if v1.block_number != built.number || v1.parent_hash != built.parent_hash {
        return None;
    }
    let mut header = built.clone();
    header.beneficiary = v1.fee_recipient;
    header.state_root = v1.state_root;
    header.receipts_root = v1.receipts_root;
    header.logs_bloom = v1.logs_bloom;
    header.mix_hash = v1.prev_randao;
    header.gas_limit = v1.gas_limit;
    header.gas_used = v1.gas_used;
    header.timestamp = v1.timestamp;
    header.extra_data = v1.extra_data.clone();
    header.base_fee_per_gas = Some(v1.base_fee_per_gas.try_into().ok()?);
    // The fields gov5's profile is free to leave in either of two shapes --
    // the same candidates the engine's own conversion tries, a few dozen
    // header hashes at most.
    let expected = data.payload.block_hash();
    let withdrawals_roots: Vec<Option<B256>> = match (built.withdrawals_root, data.payload.as_v2()) {
        (Some(root), Some(v2)) => {
            let rewards = n42_h2_consensus::withdrawals_to_rewards(v2.withdrawals.as_slice());
            vec![Some(root), Some(n42_h2_consensus::gov5_rewards_root(rewards))]
        }
        (root, _) => vec![root],
    };
    // EIP-7685's hash on both sides: the builder's own.
    let requests_hashes: Vec<Option<B256>> = vec![built.requests_hash];
    for ommers_hash in [built.ommers_hash, B256::ZERO, alloy_consensus::EMPTY_OMMER_ROOT_HASH] {
        for difficulty in [built.difficulty, alloy_primitives::U256::ZERO, alloy_primitives::U256::from(1)] {
            for withdrawals_root in &withdrawals_roots {
                for requests_hash in &requests_hashes {
                    header.ommers_hash = ommers_hash;
                    header.difficulty = difficulty;
                    header.withdrawals_root = *withdrawals_root;
                    header.requests_hash = *requests_hash;
                    if header.hash_slow() == expected {
                        return Some(reth_primitives_traits::SealedHeader::new(header, expected));
                    }
                }
            }
        }
    }
    None
}

/// Whether the validators build on seal (`N42_BUILD_ON_SEAL`, the same
/// variable the validator reads; the fleet launcher sets it for both). It
/// decides whether the header-only import may take the build out of the
/// registry or must leave it for the `BUILD_ON_OWN` racing it.
fn build_on_seal() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_BUILD_ON_SEAL", false))
}

/// `N42_RAW_SHARED_DECODE`, read once.
fn raw_shared_decode() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_RAW_SHARED_DECODE").is_ok_and(|v| v == "1"))
}

/// What a compact body's assembly refused with: the assembler's own verdict,
/// or something this side said before it ever got there.
enum CompactRefusal {
    Refused(CompactBodyError),
    Said(String),
}

impl std::fmt::Display for CompactRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(err) => write!(f, "{err}"),
            Self::Said(message) => f.write_str(message),
        }
    }
}

/// The largest miss worth asking for, as one part in `N42_COMPACT_BODY_FILL`
/// of the block: 2 by default, so up to half a block is fetched by index.
///
/// Above it the fill approaches the whole body's size and no longer pays for
/// a round trip and a second assembly; below it a fill is tens of kilobytes
/// against 26 megabytes (loop195: a median miss of 448 transactions of
/// 163,000, a p90 of ~7,000).
fn fill_share() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| {
        std::env::var("N42_COMPACT_BODY_FILL")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|n: &usize| *n > 0)
            .unwrap_or(2)
    })
}

/// How long a compact body waits for this node's ingest to land a
/// transaction it named and the queue did not have: `N42_COMPACT_BODY_WAIT`
/// in milliseconds, 20 by default.
///
/// The ingest runs a few milliseconds behind the leader's block at worst --
/// the flood sends every transaction to every node -- so the wait is there
/// for that gap and not for a transaction that was never sent here. Waiting
/// longer than a view is worse than falling back: the fallback costs the
/// ordinary road, the wait costs the vote.
fn miss_wait() -> std::time::Duration {
    static WAIT: std::sync::OnceLock<std::time::Duration> = std::sync::OnceLock::new();
    *WAIT.get_or_init(|| {
        std::time::Duration::from_millis(
            n42_env::parse("N42_COMPACT_BODY_WAIT", 20),
        )
    })
}

/// `N42_PAYLOAD_SERVE_FRESH_BUFFERS`, read once.
fn fresh_buffers() -> bool {
    static FRESH: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FRESH.get_or_init(|| n42_env::flag("N42_PAYLOAD_SERVE_FRESH_BUFFERS", false))
}

/// Puts the block by description's transaction list into its payload, once
/// the copy running beside the import has finished; nothing to do on every
/// other road. A copy that failed leaves the list empty, and the engine's
/// own pass then refuses the payload rather than executing an empty block
/// under the header: logged, because the direct import has already answered.
async fn complete_listing(
    data: &mut alloy_rpc_types_engine::ExecutionData,
    raw_transactions: &mut Vec<alloy_primitives::Bytes>,
    listing: &mut Option<tokio::task::JoinHandle<Vec<alloy_primitives::Bytes>>>,
    number: u64,
    // Whether anything reads `raw_transactions` after this: not once the
    // direct import has landed, which has the block's hashes already. The
    // copy is 163,000 `Bytes` clones (each an allocation, the first time a
    // `Vec`-backed one is shared) and as many releases when both are freed.
    keep_raw: bool,
) {
    let Some(pending) = listing.take() else { return };
    let waited_at = std::time::Instant::now();
    match pending.await {
        Ok(list) => {
            if keep_raw {
                raw_transactions.clone_from(&list);
            }
            data.payload.as_v1_mut().transactions = list;
        }
        Err(err) => warn!(target: "n42.payload_serve", number, %err, "the described block's payload list was not copied out"),
    }
    let waited_ms = waited_at.elapsed().as_millis() as u64;
    if waited_ms > 0 {
        debug!(target: "n42.payload_serve", number, waited_ms, "waited for the described block's payload list");
    }
}

/// Imports one block the validator handed over, whatever request carried it.
///
/// `data` is the payload the engine's own pass takes; `converted` is the
/// block itself when the caller already has it -- which the foreign-body
/// request does, because it decoded the body straight into one and there is
/// nothing left for `convert_payload_to_block` to do. Everything after that
/// point is the same for both: the direct import, the check answered ahead
/// of the execution, the queue and pool bookkeeping, and the engine's pass.
///
/// Writes the answer on `stream` itself, since under deferred execution the
/// check goes out before the verdict does.
#[allow(clippy::too_many_arguments)]
async fn import_for_validator<T>(
    stream: &mut TcpStream,
    out: &mut Vec<u8>,
    engine: &ConsensusEngineHandle<T>,
    reuse: Option<&OwnBlockReuse>,
    data: alloy_rpc_types_engine::ExecutionData,
    pre_converted: Option<crate::follower_import::ForeignBlock>,
    // The senders the caller already has: the compact body road's, out of
    // this node's queue. `None` and the import recovers them as it always
    // did.
    pre_senders: Option<Vec<alloy_primitives::Address>>,
    // The block by description's payload list (`N42_BLOCK_BY_DESCRIPTION`):
    // `data` then lists no transactions, and they are copied out of the
    // encoded chunks beside the import and put back before the engine's own
    // pass -- the only reader of the list.
    payload_list: Option<n42_engine_types::engine_validator::PayloadList>,
    started: std::time::Instant,
    decoded: std::time::Duration,
    mut road: crate::follower_import::VoteRoad,
    // `request::HOLD_EXECUTION`: the execution waits for the validator's
    // release byte after the CHECKED frame.
    hold: bool,
    // `N42_IMPORT_ONCE`: this request owns the block's import on this
    // execution layer; every other key's request for it waits on what this
    // one says (the check, the final status).
    once: Option<&crate::import_once::Owner>,
) -> std::io::Result<()>
where
    T: PayloadTypes<BuiltPayload = N42BuiltPayload, ExecutionData = alloy_rpc_types_engine::ExecutionData> + 'static,
{
    let mut data = data;
    let number = data.payload.block_number();
    let txs = match (&payload_list, &pre_converted) {
        (Some(_), Some(block)) => block.tx_count(),
        _ => data.payload.as_v1().transactions.len(),
    };
    // Copied on the blocking pool while the import runs; joined where the
    // list is first read.
    let mut listing = payload_list.map(|list| tokio::task::spawn_blocking(move || list.copy_out()));
    // One of ours, sealed: hand the engine the build's execution
    // first, and the newPayload below finds the block known.
    //
    // Timed on its own (`reuse_ms`): a foreign block pays this check too, and
    // it is a round trip to the blocking pool before the vote road's own
    // hand-off has even been made.
    let reuse_at = std::time::Instant::now();
    // Not on the described road: its payload has no list yet, and a
    // compact body is never one of this node's own builds (those arrive as
    // `request::OWN_BLOCK`).
    // `N42_STATE_READY_WITHOUT_MERGE`: an own block answered before its
    // executed insert went in. The import waits for that insert and then
    // hands the engine the payload, which finds the block already held,
    // instead of executing the block a second time here.
    let inserted_behind_answer = wait_for_own_insert(data.payload.block_hash()).await;
    let reused = inserted_behind_answer
        || match reuse.filter(|_| listing.is_none()) {
            Some(reuse) => reuse_own_build::<T>(reuse, &data, once.is_some()).await.is_some(),
            None => false,
        };
    if reused && once.is_some() {
        crate::import_once::note_own_from_build();
    }
    road.reuse_us = reuse_at.elapsed().as_micros() as u64;
    // Everything copied between that check and the hand-off below is
    // `prepare_ms` in the vote road's line.
    let prepare_at = std::time::Instant::now();
    // The transactions' bytes, kept for the prune below; the
    // payload itself goes to the engine.
    let mut raw_transactions = data.payload.as_v1().transactions.clone();
    let probe = reuse.and_then(|r| r.exec_probe.clone()).filter(|_| !reused && txs > 10_000 && listing.is_none());
    let probe_data = probe.as_ref().map(|_| data.clone());
    // Another node's block: executed here and handed to the
    // engine as executed, when configured. Any failure logs
    // and leaves the block to the engine's own path.
    let mut direct_ms: Option<[u64; 26]> = None;
    // The block's transaction hashes, known once the direct
    // import converted the payload: the prune below then
    // needs no keccak over the raw bytes.
    let mut mined_hashes: Option<Vec<B256>> = None;
    // The sealed block being copied for the engine's own conversion, on a
    // worker thread; awaited before the pass that reads it.
    let mut remembering: Option<tokio::task::JoinHandle<()>> = None;
    if let Some(reuse) = reuse.filter(|r| !reused && r.import_foreign.is_some()) {
        let import = reuse.import_foreign.clone().expect("checked");
        let validator = reuse.validator.clone();
        let inserts = reuse.inserts.clone();
        // The block, when the caller decoded it from a body
        // (`request::FOREIGN_BODY`); otherwise the payload, converted on the
        // worker thread as before.
        let pre = pre_converted;
        let pre_senders = pre.is_some().then_some(pre_senders).flatten();
        let payload = pre.is_none().then(|| data.clone());
        let started = std::time::Instant::now();
        // Under deferred execution the import says when the
        // block is checked, and the validator hears it on a
        // CHECKED frame before the import's answer.
        let (checked_tx, checked_rx) = tokio::sync::oneshot::channel::<()>();
        // A held execution (`request::HOLD_EXECUTION`): registered before the
        // import starts, released by the validator's byte after the CHECKED
        // frame. Dropped unsent -- no CHECKED went out, so no byte comes --
        // and an execution that reached its hold ends instead of waiting.
        let held_hash = data.payload.block_hash();
        let mut release = hold.then(|| crate::follower_import::hold_execution(held_hash));
        // The hold is forgotten when the import ends, whichever way this
        // function returns: an early `?` on the connection used to leave it.
        let hold_guard = hold.then(|| crate::follower_import::HoldGuard::new(held_hash));
        let mut dropped = false;
        road.prepare_us = prepare_at.elapsed().as_micros() as u64;
        // The hand-off itself: what the blocking pool costs before the import
        // runs is `dispatch_ms`, and nothing on the road can shorten it from
        // this side.
        let spawned = std::time::Instant::now();
        let handed = tokio::task::spawn_blocking(move || {
            let _hold_guard = hold_guard;
            let mut road = road;
            road.dispatch_us = spawned.elapsed().as_micros() as u64;
            let convert_at = std::time::Instant::now();
            let sealed = match (pre, payload) {
                (Some(sealed), _) => sealed,
                (None, Some(payload)) => <n42_engine_types::engine_validator::N42EngineValidator<n42_header::N42ChainSpec> as reth_engine_primitives::PayloadValidator<T>>::convert_payload_to_block(&validator, payload)
                    .map_err(|err| format!("conversion: {err}"))?
                    .into(),
                (None, None) => return Err("no block and no payload to import".to_string()),
            };
            road.convert_us = convert_at.elapsed().as_micros() as u64;
            // The hand-off and the conversion together, so this stays the
            // `convert_ms` the direct-import line has always reported; the
            // vote road's line names the two apart.
            let converted = (road.dispatch_us + road.convert_us) / 1000;
            // The block the engine's own conversion takes instead of decoding
            // 163,000 transactions again is filed below, from the executed
            // block's `Arc` on a worker thread -- not here, where the clone
            // was on the vote road itself.
            let (executed, phases) = import(sealed, pre_senders, Some(checked_tx), road)?;
            Ok::<_, String>((executed, phases, converted))
        });
        tokio::pin!(handed);
        let mut finished = None;
        tokio::select! {
            checked = checked_rx => {
                if checked.is_ok() {
                    // The other keys' requests for this block vote now too.
                    if let Some(once) = once {
                        once.checked();
                    }
                    let frame = checked_frame(data.payload.block_hash())?;
                    stream.write_all(&frame).await?;
                    info!(
                        target: "n42.payload_serve",
                        number,
                        txs,
                        checked_ms = started.elapsed().as_millis() as u64,
                        // The vote road's `total_ms` ends where the import
                        // released the check; this ends where the frame is on
                        // the wire, so the two together name the wake-up and
                        // the write as well.
                        released_ms = road.started.elapsed().as_millis() as u64,
                        held = release.is_some(),
                        "checked: answered before the execution"
                    );
                    // Held: the validator answers the CHECKED frame with one
                    // byte once it has a slot for the block (or has dropped
                    // it). Read beside the import, which may end first on an
                    // error of its own; the byte is read either way, so the
                    // connection stays in step.
                    if let Some(release) = release.take() {
                        let byte = tokio::select! {
                            byte = stream.read_u8() => byte?,
                            done = &mut handed => {
                                finished = Some(done);
                                stream.read_u8().await?
                            }
                        };
                        dropped = byte != raw_engine::release::EXECUTE;
                        let _ = release.send(!dropped);
                    }
                }
                // No CHECKED frame, no byte: an execution waiting on its
                // hold ends now.
                drop(release.take());
            }
            done = &mut handed => finished = Some(done),
        }
        drop(release.take());
        let handed = match finished {
            Some(done) => done,
            None => handed.await,
        }
        .map_err(|err| err.to_string())
        .and_then(|r| r);
        if hold {
            crate::follower_import::forget_hold(held_hash);
        }
        if dropped {
            // Never canonical (a sibling was committed at its height):
            // nothing was executed, nothing goes to the engine, and the
            // assembled block and its senders are freed here.
            let message = crate::follower_import::HELD_DROPPED;
            debug!(target: "n42.payload_serve", number, "held import dropped by the validator before its execution");
            out.clear();
            out.push(raw_engine::reply::ERROR);
            out.extend_from_slice(&frame_len(message.len())?);
            out.extend_from_slice(message.as_bytes());
            stream.write_all(&out[..]).await?;
            return Ok(());
        }
        match handed {
            Ok((executed, phases, converted)) => {
                // The block the engine's own pass takes instead of decoding
                // the payload again, copied from the executed block on a
                // worker thread and awaited just before that pass. It used to
                // be cloned ahead of the import, on the vote road: 14 ms to
                // copy a 163,000-transaction block and 3 more to free the one
                // `remember_sealed` evicts, of a road whose whole median was
                // 186-200 ms (`bench_vote_road_copies`, loop190). Nothing
                // reads it before the pass below, which is an insert and the
                // queue's bookkeeping away; the fast answer has taken the
                // block from this same `Arc` since b14304a73.
                let block = std::sync::Arc::clone(&executed.recovered_block);
                remembering = Some(tokio::task::spawn_blocking(move || {
                    n42_engine_types::built_executions::remember_sealed(block.hash(), block.sealed_block().clone());
                }));
                let handed_at = std::time::Instant::now();
                // The block's transactions leave the queue now, not
                // when the canonical pruner gets to them: a build
                // ahead starts the moment this import returns and
                // would otherwise take them again (87,800 stale
                // transactions in one build, round 38).
                // `N42_QUEUE_WORK_OFFLOAD=1`: the queue's and the
                // pool's bookkeeping goes to a worker thread holding
                // the block, because the two walks of a 163,000-
                // transaction block (one for the mined senders and
                // nonces, one for the hashes) sit on the vote's path
                // and nothing reads their result before the answer.
                // Off by default: it also delays the queue's removal
                // by those walks, and a build ahead that starts before
                // the removal takes the mined transactions again
                // (87,800 stale ones in one build, round 38).
                let queue_offloaded = queue_work_offload();
                if let Some(queue) = n42_tx_queue::global::<n42_engine_types::N42PooledTransaction>() {
                    if queue_offloaded {
                        let block = std::sync::Arc::clone(&executed.recovered_block);
                        let prune = reuse.prune_pool.clone();
                        tokio::task::spawn_blocking(move || {
                            let at = std::time::Instant::now();
                            let mined: Vec<(alloy_primitives::Address, u64)> = block
                                .transactions_with_sender()
                                .map(|(sender, tx)| (*sender, alloy_consensus::Transaction::nonce(tx)))
                                .collect();
                            let (number, hash) = (block.number(), block.hash());
                            let removed = queue.remove_mined_batch_collecting(mined);
                            // Held until the chain settles the height (round 43).
                            queue.hold_own_block(number, hash, removed);
                            let count = block.body().transactions().count();
                            if let Some(prune) = prune {
                                prune(block.body().transactions().map(|tx| *tx.tx_hash()).collect());
                            }
                            if count > 10_000 {
                                info!(
                                    target: "n42.payload_serve",
                                    number,
                                    count,
                                    queue_ms = at.elapsed().as_millis() as u64,
                                    "imported block's transactions taken out of the queue and the pool"
                                );
                            }
                        });
                    } else {
                        let mined: Vec<(alloy_primitives::Address, u64)> = executed
                            .recovered_block
                            .transactions_with_sender()
                            .map(|(sender, tx)| (*sender, alloy_consensus::Transaction::nonce(tx)))
                            .collect();
                        let (number, hash) =
                            (executed.recovered_block.number(), executed.recovered_block.hash());
                        mined_hashes = Some(
                            executed.recovered_block.body().transactions().map(|tx| *tx.tx_hash()).collect(),
                        );
                        tokio::task::spawn_blocking(move || {
                            let removed = queue.remove_mined_batch_collecting(mined);
                            queue.hold_own_block(number, hash, removed);
                        });
                    }
                }
                // The mined-transaction bookkeeping above walks the
                // block twice; time it and the engine's acknowledgement
                // apart, because together they were most of the ~78 ms
                // of a 438 ms import that no phase accounted for.
                let mined_ms = handed_at.elapsed().as_millis() as u64;
                // Under `N42_IMPORT_ONCE`: a block this layer built that was
                // executed again here -- the defect the own-build road exists to
                // prevent, counted so a leg proves it never happens.
                if once.is_some() && is_own_build(executed.recovered_block.header()) {
                    crate::import_once::note_own_executed_again();
                    warn!(target: "n42.payload_serve", number, "a block this execution layer built was executed again");
                }
                // `N42_STATE_READY_WITHOUT_MERGE`: a block on top of an own
                // block answered before its insert goes in after it (no wait
                // when nothing is pending).
                let _ = reth_node_builder::executed_inserts::pending::wait_for_insert(
                    executed.recovered_block.header().parent_hash,
                )
                .await;
                let insert_at = std::time::Instant::now();
                let (done, handed) = tokio::sync::oneshot::channel();
                let sent = inserts
                    .send(reth_node_builder::executed_inserts::ExecutedInsert { block: executed, done })
                    .is_ok();
                let landed = sent
                    && matches!(tokio::time::timeout(std::time::Duration::from_secs(2), handed).await, Ok(Ok(true)));
                if landed {
                    crate::follower_import::note_import_landed();
                    direct_ms = Some([
                        converted,
                        phases[0],
                        phases[1],
                        phases[2],
                        phases[3],
                        phases[4],
                        phases[5],
                        started.elapsed().as_millis() as u64,
                        phases[6],
                        phases[7],
                        phases[8],
                        mined_ms,
                        insert_at.elapsed().as_millis() as u64,
                        phases[9],
                        phases[10],
                        phases[11],
                        phases[12],
                        phases[13],
                        phases[14],
                        phases[15],
                        phases[16],
                        phases[17],
                        phases[18],
                        phases[19],
                        phases[20],
                        phases[21],
                    ]);
                } else {
                    warn!(target: "n42.payload_serve", number, "direct import: the engine did not take the executed block; importing the ordinary way");
                }
            }
            Err(err) => warn!(target: "n42.payload_serve", number, %err, "direct import failed; importing the ordinary way"),
        }
    }
    // The fast answer (`N42_DIRECT_FAST_ANSWER=1`): this node
    // executed the block and the engine holds it as executed, so
    // the validator's vote does not wait for the engine's own
    // pass. Everything the pass would check has been checked here
    // -- the header against its parent, the transactions root, the
    // receipts root, the gas, and the QMDB state root -- so it is
    // bookkeeping; it runs below, after the answer is on the wire,
    // and a verdict other than VALID is logged loudly.
    if direct_ms.is_some() && direct_fast_answer() {
        let hash = data.payload.block_hash();
        let status = alloy_rpc_types_engine::PayloadStatus::from_status(
            alloy_rpc_types_engine::PayloadStatusEnum::Valid,
        )
        .with_latest_valid_hash(hash);
        let encoded = raw_engine::encode_payload_status(&status);
        if let Some(once) = once {
            once.done(encoded.clone(), true);
        }
        out.push(1);
        out.extend_from_slice(&frame_len(encoded.len())?);
        out.extend_from_slice(&encoded);
        stream.write_all(out).await?;
        let answered = started.elapsed().saturating_sub(decoded).as_millis() as u64;
        let oc = once.map(crate::import_once::Owner::counts).unwrap_or_default();
        if let Some(ms) = direct_ms {
            info!(
                target: "n42.payload_serve",
                number,
                txs,
                convert_ms = ms[0],
                header_ms = ms[1],
                senders_ms = ms[2],
                exec_ms = ms[3],
                checks_ms = ms[4],
                root_ms = ms[5],
                hashed_ms = ms[6],
                total_ms = ms[7],
                senders_cached = ms[8],
                state_ms = ms[9],
                carry_ms = ms[10],
                mined_ms = ms[11],
                insert_ms = ms[12],
                parent_engine_wait_ms = ms[13],
                gate_ms = ms[14],
                root_wait_ms = ms[15],
                road_end_ms = ms[16],
                exec_start_ms = ms[17],
                exec_end_ms = ms[18],
                root_end_ms = ms[19],
                fields_ready_ms = ms[20],
                parent_fields_wait_ms = ms[21],
                parent_output_wait_ms = ms[22],
                parent_read = crate::follower_import::parent_read_name(ms[23]),
                handoff_wait_us = ms[24],
                handoff_before_canonical = ms[25] != 0,
                answered_ms = answered,
                once_reqs = oc.requests,
                once_served = oc.served,
                once_served_total = oc.served_total,
                once_imports = oc.imports,
                once_blocks = oc.blocks,
                once_takeovers = oc.takeovers,
                own_from_build = oc.own_from_build,
                own_executed_again = oc.own_executed_again,
                "direct import: answered before the engine's own pass"
            );
        }
        // The engine's pass would otherwise decode the payload's
        // 163,000 transactions again (round 43, loop100: its pass
        // went 35 -> 102 ms without the remembered block). The
        // clone started when the import returned, off the answered
        // path; this is where it has to be finished.
        if let Some(remembering) = remembering.take()
            && let Err(err) = remembering.await
        {
            warn!(target: "n42.payload_serve", number, %err, "remembering the sealed block failed; the engine will decode it again");
        }
        complete_listing(&mut data, &mut raw_transactions, &mut listing, number, false).await;
        let engine_at = std::time::Instant::now();
        let handed_hash = data.payload.block_hash();
        match engine.new_payload(data).await {
            Ok(status) if status.status.is_valid() => crate::follower_import::note_handed(handed_hash),
            Ok(status) => warn!(
                target: "n42.payload_serve", number, status = ?status.status,
                "the engine disagreed with a block this node executed and answered VALID for"
            ),
            Err(err) => warn!(target: "n42.payload_serve", number, %err, "the engine's own pass failed after the fast answer"),
        }
        // Only when the walks stayed on this path; the worker thread
        // above prunes for itself otherwise.
        if let (Some(prune), Some(hashes)) = (reuse.and_then(|r| r.prune_pool.clone()), mined_hashes.take()) {
            let count = hashes.len();
            let pruned_at = std::time::Instant::now();
            #[allow(clippy::let_underscore_future)] // the blocking task is detached on purpose
            let _ = tokio::task::spawn_blocking(move || {
                prune(hashes);
                if count > 10_000 {
                    info!(
                        target: "n42.payload_serve",
                        number,
                        count,
                        prune_ms = pruned_at.elapsed().as_millis() as u64,
                        "imported block's transactions taken out of the pool"
                    );
                }
            });
        }
        if txs > 10_000 {
            info!(
                target: "n42.payload_serve",
                number,
                txs,
                engine_after_ms = engine_at.elapsed().as_millis() as u64,
                "the engine's own pass, behind the answer"
            );
        }
        return Ok(());
    }
    // Without the fast answer the engine's pass is what the validator's
    // payload answer waits for, and it is the only reader of the block the
    // import started copying when it returned. Awaited here rather than
    // before the import, which is where it was on the vote road.
    //
    // The three steps of the direct import's `engine_ms` are timed apart
    // (`engine_remember_ms`, `engine_listing_ms`, `engine_new_payload_ms`):
    // at 163,000 transactions it was 46 ms with no name (loop234).
    let remember_at = std::time::Instant::now();
    if let Some(remembering) = remembering.take()
        && let Err(err) = remembering.await
    {
        warn!(target: "n42.payload_serve", number, %err, "remembering the sealed block failed; the engine will decode it again");
    }
    let remember_ms = remember_at.elapsed().as_millis() as u64;
    let listing_at = std::time::Instant::now();
    complete_listing(&mut data, &mut raw_transactions, &mut listing, number, direct_ms.is_none()).await;
    let listing_ms = listing_at.elapsed().as_millis() as u64;
    let new_payload_at = std::time::Instant::now();
    let handed_hash = data.payload.block_hash();
    let new_payload = engine.new_payload(data).await.map(pending_for_missing_layout);
    let new_payload_ms = new_payload_at.elapsed().as_millis() as u64;
    // A block this node executed and the engine now holds: a child's hand-off
    // waiting for it under `N42_HANDOFF_ON_LANDED=1` goes now, before this
    // answer is on the wire (`follower_import::handoff_on_landed`).
    if direct_ms.is_some() && new_payload.as_ref().is_ok_and(|status| status.status.is_valid()) {
        crate::follower_import::note_handed(handed_hash);
    }
    match new_payload {
        Ok(status) => {
            let oc = once.map(crate::import_once::Owner::counts).unwrap_or_default();
            if let (Some(probe), Some(probe_data)) = (probe, probe_data) {
                let validator = reuse.map(|r| r.validator.clone());
                if let Some(validator) = validator {
                    let _ = tokio::task::spawn_blocking(move || {
                        let converted = match <n42_engine_types::engine_validator::N42EngineValidator<n42_header::N42ChainSpec> as reth_engine_primitives::PayloadValidator<T>>::convert_payload_to_block(&validator, probe_data) {
                            Ok(block) => block,
                            Err(err) => { warn!(target: "n42.payload_serve", %err, "exec probe: conversion failed"); return; }
                        };
                        let recovered = match converted.try_recover() {
                            Ok(block) => block,
                            Err(_) => { warn!(target: "n42.payload_serve", "exec probe: sender recovery failed"); return; }
                        };
                        let header_gas = recovered.gas_used;
                        match probe(recovered) {
                            Ok((exec_ms, gas, receipts)) => info!(
                                target: "n42.payload_serve",
                                number, txs, exec_ms, gas, header_gas, receipts,
                                "follower exec probe: the block executed again with the plain executor"
                            ),
                            Err(err) => warn!(target: "n42.payload_serve", %err, "exec probe failed"),
                        }
                    })
                    .await;
                }
            }
            // A block this node now holds: its transactions
            // leave the pool at once rather than when the
            // pool's maintenance gets to them. On a follower
            // that is what keeps `pending` honest -- the
            // ingest gate reads it, and a block's 163,000
            // still counted as pending after the block was
            // imported is what stalled the whole fleet's
            // supply for the length of one node's maintenance.
            if status.status == alloy_rpc_types_engine::PayloadStatusEnum::Valid
                && !reused
                && (mined_hashes.is_some() || direct_ms.is_none())
                && let Some(prune) = reuse.and_then(|r| r.prune_pool.clone())
            {
                let pruned_at = std::time::Instant::now();
                // The mined hashes' count when the direct import has them:
                // the raw list is then not copied out of the payload.
                let count = mined_hashes.as_ref().map_or(raw_transactions.len(), Vec::len);
                // Not awaited: the answer to this payload is
                // what the validator's vote waits for, and the
                // prune of a full block was 66 ms of it (round
                // 43, loop94). The pool is a few tens of
                // milliseconds behind the chain instead of the
                // length of its maintenance, which is what the
                // `pending` the ingest gate reads needed.
                let mined_hashes = mined_hashes.take();
                let pruning = tokio::task::spawn_blocking(move || {
                    let hashes: Vec<B256> = mined_hashes.unwrap_or_else(|| {
                        use rayon::prelude::*;
                        raw_transactions.par_iter().map(alloy_primitives::keccak256).collect()
                    });
                    prune(hashes);
                    if count > 10_000 {
                        info!(
                            target: "n42.payload_serve",
                            number,
                            count,
                            prune_ms = pruned_at.elapsed().as_millis() as u64,
                            "imported block's transactions taken out of the pool"
                        );
                    }
                });
                // `N42_PRUNE_ASYNC=0`: the answer waits for the prune, as before round 43's loop98.
                if !prune_async() {
                    let _ = pruning.await;
                }
            }
            if let Some(ms) = direct_ms {
                info!(
                    target: "n42.payload_serve",
                    number,
                    txs,
                    convert_ms = ms[0],
                    header_ms = ms[1],
                    senders_ms = ms[2],
                    exec_ms = ms[3],
                    checks_ms = ms[4],
                    root_ms = ms[5],
                    hashed_ms = ms[6],
                    total_ms = ms[7],
                    senders_cached = ms[8],
                    state_ms = ms[9],
                    carry_ms = ms[10],
                    mined_ms = ms[11],
                    insert_ms = ms[12],
                    parent_engine_wait_ms = ms[13],
                    gate_ms = ms[14],
                    root_wait_ms = ms[15],
                    road_end_ms = ms[16],
                    exec_start_ms = ms[17],
                    exec_end_ms = ms[18],
                    root_end_ms = ms[19],
                    fields_ready_ms = ms[20],
                    parent_fields_wait_ms = ms[21],
                    parent_output_wait_ms = ms[22],
                    parent_read = crate::follower_import::parent_read_name(ms[23]),
                    handoff_wait_us = ms[24],
                    handoff_before_canonical = ms[25] != 0,
                    engine_ms = (started.elapsed().saturating_sub(decoded).as_millis() as u64).saturating_sub(ms[7]),
                    engine_remember_ms = remember_ms,
                    engine_listing_ms = listing_ms,
                    engine_new_payload_ms = new_payload_ms,
                    status = ?status.status,
                    once_reqs = oc.requests,
                    once_served = oc.served,
                    once_served_total = oc.served_total,
                    once_imports = oc.imports,
                    once_blocks = oc.blocks,
                    once_takeovers = oc.takeovers,
                    own_from_build = oc.own_from_build,
                    own_executed_again = oc.own_executed_again,
                    "direct import: executed here, handed to the engine as executed"
                );
            }
            if txs > 10_000 {
                info!(
                    target: "n42.payload_serve",
                    number,
                    txs,
                    decode_ms = decoded.as_millis() as u64,
                    engine_ms = started.elapsed().saturating_sub(decoded).as_millis() as u64,
                    status = ?status.status,
                    reused,
                    once_reqs = oc.requests,
                    once_served = oc.served,
                    once_served_total = oc.served_total,
                    once_imports = oc.imports,
                    once_blocks = oc.blocks,
                    once_takeovers = oc.takeovers,
                    own_from_build = oc.own_from_build,
                    own_executed_again = oc.own_executed_again,
                    "raw newPayload"
                );
            }
            let encoded = raw_engine::encode_payload_status(&status);
            // A verdict answers every later request for the block; a status
            // that may still change (SYNCING, ACCEPTED) only the ones waiting
            // now.
            if let Some(once) = once {
                once.done(encoded.clone(), settled_status(&status.status));
            }
            out.push(1);
            out.extend_from_slice(&frame_len(encoded.len())?);
            out.extend_from_slice(&encoded);
        }
        Err(err) => {
            let message = err.to_string();
            out.push(2);
            out.extend_from_slice(&frame_len(message.len())?);
            out.extend_from_slice(message.as_bytes());
        }
    }
    stream.write_all(out).await?;
    Ok(())
}

/// The CHECKED frame for `hash`: a VALID status naming the block, ahead of
/// the import's own answer.
fn checked_frame(hash: B256) -> std::io::Result<Vec<u8>> {
    let status = alloy_rpc_types_engine::PayloadStatus::from_status(alloy_rpc_types_engine::PayloadStatusEnum::Valid)
        .with_latest_valid_hash(hash);
    let encoded = raw_engine::encode_payload_status(&status);
    let mut frame = Vec::with_capacity(encoded.len() + 5);
    frame.push(raw_engine::reply::CHECKED);
    frame.extend_from_slice(&frame_len(encoded.len())?);
    frame.extend_from_slice(&encoded);
    Ok(frame)
}

/// Whether a status is a verdict that can answer every later request for the
/// block: VALID only. SYNCING and ACCEPTED may change, and INVALID is a
/// verdict on the bytes this request carried, not on the block its hash
/// names -- a body with the honest header and other transactions is INVALID
/// under the honest block's hash, and kept, it answered the honest body too
/// (audit 2026-10 round 2, R2-I3). Requests waiting on the same import still
/// get its answer.
const fn settled_status(status: &alloy_rpc_types_engine::PayloadStatusEnum) -> bool {
    matches!(status, alloy_rpc_types_engine::PayloadStatusEnum::Valid)
}

/// The block hash in an encoded `NEW_PAYLOAD` frame
/// (`raw_engine::encode_execution_data`), read without decoding the
/// payload: what lets a later key's request for a block be answered from the
/// import-once registry without parsing its 19 MB.
fn peek_payload_hash(frame: &[u8]) -> Option<B256> {
    // version, payload version, parent hash, fee recipient, state root,
    // receipts root, logs bloom, prev randao, number, gas limit, gas used,
    // timestamp.
    const BEFORE_EXTRA: usize = 1 + 1 + 32 + 20 + 32 + 32 + 256 + 32 + 8 * 4;
    let extra_len = u32::from_le_bytes(frame.get(BEFORE_EXTRA..BEFORE_EXTRA + 4)?.try_into().ok()?) as usize;
    // The extra data, then the base fee, then the block hash.
    let at = BEFORE_EXTRA.checked_add(4)?.checked_add(extra_len)?.checked_add(32)?;
    frame.get(at..at.checked_add(32)?).map(B256::from_slice)
}

/// Where the import-once registry sent a request (`N42_IMPORT_ONCE`).
enum Gate {
    /// Answered from the registry; nothing left to do for it.
    Answered,
    /// Do the work: as the registry's owner of the block, or (off, or the
    /// hash unknown) as before.
    Work(Option<crate::import_once::Owner>),
}

/// Registers a request for `hash` and, unless it is the one to do the work,
/// answers it from another request's: the CHECKED frame (when the road speaks
/// it) as soon as that request's check is done, then its final status. A
/// waiter whose owner ended without a status takes the work over and is
/// sent back to its road as the owner. Constant-time for a later request:
/// nothing of the block is decoded, assembled, hashed or copied for it.
async fn gate(
    stream: &mut TcpStream,
    once: Option<&std::sync::Arc<crate::import_once::Registry>>,
    hash: Option<B256>,
    wants_checked: bool,
) -> std::io::Result<Gate> {
    let (Some(registry), Some(hash)) = (once, hash) else { return Ok(Gate::Work(None)) };
    let mut waiter = match registry.claim(hash) {
        crate::import_once::Claim::Owner(owner) => return Ok(Gate::Work(Some(owner))),
        crate::import_once::Claim::Waiter(waiter) => waiter,
    };
    let waited_at = std::time::Instant::now();
    let mut checked_us = None;
    loop {
        match waiter.next().await {
            crate::import_once::Event::Checked => {
                if wants_checked {
                    stream.write_all(&checked_frame(hash)?).await?;
                    checked_us = Some(waited_at.elapsed().as_micros() as u64);
                }
            }
            crate::import_once::Event::Done(status) => {
                let mut frame = Vec::with_capacity(status.len() + 5);
                frame.push(raw_engine::reply::VALUE);
                frame.extend_from_slice(&frame_len(status.len())?);
                frame.extend_from_slice(&status);
                stream.write_all(&frame).await?;
                debug!(
                    target: "n42.payload_serve",
                    block = ?hash,
                    checked_us,
                    answered_us = waited_at.elapsed().as_micros() as u64,
                    "answered from the import-once registry"
                );
                return Ok(Gate::Answered);
            }
            crate::import_once::Event::TakeOver(owner) => {
                info!(target: "n42.payload_serve", block = ?hash, "import-once: the first request ended without a status; this one takes the import over");
                return Ok(Gate::Work(Some(owner)));
            }
        }
    }
}

/// The answer to a check-only request (`request::CHECK_ONLY`,
/// `N42_CHECK_BEFORE_SLOT`): the header's hash and what vouched for it, or
/// why nothing does. A block is vouched for exactly when the import's own road
/// would send CHECKED for it at once: it is one of this layer's kept builds,
/// matched field by field (`is_own_build`, the check `serve_from_own_build`
/// answers with), or the import-once registry holds a check of its hash that
/// another request's import already made. Nothing is imported, claimed or
/// held.
fn check_only_answer(
    header_rlp: &[u8],
    reuse: bool,
    once: Option<&crate::import_once::Registry>,
) -> Result<(B256, &'static str), String> {
    let mut cursor = header_rlp;
    let header = <n42_header::N42Header as alloy_rlp::Decodable>::decode(&mut cursor)
        .map_err(|err| format!("check-only header: {err}"))?;
    if !cursor.is_empty() {
        return Err("check-only header: trailing bytes".to_owned());
    }
    let hash = header.hash_slow();
    if reuse && is_own_build(&header) {
        return Ok((hash, "own_build"));
    }
    if once.is_some_and(|registry| registry.is_checked(hash)) {
        return Ok((hash, "registry"));
    }
    Err("not checked here".to_owned())
}

/// A frame block the engine could not root because its frame layout is not
/// held here (`frame_blocks::LAYOUT_MISSING`: none claimed or verified, or let
/// go -- a node far behind, a restart) is answered SYNCING, not INVALID: no
/// verdict, so the validator neither votes on it nor marks it executed; its
/// driver executes it again on its retry backoff (`OWN_IMPORT_BACKOFF`, about
/// eight seconds over five tries) and then asks peers for the block again,
/// and a description of the block that arrives meanwhile files the layout.
fn pending_for_missing_layout(status: alloy_rpc_types_engine::PayloadStatus) -> alloy_rpc_types_engine::PayloadStatus {
    match &status.status {
        alloy_rpc_types_engine::PayloadStatusEnum::Invalid { validation_error }
            if n42_engine_types::frame_blocks::is_layout_missing(validation_error) =>
        {
            alloy_rpc_types_engine::PayloadStatus::from_status(alloy_rpc_types_engine::PayloadStatusEnum::Syncing)
        }
        _ => status,
    }
}

/// The answer to a layout claim (`request::CLAIM_LAYOUT`, audit 2026-10
/// round 2, R2-X4): another peer's frame description of a block, filed under
/// its sender's source for the whole-body fallback to try. Nothing is
/// assembled or imported.
fn claim_layout_answer(
    frame: &[u8],
    validator: Option<&n42_engine_types::engine_validator::N42EngineValidator<n42_header::N42ChainSpec>>,
) -> Result<(), String> {
    let (announced, profile, body, source) =
        raw_engine::decode_foreign_body_from(frame).map_err(|err| format!("layout claim frame: {err}"))?;
    let validator = validator.ok_or_else(|| "no direct import; no claims kept".to_owned())?;
    validator.claim_compact_body(announced, profile, body, source)
}

/// Answers a held request (`request::HOLD_EXECUTION`) under `N42_IMPORT_ONCE`
/// with an error: a held execution is released by one validator and cannot be
/// shared between keys (`import_once::check_startup` refuses the switch
/// combination at start-up; this is for a validator that holds without it).
async fn refuse_held(stream: &mut TcpStream, out: &mut Vec<u8>) -> std::io::Result<()> {
    let message = "held execution refused: N42_IMPORT_ONCE shares each import between keys";
    warn!(target: "n42.payload_serve", "{message}");
    out.clear();
    out.push(raw_engine::reply::ERROR);
    out.extend_from_slice(&frame_len(message.len())?);
    out.extend_from_slice(message.as_bytes());
    stream.write_all(out).await
}

/// Whether `header` -- a sealed header a follower key's request carries -- is
/// a block this execution layer built: a kept build on the same parent with the
/// same number, roots, gas and transactions root, whose seal-invariant fields
/// match (a sibling with the same transactions, two empty blocks after a view
/// change, is not this build: loop157 W).
///
/// The seal is not a hash-preserving step: gov5's profile rewrites the
/// withdrawals root as the rewards commitment (and the ommers hash, the
/// difficulty, the requests placeholder and the extra data), so the
/// withdrawals root is compared in both shapes. Comparing it raw is what made
/// every own block on a shared layer miss and be executed a second time
/// (loop328/330: 1,175 of 1,179 built blocks).
fn is_own_build(header: &n42_header::N42Header) -> bool {
    let Some((_, built, built_withdrawals)) = n42_engine_types::built_executions::find_kept_sealed_header_key(n42_engine_types::built_executions::BuildKey::of_sealed(header)) else {
        return false;
    };
    build_is_sealed_as(&built, built_withdrawals.as_deref(), header)
}

/// Whether `built` (with its withdrawals) is the build `sealed` was sealed
/// from, beyond the fields the store's key compares: the withdrawals root in
/// either shape the seal gives it (raw, or gov5's rewards commitment), then
/// every execution input [`build_executes_as_sealed`] compares (gas limit,
/// base fee, blob fields among them).
fn build_is_sealed_as(
    built: &n42_header::N42Header,
    built_withdrawals: Option<&[alloy_eips::eip4895::Withdrawal]>,
    sealed: &n42_header::N42Header,
) -> bool {
    let withdrawals_match = built.withdrawals_root == sealed.withdrawals_root
        || built.withdrawals_root.is_some() && {
            let withdrawals = built_withdrawals.unwrap_or_default();
            sealed.withdrawals_root
                == Some(n42_h2_consensus::gov5_rewards_root(n42_h2_consensus::withdrawals_to_rewards(withdrawals)))
        };
    withdrawals_match && build_executes_as_sealed(built, None, sealed, None)
}

/// [`build_is_sealed_as`] for a kept build's block.
fn block_is_sealed_as(block: &reth_primitives_traits::RecoveredBlock<n42_tx_types::Block>, sealed: &n42_header::N42Header) -> bool {
    build_is_sealed_as(block.header(), block.body().withdrawals.as_ref().map(|w| w.as_slice()), sealed)
}

/// The fields of a payload that tell an own build from a sibling on the same
/// parent with the same transactions ([`n42_engine_types::built_executions::AsSealed`]).
fn as_sealed_of_payload(data: &alloy_rpc_types_engine::ExecutionData) -> n42_engine_types::built_executions::AsSealed {
    let v1 = data.payload.as_v1();
    n42_engine_types::built_executions::AsSealed {
        beneficiary: v1.fee_recipient,
        timestamp: v1.timestamp,
        mix_hash: v1.prev_randao,
        parent_beacon_block_root: data.sidecar.parent_beacon_block_root(),
    }
}

/// The sealed header a follower's payload describes when it is one of this
/// layer's builds: found by the fields the payload carries, rebuilt in every
/// shape the seal may have given it, and proved by the payload's hash.
fn own_sealed_header_of_payload(data: &alloy_rpc_types_engine::ExecutionData) -> Option<n42_header::N42Header> {
    let v1 = data.payload.as_v1();
    let (_, built, _) = n42_engine_types::built_executions::find_kept_sealed_header_key(
        n42_engine_types::built_executions::BuildKey::of_payload(
            v1.parent_hash,
            v1.block_number,
            v1.state_root,
            v1.receipts_root,
            v1.gas_used,
            as_sealed_of_payload(data),
        ),
    )?;
    let sealed = sealed_header_from_fields(data, &built)?;
    (sealed.hash() == data.payload.block_hash() && is_own_build(sealed.header())).then(|| sealed.header().clone())
}

/// A block this execution layer built, brought by a follower key's request
/// (`N42_IMPORT_ONCE`, a shared layer): imported from the build by its sealed
/// header -- the leader's own `OWN_BLOCK` work, CHECKED as soon as the build
/// is found, the status once the build is handed to the engine (waiting for a
/// build still finishing behind its seal) -- and never executed again. `None`
/// when the block is not one of this layer's builds, or the build was
/// abandoned: the road imports it the ordinary way.
async fn serve_from_own_build<T>(
    stream: &mut TcpStream,
    out: &mut Vec<u8>,
    reuse: Option<&OwnBlockReuse>,
    engine: &ConsensusEngineHandle<T>,
    header: &n42_header::N42Header,
    once: &crate::import_once::Owner,
    road: &'static str,
) -> std::io::Result<bool>
where
    T: PayloadTypes<BuiltPayload = N42BuiltPayload, ExecutionData = alloy_rpc_types_engine::ExecutionData> + 'static,
{
    if reuse.is_none() || !is_own_build(header) {
        return Ok(false);
    }
    // The build's fields are this layer's own result: this key votes now, as
    // the other keys waiting on the block do once `own_block_by_header` says so.
    stream.write_all(&checked_frame(header.hash_slow())?).await?;
    let rlp = alloy_rlp::encode(header);
    match own_block_by_header::<T>(reuse, engine, &rlp, Some(once)).await {
        Ok((status, number, handoff_ms, payload_ms)) => {
            crate::import_once::note_own_from_build();
            let oc = once.counts();
            info!(
                target: "n42.payload_serve",
                number,
                handoff_ms,
                payload_ms,
                status = ?status.status,
                road,
                once_reqs = oc.requests,
                once_served = oc.served,
                once_served_total = oc.served_total,
                once_imports = oc.imports,
                once_blocks = oc.blocks,
                once_takeovers = oc.takeovers,
                own_from_build = oc.own_from_build,
                own_executed_again = oc.own_executed_again,
                "own block imported by header"
            );
            answer_own_build(stream, out, once, &status).await?;
            Ok(true)
        }
        Err(message) => {
            info!(target: "n42.payload_serve", number = header.number, road, %message, "own build not imported from the build (abandoned?); importing the block the ordinary way");
            Ok(false)
        }
    }
}

/// Writes a final VALUE frame for `status` and publishes it to the block's
/// waiting keys.
async fn answer_own_build(
    stream: &mut TcpStream,
    out: &mut Vec<u8>,
    owner: &crate::import_once::Owner,
    status: &alloy_rpc_types_engine::PayloadStatus,
) -> std::io::Result<()> {
    let encoded = raw_engine::encode_payload_status(status);
    owner.done(encoded.clone(), settled_status(&status.status));
    out.clear();
    out.push(raw_engine::reply::VALUE);
    out.extend_from_slice(&frame_len(encoded.len())?);
    out.extend_from_slice(&encoded);
    stream.write_all(out).await
}

/// Serves the raw payload protocol on `addr` and forwards payload builds and imports to the engine.
pub async fn serve<T>(
    addr: SocketAddr,
    payloads: PayloadBuilderHandle<T>,
    engine: ConsensusEngineHandle<T>,
    reuse: Option<OwnBlockReuse>,
) -> std::io::Result<()>
where
    T: PayloadTypes<BuiltPayload = N42BuiltPayload, ExecutionData = alloy_rpc_types_engine::ExecutionData> + 'static,
{
    // Unauthenticated, with Engine-API power (imports, held executions):
    // loopback only unless `N42_PAYLOAD_SERVE_ALLOW_REMOTE=1`.
    if let Some(refusal) = n42_tx_ingest::remote_bind_refusal(
        "N42_PAYLOAD_SERVE",
        &addr,
        n42_tx_ingest::allow_remote("N42_PAYLOAD_SERVE_ALLOW_REMOTE"),
    ) {
        tracing::error!(target: "n42.payload_serve", %addr, "{refusal}");
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, refusal));
    }
    if !n42_tx_ingest::is_loopback(&addr) {
        tracing::warn!(target: "n42.payload_serve", %addr, "the unauthenticated payload channel is bound off loopback (N42_PAYLOAD_SERVE_ALLOW_REMOTE=1)");
    }
    // `N42_ROAD_RUNTIME=1`: the accept loop and every connection it serves on
    // the road's own runtime, so their tasks, `spawn_blocking` calls and
    // `block_in_place` hand-offs use that runtime's workers and blocking pool
    // and not the ones the ingest saturates (`road_runtime`).
    if let Some(road) = crate::road_runtime::handle() {
        return match road.spawn(serve_here(addr, payloads, engine, reuse)).await {
            Ok(served) => served,
            Err(err) => Err(std::io::Error::other(format!("the road runtime's accept loop: {err}"))),
        };
    }
    serve_here(addr, payloads, engine, reuse).await
}

/// The channel's accept loop on the runtime it is polled on.
async fn serve_here<T>(
    addr: SocketAddr,
    payloads: PayloadBuilderHandle<T>,
    engine: ConsensusEngineHandle<T>,
    reuse: Option<OwnBlockReuse>,
) -> std::io::Result<()>
where
    T: PayloadTypes<BuiltPayload = N42BuiltPayload, ExecutionData = alloy_rpc_types_engine::ExecutionData> + 'static,
{
    let listener = TcpListener::bind(addr).await?;
    let once = crate::import_once::global();
    // Said at start-up so a round can grep that its switch reached this
    // process: a variable that is set but never arrived measures nothing.
    info!(
        target: "n42.payload_serve",
        %addr,
        fresh_buffers = fresh_buffers(),
        own_block_reuse = reuse.is_some(),
        import_once = once.is_some(),
        road_runtime = crate::road_runtime::enabled(),
        dispatch_wait = crate::road_runtime::measure_dispatch_wait(),
        answer_at_insert = crate::answer_at_insert::enabled(),
        "raw payload channel listening"
    );
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        // A slot first: past MAX_CONNECTIONS the next connection waits in the
        // listen backlog instead of being served.
        let Ok(slot) = std::sync::Arc::clone(&slots).acquire_owned().await else {
            return Err(std::io::Error::other("the payload channel's connection slots closed"));
        };
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) => {
                // EMFILE/ENFILE fail at once and for as long as they last:
                // without the pause this loop spins a worker and the log.
                warn!(target: "n42.payload_serve", %err, "accept failed");
                drop(slot);
                tokio::time::sleep(ACCEPT_RETRY).await;
                continue;
            }
        };
        let payloads = payloads.clone();
        let engine = engine.clone();
        let reuse = reuse.clone();
        let once = once.clone();
        tokio::spawn(async move {
            let _slot = slot;
            if let Err(err) = serve_connection(stream, payloads, engine, reuse, once).await {
                debug!(target: "n42.payload_serve", %peer, %err, "raw payload connection ended");
            }
        });
    }
}

async fn serve_connection<T>(
    mut stream: TcpStream,
    payloads: PayloadBuilderHandle<T>,
    engine: ConsensusEngineHandle<T>,
    reuse: Option<OwnBlockReuse>,
    // The execution layer's import-once registry (`N42_IMPORT_ONCE`); `None`
    // serves every request exactly as before.
    once: Option<std::sync::Arc<crate::import_once::Registry>>,
) -> std::io::Result<()>
where
    T: PayloadTypes<BuiltPayload = N42BuiltPayload, ExecutionData = alloy_rpc_types_engine::ExecutionData> + 'static,
{
    stream.set_nodelay(true)?;
    // Measured only when asked: the socket's receive timestamps, read with
    // the request's first byte. A socket that refuses them serves as before.
    let mut stamped = crate::road_runtime::measure_dispatch_wait();
    if stamped
        && let Err(err) = crate::road_runtime::enable_receive_timestamps(&stream) {
            warn!(target: "n42.payload_serve", %err, "no receive timestamps; dispatch_wait_ms reads 0");
            stamped = false;
        }
    // Buffers retained across frames. A newPayload frame is ~19 MB at the
    // bench tier and a served payload the same; allocated fresh per block
    // they are fresh pages first-touched on every block on every node --
    // measured as the followers' page-fault rate doubling in a round and
    // their runtime threads' time going to the kernel. Grown once, reused.
    let mut frame: Vec<u8> = Vec::new();
    let mut out: Vec<u8> = Vec::new();
    // Set by `request::HOLD_EXECUTION` for the body request that follows it.
    let mut hold_next = false;
    loop {
        let read = if stamped {
            crate::road_runtime::read_kind_timed(&stream).await
        } else {
            stream.read_u8().await.map(|kind| (kind, None))
        };
        let (kind, dispatch_wait) = match read {
            Ok(read) => read,
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(err),
        };
        // When the request's first byte landed: what follows it is ~25 MB
        // over the loopback socket, and the vote road starts here.
        let started_at = std::time::Instant::now();
        // Before it: the byte in the socket, waiting for this task to run.
        let dispatch_wait_us = dispatch_wait.map_or(0, |waited| waited.as_micros() as u64);
        if kind == request::HOLD_EXECUTION {
            hold_next = true;
            continue;
        }
        // Applies to the one request after the prefix, and only a body
        // request reads it.
        let hold = std::mem::take(&mut hold_next);
        if kind == request::CHECK_ONLY {
            let len = within_frame_deadline(stream.read_u32_le()).await? as usize;
            if len > MAX_SMALL_FRAME {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "header frame too large"));
            }
            let mut buf = vec![0u8; len];
            within_frame_deadline(stream.read_exact(&mut buf)).await?;
            let answer = check_only_answer(&buf, reuse.is_some(), once.as_deref());
            crate::import_once::note_check_only(answer.is_ok());
            out.clear();
            match &answer {
                Ok((hash, _)) => out.extend_from_slice(&checked_frame(*hash)?),
                Err(message) => {
                    out.push(raw_engine::reply::ERROR);
                    out.extend_from_slice(&frame_len(message.len())?);
                    out.extend_from_slice(message.as_bytes());
                }
            }
            stream.write_all(&out).await?;
            let (vouched, declined) = crate::import_once::check_only_counts();
            debug!(
                target: "n42.payload_serve",
                vouched = answer.is_ok(),
                by = answer.as_ref().map_or("none", |(_, by)| *by),
                answered_us = started_at.elapsed().as_micros() as u64,
                vouched_total = vouched,
                declined_total = declined,
                "check-only request"
            );
            continue;
        }
        if kind == request::CLAIM_LAYOUT {
            let len = within_frame_deadline(stream.read_u32_le()).await? as usize;
            if len > MAX_SMALL_FRAME {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "layout claim frame too large"));
            }
            let mut buf = vec![0u8; len];
            within_frame_deadline(stream.read_exact(&mut buf)).await?;
            let answer = claim_layout_answer(&buf, reuse.as_ref().map(|reuse| &*reuse.validator));
            out.clear();
            match &answer {
                Ok(()) => {
                    out.push(raw_engine::reply::VALUE);
                    out.extend_from_slice(&frame_len(0)?);
                }
                Err(message) => {
                    out.push(raw_engine::reply::ERROR);
                    out.extend_from_slice(&frame_len(message.len())?);
                    out.extend_from_slice(message.as_bytes());
                }
            }
            stream.write_all(&out).await?;
            debug!(
                target: "n42.payload_serve",
                filed = answer.is_ok(),
                reason = answer.as_ref().err().map_or("", String::as_str),
                answered_us = started_at.elapsed().as_micros() as u64,
                "layout claim request"
            );
            continue;
        }
        if kind == request::OWN_BLOCK {
            let len = within_frame_deadline(stream.read_u32_le()).await? as usize;
            if len > MAX_SMALL_FRAME {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "header frame too large"));
            }
            let mut buf = vec![0u8; len];
            within_frame_deadline(stream.read_exact(&mut buf)).await?;
            out.clear();
            let started = std::time::Instant::now();
            // The block's road (`post_seal`): the first key's import request.
            let header = <n42_header::N42Header as alloy_rlp::Decodable>::decode(&mut &buf[..]).ok();
            if let Some(header) = &header {
                n42_engine_types::post_seal::note_at(header.number, n42_engine_types::post_seal::Mark::FirstImport, started_at);
            }
            // Under `N42_IMPORT_ONCE` the leader key's import of its own block
            // and every other key's request for it share one hand-off of the
            // build. The road speaks no CHECKED frame.
            let hash = once.as_ref().and_then(|_| header.as_ref().map(n42_header::N42Header::hash_slow));
            let owner = match gate(&mut stream, once.as_ref(), hash, false).await? {
                Gate::Answered => continue,
                Gate::Work(owner) => owner,
            };
            let reply = own_block_by_header::<T>(reuse.as_ref(), &engine, &buf, owner.as_ref()).await;
            match reply {
                Ok((status, number, handoff_ms, payload_ms)) => {
                    if owner.is_some() {
                        crate::import_once::note_own_from_build();
                    }
                    let oc = owner.as_ref().map(crate::import_once::Owner::counts).unwrap_or_default();
                    info!(
                        target: "n42.payload_serve",
                        number,
                        handoff_ms,
                        payload_ms,
                        total_ms = started.elapsed().as_millis() as u64,
                        status = ?status.status,
                        once_reqs = oc.requests,
                        once_served = oc.served,
                        once_served_total = oc.served_total,
                        once_imports = oc.imports,
                        once_blocks = oc.blocks,
                        once_takeovers = oc.takeovers,
                        own_from_build = oc.own_from_build,
                        own_executed_again = oc.own_executed_again,
                        "own block imported by header"
                    );
                    let encoded = raw_engine::encode_payload_status(&status);
                    if let Some(owner) = &owner {
                        owner.done(encoded.clone(), settled_status(&status.status));
                    }
                    out.push(1);
                    out.extend_from_slice(&frame_len(encoded.len())?);
                    out.extend_from_slice(&encoded);
                }
                Err(message) => {
                    debug!(target: "n42.payload_serve", %message, "own block by header refused");
                    out.push(2);
                    out.extend_from_slice(&frame_len(message.len())?);
                    out.extend_from_slice(message.as_bytes());
                }
            }
            stream.write_all(&out).await?;
            continue;
        }
        if kind == request::BUILD_ON_OWN {
            let len = within_frame_deadline(stream.read_u32_le()).await? as usize;
            if len > MAX_SMALL_FRAME {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "build request frame too large"));
            }
            let mut buf = vec![0u8; len];
            within_frame_deadline(stream.read_exact(&mut buf)).await?;
            out.clear();
            let frame_ms = started_at.elapsed().as_millis() as u64;
            let started = std::time::Instant::now();
            // `N42_TAKE_COMPACT` on the proposer: the answer may leave the
            // transactions out. Read from the request's tail; a few hundred
            // bytes decoded a second time.
            let decoded = raw_engine::decode_build_on_own_request(&buf).ok();
            let compact_answer = decoded.as_ref().is_some_and(|request| request.compact_answer);
            let layout_only_asked = decoded.as_ref().is_some_and(|request| request.layout_only);
            // The parent's road (`post_seal`): this request's first byte.
            let parent_number = decoded.as_ref().map(|request| request.header.number);
            if let Some(number) = parent_number {
                n42_engine_types::post_seal::note_at(number, n42_engine_types::post_seal::Mark::ChildRequest, started_at);
            }
            match build_on_own_block(reuse.as_ref(), &buf).await {
                Ok((payload, times, chain, want_hashes)) => {
                    // The builder answers on its early seal, so the block's
                    // header exists here and the block does not have to be
                    // encoded for it to travel. A caller that asked to chain
                    // (`request::BUILD_ON_OWN`'s hint) gets the header on its
                    // own frame first: it stamps and seals it for the view it
                    // will propose under and sends the next build's request
                    // at once, instead of waiting for this block's ~30 ms
                    // encode, its ~26 MB over the socket, and the proposal
                    // that follows -- 68-84 ms of a 360 ms cycle with the
                    // builder idle (loop190/191).
                    if chain.is_some() {
                        let rlp = alloy_rlp::encode(payload.block().header());
                        let mut frame = Vec::with_capacity(rlp.len() + 5);
                        frame.push(raw_engine::reply::CHAIN_HEADER);
                        frame.extend_from_slice(&frame_len(rlp.len())?);
                        frame.extend_from_slice(&rlp);
                        stream.write_all(&frame).await?;
                        n42_engine_types::post_seal::note(
                            payload.block().number(),
                            n42_engine_types::post_seal::Mark::HeaderSent,
                        );
                    }
                    // The answer: the block, or (asked for, with hashes, and
                    // no blob transaction it could not describe) the block
                    // without its transactions. Stamped on the wall clock the
                    // proposer's read and decode stamps use; the line is
                    // logged after the write so it can say when that ended.
                    let elided = compact_answer && want_hashes && !has_blob_transactions(&payload);
                    let answer_encode_start_us = raw_engine::unix_micros();
                    let (bytes, encoded, answer_layout_only) = if elided {
                        push_compact_answer(&mut out, &payload, layout_only_asked)?
                    } else {
                        let (bytes, encoded) = push_built_payload_hashed(&mut out, &payload, want_hashes)?;
                        (bytes, encoded, false)
                    };
                    let answer_write_start_us = raw_engine::unix_micros();
                    stream.write_all(&out).await?;
                    let answer_write_end_us = raw_engine::unix_micros();
                    n42_engine_types::post_seal::note(payload.block().number(), n42_engine_types::post_seal::Mark::AnswerSent);
                    info!(
                        target: "n42.payload_serve",
                        number = payload.block().number(),
                        txs = payload.block().body().transactions.len(),
                        bytes,
                        elided,
                        answer_bytes = out.len(),
                        answer_layout_only,
                        answer_encode_start_us,
                        answer_write_start_us,
                        answer_write_end_us,
                        hashed = want_hashes,
                        chained = chain.is_some_and(|hint| hint.chained),
                        chain_ahead = chain.is_some(),
                        frame_ms,
                        decode_ms = times.decode_ms,
                        find_ms = times.find_ms,
                        queue_ms = times.queue_ms,
                        queue_fold_us = times.queue_fold_us,
                        queue_lock_us = times.queue_lock_us,
                        queue_partition_us = times.queue_partition_us,
                        queue_whole = times.queue_whole,
                        queue_taken_len = times.queue_taken_len,
                        queue_first_miss = times.queue_first_miss,
                        on_output = times.on_output,
                        rename_ms = times.rename_ms,
                        spawn_ms = times.spawn_ms,
                        build_ms = times.build_ms,
                        encode_ms = encoded.as_millis() as u64,
                        total_ms = started.elapsed().as_millis() as u64,
                        "built ahead on the sealed own block"
                    );
                    continue;
                }
                Err(message) => {
                    info!(target: "n42.payload_serve", %message, "build on own block refused");
                    out.push(2);
                    out.extend_from_slice(&frame_len(message.len())?);
                    out.extend_from_slice(message.as_bytes());
                }
            }
            stream.write_all(&out).await?;
            continue;
        }
        if kind == request::OWN_BODY {
            let len = within_frame_deadline(stream.read_u32_le()).await? as usize;
            if len > MAX_SMALL_FRAME {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "header frame too large"));
            }
            let mut buf = vec![0u8; len];
            within_frame_deadline(stream.read_exact(&mut buf)).await?;
            out.clear();
            let started = std::time::Instant::now();
            match own_block_body(&buf).await {
                Ok(block) => {
                    out.reserve(block.len() + 8);
                    out.push(1);
                    out.extend_from_slice(&frame_len(block.len())?);
                    out.extend_from_slice(&block);
                    // No requests, no access list: the proposer has both.
                    out.push(0);
                    out.push(0);
                    info!(
                        target: "n42.payload_serve",
                        bytes = block.len(),
                        total_ms = started.elapsed().as_millis() as u64,
                        "own block's body served on demand"
                    );
                }
                Err(message) => {
                    debug!(target: "n42.payload_serve", %message, "own block's body refused");
                    out.push(2);
                    out.extend_from_slice(&frame_len(message.len())?);
                    out.extend_from_slice(message.as_bytes());
                }
            }
            stream.write_all(&out).await?;
            continue;
        }
        if kind == request::COMPACT_BODY {
            let len = within_frame_deadline(stream.read_u32_le()).await? as usize;
            if len > raw_engine::MAX_FRAME {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "compact body frame too large"));
            }
            frame.clear();
            frame.resize(len, 0);
            within_frame_deadline(stream.read_exact(&mut frame[..])).await?;
            let recv = started_at.elapsed();
            let started = std::time::Instant::now();
            out.clear();
            if hold && once.is_some() {
                refuse_held(&mut stream, &mut out).await?;
                continue;
            }
            // `N42_IMPORT_ONCE`: by the hash the frame announces, before
            // anything is assembled -- a later key's request costs nothing.
            let hash = once.as_ref().and_then(|_| raw_engine::decode_foreign_body(&frame).ok().map(|(hash, _, _)| hash));
            let owner = match gate(&mut stream, once.as_ref(), hash, true).await? {
                Gate::Answered => continue,
                Gate::Work(owner) => owner,
            };
            // The leader's own block reaching its execution layer on another
            // key's body first: imported from the build, not executed.
            if let Some(owner) = &owner
                && let Some(header) = raw_engine::decode_foreign_body(&frame).ok().and_then(|(announced, profile, body)| {
                    n42_h2_consensus::decode_compact_body_header(body, profile)
                        .ok()
                        .filter(|(hash, _)| *hash == announced)
                        .map(|(_, header)| header)
                })
                && serve_from_own_build::<T>(&mut stream, &mut out, reuse.as_ref(), &engine, &header, owner, "compact_body").await?
            {
                continue;
            }
            // Only with the direct import configured, as the body road: the
            // point of assembling the block here is to put it straight into
            // that import.
            let validator = reuse
                .as_ref()
                .filter(|reuse| reuse.import_foreign.is_some())
                .map(|reuse| std::sync::Arc::clone(&reuse.validator));
            // `block_in_place` for the same reason the body road uses it:
            // this borrows the connection's frame buffer and is tens of
            // milliseconds of rayon work a runtime worker must not sit on.
            let assembled = tokio::task::block_in_place(|| {
                let (announced, profile, body, source) = raw_engine::decode_foreign_body_from(&frame)
                    .map_err(|err| CompactRefusal::Said(format!("compact body frame: {err}")))?;
                let validator = validator.ok_or_else(|| {
                    CompactRefusal::Said("no direct import; send the payload".to_owned())
                })?;
                let queue = n42_tx_queue::global::<n42_engine_types::N42PooledTransaction>()
                    .ok_or_else(|| {
                        CompactRefusal::Said("no transaction queue; send the whole body".to_owned())
                    })?;
                if !n42_tx_queue::block_by_description() {
                    return validator
                        .convert_compact_body_to_block(announced, profile, body, &queue, miss_wait())
                        .map(|assembled| (RoadBlock::assembled(assembled), None))
                        .map_err(CompactRefusal::Refused);
                }
                // `N42_BLOCK_BY_DESCRIPTION`: the list checked against the
                // header with the queue's transactions held by reference,
                // then the one copy reth's block type forces.
                let mut described = validator
                    .describe_compact_body_from(announced, profile, body, &queue, miss_wait(), source)
                    .map_err(CompactRefusal::Refused)?;
                let make_at = std::time::Instant::now();
                // The payload travels with an empty list until the import
                // has answered; the list is copied out of the encoded
                // transactions beside it (`import_for_validator`).
                let payload = described.header_payload();
                let list = described.take_payload_list();
                let maker = described.maker(&payload);
                let senders = std::mem::take(&mut described.senders);
                // `N42_FOLLOWER_COPY_ASIDE=1`: the owned block is made on the
                // worker pool and the import takes it from there; nothing of
                // it is on the road (`copy_ms` 0).
                let (made, senders) = if crate::follower_import::copy_aside() {
                    let (made_tx, made_rx) = std::sync::mpsc::sync_channel(1);
                    let validator = std::sync::Arc::clone(&validator);
                    rayon::spawn(move || {
                        let made = maker
                            .make(&validator)
                            .map(|made| (reth_primitives_traits::RecoveredBlock::new_sealed(made.block, senders), made.copy_us))
                            .map_err(|err| format!("the described block: {err}"));
                        let _ = made_tx.send(made);
                    });
                    let aside = crate::follower_import::DescribedAside { tx_count: described.len(), made: made_rx };
                    ((crate::follower_import::ForeignBlock::Aside(aside), 0), None)
                } else {
                    let made = maker.make(&validator).map_err(CompactRefusal::Refused)?;
                    ((crate::follower_import::ForeignBlock::Sealed(made.block), made.copy_us), Some(senders))
                };
                let make_us = make_at.elapsed().as_micros() as u64;
                let (frames, frames_missing) =
                    (described.frames, (described.frames_missing, described.frame_roots_indexed, described.frame_roots_hashed));
                let road_parts = (described.take_us, described.body_us, described.encode_us);
                let (describe_us, root_us, miss_wait_us, misses, fill_us, filled, described_us) = (
                    described.describe_us,
                    described.root_us,
                    described.miss_wait_us,
                    described.misses,
                    described.fill_us,
                    described.filled,
                    described.total_us,
                );
                let (described_number, described_txs) = (described.header.number, described.len());
                // 163,000 references released, ~4 ms: not on the road.
                rayon::spawn(move || drop(described));
                let (block, copy_us) = made;
                Ok((
                    RoadBlock {
                        number: described_number,
                        txs: described_txs,
                        block,
                        payload,
                        senders,
                        assemble_us: describe_us.saturating_sub(root_us),
                        root_us,
                        miss_wait_us,
                        misses,
                        fill_us,
                        filled,
                        total_us: described_us + make_us,
                    },
                    Some((copy_us, list, frames, frames_missing, road_parts)),
                ))
            });
            // A miss small enough to be worth asking for: the positions go
            // back on their own frame and the validator fetches just those
            // (`reply::NEED_TXNS`). Beyond the threshold the saving over the
            // whole body no longer pays for a round trip and a second
            // assembly, and a node missing that much of a block is behind in
            // a way one fill will not fix.
            let assembled = match assembled {
                Err(CompactRefusal::Refused(CompactBodyError::Missing { indices, total, sample, waited }))
                    if !indices.is_empty() && indices.len() <= total / fill_share() =>
                {
                    let number = raw_engine::decode_foreign_body(&frame)
                        .ok()
                        .and_then(|(_, profile, body)| {
                            n42_h2_consensus::decode_compact_body_header(body, profile).ok()
                        })
                        .map_or(0, |(_, header)| header.number);
                    info!(
                        target: "n42.payload_serve",
                        number,
                        wanted = indices.len(),
                        total,
                        first = ?indices.first(),
                        last = ?indices.last(),
                        ?sample,
                        waited_ms = waited.as_millis() as u64,
                        "compact body: asking for the transactions this node does not hold"
                    );
                    // Defect 17: the missing transactions are, at depth,
                    // the ones this node's own ingest gate is holding, and
                    // only this block's commit would reopen it. Open it for
                    // as long as the road keeps missing (`n42_tx_ingest`).
                    n42_tx_ingest::open_gate_for_block(indices.len());
                    let encoded = raw_engine::encode_need_txns(
                        &indices.iter().map(|&i| i as u32).collect::<Vec<_>>(),
                    );
                    out.push(raw_engine::reply::NEED_TXNS);
                    out.extend_from_slice(&frame_len(encoded.len())?);
                    out.extend_from_slice(&encoded);
                    stream.write_all(&out).await?;
                    continue;
                }
                Ok(assembled) => assembled,
                Err(refusal) => {
                    let message = refusal.to_string();
                    // "Not this way". A miss too large to be worth asking
                    // for, and a body that is not the block it claims to be,
                    // both end here, and both leave the validator to ask its
                    // peers for the whole body. Said at info level with the
                    // reason, because a leg where this happens often is a leg
                    // whose compact bodies are not doing their job.
                    // The block number costs one header decode on a path
                    // that is about to pay a whole-body road: a leg's logs
                    // are unreadable without it, which is what loop195's
                    // refusal lines showed.
                    let number = raw_engine::decode_foreign_body(&frame)
                        .ok()
                        .and_then(|(_, profile, body)| {
                            n42_h2_consensus::decode_compact_body_header(body, profile).ok()
                        })
                        .map_or(0, |(_, header)| header.number);
                    info!(target: "n42.payload_serve", number, %message, "compact body refused");
                    out.push(2);
                    out.extend_from_slice(&frame_len(message.len())?);
                    out.extend_from_slice(message.as_bytes());
                    stream.write_all(&out).await?;
                    continue;
                }
            };
            let (assembled, described) = assembled;
            let (copied, payload_list, frames, frames_missing, road_parts) = match described {
                Some((copy_us, list, frames, frames_missing, road_parts)) => {
                    (Some(copy_us), Some(list), frames, frames_missing, road_parts)
                }
                None => (None, None, 0, (0, 0, 0), (0, 0, 0)),
            };
            let RoadBlock {
                number: block_number,
                txs: block_txs,
                block: sealed,
                payload: data,
                senders,
                assemble_us,
                root_us,
                miss_wait_us,
                misses,
                fill_us,
                filled,
                total_us,
            } = assembled;
            info!(
                target: "n42.payload_serve",
                by_description = copied.is_some(),
                copy_ms = copied.unwrap_or(0) / 1000,
                copy_aside = matches!(sealed, crate::follower_import::ForeignBlock::Aside(_)),
                number = block_number,
                txs = block_txs,
                bytes = len,
                recv_ms = recv.as_millis() as u64,
                assemble_ms = assemble_us / 1000,
                root_ms = root_us / 1000,
                miss_wait_ms = miss_wait_us / 1000,
                misses,
                fill_ms = fill_us / 1000,
                filled,
                decode_ms = started.elapsed().as_millis() as u64,
                "compact body assembled from the queue"
            );
            let decoded_in = started.elapsed();
            let road = crate::follower_import::VoteRoad {
                request: if copied.is_some() { "block_by_description" } else { "compact_body" },
                recv_us: recv.as_micros() as u64,
                // What the assembly cost that the named parts below do not:
                // the compact frame's decode, the seal, and reth's fork
                // checks.
                decode_us: total_us
                    .saturating_sub(assemble_us + root_us + miss_wait_us + fill_us + copied.unwrap_or(0)),
                copy_us: copied.unwrap_or(0),
                reuse_us: 0,
                prepare_us: 0,
                dispatch_us: 0,
                convert_us: 0,
                remember_us: 0,
                assemble_us,
                root_us,
                miss_wait_us,
                misses: misses as u64,
                fill_us,
                filled: filled as u64,
                frames: frames as u64,
                frames_missing: frames_missing.0 as u64,
                frame_roots_indexed: frames_missing.1 as u64,
                frame_roots_hashed: frames_missing.2 as u64,
                road_take_us: road_parts.0,
                road_body_us: road_parts.1,
                road_encode_us: road_parts.2,
                dispatch_wait_us,
                started: started_at,
            };
            import_for_validator::<T>(
                &mut stream,
                &mut out,
                &engine,
                reuse.as_ref(),
                data,
                Some(sealed),
                senders,
                payload_list,
                started,
                decoded_in,
                road,
                hold,
                owner.as_ref(),
            )
            .await?;
            continue;
        }
        if kind == request::FOREIGN_BODY {
            let len = within_frame_deadline(stream.read_u32_le()).await? as usize;
            if len > raw_engine::MAX_FRAME {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "body frame too large"));
            }
            frame.clear();
            frame.resize(len, 0);
            within_frame_deadline(stream.read_exact(&mut frame[..])).await?;
            let recv = started_at.elapsed();
            let started = std::time::Instant::now();
            out.clear();
            if hold && once.is_some() {
                refuse_held(&mut stream, &mut out).await?;
                continue;
            }
            // `N42_IMPORT_ONCE`: by the announced hash, before the decode.
            let hash = once.as_ref().and_then(|_| raw_engine::decode_foreign_body(&frame).ok().map(|(hash, _, _)| hash));
            let owner = match gate(&mut stream, once.as_ref(), hash, true).await? {
                Gate::Answered => continue,
                Gate::Work(owner) => owner,
            };
            // A block this layer built: from the build, by its header alone.
            if let Some(owner) = &owner
                && let Some(header) = raw_engine::decode_foreign_body(&frame).ok().and_then(|(announced, profile, body)| {
                    n42_h2_consensus::decode_block_body_header(body, profile)
                        .ok()
                        .filter(|(hash, _)| *hash == announced)
                        .map(|(_, header)| header)
                })
                && serve_from_own_build::<T>(&mut stream, &mut out, reuse.as_ref(), &engine, &header, owner, "foreign_body").await?
            {
                continue;
            }
            // Only with the direct import configured: the body path exists to
            // put the block straight into it, and without it the engine's own
            // pass would convert a payload again anyway.
            let validator = reuse
                .as_ref()
                .filter(|reuse| reuse.import_foreign.is_some())
                .map(|reuse| std::sync::Arc::clone(&reuse.validator));
            // Read where it landed: the frame buffer is the one this
            // connection reuses for every block, the body is a slice of it,
            // and every transaction is a slice of that. Nothing that leaves
            // this block borrows it -- `convert_body_to_block` copies what it
            // keeps -- so the buffer is reused rather than a body's worth of
            // fresh pages being faulted in per block.
            //
            // `block_in_place`, not `spawn_blocking`: the conversion borrows
            // the frame, and it is tens of milliseconds of rayon work that a
            // runtime worker must not sit on.
            let decoded = tokio::task::block_in_place(|| {
                let (announced, profile, body) = raw_engine::decode_foreign_body(&frame)
                    .map_err(|err| format!("foreign body frame: {err}"))?;
                let validator = validator.ok_or_else(|| "no direct import; send the payload".to_string())?;
                validator
                    .convert_body_to_block(announced, profile, body)
                    .map_err(|err| format!("body: {err}"))
            });
            let decoded = match decoded {
                Ok(decoded) => decoded,
                Err(message) => {
                    // "Not this way": the validator sends the same block as a
                    // NEW_PAYLOAD payload. A body that does not decode is
                    // refused here rather than voted on; the validator's
                    // fallback decodes it too, fails the same way, and asks
                    // its peers for the block again.
                    debug!(target: "n42.payload_serve", %message, "foreign body refused");
                    out.push(2);
                    out.extend_from_slice(&frame_len(message.len())?);
                    out.extend_from_slice(message.as_bytes());
                    stream.write_all(&out).await?;
                    continue;
                }
            };
            let (sealed, data) = decoded;
            info!(
                target: "n42.payload_serve",
                number = sealed.number,
                txs = sealed.body().transactions.len(),
                bytes = len,
                recv_ms = recv.as_millis() as u64,
                decode_ms = started.elapsed().as_millis() as u64,
                "foreign body decoded once"
            );
            let decoded_in = started.elapsed();
            let road = crate::follower_import::VoteRoad {
                request: "foreign_body",
                recv_us: recv.as_micros() as u64,
                // The frame's decode and the body's conversion to a block
                // both: this road arrives converted, so its `convert_ms` is 0.
                decode_us: decoded_in.as_micros() as u64,
                reuse_us: 0,
                prepare_us: 0,
                dispatch_us: 0,
                convert_us: 0,
                remember_us: 0,
                assemble_us: 0,
                root_us: 0,
                miss_wait_us: 0,
                misses: 0,
                fill_us: 0,
                copy_us: 0,
                filled: 0,
                frames: 0,
                frames_missing: 0,
                frame_roots_indexed: 0,
                frame_roots_hashed: 0,
                road_take_us: 0,
                road_body_us: 0,
                road_encode_us: 0,
                dispatch_wait_us,
                started: started_at,
            };
            import_for_validator::<T>(&mut stream, &mut out, &engine, reuse.as_ref(), data, Some(sealed.into()), None, None, started, decoded_in, road, hold, owner.as_ref()).await?;
            continue;
        }
        if kind == request::NEW_PAYLOAD {
            let len = within_frame_deadline(stream.read_u32_le()).await? as usize;
            if len > raw_engine::MAX_FRAME {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "payload frame too large"));
            }
            // N42_PAYLOAD_SERVE_FRESH_BUFFERS=1 restores a fresh allocation per
            // frame, for the A-B-A that separates buffer reuse from the box.
            if fresh_buffers() {
                frame = Vec::new();
                out = Vec::new();
            }
            frame.clear();
            frame.resize(len, 0);
            within_frame_deadline(stream.read_exact(&mut frame[..])).await?;
            let recv = started_at.elapsed();
            let started = std::time::Instant::now();
            out.clear();
            // `N42_IMPORT_ONCE`: by the hash read out of the frame, before the
            // payload is decoded.
            let hash = once.as_ref().and_then(|_| peek_payload_hash(&frame));
            let owner = match gate(&mut stream, once.as_ref(), hash, true).await? {
                Gate::Answered => continue,
                Gate::Work(owner) => owner,
            };
            // Decoded with a copy per transaction, deliberately: decoding the
            // payload as slices of one shared 19 MB buffer (loop60N1) grew the
            // execution layer by ~19 MB a block -- something downstream keeps
            // a few of a payload's transaction bytes per block, and a slice
            // keeps the whole buffer alive with them. 4.2 -> 8.5 GB in two
            // minutes, then the fault storm.
            // `N42_RAW_SHARED_DECODE=1` decodes as slices of one shared copy of
            // the frame instead -- the variant that grew the execution layer,
            // kept for finding what holds the bytes.
            let shared_frame = raw_shared_decode().then(|| alloy_primitives::Bytes::copy_from_slice(&frame[..]));
            let decoded_data = match &shared_frame {
                Some(shared) => raw_engine::decode_execution_data_shared(shared),
                None => raw_engine::decode_execution_data(&frame),
            };
            match decoded_data {
                Err(err) => {
                    out.push(2);
                    out.extend_from_slice(&frame_len(err.len())?);
                    out.extend_from_slice(err.as_bytes());
                }
                Ok(data) => {
                    // A block this layer built: from the build, by its header.
                    if let Some(owner) = &owner
                        && let Some(header) = own_sealed_header_of_payload(&data)
                        && serve_from_own_build::<T>(&mut stream, &mut out, reuse.as_ref(), &engine, &header, owner, "new_payload").await?
                    {
                        continue;
                    }
                    import_for_validator::<T>(
                        &mut stream,
                        &mut out,
                        &engine,
                        reuse.as_ref(),
                        data,
                        None,
                        None,
                        None,
                        started,
                        started.elapsed(),
                        crate::follower_import::VoteRoad {
                            request: "new_payload",
                            recv_us: recv.as_micros() as u64,
                            decode_us: started.elapsed().as_micros() as u64,
                            reuse_us: 0,
                            prepare_us: 0,
                            dispatch_us: 0,
                            convert_us: 0,
                            remember_us: 0,
                            assemble_us: 0,
                            root_us: 0,
                            miss_wait_us: 0,
                            misses: 0,
                            fill_us: 0,
                            copy_us: 0,
                            filled: 0,
                            frames: 0,
                            frames_missing: 0,
                            frame_roots_indexed: 0,
                            frame_roots_hashed: 0,
                            road_take_us: 0,
                            road_body_us: 0,
                            road_encode_us: 0,
                            dispatch_wait_us,
                            started: started_at,
                        },
                        false,
                        owner.as_ref(),
                    )
                    .await?;
                    continue;
                }
            }
            stream.write_all(&out).await?;
            continue;
        }
        if kind != request::GET_PAYLOAD && kind != request::GET_PAYLOAD_HASHED {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("request kind {kind}")));
        }
        let with_hashes = kind == request::GET_PAYLOAD_HASHED;
        let id = within_frame_deadline(stream.read_u64_le()).await?;
        let id = alloy_rpc_types_engine::PayloadId::new(id.to_le_bytes());
        let started = std::time::Instant::now();
        let resolved = payloads.resolve_kind(id, PayloadKind::WaitForPending).await;
        let waited = started.elapsed();
        out.clear();
        match resolved {
            None => out.push(0),
            Some(Err(err)) => {
                let message = err.to_string();
                out.push(2);
                out.extend_from_slice(&frame_len(message.len())?);
                out.extend_from_slice(message.as_bytes());
            }
            Some(Ok(payload)) => {
                let (bytes, encoded) = push_built_payload_hashed(&mut out, &payload, with_hashes)?;
                if bytes > 1_000_000 {
                    info!(
                        target: "n42.payload_serve",
                        number = payload.block().number(),
                        bytes,
                        waited_ms = waited.as_millis() as u64,
                        encode_ms = encoded.as_millis() as u64,
                        "raw payload served"
                    );
                }
            }
        }
        stream.write_all(&out).await?;
    }
}

#[cfg(test)]
#[path = "payload_serve_tests.rs"]
mod serve_tests;

#[cfg(test)]
#[path = "payload_serve_once_tests.rs"]
mod once_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{Block, BlockBody, Signed, TxEip1559, TxLegacy};
    use alloy_primitives::{Address, Signature, TxKind, U256};
    use reth_ethereum_primitives::TransactionSigned;

    /// Audit 2026-10 round 2 (R2-I3): an INVALID answer is not kept for the
    /// block's later requests. The registry keys on the hash the payload
    /// names, and a body with the right header and other transactions is
    /// INVALID under the honest block's hash: kept, it would answer the honest
    /// body too.
    #[test]
    fn only_a_valid_verdict_answers_later_requests() {
        use alloy_rpc_types_engine::PayloadStatusEnum;
        assert!(settled_status(&PayloadStatusEnum::Valid));
        assert!(!settled_status(&PayloadStatusEnum::Invalid { validation_error: "transactions root mismatch".into() }));
        assert!(!settled_status(&PayloadStatusEnum::Syncing));
        assert!(!settled_status(&PayloadStatusEnum::Accepted));
    }

    /// A taken build with one transaction, filed and handed out of the store
    /// as `take` hands it to the own-block import, and its sealed header.
    fn handed_build(number: u64) -> (B256, n42_engine_types::built_executions::BuiltExecution, reth_primitives_traits::SealedHeader<n42_header::N42Header>) {
        let header = n42_header::N42Header::from(alloy_consensus::Header {
            number,
            parent_hash: B256::repeat_byte(0xD0),
            state_root: B256::with_last_byte(number as u8),
            receipts_root: B256::repeat_byte(0xD2),
            gas_used: 21_000 + number,
            ..Default::default()
        });
        let tx: n42_tx_types::N42TxEnvelope = TransactionSigned::new_unhashed(
            reth_ethereum_primitives::Transaction::Legacy(TxLegacy { nonce: number, ..Default::default() }),
            Signature::test_signature(),
        )
        .into();
        let block = Block { header: header.clone(), body: BlockBody { transactions: vec![tx], ommers: Vec::new(), withdrawals: None } };
        let sender = Address::with_last_byte(0x5E);
        let execution = n42_engine_types::built_executions::BuiltExecution {
            block: std::sync::Arc::new(reth_primitives_traits::RecoveredBlock::new_sealed(SealedBlock::seal_slow(block), vec![sender])),
            execution_output: std::sync::Arc::new(reth_execution_types::BlockExecutionOutput {
                result: Default::default(),
                state: Default::default(),
            }),
            hashed_state: Default::default(),
            trie_updates: Default::default(),
        };
        let built_hash = execution.block.hash();
        n42_engine_types::built_executions::remember(built_hash, execution);
        let (taken_hash, taken) =
            n42_engine_types::built_executions::take_key(n42_engine_types::built_executions::BuildKey::of_sealed(&header))
                .expect("taken");
        assert_eq!(taken_hash, built_hash);
        let sealed = reth_primitives_traits::SealedHeader::seal_slow(n42_header::N42Header::from(alloy_consensus::Header { extra_data: b"view".as_slice().into(), ..header.inner }));
        (built_hash, taken, sealed)
    }

    /// `N42_HANDOFF_MOVE_BODY`: the hand-off's block is the build's body
    /// moved under the sealed header, found under the sealed hash (the
    /// engine's own conversion) and, through the alias, under the build hash;
    /// a second hand-off of the same block takes the alias as it is.
    #[test]
    fn the_handoff_moves_the_body_when_the_stores_give_it_up() {
        let (built_hash, taken, sealed) = handed_build(0x7101);
        let sealed_hash = sealed.hash();
        let body_at = taken.block.body().transactions.as_ptr();
        let (block, moved) = resealed_for_handoff(built_hash, taken.block, sealed.clone(), true, false);
        assert!(moved);
        assert_eq!(block.hash(), sealed_hash);
        assert_eq!(block.body().transactions.as_ptr(), body_at, "the body moved, not copied");
        assert_eq!(block.senders(), &[Address::with_last_byte(0x5E)]);
        assert_eq!(n42_engine_types::built_executions::find_sealed(sealed_hash).map(|found| found.hash()), Some(sealed_hash));
        let alias = n42_engine_types::built_executions::kept_block(built_hash).expect("the build hash aliases the sealed block");
        assert!(std::sync::Arc::ptr_eq(&alias, &block));
        drop(alias);
        let (again, moved_again) = resealed_for_handoff(built_hash, std::sync::Arc::clone(&block), sealed, true, false);
        assert!(moved_again, "already under the sealed header");
        assert!(std::sync::Arc::ptr_eq(&again, &block));
    }

    /// A holder outside the stores keeps the build: the body is copied as
    /// before, `moved_body` says so, and the stores keep the build.
    #[test]
    fn the_handoff_copies_the_body_a_holder_still_reads() {
        let (built_hash, taken, sealed) = handed_build(0x7102);
        let sealed_hash = sealed.hash();
        let reader = std::sync::Arc::clone(&taken.block);
        let (block, moved) = resealed_for_handoff(built_hash, taken.block, sealed, true, false);
        assert!(!moved);
        assert_eq!(block.hash(), sealed_hash);
        assert_ne!(block.body().transactions.as_ptr(), reader.body().transactions.as_ptr());
        assert!(n42_engine_types::built_executions::kept_block(built_hash).is_some_and(|kept| std::sync::Arc::ptr_eq(&kept, &reader)));
        assert_eq!(n42_engine_types::built_executions::find_sealed(sealed_hash).map(|found| found.hash()), Some(sealed_hash));
    }

    /// `N42_HANDOFF_HEAD_MOVE=number` moves the head only for an insert the
    /// tree would drop as outdated; the default moves it whenever the head is
    /// not the parent; neither moves a head that is the parent.
    #[test]
    fn the_head_move_switch_decides_by_number() {
        assert_eq!(handoff_head_move_from(Some("number")), HandoffHeadMove::Number);
        for other in [None, Some(""), Some("1"), Some("parent")] {
            assert_eq!(handoff_head_move_from(other), HandoffHeadMove::NotParent, "{other:?}");
        }
        let (parent, other) = (B256::repeat_byte(1), B256::repeat_byte(2));
        for mode in [HandoffHeadMove::NotParent, HandoffHeadMove::Number] {
            assert!(!head_move_needed(mode, parent, 9, parent, 10));
        }
        // An ancestor below the block: moved by default, not under `number`.
        assert!(head_move_needed(HandoffHeadMove::NotParent, other, 7, parent, 10));
        assert!(!head_move_needed(HandoffHeadMove::Number, other, 7, parent, 10));
        assert!(!head_move_needed(HandoffHeadMove::Number, other, 9, parent, 10));
        // A sibling at the block's height (or above): moved either way.
        assert!(head_move_needed(HandoffHeadMove::Number, other, 10, parent, 10));
        assert!(head_move_needed(HandoffHeadMove::Number, other, 11, parent, 10));
    }

    /// The parallel encoding is alloy's, byte for byte.
    #[test]
    fn parallel_block_rlp_is_alloys() {
        let txs: Vec<TransactionSigned> = (0..40u64)
            .map(|n| {
                if n % 3 == 0 {
                    let tx = TxLegacy { chain_id: Some(1), nonce: n, gas_price: 10, gas_limit: 21_000, to: TxKind::Call(Address::repeat_byte(3)), value: U256::from(n), ..Default::default() };
                    Signed::new_unchecked(tx, Signature::test_signature(), Default::default()).into()
                } else {
                    let tx = TxEip1559 { chain_id: 1, nonce: n, gas_limit: 21_000, max_fee_per_gas: 10, max_priority_fee_per_gas: 1, to: TxKind::Call(Address::repeat_byte(2)), value: U256::from(n), ..Default::default() };
                    Signed::new_unchecked(tx, Signature::test_signature(), Default::default()).into()
                }
            })
            .collect();
        let header = n42_header::N42Header::from(alloy_consensus::Header { number: 9, base_fee_per_gas: Some(7), withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH), ..Default::default() });
        let withdrawals = alloy_eips::eip4895::Withdrawals(vec![alloy_eips::eip4895::Withdrawal { index: 1, validator_index: 2, address: Address::repeat_byte(7), amount: 3 }]);
        let block = Block { header, body: BlockBody { transactions: txs, ommers: Vec::new(), withdrawals: Some(withdrawals) } };
        let sealed = SealedBlock::seal_slow(block);
        assert_eq!(encode_block_parallel(&sealed), alloy_rlp::encode(&sealed));
    }

    /// The encodings the service keeps when it answers `getPayload` are the
    /// ones the own-block import would have made for itself, byte for byte --
    /// a payload lists transactions in their EIP-2718 form, which is what the
    /// block's RLP is built from.
    #[test]
    fn the_kept_encodings_are_the_ones_a_payload_lists() {
        let txs: Vec<TransactionSigned> = (0..12u64)
            .map(|n| {
                if n % 4 == 0 {
                    let tx = TxLegacy { chain_id: Some(1), nonce: n, gas_price: 10, gas_limit: 21_000, to: TxKind::Call(Address::repeat_byte(3)), value: U256::from(n), ..Default::default() };
                    Signed::new_unchecked(tx, Signature::test_signature(), Default::default()).into()
                } else {
                    let tx = TxEip1559 { chain_id: 1, nonce: n, gas_limit: 21_000, max_fee_per_gas: 10, max_priority_fee_per_gas: 1, to: TxKind::Call(Address::repeat_byte(2)), value: U256::from(n), ..Default::default() };
                    Signed::new_unchecked(tx, Signature::test_signature(), Default::default()).into()
                }
            })
            .collect();
        let header = n42_header::N42Header::from(alloy_consensus::Header { number: 11, base_fee_per_gas: Some(7), ..Default::default() });
        let block = Block { header, body: BlockBody { transactions: txs.clone(), ommers: Vec::new(), withdrawals: None } };
        let sealed = SealedBlock::seal_slow(block);
        let (rlp, listed) = encode_block_parallel_keeping_transactions(&sealed);
        assert_eq!(rlp, alloy_rlp::encode(&sealed), "the block's RLP is unchanged");

        let n42: Vec<n42_tx_types::N42TxEnvelope> = txs.iter().cloned().map(n42_tx_types::N42TxEnvelope::from).collect();
        let n42_block = n42_tx_types::Block {
            header: sealed.header().clone(),
            body: n42_tx_types::BlockBody { transactions: n42, ommers: Vec::new(), withdrawals: None },
        };
        let recovered = reth_primitives_traits::RecoveredBlock::new_sealed(
            SealedBlock::seal_slow(n42_block),
            vec![Address::repeat_byte(1); txs.len()],
        );
        assert_eq!(listed, encoded_transactions(&recovered), "the same bytes the import used to encode for itself");

        let hash = sealed.hash();
        remember_listed(hash, listed.clone());
        assert_eq!(listed_for(hash).as_deref(), Some(&listed), "kept for the import that follows");
        // Two blocks later it is gone, and the import encodes for itself again.
        remember_listed(alloy_primitives::B256::repeat_byte(1), Vec::new());
        remember_listed(alloy_primitives::B256::repeat_byte(2), Vec::new());
        assert!(listed_for(hash).is_none(), "only the last two are kept");
    }

    /// A sibling on the same parent -- another leader's empty block after a
    /// view change -- is not executed as this node's build: its beneficiary,
    /// timestamp or rewards differ; this node's own block, which differs only
    /// in the view the extra data carries, is (loop157 W).
    #[test]
    fn a_reseal_cannot_change_blob_gas_execution_inputs() {
        let built = n42_header::N42Header::from(alloy_consensus::Header {
            excess_blob_gas: Some(0),
            blob_gas_used: Some(0),
            ..Default::default()
        });
        let mut sealed = built.clone();
        sealed.extra_data = vec![0xBB].into();
        assert!(build_executes_as_sealed(&built, None, &sealed, None));
        // BLOBBASEFEE is an execution input even without blob transactions.
        sealed.excess_blob_gas = Some(8_000_000);
        assert!(!build_executes_as_sealed(&built, None, &sealed, None));
        sealed.excess_blob_gas = built.excess_blob_gas;
        sealed.blob_gas_used = Some(131_072);
        assert!(!build_executes_as_sealed(&built, None, &sealed, None));
    }

    #[test]
    fn a_sibling_on_the_same_parent_is_not_executed_as_the_build() {
        use alloy_eips::eip4895::Withdrawal;
        let built = n42_header::N42Header::from(alloy_consensus::Header {
            number: 183,
            beneficiary: Address::repeat_byte(4),
            timestamp: 1_000,
            gas_limit: 3_423_000_000,
            base_fee_per_gas: Some(7),
            extra_data: vec![0xAA].into(),
            ..Default::default()
        });
        let rewards = [Withdrawal { index: 0, validator_index: 0, address: Address::repeat_byte(4), amount: 1 }];
        let mut ours = built.clone();
        ours.extra_data = vec![0xBB].into();
        assert!(build_executes_as_sealed(&built, Some(&rewards), &ours, Some(&rewards)));

        let mut sibling = built.clone();
        sibling.beneficiary = Address::repeat_byte(2);
        assert!(!build_executes_as_sealed(&built, Some(&rewards), &sibling, Some(&rewards)));
        let mut later = built.clone();
        later.timestamp += 1;
        assert!(!build_executes_as_sealed(&built, Some(&rewards), &later, Some(&rewards)));
        let theirs = [Withdrawal { index: 0, validator_index: 0, address: Address::repeat_byte(2), amount: 1 }];
        assert!(!build_executes_as_sealed(&built, Some(&rewards), &ours, Some(&theirs)));
        assert!(build_executes_as_sealed(&built, None, &ours, Some(&[])));
    }

    /// The header-only own-block payload lists the block's transactions, so an
    /// engine that executes it runs all of them: they decode back to the block's.
    #[test]
    fn an_own_blocks_transactions_are_listed_for_its_payload() {
        let transactions: Vec<n42_tx_types::N42TxEnvelope> = (0..5u64)
            .map(|n| {
                let tx = TxEip1559 { chain_id: 1, nonce: n, gas_limit: 21_000, max_fee_per_gas: 10, max_priority_fee_per_gas: 1, to: TxKind::Call(Address::repeat_byte(2)), value: U256::from(n), ..Default::default() };
                n42_tx_types::N42TxEnvelope::from(TransactionSigned::from(Signed::new_unchecked(tx, Signature::test_signature(), alloy_primitives::B256::with_last_byte(n as u8))))
            })
            .collect();
        let block = n42_tx_types::Block {
            header: n42_header::N42Header::from(alloy_consensus::Header { number: 129, ..Default::default() }),
            body: n42_tx_types::BlockBody { transactions: transactions.clone(), ommers: Vec::new(), withdrawals: None },
        };
        let recovered = reth_primitives_traits::RecoveredBlock::new_sealed(SealedBlock::seal_slow(block), vec![Address::repeat_byte(1); 5]);
        let listed = encoded_transactions(&recovered);
        assert_eq!(listed.len(), transactions.len());
        for (bytes, tx) in listed.iter().zip(&transactions) {
            // Compared as encodings: an envelope also caches its hash, and the
            // test's transactions carry a made-up one.
            assert_eq!(bytes.as_ref(), alloy_eips::eip2718::Encodable2718::encoded_2718(tx).as_slice());
            let decoded = <n42_tx_types::N42TxEnvelope as alloy_eips::Decodable2718>::decode_2718_exact(bytes.as_ref()).expect("decodes");
            assert_eq!(alloy_eips::eip2718::Encodable2718::encoded_2718(&decoded).as_slice(), bytes.as_ref());
        }
    }
}

/// Whether the queue's and the pool's bookkeeping for an imported block runs
/// on a worker thread (`N42_QUEUE_WORK_OFFLOAD=1`) instead of on this path.
/// Inline it walks the block twice -- once for the mined senders and nonces,
/// once for the hashes -- while the validator waits for the answer. Off until
/// a round shows the walks cost more than the delayed queue removal does
/// (round 38: a build ahead that starts first takes the mined transactions
/// again).
fn queue_work_offload() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_QUEUE_WORK_OFFLOAD").is_ok_and(|v| v == "1"))
}

/// Whether a block the direct import executed is answered VALID at once, with
/// the engine's own `newPayload` run behind the answer (`N42_DIRECT_FAST_ANSWER=1`,
/// off by default). The block was validated here; the engine's pass is
/// bookkeeping. Round 43: the engine's pass was 35 ms of a 533 ms import
/// barrier. The deep clone of the block's 163,000 transactions that
/// remembering it cost is no longer part of this choice -- both answers copy
/// it from the executed block after the import, off the vote road.
fn direct_fast_answer() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_DIRECT_FAST_ANSWER").is_ok_and(|v| v == "1"))
}

/// Whether an imported block's pool prune runs off the payload answer's path
/// (default; `N42_PRUNE_ASYNC=0` makes the answer wait for it, the behaviour
/// before round 43's loop98).
fn prune_async() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_PRUNE_ASYNC", true))
}
