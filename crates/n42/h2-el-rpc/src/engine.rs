// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! An [`ExecutionLayer`] backed by a standard Engine API endpoint.
//!
//! This is what connects HotStuff-2 to a real execution client. It speaks the
//! published Engine API rather than reth's internal handles, which means the
//! same adapter drives reth, this repo's own node, and gov5's `eth-el` mode —
//! and it does so without the consensus side taking a reth dependency, which is
//! the whole point of the seam in [`n42_h2_execution::el`].
//!
//! ## Choosing a method version
//!
//! The Engine API versions its methods by hard fork, and the mapping is not
//! one-to-one with the payload struct names, which is the main trap here:
//!
//! | payload | sidecar | method |
//! | --- | --- | --- |
//! | V1 | — | `engine_newPayloadV1` |
//! | V2 | — | `engine_newPayloadV2` (as `ExecutionPayloadInputV2`) |
//! | V3 | Cancun | `engine_newPayloadV3` |
//! | V3 | Prague (has requests) | `engine_newPayloadV4` |
//!
//! So a Prague block is a *V3* payload sent to `newPayloadV4`. Reading the
//! version off the payload struct alone sends Prague blocks to `newPayloadV3`,
//! which the execution layer rejects for a missing parameter — an error that
//! reads like a payload problem and is not one.
//!
//! Amsterdam (`ExecutionPayloadV4` / `newPayloadV5`) is deliberately refused
//! rather than guessed at. Its envelope and blobs bundle differ, and there is no
//! execution client to test the mapping against here; a wrong guess would fail
//! at the first Amsterdam block on a live chain instead of at startup.
//!
//! `forkchoiceUpdated` picks its version from the attributes, since each version
//! is defined by the fields it accepts: `parentBeaconBlockRoot` requires V3,
//! `withdrawals` requires V2. `getPayload` is asked newest-first, because each
//! of its versions answers for exactly one fork and refuses the rest.

use std::collections::HashMap;
use std::sync::Mutex;

use alloy_consensus::constants::EIP4844_TX_TYPE_ID;
use alloy_consensus::{TxEnvelope, Typed2718};
use alloy_eips::eip2718::Decodable2718;
use alloy_eips::eip7685::{Requests, RequestsOrHash};
use alloy_primitives::B256;
use alloy_rpc_types_engine::{
    CancunPayloadFields, ExecutionData, ExecutionPayload, ExecutionPayloadInputV2,
    ExecutionPayloadSidecar, ExecutionPayloadV3, ExecutionPayloadV4, ForkchoiceState,
    ForkchoiceUpdated,
    PayloadAttributes, PayloadId, PayloadStatus, PraguePayloadFields,
};
use n42_h2_execution::{ChainAhead, ChainBlock, ChainSealer, BuiltBlock, ElError, ExecutionLayer, ExecutionPath, ResolveKind};
use serde_json::{json, Value};
use tracing::{debug, info, warn};

use crate::transport::{
    JsonRpcTransport, TransportError, INVALID_PAYLOAD_ATTRIBUTES, METHOD_NOT_FOUND,
    UNKNOWN_PAYLOAD, UNSUPPORTED_FORK,
};

/// How many in-flight builds to remember the beacon root for.
///
/// A node has one build in flight at a time in the normal case; the slack covers
/// builds that were superseded before anyone collected them. Old entries are
/// dropped rather than accumulating, since a build nobody collected is never
/// coming back.
const MAX_TRACKED_BUILDS: usize = 16;

/// How long a chained build may sit unclaimed before it is thrown away.
///
/// A tenure that ends leaves exactly one behind: the chain starts the block
/// after the one it has just seen sealed, and the proposal for it never
/// comes. That one is discarded by the next request naming another parent;
/// this bound is for the case where no request comes at all, so a node that
/// stops leading does not hold a block's worth of state for the rest of the
/// leg.
const CHAIN_STALE: std::time::Duration = std::time::Duration::from_secs(20);

/// How long a discarded chained build is waited out before the request that
/// replaced it goes ahead regardless. Long enough for a build at the bench
/// tier (~250 ms) and several times over; short enough that an execution
/// layer that has stopped answering does not take the leader with it.
const CHAIN_DRAIN: std::time::Duration = std::time::Duration::from_secs(3);

/// A build the chain started before the proposal path asked for it.
///
/// At most one exists: the chain runs exactly one block ahead of the last
/// block a request named, because a block is ~1-2 GB of live state at the
/// bench tier and two of them ahead would be memory the leader cannot spare.
/// The successor is only started once this one has been taken.
#[derive(Debug)]
struct Chained {
    /// The generation it belongs to.
    generation: u64,
    /// The parent it was started on: the hash of the header this client
    /// sealed for the block the execution layer had just built.
    parent: B256,
    /// The attributes it was started with.
    attrs: PayloadAttributes,
    /// The block's number, for the log line.
    number: u64,
    /// When the request went out, which is what `lead_ms` measures from.
    started: std::time::Instant,
    /// What started it: the parent's seal, or (a start deferred under
    /// `N42_BUILD_AHEAD_AT_SEAL`) the take of the parent's own chained build.
    trigger: n42_h2_execution::BuildTrigger,
    /// The built block, when the chain task has it.
    answer: tokio::sync::oneshot::Receiver<Option<Result<BuiltBlock, ElError>>>,
}

/// The one chained build, if any.
#[derive(Debug, Default)]
struct ChainState {
    slot: Option<Chained>,
    /// Bumped whenever a chained build is thrown away. A task from a branch
    /// that has been abandoned still reads its own answer to the end, and
    /// would otherwise start the build after it: the generation is how it
    /// finds out that nobody is following it any more, so a single wrong
    /// guess costs one build and not every build after it.
    generation: u64,
    /// Connections the chain has finished with, for the next one to take.
    ///
    /// Not a detail: a chained build's answer is ~26 MB, and both ends keep
    /// their buffers per connection. A fresh connection a block would be a
    /// fresh ~26 MB buffer a block on each side, first-touched every time --
    /// which is the page-fault rate that made `serve_connection` hold its
    /// buffers in the first place. Two is enough: one generation's
    /// connection is still reading when the next one is made.
    spare: Vec<tokio::net::TcpStream>,
    /// `N42_BUILD_AHEAD_AT_SEAL=1`: a chain start refused because the slot
    /// still holds the very build that just sealed is kept here and started
    /// the moment that build is taken, instead of being dropped.
    defer_refused: bool,
    /// The start refused that way, waiting for its parent's take.
    deferred: Option<DeferredChain>,
    /// `N42_BUILD_AHEAD_GATE` ([`AheadGate`]).
    gate: AheadGate,
    /// `N42_BUILD_AHEAD_GATE=seal`: the build started on the slot's build
    /// once that one sealed, before the proposal path took it. It moves into
    /// the slot when the slot's build is taken, and is thrown away with it
    /// when that one is discarded. Always `None` under the default gate.
    next: Option<Chained>,
}

/// A chain start that the one-ahead bound held back (see
/// [`ChainState::deferred`]).
///
/// The slot held the chained build of block N-1 when N-1 sealed: N-2 had
/// not been proposed yet (its proposal takes N-1 out of the slot), so
/// starting N then would have put the leader two blocks ahead of its
/// proposals. Without this the start was dropped, and N started only at the
/// request after N-1's own proposal -- the late half of loop306S's builds,
/// 79-82 ms after the previous proposal. Kept, it starts at N-2's proposal:
/// the earliest moment the bound allows.
struct DeferredChain {
    /// The branch the sealed build belongs to; a discard abandons it.
    generation: u64,
    /// The sealer and the endpoint: what [`ChainCtx`] carries, minus the
    /// shared state (held here, that would be a cycle).
    sealer: ChainSealer,
    addr: std::net::SocketAddr,
    /// The header the execution layer sealed for N-1 and the attributes it
    /// was built with.
    built: n42_header::N42Header,
    built_with: PayloadAttributes,
    /// The view N-1 is to be proposed in.
    view: u64,
}

impl std::fmt::Debug for DeferredChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeferredChain")
            .field("generation", &self.generation)
            .field("number", &self.built.number)
            .field("view", &self.view)
            .finish_non_exhaustive()
    }
}

/// `N42_BUILD_AHEAD_AT_SEAL=1`: see [`ChainState::defer_refused`]. Default off.
fn build_ahead_at_seal() -> bool {
    n42_env::flag("N42_BUILD_AHEAD_AT_SEAL", false)
}

/// `N42_BUILD_AHEAD_GATE=seal|qc|send`: what lets the chain start block N
/// while the slot still holds the untaken chained build of N-1.
///
/// `send` (the default, today's rule): nothing does. N starts when N-1 is
/// taken, i.e. at the request that follows the previous proposal's send
/// (deferred there under `N42_BUILD_AHEAD_AT_SEAL`, dropped otherwise). On
/// loop351's `D2S12P35T64X7DRc` leg 16-17% of the builds waited for that send
/// and cycled at ~70 ms against ~44.
///
/// `seal`: N-1 having sealed is enough. N starts at once and waits in a
/// second place behind the slot ([`ChainState::next`]); "never two ahead"
/// is then counted from the seal: while N-1 is still untaken, N's own seal
/// starts nothing (N+1 is deferred under `N42_BUILD_AHEAD_AT_SEAL` until
/// N-1 is taken, dropped otherwise), so at most one unsealed build is in
/// flight and at most two sealed-or-building ones are ahead of the
/// proposals. A build started this way stands or falls with N-1: when N-1
/// is discarded (another parent asked for, its branch abandoned, nothing
/// built) N is taken out with it and waited out the same way.
///
/// `qc` is accepted and means `send`: N-1 sits in the slot only until the
/// proposal before it is sent, and no QC exists for a block before its own
/// proposal, so a QC-gated start can never be earlier than the send.
/// Anything else, or unset: `send`. Read once a client.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AheadGate {
    /// Today's rule: the successor waits for the take (after the send).
    #[default]
    Send,
    /// The successor starts at the parent's seal, one behind the slot.
    Seal,
}

impl AheadGate {
    /// The gate a value of `N42_BUILD_AHEAD_GATE` names.
    pub fn parse(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some("seal") => Self::Seal,
            // `qc` cannot be earlier than the send (see the type's docs).
            _ => Self::Send,
        }
    }

    fn from_env() -> Self {
        Self::parse(std::env::var("N42_BUILD_AHEAD_GATE").ok().as_deref())
    }
}

/// A chained build as the gate compares it: its branch, its number and the
/// parent it was started on (for a sealed header: the header's number and
/// parent hash).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChainKey {
    generation: u64,
    number: u64,
    parent: B256,
}

impl Chained {
    const fn key(&self) -> ChainKey {
        ChainKey { generation: self.generation, number: self.number, parent: self.parent }
    }
}

/// What [`chain_start_decision`] lets a sealed build's successor do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainStart {
    /// Start, into the empty slot.
    Slot,
    /// Start, into the place behind the slot (`N42_BUILD_AHEAD_GATE=seal`).
    Behind,
    /// Keep the start for the take that makes room (`N42_BUILD_AHEAD_AT_SEAL`).
    Defer,
    /// Do not start.
    Refuse,
}

/// The one-ahead rule as a function: `sealed` is the build whose seal asks
/// for its successor, `slot` and `next` what the chain holds.
fn chain_start_decision(
    gate: AheadGate,
    defer_refused: bool,
    slot: Option<ChainKey>,
    next: Option<ChainKey>,
    sealed: ChainKey,
) -> ChainStart {
    match (slot, next) {
        (None, None) => ChainStart::Slot,
        (Some(slot), None) if slot == sealed => match gate {
            AheadGate::Seal => ChainStart::Behind,
            AheadGate::Send if defer_refused => ChainStart::Defer,
            AheadGate::Send => ChainStart::Refuse,
        },
        // Two ahead of the proposals already: the successor of the build
        // behind the slot waits for the slot's take.
        (Some(_), Some(next)) if next == sealed && defer_refused => ChainStart::Defer,
        // Anything else, including a build behind an empty slot (never left
        // that way: the take moves `next` into the slot), is refused rather
        // than guessed at.
        _ => ChainStart::Refuse,
    }
}

/// Chain connections kept for reuse.
const CHAIN_SPARES: usize = 2;

/// Default deadline for one raw-channel exchange, the same as the HTTP
/// transport's request timeout.
const RAW_CHANNEL_TIMEOUT_DEFAULT_MS: u64 = 8_000;

static RAW_CHANNEL_TIMEOUT: std::sync::OnceLock<std::time::Duration> = std::sync::OnceLock::new();

/// The deadline for one raw-channel exchange (connect, request, every reply
/// frame): `N42_RAW_CHANNEL_TIMEOUT_MS`, read once, default 8 s.
pub fn raw_channel_timeout() -> std::time::Duration {
    *RAW_CHANNEL_TIMEOUT.get_or_init(|| {
        std::time::Duration::from_millis(
            n42_env::parse("N42_RAW_CHANNEL_TIMEOUT_MS", RAW_CHANNEL_TIMEOUT_DEFAULT_MS),
        )
    })
}

static OWN_BLOCK_BY_HEADER: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// Whether the leader's own block goes to its execution layer as a sealed
/// header (`N42_OWN_BLOCK_BY_HEADER`, on unless set to `0`; `0` sends the
/// payload as before). Read once: it is consulted on every own-block import.
fn own_block_by_header() -> bool {
    *OWN_BLOCK_BY_HEADER
        .get_or_init(|| n42_env::flag("N42_OWN_BLOCK_BY_HEADER", true))
}

/// Runs one raw-channel exchange under [`raw_channel_timeout`]. An
/// execution layer that stops answering mid-frame used to hold the
/// channel's lock forever; on the deadline the exchange (and the stream it
/// owns) is dropped and a `TimedOut` error returned, so the caller falls
/// back to the JSON-RPC path as it does on any other failure.
async fn within_raw_deadline<T>(
    exchange: impl std::future::Future<Output = std::io::Result<T>>,
) -> std::io::Result<T> {
    within_deadline(raw_channel_timeout(), exchange).await
}

/// [`within_raw_deadline`] for an exchange that may wait on this node: while
/// `waiting` is set (a held body waiting for its slot) the deadline does not
/// run, and the time spent so is added to it. A slot that frees late is this
/// node's delay, not the execution layer's silence (audit 2026-10 B-5).
async fn within_raw_deadline_excluding<T>(
    waiting: &std::sync::atomic::AtomicBool,
    waited_ms: &std::sync::atomic::AtomicU64,
    exchange: impl std::future::Future<Output = std::io::Result<T>>,
) -> std::io::Result<T> {
    use std::sync::atomic::Ordering;
    let deadline = raw_channel_timeout();
    let started = tokio::time::Instant::now();
    let mut until = started + deadline;
    tokio::pin!(exchange);
    loop {
        tokio::select! {
            result = &mut exchange => return result,
            () = tokio::time::sleep_until(until) => {
                let now = tokio::time::Instant::now();
                if waiting.load(Ordering::Acquire) {
                    until = now + deadline;
                    continue;
                }
                let due = started + deadline + std::time::Duration::from_millis(waited_ms.load(Ordering::Acquire));
                if now >= due {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("raw channel: no answer within {} ms", deadline.as_millis()),
                    ));
                }
                until = due;
            }
        }
    }
}

async fn within_deadline<T>(
    deadline: std::time::Duration,
    exchange: impl std::future::Future<Output = std::io::Result<T>>,
) -> std::io::Result<T> {
    match tokio::time::timeout(deadline, exchange).await {
        Ok(result) => result,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("raw channel: no answer within {} ms", deadline.as_millis()),
        )),
    }
}

/// The sealer, kept in a `Debug` client.
struct Sealer(ChainSealer);

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChainSealer")
    }
}

/// One frame of a build-on-own answer.
#[derive(Debug)]
enum BuildFrame {
    /// The execution layer offers nothing.
    Nothing,
    /// A refusal, with its message.
    Refused(String),
    /// The *built* header of the block being built, sent the moment the
    /// builder sealed it early. Only ever sent to a request that hinted.
    ChainHeader(Box<n42_header::N42Header>),
    /// The block.
    Built(Box<Result<BuiltBlock, ElError>>),
}

/// `N42_ANSWER_LAYOUT_ONLY` on a node that builds frame blocks: the request
/// tells the execution layer a compact answer may leave the hash list out
/// when its frame layout covers the block. The compact body then needs only
/// the layout (`N42_FRAME_BLOCKS=1`), which is the one thing the proposer
/// reads the hashes for otherwise.
fn answer_layout_only() -> bool {
    n42_h2_execution::answer_layout_only() && n42_tx_types::frame_blocks_requested()
}

/// The transaction-hash tail the execution layer appends when the request
/// asked for it (`request::GET_PAYLOAD_HASHED`, `BUILD_ON_OWN`'s hash tail).
///
/// Read only when this side asked, because the answer's shape follows the
/// request and the connection is reused: reading a tail that was not sent
/// would take the next answer's first bytes for it.
/// The hash tail of a build answer: `u8 1 | u32 n | n * 32 hashes`, or,
/// from an execution layer building frame blocks (`N42_FRAME_BLOCKS=1`),
/// `u8 2 | u32 n | n * 32 hashes | u32 frames | frames * (32 id | u32 count)`
/// -- the same hashes and the block's frame layout after them.
/// The third element is how many bytes the tail took on the wire.
#[allow(clippy::useless_let_if_seq)] // frame decoding loop kept as written
async fn read_hash_tail(
    stream: &mut tokio::net::TcpStream,
    asked: bool,
) -> std::io::Result<(Vec<B256>, Vec<(B256, u32)>, usize)> {
    use tokio::io::AsyncReadExt;
    if !asked {
        return Ok((Vec::new(), Vec::new(), 0));
    }
    let marker = stream.read_u8().await?;
    if marker != 1 && marker != 2 {
        return Ok((Vec::new(), Vec::new(), 1));
    }
    let n = read_bounded_u32(stream, n42_h2_execution::raw_engine::MAX_FRAME / 32).await?;
    let mut raw = vec![0u8; n * 32];
    stream.read_exact(&mut raw).await?;
    let mut bytes = 5 + raw.len();
    let hashes = raw.as_chunks::<32>().0.iter().copied().map(B256::from).collect();
    let mut frames = Vec::new();
    if marker == 2 {
        let n = read_bounded_u32(stream, n42_h2_execution::raw_engine::MAX_FRAME / 36).await?;
        let mut raw = vec![0u8; n * 36];
        stream.read_exact(&mut raw).await?;
        bytes += 4 + raw.len();
        frames = raw
            .as_chunks::<36>().0.iter()
            .map(|entry| {
                let mut count = [0u8; 4];
                count.copy_from_slice(&entry[32..]);
                (B256::from_slice(&entry[..32]), u32::from_le_bytes(count))
            })
            .collect();
    }
    Ok((hashes, frames, bytes))
}

/// Bound a raw-channel length or count before allocating. The server uses
/// a 256 MiB payload cap; replies must obey the same bound.
async fn read_bounded_u32(
    stream: &mut tokio::net::TcpStream,
    maximum: usize,
) -> std::io::Result<usize> {
    use tokio::io::AsyncReadExt;
    let value = stream.read_u32_le().await? as usize;
    if value > maximum {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "raw-channel length exceeds limit"));
    }
    Ok(value)
}

/// Reads one frame of a build-on-own answer.
async fn read_build_frame(
    stream: &mut tokio::net::TcpStream,
    beacon_root: B256,
    hashed: bool,
) -> std::io::Result<BuildFrame> {
    use tokio::io::AsyncReadExt;
    match stream.read_u8().await? {
        0 => Ok(BuildFrame::Nothing),
        2 => {
            let len = read_bounded_u32(stream, n42_h2_execution::raw_engine::MAX_FRAME).await?;
            let mut message = vec![0u8; len];
            stream.read_exact(&mut message).await?;
            Ok(BuildFrame::Refused(String::from_utf8_lossy(&message).into_owned()))
        }
        n42_h2_execution::raw_engine::reply::CHAIN_HEADER => {
            use alloy_rlp::Decodable as _;
            let len = read_bounded_u32(stream, n42_h2_execution::raw_engine::MAX_FRAME).await?;
            let mut rlp = vec![0u8; len];
            stream.read_exact(&mut rlp).await?;
            let header = n42_header::N42Header::decode(&mut &rlp[..])
                .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("chain header: {err}")))?;
            Ok(BuildFrame::ChainHeader(Box::new(header)))
        }
        1 => {
            let len = read_bounded_u32(stream, n42_h2_execution::raw_engine::MAX_FRAME).await?;
            let mut block = vec![0u8; len];
            stream.read_exact(&mut block).await?;
            // Every byte of the answer, for the "proposal sent" line.
            let mut bytes = 1 + 4 + len + 2;
            let requests = if stream.read_u8().await? == 1 {
                let n = read_bounded_u32(stream, 256).await?;
                bytes += 4;
                let mut requests = Vec::with_capacity(n);
                for _ in 0..n {
                    let len = read_bounded_u32(stream, n42_h2_execution::raw_engine::MAX_FRAME).await?;
                    let mut request = vec![0u8; len];
                    stream.read_exact(&mut request).await?;
                    bytes += 4 + len;
                    requests.push(alloy_primitives::Bytes::from(request));
                }
                Some(requests)
            } else {
                None
            };
            let bal = if stream.read_u8().await? == 1 {
                let len = read_bounded_u32(stream, n42_h2_execution::raw_engine::MAX_FRAME).await?;
                let mut bal = vec![0u8; len];
                stream.read_exact(&mut bal).await?;
                bytes += 4 + len;
                Some(alloy_primitives::Bytes::from(bal))
            } else {
                None
            };
            let (tx_hashes, frame_layout, tail) = read_hash_tail(stream, hashed).await?;
            let read_end_us = n42_h2_execution::raw_engine::unix_micros();
            let mut built = built_block_from_parts(block.into(), requests, bal, beacon_root);
            if let Ok(built) = built.as_mut() {
                built.tx_hashes = tx_hashes;
                built.frame_layout = frame_layout;
                built.answer = Some(n42_h2_execution::AnswerStamps {
                    bytes: (bytes + tail) as u64,
                    read_end_us,
                    decode_end_us: n42_h2_execution::raw_engine::unix_micros(),
                    layout_only: false,
                });
            }
            Ok(BuildFrame::Built(Box::new(built)))
        }
        // The block without its transactions (`N42_TAKE_COMPACT`): only
        // ever sent to a request that asked for it.
        n42_h2_execution::raw_engine::reply::COMPACT_BUILT => {
            let len = read_bounded_u32(stream, n42_h2_execution::raw_engine::MAX_FRAME).await?;
            let mut buf = vec![0u8; len];
            stream.read_exact(&mut buf).await?;
            let read_end_us = n42_h2_execution::raw_engine::unix_micros();
            let mut built = n42_h2_execution::raw_engine::decode_compact_answer(&buf)
                .map_err(|err| ElError::new(format!("compact answer: {err}")))
                .and_then(|answer| built_block_from_compact(answer, beacon_root));
            if let Ok(built) = built.as_mut() {
                built.answer = Some(n42_h2_execution::AnswerStamps {
                    bytes: (1 + 4 + len) as u64,
                    read_end_us,
                    decode_end_us: n42_h2_execution::raw_engine::unix_micros(),
                    // The decoder lets the hash list be absent only for a
                    // layout that covers the block.
                    layout_only: built.tx_hashes.is_empty() && built.tx_count > 0,
                });
            }
            Ok(BuildFrame::Built(Box::new(built)))
        }
        other => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("status {other}"))),
    }
}

/// Starts the build on a block the execution layer has just sealed early --
/// the chain -- when the caller said the height after it is this node's too.
///
/// The parent hash the next block carries is the hash of the header this node
/// will *propose*, not the one the builder made: consensus stamps the view
/// into the extra data and seals it with the leader's key, and that changes
/// the hash. Only the consensus side can do that, which is why the chain runs
/// through `sealer` -- the very functions the proposal uses -- rather than the
/// execution layer guessing at a parent. The view is the one the caller named
/// in its hint; if the fleet ends up proposing that block under another view
/// the seal differs, the parent differs, and the request that arrives
/// discards this build instead of taking it.
/// Which build a chain task is, so it can take its own entry out of the slot
/// the moment the execution layer says no.
#[derive(Clone, Copy, Debug)]
struct ChainWho {
    parent: B256,
    number: u64,
    started: std::time::Instant,
}

/// Takes a chained build out of the slot the moment its own task knows it
/// produced nothing, instead of leaving it there until the proposal asks.
///
/// The execution layer refuses in 0.4-1.3 ms (loop193 W1b) and the proposal's
/// request comes ~275 ms later, so a slot left full is 275 ms in which the
/// chain is known to be dead and nothing may replace it. The branch is
/// abandoned with it: nothing can follow a build that does not exist.
fn abandon_chain(
    chain: &std::sync::Arc<std::sync::Mutex<ChainState>>,
    generation: u64,
    who: ChainWho,
    el_reason: &str,
) {
    let mut state = chain.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    // The lock is what orders this against `start_chain`, which holds it from
    // spawning this task until the slot is filled.
    let mine = state
        .slot
        .as_ref()
        .is_some_and(|waiting| waiting.generation == generation && waiting.parent == who.parent);
    // `N42_BUILD_AHEAD_GATE=seal`: the build behind the slot, when it is
    // this one, or when it stands on the slot's build that just went.
    let behind_mine = state
        .next
        .as_ref()
        .is_some_and(|waiting| waiting.generation == generation && waiting.parent == who.parent);
    if mine {
        state.slot = None;
    }
    // Behind a build that does not exist, or itself the one that produced
    // nothing: dropped either way (the generation bump below stops any start
    // its task would make).
    if behind_mine || (mine && state.next.as_ref().is_some_and(|waiting| waiting.generation == generation)) {
        state.next = None;
    }
    if behind_mine && !mine {
        // Only the build behind the slot failed (`N42_BUILD_AHEAD_GATE=seal`):
        // the slot's build stands on its own parent, not on this one, and is
        // still the block the next request asks for. Bumping the generation
        // here abandoned it too, so its take read "its branch was abandoned"
        // and the leader built that height again -- without the transactions
        // the failed build's request had already held for it (stage w,
        // blocks 2164 and 2184: `own_not_committed`, BODYGATE). Only a start
        // this build's own seal deferred goes with it; the branch stays.
        let deferred_by_it = state.deferred.as_ref().is_some_and(|deferred| {
            deferred.generation == generation
                && deferred.built.number == who.number
                && deferred.built.parent_hash == who.parent
        });
        if deferred_by_it {
            state.deferred = None;
        }
    } else if state.generation == generation {
        state.generation = state.generation.wrapping_add(1);
    }
    drop(state);
    info!(
        target: "n42.h2.el",
        reason = "the execution layer produced nothing",
        el_reason,
        number = who.number,
        parent = ?who.parent,
        lead_ms = who.started.elapsed().as_millis() as u64,
        taken_from_the_slot = mine,
        "chain discarded"
    );
}

/// What a chain task needs to carry the chain on past its own build.
#[derive(Clone)]
struct ChainCtx {
    chain: std::sync::Arc<std::sync::Mutex<ChainState>>,
    sealer: ChainSealer,
    addr: std::net::SocketAddr,
    /// The branch this task belongs to; a discard abandons it.
    generation: u64,
}

fn start_chain(
    ctx: &ChainCtx,
    built: &n42_header::N42Header,
    built_with: &PayloadAttributes,
    view: u64,
) {
    // Synchronous on purpose. It is called from the very task it starts, one
    // generation on, and an `async fn` that spawned its own future type
    // would be a future containing itself.
    let mut state = ctx.chain.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    start_chain_locked(&mut state, ctx, built, built_with, view, n42_h2_execution::BuildTrigger::Seal);
}

/// [`start_chain`] under the chain's lock, which the caller holds.
fn start_chain_locked(
    state: &mut ChainState,
    ctx: &ChainCtx,
    built: &n42_header::N42Header,
    built_with: &PayloadAttributes,
    view: u64,
    trigger: n42_h2_execution::BuildTrigger,
) {
    let ChainCtx { sealer, generation, .. } = ctx;
    let generation = *generation;
    if state.generation != generation {
        debug!(
            target: "n42.h2.el",
            number = built.number,
            "no chain: this one's branch was abandoned"
        );
        return;
    }
    // One ahead, never two: a previous chained build that has not been
    // taken means the proposal is behind, and a second would be a block of
    // state nobody asked for. When the build in the slot is the very one
    // that just sealed, the start is only early, not wrong: kept, it runs
    // the moment that build is taken (`N42_BUILD_AHEAD_AT_SEAL`), or at once
    // behind it (`N42_BUILD_AHEAD_GATE=seal`).
    let sealed_key = ChainKey { generation, number: built.number, parent: built.parent_hash };
    let decision = chain_start_decision(
        state.gate,
        state.defer_refused,
        state.slot.as_ref().map(Chained::key),
        state.next.as_ref().map(Chained::key),
        sealed_key,
    );
    match decision {
        ChainStart::Slot | ChainStart::Behind => {}
        ChainStart::Defer => {
            debug!(
                target: "n42.h2.el",
                number = built.number,
                "chain deferred: the sealed build has not been taken; its successor starts when it is"
            );
            state.deferred = Some(DeferredChain {
                generation,
                sealer: std::sync::Arc::clone(sealer),
                addr: ctx.addr,
                built: built.clone(),
                built_with: built_with.clone(),
                view,
            });
            return;
        }
        ChainStart::Refuse => {
            debug!(
                target: "n42.h2.el",
                number = state.slot.as_ref().map_or(built.number, |waiting| waiting.number),
                "no chain: the previous chained build has not been taken"
            );
            return;
        }
    }
    let Some((sealed, attrs)) = (sealer)(built, built_with, view) else {
        debug!(target: "n42.h2.el", number = built.number, view, "no chain: the sealer declined");
        return;
    };
    let parent = sealed.hash_slow();
    let number = sealed.number.saturating_add(1);
    // The chained request hints in turn, so the chain carries on; `chained`
    // is only so the execution layer's build line says which builds came
    // this way.
    let next_view = view.saturating_add(1);
    let hint = n42_h2_execution::raw_engine::ChainHint { view: next_view, chained: true };
    let frame = n42_h2_execution::raw_engine::encode_build_on_own_request_layout(
        &sealed,
        &attrs,
        Some(hint),
        n42_h2_execution::compact_body(),
        n42_h2_execution::take_compact(),
        answer_layout_only(),
    );
    let beacon_root = attrs.parent_beacon_block_root.unwrap_or_default();
    let (tx, answer) = tokio::sync::oneshot::channel();
    let started = std::time::Instant::now();
    let who = ChainWho { parent, number, started };
    let ctx = ctx.clone();
    let attrs_for_task = attrs.clone();
    tokio::spawn(async move {
        let built = chain_request(ctx, who, frame, attrs_for_task, beacon_root, next_view).await;
        // The receiver is gone when the build was discarded before it
        // finished; the block is dropped with it.
        let _ = tx.send(built);
    });
    let behind = decision == ChainStart::Behind;
    info!(target: "n42.h2.el", number, ?parent, view = next_view, trigger = trigger.as_str(), behind, "chain started");
    let chained = Chained { generation, parent, attrs, number, started, trigger, answer };
    if behind {
        state.next = Some(chained);
    } else {
        state.slot = Some(chained);
    }
}

/// What a chained build's connection came back with: the block, or the
/// execution layer's reason for there not being one.
type ChainAnswer = (Option<Result<BuiltBlock, ElError>>, String);

/// One chained build: its own connection, its own request, its own answer.
///
/// A connection of its own rather than the pooled one, because the request
/// the proposal makes for the *previous* block is still being answered on
/// that one when this goes out -- that overlap is the whole gain.
async fn chain_request(
    ctx: ChainCtx,
    who: ChainWho,
    frame: Vec<u8>,
    attrs: PayloadAttributes,
    beacon_root: B256,
    view: u64,
) -> Option<Result<BuiltBlock, ElError>> {
    use tokio::io::AsyncWriteExt;
    let (chain, addr, generation) = (std::sync::Arc::clone(&ctx.chain), ctx.addr, ctx.generation);
    let spare = chain.lock().unwrap_or_else(std::sync::PoisonError::into_inner).spare.pop();
    let attempt: std::io::Result<(ChainAnswer, tokio::net::TcpStream)> = within_raw_deadline(async {
        let mut conn = match spare {
            Some(conn) => conn,
            None => {
                let conn = tokio::net::TcpStream::connect(addr).await?;
                conn.set_nodelay(true)?;
                conn
            }
        };
        conn.write_u8(n42_h2_execution::raw_engine::request::BUILD_ON_OWN).await?;
        conn.write_u32_le(frame.len() as u32).await?;
        conn.write_all(&frame).await?;
        let answer: ChainAnswer = loop {
            match read_build_frame(&mut conn, beacon_root, n42_h2_execution::compact_body()).await? {
                BuildFrame::Nothing => break (None, String::from("the execution layer offers no build on an own block")),
                BuildFrame::Refused(message) => break (None, message),
                // This build has sealed: the one after it can start now.
                BuildFrame::ChainHeader(header) => start_chain(&ctx, &header, &attrs, view),
                BuildFrame::Built(built) => break (Some(*built), String::new()),
            }
        };
        Ok((answer, conn))
    })
    .await;
    match attempt {
        Ok(((built, refusal), conn)) => {
            {
                let mut state = chain.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.spare.len() < CHAIN_SPARES {
                    state.spare.push(conn);
                }
            }
            match built {
                Some(Ok(block)) => Some(Ok(block)),
                // A build that came back as an error is no more use than one
                // that was refused, and the proposal must not inherit it.
                Some(Err(err)) => {
                    abandon_chain(&chain, generation, who, &err.to_string());
                    None
                }
                None => {
                    abandon_chain(&chain, generation, who, &refusal);
                    None
                }
            }
        }
        Err(err) => {
            abandon_chain(&chain, generation, who, &err.to_string());
            None
        }
    }
}

/// An [`ExecutionLayer`] speaking the Engine API over `T`.
#[derive(Debug)]
pub struct EngineApiClient<T> {
    transport: T,
    /// Beacon roots for builds this client started, keyed by payload id, plus
    /// the order they were inserted in so the oldest can be evicted.
    ///
    /// The Engine API does not echo `parentBeaconBlockRoot` back from
    /// `getPayload`, but re-importing the built block through `newPayload`
    /// requires it, so a build's root has to survive from the request that
    /// started it to the response that collects it.
    builds: Mutex<(HashMap<PayloadId, B256>, Vec<PayloadId>)>,
    /// Where in [`FCU_WITH_ATTRS_METHODS`] the last accepted build-starting
    /// call was, so the ladder is climbed once per chain rather than once per
    /// build: a pre-Amsterdam chain refuses V4 on every leader build, and a
    /// refused round trip on the leader's path is a refused round trip on the
    /// fleet's cycle.
    fcu_rung: std::sync::atomic::AtomicUsize,
    /// Whether the execution layer answers `n42Engine_getPayloadRaw`. Assumed
    /// until it says "method not found" once; a stock execution layer is asked
    /// exactly one extra question in its life.
    raw_payloads: std::sync::atomic::AtomicBool,
    /// Whether the execution layer answers `n42Engine_blocksByRange`, assumed
    /// until it says "method not found" once (as [`Self::raw_payloads`]).
    raw_ranges: std::sync::atomic::AtomicBool,
    /// Whether the execution layer answers `n42Engine_importRange`, assumed
    /// until it says "method not found" or `null` once.
    range_imports: std::sync::atomic::AtomicBool,
    /// Whether the execution layer answers `n42Engine_readyTransactions`,
    /// assumed until it says it has no such method.
    ready_transactions: std::sync::atomic::AtomicBool,
    /// The execution layer's `n42_lowestAvailableBlock` number, once it has
    /// answered (fixed for its life: the snapshot it was initialised from).
    lowest_available: std::sync::OnceLock<u64>,
    /// The loopback channel this repo's execution layer serves built blocks
    /// on as bytes (`payload_serve`), once its address has been asked for.
    raw_channel: tokio::sync::Mutex<RawChannel>,
    /// A second connection to the same channel for imports, so a build being
    /// collected never waits behind a block being executed.
    raw_import: tokio::sync::Mutex<RawChannel>,
    /// The build on a sealed own block: its own connection, because it runs
    /// while the own-block import holds `raw_import`.
    raw_build: tokio::sync::Mutex<RawChannel>,
    /// The endpoint for an elided block's body fetched on demand
    /// (`request::OWN_BODY`); each fetch makes a connection of its own, so
    /// it never waits behind a build or an import.
    raw_body: tokio::sync::Mutex<RawChannel>,
    /// What turns a built header into the header this node will propose and
    /// into the next block's attributes. Installed by the consensus side;
    /// without it nothing chains, which is what makes an execution layer
    /// driven by anything else behave exactly as before.
    chain_sealer: std::sync::OnceLock<Sealer>,
    /// The one build the chain has started ahead of the request for it.
    ///
    /// A plain mutex: it is only ever held to put a build in or take one out,
    /// never across a wait, and `start_chain` has to be callable from a task
    /// that is itself a chained build.
    chain: std::sync::Arc<std::sync::Mutex<ChainState>>,
}

/// State of the raw payload channel. See `payload_serve` in `bin/n42`.
#[derive(Debug, Default)]
struct RawChannel {
    /// `None` until asked; `Some(None)` for an execution layer without one.
    endpoint: Option<Option<std::net::SocketAddr>>,
    /// The connection, kept across builds. Dropped on any error and remade.
    stream: Option<tokio::net::TcpStream>,
}

impl<T: JsonRpcTransport> EngineApiClient<T> {
    /// Wraps a transport.
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            builds: Mutex::new((HashMap::new(), Vec::new())),
            fcu_rung: std::sync::atomic::AtomicUsize::new(0),
            raw_payloads: std::sync::atomic::AtomicBool::new(true),
            raw_ranges: std::sync::atomic::AtomicBool::new(true),
            range_imports: std::sync::atomic::AtomicBool::new(true),
            ready_transactions: std::sync::atomic::AtomicBool::new(true),
            lowest_available: std::sync::OnceLock::new(),
            raw_channel: tokio::sync::Mutex::new(RawChannel::default()),
            raw_import: tokio::sync::Mutex::new(RawChannel::default()),
            raw_build: tokio::sync::Mutex::new(RawChannel::default()),
            raw_body: tokio::sync::Mutex::new(RawChannel::default()),
            chain_sealer: std::sync::OnceLock::new(),
            chain: std::sync::Arc::new(std::sync::Mutex::new(ChainState {
                defer_refused: build_ahead_at_seal(),
                gate: AheadGate::from_env(),
                ..ChainState::default()
            })),
        }
    }

    /// Turns `N42_BUILD_AHEAD_AT_SEAL` on or off for this client (see
    /// [`ChainState::defer_refused`]); the environment sets it at
    /// construction.
    pub fn set_build_ahead_at_seal(&self, on: bool) {
        let mut state = self.chain.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        state.defer_refused = on;
        if !on {
            state.deferred = None;
        }
    }

    /// Sets the build-ahead gate for this client (see [`AheadGate`]); the
    /// environment (`N42_BUILD_AHEAD_GATE`) sets it at construction.
    pub fn set_build_ahead_gate(&self, gate: AheadGate) {
        let mut state = self.chain.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        state.gate = gate;
    }

    /// The chained build for `(parent, attrs)`, if the chain started exactly
    /// that one. Anything else in the slot is discarded, with the reason, and
    /// the caller asks the execution layer the ordinary way.
    ///
    /// The comparison is the whole safety argument: a chained build is taken
    /// only when its parent *hash* and its attributes are the ones the
    /// request names, so the block it produced is the block the request would
    /// have produced. Nothing is patched up to make a near-miss fit.
    async fn take_chained(
        &self,
        header: &n42_header::N42Header,
        attrs: &PayloadAttributes,
    ) -> Option<Result<BuiltBlock, ElError>> {
        let (chained, generation, deferred, promoted) = {
            // Taken under the lock and waited for outside it: the task that
            // is finishing this build puts the next one in the same slot.
            let mut state = self.chain.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let chained = state.slot.take()?;
            // `N42_BUILD_AHEAD_GATE=seal`: the build started behind this one
            // takes its place (a discard below takes it out again).
            state.slot = state.next.take();
            let promoted = state.slot.as_ref().map(Chained::key);
            (chained, state.generation, state.deferred.take(), promoted)
        };
        // Hashed only once there is something to compare it with, so a node
        // that never chains pays nothing for the chain being here.
        let parent = header.hash_slow();
        let lead_ms = chained.started.elapsed().as_millis() as u64;
        let reason = if chained.generation != generation {
            // A task from an abandoned branch filed this after the discard
            // that abandoned it.
            Some("its branch was abandoned")
        } else if chained.parent != parent {
            Some("the request names another parent")
        } else if chained.attrs != *attrs {
            Some("the request's attributes differ")
        } else if chained.started.elapsed() > CHAIN_STALE {
            Some("unclaimed past the bound")
        } else {
            None
        };
        if reason.is_none()
            && let Some(deferred) = deferred
        {
            self.start_deferred(chained.key(), promoted, deferred);
        }
        if let Some(reason) = reason {
            // Abandon the branch first: the task finishing this build would
            // otherwise start the one after it, and a single wrong guess
            // would cost a build on every view that followed.
            let orphan = self.abandon_branch();
            info!(
                target: "n42.h2.el",
                reason,
                number = chained.number,
                started_on = ?chained.parent,
                asked_for = ?parent,
                lead_ms,
                "chain discarded"
            );
            // Waited out, not just dropped. The request that follows starts
            // another build on this execution layer, and two builds drawing
            // from the transaction queue at once is the shape that cost
            // round 44 a leg: one build's take handed back while the other
            // was still taking. The block itself is thrown away -- only the
            // builder finishing is waited for -- and the bound is there so a
            // hung execution layer cannot hold the leader here.
            let drained = std::time::Instant::now();
            let _ = tokio::time::timeout(CHAIN_DRAIN, chained.answer).await;
            Self::drain_orphan(orphan).await;
            debug!(
                target: "n42.h2.el",
                drain_ms = drained.elapsed().as_millis() as u64,
                "the discarded chained build finished"
            );
            return None;
        }
        let waited = std::time::Instant::now();
        let built = chained.answer.await.ok().flatten();
        let wait_ms = waited.elapsed().as_millis() as u64;
        let Some(Ok(block)) = built else {
            // The execution layer refused it, or the connection failed. The
            // request goes to the execution layer the ordinary way -- a
            // chain that could not deliver must cost nothing more than a
            // chain that was never there -- and the branch is abandoned,
            // since anything started behind this build stands on a block
            // that does not exist.
            let orphan = self.abandon_branch();
            Self::drain_orphan(orphan).await;
            info!(
                target: "n42.h2.el",
                reason = "the chained build produced nothing",
                number = chained.number,
                lead_ms,
                wait_ms,
                "chain discarded"
            );
            return None;
        };
        info!(
            target: "n42.h2.el",
            chained = true,
            number = block.number,
            ?parent,
            lead_ms,
            wait_ms,
            trigger = chained.trigger.as_str(),
            "built ahead on the chain"
        );
        let mut block = block;
        block.started = Some(n42_h2_execution::BuildStart { at: chained.started, trigger: chained.trigger });
        Some(Ok(block))
    }

    /// Bumps the generation (every build of the branch is abandoned) and
    /// takes out the build that moved into the slot from behind the one
    /// being discarded (`N42_BUILD_AHEAD_GATE=seal`): it stands on that one.
    fn abandon_branch(&self) -> Vec<Chained> {
        let mut state = self.chain.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        state.generation = state.generation.wrapping_add(1);
        let current = state.generation;
        state.deferred = None;
        let stale = |waiting: &mut Chained| waiting.generation != current;
        state.slot.take_if(stale).into_iter().chain(state.next.take_if(stale)).collect()
    }

    /// Waits out a build taken out by [`Self::abandon_branch`], as a
    /// discarded chained build is: two builds drawing from the queue at once
    /// is what the drain is there to prevent.
    async fn drain_orphan(orphans: Vec<Chained>) {
        for orphan in orphans {
            let drained = std::time::Instant::now();
            let number = orphan.number;
            let _ = tokio::time::timeout(CHAIN_DRAIN, orphan.answer).await;
            info!(
                target: "n42.h2.el",
                reason = "the build it stood on was discarded",
                number,
                drain_ms = drained.elapsed().as_millis() as u64,
                "chain discarded"
            );
        }
    }

    /// Starts the chain start [`start_chain`] deferred for the build whose
    /// seal asked for it: `taken`, which the proposal path has just taken
    /// (the default gate), or `promoted`, the build that moved into the slot
    /// from behind it (`N42_BUILD_AHEAD_GATE=seal`). Either way the leader is
    /// kept within the one-ahead bound and no further.
    ///
    /// Only for the build it was deferred for, on the branch it was deferred
    /// on: anything else is dropped (the branch was abandoned, or the slot
    /// changed hands in between).
    fn start_deferred(&self, taken: ChainKey, promoted: Option<ChainKey>, deferred: DeferredChain) {
        let mut state = self.chain.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let owner = ChainKey {
            generation: deferred.generation,
            number: deferred.built.number,
            parent: deferred.built.parent_hash,
        };
        let belongs = deferred.generation == state.generation && (owner == taken || Some(owner) == promoted);
        if !belongs || !state.defer_refused {
            debug!(target: "n42.h2.el", number = deferred.built.number, "deferred chain start dropped: not the build taken");
            return;
        }
        let ctx = ChainCtx {
            chain: std::sync::Arc::clone(&self.chain),
            sealer: deferred.sealer,
            addr: deferred.addr,
            generation: deferred.generation,
        };
        start_chain_locked(
            &mut state,
            &ctx,
            &deferred.built,
            &deferred.built_with,
            deferred.view,
            n42_h2_execution::BuildTrigger::Send,
        );
    }

    /// Records the beacon root a build was started under.
    fn remember_build(&self, id: PayloadId, parent_beacon_block_root: B256) {
        let Ok(mut builds) = self.builds.lock() else {
            // A poisoned lock means another thread panicked mid-update. The map
            // is a cache, so losing it costs one failed collection, not
            // correctness — and taking the node down over it would be worse.
            return;
        };
        let (roots, order) = &mut *builds;
        if roots.insert(id, parent_beacon_block_root).is_none() {
            order.push(id);
        }
        while order.len() > MAX_TRACKED_BUILDS {
            let oldest = order.remove(0);
            roots.remove(&oldest);
        }
    }

    /// The beacon root a build was started under, if this client started it.
    fn recall_build(&self, id: PayloadId) -> Option<B256> {
        self.builds.lock().ok()?.0.get(&id).copied()
    }

    /// The transport, for callers that need to make a call this trait does not
    /// cover (`engine_exchangeCapabilities`, for instance).
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    async fn call<R: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: Vec<Value>,
    ) -> Result<R, TransportError> {
        let value = self.transport.call(method, params).await?;
        serde_json::from_value(value).map_err(|e| {
            TransportError::Transport(format!("{method} returned an unusable result: {e}"))
        })
    }
}

/// A sidecar that holds a requests hash other than EIP-7685's empty one
/// without its list (AM25: a profile-1 header carries its parent's) is sent
/// with `[]`. Only an execution layer that knows the parent's execution can
/// confirm it; anywhere else the block is refused as a hash mismatch, and this
/// line says why.
fn note_flattened_requests_hash(sidecar: &ExecutionPayloadSidecar) {
    if let Some(RequestsOrHash::Hash(hash)) = sidecar.prague().map(|prague| &prague.requests)
        && *hash != alloy_eips::eip7685::EMPTY_REQUESTS_HASH
    {
        warn!(
            target: "n42.h2.el",
            requests_hash = %hash,
            "a requests hash without its list goes over JSON as []; the execution layer confirms it from the parent's execution (AM25)"
        );
    }
}

/// Builds the method name and parameters for a `newPayload` call.
///
/// Split out from the call so the mapping in the module docs is testable
/// without a transport — it is the part most likely to be wrong and least
/// likely to be noticed.
pub fn new_payload_call(data: &ExecutionData) -> Result<(&'static str, Vec<Value>), ElError> {
    let ExecutionData { payload, sidecar } = data;
    match payload {
        ExecutionPayload::V1(payload) => Ok(("engine_newPayloadV1", vec![json!(payload)])),
        ExecutionPayload::V2(payload) => {
            // V2 is not sent as `ExecutionPayloadV2`: the method takes a V1
            // payload with withdrawals flattened alongside it.
            let input = ExecutionPayloadInputV2 {
                execution_payload: payload.payload_inner.clone(),
                withdrawals: Some(payload.withdrawals.clone()),
            };
            Ok(("engine_newPayloadV2", vec![json!(input)]))
        }
        ExecutionPayload::V3(payload) => {
            // Cancun added both of these, and the method requires them, so an
            // absent one is a malformed payload rather than a default.
            let versioned_hashes = sidecar.versioned_hashes().cloned().ok_or_else(|| {
                ElError::new("a V3 payload needs versioned hashes; sidecar has none")
            })?;
            let parent_beacon_block_root = sidecar.parent_beacon_block_root().ok_or_else(|| {
                ElError::new("a V3 payload needs a parent beacon block root; sidecar has none")
            })?;
            let mut params = vec![
                json!(payload),
                json!(versioned_hashes),
                json!(parent_beacon_block_root),
            ];
            // Prague is a V3 payload with requests, sent to V4. A sidecar
            // holding only a requests *hash* (a profile-1 header carries its
            // parent's, AM25) is still Prague: it goes to V4 with an empty
            // list, and the execution layer confirms the carried hash by the
            // block hash against the parent's execution
            // (`reconstruct_gov5_h2_block_carrying_requests`). Sending it to
            // V3 had reth refuse every such block.
            note_flattened_requests_hash(sidecar);
            Ok(match sidecar.prague() {
                Some(prague) => {
                    params.push(json!(prague.requests.requests().cloned().unwrap_or_default()));
                    ("engine_newPayloadV4", params)
                }
                None => ("engine_newPayloadV3", params),
            })
        }
        // Amsterdam: the same three arguments as V4 plus the requests, with the
        // access list riding inside the payload itself. Sending this block to
        // `newPayloadV4` is refused outright -- reth's version gate rejects
        // `(V4, Payload)` once Amsterdam is active -- and sending it without
        // the access list would be worse than refused: the block would import
        // serially and nothing would say why.
        ExecutionPayload::V4(payload) => {
            let versioned_hashes = sidecar.versioned_hashes().cloned().unwrap_or_default();
            let parent_beacon_block_root = sidecar.parent_beacon_block_root().ok_or_else(|| {
                ElError::new("a V4 payload needs a parent beacon block root; sidecar has none")
            })?;
            // A requests hash without its list (AM25's carried hash) goes as
            // an empty list; see the V3 arm.
            note_flattened_requests_hash(sidecar);
            let requests = sidecar.requests().cloned().unwrap_or_default();
            Ok((
                "engine_newPayloadV5",
                vec![
                    json!(payload),
                    json!(versioned_hashes),
                    json!(parent_beacon_block_root),
                    json!(requests),
                ],
            ))
        }
    }
}

/// Picks the `forkchoiceUpdated` version for a set of attributes.
///
/// Each version is defined by the fields it accepts, so the attributes decide:
/// sending `parentBeaconBlockRoot` to V2 is rejected, and so is omitting it
/// from V3 on a Cancun chain.
pub const fn forkchoice_method(attrs: Option<&PayloadAttributes>) -> &'static str {
    match attrs {
        // Without attributes this is a plain head/finalise update. V3 accepts
        // that on every post-Cancun chain, which is every chain this runs on,
        // and Amsterdam's version gate only rejects V3 when it carries
        // attributes.
        None => "engine_forkchoiceUpdatedV3",
        Some(attrs) if attrs.parent_beacon_block_root.is_some() => FCU_WITH_ATTRS_NEWEST,
        Some(attrs) if attrs.withdrawals.is_some() => "engine_forkchoiceUpdatedV2",
        Some(_) => "engine_forkchoiceUpdatedV1",
    }
}

/// The `forkchoiceUpdated` version used to *start a build*, newest first.
///
/// Amsterdam rejects `(V3, PayloadAttributes)` outright — reth's
/// `validate_version_specific_fields` returns `UNSUPPORTED_FORK` — so a chain
/// with `amsterdamTime` set needs V4 to begin a payload at all. A chain without
/// it rejects V4 the same way, so the caller falls back; see
/// [`FCU_WITH_ATTRS_METHODS`].
const FCU_WITH_ATTRS_NEWEST: &str = "engine_forkchoiceUpdatedV4";

/// Every `forkchoiceUpdated`-with-attributes version, newest first, for the
/// fallback the fork schedule would otherwise have to be carried to decide.
pub const FCU_WITH_ATTRS_METHODS: [&str; 2] =
    ["engine_forkchoiceUpdatedV4", "engine_forkchoiceUpdatedV3"];

/// The `getPayload` versions, newest first.
///
/// Each version is bound to a fork: V5 answers only for Osaka builds, V4 only
/// for Prague, V3 only for Cancun, and the execution layer refuses the others
/// with [`UNSUPPORTED_FORK`]. This client does not carry the fork schedule, so
/// it asks newest-first and takes the first version that answers. The wrong
/// choice is not merely refused, either: a Prague build collected through V3
/// arrives without its execution requests, the block re-imported from it lacks
/// the requests hash its header carries, and the leader's own execution layer
/// rejects the block it just built with "block hash mismatch".
const GET_PAYLOAD_METHODS: [&str; 4] =
    ["engine_getPayloadV6", "engine_getPayloadV5", "engine_getPayloadV4", "engine_getPayloadV3"];

/// What every `getPayload` version has in common.
///
/// V3, V4 and V5 differ in what else they carry — V4 adds execution requests,
/// V5 changes the blobs bundle — but the block, its KZG commitments and the
/// requests are all that re-importing it needs, and all three spell those the
/// same way. Reading them through one shape is what lets the version be chosen
/// at runtime.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct GetPayloadEnvelope {
    execution_payload: PayloadMaybeWithBal,
    #[serde(default)]
    blobs_bundle: BlobCommitments,
    #[serde(default)]
    execution_requests: Option<Vec<alloy_primitives::Bytes>>,
}

/// A `getPayload` payload, keeping the access list if the version carries one.
///
/// The list is *inside* `executionPayload`, not beside it: Amsterdam's envelope
/// types the field as `ExecutionPayloadV4`, which is a V3 payload plus the list.
/// Reading the field at the envelope's top level finds nothing and finds it
/// silently, because serde ignores what it does not recognise -- so the payload
/// comes back as V3, the block imports serially where it can import at all, and
/// the first sign of it is `Unsupported fork` three hops away in a follower.
///
/// Worth carrying for one reason: reth executes a block in parallel when it has
/// one and serially when it does not
/// (`payload_validator.rs::bal_path_eligible`).
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct PayloadMaybeWithBal {
    #[serde(flatten)]
    payload: ExecutionPayloadV3,
    #[serde(default)]
    block_access_list: Option<alloy_primitives::Bytes>,
    /// gov5's registry root (header element 24), a V4 field like the list.
    #[serde(default, rename = "mobileRegistryRoot")]
    mobile_registry_root: Option<B256>,
    /// The header's slot number when the envelope's version has no field for
    /// it: the node's pre-Amsterdam envelopes carry gov5's Glamsterdam tail
    /// here (`n42_engine_types::WithHeaderTail`).
    #[serde(default, rename = "slotNumber")]
    slot_number: Option<alloy_primitives::U64>,
}

#[derive(Default, serde::Deserialize)]
struct BlobCommitments {
    #[serde(default)]
    commitments: Vec<alloy_primitives::FixedBytes<48>>,
}

/// Turns a `getPayload` envelope into the node-neutral result.
///
/// `parent_beacon_block_root` is a parameter because the envelope does not carry
/// it: it was an input to the `forkchoiceUpdated` that started this build, and
/// the Engine API never echoes it back. It is nevertheless required to re-import
/// the block through `newPayload`, so the client remembers it per build — see
/// [`EngineApiClient::fork_choice_updated_with_attrs`].
pub fn built_block_from_envelope(
    value: Value,
    parent_beacon_block_root: B256,
) -> Result<BuiltBlock, ElError> {
    let envelope: GetPayloadEnvelope = serde_json::from_value(value)
        .map_err(|e| ElError::new(format!("unusable getPayload envelope: {e}")))?;

    let inner = &envelope.execution_payload.payload.payload_inner.payload_inner;
    let hash = inner.block_hash;
    let number = inner.block_number;
    let timestamp = inner.timestamp;
    let tx_count = inner.transactions.len();
    let blob_tx_hashes = blob_transaction_hashes(&inner.transactions);

    // From the bundle's KZG commitments, not from the transactions: this is the
    // list `newPayload` checks the block against, and the execution layer that
    // built it is the authority on it.
    let versioned_hashes = envelope
        .blobs_bundle
        .commitments
        .iter()
        .map(|c| alloy_eips::eip4844::kzg_to_versioned_hash(c.as_slice()))
        .collect();
    let cancun = CancunPayloadFields {
        parent_beacon_block_root,
        versioned_hashes,
    };
    let sidecar = match envelope.execution_requests {
        Some(requests) => ExecutionPayloadSidecar::v4(
            cancun,
            PraguePayloadFields {
                requests: RequestsOrHash::Requests(Requests::new(requests)),
            },
        ),
        None => ExecutionPayloadSidecar::v3(cancun),
    };

    // V4 when the build came back with an access list, V3 otherwise. The
    // variant is what carries the list to `newPayload`, and `newPayload` is
    // where reth decides between rayon workers and a `while` loop.
    let mobile_registry_root = envelope.execution_payload.mobile_registry_root;
    let tail_slot = envelope.execution_payload.slot_number.map(|slot| slot.to::<u64>());
    // A gov5 header with a slot or a root and no access list (Glamsterdam on an
    // N42-native chain, which changes the header alone): a V4 payload with an
    // empty list, as `n42_header::engine::put_header_tail` promotes one, so the
    // block reproduces on `newPayload`.
    let block_access_list = match envelope.execution_payload.block_access_list {
        Some(list) => Some(list),
        None if tail_slot.is_some() || mobile_registry_root.is_some() => Some(alloy_primitives::Bytes::new()),
        None => None,
    };
    if let Some(slot) = tail_slot
        && slot != number
    {
        return Err(ElError::new(format!("getPayload: slot number {slot} on block {number}")));
    }
    let payload = match block_access_list {
        Some(block_access_list) => ExecutionPayload::V4(ExecutionPayloadV4 {
            payload_inner: envelope.execution_payload.payload,
            block_access_list,
            // EIP-7843's slot number is a consensus-layer concept and this
            // chain has no slots: HotStuff commits a block per view, so the
            // block's own number is the only monotonic index every member
            // agrees on without being told. It is what this node will send
            // back with the block, so leader and followers derive it the same
            // way from the same block.
            slot_number: number,
            mobile_registry_root,
        }),
        None => ExecutionPayload::V3(envelope.execution_payload.payload),
    };

    Ok(BuiltBlock {
        hash,
        number,
        timestamp,
        tx_count,
        own_gas_used: None,
        execution_data: ExecutionData::new(payload, sidecar),
        blob_tx_hashes,
        header: None,
        tx_hashes: Vec::new(),
        frame_layout: Vec::new(),
        started: None,
        elided: false,
        answer: None,
    })
}

/// The hashes of the EIP-4844 transactions in a payload.
///
/// The consensus side broadcasts their sidecars separately, so blob
/// transactions that go unidentified produce a block its peers cannot validate.
///
/// A transaction that fails to decode is skipped rather than failing the block:
/// the execution layer built and accepted this payload, so a decode failure here
/// is this adapter's problem, and refusing the block over it would stall
/// consensus over a reporting detail.
fn blob_transaction_hashes(transactions: &[alloy_primitives::Bytes]) -> Vec<B256> {
    transactions
        .iter()
        .filter_map(|raw| {
            let mut slice = raw.as_ref();
            TxEnvelope::decode_2718(&mut slice).ok()
        })
        .filter(|tx| tx.ty() == EIP4844_TX_TYPE_ID)
        .map(|tx| *tx.tx_hash())
        .collect()
}

#[async_trait::async_trait]
impl<T: JsonRpcTransport> ExecutionLayer for EngineApiClient<T> {
    async fn latest_block_number(&self) -> Result<Option<u64>, ElError> {
        let hex: String = self
            .call("eth_blockNumber", vec![])
            .await
            .map_err(|e| ElError::new(e.to_string()))?;
        u64::from_str_radix(hex.trim_start_matches("0x"), 16)
            .map(Some)
            .map_err(|e| ElError::new(format!("eth_blockNumber returned {hex}: {e}")))
    }

    async fn block_by_hash(&self, hash: B256) -> Result<Option<ChainBlock>, ElError> {
        let block: Option<RpcBlock> = self
            .call("eth_getBlockByHash", vec![json!(hash), json!(true)])
            .await
            .map_err(|e| ElError::new(e.to_string()))?;
        Ok(block.map(block_parts))
    }

    async fn block_by_number(&self, number: u64) -> Result<Option<ChainBlock>, ElError> {
        // The Engine API's auth endpoint also serves the handful of `eth_`
        // methods the spec requires of it, this one among them, so no second
        // endpoint is needed to serve peers the chain.
        let block: Option<RpcBlock> = self
            .call("eth_getBlockByNumber", vec![json!(format!("0x{number:x}")), json!(true)])
            .await
            .map_err(|e| ElError::new(e.to_string()))?;
        Ok(block.map(block_parts))
    }

    // The endpoint has no request for a header alone; without the transactions
    // the answer carries their hashes only.
    async fn header_by_hash(&self, hash: B256) -> Result<Option<n42_header::N42Header>, ElError> {
        let block: Option<RpcBlock> = self
            .call("eth_getBlockByHash", vec![json!(hash), json!(false)])
            .await
            .map_err(|e| ElError::new(e.to_string()))?;
        Ok(block.map(|block| block.header.inner))
    }

    async fn header_by_number(&self, number: u64) -> Result<Option<n42_header::N42Header>, ElError> {
        let block: Option<RpcBlock> = self
            .call("eth_getBlockByNumber", vec![json!(format!("0x{number:x}")), json!(false)])
            .await
            .map_err(|e| ElError::new(e.to_string()))?;
        Ok(block.map(|block| block.header.inner))
    }

    async fn held_settlement_tags(&self) -> Result<n42_h2_execution::HeldTags, ElError> {
        Ok(n42_h2_execution::HeldTags {
            safe: self.held_tag("safe").await?,
            finalized: self.held_tag("finalized").await?,
        })
    }

    async fn lowest_available_block(&self) -> Result<u64, ElError> {
        if let Some(number) = self.lowest_available.get() {
            return Ok(*number);
        }
        let number = match self.transport.call("n42_lowestAvailableBlock", Vec::new()).await {
            Ok(value) => {
                let number = value.get("number").and_then(Value::as_str).ok_or_else(|| {
                    ElError::new(format!("unusable n42_lowestAvailableBlock answer: {value}"))
                })?;
                let digits = number.strip_prefix("0x").unwrap_or(number);
                u64::from_str_radix(digits, 16)
                    .map_err(|e| ElError::new(format!("unusable n42_lowestAvailableBlock number {number}: {e}")))?
            }
            // An execution layer without the method holds its whole chain.
            Err(TransportError::Rpc(err)) if err.code == METHOD_NOT_FOUND => 0,
            Err(err) => return Err(ElError::new(err)),
        };
        Ok(*self.lowest_available.get_or_init(|| number))
    }

    async fn blocks_by_range(&self, start: u64, count: u64, max_bytes: usize) -> Result<Option<Vec<ChainBlock>>, ElError> {
        // This repo's execution layer reads the range in one call and answers
        // with each block's RLP: no transaction is turned into a JSON object
        // and back, which per block was the range server's whole cost.
        if !self.raw_ranges.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(None);
        }
        let params = vec![json!(start), json!(count), json!(max_bytes as u64)];
        match self.transport.call("n42Engine_blocksByRange", params).await {
            Ok(Value::Null) => Ok(None),
            Ok(value) => {
                let rlps: Vec<alloy_primitives::Bytes> = serde_json::from_value(value)
                    .map_err(|e| ElError::new(format!("unusable blocksByRange answer: {e}")))?;
                rlps.iter()
                    .map(|rlp| {
                        let (header, transactions, withdrawals) = split_block_rlp(rlp)?;
                        Ok(ChainBlock { header, transactions, withdrawals: Some(withdrawals) })
                    })
                    .collect::<Result<Vec<_>, ElError>>()
                    .map(Some)
            }
            Err(TransportError::Rpc(err)) if err.code == METHOD_NOT_FOUND => {
                debug!(target: "n42.h2.el", "execution layer has no n42Engine_blocksByRange; block by block");
                self.raw_ranges.store(false, std::sync::atomic::Ordering::Relaxed);
                Ok(None)
            }
            Err(err) => Err(ElError::new(err)),
        }
    }

    async fn includability(&self, block_hash: B256) -> Result<Option<Result<(), String>>, ElError> {
        match self.transport.call("n42Engine_includability", vec![json!(block_hash)]).await {
            Ok(Value::Null) => Ok(None),
            Ok(value) => {
                let passed = value.get("passed").and_then(Value::as_bool).ok_or_else(|| {
                    ElError::new(format!("unusable includability answer: {value}"))
                })?;
                if passed {
                    Ok(Some(Ok(())))
                } else {
                    Ok(Some(Err(value.get("reason").and_then(Value::as_str).unwrap_or("refused").to_owned())))
                }
            }
            Err(TransportError::Rpc(err)) if err.code == METHOD_NOT_FOUND => Ok(None),
            Err(err) => Err(ElError::new(err)),
        }
    }

    async fn executed_ago(&self, block_hash: B256) -> Result<Option<std::time::Duration>, ElError> {
        match self.transport.call("n42Engine_executedAgo", vec![json!(block_hash)]).await {
            Ok(value) => Ok(value.as_u64().map(std::time::Duration::from_millis)),
            Err(TransportError::Rpc(err)) if err.code == METHOD_NOT_FOUND => Ok(None),
            Err(err) => Err(ElError::new(err)),
        }
    }

    async fn ready_transactions(&self) -> Result<Option<n42_h2_execution::ReadyTransactions>, ElError> {
        if !self.ready_transactions.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(None);
        }
        match self.transport.call("n42Engine_readyTransactions", Vec::new()).await {
            Ok(Value::Null) => Ok(None),
            Ok(value) => ready_transactions_from(&value).map(Some),
            Err(TransportError::Rpc(err)) if err.code == METHOD_NOT_FOUND => {
                debug!(target: "n42.h2.el", "execution layer has no n42Engine_readyTransactions; not asked again");
                self.ready_transactions.store(false, std::sync::atomic::Ordering::Relaxed);
                Ok(None)
            }
            Err(err) => Err(ElError::new(err)),
        }
    }

    async fn start_build(&self, parent: B256, attrs: PayloadAttributes) -> Result<Option<PayloadId>, ElError> {
        let beacon_root = attrs.parent_beacon_block_root;
        match self.transport.call("n42Engine_startBuild", vec![json!(parent), json!(attrs)]).await {
            Ok(value) => {
                let id: PayloadId = serde_json::from_value(value).map_err(ElError::new)?;
                if let Some(root) = beacon_root {
                    self.remember_build(id, root);
                }
                Ok(Some(id))
            }
            Err(TransportError::Rpc(err)) if err.code == METHOD_NOT_FOUND => Ok(None),
            Err(err) => Err(ElError::new(err)),
        }
    }

    async fn import_range(&self, payloads: Vec<ExecutionData>) -> Result<Option<n42_h2_execution::RangeImport>, ElError> {
        if !self.range_imports.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(None);
        }
        let params = vec![json!(payloads)];
        match self.transport.call("n42Engine_importRange", params).await {
            Ok(Value::Null) => {
                // The method exists but the node withdrew it
                // (`N42_CATCHUP_IMPORT=0`, or not a HotStuff QMDB chain).
                self.range_imports.store(false, std::sync::atomic::Ordering::Relaxed);
                Ok(None)
            }
            Ok(value) => range_import_from(&value).map(Some),
            Err(TransportError::Rpc(err)) if err.code == METHOD_NOT_FOUND => {
                debug!(target: "n42.h2.el", "execution layer has no n42Engine_importRange; block by block");
                self.range_imports.store(false, std::sync::atomic::Ordering::Relaxed);
                Ok(None)
            }
            Err(err) => Err(ElError::new(err)),
        }
    }

    async fn send_raw_transaction(&self, raw: alloy_primitives::Bytes) -> Result<B256, ElError> {
        // The Engine API's auth endpoint serves this too: the spec requires
        // it of every execution client, for exactly this use.
        self.call("eth_sendRawTransaction", vec![json!(raw)])
            .await
            .map_err(|e| ElError::new(e.to_string()))
    }

    async fn send_raw_transactions(&self, raws: Vec<alloy_primitives::Bytes>) -> usize {
        // Chunked, because a batch is one HTTP body and the execution layer
        // caps how large that may be (reth's `--rpc.max-request-size`, 15 MB by
        // default). A hex-encoded transfer is a few hundred bytes of JSON, so
        // a thousand of them is comfortably inside any such limit while still
        // being a thousand round trips saved.
        const CHUNK: usize = 1000;
        let mut accepted = 0;
        for chunk in raws.chunks(CHUNK) {
            accepted += self
                .transport
                .call_many(
                    "eth_sendRawTransaction",
                    chunk.iter().map(|raw| vec![json!(raw)]).collect(),
                )
                .await;
        }
        accepted
    }

    async fn build_on_own_block(
        &self,
        header: &n42_header::N42Header,
        attrs: PayloadAttributes,
    ) -> Option<Result<BuiltBlock, ElError>> {
        self.build_on_own_over_channel(header, attrs, None).await
    }

    async fn build_on_own_block_chaining(
        &self,
        header: &n42_header::N42Header,
        attrs: PayloadAttributes,
        chain: Option<ChainAhead>,
    ) -> Option<Result<BuiltBlock, ElError>> {
        // A build the chain already started for exactly this parent and
        // these attributes is the block this request would have asked for,
        // and it has had a head start of `lead_ms`. Anything else in the
        // slot is discarded before the ordinary request goes out.
        if let Some(built) = self.take_chained(header, &attrs).await {
            return Some(built);
        }
        self.build_on_own_over_channel(header, attrs, chain).await
    }

    fn set_chain_sealer(&self, sealer: ChainSealer) {
        let _ = self.chain_sealer.set(Sealer(sealer));
    }

    async fn own_block_body(
        &self,
        header: &n42_header::N42Header,
    ) -> Result<Option<ChainBlock>, ElError> {
        // The build registry first: it holds the block from its seal on,
        // before the own import has put it where a lookup by hash finds it.
        if let Some(block) = self.own_body_over_channel(header).await {
            return Ok(Some(block));
        }
        self.block_by_hash(header.hash_slow()).await
    }

    async fn import_own_block_by_header(
        &self,
        header: &n42_header::N42Header,
    ) -> Option<PayloadStatus> {
        let by_header = own_block_by_header();
        if !by_header {
            return None;
        }
        self.own_block_over_channel(header).await
    }

    async fn import_own_block(
        &self,
        header: Option<&n42_header::N42Header>,
        payload: ExecutionData,
    ) -> Result<PayloadStatus, ElError> {
        // `N42_OWN_BLOCK_BY_HEADER=0` sends the payload as before (the A-B).
        let by_header = own_block_by_header();
        if let (Some(header), true) = (header, by_header)
            && let Some(status) = self.own_block_over_channel(header).await {
                return Ok(status);
            }
        self.new_payload(payload).await
    }

    async fn new_payload(&self, payload: ExecutionData) -> Result<PayloadStatus, ElError> {
        // The loopback channel first; any failure falls through to JSON.
        if let Some(status) = self.new_payload_over_channel(&payload).await {
            return Ok(status);
        }
        let (method, params) = new_payload_call(&payload)?;
        debug!(target: "n42.h2.el", method, "newPayload");
        self.call(method, params).await.map_err(ElError::new)
    }

    async fn new_payload_checked(
        &self,
        path: ExecutionPath,
        payload: ExecutionData,
        checked: tokio::sync::oneshot::Sender<PayloadStatus>,
    ) -> Result<PayloadStatus, ElError> {
        if !path.uses_current_engine_api() {
            return Err(ElError::new(format!(
                "execution path {} is not implemented by the canonical Engine API adapter",
                path.label()
            )));
        }
        // The channel carries the check; JSON does not, and the vote then
        // waits for the import.
        if let Some(status) = self.new_payload_over_channel_checked(&payload, checked).await {
            return Ok(status);
        }
        self.new_payload_for(path, payload).await
    }

    async fn new_payload_body_checked(
        &self,
        path: ExecutionPath,
        body: &n42_h2_execution::ForeignBody,
        checked: tokio::sync::oneshot::Sender<PayloadStatus>,
    ) -> n42_h2_execution::BodyOutcome {
        if !path.uses_current_engine_api() || !n42_h2_execution::body_once() {
            return n42_h2_execution::BodyOutcome::NotThisWay;
        }
        self.foreign_body_over_channel(body, checked, None).await
    }

    fn holds_execution(&self) -> bool {
        // The hold rides the body road; without it there is nothing to hold.
        n42_h2_execution::body_once()
    }

    async fn new_payload_body_held(
        &self,
        path: ExecutionPath,
        body: &n42_h2_execution::ForeignBody,
        checked: tokio::sync::oneshot::Sender<PayloadStatus>,
        release: tokio::sync::oneshot::Receiver<bool>,
    ) -> n42_h2_execution::BodyOutcome {
        if !path.uses_current_engine_api() || !n42_h2_execution::body_once() {
            return n42_h2_execution::BodyOutcome::NotThisWay;
        }
        self.foreign_body_over_channel(body, checked, Some(release)).await
    }

    fn checks_only(&self) -> bool {
        // A block is checked ahead of its slot only when it came as a body,
        // and the request rides the same raw channel.
        n42_h2_execution::body_once()
    }

    async fn check_only(&self, block_hash: B256, header_rlp: alloy_primitives::Bytes) -> bool {
        self.check_only_over_channel(block_hash, &header_rlp).await
    }

    async fn claim_layout(&self, body: n42_h2_execution::ForeignBody) -> bool {
        if !body.compact {
            return false;
        }
        self.claim_layout_over_channel(&body).await
    }

    async fn fork_choice_updated(
        &self,
        state: ForkchoiceState,
    ) -> Result<ForkchoiceUpdated, ElError> {
        let method = forkchoice_method(None);
        debug!(target: "n42.h2.el", method, "forkchoiceUpdated");
        self.call(method, vec![json!(state), Value::Null])
            .await
            .map_err(ElError::new)
    }

    async fn fork_choice_updated_with_attrs(
        &self,
        state: ForkchoiceState,
        attrs: PayloadAttributes,
    ) -> Result<ForkchoiceUpdated, ElError> {
        let beacon_root = attrs.parent_beacon_block_root;
        // Newest-first, like `getPayload`, and for the same reason: this client
        // does not carry the fork schedule, and each version is bound to a fork
        // in *both* directions. Amsterdam refuses V3-with-attributes and
        // requires EIP-7843's slot number; everything before Amsterdam refuses
        // V4 and refuses a slot number outright. Sending one shape to every
        // chain therefore breaks whichever chain it was not written for, which
        // is how a fix for an Amsterdam fleet stopped a Prague one.
        //
        // So the newest shape is tried and the older one answers for the older
        // chain. The fallback covers both refusals a wrong version produces:
        // `UNSUPPORTED_FORK` for the method and `INVALID_PAYLOAD_ATTRIBUTES`
        // for the field.
        // Only the post-Cancun shape has two candidate versions. Attributes
        // without a beacon root belong to an older fork and their version is
        // decided by the fields alone, with nothing to fall back to.
        let older = [forkchoice_method(Some(&attrs))];
        let ladder: &[&str] = if attrs.parent_beacon_block_root.is_some() {
            &FCU_WITH_ATTRS_METHODS
        } else {
            &older
        };
        let mut last: Option<ElError> = None;
        let mut updated: Option<ForkchoiceUpdated> = None;
        // Start from the rung that answered last time. The chain does not
        // change fork under a running client, so a version it refused once it
        // refuses every time, and paying that refusal per build was measured
        // as one more round trip on every leader path of a pre-Amsterdam fleet.
        let start = self.fcu_rung.load(std::sync::atomic::Ordering::Relaxed).min(ladder.len() - 1);
        for (rung, &method) in ladder.iter().enumerate().skip(start) {
            let mut attempt = attrs.clone();
            if method == "engine_forkchoiceUpdatedV3" {
                attempt.slot_number = None;
            }
            debug!(target: "n42.h2.el", method, "forkchoiceUpdated with attributes");
            match self.call(method, vec![json!(state), json!(attempt)]).await {
                Ok(value) => {
                    self.fcu_rung.store(rung, std::sync::atomic::Ordering::Relaxed);
                    updated = Some(value);
                    break;
                }
                Err(TransportError::Rpc(err))
                    if err.code == UNSUPPORTED_FORK || err.code == INVALID_PAYLOAD_ATTRIBUTES =>
                {
                    last = Some(ElError::new(err));
                }
                Err(err) => return Err(ElError::new(err)),
            }
        }
        let updated = updated.ok_or_else(|| {
            last.unwrap_or_else(|| ElError::new("no forkchoiceUpdated version accepted the attributes"))
        })?;

        // Remember what this build was started under, so collecting it can
        // rebuild a sidecar the block can be re-imported with.
        if let (Some(id), Some(root)) = (updated.payload_id, beacon_root) {
            self.remember_build(id, root);
        }
        Ok(updated)
    }

    async fn resolve_payload(
        &self,
        id: PayloadId,
        _kind: ResolveKind,
    ) -> Option<Result<BuiltBlock, ElError>> {
        // `ResolveKind::WaitForPending` has no Engine API equivalent: getPayload
        // returns the best payload available at the moment of the call and the
        // execution layer may stop building after serving it. The wait therefore
        // happens on the caller's side, in how long it lets the build run before
        // asking. Honouring the kind by polling here would be worse — each call
        // may terminate the build.
        //
        // A build this client did not start has no remembered root. Zero is the
        // honest stand-in — it is what a pre-Cancun chain uses — and the block
        // will fail its own `newPayload` check rather than being imported under
        // a root nobody agreed to.
        let beacon_root = self.recall_build(id).unwrap_or_default();
        // The loopback channel first: the block as bytes, nothing hex-encoded
        // or parsed. Any failure on it falls through to the JSON forms.
        if let Some(answer) = self.resolve_over_channel(id, beacon_root).await {
            return answer;
        }
        // This repo's execution layer answers with the block's RLP, which
        // skips a 24 MB JSON document each way and the decode the validator
        // then needed to find the header. Anything else falls through to the
        // Engine API's own shape below.
        if self.raw_payloads.load(std::sync::atomic::Ordering::Relaxed) {
            match self.transport.call("n42Engine_getPayloadRaw", vec![json!(id)]).await {
                Ok(Value::Null) => return None,
                Ok(value) => {
                    debug!(target: "n42.h2.el", "getPayloadRaw");
                    return Some(built_block_from_raw(value, beacon_root));
                }
                Err(TransportError::Rpc(err)) if err.code == METHOD_NOT_FOUND => {
                    debug!(target: "n42.h2.el", "execution layer has no n42Engine_getPayloadRaw; using getPayload");
                    self.raw_payloads.store(false, std::sync::atomic::Ordering::Relaxed);
                }
                Err(TransportError::Rpc(err)) if err.code == UNKNOWN_PAYLOAD => return None,
                Err(err) => return Some(Err(ElError::new(err))),
            }
        }
        for method in GET_PAYLOAD_METHODS {
            match self.transport.call(method, vec![json!(id)]).await {
                Ok(value) => {
                    debug!(target: "n42.h2.el", method, "getPayload");
                    return Some(built_block_from_envelope(value, beacon_root));
                }
                // Wrong version for this build's fork: ask the next one down.
                Err(TransportError::Rpc(err)) if err.code == UNSUPPORTED_FORK => {}
                // A build the execution layer does not know about is an absent
                // result, not a failure: the driver retries or moves on.
                Err(TransportError::Rpc(err)) if err.code == UNKNOWN_PAYLOAD => return None,
                Err(err) => return Some(Err(ElError::new(err))),
            }
        }
        Some(Err(ElError::new(
            "no getPayload version accepted this build; the execution layer is on a fork this \
             adapter does not know",
        )))
    }
}

impl<T: JsonRpcTransport> EngineApiClient<T> {
    /// The role the execution layer names (`n42Engine_nodeRole`); `None` for
    /// one that has no such method, as any without a role. An observer says
    /// so in `me`.
    pub async fn node_role(&self, me: Option<&str>) -> Result<Option<String>, ElError> {
        match self.transport.call("n42Engine_nodeRole", me.map(|me| json!(me)).into_iter().collect()).await {
            Ok(Value::Null) => Ok(None),
            Ok(Value::String(role)) => Ok(Some(role)),
            Ok(other) => Err(ElError::new(format!("unusable role: {other}"))),
            Err(TransportError::Rpc(err)) if err.code == METHOD_NOT_FOUND => Ok(None),
            Err(err) => Err(ElError::new(err)),
        }
    }

    /// Learns the raw channel's address once, from `n42Engine_payloadEndpoint`.
    async fn raw_endpoint(&self, channel: &mut RawChannel) -> Option<std::net::SocketAddr> {
        if channel.endpoint.is_none() {
            let found = match self.transport.call("n42Engine_payloadEndpoint", vec![]).await {
                Ok(Value::String(addr)) => addr.parse::<std::net::SocketAddr>().ok(),
                Ok(_) => None,
                Err(TransportError::Rpc(err)) if err.code == METHOD_NOT_FOUND => None,
                Err(err) => {
                    debug!(target: "n42.h2.el", %err, "asking for the raw payload endpoint");
                    return None;
                }
            };
            debug!(target: "n42.h2.el", ?found, "raw payload endpoint");
            channel.endpoint = Some(found);
        }
        *channel.endpoint.as_ref()?
    }

    /// The body of a block this node built, by its sealed header, over the
    /// raw channel (`request::OWN_BODY`). `None` when there is no channel,
    /// the execution layer no longer keeps the build, or the request failed:
    /// the caller asks for the block by hash.
    async fn own_body_over_channel(&self, header: &n42_header::N42Header) -> Option<ChainBlock> {
        let addr = {
            let mut channel = self.raw_body.lock().await;
            self.raw_endpoint(&mut channel).await?
        };
        let started = std::time::Instant::now();
        match request_own_body(addr, header).await {
            Ok(Ok(block)) => {
                info!(
                    target: "n42.h2.el",
                    number = header.number,
                    txs = block.transactions.len(),
                    fetch_ms = started.elapsed().as_millis() as u64,
                    "elided block's body fetched from the execution layer"
                );
                Some(block)
            }
            Ok(Err(message)) => {
                debug!(target: "n42.h2.el", number = header.number, %message, "own body refused; asking by hash");
                None
            }
            Err(err) => {
                debug!(target: "n42.h2.el", number = header.number, %err, "own body request failed; asking by hash");
                None
            }
        }
    }

    /// Hands a payload to the execution layer over the raw channel.
    ///
    /// `None` means "not this way" and the caller uses JSON.
    /// The own-block import by sealed header (`request::OWN_BLOCK`). `None`
    /// when there is no raw channel, the execution layer no longer keeps the
    /// build, or the request failed: the caller sends the payload instead.
    async fn own_block_over_channel(&self, header: &n42_header::N42Header) -> Option<PayloadStatus> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut channel = self.raw_import.lock().await;
        let addr = self.raw_endpoint(&mut channel).await?;
        let started = std::time::Instant::now();
        let frame = alloy_rlp::encode(header);
        let taken = channel.stream.take();
        let attempt: std::io::Result<(Option<PayloadStatus>, tokio::net::TcpStream)> = within_raw_deadline(async {
            let mut conn = match taken {
                Some(stream) => stream,
                None => {
                    let stream = tokio::net::TcpStream::connect(addr).await?;
                    stream.set_nodelay(true)?;
                    stream
                }
            };
            let stream = &mut conn;
            stream.write_u8(n42_h2_execution::raw_engine::request::OWN_BLOCK).await?;
            stream.write_u32_le(frame.len() as u32).await?;
            stream.write_all(&frame).await?;
            let status = match stream.read_u8().await? {
                1 => {
                    let len = read_bounded_u32(stream, n42_h2_execution::raw_engine::MAX_FRAME).await?;
                    let mut buf = vec![0u8; len];
                    stream.read_exact(&mut buf).await?;
                    Some(
                        n42_h2_execution::raw_engine::decode_payload_status(&buf)
                            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?,
                    )
                }
                2 => {
                    let len = read_bounded_u32(stream, n42_h2_execution::raw_engine::MAX_FRAME).await?;
                    let mut message = vec![0u8; len];
                    stream.read_exact(&mut message).await?;
                    debug!(target: "n42.h2.el", message = %String::from_utf8_lossy(&message), "own block by header refused; sending the payload");
                    None
                }
                other => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("status {other}"))),
            };
            Ok((status, conn))
        })
        .await;
        match attempt {
            Ok((status, conn)) => {
                channel.stream = Some(conn);
                if let Some(status) = &status {
                    tracing::info!(
                        target: "n42.h2.el",
                        round_trip_ms = started.elapsed().as_millis() as u64,
                        status = ?status.status,
                        "own block imported by header"
                    );
                }
                status
            }
            Err(err) => {
                debug!(target: "n42.h2.el", %err, "own block by header failed; sending the payload");
                None
            }
        }
    }

    /// The build on a sealed own block (`request::BUILD_ON_OWN`): the sealed
    /// header and the next block's attributes go over the raw channel, the
    /// built block comes back in `GET_PAYLOAD`'s shape. `None` when there is
    /// no raw channel, the execution layer refused (no build kept, no direct
    /// builder) or the request failed: the caller builds ahead the ordinary
    /// way.
    async fn build_on_own_over_channel(
        &self,
        header: &n42_header::N42Header,
        attrs: PayloadAttributes,
        chain: Option<ChainAhead>,
    ) -> Option<Result<BuiltBlock, ElError>> {
        use tokio::io::AsyncWriteExt;
        let mut channel = self.raw_build.lock().await;
        let addr = self.raw_endpoint(&mut channel).await?;
        let started = std::time::Instant::now();
        let beacon_root = attrs.parent_beacon_block_root.unwrap_or_default();
        // The hint goes out only when consensus said the height after this
        // one is ours *and* a sealer is installed: the chain needs both ends,
        // and without the hint the execution layer answers exactly as it did
        // before any of this existed.
        let sealer = self.chain_sealer.get().map(|sealer| std::sync::Arc::clone(&sealer.0));
        let hint = chain.zip(sealer.as_ref()).map(|(chain, _)| n42_h2_execution::raw_engine::ChainHint {
            view: chain.view,
            chained: false,
        });
        // The transaction hashes come back with the block when this node
        // makes compact bodies: they are what one names its transactions by,
        // and only the builder has them without hashing 26 MB again.
        let hashed = n42_h2_execution::compact_body();
        // `N42_TAKE_COMPACT`: the block comes back without its
        // transactions, which the proposal does not carry either.
        let frame = n42_h2_execution::raw_engine::encode_build_on_own_request_layout(
            header,
            &attrs,
            hint,
            hashed,
            n42_h2_execution::take_compact(),
            answer_layout_only(),
        );
        let chain_state = std::sync::Arc::clone(&self.chain);
        // The generation as it stands now: a discard just before this call
        // has already bumped it, so a chain started from here belongs to the
        // branch the proposal is actually on.
        let generation =
            chain_state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).generation;
        let taken = channel.stream.take();
        let attempt: std::io::Result<(Option<Result<BuiltBlock, ElError>>, tokio::net::TcpStream)> = within_raw_deadline(async {
            let mut conn = match taken {
                Some(stream) => stream,
                None => {
                    let stream = tokio::net::TcpStream::connect(addr).await?;
                    stream.set_nodelay(true)?;
                    stream
                }
            };
            conn.write_u8(n42_h2_execution::raw_engine::request::BUILD_ON_OWN).await?;
            conn.write_u32_le(frame.len() as u32).await?;
            conn.write_all(&frame).await?;
            let answer = loop {
                match read_build_frame(&mut conn, beacon_root, hashed).await? {
                    BuildFrame::Nothing => break None,
                    BuildFrame::Refused(message) => {
                        debug!(
                            target: "n42.h2.el",
                            %message,
                            "build on the sealed block refused; building ahead the ordinary way"
                        );
                        break None;
                    }
                    // This block is sealed; the one after it can start now,
                    // before this one is encoded and sent (~30 ms and ~26 MB)
                    // and before the proposal that follows.
                    BuildFrame::ChainHeader(built) => {
                        if let (Some(sealer), Some(ahead)) = (sealer.as_ref(), chain) {
                            let ctx = ChainCtx {
                                chain: std::sync::Arc::clone(&chain_state),
                                sealer: std::sync::Arc::clone(sealer),
                                addr,
                                generation,
                            };
                            start_chain(&ctx, &built, &attrs, ahead.view);
                        }
                    }
                    BuildFrame::Built(built) => {
                        debug!(
                            target: "n42.h2.el",
                            channel_ms = started.elapsed().as_millis() as u64,
                            "block built on the sealed block collected"
                        );
                        break Some(*built);
                    }
                }
            };
            Ok((answer, conn))
        })
        .await;
        match attempt {
            Ok((answer, conn)) => {
                channel.stream = Some(conn);
                answer
            }
            Err(err) => {
                debug!(target: "n42.h2.el", %err, "build on the sealed block failed on the channel; building ahead the ordinary way");
                channel.stream = None;
                None
            }
        }
    }

    /// [`Self::new_payload_over_channel`] with the `CHECKED` frame delivered
    /// on `checked` as it arrives, and the connection held by this request
    /// alone rather than under the channel's lock: under deferred execution
    /// the next block's request goes out while this one executes (the
    /// execution layer orders them by parent), so each takes a connection
    /// of its own when the shared one is busy.
    async fn new_payload_over_channel_checked(
        &self,
        payload: &ExecutionData,
        checked: tokio::sync::oneshot::Sender<PayloadStatus>,
    ) -> Option<PayloadStatus> {
        use n42_h2_execution::raw_engine::reply;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (addr, taken) = {
            let mut channel = self.raw_import.lock().await;
            let addr = self.raw_endpoint(&mut channel).await?;
            (addr, channel.stream.take())
        };
        let started = std::time::Instant::now();
        let frame = n42_h2_execution::raw_engine::encode_execution_data(payload);
        let mut checked = Some(checked);
        let attempt: std::io::Result<(PayloadStatus, tokio::net::TcpStream)> = within_raw_deadline(async {
            let mut conn = match taken {
                Some(stream) => stream,
                None => {
                    let stream = tokio::net::TcpStream::connect(addr).await?;
                    stream.set_nodelay(true)?;
                    stream
                }
            };
            conn.write_u8(n42_h2_execution::raw_engine::request::NEW_PAYLOAD).await?;
            conn.write_u32_le(frame.len() as u32).await?;
            conn.write_all(&frame).await?;
            loop {
                let kind = conn.read_u8().await?;
                let len = read_bounded_u32(&mut conn, n42_h2_execution::raw_engine::MAX_FRAME).await?;
                let mut buf = vec![0u8; len];
                conn.read_exact(&mut buf).await?;
                match kind {
                    reply::CHECKED | reply::VALUE => {
                        let status = n42_h2_execution::raw_engine::decode_payload_status(&buf)
                            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                        if kind == reply::VALUE {
                            return Ok((status, conn));
                        }
                        if let Some(sender) = checked.take() {
                            debug!(
                                target: "n42.h2.el",
                                check_ms = started.elapsed().as_millis() as u64,
                                status = ?status.status,
                                "raw newPayload: checked"
                            );
                            let _ = sender.send(status);
                        }
                    }
                    reply::ERROR => {
                        return Err(std::io::Error::other(String::from_utf8_lossy(&buf).into_owned()));
                    }
                    other => {
                        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("status {other}")));
                    }
                }
            }
        })
        .await;
        match attempt {
            Ok((status, conn)) => {
                // Back into the shared slot when it is free; a second
                // connection this request opened beside a busy one is
                // simply closed.
                let mut channel = self.raw_import.lock().await;
                if channel.stream.is_none() {
                    channel.stream = Some(conn);
                }
                if frame.len() > 1_000_000 {
                    debug!(
                        target: "n42.h2.el",
                        bytes = frame.len(),
                        round_trip_ms = started.elapsed().as_millis() as u64,
                        status = ?status.status,
                        "raw newPayload (checked)"
                    );
                }
                Some(status)
            }
            Err(err) => {
                debug!(target: "n42.h2.el", %err, "raw newPayload channel failed; using JSON for this block");
                None
            }
        }
    }

    /// The foreign-body import (`request::FOREIGN_BODY`): the block goes to
    /// the execution layer as the bytes the gossip delivered it in, and is
    /// decoded there once instead of here, re-encoded as a payload, and
    /// parsed again on the other side -- 51.5 ms of hand-off and 55 ms of
    /// `convert_payload_to_block` on a 261 ms R1 (loop179).
    ///
    /// `None` is "not this way", and only ever before the execution layer
    /// has answered anything: no channel, an execution layer that does not
    /// serve the request, one that refused this body, or a connection that
    /// failed before the first frame. The caller then sends the block as a
    /// `NEW_PAYLOAD` payload. A failure *after* the check has been released
    /// is `Some(Err(..))`: that block is already being imported over there
    /// and must not be sent a second time.
    ///
    /// With `release` the request is held (`request::HOLD_EXECUTION`,
    /// `N42_VOTE_BEFORE_SLOT`): after the CHECKED frame the release byte is
    /// written once `release` answers -- [`release::EXECUTE`] for `true`,
    /// [`release::DROP`] for `false` or a dropped sender -- and the answer is
    /// read after it.
    ///
    /// [`release::EXECUTE`]: n42_h2_execution::raw_engine::release::EXECUTE
    /// [`release::DROP`]: n42_h2_execution::raw_engine::release::DROP
    async fn foreign_body_over_channel(
        &self,
        body: &n42_h2_execution::ForeignBody,
        checked: tokio::sync::oneshot::Sender<PayloadStatus>,
        release: Option<tokio::sync::oneshot::Receiver<bool>>,
    ) -> n42_h2_execution::BodyOutcome {
        use n42_h2_execution::raw_engine::reply;
        use n42_h2_execution::BodyOutcome;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (addr, taken) = {
            let mut channel = self.raw_import.lock().await;
            let Some(addr) = self.raw_endpoint(&mut channel).await else {
                return BodyOutcome::NotThisWay;
            };
            (addr, channel.stream.take())
        };
        let started = std::time::Instant::now();
        let frame = n42_h2_execution::raw_engine::encode_foreign_body_from(
            body.block_hash,
            body.profile,
            &body.rlp,
            body.source,
        );
        let mut checked = Some(checked);
        let held = release.is_some();
        let mut release = release;
        // Set when a held block was dropped here: its error answer is the
        // drop's, not a failure worth a warning.
        let mut dropped = false;
        // Set once the execution layer has said anything about this block:
        // from there on a failure is this block's failure, not a reason to
        // send it again.
        let mut committed = false;
        // Set when the execution layer asked for named transactions instead
        // of answering: not a failure, and not a reason to send the block
        // another way.
        let mut needs: Option<Vec<u32>> = None;
        let waiting = std::sync::atomic::AtomicBool::new(false);
        let waited_ms = std::sync::atomic::AtomicU64::new(0);
        let attempt: std::io::Result<(PayloadStatus, tokio::net::TcpStream)> = within_raw_deadline_excluding(&waiting, &waited_ms, async {
            let mut conn = match taken {
                Some(stream) => stream,
                None => {
                    let stream = tokio::net::TcpStream::connect(addr).await?;
                    stream.set_nodelay(true)?;
                    stream
                }
            };
            // The same frame either way; the request kind says which shape
            // the body inside it has.
            let kind = if body.compact {
                n42_h2_execution::raw_engine::request::COMPACT_BODY
            } else {
                n42_h2_execution::raw_engine::request::FOREIGN_BODY
            };
            if held {
                conn.write_u8(n42_h2_execution::raw_engine::request::HOLD_EXECUTION).await?;
            }
            conn.write_u8(kind).await?;
            conn.write_u32_le(frame.len() as u32).await?;
            conn.write_all(&frame).await?;
            loop {
                let kind = conn.read_u8().await?;
                let len = read_bounded_u32(&mut conn, n42_h2_execution::raw_engine::MAX_FRAME).await?;
                let mut buf = vec![0u8; len];
                conn.read_exact(&mut buf).await?;
                match kind {
                    reply::CHECKED | reply::VALUE => {
                        let status = n42_h2_execution::raw_engine::decode_payload_status(&buf)
                            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                        committed = true;
                        if kind == reply::VALUE {
                            return Ok((status, conn));
                        }
                        if let Some(sender) = checked.take() {
                            debug!(
                                target: "n42.h2.el",
                                check_ms = started.elapsed().as_millis() as u64,
                                status = ?status.status,
                                "raw foreign body: checked"
                            );
                            let _ = sender.send(status);
                        }
                        // The vote is out; the execution waits for its slot,
                        // on this node's time, not the deadline's.
                        if let Some(release) = release.take() {
                            let wait_started = std::time::Instant::now();
                            waiting.store(true, std::sync::atomic::Ordering::Release);
                            let execute = release.await.unwrap_or(false);
                            waited_ms.fetch_add(
                                u64::try_from(wait_started.elapsed().as_millis()).unwrap_or(u64::MAX),
                                std::sync::atomic::Ordering::Release,
                            );
                            waiting.store(false, std::sync::atomic::Ordering::Release);
                            dropped = !execute;
                            conn.write_u8(if execute {
                                n42_h2_execution::raw_engine::release::EXECUTE
                            } else {
                                n42_h2_execution::raw_engine::release::DROP
                            })
                            .await?;
                        }
                    }
                    reply::NEED_TXNS => {
                        // Not a refusal: the block is this block, and the
                        // execution layer will take it again once these
                        // positions are supplied.
                        needs = Some(
                            n42_h2_execution::raw_engine::decode_need_txns(&buf)
                                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?,
                        );
                        return Err(std::io::Error::other("needs transactions"));
                    }
                    reply::ERROR => {
                        let message = String::from_utf8_lossy(&buf).into_owned();
                        // The execution layer declining the request itself
                        // (an older binary, no direct import, a body it
                        // cannot read) -- the caller sends the payload.
                        return Err(std::io::Error::other(message));
                    }
                    other => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("status {other}"),
                        ));
                    }
                }
            }
        })
        .await;
        match attempt {
            Ok((status, conn)) => {
                let mut channel = self.raw_import.lock().await;
                if channel.stream.is_none() {
                    channel.stream = Some(conn);
                }
                debug!(
                    target: "n42.h2.el",
                    bytes = frame.len(),
                    round_trip_ms = started.elapsed().as_millis() as u64,
                    status = ?status.status,
                    "raw foreign body"
                );
                BodyOutcome::Answered(Ok(status))
            }
            Err(_) if needs.is_some() => {
                let indices = needs.unwrap_or_default();
                debug!(
                    target: "n42.h2.el",
                    block = ?body.block_hash,
                    wanted = indices.len(),
                    "the execution layer wants named transactions of this block"
                );
                BodyOutcome::NeedTxns(indices)
            }
            Err(err) if committed && dropped => {
                debug!(target: "n42.h2.el", block = ?body.block_hash, %err, "held foreign body dropped before its execution");
                BodyOutcome::Answered(Err(ElError::new(n42_h2_execution::HELD_IMPORT_DROPPED)))
            }
            Err(err) if committed => {
                warn!(
                    target: "n42.h2.el",
                    block = ?body.block_hash,
                    %err,
                    "the foreign body failed after the execution layer took it; not sending it again"
                );
                BodyOutcome::Answered(Err(ElError::new(err)))
            }
            Err(err) => {
                // Said where a fleet's logs show it: a body that falls back
                // costs the whole payload road, and a leg that fell back
                // silently would be read as the body road's number.
                warn!(
                    target: "n42.h2.el",
                    block = ?body.block_hash,
                    compact = body.compact,
                    %err,
                    "foreign body refused; sending the payload for this block"
                );
                BodyOutcome::NotThisWay
            }
        }
    }

    /// A check-only request over the raw channel
    /// (`request::CHECK_ONLY`, `N42_CHECK_BEFORE_SLOT`): one request, one
    /// frame back. `true` only for a CHECKED frame vouching for exactly
    /// `block_hash` ([`n42_h2_execution::vouches_for`]); an ERROR frame, a
    /// CHECKED frame naming another block, a malformed answer, no channel or
    /// a failed connection are all `false`, and the caller's vote waits for
    /// the import's own check.
    async fn check_only_over_channel(&self, block_hash: B256, header_rlp: &[u8]) -> bool {
        use n42_h2_execution::raw_engine::{reply, request};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (addr, taken) = {
            let mut channel = self.raw_import.lock().await;
            let Some(addr) = self.raw_endpoint(&mut channel).await else { return false };
            (addr, channel.stream.take())
        };
        let started = std::time::Instant::now();
        // Taken out of the channel and put back only after the whole answer
        // was read, as every request on it does.
        let attempt: std::io::Result<(u8, Vec<u8>, tokio::net::TcpStream)> = within_raw_deadline(async {
            let mut conn = match taken {
                Some(stream) => stream,
                None => {
                    let stream = tokio::net::TcpStream::connect(addr).await?;
                    stream.set_nodelay(true)?;
                    stream
                }
            };
            let len = u32::try_from(header_rlp.len())
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "header too large"))?;
            let mut frame = Vec::with_capacity(header_rlp.len() + 5);
            frame.push(request::CHECK_ONLY);
            frame.extend_from_slice(&len.to_le_bytes());
            frame.extend_from_slice(header_rlp);
            conn.write_all(&frame).await?;
            let kind = conn.read_u8().await?;
            let len = read_bounded_u32(&mut conn, 1 << 20).await?;
            let mut buf = vec![0u8; len];
            conn.read_exact(&mut buf).await?;
            Ok((kind, buf, conn))
        })
        .await;
        let (kind, buf, conn) = match attempt {
            Ok(answer) => answer,
            Err(err) => {
                debug!(target: "n42.h2.el", block = ?block_hash, %err, "check-only request failed; the vote waits for the import");
                return false;
            }
        };
        {
            let mut channel = self.raw_import.lock().await;
            if channel.stream.is_none() {
                channel.stream = Some(conn);
            }
        }
        let vouched = kind == reply::CHECKED
            && n42_h2_execution::raw_engine::decode_payload_status(&buf)
                .is_ok_and(|status| n42_h2_execution::vouches_for(block_hash, &status));
        debug!(
            target: "n42.h2.el",
            block = ?block_hash,
            vouched,
            kind,
            round_trip_us = started.elapsed().as_micros() as u64,
            "check-only answer"
        );
        vouched
    }

    /// A layout claim over the raw channel (`request::CLAIM_LAYOUT`, audit
    /// 2026-10 round 2, R2-X4): one request, one frame back. `true` only for
    /// a VALUE frame; an ERROR frame, no channel or a failed connection are
    /// `false`, and the claim is simply not filed.
    async fn claim_layout_over_channel(&self, body: &n42_h2_execution::ForeignBody) -> bool {
        use n42_h2_execution::raw_engine::{reply, request};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (addr, taken) = {
            let mut channel = self.raw_import.lock().await;
            let Some(addr) = self.raw_endpoint(&mut channel).await else { return false };
            (addr, channel.stream.take())
        };
        let frame =
            n42_h2_execution::raw_engine::encode_foreign_body_from(body.block_hash, body.profile, &body.rlp, body.source);
        let attempt: std::io::Result<(u8, tokio::net::TcpStream)> = within_raw_deadline(async {
            let mut conn = match taken {
                Some(stream) => stream,
                None => {
                    let stream = tokio::net::TcpStream::connect(addr).await?;
                    stream.set_nodelay(true)?;
                    stream
                }
            };
            let len = u32::try_from(frame.len())
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "claim too large"))?;
            let mut out = Vec::with_capacity(frame.len() + 5);
            out.push(request::CLAIM_LAYOUT);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&frame);
            conn.write_all(&out).await?;
            let kind = conn.read_u8().await?;
            let len = read_bounded_u32(&mut conn, 1 << 20).await?;
            let mut buf = vec![0u8; len];
            conn.read_exact(&mut buf).await?;
            Ok((kind, conn))
        })
        .await;
        let (kind, conn) = match attempt {
            Ok(answer) => answer,
            Err(err) => {
                debug!(target: "n42.h2.el", block = ?body.block_hash, %err, "layout claim request failed");
                return false;
            }
        };
        {
            let mut channel = self.raw_import.lock().await;
            if channel.stream.is_none() {
                channel.stream = Some(conn);
            }
        }
        kind == reply::VALUE
    }

    async fn new_payload_over_channel(&self, payload: &ExecutionData) -> Option<PayloadStatus> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut channel = self.raw_import.lock().await;
        let addr = self.raw_endpoint(&mut channel).await?;
        let started = std::time::Instant::now();
        let frame = n42_h2_execution::raw_engine::encode_execution_data(payload);
        let encoded = started.elapsed();
        // The connection is taken out of the channel for the request and put
        // back only once the whole response has been read: a request whose
        // future is dropped between writing and reading (a build prepared
        // ahead, aborted when the parent moved) would otherwise leave its
        // response in the stream for the next request to read as its own --
        // a block on the previous parent, delivered in 2 ms (round 38).
        let taken = channel.stream.take();
        let attempt: std::io::Result<(PayloadStatus, tokio::net::TcpStream)> = within_raw_deadline(async {
            let mut conn = match taken {
                Some(stream) => stream,
                None => {
                    let stream = tokio::net::TcpStream::connect(addr).await?;
                    stream.set_nodelay(true)?;
                    stream
                }
            };
            let stream = &mut conn;
            stream.write_u8(n42_h2_execution::raw_engine::request::NEW_PAYLOAD).await?;
            stream.write_u32_le(frame.len() as u32).await?;
            stream.write_all(&frame).await?;
            let status = match stream.read_u8().await? {
                1 => {
                    let len = read_bounded_u32(stream, n42_h2_execution::raw_engine::MAX_FRAME).await?;
                    let mut buf = vec![0u8; len];
                    stream.read_exact(&mut buf).await?;
                    n42_h2_execution::raw_engine::decode_payload_status(&buf)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
                }
                2 => {
                    let len = read_bounded_u32(stream, n42_h2_execution::raw_engine::MAX_FRAME).await?;
                    let mut message = vec![0u8; len];
                    stream.read_exact(&mut message).await?;
                    return Err(std::io::Error::other(String::from_utf8_lossy(&message).into_owned()));
                }
                other => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("status {other}"))),
            };
            Ok((status, conn))
        })
        .await;
        match attempt {
            Ok((status, conn)) => {
                channel.stream = Some(conn);
                if frame.len() > 1_000_000 {
                    debug!(
                        target: "n42.h2.el",
                        bytes = frame.len(),
                        encode_ms = encoded.as_millis() as u64,
                        round_trip_ms = started.elapsed().as_millis() as u64,
                        status = ?status.status,
                        "raw newPayload"
                    );
                }
                Some(status)
            }
            Err(err) => {
                debug!(target: "n42.h2.el", %err, "raw newPayload channel failed; using JSON for this block");
                channel.stream = None;
                None
            }
        }
    }

    /// Collects a build over the raw payload channel.
    ///
    /// `None` means "not this way": no channel, a channel that failed, or an
    /// execution layer that does not serve one — the caller then uses the
    /// JSON forms. `Some(None)` is the channel saying the build is unknown.
    async fn resolve_over_channel(
        &self,
        id: PayloadId,
        beacon_root: B256,
    ) -> Option<Option<Result<BuiltBlock, ElError>>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut channel = self.raw_channel.lock().await;
        let addr = self.raw_endpoint(&mut channel).await?;
        let started = std::time::Instant::now();
        // Taken out for the request, back only after the full response; see
        // new_payload_over_channel.
        let taken = channel.stream.take();
        let attempt: std::io::Result<(Option<Result<BuiltBlock, ElError>>, tokio::net::TcpStream)> = within_raw_deadline(async {
            let mut conn = match taken {
                Some(stream) => stream,
                None => {
                    let stream = tokio::net::TcpStream::connect(addr).await?;
                    stream.set_nodelay(true)?;
                    stream
                }
            };
            let stream = &mut conn;
            // The hashed kind when this node makes compact bodies; otherwise
            // byte for byte the request it always sent.
            let hashed = n42_h2_execution::compact_body();
            stream
                .write_u8(if hashed {
                    n42_h2_execution::raw_engine::request::GET_PAYLOAD_HASHED
                } else {
                    n42_h2_execution::raw_engine::request::GET_PAYLOAD
                })
                .await?;
            stream.write_all(&id.0 .0).await?;
            let answer = match stream.read_u8().await? {
                0 => None,
                2 => {
                    let len = read_bounded_u32(stream, n42_h2_execution::raw_engine::MAX_FRAME).await?;
                    let mut message = vec![0u8; len];
                    stream.read_exact(&mut message).await?;
                    Some(Err(ElError::new(String::from_utf8_lossy(&message).into_owned())))
                }
                1 => {
                    let len = read_bounded_u32(stream, n42_h2_execution::raw_engine::MAX_FRAME).await?;
                    let mut block = vec![0u8; len];
                    stream.read_exact(&mut block).await?;
                    let requests = if stream.read_u8().await? == 1 {
                        let n = read_bounded_u32(stream, 256).await?;
                        let mut requests = Vec::with_capacity(n);
                        for _ in 0..n {
                            let len = read_bounded_u32(stream, n42_h2_execution::raw_engine::MAX_FRAME).await?;
                            let mut request = vec![0u8; len];
                            stream.read_exact(&mut request).await?;
                            requests.push(alloy_primitives::Bytes::from(request));
                        }
                        Some(requests)
                    } else {
                        None
                    };
                    let bal = if stream.read_u8().await? == 1 {
                        let len = read_bounded_u32(stream, n42_h2_execution::raw_engine::MAX_FRAME).await?;
                        let mut bal = vec![0u8; len];
                        stream.read_exact(&mut bal).await?;
                        Some(alloy_primitives::Bytes::from(bal))
                    } else {
                        None
                    };
                    let (tx_hashes, frame_layout, _) = read_hash_tail(stream, hashed).await?;
                    let received = started.elapsed();
                    let mut built = built_block_from_parts(block.into(), requests, bal, beacon_root);
                    if let Ok(built) = built.as_mut() {
                        built.tx_hashes = tx_hashes;
                        built.frame_layout = frame_layout;
                    }
                    if len > 1_000_000 {
                        debug!(
                            target: "n42.h2.el",
                            bytes = len,
                            channel_ms = received.as_millis() as u64,
                            split_ms = started.elapsed().saturating_sub(received).as_millis() as u64,
                            "raw payload collected"
                        );
                    }
                    Some(built)
                }
                other => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("status {other}"))),
            };
            Ok((answer, conn))
        })
        .await;
        match attempt {
            Ok((answer, conn)) => {
                channel.stream = Some(conn);
                Some(answer)
            }
            Err(err) => {
                debug!(target: "n42.h2.el", %err, "raw payload channel failed; using JSON for this build");
                channel.stream = None;
                None
            }
        }
    }
}

/// What `n42Engine_getPayloadRaw` answers with.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBuiltPayload {
    block: alloy_primitives::Bytes,
    #[serde(default)]
    requests: Option<Vec<alloy_primitives::Bytes>>,
    #[serde(default)]
    block_access_list: Option<alloy_primitives::Bytes>,
    #[serde(default)]
    gas_used: Option<u64>,
}

/// Splits a block's RLP into its header, its transactions as the EIP-2718
/// bytes the Engine API and gov5's wire both want, and its withdrawals.
///
/// The transactions are *not* decoded: each is either an RLP string wrapping
/// a typed transaction, whose contents are the bytes wanted, or an RLP list
/// that is a legacy transaction, whose whole encoding is. A 163,000-transaction
/// block is 163,000 slice operations here where decoding it is 50 ms and the
/// JSON it replaces was 150-200.
pub fn split_block_rlp(
    rlp: &[u8],
) -> Result<(n42_header::N42Header, Vec<alloy_primitives::Bytes>, Vec<alloy_eips::eip4895::Withdrawal>), ElError> {
    use alloy_rlp::Decodable;
    let bad = |what: &str| ElError::new(format!("raw payload: {what}"));
    let mut buf = rlp;
    let outer = alloy_rlp::Header::decode(&mut buf).map_err(|e| bad(&e.to_string()))?;
    if !outer.list || buf.len() < outer.payload_length {
        return Err(bad("not a block list"));
    }
    let mut payload = &buf[..outer.payload_length];
    let header = n42_header::N42Header::decode(&mut payload).map_err(|e| bad(&format!("header: {e}")))?;
    let txs_header = alloy_rlp::Header::decode(&mut payload).map_err(|e| bad(&e.to_string()))?;
    if !txs_header.list || payload.len() < txs_header.payload_length {
        return Err(bad("transactions are not a list"));
    }
    let (mut items, rest) = payload.split_at(txs_header.payload_length);
    payload = rest;
    let mut transactions = Vec::with_capacity(items.len() / 100);
    while !items.is_empty() {
        let whole = items;
        let item = alloy_rlp::Header::decode(&mut items).map_err(|e| bad(&e.to_string()))?;
        if items.len() < item.payload_length {
            return Err(bad("truncated transaction"));
        }
        let (body, after) = items.split_at(item.payload_length);
        transactions.push(if item.list {
            alloy_primitives::Bytes::copy_from_slice(&whole[..whole.len() - after.len()])
        } else {
            alloy_primitives::Bytes::copy_from_slice(body)
        });
        items = after;
    }
    let ommers = alloy_rlp::Header::decode(&mut payload).map_err(|e| bad(&e.to_string()))?;
    if payload.len() < ommers.payload_length {
        return Err(bad("truncated ommers"));
    }
    payload = &payload[ommers.payload_length..];
    let withdrawals = if payload.is_empty() {
        Vec::new()
    } else {
        Vec::<alloy_eips::eip4895::Withdrawal>::decode(&mut payload)
            .map_err(|e| bad(&format!("withdrawals: {e}")))?
    };
    Ok((header, transactions, withdrawals))
}

/// A [`BuiltBlock`] from `n42Engine_getPayloadRaw`'s answer.
///
/// The payload is assembled from the header's fields and the transactions'
/// bytes, which is exactly what the Engine API's envelope carries, without
/// anything having been decoded. The header rides along so the seal can be
/// applied to it directly.
pub fn built_block_from_raw(value: Value, parent_beacon_block_root: B256) -> Result<BuiltBlock, ElError> {
    let raw: RawBuiltPayload = serde_json::from_value(value)
        .map_err(|e| ElError::new(format!("unusable getPayloadRaw answer: {e}")))?;
    let built = built_block_from_parts(raw.block, raw.requests, raw.block_access_list, parent_beacon_block_root)?;
    Ok(BuiltBlock { own_gas_used: raw.gas_used, ..built })
}

/// [`built_block_from_raw`] from the parts, however they arrived.
pub fn built_block_from_parts(
    block: alloy_primitives::Bytes,
    requests: Option<Vec<alloy_primitives::Bytes>>,
    block_access_list: Option<alloy_primitives::Bytes>,
    parent_beacon_block_root: B256,
) -> Result<BuiltBlock, ElError> {
    let (header, transactions, withdrawals) = split_block_rlp(&block)?;
    // Blob transactions need the blobs bundle, which this path does not carry.
    if transactions.iter().any(|tx| tx.first() == Some(&0x03)) {
        return Err(ElError::new("raw payload path cannot carry blob transactions"));
    }
    let tx_count = transactions.len();
    built_block_from_header(header, transactions, tx_count, withdrawals, requests, block_access_list, parent_beacon_block_root)
}

/// A [`reply::COMPACT_BUILT`](n42_h2_execution::raw_engine::reply::COMPACT_BUILT)
/// answer as a [`BuiltBlock`]: the same payload [`built_block_from_parts`]
/// makes of the whole block, with an empty transaction list, the count, the
/// hashes and the frame layout carried beside it, and `elided` set. The
/// execution layer refuses this shape for a block with blob transactions, so
/// none can be hidden in it.
pub fn built_block_from_compact(
    answer: n42_h2_execution::raw_engine::CompactAnswer,
    parent_beacon_block_root: B256,
) -> Result<BuiltBlock, ElError> {
    let n42_h2_execution::raw_engine::CompactAnswer {
        header,
        tx_count,
        withdrawals,
        requests,
        block_access_list,
        tx_hashes,
        frame_layout,
    } = answer;
    let mut built = built_block_from_header(
        header,
        Vec::new(),
        tx_count as usize,
        withdrawals,
        requests,
        block_access_list,
        parent_beacon_block_root,
    )?;
    built.tx_hashes = tx_hashes;
    built.frame_layout = frame_layout;
    built.elided = true;
    Ok(built)
}

/// The payload of a built block from its header and parts; `tx_count` is the
/// block's, which `transactions` lists unless the answer was elided.
fn built_block_from_header(
    mut header: n42_header::N42Header,
    transactions: Vec<alloy_primitives::Bytes>,
    tx_count: usize,
    withdrawals: Vec<alloy_eips::eip4895::Withdrawal>,
    requests: Option<Vec<alloy_primitives::Bytes>>,
    block_access_list: Option<alloy_primitives::Bytes>,
    parent_beacon_block_root: B256,
) -> Result<BuiltBlock, ElError> {
    use alloy_rpc_types_engine::{ExecutionPayloadV1, ExecutionPayloadV2};
    // A V4 payload carries EIP-7843's slot number and every importer writes it
    // into the header it rebuilds, so the header sealed here has to carry the
    // same value or no importer reproduces the hash. This chain has no slots
    // and its builder leaves the field empty; the block number stands in, as
    // it does on the JSON path.
    let slot_number = if block_access_list.is_some() {
        let slot = header.slot_number.unwrap_or(header.number);
        header.slot_number = Some(slot);
        slot
    } else {
        header.number
    };
    let hash = header.hash_slow();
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
        base_fee_per_gas: alloy_primitives::U256::from(header.base_fee_per_gas.unwrap_or_default()),
        block_hash: hash,
        transactions,
        // This repo's fork of the payload types carries APoS's two header
        // fields; the seal zeroes both a moment later.
        difficulty: header.difficulty,
        nonce: header.nonce,
    };
    let payload = match (header.withdrawals_root.is_some(), header.blob_gas_used) {
        (false, _) => ExecutionPayload::V1(v1),
        (true, None) => ExecutionPayload::V2(ExecutionPayloadV2 { payload_inner: v1, withdrawals }),
        (true, Some(blob_gas_used)) => {
            let v3 = ExecutionPayloadV3 {
                payload_inner: ExecutionPayloadV2 { payload_inner: v1, withdrawals },
                blob_gas_used,
                excess_blob_gas: header.excess_blob_gas.unwrap_or_default(),
            };
            match block_access_list {
                Some(block_access_list) => ExecutionPayload::V4(ExecutionPayloadV4 {
                    payload_inner: v3,
                    block_access_list,
                    slot_number,
                    mobile_registry_root: None,
                }),
                None => ExecutionPayload::V3(v3),
            }
        }
    };
    // The header's registry root (and a slot number without an access list,
    // gov5's gap) on the payload, or a refusal: never dropped.
    let payload = n42_header::engine::put_header_tail(payload, &header)
        .map_err(|e| ElError::new(e.to_string()))?;
    let sidecar = match header.parent_beacon_block_root {
        None => ExecutionPayloadSidecar::none(),
        Some(_) => {
            let cancun = CancunPayloadFields { parent_beacon_block_root, versioned_hashes: Vec::new() };
            match (header.requests_hash, requests) {
                (Some(header_hash), requests) => {
                    let requests = Requests::new(requests.unwrap_or_default());
                    // AM25: on a profile-1 chain the header carries the
                    // parent's requests hash, which the built list (this
                    // block's own) need not reproduce; the header's hash then
                    // goes as it is. Elsewhere the two always agree.
                    let requests = if requests.requests_hash() == header_hash {
                        RequestsOrHash::Requests(requests)
                    } else if header_hash == alloy_eips::eip7685::EMPTY_REQUESTS_HASH {
                        RequestsOrHash::Requests(Requests::default())
                    } else {
                        RequestsOrHash::Hash(header_hash)
                    };
                    ExecutionPayloadSidecar::v4(cancun, PraguePayloadFields { requests })
                }
                (None, _) => ExecutionPayloadSidecar::v3(cancun),
            }
        }
    };
    Ok(BuiltBlock {
        hash,
        number: header.number,
        timestamp: header.timestamp,
        tx_count,
        own_gas_used: None,
        execution_data: ExecutionData::new(payload, sidecar),
        blob_tx_hashes: Vec::new(),
        header: Some(header),
        tx_hashes: Vec::new(),
        frame_layout: Vec::new(),
        started: None,
        elided: false,
        answer: None,
    })
}

/// One `request::OWN_BODY` round trip on a connection of its own: the sealed
/// header goes out, the block comes back in `GET_PAYLOAD`'s shape and is
/// returned under the sealed header. The inner `Err` is the execution
/// layer's refusal; the outer one a failed connection or a malformed answer.
///
/// The whole round trip runs under the raw-channel deadline
/// ([`raw_channel_timeout`]).
pub async fn request_own_body(
    addr: std::net::SocketAddr,
    header: &n42_header::N42Header,
) -> std::io::Result<Result<ChainBlock, String>> {
    within_raw_deadline(request_own_body_unbounded(addr, header)).await
}

async fn request_own_body_unbounded(
    addr: std::net::SocketAddr,
    header: &n42_header::N42Header,
) -> std::io::Result<Result<ChainBlock, String>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let invalid = |what: String| std::io::Error::new(std::io::ErrorKind::InvalidData, what);
    let mut conn = tokio::net::TcpStream::connect(addr).await?;
    conn.set_nodelay(true)?;
    let frame = alloy_rlp::encode(header);
    conn.write_u8(n42_h2_execution::raw_engine::request::OWN_BODY).await?;
    conn.write_u32_le(frame.len() as u32).await?;
    conn.write_all(&frame).await?;
    match conn.read_u8().await? {
        0 => Ok(Err("unknown build".to_owned())),
        2 => {
            let len = read_bounded_u32(&mut conn, n42_h2_execution::raw_engine::MAX_FRAME).await?;
            let mut message = vec![0u8; len];
            conn.read_exact(&mut message).await?;
            Ok(Err(String::from_utf8_lossy(&message).into_owned()))
        }
        1 => {
            let len = read_bounded_u32(&mut conn, n42_h2_execution::raw_engine::MAX_FRAME).await?;
            let mut block = vec![0u8; len];
            conn.read_exact(&mut block).await?;
            // The requests and access list sections of `GET_PAYLOAD`'s shape:
            // read past, since the sealed header and the elided answer
            // already carry what the block needs of them.
            if conn.read_u8().await? == 1 {
                let n = read_bounded_u32(&mut conn, 256).await?;
                for _ in 0..n {
                    let len = read_bounded_u32(&mut conn, n42_h2_execution::raw_engine::MAX_FRAME).await?;
                    let mut skip = vec![0u8; len];
                    conn.read_exact(&mut skip).await?;
                }
            }
            if conn.read_u8().await? == 1 {
                let len = read_bounded_u32(&mut conn, n42_h2_execution::raw_engine::MAX_FRAME).await?;
                let mut skip = vec![0u8; len];
                conn.read_exact(&mut skip).await?;
            }
            let (built, transactions, withdrawals) =
                split_block_rlp(&block).map_err(|err| invalid(err.to_string()))?;
            if built.transactions_root != header.transactions_root || built.number != header.number {
                return Err(invalid(format!(
                    "the execution layer answered block {} for {}",
                    built.number, header.number
                )));
            }
            Ok(Ok(ChainBlock {
                header: header.clone(),
                transactions,
                withdrawals: header.withdrawals_root.is_some().then_some(withdrawals),
            }))
        }
        other => Err(invalid(format!("status {other}"))),
    }
}

impl<T: JsonRpcTransport> EngineApiClient<T> {
    /// The block the execution layer holds under `tag` ("safe" or
    /// "finalized"), by number and hash: `None` when it holds none (a null
    /// answer, or reth's "unknown block" error, code -39001, for a tag never
    /// set). Any other error, RPC or transport, is an error (logged here at
    /// warn): holding none and not knowing are different answers.
    async fn held_tag(&self, tag: &str) -> Result<Option<n42_h2_execution::Tag>, ElError> {
        let block = match self.transport.call("eth_getBlockByNumber", vec![json!(tag), json!(false)]).await {
            Ok(block) => block,
            Err(TransportError::Rpc(err)) if is_unknown_block(err.code, &err.message) => {
                debug!(target: "n42.h2.el", tag, %err, "the execution layer holds no such block");
                return Ok(None);
            }
            Err(err) => {
                warn!(target: "n42.h2.el", tag, %err, "the execution layer's tag could not be read");
                return Err(ElError::new(err.to_string()));
            }
        };
        if block.is_null() {
            return Ok(None);
        }
        let number = block.get("number").and_then(Value::as_str);
        let hash = block.get("hash").and_then(Value::as_str);
        let (Some(number), Some(hash)) = (number, hash) else {
            return Err(ElError::new(format!("eth_getBlockByNumber({tag}) answered no number and hash")));
        };
        let number = u64::from_str_radix(number.trim_start_matches("0x"), 16)
            .map_err(|e| ElError::new(format!("eth_getBlockByNumber({tag}) number {number}: {e}")))?;
        let hash: B256 = hash.parse().map_err(|e| ElError::new(format!("eth_getBlockByNumber({tag}) hash {hash}: {e}")))?;
        Ok(Some(n42_h2_execution::Tag { number, hash }))
    }
}

/// reth's answer for a block tag it does not hold (`UnknownSafeOrFinalizedBlock`:
/// -39001 "unknown block"), or a "not found" message from another client.
fn is_unknown_block(code: i64, message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    code == -39001 || message.contains("unknown block") || message.contains("not found")
}

/// A block as the node's RPC returns it: its transactions are the node's
/// envelope, which includes the 0x50 type alloy's does not know.
/// Its header is the node's, so a registry root in the answer is kept.
pub type RpcBlock = alloy_rpc_types_eth::Block<
    alloy_rpc_types_eth::Transaction<n42_tx_types::N42TxEnvelope>,
    alloy_rpc_types_eth::Header<n42_header::N42Header>,
>;

/// The consensus header and transactions inside an `eth_getBlockByNumber`
/// answer, which is what gov5's block form is built from.
pub fn block_parts(block: RpcBlock) -> ChainBlock {
    use alloy_eips::Encodable2718;
    let header = block.header.inner;
    let transactions = block
        .transactions
        .into_transactions_vec()
        .into_iter()
        .map(|tx| alloy_primitives::Bytes::from(tx.inner.into_inner().encoded_2718()))
        .collect();
    ChainBlock { header, transactions, withdrawals: block.withdrawals.map(|w| w.0) }
}


#[cfg(test)]
mod raw_payload_tests {
    use super::*;
    use alloy_consensus::{Block, BlockBody, TxEip1559, TxEnvelope, TxLegacy};
    use n42_header::N42Header as Header;
    use alloy_eips::Encodable2718;
    use alloy_primitives::{Address, Signature, TxKind, U256};

    #[tokio::test]
    async fn a_raw_exchange_with_a_silent_server_times_out() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // A server that accepts the request and never answers.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut sink = [0u8; 64];
            while conn.read(&mut sink).await.map(|n| n > 0).unwrap_or(false) {}
        });
        let started = std::time::Instant::now();
        let result = within_deadline(std::time::Duration::from_millis(200), async {
            let mut conn = tokio::net::TcpStream::connect(addr).await?;
            conn.write_u8(n42_h2_execution::raw_engine::request::OWN_BLOCK).await?;
            conn.write_u32_le(0).await?;
            conn.read_u8().await
        })
        .await;
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        server.abort();
    }

    #[tokio::test]
    async fn oversized_raw_replies_are_refused_before_the_body_is_read() {
        use tokio::io::AsyncWriteExt;
        for marker in [1, 2, n42_h2_execution::raw_engine::reply::COMPACT_BUILT] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let (mut server, _) = listener.accept().await.unwrap();
            server.write_u8(marker).await.unwrap();
            server.write_u32_le(u32::MAX).await.unwrap();
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                read_build_frame(&mut client, B256::ZERO, false),
            ).await.expect("reject from the length without waiting for a body");
            assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        }
    }

    fn typed() -> TxEnvelope {
        let tx = TxEip1559 { chain_id: 1, nonce: 3, gas_limit: 21_000, max_fee_per_gas: 10, max_priority_fee_per_gas: 1, to: TxKind::Call(Address::repeat_byte(2)), value: U256::from(9), ..Default::default() };
        TxEnvelope::Eip1559(alloy_consensus::Signed::new_unchecked(tx, Signature::test_signature(), Default::default()))
    }
    fn legacy() -> TxEnvelope {
        let tx = TxLegacy { chain_id: Some(1), nonce: 4, gas_price: 10, gas_limit: 21_000, to: TxKind::Call(Address::repeat_byte(3)), value: U256::from(1), ..Default::default() };
        TxEnvelope::Legacy(alloy_consensus::Signed::new_unchecked(tx, Signature::test_signature(), Default::default()))
    }

    /// An Amsterdam block over the raw path, sealed from its header, is a block
    /// a follower reconstructs: the payload's slot number and the sealed
    /// header's agree, and the access-list hash survives.
    #[test]
    fn an_amsterdam_raw_payload_seals_and_reconstructs() {
        let bal = alloy_primitives::Bytes::from(alloy_rlp::encode(&alloy_eip7928::BlockAccessList::default()));
        let decoded = <alloy_eip7928::BlockAccessList as alloy_rlp::Decodable>::decode(&mut bal.as_ref()).unwrap();
        let txs = vec![typed(), legacy()];
        let header = Header::from(alloy_consensus::Header {
            number: 3,
            base_fee_per_gas: Some(7),
            // As an execution layer would hand it over: the real root, not a
            // default; a header that disagrees with its own body is not a
            // block any builder produces.
            transactions_root: alloy_consensus::proofs::calculate_transaction_root(&txs),
            withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(B256::repeat_byte(7)),
            requests_hash: Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH),
            block_access_list_hash: Some(alloy_eip7928::compute_block_access_list_hash(decoded.as_slice())),
            slot_number: None,
            ..Default::default()
        });
        let block = Block { header, body: BlockBody { transactions: txs, ommers: Vec::new(), withdrawals: Some(alloy_eips::eip4895::Withdrawals(Vec::new())) } };
        let rlp = alloy_rlp::encode(&block);
        let built = built_block_from_parts(rlp.into(), Some(Vec::new()), Some(bal), B256::repeat_byte(7)).expect("builds");
        let header = built.header.clone().expect("the raw path carries the header");
        let (sealed_data, sealed_header) =
            n42_h2_consensus::normalize_to_gov5_h2_from_header(header, &built.execution_data, 9, None).expect("seals");
        assert_eq!(sealed_data.block_hash(), sealed_header.hash_slow());
        let rebuilt = n42_h2_consensus::reconstruct_gov5_h2_block::<TxEnvelope>(&sealed_data)
            .expect("a follower reconstructs the sealed block");
        assert_eq!(rebuilt.header.hash_slow(), sealed_data.block_hash());
        assert_eq!(rebuilt.header, sealed_header);
    }

    /// The split hands back exactly the bytes `encoded_2718` would, for both a
    /// typed transaction (an RLP string on the block) and a legacy one (an
    /// RLP list that is its own encoding), plus the header and withdrawals.
    #[test]
    fn splitting_a_block_yields_its_2718_bytes() {
        // A well-formed post-Shanghai header: the trailing optional fields
        // encode positionally, so a withdrawals root without a base fee is an
        // encoding no real block has and alloy's own decoder rejects it.
        let header = Header::from(alloy_consensus::Header { number: 5, base_fee_per_gas: Some(7), withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH), ..Default::default() });
        let withdrawals = vec![alloy_eips::eip4895::Withdrawal { index: 1, validator_index: 2, address: Address::repeat_byte(7), amount: 3 }];
        let block = Block { header: header.clone(), body: BlockBody { transactions: vec![typed(), legacy(), typed()], ommers: Vec::new(), withdrawals: Some(alloy_eips::eip4895::Withdrawals(withdrawals.clone())) } };
        let rlp = alloy_rlp::encode(&block);
        let (got_header, txs, got_withdrawals) = split_block_rlp(&rlp).expect("splits");
        assert_eq!(got_header, header);
        assert_eq!(got_withdrawals, withdrawals);
        let want: Vec<Vec<u8>> = block.body.transactions.iter().map(|tx| tx.encoded_2718()).collect();
        assert_eq!(txs.iter().map(|b| b.to_vec()).collect::<Vec<_>>(), want);
    }

    /// `N42_TAKE_COMPACT`: the block taken without its transactions is the
    /// block taken whole, minus the bytes. Same hash, same header, same
    /// sealed hash, and the payload made whole from the body fetched later
    /// is the whole answer's payload, field for field.
    #[test]
    fn an_elided_answer_is_the_whole_answer_without_the_transactions() {
        let txs = vec![typed(), legacy(), typed()];
        let withdrawals = vec![alloy_eips::eip4895::Withdrawal { index: 1, validator_index: 2, address: Address::repeat_byte(7), amount: 3 }];
        let header = Header::from(alloy_consensus::Header {
            number: 8,
            base_fee_per_gas: Some(7),
            transactions_root: alloy_consensus::proofs::calculate_transaction_root(&txs),
            withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(B256::repeat_byte(7)),
            requests_hash: Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH),
            ..Default::default()
        });
        let block = Block { header: header.clone(), body: BlockBody { transactions: txs.clone(), ommers: Vec::new(), withdrawals: Some(alloy_eips::eip4895::Withdrawals(withdrawals.clone())) } };
        let whole = built_block_from_parts(alloy_rlp::encode(&block).into(), Some(Vec::new()), None, B256::repeat_byte(7)).expect("builds");
        let hashes: Vec<B256> = txs.iter().map(|tx| *tx.tx_hash()).collect();
        let answer = n42_h2_execution::raw_engine::CompactAnswer {
            header: header.clone(),
            tx_count: 3,
            withdrawals: withdrawals.clone(),
            requests: Some(Vec::new()),
            block_access_list: None,
            tx_hashes: hashes.clone(),
            frame_layout: Vec::new(),
        };
        let encoded = n42_h2_execution::raw_engine::encode_compact_answer(&answer);
        let decoded = n42_h2_execution::raw_engine::decode_compact_answer(&encoded).expect("decodes");
        let elided = built_block_from_compact(decoded, B256::repeat_byte(7)).expect("builds");
        assert!(elided.elided && !whole.elided);
        assert_eq!((elided.hash, elided.number, elided.timestamp, elided.tx_count), (whole.hash, whole.number, whole.timestamp, whole.tx_count));
        assert_eq!(elided.header, whole.header);
        assert_eq!(elided.tx_hashes, hashes);
        assert!(elided.execution_data.payload.as_v1().transactions.is_empty(), "no transaction bytes");
        // The seal touches the header alone, so it seals both to one hash.
        let (sealed_whole, header_whole) = n42_h2_consensus::normalize_to_gov5_h2_from_header(header.clone(), &whole.execution_data, 9, None).expect("seals");
        let (sealed_elided, header_elided) = n42_h2_consensus::normalize_to_gov5_h2_from_header(header, &elided.execution_data, 9, None).expect("seals");
        assert_eq!(header_whole, header_elided);
        assert_eq!(sealed_whole.block_hash(), sealed_elided.block_hash());
        // Made whole from the body fetched on demand, it is the whole payload.
        let body = ChainBlock {
            header: header_elided,
            transactions: whole.execution_data.payload.as_v1().transactions.clone(),
            withdrawals: Some(withdrawals),
        };
        let filled = n42_h2_execution::fill_elided(&sealed_elided, &body, elided.tx_count).expect("fills");
        assert_eq!(format!("{filled:?}"), format!("{sealed_whole:?}"));
        // A body of another length is not this block.
        let short = ChainBlock { transactions: body.transactions[..2].to_vec(), ..body };
        assert!(n42_h2_execution::fill_elided(&sealed_elided, &short, elided.tx_count).is_err());
    }
}

#[cfg(test)]
mod ahead_gate_tests {
    use super::*;

    fn key(generation: u64, number: u64, parent: u8) -> ChainKey {
        ChainKey { generation, number, parent: B256::repeat_byte(parent) }
    }

    #[test]
    fn the_gate_parses_seal_and_falls_back_to_send() {
        assert_eq!(AheadGate::parse(Some("seal")), AheadGate::Seal);
        assert_eq!(AheadGate::parse(Some(" seal ")), AheadGate::Seal);
        assert_eq!(AheadGate::parse(Some("send")), AheadGate::Send);
        // A QC never precedes the send of the block it certifies.
        assert_eq!(AheadGate::parse(Some("qc")), AheadGate::Send);
        assert_eq!(AheadGate::parse(Some("bogus")), AheadGate::Send);
        assert_eq!(AheadGate::parse(None), AheadGate::Send);
    }

    #[test]
    fn an_empty_chain_starts_into_the_slot_under_every_gate() {
        for gate in [AheadGate::Send, AheadGate::Seal] {
            for defer in [false, true] {
                assert_eq!(chain_start_decision(gate, defer, None, None, key(1, 5, 4)), ChainStart::Slot);
            }
        }
    }

    #[test]
    fn the_default_gate_keeps_todays_rule() {
        let sealed = key(1, 5, 4);
        // The slot holds the build that just sealed: deferred to its take, or
        // dropped without `N42_BUILD_AHEAD_AT_SEAL`.
        assert_eq!(chain_start_decision(AheadGate::Send, true, Some(sealed), None, sealed), ChainStart::Defer);
        assert_eq!(chain_start_decision(AheadGate::Send, false, Some(sealed), None, sealed), ChainStart::Refuse);
        // The slot holds another build: refused.
        let other = key(1, 4, 3);
        assert_eq!(chain_start_decision(AheadGate::Send, true, Some(other), None, sealed), ChainStart::Refuse);
    }

    #[test]
    fn the_seal_gate_starts_behind_the_sealed_slot_and_never_two_ahead() {
        let n1 = key(1, 5, 4);
        let n = key(1, 6, 5);
        // N-1 sealed while untaken: N starts behind it.
        assert_eq!(chain_start_decision(AheadGate::Seal, false, Some(n1), None, n1), ChainStart::Behind);
        assert_eq!(chain_start_decision(AheadGate::Seal, true, Some(n1), None, n1), ChainStart::Behind);
        // N sealed while N-1 is still untaken: N+1 waits for N-1's take.
        assert_eq!(chain_start_decision(AheadGate::Seal, true, Some(n1), Some(n), n), ChainStart::Defer);
        assert_eq!(chain_start_decision(AheadGate::Seal, false, Some(n1), Some(n), n), ChainStart::Refuse);
        // A seal of anything else (another branch, a stale build) starts nothing.
        let stale = key(0, 5, 4);
        assert_eq!(chain_start_decision(AheadGate::Seal, true, Some(n1), None, stale), ChainStart::Refuse);
        assert_eq!(chain_start_decision(AheadGate::Seal, true, Some(n1), Some(n), n1), ChainStart::Refuse);
        // Never left without a slot but with a build behind it.
        assert_eq!(chain_start_decision(AheadGate::Seal, true, None, Some(n), n), ChainStart::Refuse);
    }

    fn chained(generation: u64, number: u64, parent: u8) -> (Chained, tokio::sync::oneshot::Sender<Option<Result<BuiltBlock, ElError>>>) {
        let (tx, answer) = tokio::sync::oneshot::channel();
        let chained = Chained {
            generation,
            parent: B256::repeat_byte(parent),
            attrs: PayloadAttributes::default(),
            number,
            started: std::time::Instant::now(),
            trigger: n42_h2_execution::BuildTrigger::Seal,
            answer,
        };
        (chained, tx)
    }

    #[test]
    fn abandoning_the_slots_build_drops_the_one_behind_it() {
        let chain = std::sync::Arc::new(std::sync::Mutex::new(ChainState { gate: AheadGate::Seal, ..ChainState::default() }));
        let (slot, _a) = chained(0, 5, 4);
        let (next, _b) = chained(0, 6, 5);
        {
            let mut state = chain.lock().unwrap();
            state.slot = Some(slot);
            state.next = Some(next);
        }
        let who = ChainWho { parent: B256::repeat_byte(4), number: 5, started: std::time::Instant::now() };
        abandon_chain(&chain, 0, who, "test");
        let state = chain.lock().unwrap();
        assert!(state.slot.is_none());
        assert!(state.next.is_none());
        assert_eq!(state.generation, 1);
    }

    #[test]
    fn abandoning_the_build_behind_keeps_the_slot() {
        let chain = std::sync::Arc::new(std::sync::Mutex::new(ChainState { gate: AheadGate::Seal, ..ChainState::default() }));
        let (slot, _a) = chained(0, 5, 4);
        let (next, _b) = chained(0, 6, 5);
        {
            let mut state = chain.lock().unwrap();
            state.slot = Some(slot);
            state.next = Some(next);
        }
        let who = ChainWho { parent: B256::repeat_byte(5), number: 6, started: std::time::Instant::now() };
        abandon_chain(&chain, 0, who, "test");
        let state = chain.lock().unwrap();
        assert_eq!(state.slot.as_ref().map(|c| c.number), Some(5));
        assert!(state.next.is_none());
        // The slot's branch is not abandoned: its take must still match.
        assert_eq!(state.generation, 0, "a failed build behind the slot must not abandon the slot's branch");
    }

    #[test]
    fn a_failed_build_behind_takes_only_its_own_deferred_start() {
        let chain = std::sync::Arc::new(std::sync::Mutex::new(ChainState {
            gate: AheadGate::Seal,
            defer_refused: true,
            ..ChainState::default()
        }));
        let (slot, _a) = chained(0, 5, 4);
        let (next, _b) = chained(0, 6, 5);
        let sealer: ChainSealer = std::sync::Arc::new(|_: &n42_h2_consensus::N42Header, _: &PayloadAttributes, _: u64| None);
        // The build behind (6, on 5) sealed while 5 was untaken: its
        // successor was deferred, owned by it.
        let built = n42_header::N42Header::from(alloy_consensus::Header { number: 6, parent_hash: B256::repeat_byte(5), ..Default::default() });
        {
            let mut state = chain.lock().unwrap();
            state.slot = Some(slot);
            state.next = Some(next);
            state.deferred = Some(DeferredChain {
                generation: 0,
                sealer,
                addr: std::net::SocketAddr::from(([127, 0, 0, 1], 1)),
                built,
                built_with: PayloadAttributes::default(),
                view: 7,
            });
        }
        let who = ChainWho { parent: B256::repeat_byte(5), number: 6, started: std::time::Instant::now() };
        abandon_chain(&chain, 0, who, "test");
        let state = chain.lock().unwrap();
        assert!(state.deferred.is_none(), "a start deferred by the failed build cannot run");
        assert_eq!(state.slot.as_ref().map(|c| c.key()), Some(key(0, 5, 4)));
        assert_eq!(state.generation, 0);
    }
}

/// An `n42Engine_importRange` answer (`{imported, head, refused,
/// unavailable, timesUs}`), the fields the validator reads.
pub fn range_import_from(value: &Value) -> Result<n42_h2_execution::RangeImport, ElError> {
    let imported = value
        .get("imported")
        .and_then(Value::as_u64)
        .ok_or_else(|| ElError::new(format!("unusable importRange answer: {value}")))?;
    let text = |key: &str| value.get(key).and_then(Value::as_str).map(str::to_owned);
    Ok(n42_h2_execution::RangeImport { imported, refused: text("refused"), unavailable: text("unavailable") })
}

#[cfg(test)]
mod range_import_tests {
    use super::*;

    #[test]
    fn an_import_range_answer_is_read() {
        // The shape bin/n42's `RangeImport` serializes to (its test checks it).
        let value = json!({"imported": 3, "head": B256::with_last_byte(3), "refused": "block 4: bad", "unavailable": null, "timesUs": [0, 0, 0, 0, 0, 0, 0]});
        let read = range_import_from(&value).expect("read");
        assert_eq!(read, n42_h2_execution::RangeImport { imported: 3, refused: Some("block 4: bad".into()), unavailable: None });
        assert!(range_import_from(&json!({"head": null})).is_err(), "no count is not an answer");
    }

    /// Answers `n42Engine_importRange` with `null`, counting the calls.
    #[derive(Debug, Default)]
    struct Withdrawn(std::sync::atomic::AtomicUsize);

    #[async_trait::async_trait]
    impl JsonRpcTransport for &'static Withdrawn {
        async fn call(&self, method: &str, _params: Vec<Value>) -> Result<Value, TransportError> {
            assert_eq!(method, "n42Engine_importRange");
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(Value::Null)
        }
    }

    /// An execution layer that withdrew the range import (a chain with
    /// deferred execution) is asked once; from then on every run goes block
    /// by block without a call.
    #[tokio::test]
    async fn a_withdrawn_range_import_is_asked_for_once() {
        let transport: &'static Withdrawn = Box::leak(Box::default());
        let client = EngineApiClient::new(transport);
        for _ in 0..3 {
            assert_eq!(client.import_range(Vec::new()).await.expect("an answer"), None);
        }
        assert_eq!(transport.0.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
}

/// An `n42Engine_readyTransactions` answer (`{count, state}`).
fn ready_transactions_from(value: &Value) -> Result<n42_h2_execution::ReadyTransactions, ElError> {
    let count = value
        .get("count")
        .and_then(Value::as_u64)
        .ok_or_else(|| ElError::new(format!("unusable readyTransactions answer: {value}")))?;
    let state = value.get("state").and_then(Value::as_str).and_then(|state| state.parse().ok());
    Ok(n42_h2_execution::ReadyTransactions { count, state })
}

#[cfg(test)]
mod ready_transactions_tests {
    use super::*;
    use n42_h2_execution::ReadyTransactions;

    #[test]
    fn a_ready_transactions_answer_is_read() {
        let state = B256::repeat_byte(7);
        let read = |value: Value| ready_transactions_from(&value);
        assert_eq!(read(json!({"count": 3, "state": state})).expect("read"), ReadyTransactions { count: 3, state: Some(state) });
        assert_eq!(read(json!({"count": 3, "state": null})).expect("read"), ReadyTransactions { count: 3, state: None });
        assert!(read(json!({"state": state})).is_err(), "no count is not an answer");
    }

    /// Answers with a count, or as a layer without the method; counts the calls.
    #[derive(Debug)]
    struct Pool(Option<u64>, std::sync::atomic::AtomicUsize);

    #[async_trait::async_trait]
    impl JsonRpcTransport for &'static Pool {
        async fn call(&self, method: &str, params: Vec<Value>) -> Result<Value, TransportError> {
            assert_eq!((method, params.len()), ("n42Engine_readyTransactions", 0));
            self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.0.map(|count| json!({"count": count, "state": null})).ok_or_else(|| {
                TransportError::Rpc(crate::transport::RpcError { code: METHOD_NOT_FOUND, message: "no such method".into() })
            })
        }
    }

    #[tokio::test]
    async fn the_ready_count_is_read_and_a_layer_without_the_method_is_asked_once() {
        for (answer, calls) in [(Some(3), 3), (None, 1)] {
            let pool: &'static Pool = Box::leak(Box::new(Pool(answer, Default::default())));
            let client = EngineApiClient::new(pool);
            for _ in 0..3 {
                let read = client.ready_transactions().await.expect("an answer");
                assert_eq!(read, answer.map(|count| ReadyTransactions { count, state: None }));
            }
            assert_eq!(pool.1.load(std::sync::atomic::Ordering::Relaxed), calls);
        }
    }
}
