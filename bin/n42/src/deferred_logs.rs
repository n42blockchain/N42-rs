// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Log queries on a deferred-execution chain.
//!
//! Under deferred execution (profile 1, depth `d`) header `N + d` carries
//! block `N`'s execution results, its `logsBloom` included; header `N`'s bloom
//! covers block `N - d`. reth's log paths prefilter every block on its own
//! header's bloom (`EthFilter::logs_for_filter` for `blockHash`,
//! `get_logs_in_block_range_inner` for ranges and polled filters,
//! `logs_utils::matching_block_logs_with_tx_hashes` for `eth_subscribe`), so
//! a query with an address or topic set skipped exactly the block whose logs
//! it asked for. The receipts themselves are block `N`'s own, and a receipt's
//! `logsBloom` is computed from its own logs; only the header gate is off by
//! `d`. The header field and the stored bloom stay as they are.
//!
//! Queries whose filter has an address or a topic are answered here instead
//! (a filter without either matches every bloom and stays with reth, as do
//! requests with named parameters, which reth's handlers refuse):
//!
//! - `eth_getLogs` over a range: block `N` is read when the bloom of header
//!   `N + d` matches the filter, or when header `N + d` is not canonical yet
//!   (no gate: `N`'s receipts exist once `N` is executed, before the header
//!   carrying their bloom is sealed). Its receipts are matched against the
//!   filter as reth matches them ([`LogSource::block_logs`]), and reth's
//!   limits apply to the matches: `--rpc.max-blocks-per-filter` to the range,
//!   `--rpc.max-logs-per-response` to the logs found, with reth's errors.
//!   The scan holds one of reth's blocking-IO permits
//!   ([`LogSource::acquire`]) and stops at the next block once the request
//!   is dropped, as reth's does.
//! - `eth_getLogs` by `blockHash`: the same gate on header `N + d` when `N`
//!   is canonical and `N + d` exists, otherwise no gate.
//! - `eth_newFilter`: the filter is kept here, with its own id (reth's id
//!   format) and its own cursor; `eth_getFilterChanges` answers the range
//!   path over the blocks since the last poll as reth computes them;
//!   `eth_getFilterLogs` is `eth_getLogs` of the filter; a filter not polled
//!   for [`FILTER_TTL`] is gone, as in reth. Nothing is installed in reth.
//!   Ids this module did not issue (block and transaction filters, filters
//!   without address or topic) go to reth.
//! - `eth_subscribe("logs", filter)`: driven by the committed marker (below),
//!   each advance answered by the range path over the blocks since the last
//!   one. Every other subscription is relayed to reth over a bounded buffer,
//!   so a slow client back-pressures reth's stream as it does unwrapped.
//!
//! Committed blocks only (ruling B2). reth's canonical head can run ahead of
//! consensus commit (a leader building on a certified, uncommitted block; a
//! pulled range; an own block sealed ahead), and such a block can still be
//! abandoned, which reth then reorgs. So `latest`, `pending` (where it means
//! the head) and a missing `toBlock` resolve to the committed head, and
//! subscriptions and filter polls emit only canonical blocks in
//! (last emitted, committed], ascending, each once, never `removed: true`.
//! The committed head is the [`CommittedMarker`] the validator pushes
//! (`n42Engine_committed`) after each commit forkchoice lands; before the
//! first one of this run it is reth's `safe` block, else the persisted block,
//! else `finalized` -- never the head -- and it is never past the canonical
//! head. Before a block is emitted the top of the run is confirmed canonical
//! by the marker's hash; a canonical block at or below the last one emitted
//! that changed is a safety fault, logged and counted, and still nothing is
//! sent as removed. Explicit block numbers and `blockHash` queries are
//! answered as before.

use alloy_primitives::{Bloom, B256};
use alloy_rpc_types::{BlockNumberOrTag, Filter, FilterBlockOption};
use futures::future::BoxFuture;
use jsonrpsee::{
    core::{server::MethodsError, traits::ToRpcParams, SubscriptionResult},
    types::{ErrorObjectOwned, Params},
    Methods, PendingSubscriptionSink, RpcModule, SubscriptionMessage,
};
use serde_json::{json, value::RawValue, Value};
use std::{
    any::Any,
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

/// The methods this module serves in place of reth's.
pub const METHODS: [&str; 5] =
    ["eth_getLogs", "eth_newFilter", "eth_getFilterChanges", "eth_getFilterLogs", "eth_uninstallFilter"];

/// How long a filter outlives its last poll (reth's `DEFAULT_STALE_FILTER_TTL`).
pub const FILTER_TTL: Duration = Duration::from_secs(5 * 60);

/// Headers read at once (reth's `MAX_HEADERS_RANGE`).
const HEADER_WINDOW: u64 = 1_000;

/// Notifications a relayed subscription buffers before reth's stream waits.
const RELAY_BUFFER: usize = 64;

/// A canonical header as [`LogSource::headers`] reads it; `header` is the
/// source's own header object, handed back to [`LogSource::block_logs`].
#[derive(Clone)]
pub struct HeaderRef {
    /// The block number.
    pub number: u64,
    /// The block hash.
    pub hash: B256,
    /// The header's `logsBloom` (block `number - d`'s).
    pub bloom: Bloom,
    /// The source's sealed header.
    pub header: Arc<dyn Any + Send + Sync>,
}

impl std::fmt::Debug for HeaderRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeaderRef").field("number", &self.number).field("hash", &self.hash).finish()
    }
}

/// A held blocking-IO permit.
pub type Permit = Box<dyn Send>;

/// How often a logs subscription looks at the committed head without a
/// marker advance (the fallback before the first marker moves with `safe`).
const SUBSCRIPTION_TICK: Duration = Duration::from_secs(1);

/// The newest block consensus committed, as the validator reports it
/// (`n42Engine_committed`): monotonic, a lower or equal number is ignored.
#[derive(Debug)]
pub struct CommittedMarker {
    tx: tokio::sync::watch::Sender<Option<(u64, B256)>>,
    ignored: AtomicU64,
}

impl Default for CommittedMarker {
    fn default() -> Self {
        Self { tx: tokio::sync::watch::Sender::new(None), ignored: AtomicU64::new(0) }
    }
}

impl CommittedMarker {
    /// The marker; `None` before the first one of this run.
    pub fn get(&self) -> Option<(u64, B256)> {
        *self.tx.borrow()
    }

    /// A receiver woken on every advance.
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<Option<(u64, B256)>> {
        self.tx.subscribe()
    }

    /// Moves the marker to `number`/`hash` when `number` is above it; a
    /// lower or equal number is ignored (and counted). Whether it moved.
    pub fn advance(&self, number: u64, hash: B256) -> bool {
        let moved = self.tx.send_if_modified(|current| match current {
            Some((at, _)) if number <= *at => false,
            _ => {
                *current = Some((number, hash));
                true
            }
        });
        if !moved {
            self.ignored.fetch_add(1, Ordering::Relaxed);
        }
        moved
    }

    /// Advances refused because they were not above the marker.
    pub fn ignored(&self) -> u64 {
        self.ignored.load(Ordering::Relaxed)
    }
}

/// The last block a subscription or a polled filter emitted through.
type Emitted = Option<(u64, B256)>;

/// What this module reads of the node. The synchronous methods may block on
/// the database and run on a blocking thread.
pub trait LogSource: Send + Sync + 'static {
    /// One of reth's blocking-IO permits, held for a scan.
    fn acquire(&self) -> BoxFuture<'static, Result<Permit, ErrorObjectOwned>>;
    /// The canonical head.
    fn best_number(&self) -> Result<u64, ErrorObjectOwned>;
    /// A tag (`safe`, `finalized`, `earliest`) as a number; `None` when the
    /// node has none.
    fn resolve(&self, tag: BlockNumberOrTag) -> Result<Option<u64>, ErrorObjectOwned>;
    /// The last persisted block; `None` when the node does not say.
    fn persisted(&self) -> Result<Option<u64>, ErrorObjectOwned>;
    /// reth's refusal of a block below the earliest one it holds
    /// (`PrunedHistoryUnavailable`), if `number` is below it.
    fn check_available(&self, number: u64) -> Result<(), ErrorObjectOwned>;
    /// The number of a known block.
    fn block_number(&self, hash: B256) -> Result<Option<u64>, ErrorObjectOwned>;
    /// reth's error for an unknown block hash.
    fn header_not_found(&self, hash: B256) -> ErrorObjectOwned;
    /// The canonical headers of `from ..= to` (fewer when the chain is
    /// shorter), in order.
    fn headers(&self, from: u64, to: u64) -> Result<Vec<HeaderRef>, ErrorObjectOwned>;
    /// The logs of the canonical block `header` that `filter` matches, as
    /// reth renders them (`removed: false`), with no bloom gate.
    fn block_logs(&self, header: &HeaderRef, filter: &Filter) -> Result<Vec<Value>, ErrorObjectOwned>;
    /// The same for any known block by hash (reth's `blockHash` path,
    /// without its gate); reth's errors for an unknown or pruned block.
    fn logs_at_hash(&self, hash: B256, filter: &Filter) -> Result<Vec<Value>, ErrorObjectOwned>;
}

/// reth's limits on a log query.
#[derive(Debug, Clone, Copy, Default)]
pub struct Limits {
    /// `--rpc.max-blocks-per-filter` (none when 0).
    pub max_blocks_per_filter: Option<u64>,
    /// `--rpc.max-logs-per-response` (none when 0).
    pub max_logs_per_response: Option<usize>,
}

struct KeptFilter {
    filter: Filter,
    /// The first block the next poll reads (reth's `ActiveFilter::block`).
    next_block: u64,
    /// The last block a poll emitted through.
    emitted: Emitted,
    polled: Instant,
}

/// The log query wrapper.
pub struct DeferredLogs {
    source: Arc<dyn LogSource>,
    /// The deferred-execution depth `d` (header `N + d` carries `N`'s bloom).
    depth: u64,
    /// Whether header `N`'s own bloom may also cover `N` (deferred execution
    /// switched on at a gate rather than from block 1, as on profile 1).
    own_too: bool,
    limits: Limits,
    filters: Mutex<HashMap<String, KeptFilter>>,
    /// The committed head the validator reports.
    marker: Arc<CommittedMarker>,
    /// Safety faults seen: a block at or below one already emitted changed.
    reorg_faults: AtomicU64,
    /// The (expected, observed) hash pairs already counted: a fault is
    /// counted and logged once per pair, not on every poll or tick.
    faults_seen: Mutex<std::collections::HashSet<(B256, B256)>>,
}

impl std::fmt::Debug for DeferredLogs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeferredLogs").field("depth", &self.depth).field("limits", &self.limits).finish()
    }
}

fn error(code: i32, message: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(code, message.into(), None::<()>)
}

fn internal(err: impl std::fmt::Display) -> ErrorObjectOwned {
    error(jsonrpsee::types::error::INTERNAL_ERROR_CODE, err.to_string())
}

fn invalid_params(err: impl std::fmt::Display) -> ErrorObjectOwned {
    error(jsonrpsee::types::error::INVALID_PARAMS_CODE, err.to_string())
}

// reth's `EthFilterError` messages, with its codes.

fn invalid_range() -> ErrorObjectOwned {
    invalid_params("invalid block range params")
}

fn exceeds_head(requested: u64, head: u64) -> ErrorObjectOwned {
    invalid_params(format!("block range extends beyond current head block: requested {requested}, head {head}"))
}

fn exceeds_max_blocks(max: u64) -> ErrorObjectOwned {
    invalid_params(format!("query exceeds max block range {max}"))
}

fn exceeds_max_results(max: usize, from: u64, to: u64) -> ErrorObjectOwned {
    invalid_params(format!("query exceeds max results {max}, retry with the range {from}-{to}"))
}

fn filter_not_found() -> ErrorObjectOwned {
    error(jsonrpsee::types::error::CALL_EXECUTION_FAILED_CODE, "filter not found")
}

/// reth's `EthFilterError::InternalError`: also what a cancelled scan ends
/// with (nobody reads it).
fn internal_filter_error() -> ErrorObjectOwned {
    internal("internal filter error")
}

fn poisoned() -> ErrorObjectOwned {
    internal("filter store poisoned")
}

/// Parameters forwarded as parsed (or absent).
#[derive(Debug)]
pub struct Forwarded(pub Option<Value>);

impl ToRpcParams for Forwarded {
    fn to_rpc_params(self) -> Result<Option<Box<RawValue>>, serde_json::Error> {
        self.0.map(|v| serde_json::value::to_raw_value(&v)).transpose()
    }
}

async fn call(inner: &Methods, method: &str, params: Option<Value>) -> Result<Value, ErrorObjectOwned> {
    match inner.call::<_, Value>(method, Forwarded(params)).await {
        Ok(result) => Ok(result),
        Err(MethodsError::JsonRpc(err)) => Err(err),
        Err(err) => Err(internal(err)),
    }
}

/// A request's parameters: `Ok(list)` for positional ones (or none),
/// `Err(value)` for anything else (named parameters), which reth handles.
fn positional(params: &Params<'_>) -> Result<Result<Vec<Value>, Value>, ErrorObjectOwned> {
    match params.as_str() {
        None => Ok(Ok(Vec::new())),
        Some(raw) => match serde_json::from_str::<Value>(raw).map_err(invalid_params)? {
            Value::Array(list) => Ok(Ok(list)),
            Value::Null => Ok(Ok(Vec::new())),
            other => Ok(Err(other)),
        },
    }
}

/// Whether a header bloom can refuse `filter` at all.
pub fn uses_bloom(filter: &Filter) -> bool {
    !filter.address.is_empty() || filter.has_topics()
}

fn filter_id(id: &Value) -> String {
    id.as_str().map(str::to_ascii_lowercase).unwrap_or_else(|| id.to_string())
}

/// Sets its flag when dropped: a request future dropped mid-scan cancels it.
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl DeferredLogs {
    /// A wrapper over `source` for a chain of deferred-execution depth
    /// `depth`; `own_too` when deferred execution starts at a gate.
    pub fn new(source: Arc<dyn LogSource>, depth: u64, own_too: bool, limits: Limits) -> Self {
        Self {
            source,
            depth: depth.max(1),
            own_too,
            limits,
            filters: Mutex::default(),
            marker: Arc::default(),
            reorg_faults: AtomicU64::new(0),
            faults_seen: Mutex::default(),
        }
    }

    /// Reads the committed head from `marker` (the one `n42Engine_committed`
    /// advances).
    pub fn with_marker(mut self, marker: Arc<CommittedMarker>) -> Self {
        self.marker = marker;
        self
    }

    /// The marker this wrapper reads.
    pub const fn marker(&self) -> &Arc<CommittedMarker> {
        &self.marker
    }

    /// Safety faults seen so far (see [`Self::check_emitted`]).
    pub fn reorg_faults(&self) -> u64 {
        self.reorg_faults.load(Ordering::Relaxed)
    }

    /// The committed head served as `latest`: the marker, or before the
    /// first one `safe`, else the persisted block, else `finalized` (never
    /// the canonical head); capped at the canonical head. The marker's hash
    /// comes with it when the marker is what was read and is not capped.
    pub fn committed(&self) -> Result<(u64, Option<B256>), ErrorObjectOwned> {
        self.committed_head().map(|(number, hash, _)| (number, hash))
    }

    /// [`Self::committed`], and whether the marker was past the canonical
    /// head (and capped to it).
    fn committed_head(&self) -> Result<(u64, Option<B256>, bool), ErrorObjectOwned> {
        let best = self.source.best_number()?;
        let (number, hash) = match self.marker.get() {
            Some((number, hash)) => (number, Some(hash)),
            None => {
                // An unset tag is "none" here (reth answers it with an
                // error), and the next one is asked.
                let tag = |tag| self.source.resolve(tag).ok().flatten();
                let fallback = match tag(BlockNumberOrTag::Safe) {
                    Some(safe) => Some(safe),
                    None => match self.source.persisted().ok().flatten() {
                        Some(persisted) => Some(persisted),
                        None => tag(BlockNumberOrTag::Finalized),
                    },
                };
                (fallback.unwrap_or(0), None)
            }
        };
        Ok(if number > best { (best, None, true) } else { (number, hash, false) })
    }

    /// The committed head confirmed canonical: its header is held and, when
    /// the marker named its hash, is that block. `None` to wait (reth's
    /// head is behind the marker, or the marker's block is not canonical --
    /// the latter a safety fault, logged and counted).
    fn committed_top(&self) -> Result<Option<(u64, B256)>, ErrorObjectOwned> {
        let (number, expected, capped) = self.committed_head()?;
        if capped {
            return Ok(None);
        }
        let Some(header) = self.source.headers(number, number)?.into_iter().find(|h| h.number == number) else {
            return Ok(None);
        };
        if let Some(expected) = expected
            && expected != header.hash
        {
            if let Some(faults) = self.fault(expected, header.hash) {
                tracing::error!(target: "rpc::n42::logs", number, marker = %expected, canonical = %header.hash, faults,
                    "the committed block is not canonical: the execution layer reorged below the committed marker");
            }
            return Ok(None);
        }
        Ok(Some((number, header.hash)))
    }

    /// Checks that the last block emitted is still canonical. One that is
    /// not was reorged at or below what clients were already sent: a safety
    /// fault, logged and counted. Nothing is sent as removed either way.
    fn check_emitted(&self, emitted: Emitted) -> Result<(), ErrorObjectOwned> {
        let Some((number, hash)) = emitted else { return Ok(()) };
        if let Some(header) = self.source.headers(number, number)?.into_iter().find(|h| h.number == number)
            && header.hash != hash
        {
            if let Some(faults) = self.fault(hash, header.hash) {
                tracing::error!(target: "rpc::n42::logs", number, emitted = %hash, canonical = %header.hash, faults,
                    "a block already emitted to log clients was reorged out; no removed logs are sent");
            }
        }
        Ok(())
    }

    /// Counts a safety fault for the pair (expected, observed) the first
    /// time it is seen; the new count then, `None` for a pair already
    /// counted.
    fn fault(&self, expected: B256, observed: B256) -> Option<u64> {
        let mut seen = self.faults_seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if seen.len() >= 4096 {
            seen.clear();
        }
        seen.insert((expected, observed)).then(|| self.reorg_faults.fetch_add(1, Ordering::Relaxed) + 1)
    }

    /// A subscription's next batch: the logs `filter` matches in the
    /// canonical blocks (emitted, committed], read as the range path reads
    /// them, without the response limits; `emitted` moves to the committed
    /// head. Nothing when the committed head did not move or is not
    /// confirmed yet.
    fn next_committed(
        &self,
        filter: &Filter,
        emitted: &mut Emitted,
        cancelled: &AtomicBool,
    ) -> Result<Vec<Value>, ErrorObjectOwned> {
        let (number, _) = self.committed()?;
        if emitted.is_some_and(|(at, _)| number <= at) {
            return Ok(Vec::new());
        }
        self.check_emitted(*emitted)?;
        let Some((top, hash)) = self.committed_top()? else { return Ok(Vec::new()) };
        let from = match *emitted {
            Some((at, _)) if top <= at => return Ok(Vec::new()),
            Some((at, _)) => at + 1,
            None => top,
        };
        let logs = self.scan(filter, from, top, cancelled, false)?;
        *emitted = Some((top, hash));
        Ok(logs)
    }

    /// Whether block `n` may hold logs `filter` matches: the bloom of header
    /// `n + d` matches, or that header is not canonical (no gate).
    fn candidate(&self, filter: &Filter, n: u64, headers: &HashMap<u64, &HeaderRef>) -> bool {
        let carrier = headers.get(&(n + self.depth)).is_none_or(|h| filter.matches_bloom(h.bloom));
        let own = self.own_too && headers.get(&n).is_some_and(|h| filter.matches_bloom(h.bloom));
        carrier || own
    }

    /// The logs of `from ..= to` that `filter` matches (reth's
    /// `get_logs_in_block_range`, gated on the carrier header); stops once
    /// `cancelled` is set.
    pub fn range_logs(
        &self,
        filter: &Filter,
        from: u64,
        to: u64,
        cancelled: &AtomicBool,
    ) -> Result<Vec<Value>, ErrorObjectOwned> {
        self.scan(filter, from, to, cancelled, true)
    }

    /// [`Self::range_logs`], with reth's response limits or without them
    /// (a subscription's batch).
    fn scan(
        &self,
        filter: &Filter,
        from: u64,
        to: u64,
        cancelled: &AtomicBool,
        limited: bool,
    ) -> Result<Vec<Value>, ErrorObjectOwned> {
        if to < from {
            return Err(invalid_range());
        }
        if let Some(max) = self.limits.max_blocks_per_filter.filter(|max| limited && to - from > *max) {
            return Err(exceeds_max_blocks(max));
        }
        let best = self.source.best_number()?;
        let mut logs = Vec::new();
        let mut start = from;
        loop {
            let end = to.min(start.saturating_add(HEADER_WINDOW - 1));
            let read_to = end.saturating_add(self.depth).min(best).max(end);
            let read = self.source.headers(start, read_to)?;
            let headers: HashMap<u64, &HeaderRef> = read.iter().map(|h| (h.number, h)).collect();
            for n in start..=end {
                if cancelled.load(Ordering::Relaxed) {
                    return Err(internal_filter_error());
                }
                let Some(header) = headers.get(&n) else { continue };
                if !self.candidate(filter, n, &headers) {
                    continue;
                }
                logs.extend(self.source.block_logs(header, filter)?);
                if let Some(max) = self.limits.max_logs_per_response
                    && limited
                    && from != to
                    && logs.len() > max
                {
                    return Err(exceeds_max_results(max, from, if n == from { from } else { n - 1 }));
                }
            }
            if end == to {
                break;
            }
            start = end + 1;
        }
        Ok(logs)
    }

    fn resolve(&self, bound: Option<BlockNumberOrTag>) -> Result<Option<u64>, ErrorObjectOwned> {
        match bound {
            // `latest`, and `pending` (without a pending block to serve,
            // reth resolves it to the head; a deferred-execution node builds
            // none): the committed head, which is each caller's default.
            None | Some(BlockNumberOrTag::Latest | BlockNumberOrTag::Pending) => Ok(None),
            Some(BlockNumberOrTag::Number(n)) => Ok(Some(n)),
            Some(tag) => self.source.resolve(tag),
        }
    }

    /// The range of a `Range` filter given its default start (reth's
    /// `get_filter_block_range`): `latest` and a missing `toBlock` are
    /// `committed`; a block past the canonical head `best` is refused.
    fn bounds(
        &self,
        from_block: Option<BlockNumberOrTag>,
        to_block: Option<BlockNumberOrTag>,
        start: u64,
        committed: u64,
        best: u64,
    ) -> Result<(u64, u64), ErrorObjectOwned> {
        let from = self.resolve(from_block)?.unwrap_or(start);
        let to = self.resolve(to_block)?.unwrap_or(committed);
        if from > to {
            return Err(invalid_range());
        }
        if to > best {
            return Err(exceeds_head(to, best));
        }
        Ok((from, to))
    }

    /// `eth_getLogs` of a filter with an address or topic (blocking; reth's
    /// `logs_for_filter`).
    pub fn logs(&self, filter: &Filter, cancelled: &AtomicBool) -> Result<Vec<Value>, ErrorObjectOwned> {
        match filter.block_option {
            FilterBlockOption::AtBlockHash(hash) => {
                if let Some(n) = self.source.block_number(hash)? {
                    self.source.check_available(n)?;
                    let read = self.source.headers(n, n + self.depth)?;
                    let headers: HashMap<u64, &HeaderRef> = read.iter().map(|h| (h.number, h)).collect();
                    let canonical = headers.get(&n).is_some_and(|h| h.hash == hash);
                    if canonical && !self.candidate(filter, n, &headers) {
                        return Ok(Vec::new());
                    }
                }
                self.source.logs_at_hash(hash, filter)
            }
            FilterBlockOption::Range { from_block, to_block } => {
                // reth: from `pending` to anything but `pending` or a number
                // is an empty range.
                if from_block.is_some_and(|b| b.is_pending()) {
                    let to = to_block.unwrap_or(BlockNumberOrTag::Pending);
                    if !(to.is_pending() || to.is_number()) {
                        return Ok(Vec::new());
                    }
                }
                let best = self.source.best_number()?;
                if let Some(to) = self.resolve(to_block)?
                    && to > best
                {
                    return Err(exceeds_head(to, best));
                }
                let (committed, _) = self.committed()?;
                // Only committed blocks through the range path: a range
                // starting past the committed head is empty, and one ending
                // past it ends there.
                let from = self.resolve(from_block)?.unwrap_or(committed);
                if from > committed {
                    return Ok(Vec::new());
                }
                let to = self.resolve(to_block)?.unwrap_or(committed).min(committed);
                let (from, to) = self.bounds(
                    Some(BlockNumberOrTag::Number(from)),
                    Some(BlockNumberOrTag::Number(to)),
                    committed,
                    committed,
                    best,
                )?;
                self.source.check_available(from)?;
                self.range_logs(filter, from, to, cancelled)
            }
        }
    }

    fn new_filter(&self, filter: Filter) -> Result<Value, ErrorObjectOwned> {
        let (next_block, _) = self.committed()?;
        let id = match jsonrpsee::core::traits::IdProvider::next_id(
            &reth_rpc_eth_types::EthSubscriptionIdProvider::default(),
        ) {
            jsonrpsee::types::SubscriptionId::Num(n) => json!(n),
            jsonrpsee::types::SubscriptionId::Str(s) => json!(s.into_owned()),
        };
        let mut filters = self.filters.lock().map_err(|_| poisoned())?;
        filters.retain(|_, kept| kept.polled.elapsed() < FILTER_TTL);
        filters.insert(filter_id(&id), KeptFilter { filter, next_block, emitted: None, polled: Instant::now() });
        Ok(id)
    }

    /// The kept filter `id` (its poll time renewed): `None` when this module
    /// did not issue it, `Some(Err)` when it expired.
    fn kept_filter(&self, id: &Value) -> Option<Result<Filter, ErrorObjectOwned>> {
        let mut filters = match self.filters.lock() {
            Ok(filters) => filters,
            Err(_) => return Some(Err(poisoned())),
        };
        let key = filter_id(id);
        let kept = filters.get_mut(&key)?;
        if kept.polled.elapsed() >= FILTER_TTL {
            filters.remove(&key);
            return Some(Err(filter_not_found()));
        }
        kept.polled = Instant::now();
        Some(Ok(kept.filter.clone()))
    }

    /// `eth_getFilterChanges` of a kept filter (reth's `filter_changes`),
    /// over the committed blocks since the last poll.
    fn filter_changes(&self, id: &Value, cancelled: &AtomicBool) -> Result<Value, ErrorObjectOwned> {
        let best = self.source.best_number()?;
        let (emitted, next_block) = {
            let mut filters = self.filters.lock().map_err(|_| poisoned())?;
            let kept = filters.get_mut(&filter_id(id)).ok_or_else(filter_not_found)?;
            kept.polled = Instant::now();
            (kept.emitted, kept.next_block)
        };
        let Some((committed, hash)) = self.committed_top()? else { return Ok(json!([])) };
        if next_block > committed {
            return Ok(json!([]));
        }
        self.check_emitted(emitted)?;
        let (filter, start) = {
            let mut filters = self.filters.lock().map_err(|_| poisoned())?;
            let kept = filters.get_mut(&filter_id(id)).ok_or_else(filter_not_found)?;
            if kept.next_block > committed {
                return Ok(json!([]));
            }
            let start = std::mem::replace(&mut kept.next_block, committed + 1);
            kept.emitted = Some((committed, hash));
            (kept.filter.clone(), start)
        };
        let (from, to) = match filter.block_option {
            FilterBlockOption::Range { from_block, to_block } => {
                let (from, to) = self.bounds(from_block, to_block, start, committed, best)?;
                // An explicit `toBlock` past the committed head: only
                // committed blocks are emitted.
                if from > committed {
                    return Ok(json!([]));
                }
                (from, to.min(committed))
            }
            FilterBlockOption::AtBlockHash(hash) => {
                let n = self.source.block_number(hash)?.ok_or_else(|| self.source.header_not_found(hash))?;
                (n, n)
            }
        };
        Ok(Value::Array(self.range_logs(&filter, from, to, cancelled)?))
    }

    /// Runs `work` on a blocking thread holding one of reth's blocking-IO
    /// permits; `work` sees the flag set when this future is dropped.
    async fn blocking<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce(&Self, &AtomicBool) -> Result<T, ErrorObjectOwned> + Send + 'static,
    ) -> Result<T, ErrorObjectOwned> {
        let permit = self.source.acquire().await?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let _cancel = CancelOnDrop(cancelled.clone());
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work(&this, &cancelled)
        })
        .await
        .map_err(|_| internal_filter_error())?
    }

    /// Serves one of [`METHODS`], forwarding to `inner` (reth's handlers)
    /// what this module does not answer.
    pub async fn serve(
        self: &Arc<Self>,
        method: &str,
        params: Params<'_>,
        inner: &Methods,
    ) -> Result<Value, ErrorObjectOwned> {
        let list = match positional(&params)? {
            Ok(list) => list,
            Err(named) => return call(inner, method, Some(named)).await,
        };
        let own_filter = |list: &[Value]| -> Result<Option<Filter>, ErrorObjectOwned> {
            let Some(first) = list.first() else { return Ok(None) };
            let filter: Filter = serde_json::from_value(first.clone()).map_err(invalid_params)?;
            Ok(uses_bloom(&filter).then_some(filter))
        };
        match method {
            "eth_getLogs" => match own_filter(&list)? {
                Some(filter) => Ok(Value::Array(self.blocking(move |this, c| this.logs(&filter, c)).await?)),
                None => call(inner, method, Some(Value::Array(list))).await,
            },
            "eth_newFilter" => match own_filter(&list)? {
                Some(filter) => self.new_filter(filter),
                None => call(inner, method, Some(Value::Array(list))).await,
            },
            "eth_getFilterChanges" => match list.first().and_then(|id| self.kept_filter(id)) {
                Some(Err(err)) => Err(err),
                Some(Ok(_)) => {
                    let id = list[0].clone();
                    self.blocking(move |this, c| this.filter_changes(&id, c)).await
                }
                None => call(inner, method, Some(Value::Array(list))).await,
            },
            "eth_getFilterLogs" => match list.first().and_then(|id| self.kept_filter(id)) {
                Some(Err(err)) => Err(err),
                Some(Ok(filter)) => Ok(Value::Array(self.blocking(move |this, c| this.logs(&filter, c)).await?)),
                None => call(inner, method, Some(Value::Array(list))).await,
            },
            "eth_uninstallFilter" => {
                let removed = match list.first() {
                    Some(id) => self.filters.lock().map_err(|_| poisoned())?.remove(&filter_id(id)),
                    None => None,
                };
                match removed {
                    Some(_) => Ok(json!(true)),
                    None => call(inner, method, Some(Value::Array(list))).await,
                }
            }
            _ => call(inner, method, Some(Value::Array(list))).await,
        }
    }

    /// `eth_subscribe`: `logs` with an address or topic is served from the
    /// canonical-state notifications; anything else is relayed to reth.
    async fn subscribe(
        self: &Arc<Self>,
        params: Params<'static>,
        pending: PendingSubscriptionSink,
        inner: Methods,
    ) -> SubscriptionResult {
        let forwarded = match positional(&params) {
            Ok(Ok(list)) => {
                if list.first().and_then(Value::as_str) == Some("logs")
                    && let Some(raw) = list.get(1)
                {
                    match serde_json::from_value::<Filter>(raw.clone()) {
                        Ok(filter) if uses_bloom(&filter) => return self.serve_logs(filter, pending).await,
                        Ok(_) => {}
                        Err(err) => {
                            pending.reject(invalid_params(err)).await;
                            return Ok(());
                        }
                    }
                }
                Value::Array(list)
            }
            Ok(Err(named)) => named,
            Err(err) => {
                pending.reject(err).await;
                return Ok(());
            }
        };
        let mut upstream = match inner.subscribe("eth_subscribe", Forwarded(Some(forwarded)), RELAY_BUFFER).await {
            Ok(sub) => sub,
            Err(MethodsError::JsonRpc(err)) => {
                pending.reject(err).await;
                return Ok(());
            }
            Err(err) => {
                pending.reject(internal(err)).await;
                return Ok(());
            }
        };
        let sink = pending.accept().await?;
        loop {
            tokio::select! {
                _ = sink.closed() => break,
                item = upstream.next::<Value>() => {
                    let Some(Ok((value, _))) = item else { break };
                    let message = SubscriptionMessage::from(serde_json::value::to_raw_value(&value)?);
                    if sink.send(message).await.is_err() {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// A logs subscription: from the committed head at subscription, each
    /// advance of the committed marker (or, before the first one, of the
    /// fallback, looked at every [`SUBSCRIPTION_TICK`]) is answered with the
    /// logs of the blocks since the last one, in order, each block once.
    async fn serve_logs(self: &Arc<Self>, filter: Filter, pending: PendingSubscriptionSink) -> SubscriptionResult {
        let mut marker = self.marker.subscribe();
        marker.mark_unchanged();
        let start = self.blocking(|this, _| this.committed_top()).await;
        let sink = pending.accept().await?;
        let mut emitted: Emitted = match start {
            Ok(Some(top)) => Some(top),
            // Not confirmed yet: the first confirmed head is the start.
            Ok(None) => None,
            Err(err) => {
                tracing::warn!(target: "rpc::n42::logs", %err, "logs subscription: reading the committed head failed");
                None
            }
        };
        let mut ticks = tokio::time::interval(SUBSCRIPTION_TICK);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = sink.closed() => break,
                changed = marker.changed() => if changed.is_err() { break },
                _ = ticks.tick() => {}
            }
            // Nothing new under a marker already emitted through: no read.
            if let (Some((at, _)), Some((done, _))) = (self.marker.get(), emitted)
                && at <= done
            {
                continue;
            }
            let first = emitted.is_none();
            let filter = filter.clone();
            let mut cursor = emitted;
            let batch = self
                .blocking(move |this, cancelled| {
                    if first {
                        // No start yet: the first confirmed head is it, and
                        // nothing at or below it is sent.
                        return Ok((Vec::new(), this.committed_top()?));
                    }
                    let logs = this.next_committed(&filter, &mut cursor, cancelled)?;
                    Ok((logs, cursor))
                })
                .await;
            let logs = match batch {
                Ok((logs, cursor)) => {
                    emitted = cursor;
                    logs
                }
                Err(err) => {
                    tracing::warn!(target: "rpc::n42::logs", %err, "logs subscription: a batch failed; retried on the next advance");
                    continue;
                }
            };
            for log in logs {
                let message = SubscriptionMessage::from(serde_json::value::to_raw_value(&log)?);
                if sink.send(message).await.is_err() {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

/// The wrapped versions of the [`METHODS`] `inner` serves (and of
/// `eth_subscribe` / `eth_unsubscribe` when it serves them), forwarding to
/// `inner`'s handlers what they do not answer. Replace a transport's
/// methods with it.
pub fn wrapped_module(logs: Arc<DeferredLogs>, inner: &Methods) -> RpcModule<()> {
    let mut module = RpcModule::new(());
    for name in METHODS {
        if inner.method(name).is_none() {
            continue;
        }
        let logs = logs.clone();
        let inner = inner.clone();
        module
            .register_async_method(name, move |params, _, _| {
                let logs = logs.clone();
                let inner = inner.clone();
                async move { logs.serve(name, params, &inner).await }
            })
            .expect("distinct methods on a fresh module");
    }
    if inner.method("eth_subscribe").is_some() {
        let inner = inner.clone();
        module
            .register_subscription("eth_subscribe", "eth_subscription", "eth_unsubscribe", move |params, pending, _, _| {
                let logs = logs.clone();
                let inner = inner.clone();
                async move { logs.subscribe(params, pending, inner).await }
            })
            .expect("one subscription on a fresh module");
    }
    module
}

/// Whether a method name is one this module wraps on some transport.
pub fn wraps(name: &str) -> bool {
    METHODS.contains(&name) || name == "eth_subscribe" || name == "eth_unsubscribe"
}

/// Installs the wrapper on the node's public transports (a transport gains
/// no method it did not serve). The transports share one filter store.
pub fn install(
    modules: &mut reth_rpc_builder::TransportRpcModules,
    logs: Arc<DeferredLogs>,
) -> Result<(), jsonrpsee::core::RegisterMethodError> {
    if let Some(inner) = modules.http_methods(wraps) {
        modules.replace_http(wrapped_module(logs.clone(), &inner))?;
    }
    if let Some(inner) = modules.ws_methods(wraps) {
        modules.replace_ws(wrapped_module(logs.clone(), &inner))?;
    }
    if let Some(inner) = modules.ipc_methods(wraps) {
        modules.replace_ipc(wrapped_module(logs, &inner))?;
    }
    Ok(())
}

/// Installs the wrapper on the authenticated transport, which serves
/// `eth_getLogs` (and none of the other [`METHODS`]).
pub fn install_auth(
    auth: &mut reth_rpc_builder::auth::AuthRpcModule,
    logs: Arc<DeferredLogs>,
) -> Result<(), jsonrpsee::core::RegisterMethodError> {
    let inner: Methods = auth.module_mut().clone().into();
    let wrapped = wrapped_module(logs, &inner);
    if wrapped.method_names().next().is_some() {
        auth.replace_auth_methods(wrapped)?;
    }
    Ok(())
}

#[path = "deferred_logs_reth.rs"]
mod reth_source;
pub use reth_source::RethLogSource;

#[cfg(test)]
#[path = "deferred_logs_tests.rs"]
mod tests;
