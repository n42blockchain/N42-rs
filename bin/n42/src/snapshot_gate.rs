// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! No history below the snapshot (CP1, `docs/CP1_CHECKPOINT_START.md` section 7).
//!
//! A node initialised from a state snapshot at block H (`n42-init-snapshot
//! init`) holds: dummy headers (zero hash, not indexed by hash) for blocks
//! `1..headersFrom`, real headers from `headersFrom = max(H-255, 1)`, empty
//! bodies and receipts below H+1, and state from H. Reth's providers would
//! serve those dummies and empty bodies as if they were the chain. This
//! module answers instead, at the RPC layer:
//!
//! - `n42_lowestAvailableBlock` (every node): `{number, hash, stateFrom,
//!   headersFrom}`; `0x0`, `0x0`, `0x0` and the genesis hash on a node synced
//!   from genesis. `hash` is the hash of block `number`, never a zero hash.
//! - Below the bound of a request's kind (`headersFrom` for headers, `number`
//!   for blocks, receipts, traces and logs, `stateFrom` for state) a request by
//!   number fails with [`BELOW_SNAPSHOT_CODE`] before the provider is read;
//!   `earliest` is rewritten to that bound; block 0 (the genesis, stored for
//!   real) is served for headers and blocks.
//! - A request by hash for a block below the bound answers `null`, as for an
//!   unknown block.
//!
//! The gate is installed only on a snapshot-initialised node. H is read from
//! the database, which already records it: `init` writes the block body
//! indices of the genesis and of the snapshot head only (the blocks between
//! are static-file dummies), so the first body index above block 1 is H, and
//! the first non-zero canonical hash at or above block 1 is `headersFrom`.

use alloy_primitives::B256;
use jsonrpsee::{
    core::{server::MethodsError, traits::ToRpcParams},
    types::{ErrorObjectOwned, Params},
    Methods, RpcModule,
};
use serde_json::{json, value::RawValue, Value};
use std::sync::Arc;

/// The error code of a request below the snapshot (JSON-RPC server-error
/// range; shared by the three clients).
pub const BELOW_SNAPSHOT_CODE: i32 = -32010;

/// The error message of a request below the snapshot.
pub const BELOW_SNAPSHOT_MESSAGE: &str = "block below the snapshot";

/// The method reporting what the node holds.
pub const LOWEST_AVAILABLE_METHOD: &str = "n42_lowestAvailableBlock";

/// What a snapshot-initialised node holds: state from `head` (H), bodies and
/// receipts from H+1, real headers from `headers_from`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotBounds {
    /// H, the snapshot head: the first block whose state is readable.
    pub head: u64,
    /// The first real header (`max(H-255, 1)` for a CP1 bundle).
    pub headers_from: u64,
}

impl SnapshotBounds {
    /// The first block with a body and receipts, H+1.
    pub const fn number(&self) -> u64 {
        self.head + 1
    }

    /// The first block whose state is readable, H.
    pub const fn state_from(&self) -> u64 {
        self.head
    }

    /// The lowest block a request of `kind` can be served for.
    pub const fn bound(&self, kind: Kind) -> u64 {
        match kind {
            Kind::Header => self.headers_from,
            Kind::Block | Kind::Logs => self.number(),
            Kind::State => self.state_from(),
        }
    }
}

/// What a request reads at the block it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A header only.
    Header,
    /// A body, its receipts, or a trace of it.
    Block,
    /// State after the block.
    State,
    /// Logs over a range of blocks.
    Logs,
}

/// How a request names its block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    /// A block number or tag (no hash).
    Tag,
    /// A block id: number, tag, hash, or an EIP-1898 object.
    Id,
    /// A block hash.
    Hash,
    /// A filter object with `fromBlock` / `toBlock` (or `blockHash`).
    Filter,
    /// `eth_feeHistory`'s `(blockCount, newestBlock, ..)`.
    FeeHistory,
}

/// A gated method: its name, the kind of what it reads, the position of the
/// block parameter, and how that parameter names the block.
pub type Rule = (&'static str, Kind, usize, Style);

/// Every method the gate wraps (those a transport does not serve are left
/// out when it is installed).
pub const RULES: &[Rule] = &[
    // Headers.
    ("eth_getHeaderByNumber", Kind::Header, 0, Style::Tag),
    ("eth_getHeaderByHash", Kind::Header, 0, Style::Hash),
    ("debug_getRawHeader", Kind::Header, 0, Style::Id),
    // Blocks, receipts, traces.
    ("eth_getBlockByNumber", Kind::Block, 0, Style::Tag),
    ("eth_getBlockByHash", Kind::Block, 0, Style::Hash),
    ("eth_getBlockTransactionCountByNumber", Kind::Block, 0, Style::Tag),
    ("eth_getBlockTransactionCountByHash", Kind::Block, 0, Style::Hash),
    ("eth_getUncleCountByBlockNumber", Kind::Block, 0, Style::Tag),
    ("eth_getUncleCountByBlockHash", Kind::Block, 0, Style::Hash),
    ("eth_getUncleByBlockNumberAndIndex", Kind::Block, 0, Style::Tag),
    ("eth_getUncleByBlockHashAndIndex", Kind::Block, 0, Style::Hash),
    ("eth_getTransactionByBlockNumberAndIndex", Kind::Block, 0, Style::Tag),
    ("eth_getTransactionByBlockHashAndIndex", Kind::Block, 0, Style::Hash),
    ("eth_getRawTransactionByBlockNumberAndIndex", Kind::Block, 0, Style::Tag),
    ("eth_getRawTransactionByBlockHashAndIndex", Kind::Block, 0, Style::Hash),
    ("eth_getBlockReceipts", Kind::Block, 0, Style::Id),
    ("eth_feeHistory", Kind::Block, 1, Style::FeeHistory),
    ("debug_getRawBlock", Kind::Block, 0, Style::Id),
    ("debug_getRawReceipts", Kind::Block, 0, Style::Id),
    ("debug_traceBlockByNumber", Kind::Block, 0, Style::Tag),
    ("debug_traceBlockByHash", Kind::Block, 0, Style::Hash),
    ("trace_block", Kind::Block, 0, Style::Id),
    ("trace_replayBlockTransactions", Kind::Block, 0, Style::Id),
    ("trace_filter", Kind::Logs, 0, Style::Filter),
    // State.
    ("eth_getBalance", Kind::State, 1, Style::Id),
    ("eth_getCode", Kind::State, 1, Style::Id),
    ("eth_getTransactionCount", Kind::State, 1, Style::Id),
    ("eth_getStorageAt", Kind::State, 2, Style::Id),
    ("eth_getProof", Kind::State, 2, Style::Id),
    ("eth_getAccount", Kind::State, 1, Style::Id),
    ("eth_getAccountInfo", Kind::State, 1, Style::Id),
    ("eth_call", Kind::State, 1, Style::Id),
    ("eth_estimateGas", Kind::State, 1, Style::Id),
    ("eth_createAccessList", Kind::State, 1, Style::Id),
    ("eth_simulateV1", Kind::State, 1, Style::Id),
    ("debug_traceCall", Kind::State, 1, Style::Id),
    ("trace_call", Kind::State, 2, Style::Id),
    ("trace_callMany", Kind::State, 1, Style::Id),
    ("n42_getProof", Kind::State, 2, Style::Id),
    // Logs.
    ("eth_getLogs", Kind::Logs, 0, Style::Filter),
    ("eth_newFilter", Kind::Logs, 0, Style::Filter),
];

/// The rule of `method`, if the gate wraps it.
pub fn rule(method: &str) -> Option<Rule> {
    RULES.iter().copied().find(|(name, ..)| *name == method)
}

/// The reads the gate makes of the chain.
pub trait ChainLookup: Send + Sync {
    /// The canonical hash stored for block `number` (a zero hash for a dummy).
    fn block_hash(&self, number: u64) -> Option<B256>;
    /// The number of the block `hash` names, if indexed.
    fn block_number(&self, hash: B256) -> Option<u64>;
    /// The best (latest) block number.
    fn best_number(&self) -> Option<u64>;
    /// The first block above 0 with stored body indices.
    fn first_body_above_genesis(&self) -> Option<u64>;
}

/// The bounds of a snapshot-initialised node from what its database records,
/// or `None` on a node synced from genesis. `init` stores body indices for
/// the genesis and the snapshot head only, so the first body index above 0 is
/// H, unless it is block 1 (a genesis-synced node's first block; a snapshot at
/// H = 1 has nothing below it to gate but its empty genesis body). The dummy
/// headers are contiguous from block 1, so `headersFrom` is the first block in
/// `1..=H` whose stored hash is not zero.
pub fn derive_bounds(lookup: &dyn ChainLookup) -> Option<SnapshotBounds> {
    let head = lookup.first_body_above_genesis()?;
    if head <= 1 {
        return None;
    }
    let real = |n: u64| lookup.block_hash(n).is_some_and(|h| h != B256::ZERO);
    // The lowest `n` in `1..=head` with `real(n)`; `head` itself is real.
    let (mut lo, mut hi) = (1u64, head);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if real(mid) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Some(SnapshotBounds { head, headers_from: lo })
}

/// A block reference as a request names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockRef {
    Earliest,
    Number(u64),
    Hash(B256),
    Other,
}

fn parse_number(s: &str) -> Option<u64> {
    let digits = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    u64::from_str_radix(digits, 16).ok()
}

fn parse_ref(value: &Value, allow_hash: bool) -> BlockRef {
    match value {
        Value::String(s) if s == "earliest" => BlockRef::Earliest,
        Value::String(s) if allow_hash && s.len() == 66 => {
            s.parse::<B256>().map_or(BlockRef::Other, BlockRef::Hash)
        }
        Value::String(s) => parse_number(s).map_or(BlockRef::Other, BlockRef::Number),
        Value::Number(n) => n.as_u64().map_or(BlockRef::Other, BlockRef::Number),
        Value::Object(map) if allow_hash && map.contains_key("blockHash") => {
            map.get("blockHash").map_or(BlockRef::Other, |h| parse_ref(h, true))
        }
        Value::Object(map) => map.get("blockNumber").map_or(BlockRef::Other, |n| parse_ref(n, false)),
        _ => BlockRef::Other,
    }
}

/// Replaces an `earliest` reference (a string, or an EIP-1898
/// `{"blockNumber": "earliest"}`) with `number`.
fn rewrite_earliest(value: &mut Value, number: u64) {
    match value {
        Value::Object(map) => {
            if let Some(inner) = map.get_mut("blockNumber") {
                *inner = hex(number);
            }
        }
        other => *other = hex(number),
    }
}

fn hex(n: u64) -> Value {
    Value::String(format!("{n:#x}"))
}

/// What the gate does with a request.
#[derive(Debug, PartialEq)]
pub enum Decision {
    /// Forward it (its parameters possibly rewritten).
    Forward,
    /// Answer `null`, as for an unknown block.
    Null,
    /// Answer `[]`: logs of a block below the snapshot.
    Empty,
    /// Refuse it.
    Refuse(ErrorObjectOwned),
    /// Answer with the stored header of this block, read directly: a real
    /// header below H+1 has no body indices, and reth's `eth_getHeaderBy*`
    /// reads the block, so it would answer `null`.
    Header(u64),
}

/// A stored header as the eth namespace renders it, read from the header
/// store alone (no body). `None` when not held.
pub type HeaderRpc = Arc<dyn Fn(u64) -> Option<Value> + Send + Sync>;

/// The gate of a node: its bounds (`None` on a genesis-synced node) and the
/// chain it reads.
pub struct SnapshotGate {
    bounds: Option<SnapshotBounds>,
    lookup: Arc<dyn ChainLookup>,
    /// The hash of H+1 from the snapshot's anchor, for before the node holds
    /// that block.
    next_hash: Option<B256>,
    /// Renders a stored header for `eth_getHeaderBy*` below H+1.
    header_rpc: Option<HeaderRpc>,
}

impl std::fmt::Debug for SnapshotGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotGate").field("bounds", &self.bounds).field("next_hash", &self.next_hash).finish()
    }
}

impl SnapshotGate {
    /// The gate over `lookup`, its bounds read from it.
    pub fn new(lookup: Arc<dyn ChainLookup>, next_hash: Option<B256>) -> Self {
        let bounds = derive_bounds(lookup.as_ref());
        Self { bounds, lookup, next_hash, header_rpc: None }
    }

    /// The gate with given bounds.
    pub fn with_bounds(lookup: Arc<dyn ChainLookup>, bounds: Option<SnapshotBounds>, next_hash: Option<B256>) -> Self {
        Self { bounds, lookup, next_hash, header_rpc: None }
    }

    /// The gate with `header_rpc` rendering the real headers below H+1.
    pub fn with_header_rpc(mut self, header_rpc: HeaderRpc) -> Self {
        self.header_rpc = Some(header_rpc);
        self
    }

    /// The node's bounds; `None` on a genesis-synced node.
    pub const fn bounds(&self) -> Option<SnapshotBounds> {
        self.bounds
    }

    /// `n42_lowestAvailableBlock`'s answer.
    pub fn lowest_available(&self) -> Value {
        let real = |h: Option<B256>| h.filter(|h| *h != B256::ZERO);
        match self.bounds {
            None => json!({
                "number": "0x0",
                "hash": real(self.lookup.block_hash(0)),
                "stateFrom": "0x0",
                "headersFrom": "0x0",
            }),
            Some(b) => json!({
                "number": hex(b.number()),
                "hash": real(self.lookup.block_hash(b.number())).or(self.next_hash),
                "stateFrom": hex(b.state_from()),
                "headersFrom": hex(b.headers_from),
            }),
        }
    }

    /// The -32010 refusal of a request for block `requested`.
    pub fn refusal(bounds: SnapshotBounds, requested: u64) -> ErrorObjectOwned {
        ErrorObjectOwned::owned(
            BELOW_SNAPSHOT_CODE,
            BELOW_SNAPSHOT_MESSAGE,
            Some(json!({
                "requested": hex(requested),
                "lowestAvailableBlock": hex(bounds.number()),
                "stateFrom": hex(bounds.state_from()),
                "headersFrom": hex(bounds.headers_from),
            })),
        )
    }

    /// Decides on `method` with positional `params`, rewriting `earliest`
    /// (and `eth_feeHistory`'s count) in place.
    pub fn check(&self, method: &str, params: &mut [Value]) -> Decision {
        let decision = self.check_bound(method, params);
        // A real header between headersFrom and H: reth's handler reads the
        // block, which has no body indices there; answer from the header
        // store. `debug_getRawHeader` reads the header store itself.
        if decision == Decision::Forward && matches!(method, "eth_getHeaderByNumber" | "eth_getHeaderByHash") {
            if let (Some(bounds), Some(param)) = (self.bounds, params.first()) {
                let number = match parse_ref(param, method == "eth_getHeaderByHash") {
                    BlockRef::Number(n) => Some(n),
                    BlockRef::Hash(hash) => self.lookup.block_number(hash),
                    _ => None,
                };
                if let Some(n) = number.filter(|n| *n >= bounds.headers_from && *n < bounds.number() && *n != 0) {
                    return Decision::Header(n);
                }
            }
        }
        decision
    }

    fn check_bound(&self, method: &str, params: &mut [Value]) -> Decision {
        let (Some(bounds), Some((_, kind, at, style))) = (self.bounds, rule(method)) else {
            return Decision::Forward;
        };
        let bound = bounds.bound(kind);
        // Block 0 is the genesis, stored for real: its header and its block.
        let genesis_served = matches!(kind, Kind::Header | Kind::Block);
        let Some(param) = params.get_mut(at) else { return Decision::Forward };
        match style {
            Style::Tag | Style::Id | Style::Hash => match parse_ref(param, style != Style::Tag) {
                BlockRef::Earliest => {
                    rewrite_earliest(param, bound);
                    Decision::Forward
                }
                BlockRef::Number(0) if genesis_served => Decision::Forward,
                BlockRef::Number(n) if n < bound => Decision::Refuse(Self::refusal(bounds, n)),
                BlockRef::Hash(hash) => match self.lookup.block_number(hash) {
                    Some(0) if genesis_served => Decision::Forward,
                    Some(n) if n < bound => Decision::Null,
                    _ => Decision::Forward,
                },
                _ => Decision::Forward,
            },
            Style::Filter => {
                let Value::Object(filter) = param else { return Decision::Forward };
                if let Some(value) = filter.get_mut("blockHash") {
                    // A block below H+1 has no receipts to read (reth would
                    // answer "header not found" for its missing body): its
                    // logs are none. `eth_getLogs` answers `[]`; a filter is
                    // pointed at H, whose receipts init stores empty, so its
                    // polls answer `[]` too. An unknown hash goes on as sent.
                    // When H's own hash is not held (none, or a dummy's zero)
                    // there is no block to point the filter at: it is refused
                    // (-32010), since `[]` is no filter id.
                    let BlockRef::Hash(hash) = parse_ref(value, true) else { return Decision::Forward };
                    match self.lookup.block_number(hash) {
                        Some(n) if n != 0 && n < bounds.number() => {
                            if method == "eth_getLogs" {
                                return Decision::Empty;
                            }
                            match self.lookup.block_hash(bounds.head) {
                                Some(head) if head != B256::ZERO => *value = json!(head),
                                _ => return Decision::Refuse(Self::refusal(bounds, n)),
                            }
                        }
                        _ => {}
                    }
                    return Decision::Forward;
                }
                for key in ["fromBlock", "toBlock"] {
                    let Some(value) = filter.get_mut(key) else { continue };
                    match parse_ref(value, false) {
                        BlockRef::Earliest => rewrite_earliest(value, bound),
                        BlockRef::Number(n) if n < bound => return Decision::Refuse(Self::refusal(bounds, n)),
                        _ => {}
                    }
                }
                Decision::Forward
            }
            Style::FeeHistory => {
                let newest = match parse_ref(param, false) {
                    BlockRef::Earliest => {
                        rewrite_earliest(param, bound);
                        bound
                    }
                    BlockRef::Number(0) => 0,
                    BlockRef::Number(n) if n < bound => return Decision::Refuse(Self::refusal(bounds, n)),
                    BlockRef::Number(n) => n,
                    _ if param.as_str() == Some("latest") => match self.lookup.best_number() {
                        Some(n) => n,
                        None => return Decision::Forward,
                    },
                    _ => return Decision::Forward,
                };
                // The window never reaches below the bound (or below the
                // genesis, which stands alone).
                let span = if newest == 0 { 1 } else { newest.saturating_sub(bound) + 1 };
                if let Some(count) = params.first_mut() {
                    if let BlockRef::Number(c) = parse_ref(count, false) {
                        if c > span {
                            *count = hex(span);
                        }
                    }
                }
                Decision::Forward
            }
        }
    }

    /// Serves `method` with `params`: refused, `null`, or forwarded to
    /// `inner` (reth's handler).
    pub async fn serve(&self, method: &'static str, params: Params<'_>, inner: &Methods) -> Result<Value, ErrorObjectOwned> {
        let mut value: Option<Value> = match params.as_str() {
            None => None,
            Some(raw) => Some(serde_json::from_str(raw).map_err(|e| {
                ErrorObjectOwned::owned(jsonrpsee::types::error::INVALID_PARAMS_CODE, e.to_string(), None::<()>)
            })?),
        };
        if self.bounds.is_some() && matches!(value, Some(Value::Object(_))) {
            // Named parameters would pass the block unchecked; reth's
            // handlers take them by position only, so nothing is lost.
            return Err(ErrorObjectOwned::owned(
                jsonrpsee::types::error::INVALID_PARAMS_CODE,
                format!("{method} takes its parameters by position (a JSON array)"),
                None::<()>,
            ));
        }
        if let Some(Value::Array(list)) = value.as_mut() {
            match self.check(method, list) {
                Decision::Forward => {}
                Decision::Null => return Ok(Value::Null),
                Decision::Empty => return Ok(json!([])),
                Decision::Refuse(err) => return Err(err),
                Decision::Header(n) => {
                    if let Some(header_rpc) = &self.header_rpc {
                        return Ok(header_rpc(n).unwrap_or(Value::Null));
                    }
                }
            }
        }
        match inner.call::<_, Value>(method, Forwarded(value)).await {
            Ok(result) => Ok(result),
            Err(MethodsError::JsonRpc(err)) => Err(err),
            Err(err) => Err(ErrorObjectOwned::owned(
                jsonrpsee::types::error::INTERNAL_ERROR_CODE,
                err.to_string(),
                None::<()>,
            )),
        }
    }
}

/// Parameters forwarded as parsed (or absent).
struct Forwarded(Option<Value>);

impl ToRpcParams for Forwarded {
    fn to_rpc_params(self) -> Result<Option<Box<RawValue>>, serde_json::Error> {
        self.0.map(|v| serde_json::value::to_raw_value(&v)).transpose()
    }
}

/// `n42_lowestAvailableBlock`, served on every node.
pub fn lowest_available_module(gate: Arc<SnapshotGate>) -> RpcModule<()> {
    let mut module = RpcModule::new(());
    module
        .register_method(LOWEST_AVAILABLE_METHOD, move |_, _, _| -> Result<Value, ErrorObjectOwned> {
            Ok(gate.lowest_available())
        })
        .expect("one method on a fresh module");
    module
}

/// The gated versions of the [`RULES`] methods `inner` serves, each
/// forwarding to `inner`'s handler. Replace a transport's methods with it.
pub fn gated_module(gate: Arc<SnapshotGate>, inner: &Methods) -> RpcModule<()> {
    let mut module = RpcModule::new(());
    for (name, ..) in RULES {
        if inner.method(name).is_none() {
            continue;
        }
        let gate = gate.clone();
        let inner = inner.clone();
        module
            .register_async_method(name, move |params, _, _| {
                let gate = gate.clone();
                let inner = inner.clone();
                async move { gate.serve(name, params, &inner).await }
            })
            .expect("distinct methods on a fresh module");
    }
    module
}

/// The hash of the anchor `init` kept in `qmdb_dir` (header H+1 under
/// deferred execution), if it is block `number`.
pub fn anchor_hash(qmdb_dir: &std::path::Path, number: u64) -> Option<B256> {
    let rlp = std::fs::read(crate::snapshot_anchor::anchor_path(qmdb_dir)).ok()?;
    let anchor = crate::snapshot_anchor::decode(&rlp).ok()?;
    (anchor.number == number).then(|| anchor.hash_slow())
}

/// Installs the gate on the node's public transports: `n42_lowestAvailableBlock`
/// everywhere, and on a snapshot-initialised node every [`RULES`] method each
/// transport serves replaced by its gated version (a transport gains no
/// method it did not have). Returns the gate.
pub fn install(
    modules: &mut reth_rpc_builder::TransportRpcModules,
    lookup: Arc<dyn ChainLookup>,
    qmdb_dir: Option<&std::path::Path>,
    header_rpc: HeaderRpc,
) -> Result<Arc<SnapshotGate>, jsonrpsee::core::RegisterMethodError> {
    let bounds = derive_bounds(lookup.as_ref());
    let next_hash = bounds.zip(qmdb_dir).and_then(|(b, dir)| anchor_hash(dir, b.number()));
    let gate = Arc::new(SnapshotGate::with_bounds(lookup, bounds, next_hash).with_header_rpc(header_rpc));
    modules.merge_configured(lowest_available_module(gate.clone()))?;
    if bounds.is_some() {
        let gated = |name: &str| rule(name).is_some();
        if let Some(inner) = modules.http_methods(gated) {
            modules.replace_http(gated_module(gate.clone(), &inner))?;
        }
        if let Some(inner) = modules.ws_methods(gated) {
            modules.replace_ws(gated_module(gate.clone(), &inner))?;
        }
        if let Some(inner) = modules.ipc_methods(gated) {
            modules.replace_ipc(gated_module(gate.clone(), &inner))?;
        }
    }
    Ok(gate)
}

/// [`ChainLookup`] over a reth provider.
#[derive(Debug, Clone)]
pub struct ProviderLookup<P>(pub P);

impl<P> ChainLookup for ProviderLookup<P>
where
    P: reth_provider::BlockHashReader
        + reth_provider::BlockNumReader
        + reth_provider::DatabaseProviderFactory
        + Send
        + Sync,
{
    fn block_hash(&self, number: u64) -> Option<B256> {
        self.0.block_hash(number).ok().flatten()
    }

    fn block_number(&self, hash: B256) -> Option<u64> {
        self.0.block_number(hash).ok().flatten()
    }

    fn best_number(&self) -> Option<u64> {
        self.0.best_block_number().ok()
    }

    fn first_body_above_genesis(&self) -> Option<u64> {
        use reth_db_api::{cursor::DbCursorRO, tables, transaction::DbTx};
        use reth_provider::DBProvider;
        let provider = self.0.database_provider_ro().ok()?;
        let mut cursor = provider.tx_ref().cursor_read::<tables::BlockBodyIndices>().ok()?;
        cursor.seek(1).ok()?.map(|(number, _)| number)
    }
}

#[cfg(test)]
#[path = "snapshot_gate_tests.rs"]
mod tests;
