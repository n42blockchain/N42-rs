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
//! (a filter without either matches every bloom and stays with reth):
//!
//! - `eth_getLogs` over a range: block `N` is read when the bloom of header
//!   `N + d` matches the filter, or when header `N + d` is not canonical yet
//!   (no gate: `N`'s receipts exist once `N` is executed, before the header
//!   carrying their bloom is sealed). Its receipts are matched against the
//!   filter as reth matches them ([`LogSource::block_logs`]), and reth's
//!   limits apply to the matches: `--rpc.max-blocks-per-filter` to the range,
//!   `--rpc.max-logs-per-response` to the logs found, with reth's errors.
//!   The work is the headers of the range plus the receipts of the blocks
//!   whose carrier bloom matches.
//! - `eth_getLogs` by `blockHash`: the same gate on header `N + d` when `N`
//!   is canonical and `N + d` exists, otherwise no gate.
//! - `eth_newFilter`: the filter is kept here, with its own id (reth's id
//!   format) and its own cursor; `eth_getFilterChanges` answers the range
//!   path over the blocks since the last poll as reth computes them;
//!   `eth_getFilterLogs` is `eth_getLogs` of the filter; a filter not polled
//!   for [`FILTER_TTL`] is gone, as in reth. Nothing is installed in reth.
//!   Ids this module did not issue (block and transaction filters, filters
//!   without address or topic) go to reth.
//! - `eth_subscribe("logs", filter)`: driven by canonical-state
//!   notifications, each block's receipts matched against the filter with no
//!   bloom, reverted blocks' logs sent with `removed: true` first, as reth
//!   does. Every other subscription is relayed to reth unchanged.

use alloy_primitives::{Bloom, B256};
use alloy_rpc_types::{BlockNumberOrTag, Filter, FilterBlockOption};
use futures::stream::BoxStream;
use jsonrpsee::{
    core::{server::MethodsError, traits::ToRpcParams, SubscriptionResult},
    types::{ErrorObjectOwned, Params},
    Methods, PendingSubscriptionSink, RpcModule, SubscriptionMessage,
};
use serde_json::{json, value::RawValue, Value};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// The methods this module serves in place of reth's.
pub const METHODS: [&str; 5] =
    ["eth_getLogs", "eth_newFilter", "eth_getFilterChanges", "eth_getFilterLogs", "eth_uninstallFilter"];

/// How long a filter outlives its last poll (reth's `DEFAULT_STALE_FILTER_TTL`).
pub const FILTER_TTL: Duration = Duration::from_secs(5 * 60);

/// Headers read at once (reth's `MAX_HEADERS_RANGE`).
const HEADER_WINDOW: u64 = 1_000;

/// A canonical-state notification: matches a filter against the reverted
/// blocks (`removed: true`) and then the committed ones.
pub trait CanonUpdate: Send + Sync {
    /// The RPC logs of the update that `filter` matches, in order.
    fn matching_logs(&self, filter: &Filter) -> Vec<Value>;
}

/// What this module reads of the node. Every method but
/// [`Self::canon_updates`] may block on the database.
pub trait LogSource: Send + Sync + 'static {
    /// The canonical head.
    fn best_number(&self) -> Result<u64, ErrorObjectOwned>;
    /// A tag (`safe`, `finalized`, `earliest`) as a number; `None` when the
    /// node has none.
    fn resolve(&self, tag: BlockNumberOrTag) -> Result<Option<u64>, ErrorObjectOwned>;
    /// reth's refusal of a block below the earliest one it holds
    /// (`PrunedHistoryUnavailable`), if `number` is below it.
    fn check_available(&self, number: u64) -> Result<(), ErrorObjectOwned>;
    /// The number of a known block.
    fn block_number(&self, hash: B256) -> Result<Option<u64>, ErrorObjectOwned>;
    /// The canonical headers of `from ..= to` (fewer when the chain is
    /// shorter): number, hash, `logsBloom`.
    fn headers(&self, from: u64, to: u64) -> Result<Vec<(u64, B256, Bloom)>, ErrorObjectOwned>;
    /// The logs of block `hash` that `filter` matches, as reth renders them
    /// (`removed: false`), with no bloom gate; reth's error when the block
    /// or its receipts are unknown.
    fn block_logs(&self, hash: B256, filter: &Filter) -> Result<Vec<Value>, ErrorObjectOwned>;
    /// The node's canonical-state notifications.
    fn canon_updates(&self) -> BoxStream<'static, Arc<dyn CanonUpdate>>;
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

/// Parameters forwarded as parsed (or absent).
#[derive(Debug)]
pub struct Forwarded(pub Option<Value>);

impl ToRpcParams for Forwarded {
    fn to_rpc_params(self) -> Result<Option<Box<RawValue>>, serde_json::Error> {
        self.0.map(|v| serde_json::value::to_raw_value(&v)).transpose()
    }
}

async fn call(inner: &Methods, method: &str, params: Vec<Value>) -> Result<Value, ErrorObjectOwned> {
    match inner.call::<_, Value>(method, Forwarded(Some(Value::Array(params)))).await {
        Ok(result) => Ok(result),
        Err(MethodsError::JsonRpc(err)) => Err(err),
        Err(err) => Err(internal(err)),
    }
}

fn parse_params(params: &Params<'_>) -> Result<Vec<Value>, ErrorObjectOwned> {
    match params.as_str() {
        None => Ok(Vec::new()),
        Some(raw) => match serde_json::from_str::<Value>(raw).map_err(invalid_params)? {
            Value::Array(list) => Ok(list),
            Value::Null => Ok(Vec::new()),
            other => Ok(vec![other]),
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

fn header_map(headers: Vec<(u64, B256, Bloom)>) -> HashMap<u64, (B256, Bloom)> {
    headers.into_iter().map(|(n, hash, bloom)| (n, (hash, bloom))).collect()
}

impl DeferredLogs {
    /// A wrapper over `source` for a chain of deferred-execution depth
    /// `depth`; `own_too` when deferred execution starts at a gate.
    pub fn new(source: Arc<dyn LogSource>, depth: u64, own_too: bool, limits: Limits) -> Self {
        Self { source, depth: depth.max(1), own_too, limits, filters: Mutex::default() }
    }

    /// Whether block `n` may hold logs `filter` matches: the bloom of header
    /// `n + d` matches, or that header is not canonical (no gate).
    fn candidate(&self, filter: &Filter, n: u64, headers: &HashMap<u64, (B256, Bloom)>) -> bool {
        let carrier = headers.get(&(n + self.depth)).is_none_or(|(_, bloom)| filter.matches_bloom(*bloom));
        let own = self.own_too && headers.get(&n).is_some_and(|(_, bloom)| filter.matches_bloom(*bloom));
        carrier || own
    }

    /// The logs of `from ..= to` that `filter` matches (reth's
    /// `get_logs_in_block_range`, gated on the carrier header).
    pub fn range_logs(&self, filter: &Filter, from: u64, to: u64) -> Result<Vec<Value>, ErrorObjectOwned> {
        if to < from {
            return Err(invalid_range());
        }
        if let Some(max) = self.limits.max_blocks_per_filter.filter(|max| to - from > *max) {
            return Err(exceeds_max_blocks(max));
        }
        let best = self.source.best_number()?;
        let mut logs = Vec::new();
        let mut start = from;
        loop {
            let end = to.min(start.saturating_add(HEADER_WINDOW - 1));
            let read_to = end.saturating_add(self.depth).min(best).max(end);
            let headers = header_map(self.source.headers(start, read_to)?);
            for n in start..=end {
                let Some((hash, _)) = headers.get(&n) else { continue };
                if !self.candidate(filter, n, &headers) {
                    continue;
                }
                logs.extend(self.source.block_logs(*hash, filter)?);
                if let Some(max) = self.limits.max_logs_per_response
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
            // Without a pending block to serve, reth resolves `pending` to
            // the head; a deferred-execution node builds none.
            None | Some(BlockNumberOrTag::Pending) => Ok(None),
            Some(BlockNumberOrTag::Number(n)) => Ok(Some(n)),
            Some(tag) => self.source.resolve(tag),
        }
    }

    /// The range of a `Range` filter given its default start (reth's
    /// `get_filter_block_range`).
    fn bounds(
        &self,
        from_block: Option<BlockNumberOrTag>,
        to_block: Option<BlockNumberOrTag>,
        start: u64,
        best: u64,
    ) -> Result<(u64, u64), ErrorObjectOwned> {
        let from = self.resolve(from_block)?.unwrap_or(start);
        let to = self.resolve(to_block)?.unwrap_or(best);
        if from > to {
            return Err(invalid_range());
        }
        if to > best {
            return Err(exceeds_head(to, best));
        }
        Ok((from, to))
    }

    /// `eth_getLogs` of a filter with an address or topic (blocking).
    pub fn logs(&self, filter: &Filter) -> Result<Vec<Value>, ErrorObjectOwned> {
        match filter.block_option {
            FilterBlockOption::AtBlockHash(hash) => {
                if let Some(n) = self.source.block_number(hash)? {
                    let headers = header_map(self.source.headers(n, n + self.depth)?);
                    let canonical = headers.get(&n).is_some_and(|(h, _)| *h == hash);
                    if canonical && !self.candidate(filter, n, &headers) {
                        self.source.check_available(n)?;
                        return Ok(Vec::new());
                    }
                }
                self.source.block_logs(hash, filter)
            }
            FilterBlockOption::Range { from_block, to_block } => {
                let best = self.source.best_number()?;
                let (from, to) = self.bounds(from_block, to_block, best, best)?;
                self.source.check_available(from)?;
                self.range_logs(filter, from, to)
            }
        }
    }

    fn new_filter(&self, filter: Filter) -> Result<Value, ErrorObjectOwned> {
        let next_block = self.source.best_number()?;
        let id = match jsonrpsee::core::traits::IdProvider::next_id(
            &reth_rpc_eth_types::EthSubscriptionIdProvider::default(),
        ) {
            jsonrpsee::types::SubscriptionId::Num(n) => json!(n),
            jsonrpsee::types::SubscriptionId::Str(s) => json!(s.into_owned()),
        };
        let mut filters = self.filters.lock().map_err(internal)?;
        filters.retain(|_, kept| kept.polled.elapsed() < FILTER_TTL);
        filters.insert(filter_id(&id), KeptFilter { filter, next_block, polled: Instant::now() });
        Ok(id)
    }

    /// The kept filter `id` (its poll time renewed): `None` when this module
    /// did not issue it, `Some(Err)` when it expired.
    fn kept_filter(&self, id: &Value) -> Option<Result<Filter, ErrorObjectOwned>> {
        let mut filters = self.filters.lock().ok()?;
        let key = filter_id(id);
        let kept = filters.get_mut(&key)?;
        if kept.polled.elapsed() >= FILTER_TTL {
            filters.remove(&key);
            return Some(Err(filter_not_found()));
        }
        kept.polled = Instant::now();
        Some(Ok(kept.filter.clone()))
    }

    /// `eth_getFilterChanges` of a kept filter (reth's `filter_changes`).
    fn filter_changes(&self, id: &Value) -> Result<Value, ErrorObjectOwned> {
        let best = self.source.best_number()?;
        let (filter, start) = {
            let mut filters = self.filters.lock().map_err(internal)?;
            let kept = filters.get_mut(&filter_id(id)).ok_or_else(filter_not_found)?;
            kept.polled = Instant::now();
            if kept.next_block > best {
                return Ok(json!([]));
            }
            let start = std::mem::replace(&mut kept.next_block, best + 1);
            (kept.filter.clone(), start)
        };
        let (from, to) = match filter.block_option {
            FilterBlockOption::Range { from_block, to_block } => self.bounds(from_block, to_block, start, best)?,
            FilterBlockOption::AtBlockHash(hash) => {
                let n = self
                    .source
                    .block_number(hash)?
                    .ok_or_else(|| internal(format!("block not found: hash {hash}")))?;
                (n, n)
            }
        };
        Ok(Value::Array(self.range_logs(&filter, from, to)?))
    }

    async fn blocking<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce(&Self) -> Result<T, ErrorObjectOwned> + Send + 'static,
    ) -> Result<T, ErrorObjectOwned> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || work(&this)).await.map_err(internal)?
    }

    /// Serves one of [`METHODS`], forwarding to `inner` (reth's handlers)
    /// what this module does not answer.
    pub async fn serve(
        self: &Arc<Self>,
        method: &str,
        params: Params<'_>,
        inner: &Methods,
    ) -> Result<Value, ErrorObjectOwned> {
        let list = parse_params(&params)?;
        let own_filter = |list: &[Value]| -> Result<Option<Filter>, ErrorObjectOwned> {
            let Some(first) = list.first() else { return Ok(None) };
            let filter: Filter = serde_json::from_value(first.clone()).map_err(invalid_params)?;
            Ok(uses_bloom(&filter).then_some(filter))
        };
        match method {
            "eth_getLogs" => match own_filter(&list)? {
                Some(filter) => Ok(Value::Array(self.blocking(move |this| this.logs(&filter)).await?)),
                None => call(inner, method, list).await,
            },
            "eth_newFilter" => match own_filter(&list)? {
                Some(filter) => self.blocking(move |this| this.new_filter(filter)).await,
                None => call(inner, method, list).await,
            },
            "eth_getFilterChanges" => match list.first().and_then(|id| self.kept_filter(id)) {
                Some(Err(err)) => Err(err),
                Some(Ok(_)) => {
                    let id = list[0].clone();
                    self.blocking(move |this| this.filter_changes(&id)).await
                }
                None => call(inner, method, list).await,
            },
            "eth_getFilterLogs" => match list.first().and_then(|id| self.kept_filter(id)) {
                Some(Err(err)) => Err(err),
                Some(Ok(filter)) => Ok(Value::Array(self.blocking(move |this| this.logs(&filter)).await?)),
                None => call(inner, method, list).await,
            },
            "eth_uninstallFilter" => {
                let removed = list
                    .first()
                    .and_then(|id| self.filters.lock().ok().and_then(|mut filters| filters.remove(&filter_id(id))));
                match removed {
                    Some(_) => Ok(json!(true)),
                    None => call(inner, method, list).await,
                }
            }
            _ => call(inner, method, list).await,
        }
    }

    /// `eth_subscribe`: `logs` with an address or topic is served from the
    /// canonical-state notifications; anything else is relayed to reth.
    async fn subscribe(
        &self,
        params: Params<'static>,
        pending: PendingSubscriptionSink,
        inner: Methods,
    ) -> SubscriptionResult {
        let list = match parse_params(&params) {
            Ok(list) => list,
            Err(err) => {
                pending.reject(err).await;
                return Ok(());
            }
        };
        if list.first().and_then(Value::as_str) == Some("logs")
            && let Some(raw) = list.get(1)
        {
            match serde_json::from_value::<Filter>(raw.clone()) {
                Ok(filter) if uses_bloom(&filter) => {
                    let mut updates = self.source.canon_updates();
                    let sink = pending.accept().await?;
                    loop {
                        tokio::select! {
                            _ = sink.closed() => break,
                            update = futures::StreamExt::next(&mut updates) => {
                                let Some(update) = update else { break };
                                for log in update.matching_logs(&filter) {
                                    let message = SubscriptionMessage::from(serde_json::value::to_raw_value(&log)?);
                                    if sink.send(message).await.is_err() {
                                        return Ok(());
                                    }
                                }
                            }
                        }
                    }
                    return Ok(());
                }
                Ok(_) => {}
                Err(err) => {
                    pending.reject(invalid_params(err)).await;
                    return Ok(());
                }
            }
        }
        let mut upstream = match inner.subscribe_unbounded("eth_subscribe", Forwarded(Some(Value::Array(list)))).await {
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

#[path = "deferred_logs_reth.rs"]
mod reth_source;
pub use reth_source::RethLogSource;

#[cfg(test)]
#[path = "deferred_logs_tests.rs"]
mod tests;
