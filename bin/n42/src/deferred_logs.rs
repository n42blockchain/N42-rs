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
//! it asked for. The receipts themselves are block `N`'s own (the execution
//! layer executes `N` when it imports it), and a receipt's `logsBloom` is
//! computed from its own logs; only the header prefilter is off by `d`.
//!
//! This module wraps reth's handlers at the JSON-RPC layer (no reth code
//! changed):
//!
//! - `eth_getLogs`: a filter without addresses or topics is forwarded as is
//!   (it matches every bloom). Otherwise the range is planned on the headers:
//!   block `N` is a candidate when the bloom of header `N + d` (which carries
//!   `N`'s) matches the filter, or when header `N + d` is not canonical yet
//!   (no gate: `N`'s receipts exist once `N` is executed, before the header
//!   carrying their bloom is sealed). The header field and the stored bloom
//!   are unchanged. The candidates are asked of reth with the address and
//!   topics removed (so reth's own prefilter passes) and the answer is
//!   filtered here by the original filter. A `blockHash` query (one block, no
//!   gate), or a range this module cannot plan (a `pending` bound, an
//!   inverted range, one past the head or wider than
//!   `--rpc.max-blocks-per-filter`), is forwarded with the address and topics
//!   removed and filtered here: the answer, or reth's error, is
//!   the one reth would give without its prefilter.
//! - `eth_newFilter` installs the filter in reth without addresses and topics
//!   and keeps the original; `eth_getFilterChanges` filters reth's answer;
//!   `eth_getFilterLogs` is answered as `eth_getLogs` of the original;
//!   `eth_uninstallFilter` forgets it.
//! - `eth_subscribe("logs", filter)`: subscribed in reth without addresses and
//!   topics, each notification filtered here. Every other subscription is
//!   relayed unchanged.

use alloy_primitives::Bloom;
use alloy_rpc_types::{BlockNumberOrTag, Filter, FilterBlockOption, Log};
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

/// How long a kept filter outlives its last poll (reth evicts its own after
/// five minutes without one; a filter reth no longer knows answers its error).
const FILTER_TTL: Duration = Duration::from_secs(15 * 60);

/// What the planner reads of the chain.
pub trait ChainBlooms: Send + Sync {
    /// The canonical head.
    fn best_number(&self) -> Option<u64>;
    /// A block tag (`latest`, `safe`, `finalized`, `earliest`, a number)
    /// resolved to a number; `None` when unknown.
    fn resolve(&self, tag: BlockNumberOrTag) -> Option<u64>;
    /// The `logsBloom` of each canonical header in `from ..= to`, in order.
    fn blooms(&self, from: u64, to: u64) -> Option<Vec<(u64, Bloom)>>;
}

/// The log query wrapper.
pub struct DeferredLogs {
    chain: Arc<dyn ChainBlooms>,
    /// The deferred-execution depth `d` (header `N + d` carries `N`'s bloom).
    depth: u64,
    /// Whether header `N`'s own bloom may also cover `N` (deferred execution
    /// switched on at a gate rather than from block 1, as on profile 1).
    own_too: bool,
    /// `--rpc.max-blocks-per-filter`; a wider range is left to reth.
    max_blocks: u64,
    filters: Mutex<HashMap<String, (Filter, Instant)>>,
}

impl std::fmt::Debug for DeferredLogs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeferredLogs").field("depth", &self.depth).field("max_blocks", &self.max_blocks).finish()
    }
}

fn internal(err: impl std::fmt::Display) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(jsonrpsee::types::error::INTERNAL_ERROR_CODE, err.to_string(), None::<()>)
}

fn invalid_params(err: impl std::fmt::Display) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(jsonrpsee::types::error::INVALID_PARAMS_CODE, err.to_string(), None::<()>)
}

/// Parameters forwarded as parsed (or absent).
struct Forwarded(Option<Value>);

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

/// Whether `filter` can be refused by a header bloom at all.
fn uses_bloom(filter: &Filter) -> bool {
    !filter.address.is_empty() || filter.has_topics()
}

/// `filter` without addresses and topics: it matches every bloom.
fn stripped(filter: &Filter) -> Filter {
    Filter { block_option: filter.block_option, ..Default::default() }
}

/// The logs of `answer` (a JSON array of logs) that `filter` matches.
fn retain_matching(filter: &Filter, answer: Value) -> Result<Value, ErrorObjectOwned> {
    let Value::Array(logs) = answer else { return Ok(answer) };
    let mut kept = Vec::with_capacity(logs.len());
    for value in logs {
        match serde_json::from_value::<Log>(value.clone()) {
            Ok(log) if filter.matches(&log.inner) => kept.push(value),
            Ok(_) => {}
            // Not a log (a block or transaction filter's hash): keep.
            Err(_) => kept.push(value),
        }
    }
    Ok(Value::Array(kept))
}

/// The blocks of `from ..= to` whose logs may match `filter`: block `n` when
/// the bloom of header `n + depth` (which carries `n`'s) matches, or that
/// header is not canonical yet (no gate); with `own_too`, also when header
/// `n`'s own bloom matches (a chain whose deferred execution starts at a
/// gate, before which a header carries its own bloom). Returned as inclusive
/// runs of consecutive blocks.
pub fn candidate_runs(
    filter: &Filter,
    from: u64,
    to: u64,
    depth: u64,
    own_too: bool,
    blooms: &[(u64, Bloom)],
) -> Vec<(u64, u64)> {
    let matching: HashMap<u64, bool> = blooms.iter().map(|(n, bloom)| (*n, filter.matches_bloom(*bloom))).collect();
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for n in from..=to {
        let carrier = matching.get(&n.saturating_add(depth)).copied().unwrap_or(true);
        let own = own_too && matching.get(&n).copied().unwrap_or(true);
        let candidate = carrier || own;
        if !candidate {
            continue;
        }
        match runs.last_mut() {
            Some((_, end)) if *end + 1 == n => *end = n,
            _ => runs.push((n, n)),
        }
    }
    runs
}

impl DeferredLogs {
    /// A wrapper over `chain` for a chain of deferred-execution depth `depth`;
    /// `own_too` when deferred execution starts at a gate (not profile 1).
    pub fn new(chain: Arc<dyn ChainBlooms>, depth: u64, own_too: bool, max_blocks: u64) -> Self {
        Self { chain, depth: depth.max(1), own_too, max_blocks, filters: Mutex::default() }
    }

    fn resolve_bound(&self, bound: Option<BlockNumberOrTag>, best: u64) -> Option<u64> {
        match bound {
            None | Some(BlockNumberOrTag::Latest) => Some(best),
            Some(BlockNumberOrTag::Pending) => None,
            Some(tag) => self.chain.resolve(tag),
        }
    }

    /// The planned range `(from, to)` of `filter`, or `None` when it is left
    /// to reth (unplannable, or an error reth reports).
    fn plan(&self, filter: &Filter) -> Option<(u64, u64)> {
        let FilterBlockOption::Range { from_block, to_block } = filter.block_option else { return None };
        let best = self.chain.best_number()?;
        let from = self.resolve_bound(from_block, best)?;
        let to = self.resolve_bound(to_block, best)?;
        (from <= to && to <= best && to - from < self.max_blocks).then_some((from, to))
    }

    /// `eth_getLogs` of `filter`, reth's handler being `inner`.
    pub async fn get_logs(&self, filter: &Filter, inner: &Methods) -> Result<Value, ErrorObjectOwned> {
        if !uses_bloom(filter) {
            return call(inner, "eth_getLogs", Some(json!([filter]))).await;
        }
        let Some((from, to)) = self.plan(filter) else {
            let answer = call(inner, "eth_getLogs", Some(json!([stripped(filter)]))).await?;
            return retain_matching(filter, answer);
        };
        let best = self.chain.best_number().unwrap_or(to);
        let blooms = self.chain.blooms(from, to.saturating_add(self.depth).min(best)).unwrap_or_default();
        let mut logs = Vec::new();
        for (start, end) in candidate_runs(filter, from, to, self.depth, self.own_too, &blooms) {
            let run = Filter::default().from_block(start).to_block(end);
            let answer = call(inner, "eth_getLogs", Some(json!([run]))).await?;
            if let Value::Array(found) = retain_matching(filter, answer)? {
                logs.extend(found);
            }
        }
        Ok(Value::Array(logs))
    }

    fn forget_stale(&self) {
        if let Ok(mut filters) = self.filters.lock() {
            filters.retain(|_, (_, touched)| touched.elapsed() < FILTER_TTL);
        }
    }

    fn kept(&self, id: &Value) -> Option<Filter> {
        let mut filters = self.filters.lock().ok()?;
        let entry = filters.get_mut(&id.to_string())?;
        entry.1 = Instant::now();
        Some(entry.0.clone())
    }

    fn forget(&self, id: &Value) {
        if let Ok(mut filters) = self.filters.lock() {
            filters.remove(&id.to_string());
        }
    }

    /// Serves one of [`METHODS`], forwarding to `inner` (reth's handlers).
    pub async fn serve(&self, method: &str, params: Params<'_>, inner: &Methods) -> Result<Value, ErrorObjectOwned> {
        let list = parse_params(&params)?;
        match method {
            "eth_getLogs" => {
                let Some(first) = list.first() else { return call(inner, method, Some(Value::Array(list))).await };
                let filter: Filter = serde_json::from_value(first.clone()).map_err(invalid_params)?;
                self.get_logs(&filter, inner).await
            }
            "eth_newFilter" => {
                let Some(first) = list.first() else { return call(inner, method, Some(Value::Array(list))).await };
                let filter: Filter = serde_json::from_value(first.clone()).map_err(invalid_params)?;
                if !uses_bloom(&filter) {
                    return call(inner, method, Some(json!([filter]))).await;
                }
                self.forget_stale();
                let id = call(inner, method, Some(json!([stripped(&filter)]))).await?;
                if let Ok(mut filters) = self.filters.lock() {
                    filters.insert(id.to_string(), (filter, Instant::now()));
                }
                Ok(id)
            }
            "eth_getFilterChanges" => {
                let kept = list.first().and_then(|id| self.kept(id));
                let answer = call(inner, method, Some(Value::Array(list.clone()))).await;
                match (answer, kept) {
                    (Ok(answer), Some(filter)) => retain_matching(&filter, answer),
                    (Ok(answer), None) => Ok(answer),
                    (Err(err), _) => {
                        if let Some(id) = list.first() {
                            self.forget(id);
                        }
                        Err(err)
                    }
                }
            }
            "eth_getFilterLogs" => match list.first().and_then(|id| self.kept(id)) {
                Some(filter) => self.get_logs(&filter, inner).await,
                None => call(inner, method, Some(Value::Array(list))).await,
            },
            "eth_uninstallFilter" => {
                if let Some(id) = list.first() {
                    self.forget(id);
                }
                call(inner, method, Some(Value::Array(list))).await
            }
            _ => call(inner, method, Some(Value::Array(list))).await,
        }
    }

    /// `eth_subscribe`: a `logs` subscription with addresses or topics is
    /// taken out in reth without them and filtered here; anything else is
    /// relayed unchanged.
    async fn subscribe(
        &self,
        params: Params<'static>,
        pending: PendingSubscriptionSink,
        inner: Methods,
    ) -> SubscriptionResult {
        let mut list = match parse_params(&params) {
            Ok(list) => list,
            Err(err) => {
                pending.reject(err).await;
                return Ok(());
            }
        };
        let mut keep: Option<Filter> = None;
        if list.first().and_then(Value::as_str) == Some("logs")
            && let Some(raw) = list.get(1)
        {
            match serde_json::from_value::<Filter>(raw.clone()) {
                Ok(filter) if uses_bloom(&filter) => {
                    list[1] = json!(stripped(&filter));
                    keep = Some(filter);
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
                    if let Some(filter) = &keep
                        && let Ok(log) = serde_json::from_value::<Log>(value.clone())
                        && !filter.matches(&log.inner)
                    {
                        continue;
                    }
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
/// `eth_subscribe` / `eth_unsubscribe` when it serves them), each forwarding
/// to `inner`'s handler. Replace a transport's methods with it.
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
/// no method it did not serve).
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

/// [`ChainBlooms`] over a reth provider.
#[derive(Debug, Clone)]
pub struct ProviderBlooms<P>(pub P);

impl<P> ChainBlooms for ProviderBlooms<P>
where
    P: reth_provider::HeaderProvider + reth_provider::BlockIdReader + Send + Sync,
{
    fn best_number(&self) -> Option<u64> {
        self.0.best_block_number().ok()
    }

    fn resolve(&self, tag: BlockNumberOrTag) -> Option<u64> {
        self.0.convert_block_number(tag).ok().flatten()
    }

    fn blooms(&self, from: u64, to: u64) -> Option<Vec<(u64, Bloom)>> {
        use alloy_consensus::BlockHeader;
        let headers = self.0.headers_range(from..=to).ok()?;
        Some(headers.iter().map(|h| (h.number(), h.logs_bloom())).collect())
    }
}

#[cfg(test)]
#[path = "deferred_logs_tests.rs"]
mod tests;
