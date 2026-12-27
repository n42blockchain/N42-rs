// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests of the deferred-execution log queries over a fake chain whose
//! header `N` carries block `N - d`'s bloom, against an ungated scan of every
//! block's receipts.

use super::*;
use alloy_primitives::{Address, LogData};
use alloy_rpc_types::Log;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

const A: Address = Address::repeat_byte(0xaa);
const B: Address = Address::repeat_byte(0xbb);
/// EIP-7708's transfer-log emitter on a busy block.
const F: Address = Address::repeat_byte(0xfe);
const T1: B256 = B256::repeat_byte(0x11);
const T2: B256 = B256::repeat_byte(0x22);
const TRANSFER: B256 = B256::repeat_byte(0x77);

fn block_hash(n: u64) -> B256 {
    B256::from(alloy_primitives::U256::from(0x1000 + n))
}

fn log(address: Address, topics: &[B256]) -> alloy_primitives::Log {
    alloy_primitives::Log { address, data: LogData::new_unchecked(topics.to_vec(), Default::default()) }
}

/// The hash of the sibling that replaced block `n` in a reorg.
fn sibling_hash(n: u64) -> B256 {
    B256::from(alloy_primitives::U256::from(0x9000 + n))
}

/// A tag's "none" in the fake.
const NONE: u64 = u64::MAX;

/// A deferred-execution chain: each block's logs (one transaction a log),
/// the canonical head, the blocks whose receipts were read.
struct Chain {
    logs: Vec<Vec<alloy_primitives::Log>>,
    head: AtomicU64,
    depth: u64,
    /// Below this block a header carries its own bloom (a chain whose
    /// deferred execution starts at a `deferredExecutionTime` gate).
    gate: u64,
    /// Blocks below this are pruned.
    earliest: AtomicU64,
    reads: Mutex<Vec<u64>>,
    /// Blocks replaced by a sibling (a reorg): its logs.
    siblings: Mutex<HashMap<u64, Vec<alloy_primitives::Log>>>,
    /// reth's `safe` and `finalized` tags and its persisted block.
    safe: AtomicU64,
    finalized: AtomicU64,
    persisted: AtomicU64,
    /// Permits taken, and those still held.
    permits: AtomicUsize,
    held: Arc<AtomicUsize>,
}

/// A held fake permit.
struct FakePermit(Arc<AtomicUsize>);

impl Drop for FakePermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Chain {
    fn new(logs: Vec<Vec<alloy_primitives::Log>>, depth: u64) -> Arc<Self> {
        Self::gated(logs, depth, 0)
    }

    fn gated(logs: Vec<Vec<alloy_primitives::Log>>, depth: u64, gate: u64) -> Arc<Self> {
        let head = AtomicU64::new(logs.len() as u64 - 1);
        Arc::new(Self {
            logs,
            head,
            depth,
            gate,
            earliest: AtomicU64::new(0),
            reads: Mutex::default(),
            siblings: Mutex::default(),
            safe: AtomicU64::new(NONE),
            finalized: AtomicU64::new(NONE),
            persisted: AtomicU64::new(NONE),
            permits: AtomicUsize::new(0),
            held: Arc::default(),
        })
    }

    fn head(&self) -> u64 {
        self.head.load(Ordering::SeqCst)
    }

    /// The canonical block `n`'s hash.
    fn hash(&self, n: u64) -> B256 {
        if self.siblings.lock().unwrap().contains_key(&n) { sibling_hash(n) } else { block_hash(n) }
    }

    /// The canonical block `n`'s logs.
    fn logs_of(&self, n: u64) -> Vec<alloy_primitives::Log> {
        self.siblings.lock().unwrap().get(&n).cloned().unwrap_or_else(|| self.logs[n as usize].clone())
    }

    /// A reorg: block `n` is replaced by a sibling holding `logs`.
    fn reorg(&self, n: u64, logs: Vec<alloy_primitives::Log>) {
        self.siblings.lock().unwrap().insert(n, logs);
    }

    fn tag(value: &AtomicU64) -> Option<u64> {
        Some(value.load(Ordering::SeqCst)).filter(|v| *v != NONE)
    }

    fn own_bloom(&self, n: u64) -> Bloom {
        let mut bloom = Bloom::default();
        for log in &self.logs_of(n) {
            bloom.accrue_log(log);
        }
        bloom
    }

    /// Header `n`'s `logsBloom`: its own below the gate, block `n - depth`'s
    /// from it.
    fn header_bloom(&self, n: u64) -> Bloom {
        if n < self.gate {
            self.own_bloom(n)
        } else if n < self.depth {
            Bloom::default()
        } else {
            self.own_bloom(n - self.depth)
        }
    }

    /// Block `n`'s logs as reth renders them.
    fn rpc_logs(&self, n: u64, filter: &Filter, removed: bool) -> Vec<Value> {
        self.logs_of(n)
            .iter()
            .enumerate()
            .filter(|(_, log)| filter.matches(log))
            .map(|(i, log)| {
                serde_json::to_value(Log {
                    inner: log.clone(),
                    block_hash: Some(self.hash(n)),
                    block_number: Some(n),
                    block_timestamp: Some(1_000 + n),
                    transaction_hash: Some(B256::from(alloy_primitives::U256::from((n << 32) + i as u64))),
                    transaction_index: Some(i as u64),
                    log_index: Some(i as u64),
                    removed,
                })
                .unwrap()
            })
            .collect()
    }

    /// No gate at all: every block's receipts scanned.
    fn scan(&self, from: u64, to: u64, filter: &Filter) -> Vec<Value> {
        (from..=to).flat_map(|n| self.rpc_logs(n, filter, false)).collect()
    }

    /// reth's range path: each block gated on its own header's bloom.
    fn reth_gated(&self, from: u64, to: u64, filter: &Filter) -> Vec<Value> {
        (from..=to)
            .filter(|n| filter.matches_bloom(self.header_bloom(*n)))
            .flat_map(|n| self.rpc_logs(n, filter, false))
            .collect()
    }

    fn take_reads(&self) -> Vec<u64> {
        std::mem::take(&mut *self.reads.lock().unwrap())
    }
}

impl LogSource for Chain {
    fn best_number(&self) -> Result<u64, ErrorObjectOwned> {
        Ok(self.head())
    }

    fn resolve(&self, tag: BlockNumberOrTag) -> Result<Option<u64>, ErrorObjectOwned> {
        Ok(match tag {
            BlockNumberOrTag::Earliest => Some(0),
            BlockNumberOrTag::Number(n) => Some(n),
            BlockNumberOrTag::Safe => Self::tag(&self.safe),
            BlockNumberOrTag::Finalized => Self::tag(&self.finalized),
            BlockNumberOrTag::Latest | BlockNumberOrTag::Pending => Some(self.head()),
        })
    }

    fn persisted(&self) -> Result<Option<u64>, ErrorObjectOwned> {
        Ok(Self::tag(&self.persisted))
    }

    fn acquire(&self) -> BoxFuture<'static, Result<Permit, ErrorObjectOwned>> {
        self.permits.fetch_add(1, Ordering::SeqCst);
        self.held.fetch_add(1, Ordering::SeqCst);
        let permit = FakePermit(self.held.clone());
        Box::pin(async move { Ok(Box::new(permit) as Permit) })
    }

    fn check_available(&self, number: u64) -> Result<(), ErrorObjectOwned> {
        let earliest = self.earliest.load(Ordering::SeqCst);
        if number < earliest {
            return Err(error(4444, format!("pruned history unavailable: {number} < {earliest}")));
        }
        Ok(())
    }

    fn header_not_found(&self, hash: B256) -> ErrorObjectOwned {
        error(-32001, format!("block not found: hash {hash}"))
    }

    fn block_number(&self, hash: B256) -> Result<Option<u64>, ErrorObjectOwned> {
        Ok((0..=self.head()).find(|n| self.hash(*n) == hash))
    }

    fn headers(&self, from: u64, to: u64) -> Result<Vec<HeaderRef>, ErrorObjectOwned> {
        Ok((from..=to.min(self.head()))
            .map(|n| HeaderRef { number: n, hash: self.hash(n), bloom: self.header_bloom(n), header: Arc::new(n) })
            .collect())
    }

    fn block_logs(&self, header: &HeaderRef, filter: &Filter) -> Result<Vec<Value>, ErrorObjectOwned> {
        let n = *header.header.downcast_ref::<u64>().unwrap();
        assert_eq!(header.hash, self.hash(n));
        self.reads.lock().unwrap().push(n);
        Ok(self.rpc_logs(n, filter, false))
    }

    fn logs_at_hash(&self, hash: B256, filter: &Filter) -> Result<Vec<Value>, ErrorObjectOwned> {
        let n = (0..=self.head()).find(|n| self.hash(*n) == hash).ok_or_else(|| self.header_not_found(hash))?;
        self.reads.lock().unwrap().push(n);
        Ok(self.rpc_logs(n, filter, false))
    }

}

/// Blocks 0..=8: one log in block K = 3 with nothing around it (chain
/// 4350's block 787), logs in 5, 6 (two kinds), and in the head block 8.
fn chain_logs() -> Vec<Vec<alloy_primitives::Log>> {
    vec![
        vec![],
        vec![],
        vec![],
        vec![log(A, &[T1])],
        vec![],
        vec![log(B, &[T2])],
        vec![log(A, &[T2]), log(B, &[T1])],
        vec![],
        vec![log(A, &[T1, T2])],
    ]
}

const K: u64 = 3;

/// "reth": what the wrapper forwards (unfiltered queries, its own ids,
/// other subscriptions), each answer marked.
fn reth_module() -> RpcModule<()> {
    let mut module = RpcModule::new(());
    module.register_method("eth_getLogs", |_, _| -> Result<Value, ErrorObjectOwned> { Ok(json!("reth")) }).unwrap();
    module.register_method("eth_newFilter", |_, _| -> Result<Value, ErrorObjectOwned> { Ok(json!("0x1")) }).unwrap();
    module
        .register_method("eth_getFilterChanges", |params, _| -> Result<Value, ErrorObjectOwned> {
            let list: Vec<String> = params.parse()?;
            if list[0] == "0x1" { Ok(json!("reth changes")) } else { Err(filter_not_found()) }
        })
        .unwrap();
    module
        .register_method("eth_getFilterLogs", |_, _| -> Result<Value, ErrorObjectOwned> { Ok(json!("reth logs")) })
        .unwrap();
    module
        .register_method("eth_uninstallFilter", |params, _| -> Result<Value, ErrorObjectOwned> {
            let list: Vec<String> = params.parse()?;
            Ok(json!(list[0] == "0x1"))
        })
        .unwrap();
    module
        .register_subscription("eth_subscribe", "eth_subscription", "eth_unsubscribe", |_, pending, _| async move {
            let sink = pending.accept().await?;
            sink.send(SubscriptionMessage::from(serde_json::value::to_raw_value(&json!("reth head"))?)).await?;
            sink.closed().await;
            Ok(())
        })
        .unwrap();
    module
}

struct Rig {
    chain: Arc<Chain>,
    logs: Arc<DeferredLogs>,
    wrapped: Methods,
}

impl Rig {
    /// The validator's marker for the canonical block `n`.
    fn mark(&self, n: u64) -> bool {
        self.logs.marker().advance(n, self.chain.hash(n))
    }

    /// Block `n` becomes the head and is committed.
    fn commit(&self, n: u64) {
        self.chain.head.store(n, Ordering::SeqCst);
        assert!(self.mark(n));
    }
}

/// The wrapper over `chain`, its committed marker at the head.
fn rig_with(chain: Arc<Chain>, limits: Limits) -> Rig {
    let rig = unmarked_rig(chain, limits);
    rig.mark(rig.chain.head());
    rig
}

/// The wrapper over `chain` before the first marker.
fn unmarked_rig(chain: Arc<Chain>, limits: Limits) -> Rig {
    let reth: Methods = reth_module().into();
    let logs = Arc::new(DeferredLogs::new(chain.clone(), chain.depth, false, limits));
    let wrapped = wrapped_module(logs.clone(), &reth).into();
    Rig { chain, logs, wrapped }
}

fn rig(chain: Arc<Chain>) -> Rig {
    rig_with(chain, Limits { max_blocks_per_filter: Some(100_000), max_logs_per_response: Some(20_000) })
}

async fn get_logs(methods: &Methods, filter: Value) -> Result<Vec<Value>, ErrorObjectOwned> {
    match methods.call::<_, Value>("eth_getLogs", [filter]).await {
        Ok(answer) => Ok(answer.as_array().unwrap().clone()),
        Err(MethodsError::JsonRpc(err)) => Err(err),
        Err(err) => panic!("{err}"),
    }
}

fn numbers(logs: &[Value]) -> Vec<u64> {
    logs.iter().map(|l| serde_json::from_value::<Log>(l.clone()).unwrap().block_number.unwrap()).collect()
}

fn with(mut filter: Value, extra: &Value) -> Value {
    filter.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    filter
}

fn range(from: u64, to: u64, extra: &Value) -> Value {
    with(json!({ "fromBlock": format!("0x{from:x}"), "toBlock": format!("0x{to:x}") }), extra)
}

fn by_hash(n: u64, extra: &Value) -> Value {
    with(json!({ "blockHash": block_hash(n) }), extra)
}

fn by_address() -> Value {
    json!({ "address": A })
}

fn by_topic() -> Value {
    json!({ "topics": [T1] })
}

fn parsed(filter: &Value) -> Filter {
    serde_json::from_value(filter.clone()).unwrap()
}

#[test]
fn the_header_gate_misses_block_k() {
    // The defect: header K's bloom is block K-1's, so reth's gate skips K.
    let chain = Chain::new(chain_logs(), 1);
    assert_eq!(chain.header_bloom(K), Bloom::default());
    assert_eq!(chain.header_bloom(K + 1), chain.own_bloom(K));
    for extra in [by_address(), by_topic()] {
        let filter = parsed(&extra);
        assert!(chain.reth_gated(K, K, &filter).is_empty());
        assert!(chain.reth_gated(K - 1, K + 1, &filter).is_empty());
        assert_eq!(numbers(&chain.scan(K, K, &filter)), vec![K]);
    }
}

#[tokio::test]
async fn get_logs_finds_block_k() {
    let rig = rig(Chain::new(chain_logs(), 1));
    for extra in [by_address(), by_topic()] {
        assert_eq!(numbers(&get_logs(&rig.wrapped, range(K, K, &extra)).await.unwrap()), vec![K]);
        assert_eq!(numbers(&get_logs(&rig.wrapped, range(K, K + 1, &extra)).await.unwrap()), vec![K]);
        assert_eq!(numbers(&get_logs(&rig.wrapped, range(K - 1, K + 1, &extra)).await.unwrap()), vec![K]);
        // Negative: header K+1 carries K's bloom, block K+1 has no log; a
        // log in K is not reported for K-1 either.
        assert!(get_logs(&rig.wrapped, range(K + 1, K + 1, &extra)).await.unwrap().is_empty());
        assert!(get_logs(&rig.wrapped, range(K - 1, K - 1, &extra)).await.unwrap().is_empty());
        assert_eq!(numbers(&get_logs(&rig.wrapped, by_hash(K, &extra)).await.unwrap()), vec![K]);
        assert!(get_logs(&rig.wrapped, by_hash(K + 1, &extra)).await.unwrap().is_empty());
    }
    // A filter without address or topic matches every bloom: reth's.
    assert_eq!(rig.wrapped.call::<_, Value>("eth_getLogs", [range(K, K, &json!({}))]).await.unwrap(), json!("reth"));
}

#[tokio::test]
async fn head_block_without_its_carrier_is_read() {
    // Block 8 is the head: header 9, which would carry its bloom, is absent.
    let rig = rig(Chain::new(chain_logs(), 1));
    let head = rig.chain.head();
    assert_eq!(numbers(&get_logs(&rig.wrapped, range(head, head, &by_address())).await.unwrap()), vec![head]);
    assert_eq!(numbers(&get_logs(&rig.wrapped, by_address()).await.unwrap()), vec![head]);
    assert_eq!(numbers(&get_logs(&rig.wrapped, by_hash(head, &by_address())).await.unwrap()), vec![head]);
    let all = get_logs(&rig.wrapped, with(json!({ "fromBlock": "earliest" }), &by_address())).await.unwrap();
    assert_eq!(numbers(&all), vec![K, 6, head]);
}

#[tokio::test]
async fn reads_only_the_blocks_the_carrier_names() {
    let rig = rig(Chain::new(chain_logs(), 1));
    let head = rig.chain.head();
    rig.chain.take_reads();
    get_logs(&rig.wrapped, range(0, head, &by_address())).await.unwrap();
    // A's logs are in 3, 6 and the head 8 (no carrier): nothing else read.
    assert_eq!(rig.chain.take_reads(), vec![K, 6, head]);
    get_logs(&rig.wrapped, range(0, head - 1, &json!({ "address": Address::repeat_byte(0xcc) }))).await.unwrap();
    assert!(rig.chain.take_reads().is_empty());
}

fn filters() -> Vec<Value> {
    vec![
        json!({ "address": A }),
        json!({ "address": B }),
        json!({ "address": [A, B] }),
        json!({ "topics": [T1] }),
        json!({ "topics": [T2] }),
        json!({ "topics": [null, T2] }),
        json!({ "topics": [[T1, T2]] }),
        json!({ "address": A, "topics": [T2] }),
        json!({ "address": B, "topics": [T1] }),
        json!({ "address": Address::repeat_byte(0xcc) }),
    ]
}

async fn agrees_with_the_scan(depth: u64) {
    let rig = rig(Chain::new(chain_logs(), depth));
    let head = rig.chain.head();
    let mut gate_missed = 0;
    for extra in filters() {
        let filter = parsed(&extra);
        for from in 0..=head {
            for to in from..=head {
                let expected = rig.chain.scan(from, to, &filter);
                let got = get_logs(&rig.wrapped, range(from, to, &extra)).await.unwrap();
                assert_eq!(got, expected, "depth {depth}, filter {extra} over [{from}, {to}]");
                if rig.chain.reth_gated(from, to, &filter) != expected {
                    gate_missed += 1;
                }
            }
            let got = get_logs(&rig.wrapped, by_hash(from, &extra)).await.unwrap();
            assert_eq!(got, rig.chain.scan(from, from, &filter), "depth {depth}, filter {extra} at {from}");
        }
    }
    assert!(gate_missed > 0, "the header gate must disagree with the scan");
}

#[tokio::test]
async fn matches_an_ungated_scan_everywhere() {
    agrees_with_the_scan(1).await;
}

#[tokio::test]
async fn depth_two_gates_on_header_n_plus_two() {
    agrees_with_the_scan(2).await;
}

/// Blocks 0..=4 with 25,000 transfer logs (EIP-7708) in block 2, one A
/// log in 2 and one in 3.
fn busy_chain() -> Arc<Chain> {
    let mut busy: Vec<_> = (0..25_000).map(|_| log(F, &[TRANSFER])).collect();
    busy.push(log(A, &[T1]));
    Chain::new(vec![vec![], vec![], busy, vec![log(A, &[T2])], vec![]], 1)
}

#[tokio::test]
async fn a_busy_block_does_not_trip_the_log_limit() {
    let rig = rig(busy_chain());
    // More non-matching logs in block 2 than max_logs_per_response.
    for extra in [by_address(), json!({ "topics": [T1] })] {
        let filter = parsed(&extra);
        let got = get_logs(&rig.wrapped, range(0, 4, &extra)).await.unwrap();
        assert_eq!(got, rig.chain.scan(0, 4, &filter), "{extra}");
        assert!(!got.is_empty());
        assert_eq!(get_logs(&rig.wrapped, by_hash(2, &extra)).await.unwrap(), rig.chain.scan(2, 2, &filter));
    }
    // The matches themselves are limited as reth limits them.
    let err = get_logs(&rig.wrapped, range(0, 4, &json!({ "address": F }))).await.unwrap_err();
    assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE);
    assert_eq!(err.message(), "query exceeds max results 20000, retry with the range 0-1");
    // A single block is never limited.
    assert_eq!(get_logs(&rig.wrapped, range(2, 2, &json!({ "address": F }))).await.unwrap().len(), 25_000);
}

#[test]
fn a_busy_block_is_not_read_when_its_carrier_says_no() {
    let chain = busy_chain();
    let logs = DeferredLogs::new(chain.clone(), 1, false, Limits::default());
    assert!(logs.range_logs(&parsed(&json!({ "address": B })), 0, 3, &AtomicBool::new(false)).unwrap().is_empty());
    assert!(chain.take_reads().is_empty());
}

#[tokio::test]
async fn range_errors_are_reths() {
    let rig = rig_with(
        Chain::new(chain_logs(), 1),
        Limits { max_blocks_per_filter: Some(3), max_logs_per_response: Some(20_000) },
    );
    let err = get_logs(&rig.wrapped, range(0, 4, &by_address())).await.unwrap_err();
    assert_eq!((err.code(), err.message()), (-32602, "query exceeds max block range 3"));
    let err = get_logs(&rig.wrapped, range(5, 4, &by_address())).await.unwrap_err();
    assert_eq!((err.code(), err.message()), (-32602, "invalid block range params"));
    let err = get_logs(&rig.wrapped, range(5, 9, &by_address())).await.unwrap_err();
    assert_eq!(
        (err.code(), err.message()),
        (-32602, "block range extends beyond current head block: requested 9, head 8")
    );
}

#[tokio::test]
async fn polled_filters_see_block_k() {
    let chain = Chain::new(chain_logs(), 1);
    // Install with K-1 at the head; reth's first poll reads from that block.
    chain.head.store(K - 1, Ordering::SeqCst);
    let rig = rig(chain);
    let address: Value = rig.wrapped.call("eth_newFilter", [by_address()]).await.unwrap();
    let topic: Value = rig.wrapped.call("eth_newFilter", [by_topic()]).await.unwrap();
    assert!(address.as_str().unwrap().starts_with("0x"));
    let empty: Value = rig.wrapped.call("eth_getFilterChanges", [&address]).await.unwrap();
    assert_eq!(empty, json!([]), "K-1 has no log");
    let none_new: Value = rig.wrapped.call("eth_getFilterChanges", [&address]).await.unwrap();
    assert_eq!(none_new, json!([]));
    rig.commit(K + 1);
    rig.chain.take_reads();
    for id in [&address, &topic] {
        let changes: Value = rig.wrapped.call("eth_getFilterChanges", [id]).await.unwrap();
        assert_eq!(numbers(changes.as_array().unwrap()), vec![K]);
        let again: Value = rig.wrapped.call("eth_getFilterChanges", [id]).await.unwrap();
        assert_eq!(again, json!([]));
    }
    // Each poll read K (its carrier K+1 matches) and the head K+1, whose
    // carrier is not canonical yet; nothing else.
    assert_eq!(rig.chain.take_reads(), vec![K, K + 1, K, K + 1]);
    rig.commit(6);
    let changes: Value = rig.wrapped.call("eth_getFilterChanges", [&address]).await.unwrap();
    assert_eq!(numbers(changes.as_array().unwrap()), vec![6]);
    let latest: Value = rig.wrapped.call("eth_getFilterLogs", [&address]).await.unwrap();
    assert_eq!(numbers(latest.as_array().unwrap()), vec![6], "latest..latest; head 6 without its carrier");
    let ranged: Value = rig.wrapped.call("eth_newFilter", [range(0, 6, &by_address())]).await.unwrap();
    let all: Value = rig.wrapped.call("eth_getFilterLogs", [&ranged]).await.unwrap();
    assert_eq!(numbers(all.as_array().unwrap()), vec![K, 6]);
    let removed: Value = rig.wrapped.call("eth_uninstallFilter", [&ranged]).await.unwrap();
    assert_eq!(removed, json!(true));
    let Err(MethodsError::JsonRpc(err)) = rig.wrapped.call::<_, Value>("eth_getFilterChanges", [&ranged]).await else {
        panic!("an uninstalled filter must be gone")
    };
    assert_eq!((err.code(), err.message()), (-32000, "filter not found"));
    // Filters without address or topic, and their ids, are reth's.
    let reth_id: Value = rig.wrapped.call("eth_newFilter", [json!({})]).await.unwrap();
    assert_eq!(reth_id, json!("0x1"));
    let reth_changes: Value = rig.wrapped.call("eth_getFilterChanges", [&reth_id]).await.unwrap();
    assert_eq!(reth_changes, json!("reth changes"));
    let reth_removed: Value = rig.wrapped.call("eth_uninstallFilter", [&reth_id]).await.unwrap();
    assert_eq!(reth_removed, json!(true));
}

#[tokio::test]
async fn polled_filters_expire() {
    let rig = rig(Chain::new(chain_logs(), 1));
    let id: Value = rig.wrapped.call("eth_newFilter", [by_address()]).await.unwrap();
    rig.logs.filters.lock().unwrap().values_mut().for_each(|kept| kept.polled -= FILTER_TTL);
    assert!(rig.wrapped.call::<_, Value>("eth_getFilterChanges", [&id]).await.is_err());
    assert!(rig.logs.filters.lock().unwrap().is_empty());
}

async fn next_logs(sub: &mut crate::inner_rpc::Subscription) -> Vec<(u64, bool)> {
    next_hashed(sub).await.into_iter().map(|(n, _, removed)| (n, removed)).collect()
}

/// The logs a subscription delivers until it is quiet: block number, block
/// hash, `removed`.
async fn next_hashed(sub: &mut crate::inner_rpc::Subscription) -> Vec<(u64, B256, bool)> {
    let mut seen = Vec::new();
    while let Ok(Some(Ok(log))) = tokio::time::timeout(Duration::from_millis(100), sub.next::<Log>()).await {
        seen.push((log.block_number.unwrap(), log.block_hash.unwrap(), log.removed));
    }
    seen
}

async fn subscribe_logs(rig: &Rig, extra: &Value) -> crate::inner_rpc::Subscription {
    let sub = rig.wrapped.subscribe("eth_subscribe", Forwarded(Some(json!(["logs", extra]))), 1024).await.unwrap();
    // The subscription reads its start (the committed head) first.
    tokio::time::sleep(Duration::from_millis(30)).await;
    sub
}

#[tokio::test]
async fn subscriptions_see_block_k_once_committed() {
    let chain = Chain::new(chain_logs(), 1);
    chain.head.store(K - 2, Ordering::SeqCst);
    let rig = rig(chain);
    for extra in [by_address(), by_topic()] {
        let mut sub = subscribe_logs(&rig, &extra).await;
        assert!(next_logs(&mut sub).await.is_empty(), "nothing at or below the start");
        drop(sub);
    }
    let mut subs = Vec::new();
    for extra in [by_address(), by_topic()] {
        subs.push(subscribe_logs(&rig, &extra).await);
    }
    rig.commit(K - 1);
    rig.commit(K);
    // Block 5's only log is (B, T2): neither filter's.
    rig.commit(5);
    for sub in &mut subs {
        assert_eq!(next_logs(sub).await, vec![(K, false)]);
    }
    // Other subscriptions are reth's.
    let mut heads =
        rig.wrapped.subscribe("eth_subscribe", Forwarded(Some(json!(["newHeads"]))), 1024).await.unwrap();
    let head = tokio::time::timeout(Duration::from_secs(1), heads.next::<Value>()).await.unwrap().unwrap().unwrap();
    assert_eq!(head, json!("reth head"));
}

#[tokio::test]
async fn own_bloom_counts_before_a_deferred_execution_gate() {
    // Deferred execution from block 5: headers 0..=4 carry their own bloom,
    // header 5 carries block 4's. Block 3's log is in header 3 only.
    let chain = Chain::gated(chain_logs(), 1, 5);
    assert!(parsed(&by_address()).matches_bloom(chain.header_bloom(K)));
    assert!(!parsed(&by_address()).matches_bloom(chain.header_bloom(K + 1)));
    let logs = DeferredLogs::new(chain.clone(), 1, true, Limits::default());
    let head = chain.head();
    let never = AtomicBool::new(false);
    for extra in filters() {
        let filter = parsed(&extra);
        for from in 0..=head {
            for to in from..=head {
                assert_eq!(logs.range_logs(&filter, from, to, &never).unwrap(), chain.scan(from, to, &filter), "{extra}");
            }
        }
    }
    // Without the own bloom the carrier alone misses block 3.
    let carrier_only = DeferredLogs::new(chain, 1, false, Limits::default());
    assert!(carrier_only.range_logs(&parsed(&by_address()), K, K, &never).unwrap().is_empty());
}

#[test]
fn a_cancelled_scan_stops() {
    let chain = Chain::new(chain_logs(), 1);
    let logs = DeferredLogs::new(chain.clone(), 1, false, Limits::default());
    let err = logs.range_logs(&parsed(&by_address()), 0, chain.head(), &AtomicBool::new(true)).unwrap_err();
    assert_eq!(err.message(), "internal filter error");
    assert!(chain.take_reads().is_empty());
}

#[tokio::test]
async fn scans_hold_a_blocking_permit() {
    let rig = rig(Chain::new(chain_logs(), 1));
    get_logs(&rig.wrapped, range(0, 8, &by_address())).await.unwrap();
    let id: Value = rig.wrapped.call("eth_newFilter", [by_address()]).await.unwrap();
    let _: Value = rig.wrapped.call("eth_getFilterChanges", [&id]).await.unwrap();
    let _: Value = rig.wrapped.call("eth_getFilterLogs", [&id]).await.unwrap();
    assert_eq!(rig.chain.permits.load(Ordering::SeqCst), 3);
    assert_eq!(rig.chain.held.load(Ordering::SeqCst), 0, "every permit is released");
    // Unfiltered queries are reth's, which takes its own.
    let _: Value = rig.wrapped.call("eth_getLogs", [json!({})]).await.unwrap();
    assert_eq!(rig.chain.permits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn pending_from_is_empty_unless_to_is_pending_or_a_number() {
    let rig = rig(Chain::new(chain_logs(), 1));
    for to in ["latest", "earliest", "safe", "finalized"] {
        let filter = with(json!({ "fromBlock": "pending", "toBlock": to }), &by_address());
        assert!(get_logs(&rig.wrapped, filter).await.unwrap().is_empty(), "{to}");
    }
    // Without a pending block, `pending` is the head on both ends.
    let filter = with(json!({ "fromBlock": "pending", "toBlock": "pending" }), &by_address());
    assert_eq!(numbers(&get_logs(&rig.wrapped, filter).await.unwrap()), vec![8]);
    let filter = with(json!({ "fromBlock": "pending" }), &by_address());
    assert_eq!(numbers(&get_logs(&rig.wrapped, filter).await.unwrap()), vec![8]);
}

#[tokio::test]
async fn a_pruned_block_by_hash_is_refused_even_when_the_gate_says_no() {
    let rig = rig(Chain::new(chain_logs(), 1));
    rig.chain.earliest.store(3, Ordering::SeqCst);
    // Block 1 has no log and its carrier does not match: still refused.
    let err = get_logs(&rig.wrapped, by_hash(1, &by_address())).await.unwrap_err();
    assert_eq!(err.code(), 4444);
    let err = get_logs(&rig.wrapped, range(1, 4, &by_address())).await.unwrap_err();
    assert_eq!(err.code(), 4444);
    assert_eq!(numbers(&get_logs(&rig.wrapped, by_hash(K, &by_address())).await.unwrap()), vec![K]);
}

#[tokio::test]
async fn errors_map_as_reths() {
    let rig = rig(Chain::new(chain_logs(), 1));
    // A polled filter on an unknown block hash: reth's header-not-found.
    let unknown = B256::repeat_byte(0x99);
    let id: Value = rig.wrapped.call("eth_newFilter", [with(json!({ "blockHash": unknown }), &by_address())]).await.unwrap();
    let Err(MethodsError::JsonRpc(err)) = rig.wrapped.call::<_, Value>("eth_getFilterChanges", [&id]).await else {
        panic!("an unknown block must fail")
    };
    assert_eq!(err.code(), -32001);
    // Named parameters are reth's to refuse or serve.
    let named = json!({ "filter": by_address() });
    let answer: Value = rig.wrapped.call("eth_getLogs", Forwarded(Some(named))).await.unwrap();
    assert_eq!(answer, json!("reth"));
    // A poisoned filter store answers an error, never reth's.
    let logs = rig.logs.clone();
    let _ = std::thread::spawn(move || {
        let _guard = logs.filters.lock().unwrap();
        panic!("poison the store");
    })
    .join();
    for method in ["eth_getFilterChanges", "eth_getFilterLogs", "eth_uninstallFilter"] {
        let Err(MethodsError::JsonRpc(err)) = rig.wrapped.call::<_, Value>(method, [json!("0x1")]).await else {
            panic!("{method} must fail on a poisoned store")
        };
        assert_eq!(err.message(), "filter store poisoned", "{method}");
    }
}

/// The node's transports: http and ws serve reth's handlers, the wrapper is
/// installed over them, and a ws client subscribes and unsubscribes by id.
#[tokio::test(flavor = "multi_thread")]
async fn install_replaces_subscribe_and_unsubscribe_together() {
    use jsonrpsee_client_core::client::{SubscriptionClientT, SubscriptionKind};
    let chain = Chain::new(chain_logs(), 1);
    let mut modules = reth_rpc_builder::TransportRpcModules::default()
        .with_http(reth_module())
        .with_ws(reth_module());
    let logs = Arc::new(DeferredLogs::new(chain.clone(), 1, false, Limits::default()));
    logs.marker().advance(K - 1, block_hash(K - 1));
    install(&mut modules, logs.clone()).unwrap();
    let ws = modules.ws_methods(|_| true).unwrap();
    assert!(ws.method("eth_subscribe").is_some() && ws.method("eth_unsubscribe").is_some());
    let server = jsonrpsee::server::Server::builder().build("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let handle = server.start(ws);
    let client = jsonrpsee_ws_client::WsClientBuilder::default().build(format!("ws://{addr}")).await.unwrap();
    let mut sub: jsonrpsee_client_core::client::Subscription<Log> = client
        .subscribe("eth_subscribe", jsonrpsee_client_core::rpc_params!["logs", by_address()], "eth_unsubscribe")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    logs.marker().advance(K, block_hash(K));
    let log = tokio::time::timeout(Duration::from_secs(2), sub.next()).await.unwrap().unwrap().unwrap();
    assert_eq!(log.block_number, Some(K));
    let SubscriptionKind::Subscription(id) = sub.kind().clone() else { panic!("a subscription id") };
    let removed: bool = jsonrpsee_client_core::client::ClientT::request(
        &client,
        "eth_unsubscribe",
        jsonrpsee_client_core::rpc_params![id.clone()],
    )
    .await
    .unwrap();
    assert!(removed, "the wrapper's unsubscribe knows the wrapper's ids");
    let again: bool =
        jsonrpsee_client_core::client::ClientT::request(&client, "eth_unsubscribe", jsonrpsee_client_core::rpc_params![id]).await.unwrap();
    assert!(!again);
    // A relayed subscription's id round-trips too.
    let heads: jsonrpsee_client_core::client::Subscription<Value> =
        client.subscribe("eth_subscribe", jsonrpsee_client_core::rpc_params!["newHeads"], "eth_unsubscribe").await.unwrap();
    let SubscriptionKind::Subscription(id) = heads.kind().clone() else { panic!("a subscription id") };
    let removed: bool =
        jsonrpsee_client_core::client::ClientT::request(&client, "eth_unsubscribe", jsonrpsee_client_core::rpc_params![id]).await.unwrap();
    assert!(removed);
    handle.stop().unwrap();
}

// Committed-only delivery (ruling B2).

async fn filter_changes(rig: &Rig, id: &Value) -> Vec<Value> {
    let changes: Value = rig.wrapped.call("eth_getFilterChanges", [id]).await.unwrap();
    changes.as_array().unwrap().clone()
}

fn hashes(logs: &[Value]) -> Vec<(u64, B256)> {
    logs.iter()
        .map(|l| {
            let log = serde_json::from_value::<Log>(l.clone()).unwrap();
            assert!(!log.removed, "never removed: true");
            (log.block_number.unwrap(), log.block_hash.unwrap())
        })
        .collect()
}

/// Blocks 0..=8 with an A log in every block from 4 on.
fn every_block_logs() -> Vec<Vec<alloy_primitives::Log>> {
    (0..=8u64).map(|n| if n >= 4 { vec![log(A, &[T1])] } else { vec![] }).collect()
}

#[tokio::test]
async fn an_abandoned_head_is_never_delivered_and_its_committed_sibling_once() {
    // loop147-152: block N = 6 becomes the head and canonical without a
    // marker (built on a certified, uncommitted justify); the view times
    // out, a TC carries highQC N-1, and a sibling N' is committed.
    const N: u64 = 6;
    let chain = Chain::new(every_block_logs(), 1);
    chain.head.store(N - 1, Ordering::SeqCst);
    let rig = rig(chain);
    let mut sub = subscribe_logs(&rig, &by_address()).await;
    let poll: Value = rig.wrapped.call("eth_newFilter", [by_address()]).await.unwrap();
    assert_eq!(hashes(&filter_changes(&rig, &poll).await), vec![(N - 1, block_hash(N - 1))], "reth's install block");
    rig.chain.head.store(N, Ordering::SeqCst);
    // A canonical-state notification for N arrives; the marker does not.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(next_hashed(&mut sub).await.is_empty(), "N is not committed");
    assert!(filter_changes(&rig, &poll).await.is_empty());
    let latest = get_logs(&rig.wrapped, by_address()).await.unwrap();
    assert_eq!(hashes(&latest), vec![(N - 1, block_hash(N - 1))], "latest is the committed N-1");
    // reth reorgs to the sibling N', which is then committed.
    rig.chain.reorg(N, vec![log(A, &[T2])]);
    assert!(next_hashed(&mut sub).await.is_empty());
    assert!(filter_changes(&rig, &poll).await.is_empty());
    assert!(rig.mark(N));
    let delivered = next_hashed(&mut sub).await;
    assert_eq!(delivered, vec![(N, sibling_hash(N), false)], "N' once, N never");
    assert_eq!(hashes(&filter_changes(&rig, &poll).await), vec![(N, sibling_hash(N))]);
    assert!(filter_changes(&rig, &poll).await.is_empty(), "once");
    assert_eq!(hashes(&get_logs(&rig.wrapped, by_address()).await.unwrap()), vec![(N, sibling_hash(N))]);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(next_hashed(&mut sub).await.is_empty(), "once");
    assert_eq!(rig.logs.reorg_faults(), 0, "a reorg above the committed head is no fault");
}

#[tokio::test]
async fn a_head_built_on_a_certified_block_waits_for_its_marker() {
    // The leader builds N+1 on the certified, uncommitted N... and the
    // execution layer's head is N+1 while the marker is at N.
    const N: u64 = 6;
    let chain = Chain::new(every_block_logs(), 1);
    chain.head.store(N, Ordering::SeqCst);
    let rig = rig(chain);
    let mut sub = subscribe_logs(&rig, &by_address()).await;
    let poll: Value = rig.wrapped.call("eth_newFilter", [by_address()]).await.unwrap();
    filter_changes(&rig, &poll).await;
    rig.chain.head.store(N + 1, Ordering::SeqCst);
    assert_eq!(numbers(&get_logs(&rig.wrapped, by_address()).await.unwrap()), vec![N], "latest = N");
    let to_latest = with(json!({ "fromBlock": "0x4", "toBlock": "latest" }), &by_address());
    assert_eq!(numbers(&get_logs(&rig.wrapped, to_latest).await.unwrap()), vec![4, 5, N]);
    let pending = with(json!({ "fromBlock": "pending", "toBlock": "pending" }), &by_address());
    assert_eq!(numbers(&get_logs(&rig.wrapped, pending).await.unwrap()), vec![N], "pending = N");
    let filter_logs: Value = rig.wrapped.call("eth_getFilterLogs", [&poll]).await.unwrap();
    assert_eq!(numbers(filter_logs.as_array().unwrap()), vec![N]);
    assert!(next_logs(&mut sub).await.is_empty());
    assert!(filter_changes(&rig, &poll).await.is_empty(), "nothing from N+1");
    // An explicit range is capped at the committed head.
    assert!(get_logs(&rig.wrapped, range(N + 1, N + 1, &by_address())).await.unwrap().is_empty());
    assert!(rig.mark(N + 1));
    assert_eq!(next_logs(&mut sub).await, vec![(N + 1, false)]);
    assert_eq!(numbers(&filter_changes(&rig, &poll).await), vec![N + 1]);
    assert_eq!(numbers(&get_logs(&rig.wrapped, by_address()).await.unwrap()), vec![N + 1]);
}

#[tokio::test]
async fn a_pulled_range_is_delivered_as_the_marker_follows_ascending_and_once() {
    let chain = Chain::new(every_block_logs(), 1);
    chain.head.store(2, Ordering::SeqCst);
    let rig = rig(chain);
    let mut sub = subscribe_logs(&rig, &by_address()).await;
    let poll: Value = rig.wrapped.call("eth_newFilter", [by_address()]).await.unwrap();
    filter_changes(&rig, &poll).await;
    // Range sync: the head jumps to 8 while the marker is at 2.
    rig.chain.head.store(8, Ordering::SeqCst);
    assert!(get_logs(&rig.wrapped, by_address()).await.unwrap().is_empty(), "latest = 2");
    assert!(next_logs(&mut sub).await.is_empty());
    assert!(filter_changes(&rig, &poll).await.is_empty());
    rig.mark(5);
    assert_eq!(next_logs(&mut sub).await, vec![(4, false), (5, false)]);
    assert_eq!(numbers(&filter_changes(&rig, &poll).await), vec![4, 5]);
    rig.mark(6);
    rig.mark(8);
    let rest = next_logs(&mut sub).await;
    assert_eq!(rest, vec![(6, false), (7, false), (8, false)], "ascending, each once");
    assert_eq!(numbers(&filter_changes(&rig, &poll).await), vec![6, 7, 8]);
    assert!(filter_changes(&rig, &poll).await.is_empty());
}

#[tokio::test]
async fn a_marker_past_reths_head_waits() {
    let chain = Chain::new(every_block_logs(), 1);
    chain.head.store(4, Ordering::SeqCst);
    let rig = rig(chain);
    let mut sub = subscribe_logs(&rig, &by_address()).await;
    // The marker names a block reth does not have yet: nothing unknown is
    // sent, and `latest` stays at reth's head.
    assert!(rig.logs.marker().advance(6, block_hash(6)));
    assert!(next_logs(&mut sub).await.is_empty());
    assert_eq!(numbers(&get_logs(&rig.wrapped, by_address()).await.unwrap()), vec![4]);
    rig.chain.head.store(6, Ordering::SeqCst);
    rig.mark(7);
    // The wake on 7 finds reth at 6: it waits.
    tokio::time::sleep(Duration::from_millis(50)).await;
    rig.chain.head.store(7, Ordering::SeqCst);
    rig.mark(7);
    assert!(next_logs(&mut sub).await.is_empty(), "waits for the next update");
    rig.chain.head.store(8, Ordering::SeqCst);
    rig.mark(8);
    assert_eq!(next_logs(&mut sub).await, vec![(5, false), (6, false), (7, false), (8, false)]);
}

#[tokio::test]
async fn after_a_restart_latest_is_safe_then_persisted_then_finalized_never_the_head() {
    let rig = unmarked_rig(Chain::new(every_block_logs(), 1), Limits::default());
    assert_eq!(rig.chain.head(), 8);
    let latest = async |rig: &Rig| numbers(&get_logs(&rig.wrapped, by_address()).await.unwrap());
    assert_eq!(rig.logs.committed().unwrap(), (0, None), "nothing known: genesis, never the head");
    assert!(latest(&rig).await.is_empty());
    rig.chain.finalized.store(4, Ordering::SeqCst);
    assert_eq!(latest(&rig).await, vec![4], "finalized");
    rig.chain.persisted.store(5, Ordering::SeqCst);
    assert_eq!(latest(&rig).await, vec![5], "persisted before finalized");
    rig.chain.safe.store(6, Ordering::SeqCst);
    assert_eq!(latest(&rig).await, vec![6], "safe first");
    // A subscription follows safe until the first marker.
    let mut sub = subscribe_logs(&rig, &by_address()).await;
    rig.chain.safe.store(7, Ordering::SeqCst);
    tokio::time::sleep(SUBSCRIPTION_TICK).await;
    assert_eq!(next_logs(&mut sub).await, vec![(7, false)]);
    // The first marker takes over, whatever safe says.
    assert!(rig.mark(8));
    assert_eq!(next_logs(&mut sub).await, vec![(8, false)]);
    rig.chain.safe.store(3, Ordering::SeqCst);
    assert_eq!(latest(&rig).await, vec![8]);
}

#[tokio::test]
async fn the_marker_never_moves_back() {
    let rig = rig(Chain::new(every_block_logs(), 1));
    let mut sub = subscribe_logs(&rig, &by_address()).await;
    assert!(!rig.mark(5), "below the head's marker");
    assert!(!rig.mark(8), "equal");
    assert_eq!(rig.logs.marker().get(), Some((8, block_hash(8))));
    assert_eq!(rig.logs.marker().ignored(), 2);
    assert_eq!(numbers(&get_logs(&rig.wrapped, by_address()).await.unwrap()), vec![8]);
    assert!(next_logs(&mut sub).await.is_empty(), "nothing re-sent");
}

#[tokio::test]
async fn a_reorg_below_what_was_emitted_is_a_counted_fault_and_never_removed() {
    let chain = Chain::new(every_block_logs(), 1);
    chain.head.store(5, Ordering::SeqCst);
    let rig = rig(chain);
    let mut sub = subscribe_logs(&rig, &by_address()).await;
    let poll: Value = rig.wrapped.call("eth_newFilter", [by_address()]).await.unwrap();
    filter_changes(&rig, &poll).await;
    rig.commit(6);
    assert_eq!(next_logs(&mut sub).await, vec![(6, false)]);
    assert_eq!(numbers(&filter_changes(&rig, &poll).await), vec![6]);
    // The committed 6 is reorged out (it must never happen).
    rig.chain.reorg(6, vec![log(A, &[T2])]);
    rig.commit(7);
    let after = next_hashed(&mut sub).await;
    assert_eq!(after, vec![(7, block_hash(7), false)], "no removed logs, and on");
    assert_eq!(numbers(&filter_changes(&rig, &poll).await), vec![7]);
    assert_eq!(rig.logs.reorg_faults(), 1, "once for the pair, however many clients saw it");
}

#[tokio::test]
async fn a_marked_block_that_is_no_longer_canonical_is_not_emitted() {
    let chain = Chain::new(every_block_logs(), 1);
    chain.head.store(5, Ordering::SeqCst);
    let rig = rig(chain);
    let poll: Value = rig.wrapped.call("eth_newFilter", [by_address()]).await.unwrap();
    filter_changes(&rig, &poll).await;
    rig.commit(6);
    // reth replaces the marked block 6 before the poll reads it.
    rig.chain.reorg(6, vec![log(A, &[T2])]);
    assert!(filter_changes(&rig, &poll).await.is_empty(), "the top is confirmed by the marker's hash");
    assert_eq!(rig.logs.reorg_faults(), 1);
    // Polled again, the same pair is not counted again.
    for _ in 0..3 {
        assert!(filter_changes(&rig, &poll).await.is_empty());
        get_logs(&rig.wrapped, by_address()).await.unwrap();
    }
    assert_eq!(rig.logs.reorg_faults(), 1, "once per (marker, observed) pair");
}

#[tokio::test]
async fn an_explicit_range_past_the_committed_head_ends_there() {
    // The head is at N+1, the marker at N.
    const N: u64 = 6;
    let chain = Chain::new(every_block_logs(), 1);
    chain.head.store(N, Ordering::SeqCst);
    let rig = rig(chain);
    rig.chain.head.store(N + 1, Ordering::SeqCst);
    assert_eq!(numbers(&get_logs(&rig.wrapped, range(4, N + 1, &by_address())).await.unwrap()), vec![4, 5, N]);
    assert!(get_logs(&rig.wrapped, range(N + 1, N + 1, &by_address())).await.unwrap().is_empty(), "no error");
    let from_head = with(json!({ "fromBlock": format!("0x{:x}", N + 1) }), &by_address());
    assert!(get_logs(&rig.wrapped, from_head).await.unwrap().is_empty(), "from past committed: [] with no error");
    let filter: Value = rig.wrapped.call("eth_newFilter", [range(4, N + 1, &by_address())]).await.unwrap();
    let logs: Value = rig.wrapped.call("eth_getFilterLogs", [&filter]).await.unwrap();
    assert_eq!(numbers(logs.as_array().unwrap()), vec![4, 5, N]);
    // Past the canonical head is still reth's error.
    let err = get_logs(&rig.wrapped, range(4, N + 2, &by_address())).await.unwrap_err();
    assert_eq!(err.message(), format!("block range extends beyond current head block: requested {}, head {}", N + 2, N + 1));
    // blockHash is unchanged.
    assert_eq!(numbers(&get_logs(&rig.wrapped, by_hash(N + 1, &by_address())).await.unwrap()), vec![N + 1]);
}
