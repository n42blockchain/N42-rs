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

type UpdateSender = futures::channel::mpsc::UnboundedSender<Arc<dyn CanonUpdate>>;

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
    updates: Mutex<Option<UpdateSender>>,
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
            updates: Mutex::default(),
            permits: AtomicUsize::new(0),
            held: Arc::default(),
        })
    }

    fn head(&self) -> u64 {
        self.head.load(Ordering::SeqCst)
    }

    fn own_bloom(&self, n: u64) -> Bloom {
        let mut bloom = Bloom::default();
        for log in &self.logs[n as usize] {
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
        self.logs[n as usize]
            .iter()
            .enumerate()
            .filter(|(_, log)| filter.matches(log))
            .map(|(i, log)| {
                serde_json::to_value(Log {
                    inner: log.clone(),
                    block_hash: Some(block_hash(n)),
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

    fn send(self: &Arc<Self>, reverted: Vec<u64>, committed: Vec<u64>) {
        let tx = self.updates.lock().unwrap().clone().unwrap();
        tx.unbounded_send(Arc::new(Update { chain: self.clone(), reverted, committed }) as Arc<dyn CanonUpdate>)
            .unwrap();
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
            _ => Some(self.head()),
        })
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
        Ok((0..=self.head()).find(|n| block_hash(*n) == hash))
    }

    fn headers(&self, from: u64, to: u64) -> Result<Vec<HeaderRef>, ErrorObjectOwned> {
        Ok((from..=to.min(self.head()))
            .map(|n| HeaderRef { number: n, hash: block_hash(n), bloom: self.header_bloom(n), header: Arc::new(n) })
            .collect())
    }

    fn block_logs(&self, header: &HeaderRef, filter: &Filter) -> Result<Vec<Value>, ErrorObjectOwned> {
        let n = *header.header.downcast_ref::<u64>().unwrap();
        assert_eq!(header.hash, block_hash(n));
        self.reads.lock().unwrap().push(n);
        Ok(self.rpc_logs(n, filter, false))
    }

    fn logs_at_hash(&self, hash: B256, filter: &Filter) -> Result<Vec<Value>, ErrorObjectOwned> {
        let n = (0..=self.head()).find(|n| block_hash(*n) == hash).ok_or_else(|| self.header_not_found(hash))?;
        self.reads.lock().unwrap().push(n);
        Ok(self.rpc_logs(n, filter, false))
    }

    fn canon_updates(&self) -> BoxStream<'static, Arc<dyn CanonUpdate>> {
        let (tx, rx) = futures::channel::mpsc::unbounded();
        *self.updates.lock().unwrap() = Some(tx);
        futures::StreamExt::boxed(rx)
    }
}

/// A notification: reverted blocks, then committed ones.
struct Update {
    chain: Arc<Chain>,
    reverted: Vec<u64>,
    committed: Vec<u64>,
}

impl CanonUpdate for Update {
    fn matching_logs(&self, filter: &Filter) -> Vec<Value> {
        let reverted = self.reverted.iter().map(|n| (*n, true));
        let committed = self.committed.iter().map(|n| (*n, false));
        reverted.chain(committed).flat_map(|(n, removed)| self.chain.rpc_logs(n, filter, removed)).collect()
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
    module.register_method("eth_getLogs", |_, _, _| -> Result<Value, ErrorObjectOwned> { Ok(json!("reth")) }).unwrap();
    module.register_method("eth_newFilter", |_, _, _| -> Result<Value, ErrorObjectOwned> { Ok(json!("0x1")) }).unwrap();
    module
        .register_method("eth_getFilterChanges", |params, _, _| -> Result<Value, ErrorObjectOwned> {
            let list: Vec<String> = params.parse()?;
            if list[0] == "0x1" { Ok(json!("reth changes")) } else { Err(filter_not_found()) }
        })
        .unwrap();
    module
        .register_method("eth_getFilterLogs", |_, _, _| -> Result<Value, ErrorObjectOwned> { Ok(json!("reth logs")) })
        .unwrap();
    module
        .register_method("eth_uninstallFilter", |params, _, _| -> Result<Value, ErrorObjectOwned> {
            let list: Vec<String> = params.parse()?;
            Ok(json!(list[0] == "0x1"))
        })
        .unwrap();
    module
        .register_subscription("eth_subscribe", "eth_subscription", "eth_unsubscribe", |_, pending, _, _| async move {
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

fn rig_with(chain: Arc<Chain>, limits: Limits) -> Rig {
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
    let rig = rig(Chain::new(chain_logs(), 1));
    // Install with K-1 at the head; reth's first poll reads from that block.
    rig.chain.head.store(K - 1, Ordering::SeqCst);
    let address: Value = rig.wrapped.call("eth_newFilter", [by_address()]).await.unwrap();
    let topic: Value = rig.wrapped.call("eth_newFilter", [by_topic()]).await.unwrap();
    assert!(address.as_str().unwrap().starts_with("0x"));
    let empty: Value = rig.wrapped.call("eth_getFilterChanges", [&address]).await.unwrap();
    assert_eq!(empty, json!([]), "K-1 has no log");
    let none_new: Value = rig.wrapped.call("eth_getFilterChanges", [&address]).await.unwrap();
    assert_eq!(none_new, json!([]));
    rig.chain.head.store(K + 1, Ordering::SeqCst);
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
    rig.chain.head.store(6, Ordering::SeqCst);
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

async fn next_logs(sub: &mut jsonrpsee::core::server::Subscription) -> Vec<(u64, bool)> {
    let mut seen = Vec::new();
    while let Ok(Some(Ok((log, _)))) = tokio::time::timeout(Duration::from_millis(100), sub.next::<Log>()).await {
        seen.push((log.block_number.unwrap(), log.removed));
    }
    seen
}

#[tokio::test]
async fn subscriptions_see_block_k_and_reorgs() {
    let rig = rig(Chain::new(chain_logs(), 1));
    for extra in [by_address(), by_topic()] {
        let mut sub =
            rig.wrapped.subscribe_unbounded("eth_subscribe", Forwarded(Some(json!(["logs", extra])))).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        rig.chain.send(vec![], vec![K - 1]);
        rig.chain.send(vec![], vec![K]);
        // Block 5's only log is (B, T2): neither filter's.
        rig.chain.send(vec![], vec![5]);
        assert_eq!(next_logs(&mut sub).await, vec![(K, false)]);
        // A reorg replaces K: its logs come back removed.
        rig.chain.send(vec![K], vec![K + 1]);
        assert_eq!(next_logs(&mut sub).await, vec![(K, true)]);
    }
    // Other subscriptions are reth's.
    let mut heads =
        rig.wrapped.subscribe_unbounded("eth_subscribe", Forwarded(Some(json!(["newHeads"])))).await.unwrap();
    let (head, _) = tokio::time::timeout(Duration::from_secs(1), heads.next::<Value>()).await.unwrap().unwrap().unwrap();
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
    use jsonrpsee::core::client::{SubscriptionClientT, SubscriptionKind};
    let chain = Chain::new(chain_logs(), 1);
    let mut modules = reth_rpc_builder::TransportRpcModules::default()
        .with_http(reth_module())
        .with_ws(reth_module());
    let logs = Arc::new(DeferredLogs::new(chain.clone(), 1, false, Limits::default()));
    install(&mut modules, logs).unwrap();
    let ws = modules.ws_methods(|_| true).unwrap();
    assert!(ws.method("eth_subscribe").is_some() && ws.method("eth_unsubscribe").is_some());
    let server = jsonrpsee::server::Server::builder().build("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let handle = server.start(ws);
    let client = jsonrpsee::ws_client::WsClientBuilder::default().build(format!("ws://{addr}")).await.unwrap();
    let mut sub: jsonrpsee::core::client::Subscription<Log> = client
        .subscribe("eth_subscribe", jsonrpsee::rpc_params!["logs", by_address()], "eth_unsubscribe")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    chain.send(vec![], vec![K]);
    let log = tokio::time::timeout(Duration::from_secs(2), sub.next()).await.unwrap().unwrap().unwrap();
    assert_eq!(log.block_number, Some(K));
    let SubscriptionKind::Subscription(id) = sub.kind().clone() else { panic!("a subscription id") };
    let removed: bool = jsonrpsee::core::client::ClientT::request(
        &client,
        "eth_unsubscribe",
        jsonrpsee::rpc_params![id.clone()],
    )
    .await
    .unwrap();
    assert!(removed, "the wrapper's unsubscribe knows the wrapper's ids");
    let again: bool =
        jsonrpsee::core::client::ClientT::request(&client, "eth_unsubscribe", jsonrpsee::rpc_params![id]).await.unwrap();
    assert!(!again);
    // A relayed subscription's id round-trips too.
    let heads: jsonrpsee::core::client::Subscription<Value> =
        client.subscribe("eth_subscribe", jsonrpsee::rpc_params!["newHeads"], "eth_unsubscribe").await.unwrap();
    let SubscriptionKind::Subscription(id) = heads.kind().clone() else { panic!("a subscription id") };
    let removed: bool =
        jsonrpsee::core::client::ClientT::request(&client, "eth_unsubscribe", jsonrpsee::rpc_params![id]).await.unwrap();
    assert!(removed);
    handle.stop().unwrap();
}
