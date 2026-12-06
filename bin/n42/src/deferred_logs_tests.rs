// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests of the deferred-execution log queries over a fake chain whose
//! header `N` carries block `N - d`'s bloom, against an ungated scan of every
//! block's receipts.

use super::*;
use alloy_primitives::{Address, LogData};
use alloy_rpc_types::Log;
use std::sync::atomic::{AtomicU64, Ordering};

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
    reads: Mutex<Vec<u64>>,
    updates: Mutex<Option<UpdateSender>>,
}

impl Chain {
    fn new(logs: Vec<Vec<alloy_primitives::Log>>, depth: u64) -> Arc<Self> {
        let head = AtomicU64::new(logs.len() as u64 - 1);
        Arc::new(Self { logs, head, depth, reads: Mutex::default(), updates: Mutex::default() })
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

    /// Header `n`'s `logsBloom`: block `n - depth`'s.
    fn header_bloom(&self, n: u64) -> Bloom {
        if n < self.depth { Bloom::default() } else { self.own_bloom(n - self.depth) }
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

    fn check_available(&self, _number: u64) -> Result<(), ErrorObjectOwned> {
        Ok(())
    }

    fn block_number(&self, hash: B256) -> Result<Option<u64>, ErrorObjectOwned> {
        Ok((0..=self.head()).find(|n| block_hash(*n) == hash))
    }

    fn headers(&self, from: u64, to: u64) -> Result<Vec<(u64, B256, Bloom)>, ErrorObjectOwned> {
        Ok((from..=to.min(self.head())).map(|n| (n, block_hash(n), self.header_bloom(n))).collect())
    }

    fn block_logs(&self, hash: B256, filter: &Filter) -> Result<Vec<Value>, ErrorObjectOwned> {
        let n = (0..=self.head()).find(|n| block_hash(*n) == hash).ok_or_else(|| internal("header not found"))?;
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
    assert!(logs.range_logs(&parsed(&json!({ "address": B })), 0, 3).unwrap().is_empty());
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
