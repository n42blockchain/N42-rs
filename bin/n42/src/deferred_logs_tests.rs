// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests of the deferred-execution log wrapper over a fake profile-1 chain
//! whose "reth" handlers gate every block on its own header's bloom, as
//! reth's `EthFilter` and `logs_utils` do: header `N` carries block `N - 1`'s
//! bloom, so the bare handlers miss the logs of block `N`.

use super::*;
use alloy_primitives::{Address, LogData, B256};
use std::sync::atomic::{AtomicU64, Ordering};

const A: Address = Address::repeat_byte(0xaa);
const B: Address = Address::repeat_byte(0xbb);
const T1: B256 = B256::repeat_byte(0x11);
const T2: B256 = B256::repeat_byte(0x22);

fn block_hash(n: u64) -> B256 {
    B256::from(alloy_primitives::U256::from(0x1000 + n))
}

/// A profile-1 chain: the logs of each block, the canonical head (blocks
/// above it are executed but their bloom carrier may not be canonical).
struct Chain {
    logs: Vec<Vec<alloy_primitives::Log>>,
    head: AtomicU64,
    depth: u64,
}

impl Chain {
    fn new(logs: Vec<Vec<alloy_primitives::Log>>, depth: u64) -> Arc<Self> {
        let head = AtomicU64::new(logs.len() as u64 - 1);
        Arc::new(Self { logs, head, depth })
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
        if n < self.depth {
            Bloom::default()
        } else {
            self.own_bloom(n - self.depth)
        }
    }

    fn rpc_logs(&self, n: u64, filter: &Filter) -> Vec<Value> {
        self.logs[n as usize]
            .iter()
            .enumerate()
            .filter(|(_, log)| filter.matches(log))
            .map(|(i, log)| {
                serde_json::to_value(Log {
                    inner: log.clone(),
                    block_hash: Some(block_hash(n)),
                    block_number: Some(n),
                    transaction_hash: Some(B256::repeat_byte(n as u8)),
                    transaction_index: Some(0),
                    log_index: Some(i as u64),
                    ..Default::default()
                })
                .unwrap()
            })
            .collect()
    }

    /// reth's per-block path: the header-bloom gate, then the receipts.
    fn gated_logs(&self, n: u64, filter: &Filter) -> Vec<Value> {
        if !filter.matches_bloom(self.header_bloom(n)) {
            return Vec::new();
        }
        self.rpc_logs(n, filter)
    }

    /// No gate at all: every block's receipts scanned.
    fn scan(&self, from: u64, to: u64, filter: &Filter) -> Vec<Value> {
        (from..=to).flat_map(|n| self.rpc_logs(n, filter)).collect()
    }

    fn resolve(&self, tag: Option<BlockNumberOrTag>) -> u64 {
        match tag {
            Some(BlockNumberOrTag::Number(n)) => n,
            Some(BlockNumberOrTag::Earliest) => 0,
            _ => self.head(),
        }
    }

    fn reth_get_logs(&self, filter: &Filter) -> Result<Vec<Value>, ErrorObjectOwned> {
        match filter.block_option {
            FilterBlockOption::AtBlockHash(hash) => {
                let n = (0..=self.head()).find(|n| block_hash(*n) == hash).ok_or_else(|| internal("unknown block"))?;
                Ok(self.gated_logs(n, filter))
            }
            FilterBlockOption::Range { from_block, to_block } => {
                let (from, to) = (self.resolve(from_block), self.resolve(to_block));
                if to > self.head() {
                    return Err(internal("block range extends beyond current head block"));
                }
                Ok((from..=to).flat_map(|n| self.gated_logs(n, filter)).collect())
            }
        }
    }
}

impl ChainBlooms for Chain {
    fn best_number(&self) -> Option<u64> {
        Some(self.head())
    }

    fn resolve(&self, tag: BlockNumberOrTag) -> Option<u64> {
        Some(Self::resolve(self, Some(tag)))
    }

    fn blooms(&self, from: u64, to: u64) -> Option<Vec<(u64, Bloom)>> {
        Some((from..=to.min(self.head())).map(|n| (n, self.header_bloom(n))).collect())
    }
}

fn param_filter(params: &Params<'_>) -> Filter {
    let list: Vec<Value> = params.parse().unwrap();
    serde_json::from_value(list[0].clone()).unwrap()
}

/// reth's log handlers over `chain`, header-bloom gate included.
fn reth_module(chain: Arc<Chain>) -> RpcModule<()> {
    let filters: Arc<Mutex<HashMap<u64, (Filter, u64)>>> = Arc::default();
    let next = Arc::new(AtomicU64::new(1));
    let mut module = RpcModule::new(());
    let c = chain.clone();
    module
        .register_method("eth_getLogs", move |params, _, _| -> Result<Value, ErrorObjectOwned> {
            Ok(Value::Array(c.reth_get_logs(&param_filter(&params))?))
        })
        .unwrap();
    let (c, f) = (chain.clone(), filters.clone());
    module
        .register_method("eth_newFilter", move |params, _, _| -> Result<Value, ErrorObjectOwned> {
            let id = next.fetch_add(1, Ordering::SeqCst);
            f.lock().unwrap().insert(id, (param_filter(&params), c.head()));
            Ok(json!(format!("0x{id:x}")))
        })
        .unwrap();
    let id_of = |params: &Params<'_>| -> u64 {
        let list: Vec<String> = params.parse().unwrap();
        u64::from_str_radix(list[0].trim_start_matches("0x"), 16).unwrap()
    };
    let (c, f) = (chain.clone(), filters.clone());
    module
        .register_method("eth_getFilterChanges", move |params, _, _| -> Result<Value, ErrorObjectOwned> {
            let id = id_of(&params);
            let mut filters = f.lock().unwrap();
            let (filter, last) = filters.get_mut(&id).ok_or_else(|| internal("filter not found"))?;
            let head = c.head();
            let logs: Vec<Value> = (*last + 1..=head).flat_map(|n| c.gated_logs(n, filter)).collect();
            *last = head;
            Ok(Value::Array(logs))
        })
        .unwrap();
    let (c, f) = (chain.clone(), filters.clone());
    module
        .register_method("eth_getFilterLogs", move |params, _, _| -> Result<Value, ErrorObjectOwned> {
            let id = id_of(&params);
            let filter = f.lock().unwrap().get(&id).ok_or_else(|| internal("filter not found"))?.0.clone();
            Ok(Value::Array(c.reth_get_logs(&filter)?))
        })
        .unwrap();
    let f = filters;
    module
        .register_method("eth_uninstallFilter", move |params, _, _| -> Result<Value, ErrorObjectOwned> {
            Ok(json!(f.lock().unwrap().remove(&id_of(&params)).is_some()))
        })
        .unwrap();
    // `logs_utils::matching_block_logs_with_tx_hashes`: every canonical block
    // in order, gated on its own header.
    let c = chain;
    module
        .register_subscription("eth_subscribe", "eth_subscription", "eth_unsubscribe", move |params, pending, _, _| {
            let c = c.clone();
            async move {
                let list: Vec<Value> = params.parse()?;
                let filter: Filter =
                    list.get(1).map(|v| serde_json::from_value(v.clone())).transpose()?.unwrap_or_default();
                let sink = pending.accept().await?;
                for n in 0..=c.head() {
                    for log in c.gated_logs(n, &filter) {
                        sink.send(SubscriptionMessage::from(serde_json::value::to_raw_value(&log)?)).await?;
                    }
                }
                Ok(())
            }
        })
        .unwrap();
    module
}

fn log(address: Address, topics: &[B256]) -> alloy_primitives::Log {
    alloy_primitives::Log { address, data: LogData::new_unchecked(topics.to_vec(), Default::default()) }
}

/// Blocks 0..=8: the 4350 shape (one log in block K = 3, none around it),
/// then logs in 5, 6 (two kinds), and in the head block 8.
fn chain() -> Arc<Chain> {
    Chain::new(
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
        ],
        1,
    )
}

const K: u64 = 3;

struct Rig {
    chain: Arc<Chain>,
    reth: Methods,
    wrapped: Methods,
}

fn rig(chain: Arc<Chain>) -> Rig {
    let reth: Methods = reth_module(chain.clone()).into();
    let logs = Arc::new(DeferredLogs::new(chain.clone(), chain.depth, false, 100_000));
    let wrapped = wrapped_module(logs, &reth).into();
    Rig { chain, reth, wrapped }
}

async fn get_logs(methods: &Methods, filter: Value) -> Vec<Value> {
    let answer: Value = methods.call("eth_getLogs", [filter]).await.unwrap();
    answer.as_array().unwrap().clone()
}

fn numbers(logs: &[Value]) -> Vec<u64> {
    logs.iter().map(|l| serde_json::from_value::<Log>(l.clone()).unwrap().block_number.unwrap()).collect()
}

fn hex(n: u64) -> String {
    format!("0x{n:x}")
}

fn range(from: u64, to: u64, extra: Value) -> Value {
    let mut filter = json!({ "fromBlock": hex(from), "toBlock": hex(to) });
    filter.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    filter
}

fn by_address() -> Value {
    json!({ "address": A })
}

fn by_topic() -> Value {
    json!({ "topics": [T1] })
}

#[tokio::test]
async fn reth_alone_misses_block_k() {
    // The defect this module exists for: header K's bloom is block K-1's.
    let rig = rig(chain());
    assert_eq!(rig.chain.header_bloom(K), Bloom::default());
    assert_eq!(rig.chain.header_bloom(K + 1), rig.chain.own_bloom(K));
    for extra in [by_address(), by_topic()] {
        assert!(get_logs(&rig.reth, range(K, K, extra.clone())).await.is_empty());
        assert!(get_logs(&rig.reth, range(K - 1, K + 1, extra.clone())).await.is_empty());
        let hash = json!({ "blockHash": block_hash(K) });
        let mut filter = extra.clone();
        filter.as_object_mut().unwrap().extend(hash.as_object().unwrap().clone());
        assert!(get_logs(&rig.reth, filter).await.is_empty());
    }
    // Unfiltered queries never consulted the bloom.
    assert_eq!(numbers(&get_logs(&rig.reth, range(K, K, json!({}))).await), vec![K]);
}

#[tokio::test]
async fn get_logs_finds_block_k() {
    let rig = rig(chain());
    for extra in [by_address(), by_topic()] {
        assert_eq!(numbers(&get_logs(&rig.wrapped, range(K, K, extra.clone())).await), vec![K]);
        assert_eq!(numbers(&get_logs(&rig.wrapped, range(K, K + 1, extra.clone())).await), vec![K]);
        assert_eq!(numbers(&get_logs(&rig.wrapped, range(K - 1, K + 1, extra.clone())).await), vec![K]);
        // Negative: header K+1 carries K's bloom; block K+1 has no log.
        assert!(get_logs(&rig.wrapped, range(K + 1, K + 1, extra.clone())).await.is_empty());
        // A log in K must not be reported for K-1 either.
        assert!(get_logs(&rig.wrapped, range(K - 1, K - 1, extra.clone())).await.is_empty());
        let mut filter = extra.clone();
        filter.as_object_mut().unwrap().insert("blockHash".into(), json!(block_hash(K)));
        assert_eq!(numbers(&get_logs(&rig.wrapped, filter).await), vec![K]);
        let mut filter = extra.clone();
        filter.as_object_mut().unwrap().insert("blockHash".into(), json!(block_hash(K + 1)));
        assert!(get_logs(&rig.wrapped, filter).await.is_empty());
    }
}

#[tokio::test]
async fn head_block_without_its_carrier_is_read() {
    // Block 8 is the head: header 9, which would carry its bloom, is absent.
    let rig = rig(chain());
    let head = rig.chain.head();
    assert_eq!(numbers(&get_logs(&rig.wrapped, range(head, head, by_address())).await), vec![head]);
    assert_eq!(numbers(&get_logs(&rig.wrapped, json!({ "address": A })).await), vec![head]);
    assert_eq!(numbers(&get_logs(&rig.wrapped, json!({ "fromBlock": "earliest", "address": A })).await), vec![
        K, 6, head
    ]);
}

#[tokio::test]
async fn matches_an_ungated_scan_everywhere() {
    let rig = rig(chain());
    let head = rig.chain.head();
    let filters = [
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
        json!({}),
    ];
    let mut reth_missed = 0;
    for extra in &filters {
        let filter: Filter = serde_json::from_value(extra.clone()).unwrap();
        for from in 0..=head {
            for to in from..=head {
                let expected = rig.chain.scan(from, to, &filter);
                let got = get_logs(&rig.wrapped, range(from, to, extra.clone())).await;
                assert_eq!(got, expected, "filter {extra} over [{from}, {to}]");
                if get_logs(&rig.reth, range(from, to, extra.clone())).await != expected {
                    reth_missed += 1;
                }
            }
            let mut by_hash = extra.clone();
            by_hash.as_object_mut().unwrap().insert("blockHash".into(), json!(block_hash(from)));
            assert_eq!(get_logs(&rig.wrapped, by_hash).await, rig.chain.scan(from, from, &filter));
        }
    }
    assert!(reth_missed > 0, "the bare handlers must disagree with the scan");
}

#[tokio::test]
async fn depth_two_gates_on_header_n_plus_two() {
    let chain = Chain::new(chain().logs.clone(), 2);
    let rig = rig(chain);
    let head = rig.chain.head();
    for extra in [by_address(), by_topic()] {
        let filter: Filter = serde_json::from_value(extra.clone()).unwrap();
        for from in 0..=head {
            for to in from..=head {
                assert_eq!(
                    get_logs(&rig.wrapped, range(from, to, extra.clone())).await,
                    rig.chain.scan(from, to, &filter)
                );
            }
        }
    }
}

#[test]
fn candidates_follow_the_carrier() {
    let chain = chain();
    let filter: Filter = serde_json::from_value(by_address()).unwrap();
    let blooms = chain.blooms(0, chain.head()).unwrap();
    // A's logs: 3, 6, 8 (the head, no carrier).
    assert_eq!(candidate_runs(&filter, 0, chain.head(), 1, false, &blooms), vec![(3, 3), (6, 6), (8, 8)]);
    // Gated chain: header N's own bloom counts too.
    assert_eq!(candidate_runs(&filter, 0, chain.head(), 1, true, &blooms), vec![(3, 4), (6, 8)]);
}

#[tokio::test]
async fn polled_filters_see_block_k() {
    // Install before K is canonical, poll across it.
    let rig = rig(chain());
    rig.chain.head.store(K - 1, Ordering::SeqCst);
    let mut ids = Vec::new();
    for extra in [by_address(), by_topic()] {
        let reth_id: Value = rig.reth.call("eth_newFilter", [extra.clone()]).await.unwrap();
        let id: Value = rig.wrapped.call("eth_newFilter", [extra.clone()]).await.unwrap();
        ids.push((extra, reth_id, id));
    }
    rig.chain.head.store(K + 1, Ordering::SeqCst);
    for (extra, reth_id, id) in &ids {
        let reth: Value = rig.reth.call("eth_getFilterChanges", [reth_id]).await.unwrap();
        assert_eq!(reth, json!([]), "the bare handler misses K ({extra})");
        let changes: Value = rig.wrapped.call("eth_getFilterChanges", [id]).await.unwrap();
        assert_eq!(numbers(changes.as_array().unwrap()), vec![K], "{extra}");
        let again: Value = rig.wrapped.call("eth_getFilterChanges", [id]).await.unwrap();
        assert_eq!(again, json!([]));
    }
    // Later blocks: 5 (B, T2), 6 (A T2, B T1); filter logs over the filter's range.
    rig.chain.head.store(6, Ordering::SeqCst);
    let (_, _, address_id) = &ids[0];
    let changes: Value = rig.wrapped.call("eth_getFilterChanges", [address_id]).await.unwrap();
    assert_eq!(numbers(changes.as_array().unwrap()), vec![6]);
    let all: Value = rig.wrapped.call("eth_getFilterLogs", [address_id]).await.unwrap();
    assert_eq!(numbers(all.as_array().unwrap()), vec![6], "latest..latest, head 6 without its carrier");
    let ranged: Value = rig.wrapped.call("eth_newFilter", [range(0, 6, by_address())]).await.unwrap();
    let all: Value = rig.wrapped.call("eth_getFilterLogs", [&ranged]).await.unwrap();
    assert_eq!(numbers(all.as_array().unwrap()), vec![K, 6]);
    let removed: Value = rig.wrapped.call("eth_uninstallFilter", [&ranged]).await.unwrap();
    assert_eq!(removed, json!(true));
    assert!(rig.wrapped.call::<_, Value>("eth_getFilterLogs", [&ranged]).await.is_err());
}

async fn subscribed(methods: &Methods, filter: Value) -> Vec<u64> {
    let mut sub = methods.subscribe_unbounded("eth_subscribe", Forwarded(Some(json!(["logs", filter])))).await.unwrap();
    let mut seen = Vec::new();
    while let Ok(Some(Ok((log, _)))) =
        tokio::time::timeout(Duration::from_millis(200), sub.next::<Log>()).await
    {
        seen.push(log.block_number.unwrap());
    }
    seen
}

#[tokio::test]
async fn subscriptions_see_block_k() {
    let rig = rig(chain());
    for extra in [by_address(), by_topic()] {
        let filter: Filter = serde_json::from_value(extra.clone()).unwrap();
        let expected = numbers(&rig.chain.scan(0, rig.chain.head(), &filter));
        assert!(expected.contains(&K));
        assert!(!subscribed(&rig.reth, extra.clone()).await.contains(&K), "the bare handler misses K");
        assert_eq!(subscribed(&rig.wrapped, extra).await, expected);
    }
}
