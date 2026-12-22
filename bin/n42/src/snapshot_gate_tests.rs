// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests of the snapshot gate: the bounds read from the chain, every rule of
//! section 7 over a fake chain, the forwarding module end to end through
//! jsonrpsee, and the bounds of a real datadir set up as `init` does.

use super::*;
use std::{
    collections::HashMap,
    sync::atomic::{AtomicUsize, Ordering},
};

const H: u64 = 1000;
const HEADERS_FROM: u64 = H - 255;

fn real_hash(n: u64) -> B256 {
    B256::from(alloy_primitives::U256::from(n + 1))
}

/// A snapshot chain as `init` leaves it at H: genesis, dummies (zero hash,
/// not indexed) below `headers_from`, real headers up to `best`, body indices
/// at 0 and from H.
struct FakeChain {
    head: Option<u64>,
    headers_from: u64,
    best: u64,
    reads: AtomicUsize,
}

impl FakeChain {
    fn snapshot() -> Self {
        Self { head: Some(H), headers_from: HEADERS_FROM, best: H + 10, reads: AtomicUsize::new(0) }
    }

    fn genesis_synced() -> Self {
        Self { head: None, headers_from: 1, best: 50, reads: AtomicUsize::new(0) }
    }
}

impl ChainLookup for FakeChain {
    fn block_hash(&self, number: u64) -> Option<B256> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        if number > self.best {
            None
        } else if number == 0 || number >= self.headers_from {
            Some(real_hash(number))
        } else {
            Some(B256::ZERO)
        }
    }

    fn block_number(&self, hash: B256) -> Option<u64> {
        (0..=self.best).find(|n| (*n == 0 || *n >= self.headers_from) && real_hash(*n) == hash)
    }

    fn best_number(&self) -> Option<u64> {
        Some(self.best)
    }

    fn first_body_above_genesis(&self) -> Option<u64> {
        match self.head {
            Some(h) => Some(h),
            None => (self.best >= 1).then_some(1),
        }
    }
}

fn gate() -> SnapshotGate {
    SnapshotGate::new(Arc::new(FakeChain::snapshot()), None)
}

fn check(gate: &SnapshotGate, method: &str, mut params: Vec<Value>) -> (Decision, Vec<Value>) {
    let decision = gate.check(method, &mut params);
    (decision, params)
}

fn assert_refused(decision: &Decision, requested: u64) {
    let Decision::Refuse(err) = decision else { panic!("expected a refusal, got {decision:?}") };
    assert_eq!(err.code(), BELOW_SNAPSHOT_CODE);
    assert_eq!(err.message(), BELOW_SNAPSHOT_MESSAGE);
    let data: Value = serde_json::from_str(err.data().expect("data").get()).unwrap();
    assert_eq!(
        data,
        json!({
            "requested": format!("{requested:#x}"),
            "lowestAvailableBlock": format!("{:#x}", H + 1),
            "stateFrom": format!("{H:#x}"),
            "headersFrom": format!("{HEADERS_FROM:#x}"),
        })
    );
}

#[test]
fn the_bounds_come_from_the_body_indices_and_the_dummy_headers() {
    assert_eq!(gate().bounds(), Some(SnapshotBounds { head: H, headers_from: HEADERS_FROM }));
    // A snapshot without ancestors: dummies up to H, H the first real header.
    let chain = FakeChain { headers_from: H, ..FakeChain::snapshot() };
    assert_eq!(derive_bounds(&chain), Some(SnapshotBounds { head: H, headers_from: H }));
    // A short chain: the ancestors reach block 1, no dummy at all.
    let chain = FakeChain { head: Some(100), headers_from: 1, best: 100, reads: AtomicUsize::new(0) };
    assert_eq!(derive_bounds(&chain), Some(SnapshotBounds { head: 100, headers_from: 1 }));
    // A genesis-synced node, with or without blocks: no bounds, no gate.
    assert_eq!(derive_bounds(&FakeChain::genesis_synced()), None);
    let empty = FakeChain { best: 0, ..FakeChain::genesis_synced() };
    assert_eq!(derive_bounds(&empty), None);
}

#[test]
fn lowest_available_block_reports_the_bounds_and_real_hashes_only() {
    let gate = gate();
    assert_eq!(
        gate.lowest_available(),
        json!({
            "number": format!("{:#x}", H + 1),
            "hash": real_hash(H + 1),
            "stateFrom": format!("{H:#x}"),
            "headersFrom": format!("{HEADERS_FROM:#x}"),
        })
    );
    // A genesis-synced node: zeros and the genesis hash, not a zero hash.
    let genesis = SnapshotGate::new(Arc::new(FakeChain::genesis_synced()), None);
    assert_eq!(
        genesis.lowest_available(),
        json!({"number": "0x0", "hash": real_hash(0), "stateFrom": "0x0", "headersFrom": "0x0"})
    );
    // Before H+1 is imported: the anchor's hash; without one, null (never zero).
    let fresh = || Arc::new(FakeChain { best: H, ..FakeChain::snapshot() });
    let anchor = B256::repeat_byte(0xAB);
    assert_eq!(SnapshotGate::new(fresh(), Some(anchor)).lowest_available()["hash"], json!(anchor));
    assert_eq!(SnapshotGate::new(fresh(), None).lowest_available()["hash"], Value::Null);
}

#[test]
fn numbers_below_the_bound_of_each_kind_are_refused() {
    let gate = gate();
    let addr = json!("0x0000000000000000000000000000000000000001");
    // Headers: real from headersFrom; every dummy below refused.
    for n in [1, HEADERS_FROM - 1] {
        assert_refused(&check(&gate, "eth_getHeaderByNumber", vec![hex(n)]).0, n);
        assert_refused(&check(&gate, "debug_getRawHeader", vec![hex(n)]).0, n);
    }
    for n in [HEADERS_FROM, H, H + 1] {
        assert_eq!(check(&gate, "debug_getRawHeader", vec![hex(n)]).0, Decision::Forward);
    }
    // Real headers below H+1 are answered from the header store.
    for n in [HEADERS_FROM, H] {
        assert_eq!(check(&gate, "eth_getHeaderByNumber", vec![hex(n)]).0, Decision::Header(n));
    }
    assert_eq!(check(&gate, "eth_getHeaderByNumber", vec![hex(H + 1)]).0, Decision::Forward);
    // Blocks and receipts: from H+1 (H's own body is empty).
    for n in [1, HEADERS_FROM, H] {
        assert_refused(&check(&gate, "eth_getBlockByNumber", vec![hex(n), json!(false)]).0, n);
        assert_refused(&check(&gate, "eth_getBlockReceipts", vec![hex(n)]).0, n);
        assert_refused(&check(&gate, "debug_traceBlockByNumber", vec![hex(n)]).0, n);
    }
    assert_eq!(check(&gate, "eth_getBlockByNumber", vec![hex(H + 1), json!(true)]).0, Decision::Forward);
    // EIP-1898 object form.
    assert_refused(&check(&gate, "eth_getBlockReceipts", vec![json!({"blockNumber": hex(H)})]).0, H);
    // State: from H.
    assert_refused(&check(&gate, "eth_getBalance", vec![addr.clone(), hex(H - 1)]).0, H - 1);
    assert_refused(&check(&gate, "eth_getStorageAt", vec![addr.clone(), json!("0x0"), hex(5)]).0, 5);
    assert_refused(&check(&gate, "eth_call", vec![json!({}), hex(H - 1)]).0, H - 1);
    assert_eq!(check(&gate, "eth_getBalance", vec![addr.clone(), hex(H)]).0, Decision::Forward);
    assert_eq!(check(&gate, "eth_getBalance", vec![addr.clone(), json!("latest")]).0, Decision::Forward);
    assert_eq!(check(&gate, "eth_getBalance", vec![addr.clone()]).0, Decision::Forward, "no block: latest");
    // The genesis state is not held: block 0 is refused for state.
    assert_refused(&check(&gate, "eth_getBalance", vec![addr, json!("0x0")]).0, 0);
    // Logs: a range starting (or ending) below H+1, fromBlock 0 included.
    for from in [0, 1, H] {
        let filter = json!({"fromBlock": hex(from), "toBlock": "latest"});
        assert_refused(&check(&gate, "eth_getLogs", vec![filter]).0, from);
    }
    assert_refused(&check(&gate, "eth_getLogs", vec![json!({"toBlock": hex(H)})]).0, H);
    let filter = json!({"fromBlock": hex(H + 1), "toBlock": hex(H + 5)});
    assert_eq!(check(&gate, "eth_getLogs", vec![filter]).0, Decision::Forward);
    // Methods outside the gate, and tags, pass untouched.
    assert_eq!(check(&gate, "eth_blockNumber", vec![]).0, Decision::Forward);
    assert_eq!(check(&gate, "eth_getBlockByNumber", vec![json!("latest"), json!(false)]).0, Decision::Forward);
}

#[test]
fn the_genesis_is_served_as_itself() {
    let gate = gate();
    for method in ["eth_getHeaderByNumber", "debug_getRawHeader", "eth_getBlockByNumber", "eth_getBlockReceipts"] {
        let (decision, params) = check(&gate, method, vec![json!("0x0"), json!(false)]);
        assert_eq!(decision, Decision::Forward, "{method}");
        assert_eq!(params[0], json!("0x0"), "{method}: block 0 is not rewritten");
    }
    let (decision, _) = check(&gate, "eth_getBlockByHash", vec![json!(real_hash(0)), json!(false)]);
    assert_eq!(decision, Decision::Forward);
}

#[test]
fn earliest_maps_to_the_bound_of_each_kind() {
    let gate = gate();
    let addr = json!("0x0000000000000000000000000000000000000001");
    // eth_getHeaderByNumber's earliest: in the header test below.
    let cases: [(&str, Vec<Value>, usize, u64); 5] = [
        ("debug_getRawHeader", vec![json!("earliest")], 0, HEADERS_FROM),
        ("eth_getBlockByNumber", vec![json!("earliest"), json!(false)], 0, H + 1),
        ("eth_getBlockReceipts", vec![json!("earliest")], 0, H + 1),
        ("eth_getBalance", vec![addr.clone(), json!("earliest")], 1, H),
        ("eth_getCode", vec![addr, json!("earliest")], 1, H),
    ];
    for (method, params, at, bound) in cases {
        let (decision, params) = check(&gate, method, params);
        assert_eq!(decision, Decision::Forward, "{method}");
        assert_eq!(params[at], hex(bound), "{method}");
    }
    // The EIP-1898 object form.
    let (_, params) = check(&gate, "eth_getBalance", vec![json!("0x01"), json!({"blockNumber": "earliest"})]);
    assert_eq!(params[1], json!({"blockNumber": hex(H)}));
    // Logs: fromBlock earliest is H+1.
    let (decision, params) = check(&gate, "eth_getLogs", vec![json!({"fromBlock": "earliest", "toBlock": "latest"})]);
    assert_eq!(decision, Decision::Forward);
    assert_eq!(params[0], json!({"fromBlock": hex(H + 1), "toBlock": "latest"}));
}

#[test]
fn by_hash_below_the_snapshot_is_null_not_refused() {
    let gate = gate();
    // A dummy is not indexed: unknown, reth answers null itself.
    let (decision, _) = check(&gate, "eth_getBlockByHash", vec![json!(B256::ZERO), json!(false)]);
    assert_eq!(decision, Decision::Forward);
    // A real header below H+1 names a block without its body: null.
    for n in [HEADERS_FROM, H] {
        for method in ["eth_getBlockByHash", "eth_getBlockTransactionCountByHash", "debug_traceBlockByHash"] {
            assert_eq!(check(&gate, method, vec![json!(real_hash(n)), json!(false)]).0, Decision::Null, "{method} {n}");
        }
        assert_eq!(check(&gate, "eth_getBlockReceipts", vec![json!(real_hash(n))]).0, Decision::Null);
        let object = json!({"blockHash": real_hash(n)});
        assert_eq!(check(&gate, "eth_getBlockReceipts", vec![object]).0, Decision::Null);
    }
    // State by hash: H is held, below it is not.
    let addr = json!("0x0000000000000000000000000000000000000001");
    assert_eq!(check(&gate, "eth_getBalance", vec![addr.clone(), json!(real_hash(H))]).0, Decision::Forward);
    assert_eq!(check(&gate, "eth_getBalance", vec![addr, json!(real_hash(H - 1))]).0, Decision::Null);
    // Above the snapshot: forwarded.
    assert_eq!(check(&gate, "eth_getBlockByHash", vec![json!(real_hash(H + 1)), json!(false)]).0, Decision::Forward);
}

#[test]
fn fee_history_never_reaches_below_the_snapshot() {
    let gate = gate();
    let (decision, params) = check(&gate, "eth_feeHistory", vec![json!("0x400"), json!("latest"), json!([])]);
    assert_eq!(decision, Decision::Forward);
    assert_eq!(params[0], hex(10), "latest is H+10: H+1..=H+10");
    let (_, params) = check(&gate, "eth_feeHistory", vec![json!(4), hex(H + 10), json!([])]);
    assert_eq!(params[0], json!(4), "a window above the snapshot is untouched");
    assert_refused(&check(&gate, "eth_feeHistory", vec![json!(4), hex(H), json!([])]).0, H);
}

#[test]
fn a_genesis_synced_node_is_not_gated() {
    let gate = SnapshotGate::new(Arc::new(FakeChain::genesis_synced()), None);
    for (method, params) in [
        ("eth_getBlockByNumber", vec![json!("earliest"), json!(false)]),
        ("eth_getHeaderByNumber", vec![json!("0x1")]),
        ("eth_getLogs", vec![json!({"fromBlock": "0x0"})]),
    ] {
        let (decision, after) = check(&gate, method, params.clone());
        assert_eq!(decision, Decision::Forward);
        assert_eq!(after, params, "{method} untouched");
    }
}

/// A stand-in for reth's handlers: answers the parameters it got, and counts
/// its calls (a gated request must never reach the provider).
fn inner_methods(calls: Arc<AtomicUsize>) -> Methods {
    let mut module = RpcModule::new(());
    for (name, ..) in RULES {
        let calls = calls.clone();
        module
            .register_method(name, move |params, _, _| -> Result<Value, ErrorObjectOwned> {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(json!({ "echo": params.parse::<Value>().unwrap_or(Value::Null) }))
            })
            .unwrap();
    }
    module
        .register_method("eth_blockNumber", |_, _, _| -> Result<Value, ErrorObjectOwned> { Ok(json!("0x1")) })
        .unwrap();
    module.into()
}

#[tokio::test]
async fn the_gated_module_refuses_nulls_and_forwards_through_jsonrpsee() {
    let calls = Arc::new(AtomicUsize::new(0));
    let inner = inner_methods(calls.clone());
    let gate = Arc::new(gate());
    let module = gated_module(gate.clone(), &inner);
    assert!(module.method("eth_blockNumber").is_none(), "only the gated methods are replaced");
    assert!(module.method("eth_getBlockByNumber").is_some());

    // Refused before the handler runs: the dummy header is never read.
    let err = module.call::<_, Value>("eth_getBlockByNumber", (hex(7), false)).await.unwrap_err();
    let MethodsError::JsonRpc(err) = err else { panic!("{err:?}") };
    assert_eq!(err.code(), BELOW_SNAPSHOT_CODE);
    let err = module.call::<_, Value>("debug_getRawHeader", [hex(HEADERS_FROM - 1)]).await.unwrap_err();
    assert!(matches!(err, MethodsError::JsonRpc(ref e) if e.code() == BELOW_SNAPSHOT_CODE), "{err:?}");
    assert_eq!(calls.load(Ordering::Relaxed), 0);

    // By hash below the snapshot: null, handler not called.
    let null: Value = module.call("eth_getBlockByHash", (real_hash(H), false)).await.unwrap();
    assert_eq!(null, Value::Null);
    assert_eq!(calls.load(Ordering::Relaxed), 0);

    // earliest rewritten, then forwarded.
    let out: Value = module.call("eth_getBlockByNumber", ("earliest", false)).await.unwrap();
    assert_eq!(out, json!({"echo": [hex(H + 1), false]}));
    let out: Value = module.call("debug_getRawHeader", ["earliest"]).await.unwrap();
    assert_eq!(out, json!({"echo": [hex(HEADERS_FROM)]}));
    // Above the bound: forwarded as sent; the genesis too.
    let out: Value = module.call("eth_getHeaderByNumber", [hex(HEADERS_FROM)]).await.unwrap();
    assert_eq!(out, json!({"echo": [hex(HEADERS_FROM)]}));
    let out: Value = module.call("eth_getBlockByNumber", ("0x0", true)).await.unwrap();
    assert_eq!(out, json!({"echo": ["0x0", true]}));
    // No parameters at all are forwarded as none.
    let out: Value = module.call("eth_getBlockByNumber", jsonrpsee::core::params::ArrayParams::new()).await.unwrap();
    assert_eq!(out, json!({"echo": null}));
    assert_eq!(calls.load(Ordering::Relaxed), 5);

    // The handler's own errors come back unchanged.
    let mut failing = RpcModule::new(());
    failing
        .register_method("eth_getBlockByNumber", |_, _, _| -> Result<Value, ErrorObjectOwned> {
            Err(ErrorObjectOwned::owned(-32602, "bad", Some(json!({"x": 1}))))
        })
        .unwrap();
    let module = gated_module(gate.clone(), &failing.into());
    let MethodsError::JsonRpc(err) =
        module.call::<_, Value>("eth_getBlockByNumber", ("latest", false)).await.unwrap_err()
    else {
        panic!()
    };
    assert_eq!((err.code(), err.message()), (-32602, "bad"));

    // n42_lowestAvailableBlock.
    let module = lowest_available_module(gate);
    let out: Value = module.call(LOWEST_AVAILABLE_METHOD, jsonrpsee::core::params::ArrayParams::new()).await.unwrap();
    assert_eq!(out["number"], hex(H + 1));
    assert_eq!(out["headersFrom"], hex(HEADERS_FROM));
}

/// A real datadir set up as `init` does without ancestors (reth's
/// `setup_without_evm`: dummy headers, then the head with its body indices):
/// the bounds are read back from the database.
#[test]
fn the_bounds_of_a_real_snapshot_datadir() {
    use reth_provider::{test_utils::create_test_provider_factory, DatabaseProviderFactory};
    let factory = create_test_provider_factory();
    reth_db_common::init::init_genesis(&factory).unwrap();
    let genesis = ProviderLookup(factory.clone());
    assert_eq!(derive_bounds(&genesis), None, "a fresh genesis datadir");

    let head = 300u64;
    let header = alloy_consensus::Header { number: head, ..Default::default() };
    let sealed = reth_primitives_traits::SealedHeader::seal_slow(header);
    {
        let provider_rw = factory.database_provider_rw().unwrap();
        reth_cli_commands::init_state::without_evm::setup_without_evm(&provider_rw, sealed.clone(), |number| {
            alloy_consensus::Header { number, ..Default::default() }
        })
        .unwrap();
        reth_provider::StaticFileWriter::commit(&reth_provider::StaticFileProviderFactory::static_file_provider(&provider_rw)).unwrap();
        reth_provider::DBProvider::commit(provider_rw).unwrap();
    }
    let lookup = ProviderLookup(factory);
    assert_eq!(lookup.block_hash(1), Some(B256::ZERO), "a dummy header");
    assert_eq!(derive_bounds(&lookup), Some(SnapshotBounds { head, headers_from: head }));
    let gate = SnapshotGate::new(Arc::new(lookup), None);
    assert_refused_at(&gate, head - 1);
}

fn assert_refused_at(gate: &SnapshotGate, n: u64) {
    let mut params = vec![hex(n)];
    assert!(matches!(gate.check("eth_getHeaderByNumber", &mut params), Decision::Refuse(_)));
}

/// The real headers between headersFrom and H have no body indices, so
/// reth's `eth_getHeaderBy*` (which reads the block) answers null for them:
/// the gate answers them from the header store, by number and by hash.
#[tokio::test]
async fn real_headers_below_the_snapshot_are_served_by_number_and_by_hash() {
    let gate = gate();
    for n in [HEADERS_FROM, HEADERS_FROM + 1, H - 1, H] {
        assert_eq!(check(&gate, "eth_getHeaderByNumber", vec![hex(n)]).0, Decision::Header(n), "{n}");
        assert_eq!(check(&gate, "eth_getHeaderByHash", vec![json!(real_hash(n))]).0, Decision::Header(n), "{n}");
    }
    // earliest is headersFrom, a real header.
    let (decision, params) = check(&gate, "eth_getHeaderByNumber", vec![json!("earliest")]);
    assert_eq!((decision, &params[0]), (Decision::Header(HEADERS_FROM), &hex(HEADERS_FROM)));
    // Above H, genesis, dummies, unknown hashes: as before.
    assert_eq!(check(&gate, "eth_getHeaderByHash", vec![json!(real_hash(H + 1))]).0, Decision::Forward);
    assert_eq!(check(&gate, "eth_getHeaderByHash", vec![json!(real_hash(0))]).0, Decision::Forward);
    assert_eq!(check(&gate, "eth_getHeaderByNumber", vec![json!("0x0")]).0, Decision::Forward);
    assert_eq!(check(&gate, "eth_getHeaderByHash", vec![json!(B256::ZERO)]).0, Decision::Forward);
    assert_refused(&check(&gate, "eth_getHeaderByNumber", vec![hex(HEADERS_FROM - 1)]).0, HEADERS_FROM - 1);

    // Through the module: rendered by `header_rpc`, never by reth's handler.
    let calls = Arc::new(AtomicUsize::new(0));
    let inner = inner_methods(calls.clone());
    let header_rpc: HeaderRpc = Arc::new(|n| Some(json!({ "number": hex(n), "hash": real_hash(n) })));
    let gate = Arc::new(SnapshotGate::new(Arc::new(FakeChain::snapshot()), None).with_header_rpc(header_rpc));
    let module = gated_module(gate, &inner);
    let by_number: Value = module.call("eth_getHeaderByNumber", [hex(H - 7)]).await.unwrap();
    assert_eq!(by_number, json!({"number": hex(H - 7), "hash": real_hash(H - 7)}));
    let by_hash: Value = module.call("eth_getHeaderByHash", [real_hash(HEADERS_FROM)]).await.unwrap();
    assert_eq!(by_hash, json!({"number": hex(HEADERS_FROM), "hash": real_hash(HEADERS_FROM)}));
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    let above: Value = module.call("eth_getHeaderByNumber", [hex(H + 1)]).await.unwrap();
    assert_eq!(above, json!({"echo": [hex(H + 1)]}), "from H+1 reth's handler serves");
}

#[test]
fn every_rule_names_a_distinct_method() {
    let mut seen = HashMap::new();
    for (name, ..) in RULES {
        assert!(seen.insert(*name, ()).is_none(), "{name} twice");
    }
}

/// Section 7, by hash: below the snapshot a block or header looked up by hash
/// is `null`, never a dummy header or an empty body. The stand-in answers as
/// reth's provider does on a snapshot datadir: any hash the chain indexes
/// (real headers from headersFrom, bodies empty below H+1) is found; a dummy's
/// stored hash is zero and not indexed.
#[tokio::test]
async fn by_hash_below_the_snapshot_answers_null_never_a_dummy() {
    let chain = Arc::new(FakeChain::snapshot());
    let mut module = RpcModule::new(());
    for name in ["eth_getBlockByHash", "eth_getHeaderByHash"] {
        let chain = chain.clone();
        module
            .register_method(name, move |params, _, _| -> Result<Value, ErrorObjectOwned> {
                let hash: B256 = params.sequence().next().unwrap();
                Ok(chain.block_number(hash).map_or(Value::Null, |n| {
                    json!({ "number": hex(n), "dummy": n != 0 && n < HEADERS_FROM, "emptyBody": n <= H })
                }))
            })
            .unwrap();
    }
    let header_rpc: HeaderRpc = Arc::new(|n| Some(json!({ "number": hex(n), "real": true })));
    let gate = Arc::new(SnapshotGate::new(chain, None).with_header_rpc(header_rpc));
    let module = gated_module(gate, &module.into());

    // A dummy (below headersFrom) carries a zero hash: by that hash, or by a
    // hash nothing indexes, both answer null.
    for hash in [B256::ZERO, B256::repeat_byte(0x77)] {
        for method in ["eth_getBlockByHash", "eth_getHeaderByHash"] {
            let out: Value = module.call(method, (hash, false)).await.unwrap();
            assert_eq!(out, Value::Null, "{method} {hash}");
        }
    }
    // A real header below H+1: its block (empty body) is null; the header
    // itself is the real one.
    for n in [HEADERS_FROM, H - 1, H] {
        let block: Value = module.call("eth_getBlockByHash", (real_hash(n), false)).await.unwrap();
        assert_eq!(block, Value::Null, "block {n} by hash");
        let header: Value = module.call("eth_getHeaderByHash", [real_hash(n)]).await.unwrap();
        assert_eq!(header, json!({"number": hex(n), "real": true}), "header {n} by hash");
    }
    // From H+1, and the genesis: as reth answers.
    let block: Value = module.call("eth_getBlockByHash", (real_hash(H + 1), false)).await.unwrap();
    assert_eq!(block["number"], hex(H + 1));
    let genesis: Value = module.call("eth_getBlockByHash", (real_hash(0), false)).await.unwrap();
    assert_eq!(genesis["number"], hex(0));
}

/// Section 7, logs by block hash: a block below H+1 has no receipts, and
/// reth would fail on its missing body. `eth_getLogs` answers `[]` without
/// reaching reth; `eth_newFilter` is pointed at H (receipts stored empty) so
/// its polls answer `[]`. Unknown hashes and blocks from H+1 go on as sent.
#[tokio::test]
async fn logs_by_hash_below_the_snapshot_are_empty() {
    let gate = gate();
    for n in [HEADERS_FROM, H - 1, H] {
        let filter = json!({"blockHash": real_hash(n), "address": "0x0000000000000000000000000000000000000001"});
        assert_eq!(check(&gate, "eth_getLogs", vec![filter.clone()]).0, Decision::Empty, "getLogs at {n}");
        let (decision, params) = check(&gate, "eth_newFilter", vec![filter]);
        assert_eq!(decision, Decision::Forward, "newFilter at {n}");
        assert_eq!(params[0]["blockHash"], json!(real_hash(H)), "newFilter at {n} points at H");
        assert_eq!(params[0]["address"], json!("0x0000000000000000000000000000000000000001"));
    }
    for hash in [real_hash(H + 1), real_hash(0), B256::ZERO, B256::repeat_byte(0x77)] {
        let filter = json!({"blockHash": hash});
        let (decision, params) = check(&gate, "eth_getLogs", vec![filter.clone()]);
        assert_eq!((decision, params[0].clone()), (Decision::Forward, filter.clone()), "{hash}");
        let (decision, params) = check(&gate, "eth_newFilter", vec![filter.clone()]);
        assert_eq!((decision, params[0].clone()), (Decision::Forward, filter), "{hash}");
    }
    // Through the module: `[]`, reth's handler never called.
    let calls = Arc::new(AtomicUsize::new(0));
    let module = gated_module(Arc::new(gate), &inner_methods(calls.clone()));
    let logs: Value = module.call("eth_getLogs", [json!({"blockHash": real_hash(H - 1)})]).await.unwrap();
    assert_eq!((logs, calls.load(Ordering::Relaxed)), (json!([]), 0));
}

/// [`FakeChain::snapshot`] whose hash of H is `head_hash` (`None`: not held).
struct HeadUnknown(FakeChain, Option<B256>);

impl ChainLookup for HeadUnknown {
    fn block_hash(&self, number: u64) -> Option<B256> {
        if number == H {
            self.1
        } else {
            self.0.block_hash(number)
        }
    }

    fn block_number(&self, hash: B256) -> Option<u64> {
        self.0.block_number(hash).filter(|n| *n != H)
    }

    fn best_number(&self) -> Option<u64> {
        self.0.best_number()
    }

    fn first_body_above_genesis(&self) -> Option<u64> {
        self.0.first_body_above_genesis()
    }
}

/// `eth_newFilter` by the hash of a block below H+1 when H's hash cannot be
/// resolved (not held, or a zero hash): there is no block to point the filter
/// at, so it is refused (-32010) before reth's handler, never answered `[]`
/// (a filter id is expected). `eth_getLogs` still answers `[]`.
#[tokio::test]
async fn a_filter_below_the_snapshot_without_h_is_refused() {
    for head_hash in [None, Some(B256::ZERO)] {
        let lookup = Arc::new(HeadUnknown(FakeChain::snapshot(), head_hash));
        let gate = SnapshotGate::with_bounds(lookup, Some(SnapshotBounds { head: H, headers_from: HEADERS_FROM }), None);
        let filter = json!({"blockHash": real_hash(H - 1)});
        let (decision, params) = check(&gate, "eth_newFilter", vec![filter.clone()]);
        assert_refused(&decision, H - 1);
        assert_eq!(params[0], filter, "{head_hash:?}: the filter is left as sent");
        assert_eq!(check(&gate, "eth_getLogs", vec![filter.clone()]).0, Decision::Empty, "{head_hash:?}");

        let calls = Arc::new(AtomicUsize::new(0));
        let module = gated_module(Arc::new(gate), &inner_methods(calls.clone()));
        let err = module.call::<_, Value>("eth_newFilter", [filter]).await.unwrap_err();
        assert!(matches!(err, MethodsError::JsonRpc(ref e) if e.code() == BELOW_SNAPSHOT_CODE), "{head_hash:?}: {err:?}");
        assert_eq!(calls.load(Ordering::Relaxed), 0, "{head_hash:?}: reth's handler not called");
    }
}

/// Section 7, named parameters: a gated method called with a JSON object
/// would carry its block past the gate. On a snapshot node it is refused
/// (-32602) before reth's handler runs; a genesis-synced node forwards it.
#[tokio::test]
async fn named_parameters_never_pass_the_gate() {
    let calls = Arc::new(AtomicUsize::new(0));
    let module = gated_module(Arc::new(gate()), &inner_methods(calls.clone()));
    let mut named = jsonrpsee::core::params::ObjectParams::new();
    named.insert("block", hex(5)).unwrap();
    named.insert("full", false).unwrap();
    for method in ["eth_getBlockByNumber", "eth_getHeaderByNumber", "debug_getRawHeader", "eth_getBalance", "eth_getLogs"] {
        let err = module.call::<_, Value>(method, named.clone()).await.unwrap_err();
        let MethodsError::JsonRpc(err) = err else { panic!("{method}: {err:?}") };
        assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE, "{method}");
    }
    assert_eq!(calls.load(Ordering::Relaxed), 0, "no named call reached a handler");
    let genesis = Arc::new(SnapshotGate::new(Arc::new(FakeChain::genesis_synced()), None));
    let module = gated_module(genesis, &inner_methods(calls.clone()));
    let out: Value = module.call("eth_getBlockByNumber", named).await.unwrap();
    assert_eq!(out, json!({"echo": {"block": "0x5", "full": false}}));
}

/// Section 7, transactions by hash: they are not in the gate's table, and
/// need not be. A snapshot datadir holds no transaction and no receipt below
/// H+1, so reth finds none: `eth_getTransactionByHash` and
/// `eth_getTransactionReceipt` answer `null`, and `debug_traceTransaction`
/// answers reth's unknown-transaction error (-32000 "transaction not found",
/// `EthApiError::TracingTransactionNotFound`), as for any unknown hash.
#[test]
fn transactions_below_the_snapshot_are_unknown() {
    use reth_provider::{
        test_utils::create_test_provider_factory, BlockBodyIndicesProvider, DatabaseProviderFactory,
        ReceiptProvider, TransactionsProvider,
    };
    for method in ["eth_getTransactionByHash", "eth_getTransactionReceipt", "debug_traceTransaction"] {
        assert!(rule(method).is_none(), "{method} reaches reth unchanged");
    }
    let factory = create_test_provider_factory();
    reth_db_common::init::init_genesis(&factory).unwrap();
    let head = 300u64;
    let sealed = reth_primitives_traits::SealedHeader::seal_slow(alloy_consensus::Header { number: head, ..Default::default() });
    {
        let provider_rw = factory.database_provider_rw().unwrap();
        reth_cli_commands::init_state::without_evm::setup_without_evm(&provider_rw, sealed, |number| {
            alloy_consensus::Header { number, ..Default::default() }
        })
        .unwrap();
        reth_provider::StaticFileWriter::commit(&reth_provider::StaticFileProviderFactory::static_file_provider(&provider_rw)).unwrap();
        reth_provider::DBProvider::commit(provider_rw).unwrap();
    }
    let provider = factory.provider().unwrap();
    assert_eq!(provider.transaction_by_id(0).unwrap(), None, "no transaction is stored at all");
    for hash in [B256::ZERO, B256::repeat_byte(0x55)] {
        assert_eq!(provider.transaction_by_hash(hash).unwrap(), None);
        assert_eq!(provider.receipt_by_hash(hash).unwrap(), None);
    }
    assert_eq!(provider.block_body_indices(head).unwrap().map(|b| b.tx_count), Some(0), "H's body is empty");
}
