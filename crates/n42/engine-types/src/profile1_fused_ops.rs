// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! gov5's fused-ops-v1 vector (`testdata/fused_ops_vectors.json`, a
//! byte-exact copy; SHA-256 in `testdata/SHA256SUMS`), run against this
//! node's Profile-1 path.
//!
//! gov5 fuses PUSH1/PUSH2 + JUMP/JUMPI into synthetic opcodes 0x0c-0x0f and
//! remaps raw 0x0c-0x0f; the vector pins that none of it is observable. One
//! block on gov5's standard genesis (chain 1144, amsterdamTime 0) plus the
//! vector's `allocAdditions` (36 contracts, the sender, a genesis-delegated
//! EIP-7702 authority): 71 direct calls, 3 CREATE, 1 SetCode and 77 gas
//! sweeps through a driver contract.
//!
//! The chain is V1's `genesis_8s.json` (the standard genesis's execution
//! fields, see `profile1_vectors`); the genesis QMDB root is checked against
//! the vector's. The block runs through `N42EvmConfig`'s executor per
//! transaction (return data, created address) and through the stock import;
//! both must agree. The block is also put through Profile 1's includability
//! check (`p1_includability::check_executed`), so a transaction the chain
//! would not include is reported rather than silently executed.
//!
//! Compared: per transaction hash, status, gasUsed, cumulativeGasUsed, return
//! data, contract address and logs; every decoded sweep point (the driver's
//! storage); block gasUsed; the receipts root; the full QMDB write set; the
//! QMDB state root.

use crate::{
    hotstuff_consensus::gov5_receipt_root_bloom,
    p1_includability::{check_executed, BlockContext, EXECUTION_GAS_CAP},
    profile1_v10::base64,
    profile1_vectors::{b256, block_of, chain, config, decode, genesis_state, hex, u64_of},
};
use alloy_consensus::Transaction as _;
use alloy_primitives::{Address, Bytes, B256, U256};
use reth_evm::{
    execute::{BlockExecutor as _, Executor as _},
    ConfigureEvm as _,
};
use serde_json::Value;
use sha2::Digest as _;
use std::{collections::BTreeMap, path::PathBuf, sync::OnceLock};

/// The vector file's SHA-256 (gov5's published copy).
const VECTOR_SHA256: &str = "6e3e685b41792713ad8f1cd776113518724cabd9cab9db3c0c65fb34ba4e40da";

fn raw_vector() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/fused_ops_vectors.json");
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn vector() -> &'static Value {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| serde_json::from_slice(&raw_vector()).expect("vector json"))
}

/// `allocAdditions` with gov5's base64 `code` turned into genesis hex.
fn alloc_additions(v: &Value) -> Value {
    let mut additions = v["allocAdditions"].clone();
    for account in additions.as_object_mut().expect("allocAdditions").values_mut() {
        if let Some(code) = account.get("code").and_then(Value::as_str) {
            let bytes = if code.starts_with("0x") { alloy_primitives::hex::decode(code).expect("hex") } else { base64(code) };
            account["code"] = Value::String(alloy_primitives::hex::encode_prefixed(bytes));
        }
    }
    additions
}

/// One log: address, topics, data.
type Log = (Address, Vec<B256>, Vec<u8>);

fn expected_log(log: &Value) -> Log {
    (
        log["address"].as_str().expect("address").parse().expect("address"),
        log["topics"].as_array().expect("topics").iter().map(b256).collect(),
        hex(&log["data"]),
    )
}

/// What one transaction came to on this node.
#[derive(Debug, Clone)]
struct TxOutcome {
    status: bool,
    gas_used: u64,
    output: Bytes,
    created: Option<Address>,
}

/// The block on this node, and every difference from the vector.
#[derive(Debug)]
struct Run {
    /// Per transaction: kind, name and its differences.
    txs: Vec<(String, String, Vec<String>)>,
    /// Block-level differences, by field.
    block: Vec<(&'static str, Vec<String>)>,
    /// Profile 1's includability verdict on the block as given.
    verdict: Result<(), crate::p1_includability::Refusal>,
    /// Transactions whose contractAddress needed the receipt mapping.
    mapped_created: Vec<String>,
}

fn run() -> &'static Run {
    static RUN: OnceLock<Run> = OnceLock::new();
    RUN.get_or_init(execute)
}

fn one(diff: bool, text: impl FnOnce() -> String) -> Vec<String> {
    if diff {
        vec![text()]
    } else {
        Vec::new()
    }
}

fn execute() -> Run {
    let v = vector();
    let spec = chain(&alloc_additions(v));
    let c = config(&spec);
    let header = &v["header"];
    let mut block_diffs: Vec<(&'static str, Vec<String>)> = Vec::new();

    // Genesis QMDB root over the standard genesis plus allocAdditions.
    let genesis_hash = b256(&header["parentHash"]);
    let alloc = n42_qmdb_reth::changes_from_alloc(&spec.genesis.alloc);
    let mut forest = n42_qmdb_state::QmdbForest::genesis(genesis_hash, &alloc).expect("the genesis forest");
    let genesis_root = forest.root();
    let theirs = b256(&v["genesis"]["genesisQmdbStateRoot"]);
    block_diffs.push(("genesisQmdbStateRoot", one(genesis_root != theirs, || format!("ours {genesis_root} gov5 {theirs}"))));

    let expected_txs = v["transactions"].as_array().expect("transactions");
    let txs = expected_txs.iter().map(|tx| decode(&hex(&tx["raw"])).expect("a transaction decodes")).collect();
    let block = block_of(&spec, header, txs).expect("the block");

    // Per transaction, through the block executor.
    let mut ex = c.executor_for_block(genesis_state(&spec), block.sealed_block()).expect("an executor");
    ex.apply_pre_execution_changes().expect("pre-execution");
    let mut outcomes = Vec::new();
    for (j, tx) in block.transactions_recovered().enumerate() {
        let mut got = None;
        ex.execute_transaction_with_commit_condition(tx, |r, _| {
            got = Some(TxOutcome {
                status: r.is_success(),
                gas_used: r.tx_gas_used(),
                output: r.output.clone(),
                created: r.created_address,
            });
            reth_evm::CommitChanges::Yes
        })
        .unwrap_or_else(|e| panic!("transaction {j} ({}): execution refused: {e}", expected_txs[j]["name"]));
        outcomes.push(got.expect("a result"));
    }
    let output = ex.finish().expect("the block finishes");

    // The stock import must come to the same block.
    let import = c.executor(genesis_state(&spec)).execute(&block).expect("the import executes the block");
    assert_eq!(import.result.receipts, output.result.receipts, "the import path's receipts");
    assert_eq!(import.state, output.state, "the import path's state");

    // Profile-1 includability: the 2^24 cap on each transaction's gas limit
    // and the includability check over the executed block.
    let mut includable = Vec::new();
    for (j, tx) in block.body().transactions.iter().enumerate() {
        if tx.gas_limit() > EXECUTION_GAS_CAP {
            includable.push(format!("tx {j} ({}): gas limit {} > 2^24", expected_txs[j]["name"], tx.gas_limit()));
        }
    }
    let ctx = BlockContext {
        chain_id: 1144,
        amsterdam: true,
        base_fee: u64_of(&header["baseFeePerGas"]),
        gas_limit: u64_of(&header["gasLimit"]),
    };
    // The vote's verdict on the block as given (block_gas is a vote rule,
    // not an import rule), then with the block-level gas bound lifted, so a
    // per-transaction refusal behind it would show.
    let verdict = check_executed(ctx, &block.body().transactions, block.senders(), &output.state);
    println!("includability verdict: {}", verdict.as_ref().map_or_else(ToString::to_string, |()| "includable".to_owned()));
    let lifted = BlockContext { gas_limit: u64::MAX, ..ctx };
    if let Err(refusal) = check_executed(lifted, &block.body().transactions, block.senders(), &output.state) {
        let name = refusal.index.map(|i| expected_txs[i]["name"].to_string()).unwrap_or_default();
        includable.push(format!("refused with the block gas bound lifted: {refusal} {name}"));
    }
    let declared: u64 = block.body().transactions.iter().map(|tx| tx.gas_limit()).sum();
    let max = block.body().transactions.iter().map(|tx| tx.gas_limit()).max().unwrap_or_default();
    println!("declared gas limits: sum {declared}, largest {max}; block gas limit {}", ctx.gas_limit);
    block_diffs.push(("includability", includable));

    let receipts = &output.result.receipts;
    assert_eq!(receipts.len(), expected_txs.len(), "one receipt per transaction");
    let mut tx_diffs = Vec::new();
    let mut mapped_created = Vec::new();
    for (j, ((tx, receipt), ours)) in expected_txs.iter().zip(receipts).zip(&outcomes).enumerate() {
        let name = tx["name"].as_str().expect("name").to_owned();
        let kind = tx["kind"].as_str().expect("kind").to_owned();
        let e = &tx["expected"];
        let mut d = Vec::new();
        assert_eq!(u64_of(&tx["index"]), j as u64, "{name}: index");
        let hash = *block.body().transactions[j].hash();
        let mut cmp = |field: &str, ours: String, theirs: String| {
            if ours != theirs {
                d.push(format!("{field} ours {ours} gov5 {theirs}"));
            }
        };
        cmp("hash", hash.to_string(), b256(&tx["hash"]).to_string());
        cmp("status", (receipt.success as u8).to_string(), u64_of(&e["status"]).to_string());
        cmp("status(result)", (ours.status as u8).to_string(), u64_of(&e["status"]).to_string());
        cmp("gasUsed", ours.gas_used.to_string(), u64_of(&e["gasUsed"]).to_string());
        cmp("cumulativeGasUsed", receipt.cumulative_gas_used.to_string(), u64_of(&e["cumulativeGasUsed"]).to_string());
        cmp("returnData", ours.output.to_string(), Bytes::from(hex(&e["returnData"])).to_string());
        let theirs_created: Option<Address> = e
            .get("contractAddress")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| s.parse().expect("contractAddress"))
            .filter(|a: &Address| !a.is_zero());
        // gov5's contractAddress has receipt / RPC semantics: a creation
        // transaction names sender.create(nonce) whether or not it succeeded,
        // where evm2 reports a created address only on success. Map ours the
        // same way, and require evm2's address to be that one on success.
        let sealed = &block.body().transactions[j];
        let receipt_created = sealed.kind().is_create().then(|| block.senders()[j].create(sealed.nonce()));
        if ours.status {
            cmp("createdAddress(evm2 vs sender.create(nonce))", format!("{:?}", ours.created), format!("{receipt_created:?}"));
        }
        if !ours.status && receipt_created.is_some() {
            mapped_created.push(format!("tx {j} {name}: failed creation, evm2 None, receipt {receipt_created:?}"));
        }
        cmp("contractAddress", format!("{receipt_created:?}"), format!("{theirs_created:?}"));
        let theirs_logs: Vec<Log> = e["logs"].as_array().expect("logs").iter().map(expected_log).collect();
        let receipt_logs: Vec<Log> =
            receipt.logs.iter().map(|l| (l.address, l.data.topics().to_vec(), l.data.data.to_vec())).collect();
        cmp("logs", format!("{receipt_logs:?}"), format!("{theirs_logs:?}"));
        tx_diffs.push((kind, name, d));
    }

    // Block gasUsed.
    let gas = output.result.gas_used;
    let theirs_gas = u64_of(&v["gasUsed"]);
    block_diffs.push(("gasUsed", one(gas != theirs_gas, || format!("ours {gas} gov5 {theirs_gas}"))));

    // Receipts root (B7, flat P1).
    let (receipts_root, _) = gov5_receipt_root_bloom(receipts);
    let theirs = b256(&v["receiptsRoot"]);
    block_diffs.push(("receiptsRoot", one(receipts_root != theirs, || format!("ours {receipts_root} gov5 {theirs}"))));

    // Sweep points, decoded from the driver's storage.
    let drivers: Vec<Address> = expected_txs
        .iter()
        .filter(|tx| tx["kind"] == "SWEEP")
        .map(|tx| tx["target"].as_str().expect("target").parse().expect("target"))
        .collect();
    let mut sweep = Vec::new();
    let points = v["sweepPoints"].as_array().expect("sweepPoints");
    for point in points {
        let (tag, g) = (u64_of(&point["tag"]), u64_of(&point["g"]));
        let slot = U256::from(tag) << 32 | U256::from(g);
        let value = drivers
            .iter()
            .find_map(|d| output.state.state.get(d).and_then(|a| a.storage.get(&slot)).map(|s| s.present_value))
            .unwrap_or_default();
        let bytes = value.to_be_bytes::<32>();
        let success = bytes[0] != 0;
        let consumed = u64::from_be_bytes([0, bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]);
        let low = alloy_primitives::hex::encode(&bytes[8..]);
        let want = (
            point["success"].as_bool().expect("success"),
            u64_of(&point["gasConsumed"]),
            point["returnDataKeccakLow192"].as_str().expect("low192").to_owned(),
        );
        if (success, consumed, low.clone()) != want {
            sweep.push(format!("tag {tag} g {g}: ours ({success}, {consumed}, {low}) gov5 {want:?}"));
        }
    }
    block_diffs.push(("sweepPoints", sweep));

    // QMDB write set and root.
    let leaf = n42_qmdb_reth::system_caller_leaf_at(&*spec, block.header().timestamp);
    let ops = n42_qmdb_reth::sorted_operations_from_execution(&output.state, leaf);
    let ours_ops: BTreeMap<B256, Option<Vec<u8>>> =
        ops.to_operations().into_iter().map(|op| (B256::from(op.key), op.value)).collect();
    let theirs_ops: BTreeMap<B256, Option<Vec<u8>>> = v["qmdbWrites"]
        .as_array()
        .expect("qmdbWrites")
        .iter()
        .map(|w| {
            let value = hex(&w["value"]);
            (b256(&w["key"]), (!value.is_empty()).then_some(value))
        })
        .collect();
    let show = |op: &Option<Vec<u8>>| op.as_ref().map_or("delete".to_owned(), alloy_primitives::hex::encode_prefixed);
    let mut writes = Vec::new();
    for (key, value) in &ours_ops {
        match theirs_ops.get(key) {
            Some(theirs) if theirs == value => {}
            Some(theirs) => writes.push(format!("{key}: ours {} gov5 {}", show(value), show(theirs))),
            None => writes.push(format!("{key}: only ours {}", show(value))),
        }
    }
    for (key, value) in theirs_ops.iter().filter(|(k, _)| !ours_ops.contains_key(*k)) {
        writes.push(format!("{key}: only gov5 {}", show(value)));
    }
    block_diffs.push(("qmdbWrites", writes));
    let prepared = forest.compute_operations(genesis_hash, ops).expect("the block applies");
    let theirs = b256(&v["qmdbStateRoot"]);
    block_diffs.push(("qmdbStateRoot", one(prepared.root != theirs, || format!("ours {} gov5 {theirs}", prepared.root))));

    // Report per group (transaction kind), then the block.
    let mut groups: BTreeMap<&str, (usize, Vec<String>)> = BTreeMap::new();
    for (kind, name, d) in &tx_diffs {
        let group = groups.entry(kind.as_str()).or_default();
        group.0 += 1;
        if let Some(first) = d.first() {
            group.1.push(format!("{name}: {first} ({} fields differ)", d.len()));
        }
    }
    for (kind, (n, bad)) in &groups {
        println!("group {kind:10} {n:3} txs {}", if bad.is_empty() { "PASS" } else { "FAIL" });
        for x in bad {
            println!("    {x}");
        }
    }
    for (name, d) in &block_diffs {
        println!("{name:24} {} {}", if d.is_empty() { "PASS" } else { "FAIL" }, if d.len() > 1 { format!("({})", d.len()) } else { String::new() });
        for x in d.iter().take(20) {
            println!("    {x}");
        }
    }
    println!("sweep points compared: {}; QMDB writes ours {} gov5 {}", points.len(), ours_ops.len(), theirs_ops.len());
    Run { txs: tx_diffs, block: block_diffs, verdict, mapped_created }
}

fn assert_block(field: &str) {
    let (_, d) = run().block.iter().find(|(name, _)| *name == field).unwrap_or_else(|| panic!("{field}: not compared"));
    assert!(d.is_empty(), "{field}:\n{}", d.iter().take(20).cloned().collect::<Vec<_>>().join("\n"));
}

/// The copy is byte-identical to the published vector, and its shape is the
/// README's.
#[test]
fn fused_ops_vector_sha256() {
    let digest = sha2::Sha256::digest(raw_vector());
    assert_eq!(alloy_primitives::hex::encode(digest), VECTOR_SHA256);
    let v = vector();
    assert_eq!(v["schema"], "n42-p1-fused-ops-vectors-1");
    assert_eq!(v["contracts"].as_array().map(Vec::len), Some(36));
    assert_eq!(v["transactions"].as_array().map(Vec::len), Some(152));
    assert_eq!(v["qmdbWrites"].as_array().map(Vec::len), Some(2799));
}

/// Every transaction: hash, status, gas, return data, created address, logs.
#[test]
fn fused_ops_every_transaction_matches() {
    let run = run();
    assert_eq!(run.txs.len(), 152, "every transaction ran");
    let bad: Vec<_> = run
        .txs
        .iter()
        .filter(|(_, _, d)| !d.is_empty())
        .map(|(_, n, d)| format!("{n}: {}", d.join("; ")))
        .collect();
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Profile 1's includability (the vote's check, not import): the block as
/// given declares 1,262,100,000 gas against a 480,000,000 limit, so the vote
/// refuses it with `block_gas`; it still imports (block_gas is not an import
/// rule). With that bound lifted, no transaction is refused, and none
/// declares more than 2^24 gas.
#[test]
fn fused_ops_includability_on_profile1() {
    let run = run();
    let refusal = run.verdict.as_ref().expect_err("the vote refuses the block");
    assert_eq!((refusal.check, refusal.index), ("block_gas", None), "{refusal}");
    assert_block("includability");
}

/// Only failed creations need the receipt mapping of contractAddress.
#[test]
fn fused_ops_contract_address_mapping() {
    println!("{}", run().mapped_created.join("\n"));
    assert_eq!(run().mapped_created.len(), 1, "{:?}", run().mapped_created);
}

#[test]
fn fused_ops_genesis_qmdb_root() {
    assert_block("genesisQmdbStateRoot");
}

#[test]
fn fused_ops_block_gas() {
    assert_block("gasUsed");
}

#[test]
fn fused_ops_receipts_root() {
    assert_block("receiptsRoot");
}

#[test]
fn fused_ops_sweep_points() {
    assert_block("sweepPoints");
}

#[test]
fn fused_ops_qmdb_write_set() {
    assert_block("qmdbWrites");
}

#[test]
fn fused_ops_qmdb_state_root() {
    assert_block("qmdbStateRoot");
}
