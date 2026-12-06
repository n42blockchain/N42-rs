// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! n42-26's shared vector "Profile 1 has no precompile at 0x0302"
//! (`testdata/p1_no_0302_vectors.json`, a byte-exact copy; SHA-256 in
//! `testdata/SHA256SUMS`), run against this node's Profile-1 path.
//!
//! One block on gov5's standard genesis (chain 1144, amsterdamTime 0) plus
//! the vector's `allocAdditions` (the V3 sender and five caller / probe
//! contracts). Fourteen transactions: CALL, STATICCALL, DELEGATECALL, a value
//! transfer, an access-list call, BALANCE and EXTCODEHASH, each against
//! 0x0302 and against the control 0x0101. On Profile 1, 0x0302 is an ordinary
//! empty account, so each 0x0302 transaction must equal its 0x0101 twin.
//!
//! The chain is V1's `genesis_8s.json` (the standard genesis's execution
//! fields, see `profile1_vectors`); the genesis QMDB root is checked against
//! the vector's. The block runs through `N42EvmConfig`'s executor per
//! transaction (to read return data and the EIP-8037 gas split) and through
//! the stock import (`Executor::execute`); both must agree. The QMDB root
//! comes from the node's root phase (`sorted_operations_from_execution` under
//! `system_caller_leaf_at`), the receipts root from `gov5_receipt_root_bloom`.
//!
//! Compared: per transaction status, gasUsed, cumulativeGasUsed, execution
//! and state gas, logs and return data; the twin equality; the block's
//! gasUsed; the withdrawals; the receipts root; the QMDB write set; the QMDB
//! state root; the listed post-state accounts (balance, nonce, codeHash,
//! storage).

use crate::{
    hotstuff_consensus::gov5_receipt_root_bloom,
    profile1_vectors::{b256, block_of, chain, config, decode, genesis_state, hex, rewards, u64_of},
};
use alloy_primitives::{Address, Bytes, B256, U256};
use sha2::Digest as _;
use reth_evm::{
    execute::{BlockExecutor as _, Executor as _},
    ConfigureEvm as _,
};
use serde_json::Value;
use std::{path::PathBuf, sync::OnceLock};

/// The vector file's SHA-256 (n42-26's published copy).
const VECTOR_SHA256: &str = "511f2efee8670bd666fb2762bb3482fccbc02fc9edaec84ce6df0ccdfb12410d";

fn raw_vector() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/p1_no_0302_vectors.json");
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn vector() -> &'static Value {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| serde_json::from_slice(&raw_vector()).expect("vector json"))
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
#[derive(Debug, Clone, PartialEq, Eq)]
struct TxOutcome {
    status: bool,
    gas_used: u64,
    execution_gas: u64,
    state_gas: u64,
    output: Bytes,
    logs: Vec<Log>,
}

/// The block on this node, and every difference from the vector.
#[derive(Debug)]
struct Run {
    /// Per transaction: name and its differences.
    txs: Vec<(String, Vec<String>)>,
    /// Block-level differences, by field.
    block: Vec<(&'static str, Vec<String>)>,
}

fn run() -> &'static Run {
    static RUN: OnceLock<Run> = OnceLock::new();
    RUN.get_or_init(execute)
}

fn execute() -> Run {
    let v = vector();
    let spec = chain(&v["allocAdditions"]);
    let c = config(&spec);
    let header = &v["header"];
    let mut block_diffs: Vec<(&'static str, Vec<String>)> = Vec::new();

    // Genesis QMDB root over the standard genesis plus allocAdditions.
    let genesis_hash = b256(&header["parentHash"]);
    assert_eq!(genesis_hash, b256(&v["genesis"]["genesisHash"]), "the header names the vector's genesis");
    let alloc = n42_qmdb_reth::changes_from_alloc(&spec.genesis.alloc);
    let mut forest = n42_qmdb_state::QmdbForest::genesis(genesis_hash, &alloc).expect("the genesis forest");
    let genesis_root = forest.root();
    let theirs = b256(&v["genesis"]["genesisQmdbStateRoot"]);
    block_diffs.push((
        "genesisQmdbStateRoot",
        (genesis_root != theirs).then(|| format!("ours {genesis_root} 26 {theirs}")).into_iter().collect(),
    ));

    // Withdrawals: this node's A8 rewards against the vector's.
    let ours_w = rewards(&spec, header["coinbase"].as_str().expect("coinbase").parse().expect("coinbase"));
    let theirs_w: Vec<(u64, u64, Address, u64)> = v["withdrawals"]
        .as_array()
        .expect("withdrawals")
        .iter()
        .map(|w| {
            (
                u64_of(&w["index"]),
                u64_of(&w["validatorIndex"]),
                w["address"].as_str().expect("address").parse().expect("address"),
                u64_of(&w["amountGwei"]),
            )
        })
        .collect();
    let ours_w: Vec<_> = ours_w.iter().map(|w| (w.index, w.validator_index, w.address, w.amount)).collect();
    block_diffs.push((
        "withdrawals",
        (ours_w != theirs_w).then(|| format!("ours {ours_w:?} 26 {theirs_w:?}")).into_iter().collect(),
    ));

    let expected_txs = v["transactions"].as_array().expect("transactions");
    let txs = expected_txs.iter().map(|tx| decode(&hex(&tx["raw"])).expect("a transaction decodes")).collect();
    let block = block_of(&spec, header, txs).expect("the block");

    // Per transaction, through the block executor.
    let mut ex = c.executor_for_block(genesis_state(&spec), block.sealed_block()).expect("an executor");
    ex.apply_pre_execution_changes().expect("pre-execution");
    let mut outcomes = Vec::new();
    for tx in block.transactions_recovered() {
        let mut got = None;
        ex.execute_transaction_with_commit_condition(tx, |r, _| {
            got = Some(TxOutcome {
                status: r.is_success(),
                gas_used: r.tx_gas_used(),
                execution_gas: r.execution_gas_spent(),
                state_gas: r.state_gas_spent(),
                output: r.output.clone(),
                logs: r.logs.iter().map(|l| (l.address, l.data.topics().to_vec(), l.data.data.to_vec())).collect(),
            });
            reth_evm::CommitChanges::Yes
        })
        .expect("the transaction executes");
        outcomes.push(got.expect("a result"));
    }
    let output = ex.finish().expect("the block finishes");

    // The stock import must come to the same block.
    let import = c.executor(genesis_state(&spec)).execute(&block).expect("the import executes the block");
    assert_eq!(import.result.receipts, output.result.receipts, "the import path's receipts");
    assert_eq!(import.state, output.state, "the import path's state");

    let receipts = &output.result.receipts;
    assert_eq!(receipts.len(), expected_txs.len(), "one receipt per transaction");
    let mut tx_diffs = Vec::new();
    for (j, ((tx, receipt), ours)) in expected_txs.iter().zip(receipts).zip(&outcomes).enumerate() {
        let name = tx["name"].as_str().expect("name").to_owned();
        let e = &tx["expected"];
        let mut d = Vec::new();
        assert_eq!(u64_of(&tx["index"]), j as u64, "{name}: index");
        let hash = *block.body().transactions[j].hash();
        if hash != b256(&tx["hash"]) {
            d.push(format!("hash ours {hash} 26 {}", b256(&tx["hash"])));
        }
        let mut cmp = |field: &str, ours: String, theirs: String| {
            if ours != theirs {
                d.push(format!("{field} ours {ours} 26 {theirs}"));
            }
        };
        cmp("status", (receipt.success as u8).to_string(), u64_of(&e["status"]).to_string());
        cmp("status(result)", (ours.status as u8).to_string(), u64_of(&e["status"]).to_string());
        cmp("gasUsed", ours.gas_used.to_string(), u64_of(&e["gasUsed"]).to_string());
        cmp("cumulativeGasUsed", receipt.cumulative_gas_used.to_string(), u64_of(&e["cumulativeGasUsed"]).to_string());
        cmp("executionGas", ours.execution_gas.to_string(), u64_of(&e["executionGas"]).to_string());
        cmp("stateGas", ours.state_gas.to_string(), u64_of(&e["stateGas"]).to_string());
        cmp("returnData", ours.output.to_string(), Bytes::from(hex(&e["returnData"])).to_string());
        let theirs_logs: Vec<Log> = e["logs"].as_array().expect("logs").iter().map(expected_log).collect();
        let receipt_logs: Vec<Log> =
            receipt.logs.iter().map(|l| (l.address, l.data.topics().to_vec(), l.data.data.to_vec())).collect();
        cmp("logs", format!("{receipt_logs:?}"), format!("{theirs_logs:?}"));
        cmp("logs(result)", format!("{:?}", ours.logs), format!("{theirs_logs:?}"));
        tx_diffs.push((name, d));
    }

    // Twins: each 0x0302 transaction equals its 0x0101 twin (ours and the
    // vector's own), except the value-transfer log's recipient topic.
    let half = expected_txs.len() / 2;
    let mut twin = Vec::new();
    for i in 0..half {
        let (a, b) = (&outcomes[i], &outcomes[i + half]);
        let strip = |o: &TxOutcome| TxOutcome { logs: o.logs.iter().map(|(a, t, d)| (*a, t[..t.len().min(2)].to_vec(), d.clone())).collect(), ..o.clone() };
        if strip(a) != strip(b) {
            twin.push(format!("ours {}: {a:?} vs {b:?}", tx_diffs[i].0));
        }
        let (ea, eb) = (&expected_txs[i]["expected"], &expected_txs[i + half]["expected"]);
        for field in ["status", "gasUsed", "executionGas", "stateGas", "returnData"] {
            assert_eq!(ea[field], eb[field], "the vector's own twins differ in {field} at {i}");
        }
    }
    block_diffs.push(("twins", twin));

    // Block gasUsed.
    let gas = output.result.gas_used;
    let theirs_gas = u64_of(&v["gasUsed"]);
    block_diffs.push(("gasUsed", (gas != theirs_gas).then(|| format!("ours {gas} 26 {theirs_gas}")).into_iter().collect()));

    // Receipts root (B7, flat P1).
    let (receipts_root, _) = gov5_receipt_root_bloom(receipts);
    let theirs = b256(&v["receiptsRoot"]);
    block_diffs.push((
        "receiptsRoot",
        (receipts_root != theirs).then(|| format!("ours {receipts_root} 26 {theirs}")).into_iter().collect(),
    ));

    // QMDB write set and root.
    let leaf = n42_qmdb_reth::system_caller_leaf_at(&*spec, block.header().timestamp);
    let ops = n42_qmdb_reth::sorted_operations_from_execution(&output.state, leaf);
    let mut ours_ops: Vec<(B256, Option<Vec<u8>>)> =
        ops.to_operations().into_iter().map(|op| (B256::from(op.key), op.value)).collect();
    ours_ops.sort();
    let mut theirs_ops: Vec<(B256, Option<Vec<u8>>)> = v["qmdbWrites"]
        .as_array()
        .expect("qmdbWrites")
        .iter()
        .map(|w| (b256(&w["key"]), w.get("value").filter(|x| !x.is_null()).map(hex)))
        .collect();
    theirs_ops.sort();
    let mut writes = Vec::new();
    for op in ours_ops.iter().filter(|op| !theirs_ops.contains(op)) {
        writes.push(format!("only ours {} {:?}", op.0, op.1.as_ref().map(alloy_primitives::hex::encode_prefixed)));
    }
    for op in theirs_ops.iter().filter(|op| !ours_ops.contains(op)) {
        writes.push(format!("only 26 {} {:?}", op.0, op.1.as_ref().map(alloy_primitives::hex::encode_prefixed)));
    }
    block_diffs.push(("qmdbWrites", writes));
    let prepared = forest.compute_operations(genesis_hash, ops).expect("the block applies");
    let theirs = b256(&v["qmdbStateRoot"]);
    block_diffs.push((
        "qmdbStateRoot",
        (prepared.root != theirs).then(|| format!("ours {} 26 {theirs}", prepared.root)).into_iter().collect(),
    ));

    // Post-state accounts.
    let mut db = genesis_state(&spec);
    crate::profile1_vectors::apply(&mut db, &output.state);
    let mut post = Vec::new();
    for account in v["postState"].as_array().expect("postState") {
        let who: Address = account["address"].as_str().expect("address").parse().expect("address");
        let info = db.cache.accounts.get(&who).cloned().flatten().unwrap_or_default();
        let balance: U256 = account["balanceWei"].as_str().expect("balanceWei").parse().expect("decimal");
        if info.balance != balance {
            post.push(format!("{who}: balance ours {} 26 {balance}", info.balance));
        }
        if info.nonce != u64_of(&account["nonce"]) {
            post.push(format!("{who}: nonce ours {} 26 {}", info.nonce, account["nonce"]));
        }
        if info.code_hash != b256(&account["codeHash"]) {
            post.push(format!("{who}: codeHash ours {} 26 {}", info.code_hash, b256(&account["codeHash"])));
        }
        let ours_storage: std::collections::BTreeMap<U256, U256> = db
            .cache
            .storage
            .get(&who)
            .map(|s| s.slots.iter().filter(|(_, v)| !v.is_zero()).map(|(k, v)| (*k, U256::from(*v))).collect())
            .unwrap_or_default();
        let theirs_storage: std::collections::BTreeMap<U256, U256> = account["storage"]
            .as_object()
            .expect("storage")
            .iter()
            .map(|(k, v)| (U256::from_be_bytes(b256(&Value::String(k.clone())).0), U256::from_be_bytes(b256(v).0)))
            .collect();
        if ours_storage != theirs_storage {
            post.push(format!("{who}: storage ours {ours_storage:?} 26 {theirs_storage:?}"));
        }
    }
    block_diffs.push(("postState", post));

    for (name, d) in &tx_diffs {
        println!("tx {name:24} {}", if d.is_empty() { "PASS" } else { "FAIL" });
        for x in d {
            println!("    {x}");
        }
    }
    for (name, d) in &block_diffs {
        println!("{name:24} {}", if d.is_empty() { "PASS" } else { "FAIL" });
        for x in d {
            println!("    {x}");
        }
    }
    Run { txs: tx_diffs, block: block_diffs }
}

fn assert_block(field: &str) {
    let (_, d) = run().block.iter().find(|(name, _)| *name == field).unwrap_or_else(|| panic!("{field}: not compared"));
    assert!(d.is_empty(), "{field}:\n{}", d.join("\n"));
}

/// The copy is byte-identical to the published vector.
#[test]
fn no_0302_vector_sha256() {
    let digest = sha2::Sha256::digest(raw_vector());
    assert_eq!(alloy_primitives::hex::encode(digest), VECTOR_SHA256);
    assert_eq!(vector()["schema"], "n42-p1-no-0302-vectors-1");
}

/// Every transaction: status, gas (total, cumulative, execution, state),
/// logs and return data.
#[test]
fn no_0302_every_transaction_matches() {
    let run = run();
    assert_eq!(run.txs.len(), 14, "fourteen transactions");
    let bad: Vec<_> =
        run.txs.iter().filter(|(_, d)| !d.is_empty()).map(|(n, d)| format!("{n}: {}", d.join("; "))).collect();
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Each 0x0302 transaction equals its 0x0101 twin.
#[test]
fn no_0302_twins_equal() {
    assert_block("twins");
}

#[test]
fn no_0302_genesis_qmdb_root() {
    assert_block("genesisQmdbStateRoot");
}

#[test]
fn no_0302_withdrawals_and_block_gas() {
    assert_block("withdrawals");
    assert_block("gasUsed");
}

#[test]
fn no_0302_receipts_root() {
    assert_block("receiptsRoot");
}

#[test]
fn no_0302_qmdb_write_set() {
    assert_block("qmdbWrites");
}

#[test]
fn no_0302_qmdb_state_root() {
    assert_block("qmdbStateRoot");
}

#[test]
fn no_0302_post_state() {
    assert_block("postState");
}
