// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! gov5's cross-client corpus "ecrecover across account code states"
//! (`docs/DIFFERENTIAL_CORPUS.md` at gov5 aa17556c9; byte-exact copies under
//! `testdata/corpus/ecrecover-state`, SHA-256 in `testdata/SHA256SUMS`), run
//! against this node's Profile-1 execution.
//!
//! `vectors.json`: each cell is a direct CALL of the ecrecover precompile
//! (0x01) through the Profile-1 block executor
//! ([`crate::p1_precompile_suites::run_vector`]): output and the 3000 gas the
//! precompile charges, plus the same call with exactly 3000 (succeeds) and
//! 2999 (fails).
//!
//! `block-fixture.json`: one Profile-1 block (chain 4242, every fork through
//! Amsterdam at 0) on the fixture's own genesis, executed per transaction
//! through `N42EvmConfig`'s block executor and through the stock import; the
//! QMDB root from the node's root phase, the receipts root from
//! `gov5_receipt_root_bloom`. Compared: genesis hash and QMDB root, per
//! transaction status / gasUsed / cumulativeGasUsed / logs / return data,
//! the block's gasUsed, the receipts root, the state root and the listed
//! storage; plus the two points the corpus calls out: (a) a call to an EOA
//! delegated to 0x01 pays exactly the baseline's gas and returns nothing (the
//! precompile does not run), (b) a call to an EOA delegated to a contract
//! costs 3000 more than the same contract called directly.

use crate::{
    hotstuff_consensus::gov5_receipt_root_bloom,
    p1_precompile_suites::{p1_chain, run_vector},
    profile1_vectors::{b256, block_of, config, decode, genesis_state, hex, u64_of},
};
use alloy_primitives::{Address, Bytes, B256, U256};
use reth_evm::{
    execute::{BlockExecutor as _, Executor as _},
    ConfigureEvm as _,
};
use serde_json::Value;
use sha2::Digest as _;
use std::{path::PathBuf, sync::Arc};

const VECTORS_SHA256: &str = "33e245b9c131c6e99ce59624be10fa10049e01db0bdc36162ccd022b9cf343af";
const FIXTURE_SHA256: &str = "b558882d5ec2b725df4bd24f2f44b71f54ae178b2e9eb65f0405535d3678162a";

fn raw(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/corpus/ecrecover-state").join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    alloy_primitives::hex::encode(sha2::Sha256::digest(bytes))
}

#[test]
fn ecrecover_state_corpus_sha256() {
    assert_eq!(sha256_hex(&raw("vectors.json")), VECTORS_SHA256);
    assert_eq!(sha256_hex(&raw("block-fixture.json")), FIXTURE_SHA256);
}

/// Every direct-call cell: output and gas through the Profile-1 executor.
#[test]
fn ecrecover_state_vectors() {
    let v: Value = serde_json::from_slice(&raw("vectors.json")).expect("json");
    assert_eq!(v["schema"], "n42-ecrecover-state-2");
    let c = config(&p1_chain(94));
    let cells = v["cells"].as_array().expect("cells");
    let mut failed = Vec::new();
    for cell in cells {
        let id = cell["id"].as_str().expect("id");
        let input = hex(&cell["input"]);
        let want = (hex(&cell["output"]), u64_of(&cell["gas"]));
        match run_vector(&c, 0x01, &input, Some(&want)) {
            Ok(_) => println!("cell {id:24} PASS"),
            Err(e) => {
                println!("cell {id:24} FAIL {e}");
                failed.push(format!("{id}: {e}"));
            }
        }
    }
    println!("vectors: {}/{} cells pass", cells.len() - failed.len(), cells.len());
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// The fixture's genesis through the node's profile-1 genesis checks.
fn fixture_chain(f: &Value) -> Arc<reth_chainspec::ChainSpec> {
    let genesis: alloy_genesis::Genesis = serde_json::from_value(f["genesis"].clone()).expect("a genesis");
    n42_qmdb_reth::chainspec::check_genesis(&genesis).expect("a valid profile-1 genesis");
    assert!(n42_qmdb_reth::profile1::profile1(&genesis).expect("valid").is_some(), "a profile-1 genesis");
    Arc::new(reth_chainspec::ChainSpec::from(genesis))
}

#[derive(Debug)]
struct TxOut {
    status: bool,
    gas_used: u64,
    execution_gas: u64,
    state_gas: u64,
    output: Bytes,
}

#[test]
fn ecrecover_state_block_fixture() {
    let f: Value = serde_json::from_slice(&raw("block-fixture.json")).expect("json");
    assert_eq!(f["schema"], "n42-ecrecover-block-1");
    let spec = fixture_chain(&f);
    let c = config(&spec);
    let header = &f["header"];
    let mut diffs: Vec<String> = Vec::new();
    let mut check = |field: String, ours: String, theirs: String| {
        let ok = ours == theirs;
        println!("{field:40} {} ours {ours} gov5 {theirs}", if ok { "PASS" } else { "FAIL" });
        if !ok {
            diffs.push(format!("{field}: ours {ours} gov5 {theirs}"));
        }
    };

    let genesis_hash = b256(&f["genesisHash"]);
    check("genesisHash".into(), spec.genesis_hash().to_string(), genesis_hash.to_string());
    let alloc = n42_qmdb_reth::changes_from_alloc(&spec.genesis.alloc);
    let mut forest = n42_qmdb_state::QmdbForest::genesis(genesis_hash, &alloc).expect("the genesis forest");
    check("genesisStateRoot".into(), forest.root().to_string(), b256(&f["genesisStateRoot"]).to_string());

    let expected_txs = f["transactions"].as_array().expect("transactions");
    let txs: Vec<_> = expected_txs.iter().map(|tx| decode(&hex(&tx["raw"])).expect("a transaction decodes")).collect();
    let block = block_of(&spec, header, txs).expect("the block");
    assert!(c.glamsterdam_execution_active_at(block.header().timestamp), "Amsterdam rules");

    // Per transaction, through the block executor.
    let mut ex = c.executor_for_block(genesis_state(&spec), block.sealed_block()).expect("an executor");
    ex.apply_pre_execution_changes().expect("pre-execution");
    let mut outs = Vec::new();
    for tx in block.transactions_recovered() {
        let mut got = None;
        ex.execute_transaction_with_commit_condition(tx, |r, _| {
            got = Some(TxOut {
                status: r.is_success(),
                gas_used: r.tx_gas_used(),
                execution_gas: r.execution_gas_spent(),
                state_gas: r.state_gas_spent(),
                output: r.output.clone(),
            });
            reth_evm::CommitChanges::Yes
        })
        .expect("the transaction executes");
        outs.push(got.expect("a result"));
    }
    let output = ex.finish().expect("the block finishes");
    let import = c.executor(genesis_state(&spec)).execute(&block).expect("the import executes the block");
    assert_eq!(import.result.receipts, output.result.receipts, "the import path's receipts");
    assert_eq!(import.state, output.state, "the import path's state");
    assert_eq!(import.result.gas_used, output.result.gas_used, "the import path's block gas");

    let receipts = &output.result.receipts;
    let expected_receipts = f["expectedReceipts"].as_array().expect("expectedReceipts");
    assert_eq!(receipts.len(), expected_receipts.len());
    for (j, ((e, receipt), ours)) in expected_receipts.iter().zip(receipts).zip(&outs).enumerate() {
        let name = e["name"].as_str().expect("name");
        let t = format!("tx{j}");
        println!("{t}: {name}: executionGas {} stateGas {}", ours.execution_gas, ours.state_gas);
        let hash = *block.body().transactions[j].hash();
        check(format!("{t}.hash"), hash.to_string(), b256(&expected_txs[j]["hash"]).to_string());
        check(format!("{t}.status"), (receipt.success as u8).to_string(), u64_of(&e["status"]).to_string());
        check(format!("{t}.status(result)"), (ours.status as u8).to_string(), u64_of(&e["status"]).to_string());
        check(format!("{t}.gasUsed"), ours.gas_used.to_string(), u64_of(&e["gasUsed"]).to_string());
        check(format!("{t}.cumulativeGasUsed"), receipt.cumulative_gas_used.to_string(), u64_of(&e["cumulativeGasUsed"]).to_string());
        check(format!("{t}.logs"), receipt.logs.len().to_string(), u64_of(&e["logs"]).to_string());
        check(format!("{t}.returnData"), ours.output.to_string(), Bytes::from(hex(&e["returnData"])).to_string());
    }

    // (a) and (b).
    check("(a) gas == baseline".into(), outs[1].gas_used.to_string(), outs[0].gas_used.to_string());
    check("(a) gas == 12000+3000+128*64".into(), outs[1].gas_used.to_string(), (12_000u64 + 3_000 + 128 * 64).to_string());
    check("(a) stateGas".into(), outs[1].state_gas.to_string(), "0".into());
    check("(a) no precompile output".into(), outs[1].output.to_string(), "0x".into());
    check("(b) - (c) gas".into(), (outs[2].gas_used as i64 - outs[3].gas_used as i64).to_string(), "3000".into());

    check("blockGasUsed".into(), output.result.gas_used.to_string(), u64_of(&f["expectedBlockGasUsed"]).to_string());
    let (receipts_root, _) = gov5_receipt_root_bloom(receipts);
    check("receiptsRoot".into(), receipts_root.to_string(), b256(&f["expectedReceiptsRoot"]).to_string());

    let leaf = n42_qmdb_reth::system_caller_leaf_at(&*spec, block.header().timestamp);
    let ops = n42_qmdb_reth::sorted_operations_from_execution(&output.state, leaf);
    let prepared = forest.compute_operations(genesis_hash, ops).expect("the block applies");
    check("stateRoot".into(), prepared.root.to_string(), b256(&f["expectedStateRoot"]).to_string());

    let mut db = genesis_state(&spec);
    crate::profile1_vectors::apply(&mut db, &output.state);
    for (who, slots) in f["expectedStorage"].as_object().expect("expectedStorage") {
        let who: Address = who.parse().expect("address");
        let ours: std::collections::BTreeMap<B256, B256> = db
            .cache
            .storage
            .get(&who)
            .map(|s| {
                s.slots
                    .iter()
                    .filter(|(_, v)| !v.is_zero())
                    .map(|(k, v)| (B256::from(k.to_be_bytes::<32>()), B256::from(U256::from(*v).to_be_bytes::<32>())))
                    .collect()
            })
            .unwrap_or_default();
        let theirs: std::collections::BTreeMap<B256, B256> = slots
            .as_object()
            .expect("slots")
            .iter()
            .map(|(k, v)| (b256(&Value::String(k.clone())), b256(v)))
            .collect();
        check(format!("storage {who}"), format!("{ours:?}"), format!("{theirs:?}"));
    }

    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}
