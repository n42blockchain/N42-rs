// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! gov5's profile-1 conformance vector V10 (EIP-7708 ETH transfer logs, with
//! EIP-8246 SELFDESTRUCT), run against this node
//! (`testdata/profile1/gov5/V10`, byte-exact copies; see
//! `testdata/profile1/gov5/README.md`).
//!
//! The chain is V1's `genesis_8s.json` (the standard genesis's execution
//! fields) plus the vector's `allocAdditions` (the V3 sender and six
//! contracts). The eight cases run in order, one block each, on this node's
//! own post-state of the block before, through the stock import
//! (`N42EvmConfig`'s executor, A8 rewards as withdrawals) exactly as V3 does;
//! the QMDB root comes from the node's root phase
//! (`sorted_operations_from_execution` under `system_caller_leaf_at`) and the
//! receipts root from `gov5_receipt_root_bloom` (B7).
//!
//! Per case this compares: the receipts root, the QMDB state root, every
//! transaction's status and cumulative gas, every receipt log (address,
//! topics, data, order) and, for cases 7 and 8, the listed post-state
//! accounts. Every difference is reported with the case, the transaction
//! and expected against actual.

use crate::{
    hotstuff_consensus::gov5_receipt_root_bloom,
    profile1_vectors::{apply, b256, block_of, chain, config, decode, genesis_state, gov5_dir, hex},
};
use alloy_primitives::{Address, B256, U256};
use reth_evm::{execute::Executor as _, ConfigureEvm as _};
use serde_json::Value;
use std::sync::OnceLock;

fn load(file: &str) -> Value {
    let path = gov5_dir().join(file);
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn v10() -> &'static Value {
    static V10: OnceLock<Value> = OnceLock::new();
    V10.get_or_init(|| load("V10/eip7708_transfer_logs.json"))
}

/// V10b (EIP-7708 edge cases: precompile, system address and coinbase
/// recipients, reverted frames, SELFDESTRUCT to self). Same chain setup and
/// file format as V10.
fn v10b() -> &'static Value {
    static V10B: OnceLock<Value> = OnceLock::new();
    V10B.get_or_init(|| load("V10b/eip7708_edge_cases.json"))
}

/// Standard base64 (gov5 marshals `[]byte` code as base64 in `allocAdditions`).
pub(crate) fn base64(text: &str) -> Vec<u8> {
    let value = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a') as u32 + 26,
            b'0'..=b'9' => (c - b'0') as u32 + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("not base64: {c}"),
        }
    };
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes().filter(|c| *c != b'=') {
        acc = (acc << 6) | value(c);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// The vector's `allocAdditions` with each base64 `code` turned into the hex
/// a genesis file carries.
fn alloc_additions(vector: &Value) -> Value {
    let mut additions = vector["allocAdditions"].clone();
    for account in additions.as_object_mut().expect("allocAdditions").values_mut() {
        if let Some(code) = account.get("code").and_then(Value::as_str) {
            let code = format!("0x{}", alloy_primitives::hex::encode(base64(code)));
            account["code"] = Value::String(code);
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

/// What one V10 case came to on this node, and its differences from gov5.
#[derive(Debug)]
struct Case {
    name: String,
    differences: Vec<String>,
}

fn u256_dec(value: &Value) -> U256 {
    value.as_str().expect("a decimal string").parse().expect("decimal")
}

/// The EIP-7708 Transfer log for `expectedTransferLogs` entries.
fn transfer_log(entry: &Value) -> Log {
    const TRANSFER: B256 = alloy_primitives::b256!("ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");
    let from: Address = entry["from"].as_str().expect("from").parse().expect("from");
    let to: Address = entry["to"].as_str().expect("to").parse().expect("to");
    (
        alloy_primitives::address!("fffffffffffffffffffffffffffffffffffffffe"),
        vec![TRANSFER, from.into_word(), to.into_word()],
        u256_dec(&entry["amountWei"]).to_be_bytes::<32>().to_vec(),
    )
}

/// Runs every case of V10 in order (see [`run_vector`]).
fn run() -> &'static [Case] {
    static RUN: OnceLock<Vec<Case>> = OnceLock::new();
    RUN.get_or_init(|| run_vector("V10", v10()))
}

/// Runs every case of V10b in order (see [`run_vector`]).
fn run_b() -> &'static [Case] {
    static RUN: OnceLock<Vec<Case>> = OnceLock::new();
    RUN.get_or_init(|| run_vector("V10b", v10b()))
}

/// Runs every case of a V10-format vector in order. Never panics on a
/// difference: each is recorded against its case so a divergence is reported
/// where it starts.
fn run_vector(label: &str, vector: &Value) -> Vec<Case> {
    {
        let spec = chain(&alloc_additions(vector));
        let c = config(&spec);
        let cases = vector["cases"].as_array().expect("cases");

        let genesis_hash = b256(&cases[0]["header"]["parentHash"]);
        let alloc = n42_qmdb_reth::changes_from_alloc(&spec.genesis.alloc);
        let mut forest = n42_qmdb_state::QmdbForest::genesis(genesis_hash, &alloc).expect("the genesis forest");
        assert_eq!(forest.root(), b256(&vector["genesisQmdbStateRoot"]), "genesis QMDB root");

        let mut db = genesis_state(&spec);
        let mut parent = genesis_hash;
        let mut out = Vec::new();
        for (i, case) in cases.iter().enumerate() {
            let name = case["case"].as_str().expect("case").to_owned();
            let mut differences = Vec::new();
            let expected_txs = case["transactions"].as_array().expect("transactions");
            let txs = expected_txs.iter().map(|tx| decode(&hex(&tx["raw"])).expect("a V10 transaction decodes")).collect();
            let recovered = block_of(&spec, &case["header"], txs).expect("a V10 block");
            let output = match c.executor(db.clone()).execute(&recovered) {
                Ok(output) => output,
                Err(e) => {
                    differences.push(format!("{name}: execution refused the block: {e}"));
                    out.push(Case { name, differences });
                    // The rest of the chain stands on this block; stop here.
                    break;
                }
            };

            // Per transaction: status, cumulative gas, logs.
            let receipts = &output.result.receipts;
            if receipts.len() != expected_txs.len() {
                differences.push(format!("{name}: {} receipts, gov5 {}", receipts.len(), expected_txs.len()));
            }
            let mut previous_cumulative = 0u64;
            for (j, (tx, receipt)) in expected_txs.iter().zip(receipts).enumerate() {
                let what = format!("{name} tx {j} ({})", tx["description"].as_str().unwrap_or("-"));
                let status = tx["status"].as_u64().expect("status") == 1;
                if receipt.success != status {
                    differences.push(format!("{what}: status ours {} gov5 {}", receipt.success as u8, status as u8));
                }
                let gas_used = receipt.cumulative_gas_used - previous_cumulative;
                previous_cumulative = receipt.cumulative_gas_used;
                if let Some(their_gas_used) = tx["gasUsed"].as_u64() {
                    if gas_used != their_gas_used {
                        differences.push(format!("{what}: gasUsed ours {gas_used} gov5 {their_gas_used}"));
                    }
                }
                let gas = tx["cumulativeGasUsed"].as_u64().expect("cumulativeGasUsed");
                if receipt.cumulative_gas_used != gas {
                    differences.push(format!("{what}: cumulativeGasUsed ours {} gov5 {gas}", receipt.cumulative_gas_used));
                }
                let theirs: Vec<Log> = tx["logs"].as_array().expect("logs").iter().map(expected_log).collect();
                // gov5's own logs are what EIP-7708 asks for (the vector's
                // self-check, repeated here so a stale file shows).
                let required: Vec<Log> =
                    tx["expectedTransferLogs"].as_array().expect("expectedTransferLogs").iter().map(transfer_log).collect();
                assert_eq!(theirs, required, "{what}: gov5's logs are EIP-7708's");
                let ours: Vec<Log> = receipt
                    .logs
                    .iter()
                    .map(|log| (log.address, log.data.topics().to_vec(), log.data.data.to_vec()))
                    .collect();
                if ours != theirs {
                    let show = |logs: &[Log]| {
                        logs.iter()
                            .map(|(a, t, d)| {
                                format!("{{{a} {:?} 0x{}}}", t, alloy_primitives::hex::encode(d))
                            })
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    differences.push(format!("{what}: logs ours [{}] gov5 [{}]", show(&ours), show(&theirs)));
                }
            }

            // B7 receipts root.
            let (receipts_root, _) = gov5_receipt_root_bloom(receipts);
            let their_receipts_root = b256(&case["receiptsRoot"]);
            if receipts_root != their_receipts_root {
                differences.push(format!("{name}: receiptsRoot ours {receipts_root} gov5 {their_receipts_root}"));
            }

            // QMDB state root.
            let leaf = n42_qmdb_reth::system_caller_leaf_at(&*spec, recovered.header().timestamp);
            let ops = n42_qmdb_reth::sorted_operations_from_execution(&output.state, leaf);
            let prepared = forest.compute_operations(parent, ops).expect("the block applies");
            let their_root = b256(&case["qmdbStateRoot"]);
            if prepared.root != their_root {
                differences.push(format!("{name}: qmdbStateRoot ours {} gov5 {their_root}", prepared.root));
            }
            let hash = cases.get(i + 1).map(|next| b256(&next["header"]["parentHash"])).unwrap_or(B256::with_last_byte(0xee));
            forest.insert(hash, recovered.header().number, prepared).expect("filed");
            parent = hash;
            apply(&mut db, &output.state);

            // Post-state accounts.
            for account in case["postState"].as_array().into_iter().flatten() {
                let who: Address = account["address"].as_str().expect("address").parse().expect("address");
                let info = db.account_info(&who).filter(|info| !info.is_empty());
                let exists = account["exists"].as_bool().expect("exists");
                let Some(info) = info else {
                    if exists {
                        differences.push(format!("{name}: post-state {who}: ours absent, gov5 exists"));
                    }
                    continue;
                };
                if !exists {
                    differences.push(format!("{name}: post-state {who}: ours exists ({info:?}), gov5 absent"));
                    continue;
                }
                let balance = u256_dec(&account["balanceWei"]);
                if info.balance != balance {
                    differences.push(format!("{name}: post-state {who}: balance ours {} gov5 {balance}", info.balance));
                }
                if let Some(nonce) = account["nonce"].as_u64() {
                    if info.nonce != nonce {
                        differences.push(format!("{name}: post-state {who}: nonce ours {} gov5 {nonce}", info.nonce));
                    }
                }
                if let Some(code_hash) = account.get("codeHash").and_then(Value::as_str) {
                    let code_hash: B256 = code_hash.parse().expect("codeHash");
                    if info.code_hash != code_hash {
                        differences.push(format!("{name}: post-state {who}: codeHash ours {} gov5 {code_hash}", info.code_hash));
                    }
                }
                if let Some(code) = account.get("code") {
                    let code = hex(code);
                    // The vector's own code and codeHash agree (a stale file shows).
                    if let Some(code_hash) = account.get("codeHash") {
                        assert_eq!(alloy_primitives::keccak256(&code), b256(code_hash), "{name}: {who}: gov5's code is its codeHash");
                    }
                    let ours = match &info.code {
                        Some(ours) => ours.original_bytes().to_vec(),
                        None if info.code_hash == alloy_primitives::KECCAK256_EMPTY => Vec::new(),
                        None => db.cache.contracts.get(&info.code_hash).map(|c| c.original_bytes().to_vec()).unwrap_or_default(),
                    };
                    if ours != code {
                        differences.push(format!(
                            "{name}: post-state {who}: code ours 0x{} gov5 0x{}",
                            alloy_primitives::hex::encode(&ours),
                            alloy_primitives::hex::encode(&code)
                        ));
                    }
                }
                if let Some(has_code) = account["hasCode"].as_bool() {
                    let ours = info.code_hash != alloy_primitives::KECCAK256_EMPTY;
                    if ours != has_code {
                        differences.push(format!("{name}: post-state {who}: hasCode ours {ours} gov5 {has_code}"));
                    }
                }
            }
            out.push(Case { name, differences });
        }
        for case in &out {
            println!("{label} {:32} {}", case.name, if case.differences.is_empty() { "ok" } else { "DIFFERS" });
            for difference in &case.differences {
                println!("    {difference}");
            }
        }
        out
    }
}

fn assert_case(name: &str) {
    assert_in(run(), "V10", name);
}

fn assert_case_b(name: &str) {
    assert_in(run_b(), "V10b", name);
}

fn assert_in(cases: &[Case], label: &str, name: &str) {
    let case = cases.iter().find(|case| case.name == name).unwrap_or_else(|| panic!("{name}: not reached"));
    assert!(case.differences.is_empty(), "{label} {name}:\n{}", case.differences.join("\n"));
}

/// The vector has the eight cases its README lists, and every one ran.
#[test]
fn v10_every_case_runs() {
    let names: Vec<_> = run().iter().map(|case| case.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "1-plain-transfer",
            "2-zero-value-transfer",
            "3-self-transfer",
            "4-create-tx-endowment",
            "5-create-opcodes-endowment",
            "6-call-value",
            "7-selfdestruct",
            "8-reverted-frame",
        ]
    );
}

/// R1: a transfer to a different account logs once.
#[test]
fn v10_1_plain_transfer() {
    assert_case("1-plain-transfer");
}

/// R5: a zero-value transfer logs nothing.
#[test]
fn v10_2_zero_value_transfer() {
    assert_case("2-zero-value-transfer");
}

/// R1: a transfer to self logs nothing.
#[test]
fn v10_3_self_transfer() {
    assert_case("3-self-transfer");
}

/// R4: a creation transaction with value logs sender -> created address.
#[test]
fn v10_4_create_tx_endowment() {
    assert_case("4-create-tx-endowment");
}

/// R4: CREATE and CREATE2 with value log once each, in execution order.
#[test]
fn v10_5_create_opcodes_endowment() {
    assert_case("5-create-opcodes-endowment");
}

/// R1, R2, R5: CALL with value, zero value, transaction value plus inner
/// CALL (the transaction's log first), CALL to self.
#[test]
fn v10_6_call_value() {
    assert_case("6-call-value");
}

/// R3, R4, R6 (EIP-8246): SELFDESTRUCT sweep, to self, zero balance, and of
/// an account created in the same transaction (to another / to itself).
#[test]
fn v10_7_selfdestruct() {
    assert_case("7-selfdestruct");
}

/// R5: a reverted frame's transfers leave no log.
#[test]
fn v10_8_reverted_frame() {
    assert_case("8-reverted-frame");
}

/// V10b has the five cases its README lists, and every one ran.
#[test]
fn v10b_every_case_runs() {
    let names: Vec<_> = run_b().iter().map(|case| case.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "1-precompile-recipients",
            "2-system-address-recipient",
            "3-coinbase-recipient-and-fees",
            "4-reverted-frames",
            "5-selfdestruct-to-self",
        ]
    );
}

/// No precompile exception: CALL and transaction value to 0x01 / 0x05 log.
#[test]
fn v10b_1_precompile_recipients() {
    assert_case_b("1-precompile-recipients");
}

/// No system-address exception: value to 0xff..fe logs with topics[2] = 0xff..fe.
#[test]
fn v10b_2_system_address_recipient() {
    assert_case_b("2-system-address-recipient");
}

/// Value to the coinbase logs; the priority fee and the base fee burn do not.
#[test]
fn v10b_3_coinbase_recipient_and_fees() {
    assert_case_b("3-coinbase-recipient-and-fees");
}

/// An inner reverted frame drops its logs; a top-level revert leaves none.
#[test]
fn v10b_4_reverted_frames() {
    assert_case_b("4-reverted-frames");
}

/// EIP-8246: SELFDESTRUCT to self never logs, pre-existing or same-transaction.
#[test]
fn v10b_5_selfdestruct_to_self() {
    assert_case_b("5-selfdestruct-to-self");
}
