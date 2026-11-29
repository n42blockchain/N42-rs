// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! gov5's self-contained status-0 re-execution samples R1, R2, R3
//! (`testdata/profile1/gov5/status0`, byte-exact copies of gov5's
//! `replay-v2-status0/samples`; format `n42-status0-sample/1`, see the
//! README there), run against this node's execution.
//!
//! Each sample is one transaction of a chain-94 profile-1 block with every
//! fork at 0 (Amsterdam / EIP-8037 active). The state is built from the
//! sample's `pre` alone (`absent` accounts stay absent); the block is the
//! sample's `env`; the transaction runs through the stock block executor
//! (`N42EvmConfig`, evm2's `EthBlockExecutor`) as transaction `txIndex`,
//! with the executor's block gas meters (`cumulative_gas_used`,
//! `block_regular_gas_used`, `block_state_gas_used`, the EIP-8037 two
//! dimensions) seeded from `env`. No pre-execution system calls run (the
//! sample's `pre` is after them) and the block is not finished (no
//! post-execution system calls): the transaction's own bundle is compared.
//!
//! Per sample this compares: status and gasUsed (the pass criterion), the
//! logs, and the post-state diff (`expected.post`) against the touched
//! accounts. Every difference is reported with the sample.

use crate::profile1_vectors::{b256, config, decode, hex};
use alloy_primitives::{Address, B256, U256};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, CacheDB, EmptyDB},
};
use reth_evm::{execute::BlockExecutor as _, ConfigureEvm as _};
use reth_primitives_traits::{SealedBlock, SignedTransaction as _};
use serde_json::Value;
use std::{path::PathBuf, sync::Arc};

fn sample(name: &str) -> Value {
    let path = crate::profile1_vectors::gov5_dir().join(format!("status0/{name}.json"));
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// V1's profile-1 test genesis with gov5's chain id 94 (the samples'
/// `config.chainId`; their transactions are signed for it). Every fork is at
/// 0 there, as in the samples' `config`.
fn chain94() -> Arc<reth_chainspec::ChainSpec> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../qmdb-reth/testdata/profile1/gov5/V1/genesis_8s.json");
    let mut genesis: Value = serde_json::from_slice(&std::fs::read(path).expect("genesis_8s.json")).expect("json");
    genesis["config"]["chainId"] = Value::from(94u64);
    let genesis: alloy_genesis::Genesis = serde_json::from_value(genesis).expect("a genesis");
    n42_qmdb_reth::chainspec::check_genesis(&genesis).expect("a valid profile-1 genesis");
    assert!(n42_qmdb_reth::profile1::profile1(&genesis).expect("valid").is_some(), "a profile-1 genesis");
    Arc::new(reth_chainspec::ChainSpec::from(genesis))
}

fn u256_hex(value: &Value) -> U256 {
    value.as_str().expect("a hex quantity").parse().expect("a U256")
}

fn u64_of(value: &Value) -> u64 {
    value.as_u64().expect("a number")
}

fn address(text: &str) -> Address {
    text.parse().expect("an address")
}

/// The sample's `pre` as the executor reads it.
fn pre_state(pre: &Value) -> CacheDB<EmptyDB> {
    let mut db = CacheDB::new(EmptyDB::default());
    for (who, account) in pre.as_object().expect("pre") {
        let who = address(who);
        let mut info = AccountInfo {
            balance: u256_hex(&account["balance"]),
            nonce: account["nonce"].as_u64().unwrap_or_default(),
            ..Default::default()
        };
        if let Some(code) = account.get("code") {
            let code = hex(code);
            if !code.is_empty() {
                info = info.with_code(Bytecode::new_raw(code.into()));
            }
        }
        db.insert_account_info(&who, info);
        for (slot, value) in account.get("storage").and_then(Value::as_object).into_iter().flatten() {
            let slot: U256 = slot.parse().expect("a slot");
            db.insert_account_storage(&who, &slot, &u256_hex(value));
        }
    }
    db
}

/// The sample's `env` as an executable N42 header.
fn header(env: &Value) -> n42_header::N42Header {
    n42_header::N42Header::from(alloy_consensus::Header {
        number: u64_of(&env["number"]),
        timestamp: u64_of(&env["timestamp"]),
        parent_hash: b256(&env["parentHash"]),
        beneficiary: address(env["coinbase"].as_str().expect("coinbase")),
        gas_limit: u64_of(&env["gasLimit"]),
        base_fee_per_gas: Some(u256_hex(&env["baseFee"]).to::<u64>()),
        difficulty: u256_hex(&env["difficulty"]),
        mix_hash: b256(&env["prevRandao"]),
        parent_beacon_block_root: Some(b256(&env["parentBeaconRoot"])),
        slot_number: env.get("slotNumber").and_then(Value::as_u64),
        withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH),
        blob_gas_used: Some(u64_of(&env["blobGasUsed"])),
        excess_blob_gas: Some(u64_of(&env["excessBlobGas"])),
        requests_hash: Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH),
        ..Default::default()
    })
}

/// One log: address, topics, data.
type Log = (Address, Vec<B256>, Vec<u8>);

/// Runs one sample; returns its differences from gov5 (empty: agrees).
fn run(name: &str) -> Vec<String> {
    let s = sample(name);
    assert_eq!(s["format"], "n42-status0-sample/1", "{name}: format");
    let spec = chain94();
    let c = config(&spec);
    let env = &s["env"];
    let expected = &s["expected"];
    let mut differences = Vec::new();

    let raw = hex(&s["tx"]["raw"]);
    let tx = decode(&raw).expect("the sample's transaction decodes");
    assert_eq!(alloy_primitives::keccak256(&raw), b256(&s["tx"]["hash"]), "{name}: tx hash");
    let sender = tx.try_recover().expect("signed");
    assert_eq!(sender, address(s["tx"]["sender"].as_str().expect("sender")), "{name}: sender");

    let body = n42_tx_types::BlockBody { transactions: Vec::new(), ommers: Vec::new(), withdrawals: Some(Vec::new().into()) };
    let block = SealedBlock::seal_slow(n42_tx_types::Block::new(header(env), body));
    assert!(c.glamsterdam_execution_active_at(block.header().timestamp), "{name}: Amsterdam rules");

    let evm = c.evm_for_block(pre_state(&s["pre"]), block.header()).expect("the block env");
    let ctx = c.context_for_block(&block).expect("the block context");
    let mut ex = reth_evm::execute::BlockExecutorFactory::create_executor(c.block_executor_factory(), evm, ctx);
    // The block's gas meters before this transaction, as the executor keeps
    // them (evm2 `EthBlockExecutor`: receipt gas, and EIP-8037's regular and
    // state dimensions).
    let cumulative_before = u64_of(&env["cumulativeGasUsedBefore"]);
    {
        let meters = &mut std::ops::DerefMut::deref_mut(&mut ex).inner;
        meters.cumulative_gas_used = cumulative_before;
        meters.block_regular_gas_used = u64_of(&env["blockExecGasBefore"]);
        meters.block_state_gas_used = u64_of(&env["blockStateGasBefore"]);
        // env.gasLimit is authoritative; execRemaining and stateRemaining are
        // the two EIP-8037 dimensions' remainders before this transaction.
        assert_eq!(
            u64_of(&env["gasLimit"]) - meters.block_regular_gas_used,
            u64_of(&env["execRemaining"]),
            "{name}: execRemaining is the regular dimension's remainder"
        );
        assert_eq!(
            u64_of(&env["gasLimit"]) - meters.block_state_gas_used,
            u64_of(&env["stateRemaining"]),
            "{name}: stateRemaining is the state dimension's remainder"
        );
    }
    let recovered = alloy_consensus::transaction::Recovered::new_unchecked(tx, sender);
    if let Err(e) = ex.execute_transaction(recovered) {
        differences.push(format!("{name}: execution refused the transaction: {e}"));
        return differences;
    }
    let receipt = ex.receipts().last().expect("one receipt").clone();
    let state = ex.into_state();

    let status = u64_of(&expected["status"]) == 1;
    if receipt.success != status {
        differences.push(format!("{name}: status ours {} gov5 {}", receipt.success as u8, status as u8));
    }
    let gas_used = receipt.cumulative_gas_used - cumulative_before;
    let their_gas = u64_of(&expected["gasUsed"]);
    if gas_used != their_gas {
        differences.push(format!("{name}: gasUsed ours {gas_used} gov5 {their_gas}"));
    }
    let theirs: Vec<Log> = expected["logs"]
        .as_array()
        .expect("logs")
        .iter()
        .map(|log| {
            (
                address(log["address"].as_str().expect("address")),
                log["topics"].as_array().expect("topics").iter().map(b256).collect(),
                hex(&log["data"]),
            )
        })
        .collect();
    let ours: Vec<Log> =
        receipt.logs.iter().map(|log| (log.address, log.data.topics().to_vec(), log.data.data.to_vec())).collect();
    if ours != theirs {
        differences.push(format!("{name}: logs ours {ours:?} gov5 {theirs:?}"));
    }

    // The post-state diff: every account gov5 lists, and every account this
    // node changed that gov5 does not list.
    let post = expected["post"].as_object().expect("post");
    for (who, want) in post {
        let who = address(who);
        let got = state.state.get(&who);
        let info = got.and_then(|account| account.info.clone());
        if want.get("deleted").and_then(Value::as_bool) == Some(true) {
            if info.as_ref().is_some_and(|info| !info.is_empty()) {
                differences.push(format!("{name}: post {who}: ours {info:?}, gov5 deleted"));
            }
            continue;
        }
        let Some(info) = info else {
            differences.push(format!("{name}: post {who}: ours unchanged or absent, gov5 {want}"));
            continue;
        };
        if let Some(balance) = want.get("balance") {
            if info.balance != u256_hex(balance) {
                differences.push(format!("{name}: post {who}: balance ours {:#x} gov5 {:#x}", info.balance, u256_hex(balance)));
            }
        }
        if let Some(nonce) = want.get("nonce").and_then(Value::as_u64) {
            if info.nonce != nonce {
                differences.push(format!("{name}: post {who}: nonce ours {} gov5 {nonce}", info.nonce));
            }
        }
        if let Some(code) = want.get("code") {
            let hash = alloy_primitives::keccak256(hex(code));
            if info.code_hash != hash {
                differences.push(format!("{name}: post {who}: code hash ours {} gov5 {hash}", info.code_hash));
            }
        }
        for (slot, value) in want.get("storage").and_then(Value::as_object).into_iter().flatten() {
            let slot: U256 = slot.parse().expect("a slot");
            let ours = got.and_then(|account| account.storage.get(&slot)).map(|s| s.present_value);
            if ours != Some(u256_hex(value)) {
                differences.push(format!("{name}: post {who}: slot {slot:#x} ours {ours:?} gov5 {}", u256_hex(value)));
            }
        }
    }
    for (who, account) in &state.state {
        if post.contains_key(&format!("{who:#x}")) || !account.is_info_changed() && !account.storage.values().any(|slot| slot.is_changed()) {
            continue;
        }
        differences.push(format!("{name}: post {who}: ours changed ({:?}, {} slots), gov5 lists nothing", account.info, account.storage.len()));
    }

    println!("{name}: status {} gasUsed {gas_used} logs {} -> {}", receipt.success as u8, ours.len(), if differences.is_empty() { "agrees" } else { "DIFFERS" });
    for difference in &differences {
        println!("    {difference}");
    }
    differences
}

fn assert_sample(name: &str) {
    let differences = run(name);
    assert!(differences.is_empty(), "{name}:\n{}", differences.join("\n"));
}

/// R1: EIP-3860 initcode word cost (block 87467, tx 0): status 0, gasUsed 439668.
#[test]
fn status0_r1_initcode_word_cost() {
    assert_sample("R1");
}

/// R2: EIP-8037 new-slot state gas (+ EIP-8038 SSTORE) (block 9894927, tx 0):
/// status 0, gasUsed 46358.
#[test]
fn status0_r2_new_slot_state_gas() {
    assert_sample("R2");
}

/// R3: EIP-8037 code-deposit state gas (block 9894853, tx 1): status 0,
/// gasUsed 8000000.
#[test]
fn status0_r3_code_deposit_state_gas() {
    assert_sample("R3");
}
