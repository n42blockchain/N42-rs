// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Public upstream precompile suites run through this node's Profile-1
//! executor path: `N42EvmConfig` on a profile-1 chain spec (V1's
//! `genesis_8s.json`, every fork through Amsterdam at 0, evm2's Amsterdam
//! version), each case one transaction through the stock block executor
//! (`evm_for_block` -> `context_for_block` -> `create_executor` ->
//! `execute_transaction`), exactly as `profile1_status0` runs gov5's samples.
//! No library unit test is involved: every number comes out of a receipt and
//! a bundle.
//!
//! Two inputs, both external and read-only (the tests are `#[ignore]`d and
//! name their directory in an environment variable):
//!
//! - `P1_PRECOMPILE_VECTORS`: a directory of go-ethereum's
//!   `core/vm/testdata/precompiles/*.json` (input, expected output, gas; the
//!   BLS12-381 files are the EIP-2537 assets, `p256Verify.json` carries the
//!   Wycheproof-derived cases). Each vector is a transaction on chain 94
//!   that calls a tiny caller contract, which copies the vector's input from
//!   a data account's code and CALLs the precompile with it and logs `success || gas used by the CALL || return
//!   data`; the gas the precompile charged is the CALL's cost less the warm
//!   access cost.
//! - `P1_EEST_FIXTURES`: an execution-spec-tests release (the directory
//!   holding `fixtures/state_tests`). Every `state_tests/for_amsterdam` case
//!   of the precompile EIPs runs whole: the fixture's `pre`, its `env` as the
//!   block header, its signed `txbytes` (decoded and sender-recovered), and
//!   its `post.Amsterdam` entry compared on status, gas used, logs and the
//!   full post-state (every account's balance, nonce, code and storage). The
//!   chain is the same profile-1 spec with the fixture's chain id (1), so the
//!   fixtures' signatures and EIP-7702 authorizations verify unchanged.
//!   The fixtures' Amsterdam is execution-specs `tests-bal@v7.1.1`, whose gas
//!   schedule is not evm2 66687c18's (EIP-2780, EIP-8037/8038 prices), so a
//!   case is classed: agrees; gas-only (gas used and the sender's and
//!   coinbase's balances differ, every other field of the post-state, the
//!   status and the logs agree); P1 blob refusal (a type-3 transaction,
//!   invalid on Profile 1); budget flip ([`BUDGET_FLIPS`]); or semantic. Only
//!   semantic differences fail the test.
//!
//! Run:
//!
//! ```text
//! P1_PRECOMPILE_VECTORS=<dir> P1_EEST_FIXTURES=<dir> \
//!   cargo test -p n42-engine-types --lib p1_precompile_suites -- --ignored --nocapture
//! ```

use crate::profile1_vectors::{config, hex, Config};
use alloy_consensus::{Signed, TxEip1559};
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxKind, B256, U256};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, CacheDB, EmptyDB},
};
use n42_tx_types::N42TxEnvelope;
use reth_evm::{execute::BlockExecutor as _, ConfigureEvm as _};
use reth_primitives_traits::{SealedBlock, SignedTransaction as _};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
};

/// The profile-1 chain spec with `chain_id`: V1's `genesis_8s.json` (every
/// fork through Amsterdam at 0, `n42Profile` 1) loaded through the node's
/// profile-1 genesis checks.
pub(crate) fn p1_chain(chain_id: u64) -> Arc<reth_chainspec::ChainSpec> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../qmdb-reth/testdata/profile1/gov5/V1/genesis_8s.json");
    let mut genesis: Value = serde_json::from_slice(&std::fs::read(path).expect("genesis_8s.json")).expect("json");
    genesis["config"]["chainId"] = Value::from(chain_id);
    let genesis: alloy_genesis::Genesis = serde_json::from_value(genesis).expect("a genesis");
    n42_qmdb_reth::chainspec::check_genesis(&genesis).expect("a valid profile-1 genesis");
    assert!(n42_qmdb_reth::profile1::profile1(&genesis).expect("valid").is_some(), "a profile-1 genesis");
    Arc::new(reth_chainspec::ChainSpec::from(genesis))
}

/// What one transaction did: its receipt and the post-state it left on top
/// of `pre`.
pub(crate) struct Outcome {
    pub(crate) receipt: n42_tx_types::Receipt,
    pub(crate) coinbase: Address,
    pub(crate) post: CacheDB<EmptyDB>,
}

/// Runs `tx` from `sender` as the only transaction of a block with `header`
/// on `pre`, through `c`'s stock block executor (no pre- or post-execution
/// system calls: the transaction's own effect). `Err` is the executor's
/// refusal.
pub(crate) fn run_tx(
    c: &Config,
    pre: CacheDB<EmptyDB>,
    header: n42_header::N42Header,
    tx: N42TxEnvelope,
    sender: Address,
) -> Result<Outcome, String> {
    let coinbase = header.beneficiary;
    let body = n42_tx_types::BlockBody { transactions: Vec::new(), ommers: Vec::new(), withdrawals: Some(Vec::new().into()) };
    let block = SealedBlock::seal_slow(n42_tx_types::Block::new(header, body));
    assert!(c.glamsterdam_execution_active_at(block.header().timestamp), "Amsterdam rules");
    let mut post = pre.clone();
    let evm = c.evm_for_block(pre, block.header()).expect("the block env");
    assert_eq!(c.spec_at(block.header().timestamp, block.header().number), evm2::SpecId::AMSTERDAM);
    let ctx = c.context_for_block(&block).expect("the block context");
    let mut ex = reth_evm::execute::BlockExecutorFactory::create_executor(c.block_executor_factory(), evm, ctx);
    let recovered = alloy_consensus::transaction::Recovered::new_unchecked(tx, sender);
    ex.execute_transaction(recovered).map_err(|e| e.to_string())?;
    let receipt = ex.receipts().last().expect("one receipt").clone();
    let bundle = ex.into_state();
    crate::profile1_vectors::apply(&mut post, &bundle);
    Ok(Outcome { receipt, coinbase, post })
}

/// The block header the vector harness and the 7702 vector use.
pub(crate) fn plain_header(coinbase: Address) -> n42_header::N42Header {
    n42_header::N42Header::from(alloy_consensus::Header {
        number: 1,
        timestamp: 1_000,
        beneficiary: coinbase,
        gas_limit: 30_000_000,
        base_fee_per_gas: Some(7),
        parent_beacon_block_root: Some(B256::ZERO),
        withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        requests_hash: Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH),
        ..Default::default()
    })
}

fn external_dir(var: &str) -> PathBuf {
    let dir = std::env::var_os(var).unwrap_or_else(|| panic!("set {var} to the suite's directory"));
    PathBuf::from(dir)
}

// ---------------------------------------------------------------------------
// Precompile vectors (input, expected output, gas) through a caller contract.
// ---------------------------------------------------------------------------

const CALLER: Address = alloy_primitives::address!("0x00000000000000000000000000000000c0ffee01");
const SENDER: Address = alloy_primitives::address!("0x00000000000000000000000000000000005e0d01");
const COINBASE: Address = alloy_primitives::address!("0x00000000000000000000000000000000000c0b01");
/// Gas the caller's measured window spends besides the precompile:
/// PUSH0 x4 (8), PUSH3 (3), PUSH2 (3), GAS (2), the CALL's warm access
/// (100), the closing GAS (2). Calibrated by [`calibration`].
const WINDOW_OVERHEAD: u64 = 118;
const TX_GAS: u64 = 16_000_000;

/// The account holding a vector's input as its code: the caller copies it
/// with EXTCODECOPY, so the largest MSM vectors (up to 780 KB) need no
/// calldata (whose EIP-7623 floor would exceed the EIP-7825 transaction cap).
const INPUT: Address = alloy_primitives::address!("0x00000000000000000000000000000000da7a0001");

/// The caller contract for precompile `to` and an input of `len` bytes:
/// copies the input from [`INPUT`]'s code to memory, reads GAS, CALLs `to`
/// with all of it (output size 0, so the CALL expands no memory), reads GAS
/// again, and logs `success || g1 - g2 || returndata`.
fn caller_code(to: u16, len: usize) -> Bytes {
    let [hi, lo] = to.to_be_bytes();
    let len = u32::try_from(len).expect("an input under 16 MiB").to_be_bytes();
    let mut code = vec![0x62, len[1], len[2], len[3], 0x5f, 0x5f, 0x73]; // PUSH3 len PUSH0 PUSH0 PUSH20
    code.extend_from_slice(INPUT.as_slice());
    code.extend_from_slice(&[
        0x3c, // EXTCODECOPY(INPUT, 0, 0, len)
        0x5a, // GAS (g1)
        0x5f, 0x5f, // retSize retOffset
        0x62, len[1], len[2], len[3], // PUSH3 len (argsSize)
        0x5f, 0x5f, // argsOffset value
        0x61, hi, lo, // PUSH2 to
        0x5a, 0xf1, // GAS CALL
        0x5a, // GAS (g2)
        0x90, 0x5f, 0x52, // SWAP1 PUSH0 MSTORE      -> mem[0] = success; stack [g1, g2]
        0x90, 0x03, // SWAP1 SUB                     -> g1 - g2
        0x60, 0x20, 0x52, // PUSH1 32 MSTORE         -> mem[32] = g1 - g2
        0x3d, 0x5f, 0x60, 0x40, 0x3e, // RETURNDATACOPY(64, 0, size)
        0x3d, 0x60, 0x40, 0x01, 0x5f, 0xa0, // LOG0(0, 64 + size)
        0x00,
    ]);
    Bytes::from(code)
}

fn vector_tx(nonce: u64) -> N42TxEnvelope {
    let tx = TxEip1559 {
        chain_id: 94,
        nonce,
        gas_limit: TX_GAS,
        max_fee_per_gas: 1_000,
        max_priority_fee_per_gas: 1,
        to: TxKind::Call(CALLER),
        ..Default::default()
    };
    let signed = Signed::new_unchecked(tx, Signature::test_signature(), B256::with_last_byte(1));
    N42TxEnvelope::from(reth_ethereum_primitives::TransactionSigned::from(signed))
}

/// What the precompile at `to` did with `input`: (success, gas it charged,
/// return data). The gas is meaningful only on success (a failing
/// precompile consumes all the gas it was given).
fn call_precompile(c: &Config, to: u16, input: &[u8]) -> Result<(bool, u64, Vec<u8>), String> {
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(&SENDER, AccountInfo { balance: U256::from(10u128.pow(24)), ..Default::default() });
    db.insert_account_info(&CALLER, AccountInfo::default().with_code(Bytecode::new_raw(caller_code(to, input.len()))));
    if !input.is_empty() {
        db.insert_account_info(&INPUT, AccountInfo::default().with_code(Bytecode::new_raw(Bytes::copy_from_slice(input))));
    }
    let out = run_tx(c, db, plain_header(COINBASE), vector_tx(0), SENDER)?;
    if !out.receipt.success {
        return Err(format!("the caller transaction failed (gas {})", out.receipt.cumulative_gas_used));
    }
    let log = out.receipt.logs.first().ok_or("no log")?;
    let data = &log.data.data;
    let success = U256::from_be_slice(&data[..32]) == U256::from(1u8);
    let window = U256::from_be_slice(&data[32..64]).to::<u64>();
    Ok((success, window.saturating_sub(WINDOW_OVERHEAD), data[64..].to_vec()))
}

/// The precompile a geth vector file exercises and whether its gas column is
/// the Osaka/Amsterdam price (`modexp.json` and `modexp_eip2565.json` carry
/// the Byzantium and Berlin prices).
fn precompile_of(file: &str) -> (u16, bool) {
    let stem = file.trim_end_matches(".json").trim_start_matches("fail-");
    match stem {
        "ecRecover" => (0x01, true),
        "modexp" | "modexp_eip2565" => (0x05, false),
        "modexp_eip7883" => (0x05, true),
        "bn256Add" => (0x06, true),
        "bn256ScalarMul" => (0x07, true),
        "bn256Pairing" => (0x08, true),
        "blake2F" | "blake2f" => (0x09, true),
        "pointEvaluation" => (0x0a, true),
        "blsG1Add" => (0x0b, true),
        "blsG1Mul" | "blsG1MultiExp" => (0x0c, true),
        "blsG2Add" => (0x0d, true),
        "blsG2Mul" | "blsG2MultiExp" => (0x0e, true),
        "blsPairing" => (0x0f, true),
        "blsMapG1" => (0x10, true),
        "blsMapG2" => (0x11, true),
        "p256Verify" => (0x100, true),
        other => panic!("unknown vector file {other}"),
    }
}

/// EIP-7823: whether a modexp input names an operand longer than 1,024
/// bytes (refused from Osaka on).
fn modexp_over_bound(input: &[u8]) -> bool {
    let word = |i: usize| {
        let mut w = [0u8; 32];
        for (j, b) in w.iter_mut().enumerate() {
            *b = input.get(i * 32 + j).copied().unwrap_or(0);
        }
        U256::from_be_bytes(w)
    };
    (0..3).any(|i| word(i) > U256::from(1024u64))
}

/// Calibrates the caller's window on the identity precompile (15 gas for an
/// empty input, 18 for one word): pins [`WINDOW_OVERHEAD`].
fn calibration(c: &Config) {
    let (ok, gas, out) = call_precompile(c, 0x04, &[]).expect("identity runs");
    assert!(ok && out.is_empty());
    assert_eq!(gas, 15, "the window overhead is {WINDOW_OVERHEAD} on Amsterdam");
    let (ok, gas, out) = call_precompile(c, 0x04, &[7u8; 32]).expect("identity runs");
    assert!(ok && out == vec![7u8; 32]);
    assert_eq!(gas, 18);
}

#[derive(Default)]
struct Tally {
    cases: usize,
    pass: usize,
    failures: Vec<String>,
}

fn run_vector_file(c: &Config, path: &Path) -> Tally {
    let file = path.file_name().expect("a file").to_str().expect("utf-8").to_owned();
    let (to, osaka_gas) = precompile_of(&file);
    let vectors: Vec<Value> = serde_json::from_slice(&std::fs::read(path).expect("read")).expect("json");
    let mut tally = Tally::default();
    for v in &vectors {
        tally.cases += 1;
        let name = v["Name"].as_str().unwrap_or("?");
        let input = hex(&v["Input"]);
        let result = call_precompile(c, to, &input);
        let verdict = match (&result, v.get("ExpectedError")) {
            (Err(e), _) => Err(format!("harness: {e}")),
            (Ok((ok, _, out)), Some(err)) => {
                if *ok {
                    Err(format!("expected failure ({err}), got success with output 0x{}", alloy_primitives::hex::encode(out)))
                } else {
                    Ok(())
                }
            }
            (Ok((ok, gas, out)), None) => {
                let expected = hex(&v["Expected"]);
                let want_gas = v["Gas"].as_u64().expect("Gas");
                let refused_by_7823 = to == 0x05 && modexp_over_bound(&input);
                if want_gas >= TX_GAS {
                    // More gas than one transaction may carry (EIP-7825):
                    // on P1 the call can only run out of gas.
                    println!("NOTE {file} {name}: needs {want_gas} gas, over the transaction cap; checked as an out-of-gas failure");
                    if *ok { Err(format!("succeeded with {gas} gas, under the vector's {want_gas}")) } else { Ok(()) }
                } else if refused_by_7823 {
                    // A pre-Osaka modexp vector with an operand over 1,024
                    // bytes: EIP-7823 makes it fail on Amsterdam.
                    if *ok { Err("an operand over 1,024 bytes succeeded (EIP-7823 refuses it)".to_owned()) } else { Ok(()) }
                } else if !ok {
                    Err(format!("failed; expected 0x{} gas {want_gas}", alloy_primitives::hex::encode(&expected)))
                } else if *out != expected {
                    Err(format!(
                        "output 0x{} expected 0x{}",
                        alloy_primitives::hex::encode(out),
                        alloy_primitives::hex::encode(&expected)
                    ))
                } else if osaka_gas && *gas != want_gas {
                    Err(format!("gas {gas} expected {want_gas}"))
                } else {
                    Ok(())
                }
            }
        };
        match verdict {
            Ok(()) => tally.pass += 1,
            Err(why) => tally.failures.push(format!(
                "{file} {name}: {why}; input 0x{}",
                alloy_primitives::hex::encode(&input)
            )),
        }
    }
    tally
}

/// go-ethereum's precompile vectors, every file, through the P1 executor on
/// chain 94.
#[test]
#[ignore = "needs P1_PRECOMPILE_VECTORS (go-ethereum core/vm/testdata/precompiles)"]
fn precompile_vectors_through_the_p1_executor() {
    let dir = external_dir("P1_PRECOMPILE_VECTORS");
    let c = config(&p1_chain(94));
    calibration(&c);
    let mut files: Vec<PathBuf> =
        std::fs::read_dir(&dir).expect("the vector directory").map(|e| e.expect("entry").path()).collect();
    files.retain(|p| p.extension().is_some_and(|e| e == "json"));
    files.sort();
    let mut all_failures = Vec::new();
    let (mut cases, mut pass) = (0, 0);
    for path in &files {
        let tally = run_vector_file(&c, path);
        let name = path.file_name().unwrap().to_string_lossy();
        let gas_note = if precompile_of(&name).1 { "" } else { " (output only; pre-Osaka gas column)" };
        println!("VECTORS {name} | cases {} | pass {} | failures {}{gas_note}", tally.cases, tally.pass, tally.failures.len());
        cases += tally.cases;
        pass += tally.pass;
        all_failures.extend(tally.failures);
    }
    println!("VECTORS total | cases {cases} | pass {pass} | failures {}", all_failures.len());
    for failure in &all_failures {
        println!("FAIL {failure}");
    }
    assert!(all_failures.is_empty(), "{} vector failures", all_failures.len());
}

// ---------------------------------------------------------------------------
// execution-spec-tests state tests, Amsterdam entries, run whole.
// ---------------------------------------------------------------------------

/// The suites run: `state_tests/for_amsterdam/<suite>`.
const EEST_SUITES: &[&str] = &[
    "prague/eip2537_bls_12_381_precompiles",
    "cancun/eip4844_blobs",
    "osaka/eip7951_p256verify_precompiles",
    "osaka/eip7883_modexp_gas_increase",
    "osaka/eip7823_modexp_upper_bounds",
    "byzantium/eip196_ec_add_mul",
    "byzantium/eip197_ec_pairing",
    "byzantium/eip198_modexp_precompile",
    "istanbul/eip152_blake2",
    "frontier/precompiles",
];

fn quantity(value: &Value) -> U256 {
    value.as_str().expect("a hex quantity").parse().expect("a U256")
}

fn eest_pre(pre: &Value) -> CacheDB<EmptyDB> {
    let mut db = CacheDB::new(EmptyDB::default());
    for (who, account) in pre.as_object().expect("pre") {
        let who: Address = who.parse().expect("an address");
        let mut info = AccountInfo {
            balance: quantity(&account["balance"]),
            nonce: quantity(&account["nonce"]).to::<u64>(),
            ..Default::default()
        };
        let code = hex(&account["code"]);
        if !code.is_empty() {
            info = info.with_code(Bytecode::new_raw(code.into()));
        }
        db.insert_account_info(&who, info);
        for (slot, value) in account["storage"].as_object().into_iter().flatten() {
            db.insert_account_storage(&who, &slot.parse().expect("a slot"), &quantity(value));
        }
    }
    db
}

fn eest_header(env: &Value) -> n42_header::N42Header {
    let q = |k: &str| quantity(&env[k]);
    n42_header::N42Header::from(alloy_consensus::Header {
        number: q("currentNumber").to::<u64>(),
        timestamp: q("currentTimestamp").to::<u64>(),
        beneficiary: env["currentCoinbase"].as_str().expect("coinbase").parse().expect("address"),
        gas_limit: q("currentGasLimit").to::<u64>(),
        base_fee_per_gas: Some(q("currentBaseFee").to::<u64>()),
        difficulty: q("currentDifficulty"),
        mix_hash: env["currentRandom"].as_str().map(|r| r.parse().expect("random")).unwrap_or_default(),
        parent_beacon_block_root: Some(B256::ZERO),
        slot_number: env.get("slotNumber").map(|s| quantity(s).to::<u64>()),
        withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(env.get("currentExcessBlobGas").map(|e| quantity(e).to::<u64>()).unwrap_or_default()),
        requests_hash: Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH),
        ..Default::default()
    })
}

/// The differences between the post-state `ours` and the fixture's `want`
/// (every account: balance, nonce, code hash, non-zero storage).
fn post_differences(ours: &CacheDB<EmptyDB>, want: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let want = want.as_object().expect("post state");
    let mut seen = BTreeSet::new();
    for (who, account) in want {
        let who: Address = who.parse().expect("an address");
        seen.insert(who);
        let Some(info) = ours.cache.accounts.get(&who).cloned().flatten() else {
            out.push(format!("{who}: absent here, fixture {account}"));
            continue;
        };
        let balance = quantity(&account["balance"]);
        if info.balance != balance {
            out.push(format!("{who}: balance {:#x} fixture {balance:#x}", info.balance));
        }
        let nonce = quantity(&account["nonce"]).to::<u64>();
        if info.nonce != nonce {
            out.push(format!("{who}: nonce {} fixture {nonce}", info.nonce));
        }
        let code = hex(&account["code"]);
        let code_hash = if code.is_empty() { alloy_primitives::KECCAK256_EMPTY } else { keccak256(&code) };
        if info.code_hash != code_hash {
            out.push(format!("{who}: code hash {} fixture {code_hash}", info.code_hash));
        }
        let want_slots: BTreeMap<U256, U256> = account["storage"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, v)| (k.parse().expect("slot"), quantity(v)))
            .filter(|(_, v)| !v.is_zero())
            .collect();
        let our_slots: BTreeMap<U256, U256> = ours
            .cache
            .storage
            .get(&who)
            .map(|s| s.slots.iter().filter(|(_, v)| !v.is_zero()).map(|(k, v)| (*k, *v)).collect())
            .unwrap_or_default();
        if want_slots != our_slots {
            out.push(format!("{who}: storage {our_slots:?} fixture {want_slots:?}"));
        }
    }
    for (who, info) in &ours.cache.accounts {
        if seen.contains(who) {
            continue;
        }
        if let Some(info) = info {
            if !info.is_empty() {
                out.push(format!("{who}: present here ({info:?}), absent in the fixture"));
            }
        }
    }
    out
}

/// One state-test post entry; `Ok` when it agrees, `Err((class, why))`
/// otherwise.
fn run_eest_case(c: &Config, test: &Value, entry: &Value) -> Result<(), (Class, String)> {
    let raw = hex(&entry["txbytes"]);
    let expect_exception = entry.get("expectException").and_then(Value::as_str);
    let tx = match crate::profile1_vectors::decode(&raw) {
        Ok(tx) => tx,
        Err(e) => {
            return if expect_exception.is_some() {
                Ok(())
            } else {
                Err((Class::Semantic, format!("txbytes do not decode: {e}")))
            };
        }
    };
    let sender = match tx.try_recover() {
        Ok(sender) => sender,
        Err(e) => {
            return if expect_exception.is_some() { Ok(()) } else { Err((Class::Semantic, format!("sender: {e}"))) }
        }
    };
    let tx_type = alloy_eips::Typed2718::ty(&tx);
    let result = run_tx(c, eest_pre(&test["pre"]), eest_header(&test["env"]), tx, sender);
    let out = match (result, expect_exception) {
        (Err(_), Some(_)) => return Ok(()),
        (Ok(_), Some(exception)) => return Err((Class::Semantic, format!("accepted; the fixture expects {exception}"))),
        (Err(e), None) if tx_type == 3 && e.contains("type 3") => return Err((Class::P1Blob, format!("refused: {e}"))),
        (Err(e), None) => return Err((Class::Semantic, format!("refused: {e}"))),
        (Ok(out), None) => out,
    };
    let mut why = Vec::new();
    let receipt = &entry["receipt"];
    let status = receipt["status"].as_bool().expect("status");
    if out.receipt.success != status {
        why.push(format!("status {} fixture {}", out.receipt.success, status));
    }
    let gas = quantity(&receipt["cumulativeGasUsed"]).to::<u64>();
    if out.receipt.cumulative_gas_used != gas {
        why.push(format!("gasUsed {} fixture {gas}", out.receipt.cumulative_gas_used));
    }
    let theirs: Vec<(Address, Vec<B256>, Vec<u8>)> = receipt["logs"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|log| {
            (
                log["address"].as_str().expect("address").parse().expect("address"),
                log["topics"].as_array().expect("topics").iter().map(crate::profile1_vectors::b256).collect(),
                hex(&log["data"]),
            )
        })
        .collect();
    let ours: Vec<(Address, Vec<B256>, Vec<u8>)> =
        out.receipt.logs.iter().map(|l| (l.address, l.data.topics().to_vec(), l.data.data.to_vec())).collect();
    if ours != theirs {
        why.push(format!("logs {ours:?} fixture {theirs:?}"));
    }
    let gas_only = why.iter().all(|w| w.starts_with("gasUsed "));
    let post = post_differences(&out.post, &entry["state"]);
    // The sender pays for its gas and the coinbase earns the tip on it: a
    // gas difference moves both balances and nothing else.
    let payers = [format!("{sender}: balance "), format!("{}: balance ", out.coinbase)];
    let post_gas_only = post.iter().all(|w| payers.iter().any(|p| w.starts_with(p.as_str())));
    why.extend(post);
    if why.is_empty() {
        Ok(())
    } else {
        Err((if gas_only && post_gas_only { Class::Gas } else { Class::Semantic }, why.join("; ")))
    }
}

/// How a state-test case differs from the fixture.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Class {
    /// Only the gas used and the two balances it moves (sender, coinbase):
    /// status, return effects, logs, storage, code, nonces and every other
    /// balance agree.
    Gas,
    /// A type-3 transaction the P1 executor refuses (blobs are off on
    /// Profile 1); the fixture executes it.
    P1Blob,
    /// Status flips because the fixture's transaction gas limit sits within
    /// the gas difference of the fixture's own usage ([`BUDGET_FLIPS`]).
    Budget,
    /// Anything else.
    Semantic,
}

/// Cases whose transaction gas limit is set exactly around the fixture's
/// own gas use, so the gas schedule difference between the fixture's
/// Amsterdam (bal@v7.1.1) and evm2 66687c18's flips the status: the
/// blake2 cases send 1,000,000 gas where the fixture uses 989,328-989,355
/// and P1 charges more (out of gas); the point-evaluation
/// `insufficient_gas` case gives the fixture's exact gas less one, and P1's
/// intrinsic is 1,500 lower (it succeeds). The precompile's result is not
/// reached (blake2) or is the correct one (point evaluation).
const BUDGET_FLIPS: &[&str] = &[
    "test_point_evaluation_precompile.py::test_tx_entry_point[fork_Amsterdam-state_test-correct_proof-insufficient_gas]",
    "test_blake2.py::test_blake2b[fork_Amsterdam-state_test-EIP-152-RFC-7693-zero-input-call_opcode_CALL]",
    "test_blake2.py::test_blake2b[fork_Amsterdam-state_test-empty-input-call_opcode_CALL]",
    "test_blake2.py::test_blake2b[fork_Amsterdam-state_test-invalid-final-block-flag-value-0x02-call_opcode_CALL]",
    "test_blake2.py::test_blake2b[fork_Amsterdam-state_test-invalid-rounds-length-long-call_opcode_CALL]",
    "test_blake2.py::test_blake2b[fork_Amsterdam-state_test-invalid-rounds-length-short-call_opcode_CALL]",
    "test_blake2.py::test_blake2b[fork_Amsterdam-state_test-oog-rounds-4294967295-call_opcode_CALL]",
];

/// The execution-spec-tests Amsterdam state tests of the precompile EIPs,
/// run whole through the P1 executor.
#[test]
#[ignore = "needs P1_EEST_FIXTURES (an execution-spec-tests release with for_amsterdam state tests)"]
fn eest_amsterdam_precompile_state_tests_through_the_p1_executor() {
    let root = external_dir("P1_EEST_FIXTURES").join("fixtures/state_tests/for_amsterdam");
    let c = config(&p1_chain(1));
    let only = std::env::var("P1_EEST_ONLY").ok();
    let (mut total_failures, mut total_gas_only, mut total_blob, mut total_budget) = (0, 0, 0, 0);
    let (mut total_cases, mut total_pass) = (0, 0);
    for suite in EEST_SUITES {
        if only.as_deref().is_some_and(|o| !suite.contains(o)) {
            continue;
        }
        let mut files = Vec::new();
        let mut stack = vec![root.join(suite)];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "json") {
                    files.push(path);
                }
            }
        }
        files.sort();
        let mut tally = Tally::default();
        let (mut gas_only, mut blob, mut budget) = (Vec::new(), Vec::new(), Vec::new());
        for path in &files {
            let tests: BTreeMap<String, Value> =
                serde_json::from_slice(&std::fs::read(path).expect("read")).expect("a state test file");
            for (name, test) in &tests {
                assert_eq!(test["config"]["chainid"], "0x01", "{name}: chain id");
                for (index, entry) in test["post"]["Amsterdam"].as_array().into_iter().flatten().enumerate() {
                    tally.cases += 1;
                    match run_eest_case(&c, test, entry) {
                        Ok(()) => tally.pass += 1,
                        Err((mut class, why)) => {
                            if class == Class::Semantic && BUDGET_FLIPS.iter().any(|b| name.ends_with(b)) {
                                class = Class::Budget;
                            }
                            let line = format!(
                                "{name} [{index}] {}: {why}; txbytes {}",
                                entry["indexes"],
                                entry["txbytes"].as_str().unwrap_or("?")
                            );
                            match class {
                                Class::Gas => gas_only.push(line),
                                Class::P1Blob => blob.push(line),
                                Class::Budget => budget.push(line),
                                Class::Semantic => tally.failures.push(line),
                            }
                        }
                    }
                }
            }
        }
        println!(
            "EEST {suite} | files {} | cases {} | pass {} | gas-only {} | P1 blob refusal {} | budget flip {} | semantic failures {}",
            files.len(),
            tally.cases,
            tally.pass,
            gas_only.len(),
            blob.len(),
            budget.len(),
            tally.failures.len()
        );
        for line in &gas_only {
            println!("GAS {suite}: {line}");
        }
        for line in &blob {
            println!("BLOB {suite}: {line}");
        }
        for line in &budget {
            println!("BUDGET {suite}: {line}");
        }
        total_blob += blob.len();
        total_budget += budget.len();
        for failure in &tally.failures {
            println!("FAIL {suite}: {failure}");
        }
        total_gas_only += gas_only.len();
        total_cases += tally.cases;
        total_pass += tally.pass;
        total_failures += tally.failures.len();
    }
    println!(
        "EEST total | cases {total_cases} | pass {total_pass} | gas-only {total_gas_only} | P1 blob refusal {total_blob} | budget flip {total_budget} | semantic failures {total_failures}"
    );
    assert_eq!(total_failures, 0, "{total_failures} state-test failures");
}
