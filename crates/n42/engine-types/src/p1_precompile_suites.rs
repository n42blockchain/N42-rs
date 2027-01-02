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
//! - `P1_GETH_VECTORS` and `P1_EEST_VECTORS`: go-ethereum 91bc0a94's
//!   `core/vm/testdata/precompiles/*.json` and execution-spec-tests
//!   10eaa63d's precompile vector files (EIP-2537, go-kzg-4844 point
//!   evaluation, EIP-7883, EIP-7951), the same 60 files gov5 and n42-26 run,
//!   each checked against `testdata/p1_precompile_sources.sha256`. Each
//!   vector is a transaction on chain 94 that calls a tiny caller contract,
//!   which copies the vector's input from a data account's code and CALLs
//!   the precompile with it, then logs `success || gas used by the CALL ||
//!   return data`; the gas the precompile charged is the CALL's cost less
//!   the warm access cost. A succeeding vector runs again with exactly its
//!   price (same output) and with one gas less (fails, consuming all).
//! - `P1_EEST_FIXTURES`: an execution-spec-tests release (the directory
//!   holding `fixtures/`), v21.0.3. Every `state_tests` case of Osaka and of
//!   Amsterdam without blobs runs whole: the fixture's `pre`, its `env` as the
//!   block header, its signed `txbytes` (decoded and sender-recovered), and
//!   its `post` entry compared on status, gas used, logs and the full
//!   post-state (every account's balance, nonce, code and storage). The chain
//!   is the same profile-1 spec with the fixture's chain id (1) and with
//!   `amsterdamTime` past every block for the Osaka cases; what a profile-1
//!   header fixes (slot number, PREVRANDAO, no blob gas) is as there. Each
//!   case runs on the stock handlers and on the batches' fast transfer. The
//!   QMDB root after each case goes into one line a case, which the clients
//!   compare (`P1_EEST_LINES=<file>` writes them). The `transaction_tests`
//!   of both forks go the same road with a funded sender.
//!   The `blockchain_tests` with a block of several transactions, and nothing
//!   that profile 1 lacks, run as an import runs their blocks, one
//!   transaction after the other and with the leading transfers side by side;
//!   one line a block (`P1_EEST_BLOCK_LINES=<file>` writes them).
//!
//! Run:
//!
//! ```text
//! P1_GETH_VECTORS=<dir> P1_EEST_VECTORS=<dir> P1_EEST_FIXTURES=<dir> \
//!   cargo test -p n42-engine-types --lib p1_precompile_suites -- --ignored --nocapture
//! ```

use crate::profile1_vectors::{config, hex, Config};
use alloy_consensus::{transaction::TxHashRef as _, Signed, Transaction as _, TxEip1559};
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxKind, B256, U256};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, CacheDB, EmptyDB},
};
use n42_tx_types::N42TxEnvelope;
use reth_evm::{execute::BlockExecutor as _, ConfigureEvm as _};
use reth_primitives_traits::{SealedBlock, SignedTransaction as _};
use reth_trie::bundle_state::BundleState;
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
    p1_chain_from(chain_id, 0)
}

/// [`p1_chain`] with Amsterdam from `amsterdam_time` on, Osaka before it.
fn p1_chain_from(chain_id: u64, amsterdam_time: u64) -> Arc<reth_chainspec::ChainSpec> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../qmdb-reth/testdata/profile1/gov5/V1/genesis_8s.json");
    let mut genesis: Value = serde_json::from_slice(&std::fs::read(path).expect("genesis_8s.json")).expect("json");
    genesis["config"]["chainId"] = Value::from(chain_id);
    genesis["config"]["amsterdamTime"] = Value::from(amsterdam_time);
    let genesis: alloy_genesis::Genesis = serde_json::from_value(genesis).expect("a genesis");
    n42_qmdb_reth::chainspec::check_genesis(&genesis).expect("a valid profile-1 genesis");
    assert!(n42_qmdb_reth::profile1::profile1(&genesis).expect("valid").is_some(), "a profile-1 genesis");
    Arc::new(reth_chainspec::ChainSpec::from(genesis))
}

/// What one transaction did: its receipt and the post-state it left on top
/// of `pre`.
pub(crate) struct Outcome {
    pub(crate) receipt: n42_tx_types::Receipt,
    /// The block's gas used as the executor computes it for the header
    /// (`final_block_gas_used`: under EIP-8037 the larger of the regular and
    /// the state dimension), and the two dimensions.
    pub(crate) block_gas_used: u64,
    pub(crate) block_regular_gas_used: u64,
    pub(crate) block_state_gas_used: u64,
    pub(crate) post: CacheDB<EmptyDB>,
    /// The transaction's changes, as the block's root phase gets them.
    bundle: BundleState,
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
    let body = n42_tx_types::BlockBody { transactions: Vec::new(), ommers: Vec::new(), withdrawals: Some(Vec::new().into()) };
    let block = SealedBlock::seal_slow(n42_tx_types::Block::new(header, body));
    let amsterdam = c.glamsterdam_execution_active_at(block.header().timestamp);
    let mut post = pre.clone();
    let evm = c.evm_for_block(pre, block.header()).expect("the block env");
    let spec = if amsterdam { evm2::SpecId::AMSTERDAM } else { evm2::SpecId::OSAKA };
    assert_eq!(c.spec_at(block.header().timestamp, block.header().number), spec);
    let ctx = c.context_for_block(&block).expect("the block context");
    let mut ex = reth_evm::execute::BlockExecutorFactory::create_executor(c.block_executor_factory(), evm, ctx);
    let recovered = alloy_consensus::transaction::Recovered::new_unchecked(tx, sender);
    ex.execute_transaction(recovered).map_err(|e| e.to_string())?;
    let receipt = ex.receipts().last().expect("one receipt").clone();
    let (block_regular_gas_used, block_state_gas_used) = {
        let meters = &std::ops::DerefMut::deref_mut(&mut ex).inner;
        (meters.block_regular_gas_used, meters.block_state_gas_used)
    };
    // Amsterdam separates the block's two gas dimensions.
    let block_gas_used = evm2::block::ethereum::final_block_gas_used(
        amsterdam,
        receipt.cumulative_gas_used,
        block_regular_gas_used,
        block_state_gas_used,
    );
    let bundle = ex.into_state();
    crate::profile1_vectors::apply(&mut post, &bundle);
    Ok(Outcome { receipt, block_gas_used, block_regular_gas_used, block_state_gas_used, post, bundle })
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
/// (output size 0, so the CALL expands no memory) with all its gas, or with
/// exactly `call_gas`, reads GAS again, and logs
/// `success || g1 - g2 || returndata`.
fn caller_code(to: u16, len: usize, call_gas: Option<u32>) -> Bytes {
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
    ]);
    match call_gas {
        None => code.push(0x5a), // GAS
        Some(gas) => {
            code.push(0x63); // PUSH4 gas
            code.extend_from_slice(&gas.to_be_bytes());
        }
    }
    code.extend_from_slice(&[
        0xf1, // CALL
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

/// One CALL of the precompile at `to` with `input` (all the caller's gas, or
/// exactly `call_gas`): (success, gas the precompile charged, return data).
/// The gas is meaningful only on success (a failing precompile consumes all
/// the gas it was given).
pub(crate) fn call_with(c: &Config, to: u16, input: &[u8], call_gas: Option<u32>) -> Result<(bool, u64, Vec<u8>), String> {
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(&SENDER, AccountInfo { balance: U256::from(10u128.pow(24)), ..Default::default() });
    db.insert_account_info(
        &CALLER,
        AccountInfo::default().with_code(Bytecode::new_raw(caller_code(to, input.len(), call_gas))),
    );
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
    // PUSH4 costs 3 where GAS costs 2.
    let overhead = WINDOW_OVERHEAD + u64::from(call_gas.is_some());
    Ok((success, window.saturating_sub(overhead), data[64..].to_vec()))
}

/// [`call_with`] with all the caller's gas.
pub(crate) fn call_precompile(c: &Config, to: u16, input: &[u8]) -> Result<(bool, u64, Vec<u8>), String> {
    call_with(c, to, input, None)
}

/// Where a vector file's gas expectation comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum GasFrom {
    /// The vector's `Gas` field (the Osaka/Amsterdam price).
    Gas,
    /// The vector's `GasNew` field (EEST `eip7883/vectors.json`).
    GasNew,
    /// [`modexp_gas`] (EIP-2565 with EIP-7883): `modexp.json` and
    /// `modexp_eip2565.json` carry pre-Osaka prices, `eip7883/legacy.json`
    /// none.
    Oracle,
    /// EEST `eip4844/go_kzg_4844_verify_kzg_proof.json`: the point
    /// evaluation input is built from (commitment, z, y, proof).
    Kzg,
}

/// The precompile a vector file (`<source>/<path>`) exercises.
fn precompile_of(file: &str) -> (u16, GasFrom) {
    let stem = file.rsplit('/').next().unwrap_or(file).trim_end_matches(".json").trim_start_matches("fail-");
    match stem {
        "ecRecover" => (0x01, GasFrom::Gas),
        "modexp" | "modexp_eip2565" | "legacy" => (0x05, GasFrom::Oracle),
        "modexp_eip7883" => (0x05, GasFrom::Gas),
        "vectors" => (0x05, GasFrom::GasNew),
        "bn256Add" => (0x06, GasFrom::Gas),
        "bn256ScalarMul" => (0x07, GasFrom::Gas),
        "bn256Pairing" => (0x08, GasFrom::Gas),
        "blake2F" | "blake2f" => (0x09, GasFrom::Gas),
        "pointEvaluation" => (0x0a, GasFrom::Gas),
        "go_kzg_4844_verify_kzg_proof" => (0x0a, GasFrom::Kzg),
        "blsG1Add" | "add_G1_bls" => (0x0b, GasFrom::Gas),
        "blsG1Mul" | "blsG1MultiExp" | "mul_G1_bls" | "msm_G1_bls" => (0x0c, GasFrom::Gas),
        "blsG2Add" | "add_G2_bls" => (0x0d, GasFrom::Gas),
        "blsG2Mul" | "blsG2MultiExp" | "mul_G2_bls" | "msm_G2_bls" => (0x0e, GasFrom::Gas),
        "blsPairing" | "pairing_check_bls" => (0x0f, GasFrom::Gas),
        "blsMapG1" | "map_fp_to_G1_bls" => (0x10, GasFrom::Gas),
        "blsMapG2" | "map_fp2_to_G2_bls" => (0x11, GasFrom::Gas),
        s if s == "p256Verify" || s.starts_with("secp256r1_") => (0x100, GasFrom::Gas),
        other => panic!("unknown vector file {other}"),
    }
}

/// The modexp input's three length words.
fn modexp_lengths(input: &[u8]) -> [U256; 3] {
    let word = |i: usize| {
        let mut w = [0u8; 32];
        for (j, b) in w.iter_mut().enumerate() {
            *b = input.get(i * 32 + j).copied().unwrap_or(0);
        }
        U256::from_be_bytes(w)
    };
    [word(0), word(1), word(2)]
}

/// EIP-7823: whether a modexp input names an operand longer than 1,024
/// bytes (refused from Osaka on).
fn modexp_over_bound(input: &[u8]) -> bool {
    modexp_lengths(input).iter().any(|l| *l > U256::from(1024u64))
}

/// An independent MODEXP price on Osaka/Amsterdam, from the EIP text
/// (EIP-2565 as amended by EIP-7883): `max(500, complexity * iterations)`,
/// complexity 16 up to 32 bytes and `2 * ceil(max_len / 8)^2` above, the
/// exponent's iteration count with 16 per byte past the first 32. Inputs
/// within EIP-7823's bounds only. Pinned against every `Gas` of
/// `modexp_eip7883.json` and every `GasNew` of EEST `eip7883/vectors.json`.
fn modexp_gas(input: &[u8]) -> u64 {
    let [b, e, m] = modexp_lengths(input).map(|l| l.to::<u64>());
    let max_len = b.max(m);
    let words = max_len.div_ceil(8);
    let complexity = if max_len <= 32 { 16 } else { 2 * words * words };
    let head_len = e.min(32) as usize;
    let mut head = [0u8; 32];
    for (i, byte) in head[32 - head_len..].iter_mut().enumerate() {
        *byte = input.get(96 + b as usize + i).copied().unwrap_or(0);
    }
    let head = U256::from_be_bytes(head);
    let head_bits = head.bit_len() as u64;
    let iterations = if e <= 32 {
        head_bits.saturating_sub(1)
    } else {
        16 * (e - 32) + head_bits.saturating_sub(1)
    };
    500u64.max(complexity * iterations.max(1))
}

/// The point evaluation input of a go-kzg-4844 case: versioned hash
/// (`0x01 || sha256(commitment)[1..]`), z, y, commitment, proof. A field
/// that is not hex is left out (the input is then malformed, as the case
/// means it to be).
fn kzg_input(case: &Value) -> Vec<u8> {
    use sha2::Digest as _;
    let field = |k: &str| {
        case["input"][k].as_str().and_then(|s| alloy_primitives::hex::decode(s).ok()).unwrap_or_default()
    };
    let commitment = field("commitment");
    let mut hash: [u8; 32] = sha2::Sha256::digest(&commitment).into();
    hash[0] = 0x01;
    let mut input = hash.to_vec();
    input.extend(field("z"));
    input.extend(field("y"));
    input.extend(commitment);
    input.extend(field("proof"));
    input
}

/// Calibrates the caller's window on the identity precompile (15 gas for an
/// empty input, 18 for one word): pins [`WINDOW_OVERHEAD`] in both modes.
fn calibration(c: &Config) {
    let (ok, gas, out) = call_precompile(c, 0x04, &[]).expect("identity runs");
    assert!(ok && out.is_empty());
    assert_eq!(gas, 15, "the window overhead is {WINDOW_OVERHEAD} on Amsterdam");
    let (ok, gas, out) = call_precompile(c, 0x04, &[7u8; 32]).expect("identity runs");
    assert!(ok && out == vec![7u8; 32]);
    assert_eq!(gas, 18);
    let (ok, gas, _) = call_with(c, 0x04, &[7u8; 32], Some(18)).expect("identity runs");
    assert!(ok);
    assert_eq!(gas, 18, "the bounded window's overhead");
    let (ok, _, _) = call_with(c, 0x04, &[7u8; 32], Some(17)).expect("identity runs");
    assert!(!ok, "17 gas is one short");
}

#[derive(Default)]
struct Tally {
    cases: usize,
    pass: usize,
    failures: Vec<String>,
}

/// One vector's expectation: `Some((output, gas))` for a success, `None`
/// for a failure.
fn expectation(v: &Value, to: u16, from: GasFrom, input: &[u8]) -> Option<(Vec<u8>, u64)> {
    if from == GasFrom::Kzg {
        // FIELD_ELEMENTS_PER_BLOB || BLS_MODULUS (geth's pointEvaluation.json).
        let ok = alloy_primitives::hex::decode(
            "000000000000000000000000000000000000000000000000000000000000100073eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001",
        )
        .expect("hex");
        return (v["output"] == Value::Bool(true)).then_some((ok, 50_000));
    }
    if v.get("ExpectedError").is_some() {
        return None;
    }
    if to == 0x05 && modexp_over_bound(input) {
        // A pre-Osaka modexp vector with an operand over 1,024 bytes:
        // EIP-7823 makes it fail on Amsterdam.
        return None;
    }
    let gas = match from {
        GasFrom::Gas => v["Gas"].as_u64().expect("Gas"),
        GasFrom::GasNew => v["GasNew"].as_u64().expect("GasNew"),
        GasFrom::Oracle => modexp_gas(input),
        GasFrom::Kzg => unreachable!(),
    };
    Some((hex(&v["Expected"]), gas))
}

/// Runs one vector three ways through the P1 executor: with all the
/// caller's gas (output, success, measured gas), with exactly the expected
/// gas (must succeed with the same output), and with one gas less (must
/// fail). A vector that needs more gas than a transaction may carry
/// (EIP-7825's 2^24 cap) can only run out of gas on P1: checked as such.
pub(crate) fn run_vector(c: &Config, to: u16, input: &[u8], want: Option<&(Vec<u8>, u64)>) -> Result<Option<String>, String> {
    let (ok, gas, out) = call_precompile(c, to, input).map_err(|e| format!("harness: {e}"))?;
    let Some((expected, want_gas)) = want else {
        return if ok { Err(format!("expected failure, got success with output 0x{}", alloy_primitives::hex::encode(&out))) } else { Ok(None) };
    };
    if *want_gas >= TX_GAS {
        if ok {
            return Err(format!("succeeded with {gas} gas, under the vector's {want_gas}"));
        }
        return Ok(Some(format!("needs {want_gas} gas, over the transaction cap; checked as an out-of-gas failure")));
    }
    if !ok {
        return Err(format!("failed; expected 0x{} gas {want_gas}", alloy_primitives::hex::encode(expected)));
    }
    if out != *expected {
        return Err(format!("output 0x{} expected 0x{}", alloy_primitives::hex::encode(&out), alloy_primitives::hex::encode(expected)));
    }
    if gas != *want_gas {
        return Err(format!("gas {gas} expected {want_gas}"));
    }
    let exact = u32::try_from(*want_gas).expect("under the cap");
    let (ok, gas, out) = call_with(c, to, input, Some(exact)).map_err(|e| format!("harness: {e}"))?;
    if !ok || out != *expected || gas != *want_gas {
        return Err(format!("with exactly {want_gas} gas: success {ok}, gas {gas}, output 0x{}", alloy_primitives::hex::encode(&out)));
    }
    if exact == 0 {
        return Ok(None);
    }
    let (ok, gas, _) = call_with(c, to, input, Some(exact - 1)).map_err(|e| format!("harness: {e}"))?;
    if ok {
        return Err(format!("succeeded with {} gas, one under the price", exact - 1));
    }
    if gas != *want_gas - 1 {
        return Err(format!("a failure with {} gas consumed {gas}, not all of it", exact - 1));
    }
    Ok(None)
}

fn run_vector_file(c: &Config, root: &Path, file: &str) -> Tally {
    let (to, from) = precompile_of(file);
    let vectors: Vec<Value> = serde_json::from_slice(&std::fs::read(root.join(file)).expect("read")).expect("json");
    let mut tally = Tally::default();
    for v in &vectors {
        tally.cases += 1;
        let name = v["Name"].as_str().or_else(|| v["name"].as_str()).unwrap_or("?");
        let input = if from == GasFrom::Kzg { kzg_input(v) } else { hex(&v["Input"]) };
        let want = expectation(v, to, from, &input);
        match run_vector(c, to, &input, want.as_ref()) {
            Ok(note) => {
                tally.pass += 1;
                if let Some(note) = note {
                    println!("NOTE {file} {name}: {note}");
                }
            }
            Err(why) => tally.failures.push(format!("{file} {name}: {why}; input 0x{}", alloy_primitives::hex::encode(&input))),
        }
    }
    tally
}

/// The vector files and their SHA-256 (of the upstream bytes), as gov5's
/// `internal/testdata/p1precompiles/README.md` lists them:
/// go-ethereum 91bc0a94 `core/vm/testdata/precompiles` (29 files) and
/// execution-spec-tests 10eaa63d vector files (31).
fn sources() -> Vec<(String, String, String)> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/p1_precompile_sources.sha256");
    let text = std::fs::read_to_string(&path).expect("p1_precompile_sources.sha256");
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut parts = l.split_whitespace();
            let sum = parts.next().expect("sum").to_owned();
            let source = parts.next().expect("source").to_owned();
            let file = parts.next().expect("file").to_owned();
            (sum, source, file)
        })
        .collect()
}

/// Every vector of go-ethereum 91bc0a94 and execution-spec-tests 10eaa63d
/// (the files gov5 and n42-26 run), through the P1 executor on chain 94.
#[test]
#[ignore = "needs P1_GETH_VECTORS and P1_EEST_VECTORS (the upstream vector directories)"]
fn precompile_vectors_through_the_p1_executor() {
    use sha2::Digest as _;
    let roots = [("geth", external_dir("P1_GETH_VECTORS")), ("eest", external_dir("P1_EEST_VECTORS"))];
    let c = config(&p1_chain(94));
    calibration(&c);
    // Self-check the modexp oracle against both Osaka-priced files.
    for (source, file, field) in [("geth", "modexp_eip7883.json", "Gas"), ("eest", "eip7883/vectors.json", "GasNew")] {
        let root = &roots.iter().find(|(s, _)| *s == source).expect("root").1;
        let vectors: Vec<Value> = serde_json::from_slice(&std::fs::read(root.join(file)).expect("read")).expect("json");
        for v in &vectors {
            assert_eq!(modexp_gas(&hex(&v["Input"])), v[field].as_u64().expect("gas"), "oracle on {file} {}", v["Name"]);
        }
    }
    let mut all_failures = Vec::new();
    let (mut cases, mut pass) = (0, 0);
    for (sum, source, file) in sources() {
        let root = &roots.iter().find(|(s, _)| *s == source).unwrap_or_else(|| panic!("source {source}")).1;
        let bytes = std::fs::read(root.join(&file)).unwrap_or_else(|e| panic!("{source}/{file}: {e}"));
        assert_eq!(alloy_primitives::hex::encode(sha2::Sha256::digest(&bytes)), sum, "{source}/{file}: sha256");
        let tally = run_vector_file(&c, root, &file);
        println!("VECTORS {source}/{file} | cases {} | pass {} | failures {}", tally.cases, tally.pass, tally.failures.len());
        cases += tally.cases;
        pass += tally.pass;
        all_failures.extend(tally.failures.into_iter().map(|f| format!("{source}/{f}")));
    }
    println!("VECTORS total | cases {cases} | pass {pass} | failures {}", all_failures.len());
    for failure in &all_failures {
        println!("FAIL {failure}");
    }
    assert!(all_failures.is_empty(), "{} vector failures", all_failures.len());
}


// ---------------------------------------------------------------------------
// execution-spec-tests state and transaction tests, Osaka and Amsterdam.
// ---------------------------------------------------------------------------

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

/// `env` as a profile-1 header: the slot is the block's number, PREVRANDAO is
/// zero and there is no blob gas.
fn eest_header(env: &Value) -> n42_header::N42Header {
    let q = |k: &str| quantity(&env[k]);
    n42_header::N42Header::from(alloy_consensus::Header {
        number: q("currentNumber").to::<u64>(),
        timestamp: q("currentTimestamp").to::<u64>(),
        beneficiary: env["currentCoinbase"].as_str().expect("coinbase").parse().expect("address"),
        gas_limit: q("currentGasLimit").to::<u64>(),
        base_fee_per_gas: Some(q("currentBaseFee").to::<u64>()),
        parent_beacon_block_root: Some(B256::ZERO),
        slot_number: Some(q("currentNumber").to::<u64>()),
        withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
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

/// One state-test post entry: `<ok|revert|refused> <gas used> <QMDB root>` and
/// what differs from the fixture.
fn run_eest_case(c: &Config, test: &Value, entry: &Value, header: &n42_header::N42Header) -> (String, Vec<String>) {
    let alloc: BTreeMap<Address, alloy_genesis::GenesisAccount> =
        serde_json::from_value(test["pre"].clone()).expect("an alloc");
    let genesis = B256::with_last_byte(1);
    let mut forest = n42_qmdb_state::QmdbForest::genesis(genesis, &n42_qmdb_reth::changes_from_alloc(&alloc)).expect("a tree");
    let leaf = n42_qmdb_reth::system_caller_leaf_at(&**c.chain_spec(), header.timestamp);
    let run = || {
        let tx = crate::profile1_vectors::decode(&hex(&entry["txbytes"]))?;
        let sender = tx.try_recover().map_err(|e| e.to_string())?;
        run_tx(c, eest_pre(&test["pre"]), header.clone(), tx, sender)
    };
    let (stock, fast) = (run(), crate::fast_handler::as_batch(run));
    let mut why = Vec::new();
    let same = match (&stock, &fast) {
        (Ok(a), Ok(b)) => a.receipt == b.receipt && a.bundle.state == b.bundle.state,
        (a, b) => a.is_err() && b.is_err(),
    };
    if !same {
        why.push("the fast transfer differs from the stock handler".to_owned());
    }
    let expected = entry.get("expectException").and_then(Value::as_str);
    let out = match stock {
        Ok(out) => out,
        Err(e) => {
            if expected.is_none() {
                why.push(format!("refused: {e}"));
            }
            return (format!("refused 0 {}", forest.root()), why);
        }
    };
    if let Some(exception) = expected {
        why.push(format!("accepted; the fixture expects {exception}"));
    }
    let ops = n42_qmdb_reth::sorted_operations_from_execution(&out.bundle, leaf);
    let root = forest.compute_operations(genesis, ops).expect("the block applies").root;
    let status = if out.receipt.success { "ok" } else { "revert" };
    let line = format!("{status} {} {root}", out.receipt.cumulative_gas_used);
    let Some(receipt) = entry.get("receipt") else { return (line, why) };
    if out.receipt.success != receipt["status"].as_bool().expect("status") {
        why.push(format!("status {status}"));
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
    why.extend(post_differences(&out.post, &entry["state"]));
    (line, why)
}

/// The JSON files under `dir`, sorted.
fn json_files(dir: PathBuf) -> Vec<PathBuf> {
    let (mut files, mut stack) = (Vec::new(), vec![dir]);
    while let Some(path) = stack.pop() {
        if path.is_dir() {
            stack.extend(std::fs::read_dir(&path).expect("a directory").map(|e| e.expect("entry").path()));
        } else if path.extension().is_some_and(|e| e == "json") {
            files.push(path);
        }
    }
    files.sort();
    files
}

/// The one field that a profile-1 header fixes and that alone makes `entry`
/// differ: with the fixture's value in it, and in it only, all agrees.
fn eest_rule(c: &Config, test: &Value, entry: &Value) -> Option<&'static str> {
    let env = |k: &str| test["env"].get(k).map(quantity).unwrap_or_default();
    let header = || eest_header(&test["env"]);
    let (mut slot, mut random, mut blobs) = (header(), header(), header());
    slot.slot_number = Some(env("slotNumber").to::<u64>());
    random.mix_hash = env("currentRandom").into();
    blobs.excess_blob_gas = Some(env("currentExcessBlobGas").to::<u64>());
    [("slot", slot), ("PREVRANDAO", random), ("excess blob gas", blobs)]
        .into_iter()
        .find(|(_, header)| run_eest_case(c, test, entry, header).1.is_empty())
        .map(|(rule, _)| rule)
}

fn eest_file(path: &Path) -> BTreeMap<String, Value> {
    serde_json::from_slice(&std::fs::read(path).expect("read")).expect("a fixture file")
}

/// Osaka (Amsterdam past every block) and Amsterdam: the fixtures' names.
fn eest_forks() -> [(&'static str, &'static str, Config); 2] {
    [
        ("Osaka", "for_osaka", config(&p1_chain_from(1, u64::from(u32::MAX)))),
        ("Amsterdam", "for_amsterdam", config(&p1_chain(1))),
    ]
}

/// Every Osaka and Amsterdam state test without blobs of execution-spec-tests
/// v21.0.3, run whole through the P1 executor.
#[test]
#[ignore = "needs P1_EEST_FIXTURES (execution-spec-tests v21.0.3)"]
fn eest_state_tests_through_the_p1_executor() {
    use sha2::Digest as _;
    let root = external_dir("P1_EEST_FIXTURES").join("fixtures/state_tests");
    let hits = crate::fast_handler::hits();
    let (mut lines, mut by_rule, mut differ) = (Vec::new(), Vec::new(), Vec::new());
    for (fork, dir, c) in &eest_forks() {
        let files = json_files(root.join(dir));
        let next = std::sync::atomic::AtomicUsize::new(0);
        let work = || {
            let (mut lines, mut by_rule, mut differ) = (Vec::new(), Vec::new(), Vec::new());
            while let Some(path) = files.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                for (name, test) in eest_file(path) {
                    for (index, entry) in test["post"][fork].as_array().expect("the fork's post").iter().enumerate() {
                        if entry["txbytes"].as_str().expect("txbytes").starts_with("0x03") {
                            continue;
                        }
                        let (line, why) = run_eest_case(c, &test, entry, &eest_header(&test["env"]));
                        lines.push(format!("{name} {index} {line}\n"));
                        if !why.is_empty() {
                            match eest_rule(c, &test, entry) {
                                Some(rule) => by_rule.push(format!("{name} {index} {rule}")),
                                None => differ.push(format!("{name} {index}: {}", why.join("; "))),
                            }
                        }
                    }
                }
            }
            (lines, by_rule, differ)
        };
        std::thread::scope(|scope| {
            let spawn = || std::thread::Builder::new().stack_size(256 << 20).spawn_scoped(scope, work).expect("a thread");
            for thread in [spawn(), spawn(), spawn(), spawn()] {
                let (l, r, d) = thread.join().expect("the cases ran");
                lines.extend(l);
                by_rule.extend(r);
                differ.extend(d);
            }
        });
    }
    lines.sort();
    by_rule.sort();
    let all = lines.concat();
    let sha256 = alloy_primitives::hex::encode(sha2::Sha256::digest(&all));
    println!("EEST state tests | lines {} | by rule {} | differ {} | sha256 {sha256}", lines.len(), by_rule.len(), differ.len());
    if let Some(path) = std::env::var_os("P1_EEST_LINES") {
        std::fs::write(path, all).expect("the lines");
    }
    for line in &by_rule {
        println!("RULE {line}");
    }
    for line in &differ {
        println!("DIFFERS {line}");
    }
    assert_eq!((lines.len(), by_rule.len()), (30_027, 49), "the cases of v21.0.3 without type 3, and those a profile-1 header changes");
    assert!(differ.is_empty(), "{} state tests differ", differ.len());
    assert_eq!(sha256, "3443d328f9a7576e9c75ec49fe22ff97f5c4a461ec713ec5bd5ed96dfc27849c", "the clients' common lines");
    assert!(crate::fast_handler::hits() > hits, "the fast transfer took its cases");
}

/// The transaction tests of both forks: the decoder, the sender recovery and
/// the executor's checks (the chain id and an empty authorization list are
/// judged there), with a sender that can pay, take or refuse what the fixture
/// does.
#[test]
#[ignore = "needs P1_EEST_FIXTURES (execution-spec-tests v21.0.3)"]
fn eest_transaction_tests_through_the_p1_executor() {
    let root = external_dir("P1_EEST_FIXTURES").join("fixtures/transaction_tests");
    let (mut cases, mut differ) = (0, Vec::new());
    for (fork, dir, c) in &eest_forks() {
        for (name, test) in json_files(root.join(dir)).iter().flat_map(|path| eest_file(path)) {
            cases += 1;
            let want = &test["result"][fork];
            let ours = crate::profile1_vectors::decode(&hex(&test["txbytes"])).and_then(|tx| {
                let (sender, hash) = (tx.try_recover().map_err(|e| e.to_string())?, *tx.tx_hash());
                let mut pre = CacheDB::new(EmptyDB::default());
                let funded = AccountInfo { balance: U256::MAX >> 1, nonce: tx.nonce(), ..Default::default() };
                pre.insert_account_info(&sender, funded);
                run_tx(c, pre, plain_header(COINBASE), tx, sender)?;
                Ok((sender, hash))
            });
            match (&ours, want.get("exception")) {
                (Err(_), Some(_)) => {}
                (Ok((sender, hash)), None)
                    if want["sender"].as_str().expect("sender").parse() == Ok(*sender)
                        && crate::profile1_vectors::b256(&want["hash"]) == *hash => {}
                _ => differ.push(format!("{name}: {ours:?}, fixture {want}")),
            }
        }
    }
    for line in &differ {
        println!("DIFFERS {line}");
    }
    assert_eq!(cases, 188, "the cases of v21.0.3");
    assert!(differ.is_empty(), "{} transaction tests differ", differ.len());
}

// ---------------------------------------------------------------------------
// execution-spec-tests blocks of several transactions, Osaka and Amsterdam.
// ---------------------------------------------------------------------------

/// What blocks gave: their lines, what differs (from the fixture, or between
/// the two roads), and how many went side by side or why not.
#[derive(Default)]
struct EestBlocks {
    lines: Vec<String>,
    differ: Vec<String>,
    roads: BTreeMap<String, u64>,
}

/// A case's blocks in order as an import runs them: one transaction after
/// the other, and with the leading transfers side by side.
fn run_eest_blocks(c: &Config, name: &str, test: &Value, out: &mut EestBlocks) {
    use alloy_rlp::Decodable as _;
    use reth_evm::execute::Executor as _;
    let alloc: BTreeMap<Address, alloy_genesis::GenesisAccount> = serde_json::from_value(test["pre"].clone()).expect("an alloc");
    let mut parent = crate::profile1_vectors::b256(&test["genesisBlockHeader"]["hash"]);
    let mut forest = n42_qmdb_state::QmdbForest::genesis(parent, &n42_qmdb_reth::changes_from_alloc(&alloc)).expect("a tree");
    let mut db = eest_pre(&test["pre"]);
    for (place, fixture) in test["blocks"].as_array().expect("blocks").iter().enumerate() {
        let fields = &fixture["blockHeader"];
        let mut header = eest_header(&serde_json::json!({
            "currentNumber": fields["number"], "currentTimestamp": fields["timestamp"], "currentCoinbase": fields["coinbase"],
            "currentGasLimit": fields["gasLimit"], "currentBaseFee": fields["baseFeePerGas"],
        }));
        header.parent_hash = parent;
        let number = header.number;
        db.cache.block_hashes.insert(U256::from(number - 1), parent);
        let rlp = hex(&fixture["rlp"]);
        let mut rest = rlp.as_slice();
        alloy_rlp::Header::decode(&mut rest).expect("a block");
        let skip = alloy_rlp::Header::decode(&mut rest).expect("a header").payload_length;
        rest = &rest[skip..];
        let transactions = Vec::<N42TxEnvelope>::decode(&mut rest).expect("transactions");
        let senders = transactions.iter().map(|tx| tx.try_recover().expect("a sender")).collect();
        let body = n42_tx_types::BlockBody { transactions, ommers: Vec::new(), withdrawals: Some(Vec::new().into()) };
        let block = reth_primitives_traits::RecoveredBlock::new_unhashed(n42_tx_types::Block::new(header, body), senders);
        let leaf = n42_qmdb_reth::system_caller_leaf_at(&**c.chain_spec(), block.header().timestamp);
        let mut line = |output: &reth_evm::BlockExecutionOutput<n42_tx_types::Receipt>| {
            let receipts = crate::hotstuff_consensus::gov5_receipt_root_bloom(&output.result.receipts).0;
            let ops = n42_qmdb_reth::sorted_operations_from_execution(&output.state, leaf);
            let prepared = forest.compute_operations(parent, ops).expect("the block applies");
            (format!("{name} {place} ok {} {receipts} {}\n", output.result.gas_used, prepared.root), prepared)
        };
        let stock = c.executor(db.clone()).execute(&block);
        let dispatch = crate::parallel_transfer::Dispatch::LargestFirst(4);
        let fast = match crate::parallel_build::import_block(c, &block, db.clone(), &|| Some(db.clone()), dispatch, None) {
            Ok((output, _)) => Ok((line(&output).0, output.result)),
            Err(why) => Err(why.to_string().replace(|c: char| c.is_ascii_digit(), "")),
        };
        *out.roads.entry(fast.as_ref().map_or_else(Clone::clone, |_| "side by side".to_owned())).or_default() += 1;
        let stock = match stock {
            Ok(stock) => stock,
            Err(why) => {
                out.differ.push(format!("{name} {place} refused: {why}"));
                out.lines.push(format!("{name} {place} refused 0 {} {}\n", B256::ZERO, forest.root()));
                break;
            }
        };
        let (text, prepared) = line(&stock);
        if fast.is_ok_and(|fast| fast != (text.clone(), stock.result.clone())) {
            out.differ.push(format!("{name} {place}: the two roads differ"));
        }
        out.lines.push(text);
        let ours: Vec<_> = stock.result.receipts.iter().map(|r| (r.success, r.cumulative_gas_used)).collect();
        let theirs = fixture["receipts"].as_array().map(|receipts| {
            let receipt = |r: &Value| (r["status"] == true, quantity(&r["cumulativeGasUsed"]).to::<u64>());
            receipts.iter().map(receipt).collect::<Vec<_>>()
        });
        if theirs.is_some_and(|theirs| theirs != ours) || quantity(&fields["gasUsed"]) != U256::from(stock.result.gas_used) {
            out.differ.push(format!("{name} {place}: gas {} {ours:?}", stock.result.gas_used));
        }
        parent = crate::profile1_vectors::b256(&fields["hash"]);
        forest.insert(parent, number, prepared).expect("filed");
        crate::profile1_vectors::apply(&mut db, &stock.state);
    }
}

/// Every Osaka and Amsterdam block test of execution-spec-tests v21.0.3 that
/// has a block of several transactions and nothing that profile 1 lacks.
#[test]
#[ignore = "needs P1_EEST_FIXTURES (execution-spec-tests v21.0.3)"]
fn eest_blocks_through_the_p1_import() {
    use sha2::Digest as _;
    let root = external_dir("P1_EEST_FIXTURES").join("fixtures/blockchain_tests");
    let (mut cases, mut all) = (0, EestBlocks::default());
    for (_, dir, c) in &eest_forks() {
        for (name, test) in json_files(root.join(dir)).iter().flat_map(|path| eest_file(path)) {
            let blocks = test["blocks"].as_array().expect("blocks");
            let transactions = |b: &Value| b["transactions"].as_array().cloned().unwrap_or_default();
            let left_out = |b: &Value| {
                b.get("expectException").is_some()
                    || b["withdrawals"].as_array().is_some_and(|w| !w.is_empty())
                    || transactions(b).iter().any(|tx| tx["type"] == "0x03")
            };
            if name.contains("state_test") || !blocks.iter().any(|b| transactions(b).len() > 1) || blocks.iter().any(left_out) {
                continue;
            }
            cases += 1;
            run_eest_blocks(c, &name, &test, &mut all);
        }
    }
    all.lines.sort();
    let text = all.lines.concat();
    let sha256 = alloy_primitives::hex::encode(sha2::Sha256::digest(&text));
    println!("EEST blocks | cases {cases} | lines {} | {:?} | sha256 {sha256}", all.lines.len(), all.roads);
    if let Some(path) = std::env::var_os("P1_EEST_BLOCK_LINES") {
        std::fs::write(path, text).expect("the lines");
    }
    for line in &all.differ {
        println!("DIFFERS {line}");
    }
    assert_eq!((cases, all.lines.len()), (1_364, 1_783), "the cases of v21.0.3");
    assert!(all.differ.is_empty(), "{} blocks differ", all.differ.len());
    assert_eq!(sha256, "3da321bbcde872030e87bccaa277d7055edeba74a6b15eca66f7e03987ecc56b", "the clients' common lines");
}
