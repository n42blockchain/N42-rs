// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Cross-client vectors and pins on Profile 1, read back through
//! `N42EvmConfig` (chain 94's rules: every fork through Amsterdam at 0).
//!
//! - `testdata/p1_7702_oog_vector.json`: a type-4 transaction whose
//!   authorization is valid but whose gas limit is exactly the intrinsic
//!   gas, so the EIP-2780 runtime authorization charge runs out of gas: the
//!   top frame halts, the delegation is dropped. Written by
//!   `write_p1_7702_oog_vector` (`P1_WRITE_VECTORS=1`), read back by
//!   `p1_7702_oog_vector_reads_back`.
//! - `testdata/p256_length_vectors.json`: gov5's P256VERIFY length-boundary
//!   vectors (v2, byte-identical copy), read back by
//!   `p256_length_vectors_read_back`.
//! - `testdata/p1_precompile_derived_vectors.json`: gov5's 39 derived
//!   precompile vectors (byte-identical copy of `derived_vectors.json`), read
//!   back by `p1_precompile_derived_vectors_read_back`.
//! - The full active hardfork set of a profile-1 chain spec, and evm2's
//!   spec id at genesis.

use crate::{
    p1_precompile_suites::{call_precompile, p1_chain, plain_header, run_tx},
    profile1_vectors::{config, hex},
};
use alloy_consensus::{SignableTransaction as _, TxEip7702};
use alloy_eips::{
    eip2718::Encodable2718 as _,
    eip7702::{Authorization, SignedAuthorization},
};
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_signer::SignerSync as _;
use alloy_signer_local::PrivateKeySigner;
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, CacheDB, EmptyDB},
};
use n42_tx_types::N42TxEnvelope;
use reth_chainspec::{EthereumHardfork, EthereumHardforks as _, ForkCondition};
use reth_evm::ConfigureEvm as _;
use reth_primitives_traits::SignedTransaction as _;
use serde_json::{json, Value};
use std::path::PathBuf;

fn testdata(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata").join(name)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    alloy_primitives::hex::encode(sha2::Sha256::digest(bytes))
}

/// The digest `testdata/SHA256SUMS` records for `name`.
fn recorded_sum(name: &str) -> String {
    let sums = std::fs::read_to_string(testdata("SHA256SUMS")).expect("SHA256SUMS");
    sums.lines()
        .find_map(|l| l.strip_suffix(name).map(|s| s.trim().to_owned()))
        .unwrap_or_else(|| panic!("{name} is not in SHA256SUMS"))
}

// ---------------------------------------------------------------------------
// EIP-7702 runtime out-of-gas vector.
// ---------------------------------------------------------------------------

const CHAIN: u64 = 94;
const COINBASE: Address = alloy_primitives::address!("0x00000000000000000000000000000000000c0b01");
const DELEGATE: Address = alloy_primitives::address!("0x0000000000000000000000000000000000007702");
const MAX_FEE: u128 = 2_000_000_000;
const PRIORITY: u128 = 1_000_000_000;
const FUND: u128 = 1_000_000_000_000_000_000;

fn signer(label: &str) -> PrivateKeySigner {
    PrivateKeySigner::from_bytes(&keccak256(label.as_bytes())).expect("a key")
}

fn sender_key() -> PrivateKeySigner {
    signer("n42/p1-7702-oog/sender")
}

fn authority_key() -> PrivateKeySigner {
    signer("n42/p1-7702-oog/authority")
}

/// The authority's authorization: delegate to [`DELEGATE`] on chain 94 at
/// nonce 0 (valid).
fn authorization() -> SignedAuthorization {
    let auth = Authorization { chain_id: U256::from(CHAIN), address: DELEGATE, nonce: 0 };
    let signature = authority_key().sign_hash_sync(&auth.signature_hash()).expect("signs");
    auth.into_signed(signature)
}

/// The type-4 transaction from the sender at nonce 0 to the authority (no
/// value, no data) carrying [`authorization`], with `gas_limit`.
fn delegation_tx(gas_limit: u64) -> N42TxEnvelope {
    let tx = TxEip7702 {
        chain_id: CHAIN,
        nonce: 0,
        gas_limit,
        max_fee_per_gas: MAX_FEE,
        max_priority_fee_per_gas: PRIORITY,
        to: authority_key().address(),
        authorization_list: vec![authorization()],
        ..Default::default()
    };
    let signature = sender_key().sign_hash_sync(&tx.signature_hash()).expect("signs");
    N42TxEnvelope::Eth(alloy_consensus::TxEnvelope::from(tx.into_signed(signature)).into())
}

/// The pre-state: the sender and the authority funded (nonce 0, no code),
/// the delegate holding `STOP`.
fn pre_7702() -> CacheDB<EmptyDB> {
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(&sender_key().address(), AccountInfo { balance: U256::from(FUND), ..Default::default() });
    db.insert_account_info(&authority_key().address(), AccountInfo { balance: U256::from(FUND), ..Default::default() });
    db.insert_account_info(&DELEGATE, AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0x00]))));
    db
}

/// Runs the transaction with `gas_limit` through the P1 executor.
fn run_7702(gas_limit: u64) -> Result<crate::p1_precompile_suites::Outcome, String> {
    let c = config(&p1_chain(CHAIN));
    let tx = delegation_tx(gas_limit);
    let sender = tx.try_recover().expect("signed");
    run_tx(&c, pre_7702(), plain_header(COINBASE), tx, sender)
}

fn account_json(db: &CacheDB<EmptyDB>, who: &Address) -> Value {
    let info = db.cache.accounts.get(who).cloned().flatten().unwrap_or_default();
    let code = info
        .code
        .clone()
        .or_else(|| db.cache.contracts.get(&info.code_hash).cloned())
        .map(|c| c.original_bytes())
        .unwrap_or_default();
    json!({
        "balance": format!("{:#x}", info.balance),
        "nonce": info.nonce,
        "code": format!("0x{}", alloy_primitives::hex::encode(&code)),
    })
}

fn outcome_json(out: &crate::p1_precompile_suites::Outcome, gas_limit: u64) -> Value {
    let tx = delegation_tx(gas_limit);
    json!({
        "gasLimit": gas_limit,
        "raw": format!("0x{}", alloy_primitives::hex::encode(tx.encoded_2718())),
        "hash": format!("{:#x}", keccak256(tx.encoded_2718())),
        "status": u8::from(out.receipt.success),
        "gasUsed": out.receipt.cumulative_gas_used,
        "logs": out.receipt.logs.len(),
        "block": {
            "receiptsRoot": format!("{:#x}", crate::gov5_receipt_root_bloom(std::slice::from_ref(&out.receipt)).0),
            "gasUsed": out.block_gas_used,
            "regularGasUsed": out.block_regular_gas_used,
            "stateGasUsed": out.block_state_gas_used,
        },
        "post": {
            format!("{:#x}", sender_key().address()): account_json(&out.post, &sender_key().address()),
            format!("{:#x}", authority_key().address()): account_json(&out.post, &authority_key().address()),
            format!("{COINBASE:#x}"): account_json(&out.post, &COINBASE),
        },
    })
}

/// The smallest gas limit the executor accepts (the intrinsic gas).
fn intrinsic_limit() -> u64 {
    let (mut lo, mut hi) = (21_000u64, 1_000_000u64);
    assert!(run_7702(hi).is_ok(), "accepted with {hi}");
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if run_7702(mid).is_ok() {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo
}

const CONTRAST_GAS: u64 = 500_000;

fn vector_7702() -> Value {
    let limit = intrinsic_limit();
    let refused = run_7702(limit - 1).err().expect("one under the intrinsic gas is refused");
    let oog = run_7702(limit).expect("accepted");
    let contrast = run_7702(CONTRAST_GAS).expect("accepted");
    let auth = authorization();
    json!({
        "format": "n42-p1-7702-oog/2",
        "description": "A type-4 transaction whose single authorization is valid (chain 94, nonce 0, authority funded, no code) and whose gas limit is exactly the intrinsic gas. On Amsterdam (EIP-2780 with EIP-8037) the authorization's runtime charge (ACCOUNT_WRITE execution gas and the delegation bytes' state gas) runs out of gas, so the top frame halts: status 0, the delegation is rolled back (the authority keeps no code and nonce 0), the sender's nonce is consumed and all execution gas is charged. `contrast` is the same transaction with a gas limit of 500000: the delegation is applied. v2 adds `block`: the receiptsRoot (gov5's receipt encoding) and the header gasUsed of a block holding the transaction alone (EIP-8037: the larger of the regular and state dimensions).",
        "rules": "Profile 1, chain 94: every fork through Amsterdam at 0 (V1 genesis_8s.json with chainId 94); evm2 66687c18 Amsterdam; executed as the only transaction of the block, no system calls",
        "generator": "n42-rs crates/n42/engine-types/src/p1_shared_vectors.rs (N42EvmConfig stock block executor)",
        "env": {
            "number": 1,
            "timestamp": 1000,
            "coinbase": format!("{COINBASE:#x}"),
            "gasLimit": 30_000_000,
            "baseFee": 7,
            "parentBeaconRoot": format!("{:#x}", B256::ZERO),
            "excessBlobGas": 0,
        },
        "keys": {
            "sender": "keccak256(\"n42/p1-7702-oog/sender\")",
            "authority": "keccak256(\"n42/p1-7702-oog/authority\")",
        },
        "pre": {
            format!("{:#x}", sender_key().address()): { "balance": format!("{FUND:#x}"), "nonce": 0, "code": "0x" },
            format!("{:#x}", authority_key().address()): { "balance": format!("{FUND:#x}"), "nonce": 0, "code": "0x" },
            format!("{DELEGATE:#x}"): { "balance": "0x0", "nonce": 0, "code": "0x00" },
        },
        "tx": {
            "type": 4,
            "chainId": CHAIN,
            "nonce": 0,
            "sender": format!("{:#x}", sender_key().address()),
            "to": format!("{:#x}", authority_key().address()),
            "value": "0x0",
            "data": "0x",
            "maxFeePerGas": MAX_FEE,
            "maxPriorityFeePerGas": PRIORITY,
            "authorizationList": [{
                "chainId": CHAIN,
                "address": format!("{DELEGATE:#x}"),
                "nonce": 0,
                "authority": format!("{:#x}", authority_key().address()),
                "yParity": auth.y_parity(),
                "r": format!("{:#x}", auth.r()),
                "s": format!("{:#x}", auth.s()),
            }],
        },
        "intrinsicGas": limit,
        "oneUnderIntrinsic": { "gasLimit": limit - 1, "raw": format!("0x{}", alloy_primitives::hex::encode(delegation_tx(limit - 1).encoded_2718())), "refused": refused },
        "expected": outcome_json(&oog, limit),
        "contrast": outcome_json(&contrast, CONTRAST_GAS),
    })
}

/// Writes `testdata/p1_7702_oog_vector.json` (`P1_WRITE_VECTORS=1`).
#[test]
#[ignore = "writes the vector file; run with P1_WRITE_VECTORS=1"]
fn write_p1_7702_oog_vector() {
    assert_eq!(std::env::var("P1_WRITE_VECTORS").as_deref(), Ok("1"), "set P1_WRITE_VECTORS=1");
    let text = serde_json::to_string_pretty(&vector_7702()).expect("json") + "\n";
    std::fs::write(testdata("p1_7702_oog_vector.json"), &text).expect("write");
    println!("p1_7702_oog_vector.json sha256 {}", sha256_hex(text.as_bytes()));
}

/// The 7702 out-of-gas vector, executed again from its own fields: the
/// pre-state, the signed transactions (decoded and sender-recovered), and
/// every expected field.
#[test]
fn p1_7702_oog_vector_reads_back() {
    let raw = std::fs::read(testdata("p1_7702_oog_vector.json")).expect("the vector");
    assert_eq!(sha256_hex(&raw), recorded_sum("p1_7702_oog_vector.json"), "the vector's SHA256SUMS line");
    let v: Value = serde_json::from_slice(&raw).expect("json");
    assert_eq!(v["format"], "n42-p1-7702-oog/2");
    let c = config(&p1_chain(v["tx"]["chainId"].as_u64().expect("chain id")));

    let mut pre = CacheDB::new(EmptyDB::default());
    for (who, account) in v["pre"].as_object().expect("pre") {
        let who: Address = who.parse().expect("an address");
        let mut info = AccountInfo {
            balance: account["balance"].as_str().expect("balance").parse().expect("U256"),
            nonce: account["nonce"].as_u64().expect("nonce"),
            ..Default::default()
        };
        let code = hex(&account["code"]);
        if !code.is_empty() {
            info = info.with_code(Bytecode::new_raw(code.into()));
        }
        pre.insert_account_info(&who, info);
    }
    let env = &v["env"];
    assert_eq!(env["number"], 1);
    assert_eq!(env["timestamp"], 1000);
    assert_eq!(env["gasLimit"], 30_000_000);
    assert_eq!(env["baseFee"], 7);
    let coinbase: Address = env["coinbase"].as_str().expect("coinbase").parse().expect("address");
    let run = |raw: &Value| {
        let tx = crate::profile1_vectors::decode(&hex(raw)).expect("the transaction decodes");
        let sender = tx.try_recover().expect("signed");
        assert_eq!(format!("{sender:#x}"), v["tx"]["sender"].as_str().expect("sender"));
        run_tx(&c, pre.clone(), plain_header(coinbase), tx, sender)
    };

    assert!(run(&v["oneUnderIntrinsic"]["raw"]).is_err(), "one gas under the intrinsic gas is refused");
    for case in ["expected", "contrast"] {
        let want = &v[case];
        let out = run(&want["raw"]).unwrap_or_else(|e| panic!("{case}: refused: {e}"));
        assert_eq!(u8::from(out.receipt.success), want["status"].as_u64().expect("status") as u8, "{case}: status");
        assert_eq!(out.receipt.cumulative_gas_used, want["gasUsed"].as_u64().expect("gasUsed"), "{case}: gasUsed");
        assert_eq!(out.receipt.logs.len() as u64, want["logs"].as_u64().expect("logs"), "{case}: logs");
        let root = crate::gov5_receipt_root_bloom(std::slice::from_ref(&out.receipt)).0;
        assert_eq!(format!("{root:#x}"), want["block"]["receiptsRoot"].as_str().expect("root"), "{case}: receiptsRoot");
        assert_eq!(out.block_gas_used, want["block"]["gasUsed"].as_u64().expect("block gas"), "{case}: block gasUsed");
        assert_eq!(out.block_gas_used, out.block_regular_gas_used.max(out.block_state_gas_used), "{case}: EIP-8037 block gas");
        for (who, account) in want["post"].as_object().expect("post") {
            let who: Address = who.parse().expect("an address");
            assert_eq!(&account_json(&out.post, &who), account, "{case}: post {who}");
        }
    }
    // The outcome the vector states, independent of the numbers.
    let authority = v["tx"]["authorizationList"][0]["authority"].as_str().expect("authority");
    assert_eq!(v["expected"]["status"], 0, "the top frame halts");
    assert_eq!(v["expected"]["gasUsed"], v["intrinsicGas"], "all the gas is charged");
    assert_eq!(v["expected"]["post"][authority]["code"], "0x", "the delegation is dropped");
    assert_eq!(v["expected"]["post"][authority]["nonce"], 0, "the authority's nonce is not bumped");
    assert_eq!(v["expected"]["post"][v["tx"]["sender"].as_str().unwrap()]["nonce"], 1, "the sender's nonce is consumed");
    let designator = format!("0xef0100{}", &v["tx"]["authorizationList"][0]["address"].as_str().unwrap()[2..]);
    assert_eq!(v["contrast"]["status"], 1);
    assert_eq!(v["contrast"]["post"][authority]["code"], designator.as_str(), "with enough gas the delegation is applied");
    assert_eq!(v["contrast"]["post"][authority]["nonce"], 1);
    // gov5's values for the same blocks (prefix and suffix of the root).
    let gov5 = [("expected", "0xd527e467", "0f51", 22_816), ("contrast", "0x2713c726", "a0b2", 35_190)];
    for (case, prefix, suffix, gas) in gov5 {
        let root = v[case]["block"]["receiptsRoot"].as_str().expect("root");
        assert!(root.starts_with(prefix) && root.ends_with(suffix), "{case}: receiptsRoot {root} against gov5's {prefix}..{suffix}");
        assert_eq!(v[case]["block"]["gasUsed"], gas, "{case}: block gasUsed against gov5's");
    }
    // The file is what this node computes now.
    assert_eq!(vector_7702(), v, "the vector matches a fresh run");
}

// ---------------------------------------------------------------------------
// P256VERIFY length boundary (gov5's v2 file).
// ---------------------------------------------------------------------------

/// gov5's P256VERIFY length-boundary vectors (v2, 11 cases), each CALLed
/// through the P1 executor: success, return data and gas (6,900 whatever
/// the length) as the file states. EIP-7951: any input not 160 bytes long
/// returns empty output.
#[test]
fn p256_length_vectors_read_back() {
    let raw = std::fs::read(testdata("p256_length_vectors.json")).expect("the vectors");
    assert_eq!(
        sha256_hex(&raw),
        "4c45de7d6084ab029218cb77c381649222d8479e4e7e46c64ba39de26d0c3568",
        "gov5's p256-length-v2 file, byte-identical"
    );
    assert_eq!(sha256_hex(&raw), recorded_sum("p256_length_vectors.json"));
    let cases: Vec<Value> = serde_json::from_slice(&raw).expect("json");
    assert_eq!(cases.len(), 11);
    let c = config(&p1_chain(94));
    let mut failures = Vec::new();
    for case in &cases {
        let name = case["name"].as_str().expect("name");
        let input = hex(&case["input_hex"]);
        let expected = hex(&case["expected_output_hex"]);
        let want_gas = case["gas"].as_u64().expect("gas");
        let (ok, gas, out) = call_precompile(&c, 0x100, &input).expect("the call runs");
        let pass = ok && out == expected && gas == want_gas;
        println!(
            "P256LEN {name} | len {} | output 0x{} | gas {gas} | {}",
            input.len(),
            alloy_primitives::hex::encode(&out),
            if pass { "PASS" } else { "FAIL" }
        );
        if !pass {
            failures.push(format!("{name}: success {ok} gas {gas} output 0x{}", alloy_primitives::hex::encode(&out)));
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}

// ---------------------------------------------------------------------------
// The active hardfork set.
// ---------------------------------------------------------------------------

/// The Ethereum forks a profile-1 chain spec schedules, all at genesis.
/// Amsterdam is not among them: on a profile-1 genesis `amsterdamTime: 0`
/// names gov5's Glamsterdam rule set (`reth_chainspec::qmdb::glamsterdam_time`
/// = 0), which `N42EvmConfig` executes as evm2's Amsterdam, and reth's own
/// Amsterdam bundle stays unscheduled (`crates/chainspec/src/spec.rs`).
const ACTIVE: &[EthereumHardfork] = &[
    EthereumHardfork::Frontier,
    EthereumHardfork::Homestead,
    EthereumHardfork::Tangerine,
    EthereumHardfork::SpuriousDragon,
    EthereumHardfork::Byzantium,
    EthereumHardfork::Constantinople,
    EthereumHardfork::Petersburg,
    EthereumHardfork::Istanbul,
    EthereumHardfork::Berlin,
    EthereumHardfork::London,
    EthereumHardfork::Paris,
    EthereumHardfork::Shanghai,
    EthereumHardfork::Cancun,
    EthereumHardfork::Prague,
    EthereumHardfork::Osaka,
];

fn active_at_genesis(condition: ForkCondition) -> bool {
    match condition {
        ForkCondition::Block(n) => n == 0,
        ForkCondition::Timestamp(t) => t == 0,
        ForkCondition::TTD { total_difficulty, activation_block_number, .. } => {
            total_difficulty.is_zero() && activation_block_number == 0
        }
        ForkCondition::Never => false,
    }
}

fn assert_profile1_forks(spec: &reth_chainspec::ChainSpec, what: &str) {
    for fork in EthereumHardfork::VARIANTS {
        let condition = spec.ethereum_fork_activation(*fork);
        if ACTIVE.contains(fork) {
            assert!(active_at_genesis(condition), "{what}: {fork:?} is active at genesis ({condition:?})");
        } else {
            assert_eq!(condition, ForkCondition::Never, "{what}: {fork:?} is never active");
        }
    }
    // Nothing else is scheduled: every fork of the spec is one of ACTIVE.
    let scheduled: Vec<String> = spec.hardforks.forks_iter().map(|(fork, _)| fork.name().to_owned()).collect();
    let mut want: Vec<String> = ACTIVE.iter().map(|f| f.name().to_owned()).collect();
    let mut got = scheduled.clone();
    want.sort();
    got.sort();
    assert_eq!(got, want, "{what}: the scheduled forks");
    for (fork, condition) in spec.hardforks.forks_iter() {
        assert!(active_at_genesis(condition), "{what}: {} at {condition:?}", fork.name());
    }
    // gov5's Glamsterdam rules from block 0 instead of reth's Amsterdam.
    assert_eq!(reth_chainspec::qmdb::glamsterdam_time(&spec.genesis), Some(0), "{what}: Glamsterdam at 0");
    assert!(reth_chainspec::qmdb::is_n42_native(&spec.genesis), "{what}: N42-native");
    // evm2's spec id at genesis and at the first block.
    let c = config(&std::sync::Arc::new(spec.clone()));
    let genesis = n42_header::N42Header::from(spec.genesis_header().clone());
    assert_eq!(genesis.number, 0);
    assert_eq!(c.evm_env(&genesis).expect("env").spec, evm2::SpecId::AMSTERDAM, "{what}: the genesis spec");
    assert_eq!(c.spec_at(0, 0), evm2::SpecId::AMSTERDAM);
    assert_eq!(c.spec_at(1_000, 1), evm2::SpecId::AMSTERDAM);
    assert_eq!(c.spec_at(u64::MAX, u64::MAX), evm2::SpecId::AMSTERDAM, "{what}: nothing after Amsterdam");
}

/// The genesis the node runs on (`--chain <file>` through the CLI's parser)
/// and the same profile-1 genesis with chain 94's id: exactly the forks
/// Frontier..Osaka scheduled, all at genesis, plus gov5's Glamsterdam rules
/// at 0 (reth's Amsterdam left unscheduled); no DAO, no difficulty-bomb
/// delays, no BPO1-5, no Bogota; evm2's Amsterdam at genesis and nothing
/// after it at any time.
#[test]
fn profile1_activates_exactly_frontier_through_amsterdam_at_genesis() {
    use reth_cli::chainspec::ChainSpecParser as _;
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../qmdb-reth/testdata/profile1/gov5/V1/genesis_8s.json");
    let parsed = n42_qmdb_reth::N42ChainSpecParser::parse(path.to_str().expect("utf-8")).expect("parses");
    assert_profile1_forks(&parsed, "V1 genesis_8s.json (parsed)");
    let chain94 = p1_chain(94);
    assert_profile1_forks(&chain94, "profile-1 genesis on chain 94");
    for bpo in EthereumHardfork::bpo_variants() {
        assert!(!chain94.is_ethereum_fork_active_at_timestamp(*bpo, u64::MAX), "{bpo:?}");
    }
    assert!(!chain94.is_ethereum_fork_active_at_timestamp(EthereumHardfork::Bogota, u64::MAX));
}

// ---------------------------------------------------------------------------
// gov5's derived precompile vectors (39, v1).
// ---------------------------------------------------------------------------

/// gov5's 39 derived precompile vectors (`p1-precompile-derived-v1`,
/// byte-identical copy): one mutation of an upstream vector each, judged by
/// the EIP text. Each runs through the P1 transaction path; a succeeding
/// case with all gas, exactly its price and one gas less (fails), a failing
/// case with all gas and with 100,000 gas (fails, consuming all of it).
#[test]
fn p1_precompile_derived_vectors_read_back() {
    use crate::p1_precompile_suites::{call_with, run_vector};
    let raw = std::fs::read(testdata("p1_precompile_derived_vectors.json")).expect("the vectors");
    assert_eq!(
        sha256_hex(&raw),
        "300a3e0f68b63399bfe9f441f6631345a60021b7641b16cd86051e37272653da",
        "gov5's p1-precompile-derived-v1 derived_vectors.json, byte-identical"
    );
    assert_eq!(sha256_hex(&raw), recorded_sum("p1_precompile_derived_vectors.json"));
    let cases: Vec<Value> = serde_json::from_slice(&raw).expect("json");
    assert_eq!(cases.len(), 39);
    let c = config(&p1_chain(94));
    let mut families = std::collections::BTreeMap::<u16, (usize, usize)>::new();
    let mut failures = Vec::new();
    for case in &cases {
        let name = case["name"].as_str().expect("name");
        let address: Address = case["address"].as_str().expect("address").parse().expect("an address");
        let to = u16::from_be_bytes([address.0[18], address.0[19]]);
        assert!(address.0[..18].iter().all(|b| *b == 0), "{name}: a precompile address");
        let input = hex(&case["input_hex"]);
        let success = case["success"].as_bool().expect("success");
        let want = success.then(|| (hex(&case["expected_output_hex"]), case["gas"].as_u64().expect("gas")));
        let mut verdict = run_vector(&c, to, &input, want.as_ref()).map(|_| ());
        if verdict.is_ok() && !success {
            verdict = match call_with(&c, to, &input, Some(100_000)) {
                Ok((false, 100_000, out)) if out.is_empty() => Ok(()),
                Ok((ok, gas, out)) => Err(format!(
                    "with 100000 gas: success {ok}, gas {gas}, output 0x{}",
                    alloy_primitives::hex::encode(out)
                )),
                Err(e) => Err(format!("harness: {e}")),
            };
        }
        let entry = families.entry(to).or_default();
        entry.0 += 1;
        match verdict {
            Ok(()) => entry.1 += 1,
            Err(why) => failures.push(format!("{address} {name}: {why}")),
        }
    }
    for (to, (cases, pass)) in &families {
        println!("DERIVED {to:#06x} | cases {cases} | pass {pass}");
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
