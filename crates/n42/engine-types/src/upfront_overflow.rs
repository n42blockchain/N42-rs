// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A transaction whose maximum up-front cost (gas limit times fee cap, plus
//! the blob gas cost, plus value) overflows 256 bits is invalid, and so is a
//! block carrying it: geth (`ErrInsufficientFunds`, "required balance exceeds
//! 256 bits"), gov5 and revm (`OverflowPaymentInTransaction`) all refuse it.
//! Upstream evm2 saturated the cost, so a sender with a balance of
//! 2^256 - 1 paid a value of 2^256 - 1 plus gas; the vendored evm2 checks it
//! (`vendor/dependency-repairs/evm2-1.0.0/N42-PROVENANCE.md`).
//!
//! Each transaction type runs through the EVM the node's configuration makes
//! (`N42EvmConfig::evm_with_env`) from a sender holding 2^256 - 1: a cost of
//! exactly the balance executes, one wei more is refused as an overflowing
//! payment. Then the P1 includability vector `refuse_balance_value_overflow`
//! is executed as a block (`N42EvmConfig`'s executor) on its parent state.

use crate::n42_evm::N42EvmConfig;
use alloy_consensus::{Signed, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy};
use alloy_eips::eip7702::{Authorization, SignedAuthorization};
use alloy_primitives::{Address, Bytes, Signature, TxKind, B256, U256};
use evm2::{
    ethereum::TxEnvelope,
    evm::{AccountInfo, CacheDB, EmptyDB},
};
use n42_tx_types::N42TxEnvelope;
use reth_evm::{execute::Executor as _, ConfigureEvm as _};
use reth_primitives_traits::Recovered;
use std::sync::Arc;

type Config = N42EvmConfig<n42_header::N42ChainSpec>;

const SENDER: Address = Address::repeat_byte(0x11);
const RECIPIENT: Address = Address::repeat_byte(0x22);
const GAS_LIMIT: u64 = 100_000;
const FEE: u128 = 100;
const OVERFLOW: &str = "overflow payment in transaction";

/// A Prague/Osaka chain 1143 with `extra` in its config.
fn config(extra: &str) -> Config {
    let genesis: alloy_genesis::Genesis = serde_json::from_str(&format!(
        r#"{{"config":{{"chainId":1143,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,"eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,"istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,"terminalTotalDifficulty":0,"terminalTotalDifficultyPassed":true,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,"osakaTime":0{extra}}},"alloc":{{}}}}"#
    ))
    .expect("genesis");
    N42EvmConfig::new(Arc::new(n42_header::N42ChainSpec::from(reth_chainspec::ChainSpec::from_genesis(genesis))))
}

fn ethereum() -> Config {
    config("")
}

fn native() -> Config {
    config(r#","consensus":"hotstuff","glamsterdamTime":100"#)
}

/// The largest value a transaction whose other costs are `other` can carry
/// from a balance of 2^256 - 1: its up-front cost is then exactly the balance.
fn max_value(other: U256) -> U256 {
    U256::MAX - other
}

fn gas_cost() -> U256 {
    U256::from(GAS_LIMIT) * U256::from(FEE)
}

/// Runs `tx` alone from a sender holding 2^256 - 1: its status, or the refusal.
fn run(c: &Config, tx: impl Into<reth_ethereum_primitives::TransactionSigned>) -> Result<bool, String> {
    let header = n42_header::N42Header::from(alloy_consensus::Header {
        number: 5,
        timestamp: 10,
        gas_limit: 30_000_000,
        base_fee_per_gas: Some(7),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        ..Default::default()
    });
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(&SENDER, AccountInfo { balance: U256::MAX, ..Default::default() });
    let tx = Recovered::new_unchecked(N42TxEnvelope::from(tx.into()), SENDER).map(TxEnvelope::from);
    let env = c.evm_env(&header).expect("env");
    let mut evm = c.evm_with_env(db, env);
    evm.transact(&tx).map(|executed| executed.detach().result.status).map_err(|err| err.to_string())
}

fn signed<T>(tx: T) -> Signed<T> {
    Signed::new_unchecked(tx, Signature::test_signature(), B256::ZERO)
}

fn legacy(value: U256) -> Signed<TxLegacy> {
    signed(TxLegacy {
        chain_id: Some(1143),
        gas_price: FEE,
        gas_limit: GAS_LIMIT,
        to: TxKind::Call(RECIPIENT),
        value,
        ..Default::default()
    })
}

fn eip2930(value: U256) -> Signed<TxEip2930> {
    signed(TxEip2930 {
        chain_id: 1143,
        gas_price: FEE,
        gas_limit: GAS_LIMIT,
        to: TxKind::Call(RECIPIENT),
        value,
        ..Default::default()
    })
}

fn eip1559(to: TxKind, value: U256, input: Bytes) -> Signed<TxEip1559> {
    signed(TxEip1559 {
        chain_id: 1143,
        max_fee_per_gas: FEE,
        gas_limit: GAS_LIMIT,
        to,
        value,
        input,
        ..Default::default()
    })
}

fn eip7702(value: U256) -> Signed<TxEip7702> {
    // An authorization with an invalid signature: skipped, and the list is not empty.
    let authorization = SignedAuthorization::new_unchecked(
        Authorization { chain_id: U256::ZERO, address: Address::repeat_byte(0x33), nonce: 0 },
        0,
        U256::from(1),
        U256::from(1),
    );
    signed(TxEip7702 {
        chain_id: 1143,
        max_fee_per_gas: FEE,
        gas_limit: GAS_LIMIT,
        to: RECIPIENT,
        value,
        authorization_list: vec![authorization],
        ..Default::default()
    })
}

const BLOB_FEE: u128 = 100;

fn eip4844(value: U256) -> Signed<TxEip4844> {
    let mut hash = B256::ZERO;
    hash.0[0] = 1;
    signed(TxEip4844 {
        chain_id: 1143,
        max_fee_per_gas: FEE,
        max_fee_per_blob_gas: BLOB_FEE,
        gas_limit: GAS_LIMIT,
        to: RECIPIENT,
        value,
        blob_versioned_hashes: vec![hash],
        ..Default::default()
    })
}

/// `refused` is the overflowing-payment refusal.
fn assert_overflow(case: &str, refused: Result<bool, String>) {
    let err = refused.expect_err(case);
    assert!(err.contains(OVERFLOW), "{case}: {err}");
}

/// Another repair of the vendored evm2: upstream ends a call frame at 100 MiB
/// of memory, which a chain without a transaction gas cap can pay for.
#[test]
fn gas_alone_bounds_the_memory_of_a_frame() {
    for spec in [evm2::SpecId::PRAGUE, evm2::SpecId::OSAKA, evm2::SpecId::AMSTERDAM] {
        assert_eq!(evm2::Version::base(spec).memory_limit, u64::from(u32::MAX), "{spec:?}");
    }
}

#[test]
fn legacy_upfront_overflow_is_invalid() {
    let c = ethereum();
    assert_eq!(run(&c, legacy(max_value(gas_cost()))), Ok(true), "cost = balance");
    assert_overflow("cost = balance + 1", run(&c, legacy(max_value(gas_cost()) + U256::from(1))));
    assert_overflow("value = 2^256 - 1", run(&c, legacy(U256::MAX)));
}

#[test]
fn eip2930_upfront_overflow_is_invalid() {
    let c = ethereum();
    assert_eq!(run(&c, eip2930(max_value(gas_cost()))), Ok(true), "cost = balance");
    assert_overflow("cost = balance + 1", run(&c, eip2930(max_value(gas_cost()) + U256::from(1))));
}

#[test]
fn eip1559_upfront_overflow_is_invalid() {
    for (chain, c) in [("ethereum", ethereum()), ("native", native())] {
        let call = |value| eip1559(TxKind::Call(RECIPIENT), value, Bytes::new());
        assert_eq!(run(&c, call(max_value(gas_cost()))), Ok(true), "{chain}: cost = balance");
        assert_overflow(chain, run(&c, call(max_value(gas_cost()) + U256::from(1))));
    }
}

/// A native chain's creation over EIP-3860's cap before Amsterdam runs
/// through `native_tx_rules::prepare`, the N42 copy of evm2's stock prepare:
/// the same check.
#[test]
fn native_create_over_initcode_cap_upfront_overflow_is_invalid() {
    let c = native();
    let input = Bytes::from(vec![0u8; evm2::constants::MAX_INITCODE_SIZE + 1]);
    let create = |value| {
        signed(TxEip1559 {
            chain_id: 1143,
            max_fee_per_gas: FEE,
            gas_limit: 16_000_000,
            to: TxKind::Create,
            value,
            input: input.clone(),
            ..Default::default()
        })
    };
    let gas = U256::from(16_000_000u64) * U256::from(FEE);
    assert_eq!(run(&c, create(max_value(gas))), Ok(true), "cost = balance");
    assert_overflow("cost = balance + 1", run(&c, create(max_value(gas) + U256::from(1))));
}

#[test]
fn eip7702_upfront_overflow_is_invalid() {
    let c = ethereum();
    assert_eq!(run(&c, eip7702(max_value(gas_cost()))), Ok(true), "cost = balance");
    assert_overflow("cost = balance + 1", run(&c, eip7702(max_value(gas_cost()) + U256::from(1))));
}

/// The reason named for a type 4 transaction with two faults, a wrong chain id and no
/// authorization, is the chain id, as in the execution specs. It is refused either way.
#[test]
fn a_wrong_chain_id_is_named_before_an_empty_authorization_list() {
    for (chain_id, reason) in [(2, "chain"), (1143, "authorization list")] {
        let mut tx = eip7702(U256::ZERO).into_parts().0;
        (tx.chain_id, tx.authorization_list) = (chain_id, vec![]);
        for c in [ethereum(), native()] {
            let err = run(&c, signed(tx.clone())).expect_err("refused");
            assert!(err.contains(reason), "{chain_id}: {err}");
        }
    }
}

#[test]
fn eip4844_upfront_overflow_is_invalid() {
    // Type 3 on an Ethereum chain (a native chain refuses the type itself).
    let c = ethereum();
    let blob_cost = U256::from(alloy_eips::eip4844::DATA_GAS_PER_BLOB) * U256::from(BLOB_FEE);
    let fitting = max_value(gas_cost() + blob_cost);
    assert_eq!(run(&c, eip4844(fitting)), Ok(true), "cost = balance");
    assert_overflow("cost = balance + 1", run(&c, eip4844(fitting + U256::from(1))));
}

/// `refuse_balance_value_overflow` of the P1 includability vectors: its block
/// executed by `N42EvmConfig`'s executor on the Profile-1 genesis plus the
/// vector's parent state is refused for the overflowing payment.
#[test]
fn p1_vector_refuse_balance_value_overflow_is_refused_by_execution() {
    use crate::profile1_vectors::{block_of, chain, config as p1_config, decode, genesis_state};
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../testdata/p1_includability_vectors.json")).expect("vectors json");
    let vector = vectors["vectors"]
        .as_array()
        .expect("vectors")
        .iter()
        .find(|v| v["name"] == "refuse_balance_value_overflow")
        .expect("the vector");
    assert_eq!(vector["expected"]["result"], "refuse");
    assert_eq!(vector["expected"]["check"], "balance");

    let spec = chain(&serde_json::json!({}));
    assert_eq!(spec.chain.id(), vectors["chain"]["chainId"].as_u64().expect("chain id"));
    let c = p1_config(&spec);
    let mut db = genesis_state(&spec);
    for (who, account) in vector["parentState"].as_object().expect("parent state") {
        let quantity = |field: &str| U256::from_str_radix(account[field].as_str().expect("hex").trim_start_matches("0x"), 16).expect("quantity");
        let info = AccountInfo { balance: quantity("balance"), nonce: quantity("nonce").to::<u64>(), ..Default::default() };
        assert_eq!(account["code"], "0x", "a codeless sender");
        db.insert_account_info(&who.parse::<Address>().expect("address"), info);
    }

    let header = &vector["header"];
    let number = |field: &str| u64::from_str_radix(header[field].as_str().expect("hex").trim_start_matches("0x"), 16).expect("u64");
    let fields = serde_json::json!({
        "number": number("number"),
        "timestamp": number("timestamp"),
        "parentHash": header["parentHash"],
        "coinbase": header["miner"],
        "gasLimit": number("gasLimit"),
        "baseFeePerGas": number("baseFeePerGas"),
        "parentBeaconBlockRoot": header["parentBeaconBlockRoot"],
        "slotNumber": number("slotNumber"),
    });
    let txs = vector["body"]["transactions"]
        .as_array()
        .expect("transactions")
        .iter()
        .map(|raw| decode(&crate::profile1_vectors::hex(raw)).expect("decodes"))
        .collect();
    let block = block_of(&spec, &fields, txs).expect("a block");
    let refused = c.executor(db).execute(&block).expect_err("the import refuses the block");
    assert!(refused.to_string().contains(OVERFLOW), "{refused}");
}
