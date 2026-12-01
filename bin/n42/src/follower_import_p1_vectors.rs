// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! rs's CURRENT includability check against the Profile-1 includability
//! vectors (`crates/n42/engine-types/testdata/p1_includability_vectors.json`,
//! `docs/P1_INCLUDABILITY_DRAFT.md`).
//!
//! What runs: [`check_includable`], the direct-import path's pre-vote check
//! (`import_foreign_block`, `N42_FOLLOWER_DIRECT_IMPORT`). **A Profile-1
//! validator does not call it today**: its JSON Engine API path drops the
//! early `checked` answer (`n42-h2-execution` `el.rs` `new_payload_checked`,
//! `n42-h2-el-rpc` `engine.rs`), so its Round-1 vote waits for the import and
//! execution decides. Around the check the test stands in for what the direct
//! path does before it: the payload's decoding (`tx_decode`), the consensus
//! gates for type 3 and 0x50 (`N42Consensus::validate_block_pre_execution`,
//! `tx_type`) and sender recovery (`signature`).
//!
//! The test compares, per vector, the outcome and the check id (rs's message
//! mapped to an id by [`id_of`]). The vectors encode the drafted rule, which
//! rs's check does not implement in full yet; the vectors rs disagrees with
//! today are listed in [`RS_DISAGREES_TODAY`], and the test asserts that the
//! list is exact, so it passes now and fails as soon as rs's behaviour on a
//! vector changes (in either direction) without the list being updated.

use super::*;
use alloy_eips::eip2718::Decodable2718 as _;
use alloy_primitives::{Bytes, U256};
use reth_primitives_traits::Account;
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use serde_json::Value;

const VECTORS: &str = include_str!("../../../crates/n42/engine-types/testdata/p1_includability_vectors.json");

/// Vectors on which rs's current check gives another outcome or another
/// check id than the drafted rule, with what rs says instead.
const RS_DISAGREES_TODAY: &[(&str, &str)] = &[
    ("refuse_legacy_without_chain_id", "accept"),
    ("refuse_initcode_over_cap", "accept"),
    ("refuse_nonce_max", "accept"),
    ("refuse_floor_gas_short", "intrinsic_gas"),
    ("refuse_execution_gas_over_cap", "accept"),
    ("refuse_authority_then_sender", "accept"),
    ("refuse_sender_then_authority", "accept"),
    ("refuse_sender_then_authority_next_nonce", "accept"),
    ("refuse_self_sponsored_authorization", "accept"),
    ("refuse_self_sponsored_authorization_alone", "accept"),
    ("refuse_sender_with_code", "accept"),
    ("refuse_delegated_sender", "accept"),
    ("refuse_delegated_sender_second", "accept"),
    // frame_scan::tx_cost and the run totals saturate (frame_scan.rs:132,
    // follower_import.rs:1127/1170): a balance of 2^256 - 1 covers a wrapped sum.
    ("refuse_balance_value_overflow", "accept"),
    ("refuse_balance_sum_overflow", "accept"),
    ("gov5_shape3_credit_to_payee_delegated_in_block", "balance"),
    ("gov5_shape4_authority_then_sender", "accept"),
    ("gov5_shape4_self_sponsored", "accept"),
    ("gov5_shape5_gas_between_intrinsic_and_floor", "intrinsic_gas"),
    ("gov5_shape5_floor_over_cap", "accept"),
    ("order_envelope_before_transaction", "fee_cap_below_base_fee"),
    ("order_transaction_lowest_index", "fee_cap_below_base_fee"),
    ("order_within_transaction", "fee_cap_below_base_fee"),
    ("order_authority_before_state", "nonce"),
    ("order_code_before_nonce", "nonce"),
];

fn hex_bytes(value: &Value) -> Bytes {
    alloy_primitives::hex::decode(value.as_str().expect("a hex string")).expect("hex").into()
}

fn quantity_u64(value: &Value) -> u64 {
    u64::from_str_radix(value.as_str().expect("a quantity").trim_start_matches("0x"), 16).expect("u64")
}

fn quantity_u256(value: &Value) -> U256 {
    U256::from_str_radix(value.as_str().expect("a quantity").trim_start_matches("0x"), 16).expect("u256")
}

/// rs's refusal message, as a check id of the draft.
fn id_of(message: &str) -> &'static str {
    if message.contains("chain id") {
        "chain_id"
    } else if message.contains("blob transactions are not includable") {
        "tx_type"
    } else if message.contains("under the base fee") {
        "fee_cap_below_base_fee"
    } else if message.contains("priority fee over the fee cap") {
        "priority_fee_above_fee_cap"
    } else if message.contains("empty authorization list") {
        "empty_authorization_list"
    } else if message.contains("gas limits sum to") {
        "block_gas"
    } else if message.contains("under the intrinsic") {
        // rs checks max(intrinsic, floor) as one condition.
        "intrinsic_gas"
    } else if message.contains(": nonce ") {
        "nonce"
    } else if message.contains("of a balance of") {
        "balance"
    } else {
        "unmapped"
    }
}

/// What rs's direct path says about one vector: `None` accept, else the id.
fn rs_verdict(vector: &Value, chain_id: u64) -> Option<&'static str> {
    let header = &vector["header"];
    let mut txs = Vec::new();
    for raw in vector["transactions"].as_array().expect("transactions") {
        match TransactionSigned::decode_2718_exact(&hex_bytes(raw)) {
            Ok(tx) => txs.push(tx),
            Err(_) => return Some("tx_decode"),
        }
    }
    // `N42Consensus::validate_block_pre_execution`: type 3 on a native chain
    // and 0x50 without `altSigTx` (Profile 1 has neither).
    if txs.iter().any(|tx| alloy_eips::Typed2718::is_eip4844(tx) || tx.is_alt_sig()) {
        return Some("tx_type");
    }
    let mut senders = Vec::with_capacity(txs.len());
    for tx in &txs {
        match tx.recover_signer() {
            Ok(sender) => senders.push(sender),
            Err(_) => return Some("signature"),
        }
    }
    let block_header = n42_header::N42Header::from(alloy_consensus::Header {
        number: header["number"].as_u64().expect("number"),
        timestamp: header["timestamp"].as_u64().expect("timestamp"),
        gas_limit: header["gasLimit"].as_u64().expect("gasLimit"),
        base_fee_per_gas: Some(header["baseFeePerGas"].as_u64().expect("baseFeePerGas")),
        parent_beacon_block_root: Some(B256::ZERO),
        withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        requests_hash: Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH),
        ..Default::default()
    });
    let body = n42_tx_types::BlockBody { transactions: txs, ommers: Vec::new(), withdrawals: Some(Vec::new().into()) };
    let block = RecoveredBlock::new_sealed(SealedBlock::new_unhashed(Block { header: block_header, body }), senders);
    let provider = MockEthProvider::<n42_tx_types::N42Primitives>::new();
    provider.extend_accounts(vector["parentState"].as_object().expect("parentState").iter().map(|(address, account)| {
        let account = Account {
            nonce: quantity_u64(&account["nonce"]),
            balance: quantity_u256(&account["balance"]),
            bytecode_hash: None,
        };
        let code = hex_bytes(&vector["parentState"][address.as_str()]["code"]);
        let extended = ExtendedAccount::new(account.nonce, account.balance);
        let extended = if code.is_empty() { extended } else { extended.with_bytecode(code) };
        (address.parse::<Address>().expect("an address"), extended)
    }));
    // Profile 1 is checked under evm2's Amsterdam (`spec_for_intrinsic_gas`).
    match check_includable(&provider, B256::ZERO, None, &block, chain_id, evm2::SpecId::AMSTERDAM) {
        Ok(()) => None,
        Err(message) => Some(id_of(&message)),
    }
}

#[test]
fn p1_includability_vectors_against_the_direct_path_check() {
    let file: Value = serde_json::from_str(VECTORS).expect("the vector file");
    assert_eq!(file["schema"], "n42-p1-includability-vectors-2");
    let chain_id = file["chain"]["chainId"].as_u64().expect("chainId");
    let mut disagreements = Vec::new();
    let mut lines = Vec::new();
    for vector in file["vectors"].as_array().expect("vectors") {
        let name = vector["name"].as_str().expect("name");
        let expected = &vector["expected"];
        let want = (expected["result"] == "refuse").then(|| expected["check"].as_str().expect("check"));
        let got = rs_verdict(vector, chain_id);
        let agree = want == got;
        lines.push(format!(
            "{:<5} {name}: expected {}, rs {}",
            if agree { "ok" } else { "DIFF" },
            want.unwrap_or("accept"),
            got.unwrap_or("accept")
        ));
        if !agree {
            disagreements.push((name.to_owned(), got.unwrap_or("accept").to_owned()));
        }
    }
    println!("{}", lines.join("\n"));
    let listed: Vec<(String, String)> =
        RS_DISAGREES_TODAY.iter().map(|(name, got)| ((*name).to_owned(), (*got).to_owned())).collect();
    assert_eq!(
        disagreements, listed,
        "rs's agreement with the P1 includability vectors changed; update RS_DISAGREES_TODAY (and the draft's table)"
    );
}
