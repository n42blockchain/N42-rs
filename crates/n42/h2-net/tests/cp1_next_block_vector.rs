// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The CP1 `next-block.rlp` shared vector (gov5 feat/cp1-next-block @ 565b0d9e,
//! `internal/snapshotjoin/testdata/cp1_next_block_vector.json`): the file is the
//! block wire of `bodies_by_range/2`, and this node's block decoder must read it
//! to the same block hash, transaction root, rewards root and transactions.

use alloy_consensus::{proofs::calculate_transaction_root, Transaction};
use alloy_primitives::{hex, Address, B256, U256};
use n42_h2_net::{decode_block_rlp, HeaderProfile};
#[allow(unused_imports)]
use alloy_consensus::transaction::TxHashRef;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// SHA-256 of the vector file as gov5 published it.
const VECTOR_SHA256: &str = "2e2319abebc5146e781d6b6beb0f33b5bef7e8e99b8837de81f01ace61fb69aa";

fn vector() -> (Value, Vec<u8>) {
    let raw = include_bytes!("testdata/cp1_next_block_vector.json");
    assert_eq!(hex::encode(Sha256::digest(raw)), VECTOR_SHA256, "vector bytes");
    let v: Value = serde_json::from_slice(raw).expect("json");
    let file = hex::decode(v["file_hex"].as_str().expect("file_hex")).expect("hex");
    assert_eq!(hex::encode(Sha256::digest(&file)), v["file_sha256"].as_str().expect("file_sha256"));
    (v, file)
}

fn b256(v: &Value) -> B256 {
    v.as_str().expect("hex string").parse().expect("b256")
}

/// The vector's header carries 4 bytes of extra data, not Profile 1's
/// `N42H` magic and view, so the Profile-1 header check refuses it. The block
/// wire itself (body shape, transactions, rewards, hash and roots) is checked
/// under the plain header profile with Profile 1's body rules on.
#[test]
fn the_vector_header_is_not_a_profile1_header() {
    n42_h2_consensus::set_profile1_body_rules(true);
    let (_, file) = vector();
    let err = decode_block_rlp(&file, HeaderProfile::Gov5H2).expect_err("not a profile-1 header");
    assert!(format!("{err:?}").contains("extra data"), "{err:?}");
}

/// The block wire read item by item, without any header-profile check: the
/// header, each transaction's EIP-2718 bytes, the verifiers and the rewards.
#[test]
fn the_next_block_vector_decodes_to_gov5s_hash_and_roots() {
    use alloy_eips::eip2718::Decodable2718;
    use alloy_rlp::{Decodable, Header as RlpHeader};

    let (v, file) = vector();
    let mut payload = file.as_slice();
    let outer = RlpHeader::decode(&mut payload).expect("outer list");
    assert!(outer.list && outer.payload_length == payload.len(), "one outer list");

    let header = n42_h2_consensus::N42Header::decode(&mut payload).expect("header");
    assert_eq!(header.hash_slow(), b256(&v["block_hash"]), "block hash");
    assert_eq!(header.number, v["number"].as_u64().expect("number"));
    assert_eq!(header.transactions_root, b256(&v["tx_root"]), "header tx root");
    assert_eq!(header.withdrawals_root, Some(b256(&v["withdrawals_root"])), "header rewards root");
    assert_eq!(header.ommers_hash, b256(&v["ommers_hash"]));
    assert_eq!(header.ommers_hash, B256::ZERO, "B3 zero ommers hash");

    let txs_list = RlpHeader::decode(&mut payload).expect("tx list");
    assert!(txs_list.list);
    let (mut txs_bytes, rest) = payload.split_at(txs_list.payload_length);
    payload = rest;
    let mut transactions = Vec::new();
    while !txs_bytes.is_empty() {
        let raw = alloy_primitives::Bytes::decode(&mut txs_bytes).expect("tx as an RLP string");
        transactions.push(alloy_consensus::TxEnvelope::decode_2718(&mut raw.as_ref()).expect("EIP-2718 tx"));
    }
    assert_eq!(calculate_transaction_root(&transactions), b256(&v["tx_root"]), "recomputed tx root");
    let txs = v["txs"].as_array().expect("txs");
    assert_eq!(transactions.len(), txs.len());
    for (tx, want) in transactions.iter().zip(txs) {
        assert_eq!(*tx.tx_hash(), b256(&want["hash"]), "tx hash");
        assert_eq!(u64::from(u8::from(tx.tx_type())), want["type"].as_u64().expect("type"), "tx type");
        if want["protected"].as_bool() == Some(true) {
            assert!(tx.chain_id().is_some(), "EIP-155 protected");
        }
    }

    let verifiers = RlpHeader::decode(&mut payload).expect("verifiers");
    assert!(verifiers.list && verifiers.payload_length == 0, "no verifiers on profile 1");
    let rewards_list = RlpHeader::decode(&mut payload).expect("rewards");
    assert!(rewards_list.list);
    let (mut reward_bytes, rest) = payload.split_at(rewards_list.payload_length);
    assert!(rest.is_empty(), "no fifth item on profile 1");
    let mut rewards = Vec::new();
    while !reward_bytes.is_empty() {
        let pair = RlpHeader::decode(&mut reward_bytes).expect("reward pair");
        assert!(pair.list);
        let address = Address::decode(&mut reward_bytes).expect("address");
        let amount = U256::decode(&mut reward_bytes).expect("amount");
        rewards.push((address, amount));
    }
    assert_eq!(n42_h2_consensus::gov5_rewards_root(rewards.iter().copied()), b256(&v["withdrawals_root"]), "recomputed rewards root");
    let want = v["rewards"].as_array().expect("rewards");
    assert_eq!(rewards.len(), want.len());
    for ((address, amount), want) in rewards.iter().zip(want) {
        let want_address: Address = want["address"].as_str().expect("address").parse().expect("address");
        assert_eq!(*address, want_address);
        assert_eq!(*amount, want["amount"].as_str().expect("amount").parse::<U256>().expect("amount"));
    }
}
