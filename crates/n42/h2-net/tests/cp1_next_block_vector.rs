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

/// SHA-256 of vector v2 (gov5 test/cp1-next-block-import-vector @ a5021717):
/// a real Profile-1 chain with H2-v4 headers.
const VECTOR_V2_SHA256: &str = "86692c45ef570fc781303d2f0063f2f7f2a8eb91f88deae96864ff28a61d33df";

fn hex_field(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().unwrap_or_else(|| panic!("{key}"))).expect("hex")
}

/// v2 under the full Profile-1 decode: header checks, body shape, tx and
/// rewards roots. Its header equals `next-header.rlp`, it names P as parent,
/// and block P+2 carries P+1's execution result (deferred depth 1).
#[test]
fn vector_v2_decodes_under_profile1() {
    n42_h2_consensus::set_profile1_body_rules(true);
    let raw = include_bytes!("testdata/cp1_next_block_vector_v2.json");
    assert_eq!(hex::encode(Sha256::digest(raw)), VECTOR_V2_SHA256, "vector v2 bytes");
    let v: Value = serde_json::from_slice(raw).expect("json");

    let file = hex_field(&v, "next_block_file_hex");
    assert_eq!(hex::encode(Sha256::digest(&file)), v["next_block_file_sha256"].as_str().expect("sha"));
    assert_eq!(file, hex_field(&v["bundle_files_hex"], "next-block.rlp"), "the bundle's file");
    let block = decode_block_rlp(&file, HeaderProfile::Gov5H2).expect("profile-1 decode");

    assert_eq!(block.block_hash, b256(&v["block_hash"]), "block hash");
    assert_eq!(block.header.transactions_root, b256(&v["tx_root"]));
    assert_eq!(calculate_transaction_root(&block.transactions), b256(&v["tx_root"]), "recomputed tx root");
    assert_eq!(block.header.withdrawals_root, Some(b256(&v["rewards_root"])));
    assert_eq!(
        n42_h2_consensus::gov5_rewards_root(block.rewards.iter().copied()),
        b256(&v["rewards_root"]),
        "recomputed rewards root"
    );
    assert_eq!(block.header.parent_hash, b256(&v["header_p_hash"]), "parent is P");
    assert_eq!(block.header.number, v["pivot_number"].as_u64().expect("P") + 1);
    assert_eq!(block.header.ommers_hash, B256::ZERO);

    let mut header_rlp = Vec::new();
    alloy_rlp::Encodable::encode(&block.header, &mut header_rlp);
    assert_eq!(header_rlp, hex_field(&v, "header_p1_rlp"), "header = next-header.rlp");
    assert_eq!(header_rlp, hex_field(&v["bundle_files_hex"], "next-header.rlp"));
    assert_eq!(n42_h2_consensus::header_profile::HeaderExtra::decode(&block.header.extra_data).ok().map(|e| e.view), v["header_p1_extra"]["view"].as_u64(), "view, little-endian");

    let txs = v["txs"].as_array().expect("txs");
    assert_eq!(block.transactions.len(), txs.len());
    for (tx, want) in block.transactions.iter().zip(txs) {
        assert_eq!(*tx.tx_hash(), b256(&want["hash"]), "tx hash");
    }

    let p2 = decode_block_rlp(&hex_field(&v, "block_p2_rlp"), HeaderProfile::Gov5H2).expect("P+2 decode");
    assert_eq!(p2.block_hash, b256(&v["header_p2_hash"]));
    assert_eq!(p2.header.parent_hash, block.block_hash, "P+2 builds on P+1");
    let want = &v["expected_p1_execution"];
    assert_eq!(p2.header.state_root, b256(&want["state_root"]), "P+2 carries P+1's state root");
    assert_eq!(p2.header.receipts_root, b256(&want["receipts_root"]), "and its receipts root");
    assert_eq!(p2.header.gas_used, want["gas_used"].as_u64().expect("gas"), "and its gas used");
}

/// SHA-256 of vector v3 (gov5 feat/export-empty-account-count @ a3f845273):
/// v2's chain and bundle, its manifest carrying `empty_counts_complete` and
/// the three empty-account counters (all 0). Read by
/// `bin/n42/tests/init_snapshot_cp1_vectors.rs`.
const VECTOR_V3_SHA256: &str = "d39d234f468d3dabba6ae52012940079c702b8bf1650195f8d45917eae0c5015";

#[test]
fn vector_v3_is_the_file_gov5_published() {
    let raw = include_bytes!("testdata/cp1_next_block_vector_v3.json");
    assert_eq!(hex::encode(Sha256::digest(raw)), VECTOR_V3_SHA256, "vector v3 bytes");
}
