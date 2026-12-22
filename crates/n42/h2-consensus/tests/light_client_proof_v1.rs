// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The light client proof v1 vectors (`docs/spec/LIGHT_CLIENT_PROOF_V1.md`
//! §6): the files match `SHA256SUMS` byte for byte, the generator
//! reproduces them byte for byte, and every case meets its `expect` in the
//! verifier.

#![allow(missing_docs)]

#[path = "light_client_support/generate.rs"]
mod generate;

use alloy_primitives::{keccak256, B256};
use alloy_rlp::Decodable;
use n42_h2_consensus::light_client::{
    verify_light_client_proof_v1, LightClientPins, StateValue, Verified,
};
use n42_h2_consensus::N42Header;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::PathBuf;

fn testdata(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata").join(name)
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(testdata(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn json(name: &str) -> Value {
    serde_json::from_slice(&read(name)).expect("JSON")
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("a hex string").trim_start_matches("0x")).expect("hex")
}

fn b256(value: &Value) -> B256 {
    B256::from_slice(&bytes(value))
}

fn keys(list: &Value) -> Vec<[u8; 48]> {
    list.as_array().expect("keys").iter().map(|k| bytes(k).try_into().expect("48 bytes")).collect()
}

fn pins(file: &Value, label: &str) -> LightClientPins {
    LightClientPins::new(
        file["chain_id"].as_u64().expect("chain id"),
        b256(&file["genesis_hash"]),
        &keys(&file["validator_sets"][label]["validator_public_keys"]),
    )
    .expect("pins")
}

#[test]
fn the_files_match_sha256sums_byte_for_byte() {
    let sums = String::from_utf8(read(generate::SUMS_FILE)).expect("utf-8");
    let mut names = Vec::new();
    for line in sums.lines() {
        let (sum, name) = line.split_once("  ").expect("sha256sum format");
        assert_eq!(hex::encode(Sha256::digest(read(name))), sum, "{name}");
        names.push(name.to_owned());
    }
    assert_eq!(names, [generate::PHONE_FILE, generate::PROOF_FILE]);
}

#[test]
fn the_generator_reproduces_the_files_byte_for_byte() {
    let generated = generate::generate();
    assert!(generated.proof_json == read(generate::PROOF_FILE), "{} differs: rerun the example", generate::PROOF_FILE);
    assert!(generated.phone_json == read(generate::PHONE_FILE), "{} differs: rerun the example", generate::PHONE_FILE);
    assert_eq!(String::from_utf8(generated.sums).unwrap(), String::from_utf8(read(generate::SUMS_FILE)).unwrap());
}

fn check_ok(name: &str, case: &Value, verified: &Verified) {
    let hashes: Vec<B256> = case["final_hashes"].as_array().unwrap().iter().map(b256).collect();
    let numbers: Vec<u64> = case["final_numbers"].as_array().unwrap().iter().map(|n| n.as_u64().unwrap()).collect();
    assert_eq!(verified.final_headers, hashes.into_iter().zip(numbers).collect::<Vec<_>>(), "{name}");
    let expected = case["state"].as_array().unwrap();
    assert_eq!(verified.state.len(), expected.len(), "{name}");
    for (proven, want) in verified.state.iter().zip(expected) {
        assert_eq!(u64::from(proven.anchor), want["anchor"].as_u64().unwrap(), "{name}");
        assert_eq!(proven.anchor_number, want["anchor_number"].as_u64().unwrap(), "{name}");
        assert_eq!(proven.address.to_string(), want["address"].as_str().unwrap(), "{name}");
        assert_eq!(proven.raw, bytes(&want["raw_value"]), "{name}");
        match (&proven.value, want["kind"].as_str().unwrap()) {
            (StateValue::Account(account), "account") => {
                assert_eq!(account.nonce, want["nonce"].as_u64().unwrap(), "{name}");
                assert_eq!(account.balance.to_vec(), bytes(&want["balance"]), "{name}");
                assert_eq!(account.code_hash.map(|h| h.to_vec()), want["code_hash"].as_str().map(|_| bytes(&want["code_hash"])), "{name}");
                assert!(proven.slot.is_none());
            }
            (StateValue::Storage(value), "storage") => {
                assert_eq!(*value, b256(&want["value"]), "{name}");
                assert_eq!(proven.slot, Some(b256(&want["slot"])), "{name}");
            }
            (value, kind) => panic!("{name}: {value:?} is not a {kind}"),
        }
    }
}

#[test]
fn every_case_meets_its_expectation() {
    let file = json(generate::PROOF_FILE);
    assert_eq!(file["schema"], "n42-light-client-proof-v1");
    assert_eq!(file["validator_public_keys"], file["validator_sets"]["n4"]["validator_public_keys"]);
    let mut tags = std::collections::BTreeSet::new();
    let cases = file["cases"].as_array().unwrap();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let expect = case["expect"].as_str().unwrap();
        let pins = pins(&file, case["pins"].as_str().unwrap());
        let result = verify_light_client_proof_v1(&bytes(&case["proof_hex"]), &pins);
        match (&result, expect) {
            (Ok(verified), "ok") => check_ok(name, case, verified),
            (Err(err), tag) if err.tag_str() == tag => {}
            _ => panic!("{name}: expected {expect}, got {result:?}"),
        }
        tags.insert(expect);
    }
    // Every §6 tag and ok are exercised.
    assert_eq!(
        tags.into_iter().collect::<Vec<_>>(),
        ["bad_signature", "bitmap", "format", "link", "ok", "prepare_domain", "quorum", "rule_a", "state"]
    );
    // Every case of the §6 table is present.
    let names: std::collections::BTreeSet<&str> = cases.iter().map(|c| c["name"].as_str().unwrap()).collect();
    for name in [
        "valid_direct", "valid_chain", "valid_state", "header_view_below_qc_view", "header_view_above_qc_view",
        "wrong_domain_vote", "preimage_wrong_chain_id", "preimage_wrong_genesis", "other_set_same_size",
        "wrong_chain_id", "wrong_genesis", "unknown_scheme", "scheme_zero", "trailing_bytes", "qc_view_zero",
        "qc_view_max", "zero_block_hash", "zero_headers", "header_23_fields", "under_quorum", "n6_four_of_six",
        "bitmap_all_zero", "bitmap_count_mismatch", "bitmap_padding_bit", "bitmap_bit_beyond_n", "sig_identity",
        "sig_not_in_subgroup", "sig_non_canonical", "nonzero_changes_hash", "broken_parent_link",
        "first_header_not_qc_block", "number_gap", "bad_state_proof", "state_key_mismatch", "wrong_anchor_root",
        "anchor_out_of_range", "inactive_leaf", "first_header_no_view", "header_rlp_trailing_bytes",
        "header_count_257", "sig_length_95", "sig_length_97", "qc_trailing_bytes", "state_kind_3",
        "storage_value_not_32_bytes", "account_leaf_non_minimal", "bitmap_empty_field",
    ] {
        assert!(names.contains(name), "{name} is missing");
    }
}

/// A reference of §5's rules over the phone vectors' data, to check that
/// each case's `expect` is what the rules give (the SDKs implement §5).
fn phone_signs(file: &Value, case: &Value) -> Result<(), String> {
    let pins = LightClientPins::new(
        file["chain_id"].as_u64().unwrap(),
        b256(&file["genesis_hash"]),
        &keys(&file["validator_public_keys"]),
    )
    .unwrap();
    // 5.1: §4 first.
    let verified = verify_light_client_proof_v1(&bytes(&case["proof_hex"]), &pins).map_err(|e| e.to_string())?;
    let header_rlp = bytes(&case["header_h_rlp"]);
    let header_h = N42Header::decode(&mut &header_rlp[..]).map_err(|e| e.to_string())?;
    let (target_hash, target_number) = verified.target();
    let target = verified.headers.last().unwrap();
    assert_eq!(target.hash_slow(), target_hash);
    if target_number != header_h.number + 1 {
        return Err("the target is not H+1".into());
    }
    let packet_hash = b256(&case["packet_block_hash"]);
    if target.parent_hash != packet_hash || packet_hash != keccak256(&header_rlp) {
        return Err("parent link".into());
    }
    // 5.2: the transactions root first (absent means an empty list).
    let txs: Vec<Vec<u8>> =
        case.get("transactions").map(|l| l.as_array().unwrap().iter().map(bytes).collect()).unwrap_or_default();
    if alloy_consensus::proofs::ordered_trie_root_encoded(&txs) != header_h.transactions_root {
        return Err("tx_root".into());
    }
    if b256(&case["computed_receipts_root"]) != target.receipts_root {
        return Err("receipts root".into());
    }
    // 5.3.
    let record = &case["record"];
    if header_h.number <= record["signed_floor"].as_u64().unwrap() {
        return Err("at or below signed_floor".into());
    }
    for entry in record["signed"].as_array().unwrap() {
        if entry[0].as_u64().unwrap() == header_h.number && b256(&entry[1]) != packet_hash {
            return Err("another hash signed at H".into());
        }
    }
    Ok(())
}

#[test]
fn every_phone_case_meets_its_expectation_and_carries_a_valid_proof() {
    let file = json(generate::PHONE_FILE);
    assert_eq!(file["schema"], "n42-light-client-phone-v1");
    let cases = file["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    let pins = LightClientPins::new(
        file["chain_id"].as_u64().unwrap(),
        b256(&file["genesis_hash"]),
        &keys(&file["validator_public_keys"]),
    )
    .unwrap();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        verify_light_client_proof_v1(&bytes(&case["proof_hex"]), &pins).unwrap_or_else(|e| panic!("{name}: {e}"));
        let signs = phone_signs(&file, case);
        match case["expect"].as_str().unwrap() {
            "ok" => assert!(signs.is_ok(), "{name}: {signs:?}"),
            "refuse" => assert!(signs.is_err(), "{name} would sign"),
            other => panic!("{name}: {other}"),
        }
    }
}

/// This verifier's reasons for the follow-up refusals: each case is
/// refused by the rule its name gives, not by an earlier step.
#[test]
fn each_follow_up_refusal_is_its_own_rule() {
    let file = json(generate::PROOF_FILE);
    let reasons = [
        ("first_header_no_view", "first header carries no view"),
        ("header_rlp_trailing_bytes", "header 0: trailing bytes"),
        ("header_count_257", "257 headers > 256"),
        ("sig_length_95", "signature of 95 bytes"),
        ("sig_length_97", "signature of 97 bytes"),
        ("qc_trailing_bytes", "QC: H2 message has trailing bytes"),
        ("state_kind_3", "kind 3"),
        ("storage_value_not_32_bytes", "a slot value of 31 bytes"),
        ("account_leaf_non_minimal", "not a MarshalV2 account"),
        ("bitmap_empty_field", "bitmap is not canonical for 4 validators"),
    ];
    for (name, reason) in reasons {
        let case = file["cases"].as_array().unwrap().iter().find(|c| c["name"] == name).expect(name);
        let err = verify_light_client_proof_v1(&bytes(&case["proof_hex"]), &pins(&file, "n4")).expect_err(name);
        assert_eq!(err.tag_str(), case["expect"].as_str().unwrap(), "{name}: {err}");
        assert!(err.reason.contains(reason), "{name}: {err}");
    }
}

/// The tx-root cases are refused by the root, and only by it: the matching
/// list passes it, and the altered list differs from the matching one in
/// exactly one transaction.
#[test]
fn the_tx_root_cases_turn_on_the_root_alone() {
    let file = json(generate::PHONE_FILE);
    let find = |n: &str| file["cases"].as_array().unwrap().iter().find(|c| c["name"] == n).expect(n).clone();
    let (ok, bad) = (find("accept_tx_root_match"), find("refuse_tx_root_mismatch"));
    assert_eq!(phone_signs(&file, &ok), Ok(()));
    assert_eq!(phone_signs(&file, &bad), Err("tx_root".to_owned()));
    let (a, b) = (ok["transactions"].as_array().unwrap(), bad["transactions"].as_array().unwrap());
    assert_eq!(a.len(), 3);
    assert_eq!(a.iter().zip(b).filter(|(x, y)| x != y).count(), 1);
    // Types 0, 2 and 4 in order.
    let first = |v: &Value| bytes(v)[0];
    assert!(first(&a[0]) >= 0xc0 && first(&a[1]) == 2 && first(&a[2]) == 4);
    // Only the transaction list differs between the two packets.
    for key in ["header_h_rlp", "proof_hex", "packet_block_hash", "computed_receipts_root"] {
        assert_eq!(ok[key], bad[key], "{key}");
    }
}
