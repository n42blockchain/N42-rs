// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! n42-rs's JC codec (`n42_h2_wire::join_certificate`, kind 4) against every
//! kind-4 entry of the v1.4 vectors (`testdata/v14_draft_vectors.json`,
//! schema 5): an accepted JC decodes, re-encodes byte for byte and its
//! aggregate verifies over `base(4, view_i)`; a refusal at a `jc_*` decode
//! check refuses with that id (one of the set, when the entry lists one);
//! a refusal at `jc_aggregate` decodes and fails AggregateVerify; one at
//! `bound` decodes and verifies (the bound is the requester's check 5).

use alloy_primitives::B256;
use n42_h2_primitives::bls::AggregateSignature;
use n42_h2_primitives::consensus::{h2_v4_timeout_signing_message, H2V4ChainIdentity, JoinCertificate};
use n42_h2_primitives::BlsPublicKey;
use n42_h2_wire::join_certificate::{decode_jc, encode_jc};
use serde_json::Value;

const VECTORS: &str = include_str!("../testdata/v14_draft_vectors.json");

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex").trim_start_matches("0x")).expect("hex")
}

fn identity(doc: &Value) -> H2V4ChainIdentity {
    let genesis: [u8; 32] = bytes(&doc["genesis_hash"]).try_into().expect("32");
    H2V4ChainIdentity { chain_id: doc["chain_id"].as_u64().expect("chain id"), genesis_hash: B256::from(genesis) }
}

fn keys(doc: &Value) -> Vec<BlsPublicKey> {
    doc["pubkeys"]
        .as_array()
        .expect("pubkeys")
        .iter()
        .map(|pk| BlsPublicKey::from_bytes(&bytes(pk).try_into().expect("48")).expect("pk"))
        .collect()
}

fn aggregate_ok(jc: &JoinCertificate, keys: &[BlsPublicKey], identity: H2V4ChainIdentity) -> bool {
    let mut views: Vec<u64> = jc.entries.iter().map(|e| e.1).collect();
    views.sort_unstable();
    views.dedup();
    let messages: Vec<[u8; 56]> = views.iter().map(|&v| h2_v4_timeout_signing_message(identity, v)).collect();
    let groups: Vec<(&[u8], Vec<&BlsPublicKey>)> = views
        .iter()
        .zip(&messages)
        .map(|(&view, message)| {
            let signers = jc.entries.iter().filter(|e| e.1 == view).map(|e| &keys[e.0 as usize]).collect();
            (message.as_slice(), signers)
        })
        .collect();
    AggregateSignature::verify_grouped_h2_v4(&jc.aggregate_signature, &groups).is_ok()
}

fn ids(check: &Value) -> Vec<String> {
    match check {
        Value::String(id) => vec![id.clone()],
        Value::Array(ids) => ids.iter().map(|id| id.as_str().expect("id").to_owned()).collect(),
        _ => Vec::new(),
    }
}

#[test]
fn every_kind_4_entry_decodes_and_verifies_as_the_vectors_say() {
    let doc: Value = serde_json::from_str(VECTORS).expect("vectors");
    let keys = keys(&doc);
    let identity = identity(&doc);
    let mut seen = 0;
    for section in ["item1_view_report", "item1_view_report_tenure8"] {
        for (name, entry) in doc[section].as_object().expect("section") {
            if entry.get("cert_kind").and_then(Value::as_u64) != Some(4) {
                continue;
            }
            seen += 1;
            let cert = bytes(&entry["cert"]);
            let result = &entry["result"];
            let accept = result["accept"].as_bool().expect("accept");
            let checks = ids(&result["check"]);
            let decode_refusal = checks.iter().any(|id| id.starts_with("jc_") && id != "jc_aggregate");
            match decode_jc(&cert, keys.len()) {
                Ok(jc) => {
                    assert!(!decode_refusal || checks.iter().any(|id| id == "jc_aggregate" || id == "bound"),
                        "{name}: decoded, expected one of {checks:?}");
                    assert_eq!(encode_jc(&jc), cert, "{name}: re-encodes byte for byte");
                    let verifies = aggregate_ok(&jc, &keys, identity);
                    if accept {
                        assert!(verifies, "{name}: the aggregate verifies");
                        assert_eq!(result["cert_view"].as_u64(), Some(jc.view()), "{name}: cert_view");
                        if let Some(enter) = result.get("enter") {
                            assert_eq!(enter.as_u64(), Some(jc.min_view()), "{name}: enter");
                        }
                    } else if checks == ["jc_aggregate"] {
                        assert!(!verifies, "{name}: the aggregate must fail");
                    } else if checks == ["bound"] {
                        assert!(verifies, "{name}: genuine, refused only by the bound");
                    }
                }
                Err(error) => {
                    assert!(!accept, "{name}: refused {error}, expected accept");
                    assert!(checks.iter().any(|id| id == error.check()), "{name}: {} not in {checks:?}", error.check());
                }
            }
        }
    }
    assert_eq!(seen, 14, "every kind-4 entry of schema 5");
}

/// A mutation: a JC whose view is taken as min(view_i) (without the -1)
/// would disagree with every accepted vector's cert_view.
#[test]
fn the_jc_view_is_min_view_minus_one() {
    let doc: Value = serde_json::from_str(VECTORS).expect("vectors");
    let entry = &doc["item1_view_report"]["accept_jc_mixed_views"];
    let jc = decode_jc(&bytes(&entry["cert"]), 4).expect("decodes");
    assert_eq!(jc.view() + 1, jc.min_view());
    assert_ne!(Some(jc.min_view()), entry["result"]["cert_view"].as_u64());
}
