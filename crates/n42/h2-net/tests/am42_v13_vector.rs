// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Vector V13 (`/rpc/consensus_msg/1/ssz_snappy`, AM42 transport): the
//! envelope bytes are what this client's codec writes for the same fields,
//! the two signatures are the test key's, and the framed request decodes to
//! the envelope under the status framing.

use alloy_primitives::B256;
use n42_h2_primitives::{BlsSecretKey, BlsSignature};
use n42_h2_wire::h2_v4::{decode_envelope, encode_envelope, timeout_signing_message, H2V4ChainIdentity, H2V4Envelope};
use n42_h2_wire::h2_wire::{H2Message, H2QuorumCertificate, H2Timeout};
use serde_json::Value;

fn vector() -> Value {
    serde_json::from_str(include_str!("../../h2-consensus/testdata/profile1/AM42/consensus_msg.json")).expect("V13")
}

fn hex_bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex").trim_start_matches("0x")).expect("hex")
}

fn identity(v: &Value) -> H2V4ChainIdentity {
    H2V4ChainIdentity {
        chain_id: v["chainId"].as_u64().expect("chain id"),
        genesis_hash: B256::from_slice(&hex_bytes(&v["genesisHash"])),
    }
}

fn secret(v: &Value) -> BlsSecretKey {
    let bytes: [u8; 32] = hex_bytes(&v["sender"]["blsSecretKey"]).try_into().expect("32 bytes");
    BlsSecretKey::from_bytes(&bytes).expect("test key")
}

#[test]
fn the_signatures_are_the_test_keys_over_the_timeout_preimage() {
    let v = vector();
    let id = identity(&v);
    let key = secret(&v);
    assert_eq!(hex_bytes(&v["sender"]["blsPublicKey"]), key.public_key().to_bytes().to_vec());
    let message = &v["messages"]["timeout"];
    let view = message["view"].as_u64().expect("view");
    assert_eq!(id.chain_id, 94);
    assert_eq!(hex_bytes(&message["signingPreimage"]), timeout_signing_message(id, view).to_vec());
    let good = key.sign_h2_v4(&timeout_signing_message(id, view));
    let bad = key.sign_h2_v4(&timeout_signing_message(id, view + 1));
    assert_eq!(hex_bytes(&message["signature"]), good.to_bytes().to_vec(), "expected 0x{}", hex::encode(good.to_bytes()));
    assert_eq!(
        hex_bytes(&v["messages"]["timeout_corrupted_signature"]["signature"]),
        bad.to_bytes().to_vec(),
        "expected 0x{}",
        hex::encode(bad.to_bytes())
    );
    assert!(key.public_key().verify_h2_v4_prevalidated(&timeout_signing_message(id, view), &good).is_ok());
    assert!(key.public_key().verify_h2_v4_prevalidated(&timeout_signing_message(id, view), &bad).is_err());
}

#[test]
fn the_envelopes_are_this_codecs_bytes_and_the_framing_decodes_to_them() {
    let v = vector();
    let id = identity(&v);
    for name in ["timeout", "timeout_corrupted_signature"] {
        let message = &v["messages"][name];
        let signature: [u8; 96] = hex_bytes(&message["signature"]).try_into().expect("96 bytes");
        let envelope = H2V4Envelope {
            identity: id,
            changes_hash: B256::ZERO,
            message: H2Message::Timeout(H2Timeout {
                view: message["view"].as_u64().expect("view"),
                high_qc: H2QuorumCertificate {
                    view: 0,
                    block_hash: B256::ZERO,
                    aggregate_signature: Vec::new(),
                    signers_bitmap: Vec::new(),
                },
                sender: message["sender"].as_u64().expect("sender") as u32,
                signature: BlsSignature::from_bytes(&signature).expect("a G2 point"),
                high_tc: None,
            }),
        };
        let bytes = hex_bytes(&message["envelope"]);
        assert_eq!(encode_envelope(&envelope).expect("encode"), bytes, "{name}");
        assert_eq!(decode_envelope(&bytes, id).expect("decode"), envelope, "{name}");
        let framed = hex_bytes(&message["framedRequest"]);
        assert_eq!(n42_h2_net::status::unframe_payload(&framed).expect("framing"), bytes, "{name}");
        // This client's own framing (it may compress) decodes to the same bytes.
        let ours = n42_h2_net::status::frame_payload(&bytes).expect("frame");
        assert_eq!(n42_h2_net::status::unframe_payload(&ours).expect("framing"), bytes, "{name}");
    }
}

#[test]
fn the_cases_follow_the_ruled_window_and_order() {
    let v = vector();
    assert_eq!(v["baseEffMs"].as_u64(), Some(12_000), "AM45 on chain 94");
    assert_eq!(v["windowMs"].as_u64(), Some(6_000), "base_eff / 2");
    let cases = v["cases"].as_array().expect("cases");
    let names: Vec<&str> = cases.iter().map(|c| c["name"].as_str().expect("name")).collect();
    for name in [
        "valid",
        "corrupted_signature",
        "same_view_repeat_within_window",
        "same_view_repeat_after_base_eff",
        "refused_request_consumes_the_budget",
        "no_free_verify_slot_consumes_the_budget",
        "receiver_not_ready",
        "view_in_an_epoch_without_committee",
        "malformed_request_for_a_view_without_committee",
        "unknown_committee_counts_as_one_request",
        "sender_index_is_a_committee_check",
        "malformed_message_of_another_kind",
        "well_formed_message_of_another_kind_is_dropped",
        "certificate_bitmap_width_is_a_committee_check",
    ] {
        assert!(names.contains(&name), "{name}");
    }
    assert_eq!(v["verifySlots"].as_u64(), Some(32), "at most 32 signature checks in flight");
    // The malformed message names kind 5 and the view in its header and does
    // not decode: result 1 whatever the view.
    let cut = hex_bytes(&v["messages"]["timeout_truncated"]["envelope"]);
    let whole = hex_bytes(&v["messages"]["timeout"]["envelope"]);
    assert_eq!(cut, whole[..whole.len() - 2]);
    assert_eq!(
        n42_h2_net::consensus_msg::peek_kind_and_view(&cut),
        Some((5, v["messages"]["timeout"]["view"].as_u64().expect("view")))
    );
    assert!(decode_envelope(&cut, identity(&v)).is_err());
}
