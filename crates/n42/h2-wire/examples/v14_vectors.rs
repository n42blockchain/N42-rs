// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generator for the test vectors of `docs/V14_SPEC_DRAFT.md` (DRAFT, v1.4).
//!
//! Every byte the draft quotes is produced here by the real codec
//! (`encode_h2_qc`, `encode_message`, the H2-v4 signing domains) and blst
//! (gov5's POP ciphersuite, `sign_h2_v4`). Nothing in this file is normative:
//! where it disagrees with the draft's text, the text wins and this file has a
//! bug. Regenerate with
//!
//! ```text
//! cargo run -p n42-h2-wire --example v14_vectors
//! ```
//!
//! Output is one JSON object on stdout.

use alloy_primitives::{B256, keccak256};
use n42_h2_primitives::{BlsPublicKey, BlsSecretKey, BlsSignature, bls::AggregateSignature};
use n42_h2_wire::{
    H2V4ChainIdentity,
    h2_wire::{H2Message, H2Proposal, H2QuorumCertificate, encode_h2_qc, encode_message},
    proposal_signing_message, vote_signing_message,
};
use serde_json::{Value, json};

const N: usize = 4;
const QUORUM: usize = 3;

/// v1.4 phase bytes, continuing gov5's `h2V4Proposal..h2V4NewView` (1..5).
const PHASE_PROPOSAL_V2: u8 = 6;
const PHASE_VIEW_REPORT: u8 = 7;

fn identity() -> H2V4ChainIdentity {
    H2V4ChainIdentity {
        chain_id: 1143,
        genesis_hash: keccak256(b"n42-v14-vector-genesis"),
    }
}

fn keys() -> Vec<BlsSecretKey> {
    (0..N)
        .map(|i| {
            let ikm = keccak256([b"n42-v14-vector-key".as_slice(), &[i as u8]].concat());
            BlsSecretKey::key_gen(&ikm.0).expect("key_gen")
        })
        .collect()
}

/// gov5's `h2V4Base`: prefix, phase, chain id LE, genesis hash, view LE.
fn base(phase: u8, view: u64) -> Vec<u8> {
    let id = identity();
    let mut out = Vec::with_capacity(56);
    out.extend_from_slice(b"N42H2V4");
    out.push(phase);
    out.extend_from_slice(&id.chain_id.to_le_bytes());
    out.extend_from_slice(id.genesis_hash.as_slice());
    out.extend_from_slice(&view.to_le_bytes());
    out
}

/// gov5 bitmap: u16 LE validator count, then LSB-first bits.
fn bitmap(signers: &[usize]) -> Vec<u8> {
    let mut out = (N as u16).to_le_bytes().to_vec();
    out.resize(2 + N.div_ceil(8), 0);
    for &i in signers {
        out[2 + i / 8] |= 1 << (i % 8);
    }
    out
}

fn signers_of(bitmap: &[u8]) -> Vec<usize> {
    (0..N)
        .filter(|i| bitmap[2 + i / 8] & (1 << (i % 8)) != 0)
        .collect()
}

/// A Round-1 (Vote-domain) QC on `(view, hash)` signed by `signers`; the
/// aggregate is over `signed_hash`, which differs from `hash` for a forged QC.
fn qc(
    keys: &[BlsSecretKey],
    view: u64,
    hash: B256,
    signed_hash: B256,
    signers: &[usize],
) -> H2QuorumCertificate {
    let msg = vote_signing_message(identity(), view, signed_hash);
    let sigs: Vec<BlsSignature> = signers.iter().map(|&i| keys[i].sign_h2_v4(&msg)).collect();
    let refs: Vec<&BlsSignature> = sigs.iter().collect();
    let agg = AggregateSignature::aggregate(&refs).expect("aggregate");
    H2QuorumCertificate {
        view,
        block_hash: hash,
        aggregate_signature: agg.to_bytes().to_vec(),
        signers_bitmap: bitmap(signers),
    }
}

/// The aggregate check a QC needs (the BLS cost item 3 caches).
fn verify_qc(keys: &[BlsSecretKey], qc: &H2QuorumCertificate) -> bool {
    let signers = signers_of(&qc.signers_bitmap);
    if signers.len() < QUORUM {
        return false;
    }
    let pks: Vec<BlsPublicKey> = signers.iter().map(|&i| keys[i].public_key()).collect();
    let refs: Vec<&BlsPublicKey> = pks.iter().collect();
    let Ok(sig) =
        BlsSignature::from_bytes(&qc.aggregate_signature.clone().try_into().expect("96 bytes"))
    else {
        return false;
    };
    let msg = vote_signing_message(identity(), qc.view, qc.block_hash);
    AggregateSignature::verify_h2_v4_aggregate(&msg, &sig, &refs).is_ok()
}

fn verify_single(keys: &[BlsSecretKey], signer: usize, msg: &[u8], sig: &BlsSignature) -> bool {
    keys[signer]
        .public_key()
        .verify_h2_v4_prevalidated(msg, sig)
        .is_ok()
}

fn hx(bytes: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// Item 2: ProposalV2 preimage.
fn proposal_v2_preimage(p: &H2Proposal, epoch: u64, changes_hash: B256) -> Vec<u8> {
    let justify = encode_h2_qc(&p.justify_qc).expect("qc");
    let prepare = p.prepare_qc.as_ref().map(|q| encode_h2_qc(q).expect("qc"));
    let mut out = base(PHASE_PROPOSAL_V2, p.view);
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(p.block_hash.as_slice());
    out.extend_from_slice(changes_hash.as_slice());
    out.extend_from_slice(&p.justify_qc.view.to_le_bytes());
    out.extend_from_slice(p.justify_qc.block_hash.as_slice());
    out.extend_from_slice(keccak256(&justify).as_slice());
    out.extend_from_slice(prepare.map(keccak256).unwrap_or(B256::ZERO).as_slice());
    out.extend_from_slice(p.tx_root_hash.as_slice());
    out
}

/// Item 1: ViewReport preimage.
fn view_report_preimage(nonce: B256, view: u64, cert_kind: u8, cert: &[u8]) -> Vec<u8> {
    let mut digest_input = vec![cert_kind];
    digest_input.extend_from_slice(cert);
    let mut out = base(PHASE_VIEW_REPORT, view);
    out.extend_from_slice(b"N42P1VIEW");
    out.extend_from_slice(nonce.as_slice());
    out.extend_from_slice(keccak256(&digest_input).as_slice());
    out
}

/// Item 1: ViewReport response body (before ssz_snappy framing).
fn view_report_bytes(
    member: u32,
    view: u64,
    cert_kind: u8,
    cert: &[u8],
    sig: &BlsSignature,
) -> Vec<u8> {
    let mut out = vec![1u8];
    out.extend_from_slice(&member.to_le_bytes());
    out.extend_from_slice(&view.to_le_bytes());
    out.push(cert_kind);
    out.extend_from_slice(&(cert.len() as u32).to_le_bytes());
    out.extend_from_slice(cert);
    out.extend_from_slice(&sig.to_bytes());
    out
}

/// Item 3 (informative): the failed-check cache key.
fn cache_key(set_id: B256, qc: &H2QuorumCertificate) -> B256 {
    let msg = vote_signing_message(identity(), qc.view, qc.block_hash);
    let mut input = b"N42V14QCFAIL".to_vec();
    input.extend_from_slice(set_id.as_slice());
    input.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    input.extend_from_slice(&msg);
    input.extend_from_slice(&qc.aggregate_signature);
    input.extend_from_slice(&qc.signers_bitmap);
    keccak256(input)
}

fn main() {
    let keys = keys();
    let id = identity();
    let pubkeys: Vec<String> = keys.iter().map(|k| hx(k.public_key().to_bytes())).collect();
    let mut set_bytes = Vec::new();
    for k in &keys {
        set_bytes.extend_from_slice(&k.public_key().to_bytes());
    }
    let set_id = keccak256(&set_bytes);

    // ---------------- item 1: ViewReport ----------------
    let nonce = keccak256(b"n42-v14-vector-nonce");
    let member = 2usize;
    let v_m = 41u64;
    let cert_hash = keccak256(b"n42-v14-vector-block-40");
    let cert = encode_h2_qc(&qc(&keys, 40, cert_hash, cert_hash, &[0, 1, 2])).expect("qc");
    let pre = view_report_preimage(nonce, v_m, 1, &cert);
    let sig = keys[member].sign_h2_v4(&pre);
    let report = view_report_bytes(member as u32, v_m, 1, &cert, &sig);
    let accept = verify_single(&keys, member, &pre, &sig);
    let wrong_nonce = keccak256(b"n42-v14-vector-other-nonce");
    let refuse_nonce = !verify_single(
        &keys,
        member,
        &view_report_preimage(wrong_nonce, v_m, 1, &cert),
        &sig,
    );
    let low_hash = keccak256(b"n42-v14-vector-block-39");
    let low_cert = encode_h2_qc(&qc(&keys, 39, low_hash, low_hash, &[0, 1, 3])).expect("qc");
    let low_pre = view_report_preimage(nonce, v_m, 1, &low_cert);
    let low_sig = keys[member].sign_h2_v4(&low_pre);
    let low_ok_sig = verify_single(&keys, member, &low_pre, &low_sig);
    let other_sig = keys[1].sign_h2_v4(&pre);
    let refuse_other = !verify_single(&keys, member, &pre, &other_sig);
    // A relay swapping m's certificate for another genuine one breaks m's signature.
    let refuse_swap = !verify_single(
        &keys,
        member,
        &view_report_preimage(nonce, v_m, 1, &low_cert),
        &sig,
    );

    // ---------------- item 2: ProposalV2 ----------------
    let view = 12u64;
    let block = keccak256(b"n42-v14-vector-block-12");
    let parent = keccak256(b"n42-v14-vector-block-11");
    let justify_a = qc(&keys, 11, parent, parent, &[0, 1, 2]);
    let justify_b = qc(&keys, 11, parent, parent, &[1, 2, 3]);
    let leader = 3usize;
    let proposal = H2Proposal {
        view,
        block_hash: block,
        justify_qc: justify_a.clone(),
        proposer: leader as u32,
        signature: keys[leader].sign_h2_v4(&[]), // replaced below
        prepare_qc: None,
        tx_root_hash: keccak256(b"n42-v14-vector-txroot-12"),
    };
    let v2_pre = proposal_v2_preimage(&proposal, 0, B256::ZERO);
    let v2_sig = keys[leader].sign_h2_v4(&v2_pre);
    let v13_pre = proposal_signing_message(id, view, block, B256::ZERO);
    let v13_sig = keys[leader].sign_h2_v4(&v13_pre);
    let signed = H2Proposal {
        signature: v2_sig.clone(),
        ..proposal.clone()
    };
    let wire = encode_message(&H2Message::Proposal(signed.clone())).expect("encode");
    let swapped = H2Proposal {
        justify_qc: justify_b.clone(),
        ..signed.clone()
    };
    let swapped_pre = proposal_v2_preimage(&swapped, 0, B256::ZERO);
    let v2_accept = verify_single(&keys, leader, &v2_pre, &v2_sig);
    let v2_refuse_swap = !verify_single(&keys, leader, &swapped_pre, &v2_sig);
    let v13_accepts_swap = verify_single(&keys, leader, &v13_pre, &v13_sig);
    let v13_sig_fails_v2 = !verify_single(&keys, leader, &v2_pre, &v13_sig);
    let both_justify_valid = verify_qc(&keys, &justify_a) && verify_qc(&keys, &justify_b);

    // ---------------- item 3: failed aggregate cache ----------------
    let qview = 20u64;
    let qhash = keccak256(b"n42-v14-vector-block-20");
    let junk_hash = keccak256(b"n42-v14-vector-junk");
    // bitmap {0,1,2}, aggregate over another hash: fails.
    let bad = qc(&keys, qview, qhash, junk_hash, &[0, 1, 2]);
    // bitmap {1,2,3}, same view/hash, correct aggregate: valid.
    let good_other_bitmap = qc(&keys, qview, qhash, qhash, &[1, 2, 3]);
    // bitmap {0,1,2} (same as `bad`), correct aggregate: valid.
    let good_same_bitmap = qc(&keys, qview, qhash, qhash, &[0, 1, 2]);
    let qc_json = |q: &H2QuorumCertificate| {
        json!({
            "view": q.view,
            "block_hash": hx(q.block_hash),
            "aggregate_signature": hx(&q.aggregate_signature),
            "signers_bitmap": hx(&q.signers_bitmap),
            "ssz": hx(encode_h2_qc(q).expect("qc")),
            "aggregate_ok": verify_qc(&keys, q),
            "cache_key": hx(cache_key(set_id, q)),
        })
    };

    let out: Value = json!({
        "schema": "n42-v14-draft-vectors-0",
        "generator": "cargo run -p n42-h2-wire --example v14_vectors",
        "chain_id": id.chain_id,
        "genesis_hash": hx(id.genesis_hash),
        "key_derivation": "BLS KeyGen(ikm = keccak256(\"n42-v14-vector-key\" || u8 i)), i = 0..3; POP ciphersuite",
        "pubkeys": pubkeys,
        "set_id": hx(set_id),
        "item1_view_report": {
            "nonce": hx(nonce),
            "member": member,
            "v_m": v_m,
            "cert_kind": 1,
            "cert_ssz": hx(&cert),
            "preimage": hx(&pre),
            "signature": hx(sig.to_bytes()),
            "response_body": hx(&report),
            "accept": accept,
            "refuse_wrong_nonce": refuse_nonce,
            "refuse_other_members_signature": refuse_other,
            "refuse_swapped_certificate": refuse_swap,
            "low_cert_view": 39,
            "low_cert_signature_verifies_but_view_below_v_m_minus_1": low_ok_sig && 39 < v_m - 1,
        },
        "item2_proposal_v2": {
            "view": view,
            "block_hash": hx(block),
            "leader": leader,
            "epoch": 0,
            "changes_hash": hx(B256::ZERO),
            "justify_a": qc_json(&justify_a),
            "justify_b": qc_json(&justify_b),
            "v13_preimage": hx(v13_pre),
            "v2_preimage": hx(&v2_pre),
            "v2_signature": hx(v2_sig.to_bytes()),
            "proposal_wire_kind1": hx(&wire),
            "swapped_v2_preimage": hx(&swapped_pre),
            "both_justify_qcs_valid": both_justify_valid,
            "v2_accept": v2_accept,
            "v2_refuse_swapped_justify": v2_refuse_swap,
            "v13_signature_survives_swap": v13_accepts_swap,
            "v13_signature_refused_under_v2": v13_sig_fails_v2,
        },
        "item3_failed_aggregate_cache": {
            "bad": qc_json(&bad),
            "good_other_bitmap": qc_json(&good_other_bitmap),
            "good_same_bitmap": qc_json(&good_same_bitmap),
        },
    });
    println!("{}", serde_json::to_string_pretty(&out).expect("json"));
}
