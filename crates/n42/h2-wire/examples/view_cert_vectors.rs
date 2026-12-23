// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generator for the shared vectors of `/rpc/view_cert/1/ssz_snappy`
//! (`docs/spec/VIEW_CERT_V1.md`): `testdata/view_cert_vectors.json`.
//!
//! The validator set, chain identity and signing helpers are the V14-1
//! vectors' (`examples/v14_reference/mod.rs`: keys from
//! `keccak256("n42-v14-vector-key" || i)`, chain 1143), so a client that
//! already loads those has the set. Bodies come from the real codec
//! (`n42_h2_wire::view_cert`); certificates are signed with blst. Regenerate
//! with
//!
//! ```text
//! cargo run -p n42-h2-wire --example view_cert_vectors > crates/n42/h2-wire/testdata/view_cert_vectors.json
//! ```

#![allow(dead_code, unreachable_pub, unused_imports)]
#![recursion_limit = "512"]

mod v14_reference;

use n42_h2_wire::view_cert::{
    decode_view_cert_request, encode_view_cert_request, ViewCertReply, VIEW_CERT_MAX_BODY, VIEW_CERT_REQUEST_LEN,
};
use n42_h2_wire::view_report::{ViewReportCert, VIEW_REPORT_MAX_QC, VIEW_REPORT_MAX_TC};
use v14_reference::*;

const RULES: Rules = TENURE_8;

/// `varint(len) ‖ snappy-framed(body)`, the status framing of a request
/// (snap's frame encoder; for bodies this small every snappy framer writes
/// one uncompressed chunk, so the bytes are the same in every client).
fn framed(body: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut out = Vec::new();
    let mut len = body.len() as u64;
    loop {
        let byte = (len & 0x7f) as u8;
        len >>= 7;
        if len == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
    let mut enc = snap::write::FrameEncoder::new(Vec::new());
    enc.write_all(body).expect("snappy");
    out.extend_from_slice(&enc.into_inner().expect("snappy"));
    out
}

fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

/// The requester's signature check of a decoded certificate (R4), the
/// same as gossip's: a Vote-domain QC (or the genesis QC) for kind 1, the
/// Commit domain over the carried changes_hash for kind 2, a TC's aggregate
/// over `base(4, view)` with a HighQC of any view that is genesis, Vote, or
/// Commit over the carried changes_hash.
fn verifies(keys: &[BlsSecretKey], cert: &ViewReportCert, changes_hash: B256) -> bool {
    match cert {
        ViewReportCert::VoteQc(qc) => {
            if qc.view == 0 {
                return is_genesis_qc(qc);
            }
            verify_qc(keys, qc)
        }
        ViewReportCert::CommitQc(qc) => aggregate_ok(
            keys,
            &qc_message(Domain::Commit(changes_hash), qc.view, qc.block_hash),
            &qc.aggregate_signature,
            &qc.signers_bitmap,
        ),
        ViewReportCert::Tc(tc) => {
            tc.view >= 1
                && aggregate_ok(keys, &timeout_signing_message(identity(), tc.view), &tc.aggregate_signature, &tc.signers_bitmap)
                && verify_embedded_qc(keys, &tc.high_qc, changes_hash)
        }
        ViewReportCert::Jc(_) => false,
    }
}

fn response(keys: &[BlsSecretKey], note: &str, cert: &ViewReportCert, changes_hash: B256) -> Value {
    let reply = ViewCertReply::new(cert, changes_hash).expect("reply");
    let body = reply.encode();
    let decoded = ViewCertReply::decode(&body).expect("decode").decode_cert().expect("cert");
    assert_eq!(&decoded, cert);
    let ok = verifies(keys, cert, changes_hash);
    let mut result = json!({"decode": true, "verify": ok});
    if ok {
        result["enter"] = json!(match cert {
            ViewReportCert::Tc(tc) => enter_tc(tc.view, tc.high_qc.view, RULES),
            _ => enter(reply.cert_kind, cert.view(), RULES),
        });
    } else {
        result["check"] = json!("cert_signature");
    }
    json!({
        "note": note,
        "cert_kind": reply.cert_kind,
        "changes_hash": hx(reply.changes_hash),
        "cert": hx(&reply.cert),
        "cert_view": cert.view(),
        "body": hx(&body),
        "wire": hx([vec![0u8], framed(&body)].concat()),
        "result": result,
    })
}

/// [`response`] under the H2-v4 rule (n42-b2's ruling, option A): a kind 2
/// or 3 carrying a non-zero changes_hash is refused with `changes_hash`
/// before any pairing.
fn response_v4(keys: &[BlsSecretKey], note: &str, cert: &ViewReportCert, changes_hash: B256) -> Value {
    let mut out = response(keys, note, cert, changes_hash);
    if changes_hash != B256::ZERO {
        out["result"] = json!({"decode": true, "verify": false, "check": "changes_hash"});
    }
    out
}

fn refused(note: &str, body: &[u8]) -> Value {
    let err = ViewCertReply::decode(body).and_then(|r| r.decode_cert()).expect_err(note);
    json!({
        "note": note,
        "body": hx(body),
        "result": {"decode": false, "check": err.check(), "reason": err.to_string()},
    })
}

fn request(note: &str, body: &[u8]) -> Value {
    match decode_view_cert_request(body) {
        Ok(view) => json!({
            "note": note, "view": view, "body": hx(body), "wire": hx(framed(body)),
            "result": {"accept": true},
        }),
        Err(err) => json!({
            "note": note, "body": hx(body),
            "result": {"accept": false, "check": err.check(), "reason": err.to_string()},
        }),
    }
}

/// R2's choice among held `(kind, view)` for a request at `view`.
fn ranking(note: &str, held: &[(u8, u64)], view: u64) -> Value {
    let (kind, cert_view) = choose_report(held, RULES);
    let entered = enter(kind, cert_view, RULES);
    let answer = if entered > view {
        json!({"cert_kind": kind, "cert_view": cert_view, "enter": entered})
    } else {
        json!("RESOURCE_UNAVAILABLE")
    };
    json!({
        "note": note,
        "held": held.iter().map(|(k, v)| json!({"cert_kind": k, "cert_view": v, "enter": enter(*k, *v, RULES)})).collect::<Vec<_>>(),
        "request_view": view,
        "answer": answer,
    })
}

fn main() {
    let keys = keys();
    let id = identity();
    let pubkeys: Vec<String> = keys.iter().map(|k| hx(k.public_key().to_bytes())).collect();
    let block = |view: u64| keccak256(format!("n42-view-cert-block-{view}").as_bytes());
    // The H2-v4 profile signs the Commit domain over the zero changes hash
    // (gov5 interop_v4.go hardcodes it; n42-rs `commit_message`), so every
    // Commit QC a v4 chain forms carries zero. `changes` is used only for
    // the refusal that shows a carried hash is not trusted beyond that.
    let changes = keccak256(b"n42-view-cert-changes");

    // ---------------- certificates ----------------
    let qc40 = qc(&keys, 40, block(40), block(40), &[0, 1, 2]);
    let commit40 = qc_in(&keys, Domain::Commit(B256::ZERO), 40, block(40), block(40), &[0, 1, 3]);
    let commit40_changes = qc_in(&keys, Domain::Commit(changes), 40, block(40), block(40), &[0, 1, 3]);
    let qc199 = qc(&keys, 199, block(199), block(199), &[1, 2, 3]);
    let tc200 = tc(&keys, 200, &[0, 1, 3], qc199.clone());
    let commit207 = qc_in(&keys, Domain::Commit(B256::ZERO), 207, block(207), block(207), &[0, 2, 3]);
    let tc209 = tc(&keys, 209, &[0, 1, 2, 3], commit207.clone());
    let tc1 = tc(&keys, 1, &[0, 1, 2], genesis_qc());
    // Signed over view 201, labelled 200: decodes, fails the aggregate.
    let mut tc_bad = tc(&keys, 201, &[0, 1, 3], qc199.clone());
    tc_bad.view = 200;

    let mut responses = serde_json::Map::new();
    responses.insert("kind1_vote_qc".into(), response(&keys, "QC(40), Vote domain: enters 41", &ViewReportCert::VoteQc(qc40.clone()), B256::ZERO));
    responses.insert(
        "kind2_commit_qc".into(),
        response(&keys, "QC(40), Commit domain (changes_hash zero, the v4 profile's): enters 41", &ViewReportCert::CommitQc(commit40.clone()), B256::ZERO),
    );
    responses.insert(
        "kind3_tc_epoch_boundary".into(),
        response(&keys, "TC(200), Vote-domain HighQC(199): VAT(200) = 201, the epoch boundary before the tenure window 208", &ViewReportCert::Tc(tc200.clone()), B256::ZERO),
    );
    responses.insert(
        "kind3_tc_commit_high_qc".into(),
        response(&keys, "TC(209) with a Commit-domain HighQC(207) (changes_hash zero, the v4 profile's); VAT(209) = 216", &ViewReportCert::Tc(tc209), B256::ZERO),
    );
    responses.insert(
        "kind3_tc_genesis_high_qc".into(),
        response(&keys, "TC(1) over the genesis QC: VAT(1) = 8", &ViewReportCert::Tc(tc1), B256::ZERO),
    );
    // Decode, then fail the signature check: one misbehaviour of the sender.
    responses.insert(
        "verify_fail_tc_bad_aggregate".into(),
        response(&keys, "TC labelled 200 whose aggregate is over view 201", &ViewReportCert::Tc(tc_bad), B256::ZERO),
    );
    responses.insert(
        "verify_fail_commit_qc_wrong_changes_hash".into(),
        response_v4(&keys, "Commit QC(40) signed over zero, carried with a non-zero changes_hash: refused before any pairing", &ViewReportCert::CommitQc(commit40.clone()), changes),
    );
    responses.insert(
        "verify_fail_commit_qc_nonzero_changes_hash".into(),
        response_v4(&keys, "Commit QC(40) signed over a non-zero changes_hash and carried with it: the v4 profile signs the Commit domain over zero only, so it is refused before any pairing, as on every v4 Commit-domain path", &ViewReportCert::CommitQc(commit40_changes), changes),
    );
    responses.insert(
        "verify_fail_tc_vote_high_qc_nonzero_changes_hash".into(),
        response_v4(&keys, "TC(200) whose HighQC(199) is Vote-domain (it would verify), carried with a non-zero changes_hash: H2-v4 refuses a non-zero changes_hash on kind 3 whatever the HighQC's domain, before any pairing", &ViewReportCert::Tc(tc200.clone()), changes),
    );
    responses.insert(
        "verify_fail_commit_qc_as_kind1".into(),
        response(&keys, "a Commit-domain QC sent as kind 1 (Vote domain)", &ViewReportCert::VoteQc(commit40.clone()), B256::ZERO),
    );

    // ---------------- decode refusals ----------------
    let good = ViewCertReply::new(&ViewReportCert::VoteQc(qc40.clone()), B256::ZERO).expect("reply").encode();
    let mut trailing = good.clone();
    trailing.push(0);
    let mut kind5 = good.clone();
    kind5[0] = 5;
    let mut kind1_hash = good.clone();
    kind1_hash[1..33].copy_from_slice(changes.as_slice());
    let mut padding = good.clone();
    let last = padding.len() - 1;
    padding[last] |= 0x80;
    let tc_body = ViewCertReply::new(&ViewReportCert::Tc(tc200.clone()), B256::ZERO).expect("reply").encode();
    let mut relabelled = tc_body.clone();
    relabelled[0] = 1;
    let jc_entries = [(1u16, 41u64), (3, 43)];
    let jc = encode_jc(&jc_entries, &jc_aggregate(&keys, &jc_entries));
    let mut kind4 = vec![4u8];
    kind4.extend_from_slice(&[0; 32]);
    kind4.extend_from_slice(&(jc.len() as u32).to_le_bytes());
    kind4.extend_from_slice(&jc);
    let mut over = vec![3u8];
    over.extend_from_slice(&[0; 32]);
    over.extend_from_slice(&((VIEW_CERT_MAX_BODY - 36) as u32).to_le_bytes());
    over.resize(VIEW_CERT_MAX_BODY + 1, 0);
    for (name, note, body) in [
        ("refuse_kind4_jc", "kind 4 (JC) is not used by view_cert", kind4),
        ("refuse_unknown_kind5", "kind 5", kind5),
        ("refuse_kind1_nonzero_changes_hash", "kind 1 must carry a zero changes_hash", kind1_hash),
        ("refuse_trailing_byte", "one byte after the certificate", trailing),
        ("refuse_truncated", "cert_len names one byte more than is there", good[..good.len() - 1].to_vec()),
        ("refuse_short_fixed_part", "36 bytes: shorter than kind, changes_hash and cert_len", good[..36].to_vec()),
        ("refuse_bitmap_padding_bit", "a set padding bit in the QC's bitmap: not canonical", padding),
        ("refuse_tc_relabelled_as_qc", "a TC's bytes under kind 1", relabelled),
        ("refuse_over_cap", "1,330 bytes: one above the cap", over),
    ] {
        responses.insert(name.into(), refused(note, &body));
    }
    responses.insert(
        "resource_unavailable".into(),
        json!({
            "note": "no held certificate enters above the requested view: code 0x03 and an empty error message (varint 0, no snappy frame). A reader decides on the code byte alone and may ignore what follows it.",
            "wire": "0x0300",
            "result": {"unavailable": true},
        }),
    );
    responses.insert(
        "wire_over_cap_declaration".into(),
        json!({
            "note": "SUCCESS with a declared length of 1,330: refused on the varint, before anything is decompressed",
            "wire": hx([vec![0u8], varint(VIEW_CERT_MAX_BODY as u64 + 1)].concat()),
            "result": {"decode": false, "check": "over_cap"},
        }),
    );

    // ---------------- requests ----------------
    let mut requests = serde_json::Map::new();
    requests.insert("view_200".into(), request("ask for view 200", &encode_view_cert_request(200)));
    requests.insert("view_1".into(), request("ask for view 1", &encode_view_cert_request(1)));
    requests.insert("view_max".into(), request("ask for view 2^64 - 1", &encode_view_cert_request(u64::MAX)));
    requests.insert("refuse_7_bytes".into(), request("7 bytes", &[200, 0, 0, 0, 0, 0, 0]));
    requests.insert("refuse_9_bytes".into(), request("9 bytes: over the cap", &[200, 0, 0, 0, 0, 0, 0, 0, 0]));
    requests.insert(
        "wire_over_cap_declaration".into(),
        json!({
            "note": "a request declaring 9 bytes: refused on the varint, before anything is decompressed",
            "wire": hx(varint(VIEW_CERT_REQUEST_LEN as u64 + 1)),
            "result": {"accept": false, "check": "over_cap"},
        }),
    );

    // ---------------- R2 ranking ----------------
    let ranking_cases = vec![
        ranking("QC(v) enters v + 1", &[(1, 15)], 14),
        ranking("TC(v) enters VAT(v): TC(9) enters 16 and outranks QC(12), which enters 13", &[(1, 12), (3, 9)], 12),
        ranking("tie in enter (16): the QC is returned", &[(3, 9), (1, 15)], 9),
        ranking("tie in enter with a kind-2 QC: the QC is returned", &[(2, 15), (3, 9)], 15),
        ranking("epoch boundary: TC(200) enters 201 (not 208)", &[(3, 200), (1, 199)], 200),
        ranking("epoch boundary tie: TC(200) and QC(200) both enter 201: the QC", &[(3, 200), (1, 200)], 200),
        ranking("nothing enters above 16: RESOURCE_UNAVAILABLE", &[(3, 9), (1, 15)], 16),
        ranking("the server's best enters only the asker's view: RESOURCE_UNAVAILABLE", &[(1, 199)], 200),
    ];

    let out = json!({
        "schema": "n42-view-cert-vectors-1",
        "generator": "cargo run -p n42-h2-wire --example view_cert_vectors",
        "rule": "docs/spec/VIEW_CERT_V1.md (draft 3, sha256 b7efd0e39c7532a05dd6a91bee5e76fb6d332f41b34ef857bad2cbf59aa81989)",
        "chain_id": id.chain_id,
        "genesis_hash": hx(id.genesis_hash),
        "key_derivation": "BLS KeyGen(ikm = keccak256(\"n42-v14-vector-key\" || u8 i)), i = 0..3; POP ciphersuite (the V14-1 vector set)",
        "pubkeys": pubkeys,
        "rules": {"leader_tenure": RULES.tenure, "epoch_length": RULES.epoch_length, "rotate_on_timeout": true},
        "caps": {
            "request_body": VIEW_CERT_REQUEST_LEN,
            "response_body": VIEW_CERT_MAX_BODY,
            "qc_bytes_4096": VIEW_REPORT_MAX_QC,
            "tc_bytes_4096": VIEW_REPORT_MAX_TC,
        },
        "framing": "request: varint(8) ‖ snappy-framed(body). response: 0x00 ‖ varint(len) ‖ snappy-framed(body), or 0x03 RESOURCE_UNAVAILABLE. The declared length is capped before decompression and the decoded length must equal it. `body` is the byte-exact contract; a response `wire` is this encoder's framing and informative (snappy compression is not canonical across implementations); a request `wire` is one uncompressed chunk and the same everywhere.",
        "result_fields": "decode: the body passes the layout and certificate-encoding checks (check ids as the V14-1 vectors: over_cap, body_length, unknown_kind, changes_hash, cert_encoding); verify: the certificate verifies as the same certificate received by gossip (changes_hash: kind 2 or 3 with a non-zero changes_hash on H2-v4, refused before any pairing; cert_signature: a signature fails; either is one misbehaviour of the sender); enter: the view the certificate lets the asker enter under `rules`",
        "commit_domain": "the H2-v4 profile signs the Commit domain over the zero changes_hash (gov5 interop_v4.go); a kind-2 QC, or a kind-3 Commit-domain HighQC, verifies over zero, as the same certificate does by gossip",
        "requests": requests,
        "responses": responses,
        "enter_ranking": ranking_cases,
    });
    println!("{}", serde_json::to_string_pretty(&out).expect("json"));
}
