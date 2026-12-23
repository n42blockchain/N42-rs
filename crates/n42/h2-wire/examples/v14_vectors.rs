// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generator for the test vectors of `docs/V14_SPEC_DRAFT.md` (DRAFT, v1.4).
//!
//! Every byte the draft quotes is produced here by the real codec
//! (`encode_h2_qc`, `decode_h2_qc`, `encode_message`, the H2-v4 signing
//! domains) and blst (gov5's POP ciphersuite, `sign_h2_v4`). The view-report
//! and ProposalV2 encoders, the join-certificate (kind 4) codec with its
//! distinct-message aggregate check, the view-report decoder and the
//! requester's acceptance check (in `v14_reference/mod.rs`, shared with the
//! vector test) are reference code for the draft, run here so every
//! accept / refuse result in the JSON is computed, not asserted. Nothing in
//! this file is normative: where it disagrees with the draft's text, the text
//! wins and this file has a bug. Regenerate with
//!
//! ```text
//! cargo run -p n42-h2-wire --example v14_vectors
//! ```
//!
//! Output is one JSON object on stdout. With the argument `ruling57` it is the
//! file of a TC's HighQC (`testdata/v14_ruling57_vectors.json`) instead: a TC whose
//! HighQC is of the TC's view or above.

#![recursion_limit = "512"]

mod v14_reference;

use v14_reference::*;

/// The result object of checking `body`. Under [`TENURE_1`] an accept is
/// the schema-3 shape (no `enter`). A refusal carries the check id (schema
/// 5), derived from the reference's refusal variant, or the set of ids when
/// the input fails more than one check ([`failing_checks`]), and the
/// informative reason text.
fn result_json(keys: &[BlsSecretKey], body: &[u8], nonce: B256, cap: usize, rules: Rules) -> Value {
    match check_report(keys, body, nonce, cap, rules) {
        Ok((view, _)) if rules == TENURE_1 => json!({"accept": true, "cert_view": view}),
        Ok((view, entered)) => json!({"accept": true, "cert_view": view, "enter": entered}),
        Err(refusal) => {
            let ids = failing_checks(keys, body, nonce, cap, rules);
            json!({
                "accept": false,
                "check": check_json(&refusal, &ids),
                "reason": refusal.to_string(),
            })
        }
    }
}

fn report_json(keys: &[BlsSecretKey], r: &Report, nonce: B256, cap: usize) -> Value {
    report_json_under(keys, r, nonce, cap, TENURE_1)
}

fn report_json_under(
    keys: &[BlsSecretKey],
    r: &Report,
    nonce: B256,
    cap: usize,
    rules: Rules,
) -> Value {
    let body = r.encode();
    json!({
        "member": r.member,
        "v_m": r.v_m,
        "cert_kind": r.kind,
        "changes_hash": hx(r.changes_hash),
        "cert": hx(&r.cert),
        "preimage": hx(view_report_preimage(nonce, r.v_m, r.kind, r.changes_hash, &r.cert)),
        "signature": hx(r.signature),
        "response_body": hx(&body),
        "result": result_json(keys, &body, nonce, cap, rules),
    })
}

fn raw_json(keys: &[BlsSecretKey], body: &[u8], nonce: B256, cap: usize) -> Value {
    json!({
        "response_body": hx(body),
        "result": result_json(keys, body, nonce, cap, TENURE_1),
    })
}

// ------------------------------------------------------------- V14-2 --

/// ProposalV2 preimage (296 bytes).
fn proposal_v2_preimage(
    p: &H2Proposal,
    epoch: u64,
    changes_hash: B256,
    justify_changes_hash: B256,
) -> Vec<u8> {
    let justify = encode_h2_qc(&p.justify_qc).expect("qc");
    let prepare = p.prepare_qc.as_ref().map(|q| encode_h2_qc(q).expect("qc"));
    let mut out = base(PHASE_PROPOSAL_V2, p.view);
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(p.block_hash.as_slice());
    out.extend_from_slice(changes_hash.as_slice());
    out.extend_from_slice(&p.justify_qc.view.to_le_bytes());
    out.extend_from_slice(p.justify_qc.block_hash.as_slice());
    out.extend_from_slice(justify_changes_hash.as_slice());
    out.extend_from_slice(keccak256(&justify).as_slice());
    out.extend_from_slice(prepare.map(keccak256).unwrap_or(B256::ZERO).as_slice());
    out.extend_from_slice(p.tx_root_hash.as_slice());
    out
}

/// Kind-8 message: the kind-1 payload from the real codec, then the
/// u32-LE-prefixed justify_changes_hash, in the H2 envelope (kind u8, u32 LE
/// payload length).
fn proposal_v2_wire(p: &H2Proposal, justify_changes_hash: B256) -> Vec<u8> {
    let kind1 = encode_message(&H2Message::Proposal(p.clone())).expect("encode");
    assert_eq!(kind1[0], 1);
    assert_eq!(
        u32::from_le_bytes(kind1[1..5].try_into().expect("4")) as usize,
        kind1.len() - 5
    );
    let mut payload = kind1[5..].to_vec();
    put(&mut payload, justify_changes_hash.as_slice());
    let mut out = vec![KIND_PROPOSAL_V2];
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

// ------------------------------------------------------------- V14-3 --

/// The failed-check cache key (informative).
fn cache_key(set_id: B256, msg: &[u8], aggregate: &[u8], bitmap: &[u8]) -> B256 {
    let mut input = b"N42V14QCFAIL".to_vec();
    input.extend_from_slice(set_id.as_slice());
    input.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    input.extend_from_slice(msg);
    input.extend_from_slice(aggregate);
    input.extend_from_slice(bitmap);
    keccak256(input)
}

/// A TC to hold: its view and its HighQC's.
#[derive(Clone, Copy)]
struct Held(u64, u64);

impl Held {
    fn enter(self) -> u64 {
        enter_tc(self.0, self.1, TENURE_8)
    }

    fn cert(self, keys: &[BlsSecretKey]) -> H2TimeoutCertificate {
        let block = keccak256(format!("n42-v14-vector-block-{}", self.1));
        tc(keys, self.0, &[0, 2, 3], qc(keys, self.1, block, block, &[0, 1, 2]))
    }
}

/// The vectors of a TC's HighQC, all at tenure 8 and epoch length 200.
fn tc_high_qc_vectors() -> Value {
    use n42_h2_wire::view_cert::ViewCertReply;
    use n42_h2_wire::view_report::ViewReportCert;

    let (keys, id, rules) = (keys(), identity(), TENURE_8);
    let nonce = keccak256(b"n42-v14-vector-nonce-ruling-57");
    let cap = 16_636;
    let signed = |member: usize, v_m: u64, cert: &H2TimeoutCertificate| {
        Report::signed(&keys, member, nonce, member as u32, v_m, KIND_TC, B256::ZERO, tc_ssz(&keys, cert))
    };
    let checked = |report: &Report| report_json_under(&keys, report, nonce, cap, rules);
    let held_json = |held: Held| {
        json!({
            "cert_kind": KIND_TC,
            "view": held.0,
            "high_qc_view": held.1,
            "view_after_timeout": vat(held.0, rules, true),
            "enter": held.enter(),
            "cert": hx(tc_ssz(&keys, &held.cert(&keys))),
        })
    };
    // The responder is member 1 throughout. `current` is its view.
    let responder = |name: &str, note: &str, current: u64, held: &[Held]| {
        let chosen = *held.iter().max_by_key(|h| (h.enter(), h.0)).expect("one");
        let by_vat = *held.iter().max_by_key(|h| (vat(h.0, rules, true), h.0)).expect("one");
        let v_m = current.min(chosen.enter());
        let cert = chosen.cert(&keys);
        let reply = ViewCertReply::new(&ViewReportCert::Tc(cert.clone()), B256::ZERO).expect("reply");
        json!({
            "case": name,
            "note": note,
            "member": 1,
            "current_view": current,
            "held": held.iter().map(|h| held_json(*h)).collect::<Vec<_>>(),
            "chosen": held.iter().position(|h| h.0 == chosen.0).expect("held"),
            "chosen_by_view_after_timeout_alone": held.iter().position(|h| h.0 == by_vat.0).expect("held"),
            "report": checked(&signed(1, v_m, &cert)),
            "view_cert": {
                "request_view": chosen.enter() - 1,
                "response_body": hx(reply.encode()),
                "enter": chosen.enter(),
            },
        })
    };
    let equal = Held(9, 9);
    let above = Held(9, 40);
    let later = Held(17, 8);
    let round = [(1usize, above), (2, later), (3, equal)];
    let reports: Vec<Report> = round.iter().map(|(member, held)| signed(*member, held.enter(), &held.cert(&keys))).collect();
    let n0 = round.iter().map(|(_, held)| held.enter()).max().expect("three");
    let n0_by_vat = round.iter().map(|(_, held)| vat(held.0, rules, true)).max().expect("three");

    // The HighQC's aggregate is over another block than the one it names.
    let mut forged = above.cert(&keys);
    forged.high_qc.block_hash = keccak256(b"n42-v14-vector-block-other");
    let view_0 = Held(0, 5).cert(&keys);

    let pubkeys: Vec<String> = keys.iter().map(|k| hx(k.public_key().to_bytes())).collect();
    json!({
        "schema": "n42-v14-ruling57-vectors-1",
        "generator": "cargo run -p n42-h2-wire --example v14_vectors -- ruling57",
        "rule": "ruling 57: a TC's HighQC has no relation to the TC's view; enter(TC) = max(ViewAfterTimeout(tc.view), high_qc.view + 1); a responder offers such a TC, and both sides choose the best certificate by enter()",
        "chain_id": id.chain_id,
        "genesis_hash": hx(id.genesis_hash),
        "key_derivation": "BLS KeyGen(ikm = keccak256(\"n42-v14-vector-key\" || u8 i)), i = 0..3; POP ciphersuite",
        "pubkeys": pubkeys,
        "leader_tenure": rules.tenure,
        "epoch_length": rules.epoch_length,
        "rotate_on_timeout_view": 0,
        "nonce": hx(nonce),
        "responder": [
            responder("offers_a_tc_with_its_high_qc_at_its_own_view",
                "the members of view 9 held its PrepareQC and timed out: TC(9) with a HighQC of view 9, the only certificate held besides the genesis QC",
                equal.enter(), &[equal]),
            responder("two_tcs_ranked_by_the_high_qc_too",
                "TC(17) enters 24; TC(9) enters 16 by its view alone and 41 by its HighQC of view 40: the TC of the lower view is the best",
                above.enter(), &[later, above]),
        ],
        "requester": {
            "accept_high_qc_equal": checked(&signed(1, equal.enter(), &equal.cert(&keys))),
            "accept_high_qc_above": checked(&signed(1, above.enter(), &above.cert(&keys))),
            "refuse_bound_above_the_high_qc": checked(&signed(1, above.enter() + 1, &above.cert(&keys))),
            "refuse_high_qc_above_not_verifying": checked(&signed(1, above.enter(), &forged)),
            "refuse_tc_view_0_with_a_valid_high_qc": checked(&signed(1, 1, &view_0)),
        },
        "round": {
            "note": "one round of three counted reports: N0 is the highest enter(), the floor is ViewAfterTimeout(N0)",
            "response_bodies": reports.iter().map(|report| hx(report.encode())).collect::<Vec<_>>(),
            "n0": n0,
            "floor": vat(n0, rules, true),
            "floor_by_view_after_timeout_alone": vat(n0_by_vat, rules, true),
        },
    })
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("ruling57") {
        println!("{}", serde_json::to_string_pretty(&tc_high_qc_vectors()).expect("json"));
        return;
    }
    let keys = keys();
    let id = identity();
    let pubkeys: Vec<String> = keys.iter().map(|k| hx(k.public_key().to_bytes())).collect();
    let mut set_bytes = Vec::new();
    for k in &keys {
        set_bytes.extend_from_slice(&k.public_key().to_bytes());
    }
    let set_id = keccak256(&set_bytes);

    // ---------------- size caps at 4096 validators ----------------
    let max_bitmap = bitmap_n(MAX_VALIDATORS, &(0..MAX_VALIDATORS).collect::<Vec<_>>());
    let max_qc = encode_h2_qc(&H2QuorumCertificate {
        view: u64::MAX,
        block_hash: B256::repeat_byte(0xff),
        aggregate_signature: vec![0xff; 96],
        signers_bitmap: max_bitmap.clone(),
    })
    .expect("max qc");
    let mut max_tc = u64::MAX.to_le_bytes().to_vec();
    put(&mut max_tc, &[0xff; 96]);
    put(&mut max_tc, &max_bitmap);
    put(&mut max_tc, &max_qc);
    // The largest JC: f+1 entries at 4,096 members, all views distinct (one
    // group per signer).
    let max_jc_entries: Vec<(u16, u64)> = (0..=fault_tolerance(MAX_VALIDATORS))
        .map(|i| (i as u16, u64::MAX - i as u64))
        .collect();
    let max_jc = encode_jc(&max_jc_entries, &[0xff; 96]);
    let cert_cap = max_qc.len().max(max_tc.len()).max(max_jc.len());
    let body_cap = REPORT_FIXED + cert_cap;

    // ---------------- V14-1: view reports ----------------
    let nonce = keccak256(b"n42-v14-vector-nonce");
    let wrong_nonce = keccak256(b"n42-v14-vector-other-nonce");
    let v_m = 41u64;
    let h40 = keccak256(b"n42-v14-vector-block-40");
    let h39 = keccak256(b"n42-v14-vector-block-39");
    let h38 = keccak256(b"n42-v14-vector-block-38");
    let qc40 = encode_h2_qc(&qc(&keys, 40, h40, h40, &[0, 1, 2])).expect("qc");
    let qc39 = qc(&keys, 39, h39, h39, &[0, 1, 3]);
    let qc39_ssz = encode_h2_qc(&qc39).expect("qc");

    let accept_qc = Report::signed(
        &keys,
        2,
        nonce,
        2,
        v_m,
        KIND_QC_VOTE,
        B256::ZERO,
        qc40.clone(),
    );
    let other_member = Report::signed(
        &keys,
        1,
        nonce,
        2,
        v_m,
        KIND_QC_VOTE,
        B256::ZERO,
        qc40.clone(),
    );
    let swapped = Report {
        cert: qc39_ssz.clone(),
        ..Report::signed(
            &keys,
            2,
            nonce,
            2,
            v_m,
            KIND_QC_VOTE,
            B256::ZERO,
            qc40.clone(),
        )
    };
    let low_qc = Report::signed(
        &keys,
        2,
        nonce,
        2,
        v_m,
        KIND_QC_VOTE,
        B256::ZERO,
        qc39_ssz.clone(),
    );

    let tc40 = tc(&keys, 40, &[0, 2, 3], qc39.clone());
    let tc40_ssz = tc_ssz(&keys, &tc40);
    let accept_tc = Report::signed(
        &keys,
        1,
        nonce,
        1,
        v_m,
        KIND_TC,
        B256::ZERO,
        tc40_ssz.clone(),
    );
    let tc_relabelled = Report {
        kind: KIND_QC_VOTE,
        ..Report::signed(
            &keys,
            1,
            nonce,
            1,
            v_m,
            KIND_TC,
            B256::ZERO,
            tc40_ssz.clone(),
        )
    };
    let tc39 = tc(&keys, 39, &[0, 2, 3], qc(&keys, 38, h38, h38, &[0, 1, 2]));
    let low_tc = Report::signed(
        &keys,
        1,
        nonce,
        1,
        v_m,
        KIND_TC,
        B256::ZERO,
        tc_ssz(&keys, &tc39),
    );

    // Genesis: the canonical genesis QC is a certificate (n42-58 ruling 1).
    let genesis_ssz = encode_h2_qc(&genesis_qc()).expect("genesis qc");
    let genesis_reply = Report::signed(
        &keys,
        0,
        nonce,
        0,
        0,
        KIND_QC_VOTE,
        B256::ZERO,
        genesis_ssz.clone(),
    );
    let genesis_v2 = Report::signed(
        &keys,
        0,
        nonce,
        0,
        2,
        KIND_QC_VOTE,
        B256::ZERO,
        genesis_ssz.clone(),
    );
    let tc3_genesis = tc(&keys, 3, &[1, 2, 3], genesis_qc());
    let tc_genesis_high = Report::signed(
        &keys,
        3,
        nonce,
        3,
        4,
        KIND_TC,
        B256::ZERO,
        tc_ssz(&keys, &tc3_genesis),
    );

    // A TC of view 0 (whose HighQC can only be the genesis QC, view 0, not
    // below it) is refused; enter() is defined for t >= 1 only.
    let tc0_genesis = tc(&keys, 0, &[1, 2, 3], genesis_qc());
    let tc_view_0 = Report::signed(
        &keys,
        3,
        nonce,
        3,
        1,
        KIND_TC,
        B256::ZERO,
        tc_ssz(&keys, &tc0_genesis),
    );

    // Kind 2: a CommitQC with a non-zero changes_hash. H2-v4 signs the
    // Commit domain over zero only, so it is refused before any pairing
    // (`changes_hash`; n42-b2's ruling, option A, 2026-12-05).
    let changes = keccak256(b"n42-v14-vector-changes-40");
    // Kind 3: accept_tc's TC (a Vote-domain HighQC, which would verify)
    // carried with a non-zero changes_hash. H2-v4 refuses a non-zero
    // changes_hash on kind 3 whatever the HighQC's domain, before any
    // pairing (`changes_hash`; gov5's input, 2026-12-05).
    let tc_vote_high_changes = Report::signed(&keys, 1, nonce, 1, v_m, KIND_TC, changes, tc40_ssz.clone());
    let commit40 = encode_h2_qc(&qc_in(
        &keys,
        Domain::Commit(changes),
        40,
        h40,
        h40,
        &[0, 1, 2],
    ))
    .expect("qc");
    let accept_commit = Report::signed(
        &keys,
        3,
        nonce,
        3,
        v_m,
        KIND_QC_COMMIT,
        changes,
        commit40.clone(),
    );
    let wrong_changes = Report::signed(
        &keys,
        3,
        nonce,
        3,
        v_m,
        KIND_QC_COMMIT,
        keccak256(b"n42-v14-vector-other-changes"),
        commit40.clone(),
    );
    let kind1_nonzero =
        Report::signed(&keys, 2, nonce, 2, v_m, KIND_QC_VOTE, changes, qc40.clone());

    // Negative decode vectors, from the accepted QC reply.
    let good = accept_qc.encode();
    let version2 = {
        let mut b = good.clone();
        b[0] = 2;
        b
    };
    let truncated = good[..good.len() - 1].to_vec();
    let trailing = {
        let mut b = good.clone();
        b.push(0);
        b
    };
    let over_cap = {
        // A syntactically complete reply whose cert field is padded past the cap.
        let mut cert = qc40.clone();
        cert.resize(cert_cap + 1, 0);
        Report::signed(&keys, 2, nonce, 2, v_m, KIND_QC_VOTE, B256::ZERO, cert).encode()
    };
    let padding_bit = {
        // The QC with bit 7 of its bitmap byte set (count 4: bits 4-7 are padding).
        let mut q = qc(&keys, 40, h40, h40, &[0, 1, 2]);
        q.signers_bitmap[2] |= 0x80;
        let mut cert = 40u64.to_le_bytes().to_vec();
        put(&mut cert, h40.as_slice());
        put(&mut cert, &q.aggregate_signature);
        put(&mut cert, &q.signers_bitmap);
        Report::signed(&keys, 2, nonce, 2, v_m, KIND_QC_VOTE, B256::ZERO, cert).encode()
    };
    // Since the JC amendment kind 4 is the JC: this entry (unchanged bytes)
    // is now refused at the JC decode. Kind 5 is the unknown kind.
    let unknown_kind = Report::signed(&keys, 2, nonce, 2, v_m, 4, B256::ZERO, qc40.clone());
    let unknown_kind_5 = Report::signed(&keys, 2, nonce, 2, v_m, 5, B256::ZERO, qc40.clone());

    // Kind 4: join certificates (m = 2, v_m 41). f+1 = 2 at n = 4.
    let jc_report =
        |cert: Vec<u8>| Report::signed(&keys, 2, nonce, 2, v_m, KIND_JC, B256::ZERO, cert);
    let mixed = [(1u16, 41u64), (3, 43)];
    let jc_mixed = jc_report(encode_jc(&mixed, &jc_aggregate(&keys, &mixed)));
    let one_view = [(0u16, 41u64), (3, 41)];
    let one_view_agg = jc_aggregate(&keys, &one_view);
    let jc_one_view = jc_report(encode_jc(&one_view, &one_view_agg));
    let one = [(1u16, 41u64)];
    let jc_f_signers = jc_report(encode_jc(&one, &jc_aggregate(&keys, &one)));
    let dup = [(1u16, 41u64), (1, 43)];
    let jc_duplicate = jc_report(encode_jc_groups(
        &[(41, &[1]), (43, &[1])],
        &jc_aggregate(&keys, &dup),
    ));
    let both_41 = [(1u16, 41u64), (3, 41)];
    let both_41_agg = jc_aggregate(&keys, &both_41);
    let jc_descending = jc_report(encode_jc_groups(&[(41, &[3, 1])], &both_41_agg));
    let low = [(1u16, 40u64), (3, 42)];
    let jc_low = jc_report(encode_jc(&low, &jc_aggregate(&keys, &low)));
    let jc_bad_agg = jc_report(encode_jc(&mixed, &jc_aggregate(&keys, &[(1, 41), (3, 42)])));
    let jc_views_descending = jc_report(encode_jc_groups(
        &[(43, &[3]), (41, &[1])],
        &jc_aggregate(&keys, &mixed),
    ));
    let jc_empty_group = jc_report(encode_jc_groups(&[(41, &[1, 3]), (43, &[])], &both_41_agg));
    // gov5's two structural refusals (its `TestJCCodec`), with the aggregate
    // of the one-view JC: a group at view 0, and signer 4 of a 4-member set.
    let jc_view_0 = jc_report(encode_jc_groups(&[(0, &[0, 3])], &one_view_agg));
    let jc_non_member = jc_report(encode_jc_groups(&[(41, &[0, 4])], &one_view_agg));

    // ---------------- V14-1 at tenure 8, epoch 200 ----------------
    let t8 = TENURE_8;
    let t8_report = |member: usize, v_m: u64, kind: u8, cert: Vec<u8>| {
        Report::signed(
            &keys,
            member,
            nonce,
            member as u32,
            v_m,
            kind,
            B256::ZERO,
            cert,
        )
    };
    let h41 = keccak256(b"n42-v14-vector-block-41");
    let h47 = keccak256(b"n42-v14-vector-block-47");
    let h199 = keccak256(b"n42-v14-vector-block-199");
    let qc41_ssz = encode_h2_qc(&qc(&keys, 41, h41, h41, &[0, 1, 2])).expect("qc");
    let qc47_ssz = encode_h2_qc(&qc(&keys, 47, h47, h47, &[1, 2, 3])).expect("qc");
    let tc200 = tc(
        &keys,
        200,
        &[0, 2, 3],
        qc(&keys, 199, h199, h199, &[0, 1, 2]),
    );
    let tc200_ssz = tc_ssz(&keys, &tc200);
    // TC(40) enters VAT(40) = 48: v_m 48 counts only under the tenure.
    let t8_accept_tc = t8_report(1, 48, KIND_TC, tc40_ssz.clone());
    let t8_refuse_tc = t8_report(1, 49, KIND_TC, tc40_ssz.clone());
    // A QC is never rotated: QC(40) enters 41.
    let t8_refuse_qc = t8_report(2, 48, KIND_QC_VOTE, qc40.clone());
    // The epoch clamp: TC(200) enters 201, not the window start 208.
    let t8_accept_clamp = t8_report(3, 201, KIND_TC, tc200_ssz.clone());
    let t8_refuse_clamp = t8_report(3, 202, KIND_TC, tc200_ssz.clone());
    // A JC whose min(view_i) is mid-window (window 40-47): it enters 43, as
    // written, with no rounding to a window start.
    let mid = [(1u16, 43u64), (3, 45)];
    let mid_cert = encode_jc(&mid, &jc_aggregate(&keys, &mid));
    let t8_accept_jc_mid = t8_report(2, 43, KIND_JC, mid_cert.clone());
    let t8_refuse_jc_mid = t8_report(2, 44, KIND_JC, mid_cert.clone());

    // Responder: the certificate with the maximal enter(), not the highest
    // view. Each case: the held (kind, view, cert bytes), the current view.
    let responder = |name: &str, member: usize, held: &[(u8, u64, &Vec<u8>)], current: u64| {
        let pairs: Vec<(u8, u64)> = held.iter().map(|h| (h.0, h.1)).collect();
        let (kind, view) = choose_report(&pairs, t8);
        let by_view = *pairs
            .iter()
            .max_by(|a, b| a.1.cmp(&b.1).then(kind_rank(b.0).cmp(&kind_rank(a.0))))
            .expect("held");
        let cert = held
            .iter()
            .find(|h| h.0 == kind && h.1 == view)
            .expect("chosen")
            .2
            .clone();
        let entered = enter(kind, view, t8);
        let v_m = current.min(entered);
        let report = t8_report(member, v_m, kind, cert);
        json!({
            "case": name,
            "held": held
                .iter()
                .map(|h| json!({"cert_kind": h.0, "view": h.1, "enter": enter(h.0, h.1, t8)}))
                .collect::<Vec<_>>(),
            "current_view": current,
            "chosen": {"cert_kind": kind, "view": view, "enter": entered},
            "v_m": v_m,
            "floor_if_highest": vat(entered, t8, true),
            "highest_view_choice": {
                "cert_kind": by_view.0,
                "view": by_view.1,
                "enter": enter(by_view.0, by_view.1, t8),
                "floor_if_highest": vat(enter(by_view.0, by_view.1, t8), t8, true),
            },
            "report": report_json_under(&keys, &report, nonce, body_cap, t8),
        })
    };
    let tc40_bytes = tc40_ssz.clone();
    let responder_vectors = vec![
        responder(
            "max_enter_is_not_max_view",
            1,
            &[(KIND_TC, 40, &tc40_bytes), (KIND_QC_VOTE, 41, &qc41_ssz)],
            48,
        ),
        responder(
            "same_view_qc_and_tc",
            1,
            &[(KIND_QC_VOTE, 40, &qc40), (KIND_TC, 40, &tc40_bytes)],
            48,
        ),
        responder(
            "enter_tie_goes_to_the_higher_view",
            1,
            &[(KIND_TC, 40, &tc40_bytes), (KIND_QC_VOTE, 47, &qc47_ssz)],
            48,
        ),
    ];

    // ViewAfterTimeout tables.
    let standard_10_4: [(u64, u64, u64, bool, u64); 16] = [
        (8, 8, 0, false, 9),
        (8, 8, 0, true, 16),
        (9, 8, 0, true, 16),
        (15, 8, 0, true, 16),
        (16, 8, 0, true, 24),
        (7, 8, 0, true, 8),
        (0, 8, 0, true, 8),
        (5, 1, 0, true, 6),
        (5, 0, 0, true, 6),
        (8, 8, 10, true, 11),
        (10, 8, 10, true, 11),
        (11, 8, 10, true, 16),
        (17, 8, 10, true, 21),
        (100, 32, 0, true, 128),
        (u64::MAX - 1, 8, 0, true, u64::MAX),
        (u64::MAX - 3, 8, 0, true, u64::MAX - 2),
    ];
    for &(t, tenure, epoch_length, rotate, want) in &standard_10_4 {
        assert_eq!(
            vat(
                t,
                Rules {
                    tenure,
                    epoch_length
                },
                rotate
            ),
            want,
            "10.4 tuple {t}"
        );
    }
    let table = |rules: Rules, views: &mut dyn Iterator<Item = u64>| {
        views
            .map(|t| json!([t, vat(t, rules, true)]))
            .collect::<Vec<_>>()
    };
    let t8_views: Vec<u64> = (1..=17).chain(38..=49).chain(190..=210).collect();

    // ---------------- V14-2: ProposalV2 ----------------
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
    let v2_pre = proposal_v2_preimage(&proposal, 0, B256::ZERO, B256::ZERO);
    let v2_sig = keys[leader].sign_h2_v4(&v2_pre);
    let signed = H2Proposal {
        signature: v2_sig.clone(),
        ..proposal.clone()
    };
    let wire_v2 = proposal_v2_wire(&signed, B256::ZERO);
    let swapped_p = H2Proposal {
        justify_qc: justify_b.clone(),
        ..signed.clone()
    };
    let swapped_pre = proposal_v2_preimage(&swapped_p, 0, B256::ZERO, B256::ZERO);
    // v1.3: the leader signs the original; a verifier rebuilds the v1.3
    // preimage from the swapped proposal's own fields.
    let v13_pre = proposal_signing_message(id, view, block, B256::ZERO);
    let v13_sig = keys[leader].sign_h2_v4(&v13_pre);
    let v13_swapped_pre =
        proposal_signing_message(id, swapped_p.view, swapped_p.block_hash, B256::ZERO);
    // A Profile-2 proposal whose justify is a Commit-domain QC.
    let parent_changes = keccak256(b"n42-v14-vector-changes-11");
    let justify_c = qc_in(
        &keys,
        Domain::Commit(parent_changes),
        11,
        parent,
        parent,
        &[0, 2, 3],
    );
    let p2 = H2Proposal {
        justify_qc: justify_c.clone(),
        ..proposal.clone()
    };
    let p2_changes = keccak256(b"n42-v14-vector-changes-12");
    let p2_pre = proposal_v2_preimage(&p2, 1, p2_changes, parent_changes);
    let p2_sig = keys[leader].sign_h2_v4(&p2_pre);
    let p2_signed = H2Proposal {
        signature: p2_sig.clone(),
        ..p2.clone()
    };

    // ---------------- V14-3: failed aggregate cache ----------------
    let qview = 20u64;
    let qhash = keccak256(b"n42-v14-vector-block-20");
    let junk_hash = keccak256(b"n42-v14-vector-junk");
    let bad = qc(&keys, qview, qhash, junk_hash, &[0, 1, 2]);
    let good_other_bitmap = qc(&keys, qview, qhash, qhash, &[1, 2, 3]);
    let good_same_bitmap = qc(&keys, qview, qhash, qhash, &[0, 1, 2]);
    let qc_json = |q: &H2QuorumCertificate| {
        let msg = qc_message(Domain::Vote, q.view, q.block_hash);
        json!({
            "view": q.view,
            "block_hash": hx(q.block_hash),
            "aggregate_signature": hx(&q.aggregate_signature),
            "signers_bitmap": hx(&q.signers_bitmap),
            "ssz": hx(encode_h2_qc(q).expect("qc")),
            "aggregate_ok": verify_qc(&keys, q),
            "cache_key": hx(cache_key(set_id, &msg, &q.aggregate_signature, &q.signers_bitmap)),
        })
    };

    let out: Value = json!({
        "schema": "n42-v14-draft-vectors-5",
        "generator": "cargo run -p n42-h2-wire --example v14_vectors",
        "chain_id": id.chain_id,
        "genesis_hash": hx(id.genesis_hash),
        "key_derivation": "BLS KeyGen(ikm = keccak256(\"n42-v14-vector-key\" || u8 i)), i = 0..3; POP ciphersuite",
        "pubkeys": pubkeys,
        "set_id": hx(set_id),
        "size_caps_4096_validators": {
            "qc_bytes": max_qc.len(),
            "tc_bytes": max_tc.len(),
            "jc_bytes": max_jc.len(),
            "cert_cap": cert_cap,
            "response_body_cap": body_cap,
            "request_body": 32,
        },
        "item1_view_report": {
            "nonce": hx(nonce),
            "wrong_nonce": hx(wrong_nonce),
            "accept_qc": report_json(&keys, &accept_qc, nonce, body_cap),
            "refuse_wrong_nonce": {
                "response_body": hx(accept_qc.encode()),
                "checked_against_nonce": hx(wrong_nonce),
                "result": result_json(&keys, &accept_qc.encode(), wrong_nonce, body_cap, TENURE_1),
            },
            "refuse_other_member": report_json(&keys, &other_member, nonce, body_cap),
            "refuse_swapped_cert": report_json(&keys, &swapped, nonce, body_cap),
            "refuse_low_qc": report_json(&keys, &low_qc, nonce, body_cap),
            "accept_tc": report_json(&keys, &accept_tc, nonce, body_cap),
            "refuse_tc_vote_high_qc_nonzero_changes_hash_v4": report_json(&keys, &tc_vote_high_changes, nonce, body_cap),
            "refuse_tc_relabelled_as_qc": report_json(&keys, &tc_relabelled, nonce, body_cap),
            "refuse_low_tc": report_json(&keys, &low_tc, nonce, body_cap),
            "accept_genesis_qc": report_json(&keys, &genesis_reply, nonce, body_cap),
            "refuse_genesis_qc_v_m_2": report_json(&keys, &genesis_v2, nonce, body_cap),
            "accept_tc_with_genesis_high_qc": report_json(&keys, &tc_genesis_high, nonce, body_cap),
            "refuse_tc_view_0": report_json(&keys, &tc_view_0, nonce, body_cap),
            "refuse_commit_qc_nonzero_changes_hash_v4": report_json(&keys, &accept_commit, nonce, body_cap),
            "refuse_commit_qc_wrong_changes_hash": report_json(&keys, &wrong_changes, nonce, body_cap),
            "refuse_kind1_nonzero_changes_hash": report_json(&keys, &kind1_nonzero, nonce, body_cap),
            "refuse_unknown_kind": report_json(&keys, &unknown_kind, nonce, body_cap),
            "refuse_unknown_kind_5": report_json(&keys, &unknown_kind_5, nonce, body_cap),
            "accept_jc_mixed_views": report_json(&keys, &jc_mixed, nonce, body_cap),
            "accept_jc_one_view": report_json(&keys, &jc_one_view, nonce, body_cap),
            "refuse_jc_f_signers": report_json(&keys, &jc_f_signers, nonce, body_cap),
            "refuse_jc_duplicate_signer": report_json(&keys, &jc_duplicate, nonce, body_cap),
            "refuse_jc_non_ascending_signers": report_json(&keys, &jc_descending, nonce, body_cap),
            "refuse_jc_bound": report_json(&keys, &jc_low, nonce, body_cap),
            "refuse_jc_bad_aggregate": report_json(&keys, &jc_bad_agg, nonce, body_cap),
            "refuse_jc_views_not_ascending": report_json(&keys, &jc_views_descending, nonce, body_cap),
            "refuse_jc_empty_group": report_json(&keys, &jc_empty_group, nonce, body_cap),
            "refuse_jc_view_0": report_json(&keys, &jc_view_0, nonce, body_cap),
            "refuse_jc_signer_not_a_member": report_json(&keys, &jc_non_member, nonce, body_cap),
            "refuse_version_2": raw_json(&keys, &version2, nonce, body_cap),
            "refuse_truncated": raw_json(&keys, &truncated, nonce, body_cap),
            "refuse_trailing_byte": raw_json(&keys, &trailing, nonce, body_cap),
            "refuse_over_cap": raw_json(&keys, &over_cap, nonce, body_cap),
            "refuse_bitmap_padding_bit": raw_json(&keys, &padding_bit, nonce, body_cap),
        },
        "item1_view_report_tenure8": {
            "leader_tenure": t8.tenure,
            "epoch_length": t8.epoch_length,
            "rotate_on_timeout_view": 0,
            "nonce": hx(nonce),
            "accept_tc_rotated": report_json_under(&keys, &t8_accept_tc, nonce, body_cap, t8),
            "refuse_tc_rotated_bound": report_json_under(&keys, &t8_refuse_tc, nonce, body_cap, t8),
            "refuse_qc_not_rotated": report_json_under(&keys, &t8_refuse_qc, nonce, body_cap, t8),
            "accept_tc_epoch_clamp": report_json_under(&keys, &t8_accept_clamp, nonce, body_cap, t8),
            "refuse_tc_epoch_clamp_bound": report_json_under(&keys, &t8_refuse_clamp, nonce, body_cap, t8),
            "accept_jc_mid_window": report_json_under(&keys, &t8_accept_jc_mid, nonce, body_cap, t8),
            "refuse_jc_mid_window_bound": report_json_under(&keys, &t8_refuse_jc_mid, nonce, body_cap, t8),
            "responder": responder_vectors,
        },
        "view_after_timeout": {
            "rule": "sync standard 10.4: t + 1 when rotation is off or tenure <= 1; else the next tenure window start ((t / T) + 1) * T, clamped to the first epoch boundary b > t ((b - 1) % E == 0) when E > 0, t >= 1 and b is below the window start; an overflowing window start gives t + 1; defined for 1 <= t < 2^64 - 1 (VAT(2^64 - 1) = 2^64 - 1)",
            "fields": ["tc_view", "tenure", "epoch_length", "rotate", "view_after_timeout"],
            "standard_10_4": standard_10_4
                .iter()
                .map(|v| json!([v.0, v.1, v.2, v.3, v.4]))
                .collect::<Vec<_>>(),
            "tenure8_epoch200": table(t8, &mut t8_views.iter().copied()),
            "tenure1": table(TENURE_1, &mut (1..=10)),
        },
        "item2_proposal_v2": {
            "view": view,
            "block_hash": hx(block),
            "leader": leader,
            "epoch": 0,
            "changes_hash": hx(B256::ZERO),
            "justify_changes_hash": hx(B256::ZERO),
            "justify_a": qc_json(&justify_a),
            "justify_b": qc_json(&justify_b),
            "v2_preimage": hx(&v2_pre),
            "v2_signature": hx(v2_sig.to_bytes()),
            "proposal_v2_wire_kind8": hx(&wire_v2),
            "swapped_v2_preimage": hx(&swapped_pre),
            "both_justify_qcs_valid": verify_qc(&keys, &justify_a) && verify_qc(&keys, &justify_b),
            "v2_accept": verify_single(&keys, leader, &v2_pre, &v2_sig),
            "v2_refuse_swapped_justify": !verify_single(&keys, leader, &swapped_pre, &v2_sig),
            "v13_preimage": hx(v13_pre),
            "v13_signature": hx(v13_sig.to_bytes()),
            "v13_preimage_rebuilt_from_swapped_proposal": hx(v13_swapped_pre),
            "v13_signature_verifies_on_swapped_proposal": verify_single(&keys, leader, &v13_swapped_pre, &v13_sig),
            "v13_signature_refused_under_v2": !verify_single(&keys, leader, &v2_pre, &v13_sig),
            "profile2_commit_justify": {
                "epoch": 1,
                "changes_hash": hx(p2_changes),
                "justify_changes_hash": hx(parent_changes),
                "justify": qc_json(&justify_c),
                "justify_vote_domain_ok": verify_qc(&keys, &justify_c),
                "justify_commit_domain_ok": verify_embedded_qc(&keys, &justify_c, parent_changes),
                "justify_commit_domain_wrong_changes_ok": verify_embedded_qc(&keys, &justify_c, B256::ZERO),
                "v2_preimage": hx(&p2_pre),
                "v2_signature": hx(p2_sig.to_bytes()),
                "proposal_v2_wire_kind8": hx(proposal_v2_wire(&p2_signed, parent_changes)),
                "v2_accept": verify_single(&keys, leader, &p2_pre, &p2_sig),
                "v2_refuse_other_justify_changes_hash": !verify_single(
                    &keys,
                    leader,
                    &proposal_v2_preimage(&p2, 1, p2_changes, B256::ZERO),
                    &p2_sig,
                ),
            },
        },
        "item3_failed_aggregate_cache": {
            "bad": qc_json(&bad),
            "good_other_bitmap": qc_json(&good_other_bitmap),
            "good_same_bitmap": qc_json(&good_same_bitmap),
        },
    });
    println!("{}", serde_json::to_string_pretty(&out).expect("json"));
}
