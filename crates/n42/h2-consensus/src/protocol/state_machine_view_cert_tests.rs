// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The TC-gap rule on the engine (`docs/spec/VIEW_CERT_V1.md`): the server's
//! choice (R2) and the receipt through the gossip functions (R4), on the
//! shared vectors' validator set (`h2-wire/testdata/view_cert_vectors.json`).

use super::profile1_tests::{prepare_qc, Keys};
use super::*;
use crate::protocol::view_cert::CertAdoption;
use crate::{wire_bridge, ValidatorInfo, VoteRules};
use alloy_primitives::{keccak256, Address};
use n42_h2_primitives::consensus::{NewView, TimeoutCertificate};
use n42_h2_wire::view_cert::ViewCertReply;
use n42_h2_wire::view_report::ViewReportCert;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../h2-wire/testdata/view_cert_vectors.json")).expect("vectors")
}

fn hex_bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex").trim_start_matches("0x")).expect("hex")
}

fn body(name: &str) -> Vec<u8> {
    hex_bytes(&vectors()["responses"][name]["body"])
}

/// Member `me` of the vectors' set (the V14-1 keys), H2-v4 under the
/// vectors' identity, tenure 8, rotate-on-timeout from view 0, epoch 200.
fn vector_engine(me: u32) -> (ConsensusEngine, Keys, ValidatorSet, mpsc::Receiver<EngineOutput>) {
    vector_engine_with(me, None)
}

/// [`vector_engine`] whose sets are those of `epochs(set)` (epoch length,
/// starting epoch): views outside the current epoch have no known set.
fn vector_engine_with(
    me: u32,
    epochs: Option<(u64, u64)>,
) -> (ConsensusEngine, Keys, ValidatorSet, mpsc::Receiver<EngineOutput>) {
    let v = vectors();
    let sks: Keys = (0..4u8)
        .map(|i| {
            let ikm = keccak256([b"n42-v14-vector-key".as_slice(), &[i]].concat());
            n42_h2_primitives::BlsSecretKey::key_gen(&ikm.0).expect("key")
        })
        .collect();
    for (sk, pk) in sks.iter().zip(v["pubkeys"].as_array().expect("keys")) {
        assert_eq!(sk.public_key().to_bytes().to_vec(), hex_bytes(pk), "the vectors' set");
    }
    let infos: Vec<_> = sks
        .iter()
        .enumerate()
        .map(|(i, sk)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: sk.public_key(), p2p_peer_id: None })
        .collect();
    let vs = ValidatorSet::new(&infos, 1);
    let (tx, rx) = mpsc::channel(1024);
    let mut engine = match epochs {
        None => ConsensusEngine::new(me, sks[me as usize].clone(), vs.clone(), 60_000, 120_000, tx),
        Some((length, start)) => ConsensusEngine::with_epoch_manager(
            me,
            sks[me as usize].clone(),
            crate::EpochManager::from_epoch(vs.clone(), length, start),
            60_000,
            120_000,
            tx,
        ),
    };
    engine.enable_h2_v4_signing(H2V4ChainIdentity {
        chain_id: v["chain_id"].as_u64().expect("chain"),
        genesis_hash: B256::from_slice(&hex_bytes(&v["genesis_hash"])),
    });
    engine.set_vote_rules(VoteRules::PROFILE1);
    engine.set_leader_tenure(v["rules"]["leader_tenure"].as_u64().expect("tenure"));
    engine.set_rotate_on_timeout(Some(0), v["rules"]["epoch_length"].as_u64().expect("epoch"));
    (engine, sks, vs, rx)
}

/// Every response vector with a body, received by a fresh member in view
/// 1: one that decodes and verifies enters the vector's `enter`; one that
/// fails decoding or the signature check is one misbehaviour of its sender.
#[test]
fn every_response_vector_is_received_as_the_vector_says() {
    let v = vectors();
    let (mut entered, mut forged) = (0, 0);
    for (name, entry) in v["responses"].as_object().expect("responses") {
        let Some(body) = entry.get("body") else { continue };
        let (mut e, _, _, _rx_e) = vector_engine(0);
        let outcome = e.process_view_cert(&hex_bytes(body)).expect("no local fault");
        let result = &entry["result"];
        if result["decode"].as_bool() == Some(true) && result["verify"].as_bool() == Some(true) {
            assert_eq!(outcome, CertAdoption::Entered, "{name}");
            assert_eq!(e.current_view(), result["enter"].as_u64().expect("enter"), "{name}");
            entered += 1;
        } else {
            assert!(matches!(outcome, CertAdoption::Forged(_)), "{name}: {outcome:?}");
            assert_eq!(e.current_view(), 1, "{name}: the view did not move");
            forged += 1;
        }
    }
    assert_eq!(entered, 5);
    assert!(forged >= 13, "{forged}");
}

/// R4: the receipt is gossip's TC road. An invalid TC is refused by both
/// exactly alike (the piggyback ignores it, the reply counts it, neither
/// moves the view nor keeps it); a valid one enters the same view with the
/// same lock and highest TC whichever road it came by; and a NewView
/// carrying the invalid TC is refused too.
#[test]
fn an_invalid_tc_is_refused_exactly_as_by_gossip_and_a_valid_one_lands_alike() {
    let bad = ViewCertReply::decode(&body("verify_fail_tc_bad_aggregate")).expect("decode");
    let ViewReportCert::Tc(wire) = bad.decode_cert().expect("cert") else { panic!("a TC") };
    let bad_tc: TimeoutCertificate = wire_bridge::tc_to_engine(&wire, 4).expect("tc");

    let (mut by_gossip, _, _, _rx_by_gossip) = vector_engine(0);
    assert!(!by_gossip.adopt_embedded_tc(&bad_tc).expect("no fault"), "the piggyback ignores it");
    let (mut by_cert, _, _, _rx_by_cert) = vector_engine(0);
    assert!(matches!(by_cert.process_view_cert(&body("verify_fail_tc_bad_aggregate")).expect("no fault"), CertAdoption::Forged(_)));
    for e in [&by_gossip, &by_cert] {
        assert_eq!(e.current_view(), 1);
        assert!(e.high_tc().is_none());
    }
    // The same TC in a NewView signed by its leader is refused by gossip.
    let (mut nv_engine, sks, _, _rx_nv) = vector_engine(0);
    let leader = nv_engine.leader_index_for_view(201);
    let nv = NewView {
        view: 201,
        timeout_cert: bad_tc,
        leader,
        signature: nv_engine.signing_profile.sign(&sks[leader as usize], &nv_engine.signing_profile.new_view_message(201)),
    };
    assert!(nv_engine.process_event(ConsensusEvent::Message(ConsensusMessage::NewView(nv))).is_err());
    assert_eq!(nv_engine.current_view(), 1);

    let good = ViewCertReply::decode(&body("kind3_tc_epoch_boundary")).expect("decode");
    let ViewReportCert::Tc(wire) = good.decode_cert().expect("cert") else { panic!("a TC") };
    let tc = wire_bridge::tc_to_engine(&wire, 4).expect("tc");

    // A valid TC aggregate (it signs base(4, view) only) with a forged
    // HighQC: refused by the shared `adopt_tc_certificate` on both roads.
    let mut forged_high = wire.clone();
    forged_high.high_qc.block_hash = B256::repeat_byte(0xee);
    let forged_tc = wire_bridge::tc_to_engine(&forged_high, 4).expect("tc");
    let forged_body = ViewCertReply::new(&ViewReportCert::Tc(forged_high), B256::ZERO).expect("reply").encode();
    let (mut by_gossip, _, _, _rx_fg) = vector_engine(0);
    assert!(!by_gossip.adopt_embedded_tc(&forged_tc).expect("no fault"), "the piggyback ignores a forged HighQC");
    let (mut by_cert, _, _, _rx_fc) = vector_engine(0);
    assert!(matches!(by_cert.process_view_cert(&forged_body).expect("no fault"), CertAdoption::Forged(_)));
    for e in [&by_gossip, &by_cert] {
        assert_eq!(e.current_view(), 1, "a forged HighQC moves nothing");
        assert!(e.high_tc().is_none());
    }

    let (mut by_gossip, _, _, _rx_by_gossip) = vector_engine(0);
    assert!(by_gossip.adopt_embedded_tc(&tc).expect("adopt"));
    let (mut by_cert, _, _, _rx_by_cert) = vector_engine(0);
    assert_eq!(by_cert.process_view_cert(&body("kind3_tc_epoch_boundary")).expect("adopt"), CertAdoption::Entered);
    assert_eq!(by_gossip.current_view(), 201, "VAT(200) = 201, the epoch boundary");
    assert_eq!(by_cert.current_view(), by_gossip.current_view());
    assert_eq!(by_cert.locked_qc(), by_gossip.locked_qc());
    assert_eq!(by_cert.high_tc().map(|t| t.view), Some(200));
    let journalled = |e: &ConsensusEngine| e.journalled_entry().map(|c| (c.kind_name(), c.view()));
    assert_eq!(journalled(&by_cert), Some(("TC", 200)), "journalled with the TC");
    assert_eq!(journalled(&by_cert), journalled(&by_gossip), "alike");
}

/// R4: a QC is gossip's QC jump: kind 1 in the Vote domain as a PrepareQC,
/// kind 2 in the Commit domain as a Decide; a Commit QC labelled kind 1 is
/// refused as a PrepareQC carrying it would be.
#[test]
fn a_qc_takes_the_qc_jump_in_its_kinds_domain() {
    let (mut e, _, _, _rx_e) = vector_engine(0);
    assert_eq!(e.process_view_cert(&body("kind1_vote_qc")).expect("jump"), CertAdoption::Entered);
    assert_eq!((e.current_view(), e.locked_qc().view), (41, 40));
    let (mut e, _, _, _rx_e) = vector_engine(0);
    assert_eq!(e.process_view_cert(&body("kind2_commit_qc")).expect("jump"), CertAdoption::Entered);
    assert_eq!((e.current_view(), e.locked_qc().view), (41, 40));
    assert_eq!(e.consecutive_timeouts(), 0, "a QC entry resets the timeout count, as the gossip jump does");
    let (mut e, _, _, _rx_e) = vector_engine(0);
    assert!(matches!(e.process_view_cert(&body("verify_fail_commit_qc_as_kind1")).expect("no fault"), CertAdoption::Forged(_)));
    assert_eq!(e.current_view(), 1);
}

/// R4: a reply that enters no further than the asker's view is ignored
/// without penalty, even one that would not verify (it is not checked);
/// its QC may still raise the lock (AM38 item 1).
#[test]
fn a_low_reply_is_ignored_without_penalty_but_may_raise_the_lock() {
    let (mut e, sks, vs, _rx) = vector_engine(0);
    assert_eq!(e.process_view_cert(&body("kind3_tc_epoch_boundary")).expect("adopt"), CertAdoption::Entered);
    assert_eq!((e.current_view(), e.locked_qc().view), (201, 199));
    for name in ["kind1_vote_qc", "kind2_commit_qc", "kind3_tc_genesis_high_qc", "kind3_tc_epoch_boundary", "verify_fail_commit_qc_as_kind1"] {
        assert_eq!(e.process_view_cert(&body(name)).expect("no fault"), CertAdoption::NotAhead, "{name}");
    }
    assert_eq!(e.current_view(), 201);
    // QC(200) enters 201: not ahead, but above the lock: the lock rises.
    let qc200 = prepare_qc(&e, &sks, &vs, 200, B256::repeat_byte(0x20));
    let reply = ViewCertReply::new(&ViewReportCert::VoteQc(wire_bridge::qc_to_wire(&qc200).expect("wire")), B256::ZERO).expect("reply");
    assert_eq!(e.process_view_cert(&reply.encode()).expect("no fault"), CertAdoption::NotAhead);
    assert_eq!((e.current_view(), e.locked_qc().view), (201, 200), "AM38: the lock rose, the view did not move");
}

/// R2: ranked by `enter`, the QC on a tie, unavailable unless it enters
/// above the asked view; the reply's bytes are the vectors'.
#[test]
fn the_server_answers_its_highest_entering_certificate() {
    let v = vectors();
    // QC(v) enters v + 1.
    let (mut e, _, _, _rx_e) = vector_engine(1);
    e.process_view_cert(&body("kind1_vote_qc")).expect("jump");
    assert_eq!(e.view_cert_reply(40).expect("QC(40) enters 41 > 40").encode(), body("kind1_vote_qc"));
    assert_eq!(e.view_cert_reply(1).expect("and > 1").encode(), body("kind1_vote_qc"));
    assert!(e.view_cert_reply(41).is_none(), "41 is not above 41: RESOURCE_UNAVAILABLE");
    // A kind-2 Commit QC goes out as kind 2, with its changes_hash.
    let (mut e, _, _, _rx_e) = vector_engine(1);
    e.process_view_cert(&body("kind2_commit_qc")).expect("jump");
    assert_eq!(e.view_cert_reply(40).expect("kind 2").encode(), body("kind2_commit_qc"));
    // TC(v) enters VAT(v); a TC with a Commit-domain HighQC.
    let (mut e, _, _, _rx_e) = vector_engine(1);
    e.process_view_cert(&body("kind3_tc_commit_high_qc")).expect("adopt");
    assert_eq!(e.current_view(), 216);
    assert_eq!(e.view_cert_reply(209).expect("TC(209) enters 216").encode(), body("kind3_tc_commit_high_qc"));
    assert_eq!(e.view_cert_reply(215).expect("216 > 215").encode(), body("kind3_tc_commit_high_qc"));
    assert!(e.view_cert_reply(216).is_none());
    // The epoch boundary: TC(200) enters 201, outranking its HighQC(199),
    // which enters 200.
    let (mut e, sks, vs, _rx) = vector_engine(1);
    e.process_view_cert(&body("kind3_tc_epoch_boundary")).expect("adopt");
    assert_eq!(e.view_cert_reply(200).expect("TC(200)").encode(), body("kind3_tc_epoch_boundary"));
    assert!(e.view_cert_reply(201).is_none());
    // The tie: QC(200) also enters 201, and the QC is returned.
    let qc200 = prepare_qc(&e, &sks, &vs, 200, B256::repeat_byte(0x20));
    let wire = ViewReportCert::VoteQc(wire_bridge::qc_to_wire(&qc200).expect("wire"));
    e.process_view_cert(&ViewCertReply::new(&wire, B256::ZERO).expect("reply").encode()).expect("lock");
    let reply = e.view_cert_reply(200).expect("a tie at 201");
    assert_eq!(reply.cert_kind, 1, "the tie goes to the QC");
    assert_eq!(reply.decode_cert().expect("cert").view(), 200);
    // A fresh member holds only the genesis QC, which enters 1.
    let (e, _, _, _rx_e) = vector_engine(2);
    assert!(e.view_cert_reply(1).is_none());
    assert_eq!(v["enter_ranking"].as_array().map(Vec::len), Some(8));
}

/// R2: the server answers under the E < S silence (the reply signs
/// nothing), where the view-report server does not.
#[test]
fn the_server_answers_under_the_e_below_s_silence() {
    let (mut e, _, _, _rx_e) = vector_engine(1);
    e.process_view_cert(&body("kind1_vote_qc")).expect("jump");
    e.on_timeout().expect("Timeout(41)");
    e.forget_journalled_entry();
    assert!(e.view_report_silenced(), "E = 1 < S = 41");
    assert!(e.view_report(B256::repeat_byte(1)).is_none());
    assert_eq!(e.view_cert_reply(40).expect("still answered").encode(), body("kind1_vote_qc"));
}

/// The enter() ranking vectors under this engine's VAT and order.
#[test]
fn the_enter_ranking_vectors_hold_on_the_engines_order() {
    let v = vectors();
    let (e, _, _, _rx_e) = vector_engine(0);
    for case in v["enter_ranking"].as_array().expect("cases") {
        let note = case["note"].as_str().expect("note");
        let held: Vec<(u8, u64)> = case["held"]
            .as_array()
            .expect("held")
            .iter()
            .map(|h| (h["cert_kind"].as_u64().expect("kind") as u8, h["cert_view"].as_u64().expect("view")))
            .collect();
        for (kind, view) in &held {
            let entered = if *kind == 3 { e.view_after_tc(*view) } else { view + 1 };
            let listed = case["held"].as_array().expect("held").iter().find(|h| h["cert_kind"] == *kind && h["cert_view"] == *view).expect("listed");
            assert_eq!(listed["enter"].as_u64(), Some(entered), "{note}");
        }
        // The engine's order: enter, then the view, then QC over TC.
        let rank = |(kind, view): (u8, u64)| (if kind == 3 { e.view_after_tc(view) } else { view + 1 }, view, kind != 3);
        let best = held.iter().copied().max_by_key(|c| rank(*c)).expect("best");
        let request = case["request_view"].as_u64().expect("view");
        match case["answer"].as_str() {
            Some("RESOURCE_UNAVAILABLE") => assert!(rank(best).0 <= request, "{note}"),
            _ => {
                assert!(rank(best).0 > request, "{note}");
                assert_eq!(u64::from(best.0), case["answer"]["cert_kind"].as_u64().expect("kind"), "{note}");
                assert_eq!(best.1, case["answer"]["cert_view"].as_u64().expect("view"), "{note}");
            }
        }
    }
}

/// Finding 3: a reply this node cannot check yet (no set known for the
/// certificate's view, or for its TC's HighQC's view) is dropped as
/// `UnknownSet`, never `Forged` (no penalty), and the piggyback ignores the
/// same TC; the next ask retries.
#[test]
fn a_reply_whose_set_is_unknown_is_dropped_never_forged() {
    // Epochs of 10 views from epoch 0: views 40 and 200 have no known set.
    let (mut e, _, _, _rx) = vector_engine_with(0, Some((10, 0)));
    for name in ["kind1_vote_qc", "kind2_commit_qc", "kind3_tc_epoch_boundary", "verify_fail_tc_bad_aggregate"] {
        assert_eq!(e.process_view_cert(&body(name)).expect("no fault"), CertAdoption::UnknownSet, "{name}");
    }
    assert_eq!(e.current_view(), 1);

    // Epochs of 199 views from epoch 1: TC(200) is in the current epoch,
    // its HighQC(199) in epoch 0, whose set is not kept.
    let good = ViewCertReply::decode(&body("kind3_tc_epoch_boundary")).expect("decode");
    let ViewReportCert::Tc(wire) = good.decode_cert().expect("cert") else { panic!("a TC") };
    let tc = wire_bridge::tc_to_engine(&wire, 4).expect("tc");
    let (mut by_gossip, _, _, _rx_g) = vector_engine_with(0, Some((199, 1)));
    assert!(!by_gossip.adopt_embedded_tc(&tc).expect("no fault"), "the piggyback ignores it");
    let (mut by_cert, _, _, _rx_c) = vector_engine_with(0, Some((199, 1)));
    assert_eq!(by_cert.process_view_cert(&body("kind3_tc_epoch_boundary")).expect("no fault"), CertAdoption::UnknownSet);
    for e in [&by_gossip, &by_cert] {
        assert!(e.high_tc().is_none());
    }
}

/// The explicit v4 changes_hash check runs before any set resolution and
/// any pairing: a reply whose certificate would also fail its aggregate
/// (or whose set is unknown) is refused with the changes_hash reason, not
/// the signature's.
#[test]
fn the_v4_changes_hash_check_comes_before_any_pairing() {
    let nonzero = B256::repeat_byte(0x5a);
    let with_hash = |name: &str| {
        let mut reply = ViewCertReply::decode(&body(name)).expect("decode");
        reply.changes_hash = nonzero;
        reply.encode()
    };
    // A TC whose aggregate does not verify: the hash is refused first.
    let (mut e, _, _, _rx) = vector_engine(0);
    match e.process_view_cert(&with_hash("verify_fail_tc_bad_aggregate")).expect("no fault") {
        CertAdoption::Forged(reason) => assert!(reason.starts_with("changes_hash"), "{reason}"),
        other => panic!("{other:?}"),
    }
    // A Commit QC whose aggregate does not verify (block hash swapped).
    let mut commit = ViewCertReply::decode(&body("kind2_commit_qc")).expect("decode");
    let ViewReportCert::CommitQc(mut wire) = commit.decode_cert().expect("cert") else { panic!("kind 2") };
    wire.block_hash = B256::repeat_byte(0xee);
    commit = ViewCertReply::new(&ViewReportCert::CommitQc(wire), nonzero).expect("reply");
    match e.process_view_cert(&commit.encode()).expect("no fault") {
        CertAdoption::Forged(reason) => assert!(reason.starts_with("changes_hash"), "{reason}"),
        other => panic!("{other:?}"),
    }
    // Before the set is even resolved.
    let (mut unknown, _, _, _rx_u) = vector_engine_with(0, Some((10, 0)));
    match unknown.process_view_cert(&with_hash("kind3_tc_epoch_boundary")).expect("no fault") {
        CertAdoption::Forged(reason) => assert!(reason.starts_with("changes_hash"), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(e.current_view(), 1);
}
