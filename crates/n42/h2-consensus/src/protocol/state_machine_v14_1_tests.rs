// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-1 (`docs/V14_SPEC_DRAFT.md`): the entry-certificate journal,
//! the start rule (E against S, the E < S silence), the weak-sync join's JC,
//! the maximal-enter responder and enter()/VAT on the engine's own rules.

use std::sync::{Arc, Mutex};

use super::profile1_tests::{engine, key, outputs, timeout, Keys};
use super::*;
use crate::protocol::quorum::{verify_jc_with_profile, TimeoutCollector};
use crate::{ValidatorInfo, VoteRules};
use alloy_primitives::Address;
use n42_h2_primitives::consensus::{EntryCertificate, JoinCertificate, TimeoutCertificate};
use serde_json::Value;

/// One journal operation, in the order the engine asked for it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Op {
    /// A view entry without a certificate.
    View(u64),
    /// A view entry with its certificate: (view, kind, cert view).
    Entry(u64, &'static str, u64),
    Vote(u64),
    CommitVote(u64),
    Timeout(u64),
}

/// A vote log that records every operation, and can fail entry writes.
#[derive(Debug, Default)]
struct EntryLog {
    ops: Mutex<Vec<Op>>,
    fail_entries: std::sync::atomic::AtomicBool,
}

impl EntryLog {
    fn ops(&self) -> Vec<Op> {
        self.ops.lock().expect("ops").clone()
    }
}

impl VoteLogWriter for EntryLog {
    fn record_vote(&self, view: u64, _locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        self.ops.lock().expect("ops").push(Op::Vote(view));
        Ok(())
    }

    fn record_commit_vote(&self, view: u64, _locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        self.ops.lock().expect("ops").push(Op::CommitVote(view));
        Ok(())
    }

    fn record_timeout(&self, view: u64, _locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        self.ops.lock().expect("ops").push(Op::Timeout(view));
        Ok(())
    }

    fn record_view(&self, view: u64) -> ConsensusResult<()> {
        self.ops.lock().expect("ops").push(Op::View(view));
        Ok(())
    }

    fn record_view_entry(&self, view: u64, entry: &EntryCertificate) -> ConsensusResult<()> {
        if self.fail_entries.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(ConsensusError::VoteLogFsync("disk full".into()));
        }
        self.ops.lock().expect("ops").push(Op::Entry(view, entry.kind_name(), entry.view()));
        Ok(())
    }
}

/// [`engine`] (four validators, H2-v4, Profile-1 rules) with an [`EntryLog`].
fn engine_with_log(me: u32) -> (ConsensusEngine, Keys, ValidatorSet, mpsc::Receiver<EngineOutput>, Arc<EntryLog>) {
    let (mut e, sks, vs, rx) = engine(me, true, VoteRules::PROFILE1);
    let log = Arc::new(EntryLog::default());
    e.vote_log = log.clone();
    (e, sks, vs, rx, log)
}

/// A TC of `view` signed by `signers`, HighQC genesis.
fn tc_by(e: &ConsensusEngine, sks: &Keys, vs: &ValidatorSet, view: u64, signers: &[u32]) -> TimeoutCertificate {
    let message = e.signing_profile.timeout_message(view);
    let mut collector = TimeoutCollector::new(view, vs.len());
    for &i in signers {
        collector
            .add_timeout(i, e.signing_profile.sign(&sks[i as usize], &message), QuorumCertificate::genesis())
            .expect("a timeout");
    }
    collector.build_tc_with_profile(vs, e.signing_profile).expect("a TC")
}

fn new_views(out: &[EngineOutput]) -> usize {
    out.iter().filter(|o| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::NewView(_)))).count()
}

/// A recovered engine that signed up to `signed` (vote record), resuming
/// at `view`, with an [`EntryLog`].
fn recovered(me: u32, view: u64, signed: u64) -> (ConsensusEngine, Keys, ValidatorSet, mpsc::Receiver<EngineOutput>, Arc<EntryLog>) {
    recovered_of(4, me, view, signed)
}

/// [`recovered`] in a set of `n`.
fn recovered_of(
    n: usize,
    me: u32,
    view: u64,
    signed: u64,
) -> (ConsensusEngine, Keys, ValidatorSet, mpsc::Receiver<EngineOutput>, Arc<EntryLog>) {
    let sks: Keys = (0..n).map(|i| key(0x90 + i as u8)).collect();
    let infos: Vec<_> = sks
        .iter()
        .enumerate()
        .map(|(i, sk)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: sk.public_key(), p2p_peer_id: None })
        .collect();
    let vs = ValidatorSet::new(&infos, ValidatorSet::max_fault_tolerance_for_len(n));
    let (tx, rx) = mpsc::channel(1024);
    let log = Arc::new(EntryLog::default());
    let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
        me,
        sks[me as usize].clone(),
        EpochManager::new(vs.clone()),
        60_000,
        120_000,
        tx,
        view,
        QuorumCertificate::genesis(),
        QuorumCertificate::genesis(),
        0,
        signed,
        signed,
        log.clone(),
    );
    e.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) });
    e.set_vote_rules(VoteRules::PROFILE1);
    (e, sks, vs, rx, log)
}

/// A TC formed from a timeout quorum is journalled with the view it enters,
/// and the leader's NewView goes out only after that write.
#[test]
fn a_formed_tc_is_journalled_before_the_new_view() {
    // Leader of view 6 at tenure 1 (four validators).
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let me = probe.leader_index_for_view(6);
    let (mut e, sks, _vs, mut rx, log) = engine_with_log(me);
    for sender in (0..4u32).filter(|s| *s != me).take(3) {
        let _ = e.process_event(timeout(&e, &sks, 5, sender, QuorumCertificate::genesis()));
    }
    assert_eq!(e.current_view(), 6);
    assert!(log.ops().contains(&Op::Entry(6, "TC", 5)), "{:?}", log.ops());
    assert_eq!(new_views(&outputs(&mut rx)), 1);
    assert_eq!(e.journalled_enter(), 6);
    assert!(!e.view_report_silenced());
}

/// Gate 1, write before NewView: the leader forms TC(5) while its entry
/// writes fail; the view is not entered and no NewView is sent. (With the
/// write succeeding, `a_formed_tc_is_journalled_before_the_new_view`.)
#[test]
fn no_new_view_without_the_entry_write() {
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let me = probe.leader_index_for_view(6);
    let (mut e, sks, vs, mut rx, log) = engine_with_log(me);
    log.fail_entries.store(true, std::sync::atomic::Ordering::Relaxed);
    for sender in (0..4u32).filter(|s| *s != me).take(3) {
        let _ = e.process_event(timeout(&e, &sks, 5, sender, QuorumCertificate::genesis()));
    }
    assert_eq!(e.current_view(), 1, "not entered without the write");
    assert_eq!(new_views(&outputs(&mut rx)), 0, "no NewView without the write");
    assert!(!log.ops().iter().any(|op| matches!(op, Op::Entry(..))));
    // A piggybacked TC is refused the same way.
    let tc = tc_by(&e, &sks, &vs, 5, &(0..4u32).filter(|s| *s != me).collect::<Vec<_>>());
    let _ = e.adopt_embedded_tc(&tc);
    assert_eq!(e.current_view(), 1);
}

/// The weak-sync join forms the JC of the f + 1 Timeouts it joined on,
/// journals it with the view before the E7a Timeout record, and the JC
/// verifies and enters the joined view.
#[test]
fn the_weak_sync_join_journals_its_jc_before_the_timeout() {
    let (mut e, sks, vs, _rx, log) = engine_with_log(0);
    let _ = e.process_event(timeout(&e, &sks, 4, 1, QuorumCertificate::genesis()));
    assert_eq!(e.current_view(), 1, "f reports move nothing");
    let _ = e.process_event(timeout(&e, &sks, 3, 2, QuorumCertificate::genesis()));
    assert_eq!(e.current_view(), 3, "joined the (f+1)-th highest view");
    let ops = log.ops();
    let entry = ops.iter().position(|op| *op == Op::Entry(3, "JC", 2)).expect("the JC journalled");
    let timeout_at = ops.iter().position(|op| *op == Op::Timeout(3)).expect("the Timeout of view 3");
    assert!(entry < timeout_at, "JC before the Timeout record: {ops:?}");
    let Some(EntryCertificate::Jc(jc)) = e.journalled_entry().cloned() else { panic!("a JC") };
    assert_eq!(jc.entries, vec![(1, 4), (2, 3)]);
    assert_eq!(jc.min_view(), 3);
    verify_jc_with_profile(&jc, &vs, e.signing_profile).expect("the JC verifies");
    assert_eq!(e.journalled_enter(), 3);
    assert!(!e.view_report_silenced(), "E = 3 >= S = 3");
}

/// A JC with a swapped view (one signer's Timeout claimed at another view)
/// does not verify.
#[test]
fn a_jc_with_a_wrong_view_does_not_verify() {
    let (mut e, sks, vs, _rx, _log) = engine_with_log(0);
    let _ = e.process_event(timeout(&e, &sks, 4, 1, QuorumCertificate::genesis()));
    let _ = e.process_event(timeout(&e, &sks, 3, 2, QuorumCertificate::genesis()));
    let Some(EntryCertificate::Jc(jc)) = e.journalled_entry().cloned() else { panic!("a JC") };
    let forged = JoinCertificate::new(vec![(1, 3), (2, 3)], jc.aggregate_signature.clone());
    assert!(verify_jc_with_profile(&forged, &vs, e.signing_profile).is_err());
    let short = JoinCertificate::new(vec![(1, 4)], jc.aggregate_signature);
    assert!(verify_jc_with_profile(&short, &vs, e.signing_profile).is_err(), "f entries");
}

/// The named start-rule test: a node started with E < S (a v1.3 journal:
/// signed up to 10, no entry record) keeps signing but sends no reply to a
/// view request; after its next entry by a journalled certificate with
/// enter >= S it answers.
#[test]
fn e_below_s_is_silent_until_an_entry_reaches_s() {
    let (mut e, sks, vs, _rx, log) = recovered(0, 10, 10);
    e.restore_entry_certificates(Vec::new());
    assert_eq!((e.journalled_enter(), e.highest_signed_view()), (1, 10));
    assert!(e.view_report_silenced());
    assert!(e.view_report_certificate().is_none(), "no reply at all");
    // Still signing by the vote record: it times out view 10.
    e.on_timeout().expect("the timer");
    assert!(log.ops().contains(&Op::Timeout(10)), "{:?}", log.ops());
    assert!(e.view_report_certificate().is_none());
    // Entered 11 by TC(10): E = 11 >= S = 10.
    let tc = tc_by(&e, &sks, &vs, 10, &[1, 2, 3]);
    assert!(e.adopt_embedded_tc(&tc).expect("adopted"));
    assert!(log.ops().contains(&Op::Entry(11, "TC", 10)));
    assert!(!e.view_report_silenced());
    let (cert, v_m) = e.view_report_certificate().expect("answers now");
    assert!(matches!(cert, EntryCertificate::Tc(ref t) if t.view == 10));
    assert_eq!(v_m, 11);
}

/// A journalled certificate restored at start that enters the highest
/// signed view: consistent, answers at once.
#[test]
fn e_at_or_above_s_answers_at_start() {
    let (mut e, sks, vs, _rx, _log) = recovered(0, 11, 10);
    let tc = tc_by(&e, &sks, &vs, 10, &[1, 2, 3]);
    e.restore_entry_certificates(vec![EntryCertificate::Tc(tc)]);
    assert_eq!(e.journalled_enter(), 11);
    assert!(!e.view_report_silenced());
    assert!(e.view_report_certificate().is_some());
}

/// The journalled value never goes down: a certificate ranking below the
/// journalled one is not written (the view alone is).
#[test]
fn the_journal_keeps_the_maximal_enter() {
    let (mut e, sks, vs, _rx, log) = recovered(0, 16, 15);
    e.set_leader_tenure(8);
    e.set_rotate_on_timeout(Some(0), 200);
    let tc9 = tc_by(&e, &sks, &vs, 9, &[1, 2, 3]);
    e.restore_entry_certificates(vec![EntryCertificate::Tc(tc9)]);
    assert_eq!(e.journalled_enter(), 16);
    // QC(9) enters 10 < 16: not journalled over TC(9).
    let qc9 = super::profile1_tests::prepare_qc(&e, &sks, &vs, 9, B256::repeat_byte(9));
    e.journal_view_entry(17, Some(EntryCertificate::Qc(qc9))).expect("written");
    assert_eq!(log.ops().last(), Some(&Op::View(17)));
    assert!(matches!(e.journalled_entry(), Some(EntryCertificate::Tc(t)) if t.view == 9));
    // Restoring a lower one never lowers it either.
    let qc12 = super::profile1_tests::prepare_qc(&e, &sks, &vs, 12, B256::repeat_byte(12));
    e.restore_entry_certificates(vec![EntryCertificate::Qc(qc12)]);
    assert_eq!(e.journalled_enter(), 16);
}

/// The responder reports the maximal enter(), not the highest view (the
/// tenure counterexample), and never reports lower later.
#[test]
fn the_responder_reports_the_maximal_enter() {
    let (mut e, sks, vs, _rx, _log) = recovered(0, 16, 0);
    e.set_leader_tenure(8);
    e.set_rotate_on_timeout(Some(0), 200);
    let tc9 = tc_by(&e, &sks, &vs, 9, &[1, 2, 3]);
    let qc9 = super::profile1_tests::prepare_qc(&e, &sks, &vs, 9, B256::repeat_byte(9));
    e.round_state.update_locked_qc(&qc9);
    e.restore_entry_certificates(vec![EntryCertificate::Tc(tc9)]);
    let (cert, v_m) = e.view_report_certificate().expect("a report");
    assert!(matches!(cert, EntryCertificate::Tc(ref t) if t.view == 9), "TC(9) enters 16, QC(9) only 10");
    assert_eq!(v_m, 16);
    // Sending it notes it as reported.
    assert!(e.view_report(B256::repeat_byte(1)).is_some(), "sent");
    // Whatever leaves the held set later, the report does not go down.
    e.forget_journalled_entry();
    let (cert, _) = e.view_report_certificate().expect("a report");
    assert!(matches!(cert, EntryCertificate::Tc(ref t) if t.view == 9), "not the lock QC(9)");
}

const VECTORS: &str = include_str!("../../../h2-wire/testdata/v14_draft_vectors.json");

fn dummy_cert(e: &ConsensusEngine, kind: u64, view: u64) -> EntryCertificate {
    let sig = key(1).sign(b"x");
    match kind {
        1 | 2 => EntryCertificate::Qc(QuorumCertificate { view, block_hash: B256::ZERO, aggregate_signature: sig, signers: Default::default() }),
        3 => EntryCertificate::Tc(TimeoutCertificate { view, aggregate_signature: sig, signers: Default::default(), high_qc: QuorumCertificate::genesis() }),
        _ => {
            let _ = e;
            EntryCertificate::Jc(JoinCertificate::new(vec![(0, view + 1), (1, view + 1)], sig))
        }
    }
}

/// The three responder cases of the tenure-8 vectors through the engine's
/// own VAT: the chosen certificate, its enter() and v_m.
#[test]
fn responder_cases_of_the_vectors() {
    let doc: Value = serde_json::from_str(VECTORS).expect("vectors");
    let t8 = &doc["item1_view_report_tenure8"];
    let (mut e, ..) = engine(0, true, VoteRules::PROFILE1);
    e.set_leader_tenure(t8["leader_tenure"].as_u64().expect("tenure"));
    e.set_rotate_on_timeout(t8["rotate_on_timeout_view"].as_u64(), t8["epoch_length"].as_u64().expect("epoch"));
    let cases = t8["responder"].as_array().expect("cases");
    assert_eq!(cases.len(), 3);
    for case in cases {
        let name = case["case"].as_str().expect("name");
        let held: Vec<EntryCertificate> = case["held"]
            .as_array()
            .expect("held")
            .iter()
            .map(|h| {
                let cert = dummy_cert(&e, h["cert_kind"].as_u64().expect("kind"), h["view"].as_u64().expect("view"));
                assert_eq!(Some(cert.enter(|t| e.view_after_tc(t))), h["enter"].as_u64(), "{name}: enter");
                cert
            })
            .collect();
        let best = EntryCertificate::maximal(&held, |t| e.view_after_tc(t)).expect("one");
        let chosen = &case["chosen"];
        let kind = chosen["cert_kind"].as_u64().expect("kind");
        assert_eq!(best.view(), chosen["view"].as_u64().expect("view"), "{name}");
        assert_eq!(best.kind_rank(), match kind { 1 | 2 => 0, 3 => 1, _ => 2 }, "{name}");
        let current = case["current_view"].as_u64().expect("current");
        let v_m = current.min(best.enter(|t| e.view_after_tc(t)));
        if let Some(expected) = case["report"]["result"]["enter"].as_u64() {
            assert_eq!(best.enter(|t| e.view_after_tc(t)), expected, "{name}");
        }
        assert!(v_m <= best.enter(|t| e.view_after_tc(t)), "{name}: check 5 holds for the own report");
    }
}

/// enter() of a TC follows the engine's VAT over the vectors' tables:
/// the sync standard's tuples (rotation on) and the tenure-8 epoch-200 table.
#[test]
fn tc_enter_is_the_engines_vat_over_the_vector_tables() {
    let doc: Value = serde_json::from_str(VECTORS).expect("vectors");
    let vat = &doc["view_after_timeout"];
    let (mut e, ..) = engine(0, true, VoteRules::PROFILE1);
    let mut checked = 0;
    for row in vat["standard_10_4"].as_array().expect("rows") {
        let r: Vec<u64> = row.as_array().expect("row").iter().map(|v| v.as_u64().unwrap_or(u64::from(v.as_bool() == Some(true)))).collect();
        let (t, tenure, epoch, rotate, expected) = (r[0], r[1], r[2], r[3] == 1, r[4]);
        if t == 0 {
            continue; // a TC of view 0 is refused; enter() is never evaluated there
        }
        e.set_leader_tenure(tenure);
        e.set_rotate_on_timeout(rotate.then_some(0), epoch);
        let tc = dummy_cert(&e, 3, t);
        assert_eq!(tc.enter(|v| e.view_after_tc(v)), expected, "VAT({t}, T={tenure}, E={epoch}, rotate={rotate})");
        checked += 1;
    }
    e.set_leader_tenure(8);
    e.set_rotate_on_timeout(Some(0), 200);
    for row in vat["tenure8_epoch200"].as_array().expect("rows") {
        let (t, expected) = (row[0].as_u64().expect("t"), row[1].as_u64().expect("vat"));
        assert_eq!(dummy_cert(&e, 3, t).enter(|v| e.view_after_tc(v)), expected, "VAT({t})");
        checked += 1;
    }
    e.set_leader_tenure(1);
    for row in vat["tenure1"].as_array().expect("rows") {
        let (t, expected) = (row[0].as_u64().expect("t"), row[1].as_u64().expect("vat"));
        assert_eq!(dummy_cert(&e, 3, t).enter(|v| e.view_after_tc(v)), expected);
        checked += 1;
    }
    assert!(checked >= 70, "{checked}");
    // QC and JC enter c + 1 and min(view_i) whatever the tenure.
    e.set_leader_tenure(8);
    assert_eq!(dummy_cert(&e, 1, 41).enter(|v| e.view_after_tc(v)), 42);
    assert_eq!(dummy_cert(&e, 4, 42).enter(|v| e.view_after_tc(v)), 43);
}

/// A view entered by a QC jump journals the QC with the view (the lock may
/// lag it under AM35, so the lock alone does not cover the entry).
#[test]
fn a_qc_jump_journals_the_qc() {
    let (mut e, sks, vs, _rx, log) = engine_with_log(0);
    let qc4 = super::profile1_tests::prepare_qc(&e, &sks, &vs, 4, B256::repeat_byte(4));
    let _ = super::profile1_tests::propose(&mut e, &sks, 5, B256::repeat_byte(5), qc4);
    assert_eq!(e.current_view(), 5);
    assert!(log.ops().contains(&Op::Entry(5, "QC", 4)), "{:?}", log.ops());
    assert_eq!(e.journalled_enter(), 5);
}

/// A signature the JC needs is gone (its collector pruned): the join still
/// happens, as on v1.3, without a journalled JC; E does not rise, so after
/// the Timeout of the joined view the node is silent (E < S).
#[test]
fn the_join_survives_a_pruned_signature_without_a_jc() {
    let (mut e, sks, _vs, _rx, log) = engine_with_log(0);
    let _ = e.process_event(timeout(&e, &sks, 4, 1, QuorumCertificate::genesis()));
    // The prune: sender 1's view-4 collector is dropped, its view kept.
    e.future_timeout_collectors.remove(&4);
    let _ = e.process_event(timeout(&e, &sks, 3, 2, QuorumCertificate::genesis()));
    assert_eq!(e.current_view(), 3, "joined without the JC");
    let ops = log.ops();
    assert!(ops.contains(&Op::View(3)), "the view alone: {ops:?}");
    assert!(!ops.iter().any(|op| matches!(op, Op::Entry(..))));
    assert!(ops.contains(&Op::Timeout(3)), "it still times the joined view out");
    assert_eq!(e.journalled_enter(), 1);
    assert!(e.view_report_silenced(), "E = 1 < S = 3");
}

// ---------------------------------------------------------------------------
// S: every view the key may have signed in (h2-node/testdata/v14-lost-records)
// ---------------------------------------------------------------------------

const NONCE: B256 = B256::repeat_byte(0x71);

/// The vectors' shape: tenure 8, epochs of 200 views.
fn tenure8(e: &mut ConsensusEngine) {
    e.set_leader_tenure(8);
    e.set_rotate_on_timeout(Some(0), 200);
}

/// An operator's floor stands for a lost record: floor 17 with nothing but
/// the genesis QC is silent, TC(9) (enter 16) does not reach it, and TC(16)
/// (enter 24) ends the silence.
#[test]
fn a_floor_above_every_certificate_silences_until_an_entry_reaches_it() {
    let (mut e, sks, vs, _rx, _log) = engine_with_log(0);
    tenure8(&mut e);
    e.set_vote_floor(17).expect("the floor");
    assert_eq!((e.highest_signed_view(), e.view_report_signed()), (0, 17), "the record alone does not carry the floor");
    assert!(e.view_report_silenced());
    assert!(e.view_report(NONCE).is_none(), "no reply at all");
    assert!(e.adopt_embedded_tc(&tc_by(&e, &sks, &vs, 9, &[1, 2, 3])).expect("TC(9)"));
    assert_eq!(e.journalled_enter(), 16);
    assert!(e.view_report(NONCE).is_none(), "enter 16 < 17");
    assert!(e.adopt_embedded_tc(&tc_by(&e, &sks, &vs, 16, &[1, 2, 3])).expect("TC(16)"));
    assert_eq!(e.journalled_enter(), 24);
    let (cert, v_m) = e.view_report_certificate().expect("answers now");
    assert_eq!((cert.view(), v_m), (16, 24));
    assert!(e.view_report(NONCE).is_some());
}

/// S is read at every answer: a floor set after one silences the next. Floor
/// 0 (a key that never signed) silences nothing.
#[test]
fn a_floor_set_after_an_answer_silences_the_next() {
    let (mut e, ..) = engine_with_log(0);
    e.set_vote_floor(0).expect("a new chain");
    assert!(e.view_report(NONCE).is_some(), "enter 1 covers floor 0");
    e.set_vote_floor(17).expect("a later floor");
    assert!(e.view_report(NONCE).is_none());
}

/// A member with a whole record answers from the higher of its last vote and
/// its floor on, by whatever its certificates enter.
#[test]
fn the_higher_of_the_last_vote_and_the_floor_decides_on_a_report() {
    // The floor is above the last vote.
    let (mut e, sks, vs, _rx, _log) = engine_with_log(0);
    tenure8(&mut e);
    assert!(e.adopt_embedded_tc(&tc_by(&e, &sks, &vs, 1, &[1, 2, 3])).expect("TC(1)"));
    e.on_timeout().expect("the timer");
    assert_eq!((e.highest_signed_view(), e.journalled_enter()), (8, 8));
    assert!(e.view_report(NONCE).is_some(), "the vote is covered");
    e.set_vote_floor(17).expect("the floor");
    assert_eq!(e.view_report_signed(), 17);
    assert!(e.view_report(NONCE).is_none(), "enter 8 < 17");
    assert!(e.adopt_embedded_tc(&tc_by(&e, &sks, &vs, 9, &[1, 2, 3])).expect("TC(9)"));
    assert!(e.view_report(NONCE).is_none(), "enter 16 < 17, though above the vote");
    assert!(e.adopt_embedded_tc(&tc_by(&e, &sks, &vs, 16, &[1, 2, 3])).expect("TC(16)"));
    let (cert, v_m) = e.view_report_certificate().expect("answers");
    assert!(v_m >= 17 && cert.enter(|view| e.view_after_tc(view)) >= 17);
    assert!(e.view_report(NONCE).is_some());

    // The last vote is above the floor.
    let (mut e, sks, vs, _rx, _log) = recovered(0, 6, 6);
    tenure8(&mut e);
    e.set_vote_floor(1).expect("the floor");
    assert_eq!((e.highest_signed_view(), e.view_report_signed(), e.journalled_enter()), (6, 6, 1));
    assert!(e.view_report(NONCE).is_none(), "enter 1 covers the floor, not the vote");
    assert!(e.adopt_embedded_tc(&tc_by(&e, &sks, &vs, 6, &[1, 2, 3])).expect("TC(6)"));
    assert!(e.view_report(NONCE).is_some(), "enter 8");
}

/// An abstaining member answers nothing, whatever certificate it holds; the
/// floor it takes ends the abstention, and the silence once an entry covers
/// that floor.
#[test]
fn an_abstaining_member_sends_no_report() {
    let (mut e, sks, vs, _rx, _log) = engine_with_log(0);
    tenure8(&mut e);
    e.abstain_without_floor();
    assert!(e.view_report_silenced());
    assert!(e.view_report(NONCE).is_none(), "with the genesis QC");
    assert!(e.adopt_embedded_tc(&tc_by(&e, &sks, &vs, 9, &[1, 2, 3])).expect("TC(9)"));
    assert!(e.view_report(NONCE).is_none(), "nothing bounds what the key signed");
    e.set_vote_floor(24).expect("the collected floor");
    assert!(e.view_report(NONCE).is_none(), "enter 16 < 24");
    assert!(e.adopt_embedded_tc(&tc_by(&e, &sks, &vs, 16, &[1, 2, 3])).expect("TC(16)"));
    assert!(e.view_report(NONCE).is_some());
}

/// Members restarted between their collected floor and its commit abstain, and
/// an abstaining member neither votes nor answers another's collection. Up to f
/// of them and of stopped members together, the rest commits; a collection needs
/// 2f + 1 OTHER members that answer. Above f neither happens.
#[test]
fn more_than_f_abstaining_or_stopped_members_neither_commit_nor_collect() {
    // (n, abstaining, stopped, the chain goes on, a collection completes)
    let cases = [
        (4, 1, 0, true, true),
        (4, 2, 0, false, false),
        (4, 1, 1, false, false),
        (7, 1, 0, true, true),
        (7, 1, 1, true, true),
        (7, 2, 0, true, true),
        (7, 3, 0, false, false),
        (7, 2, 1, false, false),
    ];
    for (n, abstaining, stopped, commits, collects) in cases {
        let what = format!("n = {n}: {abstaining} abstain, {stopped} stopped");
        let mut members: Vec<_> = (0..n - stopped).map(|me| recovered_of(n, me as u32, 11, 10)).collect();
        let (first, sks, vs, ..) = &members[0];
        let signers: Vec<u32> = (0..vs.quorum_size() as u32).collect();
        let tc = tc_by(first, sks, vs, 10, &signers);
        for (me, (engine, ..)) in members.iter_mut().enumerate() {
            engine.restore_entry_certificates(vec![EntryCertificate::Tc(tc.clone())]);
            if me < abstaining {
                engine.abstain_without_floor();
            }
        }
        let voters = members.iter().filter(|(engine, ..)| engine.may_propose_in(11)).count();
        assert_eq!(voters, n - stopped - abstaining, "{what}");
        assert_eq!(voters >= members[0].2.quorum_size(), commits, "{what}: {voters} vote");

        let reports: Vec<_> = members[1..].iter_mut().filter_map(|(engine, ..)| engine.view_report(NONCE)).collect();
        let asker = &members[0].0;
        let mut w0 = asker.w0_collector();
        w0.start_round(NONCE);
        let mut outcome = None;
        for report in &reports {
            let counted = asker.check_view_report(report, NONCE).expect("a good report");
            outcome = outcome.or(asker.count_view_report(&mut w0, NONCE, &counted));
        }
        assert_eq!(outcome.is_some(), collects, "{what}: {} of {} answers", reports.len(), w0.needed());
    }
}

/// A view reserved for an own block counts in S before the self-vote: the
/// block's seal is this key's signature there. The reservation is the vote
/// record itself, so S has it before the proposal and after a restart.
#[test]
fn a_view_reserved_for_an_own_block_silences_before_the_proposal() {
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let me = probe.leader_index_for_view(6);
    // Resumed in 6 without the certificate it entered by.
    let (mut e, _sks, _vs, mut rx, log) = recovered(me, 6, 0);
    assert!(e.view_report(NONCE).is_some(), "nothing signed yet");
    assert!(e.reserve_proposal().expect("reserved"));
    assert_eq!(log.ops().last(), Some(&Op::Vote(6)), "on disk before the seal");
    let proposed = outputs(&mut rx)
        .iter()
        .any(|out| matches!(out, EngineOutput::BroadcastMessage(ConsensusMessage::Proposal(_))));
    assert!(!proposed, "reserved, not proposed");
    assert_eq!(e.view_report_signed(), 6);
    assert!(e.view_report(NONCE).is_none(), "E = 1 < S = 6");
}

/// An ordinary stall silences nobody: four members entered 16 by TC(9) and
/// time out there three times; one is wiped and abstains. The other three
/// still answer (enter 16), and the wiped one gets the floor 24.
#[test]
fn an_ordinary_stall_does_not_silence_the_members() {
    let mut members: Vec<_> = (0..4).map(engine_with_log).collect();
    for (e, sks, vs, ..) in &mut members {
        tenure8(e);
        e.set_vote_floor(0).expect("a new chain");
        assert!(e.adopt_embedded_tc(&tc_by(e, sks, vs, 9, &[0, 1, 2])).expect("TC(9)"));
        for _ in 0..3 {
            e.on_timeout().expect("the view timer");
        }
        assert_eq!((e.current_view(), e.view_report_signed()), (16, 16));
    }
    let (mut wiped, ..) = engine_with_log(3);
    tenure8(&mut wiped);
    wiped.abstain_without_floor();
    let mut collector = wiped.w0_collector();
    collector.start_round(NONCE);
    let mut floor = None;
    for (e, ..) in members.iter_mut().take(3) {
        let body = e.view_report(NONCE).expect("a stalled member still answers");
        let report = wiped.check_view_report(&body, NONCE).expect("counts");
        assert_eq!((report.enter, report.v_m), (16, 16));
        floor = wiped.count_view_report(&mut collector, NONCE, &report).map(|outcome| outcome.floor).or(floor);
    }
    assert_eq!(floor, Some(24));
}

// ---------------------------------------------------------------------------
// E: only certificates that verify again at start
// ---------------------------------------------------------------------------

/// A journalled certificate of each kind with a bad signature (its slot's
/// checksum is right): it does not count in E, it is not sent, and a lower
/// one that verifies is used in its place.
#[test]
fn a_restored_certificate_that_does_not_verify_is_dropped() {
    let (probe, sks, vs, _rx, _log) = recovered(0, 6, 0);
    let good = EntryCertificate::Tc(tc_by(&probe, &sks, &vs, 5, &[1, 2, 3]));
    let mut bad_tc = tc_by(&probe, &sks, &vs, 9, &[1, 2, 3]);
    bad_tc.view = 10;
    let mut bad_qc = super::profile1_tests::prepare_qc(&probe, &sks, &vs, 9, B256::repeat_byte(9));
    bad_qc.block_hash = B256::repeat_byte(10);
    // The TC's own aggregate is right, its HighQC's is not.
    let mut bad_high = tc_by(&probe, &sks, &vs, 10, &[1, 2, 3]);
    bad_high.high_qc = bad_qc.clone();
    // Right in itself, of view 0: refused by a check of its own.
    let view_0 = tc_by(&probe, &sks, &vs, 0, &[1, 2, 3]);
    let mut not_genesis = tc_by(&probe, &sks, &vs, 10, &[1, 2, 3]);
    not_genesis.high_qc.block_hash = B256::repeat_byte(1);
    let bad_jc = JoinCertificate::new(vec![(1, 11), (2, 12)], bad_tc.aggregate_signature.clone());
    for (what, bad) in [
        ("TC", EntryCertificate::Tc(bad_tc)),
        ("QC", EntryCertificate::Qc(bad_qc)),
        ("HighQC", EntryCertificate::Tc(bad_high)),
        ("view 0", EntryCertificate::Tc(view_0)),
        ("view-0 HighQC", EntryCertificate::Tc(not_genesis)),
        ("JC", EntryCertificate::Jc(bad_jc)),
    ] {
        let (mut e, ..) = recovered(0, 6, 6);
        e.restore_entry_certificates(vec![bad.clone()]);
        assert!(e.journalled_entry().is_none(), "{what}: held");
        assert_eq!(e.journalled_enter(), 1, "{what}");
        assert!(e.view_report(NONCE).is_none(), "{what}: E = 1 < S = 6");
        // Beside a valid lower one, in either slot order.
        for slots in [vec![bad.clone(), good.clone()], vec![good.clone(), bad]] {
            let (mut e, ..) = recovered(0, 6, 6);
            e.restore_entry_certificates(slots);
            assert_eq!(e.journalled_entry().map(EntryCertificate::view), Some(5), "{what}");
            let (cert, v_m) = e.view_report_certificate().expect("answers by the valid one");
            assert_eq!((cert.view(), v_m), (5, 6), "{what}");
        }
    }
}

/// A TC whose HighQC is of the TC's view or above is restored,
/// offered by the responder and counted by the requester, both by
/// `max(VAT(tc.view), high_qc.view + 1)`. With two TCs, the one that enters
/// further by its HighQC is chosen over the one of the higher view.
#[test]
fn a_tc_with_a_high_qc_at_or_above_it_is_offered_and_counted() {
    let (probe, sks, vs, _rx, _log) = recovered(0, 6, 0);
    let tc_with = |view, high| {
        let mut tc = tc_by(&probe, &sks, &vs, view, &[1, 2, 3]);
        tc.high_qc = super::profile1_tests::prepare_qc(&probe, &sks, &vs, high, B256::repeat_byte(9));
        tc
    };
    let vat = |view| probe.view_after_tc(view);
    let above = vat(9) + 5;
    for (certs, view, enters) in [
        (vec![tc_with(9, 9)], 9, vat(9)),
        (vec![tc_with(9, above)], 9, above + 1),
        (vec![tc_with(vat(9), 8), tc_with(9, vat(vat(9)) + 1)], 9, vat(vat(9)) + 2),
    ] {
        let (mut e, ..) = recovered(1, enters, 0);
        e.restore_entry_certificates(certs.into_iter().map(EntryCertificate::Tc));
        assert_eq!((e.journalled_entry().map(EntryCertificate::view), e.journalled_enter()), (Some(view), enters));
        // Its HighQC is above the restored lock, so it goes out only
        // once the block is proven here.
        assert!(e.withheld_entry() && e.view_report(NONCE).is_none());
        assert!(e.release_withheld_entry(B256::repeat_byte(9)));
        let body = e.view_report(NONCE).expect("offered");
        let report = probe.check_view_report(&body, NONCE).expect("counted");
        assert_eq!((report.enter, report.v_m), (enters, enters));
    }
}

/// At a restart the node enters what the certificate enters, once,
/// and leaves the lock alone.
#[test]
fn a_restart_enters_what_the_journalled_certificate_enters() {
    let (probe, sks, vs, _rx, _log) = recovered(0, 6, 0);
    let mut tc = tc_by(&probe, &sks, &vs, 9, &[1, 2, 3]);
    let vat = probe.view_after_tc(9);
    tc.high_qc = super::profile1_tests::prepare_qc(&probe, &sks, &vs, vat + 5, B256::repeat_byte(9));
    let (mut e, _, _, _outputs, _) = recovered(0, vat, 0);
    e.restore_entry_certificates([EntryCertificate::Tc(tc)]);
    e.abstain_without_floor();
    let lock = e.locked_qc().view;
    // It is withheld, and a floor is above what it enters all the same.
    assert!(e.withheld_entry());
    assert_eq!(e.least_vote_floor(), vat + 6);
    let repair = e.repair_restart_view().expect("written").expect("moved");
    assert_eq!((repair.from, repair.to, e.current_view()), (vat, vat + 6, vat + 6));
    assert_eq!(e.locked_qc().view, lock);
    assert!(e.vote_floor().is_abstaining(), "it goes on abstaining");
    assert!(e.withheld_entry(), "entering by it proves no block");
    assert!(e.repair_restart_view().expect("nothing to write").is_none());
}

/// Member `me` of the vector set of a TC's HighQC, abstaining from nothing, in
/// `view`.
fn vector_member(doc: &Value, me: u32, view: u64) -> (ConsensusEngine, mpsc::Receiver<EngineOutput>) {
    let sks: Keys = (0..4u8)
        .map(|i| {
            let seed = alloy_primitives::keccak256([b"n42-v14-vector-key".as_slice(), &[i]].concat());
            BlsSecretKey::key_gen(&seed.0).expect("key")
        })
        .collect();
    let infos: Vec<_> = sks
        .iter()
        .enumerate()
        .map(|(i, sk)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: sk.public_key(), p2p_peer_id: None })
        .collect();
    let (tx, rx) = mpsc::channel(16);
    let genesis = QuorumCertificate::genesis;
    let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
        me, sks[me as usize].clone(), EpochManager::new(ValidatorSet::new(&infos, 1)), 60_000, 120_000, tx,
        view, genesis(), genesis(), 0, 0, 0, Arc::new(EntryLog::default()),
    );
    let genesis_hash = B256::from_slice(&vector_hex(&doc["genesis_hash"]));
    e.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: doc["chain_id"].as_u64().expect("chain"), genesis_hash });
    e.set_leader_tenure(doc["leader_tenure"].as_u64().expect("tenure"));
    e.set_rotate_on_timeout(doc["rotate_on_timeout_view"].as_u64(), doc["epoch_length"].as_u64().expect("epoch"));
    (e, rx)
}

fn vector_hex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex").trim_start_matches("0x")).expect("hex")
}

/// The vectors of a TC's HighQC on the engine. The responder offers the TC byte
/// for byte, by `/rpc/view_report/1` and by `/rpc/view_cert/1`, whichever of
/// the held ones was journalled; the requester gives the same outcome, check
/// id and `enter`, and the same floor for the round.
#[test]
fn the_vectors_of_a_tcs_high_qc_on_the_engine() {
    let doc: Value = serde_json::from_str(include_str!("../../../h2-wire/testdata/v14_ruling57_vectors.json")).expect("vectors");
    let nonce = B256::from_slice(&vector_hex(&doc["nonce"]));
    let (mut asker, _outputs) = vector_member(&doc, 0, 1);
    for case in doc["responder"].as_array().expect("cases") {
        let name = case["case"].as_str().expect("name");
        let held: Vec<TimeoutCertificate> = case["held"]
            .as_array()
            .expect("held")
            .iter()
            .map(|h| {
                let n42_h2_wire::view_report::ViewReportCert::Tc(wire) = n42_h2_wire::view_report::ViewReport {
                    member: 1,
                    v_m: 1,
                    cert_kind: 3,
                    changes_hash: B256::ZERO,
                    cert: vector_hex(&h["cert"]),
                    signature: [0; 96],
                }
                .decode_cert(4)
                .expect("a TC") else { panic!("{name}: not a TC") };
                let tc = crate::wire_bridge::tc_to_engine(&wire, 4).expect("a TC");
                assert_eq!(Some(EntryCertificate::Tc(tc.clone()).enter(|t| asker.view_after_tc(t))), h["enter"].as_u64(), "{name}");
                tc
            })
            .collect();
        for journalled in 0..held.len() {
            let (mut e, _outputs) = vector_member(&doc, 1, case["current_view"].as_u64().expect("view"));
            e.restore_entry_certificates([EntryCertificate::Tc(held[journalled].clone())]);
            // The vectors are of a member that may send it: its block is proven.
            assert!(e.withheld_entry(), "{name}");
            assert!(e.release_withheld_entry(held[journalled].high_qc.block_hash), "{name}");
            for tc in &held {
                if tc.view != held[journalled].view {
                    e.high_tc = Some(tc.clone());
                }
            }
            let ask = &case["view_cert"];
            let reply = e.view_cert_reply(ask["request_view"].as_u64().expect("view")).expect("a certificate above it");
            assert_eq!(reply.encode(), vector_hex(&ask["response_body"]), "{name}: view_cert");
            assert!(e.view_cert_reply(ask["enter"].as_u64().expect("enter")).is_none(), "{name}: nothing further");
            // Its own: `view_report` asks for E >= S, which holds here.
            assert_eq!(e.view_report(nonce).expect("offered"), vector_hex(&case["report"]["response_body"]), "{name}: view_report");
        }
    }
    let requester = doc["requester"].as_object().expect("requester");
    assert_eq!(requester.len(), 5);
    for (name, entry) in requester {
        let result = &entry["result"];
        match asker.check_view_report(&vector_hex(&entry["response_body"]), nonce) {
            Ok(report) => assert_eq!((result["accept"].as_bool(), result["enter"].as_u64()), (Some(true), Some(report.enter)), "{name}"),
            Err(refusal) => assert_eq!(result["check"], refusal.check(), "{name}: {refusal}"),
        }
    }
    let round = &doc["round"];
    asker.abstain_without_floor();
    let mut collector = asker.w0_collector();
    collector.start_round(nonce);
    let mut outcome = None;
    for body in round["response_bodies"].as_array().expect("bodies") {
        let report = asker.check_view_report(&vector_hex(body), nonce).expect("counts");
        outcome = asker.count_view_report(&mut collector, nonce, &report).or(outcome);
    }
    let outcome = outcome.expect("three reports");
    assert_eq!((Some(outcome.n0), Some(outcome.floor)), (round["n0"].as_u64(), round["floor"].as_u64()));
}

/// A member that holds a certificate says that it leads out of a view exactly
/// when a member there, given this node's reply, leaves the view. The trap is a
/// TC with VAT at or below the view and a HighQC of exactly the view: there is
/// a reply, `enter()` is above the view, and the lock is all that moves.
#[test]
fn a_certificate_leads_out_of_a_view_only_if_it_moves_a_member_there() {
    let (probe, sks, vs, _rx, _log) = recovered(0, 6, 0);
    let qc = |view| super::profile1_tests::prepare_qc(&probe, &sks, &vs, view, B256::repeat_byte(9));
    let tc = |view, high| {
        let mut tc = tc_by(&probe, &sks, &vs, view, &[1, 2, 3]);
        tc.high_qc = qc(high);
        EntryCertificate::Tc(tc)
    };
    let (mut answered, mut trapped) = (0, 0);
    for cert in [tc(9, 8), tc(9, 9), tc(9, 20), tc(17, 40), EntryCertificate::Qc(qc(20))] {
        let (mut server, ..) = recovered(1, 60, 0);
        for tenure in [1, 8] {
            server.set_leader_tenure(tenure);
            server.set_rotate_on_timeout(Some(0), 200);
            server.forget_journalled_entry();
            server.restore_entry_certificates([cert.clone()]);
            assert!(server.release_withheld_entry(B256::repeat_byte(9)));
            for view in 7..=42 {
                let (mut asker, _, _, _outputs, _) = recovered(2, view, 0);
                asker.set_leader_tenure(tenure);
                asker.set_rotate_on_timeout(Some(0), 200);
                let reply = server.view_cert_reply(view);
                if let Some(reply) = &reply {
                    asker.process_view_cert(&reply.encode()).expect("nothing to write");
                    answered += 1;
                }
                let left = asker.current_view() > view;
                assert_eq!(server.can_lead_out_of(view), left, "{} {} in view {view}, tenure {tenure}", cert.kind_name(), cert.view());
                if reply.is_some() && !left {
                    assert_eq!(asker.locked_qc().view, view, "the lock is raised in place");
                    trapped += 1;
                }
            }
        }
    }
    // TC(9) with HighQC 20 and TC(17) with HighQC 40, at either tenure.
    assert!(answered > trapped);
    assert_eq!(trapped, 4);
}

/// The second case of the vectors of a TC's HighQC, and an asker in the view of the
/// HighQC: it stays there with the lock raised; one view lower it enters 41.
#[test]
fn the_vector_with_a_high_qc_of_the_askers_view_does_not_move_it() {
    let doc: Value = serde_json::from_str(include_str!("../../../h2-wire/testdata/v14_ruling57_vectors.json")).expect("vectors");
    let ask = &doc["responder"][1]["view_cert"];
    assert_eq!((ask["request_view"].as_u64(), ask["enter"].as_u64()), (Some(40), Some(41)));
    for (view, ends) in [(40, 40), (39, 41)] {
        let (mut asker, _outputs) = vector_member(&doc, 0, view);
        asker.process_view_cert(&vector_hex(&ask["response_body"])).expect("taken");
        assert_eq!((asker.current_view(), asker.locked_qc().view), (ends, 40), "an asker in {view}");
    }
}
