// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ruling 52: an entry certificate restored at start whose QC (a TC's
//! HighQC) is above the restored lock leaves this node by no road, until the
//! lock reaches that QC; then it is sent unchanged. One test per road, each
//! for a QC entry and a TC entry.

use super::profile1_tests::{key, outputs, prepare_qc, proposed_justify, timeout, Keys};
use super::*;
use crate::protocol::quorum::TimeoutCollector;
use crate::{ValidatorInfo, VoteRules};
use alloy_primitives::Address;
use n42_h2_primitives::consensus::{EntryCertificate, QcDomain, TimeoutCertificate};
use n42_h2_wire::view_report::ViewReportCert;

/// The restored lock's view.
const LOCK: u64 = 10;
/// The view of the QC that is held back. Below [`ENTRY`], so that the TC
/// still outranks its own HighQC once that is the lock.
const HIGH: u64 = 18;
/// The view the restored certificate ends.
const ENTRY: u64 = 20;
/// The view the member restarts in.
const NOW: u64 = ENTRY + 1;

struct Restarted {
    e: ConsensusEngine,
    sks: Keys,
    vs: ValidatorSet,
    rx: mpsc::Receiver<EngineOutput>,
    /// The restored certificate and the QC it carries.
    cert: EntryCertificate,
    qc: QuorumCertificate,
}

fn tc_with(e: &ConsensusEngine, sks: &Keys, vs: &ValidatorSet, high: &QuorumCertificate) -> TimeoutCertificate {
    let message = e.signing_profile.timeout_message(ENTRY);
    let mut collector = TimeoutCollector::new(ENTRY, vs.len());
    for i in 0..3u32 {
        collector.add_timeout(i, e.signing_profile.sign(&sks[i as usize], &message), high.clone()).expect("a timeout");
    }
    collector.build_tc_with_profile(vs, e.signing_profile).expect("a TC")
}

/// Member `me` restarted in [`NOW`] with the lock at [`LOCK`]; its entry
/// record holds a TC with the QC as HighQC, or the QC alone.
fn restarted(me: u32, by_tc: bool) -> Restarted {
    let sks: Keys = (0..4).map(|i| key(0x90 + i as u8)).collect();
    let infos: Vec<_> = sks
        .iter()
        .enumerate()
        .map(|(i, sk)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: sk.public_key(), p2p_peer_id: None })
        .collect();
    let vs = ValidatorSet::new(&infos, 1);
    let (mut probe, ..) = super::profile1_tests::engine(0, true, VoteRules::PROFILE1);
    probe.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) });
    let lock = prepare_qc(&probe, &sks, &vs, LOCK, B256::repeat_byte(0x10));
    let (tx, rx) = mpsc::channel(1024);
    let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
        me,
        sks[me as usize].clone(),
        EpochManager::new(vs.clone()),
        60_000,
        120_000,
        tx,
        NOW,
        lock,
        QuorumCertificate::genesis(),
        0,
        LOCK,
        0,
        Arc::new(NoopVoteLog),
    );
    e.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) });
    e.set_vote_rules(VoteRules::PROFILE1);
    let qc = prepare_qc(&e, &sks, &vs, if by_tc { HIGH } else { ENTRY }, B256::repeat_byte(0x20));
    let cert = if by_tc { EntryCertificate::Tc(tc_with(&e, &sks, &vs, &qc)) } else { EntryCertificate::Qc(qc.clone()) };
    e.restore_entry_certificates_with_domains([(cert.clone(), QcDomain::Vote)]);
    assert_eq!((e.current_view(), e.locked_qc().view), (NOW, LOCK), "it enters the view, the lock stands");
    assert_eq!(e.entry_qc_above_lock(), Some(&qc));
    assert!(e.withheld_entry());
    Restarted { e, sks, vs, rx, cert, qc }
}

fn leader_of(view: u64) -> u32 {
    super::profile1_tests::engine(0, true, VoteRules::PROFILE1).0.leader_index_for_view(view)
}

/// A certificate's every field, comparable.
fn bytes(cert: &EntryCertificate) -> Vec<u8> {
    serde_json::to_vec(cert).expect("serializes")
}

/// What a reply to a member in `view` carries, back in the engine's types.
fn replied(e: &ConsensusEngine, view: u64) -> Option<Vec<u8>> {
    let reply = e.view_cert_reply(view)?;
    let cert = match reply.decode_cert().expect("decodes") {
        ViewReportCert::VoteQc(qc) | ViewReportCert::CommitQc(qc) => {
            EntryCertificate::Qc(crate::wire_bridge::qc_to_engine(&qc, 4, "a reply").expect("qc"))
        }
        ViewReportCert::Tc(tc) => EntryCertificate::Tc(crate::wire_bridge::tc_to_engine(&tc, 4).expect("tc")),
        other => panic!("not a view_cert kind: {other:?}"),
    };
    Some(bytes(&cert))
}

/// Road 1, the `view_cert/1` reply: the lock is the best this node offers.
#[test]
fn a_view_cert_reply_does_not_carry_it() {
    for by_tc in [false, true] {
        let r = restarted(0, by_tc);
        assert_eq!(replied(&r.e, 0), Some(bytes(&EntryCertificate::Qc(r.e.locked_qc().clone()))), "by_tc {by_tc}");
        assert_eq!(replied(&r.e, LOCK + 1), None, "by_tc {by_tc}: nothing above the lock is offered");
    }
}

/// Road 2, the signed view report: none at all, since a lower one would
/// understate the views this member has been in.
#[test]
fn no_view_report_is_sent() {
    for by_tc in [false, true] {
        let mut r = restarted(0, by_tc);
        assert!(!r.e.view_report_silenced(), "not the E < S silence");
        assert!(r.e.view_report_certificate().is_none(), "by_tc {by_tc}");
        assert!(r.e.view_report(B256::repeat_byte(1)).is_none(), "by_tc {by_tc}");
    }
}

/// Road 3, a Timeout: its high QC is the lock, and no restored TC rides
/// with it (the service attaches [`ConsensusEngine::high_tc`]).
#[test]
fn a_timeout_does_not_carry_it() {
    for by_tc in [false, true] {
        let mut r = restarted(0, by_tc);
        r.e.on_timeout().expect("the timer");
        r.e.on_timeout().expect("the repeat");
        let high: Vec<u64> = outputs(&mut r.rx)
            .iter()
            .filter_map(|o| match o {
                EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(t)) => Some(t.high_qc.view),
                _ => None,
            })
            .collect();
        assert_eq!(high, vec![LOCK, LOCK], "by_tc {by_tc}");
        assert!(r.e.high_tc().is_none(), "by_tc {by_tc}: nothing to attach");
    }
}

/// Roads 4 and 5, as the next leader: the `NewView` carries the TC formed
/// now, with the highest QC the Timeouts brought, and the proposal is
/// justified by the lock.
#[test]
fn neither_a_new_view_nor_a_proposal_carries_it() {
    for by_tc in [false, true] {
        let me = leader_of(NOW + 1);
        let mut r = restarted(me, by_tc);
        r.e.on_timeout().expect("the timer");
        for sender in (0..4u32).filter(|sender| *sender != me).take(2) {
            r.e.process_event(timeout(&r.e, &r.sks, NOW, sender, QuorumCertificate::genesis())).expect("a timeout");
        }
        assert_eq!(r.e.current_view(), NOW + 1);
        let new_views: Vec<(u64, u64)> = outputs(&mut r.rx)
            .iter()
            .filter_map(|o| match o {
                EngineOutput::BroadcastMessage(ConsensusMessage::NewView(nv)) => {
                    Some((nv.timeout_cert.view, nv.timeout_cert.high_qc.view))
                }
                _ => None,
            })
            .collect();
        assert_eq!(new_views, vec![(NOW, LOCK)], "by_tc {by_tc}");
        let block = B256::repeat_byte(0x30);
        r.e.remember_parent(block, r.e.proposal_parent());
        r.e.process_event(ConsensusEvent::BlockReady(block, None)).expect("the block");
        assert_eq!(proposed_justify(&outputs(&mut r.rx)), Some((LOCK, B256::repeat_byte(0x10))), "by_tc {by_tc}");
    }
}

/// Once the lock reaches the QC (here: a peer's message carried it), the
/// certificate is sent again, byte for byte the restored one.
#[test]
fn it_is_sent_unchanged_once_the_lock_reaches_its_qc() {
    for by_tc in [false, true] {
        let mut r = restarted(0, by_tc);
        // A lower QC from the network ends nothing.
        let lower = prepare_qc(&r.e, &r.sks, &r.vs, HIGH - 1, B256::repeat_byte(0x1f));
        assert!(r.e.adopt_qc(&lower));
        assert!(r.e.withheld_entry(), "by_tc {by_tc}");
        assert!(r.e.adopt_qc(&r.qc));
        assert!(!r.e.withheld_entry(), "by_tc {by_tc}");
        assert_eq!(replied(&r.e, ENTRY), Some(bytes(&r.cert)), "by_tc {by_tc}");
        let (cert, v_m) = r.e.view_report_certificate().expect("reports again");
        assert_eq!((bytes(&cert), v_m), (bytes(&r.cert), NOW), "by_tc {by_tc}");
    }
}

/// A higher lock on another block leaves the restored QC as unproven as it
/// was: the certificate stays where it is until the next view entry.
#[test]
fn a_higher_lock_does_not_release_it() {
    let mut r = restarted(0, true);
    let higher = prepare_qc(&r.e, &r.sks, &r.vs, HIGH + 1, B256::repeat_byte(0x22));
    assert!(r.e.adopt_qc(&higher));
    assert_eq!(r.e.locked_qc().view, HIGH + 1);
    assert!(r.e.withheld_entry());
    assert_eq!(replied(&r.e, 0), Some(bytes(&EntryCertificate::Qc(higher))), "the new lock is what it offers");
    assert!(r.e.view_report_certificate().is_none());
    // The block's proof ends it, for that block only.
    r.e.release_withheld_entry(B256::repeat_byte(0x22));
    assert!(r.e.withheld_entry());
    r.e.release_withheld_entry(r.qc.block_hash);
    assert!(!r.e.withheld_entry());
    assert_eq!(replied(&r.e, 0), Some(bytes(&r.cert)));
}

/// A certificate this process entered a view by replaces the restored one
/// and is not held back.
#[test]
fn an_entry_of_this_process_is_not_held_back() {
    let mut r = restarted(0, true);
    let next = prepare_qc(&r.e, &r.sks, &r.vs, NOW, B256::repeat_byte(0x21));
    r.e.adopt_qc_by(&next, crate::QcCarrier::AboveView).expect("entered");
    assert_eq!(r.e.current_view(), NOW + 1);
    assert!(!r.e.withheld_entry());
    assert_eq!(replied(&r.e, NOW), Some(bytes(&EntryCertificate::Qc(next))));
}

/// Ruling 49 (b): a restored commit QC, alone or as a TC's HighQC, is not
/// withheld. The signature decides, not the domain in the record.
#[test]
fn a_commit_qc_is_not_withheld_whatever_the_record_says() {
    let commit = |e: &ConsensusEngine, sks: &Keys, vs: &ValidatorSet, view: u64| {
        let block = B256::repeat_byte(0x20);
        let message = e.signing_profile.commit_message(view, block, B256::ZERO);
        let mut votes = VoteCollector::new(view, block, vs.len());
        for i in 0..3u32 {
            votes.add_vote(i, e.signing_profile.sign(&sks[i as usize], &message)).expect("a vote");
        }
        votes.build_qc_with_profile_message(vs, &message, e.signing_profile).expect("a commit QC")
    };
    for by_tc in [false, true] {
        for recorded in [QcDomain::Vote, QcDomain::Commit(B256::ZERO), QcDomain::Unknown] {
            for committed in [false, true] {
                let mut r = restarted(0, by_tc);
                let qc = if committed { commit(&r.e, &r.sks, &r.vs, r.qc.view) } else { r.qc.clone() };
                let cert = if by_tc { EntryCertificate::Tc(tc_with(&r.e, &r.sks, &r.vs, &qc)) } else { EntryCertificate::Qc(qc) };
                r.e.forget_journalled_entry();
                *r.e.entry.domains.get_mut().expect("not poisoned") = Default::default();
                r.e.restore_entry_certificates_with_domains([(cert, recorded)]);
                assert_eq!(r.e.withheld_entry(), !committed, "by_tc {by_tc}, recorded {recorded:?}, commit QC {committed}");
                assert_eq!(r.e.locked_qc().view, LOCK);
            }
        }
    }
}
