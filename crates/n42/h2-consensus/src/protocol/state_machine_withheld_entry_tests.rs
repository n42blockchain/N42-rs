// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ruling 52: an entry certificate restored at start whose QC (a TC's
//! HighQC) is above the restored lock leaves this node by no road, until the
//! lock reaches that QC; then it is sent unchanged. One test per road, each
//! for a QC entry and a TC entry. Then the Timeouts for the views behind
//! ([`super::super::views_behind`]), one test per condition.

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
        // The TC of this process is not held back, wherever the lock goes.
        let higher = prepare_qc(&r.e, &r.sks, &r.vs, HIGH + 1, B256::repeat_byte(0x22));
        assert!(r.e.adopt_qc(&higher));
        assert!(!r.e.withheld_entry(), "by_tc {by_tc}");

        // The leader of the view it restarted in, the certificate still held.
        let mut r = restarted(leader_of(NOW), by_tc);
        r.e.remember_parent(block, r.e.proposal_parent());
        r.e.process_event(ConsensusEvent::BlockReady(block, None)).expect("the block");
        assert!(r.e.withheld_entry(), "by_tc {by_tc}");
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

/// A certificate whose QC does not verify is not sent on, though its block is
/// held. It is dropped at the restore (V14-1: a restored certificate is verified
/// again and counts for nothing if it fails), so nothing is left to withhold,
/// and no block brings it back.
#[test]
fn a_certificate_whose_qc_does_not_verify_is_not_released() {
    for by_tc in [false, true] {
        let mut r = restarted(0, by_tc);
        let mut damaged = r.qc.clone();
        damaged.block_hash = B256::repeat_byte(0x24);
        let cert = if by_tc { EntryCertificate::Tc(tc_with(&r.e, &r.sks, &r.vs, &damaged)) } else { EntryCertificate::Qc(damaged.clone()) };
        r.e.forget_journalled_entry();
        r.e.restore_entry_certificates_with_domains([(cert, QcDomain::Vote)]);
        assert!(r.e.journalled_entry().is_none() && !r.e.withheld_entry(), "by_tc {by_tc}: dropped");
        r.e.release_withheld_entry(damaged.block_hash);
        assert!(r.e.journalled_entry().is_none(), "by_tc {by_tc}");
        assert!(r.e.view_report_certificate().is_none(), "by_tc {by_tc}");
        assert_eq!(replied(&r.e, 0), Some(bytes(&EntryCertificate::Qc(r.e.locked_qc().clone()))), "by_tc {by_tc}");
    }
}

/// Released once, released for good: the certificate has gone out, so a
/// later lock on another block does not take it back.
#[test]
fn a_release_is_kept_when_the_lock_moves_on() {
    for by_tc in [false, true] {
        let mut r = restarted(0, by_tc);
        assert!(r.e.adopt_qc(&r.qc));
        assert!(r.e.view_report_certificate().is_some(), "by_tc {by_tc}: reported");
        let next = prepare_qc(&r.e, &r.sks, &r.vs, r.qc.view + 1, B256::repeat_byte(0x23));
        let adoption = r.e.adopt_qc_by(&next, crate::QcCarrier::AtOrBelowView).expect("nothing to write");
        assert_eq!(adoption, crate::QcAdoption::RaisedInPlace, "by_tc {by_tc}");
        assert_eq!(r.e.current_view(), NOW, "by_tc {by_tc}");
        assert_eq!(r.e.journalled_entry().map(bytes), Some(bytes(&r.cert)), "by_tc {by_tc}");
        assert!(!r.e.withheld_entry(), "by_tc {by_tc}");
        assert!(r.e.view_report_certificate().is_some(), "by_tc {by_tc}: reports go on");
    }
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

/// The Timeouts broadcast: (view, HighQC view, signature).
fn timeouts(r: &mut Restarted) -> Vec<(u64, u64, Vec<u8>)> {
    outputs(&mut r.rx)
        .iter()
        .filter_map(|o| match o {
            EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(t)) => {
                Some((t.view, t.high_qc.view, t.signature.to_bytes().to_vec()))
            }
            _ => None,
        })
        .collect()
}

fn views(sent: &[(u64, u64, Vec<u8>)]) -> Vec<(u64, u64)> {
    sent.iter().map(|(view, high, _)| (*view, *high)).collect()
}

fn behind(r: &mut Restarted, view: u64, sender: u32) {
    let event = timeout(&r.e, &r.sks, view, sender, QuorumCertificate::genesis());
    r.e.process_event(event).expect("a stale timeout");
}

/// A member restarted in [`NOW`] that has already timed it out.
fn gave_up_now(by_tc: bool) -> Restarted {
    let mut r = restarted(0, by_tc);
    r.e.on_timeout().expect("the timer");
    assert_eq!(views(&timeouts(&mut r)), vec![(NOW, LOCK)]);
    r
}

/// Everything sent for views behind is one interval older.
fn an_interval_later(r: &mut Restarted) {
    let interval = r.e.pacemaker().timeout_duration(0);
    let entry = &mut r.e.entry;
    let wishes = entry.views_behind.values_mut().filter_map(|wish| wish.sent.as_mut()).map(|(_, sent)| sent);
    for sent in wishes.chain(&mut entry.views_behind_sent) {
        *sent = sent.checked_sub(interval).expect("the host is up longer than the intervals");
    }
}

/// One Timeout per view behind and base timeout, whoever asks and how often;
/// asked again later, the same message; after a restart, the same signature.
#[test]
fn a_view_behind_gets_one_timeout_per_interval() {
    for by_tc in [false, true] {
        let mut r = gave_up_now(by_tc);
        behind(&mut r, ENTRY, 1);
        let first = timeouts(&mut r);
        assert_eq!(views(&first), vec![(ENTRY, LOCK)], "by_tc {by_tc}");
        behind(&mut r, ENTRY, 2);
        behind(&mut r, ENTRY, 1);
        assert!(timeouts(&mut r).is_empty(), "by_tc {by_tc}: once per interval");
        an_interval_later(&mut r);
        behind(&mut r, ENTRY, 2);
        assert_eq!(timeouts(&mut r), first, "by_tc {by_tc}: the same message when asked again");
        behind(&mut r, ENTRY, 3);
        assert!(timeouts(&mut r).is_empty(), "by_tc {by_tc}: a new interval has begun");

        let mut restarted = gave_up_now(by_tc);
        behind(&mut restarted, ENTRY, 3);
        assert_eq!(timeouts(&mut restarted), first, "by_tc {by_tc}: the same signature after a restart");
    }
}

/// Only once both vote records cover the view: the wish waits for this
/// node's own Timeout.
#[test]
fn a_view_behind_waits_for_the_vote_record() {
    let mut r = restarted(0, false);
    behind(&mut r, ENTRY, 1);
    assert!(timeouts(&mut r).is_empty(), "a vote could still follow in that view");
    // A Round-1 vote alone does not cover it: a commit vote could follow.
    r.e.round_state.record_vote(NOW);
    behind(&mut r, ENTRY - 1, 1);
    assert!(timeouts(&mut r).is_empty(), "the commit-vote record is below");
    r.e.on_timeout().expect("the timer");
    assert_eq!(views(&timeouts(&mut r)), vec![(NOW, LOCK), (ENTRY, LOCK), (ENTRY - 1, LOCK)]);
}

/// A vote log whose next `failures` Timeout writes fail.
#[derive(Debug)]
struct FailingTimeouts(std::sync::atomic::AtomicU32);

impl FailingTimeouts {
    fn write(&self) -> crate::ConsensusResult<()> {
        use std::sync::atomic::Ordering::SeqCst;
        match self.0.fetch_update(SeqCst, SeqCst, |left| left.checked_sub(1)) {
            Ok(_) => Err(ConsensusError::VoteLogFsync("injected".into())),
            Err(_) => Ok(()),
        }
    }
}

impl crate::VoteLogWriter for FailingTimeouts {
    fn record_vote(&self, _view: u64, _lock: &QuorumCertificate) -> crate::ConsensusResult<()> {
        Ok(())
    }
    fn record_commit_vote(&self, _view: u64, _lock: &QuorumCertificate) -> crate::ConsensusResult<()> {
        Ok(())
    }
    fn record_timeout(&self, _view: u64, _lock: &QuorumCertificate) -> crate::ConsensusResult<()> {
        self.write()
    }
}

/// The own Timeout's first write fails, so nothing is sent. The wish that
/// waited for it goes out with the repeat; when the repeat is the arriving
/// Timeout and the record has come by another road, with that one.
#[test]
fn a_waiting_wish_is_looked_at_again() {
    let mut r = restarted(0, false);
    behind(&mut r, ENTRY, 1);
    r.e.vote_log = Arc::new(FailingTimeouts(1.into()));
    assert!(r.e.on_timeout().is_err());
    assert_eq!(r.e.highest_signed_view(), LOCK, "rolled back");
    assert!(timeouts(&mut r).is_empty());
    r.e.on_timeout().expect("the timer's repeat");
    assert_eq!(views(&timeouts(&mut r)), vec![(NOW, LOCK), (ENTRY, LOCK)]);

    let mut r = restarted(0, false);
    behind(&mut r, ENTRY, 1);
    assert!(timeouts(&mut r).is_empty());
    r.e.round_state.record_timeout(NOW);
    behind(&mut r, ENTRY, 1);
    assert_eq!(views(&timeouts(&mut r)), vec![(ENTRY, LOCK)]);
}

/// The lock cannot be written: no Timeout for a view behind goes out and none
/// counts as sent, so that it does as soon as the write works.
#[test]
fn a_view_behind_is_answered_once_the_lock_is_written() {
    #[derive(Debug)]
    struct NoLock;
    impl crate::vote_log::VoteLogWriter for NoLock {
        fn record_vote(&self, _: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
            Ok(())
        }
        fn record_commit_vote(&self, _: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
            Ok(())
        }
        fn record_lock(&self, _: &QuorumCertificate) -> ConsensusResult<()> {
            Err(crate::error::ConsensusError::VoteLogFsync("injected".to_owned()))
        }
    }
    let mut r = restarted(0, false);
    r.e.round_state.record_timeout(NOW);
    let log = std::mem::replace(&mut r.e.vote_log, std::sync::Arc::new(NoLock));
    let late = timeout(&r.e, &r.sks, ENTRY, 1, QuorumCertificate::genesis());
    let _ = r.e.process_event(late);
    assert!(timeouts(&mut r).is_empty());
    assert!(r.e.entry.views_behind_sent.is_empty(), "none counts as sent");
    r.e.vote_log = log;
    behind(&mut r, ENTRY, 1);
    assert_eq!(views(&timeouts(&mut r)), vec![(ENTRY, LOCK)]);
}

/// The process is being ended while the lock is written: no Timeout is signed
/// after that, neither for the view behind nor again for a later one.
#[test]
fn a_stop_during_the_lock_write_leaves_a_late_timeout_unanswered() {
    #[derive(Debug)]
    struct StopsMeanwhile(Arc<std::sync::atomic::AtomicBool>);
    impl crate::vote_log::VoteLogWriter for StopsMeanwhile {
        fn record_vote(&self, _: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
            Ok(())
        }
        fn record_commit_vote(&self, _: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
            Ok(())
        }
        fn record_lock(&self, _: &QuorumCertificate) -> ConsensusResult<()> {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }
    for announced in [false, true] {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut r = restarted(0, false);
        if announced {
            // This member's own Timeout of its view answers a late one.
            r.e.on_timeout().expect("the timer");
        } else {
            r.e.round_state.record_timeout(NOW);
        }
        outputs(&mut r.rx);
        r.e.vote_log = Arc::new(StopsMeanwhile(Arc::clone(&stop)));
        r.e.stop_signing_on(Arc::clone(&stop));
        behind(&mut r, ENTRY, 1);
        assert!(stop.load(std::sync::atomic::Ordering::SeqCst), "the lock was written");
        let signed = |o: &&EngineOutput| {
            matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(_)) | EngineOutput::SendToValidator(_, ConsensusMessage::Timeout(_)))
        };
        assert_eq!(outputs(&mut r.rx).iter().filter(signed).count(), 0, "announced: {announced}");
        assert!(r.e.entry.views_behind_sent.is_empty(), "none counts as sent");
    }
}

/// Twenty wishes at once: the own view's Timeout, then the four highest;
/// four more with every interval, until each has gone out once.
#[test]
fn at_most_four_views_behind_an_interval() {
    let mut r = restarted(0, false);
    let now = LOCK + 21;
    r.e.advance_to_view(now).expect("entered");
    for view in LOCK + 1..now {
        behind(&mut r, view, 1);
    }
    assert!(timeouts(&mut r).is_empty(), "not given up yet");
    r.e.on_timeout().expect("the timer");
    let expected = |own: bool, highest: u64| -> Vec<(u64, u64)> {
        own.then_some(now).into_iter().chain((0..4).map(|i| highest - i)).map(|view| (view, LOCK)).collect()
    };
    assert_eq!(views(&timeouts(&mut r)), expected(true, now - 1));
    for round in 1..5 {
        // The own view's repeat has its room, the others wait.
        r.e.on_timeout().expect("the repeat");
        assert_eq!(views(&timeouts(&mut r)), vec![(now, LOCK)], "round {round}");
        behind(&mut r, LOCK + 1, 2);
        assert!(timeouts(&mut r).is_empty(), "round {round}: asking again makes no room");
        an_interval_later(&mut r);
        // The highest are asked for again: they do not hold up the others.
        if round % 2 == 0 {
            r.e.on_timeout().expect("the repeat");
            assert_eq!(views(&timeouts(&mut r)), expected(true, now - 1 - 4 * round), "round {round}");
        } else {
            behind(&mut r, now - 1, 2);
            assert_eq!(views(&timeouts(&mut r)), expected(false, now - 1 - 4 * round), "round {round}");
        }
    }
    // All had their turn. The one asked for again meanwhile goes once more.
    an_interval_later(&mut r);
    r.e.on_timeout().expect("the repeat");
    assert_eq!(views(&timeouts(&mut r)), vec![(now, LOCK), (now - 1, LOCK)]);
    an_interval_later(&mut r);
    r.e.on_timeout().expect("the repeat");
    assert_eq!(views(&timeouts(&mut r)), vec![(now, LOCK)], "nothing is wanted any more");
}

/// A certificate that comes to lead past the views wished for answers them:
/// no Timeout goes out for them, and each wish is looked at once.
#[test]
fn a_certificate_answers_each_standing_wish_once() {
    let mut r = restarted(0, false);
    let now = LOCK + 50;
    r.e.advance_to_view(now).expect("entered");
    for view in LOCK + 1..now {
        behind(&mut r, view, 1);
    }
    r.e.on_timeout().expect("the timer");
    assert_eq!(timeouts(&mut r).len(), 5, "the own view's and four");
    for sender in [1, 2] {
        behind(&mut r, now, sender);
    }
    assert_eq!(r.e.current_view(), now + 1, "a TC of the own view");
    r.e.on_timeout().expect("the timer");
    an_interval_later(&mut r);
    let _ = timeouts(&mut r);

    let looked = |r: &Restarted| r.e.entry.replies_looked_for.swap(0, std::sync::atomic::Ordering::Relaxed);
    let _ = looked(&r);
    behind(&mut r, LOCK + 1, 1);
    assert_eq!(looked(&r), 45, "each of the wishes that still stood");
    for sender in [1, 2, 3] {
        behind(&mut r, LOCK + 1, sender);
        assert_eq!(looked(&r), 1, "the view asked for alone");
    }
    assert!(timeouts(&mut r).is_empty(), "the certificate is the answer");
}

/// A halted member sends nothing, not even a message it sent before.
#[test]
fn a_halted_member_answers_no_view_behind() {
    let mut r = gave_up_now(false);
    behind(&mut r, ENTRY, 1);
    assert_eq!(timeouts(&mut r).len(), 1);
    an_interval_later(&mut r);
    r.e.halt_voting("test");
    behind(&mut r, ENTRY, 1);
    assert!(timeouts(&mut r).is_empty());
}

/// Above the lock's view only, and at most fifty views back.
#[test]
fn a_view_behind_is_bounded_both_ways() {
    let mut r = gave_up_now(false);
    behind(&mut r, LOCK, 1);
    assert!(timeouts(&mut r).is_empty(), "the lock's own view");
    behind(&mut r, LOCK + 1, 1);
    assert_eq!(views(&timeouts(&mut r)), vec![(LOCK + 1, LOCK)]);

    let mut r = restarted(0, false);
    r.e.advance_to_view(LOCK + 60).expect("entered");
    assert!(r.e.withheld_entry());
    r.e.on_timeout().expect("the timer");
    let _ = timeouts(&mut r);
    behind(&mut r, LOCK + 9, 1);
    assert!(timeouts(&mut r).is_empty(), "51 views back");
    behind(&mut r, LOCK + 10, 1);
    assert_eq!(views(&timeouts(&mut r)), vec![(LOCK + 10, LOCK)], "50 views back");
}

/// Not while abstaining, and not at or below the vote floor: a forgotten
/// `CommitVote` could be there.
#[test]
fn a_view_behind_needs_a_vote_record_that_is_whole() {
    let mut r = restarted(0, false);
    r.e.abstain_without_floor();
    r.e.on_timeout().expect("an abstaining member times out");
    let _ = timeouts(&mut r);
    behind(&mut r, ENTRY, 1);
    assert!(timeouts(&mut r).is_empty(), "abstaining");

    let mut r = restarted(0, false);
    r.e.set_vote_floor(ENTRY - 1).expect("a floor");
    r.e.on_timeout().expect("the timer");
    let _ = timeouts(&mut r);
    behind(&mut r, ENTRY - 1, 1);
    assert!(timeouts(&mut r).is_empty(), "at the floor");
    behind(&mut r, ENTRY, 1);
    assert_eq!(views(&timeouts(&mut r)), vec![(ENTRY, LOCK)], "above the floor");
}

/// A forged Timeout asks for nothing.
#[test]
fn a_view_behind_needs_a_valid_timeout() {
    let mut r = gave_up_now(false);
    let ConsensusEvent::Message(ConsensusMessage::Timeout(mut forged)) =
        timeout(&r.e, &r.sks, ENTRY, 1, QuorumCertificate::genesis())
    else {
        panic!("a timeout")
    };
    forged.sender = 2;
    let _ = r.e.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(forged)));
    assert!(timeouts(&mut r).is_empty());
}

/// The HighQC is the lock that is durable here, not one in memory only.
#[test]
fn a_timeout_for_a_view_behind_carries_the_durable_lock() {
    let mut r = gave_up_now(false);
    let in_memory = prepare_qc(&r.e, &r.sks, &r.vs, LOCK + 5, B256::repeat_byte(0x15));
    assert!(r.e.adopt_qc(&in_memory));
    assert_eq!((r.e.locked_qc().view, r.e.persistable_lock().view), (LOCK + 5, LOCK));
    behind(&mut r, ENTRY, 1);
    assert_eq!(views(&timeouts(&mut r)), vec![(ENTRY, LOCK)]);
}

/// What a healthy member does for late Timeouts is what it did before: its own
/// last Timeout to each sender, its certificate to who asks, and nothing new
/// signed or noted.
#[test]
fn a_healthy_member_answers_late_timeouts_as_before() {
    let (mut e, sks, vs, mut rx) = super::profile1_tests::engine(0, true, VoteRules::PROFILE1);
    e.advance_to_view(ENTRY).expect("entered");
    let qc = prepare_qc(&e, &sks, &vs, ENTRY, B256::repeat_byte(0x21));
    e.adopt_qc_by(&qc, crate::QcCarrier::AboveView).expect("entered");
    e.on_timeout().expect("the timer");
    let _ = outputs(&mut rx);
    let marks = (e.round_state.last_voted_view(), e.round_state.last_commit_voted_view());
    for _ in 0..3 {
        for sender in 1..4u32 {
            for view in [ENTRY, ENTRY - 1] {
                e.process_event(timeout(&e, &sks, view, sender, QuorumCertificate::genesis())).expect("a late timeout");
            }
        }
    }
    let sent = outputs(&mut rx);
    assert_eq!(sent.len(), 3, "one answer to each sender, no broadcast: {sent:?}");
    for (output, sender) in sent.iter().zip(1..4u32) {
        let EngineOutput::SendToValidator(to, ConsensusMessage::Timeout(t)) = output else { panic!("{output:?}") };
        assert_eq!((*to, t.view, t.high_qc.view), (sender, NOW, ENTRY));
    }
    assert_eq!(replied(&e, ENTRY), Some(bytes(&EntryCertificate::Qc(qc))));
    assert!(e.entry.views_behind.is_empty());
    assert_eq!((e.round_state.last_voted_view(), e.round_state.last_commit_voted_view()), marks);
}

/// A certificate this node may send comes first where it is enough.
#[test]
fn a_certificate_that_may_be_sent_comes_first() {
    let mut r = gave_up_now(false);
    let low = r.e.locked_qc().clone();
    r.e.high_tc = Some(tc_with(&r.e, &r.sks, &r.vs, &low));
    behind(&mut r, ENTRY, 1);
    assert!(timeouts(&mut r).is_empty(), "the TC of that view takes its members on");
}

/// The receiver's side of ruling 52 (e): a Timeout for the view this node is
/// in counts beside one for a higher view of the same sender, whichever
/// arrives first, and the higher one still counts for the join certificate.
#[test]
fn a_timeout_for_this_view_counts_beside_a_higher_one_of_its_sender() {
    for higher_first in [false, true] {
        let (mut e, sks, _vs, _rx) = super::profile1_tests::engine(0, true, VoteRules::PROFILE1);
        e.advance_to_view(5).expect("view 5");
        let order = if higher_first { [7, 5] } else { [5, 7] };
        for view in order {
            e.process_event(timeout(&e, &sks, view, 1, QuorumCertificate::genesis())).expect("a timeout");
        }
        assert_eq!(e.current_view(), 5, "higher first {higher_first}");
        let counted = e.timeout_collector.as_ref().expect("a collector");
        assert_eq!((counted.view(), counted.timeout_count()), (5, 1), "higher first {higher_first}");
        // One more sender ahead makes f + 1 of them: joined by both.
        e.process_event(timeout(&e, &sks, 6, 2, QuorumCertificate::genesis())).expect("a timeout");
        assert_eq!(e.current_view(), 6, "higher first {higher_first}");
        let Some(EntryCertificate::Jc(jc)) = e.journalled_entry() else { panic!("a join certificate") };
        assert_eq!(jc.entries, vec![(1, 7), (2, 6)], "higher first {higher_first}");
    }
}

/// A sender counts for a join with the highest view it reported, though a
/// lower one of it arrives after that: such a sender has not gone back.
#[test]
fn a_lower_timeout_after_a_higher_one_does_not_lower_the_join() {
    let (mut e, sks, _vs, _rx) = super::profile1_tests::engine(0, true, VoteRules::PROFILE1);
    e.advance_to_view(4).expect("view 4");
    for view in [7, 5] {
        e.process_event(timeout(&e, &sks, view, 1, QuorumCertificate::genesis())).expect("a timeout");
        assert_eq!(e.current_view(), 4, "one sender is no join");
    }
    e.process_event(timeout(&e, &sks, 6, 2, QuorumCertificate::genesis())).expect("a timeout");
    assert_eq!(e.current_view(), 6, "7 and 6, not 5 and 6");
    let Some(EntryCertificate::Jc(jc)) = e.journalled_entry() else { panic!("a join certificate") };
    assert_eq!(jc.entries, vec![(1, 7), (2, 6)]);
}

/// A held TC whose own step ends at or below `w` and whose HighQC is of exactly
/// `w` moves no member out of `w` (`view_cert/1` R2, R4), so it does not take
/// the place of this member's Timeout for `w`. The HighQC is above the lock and
/// the TC is not withheld: its QC is a commit QC, or its block is proven.
#[test]
fn a_tc_that_only_raises_the_lock_does_not_replace_the_timeout() {
    for (committed, asked_first) in [(true, false), (false, false), (true, true), (false, true)] {
        let mut r = restarted(0, true);
        let block = B256::repeat_byte(0x20);
        let qc = if committed {
            let message = r.e.signing_profile.commit_message(ENTRY, block, B256::ZERO);
            let mut votes = VoteCollector::new(ENTRY, block, r.vs.len());
            for i in 0..3u32 {
                votes.add_vote(i, r.e.signing_profile.sign(&r.sks[i as usize], &message)).expect("a vote");
            }
            votes.build_qc_with_profile_message(&r.vs, &message, r.e.signing_profile).expect("a commit QC")
        } else {
            prepare_qc(&r.e, &r.sks, &r.vs, ENTRY, block)
        };
        let message = r.e.signing_profile.timeout_message(15);
        let mut collector = TimeoutCollector::new(15, r.vs.len());
        for i in 0..3u32 {
            collector.add_timeout(i, r.e.signing_profile.sign(&r.sks[i as usize], &message), qc.clone()).expect("a timeout");
        }
        let tc = collector.build_tc_with_profile(&r.vs, r.e.signing_profile).expect("a TC");
        r.e.forget_journalled_entry();
        r.e.restore_entry_certificates_with_domains([(EntryCertificate::Tc(tc), QcDomain::Unknown)]);
        r.e.release_withheld_entry(block);
        assert!(!r.e.withheld_entry(), "committed {committed}");
        assert_eq!(r.e.locked_qc().view, LOCK);
        assert!(r.e.view_cert_reply(ENTRY).is_some(), "there is a reply");
        // Asked before its own Timeout, the wish stands until that one; it is
        // looked at again then and must not be dropped.
        if asked_first {
            behind(&mut r, ENTRY, 1);
        }
        r.e.on_timeout().expect("the timer");
        if !asked_first {
            behind(&mut r, ENTRY, 1);
        }
        assert_eq!(views(&timeouts(&mut r)), vec![(NOW, LOCK), (ENTRY, LOCK)], "committed {committed}, asked first {asked_first}");
        // One view lower the HighQC does lead out: the certificate is the answer.
        behind(&mut r, ENTRY - 1, 2);
        assert!(timeouts(&mut r).is_empty(), "committed {committed}");
    }
}
