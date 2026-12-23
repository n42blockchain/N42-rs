// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM48 step 2 (`AM48-FINAL-lock-below-view.md` 1.2, 1.3, 1.6, 1.7, F8):
//! QC adoption never leaves the lock above the view, a TC enters
//! `max(VAT, hqc + 1)`, `c` resets only on an entry won by a QC, and a
//! failed entry write changes nothing.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::profile1_tests::{follower_of, key, outputs, prepare_qc, proposal, timeout, Keys};
use super::v14_wire_tests::{commit_qc, tc};
use super::*;
use crate::{QcAdoption, QcCarrier, ValidatorInfo, VoteRules};
use alloy_primitives::Address;
use n42_h2_primitives::consensus::{Decide, NewView, PrepareQC, TimeoutCertificate};

/// A vote log whose view entries can be made to fail, and that keeps each
/// entry as `(view, certificate kind, c)`.
#[derive(Debug, Default)]
struct EntryLog {
    fail: AtomicBool,
    entries: Mutex<Vec<(u64, &'static str, u32)>>,
}

impl EntryLog {
    fn check(&self) -> ConsensusResult<()> {
        if self.fail.load(Ordering::Relaxed) {
            return Err(ConsensusError::VoteLogFsync("injected: entry write failed".into()));
        }
        Ok(())
    }

    fn last(&self) -> Option<(u64, &'static str, u32)> {
        self.entries.lock().expect("entries").last().copied()
    }

    fn entered(&self, view: u64) -> bool {
        self.entries.lock().expect("entries").iter().any(|(v, ..)| *v == view)
    }
}

impl VoteLogWriter for EntryLog {
    fn record_vote(&self, _: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
    }
    fn record_commit_vote(&self, _: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
    }
    fn record_view_with_timeouts(&self, view: u64, c: u32) -> ConsensusResult<()> {
        self.check()?;
        self.entries.lock().expect("entries").push((view, "view", c));
        Ok(())
    }
    fn record_view_entry_with_timeouts(
        &self,
        view: u64,
        entry: &EntryCertificate,
        _: QcDomain,
        c: u32,
    ) -> ConsensusResult<()> {
        self.check()?;
        self.entries.lock().expect("entries").push((view, entry.kind_name(), c));
        Ok(())
    }
}

/// Four validators (the profile-1 test keys); this engine is `me` with an
/// [`EntryLog`], H2-v4 signing, Profile-1 rules.
fn engine(me: u32) -> (ConsensusEngine, Keys, ValidatorSet, mpsc::Receiver<EngineOutput>, Arc<EntryLog>) {
    let sks: Keys = (0..4).map(|i| key(0x90 + i as u8)).collect();
    let infos: Vec<_> = sks
        .iter()
        .enumerate()
        .map(|(i, sk)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: sk.public_key(), p2p_peer_id: None })
        .collect();
    let vs = ValidatorSet::new(&infos, 1);
    let (tx, rx) = mpsc::channel(4096);
    let log = Arc::new(EntryLog::default());
    let mut e = ConsensusEngine::with_epoch_manager_and_vote_log(
        me,
        sks[me as usize].clone(),
        EpochManager::new(vs.clone()),
        60_000,
        120_000,
        tx,
        log.clone(),
    );
    e.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) });
    e.set_vote_rules(VoteRules::PROFILE1);
    (e, sks, vs, rx, log)
}

/// An engine at `view` whose own timer has fired there once (`c = 1`).
fn at_view_timed_out(me: u32, view: u64) -> (ConsensusEngine, Keys, ValidatorSet, mpsc::Receiver<EngineOutput>, Arc<EntryLog>) {
    let (mut e, sks, vs, mut rx, log) = engine(me);
    e.advance_to_view(view).expect("the view");
    e.on_timeout().expect("the timer");
    assert_eq!(e.consecutive_timeouts(), 1);
    let _ = outputs(&mut rx);
    (e, sks, vs, rx, log)
}

/// A validator other than `me` that sends a Timeout.
fn other(me: u32, nth: usize) -> u32 {
    (0..4u32).filter(|i| *i != me).nth(nth).expect("a sender")
}

fn qc(e: &ConsensusEngine, sks: &Keys, vs: &ValidatorSet, view: u64) -> QuorumCertificate {
    prepare_qc(e, sks, vs, view, B256::repeat_byte(view as u8))
}

fn state(e: &ConsensusEngine) -> (u64, u64, u32) {
    (e.current_view(), e.locked_qc().view, e.consecutive_timeouts())
}

fn timeouts_sent(out: &[EngineOutput], view: u64) -> usize {
    out.iter()
        .filter(|o| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(t)) if t.view == view))
        .count()
}

// ---------------------------------------------------------------------------
// 1.2: q < V, q == V, q > V
// ---------------------------------------------------------------------------

/// 1.2 `q.view < V`: raised in place, from a current-view Timeout and from
/// a late one; the view and `c` stay.
#[test]
fn am48_1_2_a_qc_below_the_view_raises_the_lock_in_place() {
    let (mut e, sks, vs, _rx, _log) = at_view_timed_out(0, 6);
    let q3 = qc(&e, &sks, &vs, 3);
    e.process_event(timeout(&e, &sks, 6, other(0, 0), q3)).expect("a current-view Timeout");
    assert_eq!(state(&e), (6, 3, 1), "in place: view and c kept");
    let q4 = qc(&e, &sks, &vs, 4);
    e.process_event(timeout(&e, &sks, 2, other(0, 1), q4)).expect("a late Timeout");
    assert_eq!(state(&e), (6, 4, 1), "a late carrier: in place");
    let q5 = qc(&e, &sks, &vs, 5);
    assert_eq!(e.adopt_qc_by(&q5, QcCarrier::AboveView).expect("adopt"), QcAdoption::RaisedInPlace);
    assert_eq!(state(&e), (6, 5, 1), "below the view the carrier does not matter");
}

/// 1.2 `q.view == V`: in place on a carrier at or below the view (a
/// current-view Timeout); a higher-view carrier (a Timeout of V+1) or a
/// Decide takes the node to V+1, and that entry is won by a QC (c reset).
#[test]
fn am48_1_2_a_qc_at_the_view_moves_only_on_a_higher_carrier() {
    let (mut e, sks, vs, _rx, _log) = at_view_timed_out(0, 6);
    let q6 = qc(&e, &sks, &vs, 6);
    e.process_event(timeout(&e, &sks, 6, other(0, 0), q6)).expect("a current-view Timeout");
    assert_eq!(state(&e), (6, 6, 1), "L == V is allowed (1.1); no view move");

    let (mut e, sks, vs, _rx, log2) = at_view_timed_out(0, 6);
    let q6 = qc(&e, &sks, &vs, 6);
    e.process_event(timeout(&e, &sks, 7, other(0, 0), q6)).expect("a Timeout of V+1");
    assert_eq!(state(&e), (7, 6, 0), "a higher-view carrier: V+1, c reset");
    assert_eq!(log2.last(), Some((7, "QC", 0)), "journalled by the QC with c = 0");

    // A Decide(V): commit-domain, enters V+1 (no CommitVote).
    let (mut e, sks, vs, mut rx, _log3) = at_view_timed_out(0, 6);
    let c6 = commit_qc(&e, &sks, &vs, 6, B256::repeat_byte(0x66), B256::ZERO);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
        view: 6,
        block_hash: B256::repeat_byte(0x66),
        commit_qc: c6,
        validator_changes_hash: B256::ZERO,
    })))
    .expect("the Decide");
    assert_eq!(state(&e), (7, 6, 0));
    let commit_votes =
        outputs(&mut rx).iter().filter(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::CommitVote(_)))).count();
    assert_eq!(commit_votes, 0, "a commit-domain QC(V) casts no CommitVote");
}

/// 1.2 `q.view > V`: the node enters `q.view + 1` from a current-view
/// Timeout, a late Timeout, a stale NewView's TC and a Decide above the
/// view; the lock follows the entry and `c` resets.
#[test]
fn am48_1_2_a_qc_above_the_view_enters_the_view_after_it() {
    // A current-view Timeout carrying QC(9) at view 6.
    let (mut e, sks, vs, _rx, log) = at_view_timed_out(0, 6);
    let q9 = qc(&e, &sks, &vs, 9);
    e.process_event(timeout(&e, &sks, 6, other(0, 0), q9)).expect("the Timeout");
    assert_eq!(state(&e), (10, 9, 0));
    assert_eq!(log.last(), Some((10, "QC", 0)));

    // A late Timeout (view 3) a relay attached QC(9) to.
    let (mut e, sks, vs, _rx, _log) = at_view_timed_out(0, 6);
    let q9 = qc(&e, &sks, &vs, 9);
    e.process_event(timeout(&e, &sks, 3, other(0, 0), q9)).expect("the late Timeout");
    assert_eq!(state(&e), (10, 9, 0), "a late carrier with a QC above the view still enters");

    // A Timeout whose own signature fails: nothing of it is used.
    let (mut e, sks, vs, _rx, _log) = at_view_timed_out(0, 6);
    let q9 = qc(&e, &sks, &vs, 9);
    let ConsensusEvent::Message(ConsensusMessage::Timeout(mut bad)) = timeout(&e, &sks, 6, other(0, 0), q9) else {
        unreachable!("a Timeout")
    };
    bad.signature = e.signing_profile.sign(&sks[0], b"not the timeout message");
    assert!(e.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(bad))).is_err(), "the Timeout is refused");
    assert_eq!(state(&e), (6, 0, 1), "nor is its QC");

    // A Decide for a view above the current one: committed, the lock follows
    // the entry of the view after it.
    let (mut e, sks, vs, _rx, _log) = at_view_timed_out(0, 6);
    let c9 = commit_qc(&e, &sks, &vs, 9, B256::repeat_byte(0x99), B256::ZERO);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
        view: 9,
        block_hash: B256::repeat_byte(0x99),
        commit_qc: c9,
        validator_changes_hash: B256::ZERO,
    })))
    .expect("the Decide");
    assert_eq!(state(&e), (10, 9, 0));
    assert_eq!(e.last_committed_qc().view, 9);
}

/// F8: a failed entry write keeps the node in V with L and c unchanged, on
/// every road that enters by a QC (a carried QC, a TC won by its HighQC, a
/// Decide above the view, the fetched-QC and CP1 road).
#[test]
fn am48_f8_a_failed_entry_write_changes_nothing() {
    // A Timeout carrying QC(9) at view 6.
    let (mut e, sks, vs, _rx, log) = at_view_timed_out(0, 6);
    let q9 = qc(&e, &sks, &vs, 9);
    log.fail.store(true, Ordering::Relaxed);
    assert!(e.process_event(timeout(&e, &sks, 6, other(0, 0), q9.clone())).is_err(), "the write failed");
    assert_eq!(state(&e), (6, 0, 1), "view, lock and c unchanged");
    // The next carrier retries, and succeeds once the disk is back.
    log.fail.store(false, Ordering::Relaxed);
    e.process_event(timeout(&e, &sks, 6, other(0, 1), q9)).expect("the retry");
    assert_eq!(state(&e), (10, 9, 0));

    // A TC won by its HighQC.
    let (mut e, sks, vs, _rx, log) = at_view_timed_out(0, 6);
    let tc8 = tc(&e, &sks, 8, qc(&e, &sks, &vs, 9));
    log.fail.store(true, Ordering::Relaxed);
    assert!(e.adopt_embedded_tc(&tc8).is_err());
    assert_eq!(state(&e), (6, 0, 1));

    // A Decide above the view: the commit is recorded, the lock is not.
    let (mut e, sks, vs, _rx, log) = at_view_timed_out(0, 6);
    let c9 = commit_qc(&e, &sks, &vs, 9, B256::repeat_byte(0x99), B256::ZERO);
    log.fail.store(true, Ordering::Relaxed);
    let decided = e.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
        view: 9,
        block_hash: B256::repeat_byte(0x99),
        commit_qc: c9,
        validator_changes_hash: B256::ZERO,
    })));
    assert!(decided.is_err());
    assert_eq!((e.current_view(), e.locked_qc().view), (6, 0), "no lock above the view");

    // The fetched / CP1 road.
    let (mut e, sks, vs, _rx, log) = at_view_timed_out(0, 6);
    let q9 = qc(&e, &sks, &vs, 9);
    log.fail.store(true, Ordering::Relaxed);
    assert!(e.adopt_verified_qc_and_enter(&q9, None).is_err());
    assert_eq!(state(&e), (6, 0, 1));
}

/// A range pull holds QCs above the view instead of locking on them, and
/// enters by the highest when it ends (`enter_after_lock`).
#[test]
fn am48_1_2_a_pull_holds_qcs_above_the_view_until_it_ends() {
    let (mut e, sks, vs, _rx, _log) = at_view_timed_out(0, 6);
    assert!(e.adopt_verified_qc(&qc(&e, &sks, &vs, 4)), "below the view: in place");
    assert!(e.adopt_verified_qc(&qc(&e, &sks, &vs, 8)), "above: held");
    assert!(e.adopt_verified_qc(&qc(&e, &sks, &vs, 11)), "a higher one replaces it");
    assert!(!e.adopt_verified_qc(&qc(&e, &sks, &vs, 9)), "a lower one is not taken");
    assert_eq!(state(&e), (6, 4, 1), "the lock stays at or below the view during the pull");
    assert!(e.enter_after_lock().expect("the pull's end"));
    assert_eq!(state(&e), (12, 11, 0));
}

// ---------------------------------------------------------------------------
// 1.3: the TC entry target and certificate; 1.6 c
// ---------------------------------------------------------------------------

/// 1.3 `T = max(VAT, hqc + 1)` under A22 rotate-on-timeout (tenure 8):
/// HighQC below, at and above tc.view inside the window enters VAT; `hqc +
/// 1 == VAT` is a tie (the TC's); `hqc + 1 > VAT` is the QC's.
#[test]
fn am48_1_3_the_tc_entry_target() {
    let (mut e, sks, vs, ..) = engine(0);
    e.set_leader_tenure(8);
    e.set_rotate_on_timeout(Some(0), 0);
    let vat = e.view_after_tc(10);
    assert_eq!(vat, 16, "A22: the next tenure window");
    for (hqc, expected) in [(0, (16, false)), (9, (16, false)), (10, (16, false)), (12, (16, false)), (15, (16, false)), (16, (17, true)), (20, (21, true))] {
        let t = tc(&e, &sks, 10, if hqc == 0 { QuorumCertificate::genesis() } else { qc(&e, &sks, &vs, hqc) });
        assert_eq!(e.tc_entry_target(&t), expected, "hqc {hqc}");
    }
}

/// 1.3 certificate choice and 1.6: a TC whose HighQC wins strictly enters
/// `hqc + 1` by the QC and resets c; on a tie it enters VAT by the TC and
/// keeps c; below it, VAT by the TC, c kept, the lock raised in place.
#[test]
fn am48_1_3_and_1_6_the_certificate_and_c() {
    // hqc + 1 > VAT: the QC's entry.
    let (mut e, sks, vs, _rx, log) = at_view_timed_out(0, 6);
    let t = tc(&e, &sks, 8, qc(&e, &sks, &vs, 10));
    assert!(e.adopt_embedded_tc(&t).expect("the TC"));
    assert_eq!(state(&e), (11, 10, 0), "max(VAT 9, hqc + 1 11), c reset");
    assert_eq!(log.last(), Some((11, "QC", 0)));
    assert_eq!(e.high_tc.as_ref().map(|t| t.view), Some(8), "still the highest TC");

    // hqc + 1 == VAT: the tie is the TC's (1.6, n42-26's strict `>`).
    let (mut e, sks, vs, _rx, log) = at_view_timed_out(0, 6);
    let t = tc(&e, &sks, 8, qc(&e, &sks, &vs, 8));
    assert!(e.adopt_embedded_tc(&t).expect("the TC"));
    assert_eq!(state(&e), (9, 8, 1), "VAT by the TC, c kept, lock == V - 1");
    assert_eq!(log.last(), Some((9, "TC", 1)));

    // HighQC below the view: VAT by the TC, the lock raised in place.
    let (mut e, sks, vs, _rx, log) = at_view_timed_out(0, 6);
    let t = tc(&e, &sks, 8, qc(&e, &sks, &vs, 4));
    assert!(e.adopt_embedded_tc(&t).expect("the TC"));
    assert_eq!(state(&e), (9, 4, 1));
    assert_eq!(log.last(), Some((9, "TC", 1)));
}

/// 1.3: a stale TC (VAT <= V) moves no view by itself; its HighQC is a 1.2
/// source: at the view in place, above it the node enters `hqc + 1`.
#[test]
fn am48_1_3_a_stale_tc_s_high_qc_is_a_1_2_source() {
    let (mut e, sks, vs, _rx, _log) = at_view_timed_out(0, 6);
    let t = tc(&e, &sks, 4, qc(&e, &sks, &vs, 6));
    assert!(!e.adopt_embedded_tc(&t).expect("the TC"));
    assert_eq!(state(&e), (6, 6, 1), "hqc == V: in place, no view move");

    let (mut e, sks, vs, _rx, _log) = at_view_timed_out(0, 6);
    let t = tc(&e, &sks, 4, qc(&e, &sks, &vs, 8));
    assert!(e.adopt_embedded_tc(&t).expect("the TC"));
    assert_eq!(state(&e), (9, 8, 0), "hqc > V: hqc + 1 by the QC");
}

/// 1.3: the leader of VAT that forms a TC won by its HighQC enters `hqc +
/// 1` and still sends NewView(VAT), after that entry is journalled; a
/// receiver of the NewView enters `max(VAT, hqc + 1)` too.
#[test]
fn am48_1_3_the_vat_leader_still_sends_new_view_when_the_qc_wins() {
    let (probe, ..) = engine(0);
    let view = 6u64;
    let vat = probe.view_after_tc(view);
    let me = probe.leader_index_for_view(vat);
    let (mut e, sks, vs, mut rx, log) = engine(me);
    e.advance_to_view(view).expect("the view");
    // Its own Timeout first (so the f+1 join does not fire), one on
    // genesis, then the quorum's third with QC(7) >= VAT.
    e.on_timeout().expect("the timer");
    let _ = outputs(&mut rx);
    let q7 = qc(&e, &sks, &vs, 7);
    e.process_event(timeout(&e, &sks, view, other(me, 0), QuorumCertificate::genesis())).expect("2");
    e.process_event(timeout(&e, &sks, view, other(me, 1), q7)).expect("3: the TC");
    assert_eq!((e.current_view(), e.locked_qc().view), (8, 7), "T = hqc + 1 = 8 > VAT = 7");
    assert_eq!(log.last(), Some((8, "QC", 0)));
    let out = outputs(&mut rx);
    let nv = out
        .iter()
        .find_map(|o| match o {
            EngineOutput::BroadcastMessage(ConsensusMessage::NewView(nv)) => Some(nv.clone()),
            _ => None,
        })
        .expect("NewView(VAT) still sent");
    assert_eq!(nv.view, vat);
    assert_eq!(nv.timeout_cert.high_qc.view, 7);

    // A receiver behind it: the NewView takes it to max(VAT, hqc + 1).
    let receiver = (0..4u32).find(|i| *i != me).expect("a receiver");
    let (mut r, _sks, _vs, _rrx, _log) = engine(receiver);
    r.advance_to_view(view).expect("the view");
    r.process_event(ConsensusEvent::Message(ConsensusMessage::NewView(NewView { ..nv }))).expect("the NewView");
    assert_eq!(state(&r), (8, 7, 0));
}

// ---------------------------------------------------------------------------
// 1.7: a weak join that ends above its target
// ---------------------------------------------------------------------------

/// 1.7: f+1 Timeouts above view 6 join the (f+1)-th highest view, 9, and
/// time it out at once (control); when the Timeout that completes the join carries QC(10),
/// the join would end above its target: a QC entry into 11, no immediate
/// timeout, c reset.
#[test]
fn am48_1_7_a_join_ending_above_its_target_is_a_qc_entry() {
    // Control: the join's QC is below the target (views 9 and 10: the
    // target is 9, and no TC of 9 forms).
    let (mut e, sks, vs, mut rx, _log) = at_view_timed_out(0, 6);
    let q7 = qc(&e, &sks, &vs, 7);
    e.process_event(timeout(&e, &sks, 9, other(0, 0), QuorumCertificate::genesis())).expect("1");
    e.process_event(timeout(&e, &sks, 10, other(0, 1), q7)).expect("2: the join");
    assert_eq!(state(&e), (9, 7, 2), "joined 9, lock raised in place, timed out at once (c + 1)");
    assert_eq!(timeouts_sent(&outputs(&mut rx), 9), 1);

    // The QC ends it above the target.
    let (mut e, sks, vs, mut rx, log) = at_view_timed_out(0, 6);
    let q10 = qc(&e, &sks, &vs, 10);
    e.process_event(timeout(&e, &sks, 9, other(0, 0), QuorumCertificate::genesis())).expect("1");
    e.process_event(timeout(&e, &sks, 9, other(0, 1), q10)).expect("2");
    assert_eq!(state(&e), (11, 10, 0), "a QC entry: hqc + 1, c reset");
    assert_eq!(log.last(), Some((11, "QC", 0)));
    // The 1.7 branch itself: the join to 9 never happens (without it the
    // node would journal a JC entry of 9 first, then jump on).
    assert!(!log.entered(9), "no entry of the join target");
    assert_eq!(log.entries.lock().expect("entries").iter().filter(|(v, ..)| *v > 6).count(), 1, "one entry: 11");
    assert_eq!(e.round_state.phase(), Phase::WaitingForProposal, "not timed out");
    let out = outputs(&mut rx);
    assert_eq!(timeouts_sent(&out, 11) + timeouts_sent(&out, 9), 0, "no immediate Timeout");
}

/// 1.1 across every road above: the lock never ends above the view.
#[test]
fn am48_1_1_no_road_leaves_the_lock_above_the_view() {
    let (mut e, sks, vs, _rx, _log) = at_view_timed_out(0, 6);
    for (view, high) in [(6u64, 12u64), (3, 14), (9, 20), (20, 25)] {
        let q = qc(&e, &sks, &vs, high);
        let _ = e.process_event(timeout(&e, &sks, view, other(0, (high % 3) as usize), q));
        assert!(e.locked_qc().view <= e.current_view(), "L {} <= V {}", e.locked_qc().view, e.current_view());
    }
}

// ---------------------------------------------------------------------------
// Review of a4881a706: the remaining roads
// ---------------------------------------------------------------------------

/// A future Timeout whose own signature fails (finding 1): its QC is not
/// used, be it of this view or of one above.
#[test]
fn am48_a_bad_signature_future_timeout_never_moves_the_node_on_qc_v() {
    fn bad(e: &ConsensusEngine, sks: &Keys, view: u64, high: QuorumCertificate) -> ConsensusEvent {
        let ConsensusEvent::Message(ConsensusMessage::Timeout(mut t)) = timeout(e, sks, view, other(0, 0), high) else {
            unreachable!("a Timeout")
        };
        t.signature = e.signing_profile.sign(&sks[0], b"not the timeout message");
        ConsensusEvent::Message(ConsensusMessage::Timeout(t))
    }
    let (mut e, sks, vs, _rx, log) = at_view_timed_out(0, 6);
    let q6 = qc(&e, &sks, &vs, 6);
    assert!(e.process_event(bad(&e, &sks, 7, q6)).is_err(), "refused");
    assert_eq!(state(&e), (6, 0, 1), "QC(V): no lock, no view move");
    assert!(!log.entered(7));

    let (mut e, sks, vs, _rx, _log) = at_view_timed_out(0, 6);
    let q9 = qc(&e, &sks, &vs, 9);
    assert!(e.process_event(bad(&e, &sks, 7, q9)).is_err(), "refused");
    assert_eq!(state(&e), (6, 0, 1), "nor a QC above the view");
}

/// A stale TC in a `view_cert/1` reply (finding 2, 1.3 and the section-6
/// vector): its HighQC is judged by the TC's own view: HighQC == V is raised
/// in place, no move; HighQC > V enters `hqc + 1`. A fresh TC still moves.
#[test]
fn am48_a_stale_tc_in_a_view_cert_reply_moves_only_by_a_qc_above_the_view() {
    use crate::protocol::view_cert::CertAdoption;
    use n42_h2_wire::view_cert::ViewCertReply;
    use n42_h2_wire::view_report::ViewReportCert;
    let reply = |t: &TimeoutCertificate| {
        let wire = crate::wire_bridge::tc_to_wire(t).expect("wire");
        ViewCertReply::new(&ViewReportCert::Tc(wire), B256::ZERO).expect("reply").encode()
    };

    let (mut e, sks, vs, _rx, _log) = at_view_timed_out(0, 6);
    let stale = tc(&e, &sks, 4, qc(&e, &sks, &vs, 6));
    assert_eq!(e.process_view_cert(&reply(&stale)).expect("no fault"), CertAdoption::NotAhead);
    assert_eq!(state(&e), (6, 6, 1), "HighQC == V: in place, no move");

    let (mut e, sks, vs, _rx, _log) = at_view_timed_out(0, 6);
    let stale = tc(&e, &sks, 4, qc(&e, &sks, &vs, 8));
    assert_eq!(e.process_view_cert(&reply(&stale)).expect("no fault"), CertAdoption::Entered);
    assert_eq!(state(&e), (9, 8, 0), "HighQC > V: hqc + 1 by the QC");

    let (mut e, sks, vs, _rx, _log) = at_view_timed_out(0, 6);
    let fresh = tc(&e, &sks, 6, qc(&e, &sks, &vs, 5));
    assert_eq!(e.process_view_cert(&reply(&fresh)).expect("no fault"), CertAdoption::Entered);
    assert_eq!(state(&e), (7, 5, 1), "a fresh TC: VAT by the TC, c kept");
}

/// A view report's QC (1.2): below the view in place; at the view the node
/// enters V + 1 (a reply, not a message for a view <= V); above it, q + 1.
#[test]
fn am48_a_view_report_qc_follows_1_2() {
    let (mut responder, sks, vs, _rrx, _rlog) = engine(1);
    let q12 = qc(&responder, &sks, &vs, 12);
    responder.advance_to_view(13).expect("view 13");
    assert!(responder.adopt_verified_qc(&q12));
    let nonce = B256::repeat_byte(0x48);
    let body = responder.view_report(nonce).expect("a report");
    for (view, expected, moved) in [(14u64, (14u64, 12u64, 1u32), false), (12, (13, 12, 0), true), (9, (13, 12, 0), true)] {
        let (mut e, _sks, _vs, _rx, _log) = at_view_timed_out(0, view);
        let counted = e.check_view_report(&body, nonce).expect("counts");
        assert_eq!(e.adopt_view_report(&counted).expect("adopt"), moved, "view {view}");
        assert_eq!(state(&e), expected, "view {view}");
    }
}

/// A stale NewView (nv.view <= V) whose TC carries a HighQC above the view
/// (1.3: a 1.2 source): the node enters `hqc + 1`.
#[test]
fn am48_a_stale_new_view_with_a_high_qc_above_the_view_enters_after_it() {
    let (mut e, sks, vs, _rx, _log) = at_view_timed_out(0, 6);
    let leader = e.leader_index_for_view(5);
    let nv = NewView {
        view: 5,
        timeout_cert: tc(&e, &sks, 4, qc(&e, &sks, &vs, 8)),
        leader,
        signature: e.signing_profile.sign(&sks[leader as usize], &e.signing_profile.new_view_message(5)),
    };
    e.process_event(ConsensusEvent::Message(ConsensusMessage::NewView(nv))).expect("the stale NewView");
    assert_eq!(state(&e), (9, 8, 0));
}

/// A current-view proposal whose piggybacked PrepareQC is above the view
/// (no honest leader sends one): the node enters `q + 1` and casts no vote
/// for the proposal of the view it left.
#[test]
fn am48_a_piggybacked_prepare_qc_above_the_view_enters_after_it() {
    let me = follower_of(&[6]);
    let (mut e, sks, vs, mut rx, _log) = engine(me);
    e.advance_to_view(6).expect("view 6");
    let _ = outputs(&mut rx);
    let block = B256::repeat_byte(0x61);
    let mut p = proposal(&e, &sks, 6, block, QuorumCertificate::genesis());
    p.prepare_qc = Some(qc(&e, &sks, &vs, 8));
    e.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(p))).expect("the proposal");
    assert_eq!(state(&e), (9, 8, 0));
    let votes = outputs(&mut rx)
        .iter()
        .filter(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::Vote(v)) if v.view == 6))
        .count();
    assert_eq!(votes, 0, "no vote in the view it left");
}

// ---------------------------------------------------------------------------
// Second review of a2665ad48: forged QCs, keyless carriers (F1), Decide (F2)
// ---------------------------------------------------------------------------

/// A QC whose aggregate signature does not match it: signed over another
/// block, then relabelled.
fn forged(e: &ConsensusEngine, sks: &Keys, vs: &ValidatorSet, view: u64) -> QuorumCertificate {
    let mut q = prepare_qc(e, sks, vs, view, B256::repeat_byte(0xEE));
    q.block_hash = B256::repeat_byte(view as u8);
    q
}

/// A forged QC at or above the view is never adopted, whatever the carrier.
#[test]
fn am48_a_forged_qc_at_or_above_the_view_changes_nothing() {
    let (mut e, sks, vs, _rx, log) = at_view_timed_out(0, 6);
    for (view, carrier) in [(6u64, QcCarrier::AboveView), (6, QcCarrier::AtOrBelowView), (9, QcCarrier::AtOrBelowView), (9, QcCarrier::AboveView)] {
        let q = forged(&e, &sks, &vs, view);
        assert_eq!(e.adopt_qc_by(&q, carrier).expect("no local fault"), QcAdoption::Unverified, "{view} {carrier:?}");
        assert_eq!(state(&e), (6, 0, 1));
    }
    let q9 = forged(&e, &sks, &vs, 9);
    assert!(e.process_event(timeout(&e, &sks, 6, other(0, 0), q9)).is_err(), "refused");
    assert_eq!(state(&e), (6, 0, 1));
    assert!(!log.entered(7) && !log.entered(10));
}

/// F1: QC(V) wrapped in a higher-view carrier whose own authentication
/// fails (a Proposal with a garbage signature, a badly signed Timeout
/// beyond the window, a PrepareQC whose view is not its QC's) does not move
/// the node. A PrepareQC has no sender, so its QC is raised in place; a QC
/// beside a false signature is not used. A validly signed carrier still
/// moves it to V + 1 (control).
#[test]
fn am48_f1_a_keyless_carrier_never_moves_the_node_on_qc_v() {
    let me = follower_of(&[6, 7]);
    let garbage = |e: &ConsensusEngine, sks: &Keys| e.signing_profile.sign(&sks[me as usize], b"garbage");

    // (a) Proposal(7, justify QC(6)), garbage signature.
    let (mut e, sks, vs, _rx, log) = at_view_timed_out(me, 6);
    let mut p = proposal(&e, &sks, 7, B256::repeat_byte(0x71), qc(&e, &sks, &vs, 6));
    p.signature = garbage(&e, &sks);
    let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(p)));
    assert_eq!(state(&e), (6, 0, 1), "(a) nothing changes");
    assert!(!log.entered(7));

    // (b) Timeout(66, hqc QC(6)), bad signature, beyond the window.
    let (mut e, sks, vs, _rx, log) = at_view_timed_out(me, 6);
    let ConsensusEvent::Message(ConsensusMessage::Timeout(mut t)) = timeout(&e, &sks, 66, other(me, 0), qc(&e, &sks, &vs, 6))
    else {
        unreachable!("a Timeout")
    };
    t.signature = garbage(&e, &sks);
    let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(t)));
    assert_eq!(state(&e), (6, 0, 1), "(b) nothing changes");
    assert!(!log.entered(7));

    // (c) PrepareQC{view 7, qc QC(6)}.
    let (mut e, sks, vs, _rx, log) = at_view_timed_out(me, 6);
    let q6 = qc(&e, &sks, &vs, 6);
    let pqc = PrepareQC { view: 7, block_hash: q6.block_hash, qc: q6 };
    let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(pqc)));
    assert_eq!(state(&e), (6, 6, 1), "(c) stays");
    assert!(!log.entered(7));

    // Controls: the same QC(6) in a validly signed Proposal(7) and Timeout(66).
    let (mut e, sks, vs, _rx, _log) = at_view_timed_out(me, 6);
    let p = proposal(&e, &sks, 7, B256::repeat_byte(0x71), qc(&e, &sks, &vs, 6));
    let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(p)));
    assert_eq!((e.current_view(), e.locked_qc().view), (7, 6), "a signed carrier moves it");
    let (mut e, sks, vs, _rx, _log) = at_view_timed_out(me, 6);
    let _ = e.process_event(timeout(&e, &sks, 66, other(me, 0), qc(&e, &sks, &vs, 6)));
    assert_eq!((e.current_view(), e.locked_qc().view), (7, 6), "a signed Timeout moves it");

    // Nor does a QC above the view beside a false signature.
    let (mut e, sks, vs, _rx, _log) = at_view_timed_out(me, 6);
    let mut p = proposal(&e, &sks, 7, B256::repeat_byte(0x72), qc(&e, &sks, &vs, 8));
    p.signature = garbage(&e, &sks);
    let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(p)));
    assert_eq!(state(&e), (6, 0, 1));
}

/// Every road on which a signed message hands over a certificate, at view 6
/// with the lock at genesis: a true QC beside a false signature changes
/// nothing and the message is reported as refused; beside the right
/// signature the same QC acts as before.
#[test]
fn a_certificate_is_used_only_beside_a_right_signature() {
    let me = follower_of(&[5, 6, 7]);
    type Build = fn(&ConsensusEngine, &Keys, &ValidatorSet) -> ConsensusMessage;
    fn a_timeout(e: &ConsensusEngine, sks: &Keys, vs: &ValidatorSet, view: u64, high: u64) -> ConsensusMessage {
        let ConsensusEvent::Message(message) = timeout(e, sks, view, other(e.my_index(), 0), qc(e, sks, vs, high)) else {
            unreachable!("a Timeout")
        };
        message
    }
    fn a_proposal(e: &ConsensusEngine, sks: &Keys, vs: &ValidatorSet, view: u64, justify: u64) -> ConsensusMessage {
        ConsensusMessage::Proposal(proposal(e, sks, view, B256::repeat_byte(0x73), qc(e, sks, vs, justify)))
    }
    fn a_new_view(e: &ConsensusEngine, sks: &Keys, vs: &ValidatorSet, high: u64) -> ConsensusMessage {
        let leader = e.leader_index_for_view(5);
        ConsensusMessage::NewView(NewView {
            view: 5,
            timeout_cert: tc(e, sks, 4, qc(e, sks, vs, high)),
            leader,
            signature: e.signing_profile.sign(&sks[leader as usize], &e.signing_profile.new_view_message(5)),
        })
    }
    // The road, the message, and (view, lock) with the right signature.
    let roads: [(&str, Build, (u64, u64)); 12] = [
        ("late Timeout, QC below the view", |e, k, v| a_timeout(e, k, v, 3, 5), (6, 5)),
        ("late Timeout, QC above the view", |e, k, v| a_timeout(e, k, v, 3, 9), (10, 9)),
        ("current Timeout", |e, k, v| a_timeout(e, k, v, 6, 5), (6, 5)),
        ("current Timeout, QC above the view", |e, k, v| a_timeout(e, k, v, 6, 9), (10, 9)),
        ("Timeout ahead, QC of the view", |e, k, v| a_timeout(e, k, v, 7, 6), (7, 6)),
        ("Timeout beyond the window", |e, k, v| a_timeout(e, k, v, 66, 9), (10, 9)),
        ("late NewView", |e, k, v| a_new_view(e, k, v, 5), (6, 5)),
        ("late NewView, QC above the view", |e, k, v| a_new_view(e, k, v, 8), (9, 8)),
        ("late Proposal", |e, k, v| a_proposal(e, k, v, 5, 4), (6, 4)),
        ("Proposal ahead", |e, k, v| a_proposal(e, k, v, 7, 6), (7, 6)),
        ("Proposal beyond the window", |e, k, v| a_proposal(e, k, v, 66, 9), (10, 9)),
        ("Proposal refused for its justify view", |e, k, v| a_proposal(e, k, v, 5, 9), (10, 9)),
    ];
    for (road, build, right) in roads {
        let (mut e, sks, vs, _rx, _log) = at_view_timed_out(me, 6);
        let mut message = build(&e, &sks, &vs);
        let _ = e.process_event(ConsensusEvent::Message(message.clone()));
        assert_eq!((e.current_view(), e.locked_qc().view), right, "{road}: the right signature");

        let (mut e, sks, _vs, _rx, log) = at_view_timed_out(me, 6);
        let entries = log.last();
        let garbage = e.signing_profile.sign(&sks[me as usize], b"garbage");
        match &mut message {
            ConsensusMessage::Timeout(t) => t.signature = garbage,
            ConsensusMessage::Proposal(p) => p.signature = garbage,
            ConsensusMessage::NewView(nv) => nv.signature = garbage,
            _ => unreachable!("a signed message with a certificate"),
        }
        assert!(e.process_event(ConsensusEvent::Message(message)).is_err(), "{road}: refused, and the caller is told");
        assert_eq!(state(&e), (6, 0, 1), "{road}: a false signature");
        assert_eq!(log.last(), entries, "{road}: nothing journalled");
    }
}

/// A late proposal's piggybacked PrepareQC takes the same look first.
#[test]
fn a_late_proposals_second_certificate_waits_for_the_signature_too() {
    let me = follower_of(&[5]);
    for right in [true, false] {
        let (mut e, sks, vs, _rx, _log) = at_view_timed_out(me, 6);
        let mut p = proposal(&e, &sks, 5, B256::repeat_byte(0x74), QuorumCertificate::genesis());
        p.prepare_qc = Some(qc(&e, &sks, &vs, 5));
        if !right {
            p.signature = e.signing_profile.sign(&sks[me as usize], b"garbage");
        }
        let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(p)));
        assert_eq!(state(&e), (6, if right { 5 } else { 0 }, 1), "right signature: {right}");
    }
}

/// A stale Timeout is answered once per member and view: one with a false
/// signature gets no answer and does not use the member's up.
#[test]
fn a_false_stale_timeout_does_not_use_up_the_members_answer() {
    let (mut e, sks, _vs, mut rx, _log) = at_view_timed_out(0, 6);
    let member = other(0, 0);
    let ConsensusEvent::Message(ConsensusMessage::Timeout(right)) = timeout(&e, &sks, 3, member, QuorumCertificate::genesis())
    else {
        unreachable!("a Timeout")
    };
    let mut bad = right.clone();
    bad.signature = e.signing_profile.sign(&sks[0], b"garbage");
    let answers = |rx: &mut mpsc::Receiver<EngineOutput>| {
        outputs(rx)
            .iter()
            .filter(|o| matches!(o, EngineOutput::SendToValidator(to, ConsensusMessage::Timeout(t)) if *to == member && t.view == 6))
            .count()
    };
    assert!(e.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(bad))).is_err(), "the caller is told");
    assert_eq!(answers(&mut rx), 0);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(right.clone()))).expect("the member's own");
    assert_eq!(answers(&mut rx), 1);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(right))).expect("again");
    assert_eq!(answers(&mut rx), 0, "once per member and view");
}

/// F2: after a Decide(9) whose entry write failed (C = 9 above the view), a
/// valid Decide(7) enters 8 by its own commit QC and locks on it.
#[test]
fn am48_f2_a_lower_decide_after_a_failed_higher_one_enters_by_its_own_qc() {
    let (mut e, sks, vs, _rx, log) = at_view_timed_out(0, 6);
    let decide = |e: &ConsensusEngine, view: u64| {
        let block = B256::repeat_byte(0x90 + view as u8);
        ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
            view,
            block_hash: block,
            commit_qc: commit_qc(e, &sks, &vs, view, block, B256::ZERO),
            validator_changes_hash: B256::ZERO,
        }))
    };
    log.fail.store(true, Ordering::Relaxed);
    assert!(e.process_event(decide(&e, 9)).is_err());
    assert_eq!((e.current_view(), e.locked_qc().view, e.last_committed_qc().view), (6, 0, 9));
    log.fail.store(false, Ordering::Relaxed);
    e.process_event(decide(&e, 7)).expect("Decide(7)");
    assert_eq!((e.current_view(), e.locked_qc().view), (8, 7));
    assert_eq!(e.journalled_enter(), 8, "journalled by QC(7), not by C(9)");
    assert_eq!(log.last().map(|(v, k, _)| (v, k)), Some((8, "QC")));
}

/// An engine restored (as a restart does) at `view` with `committed` as its
/// last committed QC; the lock is genesis.
fn restored_with_commit(view: u64, committed: QuorumCertificate) -> (ConsensusEngine, Keys, ValidatorSet, Arc<EntryLog>) {
    let (probe, sks, vs, _rx, _) = engine(0);
    let (tx, _rx) = mpsc::channel(4096);
    let log = Arc::new(EntryLog::default());
    let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
        0,
        sks[0].clone(),
        EpochManager::new(vs.clone()),
        60_000,
        120_000,
        tx,
        view,
        QuorumCertificate::genesis(),
        committed,
        0,
        0,
        0,
        log.clone(),
    );
    e.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) });
    e.set_vote_rules(VoteRules::PROFILE1);
    drop(probe);
    (e, sks, vs, log)
}

/// Whether `qc` is among the certificates `e` would offer a peer.
fn holds(e: &ConsensusEngine, qc: &QuorumCertificate) -> bool {
    e.held_certificates().iter().any(|cert| matches!(cert, EntryCertificate::Qc(held) if held == qc))
}

/// Committed-head follow-up 1: a restored commit QC that fails its load
/// check is absent -- not offered as a held certificate (what view-cert and
/// view-report replies choose from), not a trusted committed QC, not an
/// anchor without the check -- and above the restart view the repair still
/// refuses the start (`h2_validator` refuses any failing one before it). A
/// valid one is kept as before.
#[test]
fn a_restored_commit_qc_that_fails_its_check_is_absent() {
    let (probe, sks, vs, _rx, _) = engine(0);
    let block = B256::repeat_byte(6);
    let mut corrupt = commit_qc(&probe, &sks, &vs, 6, block, B256::ZERO);
    corrupt.view = 7; // the signature no longer matches
    let (mut e, _, _, log) = restored_with_commit(3, corrupt.clone());
    assert!(e.check_restored_commit().is_err());
    assert!(e.restored_commit_distrusted());
    assert_eq!(e.trusted_last_committed_qc(), None);
    assert!(!holds(&e, &corrupt), "never offered to a peer");
    let wire = crate::wire_bridge::qc_to_wire(&corrupt).expect("wire");
    assert!(!matches!(e.verify_sync_anchor_qc(&wire), SyncQcVerdict::Anchor(_)));
    assert!(e.repair_restart_view().is_err(), "above the view it still refuses the start (AM48 1.5b)");
    assert_eq!(e.current_view(), 3);
    assert!(!log.entered(8));

    let valid = commit_qc(&probe, &sks, &vs, 6, block, B256::ZERO);
    let (mut e, _, _, _) = restored_with_commit(3, valid.clone());
    assert!(e.check_restored_commit().is_ok());
    assert!(!e.restored_commit_distrusted());
    assert_eq!(e.trusted_last_committed_qc(), Some(&valid));
    assert!(holds(&e, &valid));
    assert!(e.repair_restart_view().expect("repaired").is_some(), "a valid QC above the view still moves it");
}
