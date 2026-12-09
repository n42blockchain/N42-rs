// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The engine's rule for a proposal whose justify QC view is not below its
//! own view (AM36 item 5 in the engine; n42-52 ruling, 2026-12-09, every
//! mode): a proposal for view `v` from the correct leader of `v`, justify
//! QC a VALID quorum QC (three of four real BLS signatures) with
//! `justify.view == v` or `> v`, is refused with
//! `JustifyViewNotBelowProposal` before any state change -- no lock move,
//! no view move (the future-view QC jump included), no buffering, no
//! vote-journal entry, no output, no vote -- and its QC is not adopted.
//!
//! Every case drives the real engine through `process_event` and inspects
//! every output and every journal write. The Profile-1 cases run with the
//! AM38 item 6 header-view gate both on and switched off
//! (`am38_item6_test_switch`), so they show the new check refuses on its
//! own; the other modes are a genesis without `n42Profile` (today's rules)
//! under gov5 signing, gov5 signing with `vote_before_import`, and native
//! signing. History: before the ruling a chain without `n42Profile` voted
//! for such a proposal at the current view (the 2026-12-09 finding,
//! `audit-notes/reviews/rs-proposal-justify-view-bound-2026-12-09.md`).

use std::sync::{Arc, Mutex};

use super::am38_item6_test_switch;
use super::profile1_tests::{engine, outputs, prepare_qc, proposal, timeout, Keys};
use super::*;
use crate::protocol::proposal::{RefusedProposalQc, REFUSED_PROPOSAL_QC_POLICY, REFUSED_PROPOSAL_QC_POLICY_OVERRIDE};
use crate::VoteRules;
use n42_h2_primitives::consensus::PrepareQC;

/// How the follower is configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    /// Profile 1 (`VoteRules::PROFILE1`), H2-v4 signing, AM38 item 6 on.
    Profile1,
    /// Profile 1 with the AM38 item 6 header-view gate switched off
    /// (test-only), to show the justify-view check refuses on its own.
    Profile1Item6Off,
    /// A genesis without `n42Profile` (today's rules), H2-v4 (gov5)
    /// signing: Round 1 gated on the import.
    TodayGov5,
    /// Today's rules under H2-v4 signing with `vote_before_import` (bench).
    TodayGov5VoteBeforeImport,
    /// Today's rules under native signing: optimistic vote.
    TodayNative,
}

pub(super) const ALL_MODES: [Mode; 5] =
    [Mode::Profile1, Mode::Profile1Item6Off, Mode::TodayGov5, Mode::TodayGov5VoteBeforeImport, Mode::TodayNative];

/// Where the follower stands when the proposal for `v` arrives.
#[derive(Clone, Copy, Debug)]
enum Start {
    /// `v` is the current view.
    Current,
    /// `v` is two views ahead, inside `FUTURE_VIEW_WINDOW`.
    FutureInWindow,
    /// `v` is beyond `FUTURE_VIEW_WINDOW`: reaching it needs a view jump.
    BeyondWindow,
}

/// What reached the follower before the proposal.
#[derive(Clone, Copy, Debug)]
enum Pre {
    Nothing,
    /// A Timeout of the follower's current view carrying the QC as high QC.
    TimeoutHighQc,
    /// A PrepareQC message carrying the QC.
    PrepareQc,
}

/// A vote journal that records every write it is asked for.
#[derive(Debug, Default)]
pub(super) struct Journal {
    ops: Mutex<Vec<String>>,
}

impl Journal {
    pub(super) fn len(&self) -> usize {
        self.ops.lock().expect("journal").len()
    }

    fn since(&self, from: usize) -> Vec<String> {
        self.ops.lock().expect("journal")[from..].to_vec()
    }

    fn push(&self, op: String) -> ConsensusResult<()> {
        self.ops.lock().expect("journal").push(op);
        Ok(())
    }
}

impl VoteLogWriter for Journal {
    fn record_vote(&self, view: u64, _locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        self.push(format!("vote@{view}"))
    }

    fn record_commit_vote(&self, view: u64, _locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        self.push(format!("commit_vote@{view}"))
    }

    fn record_timeout(&self, view: u64, _locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        self.push(format!("timeout@{view}"))
    }

    fn record_vote_floor(&self, floor: u64) -> ConsensusResult<()> {
        self.push(format!("floor@{floor}"))
    }

    fn record_view(&self, view: u64) -> ConsensusResult<()> {
        self.push(format!("view@{view}"))
    }
}

/// Everything a proposal could change, read off the engine.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Snapshot {
    view: u64,
    phase: String,
    lock_view: u64,
    lock_block: B256,
    last_voted_view: u64,
    last_commit_voted_view: u64,
    pending_proposal: bool,
    processed_proposal: Option<B256>,
    buffered: usize,
    proposal_trackers: String,
    journal: usize,
}

pub(super) fn snapshot(e: &ConsensusEngine, journal: &Journal) -> Snapshot {
    Snapshot {
        view: e.current_view(),
        phase: format!("{:?}", e.round_state.phase()),
        lock_view: e.round_state.locked_qc().view,
        lock_block: e.round_state.locked_qc().block_hash,
        last_voted_view: e.last_voted_view(),
        last_commit_voted_view: e.round_state.last_commit_voted_view(),
        pending_proposal: e.pending_proposal.is_some(),
        processed_proposal: e.processed_proposal,
        buffered: e.future_msg_buffer.len(),
        proposal_trackers: format!("{:?} {:?}", e.proposal_equivocation_tracker.keys().collect::<Vec<_>>(), e.late_proposals),
        journal: journal.len(),
    }
}

/// The engine for `mode`, with a recording journal. Item 6 is switched off
/// for [`Mode::Profile1Item6Off`] while the returned guard lives.
pub(super) fn engine_for(
    mode: Mode,
    me: u32,
) -> (ConsensusEngine, Keys, ValidatorSet, mpsc::Receiver<EngineOutput>, Arc<Journal>, Option<am38_item6_test_switch::Guard>) {
    let (h2, rules) = match mode {
        Mode::Profile1 | Mode::Profile1Item6Off => (true, VoteRules::PROFILE1),
        Mode::TodayGov5 | Mode::TodayGov5VoteBeforeImport => (true, VoteRules::TODAY),
        Mode::TodayNative => (false, VoteRules::TODAY),
    };
    let (mut e, sks, vs, rx) = engine(me, h2, rules);
    if mode == Mode::TodayGov5VoteBeforeImport {
        e.set_vote_before_import(true);
    }
    let journal = Arc::new(Journal::default());
    e.vote_log = journal.clone();
    let guard = (mode == Mode::Profile1Item6Off).then(am38_item6_test_switch::switch_off);
    (e, sks, vs, rx, journal, guard)
}

#[derive(Debug)]
struct Outcome {
    /// The proposal's `process_event` result (error text when refused).
    proposal_result: Result<(), String>,
    /// The import event's result, when one was sent.
    import_result: Option<Result<(), String>>,
    /// The engine just before the proposal and just after it (before the
    /// import report).
    before: Snapshot,
    after: Snapshot,
    /// What the proposal emitted, and what it wrote to the journal.
    proposal_outputs: Vec<String>,
    proposal_journal: Vec<String>,
    /// Round-1 votes for the proposed block over the proposal and the
    /// import (`SendToValidator` and `BroadcastMessage`).
    votes_for_block: usize,
    /// Any Round-1 vote of view `v`, whatever the block.
    votes_in_view: usize,
    /// Commit votes for the proposed block.
    commit_votes_for_block: usize,
    /// The R1 watermark after everything.
    last_voted_view: u64,
}

pub(super) fn kind(o: &EngineOutput) -> String {
    match o {
        EngineOutput::SendToValidator(to, m) => format!("SendToValidator({to},{})", msg_kind(m)),
        EngineOutput::BroadcastMessage(m) => format!("Broadcast({})", msg_kind(m)),
        other => {
            let s = format!("{other:?}");
            s.split(|c: char| c == '(' || c == ' ' || c == '{').next().unwrap_or("").to_string()
        }
    }
}

fn msg_kind(m: &ConsensusMessage) -> String {
    match m {
        ConsensusMessage::Proposal(p) => format!("Proposal@{}", p.view),
        ConsensusMessage::Vote(v) => format!("Vote@{}", v.view),
        ConsensusMessage::CommitVote(v) => format!("CommitVote@{}", v.view),
        ConsensusMessage::PrepareQC(q) => format!("PrepareQC@{}", q.view),
        ConsensusMessage::Timeout(t) => format!("Timeout@{}", t.view),
        ConsensusMessage::NewView(n) => format!("NewView@{}", n.view),
        ConsensusMessage::Decide(d) => format!("Decide@{}", d.view),
    }
}

pub(super) fn vote_of(o: &EngineOutput) -> Option<&n42_h2_primitives::consensus::Vote> {
    match o {
        EngineOutput::SendToValidator(_, ConsensusMessage::Vote(v)) | EngineOutput::BroadcastMessage(ConsensusMessage::Vote(v)) => {
            Some(v)
        }
        _ => None,
    }
}

fn commit_vote_of(o: &EngineOutput) -> Option<&n42_h2_primitives::consensus::CommitVote> {
    match o {
        EngineOutput::SendToValidator(_, ConsensusMessage::CommitVote(v))
        | EngineOutput::BroadcastMessage(ConsensusMessage::CommitVote(v)) => Some(v),
        _ => None,
    }
}

pub(super) const X: B256 = B256::repeat_byte(0xA1);
pub(super) const Y: B256 = B256::repeat_byte(0xA2);

/// The proposal view for `start`.
const fn view_for(start: Start) -> u64 {
    match start {
        Start::Current | Start::FutureInWindow => 6,
        Start::BeyondWindow => 1 + FUTURE_VIEW_WINDOW + 10,
    }
}

/// A validator that leads neither `a` nor `b`.
pub(super) fn follower_of_views(a: u64, b: u64) -> u32 {
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let la = probe.leader_index_for_view(a);
    let lb = probe.leader_index_for_view(b);
    (0..4).find(|i| *i != la && *i != lb).expect("a follower")
}

/// Runs one case. The justify QC's view is `qv` (any value, below `v` for
/// the controls). With `header`, the proposed block's header is known
/// (parent X; on profile 1 also its header view, as the service records it
/// there only) and its import is reported after the proposal.
fn run_at(mode: Mode, start: Start, qv: u64, pre: Pre, header: Option<u64>) -> Outcome {
    let v = view_for(start);
    let me = follower_of_views(v, qv);
    let (mut e, sks, vs, mut rx, journal, _item6_off) = engine_for(mode, me);
    match start {
        Start::Current => e.advance_to_view(v).expect("view v"),
        Start::FutureInWindow => e.advance_to_view(v - 2).expect("view v-2"),
        Start::BeyondWindow => {} // view 1
    }
    let qc = prepare_qc(&e, &sks, &vs, qv, X);
    assert!(qc.signers.count_ones() >= 3, "a quorum QC");
    let peer = (0..4u32).find(|i| *i != me).expect("a peer");
    match pre {
        Pre::Nothing => {}
        Pre::TimeoutHighQc => {
            let at = e.current_view();
            let _ = e.process_event(timeout(&e, &sks, at, peer, qc.clone()));
        }
        Pre::PrepareQc => {
            let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC {
                view: qv,
                block_hash: X,
                qc: qc.clone(),
            })));
        }
    }
    if let Some(header_view) = header {
        if matches!(mode, Mode::Profile1 | Mode::Profile1Item6Off) {
            e.remember_test_block(Y, X, header_view);
        } else {
            e.remember_parent(Y, X);
        }
    }
    let p = proposal(&e, &sks, v, Y, qc);
    assert_eq!(p.proposer, e.leader_index_for_view(v), "the correct leader of v");
    let _ = outputs(&mut rx);
    let before = snapshot(&e, &journal);
    let proposal_result =
        e.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(p))).map_err(|err| format!("{err:?}"));
    let after = snapshot(&e, &journal);
    let mut out = outputs(&mut rx);
    let proposal_outputs = out.iter().map(kind).collect();
    let proposal_journal = journal.since(before.journal);
    let import_result =
        header.map(|_| e.process_event(ConsensusEvent::BlockImported(Y)).map_err(|err| format!("{err:?}")));
    out.extend(outputs(&mut rx));
    Outcome {
        proposal_result,
        import_result,
        before,
        after,
        proposal_outputs,
        proposal_journal,
        votes_for_block: out.iter().filter_map(vote_of).filter(|vote| vote.block_hash == Y).count(),
        votes_in_view: out.iter().filter_map(vote_of).filter(|vote| vote.view == v).count(),
        commit_votes_for_block: out.iter().filter_map(commit_vote_of).filter(|cv| cv.block_hash == Y).count(),
        last_voted_view: e.last_voted_view(),
    }
}

fn run(mode: Mode, start: Start, qc_ahead: u64, pre: Pre, header: Option<u64>) -> Outcome {
    run_at(mode, start, view_for(start) + qc_ahead, pre, header)
}

/// The far QC: `justify.view = v + 40`, inside the window from v-2.
const FAR: u64 = 40;
const AHEADS: [u64; 3] = [0, 1, FAR];

/// The ruling under the CURRENT embedded-QC policy
/// (`REFUSED_PROPOSAL_QC_POLICY = Ignore`): refused with
/// `JustifyViewNotBelowProposal`, and the proposal changed nothing -- no view, lock, watermark, phase, pending or processed
/// proposal, buffer, equivocation record or journal entry, and no output;
/// the import report afterwards yields no vote either.
fn assert_rejected_no_effect(case: &str, o: &Outcome) {
    eprintln!("{case}: {o:?}");
    let err = o.proposal_result.as_ref().expect_err(case);
    assert!(err.starts_with("JustifyViewNotBelowProposal"), "{case}: {err}");
    assert_eq!(o.after, o.before, "{case}: the proposal changed engine state");
    assert!(o.proposal_outputs.is_empty(), "{case}: outputs {:?}", o.proposal_outputs);
    assert!(o.proposal_journal.is_empty(), "{case}: journal {:?}", o.proposal_journal);
    assert_eq!(o.votes_for_block, 0, "{case}: no Round-1 vote for the block");
    assert_eq!(o.votes_in_view, 0, "{case}: no Round-1 vote in view v");
    assert_eq!(o.commit_votes_for_block, 0, "{case}: no commit vote for the block");
    assert_eq!(o.last_voted_view, o.before.last_voted_view, "{case}: watermark untouched");
    assert!(o.import_result.as_ref().is_none_or(Result::is_ok), "{case}: the import report is taken");
}

/// Profile 1, v current, with the header-view gate on and off, header known
/// (any header view) or unknown, the QC seen first or not: refused by the
/// justify-view check, nothing changed.
#[test]
fn profile1_current_view_is_refused_by_the_justify_check_alone() {
    for mode in [Mode::Profile1, Mode::Profile1Item6Off] {
        for ahead in AHEADS {
            let v = view_for(Start::Current);
            for header in [None, Some(v), Some(v + ahead), Some(v + ahead + 1), Some(v - 1)] {
                for pre in [Pre::Nothing, Pre::TimeoutHighQc] {
                    let case = format!("{mode:?} current ahead={ahead} header={header:?} pre={pre:?}");
                    assert_rejected_no_effect(&case, &run(mode, Start::Current, ahead, pre, header));
                }
            }
        }
    }
}

/// The switch is a real mutation: with item 6 on, a proposal (justify
/// below v) whose header view is not after its justify is refused
/// `HeaderViewOutOfRange`; with it off the same proposal is taken and
/// voted on the import. So in the Profile1Item6Off cases above nothing but
/// the justify-view check refuses.
#[test]
fn the_item6_switch_turns_the_header_view_gate_off() {
    let v = view_for(Start::Current);
    let o = run_at(Mode::Profile1, Start::Current, v - 1, Pre::Nothing, Some(v - 1));
    let err = o.proposal_result.as_ref().expect_err("item 6 on");
    assert!(err.starts_with("HeaderViewOutOfRange"), "{err}");
    assert_eq!(o.votes_for_block, 0);

    let o = run_at(Mode::Profile1Item6Off, Start::Current, v - 1, Pre::Nothing, Some(v - 1));
    assert!(o.proposal_result.is_ok(), "{o:?}");
    assert_eq!(o.votes_for_block, 1, "item 6 off: voted on the import {o:?}");
    assert!(!am38_item6_test_switch::is_off(), "the guard restored the gate");
}

/// A genesis without `n42Profile` (today's rules), every signing mode, v
/// current: refused, nothing changed. Before the ruling the engine voted
/// here (gov5 signing after the import, `vote_before_import` and native
/// signing at once).
#[test]
fn today_rules_current_view_is_refused_with_no_effect() {
    for mode in [Mode::TodayGov5, Mode::TodayGov5VoteBeforeImport, Mode::TodayNative] {
        for ahead in AHEADS {
            for pre in [Pre::Nothing, Pre::TimeoutHighQc] {
                for header in [None, Some(view_for(Start::Current))] {
                    let case = format!("{mode:?} current ahead={ahead} pre={pre:?} header={header:?}");
                    assert_rejected_no_effect(&case, &run(mode, Start::Current, ahead, pre, header));
                }
            }
        }
    }
}

/// Control for the current view: the same proposal with `justify.view =
/// v - 1` is taken and voted in every mode (on the import under gov5
/// signing and profile 1).
#[test]
fn every_mode_current_view_justify_below_v_is_voted() {
    for mode in ALL_MODES {
        let v = view_for(Start::Current);
        let case = format!("{mode:?} current justify=v-1");
        let o = run_at(mode, Start::Current, v - 1, Pre::Nothing, Some(v));
        eprintln!("{case}: {o:?}");
        assert!(o.proposal_result.is_ok(), "{case}");
        assert_eq!(o.votes_for_block, 1, "{case}");
        assert_eq!(o.last_voted_view, v, "{case}");
    }
}

/// Current policy. Every mode, v a future view inside the window or beyond
/// it: the carried QC no longer moves the node (before the ruling it jumped to
/// `justify.view + 1 > v`): refused, view and lock unchanged, nothing
/// buffered, no vote.
#[test]
fn current_policy_every_mode_future_view_is_refused_without_a_jump() {
    for mode in ALL_MODES {
        for start in [Start::FutureInWindow, Start::BeyondWindow] {
            for ahead in AHEADS {
                for header in [None, Some(view_for(start))] {
                    let case = format!("{mode:?} {start:?} ahead={ahead} header={header:?}");
                    let o = run(mode, start, ahead, Pre::Nothing, header);
                    assert_rejected_no_effect(&case, &o);
                    assert!(o.after.view < view_for(start), "{case}: still below v");
                }
            }
        }
    }
}

/// Control for the future view: `justify.view = v - 1` keeps the jump (to
/// exactly v, where the proposal is then processed), in every mode.
#[test]
fn every_mode_future_view_justify_below_v_still_jumps() {
    for mode in ALL_MODES {
        for start in [Start::FutureInWindow, Start::BeyondWindow] {
            let v = view_for(start);
            let case = format!("{mode:?} {start:?} justify=v-1");
            let o = run_at(mode, start, v - 1, Pre::Nothing, None);
            eprintln!("{case}: {o:?}");
            assert!(o.proposal_result.is_ok(), "{case}");
            assert_eq!(o.after.view, v, "{case}: jumped to justify.view + 1 = v");
            assert_eq!(o.after.lock_view, v - 1, "{case}: lock raised by the QC");
        }
    }
}

/// Every mode, the QC delivered first as a PrepareQC. `justify.view == v`:
/// v's own PrepareQC, the follower stays in v (its commit vote for X goes
/// out before the proposal), and the proposal of v is refused. `> v`: the
/// PrepareQC moved the node past v, the proposal is now stale and refused
/// all the same (its QC not adopted, no late-proposal record).
#[test]
fn every_mode_qc_first_as_prepare_qc_then_the_proposal_is_refused() {
    for mode in ALL_MODES {
        for ahead in AHEADS {
            for header in [None, Some(view_for(Start::Current))] {
                let case = format!("{mode:?} current ahead={ahead} pre=PrepareQc header={header:?}");
                let o = run(mode, Start::Current, ahead, Pre::PrepareQc, header);
                let v = view_for(Start::Current);
                if ahead == 0 {
                    assert_eq!(o.before.view, v, "{case}: {o:?}");
                } else {
                    assert!(o.before.view > v, "{case}: {o:?}");
                }
                assert_rejected_no_effect(&case, &o);
            }
        }
    }
}

/// Current policy. A stale proposal (its view already left) with a justify
/// QC at or above its view: refused, its valid QC is NOT adopted into the lock. The control
/// (`justify.view = view - 1`) still raises the lock (AM38 item 1).
#[test]
fn current_policy_every_mode_stale_proposal_qc_is_not_adopted() {
    for mode in ALL_MODES {
        for (qv, refused) in [(5u64, false), (6, true), (7, true), (46, true)] {
            let pv = 6;
            let me = follower_of_views(pv, qv);
            let (mut e, sks, vs, mut rx, journal, _item6_off) = engine_for(mode, me);
            e.advance_to_view(60).expect("view 60");
            let qc = prepare_qc(&e, &sks, &vs, qv, X);
            let p = proposal(&e, &sks, pv, Y, qc);
            let _ = outputs(&mut rx);
            let before = snapshot(&e, &journal);
            let r = e.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(p)));
            let case = format!("{mode:?} stale proposal@{pv} justify={qv}");
            if refused {
                let err = format!("{:?}", r.expect_err(&case));
                assert!(err.starts_with("JustifyViewNotBelowProposal"), "{case}: {err}");
                assert_eq!(snapshot(&e, &journal), before, "{case}");
                assert!(outputs(&mut rx).is_empty(), "{case}");
            } else {
                assert!(r.is_ok(), "{case}: {r:?}");
                assert_eq!(e.round_state.locked_qc().view, qv, "{case}: control adopts the QC");
            }
        }
    }
}

/// The engine-internal entries that skip `process_message_checked`: a
/// proposal put in the future buffer (by a path that did not check it) and
/// replayed on entering its view, and `process_proposal` called directly.
/// Both refuse it before any effect.
#[test]
fn every_mode_buffer_replay_and_direct_process_proposal_refuse() {
    for mode in ALL_MODES {
        for ahead in AHEADS {
            let v = view_for(Start::Current);
            let qv = v + ahead;
            let me = follower_of_views(v, qv);
            let case = format!("{mode:?} ahead={ahead}");

            // Direct call at the current view.
            let (mut e, sks, vs, mut rx, journal, _item6_off) = engine_for(mode, me);
            e.advance_to_view(v).expect("view v");
            let p = proposal(&e, &sks, v, Y, prepare_qc(&e, &sks, &vs, qv, X));
            let _ = outputs(&mut rx);
            let before = snapshot(&e, &journal);
            let err = format!("{:?}", e.process_proposal(p).expect_err(&case));
            assert!(err.starts_with("JustifyViewNotBelowProposal"), "{case}: {err}");
            assert_eq!(snapshot(&e, &journal), before, "{case}: direct");
            assert!(outputs(&mut rx).is_empty(), "{case}: direct");
            drop(_item6_off);

            // Buffered, then replayed on entering v.
            let (mut e, sks, vs, mut rx, journal, _item6_off) = engine_for(mode, me);
            e.advance_to_view(v - 1).expect("view v-1");
            let p = proposal(&e, &sks, v, Y, prepare_qc(&e, &sks, &vs, qv, X));
            e.future_msg_buffer.push((v, ConsensusMessage::Proposal(p)));
            let lock = e.round_state.locked_qc().view;
            e.advance_to_view(v).expect("view v");
            let out = outputs(&mut rx);
            assert_eq!(e.current_view(), v, "{case}: replay");
            assert_eq!(e.round_state.locked_qc().view, lock, "{case}: replay moved the lock");
            assert!(e.pending_proposal.is_none() && e.processed_proposal.is_none(), "{case}: replay");
            assert!(out.iter().filter_map(vote_of).next().is_none(), "{case}: replay voted");
            assert!(!journal.since(0).iter().any(|op| op.starts_with("vote@")), "{case}: replay journalled a vote");
        }
    }
}

/// The default embedded-QC policy is the ruling's "not adopted".
#[test]
fn the_default_refused_proposal_qc_policy_is_ignore() {
    assert_eq!(REFUSED_PROPOSAL_QC_POLICY, RefusedProposalQc::Ignore);
    assert_eq!(crate::protocol::proposal::refused_proposal_qc_policy(), RefusedProposalQc::Ignore);
}

/// The policy's other setting (on hold, n42-52 2026-12-09): the verified QC
/// is taken first (lock raised, view moved to `justify.view + 1`), then the
/// proposal is refused -- still no vote and no vote-journal entry, in every
/// mode, current and future views.
#[test]
fn adopt_then_refuse_policy_still_refuses_and_takes_no_vote() {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            REFUSED_PROPOSAL_QC_POLICY_OVERRIDE.with(|p| p.set(None));
        }
    }
    REFUSED_PROPOSAL_QC_POLICY_OVERRIDE.with(|p| p.set(Some(RefusedProposalQc::AdoptThenRefuse)));
    let _reset = Reset;
    for mode in ALL_MODES {
        for start in [Start::Current, Start::FutureInWindow, Start::BeyondWindow] {
            for ahead in AHEADS {
                let v = view_for(start);
                let case = format!("adopt-then-refuse {mode:?} {start:?} ahead={ahead}");
                let o = run(mode, start, ahead, Pre::Nothing, Some(v));
                eprintln!("{case}: {o:?}");
                let err = o.proposal_result.as_ref().expect_err(&case);
                assert!(err.starts_with("JustifyViewNotBelowProposal"), "{case}: {err}");
                assert_eq!(o.votes_for_block, 0, "{case}");
                assert_eq!(o.votes_in_view, 0, "{case}");
                assert_eq!(o.commit_votes_for_block, 0, "{case}");
                assert!(!o.proposal_journal.iter().any(|op| op.starts_with("vote@")), "{case}: {:?}", o.proposal_journal);
                assert!(!o.proposal_outputs.iter().any(|k| k.contains("Vote@") && !k.contains("CommitVote@")), "{case}");
                assert_eq!(o.after.lock_view, v + ahead, "{case}: QC taken into the lock");
                assert_eq!(o.after.view, v + ahead + 1, "{case}: view moved past the QC");
            }
        }
    }
}
