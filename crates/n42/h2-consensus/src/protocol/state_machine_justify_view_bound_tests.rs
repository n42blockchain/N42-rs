// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The engine's rule for a proposal whose justify QC view is not below its
//! own view (AM36 item 5 in the engine; n42-52 ruling A, 2026-12-09, every
//! mode): a proposal for view `v` from the correct leader of `v`, justify
//! QC a VALID quorum QC (three of four real BLS signatures) with
//! `justify.view == v` or `> v`, is refused with
//! `JustifyViewNotBelowProposal` before any state change of its own -- no
//! vote, no vote-journal entry, no lock raised in place, no buffering --
//! and its justify QC (amended ruling A): above the node's view it is
//! verified and moves the node to `justify.view + 1` (the standalone-QC
//! road, `jump_by_carried_qc`); at or below it, it is verified and raises
//! the lock in place when above the lock (no view move, no change to the
//! consecutive-timeout counter, no vote), and does nothing otherwise. Tests
//! that pin that second part are named after the policy
//! (`standalone_qc_policy_*`, `in_place_lock_*`).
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
#[derive(Clone, Debug, PartialEq, Eq)]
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
    let node_view = match start {
        Start::Current => v,
        Start::FutureInWindow => v - 2,
        Start::BeyondWindow => 1,
    };
    run_views(mode, node_view, v, qv, pre, header)
}

/// [`run_at`] with the member at `node_view` and the proposal at `v`.
fn run_views(mode: Mode, node_view: u64, v: u64, qv: u64, pre: Pre, header: Option<u64>) -> Outcome {
    let me = follower_of_views(v, qv);
    let (mut e, sks, vs, mut rx, journal, _item6_off) = engine_for(mode, me);
    if node_view > e.current_view() {
        e.advance_to_view(node_view).expect("the member's view");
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

fn is_vote_output(kind: &str) -> bool {
    kind.contains("Vote@")
}

/// The refusal itself (ruling A): `JustifyViewNotBelowProposal`, no vote of
/// either phase (over the proposal and the import report after it), no
/// vote, commit-vote or timeout journal entry, the R1/R2 watermarks
/// unchanged, and nothing of the proposal's own kept (no pending or
/// processed proposal, no equivocation record).
fn assert_rejected_no_vote(case: &str, o: &Outcome) {
    eprintln!("{case}: {o:?}");
    let err = o.proposal_result.as_ref().expect_err(case);
    assert!(err.starts_with("JustifyViewNotBelowProposal"), "{case}: {err}");
    assert!(!o.proposal_outputs.iter().any(|k| is_vote_output(k)), "{case}: outputs {:?}", o.proposal_outputs);
    assert!(
        !o.proposal_journal.iter().any(|op| op.starts_with("vote@") || op.starts_with("commit_vote@") || op.starts_with("timeout@")),
        "{case}: journal {:?}",
        o.proposal_journal
    );
    assert_eq!(o.votes_for_block, 0, "{case}: no Round-1 vote for the block");
    assert_eq!(o.votes_in_view, 0, "{case}: no Round-1 vote in view v");
    assert_eq!(o.commit_votes_for_block, 0, "{case}: no commit vote for the block");
    assert_eq!(o.after.last_voted_view, o.before.last_voted_view, "{case}: R1 watermark");
    assert_eq!(o.after.last_commit_voted_view, o.before.last_commit_voted_view, "{case}: R2 watermark");
    assert_eq!(o.last_voted_view, o.before.last_voted_view, "{case}: R1 watermark after the import");
    assert!(!o.after.pending_proposal, "{case}: the proposal was kept pending");
    assert!(
        o.after.processed_proposal.is_none() || o.after.processed_proposal == o.before.processed_proposal,
        "{case}: the proposal was taken as processed"
    );
    assert_eq!(o.after.proposal_trackers, o.before.proposal_trackers, "{case}: equivocation record");
    assert!(o.import_result.as_ref().is_none_or(Result::is_ok), "{case}: the import report is taken");
}

/// Amended ruling A's policy for the refused proposal's VERIFIED justify
/// QC of view `qv`: above the view the node stood in, it ends in `qv + 1`
/// with the lock at the QC (raised by the jump); at or below it and above
/// the lock, only the lock is raised (in place); otherwise nothing changes.
fn assert_standalone_qc_policy(case: &str, o: &Outcome, qv: u64) {
    if qv > o.before.view {
        assert_eq!(o.after.view, qv + 1, "{case}: entered qc.view + 1");
        assert_eq!((o.after.lock_view, o.after.lock_block), (qv, X), "{case}: lock = the QC");
        assert!(!o.proposal_journal.is_empty(), "{case}: the entry is journalled");
    } else if qv > o.before.lock_view {
        let expected = Snapshot { lock_view: qv, lock_block: X, ..o.before.clone() };
        assert_eq!(o.after, expected, "{case}: only the lock is raised, in place");
        assert!(o.proposal_outputs.is_empty(), "{case}: {:?}", o.proposal_outputs);
        assert!(o.proposal_journal.is_empty(), "{case}: {:?}", o.proposal_journal);
    } else {
        assert_eq!(o.after, o.before, "{case}: a QC not above the lock changes nothing");
        assert!(o.proposal_outputs.is_empty(), "{case}: {:?}", o.proposal_outputs);
        assert!(o.proposal_journal.is_empty(), "{case}: {:?}", o.proposal_journal);
    }
}

/// Profile 1, v current, with the header-view gate on and off, header known
/// (any header view) or unknown, the QC seen first or not: refused by the
/// justify-view check alone, no vote; the verified QC takes the
/// standalone-QC road (the node ends in `justify.view + 1`).
#[test]
fn profile1_current_view_is_refused_by_the_justify_check_alone() {
    for mode in [Mode::Profile1, Mode::Profile1Item6Off] {
        for ahead in AHEADS {
            let v = view_for(Start::Current);
            for header in [None, Some(v), Some(v + ahead), Some(v + ahead + 1), Some(v - 1)] {
                for pre in [Pre::Nothing, Pre::TimeoutHighQc] {
                    let case = format!("{mode:?} current ahead={ahead} header={header:?} pre={pre:?}");
                    let o = run(mode, Start::Current, ahead, pre, header);
                    assert_rejected_no_vote(&case, &o);
                    assert_standalone_qc_policy(&case, &o, v + ahead);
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
/// current: refused, no vote. Before the ruling the engine voted here (gov5
/// signing after the import, `vote_before_import` and native signing at
/// once).
#[test]
fn today_rules_current_view_is_refused_without_a_vote() {
    for mode in [Mode::TodayGov5, Mode::TodayGov5VoteBeforeImport, Mode::TodayNative] {
        for ahead in AHEADS {
            for pre in [Pre::Nothing, Pre::TimeoutHighQc] {
                for header in [None, Some(view_for(Start::Current))] {
                    let case = format!("{mode:?} current ahead={ahead} pre={pre:?} header={header:?}");
                    let o = run(mode, Start::Current, ahead, pre, header);
                    assert_rejected_no_vote(&case, &o);
                    assert_standalone_qc_policy(&case, &o, view_for(Start::Current) + ahead);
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

/// Standalone-QC policy. Every mode, v a future view inside the window or
/// beyond it: refused, never buffered, no vote; the verified QC moves the
/// node to `justify.view + 1` as a standalone QC would.
#[test]
fn standalone_qc_policy_every_mode_future_view_is_refused_and_the_qc_moves_the_view() {
    for mode in ALL_MODES {
        for start in [Start::FutureInWindow, Start::BeyondWindow] {
            for ahead in AHEADS {
                for header in [None, Some(view_for(start))] {
                    let case = format!("{mode:?} {start:?} ahead={ahead} header={header:?}");
                    let o = run(mode, start, ahead, Pre::Nothing, header);
                    assert_rejected_no_vote(&case, &o);
                    assert_standalone_qc_policy(&case, &o, view_for(start) + ahead);
                    assert_eq!(o.after.buffered, 0, "{case}: nothing buffered");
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
/// out before the proposal); the proposal of v is refused and its QC, a
/// standalone QC of the current view, moves the node to v + 1. `> v`: the
/// PrepareQC moved the node past v, the proposal is now stale, refused, and
/// its QC (below the view now) changes nothing.
#[test]
fn standalone_qc_policy_every_mode_qc_first_as_prepare_qc_then_the_proposal_is_refused() {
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
                assert_rejected_no_vote(&case, &o);
                assert_standalone_qc_policy(&case, &o, v + ahead);
            }
        }
    }
}

/// Standalone-QC policy. A stale proposal (its view already left, the node
/// at 60) with a justify QC at or above its own view: refused; a QC at or
/// below the node's view raises the lock in place (the view stays 60), one
/// above it moves the node to `justify.view + 1`. The control (`justify.view = view
/// - 1`, a valid stale proposal) still raises the lock (AM38 item 1).
#[test]
fn standalone_qc_policy_every_mode_stale_proposal() {
    for mode in ALL_MODES {
        for (qv, refused) in [(5u64, false), (6, true), (7, true), (46, true), (60, true), (70, true)] {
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
                let out = outputs(&mut rx);
                assert!(out.iter().filter_map(vote_of).next().is_none(), "{case}");
                let after = snapshot(&e, &journal);
                if qv > 60 {
                    assert_eq!((after.view, after.lock_view), (qv + 1, qv), "{case}");
                } else {
                    let expected = Snapshot { lock_view: qv, lock_block: X, ..before };
                    assert_eq!(after, expected, "{case}: the lock raised in place");
                    assert!(out.is_empty(), "{case}");
                }
            } else {
                assert!(r.is_ok(), "{case}: {r:?}");
                assert_eq!(e.round_state.locked_qc().view, qv, "{case}: control adopts the QC");
            }
        }
    }
}

/// An unverifiable justify QC (its signature does not cover the block it
/// names) at or above the proposal's view: refused and reported as
/// `Unauthenticated` (as a forged standalone QC is), nothing adopted, view
/// and lock unchanged, in every mode, current and future views.
#[test]
fn every_mode_unverifiable_justify_qc_is_refused_and_not_adopted() {
    for mode in ALL_MODES {
        for (node_view, v) in [(6u64, 6u64), (4, 6)] {
            for ahead in AHEADS {
                let qv = v + ahead;
                let me = follower_of_views(v, qv);
                let (mut e, sks, vs, mut rx, journal, _item6_off) = engine_for(mode, me);
                e.advance_to_view(node_view).expect("the member's view");
                let mut qc = prepare_qc(&e, &sks, &vs, qv, X);
                qc.block_hash = Y;
                let p = proposal(&e, &sks, v, Y, qc);
                let _ = outputs(&mut rx);
                let before = snapshot(&e, &journal);
                let r = e.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(p)));
                let case = format!("{mode:?} node={node_view} v={v} justify={qv} forged");
                // Reported as a standalone forged QC is (audit 2026-10 A-8).
                let err = format!("{:?}", r.expect_err(&case));
                assert!(err.starts_with("Unauthenticated"), "{case}: {err}");
                assert_eq!(snapshot(&e, &journal), before, "{case}");
                assert!(outputs(&mut rx).is_empty(), "{case}");
                assert!(e.unauthenticated.is_none(), "{case}: the flag is not left behind");
            }
        }
        // A forged QC below the node's view but above its lock is verified
        // for the in-place lock raise: `Unauthenticated`, nothing adopted.
        // One not above the lock is never verified: plain refusal.
        for (lock, expect) in [(0u64, "Unauthenticated"), (10, "JustifyViewNotBelowProposal")] {
            let (pv, qv) = (6u64, 7u64);
            let (mut e, sks, vs, mut rx, journal, _item6_off) = engine_for(mode, follower_of_views(pv, qv));
            e.advance_to_view(60).expect("view 60");
            if lock > 0 {
                let lock_qc = prepare_qc(&e, &sks, &vs, lock, X);
                assert!(e.raise_lock_in_place(&lock_qc).expect("lock QC"));
            }
            let mut qc = prepare_qc(&e, &sks, &vs, qv, X);
            qc.block_hash = Y;
            let p = proposal(&e, &sks, pv, Y, qc);
            let _ = outputs(&mut rx);
            let before = snapshot(&e, &journal);
            let r = e.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(p)));
            let err = format!("{:?}", r.expect_err("stale forged"));
            assert!(err.starts_with(expect), "{mode:?} stale forged lock={lock}: {err}");
            assert_eq!(snapshot(&e, &journal), before, "{mode:?} stale forged lock={lock}");
            assert!(outputs(&mut rx).is_empty());
            assert!(e.unauthenticated.is_none(), "{mode:?}: the flag is not left behind");
        }
    }
}

/// The engine-internal entries that skip `process_message_checked`: a
/// proposal put in the future buffer (by a path that did not check it) and
/// replayed on entering its view, and `process_proposal` called directly.
/// Both refuse it, no vote; the verified QC moves the view when above it and
/// raises the lock in place at it.
#[test]
fn standalone_qc_policy_every_mode_buffer_replay_and_direct_process_proposal_refuse() {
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
            let from = journal.len();
            let err = format!("{:?}", e.process_proposal(p).expect_err(&case));
            assert!(err.starts_with("JustifyViewNotBelowProposal"), "{case}: {err}");
            // Above the view: jump to qv + 1; at it: the lock raised in place.
            let entered = if qv > v { qv + 1 } else { v };
            assert_eq!((e.current_view(), e.round_state.locked_qc().view), (entered, qv), "{case}: direct");
            assert!(outputs(&mut rx).iter().filter_map(vote_of).next().is_none(), "{case}: direct");
            assert!(!journal.since(from).iter().any(|op| op.starts_with("vote@")), "{case}: direct");
            drop(_item6_off);

            // Buffered, then replayed on entering v.
            let (mut e, sks, vs, mut rx, journal, _item6_off) = engine_for(mode, me);
            e.advance_to_view(v - 1).expect("view v-1");
            let p = proposal(&e, &sks, v, Y, prepare_qc(&e, &sks, &vs, qv, X));
            e.future_msg_buffer.push((v, ConsensusMessage::Proposal(p)));
            e.advance_to_view(v).expect("view v");
            let out = outputs(&mut rx);
            assert_eq!((e.current_view(), e.round_state.locked_qc().view), (entered, qv), "{case}: replay");
            assert!(e.pending_proposal.is_none(), "{case}: replay");
            assert!(out.iter().filter_map(vote_of).next().is_none(), "{case}: replay voted");
            assert!(!journal.since(0).iter().any(|op| op.starts_with("vote@")), "{case}: replay journalled a vote");
        }
    }
}

/// The shared vector `testdata/profile1/AM36/proposal_justify_view.json`
/// (written by its independent generator) against the real engine, in every
/// mode. It pins only "rejected, no vote" (and "not rejected by this rule"
/// for the control rows), never what the embedded QC does to view or lock.
#[test]
fn the_am36_proposal_justify_view_vector_replays_against_the_engine() {
    use alloy_primitives::hex;
    use sha2::{Digest, Sha256};
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/profile1/AM36");
    let sums = std::fs::read_to_string(dir.join("SHA256SUMS")).expect("SHA256SUMS");
    for line in sums.lines().filter(|l| !l.trim().is_empty()) {
        let (sum, name) = line.split_once("  ").expect("`<sha256>  <file>`");
        let raw = std::fs::read(dir.join(name)).expect(name);
        assert_eq!(hex::encode(Sha256::digest(&raw)), sum, "{name} does not match SHA256SUMS");
    }
    let raw = std::fs::read(dir.join("proposal_justify_view.json")).expect("the vector");
    assert_eq!(
        hex::encode(Sha256::digest(&raw)),
        "8e2bfe34ae38f7f8772411dd0cef77dfc20165f252d97c84733d6b09d64c0789",
        "the vector's SHA-256"
    );
    let doc: serde_json::Value = serde_json::from_slice(&raw).expect("json");
    let rows = doc["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 8);
    let num = |row: &serde_json::Value, key: &str| row[key].as_u64().unwrap_or_else(|| panic!("{key}: {row}"));
    for row in rows {
        let (node_view, v, qv) = (num(row, "nodeView"), num(row, "proposalView"), num(row, "justifyView"));
        let expected = row["expected"].as_str().expect("expected");
        for mode in ALL_MODES {
            let case = format!("{} {mode:?}", row["id"]);
            let o = run_views(mode, node_view, v, qv, Pre::Nothing, Some(v));
            eprintln!("{case}: {o:?}");
            let refused_here =
                o.proposal_result.as_ref().is_err_and(|err| err.starts_with("JustifyViewNotBelowProposal"));
            match expected {
                "rejected" => {
                    assert!(refused_here, "{case}: {:?}", o.proposal_result);
                    assert_eq!(row["vote"], serde_json::Value::Bool(false), "{case}");
                    assert_eq!(o.votes_for_block, 0, "{case}");
                    assert_eq!(o.votes_in_view, 0, "{case}");
                    assert_eq!(o.commit_votes_for_block, 0, "{case}");
                    assert!(
                        !o.proposal_journal.iter().any(|op| op.starts_with("vote@") || op.starts_with("commit_vote@")),
                        "{case}: {:?}",
                        o.proposal_journal
                    );
                }
                "notRejectedByThisRule" => assert!(!refused_here, "{case}: {:?}", o.proposal_result),
                other => panic!("{case}: unknown expectation {other}"),
            }
        }
    }
}

/// The node at view `node_view` with its lock at `lock` (0: genesis) and
/// one local timeout of the view counted (c = 1), a refused proposal of
/// view `pv` carrying a justify QC of view `qv` (forged: its signature
/// covers another block). Returns the result, the snapshots, c before and
/// after, and what the proposal emitted.
fn in_place_case(
    mode: Mode,
    node_view: u64,
    lock: u64,
    pv: u64,
    qv: u64,
    forged: bool,
) -> (Result<(), String>, Snapshot, Snapshot, (u32, u32), Vec<String>) {
    let (mut e, sks, vs, mut rx, journal, _item6_off) = engine_for(mode, follower_of_views(pv, qv));
    e.advance_to_view(node_view).expect("the member's view");
    if lock > 0 {
        let lock_qc = prepare_qc(&e, &sks, &vs, lock, B256::repeat_byte(0xB0));
        assert!(e.raise_lock_in_place(&lock_qc).expect("lock QC"));
    }
    e.on_timeout().expect("a local timeout");
    assert_eq!(e.current_view(), node_view, "a timeout does not move the view");
    let mut qc = prepare_qc(&e, &sks, &vs, qv, X);
    if forged {
        qc.block_hash = Y;
    }
    let p = proposal(&e, &sks, pv, Y, qc);
    let _ = outputs(&mut rx);
    let before = snapshot(&e, &journal);
    let c_before = e.consecutive_timeouts();
    let r = e.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(p))).map_err(|err| format!("{err:?}"));
    let after = snapshot(&e, &journal);
    let out = outputs(&mut rx).iter().map(kind).collect();
    assert!(e.unauthenticated.is_none(), "the flag is not left behind");
    (r, before, after, (c_before, e.consecutive_timeouts()), out)
}

/// Amended ruling A, (a) and (b): a valid justify QC of the current view V
/// (proposal of V) or of V-1 (proposal of V-1), above the lock: refused, the
/// lock raised to the QC in place; view, c, watermarks and journal
/// unchanged, nothing emitted (no vote).
#[test]
fn in_place_lock_valid_qc_at_or_below_view_raises_the_lock_only() {
    for mode in ALL_MODES {
        for (pv, qv) in [(20u64, 20u64), (19, 19), (18, 19)] {
            let case = format!("{mode:?} node=20 lock=10 proposal={pv} justify={qv}");
            let (r, before, after, (c0, c1), out) = in_place_case(mode, 20, 10, pv, qv, false);
            let err = r.expect_err(&case);
            assert!(err.starts_with("JustifyViewNotBelowProposal"), "{case}: {err}");
            assert_eq!(c0, 1, "{case}: c set up");
            assert_eq!(c1, c0, "{case}: c unchanged");
            assert_eq!(after, Snapshot { lock_view: qv, lock_block: X, ..before }, "{case}");
            assert!(out.is_empty(), "{case}: {out:?}");
        }
    }
}

/// Amended ruling A, (c): a justify QC at or below the lock changes nothing
/// (not even verified: a forged one is a plain refusal).
#[test]
fn in_place_lock_qc_not_above_the_lock_changes_nothing() {
    for mode in ALL_MODES {
        for (qv, forged) in [(10u64, false), (9, false), (10, true), (9, true)] {
            let case = format!("{mode:?} node=20 lock=10 justify={qv} forged={forged}");
            let (r, before, after, (c0, c1), out) = in_place_case(mode, 20, 10, qv, qv, forged);
            let err = r.expect_err(&case);
            assert!(err.starts_with("JustifyViewNotBelowProposal"), "{case}: {err}");
            assert_eq!(c1, c0, "{case}");
            assert_eq!(after, before, "{case}");
            assert!(out.is_empty(), "{case}: {out:?}");
        }
    }
}

/// Amended ruling A, (d): a forged justify QC of the current view V above
/// the lock is verified for the in-place raise and reported
/// `Unauthenticated`; lock, view and c unchanged.
#[test]
fn in_place_lock_forged_qc_above_the_lock_is_unauthenticated() {
    for mode in ALL_MODES {
        for qv in [20u64, 15] {
            let case = format!("{mode:?} node=20 lock=10 justify={qv} forged");
            let (r, before, after, (c0, c1), out) = in_place_case(mode, 20, 10, qv, qv, true);
            let err = r.expect_err(&case);
            assert!(err.starts_with("Unauthenticated"), "{case}: {err}");
            assert_eq!(c1, c0, "{case}");
            assert_eq!(after, before, "{case}");
            assert!(out.is_empty(), "{case}: {out:?}");
        }
    }
}

/// Amended ruling A, (e): a valid justify QC above the current view still
/// moves the node to `qc.view + 1` (the jump resets c).
#[test]
fn in_place_lock_qc_above_the_view_still_jumps() {
    for mode in ALL_MODES {
        let case = format!("{mode:?} node=20 lock=10 proposal=21 justify=22");
        let (r, _before, after, (_, c1), _out) = in_place_case(mode, 20, 10, 21, 22, false);
        assert!(r.expect_err(&case).starts_with("JustifyViewNotBelowProposal"), "{case}");
        assert_eq!((after.view, after.lock_view, after.lock_block), (23, 22, X), "{case}");
        assert_eq!(c1, 0, "{case}: the jump resets c");
    }
}

/// Scope guard: the split at the current view belongs to the refused
/// proposal's hand-off only. Every other caller of `jump_by_carried_qc`
/// keeps `qc.view >= V`: a Timeout of a view beyond the buffering window
/// carrying QC(V) (`try_qc_view_jump`) still enters V + 1 with the lock at
/// the QC.
#[test]
fn a_far_future_timeout_carrying_qc_of_the_current_view_still_jumps() {
    for mode in ALL_MODES {
        let v = 20u64;
        let me = follower_of_views(v, v + 1);
        let (mut e, sks, vs, mut rx, _journal, _item6_off) = engine_for(mode, me);
        e.advance_to_view(v).expect("view v");
        let qc = prepare_qc(&e, &sks, &vs, v, X);
        let peer = (0..4u32).find(|i| *i != me).expect("a peer");
        let far = v + FUTURE_VIEW_WINDOW + 5;
        let _ = outputs(&mut rx);
        let _ = e.process_event(timeout(&e, &sks, far, peer, qc));
        assert_eq!(e.current_view(), v + 1, "{mode:?}: entered qc.view + 1");
        assert_eq!((e.round_state.locked_qc().view, e.round_state.locked_qc().block_hash), (v, X), "{mode:?}");
    }
}

/// Review nit (1): a justify QC at or below the view and above the lock
/// whose validator set this node does not know (epochs of 10 views from
/// epoch 2: views below 20 have no set kept) cannot be checked: plain
/// refusal, lock and view unchanged, never `Unauthenticated` (an unknown set
/// is a gap in this node's history, not the sender's fault).
#[test]
fn in_place_lock_qc_with_an_unknown_set_is_a_plain_refusal() {
    for mode in ALL_MODES {
        for forged in [false, true] {
            let (pv, qv) = (15u64, 15u64);
            let (mut e, sks, vs, mut rx, journal, _item6_off) = engine_for(mode, follower_of_views(pv, qv));
            let mut qc = prepare_qc(&e, &sks, &vs, qv, X);
            if forged {
                qc.block_hash = Y;
            }
            let p = proposal(&e, &sks, pv, Y, qc.clone());
            e.epoch_manager = crate::EpochManager::from_epoch(vs.clone(), 10, 2);
            e.advance_to_view(25).expect("view 25");
            assert!(e.resolve_qc_validator_set(&qc).is_err(), "{mode:?}: the set of view {qv} is unknown");
            let _ = outputs(&mut rx);
            let before = snapshot(&e, &journal);
            let case = format!("{mode:?} node=25 justify={qv} unknown set forged={forged}");
            assert!(before.lock_view < qv, "{case}: the QC is above the lock");
            let err = format!("{:?}", e.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(p))).expect_err(&case));
            assert!(err.starts_with("JustifyViewNotBelowProposal"), "{case}: {err}");
            assert_eq!(snapshot(&e, &journal), before, "{case}");
            assert!(outputs(&mut rx).is_empty(), "{case}");
            assert!(e.unauthenticated.is_none(), "{case}");
        }
    }
}

/// Review nit (2): the lock already at V and a justify QC of V (another
/// block, and forged too, so a verification would show as
/// `Unauthenticated`): not above the lock, so nothing is verified and
/// nothing changes.
#[test]
fn in_place_lock_qc_of_the_view_with_the_lock_already_there_changes_nothing() {
    for mode in ALL_MODES {
        for forged in [false, true] {
            let case = format!("{mode:?} node=20 lock=20 justify=20 forged={forged}");
            let (r, before, after, (c0, c1), out) = in_place_case(mode, 20, 20, 20, 20, forged);
            let err = r.expect_err(&case);
            assert!(err.starts_with("JustifyViewNotBelowProposal"), "{case}: {err}");
            assert_eq!(before.lock_view, 20, "{case}: lock set up at V");
            assert_eq!(before.lock_block, B256::repeat_byte(0xB0), "{case}");
            assert_eq!(after, before, "{case}");
            assert_eq!(c1, c0, "{case}");
            assert!(out.is_empty(), "{case}: {out:?}");
        }
    }
}
