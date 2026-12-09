// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Evidence for the cross-client question of 2026-12-09: a proposal for view
//! `v` from the correct leader of `v`, whose justify QC is a VALID quorum QC
//! (three of four real BLS signatures) with `justify.view == v` or
//! `justify.view > v`. Is it refused, by which gate, and can any engine path
//! produce a Round-1 vote for it?
//!
//! Every case drives the real engine through `process_event` and inspects
//! every output it emitted, not only the return value. Production code is
//! not changed; the outcomes asserted here are what the engine does today.
//!
//! The engine itself has no `justify.view < proposal.view` check
//! (`process_proposal`); the explicit one is the gossip validator's
//! (`n42_h2_net::validate::check_consensus_fields`). What keeps the vote
//! away at the engine level, per vote rules:
//! * profile 1: AM38 item 6 (`justify.view < header.view <= view` has no
//!   solution when `justify.view >= view`), on arrival when the header is
//!   known (`HeaderViewOutOfRange`), at the vote otherwise (fail-closed);
//! * a future view (inside the window or beyond it): the carried QC moves the
//!   node to `justify.view + 1 > v`, so the proposal is never dispatched.
//! * today's rules (no profile 1) at the current view: nothing -- the engine
//!   votes (gated on the import under gov5 signing, immediately under native
//!   signing). Those cases are asserted as votes, as the finding they are.

use super::profile1_tests::{engine, outputs, prepare_qc, proposal, timeout, Keys};
use super::*;
use crate::VoteRules;
use n42_h2_primitives::consensus::PrepareQC;

/// How the follower is configured.
#[derive(Clone, Copy, Debug)]
enum Mode {
    /// Profile 1 (`VoteRules::PROFILE1`), H2-v4 signing: the production rules
    /// of a profile-1 chain.
    Profile1,
    /// Today's rules under H2-v4 (gov5) signing: Round 1 gated on the import.
    TodayGov5,
    /// Today's rules under H2-v4 signing with `vote_before_import` (bench).
    TodayGov5VoteBeforeImport,
    /// Today's rules under native signing: optimistic vote.
    TodayNative,
}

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

#[derive(Debug)]
struct Outcome {
    /// The proposal's `process_event` result (error text when refused).
    proposal_result: Result<(), String>,
    /// The import event's result, when one was sent.
    import_result: Option<Result<(), String>>,
    /// Round-1 votes for the proposed block, every output inspected
    /// (`SendToValidator` and `BroadcastMessage`).
    votes_for_block: usize,
    /// Any Round-1 vote of view `v`, whatever the block.
    votes_in_view: usize,
    /// Commit votes for the proposed block.
    commit_votes_for_block: usize,
    /// The R1 watermark after everything.
    last_voted_view: u64,
    /// The view after everything.
    view_after: u64,
    /// Every output kind emitted, for the report.
    kinds: Vec<String>,
}

fn kind(o: &EngineOutput) -> String {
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

fn vote_of(o: &EngineOutput) -> Option<&n42_h2_primitives::consensus::Vote> {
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

const X: B256 = B256::repeat_byte(0xA1);
const Y: B256 = B256::repeat_byte(0xA2);

/// The proposal view for `start`.
const fn view_for(start: Start) -> u64 {
    match start {
        Start::Current | Start::FutureInWindow => 6,
        Start::BeyondWindow => 1 + FUTURE_VIEW_WINDOW + 10,
    }
}

/// A validator that leads neither `a` nor `b`.
fn follower_of_views(a: u64, b: u64) -> u32 {
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let la = probe.leader_index_for_view(a);
    let lb = probe.leader_index_for_view(b);
    (0..4).find(|i| *i != la && *i != lb).expect("a follower")
}

/// Runs one case. `qc_ahead` is `justify.view - v`. With `header`, the
/// proposed block's header is known (parent X; on profile 1 also its header
/// view `header_view`, as the service records it there only) and its import
/// is reported after the proposal.
fn run(mode: Mode, start: Start, qc_ahead: u64, pre: Pre, header: Option<u64>) -> Outcome {
    let v = view_for(start);
    let qv = v + qc_ahead;
    let me = follower_of_views(v, qv);
    let (h2, rules) = match mode {
        Mode::Profile1 => (true, VoteRules::PROFILE1),
        Mode::TodayGov5 | Mode::TodayGov5VoteBeforeImport => (true, VoteRules::TODAY),
        Mode::TodayNative => (false, VoteRules::TODAY),
    };
    let (mut e, sks, vs, mut rx): (ConsensusEngine, Keys, ValidatorSet, _) = engine(me, h2, rules);
    if matches!(mode, Mode::TodayGov5VoteBeforeImport) {
        e.set_vote_before_import(true);
    }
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
        if matches!(mode, Mode::Profile1) {
            e.remember_test_block(Y, X, header_view);
        } else {
            e.remember_parent(Y, X);
        }
    }
    let p = proposal(&e, &sks, v, Y, qc);
    assert_eq!(p.proposer, e.leader_index_for_view(v), "the correct leader of v");
    let proposal_result =
        e.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(p))).map_err(|err| format!("{err:?}"));
    let import_result =
        header.map(|_| e.process_event(ConsensusEvent::BlockImported(Y)).map_err(|err| format!("{err:?}")));
    let out = outputs(&mut rx);
    Outcome {
        proposal_result,
        import_result,
        votes_for_block: out.iter().filter_map(vote_of).filter(|vote| vote.block_hash == Y).count(),
        votes_in_view: out.iter().filter_map(vote_of).filter(|vote| vote.view == v).count(),
        commit_votes_for_block: out.iter().filter_map(commit_vote_of).filter(|cv| cv.block_hash == Y).count(),
        last_voted_view: e.last_voted_view(),
        view_after: e.current_view(),
        kinds: out.iter().map(kind).collect(),
    }
}

/// The far QC: `justify.view = v + 40`, inside the window from v-2.
const FAR: u64 = 40;
const AHEADS: [u64; 3] = [0, 1, FAR];

fn assert_no_vote(case: &str, o: &Outcome) {
    eprintln!("{case}: {o:?}");
    assert_eq!(o.votes_for_block, 0, "{case}: no Round-1 vote for the block");
    assert_eq!(o.votes_in_view, 0, "{case}: no Round-1 vote in view v");
    assert_eq!(o.commit_votes_for_block, 0, "{case}: no commit vote for the block");
    assert!(!o.kinds.iter().any(|k| k.contains("Vote@") && !k.contains("CommitVote@")), "{case}: {:?}", o.kinds);
    assert!(o.import_result.as_ref().is_none_or(Result::is_ok), "{case}: the import report is taken");
}

fn assert_votes(case: &str, o: &Outcome) {
    eprintln!("{case}: {o:?}");
    assert_eq!(o.votes_for_block, 1, "{case}: the engine votes (no engine gate on justify.view < view)");
    assert!(o.import_result.as_ref().is_none_or(Result::is_ok), "{case}: the import report is taken");
}

/// Profile 1, v current, header known before the proposal with any header
/// view: refused on arrival by AM38 item 6 (`HeaderViewOutOfRange`,
/// `process_proposal`), import or not, with or without the QC seen first.
#[test]
fn profile1_current_view_header_known_is_refused_header_view_out_of_range() {
    for ahead in AHEADS {
        let v = view_for(Start::Current);
        for header_view in [v, v + ahead, v + ahead + 1, v.saturating_sub(1)] {
            for pre in [Pre::Nothing, Pre::TimeoutHighQc] {
                let case = format!("p1 current ahead={ahead} header_view={header_view} pre={pre:?}");
                let o = run(Mode::Profile1, Start::Current, ahead, pre, Some(header_view));
                let err = o.proposal_result.as_ref().expect_err(&case);
                assert!(err.starts_with("HeaderViewOutOfRange"), "{case}: {err}");
                assert_no_vote(&case, &o);
                assert!(o.last_voted_view < v, "{case}: watermark untouched");
            }
        }
    }
}

/// Profile 1, v current, header never known: taken (pending), but the vote
/// is withheld fail-closed (`header_view_admits_vote`); an import report
/// without a header changes nothing.
#[test]
fn profile1_current_view_header_unknown_takes_no_vote() {
    for ahead in AHEADS {
        for pre in [Pre::Nothing, Pre::TimeoutHighQc] {
            let case = format!("p1 current ahead={ahead} header=unknown pre={pre:?}");
            let o = run(Mode::Profile1, Start::Current, ahead, pre, None);
            assert!(o.proposal_result.is_ok(), "{case}: {:?}", o.proposal_result);
            assert_no_vote(&case, &o);
        }
    }
}

/// Profile 1, header learned only after the proposal (then imported): the
/// vote-time AM38 item 6 check refuses it.
#[test]
fn profile1_current_view_header_after_the_proposal_takes_no_vote() {
    for ahead in AHEADS {
        let v = view_for(Start::Current);
        let me = follower_of_views(v, v + ahead);
        let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
        e.advance_to_view(v).expect("view v");
        let qc = prepare_qc(&e, &sks, &vs, v + ahead, X);
        let p = proposal(&e, &sks, v, Y, qc);
        let r = e.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(p)));
        assert!(r.is_ok(), "taken pending: {r:?}");
        e.remember_test_block(Y, X, v);
        e.header_known(Y, X).expect("header known");
        e.process_event(ConsensusEvent::BlockImported(Y)).expect("import");
        let out = outputs(&mut rx);
        let votes = out.iter().filter_map(vote_of).filter(|vote| vote.block_hash == Y).count();
        eprintln!("p1 header-after ahead={ahead}: {:?}", out.iter().map(kind).collect::<Vec<_>>());
        assert_eq!(votes, 0, "ahead={ahead}");
        assert!(e.last_voted_view() < v);
    }
}

/// Every mode, v a future view inside the window or beyond it: the carried
/// valid QC moves the node to `justify.view + 1 > v` (`try_qc_view_jump`),
/// the proposal is then stale and never reaches `process_proposal`; no
/// vote, header known or not, import or not.
#[test]
fn every_mode_future_view_jumps_past_v_and_takes_no_vote() {
    for mode in [Mode::Profile1, Mode::TodayGov5, Mode::TodayGov5VoteBeforeImport, Mode::TodayNative] {
        for start in [Start::FutureInWindow, Start::BeyondWindow] {
            for ahead in AHEADS {
                for header in [None, Some(view_for(start))] {
                    let case = format!("{mode:?} {start:?} ahead={ahead} header={header:?}");
                    let o = run(mode, start, ahead, Pre::Nothing, header);
                    let v = view_for(start);
                    assert!(o.proposal_result.is_ok(), "{case}: {:?}", o.proposal_result);
                    assert_eq!(o.view_after, v + ahead + 1, "{case}: jumped to justify.view + 1");
                    assert_no_vote(&case, &o);
                    assert!(o.last_voted_view < v, "{case}");
                }
            }
        }
    }
}

/// Every mode, v current, the QC delivered first as a PrepareQC: for
/// `justify.view > v` it is a future message and moves the node past v (no
/// vote). For `justify.view == v` it is v's own PrepareQC: the follower
/// stays in v (it sends its commit vote for X) and the later proposal of v
/// is judged as at the current view -- refused on profile 1, voted under
/// today's rules (on the import under gov5 signing, at once otherwise).
#[test]
fn every_mode_qc_first_as_prepare_qc_moves_past_v_and_takes_no_vote() {
    for mode in [Mode::Profile1, Mode::TodayGov5, Mode::TodayGov5VoteBeforeImport, Mode::TodayNative] {
        for ahead in AHEADS {
            for header in [None, Some(view_for(Start::Current))] {
                let case = format!("{mode:?} current ahead={ahead} pre=PrepareQc header={header:?}");
                let o = run(mode, Start::Current, ahead, Pre::PrepareQc, header);
                let v = view_for(Start::Current);
                if ahead == 0 {
                    // v's own PrepareQC does not move the follower out of v
                    // (it casts its commit vote for X); the proposal is then
                    // judged as at the current view.
                    assert_eq!(o.view_after, v, "{case}: {o:?}");
                    let votes = !matches!(mode, Mode::Profile1)
                        && (header.is_some() || !matches!(mode, Mode::TodayGov5));
                    if votes {
                        assert_votes(&case, &o);
                    } else {
                        assert_no_vote(&case, &o);
                    }
                    continue;
                }
                assert!(o.view_after > v, "{case}: {o:?}");
                assert_no_vote(&case, &o);
            }
        }
    }
}

/// THE FINDING for today's rules (no profile 1), v current: the engine has no
/// `justify.view < view` gate. Under gov5 signing the Round-1 vote waits for
/// the import and then goes (extends rule satisfied: parent == the QC's
/// block); with `vote_before_import` and under native signing it goes at
/// once. The QC seen first as a Timeout's high QC only raises the lock to
/// the same QC and changes nothing.
#[test]
fn today_rules_current_view_engine_votes_for_justify_at_or_above_v() {
    for ahead in AHEADS {
        for pre in [Pre::Nothing, Pre::TimeoutHighQc] {
            let v = view_for(Start::Current);
            let case = format!("TodayGov5 current ahead={ahead} pre={pre:?} header+import");
            let o = run(Mode::TodayGov5, Start::Current, ahead, pre, Some(v));
            assert!(o.proposal_result.is_ok(), "{case}: {:?}", o.proposal_result);
            assert_votes(&case, &o);
            assert_eq!(o.last_voted_view, v, "{case}");

            let case = format!("TodayGov5 current ahead={ahead} pre={pre:?} no import");
            let o = run(Mode::TodayGov5, Start::Current, ahead, pre, None);
            assert!(o.proposal_result.is_ok(), "{case}: {:?}", o.proposal_result);
            assert_no_vote(&case, &o); // only the import gate holds it

            for mode in [Mode::TodayGov5VoteBeforeImport, Mode::TodayNative] {
                let case = format!("{mode:?} current ahead={ahead} pre={pre:?} no header");
                let o = run(mode, Start::Current, ahead, pre, None);
                assert!(o.proposal_result.is_ok(), "{case}: {:?}", o.proposal_result);
                assert_votes(&case, &o);
                assert_eq!(o.last_voted_view, v, "{case}");
            }
        }
    }
}
