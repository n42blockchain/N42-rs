// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Messages of a member's own key ([`crate::protocol::own_key`]) at the
//! engine: what is a sign of another signer and what is not.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::profile1_tests::{engine, follower_of, key, outputs, propose, timeout, Keys};
use super::*;
use crate::protocol::own_key::{HandedRange, OnRecord, OwnKeyRecord, OwnKeyState, OwnKind, OwnMessage};
use crate::protocol::vote_floor::VoteFloor;
use crate::{ValidatorInfo, VoteRules};
use alloy_primitives::Address;
use n42_h2_primitives::consensus::{CommitVote, NewView, TimeoutCertificate, TimeoutMessage, Vote};

/// A vote log that keeps the last record, and fails when told to.
#[derive(Debug, Default)]
struct OwnLog {
    kept: Mutex<Option<OwnKeyRecord>>,
    fail: AtomicBool,
    fail_votes: AtomicBool,
    fail_least: AtomicBool,
}

impl OwnLog {
    fn state(&self) -> Option<(OwnKeyState, u64)> {
        self.kept.lock().expect("kept").as_ref().map(|record| (record.state, record.view))
    }
}

impl VoteLogWriter for OwnLog {
    fn record_vote(&self, _view: u64, _locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        if self.fail_votes.load(Ordering::Relaxed) {
            return Err(ConsensusError::VoteLogFsync("disk full".into()));
        }
        Ok(())
    }

    fn record_commit_vote(&self, view: u64, locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        self.record_vote(view, locked_qc)
    }

    fn record_vote_floor(&self, _floor: u64) -> ConsensusResult<()> {
        Ok(())
    }

    fn record_given_floor(&self, _floor: u64) -> ConsensusResult<()> {
        Ok(())
    }

    fn record_floor_barred(&self) -> ConsensusResult<()> {
        Ok(())
    }

    fn record_collected_floor(&self, _floor: u64) -> ConsensusResult<()> {
        if self.fail_least.load(Ordering::Relaxed) {
            return Err(ConsensusError::VoteLogFsync("disk full".into()));
        }
        Ok(())
    }

    fn record_own_key(&self, record: &OwnKeyRecord) -> ConsensusResult<()> {
        if self.fail.load(Ordering::Relaxed) {
            return Err(ConsensusError::VoteLogFsync("disk full".into()));
        }
        *self.kept.lock().expect("kept") = Some(record.clone());
        Ok(())
    }
}

type Rig = (ConsensusEngine, Keys, mpsc::Receiver<EngineOutput>, Arc<OwnLog>);

/// Member `me` of four on profile 1, watching its key.
fn watching(me: u32) -> Rig {
    let sks: Keys = (0..4).map(|i| key(0x90 + i as u8)).collect();
    let infos: Vec<_> = sks
        .iter()
        .enumerate()
        .map(|(i, sk)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: sk.public_key(), p2p_peer_id: None })
        .collect();
    let (tx, rx) = mpsc::channel(1024);
    let log = Arc::new(OwnLog::default());
    let epochs = EpochManager::new(ValidatorSet::new(&infos, 1));
    let mut e = ConsensusEngine::with_epoch_manager_and_vote_log(me, sks[me as usize].clone(), epochs, 60_000, 120_000, tx, log.clone());
    e.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) });
    e.set_vote_rules(VoteRules::PROFILE1);
    e.watch_own_key(None, None);
    (e, sks, rx, log)
}

fn vote_of(e: &ConsensusEngine, sks: &Keys, voter: u32, view: u64, block_hash: B256) -> ConsensusMessage {
    let signature = e.signing_profile.sign(&sks[voter as usize], &e.signing_profile.vote_message(view, block_hash));
    ConsensusMessage::Vote(Vote { view, block_hash, voter, signature })
}

fn timeout_of(e: &ConsensusEngine, sks: &Keys, me: u32, view: u64, high_qc: QuorumCertificate) -> ConsensusMessage {
    let signature = e.signing_profile.sign(&sks[me as usize], &e.signing_profile.timeout_message(view));
    ConsensusMessage::Timeout(TimeoutMessage { view, high_qc, sender: me, signature })
}

fn new_view_of(e: &ConsensusEngine, sks: &Keys, me: u32, view: u64) -> ConsensusMessage {
    let signature = e.signing_profile.sign(&sks[me as usize], &e.signing_profile.new_view_message(view));
    let QuorumCertificate { aggregate_signature, signers, .. } = QuorumCertificate::genesis();
    let timeout_cert = TimeoutCertificate { view: view - 1, aggregate_signature, signers, high_qc: QuorumCertificate::genesis() };
    ConsensusMessage::NewView(NewView { view, timeout_cert, leader: me, signature })
}

/// The messages a member has sent.
fn sent(rx: &mut mpsc::Receiver<EngineOutput>) -> Vec<ConsensusMessage> {
    let message = |output| match output {
        EngineOutput::BroadcastMessage(message) | EngineOutput::SendToValidator(_, message) => Some(message),
        _ => None,
    };
    outputs(rx).into_iter().filter_map(message).collect()
}

/// Has `e` vote in view 1 for the block it returns.
fn votes_in_view_1(e: &mut ConsensusEngine, sks: &Keys) -> B256 {
    let block = B256::repeat_byte(0xA1);
    propose(e, sks, 1, block, QuorumCertificate::genesis()).expect("the proposal");
    e.remember_test_block(block, B256::ZERO, 1);
    e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
    assert_eq!(e.last_voted_view(), 1);
    block
}

/// Whatever a member sends is on record before: when it comes back it shows
/// nothing. By every road: a proposal, votes, Timeouts sent once and again, the
/// NewView of the leader of the next view.
#[test]
fn what_a_member_sent_itself_shows_nothing() {
    let mut kinds = std::collections::BTreeSet::new();
    for me in 0..4 {
        let (mut e, sks, mut rx, log) = watching(me);
        let mut echo = |e: &mut ConsensusEngine, rx: &mut mpsc::Receiver<EngineOutput>| {
            for message in sent(rx) {
                kinds.insert(format!("{message:?}").split('(').next().expect("a name").to_owned());
                e.note_shown(&message, None);
                assert_eq!((log.state(), e.vote_floor()), (None, &VoteFloor::Off), "{message:?}");
            }
        };
        if e.leader_index_for_view(1) == me {
            let block = B256::repeat_byte(0xA1);
            e.remember_test_block(block, B256::ZERO, 1);
            e.process_event(ConsensusEvent::BlockReady(block, None)).expect("the block");
        } else {
            votes_in_view_1(&mut e, &sks);
        }
        echo(&mut e, &mut rx);
        for view in 1..6 {
            e.on_timeout().expect("the timer");
            echo(&mut e, &mut rx);
            e.on_timeout().expect("the timer again");
            for sender in (0..4).filter(|sender| *sender != me) {
                let _ = e.process_event(timeout(&e, &sks, view, sender, QuorumCertificate::genesis()));
            }
            assert_eq!(e.current_view(), view + 1);
            echo(&mut e, &mut rx);
        }
    }
    let expected = ["NewView", "Proposal", "Timeout", "Vote"];
    assert_eq!(kinds.iter().map(String::as_str).collect::<Vec<_>>(), expected);
}

/// Entry into `view` by a certificate, without a signature of this member.
fn enter(e: &mut ConsensusEngine, view: u64) {
    e.round_state.advance_view(view);
    assert_eq!(e.current_view(), view);
}

/// Entry into `view` by the Timeouts of the others.
fn enter_by_timeouts(e: &mut ConsensusEngine, sks: &Keys, me: u32, view: u64) {
    for sender in (0..4).filter(|sender| *sender != me) {
        let _ = e.process_event(timeout(e, sks, view - 1, sender, QuorumCertificate::genesis()));
    }
    assert_eq!(e.current_view(), view);
}

/// A certificate of `view` for `kind` that this member's key and two others have
/// signed.
fn certificate_with(e: &ConsensusEngine, sks: &Keys, me: u32, kind: OwnKind, view: u64) -> (n42_h2_primitives::bls::BlsSignature, bitvec::vec::BitVec<u8, bitvec::order::Msb0>) {
    let block = B256::repeat_byte(0xA1);
    let bytes = match kind {
        OwnKind::Timeout => e.signing_profile.timeout_message(view),
        OwnKind::CommitVote => e.signing_profile.commit_message(view, block, B256::ZERO),
        _ => e.signing_profile.vote_message(view, block),
    };
    let signers: Vec<u32> = std::iter::once(me).chain((0..4).filter(|sender| *sender != me)).take(3).collect();
    let signatures: Vec<_> = signers.iter().map(|i| e.signing_profile.sign(&sks[*i as usize], &bytes)).collect();
    let aggregate = n42_h2_primitives::bls::AggregateSignature::aggregate(&signatures.iter().collect::<Vec<_>>()).expect("aggregate");
    (aggregate, (0..4).map(|i| signers.contains(&i)).collect())
}

/// Every way in which `view` comes back as one that this key has signed in.
fn shows(e: &mut ConsensusEngine, sks: &Keys, me: u32, kind: OwnKind, view: u64, certificate: bool) {
    let block = B256::repeat_byte(0xA1);
    if !certificate {
        let message = match (kind, vote_of(e, sks, me, view, block)) {
            (OwnKind::Timeout, _) => timeout_of(e, sks, me, view, QuorumCertificate::genesis()),
            (OwnKind::NewView, _) => new_view_of(e, sks, me, view),
            (OwnKind::CommitVote, ConsensusMessage::Vote(Vote { view, block_hash, voter, .. })) => {
                let signature = e.signing_profile.sign(&sks[me as usize], &e.signing_profile.commit_message(view, block, B256::ZERO));
                ConsensusMessage::CommitVote(CommitVote { view, block_hash, voter, signature })
            }
            (_, vote) => vote,
        };
        return e.note_shown(&message, None);
    }
    let (aggregate_signature, signers) = certificate_with(e, sks, me, kind, view);
    if kind == OwnKind::Timeout {
        return e.note_own_timeouts(&TimeoutCertificate { view, aggregate_signature, signers, high_qc: QuorumCertificate::genesis() });
    }
    let commit_qc = QuorumCertificate { view, block_hash: block, aggregate_signature, signers };
    if kind == OwnKind::Vote {
        return e.note_own_quorum(&commit_qc);
    }
    let decide = n42_h2_primitives::consensus::Decide { view, block_hash: block, commit_qc, validator_changes_hash: B256::ZERO };
    e.note_shown(&ConsensusMessage::Decide(decide), None);
}

/// A signature of this key in a view above every mark of a signature here, and at or
/// below the view that this member has entered: it waits for a commit above that
/// view, and signs nothing until then. Marks and the floor in force cover the
/// views up to them.
#[test]
fn a_signature_above_the_marks_counts_below_the_view_entered() {
    let me = follower_of(&[1]);
    for (floor, on_record) in [(None, 1), (Some(0), 1), (Some(4), 4)] {
        for kind in [OwnKind::Vote, OwnKind::CommitVote, OwnKind::Timeout] {
            for certificate in [false, true] {
                for view in [on_record + 1, 9] {
                    let what = format!("{floor:?} {kind:?} {certificate} {view}");
                    let (mut e, sks, mut rx, log) = watching(me);
                    votes_in_view_1(&mut e, &sks);
                    if let Some(floor) = floor {
                        e.set_vote_floor(floor).expect("in force");
                    }
                    enter(&mut e, 9);
                    let _ = sent(&mut rx);
                    assert_eq!(e.highest_signed_view(), 1);
                    shows(&mut e, &sks, me, kind, on_record, certificate);
                    assert_eq!((log.state(), e.vote_floor().is_abstaining()), (None, false), "{what}: on record");
                    shows(&mut e, &sks, me, kind, view, certificate);
                    assert_eq!((log.state(), counted(&log)), (Some((OwnKeyState::Waits, 9)), Some(true)), "{what}");
                    assert_eq!((e.vote_floor(), e.collected_floor()), (&VoteFloor::Given(9), Some(9)), "{what}");
                    let _ = e.on_timeout();
                    assert!(sent(&mut rx).is_empty(), "{what}: nothing is signed");
                    // Once it has come back the next one above its marks halts it.
                    e.own_key_came_back().expect("written");
                    *e.round_state.vote_floor_mut() = VoteFloor::At(10);
                    enter(&mut e, 15);
                    shows(&mut e, &sks, me, kind, 10, certificate);
                    assert_eq!(log.state(), Some((OwnKeyState::CameBack, 9)), "{what}");
                    shows(&mut e, &sks, me, kind, 11, certificate);
                    assert_eq!(log.state(), Some((OwnKeyState::SecondSigner, 11)), "{what}");
                }
            }
        }
    }
}

/// An own NewView of a view above the marks that this member has entered shows
/// nothing, while it signs and while it is halted; one of a later view counts.
#[test]
fn an_own_new_view_of_a_view_entered_shows_nothing() {
    let me = follower_of(&[1]);
    for halted in [false, true] {
        for floor in [None, Some(3)] {
            let (mut e, sks, _rx, log) = watching(me);
            votes_in_view_1(&mut e, &sks);
            if let Some(floor) = floor {
                e.set_vote_floor(floor).expect("in force");
            }
            enter(&mut e, 9);
            if halted {
                e.listen_while_halted(None);
                e.halt_voting("commit_invalid");
                enter(&mut e, 20);
            }
            for view in [5, 9] {
                shows(&mut e, &sks, me, OwnKind::NewView, view, false);
                assert_eq!(log.state(), None, "{halted} {floor:?} {view}");
            }
            let base = e.own_key_news_above();
            assert_eq!(base.map(|base| (base.covers(OwnKind::NewView), base.covers(OwnKind::Vote))), Some((e.current_view(), floor.unwrap_or(1))));
            let later = e.current_view() + 1;
            shows(&mut e, &sks, me, OwnKind::NewView, later, false);
            assert_eq!(log.state(), Some((OwnKeyState::Waits, later)), "{halted} {floor:?}");
        }
    }
}

/// Under a floor that came from view reports every view entered is on record, until
/// an operator raises it. A given one has no such views, also where it was raised by
/// reports.
#[test]
fn a_floor_from_reports_covers_the_views_entered() {
    let me = follower_of(&[1]);
    for (name, wide) in [("ended", true), ("kept", true), ("raised by reports", true), ("raised", false), ("given", false), ("given, then reports", false)] {
        let (mut e, sks, _rx, log) = watching(me);
        match name {
            "ended" | "given" => {
                *e.round_state.vote_floor_mut() = if wide { VoteFloor::Collected(4) } else { VoteFloor::Given(4) };
                e.settle_for_test(4);
            }
            "given, then reports" => {
                e.set_vote_floor(4).expect("in force");
                e.take_collected_floor(5).expect("raised");
            }
            _ => {
                e.note_floor_from_reports(4);
                e.set_vote_floor(if name == "raised" { 5 } else { 4 }).expect("in force");
                if name == "raised by reports" {
                    e.take_collected_floor(5).expect("raised");
                }
            }
        }
        enter(&mut e, 9);
        for certificate in [false, true] {
            shows(&mut e, &sks, me, OwnKind::Vote, 9, certificate);
            assert_eq!(log.state(), (!wide).then_some((OwnKeyState::Waits, 9)), "{name}");
        }
        if wide {
            shows(&mut e, &sks, me, OwnKind::Vote, 10, false);
            assert_eq!(log.state(), Some((OwnKeyState::Waits, 10)), "{name}");
        }
    }
}

/// Whatever a member has signed shows nothing when it comes back later: after the
/// views have passed, in the certificates made of it, and in the next run, which has
/// the marks alone.
#[test]
fn what_a_member_signed_shows_nothing_later() {
    for me in 0..4 {
        let (mut e, sks, mut rx, log) = watching(me);
        let mut out = Vec::new();
        if e.leader_index_for_view(1) == me {
            let block = B256::repeat_byte(0xA1);
            e.remember_test_block(block, B256::ZERO, 1);
            e.process_event(ConsensusEvent::BlockReady(block, None)).expect("the block");
        } else {
            votes_in_view_1(&mut e, &sks);
        }
        for view in 1..6 {
            e.on_timeout().expect("the timer");
            enter_by_timeouts(&mut e, &sks, me, view + 1);
            e.on_timeout().expect("the timer");
            out.extend(sent(&mut rx));
        }
        // In a view that it has not signed in.
        enter(&mut e, 12);
        out.extend(sent(&mut rx));
        shows_nothing_later(e, &sks, me, &out, &log);
    }
}

/// Every message of `out`, which `e` has sent, comes back to it, alone and in a
/// certificate made of it, and to the next run of the member, which has the marks
/// and the floor alone.
fn shows_nothing_later(e: ConsensusEngine, sks: &Keys, me: u32, out: &[ConsensusMessage], log: &Arc<OwnLog>) {
    let marks = (e.round_state.last_voted_view(), e.round_state.last_commit_voted_view());
    let (tx, _next_rx) = mpsc::channel(1024);
    let mut next = ConsensusEngine::with_recovered_state_and_vote_log(
        me, sks[me as usize].clone(), e.epoch_manager.clone(), 60_000, 120_000, tx, e.current_view(), e.locked_qc().clone(),
        e.last_committed_qc().clone(), 0, marks.0, marks.1, log.clone(),
    );
    next.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) });
    next.set_vote_rules(VoteRules::PROFILE1);
    next.watch_own_key(None, None);
    let floor = *e.vote_floor();
    if let VoteFloor::At(at) = floor {
        if e.floor_is_from_reports() {
            next.note_floor_from_reports(at);
        }
        next.set_vote_floor(at).expect("in force");
    }
    for mut run in [e, next] {
        for message in out {
            run.note_shown(message, None);
            if let Some((kind, view)) = match message {
                ConsensusMessage::Vote(m) => Some((OwnKind::Vote, m.view)),
                ConsensusMessage::CommitVote(m) => Some((OwnKind::CommitVote, m.view)),
                ConsensusMessage::Timeout(m) => Some((OwnKind::Timeout, m.view)),
                _ => None,
            } {
                shows(&mut run, sks, me, kind, view, true);
            }
            assert_eq!((log.state(), run.vote_floor()), (None, &floor), "{me}: {message:?}");
        }
    }
}

/// The kinds of `out`, once each.
fn kinds_of(out: &[ConsensusMessage]) -> std::collections::BTreeSet<String> {
    out.iter().map(|message| format!("{message:?}").split('(').next().expect("a name").to_owned()).collect()
}

/// So it is for a commit vote and the certificate made of it, also where the first
/// write of each signature has failed and it was given with a later one.
#[test]
fn a_commit_vote_and_a_signature_written_again_show_nothing_later() {
    let block = B256::repeat_byte(0xA1);
    for me in 0..4 {
        for fails in [false, true] {
            let (mut e, sks, mut rx, log) = watching(me);
            let leads = e.leader_index_for_view(1) == me;
            // The write fails, then an event of another block has it tried again.
            let written = |e: &mut ConsensusEngine, event: ConsensusEvent| {
                log.fail_votes.store(fails, Ordering::Relaxed);
                let _ = e.process_event(event);
                log.fail_votes.store(false, Ordering::Relaxed);
                let _ = e.process_event(ConsensusEvent::BlockImported(B256::repeat_byte(0x99)));
            };
            e.remember_test_block(block, B256::ZERO, 1);
            if leads {
                written(&mut e, ConsensusEvent::BlockReady(block, None));
            } else {
                propose(&mut e, &sks, 1, block, QuorumCertificate::genesis()).expect("the proposal");
            }
            written(&mut e, ConsensusEvent::BlockImported(block));
            assert_eq!(e.round_state.last_voted_view(), 1, "{me}, {fails}");
            if leads {
                for voter in (0..4).filter(|voter| *voter != me) {
                    let vote = vote_of(&e, &sks, voter, 1, block);
                    let _ = e.process_event(ConsensusEvent::Message(vote));
                }
            } else {
                let set = e.epoch_manager.current_validator_set().clone();
                let qc = super::profile1_tests::prepare_qc(&e, &sks, &set, 1, block);
                let prepared = n42_h2_primitives::consensus::PrepareQC { view: 1, block_hash: block, qc };
                e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(prepared))).expect("the PrepareQC");
            }
            written(&mut e, ConsensusEvent::BlockDurable(block));
            assert_eq!(e.round_state.last_commit_voted_view(), 1, "{me}, {fails}");
            let mut out = sent(&mut rx);
            if leads {
                // Its own votes are counted here and not sent.
                out.push(vote_of(&e, &sks, me, 1, block));
                let signature = e.signing_profile.sign(&sks[me as usize], &e.signing_profile.commit_message(1, block, B256::ZERO));
                out.push(ConsensusMessage::CommitVote(CommitVote { view: 1, block_hash: block, voter: me, signature }));
            }
            // The Timeout of the next view, its write failing first.
            enter(&mut e, 2);
            log.fail_votes.store(fails, Ordering::Relaxed);
            assert_eq!(e.on_timeout().is_err(), fails);
            log.fail_votes.store(false, Ordering::Relaxed);
            e.on_timeout().expect("the timer again");
            enter(&mut e, 9);
            out.extend(sent(&mut rx));
            let kinds = kinds_of(&out);
            assert!(["Vote", "CommitVote", "Timeout"].iter().all(|kind| kinds.contains(*kind)), "{me}, {fails}: {kinds:?}");
            shows_nothing_later(e, &sks, me, &out, &log);
        }
    }
}

/// So it is for a Timeout of a view behind, given when another member asks for it.
#[test]
fn a_timeout_for_a_view_behind_shows_nothing_later() {
    for me in 0..4 {
        let (mut e, sks, mut rx, log) = watching(me);
        enter(&mut e, 6);
        e.on_timeout().expect("the timer");
        let asks = timeout(&e, &sks, 4, (me + 1) % 4, QuorumCertificate::genesis());
        e.process_event(asks).expect("a member behind");
        enter(&mut e, 9);
        let out = sent(&mut rx);
        assert!(out.iter().any(|message| matches!(message, ConsensusMessage::Timeout(m) if m.view == 4)), "{me}: {out:?}");
        shows_nothing_later(e, &sks, me, &out, &log);
    }
}

/// So it is for what a member signs after a floor has come into force: at once at a
/// first start, or with a commit above a floor that was given or collected. That is
/// Timeouts and NewViews up to the floor, and votes above it.
#[test]
fn what_is_signed_after_the_end_of_a_floor_shows_nothing_later() {
    let block = B256::repeat_byte(0xA9);
    for me in 0..4 {
        for floor in ["at once", "given", "collected"] {
            let (mut e, sks, mut rx, log) = watching(me);
            let mut out = Vec::new();
            match floor {
                "at once" => e.set_vote_floor(8).expect("in force"),
                "given" => {
                    e.abstain_without_floor();
                    e.abstain_under_given_floor(8).expect("recorded");
                }
                _ => {
                    e.abstain_without_floor();
                    e.take_collected_floor(8).expect("recorded");
                }
            }
            e.on_timeout().expect("the timer");
            assert_eq!(sent(&mut rx).is_empty(), floor != "at once", "{me}, {floor}");
            let others: Vec<u32> = (0..4).filter(|sender| *sender != me).collect();
            let signatures: Vec<_> = others.iter().map(|i| e.signing_profile.sign(&sks[*i as usize], &e.signing_profile.commit_message(9, block, B256::ZERO))).collect();
            let commit_qc = QuorumCertificate {
                view: 9,
                block_hash: block,
                aggregate_signature: n42_h2_primitives::bls::AggregateSignature::aggregate(&signatures.iter().collect::<Vec<_>>()).expect("aggregate"),
                signers: (0..4).map(|i| others.contains(&i)).collect(),
            };
            let decide = n42_h2_primitives::consensus::Decide { view: 9, block_hash: block, commit_qc, validator_changes_hash: B256::ZERO };
            e.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(decide))).expect("the commit");
            e.process_event(ConsensusEvent::BlockDurable(block)).expect("durable");
            e.settle_collected_floor().expect("written");
            assert!(matches!(e.vote_floor(), VoteFloor::At(_)), "{me}, {floor}: {:?}", e.vote_floor());
            assert_eq!(e.floor_is_from_reports(), floor == "collected");
            for view in 10..15 {
                assert_eq!(e.current_view(), view, "{me}, {floor}");
                e.on_timeout().expect("the timer");
                enter_by_timeouts(&mut e, &sks, me, view + 1);
                out.extend(sent(&mut rx));
            }
            // A vote above the floor.
            let view = e.current_view();
            let (parent, voted) = (e.locked_qc().block_hash, B256::repeat_byte(0xA1));
            if e.leader_index_for_view(view) != me {
                e.remember_test_block(voted, parent, view);
                let justify = e.locked_qc().clone();
                propose(&mut e, &sks, view, voted, justify).expect("the proposal");
                e.process_event(ConsensusEvent::BlockImported(voted)).expect("the import");
                assert_eq!(e.round_state.last_voted_view(), view, "{me}, {floor}");
            }
            out.extend(sent(&mut rx));
            let kinds = kinds_of(&out);
            assert!(kinds.contains("Timeout") && kinds.contains("NewView"), "{me}, {floor}: {kinds:?}");
            enter(&mut e, 30);
            shows_nothing_later(e, &sks, me, &out, &log);
        }
    }
}

/// Two blocks of one view under one key: both messages are kept, and nothing is
/// signed any more, not even a Timeout.
#[test]
fn a_second_block_of_a_view_ends_all_signing() {
    let me = follower_of(&[1]);
    let (mut e, sks, mut rx, log) = watching(me);
    let block = votes_in_view_1(&mut e, &sks);
    e.note_shown(&vote_of(&e, &sks, me, 1, block), None);
    assert_eq!(log.state(), None, "the same block");
    let other = B256::repeat_byte(0xA2);
    e.note_shown(&vote_of(&e, &sks, me, 1, other), None);
    assert_eq!(log.state(), Some((OwnKeyState::DoubleSigned, 1)));
    let kept = log.kept.lock().expect("kept").clone().expect("a record").messages;
    let named: Vec<_> = kept.iter().map(|message| (message.kind, message.view, message.block_hash)).collect();
    assert_eq!(named, [(OwnKind::Vote, 1, Some(block)), (OwnKind::Vote, 1, Some(other))]);
    let identity = H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) };
    let bytes = kept[1].message.as_ref().expect("the heard one in full");
    assert_eq!((kept[0].message.is_some(), n42_h2_wire::h2_v4::decode_envelope(bytes, identity).is_ok()), (false, true));
    let _ = sent(&mut rx);
    e.on_timeout().expect("the timer");
    assert!(sent(&mut rx).is_empty());
    assert!(e.set_vote_floor(9).is_err() && e.vote_floor().is_abstaining(), "no floor ends it");
}

/// A second block of a view signed here halts at any time: in each wait, after
/// the return, and beside a halt that people could let go on. The same block
/// again changes nothing.
#[test]
fn a_second_block_of_a_view_halts_in_every_wait() {
    use crate::protocol::own_key::BarredFloor;
    let me = follower_of(&[1]);
    let (block, other) = (B256::repeat_byte(0xA1), B256::repeat_byte(0xA2));
    let waits = [
        "signs", "no floor", "collected", "given", "handed", "held", "barred, collected", "barred, given", "heard", "came back", "second signer",
    ];
    for wait in waits {
        for kind in [OwnKind::Proposal, OwnKind::Vote, OwnKind::CommitVote] {
            let (mut e, sks, _rx, log) = watching(me);
            e.note_own_signature(kind, 1, block);
            let floor = match wait {
                "signs" => VoteFloor::Off,
                "collected" => VoteFloor::Collected(50),
                "given" | "held" => VoteFloor::Given(50),
                "handed" => VoteFloor::Handed(50),
                "no floor" | "barred, collected" | "barred, given" => VoteFloor::Abstaining,
                _ => {
                    e.note_shown(&vote_of(&e, &sks, me, 50, block), None);
                    VoteFloor::Given(50)
                }
            };
            *e.round_state.vote_floor_mut() = floor;
            e.entry.held = wait == "held";
            if wait.starts_with("barred") {
                e.note_barred_floor(BarredFloor { floor: 50, given: wait == "barred, given" });
            }
            if matches!(wait, "came back" | "second signer") {
                e.own_key_came_back().expect("written");
                *e.round_state.vote_floor_mut() = VoteFloor::At(51);
            }
            if wait == "second signer" {
                e.note_shown(&vote_of(&e, &sks, me, 60, block), None);
            }
            let before = log.state();
            let state = match wait {
                "heard" => Some((OwnKeyState::Waits, 50)),
                "came back" => Some((OwnKeyState::CameBack, 50)),
                "second signer" => Some((OwnKeyState::SecondSigner, 60)),
                _ => None,
            };
            assert_eq!(before, state, "{wait}: {kind:?}");

            let signed = |e: &ConsensusEngine, block_hash| match (kind, vote_of(e, &sks, me, 1, block_hash)) {
                (OwnKind::Proposal, _) => {
                    let mut proposal = super::profile1_tests::proposal(e, &sks, 1, block_hash, QuorumCertificate::genesis());
                    proposal.proposer = me;
                    ConsensusMessage::Proposal(proposal)
                }
                (OwnKind::CommitVote, ConsensusMessage::Vote(Vote { view, block_hash, voter, signature })) => {
                    ConsensusMessage::CommitVote(CommitVote { view, block_hash, voter, signature })
                }
                (_, vote) => vote,
            };
            e.note_shown(&signed(&e, block), None);
            assert_eq!(log.state(), before, "{wait}: {kind:?}: the same block");
            e.note_shown(&signed(&e, other), None);
            let view = before.map_or(1, |(_, view)| view);
            assert_eq!(log.state(), Some((OwnKeyState::DoubleSigned, view)), "{wait}: {kind:?}");
            assert_eq!(e.vote_floor(), &VoteFloor::Abstaining, "{wait}: {kind:?}");
            assert!(e.own_key_bars_the_end(), "{wait}: {kind:?}: no commit ends it");
            // Nothing that comes later takes its place.
            e.note_shown(&vote_of(&e, &sks, me, 70, block), None);
            assert_eq!(log.state(), Some((OwnKeyState::DoubleSigned, view)), "{wait}: {kind:?}");
        }
    }
}

/// A member that signed until it was halted and follows on since: a message counts
/// above what was on record at the halt, not above the view it has followed to. The
/// first base stays, and a second block of a view signed here is a halt of its own.
#[test]
fn a_halted_member_listens_from_where_it_halted() {
    let me = follower_of(&[1]);
    for started_halted in [false, true] {
        let (mut e, sks, _rx, log) = watching(me);
        let block = B256::repeat_byte(0xA1);
        e.note_own_signature(OwnKind::Vote, 1, block);
        if started_halted {
            e.abstain_without_floor();
            e.listen_while_halted(Some(OnRecord { signed: 3, entered: 3 }));
        } else {
            e.set_vote_floor(3).expect("in force");
            e.listen_while_halted(None);
        }
        e.halt_voting("commit_invalid");
        for view in 1..9 {
            for sender in (0..4).filter(|sender| *sender != me) {
                let _ = e.process_event(timeout(&e, &sks, view, sender, QuorumCertificate::genesis()));
            }
        }
        assert_eq!(e.current_view(), 9, "it follows on");
        // A later base changes nothing.
        e.listen_while_halted(Some(OnRecord { signed: 100, entered: 100 }));
        e.listen_while_halted(None);
        e.note_shown(&vote_of(&e, &sks, me, 3, block), None);
        assert_eq!(log.state(), None, "on record when it halted");
        for (view, highest) in [(4, 4), (6, 6), (5, 6)] {
            e.note_shown(&vote_of(&e, &sks, me, view, block), None);
            assert_eq!(log.state(), Some((OwnKeyState::Waits, highest)), "{started_halted}, {view}");
        }
        assert_eq!(log.kept.lock().expect("kept").as_ref().map(|record| record.counted), Some(true));
        assert!(e.vote_floor().is_abstaining());
        e.note_shown(&vote_of(&e, &sks, me, 1, B256::repeat_byte(0xA2)), None);
        assert_eq!((log.state(), e.voting_halted()), (Some((OwnKeyState::DoubleSigned, 6)), Some("commit_invalid")));
    }
}

/// A member that waited or abstained when it was halted goes on by its floor.
#[test]
fn a_halted_member_with_a_floor_goes_on_by_it() {
    let me = follower_of(&[1]);
    for (floor, counted) in [(VoteFloor::Given(20), true), (VoteFloor::Handed(20), true), (VoteFloor::Collected(20), false)] {
        let (mut e, sks, _rx, log) = watching(me);
        *e.round_state.vote_floor_mut() = floor;
        e.listen_while_halted(None);
        e.halt_voting("commit_invalid");
        for (view, state) in [(20, None), (21, Some((OwnKeyState::Waits, 21)))] {
            e.note_shown(&vote_of(&e, &sks, me, view, B256::repeat_byte(0xB0)), None);
            assert_eq!(log.state(), state, "{floor:?}");
        }
        assert_eq!(log.kept.lock().expect("kept").as_ref().map(|record| record.counted), Some(counted), "{floor:?}");
    }
}

/// A Timeout of a view that the record names may come with any certificate, and
/// where nothing is kept for a view and kind an old message says nothing new.
#[test]
fn other_certificates_and_empty_places_show_nothing() {
    let me = follower_of(&[1]);
    let (mut e, sks, _rx, log) = watching(me);
    e.set_vote_floor(20).expect("a floor");
    let old = B256::repeat_byte(0xB0);
    let mut later = QuorumCertificate::genesis();
    later.view = 5;
    for message in [
        timeout_of(&e, &sks, me, 9, QuorumCertificate::genesis()),
        timeout_of(&e, &sks, me, 9, later),
        vote_of(&e, &sks, me, 20, old),
        vote_of(&e, &sks, me, 20, B256::repeat_byte(0xB1)),
        vote_of(&e, &sks, me, 1, old),
    ] {
        e.note_shown(&message, None);
        assert_eq!((log.state(), e.vote_floor()), (None, &VoteFloor::At(20)), "{message:?}");
    }
    e.note_shown(&vote_of(&e, &sks, me, 21, old), None);
    assert_eq!((log.state(), e.vote_floor()), (Some((OwnKeyState::Waits, 21)), &VoteFloor::Given(21)));
}

/// What cannot be written is in force all the same, and is tried again.
#[test]
fn a_record_that_cannot_be_written_stops_signing_until_it_is() {
    let me = follower_of(&[1]);
    let (mut e, sks, mut rx, log) = watching(me);
    log.fail.store(true, Ordering::Relaxed);
    e.note_shown(&vote_of(&e, &sks, me, 7, B256::repeat_byte(0xC0)), None);
    e.on_timeout().expect("the timer");
    assert!(sent(&mut rx).is_empty(), "nothing is signed");
    assert!(e.own_key_bars_the_end(), "nor does any commit end it");
    log.fail.store(false, Ordering::Relaxed);
    assert_eq!(log.state(), None);
    e.record_floor_bar();
    assert_eq!((log.state(), e.own_key_bars_the_end()), (Some((OwnKeyState::Waits, 7)), false));
}

/// A member without a floor keeps the least one first: the message that raised it
/// is not on the disk without it.
#[test]
fn a_message_is_not_recorded_before_the_least_floor_it_raised() {
    let me = follower_of(&[1]);
    let (mut e, sks, _rx, log) = watching(me);
    e.abstain_without_floor();
    log.fail_least.store(true, Ordering::Relaxed);
    e.note_shown(&vote_of(&e, &sks, me, 7, B256::repeat_byte(0xC0)), None);
    assert_eq!((log.state(), e.own_key_bars_the_end()), (None, true));
    e.record_floor_bar();
    assert_eq!(log.state(), None, "still not written");
    log.fail_least.store(false, Ordering::Relaxed);
    e.record_floor_bar();
    assert_eq!((log.state(), e.own_key_bars_the_end()), (Some((OwnKeyState::Waits, 7)), false));
}

/// A loss is over with the abstention it came in.
#[test]
fn a_loss_from_an_abstention_that_ended_is_not_kept_for_the_next() {
    let me = follower_of(&[1]);
    for ended in [false, true] {
        let (mut e, sks, _rx, log) = watching(me);
        e.abstain_without_floor();
        assert!(!e.drop_collected_floor(), "no floor in force");
        if ended {
            e.set_vote_floor(0).expect("in force");
        }
        e.note_shown(&vote_of(&e, &sks, me, 7, B256::repeat_byte(0xC0)), None);
        assert_eq!(log.kept.lock().expect("kept").as_ref().map(|record| (record.view, record.floor_lost)), Some((7, !ended)));
    }
}

/// The messages of the others are told apart by the index they name: nothing
/// more is done for them, whatever they carry. So is one that names this member
/// under a key that is not its own.
#[test]
fn messages_of_others_are_not_looked_into() {
    let me = follower_of(&[1]);
    let (mut e, sks, _rx, log) = watching(me);
    for other in (0..4).filter(|other| *other != me) {
        e.note_shown(&vote_of(&e, &sks, other, 50, B256::repeat_byte(0xD0)), None);
    }
    assert_eq!((e.own_messages_seen(), log.state()), (0, None));
    e.secret_key = key(0x77);
    e.note_shown(&vote_of(&e, &sks, me, 50, B256::repeat_byte(0xD0)), None);
    assert_eq!((e.own_messages_seen(), log.state()), (0, None));
    // An engine that does not watch behaves as before.
    let (mut plain, sks, ..) = engine(me, true, VoteRules::PROFILE1);
    plain.note_shown(&vote_of(&plain, &sks, me, 50, B256::repeat_byte(0xD0)), None);
    assert_eq!(plain.vote_floor(), &VoteFloor::Off);
}

/// A Timeout whose write failed does not leave: not with the timer, nor when the
/// timer runs again, nor on the return from catch-up. The write that succeeds
/// lets it go.
#[test]
fn a_timeout_that_is_not_on_record_does_not_leave() {
    let (mut e, _, mut rx, log) = watching(follower_of(&[1]));
    e.vote_log_fatal_after = 0;
    log.fail_votes.store(true, Ordering::Relaxed);
    for road in ["the timer", "the timer again", "the return", "a restart"] {
        let done = match road {
            "the return" => e.announce_view().map(drop),
            "a restart" => e.announce_view_after_restart().map(drop),
            _ => e.on_timeout(),
        };
        assert!(done.is_err(), "{road}");
        assert!(sent(&mut rx).is_empty(), "{road}");
        assert_eq!((e.last_voted_view(), e.last_commit_voted_view()), (0, 0), "{road}");
    }
    log.fail_votes.store(false, Ordering::Relaxed);
    assert!(e.announce_view().expect("written"));
    assert!(matches!(sent(&mut rx)[..], [ConsensusMessage::Timeout(TimeoutMessage { view: 1, .. })]));
    assert_eq!((e.last_voted_view(), e.last_commit_voted_view()), (1, 1));
}

/// A signature that names no chain may be one for another chain: it shows
/// nothing.
#[test]
fn only_signatures_that_name_the_chain_count() {
    let me = follower_of(&[1]);
    let (mut e, sks, _rx, log) = watching(me);
    let v4 = e.signing_profile;
    for profile in [ConsensusSigningProfile::Gov5Legacy, ConsensusSigningProfile::Native] {
        e.signing_profile = profile;
        e.note_shown(&vote_of(&e, &sks, me, 50, B256::repeat_byte(0xD0)), None);
        e.note_shown(&timeout_of(&e, &sks, me, 51, QuorumCertificate::genesis()), None);
        assert_eq!((e.own_messages_seen(), log.state(), e.vote_floor()), (0, None, &VoteFloor::Off), "{profile:?}");
    }
    e.signing_profile = v4;
    e.note_shown(&vote_of(&e, &sks, me, 50, B256::repeat_byte(0xD0)), None);
    assert_eq!(log.state(), Some((OwnKeyState::Waits, 50)));
}

/// A waiting member names what it hears at a bounded rate, and each message
/// raises the view on the disk all the same. Under a barred floor a message
/// counts by how the floor came.
#[test]
fn a_waiting_member_says_it_once_a_minute() {
    let me = follower_of(&[1]);
    for given in [false, true] {
        let (mut e, sks, _rx, log) = watching(me);
        e.abstain_without_floor();
        e.note_barred_floor(crate::protocol::own_key::BarredFloor { floor: 20, given });
        for view in [20, 30, 29, 31, 32] {
            e.note_shown(&timeout_of(&e, &sks, me, view, QuorumCertificate::genesis()), None);
        }
        assert_eq!((log.state(), e.own_key_lines()), (Some((OwnKeyState::Waits, 32)), 1));
        assert_eq!(log.kept.lock().expect("kept").as_ref().map(|record| record.counted), Some(given));
    }
}

/// S and F of the handover file in the tests below.
const HANDED: HandedRange = HandedRange { signed_up_to: 20, up_to: Some(32) };

fn counted(log: &OwnLog) -> Option<bool> {
    log.kept.lock().expect("kept").as_ref().map(|record| record.counted)
}

/// While a member waits that a handover file started, a message counts above the
/// highest view the file names, and raises the floor only when it is above that.
/// The handed lock ends nothing then. In each wait, a held and a barred one too.
#[test]
fn a_message_above_the_views_of_a_handover_file_counts_in_the_wait() {
    use crate::protocol::own_key::BarredFloor;
    let me = follower_of(&[1]);
    for wait in ["handed", "given", "held", "barred"] {
        for (view, floor) in [(21, 32), (32, 32), (33, 33)] {
            let (mut e, sks, _rx, log) = watching(me);
            e.note_handed_range(HANDED);
            *e.round_state.vote_floor_mut() = match wait {
                "handed" => VoteFloor::Handed(32),
                "barred" => VoteFloor::Abstaining,
                _ => VoteFloor::Given(32),
            };
            e.entry.held = wait == "held";
            if wait == "barred" {
                e.note_barred_floor(BarredFloor { floor: 32, given: true });
            }
            let old = [
                vote_of(&e, &sks, me, 20, B256::repeat_byte(0xB0)),
                timeout_of(&e, &sks, me, 20, QuorumCertificate::genesis()),
                vote_of(&e, &sks, me, 3, B256::repeat_byte(0xB0)),
            ];
            for message in old {
                e.note_shown(&message, None);
            }
            assert_eq!((log.state(), e.waits_for_handed_lock()), (None, wait == "handed"), "{wait}");
            e.note_shown(&timeout_of(&e, &sks, me, view, QuorumCertificate::genesis()), None);
            assert_eq!((log.state(), counted(&log)), (Some((OwnKeyState::Waits, view)), Some(true)), "{wait}: {view}");
            assert!(!e.waits_for_handed_lock(), "{wait}: {view}");
            if wait == "barred" {
                assert_eq!(e.vote_floor(), &VoteFloor::Abstaining);
            } else {
                assert_eq!((e.vote_floor(), e.collected_floor()), (&VoteFloor::Given(floor), Some(floor)), "{wait}: {view}");
            }
            // A further one counts above the floor only, raises the view and halts nothing.
            for low in [21, 32] {
                e.note_shown(&vote_of(&e, &sks, me, low, B256::repeat_byte(0xB1)), None);
                assert_eq!(log.state(), Some((OwnKeyState::Waits, view)), "{wait}: {view}");
            }
            e.note_shown(&vote_of(&e, &sks, me, 40, B256::repeat_byte(0xB1)), None);
            assert_eq!(log.state(), Some((OwnKeyState::Waits, 40)), "{wait}: {view}");
        }
    }
}

/// Without a handover file a message at or below a given floor shows nothing,
/// and under a collected one it does not either.
#[test]
fn other_floors_cover_what_is_below_them() {
    let me = follower_of(&[1]);
    for (floor, handed) in [(VoteFloor::Given(32), false), (VoteFloor::Handed(32), false), (VoteFloor::Collected(32), true)] {
        let (mut e, sks, _rx, log) = watching(me);
        if handed {
            e.note_handed_range(HANDED);
        }
        *e.round_state.vote_floor_mut() = floor;
        e.note_shown(&vote_of(&e, &sks, me, 32, B256::repeat_byte(0xB0)), None);
        assert_eq!((log.state(), e.vote_floor()), (None, &floor));
    }
}

/// Member `me` after the return from a start with a handover file, in view 30.
fn returned(me: u32) -> Rig {
    let (mut e, sks, mut rx, log) = watching(me);
    e.note_handed_range(HANDED);
    e.set_vote_floor(32).expect("in force");
    for sender in (0..4).filter(|sender| *sender != me) {
        let _ = e.process_event(timeout(&e, &sks, 29, sender, QuorumCertificate::genesis()));
    }
    assert_eq!(e.current_view(), 30);
    let _ = sent(&mut rx);
    (e, sks, rx, log)
}

/// After the return a vote from between the views of the file and its floor is
/// no old one: the member waits again, for a commit above everything on record.
/// From then on that record alone decides: the same message, and another one from
/// between the two, change nothing during the wait and after it. One above
/// everything on record halts after it.
#[test]
fn a_vote_between_the_file_and_its_floor_counts_after_the_return() {
    let me = follower_of(&[1]);
    let (block, other) = (B256::repeat_byte(0xB0), B256::repeat_byte(0xB1));
    for kind in [OwnKind::Proposal, OwnKind::Vote, OwnKind::CommitVote] {
        for (view, entered, base) in [(21, 30, 32), (32, 30, 32), (32, 50, 50)] {
            let (mut e, sks, _rx, log) = returned(me);
            if entered > 30 {
                for sender in (0..4).filter(|sender| *sender != me) {
                    let _ = e.process_event(timeout(&e, &sks, entered - 1, sender, QuorumCertificate::genesis()));
                }
                assert_eq!(e.current_view(), entered);
            }
            let message = |e: &ConsensusEngine, view, block| match (kind, vote_of(e, &sks, me, view, block)) {
                (OwnKind::Proposal, _) => {
                    let mut proposal = super::profile1_tests::proposal(e, &sks, view, block, QuorumCertificate::genesis());
                    proposal.proposer = me;
                    ConsensusMessage::Proposal(proposal)
                }
                (OwnKind::CommitVote, ConsensusMessage::Vote(Vote { view, block_hash, voter, signature })) => {
                    ConsensusMessage::CommitVote(CommitVote { view, block_hash, voter, signature })
                }
                (_, vote) => vote,
            };
            // What the file names is old.
            e.note_shown(&message(&e, 20, block), None);
            assert_eq!((log.state(), e.vote_floor()), (None, &VoteFloor::At(32)));
            // Also where this process kept the same block for that view.
            e.note_own_signature(kind, view, block);
            for _ in 0..2 {
                e.note_shown(&message(&e, view, block), None);
                assert_eq!((log.state(), counted(&log)), (Some((OwnKeyState::Waits, base)), Some(true)), "{kind:?} {view}");
                assert_eq!((e.vote_floor(), e.collected_floor()), (&VoteFloor::Given(base), Some(base)), "{kind:?} {view}");
            }
            let first = log.kept.lock().expect("kept").clone().expect("a record").messages;
            assert_eq!(first.iter().map(|heard| (heard.kind, heard.view)).collect::<Vec<_>>(), [(kind, view)]);
            // Another one in the wait raises nothing.
            e.note_shown(&message(&e, 24, other), None);
            assert_eq!(log.state(), Some((OwnKeyState::Waits, base)));

            e.own_key_came_back().expect("written");
            *e.round_state.vote_floor_mut() = VoteFloor::At(base + 1);
            e.note_shown(&message(&e, view, block), None);
            e.note_shown(&message(&e, 25, other), None);
            e.note_shown(&message(&e, 32, block), None);
            let on_record = base.max(entered).max(base + 1);
            e.note_shown(&message(&e, on_record, block), None);
            assert_eq!((log.state(), e.vote_floor()), (Some((OwnKeyState::CameBack, base)), &VoteFloor::At(base + 1)), "{kind:?} {view}");
            e.note_shown(&message(&e, on_record + 1, other), None);
            let halted = (Some((OwnKeyState::SecondSigner, on_record + 1)), &VoteFloor::Abstaining);
            assert_eq!((log.state(), e.vote_floor()), halted, "{kind:?} {view}");
        }
    }
}

/// The floor that the handed lock's block ends the wait under is the upper end, and
/// a later end does not change it. A commit that ends the first wait leaves no such
/// views.
#[test]
fn the_end_by_the_lock_names_the_upper_end() {
    let me = follower_of(&[1]);
    for (floor, up_to) in [(VoteFloor::Handed(40), Some(40)), (VoteFloor::Given(40), None)] {
        let (mut e, sks, _rx, log) = watching(me);
        e.note_handed_range(HandedRange { signed_up_to: 20, up_to: None });
        *e.round_state.vote_floor_mut() = floor;
        e.note_end_of_the_wait(40, matches!(floor, VoteFloor::Handed(_)));
        e.note_end_of_the_wait(50, false);
        *e.round_state.vote_floor_mut() = VoteFloor::At(50);
        e.note_shown(&vote_of(&e, &sks, me, 41, B256::repeat_byte(0xB0)), None);
        assert_eq!(log.state(), None, "{up_to:?}");
        e.note_shown(&vote_of(&e, &sks, me, 40, B256::repeat_byte(0xB0)), None);
        assert_eq!(log.state(), up_to.map(|_| (OwnKeyState::Waits, 50)), "{up_to:?}");
    }
}

/// After one that was counted in the wait nothing from between the file and its
/// floor counts, and one above the floor halts after the return.
#[test]
fn one_counted_in_the_wait_ends_the_views_of_the_file() {
    let me = follower_of(&[1]);
    let (mut e, sks, _rx, log) = watching(me);
    e.note_handed_range(HANDED);
    *e.round_state.vote_floor_mut() = VoteFloor::Handed(32);
    e.note_shown(&vote_of(&e, &sks, me, 21, B256::repeat_byte(0xB0)), None);
    e.own_key_came_back().expect("written");
    *e.round_state.vote_floor_mut() = VoteFloor::At(33);
    for view in [21, 22, 32, 33] {
        e.note_shown(&vote_of(&e, &sks, me, view, B256::repeat_byte(0xB0)), None);
        assert_eq!((log.state(), e.vote_floor()), (Some((OwnKeyState::CameBack, 21)), &VoteFloor::At(33)), "{view}");
    }
    e.note_shown(&vote_of(&e, &sks, me, 34, B256::repeat_byte(0xB0)), None);
    assert_eq!((log.state(), e.vote_floor()), (Some((OwnKeyState::SecondSigner, 34)), &VoteFloor::Abstaining));
}

/// A message that was heard under a collected floor is on record and not counted:
/// it is no new one, and another one from between the file and its floor counts.
#[test]
fn one_that_was_not_counted_leaves_the_views_of_the_file() {
    let me = follower_of(&[1]);
    let (mut e, sks, _rx, log) = watching(me);
    let block = B256::repeat_byte(0xB0);
    let named = OwnMessage { kind: OwnKind::Vote, view: 25, block_hash: Some(block), message: None };
    e.watch_own_key(Some(OwnKeyRecord { state: OwnKeyState::CameBack, view: 25, counted: false, messages: vec![named], floor_lost: false }), None);
    e.note_handed_range(HANDED);
    e.set_vote_floor(32).expect("in force");
    e.note_shown(&vote_of(&e, &sks, me, 25, block), None);
    assert_eq!((log.state(), e.vote_floor()), (None, &VoteFloor::At(32)));
    e.note_shown(&vote_of(&e, &sks, me, 24, block), None);
    assert_eq!((log.state(), counted(&log)), (Some((OwnKeyState::Waits, 32)), Some(true)));
}

/// No floor bars a Timeout or a NewView: after the return a member signs them at
/// and below its floor as well, and they show nothing when they come back. One of
/// a later view than it has signed in, or entered, does.
#[test]
fn own_timeouts_below_the_floor_show_nothing() {
    let mut kinds = std::collections::BTreeSet::new();
    for me in 0..4 {
        let (mut e, sks, mut rx, log) = returned(me);
        for view in 30..32 {
            e.on_timeout().expect("the timer");
            for sender in (0..4).filter(|sender| *sender != me) {
                let _ = e.process_event(timeout(&e, &sks, view, sender, QuorumCertificate::genesis()));
            }
            for message in sent(&mut rx) {
                kinds.insert(format!("{message:?}").split('(').next().expect("a name").to_owned());
                e.note_shown(&message, None);
                assert_eq!((log.state(), e.vote_floor()), (None, &VoteFloor::At(32)), "{message:?}");
            }
        }
        assert_eq!(e.current_view(), 32);
        // Entered, and no Timeout signed in it.
        e.note_shown(&timeout_of(&e, &sks, me, 32, QuorumCertificate::genesis()), None);
        assert_eq!(log.state(), Some((OwnKeyState::Waits, 32)), "{me}");
    }
    assert_eq!(kinds.into_iter().collect::<Vec<_>>(), ["NewView", "Timeout"]);
}

/// A member that is halted for another reason hears such a message as well: the
/// first one is counted and leaves a wait. After a counted one only what is above
/// its record counts, and halts.
#[test]
fn a_halted_member_hears_a_message_between_the_file_and_its_floor() {
    let me = follower_of(&[1]);
    for before in [false, true] {
        for started_halted in [false, true] {
            let (mut e, sks, _rx, log) = watching(me);
            let block = B256::repeat_byte(0xB0);
            if before {
                let record = OwnKeyRecord { state: OwnKeyState::CameBack, view: 21, counted: true, messages: Vec::new(), floor_lost: false };
                e.watch_own_key(Some(record), None);
            }
            e.note_handed_range(HANDED);
            if started_halted {
                e.abstain_without_floor();
                e.listen_while_halted(Some(OnRecord { signed: 40, entered: 40 }));
            } else {
                e.set_vote_floor(40).expect("in force");
                e.listen_while_halted(None);
            }
            e.note_shown(&vote_of(&e, &sks, me, 20, block), None);
            assert_eq!(log.state(), None);
            for view in [30, 31, 40] {
                e.note_shown(&vote_of(&e, &sks, me, view, block), None);
                let heard = if before { (None, None) } else { (Some((OwnKeyState::Waits, 40)), Some(true)) };
                assert_eq!((log.state(), counted(&log)), heard, "{started_halted}: {view}");
            }
            e.note_shown(&vote_of(&e, &sks, me, 41, block), None);
            let state = if before { OwnKeyState::SecondSigner } else { OwnKeyState::Waits };
            assert_eq!(log.state(), Some((state, 41)), "{started_halted}: above its record");
            assert!(e.vote_floor().is_abstaining());
        }
    }
}

/// In the wait after the return a message above everything waited for raises the
/// view, one that is not changes nothing, and none halts. After that wait the
/// first one above the record does.
#[test]
fn the_wait_after_the_return_halts_nothing() {
    let me = follower_of(&[1]);
    let (mut e, sks, _rx, log) = returned(me);
    let block = B256::repeat_byte(0xB0);
    for (view, highest) in [(32, 32), (25, 32), (35, 35), (33, 35)] {
        e.note_shown(&vote_of(&e, &sks, me, view, block), None);
        assert_eq!((log.state(), e.vote_floor()), (Some((OwnKeyState::Waits, highest)), &VoteFloor::Given(highest)), "{view}");
    }
    e.own_key_came_back().expect("written");
    *e.round_state.vote_floor_mut() = VoteFloor::At(37);
    e.note_shown(&vote_of(&e, &sks, me, 37, block), None);
    assert_eq!(log.state(), Some((OwnKeyState::CameBack, 35)));
    e.note_shown(&vote_of(&e, &sks, me, 38, block), None);
    assert_eq!(log.state(), Some((OwnKeyState::SecondSigner, 38)));
}

/// A NewView from between the file and its floor counts above the view that the
/// member has entered after the return, and in the wait above the file.
#[test]
fn a_new_view_counts_above_the_view_entered() {
    let me = follower_of(&[1]);
    let new_view = |e: &ConsensusEngine, sks: &Keys, view: u64| new_view_of(e, sks, me, view);
    let (mut e, sks, _rx, log) = returned(me);
    e.note_shown(&new_view(&e, &sks, 30), None);
    assert_eq!((log.state(), e.vote_floor()), (None, &VoteFloor::At(32)));
    e.note_shown(&new_view(&e, &sks, 31), None);
    assert_eq!((log.state(), counted(&log)), (Some((OwnKeyState::Waits, 32)), Some(true)));

    let (mut e, sks, _rx, log) = watching(me);
    e.note_handed_range(HANDED);
    *e.round_state.vote_floor_mut() = VoteFloor::Handed(32);
    e.note_shown(&new_view(&e, &sks, 20), None);
    assert_eq!(log.state(), None);
    e.note_shown(&new_view(&e, &sks, 21), None);
    assert_eq!((log.state(), e.vote_floor()), (Some((OwnKeyState::Waits, 21)), &VoteFloor::Given(32)));
}

/// A member that waited when it stopped waits for the same view after its next
/// start, also where the floor of that start is lower, and none given at all.
#[test]
fn the_view_waited_for_is_kept_over_a_restart() {
    let me = follower_of(&[1]);
    let waits = OwnKeyRecord { state: OwnKeyState::Waits, view: 40, counted: true, messages: Vec::new(), floor_lost: false };
    for floor in [VoteFloor::Given(32), VoteFloor::Handed(32), VoteFloor::Collected(32)] {
        let (mut e, ..) = watching(me);
        e.watch_own_key(Some(waits.clone()), None);
        *e.round_state.vote_floor_mut() = floor;
        assert_eq!((e.collected_floor(), e.waits_for_handed_lock()), (Some(40), false), "{floor:?}");
    }
}

/// A message that was counted stays so when the member hears a further one that
/// does not count by itself.
#[test]
fn one_that_counted_counts_on() {
    let me = follower_of(&[1]);
    let (mut e, sks, _rx, log) = watching(me);
    e.watch_own_key(Some(OwnKeyRecord { state: OwnKeyState::Waits, view: 22, counted: true, messages: Vec::new(), floor_lost: false }), None);
    *e.round_state.vote_floor_mut() = VoteFloor::Collected(22);
    e.note_shown(&vote_of(&e, &sks, me, 25, B256::repeat_byte(0xB0)), None);
    assert_eq!((log.state(), counted(&log)), (Some((OwnKeyState::Waits, 25)), Some(true)));
}

/// The commit on record counts for what an old message is under a floor from view
/// reports, also where the member is in no view above it. Under another floor the
/// wait is for a commit above it.
#[test]
fn a_message_up_to_the_last_commit_is_an_old_one() {
    let me = follower_of(&[1]);
    for from_reports in [true, false] {
        let (mut e, sks, _rx, log) = watching(me);
        if from_reports {
            e.note_floor_from_reports(3);
        }
        e.set_vote_floor(3).expect("in force");
        e.round_state.commit(QuorumCertificate { view: 50, ..QuorumCertificate::genesis() });
        assert!(e.current_view() < 50);
        e.note_shown(&vote_of(&e, &sks, me, 40, B256::repeat_byte(0xB0)), None);
        let expected = if from_reports { (None, &VoteFloor::At(3)) } else { (Some((OwnKeyState::Waits, 50)), &VoteFloor::Given(50)) };
        assert_eq!((log.state(), e.vote_floor()), expected);
        e.note_shown(&vote_of(&e, &sks, me, 51, B256::repeat_byte(0xB0)), None);
        assert_eq!(log.state(), Some((OwnKeyState::Waits, 51)));
    }
}

/// Until the lock's block ends the wait the views of a handover file have no
/// upper end: a halted member hears every one above the file.
#[test]
fn before_the_end_the_views_of_the_file_are_open() {
    let me = follower_of(&[1]);
    let (mut e, sks, _rx, log) = watching(me);
    e.note_handed_range(HandedRange { signed_up_to: 20, up_to: None });
    e.abstain_without_floor();
    e.listen_while_halted(Some(OnRecord { signed: 40, entered: 40 }));
    e.note_shown(&vote_of(&e, &sks, me, 20, B256::repeat_byte(0xB0)), None);
    assert_eq!(log.state(), None);
    e.note_shown(&vote_of(&e, &sks, me, 30, B256::repeat_byte(0xB0)), None);
    assert_eq!((log.state(), counted(&log)), (Some((OwnKeyState::Waits, 40)), Some(true)));
}

/// A member that signed and signs nothing more in this run goes on judging by what
/// it had on record: after a counted case that it came back from the next one
/// halts, and its own NewView of the view it has entered shows nothing.
#[test]
fn a_run_that_signs_nothing_more_keeps_what_was_on_record() {
    let me = follower_of(&[1]);
    let block = B256::repeat_byte(0xB0);
    let (mut e, sks, _rx, log) = watching(me);
    e.watch_own_key(Some(OwnKeyRecord { state: OwnKeyState::CameBack, view: 21, counted: true, messages: Vec::new(), floor_lost: false }), None);
    e.set_vote_floor(32).expect("in force");
    e.sign_nothing_in_this_run();
    assert!(e.vote_floor().is_abstaining());
    e.note_shown(&vote_of(&e, &sks, me, 32, block), None);
    assert_eq!(log.state(), None, "an old one");
    e.note_shown(&vote_of(&e, &sks, me, 33, block), None);
    assert_eq!(log.state(), Some((OwnKeyState::SecondSigner, 33)));

    for held in [false, true] {
        let (mut e, sks, _rx, log) = watching(me);
        e.set_vote_floor(3).expect("in force");
        let view = (4..20).find(|view| e.leader_index_for_view(*view) == me).expect("a view that it leads");
        e.round_state.advance_view(view);
        if held {
            e.sign_nothing_in_this_run();
        }
        e.note_shown(&new_view_of(&e, &sks, me, view), None);
        assert_eq!(log.state(), None, "held {held}: its own");
        e.note_shown(&vote_of(&e, &sks, me, view + 1, block), None);
        assert_eq!((log.state(), counted(&log)), (Some((OwnKeyState::Waits, view + 1)), Some(true)), "held {held}");
    }
}

/// A message lost beside a collected floor is on the disk where the member waits
/// above one of its key, whichever came first, until it has come back.
#[test]
fn a_loss_beside_a_collected_floor_is_kept_while_the_key_was_heard() {
    let me = follower_of(&[1]);
    for loss_first in [false, true] {
        let (mut e, sks, _rx, log) = watching(me);
        e.abstain_without_floor();
        *e.round_state.vote_floor_mut() = VoteFloor::Collected(24);
        let vote = vote_of(&e, &sks, me, 40, B256::repeat_byte(0xB0));
        let lost = |log: &OwnLog| log.kept.lock().expect("kept").as_ref().map(|record| record.floor_lost);
        if !loss_first {
            e.note_shown(&vote, None);
            assert_eq!((lost(&log), e.takes_no_floor_here()), (Some(false), false));
        }
        assert!(e.drop_collected_floor());
        if loss_first {
            assert_eq!((lost(&log), e.takes_no_floor_here()), (None, false));
            e.note_shown(&vote, None);
        }
        assert_eq!((log.state(), lost(&log)), (Some((OwnKeyState::Waits, 40)), Some(true)), "{loss_first}");
        assert!(e.takes_no_floor_here());
        e.own_key_came_back().expect("written");
        assert_eq!((log.state(), lost(&log)), (Some((OwnKeyState::CameBack, 40)), Some(false)));
    }
}
