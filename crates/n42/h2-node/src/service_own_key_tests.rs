// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Messages of a member's own key that its record does not hold
//! ([`n42_h2_consensus::protocol::own_key`]), on a member with a store: what
//! its next start does, and what ends the wait.

use super::checks_tests::{arrives, genesis_qc, member, proposal, qc, timeout, vote};
use super::view_report_tests::{commit_in, on_a_store, on_disk, shared_keys};
use super::vote_floor_tests::steps_for;
use super::*;
use crate::persistence::{looked_at, write_cut, write_handover_mark, ConsensusStore, FloorStart, HandoverMark, HandoverStep, StoreError, VoteFloorRecord};
use crate::start_rules::ElHead;
use n42_h2_consensus::{OwnKeyRecord, OwnKeyState, OwnKind, OwnMessage, VoteFloor, VoteLogWriter as _};
use n42_h2_primitives::consensus::QcDomain;
use n42_h2_wire::h2_v4::{commit_signing_message, H2V4Envelope};
use n42_h2_wire::h2_wire::H2Vote;

const BLOCK: B256 = B256::repeat_byte(0x72);
const HEARD: &str = "own-key.json";
const HALT: &str = "own-key-halt.json";

/// Member 0 on a new store in `dir`, signing: its floor 0 is in force.
async fn signing(dir: &std::path::Path) -> Rig {
    let (mut rig, _) = on_a_store(dir).await;
    rig.svc.engine.set_vote_floor(0).expect("in force");
    rig
}

fn commit_vote(rig: &Rig, view: u64) -> H2V4Envelope {
    let signature = rig.keys[0].sign_h2_v4(&commit_signing_message(ID, view, BLOCK, B256::ZERO));
    let message = H2Vote { view, block_hash: BLOCK, voter: 0, signature, high_tc: None };
    super::checks_tests::envelope(H2Message::CommitVote(message))
}

pub(super) async fn hears(rig: &mut Rig, envelope: H2V4Envelope) {
    let peer = member(rig);
    arrives(rig, peer, envelope).await;
}

fn ended(rig: &Rig) -> bool {
    !rig.svc.engine.vote_floor().is_abstaining()
}

pub(super) fn start(dir: &std::path::Path, floor: Option<u64>) -> Result<FloorStart, StoreError> {
    looked_at(dir, |store| store.check_start_rules(floor, ElHead::GENESIS).map(|plan| plan.floor))
}

pub(super) fn heard(dir: &std::path::Path) -> Option<(OwnKeyState, u64)> {
    let evidence = looked_at(dir, |store| store.start_evidence().expect("readable"));
    evidence.own_key.map(|record| (record.state, record.view))
}

/// Block `number` on `parent` is here.
fn here(rig: &mut Rig, number: u64, parent: B256) -> B256 {
    let (hash, header, body) = block(number, parent);
    rig.svc.remember_block(hash, &header);
    rig.svc.remember_body(hash, body);
    rig.svc.remember_imported(hash);
    hash
}

/// Block `number` on `parent` is here, committed in `view`.
fn committed(rig: &mut Rig, number: u64, parent: B256, view: u64) -> B256 {
    let hash = here(rig, number, parent);
    commit_in(rig, view, hash);
    hash
}

/// A member that signs hears a message of its key from a view above its record,
/// of each kind: it waits for a commit above that view, over starts with a floor
/// and without, and no floor below or above it ends that. The commit does.
#[tokio::test]
async fn a_signing_member_waits_for_a_commit_above_what_it_heard() {
    for kind in [OwnKind::Vote, OwnKind::CommitVote, OwnKind::Timeout, OwnKind::Proposal] {
        let dir = tempfile::tempdir().expect("a dir");
        let mut rig = signing(dir.path()).await;
        let message = match kind {
            OwnKind::Vote => vote(&rig, 0, 0, 40, BLOCK, None),
            OwnKind::CommitVote => commit_vote(&rig, 40),
            OwnKind::Proposal => proposal(&rig, 40, genesis_qc(), None),
            _ => timeout(&rig, 0, 0, 40, genesis_qc()),
        };
        hears(&mut rig, message).await;
        assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Given(40), "{kind:?}");
        assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Given { floor: 40, barred: false });
        assert_eq!(heard(dir.path()), Some((OwnKeyState::Waits, 40)));
        assert_eq!(start(dir.path(), None).expect("starts"), FloorStart::AbstainUnder(40));
        for floor in [Some(0), Some(7), Some(60)] {
            assert_eq!(start(dir.path(), floor).expect("starts"), FloorStart::AbstainUnder(40), "a floor in the command does nothing");
        }
        rig.svc.engine.set_vote_floor(60).expect_err("no floor ends the wait");

        let a = committed(&mut rig, 1, ID.genesis_hash, 39);
        steps_for(&mut rig, Duration::from_millis(1_200), ended).await;
        assert!(!ended(&rig), "a commit below it");
        committed(&mut rig, 2, a, 41);
        steps_for(&mut rig, Duration::from_secs(10), ended).await;
        assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::At(42), "{kind:?}");
        assert_eq!(heard(dir.path()), Some((OwnKeyState::CameBack, 40)));
        assert_eq!(start(dir.path(), None).expect("starts"), FloorStart::Floor(42));
    }
}

/// The wait goes on in the engine of the next start, which hears nothing.
#[tokio::test]
async fn the_wait_goes_on_after_a_restart() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = signing(dir.path()).await;
    let message = commit_vote(&rig, 40);
    hears(&mut rig, message).await;
    drop(rig);
    let store = ConsensusStore::open(dir.path()).expect("open");
    let plan = store.check_start_rules(None, ElHead::GENESIS).expect("starts");
    drop(store);
    assert!(plan.own_key_warning().expect("a warning").contains("look for a second process or a copied directory"));
    let (mut rig, _) = on_a_store(dir.path()).await;
    plan.watch_own_key(&mut rig.svc.engine);
    rig.svc.engine.abstain_under_given_floor(40).expect("recorded");
    let a = committed(&mut rig, 1, ID.genesis_hash, 40);
    steps_for(&mut rig, Duration::from_millis(1_200), ended).await;
    assert!(!ended(&rig), "a commit of that very view");
    committed(&mut rig, 2, a, 41);
    steps_for(&mut rig, Duration::from_secs(10), ended).await;
    assert!(ended(&rig));
    assert_eq!(heard(dir.path()), Some((OwnKeyState::CameBack, 40)));
}

/// A running member is halted on a refused commit and hears its key: the first
/// message above what was on record then is counted, a further one raises the view.
/// No commit ends the wait while the halt stands, and the wait is left after it.
#[tokio::test]
async fn a_member_halted_on_a_refused_commit_goes_on_listening() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = signing(dir.path()).await;
    rig.svc = rig.svc.with_safety_halt_file(crate::safety_halt::evidence_path(dir.path()));
    rig.svc.halt_commit_invalid(B256::repeat_byte(0x33), Some(1), "refused".to_owned(), false);
    let a = committed(&mut rig, 1, ID.genesis_hash, 39);
    assert_eq!(rig.svc.engine.current_view(), 40, "it follows on");
    for (view, highest) in [(0, 0), (20, 20), (50, 50), (60, 60), (55, 60)] {
        let message = commit_vote(&rig, view);
        hears(&mut rig, message).await;
        let expected = if highest == 0 { (None, None) } else { (Some((OwnKeyState::Waits, highest)), Some(true)) };
        assert_eq!((heard(dir.path()), counted(dir.path())), expected, "{view}: above what was on record at the halt");
    }
    committed(&mut rig, 2, a, 80);
    steps_for(&mut rig, Duration::from_millis(1_500), ended).await;
    assert!(!ended(&rig) && heard(dir.path()) == Some((OwnKeyState::Waits, 60)), "the halt stands");
    drop(rig);
    // It is over: the wait is what is left.
    for file in [crate::execution_halt::HALT_FILE, crate::execution_halt::RECORD_FILE] {
        std::fs::remove_file(dir.path().join(file)).expect("over");
    }
    assert_eq!(start(dir.path(), None).expect("starts"), FloorStart::AbstainUnder(60));
}

/// A member that had come back from a counted message signs, or did until it was
/// halted on a refused commit: the next message shows a second signer in both.
#[tokio::test]
async fn a_second_time_halts_a_member_halted_on_a_refused_commit() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = signing(dir.path()).await;
    let first = commit_vote(&rig, 40);
    hears(&mut rig, first).await;
    committed(&mut rig, 1, ID.genesis_hash, 41);
    steps_for(&mut rig, Duration::from_secs(10), ended).await;
    assert!(ended(&rig));
    rig.svc.halt_commit_invalid(B256::repeat_byte(0x33), Some(1), "refused".to_owned(), false);
    let second = commit_vote(&rig, 50);
    hears(&mut rig, second).await;
    assert_eq!(rig.svc.engine.own_key_record().map(|record| (record.state, record.view)), Some((OwnKeyState::SecondSigner, 50)));
    assert!(dir.path().join(HALT).exists());
    assert_eq!(heard(dir.path()), Some((OwnKeyState::Waits, 50)), "for the start after people have looked");
}

/// A second time after it came back: the member halts, and no start takes the
/// directory. More of them while it waits are not a second time.
#[tokio::test]
async fn a_second_time_halts_the_member() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = signing(dir.path()).await;
    for view in [40, 44, 42] {
        let message = commit_vote(&rig, view);
        hears(&mut rig, message).await;
    }
    assert_eq!(heard(dir.path()), Some((OwnKeyState::Waits, 44)));
    let a = committed(&mut rig, 1, ID.genesis_hash, 45);
    steps_for(&mut rig, Duration::from_secs(10), ended).await;
    assert!(ended(&rig));
    let old = commit_vote(&rig, 43);
    hears(&mut rig, old).await;
    assert!(ended(&rig), "one of a view that is over");

    let again = timeout(&rig, 0, 0, 50, genesis_qc());
    hears(&mut rig, again).await;
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Abstaining);
    assert_eq!(rig.svc.engine.own_key_record().map(|record| record.state), Some(OwnKeyState::SecondSigner));
    let b = committed(&mut rig, 2, a, 51);
    steps_for(&mut rig, Duration::from_millis(1_500), ended).await;
    assert!(!ended(&rig), "no commit ends it");
    let said = rig.svc.own_key_halt_logged.expect("said by the service, too");
    rig.svc.own_key_halt_logged = said.checked_sub(crate::safety_halt::HALT_LOG_EVERY);
    steps_for(&mut rig, Duration::from_millis(300), ended).await;
    assert!(rig.svc.own_key_halt_logged.is_some_and(|at| at > said), "and again after a minute");
    for floor in [None, Some(60)] {
        let err = start(dir.path(), floor).expect_err("refused").to_string();
        for part in [n42_h2_consensus::LINE_OWN_KEY_HALT, "a second signer", HALT, "found first", "above view 50"] {
            assert!(err.contains(part), "{part:?} is not in {err:?}");
        }
    }
    looked_at(dir.path(), |store| store.observer_start().expect("an observer signs nothing"));

    // People have looked, and the halt file is gone: it waits, above the highest
    // view heard. One more message raises that, and the first one after the
    // return halts it.
    drop(rig);
    std::fs::rename(dir.path().join(HALT), dir.path().join("looked-at.json")).expect("moved");
    let plan = ConsensusStore::open(dir.path()).expect("open").check_start_rules(None, ElHead::GENESIS).expect("starts");
    assert_eq!(plan.floor, FloorStart::AbstainUnder(50));
    let (mut rig, _) = on_a_store(dir.path()).await;
    plan.watch_own_key(&mut rig.svc.engine);
    rig.svc.engine.abstain_under_given_floor(50).expect("recorded");
    // Its execution layer is a new one.
    for (number, parent) in [(1, ID.genesis_hash), (2, a)] {
        here(&mut rig, number, parent);
    }
    let c = committed(&mut rig, 3, b, 50);
    steps_for(&mut rig, Duration::from_millis(1_200), ended).await;
    assert!(!ended(&rig), "it waits first");
    let more = commit_vote(&rig, 60);
    hears(&mut rig, more).await;
    assert!(!dir.path().join(HALT).exists(), "none halts it while it waits");
    assert_eq!((heard(dir.path()), start(dir.path(), None).expect("starts")), (Some((OwnKeyState::Waits, 60)), FloorStart::AbstainUnder(60)));
    committed(&mut rig, 4, c, 61);
    steps_for(&mut rig, Duration::from_secs(10), ended).await;
    assert!(ended(&rig));
    let more = commit_vote(&rig, 70);
    hears(&mut rig, more).await;
    assert!(dir.path().join(HALT).exists());
    assert!(matches!(start(dir.path(), None), Err(StoreError::SecondSigner { view: 70, .. })));
}

fn counted(dir: &std::path::Path) -> Option<bool> {
    looked_at(dir, |store| store.start_evidence().expect("readable")).own_key.map(|record| record.counted)
}

/// What a member hears while it waits is counted by its floor. Under a collected
/// one it is of the life before the loss: after the return the first message
/// sends it back to wait, and the next one halts it. Above a given one it is the
/// first already.
#[tokio::test]
async fn a_message_under_a_collected_floor_is_not_counted() {
    for given in [false, true] {
        let dir = tempfile::tempdir().expect("a dir");
        let (mut rig, _) = on_a_store(dir.path()).await;
        if given {
            rig.svc.engine.abstain_under_given_floor(32).expect("recorded");
        } else {
            rig.svc.engine.take_collected_floor(32).expect("recorded");
        }
        for view in [38, 40] {
            let message = commit_vote(&rig, view);
            hears(&mut rig, message).await;
        }
        assert_eq!((heard(dir.path()), counted(dir.path())), (Some((OwnKeyState::Waits, 40)), Some(given)));
        let a = committed(&mut rig, 1, ID.genesis_hash, 40);
        steps_for(&mut rig, Duration::from_millis(1_200), ended).await;
        assert!(!ended(&rig), "given {given}: a commit of that very view");
        let b = committed(&mut rig, 2, a, 43);
        steps_for(&mut rig, Duration::from_secs(10), ended).await;
        assert_eq!((ended(&rig), counted(dir.path())), (true, Some(given)));
        for old in [41, 43] {
            let message = timeout(&rig, 0, 0, old, genesis_qc());
            hears(&mut rig, message).await;
            assert!(ended(&rig), "given {given}: view {old} is not above the commit that ended the wait");
        }
        let next = commit_vote(&rig, 50);
        hears(&mut rig, next).await;
        if !given {
            assert_eq!((heard(dir.path()), counted(dir.path())), (Some((OwnKeyState::Waits, 50)), Some(true)));
            committed(&mut rig, 3, b, 51);
            steps_for(&mut rig, Duration::from_secs(10), ended).await;
            assert!(ended(&rig));
            let next = commit_vote(&rig, 60);
            hears(&mut rig, next).await;
        }
        assert_eq!(rig.svc.engine.own_key_record().map(|record| record.state), Some(OwnKeyState::SecondSigner), "given {given}");
    }
}

/// Two blocks of one view: moving the halt file changes nothing, also where the
/// member had halted for a second signer before.
#[tokio::test]
async fn two_signatures_of_one_view_are_never_freed() {
    let dir = tempfile::tempdir().expect("a dir");
    drop(signing(dir.path()).await);
    let named = |hash: u8, message| OwnMessage { kind: OwnKind::Vote, view: 7, block_hash: Some(B256::repeat_byte(hash)), message };
    let messages = vec![named(1, None), named(2, Some(alloy_primitives::Bytes::from_static(b"x")))];
    let record = OwnKeyRecord { state: OwnKeyState::DoubleSigned, view: 7, counted: true, messages, floor_lost: false };
    let log = ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log");
    log.record_own_key(&OwnKeyRecord { state: OwnKeyState::SecondSigner, ..record.clone() }).expect("written");
    log.record_own_key(&record).expect("written");
    drop(log);
    for _ in 0..2 {
        let err = start(dir.path(), None).expect_err("refused").to_string();
        assert!(err.contains(n42_h2_consensus::LINE_OWN_KEY_HALT) && err.contains("two signatures") && err.contains("the owner's decision"), "{err}");
        std::fs::remove_file(dir.path().join(HALT)).expect("the halt file is there again");
    }
    assert_eq!(ConsensusStore::open(dir.path()).expect("open").start_evidence().expect("read").own_key, Some(record));
}

/// Cut off between any two writes of a halt: no start signs, and the next one
/// writes what is missing.
#[tokio::test]
async fn a_halt_that_is_cut_off_is_finished_by_the_next_start() {
    for writes in 1..4 {
        let dir = tempfile::tempdir().expect("a dir");
        signing(dir.path()).await.svc.engine.on_timeout().expect("a signature of its own");
        let log = ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log");
        write_cut::after(Some(writes));
        let record = OwnKeyRecord { state: OwnKeyState::SecondSigner, view: 50, counted: true, messages: Vec::new(), floor_lost: false };
        log.record_own_key(&record).expect_err("cut off");
        write_cut::after(None);
        drop(log);
        assert!(matches!(start(dir.path(), Some(60)), Err(StoreError::SecondSigner { view: 50, .. })), "after {writes}");
        std::fs::remove_file(dir.path().join(HALT)).expect("the halt file");
        assert_eq!(start(dir.path(), Some(60)).expect("waits"), FloorStart::AbstainUnder(50), "after {writes}");
    }
}

/// A member without a floor yet: old messages of its key raise the least floor
/// on the disk, the member waits above them, and they are not counted.
#[tokio::test]
async fn without_a_floor_old_messages_raise_the_least_one() {
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, _) = on_a_store(dir.path()).await;
    for message in [timeout(&rig, 0, 0, 40, genesis_qc()), commit_vote(&rig, 36), vote(&rig, 0, 0, 44, BLOCK, None)] {
        hears(&mut rig, message).await;
    }
    assert_eq!((heard(dir.path()), rig.svc.engine.vote_floor()), (Some((OwnKeyState::Waits, 44)), &VoteFloor::Abstaining));
    assert!(!looked_at(dir.path(), |store| store.start_evidence().expect("readable").own_key.expect("a record")).counted);
    let plan = looked_at(dir.path(), |store| store.check_start_rules(None, ElHead::GENESIS).expect("starts"));
    assert_eq!((plan.floor, plan.least_floor()), (FloorStart::Abstain, 44));
    assert_eq!(rig.svc.engine.take_collected_floor(10).expect("a floor"), 44);
}

/// Under a given or a handed floor a message above it counts, a Timeout too,
/// and the handed lock ends nothing any more. One at or below it does not: the
/// key's earlier life is what the floor covers.
#[tokio::test]
async fn a_message_above_a_given_or_handed_floor_counts() {
    for handed in [false, true] {
        let dir = tempfile::tempdir().expect("a dir");
        let (mut rig, _) = on_a_store(dir.path()).await;
        rig.svc.engine.abstain_under_given_floor(32).expect("recorded");
        let (a, header, body) = block(1, ID.genesis_hash);
        if handed {
            let lock = wire_bridge::qc_to_engine(&qc(&rig, 20, a), 4, "a lock").expect("a certificate");
            let (file, token) = (B256::repeat_byte(1), B256::repeat_byte(2));
            let mark = HandoverMark { file, token, floor: 32, signed_up_to: 31, step: HandoverStep::Noted, ended_under: None };
            write_handover_mark(dir.path(), mark).expect("written");
            rig.svc.engine.take_handed_lock(&lock, QcDomain::Vote).expect("taken");
        }
        for old in [vote(&rig, 0, 0, 32, BLOCK, None), timeout(&rig, 0, 0, 30, genesis_qc())] {
            hears(&mut rig, old).await;
        }
        assert_eq!((heard(dir.path()), rig.svc.engine.waits_for_handed_lock()), (None, handed));
        let above = timeout(&rig, 0, 0, 40, genesis_qc());
        hears(&mut rig, above).await;
        assert_eq!(heard(dir.path()), Some((OwnKeyState::Waits, 40)));
        assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Given(40));
        assert_eq!(start(dir.path(), Some(32)).expect("starts"), FloorStart::AbstainUnder(40), "handed {handed}");
        rig.svc.remember_block(a, &header);
        rig.svc.remember_body(a, body);
        rig.svc.remember_imported(a);
        steps_for(&mut rig, Duration::from_millis(1_200), ended).await;
        assert!(!ended(&rig), "the lock's block ends nothing now");
    }
}

/// A handed lock beside such a message is taken only under a floor above it. It
/// ends nothing: with its block durable the member waits on, for a commit above
/// that floor, and what was counted stays counted.
#[tokio::test]
async fn a_handed_lock_beside_a_heard_message_waits_for_a_commit() {
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, _) = on_a_store(dir.path()).await;
    rig.svc.engine.abstain_under_given_floor(32).expect("recorded");
    let heard_40 = commit_vote(&rig, 40);
    hears(&mut rig, heard_40).await;
    let (a, header, body) = block(1, ID.genesis_hash);
    let lock = wire_bridge::qc_to_engine(&qc(&rig, 20, a), 4, "a lock").expect("a certificate");
    rig.svc.engine.take_handed_lock(&lock, QcDomain::Vote).expect_err("the floor is not above it");
    rig.svc.engine.abstain_under_given_floor(42).expect("raised");
    rig.svc.engine.take_handed_lock(&lock, QcDomain::Vote).expect("taken");
    assert_eq!((rig.svc.engine.vote_floor(), rig.svc.engine.locked_qc().view), (&VoteFloor::Given(42), 20));
    assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Given { floor: 42, barred: false });
    rig.svc.remember_block(a, &header);
    rig.svc.remember_body(a, body);
    rig.svc.remember_imported(a);
    steps_for(&mut rig, Duration::from_millis(1_200), ended).await;
    assert!(!ended(&rig), "the lock's block ends nothing");
    let b = committed(&mut rig, 2, a, 42);
    steps_for(&mut rig, Duration::from_millis(1_200), ended).await;
    assert!(!ended(&rig), "above what was heard, not above the floor");
    committed(&mut rig, 3, b, 43);
    steps_for(&mut rig, Duration::from_secs(10), ended).await;
    assert!(ended(&rig));
    assert_eq!((heard(dir.path()), counted(dir.path())), (Some((OwnKeyState::CameBack, 40)), Some(true)));
    let again = commit_vote(&rig, 60);
    hears(&mut rig, again).await;
    assert!(dir.path().join(HALT).exists(), "the next one after the return halts it");
}

/// Nobody without the key can bring it about: a signature of another key, one
/// for another chain, a false certificate beside a true signature.
#[tokio::test]
async fn only_the_key_itself_can_show_it() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = signing(dir.path()).await;
    let other = H2V4ChainIdentity { chain_id: ID.chain_id + 1, ..ID };
    let elsewhere = rig.keys[0].sign_h2_v4(&commit_signing_message(other, 40, BLOCK, B256::ZERO));
    let mut foreign = commit_vote(&rig, 40);
    let H2Message::CommitVote(message) = &mut foreign.message else { unreachable!("a commit vote") };
    message.signature = elsewhere;
    let mut false_qc = qc(&rig, 5, BLOCK);
    false_qc.block_hash = B256::repeat_byte(0x73);
    for message in [vote(&rig, 0, 1, 40, BLOCK, None), timeout(&rig, 0, 1, 41, genesis_qc()), foreign, timeout(&rig, 0, 0, 42, false_qc)] {
        hears(&mut rig, message).await;
        assert_eq!((heard(dir.path()), rig.svc.engine.vote_floor()), (None, &VoteFloor::At(0)));
    }
}

/// A stop between the record and the floor beside it: the record decides.
#[tokio::test]
async fn a_stop_after_the_record_still_waits() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = signing(dir.path()).await;
    rig.svc.engine.on_timeout().expect("a signature of its own");
    let message = commit_vote(&rig, 40);
    write_cut::after(Some(1));
    hears(&mut rig, message).await;
    write_cut::after(None);
    assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Set(0), "the floor was not written");
    assert_eq!(start(dir.path(), None).expect("starts"), FloorStart::AbstainUnder(40));
    // The engine tries it again.
    rig.svc.engine.record_floor_bar();
    assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Given { floor: 40, barred: false });
    // Cut off before anything: nothing on the disk, and nothing signed.
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = signing(dir.path()).await;
    let message = commit_vote(&rig, 40);
    write_cut::after(Some(0));
    hears(&mut rig, message).await;
    write_cut::after(None);
    assert_eq!(heard(dir.path()), None);
    committed(&mut rig, 1, ID.genesis_hash, 41);
    assert!(!ended(&rig) && rig.svc.engine.collected_floor_secured().is_none());
}

/// The same stop of a member that has signed nothing itself: beside an empty log
/// the message counts as the sign of a lost record. The member abstains, and no
/// floor of the command changes that.
#[tokio::test]
async fn a_stop_after_the_record_beside_an_empty_log_is_a_loss() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = signing(dir.path()).await;
    let message = commit_vote(&rig, 40);
    write_cut::after(Some(1));
    hears(&mut rig, message).await;
    write_cut::after(None);
    drop(rig);
    assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Set(0), "the floor was not written");
    assert_eq!(heard(dir.path()), Some((OwnKeyState::Waits, 40)));
    let started = start(dir.path(), None).expect("starts");
    assert!(matches!(started, FloorStart::AbstainAfterLoss(_)), "{started:?}");
    let with_a_floor = start(dir.path(), Some(60));
    assert!(!matches!(with_a_floor, Ok(FloorStart::None | FloorStart::Floor(_))), "{with_a_floor:?}");
}

/// A record that cannot be read refuses the start.
#[tokio::test]
async fn a_damaged_record_refuses_the_start() {
    let dir = tempfile::tempdir().expect("a dir");
    drop(signing(dir.path()).await);
    std::fs::write(dir.path().join(HEARD), b"{").expect("write");
    assert!(matches!(start(dir.path(), None), Err(StoreError::CorruptOwnKey { .. })));
}

/// The floor of the wait is barred by a lost message: the member collects a new
/// one, and the commit still has to be above what was heard.
#[tokio::test]
async fn a_barred_wait_still_needs_a_commit_above_the_view() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = signing(dir.path()).await;
    let message = commit_vote(&rig, 40);
    hears(&mut rig, message).await;
    assert!(rig.svc.engine.drop_collected_floor());
    assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Given { floor: 40, barred: true });
    drop(rig);
    let plan = ConsensusStore::open(dir.path()).expect("open").check_start_rules(Some(60), ElHead::GENESIS).expect("starts");
    assert_eq!(plan.floor, FloorStart::Abstain);
    let (mut rig, _) = on_a_store(dir.path()).await;
    rig.svc.engine.note_disk_view(plan.least_floor());
    plan.watch_own_key(&mut rig.svc.engine);
    assert_eq!(rig.svc.engine.take_collected_floor(10).expect("a floor"), 40);
    let a = committed(&mut rig, 1, ID.genesis_hash, 40);
    steps_for(&mut rig, Duration::from_millis(1_200), ended).await;
    assert!(!ended(&rig), "a commit of that very view");
    committed(&mut rig, 2, a, 41);
    steps_for(&mut rig, Duration::from_secs(10), ended).await;
    assert!(ended(&rig));
}

/// The member's own true view report handed back, and a block whose header names
/// a far view of the own tenure under the own seal: nothing, while it signs,
/// while it waits and after it has come back.
#[tokio::test]
async fn a_view_report_and_a_far_header_of_the_own_key_show_nothing() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = signing(dir.path()).await;
    rig.svc = rig.svc.with_view_reports(true, true, true);
    let a = committed(&mut rig, 1, ID.genesis_hash, 39);
    steps_for(&mut rig, Duration::from_millis(300), |_| false).await;
    let nonce = B256::repeat_byte(0x33);
    let report = rig.svc.engine.view_report(nonce).expect("a member that signs reports");
    let far = (1_000_000..).find(|view| rig.svc.engine.leader_of_view(*view) == 0).expect("a view it leads");
    let far_block = {
        let mut header = block(9, B256::repeat_byte(0x99)).1;
        header.extra_data = n42_h2_consensus::HeaderExtra::for_view(far).encode();
        n42_h2_consensus::seal_header(&mut header, &rig.keys[0]).expect("sealed");
        let rlp = alloy_primitives::Bytes::from(n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None));
        n42_h2_net::compress_block_rlp(&rlp).expect("snappy")
    };
    let peer = member(&mut rig);
    for expected in [None, Some((OwnKeyState::Waits, 60)), Some((OwnKeyState::CameBack, 60))] {
        match expected {
            Some((OwnKeyState::Waits, view)) => {
                let message = commit_vote(&rig, view);
                hears(&mut rig, message).await;
            }
            Some(_) => {
                committed(&mut rig, 2, a, 61);
                steps_for(&mut rig, Duration::from_secs(10), ended).await;
            }
            None => {}
        }
        assert_eq!(heard(dir.path()), expected);
        let before = (rig.svc.engine.own_key_record().cloned(), *rig.svc.engine.vote_floor(), on_disk(dir.path()));
        let fetched = TransportEvent::ViewReportFetched { peer, nonce, reply: Ok(report.clone()) };
        rig.svc.handle_transport_event(fetched).expect("handled");
        let gossiped = TransportEvent::Block { from: None, data: far_block.clone() };
        rig.svc.handle_transport_event(gossiped).expect("handled");
        steps_for(&mut rig, Duration::from_millis(300), |_| false).await;
        let after = (rig.svc.engine.own_key_record().cloned(), *rig.svc.engine.vote_floor(), on_disk(dir.path()));
        assert_eq!(after, before, "{expected:?}");
    }
}

/// The shared vectors `own_view_report_handed_back` and
/// `stored_header_of_a_far_view` (`testdata/v14-start-commands`): nothing follows
/// from either, after the return, after a restart and in a wait.
#[tokio::test]
async fn the_shared_vectors_on_reports_and_headers() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../testdata/v14-start-commands/own-messages-1.json")).expect("vectors");
    let nonce = B256::repeat_byte(0x33);
    for name in ["own_view_report_handed_back", "stored_header_of_a_far_view"] {
        let vector = vectors["vectors"].as_array().expect("vectors").iter().find(|vector| vector["name"] == name).expect("the vector");
        assert_eq!(vector["follows"], "nothing");
        for moment in vector["handed_back"].as_array().expect("moments") {
            let (dir, next) = (tempfile::tempdir().expect("a dir"), tempfile::tempdir().expect("a dir"));
            let mut rig = signing(dir.path()).await;
            rig.svc = rig.svc.with_view_reports(true, true, true);
            let a = committed(&mut rig, 1, ID.genesis_hash, 39);
            steps_for(&mut rig, Duration::from_millis(300), |_| false).await;
            let mut report = rig.svc.engine.view_report(nonce).expect("a member that signs reports");
            let message = commit_vote(&rig, 60);
            hears(&mut rig, message).await;
            assert!(!ended(&rig));
            if moment != "during_the_wait" {
                committed(&mut rig, 2, a, 61);
                steps_for(&mut rig, Duration::from_secs(10), ended).await;
                assert!(ended(&rig));
                report = rig.svc.engine.view_report(nonce).expect("it signs again");
            }
            let read = || looked_at(dir.path(), |store| store.check_start_rules(None, ElHead::GENESIS).expect("starts"));
            if name == "stored_header_of_a_far_view" {
                // It comes to the member as any block does; what the next start
                // reads is what the member has put on the disk by then.
                let far = (1_000_000..).find(|view| rig.svc.engine.leader_of_view(*view) == 0).expect("a view it leads");
                let mut header = block(9, B256::repeat_byte(0x99)).1;
                header.extra_data = n42_h2_consensus::HeaderExtra::for_view(far).encode();
                n42_h2_consensus::seal_header(&mut header, &rig.keys[0]).expect("sealed");
                let rlp = alloy_primitives::Bytes::from(n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None));
                let data = n42_h2_net::compress_block_rlp(&rlp).expect("snappy");
                let record = (rig.svc.engine.own_key_record().cloned(), *rig.svc.engine.vote_floor());
                let files = on_disk(dir.path());
                rig.svc.handle_transport_event(TransportEvent::Block { from: None, data }).expect("handled");
                steps_for(&mut rig, Duration::from_millis(300), |_| false).await;
                assert_eq!((rig.svc.engine.own_key_record().cloned(), *rig.svc.engine.vote_floor()), record, "{name}, {moment}");
                assert_eq!(on_disk(dir.path()), files, "{name}, {moment}");
                drop(rig);
                let plan = read();
                assert_eq!((plan.evidence.stale.clone(), plan.evidence.own_key.clone()), (None, record.0), "{name}, {moment}");
                assert!(plan.least_floor() < far, "{name}, {moment}");
                continue;
            }
            if moment == "after_a_restart" {
                drop(rig);
                // The record of the one directory, in an engine that writes to another.
                let plan = read();
                (rig, _) = on_a_store(next.path()).await;
                plan.watch_own_key(&mut rig.svc.engine);
                let FloorStart::Floor(floor) = plan.floor else { panic!("{:?}", plan.floor) };
                rig.svc.engine.set_vote_floor(floor).expect("in force");
            }
            let peer = member(&mut rig);
            let before = (rig.svc.engine.own_key_record().cloned(), *rig.svc.engine.vote_floor());
            let fetched = TransportEvent::ViewReportFetched { peer, nonce, reply: Ok(report) };
            rig.svc.handle_transport_event(fetched).expect("handled");
            steps_for(&mut rig, Duration::from_millis(300), |_| false).await;
            assert_eq!((rig.svc.engine.own_key_record().cloned(), *rig.svc.engine.vote_floor()), before, "{name}, {moment}");
        }
    }
}

/// A leader waits for its slot, or has its proposal reserved and builds again,
/// and hears its key in a later view. From then on it builds and seals nothing
/// for the view it is in: a seal is a signature of that view.
#[tokio::test]
async fn a_leader_that_hears_its_key_before_its_slot_seals_nothing() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    for (reserved, hears_it) in [(false, false), (true, false), (false, true), (true, true)] {
        let what = format!("reserved {reserved}, heard {hears_it}");
        let dir = tempfile::tempdir().expect("a dir");
        let mut rig = signing(dir.path()).await;
        let (slot, seals) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
        let (open, sealed) = (Arc::clone(&slot), Arc::clone(&seals));
        rig.svc = rig.svc.with_payload_attributes(move |context| {
            open.load(Ordering::Relaxed).then(|| super::loop_tests::attributes_for(&context))
        });
        rig.svc.driver.set_payload_normalizer(move |_, _, _| {
            sealed.fetch_add(1, Ordering::Relaxed);
            Err("counted".into())
        });
        committed(&mut rig, 1, ID.genesis_hash, 3);
        let view = rig.svc.engine.current_view();
        assert!(rig.svc.engine.is_current_leader() && view == 4, "{what}: view {view}");
        within(rig.svc.propose_if_leader(&mut Vec::new())).await.expect("ok");
        assert_eq!((rig.svc.proposed_view, rig.svc.proposal_deferred), (None, true), "{what}: it waits for its slot");
        if reserved {
            assert!(rig.svc.engine.reserve_proposal().expect("recorded"), "{what}");
        }
        if hears_it {
            let message = timeout(&rig, 0, 0, 40, genesis_qc());
            hears(&mut rig, message).await;
            assert!(!ended(&rig), "{what}");
        }
        slot.store(true, Ordering::Relaxed);
        let calls = rig.el.calls().len();
        let _ = within(rig.svc.propose_if_leader(&mut Vec::new())).await;
        assert_eq!(seals.load(Ordering::Relaxed), usize::from(!hears_it), "{what}");
        assert_eq!(rig.el.calls().len() > calls, !hears_it, "{what}: a build");
    }
}

/// `signers` of a certificate of `view`, over the bytes that `message` gives.
fn aggregate(rig: &Rig, signers: [usize; 3], message: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let signatures: Vec<_> = signers.iter().map(|i| rig.keys[*i].sign_h2_v4(message)).collect();
    let aggregate = n42_h2_primitives::bls::AggregateSignature::aggregate(&signatures.iter().collect::<Vec<_>>()).expect("aggregate");
    (aggregate.to_bytes().to_vec(), vec![4, 0, signers.iter().map(|i| 1u8 << i).sum()])
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Brings {
    /// A round-1 certificate, as the high QC of a Timeout.
    Vote,
    /// A round-2 certificate, in a Decide.
    Commit,
    /// A TC beside a vote.
    Timeout,
    /// The same round-1 certificate, from a pulled block's header.
    Pulled,
}

/// Certificate of `view` signed by `signers`, brought to the member.
pub(super) async fn certificate_comes(rig: &mut Rig, brings: Brings, signers: [usize; 3], view: u64, sound: bool) {
    certificate_of(rig, brings, signers, view, sound, BLOCK).await;
}

/// The same for `block`.
pub(super) async fn certificate_of(rig: &mut Rig, brings: Brings, signers: [usize; 3], view: u64, sound: bool, block: B256) {
    use n42_h2_wire::h2_v4::{timeout_signing_message, vote_signing_message};
    use n42_h2_wire::h2_wire::{H2Decide, H2QuorumCertificate, H2TimeoutCertificate};
    let message = match brings {
        Brings::Vote | Brings::Pulled => vote_signing_message(ID, view, block).to_vec(),
        Brings::Commit => commit_signing_message(ID, view, block, B256::ZERO).to_vec(),
        Brings::Timeout => timeout_signing_message(ID, view).to_vec(),
    };
    let (mut aggregate_signature, signers_bitmap) = aggregate(rig, signers, &message);
    if !sound {
        aggregate_signature = aggregate(rig, signers, b"other bytes").0;
    }
    if brings == Brings::Timeout {
        let tc = H2TimeoutCertificate { view, aggregate_signature, signers_bitmap, high_qc: genesis_qc() };
        let beside = vote(rig, 1, 1, view + 1, block, Some(tc));
        return hears(rig, beside).await;
    }
    let qc = H2QuorumCertificate { view, block_hash: block, aggregate_signature, signers_bitmap };
    match brings {
        Brings::Commit => hears(rig, super::checks_tests::envelope(H2Message::Decide(H2Decide { view, block_hash: block, commit_qc: qc }))).await,
        Brings::Pulled => {
            if let Ok(Some(qc)) = rig.svc.engine.verify_header_qc(&qc) {
                rig.svc.engine.adopt_verified_qc(&qc);
            }
        }
        _ => {
            let message = timeout(rig, 1, 1, view + 1, qc);
            hears(rig, message).await;
        }
    }
}

/// The floor given is too low: a certificate above it lists this member's key.
/// It counts like a message of the key. One that does not list it, one that does
/// not verify and one below the floor leave the floor as it is.
#[tokio::test]
async fn a_certificate_that_lists_this_key_counts_like_a_message_of_it() {
    for brings in [Brings::Vote, Brings::Commit, Brings::Timeout, Brings::Pulled] {
        for (signers, view, sound, waits) in [([0, 1, 2], 50, true, true), ([1, 2, 3], 50, true, false), ([0, 1, 2], 50, false, false), ([0, 1, 2], 30, true, false)] {
            let what = format!("{brings:?} of {signers:?} in view {view}, sound {sound}");
            let dir = tempfile::tempdir().expect("a dir");
            let (mut rig, _) = on_a_store(dir.path()).await;
            rig.svc.engine.abstain_under_given_floor(32).expect("recorded");
            certificate_comes(&mut rig, brings, signers, view, sound).await;
            let floor = if waits { 50 } else { 32 };
            assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Given(floor), "{what}");
            assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Given { floor, barred: false }, "{what}");
            assert_eq!(heard(dir.path()), waits.then_some((OwnKeyState::Waits, 50)), "{what}");
            if waits {
                let a = committed(&mut rig, 1, ID.genesis_hash, 50);
                steps_for(&mut rig, Duration::from_millis(700), ended).await;
                assert!(!ended(&rig), "{what}: nothing at or below its view");
                assert_eq!(start(dir.path(), None).expect("starts"), FloorStart::AbstainUnder(50), "{what}");
                committed(&mut rig, 2, a, 51);
                steps_for(&mut rig, Duration::from_secs(10), ended).await;
                assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::At(52), "{what}");
            }
        }
    }
}

/// So it is for a member that signs, and for one whose record is lost: there it
/// is the least value of any floor.
#[tokio::test]
async fn a_certificate_that_lists_this_key_counts_while_the_member_signs_or_has_no_floor() {
    for signs in [true, false] {
        let dir = tempfile::tempdir().expect("a dir");
        let (mut rig, _) = on_a_store(dir.path()).await;
        if signs {
            rig.svc.engine.set_vote_floor(0).expect("in force");
        }
        certificate_comes(&mut rig, Brings::Vote, [1, 2, 3], 45, true).await;
        assert_eq!(!ended(&rig), !signs);
        certificate_comes(&mut rig, Brings::Vote, [0, 1, 2], 50, true).await;
        let expected = if signs { (VoteFloor::Given(50), Some((OwnKeyState::Waits, 50))) } else { (VoteFloor::Abstaining, Some((OwnKeyState::Waits, 50))) };
        assert_eq!((*rig.svc.engine.vote_floor(), heard(dir.path())), expected);
        let least = looked_at(dir.path(), |store| store.start_evidence().expect("readable").least_floor(ElHead::GENESIS));
        assert!(least >= 50, "{least}");
    }
}

/// A member that signs has signed up to view 2, holds the commit of view 10 and is in
/// view 11. A signature of its key in view 5, by a certificate or by a message, shows
/// it: the wait is for a commit above view 11. Neither the commit it had, nor that one
/// come again, nor one of view 11 ends it, and nothing is signed until one of view 12
/// does. So it is over a start in the wait.
#[tokio::test]
async fn a_commit_that_was_here_before_does_not_end_the_wait() {
    use super::vote_floor_tests::{signed_since, started_with};
    let roads = [Some(Brings::Vote), Some(Brings::Commit), Some(Brings::Timeout), Some(Brings::Pulled), None];
    for (road, floor, again) in roads.into_iter().flat_map(|road| [(road, 0, false), (road, 0, true), (road, 2, false), (road, 2, true)]) {
        let what = format!("{road:?}, floor {floor}, a start in the wait: {again}");
        let dir = tempfile::tempdir().expect("a dir");
        let (mut rig, _) = on_a_store(dir.path()).await;
        rig.svc.engine.set_vote_floor(floor).expect("in force");
        let a = committed(&mut rig, 1, ID.genesis_hash, 1);
        rig.svc.engine.on_timeout().expect("a Timeout of view 2");
        let b = committed(&mut rig, 2, a, 10);
        steps_for(&mut rig, Duration::from_millis(300), |_| false).await;
        let engine = &rig.svc.engine;
        assert_eq!((engine.current_view(), engine.last_committed_qc().view, engine.highest_signed_view()), (11, 10, 2), "{what}");
        assert!(ended(&rig), "{what}: it signs");
        let _ = signed_since(&mut rig);

        match road {
            // In a message of its own: one beside a vote is not looked at when it leads nowhere.
            Some(Brings::Timeout) => {
                let (aggregate_signature, signers_bitmap) = aggregate(&rig, [0, 1, 2], &n42_h2_wire::h2_v4::timeout_signing_message(ID, 5));
                let tc = n42_h2_wire::h2_wire::H2TimeoutCertificate { view: 5, aggregate_signature, signers_bitmap, high_qc: genesis_qc() };
                let message = super::checks_tests::new_view(&rig, 6, tc);
                hears(&mut rig, message).await;
            }
            Some(brings) => certificate_comes(&mut rig, brings, [0, 1, 2], 5, true).await,
            None => {
                let message = vote(&rig, 0, 0, 5, BLOCK, None);
                hears(&mut rig, message).await;
            }
        }
        assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Given(11), "{what}");
        assert_eq!(heard(dir.path()), Some((OwnKeyState::Waits, 11)), "{what}");
        if again {
            let keys = rig.keys.clone();
            drop(rig);
            rig = started_with(dir.path(), &keys, None).await.expect("starts").0;
            assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Given(11), "{what}");
            assert_eq!((here(&mut rig, 1, ID.genesis_hash), here(&mut rig, 2, a)), (a, b));
        }
        for view in [None, Some(10), Some(11)] {
            match view {
                Some(10) => commit_in(&mut rig, 10, b),
                Some(view) => _ = committed(&mut rig, 3, b, view),
                None => {}
            }
            steps_for(&mut rig, Duration::from_millis(700), ended).await;
            assert!(!ended(&rig), "{what}: after the commit of {view:?}");
            rig.svc.engine.on_timeout().expect("the timer");
            assert_eq!(signed_since(&mut rig), [""; 0], "{what}: after the commit of {view:?}");
        }
        let c = here(&mut rig, 3, b);
        committed(&mut rig, 4, c, 12);
        steps_for(&mut rig, Duration::from_secs(10), ended).await;
        assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::At(13), "{what}");
        assert_eq!(heard(dir.path()), Some((OwnKeyState::CameBack, 11)), "{what}");
    }
}

/// The next start after a floor from view reports, after an operator's one and after
/// none: a certificate with this key's signature from a view that the member has only
/// entered counts, but for the first. So it does for a member that starts halted.
#[tokio::test]
async fn the_next_start_knows_what_the_member_has_signed_in() {
    for halted in [false, true] {
        for (from_reports, floor) in [(true, 4), (false, 4), (false, 0)] {
            let dir = tempfile::tempdir().expect("a dir");
            let in_force = |rig: &mut Rig| rig.svc.engine.set_vote_floor(floor).expect("in force");
            {
                let (mut rig, _) = on_a_store(dir.path()).await;
                if from_reports {
                    rig.svc.engine.take_collected_floor(floor).expect("recorded");
                }
                in_force(&mut rig);
                let a = committed(&mut rig, 1, ID.genesis_hash, 1);
                rig.svc.engine.on_timeout().expect("a Timeout of view 2");
                committed(&mut rig, 2, a, 39);
                within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
                assert_eq!((rig.svc.engine.current_view(), rig.svc.engine.highest_signed_view()), (40, 2));
            }
            let store = ConsensusStore::open(dir.path()).expect("open");
            if halted {
                std::fs::write(dir.path().join("execution-halt.json"), "{}").expect("written");
            }
            let plan = store.check_plain_start(None, ElHead::GENESIS).expect("starts");
            store.begin_start(&plan).expect("written");
            let (keys, set) = shared_keys();
            let held = store.load().expect("load").expect("a checkpoint");
            assert_eq!((held.view, held.last_voted_view), (40, 2));
            let mut rig = super::view_report_tests::recovered_node_from(&keys, &set, 0, held, Arc::new(store.vote_log().expect("log"))).await;
            if !plan.halt(&mut rig.svc.engine) {
                plan.watch_own_key(&mut rig.svc.engine);
                in_force(&mut rig);
            }
            let what = format!("halted {halted}, from reports {from_reports}, floor {floor}");
            certificate_comes(&mut rig, Brings::Vote, [0, 1, 2], floor.max(2), true).await;
            assert_eq!(heard(dir.path()), None, "{what}: on record");
            certificate_comes(&mut rig, Brings::Vote, [0, 1, 2], 30, true).await;
            let waits = heard(dir.path());
            assert_eq!(waits.is_none(), from_reports, "{what}: {waits:?}");
            if let Some((state, view)) = waits {
                assert!(state == OwnKeyState::Waits && view >= 30 && !ended(&rig), "{what}: {waits:?}");
            }
        }
    }
}

/// A check breaks off beside a message of the own key from between the last view
/// signed in and the one entered: the member's own NewView may be that, a
/// certificate that lists the key may not.
#[tokio::test]
async fn a_check_that_breaks_off_goes_by_the_kind_of_the_message() {
    for new_view in [true, false] {
        let dir = tempfile::tempdir().expect("a dir");
        let mut rig = signing(dir.path()).await;
        committed(&mut rig, 1, ID.genesis_hash, 39);
        rig.svc.checks.break_next = true;
        if new_view {
            let message = super::checks_tests::own_new_view(&rig, 36);
            hears(&mut rig, message).await;
        } else {
            certificate_comes(&mut rig, Brings::Vote, [0, 1, 2], 36, true).await;
        }
        assert!(!rig.svc.checks.break_next, "it was looked at");
        assert_eq!(ended(&rig), new_view);
    }
}

/// The check of a message whose certificate lists this member's key breaks off:
/// this run signs nothing more, also when the member signed so far.
#[tokio::test]
async fn a_check_that_breaks_off_beside_the_own_key_ends_the_signing() {
    for signs in [true, false] {
        for (brings, signers, named) in [
            (Brings::Vote, [0, 1, 2], true),
            (Brings::Vote, [1, 2, 3], false),
            (Brings::Timeout, [0, 1, 2], true),
            (Brings::Timeout, [1, 2, 3], false),
        ] {
            let dir = tempfile::tempdir().expect("a dir");
            let (mut rig, _) = on_a_store(dir.path()).await;
            if signs {
                rig.svc.engine.set_vote_floor(0).expect("in force");
            } else {
                rig.svc.engine.abstain_under_given_floor(32).expect("recorded");
            }
            let before = on_disk(dir.path()).0;
            rig.svc.checks.break_next = true;
            certificate_comes(&mut rig, brings, signers, 50, true).await;
            assert_eq!(rig.svc.checks.unread.is_some(), named, "signs {signs}");
            rig.svc = rig.svc.with_view_reports(true, true, false);
            assert!(!rig.svc.view_reports.needs_an_operator(&rig.svc.engine), "no floor helps here");
            assert_eq!(ended(&rig), signs && !named, "signs {signs}, named {named}");
            assert_eq!(on_disk(dir.path()).0, before, "the next start begins the check anew");
        }
    }
}
