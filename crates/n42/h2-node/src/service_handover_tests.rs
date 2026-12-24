// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The end of an abstention under a handed floor ([`super::handover`]).

use super::checks_tests::qc;
use super::view_report_tests::{commit_in, on_a_store, on_disk};
use super::vote_floor_tests::steps_for;
use super::*;
use crate::persistence::VoteFloorRecord;
use n42_h2_consensus::VoteFloor;
use n42_h2_primitives::consensus::QcDomain;

const FLOOR: u64 = 32;
const LOCK: u64 = 20;

fn certificate(rig: &Rig, view: u64, block: B256) -> QuorumCertificate {
    wire_bridge::qc_to_engine(&qc(rig, view, block), 4, "a lock").expect("a certificate")
}

/// Member 0 on a new store in `dir` with a handed lock of view 20 on block 2.
async fn handed(dir: &std::path::Path) -> (Rig, [(B256, Header, alloy_primitives::Bytes); 2]) {
    let (mut rig, _) = on_a_store(dir).await;
    let a = block(1, ID.genesis_hash);
    let b = block(2, a.0);
    rig.svc.engine.abstain_under_given_floor(FLOOR).expect("recorded");
    let lock = certificate(&rig, LOCK, b.0);
    rig.svc.engine.take_handed_lock(&lock, QcDomain::Vote).expect("taken");
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Handed(FLOOR));
    assert_eq!(on_disk(dir).0, VoteFloorRecord::Handed(FLOOR));
    (rig, [a, b])
}

fn give(rig: &mut Rig, (hash, header, body): &(B256, Header, alloy_primitives::Bytes)) {
    rig.svc.remember_block(*hash, header);
    rig.svc.remember_body(*hash, body.clone());
    rig.svc.remember_imported(*hash);
}

fn ended(rig: &Rig) -> bool {
    !rig.svc.engine.vote_floor().is_abstaining()
}

fn lock_on_disk(dir: &std::path::Path) -> u64 {
    crate::persistence::looked_at(dir, |store| store.load().expect("load").expect("a record").locked_qc.view)
}

/// No commit is needed, the lock's block and its ancestors are.
#[tokio::test]
async fn the_locks_block_ends_the_abstention_with_its_ancestors() {
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, [a, b]) = handed(dir.path()).await;
    assert_eq!(lock_on_disk(dir.path()), LOCK, "written though its block is not here");
    steps_for(&mut rig, Duration::from_millis(1_200), ended).await;
    assert!(!ended(&rig), "without the lock's block");
    give(&mut rig, &b);
    steps_for(&mut rig, Duration::from_millis(1_200), ended).await;
    assert!(!ended(&rig), "without its parent");
    assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Handed(FLOOR));
    give(&mut rig, &a);
    steps_for(&mut rig, Duration::from_secs(10), ended).await;
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::At(FLOOR));
    assert_eq!(on_disk(dir.path()), (VoteFloorRecord::Set(FLOOR), None));
    assert_eq!(lock_on_disk(dir.path()), LOCK);
}

/// Leaves the halt on `block` in `dir`, as a handover start does, and has the
/// member read it.
fn with_taken_halt(mut rig: Rig, dir: &std::path::Path, block: B256, height: u64, since_ms: u64) -> Rig {
    let halt = crate::handover::halt::TakenHalt { file: B256::repeat_byte(1), block, height, since_ms };
    halt.take(dir).expect("written");
    rig.svc = rig.svc.with_safety_halt_file(crate::safety_halt::evidence_path(dir));
    rig
}

/// The halt that came with the file bars the end of the abstention until this
/// layer has executed the block after the file was made. A layer that holds the
/// block, and one that executed it before, do not end it.
#[tokio::test]
async fn a_halt_that_came_with_the_file_bars_the_end() {
    for by_a_commit in [false, true] {
        let dir = tempfile::tempdir().expect("a dir");
        let (rig, [a, b]) = handed(dir.path()).await;
        let since_ms = crate::safety_halt::now_ms() + 2_500;
        rig.el.note_executed(a.0);
        let mut rig = with_taken_halt(rig, dir.path(), a.0, 1, since_ms);
        assert_eq!(rig.svc.voting_halted(), None, "it abstains, and that is all");
        give(&mut rig, &a);
        give(&mut rig, &b);
        if by_a_commit {
            let c = block(3, b.0);
            commit_in(&mut rig, FLOOR + 1, c.0);
            give(&mut rig, &c);
        }
        steps_for(&mut rig, Duration::from_millis(3_500), ended).await;
        assert!(!ended(&rig), "executed before the file was made");
        assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Handed(FLOOR));
        rig.el.note_executed(a.0);
        steps_for(&mut rig, Duration::from_secs(10), ended).await;
        assert!(ended(&rig), "by a commit {by_a_commit}");
        assert_eq!(crate::handover::halt::standing(dir.path()), Ok(None));
    }
}

/// A halt that cannot be read has no end, and one beside a member that signs
/// stops it.
#[tokio::test]
async fn a_taken_halt_that_cannot_be_judged_stops_the_member() {
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, [a, b]) = handed(dir.path()).await;
    std::fs::write(dir.path().join(crate::handover::halt::HALT_FILE), b"{").expect("cut");
    rig.svc = rig.svc.with_safety_halt_file(crate::safety_halt::evidence_path(dir.path()));
    rig.el.note_executed(a.0);
    give(&mut rig, &a);
    give(&mut rig, &b);
    steps_for(&mut rig, Duration::from_millis(2_500), ended).await;
    assert!(!ended(&rig), "not read");

    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, _) = on_a_store(dir.path()).await;
    rig.svc.engine.set_vote_floor(0).expect("in force");
    let rig = with_taken_halt(rig, dir.path(), a.0, 1, 0);
    assert_eq!(rig.svc.voting_halted(), Some("handover_halt"));
}

/// A higher certificate becomes the lock meanwhile: its block is the one to
/// have, and it is on the disk when the abstention ends.
#[tokio::test]
async fn a_higher_lock_takes_the_place_of_the_handed_one() {
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, [a, b]) = handed(dir.path()).await;
    let c = block(3, b.0);
    let higher = certificate(&rig, 25, c.0);
    rig.svc.engine.adopt_verified_qc_and_enter(&higher, Some(QcDomain::Vote)).expect("adopted");
    give(&mut rig, &a);
    give(&mut rig, &b);
    steps_for(&mut rig, Duration::from_millis(1_200), ended).await;
    assert!(!ended(&rig), "the handed lock's block is not enough any more");
    give(&mut rig, &c);
    steps_for(&mut rig, Duration::from_secs(10), ended).await;
    assert!(ended(&rig));
    assert_eq!(lock_on_disk(dir.path()), 25);
}

/// A vote of this key above the floor, which the file did not name: the lock's
/// block ends nothing, a commit above that vote does.
#[tokio::test]
async fn a_vote_above_the_floor_asks_for_a_commit_above_it() {
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, [a, b]) = handed(dir.path()).await;
    let vote = n42_h2_primitives::consensus::ConsensusMessage::Vote(n42_h2_primitives::consensus::Vote {
        view: 40,
        block_hash: b.0,
        voter: 0,
        signature: rig.keys[0].sign_h2_v4(&n42_h2_wire::h2_v4::vote_signing_message(ID, 40, b.0)),
    });
    rig.svc.engine.note_shown(&vote, None);
    assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Given { floor: 40, barred: false });
    give(&mut rig, &a);
    give(&mut rig, &b);
    steps_for(&mut rig, Duration::from_millis(1_500), ended).await;
    assert!(!ended(&rig), "the lock alone does not cover that vote");
    let c = block(3, b.0);
    commit_in(&mut rig, 41, c.0);
    give(&mut rig, &c);
    steps_for(&mut rig, Duration::from_secs(10), ended).await;
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::At(42));
}

/// The committed head of a view below the lock's is not on the lock's chain:
/// both certificates are kept and the node halts.
#[tokio::test]
async fn a_commit_beside_the_locks_chain_halts() {
    for beside in [false, true] {
        let dir = tempfile::tempdir().expect("a dir");
        let (mut rig, _) = on_a_store(dir.path()).await;
        rig.svc = rig.svc.with_committed_head_rule_for_tests().with_committed_head_file(dir.path().join("committed-head.bin"));
        let a = block(1, ID.genesis_hash);
        let b = block(2, a.0);
        // Another block of height 1.
        let mut header = a.1.clone();
        header.timestamp += 7;
        let other = (header.hash_slow(), header.clone(), alloy_primitives::Bytes::from(n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None)));
        let committed = if beside { &other } else { &a };
        give(&mut rig, &a);
        give(&mut rig, &other);
        give(&mut rig, &b);
        commit_in(&mut rig, 5, committed.0);
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
        rig.svc.engine.abstain_under_given_floor(FLOOR).expect("recorded");
        let lock = certificate(&rig, LOCK, b.0);
        rig.svc.engine.take_handed_lock(&lock, QcDomain::Vote).expect("taken");
        steps_for(&mut rig, Duration::from_secs(5), |rig| ended(rig) || rig.svc.safety_halt().is_some()).await;
        assert_eq!((ended(&rig), rig.svc.safety_halt().is_some()), (!beside, beside), "beside {beside}");
    }
}

/// A message lost unchecked bars the handed floor like a given one, also for
/// the next start.
#[tokio::test]
async fn a_lost_message_bars_a_handed_floor() {
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, [a, b]) = handed(dir.path()).await;
    rig.svc.collect_floor_anew();
    give(&mut rig, &a);
    give(&mut rig, &b);
    steps_for(&mut rig, Duration::from_millis(1_200), ended).await;
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Abstaining);
    assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Given { floor: FLOOR, barred: true });
}

/// Reports raise a handed floor and leave the lock beside it.
#[tokio::test]
async fn reports_raise_a_handed_floor() {
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, _) = handed(dir.path()).await;
    assert_eq!(rig.svc.engine.take_collected_floor(50).expect("a floor"), 50);
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Handed(50));
    assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Handed(50));
    assert_eq!(rig.svc.engine.take_collected_floor(10).expect("a floor"), 50, "never lower");
}

/// A lock below the one in force, or one beside no given floor, is not taken.
#[tokio::test]
async fn a_handed_lock_lowers_nothing_and_needs_a_given_floor() {
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, _) = on_a_store(dir.path()).await;
    let (low, high) = (certificate(&rig, LOCK, B256::repeat_byte(1)), certificate(&rig, 28, B256::repeat_byte(2)));
    assert!(rig.svc.engine.take_handed_lock(&low, QcDomain::Vote).is_err());
    assert_eq!((rig.svc.engine.locked_qc().view, on_disk(dir.path()).0), (0, VoteFloorRecord::NoFloor));
    rig.svc.engine.abstain_under_given_floor(FLOOR).expect("recorded");
    rig.svc.engine.adopt_verified_qc_and_enter(&high, Some(QcDomain::Vote)).expect("adopted");
    rig.svc.engine.take_handed_lock(&low, QcDomain::Vote).expect("taken");
    assert_eq!((rig.svc.engine.locked_qc().view, lock_on_disk(dir.path())), (28, 28), "the higher one stays");
}

/// The engine was told once that the block is durable. The journal and the
/// execution layer, asked again at the end, do not have its parent.
#[tokio::test]
async fn the_end_asks_for_the_proof_of_every_ancestor() {
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, [a, b]) = handed(dir.path()).await;
    give(&mut rig, &b);
    rig.svc.engine.process_event(ConsensusEvent::BlockDurable(b.0)).expect("noted");
    assert!(rig.svc.engine.collected_floor_secured().is_some());
    steps_for(&mut rig, Duration::from_millis(1_200), ended).await;
    assert!(!ended(&rig), "its parent is nowhere");
    give(&mut rig, &a);
    // The end with both: journalled from here on.
    rig.svc.make_durable(a.0).await;
    rig.svc.block_journal.as_mut().expect("a journal").append(2, b.0, a.0, &b.2).expect("appended");
    steps_for(&mut rig, Duration::from_secs(10), ended).await;
    assert!(ended(&rig));
}

/// The handover file did not bring the lock's block: a connected peer is asked
/// for it by hash.
#[tokio::test]
async fn a_block_the_file_lacks_is_asked_of_the_peers() {
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, [_, b]) = handed(dir.path()).await;
    let (keys, set) = super::view_report_tests::shared_keys();
    let mut peer = super::node_in(&keys, &set, 1, None).await;
    super::view_report_tests::connect(&mut peer, &mut rig).await;
    rig.svc.catch_up = None;
    rig.svc.feed_handed_lock().await;
    assert!(rig.svc.awaiting_bodies.contains(&b.0));
}

/// The commit that the handover file named is asked for on the lock's chain
/// too: beside it the node halts, and what cannot be told ends nothing.
#[tokio::test]
async fn the_files_commit_is_looked_for_on_the_locks_chain() {
    use crate::handover::start::{HandedBlocks, HandedCommit};
    let elsewhere = B256::repeat_byte(0x99);
    // The number of the committed block, or none for one beside the chain.
    for (what, on_chain, height, ends, halts) in [
        ("the lock's parent", Some(1), Some(1), true, false),
        ("the lock's block", Some(2), Some(2), true, false),
        ("beside the lock's chain", None, Some(1), false, true),
        ("of no known height, and met", Some(1), None, true, false),
        ("of no known height, and not met", None, None, false, false),
    ] {
        let dir = tempfile::tempdir().expect("a dir");
        let (mut rig, [a, b]) = handed(dir.path()).await;
        let named = match on_chain {
            Some(1) => a.0,
            Some(_) => b.0,
            None => elsewhere,
        };
        let commit = crate::handover::Commit { qc: certificate(&rig, LOCK - 1, named), height };
        rig.svc = rig.svc.with_handed_blocks(HandedBlocks::with_commit(HandedCommit::Known(Box::new(commit))));
        give(&mut rig, &a);
        give(&mut rig, &b);
        let time = Duration::from_secs(if ends || halts { 10 } else { 2 });
        steps_for(&mut rig, time, |rig| ended(rig) || rig.svc.safety_halt().is_some()).await;
        assert_eq!((ended(&rig), rig.svc.safety_halt().is_some()), (ends, halts), "{what}");
        assert_eq!(rig.svc.handed.said_not_compared.is_some(), !ends && !halts, "{what}: a silence that does not end is named");
    }
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, [a, b]) = handed(dir.path()).await;
    rig.svc = rig.svc.with_handed_blocks(HandedBlocks::with_commit(HandedCommit::Unreadable));
    give(&mut rig, &a);
    give(&mut rig, &b);
    steps_for(&mut rig, Duration::from_secs(2), ended).await;
    assert!(!ended(&rig), "nothing says that the file named none");
}
