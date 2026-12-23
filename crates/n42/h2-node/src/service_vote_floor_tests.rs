// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The end of an abstention under a collected vote floor
//! ([`super::vote_floor`]): the floor covers every message that has arrived.

use super::checks::{Checks, Road};
use super::checks_tests::{genesis_qc, member, proposal, qc, tc, timeout};
use super::view_report_tests::{commit_in, commit_in_33, on_disk, with_a_collected_floor};
use super::*;
use crate::check_queue::{Limits, Rate};
use n42_h2_consensus::VoteFloor;
use n42_h2_wire::h2_v4::commit_signing_message;
use n42_h2_wire::h2_wire::H2Vote;

/// Runs steps for `time`, or until `done`.
pub(super) async fn steps_for(rig: &mut Rig, time: Duration, done: impl Fn(&Rig) -> bool) {
    let end = tokio::time::Instant::now() + time;
    while !done(rig)
        && let Ok(step) = tokio::time::timeout_at(end, rig.svc.step()).await
    {
        step.expect("a step");
    }
}

fn ended(rig: &Rig) -> bool {
    !rig.svc.engine.vote_floor().is_abstaining()
}

/// The collected floor is 32 and the commit of view 33 is here with its block:
/// the next drain ends the abstention, if nothing that arrived is open.
async fn ready(dir: &std::path::Path) -> Rig {
    let (mut rig, _) = with_a_collected_floor(dir).await;
    let (a, header, body) = block(1, ID.genesis_hash);
    rig.svc.remember_block(a, &header);
    rig.svc.remember_body(a, body);
    rig.svc.remember_imported(a);
    commit_in_33(&mut rig, a);
    assert_eq!(rig.svc.engine.current_view(), 34);
    rig
}

/// The Timeout of member `sender` in `view`, a TC of the view before beside it.
fn beside_a_tc(rig: &Rig, sender: u32, view: u64) -> n42_h2_wire::h2_v4::H2V4Envelope {
    let mut envelope = timeout(rig, sender, sender as usize, view, genesis_qc());
    let H2Message::Timeout(message) = &mut envelope.message else { unreachable!("a Timeout") };
    message.high_tc = Some(tc(rig, view - 1));
    envelope
}

async fn end_of(rig: &mut Rig) -> VoteFloor {
    steps_for(rig, Duration::from_secs(10), ended).await;
    *rig.svc.engine.vote_floor()
}

/// The TC beside the message leads above the commit. The end waits for its
/// check, no report goes out meanwhile, and the floor covers the view it
/// enters: no vote there, and no other commit is needed.
#[tokio::test]
async fn the_floor_covers_a_message_whose_check_runs() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let peer = member(&mut rig);
    let late = beside_a_tc(&rig, 1, 41);
    rig.svc.message_arrived(peer, Road::Direct, late);
    assert_eq!(rig.svc.checks.under_way.len(), 1);
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    // Its result waits for the loop, or its check still runs.
    assert!(!ended(&rig) && rig.svc.floor_mark.is_some());
    assert_eq!(rig.svc.engine.view_report(B256::repeat_byte(9)), None);
    assert_eq!(on_disk(dir.path()), (crate::persistence::VoteFloorRecord::NoFloor, Some(33)));
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(41));
    assert_eq!(on_disk(dir.path()).0, crate::persistence::VoteFloorRecord::Set(41));
    assert!(!rig.svc.engine.vote_floor().permits(41) && rig.svc.engine.vote_floor().permits(42));
}

/// The same for one that waits in the lane for far views, behind another of
/// its sender.
#[tokio::test]
async fn the_floor_covers_a_message_of_a_far_view() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let peer = PeerId::random();
    let (first, second) = (timeout(&rig, 1, 1, 200, genesis_qc()), beside_a_tc(&rig, 1, 300));
    rig.svc.message_arrived(peer, Road::Direct, first);
    rig.svc.message_arrived(peer, Road::Direct, second);
    assert_eq!(rig.svc.checks.far.waiting(), 1);
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(300));
}

/// And for one that waits for its connection's budget, of several signers.
#[tokio::test]
async fn the_floor_covers_messages_that_wait_for_a_budget() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let rate = Rate { burst: 1.0, per_sec: 0.001 };
    rig.svc.checks = Checks::with_limits(Limits { member: rate, stranger: rate, ..Default::default() });
    let peer = member(&mut rig);
    let sent = [timeout(&rig, 1, 2, 35, genesis_qc()), beside_a_tc(&rig, 1, 40), beside_a_tc(&rig, 2, 43), timeout(&rig, 3, 3, 44, genesis_qc())];
    for envelope in sent {
        rig.svc.message_arrived(peer, Road::Direct, envelope);
    }
    assert_eq!(rig.svc.checks.queue.state_of(&peer).0, 3, "they wait");
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(43));
}

/// And for the certificate in the header of a block that waits, be it for its
/// name: it may move the view and the lock when the block is taken up. One that
/// One member never stops sending, each message under a budget long used up.
/// What comes after the mark does not hold the end up.
#[tokio::test]
async fn a_sender_that_never_stops_does_not_delay_the_end() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let rate = Rate { burst: 1.0, per_sec: 1.0 };
    rig.svc.checks = Checks::with_limits(Limits { member: rate, stranger: rate, ..Default::default() });
    let peer = member(&mut rig);
    let mut view = 35;
    let began = std::time::Instant::now();
    while !ended(&rig) {
        for _ in 0..4 {
            let next = timeout(&rig, 1, 2, 35 + view % 60, genesis_qc());
            rig.svc.message_arrived(peer, Road::Direct, next);
            view += 1;
        }
        let _ = tokio::time::timeout(Duration::from_millis(400), rig.svc.step()).await;
        assert!(began.elapsed() < Duration::from_secs(10), "still abstaining");
    }
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::At(34));
}

/// A peer sends without a pause longer than a few milliseconds while the drain
/// takes what had arrived. The transport is found empty in between, so the end
/// comes all the same.
#[tokio::test]
async fn a_peer_that_never_pauses_does_not_hold_the_end_up() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let (keys, set) = super::view_report_tests::shared_keys();
    let mut peer = super::node_in(&keys, &set, 1, None).await;
    super::view_report_tests::connect(&mut peer, &mut rig).await;
    let to = *rig.svc.transport.local_peer_id();
    let sent = std::cell::Cell::new(0_u64);
    let sending = async {
        loop {
            peer.svc.transport.request_view_report(to, B256::with_last_byte(sent.get() as u8));
            sent.set(sent.get() + 1);
            let until = tokio::time::Instant::now() + Duration::from_millis(20);
            while tokio::time::timeout_at(until, peer.svc.transport.next_event()).await.is_ok() {}
        }
    };
    let mut events = Vec::new();
    let end = async {
        for _ in 0..3 {
            rig.svc.drain_outputs(&mut events).await.expect("drain");
            if ended(&rig) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
        false
    };
    let ends = tokio::select! {
        ends = end => ends,
        () = sending => unreachable!("it never stops"),
    };
    assert!(ends, "still abstaining after {} messages", sent.get());
    assert!(sent.get() > 100, "the peer never paused: {}", sent.get());
}

/// A member's Timeout of a view far away, truly signed, changes neither the
/// floor nor the end.
#[tokio::test]
async fn a_members_claim_of_a_far_view_changes_nothing() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let peer = member(&mut rig);
    let claim = timeout(&rig, 1, 1, 1_000_000_000, genesis_qc());
    rig.svc.message_arrived(peer, Road::Direct, claim);
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(34));
}

/// This member's own Timeouts come back from the network, one after another
/// A commit vote of this key comes back from a view above the commit: the end
/// An own old Proposal counts like an own old vote: a leader counts its votes
/// without sending them. One that only names this member and is signed by
/// A vote of this key in view 40 has shown: no end with the commit of view
/// A check that does not come back in time ends the try, and the member goes
/// on abstaining. The next try sets a mark of its own: it covers what came
/// after the first.
#[test]
fn a_check_held_up_ends_the_try_and_the_next_one_has_its_own_mark() {
    let one_thread = tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(1).build();
    one_thread.expect("a runtime").block_on(Box::pin(async {
        let dir = tempfile::tempdir().expect("a dir");
        let mut rig = ready(dir.path()).await;
        let peer = member(&mut rig);
        let (free, held) = std::sync::mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || held.recv());
        let first = beside_a_tc(&rig, 1, 41);
        rig.svc.message_arrived(peer, Road::Direct, first);
        steps_for(&mut rig, Duration::from_secs(10), |rig| rig.svc.floor_mark.is_some()).await;
        assert!(!ended(&rig), "the check runs on after the transport was quiet");
        let mark = rig.svc.floor_mark.expect("a mark");
        rig.svc.floor_mark = mark.checked_sub(Duration::from_secs(60));
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
        assert!(!ended(&rig) && rig.svc.floor_mark.is_none(), "given up");
        let second = beside_a_tc(&rig, 2, 47);
        rig.svc.message_arrived(peer, Road::Direct, second);
        steps_for(&mut rig, Duration::from_secs(10), |rig| rig.svc.floor_mark.is_some()).await;
        assert!(!ended(&rig) && rig.svc.floor_mark.is_some(), "tried again");
        free.send(()).expect("freed");
        assert_eq!(end_of(&mut rig).await, VoteFloor::At(47));
    }));
}
