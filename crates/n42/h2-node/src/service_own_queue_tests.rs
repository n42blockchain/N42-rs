// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Messages that name a member's own key while it waits under a floor that its
//! operator gave ([`crate::own_queue`]): what is lost, what is false and what is
//! true among them. The floor is 32, and the commit of view 33 is here.

use super::checks_tests::{arrives, by_gossip, genesis_qc, member, pump_all, settle, timeout, timeout_of};
use super::view_report_tests::{commit_in, on_disk};
use super::vote_floor_tests::{end_of, ended, ready_under_a_given_floor, steps_for};
use super::*;
use crate::own_queue::{Limits, OwnQueue};
use crate::persistence::VoteFloorRecord;
use crate::service::checks::Road;
use n42_h2_consensus::VoteFloor;

const FEW: Limits = Limits { places: 4, again: 2, most: 8, pause_bytes: 1 << 20, most_bytes: 2 << 20 };

async fn waiting(dir: &std::path::Path, limits: Limits) -> Rig {
    let mut rig = ready_under_a_given_floor(dir).await;
    rig.svc.checks.own = OwnQueue::new(limits);
    rig
}

/// A Timeout that names member 0 and is signed with another key.
fn false_one(rig: &Rig, view: u64) -> H2V4Envelope {
    timeout(rig, 0, 2, view, genesis_qc())
}

fn given(dir: &std::path::Path) -> VoteFloorRecord {
    on_disk(dir).0
}

/// More messages that name `sender` than a peer has places among the messages
/// of all, none of them true.
pub(super) fn flood(rig: &mut Rig, peer: PeerId, sender: u32) {
    let message = timeout(rig, sender, 1, 40, genesis_qc());
    for number in 0..3 * crate::check_queue::Limits::default().member.burst as u64 + 2_000 {
        let mut message = message.clone();
        if let H2Message::Timeout(timeout) = &mut message.message {
            timeout.view = 40 + number % 8;
            timeout.signature = rig.keys[1].sign_h2_v4(&number.to_be_bytes());
        }
        by_gossip(rig, peer, message);
    }
}

/// More messages of others than there are places, by gossip: they are lost, and
/// the floor stays. So it does when a check of one breaks off.
#[tokio::test]
async fn messages_of_others_that_are_lost_leave_a_given_floor() {
    for breaks in [false, true] {
        let dir = tempfile::tempdir().expect("a dir");
        let mut rig = waiting(dir.path(), Limits::default()).await;
        rig.svc.checks.at_once = 1;
        let peer = member(&mut rig);
        rig.svc.checks.break_next = breaks;
        if breaks {
            let message = timeout(&rig, 1, 1, 40, genesis_qc());
            by_gossip(&mut rig, peer, message);
        } else {
            flood(&mut rig, peer, 1);
        }
        assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Given(32), "breaks {breaks}");
        assert_eq!(given(dir.path()), VoteFloorRecord::Given { floor: 32, barred: false });
        assert!(!rig.svc.view_reports.is_collecting());
        assert_eq!(end_of(&mut rig).await, VoteFloor::At(34), "breaks {breaks}");
    }
}

/// Messages that name this member's key and that it did not sign: each costs the
/// peer that brought it, and the floor stays.
#[tokio::test]
async fn false_messages_of_the_own_key_leave_a_given_floor() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = waiting(dir.path(), Limits::default()).await;
    let peer = member(&mut rig);
    for view in 40..140 {
        let message = false_one(&rig, view);
        by_gossip(&mut rig, peer, message);
    }
    assert!(rig.svc.checks.own.holds_paused(&peer), "its places are full");
    settle(&mut rig).await;
    assert!(rig.svc.checks.own.is_empty() && !rig.svc.checks.own.holds_paused(&peer), "worked off");
    assert_eq!(rig.svc.checks.totals.charged, 100);
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Given(32));
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(34));
}

/// One of them is true: the member waits for a commit above its view.
#[tokio::test]
async fn a_true_message_among_the_false_ones_is_found() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = waiting(dir.path(), Limits::default()).await;
    let peer = member(&mut rig);
    for view in 40..100 {
        let message = if view == 70 { timeout(&rig, 0, 0, view, genesis_qc()) } else { false_one(&rig, view) };
        by_gossip(&mut rig, peer, message);
    }
    settle(&mut rig).await;
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Given(70));
    let mut parent = rig.svc.engine.last_committed_qc().block_hash;
    for (number, view) in [(2, 70), (3, 71)] {
        steps_for(&mut rig, Duration::from_millis(700), ended).await;
        assert!(!ended(&rig), "nothing above view 70");
        let (hash, header, body) = block(number, parent);
        rig.svc.remember_block(hash, &header);
        rig.svc.remember_body(hash, body);
        rig.svc.remember_imported(hash);
        commit_in(&mut rig, view, hash);
        parent = hash;
    }
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(72));
}

/// It counts whatever stands beside its signature: nothing else of it is used.
#[tokio::test]
async fn a_true_signature_beside_a_false_certificate_counts() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = waiting(dir.path(), Limits::default()).await;
    let peer = member(&mut rig);
    let mut high = super::checks_tests::qc(&rig, 45, B256::repeat_byte(0x71));
    high.block_hash = B256::repeat_byte(0x72);
    let message = timeout(&rig, 0, 0, 70, high);
    arrives(&mut rig, peer, message).await;
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Given(70));
    assert_eq!(rig.svc.engine.locked_qc().view, 33);
}

/// Over the hard bounds one is lost by gossip, and nobody's copy of it comes: the
/// floor is barred, on the disk too. On another road it is only left out.
#[tokio::test]
async fn a_lost_message_of_the_own_key_bars_a_given_floor() {
    let by_bytes = Limits { most_bytes: 1, ..FEW };
    for (limits, gossip, taken) in [(FEW, true, 8), (by_bytes, true, 0), (FEW, false, 4)] {
        let dir = tempfile::tempdir().expect("a dir");
        let mut rig = waiting(dir.path(), limits).await;
        rig.svc = rig.svc.with_view_reports(false, false, true);
        let peer = member(&mut rig);
        // The first one is in its look.
        let first = u64::from(taken > 0);
        for view in 40..=40 + first + taken {
            assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Given(32), "{limits:?}, view {view}");
            let message = false_one(&rig, view);
            if gossip {
                by_gossip(&mut rig, peer, message);
            } else {
                rig.svc.message_arrived(peer, Road::Direct, message);
            }
        }
        let floor = if gossip { VoteFloor::Abstaining } else { VoteFloor::Given(32) };
        assert_eq!(rig.svc.engine.vote_floor(), &floor, "{limits:?}");
        assert_eq!(given(dir.path()), VoteFloorRecord::Given { floor: 32, barred: gossip }, "{limits:?}");
        assert_eq!(rig.svc.view_reports.is_collecting(), gossip);
        assert_eq!(rig.svc.engine.takes_no_floor_here(), gossip, "and what is said to the operator goes by it");
        assert!(!rig.svc.checks.own.holds_paused(&peer), "no pause outlasts the wait, and another road has none");
        assert!(rig.svc.checks.own.is_empty() || !gossip);
    }
}

/// A look that breaks off says nothing of the message: this run signs nothing
/// more, and the next one looks anew.
#[tokio::test]
async fn a_look_that_breaks_off_ends_the_signing_of_this_run() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = waiting(dir.path(), Limits::default()).await;
    let peer = member(&mut rig);
    rig.svc.checks.break_next = true;
    let message = timeout(&rig, 0, 0, 70, genesis_qc());
    by_gossip(&mut rig, peer, message.clone());
    settle(&mut rig).await;
    assert_eq!(rig.svc.checks.unread.map(|(from, subject, _)| (from, subject)), Some((peer, timeout_of(0, 70))));
    steps_for(&mut rig, Duration::from_millis(1_500), ended).await;
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Given(32), "the commit above it ends nothing");
    assert_eq!(given(dir.path()), VoteFloorRecord::Given { floor: 32, barred: false });
    let at = rig.svc.checks.unread.expect("said").2;
    assert!(at > std::time::Instant::now(), "once a minute");
    let keys = rig.keys.clone();
    drop(rig);
    let (mut rig, _) = super::vote_floor_tests::started_with(dir.path(), &keys, None).await.expect("starts");
    let peer = member(&mut rig);
    arrives(&mut rig, peer, message).await;
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Given(70));
}

/// Over real gossip. One peer fills its places with false messages and brings the
/// true one behind them. It is paused before their ids are noted, so the same
/// bytes come by another peer.
#[tokio::test]
async fn a_paused_peer_does_not_take_the_place_of_another_ones_copy() {
    let dir = tempfile::tempdir().expect("a dir");
    set_profile1(true);
    let mut rig = waiting(dir.path(), FEW).await;
    let (keys, set) = (rig.keys.clone(), set_of(&rig.keys));
    let mut unsound = node_in(&keys, &set, 1, Some(rig.addr.clone())).await;
    let mut honest = node_in(&keys, &set, 2, Some(rig.addr.clone())).await;
    set_profile1(false);
    let ids = [&unsound, &honest].map(|rig| *rig.svc.transport.local_peer_id());
    pump_all(&mut [&mut rig, &mut unsound, &mut honest], |rigs| {
        rigs[0].svc.transport.mesh_size() == 2 && rigs[1..].iter().all(|rig| rig.svc.transport.mesh_size() > 0)
    })
    .await;
    let messages: Vec<_> = (40..80).map(|view| false_one(&rig, view)).collect();
    let genuine = timeout(&rig, 0, 0, 80, genesis_qc());
    for message in messages.iter().chain([&genuine]) {
        unsound.svc.transport.publish(message).expect("published");
    }
    pump_all(&mut [&mut rig, &mut unsound], |rigs| rigs[0].svc.checks.own.holds_paused(&ids[0]) || rigs[0].svc.checks.totals.checked > 0).await;
    let _ = honest.svc.transport.publish(&genuine);
    pump_all(&mut [&mut rig, &mut honest, &mut unsound], |rigs| rigs[0].svc.engine.vote_floor() != &VoteFloor::Given(32)).await;
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Given(80));
    assert!(rig.svc.checks.totals.checked < 40, "the peer was paused: {}", rig.svc.checks.totals.checked);
}

/// Over real gossip. A listed member is paused until its messages are worked off:
/// its own ones come through then, and the wait ends.
#[tokio::test]
async fn a_listed_member_is_heard_again_after_its_pause() {
    let dir = tempfile::tempdir().expect("a dir");
    set_profile1(true);
    let mut rig = waiting(dir.path(), FEW).await;
    let (keys, set) = (rig.keys.clone(), set_of(&rig.keys));
    let mut listed = node_in(&keys, &set, 1, Some(rig.addr.clone())).await;
    set_profile1(false);
    let id = *listed.svc.transport.local_peer_id();
    rig.svc.checks.queue.configure([id]);
    pump_all(&mut [&mut rig, &mut listed], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0)).await;
    for view in 40..60 {
        let message = false_one(&rig, view);
        listed.svc.transport.publish(&message).expect("published");
    }
    pump_all(&mut [&mut rig, &mut listed], |rigs| rigs[0].svc.checks.own.holds_paused(&id) || rigs[0].svc.checks.totals.checked > 0).await;
    pump_all(&mut [&mut rig, &mut listed], |rigs| rigs[0].svc.checks.own.is_empty() && !rigs[0].svc.checks.own_under_way).await;
    assert!(!rig.svc.checks.own.holds_paused(&id));
    let honest = timeout(&rig, 1, 1, 35, genesis_qc());
    listed.svc.transport.publish(&honest).expect("published");
    pump_all(&mut [&mut rig, &mut listed], |rigs| rigs[0].svc.checks.ledger.holds_block(&timeout_of(1, 35), &B256::ZERO)).await;
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Given(32));
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(34));
}
