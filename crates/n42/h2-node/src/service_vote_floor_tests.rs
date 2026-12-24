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

pub(super) fn ended(rig: &Rig) -> bool {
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

/// A configured member in debt is served one check at a time, so its gossip
/// waits beside what it sent itself. All of it has arrived.
#[tokio::test]
async fn the_floor_covers_what_waits_of_a_configured_member_in_debt() {
    for highest_by_gossip in [true, false] {
        let dir = tempfile::tempdir().expect("a dir");
        let mut rig = ready(dir.path()).await;
        let member_rate = Rate { burst: 1.0, per_sec: 0.001 };
        rig.svc.checks = Checks::with_limits(Limits { member: member_rate, late_at_once: 1, ..Default::default() });
        let peer = member(&mut rig);
        rig.svc.checks.queue.configure([peer]);
        let forged = timeout(&rig, 1, 2, 35, genesis_qc());
        super::checks_tests::arrives(&mut rig, peer, forged).await;
        assert!(rig.svc.checks.queue.state_of(&peer).1 < 1.0, "in debt");
        let (gossiped, own) = if highest_by_gossip { (44, 41) } else { (41, 44) };
        let under_way = timeout(&rig, 1, 1, 35, genesis_qc());
        super::checks_tests::by_gossip(&mut rig, peer, under_way);
        for view in [36, gossiped] {
            let passed_on = beside_a_tc(&rig, 2, view);
            super::checks_tests::by_gossip(&mut rig, peer, passed_on);
        }
        let sent = beside_a_tc(&rig, 3, own);
        rig.svc.message_arrived(peer, Road::Direct, sent);
        assert_eq!(rig.svc.checks.queue.state_of(&peer).0, 3, "they wait");
        assert_eq!(end_of(&mut rig).await, VoteFloor::At(44), "highest by gossip {highest_by_gossip}");
    }
}

/// And for the certificate in the header of a block that waits, be it for its
/// name: it may move the view and the lock when the block is taken up. One that
/// does not verify raises nothing, whatever view it claims.
#[tokio::test]
async fn the_floor_covers_the_certificate_in_a_waiting_blocks_header() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    for (true_one, unnamed, view) in [(true, false, 42), (false, false, 60), (true, true, 44), (false, true, 47)] {
        let mut held = qc(&rig, view, B256::repeat_byte(0x71));
        if !true_one {
            held.aggregate_signature = qc(&rig, view + 1, B256::ZERO).aggregate_signature;
        }
        let mut extra = n42_h2_consensus::HeaderExtra::for_view(view + 1);
        extra.qc = n42_h2_wire::h2_wire::encode_h2_qc(&held).expect("wire");
        let mut header = Header::default();
        header.number = 9;
        header.extra_data = extra.encode();
        let hash = header.hash_slow();
        if unnamed {
            rig.svc.unnamed.park(hash, view + 1, &header, &[0; 8], 34);
            assert!(rig.svc.unnamed.is_waiting(&hash));
        } else {
            rig.svc.remember_block(hash, &header);
        }
    }
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(45));
}

/// And for the one in a body that the transport still judges: the try waits for
/// the verdict, and gives up while there is none. One that comes after the mark
/// is not waited for.
#[tokio::test]
async fn the_floor_covers_the_certificate_in_a_body_that_is_judged() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let judged = rig.svc.transport.body_holder_for_tests()();
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    assert!(!ended(&rig) && rig.svc.floor_mark.is_none(), "it is not judged yet");

    let mut extra = n42_h2_consensus::HeaderExtra::for_view(43);
    extra.qc = n42_h2_wire::h2_wire::encode_h2_qc(&qc(&rig, 42, B256::repeat_byte(0x71))).expect("wire");
    let mut header = Header::default();
    header.number = 9;
    header.extra_data = extra.encode();
    let mut held = Some(judged);
    let end = async {
        steps_for(&mut rig, Duration::from_millis(900), ended).await;
        assert!(!ended(&rig), "the next try waits too");
        // What the verdict lets through, then the place is free.
        rig.svc.remember_block(header.hash_slow(), &header);
        held = None;
        end_of(&mut rig).await
    };
    assert_eq!(end.await, VoteFloor::At(43));
    assert!(held.is_none());
}

/// Bodies that keep coming do not hold the end up: those before the mark are
/// judged one after the other.
#[tokio::test]
async fn bodies_that_keep_coming_do_not_hold_the_end_up() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let hold = rig.svc.transport.body_holder_for_tests();
    let bodies = tokio::spawn(async move {
        // Two at any time, a new one before the oldest goes.
        let mut held = std::collections::VecDeque::from([hold()]);
        let mut stopped = std::pin::pin!(stopped);
        loop {
            held.push_back(hold());
            if tokio::time::timeout(Duration::from_millis(150), &mut stopped).await.is_ok() {
                return;
            }
            held.pop_front();
        }
    });
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(34));
    let _ = stop.send(());
    bodies.await.expect("it ran");
}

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

/// A peer sends every 20 ms, more often than the drain takes for quiet, while it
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
        // The peer sends already, and goes on in the same task as the drain.
        while sent.get() < 2 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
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
}

/// How far apart the commits of [`ends_while_commits_come`] are.
const APART: Duration = Duration::from_millis(200);

/// The chain goes on: a peer never pauses, a commit comes every 200 ms, and
/// its block is imported beforehand or `late` after it, be it before the next
/// commit comes or always later. The end comes all the same.
/// On a transport of profile 1 a gossiped message goes to a check beside the
/// loop; on another one it is applied while what had arrived is taken.
async fn ends_while_commits_come(profile1: bool, late: Option<Duration>) {
    let dir = tempfile::tempdir().expect("a dir");
    super::set_profile1(profile1);
    let mut rig = ready(dir.path()).await;
    let mut parent = rig.svc.engine.last_committed_qc().block_hash;
    let mut blocks = vec![parent];
    let mut decides = Vec::new();
    for n in 0..100_u64 {
        let (hash, header, _) = block(n + 2, parent);
        rig.svc.remember_block(hash, &header);
        // The bodies come from the layer: there are more than the store keeps.
        rig.el.hold_block(n42_h2_execution::ChainBlock { header, transactions: Vec::new(), withdrawals: Some(Vec::new()) });
        let view = 34 + n;
        let message = commit_signing_message(ID, view, hash, B256::ZERO);
        let signatures: Vec<_> = rig.keys[..3].iter().map(|key| key.sign_h2_v4(&message)).collect();
        let aggregate = n42_h2_primitives::bls::AggregateSignature::aggregate(&signatures.iter().collect::<Vec<_>>()).expect("aggregate");
        let commit_qc = n42_h2_wire::h2_wire::H2QuorumCertificate { aggregate_signature: aggregate.to_bytes().to_vec(), ..qc(&rig, view, hash) };
        decides.push(super::checks_tests::envelope(H2Message::Decide(n42_h2_wire::h2_wire::H2Decide { view, block_hash: hash, commit_qc })));
        blocks.push(hash);
        parent = hash;
    }
    // The block committed so far is late as well.
    rig.svc.imported.clear();
    let (keys, set) = super::view_report_tests::shared_keys();
    let mut peer = super::node_in(&keys, &set, 1, None).await;
    super::set_profile1(false);
    super::view_report_tests::connect(&mut peer, &mut rig).await;
    let to = *rig.svc.transport.local_peer_id();
    // When each commit was sent, the one that is here first.
    let sent_at = std::cell::RefCell::new(vec![tokio::time::Instant::now()]);
    let sending = async {
        for decide in decides {
            // Refused until the two are meshed.
            while peer.svc.transport.publish(&decide).is_err() {
                let _ = tokio::time::timeout(Duration::from_millis(20), peer.svc.transport.next_event()).await;
            }
            sent_at.borrow_mut().push(tokio::time::Instant::now());
            for tick in 0..10_u8 {
                peer.svc.transport.request_view_report(to, B256::with_last_byte(tick));
                let until = tokio::time::Instant::now() + APART / 10;
                while tokio::time::timeout_at(until, peer.svc.transport.next_event()).await.is_ok() {}
            }
        }
    };
    // The first try once they come.
    rig.svc.floor_tried = Some(std::time::Instant::now() + Duration::from_secs(2));
    // Whole steps: a try that is cut off would not count.
    let importing = async {
        while !ended(&rig) {
            let due = match late {
                None => blocks.len(),
                Some(late) => sent_at.borrow().iter().filter(|at| at.elapsed() >= late).count(),
            };
            for hash in &blocks[..due] {
                rig.svc.remember_imported(*hash);
            }
            rig.svc.step().await.expect("a step");
        }
    };
    tokio::select! {
        () = importing => {}
        () = sending => {}
    }
    let last = rig.svc.engine.last_committed_qc().clone();
    assert!(ended(&rig), "imported {late:?} after the commit: still abstaining, last commit {}", last.view);
    assert!(last.view > 34, "commits came");
    // The step that ended it may have taken another commit since.
    let floor = rig.svc.engine.vote_floor().floor().expect("a floor");
    assert!((35..=last.view + 1).contains(&floor), "over a commit that came: {floor}, last commit {}", last.view);
    assert_eq!(on_disk(dir.path()), (crate::persistence::VoteFloorRecord::Set(floor), Some(last.view)), "{late:?}");
}

#[tokio::test]
async fn commits_that_keep_coming_do_not_hold_the_end_up() {
    ends_while_commits_come(false, None).await;
}

#[tokio::test]
async fn commits_whose_blocks_are_imported_late_do_not_hold_the_end_up() {
    ends_while_commits_come(false, Some(APART / 2)).await;
}

#[tokio::test]
async fn commits_that_keep_coming_on_profile_1_do_not_hold_the_end_up() {
    ends_while_commits_come(true, None).await;
}

#[tokio::test]
async fn commits_on_profile_1_whose_blocks_are_imported_late_do_not_hold_the_end_up() {
    ends_while_commits_come(true, Some(APART / 2)).await;
}

#[tokio::test]
async fn blocks_that_always_come_after_the_next_commit_do_not_hold_the_end_up() {
    ends_while_commits_come(false, Some(APART * 5 / 2)).await;
}

#[tokio::test]
async fn blocks_on_profile_1_that_always_come_after_the_next_commit_do_not_hold_the_end_up() {
    ends_while_commits_come(true, Some(APART * 5 / 2)).await;
}

/// The last commit's own checkpoint failed: the end, which writes the last
/// commit too, does not come by the one before it, but with the next commit.
#[tokio::test]
async fn a_commit_that_was_held_back_is_not_written_by_the_end() {
    use crate::persistence::{write_cut, VoteFloorRecord::{NoFloor, Set}};
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let mut parent = rig.svc.engine.last_committed_qc().block_hash;
    let mut next = |rig: &mut Rig, number| {
        let (hash, header, body) = block(number, parent);
        rig.svc.remember_block(hash, &header);
        rig.svc.remember_body(hash, body);
        rig.svc.remember_imported(hash);
        commit_in(rig, 32 + number, hash);
        parent = hash;
    };
    let not_yet = Some(std::time::Instant::now() + Duration::from_secs(60));
    rig.svc.floor_tried = not_yet;
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    next(&mut rig, 2);
    write_cut::after(Some(0));
    let drained = within(rig.svc.drain_outputs(&mut Vec::new())).await;
    write_cut::after(None);
    drained.expect("drain");
    rig.svc.floor_tried = None;
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    assert!(!ended(&rig));
    assert_eq!(on_disk(dir.path()), (NoFloor, Some(33)), "view 34 is held back");
    next(&mut rig, 3);
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(36));
    assert_eq!(on_disk(dir.path()), (Set(36), Some(35)));
}

/// Blocks of a pull that nobody has looked at may carry a certificate: the end
/// waits for them.
#[tokio::test]
async fn blocks_of_a_pull_that_wait_hold_the_end_back() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let not_yet = std::time::Instant::now() + Duration::from_secs(60);
    rig.svc.floor_tried = Some(not_yet);
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    let request = n42_h2_net::RangeRequest { start: 2, count: 1, step: 1 };
    rig.svc.pending_imports.push((PeerId::random(), request, Vec::new()));
    rig.svc.floor_tried = None;
    rig.svc.secure_collected_floor(&mut Vec::new()).await.expect("no fault");
    assert!(!ended(&rig), "a pulled block waits");
    rig.svc.pending_imports.clear();
    rig.svc.floor_tried = None;
    rig.svc.secure_collected_floor(&mut Vec::new()).await.expect("no fault");
    assert!(ended(&rig), "it alone stood in the way");
}

/// An old vote of this member in `view` came, its signature checked.
fn own_vote_seen(rig: &mut Rig, view: u64) {
    let vote = n42_h2_primitives::consensus::Vote { view, block_hash: B256::ZERO, voter: 0, signature: rig.keys[0].sign(b"checked before") };
    rig.svc.engine.note_shown(&n42_h2_primitives::consensus::ConsensusMessage::Vote(vote), None);
}

/// A mark is good for the commit it lies behind. The floor rises over that
/// one, by a vote of this member, and another commit is above it: what had
/// arrived until then is handled first, behind a mark of its own.
#[tokio::test]
async fn a_mark_does_not_serve_a_commit_that_came_after_it() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let a = rig.svc.engine.last_committed_qc().block_hash;
    // All before the mark is handled, a pulled block kept the end back.
    rig.svc.checks.mark();
    assert_eq!(rig.svc.checks.before_mark(), 0);
    (rig.svc.floor_mark, rig.svc.floor_try) = (Some(std::time::Instant::now()), Some((33, a)));
    own_vote_seen(&mut rig, 40);
    assert_eq!(rig.svc.engine.collected_floor(), Some(40));
    let (b, header, body) = block(2, a);
    rig.svc.remember_block(b, &header);
    rig.svc.remember_body(b, body);
    rig.svc.remember_imported(b);
    commit_in(&mut rig, 41, b);
    let peer = member(&mut rig);
    let slots = hold_checks(&mut rig);
    let late = beside_a_tc(&rig, 1, 47);
    rig.svc.message_arrived(peer, Road::Direct, late);
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    assert!(!ended(&rig), "a message that had arrived is not checked");
    assert_eq!(rig.svc.floor_try, Some((41, b)));
    rig.svc.checks.at_once = slots;
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(47));
}

/// The floor is kept by the lowest commits above it: when every place is
/// taken a later one finds none, and one that the floor has risen over gives
/// its place up.
#[tokio::test]
async fn the_lowest_commits_above_the_floor_are_kept() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let block = |view: u64| B256::left_padding_from(&view.to_be_bytes());
    let committed = |rig: &mut Rig, view: u64| {
        rig.svc.checkpointed = Some((view, block(view)));
        rig.svc.note_commit_for_floor();
    };
    committed(&mut rig, 32);
    assert!(rig.svc.floor_commits.is_empty(), "not above the floor");
    for view in 33..133 {
        committed(&mut rig, view);
        committed(&mut rig, view);
    }
    let kept: Vec<u64> = rig.svc.floor_commits.iter().map(|(view, _)| *view).collect();
    assert_eq!(kept, (33..97).collect::<Vec<_>>());

    own_vote_seen(&mut rig, 94);
    committed(&mut rig, 133);
    let kept: Vec<u64> = rig.svc.floor_commits.iter().map(|(view, _)| *view).collect();
    assert_eq!(kept, [95, 96, 133]);

    assert!(rig.svc.engine.drop_collected_floor());
    committed(&mut rig, 134);
    assert!(rig.svc.floor_commits.is_empty(), "no floor");
}

/// More commits than there are places come before the first block is imported.
/// The last one's block, whose ancestors are not here, ends nothing; the end
/// comes with the first one's.
#[tokio::test]
async fn an_import_behind_many_commits_ends_the_abstention() {
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, _) = with_a_collected_floor(dir.path()).await;
    let (first, header, body) = block(1, ID.genesis_hash);
    let mut last = first;
    for view in 33..=133 {
        if view > 33 {
            last = block(view - 32, last).0;
        }
        commit_in(&mut rig, view, last);
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    }
    assert_eq!(rig.svc.commit_to_secure(), None, "no block is here");
    rig.svc.remember_imported(last);
    assert_eq!(rig.svc.commit_to_secure(), Some((133, last)), "it counts without a place");
    rig.svc.floor_tried = None;
    rig.svc.secure_collected_floor(&mut Vec::new()).await.expect("no fault");
    assert!(!ended(&rig), "its ancestors are not here");
    rig.svc.remember_block(first, &header);
    rig.svc.remember_body(first, body);
    rig.svc.remember_imported(first);
    assert_eq!(rig.svc.commit_to_secure(), Some((33, first)));
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(134));
    assert_eq!(on_disk(dir.path()), (crate::persistence::VoteFloorRecord::Set(134), Some(133)));
}

/// The engine remembers the blocks as durable, but the journal record of one is
/// gone: the lowest commit's own, or that of an ancestor of it. Nothing ends the
/// abstention while the record cannot be written again, also behind a mark. With
/// the body here it is written again, and the end comes.
#[tokio::test]
async fn a_lost_journal_record_is_written_again_before_the_end() {
    for (what, both, marked) in [("its own", true, false), ("behind a mark", true, true), ("an ancestor's", false, false)] {
        let dir = tempfile::tempdir().expect("a dir");
        let (mut rig, _) = with_a_collected_floor(dir.path()).await;
        rig.svc.floor_tried = Some(std::time::Instant::now() + Duration::from_secs(60));
        let (a, header_a, body_a) = block(1, ID.genesis_hash);
        let (b, header_b, body_b) = block(2, a);
        for (hash, header, body) in [(a, header_a, body_a.clone()), (b, header_b, body_b)] {
            rig.svc.remember_block(hash, &header);
            rig.svc.remember_body(hash, body);
            rig.svc.remember_imported(hash);
            rig.svc.make_durable(hash).await;
        }
        let commits = if both { vec![(33, a), (34, b)] } else { vec![(33, b)] };
        for (view, hash) in &commits {
            commit_in(&mut rig, *view, *hash);
            within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
            assert_eq!(rig.svc.engine.collected_floor_secured_by(*view, hash), Some(32), "durable for the engine");
        }
        let last = commits[commits.len() - 1].0;
        let gone = rig.svc.block_journal.as_mut().expect("a journal").prune_where(|_, hash| *hash == a);
        assert_eq!(gone, 1);
        rig.svc.body_store.remove(&a);
        if marked {
            (rig.svc.floor_mark, rig.svc.floor_try) = (Some(std::time::Instant::now()), Some((33, a)));
        }
        rig.svc.floor_tried = None;
        rig.svc.secure_collected_floor(&mut Vec::new()).await.expect("no fault");
        assert!(!ended(&rig), "{what}");
        assert_eq!(on_disk(dir.path()), (crate::persistence::VoteFloorRecord::NoFloor, Some(last)), "{what}");

        rig.svc.remember_body(a, body_a);
        rig.svc.floor_tried = None;
        rig.svc.secure_collected_floor(&mut Vec::new()).await.expect("no fault");
        assert_eq!(*rig.svc.engine.vote_floor(), VoteFloor::At(last + 1), "{what}");
        assert!(rig.svc.block_journal.as_ref().expect("a journal").contains(&a), "{what}");
    }
}

/// The lowest commit's block came with a snapshot and was not executed here, so
/// it proves nothing. The next one, which was, ends the abstention.
#[tokio::test]
async fn a_commit_that_cannot_be_proven_leaves_the_end_to_the_next() {
    use n42_h2_execution::{ChainBlock, MockBehaviour, PersistedHeight};
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, _) = with_a_collected_floor(dir.path()).await;
    rig.svc.floor_tried = Some(std::time::Instant::now() + Duration::from_secs(60));
    rig.el.set_behaviour(MockBehaviour { lowest_available: 2, ..Default::default() });
    rig.svc.driver.set_persisted_height(Arc::new(|| PersistedHeight::Known(1)));
    let (a, header_a, _) = block(1, ID.genesis_hash);
    let (b, header_b, body_b) = block(2, a);
    rig.el.hold_block(ChainBlock { header: header_a.clone(), transactions: Vec::new(), withdrawals: None });
    rig.svc.remember_body(b, body_b);
    for (hash, header, view) in [(a, header_a, 33), (b, header_b, 34)] {
        rig.svc.remember_block(hash, &header);
        rig.svc.remember_imported(hash);
        commit_in(&mut rig, view, hash);
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    }
    assert_eq!(rig.svc.commit_to_secure(), Some((33, a)));
    rig.svc.floor_tried = None;
    rig.svc.secure_collected_floor(&mut Vec::new()).await.expect("no fault");
    assert_eq!(rig.svc.floor_try, None, "the try is over");
    assert_eq!(*rig.svc.engine.vote_floor(), VoteFloor::At(35));
}

/// While what had arrived is taken, a commit prunes the journal. The block of
/// the commit that ends the abstention is journalled again before the end.
#[tokio::test]
async fn a_record_pruned_during_a_try_is_there_at_the_end() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    rig.svc.floor_tried = Some(std::time::Instant::now() + Duration::from_secs(60));
    let a = rig.svc.engine.last_committed_qc().block_hash;
    rig.svc.make_durable(a).await;
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    // The try is past the messages.
    rig.svc.floor_try = Some((33, a));
    let journal = rig.svc.block_journal.as_mut().expect("a journal");
    assert_eq!(journal.prune_where(|_, hash| *hash == a), 1);
    let body = rig.svc.body_store.remove(&a).expect("the body");
    assert!(!rig.svc.end_by(33, a).await, "neither a record nor a body");
    assert!(!ended(&rig));
    assert_eq!(on_disk(dir.path()), (crate::persistence::VoteFloorRecord::NoFloor, Some(33)));
    rig.svc.body_store.insert(a, body);
    assert!(rig.svc.end_by(33, a).await);
    assert_eq!(*rig.svc.engine.vote_floor(), VoteFloor::At(34));
    assert!(rig.svc.block_journal.as_ref().expect("a journal").contains(&a));
}

/// What had arrived is handled, and a pull's block waits at that moment. Once
/// it is looked at the end comes, and nothing that arrived since is waited for.
/// A floor that has risen over the commit takes the mark away.
#[tokio::test]
async fn a_pulled_block_at_the_end_of_a_try_leaves_the_mark() {
    for risen in [false, true] {
        let dir = tempfile::tempdir().expect("a dir");
        let mut rig = ready(dir.path()).await;
        rig.svc.floor_tried = Some(std::time::Instant::now() + Duration::from_secs(60));
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
        let a = rig.svc.engine.last_committed_qc().block_hash;
        // The try is past the messages, one of which was a pull's answer.
        rig.svc.floor_try = Some((33, a));
        let request = n42_h2_net::RangeRequest { start: 2, count: 1, step: 1 };
        rig.svc.pending_imports.push((PeerId::random(), request, Vec::new()));
        if risen {
            own_vote_seen(&mut rig, 40);
        }
        assert!(!rig.svc.end_by(33, a).await, "a pulled block waits");
        assert_eq!(rig.svc.floor_mark.is_some(), !risen);

        let _held = hold_checks(&mut rig);
        let peer = member(&mut rig);
        let since = beside_a_tc(&rig, 1, 47);
        rig.svc.message_arrived(peer, Road::Direct, since);
        rig.svc.pending_imports.clear();
        rig.svc.secure_collected_floor(&mut Vec::new()).await.expect("no fault");
        assert_eq!(ended(&rig), !risen);
        if !risen {
            assert_eq!(*rig.svc.engine.vote_floor(), VoteFloor::At(34));
        }
    }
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
/// and above the commit: the end waits for a commit above the highest.
#[tokio::test]
async fn own_timeouts_that_come_back_wait_for_a_commit_above_them() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let peer = member(&mut rig);
    for view in [36, 40, 38] {
        let own = timeout(&rig, 0, 0, view, genesis_qc());
        rig.svc.message_arrived(peer, Road::Direct, own);
    }
    a_commit_above_40_is_needed(rig).await;
}

/// A commit vote of this key comes back from a view above the commit: the end
/// waits for a commit above that view, and comes with it.
#[tokio::test]
async fn an_own_old_commit_vote_above_the_commit_waits_for_a_commit_above_it() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let peer = member(&mut rig);
    let old = B256::repeat_byte(0x72);
    let signature = rig.keys[0].sign_h2_v4(&commit_signing_message(ID, 40, old, B256::ZERO));
    let vote = H2Vote { view: 40, block_hash: old, voter: 0, signature, high_tc: None };
    let vote = n42_h2_wire::h2_v4::H2V4Envelope { message: H2Message::CommitVote(vote), ..timeout(&rig, 0, 0, 40, genesis_qc()) };
    rig.svc.message_arrived(peer, Road::Direct, vote);
    a_commit_above_40_is_needed(rig).await;
}

/// An own old Proposal counts like an own old vote: a leader counts its votes
/// without sending them. One that only names this member and is signed by
/// another key shows nothing.
#[tokio::test]
async fn an_own_old_proposal_above_the_commit_waits_for_a_commit_above_it() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let peer = member(&mut rig);
    let mut forged = proposal(&rig, 44, genesis_qc(), None);
    let H2Message::Proposal(message) = &mut forged.message else { unreachable!("a Proposal") };
    let signed = n42_h2_wire::h2_v4::proposal_signing_message(ID, 44, message.block_hash, B256::ZERO);
    message.signature = rig.keys[1].sign_h2_v4(&signed);
    rig.svc.message_arrived(peer, Road::Direct, forged);
    let own = proposal(&rig, 40, genesis_qc(), None);
    assert!(matches!(&own.message, H2Message::Proposal(message) if message.proposer == rig.svc.engine.my_index()));
    rig.svc.message_arrived(peer, Road::Direct, own);
    a_commit_above_40_is_needed(rig).await;
}

/// A vote of this key in view 40 has shown: no end with the commit of view
/// 33, and the end with one of view 41.
async fn a_commit_above_40_is_needed(mut rig: Rig) {
    steps_for(&mut rig, Duration::from_millis(1_500), ended).await;
    assert!(!ended(&rig), "a commit above view 40 is missing");
    assert_eq!(rig.svc.engine.collected_floor(), Some(40));
    let (a, _, _) = block(1, ID.genesis_hash);
    let (b, header, body) = block(2, a);
    rig.svc.remember_block(b, &header);
    rig.svc.remember_body(b, body);
    rig.svc.remember_imported(b);
    commit_in(&mut rig, 41, b);
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(42));
}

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

/// Tenure 8: a TC of view 40 enters view 48. In view 45 it still leads on, and
/// the floor covers the view it enters, not the one after its own.
#[tokio::test]
async fn the_floor_covers_the_view_a_tc_enters_at_tenure_8() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    rig.svc.engine.set_leader_tenure(8);
    rig.svc.engine.set_rotate_on_timeout(Some(0), 200);
    let peer = member(&mut rig);
    let jump = timeout(&rig, 1, 1, 45, qc(&rig, 44, B256::repeat_byte(0x71)));
    super::checks_tests::arrives(&mut rig, peer, jump).await;
    assert_eq!((rig.svc.engine.current_view(), rig.svc.engine.view_after_tc(40)), (45, 48));
    let mut late = timeout(&rig, 2, 2, 45, genesis_qc());
    let H2Message::Timeout(message) = &mut late.message else { unreachable!("a Timeout") };
    message.high_tc = Some(tc(&rig, 40));
    rig.svc.message_arrived(peer, Road::Direct, late);
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(48));
}

/// One check at a time and none runs: what arrives waits where it was put.
fn hold_checks(rig: &mut Rig) -> usize {
    std::mem::replace(&mut rig.svc.checks.at_once, 0)
}

/// A message of a peer within its budget is lost in its check. The floor
/// collected before is given up, and the commit that was above it ends nothing;
/// a new round does, with a commit above its floor. The views shown stay.
#[tokio::test]
async fn a_message_lost_unchecked_starts_a_new_round() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    rig.svc = rig.svc.with_view_reports(false, false, true);
    let peer = member(&mut rig);
    let shown = beside_a_tc(&rig, 1, 41);
    super::checks_tests::arrives(&mut rig, peer, shown).await;
    rig.svc.checks.break_next = true;
    let lost = beside_a_tc(&rig, 2, 47);
    rig.svc.message_arrived(peer, Road::Direct, lost);
    steps_for(&mut rig, Duration::from_millis(1_500), ended).await;
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Abstaining, "the commit of view 33 ends nothing now");
    assert!(rig.svc.view_reports.is_collecting());
    assert!(rig.svc.checks.under_way.is_empty() && rig.svc.checks.before_mark() == 0);
    assert_eq!(rig.svc.engine.take_collected_floor(10).expect("a floor"), 41);
    let (a, _, _) = block(1, ID.genesis_hash);
    let (b, header, body) = block(2, a);
    rig.svc.remember_block(b, &header);
    rig.svc.remember_body(b, body);
    rig.svc.remember_imported(b);
    commit_in(&mut rig, 42, b);
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(43));
}

/// One peer fills its own places again and again, so its messages are lost
/// unchecked. That is its own doing: no new round, the end comes, and another
/// member's message beside it counts.
#[tokio::test]
async fn a_peer_that_fills_its_own_places_does_not_hold_the_end_up() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let rate = Rate { burst: 2.0, per_sec: 1.0 };
    rig.svc.checks = Checks::with_limits(Limits { queue: 4, member: rate, stranger: rate, ..Default::default() });
    let (floods, other) = (member(&mut rig), member(&mut rig));
    let late = beside_a_tc(&rig, 2, 41);
    let (mut sent, mut refused) = (0, false);
    let began = std::time::Instant::now();
    while !ended(&rig) {
        for _ in 0..20 {
            let next = timeout(&rig, 1, 3, 35 + sent % 60, qc(&rig, 1 + sent / 60, B256::ZERO));
            rig.svc.message_arrived(floods, Road::Direct, next);
            sent += 1;
        }
        refused |= rig.svc.checks.queue.state_of(&floods).0 == 8;
        if sent == 20 {
            rig.svc.message_arrived(other, Road::Direct, late.clone());
        }
        let _ = tokio::time::timeout(Duration::from_millis(200), rig.svc.step()).await;
        assert!(began.elapsed() < Duration::from_secs(10), "still abstaining");
    }
    assert!(refused, "its queue was never full");
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::At(41));
    assert!(!rig.svc.view_reports.is_collecting());
}

/// A peer connects, leaves true messages and goes before they are checked, be
/// it a stranger or a member, near or in the lane for far views: they count. A
/// request among them has nobody left to answer.
#[tokio::test]
async fn the_floor_covers_what_a_peer_left_that_is_gone() {
    for (is_member, far) in [(false, false), (false, true), (true, false), (true, true)] {
        let dir = tempfile::tempdir().expect("a dir");
        let mut rig = ready(dir.path()).await;
        let peer = if is_member { member(&mut rig) } else { PeerId::random() };
        let view = if far { 300 } else { 41 };
        let slots = hold_checks(&mut rig);
        if far {
            // The first takes the signer's turn, the second waits in the lane.
            let first = timeout(&rig, 1, 1, 200, genesis_qc());
            rig.svc.message_arrived(peer, Road::Direct, first);
        }
        let left = beside_a_tc(&rig, 1, view);
        rig.svc.message_arrived(peer, Road::Direct, left);
        assert_eq!(rig.svc.checks.far.waiting(), usize::from(far));
        rig.svc.handle_transport_event(TransportEvent::PeerDisconnected(peer)).expect("gone");
        rig.svc.checks.at_once = slots;
        assert_eq!(end_of(&mut rig).await, VoteFloor::At(view), "member {is_member}, far {far}");
    }
}

/// A stranger connects, leaves messages and goes, without end. It finds its
/// old places and budget again, so what waits of it stays bounded, and the end
/// comes.
#[tokio::test]
async fn a_peer_that_comes_and_goes_does_not_hold_the_end_up() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let rate = Rate { burst: 2.0, per_sec: 1.0 };
    rig.svc.checks = Checks::with_limits(Limits { queue: 4, member: rate, stranger: rate, strangers_queue: 16, ..Default::default() });
    let peer = PeerId::random();
    let mut sent = 0;
    let began = std::time::Instant::now();
    while !ended(&rig) {
        for _ in 0..10 {
            rig.svc.handle_transport_event(TransportEvent::PeerConnected(peer)).expect("here");
            for far in [0, 400] {
                let next = timeout(&rig, 1, 3, 35 + far + sent % 60, qc(&rig, 1 + sent / 60, B256::ZERO));
                rig.svc.message_arrived(peer, Road::Direct, next);
            }
            sent += 1;
            rig.svc.handle_transport_event(TransportEvent::PeerDisconnected(peer)).expect("gone");
            assert!(rig.svc.checks.queue.state_of(&peer).0 <= 8, "its places are its own over a reconnect");
        }
        let _ = tokio::time::timeout(Duration::from_millis(200), rig.svc.step()).await;
        assert!(began.elapsed() < Duration::from_secs(10), "still abstaining");
    }
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::At(34));
    assert!(!rig.svc.view_reports.is_collecting());
}

/// More copies of the same bytes than one check takes along come from one
/// peer. The copy of another with a TC beside it is looked at all the same.
#[tokio::test]
async fn copies_of_one_peer_take_no_place_of_anothers() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let (copies, other) = (member(&mut rig), member(&mut rig));
    let plain = timeout(&rig, 1, 1, 41, genesis_qc());
    for _ in 0..70 {
        rig.svc.message_arrived(copies, Road::Direct, plain.clone());
    }
    let late = beside_a_tc(&rig, 1, 41);
    rig.svc.message_arrived(other, Road::Direct, late);
    assert_eq!(rig.svc.checks.under_way.len(), 1, "one check for all of them");
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(41));
}

/// A copy waited for the check of the same bytes, and its connection has no
/// budget left. The TC beside it is looked at before the end all the same.
#[tokio::test]
async fn a_copy_that_waited_for_a_check_needs_no_budget_of_its_own() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let rate = Rate { burst: 1.0, per_sec: 0.001 };
    rig.svc.checks = Checks::with_limits(Limits { stranger: rate, ..Default::default() });
    let (first, copy) = (member(&mut rig), PeerId::random());
    let forged = timeout(&rig, 2, 3, 35, genesis_qc());
    super::checks_tests::arrives(&mut rig, copy, forged).await;
    let slots = hold_checks(&mut rig);
    let plain = timeout(&rig, 1, 1, 41, genesis_qc());
    rig.svc.message_arrived(first, Road::Direct, plain);
    let late = beside_a_tc(&rig, 1, 41);
    rig.svc.message_arrived(copy, Road::Direct, late);
    assert_eq!(rig.svc.checks.queue.state_of(&copy).0, 1, "it waits for a budget");
    rig.svc.checks.at_once = slots;
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(41));
}

/// A leader signed three blocks in one view. The third is looked at too: the
/// certificate in it is one more that has arrived.
#[tokio::test]
async fn the_floor_covers_a_third_block_of_one_leader() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let peer = member(&mut rig);
    for (block, justify) in [(0x61, 0), (0x62, 0), (0x63, 43)] {
        let justify = if justify == 0 { genesis_qc() } else { qc(&rig, justify, B256::repeat_byte(0x71)) };
        let mut envelope = proposal(&rig, 45, justify, None);
        let H2Message::Proposal(message) = &mut envelope.message else { unreachable!("a Proposal") };
        message.block_hash = B256::repeat_byte(block);
        message.proposer = 1;
        let signed = n42_h2_wire::h2_v4::proposal_signing_message(ID, 45, message.block_hash, B256::ZERO);
        message.signature = rig.keys[1].sign_h2_v4(&signed);
        super::checks_tests::arrives(&mut rig, peer, envelope).await;
    }
    assert_eq!(rig.svc.engine.least_vote_floor(), 44);
}

/// The second copy of a proposal has the same signature and a justify below the
/// lock, and beside them a prepare certificate the first did not have.
#[tokio::test]
async fn the_floor_covers_a_certificate_only_a_second_copy_has() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    let peer = member(&mut rig);
    let first = proposal(&rig, 45, genesis_qc(), None);
    super::checks_tests::arrives(&mut rig, peer, first).await;
    assert_eq!(rig.svc.engine.least_vote_floor(), 34);
    let second = proposal(&rig, 45, genesis_qc(), Some(qc(&rig, 43, B256::repeat_byte(0x71))));
    super::checks_tests::arrives(&mut rig, peer, second).await;
    assert_eq!(rig.svc.engine.least_vote_floor(), 44);
}

/// A peer with full places brings another member's message by gossip first, so
/// no other copy of it comes. A new round begins, and the peer is out for a
/// while: it starts no round after round.
#[tokio::test]
async fn a_gossiped_message_lost_in_full_places_starts_a_new_round() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready(dir.path()).await;
    rig.svc = rig.svc.with_view_reports(false, false, true);
    let (keys, set) = super::view_report_tests::shared_keys();
    let mut other = super::node_in(&keys, &set, 1, None).await;
    super::view_report_tests::connect(&mut other, &mut rig).await;
    let peer = *other.svc.transport.local_peer_id();
    rig.svc.view_certs.add_member(peer);
    rig.svc.checks = Checks::with_limits(Limits { queue: 2, ..Default::default() });
    let slots = hold_checks(&mut rig);
    for view in 35..39 {
        let own = timeout(&rig, 1, 1, view, genesis_qc());
        rig.svc.message_arrived(peer, Road::Direct, own);
    }
    assert_eq!(rig.svc.checks.queue.state_of(&peer).0, 4, "its places are full");
    let more = timeout(&rig, 1, 1, 39, genesis_qc());
    rig.svc.message_arrived(peer, Road::Direct, more);
    assert!(!rig.svc.view_reports.is_collecting(), "of a stream only its sender's own is lost");
    let late = beside_a_tc(&rig, 2, 47);
    super::checks_tests::by_gossip(&mut rig, peer, late);
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Abstaining);
    assert!(rig.svc.view_reports.is_collecting());
    rig.svc.checks.at_once = slots;
    steps_for(&mut rig, Duration::from_secs(5), |rig| rig.svc.transport.connected_peer_ids().is_empty()).await;
    assert!(rig.svc.transport.connected_peer_ids().is_empty(), "the connection ended");
    assert!(!ended(&rig));
}

/// In the lane for far views a claimed view decides which message waits. The
/// one that has to go is looked at too: one of a lower view, and one of the
/// same view with a higher certificate.
#[tokio::test]
async fn the_floor_covers_what_a_far_claim_pushes_out() {
    for same_view in [false, true] {
        let dir = tempfile::tempdir().expect("a dir");
        let mut rig = ready(dir.path()).await;
        let peer = member(&mut rig);
        let slots = hold_checks(&mut rig);
        // The first takes the signer's turn, the claim waits in the lane.
        for view in [200, 900] {
            let claim = timeout(&rig, 1, 2, view, genesis_qc());
            rig.svc.message_arrived(peer, Road::Direct, claim);
        }
        assert_eq!(rig.svc.checks.far.waiting(), 1);
        let late = timeout(&rig, 1, 1, if same_view { 900 } else { 400 }, qc(&rig, 299, B256::repeat_byte(0x71)));
        rig.svc.message_arrived(peer, Road::Direct, late);
        rig.svc.checks.at_once = slots;
        assert_eq!(end_of(&mut rig).await, VoteFloor::At(300), "same view {same_view}");
    }
}

/// A round that is given up bounds the next one from below, also over a
/// restart in between: without its highest reporter that one would end lower.
#[tokio::test]
async fn a_later_round_does_not_end_below_an_earlier_one() {
    use crate::persistence::ConsensusStore;
    for restart in [false, true] {
        let dir = tempfile::tempdir().expect("a dir");
        let (mut rig, _) = super::view_report_tests::on_a_store(dir.path()).await;
        assert_eq!(rig.svc.engine.take_collected_floor(11).expect("a floor"), 11);
        rig.svc.collect_floor_anew();
        assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Abstaining);
        if restart {
            drop(rig);
            let store = ConsensusStore::open(dir.path()).expect("open");
            let plan = store.check_start_rules(None, crate::start_rules::ElHead::GENESIS).expect("starts");
            let least = plan.least_floor();
            drop(store);
            (rig, _) = super::view_report_tests::on_a_store(dir.path()).await;
            rig.svc.engine.note_disk_view(least);
        }
        assert_eq!(rig.svc.engine.take_collected_floor(10).expect("a floor"), 11, "restart {restart}");
    }
}

/// Member 0 starts on `dir` as `h2_validator` does, its execution layer empty.
async fn started_again(dir: &std::path::Path, keys: &[BlsSecretKey]) -> (Rig, crate::persistence::StartPlan) {
    started_with(dir, keys, None).await.expect("not refused")
}

/// The same with a floor in the command, or why that start is refused.
pub(super) async fn started_with(dir: &std::path::Path, keys: &[BlsSecretKey], floor: Option<u64>) -> Result<(Rig, crate::persistence::StartPlan), crate::persistence::StoreError> {
    use crate::persistence::{checkpoint_from, ConsensusStore};
    let store = ConsensusStore::open(dir)?;
    let plan = store.check_start_rules(floor, crate::start_rules::ElHead::GENESIS)?;
    let held = store.load().expect("load");
    store.begin_start(&plan).expect("starts");
    let log = Arc::new(store.vote_log().expect("log"));
    // Without a record it starts as a new one does, and abstains.
    let mut rig = match held {
        Some(held) => super::view_report_tests::recovered_node_from(keys, &set_of(keys), 0, held, log).await,
        None => super::view_report_tests::recovered_node_with(keys, &set_of(keys), 0, 0, log).await,
    };
    let engine = &mut rig.svc.engine;
    plan.watch_own_key(engine);
    match plan.floor {
        crate::persistence::FloorStart::Floor(floor) => engine.set_vote_floor(floor).expect("on the disk already"),
        crate::persistence::FloorStart::AbstainUnder(floor) => engine.abstain_under_given_floor(floor).expect("recorded"),
        floor => {
            assert!(floor.abstains(), "{floor:?}");
            engine.abstain_without_floor();
        }
    }
    engine.note_disk_view(plan.least_floor());
    engine.restore_entry_certificates_with_domains(store.entry_certificates_with_domains().expect("readable"));
    let journal = crate::block_journal::BlockJournal::open(dir.join("block-journal")).expect("journal");
    rig.svc = rig.svc.with_block_journal(journal).with_checkpoint(move |engine| store.save(&checkpoint_from(engine)).map_err(|err| err.to_string()));
    rig.svc.restore_block_journal().await.expect("replayed");
    Ok((rig, plan))
}

/// The kinds of message member 0 signed since the last look.
pub(super) fn signed_since(rig: &mut Rig) -> Vec<&'static str> {
    use n42_h2_primitives::consensus::ConsensusMessage as M;
    let mut kinds = Vec::new();
    while let Ok(output) = rig.svc.outputs.try_recv() {
        let (EngineOutput::BroadcastMessage(message) | EngineOutput::SendToValidator(_, message)) = output else { continue };
        kinds.extend(match message {
            M::Vote(m) if m.voter == 0 => Some("vote"),
            M::CommitVote(m) if m.voter == 0 => Some("commit vote"),
            M::Proposal(m) if m.proposer == 0 => Some("proposal"),
            M::Timeout(m) if m.sender == 0 => Some("timeout"),
            M::NewView(m) if m.leader == 0 => Some("new view"),
            _ => None,
        });
    }
    kinds.dedup();
    kinds
}

/// The member is offered all it could sign in views 35 and 36: a proposal
/// whose block is here, the end of its timer, a view of its own to announce.
fn offer_everything(rig: &mut Rig, a: B256) {
    let to_engine = |envelope| ConsensusEvent::Message(wire_bridge::to_engine(&envelope, 4).expect("translates"));
    let up = wire_bridge::tc_to_engine(&tc(rig, 34), 4).expect("translates");
    rig.svc.engine.adopt_embedded_tc(&up).expect("TC(34)");
    assert_eq!(rig.svc.engine.current_view(), 35);
    let offered = proposal(rig, 35, qc(rig, 33, a), None);
    let H2Message::Proposal(message) = &offered.message else { unreachable!("a Proposal") };
    let block = message.block_hash;
    rig.svc.engine.remember_parent(block, a);
    rig.svc.engine.process_event(to_engine(offered)).expect("the proposal");
    rig.svc.engine.process_event(ConsensusEvent::BlockImported(block)).expect("its block");
    rig.svc.engine.on_timeout().expect("the timer");
    for sender in 1..4 {
        let late = timeout(rig, sender, sender as usize, 35, genesis_qc());
        rig.svc.engine.process_event(to_engine(late)).expect("a Timeout");
    }
    assert_eq!(rig.svc.engine.current_view(), 36, "its own view to lead");
}

/// The process ends after each of the writes between the commit above the
/// floor and the end of the abstention on the disk: the commit's checkpoint,
/// the one that secures the floor, the floor file, the mark. Started again
/// before the last one the member abstains, signs nothing, has its floor, and
/// ends the abstention with another commit; after it the floor is in force.
#[tokio::test]
async fn a_member_stopped_before_the_end_is_on_the_disk_abstains_when_it_starts_again() {
    use crate::persistence::{read_vote_floor, write_cut, VoteFloorRecord::{Collected, NoFloor, Set}};
    for writes in 0..=4 {
        let what = format!("stopped after {writes} writes");
        let dir = tempfile::tempdir().expect("a dir");
        let (mut rig, _) = with_a_collected_floor(dir.path()).await;
        let (a, header, body) = block(1, ID.genesis_hash);
        rig.svc.remember_block(a, &header);
        rig.svc.remember_body(a, body);
        rig.svc.remember_imported(a);
        rig.svc.make_durable(a).await;
        commit_in_33(&mut rig, a);
        let keys = rig.keys.clone();
        write_cut::after(Some(writes));
        let drained = within(rig.svc.drain_outputs(&mut Vec::new())).await;
        drop(rig);
        write_cut::after(None);
        drained.expect("drain");
        let committed = (writes > 0).then_some(33);
        assert_eq!(on_disk(dir.path()), (if writes < 4 { NoFloor } else { Set(34) }, committed), "{what}");
        let file = |name: &str| read_vote_floor(&dir.path().join(name)).expect("readable");
        let floor = if writes < 3 { Collected { floor: 32, lost: false } } else { Set(34) };
        let mark = if writes < 4 { NoFloor } else { Set(34) };
        assert_eq!((file("vote-floor.bin"), file("vote-abstain.bin")), (floor, mark), "{what}");

        let (mut rig, plan) = started_again(dir.path(), &keys).await;
        assert_eq!(plan.evidence.floor, Some(if writes < 3 { 32 } else { 34 }), "{what}: the floor is kept");
        assert_eq!(rig.svc.engine.last_committed_qc().view, committed.unwrap_or(0), "{what}");
        assert!(rig.svc.imported.contains(&a), "{what}: from the journal");
        signed_since(&mut rig);
        if writes == 4 {
            assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::At(34), "{what}");
            offer_everything(&mut rig, a);
            assert_eq!(signed_since(&mut rig), ["vote", "timeout", "new view"], "{what}: the floor is in force");
            continue;
        }
        assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Abstaining, "{what}");
        offer_everything(&mut rig, a);
        assert_eq!(signed_since(&mut rig), [""; 0], "{what}: nothing is signed");
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
        assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Abstaining, "{what}: the old commit ends nothing");
        assert_eq!(on_disk(dir.path()), (NoFloor, committed), "{what}");

        let floor = rig.svc.engine.take_collected_floor(10).expect("a floor");
        assert_eq!(floor, 36, "{what}: not below its view");
        let (b, header, body) = block(2, a);
        rig.svc.remember_block(b, &header);
        rig.svc.remember_body(b, body);
        rig.svc.engine.remember_parent(b, a);
        rig.svc.remember_imported(b);
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
        assert!(rig.svc.engine.vote_floor().is_abstaining(), "{what}: no commit above the new floor yet");
        commit_in(&mut rig, 37, b);
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
        assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::At(38), "{what}: ended");
        assert_eq!(on_disk(dir.path()), (Set(38), Some(37)), "{what}: and on the disk");
        rig.svc.engine.on_timeout().expect("the timer");
        assert_eq!(signed_since(&mut rig), ["timeout"], "{what}: it signs again");
    }
}

/// The same with a later commit whose block is not here: the end comes by the
/// one before it, and the process ends after each of its writes. The lock on the
/// disk is above the collected floor whenever the end is there.
#[tokio::test]
async fn a_stop_during_the_end_is_safe_while_the_last_block_is_absent() {
    use crate::persistence::{write_cut, VoteFloorRecord::{NoFloor, Set}};
    for writes in 0..=3 {
        let what = format!("stopped after {writes} writes");
        let dir = tempfile::tempdir().expect("a dir");
        let mut rig = ready(dir.path()).await;
        rig.svc.floor_tried = Some(std::time::Instant::now() + Duration::from_secs(60));
        let a = rig.svc.engine.last_committed_qc().block_hash;
        rig.svc.make_durable(a).await;
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
        let absent = block(2, a).0;
        commit_in(&mut rig, 34, absent);
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
        assert_eq!(rig.svc.commit_to_secure(), Some((33, a)), "{what}");
        assert_eq!(on_disk(dir.path()), (NoFloor, Some(34)), "{what}");

        let keys = rig.keys.clone();
        rig.svc.floor_tried = None;
        write_cut::after(Some(writes));
        let tried = rig.svc.secure_collected_floor(&mut Vec::new()).await;
        drop(rig);
        write_cut::after(None);
        tried.expect("no fault");
        let end = if writes < 3 { NoFloor } else { Set(35) };
        assert_eq!(on_disk(dir.path()), (end, Some(34)), "{what}");

        let (mut rig, plan) = started_again(dir.path(), &keys).await;
        assert_eq!(plan.evidence.floor, Some(if writes < 2 { 32 } else { 35 }), "{what}: the floor is kept");
        assert_eq!(rig.svc.engine.last_committed_qc().view, 34, "{what}");
        assert!(rig.svc.engine.locked_qc().view > 32, "{what}: the lock is above the collected floor");
        if writes == 3 {
            assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::At(35), "{what}");
            continue;
        }
        assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Abstaining, "{what}");
        signed_since(&mut rig);
        rig.svc.engine.on_timeout().expect("the timer");
        assert_eq!(signed_since(&mut rig), [""; 0], "{what}: nothing is signed");
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
        assert!(!ended(&rig), "{what}: the old commits end nothing");
        assert_eq!(on_disk(dir.path()), (NoFloor, Some(34)), "{what}");
    }
}

/// The journal holds a block of view 33, certified there, and the vote log has
/// entered no such view: the next start abstains and signs nothing. Without the
/// block the same record is whole, and the member signs.
#[tokio::test]
async fn a_journalled_block_above_the_entered_view_makes_the_next_start_abstain() {
    use crate::persistence::FloorStart;
    for journalled in [true, false] {
        let dir = tempfile::tempdir().expect("a dir");
        let (mut rig, _) = super::view_report_tests::on_a_store(dir.path()).await;
        rig.svc.engine.set_vote_floor(0).expect("in force");
        rig.svc.engine.on_timeout().expect("the timer");
        assert_eq!(signed_since(&mut rig), ["timeout"], "a member that signs");
        let up = wire_bridge::tc_to_engine(&tc(&rig, 9), 4).expect("translates");
        rig.svc.engine.adopt_embedded_tc(&up).expect("TC(9)");
        let mut header = block(1, ID.genesis_hash).1;
        header.extra_data = n42_h2_consensus::HeaderExtra::for_view(33).encode();
        let a = header.hash_slow();
        rig.svc.remember_block(a, &header);
        rig.svc.remember_body(a, alloy_primitives::Bytes::from(n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None)));
        if journalled {
            rig.svc.make_durable_under(a, 33).await;
        }
        assert_eq!(rig.svc.block_journal().expect("journal").contains(&a), journalled);
        assert_eq!(rig.svc.engine.current_view(), 10, "view 33 is not entered");
        let keys = rig.keys.clone();
        drop(rig);

        let (mut rig, plan) = started_again(dir.path(), &keys).await;
        assert_eq!(plan.evidence.stale.is_some(), journalled);
        assert_eq!(matches!(plan.floor, FloorStart::AbstainAfterLoss(_)), journalled, "{:?}", plan.floor);
        signed_since(&mut rig);
        offer_everything(&mut rig, a);
        let signed: &[&str] = if journalled { &[] } else { &["vote", "timeout", "new view"] };
        assert_eq!(signed_since(&mut rig), signed, "journalled: {journalled}");
    }
}

/// Member 0 on a new store in `dir`, abstaining under the operator's floor of
/// 32, with the commit of view 33 here.
async fn ready_under_a_given_floor(dir: &std::path::Path) -> Rig {
    let (mut rig, _) = super::view_report_tests::on_a_store(dir).await;
    rig.svc.engine.abstain_under_given_floor(32).expect("recorded");
    let (a, header, body) = block(1, ID.genesis_hash);
    rig.svc.remember_block(a, &header);
    rig.svc.remember_body(a, body);
    rig.svc.remember_imported(a);
    commit_in_33(&mut rig, a);
    rig
}

/// A given floor ends the abstention the way a collected one does: by the
/// commit above it, once its block is durable here, and with no report.
#[tokio::test]
async fn a_commit_above_a_given_floor_ends_the_abstention() {
    use crate::persistence::VoteFloorRecord;
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready_under_a_given_floor(dir.path()).await;
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Given(32));
    assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Given { floor: 32, barred: false });
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(34));
    assert_eq!(on_disk(dir.path()), (VoteFloorRecord::Set(34), Some(33)));
}

/// A message lost unchecked bars a given floor, on the disk too: the commit
/// above it ends nothing, reports are collected, and their floor is not lower.
#[tokio::test]
async fn a_message_lost_unchecked_bars_a_given_floor() {
    use crate::persistence::VoteFloorRecord;
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready_under_a_given_floor(dir.path()).await;
    rig.svc = rig.svc.with_view_reports(false, false, true);
    let peer = member(&mut rig);
    rig.svc.checks.break_next = true;
    let lost = beside_a_tc(&rig, 2, 47);
    rig.svc.message_arrived(peer, Road::Direct, lost);
    steps_for(&mut rig, Duration::from_millis(1_500), ended).await;
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Abstaining);
    assert!(rig.svc.view_reports.is_collecting());
    assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Given { floor: 32, barred: true });
    assert!(rig.svc.engine.take_collected_floor(10).expect("a floor") >= 32);
}

/// The write that bars a given floor fails: the member abstains without it all
/// the same, and the next look writes it.
#[tokio::test]
async fn a_bar_that_could_not_be_written_is_written_later() {
    use crate::persistence::VoteFloorRecord;
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = ready_under_a_given_floor(dir.path()).await;
    let temp = dir.path().join("vote-floor.tmp");
    std::fs::create_dir(&temp).expect("in the way");
    rig.svc.collect_floor_anew();
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Abstaining);
    assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Given { floor: 32, barred: false }, "the write failed");
    std::fs::remove_dir(&temp).expect("removed");
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Given { floor: 32, barred: true });
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Abstaining);
}

/// A commit whose block no header links to the placed commit ends no wait. The
/// headers between the two come, and it does.
#[tokio::test]
async fn a_commit_without_a_shown_place_ends_nothing() {
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, _) = with_a_collected_floor(dir.path()).await;
    rig.svc = rig.svc.with_committed_head_rule_for_tests().with_committed_head_file(dir.path().join("committed-head.bin"));
    let a = block(1, ID.genesis_hash);
    let b = block(2, a.0);
    let c = block(3, b.0);
    for (hash, header, body) in [&a, &c] {
        rig.svc.remember_block(*hash, header);
        rig.svc.remember_body(*hash, body.clone());
        rig.svc.remember_imported(*hash);
    }
    commit_in(&mut rig, 5, a.0);
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    commit_in(&mut rig, 33, c.0);
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    assert!(!rig.svc.engine.on_placed_chain(c.0) && rig.svc.imported.contains(&c.0));
    assert_eq!((rig.svc.commit_to_secure(), ended(&rig)), (None, false));
    rig.svc.remember_block(b.0, &b.1);
    rig.svc.remember_body(b.0, b.2);
    rig.svc.remember_imported(b.0);
    assert_eq!(end_of(&mut rig).await, VoteFloor::At(34));
}

/// The signed reports of the three other members, to the start `rig` without a
/// question of its own.
async fn reports_arrive(rig: &mut Rig) {
    let (keys, nonce) = (rig.keys.clone(), B256::repeat_byte(0x33));
    let peer = *rig.svc.transport.local_peer_id();
    for i in 1..4 {
        let mut member = super::node_in(&keys, &set_of(&keys), i, None).await;
        let body = member.svc.engine.view_report(nonce).expect("a report");
        assert!(rig.svc.view_reports.on_reply(&mut rig.svc.engine, peer, nonce, Ok(body)).is_none());
    }
}

/// The stopped member of `dir` has signed a vote.
pub(super) fn votes_once(dir: &std::path::Path) {
    use n42_h2_consensus::VoteLogWriter as _;
    let store = crate::persistence::ConsensusStore::open(dir).expect("open");
    store.vote_log().expect("log").record_vote(9, &QuorumCertificate::genesis()).expect("a vote");
}

/// A start that does not allow a floor from reports, beside a lost record: it
/// asks nobody, a report of every other member changes nothing on the disk, and
/// nothing is signed. It says what it waits for, once in each interval.
#[tokio::test]
async fn a_start_that_does_not_allow_it_takes_no_floor_from_reports() {
    for emptied in [false, true] {
        let dir = tempfile::tempdir().expect("a dir");
        let keys = {
            let (rig, _) = super::view_report_tests::on_a_store(dir.path()).await;
            rig.keys.clone()
        };
        votes_once(dir.path());
        let log = dir.path().join("vote-log.bin");
        if emptied { std::fs::write(&log, b"") } else { std::fs::remove_file(&log) }.expect("lost");
        let (mut rig, plan) = started_again(dir.path(), &keys).await;
        assert!(matches!(plan.floor, crate::persistence::FloorStart::AbstainAfterLoss(_)), "{:?}", plan.floor);
        let before = on_disk(dir.path());
        rig.svc = rig.svc.with_view_reports(true, true, false);
        assert!(!rig.svc.view_reports.is_collecting());
        let peer = *rig.svc.transport.local_peer_id();
        let now = std::time::Instant::now();
        assert_eq!(rig.svc.view_reports.due_round(now + Duration::from_secs(3_600), &[peer; 3]), []);
        reports_arrive(&mut rig).await;
        rig.svc.collect_floor_anew();
        assert!(!rig.svc.view_reports.is_collecting());
        assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Abstaining);
        assert_eq!(on_disk(dir.path()), before, "no floor is written");
        rig.svc.engine.on_timeout().expect("the timer");
        assert_eq!(signed_since(&mut rig), [""; 0]);

        assert!(rig.svc.view_reports.say_what_is_needed(&rig.svc.engine, now));
        assert!(!rig.svc.view_reports.say_what_is_needed(&rig.svc.engine, now + Duration::from_secs(59)));
        assert!(rig.svc.view_reports.say_what_is_needed(&rig.svc.engine, now + Duration::from_secs(60)));
    }
}

/// The line comes from the service's own steps, and not from one that collects.
#[tokio::test]
async fn a_member_that_waits_for_the_operator_says_so_by_itself() {
    for allowed in [false, true] {
        let dir = tempfile::tempdir().expect("a dir");
        let (mut rig, _) = super::view_report_tests::on_a_store(dir.path()).await;
        rig.svc = rig.svc.with_view_reports(true, true, allowed);
        steps_for(&mut rig, Duration::from_millis(300), |rig| rig.svc.view_reports.say_at().is_some()).await;
        assert_eq!(rig.svc.view_reports.say_at().is_some(), !allowed);
    }
}

/// A floor was collected and is on the disk; the next start does not allow it. It
/// collects nothing, the old floor stays the least value, and a commit above it
/// ends nothing. An operator's floor is taken from that value on. A start that
/// allows it again collects.
#[tokio::test]
async fn a_restart_that_does_not_allow_it_waits_on_above_the_collected_floor() {
    use crate::persistence::{ConsensusStore, FloorStart, VoteFloorRecord};
    use crate::start_rules::ElHead;
    let dir = tempfile::tempdir().expect("a dir");
    let (rig, _) = with_a_collected_floor(dir.path()).await;
    let keys = rig.keys.clone();
    drop(rig);
    let (mut rig, plan) = started_again(dir.path(), &keys).await;
    assert_eq!((plan.floor, plan.evidence.floor), (FloorStart::Abstain, Some(32)));
    rig.svc = rig.svc.with_view_reports(true, true, false);
    reports_arrive(&mut rig).await;
    assert!(!rig.svc.view_reports.is_collecting());
    let (a, header, body) = block(1, ID.genesis_hash);
    rig.svc.remember_block(a, &header);
    rig.svc.remember_body(a, body);
    rig.svc.remember_imported(a);
    commit_in_33(&mut rig, a);
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Abstaining);
    assert_eq!(signed_since(&mut rig), [""; 0]);
    let file = crate::persistence::read_vote_floor(&dir.path().join("vote-floor.bin")).expect("readable");
    assert_eq!(file, VoteFloorRecord::Collected { floor: 32, lost: false });
    drop(rig);

    let store = ConsensusStore::open(dir.path()).expect("open");
    store.check_start_rules(Some(31), ElHead::GENESIS).expect_err("below the least value");
    let high = store.check_start_rules(Some(100), ElHead::GENESIS).expect("taken").floor;
    assert!(matches!(high, FloorStart::AbstainUnder(100) | FloorStart::Floor(100)), "{high:?}");
    drop(store);
    let (mut rig, _) = started_again(dir.path(), &keys).await;
    rig.svc = rig.svc.with_view_reports(true, true, true);
    assert!(rig.svc.view_reports.is_collecting());
}

/// A member with a lost record and no floor hears an old message of its own key.
/// It may have signed above that view, so a commit above it ends nothing, in this
/// run and after a restart. So it is where the directory says from before that it
/// waits above that view.
#[tokio::test]
async fn a_view_that_is_waited_for_is_no_floor_beside_a_lost_record() {
    use n42_h2_consensus::{OwnKeyRecord, OwnKeyState, VoteLogWriter as _};
    const HEARD: u64 = 60;
    for (restart, waited) in [(false, false), (true, false), (false, true), (true, true)] {
        let what = format!("restart {restart}, waited before {waited}");
        let dir = tempfile::tempdir().expect("a dir");
        let (rig, _) = super::view_report_tests::on_a_store(dir.path()).await;
        let keys = rig.keys.clone();
        drop(rig);
        votes_once(dir.path());
        if waited {
            let record = OwnKeyRecord { state: OwnKeyState::Waits, view: HEARD, counted: true, messages: Vec::new() };
            let store = crate::persistence::ConsensusStore::open(dir.path()).expect("open");
            store.vote_log().expect("log").record_own_key(&record).expect("written");
        }
        std::fs::remove_file(dir.path().join("vote-log.bin")).expect("lost");
        let (mut rig, plan) = started_again(dir.path(), &keys).await;
        assert!(matches!(plan.floor, crate::persistence::FloorStart::AbstainAfterLoss(_)), "{what}: {:?}", plan.floor);
        let peer = member(&mut rig);
        let old = super::checks_tests::vote(&rig, 0, 0, HEARD, B256::repeat_byte(0x72), None);
        super::checks_tests::arrives(&mut rig, peer, old).await;
        if restart {
            drop(rig);
            let started = started_again(dir.path(), &keys).await;
            assert!(started.1.least_floor() >= HEARD, "{what}: {}", started.1.least_floor());
            rig = started.0;
        }
        rig.svc = rig.svc.with_view_reports(true, true, false);
        let mut parent = ID.genesis_hash;
        for (number, view) in [(1, HEARD), (2, HEARD + 1), (3, HEARD + 40)] {
            let (hash, header, body) = block(number, parent);
            rig.svc.remember_block(hash, &header);
            rig.svc.remember_body(hash, body);
            rig.svc.remember_imported(hash);
            commit_in(&mut rig, view, hash);
            steps_for(&mut rig, Duration::from_millis(700), ended).await;
            assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Abstaining, "{what}: the commit of view {view}");
            rig.svc.engine.on_timeout().expect("the timer");
            assert_eq!(signed_since(&mut rig), [""; 0], "{what}: the commit of view {view}");
            parent = hash;
        }
    }
}
