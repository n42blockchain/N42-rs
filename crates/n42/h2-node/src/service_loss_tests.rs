// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Every way a message can be lost unchecked, beside every state of a member that
//! waits above a message of its key: what the directory says afterwards to a start
//! with an operator's floor. The message heard is of view 40, what is lost of view
//! 50 and that floor is 45, between the two: beside a loss it has to do nothing.

use super::checks_tests::{by_gossip, genesis_qc, member, qc, settle, tc, timeout, vote};
use super::own_key_tests::{certificate_comes, heard, hears, Brings};
use super::view_report_tests::{on_a_store, on_disk};
use super::vote_floor_tests::started_with;
use super::*;
use crate::check_queue::Limits;
use crate::own_queue::{Limits as OwnLimits, OwnQueue};
use crate::persistence::{looked_at, FloorStart, StoreError, StoreMember, VoteFloorRecord};
use crate::start_rules::ElHead;
use crate::service::checks::Checks;

use n42_h2_consensus::{OwnKeyState, VoteFloor};
use n42_h2_primitives::consensus::QcDomain;

const HEARD: u64 = 40;
const LOST: u64 = 50;
const OPERATOR: u64 = 45;

/// What the member has when it hears the message of its key.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Has {
    /// A record that it abstains by, and no floor.
    NoFloor,
    /// A lost record.
    LostRecord,
    Collected,
    Given,
    Handed,
}

/// How a message is lost.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Way {
    /// None is: the control.
    None,
    /// Messages of another member, over the places of the peer that brings them.
    Places,
    /// Messages that name this key, over the same places, or over those they have
    /// of their own.
    OwnPlaces,
    /// Copies of one that is being checked, more than may wait for it.
    Copies,
    /// The check of another member's message breaks off.
    Check,
    /// That of a message which names this key does.
    OwnCheck,
    /// That of a message with a certificate that lists this key does.
    Certificate,
}

const HAS: [Has; 5] = [Has::NoFloor, Has::LostRecord, Has::Collected, Has::Given, Has::Handed];
const WAYS: [Way; 7] = [Way::None, Way::Places, Way::OwnPlaces, Way::Copies, Way::Check, Way::OwnCheck, Way::Certificate];

/// The next start on profile 1 with this floor in its command.
fn start(dir: &std::path::Path, floor: Option<u64>) -> Result<FloorStart, StoreError> {
    let key = super::view_report_tests::shared_keys().0[0].public_key();
    let member = StoreMember { key, tenure: 1, rotate_from: None, epoch_length: 0, profile1: true, only_validator: false };
    looked_at(dir, |store| store.for_member(member).check_start_rules(floor, ElHead::GENESIS).map(|plan| plan.floor))
}

/// A member that waits above view 40, started again since or not.
async fn waiting(dir: &std::path::Path, has: Has, again: bool, allowed: bool) -> Rig {
    let (mut rig, _) = on_a_store(dir).await;
    let keys = rig.keys.clone();
    if has == Has::LostRecord {
        drop(rig);
        super::vote_floor_tests::votes_once(dir);
        std::fs::remove_file(dir.join("vote-log.bin")).expect("lost");
        rig = started_with(dir, &keys, None).await.expect("starts").0;
    }
    match has {
        Has::NoFloor | Has::LostRecord => {}
        Has::Collected => drop(rig.svc.engine.take_collected_floor(32).expect("a floor")),
        Has::Given | Has::Handed => rig.svc.engine.abstain_under_given_floor(32).expect("recorded"),
    }
    if has == Has::Handed {
        let lock = wire_bridge::qc_to_engine(&qc(&rig, 20, B256::repeat_byte(0xA0)), 4, "a lock").expect("a certificate");
        rig.svc.engine.take_handed_lock(&lock, QcDomain::Vote).expect("taken");
        assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Handed(32));
    }
    let own = vote(&rig, 0, 0, HEARD, B256::repeat_byte(0xB0), None);
    hears(&mut rig, own).await;
    if again {
        drop(rig);
        rig = started_with(dir, &keys, None).await.expect("starts").0;
    }
    assert_eq!(heard(dir), Some((OwnKeyState::Waits, HEARD)), "{has:?}");
    let has_none = matches!(rig.svc.engine.vote_floor(), VoteFloor::Abstaining);
    rig.svc = rig.svc.with_view_reports(true, has_none, allowed);
    rig
}

async fn lose(rig: &mut Rig, way: Way) {
    let peer = member(rig);
    match way {
        Way::None => {}
        Way::Places | Way::OwnPlaces => {
            let few = OwnLimits { places: 4, again: 2, most: 8, pause_bytes: 1 << 20, most_bytes: 2 << 20 };
            rig.svc.checks = Checks::with_limits(Limits { queue: 2, ..Default::default() });
            rig.svc.checks.own = OwnQueue::new(few);
            rig.svc.checks.at_once = 0;
            let sender = if way == Way::Places { 1 } else { 0 };
            for number in 0..12 {
                let message = vote(rig, sender, 1, LOST, B256::repeat_byte(number), None);
                by_gossip(rig, peer, message);
            }
        }
        Way::Copies => {
            let message = vote(rig, 1, 1, LOST, B256::repeat_byte(1), None);
            for _ in 0..80 {
                by_gossip(rig, peer, message.clone());
            }
        }
        Way::Check | Way::OwnCheck => {
            rig.svc.checks.break_next = true;
            let sender = usize::from(way == Way::Check);
            let message = timeout(rig, sender as u32, sender, LOST, genesis_qc());
            by_gossip(rig, peer, message);
            settle(rig).await;
        }
        Way::Certificate => {
            rig.svc.checks.break_next = true;
            certificate_comes(rig, Brings::Vote, [0, 1, 2], LOST - 1, true).await;
        }
    }
    assert!(!rig.svc.checks.break_next, "{way:?}: it was looked at");
}

/// Beside a floor that no operator gave, or none, every loss keeps an operator's
/// one from ending the wait, whether reports may be collected or not and whether
/// the member started again before it or not. A given floor, and a handed one, is
/// barred by what is lost of its own key alone, and goes on by itself else; where
/// the check of such a message broke off this run has no end.
#[tokio::test]
async fn no_operator_s_floor_ends_a_wait_beside_a_loss() {
    let mut wrong = Vec::new();
    for has in HAS {
        for way in WAYS {
            for (again, allowed) in [(false, false), (false, true), (true, false), (true, true)] {
                let what = format!("{has:?}, {way:?}, again {again}, allowed {allowed}");
                let dir = tempfile::tempdir().expect("a dir");
                let mut rig = waiting(dir.path(), has, again, allowed).await;
                lose(&mut rig, way).await;
                let operators = matches!(has, Has::Given | Has::Handed);
                let expected = match (has, way) {
                    (Has::LostRecord, _) => FloorStart::AbstainAfterLoss(HEARD),
                    (Has::NoFloor | Has::Collected, Way::None) => FloorStart::AbstainUnder(OPERATOR),
                    (Has::NoFloor | Has::Collected, _) | (_, Way::OwnPlaces) => FloorStart::Abstain,
                    (Has::Given | Has::Handed, _) => FloorStart::AbstainUnder(HEARD),
                };
                let next = start(dir.path(), Some(OPERATOR)).expect(&what);
                if next != expected {
                    wrong.push(format!("{what}: {next:?}, not {expected:?}"));
                }
                let engine = &rig.svc.engine;
                assert!(engine.vote_floor().is_abstaining(), "{what}");
                assert_eq!(engine.is_held(), operators && matches!(way, Way::OwnCheck | Way::Certificate), "{what}");
                let in_force = if operators { way != Way::OwnPlaces } else { has == Has::Collected && !again && way == Way::None };
                assert_eq!(engine.collected_floor().is_some(), in_force, "{what}");
                if allowed && !in_force {
                    assert!(rig.svc.view_reports.is_collecting(), "{what}");
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A floor collected after a loss ends it, once it is on the disk: a later start
/// takes an operator's floor from that one on.
#[tokio::test]
async fn a_floor_collected_after_a_loss_ends_it() {
    let lost = |dir: &std::path::Path| looked_at(dir, |store| store.start_evidence().expect("readable")).own_key.expect("a record").floor_lost;
    for has in [Has::NoFloor, Has::Collected] {
        for again in [false, true] {
            let dir = tempfile::tempdir().expect("a dir");
            let mut rig = waiting(dir.path(), has, again, true).await;
            assert!(!lost(dir.path()));
            lose(&mut rig, Way::Check).await;
            assert!(lost(dir.path()), "{has:?}, {again}");
            // Written in this order: between the two the loss still stands.
            crate::persistence::write_cut::after(Some(1));
            assert_eq!(rig.svc.engine.take_collected_floor(60).expect("a floor"), 60);
            crate::persistence::write_cut::after(None);
            assert!(lost(dir.path()), "{has:?}, {again}: cut off");
            rig.svc.engine.record_floor_bar();
            assert!(!lost(dir.path()), "{has:?}, {again}");
            assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::NoFloor);
            start(dir.path(), Some(59)).expect_err("below the least value");
            assert_eq!(start(dir.path(), Some(60)).expect("taken"), FloorStart::AbstainUnder(60));
            // One of its key that is heard first now has no loss beside it.
            let own = vote(&rig, 0, 0, 61, B256::repeat_byte(0xB1), None);
            rig.svc.engine.note_shown(&wire_bridge::to_engine(&own, 4).expect("a vote"), None);
            assert_eq!((heard(dir.path()), lost(dir.path())), (Some((OwnKeyState::Waits, 61)), false));
        }
    }
}

/// A record from before the field was written does not say whether something was
/// lost: beside no given floor it is taken for a loss.
#[tokio::test]
async fn a_record_that_does_not_say_is_one_with_a_loss() {
    for (has, says, expected) in [
        (Has::Collected, true, FloorStart::AbstainUnder(OPERATOR)),
        (Has::Collected, false, FloorStart::Abstain),
        (Has::Given, false, FloorStart::AbstainUnder(HEARD)),
    ] {
        let dir = tempfile::tempdir().expect("a dir");
        drop(waiting(dir.path(), has, false, false).await);
        let path = dir.path().join("own-key.json");
        let mut record: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).expect("a record")).expect("JSON");
        let field = record.as_object_mut().expect("an object").remove("floor_lost");
        assert_eq!(field, Some(false.into()), "always written");
        if !says {
            std::fs::write(&path, record.to_string()).expect("written");
        }
        assert_eq!(start(dir.path(), Some(OPERATOR)).expect("starts"), expected, "{has:?}, says {says}");
    }
}

/// Where only the certificates of a message could be checked, a copy that waited
/// for that check with a TC of its own beside it is looked at by itself.
#[tokio::test]
async fn the_tc_beside_a_copy_is_looked_at_where_the_message_says_nothing() {
    for beside in [false, true] {
        let dir = tempfile::tempdir().expect("a dir");
        let mut rig = waiting(dir.path(), Has::Collected, true, false).await;
        let peer = member(&mut rig);
        let message = vote(&rig, 1, 1, LOST, B256::repeat_byte(1), None);
        by_gossip(&mut rig, peer, message);
        let copy = vote(&rig, 1, 1, LOST, B256::repeat_byte(1), beside.then(|| tc(&rig, LOST - 1)));
        by_gossip(&mut rig, peer, copy);
        let mut checked = within(rig.svc.checks.back.1.recv()).await.expect("open");
        checked.whole = false;
        rig.svc.settle_check(checked);
        assert_eq!(rig.svc.checks.under_way.is_empty(), !beside);
        settle(&mut rig).await;
        assert!(rig.svc.checks.under_way.is_empty());
        // Nor is a message of which that check said nothing taken for a false one.
        let bytes = n42_h2_wire::h2_v4::encode_envelope(&vote(&rig, 1, 1, LOST, B256::repeat_byte(1), None)).expect("bytes");
        assert_ne!(rig.svc.checks.ledger.verdict(&alloy_primitives::keccak256(bytes)), Some(false));
    }
}

/// A run whose own look broke off says so on the disk whatever it collects: only
/// the next start looks anew.
#[tokio::test]
async fn a_held_run_keeps_its_loss() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = waiting(dir.path(), Has::Given, false, true).await;
    lose(&mut rig, Way::OwnCheck).await;
    let lost = || looked_at(dir.path(), |store| store.start_evidence().expect("readable")).own_key.expect("a record").floor_lost;
    assert!(rig.svc.engine.is_held() && lost());
    let _ = rig.svc.engine.take_collected_floor(60);
    assert!(lost());
}

/// The record of a wait that is over has no say in the next one, also where it
/// was written without the field.
#[tokio::test]
async fn the_record_of_an_earlier_wait_is_no_loss_in_the_next() {
    let dir = tempfile::tempdir().expect("a dir");
    let rig = waiting(dir.path(), Has::Collected, false, false).await;
    let keys = rig.keys.clone();
    drop(rig);
    let path = dir.path().join("own-key.json");
    let mut record: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).expect("a record")).expect("JSON");
    let fields = record.as_object_mut().expect("an object");
    fields.remove("floor_lost");
    fields.insert("state".to_owned(), serde_json::to_value(OwnKeyState::CameBack).expect("a state"));
    std::fs::write(&path, record.to_string()).expect("written");
    let mut rig = started_with(dir.path(), &keys, None).await.expect("starts").0;
    let own = vote(&rig, 0, 0, 61, B256::repeat_byte(0xB1), None);
    hears(&mut rig, own).await;
    let record = looked_at(dir.path(), |store| store.start_evidence().expect("readable")).own_key.expect("a record");
    assert_eq!((record.state, record.view, record.floor_lost), (OwnKeyState::Waits, 61, false));
}
