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
use crate::persistence::{looked_at, ConsensusStore, FloorStart, StoreError, StoreMember, VoteFloorRecord};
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
    /// A given one, in a start that a refused commit halts.
    Halted,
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

/// What comes first: the message that is heard, before a restart of the member or
/// without one, or the loss.
#[derive(Debug, Clone, Copy, PartialEq)]
enum First {
    Heard,
    HeardAndRestarted,
    Lost,
}

const HAS: [Has; 6] = [Has::NoFloor, Has::LostRecord, Has::Collected, Has::Given, Has::Handed, Has::Halted];
const WAYS: [Way; 7] = [Way::None, Way::Places, Way::OwnPlaces, Way::Copies, Way::Check, Way::OwnCheck, Way::Certificate];

fn this_member() -> StoreMember {
    let key = super::view_report_tests::shared_keys().0[0].public_key();
    StoreMember { key, tenure: 1, rotate_from: None, epoch_length: 0, profile1: true, only_validator: false }
}

/// The next start on profile 1 with this floor in its command.
fn start(dir: &std::path::Path, floor: Option<u64>) -> Result<FloorStart, StoreError> {
    looked_at(dir, |store| store.for_member(this_member()).check_start_rules(floor, ElHead::GENESIS).map(|plan| plan.floor))
}

/// A start of member 0 that its halt on a refused commit keeps from signing.
async fn halted(dir: &std::path::Path) -> Rig {
    let (keys, set) = super::view_report_tests::shared_keys();
    std::fs::write(crate::execution_halt::halt_path(dir), b"{}").expect("a halt");
    let store = ConsensusStore::open(dir).expect("open").for_member(this_member());
    let plan = store.check_plain_start(None, ElHead::GENESIS).expect("starts");
    let log = Arc::new(store.vote_log().expect("log"));
    let mut rig = super::view_report_tests::recovered_node_with(&keys, &set, 0, 0, log).await;
    assert!(plan.halt(&mut rig.svc.engine));
    rig
}

/// The halt is over: people have moved its file away.
fn let_go_on(dir: &std::path::Path) {
    for path in [crate::execution_halt::halt_path(dir), crate::execution_halt::record_path(dir)] {
        let _ = std::fs::remove_file(path);
    }
}

/// A member that has heard its key in view 40, started again since or not.
async fn waiting(dir: &std::path::Path, has: Has, again: bool, allowed: bool) -> Rig {
    let mut rig = abstaining(dir, has).await;
    let keys = rig.keys.clone();
    hears_its_key(&mut rig).await;
    if again {
        drop(rig);
        rig = if has == Has::Halted { halted(dir).await } else { started_with(dir, &keys, None).await.expect("starts").0 };
    }
    assert_eq!(heard(dir), Some((OwnKeyState::Waits, HEARD)), "{has:?}");
    let has_none = matches!(rig.svc.engine.vote_floor(), VoteFloor::Abstaining);
    rig.svc = rig.svc.with_view_reports(true, has_none, allowed);
    rig
}

async fn hears_its_key(rig: &mut Rig) {
    let own = vote(rig, 0, 0, HEARD, B256::repeat_byte(0xB0), None);
    hears(rig, own).await;
}

async fn abstaining(dir: &std::path::Path, has: Has) -> Rig {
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
        Has::Given | Has::Handed | Has::Halted => rig.svc.engine.abstain_under_given_floor(32).expect("recorded"),
    }
    if has == Has::Handed {
        let lock = wire_bridge::qc_to_engine(&qc(&rig, 20, B256::repeat_byte(0xA0)), 4, "a lock").expect("a certificate");
        rig.svc.engine.take_handed_lock(&lock, QcDomain::Vote).expect("taken");
        assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Handed(32));
    }
    if has == Has::Halted {
        drop(rig);
        rig = halted(dir).await;
    }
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
/// one from ending the wait, whether reports may be collected or not, whether the
/// member started again before it or not, and also where the loss comes before the
/// message that is heard. A given floor, and a handed one, is
/// barred by what is lost of its own key alone, and goes on by itself else; where
/// the check of such a message broke off this run has no end.
#[tokio::test]
async fn no_operator_s_floor_ends_a_wait_beside_a_loss() {
    let mut wrong = Vec::new();
    for has in HAS {
        for way in WAYS {
            for (first, allowed) in [First::Heard, First::HeardAndRestarted, First::Lost].into_iter().flat_map(|first| [(first, false), (first, true)]) {
                let what = format!("{has:?}, {way:?}, {first:?}, allowed {allowed}");
                let dir = tempfile::tempdir().expect("a dir");
                let rig = if first == First::Lost {
                    let mut rig = abstaining(dir.path(), has).await;
                    let has_none = matches!(rig.svc.engine.vote_floor(), VoteFloor::Abstaining);
                    rig.svc = rig.svc.with_view_reports(true, has_none, allowed);
                    lose(&mut rig, way).await;
                    rig.svc.checks = Checks::with_limits(Limits::default());
                    hears_its_key(&mut rig).await;
                    rig
                } else {
                    let mut rig = waiting(dir.path(), has, first == First::HeardAndRestarted, allowed).await;
                    lose(&mut rig, way).await;
                    rig
                };
                let_go_on(dir.path());
                let operators = matches!(has, Has::Given | Has::Handed);
                let of_its_key = matches!(way, Way::OwnPlaces | Way::OwnCheck | Way::Certificate);
                let expected = match (has, way) {
                    (Has::LostRecord, _) => FloorStart::AbstainAfterLoss(HEARD),
                    (Has::NoFloor | Has::Collected, Way::None) => FloorStart::AbstainUnder(OPERATOR),
                    (Has::NoFloor | Has::Collected, _) | (_, Way::OwnPlaces) => FloorStart::Abstain,
                    (Has::Halted, _) if of_its_key => FloorStart::Abstain,
                    (Has::Given | Has::Handed | Has::Halted, _) => FloorStart::AbstainUnder(HEARD),
                };
                let next = start(dir.path(), Some(OPERATOR)).expect(&what);
                if next != expected {
                    wrong.push(format!("{what}: {next:?}, not {expected:?}"));
                }
                let engine = &rig.svc.engine;
                assert!(engine.vote_floor().is_abstaining(), "{what}");
                assert_eq!(engine.is_held(), operators && matches!(way, Way::OwnCheck | Way::Certificate), "{what}");
                let in_force = if operators { way != Way::OwnPlaces } else { has == Has::Collected && first != First::HeardAndRestarted && way == Way::None };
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

/// A floor given to a member that starts halted is out of force while the halt
/// stands. What is lost of its key above that floor bars it on the disk all the
/// same, or a commit just above it would end the wait once the halt is over. What
/// is lost of other members does not.
#[tokio::test]
async fn a_halted_start_bars_its_given_floor_by_what_is_lost_of_its_key() {
    for way in WAYS {
        let dir = tempfile::tempdir().expect("a dir");
        let mut rig = abstaining(dir.path(), Has::Halted).await;
        assert_eq!(rig.svc.engine.vote_floor(), &VoteFloor::Abstaining);
        lose(&mut rig, way).await;
        let_go_on(dir.path());
        let barred = matches!(way, Way::OwnPlaces | Way::OwnCheck | Way::Certificate);
        assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Given { floor: 32, barred }, "{way:?}");
        let next = if barred { FloorStart::Abstain } else { FloorStart::AbstainUnder(32) };
        assert_eq!(start(dir.path(), None).expect("starts"), next, "{way:?}");
    }
}

/// A check breaks off: the certificate beside each copy that waited for it is
/// asked for this member's key, not that of the first one alone.
#[tokio::test]
async fn a_broken_check_asks_the_tc_of_every_copy() {
    for has in [Has::Given, Has::Halted] {
        for lists_it in [false, true] {
            let dir = tempfile::tempdir().expect("a dir");
            let mut rig = abstaining(dir.path(), has).await;
            let peer = member(&mut rig);
            rig.svc.checks.break_next = true;
            let others = tc(&rig, LOST - 1);
            let mut own = others.clone();
            own.signers_bitmap = vec![4, 0, 0b0111];
            for beside in [None, Some(others), lists_it.then_some(own)] {
                let copy = vote(&rig, 1, 1, LOST, B256::repeat_byte(1), beside);
                by_gossip(&mut rig, peer, copy);
            }
            settle(&mut rig).await;
            assert_eq!(rig.svc.engine.is_held(), lists_it && has == Has::Given, "{has:?}");
            let barred = lists_it && has == Has::Halted;
            assert_eq!(on_disk(dir.path()).0, VoteFloorRecord::Given { floor: 32, barred }, "{has:?}, {lists_it}");
        }
    }
}

/// The loss on the disk outlasts a restart and what is heard of the key after it.
#[tokio::test]
async fn a_loss_is_kept_over_a_restart_and_a_further_message() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = waiting(dir.path(), Has::Collected, false, false).await;
    lose(&mut rig, Way::Check).await;
    let keys = rig.keys.clone();
    drop(rig);
    let mut rig = started_with(dir.path(), &keys, None).await.expect("starts").0;
    let own = vote(&rig, 0, 0, 61, B256::repeat_byte(0xB1), None);
    hears(&mut rig, own).await;
    let record = looked_at(dir.path(), |store| store.start_evidence().expect("readable")).own_key.expect("a record");
    assert_eq!((record.state, record.view, record.floor_lost), (OwnKeyState::Waits, 61, true));
    assert_eq!(start(dir.path(), Some(70)).expect("starts"), FloorStart::Abstain);
}
