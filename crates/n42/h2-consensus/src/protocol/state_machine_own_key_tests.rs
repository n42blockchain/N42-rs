// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Messages of a member's own key ([`crate::protocol::own_key`]) at the
//! engine: what is a sign of another signer and what is not.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::profile1_tests::{engine, follower_of, key, outputs, propose, timeout, Keys};
use super::*;
use crate::protocol::own_key::{OwnKeyRecord, OwnKeyState, OwnKind};
use crate::protocol::vote_floor::VoteFloor;
use crate::{ValidatorInfo, VoteRules};
use alloy_primitives::Address;
use n42_h2_primitives::consensus::{CommitVote, TimeoutMessage, Vote};

/// A vote log that keeps the last record, and fails when told to.
#[derive(Debug, Default)]
struct OwnLog {
    kept: Mutex<Option<OwnKeyRecord>>,
    fail: AtomicBool,
    fail_votes: AtomicBool,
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

    fn record_commit_vote(&self, _view: u64, _locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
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
            e.listen_while_halted(Some(3));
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
        e.listen_while_halted(Some(100));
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
    assert_eq!((e.own_messages_seen(), log.state()), (1, None));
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
