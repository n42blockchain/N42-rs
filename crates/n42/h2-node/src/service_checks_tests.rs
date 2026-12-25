// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The road of a consensus message on a Profile-1 node ([`super::checks`]):
//! what a forged one costs whom, and that a true one gets through beside it.

use super::*;
use crate::check_queue::{Limits, Rate};
use crate::message_ledger::{Subject, NO_SENDER};
use crate::service::checks::{Checks, Road};
use n42_h2_primitives::bls::AggregateSignature;
use n42_h2_primitives::consensus::{ConsensusMessage, QuorumCertificate};
use n42_h2_wire::h2_v4::{timeout_signing_message, vote_signing_message};
use n42_h2_wire::h2_wire::{H2MessageKind, H2QuorumCertificate, H2Timeout, H2TimeoutCertificate, H2Vote};

const BLOCK: B256 = B256::repeat_byte(0x51);

/// No budget comes back while a test runs.
const FEW: Limits = Limits {
    queue: 4,
    member: Rate { burst: 3.0, per_sec: 0.001 },
    stranger: Rate { burst: 2.0, per_sec: 0.001 },
    strangers: Rate { burst: 100.0, per_sec: 0.001 },
    strangers_queue: 100,
    late_at_once: 1,
};

pub(super) async fn p1_node(index: usize) -> Rig {
    set_profile1(true);
    let rig = node(4, index, None).await;
    set_profile1(false);
    rig
}

pub(super) fn envelope(message: H2Message) -> H2V4Envelope {
    H2V4Envelope { identity: ID, changes_hash: B256::ZERO, message }
}

const NO_QC: H2QuorumCertificate =
    H2QuorumCertificate { view: 0, block_hash: B256::ZERO, aggregate_signature: Vec::new(), signers_bitmap: Vec::new() };

/// The genesis QC as an engine writes it.
pub(super) fn genesis_qc() -> H2QuorumCertificate {
    wire_bridge::qc_to_wire(&n42_h2_primitives::consensus::QuorumCertificate::genesis()).unwrap_or(NO_QC)
}

/// A Round-1 QC of members 1 to 3.
pub(super) fn qc(rig: &Rig, view: u64, block: B256) -> H2QuorumCertificate {
    let message = vote_signing_message(ID, view, block);
    let signatures: Vec<_> = rig.keys[1..4].iter().map(|key| key.sign_h2_v4(&message)).collect();
    let aggregate = AggregateSignature::aggregate(&signatures.iter().collect::<Vec<_>>()).expect("aggregate");
    H2QuorumCertificate {
        view,
        block_hash: block,
        aggregate_signature: aggregate.to_bytes().to_vec(),
        signers_bitmap: vec![4, 0, 0b1110],
    }
}

/// `sender`'s Timeout signed by member `by`.
pub(super) fn timeout(rig: &Rig, sender: u32, by: usize, view: u64, high_qc: H2QuorumCertificate) -> H2V4Envelope {
    let signature = rig.keys[by].sign_h2_v4(&timeout_signing_message(ID, view));
    envelope(H2Message::Timeout(H2Timeout { view, high_qc, sender, signature, high_tc: None }))
}

pub(super) fn vote(rig: &Rig, voter: u32, by: usize, view: u64, block_hash: B256, high_tc: Option<H2TimeoutCertificate>) -> H2V4Envelope {
    let signature = rig.keys[by].sign_h2_v4(&vote_signing_message(ID, view, block_hash));
    envelope(H2Message::Vote(H2Vote { view, block_hash, voter, signature, high_tc }))
}

/// A TC of members 1 to 3 for `view`, on the genesis QC.
pub(super) fn tc(rig: &Rig, view: u64) -> H2TimeoutCertificate {
    let message = timeout_signing_message(ID, view);
    let signatures: Vec<_> = rig.keys[1..4].iter().map(|key| key.sign_h2_v4(&message)).collect();
    let aggregate = AggregateSignature::aggregate(&signatures.iter().collect::<Vec<_>>()).expect("aggregate");
    H2TimeoutCertificate {
        view,
        aggregate_signature: aggregate.to_bytes().to_vec(),
        signers_bitmap: vec![4, 0, 0b1110],
        high_qc: genesis_qc(),
    }
}

/// Settles every check under way, and those that starts.
pub(super) async fn settle(rig: &mut Rig) {
    while rig.svc.checks.own_under_way || !rig.svc.checks.under_way.is_empty() {
        let checked = within(rig.svc.checks.back.1.recv()).await.expect("open");
        rig.svc.settle_check(checked);
    }
}

pub(super) async fn arrives(rig: &mut Rig, peer: PeerId, envelope: H2V4Envelope) {
    rig.svc.message_arrived(peer, Road::Direct, envelope);
    settle(rig).await;
}

pub(super) fn member(rig: &mut Rig) -> PeerId {
    let peer = PeerId::random();
    rig.svc.view_certs.add_member(peer);
    peer
}

/// Of a Timeout with a false signature nothing is used: not its true QC, and
/// nobody else's QC is hurt. The same QC beside a true signature is.
#[tokio::test]
async fn nothing_of_a_message_with_a_false_signature_is_used() {
    let mut rig = p1_node(0).await;
    let (unsound, honest) = (PeerId::random(), PeerId::random());
    let good = qc(&rig, 1, BLOCK);
    let forged = timeout(&rig, 1, 2, 2, good.clone());
    arrives(&mut rig, unsound, forged.clone()).await;
    assert_eq!(rig.svc.engine.locked_qc().view, 0, "a true QC beside a false signature");
    let left = rig.svc.checks.queue.state_of(&unsound).1;
    assert!(left < Limits::default().stranger.burst - 0.5, "it paid: {left}");
    // Again: known, no check and no cost.
    arrives(&mut rig, unsound, forged).await;
    assert!(rig.svc.checks.queue.state_of(&unsound).1 >= left);

    // A true signature beside a false QC is not used either, and does not
    // stand in the way of the member's own.
    let mut altered = good.clone();
    altered.block_hash = B256::repeat_byte(0xee);
    let swapped = timeout(&rig, 1, 1, 2, altered);
    arrives(&mut rig, unsound, swapped).await;
    assert_eq!(rig.svc.engine.locked_qc().view, 0);
    let real = timeout(&rig, 1, 1, 2, good);
    arrives(&mut rig, honest, real).await;
    assert_eq!(rig.svc.engine.locked_qc().view, 1, "the member's own Timeout is used");
    assert_eq!(rig.svc.checks.queue.state_of(&honest).1, Limits::default().stranger.burst, "and costs nothing");
}

/// A false TC beside a true vote is dropped alone: the vote counts, the
/// connection pays, and the same vote with a true TC still moves the node.
#[tokio::test]
async fn a_false_piggybacked_tc_is_dropped_alone() {
    let mut rig = p1_node(0).await;
    let peer = PeerId::random();
    let mut false_tc = tc(&rig, 5);
    false_tc.view = 6;
    let with_false = vote(&rig, 1, 1, 1, BLOCK, Some(false_tc));
    arrives(&mut rig, peer, with_false).await;
    assert_eq!(rig.svc.engine.current_view(), 1);
    let subject = Subject { kind: H2MessageKind::Vote, view: 1, sender: 1 };
    assert!(rig.svc.checks.ledger.holds_block(&subject, &BLOCK), "the vote counts");
    let left = rig.svc.checks.queue.state_of(&peer).1;
    assert!(left < Limits::default().stranger.burst - 0.5, "the TC is paid for: {left}");

    // One no decoder takes, and one of the view 2^64-1: the same.
    for bad in [H2TimeoutCertificate::undecodable(), H2TimeoutCertificate { view: u64::MAX, ..tc(&rig, 5) }] {
        let other = B256::repeat_byte(0x52);
        let carrying = vote(&rig, 2, 2, 1, other, Some(bad));
        arrives(&mut rig, peer, carrying).await;
        assert!(rig.svc.checks.ledger.holds_block(&Subject { sender: 2, ..subject }, &other));
    }
    let with_true = vote(&rig, 1, 1, 1, BLOCK, Some(tc(&rig, 5)));
    arrives(&mut rig, peer, with_true).await;
    assert_eq!(rig.svc.engine.current_view(), 6, "a true TC beside a vote already counted");
}

/// Above its budget a connection's messages wait, a true one among them is
/// not lost, and the same bytes from another connection do not wait for it.
#[tokio::test]
async fn a_connection_above_its_budget_waits_and_nobody_waits_for_it() {
    let mut rig = p1_node(0).await;
    rig.svc.checks = Checks::with_limits(FEW);
    let (busy, honest) = (PeerId::random(), PeerId::random());
    for view in 2..4 {
        let forged = timeout(&rig, 1, 2, view, genesis_qc());
        arrives(&mut rig, busy, forged).await;
    }
    let real = timeout(&rig, 1, 1, 2, qc(&rig, 1, BLOCK));
    arrives(&mut rig, busy, real.clone()).await;
    assert_eq!(rig.svc.checks.queue.state_of(&busy).0, 1, "it waits");
    assert_eq!(rig.svc.engine.locked_qc().view, 0);
    assert!(rig.svc.checks.wake_at(std::time::Instant::now()).is_some(), "and the loop wakes for it");
    arrives(&mut rig, honest, real).await;
    assert_eq!(rig.svc.engine.locked_qc().view, 1, "the other copy is used at once");
    // A disconnect takes the stranger's waiting message with it.
    rig.svc.forget_checks_of(&busy);
    assert_eq!(rig.svc.checks.queue.state_of(&busy).0, 0);
}

/// Once a unit has come back the waiting message is checked and used.
#[tokio::test]
async fn a_waiting_message_is_used_when_the_budget_is_back() {
    let mut rig = p1_node(0).await;
    rig.svc.checks = Checks::with_limits(Limits { member: Rate { burst: 1.0, per_sec: 10.0 }, ..FEW });
    let peer = member(&mut rig);
    let forged = timeout(&rig, 1, 2, 2, genesis_qc());
    arrives(&mut rig, peer, forged).await;
    let real = timeout(&rig, 1, 1, 2, qc(&rig, 1, BLOCK));
    arrives(&mut rig, peer, real).await;
    // Woken for the end of the pause, then for the unit.
    for _ in 0..3 {
        let Some(wake) = rig.svc.checks.wake_at(std::time::Instant::now()) else { break };
        tokio::time::sleep_until(wake.into()).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        rig.svc.start_checks();
        settle(&mut rig).await;
    }
    assert_eq!(rig.svc.engine.locked_qc().view, 1);
}

/// One member signs ten thousand views ahead. One of its messages is checked
/// a second, another member's Timeout beside them is used at once, and none
/// of it counts as a failure.
#[tokio::test]
async fn a_member_signing_far_ahead_holds_nobody_up() {
    let mut rig = p1_node(0).await;
    let peer = member(&mut rig);
    for view in (1_000..11_000).step_by(100) {
        let far = timeout(&rig, 1, 1, view, genesis_qc());
        arrives(&mut rig, peer, far).await;
    }
    let checked = (1_000..11_000)
        .step_by(100)
        .filter(|view| rig.svc.checks.ledger.holds_block(&Subject { kind: H2MessageKind::Timeout, view: *view, sender: 1 }, &B256::ZERO))
        .count();
    assert_eq!(checked, 1);
    assert_eq!(rig.svc.checks.queue.state_of(&peer), (0, Limits::default().member.burst));
    let real = timeout(&rig, 2, 2, 2, qc(&rig, 1, BLOCK));
    arrives(&mut rig, peer, real).await;
    assert_eq!(rig.svc.engine.locked_qc().view, 1);
    // A far one whose QC is true shows a node that it is behind.
    let ahead = timeout(&rig, 3, 3, 900, qc(&rig, 899, BLOCK));
    arrives(&mut rig, peer, ahead).await;
    assert_eq!(rig.svc.engine.current_view(), 900);
}

/// A signature leaves fields out: under one true signature stand as many
/// true messages as there are true certificates. None is refused, but the
/// connection that brings more than a relay would pays for them.
#[tokio::test]
async fn many_true_messages_under_one_signature_are_paid_for() {
    let mut rig = p1_node(0).await;
    let peer = PeerId::random();
    for view in 1..=9 {
        let variant = timeout(&rig, 1, 1, 20, qc(&rig, view, BLOCK));
        arrives(&mut rig, peer, variant).await;
        let paid = rig.svc.checks.queue.state_of(&peer).1 < Limits::default().stranger.burst - 0.5;
        assert_eq!(paid, view > 6, "variant {view}");
    }
}

/// A `PrepareQC` names no sender, and the vote protocol carries none: only the
/// certificate speaks for it.
#[tokio::test]
async fn a_certificate_without_a_sender_goes_by_itself() {
    let mut rig = p1_node(0).await;
    let peer = PeerId::random();
    let prepared = |rig: &Rig, named: B256| {
        envelope(H2Message::PrepareQc(n42_h2_wire::h2_wire::H2PrepareQc { view: 1, block_hash: named, qc: qc(rig, 1, BLOCK) }))
    };
    let subject = Subject { kind: H2MessageKind::PrepareQc, view: 1, sender: NO_SENDER };
    let other = B256::repeat_byte(0xee);
    let renamed = prepared(&rig, other);
    arrives(&mut rig, peer, renamed).await;
    assert!(!rig.svc.checks.ledger.holds_block(&subject, &other));
    let real = prepared(&rig, BLOCK);
    arrives(&mut rig, peer, real).await;
    assert!(rig.svc.checks.ledger.holds_block(&subject, &BLOCK));
    assert_eq!(rig.svc.engine.locked_qc().view, 1);
}

/// An older true certificate put into a member's true message by a relay, and
/// the genuine message after it: the genuine one takes effect, nobody pays
/// and nobody is accused. A copy that is older than what was taken is known.
#[tokio::test]
async fn an_older_certificate_in_a_true_message_does_not_stand_for_it() {
    let mut rig = p1_node(0).await;
    let peer = PeerId::random();
    let full = Limits::default().stranger.burst;
    let ahead = timeout(&rig, 3, 3, 2, qc(&rig, 2, BLOCK));
    arrives(&mut rig, peer, ahead).await;
    assert_eq!((rig.svc.engine.current_view(), rig.svc.engine.locked_qc().view), (3, 2));

    // The leader's proposal in view 3.
    let block = B256::repeat_byte(0x53);
    let leader = 3u32;
    let signature = rig.keys[leader as usize].sign_h2_v4(&n42_h2_wire::h2_v4::proposal_signing_message(ID, 3, block, B256::ZERO));
    let genuine_qc = qc(&rig, 2, BLOCK);
    let proposal = |justify_qc: H2QuorumCertificate| {
        envelope(H2Message::Proposal(n42_h2_wire::h2_wire::H2Proposal {
            view: 3,
            block_hash: block,
            justify_qc,
            proposer: leader,
            signature: signature.clone(),
            prepare_qc: None,
            tx_root_hash: B256::ZERO,
        }))
    };
    let asked = |rig: &mut Rig| {
        std::iter::from_fn(|| rig.svc.next_output())
            .filter(|output| match output {
                EngineOutput::ExecuteBlock(hash) => *hash == block,
                EngineOutput::EquivocationDetected { .. } => panic!("one signed part is no evidence"),
                _ => false,
            })
            .count()
    };
    asked(&mut rig);
    let older = proposal(qc(&rig, 1, B256::repeat_byte(0x50)));
    arrives(&mut rig, peer, older.clone()).await;
    assert_eq!(asked(&mut rig), 0, "below the lock");
    arrives(&mut rig, peer, proposal(genuine_qc.clone())).await;
    assert_eq!(asked(&mut rig), 1, "the leader's own copy is taken");
    arrives(&mut rig, peer, proposal(genesis_qc())).await;
    assert_eq!(asked(&mut rig), 0, "an older copy after it is known");

    // Timeouts of view 3: the lock a member reports is not hidden.
    let old = timeout(&rig, 1, 1, 4, qc(&rig, 1, B256::repeat_byte(0x50)));
    arrives(&mut rig, peer, old).await;
    let genuine = timeout(&rig, 1, 1, 4, qc(&rig, 3, block));
    arrives(&mut rig, peer, genuine).await;
    assert_eq!(rig.svc.engine.locked_qc().view, 3);
    assert_eq!(rig.svc.engine.current_view(), 4);

    // The NewView of a later view.
    let leader = 7u32 % 4;
    let signature = rig.keys[leader as usize].sign_h2_v4(&n42_h2_wire::h2_v4::new_view_signing_message(ID, 7));
    let new_view = |timeout_certificate: H2TimeoutCertificate| {
        envelope(H2Message::NewView(n42_h2_wire::h2_wire::H2NewView {
            view: 7,
            timeout_certificate,
            leader,
            signature: signature.clone(),
        }))
    };
    let older = new_view(tc(&rig, 6));
    arrives(&mut rig, peer, older).await;
    assert_eq!((rig.svc.engine.current_view(), rig.svc.engine.locked_qc().view), (7, 3), "a true TC all the same");
    let genuine = new_view(H2TimeoutCertificate { high_qc: qc(&rig, 5, B256::repeat_byte(0x55)), ..tc(&rig, 6) });
    arrives(&mut rig, peer, genuine).await;
    assert_eq!(rig.svc.engine.locked_qc().view, 5);
    assert_eq!(rig.svc.checks.queue.state_of(&peer).1, full, "every signature was true");
}

/// What the node does with copies of the leader's proposal of view 3, one for
/// each of `justifies`; `headers`: whether it holds the headers of the block
/// (a child of [`BLOCK`]) and of a rival of [`BLOCK`] at its height. Returns
/// its votes for the block and the view it is in then.
async fn votes_on_copies(justifies: &[(u64, B256)], headers: bool) -> (usize, u64) {
    let block = B256::repeat_byte(0x53);
    let (rival, base) = (B256::repeat_byte(0x5a), B256::repeat_byte(0x50));
    let mut rig = p1_node(0).await;
    // As a profile-1 validator runs: header links are kept.
    rig.svc.engine.enable_committed_head_rule();
    rig.svc.engine.note_header_link(base, 1, ID.genesis_hash).expect("linked");
    rig.svc.engine.note_verified_commit(base, QuorumCertificate::genesis()).expect("committed");
    let peer = PeerId::random();
    // View 3 by a TC that names no QC: the lock stays at genesis.
    let ahead = envelope(H2Message::Vote(H2Vote { high_tc: Some(tc(&rig, 2)), ..vote_of(&rig, 1, 2) }));
    arrives(&mut rig, peer, ahead).await;
    assert_eq!((rig.svc.engine.current_view(), rig.svc.engine.locked_qc().view), (3, 0));
    let learn = |rig: &mut Rig| {
        for (hash, height, parent) in [(BLOCK, 2, base), (rival, 2, base), (block, 3, BLOCK)] {
            rig.svc.engine.note_header_link(hash, height, parent).expect("linked");
            rig.svc.engine.remember_parent(hash, parent);
        }
        rig.svc.engine.remember_header_view(block, 3);
    };
    if headers {
        learn(&mut rig);
    }
    let signature = rig.keys[3].sign_h2_v4(&n42_h2_wire::h2_v4::proposal_signing_message(ID, 3, block, B256::ZERO));
    for (view, certified) in justifies {
        let copy = envelope(H2Message::Proposal(n42_h2_wire::h2_wire::H2Proposal {
            view: 3,
            block_hash: block,
            justify_qc: qc(&rig, *view, *certified),
            proposer: 3,
            signature: signature.clone(),
            prepare_qc: None,
            tx_root_hash: B256::ZERO,
        }));
        let id = alloy_primitives::keccak256(n42_h2_wire::h2_v4::encode_envelope(&copy).expect("encodes"));
        arrives(&mut rig, peer, copy).await;
        assert!(rig.svc.checks.ledger.was_given(&id), "every copy here reaches the engine");
    }
    learn(&mut rig);
    rig.svc.engine.process_event(ConsensusEvent::BlockImported(block)).expect("imported");
    let mut votes = 0;
    while let Some(output) = rig.svc.next_output() {
        match output {
            EngineOutput::EquivocationDetected { .. } => panic!("one signed part is no evidence"),
            EngineOutput::SendToValidator(_, ConsensusMessage::Vote(vote)) if vote.block_hash == block => votes += 1,
            EngineOutput::BroadcastMessage(ConsensusMessage::Vote(vote)) if vote.block_hash == block => votes += 1,
            _ => {}
        }
    }
    (votes, rig.svc.engine.current_view())
}

fn vote_of(rig: &Rig, voter: u32, view: u64) -> H2Vote {
    let H2Message::Vote(vote) = vote(rig, voter, voter as usize, view, BLOCK, None).message else { unreachable!("a vote") };
    vote
}

/// The leader's copy is the one whose justify is of the block's parent. A true
/// lower QC of a rival put in its place first does not cost the vote.
#[tokio::test]
async fn a_lower_justify_first_does_not_cost_the_vote() {
    let (own, rival) = ((2, BLOCK), B256::repeat_byte(0x5a));
    for headers in [true, false] {
        assert_eq!(votes_on_copies(&[own], headers).await, (1, 3), "the control");
        assert_eq!(votes_on_copies(&[(1, rival), own], headers).await, (1, 3), "headers: {headers}");
    }
}

/// A true higher QC in the first copy lifts the lock, as it would from any
/// other message. The leader's own copy after it reaches the engine (see
/// [`votes_on_copies`]) and gets no vote, by the lock rule. Where the first
/// copy never came, the lock is not above the justify and the vote is cast.
#[tokio::test]
async fn a_higher_justify_first_lifts_the_lock_and_the_leaders_copy_still_reaches_the_engine() {
    let (own, rival) = ((1, BLOCK), B256::repeat_byte(0x5a));
    for headers in [true, false] {
        assert_eq!(votes_on_copies(&[(2, rival), own], headers).await, (0, 3), "headers: {headers}");
        assert_eq!(votes_on_copies(&[own], headers).await, (1, 3), "headers: {headers}");
    }
}

/// A justify the headers show to be of another block takes no place among the
/// copies that are sent on; one there is a doubt about does.
#[tokio::test]
async fn a_justify_that_cannot_fit_is_told_by_the_headers() {
    let (block, rival, base) = (B256::repeat_byte(0x53), B256::repeat_byte(0x5a), B256::repeat_byte(0x50));
    let mut rig = p1_node(0).await;
    rig.svc.engine.enable_committed_head_rule();
    let fits = |rig: &Rig, certified: B256| {
        let qc = wire_bridge::qc_to_engine(&qc(rig, 2, certified), 4, "test").expect("translates");
        !rig.svc.engine.justify_cannot_fit(block, &qc)
    };
    assert!(fits(&rig, rival), "nothing is known");
    for (hash, height, parent) in [(base, 1, ID.genesis_hash), (BLOCK, 2, base), (rival, 2, base), (block, 3, BLOCK)] {
        rig.svc.engine.note_header_link(hash, height, parent).expect("linked");
    }
    assert!(fits(&rig, BLOCK) && fits(&rig, base), "the parent and a block below it");
    assert!(!fits(&rig, rival));
    assert!(fits(&rig, B256::repeat_byte(0x77)), "a block not known here");
}

/// By gossip: the copy that cannot fit is used and not sent on, the leader's
/// own after it is.
#[tokio::test]
async fn a_copy_that_cannot_fit_is_not_sent_on() {
    let (block, rival, base) = (B256::repeat_byte(0x53), B256::repeat_byte(0x5a), B256::repeat_byte(0x50));
    set_profile1(true);
    let (keys, set) = keys(4);
    let mut a = node_in(&keys, &set, 0, None).await;
    let mut b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
    set_profile1(false);
    pump_all(&mut [&mut a, &mut b], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0)).await;
    b.svc.engine.enable_committed_head_rule();
    for (hash, height, parent) in [(base, 1, ID.genesis_hash), (BLOCK, 2, base), (rival, 2, base), (block, 3, BLOCK)] {
        b.svc.engine.note_header_link(hash, height, parent).expect("linked");
    }
    let signature = a.keys[2].sign_h2_v4(&n42_h2_wire::h2_v4::proposal_signing_message(ID, 2, block, B256::ZERO));
    for (certified, goes_on) in [(rival, false), (BLOCK, true)] {
        let copy = envelope(H2Message::Proposal(n42_h2_wire::h2_wire::H2Proposal {
            view: 2,
            block_hash: block,
            justify_qc: qc(&a, 1, certified),
            proposer: 2,
            signature: signature.clone(),
            prepare_qc: None,
            tx_root_hash: B256::ZERO,
        }));
        let id = alloy_primitives::keccak256(n42_h2_wire::h2_v4::encode_envelope(&copy).expect("encodes"));
        a.svc.transport.publish(&copy).expect("published");
        pump_all(&mut [&mut a, &mut b], |rigs| rigs[1].svc.checks.ledger.was_given(&id)).await;
        assert_eq!(b.svc.checks.ledger.was_sent_on(&id), goes_on);
    }
}

/// A true Commit QC in made-up envelopes, then the true Decide: it arrives.
#[tokio::test]
async fn a_made_up_envelope_around_a_true_certificate_does_not_stand_for_it() {
    let mut rig = p1_node(0).await;
    let (unsound, honest) = (PeerId::random(), PeerId::random());
    let message = n42_h2_wire::h2_v4::commit_signing_message(ID, 1, BLOCK, B256::ZERO);
    let signatures: Vec<_> = rig.keys[1..4].iter().map(|key| key.sign_h2_v4(&message)).collect();
    let aggregate = AggregateSignature::aggregate(&signatures.iter().collect::<Vec<_>>()).expect("aggregate");
    let commit_qc = H2QuorumCertificate { aggregate_signature: aggregate.to_bytes().to_vec(), ..qc(&rig, 1, BLOCK) };
    let decide = |view: u64, block_hash: B256| {
        envelope(H2Message::Decide(n42_h2_wire::h2_wire::H2Decide { view, block_hash, commit_qc: commit_qc.clone() }))
    };
    for n in 0..8 {
        arrives(&mut rig, unsound, decide(1, B256::repeat_byte(0xe0 + n))).await;
        arrives(&mut rig, unsound, decide(2 + u64::from(n), BLOCK)).await;
    }
    assert_eq!(rig.svc.engine.current_view(), 1);
    arrives(&mut rig, honest, decide(1, BLOCK)).await;
    assert_eq!(rig.svc.engine.current_view(), 2, "committed");
}

/// Pumps every rig until `done`.
pub(super) async fn pump_all(rigs: &mut [&mut Rig], mut done: impl FnMut(&[&mut Rig]) -> bool) {
    let end = std::time::Instant::now() + Duration::from_secs(30);
    while !done(rigs) {
        assert!(std::time::Instant::now() < end, "the pump did not reach its condition in time");
        for rig in rigs.iter_mut() {
            while let Ok(event) = tokio::time::timeout(Duration::from_millis(2), rig.svc.transport.next_event()).await {
                rig.svc.handle_transport_event(event.expect("open")).expect("handled");
            }
            rig.svc.drain_checks();
            rig.svc.start_checks();
        }
    }
}

pub(super) const fn timeout_of(sender: u32, view: u64) -> Subject {
    Subject { kind: H2MessageKind::Timeout, view, sender }
}

/// A line a - b - c in a net where nothing else is sent. c was not there when
/// a's Timeout came to b, whose gossip has the bytes noted ever since. a sends
/// it again, and c gets it by b's request; a does not get it back.
#[tokio::test]
async fn a_repeated_timeout_reaches_a_member_behind_another() {
    set_profile1(true);
    let (keys, set) = keys(4);
    let mut a = node_in(&keys, &set, 0, None).await;
    let mut b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
    // Nothing is passed on in the half timeout before the own repeat, and no
    // step of b's looks again after it: the test must not come to that time.
    *b.svc.engine.pacemaker_mut() = n42_h2_consensus::Pacemaker::new(600_000, 600_000);
    pump_all(&mut [&mut a, &mut b], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0)).await;
    let own = timeout(&a, 0, 0, 1, genesis_qc());
    a.svc.transport.publish(&own).expect("published");
    let from_a = timeout_of(0, 1);
    pump_all(&mut [&mut a, &mut b], |rigs| rigs[1].svc.checks.ledger.holds_block(&from_a, &B256::ZERO)).await;

    let mut c = node_in(&keys, &set, 2, Some(b.addr.clone())).await;
    set_profile1(false);
    let (a_id, b_id, c_id) =
        (*a.svc.transport.local_peer_id(), *b.svc.transport.local_peer_id(), *c.svc.transport.local_peer_id());
    pump_all(&mut [&mut a, &mut b, &mut c], |rigs| {
        rigs[2].svc.transport.mesh_size() > 0 && rigs[1].svc.transport.connected_peer_ids().contains(&c_id)
    })
    .await;
    assert!(b.svc.transport.publish(&own).expect_err("noted").is_already_published());
    // Within thirty seconds of the first passing nothing goes on.
    a.svc.send_consensus_msg(&own, &[b_id]);
    pump_all(&mut [&mut a, &mut b, &mut c], |rigs| rigs[1].svc.consensus_msgs.answered[0] == 1).await;
    assert_eq!(b.svc.consensus_msgs.sent, 0);
    // Later, and past b's window for a's requests.
    b.svc.checks.repeats.age(Duration::from_secs(30));
    b.svc.consensus_msgs.release(&a_id, 1, 0);
    a.svc.send_consensus_msg(&own, &[b_id]);
    pump_all(&mut [&mut a, &mut b, &mut c], |rigs| rigs[2].svc.checks.ledger.holds_block(&from_a, &B256::ZERO)).await;
    assert_eq!(b.svc.consensus_msgs.sent, 1, "to c alone");
    // It counts as delivered at c: a gossip copy is not given to it again.
    assert!(c.svc.gossip_timeout_delivered_by_rpc(&own));
}

/// b is timed out itself and six others' Timeouts came to it again. Nothing
/// is passed on while its own repeat is near; then its own goes first, and c
/// takes all seven of one view from b.
#[tokio::test]
async fn an_own_repeat_goes_before_the_six_passed_on() {
    // Thirteen members: the seven are no quorum, so the view stays.
    let (keys, _) = keys(13);
    let infos: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| ValidatorInfo {
            address: Address::with_last_byte(i as u8 + 1),
            bls_public_key: key.public_key(),
            p2p_peer_id: None,
        })
        .collect();
    let set = ValidatorSet::new(&infos, 4);
    set_profile1(true);
    let mut b = node_in(&keys, &set, 1, None).await;
    let mut c = node_in(&keys, &set, 0, Some(b.addr.clone())).await;
    set_profile1(false);
    pump_all(&mut [&mut b, &mut c], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0)).await;
    b.svc.engine.on_timeout().expect("the first one, by gossip");
    let mut events = Vec::new();
    within(b.svc.drain_outputs(&mut events)).await.expect("drained");
    let view = b.svc.engine.current_view();
    // The own repeat is due in a third of a base timeout; the window is half.
    let base = b.svc.engine.pacemaker().timeout_duration(0);
    tokio::time::sleep(base * 2 / 3).await;
    let others: Vec<_> = (2..8).map(|sender| timeout(&b, sender, sender as usize, view, genesis_qc())).collect();
    for other in &others {
        // From a peer that is not c, twice.
        let peer = PeerId::random();
        for _ in 0..2 {
            b.svc.message_arrived(peer, Road::Direct, other.clone());
        }
    }
    // Settled only now: how long the signatures take must not matter.
    let near = b.svc.engine.pacemaker().remaining();
    settle(&mut b).await;
    if near > Duration::from_millis(100) && !b.svc.engine.pacemaker().remaining().is_zero() {
        assert_eq!(b.svc.consensus_msgs.sent, 0, "the own repeat is near");
    }
    b.svc.engine.on_timeout().expect("the repeat");
    within(b.svc.drain_outputs(&mut events)).await.expect("drained");
    assert_eq!(b.svc.consensus_msgs.sent, 7);
    let all: Vec<_> = (1..8).map(|sender| timeout_of(sender, view)).collect();
    pump_all(&mut [&mut b, &mut c], |rigs| {
        // By gossip c may hold them all before the requests are read.
        rigs[1].svc.consensus_msgs.answered.iter().sum::<u64>() >= 7
            && all.iter().all(|subject| rigs[1].svc.checks.ledger.holds_block(subject, &B256::ZERO))
    })
    .await;
    assert_eq!(c.svc.consensus_msgs.answered, [7, 0, 0], "none of them took another's place");
}

/// A member whose messages cost more than its budget is paused. What it
/// writes itself still arrives, by the others, at once and with nothing of it
/// waiting; and the pause ends.
#[tokio::test]
async fn a_paused_members_own_messages_arrive_by_the_others() {
    set_profile1(true);
    let (keys, set) = keys(4);
    let mut a = node_in(&keys, &set, 0, None).await;
    let mut b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
    pump_all(&mut [&mut a, &mut b], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0)).await;
    let mut c = node_in(&keys, &set, 2, Some(a.addr.clone())).await;
    set_profile1(false);
    let (a_id, b_id) = (*a.svc.transport.local_peer_id(), *b.svc.transport.local_peer_id());
    c.svc.transport.dial(b.addr.clone()).expect("dialled");
    pump_all(&mut [&mut a, &mut b, &mut c], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() == 2)).await;
    c.svc.view_certs.add_member(a_id);
    c.svc.checks = Checks::with_limits(Limits { member: Rate { burst: 3.0, per_sec: 1.0 }, ..FEW });
    for view in 10..13 {
        let forged = timeout(&a, 3, 0, view, genesis_qc());
        arrives(&mut c, a_id, forged).await;
    }
    assert!(c.svc.checks.queue.state_of(&a_id).1 < 1.0, "in debt");
    let own = timeout(&a, 0, 0, 1, genesis_qc());
    a.svc.transport.publish(&own).expect("published");
    let from_a = timeout_of(0, 1);
    pump_all(&mut [&mut a, &mut b, &mut c], |rigs| rigs[2].svc.checks.ledger.holds_block(&from_a, &B256::ZERO)).await;
    assert_eq!(c.svc.checks.queue.state_of(&a_id).0, 0, "nothing of it waits");
    assert!(c.svc.checks.ledger.brought(b_id, timeout_of(0, 1)), "it came by b");
    assert!(!c.svc.checks.ledger.brought(a_id, timeout_of(0, 1)));
    // The pause ends when it has paid.
    pump_all(&mut [&mut a, &mut b, &mut c], |rigs| {
        rigs[2].svc.checks.wake_at(std::time::Instant::now()).is_none()
    })
    .await;
    let next = timeout(&a, 0, 0, 2, genesis_qc());
    a.svc.transport.publish(&next).expect("published");
    pump_all(&mut [&mut a, &mut b, &mut c], |rigs| rigs[2].svc.checks.ledger.holds_block(&timeout_of(0, 2), &B256::ZERO)).await;
}

/// One on the operator's list is not paused for what others send through it:
/// its own message arrives by itself while it is deep in debt.
#[tokio::test]
async fn a_configured_member_in_debt_is_heard_at_once() {
    set_profile1(true);
    let (keys, set) = keys(4);
    let mut a = node_in(&keys, &set, 0, None).await;
    let mut b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
    set_profile1(false);
    let a_id = *a.svc.transport.local_peer_id();
    assert!(b.svc.transport.fleet_peer_ids().contains(&a_id), "configured by its address");
    pump_all(&mut [&mut a, &mut b], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0)).await;
    // Next to no refill: the debt does not hang on how fast this machine checks.
    b.svc.checks = Checks::with_limits(Limits { member: Rate { burst: 64.0, per_sec: 0.001 }, ..Default::default() });
    b.svc.checks.queue.configure([a_id]);
    for n in 0..100 {
        let forged = timeout(&a, 1 + n % 3, 0, 1 + u64::from(n / 3), genesis_qc());
        arrives(&mut b, a_id, forged).await;
    }
    assert!(b.svc.checks.queue.state_of(&a_id).1 < 1.0, "in debt");
    assert!(b.svc.checks.totals.charged > 60, "and charged");
    assert!(is_heard(&mut a, &mut b, Duration::from_secs(25)).await);
    assert!(b.svc.checks.queue.state_of(&a_id).1 < 1.0, "heard in debt, not after it");
}

/// Over gossip: a forged Timeout does not make this node leave the member's
/// real one to gossip, and a true one does.
#[tokio::test]
async fn only_a_checked_timeout_is_noted_as_gossiped() {
    set_profile1(true);
    let (keys, set) = keys(4);
    let mut a = node_in(&keys, &set, 0, None).await;
    let mut b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
    set_profile1(false);
    let mut ignored = Vec::new();
    net_tests::pump(&mut a, &mut b, (true, true), &mut ignored, |a, b, _| {
        a.svc.transport.mesh_size() > 0 && b.svc.transport.mesh_size() > 0
    })
    .await;
    let forged = timeout(&a, 2, 3, 1, genesis_qc());
    let real = timeout(&a, 3, 3, 1, genesis_qc());
    a.svc.transport.publish(&forged).expect("published");
    a.svc.transport.publish(&real).expect("published");
    // Two checks beside the loop, in any order.
    net_tests::pump(&mut a, &mut b, (true, true), &mut ignored, |_, b, _| {
        b.svc.gossiped_timeouts.contains(1, 3) && b.svc.checks.ledger.verdict(&id_of(&forged)).is_some()
    })
    .await;
    assert!(!b.svc.gossiped_timeouts.contains(1, 2));
    let unsound = *a.svc.transport.local_peer_id();
    assert!(b.svc.checks.queue.state_of(&unsound).1 < Limits::default().member.burst - 0.5);
}

/// `count` true messages, each another one, of every member but this node:
/// votes and commit votes for the views it may still use.
fn true_messages(rig: &Rig, count: usize) -> Vec<H2V4Envelope> {
    let mut out = Vec::with_capacity(count);
    for view in 1..=50 {
        for voter in 1..rig.keys.len() as u32 {
            out.push(vote(rig, voter, voter as usize, view, BLOCK, None));
            let message = n42_h2_wire::h2_v4::commit_signing_message(ID, view, BLOCK, B256::ZERO);
            let signature = rig.keys[voter as usize].sign_h2_v4(&message);
            out.push(envelope(H2Message::CommitVote(H2Vote { view, block_hash: BLOCK, voter, signature, high_tc: None })));
        }
    }
    assert!(out.len() >= count);
    out.truncate(count);
    out
}

/// This node's own Timeout gets out behind a thousand messages from the
/// network, each of them true and to be checked: the checks run beside the
/// loop. The time is printed; the bound only says that it did not wait for
/// them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_own_message_gets_out_behind_a_thousand_from_the_network() {
    set_profile1(true);
    let (keys, set) = keys(11);
    let mut rig = node_in(&keys, &set, 0, None).await;
    set_profile1(false);
    let messages = true_messages(&rig, 1_000);
    let peers: Vec<_> = (0..4).map(|_| member(&mut rig)).collect();
    let start = std::time::Instant::now();
    // A check made on the loop has its result there when the call returns.
    let mut beside = 0;
    for (n, message) in messages.into_iter().enumerate() {
        let (started, done) = (rig.svc.checks.under_way.len(), rig.svc.checks.back.1.len());
        rig.svc.message_arrived(peers[n % peers.len()], Road::Direct, message);
        beside += usize::from(rig.svc.checks.under_way.len() > started && rig.svc.checks.back.1.len() == done);
    }
    assert!(beside > 0, "every check was made on the loop");
    let taken = start.elapsed();
    let waiting: usize = peers.iter().map(|peer| rig.svc.checks.queue.state_of(peer).0).sum();
    rig.svc.engine.on_timeout().expect("the own Timeout");
    let own = std::time::Instant::now();
    let mut events = Vec::new();
    while !rig.svc.outbox.iter().any(|m| matches!(m, n42_h2_primitives::consensus::ConsensusMessage::Timeout(t) if t.sender == 0)) {
        within(rig.svc.drain_outputs(&mut events)).await.expect("drained");
    }
    let out = own.elapsed();
    settle(&mut rig).await;
    let all = start.elapsed();
    println!("1,000 messages taken in {taken:?} ({waiting} waiting then), own Timeout out after {out:?}, all checked after {all:?}");
    assert!(waiting > 500, "the checks were still to come");
    assert!(out < Duration::from_secs(1), "{out:?}");
}

/// How long an honest member's vote takes to the engine beside a member that
/// sends true messages and a stranger that sends false ones. Printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_true_vote_is_not_held_up_by_many_others() {
    set_profile1(true);
    let (keys, set) = keys(11);
    let mut rig = node_in(&keys, &set, 0, None).await;
    set_profile1(false);
    let (busy, honest, unsound) = (member(&mut rig), member(&mut rig), PeerId::random());
    let mut load = true_messages(&rig, 1_000).into_iter();
    let mut times = Vec::new();
    for round in 0..50u8 {
        for message in load.by_ref().take(20) {
            rig.svc.message_arrived(busy, Road::Direct, message);
        }
        for n in 0..20u64 {
            let forged = timeout(&rig, 1, 2, 2 + n + u64::from(round) % 25, genesis_qc());
            rig.svc.message_arrived(unsound, Road::Direct, forged);
        }
        let block = B256::repeat_byte(0x80 + round);
        let view = 1 + u64::from(round) % 50;
        let subject = Subject { kind: H2MessageKind::Vote, view, sender: 1 };
        let real = vote(&rig, 1, 1, view, block, None);
        let start = std::time::Instant::now();
        rig.svc.message_arrived(honest, Road::Direct, real);
        while !rig.svc.checks.ledger.holds_block(&subject, &block) {
            let checked = within(rig.svc.checks.back.1.recv()).await.expect("open");
            rig.svc.settle_check(checked);
        }
        times.push(start.elapsed());
    }
    times.sort_unstable();
    println!("honest vote to the engine: p50 {:?}, p99 {:?}, max {:?}", times[24], times[49 * 99 / 100], times[49]);
    assert!(times[25] < Duration::from_secs(1));
}

/// A forged vote in a member's name, then two true ones for two blocks: the
/// pair is found. The forged one took no place, on the road here nor in the
/// batch of the running view.
#[tokio::test]
async fn a_forged_first_vote_does_not_hide_a_true_pair() {
    set_profile1(true);
    let (keys, set) = keys(4);
    // Whichever member leads view 1 collects its votes.
    for index in 0..4 {
        let mut rig = node_in(&keys, &set, index, None).await;
        let voter = (index as u32 + 1) % 4;
        let (unsound, honest) = (PeerId::random(), PeerId::random());
        let forged = vote(&rig, voter, index, 1, B256::repeat_byte(0xaa), None);
        arrives(&mut rig, unsound, forged).await;
        for block in [BLOCK, B256::repeat_byte(0x52)] {
            let real = vote(&rig, voter, voter as usize, 1, block, None);
            arrives(&mut rig, honest, real).await;
        }
        let pairs = std::iter::from_fn(|| rig.svc.next_output())
            .filter(|output| matches!(output, EngineOutput::EquivocationDetected { .. }))
            .count();
        let subject = Subject { kind: H2MessageKind::Vote, view: 1, sender: voter };
        assert!(!rig.svc.checks.ledger.holds_block(&subject, &B256::repeat_byte(0xaa)));
        assert!(rig.svc.checks.ledger.is_third_block(&subject, &B256::repeat_byte(0xaa)));
        assert_eq!(pairs, 1, "member {index}");
    }
    set_profile1(false);
}

/// The hash beside the envelope's message is signed by nobody: a copy of a
/// true vote with another one is not the vote, and not in its way.
#[tokio::test]
async fn a_copy_under_another_changes_hash_is_not_the_message() {
    let mut rig = p1_node(0).await;
    let peer = PeerId::random();
    let real = vote(&rig, 1, 1, 1, BLOCK, None);
    let subject = Subject { kind: H2MessageKind::Vote, view: 1, sender: 1 };
    arrives(&mut rig, peer, H2V4Envelope { changes_hash: B256::repeat_byte(1), ..real.clone() }).await;
    assert!(!rig.svc.checks.ledger.holds_block(&subject, &BLOCK));
    arrives(&mut rig, peer, real).await;
    assert!(rig.svc.checks.ledger.holds_block(&subject, &BLOCK));
    assert_eq!(rig.svc.checks.queue.state_of(&peer).1, Limits::default().stranger.burst);
}

/// Strangers' requests hold thirty-two places between them and one more is
/// answered at once; a member's request does not need such a place.
#[tokio::test]
async fn strangers_requests_do_not_take_a_members_place() {
    let (mut stranger, mut rig) = {
        set_profile1(true);
        let (keys, set) = keys(4);
        let a = node_in(&keys, &set, 0, None).await;
        let b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
        set_profile1(false);
        // The one that dials configured the other: `a` sees a stranger.
        (b, a)
    };
    let peer = *stranger.svc.transport.local_peer_id();
    let to = *rig.svc.transport.local_peer_id();
    pump_all(&mut [&mut stranger, &mut rig], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0)).await;
    // Nothing is checked: what comes stays in hand.
    let none = Rate { burst: 0.5, per_sec: 0.0001 };
    rig.svc.checks = Checks::with_limits(Limits { queue: 100, member: none, stranger: none, ..FEW });
    let send = |stranger: &mut Rig, view: u64| {
        let message = timeout(stranger, 2, 2, view, genesis_qc());
        stranger.svc.send_consensus_msg(&message, &[to]);
    };
    for view in 1..=40 {
        send(&mut stranger, view);
    }
    pump_all(&mut [&mut stranger, &mut rig], |rigs| rigs[1].svc.consensus_msgs.answered[2] == 8).await;
    assert_eq!((rig.svc.checks.requests, rig.svc.checks.queue.state_of(&peer).0), (32, 32));
    // What is dropped while it waited was not seen: the same messages from
    // the same peer are taken again, inside the same window.
    assert_eq!(rig.svc.consensus_msgs.rate_limit_entries(), 40);
    rig.svc.forget_checks_of(&peer);
    assert_eq!((rig.svc.checks.requests, rig.svc.consensus_msgs.rate_limit_entries()), (0, 8));
    let refused = rig.svc.consensus_msgs.answered[2];
    assert_eq!(refused, 40);
    for view in 1..=32 {
        send(&mut stranger, view);
    }
    pump_all(&mut [&mut stranger, &mut rig], |rigs| rigs[1].svc.checks.requests == 32).await;
    rig.svc.view_certs.add_member(peer);
    send(&mut stranger, 41);
    pump_all(&mut [&mut stranger, &mut rig], |rigs| rigs[1].svc.checks.queue.state_of(&peer).0 == 33).await;
    assert_eq!((rig.svc.checks.requests, rig.svc.consensus_msgs.answered[2]), (32, refused));
}

/// The id of a message, without the TC beside it.
fn id_of(envelope: &H2V4Envelope) -> B256 {
    let mut envelope = envelope.clone();
    match &mut envelope.message {
        H2Message::Vote(m) | H2Message::CommitVote(m) => m.high_tc = None,
        H2Message::Timeout(m) => m.high_tc = None,
        _ => {}
    }
    alloy_primitives::keccak256(n42_h2_wire::h2_v4::encode_envelope(&envelope).expect("encodes"))
}

/// A line a - b - c. a sends member 3's true message, after a copy of it with
/// `beside` next to it if there is one. Whether c gets the true one.
async fn reaches_the_third(kind: H2MessageKind, beside: impl Fn(&Rig) -> Option<H2TimeoutCertificate>) -> bool {
    set_profile1(true);
    let (keys, set) = keys(4);
    let mut a = node_in(&keys, &set, 0, None).await;
    let mut b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
    let mut c = node_in(&keys, &set, 2, Some(b.addr.clone())).await;
    set_profile1(false);
    pump_all(&mut [&mut a, &mut b, &mut c], |rigs| {
        rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0) && rigs[1].svc.transport.mesh_size() == 2
    })
    .await;
    let with = |rig: &Rig, high_tc: Option<H2TimeoutCertificate>| match kind {
        H2MessageKind::Vote => vote(rig, 3, 3, 1, BLOCK, high_tc),
        H2MessageKind::CommitVote => {
            let message = n42_h2_wire::h2_v4::commit_signing_message(ID, 1, BLOCK, B256::ZERO);
            let signature = rig.keys[3].sign_h2_v4(&message);
            envelope(H2Message::CommitVote(H2Vote { view: 1, block_hash: BLOCK, voter: 3, signature, high_tc }))
        }
        _ => {
            let mut timeout = timeout(rig, 3, 3, 1, genesis_qc());
            if let H2Message::Timeout(m) = &mut timeout.message {
                m.high_tc = high_tc;
            }
            timeout
        }
    };
    let real = with(&a, None);
    let id = id_of(&real);
    if let Some(tc) = beside(&a) {
        let bad = with(&a, Some(tc));
        a.svc.transport.publish(&bad).expect("published");
        pump_all(&mut [&mut a, &mut b, &mut c], |rigs| rigs[1].svc.checks.ledger.verdict(&id) == Some(true)).await;
        assert!(!b.svc.checks.ledger.was_sent_on(&id), "nothing was let through yet");
    }
    a.svc.transport.publish(&real).expect("published");
    let end = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < end && c.svc.checks.ledger.verdict(&id).is_none() {
        let stop = std::time::Instant::now() + Duration::from_millis(50);
        pump_all(&mut [&mut a, &mut b, &mut c], |_| std::time::Instant::now() > stop).await;
    }
    assert_eq!(b.svc.checks.ledger.verdict(&id), Some(true));
    c.svc.checks.ledger.verdict(&id) == Some(true)
}

/// A line a - b - c. A message that passes the stateless checks and cannot be
/// translated (a view-0 QC over another block than genesis) stops at b; what a
/// sends after it goes through.
#[tokio::test]
async fn an_untranslatable_message_is_not_sent_on() {
    set_profile1(true);
    let (keys, set) = keys(4);
    let mut a = node_in(&keys, &set, 0, None).await;
    let mut b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
    let mut c = node_in(&keys, &set, 2, Some(b.addr.clone())).await;
    set_profile1(false);
    pump_all(&mut [&mut a, &mut b, &mut c], |rigs| {
        rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0) && rigs[1].svc.transport.mesh_size() == 2
    })
    .await;
    let bad = timeout(&a, 3, 3, 1, H2QuorumCertificate { block_hash: BLOCK, ..NO_QC });
    let real = timeout(&a, 0, 0, 2, genesis_qc());
    a.svc.transport.publish(&bad).expect("published");
    a.svc.transport.publish(&real).expect("published");
    let timeouts = |event: &TransportEvent| {
        let event = if let TransportEvent::Held { event, .. } = event { event } else { event };
        let message = match event {
            TransportEvent::Native { message, .. } => &**message,
            TransportEvent::Envelope { envelope, .. } => &envelope.message,
            _ => return None,
        };
        if let H2Message::Timeout(m) = message { Some(m.view) } else { None }
    };
    let mut seen = [Vec::new(), Vec::new()];
    let end = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < end {
        let _ = tokio::time::timeout(Duration::from_millis(2), a.svc.transport.next_event()).await;
        for (rig, seen) in [&mut b, &mut c].into_iter().zip(&mut seen) {
            while let Ok(event) = tokio::time::timeout(Duration::from_millis(2), rig.svc.transport.next_event()).await {
                let event = event.expect("open");
                seen.extend(timeouts(&event));
                rig.svc.handle_transport_event(event).expect("handled");
            }
            rig.svc.drain_checks();
            rig.svc.start_checks();
        }
    }
    seen[0].sort_unstable();
    assert_eq!((&seen[0][..], &seen[1][..]), (&[1, 2][..], &[2][..]));
}

const WITH_A_TC: [H2MessageKind; 3] = [H2MessageKind::Vote, H2MessageKind::CommitVote, H2MessageKind::Timeout];

#[tokio::test]
async fn a_true_message_is_sent_on() {
    for kind in WITH_A_TC {
        assert!(reaches_the_third(kind, |_| None).await, "{kind:?}");
    }
}

/// A relay puts a TC of a view out of range beside a true message. gossipsub
/// is told at once not to forward those bytes; the genuine copy still goes on.
#[tokio::test]
async fn a_true_message_after_a_copy_with_a_bad_tc_is_sent_on() {
    for kind in WITH_A_TC {
        let sent = reaches_the_third(kind, |rig| Some(H2TimeoutCertificate { view: u64::MAX, ..tc(rig, 5) })).await;
        assert!(sent, "{kind:?}: c never got the true one");
    }
}

/// The same with a TC of a near view that is false: its bytes are not sent on,
/// or every neighbour would charge this node for them.
#[tokio::test]
async fn a_true_message_after_a_copy_with_a_false_tc_is_sent_on() {
    for kind in WITH_A_TC {
        let sent = reaches_the_third(kind, |rig| Some(H2TimeoutCertificate { view: 6, ..tc(rig, 5) })).await;
        assert!(sent, "{kind:?}: c never got the true one");
    }
}

/// `at_the_lock`: the altered copy's QC is the very lock of the node.
async fn answered(altered_first: bool, at_the_lock: bool) -> bool {
    let mut rig = p1_node(0).await;
    let peer = member(&mut rig);
    let up = vote(&rig, 2, 2, 1, BLOCK, Some(tc(&rig, 4)));
    arrives(&mut rig, peer, up).await;
    assert_eq!(rig.svc.engine.current_view(), 5);
    rig.svc.engine.on_timeout().expect("own");
    if at_the_lock {
        let locks = timeout(&rig, 3, 3, 5, qc(&rig, 3, BLOCK));
        arrives(&mut rig, peer, locks).await;
        assert_eq!(rig.svc.engine.locked_qc().view, 3);
    }
    if altered_first {
        let altered = timeout(&rig, 1, 1, 2, qc(&rig, 3, BLOCK));
        arrives(&mut rig, peer, altered).await;
    }
    let up = vote(&rig, 2, 2, 1, BLOCK, Some(tc(&rig, 7)));
    arrives(&mut rig, peer, up).await;
    assert_eq!(rig.svc.engine.current_view(), 8);
    rig.svc.engine.on_timeout().expect("own");
    while rig.svc.next_output().is_some() {}
    let genuine = timeout(&rig, 1, 1, 2, genesis_qc());
    arrives(&mut rig, peer, genuine).await;
    std::iter::from_fn(|| rig.svc.next_output())
        .any(|o| matches!(o, EngineOutput::SendToValidator(1, ConsensusMessage::Timeout(_))))
}

#[tokio::test]
async fn a_member_behind_is_answered() { assert!(answered(false, false).await && answered(false, true).await); }

#[tokio::test]
async fn a_member_behind_is_answered_after_an_altered_copy() {
    for at_the_lock in [false, true] {
        assert!(answered(true, at_the_lock).await, "no answer; at the lock: {at_the_lock}");
    }
}

#[tokio::test]
async fn a_far_request_gives_its_place_back() {
    let (mut stranger, mut rig) = {
        set_profile1(true);
        let (keys, set) = keys(4);
        let a = node_in(&keys, &set, 0, None).await;
        let b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
        set_profile1(false);
        (b, a)
    };
    let peer = *stranger.svc.transport.local_peer_id();
    let to = *rig.svc.transport.local_peer_id();
    pump_all(&mut [&mut stranger, &mut rig], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0)).await;
    let none = Rate { burst: 0.5, per_sec: 0.0001 };
    rig.svc.checks = Checks::with_limits(Limits { queue: 100, member: none, stranger: none, ..FEW });
    for view in [1000, 1001] {
        let message = timeout(&stranger, 2, 2, view, genesis_qc());
        stranger.svc.send_consensus_msg(&message, &[to]);
    }
    pump_all(&mut [&mut stranger, &mut rig], |rigs| rigs[1].svc.checks.requests == 2).await;
    rig.svc.forget_checks_of(&peer);
    assert_eq!(rig.svc.checks.requests, 0, "places held by nobody");
}

#[tokio::test]
async fn a_progress_vote_is_no_vote_on_profile_1() {
    use n42_h2_consensus::protocol::quorum::ConsensusSigningProfile;
    let mut rig = p1_node(0).await;
    rig.svc.engine.set_vote_rules(n42_h2_consensus::VoteRules::PROFILE1);
    let peer = member(&mut rig);
    let progress = ConsensusSigningProfile::H2V4(ID).progress_vote_message(1, BLOCK);
    let signature = rig.keys[1].sign_h2_v4(&progress);
    let odd = envelope(H2Message::Vote(H2Vote { view: 1, block_hash: BLOCK, voter: 1, signature, high_tc: None }));
    arrives(&mut rig, peer, odd.clone()).await;
    let real = vote(&rig, 1, 1, 1, BLOCK, None);
    arrives(&mut rig, peer, real.clone()).await;
    assert!(rig.svc.checks.ledger.was_given(&id_of(&real)), "the true vote never reached the engine");
}

/// Two hundred results are back: one call settles thirty-two and leaves the
/// rest for the next, so the node's own events get their turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_drain_of_checks_is_bounded() {
    set_profile1(true);
    let (keys, set) = keys(11);
    let mut rig = node_in(&keys, &set, 0, None).await;
    set_profile1(false);
    rig.svc.checks.at_once = 1_000;
    let peers: Vec<_> = (0..4).map(|_| member(&mut rig)).collect();
    for (n, message) in true_messages(&rig, 200).into_iter().enumerate() {
        rig.svc.message_arrived(peers[n % peers.len()], Road::Direct, message);
    }
    let back = |rig: &Rig| rig.svc.checks.back.1.len();
    let end = std::time::Instant::now() + Duration::from_secs(30);
    while back(&rig) < 200 {
        assert!(std::time::Instant::now() < end, "{} of 200 are back", back(&rig));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    rig.svc.drain_checks();
    assert_eq!(back(&rig), 200 - 32);
    settle(&mut rig).await;
    assert_eq!(back(&rig), 0);
}

/// A TC of a view long over leads on by its high QC when that one is ahead; a
/// false one beside a true message still costs who brought it.
#[tokio::test]
async fn an_old_tc_with_a_high_qc_ahead_leads_on() {
    let mut rig = p1_node(0).await;
    let peer = member(&mut rig);
    let beside = |rig: &Rig, sender: u32, view: u64, high_tc| {
        let mut message = timeout(rig, sender, sender as usize, view, genesis_qc());
        if let H2Message::Timeout(timeout) = &mut message.message {
            timeout.high_tc = Some(high_tc);
        }
        message
    };
    let first = beside(&rig, 1, 10, tc(&rig, 9));
    arrives(&mut rig, peer, first).await;
    assert_eq!(rig.svc.engine.current_view(), 10);

    let mut old = tc(&rig, 5);
    old.high_qc = qc(&rig, 30, BLOCK);
    let mut forged = old.clone();
    forged.high_qc.block_hash = B256::repeat_byte(0xee);
    let message = beside(&rig, 2, 11, forged);
    arrives(&mut rig, peer, message).await;
    assert_eq!((rig.svc.engine.current_view(), rig.svc.checks.totals.charged), (10, 1));

    let message = beside(&rig, 2, 12, old);
    arrives(&mut rig, peer, message).await;
    assert_eq!((rig.svc.engine.current_view(), rig.svc.engine.locked_qc().view), (31, 30));
    assert_eq!(rig.svc.checks.totals.charged, 1);
}

/// A TC beside a known message whose view and high QC both lead nowhere is not
/// checked at all; one whose high QC is ahead is.
#[tokio::test]
async fn a_tc_that_leads_nowhere_costs_no_check() {
    let mut rig = p1_node(0).await;
    let peer = member(&mut rig);
    let ahead = tc(&rig, 9);
    let mut message = timeout(&rig, 1, 1, 10, genesis_qc());
    let beside = |message: &mut H2V4Envelope, high_tc| {
        if let H2Message::Timeout(timeout) = &mut message.message {
            timeout.high_tc = high_tc;
        }
        message.clone()
    };
    let first = beside(&mut message, Some(ahead));
    arrives(&mut rig, peer, first).await;
    let checked = rig.svc.checks.totals.checked;
    assert_eq!((rig.svc.engine.current_view(), checked), (10, 1));

    // The highest high QC that is not ahead: 9 leads to view 10, where it is.
    let mut old = tc(&rig, 5);
    old.high_qc = qc(&rig, 9, BLOCK);
    old.high_qc.block_hash = B256::repeat_byte(0xee);
    let engines = wire_bridge::tc_to_engine(&old, 4).expect("well formed");
    assert!(rig.svc.engine.high_tc_check(&engines).is_none());
    let copy = beside(&mut message, Some(old.clone()));
    arrives(&mut rig, peer, copy).await;
    assert_eq!((rig.svc.checks.totals.checked, rig.svc.checks.totals.charged), (checked, 0));

    old.high_qc = qc(&rig, 10, BLOCK);
    old.high_qc.block_hash = B256::repeat_byte(0xee);
    let copy = beside(&mut message, Some(old));
    arrives(&mut rig, peer, copy).await;
    assert_eq!((rig.svc.checks.totals.checked, rig.svc.checks.totals.charged), (checked + 1, 1));
    assert_eq!((rig.svc.engine.current_view(), rig.svc.engine.locked_qc().view), (10, 0));
}

/// True messages of views long over cost the connection that brings them; a
/// member that is a few views behind costs nobody anything.
#[tokio::test]
async fn old_true_messages_are_paid_for() {
    let mut rig = p1_node(0).await;
    let (peer, relay) = (PeerId::random(), PeerId::random());
    let ahead = timeout(&rig, 3, 3, 200, qc(&rig, 199, BLOCK));
    arrives(&mut rig, relay, ahead).await;
    assert_eq!(rig.svc.engine.current_view(), 200);
    let full = Limits::default().stranger.burst;
    let behind = timeout(&rig, 1, 1, 195, genesis_qc());
    arrives(&mut rig, relay, behind).await;
    assert_eq!(rig.svc.checks.queue.state_of(&relay).1, full);
    for view in 1..=5 {
        let old = timeout(&rig, 1, 1, view, genesis_qc());
        arrives(&mut rig, peer, old).await;
    }
    let left = rig.svc.checks.queue.state_of(&peer).1;
    assert!(left < full - 3.0, "{left}");
}

/// The record of gossiped Timeouts keeps the last views only, whatever comes
/// late.
#[test]
fn the_record_of_gossiped_timeouts_is_bounded() {
    let signature = BlsSecretKey::from_bytes(&[7; 32]).expect("key").sign(b"any");
    let of = |view: u64| {
        H2Message::Timeout(H2Timeout { view, high_qc: NO_QC, sender: 1, signature: signature.clone(), high_tc: None })
    };
    let mut record = GossipedTimeouts::default();
    for view in 1..=1_000 {
        record.note(&of(view));
    }
    let kept = GOSSIPED_TIMEOUT_VIEWS as usize + 1;
    assert_eq!(record.seen.len(), kept);
    for view in 1..=900 {
        record.note(&of(view));
    }
    assert_eq!(record.seen.len(), kept, "old views are not taken back in");
    assert!(record.contains(1_000, 1) && record.contains(1_000 - GOSSIPED_TIMEOUT_VIEWS, 1) && !record.contains(900, 1));
}

/// A report of this node's own import is looked at in the middle of a long
/// drain of network events, and not only behind it.
#[tokio::test]
async fn own_reports_are_taken_between_drained_events() {
    let mut rig = p1_node(0).await;
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    rig.svc.own_imports = Some(rx);
    let mut events = Vec::new();
    for (queued, taken) in [(OWN_REPORTS_EVERY - 1, false), (OWN_REPORTS_EVERY + 1, true)] {
        // Whatever the start of the transport itself has to say goes first.
        while within(rig.svc.drain_transport(&mut events)).await.expect("drained") > 0 {}
        tx.send(B256::repeat_byte(0x77)).expect("open");
        for _ in 0..queued {
            rig.svc.transport.queue_event_for_tests(TransportEvent::Rejected { from: None, reason: "test".to_owned() });
        }
        within(rig.svc.drain_transport(&mut events)).await.expect("drained");
        assert_eq!(rig.svc.own_imports.as_ref().is_some_and(|rx| rx.is_empty()), taken, "{queued} events");
        within(rig.svc.drain_own_reports(&mut events)).await.expect("drained");
    }
}

/// A paused peer goes and comes back: it is heard again. A connection made
/// while it is on gossipsub's blacklist would stay deaf for good.
#[tokio::test]
async fn a_pause_ends_with_the_connection() {
    set_profile1(true);
    let (keys, set) = keys(4);
    let mut a = node_in(&keys, &set, 0, None).await;
    let mut b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
    set_profile1(false);
    let a_id = *a.svc.transport.local_peer_id();
    pump_all(&mut [&mut a, &mut b], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0)).await;
    b.svc.transport.pause(a_id);
    b.svc.transport.disconnect(a_id);
    pump_all(&mut [&mut a, &mut b], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() == 0)).await;
    if b.svc.transport.connected_peer_ids().is_empty() {
        b.svc.transport.dial(a.addr.clone()).expect("dialled");
    }
    pump_all(&mut [&mut a, &mut b], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0)).await;
    let own = timeout(&a, 0, 0, 1, genesis_qc());
    a.svc.transport.publish(&own).expect("published");
    pump_all(&mut [&mut a, &mut b], |rigs| rigs[1].svc.checks.ledger.holds_block(&timeout_of(0, 1), &B256::ZERO)).await;
}

/// Member `view % 4`'s proposal of [`OF_COPIES`].
pub(super) fn proposal(rig: &Rig, view: u64, justify_qc: H2QuorumCertificate, prepare_qc: Option<H2QuorumCertificate>) -> H2V4Envelope {
    let proposer = (view % 4) as u32;
    let message = n42_h2_wire::h2_v4::proposal_signing_message(ID, view, OF_COPIES, B256::ZERO);
    let signature = rig.keys[proposer as usize].sign_h2_v4(&message);
    envelope(H2Message::Proposal(n42_h2_wire::h2_wire::H2Proposal {
        view,
        block_hash: OF_COPIES,
        justify_qc,
        proposer,
        signature,
        prepare_qc,
        tx_root_hash: B256::ZERO,
    }))
}

/// The NewView of this member, which leads `view`.
pub(super) fn own_new_view(rig: &Rig, view: u64) -> H2V4Envelope {
    assert_eq!(view % 4, 0);
    let signers: Vec<_> = (1..4).map(|i: usize| rig.keys[i].sign_h2_v4(&n42_h2_wire::h2_v4::timeout_signing_message(ID, view - 1))).collect();
    let aggregate = n42_h2_primitives::bls::AggregateSignature::aggregate(&signers.iter().collect::<Vec<_>>()).expect("aggregate");
    let tc = H2TimeoutCertificate {
        view: view - 1,
        aggregate_signature: aggregate.to_bytes().to_vec(),
        signers_bitmap: vec![4, 0, 0b1110],
        high_qc: genesis_qc(),
    };
    new_view(rig, view, tc)
}

pub(super) fn new_view(rig: &Rig, view: u64, timeout_certificate: H2TimeoutCertificate) -> H2V4Envelope {
    let leader = (view % 4) as u32;
    let signature = rig.keys[leader as usize].sign_h2_v4(&n42_h2_wire::h2_v4::new_view_signing_message(ID, view));
    envelope(H2Message::NewView(n42_h2_wire::h2_wire::H2NewView { view, timeout_certificate, leader, signature }))
}

const OF_COPIES: B256 = B256::repeat_byte(0x53);

/// The node in view 5, its lock at view 2.
async fn in_view_5() -> (Rig, PeerId) {
    let mut rig = p1_node(0).await;
    let peer = member(&mut rig);
    let lock = timeout(&rig, 3, 3, 2, qc(&rig, 2, BLOCK));
    arrives(&mut rig, peer, lock).await;
    let up = vote(&rig, 2, 2, 3, BLOCK, Some(tc(&rig, 4)));
    arrives(&mut rig, peer, up).await;
    assert_eq!((rig.svc.engine.current_view(), rig.svc.engine.locked_qc().view), (5, 2));
    (rig, peer)
}

/// What each kind carries: a message of it with the QC `high` inside.
fn with_qc(rig: &Rig, kind: H2MessageKind, high: H2QuorumCertificate) -> H2V4Envelope {
    match kind {
        H2MessageKind::Proposal => proposal(rig, 5, high, None),
        H2MessageKind::NewView => new_view(rig, 6, H2TimeoutCertificate { high_qc: high, ..tc(rig, 5) }),
        _ => timeout(rig, 1, 1, 5, high),
    }
}

const WITH_A_QC: [H2MessageKind; 3] = [H2MessageKind::Timeout, H2MessageKind::NewView, H2MessageKind::Proposal];

pub(super) fn by_gossip(rig: &mut Rig, peer: PeerId, envelope: H2V4Envelope) {
    let delivery = n42_h2_net::GossipDelivery::for_tests(peer);
    rig.svc.message_arrived(peer, Road::Gossip(delivery), envelope);
}

/// Four altered copies and the genuine message are in their checks at the
/// same moment. No place is taken before a verdict: the genuine one is used
/// and sent on, the others are not.
#[tokio::test]
async fn four_altered_copies_in_their_checks_take_no_place() {
    for kind in WITH_A_QC {
        let (mut rig, _) = in_view_5().await;
        rig.svc.checks.at_once = 100;
        let (relay, honest) = (member(&mut rig), member(&mut rig));
        // A true aggregate, under other blocks' names.
        let altered: Vec<_> = (1..=4u8)
            .map(|n| with_qc(&rig, kind, H2QuorumCertificate { block_hash: B256::repeat_byte(n), ..qc(&rig, 4, BLOCK) }))
            .collect();
        let genuine = with_qc(&rig, kind, qc(&rig, 4, BLOCK));
        for copy in &altered {
            by_gossip(&mut rig, relay, copy.clone());
        }
        by_gossip(&mut rig, honest, genuine.clone());
        assert_eq!(rig.svc.checks.under_way.len(), 5, "{kind:?}: all at once");
        settle(&mut rig).await;
        for copy in &altered {
            assert_eq!(rig.svc.checks.ledger.verdict(&id_of(copy)), Some(false), "{kind:?}");
        }
        assert!(rig.svc.checks.ledger.was_sent_on(&id_of(&genuine)), "{kind:?}");
        assert_eq!(rig.svc.engine.locked_qc().view, 4, "{kind:?}: and used");
    }
}

/// The same of a vote, whose copies differ in the TC beside them: they are one
/// message to the checks. The false TCs are dropped, the clean copy goes on.
#[tokio::test]
async fn four_votes_beside_false_tcs_do_not_hold_the_genuine_one_back() {
    let (mut rig, _) = in_view_5().await;
    let (relay, honest) = (member(&mut rig), member(&mut rig));
    for view in 11..15 {
        let copy = vote(&rig, 3, 3, 5, BLOCK, Some(H2TimeoutCertificate { view, ..tc(&rig, 10) }));
        by_gossip(&mut rig, relay, copy);
    }
    let genuine = vote(&rig, 3, 3, 5, BLOCK, None);
    by_gossip(&mut rig, honest, genuine.clone());
    assert_eq!(rig.svc.checks.under_way.len(), 1);
    settle(&mut rig).await;
    assert!(rig.svc.checks.ledger.was_sent_on(&id_of(&genuine)));
    assert_eq!(rig.svc.engine.current_view(), 5);
}

/// An altered copy whose QC is the very lock of this node, then the genuine
/// one: used, and sent on.
#[tokio::test]
async fn a_copy_at_the_lock_does_not_stand_for_the_genuine_one() {
    for kind in WITH_A_QC {
        let (mut rig, peer) = in_view_5().await;
        let altered = with_qc(&rig, kind, qc(&rig, 2, BLOCK));
        by_gossip(&mut rig, peer, altered);
        settle(&mut rig).await;
        assert_eq!(rig.svc.engine.locked_qc().view, 2, "{kind:?}");
        let genuine = with_qc(&rig, kind, qc(&rig, 4, BLOCK));
        by_gossip(&mut rig, peer, genuine.clone());
        settle(&mut rig).await;
        assert!(rig.svc.checks.ledger.was_sent_on(&id_of(&genuine)), "{kind:?}");
        assert_eq!(rig.svc.engine.locked_qc().view, 4, "{kind:?}");
    }
}

/// A copy with a higher certificate comes directly and is used, but not sent
/// on by that road. The genuine message by gossip after it is, once.
#[tokio::test]
async fn a_direct_copy_first_does_not_keep_the_gossiped_one_from_going_on() {
    for kind in WITH_A_QC {
        let (mut rig, peer) = in_view_5().await;
        let (altered, genuine) = match kind {
            // The same justify; what is higher is the PrepareQC beside it.
            H2MessageKind::Proposal => {
                let justify = qc(&rig, 2, BLOCK);
                let beside = Some(qc(&rig, 4, BLOCK));
                (proposal(&rig, 5, justify.clone(), beside), proposal(&rig, 5, justify, None))
            }
            _ => (with_qc(&rig, kind, qc(&rig, 4, BLOCK)), with_qc(&rig, kind, qc(&rig, 2, BLOCK))),
        };
        arrives(&mut rig, peer, altered.clone()).await;
        assert_eq!(rig.svc.checks.ledger.verdict(&id_of(&altered)), Some(true), "{kind:?}");
        by_gossip(&mut rig, peer, genuine.clone());
        settle(&mut rig).await;
        let ledger = &rig.svc.checks.ledger;
        assert!(ledger.was_sent_on(&id_of(&genuine)) && !ledger.was_sent_on(&id_of(&altered)), "{kind:?}");
        // The altered one by gossip now: it says more than what went on, but
        // of a proposal the justify is the measure, and that one went.
        by_gossip(&mut rig, peer, altered.clone());
        settle(&mut rig).await;
        assert_eq!(rig.svc.checks.ledger.was_sent_on(&id_of(&altered)), kind != H2MessageKind::Proposal, "{kind:?}");
    }
    // The genuine bytes themselves by both roads.
    let (mut rig, peer) = in_view_5().await;
    let genuine = vote(&rig, 3, 3, 5, BLOCK, None);
    arrives(&mut rig, peer, genuine.clone()).await;
    assert!(!rig.svc.checks.ledger.was_sent_on(&id_of(&genuine)));
    by_gossip(&mut rig, peer, genuine.clone());
    settle(&mut rig).await;
    assert!(rig.svc.checks.ledger.was_sent_on(&id_of(&genuine)));
}

/// A TC that cannot be read beside a true Timeout, whether it would lead
/// ahead or nowhere: the Timeout is used, and neither sent on nor noted so.
/// A sound one that leads nowhere here does no harm.
#[tokio::test]
async fn a_malformed_tc_is_dropped_and_its_copy_not_sent_on() {
    for view in [3, 8] {
        let (mut rig, peer) = in_view_5().await;
        let sound = tc(&rig, view);
        let beside = |rig: &Rig, high_tc| {
            let mut copy = timeout(rig, 1, 1, 5, genesis_qc());
            if let H2Message::Timeout(timeout) = &mut copy.message {
                timeout.high_tc = Some(high_tc);
            }
            copy
        };
        let genuine = timeout(&rig, 1, 1, 5, genesis_qc());
        let id = id_of(&genuine);
        for malformed in [
            H2TimeoutCertificate { signers_bitmap: vec![9, 0, 0b1110, 0], ..sound.clone() },
            H2TimeoutCertificate { aggregate_signature: vec![0xff; 96], ..sound.clone() },
        ] {
            let copy = beside(&rig, malformed);
            by_gossip(&mut rig, peer, copy);
            settle(&mut rig).await;
            assert_eq!(rig.svc.checks.ledger.verdict(&id), Some(true), "TC of view {view}: the Timeout is used");
            assert!(!rig.svc.checks.ledger.was_sent_on(&id), "TC of view {view}");
            assert!(!rig.svc.gossiped_timeouts.contains(5, 1), "TC of view {view}");
            assert_eq!(rig.svc.engine.current_view(), 5);
        }
        let copy = if view < 5 { beside(&rig, sound) } else { genuine };
        by_gossip(&mut rig, peer, copy);
        settle(&mut rig).await;
        assert!(rig.svc.checks.ledger.was_sent_on(&id) && rig.svc.gossiped_timeouts.contains(5, 1), "TC of view {view}");
    }
}

/// The fourth higher copy of a Timeout and of a `NewView` is not sent on any
/// more, but the engine gets it and locks on what it carries.
#[tokio::test]
async fn a_fourth_higher_copy_still_reaches_the_engine() {
    for kind in [H2MessageKind::Timeout, H2MessageKind::NewView] {
        let mut rig = p1_node(0).await;
        let peer = member(&mut rig);
        let up = vote(&rig, 2, 2, 3, BLOCK, Some(tc(&rig, 4)));
        arrives(&mut rig, peer, up).await;
        for view in 1..=4 {
            let copy = with_qc(&rig, kind, qc(&rig, view, BLOCK));
            by_gossip(&mut rig, peer, copy.clone());
            settle(&mut rig).await;
            assert_eq!(rig.svc.checks.ledger.was_sent_on(&id_of(&copy)), view < 4, "{kind:?}, copy {view}");
            assert_eq!(rig.svc.engine.locked_qc().view, view, "{kind:?}, copy {view}");
        }
    }
}

/// `a`'s connection to `b` ends and comes back while `b`'s service reads
/// nothing: what `b`'s transport had to say meanwhile.
async fn back_before_it_was_read(a: &mut Rig, b: &mut Rig) -> Vec<TransportEvent> {
    b.svc.transport.disconnect(*a.svc.transport.local_peer_id());
    let mut unread = Vec::new();
    let end = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        assert!(std::time::Instant::now() < end, "no reconnect: {unread:?}");
        read_ahead(a, b, &mut unread).await;
        let gone = unread.iter().any(|event| matches!(event, TransportEvent::PeerDisconnected(_)));
        if gone && b.svc.transport.connected_peer_ids().is_empty() {
            let _ = b.svc.transport.dial(a.addr.clone());
        }
        if gone && b.svc.transport.mesh_size() > 0 && a.svc.transport.mesh_size() > 0 {
            return unread;
        }
    }
}

/// `a` runs, of `b` only the transport.
async fn read_ahead(a: &mut Rig, b: &mut Rig, unread: &mut Vec<TransportEvent>) {
    while let Ok(event) = tokio::time::timeout(Duration::from_millis(2), b.svc.transport.next_event()).await {
        unread.push(event.expect("open"));
    }
    while let Ok(event) = tokio::time::timeout(Duration::from_millis(2), a.svc.transport.next_event()).await {
        a.svc.handle_transport_event(event.expect("open")).expect("handled");
    }
}

/// Member 0 and member 1 in one mesh; member 1 allows three false messages
/// and gets `per_sec` back.
async fn two_and_three_units(per_sec: f64) -> (Rig, Rig) {
    set_profile1(true);
    let (keys, set) = keys(4);
    let mut a = node_in(&keys, &set, 0, None).await;
    let mut b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
    set_profile1(false);
    pump_all(&mut [&mut a, &mut b], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0)).await;
    let rate = Rate { burst: 3.0, per_sec };
    b.svc.checks = Checks::with_limits(Limits { member: rate, stranger: rate, ..FEW });
    b.svc.view_certs.add_member(*a.svc.transport.local_peer_id());
    (a, b)
}

/// Whether `b` gets member 0's Timeout by gossip within `time`.
async fn is_heard(a: &mut Rig, b: &mut Rig, time: Duration) -> bool {
    let own = timeout(a, 0, 0, 1, genesis_qc());
    a.svc.transport.publish(&own).expect("published");
    let until = std::time::Instant::now() + time;
    let heard = |b: &Rig| b.svc.checks.ledger.holds_block(&timeout_of(0, 1), &B256::ZERO);
    pump_all(&mut [&mut *a, &mut *b], |rigs| heard(rigs[1]) || std::time::Instant::now() > until).await;
    heard(b)
}

/// The peer is gone and back before the service reads that, and a check of
/// its older messages fails in between: the pause falls on the new connection
/// and ends when the debt is paid.
#[tokio::test]
async fn a_pause_that_falls_on_the_next_connection_ends() {
    let (mut a, mut b) = two_and_three_units(2.0).await;
    let a_id = *a.svc.transport.local_peer_id();
    let unread = back_before_it_was_read(&mut a, &mut b).await;
    for view in 10..13 {
        let forged = timeout(&a, 3, 0, view, genesis_qc());
        arrives(&mut b, a_id, forged).await;
    }
    assert!(b.svc.checks.queue.state_of(&a_id).1 < 1.0, "in debt");
    for event in unread {
        b.svc.handle_transport_event(event).expect("handled");
    }
    // The debt is paid within this.
    let until = std::time::Instant::now() + Duration::from_secs(3);
    pump_all(&mut [&mut a, &mut b], |_| std::time::Instant::now() > until).await;
    assert!(is_heard(&mut a, &mut b, Duration::from_secs(8)).await, "a is not heard any more");
}

/// The transport ends its pause with the connection by itself: the next one
/// is made before the service hears of anything, and one made while the peer
/// is on the blacklist would get no subscriptions.
#[tokio::test]
async fn a_pause_does_not_reach_a_connection_made_before_its_end_is_read() {
    let (mut a, mut b) = two_and_three_units(0.001).await;
    b.svc.transport.pause(*a.svc.transport.local_peer_id());
    for event in back_before_it_was_read(&mut a, &mut b).await {
        b.svc.handle_transport_event(event).expect("handled");
    }
    assert!(is_heard(&mut a, &mut b, Duration::from_secs(8)).await, "a is not heard any more");
}

/// What the new connection itself brought is read after the end of the old
/// one, so the pause it earned stays.
#[tokio::test]
async fn a_pause_earned_on_the_new_connection_stays() {
    let (mut a, mut b) = two_and_three_units(0.001).await;
    let a_id = *a.svc.transport.local_peer_id();
    let mut unread = back_before_it_was_read(&mut a, &mut b).await;
    for view in 10..13 {
        let forged = timeout(&a, 2, 3, view, genesis_qc());
        a.svc.transport.publish(&forged).expect("published");
    }
    let end = std::time::Instant::now() + Duration::from_secs(20);
    while unread.iter().filter(|event| matches!(event, TransportEvent::Held { .. })).count() < 3 {
        assert!(std::time::Instant::now() < end, "the forged ones did not come");
        read_ahead(&mut a, &mut b, &mut unread).await;
    }
    for event in unread {
        b.svc.handle_transport_event(event).expect("handled");
    }
    settle(&mut b).await;
    assert!(b.svc.checks.queue.state_of(&a_id).1 < 1.0, "in debt");
    assert!(!is_heard(&mut a, &mut b, Duration::from_secs(2)).await, "the pause was lifted");
}

/// A member's messages may fail their checks when it is gone already, and no
/// transport pauses a peer that is not there. Back, it is paused by its next.
#[tokio::test]
async fn a_debt_made_while_away_pauses_the_new_connection() {
    let (mut a, mut b) = two_and_three_units(0.001).await;
    let a_id = *a.svc.transport.local_peer_id();
    b.svc.transport.disconnect(a_id);
    pump_all(&mut [&mut a, &mut b], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() == 0)).await;
    assert!(b.svc.transport.connected_peer_ids().is_empty());
    for view in 10..13 {
        let forged = timeout(&a, 3, 0, view, genesis_qc());
        arrives(&mut b, a_id, forged).await;
    }
    b.svc.transport.dial(a.addr.clone()).expect("dialled");
    pump_all(&mut [&mut a, &mut b], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0)).await;
    let forged = timeout(&a, 2, 3, 20, genesis_qc());
    a.svc.transport.publish(&forged).expect("published");
    pump_all(&mut [&mut a, &mut b], |rigs| rigs[1].svc.checks.ledger.verdict(&id_of(&forged)) == Some(false)).await;
    assert!(!is_heard(&mut a, &mut b, Duration::from_secs(2)).await, "not paused");
}

/// A copy under another signature does not set off the passing-on of the
/// member's Timeout, whose own repeat would then have to wait.
#[tokio::test]
async fn a_forged_copy_does_not_use_up_the_thirty_seconds() {
    set_profile1(true);
    let (keys, set) = keys(4);
    let mut b = node_in(&keys, &set, 1, None).await;
    let mut c = node_in(&keys, &set, 2, Some(b.addr.clone())).await;
    set_profile1(false);
    pump_all(&mut [&mut b, &mut c], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0)).await;
    let (a_id, x) = (PeerId::random(), PeerId::random());
    let own = timeout(&b, 0, 0, 1, genesis_qc());
    arrives(&mut b, a_id, own.clone()).await;
    let forged = timeout(&b, 0, 3, 1, genesis_qc());
    arrives(&mut b, x, forged).await;
    assert_eq!(b.svc.consensus_msgs.sent, 0, "a false signature set it off");
    arrives(&mut b, a_id, own).await;
    assert_eq!(b.svc.consensus_msgs.sent, 1, "the member's own repeat goes on at once");
}

/// A request a later one replaces in the far lane keeps its rate-limit entry:
/// ever higher views are decoded only as often as the limit allows.
#[tokio::test]
async fn replaced_far_requests_are_bounded_by_the_rate_limit() {
    let (mut stranger, mut rig) = {
        set_profile1(true);
        let (keys, set) = keys(4);
        let a = node_in(&keys, &set, 0, None).await;
        let b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
        set_profile1(false);
        (b, a)
    };
    let peer = *stranger.svc.transport.local_peer_id();
    let to = *rig.svc.transport.local_peer_id();
    pump_all(&mut [&mut stranger, &mut rig], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0)).await;
    let none = Rate { burst: 0.5, per_sec: 0.0001 };
    rig.svc.checks = Checks::with_limits(Limits { queue: 1000, member: none, stranger: none, ..FEW });
    let allowed = 4 * crate::consensus_msgs::PER_PEER_KEYS;
    let before = rig.svc.consensus_msgs.answered.iter().sum::<u64>();
    for n in 0..allowed + 8 {
        let message = timeout(&stranger, 2, 2, 1000 + n as u64, genesis_qc());
        stranger.svc.send_consensus_msg(&message, &[to]);
    }
    // All but the ones that wait are answered.
    pump_all(&mut [&mut stranger, &mut rig], |rigs| {
        let msgs = &rigs[1].svc.consensus_msgs;
        (msgs.answered.iter().sum::<u64>() - before) as usize + rigs[1].svc.checks.requests == allowed + 8
    })
    .await;
    assert_eq!(rig.svc.consensus_msgs.decoded, allowed as u64);
    // The ones that wait are given back with their connection.
    let waiting = rig.svc.checks.requests;
    assert!(waiting > 0);
    rig.svc.forget_checks_of(&peer);
    assert_eq!(rig.svc.consensus_msgs.rate_limit_entries(), allowed - waiting);
}

/// The target kept with a lost message is where the retry goes.
#[tokio::test]
async fn a_lost_message_goes_where_it_was_to_go() {
    let (mut a, _b) = two_and_three_units(0.001).await;
    a.svc.engine.on_timeout().expect("own");
    let mut events = Vec::new();
    within(a.svc.drain_outputs(&mut events)).await.expect("drained");
    let own = wire_bridge::to_engine(&timeout(&a, 0, 0, 1, genesis_qc()), 4).expect("engine");
    let sent = a.svc.consensus_msgs.sent;
    let long_ago = std::time::Instant::now().checked_sub(Duration::from_secs(60)).expect("up longer");
    a.svc.lost_publish.keep(own.clone(), DuplicateTimeout::Drop, long_ago);
    a.svc.flush_outbox(&mut events);
    assert_eq!(a.svc.consensus_msgs.sent, sent, "it was to go nowhere directly");
    assert_eq!(a.svc.lost_publish.len(), 1, "a duplicate still: kept");
    a.svc.lost_publish.clear();
    a.svc.lost_publish.keep(own, DuplicateTimeout::AllPeers, long_ago);
    a.svc.flush_outbox(&mut events);
    assert_eq!(a.svc.consensus_msgs.sent, sent + 1);
}

/// A true TC of another view beside the leader's true signature is not sent
/// on, and the true one after it is.
#[tokio::test]
async fn a_new_view_with_the_tc_of_another_view_is_refused() {
    let (mut rig, peer) = in_view_5().await;
    let odd = new_view(&rig, 6, tc(&rig, 3));
    by_gossip(&mut rig, peer, odd.clone());
    settle(&mut rig).await;
    assert_eq!(rig.svc.checks.ledger.verdict(&id_of(&odd)), Some(false));
    let real = new_view(&rig, 6, tc(&rig, 5));
    by_gossip(&mut rig, peer, real.clone());
    settle(&mut rig).await;
    assert!(rig.svc.checks.ledger.was_sent_on(&id_of(&real)));
}

/// A refused peer is not taken back before its time, and is heard after it.
#[tokio::test]
async fn a_refused_peer_stays_out_for_its_time_and_is_heard_after() {
    const TIME: Duration = Duration::from_secs(4);
    set_profile1(true);
    let (keys, set) = keys(4);
    let mut b = node_in(&keys, &set, 1, None).await;
    let mut a = node_in(&keys, &set, 0, Some(b.addr.clone())).await;
    set_profile1(false);
    let a_id = *a.svc.transport.local_peer_id();
    pump_all(&mut [&mut a, &mut b], |rigs| rigs.iter().all(|rig| rig.svc.transport.mesh_size() > 0)).await;
    let start = std::time::Instant::now();
    b.svc.transport.refuse_for(a_id, TIME);
    pump_all(&mut [&mut a, &mut b], |rigs| rigs[1].svc.transport.mesh_size() == 0).await;
    let mut back = None;
    while start.elapsed() < Duration::from_secs(25) && back.is_none() {
        if a.svc.transport.connected_peer_ids().is_empty() {
            let _ = a.svc.transport.dial(b.addr.clone());
        }
        let stop = std::time::Instant::now() + Duration::from_millis(500);
        pump_all(&mut [&mut a, &mut b], |_| std::time::Instant::now() > stop).await;
        if b.svc.transport.mesh_size() > 0 && a.svc.transport.mesh_size() > 0 {
            back = Some(start.elapsed());
        }
    }
    assert!(back.expect("comes back") >= TIME, "back after {back:?}");
    assert!(is_heard(&mut a, &mut b, Duration::from_secs(20)).await);
}

/// The operator's line comes once a minute, with nothing charged for true
/// messages and one for a false one.
#[tokio::test]
async fn the_operators_line_counts_what_was_charged() {
    let mut rig = p1_node(0).await;
    let now = std::time::Instant::now();
    assert!(rig.svc.report_checks(now), "at the start already");
    let peer = member(&mut rig);
    let real = timeout(&rig, 1, 1, 2, qc(&rig, 1, BLOCK));
    arrives(&mut rig, peer, real).await;
    assert_eq!(rig.svc.checks.totals.charged, 0);
    let forged = timeout(&rig, 2, 1, 2, genesis_qc());
    arrives(&mut rig, peer, forged.clone()).await;
    arrives(&mut rig, peer, forged).await;
    assert_eq!(rig.svc.checks.totals.charged, 1, "the second time it is known");
    assert!(!rig.svc.report_checks(now + Duration::from_secs(59)));
    assert!(rig.svc.report_checks(now + Duration::from_secs(60)));
}
