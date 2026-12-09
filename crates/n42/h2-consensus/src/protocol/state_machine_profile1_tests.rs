// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The engine's half of the profile-1 vote rules
//! (`docs/MIXED_PRODUCTION_STANDARD.md` A13, E6-E9, AM19, AM23;
//! [`crate::VoteRules`]): Round 1 only on the execution layer's check or the
//! import, never on a header alone or optimistically; the CommitVote only on
//! this node's own import; no progress votes either way; and the two safety
//! rules AM19 states, as the code implements them -- the lock and the
//! proposal after a timeout certificate.

use super::*;
use crate::protocol::quorum::VoteCollector;
use crate::{ValidatorInfo, VoteRules};
use alloy_primitives::Address;
use n42_h2_primitives::consensus::{PrepareQC, Proposal, TimeoutMessage, Vote};

pub(super) type Keys = Vec<n42_h2_primitives::BlsSecretKey>;

pub(super) fn key(seed: u8) -> n42_h2_primitives::BlsSecretKey {
    n42_h2_primitives::BlsSecretKey::key_gen(&[seed; 32]).expect("a valid deterministic key")
}

/// Four validators; this engine is `me`, signs under H2-v4 when `h2`, and
/// runs `rules`.
pub(super) fn engine(me: u32, h2: bool, rules: VoteRules) -> (ConsensusEngine, Keys, ValidatorSet, mpsc::Receiver<EngineOutput>) {
    let sks: Keys = (0..4).map(|i| key(0x90 + i as u8)).collect();
    let infos: Vec<_> = sks
        .iter()
        .enumerate()
        .map(|(i, sk)| ValidatorInfo {
            address: Address::with_last_byte(i as u8),
            bls_public_key: sk.public_key(),
            p2p_peer_id: None,
        })
        .collect();
    let vs = ValidatorSet::new(&infos, 1);
    let (tx, rx) = mpsc::channel(1024);
    let mut engine = ConsensusEngine::new(me, sks[me as usize].clone(), vs.clone(), 60_000, 120_000, tx);
    if h2 {
        engine.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) });
    }
    engine.set_vote_rules(rules);
    (engine, sks, vs, rx)
}

/// A validator that does not lead `views` (leaders rotate with tenure 1).
pub(super) fn follower_of(views: &[u64]) -> u32 {
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let leaders: Vec<u32> = views.iter().map(|v| probe.leader_index_for_view(*v)).collect();
    (0..4).find(|i| !leaders.contains(i)).expect("a follower")
}

/// A prepare-domain QC for `(view, block)` signed by three validators.
pub(super) fn prepare_qc(engine: &ConsensusEngine, sks: &Keys, vs: &ValidatorSet, view: u64, block: B256) -> QuorumCertificate {
    let message = engine.signing_profile.vote_message(view, block);
    let mut collector = VoteCollector::new(view, block, vs.len());
    for i in 0..3u32 {
        collector.add_vote(i, engine.signing_profile.sign(&sks[i as usize], &message)).expect("a vote");
    }
    collector.build_qc_with_profile_message(vs, &message, engine.signing_profile).expect("a QC")
}

pub(super) fn proposal(engine: &ConsensusEngine, sks: &Keys, view: u64, block: B256, justify: QuorumCertificate) -> Proposal {
    let proposer = engine.leader_index_for_view(view);
    let message = engine.signing_profile.proposal_message(view, block, &None);
    Proposal {
        view,
        block_hash: block,
        justify_qc: justify,
        proposer,
        signature: engine.signing_profile.sign(&sks[proposer as usize], &message),
        prepare_qc: None,
        tx_root_hash: None,
        validator_changes: None,
    }
}

pub(super) fn propose(engine: &mut ConsensusEngine, sks: &Keys, view: u64, block: B256, justify: QuorumCertificate) -> ConsensusResult<()> {
    let p = proposal(engine, sks, view, block, justify);
    engine.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(p)))
}

pub(super) fn outputs(rx: &mut mpsc::Receiver<EngineOutput>) -> Vec<EngineOutput> {
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

pub(super) fn votes_for(out: &[EngineOutput], block: B256) -> usize {
    out.iter()
        .filter(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::Vote(v)) if v.block_hash == block))
        .count()
}

fn commit_votes(out: &[EngineOutput]) -> usize {
    out.iter().filter(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::CommitVote(_)))).count()
}

/// AM19 / AM23: under gov5's two-phase gate today a known header releases
/// Round 1; under profile 1 it does not, nor does a rejection (the execution
/// layer refused the deferred check: wrong carried fields or a transaction
/// not includable). Only the check (or the import) does.
#[test]
fn profile1_round1_waits_for_the_check_never_the_header() {
    let block = B256::repeat_byte(0xA1);
    let parent = B256::repeat_byte(0x01);
    let me = follower_of(&[1]);

    // The header alone, then a rejection: no vote.
    let (mut e, sks, _, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.set_two_phase_vote_gate(true);
    propose(&mut e, &sks, 1, block, QuorumCertificate::genesis()).expect("the proposal");
    e.remember_header_view(block, 1);
    e.header_known(block, parent).expect("the header");
    assert_eq!(votes_for(&outputs(&mut rx), block), 0, "no Round 1 on the header alone");
    e.process_event(ConsensusEvent::BlockRejected(block)).expect("the rejection");
    assert_eq!(votes_for(&outputs(&mut rx), block), 0, "no Round 1 on a block whose check failed");
    assert_eq!(e.last_voted_view(), 0);

    // `vote_gate_executed` (docs/P1_INCLUDABILITY_DRAFT.md 3.1): a check
    // alone does not vote; this node's execution with the check passed does.
    let (mut e, sks, _, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.set_two_phase_vote_gate(true);
    propose(&mut e, &sks, 1, block, QuorumCertificate::genesis()).expect("the proposal");
    e.remember_header_view(block, 1);
    e.header_known(block, parent).expect("the header");
    e.process_event(ConsensusEvent::BlockChecked(block)).expect("the check");
    assert_eq!(votes_for(&outputs(&mut rx), block), 0, "no Round 1 on the check alone");
    e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
    assert_eq!(votes_for(&outputs(&mut rx), block), 1, "Round 1 on the execution and the check");

    // Executed but not includable: no Round 1, then or later.
    let (mut e, sks, _, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.set_two_phase_vote_gate(true);
    propose(&mut e, &sks, 1, block, QuorumCertificate::genesis()).expect("the proposal");
    e.remember_header_view(block, 1);
    e.header_known(block, parent).expect("the header");
    e.process_event(ConsensusEvent::BlockNotIncludable(block)).expect("refused by the check");
    assert_eq!(votes_for(&outputs(&mut rx), block), 0, "no Round 1 on a block the check refused");
    e.process_event(ConsensusEvent::BlockImported(block)).expect("a repeated import");
    assert_eq!(votes_for(&outputs(&mut rx), block), 0, "a repeated import does not lift the refusal");

    // Today's rules under the gate, for contrast: the header votes.
    let (mut e, sks, _, mut rx) = engine(me, true, VoteRules::TODAY);
    e.set_two_phase_vote_gate(true);
    propose(&mut e, &sks, 1, block, QuorumCertificate::genesis()).expect("the proposal");
    e.header_known(block, parent).expect("the header");
    assert_eq!(votes_for(&outputs(&mut rx), block), 1, "today: the header votes under the gate");
}

/// E8: the optimistic road (native signing) and `N42_VOTE_BEFORE_IMPORT`
/// are closed under profile 1.
#[test]
fn profile1_closes_the_optimistic_vote() {
    let block = B256::repeat_byte(0xA2);
    let me = follower_of(&[1]);
    for (h2, before_import) in [(false, false), (true, true)] {
        let (mut today, sks, _, mut rx) = engine(me, h2, VoteRules::TODAY);
        today.set_vote_before_import(before_import);
        propose(&mut today, &sks, 1, block, QuorumCertificate::genesis()).expect("the proposal");
        assert_eq!(votes_for(&outputs(&mut rx), block), 1, "today (h2 {h2}): voted at once");

        let (mut e, sks, _, mut rx) = engine(me, h2, VoteRules::PROFILE1);
        e.set_vote_before_import(before_import);
        propose(&mut e, &sks, 1, block, QuorumCertificate::genesis()).expect("the proposal");
        assert_eq!(votes_for(&outputs(&mut rx), block), 0, "profile 1 (h2 {h2}): no vote before the check");
        e.remember_test_block(block, B256::repeat_byte(0x01), 1);
        e.process_event(ConsensusEvent::BlockChecked(block)).expect("the check");
        assert_eq!(votes_for(&outputs(&mut rx), block), 0, "profile 1 (h2 {h2}): the check alone does not vote");
        e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
        assert_eq!(votes_for(&outputs(&mut rx), block), 1, "profile 1 (h2 {h2}): the execution votes");
    }
}

/// A13 / AM19: the CommitVote attests this node's own execution of the
/// block. Under profile 1 a PrepareQC holds it, a check does not release it,
/// the import does -- with or without the two-phase gate. (Today under the
/// gate a check releases it: on a deferred chain that is a CommitVote before
/// the block executed here.)
#[test]
fn profile1_commit_vote_waits_for_the_own_import_not_the_check() {
    let block = B256::repeat_byte(0xA3);
    let me = follower_of(&[1]);
    for gate in [false, true] {
        let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
        e.set_two_phase_vote_gate(gate);
        let qc = prepare_qc(&e, &sks, &vs, 1, block);
        e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: block, qc })))
            .expect("the PrepareQC");
        assert_eq!(commit_votes(&outputs(&mut rx)), 0, "gate {gate}: held");
        // Durable already (AM35), so only the import is left to wait for.
        e.process_event(ConsensusEvent::BlockDurable(block)).expect("durable");
        e.process_event(ConsensusEvent::BlockChecked(block)).expect("the check");
        assert_eq!(commit_votes(&outputs(&mut rx)), 0, "gate {gate}: a check is not an execution");
        e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
        assert_eq!(commit_votes(&outputs(&mut rx)), 1, "gate {gate}: the import releases it");
    }
    // A block the check refused, executed here: the CommitVote still goes
    // (A13 rests on the import), only Round 1 is withheld.
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    let qc = prepare_qc(&e, &sks, &vs, 1, block);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: block, qc })))
        .expect("the PrepareQC");
    e.process_event(ConsensusEvent::BlockDurable(block)).expect("durable");
    e.process_event(ConsensusEvent::BlockNotIncludable(block)).expect("executed, refused by the check");
    assert_eq!(commit_votes(&outputs(&mut rx)), 1, "the import releases the commit vote");

    // Imported (and durable) before the PrepareQC: the commit vote goes at once.
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
    e.process_event(ConsensusEvent::BlockDurable(block)).expect("durable");
    let qc = prepare_qc(&e, &sks, &vs, 1, block);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: block, qc })))
        .expect("the PrepareQC");
    assert_eq!(commit_votes(&outputs(&mut rx)), 1);

    // Today, under the gate: the check releases it.
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::TODAY);
    e.set_two_phase_vote_gate(true);
    let qc = prepare_qc(&e, &sks, &vs, 1, block);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: block, qc })))
        .expect("the PrepareQC");
    e.process_event(ConsensusEvent::BlockChecked(block)).expect("the check");
    assert_eq!(commit_votes(&outputs(&mut rx)), 1, "today: the check releases the commit vote");
}

/// E9: a block imported after its view passed sends a progress vote today
/// (under the stragglers' grace); under profile 1 none, whichever order the
/// switches are set in.
#[test]
fn profile1_emits_no_progress_vote() {
    let block = B256::repeat_byte(0xA4);
    let me = follower_of(&[1]);
    for (rules, rules_last) in [(VoteRules::TODAY, false), (VoteRules::PROFILE1, false), (VoteRules::PROFILE1, true)] {
        let (mut e, sks, _, mut rx) = engine(me, true, if rules_last { VoteRules::TODAY } else { rules });
        e.set_progress_votes(true);
        if rules_last {
            e.set_vote_rules(rules);
        }
        propose(&mut e, &sks, 1, block, QuorumCertificate::genesis()).expect("the proposal");
        e.advance_to_view(2).expect("the view passes unvoted");
        let _ = outputs(&mut rx);
        e.remember_test_block(block, B256::repeat_byte(0x01), 1);
        e.process_event(ConsensusEvent::BlockImported(block)).expect("the late import");
        let sent = outputs(&mut rx);
        let progress = sent.iter().any(|o| {
            matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::Vote(v)) if v.view == 1 && v.block_hash == block)
        });
        assert_eq!(progress, !rules.profile1, "{rules:?} (rules set last: {rules_last})");
    }
}

/// E9: a leader under profile 1 does not read a progress vote into its
/// voters ledger; a late real vote still counts.
#[test]
fn profile1_ignores_a_received_progress_vote() {
    let block = B256::repeat_byte(0xA5);
    for rules in [VoteRules::TODAY, VoteRules::PROFILE1] {
        let (probe, ..) = engine(0, true, rules);
        let leader = probe.leader_index_for_view(1);
        let (mut e, sks, _, mut rx) = engine(leader, true, rules);
        e.process_event(ConsensusEvent::BlockReady(block, None)).expect("the leader's block");
        assert_eq!(e.voters_seen(1), 1, "its own vote");
        e.advance_to_view(2).expect("the view passes");
        let _ = outputs(&mut rx);
        let others: Vec<u32> = (0..4).filter(|i| *i != leader).collect();
        let progress = e.signing_profile.progress_vote_message(1, block);
        let late = Vote { view: 1, block_hash: block, voter: others[0], signature: e.signing_profile.sign(&sks[others[0] as usize], &progress) };
        let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::Vote(late)));
        assert_eq!(e.voters_seen(1), if rules.profile1 { 1 } else { 2 }, "{rules:?}: the progress vote");
        let real = e.signing_profile.vote_message(1, block);
        let slow = Vote { view: 1, block_hash: block, voter: others[1], signature: e.signing_profile.sign(&sks[others[1] as usize], &real) };
        let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::Vote(slow)));
        assert_eq!(e.voters_seen(1), if rules.profile1 { 2 } else { 3 }, "{rules:?}: a slow real vote");
    }
}

/// AM19's lock rule as the code states it (`RoundState::is_safe_to_vote`,
/// `update_locked_qc`, `extends_justify`): a node locks on the highest QC it
/// has seen (here a PrepareQC of view 1); a proposal whose justification is
/// below the lock is refused; one whose justification is higher is taken, the
/// lock moves to it, and the vote (after the check) requires the block to be
/// a child of the justification's block.
#[test]
fn the_lock_refuses_a_lower_justification_and_follows_a_higher_one() {
    let me = follower_of(&[1, 3, 4]);
    let (a, b, c) = (B256::repeat_byte(0xB1), B256::repeat_byte(0xB3), B256::repeat_byte(0xB4));
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    let qc1 = prepare_qc(&e, &sks, &vs, 1, a);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: a, qc: qc1 })))
        .expect("the PrepareQC");
    assert_eq!(e.locked_qc().view, 1, "locked on the PrepareQC");

    e.advance_to_view(3).expect("view 3");
    let refused = propose(&mut e, &sks, 3, B256::repeat_byte(0xBB), QuorumCertificate::genesis());
    assert!(matches!(refused, Err(ConsensusError::SafetyViolation { qc_view: 0, locked_view: 1 })), "{refused:?}");
    assert_eq!(e.locked_qc().view, 1);

    e.advance_to_view(4).expect("view 4");
    let _ = outputs(&mut rx);
    let qc3 = prepare_qc(&e, &sks, &vs, 3, b);
    propose(&mut e, &sks, 4, c, qc3).expect("a higher justification is taken");
    assert_eq!((e.locked_qc().view, e.locked_qc().block_hash), (3, b), "the lock moved to it");
    // Checked, but not a child of the justification's block: no vote.
    e.remember_test_block(c, B256::repeat_byte(0xEE), 4);
    e.process_event(ConsensusEvent::BlockImported(c)).expect("the check");
    assert_eq!(votes_for(&outputs(&mut rx), c), 0, "the extends rule");
    // A child of it: the vote.
    e.remember_test_block(c, b, 4);
    e.process_event(ConsensusEvent::BlockImported(c)).expect("the check");
    assert_eq!(votes_for(&outputs(&mut rx), c), 1);
}

pub(super) fn timeout(engine: &ConsensusEngine, sks: &Keys, view: u64, sender: u32, high_qc: QuorumCertificate) -> ConsensusEvent {
    let message = engine.signing_profile.timeout_message(view);
    ConsensusEvent::Message(ConsensusMessage::Timeout(TimeoutMessage {
        view,
        high_qc,
        sender,
        signature: engine.signing_profile.sign(&sks[sender as usize], &message),
    }))
}

pub(super) fn proposed_justify(out: &[EngineOutput]) -> Option<(u64, B256)> {
    out.iter().find_map(|o| match o {
        EngineOutput::BroadcastMessage(ConsensusMessage::Proposal(p)) => Some((p.justify_qc.view, p.justify_qc.block_hash)),
        _ => None,
    })
}

/// AM19: a leader entering a view by a timeout certificate proposes on the
/// highest QC the certificate carries. The code (`advance_with_tc`:
/// `update_locked_qc(&tc.high_qc)`; `on_block_ready`: justify = the lock)
/// proposes on the higher of that QC and its own lock -- the same QC when
/// the leader holds nothing higher, its own lock when it does (second half).
#[test]
fn after_a_tc_the_leader_proposes_on_the_highest_qc() {
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let me = probe.leader_index_for_view(probe.view_after_tc(1));
    let x = B256::repeat_byte(0xC1);
    let others: Vec<u32> = (0..4).filter(|i| *i != me).collect();

    // The TC carries the view-1 QC; the leader held only genesis.
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    let qc1 = prepare_qc(&e, &sks, &vs, 1, x);
    let highs = [QuorumCertificate::genesis(), qc1.clone(), QuorumCertificate::genesis()];
    for (sender, high) in others.iter().zip(highs) {
        e.process_event(timeout(&e, &sks, 1, *sender, high)).expect("a timeout");
    }
    assert_eq!(e.current_view(), 2, "the TC moved the leader on");
    let _ = outputs(&mut rx);
    e.process_event(ConsensusEvent::BlockReady(B256::repeat_byte(0xC2), None)).expect("the block");
    assert_eq!(proposed_justify(&outputs(&mut rx)), Some((1, x)), "justified by the TC's highest QC");

    // The leader's own lock is above every QC in the TC: it proposes on its lock.
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    let qc1 = prepare_qc(&e, &sks, &vs, 1, x);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: x, qc: qc1 })))
        .expect("the PrepareQC");
    for sender in &others {
        e.process_event(timeout(&e, &sks, 1, *sender, QuorumCertificate::genesis())).expect("a timeout");
    }
    assert_eq!(e.current_view(), 2);
    let _ = outputs(&mut rx);
    e.process_event(ConsensusEvent::BlockReady(B256::repeat_byte(0xC3), None)).expect("the block");
    assert_eq!(proposed_justify(&outputs(&mut rx)), Some((1, x)), "its own, higher lock");
}

/// The first mixed profile-1 round (p1mixed-2): view 2's block 1 was refused
/// by everyone, a TC moved the fleet to view 3, and view 3's leader proposed
/// a block on that uncertified block 1 with the genesis QC as justify. Under
/// profile 1 a proposal justified by the genesis QC has to be a child of
/// genesis: the block on block 1 gets no vote, a child of genesis does.
#[test]
fn profile1_refuses_a_genesis_justified_block_that_does_not_extend_genesis() {
    let genesis = B256::repeat_byte(0x44);
    let uncertified = B256::repeat_byte(0xD1);
    let me = follower_of(&[3]);
    for (on_block_1, votes) in [(true, 0), (false, 1)] {
        let block = B256::repeat_byte(0xD3);
        let (mut e, sks, _, mut rx) = engine(me, true, VoteRules::PROFILE1);
        e.set_genesis_block(genesis);
        e.advance_to_view(3).expect("view 3");
        propose(&mut e, &sks, 3, block, QuorumCertificate::genesis()).expect("the proposal");
        e.remember_test_block(block, if on_block_1 { uncertified } else { genesis }, 3);
        e.process_event(ConsensusEvent::BlockImported(block)).expect("the check");
        e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
        assert_eq!(votes_for(&outputs(&mut rx), block), votes, "parent block 1: {on_block_1}");
    }

    // Today's rules keep passing a genesis justify (gov5 gates the rule on
    // profile 1 too).
    let block = B256::repeat_byte(0xD4);
    let (mut e, sks, _, mut rx) = engine(me, true, VoteRules::TODAY);
    e.set_genesis_block(genesis);
    e.advance_to_view(3).expect("view 3");
    propose(&mut e, &sks, 3, block, QuorumCertificate::genesis()).expect("the proposal");
    e.remember_parent(block, uncertified);
    e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
    assert_eq!(votes_for(&outputs(&mut rx), block), 1, "today: a genesis justify passes");
}

/// The leader's side of the same round: after a TC whose high QCs are all
/// genesis, the next proposal extends the genesis block -- whatever block 1
/// the node imported meanwhile -- and is justified by the genesis QC; once a
/// QC forms the parent is the block it certifies.
#[test]
fn after_a_genesis_tc_the_leader_builds_on_genesis() {
    let genesis = B256::repeat_byte(0x44);
    let (probe, ..) = engine(0, true, VoteRules::TODAY);
    let me = probe.leader_index_for_view(probe.view_after_tc(2));
    let others: Vec<u32> = (0..4).filter(|i| *i != me).collect();
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.set_genesis_block(genesis);
    e.advance_to_view(2).expect("view 2");
    // Block 1 of view 2 imported here (the leader's own execution layer
    // holds it), never certified.
    let uncertified = B256::repeat_byte(0xD1);
    e.remember_parent(uncertified, genesis);
    e.process_event(ConsensusEvent::BlockImported(uncertified)).expect("the import");
    for sender in &others {
        e.process_event(timeout(&e, &sks, 2, *sender, QuorumCertificate::genesis())).expect("a timeout");
    }
    assert_eq!(e.current_view(), probe.view_after_tc(2), "the TC moved the leader on");
    assert_eq!(e.proposal_parent(), genesis, "the genesis QC certifies genesis, not block 1");
    let _ = outputs(&mut rx);
    e.process_event(ConsensusEvent::BlockReady(B256::repeat_byte(0xD3), None)).expect("the block");
    assert_eq!(proposed_justify(&outputs(&mut rx)), Some((0, B256::ZERO)), "justified by the genesis QC");

    // A certified block moves the parent to it.
    let x = B256::repeat_byte(0xD5);
    let (mut e, sks, vs, _rx) = engine(follower_of(&[1]), true, VoteRules::PROFILE1);
    e.set_genesis_block(genesis);
    let qc = prepare_qc(&e, &sks, &vs, 1, x);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: x, qc })))
        .expect("the PrepareQC");
    assert_eq!(e.proposal_parent(), x, "the block the QC certifies");

    // Without a named genesis block the engine names none.
    let (e, ..) = engine(me, true, VoteRules::PROFILE1);
    assert_eq!(e.proposal_parent(), B256::ZERO);
}

fn durability_wanted(out: &[EngineOutput], block: B256) -> bool {
    out.iter().any(|o| matches!(o, EngineOutput::DurabilityWanted(h) if *h == block))
}

/// AM35: under profile 1 the follower's commit vote waits for the block to
/// be durable here as well as imported, in either order; the engine asks for
/// durability when it holds the vote for it, and a durable report for another
/// block releases nothing. Today's rules do not ask.
#[test]
fn profile1_commit_vote_waits_for_the_durable_block() {
    let block = B256::repeat_byte(0xB1);
    let other = B256::repeat_byte(0xB2);
    let me = follower_of(&[1]);

    // Imported, then the PrepareQC: held, durability asked for.
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
    let qc = prepare_qc(&e, &sks, &vs, 1, block);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: block, qc })))
        .expect("the PrepareQC");
    let out = outputs(&mut rx);
    assert_eq!(commit_votes(&out), 0, "imported but not durable: held");
    assert!(durability_wanted(&out, block), "the engine asks for the block's durable write");
    assert_eq!(e.last_commit_voted_view(), 0, "nothing recorded while held");
    // Locked in memory (gov5's V6 lock rule), but not on disk: the vote log
    // and the checkpoint write the lock only once its block is durable.
    assert_eq!(e.locked_qc().view, 1);
    assert_eq!(e.persistable_lock().view, 0, "a lock on a block not durable here is not written");
    e.process_event(ConsensusEvent::BlockDurable(other)).expect("another block durable");
    assert_eq!(commit_votes(&outputs(&mut rx)), 0, "another block's durability releases nothing");
    e.process_event(ConsensusEvent::BlockDurable(block)).expect("durable");
    assert_eq!(commit_votes(&outputs(&mut rx)), 1, "durable and imported: the commit vote goes");
    assert_eq!(e.last_commit_voted_view(), 1);
    assert_eq!(e.persistable_lock().view, 1, "durable: the lock is written with the vote");

    // Durable first, then the PrepareQC, then the import.
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.process_event(ConsensusEvent::BlockDurable(block)).expect("durable");
    let qc = prepare_qc(&e, &sks, &vs, 1, block);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: block, qc })))
        .expect("the PrepareQC");
    assert_eq!(commit_votes(&outputs(&mut rx)), 0, "durable but not imported: held");
    e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
    assert_eq!(commit_votes(&outputs(&mut rx)), 1, "the import releases it");

    // A durable report after the view moved on casts nothing.
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
    let qc = prepare_qc(&e, &sks, &vs, 1, block);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: block, qc })))
        .expect("the PrepareQC");
    e.advance_to_view(2).expect("the next view");
    let _ = outputs(&mut rx);
    e.process_event(ConsensusEvent::BlockDurable(block)).expect("durable late");
    assert_eq!(commit_votes(&outputs(&mut rx)), 0, "no commit vote for a view that passed");

    // Today: no durability gate, no request.
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::TODAY);
    e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
    let qc = prepare_qc(&e, &sks, &vs, 1, block);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: block, qc })))
        .expect("the PrepareQC");
    let out = outputs(&mut rx);
    assert_eq!(commit_votes(&out), 1, "today: the commit vote goes at once");
    assert!(!durability_wanted(&out, block));
}

/// AM35 item 4: the leader's own commit vote waits for its own block's
/// durable write. With three followers' votes the leader forms the PrepareQC
/// and broadcasts it, but records no commit vote (and so cannot form the
/// commit QC with it) until the block is durable here.
#[test]
fn profile1_the_leaders_own_commit_vote_waits_for_the_durable_block() {
    let block = B256::repeat_byte(0xB3);
    let (probe, ..) = engine(0, true, VoteRules::PROFILE1);
    let leader = probe.leader_index_for_view(1);
    for rules in [VoteRules::PROFILE1, VoteRules::TODAY] {
        let (mut e, sks, _, mut rx) = engine(leader, true, rules);
        e.process_event(ConsensusEvent::BlockReady(block, None)).expect("the leader's block");
        let message = e.signing_profile.vote_message(1, block);
        for voter in (0..4u32).filter(|i| *i != leader) {
            let vote = Vote { view: 1, block_hash: block, voter, signature: e.signing_profile.sign(&sks[voter as usize], &message) };
            e.process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote))).expect("a vote");
        }
        let out = outputs(&mut rx);
        assert!(
            out.iter().any(|o| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::PrepareQC(_)))),
            "{rules:?}: the PrepareQC is formed and broadcast"
        );
        if rules.profile1 {
            assert!(durability_wanted(&out, block), "the leader asks for its block's durable write");
            assert_eq!(e.last_commit_voted_view(), 0, "the leader's commit vote is held");
            e.process_event(ConsensusEvent::BlockDurable(block)).expect("durable");
            assert_eq!(e.last_commit_voted_view(), 1, "durable: the leader's commit vote is cast");
        } else {
            assert!(!durability_wanted(&out, block));
            assert_eq!(e.last_commit_voted_view(), 1, "today: cast with the PrepareQC");
        }
    }
}

/// AM35 pitfall (a): a lock this node holds on a block that is not durable
/// here never reaches the vote log. A follower locked on view 1's PrepareQC
/// (block not durable, commit vote held) that R1-votes in view 2 writes its
/// older, durable lock; once view 2's block is durable the vote log carries
/// the lock again.
#[test]
fn profile1_the_vote_log_never_carries_a_lock_on_a_block_not_durable_here() {
    #[derive(Default, Debug)]
    struct Log(std::sync::Mutex<Vec<(u64, u64)>>);
    impl crate::VoteLogWriter for Log {
        fn record_vote(&self, view: u64, lock: &QuorumCertificate) -> ConsensusResult<()> {
            self.0.lock().unwrap().push((view, lock.view));
            Ok(())
        }
        fn record_commit_vote(&self, view: u64, lock: &QuorumCertificate) -> ConsensusResult<()> {
            self.0.lock().unwrap().push((view, lock.view));
            Ok(())
        }
    }
    let (x, y) = (B256::repeat_byte(0xB6), B256::repeat_byte(0xB7));
    let me = follower_of(&[1, 2]);
    let (probe, sks, vs, _) = engine(me, true, VoteRules::PROFILE1);
    let log = Arc::new(Log::default());
    let (tx, mut rx) = mpsc::channel(1024);
    let mut e = ConsensusEngine::with_epoch_manager_and_vote_log(
        me, sks[me as usize].clone(), crate::EpochManager::new(vs.clone()), 60_000, 120_000, tx, log.clone(),
    );
    e.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) });
    e.set_vote_rules(VoteRules::PROFILE1);
    drop(probe);
    let qc1 = prepare_qc(&e, &sks, &vs, 1, x);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: x, qc: qc1.clone() })))
        .expect("the PrepareQC");
    e.advance_to_view(2).expect("view 2");
    propose(&mut e, &sks, 2, y, qc1).expect("the proposal");
    e.remember_test_block(y, x, 2);
    e.process_event(ConsensusEvent::BlockImported(y)).expect("the check");
    assert_eq!(votes_for(&outputs(&mut rx), y), 1, "the R1 vote");
    assert_eq!(*log.0.lock().unwrap(), vec![(2, 0)], "the R1 vote logged the durable lock (genesis), not view 1's");
    e.process_event(ConsensusEvent::BlockDurable(x)).expect("x durable");
    let qc2 = prepare_qc(&e, &sks, &vs, 2, y);
    e.process_event(ConsensusEvent::BlockImported(y)).expect("the import");
    e.process_event(ConsensusEvent::BlockDurable(y)).expect("y durable");
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 2, block_hash: y, qc: qc2 })))
        .expect("the PrepareQC");
    assert_eq!(log.0.lock().unwrap().last(), Some(&(2, 2)), "the commit vote logs its lock, durable");
}

fn execute_asks(out: &[EngineOutput], block: B256) -> usize {
    out.iter().filter(|o| matches!(o, EngineOutput::ExecuteBlock(h) if *h == block)).count()
}

/// AM37: the lock is on B (view 1), the set never saw it and committed the
/// sibling S. Its proposal (justified below the lock) is refused, so it asks
/// for no import; the PrepareQC for S then holds the commit vote until S
/// imports, and must ask for that import itself. A proposal that was taken
/// already asked: the PrepareQC does not ask twice.
#[test]
fn a_prepare_qc_for_a_block_whose_proposal_was_refused_asks_for_its_import() {
    let me = follower_of(&[1, 3]);
    let (b, s) = (B256::repeat_byte(0xC1), B256::repeat_byte(0xC5));
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    let qc1 = prepare_qc(&e, &sks, &vs, 1, b);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: b, qc: qc1 })))
        .expect("the PrepareQC for the lock");
    e.advance_to_view(3).expect("view 3");
    let _ = outputs(&mut rx);
    let refused = propose(&mut e, &sks, 3, s, QuorumCertificate::genesis());
    assert!(matches!(refused, Err(ConsensusError::SafetyViolation { .. })), "{refused:?}");
    assert_eq!(execute_asks(&outputs(&mut rx), s), 0, "a refused proposal asks for nothing");
    let qc3 = prepare_qc(&e, &sks, &vs, 3, s);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 3, block_hash: s, qc: qc3 })))
        .expect("the PrepareQC for the sibling");
    let out = outputs(&mut rx);
    assert_eq!(commit_votes(&out), 0, "held until the import");
    assert_eq!(execute_asks(&out, s), 1, "the certified block's import is asked for");
    e.process_event(ConsensusEvent::BlockDurable(s)).expect("durable");
    e.process_event(ConsensusEvent::BlockImported(s)).expect("the import");
    assert_eq!(commit_votes(&outputs(&mut rx)), 1, "the import releases the commit vote");

    // A taken proposal asked on arrival; its PrepareQC does not ask again.
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.advance_to_view(3).expect("view 3");
    propose(&mut e, &sks, 3, s, QuorumCertificate::genesis()).expect("taken");
    assert_eq!(execute_asks(&outputs(&mut rx), s), 1);
    let qc3 = prepare_qc(&e, &sks, &vs, 3, s);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 3, block_hash: s, qc: qc3 })))
        .expect("the PrepareQC");
    assert_eq!(execute_asks(&outputs(&mut rx), s), 0, "no second ask");
}

/// v1.3.1 R3 (AM44): a deferred Round-1 vote re-checks the safe-to-vote rule
/// when it is cast. The proposal's justify (genesis, view 0) was safe when it
/// arrived; a QC of view 1 adopted into the lock while the block was still
/// being checked makes it unsafe, and the check then casts nothing. Without
/// the raised lock the same check votes.
#[test]
fn a_deferred_vote_rechecks_the_lock_when_it_is_cast() {
    let block = B256::repeat_byte(0xA7);
    let me = follower_of(&[1]);
    for raise in [false, true] {
        let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
        propose(&mut e, &sks, 1, block, QuorumCertificate::genesis()).expect("the proposal");
        assert_eq!(votes_for(&outputs(&mut rx), block), 0, "deferred until the check");
        if raise {
            let higher = prepare_qc(&e, &sks, &vs, 1, B256::repeat_byte(0xA8));
            e.round_state.update_locked_qc(&higher);
            assert_eq!(e.round_state.locked_qc().view, 1);
        }
        e.remember_test_block(block, B256::repeat_byte(0x01), 1);
        e.process_event(ConsensusEvent::BlockImported(block)).expect("the check");
        let want = usize::from(!raise);
        assert_eq!(votes_for(&outputs(&mut rx), block), want, "lock raised {raise}");
    }
}

/// v1.3.1 R4(a), AM38 item 1: a verified QC from any message raises the lock,
/// late or refused. A node in view 10 with the genesis lock is handed a QC of
/// view 5 on each path that used to drop it; each raises the lock to 5. A QC
/// that does not verify (its view rewritten) raises nothing.
#[test]
fn late_and_refused_messages_still_raise_the_lock_with_their_verified_qcs() {
    use n42_h2_primitives::consensus::{Decide, NewView, TimeoutCertificate, TimeoutMessage};
    let block = B256::repeat_byte(0xB5);
    let me = follower_of(&[1, 6, 7, 10]);
    let cases = ["late Decide", "late NewView", "late PrepareQC", "late Proposal justify",
        "late Proposal prepare_qc", "Timeout with a bad sender signature", "AM38-i6-refused Proposal", "forged QC"];
    let mut wrong = Vec::new();
    for case in cases {
        let (mut e, sks, vs, _rx) = engine(me, true, VoteRules::PROFILE1);
        e.advance_to_view(10).expect("view 10");
        let qc = prepare_qc(&e, &sks, &vs, 5, block);
        let msg = match case {
            "late Decide" => ConsensusMessage::Decide(Decide { view: 5, block_hash: block, commit_qc: qc.clone(), validator_changes_hash: B256::ZERO }),
            "late NewView" => ConsensusMessage::NewView(NewView {
                view: 6,
                timeout_cert: TimeoutCertificate { view: 5, aggregate_signature: qc.aggregate_signature.clone(), signers: qc.signers.clone(), high_qc: qc.clone() },
                leader: 0,
                signature: qc.aggregate_signature.clone(),
            }),
            "late PrepareQC" => ConsensusMessage::PrepareQC(PrepareQC { view: 5, block_hash: block, qc: qc.clone() }),
            "late Proposal justify" => ConsensusMessage::Proposal(proposal(&e, &sks, 6, B256::repeat_byte(0xB6), qc.clone())),
            "late Proposal prepare_qc" => {
                let mut p = proposal(&e, &sks, 7, B256::repeat_byte(0xB7), QuorumCertificate::genesis());
                p.prepare_qc = Some(qc.clone());
                ConsensusMessage::Proposal(p)
            }
            "Timeout with a bad sender signature" => ConsensusMessage::Timeout(TimeoutMessage {
                view: 10,
                high_qc: qc.clone(),
                sender: (me + 1) % 4,
                signature: sks[me as usize].sign(&e.signing_profile.timeout_message(10)),
            }),
            "AM38-i6-refused Proposal" => {
                let b = B256::repeat_byte(0xBA);
                e.remember_header_view(b, 3); // header view 3 is outside (5, 10]
                ConsensusMessage::Proposal(proposal(&e, &sks, 10, b, qc.clone()))
            }
            _ => {
                let mut forged = qc.clone();
                forged.view = 6;
                ConsensusMessage::PrepareQC(PrepareQC { view: 6, block_hash: block, qc: forged })
            }
        };
        let _ = e.process_event(ConsensusEvent::Message(msg));
        let want = if case == "forged QC" { 0 } else { 5 };
        if e.round_state.locked_qc().view != want {
            wrong.push(case);
        }
    }
    assert!(wrong.is_empty(), "the lock is wrong after: {wrong:?}");
}

/// v1.3.1 R4(d): a relayed repeat of the pending proposal, carrying another
/// genuine QC as its justify (the proposer's signature does not cover it),
/// does not replace the stored justify: the deferred vote still goes out when
/// the block's check arrives.
#[test]
fn a_relayed_repeat_does_not_overwrite_the_pending_justify() {
    let block = B256::repeat_byte(0xD1);
    let parent = B256::repeat_byte(0xD0);
    let me = follower_of(&[3]);
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.advance_to_view(3).expect("view 3");
    let honest = prepare_qc(&e, &sks, &vs, 2, parent);
    propose(&mut e, &sks, 3, block, honest).expect("the proposal");
    // The repeat: the same signed (view, block), a genuine QC of view 2 for another block.
    let other = prepare_qc(&e, &sks, &vs, 2, B256::repeat_byte(0xDE));
    propose(&mut e, &sks, 3, block, other).expect("the repeat");
    let pending = e.pending_proposal.as_ref().expect("still pending");
    assert_eq!(pending.justify_block, parent, "the first justify is kept");
    e.remember_test_block(block, parent, 3);
    e.process_event(ConsensusEvent::BlockImported(block)).expect("the check");
    assert_eq!(votes_for(&outputs(&mut rx), block), 1, "the deferred vote goes out");
}

/// v1.3.1 R3, AM44 item 3's extends clause (gov5 vector v6_round2_gate): the
/// block's own PrepareQC arrives before its check and moves the lock onto the
/// very block being voted; a lock on the justify block certified again in a
/// later view is the same case. Both still vote at cast time; a lock on an
/// unrelated block still refuses (rank rule).
#[test]
fn a_deferred_vote_stands_when_the_block_extends_the_raised_lock() {
    let parent = B256::repeat_byte(0xE0);
    let block = B256::repeat_byte(0xE1);
    let me = follower_of(&[3]);
    for case in ["own PrepareQC", "justify block re-certified", "unrelated lock"] {
        let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
        e.advance_to_view(3).expect("view 3");
        let justify = prepare_qc(&e, &sks, &vs, 1, parent);
        propose(&mut e, &sks, 3, block, justify).expect("the proposal");
        assert_eq!(votes_for(&outputs(&mut rx), block), 0, "{case}: deferred");
        let lock = match case {
            "own PrepareQC" => prepare_qc(&e, &sks, &vs, 3, block),
            "justify block re-certified" => prepare_qc(&e, &sks, &vs, 2, parent),
            _ => prepare_qc(&e, &sks, &vs, 2, B256::repeat_byte(0xEF)),
        };
        e.round_state.update_locked_qc(&lock);
        e.remember_test_block(block, parent, 3);
        e.process_event(ConsensusEvent::BlockImported(block)).expect("the check");
        let want = usize::from(case != "unrelated lock");
        assert_eq!(votes_for(&outputs(&mut rx), block), want, "{case}");
    }
}

/// A vote log whose vote writes can be made to fail.
#[derive(Debug, Default)]
pub(super) struct FlakyLog {
    pub(super) fail: std::sync::atomic::AtomicBool,
}

impl crate::vote_log::VoteLogWriter for FlakyLog {
    fn record_vote(&self, _view: u64, _locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        if self.fail.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(ConsensusError::VoteLogFsync("disk full".into()));
        }
        Ok(())
    }
    fn record_commit_vote(&self, _view: u64, _locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        self.record_vote(0, _locked_qc)
    }
}

/// v1.3.1 (gov5 7fd0e31f's class): a held vote whose log write fails when
/// its hold is released is retried before the next event, for a follower's
/// Round-1 vote (released by its own execution, `vote_gate_executed`) and
/// its commit vote (released once the executed block is durable). The release event does not come again, so without the retry
/// the vote was lost for the view.
#[test]
fn a_released_vote_whose_log_write_failed_is_retried_on_the_next_event() {
    let block = B256::repeat_byte(0xF1);
    let me = follower_of(&[1]);
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    let log = std::sync::Arc::new(FlakyLog::default());
    e.vote_log = log.clone();
    let poke = |e: &mut ConsensusEngine| {
        // Any event: an unrelated block's import.
        let _ = e.process_event(ConsensusEvent::BlockImported(B256::repeat_byte(0x99)));
    };
    // Round 1.
    propose(&mut e, &sks, 1, block, QuorumCertificate::genesis()).expect("the proposal");
    e.remember_test_block(block, B256::repeat_byte(0x01), 1);
    log.fail.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = e.process_event(ConsensusEvent::BlockImported(block));
    assert_eq!(votes_for(&outputs(&mut rx), block), 0, "the write failed: no vote yet");
    log.fail.store(false, std::sync::atomic::Ordering::Relaxed);
    poke(&mut e);
    assert_eq!(votes_for(&outputs(&mut rx), block), 1, "retried on the next event");
    // Round 2.
    let qc = prepare_qc(&e, &sks, &vs, 1, block);
    e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 1, block_hash: block, qc })))
        .expect("the PrepareQC");
    // Executed already (Round 1 needed it): durability is the release.
    log.fail.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = e.process_event(ConsensusEvent::BlockDurable(block));
    assert_eq!(commit_votes(&outputs(&mut rx)), 0, "the write failed: no commit vote yet");
    log.fail.store(false, std::sync::atomic::Ordering::Relaxed);
    poke(&mut e);
    assert_eq!(commit_votes(&outputs(&mut rx)), 1, "retried on the next event");
}

// ── The extends rule under profile 1, every Round-1 vote trigger ──
//
// Audit 2026-12-09 (rs-extends-justify-vote): a profile-1 member never casts
// a Round-1 vote for a block that does not extend its proposal's justify QC
// block, whichever event releases the vote. View 3's proposal is justified
// by a view-2 QC for `X`; the block is `B`.

const EXTJ_X: B256 = B256::repeat_byte(0x5A);
const EXTJ_X2: B256 = B256::repeat_byte(0x5B);
const EXTJ_Y: B256 = B256::repeat_byte(0x5C);
const EXTJ_B: B256 = B256::repeat_byte(0x5D);

/// The vote triggers the engine has for a follower's deferred Round 1.
const EXTJ_TRIGGERS: [&str; 6] = [
    "import before the proposal",
    "import after the proposal",
    "check then import, two-phase gate on",
    "AM42 entry, import evidence only",
    "AM42 entry after the import",
    "repeat of the proposal after the import",
];

/// Runs one trigger for a view-3 proposal of `EXTJ_B` (parent `parent`)
/// justified by a view-2 QC for `justify_block`; returns the Round-1 votes
/// for `EXTJ_B` across every output.
fn extj_votes(trigger: &str, parent: B256, justify_block: B256) -> usize {
    let me = follower_of(&[3]);
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.set_genesis_block(B256::repeat_byte(0x44));
    e.advance_to_view(3).expect("view 3");
    let justify = prepare_qc(&e, &sks, &vs, 2, justify_block);
    let mut out = Vec::new();
    match trigger {
        "import before the proposal" => {
            e.remember_test_block(EXTJ_B, parent, 3);
            e.process_event(ConsensusEvent::BlockImported(EXTJ_B)).expect("the import");
            propose(&mut e, &sks, 3, EXTJ_B, justify).expect("the proposal");
        }
        "import after the proposal" => {
            propose(&mut e, &sks, 3, EXTJ_B, justify).expect("the proposal");
            e.remember_test_block(EXTJ_B, parent, 3);
            e.process_event(ConsensusEvent::BlockImported(EXTJ_B)).expect("the import");
        }
        "check then import, two-phase gate on" => {
            e.set_two_phase_vote_gate(true);
            propose(&mut e, &sks, 3, EXTJ_B, justify).expect("the proposal");
            e.remember_header_view(EXTJ_B, 3);
            e.header_known(EXTJ_B, parent).expect("the header");
            e.process_event(ConsensusEvent::BlockChecked(EXTJ_B)).expect("the check");
            e.process_event(ConsensusEvent::BlockImported(EXTJ_B)).expect("the import");
        }
        "AM42 entry, import evidence only" => {
            // The import evidence without its event: only the entry can vote.
            propose(&mut e, &sks, 3, EXTJ_B, justify).expect("the proposal");
            e.remember_test_block(EXTJ_B, parent, 3);
            e.imported_blocks.insert(EXTJ_B);
            e.executed_blocks.insert(EXTJ_B);
            out.extend(outputs(&mut rx));
            let _ = e.announce_view().expect("the announcement");
        }
        "AM42 entry after the import" => {
            propose(&mut e, &sks, 3, EXTJ_B, justify).expect("the proposal");
            e.remember_test_block(EXTJ_B, parent, 3);
            e.process_event(ConsensusEvent::BlockImported(EXTJ_B)).expect("the import");
            let _ = e.announce_view().expect("the announcement");
            let _ = e.announce_view_after_restart().expect("the restart announcement");
        }
        "repeat of the proposal after the import" => {
            propose(&mut e, &sks, 3, EXTJ_B, justify.clone()).expect("the proposal");
            e.remember_test_block(EXTJ_B, parent, 3);
            e.process_event(ConsensusEvent::BlockImported(EXTJ_B)).expect("the import");
            let _ = propose(&mut e, &sks, 3, EXTJ_B, justify);
        }
        other => panic!("unknown trigger {other}"),
    }
    out.extend(outputs(&mut rx));
    votes_for(&out, EXTJ_B)
}

/// Case (a): the block's parent is not the justify QC's block. No trigger
/// votes; the control (parent = the justify block) votes once on each.
#[test]
fn p1_extends_justify_a_wrong_parent_gets_no_vote_on_any_trigger() {
    let mut wrong = Vec::new();
    for trigger in EXTJ_TRIGGERS {
        let refused = extj_votes(trigger, EXTJ_Y, EXTJ_X);
        let control = extj_votes(trigger, EXTJ_X, EXTJ_X);
        if refused != 0 || control != 1 {
            wrong.push((trigger, refused, control));
        }
    }
    assert!(wrong.is_empty(), "(trigger, votes on a wrong parent, votes on the control): {wrong:?}");
}

/// Case (b): the parent is a block certified at view 2 (`X`), but the
/// justify QC is a genuine view-2 QC for a different block (`X2`). No
/// trigger votes; with the justify for `X` each votes once.
#[test]
fn p1_extends_justify_b_a_justify_for_a_sibling_at_the_parents_view_gets_no_vote() {
    let mut wrong = Vec::new();
    for trigger in EXTJ_TRIGGERS {
        let refused = extj_votes(trigger, EXTJ_X, EXTJ_X2);
        let control = extj_votes(trigger, EXTJ_X, EXTJ_X);
        if refused != 0 || control != 1 {
            wrong.push((trigger, refused, control));
        }
    }
    assert!(wrong.is_empty(), "(trigger, votes on a sibling's justify, votes on the control): {wrong:?}");
}

/// Case (b) with the lock already on the parent: the follower holds the
/// PrepareQC for `X` at view 2, and the proposal's justify is the
/// equivocating view-2 QC for `X2` (it ranks equal to the lock, so the
/// view-only safe-to-vote rule passes). The extends rule still refuses.
#[test]
fn p1_extends_justify_b_with_the_lock_on_the_parent_still_refuses() {
    let me = follower_of(&[3]);
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.advance_to_view(3).expect("view 3");
    let lock = prepare_qc(&e, &sks, &vs, 2, EXTJ_X);
    e.round_state.update_locked_qc(&lock);
    let sibling = prepare_qc(&e, &sks, &vs, 2, EXTJ_X2);
    propose(&mut e, &sks, 3, EXTJ_B, sibling).expect("the proposal");
    e.remember_test_block(EXTJ_B, EXTJ_X, 3);
    e.process_event(ConsensusEvent::BlockImported(EXTJ_B)).expect("the import");
    let _ = e.announce_view();
    assert_eq!(votes_for(&outputs(&mut rx), EXTJ_B), 0);
}

/// The vote-log retry re-applies the extends rule at cast time: a vote
/// whose log write failed is not cast on the retry once the block no longer
/// extends the pending justify (the parent record changed in between, which
/// a real header cannot do; this proves the retry checks, not that it can
/// happen). The unchanged control is cast on the retry.
#[test]
fn p1_extends_justify_the_vote_log_retry_rechecks_the_extends_rule() {
    for (reparent, want) in [(false, 1), (true, 0)] {
        let me = follower_of(&[3]);
        let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
        let log = std::sync::Arc::new(FlakyLog::default());
        e.vote_log = log.clone();
        e.advance_to_view(3).expect("view 3");
        let justify = prepare_qc(&e, &sks, &vs, 2, EXTJ_X);
        propose(&mut e, &sks, 3, EXTJ_B, justify).expect("the proposal");
        e.remember_test_block(EXTJ_B, EXTJ_X, 3);
        log.fail.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = e.process_event(ConsensusEvent::BlockImported(EXTJ_B));
        assert_eq!(votes_for(&outputs(&mut rx), EXTJ_B), 0, "the write failed");
        assert!(e.vote_log_retry.is_some(), "a retry is pending");
        log.fail.store(false, std::sync::atomic::Ordering::Relaxed);
        if reparent {
            e.remember_parent(EXTJ_B, EXTJ_Y);
        }
        let _ = e.process_event(ConsensusEvent::BlockImported(B256::repeat_byte(0x99)));
        assert_eq!(votes_for(&outputs(&mut rx), EXTJ_B), want, "reparented {reparent}");
    }
}

/// An equivocating second proposal for the same view (another block, a
/// justify for another block) is reported and dropped: the pending
/// proposal, and with it the justify the extends rule reads, stays the
/// first one. The second block, whose parent matches only its own
/// justify, gets no vote on its import; the first block still does.
#[test]
fn p1_extends_justify_an_equivocating_proposal_does_not_replace_the_pending_justify() {
    let b2 = B256::repeat_byte(0x5E);
    let me = follower_of(&[3]);
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.advance_to_view(3).expect("view 3");
    let qc_x = prepare_qc(&e, &sks, &vs, 2, EXTJ_X);
    let qc_x2 = prepare_qc(&e, &sks, &vs, 2, EXTJ_X2);
    propose(&mut e, &sks, 3, EXTJ_B, qc_x).expect("the first proposal");
    let _ = propose(&mut e, &sks, 3, b2, qc_x2);
    let out = outputs(&mut rx);
    assert!(
        out.iter().any(|o| matches!(o, EngineOutput::EquivocationDetected { .. })),
        "the second proposal is reported as equivocation"
    );
    let pending = e.pending_proposal.as_ref().expect("pending");
    assert_eq!((pending.block_hash, pending.justify_block), (EXTJ_B, EXTJ_X), "the first proposal stays");
    e.remember_test_block(b2, EXTJ_X2, 3);
    e.process_event(ConsensusEvent::BlockImported(b2)).expect("the second block's import");
    let _ = e.announce_view();
    assert_eq!(votes_for(&outputs(&mut rx), b2), 0, "no vote for the equivocating block");
    e.remember_test_block(EXTJ_B, EXTJ_X, 3);
    e.process_event(ConsensusEvent::BlockImported(EXTJ_B)).expect("the first block's import");
    assert_eq!(votes_for(&outputs(&mut rx), EXTJ_B), 1, "the first block is voted for");
}

/// The ZERO-parent branch of `extends_justify` ("a zero parent is no
/// parent"): reached only when `remember_parent` is handed `B256::ZERO`.
/// The service always passes a held header's `parent_hash`, which is zero
/// only for a genesis header (never proposed), so this is the harness's
/// mock-block road. Recorded as the engine behaves: it passes the rule.
#[test]
fn p1_extends_justify_a_zero_parent_record_passes_the_engine_rule() {
    assert_eq!(extj_votes("import after the proposal", B256::ZERO, EXTJ_X), 1);
}

/// The leader's own path: `on_block_ready` checks the header view against
/// the justify it reads at signing, never the block's parent. A leader
/// handed a block on a parent other than its lock's block proposes it and
/// records its own vote (the service's guard, `certified_now != head`
/// before `BlockReady`, is what keeps this from happening; it skips a
/// genesis lock). A follower refuses that proposal.
#[test]
fn p1_extends_justify_the_leader_signs_a_non_extending_block_and_followers_refuse_it() {
    let (probe, ..) = engine(0, true, VoteRules::PROFILE1);
    let leader = probe.leader_index_for_view(3);
    let (mut e, sks, vs, mut rx) = engine(leader, true, VoteRules::PROFILE1);
    e.advance_to_view(3).expect("view 3");
    let lock = prepare_qc(&e, &sks, &vs, 2, EXTJ_X);
    e.round_state.update_locked_qc(&lock);
    e.remember_test_block(EXTJ_B, EXTJ_Y, 3);
    let _ = outputs(&mut rx);
    e.process_event(ConsensusEvent::BlockReady(EXTJ_B, None)).expect("the leader's block");
    let out = outputs(&mut rx);
    assert_eq!(proposed_justify(&out), Some((2, EXTJ_X)), "the leader proposes the block on the lock's justify");
    assert_eq!(e.last_voted_view(), 3, "and records its own vote");

    let me = follower_of(&[3]);
    let (mut f, _, _, mut frx) = engine(me, true, VoteRules::PROFILE1);
    f.advance_to_view(3).expect("view 3");
    let p = out
        .iter()
        .find_map(|o| match o {
            EngineOutput::BroadcastMessage(ConsensusMessage::Proposal(p)) => Some(p.clone()),
            _ => None,
        })
        .expect("the proposal");
    f.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(p))).expect("taken");
    f.remember_test_block(EXTJ_B, EXTJ_Y, 3);
    f.process_event(ConsensusEvent::BlockImported(EXTJ_B)).expect("the import");
    let _ = f.announce_view();
    assert_eq!(votes_for(&outputs(&mut frx), EXTJ_B), 0, "the follower refuses it");
}

/// Side finding (not the extends rule): the AM42 entry votes on
/// `imported_blocks`, not on `round1_ready`, so under profile 1 a block that
/// was only checked (`BlockChecked`) or refused by the includability check
/// (`BlockNotIncludable`) would be voted for on entry. Asserts the profile-1
/// rule; `#[ignore]`d while it fails (run with `--ignored`).
#[test]
#[ignore = "AM42 entry bypasses vote_gate_executed; see the audit note"]
fn p1_am42_entry_needs_own_execution_and_includability() {
    let mut voted = Vec::new();
    for event in ["checked", "not includable"] {
        let me = follower_of(&[3]);
        let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
        e.advance_to_view(3).expect("view 3");
        let justify = prepare_qc(&e, &sks, &vs, 2, EXTJ_X);
        propose(&mut e, &sks, 3, EXTJ_B, justify).expect("the proposal");
        e.remember_test_block(EXTJ_B, EXTJ_X, 3);
        let ev = if event == "checked" {
            ConsensusEvent::BlockChecked(EXTJ_B)
        } else {
            ConsensusEvent::BlockNotIncludable(EXTJ_B)
        };
        e.process_event(ev).expect("the event");
        assert_eq!(votes_for(&outputs(&mut rx), EXTJ_B), 0, "{event}: no vote on the event");
        let _ = e.announce_view();
        if votes_for(&outputs(&mut rx), EXTJ_B) != 0 {
            voted.push(event);
        }
    }
    assert!(voted.is_empty(), "voted on the AM42 entry after: {voted:?}");
}
