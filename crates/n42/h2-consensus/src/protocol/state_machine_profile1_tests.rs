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

/// An abstaining member signs no progress vote for a block it imports late.
#[test]
fn an_abstaining_member_sends_no_progress_vote() {
    let block = B256::repeat_byte(0xA4);
    let me = follower_of(&[1]);
    for abstains in [false, true] {
        let (mut e, sks, _, mut rx) = engine(me, true, VoteRules::TODAY);
        e.set_progress_votes(true);
        propose(&mut e, &sks, 1, block, QuorumCertificate::genesis()).expect("the proposal");
        e.advance_to_view(2).expect("the view passes unvoted");
        if abstains {
            e.abstain_without_floor();
        }
        let _ = outputs(&mut rx);
        e.remember_test_block(block, B256::repeat_byte(0x01), 1);
        e.process_event(ConsensusEvent::BlockImported(block)).expect("the late import");
        let sent = outputs(&mut rx).iter().any(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::Vote(_))));
        assert_eq!(sent, !abstains, "abstains: {abstains}");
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
    e.remember_parent(B256::repeat_byte(0xC2), e.proposal_parent());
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
    e.remember_parent(B256::repeat_byte(0xC3), e.proposal_parent());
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
    e.remember_parent(B256::repeat_byte(0xD3), e.proposal_parent());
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
            e.process_event(ConsensusEvent::OwnBlockVerdict { block_hash: block, valid: true }).expect("the own verdict");
            assert_eq!(e.last_commit_voted_view(), 0, "executed but not durable: still held");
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
/// that does not verify (its view rewritten) raises nothing, nor does one
/// beside a false signature of the message's sender.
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
                leader: e.leader_index_for_view(6),
                signature: e.signing_profile.sign(&sks[e.leader_index_for_view(6) as usize], &e.signing_profile.new_view_message(6)),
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
        let want = if matches!(case, "forged QC" | "Timeout with a bad sender signature") { 0 } else { 5 };
        if e.round_state.locked_qc().view != want {
            wrong.push(case);
        }
    }
    assert!(wrong.is_empty(), "the lock is wrong after: {wrong:?}");
}

/// v1.3.1 R4(d) as replaced by P2P-OPEN row 3: a relayed repeat of the
/// pending proposal, carrying another genuine QC as its justify (the
/// proposer's signature does not cover it), does not displace the honest
/// justify: both are kept, and the deferred vote goes out with the one the
/// block's parent matches when the block's check arrives.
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
    assert!(pending.candidates().contains(&(2, parent)), "the honest justify is kept beside the repeat's");
    assert_eq!(pending.candidates().len(), 2);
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

/// Records the view and the lock of every commit vote.
#[derive(Debug, Default)]
struct CommitVoteLog(std::sync::Mutex<Vec<(u64, u64)>>);

impl crate::vote_log::VoteLogWriter for CommitVoteLog {
    fn record_vote(&self, _view: u64, _locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
    }
    fn record_commit_vote(&self, view: u64, locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        self.0.lock().expect("the log").push((view, locked_qc.view));
        Ok(())
    }
}

/// The lock written with a commit vote is at the vote's view, also when a
/// later QC arrives while the vote waits for its block to be durable: from a
/// pull, in a Timeout that does not verify, in a PrepareQC of a view behind.
#[test]
fn the_lock_written_with_a_commit_vote_is_at_the_votes_view() {
    let (block, later) = (B256::repeat_byte(0xB6), B256::repeat_byte(0xB9));
    let me = follower_of(&[1, 2]);
    for arrival in ["nothing", "a pull", "a Timeout that does not verify", "a PrepareQC of a view behind"] {
        let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
        let log = std::sync::Arc::new(CommitVoteLog::default());
        e.vote_log = log.clone();
        e.advance_to_view(2).expect("view 2");
        e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
        let qc = prepare_qc(&e, &sks, &vs, 2, block);
        e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(PrepareQC { view: 2, block_hash: block, qc })))
            .expect("the PrepareQC");
        assert_eq!(commit_votes(&outputs(&mut rx)), 0, "{arrival}: held until the block is durable");
        let far = prepare_qc(&e, &sks, &vs, 5, later);
        match arrival {
            "a pull" => {
                e.adopt_verified_qc(&far);
            }
            "a Timeout that does not verify" => {
                let signature = sks[0].sign(b"another message");
                let timeout = TimeoutMessage { view: 1, high_qc: far, sender: 0, signature };
                let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout)));
            }
            "a PrepareQC of a view behind" => {
                let behind = PrepareQC { view: 1, block_hash: later, qc: far };
                let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(behind)));
            }
            _ => {}
        }
        e.process_event(ConsensusEvent::BlockDurable(block)).expect("durable");
        let sent = commit_votes(&outputs(&mut rx));
        let written = log.0.lock().expect("the log").clone();
        assert!(written.iter().all(|(vote, lock)| lock >= vote), "{arrival}: (vote, lock) {written:?}");
        assert_eq!(sent, written.len(), "{arrival}: every vote sent was written");
        assert!(sent == 1 || e.current_view() > 2, "{arrival}: sent, or its view is over");
    }
}

/// The extends rule on the leader's own block (`on_block_ready`): with its
/// lock (the justify it would send) a view-2 QC for `X`, a leader handed a
/// block whose parent is not `X` -- another block, a zero parent, or none
/// recorded -- signs neither the proposal nor its own vote; a block on `X`
/// is proposed (the control).
#[test]
fn p1_the_leader_refuses_to_propose_a_block_that_does_not_extend_the_justify() {
    let x = B256::repeat_byte(0x5A);
    let block = B256::repeat_byte(0x5D);
    let (probe, ..) = engine(0, true, VoteRules::PROFILE1);
    let leader = probe.leader_index_for_view(3);
    let mut wrong = Vec::new();
    for (case, parent, proposed) in [
        ("parent is the justify block", Some(x), true),
        ("parent is another block", Some(B256::repeat_byte(0x5C)), false),
        ("parent recorded as zero", Some(B256::ZERO), false),
        ("parent unknown", None, false),
    ] {
        let (mut e, sks, vs, mut rx) = engine(leader, true, VoteRules::PROFILE1);
        e.advance_to_view(3).expect("view 3");
        let lock = prepare_qc(&e, &sks, &vs, 2, x);
        e.round_state.update_locked_qc(&lock);
        e.remember_header_view(block, 3);
        if let Some(parent) = parent {
            e.remember_parent(block, parent);
        }
        let _ = outputs(&mut rx);
        e.process_event(ConsensusEvent::BlockReady(block, None)).expect("the leader's block");
        let out = outputs(&mut rx);
        let got = (proposed_justify(&out), e.last_voted_view(), e.own_block_taken(3, block));
        let want = if proposed { (Some((2, x)), 3, true) } else { (None, 0, false) };
        if got != want {
            wrong.push((case, got, want));
        }
    }
    assert!(wrong.is_empty(), "(case, (proposal justify, last voted view, taken), wanted): {wrong:?}");
}

/// AM42 item 1 (b) under profile 1: the entry vote follows the import
/// path's release rule (`round1_ready`, `vote_gate_executed`). A standing
/// proposal whose block was only checked (`BlockChecked`, not executed
/// here) or executed but refused by the includability check
/// (`BlockNotIncludable`) gets no Round-1 vote on entry; an executed,
/// includable, extending one does (the control).
#[test]
fn p1_am42_entry_needs_own_execution_and_includability() {
    let block = B256::repeat_byte(0x5D);
    let justify_block = B256::repeat_byte(0x5A);
    let me = follower_of(&[3]);
    let mut wrong = Vec::new();
    for event in ["checked", "not includable", "executed and includable"] {
        let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
        e.advance_to_view(3).expect("view 3");
        let justify = prepare_qc(&e, &sks, &vs, 2, justify_block);
        propose(&mut e, &sks, 3, block, justify).expect("the proposal");
        e.remember_test_block(block, justify_block, 3);
        let mut want = 0;
        match event {
            "checked" => e.process_event(ConsensusEvent::BlockChecked(block)).expect("the check"),
            "not includable" => e.process_event(ConsensusEvent::BlockNotIncludable(block)).expect("the refusal"),
            _ => {
                // The release without its event: only the entry can vote.
                e.imported_blocks.insert(block);
                e.executed_blocks.insert(block);
                want = 1;
            }
        }
        assert_eq!(votes_for(&outputs(&mut rx), block), 0, "{event}: no vote on the event");
        assert_eq!(e.standing_proposal_block(), Some(block), "{event}: the proposal stands");
        let _ = e.announce_view();
        let got = votes_for(&outputs(&mut rx), block);
        if got != want {
            wrong.push((event, got, want));
        }
    }
    assert!(wrong.is_empty(), "(event, entry votes, wanted): {wrong:?}");
}

// ── P2P-OPEN row 3: swapped justifies (n42-52) ──
//
// View 3's proposal of `SJ_B` (parent `SJ_P`) is signed over (view, block)
// only; its honest justify is QC(2, SJ_P). Relays may send copies whose
// justify is another genuine QC.

const SJ_P: B256 = B256::repeat_byte(0x61);
const SJ_B: B256 = B256::repeat_byte(0x63);

/// A genuine but stale QC (view 1) for the `i`-th unrelated block.
fn sj_stale(e: &ConsensusEngine, sks: &Keys, vs: &ValidatorSet, i: u8) -> QuorumCertificate {
    prepare_qc(e, sks, vs, 1, B256::repeat_byte(0x70 + i))
}

fn sj_engine() -> (ConsensusEngine, Keys, ValidatorSet, mpsc::Receiver<EngineOutput>) {
    let (mut e, sks, vs, rx) = engine(follower_of(&[3]), true, VoteRules::PROFILE1);
    e.advance_to_view(3).expect("view 3");
    (e, sks, vs, rx)
}

/// The probe's scenario: the stale copy first, the genuine copy second,
/// then the block executes: one Round-1 vote (it was none under R4d).
#[test]
fn p2p3_a_stale_copy_first_then_the_genuine_one_still_votes() {
    let (mut e, sks, vs, mut rx) = sj_engine();
    let stale = sj_stale(&e, &sks, &vs, 0);
    propose(&mut e, &sks, 3, SJ_B, stale).expect("the stale copy");
    let genuine = prepare_qc(&e, &sks, &vs, 2, SJ_P);
    propose(&mut e, &sks, 3, SJ_B, genuine).expect("the genuine copy");
    e.remember_test_block(SJ_B, SJ_P, 3);
    e.process_event(ConsensusEvent::BlockImported(SJ_B)).expect("the import");
    assert_eq!(votes_for(&outputs(&mut rx), SJ_B), 1);
}

/// The block already executed when the genuine copy arrives: the copy's
/// own arrival casts the vote.
#[test]
fn p2p3_two_stale_alternatives_then_the_genuine_one_last_votes() {
    let (mut e, sks, vs, mut rx) = sj_engine();
    for i in 0..2 {
        let stale = sj_stale(&e, &sks, &vs, i);
        propose(&mut e, &sks, 3, SJ_B, stale).expect("a stale copy");
    }
    e.remember_test_block(SJ_B, SJ_P, 3);
    e.process_event(ConsensusEvent::BlockImported(SJ_B)).expect("the import");
    assert_eq!(votes_for(&outputs(&mut rx), SJ_B), 0, "no stale justify is extended");
    let genuine = prepare_qc(&e, &sks, &vs, 2, SJ_P);
    propose(&mut e, &sks, 3, SJ_B, genuine).expect("the genuine copy");
    assert_eq!(votes_for(&outputs(&mut rx), SJ_B), 1);
}

/// 32 stale copies, then the genuine one: at most four justifies are kept
/// at any time, and the genuine (highest) one gets in and is voted with.
#[test]
fn p2p3_thirty_two_stale_copies_then_the_genuine_one_votes_with_bounded_memory() {
    let (mut e, sks, vs, mut rx) = sj_engine();
    for i in 0..32 {
        let stale = sj_stale(&e, &sks, &vs, i);
        propose(&mut e, &sks, 3, SJ_B, stale).expect("a stale copy");
        let kept = e.pending_proposal.as_ref().expect("pending").candidates().len();
        assert!(kept <= super::MAX_JUSTIFIES_PER_PROPOSAL, "copy {i}: {kept} kept");
    }
    let genuine = prepare_qc(&e, &sks, &vs, 2, SJ_P);
    propose(&mut e, &sks, 3, SJ_B, genuine).expect("the genuine copy");
    let candidates = e.pending_proposal.as_ref().expect("pending").candidates();
    assert_eq!(candidates.len(), super::MAX_JUSTIFIES_PER_PROPOSAL);
    assert_eq!(candidates[0], (2, SJ_P), "the highest justify is kept");
    e.remember_test_block(SJ_B, SJ_P, 3);
    e.process_event(ConsensusEvent::BlockImported(SJ_B)).expect("the import");
    assert_eq!(votes_for(&outputs(&mut rx), SJ_B), 1);
}

/// A copy arriving after the Round-1 vote changes nothing: no justify is
/// added, no second vote, the vote watermark stays.
#[test]
fn p2p3_a_copy_after_the_round1_vote_changes_nothing() {
    let (mut e, sks, vs, mut rx) = sj_engine();
    let genuine = prepare_qc(&e, &sks, &vs, 2, SJ_P);
    propose(&mut e, &sks, 3, SJ_B, genuine).expect("the proposal");
    e.remember_test_block(SJ_B, SJ_P, 3);
    e.process_event(ConsensusEvent::BlockImported(SJ_B)).expect("the import");
    assert_eq!(votes_for(&outputs(&mut rx), SJ_B), 1);
    let before = e.pending_proposal.as_ref().expect("pending").candidates();
    let other = prepare_qc(&e, &sks, &vs, 2, B256::repeat_byte(0x6F));
    let _ = propose(&mut e, &sks, 3, SJ_B, other);
    e.process_event(ConsensusEvent::BlockImported(SJ_B)).expect("a repeated import");
    assert_eq!(votes_for(&outputs(&mut rx), SJ_B), 0, "no second vote");
    assert_eq!(e.pending_proposal.as_ref().expect("pending").candidates(), before, "nothing added");
    assert_eq!(e.last_voted_view(), 3);
}

/// Buffer side: copies of a future proposal are kept at most four per
/// (view, proposer, block), the lowest justify view giving way to a higher
/// one; a copy justified below the lock is not buffered. A node in view 5
/// takes 32 stale copies (justify view 1) of view 6's proposal, then the
/// genuine one (justify QC(4, parent)); the replay on entering view 6 votes.
#[test]
fn p2p3_future_copies_are_bounded_and_the_genuine_one_replays_to_a_vote() {
    let me = follower_of(&[6]);
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.advance_to_view(5).expect("view 5");
    let copies = |e: &ConsensusEngine| {
        e.future_msg_buffer
            .iter()
            .filter(|(view, m)| *view == 6 && matches!(m, ConsensusMessage::Proposal(p) if p.block_hash == SJ_B))
            .count()
    };
    for i in 0..32 {
        let stale = sj_stale(&e, &sks, &vs, i);
        let _ = propose(&mut e, &sks, 6, SJ_B, stale);
        assert!(copies(&e) <= super::MAX_JUSTIFIES_PER_PROPOSAL, "copy {i}");
    }
    assert_eq!(copies(&e), super::MAX_JUSTIFIES_PER_PROPOSAL);
    let genuine = prepare_qc(&e, &sks, &vs, 4, SJ_P);
    let _ = propose(&mut e, &sks, 6, SJ_B, genuine);
    assert_eq!(e.current_view(), 5, "still in view 5: the copy is buffered");
    assert_eq!(copies(&e), super::MAX_JUSTIFIES_PER_PROPOSAL, "the lowest copy gave way");
    assert!(
        e.future_msg_buffer.iter().any(|(_, m)| matches!(m, ConsensusMessage::Proposal(p) if p.justify_qc.view == 4)),
        "the genuine copy is buffered"
    );
    e.remember_test_block(SJ_B, SJ_P, 6);
    e.advance_to_view(6).expect("view 6");
    e.process_event(ConsensusEvent::BlockImported(SJ_B)).expect("the import");
    assert_eq!(votes_for(&outputs(&mut rx), SJ_B), 1);

    // Below the lock: not buffered.
    let (mut e, sks, vs, _rx) = engine(me, true, VoteRules::PROFILE1);
    e.advance_to_view(5).expect("view 5");
    let lock = prepare_qc(&e, &sks, &vs, 3, B256::repeat_byte(0x6E));
    e.round_state.update_locked_qc(&lock);
    let stale = sj_stale(&e, &sks, &vs, 0);
    let _ = propose(&mut e, &sks, 6, SJ_B, stale);
    assert_eq!(copies(&e), 0, "a copy justified below the lock is dropped");
}

/// Review D1: with the justify's set known here, a QC whose signer bitmap
/// has the wrong length is malformed, not unverifiable: each such copy is
/// refused as unauthenticated and never enters the buffer. A verified
/// genuine copy (justify QC(2, parent)) buffered first stays and replays to
/// a vote.
#[test]
fn p2p3_wrong_bitmap_copies_are_refused_and_the_buffered_genuine_one_votes() {
    let me = follower_of(&[6]);
    let (mut e, sks, vs, mut rx) = engine(me, true, VoteRules::PROFILE1);
    e.advance_to_view(5).expect("view 5");
    let genuine = prepare_qc(&e, &sks, &vs, 2, SJ_P);
    let _ = propose(&mut e, &sks, 6, SJ_B, genuine);
    let buffered = |e: &ConsensusEngine| -> Vec<u64> {
        e.future_msg_buffer
            .iter()
            .filter_map(|(view, m)| match m {
                ConsensusMessage::Proposal(p) if *view == 6 && p.block_hash == SJ_B => Some(p.justify_qc.view),
                _ => None,
            })
            .collect()
    };
    assert_eq!(buffered(&e), vec![2], "the genuine copy is buffered");
    for i in 0..6u8 {
        let mut forged = prepare_qc(&e, &sks, &vs, 3 + u64::from(i % 2), B256::repeat_byte(0x80 + i));
        forged.signers.push(true); // one bit too many for the known set
        let refused = propose(&mut e, &sks, 6, SJ_B, forged);
        assert!(matches!(refused, Err(ConsensusError::Unauthenticated { .. })), "forged copy {i}: {refused:?}");
        assert_eq!(buffered(&e), vec![2], "forged copy {i}: nothing buffered, nothing evicted");
    }
    assert!(e.future_unverified_proposals.is_empty());
    e.remember_test_block(SJ_B, SJ_P, 6);
    e.advance_to_view(6).expect("view 6");
    e.process_event(ConsensusEvent::BlockImported(SJ_B)).expect("the import");
    assert_eq!(votes_for(&outputs(&mut rx), SJ_B), 1, "the genuine copy replays to a vote");
}

/// Review N1, at the eviction rule itself (a QC whose set is truly unknown
/// needs an epoch gap the harness does not build): copies taken unverified
/// never evict a verified copy, at most MAX_UNVERIFIED_COPIES_PER_PROPOSAL
/// of them are kept, and a verified copy evicts an unverified one first.
#[test]
fn p2p3_unverified_copies_never_evict_a_verified_buffered_proposal() {
    let me = follower_of(&[6]);
    let (mut e, sks, vs, _rx) = engine(me, true, VoteRules::PROFILE1);
    e.advance_to_view(5).expect("view 5");
    let copy = |e: &ConsensusEngine, justify: QuorumCertificate| ConsensusMessage::Proposal(proposal(e, &sks, 6, SJ_B, justify));
    let take = |e: &mut ConsensusEngine, msg: ConsensusMessage, verified: bool| -> bool {
        let ConsensusMessage::Proposal(p) = &msg else { unreachable!() };
        let (proposer, justify_view) = (p.proposer, p.justify_qc.view);
        if !e.make_room_for_proposal_copy(6, proposer, SJ_B, justify_view, verified) {
            return false;
        }
        if !verified {
            e.future_unverified_proposals.insert(ConsensusEngine::future_message_digest(&msg).expect("a digest"));
        }
        e.future_msg_buffer.push((6, msg));
        true
    };
    let views = |e: &ConsensusEngine| -> Vec<u64> {
        e.future_msg_buffer
            .iter()
            .filter_map(|(_, m)| match m {
                ConsensusMessage::Proposal(p) => Some(p.justify_qc.view),
                _ => None,
            })
            .collect()
    };
    let genuine = copy(&e, prepare_qc(&e, &sks, &vs, 2, SJ_P));
    assert!(take(&mut e, genuine, true));
    for i in 0..6u8 {
        let msg = copy(&e, prepare_qc(&e, &sks, &vs, 3 + u64::from(i % 2), B256::repeat_byte(0x80 + i)));
        let _ = take(&mut e, msg, false);
        let kept = views(&e);
        assert!(kept.contains(&2), "unverified copy {i} evicted the verified one: {kept:?}");
        assert!(kept.len() <= 1 + super::MAX_UNVERIFIED_COPIES_PER_PROPOSAL, "unverified copy {i}: {kept:?}");
    }
    assert_eq!(views(&e).len(), 1 + super::MAX_UNVERIFIED_COPIES_PER_PROPOSAL);
    // Two more verified copies fill the four; a fourth verified one then
    // evicts an unverified copy, whatever its view.
    for (i, v) in [(0u8, 3u64), (1, 4)] {
        let msg = copy(&e, prepare_qc(&e, &sks, &vs, v, B256::repeat_byte(0x90 + i)));
        assert!(take(&mut e, msg, true), "verified copy {i}");
    }
    assert_eq!(views(&e).len(), super::MAX_JUSTIFIES_PER_PROPOSAL);
    assert!(views(&e).contains(&2), "the genuine copy stays");
}
