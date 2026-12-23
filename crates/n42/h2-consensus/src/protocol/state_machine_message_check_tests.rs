// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! [`crate::protocol::message_check`]: for every message kind the honest one
//! holds, one with a foreign signature is forged, and one with a false
//! certificate beside a true signature is told apart from both.

use super::profile1_tests::{follower_of, prepare_qc, proposal, timeout, Keys};
use super::v14_wire_tests::{commit_qc, tc};
use super::*;
use crate::protocol::message_check::MessageVerdict;
use crate::{ValidatorInfo, VoteRules};
use alloy_primitives::Address;
use n42_h2_primitives::consensus::{CommitVote, Decide, H2V4ChainIdentity, NewView, PrepareQC, TimeoutCertificate, Vote};

const BLOCK: B256 = B256::repeat_byte(0x61);

fn engine(me: u32, gov5: bool) -> (ConsensusEngine, Keys, ValidatorSet) {
    let sks: Keys = (0..4).map(|i| super::profile1_tests::key(0x90 + i as u8)).collect();
    let infos: Vec<_> = sks
        .iter()
        .enumerate()
        .map(|(i, sk)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: sk.public_key(), p2p_peer_id: None })
        .collect();
    let set = ValidatorSet::new(&infos, 1);
    let (tx, _rx) = mpsc::channel(64);
    let mut e = ConsensusEngine::with_epoch_manager(me, sks[me as usize].clone(), EpochManager::new(set.clone()), 60_000, 120_000, tx);
    if gov5 {
        e.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) });
        e.set_vote_rules(VoteRules::PROFILE1);
    }
    (e, sks, set)
}

fn verdict(e: &ConsensusEngine, message: &ConsensusMessage) -> MessageVerdict {
    e.message_check(message).expect("the set is known").verify()
}

fn a_timeout(e: &ConsensusEngine, sks: &Keys, view: u64, sender: u32, high_qc: QuorumCertificate) -> ConsensusMessage {
    match timeout(e, sks, view, sender, high_qc) {
        ConsensusEvent::Message(message) => message,
        _ => unreachable!("a Timeout"),
    }
}

/// `qc` with its block changed: the signers and signature of the true one.
fn altered(mut qc: QuorumCertificate) -> QuorumCertificate {
    qc.block_hash = B256::repeat_byte(0xee);
    qc
}

#[test]
fn every_kind_is_told_apart() {
    let (e, sks, set) = engine(follower_of(&[6, 7]), true);
    let profile = e.signing_profile;
    let good = prepare_qc(&e, &sks, &set, 5, BLOCK);
    let committed = commit_qc(&e, &sks, &set, 5, BLOCK, B256::ZERO);
    let sign = |who: usize, message: Vec<u8>| profile.sign(&sks[who], &message);
    let vote = |by: usize, message: Vec<u8>| {
        ConsensusMessage::Vote(Vote { view: 6, block_hash: BLOCK, voter: 1, signature: sign(by, message) })
    };
    let commit = |by: usize| {
        let signature = sign(by, profile.commit_message(6, BLOCK, B256::ZERO));
        ConsensusMessage::CommitVote(CommitVote { view: 6, block_hash: BLOCK, voter: 1, signature })
    };
    let leader = e.leader_index_for_view(7);
    let next = (leader + 1) % 4;
    let new_view_by = |leader: u32, by: u32, timeout_cert: TimeoutCertificate| {
        let signature = sign(by as usize, profile.new_view_message(7));
        ConsensusMessage::NewView(NewView { view: 7, timeout_cert, leader, signature })
    };
    let new_view = |by: u32, high_qc: QuorumCertificate, tc_view: u64| {
        let mut timeout_cert = tc(&e, &sks, 6, high_qc);
        timeout_cert.view = tc_view;
        new_view_by(leader, by, timeout_cert)
    };
    let mut fewer_signers = tc(&e, &sks, 6, good.clone());
    let signer = fewer_signers.signers.iter_ones().next().expect("a signer");
    fewer_signers.signers.set(signer, false);
    let mut forged_proposal = proposal(&e, &sks, 6, BLOCK, good.clone());
    forged_proposal.signature = sign(0, b"another message".to_vec());
    let mut not_the_leader = proposal(&e, &sks, 6, BLOCK, good.clone());
    not_the_leader.proposer = (not_the_leader.proposer + 1) % 4;
    let mut forged_timeout = a_timeout(&e, &sks, 6, 2, good.clone());
    if let ConsensusMessage::Timeout(timeout) = &mut forged_timeout {
        timeout.sender = 3;
    }
    let mut outsider = a_timeout(&e, &sks, 6, 2, good.clone());
    if let ConsensusMessage::Timeout(timeout) = &mut outsider {
        timeout.sender = 99;
    }
    let prepared = |view: u64, block_hash: B256, qc: QuorumCertificate| ConsensusMessage::PrepareQC(PrepareQC { view, block_hash, qc });
    let decide = |view: u64, block_hash: B256, commit_qc: QuorumCertificate, validator_changes_hash: B256| {
        ConsensusMessage::Decide(Decide { view, block_hash, commit_qc, validator_changes_hash })
    };

    use MessageVerdict::{FalseCertificate, ForgedSender, Holds};
    let cases = [
        ("vote", vote(1, profile.vote_message(6, BLOCK)), Holds),
        // Profile 1 knows none: it must not take the true vote's place.
        ("progress vote", vote(1, profile.progress_vote_message(6, BLOCK)), ForgedSender),
        ("vote by another key", vote(2, profile.vote_message(6, BLOCK)), ForgedSender),
        ("commit vote", commit(1), Holds),
        ("commit vote by another key", commit(2), ForgedSender),
        ("timeout", a_timeout(&e, &sks, 6, 2, good.clone()), Holds),
        ("timeout with a commit QC", a_timeout(&e, &sks, 6, 2, committed.clone()), Holds),
        ("timeout with the genesis QC", a_timeout(&e, &sks, 6, 2, QuorumCertificate::genesis()), Holds),
        ("timeout in another's name", forged_timeout, ForgedSender),
        ("timeout of no member", outsider, ForgedSender),
        ("true timeout, false QC", a_timeout(&e, &sks, 6, 2, altered(good.clone())), FalseCertificate),
        ("proposal", ConsensusMessage::Proposal(proposal(&e, &sks, 6, BLOCK, good.clone())), Holds),
        ("forged proposal", ConsensusMessage::Proposal(forged_proposal), ForgedSender),
        ("proposal not by the leader", ConsensusMessage::Proposal(not_the_leader), ForgedSender),
        ("true proposal, false QC", ConsensusMessage::Proposal(proposal(&e, &sks, 6, BLOCK, altered(good.clone()))), FalseCertificate),
        ("new view", new_view(leader, good.clone(), 6), Holds),
        ("new view by another key", new_view(next, good.clone(), 6), ForgedSender),
        ("new view of a member that does not lead", new_view_by(next, next, tc(&e, &sks, 6, good.clone())), ForgedSender),
        ("new view, TC of another view", new_view(leader, good.clone(), 5), FalseCertificate),
        ("new view, false TC", new_view_by(leader, leader, fewer_signers), FalseCertificate),
        ("new view, false QC in the TC", new_view(leader, altered(good.clone()), 6), FalseCertificate),
        ("prepare QC", prepared(5, BLOCK, good.clone()), Holds),
        ("prepare QC, false", prepared(5, B256::repeat_byte(0xee), altered(good.clone())), FalseCertificate),
        ("prepare QC under another view", prepared(6, BLOCK, good.clone()), FalseCertificate),
        ("prepare QC that is a commit QC", prepared(5, BLOCK, committed.clone()), FalseCertificate),
        ("decide", decide(5, BLOCK, committed.clone(), B256::ZERO), Holds),
        ("decide on a prepare QC", decide(5, BLOCK, good, B256::ZERO), FalseCertificate),
        ("decide under another hash", decide(5, B256::repeat_byte(0xee), committed.clone(), B256::ZERO), FalseCertificate),
        ("decide with a changes hash", decide(5, BLOCK, committed, B256::repeat_byte(1)), FalseCertificate),
    ];
    for (name, message, want) in cases {
        assert_eq!(verdict(&e, &message), want, "{name}");
    }
    let (mut e, sks, _) = engine(follower_of(&[6, 7]), true);
    e.set_vote_rules(VoteRules::default());
    assert!(e.vote_rules.progress_votes_allowed());
    let signature = e.signing_profile.sign(&sks[1], &e.signing_profile.progress_vote_message(6, BLOCK));
    let progress = ConsensusMessage::Vote(Vote { view: 6, block_hash: BLOCK, voter: 1, signature });
    assert_eq!(verdict(&e, &progress), Holds, "where the rules have progress votes");
}

/// What held is not checked again, for the messages after it and in the
/// engine; what did not hold is checked each time.
#[test]
fn a_signature_that_held_is_checked_once() {
    use crate::protocol::verified::checks_made;
    // Views no other test signs: what held is remembered by the process.
    let (mut e, sks, set) = engine(follower_of(&[25, 26, 27]), true);
    let (tx, _rx) = mpsc::channel(64);
    e.output_tx = tx;
    e.advance_to_view(26).expect("view 26");
    let block = B256::repeat_byte(0x62);
    let good = prepare_qc(&e, &sks, &set, 25, block);
    let cost = |work: &mut dyn FnMut()| {
        let before = checks_made();
        work();
        checks_made() - before
    };

    let bad = a_timeout(&e, &sks, 26, 2, altered(good.clone()));
    assert_eq!(cost(&mut || assert_eq!(verdict(&e, &bad), MessageVerdict::FalseCertificate)), 3, "sender, and the QC in two domains");
    assert_eq!(cost(&mut || assert_eq!(verdict(&e, &bad), MessageVerdict::FalseCertificate)), 2, "the QC is still false");
    let first = a_timeout(&e, &sks, 26, 2, good.clone());
    assert_eq!(cost(&mut || assert_eq!(verdict(&e, &first), MessageVerdict::Holds)), 1, "the QC");
    let second = a_timeout(&e, &sks, 26, 3, good.clone());
    assert_eq!(cost(&mut || assert_eq!(verdict(&e, &second), MessageVerdict::Holds)), 1, "the sender");
    // Known in the Vote domain says nothing about the Commit domain.
    let decide = Decide { view: 25, block_hash: block, commit_qc: good.clone(), validator_changes_hash: B256::ZERO };
    assert_eq!(verdict(&e, &ConsensusMessage::Decide(decide)), MessageVerdict::FalseCertificate);

    // The proof reaches the engine: it takes the message without a check.
    let made = cost(&mut || e.process_event(ConsensusEvent::Message(first.clone())).expect("a true Timeout"));
    assert_eq!(made, 0);
    assert_eq!(e.locked_qc().view, 25, "and uses it");
}

/// The TC beside a message: checked when it leads ahead, alone.
#[test]
fn a_piggybacked_tc_has_a_check_of_its_own() {
    let (mut e, sks, set) = engine(follower_of(&[5, 6, 7]), true);
    let good = tc(&e, &sks, 6, prepare_qc(&e, &sks, &set, 5, BLOCK));
    let mut false_tc = good.clone();
    false_tc.view = 7;
    let mut false_qc = good.clone();
    false_qc.high_qc = altered(false_qc.high_qc);
    let verify = |e: &ConsensusEngine, tc: &TimeoutCertificate| e.high_tc_check(tc).map(|check| check.verify());
    assert_eq!(verify(&e, &good), Some(MessageVerdict::Holds));
    assert_eq!(verify(&e, &false_tc), Some(MessageVerdict::FalseCertificate));
    assert_eq!(verify(&e, &false_qc), Some(MessageVerdict::FalseCertificate));
    e.advance_to_view(7).expect("view 7");
    assert_eq!(verify(&e, &good), None, "it leads nowhere");
}

/// The native profile signs a changes hash a commit vote does not carry.
#[test]
fn the_native_profile_is_not_judged_here() {
    let (e, sks, _) = engine(1, false);
    let message = a_timeout(&e, &sks, 6, 2, QuorumCertificate::genesis());
    assert!(e.message_check(&message).is_none());
}

/// A relay puts an older true certificate into a member's Timeout and into
/// the leader's proposal, and its copy comes first. The genuine copy still
/// has its effect: the TC names the QC, the lock rises; and there is one vote
/// and no evidence.
#[test]
fn the_genuine_copy_has_its_effect_after_one_with_an_older_certificate() {
    let me = follower_of(&[5, 6, 7]);
    let (mut e, sks, set) = engine(me, true);
    let (tx, mut rx) = mpsc::channel(256);
    e.output_tx = tx;
    e.advance_to_view(6).expect("view 6");
    let (old, genuine) = (prepare_qc(&e, &sks, &set, 3, B256::repeat_byte(0x63)), prepare_qc(&e, &sks, &set, 5, BLOCK));

    // Current view, and a later one the node only collects.
    let senders: Vec<u32> = (0..4).filter(|i| *i != me).collect();
    for view in [8, 6] {
        for high_qc in [&old, &genuine] {
            let message = a_timeout(&e, &sks, view, senders[0], high_qc.clone());
            e.process_event(ConsensusEvent::Message(message)).expect("true");
        }
    }
    assert_eq!(e.locked_qc().view, 5);
    // Both hold the QC of view 5: one of view 6 would be higher.
    for (view, collector) in [(8, e.future_timeout_collectors.get(&8)), (6, e.timeout_collector.as_ref())] {
        let ConsensusMessage::Timeout(t) = a_timeout(&e, &sks, view, senders[0], old.clone()) else { unreachable!("a Timeout") };
        let lower_than = |qc_view| collector.is_some_and(|c| c.has_lower_qc_than(senders[0], &t.signature, qc_view));
        assert!(!lower_than(5) && lower_than(6), "the TC of view {view} will name it");
    }

    // The TCs as built, once the others are there with nothing higher: they
    // name the genuine QC, and the sender with two copies is in them once.
    for view in [6, 8] {
        let (mut e, sks, _) = engine(me, true);
        let (tx, _rx) = mpsc::channel(256);
        e.output_tx = tx;
        e.advance_to_view(6).expect("view 6");
        for (sender, high_qc) in [(0, &old), (0, &genuine), (1, &old), (2, &old)] {
            let message = a_timeout(&e, &sks, view, senders[sender], high_qc.clone());
            e.process_event(ConsensusEvent::Message(message)).expect("true");
        }
        assert_eq!(e.current_view(), view + 1, "the quorum is there");
        let built = e.high_tc().expect("the TC it went on by").clone();
        assert_eq!((built.view, built.high_qc.view, built.high_qc.block_hash), (view, 5, BLOCK));
        assert!(built.signers[senders[0] as usize] && built.signers.count_ones() >= 3, "{:?}", built.signers);
        // One signature too many in the aggregate, and no other member would
        // take it.
        let (fresh, ..) = engine(me, true);
        assert_eq!(fresh.high_tc_check(&built).expect("it leads ahead").verify(), MessageVerdict::Holds);
    }

    drop(super::profile1_tests::outputs(&mut rx));

    // The proposal, on a node whose lock is below both: before its vote, and
    // after a vote the older justify already allowed.
    for voted_first in [false, true] {
        let (mut e, sks, _) = engine(me, true);
        let (tx, mut rx) = mpsc::channel(256);
        e.output_tx = tx;
        e.advance_to_view(6).expect("view 6");
        let block = B256::repeat_byte(0x66);
        let take = |e: &mut ConsensusEngine, justify: &QuorumCertificate| {
            let message = ConsensusMessage::Proposal(proposal(e, &sks, 6, block, justify.clone()));
            e.process_event(ConsensusEvent::Message(message)).expect("true");
        };
        take(&mut e, &old);
        if !voted_first {
            take(&mut e, &genuine);
        }
        let parent = if voted_first { old.block_hash } else { genuine.block_hash };
        e.remember_test_block(block, parent, 6);
        e.process_event(ConsensusEvent::BlockImported(block)).expect("the check");
        take(&mut e, &genuine);
        assert_eq!(e.locked_qc().view, 5, "the leader's justify is not lost with the vote cast");
        let out = super::profile1_tests::outputs(&mut rx);
        assert_eq!(super::profile1_tests::votes_for(&out, block), 1, "{voted_first}: {out:?}");
        assert!(!out.iter().any(|o| matches!(o, EngineOutput::EquivocationDetected { .. })));
    }
}

/// A further copy with a higher QC, checked beside the loop as on profile 1:
/// the engine takes the QC and makes no pairing for it, in this view, for a
/// later one and for one it has left. A false QC is told apart by the check.
#[test]
fn a_further_copy_checked_beside_the_loop_costs_the_engine_no_pairing() {
    let me = follower_of(&[5, 6, 7]);
    for view in [6, 8, 4] {
        let (mut e, sks, set) = engine(me, true);
        let (tx, _rx) = mpsc::channel(256);
        e.output_tx = tx;
        e.advance_to_view(6).expect("view 6");
        // Blocks of this test alone: the memory of checks is the process's.
        let block = |n: u8| {
            let mut hash = [0xc0 + n; 32];
            hash[31] = view as u8;
            B256::from(hash)
        };
        let sender = (0..4).find(|i| *i != me).expect("a peer");
        for (n, qc_view) in [(1, 2), (2, 3)] {
            let copy = a_timeout(&e, &sks, view, sender, prepare_qc(&e, &sks, &set, qc_view, block(n)));
            assert_eq!(verdict(&e, &copy), MessageVerdict::Holds);
            let before = crate::protocol::verified::checks_made();
            e.process_event(ConsensusEvent::Message(copy)).expect("true");
            assert_eq!(crate::protocol::verified::checks_made(), before, "view {view}, QC of {qc_view}");
            assert_eq!(e.locked_qc().view, qc_view, "view {view}");
        }
        let false_copy = a_timeout(&e, &sks, view, sender, altered(prepare_qc(&e, &sks, &set, 5, block(3))));
        assert_eq!(verdict(&e, &false_copy), MessageVerdict::FalseCertificate);
    }
}
