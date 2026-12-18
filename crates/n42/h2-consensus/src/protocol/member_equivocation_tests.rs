// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Member-wide vote and commit-vote evidence (RULING-flood-phase2 section 7)
//! on the engine: a node that does not lead the view proves a double vote,
//! forgeries under the voter's index cannot stop it, and the vote is never
//! counted.

use alloy_primitives::{Address, B256};
use n42_h2_primitives::consensus::{CommitVote, ConsensusMessage, H2V4ChainIdentity, Vote};
use n42_h2_primitives::BlsSecretKey;
use tokio::sync::mpsc;

use super::member_equivocation::{PeerKey, FAILURES_PER_PEER_VIEW};
use super::quorum::ConsensusSigningProfile;
use super::state_machine::{ConsensusEngine, ConsensusEvent, EngineOutput};
use crate::{EquivocationKind, ValidatorInfo, ValidatorSet};

const N: usize = 4;
/// View 1's leader is validator 1; the observing member is validator 3 and
/// validator 2 equivocates.
const MEMBER: u32 = 3;
const VOTER: u32 = 2;
const FORGER: PeerKey = 0xF0;
const HONEST: PeerKey = 0x11;
const A: B256 = B256::repeat_byte(0xA1);
const B: B256 = B256::repeat_byte(0xB2);

fn keys() -> Vec<BlsSecretKey> {
    (0..N).map(|i| BlsSecretKey::key_gen(&[0x50 + i as u8; 32]).expect("key")).collect()
}

fn engine(index: u32, keys: &[BlsSecretKey]) -> (ConsensusEngine, mpsc::Receiver<EngineOutput>) {
    let infos: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(i, sk)| ValidatorInfo {
            address: Address::with_last_byte(i as u8),
            bls_public_key: sk.public_key(),
            p2p_peer_id: None,
        })
        .collect();
    let (tx, rx) = mpsc::channel(4096);
    let mut engine =
        ConsensusEngine::new(index, keys[index as usize].clone(), ValidatorSet::new(&infos, 1), 60_000, 120_000, tx);
    engine.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 1143, genesis_hash: B256::repeat_byte(0x42) });
    (engine, rx)
}

fn drain(rx: &mut mpsc::Receiver<EngineOutput>) -> Vec<EngineOutput> {
    let mut out = Vec::new();
    while let Ok(output) = rx.try_recv() {
        out.push(output);
    }
    out
}

fn evidence(outputs: &[EngineOutput], profile: ConsensusSigningProfile) -> Vec<(EquivocationKind, u32, B256, B256)> {
    outputs
        .iter()
        .filter_map(|output| match output {
            EngineOutput::EquivocationDetected { view, validator, hash1, hash2, evidence } => {
                assert_eq!(*view, evidence.view);
                assert!(evidence.verify(profile), "the pair verifies on its own");
                Some((evidence.kind, *validator, *hash1, *hash2))
            }
            _ => None,
        })
        .collect()
}

/// A Round-1 vote or a commit vote of view 1 by `voter` for `hash`, signed by
/// `signer` (a forgery when the two differ).
fn message(kind: EquivocationKind, profile: ConsensusSigningProfile, keys: &[BlsSecretKey], voter: u32, signer: usize, hash: B256) -> ConsensusMessage {
    match kind {
        EquivocationKind::Vote => ConsensusMessage::Vote(Vote {
            view: 1,
            block_hash: hash,
            voter,
            signature: profile.sign(&keys[signer], &profile.vote_message(1, hash)),
        }),
        _ => ConsensusMessage::CommitVote(CommitVote {
            view: 1,
            block_hash: hash,
            voter,
            signature: profile.sign(&keys[signer], &profile.commit_message(1, hash, B256::ZERO)),
        }),
    }
}

/// Delivers `message` from `peer` the way the service does: through the
/// batch queue when batching is on, then the ordinary path.
fn deliver(engine: &mut ConsensusEngine, message: ConsensusMessage, peer: PeerKey) {
    if let Some(message) = engine.queue_vote_from(message, Some(peer)) {
        let _ = engine.process_event_from(ConsensusEvent::Message(message), Some(peer));
    }
    let _ = engine.flush_votes();
}

/// Forged copies under voter 2 arrive from peer P for both roots, then the
/// voter's two real roots arrive through peer Q: the member records the pair.
fn forged_first_then_real_pair(kind: EquivocationKind) {
    let keys = keys();
    for batched in [false, true] {
        let (mut member, mut rx) = engine(MEMBER, &keys);
        member.set_vote_aggregate(batched);
        assert!(!member.is_current_leader());
        let profile = member.signing_profile();
        let forged = |hash| message(kind, profile, &keys, VOTER, 0, hash);
        let real = |hash| message(kind, profile, &keys, VOTER, VOTER as usize, hash);
        deliver(&mut member, forged(A), FORGER);
        deliver(&mut member, forged(B), FORGER);
        deliver(&mut member, forged(A), FORGER);
        assert!(evidence(&drain(&mut rx), profile).is_empty(), "forgeries prove nothing");
        deliver(&mut member, real(A), HONEST);
        deliver(&mut member, real(A), HONEST);
        deliver(&mut member, real(B), HONEST);
        assert_eq!(evidence(&drain(&mut rx), profile), vec![(kind, VOTER, A, B)], "batched: {batched}");
        // Reported once.
        deliver(&mut member, real(B), FORGER);
        deliver(&mut member, real(A), HONEST);
        assert!(evidence(&drain(&mut rx), profile).is_empty());
    }
}

#[test]
fn a_member_proves_a_double_vote_past_forged_copies() {
    forged_first_then_real_pair(EquivocationKind::Vote);
}

#[test]
fn a_member_proves_a_double_commit_vote_past_forged_copies() {
    forged_first_then_real_pair(EquivocationKind::CommitVote);
}

#[test]
fn a_forged_pair_is_no_evidence() {
    let keys = keys();
    for kind in [EquivocationKind::Vote, EquivocationKind::CommitVote] {
        let (mut member, mut rx) = engine(MEMBER, &keys);
        let profile = member.signing_profile();
        // Two forgeries; then one real root and a forged second.
        deliver(&mut member, message(kind, profile, &keys, VOTER, 0, A), FORGER);
        deliver(&mut member, message(kind, profile, &keys, VOTER, 3, B), FORGER);
        deliver(&mut member, message(kind, profile, &keys, VOTER, VOTER as usize, A), HONEST);
        deliver(&mut member, message(kind, profile, &keys, VOTER, 1, B), HONEST);
        assert!(evidence(&drain(&mut rx), profile).is_empty(), "{kind:?}");
    }
}

#[test]
fn the_failure_bound_is_per_sending_peer() {
    let keys = keys();
    let kind = EquivocationKind::Vote;
    let (mut member, mut rx) = engine(MEMBER, &keys);
    let profile = member.signing_profile();
    deliver(&mut member, message(kind, profile, &keys, VOTER, VOTER as usize, A), HONEST);
    // P floods forged second roots: each costs a failed check until its
    // budget for the view is used up.
    for i in 0..(FAILURES_PER_PEER_VIEW as u8 + 8) {
        deliver(&mut member, message(kind, profile, &keys, VOTER, 0, B256::repeat_byte(0x30 + i)), FORGER);
    }
    assert!(member.member_equivocation.exhausted(1, Some(FORGER)));
    assert!(!member.member_equivocation.exhausted(1, Some(HONEST)));
    // P is ignored for evidence in the view, even with the real copy...
    deliver(&mut member, message(kind, profile, &keys, VOTER, VOTER as usize, B), FORGER);
    assert!(evidence(&drain(&mut rx), profile).is_empty());
    // ...while every other peer is still checked.
    deliver(&mut member, message(kind, profile, &keys, VOTER, VOTER as usize, B), HONEST);
    assert_eq!(evidence(&drain(&mut rx), profile), vec![(kind, VOTER, A, B)]);
}

#[test]
fn a_member_never_counts_a_vote_toward_a_qc() {
    let keys = keys();
    for batched in [false, true] {
        let (mut member, mut rx) = engine(MEMBER, &keys);
        member.set_vote_aggregate(batched);
        let profile = member.signing_profile();
        for kind in [EquivocationKind::Vote, EquivocationKind::CommitVote] {
            for voter in 0..N as u32 {
                deliver(&mut member, message(kind, profile, &keys, voter, voter as usize, A), HONEST);
            }
        }
        // An equivocating voter's pair is evidence and still no quorum.
        deliver(&mut member, message(EquivocationKind::Vote, profile, &keys, VOTER, VOTER as usize, B), HONEST);
        let outputs = drain(&mut rx);
        assert!(member.prepare_qc.is_none(), "batched: {batched}");
        assert!(member.vote_collector.is_none() || member.vote_collector.as_ref().is_some_and(|c| c.vote_count() == 0));
        assert!(!outputs.iter().any(|o| matches!(
            o,
            EngineOutput::BroadcastMessage(ConsensusMessage::PrepareQC(_) | ConsensusMessage::Decide(_))
                | EngineOutput::BlockCommitted { .. }
        )));
        assert_eq!(evidence(&outputs, profile), vec![(EquivocationKind::Vote, VOTER, A, B)]);
        assert_eq!(member.current_view(), 1, "no view moved by votes");
    }
}

#[test]
fn a_member_proves_a_pair_split_across_the_view_boundary() {
    let keys = keys();
    for kind in [EquivocationKind::Vote, EquivocationKind::CommitVote] {
        for batched in [false, true] {
            let (mut member, mut rx) = engine(MEMBER, &keys);
            member.set_vote_aggregate(batched);
            let profile = member.signing_profile();
            deliver(&mut member, message(kind, profile, &keys, VOTER, 0, A), FORGER);
            deliver(&mut member, message(kind, profile, &keys, VOTER, VOTER as usize, A), HONEST);
            member.advance_to_view(2).expect("advance");
            drain(&mut rx);
            // The second root arrives late, for the closed view.
            deliver(&mut member, message(kind, profile, &keys, VOTER, VOTER as usize, B), HONEST);
            assert_eq!(evidence(&drain(&mut rx), profile), vec![(kind, VOTER, A, B)], "{kind:?} batched: {batched}");
        }
    }
}

#[test]
fn the_leader_path_does_not_report_twice() {
    // View 1's leader keeps its own trackers; the member tracker stays out.
    let keys = keys();
    let (mut leader, mut rx) = engine(1, &keys);
    let profile = leader.signing_profile();
    deliver(&mut leader, message(EquivocationKind::Vote, profile, &keys, VOTER, VOTER as usize, A), HONEST);
    deliver(&mut leader, message(EquivocationKind::Vote, profile, &keys, VOTER, VOTER as usize, B), HONEST);
    assert_eq!(evidence(&drain(&mut rx), profile), vec![(EquivocationKind::Vote, VOTER, A, B)]);
}
