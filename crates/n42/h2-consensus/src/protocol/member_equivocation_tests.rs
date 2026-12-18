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

use super::member_equivocation::side_verification_budget;
use super::quorum::ConsensusSigningProfile;
use super::state_machine::{ConsensusEngine, ConsensusEvent, EngineOutput};
use crate::{EquivocationKind, ValidatorInfo, ValidatorSet};

const N: usize = 4;
/// View 1's leader is validator 1; the observing member is validator 3 and
/// validator 2 equivocates.
const MEMBER: u32 = 3;
const VOTER: u32 = 2;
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
    message_at(kind, 1, profile, keys, voter, signer, hash)
}

/// [`message`] for `view`.
fn message_at(
    kind: EquivocationKind,
    view: u64,
    profile: ConsensusSigningProfile,
    keys: &[BlsSecretKey],
    voter: u32,
    signer: usize,
    hash: B256,
) -> ConsensusMessage {
    match kind {
        EquivocationKind::Vote => ConsensusMessage::Vote(Vote {
            view,
            block_hash: hash,
            voter,
            signature: profile.sign(&keys[signer], &profile.vote_message(view, hash)),
        }),
        _ => ConsensusMessage::CommitVote(CommitVote {
            view,
            block_hash: hash,
            voter,
            signature: profile.sign(&keys[signer], &profile.commit_message(view, hash, B256::ZERO)),
        }),
    }
}

/// A progress vote of view 1 by voter 2 (a valid signature over the
/// progress message, not a Round-1 vote).
fn progress(profile: ConsensusSigningProfile, keys: &[BlsSecretKey], hash: B256) -> ConsensusMessage {
    ConsensusMessage::Vote(Vote {
        view: 1,
        block_hash: hash,
        voter: VOTER,
        signature: profile.sign(&keys[VOTER as usize], &profile.progress_vote_message(1, hash)),
    })
}

/// Delivers `message` the way the service does: through the batch queue
/// when batching is on, then the ordinary path.
fn deliver(engine: &mut ConsensusEngine, message: ConsensusMessage) {
    if let Some(message) = engine.queue_vote(message) {
        let _ = engine.process_event(ConsensusEvent::Message(message));
    }
    let _ = engine.flush_votes();
}

/// Delivers a copy whose signature the gossip guard verified (guard on).
fn deliver_verified(engine: &mut ConsensusEngine, kind: EquivocationKind, voter: u32, hash: B256, keys: &[BlsSecretKey]) {
    let profile = engine.signing_profile();
    let signature = match message(kind, profile, keys, voter, voter as usize, hash) {
        ConsensusMessage::Vote(v) => v.signature,
        ConsensusMessage::CommitVote(cv) => cv.signature,
        _ => unreachable!("a vote"),
    };
    engine.member_vote_evidence(kind, 1, voter, hash, &signature, true).expect("emitted");
}

/// Spends view 1's side-verification budget with forgeries under voter 2:
/// one real first root, then forged second roots well past the budget.
fn saturate(engine: &mut ConsensusEngine, kind: EquivocationKind, keys: &[BlsSecretKey], real_first: B256) {
    let profile = engine.signing_profile();
    deliver(engine, message(kind, profile, keys, VOTER, VOTER as usize, real_first));
    for i in 0..(BUDGET as u8 + 16) {
        deliver(engine, message(kind, profile, keys, VOTER, 0, B256::repeat_byte(0x30 + i)));
    }
}

const BUDGET: u32 = side_verification_budget(N);

/// Forged copies under voter 2 for both roots (relayed by honest peers:
/// gossip names no author), then the voter's two real roots: the member
/// records the pair.
fn forged_first_then_real_pair(kind: EquivocationKind) {
    let keys = keys();
    for batched in [false, true] {
        let (mut member, mut rx) = engine(MEMBER, &keys);
        member.set_vote_aggregate(batched);
        assert!(!member.is_current_leader());
        let profile = member.signing_profile();
        let forged = |hash| message(kind, profile, &keys, VOTER, 0, hash);
        let real = |hash| message(kind, profile, &keys, VOTER, VOTER as usize, hash);
        deliver(&mut member, forged(A));
        deliver(&mut member, forged(B));
        deliver(&mut member, forged(A));
        assert!(evidence(&drain(&mut rx), profile).is_empty(), "forgeries prove nothing");
        deliver(&mut member, real(A));
        deliver(&mut member, real(A));
        deliver(&mut member, real(B));
        assert_eq!(evidence(&drain(&mut rx), profile), vec![(kind, VOTER, A, B)], "batched: {batched}");
        // Reported once.
        deliver(&mut member, real(B));
        deliver(&mut member, real(A));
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
fn relayed_forgeries_below_the_budget_do_not_block_evidence() {
    let keys = keys();
    for kind in [EquivocationKind::Vote, EquivocationKind::CommitVote] {
        let (mut member, mut rx) = engine(MEMBER, &keys);
        let profile = member.signing_profile();
        deliver(&mut member, message(kind, profile, &keys, VOTER, VOTER as usize, A));
        // Forged second roots, interleaved with the forged first, short of
        // the budget: each costs one check, none blocks the real pair.
        let mut i = 0u8;
        while member.member_equivocation.spent(1) + 2 < BUDGET {
            deliver(&mut member, message(kind, profile, &keys, VOTER, 0, B256::repeat_byte(0x30 + i)));
            deliver(&mut member, message(kind, profile, &keys, VOTER, 0, A));
            i += 1;
        }
        assert!(evidence(&drain(&mut rx), profile).is_empty());
        deliver(&mut member, message(kind, profile, &keys, VOTER, VOTER as usize, B));
        assert_eq!(evidence(&drain(&mut rx), profile), vec![(kind, VOTER, A, B)], "{kind:?}");
        assert!(member.member_equivocation.spent(1) <= BUDGET);
    }
}

#[test]
fn a_forged_pair_is_no_evidence() {
    let keys = keys();
    for kind in [EquivocationKind::Vote, EquivocationKind::CommitVote] {
        let (mut member, mut rx) = engine(MEMBER, &keys);
        let profile = member.signing_profile();
        // Two forgeries; then one real root and a forged second.
        deliver(&mut member, message(kind, profile, &keys, VOTER, 0, A));
        deliver(&mut member, message(kind, profile, &keys, VOTER, 3, B));
        deliver(&mut member, message(kind, profile, &keys, VOTER, VOTER as usize, A));
        deliver(&mut member, message(kind, profile, &keys, VOTER, 1, B));
        assert!(evidence(&drain(&mut rx), profile).is_empty(), "{kind:?}");
    }
}

#[test]
fn saturation_never_deletes_a_verified_root() {
    let keys = keys();
    for kind in [EquivocationKind::Vote, EquivocationKind::CommitVote] {
        let (mut member, mut rx) = engine(MEMBER, &keys);
        let profile = member.signing_profile();
        saturate(&mut member, kind, &keys, A);
        assert_eq!(member.member_equivocation.spent(1), BUDGET, "the view's budget caps the checks");
        assert!(member.member_equivocation.is_verified(kind, 1, VOTER, A), "root A stays recorded");
        // The stated limit: past the budget the real second root, unverified,
        // proves nothing on a non-leader...
        deliver(&mut member, message(kind, profile, &keys, VOTER, VOTER as usize, B));
        assert!(evidence(&drain(&mut rx), profile).is_empty());
        assert!(member.member_equivocation.is_verified(kind, 1, VOTER, A));
        assert_eq!(member.member_equivocation.spent(1), BUDGET);
    }
}

#[test]
fn verified_copies_bypass_the_budget() {
    let keys = keys();
    for kind in [EquivocationKind::Vote, EquivocationKind::CommitVote] {
        // A saturated view: root A was verified before the budget ran out.
        let (mut member, mut rx) = engine(MEMBER, &keys);
        let profile = member.signing_profile();
        saturate(&mut member, kind, &keys, A);
        deliver_verified(&mut member, kind, VOTER, B, &keys);
        assert_eq!(evidence(&drain(&mut rx), profile), vec![(kind, VOTER, A, B)], "{kind:?}");
        assert_eq!(member.member_equivocation.spent(1), BUDGET);
        // Another voter's key in the same saturated view: both roots
        // guard-verified, no side verification at all.
        let other = 0;
        deliver_verified(&mut member, kind, other, A, &keys);
        deliver_verified(&mut member, kind, other, B, &keys);
        assert_eq!(evidence(&drain(&mut rx), profile), vec![(kind, other, A, B)]);
        assert_eq!(member.member_equivocation.spent(1), BUDGET);
    }
}

#[test]
fn saturation_never_touches_the_leaders_record() {
    // View 1's leader verifies every vote it receives on its own path; the
    // member budget does not apply to it.
    let keys = keys();
    for kind in [EquivocationKind::Vote, EquivocationKind::CommitVote] {
        let (mut leader, mut rx) = engine(1, &keys);
        assert!(leader.is_current_leader());
        let profile = leader.signing_profile();
        saturate(&mut leader, kind, &keys, A);
        deliver(&mut leader, message(kind, profile, &keys, VOTER, VOTER as usize, B));
        assert_eq!(evidence(&drain(&mut rx), profile), vec![(kind, VOTER, A, B)], "{kind:?}");
        assert_eq!(leader.member_equivocation.spent(1), 0, "the member tracker stays out");
    }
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
                deliver(&mut member, message(kind, profile, &keys, voter, voter as usize, A));
            }
        }
        // An equivocating voter's pair is evidence and still no quorum.
        deliver(&mut member, message(EquivocationKind::Vote, profile, &keys, VOTER, VOTER as usize, B));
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
            deliver(&mut member, message(kind, profile, &keys, VOTER, 0, A));
            deliver(&mut member, message(kind, profile, &keys, VOTER, VOTER as usize, A));
            member.advance_to_view(2).expect("advance");
            drain(&mut rx);
            // The second root arrives late, for the closed view.
            deliver(&mut member, message(kind, profile, &keys, VOTER, VOTER as usize, B));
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
    deliver(&mut leader, message(EquivocationKind::Vote, profile, &keys, VOTER, VOTER as usize, A));
    deliver(&mut leader, message(EquivocationKind::Vote, profile, &keys, VOTER, VOTER as usize, B));
    assert_eq!(evidence(&drain(&mut rx), profile), vec![(EquivocationKind::Vote, VOTER, A, B)]);
}

#[test]
fn progress_votes_at_a_member_are_never_evidence_and_cost_once() {
    let keys = keys();
    let (mut member, mut rx) = engine(MEMBER, &keys);
    assert!(member.vote_rules.progress_votes_allowed());
    let profile = member.signing_profile();
    let real = |hash| message(EquivocationKind::Vote, profile, &keys, VOTER, VOTER as usize, hash);
    // Progress then Round-1 of one root, and a progress vote of another root.
    deliver(&mut member, progress(profile, &keys, A));
    deliver(&mut member, real(A));
    deliver(&mut member, progress(profile, &keys, B));
    assert!(evidence(&drain(&mut rx), profile).is_empty(), "a progress vote proves nothing");
    let spent = member.member_equivocation.spent(1);
    for _ in 0..8 {
        deliver(&mut member, progress(profile, &keys, A));
        deliver(&mut member, progress(profile, &keys, B));
    }
    assert_eq!(member.member_equivocation.spent(1), spent, "re-delivered progress votes cost nothing");
    assert!(evidence(&drain(&mut rx), profile).is_empty());
    // A real second Round-1 vote is still a pair.
    deliver(&mut member, real(B));
    assert_eq!(evidence(&drain(&mut rx), profile), vec![(EquivocationKind::Vote, VOTER, A, B)]);
}

#[test]
fn the_window_edge_and_pruning_at_the_engine() {
    let keys = keys();
    let kind = EquivocationKind::Vote;
    let (mut member, mut rx) = engine(MEMBER, &keys);
    let profile = member.signing_profile();
    member.advance_to_view(10).expect("advance");
    drain(&mut rx);
    let window = crate::VOTERS_SEEN_WINDOW as u64;
    let (edge, outside) = (10 - window, 10 - window - 1);
    let voter = VOTER;
    assert!(!member.is_leader_for_view(edge) && !member.is_leader_for_view(outside));
    let at = |view, hash| message_at(kind, view, profile, &keys, voter, voter as usize, hash);
    // current - 8 is in the window; current - 9 is not.
    deliver(&mut member, at(edge, A));
    deliver(&mut member, at(edge, B));
    assert_eq!(evidence(&drain(&mut rx), profile), vec![(kind, voter, A, B)]);
    deliver(&mut member, at(outside, A));
    deliver(&mut member, at(outside, B));
    assert!(evidence(&drain(&mut rx), profile).is_empty());
    assert_eq!(member.member_equivocation.spent(outside), 0);
    // A first copy of the edge view's other kind, then the view leaves the
    // window: pruned, and not re-admitted by its second root.
    let commit_at = |view, hash| message_at(EquivocationKind::CommitVote, view, profile, &keys, voter, voter as usize, hash);
    deliver(&mut member, commit_at(edge, A));
    member.advance_to_view(11).expect("advance");
    drain(&mut rx);
    deliver(&mut member, commit_at(edge, B));
    assert!(evidence(&drain(&mut rx), profile).is_empty());
    assert_eq!(member.member_equivocation.spent(edge), 0, "the pruned view spends nothing");
}

#[test]
fn one_flood_saturates_a_member_but_not_the_leader_of_the_view() {
    let keys = keys();
    for kind in [EquivocationKind::Vote, EquivocationKind::CommitVote] {
        let (mut member, mut member_rx) = engine(MEMBER, &keys);
        let (mut leader, mut leader_rx) = engine(1, &keys);
        let profile = member.signing_profile();
        for e in [&mut member, &mut leader] {
            saturate(e, kind, &keys, A);
            deliver(e, message(kind, profile, &keys, VOTER, VOTER as usize, B));
        }
        assert!(evidence(&drain(&mut member_rx), profile).is_empty(), "the stated limit, on the member");
        assert!(member.member_equivocation.is_verified(kind, 1, VOTER, A));
        assert_eq!(evidence(&drain(&mut leader_rx), profile), vec![(kind, VOTER, A, B)], "the leader still records");
    }
}

#[test]
fn a_validator_change_commit_vote_is_missed_never_false() {
    // On the native profile the commit message carries the changes hash. A
    // member that holds no proposal for these blocks builds the message
    // with a zero changes hash (EQUIV7 F1): a genuine pair signed over
    // non-zero changes fails its check and nothing is recorded. On the v4
    // profile the commit domain signs zero changes, so the pair is proven.
    let keys = keys();
    let changes = B256::repeat_byte(0xC7);
    for v4 in [false, true] {
        let (mut member, mut rx) = engine(MEMBER, &keys);
        if !v4 {
            member.signing_profile = ConsensusSigningProfile::Native;
        }
        let profile = member.signing_profile();
        let commit = |hash| {
            ConsensusMessage::CommitVote(CommitVote {
                view: 1,
                block_hash: hash,
                voter: VOTER,
                signature: profile.sign(&keys[VOTER as usize], &profile.commit_message(1, hash, changes)),
            })
        };
        deliver(&mut member, commit(A));
        deliver(&mut member, commit(B));
        let found = evidence(&drain(&mut rx), profile);
        if v4 {
            assert_eq!(found, vec![(EquivocationKind::CommitVote, VOTER, A, B)]);
        } else {
            assert!(found.is_empty(), "missed evidence, never false evidence");
            assert!(!member.member_equivocation.is_verified(EquivocationKind::CommitVote, 1, VOTER, A));
            assert!(!member.member_equivocation.is_verified(EquivocationKind::CommitVote, 1, VOTER, B));
        }
    }
}
