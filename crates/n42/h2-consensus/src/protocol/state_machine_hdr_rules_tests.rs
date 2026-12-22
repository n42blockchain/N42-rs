// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! n42-ra's header-rule review (2026-12-22), item 2: view 0.
//!
//! The common rule: a view-0 justify is accepted only as the genesis QC
//! (its block hash, no signer) and with genesis as the block's parent;
//! signature bytes are not compared. n42-26 found that with the lock still
//! at 0 a view-0 justify skipped signature checks whatever block it named.
//! These tests feed such proposals to an engine whose lock is at view 0.

use super::profile1_tests::{engine, follower_of, outputs, prepare_qc, proposal, votes_for};
use super::*;
use crate::VoteRules;
use bitvec::prelude::*;

const GENESIS: B256 = B256::repeat_byte(0x44);

/// A fresh profile-1 follower of view 1 with genesis named: lock at view 0.
fn fresh() -> (ConsensusEngine, super::profile1_tests::Keys, ValidatorSet, mpsc::Receiver<EngineOutput>) {
    let (mut e, sks, vs, rx) = engine(follower_of(&[1]), true, VoteRules::PROFILE1);
    e.set_genesis_block(GENESIS);
    assert_eq!(e.locked_qc().view, 0, "the lock starts at view 0");
    assert_eq!(e.locked_qc().block_hash, B256::ZERO);
    (e, sks, vs, rx)
}

/// Feeds the proposal, then the check and the import of its block (parent
/// `parent`); returns the proposal's verdict and the votes cast for it.
fn feed(
    e: &mut ConsensusEngine,
    rx: &mut mpsc::Receiver<EngineOutput>,
    sks: &super::profile1_tests::Keys,
    block: B256,
    parent: B256,
    justify: QuorumCertificate,
) -> (ConsensusResult<()>, usize) {
    let p = proposal(e, sks, 1, block, justify);
    let verdict = e.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(p)));
    e.remember_test_block(block, parent, 1);
    let _ = e.process_event(ConsensusEvent::BlockImported(block));
    let _ = e.process_event(ConsensusEvent::BlockImported(block));
    (verdict, votes_for(&outputs(rx), block))
}

/// 2(a) and 2(b): a quorum-signed view-0 certificate past genesis -- it
/// names a non-genesis block -- is refused with the lock at view 0; so is
/// the same block named with no signer, and the genesis hash with signers.
/// The lock does not move.
#[test]
fn hdr_rules_a_view0_justify_naming_a_non_genesis_block_is_refused_at_lock_0() {
    let block = B256::repeat_byte(0xE1);
    let other = B256::repeat_byte(0xE2);

    // Quorum-signed (three of four, a valid aggregate over (0, other)).
    let (mut e, sks, vs, mut rx) = fresh();
    let signed = prepare_qc(&e, &sks, &vs, 0, other);
    assert_eq!(signed.view, 0);
    assert_eq!(signed.signers.count_ones(), 3);
    let (verdict, votes) = feed(&mut e, &mut rx, &sks, block, other, signed);
    assert!(matches!(verdict, Err(ConsensusError::InvalidQC { view: 0, .. })), "{verdict:?}");
    assert_eq!(votes, 0, "no vote");
    assert_eq!(e.last_voted_view(), 0);
    assert_eq!(e.locked_qc().view, 0);
    assert_eq!(e.locked_qc().block_hash, B256::ZERO, "the lock did not move to the named block");

    // Without signatures: the non-genesis block, no signer.
    let (mut e, sks, _, mut rx) = fresh();
    let unsigned = QuorumCertificate { block_hash: other, ..QuorumCertificate::genesis() };
    let (verdict, votes) = feed(&mut e, &mut rx, &sks, block, other, unsigned);
    assert!(matches!(verdict, Err(ConsensusError::InvalidQC { view: 0, .. })), "{verdict:?}");
    assert_eq!(votes, 0);
    assert_eq!(e.locked_qc().block_hash, B256::ZERO);

    // The genesis block's own hash named in a view-0 justify (the engine's
    // genesis QC names the zero hash).
    let (mut e, sks, _, mut rx) = fresh();
    let named_genesis = QuorumCertificate { block_hash: GENESIS, ..QuorumCertificate::genesis() };
    let (verdict, votes) = feed(&mut e, &mut rx, &sks, block, GENESIS, named_genesis);
    assert!(matches!(verdict, Err(ConsensusError::InvalidQC { view: 0, .. })), "{verdict:?}");
    assert_eq!(votes, 0);

    // The genesis (zero) hash, but a signer set.
    let (mut e, sks, vs, mut rx) = fresh();
    let with_signers = prepare_qc(&e, &sks, &vs, 0, B256::ZERO);
    assert!(with_signers.signers.any());
    let (verdict, votes) = feed(&mut e, &mut rx, &sks, block, GENESIS, with_signers);
    assert!(matches!(verdict, Err(ConsensusError::InvalidQC { view: 0, .. })), "{verdict:?}");
    assert_eq!(votes, 0);
}

/// 2(a), second clause: the genesis QC as justify, the block's parent not
/// genesis: no vote (profile 1). The control on genesis is voted.
#[test]
fn hdr_rules_a_genesis_justify_on_a_non_genesis_parent_gets_no_vote_at_lock_0() {
    let block = B256::repeat_byte(0xE3);
    let (mut e, sks, _, mut rx) = fresh();
    let (verdict, votes) = feed(&mut e, &mut rx, &sks, block, B256::repeat_byte(0xD1), QuorumCertificate::genesis());
    assert!(verdict.is_ok(), "the proposal is taken; the vote is what is withheld: {verdict:?}");
    assert_eq!(votes, 0, "a genesis justify on a non-genesis parent");
    assert_eq!(e.last_voted_view(), 0);

    let (mut e, sks, _, mut rx) = fresh();
    let (verdict, votes) = feed(&mut e, &mut rx, &sks, block, GENESIS, QuorumCertificate::genesis());
    assert!(verdict.is_ok(), "{verdict:?}");
    assert_eq!(votes, 1, "the control: a child of genesis is voted");
}

/// The common rule does not compare signature bytes: the genesis QC with
/// any signature value (no signer) is the genesis QC in the engine.
#[test]
fn hdr_rules_the_genesis_justify_signature_bytes_are_not_compared_in_the_engine() {
    let block = B256::repeat_byte(0xE4);
    let (mut e, sks, _, mut rx) = fresh();
    let other_sig = QuorumCertificate {
        aggregate_signature: sks[0].sign(b"not the genesis placeholder"),
        signers: bitvec![u8, Msb0; 0, 0, 0, 0],
        ..QuorumCertificate::genesis()
    };
    let (verdict, votes) = feed(&mut e, &mut rx, &sks, block, GENESIS, other_sig);
    assert!(verdict.is_ok(), "{verdict:?}");
    assert_eq!(votes, 1);
}

/// On the wire (what a gov5 or n42-26 proposal is decoded through): a
/// quorum-signed view-0 QC naming a block is refused before the engine; the
/// genesis QC decodes. Records what rs does with non-empty signature bytes
/// on an otherwise-genesis wire QC.
#[test]
fn hdr_rules_wire_view0_qcs() {
    use crate::wire_bridge::{qc_to_engine, qc_to_wire};
    let (e, sks, vs, _rx) = fresh();
    let signed = prepare_qc(&e, &sks, &vs, 0, B256::repeat_byte(0xE2));
    let wire = qc_to_wire(&signed).expect("encodes");
    assert!(qc_to_engine(&wire, 4, "test").is_err(), "a signed view-0 QC naming a block");

    let genesis = qc_to_wire(&QuorumCertificate::genesis()).expect("encodes");
    assert_eq!(qc_to_engine(&genesis, 4, "test").expect("the genesis QC"), QuorumCertificate::genesis());

    // Zero hash, no signer, but signature bytes present: rs requires them
    // empty (wire_bridge::is_genesis_qc), stricter than "not compared".
    let mut with_bytes = genesis.clone();
    with_bytes.aggregate_signature = sks[0].sign(b"x").to_bytes().to_vec();
    assert!(qc_to_engine(&with_bytes, 4, "test").is_err(), "rs: non-empty signature bytes are refused on the wire");
}
