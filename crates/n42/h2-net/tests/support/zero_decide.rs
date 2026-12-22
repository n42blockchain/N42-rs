// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A genuine H2-v4 finality proof for the observer tests: a Decide whose
//! CommitQC a quorum of four seeded validators signed over the **zero**
//! changes_hash, on the identity of gov5's finality fixture.
//!
//! gov5's pinned fixture (`h2_v4_finality_v1.json`) carries a quorum-signed
//! non-zero changes_hash, which H2-v4 refuses before any pairing (n42-b2's
//! ruling, option A, 2026-12-05), so it can no longer stand for a valid
//! Decide. Its bytes stay pinned; tests that need a proof that verifies
//! build this one.

use alloy_primitives::{Address, B256};
use n42_h2_consensus::{ValidatorInfo, ValidatorSet};
use n42_h2_primitives::bls::AggregateSignature;
use n42_h2_primitives::consensus::H2V4ChainIdentity;
use n42_h2_primitives::BlsSecretKey;
use n42_h2_wire::h2_v4::{commit_signing_message, H2V4Envelope};
use n42_h2_wire::h2_wire::{H2Decide, H2Message, H2QuorumCertificate};

/// The view and block the proof decides.
pub const VIEW: u64 = 9001;

/// The identity of gov5's finality fixture (chain 94, genesis `0x11..`).
pub fn fixture_identity() -> H2V4ChainIdentity {
    #[derive(serde::Deserialize)]
    struct Fixture {
        chain_id: u64,
        genesis_hash: String,
    }
    let f: Fixture =
        serde_json::from_str(include_str!("../../../h2-consensus/testdata/h2_v4_finality_v1.json")).unwrap();
    H2V4ChainIdentity { chain_id: f.chain_id, genesis_hash: B256::from_slice(&hex::decode(&f.genesis_hash).unwrap()) }
}

/// Four validators from fixed seeds, and a Decide of view [`VIEW`] signed by
/// three of them over the zero changes_hash.
pub fn zero_decide(identity: H2V4ChainIdentity) -> (ValidatorSet, H2V4Envelope) {
    let keys: Vec<BlsSecretKey> = (1..=4u8).map(|seed| BlsSecretKey::key_gen(&[seed; 32]).unwrap()).collect();
    let validators: Vec<ValidatorInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| ValidatorInfo {
            address: Address::with_last_byte(i as u8 + 1),
            bls_public_key: key.public_key(),
            p2p_peer_id: None,
        })
        .collect();
    let block_hash = B256::repeat_byte(0x44);
    let message = commit_signing_message(identity, VIEW, block_hash, B256::ZERO);
    let signatures: Vec<_> = keys[..3].iter().map(|key| key.sign_h2_v4(&message)).collect();
    let refs: Vec<_> = signatures.iter().collect();
    // Bitmap: u16 LE count, then LSB-first bits (signers 0, 1, 2).
    let signers_bitmap = vec![4, 0, 0b0000_0111];
    let commit_qc = H2QuorumCertificate {
        view: VIEW,
        block_hash,
        aggregate_signature: AggregateSignature::aggregate(&refs).unwrap().to_bytes().to_vec(),
        signers_bitmap,
    };
    let envelope = H2V4Envelope {
        identity,
        changes_hash: B256::ZERO,
        message: H2Message::Decide(H2Decide { view: VIEW, block_hash, commit_qc }),
    };
    (ValidatorSet::new(&validators, 1), envelope)
}
