// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A cross-client vector from rs's encoder: an H2-v4 proposal at view 1
//! with the genesis QC as justify (chain 1143, genesis 0x42.., block
//! 0x55.., proposer 1), signed with a throwaway key derived as
//! `h2_keygen --seed view0-20261222` derives validator 1's. The genesis QC
//! bytes are compared with n42-26's vector of 2026-12-22.
//!
//! `N42_VECTOR_OUT=<file>` also writes the vector in n42-26's format.

use alloy_primitives::{keccak256, B256};
use n42_h2_consensus::wire_bridge::{qc_to_wire, to_engine, to_wire};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_primitives::consensus::{
    h2_v4_proposal_signing_message, ConsensusMessage, H2V4ChainIdentity, Proposal, QuorumCertificate,
};
use n42_h2_wire::h2_wire::encode_h2_qc;
use n42_h2_wire::{decode_envelope, decode_gossip, encode_envelope, encode_gossip, H2Message};
use sha2::Digest as _;

const SEED_LABEL: &str = "view0-20261222";

/// n42-26's `genesisQc` line: view 0, hash length 32, the zero hash,
/// signature length 0, bitmap length 0.
const N42_26_GENESIS_QC: &str = "00000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

#[test]
fn view1_proposal_with_the_genesis_qc_vector() {
    let identity = H2V4ChainIdentity { chain_id: 1143, genesis_hash: B256::repeat_byte(0x42) };
    let block = B256::repeat_byte(0x55);
    let proposer = 1u32;
    // h2_keygen --seed: key_gen(keccak256("<label>-<index>")).
    let key = BlsSecretKey::key_gen(&keccak256(format!("{SEED_LABEL}-{proposer}")).0).expect("a key");
    let preimage = h2_v4_proposal_signing_message(identity, 1, block, B256::ZERO);
    let signature = key.sign_h2_v4(&preimage);
    let proposal = ConsensusMessage::Proposal(Proposal {
        view: 1,
        block_hash: block,
        justify_qc: QuorumCertificate::genesis(),
        proposer,
        signature: signature.clone(),
        prepare_qc: None,
        tx_root_hash: None,
        validator_changes: None,
    });
    let envelope = to_wire(&proposal, identity, B256::ZERO).expect("to the wire");
    let justify = encode_h2_qc(&qc_to_wire(&QuorumCertificate::genesis()).expect("genesis")).expect("encodes");
    assert_eq!(hex::encode(&justify), N42_26_GENESIS_QC, "the genesis QC justify bytes match n42-26's");
    let wire = encode_envelope(&envelope).expect("envelope");
    let gossip = encode_gossip(&envelope).expect("gossip");

    // The bytes decode back and verify.
    assert_eq!(decode_envelope(&wire, identity).expect("decodes"), envelope);
    assert_eq!(decode_gossip(&gossip, identity).expect("decodes"), envelope);
    let H2Message::Proposal(p) = &envelope.message else { panic!("a proposal") };
    let justify_at = wire.windows(justify.len()).position(|w| w == justify.as_slice());
    assert!(justify_at.is_some(), "the envelope carries the justify bytes as encoded alone");
    assert_eq!(p.justify_qc.view, 0);
    assert!(key.public_key().verify_h2_v4_prevalidated(&preimage, &signature).is_ok(), "the signature verifies");
    let ConsensusMessage::Proposal(back) = to_engine(&envelope, 4).expect("to the engine") else { panic!("a proposal") };
    assert_eq!(back.justify_qc, QuorumCertificate::genesis());

    if let Ok(path) = std::env::var("N42_VECTOR_OUT") {
        let body = format!(
            "# H2-v4 proposal at view 1 with the genesis QC as justify, from rs's encoder (throwaway key, 2026-12-22)\n\
             # test: crates/n42/h2-node/tests/view1_proposal_vector.rs view1_proposal_with_the_genesis_qc_vector\n\
             # key: h2_keygen --seed {SEED_LABEL}, validator-1 (key_gen(keccak256(\"{SEED_LABEL}-1\")))\n\
             chainId 1143\n\
             genesisHash {}\n\
             view 1 blockHash {} proposer 1\n\
             signerPublicKey 0x{}\n\
             signingPreimage 0x{}\n\
             signature 0x{}\n\
             genesisQc 0x{}\n\
             h2v4Envelope 0x{}\n\
             gossipSnappy 0x{}\n",
            identity.genesis_hash,
            block,
            hex::encode(key.public_key().to_bytes()),
            hex::encode(preimage),
            hex::encode(signature.to_bytes()),
            hex::encode(&justify),
            hex::encode(&wire),
            hex::encode(&gossip),
        );
        let digest = sha2::Sha256::digest(body.as_bytes());
        let out = format!("{body}# sha256 of the lines above: {}\n", hex::encode(digest));
        std::fs::write(&path, out).expect("written");
    }
}
