// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The gossip half of the 2026-12-09 question (the engine half is
//! `n42-h2-consensus`'s `justify_view_bound_tests`): a proposal for view `v`
//! whose justify QC names a view `>= v` is rejected by the profile-1 gossip
//! validator (`check_consensus_fields`, AM36) whatever its signatures --
//! the check reads views only, so a valid QC fares no better than a forged
//! one. A justify QC below `v` is accepted. A chain that is not profile 1
//! installs no validator: the transport hands every decoded message on.

use alloy_primitives::B256;
use n42_h2_net::validate::{check_consensus_fields, GossipVerdict};
use n42_h2_net::{HeaderProfile, Profile1Gossip};
use n42_h2_wire::h2_wire::{H2Message, H2Proposal, H2QuorumCertificate};

const N: usize = 4;

fn bitmap(signers: &[usize]) -> Vec<u8> {
    let mut out = (N as u16).to_le_bytes().to_vec();
    out.resize(2 + N.div_ceil(8), 0);
    for i in signers {
        out[2 + i / 8] |= 1 << (i % 8);
    }
    out
}

fn proposal(view: u64, justify: u64) -> H2Message {
    let signature = n42_h2_primitives::bls::BlsSecretKey::from_bytes(&[7; 32]).expect("a key").sign(b"x");
    H2Message::Proposal(H2Proposal {
        view,
        block_hash: B256::repeat_byte(2),
        justify_qc: H2QuorumCertificate {
            view: justify,
            block_hash: B256::repeat_byte(1),
            aggregate_signature: vec![0; 96],
            signers_bitmap: bitmap(&[0, 1, 2]),
        },
        proposer: (view % N as u64) as u32,
        signature,
        prepare_qc: None,
        tx_root_hash: B256::ZERO,
    })
}

#[test]
fn a_justify_qc_at_or_above_the_proposal_view_is_rejected_by_gossip() {
    let gossip = Profile1Gossip::new(N, HeaderProfile::Gov5H2);
    for v in [6u64, 61] {
        for justify in [v, v + 1, v + 40] {
            let message = proposal(v, justify);
            let err = check_consensus_fields(&message, N).expect_err("refused");
            assert!(err.contains("not below proposal view"), "{err}");
            assert!(
                matches!(gossip.consensus_verdict(&message), GossipVerdict::Reject(_)),
                "v={v} justify={justify}: rejected, not forwarded, the sender penalised"
            );
        }
        assert_eq!(gossip.consensus_verdict(&proposal(v, v - 1)), GossipVerdict::Accept, "justify below v");
        assert!(check_consensus_fields(&proposal(v, v - 1), N).is_ok());
    }
}
