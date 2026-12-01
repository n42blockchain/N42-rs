// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-3 through the engine's QC checks: a cached failure never changes
//! an outcome, and never blocks a different certificate.

use super::profile1_tests::{engine, prepare_qc};
use super::*;
use crate::protocol::quorum::verify_qc_with_profile;
use crate::VoteRules;

/// A junk QC is refused, and refused again (the second time on a hit); a
/// genuine QC on the same view and block, with the junk's bitmap or another
/// one, is not blocked.
#[test]
fn a_junk_qc_does_not_block_a_valid_one_with_the_same_view_and_block() {
    let (e, sks, vs, _rx) = engine(0, true, VoteRules::PROFILE1);
    let profile = e.signing_profile;
    let block = B256::repeat_byte(0x88);
    let good = prepare_qc(&e, &sks, &vs, 20, block);
    let mut junk = good.clone();
    junk.aggregate_signature = profile.sign(&sks[0], b"junk");
    for _ in 0..2 {
        assert!(verify_qc_with_profile(&junk, &vs, profile).is_err());
    }
    let message = profile.vote_message(20, block);
    let mut collector = VoteCollector::new(20, block, vs.len());
    for i in 1..4u32 {
        collector.add_vote(i, profile.sign(&sks[i as usize], &message)).expect("vote");
    }
    let other_bitmap = collector.build_qc_with_profile_message(&vs, &message, profile).expect("qc");
    assert!(verify_qc_with_profile(&other_bitmap, &vs, profile).is_ok());
    assert!(verify_qc_with_profile(&good, &vs, profile).is_ok());
    assert!(verify_qc_with_profile(&junk, &vs, profile).is_err());
}
