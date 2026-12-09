// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Probe (second review of AM48 step 2, F1): does QC(V) in a future-view
//! carrier whose own authentication fails move a node from V to V + 1?
//! Node at V = 6, lock below 6; the carrier holds a real QC(6).
//! (a) Proposal(7, justify QC(6)) with a garbage signature;
//! (b) Timeout(66, hqc QC(6)) with a bad signature, beyond the window;
//! (c) PrepareQC { view 7, qc QC(6) }.
//! Each test asserts what this tree does and prints it.

use super::profile1_tests::{engine, follower_of, prepare_qc, proposal, timeout};
use super::*;
use crate::VoteRules;
use n42_h2_primitives::consensus::PrepareQC;

fn at_six() -> (ConsensusEngine, super::profile1_tests::Keys, ValidatorSet, mpsc::Receiver<EngineOutput>, u32) {
    let me = follower_of(&[6, 7]);
    let (mut e, sks, vs, rx) = engine(me, true, VoteRules::PROFILE1);
    e.advance_to_view(6).expect("view 6");
    (e, sks, vs, rx, me)
}

fn report(case: &str, e: &ConsensusEngine) -> bool {
    let moved = e.current_view() == 7;
    println!("F1 probe {case}: view {} lock {} -> {}", e.current_view(), e.locked_qc().view, if moved { "MOVED V->V+1" } else { "STAYED" });
    moved
}

#[test]
fn f1_probe_a_unsigned_proposal() {
    let (mut e, sks, vs, _rx, me) = at_six();
    let mut p = proposal(&e, &sks, 7, B256::repeat_byte(0x71), prepare_qc(&e, &sks, &vs, 6, B256::repeat_byte(0x06)));
    p.signature = e.signing_profile.sign(&sks[me as usize], b"garbage");
    let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(p)));
    assert!(report("(a) Proposal(7, QC6) garbage sig", &e) == EXPECT_A);
}

#[test]
fn f1_probe_b_badly_signed_timeout_beyond_window() {
    let (mut e, sks, vs, _rx, me) = at_six();
    let sender = (0..4u32).find(|i| *i != me).expect("a sender");
    let ConsensusEvent::Message(ConsensusMessage::Timeout(mut t)) =
        timeout(&e, &sks, 66, sender, prepare_qc(&e, &sks, &vs, 6, B256::repeat_byte(0x06)))
    else {
        unreachable!("a Timeout")
    };
    t.signature = e.signing_profile.sign(&sks[me as usize], b"garbage");
    let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(t)));
    assert!(report("(b) Timeout(66, QC6) bad sig", &e) == EXPECT_B);
}

#[test]
fn f1_probe_c_mismatched_prepare_qc() {
    let (mut e, sks, vs, _rx, _me) = at_six();
    let q6 = prepare_qc(&e, &sks, &vs, 6, B256::repeat_byte(0x06));
    let pqc = PrepareQC { view: 7, block_hash: q6.block_hash, qc: q6 };
    let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(pqc)));
    assert!(report("(c) PrepareQC{7, QC6}", &e) == EXPECT_C);
}

/// What this tree was observed to do (true = moved V -> V + 1).
const EXPECT_A: bool = true;
const EXPECT_B: bool = true;
const EXPECT_C: bool = true;
