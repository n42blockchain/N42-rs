// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-1 on the wire: the QC signing-domain tag (Q4) from where QCs
//! are formed, verified and journalled to the report's kind.

use std::sync::{Arc, Mutex};

use super::profile1_tests::{engine, follower_of, prepare_qc, Keys};
use super::*;
use crate::VoteRules;
use n42_h2_primitives::consensus::{Decide, EntryCertificate, QcDomain, TimeoutCertificate};

/// A Commit-domain QC for `(view, block)` under `changes_hash`, signed by
/// three validators.
pub(super) fn commit_qc(
    engine: &ConsensusEngine,
    sks: &Keys,
    vs: &ValidatorSet,
    view: u64,
    block: B256,
    changes_hash: B256,
) -> QuorumCertificate {
    let message = engine.signing_profile.commit_message(view, block, changes_hash);
    let mut collector = VoteCollector::new(view, block, vs.len());
    for i in 0..3u32 {
        collector.add_vote(i, engine.signing_profile.sign(&sks[i as usize], &message)).expect("a vote");
    }
    collector.build_qc_with_profile_message(vs, &message, engine.signing_profile).expect("a QC")
}

/// A TC of `view` signed by validators 1-3 over `high_qc`.
pub(super) fn tc(engine: &ConsensusEngine, sks: &Keys, view: u64, high_qc: QuorumCertificate) -> TimeoutCertificate {
    let message = engine.signing_profile.timeout_message(view);
    let sigs: Vec<_> = (1..4).map(|i| engine.signing_profile.sign(&sks[i], &message)).collect();
    let refs: Vec<_> = sigs.iter().collect();
    let aggregate = n42_h2_primitives::bls::AggregateSignature::aggregate(&refs).expect("aggregate");
    let mut signers = bitvec::bitvec![u8, bitvec::order::Msb0; 0; 4];
    for i in 1..4 {
        signers.set(i, true);
    }
    TimeoutCertificate { view, aggregate_signature: aggregate, signers, high_qc }
}

/// A vote log that keeps the domain of every entry it was handed.
#[derive(Debug, Default)]
struct DomainLog {
    entries: Mutex<Vec<(u64, &'static str, QcDomain)>>,
}

impl VoteLogWriter for DomainLog {
    fn record_vote(&self, _: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
    }
    fn record_commit_vote(&self, _: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
    }
    fn record_view_entry_with_domain(&self, view: u64, entry: &EntryCertificate, domain: QcDomain) -> ConsensusResult<()> {
        self.entries.lock().expect("entries").push((view, entry.kind_name(), domain));
        Ok(())
    }
}

/// The any-domain check (a justify, a HighQC, a jump QC) records the domain
/// that verified: a Prepare QC is the Vote domain, a Commit QC the Commit
/// domain under its changes_hash; a QC never seen reads Unknown.
#[test]
fn the_any_domain_check_records_the_domain_that_verified() {
    let (e, sks, vs, _rx) = engine(0, true, VoteRules::PROFILE1);
    let prepare = prepare_qc(&e, &sks, &vs, 5, B256::repeat_byte(0x51));
    let commit = commit_qc(&e, &sks, &vs, 5, B256::repeat_byte(0x51), B256::ZERO);
    assert_eq!(e.qc_domain(&prepare), QcDomain::Unknown);
    e.verify_qc_any_domain_or_known(&prepare).expect("verifies");
    e.verify_qc_any_domain_or_known(&commit).expect("verifies");
    assert_eq!(e.qc_domain(&prepare), QcDomain::Vote);
    assert_eq!(e.qc_domain(&commit), QcDomain::Commit(B256::ZERO), "same view and block, the other domain");
    assert_eq!(e.qc_domain(&QuorumCertificate::genesis()), QcDomain::Vote, "the genesis QC is kind 1");
}

/// A Decide's Commit QC and a PrepareQC message's QC are recorded in the
/// domain their message fixes, also when they arrive late.
#[test]
fn decide_and_prepare_qc_messages_record_their_fixed_domain() {
    use n42_h2_primitives::consensus::PrepareQC;
    let me = follower_of(&[5, 6, 10]);
    let (mut e, sks, vs, _rx) = engine(me, true, VoteRules::PROFILE1);
    e.advance_to_view(10).expect("view 10");
    let block = B256::repeat_byte(0x52);
    let commit = commit_qc(&e, &sks, &vs, 5, block, B256::ZERO);
    let decide = Decide { view: 5, block_hash: block, commit_qc: commit.clone(), validator_changes_hash: B256::ZERO };
    let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(decide)));
    assert_eq!(e.qc_domain(&commit), QcDomain::Commit(B256::ZERO));
    let prepare = prepare_qc(&e, &sks, &vs, 6, B256::repeat_byte(0x53));
    let msg = PrepareQC { view: 6, block_hash: prepare.block_hash, qc: prepare.clone() };
    let _ = e.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(msg)));
    assert_eq!(e.qc_domain(&prepare), QcDomain::Vote);
}

/// The safe reading of a missing tag: the domain is found by verification
/// and recorded; a QC that verifies in neither domain stays Unknown.
#[test]
fn an_unknown_domain_is_resolved_by_verification_never_assumed() {
    let (e, sks, vs, _rx) = engine(0, true, VoteRules::PROFILE1);
    let commit = commit_qc(&e, &sks, &vs, 7, B256::repeat_byte(0x54), B256::ZERO);
    assert_eq!(e.qc_domain(&commit), QcDomain::Unknown);
    assert_eq!(e.resolve_qc_domain(&commit), QcDomain::Commit(B256::ZERO));
    assert_eq!(e.qc_domain(&commit), QcDomain::Commit(B256::ZERO), "recorded");
    let mut junk = commit;
    junk.view = 8;
    assert_eq!(e.resolve_qc_domain(&junk), QcDomain::Unknown, "not mislabelled as the Vote domain");
}

/// The journal gets the domain of the entry's QC (a TC's HighQC's); a
/// restore seeds it back without verifying, a missing one reads Unknown.
#[test]
fn entries_are_journalled_and_restored_with_their_qc_domain() {
    let (mut e, sks, vs, _rx) = engine(0, true, VoteRules::PROFILE1);
    let log = Arc::new(DomainLog::default());
    e.vote_log = log.clone();
    let commit = commit_qc(&e, &sks, &vs, 9, B256::repeat_byte(0x55), B256::ZERO);
    e.verify_qc_any_domain_or_known(&commit).expect("verifies");
    e.journal_view_entry(10, Some(EntryCertificate::Qc(commit.clone()))).expect("written");
    let timeout_cert = tc(&e, &sks, 12, commit.clone());
    e.journal_view_entry(13, Some(EntryCertificate::Tc(timeout_cert))).expect("written");
    let unseen = prepare_qc(&e, &sks, &vs, 20, B256::repeat_byte(0x56));
    e.journal_view_entry(21, Some(EntryCertificate::Qc(unseen.clone()))).expect("written");
    assert_eq!(
        *log.entries.lock().expect("entries"),
        vec![
            (10, "QC", QcDomain::Commit(B256::ZERO)),
            (13, "TC", QcDomain::Commit(B256::ZERO)),
            (21, "QC", QcDomain::Unknown),
        ]
    );

    // A restart: the journalled domain is recorded as is (no verification:
    // a forged one could only make the requester refuse this node's report).
    let (mut restarted, ..) = engine(0, true, VoteRules::PROFILE1);
    let mut stored = unseen;
    stored.view = 30;
    restarted.restore_entry_certificates_with_domains(vec![(EntryCertificate::Qc(stored.clone()), QcDomain::Vote)]);
    assert_eq!(restarted.qc_domain(&stored), QcDomain::Vote);
    let (mut old_journal, ..) = engine(0, true, VoteRules::PROFILE1);
    old_journal.restore_entry_certificates_with_domains(vec![(EntryCertificate::Qc(stored.clone()), QcDomain::Unknown)]);
    assert_eq!(old_journal.qc_domain(&stored), QcDomain::Unknown, "a journal without the tag");
}

/// Under H2-v4 every Commit QC signs the zero changes_hash
/// (`ConsensusSigningProfile::commit_message`), so its domain is
/// `Commit(0)` whatever changes_hash the caller had cached: reporting the
/// cached one as kind 2 would make the report fail at every requester.
#[test]
fn an_h2_v4_commit_qc_is_in_the_zero_changes_hash_domain() {
    let (e, sks, vs, _rx) = engine(0, true, VoteRules::PROFILE1);
    let cached = B256::repeat_byte(9);
    let commit = commit_qc(&e, &sks, &vs, 7, B256::repeat_byte(0x57), cached);
    let domain = crate::protocol::quorum::verify_qc_domain_with_profile(&commit, &vs, &cached, e.signing_profile)
        .expect("verifies");
    assert_eq!(domain, QcDomain::Commit(B256::ZERO));
    assert_eq!(e.signing_profile.commit_domain(cached), QcDomain::Commit(B256::ZERO));
    let (native, ..) = engine(0, false, VoteRules::TODAY);
    assert_eq!(native.signing_profile.commit_domain(cached), QcDomain::Commit(cached), "the native profile signs it");
}
