// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The CP1 anchor seed: verified, journalled before any signature, refused
//! fail-closed, never over a journal.

use std::sync::{Arc, Mutex};

use super::*;
use alloy_primitives::{Address, Bytes};
use n42_h2_consensus::{
    ConsensusResult, EngineOutput, EpochManager, ValidatorInfo, ValidatorSet, VoteCollector, VoteLogWriter,
};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_primitives::consensus::{EntryCertificate, H2V4ChainIdentity, QuorumCertificate};
use tokio::sync::mpsc;

const ID: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 96, genesis_hash: B256::repeat_byte(0x42) };
/// The chain's view at the bundle, as on the CP1 analysis's chain.
const V: u64 = 14_701_376;

/// Every journal write and signature record, in order.
#[derive(Debug, Default)]
struct OrderLog {
    writes: Mutex<Vec<(&'static str, u64)>>,
    entries: Mutex<Vec<(u64, &'static str, QcDomain)>>,
}

impl VoteLogWriter for OrderLog {
    fn record_vote(&self, view: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        self.writes.lock().expect("writes").push(("vote", view));
        Ok(())
    }
    fn record_commit_vote(&self, view: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        self.writes.lock().expect("writes").push(("commit vote", view));
        Ok(())
    }
    fn record_view(&self, view: u64) -> ConsensusResult<()> {
        self.writes.lock().expect("writes").push(("view", view));
        Ok(())
    }
    fn record_view_entry_with_domain(&self, view: u64, entry: &EntryCertificate, domain: QcDomain) -> ConsensusResult<()> {
        self.writes.lock().expect("writes").push(("entry", view));
        self.entries.lock().expect("entries").push((view, entry.kind_name(), domain));
        Ok(())
    }
    fn record_timeout(&self, view: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        self.writes.lock().expect("writes").push(("timeout", view));
        Ok(())
    }
}

fn keys() -> (Vec<BlsSecretKey>, ValidatorSet) {
    keys_from(0x30)
}

fn keys_from(seed: u8) -> (Vec<BlsSecretKey>, ValidatorSet) {
    let keys: Vec<BlsSecretKey> = (0..4u8).map(|i| BlsSecretKey::key_gen(&[seed + i; 32]).expect("key")).collect();
    let infos: Vec<ValidatorInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: k.public_key(), p2p_peer_id: None })
        .collect();
    (keys, ValidatorSet::new(&infos, 1))
}

fn engine(keys: &[BlsSecretKey], set: &ValidatorSet, log: Arc<OrderLog>) -> (ConsensusEngine, mpsc::Receiver<EngineOutput>) {
    let (tx, rx) = mpsc::channel(1024);
    let mut e = ConsensusEngine::with_epoch_manager_and_vote_log(0, keys[0].clone(), EpochManager::new(set.clone()), 1_000, 4_000, tx, log);
    e.enable_h2_v4_signing(ID);
    (e, rx)
}

/// A header of block `number` and its RLP.
fn header(number: u64) -> (B256, Bytes) {
    let h = n42_h2_consensus::N42Header::from(alloy_consensus::Header { number, ..Default::default() });
    let mut rlp = Vec::new();
    alloy_rlp::Encodable::encode(&h, &mut rlp);
    (alloy_primitives::keccak256(&rlp), Bytes::from(rlp))
}

/// A QC at `view` on `block` signed by `signers` of `keys` over `message`.
fn qc_over(e: &ConsensusEngine, keys: &[BlsSecretKey], set: &ValidatorSet, signers: &[usize], view: u64, block: B256, message: &[u8]) -> QuorumCertificate {
    let profile = e.signing_profile();
    let mut collector = VoteCollector::new(view, block, set.len());
    for &i in signers {
        collector.add_vote(i as u32, profile.sign(&keys[i], message)).expect("a vote");
    }
    collector.build_qc_with_profile_message(set, message, profile).expect("a QC")
}

/// The bundle's `commit-qc.bin`: a `CommitQC` at `V` on block P+1 (zero
/// changes hash, H2-v4) and that block's header.
fn anchor(e: &ConsensusEngine, keys: &[BlsSecretKey], set: &ValidatorSet) -> Vec<u8> {
    let (hash, rlp) = header(1_000_001);
    let message = e.signing_profile().commit_message(V, hash, B256::ZERO);
    encode_anchor_payload(&qc_over(e, keys, set, &[0, 1, 2], V, hash, &message), vec![rlp]).expect("payload")
}

/// A fresh validator seeded from a good anchor: locked on it, in view V+1,
/// the entry journalled with the QC in the Commit(0) domain before the
/// first signature (its Timeout), E >= S; the floor still refuses a vote.
#[test]
fn a_fresh_validator_is_seeded_journalled_before_it_signs() {
    let (keys, set) = keys();
    let log = Arc::new(OrderLog::default());
    let (mut e, _rx) = engine(&keys, &set, log.clone());
    e.set_vote_floor(V + 8).expect("floor");
    let payload = anchor(&e, &keys, &set);
    assert_eq!(seed_from_anchor(&mut e, Some(&payload), false), AnchorSeed::Seeded { qc_view: V, view: V + 1 });
    assert_eq!(e.current_view(), V + 1, "anchor view + 1");
    assert_eq!(e.locked_qc().view, V, "locked on the anchor");
    assert_eq!(e.last_committed_qc().view, 0, "the last committed QC is untouched");
    assert_eq!(e.journalled_enter(), V + 1);
    assert_eq!(*log.entries.lock().expect("entries"), vec![(V + 1, "QC", QcDomain::Commit(B256::ZERO))]);
    assert!(e.vote_floor().floor() == Some(V + 8), "the floor is unchanged");

    e.on_timeout().expect("a timeout");
    let writes = log.writes.lock().expect("writes").clone();
    let entry = writes.iter().position(|w| *w == ("entry", V + 1)).expect("the entry write");
    let first_signature = writes.iter().position(|w| w.0 != "entry" && w.0 != "view").expect("a signature record");
    assert!(entry < first_signature, "journalled before signing: {writes:?}");
    assert!(e.journalled_enter() >= e.highest_signed_view(), "E >= S");
}

/// A journal present decides the start: the anchor is not read.
#[test]
fn a_journal_present_means_no_seeding() {
    let (keys, set) = keys();
    let log = Arc::new(OrderLog::default());
    let (probe, _rx) = engine(&keys, &set, log.clone());
    let payload = anchor(&probe, &keys, &set);
    let (tx, _rx2) = mpsc::channel(1024);
    let mut recovered = ConsensusEngine::with_recovered_state_and_vote_log(
        0,
        keys[0].clone(),
        EpochManager::new(set),
        1_000,
        4_000,
        tx,
        50,
        QuorumCertificate::genesis(),
        QuorumCertificate::genesis(),
        0,
        49,
        49,
        log.clone(),
    );
    recovered.enable_h2_v4_signing(ID);
    assert_eq!(seed_from_anchor(&mut recovered, Some(&payload), true), AnchorSeed::JournalPresent);
    assert_eq!(recovered.current_view(), 50, "the journal's view");
    assert_eq!(recovered.locked_qc().view, 0);
    assert!(log.entries.lock().expect("entries").is_empty(), "nothing written");
}

/// Fail closed: an anchor that does not decode, is short of a quorum, is
/// signed by keys outside the set, is in the prepare domain, or names a
/// block other than its header's is refused; the node starts as today.
#[test]
fn a_bad_anchor_is_refused_and_changes_nothing() {
    let (keys, set) = keys();
    let (strangers, their_set) = keys_from(0x70);
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let (hash, rlp) = header(1_000_001);
    let commit = probe.signing_profile().commit_message(V, hash, B256::ZERO);
    let vote = probe.signing_profile().vote_message(V, hash);
    let good = anchor(&probe, &keys, &set);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("truncated", good[..good.len() - 3].to_vec()),
        ("short of a quorum", {
            let mut qc = qc_over(&probe, &keys, &set, &[0, 1, 2], V, hash, &commit);
            qc.signers.set(2, false);
            encode_anchor_payload(&qc, vec![rlp.clone()]).expect("p")
        }),
        ("foreign keys", encode_anchor_payload(&qc_over(&probe, &strangers, &their_set, &[0, 1, 2], V, hash, &commit), vec![rlp.clone()]).expect("p")),
        ("prepare domain", encode_anchor_payload(&qc_over(&probe, &keys, &set, &[0, 1, 2], V, hash, &vote), vec![rlp]).expect("p")),
        ("another block's header", {
            let (_, other) = header(1_000_002);
            encode_anchor_payload(&qc_over(&probe, &keys, &set, &[0, 1, 2], V, hash, &commit), vec![other]).expect("p")
        }),
    ];
    for (name, payload) in cases {
        let log = Arc::new(OrderLog::default());
        let (mut e, _rx) = engine(&keys, &set, log.clone());
        let outcome = seed_from_anchor(&mut e, Some(&payload), false);
        assert!(matches!(outcome, AnchorSeed::Refused(_)), "{name}: {outcome:?}");
        assert_eq!((e.current_view(), e.locked_qc().view), (1, 0), "{name}: started as today");
        assert!(log.writes.lock().expect("writes").is_empty(), "{name}: nothing written");
    }
    let (mut e, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    assert_eq!(seed_from_anchor(&mut e, None, false), AnchorSeed::NoAnchor);
    assert_eq!(e.current_view(), 1);
}

/// The file the init writes is the one the start reads.
#[test]
fn the_anchor_file_round_trips_through_the_datadir() {
    let dir = std::env::temp_dir().join(format!("cp1-anchor-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    assert_eq!(read_anchor(&dir).expect("read"), None);
    std::fs::write(dir.join(ANCHOR_QC_FILE), b"payload").expect("write");
    assert_eq!(read_anchor(&dir).expect("read").as_deref(), Some(&b"payload"[..]));
    let _ = std::fs::remove_dir_all(&dir);
}
