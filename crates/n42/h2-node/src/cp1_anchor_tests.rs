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

/// A header of block `number` on `parent`, `salt` in its extra data (two
/// bundles at one height differ), and its RLP.
fn header(number: u64, parent: B256, salt: u8) -> (B256, Bytes) {
    let h = n42_h2_consensus::N42Header::from(alloy_consensus::Header {
        number,
        parent_hash: parent,
        extra_data: vec![salt].into(),
        ..Default::default()
    });
    let mut rlp = Vec::new();
    alloy_rlp::Encodable::encode(&h, &mut rlp);
    (alloy_primitives::keccak256(&rlp), Bytes::from(rlp))
}

/// This node's snapshot pivot P.
const PIVOT: u64 = 1_000_000;

/// A QC at `view` on `block` signed by `signers` of `keys` over `message`.
fn qc_over(e: &ConsensusEngine, keys: &[BlsSecretKey], set: &ValidatorSet, signers: &[usize], view: u64, block: B256, message: &[u8]) -> QuorumCertificate {
    let profile = e.signing_profile();
    let mut collector = VoteCollector::new(view, block, set.len());
    for &i in signers {
        collector.add_vote(i as u32, profile.sign(&keys[i], message)).expect("a vote");
    }
    collector.build_qc_with_profile_message(set, message, profile).expect("a QC")
}

/// A bundle's `commit-qc.bin` at pivot `pivot` (`salt` tells bundles
/// apart): a `CommitQC` at `V` on block P+1 (zero changes hash, H2-v4),
/// and the headers P+1 and P. Returns it with the pivot `(number, hash)`,
/// the execution layer's head after `init`.
fn anchor_of(e: &ConsensusEngine, keys: &[BlsSecretKey], set: &ValidatorSet, pivot: u64, salt: u8) -> (Vec<u8>, (u64, B256)) {
    let (p_hash, p_rlp) = header(pivot, B256::repeat_byte(0x11), salt);
    let (next, next_rlp) = header(pivot + 1, p_hash, salt);
    let message = e.signing_profile().commit_message(V, next, B256::ZERO);
    let payload = encode_anchor_payload(&qc_over(e, keys, set, &[0, 1, 2], V, next, &message), vec![next_rlp, p_rlp]).expect("payload");
    (payload, (pivot, p_hash))
}

/// This node's bundle and its snapshot head.
fn anchor(e: &ConsensusEngine, keys: &[BlsSecretKey], set: &ValidatorSet) -> (Vec<u8>, (u64, B256)) {
    anchor_of(e, keys, set, PIVOT, 1)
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
    let (payload, head) = anchor(&e, &keys, &set);
    assert_eq!(seed_from_anchor(&mut e, Some(&payload), false, Some(head)), AnchorSeed::Seeded { qc_view: V, view: V + 1 });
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
    let (payload, head) = anchor(&probe, &keys, &set);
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
    assert_eq!(seed_from_anchor(&mut recovered, Some(&payload), true, Some(head)), AnchorSeed::JournalPresent);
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
    let (good, head) = anchor(&probe, &keys, &set);
    let (p_hash, p_rlp) = header(PIVOT, B256::repeat_byte(0x11), 1);
    let (hash, rlp) = header(PIVOT + 1, p_hash, 1);
    assert_eq!(head, (PIVOT, p_hash));
    let commit = probe.signing_profile().commit_message(V, hash, B256::ZERO);
    let vote = probe.signing_profile().vote_message(V, hash);
    let with = |qc: &QuorumCertificate, headers: Vec<Bytes>| encode_anchor_payload(qc, headers).expect("payload");
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("truncated", good[..good.len() - 3].to_vec()),
        ("short of a quorum", {
            let mut qc = qc_over(&probe, &keys, &set, &[0, 1, 2], V, hash, &commit);
            qc.signers.set(2, false);
            with(&qc, vec![rlp.clone(), p_rlp.clone()])
        }),
        ("foreign keys", with(&qc_over(&probe, &strangers, &their_set, &[0, 1, 2], V, hash, &commit), vec![rlp.clone(), p_rlp.clone()])),
        ("prepare domain", with(&qc_over(&probe, &keys, &set, &[0, 1, 2], V, hash, &vote), vec![rlp, p_rlp.clone()])),
        ("another block's header", {
            let (_, other) = header(PIVOT + 1, p_hash, 9);
            with(&qc_over(&probe, &keys, &set, &[0, 1, 2], V, hash, &commit), vec![other, p_rlp])
        }),
    ];
    for (name, payload) in cases {
        let log = Arc::new(OrderLog::default());
        let (mut e, _rx) = engine(&keys, &set, log.clone());
        let outcome = seed_from_anchor(&mut e, Some(&payload), false, Some(head));
        assert!(matches!(outcome, AnchorSeed::Refused(_)), "{name}: {outcome:?}");
        assert_eq!((e.current_view(), e.locked_qc().view), (1, 0), "{name}: started as today");
        assert!(log.writes.lock().expect("writes").is_empty(), "{name}: nothing written");
    }
    let (mut e, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    assert_eq!(seed_from_anchor(&mut e, None, false, Some(head)), AnchorSeed::NoAnchor);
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

/// Bound to this node's snapshot: an anchor that verifies (the same keys,
/// the same set) but comes from another bundle -- another pivot, or the
/// same height on another chain, as an older run with the same replay keys
/// leaves -- is refused, and so is any anchor when the execution layer's
/// head is not known. The node starts as today.
#[test]
fn a_valid_anchor_of_another_snapshot_is_refused() {
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let (_, head) = anchor(&probe, &keys, &set);
    let cases = [
        ("another pivot", anchor_of(&probe, &keys, &set, PIVOT + 64, 1).0, Some(head)),
        ("another chain at the same pivot", anchor_of(&probe, &keys, &set, PIVOT, 2).0, Some(head)),
        ("no head known", anchor(&probe, &keys, &set).0, None),
    ];
    for (name, payload, head) in cases {
        let log = Arc::new(OrderLog::default());
        let (mut e, _rx) = engine(&keys, &set, log.clone());
        let outcome = seed_from_anchor(&mut e, Some(&payload), false, head);
        assert!(matches!(outcome, AnchorSeed::Refused(_)), "{name}: {outcome:?}");
        assert_eq!((e.current_view(), e.locked_qc().view), (1, 0), "{name}: started as today");
        assert!(log.writes.lock().expect("writes").is_empty(), "{name}: nothing written");
    }
    // The QC naming the head itself (no headers) is bound too.
    let (mut e, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let message = probe.signing_profile().commit_message(V, head.1, B256::ZERO);
    let own = encode_anchor_payload(&qc_over(&probe, &keys, &set, &[0, 1, 2], V, head.1, &message), Vec::new()).expect("payload");
    assert_eq!(seed_from_anchor(&mut e, Some(&own), false, Some(head)), AnchorSeed::Seeded { qc_view: V, view: V + 1 });
}

/// The anchor file is bounded before it is read: one over
/// [`MAX_ANCHOR_BYTES`] is an error the start logs, never a read.
#[test]
fn an_oversized_anchor_file_is_refused_unread() {
    let dir = std::env::temp_dir().join(format!("cp1-anchor-big-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let file = std::fs::File::create(dir.join(ANCHOR_QC_FILE)).expect("file");
    file.set_len(MAX_ANCHOR_BYTES + 1).expect("sparse");
    let err = read_anchor(&dir).map(|bytes| bytes.map(|b| b.len())).expect_err("over the bound");
    assert!(err.contains("bound"), "{err}");
    file.set_len(MAX_ANCHOR_BYTES).expect("sparse");
    assert_eq!(read_anchor(&dir).expect("at the bound").map(|b| b.len() as u64), Some(MAX_ANCHOR_BYTES));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A vote log whose view-entry write fails.
#[derive(Debug)]
struct EntryDown;

impl VoteLogWriter for EntryDown {
    fn record_vote(&self, _: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
    }
    fn record_commit_vote(&self, _: u64, _: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
    }
    fn record_view(&self, _: u64) -> ConsensusResult<()> {
        Err(n42_h2_consensus::ConsensusError::VoteLogFsync("injected: disk gone".into()))
    }
    fn record_view_entry_with_domain(&self, view: u64, _: &EntryCertificate, _: QcDomain) -> ConsensusResult<()> {
        self.record_view(view)
    }
}

/// An entry write that fails is reported as what it is: the lock raised in
/// memory, the view not entered, not seeded.
#[test]
fn a_failed_entry_write_is_reported_as_locked_not_entered() {
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let (payload, head) = anchor(&probe, &keys, &set);
    let (tx, _rx2) = mpsc::channel(1024);
    let mut e = ConsensusEngine::with_epoch_manager_and_vote_log(0, keys[0].clone(), EpochManager::new(set), 1_000, 4_000, tx, Arc::new(EntryDown));
    e.enable_h2_v4_signing(ID);
    let outcome = seed_from_anchor(&mut e, Some(&payload), false, Some(head));
    assert!(matches!(outcome, AnchorSeed::LockedNotEntered { qc_view: V, ref reason } if reason.contains("entry write failed")), "{outcome:?}");
    assert_eq!((e.current_view(), e.locked_qc().view), (1, V), "lock raised in memory, view not entered");
}
