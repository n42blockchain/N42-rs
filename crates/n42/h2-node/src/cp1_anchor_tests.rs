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

/// The headers `low..=top` of one chain (`salt` tells chains apart), each
/// on its predecessor: `(hash, RLP)`, the top first.
fn chain(low: u64, top: u64, salt: u8) -> Vec<(B256, Bytes)> {
    let mut parent = B256::repeat_byte(0x11);
    let mut up = Vec::new();
    for number in low..=top {
        let (hash, rlp) = header(number, parent, salt);
        parent = hash;
        up.push((hash, rlp));
    }
    up.reverse();
    up
}

/// A `commit-qc.bin` over `headers` (the top first): a `CommitQC` at `V` on
/// the top header (zero changes hash, H2-v4) signed by three of four, with
/// at most `cap` headers encoded.
fn signed_over(e: &ConsensusEngine, keys: &[BlsSecretKey], set: &ValidatorSet, headers: &[(B256, Bytes)], cap: usize) -> Vec<u8> {
    let top = headers[0].0;
    let message = e.signing_profile().commit_message(V, top, B256::ZERO);
    let rlps = headers.iter().map(|(_, rlp)| rlp.clone()).collect();
    encode_anchor_payload_capped(&qc_over(e, keys, set, &[0, 1, 2], V, top, &message), rlps, cap).expect("payload")
}

/// A bundle's `commit-qc.bin` at pivot `pivot` with its QC on block `top`
/// and gov5's shape: the headers `top` down to exactly max(P-255, 1).
/// Returns it with the pivot `(number, hash)`, the execution layer's head
/// after `init`.
fn anchor_at(e: &ConsensusEngine, keys: &[BlsSecretKey], set: &ValidatorSet, pivot: u64, top: u64, salt: u8) -> (Vec<u8>, (u64, B256)) {
    let headers = chain(anchor_low(pivot), top, salt);
    let head = (pivot, headers[(top - pivot) as usize].0);
    (signed_over(e, keys, set, &headers, MAX_BUNDLE_ANCHOR_HEADERS), head)
}

/// A bundle's `commit-qc.bin` at pivot `pivot` (`salt` tells bundles
/// apart) with its QC on block P+1: 257 headers, P+1 down to P-255.
fn anchor_of(e: &ConsensusEngine, keys: &[BlsSecretKey], set: &ValidatorSet, pivot: u64, salt: u8) -> (Vec<u8>, (u64, B256)) {
    anchor_at(e, keys, set, pivot, pivot + 1, salt)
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

/// A journal present decides the start: the anchor does not seed (no
/// head binding, no bundle pivot). A journal whose lock is below the
/// datadir's verified anchor is raised to it: below the anchor's view by
/// an entry of view V+1, journalled as a seed's is.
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
    // Without the anchor in the datadir the journal starts as it is.
    assert_eq!(seed_from_anchor(&mut recovered, None, true, None), AnchorSeed::JournalPresent);
    assert_eq!((recovered.current_view(), recovered.locked_qc().view), (50, 0), "the journal's view and lock");
    assert!(log.entries.lock().expect("entries").is_empty(), "nothing written");
    assert_eq!(seed_from_anchor(&mut recovered, Some(&payload), true, Some(head)), AnchorSeed::LockRaised { qc_view: V });
    assert_eq!((recovered.current_view(), recovered.locked_qc().view), (V + 1, V), "raised to the anchor");
    assert_eq!(*log.entries.lock().expect("entries"), vec![(V + 1, "QC", QcDomain::Commit(B256::ZERO))]);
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
    let headers = chain(anchor_low(PIVOT), PIVOT + 1, 1);
    let (hash, p_hash) = (headers[0].0, headers[1].0);
    assert_eq!(head, (PIVOT, p_hash));
    let rlps: Vec<Bytes> = headers.iter().map(|(_, rlp)| rlp.clone()).collect();
    let commit = probe.signing_profile().commit_message(V, hash, B256::ZERO);
    let vote = probe.signing_profile().vote_message(V, hash);
    let with = |qc: &QuorumCertificate, headers: Vec<Bytes>| encode_anchor_payload(qc, headers).expect("payload");
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("truncated", good[..good.len() - 3].to_vec()),
        ("short of a quorum", {
            let mut qc = qc_over(&probe, &keys, &set, &[0, 1, 2], V, hash, &commit);
            qc.signers.set(2, false);
            with(&qc, rlps.clone())
        }),
        ("foreign keys", with(&qc_over(&probe, &strangers, &their_set, &[0, 1, 2], V, hash, &commit), rlps.clone())),
        ("prepare domain", with(&qc_over(&probe, &keys, &set, &[0, 1, 2], V, hash, &vote), rlps.clone())),
        ("another block's header", {
            let mut other = rlps;
            other[0] = header(PIVOT + 1, p_hash, 9).1;
            with(&qc_over(&probe, &keys, &set, &[0, 1, 2], V, hash, &commit), other)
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

/// An entry write that fails is reported as what it is, and the start is
/// refused: the view not entered, not seeded. AM48 F8: the lock is not
/// raised either (it follows the entry's journal write, never precedes it),
/// so the node would run below the anchor.
#[test]
fn a_failed_entry_write_refuses_the_start() {
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let (payload, head) = anchor(&probe, &keys, &set);
    let (tx, _rx2) = mpsc::channel(1024);
    let mut e = ConsensusEngine::with_epoch_manager_and_vote_log(0, keys[0].clone(), EpochManager::new(set), 1_000, 4_000, tx, Arc::new(EntryDown));
    e.enable_h2_v4_signing(ID);
    let outcome = seed_from_anchor(&mut e, Some(&payload), false, Some(head));
    assert!(matches!(outcome, AnchorSeed::EntryWriteFailed { qc_view: V, ref reason } if reason.contains("disk gone")), "{outcome:?}");
    assert_eq!((e.current_view(), e.locked_qc().view), (1, 0), "view not entered, lock not raised (AM48 F8)");
}

/// Seeds a fresh engine from `payload` bound to `head` and returns the
/// outcome; a refusal leaves the engine as it started with nothing written,
/// a seed leaves it locked on the anchor in view V+1.
fn seed_fresh(keys: &[BlsSecretKey], set: &ValidatorSet, payload: &[u8], head: (u64, B256)) -> AnchorSeed {
    let log = Arc::new(OrderLog::default());
    let (mut e, _rx) = engine(keys, set, log.clone());
    let outcome = seed_from_anchor(&mut e, Some(payload), false, Some(head));
    if matches!(outcome, AnchorSeed::Refused(_)) {
        assert_eq!((e.current_view(), e.locked_qc().view), (1, 0), "started as today: {outcome:?}");
        assert!(log.writes.lock().expect("writes").is_empty(), "nothing written: {outcome:?}");
    } else {
        assert_eq!((e.current_view(), e.locked_qc().view), (V + 1, V), "seeded: {outcome:?}");
    }
    outcome
}

fn refused_with(outcome: &AnchorSeed, needle: &str) -> bool {
    matches!(outcome, AnchorSeed::Refused(reason) if reason.contains(needle))
}

/// gov5's bundle anchor at A = P+1 carries 257 headers (P+1 down to
/// P-255): the file path takes it and seeds the view, while the wire
/// `commit_qc/1` decoder still refuses 257 headers.
#[test]
fn a_257_header_bundle_anchor_at_p_plus_1_seeds_the_view() {
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let (payload, head) = anchor_at(&probe, &keys, &set, PIVOT, PIVOT + 1, 1);
    let checked = check_commit_qc_capped(&CommitQcRequest::HIGHEST, &payload, MAX_BUNDLE_ANCHOR_HEADERS).expect("decodes");
    assert_eq!(checked.headers.len(), 257);
    assert_eq!(checked.lowest().map(|(n, _)| n), Some(PIVOT - 255));
    assert_eq!(seed_fresh(&keys, &set, &payload, head), AnchorSeed::Seeded { qc_view: V, view: V + 1 });

    let wire = n42_h2_net::sync_v11::commit_qc::check_commit_qc(&CommitQcRequest::HIGHEST, &payload).expect_err("wire bound");
    assert!(wire.contains("257 headers > 256"), "{wire}");
    let wire = n42_h2_net::sync_v11::commit_qc::CommitQcResponse::decode(&payload).expect_err("wire bound");
    assert!(wire.contains("257 headers > 256"), "{wire}");
}

/// Only A = P+1 anchors a bundle (2026-12-22, the three clients' rule): an
/// anchor on P+2 or on P+256 (512 headers, inside the file bound) is refused
/// and the engine is left as it started.
#[test]
fn a_bundle_anchor_past_p_plus_1_is_refused() {
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    for top in [PIVOT + 2, PIVOT + 256] {
        let (payload, head) = anchor_at(&probe, &keys, &set, PIVOT, top, 1);
        assert!(payload.len() as u64 <= MAX_ANCHOR_BYTES);
        let checked = check_commit_qc_capped(&CommitQcRequest::HIGHEST, &payload, MAX_BUNDLE_ANCHOR_HEADERS).expect("decodes");
        assert_eq!(checked.headers.len() as u64, top - anchor_low(PIVOT) + 1);
        let outcome = seed_fresh(&keys, &set, &payload, head);
        assert!(refused_with(&outcome, &format!("must name exactly P+1 = {}", PIVOT + 1)), "P+{}: {outcome:?}", top - PIVOT);
    }
}

/// 513 headers are over the file's bound, whatever they hold: the QC on
/// P+257 with the right low header, or on P+256 one header too deep.
#[test]
fn a_513_header_anchor_is_refused() {
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    for (low, top) in [(anchor_low(PIVOT), PIVOT + 257), (anchor_low(PIVOT) - 1, PIVOT + 256)] {
        let headers = chain(low, top, 1);
        assert_eq!(headers.len(), 513);
        let head = (PIVOT, headers[(top - PIVOT) as usize].0);
        let payload = signed_over(&probe, &keys, &set, &headers, 1024);
        let outcome = seed_fresh(&keys, &set, &payload, head);
        assert!(refused_with(&outcome, "513 headers > 512"), "{low}..={top}: {outcome:?}");
    }
}

/// gov5's shape around the pivot: the lowest header is exactly
/// max(P-255, 1), and the QC names exactly P+1. A chain that
/// stops short or runs deeper, or a QC on the pivot itself, is refused.
#[test]
fn a_bundle_anchor_off_gov5_shape_is_refused() {
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let cases = [
        ("low one too high", anchor_low(PIVOT) + 1, PIVOT + 1, "must run to exactly"),
        ("low one too deep", anchor_low(PIVOT) - 1, PIVOT + 1, "must run to exactly"),
        ("only P+1 and P", PIVOT, PIVOT + 1, "must run to exactly"),
        ("QC on the pivot", anchor_low(PIVOT), PIVOT, "must name exactly P+1"),
    ];
    for (name, low, top, needle) in cases {
        let headers = chain(low, top, 1);
        let head = (PIVOT, headers[(top - PIVOT) as usize].0);
        let outcome = seed_fresh(&keys, &set, &signed_over(&probe, &keys, &set, &headers, MAX_BUNDLE_ANCHOR_HEADERS), head);
        assert!(refused_with(&outcome, needle), "{name}: {outcome:?}");
    }
    // Near genesis the low header is block 1: pivot 100 carries 101 down to 1.
    assert_eq!(anchor_low(100), 1);
    let (payload, head) = anchor_at(&probe, &keys, &set, 100, 101, 1);
    assert_eq!(seed_fresh(&keys, &set, &payload, head), AnchorSeed::Seeded { qc_view: V, view: V + 1 });
}

/// A gap in the header chain is refused before the QC is used: one header
/// missing, or one whose parent hash does not link (a header of another
/// chain at its height), at the pivot, mid-chain or next to the low end.
#[test]
fn a_bundle_anchor_with_a_gap_is_refused() {
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let headers = chain(anchor_low(PIVOT), PIVOT + 1, 1);
    let head = (PIVOT, headers[1].0);
    for at in [1usize, 100, 255] {
        let mut missing = headers.clone();
        missing.remove(at);
        let outcome = seed_fresh(&keys, &set, &signed_over(&probe, &keys, &set, &missing, MAX_BUNDLE_ANCHOR_HEADERS), head);
        assert!(refused_with(&outcome, "does not link"), "header {at} missing: {outcome:?}");

        let mut unlinked = headers.clone();
        unlinked[at] = header(PIVOT + 1 - at as u64, B256::repeat_byte(0x11), 7);
        let outcome = seed_fresh(&keys, &set, &signed_over(&probe, &keys, &set, &unlinked, MAX_BUNDLE_ANCHOR_HEADERS), head);
        assert!(refused_with(&outcome, "does not link"), "header {at} unlinked: {outcome:?}");
    }
}

/// A first start from a bundle with an operator's floor still takes the
/// bundle's anchor: the floor is no journal (`highest_signed_view` leaves it
/// out), while its view reports count it.
#[tokio::test]
async fn an_operator_floor_on_a_bundle_start_does_not_hide_the_anchor() {
    use crate::settlement_start::decide_start;
    use n42_h2_execution::MockExecutionLayer;

    const P: u64 = 162;
    const FLOOR: u64 = V + 40;
    let dir = tempfile::tempdir().expect("datadir");
    let store = crate::ConsensusStore::open(dir.path()).expect("store");
    let vote_log: Arc<dyn VoteLogWriter> = Arc::new(store.vote_log().expect("vote log"));
    let loaded = store.load().expect("load");
    let floor = store.floor_start(Some(FLOOR), crate::start_rules::ElHead::GENESIS).expect("the operator's floor");
    assert_eq!(floor, crate::FloorStart::Floor(FLOOR));
    let (keys, set) = keys();
    let (tx, _rx) = mpsc::channel(1024);
    let mut e =
        ConsensusEngine::with_epoch_manager_and_vote_log(0, keys[0].clone(), EpochManager::new(set.clone()), 1_000, 4_000, tx, vote_log);
    e.set_vote_floor(FLOOR).expect("on disk already");
    e.enable_h2_v4_signing(ID);
    let journal_present = loaded.is_some() || e.journalled_entry().is_some() || e.highest_signed_view() > 0;
    assert!(!journal_present, "a floor is no journal");

    let (payload, _) = anchor_of(&e, &keys, &set, P, 1);
    std::fs::write(dir.path().join(ANCHOR_QC_FILE), &payload).expect("anchor");
    let el = MockExecutionLayer::new();
    for (_, rlp) in chain(anchor_low(P), P, 1) {
        let header: N42Header = alloy_rlp::Decodable::decode(&mut rlp.as_ref()).expect("header");
        el.hold_block(n42_h2_execution::ChainBlock { header, transactions: Vec::new(), withdrawals: None });
    }
    let decision = decide_start(&el, &mut e, None, journal_present, Some(dir.path()), fast_retry()).await.expect("start");
    assert_eq!(decision.seed, Some(AnchorSeed::Seeded { qc_view: V, view: V + 1 }));
    assert_eq!(e.view_report_signed(), FLOOR);
    assert!(e.view_report_silenced(), "the anchor enters below the floor");
}

/// mxv1, rs member 2, through the start path: a fresh consensus store, a
/// bundle anchor in the datadir, the execution layer at the pivot P (with
/// safe = finalized = P stored by the init, or with no tags, as the older
/// init left it), then a range catch-up of P+1 and P+2 and commits on top.
/// Every forkchoice carries P or zero ("unchanged") until the chain passes
/// P+1, never genesis or anything below P, and the tags only move forward.
#[tokio::test]
async fn a_bundle_start_through_the_start_path_never_sends_a_tag_below_the_pivot() {
    for init_stored_tags in [true, false] {
        bundle_start_through_the_start_path(init_stored_tags).await;
    }
}

async fn bundle_start_through_the_start_path(init_stored_tags: bool) {
    use crate::settlement_start::{apply_settlement_start, decide_start, start_driver, SettlementFloor};
    use n42_h2_execution::{ElCall, HeldTags, MockExecutionLayer, PersistedHeight, SettlementTags, Tag};

    const P: u64 = 162;
    let dir = tempfile::tempdir().expect("datadir");
    // A fresh consensus store, opened as h2_validator opens it.
    let store = crate::ConsensusStore::open(dir.path()).expect("store");
    let loaded = store.load().expect("load");
    assert!(loaded.is_none(), "a bundle start has no journal");
    let (keys, set) = keys();
    let (tx, _rx) = mpsc::channel(1024);
    let vote_log: Arc<dyn VoteLogWriter> = Arc::new(store.vote_log().expect("vote log"));
    let mut e =
        ConsensusEngine::with_epoch_manager_and_vote_log(0, keys[0].clone(), EpochManager::new(set.clone()), 1_000, 4_000, tx, vote_log);
    e.enable_h2_v4_signing(ID);
    let journal_present = loaded.is_some() || e.journalled_entry().is_some() || e.highest_signed_view() > 0;

    // The init: the anchor in the datadir, the execution layer at P.
    let (payload, (number, pivot)) = anchor_of(&e, &keys, &set, P, 1);
    assert_eq!(number, P);
    std::fs::write(dir.path().join(ANCHOR_QC_FILE), &payload).expect("anchor");
    let el = MockExecutionLayer::new();
    for (_, rlp) in chain(anchor_low(P), P, 1) {
        let header: N42Header = alloy_rlp::Decodable::decode(&mut rlp.as_ref()).expect("header");
        el.hold_block(n42_h2_execution::ChainBlock { header, transactions: Vec::new(), withdrawals: None });
    }
    let pivot_tag = Tag { number: P, hash: pivot };
    if init_stored_tags {
        el.hold_tags(HeldTags { safe: Some(pivot_tag), finalized: Some(pivot_tag) });
    }

    let decision = decide_start(&el, &mut e, None, journal_present, Some(dir.path()), fast_retry()).await.expect("start");
    assert_eq!(decision.seed, Some(AnchorSeed::Seeded { qc_view: V, view: V + 1 }));
    assert_eq!(decision.el_head, (P, pivot));
    assert_eq!((decision.start.head, decision.start.floor), (pivot, SettlementFloor::Pivot { number: P, hash: pivot }));

    let mut driver = start_driver(el.clone(), decision.start);
    assert!(driver.is_committed(&pivot), "the pivot is proven committed");
    driver.set_commit_fcu_async(false);
    driver.set_settlement_tags(SettlementTags::Split);
    driver.set_deferred_execution_time(Some(0));
    driver.set_persisted_height(Arc::new(|| PersistedHeight::Known(P)));
    let held = apply_settlement_start(&mut driver, decision.start.floor).await;
    assert_eq!(held.safe.is_some(), init_stored_tags);
    assert_eq!((driver.safe_tag(), driver.finalized_tag()), (Some(pivot_tag), Some(pivot_tag)));

    // The range catch-up (head only), then commits.
    let mut blocks = vec![(P, pivot)];
    let mut parent = pivot;
    for n in P + 1..=P + 6 {
        let built = MockExecutionLayer::built_block_on(n, parent);
        parent = built.hash;
        blocks.push((n, built.hash));
        if n <= P + 2 {
            driver.import_pulled(built.execution_data).await.expect("pulled");
        } else {
            driver.cache_payload(built.hash, built.execution_data);
            driver.handle_output(&EngineOutput::BlockCommitted {
                view: V + n - P,
                block_hash: built.hash,
                commit_qc: QuorumCertificate::genesis(),
                validator_changes: None,
            })
            .await;
        }
    }
    let number_of = |hash: B256| blocks.iter().find(|(_, h)| *h == hash).map(|(n, _)| *n);
    let sent: Vec<_> = el
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            ElCall::ForkchoiceUpdated(fc) | ElCall::ForkchoiceUpdatedWithAttrs(fc) => Some(fc),
            _ => None,
        })
        .collect();
    assert_eq!(sent.len(), 6, "two pulls and four commits: {sent:?}");
    let mut last = (P, P);
    for fc in &sent {
        let head = number_of(fc.head_block_hash).expect("a known head");
        let mut now = last;
        for (i, tag) in [fc.safe_block_hash, fc.finalized_block_hash].into_iter().enumerate() {
            if tag == B256::ZERO {
                continue;
            }
            let number = number_of(tag).unwrap_or_else(|| panic!("stored tags {init_stored_tags}, head {head}: tag {tag} is not P or above (genesis {})", ID.genesis_hash));
            if head <= P + 2 {
                assert_eq!(number, P, "head {head}: the pivot until the chain passes P+1");
            }
            if i == 0 { now.0 = number } else { now.1 = number }
        }
        assert!(now.0 >= last.0 && now.1 >= last.1, "a tag moved back: {last:?} -> {now:?}");
        last = now;
    }
    assert_eq!(last, (P + 5, P), "safe follows the commits; finalized waits for persistence");
    let held = el.held_tags();
    assert!(held.safe.is_some_and(|t| t.number >= P) && held.finalized.is_some_and(|t| t.number >= P), "{held:?}");
}

fn fast_retry() -> crate::settlement_start::StartRetry {
    crate::settlement_start::StartRetry { attempts: 5, delay: std::time::Duration::from_millis(1) }
}

/// A fresh engine on a fresh consensus store in `dir`, as `h2_validator`
/// builds it.
fn fresh_engine(dir: &std::path::Path) -> (ConsensusEngine, Vec<BlsSecretKey>, ValidatorSet, mpsc::Receiver<EngineOutput>) {
    let store = crate::ConsensusStore::open(dir).expect("store");
    assert!(store.load().expect("load").is_none());
    let (keys, set) = keys();
    let (tx, rx) = mpsc::channel(1024);
    let vote_log: Arc<dyn VoteLogWriter> = Arc::new(store.vote_log().expect("vote log"));
    let mut e =
        ConsensusEngine::with_epoch_manager_and_vote_log(0, keys[0].clone(), EpochManager::new(set.clone()), 1_000, 4_000, tx, vote_log);
    e.enable_h2_v4_signing(ID);
    (e, keys, set, rx)
}

/// An execution layer holding the chain `low..=top` of `salt`'s headers.
fn el_holding(low: u64, top: u64, salt: u8) -> n42_h2_execution::MockExecutionLayer {
    let el = n42_h2_execution::MockExecutionLayer::new();
    for (_, rlp) in chain(low, top, salt) {
        let header: N42Header = alloy_rlp::Decodable::decode(&mut rlp.as_ref()).expect("header");
        el.hold_block(n42_h2_execution::ChainBlock { header, transactions: Vec::new(), withdrawals: None });
    }
    el
}

/// The journal's committed block is not on the execution layer and the
/// execution layer's head cannot be read: the start aborts after its
/// attempts rather than starting at genesis.
#[tokio::test]
async fn an_unreadable_head_aborts_the_start_instead_of_starting_at_genesis() {
    let dir = tempfile::tempdir().expect("datadir");
    let (mut e, _, _, _rx) = fresh_engine(dir.path());
    let el = el_holding(1, 40, 1);
    el.fail_head_reads(usize::MAX);
    let err = crate::settlement_start::decide_start(&el, &mut e, Some(B256::repeat_byte(0x99)), true, None, fast_retry())
        .await
        .expect_err("no head, no start");
    assert!(err.to_string().contains("after 5 attempts"), "{err}");
    // The same without a journal or an anchor.
    let err = crate::settlement_start::decide_start(&el, &mut e, None, false, Some(dir.path()), fast_retry())
        .await
        .expect_err("no head, no start");
    assert!(err.to_string().contains("head could not be read"), "{err}");
}

/// A head read that fails twice and then answers: the start goes on at the
/// execution layer's head; with no journal and no pivot, nothing proves
/// that head committed, so the driver does not report it committed.
#[tokio::test]
async fn a_transient_head_error_retries_and_an_unproven_head_is_not_committed() {
    let dir = tempfile::tempdir().expect("datadir");
    let (mut e, _, _, _rx) = fresh_engine(dir.path());
    let el = el_holding(1, 40, 1);
    let head = chain(1, 40, 1)[0].0;
    el.fail_head_reads(2);
    let decision = crate::settlement_start::decide_start(&el, &mut e, Some(B256::repeat_byte(0x99)), true, None, fast_retry())
        .await
        .expect("a start after two failures");
    assert_eq!(decision.el_head, (40, head));
    assert_eq!(decision.checkpoint_not_held, Some(B256::repeat_byte(0x99)));
    assert_eq!(decision.start.head, head);
    assert_eq!(decision.start.last_committed, B256::ZERO);
    let driver = crate::settlement_start::start_driver(el.clone(), decision.start);
    assert_eq!(driver.head(), head);
    assert!(!driver.is_committed(&head), "the execution layer's head is not proven committed");

    // No journal, no anchor, the execution layer ahead: the same.
    let decision = crate::settlement_start::decide_start(&el, &mut e, None, false, Some(dir.path()), fast_retry())
        .await
        .expect("a start");
    assert_eq!((decision.start.head, decision.start.floor), (head, crate::settlement_start::SettlementFloor::None));
    let driver = crate::settlement_start::start_driver(el, decision.start);
    assert!(!driver.is_committed(&head), "the execution layer's head is not proven committed");
}

/// A first start from a bundle whose head read fails twice: it retries,
/// binds the anchor to the head it then reads, and seeds.
#[tokio::test]
async fn a_bundle_start_with_a_transient_head_error_still_seeds() {
    const P: u64 = 162;
    let dir = tempfile::tempdir().expect("datadir");
    let (mut e, keys, set, _rx) = fresh_engine(dir.path());
    let (payload, (_, pivot)) = anchor_of(&e, &keys, &set, P, 1);
    std::fs::write(dir.path().join(ANCHOR_QC_FILE), &payload).expect("anchor");
    let el = el_holding(anchor_low(P), P, 1);
    el.fail_head_reads(2);
    let decision = crate::settlement_start::decide_start(&el, &mut e, None, false, Some(dir.path()), fast_retry())
        .await
        .expect("a start after two failures");
    assert_eq!(decision.seed, Some(AnchorSeed::Seeded { qc_view: V, view: V + 1 }));
    assert_eq!(
        decision.start,
        crate::settlement_start::StartPoint {
            head: pivot,
            last_committed: pivot,
            floor: crate::settlement_start::SettlementFloor::Pivot { number: P, hash: pivot },
        },
    );
}

/// The CP1 anchor lock across a restart before the first commit (n42-26's
/// finding, checked on rs). The start is `h2_validator`'s, step for step:
/// store load, floor, engine, entry restore, `journal_present`, seed. The
/// first start seeds the lock from the anchor; the process dies before any
/// vote or commit; the restart reopens the same store. Both launcher forms:
/// no floor and an operator vote floor above the anchor.
#[test]
fn hdr_rules_an_anchor_lock_survives_a_restart_before_the_first_commit() {
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let (payload, head) = anchor(&probe, &keys, &set);
    drop(probe);
    let mut after_restart = Vec::new();
    for floor in [None, Some(V + 8)] {
        let dir = tempfile::tempdir().expect("a dir");
        let start = |dir: &std::path::Path| {
            let store = crate::persistence::ConsensusStore::open(dir).expect("store");
            let vote_log: Arc<dyn VoteLogWriter> = Arc::new(store.vote_log().expect("vote log"));
            let loaded = store.load().expect("load");
            let mut journal_present = loaded.is_some();
            let floor_start = store.floor_start(floor, crate::start_rules::ElHead::GENESIS).expect("floor");
            let (tx, rx) = mpsc::channel(1024);
            let mut e = match loaded {
                None => ConsensusEngine::with_epoch_manager_and_vote_log(
                    0, keys[0].clone(), EpochManager::new(set.clone()), 1_000, 4_000, tx, vote_log,
                ),
                Some(r) => ConsensusEngine::with_recovered_state_and_vote_log(
                    0, keys[0].clone(), EpochManager::new(set.clone()), 1_000, 4_000, tx,
                    r.view, r.locked_qc, r.last_committed_qc, r.consecutive_timeouts, r.last_voted_view,
                    r.last_commit_voted_view, vote_log,
                ),
            };
            match (floor_start, floor) {
                (crate::FloorStart::Floor(f), _) | (crate::FloorStart::None, Some(f)) => e.set_vote_floor(f).expect("floor"),
                (crate::FloorStart::Abstain | crate::FloorStart::AbstainAfterLoss(_), _) => e.abstain_without_floor(),
                (crate::FloorStart::AbstainUnder(f), _) => e.abstain_under_given_floor(f).expect("floor"),
                (crate::FloorStart::AbstainForLock(f), _) => e.wait_for_handed_lock(f).expect("floor"),
                (crate::FloorStart::None, None) => {}
            }
            e.enable_h2_v4_signing(ID);
            e.restore_entry_certificates_with_domains(store.entry_certificates_with_domains().expect("entries"));
            journal_present = journal_present || e.journalled_entry().is_some() || e.highest_signed_view() > 0;
            let outcome = seed_from_anchor(&mut e, Some(&payload), journal_present, Some(head));
            (e, rx, outcome, journal_present)
        };
        let (first, _rx, outcome, _) = start(dir.path());
        assert_eq!(outcome, AnchorSeed::Seeded { qc_view: V, view: V + 1 }, "floor {floor:?}");
        assert_eq!(first.locked_qc().view, V);
        drop(first); // killed before any vote or commit

        let (again, _rx, outcome, journal_present) = start(dir.path());
        eprintln!(
            "floor {floor:?}: restart outcome {outcome:?}, journal_present {journal_present}, view {}, lock view {}, journalled entry {:?}",
            again.current_view(),
            again.locked_qc().view,
            again.journalled_entry().map(|c| c.kind_name()),
        );
        after_restart.push((floor, again.locked_qc().view, outcome));
    }
    for (floor, lock, outcome) in &after_restart {
        assert_eq!(*lock, V, "floor {floor:?}: the restart is locked on the anchor ({outcome:?}); all: {after_restart:?}");
    }
}

/// How far a first start got before it was killed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KilledAt {
    /// After the floor and the store were set up, before the seed (no entry
    /// certificate written).
    BeforeEntry,
    /// After the seed's entry certificate, before any checkpoint.
    AfterEntry,
    /// After a checkpoint was written over the seeded lock.
    AfterCheckpoint,
}

/// `h2_validator`'s start on the store in `dir`, step for step (load, floor,
/// engine, entry restore, `journal_present`, seed when `seed`); returns the
/// engine, the seed's outcome (`None` when not seeded) and the store.
fn start_on(
    dir: &std::path::Path,
    keys: &[BlsSecretKey],
    set: &ValidatorSet,
    floor: Option<u64>,
    payload: &[u8],
    head: (u64, B256),
    seed: bool,
) -> (ConsensusEngine, mpsc::Receiver<EngineOutput>, Option<AnchorSeed>, crate::persistence::ConsensusStore) {
    let store = crate::persistence::ConsensusStore::open(dir).expect("store");
    let vote_log: Arc<dyn VoteLogWriter> = Arc::new(store.vote_log().expect("vote log"));
    let loaded = store.load().expect("load");
    let mut journal_present = loaded.is_some();
    let floor_start = store.floor_start(floor, crate::start_rules::ElHead::GENESIS).expect("floor");
    let (tx, rx) = mpsc::channel(1024);
    let mut e = match loaded {
        None => ConsensusEngine::with_epoch_manager_and_vote_log(0, keys[0].clone(), EpochManager::new(set.clone()), 1_000, 4_000, tx, vote_log),
        Some(r) => ConsensusEngine::with_recovered_state_and_vote_log(
            0, keys[0].clone(), EpochManager::new(set.clone()), 1_000, 4_000, tx,
            r.view, r.locked_qc, r.last_committed_qc, r.consecutive_timeouts, r.last_voted_view,
            r.last_commit_voted_view, vote_log,
        ),
    };
    match (floor_start, floor) {
        (crate::FloorStart::Floor(f), _) | (crate::FloorStart::None, Some(f)) => e.set_vote_floor(f).expect("floor"),
        (crate::FloorStart::Abstain | crate::FloorStart::AbstainAfterLoss(_), _) => e.abstain_without_floor(),
        (crate::FloorStart::AbstainUnder(f), _) => e.abstain_under_given_floor(f).expect("floor"),
        (crate::FloorStart::AbstainForLock(f), _) => e.wait_for_handed_lock(f).expect("floor"),
        (crate::FloorStart::None, None) => {}
    }
    e.enable_h2_v4_signing(ID);
    e.restore_entry_certificates_with_domains(store.entry_certificates_with_domains().expect("entries"));
    journal_present = journal_present || e.journalled_entry().is_some() || e.highest_signed_view() > 0;
    let outcome = seed.then(|| seed_from_anchor(&mut e, Some(payload), journal_present, Some(head)));
    (e, rx, outcome, store)
}

/// Every crash point of a first start from a bundle, both launcher forms
/// (no floor, an operator floor above the anchor): the restart is locked on
/// the anchor. Killed before the entry certificate, the restart seeds
/// afresh; after it, the anchor file's re-verified QC is the lock; after a
/// checkpoint, the checkpoint's lock is.
#[test]
fn hdr_rules_every_crash_point_of_a_bundle_start_restarts_locked_on_the_anchor() {
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let (payload, head) = anchor(&probe, &keys, &set);
    drop(probe);
    for killed in [KilledAt::BeforeEntry, KilledAt::AfterEntry, KilledAt::AfterCheckpoint] {
        for floor in [None, Some(V + 8)] {
            let dir = tempfile::tempdir().expect("a dir");
            let seeds = killed != KilledAt::BeforeEntry;
            let (first, _rx, outcome, store) = start_on(dir.path(), &keys, &set, floor, &payload, head, seeds);
            if seeds {
                assert_eq!(outcome, Some(AnchorSeed::Seeded { qc_view: V, view: V + 1 }), "{killed:?} {floor:?}");
            }
            if killed == KilledAt::AfterCheckpoint {
                store.save(&crate::persistence::checkpoint_from(&first)).expect("checkpoint");
            }
            drop((first, store));

            let (again, _rx, outcome, _store) = start_on(dir.path(), &keys, &set, floor, &payload, head, true);
            let want = if killed == KilledAt::AfterCheckpoint {
                AnchorSeed::NotNeeded { qc_view: V }
            } else if seeds {
                AnchorSeed::LockRaised { qc_view: V }
            } else { AnchorSeed::Seeded { qc_view: V, view: V + 1 }
            };
            assert_eq!(outcome, Some(want), "{killed:?} {floor:?}");
            assert_eq!(again.locked_qc().view, V, "{killed:?} {floor:?}: locked on the anchor");
            assert_eq!(again.current_view(), V + 1, "{killed:?} {floor:?}");
        }
    }
}

/// On a restart the lock is raised to the anchor's `CommitQC`, and to the
/// entry's QC only for the block the caller proved held (ruling 49), each
/// re-verified: a forged entry is not adopted but the verified anchor still
/// lifts the lock; an anchor that does not verify changes nothing and does
/// not refuse; one that verifies but cannot be adopted (its entry write
/// fails) refuses the start.
#[test]
fn hdr_rules_a_restart_takes_the_highest_verified_lock_or_refuses() {
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let (payload, head) = anchor(&probe, &keys, &set);
    let checked = check_commit_qc_capped(&CommitQcRequest::HIGHEST, &payload, MAX_BUNDLE_ANCHOR_HEADERS).expect("decodes");
    let qc = match probe.verify_sync_anchor_qc(&checked.qc) {
        SyncQcVerdict::Anchor(qc) => *qc,
        other => panic!("the anchor verifies: {other:?}"),
    };
    let (strangers, their_set) = keys_from(0x70);
    let (their_probe, _rx) = engine(&strangers, &their_set, Arc::new(OrderLog::default()));
    let (foreign, _) = anchor(&their_probe, &strangers, &their_set);
    drop((probe, their_probe));

    let held = qc.block_hash;

    // The good entry: the lock is its QC, for the block proven held only.
    let (mut e, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    e.restore_entry_certificates_with_domains([(EntryCertificate::Qc(qc.clone()), QcDomain::Commit(B256::ZERO))]);
    assert_eq!(e.restored_entry_commits().len(), 1);
    assert_eq!(lock_from_entry(&mut e, B256::repeat_byte(0xee)), None, "another block was proven held");
    assert_eq!(seed_from_anchor(&mut e, None, true, Some(head)), AnchorSeed::JournalPresent);
    assert_eq!(e.locked_qc().view, 0, "the seed alone does not lock on the entry");
    assert_eq!(lock_from_entry(&mut e, held), Some(V));
    assert_eq!(seed_from_anchor(&mut e, Some(&payload), true, Some(head)), AnchorSeed::NotNeeded { qc_view: V });
    assert_eq!(e.locked_qc().view, V);

    // A forged entry (a signature over something else) is not adopted; the
    // anchor lifts the lock.
    let forged = QuorumCertificate { aggregate_signature: keys[0].sign(b"not the commit message"), ..qc };
    let (mut e, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    e.restore_entry_certificates_with_domains([(EntryCertificate::Qc(forged), QcDomain::Commit(B256::ZERO))]);
    assert!(e.restored_entry_commits().is_empty(), "nor is it a commit to compare with");
    assert_eq!(lock_from_entry(&mut e, held), None, "a forged entry is not adopted");
    assert_eq!(seed_from_anchor(&mut e, Some(&payload), true, Some(head)), AnchorSeed::LockRaised { qc_view: V });
    assert_eq!(e.locked_qc().view, V);

    // An anchor file that decodes but does not verify here (or does not
    // decode) neither raises the lock nor refuses the start.
    let (mut e, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    for (damaged, why) in [(foreign.as_slice(), "does not verify as a CommitQC"), (b"not a payload", "does not decode")] {
        let outcome = seed_from_anchor(&mut e, Some(damaged), true, None);
        assert!(matches!(&outcome, AnchorSeed::Unusable(reason) if reason.contains(why)), "{outcome:?}");
    }
    assert_eq!((e.current_view(), e.locked_qc().view), (1, 0));

    // A verified anchor whose entry cannot be journalled: refused.
    let (tx, _rx2) = mpsc::channel(1024);
    let mut e = ConsensusEngine::with_epoch_manager_and_vote_log(0, keys[0].clone(), EpochManager::new(set), 1_000, 4_000, tx, Arc::new(EntryDown));
    e.enable_h2_v4_signing(ID);
    assert_eq!(
        seed_from_anchor(&mut e, Some(&payload), true, None),
        AnchorSeed::LockBelowAnchor { lock_view: 0, anchor_view: V }
    );
}

/// A bundle node that joined the fleet several views ahead by the
/// weak-sync join before its first commit journals a JC, which carries no
/// QC; its restart is locked on the anchor, re-verified from the file, in
/// the joined view.
#[test]
fn hdr_rules_a_restart_after_a_join_is_locked_on_the_anchor() {
    let (keys, set) = keys();
    let log = Arc::new(OrderLog::default());
    let (probe, _rx) = engine(&keys, &set, log.clone());
    let (payload, head) = anchor(&probe, &keys, &set);
    drop(probe);
    let joined = V + 40;
    let (tx, _rx2) = mpsc::channel(1024);
    let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
        0,
        keys[0].clone(),
        EpochManager::new(set),
        1_000,
        4_000,
        tx,
        joined,
        QuorumCertificate::genesis(),
        QuorumCertificate::genesis(),
        0,
        0,
        0,
        log.clone(),
    );
    e.enable_h2_v4_signing(ID);
    // A restart verifies the certificate, so this one is signed.
    let profile = e.signing_profile();
    let timeout = |i: usize, view: u64| profile.sign(&keys[i], &profile.timeout_message(view));
    // f + 1 members, as the join builds it.
    let jc = n42_h2_primitives::consensus::JoinCertificate::new(
        vec![(1, joined), (2, joined + 1)],
        n42_h2_primitives::bls::AggregateSignature::aggregate(&[&timeout(1, joined), &timeout(2, joined + 1)])
            .expect("an aggregate"),
    );
    e.restore_entry_certificates_with_domains([(EntryCertificate::Jc(jc), QcDomain::Unknown)]);
    assert!(matches!(e.journalled_entry(), Some(EntryCertificate::Jc(_))));
    assert_eq!(lock_from_entry(&mut e, B256::ZERO), None, "a JC carries no QC");
    assert_eq!(seed_from_anchor(&mut e, Some(&payload), true, Some(head)), AnchorSeed::LockRaised { qc_view: V });
    assert_eq!((e.current_view(), e.locked_qc().view), (joined, V), "locked on the anchor, in the joined view");
    assert!(log.entries.lock().expect("entries").is_empty(), "raised in place: nothing journalled");
}

/// What stands in the datadir as the anchor file at a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnchorFile {
    Whole,
    Deleted,
    /// Cut short: it does not decode.
    Truncated,
    /// Decodes, but its signature is over something else.
    WrongSignature,
    /// Not a file: it cannot be read at all.
    Unreadable,
}

/// A restart through [`crate::settlement_start::decide_start`] of an engine
/// whose journal holds `entry` (as `recorded`) and the lock and view given.
async fn decide_restart(
    e: &mut ConsensusEngine,
    datadir: &std::path::Path,
) -> crate::settlement_start::StartDecision {
    let el = el_holding(PIVOT - 5, PIVOT, 1);
    crate::settlement_start::decide_start(&el, e, None, true, Some(datadir), fast_retry()).await.expect("a start")
}

/// An engine at `view`, locked at `lock`, with one journalled entry.
fn restarted_with(
    keys: &[BlsSecretKey],
    set: &ValidatorSet,
    view: u64,
    lock: QuorumCertificate,
    entry: EntryCertificate,
    recorded: QcDomain,
) -> (ConsensusEngine, mpsc::Receiver<EngineOutput>) {
    let (tx, rx) = mpsc::channel(1024);
    let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
        0, keys[0].clone(), EpochManager::new(set.clone()), 1_000, 4_000, tx,
        view, lock, QuorumCertificate::genesis(), 0, 0, 0, Arc::new(OrderLog::default()),
    );
    e.enable_h2_v4_signing(ID);
    e.restore_entry_certificates_with_domains([(entry, recorded)]);
    (e, rx)
}

/// Ruling 49 (b), widened: a bundle member seeded at the anchor and stopped
/// before its first durable lock restarts locked on the anchor although the
/// anchor file is gone or damaged, by the `CommitQC` in its entry record,
/// and its Timeout carries that lock.
#[tokio::test]
async fn hdr_rules_a_restart_without_a_usable_anchor_file_is_locked_on_the_anchor() {
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let (payload, head) = anchor(&probe, &keys, &set);
    let headers = chain(anchor_low(PIVOT), PIVOT + 1, 1);
    let bad = QuorumCertificate {
        aggregate_signature: keys[0].sign(b"not the commit message"),
        ..qc_over(&probe, &keys, &set, &[0, 1, 2], V, headers[0].0, &probe.signing_profile().commit_message(V, headers[0].0, B256::ZERO))
    };
    let bad = encode_anchor_payload(&bad, headers.iter().map(|(_, rlp)| rlp.clone()).collect()).expect("payload");
    for file in [AnchorFile::Whole, AnchorFile::Deleted, AnchorFile::Truncated, AnchorFile::WrongSignature, AnchorFile::Unreadable] {
        let dir = tempfile::tempdir().expect("a dir");
        let path = dir.path().join(ANCHOR_QC_FILE);
        std::fs::write(&path, &payload).expect("the bundle's anchor");
        let (first, _rx, outcome, store) = start_on(dir.path(), &keys, &set, None, &payload, head, true);
        assert_eq!(outcome, Some(AnchorSeed::Seeded { qc_view: V, view: V + 1 }));
        drop((first, store));
        match file {
            AnchorFile::Whole => {}
            AnchorFile::Deleted => std::fs::remove_file(&path).expect("deleted"),
            AnchorFile::Truncated => std::fs::write(&path, &payload[..payload.len() / 2]).expect("cut"),
            AnchorFile::WrongSignature => std::fs::write(&path, &bad).expect("damaged"),
            AnchorFile::Unreadable => {
                std::fs::remove_file(&path).expect("deleted");
                std::fs::create_dir(&path).expect("a directory");
            }
        }
        let (mut again, mut rx, _, _store) = start_on(dir.path(), &keys, &set, None, &payload, head, false);
        assert_eq!(again.locked_qc().view, 0, "{file:?}: no lock on disk yet");
        let start = decide_restart(&mut again, dir.path()).await;
        assert_eq!((again.locked_qc().view, again.current_view()), (V, V + 1), "{file:?}: {:?}", start.seed);
        let report = crate::start_report::start_report(&start, again.locked_qc().view, again.current_view());
        let lines: Vec<&str> = report.lines.iter().map(|line| line.text.as_str()).collect();
        let begins: &[&str] = match file {
            AnchorFile::Whole => &["cp1 anchor   : lock raised at this restart to the anchor CommitQC of view 14701376;"],
            AnchorFile::Deleted => &["entry lock   : raised at this restart to the journalled entry's CommitQC of view 14701376"],
            AnchorFile::Truncated => &["cp1 anchor   : NOT VERIFIED (does not decode: ", "entry lock   : raised"],
            AnchorFile::WrongSignature => &["cp1 anchor   : NOT VERIFIED (the QC of view 14701376 does not verify as a CommitQC: ", "entry lock   : raised"],
            AnchorFile::Unreadable => &["cp1 anchor   : NOT READ (", "entry lock   : raised"],
        };
        assert_eq!(lines.len(), begins.len(), "{file:?}: {lines:?}");
        assert!(lines.iter().zip(begins).all(|(line, begin)| line.starts_with(begin)), "{file:?}: {lines:?}");
        assert_eq!(report.refusal, None);
        // Without a floor it abstains and signs no Timeout.
        again.set_vote_floor(V + 1).expect("the operator's floor");
        again.on_timeout().expect("the view timer");
        let high_qc = std::iter::from_fn(|| rx.try_recv().ok()).find_map(|out| match out {
            EngineOutput::BroadcastMessage(n42_h2_primitives::consensus::ConsensusMessage::Timeout(t)) => Some(t.high_qc.view),
            _ => None,
        });
        assert_eq!(high_qc, Some(V), "{file:?}: the lock goes out as the HighQC");
    }
}

/// The domain is verified, not read from the record: a `PrepareQC` recorded
/// as Commit and a forged certificate leave the lock; a `CommitQC` raises it
/// whatever the record says, as a TC's HighQC too.
#[tokio::test]
async fn hdr_rules_only_an_entry_qc_that_verifies_as_a_commit_raises_the_lock() {
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let block = B256::repeat_byte(0x5a);
    let profile = probe.signing_profile();
    let commit = qc_over(&probe, &keys, &set, &[0, 1, 2], V, block, &profile.commit_message(V, block, B256::ZERO));
    let prepare = qc_over(&probe, &keys, &set, &[0, 1, 2], V, block, &profile.vote_message(V, block));
    let forged = QuorumCertificate { aggregate_signature: keys[0].sign(b"not the commit message"), ..commit.clone() };
    let tc = |high_qc: &QuorumCertificate| {
        // A restart verifies the certificate, so this one is signed.
        let mut timeouts = n42_h2_consensus::TimeoutCollector::new(V + 1, set.len());
        for i in [0u32, 1, 2] {
            let signature = profile.sign(&keys[i as usize], &profile.timeout_message(V + 1));
            timeouts.add_timeout(i, signature, QuorumCertificate::genesis()).expect("a timeout");
        }
        let tc = timeouts.build_tc_with_profile(&set, profile).expect("a TC");
        EntryCertificate::Tc(n42_h2_primitives::consensus::TimeoutCertificate { high_qc: high_qc.clone(), ..tc })
    };
    let as_commit = QcDomain::Commit(B256::ZERO);
    let low = || qc_over(&probe, &keys, &set, &[0, 1, 2], 7, block, &profile.commit_message(7, block, B256::ZERO));
    for (what, entry, recorded, want) in [
        ("a PrepareQC recorded as Commit", EntryCertificate::Qc(prepare.clone()), as_commit, 7),
        ("a PrepareQC", EntryCertificate::Qc(prepare.clone()), QcDomain::Vote, 7),
        ("a TC's PrepareQC recorded as Commit", tc(&prepare), as_commit, 7),
        ("a forged QC", EntryCertificate::Qc(forged.clone()), as_commit, 7),
        ("a TC's forged QC", tc(&forged), as_commit, 7),
        ("a CommitQC", EntryCertificate::Qc(commit.clone()), as_commit, V),
        ("a CommitQC recorded as Vote", EntryCertificate::Qc(commit.clone()), QcDomain::Vote, V),
        ("a CommitQC of no recorded domain", EntryCertificate::Qc(commit.clone()), QcDomain::Unknown, V),
        ("a TC's CommitQC", tc(&commit), as_commit, V),
    ] {
        let dir = tempfile::tempdir().expect("a dir");
        let (mut e, _rx) = restarted_with(&keys, &set, V + 2, low(), entry, recorded);
        decide_restart(&mut e, dir.path()).await;
        assert_eq!((e.locked_qc().view, e.current_view()), (want, V + 2), "{what}");
        if want == V {
            assert_eq!(e.qc_domain(&commit), as_commit, "{what}: a view report names its proven kind");
        }
    }
}

/// A bundle's init writes the committed-head marker from its anchor before
/// the member ever runs: that marker is no trace of an earlier life, any
/// other one is.
#[test]
fn the_bundles_own_marker_is_no_trace_of_an_earlier_life() {
    use n42_h2_consensus::committed_head_marker::{marker_path, write, Marker};
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let (payload, _) = anchor(&probe, &keys, &set);
    for own in [true, false] {
        let dir = tempfile::tempdir().expect("a dir");
        std::fs::write(dir.path().join(ANCHOR_QC_FILE), &payload).expect("anchor");
        let hash = if own { anchor_block(dir.path()).expect("the anchor's block") } else { B256::repeat_byte(9) };
        write(&marker_path(dir.path()), &Marker { hash, height: Some(PIVOT + 1), qc: vec![1] }).expect("marker");
        let store = crate::persistence::ConsensusStore::open(dir.path()).expect("open");
        let start = store.floor_start(Some(V + 8), crate::start_rules::ElHead::GENESIS);
        match start {
            Ok(start) => assert!(own && start == crate::FloorStart::Floor(V + 8), "{start:?}"),
            Err(err) => assert!(!own && matches!(err, crate::StoreError::FloorAfterLoss { .. }), "{err}"),
        }
    }
}

/// The anchor may certify a block some way above the pivot. A restart before
/// the layer has come past the pivot still finds the anchor on its chain.
#[tokio::test]
async fn an_anchor_above_the_pivot_stays_a_source_while_the_layer_is_at_the_pivot() {
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let (payload, _) = anchor_at(&probe, &keys, &set, PIVOT, PIVOT + 5, 1);
    let dir = tempfile::tempdir().expect("a dir");
    std::fs::write(dir.path().join(ANCHOR_QC_FILE), &payload).expect("the bundle's anchor");
    for (salt, top, given) in [(1, PIVOT, true), (1, PIVOT + 2, true), (1, PIVOT + 5, true), (2, PIVOT, false)] {
        let (tx, _rx) = mpsc::channel(1024);
        let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
            0, keys[0].clone(), EpochManager::new(set.clone()), 1_000, 4_000, tx,
            V + 2, QuorumCertificate::genesis(), QuorumCertificate::genesis(), 0, V + 1, V + 1, Arc::new(OrderLog::default()),
        );
        e.enable_h2_v4_signing(ID);
        let el = el_holding(anchor_low(PIVOT), top, salt);
        let start = crate::settlement_start::decide_start(&el, &mut e, None, true, Some(dir.path()), fast_retry())
            .await
            .expect("a start");
        assert_eq!(start.anchor_commit.is_some(), given, "salt {salt}, the layer at {top}");
    }
}

/// Import, own votes, no commit seen, restart. The anchor is
/// handed on as a committed-head source although a journal is there; not
/// once the journal names a commit, and not when the execution layer's chain
/// does not hold the anchor's pivot.
#[tokio::test]
async fn the_anchor_is_a_committed_head_source_until_the_journal_names_a_commit() {
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let (payload, _) = anchor(&probe, &keys, &set);
    let dir = tempfile::tempdir().expect("a dir");
    std::fs::write(dir.path().join(ANCHOR_QC_FILE), &payload).expect("the bundle's anchor");
    let top = chain(anchor_low(PIVOT), PIVOT + 1, 1)[0].0;
    // The own commit vote on the anchor's child put a Round-1 lock above it.
    let lock = QuorumCertificate { view: V + 1, block_hash: B256::repeat_byte(0x5a), ..QuorumCertificate::genesis() };
    let commit = QuorumCertificate { view: V + 1, block_hash: B256::repeat_byte(0x5a), ..QuorumCertificate::genesis() };
    for (what, el, committed, given) in [
        ("no commit seen", el_holding(anchor_low(PIVOT), PIVOT, 1), QuorumCertificate::genesis(), true),
        ("another chain", el_holding(anchor_low(PIVOT), PIVOT, 2), QuorumCertificate::genesis(), false),
        ("a commit in the journal", el_holding(anchor_low(PIVOT), PIVOT, 1), commit, false),
    ] {
        let (tx, _rx) = mpsc::channel(1024);
        let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
            0, keys[0].clone(), EpochManager::new(set.clone()), 1_000, 4_000, tx,
            V + 2, lock.clone(), committed, 0, V + 1, V + 1, Arc::new(OrderLog::default()),
        );
        e.enable_h2_v4_signing(ID);
        let start = crate::settlement_start::decide_start(&el, &mut e, None, true, Some(dir.path()), fast_retry())
            .await
            .expect("a start");
        assert_eq!(start.seed, Some(AnchorSeed::NotNeeded { qc_view: V }), "{what}");
        assert_eq!(start.anchor_commit.as_ref().map(|(qc, _)| (qc.view, qc.block_hash)), given.then_some((V, top)), "{what}");
    }
}
