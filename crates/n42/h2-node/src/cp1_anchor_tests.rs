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

/// The largest bundle anchor, A = P+256: 512 headers, accepted.
#[test]
fn a_512_header_bundle_anchor_at_p_plus_256_is_accepted() {
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let (payload, head) = anchor_at(&probe, &keys, &set, PIVOT, PIVOT + 256, 1);
    assert!(payload.len() as u64 <= MAX_ANCHOR_BYTES);
    let checked = check_commit_qc_capped(&CommitQcRequest::HIGHEST, &payload, MAX_BUNDLE_ANCHOR_HEADERS).expect("decodes");
    assert_eq!(checked.headers.len(), 512);
    assert_eq!(seed_fresh(&keys, &set, &payload, head), AnchorSeed::Seeded { qc_view: V, view: V + 1 });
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
/// max(P-255, 1), and the QC names a block in P+1..=P+256. A chain that
/// stops short or runs deeper, or a QC on the pivot itself, is refused.
#[test]
fn a_bundle_anchor_off_gov5_shape_is_refused() {
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let cases = [
        ("low one too high", anchor_low(PIVOT) + 1, PIVOT + 1, "must run to exactly"),
        ("low one too deep", anchor_low(PIVOT) - 1, PIVOT + 1, "must run to exactly"),
        ("only P+1 and P", PIVOT, PIVOT + 1, "must run to exactly"),
        ("QC on the pivot", anchor_low(PIVOT), PIVOT, "must name a block in"),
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
/// finding, checked on rs). The start is h2_validator's, step for step:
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
            let floor_start = store.floor_start(loaded.as_ref(), floor).expect("floor");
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
                (crate::FloorStart::Abstain, _) => e.abstain_without_floor(),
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

/// `h2_validator`'s start at this commit on the store in `dir`, step for
/// step (load, floor, engine, entry restore, `journal_present`, seed).
fn pin_start(
    dir: &std::path::Path,
    keys: &[BlsSecretKey],
    set: &ValidatorSet,
    floor: Option<u64>,
    payload: &[u8],
    head: (u64, B256),
) -> (ConsensusEngine, mpsc::Receiver<EngineOutput>, AnchorSeed, crate::persistence::ConsensusStore) {
    pin_start_as(0, dir, keys, set, floor, payload, head)
}

/// [`pin_start`] as validator `me`.
fn pin_start_as(
    me: u32,
    dir: &std::path::Path,
    keys: &[BlsSecretKey],
    set: &ValidatorSet,
    floor: Option<u64>,
    payload: &[u8],
    head: (u64, B256),
) -> (ConsensusEngine, mpsc::Receiver<EngineOutput>, AnchorSeed, crate::persistence::ConsensusStore) {
    let key = keys[me as usize].clone();
    let store = crate::persistence::ConsensusStore::open(dir).expect("store");
    let vote_log: Arc<dyn VoteLogWriter> = Arc::new(store.vote_log().expect("vote log"));
    let loaded = store.load().expect("load");
    let mut journal_present = loaded.is_some();
    let floor_start = store.floor_start(loaded.as_ref(), floor).expect("floor");
    let (tx, rx) = mpsc::channel(1024);
    let mut e = match loaded {
        None => ConsensusEngine::with_epoch_manager_and_vote_log(me, key, EpochManager::new(set.clone()), 1_000, 4_000, tx, vote_log),
        Some(r) => ConsensusEngine::with_recovered_state_and_vote_log(
            me, key, EpochManager::new(set.clone()), 1_000, 4_000, tx,
            r.view, r.locked_qc, r.last_committed_qc, r.consecutive_timeouts, r.last_voted_view,
            r.last_commit_voted_view, vote_log,
        ),
    };
    match (floor_start, floor) {
        (crate::FloorStart::Floor(f), _) | (crate::FloorStart::None, Some(f)) => e.set_vote_floor(f).expect("floor"),
        (crate::FloorStart::Abstain, _) => e.abstain_without_floor(),
        (crate::FloorStart::None, None) => {}
    }
    e.enable_h2_v4_signing(ID);
    e.restore_entry_certificates_with_domains(store.entry_certificates_with_domains().expect("entries"));
    journal_present = journal_present || e.journalled_entry().is_some() || e.highest_signed_view() > 0;
    let outcome = seed_from_anchor(&mut e, Some(payload), journal_present, Some(head));
    (e, rx, outcome, store)
}

/// The pin's break and its recovery on a throwaway set (keys from fixed
/// seeds, a synthetic anchor at V). Healthy: a member seeded from the bundle
/// signs one Timeout and is killed; the vote record carries the lock, the
/// restart is locked on the anchor. Break: a member seeded from the bundle
/// is killed before it signs anything; the restart comes back at lock 0.
/// Recovery: a NEW consensus directory holding only the anchor file (what
/// `n42-init-snapshot init --consensus-datadir` writes), started with an
/// operator floor above every view the old journal signed: seeded, locked
/// on the anchor, and a restart keeps the lock. With `N42_ANCHOR_LOCK_DIR`
/// the directories are kept there for lockview.py.
#[test]
fn hdr_rules_pin_break_and_recovery_of_the_anchor_lock() {
    let _ = tracing_subscriber::fmt().with_env_filter("info,n42=debug").with_test_writer().try_init();
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let (payload, head) = anchor(&probe, &keys, &set);
    drop(probe);
    let tmp = tempfile::tempdir().expect("a dir");
    let root = std::env::var("N42_ANCHOR_LOCK_DIR").map_or_else(|_| tmp.path().to_path_buf(), std::path::PathBuf::from);
    let dir = |name: &str| {
        let d = root.join(name).join("consensus");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        std::fs::write(d.join(ANCHOR_QC_FILE), &payload).expect("anchor");
        d
    };
    let (healthy, broken, fresh) = (dir("m-healthy"), dir("m-broken"), dir("m-new"));

    // Healthy: seeded, one Timeout signed (the record takes the lock), killed.
    let (mut e, _rx, outcome, _store) = pin_start(&healthy, &keys, &set, Some(V + 8), &payload, head);
    assert_eq!(outcome, AnchorSeed::Seeded { qc_view: V, view: V + 1 });
    e.on_timeout().expect("a Timeout");
    drop(e);
    eprintln!("--- healthy restart (floor none)");
    let (e, _rx, outcome, _store) = pin_start(&healthy, &keys, &set, None, &payload, head);
    eprintln!("healthy: restart {outcome:?}, lock {}, view {}, highest signed {}", e.locked_qc().view, e.current_view(), e.highest_signed_view());
    assert_eq!((outcome, e.locked_qc().view), (AnchorSeed::JournalPresent, V));
    drop(e);

    // Break: seeded, killed before signing anything.
    let (e, _rx, outcome, _store) = pin_start(&broken, &keys, &set, Some(V + 8), &payload, head);
    assert_eq!(outcome, AnchorSeed::Seeded { qc_view: V, view: V + 1 });
    drop(e);
    eprintln!("--- broken restart (floor none)");
    let (e, _rx, outcome, _store) = pin_start(&broken, &keys, &set, None, &payload, head);
    let signed = e.highest_signed_view();
    eprintln!("break: restart {outcome:?}, lock {}, view {}, highest signed {signed}", e.locked_qc().view, e.current_view());
    assert_eq!((outcome, e.locked_qc().view), (AnchorSeed::JournalPresent, 0), "the pin's break");
    drop(e);

    // Recovery: a new directory with only the anchor; a floor above what the
    // old journal signed (here nothing: any floor >= 1 would do).
    let floor = V + 8;
    eprintln!("--- recovery: fresh import, floor {floor}");
    let (e, _rx, outcome, _store) = pin_start(&fresh, &keys, &set, Some(floor), &payload, head);
    eprintln!("recovery: fresh start {outcome:?}, lock {}, view {}", e.locked_qc().view, e.current_view());
    assert_eq!(outcome, AnchorSeed::Seeded { qc_view: V, view: V + 1 });
    assert_eq!(e.locked_qc().view, V);
    drop(e);
    // Before the first signature a restart is the break again: the same
    // window. It must run until it signs (a vote or its first Timeout).
    let (e, _rx, _outcome, _store) = pin_start(&fresh, &keys, &set, None, &payload, head);
    assert_eq!(e.locked_qc().view, 0, "the window reopens on a restart before the first signature");
    drop(e);
    // Redo: a new directory again, then a signature before any stop.
    let fresh = dir("m-new");
    let (mut e2, _rx, outcome, _store) = pin_start(&fresh, &keys, &set, Some(floor), &payload, head);
    assert_eq!(outcome, AnchorSeed::Seeded { qc_view: V, view: V + 1 });
    e2.on_timeout().expect("a Timeout");
    drop(e2);
    let (e, _rx, outcome, _store) = pin_start(&fresh, &keys, &set, None, &payload, head);
    eprintln!("recovery: restart after the first signature {outcome:?}, lock {}, view {}", e.locked_qc().view, e.current_view());
    assert_eq!((outcome, e.locked_qc().view), (AnchorSeed::JournalPresent, V));
}

/// Audit F1 (AUDIT-durability-rs-pin-20261222): the pin's break under the
/// chain's real vote rules. `h2_validator` sets `VoteRules::PROFILE1` on the
/// engine after the seed (the service's `set_vote_rules`); under them the
/// vote record takes `persistable_lock`, which writes a lock only when its
/// block is durable here (AM35). The anchor's block A (P+1) is not: this
/// node never journalled it. So the first signature -- a Timeout, or an R1
/// vote for a block on A -- writes the GENESIS lock, and a restart after it
/// is locked at 0, exactly as one before it. Without profile 1 (the earlier
/// test) the record carries the anchor lock; that is not the chain's case.
/// With `N42_ANCHOR_LOCK_DIR` the directories (`m-p1-timeout`, `m-p1-vote`)
/// are kept there for lockview.py.
#[test]
fn hdr_rules_p1_the_first_signature_records_the_genesis_lock() {
    let _ = tracing_subscriber::fmt().with_env_filter("info,n42=debug").with_test_writer().try_init();
    let (keys, set) = keys();
    let (probe, _rx) = engine(&keys, &set, Arc::new(OrderLog::default()));
    let (payload, head) = anchor(&probe, &keys, &set);
    drop(probe);
    let tmp = tempfile::tempdir().expect("a dir");
    let root = std::env::var("N42_ANCHOR_LOCK_DIR").map_or_else(|_| tmp.path().to_path_buf(), std::path::PathBuf::from);
    let dir = |name: &str| {
        let d = root.join(name).join("consensus");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        std::fs::write(d.join(ANCHOR_QC_FILE), &payload).expect("anchor");
        d
    };
    // A follower of view V+1 (leaders rotate; any member but the leader).
    let (probe, _rx, _, _store) = pin_start_as(0, tmp.path().join("probe").as_path(), &keys, &set, None, &payload, head);
    let leader = probe.current_leader_index();
    assert_eq!(probe.current_view(), V + 1);
    drop((probe, _store));
    let me = (0..4u32).find(|i| *i != leader).expect("a follower");

    for signature in ["timeout", "vote"] {
        let d = dir(&format!("m-p1-{signature}"));
        let (mut e, mut rx, outcome, _store) = pin_start_as(me, &d, &keys, &set, Some(V), &payload, head);
        assert_eq!(outcome, AnchorSeed::Seeded { qc_view: V, view: V + 1 });
        // As h2_validator: the chain's vote rules after the seed.
        e.set_vote_rules(n42_h2_consensus::VoteRules::PROFILE1);
        let anchor_block = e.locked_qc().block_hash;
        assert_eq!(e.locked_qc().view, V, "locked on the anchor in memory");
        match signature {
            "timeout" => e.on_timeout().expect("a Timeout"),
            _ => {
                // V+1's proposal on A, justified by V's PrepareQC on A; this
                // node executes it and votes (profile 1: on its own execution).
                let block = B256::repeat_byte(0xB1);
                let profile = e.signing_profile();
                let justify = qc_over(&e, &keys, &set, &[0, 1, 2], V, anchor_block, &profile.vote_message(V, anchor_block));
                let proposal = n42_h2_primitives::consensus::Proposal {
                    view: V + 1,
                    block_hash: block,
                    justify_qc: justify,
                    proposer: leader,
                    signature: profile.sign(&keys[leader as usize], &profile.proposal_message(V + 1, block, &None)),
                    prepare_qc: None,
                    tx_root_hash: None,
                    validator_changes: None,
                };
                e.process_event(n42_h2_consensus::ConsensusEvent::Message(
                    n42_h2_primitives::consensus::ConsensusMessage::Proposal(proposal),
                ))
                .expect("the proposal");
                e.remember_header_view(block, V + 1);
                e.header_known(block, anchor_block).expect("the header");
                e.process_event(n42_h2_consensus::ConsensusEvent::BlockImported(block)).expect("the import");
                let votes = std::iter::from_fn(|| rx.try_recv().ok())
                    .filter(|o| {
                        matches!(o, EngineOutput::SendToValidator(_, n42_h2_primitives::consensus::ConsensusMessage::Vote(v)) if v.block_hash == block)
                    })
                    .count();
                assert_eq!(votes, 1, "the R1 vote went out");
                assert_eq!(e.last_voted_view(), V + 1);
            }
        }
        assert_eq!(e.highest_signed_view(), V + 1, "{signature}: it signed in V+1");
        assert_eq!(e.locked_qc().view, V, "{signature}: still locked on the anchor in memory");
        drop((e, _store)); // killed after its first signature

        // What the record holds: the vote log's lock, read as the start reads it.
        let store = crate::persistence::ConsensusStore::open(&d).expect("store");
        let loaded = store.load().expect("load").expect("a journal");
        eprintln!(
            "p1 {signature}: record lock view {}, last voted {}, commit/timeout {}, view {}",
            loaded.locked_qc.view, loaded.last_voted_view, loaded.last_commit_voted_view, loaded.view
        );
        assert_eq!(loaded.locked_qc.view, 0, "{signature}: the record holds the GENESIS lock (F1)");
        assert_eq!(loaded.last_voted_view, V + 1, "{signature}: the signature is on disk");
        drop(store);

        // The restart: the journal decides, the anchor is not read, lock 0.
        let (e, _rx, outcome, _store) = pin_start_as(me, &d, &keys, &set, None, &payload, head);
        eprintln!("p1 {signature}: restart {outcome:?}, lock {}, view {}", e.locked_qc().view, e.current_view());
        assert_eq!((outcome, e.locked_qc().view), (AnchorSeed::JournalPresent, 0), "{signature}: the break persists past the first signature");
    }
}
