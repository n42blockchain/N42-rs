// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The files a validator's start reads to know what it signed and what is
//! committed, as fixed bytes: the committed-head marker, the vote record
//! (with one entry certificate), the checkpoint and the first commit with two
//! locks. A later
//! version has to read these very files, whatever it writes itself; the files under
//! `testdata/start_files` are never regenerated.

use std::path::{Path, PathBuf};

use alloy_primitives::{b256, keccak256, B256};
use n42_h2_consensus::committed_head_marker::{self, Marker, MARKER_FILE};
use n42_h2_consensus::first_commit_file::{self, FirstCommitRecord, FIRST_COMMIT_FILE};
use n42_h2_consensus::protocol::quorum::{ConsensusSigningProfile, VoteCollector};
use n42_h2_consensus::{ValidatorInfo, ValidatorSet, VoteLogWriter};
use n42_h2_node::{ConsensusCheckpoint, ConsensusStore};
use n42_h2_primitives::consensus::{EntryCertificate, H2V4ChainIdentity, QcDomain, QuorumCertificate};
use n42_h2_primitives::BlsSecretKey;

const PROFILE: ConsensusSigningProfile =
    ConsensusSigningProfile::H2V4(H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) });
const COMMITTED: B256 = B256::repeat_byte(0x61);
const CERTIFIED: B256 = B256::repeat_byte(0x62);
const HEIGHT: u64 = 14_744_720;
const VIEW: u64 = 14_744_900;

const FILES: [(&str, B256); 4] = [
    (FIRST_COMMIT_FILE, b256!("0xd77f7c64ec81be75ffef534edcf913151a5a042505fc292ac4a65f8e6c351889")),
    (MARKER_FILE, b256!("0x7e5725901fd9a07e2c43c55b8ae857286425dffa5f960bf62a13d75d40c96d0d")),
    ("vote-log.bin", b256!("0x0a5d3c1838cff0aab8f459facaa3017b47bbac5ac95ba63a224b4a8656bba61b")),
    ("consensus-checkpoint.json", b256!("0xe7fd12a83aa217ec566d71da65f7c6101ab53b2ac62e542d3af166c8845bff95")),
];

fn stored(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/start_files").join(name)
}

/// A QC of `message` by validators 0, 1 and 2 of four.
fn qc(view: u64, block: B256, message: &[u8]) -> QuorumCertificate {
    let keys: Vec<BlsSecretKey> = (0..4u8).map(|i| BlsSecretKey::key_gen(&[0x90 + i; 32]).expect("key")).collect();
    let infos: Vec<ValidatorInfo> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| ValidatorInfo {
            address: alloy_primitives::Address::with_last_byte(i as u8),
            bls_public_key: key.public_key(),
            p2p_peer_id: None,
        })
        .collect();
    let mut collector = VoteCollector::new(view, block, 4);
    for i in 0..3u32 {
        collector.add_vote(i, PROFILE.sign(&keys[i as usize], message)).expect("a vote");
    }
    collector.build_qc_with_profile_message(&ValidatorSet::new(&infos, 1), message, PROFILE).expect("a QC")
}

/// The commit of block [`COMMITTED`] and the lock on its child.
fn certificates() -> (QuorumCertificate, QuorumCertificate) {
    (
        qc(VIEW, COMMITTED, &PROFILE.commit_message(VIEW, COMMITTED, B256::ZERO)),
        qc(VIEW + 1, CERTIFIED, &PROFILE.vote_message(VIEW + 1, CERTIFIED)),
    )
}

fn marker() -> Marker {
    let wire = n42_h2_consensus::wire_bridge::qc_to_wire(&certificates().0).expect("wire");
    Marker { hash: COMMITTED, height: Some(HEIGHT), qc: n42_h2_wire::h2_wire::encode_h2_qc(&wire).expect("encoded") }
}

/// The commit, the lock that the execution layer's rows joined to it, and one
/// that nothing joined yet.
fn first_commit() -> FirstCommitRecord {
    let encoded = |qc: &QuorumCertificate| {
        n42_h2_wire::h2_wire::encode_h2_qc(&n42_h2_consensus::wire_bridge::qc_to_wire(qc).expect("wire")).expect("encoded")
    };
    let (commit, lock) = certificates();
    let later = qc(VIEW + 2, B256::repeat_byte(0x63), &PROFILE.vote_message(VIEW + 2, B256::repeat_byte(0x63)));
    FirstCommitRecord { height: HEIGHT, commit: encoded(&commit), locks: vec![(true, encoded(&lock)), (false, encoded(&later))] }
}

fn checkpoint() -> ConsensusCheckpoint {
    let (commit, _) = certificates();
    ConsensusCheckpoint {
        view: VIEW + 1,
        locked_qc: commit.clone(),
        last_committed_qc: commit,
        consecutive_timeouts: 0,
        last_voted_view: VIEW,
        last_commit_voted_view: VIEW,
    }
}

/// Writes the four files with this version's writers.
fn write_all(dir: &Path) {
    let (_, lock) = certificates();
    let store = ConsensusStore::open(dir).expect("store");
    let log = store.vote_log().expect("vote log");
    log.record_vote(VIEW + 1, &certificates().0).expect("vote");
    log.record_commit_vote(VIEW + 1, &lock).expect("commit vote");
    let entry = EntryCertificate::Qc(lock);
    log.record_view_entry_with_timeouts(VIEW + 2, &entry, QcDomain::Vote, 3).expect("entry");
    store.save(&checkpoint()).expect("checkpoint");
    committed_head_marker::write(&dir.join(MARKER_FILE), &marker()).expect("marker");
    first_commit_file::write(&dir.join(FIRST_COMMIT_FILE), &first_commit()).expect("first commit");
}

#[test]
fn a_start_reads_the_stored_files() {
    let dir = tempfile::tempdir().expect("a dir");
    for (name, sum) in FILES {
        let bytes = std::fs::read(stored(name)).expect("a stored file");
        assert_eq!(keccak256(&bytes), sum, "{name}: the stored file itself was changed");
        std::fs::write(dir.path().join(name), bytes).expect("copied");
    }
    let (commit, lock) = certificates();
    assert_eq!(committed_head_marker::read(&dir.path().join(MARKER_FILE)).expect("readable"), Some(marker()));
    assert_eq!(first_commit_file::read(&dir.path().join(FIRST_COMMIT_FILE)).expect("readable"), Some(first_commit()));

    let store = ConsensusStore::open(dir.path()).expect("store");
    let record = store.vote_log().expect("vote log").read_record().expect("readable");
    assert_eq!((record.last_vote_view, record.last_commit_vote_view), (VIEW + 1, VIEW + 1));
    assert_eq!((record.current_view, record.consecutive_timeouts), (VIEW + 2, 3));
    assert_eq!(record.locked_qc.as_ref(), Some(&lock));
    assert_eq!(record.entry_slots.iter().flatten().count(), 1, "the entry certificate");

    let restored = store.load().expect("readable").expect("a record");
    let expected = ConsensusCheckpoint {
        view: VIEW + 2,
        locked_qc: lock,
        last_committed_qc: commit,
        consecutive_timeouts: 3,
        last_voted_view: VIEW + 1,
        last_commit_voted_view: VIEW + 1,
    };
    assert_eq!(restored, expected);
}

/// What an older version of the upgrade reads: this version writes the same
/// bytes, and zeros behind them up to the vote log's full size, which every
/// version reads as slots without an entry. Whoever changes a format on purpose changes this test, and keeps
/// the one above.
#[test]
fn this_version_writes_the_stored_bytes() {
    let dir = tempfile::tempdir().expect("a dir");
    write_all(dir.path());
    for (name, _) in FILES {
        let (now, mut then) = (std::fs::read(dir.path().join(name)).expect("written"), std::fs::read(stored(name)).expect("stored"));
        if name == "vote-log.bin" {
            then.resize(4096 + 2 * 64 * 1024, 0);
        }
        assert!(now == then, "{name}: {} bytes written, {} stored, first difference at {:?}", now.len(), then.len(),
            now.iter().zip(&then).position(|(a, b)| a != b));
    }
}
