// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! CP1 reader vectors (`docs/CP1_CHECKPOINT_START.md` section 5):
//! small FMT_03_TOMBSTONE (`N42QMDB\x03`) snapshots written by this crate's
//! canonical encoder, with their roots, so another client's reader can be
//! checked byte for byte. Files live in `testdata/cp1/`; the manifest
//! `cp1_fmt03_vectors.json` names each file's SHA-256, root, slot count, live
//! count and record counts.
//!
//! Regenerate with `N42_REGEN_CP1_VECTORS=1 cargo test -p n42-twig-core
//! regenerate_cp1_vectors -- --ignored`.

use super::portable_v2::fixture::{portable, tag, CHAIN_ID};
use super::{
    verify_portable_stream, Hash, PortableFormat, QmdbCompatTree, QmdbOperation, QmdbPortableTree, TWIG_SIZE,
    PORTABLE_KIND_DEAD_TWIG, PORTABLE_KIND_LIVE, PORTABLE_KIND_TOMBSTONE,
};
use sha2::{Digest, Sha256};

/// The header of a FMT_03_TOMBSTONE stream: v1's 136 bytes plus `tombstones u64`.
const HEADER: usize = 8 + 8 + 32 + 8 + 32 + 32 + 8 + 8 + 8;
const MANIFEST: &str = "cp1_fmt03_vectors.json";

fn key(n: u64) -> Hash {
    let mut key = [0xcd; 32];
    key[..8].copy_from_slice(&n.to_be_bytes());
    key
}

/// Operations on keys `keys`, sorted: `version` 0 deletes, any other writes
/// `[version, n % 251]`.
fn ops(keys: impl IntoIterator<Item = u64>, version: u8) -> Vec<QmdbOperation> {
    let mut ops: Vec<_> = keys
        .into_iter()
        .map(|n| QmdbOperation { key: key(n), value: (version != 0).then(|| vec![version, (n % 251) as u8]) })
        .collect();
    ops.sort_unstable_by_key(|op| op.key);
    ops
}

/// One vector: its name, what it shows, and its two blocks.
struct Case {
    name: &'static str,
    about: &'static str,
    blocks: fn() -> [Vec<QmdbOperation>; 2],
}

const CASES: [Case; 4] = [
    Case {
        name: "cp1_fmt03_hollow_twig.n42qmdb",
        about: "keys 0..2100, then 0..2048 deleted: twig 0 is full and wholly dead (one kind-3 record at slot 0), twig 1 open with 52 live slots",
        blocks: || [ops(0..2100, 1), ops(0..2048, 0)],
    },
    Case {
        name: "cp1_fmt03_tombstones_across_boundary.n42qmdb",
        about: "keys 0..4000, then 2000..2100 rewritten: tombstones on slots 2000..2099 straddle the twig 0/1 boundary, the rewrites append 4000..4099 into twig 1 and the open twig 2",
        blocks: || [ops(0..4000, 1), ops(2000..2100, 2)],
    },
    Case {
        name: "cp1_fmt03_open_twig.n42qmdb",
        about: "keys 0..300, then 0..50 rewritten and 100..110 deleted: one open twig of 350 slots with tombstones on 0..49 and 100..109",
        blocks: || {
            let mut second = ops(0..50, 2);
            second.extend(ops(100..110, 0));
            second.sort_unstable_by_key(|op| op.key);
            [ops(0..300, 1), second]
        },
    },
    Case {
        name: "cp1_fmt03_open_twig_all_dead.n42qmdb",
        about: "keys 0..10, then all deleted: an open twig with no live slot is 10 tombstones, never a kind-3 record (kind 3 needs a full twig)",
        blocks: || [ops(0..10, 1), ops(0..10, 0)],
    },
];

fn dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/cp1")
}

/// The case's tree, encoded by the canonical writer.
fn encode(case: &Case) -> (Vec<u8>, QmdbPortableTree) {
    let mut tree = QmdbCompatTree::new();
    let mut root = [0; 32];
    for block in (case.blocks)() {
        root = tree.apply_sorted_ops(block).unwrap();
    }
    let snapshot = portable(tree.snapshot(), root);
    (snapshot.encode(PortableFormat::V2).unwrap(), snapshot)
}

/// Record counts by kind, walking the stream (`[slot u64][kind u8]...`).
fn kinds(bytes: &[u8]) -> [u64; 4] {
    let mut counts = [0u64; 4];
    let mut at = HEADER;
    let end = bytes.len() - 32;
    while at < end {
        let kind = bytes[at + 8];
        at += 9;
        at += match kind {
            PORTABLE_KIND_LIVE => {
                let len = u32::from_le_bytes(bytes[at + 32..at + 36].try_into().unwrap()) as usize;
                36 + len
            }
            PORTABLE_KIND_TOMBSTONE => 32,
            PORTABLE_KIND_DEAD_TWIG => 2 + 32,
            other => panic!("kind {other} in a canonical stream"),
        };
        counts[kind as usize] += 1;
    }
    assert_eq!(at, end, "records end at the trailer");
    counts
}

fn manifest_entry(case: &Case, bytes: &[u8]) -> serde_json::Value {
    let verified = verify_portable_stream(bytes, CHAIN_ID, &tag(0x11)).unwrap();
    let counts = kinds(bytes);
    serde_json::json!({
        "file": case.name,
        "about": case.about,
        "sha256": hex::encode(Sha256::digest(bytes)),
        "bytes": bytes.len(),
        "chainId": verified.chain_id,
        "genesisHash": format!("0x{}", hex::encode(verified.genesis_hash)),
        "blockNumber": verified.block_number,
        "blockHash": format!("0x{}", hex::encode(verified.block_hash)),
        "root": format!("0x{}", hex::encode(verified.root)),
        "nextSlot": verified.next_slot,
        "live": verified.live_count,
        "tombstonesHeader": verified.tombstones,
        "records": { "live": counts[1], "tombstone": counts[2], "deadTwig": counts[3] },
    })
}

fn manifest() -> serde_json::Value {
    let vectors: Vec<_> = CASES.iter().map(|case| manifest_entry(case, &encode(case).0)).collect();
    serde_json::json!({
        "format": "FMT_03_TOMBSTONE (N42QMDB\\x03)",
        "spec": "n42-rs docs/QMDB_COMPACTION_DESIGN.md section 6; docs/CP1_CHECKPOINT_START.md section 5",
        "twigSize": TWIG_SIZE,
        "keyDerivation": "key(i) = BE64(i) || 0xcd x 24 (32 bytes)",
        "valueDerivation": "value(i) = [gen, i mod 251] (2 bytes): gen 1 for a key's first write, 2 for a rewrite; a delete carries no value",
        "application": "each vector applies two blocks to an empty tree, each block one batch of its operations sorted by key; the stream is the tree after the second block",
        "vectors": vectors,
    })
}

/// Writes the vectors and their manifest.
#[test]
#[ignore = "writes testdata; run by hand to regenerate"]
fn regenerate_cp1_vectors() {
    if std::env::var_os("N42_REGEN_CP1_VECTORS").is_none() {
        return;
    }
    let dir = dir();
    std::fs::create_dir_all(&dir).unwrap();
    for case in &CASES {
        std::fs::write(dir.join(case.name), encode(case).0).unwrap();
    }
    let text = serde_json::to_string_pretty(&manifest()).unwrap();
    std::fs::write(dir.join(MANIFEST), format!("{text}\n")).unwrap();
}

/// The committed vectors are what the canonical encoder writes, match their
/// manifest, verify to its root by the streaming verifier and by a full
/// decode and rebuild, and re-encode byte for byte.
#[test]
fn the_cp1_vectors_match_the_encoder_and_their_manifest() {
    let dir = dir();
    let committed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join(MANIFEST)).unwrap()).unwrap();
    assert_eq!(committed, manifest(), "the manifest is not what the encoder gives");
    for case in &CASES {
        let bytes = std::fs::read(dir.join(case.name)).unwrap();
        let (encoded, tree) = encode(case);
        assert_eq!(bytes, encoded, "{} is not what the encoder writes", case.name);
        let verified = verify_portable_stream(bytes.as_slice(), CHAIN_ID, &tag(0x11)).unwrap();
        assert_eq!(verified.root, tree.root, "{}", case.name);
        let (format, decoded) = QmdbPortableTree::decode(&bytes).unwrap();
        assert_eq!(format, PortableFormat::V2);
        let rebuilt = decoded.clone().verify_and_build(CHAIN_ID, &tag(0x11)).unwrap();
        assert_eq!(rebuilt.root(), tree.root, "{} rebuilt", case.name);
        assert_eq!(decoded.encode(PortableFormat::V2).unwrap(), bytes, "{} re-encoded", case.name);
    }
    // The shapes each vector exists for.
    let hollow = std::fs::read(dir.join(CASES[0].name)).unwrap();
    assert_eq!(&hollow[HEADER..HEADER + 9], &[0, 0, 0, 0, 0, 0, 0, 0, PORTABLE_KIND_DEAD_TWIG], "slot 0 is a kind-3 record");
    assert_eq!(kinds(&hollow), [0, 52, 0, 1]);
    let boundary = kinds(&std::fs::read(dir.join(CASES[1].name)).unwrap());
    assert_eq!((boundary[2], boundary[3]), (100, 0));
    let open = kinds(&std::fs::read(dir.join(CASES[2].name)).unwrap());
    assert_eq!(open, [0, 290, 60, 0]);
    let all_dead = kinds(&std::fs::read(dir.join(CASES[3].name)).unwrap());
    assert_eq!(all_dead, [0, 0, 10, 0]);
}
