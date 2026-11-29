// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Offline replay of one block's QMDB root from a stopped node's `qmdb`
//! directory: rebuilds the tree at the block's parent from `forest.ckpt`,
//! the `forest.log` deltas up to the parent and `entries.log`, recovers the
//! block's leaf operations from its own delta (the keys it appended or
//! retired, valued as the tree at the block holds them), and re-applies them
//! through the forest's compute + insert path and the tree's two apply paths, `runs`
//! times each, printing every root.
//!
//! Usage: `replay_block_root <qmdb dir (a COPY)> <block number> [runs]`.
//! The forest path opens a reflink copy of `entries.log` per run (it
//! truncates the file to the checkpoint); the source directory is only read.

#![allow(missing_docs, clippy::print_stdout)]

use std::path::{Path, PathBuf};

use alloy_primitives::{keccak256, B256};
use n42_qmdb_state::{ForestCheckpoint, ForestDelta, QmdbForest};
use n42_twig_core::qmdb_compat::{LeafHashes, QmdbCompatTree, QmdbOperation};
use n42_twig_core::qmdb_ops::QmdbOps;

/// CRC-32 (IEEE), the delta log's frame checksum.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// Every delta in `forest.log`, in file order (the node's framing: u64
/// length, the payload's CRC-32 little-endian, bincode `ForestDelta`).
fn deltas(dir: &Path) -> Vec<ForestDelta> {
    let bytes = std::fs::read(dir.join("forest.log")).unwrap_or_default();
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 12 <= bytes.len() {
        let len = u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8")) as usize;
        let start = at + 12;
        let Some(payload) = bytes.get(start..start + len) else { break };
        if crc32(payload).to_le_bytes() != bytes[at + 8..start] {
            break;
        }
        out.push(bincode::deserialize(payload).expect("delta decodes"));
        at = start + len;
    }
    out
}

/// The checkpoint moved forward through every delta up to `number`.
#[allow(clippy::suspicious_operation_groupings)] // the comparison is intentional
fn checkpoint_at(dir: &Path, all: &[ForestDelta], number: u64) -> ForestCheckpoint {
    let mut ckpt: ForestCheckpoint =
        bincode::deserialize(&std::fs::read(dir.join("forest.ckpt")).expect("ckpt")).expect("ckpt decodes");
    for delta in all {
        if delta.head_number > number {
            break;
        }
        if delta.base_next_slot != ckpt.next_slot && delta.head_number <= ckpt.head_number {
            continue;
        }
        ckpt.apply_delta(delta).expect("delta applies");
    }
    assert_eq!(ckpt.head_number, number, "the log does not reach block {number}");
    ckpt
}

/// The trace line's digest of a block's operations (`forest.rs` `ops_digest`).
fn ops_digest(ops: &QmdbOps) -> B256 {
    let mut bytes = Vec::new();
    for (key, value) in ops.iter() {
        bytes.extend_from_slice(key);
        match value {
            Some(value) => {
                bytes.push(1);
                bytes.extend_from_slice(&(value.len() as u32).to_le_bytes());
                bytes.extend_from_slice(value);
            }
            None => bytes.push(0),
        }
    }
    keccak256(bytes)
}

fn reflink(from: &Path, to: &Path) {
    let status = std::process::Command::new("cp")
        .arg("--reflink=always")
        .arg(from)
        .arg(to)
        .status()
        .expect("cp runs");
    assert!(status.success(), "reflink copy of {} failed", from.display());
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = PathBuf::from(&args[1]);
    let number: u64 = args[2].parse().expect("block number");
    let runs: usize = args.get(3).and_then(|v| v.parse().ok()).unwrap_or(10);
    let cpu = std::fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|s| s.rsplit(')').next().and_then(|t| t.split_whitespace().nth(36).map(str::to_owned)))
        .unwrap_or_default();

    let all = deltas(&dir);
    let parent = checkpoint_at(&dir, &all, number - 1);
    let block = checkpoint_at(&dir, &all, number);
    let delta = all.iter().rev().find(|d| d.head_number == number).expect("the block's delta");
    let entries = dir.join("entries.log");
    let (tree_parent, _) =
        QmdbCompatTree::from_entry_file_readonly(&entries, parent.next_slot, &parent.active).expect("parent tree");
    let (tree_block, _) =
        QmdbCompatTree::from_entry_file_readonly(&entries, block.next_slot, &block.active).expect("block tree");
    let parent_root = B256::from(tree_parent.root());
    let block_root = B256::from(tree_block.root());
    println!("cpu={cpu} parent={} parent_root={parent_root} restored_block_root={block_root}", parent.head_number);

    // The keys the block wrote (its appended slots) or retired (slots it
    // deactivated), valued as the tree at the block holds them.
    let mut keys: Vec<[u8; 32]> = Vec::new();
    for slot in delta.base_next_slot..delta.next_slot {
        keys.push(tree_block.entry_at(slot).expect("appended slot").key);
    }
    for (slot, active) in &delta.changed {
        if !*active && *slot < delta.base_next_slot {
            keys.push(tree_parent.entry_at(*slot).expect("retired slot").key);
        }
    }
    keys.sort_unstable();
    keys.dedup();
    let ops: Vec<QmdbOperation> = keys
        .into_iter()
        .map(|key| QmdbOperation { key, value: tree_block.get(&key).map(<[u8]>::to_vec) })
        .collect();
    let ops = QmdbOps::from(ops);
    println!("ops={} ops_digest={}", ops.len(), ops_digest(&ops));
    drop(tree_block);

    let scratch = dir.join("replay-scratch");
    std::fs::create_dir_all(&scratch).expect("scratch dir");
    for run in 0..runs {
        // The tree's plain apply path.
        let (mut tree, _) =
            QmdbCompatTree::from_entry_file_readonly(&entries, parent.next_slot, &parent.active).expect("tree");
        let (plain, _, _) = tree.apply_ops_recorded_phased(&ops).expect("apply");
        let plain = B256::from(plain);
        // The leaf-hash path (a leased root computation's).
        let (mut tree, _) =
            QmdbCompatTree::from_entry_file_readonly(&entries, parent.next_slot, &parent.active).expect("tree");
        let leaves = LeafHashes::of(&ops);
        let (leafed, _, _) = tree.apply_ops_recorded_phased_with(&ops, Some(&leaves)).expect("apply");
        let leafed = B256::from(leafed);
        // The forest's compute + insert path, on a copy of the entry file.
        let copy = scratch.join(format!("entries-{run}.log"));
        let _ = std::fs::remove_file(&copy);
        reflink(&entries, &copy);
        let mut forest = QmdbForest::from_entry_file(&parent, &copy).expect("forest");
        let prepared = forest.compute_operations(parent.head_hash, ops.clone()).expect("compute");
        let forest_root = prepared.root;
        forest.insert(delta.head_hash, number, prepared).expect("insert");
        drop(forest);
        let _ = std::fs::remove_file(&copy);
        println!(
            "run={run} cpu={cpu} forest={forest_root} plain={plain} leafhash={leafed} match={}",
            forest_root == block_root && plain == block_root && leafed == block_root
        );
    }
}
