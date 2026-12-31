// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A portable snapshot imported in one streaming pass (CP1,
//! `docs/CP1_CHECKPOINT_START.md` section 4).
//!
//! [`QmdbPortableTree::decode`] holds the whole file and expands it into one
//! entry a slot before [`QmdbPortableTree::verify_and_build`] builds the tree
//! from it; at a long chain's head (~140M slots, a 4-5 GB file) that does not
//! fit. [`import_portable_stream`] reads the stream once, record by record,
//! and writes each slot where the built tree keeps it -- with an entry file,
//! straight into that file -- while it recomputes every leaf, active-bit
//! hash and twig root itself, twig by twig. A full twig keeps only its roots
//! and bits (the node's own layout after a restart, `from_entry_file`), so
//! the import holds one twig's leaf tree, the upper roots, the key index and
//! the entry store's per-slot offsets and bits (what the node holds for the
//! same state anyway), never the file.
//!
//! Every check of [`super::verify_portable_stream`] is made: the magic, chain
//! and genesis, contiguous slots, the value bound, the kind-3 shape, no
//! all-zero leaf in a kind-2 record, the tombstone count, the Blake3 trailer and no trailing bytes, and the
//! recomputed root against the header's. A duplicate live key is refused. On
//! any refusal the entry files written so far are removed, so nothing
//! usable is left behind.

use super::{
    check_dead_twig_run, check_tombstone_leaf, null_level, Hash, PortableFormat, PortableHashingReader,
    QmdbCompatTree, QmdbPortableError, QmdbPortableVerification, Twig, TwigNodes, MAX_PORTABLE_VALUE_SIZE,
    NULL_HASH, PORTABLE_KIND_DEAD, PORTABLE_KIND_DEAD_TWIG, PORTABLE_KIND_LIVE, PORTABLE_KIND_TOMBSTONE, TWIG_SIZE,
};
use crate::entry_store::{Entries, FileEntries};
use crate::hash_leaf;
use std::io::Read;
use std::path::{Path, PathBuf};

/// What one streaming import held at most, for a caller (or a test) to see
/// that it stayed bounded by a twig rather than by the file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PortableStreamStats {
    /// The most twigs that held their 2048-leaf tree at once.
    pub peak_twigs_with_nodes: usize,
    /// The largest record payload buffered at once (a value, at most
    /// `MAX_PORTABLE_VALUE_SIZE`).
    pub peak_record_bytes: usize,
    /// Twigs of the stream, full or partial.
    pub twigs: u64,
    /// Kind-3 records (whole dead twigs).
    pub dead_twigs: u64,
}

/// The tree a streaming import built, with what the stream said and how
/// much it held.
#[derive(Debug)]
pub struct PortableStreamImport {
    pub verification: QmdbPortableVerification,
    pub tree: QmdbCompatTree,
    pub stats: PortableStreamStats,
}

/// The entry files a tree at `path` writes: removed together on a refusal.
fn entry_files(path: &Path) -> [PathBuf; 3] {
    [path.to_path_buf(), crate::entry_store::relocated_path(path), crate::punched::punched_path(path)]
}

/// Removes the entry files at `path` (and their relocated and punched
/// companions); a missing file is not an error.
pub fn remove_entry_files(path: &Path) -> std::io::Result<()> {
    for file in entry_files(path) {
        match std::fs::remove_file(&file) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn io(error: std::io::Error) -> QmdbPortableError {
    QmdbPortableError::Io(format!("entry file: {error}"))
}

/// Imports a portable snapshot (either layout) from `reader` in one pass,
/// building the tree it describes. With `entry_file`, the tree's entries go
/// into a new file at that path as they are read (any file there is
/// truncated) and every full twig keeps only its roots; without one, they go
/// to the heap, as [`QmdbPortableTree::verify_and_build`] keeps them.
/// `on_live` sees every live slot's key and value.
///
/// The returned tree's root is the stream's claimed root, recomputed; the
/// caller compares it, the block and the block hash with the header it
/// trusts. On any error the entry files are removed.
pub fn import_portable_stream<R: Read>(
    reader: R,
    expected_chain_id: u64,
    expected_genesis_hash: &Hash,
    entry_file: Option<&Path>,
    on_live: impl FnMut(&Hash, &[u8]),
) -> Result<PortableStreamImport, QmdbPortableError> {
    let result = import(reader, expected_chain_id, expected_genesis_hash, entry_file, on_live);
    if result.is_err()
        && let Some(path) = entry_file
    {
        // The tree, and with it the file handle, is gone with the error.
        let _ = remove_entry_files(path);
    }
    result
}

fn import<R: Read>(
    reader: R,
    expected_chain_id: u64,
    expected_genesis_hash: &Hash,
    entry_file: Option<&Path>,
    mut on_live: impl FnMut(&Hash, &[u8]),
) -> Result<PortableStreamImport, QmdbPortableError> {
    let mut reader = PortableHashingReader::new(reader);
    let format = PortableFormat::of_magic(&reader.array::<8>()?).ok_or(QmdbPortableError::UnsupportedVersion)?;
    let chain_id = u64::from_le_bytes(reader.array()?);
    if chain_id != expected_chain_id {
        return Err(QmdbPortableError::WrongChainId { expected: expected_chain_id, got: chain_id });
    }
    let genesis_hash: Hash = reader.array()?;
    if genesis_hash != *expected_genesis_hash {
        return Err(QmdbPortableError::WrongGenesisHash);
    }
    let block_number = u64::from_le_bytes(reader.array()?);
    let block_hash: Hash = reader.array()?;
    let claimed_root: Hash = reader.array()?;
    let next_slot = u64::from_le_bytes(reader.array()?);
    let entry_count = u64::from_le_bytes(reader.array()?);
    if entry_count != next_slot {
        return Err(QmdbPortableError::NonPositional { entries: entry_count, next_slot });
    }
    let claimed_tombstones = match format {
        PortableFormat::V1 => 0,
        PortableFormat::V2 => u64::from_le_bytes(reader.array()?),
    };

    let mut tree = QmdbCompatTree::new();
    let file_mode = entry_file.is_some();
    if let Some(path) = entry_file {
        tree.entries = Entries::File(FileEntries::create(path).map_err(io)?);
    }
    let nulls = null_level();
    // The leaf tree a finished twig gave up, for the next one.
    let mut spare: Option<TwigNodes> = None;
    // Whether the current twig holds a slot with only its leaf hash: a full
    // one is then relocated into a group, as `set_entry_file` lays it out.
    let mut twig_hash_only = false;
    let mut stats = PortableStreamStats::default();
    // Twigs holding their leaf tree right now.
    let mut holding = 0_usize;
    let mut live_count = 0_u64;
    let mut tombstones = 0_u64;
    let mut value = Vec::new();
    let mut expected = 0_u64;
    while expected < entry_count {
        let slot = u64::from_le_bytes(reader.array()?);
        if slot != expected {
            return Err(QmdbPortableError::NonContiguousSlotLog { expected, got: slot });
        }
        let kind = reader.array::<1>()?[0];
        let twig_id = (slot / TWIG_SIZE as u64) as usize;
        let local = (slot % TWIG_SIZE as u64) as usize;
        if (format, kind) == (PortableFormat::V2, PORTABLE_KIND_DEAD_TWIG) {
            let count = u64::from(u16::from_le_bytes(reader.array()?));
            let leaf_root: Hash = reader.array()?;
            check_dead_twig_run(slot, count, entry_count)?;
            tombstones += 1;
            if tombstones > claimed_tombstones {
                return Err(QmdbPortableError::TombstoneCount { header: claimed_tombstones, records: tombstones });
            }
            // Placeholders in the log, then (with a file) one root-only
            // group all 2048 slots point at: `set_entry_file`'s layout.
            match &mut tree.entries {
                Entries::File(file) => {
                    for _ in 0..TWIG_SIZE {
                        file.push_hash_only(&NULL_HASH).map_err(io)?;
                    }
                    let group = file.dead_twig_group(twig_id, leaf_root).map_err(io)?;
                    file.append_group(group).map_err(io)?;
                }
                entries @ Entries::Heap(_) => {
                    for _ in 0..TWIG_SIZE {
                        entries.push_hash_only(NULL_HASH).map_err(io)?;
                    }
                }
            }
            tree.twigs.push(Twig::root_only(leaf_root));
            stats.twigs += 1;
            stats.dead_twigs += 1;
            expected += count;
            continue;
        }
        if local == 0 {
            tree.twigs.push(Twig::new_in(&nulls, spare.take()));
            twig_hash_only = false;
            stats.twigs += 1;
            holding += 1;
            stats.peak_twigs_with_nodes = stats.peak_twigs_with_nodes.max(holding);
        }
        match (format, kind) {
            (_, PORTABLE_KIND_DEAD | PORTABLE_KIND_LIVE) => {
                let key: Hash = reader.array()?;
                let value_len = u32::from_le_bytes(reader.array()?) as usize;
                if value_len > MAX_PORTABLE_VALUE_SIZE {
                    return Err(QmdbPortableError::ValueTooLarge { slot, size: value_len });
                }
                reader.fill_vec(&mut value, value_len)?;
                stats.peak_record_bytes = stats.peak_record_bytes.max(value_len);
                tree.twigs[twig_id].set_leaf_unchecked(local, hash_leaf(&key, &value));
                // The entry first: the index confirms keys against the store.
                match &mut tree.entries {
                    Entries::File(file) => file.push(&key, &value).map_err(io)?,
                    entries @ Entries::Heap(_) => entries.push(key, value.clone()).map_err(io)?,
                }
                if kind == PORTABLE_KIND_LIVE {
                    let entries = &tree.entries;
                    let previous = tree
                        .index
                        .insert(key, slot, |s| entries.key(s as usize))
                        .map_err(|e| QmdbPortableError::Io(format!("key index: {e}")))?;
                    if previous.is_some() {
                        // Two live slots of one key: no tree a node built has them.
                        return Err(QmdbPortableError::RootMismatch);
                    }
                    tree.twigs[twig_id].bits[local / 8] |= 1 << (local % 8);
                    live_count += 1;
                    on_live(&key, &value);
                } else {
                    tree.entries.set_active(slot as usize, false);
                }
            }
            (PortableFormat::V2, PORTABLE_KIND_TOMBSTONE) => {
                tombstones += 1;
                if tombstones > claimed_tombstones {
                    return Err(QmdbPortableError::TombstoneCount { header: claimed_tombstones, records: tombstones });
                }
                let leaf: Hash = reader.array()?;
                check_tombstone_leaf(slot, &leaf)?;
                tree.twigs[twig_id].set_leaf_unchecked(local, leaf);
                match &mut tree.entries {
                    Entries::File(file) => file.push_hash_only(&leaf).map_err(io)?,
                    entries @ Entries::Heap(_) => entries.push_hash_only(leaf).map_err(io)?,
                }
                twig_hash_only = true;
            }
            (PortableFormat::V1, flag) => return Err(QmdbPortableError::InvalidActiveFlag { slot, flag }),
            (PortableFormat::V2, kind) => return Err(QmdbPortableError::InvalidRecordKind { slot, kind }),
        }
        expected += 1;
        if local + 1 == TWIG_SIZE {
            spare = finish_full_twig(&mut tree, twig_id, twig_hash_only, file_mode)?;
            holding -= usize::from(spare.is_some());
        }
    }
    // The partial last twig keeps its nodes for the appends.
    if let Some(last) = tree.twigs.last_mut()
        && last.nodes.is_some()
        && !(entry_count as usize).is_multiple_of(TWIG_SIZE)
    {
        last.recompute();
    }
    reader.finish()?;
    if tombstones != claimed_tombstones {
        return Err(QmdbPortableError::TombstoneCount { header: claimed_tombstones, records: tombstones });
    }
    tree.next_slot = entry_count;
    if file_mode {
        tree.evicted_below = (entry_count as usize) / TWIG_SIZE;
        tree.sync_entries().map_err(io)?;
    }
    let root = tree.root();
    if root != claimed_root {
        return Err(QmdbPortableError::RootMismatch);
    }
    Ok(PortableStreamImport {
        verification: QmdbPortableVerification {
            format,
            chain_id,
            genesis_hash,
            block_number,
            block_hash,
            root,
            next_slot,
            live_count,
            tombstones,
        },
        tree,
        stats,
    })
}

/// A full twig's roots from its leaves and bits; with a file, its hash-only
/// slots relocated into a group (checked against the leaf root, as
/// `set_entry_file` checks it) and its leaf tree released, returned for the
/// next twig.
fn finish_full_twig(
    tree: &mut QmdbCompatTree,
    twig_id: usize,
    hash_only: bool,
    file_mode: bool,
) -> Result<Option<TwigNodes>, QmdbPortableError> {
    let twig = &mut tree.twigs[twig_id];
    twig.recompute();
    if !file_mode {
        return Ok(None);
    }
    if hash_only && let Entries::File(file) = &mut tree.entries {
        let base = twig_id * TWIG_SIZE;
        let nodes = twig.nodes.as_ref().ok_or_else(|| QmdbPortableError::Io(format!("twig {twig_id} lost its leaves")))?;
        let group = file.build_group(twig_id, |slot| Some(nodes[TWIG_SIZE + slot - base])).map_err(io)?;
        if super::twig_leaf_root(&group.leaves) != twig.leaf_root {
            return Err(QmdbPortableError::Io(format!(
                "twig {twig_id}'s relocated group does not hash to its leaf root"
            )));
        }
        file.append_group(group).map_err(io)?;
    }
    Ok(twig.nodes.take())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qmdb_compat::{verify_portable_stream, QmdbEntrySnapshot, QmdbPortableTree, QmdbSnapshot};

    const CHAIN_ID: u64 = 1143;
    const GENESIS: Hash = [0x11; 32];

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir()
            .join(format!("n42-portable-stream-{name}-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn key(slot: u64) -> Hash {
        *blake3::hash(&slot.to_le_bytes()).as_bytes()
    }

    /// `twigs` twigs, shaped by `twig % 7`: 0, 3 and 5 wholly dead (kind 3,
    /// leaf root only); 1 partly dead (every third slot a tombstone, every
    /// fifth dead with its payload, kind 0); the rest live. The last twig is
    /// partial, with tombstones in it.
    fn snapshot(twigs: u64) -> QmdbPortableTree {
        let next_slot = twigs * TWIG_SIZE as u64 - 777;
        let mut entries = Vec::with_capacity(next_slot as usize);
        let mut dead_twigs = Vec::new();
        for slot in 0..next_slot {
            let twig = slot / TWIG_SIZE as u64;
            let full = (twig + 1) * TWIG_SIZE as u64 <= next_slot;
            let entry = match twig % 7 {
                0 | 3 | 5 if full => {
                    if slot % TWIG_SIZE as u64 == 0 {
                        dead_twigs.push((twig, key(slot ^ 0xdead)));
                    }
                    QmdbEntrySnapshot { key: NULL_HASH, value: Vec::new(), active: false, leaf_hash: Some(NULL_HASH) }
                }
                1 if slot % 3 == 0 => {
                    QmdbEntrySnapshot { key: NULL_HASH, value: Vec::new(), active: false, leaf_hash: Some(key(!slot)) }
                }
                1 if slot % 5 == 0 => QmdbEntrySnapshot::new(key(slot), vec![2, slot as u8], false),
                _ if !full && slot % 4 == 0 => {
                    QmdbEntrySnapshot { key: NULL_HASH, value: Vec::new(), active: false, leaf_hash: Some(key(!slot)) }
                }
                // An empty account's leaf on some, to be counted by `on_live`.
                _ if slot % 11 == 0 => QmdbEntrySnapshot::new(key(slot), vec![0], true),
                _ => QmdbEntrySnapshot::new(key(slot), vec![1, (slot % 251) as u8, 7], true),
            };
            entries.push(entry);
        }
        let slots = QmdbSnapshot { next_slot, entries, dead_twigs };
        let root = QmdbCompatTree::from_snapshot(&slots).unwrap().root();
        QmdbPortableTree {
            chain_id: CHAIN_ID,
            genesis_hash: GENESIS,
            block_number: 9,
            block_hash: [0x22; 32],
            root,
            slots,
        }
    }

    fn reseal(mut bytes: Vec<u8>) -> Vec<u8> {
        bytes.truncate(bytes.len() - 32);
        let digest = blake3::hash(&bytes);
        bytes.extend_from_slice(digest.as_bytes());
        bytes
    }

    /// A stream of thousands of twigs, wholly and partly dead ones among
    /// them: the streaming import builds the in-memory path's root, live set
    /// and entry files byte for byte, holding one leaf tree at a time; the
    /// file it leaves reopens to the same root.
    #[test]
    fn streaming_import_equals_the_in_memory_path() {
        let portable = snapshot(3000);
        let bytes = portable.encode(PortableFormat::V2).unwrap();
        let verified = verify_portable_stream(bytes.as_slice(), CHAIN_ID, &GENESIS).unwrap();
        assert!(verified.tombstones > 0);

        // The in-memory path, moved into an entry file as `init` did.
        let (_, decoded) = QmdbPortableTree::decode(&bytes).unwrap();
        let mut heap = decoded.verify_and_build(CHAIN_ID, &GENESIS).unwrap();
        let dir = dir("equal");
        let old = dir.join("old.log");
        heap.set_entry_file(&old).unwrap();
        heap.sync_entries().unwrap();

        let new = dir.join("new.log");
        let mut empty_live = 0_u64;
        let import = import_portable_stream(
            std::io::BufReader::new(bytes.as_slice()),
            CHAIN_ID,
            &GENESIS,
            Some(&new),
            |_, value| empty_live += u64::from(value == [0]),
        )
        .unwrap();
        let tree = import.tree;
        assert_eq!(import.verification, verified);
        assert_eq!(tree.root(), portable.root);
        assert_eq!(tree.root(), heap.root());
        assert_eq!(tree.next_slot(), heap.next_slot());
        assert_eq!(tree.len(), heap.len());
        assert_eq!(tree.active_bits(), heap.active_bits());
        assert_eq!(tree.relocated_len(), heap.relocated_len());
        assert!(empty_live > 0);
        assert_eq!(import.stats.twigs, 3000);
        assert_eq!(import.stats.dead_twigs, (0..2999).filter(|t| matches!(t % 7, 0 | 3 | 5)).count() as u64);
        // Bounded: one leaf tree at a time, no record bigger than a value.
        assert_eq!(import.stats.peak_twigs_with_nodes, 1);
        assert!(import.stats.peak_record_bytes <= 3);
        assert_eq!(tree.twigs.iter().filter(|twig| twig.nodes.is_some()).count(), 1, "only the partial twig");
        for slot in 0..tree.next_slot() {
            if tree.slot_active(slot) == Some(true) {
                let entry = tree.entry_at(slot).unwrap();
                assert_eq!(tree.get(&entry.key), heap.get(&entry.key));
                assert_eq!(heap.entry_at(slot).unwrap(), entry);
            }
        }
        for (a, b) in entry_files(&old).iter().zip(entry_files(&new).iter()).take(2) {
            assert_eq!(std::fs::read(a).unwrap(), std::fs::read(b).unwrap(), "{}", b.display());
        }
        let (bits, next_slot) = (tree.active_bits(), tree.next_slot());
        drop(tree);
        let (reopened, kept) = QmdbCompatTree::from_entry_file(&new, next_slot, &bits).unwrap();
        assert_eq!(kept, next_slot);
        assert_eq!(reopened.root(), portable.root);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stop at each step of freeing the replaced records: before it, with the
    /// ranges recorded and not freed, and after it. Every one opens to the same
    /// root and the same live rows, and the partial twig is never freed.
    #[test]
    fn an_import_frees_what_its_groups_replaced_and_a_stop_at_any_step_loses_nothing() {
        let portable = snapshot(30);
        let bytes = portable.encode(PortableFormat::V2).unwrap();
        let dir = dir("superseded");
        let log = dir.join("entries.log");
        let mut tree = import_portable_stream(bytes.as_slice(), CHAIN_ID, &GENESIS, Some(&log), |_, _| {}).unwrap().tree;
        tree.sync_entries().unwrap();
        let (bits, next_slot) = (tree.active_bits(), tree.next_slot());
        let rows = |tree: &QmdbCompatTree| {
            (0..next_slot)
                .filter(|slot| tree.slot_active(*slot) == Some(true))
                .map(|slot| tree.entry_at(slot).unwrap())
                .collect::<Vec<_>>()
        };
        let before = rows(&tree);
        let copy = |name: &str, from: &Path| {
            let to = dir.join(name);
            std::fs::create_dir_all(&to).unwrap();
            for (old, new) in entry_files(from).iter().zip(entry_files(&to.join("entries.log"))) {
                if old.exists() {
                    std::fs::copy(old, new).unwrap();
                }
            }
            to.join("entries.log")
        };
        let untouched = copy("untouched", &log);
        let freed = tree.punch_superseded().unwrap();
        assert!(freed > 0);
        assert_eq!(tree.punch_superseded().unwrap(), 0, "once");
        assert_eq!(rows(&tree), before);
        let recorded = copy("recorded", &untouched);
        std::fs::copy(crate::punched::punched_path(&log), crate::punched::punched_path(&recorded)).unwrap();
        drop(tree);
        for path in [&untouched, &recorded, &log] {
            let (opened, kept) = QmdbCompatTree::from_entry_file(path, next_slot, &bits).unwrap();
            assert_eq!(kept, next_slot);
            assert_eq!(opened.root(), portable.root, "{}", path.display());
            assert_eq!(rows(&opened), before, "{}", path.display());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The heap mode builds what `verify_and_build` builds; v1 streams too.
    #[test]
    fn streaming_import_in_the_heap_and_from_v1() {
        let portable = snapshot(40);
        let bytes = portable.encode(PortableFormat::V2).unwrap();
        let import = import_portable_stream(bytes.as_slice(), CHAIN_ID, &GENESIS, None, |_, _| {}).unwrap();
        assert_eq!(import.tree.root(), portable.root);
        assert_eq!(import.tree.snapshot().entries.len(), portable.slots.entries.len());

        // A v1 stream: a tree with no hash-only slot.
        let mut plain = QmdbCompatTree::new();
        let ops = (0..5000_u64).map(|n| crate::qmdb_compat::QmdbOperation { key: key(n), value: Some(vec![1, n as u8]) });
        let mut ops: Vec<_> = ops.collect();
        ops.sort_unstable_by_key(|op| op.key);
        let root = plain.apply_sorted_ops(ops).unwrap();
        let v1 = QmdbPortableTree { chain_id: CHAIN_ID, genesis_hash: GENESIS, block_number: 1, block_hash: [3; 32], root, slots: plain.snapshot() }
            .encode(PortableFormat::V1)
            .unwrap();
        let dir = dir("v1");
        let import = import_portable_stream(v1.as_slice(), CHAIN_ID, &GENESIS, Some(&dir.join("e.log")), |_, _| {}).unwrap();
        assert_eq!(import.tree.root(), root);
        assert_eq!(import.verification.format, PortableFormat::V1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A bad leaf hash (resealed, so only the root catches it), a bad
    /// trailer, a truncated stream and a wrong tombstone count are refused,
    /// and no entry file is left behind.
    #[test]
    fn a_corrupted_stream_is_refused_and_leaves_nothing() {
        let portable = snapshot(30);
        let bytes = portable.encode(PortableFormat::V2).unwrap();
        // The first tombstone record of twig 1 (every third slot).
        let slot = TWIG_SIZE as u64 + (3 - TWIG_SIZE as u64 % 3) % 3;
        let mut needle = slot.to_le_bytes().to_vec();
        needle.push(PORTABLE_KIND_TOMBSTONE);
        let at = bytes.windows(needle.len()).position(|w| w == needle.as_slice()).unwrap();
        let mut bad_leaf = bytes.clone();
        bad_leaf[at + 9] ^= 1;
        let bad_leaf = reseal(bad_leaf);
        let mut bad_trailer = bytes.clone();
        let last = bad_trailer.len() - 1;
        bad_trailer[last] ^= 1;
        let truncated = bytes[..bytes.len() / 2].to_vec();
        // The header's tombstone count (after the v1 header) lowered by one.
        let mut bad_count = bytes.clone();
        let count_at = 8 + 8 + 32 + 8 + 32 + 32 + 8 + 8;
        let count = u64::from_le_bytes(bad_count[count_at..count_at + 8].try_into().unwrap()) - 1;
        bad_count[count_at..count_at + 8].copy_from_slice(&count.to_le_bytes());
        let bad_count = reseal(bad_count);
        let dir = dir("corrupt");
        let path = dir.join("entries.log");
        for (case, stream, want) in [
            ("leaf", bad_leaf, QmdbPortableError::RootMismatch),
            ("trailer", bad_trailer, QmdbPortableError::ContentHashMismatch),
            ("truncated", truncated, QmdbPortableError::Truncated),
        ] {
            let err = import_portable_stream(stream.as_slice(), CHAIN_ID, &GENESIS, Some(&path), |_, _| {}).unwrap_err();
            assert_eq!(err, want, "{case}");
            for file in entry_files(&path) {
                assert!(!file.exists(), "{case}: {} left behind", file.display());
            }
        }
        let err = import_portable_stream(bad_count.as_slice(), CHAIN_ID, &GENESIS, Some(&path), |_, _| {}).unwrap_err();
        assert!(matches!(err, QmdbPortableError::TombstoneCount { .. }), "{err}");
        assert!(!path.exists());
        let err = import_portable_stream(bytes.as_slice(), CHAIN_ID, &[0; 32], Some(&path), |_, _| {}).unwrap_err();
        assert_eq!(err, QmdbPortableError::WrongGenesisHash);
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `slots` hash-only slots of leaf `key(slot)`, those of `zero` all zero,
    /// behind one live twig: the root is the tree's own.
    fn with_tombstones(slots: u64, zero: &[u64]) -> (Vec<u8>, Hash) {
        let twig = TWIG_SIZE as u64;
        let entries = (0..twig + slots)
            .map(|slot| {
                if slot < twig {
                    return QmdbEntrySnapshot::new(key(slot), vec![1, 7], true);
                }
                let leaf = if zero.contains(&slot) { NULL_HASH } else { key(!slot) };
                QmdbEntrySnapshot { key: NULL_HASH, value: Vec::new(), active: false, leaf_hash: Some(leaf) }
            })
            .collect();
        let slots = QmdbSnapshot { next_slot: twig + slots, entries, dead_twigs: Vec::new() };
        let root = QmdbCompatTree::from_snapshot(&slots).unwrap().root();
        let portable =
            QmdbPortableTree { chain_id: CHAIN_ID, genesis_hash: GENESIS, block_number: 9, block_hash: [0x22; 32], root, slots };
        (portable.encode(PortableFormat::V2).unwrap(), root)
    }

    /// A kind-2 record's leaf hash is never all zero: refused by every reader
    /// at whatever slot it stands, in a stream whose root is its tree's.
    #[test]
    fn a_zero_leaf_in_a_hash_only_record_is_refused_by_every_reader() {
        let twig = TWIG_SIZE as u64;
        let dir = dir("zero-leaf");
        let path = dir.join("entries.log");
        for (zero, first) in [
            (vec![twig], twig),
            (vec![twig + 20], twig + 20),
            (vec![twig + 39], twig + 39),
            ((twig + 30..twig + 40).collect(), twig + 30),
        ] {
            let (bytes, _) = with_tombstones(40, &zero);
            let want = QmdbPortableError::ZeroLeafHash { slot: first };
            assert_eq!(verify_portable_stream(bytes.as_slice(), CHAIN_ID, &GENESIS).unwrap_err(), want);
            assert_eq!(QmdbPortableTree::decode(&bytes).unwrap_err(), want);
            for file in [None, Some(path.as_path())] {
                assert_eq!(import_portable_stream(bytes.as_slice(), CHAIN_ID, &GENESIS, file, |_, _| {}).unwrap_err(), want);
                assert!(!path.exists());
            }
        }
        // The same stream without them passes each.
        let (bytes, root) = with_tombstones(40, &[]);
        assert_eq!(verify_portable_stream(bytes.as_slice(), CHAIN_ID, &GENESIS).unwrap().next_slot, twig + 40);
        QmdbPortableTree::decode(&bytes).unwrap();
        let import = import_portable_stream(bytes.as_slice(), CHAIN_ID, &GENESIS, Some(&path), |_, _| {}).unwrap();
        assert_eq!((import.tree.root(), import.tree.next_slot()), (root, twig + 40));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A last twig that is full and wholly dead is a state like another: one
    /// kind-3 record, and the next append opens the twig after it.
    #[test]
    fn a_full_dead_last_twig_is_imported_at_its_append_position() {
        let twig = TWIG_SIZE as u64;
        let (bytes, root) = with_tombstones(twig, &[]);
        assert_eq!(verify_portable_stream(bytes.as_slice(), CHAIN_ID, &GENESIS).unwrap().next_slot, 2 * twig);
        let dir = dir("dead-last-twig");
        for file in [None, Some(dir.join("entries.log"))] {
            let import = import_portable_stream(bytes.as_slice(), CHAIN_ID, &GENESIS, file.as_deref(), |_, _| {}).unwrap();
            assert_eq!(import.stats.dead_twigs, 1);
            let mut tree = import.tree;
            assert_eq!((tree.root(), tree.next_slot()), (root, 2 * twig));
            tree.set(key(u64::MAX), vec![1]).unwrap();
            assert_eq!(tree.slot_of(&key(u64::MAX)), Some(2 * twig));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Peak memory of a large streamed import, measured in two processes:
///
/// ```text
/// N42_CP1_STREAM_FILE=/data/x.bin N42_CP1_STREAM_TWIGS=10000 \
///   cargo test --release -p n42-twig-core --lib -- --ignored --exact \
///   qmdb_compat::portable_stream::rss::write_large_stream
/// N42_CP1_STREAM_FILE=/data/x.bin cargo test ... rss::import_large_stream --nocapture
/// ```
///
/// The writer streams a v2 file (every third twig whole dead, every third
/// partly dead, the rest live) without holding it; the importer streams it
/// into an entry file beside it and prints the file size and `VmHWM`.
#[cfg(test)]
mod rss {
    use super::*;
    use crate::qmdb_compat::{fold_portable_twig_roots, hash_bits, hash_node, PORTABLE_SNAPSHOT_MAGIC_V2};
    use std::io::{Seek, SeekFrom, Write};

    const CHAIN_ID: u64 = 1143;
    const GENESIS: Hash = [0x11; 32];

    fn path() -> PathBuf {
        PathBuf::from(std::env::var("N42_CP1_STREAM_FILE").expect("N42_CP1_STREAM_FILE"))
    }

    fn key(slot: u64) -> Hash {
        *blake3::hash(&slot.to_le_bytes()).as_bytes()
    }

    #[test]
    #[ignore = "writes a multi-GB file; run by hand"]
    fn write_large_stream() {
        let twigs: u64 = std::env::var("N42_CP1_STREAM_TWIGS").map_or(10_000, |v| v.parse().unwrap());
        let path = path();
        let mut out = std::io::BufWriter::with_capacity(
            8 << 20,
            std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&path).unwrap(),
        );
        let next_slot = twigs * TWIG_SIZE as u64;
        let header_len = 8 + 8 + 32 + 8 + 32 + 32 + 8 + 8 + 8;
        out.write_all(&[0; 8 + 8 + 32 + 8 + 32 + 32 + 8 + 8 + 8]).unwrap();
        let nulls = null_level();
        let mut roots = Vec::new();
        let mut tombstones = 0_u64;
        let value = [1_u8; 40];
        for twig in 0..twigs {
            let base = twig * TWIG_SIZE as u64;
            if twig % 3 == 0 {
                let leaf_root = key(twig ^ 0xdead);
                out.write_all(&base.to_le_bytes()).unwrap();
                out.write_all(&[PORTABLE_KIND_DEAD_TWIG]).unwrap();
                out.write_all(&(TWIG_SIZE as u16).to_le_bytes()).unwrap();
                out.write_all(&leaf_root).unwrap();
                roots.push(hash_node(&leaf_root, &hash_bits(&[0; crate::qmdb_compat::BITS_BYTES])));
                tombstones += 1;
                continue;
            }
            let mut current = Twig::new(&nulls);
            for local in 0..TWIG_SIZE {
                let slot = base + local as u64;
                out.write_all(&slot.to_le_bytes()).unwrap();
                if twig % 3 == 1 && local % 2 == 0 {
                    let leaf = key(!slot);
                    out.write_all(&[PORTABLE_KIND_TOMBSTONE]).unwrap();
                    out.write_all(&leaf).unwrap();
                    current.set_leaf_unchecked(local, leaf);
                    tombstones += 1;
                } else {
                    let key = key(slot);
                    out.write_all(&[PORTABLE_KIND_LIVE]).unwrap();
                    out.write_all(&key).unwrap();
                    out.write_all(&(value.len() as u32).to_le_bytes()).unwrap();
                    out.write_all(&value).unwrap();
                    current.set_leaf_unchecked(local, hash_leaf(&key, &value));
                    current.bits[local / 8] |= 1 << (local % 8);
                }
            }
            current.recompute();
            roots.push(current.root);
        }
        let root = fold_portable_twig_roots(&roots);
        let mut file = out.into_inner().unwrap();
        let mut header = Vec::with_capacity(header_len);
        header.extend_from_slice(PORTABLE_SNAPSHOT_MAGIC_V2);
        header.extend_from_slice(&CHAIN_ID.to_le_bytes());
        header.extend_from_slice(&GENESIS);
        header.extend_from_slice(&7_u64.to_le_bytes());
        header.extend_from_slice(&[0x22; 32]);
        header.extend_from_slice(&root);
        header.extend_from_slice(&next_slot.to_le_bytes());
        header.extend_from_slice(&next_slot.to_le_bytes());
        header.extend_from_slice(&tombstones.to_le_bytes());
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(&header).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut hasher = blake3::Hasher::new();
        std::io::copy(&mut std::io::BufReader::with_capacity(8 << 20, &mut file), &mut hasher).unwrap();
        file.seek(SeekFrom::End(0)).unwrap();
        file.write_all(hasher.finalize().as_bytes()).unwrap();
        file.sync_all().unwrap();
        println!("wrote {} twigs, {next_slot} slots, root {}", twigs, alloy_hex(&root));
    }

    fn alloy_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn vm_hwm_kib() -> u64 {
        status_kib("VmHWM:")
    }

    /// A `/proc/self/status` field in KiB (`RssAnon:` is the heap, `RssFile:`
    /// the mapped entry log's resident pages, which the kernel can reclaim).
    fn status_kib(field: &str) -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        status
            .lines()
            .find_map(|line| line.strip_prefix(field))
            .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
            .unwrap_or(0)
    }

    #[test]
    #[ignore = "reads the file write_large_stream wrote; run by hand"]
    fn import_large_stream() {
        let path = path();
        let size = std::fs::metadata(&path).unwrap().len();
        let entries = path.with_extension("entries.log");
        let before = vm_hwm_kib();
        let started = std::time::Instant::now();
        let reader = std::io::BufReader::with_capacity(8 << 20, std::fs::File::open(&path).unwrap());
        let import = import_portable_stream(reader, CHAIN_ID, &GENESIS, Some(&entries), |_, _| {}).unwrap();
        let elapsed = started.elapsed();
        let after = vm_hwm_kib();
        let (anon, file) = (status_kib("RssAnon:"), status_kib("RssFile:"));
        println!(
            "file {} MiB, {} slots, {} live, {} twigs: {:.1}s; VmHWM {} MiB before, {} MiB after (now RssAnon {} MiB, RssFile {} MiB); index {} MiB; stats {:?}",
            size >> 20,
            import.verification.next_slot,
            import.verification.live_count,
            import.stats.twigs,
            elapsed.as_secs_f64(),
            before >> 10,
            after >> 10,
            anon >> 10,
            file >> 10,
            import.tree.index_bytes() >> 20,
            import.stats,
        );
        drop(import);
        let _ = remove_entry_files(&entries);
    }
}
