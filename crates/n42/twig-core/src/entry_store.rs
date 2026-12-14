// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Where a QMDB tree keeps its entries: in the heap, or in an append-only
//! file with only an offset and an active bit per slot in memory.
//!
//! `docs/QMDB_ENTRY_LOG.md` is the design. The tree needs an entry's bytes
//! for the undo record of the slots a block retires, for the delta and the
//! checkpoint (sequential reads), for proofs, and for the mismatch check of a
//! revival; nothing on the hot path needs them in memory. In the heap an
//! entry is ~160 B (the struct and a heap `Vec<u8>` for the value); in the
//! file it is 8 B of offset and a bit, and the page cache -- evictable, which
//! the heap is not -- holds whatever is read often.
//!
//! # The relocated file
//!
//! `docs/QMDB_COMPACTION_DESIGN.md` (stage 2) adds a second append-only file
//! beside `entries.log`, `entries.relocated` (the main file's name with the
//! extension `relocated`), which receives compacted twigs: a twig's 2048
//! slots rewritten as one group, in slot order, keeping slot numbers -- so
//! no leaf, twig root, proof or root changes. A group is
//!
//! ```text
//! [0x01][slot u64][key 32][len u32][value]   a live slot, the main file's payload
//! [0x02][slot u64][leaf_hash 32]             a dead slot: its leaf hash only
//! [0x03][twig u64][crc32 u32]                the trailer
//! ```
//!
//! with every integer little endian and the CRC-32 (IEEE, `crc32fast`) taken
//! over every byte of the group before the CRC itself, the trailer's tag and
//! twig included. A slot's offset has bit 63 set when it points into the
//! relocated file. A read view names a relocated live record by the offset
//! of its key with bit 39 set (`crate::entry_view`), and is told when a
//! compaction moves the keys it holds.

use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{self, Seek, Write},
    path::{Path, PathBuf},
};

use crate::{
    Hash, NULL_HASH, TWIG_SIZE,
    prefault::OFFSET_SEGMENT_SLOTS,
    entry_view::{RELOCATED_LOCATION, VIEW_MAP_BYTES},
    hash_leaf,
    offsets::{Offsets, OffsetsReader},
};

/// Fault injection for the entry file's appends (feature `failpoints`, for
/// tests of callers that must survive a failed write): an armed path's next
/// batch append copies its first `keep` records and then fails as a failed
/// seal does, leaving the store part way into the batch. A single append
/// (`QmdbCompatTree::set`) fails outright, whatever `keep` is.
#[cfg(feature = "failpoints")]
pub mod failpoints {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static ARMED: Mutex<Vec<(PathBuf, usize)>> = Mutex::new(Vec::new());

    /// Arms the entry file at `path`: its next batch append keeps `keep`
    /// records and fails.
    pub fn fail_next_append(path: &Path, keep: usize) {
        ARMED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((path.to_path_buf(), keep));
    }

    static ARMED_TRUNCATE: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    /// Arms the entry file at `path`: its next truncation (an undo that
    /// takes appended slots off) fails before it cuts anything.
    pub fn fail_next_truncate(path: &Path) {
        ARMED_TRUNCATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(path.to_path_buf());
    }

    /// Disarms the truncation failure armed for `path`; whether there was one.
    pub(crate) fn take_truncate(path: &Path) -> bool {
        let mut armed = ARMED_TRUNCATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(at) = armed.iter().position(|armed| armed == path) else {
            return false;
        };
        armed.swap_remove(at);
        true
    }

    /// Disarms and returns the failure armed for `path`, if any.
    pub(crate) fn take(path: &Path) -> Option<usize> {
        let mut armed = ARMED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let at = armed.iter().position(|(armed, _)| armed == path)?;
        Some(armed.swap_remove(at).1)
    }

    /// The error an armed append fails with.
    pub(crate) fn injected() -> std::io::Error {
        std::io::Error::other("injected entry-file seal failure (failpoints)")
    }
}

/// One entry, as the heap store keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    /// The key; for a hash-only slot, its leaf hash.
    pub(crate) key: Hash,
    pub(crate) value: Vec<u8>,
    pub(crate) active: bool,
    /// A dead slot whose payload was dropped by a compaction: `key` holds
    /// its leaf hash and `value` is empty. Only a heap tree rebuilt from the
    /// snapshot of a compacted file tree has one.
    pub(crate) hash_only: bool,
}

/// What a slot holds, read out of either store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlotContent {
    /// The entry's key and value bytes: every live slot, and every dead
    /// slot outside a compacted twig.
    Payload {
        /// The entry's key.
        key: Hash,
        /// Its value bytes.
        value: Vec<u8>,
    },
    /// A dead slot of a compacted twig: only its leaf hash is kept
    /// (`docs/QMDB_COMPACTION_DESIGN.md` 3.2).
    HashOnly {
        /// `hash_leaf(key, value)` of the entry the slot held.
        leaf_hash: Hash,
    },
}

/// A slot's content, read out of either store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotEntry {
    /// The payload, or only the leaf hash.
    pub content: SlotContent,
    /// Whether the slot is live (never for a hash-only slot).
    pub active: bool,
}

impl SlotEntry {
    /// The slot's leaf hash, computed from the payload or stored.
    pub fn leaf_hash(&self) -> Hash {
        match &self.content {
            SlotContent::Payload { key, value } => hash_leaf(key, value),
            SlotContent::HashOnly { leaf_hash } => *leaf_hash,
        }
    }
}

/// A slot's content borrowed from either store.
#[derive(Clone, Copy, Debug)]
pub(crate) enum SlotRef<'a> {
    /// The key and the value.
    Payload(&'a Hash, &'a [u8]),
    /// A dead slot of a compacted twig: its leaf hash.
    HashOnly(&'a Hash),
}

impl SlotRef<'_> {
    /// The slot's leaf hash.
    pub(crate) fn leaf_hash(self) -> Hash {
        match self {
            Self::Payload(key, value) => hash_leaf(key, value),
            Self::HashOnly(hash) => *hash,
        }
    }
}

/// Bit 63 of an offset: the record is in `entries.relocated`.
const RELOCATED_BIT: u64 = 1 << 63;
/// The tags of a relocated group's records (module doc).
const TAG_LIVE: u8 = 0x01;
const TAG_DEAD: u8 = 0x02;
const TAG_END: u8 = 0x03;
/// A whole dead twig kept only as its leaf root: one record, `[tag][first
/// slot u64][leaf_root 32]`, which every slot of the twig points at, then
/// the trailer. Written for a twig imported from a kind-3 record of the
/// tombstone portable snapshot (`docs/QMDB_COMPACTION_DESIGN.md` section 6):
/// its 2048 leaf hashes were never known here.
const TAG_ROOT: u8 = 0x04;
/// What a slot of a root-only twig reads as: hash-only, with a placeholder
/// hash. The twig's leaf root is the commitment; nothing hashes its slots.
static ROOT_ONLY_SLOT: Hash = [0; 32];
/// A relocated record's tag and slot, before the payload or the hash.
const RELOCATED_HEAD: usize = 1 + 8;
/// A dead record: tag, slot, leaf hash.
const DEAD_RECORD: usize = RELOCATED_HEAD + 32;
/// A group's trailer: tag, twig, CRC.
const TRAILER: usize = 1 + 8 + 4;

/// The relocated file beside the main file at `main`: `entries.relocated`
/// for `entries.log`.
pub(crate) fn relocated_path(main: &Path) -> PathBuf {
    main.with_extension("relocated")
}

/// Why an operation on the relocated twigs was refused.
fn refused(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// The record layout in the file: the key, the value's length, the value.
const KEY_LEN: usize = 32;
const LEN_LEN: usize = 4;
/// A main-file record's bytes before its value: the key and the length.
#[cfg(feature = "rayon")]
pub(crate) const RECORD_HEAD: usize = KEY_LEN + LEN_LEN;
/// The length field of a hash-only record in `entries.log`: the key field
/// holds the slot's leaf hash and no value follows. Written for a dead slot
/// imported from a portable tombstone (kind 2) outside a full twig, which a
/// relocated group cannot hold yet (a gov5 node reclaims dead rows in its
/// active twig too). No value reaches 4 GiB, so the length is free.
const HASH_ONLY_LEN: u32 = u32::MAX;

/// The bytes a `[key 32][len u32][value]` record at the start of `bytes`
/// takes, a hash-only one included.
fn main_record_len(bytes: &[u8]) -> usize {
    let len = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
    KEY_LEN + LEN_LEN + if len == HASH_ONLY_LEN { 0 } else { len as usize }
}
/// The file is mapped in chunks of about this many bytes, each sealed and
/// mapped once, with its page tables populated at that moment, so a read
/// never takes a page fault afterwards: 133,000 random reads a block on a
/// mapping that was just re-established cost 50-80 ms of minor faults
/// (loop123 E1, the follower's root phase 100-135 ms against ~56). Bytes
/// past the last sealed chunk are read from a tail buffer.
#[cfg(not(test))]
const CHUNK_BYTES: usize = 256 << 20;
/// Small in the unit tests, so a few blocks cross several seals.
#[cfg(test)]
const CHUNK_BYTES: usize = 1 << 20;

/// Chunks sealed since the process started, and the microseconds their
/// sealing took (the tail's write, the mapping), for a caller that wants
/// to say how much of a QMDB root a seal was ([`seal_stats`]). The tree
/// that seals is under its owner's lock, so a difference across one root
/// is that root's.
static SEALS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static SEAL_US: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many entry-file chunks have been sealed in this process, and the
/// microseconds the seals took in all.
pub fn seal_stats() -> (u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    (SEALS.load(Relaxed), SEAL_US.load(Relaxed))
}

/// Where a tree's entries live, as [`EntryStoreStats`] reports it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EntryStoreMode {
    /// Every entry in the heap (`N42_QMDB_ENTRY_FILE` off).
    #[default]
    Heap,
    /// Entries in the append-only entry file.
    File,
}

/// The entry store's size, read from a few counters and the key index's length
/// (`docs/QMDB_COMPACTION_DESIGN.md` 3.7): what grows with the append
/// history (`total_slots`, `file_bytes`, `offsets_bytes`) against what grows
/// with the live state (`live_slots`, `index_bytes`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EntryStoreStats {
    /// Where the entries live.
    pub mode: EntryStoreMode,
    /// Slots ever appended and not cut by an undo.
    pub total_slots: u64,
    /// Slots still active: the key index's length, in both modes. The index
    /// names every active slot exactly once at rest -- an open builds it from
    /// the active bits and refuses a duplicate active key, and every apply,
    /// delete and undo retires or revives a slot together with its index
    /// entry under the same `&mut` -- so this is O(1), where a popcount of
    /// the file's active bits is linear in `total_slots` (128 MB at a billion
    /// slots, under the forest lock every sample). The tests check it
    /// against a count of the active slots.
    pub live_slots: u64,
    /// In the file, the bytes of the file that belong to slots (its length,
    /// less a torn tail); in the heap, the entry vector's own bytes, without
    /// the values' allocations.
    pub file_bytes: u64,
    /// The offsets' segments, 8 MiB each; 0 in the heap.
    pub offsets_bytes: u64,
    /// The key index's tables ([`crate::qmdb_compat::QmdbCompatTree::index_bytes`]).
    pub index_bytes: u64,
    /// Sealed mappings of the file; 0 in the heap.
    pub chunks: u64,
    /// Bytes of `entries.relocated` that belong to complete groups (the
    /// compacted twigs, `docs/QMDB_COMPACTION_DESIGN.md` 3.7); 0 in the heap.
    pub relocated_bytes: u64,
    /// Bytes of both files punched (stage 3, `entries.punched`): freed on
    /// disk, still counted in the files' lengths.
    pub punched_bytes: u64,
}

impl EntryStoreStats {
    /// Entry bytes per live slot, `(file_bytes + relocated_bytes -
    /// punched_bytes) / max(live_slots, 1)`: what the files hold on disk per
    /// live slot, the growth compaction bounds.
    pub fn bytes_per_live_slot(&self) -> u64 {
        (self.file_bytes + self.relocated_bytes).saturating_sub(self.punched_bytes) / self.live_slots.max(1)
    }
}

/// One sealed mapping of `[start, start + len)` of the file. A chunk sealed
/// at open is populated there; one sealed while the tree grows is populated
/// on a thread of its own ([`populate_off_lock`]), which holds the mapping
/// until it is done.
struct Chunk {
    start: u64,
    map: std::sync::Arc<memmap2::Mmap>,
}

/// Faults a freshly sealed chunk's page tables in (`MADV_POPULATE_READ`) on a
/// thread of its own, instead of with `MAP_POPULATE` in the `mmap` call.
///
/// The seal happens inside a block's apply -- the append that fills the
/// chunk -- under the lock the tree lives behind, so a populate there (65,536
/// pages, each read from the disk if the page cache has let it go since it
/// was written, as it does under the heaps' reclaim) held that block's QMDB
/// root, and every root behind it, for hundreds of milliseconds every ~13
/// blocks (defect 24, loop294). Reads of the chunk before the thread
/// is done take a fault of their own, as they would without the populate.
/// Without the thread (it cannot be spawned, or not on Linux) the chunk is
/// faulted in lazily.
fn populate_off_lock(map: &std::sync::Arc<memmap2::Mmap>) {
    #[cfg(target_os = "linux")]
    {
        let map = std::sync::Arc::clone(map);
        let _ = std::thread::Builder::new().name("n42-qmdb-populate".into()).spawn(move || {
            n42_core_layout::background_thread();
            // A failure (an old kernel, a file cut under the mapping) leaves
            // the pages to fault on first read.
            let _ = map.advise(memmap2::Advice::PopulateRead);
        });
    }
    #[cfg(not(target_os = "linux"))]
    let _ = map;
}

/// One append-only file of the entry store, mapped for reads: the sealed
/// chunks, the tail buffer the next flush writes, and the populate
/// bookkeeping. `entries.log` is one; `entries.relocated`, the compacted
/// twigs (`docs/QMDB_COMPACTION_DESIGN.md` 3.1), is the other.
struct LogFile {
    path: PathBuf,
    file: File,
    /// Sealed chunks in file order; `chunks[i].start` ascending.
    chunks: Vec<Chunk>,
    /// Bytes of the file the sealed chunks cover.
    sealed_len: u64,
    /// The file's content from `sealed_len` on. Its first `written` bytes
    /// are on disk; the rest are written in one call by `flush`, so an
    /// append is a memory copy and not a write syscall (147,000 of those a
    /// block were the file store's root phase, loop125).
    tail: Vec<u8>,
    /// How many bytes of `tail` the file already holds, or has handed to
    /// an off-lock writer ([`Self::take_unwritten`]) that has not failed.
    written: usize,
    /// Off-lock writes of `tail` bytes not yet landed
    /// (`N42_QMDB_ENTRY_FLUSH_OFFLOCK`): every operation that writes the
    /// file in place, or moves, shortens, reuses or frees the tail buffer
    /// they read from, waits for them first ([`Self::settle_in_flight`]).
    in_flight: std::sync::Arc<InFlight>,
    /// The tail buffer's address when `populated` was last set, and how
    /// many of its bytes are populated or asked to be
    /// ([`Self::populate_ahead`]).
    populated_base: usize,
    populated: usize,
    /// The append epoch the populate's progress is matched against
    /// (`prefault::note_append`): new with every buffer and every seal.
    populate_epoch: u64,
    /// The cursor when a window was last asked for.
    populate_asked_at: usize,
    /// Bytes of the file that belong to records.
    len_bytes: u64,
    /// Whether appends ask the populate thread to fault the tail in ahead
    /// of them: the main file's appends are a block's apply; the relocated
    /// file's are a compaction, off the hot path.
    populate: bool,
    /// A second handle made for a cloned tree ([`Self::duplicate`]): it
    /// refuses every append, truncation and write, so it can never cut or
    /// extend the file under the handle it was cloned from.
    read_only: bool,
}

impl LogFile {
    /// A file opened at `path` holding `len_bytes` of records, nothing
    /// sealed yet.
    fn new(path: PathBuf, file: File, len_bytes: u64, populate: bool) -> Self {
        Self {
            path,
            file,
            chunks: Vec::new(),
            sealed_len: 0,
            tail: Vec::new(),
            written: 0,
            in_flight: std::sync::Arc::new(InFlight::default()),
            populated_base: 0,
            populated: 0,
            populate_epoch: 0,
            populate_asked_at: 0,
            len_bytes,
            populate,
            read_only: false,
        }
    }

    /// Creates (truncating) the file at `path`.
    fn create(path: &Path, populate: bool) -> io::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let file = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(path)?;
        Ok(Self::new(path.to_path_buf(), file, 0, populate))
    }

    /// Maps `[0, len_bytes)` in chunks that end at one of `starts` (the
    /// record starts, ascending), so a record never straddles two chunks.
    fn seal_existing(&mut self, starts: &[u64]) -> io::Result<()> {
        let mut start = 0u64;
        let mut at = 0usize;
        while start < self.len_bytes {
            // The first record at or past `start + CHUNK_BYTES` ends the chunk.
            let limit = start + CHUNK_BYTES as u64;
            let mut end_at = at;
            while end_at < starts.len() && starts[end_at] < limit {
                end_at += 1;
            }
            let end = if end_at < starts.len() { starts[end_at] } else { self.len_bytes };
            // SAFETY: read-only mapping of bytes that are never rewritten in
            // place (see `seal_tail`).
            let map = unsafe {
                memmap2::MmapOptions::new().offset(start).len((end - start) as usize).populate().map(&self.file)?
            };
            self.chunks.push(Chunk { start, map: std::sync::Arc::new(map) });
            start = end;
            at = end_at;
        }
        self.sealed_len = self.len_bytes;
        Ok(())
    }

    /// The bytes from `start` to the end of the chunk, or of the tail, it
    /// lies in: a record that starts there ends within them.
    fn bytes_from(&self, start: u64) -> &[u8] {
        if start >= self.sealed_len {
            &self.tail[(start - self.sealed_len) as usize..]
        } else {
            let i = self.chunks.partition_point(|chunk| chunk.start <= start) - 1;
            let chunk = &self.chunks[i];
            &chunk.map[(start - chunk.start) as usize..]
        }
    }

    /// A read hint for the record head (key and length) at `start`; nothing
    /// past the file's bytes.
    #[inline]
    fn prefetch_head(&self, start: u64) {
        if start >= self.len_bytes {
            return;
        }
        let head = self.bytes_from(start).as_ptr();
        crate::index::prefetch_line(head);
        // A head that crosses a line: its second line too.
        crate::index::prefetch_line(head.wrapping_add(KEY_LEN + LEN_LEN - 1));
    }

    /// Appends `bytes` as one unit that no chunk boundary splits: the tail is
    /// sealed first if they would not fit in it. Returns where they start.
    /// No populate: this is the relocated file's append, off the hot path.
    fn append_unit(&mut self, bytes: &[u8]) -> io::Result<u64> {
        self.writable()?;
        if !self.tail.is_empty() && self.tail.len() + bytes.len() > CHUNK_BYTES {
            self.seal_tail()?;
        }
        self.before_grow(self.tail.len() + bytes.len());
        let start = self.len_bytes;
        self.tail.extend_from_slice(bytes);
        self.len_bytes += bytes.len() as u64;
        Ok(start)
    }

    /// Asks the append populate thread to populate the tail buffer's pages
    /// ahead of the append cursor (`N42_QMDB_APPEND_AHEAD_MB`), so the
    /// appends a block's apply makes never fault.
    fn populate_ahead(&mut self) {
        let ahead = crate::prefault::append_ahead_bytes();
        if ahead == 0 || !self.populate {
            return;
        }
        let base = self.tail.as_ptr() as usize;
        if base != self.populated_base || self.populate_epoch == 0 {
            self.populated_base = base;
            self.populated = self.tail.len();
            self.populate_asked_at = self.tail.len();
            self.populate_epoch = crate::prefault::next_append_epoch();
        }
        // The window is re-walked from the cursor, not from the last edge,
        // every eighth of a window as well as when half of it is left: a
        // populate of pages still present is a page-table walk, and the
        // pages of a window populated seconds before the append reaches
        // them were taken back under the fleet's memory pressure (the host
        // swaps; loop302: ~1,070 faults in the appends of one root in five
        // while the populate had long covered them -- after the first chunk
        // it was never asked again, since the buffer is reused).
        let cursor = self.tail.len();
        let want = (cursor + ahead).min(self.tail.capacity());
        let rewalk = crate::prefault::append_rewalk() && cursor >= self.populate_asked_at + ahead / 8;
        if (self.populated < cursor + ahead / 2 || rewalk) && cursor < want {
            // From the populated edge on, never over the pages the append
            // is writing: populating from the cursor, or the buffer's start
            // again after a seal, made the append fault ~1,100 pages a
            // block for the four blocks after every seal in `root_faults`
            // (why is not established); the re-walk is left behind
            // `N42_QMDB_APPEND_REWALK=1`.
            let from = if rewalk { cursor } else { self.populated.max(cursor) };
            crate::prefault::populate_append(self.populate_epoch, base, from, want);
            self.populated = want;
            self.populate_asked_at = cursor;
        }
    }

    /// Waits until every off-lock write handed out by
    /// [`Self::take_unwritten`] has landed or failed; a failed one's bytes
    /// count as unwritten again, so the next flush (or take) writes them.
    /// The writers never take a lock, so waiting under whatever lock guards
    /// this store cannot deadlock. Free when nothing was handed out.
    fn settle_in_flight(&mut self) {
        if let Some(offset) = self.in_flight.wait_idle() {
            // Nothing seals, cuts or flushes before settling, so the failed
            // bytes are still in the tail.
            let within = offset.saturating_sub(self.sealed_len) as usize;
            self.written = self.written.min(within);
        }
    }

    /// Settles the off-lock writes before an append that may reallocate the
    /// tail buffer (its capacity is under `needed`): they read from it.
    fn before_grow(&mut self, needed: usize) {
        if self.tail.capacity() < needed {
            self.settle_in_flight();
        }
    }

    /// Hands the tail's unwritten bytes to a writer that runs outside
    /// whatever lock guards this store (`N42_QMDB_ENTRY_FLUSH_OFFLOCK`):
    /// no copy, the write reads them from the tail buffer, which nothing
    /// moves, rewrites, reuses or frees before it lands -- appends only add
    /// past them, and every seal, cut, flush, sync, reallocating append and
    /// drop settles first. They count as written at once; a failed write
    /// hands them back ([`Self::settle_in_flight`]). With nothing pending
    /// the write is empty and only its `sync_data` remains: earlier
    /// in-place flushes (a seal's) may not be durable yet.
    fn take_unwritten(&mut self) -> io::Result<OffLockWrite> {
        self.writable()?;
        self.settle_in_flight();
        let file = self.file.try_clone()?;
        let offset = self.sealed_len + self.written as u64;
        let len = self.tail.len() - self.written;
        // `as_ptr` materialises no reference to the buffer, so the appends'
        // own writes past `len` (through `as_mut_ptr`) leave it valid.
        // SAFETY: `written <= tail.len()`, so the offset is in bounds.
        let ptr = unsafe { self.tail.as_ptr().add(self.written) };
        self.written = self.tail.len();
        self.in_flight.begin();
        Ok(OffLockWrite { file, offset, ptr, len, in_flight: std::sync::Arc::clone(&self.in_flight), landed: false })
    }

    /// Writes the tail's unwritten bytes to the file, in one call.
    fn flush(&mut self) -> io::Result<()> {
        self.settle_in_flight();
        if self.written < self.tail.len() {
            // The handle it was cloned from writes these bytes.
            self.writable()?;
            self.file.seek(io::SeekFrom::Start(self.sealed_len + self.written as u64))?;
            self.file.write_all(&self.tail[self.written..])?;
            self.written = self.tail.len();
        }
        Ok(())
    }

    /// Maps the tail as a chunk (page tables populated) and empties it.
    fn seal_tail(&mut self) -> io::Result<()> {
        if self.tail.is_empty() {
            return Ok(());
        }
        let started = std::time::Instant::now();
        let sealed = self.seal_tail_timed();
        SEALS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        SEAL_US.fetch_add(started.elapsed().as_micros() as u64, std::sync::atomic::Ordering::Relaxed);
        sealed
    }

    fn seal_tail_timed(&mut self) -> io::Result<()> {
        self.flush()?;
        // SAFETY: the mapping is read-only over bytes that `push` wrote
        // before this call and that nothing rewrites: the file is only ever
        // shortened, and a shortening below a chunk's start unmaps the chunk
        // first (`truncate`).
        let map = std::sync::Arc::new(unsafe {
            memmap2::MmapOptions::new().offset(self.sealed_len).len(self.tail.len()).map(&self.file)?
        });
        populate_off_lock(&map);
        self.chunks.push(Chunk { start: self.sealed_len, map });
        self.sealed_len = self.len_bytes;
        self.tail.clear();
        self.written = 0;
        self.tail.shrink_to(CHUNK_BYTES);
        // The next chunk starts at the buffer's start: its window is asked
        // for now, under a new epoch.
        if self.populate && crate::prefault::append_rewalk() {
            self.populated = 0;
            self.populate_asked_at = 0;
            self.populate_epoch = crate::prefault::next_append_epoch();
            self.populate_ahead();
        }
        Ok(())
    }

    /// Writes what the tail still holds and makes every record durable.
    fn sync(&mut self) -> io::Result<()> {
        self.flush()?;
        self.file.sync_data()
    }

    /// Shortens the file to `new_len_bytes`, unmapping the chunks the cut
    /// reaches into; the chunk it lands in becomes the tail again.
    fn cut(&mut self, new_len_bytes: u64) -> io::Result<()> {
        // A write landing after the cut would grow the file again, or read
        // tail bytes rewritten below.
        self.settle_in_flight();
        self.len_bytes = new_len_bytes;
        if new_len_bytes >= self.sealed_len {
            self.tail.truncate((new_len_bytes - self.sealed_len) as usize);
            self.written = self.written.min(self.tail.len());
        } else {
            // The cut lands inside a sealed chunk: that chunk and every later
            // one go, and the chunk's bytes below the cut become the tail
            // again, re-read from the file.
            let keep = self.chunks.partition_point(|chunk| chunk.start < new_len_bytes);
            let cut = &self.chunks[keep - 1];
            let within = (new_len_bytes - cut.start) as usize;
            let start = cut.start;
            // Into the tail's own buffer, whose pages are faulted in
            // already: a fresh one would be reserved, and faulted, by the
            // next append, inside a block's apply.
            self.tail.clear();
            self.tail.extend_from_slice(&cut.map[..within]);
            self.chunks.truncate(keep - 1);
            self.sealed_len = start;
            // The chunk's bytes are on disk already.
            self.written = self.tail.len();
        }
        self.file.set_len(new_len_bytes)
    }

    /// Refuses a write on a read-only handle ([`Self::duplicate`]).
    fn writable(&self) -> io::Result<()> {
        if self.read_only {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{}: a cloned entry store is read-only", self.path.display()),
            ));
        }
        Ok(())
    }

    /// A second, read-only handle on the same file with the same chunks and
    /// tail (see [`FileEntries::duplicate`]).
    fn duplicate(&self) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).open(&self.path)?;
        let mut chunks = Vec::with_capacity(self.chunks.len());
        for chunk in &self.chunks {
            // SAFETY: as in `seal_tail`; the same sealed bytes.
            let map = unsafe {
                memmap2::MmapOptions::new().offset(chunk.start).len(chunk.map.len()).populate().map(&file)?
            };
            chunks.push(Chunk { start: chunk.start, map: std::sync::Arc::new(map) });
        }
        Ok(Self {
            path: self.path.clone(),
            file,
            chunks,
            sealed_len: self.sealed_len,
            tail: self.tail.clone(),
            written: self.written,
            // Read-only: it never writes, so it hands nothing out.
            in_flight: std::sync::Arc::new(InFlight::default()),
            populated_base: 0,
            populated: 0,
            populate_epoch: 0,
            populate_asked_at: 0,
            len_bytes: self.len_bytes,
            populate: self.populate,
            read_only: true,
        })
    }
}

impl Drop for LogFile {
    /// An off-lock write reads from the tail buffer: it lands first.
    fn drop(&mut self) {
        let _ = self.in_flight.wait_idle();
    }
}

/// How many off-lock writes of one file's tail are out, the lowest file
/// offset of one that failed, and the condition waiters sleep on.
#[derive(Debug, Default)]
pub(crate) struct InFlight {
    state: std::sync::Mutex<(usize, Option<u64>)>,
    idle: std::sync::Condvar,
    /// Since when some write has been out without a break: set when the
    /// count leaves zero (the watchdog's line).
    out_since: std::sync::Mutex<Option<std::time::Instant>>,
}

/// What a wait for the off-lock writes past [`IN_FLIGHT_WARN_AFTER`]
/// reports: how long it has waited, how many writes are out, and how long
/// some write has been out without a break.
pub type InFlightWaitReporter = fn(waited: std::time::Duration, writes_out: usize, out_for: Option<std::time::Duration>);

/// Where a long [`InFlight::wait_idle`] is reported (this crate logs
/// nothing itself); set once by the node ([`set_in_flight_wait_reporter`]).
static IN_FLIGHT_WAIT_REPORTER: std::sync::OnceLock<InFlightWaitReporter> = std::sync::OnceLock::new();

/// A wait for the off-lock writes longer than this is reported, once, and
/// then every [`IN_FLIGHT_WARN_EVERY`] while it still waits. It still waits.
const IN_FLIGHT_WARN_AFTER: std::time::Duration = std::time::Duration::from_secs(2);

/// How often a wait past [`IN_FLIGHT_WARN_AFTER`] is reported again.
const IN_FLIGHT_WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

/// Sets where a wait for the entry file's off-lock writes that has lasted
/// over two seconds is reported (`N42_QMDB_ENTRY_FLUSH_OFFLOCK`). The first
/// call wins; nothing is reported without one.
pub fn set_in_flight_wait_reporter(reporter: InFlightWaitReporter) {
    let _ = IN_FLIGHT_WAIT_REPORTER.set(reporter);
}

impl InFlight {
    fn lock(&self) -> std::sync::MutexGuard<'_, (usize, Option<u64>)> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn begin(&self) {
        let mut state = self.lock();
        if state.0 == 0 {
            *self.out_since.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(std::time::Instant::now());
        }
        state.0 += 1;
    }

    /// One write is done; `failed_at` is its offset when it did not land.
    fn end(&self, failed_at: Option<u64>) {
        let mut state = self.lock();
        state.0 = state.0.saturating_sub(1);
        if let Some(offset) = failed_at {
            state.1 = Some(state.1.map_or(offset, |at| at.min(offset)));
        }
        if state.0 == 0 {
            self.idle.notify_all();
        }
    }

    /// Waits until no write is out; takes the lowest failed offset.
    ///
    /// A wait past [`IN_FLIGHT_WARN_AFTER`] is reported (then every
    /// [`IN_FLIGHT_WARN_EVERY`]) to the reporter the node set, and goes on.
    fn wait_idle(&self) -> Option<u64> {
        let mut state = self.lock();
        if state.0 == 0 {
            return state.1.take();
        }
        let started = std::time::Instant::now();
        let mut warn_at = IN_FLIGHT_WARN_AFTER;
        while state.0 > 0 {
            let left = warn_at.saturating_sub(started.elapsed());
            let (back, result) = self.idle.wait_timeout(state, left).unwrap_or_else(std::sync::PoisonError::into_inner);
            state = back;
            if result.timed_out() && state.0 > 0 {
                if let Some(report) = IN_FLIGHT_WAIT_REPORTER.get() {
                    let since = *self.out_since.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    report(started.elapsed(), state.0, since.map(|since| since.elapsed()));
                }
                warn_at += IN_FLIGHT_WARN_EVERY;
            }
        }
        state.1.take()
    }

    #[cfg(test)]
    fn pending(&self) -> usize {
        self.lock().0
    }
}

/// The entry file's pending tail bytes, handed out by a take
/// (`N42_QMDB_ENTRY_FLUSH_OFFLOCK`) to be written and made durable by a
/// caller that holds no lock on the store. They are read in place from the
/// store's tail buffer, which the store keeps where it is, unchanged, until
/// this is dropped: its next seal, cut, flush, sync, reallocating append or
/// drop waits for that. Dropped without [`Self::write_and_sync`] landing
/// (an error, a panic), its bytes count as unwritten again.
pub struct OffLockWrite {
    file: File,
    offset: u64,
    ptr: *const u8,
    len: usize,
    in_flight: std::sync::Arc<InFlight>,
    landed: bool,
}

// SAFETY: `ptr` reads `len` bytes of a tail buffer that its store neither
// writes nor frees until this is dropped (see the type's doc); reading them
// from another thread races with nothing.
unsafe impl Send for OffLockWrite {}

impl std::fmt::Debug for OffLockWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OffLockWrite").field("offset", &self.offset).field("bytes", &self.len).finish()
    }
}

/// What one off-lock write took, in microseconds, and how many bytes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OffLockWriteTimes {
    /// The positional write.
    pub write_us: u64,
    /// The `sync_data`.
    pub sync_us: u64,
    /// Bytes written.
    pub bytes: u64,
}

impl OffLockWrite {
    /// How many bytes this write carries.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether it carries no bytes (only the `sync_data` is left to do).
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Writes the bytes at their offset -- a positional write, so the
    /// store's own file cursor is untouched -- and `sync_data`s the file,
    /// which also makes durable whatever the store flushed in place before
    /// the take. On an error the bytes count as unwritten again.
    pub fn write_and_sync(mut self) -> io::Result<OffLockWriteTimes> {
        use std::os::unix::fs::FileExt;
        let started = std::time::Instant::now();
        // SAFETY: see the type's doc and `LogFile::take_unwritten`.
        let bytes = unsafe { std::slice::from_raw_parts(self.ptr, self.len) };
        self.file.write_all_at(bytes, self.offset)?;
        let written = std::time::Instant::now();
        self.file.sync_data()?;
        self.landed = true;
        Ok(OffLockWriteTimes {
            write_us: written.saturating_duration_since(started).as_micros() as u64,
            sync_us: written.elapsed().as_micros() as u64,
            bytes: self.len as u64,
        })
    }
}

impl Drop for OffLockWrite {
    fn drop(&mut self) {
        self.in_flight.end((!self.landed).then_some(self.offset));
    }
}

/// A twig whose records were rewritten into `entries.relocated`.
#[derive(Clone, Debug)]
struct RelocatedTwig {
    /// Where the twig's latest group starts in `entries.relocated`.
    group_start: u64,
    /// Each slot's record start within the group, once the offsets segment
    /// that held the twig is released (stage 4); `None` while it is kept.
    starts: Option<Box<[u32]>>,
    /// The length of the twig's latest group in `entries.relocated`,
    /// trailer included.
    group_len: u64,
    /// The dead slots the latest group stored as hashes.
    dead: u32,
    /// A root-only group's leaf root ([`TAG_ROOT`]).
    leaf_root: Option<Hash>,
}

/// A byte range of one of the entry files.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FileRange {
    /// `entries.relocated` (a previous group of a twig compacted again), else
    /// `entries.log`.
    pub relocated: bool,
    /// The first byte.
    pub start: u64,
    /// One past the last byte.
    pub end: u64,
}

impl FileRange {
    /// Its length in bytes.
    pub const fn len(&self) -> u64 {
        self.end - self.start
    }

    /// Whether it holds no byte.
    pub const fn is_empty(&self) -> bool {
        self.end <= self.start
    }
}

/// What [`FileEntries::append_group`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Relocation {
    /// The group's bytes, trailer included.
    pub(crate) written: u64,
    /// The bytes the twig's records held before: its records in
    /// `entries.log`, or its previous group. Free to punch once nothing
    /// can read them (`docs/QMDB_COMPACTION_DESIGN.md` 3.5).
    pub(crate) old: FileRange,
}

/// A twig's records laid out as a relocated group
/// ([`FileEntries::build_group`]), not yet written.
#[derive(Debug)]
pub(crate) struct Group {
    twig: usize,
    bytes: Vec<u8>,
    /// Each slot's record start within `bytes`.
    starts: Box<[u32]>,
    /// The slots stored as hashes.
    dead: u32,
    /// Each slot's leaf hash, hashed from the group's own bytes; empty for
    /// a root-only group.
    pub(crate) leaves: Box<[Hash]>,
    /// A root-only group's leaf root.
    leaf_root: Option<Hash>,
}

/// The append-only entry file, mapped for reads.
pub(crate) struct FileEntries {
    /// `entries.log`: one record per slot, in slot order.
    main: LogFile,
    /// `entries.relocated`, once a twig has been compacted (or found on
    /// open): the compacted twigs' groups.
    relocated: Option<LogFile>,
    /// The twigs whose offsets point into `relocated`, by twig id.
    twigs: BTreeMap<usize, RelocatedTwig>,
    /// Where each slot's record starts; bit 63 set: in `relocated`.
    offsets: Offsets,
    /// One bit per slot.
    active: Vec<u64>,
    /// The ranges punched so far (`entries.punched`).
    punched: Vec<crate::punched::Punched>,
    /// Their bytes.
    punched_bytes: u64,
    /// The append side of `entries.punched`; `None` on a read-only handle.
    punch_log: Option<crate::punched::PunchLog>,
}

impl std::fmt::Debug for FileEntries {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileEntries")
            .field("path", &self.main.path)
            .field("slots", &self.offsets.len())
            .field("bytes", &self.main.len_bytes)
            .field("chunks", &self.main.chunks.len())
            .finish_non_exhaustive()
    }
}

impl FileEntries {
    /// Creates (truncating) the file at `path`. A relocated file left
    /// beside it is removed: its groups name slots of the file just emptied.
    pub(crate) fn create(path: &Path) -> io::Result<Self> {
        let main = LogFile::create(path, true)?;
        match std::fs::remove_file(relocated_path(path)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let punched = crate::punched::punched_path(path);
        crate::punched::PunchLog::remove(&punched)?;
        Ok(Self {
            main,
            relocated: None,
            twigs: BTreeMap::new(),
            offsets: Offsets::default(),
            active: Vec::new(),
            punched: Vec::new(),
            punched_bytes: 0,
            punch_log: Some(crate::punched::PunchLog::new(punched, 0)),
        })
    }

    /// Opens the file at `path` as it was left, keeping at most `slots`
    /// records: the records are walked in order, a torn or surplus tail
    /// (records past `slots`, or a record cut short) is dropped and the
    /// file shortened to match, and `active` says which slots are live
    /// (missing bits read as dead). Returns the store and how many records
    /// it holds.
    pub(crate) fn open_existing(path: &Path, slots: u64, active: &[u64]) -> io::Result<(Self, u64)> {
        Self::open_existing_mode(path, slots, active, true)
    }

    /// Reads a historical prefix without shortening the live entry file.
    pub(crate) fn open_existing_readonly(path: &Path, slots: u64, active: &[u64]) -> io::Result<(Self, u64)> {
        Self::open_existing_mode(path, slots, active, false)
    }

    fn open_existing_mode(path: &Path, slots: u64, active: &[u64], truncate: bool) -> io::Result<(Self, u64)> {
        let mut file = OpenOptions::new().read(true).write(truncate).open(path)?;
        let len = file.metadata()?.len();
        // The punched ranges (stage 3): a hole reads as zeros, so the walks
        // jump over them; a punched twig of `entries.log` gets placeholder
        // offsets that its relocated group replaces.
        let punched_path = crate::punched::punched_path(path);
        let (punched, punched_good) = crate::punched::read(&punched_path)?;
        let mut main_holes: Vec<crate::punched::Punched> =
            punched.iter().copied().filter(|p| !p.range.relocated).collect();
        main_holes.sort_unstable_by_key(|p| p.range.start);
        let mut holes = main_holes.iter().peekable();
        // Walk the record headers: a scan of the whole file's bytes, in
        // 64 MB pieces so the tree's rebuild does not hold the file twice.
        use std::io::Read;
        let mut offsets: Vec<u64> = Vec::new();
        let mut at = 0u64;
        let mut header = [0u8; KEY_LEN + LEN_LEN];
        file.seek(io::SeekFrom::Start(0))?;
        let mut reader = std::io::BufReader::with_capacity(8 << 20, &mut file);
        // Twigs whose `entries.log` records are punched, inside the kept slots.
        let mut punched_twigs = Vec::new();
        while (offsets.len() as u64) < slots {
            while holes.peek().is_some_and(|hole| hole.range.start < at) {
                holes.next();
            }
            if let Some(hole) = holes.peek().filter(|hole| hole.range.start == at) {
                let first = hole.twig * TWIG_SIZE;
                if offsets.len() != first || hole.range.end > len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{}: punched twig {} does not start at slot {}", path.display(), hole.twig, offsets.len()),
                    ));
                }
                if slots < (first + TWIG_SIZE) as u64 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{}: the kept slots ({slots}) end inside punched twig {}", path.display(), hole.twig),
                    ));
                }
                offsets.extend(std::iter::repeat_n(at, TWIG_SIZE));
                punched_twigs.push(hole.twig);
                reader.seek_relative((hole.range.end - at) as i64)?;
                at = hole.range.end;
                holes.next();
                continue;
            }
            if at + (KEY_LEN + LEN_LEN) as u64 > len {
                break;
            }
            reader.read_exact(&mut header)?;
            let value_len = match u32::from_le_bytes([header[32], header[33], header[34], header[35]]) {
                HASH_ONLY_LEN => 0,
                value_len => u64::from(value_len),
            };
            let end = at + (KEY_LEN + LEN_LEN) as u64 + value_len;
            if end > len {
                break; // torn tail
            }
            offsets.push(at);
            // Skip the value.
            std::io::copy(&mut reader.by_ref().take(value_len), &mut std::io::sink())?;
            at = end;
        }
        drop(reader);
        let kept = offsets.len() as u64;
        let len_bytes = at;
        if truncate {
            file.set_len(len_bytes)?;
        }
        let mut main = LogFile::new(path.to_path_buf(), file, len_bytes, true);
        // Everything on disk is sealed into chunks; the tail starts empty.
        main.seal_existing(&offsets)?;
        let mut twigs = BTreeMap::new();
        let mut relocated_holes: Vec<FileRange> = punched.iter().filter(|p| p.range.relocated).map(|p| p.range).collect();
        relocated_holes.sort_unstable_by_key(|range| range.start);
        let relocated =
            open_relocated(&relocated_path(path), &mut offsets, active, &mut twigs, &relocated_holes, truncate)?;
        if let Some(twig) = punched_twigs.iter().find(|twig| !twigs.contains_key(twig)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: twig {twig} is punched in the main file and has no relocated group to read", path.display()),
            ));
        }
        // A hole of the main file past the kept slots goes with them: the
        // file is cut there and its next appends land where it was.
        let kept_twigs = kept as usize / TWIG_SIZE;
        let (kept_holes, dropped): (Vec<_>, Vec<_>) =
            punched.iter().copied().partition(|p| p.range.relocated || p.twig < kept_twigs);
        let mut punch_log = crate::punched::PunchLog::new(punched_path, punched_good);
        if truncate {
            if dropped.is_empty() {
                punch_log.cut_to_good()?;
            } else {
                punch_log.rewrite(&kept_holes)?;
            }
        }
        let punched_bytes = kept_holes.iter().map(|p| p.range.len()).sum();
        let mut store = Self {
            main,
            relocated,
            twigs,
            offsets: Offsets::from_vec(offsets)?,
            active: vec![0u64; (kept as usize).div_ceil(64)],
            punched: kept_holes,
            punched_bytes,
            punch_log: truncate.then_some(punch_log),
        };
        for (word, bits) in store.active.iter_mut().zip(active) {
            *word = *bits;
        }
        // Stage 4: the segments whose every twig is relocated keep their
        // twigs' starts instead.
        let segments = (kept as usize) / OFFSET_SEGMENT_SLOTS;
        for segment in 0..segments {
            store.release_segment_if_relocated(segment);
        }
        // Bits past the kept slots are cleared.
        for slot in kept as usize..store.active.len() * 64 {
            store.set_active(slot, false);
        }
        Ok((store, kept))
    }

    /// The store's size ([`EntryStoreStats`]) with `live` active slots (the
    /// tree's index length); `index_bytes` is the tree's.
    fn stats(&self, live: usize) -> EntryStoreStats {
        EntryStoreStats {
            mode: EntryStoreMode::File,
            total_slots: self.offsets.len() as u64,
            live_slots: live as u64,
            file_bytes: self.main.len_bytes,
            offsets_bytes: (self.offsets.live_segments() * OFFSET_SEGMENT_SLOTS * 8) as u64
                + self.twigs.values().filter(|twig| twig.starts.is_some()).count() as u64 * (TWIG_SIZE * 4) as u64,
            index_bytes: 0,
            chunks: self.main.chunks.len() as u64,
            relocated_bytes: self.relocated_len(),
            punched_bytes: self.punched_bytes,
        }
    }

    /// Bytes of `entries.relocated` that belong to complete groups.
    pub(crate) fn relocated_len(&self) -> u64 {
        self.relocated.as_ref().map_or(0, |file| file.len_bytes)
    }

    /// The active bits, one per slot, 64 to a word.
    pub(crate) fn active_bits(&self) -> &[u64] {
        &self.active
    }

    /// The file this store appends to.
    pub(crate) fn path(&self) -> &Path {
        &self.main.path
    }

    /// `slot`'s content, wherever its record is. A record's end comes from
    /// its own length field, not from the next slot's offset, which may
    /// point into the other file.
    pub(crate) fn read(&self, slot: usize) -> SlotRef<'_> {
        let raw = self.raw(slot);
        if raw & RELOCATED_BIT == 0 {
            return payload_at(self.main.bytes_from(raw));
        }
        let Some(file) = self.relocated.as_ref() else {
            unreachable!("slot {slot} names a relocated record without a relocated file");
        };
        let bytes = file.bytes_from(raw & !RELOCATED_BIT);
        match bytes[0] {
            TAG_DEAD => SlotRef::HashOnly(as_hash(&bytes[RELOCATED_HEAD..DEAD_RECORD])),
            TAG_ROOT => SlotRef::HashOnly(&ROOT_ONLY_SLOT),
            tag => {
                debug_assert_eq!(tag, TAG_LIVE, "slot {slot}'s relocated record");
                payload_at(&bytes[RELOCATED_HEAD..])
            }
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.offsets.len()
    }

    /// `slot`'s offset (bit 63: in `entries.relocated`), from its offsets
    /// cell, or -- its segment released (stage 4) -- from its twig's group
    /// base and `u32` start. One more branch on the cell's segment pointer,
    /// which the cell's read loads anyway; panics past the length.
    #[inline]
    fn raw(&self, slot: usize) -> u64 {
        match self.offsets.try_at(slot) {
            Some(raw) => raw,
            None => self.released_raw(slot),
        }
    }

    #[cold]
    fn released_raw(&self, slot: usize) -> u64 {
        let twig = self.twigs.get(&(slot / TWIG_SIZE));
        match twig.and_then(|twig| Some((twig.group_start, twig.starts.as_ref()?))) {
            Some((base, starts)) => (base + u64::from(starts[slot % TWIG_SIZE])) | RELOCATED_BIT,
            None => unreachable!("slot {slot}'s offsets segment was released without its twig's starts"),
        }
    }

    /// Releases offsets segment `segment` once every one of its twigs is
    /// relocated and it lies wholly below the last slot: each twig keeps its
    /// slots as `u32` starts from its group's base (4 B a slot, against 8 B
    /// in the segment; `docs/QMDB_COMPACTION_DESIGN.md` stage 4). Returns
    /// whether it was released now.
    fn release_segment_if_relocated(&mut self, segment: usize) -> bool {
        let per_segment = OFFSET_SEGMENT_SLOTS / TWIG_SIZE;
        let first = segment * per_segment;
        if (segment + 1) * OFFSET_SEGMENT_SLOTS > self.offsets.len()
            || self.offsets.is_released(segment)
            || self.twigs.range(first..first + per_segment).count() != per_segment
        {
            return false;
        }
        let starts: Vec<(usize, Box<[u32]>)> = (first..first + per_segment)
            .map(|twig| {
                let base = self.twigs[&twig].group_start;
                let starts = (twig * TWIG_SIZE..(twig + 1) * TWIG_SIZE)
                    .map(|slot| {
                        let raw = self.offsets.at(slot);
                        debug_assert_ne!(raw & RELOCATED_BIT, 0);
                        u32::try_from((raw & !RELOCATED_BIT) - base).expect("a group under 4 GiB")
                    })
                    .collect();
                (twig, starts)
            })
            .collect();
        if !self.offsets.release_segment(segment) {
            return false;
        }
        for (twig, starts) in starts {
            if let Some(entry) = self.twigs.get_mut(&twig) {
                entry.starts = Some(starts);
            }
        }
        true
    }

    /// Twigs relocated in `twig`'s offsets segment.
    pub(crate) fn relocated_in_segment(&self, twig: usize) -> usize {
        let per_segment = OFFSET_SEGMENT_SLOTS / TWIG_SIZE;
        let first = twig / per_segment * per_segment;
        self.twigs.range(first..first + per_segment).count()
    }

    /// A lock-free reader of the slots' offsets (`crate::offsets`).
    pub(crate) fn offsets_reader(&self) -> OffsetsReader {
        self.offsets.reader()
    }

    /// `slot`'s location for a read view (`crate::entry_view`): in
    /// `entries.log` its record's byte offset; in `entries.relocated` the
    /// offset of its key there with [`RELOCATED_LOCATION`] set, from where
    /// the record has the main file's shape. `None` past the last slot or
    /// for a hash-only slot (no payload to read). A main-file offset is
    /// returned as it is even past the view's 512 GiB (the view refuses it on
    /// its floor); a relocated one past it is `u64::MAX`, which no key index
    /// takes.
    pub(crate) fn location(&self, slot: usize) -> Option<u64> {
        let raw = (slot < self.offsets.len()).then(|| self.raw(slot))?;
        if raw & RELOCATED_BIT == 0 {
            return matches!(payload_at(self.main.bytes_from(raw)), SlotRef::Payload(..)).then_some(raw);
        }
        let file = self.relocated.as_ref()?;
        let at = raw & !RELOCATED_BIT;
        if file.bytes_from(at)[0] != TAG_LIVE {
            return None;
        }
        let key_at = at + RELOCATED_HEAD as u64;
        Some(if key_at < VIEW_MAP_BYTES { key_at | RELOCATED_LOCATION } else { u64::MAX })
    }

    /// `slot`'s key, `None` for a hash-only slot: the key index's
    /// confirmation read, so a record in the main file -- every slot but a
    /// compacted one -- is read without its length.
    pub(crate) fn key(&self, slot: usize) -> Option<&Hash> {
        let raw = self.raw(slot);
        if raw & RELOCATED_BIT == 0 {
            return match payload_at(self.main.bytes_from(raw)) {
                SlotRef::Payload(key, _) => Some(key),
                SlotRef::HashOnly(_) => None,
            };
        }
        match self.read(slot) {
            SlotRef::Payload(key, _) => Some(key),
            SlotRef::HashOnly(_) => None,
        }
    }

    /// Read hints for [`Self::key`] of `slot` ([`crate::index::KeyRead`]):
    /// its offset's word, or (that word in cache by now) its record's head.
    /// A slot past the length, in a released segment or in the relocated
    /// file is left to the read itself.
    #[inline]
    pub(crate) fn prefetch_key(&self, slot: usize, stage: crate::index::KeyRead) {
        if slot >= self.offsets.len() {
            return;
        }
        match stage {
            crate::index::KeyRead::Locate => self.offsets.prefetch(slot),
            crate::index::KeyRead::Record => {
                if let Some(raw) = self.offsets.try_at(slot).filter(|raw| raw & RELOCATED_BIT == 0) {
                    self.main.prefetch_head(raw);
                }
            }
        }
    }

    /// Tests: a slot's value, which must have its payload.
    #[cfg(test)]
    fn value(&self, slot: usize) -> &[u8] {
        match self.read(slot) {
            SlotRef::Payload(_, value) => value,
            SlotRef::HashOnly(_) => panic!("slot {slot} is hash-only"),
        }
    }

    /// Tests: whether `slot` keeps only its leaf hash.
    #[cfg(test)]
    fn is_hash_only(&self, slot: usize) -> bool {
        matches!(self.read(slot), SlotRef::HashOnly(_))
    }

    /// Whether any slot keeps only its leaf hash.
    pub(crate) fn has_hash_only(&self) -> bool {
        self.twigs.values().any(|twig| twig.dead > 0)
    }

    /// `twig`'s dead slots: a popcount of its 32 words of active bits.
    pub(crate) fn dead_in_twig(&self, twig: usize) -> u32 {
        const WORDS: usize = TWIG_SIZE / 64;
        let words = self.active.get(twig * WORDS..(twig + 1) * WORDS).unwrap_or(&[]);
        TWIG_SIZE as u32 - words.iter().map(|word| word.count_ones()).sum::<u32>()
    }

    /// The leaf root of `twig` when its group keeps only that ([`TAG_ROOT`]).
    pub(crate) fn dead_twig_root(&self, twig: usize) -> Option<Hash> {
        self.twigs.get(&twig).and_then(|twig| twig.leaf_root)
    }

    /// The dead slots `twig`'s latest group stored as hashes, if it has one.
    pub(crate) fn relocated_dead(&self, twig: usize) -> Option<u32> {
        self.twigs.get(&twig).map(|twig| twig.dead)
    }

    /// The highest relocated twig's id.
    pub(crate) fn last_relocated_twig(&self) -> Option<usize> {
        self.twigs.keys().next_back().copied()
    }

    pub(crate) fn is_active(&self, slot: usize) -> bool {
        (self.active[slot / 64] >> (slot % 64)) & 1 == 1
    }

    pub(crate) fn set_active(&mut self, slot: usize, active: bool) {
        if active {
            self.active[slot / 64] |= 1 << (slot % 64);
        } else {
            self.active[slot / 64] &= !(1 << (slot % 64));
        }
    }

    /// Appends a dead hash-only slot as the next slot: a record carrying
    /// only its leaf hash ([`HASH_ONLY_LEN`]).
    pub(crate) fn push_hash_only(&mut self, leaf: &Hash) -> io::Result<()> {
        self.main.writable()?;
        let slot = self.offsets.len();
        self.offsets.reserve(slot + 1)?;
        let record_len = KEY_LEN + LEN_LEN;
        let main = &mut self.main;
        if !main.tail.is_empty() && main.tail.len() + record_len > CHUNK_BYTES {
            main.seal_tail()?;
        }
        main.before_grow(CHUNK_BYTES.max(main.tail.len() + record_len));
        if main.tail.capacity() < CHUNK_BYTES {
            main.tail.reserve_exact(CHUNK_BYTES.max(record_len) - main.tail.len());
        }
        main.populate_ahead();
        crate::prefault::note_append(main.populate_epoch, main.tail.len() + record_len);
        main.tail.extend_from_slice(leaf);
        main.tail.extend_from_slice(&HASH_ONLY_LEN.to_le_bytes());
        self.offsets.push(main.len_bytes)?;
        main.len_bytes += record_len as u64;
        if self.active.len() * 64 <= slot {
            self.active.push(0);
        }
        self.set_active(slot, false);
        Ok(())
    }

    /// Appends a live entry as the next slot: into the tail, which reaches
    /// the file at the next `flush` (a sync, a sealed chunk, a truncation).
    pub(crate) fn push(&mut self, key: &Hash, value: &[u8]) -> io::Result<()> {
        self.main.writable()?;
        let slot = self.offsets.len();
        // Room for the offset before the record, so a refusal leaves both as
        // they were.
        self.offsets.reserve(slot + 1)?;
        let record_len = KEY_LEN + LEN_LEN + value.len();
        // Sealed before the record that would not fit rather than after the
        // one that overflowed: the tail never outgrows `CHUNK_BYTES`, so its
        // buffer, reserved once, is never reallocated. It used to grow past
        // the chunk by doubling -- a 256 MiB copy into 512 MiB of fresh pages
        // inside a block's apply, under the tree's lock, every chunk.
        let main = &mut self.main;
        if !main.tail.is_empty() && main.tail.len() + record_len > CHUNK_BYTES {
            main.seal_tail()?;
        }
        main.before_grow(CHUNK_BYTES.max(main.tail.len() + record_len));
        if main.tail.capacity() < CHUNK_BYTES {
            main.tail.reserve_exact(CHUNK_BYTES.max(record_len) - main.tail.len());
        }
        main.populate_ahead();
        crate::prefault::note_append(main.populate_epoch, main.tail.len() + record_len);
        main.tail.extend_from_slice(key);
        main.tail.extend_from_slice(&(value.len() as u32).to_le_bytes());
        main.tail.extend_from_slice(value);
        self.offsets.push(main.len_bytes)?;
        main.len_bytes += record_len as u64;
        if self.active.len() * 64 <= slot {
            self.active.push(0);
        }
        self.set_active(slot, true);
        Ok(())
    }

    /// [`Self::push`] for a block's records, one structure at a time -- the
    /// tail's bytes, then the offsets, then the active bits -- so the
    /// applying thread's page faults can be told apart per structure
    /// (`faults`). The file, the offsets and the bits end as the same
    /// sequence of `push` calls leaves them; a failed seal keeps the records
    /// copied before it, whole, as `push` would have.
    fn push_batch<'a>(
        &mut self,
        records: impl Iterator<Item = (&'a Hash, &'a [u8])> + Clone,
        faults: &mut AppendFaults,
    ) -> io::Result<()> {
        self.main.writable()?;
        let first_slot = self.offsets.len();
        let first_byte = self.main.len_bytes;
        let at = crate::prefault::thread_faults();
        let mut copied = 0usize;
        let mut sealed = Ok(());
        let main = &mut self.main;
        for (key, value) in records.clone() {
            let record_len = KEY_LEN + LEN_LEN + value.len();
            // The offset's room first: a refusal stops here like a failed
            // seal, keeping the records copied before it.
            if let Err(error) = self.offsets.reserve(first_slot + copied + 1) {
                sealed = Err(error);
                break;
            }
            if !main.tail.is_empty()
                && main.tail.len() + record_len > CHUNK_BYTES
                && let Err(error) = main.seal_tail()
            {
                sealed = Err(error);
                break;
            }
            main.before_grow(CHUNK_BYTES.max(main.tail.len() + record_len));
            if main.tail.capacity() < CHUNK_BYTES {
                main.tail.reserve_exact(CHUNK_BYTES.max(record_len) - main.tail.len());
            }
            main.populate_ahead();
            crate::prefault::note_append(main.populate_epoch, main.tail.len() + record_len);
            main.tail.extend_from_slice(key);
            main.tail.extend_from_slice(&(value.len() as u32).to_le_bytes());
            main.tail.extend_from_slice(value);
            // A seal maps up to here, so the length moves with the bytes.
            main.len_bytes += record_len as u64;
            copied += 1;
        }
        let entries_done = crate::prefault::thread_faults();
        faults.entries += entries_done.saturating_sub(at);
        let mut offset = first_byte;
        for (_, value) in records.take(copied) {
            // Reserved in the copy loop; cannot refuse.
            self.offsets.push(offset)?;
            offset += (KEY_LEN + LEN_LEN + value.len()) as u64;
        }
        let offsets_done = crate::prefault::thread_faults();
        faults.offsets += offsets_done.saturating_sub(entries_done);
        for slot in first_slot..first_slot + copied {
            if self.active.len() * 64 <= slot {
                self.active.push(0);
            }
            self.set_active(slot, true);
        }
        faults.bits += crate::prefault::thread_faults().saturating_sub(offsets_done);
        sealed
    }

    /// [`Self::push_batch`] with the record bytes copied on the worker pool
    /// (`N42_QMDB_PARALLEL_APPLY`): `count` records, the `k`-th of them
    /// `record(k)`. The records are split where `push` would seal the tail
    /// -- before the record that would not fit in it -- and each run between
    /// seals is laid out by its records' lengths and copied in pieces beside
    /// each other; the offsets and the active bits are then written a run at
    /// a time. The file, the tail, the offsets and the bits end as the same
    /// sequence of `push` calls leaves them, and a failed seal keeps the
    /// runs copied before it, whole.
    #[cfg(feature = "rayon")]
    fn push_batch_parallel<'a>(&mut self, count: usize, record: &(impl Fn(usize) -> (&'a Hash, &'a [u8]) + Sync)) -> io::Result<()> {
        use rayon::prelude::*;
        self.main.writable()?;
        let lens: Vec<usize> = (0..count).into_par_iter().with_min_len(4096).map(|k| KEY_LEN + LEN_LEN + record(k).1.len()).collect();
        let mut from = 0usize;
        while from < count {
            let main = &mut self.main;
            // The run that fits in the tail before `push` would seal it.
            let room = CHUNK_BYTES.saturating_sub(main.tail.len());
            let (mut to, mut bytes) = (from, 0usize);
            while to < count && (bytes + lens[to] <= room || (to == from && main.tail.is_empty())) {
                bytes += lens[to];
                to += 1;
            }
            if to == from {
                main.seal_tail()?;
                continue;
            }
            self.offsets.reserve(self.offsets.len() + (to - from))?;
            main.before_grow(CHUNK_BYTES.max(main.tail.len() + bytes));
            if main.tail.capacity() < CHUNK_BYTES {
                main.tail.reserve_exact(CHUNK_BYTES.max(main.tail.len() + bytes) - main.tail.len());
            }
            main.tail.reserve(bytes);
            main.populate_ahead();
            crate::prefault::note_append(main.populate_epoch, main.tail.len() + bytes);
            // Each record's start within the run, and the run cut into
            // pieces of whole records for the pool.
            let mut starts: Vec<u64> = Vec::with_capacity(to - from);
            let mut at = 0usize;
            for len in &lens[from..to] {
                starts.push(at as u64);
                at += len;
            }
            const PIECE: usize = 2048;
            let base = main.tail.len();
            {
                let mut spare = &mut main.tail.spare_capacity_mut()[..bytes];
                let mut pieces = Vec::with_capacity((to - from).div_ceil(PIECE));
                let mut first = from;
                while first < to {
                    let last = (first + PIECE).min(to);
                    let piece_bytes = lens[first..last].iter().sum::<usize>();
                    let (head, rest) = std::mem::take(&mut spare).split_at_mut(piece_bytes);
                    pieces.push((first, last, head));
                    spare = rest;
                    first = last;
                }
                pieces.into_par_iter().for_each(|(first, last, out)| {
                    let mut at = 0usize;
                    for k in first..last {
                        let (key, value) = record(k);
                        out[at..at + KEY_LEN].write_copy_of_slice(key);
                        at += KEY_LEN;
                        out[at..at + LEN_LEN].write_copy_of_slice(&(value.len() as u32).to_le_bytes());
                        at += LEN_LEN;
                        out[at..at + value.len()].write_copy_of_slice(value);
                        at += value.len();
                    }
                });
            }
            // SAFETY: `reserve` above made room for `bytes` past the length,
            // and the pieces cover `[base, base + bytes)` exactly -- each
            // piece is its records' summed lengths, cut in order -- and every
            // byte of a piece was written by the loop that owned it (a record
            // writes its key, its length and its value, `lens[k]` bytes in
            // all). A panic in a piece propagates out of `for_each` before
            // this line, leaving the length where it was.
            unsafe { main.tail.set_len(base + bytes) };
            let first_slot = self.offsets.len();
            let first_byte = main.len_bytes;
            for start in &mut starts {
                *start += first_byte;
            }
            main.len_bytes += bytes as u64;
            self.offsets.extend_from_slice(&starts)?;
            self.set_active_run(first_slot, first_slot + (to - from));
            from = to;
        }
        Ok(())
    }

    /// [`Self::push_batch_parallel`] with the records laid out ahead
    /// (`N42_QMDB_APPLY_FAST`): `starts[k]` is the `k`-th record's first byte
    /// relative to the first record's, `starts[count]` their bytes. The runs
    /// are cut where `push` would seal the tail (a search on `starts`, no
    /// pass over the records), each run's bytes copied in pieces beside each
    /// other and its offsets written from `starts`; `out` gets every offset
    /// written, in slot order. The same file, tail, offsets and bits as
    /// [`Self::push_batch_parallel`] (and so as one `push` a record); a
    /// failed seal keeps the runs copied before it, whole.
    #[cfg(feature = "rayon")]
    fn push_batch_prepared<'a>(
        &mut self,
        count: usize,
        starts: &[u64],
        record: &(impl Fn(usize) -> (&'a Hash, &'a [u8]) + Sync),
        out: &mut Vec<u64>,
    ) -> io::Result<()> {
        use rayon::prelude::*;
        self.main.writable()?;
        assert!(starts.len() > count, "the layout has no end for its records");
        out.clear();
        out.reserve_exact(count);
        let mut from = 0usize;
        while from < count {
            let main = &mut self.main;
            // The run that fits in the tail before `push` would seal it: the
            // records whose end stays within the room (`starts` is strictly
            // increasing), or the first record alone into an empty tail.
            let room = CHUNK_BYTES.saturating_sub(main.tail.len()) as u64;
            let base = starts[from];
            let fit = starts[from + 1..=count].partition_point(|end| end - base <= room);
            let mut to = from + fit;
            if to == from && main.tail.is_empty() {
                to = from + 1;
            }
            if to == from {
                main.seal_tail()?;
                continue;
            }
            let bytes = (starts[to] - base) as usize;
            self.offsets.reserve(self.offsets.len() + (to - from))?;
            main.before_grow(CHUNK_BYTES.max(main.tail.len() + bytes));
            if main.tail.capacity() < CHUNK_BYTES {
                main.tail.reserve_exact(CHUNK_BYTES.max(main.tail.len() + bytes) - main.tail.len());
            }
            main.tail.reserve(bytes);
            main.populate_ahead();
            crate::prefault::note_append(main.populate_epoch, main.tail.len() + bytes);
            const PIECE: usize = 2048;
            let tail_at = main.tail.len();
            {
                let mut spare = &mut main.tail.spare_capacity_mut()[..bytes];
                let mut pieces = Vec::with_capacity((to - from).div_ceil(PIECE));
                let mut first = from;
                while first < to {
                    let last = (first + PIECE).min(to);
                    let piece_bytes = (starts[last] - starts[first]) as usize;
                    let (head, rest) = std::mem::take(&mut spare).split_at_mut(piece_bytes);
                    pieces.push((first, last, head));
                    spare = rest;
                    first = last;
                }
                pieces.into_par_iter().for_each(|(first, last, out)| {
                    let mut at = 0usize;
                    for k in first..last {
                        let (key, value) = record(k);
                        out[at..at + KEY_LEN].write_copy_of_slice(key);
                        at += KEY_LEN;
                        out[at..at + LEN_LEN].write_copy_of_slice(&(value.len() as u32).to_le_bytes());
                        at += LEN_LEN;
                        out[at..at + value.len()].write_copy_of_slice(value);
                        at += value.len();
                    }
                    // A real check: the `set_len` below exposes every byte of the
                    // piece, so a record shorter than its laid-out length
                    // must stop here, not flush uninitialised bytes.
                    assert_eq!(at, out.len(), "a record's length is not the one laid out");
                });
            }
            // SAFETY: `reserve` above made room for `bytes` past the length,
            // and the pieces cover `[tail_at, tail_at + bytes)` exactly --
            // each piece is its records' laid-out bytes, cut in order -- and
            // every byte of a piece was written by the loop that owned it (a
            // record writes its key, its length and its value, the
            // `starts[k + 1] - starts[k]` bytes laid out for it). A panic in
            // a piece propagates out of `for_each` before this line, leaving
            // the length where it was.
            unsafe { main.tail.set_len(tail_at + bytes) };
            let first_slot = self.offsets.len();
            let first_byte = main.len_bytes;
            let run_at = out.len();
            out.par_extend((from..to).into_par_iter().with_min_len(8192).map(|k| first_byte + (starts[k] - base)));
            main.len_bytes += bytes as u64;
            self.offsets.extend_from_slice(&out[run_at..])?;
            self.set_active_run(first_slot, first_slot + (to - from));
            from = to;
        }
        Ok(())
    }

    /// Marks slots `[from, to)` live, a word at a time, growing the bits as
    /// `push` does.
    #[cfg(feature = "rayon")]
    fn set_active_run(&mut self, from: usize, to: usize) {
        if self.active.len() * 64 < to {
            self.active.resize(to.div_ceil(64), 0);
        }
        let mut slot = from;
        while slot < to {
            let bit = slot % 64;
            let run = (64 - bit).min(to - slot);
            let mask = if run == 64 { u64::MAX } else { ((1u64 << run) - 1) << bit };
            self.active[slot / 64] |= mask;
            slot += run;
        }
    }

    /// Writes what the tail still holds and makes every record durable.
    pub(crate) fn sync(&mut self) -> io::Result<()> {
        self.main.sync()
    }

    /// Writes what the tail still holds and hands back a second handle on
    /// the file, so the caller can `sync_data` it without holding whatever
    /// lock guards this store: the fsync of a block's ~20 MB is tens of
    /// milliseconds, and under the forest lock it stalled the builder and
    /// the importer on every block (loop126).
    pub(crate) fn flush_for_sync(&mut self) -> io::Result<File> {
        self.main.flush()?;
        self.main.file.try_clone()
    }

    /// The tail's unwritten bytes, for a writer outside whatever lock
    /// guards this store ([`LogFile::take_unwritten`],
    /// `N42_QMDB_ENTRY_FLUSH_OFFLOCK`): what `flush_for_sync` writes under
    /// it, at the same offset.
    pub(crate) fn take_unwritten(&mut self) -> io::Result<OffLockWrite> {
        self.main.take_unwritten()
    }

    /// Drops every slot from `len` on, and shortens the file to match.
    /// Refused (`InvalidInput`) if a slot from `len` on is relocated:
    /// `entries.relocated` is never cut, so its group would rename the slots
    /// appended in their place on the next open. Compaction takes only twigs
    /// below the undo horizon, so an undo never gets here.
    pub(crate) fn truncate(&mut self, len: usize) -> io::Result<()> {
        if len >= self.offsets.len() {
            return Ok(());
        }
        self.main.writable()?;
        if let Some(twig) = self.last_relocated_twig().filter(|twig| (twig + 1) * TWIG_SIZE > len) {
            return Err(refused(format!(
                "{}: a truncation to slot {len} would cut into relocated twig {twig}",
                self.main.path.display()
            )));
        }
        let new_len_bytes = self.offsets.at(len);
        self.offsets.truncate(len);
        for slot in len..self.active.len() * 64 {
            self.set_active(slot, false);
        }
        self.active.truncate(len.div_ceil(64));
        self.main.cut(new_len_bytes)
    }

    /// Reserves room for `additional` more slots' bookkeeping.
    pub(crate) fn reserve(&mut self, additional: usize) {
        // The offsets grow a segment at a time (`Offsets`).
        self.active.reserve(additional.div_ceil(64));
    }

    /// A second, read-only handle on the same file with the same
    /// bookkeeping, for a tree that is cloned: it reads what the original
    /// had (its unwritten tail included, from memory) and refuses every
    /// append, truncation and write, since two handles writing one file
    /// would corrupt it and a clone cutting it would pull the original's
    /// sealed mappings out from under it (`SIGBUS`).
    pub(crate) fn duplicate(&self) -> io::Result<Self> {
        Ok(Self {
            main: self.main.duplicate()?,
            relocated: self.relocated.as_ref().map(LogFile::duplicate).transpose()?,
            twigs: self.twigs.clone(),
            offsets: self.offsets.clone(),
            active: self.active.clone(),
            punched: self.punched.clone(),
            punched_bytes: self.punched_bytes,
            punch_log: None,
        })
    }

    /// Punches `ranges` (twig, range), each a range a compaction left
    /// (`Relocation::old`): recorded durably in `entries.punched` first, then
    /// freed with `PUNCH_HOLE` (`docs/QMDB_COMPACTION_DESIGN.md` 3.5). The
    /// caller vouches that nothing can still read them (a read view has let
    /// go of them, `QmdbReadView::moved_unreachable`); the store checks that
    /// no slot of the twig points into them and that they are written to the
    /// file. Returns the bytes punched.
    pub(crate) fn punch(&mut self, ranges: &[(usize, FileRange)]) -> io::Result<u64> {
        self.main.writable()?;
        if self.punch_log.is_none() {
            return Err(refused(format!("{}: a store without its punch log cannot punch", self.main.path.display())));
        }
        let mut records = Vec::with_capacity(ranges.len());
        for &(twig, range) in ranges {
            let Some(current) = self.twigs.get(&twig) else {
                return Err(refused(format!("twig {twig} is not relocated; its records cannot be punched")));
            };
            let file = if range.relocated { self.relocated.as_ref() } else { Some(&self.main) };
            let written = file.map_or(0, |file| file.sealed_len + file.written as u64);
            let still_read = range.relocated && current.group_start == range.start;
            if range.is_empty() || range.end > written || still_read || self.punched.iter().any(|p| p.range == range) {
                return Err(refused(format!("twig {twig}: {range:?} is not a range a compaction left")));
            }
            records.push(crate::punched::Punched { twig, range });
        }
        // The groups that replaced these ranges are durable before the ranges go.
        if let Some(relocated) = self.relocated.as_mut() {
            relocated.sync()?;
        }
        let Some(log) = self.punch_log.as_mut() else { unreachable!("checked above") };
        log.append(&records)?;
        let mut bytes = 0;
        for record in &records {
            let file = if record.range.relocated {
                self.relocated.as_ref().map(|file| &file.file)
            } else {
                Some(&self.main.file)
            };
            if let Some(file) = file {
                crate::punched::punch_hole(file, record.range)?;
            }
            bytes += record.range.len();
        }
        self.punched.extend_from_slice(&records);
        self.punched_bytes += bytes;
        Ok(bytes)
    }

    /// Lays `twig`'s 2048 slots out as a relocated group (module doc): a
    /// live slot's payload as it is, a dead slot's leaf hash -- `leaf(slot)`
    /// if it names one, else the slot's own (stored, or hashed from its
    /// payload). The leaf hashes are hashed from the group's own bytes, for
    /// the caller to check against the twig before anything is written.
    pub(crate) fn build_group(&self, twig: usize, leaf: impl Fn(usize) -> Option<Hash>) -> io::Result<Group> {
        let base = twig * TWIG_SIZE;
        if base + TWIG_SIZE > self.len() {
            return Err(refused(format!("twig {twig} is not full ({} slots)", self.len())));
        }
        let mut bytes = Vec::new();
        let mut starts = Vec::with_capacity(TWIG_SIZE);
        let mut leaves = Vec::with_capacity(TWIG_SIZE);
        let mut dead = 0u32;
        for slot in base..base + TWIG_SIZE {
            let start = bytes.len();
            starts.push(u32::try_from(start).map_err(|_| refused(format!("twig {twig}'s group passes 4 GiB")))?);
            if self.is_active(slot) {
                let SlotRef::Payload(key, value) = self.read(slot) else {
                    return Err(refused(format!("live slot {slot} has no payload")));
                };
                let len = u32::try_from(value.len()).map_err(|_| refused(format!("slot {slot}'s value passes 4 GiB")))?;
                bytes.push(TAG_LIVE);
                bytes.extend_from_slice(&(slot as u64).to_le_bytes());
                bytes.extend_from_slice(key);
                bytes.extend_from_slice(&len.to_le_bytes());
                bytes.extend_from_slice(value);
                let payload = &bytes[start + RELOCATED_HEAD..];
                leaves.push(hash_leaf(as_hash(&payload[..KEY_LEN]), &payload[KEY_LEN + LEN_LEN..]));
            } else {
                let hash = leaf(slot).unwrap_or_else(|| self.read(slot).leaf_hash());
                bytes.push(TAG_DEAD);
                bytes.extend_from_slice(&(slot as u64).to_le_bytes());
                bytes.extend_from_slice(&hash);
                leaves.push(*as_hash(&bytes[start + RELOCATED_HEAD..start + DEAD_RECORD]));
                dead += 1;
            }
        }
        bytes.push(TAG_END);
        bytes.extend_from_slice(&(twig as u64).to_le_bytes());
        let crc = crc32fast::hash(&bytes);
        bytes.extend_from_slice(&crc.to_le_bytes());
        Ok(Group { twig, bytes, starts: starts.into_boxed_slice(), dead, leaves: leaves.into_boxed_slice(), leaf_root: None })
    }

    /// A root-only group for full twig `twig`, every slot dead: one
    /// [`TAG_ROOT`] record carrying `leaf_root`, which all 2048 slots point
    /// at, and the trailer. The twig's leaves are not known (a kind-3 import).
    pub(crate) fn dead_twig_group(&self, twig: usize, leaf_root: Hash) -> io::Result<Group> {
        let base = twig * TWIG_SIZE;
        if base + TWIG_SIZE > self.len() {
            return Err(refused(format!("twig {twig} is not full ({} slots)", self.len())));
        }
        if let Some(slot) = (base..base + TWIG_SIZE).find(|slot| self.is_active(*slot)) {
            return Err(refused(format!("slot {slot} of root-only twig {twig} is live")));
        }
        let mut bytes = Vec::with_capacity(DEAD_RECORD + TRAILER);
        bytes.push(TAG_ROOT);
        bytes.extend_from_slice(&(base as u64).to_le_bytes());
        bytes.extend_from_slice(&leaf_root);
        bytes.push(TAG_END);
        bytes.extend_from_slice(&(twig as u64).to_le_bytes());
        let crc = crc32fast::hash(&bytes);
        bytes.extend_from_slice(&crc.to_le_bytes());
        Ok(Group {
            twig,
            bytes,
            starts: vec![0; TWIG_SIZE].into_boxed_slice(),
            dead: TWIG_SIZE as u32,
            leaves: Box::new([]),
            leaf_root: Some(leaf_root),
        })
    }

    /// Appends `group` to `entries.relocated` (created on the first one),
    /// makes it durable, then points its twig's 2048 offsets at it. A
    /// failure before the retarget leaves every slot where it was; a group
    /// left complete in the file by one is applied by the next open, which
    /// is harmless, since it holds what the slots hold.
    pub(crate) fn append_group(&mut self, group: Group) -> io::Result<Relocation> {
        self.append_group_durable(group, true)
    }

    /// [`Self::append_group`], written to the file but with its `fsync` left
    /// to the caller when `durable` is false (a compaction under the forest's
    /// lock: [`Self::relocated_sync_handle`] syncs it outside). The slots
    /// point at it at once; nothing may punch their old bytes before it is
    /// durable, which [`Self::punch`] makes sure of.
    pub(crate) fn append_group_durable(&mut self, group: Group, durable: bool) -> io::Result<Relocation> {
        self.main.writable()?;
        let twig = group.twig;
        let base = twig * TWIG_SIZE;
        // What the twig's records take where they are now.
        let old = match self.twigs.get(&twig) {
            Some(relocated) => FileRange {
                relocated: true,
                start: relocated.group_start,
                end: relocated.group_start + relocated.group_len,
            },
            None => {
                let first = self.offsets.at(base);
                let last = self.offsets.at(base + TWIG_SIZE - 1);
                debug_assert_eq!((first | last) & RELOCATED_BIT, 0);
                FileRange { relocated: false, start: first, end: last + main_record_len(self.main.bytes_from(last)) as u64 }
            }
        };
        if self.relocated.is_none() {
            let path = relocated_path(&self.main.path);
            let file = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&path)?;
            self.relocated = Some(LogFile::new(path, file, 0, false));
        }
        let Some(file) = self.relocated.as_mut() else { unreachable!("created above") };
        let start = file.append_unit(&group.bytes)?;
        if durable {
            // Durable before any slot points at it.
            file.sync()?;
        } else {
            // In the file, for a read view's mapping, before any slot points at it.
            file.flush()?;
        }
        let released = self.offsets.is_released(base / OFFSET_SEGMENT_SLOTS);
        if !released {
            for (local, at) in group.starts.iter().enumerate() {
                self.offsets.set(base + local, (start + u64::from(*at)) | RELOCATED_BIT);
            }
        }
        let written = group.bytes.len() as u64;
        let starts = released.then_some(group.starts);
        self.twigs.insert(
            twig,
            RelocatedTwig { group_start: start, starts, group_len: written, dead: group.dead, leaf_root: group.leaf_root },
        );
        self.release_segment_if_relocated(base / OFFSET_SEGMENT_SLOTS);
        Ok(Relocation { written, old })
    }

    /// A second handle on `entries.relocated`, its appends written, for the
    /// caller to `fsync` outside whatever lock guards this store; `None`
    /// without a relocated file.
    pub(crate) fn relocated_sync_handle(&mut self) -> io::Result<Option<File>> {
        match self.relocated.as_mut() {
            None => Ok(None),
            Some(file) => {
                file.flush()?;
                file.file.try_clone().map(Some)
            }
        }
    }

    /// Seals the tail now (tests: exercise the chunked reads without
    /// appending 256 MB).
    #[cfg(test)]
    fn seal_now(&mut self) -> io::Result<()> {
        self.main.seal_tail()
    }
}

/// A `[key 32][len u32][value]` record at the start of `bytes`.
fn payload_at(bytes: &[u8]) -> SlotRef<'_> {
    let len = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
    if len == HASH_ONLY_LEN {
        return SlotRef::HashOnly(as_hash(&bytes[..KEY_LEN]));
    }
    let len = len as usize;
    SlotRef::Payload(as_hash(&bytes[..KEY_LEN]), &bytes[KEY_LEN + LEN_LEN..KEY_LEN + LEN_LEN + len])
}

fn as_hash(bytes: &[u8]) -> &Hash {
    bytes.try_into().expect("a 32-byte range")
}

/// `read_exact`, with a short read (a torn tail) as `false` and any other
/// error passed on: an I/O error is not a torn group (audit 2026-10 E-6).
fn read_whole(reader: &mut impl std::io::Read, buf: &mut [u8]) -> io::Result<bool> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error),
    }
}

/// Opens `entries.relocated` at `path`, if there is one, and retargets
/// `offsets` (the main file's, one per kept slot) to every complete group in
/// it, in file order, so the latest group of a twig wins; `twigs` records
/// each relocated twig with its `entries.log` offsets.
///
/// A group whose CRC fails is skipped, not applied, and the walk goes on (the
/// groups after it may hold twigs whose main records are punched); a run of
/// such groups at the end of the file is a torn tail and is cut. The walk
/// stops at the first group that is torn (a short read; any other read error
/// fails the open), is not
/// exactly one twig's 2048 slots in order, or names a twig not wholly within
/// the kept slots (an open that keeps a shorter prefix, or a main file cut
/// short); with `truncate` the file is cut there, as a torn tail of the main
/// file is. Losing a group loses nothing in this stage: `entries.log` still
/// holds every slot's record, and nothing is punched.
///
/// A complete group is applied when it agrees with `active` (the
/// checkpoint's bits): its live records only say where a slot's unchanged
/// content is, but its dead records stand for kills, and a group written
/// after kills no checkpoint holds yet (compaction running ahead of
/// persistence, then a crash) names as dead a slot `active` has live. Such a
/// group is skipped -- kept in the file, not applied -- and the twig's slots
/// keep their records in `entries.log` (audit 2026-10 E-3).
fn open_relocated(
    path: &Path,
    offsets: &mut [u64],
    active: &[u64],
    twigs: &mut BTreeMap<usize, RelocatedTwig>,
    holes: &[FileRange],
    truncate: bool,
) -> io::Result<Option<LogFile>> {
    let mut file = match OpenOptions::new().read(true).write(truncate).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let len = file.metadata()?.len();
    let mut good = 0u64;
    let mut group_starts = Vec::new();
    // Groups that name a twig past the kept slots: skipped, and with
    // `truncate` disarmed (their CRC broken in place) once the walk is done,
    // so a later open that keeps more slots never applies them to the records
    // appended in their place.
    let mut stale: Vec<u64> = Vec::new();
    // The end of the last group whose CRC holds, and the group count then: a
    // run of failing groups at the end of the file is a torn tail and is cut.
    let mut sound = (0u64, 0usize);
    {
        file.seek(io::SeekFrom::Start(0))?;
        let mut reader = std::io::BufReader::with_capacity(8 << 20, &mut file);
        let mut starts = vec![0u64; TWIG_SIZE];
        let mut value = Vec::new();
        let is_active = |slot: usize| active.get(slot / 64).is_some_and(|word| word >> (slot % 64) & 1 == 1);
        let mut holes = holes.iter().peekable();
        'groups: loop {
            // An earlier group of a twig compacted again, punched (stage 3).
            while let Some(hole) = holes.peek().filter(|hole| hole.start <= good) {
                if hole.start == good && hole.end <= len {
                    reader.seek_relative((hole.end - good) as i64)?;
                    good = hole.end;
                }
                holes.next();
            }
            let group_start = good;
            let mut at = good;
            let mut crc = crc32fast::Hasher::new();
            let mut dead_hash_count = 0u32;
            let mut kills_a_live_slot = false;
            let mut twig = None;
            let mut root_only = None;
            for local in 0..TWIG_SIZE {
                let mut head = [0u8; RELOCATED_HEAD];
                if at + RELOCATED_HEAD as u64 > len || !read_whole(&mut reader, &mut head)? {
                    break 'groups;
                }
                let slot = u64::from_le_bytes(head[1..9].try_into().expect("8 bytes")) as usize;
                let expected = *twig.get_or_insert(slot / TWIG_SIZE) * TWIG_SIZE + local;
                if slot != expected {
                    break 'groups;
                }
                crc.update(&head);
                starts[local] = at;
                match head[0] {
                    // A root-only group: one record for the whole twig.
                    TAG_ROOT if local == 0 => {
                        let mut hash = [0u8; 32];
                        if at + DEAD_RECORD as u64 > len || !read_whole(&mut reader, &mut hash)? {
                            break 'groups;
                        }
                        crc.update(&hash);
                        starts.fill(at);
                        dead_hash_count = TWIG_SIZE as u32;
                        kills_a_live_slot = (slot..slot + TWIG_SIZE).any(is_active);
                        root_only = Some(hash);
                        at += DEAD_RECORD as u64;
                        break;
                    }
                    TAG_LIVE => {
                        let mut header = [0u8; KEY_LEN + LEN_LEN];
                        if at + (RELOCATED_HEAD + KEY_LEN + LEN_LEN) as u64 > len || !read_whole(&mut reader, &mut header)? {
                            break 'groups;
                        }
                        let value_len = u32::from_le_bytes([header[32], header[33], header[34], header[35]]) as u64;
                        let end = at + (RELOCATED_HEAD + KEY_LEN + LEN_LEN) as u64 + value_len;
                        if end > len {
                            break 'groups;
                        }
                        value.resize(value_len as usize, 0);
                        if !read_whole(&mut reader, &mut value)? {
                            break 'groups;
                        }
                        crc.update(&header);
                        crc.update(&value);
                        at = end;
                    }
                    TAG_DEAD => {
                        let mut hash = [0u8; 32];
                        if at + DEAD_RECORD as u64 > len || !read_whole(&mut reader, &mut hash)? {
                            break 'groups;
                        }
                        crc.update(&hash);
                        dead_hash_count += 1;
                        kills_a_live_slot |= is_active(slot);
                        at += DEAD_RECORD as u64;
                    }
                    _ => break 'groups,
                }
            }
            let Some(twig) = twig else { break };
            let mut trailer = [0u8; TRAILER];
            if at + TRAILER as u64 > len || !read_whole(&mut reader, &mut trailer)? {
                break;
            }
            crc.update(&trailer[..9]);
            if trailer[0] != TAG_END || u64::from_le_bytes(trailer[1..9].try_into().expect("8 bytes")) != twig as u64 {
                break;
            }
            at += TRAILER as u64;
            // A whole group whose CRC fails (one disarmed below, or a damaged
            // one) is skipped, not the end of the file: the groups after it
            // may hold twigs whose main records are punched. A twig left
            // without its group is refused by the caller if it needs one.
            let base = twig * TWIG_SIZE;
            if u32::from_le_bytes(trailer[9..13].try_into().expect("4 bytes")) != crc.finalize() {
                group_starts.push(group_start);
                good = at;
                continue;
            }
            sound = (at, group_starts.len() + 1);
            if base + TWIG_SIZE > offsets.len() {
                stale.push(at - 4);
                group_starts.push(group_start);
                good = at;
                continue;
            }
            if kills_a_live_slot {
                group_starts.push(group_start);
                good = at;
                continue;
            }
            let main = &mut offsets[base..base + TWIG_SIZE];
            let entry = twigs.entry(twig).or_insert_with(|| RelocatedTwig {
                group_start,
                starts: None,
                group_len: 0,
                dead: 0,
                leaf_root: None,
            });
            entry.group_start = group_start;
            entry.group_len = at - group_start;
            entry.dead = dead_hash_count;
            entry.leaf_root = root_only;
            for (offset, start) in main.iter_mut().zip(&starts) {
                *offset = start | RELOCATED_BIT;
            }
            group_starts.push(group_start);
            good = at;
        }
    }
    if sound.0 < good {
        good = sound.0;
        group_starts.truncate(sound.1);
    }
    if truncate && good < len {
        file.set_len(good)?;
    }
    if truncate && !stale.is_empty() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            for crc_at in &stale {
                let mut crc = [0u8; 4];
                file.read_exact_at(&mut crc, *crc_at)?;
                file.write_all_at(&[!crc[0], !crc[1], !crc[2], !crc[3]], *crc_at)?;
            }
            file.sync_data()?;
        }
    }
    let mut log = LogFile::new(path.to_path_buf(), file, good, false);
    log.seal_existing(&group_starts)?;
    Ok(Some(log))
}

/// The applying thread's page faults in a batch append, per structure.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct AppendFaults {
    /// The record bytes copied into the tail buffer.
    pub(crate) entries: u64,
    /// The offsets' segments.
    pub(crate) offsets: u64,
    /// The active bits.
    pub(crate) bits: u64,
}

/// The tree's entries, wherever they live.
///
/// One per tree, read on every key lookup: the file variant (two
/// [`LogFile`]s) is kept inline rather than boxed, a few hundred bytes once
/// against a pointer chase on the hot path.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum Entries {
    /// Every entry in the heap.
    Heap(Vec<Entry>),
    /// Entries in the append-only file; offsets and active bits in the heap.
    File(FileEntries),
}

impl Entries {
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Heap(entries) => entries.len(),
            Self::File(file) => file.len(),
        }
    }

    /// `slot`'s content: its payload, or only its leaf hash.
    pub(crate) fn read(&self, slot: usize) -> SlotRef<'_> {
        match self {
            Self::Heap(entries) => {
                let entry = &entries[slot];
                if entry.hash_only { SlotRef::HashOnly(&entry.key) } else { SlotRef::Payload(&entry.key, &entry.value) }
            }
            Self::File(file) => file.read(slot),
        }
    }

    /// The key of a slot that has its payload: every slot the key index
    /// names (they are live), and every slot appended since the undo horizon.
    /// A hash-only slot has none; it reads as the null hash, which no key
    /// lookup matches, and a debug build stops there.
    pub(crate) fn key(&self, slot: usize) -> Hash {
        let key = match self {
            Self::Heap(entries) => (!entries[slot].hash_only).then_some(&entries[slot].key),
            Self::File(file) => file.key(slot),
        };
        match key {
            Some(key) => *key,
            None => {
                debug_assert!(false, "the key of hash-only slot {slot} was read");
                NULL_HASH
            }
        }
    }

    /// Read hints for [`Self::key`] of `slot`, a stage at a time
    /// ([`crate::index::KeyRead`]); they change nothing.
    #[inline]
    pub(crate) fn prefetch_key(&self, slot: usize, stage: crate::index::KeyRead) {
        match self {
            Self::Heap(entries) => {
                if stage == crate::index::KeyRead::Record
                    && let Some(entry) = entries.get(slot)
                {
                    crate::index::prefetch_line(&entry.key);
                }
            }
            Self::File(file) => file.prefetch_key(slot, stage),
        }
    }

    /// The value of a slot that has its payload ([`Self::key`]); a
    /// hash-only slot reads as empty, and a debug build stops there.
    pub(crate) fn value(&self, slot: usize) -> &[u8] {
        match self.read(slot) {
            SlotRef::Payload(_, value) => value,
            SlotRef::HashOnly(_) => {
                debug_assert!(false, "the value of hash-only slot {slot} was read");
                &[]
            }
        }
    }

    /// `slot`'s key and value, `None` for a hash-only slot.
    pub(crate) fn payload(&self, slot: usize) -> Option<(&Hash, &[u8])> {
        match self.read(slot) {
            SlotRef::Payload(key, value) => Some((key, value)),
            SlotRef::HashOnly(_) => None,
        }
    }

    /// Whether `slot` keeps only its leaf hash.
    pub(crate) fn is_hash_only(&self, slot: usize) -> bool {
        matches!(self.read(slot), SlotRef::HashOnly(_))
    }

    pub(crate) fn is_active(&self, slot: usize) -> bool {
        match self {
            Self::Heap(entries) => entries[slot].active,
            Self::File(file) => file.is_active(slot),
        }
    }

    pub(crate) fn set_active(&mut self, slot: usize, active: bool) {
        match self {
            Self::Heap(entries) => entries[slot].active = active,
            Self::File(file) => file.set_active(slot, active),
        }
    }

    pub(crate) fn entry(&self, slot: usize) -> SlotEntry {
        let content = match self.read(slot) {
            SlotRef::Payload(key, value) => SlotContent::Payload { key: *key, value: value.to_vec() },
            SlotRef::HashOnly(hash) => SlotContent::HashOnly { leaf_hash: *hash },
        };
        SlotEntry { content, active: self.is_active(slot) }
    }

    /// Appends a dead slot that keeps only its leaf hash (a heap tree
    /// rebuilt from a compacted tree's snapshot); refused in the file, where
    /// such a slot exists only in a relocated group.
    /// The leaf root of a root-only twig of the file ([`TAG_ROOT`]); `None`
    /// in the heap (the tree's twig keeps it there).
    pub(crate) fn dead_twig_root(&self, twig: usize) -> Option<Hash> {
        match self {
            Self::Heap(_) => None,
            Self::File(file) => file.dead_twig_root(twig),
        }
    }

    pub(crate) fn push_hash_only(&mut self, leaf_hash: Hash) -> io::Result<()> {
        match self {
            Self::Heap(entries) => {
                entries.push(Entry { key: leaf_hash, value: Vec::new(), active: false, hash_only: true });
                Ok(())
            }
            Self::File(_) => Err(refused("a hash-only slot cannot be appended to the entry file".to_owned())),
        }
    }

    /// Bytes of `entries.relocated` in complete groups; 0 in the heap.
    pub(crate) fn relocated_len(&self) -> u64 {
        match self {
            Self::Heap(_) => 0,
            Self::File(file) => file.relocated_len(),
        }
    }

    /// [`Self::push`] on borrowed bytes for every record of `records` in order, counting
    /// the applying thread's page faults per structure into `faults` (the
    /// heap's all go to `entries`).
    pub(crate) fn push_batch<'a>(
        &mut self,
        records: impl Iterator<Item = (&'a Hash, &'a [u8])> + Clone,
        faults: &mut AppendFaults,
    ) -> io::Result<()> {
        match self {
            Self::Heap(entries) => {
                let at = crate::prefault::thread_faults();
                entries.extend(records.map(|(key, value)| Entry { key: *key, value: value.to_vec(), active: true, hash_only: false }));
                faults.entries += crate::prefault::thread_faults().saturating_sub(at);
                Ok(())
            }
            Self::File(file) => {
                #[cfg(feature = "failpoints")]
                if let Some(keep) = failpoints::take(&file.main.path) {
                    file.push_batch(records.take(keep), faults)?;
                    return Err(failpoints::injected());
                }
                file.push_batch(records, faults)
            }
        }
    }

    /// [`Self::push_batch`] for `count` records, the `k`-th of them
    /// `record(k)`, written on the worker pool (`N42_QMDB_PARALLEL_APPLY`):
    /// the same entries in the same order.
    #[cfg(feature = "rayon")]
    pub(crate) fn push_batch_parallel<'a>(
        &mut self,
        count: usize,
        record: &(impl Fn(usize) -> (&'a Hash, &'a [u8]) + Sync),
    ) -> io::Result<()> {
        use rayon::prelude::*;
        match self {
            Self::Heap(entries) => {
                entries.par_extend((0..count).into_par_iter().with_min_len(1024).map(|k| {
                    let (key, value) = record(k);
                    Entry { key: *key, value: value.to_vec(), active: true, hash_only: false }
                }));
                Ok(())
            }
            Self::File(file) => {
                #[cfg(feature = "failpoints")]
                if let Some(keep) = failpoints::take(&file.main.path) {
                    file.push_batch_parallel(count.min(keep), record)?;
                    return Err(failpoints::injected());
                }
                file.push_batch_parallel(count, record)
            }
        }
    }

    /// [`Self::push_batch_parallel`] for `count` records laid out by
    /// `starts` (`N42_QMDB_APPLY_FAST`; [`FileEntries::push_batch_prepared`]):
    /// the same entries in the same order, and, in a file store, the offset
    /// each record was written at into `out` (left empty in the heap).
    #[cfg(feature = "rayon")]
    pub(crate) fn push_batch_prepared<'a>(
        &mut self,
        count: usize,
        starts: &[u64],
        record: &(impl Fn(usize) -> (&'a Hash, &'a [u8]) + Sync),
        out: &mut Vec<u64>,
    ) -> io::Result<()> {
        match self {
            Self::Heap(_) => {
                out.clear();
                self.push_batch_parallel(count, record)
            }
            Self::File(file) => {
                #[cfg(feature = "failpoints")]
                if let Some(keep) = failpoints::take(&file.main.path) {
                    let keep = count.min(keep);
                    file.push_batch_prepared(keep, &starts[..=keep], record, out)?;
                    return Err(failpoints::injected());
                }
                file.push_batch_prepared(count, starts, record, out)
            }
        }
    }

    /// Appends a live entry as the next slot.
    pub(crate) fn push(&mut self, key: Hash, value: Vec<u8>) -> io::Result<()> {
        match self {
            Self::Heap(entries) => {
                entries.push(Entry { key, value, active: true, hash_only: false });
                Ok(())
            }
            Self::File(file) => {
                #[cfg(feature = "failpoints")]
                if failpoints::take(&file.main.path).is_some() {
                    return Err(failpoints::injected());
                }
                file.push(&key, &value)
            }
        }
    }

    pub(crate) fn truncate(&mut self, len: usize) -> io::Result<()> {
        match self {
            Self::Heap(entries) => {
                entries.truncate(len);
                Ok(())
            }
            Self::File(file) => {
                #[cfg(feature = "failpoints")]
                if failpoints::take_truncate(&file.main.path) {
                    return Err(failpoints::injected());
                }
                file.truncate(len)
            }
        }
    }

    /// `slot`'s read-view location ([`FileEntries::location`]); `None` in
    /// the heap, past the last slot, or for a hash-only slot.
    pub(crate) fn file_offset(&self, slot: usize) -> Option<u64> {
        match self {
            Self::Heap(_) => None,
            Self::File(file) => file.location(slot),
        }
    }

    pub(crate) fn reserve(&mut self, additional: usize) {
        match self {
            Self::Heap(entries) => entries.reserve(additional),
            Self::File(file) => file.reserve(additional),
        }
    }

    /// Clears the active flag of every slot `held` names: one write a slot,
    /// in the heap as in the file, so the cost is the block's and not the
    /// state's (the heap used to scan a bitmap over every slot).
    /// The live bits, 64 slots a word, of a file store; `None` for the heap.
    pub(crate) fn active_words_mut(&mut self) -> Option<&mut [u64]> {
        match self {
            Self::Heap(_) => None,
            Self::File(file) => Some(file.active.as_mut_slice()),
        }
    }

    pub(crate) fn retire(&mut self, held: &[Option<u64>]) {
        match self {
            Self::Heap(entries) => {
                for slot in held.iter().flatten() {
                    let entry = &mut entries[*slot as usize];
                    debug_assert!(entry.active, "the index named an inactive slot");
                    entry.active = false;
                }
            }
            Self::File(file) => {
                for slot in held.iter().flatten() {
                    debug_assert!(file.is_active(*slot as usize), "the index named an inactive slot");
                    file.set_active(*slot as usize, false);
                }
            }
        }
    }

    /// Makes the file's appends durable; nothing to do for the heap.
    pub(crate) fn sync(&mut self) -> io::Result<()> {
        match self {
            Self::Heap(_) => Ok(()),
            Self::File(file) => file.sync(),
        }
    }

    /// Writes the file's pending appends and returns a handle to fsync
    /// later, outside the tree's lock; `None` for the heap.
    pub(crate) fn flush_for_sync(&mut self) -> io::Result<Option<File>> {
        match self {
            Self::Heap(_) => Ok(None),
            Self::File(file) => file.flush_for_sync().map(Some),
        }
    }

    /// [`FileEntries::take_unwritten`]; `None` for the heap.
    pub(crate) fn take_unwritten(&mut self) -> io::Result<Option<OffLockWrite>> {
        match self {
            Self::Heap(_) => Ok(None),
            Self::File(file) => file.take_unwritten().map(Some),
        }
    }

    pub(crate) fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Heap(entries) => Ok(Self::Heap(entries.clone())),
            Self::File(file) => file.duplicate().map(Self::File),
        }
    }

    /// The active bits, one per slot, 64 to a word (built from the entries
    /// in the heap).
    pub(crate) fn active_bits(&self) -> Vec<u64> {
        match self {
            Self::Heap(entries) => {
                let mut bits = vec![0u64; entries.len().div_ceil(64)];
                for (slot, entry) in entries.iter().enumerate() {
                    if entry.active {
                        bits[slot / 64] |= 1 << (slot % 64);
                    }
                }
                bits
            }
            Self::File(file) => file.active_bits().to_vec(),
        }
    }

    /// The store's size ([`EntryStoreStats`]); `live_slots` is `live`, the
    /// caller's count (a scan here would be linear in the slots), and
    /// `index_bytes` is left to the tree.
    pub(crate) fn stats(&self, live: usize) -> EntryStoreStats {
        match self {
            Self::Heap(entries) => EntryStoreStats {
                mode: EntryStoreMode::Heap,
                total_slots: entries.len() as u64,
                live_slots: live as u64,
                file_bytes: (entries.capacity() * std::mem::size_of::<Entry>()) as u64,
                ..EntryStoreStats::default()
            },
            Self::File(file) => file.stats(live),
        }
    }

    /// Where the entries are, for a caller deciding whether to move them.
    pub(crate) fn file_path(&self) -> Option<&Path> {
        match self {
            Self::Heap(_) => None,
            Self::File(file) => Some(file.path()),
        }
    }

    /// A lock-free reader of the file's slot offsets; `None` in the heap.
    pub(crate) fn offsets_reader(&self) -> Option<OffsetsReader> {
        match self {
            Self::Heap(_) => None,
            Self::File(file) => Some(file.offsets_reader()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_readonly_historical_prefix_preserves_the_live_entry_file() {
        let path = scratch("readonly-prefix");
        let mut file = FileEntries::create(&path).unwrap();
        for n in 0..4u8 {
            file.push(&[n; 32], &[n; 8]).unwrap();
        }
        file.sync().unwrap();
        let before = std::fs::read(&path).unwrap();
        let (old, kept) = FileEntries::open_existing_readonly(&path, 2, &[3]).unwrap();
        assert_eq!(kept, 2);
        assert_eq!(old.key(1), Some(&[1; 32]));
        assert_eq!(old.value(1), &[1; 8]);
        drop(old);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let (_, kept) = FileEntries::open_existing(&path, 4, &[15]).unwrap();
        assert_eq!(kept, 4);
    }

    fn scratch(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("n42-entry-store-{name}-{}", std::process::id())).join("entries.log")
    }

    fn offlock_key(i: usize) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[..8].copy_from_slice(&(i as u64).to_le_bytes());
        k
    }

    fn offlock_push(file: &mut FileEntries, range: std::ops::Range<usize>) {
        for i in range {
            file.push(&offlock_key(i), &vec![(i % 251) as u8; 1 + i % 200]).unwrap();
        }
    }

    /// Writes `job` on a thread of its own after `delay`, as the
    /// persistence does with no lock held.
    fn offlock_write_later(job: OffLockWrite, delay: std::time::Duration) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            std::thread::sleep(delay);
            job.write_and_sync().unwrap();
        })
    }

    /// `N42_QMDB_ENTRY_FLUSH_OFFLOCK`: the same appends, flushed under the
    /// lock in one store and handed to off-lock writers in the other --
    /// with appends, a seal and a cut landing while a write is out --
    /// leave the same file, byte for byte, reading back the same records.
    #[test]
    fn an_off_lock_write_leaves_the_same_file_as_a_flush_under_the_lock() {
        let (a_path, b_path) = (scratch("offlock-same-a"), scratch("offlock-same-b"));
        let mut a = FileEntries::create(&a_path).unwrap();
        let mut b = FileEntries::create(&b_path).unwrap();
        let delay = std::time::Duration::from_millis(30);

        offlock_push(&mut a, 0..300);
        offlock_push(&mut b, 0..300);
        a.flush_for_sync().unwrap().sync_data().unwrap();
        let job = b.take_unwritten().unwrap();
        assert_eq!(job.len() as u64, b.main.len_bytes, "the whole tail is handed out");
        // Appends while the write is out land past its bytes.
        let writer = offlock_write_later(job, delay);
        offlock_push(&mut a, 300..600);
        offlock_push(&mut b, 300..600);
        writer.join().unwrap();

        // A write out while the appends cross a seal (1 MiB in the tests):
        // the seal waits for it.
        a.flush_for_sync().unwrap().sync_data().unwrap();
        let job = b.take_unwritten().unwrap();
        let writer = offlock_write_later(job, delay);
        offlock_push(&mut a, 600..9000);
        offlock_push(&mut b, 600..9000);
        assert!(!b.main.chunks.is_empty(), "the appends sealed a chunk");
        writer.join().unwrap();

        // A write out while a cut reaches below its bytes: the cut waits.
        a.flush_for_sync().unwrap().sync_data().unwrap();
        let job = b.take_unwritten().unwrap();
        let writer = offlock_write_later(job, delay);
        a.truncate(8_500).unwrap();
        b.truncate(8_500).unwrap();
        offlock_push(&mut a, 20_000..20_100);
        offlock_push(&mut b, 20_000..20_100);
        writer.join().unwrap();

        a.sync().unwrap();
        b.take_unwritten().unwrap().write_and_sync().unwrap();
        assert_eq!(b.main.in_flight.pending(), 0);
        assert_eq!(std::fs::read(&a_path).unwrap(), std::fs::read(&b_path).unwrap(), "byte-identical files");
        let slots = b.len() as u64;
        let bits = vec![u64::MAX; (slots as usize).div_ceil(64)];
        let (reopened, kept) = FileEntries::open_existing_readonly(&b_path, slots, &bits).unwrap();
        assert_eq!(kept, slots);
        for slot in [0usize, 299, 8_499, 8_500, 8_599] {
            assert_eq!(reopened.key(slot), a.key(slot));
            assert_eq!(reopened.value(slot), a.value(slot));
        }
    }

    /// A flush, a sync or a cut under the lock returns only once an
    /// off-lock write handed out before it has landed.
    #[test]
    fn a_flush_or_a_cut_waits_for_an_off_lock_write() {
        let path = scratch("offlock-wait");
        let mut file = FileEntries::create(&path).unwrap();
        offlock_push(&mut file, 0..50);
        let writer = offlock_write_later(file.take_unwritten().unwrap(), std::time::Duration::from_millis(50));
        file.flush_for_sync().unwrap();
        assert_eq!(file.main.in_flight.pending(), 0, "the flush waited for the write");
        assert_eq!(std::fs::metadata(&path).unwrap().len(), file.main.len_bytes);
        writer.join().unwrap();

        offlock_push(&mut file, 50..100);
        let writer = offlock_write_later(file.take_unwritten().unwrap(), std::time::Duration::from_millis(50));
        file.truncate(20).unwrap();
        writer.join().unwrap();
        let cut = file.main.len_bytes;
        assert_eq!(std::fs::metadata(&path).unwrap().len(), cut, "no write grew the file past the cut");
    }

    /// A process that stops between the take and the write leaves the file
    /// an interrupted flush under the lock leaves: the records before the
    /// take, nothing of the tail. A write that fails (or is dropped) hands
    /// its bytes back to the next one.
    #[test]
    fn an_off_lock_write_interrupted_before_it_lands_is_an_interrupted_flush() {
        let path = scratch("offlock-interrupted");
        let mut file = FileEntries::create(&path).unwrap();
        offlock_push(&mut file, 0..4);
        file.sync().unwrap();
        let flushed = std::fs::read(&path).unwrap();
        offlock_push(&mut file, 4..8);
        let job = file.take_unwritten().unwrap();
        // What a restart would find now.
        assert_eq!(std::fs::read(&path).unwrap(), flushed);
        let (reopened, kept) = FileEntries::open_existing_readonly(&path, 8, &[0xff]).unwrap();
        assert_eq!(kept, 4, "the unwritten tail is not on the file");
        drop(reopened);

        drop(job);
        let again = file.take_unwritten().unwrap();
        assert_eq!(again.len() as u64, file.main.len_bytes - flushed.len() as u64, "the dropped bytes come back");
        again.write_and_sync().unwrap();
        let (_, kept) = FileEntries::open_existing_readonly(&path, 8, &[0xff]).unwrap();
        assert_eq!(kept, 8);

        // Nothing pending: the write is empty, its fsync still runs.
        let empty = file.take_unwritten().unwrap();
        assert!(empty.is_empty());
        empty.write_and_sync().unwrap();
    }

    #[test]
    fn the_file_store_reads_back_what_it_appended_across_remaps_and_truncations() {
        let mut file = FileEntries::create(&scratch("roundtrip")).unwrap();
        let key = |i: usize| {
            let mut k = [0u8; 32];
            k[..8].copy_from_slice(&(i as u64).to_le_bytes());
            k
        };
        for i in 0..1000 {
            file.push(&key(i), &vec![(i % 256) as u8; 1 + i % 50]).unwrap();
        }
        assert_eq!(file.len(), 1000);
        assert_eq!(file.value(999), &vec![(999 % 256) as u8; 1 + 999 % 50][..]);
        assert_eq!(file.key(17), Some(&key(17)));
        assert!(file.is_active(17));
        file.set_active(17, false);
        assert!(!file.is_active(17));
        // Seal a chunk, then read through the chunk and the tail both.
        file.seal_now().unwrap();
        for i in 1000..1200 {
            file.push(&key(i), &[7u8; 3]).unwrap();
        }
        let slot = 500usize;
        assert_eq!(file.value(slot), &vec![(slot % 256) as u8; 1 + slot % 50][..]);
        assert_eq!(file.value(1100), &[7u8; 3]);
        // Truncate into the sealed chunk, then append over it.
        file.truncate(800).unwrap();
        assert_eq!(file.len(), 800);
        file.push(&key(9000), &[9u8; 4]).unwrap();
        assert_eq!(file.len(), 801);
        assert_eq!(file.value(800), &[9u8; 4]);
        assert_eq!(file.value(799), &vec![(799 % 256) as u8; 1 + 799 % 50][..]);
        assert!(file.is_active(800));
        let mut copy = file.duplicate().unwrap();
        assert_eq!(copy.len(), 801);
        assert_eq!(copy.value(800), &[9u8; 4]);
        assert!(!copy.is_active(17));
        // The copy is read-only: it neither appends to nor cuts the file.
        let bytes = std::fs::metadata(&file.main.path).unwrap().len();
        assert_eq!(copy.push(&key(9001), &[1u8; 2]).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(copy.truncate(10).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(copy.len(), 801);
        file.sync().unwrap();
        assert!(std::fs::metadata(&file.main.path).unwrap().len() >= bytes);
        // The original is untouched by the copy and still appends.
        file.push(&key(9002), &[2u8; 2]).unwrap();
        assert_eq!(file.len(), 802);
    }

    /// The file store must be the heap store to every caller: same roots
    /// block after block, same snapshots, same undo behaviour, same proofs.
    #[test]
    fn a_file_backed_tree_matches_a_heap_tree_through_blocks_reverts_and_proofs() {
        use crate::qmdb_compat::{QmdbCompatTree, QmdbOperation};
        let key = |n: u64| {
            let mut k = [0u8; 32];
            k[..8].copy_from_slice(&n.to_le_bytes());
            k
        };
        // A block: keys `base..base+n` set to a value tagged by the block,
        // sorted by key as the block path requires.
        let block = |base: u64, n: u64, tag: u8| -> Vec<QmdbOperation> {
            let mut ops: Vec<QmdbOperation> =
                (base..base + n).map(|i| QmdbOperation { key: key(i), value: Some(vec![tag; 40 + (i % 7) as usize]) }).collect();
            ops.sort_unstable_by_key(|op| op.key);
            ops
        };
        let mut heap = QmdbCompatTree::new();
        let mut file = QmdbCompatTree::new();
        // Seed both before the move, so the move copies a non-empty set.
        for tree in [&mut heap, &mut file] {
            tree.apply_sorted_ops(block(0, 5000, 1)).unwrap();
        }
        file.set_entry_file(&scratch("parity")).unwrap();
        assert!(file.entry_file().is_some());
        assert_eq!(heap.root(), file.root());

        let mut undos = Vec::new();
        for b in 0..12u64 {
            // Overlapping ranges: every block retires some slots and appends
            // across twig boundaries.
            let ops = block(b * 900, 3000, 10 + b as u8);
            let (root_h, undo_h) = heap.apply_sorted_ops_recorded(ops.clone()).unwrap();
            let (root_f, undo_f) = file.apply_sorted_ops_recorded(ops).unwrap();
            assert_eq!(root_h, root_f, "block {b}");
            // The file tree's record names the same slots but carries no
            // content (it reads a key at revival instead).
            assert!(undo_f.slots_only && !undo_h.slots_only);
            assert_eq!(undo_h.prev_next_slot, undo_f.prev_next_slot);
            assert_eq!(undo_h.appended_keys, undo_f.appended_keys);
            assert_eq!(
                undo_h.retired_slots().collect::<Vec<_>>(),
                undo_f.retired_slots().collect::<Vec<_>>(),
                "retired slots of block {b}"
            );
            assert_eq!(heap.snapshot(), file.snapshot(), "snapshot after block {b}");
            undos.push(undo_f);
        }
        assert_eq!(heap.get(&key(1234)), file.get(&key(1234)));
        assert_eq!(heap.prove(&key(1234)), file.prove(&key(1234)));
        // Revert the last three blocks on both, newest first -- the file
        // tree from its slot-only records, the heap tree from the same
        // records (a heap tree revives from a slot-only record by reading
        // the key too).
        for undo in undos.iter().rev().take(3) {
            heap.apply_undo(undo).unwrap();
            file.apply_undo(undo).unwrap();
            assert_eq!(heap.root(), file.root());
            assert_eq!(heap.next_slot(), file.next_slot());
        }
        // A slot-only record from another history is refused: its appended
        // keys are not what the slots hold.
        let mut foreign = undos[5].clone();
        foreign.prev_next_slot = file.next_slot() - foreign.appended_keys.len() as u64;
        assert!(file.apply_undo(&foreign).is_err());
        assert_eq!(heap.snapshot(), file.snapshot(), "after the reverts");
        // A different block on the reverted state, then the file's clone
        // reads the same state.
        let ops = block(777, 2500, 99);
        assert_eq!(heap.apply_sorted_ops(ops.clone()).unwrap(), file.apply_sorted_ops(ops).unwrap());
        let copy = file.clone();
        assert_eq!(copy.root(), file.root());
        assert_eq!(copy.snapshot(), file.snapshot());
        assert_eq!(copy.prove(&key(800)), heap.prove(&key(800)));
    }

    /// `entry_stats` matches a count by hand over the snapshot after
    /// appends, rewrites (retirements), deletions and an undo, in both modes.
    #[test]
    fn entry_stats_match_a_hand_count_in_both_modes() {
        use crate::qmdb_compat::{QmdbCompatTree, QmdbOperation};
        let key = |n: u64| {
            let mut k = [0u8; 32];
            k[..8].copy_from_slice(&n.to_le_bytes());
            k
        };
        // Keys `base..base+n`: set, or deleted when `tag` is 0.
        let block = |base: u64, n: u64, tag: u8| -> Vec<QmdbOperation> {
            let mut ops: Vec<QmdbOperation> = (base..base + n)
                .map(|i| QmdbOperation { key: key(i), value: (tag != 0).then(|| vec![tag; 60 + (i % 13) as usize]) })
                .collect();
            ops.sort_unstable_by_key(|op| op.key);
            ops
        };
        let check = |tree: &QmdbCompatTree, mode: EntryStoreMode| {
            let stats = tree.entry_stats();
            let snap = tree.snapshot();
            let live = snap.entries.iter().filter(|e| e.active).count() as u64;
            assert_eq!(stats.mode, mode);
            assert_eq!(stats.total_slots, tree.next_slot());
            assert_eq!(stats.total_slots, snap.entries.len() as u64);
            assert_eq!(stats.live_slots, live);
            assert_eq!(stats.live_slots, tree.len() as u64);
            assert_eq!(stats.index_bytes, tree.index_bytes() as u64);
            assert!(stats.index_bytes > 0);
            assert_eq!(stats.bytes_per_live_slot(), stats.file_bytes / live.max(1));
            match mode {
                EntryStoreMode::File => {
                    let records: u64 = snap.entries.iter().map(|e| (KEY_LEN + LEN_LEN + e.value.len()) as u64).sum();
                    assert_eq!(stats.file_bytes, records);
                    let segments = stats.total_slots.div_ceil(crate::prefault::OFFSET_SEGMENT_SLOTS as u64);
                    assert_eq!(stats.offsets_bytes, segments * crate::prefault::OFFSET_SEGMENT_SLOTS as u64 * 8);
                    // A chunk is sealed at the last record that fits it.
                    assert!(stats.chunks * (CHUNK_BYTES as u64 / 2) <= records, "chunks of at least half a chunk's bytes");
                }
                EntryStoreMode::Heap => {
                    assert_eq!(stats.offsets_bytes, 0);
                    assert_eq!(stats.chunks, 0);
                    assert!(stats.file_bytes >= stats.total_slots * std::mem::size_of::<Entry>() as u64);
                }
            }
            stats
        };
        let mut heap = QmdbCompatTree::new();
        let mut file = QmdbCompatTree::new();
        file.set_entry_file(&scratch("stats")).unwrap();
        assert_eq!(check(&file, EntryStoreMode::File).total_slots, 0);
        let mut undo = None;
        for (b, (base, n, tag)) in [(0, 6000, 1), (2000, 6000, 2), (1000, 1500, 0), (5000, 9000, 3)].into_iter().enumerate() {
            for (tree, mode) in [(&mut heap, EntryStoreMode::Heap), (&mut file, EntryStoreMode::File)] {
                let (_, record) = tree.apply_sorted_ops_recorded(block(base, n, tag)).unwrap();
                check(tree, mode);
                if mode == EntryStoreMode::File && b == 3 {
                    undo = Some(record);
                }
            }
        }
        let (h, f) = (heap.entry_stats(), file.entry_stats());
        assert_eq!((h.total_slots, h.live_slots), (f.total_slots, f.live_slots));
        // 14,000 keys, 1,500 of them deleted; 21,000 records appended.
        assert_eq!(f.live_slots, 12_500);
        assert_eq!(f.total_slots, 21_000);
        assert!(f.chunks >= 1, "the records cross a test chunk");
        // An undo cuts the file and revives the retired slots.
        file.apply_undo(&undo.unwrap()).unwrap();
        let after = check(&file, EntryStoreMode::File);
        assert_eq!(after.total_slots, 12_000);
        assert_eq!(after.live_slots, 6_500);
        drop(file);
        if let Some(dir) = scratch("stats").parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// Trimming a twig keeps the world root and every proof of a live key,
    /// never touches a twig within the window, and a tree keeps working
    /// (new blocks, snapshots) with trimmed twigs in it.
    #[test]
    fn trimmed_twigs_keep_the_root_and_the_proofs_of_live_keys() {
        use crate::qmdb_compat::{QmdbCompatTree, QmdbOperation};
        use crate::TWIG_SIZE;
        let key = |n: u64| {
            let mut k = [0u8; 32];
            k[..8].copy_from_slice(&n.to_le_bytes());
            k
        };
        let block = |base: u64, n: u64, tag: u8| -> Vec<QmdbOperation> {
            let mut ops: Vec<QmdbOperation> =
                (base..base + n).map(|i| QmdbOperation { key: key(i), value: Some(vec![tag; 20]) }).collect();
            ops.sort_unstable_by_key(|op| op.key);
            ops
        };
        let mut tree = QmdbCompatTree::new();
        // Three twigs' worth of keys, then every one of them rewritten: the
        // first three twigs are all dead, the last ones live.
        let n = 3 * TWIG_SIZE as u64;
        tree.apply_sorted_ops(block(0, n, 1)).unwrap();
        let cursor_after_first = tree.next_slot();
        tree.apply_sorted_ops(block(0, n, 2)).unwrap();
        let root = tree.root();
        let proof = tree.prove(&key(5)).unwrap();
        assert_eq!(tree.trimmed_twigs(), 0);
        // Nothing before the first block's cursor was retired before it.
        assert_eq!(tree.trim_dead_twigs(cursor_after_first), 0, "the retirements are at the second block's cursor");
        // With the window past the second block, the three dead twigs go.
        let trimmed = tree.trim_dead_twigs(tree.next_slot() + 1);
        assert_eq!(trimmed, 3);
        assert_eq!(tree.trimmed_twigs(), 3);
        assert_eq!(tree.root(), root);
        assert_eq!(tree.prove(&key(5)), Some(proof));
        let snap = tree.snapshot();
        assert_eq!(snap.entries.len() as u64, 2 * n);
        // Life goes on: another block, and the root still matches a tree
        // that was never trimmed.
        let mut untrimmed = QmdbCompatTree::from_snapshot(&snap).unwrap();
        let ops = block(10, 100, 3);
        assert_eq!(tree.apply_sorted_ops(ops.clone()).unwrap(), untrimmed.apply_sorted_ops(ops).unwrap());
        // A file-backed tree trims the same way.
        let mut file = QmdbCompatTree::from_snapshot(&snap).unwrap();
        file.set_entry_file(&scratch("trim")).unwrap();
        assert_eq!(file.trim_dead_twigs(file.next_slot() + 1), 3);
        assert_eq!(file.root(), root);
    }

    fn key_n(n: u64) -> Hash {
        let mut k = [0u8; 32];
        k[..8].copy_from_slice(&n.to_le_bytes());
        k
    }

    /// Keys `keys` set to a value tagged by `tag` (or deleted when `tag` is
    /// 0), sorted as the block path requires.
    fn ops_of(keys: impl Iterator<Item = u64>, tag: u8) -> Vec<crate::qmdb_compat::QmdbOperation> {
        let mut ops: Vec<_> = keys
            .map(|i| crate::qmdb_compat::QmdbOperation { key: key_n(i), value: (tag != 0).then(|| vec![tag; 30 + (i % 11) as usize]) })
            .collect();
        ops.sort_unstable_by_key(|op| op.key);
        ops
    }

    fn remove_scratch(name: &str) {
        if let Some(dir) = scratch(name).parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// Stage 3: a twig compacted twice has both earlier ranges punched (its
    /// `entries.log` records and its first group); the holes read as zeros,
    /// a second punch of either or of the live group is refused, and a
    /// reopen skips the holes and reads every slot from the latest group.
    #[test]
    fn punched_ranges_read_as_zeros_and_a_reopen_skips_them() {
        let name = "punch-reopen";
        let path = scratch(name);
        let mut file = FileEntries::create(&path).unwrap();
        for i in 0..3 * TWIG_SIZE as u64 {
            file.push(&key_n(i), &[(i % 250) as u8; 20]).unwrap();
        }
        for slot in (0..TWIG_SIZE).filter(|slot| slot % 3 != 0) {
            file.set_active(slot, false);
        }
        let group = file.build_group(0, |_| None).unwrap();
        let first = file.append_group_durable(group, false).unwrap();
        assert!(!first.old.relocated);
        // Not written to the main file yet: refused.
        assert!(file.punch(&[(0, first.old)]).is_err());
        file.sync().unwrap();
        for slot in (0..TWIG_SIZE).filter(|slot| slot % 6 == 0) {
            file.set_active(slot, false);
        }
        let group = file.build_group(0, |_| None).unwrap();
        let second = file.append_group(group).unwrap();
        assert!(second.old.relocated);
        let live_group = FileRange { relocated: true, start: second.old.end, end: second.old.end + second.written };
        assert!(file.punch(&[(0, live_group)]).is_err(), "the live group");
        assert!(file.punch(&[(1, FileRange { relocated: false, start: 0, end: 10 })]).is_err(), "twig 1 is not relocated");
        let punched = file.punch(&[(0, first.old), (0, second.old)]).unwrap();
        assert_eq!(punched, first.old.len() + second.old.len());
        assert!(file.punch(&[(0, first.old)]).is_err(), "punched already");
        let main = std::fs::read(&path).unwrap();
        assert!(main[first.old.start as usize..first.old.end as usize].iter().all(|b| *b == 0));
        assert_eq!(main[first.old.end as usize..][..32], key_n(TWIG_SIZE as u64), "the next twig's first key");
        let moved = std::fs::read(relocated_path(&path)).unwrap();
        assert!(moved[..second.old.end as usize].iter().all(|b| *b == 0));
        let active = file.active_bits().to_vec();
        let expected: Vec<_> = (0..3 * TWIG_SIZE).map(|slot| (file.is_active(slot), file.read(slot).leaf_hash())).collect();
        assert_eq!(file.stats(0).punched_bytes, punched);
        drop(file);

        let (reopened, kept) = FileEntries::open_existing(&path, 3 * TWIG_SIZE as u64, &active).unwrap();
        assert_eq!(kept, 3 * TWIG_SIZE as u64);
        for (slot, expected) in expected.iter().enumerate() {
            assert_eq!((reopened.is_active(slot), reopened.read(slot).leaf_hash()), *expected, "slot {slot}");
        }
        assert_eq!(reopened.stats(0).punched_bytes, punched);
        let dead = (0..TWIG_SIZE).filter(|slot| !(slot % 3 == 0 && slot % 6 != 0)).count();
        assert_eq!(reopened.relocated_dead(0), Some(dead as u32));
        drop(reopened);
        // A prefix that ends inside the punched twig cannot be read.
        assert!(FileEntries::open_existing_readonly(&path, (TWIG_SIZE / 2) as u64, &active).is_err());
        // A read-only prefix of two twigs reads twig 0 from its group.
        let (prefix, kept) = FileEntries::open_existing_readonly(&path, 2 * TWIG_SIZE as u64, &active).unwrap();
        assert_eq!(kept, 2 * TWIG_SIZE as u64);
        assert_eq!(prefix.read(3).leaf_hash(), expected[3].1);
        drop(prefix);
        remove_scratch(name);
    }

    /// Stage 4: once every twig of an offsets segment is relocated, the
    /// segment is released and its twigs keep `u32` starts from their group's
    /// base (4 B a slot); reads, a second compaction of one of its twigs, a
    /// punch and a reopen all go through them.
    #[test]
    fn a_fully_relocated_segment_keeps_u32_starts_and_reads_the_same() {
        let name = "release-segment";
        let path = scratch(name);
        let mut file = FileEntries::create(&path).unwrap();
        let slots = OFFSET_SEGMENT_SLOTS + TWIG_SIZE;
        for i in 0..slots as u64 {
            file.push(&key_n(i), &[(i % 199) as u8; 3]).unwrap();
        }
        for slot in (0..OFFSET_SEGMENT_SLOTS).filter(|slot| slot % 2 == 1) {
            file.set_active(slot, false);
        }
        file.sync().unwrap();
        let sample: Vec<usize> = (0..slots).step_by(97).chain([0, OFFSET_SEGMENT_SLOTS - 1, OFFSET_SEGMENT_SLOTS]).collect();
        // A live slot keeps a location through the compaction; a dead one is
        // hash-only after it.
        let before: Vec<_> = sample.iter().map(|slot| (file.read(*slot).leaf_hash(), file.is_active(*slot))).collect();
        let kept_bytes = file.stats(0).offsets_bytes;
        let twigs = OFFSET_SEGMENT_SLOTS / TWIG_SIZE;
        let mut freed = Vec::new();
        for twig in 0..twigs {
            assert!(!file.offsets.is_released(0), "released before twig {twig}");
            let group = file.build_group(twig, |_| None).unwrap();
            freed.push((twig, file.append_group_durable(group, false).unwrap().old));
        }
        assert!(file.offsets.is_released(0));
        let stats = file.stats(0);
        assert_eq!(stats.offsets_bytes, kept_bytes - (OFFSET_SEGMENT_SLOTS * 8) as u64 + (OFFSET_SEGMENT_SLOTS * 4) as u64);
        let check = |file: &FileEntries| {
            for (slot, expected) in sample.iter().zip(&before) {
                assert_eq!((file.read(*slot).leaf_hash(), file.location(*slot).is_some()), *expected, "slot {slot}");
            }
        };
        check(&file);
        // A twig of the released segment compacted again moves its starts.
        file.set_active(4, false);
        let group = file.build_group(0, |_| None).unwrap();
        freed.push((0, file.append_group(group).unwrap().old));
        assert!(file.location(4).is_none() && file.location(6).is_some());
        file.punch(&freed).unwrap();
        let active = file.active_bits().to_vec();
        let after: Vec<_> = sample.iter().map(|slot| file.read(*slot).leaf_hash()).collect();
        drop(file);
        let (reopened, kept) = FileEntries::open_existing(&path, slots as u64, &active).unwrap();
        assert_eq!(kept, slots as u64);
        assert!(reopened.offsets.is_released(0));
        for (slot, expected) in sample.iter().zip(&after) {
            assert_eq!(reopened.read(*slot).leaf_hash(), *expected, "slot {slot} after the reopen");
        }
        drop(reopened);
        remove_scratch(name);
    }

    /// A group whose CRC fails in the middle of `entries.relocated` is
    /// skipped, not the end of the walk: a later group still applies.
    #[test]
    fn a_failing_group_mid_file_is_skipped_and_later_groups_apply() {
        let name = "crc-mid";
        let path = scratch(name);
        let mut file = FileEntries::create(&path).unwrap();
        for i in 0..3 * TWIG_SIZE as u64 {
            file.push(&key_n(i), &[7u8; 12]).unwrap();
        }
        for slot in (0..2 * TWIG_SIZE).filter(|slot| slot % 2 == 0) {
            file.set_active(slot, false);
        }
        let group = file.build_group(0, |_| None).unwrap();
        let first = file.append_group(group).unwrap();
        let group = file.build_group(1, |_| None).unwrap();
        file.append_group(group).unwrap();
        file.sync().unwrap();
        let active = file.active_bits().to_vec();
        drop(file);
        // Break a byte of the first group's CRC.
        let mut bytes = std::fs::read(relocated_path(&path)).unwrap();
        bytes[first.written as usize - 1] ^= 0xff;
        std::fs::write(relocated_path(&path), &bytes).unwrap();
        let (reopened, _) = FileEntries::open_existing(&path, 3 * TWIG_SIZE as u64, &active).unwrap();
        assert_eq!(reopened.relocated_dead(0), None, "the broken group is not applied");
        assert_eq!(reopened.relocated_dead(1), Some(TWIG_SIZE as u32 / 2), "the one after it is");
        assert_eq!(reopened.value(TWIG_SIZE + 1), &[7u8; 12]);
        drop(reopened);
        remove_scratch(name);
    }

    /// A truncation into a relocated twig is refused by the store itself,
    /// and one above it goes through.
    #[test]
    fn the_store_refuses_to_truncate_into_a_relocated_twig() {
        let name = "truncate-relocated";
        let mut file = FileEntries::create(&scratch(name)).unwrap();
        for i in 0..3 * TWIG_SIZE as u64 {
            file.push(&key_n(i), &[1u8; 9]).unwrap();
        }
        for slot in (0..TWIG_SIZE).step_by(2) {
            file.set_active(slot, false);
        }
        let group = file.build_group(0, |_| None).unwrap();
        assert_eq!(group.dead as usize, TWIG_SIZE / 2);
        let done = file.append_group(group).unwrap();
        assert_eq!(done.old, FileRange { relocated: false, start: 0, end: (TWIG_SIZE * (KEY_LEN + LEN_LEN + 9)) as u64 });
        assert!(file.is_hash_only(0) && !file.is_hash_only(1));
        assert_eq!(file.key(1), Some(&key_n(1)));
        assert_eq!(file.value(1), &[1u8; 9]);
        // A read view names a relocated live record by its key's offset in
        // entries.relocated (after slot 0's dead record and slot 1's head), and
        // a hash-only slot not at all.
        assert_eq!(file.location(1), Some((DEAD_RECORD + RELOCATED_HEAD) as u64 | RELOCATED_LOCATION));
        assert_eq!(file.location(0), None);
        assert_eq!(file.location(TWIG_SIZE), Some((TWIG_SIZE * (KEY_LEN + LEN_LEN + 9)) as u64));
        let error = file.truncate(TWIG_SIZE - 1).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(file.len(), 3 * TWIG_SIZE);
        file.truncate(TWIG_SIZE + 5).unwrap();
        assert_eq!(file.len(), TWIG_SIZE + 5);
        assert_eq!(file.value(TWIG_SIZE + 4), &[1u8; 9]);
        // A recreated store drops the relocated file left beside it.
        drop(file);
        assert!(relocated_path(&scratch(name)).exists());
        drop(FileEntries::create(&scratch(name)).unwrap());
        assert!(!relocated_path(&scratch(name)).exists());
        remove_scratch(name);
    }

    /// Compaction moves bytes and keeps slots: a compacted file tree has the
    /// heap tree's root, twig roots and proofs through compactions, more
    /// blocks, a second compaction of a relocated twig, snapshots, a reopen
    /// from the two files, and a torn or corrupted last group.
    #[test]
    fn a_compacted_file_tree_matches_a_heap_tree_through_blocks_snapshots_and_reopens() {
        use crate::qmdb_compat::{QmdbCompatTree, QmdbSnapshot};
        let name = "compact-parity";
        let n = 6 * TWIG_SIZE as u64;
        let mut heap = QmdbCompatTree::new();
        let mut file = QmdbCompatTree::new();
        file.set_entry_file(&scratch(name)).unwrap();
        let both = |heap: &mut QmdbCompatTree, file: &mut QmdbCompatTree, ops: Vec<crate::qmdb_compat::QmdbOperation>| {
            let root = heap.apply_sorted_ops(ops.clone()).unwrap();
            assert_eq!(file.apply_sorted_ops(ops).unwrap(), root);
        };
        both(&mut heap, &mut file, ops_of(0..n, 1));
        // Two of three keys rewritten (their first slots die), every tenth
        // deleted: the first six twigs are 70% dead, scattered.
        both(&mut heap, &mut file, ops_of((0..n).filter(|i| i % 3 != 0), 2));
        both(&mut heap, &mut file, ops_of((0..n).filter(|i| i % 10 == 0), 0));
        let check = |heap: &QmdbCompatTree, file: &QmdbCompatTree| {
            assert_eq!(heap.root(), file.root());
            assert_eq!(heap.twig_roots(), file.twig_roots());
            for i in (0..n).step_by(97) {
                assert_eq!(heap.prove(&key_n(i)), file.prove(&key_n(i)), "proof of key {i}");
            }
            // A deleted key proves absent in both.
            assert_eq!(file.prove(&key_n(10)), None);
            assert_eq!(heap.prove(&key_n(10)), None);
        };
        // Evicted twigs rehash from the entries for proofs (`twig_leaf_nodes`).
        file.evict_twig_nodes(file.next_slot());
        let (root, twig_roots) = (file.root(), file.twig_roots());
        let before = file.entry_stats();
        assert_eq!(before.relocated_bytes, 0);
        // A heap tree has nothing to compact.
        assert_eq!(heap.compact_twigs(heap.next_slot(), 0.5, usize::MAX).unwrap(), Default::default());
        // Nothing qualifies past the horizon, or above the threshold.
        assert_eq!(file.compact_twigs(TWIG_SIZE as u64 - 1, 0.5, usize::MAX).unwrap().twigs, 0);
        // No undo record is held: no horizon (`u64::MAX`).
        assert_eq!(file.compact_twigs(u64::MAX, 0.95, usize::MAX).unwrap().twigs, 0);
        let first = file.compact_twigs(u64::MAX, 0.5, usize::MAX).unwrap();
        assert_eq!(first.twigs, 6, "the six twigs of the first block");
        assert!(first.bytes_written < first.bytes_reclaimable, "{first:?}");
        assert_eq!((file.root(), file.twig_roots()), (root, twig_roots));
        check(&heap, &file);
        let stats = file.entry_stats();
        assert_eq!(stats.relocated_bytes, first.bytes_written);
        assert_eq!((stats.file_bytes, stats.total_slots, stats.live_slots), (before.file_bytes, before.total_slots, before.live_slots));
        assert_eq!(stats.bytes_per_live_slot(), (stats.file_bytes + stats.relocated_bytes) / stats.live_slots);
        // Already relocated, nothing died since: not a candidate again,
        // whatever the threshold.
        assert_eq!(file.compact_twigs(6 * TWIG_SIZE as u64, 0.0, usize::MAX).unwrap().twigs, 0);

        // The snapshot carries the dead slots' leaf hashes and rebuilds the
        // same root, in the heap and moved into a fresh file; it has no
        // serialized form.
        let snap: QmdbSnapshot = file.snapshot();
        let hash_only = snap.first_hash_only_slot().expect("a hash-only slot");
        assert!(!snap.entries[hash_only as usize].active);
        assert!(heap.snapshot().first_hash_only_slot().is_none());
        assert!(bincode::serialize(&snap).is_err());
        assert!(file.has_hash_only_slots() && !heap.has_hash_only_slots());
        let mut rebuilt = QmdbCompatTree::from_snapshot(&snap).unwrap();
        assert!(rebuilt.has_hash_only_slots());
        check(&heap, &rebuilt);
        rebuilt.set_entry_file(&scratch("compact-rebuilt")).unwrap();
        assert!(rebuilt.has_hash_only_slots());
        check(&heap, &rebuilt);
        drop(rebuilt);
        remove_scratch("compact-rebuilt");

        // More blocks on top: live slots of relocated twigs retire, appends go on.
        both(&mut heap, &mut file, ops_of((0..n).filter(|i| i % 3 == 0 && i % 10 != 0), 3));
        check(&heap, &file);
        // Twig 0's slots that died since are past the threshold now: the
        // second group reads the first one's records.
        let reloc_before = file.relocated_len();
        let second = file.compact_twigs(u64::MAX, 0.2, 1).unwrap();
        assert_eq!(second.twigs, 1);
        assert_eq!(file.relocated_len(), reloc_before + second.bytes_written);
        assert!(second.bytes_written < second.bytes_reclaimable, "{second:?}");
        check(&heap, &file);
        both(&mut heap, &mut file, ops_of(n..n + 3000, 4));
        check(&heap, &file);

        // Reopen from the two files.
        file.sync_entries().unwrap();
        let (next_slot, active, reloc_len) = (file.next_slot(), file.active_bits(), file.relocated_len());
        let path = scratch(name);
        let reopen = || QmdbCompatTree::from_entry_file(&path, next_slot, &active).unwrap();
        let (reopened, kept) = reopen();
        assert_eq!(kept, next_slot);
        assert_eq!(reopened.relocated_len(), reloc_len);
        check(&heap, &reopened);
        drop(reopened);
        // A torn trailing group is cut on open, and nothing is lost.
        let relocated = relocated_path(&path);
        let bytes = std::fs::read(&relocated).unwrap();
        assert_eq!(bytes.len() as u64, reloc_len);
        let mut torn = bytes.clone();
        torn.extend_from_slice(&bytes[..700]);
        std::fs::write(&relocated, &torn).unwrap();
        let (reopened, _) = reopen();
        assert_eq!(reopened.relocated_len(), reloc_len);
        assert_eq!(std::fs::metadata(&relocated).unwrap().len(), reloc_len);
        check(&heap, &reopened);
        drop(reopened);
        // A last group that fails its CRC is cut: twig 0 falls back to its
        // first group, which holds the same leaves.
        let mut corrupt = bytes.clone();
        let at = corrupt.len() - TRAILER - 20;
        corrupt[at] ^= 0xff;
        std::fs::write(&relocated, &corrupt).unwrap();
        let (reopened, _) = reopen();
        assert_eq!(reopened.relocated_len(), reloc_len - second.bytes_written);
        check(&heap, &reopened);
        // A read-only reopen of the full file leaves it as it is.
        drop(reopened);
        std::fs::write(&relocated, &torn).unwrap();
        let (readonly, _) = QmdbCompatTree::from_entry_file_readonly(&path, next_slot, &active).unwrap();
        assert_eq!(readonly.relocated_len(), reloc_len);
        assert_eq!(std::fs::metadata(&relocated).unwrap().len(), torn.len() as u64);
        check(&heap, &readonly);
        drop(readonly);
        drop(file);
        remove_scratch(name);
    }

    /// Audit 2026-10 E-6: only a short read is a torn tail. Any other error
    /// reading `entries.relocated` (EIO; here, the name being a directory)
    /// fails the open instead of dropping every group from there on.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_relocated_read_error_other_than_a_short_read_fails_the_open() {
        use crate::qmdb_compat::QmdbCompatTree;
        let name = "relocated-read-error";
        let mut file = QmdbCompatTree::new();
        file.set_entry_file(&scratch(name)).unwrap();
        file.apply_sorted_ops(ops_of(0..64, 1)).unwrap();
        file.sync_entries().unwrap();
        let (next_slot, active) = (file.next_slot(), file.active_bits());
        drop(file);
        let path = scratch(name);
        std::fs::create_dir_all(relocated_path(&path).join("in-the-way")).unwrap();
        let err = QmdbCompatTree::from_entry_file_readonly(&path, next_slot, &active).expect_err("the read error surfaces");
        assert!(!err.to_string().is_empty());
        let _ = std::fs::remove_dir_all(relocated_path(&path));
        remove_scratch(name);
    }

    /// Audit 2026-10 E-3: a group can be written for kills no checkpoint
    /// holds yet. A restart from the checkpoint before them must not take
    /// that group: a slot the checkpoint has live would point at a dead
    /// record (hash only). The group is skipped and the slot's record in the
    /// main file stands.
    #[test]
    fn a_group_whose_kills_the_checkpoint_does_not_hold_is_skipped_on_open() {
        use crate::qmdb_compat::QmdbCompatTree;
        let name = "compact-undurable-kill";
        let n = 2 * TWIG_SIZE as u64;
        let mut heap = QmdbCompatTree::new();
        let mut file = QmdbCompatTree::new();
        file.set_entry_file(&scratch(name)).unwrap();
        let both = |heap: &mut QmdbCompatTree, file: &mut QmdbCompatTree, ops: Vec<crate::qmdb_compat::QmdbOperation>| {
            let root = heap.apply_sorted_ops(ops.clone()).unwrap();
            assert_eq!(file.apply_sorted_ops(ops).unwrap(), root);
        };
        both(&mut heap, &mut file, ops_of(0..n, 1));
        // The durable checkpoint: every first-block slot live.
        file.sync_entries().unwrap();
        let (next_slot, active) = (file.next_slot(), file.active_bits());
        // A block nothing makes durable kills most of the first twigs, and a
        // compaction records those kills in a group.
        both(&mut heap, &mut file, ops_of((0..n).filter(|i| i % 4 != 0), 2));
        let report = file.compact_twigs(u64::MAX, 0.5, usize::MAX).unwrap();
        assert!(report.twigs > 0, "{report:?}");
        file.sync_entries().unwrap();
        drop(file);

        // The restart from the durable checkpoint: the slots it has live
        // read their records, and the tree is the one before the kills.
        let path = scratch(name);
        let (reopened, kept) = QmdbCompatTree::from_entry_file(&path, next_slot, &active).expect("the open skips the group");
        assert_eq!(kept, next_slot);
        let mut before = QmdbCompatTree::new();
        before.apply_sorted_ops(ops_of(0..n, 1)).unwrap();
        assert_eq!(reopened.root(), before.root());
        assert_eq!(reopened.prove(&key_n(1)), before.prove(&key_n(1)));
        drop(reopened);
        remove_scratch(name);
    }

    /// The undo horizon `compact_twigs` respects keeps every undo inside it
    /// applicable; an undo past it -- a cut into a relocated twig, or the
    /// revival of a hash-only slot -- is refused before anything changes.
    #[test]
    fn undo_across_a_compacted_boundary_is_refused_and_unreachable_within_the_horizon() {
        use crate::qmdb_compat::{BlockUndo, QmdbCompatTree, QmdbUndoError};
        let name = "compact-undo";
        let n = 4 * TWIG_SIZE as u64;
        let mut heap = QmdbCompatTree::new();
        let mut file = QmdbCompatTree::new();
        file.set_entry_file(&scratch(name)).unwrap();
        for (keys, tag) in [((0..n).collect::<Vec<_>>(), 1u8), ((0..n).filter(|i| i % 4 != 0).collect(), 2)] {
            let ops = ops_of(keys.into_iter(), tag);
            assert_eq!(heap.apply_sorted_ops(ops.clone()).unwrap(), file.apply_sorted_ops(ops).unwrap());
        }
        // Three more blocks, each retiring slots in the first twigs, with
        // their undo records held: the horizon is the oldest one's cursor.
        let mut undos = Vec::new();
        for b in 0..3u64 {
            let ops = ops_of((b * 1000..b * 1000 + 1500).filter(|i| i % 4 != 0), 10 + b as u8);
            let (root, undo_h) = heap.apply_sorted_ops_recorded(ops.clone()).unwrap();
            let (root_f, undo_f) = file.apply_sorted_ops_recorded(ops).unwrap();
            assert_eq!(root, root_f);
            undos.push((undo_h, undo_f));
        }
        let horizon = undos[0].1.prev_next_slot;
        let report = file.compact_twigs(horizon, 0.5, usize::MAX).unwrap();
        assert!(report.twigs >= 1, "{report:?}");
        assert_eq!(heap.root(), file.root());
        // Every held record still applies, newest first, and the trees agree.
        for (undo_h, undo_f) in undos.iter().rev() {
            heap.apply_undo(undo_h).unwrap();
            file.apply_undo(undo_f).unwrap();
            assert_eq!(heap.root(), file.root());
            assert_eq!(heap.next_slot(), file.next_slot());
        }
        // A record that would cut below the horizon, into a relocated twig.
        let root = file.root();
        let cut = BlockUndo { prev_next_slot: 0, slots_only: true, ..Default::default() };
        assert!(matches!(file.apply_undo(&cut), Err(QmdbUndoError::RelocatedTwig { prev: 0, .. })));
        // A record that would revive a hash-only slot: a dead slot of the
        // compacted twig 0.
        let dead = (0..TWIG_SIZE as u64).find(|slot| file.slot_active(*slot) == Some(false)).unwrap();
        let revive = BlockUndo { prev_next_slot: file.next_slot(), slots_only: true, slots: vec![dead], ..Default::default() };
        assert_eq!(file.apply_undo(&revive), Err(QmdbUndoError::HashOnlySlot { slot: dead }));
        assert_eq!(file.root(), root);
        assert_eq!(heap.root(), root);
        drop(file);
        remove_scratch(name);
    }
}
