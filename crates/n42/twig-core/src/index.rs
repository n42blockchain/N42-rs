// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A compact key -> slot index for the QMDB tree (`docs/QMDB_UPGRADE_PLAN.md`, stage 1b).
//!
//! The `HashMap<[u8; 32], u64>` it replaces holds the key itself: 40 bytes an entry before the
//! table's slack, ~60 bytes a live key in practice, 3 GB at 50 million keys. The key is already in
//! the entry store, at the slot the index names, so this index keeps only a fingerprint of it:
//!
//! - 256 shards by a seeded mix of `key[0..8]`, so a block's appends insert per shard in
//!   parallel; the shard is seeded like the fingerprint, because keys are hashes a sender can
//!   grind, and shards chosen by `key[0]` let ~12.6M ground keys fill one shard and halt every
//!   node at the same block;
//! - in each shard an open-addressing table of `u64` buckets, `fingerprint:24 | slot + 1:40`
//!   (zero marks an empty bucket), linear probing, load at most 3/4 (10.7-21 bytes a key);
//! - the fingerprint is 24 bits of a seeded mix of `key[8..16]` (keys are hashes a sender can
//!   grind; the seed is per process and the index is never persisted), and a bucket's home is the
//!   fingerprint's top bits, so growing a table needs no key: every bucket carries its home;
//! - every fingerprint match is confirmed against the key the entry store holds at that slot
//!   (`key_at`), so a lookup is exact. A hit costs that one read, which a caller reading the value
//!   pays anyway; a miss confirms only on a full 24-bit fingerprint collision.
//!
//! Limits: a slot below 2^40 - 1 (1.1 trillion appends) and a shard below 2^24 buckets
//! (about 3.2 billion live keys in all); an insert past either returns an [`IndexError`],
//! which the tree's apply reports (and the forest above it treats as fatal).

use crate::Hash;

const SHARDS: usize = 256;
const FP_BITS: u32 = 24;
const SLOT_BITS: u32 = 40;
const SLOT_MASK: u64 = (1 << SLOT_BITS) - 1;
/// The largest slot (or, in a [`SharedOffsetIndex`], byte offset) a bucket can name.
pub(crate) const MAX_SLOT: u64 = SLOT_MASK - 1;
/// [`MAX_SLOT`], public: the largest value a [`SharedOffsetIndex`] holds.
pub const MAX_INDEX_VALUE: u64 = MAX_SLOT;
const MIN_BITS: u32 = 4;
/// How many keys ahead a batch lookup prefetches its bucket.
const PREFETCH_AHEAD: usize = 8;
/// [`TagIndex::get_batch_ahead`]'s distances, counted from the key
/// being confirmed: its bucket is prefetched [`PIPE_BUCKET`] keys ahead, read
/// [`PIPE_LOCATE`] keys ahead (the candidate's location then asked for), and
/// the record asked for [`PIPE_RECORD`] keys ahead: each miss has eight
/// keys' work to land in.
const PIPE_BUCKET: usize = 24;
const PIPE_LOCATE: usize = 16;
const PIPE_RECORD: usize = 8;

/// The stage of a key read [`TagIndex::get_batch_ahead`] asks to be
/// prefetched, ahead of `key_at`: a store whose key read is two dependent
/// loads (a slot's location, then its record) has the first started
/// [`PIPE_LOCATE`] keys ahead and the second [`PIPE_RECORD`] keys ahead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyRead {
    /// What locates the slot's record (an offsets table's word).
    Locate,
    /// The record's key.
    Record,
}

/// A read hint for the cache line at `ptr` (a no-op off x86_64). It reads
/// nothing and never faults, so any address is safe to pass.
#[inline(always)]
pub(crate) fn prefetch_line<T>(ptr: *const T) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: a prefetch is a hint: it reads nothing architecturally and
    // never faults, whatever the address.
    unsafe {
        core::arch::x86_64::_mm_prefetch(ptr as *const i8, core::arch::x86_64::_MM_HINT_T0)
    };
    #[cfg(not(target_arch = "x86_64"))]
    let _ = ptr;
}
/// Keys a task of [`TagIndex::get_batch_chunked`] and
/// [`TagIndex::get_batch_ahead`] takes (the tree's `LEAF_CHUNK`).
const GET_CHUNK: usize = 1024;

/// `TagIndex::get_batch_ahead_at`'s place for a key it did not find.
pub(crate) const NOT_FOUND_AT: u32 = u32::MAX;
const MAX_BITS: u32 = FP_BITS;

/// A random seed per process, taken from std's randomly keyed hasher.
fn seed() -> u64 {
    static SEED: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SEED.get_or_init(|| {
        use std::hash::{BuildHasher, Hasher};
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(0x6e34_325f_6964_7832);
        hasher.finish()
    })
}

/// Why the index refused an insert.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IndexError {
    /// A shard would grow past its bucket limit.
    #[error("QMDB key index shard over 2^{max_bits} buckets ({len} keys)")]
    ShardFull {
        /// The shard's bucket limit, as a power of two.
        max_bits: u32,
        /// The keys it was asked to hold.
        len: usize,
    },
    /// A slot (or byte offset) does not fit the bucket's 40-bit field.
    #[error("QMDB slot {0} beyond the key index's 40 bits")]
    SlotTooLarge(u64),
    /// A batch too large to group by shard.
    #[error("QMDB key index batch of {0} keys is too large")]
    BatchTooLarge(usize),
}

/// A second per-process seed, for the shard choice: derived from [`seed`]
/// but not equal to it, so the shard and the fingerprint mixes differ.
fn shard_seed() -> u64 {
    static SEED: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SEED.get_or_init(|| seed().rotate_left(29) ^ 0x9e37_79b9_7f4a_7c15)
}

/// `N42_INDEX_SHARD_KEY0=1` (bench-only, default off, read once): new
/// indexes choose the shard by `key[0]` and walk a sorted batch as one
/// contiguous run a shard, as before the seeded shards -- the attribution
/// knob for their cost on a fleet pair. It gives back the hardening (a sender
/// can grind keys into one shard and fill it), so never on a product node.
/// The shard choice lives only in memory: the index is rebuilt from the
/// entry store at start-up and never persisted, and the seeded choice is
/// per process anyway, so either mode reads the same files.
fn key0_from_env() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_INDEX_SHARD_KEY0", false))
}

/// The shard of `key`: [`shard_of`], or `key[0]` in the key0 mode
/// ([`key0_from_env`]).
#[inline]
fn shard_in(key0: bool, key: &Hash) -> usize {
    if key0 {
        key[0] as usize
    } else {
        shard_of(key)
    }
}

/// Where each shard's run starts in a batch sorted by key, shards chosen by
/// `key[0]` (`starts[SHARDS]` is `n`): the key0 mode's walk, every shard's
/// keys one contiguous run.
fn key0_runs<'k>(n: usize, key: impl Fn(usize) -> &'k Hash) -> Box<[usize; SHARDS + 1]> {
    let mut starts = Box::new([0usize; SHARDS + 1]);
    let mut at = 0usize;
    for (shard, start) in starts.iter_mut().enumerate().take(SHARDS) {
        *start = at;
        while at < n && key(at)[0] as usize == shard {
            at += 1;
        }
    }
    starts[SHARDS] = n;
    debug_assert_eq!(at, n, "batch sorted by key");
    starts
}

/// The key's shard: the top byte of a seeded mix (murmur3's finalizer) of
/// `key[0..8]`. Without the seed a sender cannot aim keys at one shard.
#[inline]
fn shard_of(key: &Hash) -> usize {
    let mut x = u64::from_le_bytes([key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]]) ^ shard_seed();
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^= x >> 33;
    (x >> 56) as usize
}

/// Keys per unit of [`partition_by_shard`]'s parallel passes.
const PARTITION_CHUNK: usize = 8192;

/// A raw pointer the partition's and the batches' parallel passes write
/// through, each to positions no other task writes.
struct SyncPtr<T>(*mut T);

// By hand: a derive would ask `T: Copy`.
impl<T> Clone for SyncPtr<T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> Copy for SyncPtr<T> {}

// SAFETY: only used for writes to disjoint positions of one allocation that
// outlives the parallel pass (see each use).
unsafe impl<T: Send> Send for SyncPtr<T> {}
// SAFETY: as above.
unsafe impl<T: Send> Sync for SyncPtr<T> {}

impl<T> SyncPtr<T> {
    /// The pointer to position `at` (a method, so a closure captures the
    /// whole `SyncPtr` rather than its raw-pointer field).
    #[inline]
    const fn at(self, at: usize) -> *mut T {
        self.0.wrapping_add(at)
    }
}

/// A batch's items grouped by shard: shard `s`'s are
/// `items[starts[s]..starts[s + 1]]`, in batch order.
struct ShardRuns<T> {
    items: Vec<T>,
    starts: Box<[usize; SHARDS + 1]>,
}

/// `item(i)` for every `i < n`, grouped by `shard(key(i))` and copied
/// into one contiguous run a shard (a stable counting sort), so each
/// shard's pass reads its items in sequence. Both passes -- the shards and
/// their counts, then the scatter -- run on the worker pool, a chunk of
/// [`PARTITION_CHUNK`] positions a task; only the prefix sums over the
/// chunks' counts are serial.
fn partition_by_shard<'k, T: Send>(
    n: usize,
    shard: impl Fn(&Hash) -> usize + Sync,
    key: impl Fn(usize) -> &'k Hash + Sync,
    item: impl Fn(usize) -> T + Sync,
) -> Result<ShardRuns<T>, IndexError> {
    if u32::try_from(n).is_err() {
        return Err(IndexError::BatchTooLarge(n));
    }
    let mut shards = vec![0u8; n];
    let count = |(chunk, out): (usize, &mut [u8])| -> [u32; SHARDS] {
        let mut counts = [0u32; SHARDS];
        let base = chunk * PARTITION_CHUNK;
        for (i, chosen) in out.iter_mut().enumerate() {
            let s = shard(key(base + i));
            *chosen = s as u8;
            counts[s] += 1;
        }
        counts
    };
    #[cfg(feature = "rayon")]
    let counts: Vec<[u32; SHARDS]> = {
        use rayon::prelude::*;
        shards.par_chunks_mut(PARTITION_CHUNK).enumerate().map(count).collect()
    };
    #[cfg(not(feature = "rayon"))]
    let counts: Vec<[u32; SHARDS]> = shards.chunks_mut(PARTITION_CHUNK).enumerate().map(count).collect();
    // Each chunk's first position in each shard's run: shard by shard, the
    // chunks in order, so a run keeps the batch's order.
    let mut next = vec![[0u32; SHARDS]; counts.len()];
    let mut starts = Box::new([0usize; SHARDS + 1]);
    let mut at = 0u32;
    for shard in 0..SHARDS {
        starts[shard] = at as usize;
        for (chunk, counts) in counts.iter().enumerate() {
            next[chunk][shard] = at;
            at += counts[shard];
        }
    }
    starts[SHARDS] = n;
    let mut items: Vec<T> = Vec::with_capacity(n);
    let dst = SyncPtr(items.as_mut_ptr());
    let scatter = |(chunk, (shards, mut next)): (usize, (&[u8], [u32; SHARDS]))| {
        let base = chunk * PARTITION_CHUNK;
        for (i, shard) in shards.iter().enumerate() {
            let at = &mut next[*shard as usize];
            // SAFETY: `*at < n`, inside the capacity reserved above; the
            // prefix sums give every (chunk, shard) its own range of
            // positions, so no two writes, in this task or another, meet.
            unsafe { dst.at(*at as usize).write(item(base + i)) };
            *at += 1;
        }
    };
    #[cfg(feature = "rayon")]
    {
        use rayon::prelude::*;
        shards.par_chunks(PARTITION_CHUNK).zip(next.into_par_iter()).enumerate().for_each(scatter);
    }
    #[cfg(not(feature = "rayon"))]
    shards.chunks(PARTITION_CHUNK).zip(next).enumerate().for_each(scatter);
    // SAFETY: the scatter wrote every position below `n` exactly once (the
    // counts sum to `n`); a panic in `item` unwinds before this, leaving the
    // vector empty (its written items leak, nothing is read uninitialised).
    unsafe { items.set_len(n) };
    Ok(ShardRuns { items, starts })
}

/// The key's 24-bit fingerprint: splitmix64's finalizer over `key[8..16]` and the seed.
#[inline]
fn fingerprint(key: &Hash) -> u64 {
    let mut x = u64::from_le_bytes([key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15]]) ^ seed();
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x >> (64 - FP_BITS)
}

#[derive(Clone, Default)]
struct Shard {
    /// `1 << bits` buckets, or none before the first insert.
    buckets: Vec<u64>,
    bits: u32,
    len: usize,
}

impl Shard {
    #[inline]
    fn home_of_fp(&self, fp: u64) -> usize {
        (fp >> (FP_BITS - self.bits)) as usize
    }

    #[inline]
    fn home_of_bucket(&self, bucket: u64) -> usize {
        self.home_of_fp(bucket >> SLOT_BITS)
    }

    #[inline]
    fn mask(&self) -> usize {
        self.buckets.len() - 1
    }

    fn get(&self, key: &Hash, key_at: &impl Fn(u64) -> Hash) -> Option<(usize, u64)> {
        if self.len == 0 {
            return None;
        }
        let fp = fingerprint(key);
        let mask = self.mask();
        let mut at = self.home_of_fp(fp);
        loop {
            let bucket = self.buckets[at];
            if bucket == 0 {
                return None;
            }
            if bucket >> SLOT_BITS == fp {
                let slot = (bucket & SLOT_MASK) - 1;
                if key_at(slot) == *key {
                    return Some((at, slot));
                }
            }
            at = (at + 1) & mask;
        }
    }

    /// Prefetches the bucket line `key` probes first (a no-op off x86_64 or on
    /// an empty table). A batch lookup issues it a few keys ahead
    /// ([`PREFETCH_AHEAD`]): the probes of a multi-million-key table are cache
    /// misses, and the prefetch overlaps them instead of taking them one by one.
    #[inline]
    fn prefetch(&self, key: &Hash) {
        if self.buckets.is_empty() {
            return;
        }
        #[cfg(target_arch = "x86_64")]
        {
            use core::arch::x86_64::{_MM_HINT_T0, _mm_prefetch};
            let at = self.home_of_fp(fingerprint(key));
            // SAFETY: `at` is below `buckets.len()` (a home is `bits` bits wide
            // and the table holds `1 << bits` buckets); a prefetch reads nothing
            // and never faults.
            unsafe { _mm_prefetch(self.buckets.as_ptr().add(at) as *const i8, _MM_HINT_T0) };
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = key;
    }

    /// [`Self::prefetch`] by fingerprint.
    #[inline]
    fn prefetch_fp(&self, fp: u64) {
        if self.buckets.is_empty() {
            return;
        }
        #[cfg(target_arch = "x86_64")]
        {
            use core::arch::x86_64::{_MM_HINT_T0, _mm_prefetch};
            let at = self.home_of_fp(fp);
            // SAFETY: as in `prefetch`: `at` is below `buckets.len()`, and a
            // prefetch reads nothing and never faults.
            unsafe { _mm_prefetch(self.buckets.as_ptr().add(at) as *const i8, _MM_HINT_T0) };
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = fp;
    }

    /// The first bucket on `fp`'s probe path that carries `fp` and the slot
    /// in it, unconfirmed: [`Self::get`]'s first candidate, before it reads a
    /// key. `None` when the path reaches an empty bucket first (the key is
    /// absent).
    fn first_candidate_at(&self, fp: u64) -> Option<(usize, u64)> {
        if self.len == 0 {
            return None;
        }
        let mask = self.mask();
        let mut at = self.home_of_fp(fp);
        loop {
            let bucket = self.buckets[at];
            if bucket == 0 {
                return None;
            }
            if bucket >> SLOT_BITS == fp {
                return Some((at, (bucket & SLOT_MASK) - 1));
            }
            at = (at + 1) & mask;
        }
    }

    /// Moves the key whose fingerprint is `fp` and which the index holds at
    /// `old` to `slot`, finding its bucket by value -- a slot names one key,
    /// so no key is read. False (nothing changed) when no such bucket is on
    /// the probe path.
    fn replace_known(&mut self, fp: u64, old: u64, slot: u64) -> bool {
        if self.len == 0 || old > MAX_SLOT {
            return false;
        }
        let want = (fp << SLOT_BITS) | (old + 1);
        let mask = self.mask();
        let mut at = self.home_of_fp(fp);
        loop {
            let bucket = self.buckets[at];
            if bucket == 0 {
                return false;
            }
            if bucket == want {
                self.buckets[at] = (fp << SLOT_BITS) | (slot + 1);
                return true;
            }
            at = (at + 1) & mask;
        }
    }

    /// Adds a key the caller knows is absent, at `slot`, without reading
    /// any key. The capacity must already be reserved.
    fn insert_absent(&mut self, fp: u64, slot: u64) {
        debug_assert!((self.len + 1) * 4 <= self.buckets.len() * 3, "capacity reserved");
        let mask = self.mask();
        let mut at = self.home_of_fp(fp);
        while self.buckets[at] != 0 {
            at = (at + 1) & mask;
        }
        self.buckets[at] = (fp << SLOT_BITS) | (slot + 1);
        self.len += 1;
    }

    /// Room for `len` keys at a load of at most 3/4, within `1 << max_bits`
    /// buckets; past that an error, and the shard is left as it was.
    fn ensure_capacity(&mut self, len: usize, max_bits: u32) -> Result<(), IndexError> {
        let mut bits = self.bits.max(MIN_BITS);
        while (1usize << bits) * 3 < len * 4 {
            bits += 1;
            if bits > max_bits {
                return Err(IndexError::ShardFull { max_bits, len });
            }
        }
        if bits == self.bits && !self.buckets.is_empty() {
            return Ok(());
        }
        let old = std::mem::replace(&mut self.buckets, vec![0; 1 << bits]);
        self.bits = bits;
        let mask = self.mask();
        // Every bucket carries its home in its fingerprint: no key is read.
        for bucket in old.into_iter().filter(|bucket| *bucket != 0) {
            let mut at = self.home_of_bucket(bucket);
            while self.buckets[at] != 0 {
                at = (at + 1) & mask;
            }
            self.buckets[at] = bucket;
        }
        Ok(())
    }

    fn insert(&mut self, key: &Hash, slot: u64, key_at: &impl Fn(u64) -> Hash, max_bits: u32) -> Result<Option<u64>, IndexError> {
        if slot > MAX_SLOT {
            return Err(IndexError::SlotTooLarge(slot));
        }
        let fp = fingerprint(key);
        let bucket = (fp << SLOT_BITS) | (slot + 1);
        if let Some((at, old)) = self.get(key, key_at) {
            self.buckets[at] = bucket;
            return Ok(Some(old));
        }
        self.ensure_capacity(self.len + 1, max_bits)?;
        let mask = self.mask();
        let mut at = self.home_of_fp(fp);
        while self.buckets[at] != 0 {
            at = (at + 1) & mask;
        }
        self.buckets[at] = bucket;
        self.len += 1;
        Ok(None)
    }

    fn remove(&mut self, key: &Hash, key_at: &impl Fn(u64) -> Hash) -> Option<u64> {
        let (mut hole, slot) = self.get(key, key_at)?;
        self.buckets[hole] = 0;
        self.len -= 1;
        // Backward shift: pull later buckets of the run into the hole when the
        // hole lies on their probe path (cyclically within [home, position)).
        let mask = self.mask();
        let mut at = (hole + 1) & mask;
        loop {
            let bucket = self.buckets[at];
            if bucket == 0 {
                break;
            }
            let home = self.home_of_bucket(bucket);
            if (at.wrapping_sub(home) & mask) >= (at.wrapping_sub(hole) & mask) {
                self.buckets[hole] = bucket;
                self.buckets[at] = 0;
                hole = at;
            }
            at = (at + 1) & mask;
        }
        Some(slot)
    }
}

/// The key -> slot index: see the module documentation.
#[derive(Clone)]
pub(crate) struct TagIndex {
    shards: Vec<Shard>,
    /// Each shard's bucket limit, as a power of two ([`MAX_BITS`]; smaller
    /// in tests).
    max_bits: u32,
    /// Shards by `key[0]` ([`key0_from_env`]).
    key0: bool,
}

impl Default for TagIndex {
    fn default() -> Self {
        Self::with_key0(key0_from_env())
    }
}

impl TagIndex {
    /// An index whose shards hold at most `1 << max_bits` buckets.
    #[cfg(test)]
    pub(crate) fn with_max_bits(max_bits: u32) -> Self {
        Self { max_bits: max_bits.clamp(MIN_BITS, MAX_BITS), ..Self::with_key0(false) }
    }

    /// An empty index, shards by `key[0]` when `key0` (the bench-only mode
    /// of [`key0_from_env`]) and by the seeded mix otherwise.
    pub(crate) fn with_key0(key0: bool) -> Self {
        Self { shards: vec![Shard::default(); SHARDS], max_bits: MAX_BITS, key0 }
    }

    #[inline]
    fn shard(&self, key: &Hash) -> usize {
        shard_in(self.key0, key)
    }

    /// The slot holding `key`; `key_at` reads the key the entry store holds at a slot.
    #[inline]
    pub(crate) fn get(&self, key: &Hash, key_at: impl Fn(u64) -> Hash) -> Option<u64> {
        self.shards[self.shard(key)].get(key, &key_at).map(|(_, slot)| slot)
    }

    /// `out[i]` = [`Self::get`] of `key(i)` for every `i < out.len()`, each
    /// bucket prefetched [`PREFETCH_AHEAD`] keys ahead. The answers are
    /// [`Self::get`]'s; only the order of the memory traffic changes.
    pub(crate) fn get_into<'k>(
        &self,
        out: &mut [Option<u64>],
        key: impl Fn(usize) -> &'k Hash,
        key_at: impl Fn(u64) -> Hash,
    ) {
        let n = out.len();
        for ahead in 0..PREFETCH_AHEAD.min(n) {
            let k = key(ahead);
            self.shards[self.shard(k)].prefetch(k);
        }
        for (i, slot) in out.iter_mut().enumerate() {
            if i + PREFETCH_AHEAD < n {
                let k = key(i + PREFETCH_AHEAD);
                self.shards[self.shard(k)].prefetch(k);
            }
            *slot = self.get(key(i), &key_at);
        }
    }

    /// Maps `key` to `slot`, returning the slot it replaced. `key_at` must
    /// already answer for every slot the index holds.
    #[inline]
    pub(crate) fn insert(&mut self, key: Hash, slot: u64, key_at: impl Fn(u64) -> Hash) -> Result<Option<u64>, IndexError> {
        let shard = self.shard(&key);
        self.shards[shard].insert(&key, slot, &key_at, self.max_bits)
    }

    #[inline]
    pub(crate) fn remove(&mut self, key: &Hash, key_at: impl Fn(u64) -> Hash) -> Option<u64> {
        let shard = self.shard(key);
        self.shards[shard].remove(key, &key_at)
    }

    pub(crate) fn len(&self) -> usize {
        self.shards.iter().map(|shard| shard.len).sum()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.shards.iter().all(|shard| shard.len == 0)
    }

    /// Room for `additional` more keys, spread evenly over the shards.
    pub(crate) fn reserve(&mut self, additional: usize) {
        let per = additional / SHARDS + 1;
        let max_bits = self.max_bits;
        // On the worker pool: the keys spread evenly over the shards, so the
        // shards cross their load bound together and a growth rebuilds the
        // whole index in one block -- in sequence on the applying thread, and
        // with every fresh table's pages faulted there, it was the apply's
        // longest hold in the block it happened. Each shard's table depends
        // only on its own keys, so the result is the same either way.
        #[cfg(feature = "rayon")]
        {
            use rayon::prelude::*;
            // A hint: a shard it cannot grow is left as it is, and the
            // insert that needs the room reports it.
            self.shards.par_iter_mut().for_each(|shard| {
                let _ = shard.ensure_capacity(shard.len + per, max_bits);
            });
        }
        #[cfg(not(feature = "rayon"))]
        for shard in &mut self.shards {
            let _ = shard.ensure_capacity(shard.len + per, max_bits);
        }
    }

    /// Bytes the tables hold.
    pub(crate) fn memory_bytes(&self) -> usize {
        self.shards.iter().map(|shard| shard.buckets.capacity() * 8).sum::<usize>()
            + self.shards.capacity() * std::mem::size_of::<Shard>()
    }

    /// `out[i]` = [`Self::get`] of `key(i)` for every `i < out.len()`, on
    /// the worker pool: a block's held-slot pass over its sorted keys.
    ///
    /// In the key0 mode a sorted chunk's keys share one or two shards, so
    /// [`GET_CHUNK`]-key chunks of [`Self::get_into`] keep both the shard's
    /// table and the entry reads (each earlier block appended its keys in
    /// sorted order) local. Seeded shards spread a chunk over all 256
    /// tables; the seeded mode walks the same chunks in the keys' order
    /// (the entry reads' locality) and hides the scattered bucket reads
    /// behind a software pipeline ([`Self::get_batch_ahead`], which the
    /// tree calls with its entry store's read hints).
    #[cfg(test)]
    pub(crate) fn get_batch<'k>(
        &self,
        out: &mut [Option<u64>],
        key: impl Fn(usize) -> &'k Hash + Sync,
        key_at: impl Fn(u64) -> Hash + Sync,
    ) {
        self.get_batch_ahead(out, key, key_at, |_, _| {});
    }

    /// [`Self::get_batch`], with `ahead(slot, stage)` asked to prefetch each
    /// candidate's key read ([`KeyRead`]) before it is confirmed: in a file
    /// store that read is two dependent cache misses a key (an offset, then
    /// a record), and the hints let them overlap instead of being taken one
    /// by one. `ahead` must only prefetch; the answers are [`Self::get`]'s
    /// whatever it does. The key0 mode takes no hints.
    ///
    /// Seeded: one pass over the pool, [`GET_CHUNK`]-key chunks in the keys'
    /// order, each key's three dependent reads started as a software
    /// pipeline -- its bucket [`PIPE_BUCKET`] keys ahead, its candidate read
    /// and the candidate's location asked for ([`KeyRead::Locate`])
    /// [`PIPE_LOCATE`] ahead, its record ([`KeyRead::Record`])
    /// [`PIPE_RECORD`] ahead -- then confirmed in place. A candidate whose
    /// key differs (a 24-bit fingerprint collision) is looked up again in
    /// full. It replaced a partition by shard, a probe pass shard by shard
    /// and a confirming pass (four passes over the pool): on a leader whose
    /// pool shares its cores with the next block's execution every pass ends
    /// at its slowest task, and the four-pass lookup read 54-58 ms against
    /// this pass's 21-22 ms with the cores shared (`shard_mode_bench`,
    /// `IDXBENCH_NOISE`).
    pub(crate) fn get_batch_ahead<'k>(
        &self,
        out: &mut [Option<u64>],
        key: impl Fn(usize) -> &'k Hash + Sync,
        key_at: impl Fn(u64) -> Hash + Sync,
        ahead: impl Fn(u64, KeyRead) + Sync,
    ) {
        self.get_batch_ahead_at(out, None, key, key_at, ahead);
    }

    /// [`Self::get_batch_ahead`], also writing into `at[i]` the bucket
    /// within its shard where `key(i)`'s answer was found ([`NOT_FOUND_AT`]
    /// when absent, or in the key0 mode), for
    /// [`Self::insert_sorted_known_at`] to write it in place. The answers
    /// are the same.
    pub(crate) fn get_batch_ahead_at<'k>(
        &self,
        out: &mut [Option<u64>],
        at: Option<&mut [u32]>,
        key: impl Fn(usize) -> &'k Hash + Sync,
        key_at: impl Fn(u64) -> Hash + Sync,
        ahead: impl Fn(u64, KeyRead) + Sync,
    ) {
        if self.key0 {
            if let Some(at) = at {
                at.fill(NOT_FOUND_AT);
            }
            return self.get_batch_chunked(out, key, key_at);
        }
        let work = |chunk: usize, held: &mut [Option<u64>], mut place: Option<&mut [u32]>| {
            let base = chunk * GET_CHUNK;
            let n = held.len();
            let bucket = |i: usize| {
                let k = key(base + i);
                self.shards[self.shard(k)].prefetch(k);
            };
            // The candidate of key `i`, written to its own place ahead of its
            // confirmation, and its location asked for.
            let candidate = |held: &mut [Option<u64>], place: &mut Option<&mut [u32]>, i: usize| {
                let k = key(base + i);
                let found = self.shards[self.shard(k)].first_candidate_at(fingerprint(k));
                held[i] = found.map(|(_, slot)| slot);
                if let Some(place) = place.as_deref_mut() {
                    place[i] = found.map_or(NOT_FOUND_AT, |(bucket, _)| bucket as u32);
                }
                if let Some((_, slot)) = found {
                    ahead(slot, KeyRead::Locate);
                }
            };
            for i in 0..PIPE_BUCKET.min(n) {
                bucket(i);
            }
            for i in 0..PIPE_LOCATE.min(n) {
                candidate(held, &mut place, i);
            }
            for slot in held[..PIPE_RECORD.min(n)].iter().flatten() {
                ahead(*slot, KeyRead::Record);
            }
            for i in 0..n {
                if i + PIPE_BUCKET < n {
                    bucket(i + PIPE_BUCKET);
                }
                if i + PIPE_LOCATE < n {
                    candidate(held, &mut place, i + PIPE_LOCATE);
                }
                if let Some(Some(slot)) = held.get(i + PIPE_RECORD) {
                    ahead(*slot, KeyRead::Record);
                }
                if let Some(slot) = held[i] {
                    let k = key(base + i);
                    if key_at(slot) != *k {
                        let found = self.shards[self.shard(k)].get(k, &key_at);
                        held[i] = found.map(|(_, slot)| slot);
                        if let Some(place) = place.as_deref_mut() {
                            place[i] = found.map_or(NOT_FOUND_AT, |(bucket, _)| bucket as u32);
                        }
                    }
                }
            }
        };
        #[cfg(feature = "rayon")]
        {
            use rayon::prelude::*;
            match at {
                Some(at) => out
                    .par_chunks_mut(GET_CHUNK)
                    .zip(at.par_chunks_mut(GET_CHUNK))
                    .enumerate()
                    .for_each(|(chunk, (held, place))| work(chunk, held, Some(place))),
                None => out.par_chunks_mut(GET_CHUNK).enumerate().for_each(|(chunk, held)| work(chunk, held, None)),
            }
        }
        #[cfg(not(feature = "rayon"))]
        match at {
            Some(at) => out
                .chunks_mut(GET_CHUNK)
                .zip(at.chunks_mut(GET_CHUNK))
                .enumerate()
                .for_each(|(chunk, (held, place))| work(chunk, held, Some(place))),
            None => out.chunks_mut(GET_CHUNK).enumerate().for_each(|(chunk, held)| work(chunk, held, None)),
        }
    }

    /// The seeded held-slot pass before the pipeline (bench reference):
    /// the batch partitioned by shard, the buckets probed shard by shard,
    /// the candidates confirmed in the keys' order. The same answers.
    #[cfg(test)]
    pub(crate) fn get_batch_partitioned<'k>(
        &self,
        out: &mut [Option<u64>],
        key: impl Fn(usize) -> &'k Hash + Sync,
        key_at: impl Fn(u64) -> Hash + Sync,
    ) {
        if self.key0 {
            return self.get_batch_chunked(out, key, key_at);
        }
        let Ok(runs) = partition_by_shard(out.len(), shard_of, &key, |i| (i as u32, fingerprint(key(i)))) else {
            return self.get_batch_chunked(out, key, key_at);
        };
        let dst = SyncPtr(out.as_mut_ptr());
        let probe = |index: usize| {
            let shard = &self.shards[index];
            let run = &runs.items[runs.starts[index]..runs.starts[index + 1]];
            for (_, fp) in run.iter().take(PREFETCH_AHEAD) {
                shard.prefetch_fp(*fp);
            }
            for (at, (position, fp)) in run.iter().enumerate() {
                if let Some((_, ahead)) = run.get(at + PREFETCH_AHEAD) {
                    shard.prefetch_fp(*ahead);
                }
                // SAFETY: `position < out.len()`, and the partition names
                // every position exactly once, so no two tasks write one.
                unsafe { *dst.at(*position as usize) = shard.first_candidate_at(*fp).map(|(_, slot)| slot) };
            }
        };
        let confirm = |(chunk, held): (usize, &mut [Option<u64>])| {
            let base = chunk * GET_CHUNK;
            for (i, slot) in held.iter_mut().enumerate() {
                if let Some(candidate) = *slot {
                    let key = key(base + i);
                    if key_at(candidate) != *key {
                        *slot = self.get(key, &key_at);
                    }
                }
            }
        };
        #[cfg(feature = "rayon")]
        {
            use rayon::prelude::*;
            (0..SHARDS).into_par_iter().for_each(probe);
            out.par_chunks_mut(GET_CHUNK).enumerate().for_each(confirm);
        }
        #[cfg(not(feature = "rayon"))]
        {
            (0..SHARDS).for_each(probe);
            out.chunks_mut(GET_CHUNK).enumerate().for_each(confirm);
        }
    }

    /// [`Self::get_batch`] as [`GET_CHUNK`]-key chunks of [`Self::get_into`]
    /// on the pool, in the batch's order (the key0 mode's pass, and the
    /// held-slot pass before the seeded shards).
    pub(crate) fn get_batch_chunked<'k>(
        &self,
        out: &mut [Option<u64>],
        key: impl Fn(usize) -> &'k Hash + Sync,
        key_at: impl Fn(u64) -> Hash + Sync,
    ) {
        let work = |(chunk, held): (usize, &mut [Option<u64>])| {
            let base = chunk * GET_CHUNK;
            self.get_into(held, |i| key(base + i), &key_at);
        };
        #[cfg(feature = "rayon")]
        {
            use rayon::prelude::*;
            out.par_chunks_mut(GET_CHUNK).enumerate().for_each(work);
        }
        #[cfg(not(feature = "rayon"))]
        out.chunks_mut(GET_CHUNK).enumerate().for_each(work);
    }

    /// [`Self::insert_sorted_known`] with `at[i]`, the bucket within its
    /// shard where the block's own lookup ([`Self::get_batch_ahead_at`])
    /// found `pairs[i]`'s key: every held key whose bucket still holds its
    /// fingerprint and `held` slot there -- a (fingerprint, slot) pair names
    /// one key, so that bucket is the one `insert_sorted_known` would find
    /// on the key's probe path -- is rewritten in place on the pool, with no
    /// partition and no probe; the rest (absent keys, buckets moved since by
    /// a removal or a growth) go through [`Self::insert_sorted_known`] in
    /// their order. Rewriting a bucket in place changes no bucket's
    /// emptiness, so the rest land where they would have: the same table
    /// either way (`known_places_insert_like_the_probes`).
    pub(crate) fn insert_sorted_known_at(
        &mut self,
        pairs: &[(Hash, u64)],
        held: &[Option<u64>],
        at: &[u32],
        key_at: impl Fn(u64) -> Hash + Sync,
    ) -> Result<(), IndexError> {
        if self.key0 || held.len() != pairs.len() || at.len() != pairs.len() {
            return self.insert_sorted_known(pairs, held, key_at);
        }
        let tables: Vec<(SyncPtr<u64>, usize)> =
            self.shards.iter_mut().map(|shard| (SyncPtr(shard.buckets.as_mut_ptr()), shard.buckets.len())).collect();
        let in_place = |i: usize| -> bool {
            let (Some(old), place) = (held[i], at[i] as usize) else { return false };
            let (key, slot) = &pairs[i];
            if place == NOT_FOUND_AT as usize || old > MAX_SLOT || *slot > MAX_SLOT {
                return false;
            }
            let (table, len) = tables[shard_of(key)];
            if place >= len {
                return false;
            }
            let fp = fingerprint(key);
            // SAFETY: `place < len`, the shard's bucket count, and the
            // shards' tables are not resized while `tables` lives (`self` is
            // borrowed mutably and only these writes touch them). Two tasks
            // never touch one bucket: a bucket is rewritten only when it
            // holds `(fp, old)`, and a slot names one key, so each bucket
            // matches at most one `i`.
            unsafe {
                let bucket = table.at(place);
                if *bucket != (fp << SLOT_BITS) | (old + 1) {
                    return false;
                }
                *bucket = (fp << SLOT_BITS) | (slot + 1);
            }
            true
        };
        #[cfg(feature = "rayon")]
        let rest: Vec<usize> = {
            use rayon::prelude::*;
            (0..pairs.len()).into_par_iter().with_min_len(4096).filter(|&i| !in_place(i)).collect()
        };
        #[cfg(not(feature = "rayon"))]
        let rest: Vec<usize> = (0..pairs.len()).filter(|&i| !in_place(i)).collect();
        drop(tables);
        if rest.is_empty() {
            return Ok(());
        }
        let rest_pairs: Vec<(Hash, u64)> = rest.iter().map(|&i| pairs[i]).collect();
        let rest_held: Vec<Option<u64>> = rest.iter().map(|&i| held[i]).collect();
        self.insert_sorted_known(&rest_pairs, &rest_held, key_at)
    }

    /// [`Self::insert_sorted`] for a block whose pairs' current slots are
    /// known: `held[i]` is the slot `pairs[i].0` holds now, from the block's
    /// own [`Self::get_batch`] (no other change to these keys since). A held
    /// key's bucket is found by its value and rewritten, an absent key takes
    /// the first empty bucket, and neither reads a key from the entry store
    /// -- the reads that, out of the keys' order in a seeded shard's run, cost
    /// the seeded mode its locality. The key0 mode, or a `held` of another
    /// length, takes [`Self::insert_sorted`]. The same answers afterwards.
    pub(crate) fn insert_sorted_known(
        &mut self,
        pairs: &[(Hash, u64)],
        held: &[Option<u64>],
        key_at: impl Fn(u64) -> Hash + Sync,
    ) -> Result<(), IndexError> {
        if self.key0 || held.len() != pairs.len() {
            return self.insert_sorted(pairs, key_at);
        }
        let runs = partition_by_shard(pairs.len(), shard_of, |i| &pairs[i].0, |i| {
            (i as u32, fingerprint(&pairs[i].0), pairs[i].1, held[i])
        })?;
        let max_bits = self.max_bits;
        let work = |(index, shard): (usize, &mut Shard)| -> Result<(), IndexError> {
            let run = &runs.items[runs.starts[index]..runs.starts[index + 1]];
            if run.is_empty() {
                return Ok(());
            }
            let absent = run.iter().filter(|(_, _, _, held)| held.is_none()).count();
            shard.ensure_capacity(shard.len + absent, max_bits)?;
            // No growth inside the run (capacity reserved above): a bucket
            // prefetched ahead is the one probed.
            for (_, fp, _, _) in run.iter().take(PREFETCH_AHEAD) {
                shard.prefetch_fp(*fp);
            }
            for (at, (position, fp, slot, held)) in run.iter().enumerate() {
                if let Some((_, ahead, _, _)) = run.get(at + PREFETCH_AHEAD) {
                    shard.prefetch_fp(*ahead);
                }
                if *slot > MAX_SLOT {
                    return Err(IndexError::SlotTooLarge(*slot));
                }
                match held {
                    None => shard.insert_absent(*fp, *slot),
                    Some(old) if shard.replace_known(*fp, *old, *slot) => {}
                    // Not where `held` said: the plain insert, which reads.
                    Some(_) => {
                        shard.insert(&pairs[*position as usize].0, *slot, &key_at, max_bits)?;
                    }
                }
            }
            Ok(())
        };
        #[cfg(feature = "rayon")]
        {
            use rayon::prelude::*;
            self.shards.par_iter_mut().enumerate().try_for_each(work)
        }
        #[cfg(not(feature = "rayon"))]
        {
            self.shards.iter_mut().enumerate().try_for_each(work)
        }
    }

    /// Inserts `(key, slot)` pairs with distinct keys, one shard at a time
    /// on the worker pool. An error (a shard full) leaves the pairs before it
    /// in that shard, and other shards', inserted. In the seeded mode the
    /// pairs are copied into one run a shard first ([`partition_by_shard`]);
    /// in the key0 mode, `pairs` sorted by key, every shard's pairs already
    /// are one contiguous run (the walk before the seeded shards).
    pub(crate) fn insert_sorted(&mut self, pairs: &[(Hash, u64)], key_at: impl Fn(u64) -> Hash + Sync) -> Result<(), IndexError> {
        if self.key0 {
            let starts = key0_runs(pairs.len(), |i| &pairs[i].0);
            return self.insert_runs(pairs, &starts, key_at);
        }
        let runs = partition_by_shard(pairs.len(), shard_of, |i| &pairs[i].0, |i| pairs[i])?;
        self.insert_runs(&runs.items, &runs.starts, key_at)
    }

    /// Inserts shard `s`'s pairs `pairs[starts[s]..starts[s + 1]]`, the
    /// shards in parallel on the worker pool.
    fn insert_runs(
        &mut self,
        pairs: &[(Hash, u64)],
        starts: &[usize; SHARDS + 1],
        key_at: impl Fn(u64) -> Hash + Sync,
    ) -> Result<(), IndexError> {
        let max_bits = self.max_bits;
        let work = |(index, shard): (usize, &mut Shard)| -> Result<(), IndexError> {
            let run = &pairs[starts[index]..starts[index + 1]];
            if run.is_empty() {
                return Ok(());
            }
            shard.ensure_capacity(shard.len + run.len(), max_bits)?;
            // The table does not grow inside the run (capacity reserved
            // above), so a bucket prefetched ahead is the one probed.
            for (key, _) in run.iter().take(PREFETCH_AHEAD) {
                shard.prefetch(key);
            }
            for (at, (key, slot)) in run.iter().enumerate() {
                if let Some((ahead, _)) = run.get(at + PREFETCH_AHEAD) {
                    shard.prefetch(ahead);
                }
                shard.insert(key, *slot, &key_at, max_bits)?;
            }
            Ok(())
        };
        #[cfg(feature = "rayon")]
        {
            use rayon::prelude::*;
            self.shards.par_iter_mut().enumerate().try_for_each(work)
        }
        #[cfg(not(feature = "rayon"))]
        {
            self.shards.iter_mut().enumerate().try_for_each(work)
        }
    }
}

/// The fingerprint index with every shard behind its own lock: many readers
/// and one writer at a time, each holding one shard for one lookup or for one
/// shard's run of a sorted batch. Values are any `u64` up to
/// [`MAX_INDEX_VALUE`] -- a QMDB read view keeps entry-file byte offsets --
/// confirmed through `key_at` like [`TagIndex`]'s slots.
pub struct SharedOffsetIndex {
    shards: Vec<std::sync::RwLock<Shard>>,
    /// Shards by `key[0]` ([`key0_from_env`]).
    key0: bool,
}

impl std::fmt::Debug for SharedOffsetIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedOffsetIndex").field("len", &self.len()).finish()
    }
}

impl Default for SharedOffsetIndex {
    fn default() -> Self {
        Self::with_key0(key0_from_env())
    }
}

thread_local! {
    /// This thread's reads that found their shard write-locked (or a writer
    /// queued on it) and the nanoseconds they waited, cumulative.
    static READ_WAITS: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
}

/// The calling thread's [`SharedOffsetIndex`] reads that had to wait for a
/// shard's lock -- a writer (`apply_sorted`, a QMDB read view's advance) held
/// or was queued on it -- and the nanoseconds they waited, cumulative since
/// the thread started. A read that takes its lock at once costs nothing more
/// than before: only a `try_read` that fails is timed. Callers difference two
/// readings to attribute waits to a span of work on one thread.
pub fn thread_read_waits() -> (u64, u64) {
    READ_WAITS.try_with(std::cell::Cell::get).unwrap_or((0, 0))
}

impl SharedOffsetIndex {
    /// An empty index, shards by `key[0]` when `key0` (the bench-only mode
    /// of [`key0_from_env`]) and by the seeded mix otherwise.
    pub(crate) fn with_key0(key0: bool) -> Self {
        Self { shards: (0..SHARDS).map(|_| std::sync::RwLock::new(Shard::default())).collect(), key0 }
    }

    #[inline]
    fn shard(&self, key: &Hash) -> usize {
        shard_in(self.key0, key)
    }

    fn read(&self, key: &Hash) -> std::sync::RwLockReadGuard<'_, Shard> {
        let lock = &self.shards[self.shard(key)];
        match lock.try_read() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                let at = std::time::Instant::now();
                let guard = lock.read().unwrap_or_else(std::sync::PoisonError::into_inner);
                let waited = at.elapsed().as_nanos() as u64;
                let _ = READ_WAITS.try_with(|waits| {
                    let (count, ns) = waits.get();
                    waits.set((count + 1, ns + waited));
                });
                guard
            }
        }
    }

    fn write(&self, shard: usize) -> std::sync::RwLockWriteGuard<'_, Shard> {
        self.shards[shard].write().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The value held for `key`.
    pub fn get(&self, key: &Hash, key_at: impl Fn(u64) -> Hash) -> Option<u64> {
        self.read(key).get(key, &key_at).map(|(_, value)| value)
    }

    /// A hint that `key` will be looked up soon: prefetches the bucket line its
    /// probe reads first. Only if the shard's read lock is free right now -- a
    /// hint never waits, and is not counted in [`thread_read_waits`]. Returns
    /// whether it was issued.
    pub fn prefetch(&self, key: &Hash) -> bool {
        match self.shards[self.shard(key)].try_read() {
            Ok(shard) => {
                shard.prefetch(key);
                true
            }
            Err(_) => false,
        }
    }

    /// [`Self::get`] for every key of `keys`, into `out` (equal lengths), as a
    /// software pipeline over the keys: the bucket line of key `i +`
    /// [`PIPE_BUCKET`] is prefetched, the first candidate slot of key `i +`
    /// [`PIPE_LOCATE`] is read and handed to `ahead` (which may prefetch the
    /// record there), and key `i` is confirmed against `key_at` -- so the
    /// keys' misses overlap instead of following each other. Each step takes
    /// its shard's read lock on its own, as [`Self::get`] does; a candidate
    /// that does not confirm is looked up again with [`Self::get`]. The
    /// answers are [`Self::get`]'s for a key whose value no writer changes
    /// during the call (a key a writer moves meanwhile may be answered at
    /// either of its values, as two calls of [`Self::get`] would be).
    pub fn get_many(&self, keys: &[Hash], out: &mut [Option<u64>], key_at: impl Fn(u64) -> Hash, ahead: impl Fn(u64)) {
        let n = keys.len().min(out.len());
        let bucket = |i: usize| {
            let key = &keys[i];
            if let Ok(shard) = self.shards[self.shard(key)].try_read() {
                shard.prefetch(key);
            }
        };
        let candidate = |out: &mut [Option<u64>], i: usize| {
            let key = &keys[i];
            let found = self.read(key).first_candidate_at(fingerprint(key)).map(|(_, slot)| slot);
            out[i] = found;
            if let Some(slot) = found {
                ahead(slot);
            }
        };
        for i in 0..PIPE_BUCKET.min(n) {
            bucket(i);
        }
        for i in 0..PIPE_LOCATE.min(n) {
            candidate(out, i);
        }
        for i in 0..n {
            if i + PIPE_BUCKET < n {
                bucket(i + PIPE_BUCKET);
            }
            if i + PIPE_LOCATE < n {
                candidate(out, i + PIPE_LOCATE);
            }
            if let Some(slot) = out[i]
                && key_at(slot) != keys[i]
            {
                out[i] = self.get(&keys[i], &key_at);
            }
        }
    }

    /// Maps `key` to `value`, returning the value it replaced.
    pub fn insert(&self, key: Hash, value: u64, key_at: impl Fn(u64) -> Hash) -> Result<Option<u64>, IndexError> {
        self.write(self.shard(&key)).insert(&key, value, &key_at, MAX_BITS)
    }

    /// Removes `key`, returning its value.
    pub fn remove(&self, key: &Hash, key_at: impl Fn(u64) -> Hash) -> Option<u64> {
        self.write(self.shard(key)).remove(key, &key_at)
    }

    /// How many keys are held.
    pub fn len(&self) -> usize {
        self.shards.iter().map(|shard| shard.read().unwrap_or_else(std::sync::PoisonError::into_inner).len).sum()
    }

    /// Whether no key is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes the tables hold.
    pub fn memory_bytes(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.read().unwrap_or_else(std::sync::PoisonError::into_inner).buckets.capacity() * 8)
            .sum::<usize>()
            + self.shards.capacity() * std::mem::size_of::<std::sync::RwLock<Shard>>()
    }

    /// Applies `changes` with distinct keys -- `Some(value)` maps, `None`
    /// removes -- one shard's keys under one write lock, shards in parallel
    /// with the `rayon` feature. Returns what each key held before, in
    /// `changes`' order. An error (a shard full) leaves the changes before it
    /// in that shard, and other shards', applied.
    pub fn apply_sorted(&self, changes: &[(Hash, Option<u64>)], key_at: impl Fn(u64) -> Hash + Sync) -> Result<Vec<Option<u64>>, IndexError> {
        debug_assert!(changes.windows(2).all(|pair| pair[0].0 < pair[1].0), "changes sorted by key, keys distinct");
        if self.key0 {
            return self.apply_sorted_key0(changes, key_at);
        }
        // One run a shard, each change with its position; every shard's
        // pass writes its answers straight to their positions.
        let runs = partition_by_shard(changes.len(), shard_of, |i| &changes[i].0, |i| (i as u32, changes[i]))?;
        let mut out = vec![None; changes.len()];
        let dst = SyncPtr(out.as_mut_ptr());
        let work = |shard: usize| -> Result<(), IndexError> {
            let run = &runs.items[runs.starts[shard]..runs.starts[shard + 1]];
            if run.is_empty() {
                return Ok(());
            }
            let mut guard = self.write(shard);
            let inserts = run.iter().filter(|(_, (_, value))| value.is_some()).count();
            let len = guard.len;
            guard.ensure_capacity(len + inserts, MAX_BITS)?;
            // No growth inside the run (capacity reserved above): a bucket
            // prefetched ahead is the one probed.
            for (_, (key, _)) in run.iter().take(PREFETCH_AHEAD) {
                guard.prefetch(key);
            }
            for (at, (position, (key, value))) in run.iter().enumerate() {
                if let Some((_, (ahead, _))) = run.get(at + PREFETCH_AHEAD) {
                    guard.prefetch(ahead);
                }
                let previous = match value {
                    Some(value) => guard.insert(key, *value, &key_at, MAX_BITS)?,
                    None => guard.remove(key, &key_at),
                };
                // SAFETY: `position < changes.len() == out.len()`, and the
                // partition names every position exactly once, so no two
                // tasks write one.
                unsafe { *dst.at(*position as usize) = previous };
            }
            Ok(())
        };
        #[cfg(feature = "rayon")]
        {
            use rayon::prelude::*;
            (0..SHARDS).into_par_iter().try_for_each(work)?;
        }
        #[cfg(not(feature = "rayon"))]
        (0..SHARDS).try_for_each(work)?;
        Ok(out)
    }

    /// [`Self::apply_sorted`] in the key0 mode: every shard's changes are
    /// one contiguous run of the sorted batch, and the runs' answers
    /// concatenated are in `changes`' order (the walk before the seeded
    /// shards).
    fn apply_sorted_key0(&self, changes: &[(Hash, Option<u64>)], key_at: impl Fn(u64) -> Hash + Sync) -> Result<Vec<Option<u64>>, IndexError> {
        let starts = key0_runs(changes.len(), |i| &changes[i].0);
        let work = |shard: usize| -> Result<Vec<Option<u64>>, IndexError> {
            let run = &changes[starts[shard]..starts[shard + 1]];
            if run.is_empty() {
                return Ok(Vec::new());
            }
            let mut guard = self.write(shard);
            let inserts = run.iter().filter(|(_, value)| value.is_some()).count();
            let len = guard.len;
            guard.ensure_capacity(len + inserts, MAX_BITS)?;
            for (key, _) in run.iter().take(PREFETCH_AHEAD) {
                guard.prefetch(key);
            }
            run.iter()
                .enumerate()
                .map(|(at, (key, value))| {
                    if let Some((ahead, _)) = run.get(at + PREFETCH_AHEAD) {
                        guard.prefetch(ahead);
                    }
                    match value {
                        Some(value) => guard.insert(key, *value, &key_at, MAX_BITS),
                        None => Ok(guard.remove(key, &key_at)),
                    }
                })
                .collect()
        };
        #[cfg(feature = "rayon")]
        let pieces: Vec<Vec<Option<u64>>> = {
            use rayon::prelude::*;
            (0..SHARDS).into_par_iter().map(work).collect::<Result<_, _>>()?
        };
        #[cfg(not(feature = "rayon"))]
        let pieces: Vec<Vec<Option<u64>>> = (0..SHARDS).map(work).collect::<Result<_, _>>()?;
        let mut out = Vec::with_capacity(changes.len());
        for piece in pieces {
            out.extend(piece);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// A deterministic stream of 64-bit values (splitmix64).
    struct Stream(u64);
    impl Stream {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    /// The block path's in-place inserts (`get_batch_ahead_at` places,
    /// `insert_sorted_known_at`) leave every shard's table -- each bucket,
    /// the lengths, the sizes -- as the probing inserts leave it, over
    /// blocks of held keys with fresh ones among them (absent places), with
    /// the shards growing between the lookup and the insert (stale places),
    /// with a removal shifting buckets in between, and in the key0 mode.
    #[test]
    fn known_places_insert_like_the_probes() {
        for key0 in [false, true] {
            let mut stream = Stream(7);
            let mut store: Vec<Hash> = Vec::new();
            let mut probed = TagIndex::with_key0(key0);
            for n in 0..40_000u64 {
                store.push(key_of(n, None));
            }
            let mut pairs: Vec<(Hash, u64)> = store.iter().enumerate().map(|(i, k)| (*k, i as u64)).collect();
            pairs.sort_unstable();
            probed.insert_sorted(&pairs, |slot| store[slot as usize]).unwrap();
            let mut placed = probed.clone();
            let mut next_new = 40_000u64;
            for block in 0..12 {
                let size = if block % 4 == 3 { 30_000 } else { 9_000 };
                let mut keys: Vec<Hash> = Vec::new();
                let mut seen = std::collections::HashSet::new();
                while keys.len() < size {
                    let key = if stream.next() % 10 == 0 {
                        next_new += 1;
                        key_of(next_new, None)
                    } else {
                        key_of(stream.next() % next_new, None)
                    };
                    if seen.insert(key) {
                        keys.push(key);
                    }
                }
                keys.sort_unstable();
                let mut held = vec![None; keys.len()];
                let mut places = vec![0u32; keys.len()];
                let key_at = |slot: u64| store[slot as usize];
                placed.get_batch_ahead_at(&mut held, Some(&mut places), |i| &keys[i], key_at, |_, _| {});
                let mut expected = vec![None; keys.len()];
                probed.get_batch_ahead(&mut expected, |i| &keys[i], key_at, |_, _| {});
                assert_eq!(held, expected, "lookups at block {block} (key0 {key0})");
                for (i, place) in places.iter().enumerate() {
                    assert_eq!(*place == NOT_FOUND_AT, held[i].is_none() || key0, "place {i} at block {block}");
                }
                // Growth between the lookup and the inserts on some blocks
                // (every place stale), a removal on others.
                if block % 3 == 1 {
                    placed.reserve(200_000 * (block + 1));
                    probed.reserve(200_000 * (block + 1));
                }
                if block % 3 == 2 {
                    let gone = key_of(3, None);
                    let _ = placed.remove(&gone, key_at);
                    let _ = probed.remove(&gone, key_at);
                }
                let first = store.len() as u64;
                store.extend(keys.iter().copied());
                let appended: Vec<(Hash, u64)> = keys.iter().enumerate().map(|(i, k)| (*k, first + i as u64)).collect();
                let key_at = |slot: u64| store[slot as usize];
                placed.insert_sorted_known_at(&appended, &held, &places, key_at).unwrap();
                probed.insert_sorted_known(&appended, &held, key_at).unwrap();
                assert_eq!(placed.len(), probed.len(), "len at block {block} (key0 {key0})");
                for (a, b) in placed.shards.iter().zip(&probed.shards) {
                    assert_eq!((a.bits, a.len), (b.bits, b.len), "shard shape at block {block} (key0 {key0})");
                    assert!(a.buckets == b.buckets, "buckets at block {block} (key0 {key0})");
                }
            }
        }
    }

    fn key_of(n: u64, shard_byte: Option<u8>) -> Hash {
        let mut key = *blake3::hash(&n.to_le_bytes()).as_bytes();
        if let Some(byte) = shard_byte {
            key[0] = byte;
        }
        key
    }

    /// Random inserts, overwrites and removes against a `HashMap`, with a
    /// slot store standing in for the entry file (slots are append-only, as
    /// in the tree). `universe` keys sharing `key[0]` (or spread when `None`).
    fn differential(seed: u64, ops: usize, universe: u64, shard: Option<u8>) {
        let mut stream = Stream(seed);
        let mut store: Vec<Hash> = Vec::new();
        let mut index = TagIndex::default();
        let mut oracle: HashMap<Hash, u64> = HashMap::new();
        for _ in 0..ops {
            let key = key_of(stream.next() % universe, shard);
            match stream.next() % 4 {
                0 | 1 => {
                    let slot = store.len() as u64;
                    store.push(key);
                    let key_at = |slot: u64| store[slot as usize];
                    assert_eq!(index.insert(key, slot, key_at).unwrap(), oracle.insert(key, slot));
                }
                2 => {
                    let key_at = |slot: u64| store[slot as usize];
                    assert_eq!(index.remove(&key, key_at), oracle.remove(&key));
                }
                _ => {
                    let key_at = |slot: u64| store[slot as usize];
                    assert_eq!(index.get(&key, key_at), oracle.get(&key).copied());
                }
            }
            assert_eq!(index.len(), oracle.len());
        }
        let key_at = |slot: u64| store[slot as usize];
        for (key, slot) in &oracle {
            assert_eq!(index.get(key, key_at), Some(*slot));
        }
        for n in universe..universe + 1000 {
            assert_eq!(index.get(&key_of(n, shard), key_at), None);
        }
    }

    /// [`differential`] on one shard directly: a small table, so probes wrap
    /// around and removals shift runs back.
    fn shard_differential(seed: u64, ops: usize, universe: u64) {
        let mut stream = Stream(seed);
        let mut store: Vec<Hash> = Vec::new();
        let mut shard = Shard::default();
        let mut oracle: HashMap<Hash, u64> = HashMap::new();
        for _ in 0..ops {
            let key = key_of(stream.next() % universe, None);
            match stream.next() % 4 {
                0 | 1 => {
                    let slot = store.len() as u64;
                    store.push(key);
                    let key_at = |slot: u64| store[slot as usize];
                    assert_eq!(shard.insert(&key, slot, &key_at, MAX_BITS).unwrap(), oracle.insert(key, slot));
                }
                2 => {
                    let key_at = |slot: u64| store[slot as usize];
                    assert_eq!(shard.remove(&key, &key_at), oracle.remove(&key));
                }
                _ => {
                    let key_at = |slot: u64| store[slot as usize];
                    assert_eq!(shard.get(&key, &key_at).map(|(_, slot)| slot), oracle.get(&key).copied());
                }
            }
            assert_eq!(shard.len, oracle.len());
        }
    }

    #[test]
    fn matches_a_hash_map_in_one_small_shard_with_wraparound_and_backward_shifts() {
        for seed in 0..20 {
            shard_differential(seed, 20_000, 40);
            differential(seed, 2_000, 40, Some(7));
        }
    }

    /// Keys a sender ground to share `key[0]` spread over the shards: past the
    /// point where one shard would have been full they all insert.
    /// Probabilistic under the per-process seed: 400 keys over 256 shards
    /// of 12, so a shard overflows with probability about 3e-6.
    #[test]
    fn keys_sharing_their_first_byte_do_not_fill_one_shard() {
        // 16 buckets a shard: 12 keys at the 3/4 load.
        let mut index = TagIndex::with_max_bits(MIN_BITS);
        let store: Vec<Hash> = (0..400u64).map(|n| key_of(n, Some(0))).collect();
        let key_at = |slot: u64| store[slot as usize];
        for (slot, key) in store.iter().enumerate() {
            assert_eq!(index.insert(*key, slot as u64, key_at), Ok(None), "key {slot}");
        }
        assert_eq!(index.len(), store.len());
    }

    /// A shard past its limit is an error, not a panic, and the index keeps
    /// answering for what it holds.
    #[test]
    fn a_full_shard_is_an_error() {
        let mut index = TagIndex::with_max_bits(MIN_BITS);
        let store: Vec<Hash> = (0..(SHARDS as u64 * 16)).map(|n| key_of(n, Some(0))).collect();
        let key_at = |slot: u64| store[slot as usize];
        let refused = store
            .iter()
            .enumerate()
            .find_map(|(slot, key)| index.insert(*key, slot as u64, key_at).err().map(|err| (slot, err)));
        let (slot, err) = refused.expect("more keys than the shards hold");
        assert!(matches!(err, IndexError::ShardFull { max_bits: MIN_BITS, .. }), "{err}");
        for (held, key) in store.iter().enumerate().take(slot) {
            assert_eq!(index.get(key, key_at), Some(held as u64));
        }
        let mut pairs: Vec<(Hash, u64)> = store.iter().enumerate().map(|(slot, key)| (*key, slot as u64)).collect();
        pairs.sort_unstable();
        assert!(TagIndex::with_max_bits(MIN_BITS).insert_sorted(&pairs, key_at).is_err());
    }

    #[test]
    fn matches_a_hash_map_across_shards_and_growth() {
        differential(99, 400_000, 150_000, None);
    }

    #[test]
    fn sorted_inserts_match_single_inserts() {
        let mut store: Vec<Hash> = Vec::new();
        let mut pairs: Vec<(Hash, u64)> = Vec::new();
        for n in 0..50_000u64 {
            let key = key_of(n, None);
            pairs.push((key, store.len() as u64));
            store.push(key);
        }
        pairs.sort_unstable();
        let key_at = |slot: u64| store[slot as usize];
        let mut sorted = TagIndex::default();
        sorted.reserve(1000);
        sorted.insert_sorted(&pairs[..25_000], key_at).unwrap();
        sorted.insert_sorted(&pairs[25_000..], key_at).unwrap();
        let mut single = TagIndex::default();
        for (key, slot) in &pairs {
            assert_eq!(single.insert(*key, *slot, key_at), Ok(None));
        }
        assert_eq!(sorted.len(), 50_000);
        for (key, slot) in &pairs {
            assert_eq!(sorted.get(key, key_at), Some(*slot));
            assert_eq!(single.get(key, key_at), Some(*slot));
        }
        assert!(sorted.memory_bytes() < 50_000 * 22, "{} bytes", sorted.memory_bytes());
    }

    #[test]
    fn the_shared_index_applies_sorted_batches_like_single_operations() {
        let mut stream = Stream(7);
        let mut store: Vec<Hash> = Vec::new();
        let shared = SharedOffsetIndex::default();
        let mut oracle: HashMap<Hash, u64> = HashMap::new();
        for _ in 0..40 {
            let mut batch: HashMap<Hash, Option<u64>> = HashMap::new();
            for _ in 0..2_000 {
                let key = key_of(stream.next() % 30_000, None);
                let value = if stream.next().is_multiple_of(5) {
                    None
                } else {
                    store.push(key);
                    Some(store.len() as u64 - 1)
                };
                batch.insert(key, value);
            }
            let mut changes: Vec<(Hash, Option<u64>)> = batch.into_iter().collect();
            changes.sort_unstable_by_key(|(key, _)| *key);
            let key_at = |value: u64| store[value as usize];
            let previous = shared.apply_sorted(&changes, key_at).unwrap();
            for ((key, value), previous) in changes.iter().zip(previous) {
                let expected = match value {
                    Some(value) => oracle.insert(*key, *value),
                    None => oracle.remove(key),
                };
                assert_eq!(previous, expected);
            }
            assert_eq!(shared.len(), oracle.len());
        }
        let key_at = |value: u64| store[value as usize];
        for (key, value) in &oracle {
            assert_eq!(shared.get(key, key_at), Some(*value));
        }
    }

    #[test]
    fn a_read_behind_a_held_shard_is_counted_as_a_wait_and_answers_the_same() {
        let key = key_of(1, Some(9));
        let store = [key];
        let key_at = |value: u64| store[value as usize];
        let shared = SharedOffsetIndex::default();
        shared.insert(key, 0, key_at).unwrap();
        let (count_before, _) = thread_read_waits();
        assert_eq!(shared.get(&key, key_at), Some(0));
        assert_eq!(thread_read_waits().0, count_before, "an uncontended read is not a wait");
        let ready = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let held = shared.write(shared.shard(&key));
            let reader = scope.spawn(|| {
                ready.wait();
                let found = shared.get(&key, key_at);
                (found, thread_read_waits())
            });
            ready.wait();
            std::thread::sleep(std::time::Duration::from_millis(50));
            drop(held);
            let (found, (count, ns)) = reader.join().unwrap();
            assert_eq!(found, Some(0));
            assert_eq!(count, 1);
            assert!(ns > 0, "waited {ns} ns");
        });
    }

    #[test]
    fn readers_of_untouched_keys_see_them_while_a_writer_applies_batches() {
        let stable: Vec<Hash> = (0..5_000u64).map(|n| key_of(n, None)).collect();
        let churn: Vec<Hash> = (1_000_000..1_050_000u64).map(|n| key_of(n, None)).collect();
        let store: Vec<Hash> = stable.iter().chain(churn.iter()).copied().collect();
        let shared = SharedOffsetIndex::default();
        let key_at = |value: u64| store[value as usize];
        let mut initial: Vec<(Hash, Option<u64>)> = stable.iter().enumerate().map(|(i, key)| (*key, Some(i as u64))).collect();
        initial.sort_unstable_by_key(|(key, _)| *key);
        shared.apply_sorted(&initial, key_at).unwrap();
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                for round in 0..20usize {
                    let mut changes: Vec<(Hash, Option<u64>)> = churn
                        .iter()
                        .enumerate()
                        .map(|(i, key)| (*key, round.is_multiple_of(2).then_some((stable.len() + i) as u64)))
                        .collect();
                    changes.sort_unstable_by_key(|(key, _)| *key);
                    shared.apply_sorted(&changes, key_at).unwrap();
                }
            });
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..20 {
                        for (i, key) in stable.iter().enumerate() {
                            assert_eq!(shared.get(key, key_at), Some(i as u64));
                        }
                    }
                });
            }
            writer.join().unwrap();
        });
    }

    /// What [`shared_fixture`] returns: the store, the index over it, and
    /// the batch of keys with their held offsets.
    type SharedFixture = (Vec<Hash>, SharedOffsetIndex, Vec<(Hash, Option<u64>)>);

    /// A shared index over `live` keys (offsets are store positions) and a
    /// sorted batch of `batch` keys, half of them held, half misses.
    fn shared_fixture(live: u64, batch: u64) -> SharedFixture {
        let store: Vec<Hash> = (0..live).map(|n| key_of(n, None)).collect();
        let index = SharedOffsetIndex::default();
        let mut pairs: Vec<(Hash, Option<u64>)> = store.iter().enumerate().map(|(i, k)| (*k, Some(i as u64))).collect();
        pairs.sort_unstable_by_key(|(k, _)| *k);
        index.apply_sorted(&pairs, |offset| store[offset as usize]).unwrap();
        let mut keys: Vec<(Hash, Option<u64>)> = (0..batch)
            .map(|n| if n % 2 == 0 { (key_of(n * 7 % live, None), None) } else { (key_of(live + n, None), None) })
            .collect();
        keys.sort_unstable_by_key(|(k, _)| *k);
        keys.dedup_by_key(|(k, _)| *k);
        (store, index, keys)
    }

    /// `get_many` (the pipelined lookup) against `get` a key: held keys, keys
    /// never held, repeated keys, keys whose fingerprint collides with a held
    /// one's (a candidate that does not confirm), and a ahead hint per
    /// candidate.
    #[test]
    fn shared_get_many_matches_get() {
        let (store, index, keys) = shared_fixture(60_000, 20_000);
        let key_at = |offset: u64| store[offset as usize];
        let mut probe: Vec<Hash> = keys.iter().map(|(key, _)| *key).collect();
        probe.extend(store.iter().step_by(17).copied());
        probe.extend_from_slice(&probe[..100].to_vec());
        // Same fingerprint bytes as a held key, a different key.
        probe.extend(store.iter().take(50).map(|key| {
            let mut other = *key;
            other[31] ^= 0xff;
            other
        }));
        for len in [0, 1, 7, PIPE_LOCATE, PIPE_BUCKET + 3, probe.len()] {
            let mut out = vec![Some(u64::MAX); len];
            let hints = std::sync::atomic::AtomicUsize::new(0);
            index.get_many(&probe[..len], &mut out, key_at, |_| {
                hints.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            });
            for (key, got) in probe[..len].iter().zip(&out) {
                assert_eq!(*got, index.get(key, key_at), "len {len}");
            }
            assert!(hints.into_inner() >= out.iter().flatten().count());
        }
    }

    /// `apply_sorted` (prefetched runs) against one `insert`/`remove` a key:
    /// the same previous values and the same index afterwards.
    #[test]
    fn shared_apply_sorted_matches_single_ops() {
        let (mut store, batched, keys) = shared_fixture(60_000, 20_000);
        let (_, single, _) = shared_fixture(60_000, 20_000);
        // Held keys alternately removed and moved to a fresh offset; missing
        // keys inserted at a fresh offset.
        let changes: Vec<(Hash, Option<u64>)> = keys
            .iter()
            .enumerate()
            .map(|(i, (key, _))| {
                if i % 3 == 0 {
                    (*key, None)
                } else {
                    store.push(*key);
                    (*key, Some(store.len() as u64 - 1))
                }
            })
            .collect();
        let key_at = |offset: u64| store[offset as usize];
        let got = batched.apply_sorted(&changes, key_at).unwrap();
        let want: Vec<Option<u64>> = changes
            .iter()
            .map(|(key, value)| match value {
                Some(value) => single.insert(*key, *value, key_at).unwrap(),
                None => single.remove(key, key_at),
            })
            .collect();
        assert_eq!(got, want);
        assert_eq!(batched.len(), single.len());
        for (key, _) in &changes {
            assert_eq!(batched.get(key, key_at), single.get(key, key_at));
        }
    }

    /// The key0 mode (`N42_INDEX_SHARD_KEY0`) answers like the seeded one:
    /// sorted inserts, sorted applies and batch lookups.
    #[test]
    fn the_key0_mode_answers_like_the_seeded_mode() {
        let mut store: Vec<Hash> = (0..40_000u64).map(|n| key_of(n, None)).collect();
        let key_at = |slot: u64| store[slot as usize];
        let mut pairs: Vec<(Hash, u64)> = store.iter().enumerate().map(|(i, k)| (*k, i as u64)).collect();
        pairs.sort_unstable();
        let (mut seeded, mut key0) = (TagIndex::with_key0(false), TagIndex::with_key0(true));
        seeded.insert_sorted(&pairs, key_at).unwrap();
        key0.insert_sorted(&pairs, key_at).unwrap();
        let probes: Vec<Hash> = (0..60_000u64).map(|n| key_of(n, None)).collect();
        let (mut a, mut b) = (vec![None; probes.len()], vec![None; probes.len()]);
        seeded.get_into(&mut a, |i| &probes[i], key_at);
        key0.get_into(&mut b, |i| &probes[i], key_at);
        assert_eq!(a, b);
        assert_eq!(a.iter().flatten().count(), 40_000);

        let (shared_seeded, shared_key0) = (SharedOffsetIndex::with_key0(false), SharedOffsetIndex::with_key0(true));
        let initial: Vec<(Hash, Option<u64>)> = pairs.iter().map(|(k, slot)| (*k, Some(*slot))).collect();
        assert_eq!(shared_seeded.apply_sorted(&initial, key_at).unwrap(), shared_key0.apply_sorted(&initial, key_at).unwrap());
        let mut changes: Vec<(Hash, Option<u64>)> = (20_000..60_000u64)
            .map(|n| {
                let key = key_of(n, None);
                if n % 3 == 0 {
                    (key, None)
                } else {
                    store.push(key);
                    (key, Some(store.len() as u64 - 1))
                }
            })
            .collect();
        changes.sort_unstable_by_key(|(key, _)| *key);
        let key_at = |slot: u64| store[slot as usize];
        let got = shared_seeded.apply_sorted(&changes, key_at).unwrap();
        assert_eq!(got, shared_key0.apply_sorted(&changes, key_at).unwrap());
        assert!(got.iter().any(Option::is_some) && got.iter().any(Option::is_none));
        assert_eq!(shared_seeded.len(), shared_key0.len());
        for (key, _) in &changes {
            assert_eq!(shared_seeded.get(key, key_at), shared_key0.get(key, key_at));
        }
    }

    /// The partition is a stable grouping by shard: every position once,
    /// each shard's run in the batch's order.
    #[test]
    fn the_partition_groups_by_shard_in_batch_order() {
        let keys: Vec<Hash> = (0..50_000u64).map(|n| key_of(n, None)).collect();
        for n in [0usize, 1, 7, PARTITION_CHUNK, PARTITION_CHUNK + 1, keys.len()] {
            let runs = partition_by_shard(n, shard_of, |i| &keys[i], |i| i).unwrap();
            assert_eq!(runs.items.len(), n);
            assert_eq!(runs.starts[SHARDS], n);
            let mut seen = vec![false; n];
            for shard in 0..SHARDS {
                let run = &runs.items[runs.starts[shard]..runs.starts[shard + 1]];
                assert!(run.windows(2).all(|pair| pair[0] < pair[1]), "shard {shard} in batch order");
                for i in run {
                    assert_eq!(shard_of(&keys[*i]), shard);
                    assert!(!std::mem::replace(&mut seen[*i], true));
                }
            }
            assert!(seen.iter().all(|seen| *seen));
        }
    }

    /// The seeded batch lookup (buckets by shard, then confirmed in order)
    /// and the key-free insert of a block with known slots answer as
    /// `get` / `insert_sorted`, across blocks of held, new and moved keys,
    /// and an insert whose `held` is wrong falls back to the reading insert.
    #[test]
    fn seeded_batch_paths_match_single_operations() {
        for key0 in [false, true] {
            let mut store: Vec<Hash> = Vec::new();
            let (mut known, mut plain) = (TagIndex::with_key0(key0), TagIndex::with_key0(key0));
            let mut stream = Stream(11);
            for round in 0..12u64 {
                let mut keys: Vec<Hash> = (0..6_000).map(|_| key_of(stream.next() % 40_000, None)).collect();
                keys.sort_unstable();
                keys.dedup();
                let first = store.len() as u64;
                store.extend_from_slice(&keys);
                let key_at = |slot: u64| store[slot as usize];
                let mut held = vec![Some(u64::MAX); keys.len()];
                known.get_batch(&mut held, |i| &keys[i], key_at);
                let want: Vec<Option<u64>> = keys.iter().map(|key| known.get(key, key_at)).collect();
                assert_eq!(held, want, "round {round}");
                let mut plain_held = vec![None; keys.len()];
                plain.get_batch_chunked(&mut plain_held, |i| &keys[i], key_at);
                assert_eq!(plain_held, want);
                let mut partitioned = vec![Some(u64::MAX); keys.len()];
                known.get_batch_partitioned(&mut partitioned, |i| &keys[i], key_at);
                assert_eq!(partitioned, want);
                let pairs: Vec<(Hash, u64)> = keys.iter().enumerate().map(|(i, key)| (*key, first + i as u64)).collect();
                if round == 7 {
                    // A wrong `held` (every slot off by one): the fallback.
                    let wrong: Vec<Option<u64>> = held.iter().map(|slot| slot.map(|slot| slot + 1)).collect();
                    known.insert_sorted_known(&pairs, &wrong, key_at).unwrap();
                } else {
                    known.insert_sorted_known(&pairs, &held, key_at).unwrap();
                }
                plain.insert_sorted(&pairs, key_at).unwrap();
                assert_eq!(known.len(), plain.len());
            }
            let key_at = |slot: u64| store[slot as usize];
            for n in 0..41_000 {
                let key = key_of(n, None);
                assert_eq!(known.get(&key, key_at), plain.get(&key, key_at));
            }
        }
    }

    /// Two keys in one seeded shard with one fingerprint: the pipelined
    /// batch takes the first candidate on the probe path, finds the other
    /// key there and looks the key up in full -- the same answers as `get`,
    /// with the hints asked for and changing nothing.
    #[test]
    fn the_pipelined_batch_confirms_a_fingerprint_collision() {
        let mut seen: HashMap<(usize, u64), Hash> = HashMap::new();
        let (a, b) = (0u64..)
            .find_map(|n| {
                let key = key_of(n, None);
                seen.insert((shard_of(&key), fingerprint(&key)), key).map(|other| (other, key))
            })
            .unwrap();
        let mut sorted = [a, b];
        sorted.sort_unstable();
        // Store: slot 0 holds `a`, slot 1 `b`.
        let store = [a, b];
        let key_at = |slot: u64| store[slot as usize];
        let hints = std::sync::atomic::AtomicUsize::new(0);
        let ahead = |slot: u64, _: KeyRead| {
            assert!(slot < 2);
            hints.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        };
        let mut index = TagIndex::with_key0(false);
        index.insert(a, 0, key_at).unwrap();
        // `b` absent: its first candidate is `a`'s slot, refused.
        let mut out = vec![Some(9); 2];
        index.get_batch_ahead(&mut out, |i| &sorted[i], key_at, ahead);
        let want: Vec<Option<u64>> = sorted.iter().map(|key| index.get(key, key_at)).collect();
        assert_eq!(out, want);
        assert_eq!(want.iter().flatten().count(), 1);
        // Both held: whichever is second on the path is found in full.
        index.insert(b, 1, key_at).unwrap();
        index.get_batch_ahead(&mut out, |i| &sorted[i], key_at, ahead);
        assert_eq!(out, sorted.iter().map(|key| index.get(key, key_at)).collect::<Vec<_>>());
        assert_eq!(out.iter().flatten().count(), 2);
        assert!(hints.load(std::sync::atomic::Ordering::Relaxed) > 0);
    }

    #[test]
    fn tag_get_into_matches_get() {
        let store: Vec<Hash> = (0..50_000u64).map(|n| key_of(n, None)).collect();
        let mut index = TagIndex::default();
        let key_at = |slot: u64| store[slot as usize];
        for (slot, key) in store.iter().enumerate() {
            index.insert(*key, slot as u64, key_at).unwrap();
        }
        let probes: Vec<Hash> = (0..30_000u64).map(|n| key_of(n * 3, None)).collect();
        for len in [0usize, 1, 5, 8, 9, 1024, probes.len()] {
            let mut out = vec![Some(u64::MAX); len];
            index.get_into(&mut out, |i| &probes[i], key_at);
            for (i, got) in out.iter().enumerate() {
                assert_eq!(*got, index.get(&probes[i], key_at));
            }
        }
    }

    /// `cargo test -p n42-twig-core --release --features rayon --lib -- --ignored
    /// --nocapture shard_mode_bench`: the root job's index paths at a fleet7
    /// X22 leader's shape, key0 shards (`N42_INDEX_SHARD_KEY0`) against
    /// seeded ones, both in one process. The fleet's index holds ~2.03M live
    /// keys (33.5 MB of tables) over an entry file of ~440M records of ~39
    /// bytes, and a block touches ~400k keys, nearly all held: so the index
    /// holds `IDXBENCH_LIVE` keys (default 2M), the store keeps 40-byte
    /// records on 4 KB pages as each block appended them (sorted), and every
    /// block is `IDXBENCH_BATCH` sorted keys (default 400k), `IDXBENCH_NEW`
    /// per mille of them new (default 10). `IDXBENCH_WARM` blocks (default
    /// 30) spread the live keys over recent blocks before `IDXBENCH_ROUNDS`
    /// (default 15) are timed. Before each timed step the caches are swept
    /// with 512 MB of other traffic (`IDXBENCH_SWEEP_MB`, 0 = off), as the
    /// block's execution sweeps them between root jobs. Per mode: the
    /// held-slot pass as chunks of `get_into`, as the partitioned pass, as
    /// `get_batch` and as `get_batch_ahead` with the entry reads' hints (the
    /// store reads a key through a slot -> offset table, as the file store
    /// does), the tree's `insert_sorted` and `insert_sorted_known` (alternate
    /// rounds), the read view's `apply_sorted`; medians in microseconds, on a
    /// pool of `IDXBENCH_THREADS` (default 16). `IDXBENCH_NOISE=16` with the
    /// process under `taskset -c 0-15` shares the pool's cores with random
    /// memory readers, as the leader's root job shares them with the next
    /// block's execution.
    #[cfg(feature = "rayon")]
    #[test]
    #[ignore = "timing; run by hand in release"]
    fn shard_mode_bench() {
        use rayon::prelude::*;
        const RECORD: usize = 40;
        let var = |name: &str, default: usize| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default);
        let (live, batch, new_pm, warm, rounds, threads, sweep_mb) = (
            var("IDXBENCH_LIVE", 2_000_000),
            var("IDXBENCH_BATCH", 400_000),
            var("IDXBENCH_NEW", 10),
            var("IDXBENCH_WARM", 30),
            var("IDXBENCH_ROUNDS", 15),
            var("IDXBENCH_THREADS", 16),
            var("IDXBENCH_SWEEP_MB", 512),
        );
        let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
        // Every block's keys, decided up front so both modes see the same.
        let mut stream = Stream(42);
        let mut keys_live: Vec<Hash> = (0..live as u64).map(|n| key_of(n, None)).collect();
        let mut next_new = live as u64;
        let mut blocks: Vec<Vec<Hash>> = keys_live.chunks(batch).map(|chunk| {
            let mut chunk = chunk.to_vec();
            chunk.sort_unstable();
            chunk
        }).collect();
        let first_timed = blocks.len() + warm;
        for _ in 0..warm + rounds {
            let fresh = batch * new_pm / 1000;
            let mut keys: Vec<Hash> = (0..batch - fresh).map(|_| keys_live[(stream.next() % keys_live.len() as u64) as usize]).collect();
            for _ in 0..fresh {
                keys_live.push(key_of(next_new, None));
                keys.push(key_of(next_new, None));
                next_new += 1;
            }
            keys.sort_unstable();
            keys.dedup();
            blocks.push(keys);
        }
        let total: usize = blocks.iter().map(Vec::len).sum();
        let median = |mut v: Vec<u128>| {
            v.sort_unstable();
            v.get(v.len() / 2).copied().unwrap_or(0)
        };
        let mut sweep = vec![0u64; sweep_mb << 17];
        let mut sweep_now = |pool: &rayon::ThreadPool| {
            pool.install(|| sweep.par_chunks_mut(1 << 16).for_each(|chunk| chunk.iter_mut().for_each(|word| *word = word.wrapping_add(1))));
        };
        // `IDXBENCH_NOISE` threads reading a 1 GB buffer at random the whole
        // time: the leader's pool shares its cores (run under `taskset`)
        // and memory with the next block's execution.
        let noise = var("IDXBENCH_NOISE", 0);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let noisy: Vec<_> = (0..noise)
            .map(|t| {
                let stop = std::sync::Arc::clone(&stop);
                std::thread::spawn(move || {
                    let buffer = vec![1u64; 1 << 27];
                    let (mut x, mut sum) = (t as u64 + 1, 0u64);
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        for _ in 0..4096 {
                            x ^= x << 13;
                            x ^= x >> 7;
                            x ^= x << 17;
                            sum = sum.wrapping_add(buffer[(x as usize) & ((1 << 27) - 1)]);
                        }
                    }
                    sum
                })
            })
            .collect();
        for key0 in [true, false, true, false] {
            // The entry store: 40-byte records, on 4 KB pages like the
            // mapped entry file, each found through a slot -> byte offset
            // table as the file store's are (two dependent reads a key).
            let mut store: Vec<u8> = Vec::with_capacity(total * RECORD);
            let mut offsets: Vec<u64> = Vec::with_capacity(total);
            #[cfg(target_os = "linux")]
            // SAFETY: advice on these vectors' own (not yet touched) allocations.
            unsafe {
                libc::madvise(store.as_mut_ptr().cast(), total * RECORD, libc::MADV_NOHUGEPAGE);
                libc::madvise(offsets.as_mut_ptr().cast(), total * 8, libc::MADV_NOHUGEPAGE);
            }
            let mut tag = TagIndex::with_key0(key0);
            let shared = SharedOffsetIndex::with_key0(key0);
            let (mut chunked_us, mut batch_us, mut ahead_us, mut piped_us, mut insert_us, mut known_us, mut apply_us, mut sink) =
                (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), 0usize);
            for (number, keys) in blocks.iter().enumerate() {
                let timed = number >= first_timed;
                let first = offsets.len() as u64;
                for key in keys {
                    offsets.push(store.len() as u64);
                    store.extend_from_slice(key);
                    store.extend_from_slice(&[0u8; RECORD - 32]);
                }
                let key_at = |slot: u64| -> Hash {
                    let at = offsets[slot as usize] as usize;
                    store[at..at + 32].try_into().unwrap()
                };
                let pairs: Vec<(Hash, u64)> = keys.iter().enumerate().map(|(i, key)| (*key, first + i as u64)).collect();
                let changes: Vec<(Hash, Option<u64>)> = pairs.iter().map(|(key, slot)| (*key, Some(*slot))).collect();
                let mut held = vec![None; keys.len()];
                let mut time = |into: &mut Vec<u128>, f: &mut (dyn FnMut() + Send)| {
                    if timed && sweep_mb > 0 {
                        sweep_now(&pool);
                    }
                    let at = std::time::Instant::now();
                    pool.install(&mut *f);
                    if timed {
                        into.push(at.elapsed().as_micros());
                    }
                };
                let mut chunked = vec![None; keys.len()];
                time(&mut chunked_us, &mut || tag.get_batch_chunked(&mut chunked, |i| &keys[i], key_at));
                // The partitioned pass that came before, the pipelined one
                // without and with the entry reads' hints, the order rotating
                // by block.
                let prefetch_at = |slot: u64, stage: KeyRead| match stage {
                    KeyRead::Locate => prefetch_line(offsets.as_ptr().wrapping_add(slot as usize)),
                    KeyRead::Record => {
                        if let Some(at) = offsets.get(slot as usize) {
                            prefetch_line(store.as_ptr().wrapping_add(*at as usize));
                        }
                    }
                };
                let mut hinted = vec![None; keys.len()];
                let mut piped = vec![None; keys.len()];
                for step in 0..3 {
                    match (number + step) % 3 {
                        0 => time(&mut batch_us, &mut || tag.get_batch_partitioned(&mut held, |i| &keys[i], key_at)),
                        1 => time(&mut piped_us, &mut || tag.get_batch(&mut piped, |i| &keys[i], key_at)),
                        _ => time(&mut ahead_us, &mut || tag.get_batch_ahead(&mut hinted, |i| &keys[i], key_at, prefetch_at)),
                    }
                }
                assert_eq!(held, chunked);
                assert_eq!(hinted, chunked);
                assert_eq!(piped, chunked);
                sink += held.iter().flatten().count();
                if number % 2 == 0 {
                    time(&mut insert_us, &mut || tag.insert_sorted(&pairs, key_at).unwrap());
                } else {
                    time(&mut known_us, &mut || tag.insert_sorted_known(&pairs, &held, key_at).unwrap());
                }
                time(&mut apply_us, &mut || sink += shared.apply_sorted(&changes, key_at).unwrap().iter().flatten().count());
            }
            assert_eq!(tag.len(), shared.len());
            println!(
                "{} live {} batch ~{} threads {}: held chunked {} us partitioned {} us get_batch {} us hinted {} us, insert_sorted {} us insert_known {} us, apply_sorted {} us (index {} MB, sink {sink})",
                if key0 { "key0  " } else { "seeded" },
                tag.len(),
                blocks[first_timed].len(),
                threads,
                median(chunked_us),
                median(batch_us),
                median(piped_us),
                median(ahead_us),
                median(insert_us),
                median(known_us),
                median(apply_us),
                tag.memory_bytes() >> 20,
            );
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for thread in noisy {
            let _ = thread.join();
        }
    }

    /// `cargo test -p n42-twig-core --release --features rayon --lib -- --ignored
    /// --nocapture batch_lookup_bench`: the read view's `apply_sorted` (its
    /// overwrite path, every key held) and the tree's held-slot pass, one
    /// lookup a key against `get_into`, over a 4M-key index and a 326k-key
    /// block (half misses for the held-slot pass).
    #[test]
    #[ignore = "timing; run by hand in release"]
    fn batch_lookup_bench() {
        let (store, index, keys) = shared_fixture(4_000_000, 326_000);
        let key_at = |offset: u64| store[offset as usize];
        let rounds = 20;
        let time = |f: &dyn Fn() -> usize| {
            let mut best = u128::MAX;
            let mut sink = 0;
            for _ in 0..rounds {
                let at = std::time::Instant::now();
                sink += f();
                best = best.min(at.elapsed().as_micros());
            }
            (best, sink)
        };
        // Every held key mapped again to the offset it holds: the overwrite
        // path (a probe, then a bucket write), the same index every round.
        let overwrites: Vec<(Hash, Option<u64>)> =
            keys.iter().filter_map(|(key, _)| index.get(key, key_at).map(|offset| (*key, Some(offset)))).collect();
        let (apply, a) = time(&|| index.apply_sorted(&overwrites, key_at).map_or(0, |out| out.len()));
        println!("shared apply_sorted: {apply} us ({} overwrites, sink {a})", overwrites.len());

        let mut tag = TagIndex::default();
        let mut pairs: Vec<(Hash, u64)> = store.iter().enumerate().map(|(i, k)| (*k, i as u64)).collect();
        pairs.sort_unstable_by_key(|(k, _)| *k);
        tag.insert_sorted(&pairs, key_at).unwrap();
        let probes: Vec<Hash> = keys.iter().map(|(k, _)| *k).collect();
        let (before, a) = time(&|| probes.iter().map(|k| tag.get(k, key_at)).filter(Option::is_some).count());
        let (after, b) = time(&|| {
            let mut out = vec![None; probes.len()];
            tag.get_into(&mut out, |i| &probes[i], key_at);
            out.iter().filter(|o| o.is_some()).count()
        });
        println!("tag held slots (one thread): get {before} us, get_into {after} us (sinks {a} {b})");
    }
}
