// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The flat account table, stage 0: shadow mode only
//! (`docs/STATE_LAYOUT_DESIGN_6M.md`, sections 2 and 4, and its "Stage 0
//! findings").
//!
//! An address-keyed array of two-way buckets, one 64-byte way an account,
//! holding the account's nonce and balance at two heights of one chain (the
//! table's lineage). A block's post-state is written into it where the block's
//! output is final ([`absorb_sharded`] at the leader's filing,
//! [`absorb_bundle`] at the follower's published output). The direct-transfer
//! path's parent reads are still answered by the state stack; with
//! `N42_FLAT_TABLE=shadow` one read in `N42_FLAT_TABLE_SAMPLE` is also answered
//! here and compared ([`Shadow`]). The stack's answer is always the one used.
//!
//! Correctness rests on three rules, each a fallback to the stack, never a
//! guess:
//! - a reader whose anchor (the parent it reads at, by number and hash) is not
//!   on the lineage does not use the table;
//! - a block absorbed above the tip on a parent that is not the tip (the
//!   child of an abandoned own block's replacement or of a sibling, a block
//!   after one the engine imported by its own path, a restart) cuts the
//!   lineage: every version written so far becomes invalid (the table's floor
//!   rises past the highest height ever written) and the lineage starts again
//!   at that block; a block at or below the tip is not written at all;
//! - a fill (a stack answer installed by a reader) is only made at the tip,
//!   with no writer pass running, and only if the bucket did not change
//!   since the reader probed it (the bucket's sequence word).
//!
//! Layout of a way (eight words), deliberately not section 2.1's: a 32-bit
//! fingerprint cannot detect a collision, so the way carries a 64-bit keyed
//! tag, and the bucket's sequence word shares a word with way 0's previous
//! nonce (kept as a delta from the current one):
//!
//! ```text
//! 0 tag        keyed 64-bit fingerprint of the address; 0 = empty way
//! 1 heights    cur_h (low 32) | prev_h (high 32); u32::MAX = none
//! 2 cur nonce  bits 0..62 the nonce, bit 62 ABSENT, bit 63 NOT REPRESENTABLE
//! 3 aux        bits 0..30 cur nonce - prev nonce, bits 30..32 prev flags,
//!              bits 32..64 the bucket's sequence (way 0 only; odd = locked)
//! 4-5 cur balance (u128), 6-7 prev balance (u128)
//! ```

use alloy_primitives::{Address, B256, U256};
use evm2::evm::AccountInfo;
use reth_trie::bundle_state::{BundleAccount, BundleState};
use std::sync::{
    atomic::{fence, AtomicBool, AtomicU64, Ordering},
    Mutex, OnceLock,
};

/// `N42_FLAT_TABLE`: `shadow` builds the table, writes every absorbed block
/// into it and compares a sample of the direct path's parent reads; anything
/// else (the default) leaves it out entirely. Read once.
pub fn shadow() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let on = n42_env::var("N42_FLAT_TABLE").is_some_and(|v| v.trim().eq_ignore_ascii_case("shadow"));
        if on {
            tracing::info!(target: "n42::flat_table", slots = slots_from_env(), sample = sample_every(), "flat account table in shadow mode");
        }
        on
    })
}

/// `N42_FLAT_TABLE_SAMPLE`: one parent read in this many is also answered by
/// the table (default 16; 1 = every read). Read once.
pub fn sample_every() -> u32 {
    static EVERY: OnceLock<u32> = OnceLock::new();
    *EVERY.get_or_init(|| n42_env::parse::<u32>("N42_FLAT_TABLE_SAMPLE", 16).max(1))
}

/// `N42_FLAT_TABLE_SLOTS`: the table's ways (default 2^22, rounded up to a
/// power of two, at least 1024): 64 bytes each.
pub fn slots_from_env() -> usize {
    n42_env::parse::<usize>("N42_FLAT_TABLE_SLOTS", 1 << 22).clamp(1024, 1 << 32).next_power_of_two()
}

/// The process's table: `Some` only with [`shadow`] on.
pub fn table() -> Option<&'static FlatTable> {
    static TABLE: OnceLock<Option<FlatTable>> = OnceLock::new();
    TABLE.get_or_init(|| shadow().then(|| FlatTable::new(slots_from_env()))).as_ref()
}

const WAY_WORDS: usize = 8;
const BUCKET_WORDS: usize = 2 * WAY_WORDS;
const TAG: usize = 0;
const HEIGHTS: usize = 1;
const NONCE: usize = 2;
const AUX: usize = 3;
const BAL: usize = 4;
const PREV_BAL: usize = 6;
const NONE_H: u32 = u32::MAX;
/// The highest height a version can carry (u32::MAX means none).
const MAX_H: u64 = (u32::MAX - 1) as u64;
const NONCE_BITS: u64 = (1 << 62) - 1;
const DELTA_BITS: u64 = (1 << 30) - 1;
const SEQ_ONE: u64 = 1 << 32;
const RING: usize = 64;

/// A version's flags: the account does not exist.
const ABSENT: u64 = 1;
/// A version's flags: the account is not representable (code, a balance over
/// 2^128, a nonce over 2^62, an emptiness the three fields do not give).
const OPAQUE: u64 = 2;

#[repr(C, align(128))]
struct Bucket {
    w: [AtomicU64; BUCKET_WORDS],
}

/// Why a sampled read was not answered by the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The account's versions are both newer than the anchor (or none older).
    OlderThanPrev,
    /// The anchor is not on the lineage (or the lineage was cut since).
    OffLineage,
    /// The account's version says it is not representable in a way.
    NotRepresentable,
    /// The bucket is full of other accounts.
    Collision,
    /// The bucket has room but does not hold the account.
    Empty,
    /// A writer held the bucket through every retry.
    Busy,
}

impl Reason {
    const fn index(self) -> usize {
        self as usize
    }

    /// The reason's name on the log lines.
    pub const fn name(self) -> &'static str {
        match self {
            Self::OlderThanPrev => "older_than_prev",
            Self::OffLineage => "off_lineage",
            Self::NotRepresentable => "not_representable",
            Self::Collision => "collision",
            Self::Empty => "empty",
            Self::Busy => "busy",
        }
    }
}

/// What the table answers for an account at an anchor: `Some((nonce,
/// balance))` for an account that exists without code, `None` for one that
/// does not exist.
pub type Answer = Option<(u64, u128)>;

/// One way's contents, decoded (the mismatch log's slot dump).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WayDump {
    /// The way's tag.
    pub tag: u64,
    /// The current version's height (`u32::MAX`: none).
    pub cur_h: u32,
    /// The current version's flags (1 absent, 2 not representable).
    pub cur_flags: u64,
    /// The current version's nonce.
    pub cur_nonce: u64,
    /// The current version's balance.
    pub cur_balance: u128,
    /// The previous version's height (`u32::MAX`: none).
    pub prev_h: u32,
    /// The previous version's flags.
    pub prev_flags: u64,
    /// The previous version's nonce.
    pub prev_nonce: u64,
    /// The previous version's balance.
    pub prev_balance: u128,
}

/// A value as a way stores it: flags, nonce, balance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Value {
    flags: u64,
    nonce: u64,
    balance: u128,
}

impl Value {
    /// `info` (`None`: the account does not exist) as a way holds it.
    fn of(info: Option<&AccountInfo>) -> Self {
        let Some(info) = info else { return Self { flags: ABSENT, nonce: 0, balance: 0 } };
        let nonce = if info.nonce <= NONCE_BITS { info.nonce } else { 0 };
        let balance = u128::try_from(info.balance).ok();
        let fields_empty = info.nonce == 0 && info.balance.is_zero() && info.is_empty_code_hash();
        match balance {
            Some(balance) if info.is_empty_code_hash() && info.nonce <= NONCE_BITS && info.is_empty() == fields_empty => {
                Self { flags: 0, nonce, balance }
            }
            _ => Self { flags: OPAQUE, nonce, balance: 0 },
        }
    }

    const fn answer(self) -> Result<Answer, Reason> {
        if self.flags & OPAQUE != 0 {
            Err(Reason::NotRepresentable)
        } else if self.flags & ABSENT != 0 {
            Ok(None)
        } else {
            Ok(Some((self.nonce, self.balance)))
        }
    }
}

/// Whether the stack's answer `stack` and the table's `table` are the same
/// account: both absent, or both present with the same nonce and balance and
/// no code.
pub fn same(stack: Option<&AccountInfo>, table: Answer) -> bool {
    match (stack, table) {
        (None, None) => true,
        (Some(info), Some((nonce, balance))) => {
            info.nonce == nonce && info.balance == U256::from(balance) && info.is_empty_code_hash()
        }
        _ => false,
    }
}

/// A block, as the lineage knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockId {
    /// Its number.
    pub number: u64,
    /// Its hash.
    pub hash: B256,
    /// Its parent's hash.
    pub parent: B256,
}

/// Which path a reader is on (the line its counters are logged on).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The leader's build.
    Build,
    /// A follower's import.
    Import,
}

impl Role {
    /// The role's name on the log lines.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Import => "import",
        }
    }
}

/// The state a reader reads at: the parent block, by number and hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Anchor {
    /// The parent's number.
    pub number: u64,
    /// The parent's hash.
    pub hash: B256,
    /// The reader's path.
    pub role: Role,
}

#[derive(Debug, Default)]
struct Lineage {
    /// Absorbed blocks, oldest first, consecutive numbers on one chain.
    blocks: std::collections::VecDeque<(u64, B256)>,
    /// The highest height any version was ever written at.
    high: Option<u64>,
}

impl Lineage {
    /// The hash the lineage holds at `number`.
    fn at(&self, number: u64) -> Option<B256> {
        let &(first, _) = self.blocks.front()?;
        let (n, h) = self.blocks.get(usize::try_from(number.checked_sub(first)?).ok()?)?;
        (*n == number).then_some(*h)
    }

    /// Whether the lineage holds `hash` at `number`, under that hash or one
    /// consensus sealed the build with (`alias`: the build's tree renamed,
    /// `crate::chain_alias`).
    fn holds(&self, number: u64, hash: B256, alias: fn(B256) -> Option<B256>) -> bool {
        self.at(number).is_some_and(|held| held == hash || alias(held) == Some(hash))
    }

    fn tip(&self) -> Option<(u64, B256)> {
        self.blocks.back().copied()
    }

    /// The tip is known by `hash` from now on; true.
    fn rename_tip(&mut self, hash: B256) -> bool {
        if let Some(tip) = self.blocks.back_mut() {
            tip.1 = hash;
        }
        true
    }
}


/// The table: the buckets, the lineage and the words readers check.
pub struct FlatTable {
    /// The mapping as made (unmapped on drop) and its length.
    map_start: usize,
    mapped: usize,
    /// The first bucket, at the mapping's first 2 MB boundary.
    base: *const Bucket,
    mask: usize,
    keys: [u64; 4],
    lineage: Mutex<Lineage>,
    /// Where a build filed under its builder's hash was renamed to.
    alias: fn(B256) -> Option<B256>,
    absorbing: Mutex<()>,
    /// The published tip's height (`u64::MAX`: none).
    tip: AtomicU64,
    /// A writer pass is running.
    writing: AtomicBool,
    /// Bumped at every cut: a reader that opened before it stops.
    epoch: AtomicU64,
    /// Versions below this height are invalid.
    floor: AtomicU64,
    /// The process's totals, for the tests and the shutdown line.
    totals: Totals,
}

// SAFETY: the buckets are atomics only; the pointer is into the mapping the
// table owns and releases on drop.
unsafe impl Send for FlatTable {}
// SAFETY: as above; every access to a bucket goes through its atomics.
unsafe impl Sync for FlatTable {}

impl std::fmt::Debug for FlatTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlatTable")
            .field("ways", &((self.mask + 1) * 2))
            .field("tip", &self.tip.load(Ordering::Relaxed))
            .field("floor", &self.floor.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Drop for FlatTable {
    fn drop(&mut self) {
        // SAFETY: `map_start..map_start + mapped` is the mapping `new` made
        // and nothing else unmapped; no reference into it outlives the table.
        unsafe {
            libc::munmap(self.map_start as *mut libc::c_void, self.mapped);
        }
    }
}

/// The page the buckets are aligned to.
const HUGE: usize = 2 << 20;

#[inline]
fn fold(a: u64, b: u64) -> u64 {
    let p = u128::from(a).wrapping_mul(u128::from(b));
    (p as u64) ^ ((p >> 64) as u64)
}

/// Four random odd keys for the address hash: a collision cannot be ground
/// for without them.
fn random_keys() -> [u64; 4] {
    use std::hash::{BuildHasher, Hasher};
    let state = std::collections::hash_map::RandomState::new();
    let mut keys = [0u64; 4];
    for (i, key) in keys.iter_mut().enumerate() {
        let mut hasher = state.build_hasher();
        hasher.write_usize(i);
        *key = hasher.finish() | 1;
    }
    keys
}

#[inline]
fn word(bytes: &[u8]) -> u64 {
    let mut out = [0u8; 8];
    out[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(out)
}

/// A way of a bucket's words, decoded.
#[derive(Debug, Clone, Copy)]
struct Way {
    tag: u64,
    cur_h: u32,
    cur: Value,
    prev_h: u32,
    prev: Value,
}

impl Way {
    fn of(words: &[u64; BUCKET_WORDS], way: usize) -> Self {
        let o = way * WAY_WORDS;
        let nonce_word = words[o + NONCE];
        let aux = words[o + AUX];
        let cur = Value {
            flags: nonce_word >> 62,
            nonce: nonce_word & NONCE_BITS,
            balance: u128::from(words[o + BAL]) | (u128::from(words[o + BAL + 1]) << 64),
        };
        let prev = Value {
            flags: (aux >> 30) & 3,
            nonce: cur.nonce.wrapping_sub(aux & DELTA_BITS),
            balance: u128::from(words[o + PREV_BAL]) | (u128::from(words[o + PREV_BAL + 1]) << 64),
        };
        Self { tag: words[o + TAG], cur_h: words[o + HEIGHTS] as u32, cur, prev_h: (words[o + HEIGHTS] >> 32) as u32, prev }
    }

    fn dump(self) -> WayDump {
        WayDump {
            tag: self.tag,
            cur_h: self.cur_h,
            cur_flags: self.cur.flags,
            cur_nonce: self.cur.nonce,
            cur_balance: self.cur.balance,
            prev_h: self.prev_h,
            prev_flags: self.prev.flags,
            prev_nonce: self.prev.nonce,
            prev_balance: self.prev.balance,
        }
    }

    /// Whether a version at `h` is valid for a read at `anchor`: at or above
    /// the floor and at or below the anchor.
    const fn usable(h: u32, floor: u64, anchor: u64) -> bool {
        h != NONE_H && h as u64 >= floor && h as u64 <= anchor
    }

    /// The value at `anchor`, or why there is none.
    fn at(self, floor: u64, anchor: u64) -> Result<Answer, Reason> {
        if Self::usable(self.cur_h, floor, anchor) {
            self.cur.answer()
        } else if Self::usable(self.prev_h, floor, anchor) {
            self.prev.answer()
        } else if self.cur_h != NONE_H && (self.cur_h as u64) < floor {
            Err(Reason::OffLineage)
        } else {
            Err(Reason::OlderThanPrev)
        }
    }
}

/// The words of one way, ready to store.
struct WayWords {
    tag: u64,
    heights: u64,
    nonce: u64,
    aux_low: u64,
    balance: u128,
    prev_balance: u128,
}

impl WayWords {
    /// `value` at `h` over the version `prev` (kept when its nonce delta fits).
    fn new(tag: u64, h: u32, value: Value, prev: Option<(u32, Value)>) -> Self {
        let kept = prev.and_then(|(prev_h, prev)| {
            let delta = value.nonce.checked_sub(prev.nonce)?;
            (delta <= DELTA_BITS).then_some((prev_h, prev, delta))
        });
        let (prev_h, prev_flags, delta, prev_balance) = match kept {
            Some((prev_h, prev, delta)) => (prev_h, prev.flags, delta, prev.balance),
            None => (NONE_H, 0, 0, 0),
        };
        Self {
            tag,
            heights: u64::from(h) | (u64::from(prev_h) << 32),
            nonce: (value.flags << 62) | value.nonce,
            aux_low: delta | (prev_flags << 30),
            balance: value.balance,
            prev_balance,
        }
    }
}

/// Where a reader stands after a probe that found the account missing: the
/// bucket as probed, for the fill.
#[derive(Debug, Clone, Copy)]
pub struct Probe {
    bucket: usize,
    aux: u64,
    fillable: bool,
}

/// A reader's view of the lineage, opened on its anchor.
#[derive(Debug, Clone, Copy)]
pub struct Reader {
    anchor: u64,
    epoch: u64,
    floor: u64,
}

/// The process's counters, cumulative (the per-build ones are a [`ShadowRun`]'s).
#[derive(Debug, Default)]
pub struct Totals {
    /// Sampled reads.
    pub reads: AtomicU64,
    /// Sampled reads the table answered.
    pub hits: AtomicU64,
    /// Answers that differed from the stack's.
    pub mismatches: AtomicU64,
    /// Fallback answers installed.
    pub fills: AtomicU64,
    /// Ways written by writer passes.
    pub written: AtomicU64,
    /// Lineage cuts.
    pub cuts: AtomicU64,
}

impl FlatTable {
    /// A table of `slots` ways (rounded up to a power of two, at least two),
    /// in a private anonymous mapping advised onto 2 MB pages
    /// (`MADV_HUGEPAGE`: the host's THP mode decides; nothing on the host
    /// changes). Untouched pages cost nothing.
    pub fn new(slots: usize) -> Self {
        let buckets = (slots / 2).max(1).next_power_of_two();
        let bytes = buckets * std::mem::size_of::<Bucket>();
        // One huge page more than the buckets need, to align them.
        let mapped = bytes.div_ceil(HUGE) * HUGE + HUGE;
        // SAFETY: a fresh private anonymous mapping, checked below.
        let raw = unsafe {
            libc::mmap(std::ptr::null_mut(), mapped, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
        };
        assert!(raw != libc::MAP_FAILED, "the flat table's {mapped} bytes could not be mapped");
        let map_start = raw as usize;
        let aligned = map_start.div_ceil(HUGE) * HUGE;
        // SAFETY: `aligned..map_start + mapped` lies inside the mapping. The
        // advice is a hint; its failure changes nothing but the page size.
        unsafe {
            libc::madvise(aligned as *mut libc::c_void, map_start + mapped - aligned, libc::MADV_HUGEPAGE);
        }
        Self {
            map_start,
            mapped,
            base: aligned as *const Bucket,
            mask: buckets - 1,
            keys: random_keys(),
            lineage: Mutex::new(Lineage::default()),
            alias: crate::chain_alias::filed_under,
            absorbing: Mutex::new(()),
            tip: AtomicU64::new(u64::MAX),
            writing: AtomicBool::new(false),
            epoch: AtomicU64::new(0),
            floor: AtomicU64::new(0),
            totals: Totals::default(),
        }
    }

    /// The table with `alias` naming where a build was renamed to (tests).
    pub fn with_alias(mut self, alias: fn(B256) -> Option<B256>) -> Self {
        self.alias = alias;
        self
    }

    /// The table's cumulative counters.
    pub const fn totals(&self) -> &Totals {
        &self.totals
    }

    /// Ways in the table.
    pub const fn ways(&self) -> usize {
        (self.mask + 1) * 2
    }

    #[inline]
    fn bucket(&self, i: usize) -> &Bucket {
        // SAFETY: `i <= mask`, and the mapping holds `mask + 1` buckets from
        // `base`, zeroed (an all-zero bucket is an empty one).
        unsafe { &*self.base.add(i & self.mask) }
    }

    /// The bucket and the tag of `address`.
    #[inline]
    fn locate(&self, address: &Address) -> (usize, u64) {
        let b = address.as_slice();
        let (x, y, z) = (word(&b[0..8]), word(&b[8..16]), word(&b[16..20]));
        let [k0, k1, k2, k3] = self.keys;
        let h = fold(fold(x ^ k0, y ^ k1) ^ z, k2);
        let tag = fold(h ^ k3, x.rotate_left(29) ^ y ^ z.rotate_left(7) ^ k0) | 1;
        ((h as usize) & self.mask, tag)
    }

    /// The bucket's words as one consistent snapshot, and its sequence word;
    /// `None` when a writer held it through every retry.
    fn snapshot(&self, i: usize) -> Option<([u64; BUCKET_WORDS], u64)> {
        let bucket = self.bucket(i);
        for _ in 0..64 {
            let s0 = bucket.w[AUX].load(Ordering::Acquire);
            if (s0 >> 32) & 1 == 1 {
                std::hint::spin_loop();
                continue;
            }
            let mut words = [0u64; BUCKET_WORDS];
            for (k, w) in words.iter_mut().enumerate() {
                *w = bucket.w[k].load(Ordering::Relaxed);
            }
            fence(Ordering::Acquire);
            if bucket.w[AUX].load(Ordering::Relaxed) == s0 {
                words[AUX] = s0;
                return Some((words, s0));
            }
        }
        None
    }

    /// Takes the bucket's lock (its sequence odd); returns the locked word.
    fn lock(&self, i: usize) -> u64 {
        let bucket = self.bucket(i);
        loop {
            let s = bucket.w[AUX].load(Ordering::Relaxed);
            if (s >> 32) & 1 == 0
                && bucket.w[AUX].compare_exchange_weak(s, s.wrapping_add(SEQ_ONE), Ordering::Acquire, Ordering::Relaxed).is_ok()
            {
                fence(Ordering::Release);
                return s.wrapping_add(SEQ_ONE);
            }
            std::hint::spin_loop();
        }
    }

    /// Stores `way`'s words into way `w` of a bucket this thread holds (way
    /// 0's low aux bits are stored by the unlock).
    fn store_way(&self, i: usize, w: usize, way: &WayWords) {
        let bucket = self.bucket(i);
        let o = w * WAY_WORDS;
        bucket.w[o + TAG].store(way.tag, Ordering::Relaxed);
        bucket.w[o + HEIGHTS].store(way.heights, Ordering::Relaxed);
        bucket.w[o + NONCE].store(way.nonce, Ordering::Relaxed);
        bucket.w[o + BAL].store(way.balance as u64, Ordering::Relaxed);
        bucket.w[o + BAL + 1].store((way.balance >> 64) as u64, Ordering::Relaxed);
        bucket.w[o + PREV_BAL].store(way.prev_balance as u64, Ordering::Relaxed);
        bucket.w[o + PREV_BAL + 1].store((way.prev_balance >> 64) as u64, Ordering::Relaxed);
        if w == 1 {
            bucket.w[o + AUX].store(way.aux_low, Ordering::Relaxed);
        }
    }

    /// Releases a bucket locked at `locked`, way 0's low aux bits `low`.
    fn unlock(&self, i: usize, locked: u64, low: u64) {
        let seq = locked.wrapping_add(SEQ_ONE) & !0xffff_ffff;
        self.bucket(i).w[AUX].store(seq | (low & 0xffff_ffff), Ordering::Release);
    }

    /// The way to put a new account into: an empty one, else the one whose
    /// current version is the oldest (an invalid one counts as oldest).
    fn victim(words: &[u64; BUCKET_WORDS], floor: u64) -> usize {
        let a = Way::of(words, 0);
        let b = Way::of(words, 1);
        if a.tag == 0 {
            return 0;
        }
        if b.tag == 0 {
            return 1;
        }
        let age = |way: &Way| if way.cur_h == NONE_H || (way.cur_h as u64) < floor { 0 } else { u64::from(way.cur_h) + 1 };
        if age(&b) < age(&a) { 1 } else { 0 }
    }

    /// The writer's put: `value` for `address` at height `h`.
    fn put(&self, address: &Address, h: u32, value: Value, floor: u64) {
        let (i, tag) = self.locate(address);
        let locked = self.lock(i);
        let bucket = self.bucket(i);
        let mut words = [0u64; BUCKET_WORDS];
        for (k, w) in words.iter_mut().enumerate() {
            *w = bucket.w[k].load(Ordering::Relaxed);
        }
        let found = (0..2).find(|&w| words[w * WAY_WORDS + TAG] == tag);
        let (w, way) = match found {
            Some(w) => {
                let old = Way::of(&words, w);
                let valid = |h2: u32| h2 != NONE_H && h2 as u64 >= floor;
                let keep = if valid(old.cur_h) && old.cur_h < h {
                    Some((old.cur_h, old.cur))
                } else if old.cur_h == h && valid(old.prev_h) && old.prev_h < h {
                    Some((old.prev_h, old.prev))
                } else {
                    None
                };
                (w, WayWords::new(tag, h, value, keep))
            }
            None => (Self::victim(&words, floor), WayWords::new(tag, h, value, None)),
        };
        self.store_way(i, w, &way);
        let low = if w == 0 { way.aux_low } else { words[AUX] & 0xffff_ffff };
        self.unlock(i, locked, low);
    }

    /// Opens a reader on `number`/`hash`: `None` when it is not on the lineage
    /// (or below the floor, or beyond what a version can carry).
    pub fn open(&self, number: u64, hash: B256) -> Option<Reader> {
        if number > MAX_H {
            return None;
        }
        let lineage = self.lineage.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !lineage.holds(number, hash, self.alias) {
            return None;
        }
        let floor = self.floor.load(Ordering::SeqCst);
        (number >= floor).then(|| Reader { anchor: number, epoch: self.epoch.load(Ordering::SeqCst), floor })
    }

    /// `address` at the reader's anchor: the table's answer, or why there is
    /// none (with the probe a fill needs when the account is missing).
    pub fn lookup(&self, reader: &Reader, address: &Address) -> Result<Answer, (Reason, Option<Probe>)> {
        let (i, tag) = self.locate(address);
        let Some((words, aux)) = self.snapshot(i) else { return Err((Reason::Busy, None)) };
        // A fill is made only at the tip with no writer pass running, both
        // read after the bucket: any pass that changed the bucket since is
        // caught by the sequence, any pass that ran before by the tip.
        let tip = self.tip.load(Ordering::SeqCst);
        let writing = self.writing.load(Ordering::SeqCst);
        if self.epoch.load(Ordering::SeqCst) != reader.epoch {
            return Err((Reason::OffLineage, None));
        }
        match (0..2).find(|&w| words[w * WAY_WORDS + TAG] == tag) {
            Some(w) => Way::of(&words, w).at(reader.floor, reader.anchor).map_err(|reason| (reason, None)),
            None => {
                let full = words[TAG] != 0 && words[WAY_WORDS + TAG] != 0;
                let reason = if full { Reason::Collision } else { Reason::Empty };
                let fillable = tip == reader.anchor && !writing;
                Err((reason, Some(Probe { bucket: i, aux, fillable })))
            }
        }
    }

    /// Installs `info` (the stack's answer at the reader's anchor) for a
    /// missing account the probe saw, if the probe allows a fill and the
    /// bucket has not changed since. Returns whether it was installed.
    pub fn fill(&self, reader: &Reader, address: &Address, probe: Probe, info: Option<&AccountInfo>) -> bool {
        if !probe.fillable || reader.anchor > MAX_H {
            return false;
        }
        let (i, tag) = self.locate(address);
        if i != probe.bucket {
            return false;
        }
        let bucket = self.bucket(i);
        let locked = probe.aux.wrapping_add(SEQ_ONE);
        if bucket.w[AUX].compare_exchange(probe.aux, locked, Ordering::Acquire, Ordering::Relaxed).is_err() {
            return false;
        }
        fence(Ordering::Release);
        let mut words = [0u64; BUCKET_WORDS];
        for (k, w) in words.iter_mut().enumerate() {
            *w = bucket.w[k].load(Ordering::Relaxed);
        }
        let w = Self::victim(&words, reader.floor);
        let way = WayWords::new(tag, reader.anchor as u32, Value::of(info), None);
        self.store_way(i, w, &way);
        let low = if w == 0 { way.aux_low } else { probe.aux & 0xffff_ffff };
        self.unlock(i, locked, low);
        self.totals.fills.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Both ways of `address`'s bucket, decoded (the mismatch log), and which
    /// of them carries its tag.
    pub fn dump(&self, address: &Address) -> Option<([WayDump; 2], Option<usize>)> {
        let (i, tag) = self.locate(address);
        let (words, _) = self.snapshot(i)?;
        let ways = [Way::of(&words, 0).dump(), Way::of(&words, 1).dump()];
        Some((ways, (0..2).find(|&w| words[w * WAY_WORDS + TAG] == tag)))
    }

    /// Begins the writer pass of `block`: `None` for a block at or below
    /// the lineage's tip -- one already absorbed (a second filing, or a late
    /// `complete` under its builder's hash after the tip was renamed), or a
    /// sibling (a late filing of an abandoned build, the other leader's
    /// block at a height this node also built). Such a block is not written:
    /// readers anchored on it fall back, and its child, if one comes, cuts
    /// the lineage. A block above the tip whose parent is not the tip cuts
    /// the lineage first (see the module's rules).
    pub fn begin(&self, block: BlockId) -> Option<Pass<'_>> {
        let guard = self.absorbing.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut lineage = self.lineage.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if lineage.tip().is_some_and(|(number, _)| block.number <= number) {
            return None;
        }
        // The parent is the tip, under its own hash or the one consensus
        // sealed it with (then the lineage takes the sealed one).
        let contiguous = match lineage.tip() {
            Some((number, hash)) if number.checked_add(1) == Some(block.number) => {
                hash == block.parent || ((self.alias)(hash) == Some(block.parent) && lineage.rename_tip(block.parent))
            }
            _ => false,
        };
        if !contiguous {
            self.cut(&mut lineage);
        }
        let floor = self.floor.load(Ordering::SeqCst);
        let write = block.number >= floor && block.number <= MAX_H;
        self.writing.store(true, Ordering::SeqCst);
        drop(lineage);
        Some(Pass { table: self, block, floor, write, cut: !contiguous, written: AtomicU64::new(0), finished: false, _guard: guard })
    }

    /// Cuts the lineage: every version written so far becomes invalid.
    fn cut(&self, lineage: &mut Lineage) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
        let floor = lineage.high.map_or(0, |high| high + 1).max(self.floor.load(Ordering::SeqCst));
        self.floor.store(floor, Ordering::SeqCst);
        lineage.blocks.clear();
        self.tip.store(u64::MAX, Ordering::SeqCst);
        self.totals.cuts.fetch_add(1, Ordering::Relaxed);
    }
}

/// A writer pass: puts every account of one block, then publishes the block
/// as the lineage's tip ([`Self::finish`]). Dropped unfinished, it cuts the
/// lineage (a half-written block is never read).
#[derive(Debug)]
pub struct Pass<'a> {
    table: &'a FlatTable,
    block: BlockId,
    floor: u64,
    write: bool,
    cut: bool,
    written: AtomicU64,
    finished: bool,
    _guard: std::sync::MutexGuard<'a, ()>,
}

impl Pass<'_> {
    /// `address`'s value after the block (`None`: it does not exist).
    #[inline]
    pub fn put(&self, address: &Address, info: Option<&AccountInfo>) {
        if self.write {
            self.table.put(address, self.block.number as u32, Value::of(info), self.floor);
            self.written.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Whether the pass began by cutting the lineage.
    pub const fn was_cut(&self) -> bool {
        self.cut
    }

    /// Ways written so far.
    pub fn written(&self) -> u64 {
        self.written.load(Ordering::Relaxed)
    }

    /// Publishes the block as the lineage's tip.
    pub fn finish(mut self) {
        let table = self.table;
        let mut lineage = table.lineage.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        lineage.blocks.push_back((self.block.number, self.block.hash));
        while lineage.blocks.len() > RING {
            lineage.blocks.pop_front();
        }
        if self.write {
            lineage.high = Some(lineage.high.map_or(self.block.number, |high| high.max(self.block.number)));
        }
        table.tip.store(self.block.number, Ordering::SeqCst);
        table.writing.store(false, Ordering::SeqCst);
        table.totals.written.fetch_add(self.written(), Ordering::Relaxed);
        self.finished = true;
    }
}

impl Drop for Pass<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let table = self.table;
        let mut lineage = table.lineage.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.write {
            lineage.high = Some(lineage.high.map_or(self.block.number, |high| high.max(self.block.number)));
        }
        table.cut(&mut lineage);
        table.writing.store(false, Ordering::SeqCst);
    }
}

/// Below this many accounts a bundle is written on the calling thread.
const PARALLEL_MIN: usize = 4096;

fn log_write(block: &BlockId, source: &'static str, took: std::time::Duration, written: u64, cut: bool, table: &FlatTable) {
    tracing::info!(
        target: "n42::flat_table",
        number = block.number,
        source,
        flat_write_us = took.as_micros() as u64,
        flat_written = written,
        flat_cut = cut,
        flat_floor = table.floor.load(Ordering::Relaxed),
        "flat table write"
    );
}

/// The leader's writer pass: a block filed as its output shards with the
/// executor's residual laid over them (`built_executions::shards_ready`),
/// one task a shard on the build pool, then the residual (which wins).
pub fn absorb_sharded(table: &FlatTable, block: BlockId, shards: &crate::output_shards::FrozenShards, residual: &BundleState) {
    let at = std::time::Instant::now();
    let Some(pass) = table.begin(block) else { return };
    shards.par_for_each_final(crate::parallel_common::build_pool(), &|address, account| pass.put(address, account.info.as_ref()));
    for (address, account) in &residual.state {
        pass.put(address, account.info.as_ref());
    }
    let (written, cut) = (pass.written(), pass.was_cut());
    pass.finish();
    log_write(&block, "shards", at.elapsed(), written, cut, table);
}

/// The writer pass of a block whose post-state is one execution output: the
/// follower's published output, or a leader's build filed whole. An output
/// handed out elided (`N42_MERGE_ELIDE`) is its shards under its thin
/// bundle, walked on this thread; a whole bundle is written on the build
/// pool.
pub fn absorb_output<R>(table: &FlatTable, block: BlockId, output: &reth_execution_types::BlockExecutionOutput<R>, source: &'static str) {
    let at = std::time::Instant::now();
    let Some(pass) = table.begin(block) else { return };
    match n42_sharded_output::shards_of(output) {
        Some(shards) => n42_sharded_output::for_each_account(Some(&*shards), &output.state, &mut |address, account| {
            pass.put(address, account.info.as_ref());
        }),
        None => put_bundle(&pass, &output.state),
    }
    let (written, cut) = (pass.written(), pass.was_cut());
    pass.finish();
    log_write(&block, source, at.elapsed(), written, cut, table);
}

fn put_bundle(pass: &Pass<'_>, bundle: &BundleState) {
    if bundle.state.len() < PARALLEL_MIN {
        for (address, account) in &bundle.state {
            pass.put(address, account.info.as_ref());
        }
        return;
    }
    use rayon::prelude::*;
    let entries: Vec<(&Address, &BundleAccount)> = bundle.state.iter().collect();
    crate::parallel_common::build_pool().install(|| {
        entries.par_chunks(2048).for_each(|chunk| {
            for (address, account) in chunk {
                pass.put(address, account.info.as_ref());
            }
        });
    });
}

/// [`absorb_sharded`] into the process's table, when there is one.
pub fn absorb_filed_shards(block: BlockId, shards: &crate::output_shards::FrozenShards, residual: &BundleState) {
    if let Some(table) = table() {
        absorb_sharded(table, block, shards, residual);
    }
}

/// [`absorb_output`] into the process's table, when there is one.
pub fn absorb_filed_output<R>(block: BlockId, output: &reth_execution_types::BlockExecutionOutput<R>, source: &'static str) {
    if let Some(table) = table() {
        absorb_output(table, block, output, source);
    }
}

/// The table, the anchor and the sample rate a build or import reads with:
/// what a [`crate::direct_transfer::DirectTransfers`] carries with the table
/// on.
#[derive(Debug, Clone, Copy)]
pub struct FlatRead {
    /// The table.
    pub table: &'static FlatTable,
    /// The parent read at.
    pub anchor: Anchor,
    /// One read in this many is sampled.
    pub every: u32,
}

/// The shadow reads of a build on (or import of a child of) the block
/// `number`/`hash`; `None` with the table off -- the knob's one branch a
/// block.
pub fn flat_read(number: u64, hash: B256, role: Role) -> Option<FlatRead> {
    let table = table()?;
    Some(FlatRead { table, anchor: Anchor { number, hash, role }, every: sample_every() })
}

/// One run's counters (a build's batches or an import's), summed from its
/// batches' [`Shadow`]s as they end.
#[derive(Debug, Default)]
struct RunStats {
    reads: AtomicU64,
    hits: AtomicU64,
    fallbacks: [AtomicU64; 6],
    mismatches: AtomicU64,
    fills: AtomicU64,
    /// Batches whose anchor was not on the lineage when they opened.
    off_lineage_batches: AtomicU64,
}

/// A run's shadow reads: one [`Shadow`] a batch, the counters logged once at
/// the run's end ([`Self::log`]).
#[derive(Debug)]
pub struct ShadowRun {
    read: FlatRead,
    stats: std::sync::Arc<RunStats>,
}

/// What a run's shadow reads came to (the log line's fields; the tests).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunCounts {
    /// Sampled reads.
    pub reads: u64,
    /// Sampled reads the table answered.
    pub hits: u64,
    /// Fallbacks by [`Reason`], in its order.
    pub fallbacks: [u64; 6],
    /// Answers that differed from the stack's.
    pub mismatches: u64,
    /// Fallback answers installed.
    pub fills: u64,
}

impl ShadowRun {
    /// A run reading at `read`'s anchor.
    pub fn new(read: FlatRead) -> Self {
        Self { read, stats: Default::default() }
    }

    /// A batch's shadow, its reader opened now: after the batch's state is
    /// open, so a parent filed by then is on the lineage.
    pub fn shadow(&self) -> Shadow {
        let reader = self.read.table.open(self.read.anchor.number, self.read.anchor.hash);
        if reader.is_none() {
            self.stats.off_lineage_batches.fetch_add(1, Ordering::Relaxed);
        }
        Shadow { read: self.read, reader, left: 0, local: RunCounts::default(), stats: std::sync::Arc::clone(&self.stats) }
    }

    /// The counters so far.
    pub fn counts(&self) -> RunCounts {
        let s = &self.stats;
        let mut fallbacks = [0u64; 6];
        for (out, counter) in fallbacks.iter_mut().zip(&s.fallbacks) {
            *out = counter.load(Ordering::Relaxed);
        }
        RunCounts {
            reads: s.reads.load(Ordering::Relaxed),
            hits: s.hits.load(Ordering::Relaxed),
            fallbacks,
            mismatches: s.mismatches.load(Ordering::Relaxed),
            fills: s.fills.load(Ordering::Relaxed),
        }
    }

    /// The run's line: the block being built or imported, its sampled reads,
    /// hits, fallbacks by reason, mismatches and fills.
    pub fn log(&self) {
        let c = self.counts();
        let [older, off, opaque, collision, empty, busy] = c.fallbacks;
        tracing::info!(
            target: "n42::flat_table",
            role = self.read.anchor.role.name(),
            number = self.read.anchor.number + 1,
            flat_reads = c.reads,
            flat_hits = c.hits,
            flat_fb_older_than_prev = older,
            flat_fb_off_lineage = off,
            flat_fb_not_representable = opaque,
            flat_fb_collision = collision,
            flat_fb_empty = empty,
            flat_fb_busy = busy,
            flat_off_lineage_batches = self.stats.off_lineage_batches.load(Ordering::Relaxed),
            flat_mismatches = c.mismatches,
            flat_mismatches_total = self.read.table.totals.mismatches.load(Ordering::Relaxed),
            flat_fills = c.fills,
            "flat table shadow"
        );
    }
}

/// How many mismatches are logged in full.
const MISMATCH_LOGS: u64 = 8;
static MISMATCHES_LOGGED: AtomicU64 = AtomicU64::new(0);

/// One batch's shadow reads: every `every`-th parent read is also answered by
/// the table and compared; the stack's answer is the one returned.
#[derive(Debug)]
pub struct Shadow {
    read: FlatRead,
    reader: Option<Reader>,
    left: u32,
    local: RunCounts,
    stats: std::sync::Arc<RunStats>,
}

impl Shadow {
    /// The stack's `read` of `address`, sampled into the comparison.
    #[inline]
    pub fn read<E>(&mut self, address: &Address, read: impl FnOnce() -> Result<Option<AccountInfo>, E>) -> Result<Option<AccountInfo>, E> {
        if self.left > 0 {
            self.left -= 1;
            return read();
        }
        self.left = self.read.every.saturating_sub(1);
        self.sampled(address, read)
    }

    fn sampled<E>(&mut self, address: &Address, read: impl FnOnce() -> Result<Option<AccountInfo>, E>) -> Result<Option<AccountInfo>, E> {
        self.local.reads += 1;
        let Some(reader) = self.reader else {
            self.local.fallbacks[Reason::OffLineage.index()] += 1;
            return read();
        };
        let table = self.read.table;
        // The table first: a fill needs the bucket as it was before the
        // stack's read (design 2.3).
        let looked = table.lookup(&reader, address);
        let out = read();
        let Ok(stack) = &out else { return out };
        match looked {
            Ok(answer) => {
                if same(stack.as_ref(), answer) {
                    self.local.hits += 1;
                } else {
                    self.local.mismatches += 1;
                    self.mismatch(address, &reader, stack.as_ref(), answer);
                }
            }
            Err((reason, probe)) => {
                self.local.fallbacks[reason.index()] += 1;
                if let Some(probe) = probe
                    && table.fill(&reader, address, probe, stack.as_ref())
                {
                    self.local.fills += 1;
                }
            }
        }
        out
    }

    #[cold]
    fn mismatch(&self, address: &Address, reader: &Reader, stack: Option<&AccountInfo>, table: Answer) {
        if MISMATCHES_LOGGED.fetch_add(1, Ordering::Relaxed) >= MISMATCH_LOGS {
            return;
        }
        let stack = stack.map(|info| (info.nonce, info.balance, info.code_hash));
        let slot = self.read.table.dump(address);
        tracing::warn!(
            target: "n42::flat_table",
            %address,
            role = self.read.anchor.role.name(),
            anchor = reader.anchor,
            anchor_hash = %self.read.anchor.hash,
            floor = reader.floor,
            ?stack,
            ?table,
            ?slot,
            "flat table mismatch: the table's answer differs from the state stack's"
        );
    }
}

impl Drop for Shadow {
    fn drop(&mut self) {
        let (s, c) = (&self.stats, &self.local);
        s.reads.fetch_add(c.reads, Ordering::Relaxed);
        s.hits.fetch_add(c.hits, Ordering::Relaxed);
        for (counter, n) in s.fallbacks.iter().zip(c.fallbacks) {
            if n > 0 {
                counter.fetch_add(n, Ordering::Relaxed);
            }
        }
        s.mismatches.fetch_add(c.mismatches, Ordering::Relaxed);
        s.fills.fetch_add(c.fills, Ordering::Relaxed);
        let totals = &self.read.table.totals;
        totals.reads.fetch_add(c.reads, Ordering::Relaxed);
        totals.hits.fetch_add(c.hits, Ordering::Relaxed);
        totals.mismatches.fetch_add(c.mismatches, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, RwLock};

    fn addr(i: u64) -> Address {
        Address::left_padding_from(&(0x7_0000 + i).to_be_bytes())
    }

    fn h(i: u64) -> B256 {
        B256::left_padding_from(&i.to_be_bytes())
    }

    fn info(nonce: u64, balance: u128) -> AccountInfo {
        AccountInfo { nonce, balance: U256::from(balance), ..Default::default() }
    }

    fn id(number: u64, hash: B256, parent: B256) -> BlockId {
        BlockId { number, hash, parent }
    }

    /// Absorbs `block` with `accounts` (`None`: the account does not exist).
    fn absorb(table: &FlatTable, block: BlockId, accounts: &[(Address, Option<AccountInfo>)]) {
        let pass = table.begin(block).expect("a block not absorbed yet");
        for (address, info) in accounts {
            pass.put(address, info.as_ref());
        }
        pass.finish();
    }

    fn read(table: &FlatTable, number: u64, hash: B256, address: &Address) -> Result<Answer, Reason> {
        let reader = table.open(number, hash).ok_or(Reason::OffLineage)?;
        table.lookup(&reader, address).map_err(|(reason, _)| reason)
    }

    /// A chain 1..=n of blocks numbered by their hash (`h(i)`), each writing
    /// `writes(i)`.
    fn chain(table: &FlatTable, n: u64, writes: impl Fn(u64) -> Vec<(Address, Option<AccountInfo>)>) {
        for i in 1..=n {
            absorb(table, id(i, h(i), h(i - 1)), &writes(i));
        }
    }

    #[test]
    fn a_way_keeps_two_versions_and_older_anchors_fall_back() {
        let table = FlatTable::new(1 << 10);
        let x = addr(1);
        chain(&table, 3, |i| vec![(x, Some(info(i, 100 * i as u128)))]);
        assert_eq!(read(&table, 3, h(3), &x), Ok(Some((3, 300))), "cur at the tip");
        assert_eq!(read(&table, 2, h(2), &x), Ok(Some((2, 200))), "prev one behind");
        assert_eq!(read(&table, 1, h(1), &x), Err(Reason::OlderThanPrev), "two behind: neither version holds");
        // An untouched block keeps the account's versions valid above it.
        absorb(&table, id(4, h(4), h(3)), &[(addr(2), Some(info(0, 1)))]);
        assert_eq!(read(&table, 4, h(4), &x), Ok(Some((3, 300))));
        assert_eq!(read(&table, 4, h(4), &addr(3)).unwrap_err(), Reason::Empty);
    }

    #[test]
    fn a_second_write_at_one_height_replaces_the_current_version_only() {
        let table = FlatTable::new(1 << 10);
        let x = addr(1);
        absorb(&table, id(1, h(1), h(0)), &[(x, Some(info(1, 10)))]);
        let pass = table.begin(id(2, h(2), h(1))).expect("new");
        pass.put(&x, Some(&info(2, 20)));
        // The executor's residual over the shards: the same account again.
        pass.put(&x, Some(&info(2, 25)));
        pass.finish();
        assert_eq!(read(&table, 2, h(2), &x), Ok(Some((2, 25))));
        assert_eq!(read(&table, 1, h(1), &x), Ok(Some((1, 10))), "the previous version survives");
        // A nonce delta past 2^30 drops the previous version.
        absorb(&table, id(3, h(3), h(2)), &[(x, Some(info(1 << 31, 1)))]);
        assert_eq!(read(&table, 2, h(2), &x), Err(Reason::OlderThanPrev));
        assert_eq!(read(&table, 3, h(3), &x), Ok(Some((1 << 31, 1))));
    }

    #[test]
    fn code_large_balances_and_odd_nonces_are_not_representable_absent_accounts_are() {
        let table = FlatTable::new(1 << 10);
        let code = AccountInfo { code_hash: B256::repeat_byte(7), ..info(1, 5) };
        let rich = AccountInfo { balance: U256::from(u128::MAX) + U256::from(1u64), ..info(0, 0) };
        let max = info(0, u128::MAX);
        let huge_nonce = info(1 << 62, 1);
        let accounts = vec![(addr(1), Some(code.clone())), (addr(2), Some(rich)), (addr(3), None), (addr(4), Some(max)), (addr(5), Some(huge_nonce)), (addr(6), Some(info(0, 0)))];
        absorb(&table, id(1, h(1), h(0)), &accounts);
        assert_eq!(read(&table, 1, h(1), &addr(1)), Err(Reason::NotRepresentable));
        assert_eq!(read(&table, 1, h(1), &addr(2)), Err(Reason::NotRepresentable));
        assert_eq!(read(&table, 1, h(1), &addr(3)), Ok(None), "absent is an answer");
        assert_eq!(read(&table, 1, h(1), &addr(4)), Ok(Some((0, u128::MAX))));
        assert_eq!(read(&table, 1, h(1), &addr(5)), Err(Reason::NotRepresentable));
        assert_eq!(read(&table, 1, h(1), &addr(6)), Ok(Some((0, 0))), "existing and empty is not absent");
        assert!(same(Some(&info(0, 0)), Some((0, 0))) && !same(None, Some((0, 0))) && !same(Some(&info(0, 0)), None));
        assert!(!same(Some(&code), Some((1, 5))), "an account with code never matches a slot");
    }

    #[test]
    fn an_anchor_off_the_lineage_reads_nothing_and_a_sibling_cuts_it() {
        let table = FlatTable::new(1 << 10);
        let (x, y) = (addr(1), addr(2));
        chain(&table, 3, |i| vec![(x, Some(info(i, 1)))]);
        assert!(table.open(2, h(2)).is_some());
        assert!(table.open(2, h(99)).is_none(), "a hash the lineage does not hold");
        assert!(table.open(5, h(5)).is_none(), "beyond the tip");
        // A sibling of block 3 (an abandoned own block's replacement): not
        // written, the lineage untouched.
        let sibling = h(1003);
        assert!(table.begin(id(3, sibling, h(2))).is_none());
        assert_eq!(table.totals().cuts.load(Ordering::Relaxed), 1, "only the first block cut");
        assert!(table.open(2, h(2)).is_some() && table.open(3, h(3)).is_some());
        assert!(table.open(3, sibling).is_none(), "the sibling is not on the lineage");
        // Its child cuts.
        absorb(&table, id(4, h(1004), sibling), &[(y, Some(info(10, 10)))]);
        assert_eq!(table.totals().cuts.load(Ordering::Relaxed), 2);
        assert!(table.open(2, h(2)).is_none(), "the old chain is gone");
        assert_eq!(read(&table, 4, h(1004), &y), Ok(Some((10, 10))));
        // `x` was last written on the old chain: never answered again.
        assert_eq!(read(&table, 4, h(1004), &x), Err(Reason::OffLineage));
        // Absorbing a block twice is a no-op.
        assert!(table.begin(id(4, h(1004), sibling)).is_none());
    }

    #[test]
    fn a_build_renamed_to_its_sealed_hash_continues_the_lineage() {
        fn alias(built: B256) -> Option<B256> {
            (built == h(2)).then(|| h(2002))
        }
        let table = FlatTable::new(1 << 10).with_alias(alias);
        let x = addr(1);
        chain(&table, 2, |i| vec![(x, Some(info(i, 1)))]);
        // The child anchors on the sealed hash; the next block names it.
        assert_eq!(read(&table, 2, h(2002), &x), Ok(Some((2, 1))));
        absorb(&table, id(3, h(3), h(2002)), &[(x, Some(info(3, 1)))]);
        assert_eq!(table.totals().cuts.load(Ordering::Relaxed), 1, "only the first block cut");
        assert_eq!(read(&table, 3, h(3), &x), Ok(Some((3, 1))));
        assert_eq!(read(&table, 2, h(2002), &x), Ok(Some((2, 1))));
        // The build's late `complete`, under its builder's hash: no cut.
        assert!(table.begin(id(2, h(2), h(1))).is_none());
        assert_eq!(table.totals().cuts.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn fills_happen_at_the_tip_into_an_unchanged_bucket_only() {
        // One bucket: every address shares it.
        let table = FlatTable::new(2);
        let (x, y, z) = (addr(1), addr(2), addr(3));
        absorb(&table, id(1, h(1), h(0)), &[]);
        let reader = table.open(1, h(1)).expect("on the lineage");
        let Err((Reason::Empty, Some(probe))) = table.lookup(&reader, &x) else { panic!("empty") };
        assert!(table.fill(&reader, &x, probe, Some(&info(4, 40))));
        assert!(matches!(table.lookup(&reader, &x), Ok(Some((4, 40)))));
        // A probe the bucket changed after: the fill is refused.
        let Err((_, Some(probe))) = table.lookup(&reader, &y) else { panic!("missing") };
        let Err((_, Some(other))) = table.lookup(&reader, &z) else { panic!("missing") };
        assert!(table.fill(&reader, &z, other, Some(&info(0, 1))));
        assert!(!table.fill(&reader, &y, probe, Some(&info(0, 2))), "the bucket changed since the probe");
        // Behind the tip: no fill.
        absorb(&table, id(2, h(2), h(1)), &[]);
        let behind = table.open(1, h(1)).expect("on the lineage");
        match table.lookup(&behind, &y) {
            Err((Reason::Collision, Some(probe))) => assert!(!table.fill(&behind, &y, probe, Some(&info(0, 2)))),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_full_bucket_evicts_its_oldest_way() {
        let table = FlatTable::new(2);
        let (x, y, z) = (addr(1), addr(2), addr(3));
        absorb(&table, id(1, h(1), h(0)), &[(x, Some(info(1, 1)))]);
        absorb(&table, id(2, h(2), h(1)), &[(y, Some(info(2, 2)))]);
        absorb(&table, id(3, h(3), h(2)), &[(z, Some(info(3, 3)))]);
        assert_eq!(read(&table, 3, h(3), &x), Err(Reason::Collision), "x was the oldest");
        assert_eq!(read(&table, 3, h(3), &y), Ok(Some((2, 2))));
        assert_eq!(read(&table, 3, h(3), &z), Ok(Some((3, 3))));
        let dump = table.dump(&z).expect("readable");
        assert!(dump.1.is_some());
    }

    #[test]
    fn a_pass_dropped_unfinished_cuts_the_lineage() {
        let table = FlatTable::new(1 << 10);
        chain(&table, 2, |i| vec![(addr(1), Some(info(i, 1)))]);
        {
            let pass = table.begin(id(3, h(3), h(2))).expect("new");
            pass.put(&addr(1), Some(&info(3, 1)));
        }
        assert!(table.open(2, h(2)).is_none());
        assert!(table.open(3, h(3)).is_none());
        assert!(!table.writing.load(Ordering::SeqCst));
    }

    /// The state after each block, by block hash.
    type States = HashMap<B256, Arc<HashMap<Address, Option<AccountInfo>>>>;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// A random write of `address` on top of `before`.
    fn random_value(rng: &mut Rng, before: Option<&AccountInfo>) -> Option<AccountInfo> {
        match rng.below(20) {
            0 => None,
            1 => Some(AccountInfo { code_hash: B256::repeat_byte(1), ..info(1, 1) }),
            2 => Some(AccountInfo { balance: U256::MAX, ..info(0, 0) }),
            _ => {
                let nonce = before.map_or(0, |b| b.nonce) + rng.below(3);
                Some(info(nonce, u128::from(rng.below(1 << 40))))
            }
        }
    }

    /// Random chains with forks (siblings, abandoned branches, a lineage
    /// restarted on an old block): every answer the table gives is the
    /// state's at the anchor, and the table does answer.
    #[test]
    fn random_chains_with_forks_answer_as_the_state() {
        let table = FlatTable::new(64);
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let accounts: Vec<Address> = (0..96).map(addr).collect();
        let mut states: States = HashMap::new();
        let mut blocks: Vec<(u64, B256)> = vec![(0, h(0))];
        states.insert(h(0), Arc::new(accounts.iter().map(|a| (*a, Some(info(0, 1_000)))).collect()));
        let mut next_hash = 1u64;
        let (mut hits, mut checked) = (0u64, 0u64);
        for _ in 0..600 {
            // Mostly the newest block; sometimes one a few back (a fork),
            // now and then a far older one.
            let parent = match rng.below(40) {
                0 => blocks[rng.below(blocks.len() as u64) as usize],
                1..=4 => blocks[blocks.len().saturating_sub(2 + rng.below(3) as usize)],
                _ => *blocks.last().expect("a block"),
            };
            let mut state = (*states[&parent.1]).clone();
            let hash = h(1_000_000 + next_hash);
            next_hash += 1;
            let mut writes = Vec::new();
            for _ in 0..rng.below(24) {
                let address = accounts[rng.below(accounts.len() as u64) as usize];
                let value = random_value(&mut rng, state[&address].as_ref());
                state.insert(address, value.clone());
                writes.push((address, value));
            }
            if let Some(pass) = table.begin(id(parent.0 + 1, hash, parent.1)) {
                for (address, value) in &writes {
                    pass.put(address, value.as_ref());
                }
                pass.finish();
            }
            states.insert(hash, Arc::new(state));
            blocks.push((parent.0 + 1, hash));
            // Reads at the newest blocks, and at random older ones.
            for _ in 0..48 {
                let back = rng.below(4) as usize;
                let anchor = blocks[blocks.len().saturating_sub(1 + back)];
                let Some(reader) = table.open(anchor.0, anchor.1) else { continue };
                let address = accounts[rng.below(accounts.len() as u64) as usize];
                let truth = &states[&anchor.1][&address];
                checked += 1;
                match table.lookup(&reader, &address) {
                    Ok(answer) => {
                        assert!(same(truth.as_ref(), answer), "{address} at {anchor:?}: table {answer:?}, state {truth:?}");
                        hits += 1;
                    }
                    Err((_, Some(probe))) => {
                        table.fill(&reader, &address, probe, truth.as_ref());
                    }
                    Err(_) => {}
                }
            }
        }
        assert!(checked > 3_000 && hits > checked / 4, "{hits} hits of {checked}");
    }

    /// One writer absorbing a chain (with a sibling now and then) against
    /// readers that look up and fill at once, in a table small enough that
    /// they meet on buckets: no answer differs from the state's.
    #[test]
    fn concurrent_writers_fills_and_readers_never_disagree() {
        let table = Arc::new(FlatTable::new(32));
        let accounts: Arc<Vec<Address>> = Arc::new((0..64).map(addr).collect());
        let states: Arc<RwLock<States>> = Arc::new(RwLock::new(HashMap::new()));
        let newest: Arc<RwLock<Vec<(u64, B256)>>> = Arc::new(RwLock::new(Vec::new()));
        let done = Arc::new(AtomicBool::new(false));
        let readers: Vec<_> = (0..4)
            .map(|r| {
                let (table, accounts, states, newest, done) = (table.clone(), accounts.clone(), states.clone(), newest.clone(), done.clone());
                std::thread::spawn(move || {
                    let mut rng = Rng(0x1234_5678 + r);
                    let (mut hits, mut fills) = (0u64, 0u64);
                    while !done.load(Ordering::Relaxed) {
                        let anchor = {
                            let newest = newest.read().expect("lock");
                            let Some(anchor) = newest.get(newest.len().saturating_sub(1 + rng.below(3) as usize)).copied() else { continue };
                            anchor
                        };
                        let Some(reader) = table.open(anchor.0, anchor.1) else { continue };
                        let state = states.read().expect("lock")[&anchor.1].clone();
                        for _ in 0..64 {
                            let address = accounts[rng.below(accounts.len() as u64) as usize];
                            let truth = &state[&address];
                            match table.lookup(&reader, &address) {
                                Ok(answer) => {
                                    assert!(same(truth.as_ref(), answer), "{address} at {anchor:?}: table {answer:?}, state {truth:?}");
                                    hits += 1;
                                }
                                Err((_, Some(probe))) => fills += u64::from(table.fill(&reader, &address, probe, truth.as_ref())),
                                Err(_) => {}
                            }
                        }
                    }
                    (hits, fills)
                })
            })
            .collect();
        let mut rng = Rng(0xdead_beef);
        let mut tip = (0u64, h(0));
        let mut state: HashMap<Address, Option<AccountInfo>> = accounts.iter().map(|a| (*a, Some(info(0, 7)))).collect();
        states.write().expect("lock").insert(h(0), Arc::new(state.clone()));
        let mut previous = (0u64, h(0), state.clone());
        for n in 1..=2_000u64 {
            // Every 97th block is a sibling of the tip (a cut).
            let (parent, mut next) = if n % 97 == 0 { ((previous.0, previous.1), previous.2.clone()) } else { (tip, state.clone()) };
            let hash = h(5_000_000 + n);
            // One write an account, as a block's output has it.
            let mut writes: HashMap<Address, Option<AccountInfo>> = HashMap::new();
            for _ in 0..rng.below(16) {
                let address = accounts[rng.below(accounts.len() as u64) as usize];
                let value = random_value(&mut rng, next[&address].as_ref());
                next.insert(address, value.clone());
                writes.insert(address, value);
            }
            let writes: Vec<(Address, Option<AccountInfo>)> = writes.into_iter().collect();
            // The state is known before the block is published.
            states.write().expect("lock").insert(hash, Arc::new(next.clone()));
            if let Some(pass) = table.begin(id(parent.0 + 1, hash, parent.1)) {
                std::thread::scope(|scope| {
                    for half in writes.chunks(writes.len().div_ceil(2).max(1)) {
                        let pass = &pass;
                        scope.spawn(move || {
                            for (address, value) in half {
                                pass.put(address, value.as_ref());
                            }
                        });
                    }
                });
                pass.finish();
            }
            newest.write().expect("lock").push((parent.0 + 1, hash));
            previous = (tip.0, tip.1, state.clone());
            tip = (parent.0 + 1, hash);
            state = next;
        }
        done.store(true, Ordering::Relaxed);
        let (hits, fills) = readers.into_iter().map(|r| r.join().expect("a reader")).fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
        assert!(hits > 0 && fills > 0, "{hits} hits, {fills} fills");
    }

    /// The leader's writer pass over a frozen shard set (both output modes)
    /// with the executor's residual laid over it: the table answers what the
    /// block's merged post-state holds, account by account.
    #[test]
    fn the_sharded_writer_pass_writes_the_merged_post_state() {
        use crate::output_shards::OutputShards;
        let a = |i: u8| Address::with_last_byte(i);
        let batch = |moves: &[(u8, (u64, u64), (u64, u64))]| {
            let mut builder = BundleState::builder(1..=1);
            for (i, (n0, b0), (n1, b1)) in moves {
                builder = builder
                    .state_original_account_info(a(*i), info(*n0, u128::from(*b0)))
                    .state_present_account_info(a(*i), info(*n1, u128::from(*b1)));
            }
            builder.build()
        };
        for index in [false, true] {
            let table = FlatTable::new(1 << 10);
            let shards = OutputShards::with_index_live(a(1), 8, 4, index, false);
            shards.add(batch(&[(2, (0, 100), (1, 90)), (5, (0, 50), (0, 60)), (1, (0, 0), (0, 7))]));
            shards.add(batch(&[(3, (0, 100), (1, 80)), (5, (0, 50), (0, 70)), (1, (0, 0), (0, 7))]));
            let frozen = shards.freeze();
            let residual = BundleState::builder(1..=1)
                .state_original_account_info(a(2), info(1, 90))
                .state_present_account_info(a(2), info(1, 95))
                .state_original_account_info(a(1), info(0, 0))
                .state_present_account_info(a(1), info(0, 14))
                .build();
            absorb_sharded(&table, id(1, h(1), h(0)), &frozen, &residual);
            let merged = frozen.merged(&residual);
            assert!(merged.state.len() >= 4);
            for (address, account) in &merged.state {
                assert_eq!(read(&table, 1, h(1), address).ok(), Some(account.info.as_ref().map(|i| (i.nonce, i.balance.to::<u128>()))), "{address} (index {index})");
            }
            assert_eq!(read(&table, 1, h(1), &a(2)), Ok(Some((1, 95))), "the residual wins");
            assert_eq!(read(&table, 1, h(1), &a(5)), Ok(Some((0, 80))), "the conflict's sum");
        }
    }

    /// The shadow returns the stack's answer always, counts a hit when the
    /// table agrees and a mismatch when it does not, and fills a miss.
    #[test]
    fn the_shadow_returns_the_stacks_answer_and_counts() {
        let table: &'static FlatTable = Box::leak(Box::new(FlatTable::new(1 << 10)));
        let (x, y, z) = (addr(1), addr(2), addr(3));
        absorb(table, id(1, h(1), h(0)), &[(x, Some(info(1, 10))), (y, Some(info(1, 10)))]);
        let run = ShadowRun::new(FlatRead { table, anchor: Anchor { number: 1, hash: h(1), role: Role::Build }, every: 1 });
        {
            let mut shadow = run.shadow();
            let ok = |v: Option<AccountInfo>| move || Ok::<_, ()>(v);
            assert_eq!(shadow.read(&x, ok(Some(info(1, 10)))), Ok(Some(info(1, 10))));
            // The stack says otherwise: its answer is the one returned.
            assert_eq!(shadow.read(&y, ok(Some(info(1, 11)))), Ok(Some(info(1, 11))));
            assert_eq!(shadow.read(&z, ok(None)), Ok(None));
            assert_eq!(shadow.read(&z, ok(None)), Ok(None), "filled by the read before");
            assert_eq!(shadow.read(&x, || Err::<Option<AccountInfo>, _>(())), Err(()));
        }
        let c = run.counts();
        assert_eq!((c.reads, c.hits, c.mismatches, c.fills), (5, 2, 1, 1));
        assert_eq!(c.fallbacks[Reason::Empty.index()], 1);
        // Sampled one in four: the others never touch the table.
        let quarter = ShadowRun::new(FlatRead { table, anchor: Anchor { number: 1, hash: h(1), role: Role::Import }, every: 4 });
        {
            let mut shadow = quarter.shadow();
            for _ in 0..8 {
                let _ = shadow.read(&x, || Ok::<_, ()>(Some(info(1, 10))));
            }
        }
        assert_eq!(quarter.counts().reads, 2);
        // Off the lineage: counted, never answered.
        let off = ShadowRun::new(FlatRead { table, anchor: Anchor { number: 1, hash: h(77), role: Role::Build }, every: 1 });
        {
            let mut shadow = off.shadow();
            let _ = shadow.read(&x, || Ok::<_, ()>(Some(info(1, 10))));
        }
        assert_eq!(off.counts().fallbacks[Reason::OffLineage.index()], 1);
        assert_eq!(off.counts().hits, 0);
    }
}
