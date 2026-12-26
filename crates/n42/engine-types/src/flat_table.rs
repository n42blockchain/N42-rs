// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The flat account table, stage 0: shadow mode only
//! (`docs/STATE_LAYOUT_DESIGN_6M.md`, sections 2 and 4, and its "Stage 0
//! findings").
//!
//! An address-keyed array of two-way buckets, one 64-byte way an account,
//! holding the account's nonce and balance at two heights of one chain (the
//! table's lineage). A block's post-state is written into it where the block's
//! output is final ([`absorb_filed_shards`] at the leader's filing,
//! [`absorb_filed_output`] at the follower's published output): the filing
//! site puts the block on the lineage, the table's own pool writes its ways
//! in 64 parts, and a reader anchored on the block reads each part once it
//! is finished ([`Reason::Unwritten`] before). The direct-transfer
//! path's parent reads are still answered by the state stack; with
//! `N42_FLAT_TABLE=shadow` one read in `N42_FLAT_TABLE_SAMPLE` is also answered
//! here and compared ([`Shadow`]). The stack's answer is always the one used.
//!
//! Correctness rests on three rules, each a fallback to the stack, never a
//! guess:
//! - a reader whose anchor (the parent it reads at, by number and hash) is not
//!   on the lineage does not use the table (a build filed under its builder's
//!   hash is known by its sealed hash once the child's build names the pair,
//!   [`FlatTable::name`], or its rename is noted, `crate::chain_alias`);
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

/// How the direct-transfer path uses the table (`N42_FLAT_TABLE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Stage 0: the stack answers; one read in [`sample_every`] is also
    /// answered by the table and compared.
    Shadow,
    /// Stage 1 checked: every read is answered by the table and by the
    /// stack and compared; a difference is an ERROR line and a counter. The
    /// stack's answer is the one used.
    Verify,
    /// Stage 1: the table answers; the stack only on a fallback.
    On,
}

impl Mode {
    /// The mode's name on the log lines.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Shadow => "shadow",
            Self::Verify => "verify",
            Self::On => "on",
        }
    }
}

/// `N42_FLAT_TABLE`: `shadow`, `verify` or `on` build the table and write
/// every absorbed block into it, and the direct path reads it as [`Mode`]
/// says; anything else (the default) leaves it out entirely. Read once.
pub fn mode() -> Option<Mode> {
    static MODE: OnceLock<Option<Mode>> = OnceLock::new();
    *MODE.get_or_init(|| {
        let mode = n42_env::var("N42_FLAT_TABLE").and_then(|v| match v.trim().to_ascii_lowercase().as_str() {
            "shadow" => Some(Mode::Shadow),
            "verify" => Some(Mode::Verify),
            "on" => Some(Mode::On),
            _ => None,
        });
        if let Some(mode) = mode {
            tracing::info!(target: "n42::flat_table", mode = mode.name(), slots = slots_from_env(), sample = sample_every(), "flat account table");
        }
        mode
    })
}

/// Whether the table is built at all (any [`Mode`]).
pub fn enabled() -> bool {
    mode().is_some()
}

/// `N42_FLAT_TABLE_SAMPLE`: one parent read in this many is also answered by
/// the table (default 16; 1 = every read). Read once.
pub fn sample_every() -> u32 {
    static EVERY: OnceLock<u32> = OnceLock::new();
    *EVERY.get_or_init(|| n42_env::parse::<u32>("N42_FLAT_TABLE_SAMPLE", 16).max(1))
}

/// `N42_FLAT_TABLE_SLOTS`: the table's ways (default 2^24, rounded up to a
/// power of two, at least 1024): 64 bytes each, 1 GiB at the default. At
/// two ways a bucket the share of live accounts that do not fit is the
/// Poisson overflow at the bucket load (keys / buckets): ~2.03M live
/// accounts (the fleet7 bench) in 2^22 ways is a load of 0.97 and ~10% do
/// not fit (FT2: `bucket_full` 8.4% of reads); 2^23, 0.48 and ~3%; 2^24,
/// 0.24 and ~0.9% (`examples/flat_write_bench.rs capacity`).
pub fn slots_from_env() -> usize {
    n42_env::parse::<usize>("N42_FLAT_TABLE_SLOTS", 1 << 24).clamp(1024, 1 << 32).next_power_of_two()
}

/// The process's table: `Some` only with [`shadow`] on.
pub fn table() -> Option<&'static FlatTable> {
    static TABLE: OnceLock<Option<FlatTable>> = OnceLock::new();
    TABLE.get_or_init(|| enabled().then(|| FlatTable::new(slots_from_env()))).as_ref()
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
/// The parts a writer pass publishes its progress in: bucket ranges, one bit
/// each of [`FlatTable`]'s `done` word.
const CHUNKS: usize = 64;
/// How many puts ahead the writer prefetches a bucket.
const PREFETCH: usize = 16;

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
    /// The account's way was written before the last cut (below the floor).
    Stale,
    /// The account's version says it is not representable in a way.
    NotRepresentable,
    /// The account is not in the table and both ways of its bucket hold
    /// live versions of other accounts (never written, or evicted): a
    /// capacity miss, not a tag collision -- a 64-bit tag does not collide.
    BucketFull,
    /// The bucket has room (an empty way, or one written before the last
    /// cut) but does not hold the account.
    Empty,
    /// A writer held the bucket through every retry.
    Busy,
    /// The anchor's own writer pass is still running and has not reached
    /// the account's part of the table yet.
    Unwritten,
}

/// How many [`Reason`]s there are.
pub const REASONS: usize = 8;

impl Reason {
    const fn index(self) -> usize {
        self as usize
    }

    /// The reason's name on the log lines.
    pub const fn name(self) -> &'static str {
        match self {
            Self::OlderThanPrev => "older_than_prev",
            Self::OffLineage => "off_lineage",
            Self::Stale => "stale",
            Self::NotRepresentable => "not_representable",
            Self::BucketFull => "bucket_full",
            Self::Empty => "empty",
            Self::Busy => "busy",
            Self::Unwritten => "unwritten",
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
        // revm's `AccountInfo::extension` (chain-specific account data) exists
        // only under revm-state's `account-ext` feature, which nothing in this
        // node's graph enables, so a way carries every field an account has.
        // With the feature on, `is_empty() == fields_empty` already refuses an
        // empty-fields account with an extension; a non-empty one would also
        // need `info.extension.is_empty()` here.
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

#[derive(Default)]
struct Lineage {
    /// Absorbed blocks, oldest first, consecutive numbers on one chain.
    blocks: std::collections::VecDeque<(u64, B256)>,
    /// The highest height any version was ever written at.
    high: Option<u64>,
    /// `(built, sealed)`: the hash a build was given by its builder and the
    /// one consensus sealed it with, as the child's build names them
    /// ([`FlatTable::name`]); newest last, [`NAMES`] kept.
    names: std::collections::VecDeque<(B256, B256)>,
    /// The running pass's block and whether it wrote an account.
    touched: Option<(u64, Touched)>,
}

/// Build names kept: a build is named within a block of being filed.
const NAMES: usize = 16;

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
        self.at(number).is_some_and(|held| self.same_block(held, hash, alias))
    }

    /// Whether `held` (the hash a block was filed under) and `hash` name one
    /// block: the same hash, the build's rename (`alias`), or the pair the
    /// child's build named.
    fn same_block(&self, held: B256, hash: B256, alias: fn(B256) -> Option<B256>) -> bool {
        held == hash || self.names.iter().any(|&(built, sealed)| built == held && sealed == hash) || alias(held) == Some(hash)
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
    /// A writer pass is between [`FlatTable::begin`] and its end; the next
    /// waits on `idle`.
    absorbing: Mutex<bool>,
    idle: std::sync::Condvar,
    /// The height whose pass is running (`u64::MAX`: none) and the parts of
    /// the table it has finished (bit `c`: buckets `c << chunk_shift ..`).
    pending: AtomicU64,
    done: AtomicU64,
    chunk_shift: u32,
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
            Err(Reason::Stale)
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

/// Whether a block wrote an account: one probe of its frozen output.
pub type Touched = std::sync::Arc<dyn Fn(&Address) -> bool + Send + Sync>;

/// A reader's view of the lineage, opened on its anchor.
#[derive(Clone)]
pub struct Reader {
    anchor: u64,
    epoch: u64,
    floor: u64,
    /// Opened on the block whose pass was running: whether that block wrote
    /// an account (its output, which the pass is writing out).
    touched: Option<Touched>,
}

impl std::fmt::Debug for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader")
            .field("anchor", &self.anchor)
            .field("epoch", &self.epoch)
            .field("floor", &self.floor)
            .field("touched", &self.touched.is_some())
            .finish()
    }
}

/// A table answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit {
    /// The account at the reader's anchor.
    pub answer: Answer,
    /// Answered while the anchor's own pass had not reached the account's
    /// part, because the anchor's output says the block did not write it.
    pub probed: bool,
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
            absorbing: Mutex::new(false),
            idle: std::sync::Condvar::new(),
            pending: AtomicU64::new(u64::MAX),
            done: AtomicU64::new(0),
            chunk_shift: (buckets.trailing_zeros()).saturating_sub(CHUNKS.trailing_zeros()),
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
        self.put_at(i, tag, h, value, floor);
    }

    /// The part of the table bucket `i` is in.
    #[inline]
    const fn chunk(&self, i: usize) -> usize {
        i >> self.chunk_shift
    }

    /// Asks for bucket `i`'s two lines ahead of a put.
    #[inline]
    fn prefetch(&self, i: usize) {
        #[cfg(target_arch = "x86_64")]
        {
            let p = std::ptr::from_ref(self.bucket(i)).cast::<i8>();
            // SAFETY: a prefetch is a hint; the address is inside the
            // mapping (both lines of one aligned bucket).
            unsafe {
                use std::arch::x86_64::{_mm_prefetch, _MM_HINT_T0};
                _mm_prefetch::<_MM_HINT_T0>(p);
                _mm_prefetch::<_MM_HINT_T0>(p.add(64));
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = i;
    }

    /// [`Self::put`] into bucket `i` under `tag`.
    fn put_at(&self, i: usize, tag: u64, h: u32, value: Value, floor: u64) {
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
        let touched = lineage.touched.as_ref().filter(|(at, _)| *at == number).map(|(_, touched)| std::sync::Arc::clone(touched));
        (number >= floor).then(|| Reader { anchor: number, epoch: self.epoch.load(Ordering::SeqCst), floor, touched })
    }

    /// `address` at the reader's anchor: the table's answer, or why there is
    /// none (with the probe a fill needs when the account is missing).
    pub fn lookup(&self, reader: &Reader, address: &Address) -> Result<Answer, (Reason, Option<Probe>)> {
        self.lookup_hit(reader, address).map(|hit| hit.answer)
    }

    /// [`Self::lookup`], saying whether the answer needed the anchor's
    /// output probed.
    pub fn lookup_hit(&self, reader: &Reader, address: &Address) -> Result<Hit, (Reason, Option<Probe>)> {
        let (i, tag) = self.locate(address);
        // The anchor's own pass may still be running: only the parts it has
        // finished are read (both words read before the bucket, so what the
        // part's finish published is seen). An account in a part not
        // finished yet is still answered if the anchor did not write it:
        // then its way holds no version at the anchor's height, only older
        // ones, and the newest of those at or below the anchor is the
        // account at the anchor (the pass may evict the way, never give it
        // a version of this account).
        let mut probed = false;
        if self.pending.load(Ordering::Acquire) == reader.anchor
            && self.done.load(Ordering::Acquire) & (1u64 << self.chunk(i)) == 0
        {
            match &reader.touched {
                Some(touched) if !touched(address) => probed = true,
                _ => return Err((Reason::Unwritten, None)),
            }
        }
        let Some((words, aux)) = self.snapshot(i) else { return Err((Reason::Busy, None)) };
        // A fill is made only at the tip with no writer pass running, both
        // read after the bucket: any pass that changed the bucket since is
        // caught by the sequence, any pass that ran before by the tip.
        //
        // `writing` is read BEFORE `tip`. A pass publishes its tip
        // (`Pass::finish`, SeqCst) before it clears `writing` (`end_pass`,
        // SeqCst), and a cut stores `tip = MAX` before the same clear. So a
        // reader that sees `writing == false` sees, on its later `tip` load,
        // the tip of every pass that ended before that clear: a pass that ran
        // (wholly or partly) before the snapshot and has finished moves the
        // tip off the anchor, and a pass still running reads as `writing`.
        // A pass that begins after the `writing` load writes the bucket only
        // after its begin, so its writes bump the bucket's sequence and the
        // fill's compare-exchange on `aux` fails. Read the other way round
        // (tip first), a pass that wrote and evicted the account before the
        // snapshot and finished between the two loads left `tip == anchor`
        // and `writing == false` visible together, and the fill installed
        // the anchor's (pre-pass) value at the anchor's height, which a
        // reader at the pass's height then took as current.
        let writing = self.writing.load(Ordering::SeqCst);
        #[cfg(test)]
        tests::between_fill_loads();
        let tip = self.tip.load(Ordering::SeqCst);
        if self.epoch.load(Ordering::SeqCst) != reader.epoch {
            return Err((Reason::OffLineage, None));
        }
        match (0..2).find(|&w| words[w * WAY_WORDS + TAG] == tag) {
            Some(w) => Way::of(&words, w)
                .at(reader.floor, reader.anchor)
                .map(|answer| Hit { answer, probed })
                .map_err(|reason| (reason, None)),
            None => {
                // Full only of live versions: a way written before the last
                // cut is free to take (the victim's rule) and is not a
                // capacity miss.
                let live = |w: usize| {
                    let way = Way::of(&words, w);
                    way.tag != 0 && way.cur_h != NONE_H && u64::from(way.cur_h) >= reader.floor
                };
                let reason = if live(0) && live(1) { Reason::BucketFull } else { Reason::Empty };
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

    /// Names a build: `built`, the hash its builder filed it under, is the
    /// block consensus sealed as `sealed`. The child's build knows both
    /// (`ParentExecution::built_hash` and the sealed parent it builds on)
    /// before it reads; the build's rename (`crate::chain_alias`) may come
    /// much later, deferred behind the hand-off. Without the name the child's
    /// readers, anchored on the sealed hash, find the lineage holding the
    /// builder's hash and read nothing, and the child's own pass, whose
    /// parent is the sealed hash, cuts the lineage.
    pub fn name(&self, built: B256, sealed: B256) {
        if built == sealed {
            return;
        }
        let mut lineage = self.lineage.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if lineage.names.contains(&(built, sealed)) {
            return;
        }
        while lineage.names.len() >= NAMES {
            lineage.names.pop_front();
        }
        lineage.names.push_back((built, sealed));
    }

    /// Begins the writer pass of `block`: `None` for a block at or below
    /// the lineage's tip -- one already absorbed (a second filing, or a late
    /// `complete` under its builder's hash after the tip was renamed), or a
    /// sibling (a late filing of an abandoned build, the other leader's
    /// block at a height this node also built). Such a block is not written:
    /// readers anchored on it fall back, and its child, if one comes, cuts
    /// the lineage. A block above the tip whose parent is not the tip cuts
    /// the lineage first (see the module's rules).
    ///
    /// The block is on the lineage from here on, before a way is written: a
    /// reader anchored on it opens at once and reads each part of the table
    /// as the pass finishes it ([`Reason::Unwritten`] before). One pass runs
    /// at a time; a second waits here for the first to end.
    pub fn begin(&self, block: BlockId) -> Option<Pass<'_>> {
        self.begin_with(block, None)
    }

    /// [`Self::begin`] with the block's own probe of what it wrote, so a
    /// reader anchored on it is answered in a part the pass has not reached
    /// for an account the block did not write ([`Reason::Unwritten`] only
    /// for one it did).
    pub fn begin_with(&self, block: BlockId, touched: Option<Touched>) -> Option<Pass<'_>> {
        let mut busy = self.absorbing.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while *busy {
            busy = self.idle.wait(busy).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        let mut lineage = self.lineage.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if lineage.tip().is_some_and(|(number, _)| block.number <= number) {
            return None;
        }
        // The parent is the tip, under its own hash or the one consensus
        // sealed it with (then the lineage takes the sealed one).
        let contiguous = match lineage.tip() {
            Some((number, hash)) if number.checked_add(1) == Some(block.number) => {
                lineage.same_block(hash, block.parent, self.alias) && lineage.rename_tip(block.parent)
            }
            _ => false,
        };
        if !contiguous {
            self.cut(&mut lineage);
        }
        let floor = self.floor.load(Ordering::SeqCst);
        let write = block.number >= floor && block.number <= MAX_H;
        if write {
            lineage.high = Some(lineage.high.map_or(block.number, |high| high.max(block.number)));
        }
        self.done.store(0, Ordering::SeqCst);
        self.pending.store(block.number, Ordering::SeqCst);
        self.writing.store(true, Ordering::SeqCst);
        lineage.blocks.push_back((block.number, block.hash));
        while lineage.blocks.len() > RING {
            lineage.blocks.pop_front();
        }
        lineage.touched = touched.map(|touched| (block.number, touched));
        drop(lineage);
        *busy = true;
        drop(busy);
        Some(Pass { table: self, block, floor, write, cut: !contiguous, written: AtomicU64::new(0), finished: false })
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

    /// Ends the running pass: no part is pending, and the next may begin.
    fn end_pass(&self) {
        self.lineage.lock().unwrap_or_else(std::sync::PoisonError::into_inner).touched = None;
        self.pending.store(u64::MAX, Ordering::SeqCst);
        self.done.store(u64::MAX, Ordering::SeqCst);
        self.writing.store(false, Ordering::SeqCst);
        let mut busy = self.absorbing.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *busy = false;
        drop(busy);
        self.idle.notify_all();
    }
}

/// One account of a writer pass, located: its bucket, its tag, its value.
#[derive(Clone, Copy)]
struct Item {
    bucket: u32,
    tag: u64,
    value: Value,
}

/// A block's post-state as a writer pass reads it: `parts` disjoint parts
/// walked in parallel, except that a part may repeat an account of an
/// earlier one and then wins (the residual laid over the shards).
pub type Parts<'a> = &'a (dyn Fn(usize, &mut dyn FnMut(&Address, Option<&AccountInfo>)) + Sync);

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
}

/// What a [`Pass::write_parts`] spent, microseconds, and what it wrote.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WriteTimes {
    /// Walking the parts and binning their accounts by table part.
    pub bin_us: u64,
    /// The puts.
    pub put_us: u64,
    /// Accounts put.
    pub written: u64,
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

    /// Every account of `parts` (`count` of them), on the current rayon
    /// pool, in two steps: each part's accounts located and binned by the
    /// table part their bucket is in (the hashing and the walk of the
    /// source maps, one task a part); then each table part's puts, one task
    /// a table part, in part order (a later part's account wins), with each
    /// bucket prefetched [`PREFETCH`] puts ahead, and the table part
    /// published as finished at its end. Two tasks never share a bucket, so
    /// the bucket lock is only ever contended by a reader's fill; the
    /// counts are summed at the join.
    pub fn write_parts(&self, count: usize, parts: Parts<'_>) -> WriteTimes {
        use rayon::prelude::*;
        if !self.write {
            return WriteTimes::default();
        }
        let table = self.table;
        let at = std::time::Instant::now();
        let binned: Vec<Vec<Vec<Item>>> = (0..count)
            .into_par_iter()
            .map(|part| {
                let mut bins: Vec<Vec<Item>> = (0..CHUNKS).map(|_| Vec::new()).collect();
                parts(part, &mut |address, info| {
                    let (i, tag) = table.locate(address);
                    bins[table.chunk(i)].push(Item { bucket: i as u32, tag, value: Value::of(info) });
                });
                bins
            })
            .collect();
        let bin_us = at.elapsed().as_micros() as u64;
        let at = std::time::Instant::now();
        let (h, floor) = (self.block.number as u32, self.floor);
        let written: u64 = (0..CHUNKS)
            .into_par_iter()
            .map(|chunk| {
                let mut n = 0u64;
                for bins in &binned {
                    let items = &bins[chunk];
                    for item in items.iter().take(PREFETCH) {
                        table.prefetch(item.bucket as usize);
                    }
                    for (k, item) in items.iter().enumerate() {
                        if let Some(ahead) = items.get(k + PREFETCH) {
                            table.prefetch(ahead.bucket as usize);
                        }
                        table.put_at(item.bucket as usize, item.tag, h, item.value, floor);
                    }
                    n += items.len() as u64;
                }
                table.done.fetch_or(1u64 << chunk, Ordering::Release);
                n
            })
            .sum();
        self.written.fetch_add(written, Ordering::Relaxed);
        WriteTimes { bin_us, put_us: at.elapsed().as_micros() as u64, written }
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
        table.tip.store(self.block.number, Ordering::SeqCst);
        table.totals.written.fetch_add(self.written(), Ordering::Relaxed);
        self.finished = true;
        table.end_pass();
    }
}

impl Drop for Pass<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let table = self.table;
        let mut lineage = table.lineage.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        table.cut(&mut lineage);
        drop(lineage);
        table.end_pass();
    }
}

/// The writer passes' pool (`n42-flat-{i}`, `N42_FLAT_TABLE_THREADS`,
/// default 16): its own threads, so a pass never queues behind the build
/// pool's batches (the child of the block being written is building on the
/// build pool by then). Its threads go to the core layout's background set
/// at the background priority, as the merge pool's do; before, nothing
/// placed them: rayon starts a pool's threads from the thread that first
/// asks for it, so they inherited the CPU mask of the build thread that
/// filed the first block, and ran wherever that thread could.
pub fn writer_pool() -> &'static rayon::ThreadPool {
    static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| {
        let threads = n42_env::parse::<usize>("N42_FLAT_TABLE_THREADS", 16).clamp(1, 256);
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|i| format!("n42-flat-{i}"))
            .start_handler(|_| n42_core_layout::background_thread())
            .build()
            .expect("the flat table's writer pool")
    })
}

/// The whole-bundle source's part size.
const BUNDLE_PART: usize = 4096;

/// Times of one pass beyond [`WriteTimes`], microseconds.
#[derive(Debug, Clone, Copy, Default)]
struct PassTimes {
    /// From the filing site's begin to the pass's first step on the pool.
    queue_us: u64,
    /// The begin's wait for the previous pass.
    begin_wait_us: u64,
}

fn log_write(block: &BlockId, source: &'static str, took: std::time::Duration, times: WriteTimes, pass: PassTimes, cut: bool, table: &FlatTable) {
    tracing::info!(
        target: "n42::flat_table",
        number = block.number,
        source,
        flat_write_us = took.as_micros() as u64,
        flat_bin_us = times.bin_us,
        flat_put_us = times.put_us,
        flat_queue_us = pass.queue_us,
        flat_begin_wait_us = pass.begin_wait_us,
        flat_written = times.written,
        flat_cut = cut,
        flat_floor = table.floor.load(Ordering::Relaxed),
        "flat table write"
    );
}

/// Runs a begun pass over `parts` on the writer pool and publishes it.
fn run_pass(pass: Pass<'_>, source: &'static str, began: std::time::Instant, begin_wait_us: u64, count: usize, parts: Parts<'_>) {
    let queue_us = began.elapsed().as_micros() as u64;
    let at = std::time::Instant::now();
    let times = writer_pool().install(|| pass.write_parts(count, parts));
    let (block, cut, table) = (pass.block, pass.was_cut(), pass.table);
    pass.finish();
    log_write(&block, source, at.elapsed(), times, PassTimes { queue_us, begin_wait_us }, cut, table);
}

/// A writer pass's sink for one part's accounts.
type Emit<'e> = &'e mut dyn FnMut(&Address, Option<&AccountInfo>);

/// The parts of a frozen shard set under a residual that wins over it.
fn sharded_parts<'a>(shards: &'a crate::output_shards::FrozenShards, residual: &'a BundleState) -> (usize, impl Fn(usize, Emit<'_>) + Sync + 'a) {
    let count = shards.final_parts();
    (count + 1, move |part: usize, f: &mut dyn FnMut(&Address, Option<&AccountInfo>)| {
        if part < count {
            shards.for_each_final_in(part, &mut |address, account| f(address, account.info.as_ref()));
        } else {
            for (address, account) in &residual.state {
                f(address, account.info.as_ref());
            }
        }
    })
}

/// The leader's writer pass, on the calling thread's wait: a block filed as
/// its output shards with the executor's residual laid over them (the tests;
/// the node runs [`absorb_filed_shards`], which does not wait).
pub fn absorb_sharded(table: &FlatTable, block: BlockId, shards: &crate::output_shards::FrozenShards, residual: &BundleState) {
    let began = std::time::Instant::now();
    let Some(pass) = table.begin(block) else { return };
    let (count, parts) = sharded_parts(shards, residual);
    run_pass(pass, "shards", began, 0, count, &parts);
}

/// Walks an execution output as parts: an output handed out elided
/// (`N42_MERGE_ELIDE`) is its shard set's parts under its thin bundle (which
/// wins); a whole bundle is cut into parts of [`BUNDLE_PART`] accounts.
fn output_pass<R>(pass: Pass<'_>, output: &reth_execution_types::BlockExecutionOutput<R>, source: &'static str, began: std::time::Instant, begin_wait_us: u64) {
    match n42_sharded_output::shards_of(output) {
        Some(shards) => {
            let count = shards.parts();
            let thin = &output.state;
            let parts = |part: usize, f: &mut dyn FnMut(&Address, Option<&AccountInfo>)| {
                if part < count {
                    shards.for_each_part_account(part, &mut |address, account| f(address, account.info.as_ref()));
                } else {
                    for (address, account) in &thin.state {
                        f(address, account.info.as_ref());
                    }
                }
            };
            run_pass(pass, source, began, begin_wait_us, count + 1, &parts);
        }
        None => {
            let entries: Vec<(&Address, &BundleAccount)> = output.state.state.iter().collect();
            let parts = |part: usize, f: &mut dyn FnMut(&Address, Option<&AccountInfo>)| {
                for (address, account) in entries.iter().skip(part * BUNDLE_PART).take(BUNDLE_PART) {
                    f(address, account.info.as_ref());
                }
            };
            run_pass(pass, source, began, begin_wait_us, entries.len().div_ceil(BUNDLE_PART), &parts);
        }
    }
}

/// The writer pass of a block whose post-state is one execution output, on
/// the calling thread's wait (the tests; the node runs
/// [`absorb_filed_output`]).
pub fn absorb_output<R>(table: &FlatTable, block: BlockId, output: &reth_execution_types::BlockExecutionOutput<R>, source: &'static str) {
    let began = std::time::Instant::now();
    let Some(pass) = table.begin(block) else { return };
    output_pass(pass, output, source, began, 0);
}

/// [`absorb_sharded`] into the process's table, when there is one, without
/// waiting: the block is put on the lineage here (so the child's readers,
/// which open once the filing this precedes lets them, find it), and its
/// ways are written on the writer pool, each table part readable as it is
/// finished.
pub fn absorb_filed_shards(
    block: BlockId,
    shards: std::sync::Arc<crate::output_shards::FrozenShards>,
    residual: std::sync::Arc<reth_execution_types::BlockExecutionOutput<n42_tx_types::Receipt>>,
) {
    let Some(table) = table() else { return };
    let began = std::time::Instant::now();
    let touched: Touched = {
        let (shards, residual) = (std::sync::Arc::clone(&shards), std::sync::Arc::clone(&residual));
        std::sync::Arc::new(move |address: &Address| residual.state.state.contains_key(address) || shards.holds_hint(address))
    };
    let Some(pass) = table.begin_with(block, Some(touched)) else { return };
    let begin_wait_us = began.elapsed().as_micros() as u64;
    writer_pool().spawn(move || {
        let (count, parts) = sharded_parts(&shards, &residual.state);
        run_pass(pass, "shards", began, begin_wait_us, count, &parts);
    });
}

/// [`absorb_output`] into the process's table, when there is one, without
/// waiting (as [`absorb_filed_shards`]).
pub fn absorb_filed_output<R: Send + Sync + 'static>(
    block: BlockId,
    output: std::sync::Arc<reth_execution_types::BlockExecutionOutput<R>>,
    source: &'static str,
) {
    let Some(table) = table() else { return };
    let began = std::time::Instant::now();
    let touched: Touched = {
        let output = std::sync::Arc::clone(&output);
        let shards = n42_sharded_output::shards_of(&*output);
        std::sync::Arc::new(move |address: &Address| n42_sharded_output::account(shards.as_deref(), &output.state, address).is_some())
    };
    let Some(pass) = table.begin_with(block, Some(touched)) else { return };
    let begin_wait_us = began.elapsed().as_micros() as u64;
    writer_pool().spawn(move || output_pass(pass, &output, source, began, begin_wait_us));
}

/// Names a build in the process's table, when there is one
/// ([`FlatTable::name`]).
pub fn name_build(built: B256, sealed: B256) {
    if let Some(table) = table() {
        table.name(built, sealed);
    }
}

/// The table, the anchor, the mode and the sample rate a build or import
/// reads with: what a [`crate::direct_transfer::DirectTransfers`] carries
/// with the table on.
#[derive(Debug, Clone, Copy)]
pub struct FlatRead {
    /// The table.
    pub table: &'static FlatTable,
    /// The parent read at.
    pub anchor: Anchor,
    /// How the reads use the table.
    pub mode: Mode,
    /// [`Mode::Shadow`]: one read in this many is sampled (the other modes
    /// read every one).
    pub every: u32,
}

/// The table reads of a build on (or import of a child of) the block
/// `number`/`hash`; `None` with the table off -- the knob's one branch a
/// block.
pub fn flat_read(number: u64, hash: B256, role: Role) -> Option<FlatRead> {
    let table = table()?;
    let mode = mode()?;
    let every = if mode == Mode::Shadow { sample_every() } else { 1 };
    Some(FlatRead { table, anchor: Anchor { number, hash, role }, mode, every })
}

/// One run's counters (a build's batches or an import's), summed from its
/// batches' [`Shadow`]s as they end.
#[derive(Debug, Default)]
struct RunStats {
    reads: AtomicU64,
    hits: AtomicU64,
    probed_hits: AtomicU64,
    fallbacks: [AtomicU64; REASONS],
    mismatches: AtomicU64,
    fills: AtomicU64,
    /// Batches whose anchor was not on the lineage when they opened.
    off_lineage_batches: AtomicU64,
}

/// A run's table reads: one [`Shadow`] a batch, the counters logged once at
/// the run's end ([`Self::log`]).
#[derive(Debug)]
pub struct ShadowRun {
    read: FlatRead,
    stats: std::sync::Arc<RunStats>,
}

/// What a run's table reads came to (the log line's fields; the tests).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunCounts {
    /// Reads the table was asked (sampled ones in shadow mode).
    pub reads: u64,
    /// Reads the table answered.
    pub hits: u64,
    /// Of the hits, those answered in a part the anchor's own pass had not
    /// reached, after the anchor's output said it did not write the account.
    pub probed_hits: u64,
    /// Fallbacks by [`Reason`], in its order.
    pub fallbacks: [u64; REASONS],
    /// Answers that differed from the stack's (shadow and verify).
    pub mismatches: u64,
    /// Fallback answers installed.
    pub fills: u64,
}

impl ShadowRun {
    /// A run reading at `read`'s anchor.
    pub fn new(read: FlatRead) -> Self {
        Self { read, stats: Default::default() }
    }

    /// A batch's reads, its reader opened now: after the batch's state is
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
        let mut fallbacks = [0u64; REASONS];
        for (out, counter) in fallbacks.iter_mut().zip(&s.fallbacks) {
            *out = counter.load(Ordering::Relaxed);
        }
        RunCounts {
            reads: s.reads.load(Ordering::Relaxed),
            hits: s.hits.load(Ordering::Relaxed),
            probed_hits: s.probed_hits.load(Ordering::Relaxed),
            fallbacks,
            mismatches: s.mismatches.load(Ordering::Relaxed),
            fills: s.fills.load(Ordering::Relaxed),
        }
    }

    /// The run's line: the block being built or imported, its reads, hits,
    /// fallbacks by reason, mismatches and fills.
    pub fn log(&self) {
        let c = self.counts();
        let [older, off, stale, opaque, full, empty, busy, unwritten] = c.fallbacks;
        tracing::info!(
            target: "n42::flat_table",
            role = self.read.anchor.role.name(),
            mode = self.read.mode.name(),
            number = self.read.anchor.number + 1,
            flat_reads = c.reads,
            flat_hits = c.hits,
            flat_hits_parent_probe = c.probed_hits,
            flat_fb_older_than_prev = older,
            flat_fb_off_lineage = off,
            flat_fb_stale = stale,
            flat_fb_not_representable = opaque,
            flat_fb_bucket_full = full,
            flat_fb_empty = empty,
            flat_fb_busy = busy,
            flat_fb_unwritten = unwritten,
            flat_off_lineage_batches = self.stats.off_lineage_batches.load(Ordering::Relaxed),
            flat_mismatches = c.mismatches,
            flat_mismatches_total = self.read.table.totals.mismatches.load(Ordering::Relaxed),
            flat_fills = c.fills,
            "flat table shadow"
        );
    }
}

/// How many mismatches are logged in full: shadow mode, verify mode.
const MISMATCH_LOGS: u64 = 8;
const VERIFY_MISMATCH_LOGS: u64 = 64;
static MISMATCHES_LOGGED: AtomicU64 = AtomicU64::new(0);

/// The account a table answer stands for: `Some((nonce, balance))` is an
/// account without code (the only kind a way holds), `None` no account.
/// Nothing else is built: no bytecode (the empty code hash names it).
#[inline]
pub fn info_of(answer: Answer) -> Option<AccountInfo> {
    answer.map(|(nonce, balance)| AccountInfo::new(U256::from(balance), nonce, alloy_primitives::KECCAK256_EMPTY, None))
}

/// One batch's table reads, by [`Mode`]: shadow samples every `every`-th
/// parent read into a comparison, verify compares every read, both return
/// the stack's answer; on returns the table's answer and reads the stack
/// only on a fallback.
#[derive(Debug)]
pub struct Shadow {
    read: FlatRead,
    reader: Option<Reader>,
    left: u32,
    local: RunCounts,
    stats: std::sync::Arc<RunStats>,
}

impl Shadow {
    /// `address` at the anchor: the stack's `read`, the table's answer, or
    /// both, as the mode says.
    #[inline]
    pub fn read<E>(&mut self, address: &Address, read: impl FnOnce() -> Result<Option<AccountInfo>, E>) -> Result<Option<AccountInfo>, E> {
        match self.read.mode {
            Mode::On => self.through(address, read),
            Mode::Verify => self.compared(address, read),
            Mode::Shadow => {
                if self.left > 0 {
                    self.left -= 1;
                    return read();
                }
                self.left = self.read.every.saturating_sub(1);
                self.compared(address, read)
            }
        }
    }

    /// The table's answer, the stack's on a fallback (installed as a fill
    /// when the probe allows).
    fn through<E>(&mut self, address: &Address, read: impl FnOnce() -> Result<Option<AccountInfo>, E>) -> Result<Option<AccountInfo>, E> {
        self.local.reads += 1;
        let Some(reader) = &self.reader else {
            self.local.fallbacks[Reason::OffLineage.index()] += 1;
            return read();
        };
        let table = self.read.table;
        match table.lookup_hit(reader, address) {
            Ok(hit) => {
                self.local.hits += 1;
                self.local.probed_hits += u64::from(hit.probed);
                Ok(info_of(hit.answer))
            }
            Err((reason, probe)) => {
                self.local.fallbacks[reason.index()] += 1;
                let out = read();
                if let (Ok(stack), Some(probe)) = (&out, probe)
                    && table.fill(reader, address, probe, stack.as_ref())
                {
                    self.local.fills += 1;
                }
                out
            }
        }
    }

    /// The table and the stack both, compared; the stack's answer returned.
    fn compared<E>(&mut self, address: &Address, read: impl FnOnce() -> Result<Option<AccountInfo>, E>) -> Result<Option<AccountInfo>, E> {
        self.local.reads += 1;
        let Some(reader) = &self.reader else {
            self.local.fallbacks[Reason::OffLineage.index()] += 1;
            return read();
        };
        let table = self.read.table;
        // The table first: a fill needs the bucket as it was before the
        // stack's read (design 2.3).
        let looked = table.lookup_hit(reader, address);
        let out = read();
        let Ok(stack) = &out else { return out };
        match looked {
            Ok(hit) => {
                if same(stack.as_ref(), hit.answer) {
                    self.local.hits += 1;
                    self.local.probed_hits += u64::from(hit.probed);
                } else {
                    self.local.mismatches += 1;
                    self.mismatch(address, reader, stack.as_ref(), hit);
                }
            }
            Err((reason, probe)) => {
                self.local.fallbacks[reason.index()] += 1;
                if let Some(probe) = probe
                    && table.fill(reader, address, probe, stack.as_ref())
                {
                    self.local.fills += 1;
                }
            }
        }
        out
    }

    #[cold]
    fn mismatch(&self, address: &Address, reader: &Reader, stack: Option<&AccountInfo>, hit: Hit) {
        let verify = self.read.mode == Mode::Verify;
        let limit = if verify { VERIFY_MISMATCH_LOGS } else { MISMATCH_LOGS };
        if MISMATCHES_LOGGED.fetch_add(1, Ordering::Relaxed) >= limit {
            return;
        }
        let stack = stack.map(|info| (info.nonce, info.balance, info.code_hash));
        let slot = self.read.table.dump(address);
        let (table, probed) = (hit.answer, hit.probed);
        if verify {
            tracing::error!(
                target: "n42::flat_table",
                %address,
                role = self.read.anchor.role.name(),
                anchor = reader.anchor,
                anchor_hash = %self.read.anchor.hash,
                floor = reader.floor,
                probed,
                ?stack,
                ?table,
                ?slot,
                "flat table verify mismatch: the table's answer differs from the state stack's (the stack's is used)"
            );
        } else {
            tracing::warn!(
                target: "n42::flat_table",
                %address,
                role = self.read.anchor.role.name(),
                anchor = reader.anchor,
                anchor_hash = %self.read.anchor.hash,
                floor = reader.floor,
                probed,
                ?stack,
                ?table,
                ?slot,
                "flat table mismatch: the table's answer differs from the state stack's"
            );
        }
    }
}

impl Drop for Shadow {
    fn drop(&mut self) {
        let (s, c) = (&self.stats, &self.local);
        s.reads.fetch_add(c.reads, Ordering::Relaxed);
        s.hits.fetch_add(c.hits, Ordering::Relaxed);
        s.probed_hits.fetch_add(c.probed_hits, Ordering::Relaxed);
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

    thread_local! {
        /// A test's pause point between the fill gate's two loads in
        /// [`FlatTable::lookup_hit`] (this thread only; taken once).
        static BETWEEN_FILL_LOADS: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    }

    /// Runs the pause point set on this thread, if any.
    pub(super) fn between_fill_loads() {
        if let Some(hook) = BETWEEN_FILL_LOADS.with(|hook| hook.borrow_mut().take()) {
            hook();
        }
    }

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
        assert_eq!(read(&table, 4, h(1004), &x), Err(Reason::Stale));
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

    fn no_alias(_: B256) -> Option<B256> {
        None
    }

    /// The FTSa leg's off-lineage reads and cuts: the leader files a build
    /// under its builder's hash, consensus seals it under another, and the
    /// child (built on the sealed header before the build's rename is
    /// noted) anchors its readers on the sealed hash and its own pass on it
    /// as the parent. Without the child naming the pair, every read is off
    /// the lineage and the child's pass cuts it.
    #[test]
    fn a_child_reading_its_parent_by_the_sealed_hash_needs_the_build_named() {
        let x = addr(1);
        let (built, sealed) = (h(2), h(2002));
        let run = |named: bool| {
            let table = FlatTable::new(1 << 10).with_alias(no_alias);
            absorb(&table, id(1, h(1), h(0)), &[(x, Some(info(1, 1)))]);
            absorb(&table, id(2, built, h(1)), &[(x, Some(info(2, 1)))]);
            if named {
                table.name(built, sealed);
            }
            let read_at_parent = read(&table, 2, sealed, &x);
            absorb(&table, id(3, h(3), sealed), &[(x, Some(info(3, 1)))]);
            (read_at_parent, table.totals().cuts.load(Ordering::Relaxed), read(&table, 2, sealed, &x))
        };
        assert_eq!(run(false), (Err(Reason::OffLineage), 2, Err(Reason::OffLineage)), "unnamed: off the lineage, then cut");
        assert_eq!(run(true), (Ok(Some((2, 1))), 1, Ok(Some((2, 1)))), "named: read, and no cut");
    }

    /// A block is on the lineage from its pass's begin; a reader anchored on
    /// it reads each table part once the pass has finished it, and a reader
    /// anchored one behind reads the previous versions throughout.
    #[test]
    fn a_reader_on_a_block_being_written_reads_each_part_once_it_is_finished() {
        // Room for both versions of every account: a full bucket evicts one
        // and answers `BucketFull`, which is right but not what is tested. At
        // 1 << 12 that failed about one run in twenty. The keys are pinned.
        let mut table = FlatTable::new(1 << 16);
        table.keys = [0x9e37_79b9_7f4a_7c15, 0xbf58_476d_1ce4_e5b9, 0x94d0_49bb_1331_11eb, 0x243f_6a88_85a3_08d3];
        let accounts: Vec<Address> = (0..500).map(spread_addr).collect();
        absorb(&table, id(1, h(1), h(0)), &accounts.iter().map(|a| (*a, Some(info(1, 1)))).collect::<Vec<_>>());
        let pass = table.begin(id(2, h(2), h(1))).expect("new");
        let on = table.open(2, h(2)).expect("on the lineage from the begin");
        let behind = table.open(1, h(1)).expect("on the lineage");
        assert!(accounts.iter().all(|a| table.lookup(&on, a).map_err(|(r, _)| r) == Err(Reason::Unwritten)));
        // Put without finishing a part: still unwritten for the new anchor,
        // the previous version for the old one.
        pass.put(&accounts[0], Some(&info(2, 2)));
        assert_eq!(table.lookup(&on, &accounts[0]).map_err(|(r, _)| r), Err(Reason::Unwritten));
        assert_eq!(table.lookup(&behind, &accounts[0]).map_err(|(r, _)| r), Ok(Some((1, 1))));
        let parts = |part: usize, f: &mut dyn FnMut(&Address, Option<&AccountInfo>)| {
            for a in accounts.iter().skip(part * 100).take(100) {
                f(a, Some(&info(2, 2)));
            }
        };
        let times = writer_pool().install(|| pass.write_parts(5, &parts));
        assert_eq!(times.written, 500);
        // Every part finished, the pass not yet published: answered.
        for a in &accounts {
            assert_eq!(table.lookup(&on, a).map_err(|(r, _)| r), Ok(Some((2, 2))));
            assert_eq!(table.lookup(&behind, a).map_err(|(r, _)| r), Ok(Some((1, 1))));
        }
        let Err((reason, probe)) = table.lookup(&on, &addr(9999)) else { panic!("missing") };
        assert!(matches!(reason, Reason::Empty | Reason::BucketFull));
        assert!(!table.fill(&on, &addr(9999), probe.expect("probe"), None), "no fill while a pass runs");
        pass.finish();
        assert_eq!(read(&table, 2, h(2), &accounts[7]), Ok(Some((2, 2))));
        assert!(table.begin(id(3, h(3), h(2))).is_some_and(|pass| {
            pass.finish();
            true
        }));
        assert_eq!(table.totals().cuts.load(Ordering::Relaxed), 1, "only the first block cut");
    }

    /// The parallel writer leaves the table as one put after another would,
    /// a later part winning over an earlier one.
    #[test]
    fn the_parallel_writer_writes_what_the_puts_write() {
        let mut rng = Rng(0x5eed);
        let accounts: Vec<(Address, Option<AccountInfo>)> = (0..20_000u64)
            .map(|i| (Address::left_padding_from(&rng.next().to_be_bytes()), (i % 97 != 0).then(|| info(i, u128::from(i) * 3))))
            .collect();
        let residual: Vec<(Address, Option<AccountInfo>)> = accounts.iter().step_by(13).map(|(a, _)| (*a, Some(info(7, 7)))).collect();
        let serial = FlatTable::new(1 << 16);
        let mut parallel = FlatTable::new(1 << 16);
        // One hash, so both tables evict alike.
        parallel.keys = serial.keys;
        for table in [&serial, &parallel] {
            absorb(table, id(1, h(1), h(0)), &accounts[..1000]);
        }
        let pass = serial.begin(id(2, h(2), h(1))).expect("new");
        for (a, i) in accounts.iter().chain(&residual) {
            pass.put(a, i.as_ref());
        }
        pass.finish();
        let pass = parallel.begin(id(2, h(2), h(1))).expect("new");
        let parts = |part: usize, f: &mut dyn FnMut(&Address, Option<&AccountInfo>)| {
            let list = if part < 20 { &accounts[part * 1000..(part + 1) * 1000] } else { &residual[..] };
            for (a, i) in list {
                f(a, i.as_ref());
            }
        };
        let times = writer_pool().install(|| pass.write_parts(21, &parts));
        assert_eq!(times.written as usize, accounts.len() + residual.len());
        pass.finish();
        for (a, _) in &accounts {
            for (n, hash) in [(1, h(1)), (2, h(2))] {
                assert_eq!(read(&serial, n, hash, a), read(&parallel, n, hash, a), "{a} at {n}");
            }
        }
        assert_eq!(read(&parallel, 2, h(2), &residual[3].0), Ok(Some((7, 7))));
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
            Err((Reason::BucketFull, Some(probe))) => assert!(!table.fill(&behind, &y, probe, Some(&info(0, 2)))),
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
        assert_eq!(read(&table, 3, h(3), &x), Err(Reason::BucketFull), "x was the oldest");
        assert_eq!(read(&table, 3, h(3), &y), Ok(Some((2, 2))));
        assert_eq!(read(&table, 3, h(3), &z), Ok(Some((3, 3))));
        let dump = table.dump(&z).expect("readable");
        assert!(dump.1.is_some());
    }

    /// A pass that writes an account and evicts it again in one pass, then
    /// finishes between the fill gate's two loads of a reader anchored one
    /// behind: the fill is refused. Allowed, it installs the anchor's
    /// (pre-pass) value at the anchor's height, and a reader at the pass's
    /// height takes it as the account's current value.
    #[test]
    fn a_pass_finishing_inside_the_fill_gate_refuses_the_fill() {
        // One bucket; leaked so the pass can move into the pause point.
        let table: &'static FlatTable = Box::leak(Box::new(FlatTable::new(2)));
        let (x, y, z) = (addr(1), addr(2), addr(3));
        absorb(table, id(1, h(1), h(0)), &[]);
        let reader = table.open(1, h(1)).expect("on the lineage");
        // Block 2 writes x, then y and z: z evicts x (both ways at height 2).
        let pass = table.begin(id(2, h(2), h(1))).expect("new");
        pass.put(&x, Some(&info(2, 20)));
        pass.put(&y, Some(&info(2, 2)));
        pass.put(&z, Some(&info(2, 3)));
        BETWEEN_FILL_LOADS.with(|hook| *hook.borrow_mut() = Some(Box::new(move || pass.finish())));
        let looked = table.lookup(&reader, &x);
        assert!(BETWEEN_FILL_LOADS.with(|hook| hook.borrow().is_none()), "the pass finished inside the gate");
        let Err((Reason::BucketFull, Some(probe))) = looked else { panic!("{looked:?}") };
        assert!(!table.fill(&reader, &x, probe, Some(&info(1, 10))), "a pass ended inside the gate: no fill");
        assert_ne!(read(table, 2, h(2), &x), Ok(Some((1, 10))), "block 1's value is not x at block 2");
        // The same read after the pass: at the tip, the fill is made.
        let reader = table.open(2, h(2)).expect("on the lineage");
        let Err((_, Some(probe))) = table.lookup(&reader, &x) else { panic!("missing") };
        assert!(table.fill(&reader, &x, probe, Some(&info(2, 20))));
        assert_eq!(read(table, 2, h(2), &x), Ok(Some((2, 20))));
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
    ///
    /// The walk is single-threaded and its RNG seeded; what varied between
    /// runs was the table's address-hash keys (`random_keys`, a fresh
    /// `RandomState` per table). On `addr`'s accounts, which differ only in
    /// their last bytes, some keys put the 96 of them into as few as 6 of
    /// the 32 buckets, and the hit share fell to 5-25% (below the bound in
    /// about one key set in six). The accounts now have full-entropy
    /// (keccak-derived) addresses, as on a chain, and the keys are pinned to
    /// eight fixed sets, so every counter is a function of the code alone.
    /// Each set must answer more than a quarter of the reads (64 key sets
    /// read 29-36% when this was written, so the bound is not tuned to the
    /// eight), and walking a set twice must give the same counts.
    #[test]
    fn random_chains_with_forks_answer_as_the_state() {
        let mut seed = 0x243f_6a88_85a3_08d3u64;
        let mut splitmix = move || {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (z ^ (z >> 31)) | 1
        };
        for set in 0..8 {
            let keys = [splitmix(), splitmix(), splitmix(), splitmix()];
            let (hits, checked) = random_chains_walk(keys);
            assert!(checked > 3_000 && hits > checked / 4, "key set {set}: {hits} hits of {checked}");
            assert_eq!(random_chains_walk(keys), (hits, checked), "key set {set}: the walk is deterministic");
        }
    }

    /// Account `i` with an address of full entropy, as a keccak-derived one
    /// is on a chain (`addr`'s are 20 bytes that differ in their last few).
    fn spread_addr(i: u64) -> Address {
        Address::from_slice(&alloy_primitives::keccak256(i.to_be_bytes())[12..])
    }

    /// One walk of [`random_chains_with_forks_answer_as_the_state`] on a
    /// table hashing with `keys`: its hits and the reads checked.
    fn random_chains_walk(keys: [u64; 4]) -> (u64, u64) {
        let mut table = FlatTable::new(64);
        table.keys = keys;
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let accounts: Vec<Address> = (0..96).map(spread_addr).collect();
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
        (hits, checked)
    }

    /// Reads `k` random accounts through a [`Shadow`] in `mode` at `anchor`
    /// against the state there: the answer is always the state's.
    fn check_reads(table: &'static FlatTable, mode: Mode, anchor: (u64, B256), states: &States, accounts: &[Address], rng: &mut Rng, k: usize, sum: &mut RunCounts) {
        let run = ShadowRun::new(FlatRead { table, anchor: Anchor { number: anchor.0, hash: anchor.1, role: Role::Build }, mode, every: 1 });
        {
            let mut shadow = run.shadow();
            for _ in 0..k {
                let address = accounts[rng.below(accounts.len() as u64) as usize];
                let truth = states[&anchor.1][&address].clone();
                let got = shadow.read::<()>(&address, || Ok(truth.clone())).expect("the stack answers");
                assert_eq!(got, truth, "{mode:?} {address} at {anchor:?}");
            }
        }
        let c = run.counts();
        sum.reads += c.reads;
        sum.hits += c.hits;
        sum.probed_hits += c.probed_hits;
        sum.mismatches += c.mismatches;
        sum.fills += c.fills;
        for (out, n) in sum.fallbacks.iter_mut().zip(c.fallbacks) {
            *out += n;
        }
    }

    /// Stage 1's modes on a chain whose blocks are filed under builder
    /// hashes and read by sealed ones (the child names each build), read
    /// while each block's pass is running (before any part is finished,
    /// after some puts, after every part) and after it: verify and on both
    /// return the stack's answer every time, the table answers, and the
    /// parent probe answers in parts the pass has not reached.
    #[test]
    fn verify_and_on_answer_as_the_stack_through_named_builds_and_running_passes() {
        for mode in [Mode::Verify, Mode::On] {
            let table: &'static FlatTable = Box::leak(Box::new(FlatTable::new(1 << 10).with_alias(no_alias)));
            let mut rng = Rng(0xfeed_0000 + mode as u64);
            let accounts: Vec<Address> = (0..96).map(addr).collect();
            let mut states: States = HashMap::new();
            states.insert(h(0), Arc::new(accounts.iter().map(|a| (*a, Some(info(0, 1_000)))).collect()));
            let mut tip = (0u64, h(0));
            let mut sum = RunCounts::default();
            for n in 1..=200u64 {
                let mut state = (*states[&tip.1]).clone();
                let mut writes: HashMap<Address, Option<AccountInfo>> = HashMap::new();
                for _ in 0..rng.below(24) {
                    let address = accounts[rng.below(accounts.len() as u64) as usize];
                    let value = random_value(&mut rng, state[&address].as_ref());
                    state.insert(address, value.clone());
                    writes.insert(address, value);
                }
                let writes: Arc<Vec<(Address, Option<AccountInfo>)>> = Arc::new(writes.into_iter().collect());
                let (built, sealed) = (h(2_000_000 + n), h(3_000_000 + n));
                states.insert(sealed, Arc::new(state));
                let touched: Touched = {
                    let writes = Arc::clone(&writes);
                    Arc::new(move |a: &Address| writes.iter().any(|(w, _)| w == a))
                };
                let pass = table.begin_with(id(n, built, tip.1), Some(touched)).expect("a new block");
                // The child's build names the parent before it reads.
                table.name(built, sealed);
                check_reads(table, mode, (n, sealed), &states, &accounts, &mut rng, 16, &mut sum);
                for (address, value) in writes.iter().take(writes.len() / 2) {
                    pass.put(address, value.as_ref());
                }
                check_reads(table, mode, (n, sealed), &states, &accounts, &mut rng, 16, &mut sum);
                let parts = |_: usize, f: &mut dyn FnMut(&Address, Option<&AccountInfo>)| {
                    for (address, value) in writes.iter() {
                        f(address, value.as_ref());
                    }
                };
                writer_pool().install(|| pass.write_parts(1, &parts));
                check_reads(table, mode, (n, sealed), &states, &accounts, &mut rng, 16, &mut sum);
                pass.finish();
                check_reads(table, mode, (n, sealed), &states, &accounts, &mut rng, 16, &mut sum);
                if n > 1 {
                    check_reads(table, mode, tip, &states, &accounts, &mut rng, 8, &mut sum);
                }
                tip = (n, sealed);
            }
            assert_eq!(sum.mismatches, 0, "{mode:?}");
            assert_eq!(table.totals().cuts.load(Ordering::Relaxed), 1, "{mode:?}: named builds never cut");
            assert!(sum.hits > sum.reads / 2, "{mode:?}: {sum:?}");
            assert!(sum.probed_hits > 0 && sum.fallbacks[Reason::Unwritten.index()] > 0, "{mode:?}: {sum:?}");
        }
    }

    /// Two ways a bucket at the default table's load: the share of live
    /// accounts that do not fit (a lookup that finds the bucket full of
    /// others) is the Poisson overflow, under 1% at 2.03M accounts in 2^24
    /// ways (a 0.24 bucket load), scaled down here to the same load.
    #[test]
    fn two_ways_at_a_quarter_bucket_load_lose_under_one_percent() {
        let ways = 1usize << 18;
        let live = ways * 2_030_000 / (1 << 24);
        let table = FlatTable::new(ways);
        let mut rng = Rng(0x0dd5);
        let keys: Vec<Address> = (0..live)
            .map(|_| {
                let mut b = [0u8; 20];
                b[..8].copy_from_slice(&rng.next().to_le_bytes());
                b[8..16].copy_from_slice(&rng.next().to_le_bytes());
                Address::from(b)
            })
            .collect();
        absorb(&table, id(1, h(1), h(0)), &keys.iter().map(|k| (*k, Some(info(1, 1)))).collect::<Vec<_>>());
        let lost = keys.iter().filter(|k| read(&table, 1, h(1), k) == Err(Reason::BucketFull)).count();
        let share = lost as f64 / live as f64;
        assert!(share < 0.012, "{lost} of {live} lost ({share:.4})");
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
        let run = ShadowRun::new(FlatRead { table, anchor: Anchor { number: 1, hash: h(1), role: Role::Build }, mode: Mode::Shadow, every: 1 });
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
        let quarter = ShadowRun::new(FlatRead { table, anchor: Anchor { number: 1, hash: h(1), role: Role::Import }, mode: Mode::Shadow, every: 4 });
        {
            let mut shadow = quarter.shadow();
            for _ in 0..8 {
                let _ = shadow.read(&x, || Ok::<_, ()>(Some(info(1, 10))));
            }
        }
        assert_eq!(quarter.counts().reads, 2);
        // Off the lineage: counted, never answered.
        let off = ShadowRun::new(FlatRead { table, anchor: Anchor { number: 1, hash: h(77), role: Role::Build }, mode: Mode::Shadow, every: 1 });
        {
            let mut shadow = off.shadow();
            let _ = shadow.read(&x, || Ok::<_, ()>(Some(info(1, 10))));
        }
        assert_eq!(off.counts().fallbacks[Reason::OffLineage.index()], 1);
        assert_eq!(off.counts().hits, 0);
    }
}
