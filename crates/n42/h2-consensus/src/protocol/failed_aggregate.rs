// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-3 (`docs/V14_SPEC_DRAFT.md`): a bounded, in-memory cache of
//! aggregate checks that **failed**.
//!
//! AM44 item 2 makes every QC above the lock a MUST to verify, and one forged
//! QC can ride in many messages (a justify, a Timeout's HighQC, a NewView's
//! TC, ...) that GossipSub does not de-duplicate. Each copy would cost a
//! pairing check; a hit here costs a keccak.
//!
//! The cache is a memo of a deterministic predicate: the key holds every
//! input of the check (the set, the exact signing message, the aggregate and
//! the bitmap), so a hit returns what a recomputation would and never changes
//! an accept or refuse outcome. A hit means "not verified", never "valid".
//!
//! Inserted: only a check that ran to completion and returned false
//! (`BLST_VERIFY_FAIL`) on a bitmap that resolved completely against the set
//! passed in. Not inserted: cheap refusals (bitmap, quorum, a point off the
//! subgroup), local faults, successes. Only the H2-v4 signing profile is
//! cached: its messages carry the chain identity and one DST, so the key's
//! message names the whole check.
//!
//! Key (informative in the spec, the generator's here):
//! `keccak256("N42V14QCFAIL" ‖ set_id ‖ u32 LE len(msg) ‖ msg ‖ aggregate ‖ bitmap)`,
//! the aggregate and bitmap in their canonical wire bytes.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use alloy_primitives::{keccak256, B256};
use bitvec::prelude::*;
use n42_h2_primitives::consensus::ViewNumber;

/// Entries the cache holds, at most (round 3, item F; ~160 KiB with views).
pub const FAILED_AGGREGATE_CACHE_CAPACITY: usize = 4096;

const KEY_TAG: &[u8; 12] = b"N42V14QCFAIL";

/// The cache key of one aggregate check.
pub fn failed_aggregate_key(set_id: B256, message: &[u8], aggregate: &[u8], bitmap: &[u8]) -> B256 {
    let mut input = Vec::with_capacity(KEY_TAG.len() + 32 + 4 + message.len() + aggregate.len() + bitmap.len());
    input.extend_from_slice(KEY_TAG);
    input.extend_from_slice(set_id.as_slice());
    input.extend_from_slice(&(message.len() as u32).to_le_bytes());
    input.extend_from_slice(message);
    input.extend_from_slice(aggregate);
    input.extend_from_slice(bitmap);
    keccak256(input)
}

/// gov5's wire bitmap of an engine signer vector: u16 LE count, then the
/// bits LSB-first, padding zero (`None` past the codec's u16 count).
pub fn wire_bitmap(signers: &BitVec<u8, Msb0>) -> Option<Vec<u8>> {
    let count = u16::try_from(signers.len()).ok()?;
    let mut out = count.to_le_bytes().to_vec();
    out.resize(2 + signers.len().div_ceil(8), 0);
    for index in signers.iter_ones() {
        out[2 + index / 8] |= 1 << (index % 8);
    }
    Some(out)
}

/// The failed-check memo: FIFO-bounded, with the view of each entry so the
/// ones at or below the lock can be dropped.
#[derive(Debug)]
pub struct FailedAggregateCache {
    capacity: usize,
    entries: HashMap<B256, ViewNumber>,
    order: VecDeque<B256>,
}

impl Default for FailedAggregateCache {
    fn default() -> Self {
        Self::with_capacity(FAILED_AGGREGATE_CACHE_CAPACITY)
    }
}

impl FailedAggregateCache {
    /// An empty cache of `capacity` entries (at least one).
    pub fn with_capacity(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self { capacity, entries: HashMap::with_capacity(capacity), order: VecDeque::with_capacity(capacity) }
    }

    /// Whether `key` failed before.
    pub fn contains(&self, key: &B256) -> bool {
        self.entries.contains_key(key)
    }

    /// Records a failed check; the oldest entry goes when full.
    pub fn insert(&mut self, key: B256, view: ViewNumber) {
        if self.entries.insert(key, view).is_some() {
            return;
        }
        self.order.push_back(key);
        while self.entries.len() > self.capacity {
            let Some(oldest) = self.order.pop_front() else { break };
            self.entries.remove(&oldest);
        }
    }

    /// Drops the entries at or below `view` (the lock).
    pub fn prune_at_or_below(&mut self, view: ViewNumber) {
        self.entries.retain(|_, entry_view| *entry_view > view);
        let entries = &self.entries;
        self.order.retain(|key| entries.contains_key(key));
    }

    /// Entries held.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is held.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// One aggregate check through the cache: a hit is `false` with no
    /// check; a miss runs `check`, whose `Some(false)` (a completed check
    /// that failed) is inserted. `None` from `check` (inputs refused, a
    /// local fault) is `false` and not inserted.
    pub fn check(&mut self, key: B256, view: ViewNumber, check: impl FnOnce() -> Option<bool>) -> bool {
        if self.contains(&key) {
            return false;
        }
        match check() {
            Some(true) => true,
            Some(false) => {
                self.insert(key, view);
                false
            }
            None => false,
        }
    }
}

/// `N42_FAILED_AGGREGATE_CACHE=off` bypasses the cache (every check runs):
/// for comparing outcomes with and without it.
pub const FAILED_AGGREGATE_CACHE_ENV: &str = "N42_FAILED_AGGREGATE_CACHE";

fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        !matches!(
            std::env::var(FAILED_AGGREGATE_CACHE_ENV).ok().map(|v| v.trim().to_ascii_lowercase()).as_deref(),
            Some("off" | "0" | "false" | "no")
        )
    })
}

static VALID: AtomicU64 = AtomicU64::new(0);
static INVALID: AtomicU64 = AtomicU64::new(0);
static HITS: AtomicU64 = AtomicU64::new(0);
static BLS_CHECKS: AtomicU64 = AtomicU64::new(0);

/// What the cached checks decided since start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FailedAggregateStats {
    /// Checks that returned valid.
    pub valid: u64,
    /// Checks that returned invalid (computed, refused inputs, or hits).
    pub invalid: u64,
    /// Of `invalid`, the ones a cache hit decided with no BLS work.
    pub hits: u64,
    /// Aggregate checks actually run.
    pub bls_checks: u64,
    /// Whether the cache is on.
    pub enabled: bool,
}

/// The process-wide counters of [`check_global`].
pub fn stats() -> FailedAggregateStats {
    FailedAggregateStats {
        valid: VALID.load(Ordering::Relaxed),
        invalid: INVALID.load(Ordering::Relaxed),
        hits: HITS.load(Ordering::Relaxed),
        bls_checks: BLS_CHECKS.load(Ordering::Relaxed),
        enabled: enabled(),
    }
}

/// The process's cache: every engine and verifier in the node shares it
/// (sets are told apart by `set_id`). Cleared on restart.
pub fn global() -> &'static Mutex<FailedAggregateCache> {
    static CACHE: OnceLock<Mutex<FailedAggregateCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(FailedAggregateCache::default()))
}

/// [`FailedAggregateCache::check`] on the [`global`] cache. A poisoned lock
/// bypasses the cache (the check runs, nothing is recorded): the memo is an
/// optimisation and never a reason to refuse.
pub fn check_global(key: B256, view: ViewNumber, check: impl FnOnce() -> Option<bool>) -> bool {
    let valid = check_global_inner(key, view, check);
    if valid {
        VALID.fetch_add(1, Ordering::Relaxed);
    } else {
        INVALID.fetch_add(1, Ordering::Relaxed);
    }
    valid
}

fn check_global_inner(key: B256, view: ViewNumber, check: impl FnOnce() -> Option<bool>) -> bool {
    let counted = || {
        BLS_CHECKS.fetch_add(1, Ordering::Relaxed);
        check()
    };
    if !enabled() {
        return counted() == Some(true);
    }
    match global().lock() {
        Ok(cache) if cache.contains(&key) => {
            HITS.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        Ok(_) => {}
        Err(_) => return counted() == Some(true),
    }
    // The pairing runs without the lock held.
    let outcome = counted();
    if outcome == Some(false)
        && let Ok(mut cache) = global().lock()
    {
        cache.insert(key, view);
    }
    outcome == Some(true)
}

/// Drops the [`global`] entries at or below `view` (the lock moved).
pub fn prune_global(view: ViewNumber) {
    if let Ok(mut cache) = global().lock() {
        cache.prune_at_or_below(view);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use n42_h2_primitives::bls::{AggregateSignature, BlsPublicKey, BlsSignature};
    use n42_h2_primitives::consensus::{h2_v4_vote_signing_message, H2V4ChainIdentity};
    use serde_json::Value;
    use std::cell::Cell;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../../h2-wire/testdata/v14_draft_vectors.json")).expect("vectors")
    }

    fn hex_bytes(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().expect("hex").trim_start_matches("0x")).expect("hex")
    }

    struct Qc {
        view: u64,
        block: B256,
        aggregate: Vec<u8>,
        bitmap: Vec<u8>,
        key: B256,
        ok: bool,
    }

    fn qc(v: &Value) -> Qc {
        Qc {
            view: v["view"].as_u64().expect("view"),
            block: B256::from_slice(&hex_bytes(&v["block_hash"])),
            aggregate: hex_bytes(&v["aggregate_signature"]),
            bitmap: hex_bytes(&v["signers_bitmap"]),
            key: B256::from_slice(&hex_bytes(&v["cache_key"])),
            ok: v["aggregate_ok"].as_bool().expect("ok"),
        }
    }

    /// The V14-3 vector sequence, counting BLS calls: `bad` miss (1, false,
    /// inserted), `bad` again (0), `good_other_bitmap` (1, true, not
    /// inserted), `good_same_bitmap` (1, true), `bad` after a restart (1).
    #[test]
    fn the_vector_sequence_counts_one_zero_one_one_one() {
        let v = vectors();
        let identity = H2V4ChainIdentity {
            chain_id: v["chain_id"].as_u64().expect("chain"),
            genesis_hash: B256::from_slice(&hex_bytes(&v["genesis_hash"])),
        };
        let pubkeys: Vec<BlsPublicKey> = v["pubkeys"]
            .as_array()
            .expect("keys")
            .iter()
            .map(|k| BlsPublicKey::from_bytes(&hex_bytes(k).try_into().expect("48")).expect("key"))
            .collect();
        let mut set_bytes = Vec::new();
        for key in &pubkeys {
            set_bytes.extend_from_slice(&key.to_bytes());
        }
        let set_id = keccak256(&set_bytes);
        assert_eq!(set_id.to_vec(), hex_bytes(&v["set_id"]));

        let item = &v["item3_failed_aggregate_cache"];
        let (bad, other, same) = (qc(&item["bad"]), qc(&item["good_other_bitmap"]), qc(&item["good_same_bitmap"]));
        let calls = Cell::new(0u32);
        let run = |cache: &mut FailedAggregateCache, q: &Qc| -> (bool, u32) {
            let before = calls.get();
            let message = h2_v4_vote_signing_message(identity, q.view, q.block);
            let key = failed_aggregate_key(set_id, &message, &q.aggregate, &q.bitmap);
            assert_eq!(key, q.key, "the vector's key");
            let ok = cache.check(key, q.view, || {
                calls.set(calls.get() + 1);
                let signers: Vec<&BlsPublicKey> = (0..4)
                    .filter(|i| q.bitmap[2] & (1 << i) != 0)
                    .map(|i| &pubkeys[i])
                    .collect();
                let signature = BlsSignature::from_bytes(&q.aggregate.clone().try_into().ok()?).ok()?;
                match AggregateSignature::verify_h2_v4_aggregate(&message, &signature, &signers) {
                    Ok(()) => Some(true),
                    Err(err) if err.is_verify_fail() => Some(false),
                    Err(_) => None,
                }
            });
            (ok, calls.get() - before)
        };

        let mut cache = FailedAggregateCache::default();
        assert_eq!(run(&mut cache, &bad), (false, 1), "(1) bad as a HighQC: miss, one check");
        assert!(!bad.ok);
        assert_eq!(cache.len(), 1);
        assert_eq!(run(&mut cache, &bad), (false, 0), "(2) bad inside another message: hit");
        assert_eq!(run(&mut cache, &other), (true, 1), "(3) good_other_bitmap: one check, valid");
        assert!(other.ok);
        assert_eq!(cache.len(), 1, "a success is not inserted");
        assert_eq!(run(&mut cache, &same), (true, 1), "(4) good_same_bitmap: not blocked by bad");
        assert!(same.ok);
        let mut restarted = FailedAggregateCache::default();
        assert_eq!(run(&mut restarted, &bad), (false, 1), "(5) after a restart: one check");
    }

    #[test]
    fn a_refused_input_is_not_inserted() {
        let mut cache = FailedAggregateCache::default();
        assert!(!cache.check(B256::repeat_byte(1), 5, || None));
        assert!(cache.is_empty());
    }

    #[test]
    fn bounded_fifo_and_lock_pruning() {
        let mut cache = FailedAggregateCache::with_capacity(3);
        for i in 0..5u8 {
            cache.insert(B256::repeat_byte(i), u64::from(i));
        }
        assert_eq!(cache.len(), 3);
        assert!(!cache.contains(&B256::repeat_byte(0)) && !cache.contains(&B256::repeat_byte(1)));
        cache.prune_at_or_below(3);
        assert_eq!(cache.len(), 1);
        assert!(cache.contains(&B256::repeat_byte(4)));
        cache.insert(B256::repeat_byte(9), 9);
        cache.insert(B256::repeat_byte(8), 8);
        cache.insert(B256::repeat_byte(7), 7);
        assert_eq!(cache.len(), 3);
        assert!(!cache.contains(&B256::repeat_byte(4)), "the oldest live entry goes first");
    }

    #[test]
    fn wire_bitmap_is_gov5_lsb_first() {
        let mut bits = BitVec::<u8, Msb0>::repeat(false, 4);
        bits.set(0, true);
        bits.set(1, true);
        bits.set(2, true);
        assert_eq!(wire_bitmap(&bits), Some(vec![4, 0, 0x07]));
        bits.set(0, false);
        bits.set(3, true);
        assert_eq!(wire_bitmap(&bits), Some(vec![4, 0, 0x0e]));
    }
}
