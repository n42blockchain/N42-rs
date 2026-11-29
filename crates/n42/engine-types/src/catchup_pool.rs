// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A profile-1 member's sender-recovery pool for a range catch-up.
//!
//! On profile 1 every pool is sized by `N42_P1_CORES` (8 by default,
//! [`n42_qmdb_reth::profile1_memory`]), reth's CPU pool included: the pool
//! reth's payload processor recovers a block's senders on while the block
//! executes (`spawn_tx_iterator`, `executor.cpu_pool()`). For 8-second blocks
//! that is plenty; for a joiner pulling a history of ~1,150 transfers a block
//! it bounds the import (CU1: execute 6.83 ms at 8 cores, 5.08 ms at 32). That
//! pool is built once, inside reth's runtime, and cannot grow or shrink.
//!
//! So while this node imports blocks far behind wall time -- a range pull --
//! the transactions' senders are recovered on a pool of this module's own,
//! sized by the CPUs this process may run on (its affinity mask, not the
//! host's count), never below the steady size; reth's converter then only
//! takes each result in order (and waits for one still being recovered). The
//! first payload near wall time drops the pool again. Nothing here changes
//! a recovered sender, a block or a root: only which threads do the work.
//!
//! `N42_P1_CATCHUP_POOL=0` turns it off
//! ([`n42_qmdb_reth::profile1_memory::CATCHUP_POOL_KNOB`]).

use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
};

use tracing::{info, warn};

/// How far behind wall time, in seconds, a payload's timestamp must be for
/// its import to count as a range catch-up (eight profile-1 slots). A live
/// block is at most a slot or two old; the first one within this drops the
/// pool.
pub const CATCHUP_LAG_SECS: u64 = 64;

/// Blocks with fewer transactions recover on reth's own path (reth converts
/// blocks under 30 transactions sequentially).
pub const MIN_TRANSACTIONS: usize = 30;

/// The CPUs this process may run on: the size of the calling thread's
/// affinity mask (`sched_getaffinity`), which a `taskset` or a cgroup's
/// cpuset narrows; `None` when it cannot be read.
#[cfg(target_os = "linux")]
pub fn affinity_cpus() -> Option<usize> {
    // SAFETY: `cpu_set_t` is plain data, zeroed is an empty set; the call
    // writes at most `size_of::<cpu_set_t>()` bytes into it.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    // SAFETY: pid 0 is the calling thread; the pointer and size describe `set`.
    let rc = unsafe { libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &raw mut set) };
    if rc != 0 {
        return None;
    }
    // SAFETY: `set` was filled by the kernel above.
    let count = unsafe { libc::CPU_COUNT(&set) };
    usize::try_from(count).ok().filter(|count| *count > 0)
}

/// The CPUs this process may run on (the host's count off Linux).
#[cfg(not(target_os = "linux"))]
pub fn affinity_cpus() -> Option<usize> {
    std::thread::available_parallelism().ok().map(std::num::NonZeroUsize::get)
}

/// The catch-up pool's threads: the affinity mask's CPUs, never fewer than
/// `floor` (the profile's steady size). An 8-CPU member gets exactly the
/// floor -- as many recovery threads as in the steady state, so no more
/// runnable threads than CPUs -- and a 32-CPU joiner gets 32.
pub fn pool_threads(affinity: Option<usize>, floor: usize) -> usize {
    affinity.unwrap_or(floor).max(floor).max(1)
}

/// Whether a payload stamped `timestamp` (seconds) and imported at `now`
/// (seconds since the epoch) is a catch-up import.
pub const fn is_catch_up(timestamp: u64, now: u64) -> bool {
    now.saturating_sub(timestamp) >= CATCHUP_LAG_SECS
}

/// Seconds since the Unix epoch (0 when the clock is before it).
pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The catch-up pool of one execution layer: built at a pull's first
/// payload, dropped at the first payload near wall time.
#[derive(Debug)]
pub struct CatchupPool {
    floor: usize,
    active: Mutex<Option<Active>>,
}

#[derive(Debug)]
struct Active {
    pool: Arc<rayon::ThreadPool>,
    blocks: u64,
}

impl CatchupPool {
    /// A pool that is built with at least `floor` threads when a pull starts.
    pub const fn new(floor: usize) -> Self {
        Self { floor, active: Mutex::new(None) }
    }

    /// The steady size the pool never goes below.
    pub const fn floor(&self) -> usize {
        self.floor
    }

    /// The pool to recover a payload stamped `timestamp` on, at `now`: the
    /// pull's pool (built, and logged once, on its first payload) while the
    /// payload is far behind wall time; `None` otherwise, and the pool is
    /// dropped then (its threads exit once the last block using it is done).
    pub fn for_payload(&self, timestamp: u64, now: u64) -> Option<Arc<rayon::ThreadPool>> {
        let mut active = match self.active.lock() {
            Ok(active) => active,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !is_catch_up(timestamp, now) {
            if let Some(done) = active.take() {
                info!(target: "n42::catchup", blocks = done.blocks, "catch-up import pool released blocks={}", done.blocks);
            }
            return None;
        }
        if active.is_none() {
            let affinity = affinity_cpus();
            let threads = pool_threads(affinity, self.floor);
            let built = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .thread_name(|i| format!("n42-catchup-{i}"))
                .build();
            match built {
                Ok(pool) => {
                    let affinity = affinity.map_or_else(|| "unknown".to_owned(), |n| n.to_string());
                    info!(
                        target: "n42::catchup",
                        threads,
                        affinity = %affinity,
                        floor = self.floor,
                        lag_secs = now.saturating_sub(timestamp),
                        "catch-up import pool threads={threads} affinity={affinity} floor={}",
                        self.floor
                    );
                    *active = Some(Active { pool: Arc::new(pool), blocks: 0 });
                }
                Err(err) => {
                    warn!(target: "n42::catchup", %err, "catch-up import pool not built; recovering on reth's pool");
                    return None;
                }
            }
        }
        active.as_mut().map(|active| {
            active.blocks += 1;
            Arc::clone(&active.pool)
        })
    }

    /// Whether a pull's pool is up.
    pub fn is_active(&self) -> bool {
        match self.active.lock() {
            Ok(active) => active.is_some(),
            Err(poisoned) => poisoned.into_inner().is_some(),
        }
    }
}

/// One block's recovered transactions, filled in order by the catch-up pool.
#[derive(Debug)]
pub struct RecoverySlots<T> {
    slots: Box<[OnceLock<Option<T>>]>,
    next: AtomicUsize,
}

impl<T: Send + Sync + 'static> RecoverySlots<T> {
    /// Starts recovering `len` items on `pool`: every worker takes the next
    /// index in order and fills its slot with `recover(index)` (`None` when
    /// it fails or panics, which the caller then recovers itself for the
    /// error). Returns at once.
    pub fn start<F>(pool: &rayon::ThreadPool, len: usize, recover: F) -> Arc<Self>
    where
        F: Fn(usize) -> Option<T> + Send + Sync + 'static,
    {
        let slots = Arc::new(Self { slots: (0..len).map(|_| OnceLock::new()).collect(), next: AtomicUsize::new(0) });
        let recover = Arc::new(recover);
        let job = Arc::clone(&slots);
        pool.spawn_broadcast(move |_| job.work(recover.as_ref()));
        slots
    }

    fn work(&self, recover: &(dyn Fn(usize) -> Option<T> + Send + Sync)) {
        loop {
            let index = self.next.fetch_add(1, Ordering::Relaxed);
            let Some(slot) = self.slots.get(index) else { return };
            // A panic must still fill the slot: a reader is waiting on it.
            let value = catch_unwind(AssertUnwindSafe(|| recover(index))).unwrap_or(None);
            let _ = slot.set(value);
        }
    }

    /// The item at `index`, waiting for the pool to recover it; `None` when
    /// the pool could not (or `index` is out of range).
    pub fn wait(&self, index: usize) -> Option<&T> {
        self.slots.get(index).and_then(|slot| slot.wait().as_ref())
    }

    /// How many items the block has.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Whether the block has no items.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pool_is_the_affinity_floored_at_the_steady_size() {
        assert_eq!(pool_threads(Some(8), 8), 8, "a production-sized member gets exactly the floor");
        assert_eq!(pool_threads(Some(32), 8), 32);
        assert_eq!(pool_threads(Some(4), 8), 8);
        assert_eq!(pool_threads(None, 8), 8);
        assert_eq!(pool_threads(Some(0), 0), 1);
    }

    /// The affinity of a thread pinned to `cpus` CPUs out of this process's
    /// own mask (`None` when the mask is smaller).
    #[cfg(target_os = "linux")]
    fn affinity_with(cpus: usize) -> Option<usize> {
        std::thread::spawn(move || {
            // SAFETY: as in `affinity_cpus`.
            let mut current: libc::cpu_set_t = unsafe { std::mem::zeroed() };
            let size = std::mem::size_of::<libc::cpu_set_t>();
            // SAFETY: pid 0 is this thread; the pointer and size describe `current`.
            assert_eq!(unsafe { libc::sched_getaffinity(0, size, &raw mut current) }, 0);
            // SAFETY: zeroed is an empty set.
            let mut narrowed: libc::cpu_set_t = unsafe { std::mem::zeroed() };
            let mut taken = 0;
            for cpu in 0..libc::CPU_SETSIZE as usize {
                // SAFETY: `cpu` is below CPU_SETSIZE.
                if taken < cpus && unsafe { libc::CPU_ISSET(cpu, &current) } {
                    // SAFETY: as above.
                    unsafe { libc::CPU_SET(cpu, &mut narrowed) };
                    taken += 1;
                }
            }
            if taken < cpus {
                return None;
            }
            // SAFETY: this thread's own mask, narrowed to CPUs it already had.
            assert_eq!(unsafe { libc::sched_setaffinity(0, size, &raw const narrowed) }, 0);
            affinity_cpus()
        })
        .join()
        .expect("the pinned thread")
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_8_cpu_mask_gets_the_floor_and_a_32_cpu_mask_gets_32() {
        let Some(eight) = affinity_with(8) else {
            eprintln!("skipped: this process may run on fewer than 8 CPUs");
            return;
        };
        assert_eq!(eight, 8);
        assert_eq!(pool_threads(Some(eight), 8), 8);
        match affinity_with(32) {
            Some(thirty_two) => {
                assert_eq!(thirty_two, 32);
                assert_eq!(pool_threads(Some(thirty_two), 8), 32);
            }
            None => eprintln!("skipped the 32-CPU mask: this process may run on fewer"),
        }
    }

    #[test]
    fn a_pull_builds_the_pool_once_and_a_live_payload_drops_it() {
        let pool = CatchupPool::new(2);
        let now = 1_000_000;
        assert!(pool.for_payload(now - 2, now).is_none(), "a live payload");
        assert!(!pool.is_active());
        let first = pool.for_payload(now - 10_000, now).expect("a pull's payload");
        assert!(first.current_num_threads() >= 2);
        let second = pool.for_payload(now - 9_990, now).expect("the same pull");
        assert!(Arc::ptr_eq(&first, &second), "one pool per pull");
        assert!(pool.for_payload(now - CATCHUP_LAG_SECS + 1, now).is_none(), "the pull reached the head");
        assert!(!pool.is_active());
        let next = pool.for_payload(now - CATCHUP_LAG_SECS, now).expect("a new pull");
        assert!(!Arc::ptr_eq(&first, &next));
    }

    #[test]
    fn every_slot_is_filled_in_order_even_when_recovery_fails_or_panics() {
        let pool = rayon::ThreadPoolBuilder::new().num_threads(4).build().expect("pool");
        let slots = RecoverySlots::start(&pool, 1_000, |index| match index % 97 {
            13 => None,
            29 => panic!("a recovery that panics"),
            _ => Some(index * 3),
        });
        assert_eq!(slots.len(), 1_000);
        for index in 0..1_000 {
            let want = match index % 97 {
                13 | 29 => None,
                _ => Some(index * 3),
            };
            assert_eq!(slots.wait(index).copied(), want, "slot {index}");
        }
        assert_eq!(slots.wait(1_000), None);
    }
}
