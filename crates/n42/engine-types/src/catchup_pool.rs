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
//! pool is armed by a run of such payloads ([`ARM_AFTER_BEHIND`]) and the
//! first payload near wall time drops it again. On a mask no larger than
//! the floor there is nothing to add and reth's path stays ([`adds_threads`]). Nothing here changes
//! a recovered sender, a block or a root: only which threads do the work.
//!
//! `N42_P1_CATCHUP_POOL=0` turns it off
//! ([`n42_qmdb_reth::profile1_memory::CATCHUP_POOL_KNOB`]).

use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
};

use tracing::{info, warn};

/// How far behind wall time, in seconds, a payload's timestamp must be for
/// its import to count as a range catch-up (eight profile-1 slots). A live
/// block is at most a slot or two old; the first one within this drops the
/// pool.
pub const CATCHUP_LAG_SECS: u64 = 64;

/// Consecutive payloads behind wall time that arm the pool. A live chain
/// resuming after a long stall imports a few old-stamped blocks first, and a
/// pull alternating with live payloads is not a pull: neither builds a pool.
/// A real pull reaches this within its first second.
pub const ARM_AFTER_BEHIND: u64 = 8;

/// Pool acquires and releases in this process (one pull is two).
static TRANSITIONS: AtomicU64 = AtomicU64::new(0);

/// Pool acquires and releases in this process so far.
pub fn transitions() -> u64 {
    TRANSITIONS.load(Ordering::Relaxed)
}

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

/// Whether a pool of [`pool_threads`] would add threads to the `floor`
/// reth's own recovery pool already has: only when the affinity mask is
/// larger. On a mask of the floor's size (a production 8-CPU member) the
/// pool's threads would only compete with prewarm and the state root -- CU1
/// at 8 CPUs read 4% fewer blocks a second with it -- so reth's path stays.
pub fn adds_threads(affinity: Option<usize>, floor: usize) -> bool {
    affinity.is_some_and(|cpus| cpus > floor)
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

/// The catch-up pool of one execution layer: built after
/// [`ARM_AFTER_BEHIND`] consecutive payloads behind wall time, dropped at
/// the first payload near it (which also restarts the count).
///
/// A host whose clock runs [`CATCHUP_LAG_SECS`] or more ahead of the chain
/// sees every payload behind: it builds the pool once and keeps it. That is
/// harmless -- the same recovery on as many threads as its CPUs allow, never
/// more than one pool, nothing consensus-visible.
#[derive(Debug)]
pub struct CatchupPool {
    floor: usize,
    active: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    pool: Option<Active>,
    /// Consecutive payloads behind wall time.
    behind: u64,
    acquires: u64,
    releases: u64,
    /// The affinity mask's CPUs, read at the first arming.
    affinity: Option<Option<usize>>,
    /// The skip was logged (once per process lifetime of this pool).
    skip_logged: bool,
}

#[derive(Debug)]
struct Active {
    pool: Arc<rayon::ThreadPool>,
    blocks: u64,
}

impl CatchupPool {
    /// A pool that is built with at least `floor` threads when a pull starts.
    pub const fn new(floor: usize) -> Self {
        Self::with_state(floor, None)
    }

    /// A pool that takes `affinity` as the mask's CPUs instead of reading it.
    pub const fn with_affinity(floor: usize, affinity: Option<usize>) -> Self {
        Self::with_state(floor, Some(affinity))
    }

    const fn with_state(floor: usize, affinity: Option<Option<usize>>) -> Self {
        Self {
            floor,
            active: Mutex::new(State {
                pool: None,
                behind: 0,
                acquires: 0,
                releases: 0,
                affinity,
                skip_logged: false,
            }),
        }
    }

    /// The steady size the pool never goes below.
    pub const fn floor(&self) -> usize {
        self.floor
    }

    /// The pool to recover a payload stamped `timestamp` on, at `now`: the
    /// pull's pool (built, and logged once, at the [`ARM_AFTER_BEHIND`]-th
    /// consecutive payload far behind wall time) while payloads stay behind; `None` otherwise, and the pool is
    /// dropped then (its threads exit once the last block using it is done).
    pub fn for_payload(&self, timestamp: u64, now: u64) -> Option<Arc<rayon::ThreadPool>> {
        let mut state = self.lock();
        if !is_catch_up(timestamp, now) {
            state.behind = 0;
            if let Some(done) = state.pool.take() {
                state.releases += 1;
                let transitions = TRANSITIONS.fetch_add(1, Ordering::Relaxed) + 1;
                info!(
                    target: "n42::catchup",
                    blocks = done.blocks,
                    transitions,
                    "catch-up import pool released blocks={} transitions={transitions}",
                    done.blocks
                );
            }
            return None;
        }
        state.behind = state.behind.saturating_add(1);
        if state.pool.is_none() && state.behind < ARM_AFTER_BEHIND {
            return None;
        }
        if state.pool.is_none() {
            let affinity = *state.affinity.get_or_insert_with(affinity_cpus);
            if !adds_threads(affinity, self.floor) {
                // Exactly as with N42_P1_CATCHUP_POOL=0: reth's own path.
                if !state.skip_logged {
                    state.skip_logged = true;
                    let affinity = affinity.map_or_else(|| "unknown".to_owned(), |n| n.to_string());
                    info!(
                        target: "n42::catchup",
                        affinity = %affinity,
                        floor = self.floor,
                        "catch-up import pool skipped affinity={affinity} floor={}",
                        self.floor
                    );
                }
                return None;
            }
            let threads = pool_threads(affinity, self.floor);
            let built = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .thread_name(|i| format!("n42-catchup-{i}"))
                .build();
            match built {
                Ok(pool) => {
                    let affinity = affinity.map_or_else(|| "unknown".to_owned(), |n| n.to_string());
                    state.acquires += 1;
                    let transitions = TRANSITIONS.fetch_add(1, Ordering::Relaxed) + 1;
                    info!(
                        target: "n42::catchup",
                        threads,
                        affinity = %affinity,
                        floor = self.floor,
                        lag_secs = now.saturating_sub(timestamp),
                        transitions,
                        "catch-up import pool threads={threads} affinity={affinity} floor={} transitions={transitions}",
                        self.floor
                    );
                    state.pool = Some(Active { pool: Arc::new(pool), blocks: 0 });
                }
                Err(err) => {
                    warn!(target: "n42::catchup", %err, "catch-up import pool not built; recovering on reth's pool");
                    return None;
                }
            }
        }
        state.pool.as_mut().map(|active| {
            active.blocks += 1;
            Arc::clone(&active.pool)
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        match self.active.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Whether a pull's pool is up.
    pub fn is_active(&self) -> bool {
        self.lock().pool.is_some()
    }

    /// This pool's `(acquires, releases)` so far.
    pub fn transition_counts(&self) -> (u64, u64) {
        let state = self.lock();
        (state.acquires, state.releases)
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
        assert!(!adds_threads(Some(8), 8) && !adds_threads(Some(4), 8) && !adds_threads(None, 8));
        assert!(adds_threads(Some(9), 8) && adds_threads(Some(32), 8));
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
        assert!(!adds_threads(Some(eight), 8), "an 8-CPU member gets no catch-up pool");
        let pool = CatchupPool::with_affinity(8, Some(eight));
        assert!(feed(&pool, &[BEHIND; 4 * ARM_AFTER_BEHIND as usize]).iter().all(|got| !got));
        assert!(pool.for_payload(LIVE, NOW).is_none());
        assert_eq!(pool.transition_counts(), (0, 0), "a skip is not a transition");
        match affinity_with(32) {
            Some(thirty_two) => {
                assert_eq!(thirty_two, 32);
                assert_eq!(pool_threads(Some(thirty_two), 8), 32);
                assert!(adds_threads(Some(thirty_two), 8));
            }
            None => eprintln!("skipped the 32-CPU mask: this process may run on fewer"),
        }
    }

    const NOW: u64 = 1_000_000;
    const BEHIND: u64 = NOW - 10_000;
    const LIVE: u64 = NOW - 2;

    /// Feeds payloads stamped `stamps`; returns which of them got the pool.
    fn feed(pool: &CatchupPool, stamps: &[u64]) -> Vec<bool> {
        stamps.iter().map(|stamp| pool.for_payload(*stamp, NOW).is_some()).collect()
    }

    #[test]
    fn a_pull_then_live_is_one_acquire_and_one_release() {
        let pool = CatchupPool::with_affinity(2, Some(4));
        let before = transitions();
        let mut stamps = vec![LIVE];
        stamps.extend((0..100).map(|i| BEHIND + i));
        stamps.extend([LIVE, LIVE + 1]);
        let got = feed(&pool, &stamps);
        // The first ARM_AFTER_BEHIND - 1 pulled blocks recover on reth's pool.
        let arm = ARM_AFTER_BEHIND as usize;
        assert!(got[1..arm].iter().all(|got| !got));
        assert!(got[arm..=100].iter().all(|got| *got));
        assert!(!got[101] && !got[102]);
        assert_eq!(pool.transition_counts(), (1, 1));
        assert!(!pool.is_active());
        assert!(transitions() >= before + 2, "the process-wide counter counts both");
        // One pool for the whole pull.
        let pool = CatchupPool::with_affinity(2, Some(4));
        feed(&pool, &[BEHIND; ARM_AFTER_BEHIND as usize]);
        let first = pool.for_payload(BEHIND, NOW).expect("armed");
        let second = pool.for_payload(BEHIND + 1, NOW).expect("armed");
        assert!(Arc::ptr_eq(&first, &second));
        assert!(first.current_num_threads() >= 2);
    }

    #[test]
    fn a_stall_resume_with_a_few_old_blocks_acquires_nothing() {
        let pool = CatchupPool::with_affinity(2, Some(4));
        for old in 1..=3 {
            let mut stamps = vec![LIVE; 5];
            stamps.extend(vec![BEHIND; old]);
            stamps.extend(vec![LIVE; 5]);
            assert!(feed(&pool, &stamps).iter().all(|got| !got));
        }
        assert_eq!(pool.transition_counts(), (0, 0));
    }

    #[test]
    fn alternating_behind_and_live_payloads_do_not_flap() {
        let pool = CatchupPool::with_affinity(2, Some(4));
        let stamps: Vec<u64> = (0..200).map(|i| if i % 2 == 0 { BEHIND } else { LIVE }).collect();
        assert!(feed(&pool, &stamps).iter().all(|got| !got));
        // Runs just short of the arming count do not flap either.
        let mut stamps = Vec::new();
        for _ in 0..20 {
            stamps.extend(vec![BEHIND; ARM_AFTER_BEHIND as usize - 1]);
            stamps.push(LIVE);
        }
        assert!(feed(&pool, &stamps).iter().all(|got| !got));
        assert_eq!(pool.transition_counts(), (0, 0));
        // After a pull, one stray old block does not bring the pool back.
        feed(&pool, &[BEHIND; 2 * ARM_AFTER_BEHIND as usize]);
        assert!(pool.for_payload(LIVE, NOW).is_none());
        assert!(pool.for_payload(BEHIND, NOW).is_none());
        assert!(pool.for_payload(LIVE, NOW).is_none());
        assert_eq!(pool.transition_counts(), (1, 1));
    }

    #[test]
    fn a_skewed_clock_acquires_once_and_keeps_the_pool() {
        // Every payload looks behind: the pool is built once and stays
        // (harmless: the same recovery, on the process's CPUs).
        let pool = CatchupPool::with_affinity(2, Some(4));
        let got = feed(&pool, &[BEHIND; 1_000]);
        assert!(got[ARM_AFTER_BEHIND as usize - 1..].iter().all(|got| *got));
        assert_eq!(pool.transition_counts(), (1, 0));
        assert!(pool.is_active());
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
