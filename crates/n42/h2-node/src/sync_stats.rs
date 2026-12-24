// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! How long the service loop stands still for each file it syncs: the vote
//! log, the committed-head marker and the checkpoint. All three are written
//! on the loop, so a call's whole time is time the loop does nothing else.
//!
//! Every call is counted by file. A line every [`SUMMARY_EVERY`] gives the
//! count, median, p99, maximum and sum of each file since the line before; a
//! call of [`SLOW`] or more also gets a line of its own with its parts and the
//! time its thread was ready to run but had no CPU
//! (`/proc/thread-self/schedstat`), which tells a slow disk from a busy
//! machine.

use std::cell::RefCell;
use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A call this long is reported by itself.
pub const SLOW: Duration = Duration::from_millis(3);

/// The time between two summaries, checked when a call ends.
pub const SUMMARY_EVERY: Duration = Duration::from_secs(10);

/// A file the service loop syncs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncedFile {
    /// `vote-log.bin`.
    VoteLog,
    /// `committed-head.bin`.
    Marker,
    /// `consensus-checkpoint.json`.
    Checkpoint,
}

impl SyncedFile {
    const ALL: [Self; 3] = [Self::VoteLog, Self::Marker, Self::Checkpoint];

    const fn name(self) -> &'static str {
        match self {
            Self::VoteLog => "vote_log",
            Self::Marker => "marker",
            Self::Checkpoint => "checkpoint",
        }
    }
}

/// Eight buckets to each power of two: a value is off by at most an eighth.
const BUCKETS: usize = 256;

const fn bucket(us: u64) -> usize {
    if us < 8 {
        return us as usize;
    }
    let power = 63 - us.leading_zeros() as usize;
    let at = (power - 2) * 8 + ((us >> (power - 3)) & 7) as usize;
    if at < BUCKETS {
        at
    } else {
        BUCKETS - 1
    }
}

/// The smallest value of a bucket.
const fn floor_of(bucket: usize) -> u64 {
    if bucket < 8 {
        return bucket as u64;
    }
    ((bucket % 8 + 8) as u64) << (bucket / 8 - 1)
}

/// The calls for one file since the last summary, in microseconds.
#[derive(Clone, Copy)]
struct Calls {
    buckets: [u32; BUCKETS],
    count: u64,
    sum: u64,
    max: u64,
}

impl Calls {
    const NONE: Self = Self {
        buckets: [0; BUCKETS],
        count: 0,
        sum: 0,
        max: 0,
    };

    fn add(&mut self, us: u64) {
        self.buckets[bucket(us)] += 1;
        self.count += 1;
        self.sum += us;
        self.max = self.max.max(us);
    }

    /// The value `percent` of the calls do not exceed, by its bucket's floor.
    fn percentile(&self, percent: u64) -> u64 {
        let rank = (self.count * percent).div_ceil(100).max(1);
        let mut seen = 0;
        for (at, calls) in self.buckets.iter().enumerate() {
            seen += u64::from(*calls);
            if seen >= rank {
                return floor_of(at);
            }
        }
        0
    }
}

struct Stats {
    files: [Calls; 3],
    since: Option<Instant>,
}

static STATS: Mutex<Stats> = Mutex::new(Stats {
    files: [Calls::NONE; 3],
    since: None,
});

/// The time this thread waited for a CPU since it began, in nanoseconds.
fn run_delay() -> Option<u64> {
    thread_local! {
        static SCHEDSTAT: RefCell<Option<File>> = RefCell::new(File::open("/proc/thread-self/schedstat").ok());
    }
    SCHEDSTAT.with(|file| {
        let mut buf = [0u8; 80];
        let len = file.borrow().as_ref()?.read_at(&mut buf, 0).ok()?;
        std::str::from_utf8(&buf[..len])
            .ok()?
            .split_whitespace()
            .nth(1)?
            .parse()
            .ok()
    })
}

/// One call that writes and syncs a file, on one thread from start to end.
#[derive(Debug)]
pub struct Call {
    start: Instant,
    last: Instant,
    delay: Option<u64>,
    write: Duration,
    sync: Duration,
}

impl Call {
    /// Starts the clock.
    pub fn start() -> Self {
        let delay = run_delay();
        let start = Instant::now();
        Self {
            start,
            last: start,
            delay,
            write: Duration::ZERO,
            sync: Duration::ZERO,
        }
    }

    fn lap(&mut self) -> Duration {
        let now = Instant::now();
        let lap = now - self.last;
        self.last = now;
        lap
    }

    /// The bytes are handed to the kernel; the sync comes next.
    pub fn written(&mut self) {
        self.write = self.lap();
    }

    /// The file is synced; what follows (a rename, the directory) is the rest.
    pub fn synced(&mut self) {
        self.sync = self.lap();
    }

    /// Counts the call and returns its time. `view` is for the line of a slow one.
    pub fn end(mut self, file: SyncedFile, view: u64) -> Duration {
        let rest = self.lap();
        let total = self.last - self.start;
        let us = |time: Duration| time.as_micros() as u64;
        if total >= SLOW {
            let waited = run_delay()
                .zip(self.delay)
                .map(|(now, then)| now.saturating_sub(then) / 1000);
            tracing::info!(target: "n42.h2.store", file = file.name(), view, total_us = us(total), write_us = us(self.write),
                sync_us = us(self.sync), rest_us = us(rest), run_delay_us = ?waited, "slow sync on the service loop");
        }
        let mut stats = STATS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        stats.files[file as usize].add(us(total));
        let since = *stats.since.get_or_insert(self.start);
        let over = self.last.saturating_duration_since(since);
        if over < SUMMARY_EVERY {
            return total;
        }
        let files = std::mem::replace(&mut stats.files, [Calls::NONE; 3]);
        stats.since = Some(self.last);
        drop(stats);
        for file in SyncedFile::ALL {
            let calls = &files[file as usize];
            tracing::info!(target: "n42.h2.store", file = file.name(), over_ms = over.as_millis() as u64, count = calls.count,
                median_us = calls.percentile(50), p99_us = calls.percentile(99), max_us = calls.max, stood_still_us = calls.sum,
                "syncs on the service loop");
        }
        total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bucket_holds_its_floor_and_is_an_eighth_wide() {
        for us in (0..5000).chain([65_000, 1_000_000, 30_000_000]) {
            let floor = floor_of(bucket(us));
            assert!(
                floor <= us && us - floor <= us / 8,
                "{us} in the bucket of {floor}"
            );
        }
        assert_eq!(bucket(u64::MAX), BUCKETS - 1);
        assert!(
            (1..BUCKETS).all(|at| floor_of(at) > floor_of(at - 1) && bucket(floor_of(at)) == at)
        );
    }

    #[test]
    fn the_median_and_p99_are_those_of_the_calls() {
        let mut calls = Calls::NONE;
        assert_eq!(calls.percentile(50), 0);
        for _ in 0..98 {
            calls.add(16);
        }
        calls.add(4096);
        calls.add(8192);
        assert_eq!(
            (
                calls.percentile(50),
                calls.percentile(98),
                calls.percentile(99),
                calls.percentile(100)
            ),
            (16, 16, 4096, 8192)
        );
        assert_eq!(
            (calls.count, calls.sum, calls.max),
            (100, 98 * 16 + 4096 + 8192, 8192)
        );
    }

    #[test]
    fn the_run_delay_of_a_thread_is_read_and_never_falls() {
        let first = run_delay().expect("schedstat");
        std::thread::yield_now();
        assert!(run_delay().expect("schedstat") >= first);
    }
}
