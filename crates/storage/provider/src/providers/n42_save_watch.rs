// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! N42: names a save to disk that takes long, while it is still running.
//!
//! One save is one persistence batch of the engine: `DatabaseProvider::save_blocks` and the commit
//! of the same provider. A save can stand in a call that doesn't return (a disk that doesn't
//! answer, a store that makes a write wait), so the saving thread can't report it. A thread of its
//! own does: an `error` line once a save has run for [`SAVE_REPORT_AFTER`], repeated at that
//! interval until the save ends, with the block range and the step it is in (for `RocksDB` the
//! table being written), and one `info` line with the total time when it ends after all. The watch
//! only reports; it never ends a save or the process.
//!
//! Cost: a save takes an uncontended lock once per step, fewer than ten times. The reporting thread
//! exists only while there may be something to report: it is started by a save, sleeps until the
//! oldest running save would be due, and ends when it wakes and none is running. So it is normally
//! started at most once per [`SAVE_REPORT_AFTER`], and saves of normal length never wake it. Only a
//! save that is over before the new thread first looks lets it end at once; the next save then
//! starts another.
//!
//! A line names blocks and step, not the database: a process with two of them would have to tell
//! them apart by the blocks.

use alloy_primitives::BlockNumber;
use parking_lot::Mutex;
use std::{
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tracing::{error, info, warn};

/// How long one save may run before it is reported, and the interval of the repeated reports.
pub(crate) const SAVE_REPORT_AFTER: Duration = Duration::from_secs(30);

/// What the watch has to say about one save.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SaveEvent {
    /// The save of blocks `first..=last` has been running for `running`, and is in `step`.
    Running { first: BlockNumber, last: BlockNumber, running: Duration, step: &'static str },
    /// A save reported as running has ended after `took`, committed or not.
    Ended { first: BlockNumber, last: BlockNumber, took: Duration, committed: bool },
}

type Report = dyn Fn(SaveEvent) + Send + Sync;

/// Watches the saves begun with [`SaveWatch::begin`].
#[derive(Clone)]
pub(crate) struct SaveWatch(Arc<WatchInner>);

struct WatchInner {
    limit: Duration,
    report: Box<Report>,
    state: Mutex<WatchState>,
}

#[derive(Default)]
struct WatchState {
    next_id: u64,
    running: Vec<RunningSave>,
    /// Whether the reporting thread is there.
    reporting: bool,
}

struct RunningSave {
    id: u64,
    first: BlockNumber,
    last: BlockNumber,
    started: Instant,
    next_report: Instant,
    reported: bool,
    step: &'static str,
}

impl SaveWatch {
    /// A watch that hands each event to `report`; a save is due after `limit`.
    pub(crate) fn new(limit: Duration, report: impl Fn(SaveEvent) + Send + Sync + 'static) -> Self {
        Self(Arc::new(WatchInner { limit, report: Box::new(report), state: Mutex::default() }))
    }

    /// The save of blocks `first..=last` begins, in `step`. It ends when the guard is dropped.
    pub(crate) fn begin(&self, first: BlockNumber, last: BlockNumber, step: &'static str) -> SaveGuard {
        let started = Instant::now();
        let mut state = self.0.state.lock();
        let id = state.next_id;
        state.next_id += 1;
        state.running.push(RunningSave {
            id,
            first,
            last,
            started,
            next_report: started + self.0.limit,
            reported: false,
            step,
        });
        let start_reporting = !std::mem::replace(&mut state.reporting, true);
        drop(state);
        if start_reporting {
            let watch = Arc::clone(&self.0);
            let spawned = std::thread::Builder::new()
                .name("n42-save-watch".to_string())
                .spawn(move || watch.report_until_idle());
            if let Err(err) = spawned {
                // The save goes on unwatched; the next one tries again.
                self.0.state.lock().reporting = false;
                warn!(target: "providers::db", %err, "the watch on saves to disk could not start");
            }
        }
        SaveGuard { watch: Arc::clone(&self.0), id, committed: false }
    }
}

impl WatchInner {
    /// The reporting thread: reports every save that is due, sleeps until the next one would be,
    /// and returns once no save is running.
    fn report_until_idle(&self) {
        loop {
            let now = Instant::now();
            let mut due = Vec::new();
            let mut state = self.state.lock();
            for save in &mut state.running {
                if save.next_report <= now {
                    save.next_report = now + self.limit;
                    save.reported = true;
                    due.push(SaveEvent::Running {
                        first: save.first,
                        last: save.last,
                        running: now.duration_since(save.started),
                        step: save.step,
                    });
                }
            }
            let Some(next) = state.running.iter().map(|save| save.next_report).min() else {
                state.reporting = false;
                return
            };
            drop(state);
            // Outside the lock: a slow log must not hold up a save. A save that ends at this
            // moment can so have its end written just before this last report.
            for event in due {
                (self.report)(event);
            }
            std::thread::sleep(next.saturating_duration_since(Instant::now()));
        }
    }
}

/// One running save; dropping it ends the save.
pub(crate) struct SaveGuard {
    watch: Arc<WatchInner>,
    id: u64,
    committed: bool,
}

impl SaveGuard {
    /// The save goes on with `step`, the name a report gives it from now on.
    pub(crate) fn step(&self, step: &'static str) {
        let mut state = self.watch.state.lock();
        if let Some(save) = state.running.iter_mut().find(|save| save.id == self.id) {
            save.step = step;
        }
    }

    /// Everything is written: the save ends as committed.
    pub(crate) fn committed(mut self) {
        self.committed = true;
    }
}

impl Drop for SaveGuard {
    fn drop(&mut self) {
        let mut state = self.watch.state.lock();
        let Some(index) = state.running.iter().position(|save| save.id == self.id) else { return };
        let save = state.running.swap_remove(index);
        drop(state);
        if save.reported {
            (self.watch.report)(SaveEvent::Ended {
                first: save.first,
                last: save.last,
                took: save.started.elapsed(),
                committed: self.committed,
            });
        }
    }
}

/// Writes an event to the log.
fn log_event(event: SaveEvent) {
    match event {
        SaveEvent::Running { first, last, running, step } => error!(
            target: "providers::db",
            first, last, running_secs = running.as_secs(), step,
            "a save to disk has not ended: blocks {first}..={last}, running for {} s, in: {step}",
            running.as_secs(),
        ),
        SaveEvent::Ended { first, last, took, committed } => info!(
            target: "providers::db",
            first, last, took_secs = took.as_secs(), committed,
            "a long save to disk has ended: blocks {first}..={last}, {} after {} s",
            if committed { "committed" } else { "NOT committed" },
            took.as_secs(),
        ),
    }
}

/// The watch in force: the process's, which writes to the log.
pub(crate) fn save_watch() -> SaveWatch {
    #[cfg(test)]
    if let Some(watch) = SAVE_WATCH_OVERRIDE.with(|cell| cell.borrow().clone()) {
        return watch
    }
    static WATCH: OnceLock<SaveWatch> = OnceLock::new();
    WATCH.get_or_init(|| SaveWatch::new(SAVE_REPORT_AFTER, log_event)).clone()
}

#[cfg(test)]
thread_local! {
    static SAVE_WATCH_OVERRIDE: std::cell::RefCell<Option<SaveWatch>> =
        const { std::cell::RefCell::new(None) };
}

/// Test helper: the watch for saves begun on this thread (`None` restores the process's).
#[cfg(test)]
pub(crate) fn set_save_watch_override(watch: Option<SaveWatch>) {
    SAVE_WATCH_OVERRIDE.with(|cell| *cell.borrow_mut() = watch);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{channel, Receiver};

    const LIMIT: Duration = Duration::from_millis(200);
    const LONG: Duration = Duration::from_secs(30);

    fn watch(limit: Duration) -> (SaveWatch, Receiver<SaveEvent>) {
        let (tx, rx) = channel();
        (SaveWatch::new(limit, move |event| { let _ = tx.send(event); }), rx)
    }

    /// The saving thread stands in a call; the reports come all the same, name the step it is
    /// in, repeat, and one line follows when it ends.
    #[test]
    fn a_blocked_save_is_reported_until_it_ends() {
        let (watch, events) = watch(LIMIT);
        let (release, blocked) = channel::<()>();
        let saving = std::thread::spawn(move || {
            let save = watch.begin(10, 26, "blocks and state");
            save.step("RocksDB table StoragesHistory");
            blocked.recv().unwrap();
            save.committed();
        });
        let mut before = Duration::ZERO;
        for _ in 0..3 {
            let SaveEvent::Running { first, last, running, step } = events.recv_timeout(LONG).unwrap()
            else {
                panic!("the save has not ended")
            };
            assert_eq!((first, last, step), (10, 26, "RocksDB table StoragesHistory"));
            assert!(running >= before + LIMIT, "{running:?} after {before:?}");
            before = running;
        }
        release.send(()).unwrap();
        saving.join().unwrap();
        // A report may have been due at the same moment; the end comes once.
        let ends: Vec<_> = std::iter::from_fn(|| events.recv_timeout(3 * LIMIT).ok())
            .filter(|event| matches!(event, SaveEvent::Ended { .. }))
            .collect();
        assert!(
            matches!(ends[..], [SaveEvent::Ended { first: 10, last: 26, took, committed: true }] if took >= before),
            "{ends:?}"
        );
    }

    /// Saves shorter than the limit say nothing, however many follow each other, and the
    /// reporting thread is gone once they are over.
    #[test]
    fn normal_saves_are_silent() {
        let limit = Duration::from_secs(2);
        let (watch, events) = watch(limit);
        let start = Instant::now();
        let mut block = 0;
        while start.elapsed() < limit + limit / 2 {
            block += 1;
            let save = watch.begin(block, block, "blocks and state");
            std::thread::sleep(Duration::from_millis(5));
            save.committed();
        }
        std::thread::sleep(limit + limit / 2);
        assert_eq!(events.try_recv().ok(), None);
        assert!(!watch.0.state.lock().reporting, "no thread is left without a save");
        // The next save starts it again.
        let save = watch.begin(block, block, "blocks and state");
        assert!(watch.0.state.lock().reporting);
        drop(save);
    }

    /// A save that ends without a commit (an error, a panic) says so if it was reported.
    #[test]
    fn a_reported_save_that_fails_ends_as_not_committed() {
        let (watch, events) = watch(LIMIT);
        let save = watch.begin(5, 5, "blocks and state");
        assert!(matches!(events.recv_timeout(LONG).unwrap(), SaveEvent::Running { .. }));
        drop(save);
        let end = std::iter::from_fn(|| events.recv_timeout(LONG).ok())
            .find(|event| matches!(event, SaveEvent::Ended { .. }));
        assert!(matches!(end, Some(SaveEvent::Ended { committed: false, .. })), "{end:?}");
    }
}
