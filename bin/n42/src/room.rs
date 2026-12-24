// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The execution layer's free-space guard (`--room`, [`n42_disk_room`]).
//!
//! With too little room the validator ends first: it reads this layer's last
//! look over the engine port (`n42Engine_diskRoom`) and signs nothing more. The
//! layer then waits until nobody has called for [`QUIET`], [`WAIT_LIMIT`] at
//! most, and ends by its normal shutdown.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use n42_disk_room::{Guard, Room, LOOK_EVERY};
use tokio::sync::Notify;
use tracing::error;

/// How long no validator may have called before the layer ends; a validator
/// polls every 50 ms.
const QUIET: Duration = Duration::from_secs(15);

/// How long the layer waits for its validators at most.
const WAIT_LIMIT: Duration = Duration::from_secs(60);

/// What the guard shares with the engine port and with `main`.
#[derive(Debug, Default)]
pub struct LayerRoom {
    state: Mutex<State>,
    end: Notify,
}

#[derive(Debug, Default)]
struct State {
    last: Option<Room>,
    called: Option<Instant>,
    ended: Option<String>,
}

impl LayerRoom {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Notes a call of a validator.
    pub fn called(&self) {
        self.state().called = Some(Instant::now());
    }

    /// The last look, for the validator.
    pub fn last(&self) -> Option<Room> {
        self.state().last.clone()
    }

    /// Waits until the node has to end.
    pub async fn ends(&self) {
        self.end.notified().await;
    }

    /// The last line of a node that ended for lack of room.
    pub fn ended(&self) -> Option<String> {
        self.state().ended.clone()
    }

    /// Looks until there is too little room, hands `reason` the last line, and
    /// waits until the validators are gone.
    fn run(&self, mut guard: Guard, reason: impl FnOnce(&str), every: Duration, quiet: Duration, limit: Duration) {
        let little = loop {
            let room = guard.look();
            self.state().last.clone_from(&room);
            match room {
                Some(room) if room.is_too_little() => break room,
                _ => std::thread::sleep(every),
            }
        };
        let line = little.last_line();
        reason(&line);
        let since = Instant::now();
        while since.elapsed() < limit && self.state().called.unwrap_or(since).max(since).elapsed() < quiet {
            std::thread::sleep(every.min(Duration::from_secs(1)));
        }
        self.state().ended = Some(line);
        self.end.notify_one();
    }
}

#[cfg(test)]
impl LayerRoom {
    pub(crate) fn seen(room: Room) -> Self {
        Self { state: Mutex::new(State { last: Some(room), ..State::default() }), end: Notify::new() }
    }
    pub(crate) fn forget_calls(&self) {
        self.state().called = None;
    }
    pub(crate) fn was_called(&self) -> bool {
        self.state().called.is_some()
    }
}

/// Starts looking, on a thread of its own. The reason is on the disk, in
/// `datadir`, and in the log before anything ends.
pub fn spawn(guard: Guard, datadir: PathBuf, shared: &Arc<LayerRoom>) -> std::io::Result<()> {
    let room = Arc::clone(shared);
    let reason = move |line: &str| {
        n42_disk_room::write_reason(&datadir, line);
        let line = line.to_owned();
        std::thread::spawn(move || error!(target: "n42.room", "{line}"));
    };
    std::thread::Builder::new()
        .name("room".to_owned())
        .spawn(move || {
            room.run(guard, reason, LOOK_EVERY, QUIET, WAIT_LIMIT);
            // The normal shutdown ends the process long before this, unless
            // something holds it: an output nobody reads, for one.
            std::thread::sleep(WAIT_LIMIT);
            n42_disk_room::end(&room.ended().unwrap_or_default());
        })?;
    Ok(())
}

/// The directories an `n42 node` can't do without; its debug log is none.
pub fn places(
    datadir: &reth_node_core::dirs::ChainPath<reth_node_core::dirs::DataDirPath>,
) -> Vec<PathBuf> {
    vec![
        datadir.data_dir().to_path_buf(),
        datadir.db(),
        datadir.static_files(),
        datadir.rocksdb(),
        datadir.data_dir().join("qmdb"),
    ]
}

#[cfg(test)]
#[path = "room_tests.rs"]
mod tests;
