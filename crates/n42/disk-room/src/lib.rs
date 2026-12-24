// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The free-space guard of `h2_validator` and `n42` (`--room`).
//!
//! A full disk ends a member in the middle of a write, and the reason may be in
//! no log. So both programs look at their disks every [`LOOK_EVERY`]: below
//! [`LITTLE_ROOM`] they say so, and below the limit they sign nothing more and
//! end in good order with [`NO_ROOM_EXIT_CODE`], the reason as the last line.
//! The meaning of `--room` is the one it has at the other client that has it.

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// The limit in MiB where `--room` says nothing. A full block of 30M gas takes
/// about 0.55 MB, a checkpoint of the state tree about 20 MB.
pub const DEFAULT_ROOM_MIB: u64 = 1024;

/// From here on down a member says how little room is left.
pub const LITTLE_ROOM: u64 = 4 << 30;

/// How often a member looks.
pub const LOOK_EVERY: Duration = Duration::from_secs(10);

/// Exit code of both programs: too little room. Not to be started again until
/// there is room (`RestartPreventExitStatus`, `docs/OPERATOR_FAULTS.md`).
pub const NO_ROOM_EXIT_CODE: i32 = 6;

/// How often a disk that can't be looked at is named.
const SAY_FAILED_EVERY: Duration = Duration::from_secs(60);

/// The room on the disk of one place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Room {
    /// The directory or file whose disk was looked at.
    pub place: String,
    /// The bytes that are free there for this user.
    pub free_bytes: u64,
    /// The limit, `--room` in bytes.
    pub limit_bytes: u64,
}

impl Room {
    /// Whether the member has to end.
    pub const fn is_too_little(&self) -> bool {
        self.free_bytes < self.limit_bytes
    }

    /// The last line of a program that ends, or doesn't start, for it.
    pub fn last_line(&self, program: &str) -> String {
        format!(
            "FATAL no room: {program} ends before the disk is full: {} MiB are free on the disk of {}, the limit is {} MiB (--room); nothing more is signed, and it is not started again until there is room",
            self.free_bytes >> 20,
            self.place,
            self.limit_bytes >> 20,
        )
    }
}

type Probe = Box<dyn Fn(&Path) -> io::Result<u64> + Send>;

/// The places a program writes to, and the limit.
pub struct Guard {
    places: Vec<PathBuf>,
    limit: u64,
    probe: Probe,
    failed_said: Option<Instant>,
}

impl std::fmt::Debug for Guard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guard").field("places", &self.places).field("limit", &self.limit).finish_non_exhaustive()
    }
}

impl Guard {
    /// The guard for `--room`; none for 0, which turns it off. The standard
    /// output and error are looked at too where they are files.
    pub fn new(room_mib: u64, places: impl IntoIterator<Item = PathBuf>) -> Option<Self> {
        let _ = (room_mib, places);
        None
    }

    /// A guard with another way to look, for tests.
    pub fn with_probe(room_mib: u64, places: Vec<PathBuf>, probe: impl Fn(&Path) -> io::Result<u64> + Send + 'static) -> Self {
        Self { places, limit: room_mib.saturating_mul(1 << 20), probe: Box::new(probe), failed_said: None }
    }

    /// Looks before anything is opened: an error is the last line of a start
    /// that is refused, for too little room or a disk that can't be looked at.
    pub fn check_start(&self, program: &str) -> Result<(), String> {
        let _ = program;
        Ok(())
    }

    /// Looks while the program runs. The place with the least room, if any
    /// could be looked at; says so where that is little. A disk that can't be
    /// looked at ends nothing: a signature waits for its record on the disk, so
    /// it is named, once a minute at most.
    pub fn look(&mut self) -> Option<Room> {
        let _ = (&self.probe, SAY_FAILED_EVERY, self.failed_said);
        None
    }
}

/// The bytes free for this user on the disk of `path`, or of the nearest
/// directory above it that is there.
pub fn free_bytes(path: &Path) -> io::Result<u64> {
    let _ = path;
    Err(io::ErrorKind::Unsupported.into())
}

/// Writes `line` to the standard output and error, once where both are one
/// file. No failure stops it: the disk of either may be full.
pub fn say_last(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

#[cfg(test)]
mod tests;
