// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The free-space guard of `h2_validator` and `n42` (`--room`).
//!
//! A full disk ends a member in the middle of a write, and the reason may be in
//! no log. So both programs look at their disks every [`LOOK_EVERY`]: below
//! [`LITTLE_ROOM`] they say so, and below the limit they sign nothing more and
//! end in good order with [`NO_ROOM_EXIT_CODE`], the reason as the last line.
//! The meaning of `--room` is the one it has at the other client that has it.

use std::ffi::CString;
use std::io::{self, Write as _};
use std::mem::ManuallyDrop;
use std::os::unix::{ffi::OsStrExt as _, fs::MetadataExt as _, io::FromRawFd as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tracing::{error, warn};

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

/// How long an output may take for a line before the end.
const SAY_LIMIT: Duration = Duration::from_secs(2);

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

    /// The last line of a program that ends, or doesn't start, for it: the
    /// same words in all clients.
    pub fn last_line(&self) -> String {
        let (free, limit) = (self.free_bytes >> 20, self.limit_bytes >> 20);
        format!("STOPPED: disk space: {} has {free} MiB free, limit {limit} MiB; make room and start again, nothing else", self.place)
    }
}

type Probe = Box<dyn Fn(&Path) -> io::Result<u64> + Send>;

/// The places a program writes to, and the limit.
pub struct Guard {
    places: Vec<PathBuf>,
    limit: u64,
    probe: Probe,
    failed_said: Option<Instant>,
    /// Places that only get a warning, and when it was said last.
    told: (Vec<PathBuf>, Option<Instant>),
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
        let outputs = [1, 2].into_iter().filter_map(file_behind);
        (room_mib > 0).then(|| Self::with_probe(room_mib, places.into_iter().chain(outputs).collect(), free_bytes))
    }

    /// A guard with another way to look, for tests.
    pub fn with_probe(room_mib: u64, places: Vec<PathBuf>, probe: impl Fn(&Path) -> io::Result<u64> + Send + 'static) -> Self {
        Self { places, limit: room_mib.saturating_mul(1 << 20), probe: Box::new(probe), failed_said: None, told: (Vec::new(), None) }
    }

    /// `place` has only its lack of room told: it refuses no start, ends nothing
    /// and is in no reading. For files a member can do without.
    pub fn only_tell(mut self, place: Option<PathBuf>) -> Self {
        self.told.0.extend(place);
        self
    }

    /// The warning for those places, once a minute at most.
    fn tell(&mut self) -> Option<String> {
        if self.told.1.is_some_and(|said| said.elapsed() < SAY_FAILED_EVERY) {
            return None;
        }
        let line = self.told.0.iter().find_map(|place| {
            let found = match (self.probe)(place) {
                Ok(free) if free >= self.limit => return None,
                Ok(free) => format!("has {} MiB free", free >> 20),
                Err(err) => format!("can't be looked at: {err}"),
            };
            Some(format!("disk space: {} {found}; only the debug log is there, this member goes on", place.display()))
        })?;
        self.told.1 = Some(Instant::now());
        Some(line)
    }

    /// Looks before anything is opened: an error is the last line of a start
    /// that is refused, for too little room or a disk that can't be looked at.
    pub fn check_start(&mut self) -> Result<(), String> {
        if let Some(line) = self.tell() {
            say_last(&format!("WARN {line}"));
        }
        let (least, failed) = self.look_at_all();
        if let Some((place, err)) = failed {
            return Err(format!(
                "STOPPED: disk space: {} can't be looked at: {err}; make that work and start again, nothing else (--room 0 turns this off)",
                place.display()
            ));
        }
        match least {
            Some(room) if room.is_too_little() => Err(room.last_line()),
            _ => Ok(()),
        }
    }

    /// Looks while the program runs. The place with the least room, if any
    /// could be looked at; says so where that is little. A disk that can't be
    /// looked at ends nothing: a signature waits for its record on the disk, so
    /// it is named, once a minute at most.
    pub fn look(&mut self) -> Option<Room> {
        let (least, lines) = self.look_and_tell();
        if !lines.is_empty() {
            aside(move || {
                for (is_error, line) in lines {
                    if is_error {
                        error!(target: "n42.room", "{line}");
                    } else {
                        warn!(target: "n42.room", "{line}");
                    }
                }
            });
        }
        least
    }

    /// One look and all its lines, the errors marked and first: they go to the
    /// log together, so that none is left out behind another.
    fn look_and_tell(&mut self) -> (Option<Room>, Vec<(bool, String)>) {
        let (least, failed) = self.look_at_all();
        let failed = failed.map(|(place, err)| format!("can't look at how much room the disk of {} has: {err}; going on", place.display()));
        let mut lines = Vec::new();
        if let Some(line) = failed
            && self.failed_said.is_none_or(|said| said.elapsed() >= SAY_FAILED_EVERY)
        {
            self.failed_said = Some(Instant::now());
            lines.push((true, line));
        }
        if let Some(room) = least.as_ref().filter(|room| !room.is_too_little() && room.free_bytes < LITTLE_ROOM) {
            let (free, limit) = (room.free_bytes >> 20, room.limit_bytes >> 20);
            lines.push((true, format!("little room is left on the disk of {}: {free} MiB free; this member ends below {limit} MiB", room.place)));
        }
        lines.extend(self.tell().map(|line| (false, line)));
        (least, lines)
    }

    /// The place with the least room, and the first that can't be looked at.
    fn look_at_all(&self) -> (Option<Room>, Option<(&Path, io::Error)>) {
        let (mut least, mut failed) = (None::<Room>, None);
        for place in &self.places {
            match (self.probe)(place) {
                Ok(free) if least.as_ref().is_none_or(|room| free < room.free_bytes) => {
                    least = Some(Room { place: place.display().to_string(), free_bytes: free, limit_bytes: self.limit });
                }
                Ok(_) => {}
                Err(err) => failed = failed.or(Some((place.as_path(), err))),
            }
        }
        (least, failed)
    }
}

/// The path of the file that the open descriptor `fd` writes to, if it is one.
fn file_behind(fd: i32) -> Option<PathBuf> {
    let link = PathBuf::from(format!("/proc/self/fd/{fd}"));
    std::fs::metadata(&link).is_ok_and(|file| file.is_file()).then(|| std::fs::read_link(&link).unwrap_or(link))
}

/// The bytes free for this user on the disk of `path`, or of the nearest
/// directory above it that is there.
pub fn free_bytes(path: &Path) -> io::Result<u64> {
    let place = path.ancestors().find(|place| place.exists()).unwrap_or_else(|| Path::new("."));
    let name = CString::new(place.as_os_str().as_bytes())?;
    // SAFETY: `name` ends with a zero byte and lives over the call; `disk` is
    // plain numbers, for which all zeros are valid, and is written by it.
    let disk = unsafe {
        let mut disk: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(name.as_ptr(), &raw mut disk) != 0 {
            return Err(io::Error::last_os_error());
        }
        disk
    };
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)] // the widths differ between systems
    Ok((disk.f_bavail as u64).saturating_mul(disk.f_frsize as u64))
}

/// Writes `line` to the standard output and error, once where both are one
/// file. No failure stops it, for the disk of either may be full, and no lock,
/// which another thread may hold for good. A pipe nobody reads holds it for
/// [`SAY_LIMIT`] at most, and the other output has the line all the same.
pub fn say_last(line: &str) {
    let file = |fd: &str| std::fs::metadata(fd).ok().map(|file| (file.dev(), file.ino()));
    let one = file("/proc/self/fd/1") == file("/proc/self/fd/2");
    let (written, done) = std::sync::mpsc::channel::<()>();
    for fd in if one { 2..=2 } else { 1..=2 } {
        let (line, written) = (line.to_owned(), written.clone());
        let _ = std::thread::Builder::new().spawn(move || {
            write_to(fd, &line);
            drop(written);
        });
    }
    drop(written);
    // Ends when every writer has dropped its side.
    let _ = done.recv_timeout(SAY_LIMIT);
}

/// Gives a line to the log from a thread of its own, so that an output that
/// blocks doesn't hold the guard; left out while the one before still waits.
pub fn aside(log: impl FnOnce() + Send + 'static) {
    static WAITS: AtomicBool = AtomicBool::new(false);
    if !WAITS.swap(true, Ordering::SeqCst) {
        let thread = std::thread::Builder::new().spawn(move || {
            log();
            WAITS.store(false, Ordering::SeqCst);
        });
        if thread.is_err() {
            WAITS.store(false, Ordering::SeqCst);
        }
    }
}

/// The file in the data directory with the reason of the last such stop.
pub const REASON_FILE: &str = "stop_reason.txt";

/// Writes `line` and the time to [`REASON_FILE`] in `dir`, down to the disk.
/// For a reader only: no start asks for it. Where it can't be written the
/// stop goes on, and says so.
pub fn write_reason(dir: &Path, line: &str) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |now| now.as_secs());
    let write = || {
        let mut file = std::fs::File::create(dir.join(REASON_FILE))?;
        file.write_all(format!("{line}\nat {now} (unix seconds)\n").as_bytes())?;
        file.sync_all()?;
        std::fs::File::open(dir)?.sync_all()
    };
    if let Err(err) = write() {
        say_last(&format!("{REASON_FILE} can't be written in {}: {err}", dir.display()));
    }
}

/// Ends the process with `line` as its last one. Nothing runs at the exit: an
/// abort there would come after the line and take the exit code.
pub fn end(line: &str) -> ! {
    say_last(line);
    // SAFETY: a plain call without pointers.
    unsafe { libc::_exit(NO_ROOM_EXIT_CODE) }
}

fn write_to(fd: i32, line: &str) {
    // SAFETY: the file is never dropped, so the descriptor stays open; writing
    // to one that is closed is an error and nothing else.
    let mut file = ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
    let _ = file.write_all(format!("{line}\n").as_bytes());
}

#[cfg(test)]
mod tests;
