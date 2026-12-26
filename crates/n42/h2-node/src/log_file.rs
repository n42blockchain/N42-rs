// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The validator's log file with a bounded size (`--log.file`).
//!
//! The file takes the place of standard output and standard error, so all that
//! the process says is in it: log lines, start-up lines, a panic. Nothing
//! stands between the two: a line is in the file once it is written, also when
//! the process ends the next moment.
//!
//! Once a second the size is looked at. A file that has reached the limit is
//! renamed to `<file>.<number>`, the number being the Unix second or the one
//! after the last, and a new one goes on: a name does not come again after the
//! renamed files were moved to another place. A
//! file that somebody else moved away is not touched again; a new one is
//! opened. The process holds a lock on the file it writes, so that no second
//! one renames it.
//!
//! Nothing is deleted unless the operator gives a number of files
//! (`--log.file.max-files`): a handover file is made from all logs of the
//! directory, from its first start on.

use std::{
    fs::{File, Metadata, OpenOptions},
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// The size in MiB at which a file is renamed, without a flag.
pub const MAX_MIB: u64 = 256;

/// The digits of a renamed file's number.
const DIGITS: usize = 10;

/// The log file's flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFlags {
    /// `--log.file`.
    pub path: PathBuf,
    /// `--log.file.max-size`, in bytes.
    pub max_bytes: u64,
    /// `--log.file.max-files`; without it all are kept.
    pub max_files: Option<usize>,
}

impl LogFlags {
    /// Reads the flags out of the command line, `None` without `--log.file`.
    pub fn read(args: &[String]) -> Result<Option<Self>, String> {
        let value = |flag: &str| -> Result<Option<&String>, String> {
            match args.iter().position(|arg| arg == flag) {
                Some(place) => args.get(place + 1).filter(|value| !value.starts_with("--")).map(Some).ok_or_else(|| format!("{flag} needs a value")),
                None => Ok(None),
            }
        };
        let number = |flag: &str| -> Result<Option<u64>, String> {
            let Some(given) = value(flag)? else { return Ok(None) };
            match given.parse() {
                Ok(number) if number > 0 => Ok(Some(number)),
                _ => Err(format!("{flag} needs a number above 0, not {given:?}")),
            }
        };
        let (size, files) = (number("--log.file.max-size")?, number("--log.file.max-files")?);
        let Some(path) = value("--log.file")? else {
            return match (size, files) {
                (None, None) => Ok(None),
                _ => Err("--log.file.max-size and --log.file.max-files need --log.file".to_owned()),
            };
        };
        Ok(Some(Self {
            path: path.into(),
            max_bytes: size.unwrap_or(MAX_MIB).saturating_mul(1 << 20),
            max_files: files.map(|files| usize::try_from(files).unwrap_or(usize::MAX)),
        }))
    }
}

/// The open log file; see the module's text.
#[derive(Debug)]
pub struct LogFile {
    flags: LogFlags,
    file: File,
    /// The descriptors that write to it.
    streams: Vec<i32>,
}

fn same(a: &Metadata, b: &Metadata) -> bool {
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

impl LogFile {
    /// Turns standard output and standard error to the file. Starts no thread.
    pub fn start(flags: LogFlags) -> io::Result<Self> {
        Self::open(flags, vec![libc::STDOUT_FILENO, libc::STDERR_FILENO])
    }

    fn open(flags: LogFlags, streams: Vec<i32>) -> io::Result<Self> {
        let file = Self::file(&flags.path)?;
        let log = Self { flags, file, streams };
        log.take_streams()?;
        Ok(log)
    }

    fn file(path: &Path) -> io::Result<File> {
        let wrong = |what: &str| io::Error::new(io::ErrorKind::InvalidInput, what.to_owned());
        // A link would be renamed, and not the file it leads to.
        if std::fs::symlink_metadata(path).is_ok_and(|here| !here.is_file()) {
            return Err(wrong("not a regular file"));
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(wrong("another process writes to it")),
            Err(std::fs::TryLockError::Error(err)) => return Err(err),
        }
        // The one that had it can have renamed it in between.
        if !std::fs::symlink_metadata(path).is_ok_and(|here| file.metadata().is_ok_and(|open| same(&here, &open))) {
            return Err(wrong("another process renamed it"));
        }
        Ok(file)
    }

    fn take_streams(&self) -> io::Result<()> {
        for stream in &self.streams {
            // SAFETY: both are open descriptors of this process, and `dup2`
            // replaces the second in one step.
            if unsafe { libc::dup2(self.file.as_raw_fd(), *stream) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// The renamed files with their numbers, lowest first.
    fn renamed(&self) -> io::Result<Vec<(u64, PathBuf)>> {
        let name = self.flags.path.file_name().unwrap_or_default().to_string_lossy().into_owned() + ".";
        let mut found = Vec::new();
        for entry in std::fs::read_dir(self.directory())? {
            let entry = entry?;
            let file_name = entry.file_name();
            let Some(number) = file_name.to_str().and_then(|full| full.strip_prefix(&name)) else { continue };
            // Only names this gives: `<file>.gz` or `<file>.1` are others'.
            if number.len() == DIGITS
                && number.bytes().all(|byte| byte.is_ascii_digit())
                && let Ok(number) = number.parse()
                && entry.file_type()?.is_file()
            {
                found.push((number, entry.path()));
            }
        }
        found.sort_unstable();
        Ok(found)
    }

    fn directory(&self) -> &Path {
        match self.flags.path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        }
    }

    /// One look: a full file is renamed, a missing one replaced. The renamed
    /// file's path, if there is one.
    fn look(&mut self) -> io::Result<Option<PathBuf>> {
        let open = self.file.metadata()?;
        let here = match std::fs::metadata(&self.flags.path) {
            Ok(here) => same(&here, &open),
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Err(err) => return Err(err),
        };
        let full = if here {
            if open.len() < self.flags.max_bytes {
                return Ok(None);
            }
            let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs());
            let number = self.renamed()?.last().map_or(now, |(last, _)| now.max(last + 1));
            let mut name = self.flags.path.clone().into_os_string();
            name.push(format!(".{number:0DIGITS$}"));
            let to = PathBuf::from(name);
            if number.checked_ilog10().is_some_and(|digits| digits as usize >= DIGITS) || to.symlink_metadata().is_ok() {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("no free name after {}", to.display())));
            }
            std::fs::rename(&self.flags.path, &to)?;
            Some(to)
        } else {
            None
        };
        // Until this is done the streams write to the file they had.
        self.file = Self::file(&self.flags.path)?;
        self.take_streams()?;
        if let Some(most) = self.flags.max_files {
            let renamed = self.renamed()?;
            for (_, old) in &renamed[..renamed.len().saturating_sub(most)] {
                std::fs::remove_file(old)?;
            }
        }
        Ok(full)
    }

    /// Looks at the size once a second from now on, in a thread of its own.
    pub fn watch(mut self) -> io::Result<()> {
        if let Some(most) = self.flags.max_files {
            tracing::warn!(target: "n42.h2.node", kept = most, "older log files are deleted: a handover file needs all logs from the first start on, so this member cannot move by one once the first is gone");
        }
        std::thread::Builder::new().name("log-file".to_owned()).spawn(move || {
            let mut failed = false;
            loop {
                std::thread::sleep(Duration::from_secs(1));
                match self.look() {
                    Ok(None) => failed = false,
                    Ok(Some(full)) => {
                        failed = false;
                        tracing::info!(target: "n42.h2.node", before = %full.display(), "the log goes on in a new file");
                    }
                    // Once, not every second: the lines still go to a file.
                    Err(err) if !failed => {
                        failed = true;
                        tracing::warn!(target: "n42.h2.node", file = %self.flags.path.display(), %err, "the log file cannot be renamed, opened or cleared; its size is not bounded meanwhile");
                    }
                    Err(_) => {}
                }
            }
        })?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "log_file_tests.rs"]
mod tests;
