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
//! renamed to `<file>.<number>`, the number rising, and a new one goes on. Of
//! the renamed ones the latest are kept and older ones deleted. A file that
//! somebody else moved away is not touched again; a new one is opened.

use std::{
    fs::{File, Metadata, OpenOptions},
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
    time::Duration,
};

/// The size in MiB at which a file is renamed, without a flag.
pub const MAX_MIB: u64 = 256;
/// The renamed files that are kept, without a flag.
pub const MAX_FILES: usize = 20;

/// The log file's flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFlags {
    /// `--log.file`.
    pub path: PathBuf,
    /// `--log.file.max-size`, in bytes.
    pub max_bytes: u64,
    /// `--log.file.max-files`.
    pub max_files: usize,
}

impl LogFlags {
    /// Reads the flags out of the command line, `None` without `--log.file`.
    pub fn read(args: &[String]) -> Result<Option<Self>, String> {
        let value = |flag: &str| -> Result<Option<&String>, String> {
            match args.iter().position(|arg| arg == flag) {
                Some(place) => args.get(place + 1).map(Some).ok_or_else(|| format!("{flag} needs a value")),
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
            max_files: files.map_or(MAX_FILES, |files| usize::try_from(files).unwrap_or(usize::MAX)),
        }))
    }
}

/// The open log file; see the module's text.
#[derive(Debug)]
struct LogFile {
    flags: LogFlags,
    file: File,
    /// The descriptors that write to it.
    streams: Vec<i32>,
}

fn same(a: &Metadata, b: &Metadata) -> bool {
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

impl LogFile {
    fn open(flags: LogFlags, streams: Vec<i32>) -> io::Result<Self> {
        let file = Self::file(&flags.path)?;
        let log = Self { flags, file, streams };
        log.take_streams()?;
        Ok(log)
    }

    fn file(path: &Path) -> io::Result<File> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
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
            if number.len() >= 6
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
            let number = self.renamed()?.last().map_or(1, |(number, _)| number + 1);
            let mut name = self.flags.path.clone().into_os_string();
            name.push(format!(".{number:06}"));
            let to = PathBuf::from(name);
            std::fs::rename(&self.flags.path, &to)?;
            Some(to)
        } else {
            None
        };
        // Until this is done the streams write to the file they had.
        self.file = Self::file(&self.flags.path)?;
        self.take_streams()?;
        let renamed = self.renamed()?;
        for (_, old) in &renamed[..renamed.len().saturating_sub(self.flags.max_files)] {
            std::fs::remove_file(old)?;
        }
        Ok(full)
    }
}

/// Turns standard output and standard error to the file and looks at its size
/// from then on. Before any thread writes to them.
pub fn start(flags: LogFlags) -> io::Result<()> {
    let mut log = LogFile::open(flags, vec![libc::STDOUT_FILENO, libc::STDERR_FILENO])?;
    std::thread::Builder::new().name("log-file".to_owned()).spawn(move || {
        let mut failed = false;
        loop {
            std::thread::sleep(Duration::from_secs(1));
            match log.look() {
                Ok(None) => failed = false,
                Ok(Some(full)) => {
                    failed = false;
                    tracing::info!(target: "n42.h2.node", before = %full.display(), "the log goes on in a new file");
                }
                // Once, not every second: the lines still go to a file.
                Err(err) if !failed => {
                    failed = true;
                    tracing::warn!(target: "n42.h2.node", file = %log.flags.path.display(), %err, "the log file cannot be renamed, opened or cleared; its size is not bounded meanwhile");
                }
                Err(_) => {}
            }
        }
    })?;
    Ok(())
}

#[cfg(test)]
#[path = "log_file_tests.rs"]
mod tests;
