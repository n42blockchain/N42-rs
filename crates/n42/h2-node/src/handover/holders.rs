// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Whether a process uses a directory: by its open files and its
//! arguments, never by a port. Files are compared by device and inode, so a
//! link, a rename or another mount namespace hides nothing.

use std::collections::HashSet;
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use n42_h2_consensus::dir_lock::DirLock;

use super::{io, HandoverError};

/// What a look at the processes showed, when none uses the directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unused {
    /// Processes of other users whose open files could not be read; their
    /// arguments name nothing of the directory.
    pub not_inspected: usize,
    /// Those of them that are programs of this chain by their name.
    pub nodes: Vec<String>,
}

type FileId = (u64, u64);

/// Refuses when a process has `dir`, or anything in it, open, works in it, or
/// names it in an argument (a member that is starting has nothing open yet).
/// This process and its parents may name it; they may not hold it open, but for
/// `held`, this process's own hold on it.
pub fn check_unused(dir: &Path, held: Option<&DirLock>) -> Result<Unused, HandoverError> {
    // SAFETY: geteuid only reads the caller's credentials and cannot fail.
    let me = unsafe { libc::geteuid() };
    let owner = std::fs::metadata(dir).map_err(io(dir))?.uid();
    if me != 0 && me != owner {
        return Err(HandoverError::NotOwner { dir: dir.to_owned(), owner });
    }
    let mut ids = HashSet::new();
    collect(dir, &mut ids)?;

    let proc = Path::new("/proc");
    let pids: Vec<u32> = std::fs::read_dir(proc)
        .map_err(io(proc))?
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    let own = own_line();
    if !pids.contains(&std::process::id()) {
        let source = std::io::Error::other("this process is not in it: the processes cannot be seen");
        return Err(HandoverError::Io { path: proc.to_owned(), source });
    }
    let held: Vec<String> = held.into_iter().flat_map(DirLock::descriptors).map(|fd| fd.to_string()).collect();
    let mut holders = Vec::new();
    let (mut not_inspected, mut nodes) = (0, Vec::new());
    for pid in pids {
        let home = proc.join(pid.to_string());
        let mut found = Vec::new();
        match std::fs::read_dir(home.join("fd")) {
            Ok(files) => {
                let mine = |name: &std::ffi::OsStr| pid == std::process::id() && held.iter().any(|fd| name == fd.as_str());
                let open = files.flatten().filter(|file| !mine(&file.file_name()) && is_one_of(&file.path(), &ids)).count();
                if open > 0 {
                    found.push(format!("{open} open files"));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                not_inspected += 1;
                if let Some(program) = node_program(&home) {
                    nodes.push(format!("pid {pid} ({program})"));
                }
            }
            // It has ended.
            Err(_) => continue,
        }
        if is_one_of(&home.join("cwd"), &ids) {
            found.push("works in it".to_owned());
        }
        if !own.contains(&pid) && names(&home, &ids) {
            found.push("names it in an argument".to_owned());
        }
        if !own.contains(&pid) && names_in_environment(&home, &ids) {
            found.push(format!("names it in {DATA_DIR_26}"));
        }
        if !found.is_empty() {
            let name = std::fs::read_to_string(home.join("comm")).unwrap_or_default();
            holders.push(format!("pid {pid} ({}): {}", name.trim(), found.join(", ")));
        }
    }
    if holders.is_empty() {
        Ok(Unused { not_inspected, nodes })
    } else {
        Err(HandoverError::InUse { dir: dir.to_owned(), holders: holders.join("; ") })
    }
}

/// `dir` and everything below it. Only names and inodes are read, no file is
/// opened: a secret key may lie here.
fn collect(dir: &Path, ids: &mut HashSet<FileId>) -> Result<(), HandoverError> {
    let meta = std::fs::metadata(dir).map_err(io(dir))?;
    ids.insert((meta.dev(), meta.ino()));
    for entry in std::fs::read_dir(dir).map_err(io(dir))? {
        let entry = entry.map_err(io(dir))?;
        let path = entry.path();
        let kind = entry.file_type().map_err(io(&path))?;
        if kind.is_dir() {
            collect(&path, ids)?;
        } else if let Ok(meta) = std::fs::metadata(&path) {
            // Through a link, too; one that leads nowhere is held by nobody.
            // Another directory or a device behind a link says nothing.
            if meta.is_file() {
                ids.insert((meta.dev(), meta.ino()));
            }
        }
    }
    Ok(())
}

fn is_one_of(path: &Path, ids: &HashSet<FileId>) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| ids.contains(&(meta.dev(), meta.ino())))
}

/// Whether an argument of the process, or the part after its `=`, is a path to
/// one of `ids`, as that process sees it.
fn names(home: &Path, ids: &HashSet<FileId>) -> bool {
    let Ok(line) = std::fs::read(home.join("cmdline")) else { return false };
    line.split(|byte| *byte == 0).filter(|arg| !arg.is_empty() && arg.len() <= 4096).any(|arg| {
        let value = arg.iter().position(|byte| *byte == b'=').map(|at| &arg[at + 1..]);
        [Some(arg), value].into_iter().flatten().filter(|text| !text.is_empty()).any(|text| {
            let path = PathBuf::from(std::ffi::OsString::from_vec(text.to_vec()));
            if let Some(own) = of_the_process(home, &path) {
                return is_one_of(&own, ids);
            }
            match path.strip_prefix("/") {
                Ok(below) => is_one_of(&home.join("root").join(below), ids) || is_one_of(&path, ids),
                Err(_) => is_one_of(&home.join("cwd").join(&path), ids),
            }
        })
    })
}

/// The program of a process, where its name is one of this chain's clients or of
/// their validators.
fn node_program(home: &Path) -> Option<String> {
    let line = std::fs::read(home.join("cmdline")).ok()?;
    is_node_program(&line)
}

pub(super) fn is_node_program(line: &[u8]) -> Option<String> {
    let program = String::from_utf8_lossy(line.split(|byte| *byte == 0).next()?).into_owned();
    let name = program.rsplit('/').next()?.to_owned();
    (name.starts_with("n42") || name.starts_with("h2_validator")).then_some(name)
}

/// Where n42-26 has its data directory from. The records are in it, or in
/// `consensus` below it.
const DATA_DIR_26: &str = "N42_DATA_DIR";

/// Whether the process was started with [`DATA_DIR_26`] at one of `ids`.
fn names_in_environment(home: &Path, ids: &HashSet<FileId>) -> bool {
    let Ok(environment) = std::fs::read(home.join("environ")) else { return false };
    let mut values = environment.split(|byte| *byte == 0).filter_map(|entry| entry.strip_prefix(DATA_DIR_26.as_bytes())?.strip_prefix(b"="));
    values.any(|value| {
        let path = PathBuf::from(std::ffi::OsString::from_vec(value.to_vec()));
        // An absolute path replaces `cwd` here.
        let seen = home.join("cwd").join(&path);
        [&seen, &seen.join("consensus")].into_iter().any(|path| is_one_of(path, ids))
    })
}

/// Where a path leads that means the process which reads it, for the process of
/// `home`: its own descriptors, its own working directory. Looked up as it is
/// written, such a path would lead to those of this process.
fn of_the_process(home: &Path, path: &Path) -> Option<PathBuf> {
    for (name, own) in [("/dev/stdin", "fd/0"), ("/dev/stdout", "fd/1"), ("/dev/stderr", "fd/2"), ("/dev/fd", "fd"), ("/proc/self", ""), ("/proc/thread-self", "")] {
        if let Ok(below) = path.strip_prefix(name) {
            // By components, so that nothing below ends in a slash.
            return Some(home.join(own).components().chain(below.components()).collect());
        }
    }
    None
}

/// This process and its parents.
fn own_line() -> HashSet<u32> {
    let mut line = HashSet::new();
    let mut pid = std::process::id();
    while pid > 1 && line.insert(pid) {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        // The name in parentheses may hold spaces: count from its end.
        let parent = stat.rsplit_once(')').and_then(|(_, rest)| rest.split_whitespace().nth(1)?.parse().ok());
        pid = parent.unwrap_or(0);
    }
    line
}
