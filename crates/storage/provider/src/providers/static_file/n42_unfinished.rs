// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! N42: a kill (or a full disk) between the data file and the `.conf` of a new
//! static file leaves an empty data file that no start can load.

use reth_nippy_jar::CONFIG_FILE_EXTENSION;
use reth_static_file_types::{StaticFileMap, StaticFileSegment};
use std::{fs, io, path::Path};
use tracing::warn;

/// A fresh `.off` file: the size of an offset and the first offset.
const FRESH_OFFSETS_LEN: u64 = 9;

/// Renames the last data file of a segment to `<name>.aside`, with its `.off`,
/// if it has no `.conf` and no row; the next block makes it anew. Any other
/// file without a `.conf` stays and the start is refused: it may hold rows, and
/// upstream would pass over it and let the writer make it anew.
///
/// Files over blocks without a row are empty too. For change sets the `.csoff`
/// still tells of the blocks, and the file stays; for the other segments the
/// start goes on and `check_consistency` asks for the unwind.
///
/// Only for the process that holds the write lock of `dir`: to a reader such a
/// file may be the one the node is just making.
pub(super) fn set_unfinished_file_aside(dir: &Path) -> io::Result<()> {
    let mut segments = StaticFileMap::<Vec<_>>::default();
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        // The first writer makes it.
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    for entry in entries {
        let name = entry?.file_name();
        if let Some((segment, range)) = StaticFileSegment::parse_filename(&name.to_string_lossy()) {
            segments.entry(segment).or_default().push((range.start(), dir.join(name)));
        }
    }
    let len = |path: &Path| -> io::Result<u64> {
        Ok(if path.try_exists()? { fs::metadata(path)?.len() } else { 0 })
    };
    for files in segments.values_mut() {
        files.sort_unstable();
        let Some((_, data)) = files.last() else { continue };
        let mut unfinished = Vec::new();
        for (_, data) in files.iter() {
            if !data.with_extension(CONFIG_FILE_EXTENSION).try_exists()? {
                unfinished.push(data);
            }
        }
        let Some(first) = unfinished.first() else { continue };
        let offsets = data.with_extension("off");
        if unfinished != [data] ||
            len(data)? > 0 ||
            len(&offsets)? > FRESH_OFFSETS_LEN ||
            // Made only after the `.conf`: the file was finished once.
            len(&data.with_extension("csoff"))? > 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("static file {} has no .conf and is not a new, empty one", first.display()),
            ))
        }
        warn!(target: "providers::static_file", file = %data.display(), "Setting aside an empty static file without a .conf, left by a kill or a full disk");
        // The data file last: as long as it is there, the next start does this again.
        for path in [&offsets, data] {
            if !path.try_exists()? {
                continue
            }
            let mut aside = format!("{}.aside", path.display());
            while Path::new(&aside).try_exists()? {
                aside.push('+');
            }
            fs::rename(path, aside)?;
        }
    }
    Ok(())
}
