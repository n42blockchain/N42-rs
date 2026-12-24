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
/// file without a `.conf` stays, and loading it is refused as before.
///
/// Only for the process that holds the write lock of `dir`: to a reader such a
/// file may be the one the node is just making.
pub(super) fn set_unfinished_file_aside(dir: &Path) -> io::Result<()> {
    let mut segments = StaticFileMap::<Vec<_>>::default();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        if let Some((segment, range)) = StaticFileSegment::parse_filename(&name.to_string_lossy()) {
            segments.entry(segment).or_default().push((range.start(), dir.join(name)));
        }
    }
    let finished = |data: &Path| data.with_extension(CONFIG_FILE_EXTENSION).exists();
    for files in segments.values_mut() {
        files.sort_unstable();
        let Some(((_, data), before)) = files.split_last() else { continue };
        let offsets = data.with_extension("off");
        if finished(data) ||
            before.iter().any(|(_, data)| !finished(data)) ||
            fs::metadata(data)?.len() > 0 ||
            (offsets.exists() && fs::metadata(&offsets)?.len() > FRESH_OFFSETS_LEN)
        {
            continue
        }
        warn!(target: "providers::static_file", file = %data.display(), "Setting aside an empty static file without a .conf, left by a kill or a full disk");
        // The data file last: as long as it is there, the next start does this again.
        for path in [&offsets, data].into_iter().filter(|path| path.exists()) {
            let mut aside = format!("{}.aside", path.display());
            while Path::new(&aside).exists() {
                aside.push('+');
            }
            fs::rename(path, aside)?;
        }
    }
    Ok(())
}
