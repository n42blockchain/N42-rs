use crate::{
    compression::Compression, ColumnResult, NippyJar, NippyJarChecker, NippyJarError,
    NippyJarHeader,
};
use std::{
    fs::{File, OpenOptions},
    io::{BufWriter, Read, Seek, SeekFrom, Write},
    path::Path,
};

/// Size of one offset in bytes.
pub(crate) const OFFSET_SIZE_BYTES: u8 = 8;

/// N42: `N42_NIPPY_OFFSETS_BULK=1` (or `on`/`true`; default off), read once: a commit writes the
/// pending offsets in 1 MiB writes instead of one 8-byte write each (same bytes, same sync).
fn n42_offsets_bulk() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        let on = std::env::var("N42_NIPPY_OFFSETS_BULK")
            .is_ok_and(|v| matches!(v.trim(), "1" | "on" | "true"));
        tracing::info!(target: "nippy-jar", offsets_bulk = on, "N42_NIPPY_OFFSETS_BULK");
        on
    })
}

/// N42: the alignment of a direct write's file offset, length and memory
/// ([`NippyJarWriter::append_encoded_rows_direct`]): the page size, which every
/// Linux file system that supports `O_DIRECT` accepts.
pub const DIRECT_ALIGN: usize = 4096;

/// N42: the data file's `O_DIRECT` descriptor, opened on first use.
#[derive(Debug, Default)]
enum DirectFile {
    /// Not asked for yet.
    #[default]
    Unopened,
    /// Open for direct writes.
    Open(File),
    /// The file system refused it (no `O_DIRECT`): every later call falls back.
    Unavailable,
}

/// Writer of [`NippyJar`]. Handles table data and offsets only.
///
/// Table data is written directly to disk, while offsets and configuration need to be flushed by
/// calling `commit()`.
///
/// ## Offset file layout
/// The first byte is the size of a single offset in bytes, `m`.
/// Then, the file contains `n` entries, each with a size of `m`. Each entry represents an offset,
/// except for the last entry, which represents both the total size of the data file, as well as the
/// next offset to write new data to.
///
/// ## Data file layout
/// The data file is represented just as a sequence of bytes of data without any delimiters
#[derive(Debug)]
pub struct NippyJarWriter<H: NippyJarHeader = ()> {
    /// Associated [`NippyJar`], containing all necessary configurations for data
    /// handling.
    jar: NippyJar<H>,
    /// File handle to where the data is stored.
    data_file: BufWriter<File>,
    /// File handle to where the offsets are stored.
    offsets_file: BufWriter<File>,
    /// Temporary buffer to reuse when compressing data.
    tmp_buf: Vec<u8>,
    /// Used to find the maximum uncompressed size of a row in a jar.
    uncompressed_row_size: usize,
    /// Partial offset list which hasn't been flushed to disk.
    offsets: Vec<u64>,
    /// Column where writer is going to write next.
    column: usize,
    /// Whether the writer has changed data that needs to be committed.
    dirty: bool,
    pending_truncation: Option<PendingTruncation>,
    /// N42: the data file opened a second time with `O_DIRECT`
    /// ([`Self::append_encoded_rows_direct`]).
    direct: DirectFile,
}

#[derive(Debug, Clone, Copy)]
struct PendingTruncation {
    offsets_len: u64,
    data_len: u64,
}

impl<H: NippyJarHeader> NippyJarWriter<H> {
    /// Creates a [`NippyJarWriter`] from [`NippyJar`].
    ///
    /// It will **always** attempt to heal any inconsistent state when called.
    pub fn new(jar: NippyJar<H>) -> Result<Self, NippyJarError> {
        let (data_file, offsets_file, is_created) =
            Self::create_or_open_files(jar.data_path(), &jar.offsets_path())?;

        let (jar, data_file, offsets_file) = if is_created {
            // Makes sure we don't have dangling data and offset files when we just created the file
            jar.freeze_config()?;

            (jar, BufWriter::new(data_file), BufWriter::new(offsets_file))
        } else {
            // If we are opening a previously created jar, we need to check its consistency, and
            // make changes if necessary.
            let mut checker = NippyJarChecker::new(jar);
            checker.ensure_consistency()?;

            let NippyJarChecker { jar, data_file, offsets_file } = checker;

            // Calling ensure_consistency, will fill data_file and offsets_file
            (jar, data_file.expect("qed"), offsets_file.expect("qed"))
        };

        let mut writer = Self {
            jar,
            data_file,
            offsets_file,
            tmp_buf: Vec::with_capacity(1_000_000),
            uncompressed_row_size: 0,
            offsets: Vec::with_capacity(1_000_000),
            column: 0,
            dirty: false,
            pending_truncation: None,
            direct: DirectFile::Unopened,
        };

        if !is_created {
            // Commit any potential heals done above.
            writer.commit()?;
        }

        Ok(writer)
    }

    /// Returns a reference to `H` of [`NippyJar`]
    pub const fn user_header(&self) -> &H {
        &self.jar.user_header
    }

    /// Returns a mutable reference to `H` of [`NippyJar`].
    ///
    /// Since there's no way of knowing if `H` has been actually changed, this sets `self.dirty` to
    /// true.
    pub const fn user_header_mut(&mut self) -> &mut H {
        self.dirty = true;
        &mut self.jar.user_header
    }

    /// Returns whether there are changes that need to be committed.
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Sets writer as dirty.
    pub const fn set_dirty(&mut self) {
        self.dirty = true
    }

    /// Gets total writer rows in jar.
    pub const fn rows(&self) -> usize {
        self.jar.rows()
    }

    /// Consumes the writer and returns the associated [`NippyJar`].
    pub fn into_jar(self) -> NippyJar<H> {
        self.jar
    }

    fn create_or_open_files(
        data: &Path,
        offsets: &Path,
    ) -> Result<(File, File, bool), NippyJarError> {
        let is_created = !data.exists() || !offsets.exists();

        if !data.exists() {
            // File::create is write-only (no reading possible)
            File::create(data)?;
        }

        let mut data_file = OpenOptions::new().read(true).write(true).open(data)?;
        data_file.seek(SeekFrom::End(0))?;

        if !offsets.exists() {
            // File::create is write-only (no reading possible)
            File::create(offsets)?;
        }

        let mut offsets_file = OpenOptions::new().read(true).write(true).open(offsets)?;
        if is_created {
            let mut buf = Vec::with_capacity(1 + OFFSET_SIZE_BYTES as usize);

            // First byte of the offset file is the size of one offset in bytes
            buf.write_all(&[OFFSET_SIZE_BYTES])?;

            // The last offset should always represent the data file len, which is 0 on
            // creation.
            buf.write_all(&[0; OFFSET_SIZE_BYTES as usize])?;

            offsets_file.write_all(&buf)?;
            offsets_file.seek(SeekFrom::End(0))?;
        }

        Ok((data_file, offsets_file, is_created))
    }

    /// Appends rows to data file.  `fn commit()` should be called to flush offsets and config to
    /// disk.
    ///
    /// `column_values_per_row`: A vector where each element is a column's values in sequence,
    /// corresponding to each row. The vector's length equals the number of columns.
    pub fn append_rows(
        &mut self,
        column_values_per_row: Vec<impl IntoIterator<Item = ColumnResult<impl AsRef<[u8]>>>>,
        num_rows: u64,
    ) -> Result<(), NippyJarError> {
        let mut column_iterators = column_values_per_row
            .into_iter()
            .map(|v| v.into_iter())
            .collect::<Vec<_>>()
            .into_iter();

        for _ in 0..num_rows {
            let mut iterators = Vec::with_capacity(self.jar.columns);

            for mut column_iter in column_iterators {
                self.append_column(column_iter.next())?;

                iterators.push(column_iter);
            }

            column_iterators = iterators.into_iter();
        }

        Ok(())
    }

    /// Appends a column to data file. `fn commit()` should be called to flush offsets and config to
    /// disk.
    pub fn append_column(
        &mut self,
        column: Option<ColumnResult<impl AsRef<[u8]>>>,
    ) -> Result<(), NippyJarError> {
        self.apply_pending_truncation()?;
        self.dirty = true;

        match column {
            Some(Ok(value)) => {
                if self.offsets.is_empty() {
                    // Represents the offset of the soon to be appended data column
                    self.offsets.push(self.data_file.stream_position()?);
                }

                let written = self.write_column(value.as_ref())?;

                // Last offset represents the size of the data file if no more data is to be
                // appended. Otherwise, represents the offset of the next data item.
                self.offsets.push(self.offsets.last().expect("qed") + written as u64);
            }
            None => {
                return Err(NippyJarError::UnexpectedMissingValue(
                    self.jar.rows as u64,
                    self.column as u64,
                ))
            }
            Some(Err(err)) => return Err(err.into()),
        }

        Ok(())
    }

    /// N42: appends `lens.len()` single-column rows whose bytes are already laid out back to back
    /// in `rows`, as one write to the data file.
    ///
    /// The data file, the offsets and the row count and maximum row size in the configuration end
    /// up exactly as after that many [`Self::append_column`] calls. Only valid for a jar with one
    /// column, no compressor, and no partially written row; anything else is an error and nothing
    /// is written. `fn commit()` should be called to flush offsets and config to disk.
    pub fn append_encoded_rows(&mut self, rows: &[u8], lens: &[u32]) -> Result<(), NippyJarError> {
        if self.jar.columns != 1 || self.jar.compressor.is_some() || self.column != 0 {
            return Err(NippyJarError::Internal(
                "append_encoded_rows needs a one-column jar without a compressor".into(),
            ))
        }
        let total: u64 = lens.iter().map(|len| u64::from(*len)).sum();
        if total != rows.len() as u64 {
            return Err(NippyJarError::Internal(
                "append_encoded_rows: row bytes do not match their lengths".into(),
            ))
        }
        if lens.is_empty() {
            return Ok(())
        }
        // A prune deferred by `prune_rows_deferred` (reth v2.11.0) must cut the files before any
        // row is appended, as `append_column` does; otherwise the rows land after the pruned
        // bytes and the offsets point past them.
        self.apply_pending_truncation()?;
        self.dirty = true;

        if self.offsets.is_empty() {
            // The offset of the first appended row.
            self.offsets.push(self.data_file.stream_position()?);
        }
        // A chunk larger than the BufWriter's capacity bypasses it: one write(2).
        self.data_file.write_all(rows)?;

        self.offsets.reserve(lens.len());
        let mut last = *self.offsets.last().expect("qed");
        let mut max = 0usize;
        for len in lens {
            last += u64::from(*len);
            self.offsets.push(last);
            max = max.max(*len as usize);
        }
        self.jar.max_row_size = self.jar.max_row_size.max(max);
        self.jar.rows += lens.len();
        Ok(())
    }

    /// N42: [`Self::append_encoded_rows`] with the page-aligned part of the
    /// rows written to the data file through an `O_DIRECT` descriptor, which
    /// takes them from `buf` to the device without the page cache (no page
    /// allocated, filled or reclaimed for them). The data file, the offsets and
    /// the configuration end up exactly as after [`Self::append_encoded_rows`]
    /// with the same rows; durability is unchanged (`commit`/`sync_all` sync the
    /// file as before).
    ///
    /// `buf` starts on a [`DIRECT_ALIGN`] boundary and holds the rows at
    /// `buf[lead..lead + sum(lens)]`, where `lead` is the data file's current
    /// length modulo [`DIRECT_ALIGN`]. The first `lead` bytes are overwritten
    /// with the file's own bytes before the rows (read back), so the direct
    /// write starts on the page boundary below the end of the file and rewrites
    /// those bytes unchanged; the tail past the last whole page goes through
    /// the ordinary descriptor.
    ///
    /// Returns `Ok(false)` having written nothing when the direct write does not
    /// apply -- `lead` is not the file's length modulo [`DIRECT_ALIGN`], `buf`
    /// is misaligned or short, or the file system refuses `O_DIRECT` (then for
    /// every later call too) -- and the caller appends the rows the ordinary
    /// way. Errors as [`Self::append_encoded_rows`]; an I/O error part way
    /// leaves bytes past the configured rows, which the next open heals away.
    pub fn append_encoded_rows_direct(
        &mut self,
        buf: &mut [u8],
        lead: usize,
        lens: &[u32],
    ) -> Result<bool, NippyJarError> {
        if self.jar.columns != 1 || self.jar.compressor.is_some() || self.column != 0 {
            return Err(NippyJarError::Internal(
                "append_encoded_rows_direct needs a one-column jar without a compressor".into(),
            ))
        }
        let total: usize = lens.iter().map(|len| *len as usize).sum();
        let end = lead + total;
        if lens.is_empty() ||
            lead >= DIRECT_ALIGN ||
            buf.len() < end ||
            !(buf.as_ptr() as usize).is_multiple_of(DIRECT_ALIGN)
        {
            return Ok(false)
        }
        self.apply_pending_truncation()?;
        let n42_t0 = std::time::Instant::now();
        // Everything buffered reaches the file first, so its length is the position.
        self.data_file.flush()?;
        let position = self.data_file.stream_position()?;
        if position % DIRECT_ALIGN as u64 != lead as u64 {
            return Ok(false)
        }
        if !self.open_direct_file() {
            return Ok(false)
        }
        let start = position - lead as u64;
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            let DirectFile::Open(direct) = &self.direct else { return Ok(false) };
            let n42_t1 = std::time::Instant::now();
            if lead > 0 {
                self.data_file.get_ref().read_exact_at(&mut buf[..lead], start)?;
            }
            let n42_t2 = std::time::Instant::now();
            let whole = end - end % DIRECT_ALIGN;
            let mut written = 0usize;
            let mut refused = false;
            while written < whole {
                match direct.write_at(&buf[written..whole], start + written as u64) {
                    Ok(0) => {
                        return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into())
                    }
                    Ok(n) => written += n,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                    // The file system takes no direct writes: nothing was written.
                    Err(err) if written == 0 && err.raw_os_error() == Some(EINVAL) => {
                        refused = true;
                        break
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            if refused {
                self.direct = DirectFile::Unavailable;
                return Ok(false)
            }
            let n42_t3 = std::time::Instant::now();
            if whole < end {
                self.data_file.get_ref().write_all_at(&buf[whole..end], start + whole as u64)?;
            }
            let n42_t4 = std::time::Instant::now();
            direct_times::add(&direct_times::FLUSH_NS, n42_t1 - n42_t0);
            direct_times::add(&direct_times::LEAD_READ_NS, n42_t2 - n42_t1);
            direct_times::add(&direct_times::WRITE_NS, n42_t3 - n42_t2);
            direct_times::add(&direct_times::TAIL_NS, n42_t4 - n42_t3);
            direct_times::WRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        #[cfg(not(unix))]
        {
            let _ = start;
            return Ok(false)
        }
        self.data_file.seek(SeekFrom::Start(position + total as u64))?;
        self.dirty = true;
        if self.offsets.is_empty() {
            self.offsets.push(position);
        }
        self.offsets.reserve(lens.len());
        let mut last = *self.offsets.last().expect("qed");
        let mut max = 0usize;
        for len in lens {
            last += u64::from(*len);
            self.offsets.push(last);
            max = max.max(*len as usize);
        }
        self.jar.max_row_size = self.jar.max_row_size.max(max);
        self.jar.rows += lens.len();
        Ok(true)
    }

    /// N42: opens the data file's `O_DIRECT` descriptor on first use; whether
    /// it is open (`false` when the file system refuses it, or off Linux).
    fn open_direct_file(&mut self) -> bool {
        if matches!(self.direct, DirectFile::Unopened) {
            self.direct = open_direct(self.jar.data_path()).map_or(DirectFile::Unavailable, DirectFile::Open);
        }
        matches!(self.direct, DirectFile::Open(_))
    }

    /// Writes column to data file. If it's the last column of the row, call `finalize_row()`
    fn write_column(&mut self, value: &[u8]) -> Result<usize, NippyJarError> {
        self.uncompressed_row_size += value.len();
        let len = if let Some(compression) = &self.jar.compressor {
            let before = self.tmp_buf.len();
            let len = compression.compress_to(value, &mut self.tmp_buf)?;
            self.data_file.write_all(&self.tmp_buf[before..before + len])?;
            len
        } else {
            self.data_file.write_all(value)?;
            value.len()
        };

        self.column += 1;

        if self.jar.columns == self.column {
            self.finalize_row();
        }

        Ok(len)
    }

    /// Prunes rows from data and offsets file and updates its configuration on disk
    pub fn prune_rows(&mut self, num_rows: usize) -> Result<(), NippyJarError> {
        self.prune_rows_deferred(num_rows)?;
        self.apply_pending_truncation()?;
        Ok(())
    }

    /// Prunes rows like [`Self::prune_rows`], but leaves the committed rows' bytes on disk until
    /// [`Self::apply_pending_truncation`].
    pub fn prune_rows_deferred(&mut self, num_rows: usize) -> Result<(), NippyJarError> {
        self.apply_pending_truncation()?;
        self.dirty = true;

        self.offsets_file.flush()?;
        self.data_file.flush()?;

        // Each column of a row is one offset
        let num_offsets = num_rows * self.jar.columns;

        // Calculate the number of offsets to prune from in-memory list
        let offsets_prune_count = num_offsets.min(self.offsets.len().saturating_sub(1)); // last element is the expected size of the data file
        let remaining_to_prune = num_offsets.saturating_sub(offsets_prune_count);

        // Prune in-memory offsets if needed
        if offsets_prune_count > 0 {
            // Determine new length based on the offset to prune up to
            let new_len = self.offsets[(self.offsets.len() - 1) - offsets_prune_count]; // last element is the expected size of the data file
            self.offsets.truncate(self.offsets.len() - offsets_prune_count);

            // Truncate the data file to the new length
            self.data_file.get_mut().set_len(new_len)?;
        }

        // Prune from on-disk offset list if there are still rows left to prune
        if remaining_to_prune > 0 {
            // Get the current length of the on-disk offset file
            let length = self.offsets_file.get_ref().metadata()?.len();

            // Handle non-empty offset file
            if length > 1 {
                // first byte is reserved for `bytes_per_offset`, which is 8 initially.
                let num_offsets = (length - 1) / OFFSET_SIZE_BYTES as u64;

                if remaining_to_prune as u64 > num_offsets {
                    return Err(NippyJarError::InvalidPruning(
                        num_offsets,
                        remaining_to_prune as u64,
                    ))
                }

                let new_num_offsets = num_offsets.saturating_sub(remaining_to_prune as u64);

                // If all rows are to be pruned
                if new_num_offsets <= 1 {
                    // <= 1 because the one offset would actually be the expected file data size
                    //
                    // When no rows remain, keep the offset size byte and the final offset (data
                    // file size = 0). This maintains the same structure as when
                    // a file is initially created.
                    // See `NippyJarWriter::create_or_open_files` for the initial file format.
                    self.pending_truncation = Some(PendingTruncation {
                        offsets_len: 1 + OFFSET_SIZE_BYTES as u64,
                        data_len: 0,
                    });
                } else {
                    // Calculate the new length for the on-disk offset list
                    let new_len = 1 + new_num_offsets * OFFSET_SIZE_BYTES as u64;
                    // Seek to the position of the last offset
                    self.offsets_file
                        .seek(SeekFrom::Start(new_len.saturating_sub(OFFSET_SIZE_BYTES as u64)))?;
                    // Read the last offset value
                    let mut last_offset = [0u8; OFFSET_SIZE_BYTES as usize];
                    self.offsets_file.get_ref().read_exact(&mut last_offset)?;
                    let last_offset = u64::from_le_bytes(last_offset);

                    // Update the lengths of both the offsets and data files
                    self.pending_truncation =
                        Some(PendingTruncation { offsets_len: new_len, data_len: last_offset });
                }
            } else {
                return Err(NippyJarError::InvalidPruning(0, remaining_to_prune as u64))
            }
        }

        if remaining_to_prune > 0 {
            // Every uncommitted row was pruned, so the remaining in-memory offset (the previous
            // data file end) is stale: the on-disk prune shrank the data file below it.
            self.offsets.clear();
        } else {
            // The config written below counts the uncommitted rows that were not pruned, so their
            // offsets must be on disk too. If we crash before the config is written, the offsets
            // file is longer than the config expects and the checker heals it as an interrupted
            // append.
            self.commit_offsets_inner()?;
        }

        self.offsets_file.get_ref().sync_all()?;
        self.data_file.get_ref().sync_all()?;

        self.offsets_file.seek(SeekFrom::End(0))?;
        self.data_file.seek(SeekFrom::End(0))?;

        self.jar.rows = self.jar.rows.saturating_sub(num_rows);
        if self.jar.rows == 0 {
            self.jar.max_row_size = 0;
        }
        self.jar.freeze_config()?;

        Ok(())
    }

    /// Truncates the files to the rows kept by [`Self::prune_rows_deferred`].
    ///
    /// Returns `false` if no truncation was pending.
    pub fn apply_pending_truncation(&mut self) -> Result<bool, NippyJarError> {
        let Some(PendingTruncation { offsets_len, data_len }) = self.pending_truncation else {
            return Ok(false)
        };

        self.offsets_file.get_mut().set_len(offsets_len)?;
        self.data_file.get_mut().set_len(data_len)?;

        self.offsets_file.get_ref().sync_all()?;
        self.data_file.get_ref().sync_all()?;

        self.offsets_file.seek(SeekFrom::End(0))?;
        self.data_file.seek(SeekFrom::End(0))?;
        self.pending_truncation = None;

        Ok(true)
    }

    /// Updates [`NippyJar`] with the new row count and maximum uncompressed row size, while
    /// resetting internal fields.
    fn finalize_row(&mut self) {
        self.jar.max_row_size = self.jar.max_row_size.max(self.uncompressed_row_size);
        self.jar.rows += 1;

        self.tmp_buf.clear();
        self.uncompressed_row_size = 0;
        self.column = 0;
    }

    /// Commits configuration and offsets to disk. It drains the internal offset list.
    pub fn commit(&mut self) -> Result<(), NippyJarError> {
        self.sync_all()?;
        self.finalize()?;
        Ok(())
    }

    /// N42: [`Self::commit`] with `N42_NIPPY_OFFSETS_BULK` given (tests compare both paths).
    #[cfg(test)]
    pub(crate) fn n42_commit_with(&mut self, bulk: bool) -> Result<(), NippyJarError> {
        self.data_file.flush()?;
        self.data_file.get_ref().sync_all()?;
        self.n42_commit_offsets_inner(bulk)?;
        self.offsets_file.get_ref().sync_all()?;
        self.finalize()
    }

    /// Syncs data and offsets to disk.
    ///
    /// This does NOT commit the configuration. Call [`Self::finalize`] after to write the
    /// configuration and mark the writer as clean.
    pub fn sync_all(&mut self) -> Result<(), NippyJarError> {
        self.data_file.flush()?;
        self.data_file.get_ref().sync_all()?;

        self.commit_offsets()?;
        Ok(())
    }

    /// Commits configuration to disk and marks the writer as clean.
    ///
    /// Must be called after [`Self::sync_all`] to complete the commit.
    pub fn finalize(&mut self) -> Result<(), NippyJarError> {
        // Flushes `max_row_size` and total `rows` to disk.
        self.jar.freeze_config()?;
        self.dirty = false;

        Ok(())
    }

    /// Commits changes to the data file and offsets without synchronizing all data to disk.
    ///
    /// This function flushes the buffered data to the data file and commits the offsets,
    /// but it does not guarantee that all data is synchronized to persistent storage.
    #[cfg(feature = "test-utils")]
    pub fn commit_without_sync_all(&mut self) -> Result<(), NippyJarError> {
        self.data_file.flush()?;

        self.commit_offsets_without_sync_all()?;

        // Flushes `max_row_size` and total `rows` to disk.
        self.jar.freeze_config()?;
        self.dirty = false;

        Ok(())
    }

    /// Flushes offsets to disk.
    pub(crate) fn commit_offsets(&mut self) -> Result<(), NippyJarError> {
        self.commit_offsets_inner()?;
        self.offsets_file.get_ref().sync_all()?;

        Ok(())
    }

    #[cfg(feature = "test-utils")]
    fn commit_offsets_without_sync_all(&mut self) -> Result<(), NippyJarError> {
        self.commit_offsets_inner()
    }

    /// Flushes offsets to disk.
    ///
    /// CAUTION: Does not call `sync_all` on the offsets file and requires a manual call to
    /// `self.offsets_file.get_ref().sync_all()`.
    fn commit_offsets_inner(&mut self) -> Result<(), NippyJarError> {
        self.n42_commit_offsets_inner(n42_offsets_bulk())
    }

    /// N42: [`Self::commit_offsets_inner`] with `N42_NIPPY_OFFSETS_BULK` given instead of read
    /// from the environment. With `bulk` the pending offsets go to the file as their
    /// little-endian bytes in 1 MiB writes instead of one 8-byte `write_all` each through the
    /// 8 KiB buffer (a 200k-row block is 200,000 offsets; a persistence batch of ~25 such blocks
    /// was ~4,600 `write(2)` calls inside the segment's `sync_all`). The bytes written, their
    /// order, the skipped first offset and the caller's `sync_all` are unchanged.
    pub(crate) fn n42_commit_offsets_inner(&mut self, bulk: bool) -> Result<(), NippyJarError> {
        // The last offset on disk can be the first offset of `self.offsets` given how
        // `append_column()` works alongside commit. So we need to skip it.
        let mut last_offset_ondisk = if self.offsets_file.get_ref().metadata()?.len() > 1 {
            self.offsets_file.seek(SeekFrom::End(-(OFFSET_SIZE_BYTES as i64)))?;
            let mut buf = [0u8; OFFSET_SIZE_BYTES as usize];
            self.offsets_file.get_ref().read_exact(&mut buf)?;
            Some(u64::from_le_bytes(buf))
        } else {
            None
        };

        self.offsets_file.seek(SeekFrom::End(0))?;

        if bulk {
            // As below: only the first pending offset can repeat the one on disk.
            let skip = match (last_offset_ondisk, self.offsets.first()) {
                (Some(on_disk), Some(first)) if on_disk == *first => 1,
                _ => 0,
            };
            // A piece larger than the buffer's capacity bypasses it: one `write(2)` each (the
            // buffer is empty after the seek above).
            const PIECE: usize = (1 << 20) / OFFSET_SIZE_BYTES as usize;
            let pending = &self.offsets[skip.min(self.offsets.len())..];
            let mut bytes = Vec::with_capacity(PIECE.min(pending.len()) * OFFSET_SIZE_BYTES as usize);
            for piece in pending.chunks(PIECE) {
                bytes.clear();
                for offset in piece {
                    bytes.extend_from_slice(&offset.to_le_bytes());
                }
                self.offsets_file.write_all(&bytes)?;
            }
            self.offsets.clear();
            self.offsets_file.flush()?;
            return Ok(());
        }

        // Appends new offsets to disk
        for offset in self.offsets.drain(..) {
            if let Some(last_offset_ondisk) = last_offset_ondisk.take() &&
                last_offset_ondisk == offset
            {
                continue
            }
            self.offsets_file.write_all(&offset.to_le_bytes())?;
        }
        self.offsets_file.flush()?;

        Ok(())
    }

    /// Returns the maximum row size for the associated [`NippyJar`].
    #[cfg(test)]
    pub const fn max_row_size(&self) -> usize {
        self.jar.max_row_size
    }

    /// Returns the column index of the current checker instance.
    #[cfg(test)]
    pub const fn column(&self) -> usize {
        self.column
    }

    /// Returns a reference to the offsets vector.
    #[cfg(test)]
    pub fn offsets(&self) -> &[u64] {
        &self.offsets
    }

    /// Returns a mutable reference to the offsets vector.
    #[cfg(test)]
    pub const fn offsets_mut(&mut self) -> &mut Vec<u64> {
        &mut self.offsets
    }

    /// Returns the path to the offsets file for the associated [`NippyJar`].
    #[cfg(test)]
    pub fn offsets_path(&self) -> std::path::PathBuf {
        self.jar.offsets_path()
    }

    /// Returns the path to the data file for the associated [`NippyJar`].
    #[cfg(test)]
    pub fn data_path(&self) -> &Path {
        self.jar.data_path()
    }

    /// N42: the data file's length, which is where the next row goes (anything buffered is
    /// written out first).
    pub fn data_position(&mut self) -> Result<u64, NippyJarError> {
        Ok(self.data_file.stream_position()?)
    }

    /// Returns a mutable reference to the buffered writer for the data file.
    #[cfg(any(test, feature = "test-utils"))]
    pub const fn data_file(&mut self) -> &mut BufWriter<File> {
        &mut self.data_file
    }

    /// Returns a reference to the associated [`NippyJar`] instance.
    #[cfg(any(test, feature = "test-utils"))]
    pub const fn jar(&self) -> &NippyJar<H> {
        &self.jar
    }
}

/// `EINVAL`, what a direct write on a file system without `O_DIRECT` support returns.
#[cfg(unix)]
const EINVAL: i32 = 22;

/// N42: `path` opened for writing with `O_DIRECT`, or `None`.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64", target_arch = "arm", target_arch = "riscv64")
))]
fn open_direct(path: &Path) -> Option<File> {
    use std::os::unix::fs::OpenOptionsExt;
    /// `O_DIRECT`: the `asm-generic` value (x86, x86_64, riscv64); `arm` and `aarch64` use their own.
    #[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
    const O_DIRECT: i32 = 0o200000;
    #[cfg(not(any(target_arch = "arm", target_arch = "aarch64")))]
    const O_DIRECT: i32 = 0o40000;
    OpenOptions::new().write(true).custom_flags(O_DIRECT).open(path).ok()
}

/// N42: no `O_DIRECT` here (not Linux, or an architecture whose flag value is not listed).
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64", target_arch = "arm", target_arch = "riscv64")
)))]
fn open_direct(_path: &Path) -> Option<File> {
    None
}

/// N42: running sums of the steps of [`NippyJarWriter::append_encoded_rows_direct`]
/// (nanoseconds; process-wide), for the offline step split of the
/// transactions write (`persist_equiv --tx-segment`). Read with [`direct_times::take`].
pub mod direct_times {
    use std::sync::atomic::{AtomicU64, Ordering};
    /// Flushing the buffered descriptor before the direct write.
    pub static FLUSH_NS: AtomicU64 = AtomicU64::new(0);
    /// Reading the partial last page back.
    pub static LEAD_READ_NS: AtomicU64 = AtomicU64::new(0);
    /// The `O_DIRECT` `write_at`s of the whole pages.
    pub static WRITE_NS: AtomicU64 = AtomicU64::new(0);
    /// The tail past the last whole page, through the page cache.
    pub static TAIL_NS: AtomicU64 = AtomicU64::new(0);
    /// Direct appends counted.
    pub static WRITES: AtomicU64 = AtomicU64::new(0);

    pub(crate) fn add(counter: &AtomicU64, took: std::time::Duration) {
        counter.fetch_add(took.as_nanos() as u64, Ordering::Relaxed);
    }

    /// `(flush, lead read, direct write, tail)` nanoseconds and the append count, reset.
    pub fn take() -> ([u64; 4], u64) {
        (
            [
                FLUSH_NS.swap(0, Ordering::Relaxed),
                LEAD_READ_NS.swap(0, Ordering::Relaxed),
                WRITE_NS.swap(0, Ordering::Relaxed),
                TAIL_NS.swap(0, Ordering::Relaxed),
            ],
            WRITES.swap(0, Ordering::Relaxed),
        )
    }
}
