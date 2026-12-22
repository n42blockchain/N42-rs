// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! N42: the static-file segments' per-row write, off their single threads.
//!
//! Both switches cover the `Transactions`, `Receipts` and `AccountChangeSets`
//! segments (the three that are slow on a 200k-transfer block).
//!
//! Today's write (`write_transactions`) encodes every transaction into the
//! `Compact` row on the segment's task, one at a time, and appends it. Of the
//! 40 ms a 200k-transfer block costs in a five-block batch, 19 ms is the
//! encoding, 11 ms the per-row append and 10 ms the batch's `sync_all`
//! (`n42_sf_tests::bench_sf_transactions_{200k,batch}`). Two switches, both
//! default off, both leaving the files and their durability as they were:
//!
//! * `N42_SF_PARALLEL_ENCODE=1`: a block's rows are encoded in chunks on the
//!   pool the segment task runs on (the storage pool) and then appended in
//!   order. The bytes, offsets and header are those of the serial path.
//! * `N42_SF_EARLY_WRITEBACK=1`: after each block's rows are appended, the
//!   data file's dirty pages are handed to the device
//!   (`sync_file_range(SYNC_FILE_RANGE_WRITE)`, which does not wait), so the
//!   batch's `sync_all` waits only for the last block's tail instead of the
//!   whole batch. The `sync_all` itself is unchanged: what is durable when is
//!   what it was.
//! * `N42_SF_DROP_CACHE=1`: after a segment's commit (or `sync_all`) has synced
//!   its files, the data file's page-cache pages written since the last release
//!   are released (`posix_fadvise(POSIX_FADV_DONTNEED)`), all but its last
//!   `N42_SF_DROP_CACHE_KEEP_MB` (default 256) MB, which the readers of recent
//!   rows (the queue pruner's canonical path, a follower's body fetch) still
//!   find cached. Only the data file: the offsets file (`.off`) and the
//!   changeset offsets sidecar (`.csoff`) are kept. The segments are appended
//!   at ~1.4 GB/s and nothing reads the older rows back during a run, so their
//!   clean pages otherwise fill the page cache and push out the QMDB
//!   entry-file pages a block does read. Each commit releases only the range
//!   it added (a whole-file advice walks the file's page tree, 12M pages on a
//!   49 GB transactions file, at every commit). Durability and the files'
//!   bytes are unchanged; a later read just comes from the device.

use super::StaticFileProviderRWRefMut;
use alloy_primitives::TxNumber;
use reth_codecs::Compact;
use reth_primitives_traits::NodePrimitives;
use reth_storage_errors::provider::ProviderResult;
use std::{path::Path, sync::OnceLock};

/// Rows encoded per parallel task: 4,096 transfer rows are ~760 KB.
pub(crate) const ENCODE_CHUNK: usize = 4096;

/// Below this many transactions a block is encoded on the segment's thread.
const PARALLEL_MIN: usize = 2 * ENCODE_CHUNK;

fn flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| matches!(v.trim(), "1" | "on" | "true"))
}

/// `N42_PERSIST_BULK_CHANGESETS=1`, read once (default off). Two parts, both leaving the
/// `AccountChangeSets` files byte for byte as they were:
///
/// * the encoded account-changeset rows of a chunk are appended as one write with one change-count
///   bump (`append_account_changeset_entries_encoded`), not one `append_column` a row;
/// * under `N42_PERSIST_REVERTS_IN_SCOPE=1` the account changesets are written straight from each
///   block's bundle reverts ([`append_block_account_changeset_from_reverts`]) at the scope's start,
///   not after the plain-reverts conversion, which then converts the storage reverts only when
///   nothing else reads its accounts.
pub(crate) fn bulk_changesets() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let on = flag("N42_PERSIST_BULK_CHANGESETS");
        tracing::info!(target: "providers::static_file", bulk_changesets = on, "N42_PERSIST_BULK_CHANGESETS");
        on
    })
}

/// `N42_SF_PARALLEL_ENCODE=1`, read once.
pub(crate) fn parallel_encode() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| flag("N42_SF_PARALLEL_ENCODE"))
}

/// `N42_SF_EARLY_WRITEBACK=1`, read once.
pub(crate) fn early_writeback() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| flag("N42_SF_EARLY_WRITEBACK"))
}

/// `N42_SF_TX_PIPELINE=1`, read once: the `Transactions` segment of a batch encodes the next
/// block while it writes the current one, and hands the early-writeback hint to a helper thread
/// ([`append_blocks_transactions_pipelined`]).
pub(crate) fn tx_pipeline() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let on = flag("N42_SF_TX_PIPELINE");
        tracing::info!(target: "providers::static_file", tx_pipeline = on, "N42_SF_TX_PIPELINE");
        on
    })
}

/// `N42_SF_TX_ENCODE_THREADS=<n>` (default 0, off), read once: with `n > 0` and
/// `N42_SF_TX_PIPELINE=1`, the `Transactions` segment encodes on a pool of its own of `n`
/// threads (`n42-sf-enc-NN`) instead of on the pool the segment runs on (the storage pool, 16
/// threads, which the receipts, senders, changesets and QMDB tasks of the same scope share).
/// Under `N42_PERSIST_REVERTS_IN_SCOPE=1` the changeset segments start a few ms into the scope
/// and their encoding queues the next block's transaction encoding behind it: loop351 FTY/FTZ
/// wait 2.0-4.3 ms a block for it (`encode_wait_us`), FTW/FTX 0.0. `None` when off or the pool
/// cannot be built (the caller then encodes on the current pool, as before).
pub(crate) fn tx_encode_pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        let threads = tx_encode_threads(std::env::var("N42_SF_TX_ENCODE_THREADS").ok().as_deref());
        let pool = (threads > 0)
            .then(|| {
                rayon::ThreadPoolBuilder::new()
                    .num_threads(threads)
                    .thread_name(|i| format!("n42-sf-enc-{i:02}"))
                    .build()
                    .ok()
            })
            .flatten();
        tracing::info!(
            target: "providers::static_file",
            threads,
            built = pool.is_some(),
            "N42_SF_TX_ENCODE_THREADS"
        );
        pool
    })
    .as_ref()
}

/// `N42_SF_TX_DIRECT=1` (or `on`/`true`; default off), read once: with `N42_SF_TX_PIPELINE=1`
/// the `Transactions` segment writes each block's whole pages to the data file through an
/// `O_DIRECT` descriptor ([`append_blocks_transactions_pipelined`], `direct`), so the ~39 MB of
/// rows of a 200k-transfer block never pass through the page cache: no page is allocated,
/// filled, written back or reclaimed for them. loop351 FUP/FUQ spend 24-27 ms a block in the
/// buffered `write(2)` of those rows (5.4 ms on an idle box) while kswapd runs; one direct write
/// of 39 MB takes ~14 ms of device time on this box when idle. The files are byte for byte the
/// same, and the batch's `sync_all` is unchanged.
pub(crate) fn tx_direct() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let on = flag("N42_SF_TX_DIRECT");
        tracing::info!(target: "providers::static_file", tx_direct = on, "N42_SF_TX_DIRECT");
        on
    })
}

/// The thread count `N42_SF_TX_ENCODE_THREADS` asks for: 0 (off) when unset, unparsable or 0,
/// capped at 64.
pub(super) fn tx_encode_threads(value: Option<&str>) -> usize {
    value.and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(0).min(64)
}

/// Asks the kernel to start writing the dirty pages of the file at `path` to the device
/// (`sync_file_range(SYNC_FILE_RANGE_WRITE)` over the whole file) without waiting for them. A
/// hint only: durability comes from the batch's `sync_all`; every error is ignored; a no-op off
/// Linux.
pub(crate) fn start_writeback_at(path: &Path) {
    #[cfg(target_os = "linux")]
    if let Ok(file) = std::fs::File::open(path) {
        use std::os::fd::AsRawFd;
        // SAFETY: the descriptor is open for the duration of the call, and the flag only
        // starts writeback of pages already in the page cache.
        let _ = unsafe { libc::sync_file_range(file.as_raw_fd(), 0, 0, libc::SYNC_FILE_RANGE_WRITE) };
    }
    #[cfg(not(target_os = "linux"))]
    let _ = path;
}

/// What one batch of [`append_blocks_transactions_pipelined`] spent, for its log line.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TxPipelineTimes {
    /// Blocks and rows written.
    pub(crate) blocks: usize,
    pub(crate) rows: u64,
    /// Bytes of encoded rows written.
    pub(crate) bytes: u64,
    /// Encoding the batch's first block (nothing to overlap it with).
    pub(crate) first_encode_us: u64,
    /// `increment_block` and the appends of every block, on the segment's thread.
    pub(crate) append_us: u64,
    /// Time the segment's thread waited for the next block's encoding after its appends.
    pub(crate) encode_wait_us: u64,
    /// Writeback hints the helper issued (queued hints for one file coalesce) and their time.
    pub(crate) writeback_hints: u64,
    pub(crate) writeback_us: u64,
    /// Time the segment's thread waited for the helper at the end of the batch.
    pub(crate) helper_join_us: u64,
    /// Under `direct`: blocks whose rows went out by the direct write, and blocks with rows
    /// that fell back to the ordinary append (a file change moved the length, or the file
    /// system refuses `O_DIRECT`).
    pub(crate) direct_blocks: u64,
    pub(crate) fallback_blocks: u64,
    /// Under `direct`: time spent laying the encoded rows out in the aligned buffers (on the
    /// encode pool, part of each block's preparation), and how many of those buffers had to
    /// be allocated (and faulted in) instead of reused.
    pub(crate) layout_us: u64,
    pub(crate) layout_allocs: u64,
}

/// One block for [`append_blocks_transactions_pipelined`]: its number, its transactions and
/// the number of its first transaction.
pub(crate) type TxBlock<'a, T> = (u64, &'a [T], TxNumber);

/// Writes a batch's blocks to the `Transactions` segment under `N42_SF_TX_PIPELINE=1`: the same
/// calls in the same order as `increment_block` + [`append_block_transactions`] with `parallel`
/// a block, so the files are byte for byte the same, but
///
/// * block `i + 1` is encoded ([`encode_parallel`], on the current rayon pool) while the
///   segment's thread appends block `i`, so the thread waits only for whatever encoding is left
///   when its appends are done;
/// * with `writeback` the early-writeback hint ([`start_writeback_at`], what
///   `N42_SF_EARLY_WRITEBACK=1` issues after each block) is sent to a helper thread, so its
///   page submission (and a congested queue) does not hold the appends. Hints that queue up
///   behind a slow one coalesce into one for the latest file. The helper is joined before
///   returning; the caller's `sync_all` is unchanged, so what is durable when is unchanged.
///
/// With `encode_pool` (`N42_SF_TX_ENCODE_THREADS`, [`tx_encode_pool`]) every encoding runs on
/// that pool instead of the current one; the rows and their order are the same.
///
/// With `direct` (`N42_SF_TX_DIRECT`, [`tx_direct`]) each block's encoded rows are also laid
/// out in one page-aligned buffer ([`lay_out`], on the same pool, beside the previous block's
/// write) at the offset the data file's length will have within its last page, and appended
/// through [`StaticFileProviderRWRefMut::n42_append_transactions_direct`]: whole pages by
/// `O_DIRECT`, the tail through the page cache, the same bytes, offsets and header. A block
/// whose predicted offset is off (the writer moved to a new file at its `increment_block`) or
/// whose file system refuses `O_DIRECT` is appended the ordinary way.
pub(crate) fn append_blocks_transactions_pipelined<N>(
    w: &mut StaticFileProviderRWRefMut<'_, N>,
    blocks: &[TxBlock<'_, N::SignedTx>],
    writeback: bool,
    encode_pool: Option<&rayon::ThreadPool>,
    direct: bool,
) -> ProviderResult<TxPipelineTimes>
where
    N: NodePrimitives<SignedTx: Compact + Sync>,
{
    use std::time::Instant;
    let micros = |start: Instant| start.elapsed().as_micros() as u64;
    let mut times = TxPipelineTimes { blocks: blocks.len(), ..Default::default() };
    let first = Instant::now();
    // Under `direct`, where the first block's rows go within the data file's last page.
    let first_lead = if direct && !blocks.is_empty() {
        Some((w.n42_data_position()? % DIRECT_ALIGN as u64) as usize)
    } else {
        None
    };
    let mut next = blocks.first().map(|block| match encode_pool {
        Some(pool) => pool.install(|| Ready::prepare(block.1, first_lead)),
        None => Ready::prepare(block.1, first_lead),
    });
    times.first_encode_us = micros(first);

    std::thread::scope(|threads| {
        let (hint, hints) = std::sync::mpsc::channel::<std::path::PathBuf>();
        let helper = writeback.then(|| {
            threads.spawn(move || {
                let (mut issued, mut spent) = (0u64, 0u64);
                while let Ok(mut path) = hints.recv() {
                    while let Ok(newer) = hints.try_recv() {
                        if newer != path {
                            // The writer moved to another file: hint the one it left too.
                            let start = Instant::now();
                            start_writeback_at(&path);
                            spent += micros(start);
                            issued += 1;
                        }
                        path = newer;
                    }
                    let start = Instant::now();
                    start_writeback_at(&path);
                    spent += micros(start);
                    issued += 1;
                }
                (issued, spent)
            })
        });

        let mut result = Ok(());
        for (i, &(number, _, first_tx)) in blocks.iter().enumerate() {
            let Some(mut current) = next.take() else { break };
            if let Ready::Laid(laid) = &current {
                times.layout_us += laid.layout_us;
                times.layout_allocs += u64::from(laid.fresh);
            }
            let following = blocks.get(i + 1).map(|block| block.1);
            // Under `direct`: the following block's rows start where this block's end, unless
            // this block's `increment_block` moves to a new file (then it falls back).
            let following_lead = if direct && following.is_some() {
                match w.n42_data_position() {
                    Ok(position) => {
                        Some(((position + current.bytes()) % DIRECT_ALIGN as u64) as usize)
                    }
                    Err(err) => {
                        result = Err(err);
                        break;
                    }
                }
            } else {
                None
            };
            let mut encoded = None;
            let mut appended_at = None;
            let append = || {
                let start = Instant::now();
                let appended = current.append(w, number, first_tx);
                times.append_us += micros(start);
                appended_at = Some(Instant::now());
                appended
            };
            // The spawned encoding runs on the scope's pool, and so do its `par_chunks`.
            let slot = &mut encoded;
            let appended = match encode_pool {
                Some(pool) => pool.in_place_scope(|scope| {
                    encode_beside(scope, following, following_lead, slot, append)
                }),
                None => rayon::in_place_scope(|scope| {
                    encode_beside(scope, following, following_lead, slot, append)
                }),
            };
            if let Some(at) = appended_at {
                times.encode_wait_us += micros(at);
            }
            match appended {
                Ok((rows, bytes, took_direct)) => {
                    times.rows += rows;
                    times.bytes += bytes;
                    if direct && rows > 0 {
                        if took_direct {
                            times.direct_blocks += 1;
                        } else {
                            times.fallback_blocks += 1;
                        }
                    }
                }
                Err(err) => {
                    result = Err(err);
                    break;
                }
            }
            next = encoded;
            if writeback {
                let _ = hint.send(w.n42_data_path().to_path_buf());
            }
        }
        drop(hint);
        let join = Instant::now();
        if let Some(helper) = helper
            && let Ok((issued, spent)) = helper.join()
        {
            times.writeback_hints = issued;
            times.writeback_us = spent;
        }
        times.helper_join_us = micros(join);
        result
    })?;
    Ok(times)
}

/// Spawns the encoding of `following` (when there is one; laid out at `lead` under `direct`)
/// into `scope`, its rows into `slot`, and runs `work` on the calling thread beside it.
fn encode_beside<'s, T: Compact + Sync, R>(
    scope: &rayon::Scope<'s>,
    following: Option<&'s [T]>,
    lead: Option<usize>,
    slot: &'s mut Option<Ready>,
    work: impl FnOnce() -> R,
) -> R {
    if let Some(txs) = following {
        scope.spawn(move |_| *slot = Some(Ready::prepare(txs, lead)));
    }
    work()
}

/// A block's rows, encoded and ready to append.
enum Ready {
    /// Encoded chunks, appended chunk by chunk.
    Chunks(Vec<EncodedRows>),
    /// Laid out for a direct write ([`lay_out`]).
    Laid(Laid),
}

impl Ready {
    /// `txs` encoded ([`encode_parallel`], on the current pool) and, with a `lead`, laid out at
    /// it for a direct write.
    fn prepare<T: Compact + Sync>(txs: &[T], lead: Option<usize>) -> Self {
        let chunks = encode_parallel(txs);
        match lead {
            Some(lead) => Self::Laid(lay_out(&chunks, lead)),
            None => Self::Chunks(chunks),
        }
    }

    /// The encoded rows' bytes.
    fn bytes(&self) -> u64 {
        match self {
            Self::Chunks(chunks) => chunks.iter().map(|chunk| chunk.rows.len() as u64).sum(),
            Self::Laid(laid) => laid.total as u64,
        }
    }

    /// `increment_block(number)` and the block's rows appended from `first_tx`; the rows and
    /// bytes written, and whether they went out by a direct write.
    fn append<N>(
        &mut self,
        w: &mut StaticFileProviderRWRefMut<'_, N>,
        number: u64,
        first_tx: TxNumber,
    ) -> ProviderResult<(u64, u64, bool)>
    where
        N: NodePrimitives<SignedTx: Compact>,
    {
        w.increment_block(number)?;
        match self {
            Self::Chunks(chunks) => {
                let (mut next, mut bytes) = (first_tx, 0u64);
                for chunk in chunks.iter() {
                    w.append_transactions_encoded(next, &chunk.rows, &chunk.lens)?;
                    next += chunk.lens.len() as u64;
                    bytes += chunk.rows.len() as u64;
                }
                Ok((next - first_tx, bytes, false))
            }
            Self::Laid(laid) => {
                if laid.lens.is_empty() {
                    return Ok((0, 0, false));
                }
                let end = laid.lead + laid.total;
                let direct = w.n42_append_transactions_direct(
                    first_tx,
                    &mut laid.buf.as_mut_slice()[..end],
                    laid.lead,
                    &laid.lens,
                )?;
                Ok((laid.lens.len() as u64, laid.total as u64, direct))
            }
        }
    }
}

/// The alignment of a direct write (`reth_nippy_jar::DIRECT_ALIGN`).
pub(crate) const DIRECT_ALIGN: usize = reth_nippy_jar::DIRECT_ALIGN;

/// A block's rows in one page-aligned buffer, at `lead` from its start ([`lay_out`]).
pub(crate) struct Laid {
    buf: AlignedBuf,
    lead: usize,
    total: usize,
    lens: Vec<u32>,
    /// Time [`lay_out`] took, and whether its buffer was newly allocated.
    layout_us: u64,
    fresh: bool,
}

/// `chunks` copied back to back into one page-aligned buffer from offset `lead` (in parallel,
/// on the current pool), with their lengths in one list. The buffer comes from a small pool of
/// reused ones (a 200k block's ~39 MB is not faulted in again every block).
pub(crate) fn lay_out(chunks: &[EncodedRows], lead: usize) -> Laid {
    use rayon::prelude::*;
    let start = std::time::Instant::now();
    let total: usize = chunks.iter().map(|chunk| chunk.rows.len()).sum();
    let count: usize = chunks.iter().map(|chunk| chunk.lens.len()).sum();
    let (mut buf, fresh) = AlignedBuf::take(lead + total);
    {
        let mut rest = &mut buf.as_mut_slice()[lead..lead + total];
        let mut parts = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            let (part, after) = rest.split_at_mut(chunk.rows.len());
            parts.push((chunk, part));
            rest = after;
        }
        parts.into_par_iter().for_each(|(chunk, part)| part.copy_from_slice(&chunk.rows));
    }
    let mut lens = Vec::with_capacity(count);
    for chunk in chunks {
        lens.extend_from_slice(&chunk.lens);
    }
    Laid { buf, lead, total, lens, layout_us: start.elapsed().as_micros() as u64, fresh }
}

/// A zeroed, [`DIRECT_ALIGN`]-aligned byte buffer.
pub(crate) struct AlignedBuf {
    ptr: std::ptr::NonNull<u8>,
    cap: usize,
}

// SAFETY: the buffer owns its allocation and hands it out only through `&mut self`.
unsafe impl Send for AlignedBuf {}
// SAFETY: as above; a shared reference gives no access to the bytes.
unsafe impl Sync for AlignedBuf {}

impl std::fmt::Debug for AlignedBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlignedBuf").field("cap", &self.cap).finish()
    }
}

/// Buffers handed back by dropped [`Laid`]s, reused by [`AlignedBuf::take`].
static ALIGNED_POOL: std::sync::Mutex<Vec<AlignedBuf>> = std::sync::Mutex::new(Vec::new());

/// How many buffers [`ALIGNED_POOL`] keeps (the pipeline holds two at a time).
const ALIGNED_POOL_KEEP: usize = 3;

/// A new buffer's size is rounded up to this (2 MiB, a huge page), with an eighth on top, so
/// the next block, a little larger, still fits a pooled one.
const ALIGNED_GRAIN: usize = 2 << 20;

/// The smallest pooled buffer of at least `cap` bytes, taken out of `pool`.
fn pool_take(pool: &mut Vec<AlignedBuf>, cap: usize) -> Option<AlignedBuf> {
    let at = (0..pool.len()).filter(|&i| pool[i].cap >= cap).min_by_key(|&i| pool[i].cap)?;
    Some(pool.swap_remove(at))
}

/// `buf` back into `pool`, which keeps the `keep` largest buffers: a pool filled by small
/// blocks (the decay between floods) would otherwise turn every full block's buffer away
/// and allocate, fault in and free ~39 MB a block.
fn pool_give(pool: &mut Vec<AlignedBuf>, buf: AlignedBuf, keep: usize) -> Option<AlignedBuf> {
    if pool.len() < keep {
        pool.push(buf);
        return None;
    }
    match (0..pool.len()).min_by_key(|&i| pool[i].cap) {
        Some(smallest) if pool[smallest].cap < buf.cap => {
            Some(std::mem::replace(&mut pool[smallest], buf))
        }
        _ => Some(buf),
    }
}

impl AlignedBuf {
    /// A buffer of at least `len` bytes (at least one page), reused from the pool when one is
    /// large enough; whether it was newly allocated.
    fn take(len: usize) -> (Self, bool) {
        let cap = len.div_ceil(DIRECT_ALIGN).max(1) * DIRECT_ALIGN;
        let reused = {
            let mut pool = ALIGNED_POOL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            pool_take(&mut pool, cap)
        };
        match reused {
            Some(buf) => (buf, false),
            None => (Self::new((cap + cap / 8).div_ceil(ALIGNED_GRAIN) * ALIGNED_GRAIN), true),
        }
    }

    fn new(cap: usize) -> Self {
        let layout = std::alloc::Layout::from_size_align(cap, DIRECT_ALIGN)
            .expect("a page-aligned layout of a block's size");
        // SAFETY: `cap` is at least one page, so the layout is not zero-sized.
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        let ptr = std::ptr::NonNull::new(ptr).unwrap_or_else(|| std::alloc::handle_alloc_error(layout));
        Self { ptr, cap }
    }

    /// The whole buffer.
    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `ptr` holds `cap` initialised (zeroed, then written) bytes owned by `self`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.cap) }
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        if self.cap == 0 {
            // The placeholder `Laid::drop` leaves behind: nothing allocated.
            return;
        }
        // SAFETY: allocated in `new` with this layout.
        unsafe {
            std::alloc::dealloc(
                self.ptr.as_ptr(),
                std::alloc::Layout::from_size_align_unchecked(self.cap, DIRECT_ALIGN),
            );
        }
    }
}

impl Drop for Laid {
    fn drop(&mut self) {
        // Back to the pool (or freed, when it holds enough).
        let buf = std::mem::replace(&mut self.buf, AlignedBuf { ptr: std::ptr::NonNull::dangling(), cap: 0 });
        let mut pool = ALIGNED_POOL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let freed = pool_give(&mut pool, buf, ALIGNED_POOL_KEEP);
        drop(pool);
        drop(freed);
    }
}

#[cfg(test)]
mod aligned_pool_tests {
    use super::*;

    /// A pool filled with small buffers takes in a large one in place of the smallest, so the
    /// next large block reuses it instead of allocating.
    #[test]
    fn the_pool_keeps_the_largest_buffers_and_hands_out_the_smallest_fit() {
        let page = DIRECT_ALIGN;
        let mut pool = vec![AlignedBuf::new(page), AlignedBuf::new(2 * page), AlignedBuf::new(page)];
        assert!(pool_take(&mut pool, 3 * page).is_none());
        let freed = pool_give(&mut pool, AlignedBuf::new(8 * page), 3).expect("full");
        assert_eq!(freed.cap, page);
        let mut caps: Vec<_> = pool.iter().map(|buf| buf.cap).collect();
        caps.sort_unstable();
        assert_eq!(caps, [page, 2 * page, 8 * page]);
        // The smallest that fits.
        assert_eq!(pool_take(&mut pool, 2 * page).expect("fits").cap, 2 * page);
        assert_eq!(pool_take(&mut pool, 3 * page).expect("fits").cap, 8 * page);
        // A smaller buffer than all pooled ones is turned away when full.
        let mut pool = vec![AlignedBuf::new(4 * page), AlignedBuf::new(4 * page)];
        assert_eq!(pool_give(&mut pool, AlignedBuf::new(page), 2).expect("full").cap, page);
        assert!(pool_give(&mut pool, AlignedBuf::new(page), 3).is_none());
    }
}

/// `N42_SF_DROP_CACHE=1`, read once.
pub(crate) fn drop_cache() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let on = flag("N42_SF_DROP_CACHE");
        tracing::info!(target: "providers::static_file", drop_cache = on, "N42_SF_DROP_CACHE");
        on
    })
}

/// `N42_SF_DROP_CACHE_KEEP_MB` (default 256), read once: the tail of a data file, in bytes,
/// whose pages [`drop_cache_after_commit`] leaves cached.
fn drop_cache_keep() -> u64 {
    static KEEP: OnceLock<u64> = OnceLock::new();
    *KEEP.get_or_init(|| {
        let mb = std::env::var("N42_SF_DROP_CACHE_KEEP_MB")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(256);
        mb.saturating_mul(1 << 20)
    })
}

/// The byte range of a data file of `len` bytes that a release covers, given the bytes already
/// released (`dropped_upto`, lowered first to `len` if the file was truncated below it) and the
/// tail left cached (`keep`): `[dropped_upto, len - keep)`, `None` when empty. Updates
/// `dropped_upto` to the range's end.
fn drop_range(len: u64, keep: u64, dropped_upto: &mut u64) -> Option<(u64, u64)> {
    if *dropped_upto > len {
        *dropped_upto = len;
    }
    let end = len.saturating_sub(keep);
    if end <= *dropped_upto {
        return None;
    }
    let start = *dropped_upto;
    *dropped_upto = end;
    Some((start, end - start))
}

/// Releases the page-cache pages of a segment's data file at `data_path` written since the last
/// release, under `N42_SF_DROP_CACHE=1` (off by default): the range `[dropped_upto, len - keep)`
/// with `len` the file's length now and `keep` [`drop_cache_keep`], after which `dropped_upto` is
/// that range's end. The caller keeps `dropped_upto` per file and resets it to 0 when it opens
/// another file. Only the data file: its offsets file (`.off`) and changeset offsets sidecar
/// (`.csoff`) are what readers index the data by, and dropping them made every read fault them
/// back in (1,200 index faults in 30 s on loop351 leg LP2), while the data file is written and
/// rarely read. Call it only after the file was synced: clean pages are dropped, dirty ones are
/// left by the kernel. Best effort, every error is ignored; a no-op when the switch is off and
/// off Linux.
pub(super) fn drop_cache_after_commit(data_path: &Path, dropped_upto: &mut u64) {
    if !drop_cache() {
        return;
    }
    #[cfg(target_os = "linux")]
    if let Ok(file) = std::fs::File::open(data_path)
        && let Ok(meta) = file.metadata()
        && let Some((offset, len)) = drop_range(meta.len(), drop_cache_keep(), dropped_upto)
    {
        use std::os::fd::AsRawFd;
        let (Ok(offset), Ok(len)) = (libc::off_t::try_from(offset), libc::off_t::try_from(len))
        else {
            return;
        };
        // SAFETY: the descriptor is open for the duration of the call, and the advice only
        // drops clean cached pages of this file; its contents are unaffected.
        let _ = unsafe {
            libc::posix_fadvise(file.as_raw_fd(), offset, len, libc::POSIX_FADV_DONTNEED)
        };
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (data_path, dropped_upto);
}

#[cfg(test)]
mod drop_range_tests {
    use super::drop_range;

    #[test]
    fn a_release_covers_only_what_was_added_past_the_kept_tail() {
        let mut upto = 0;
        assert_eq!(drop_range(100, 256, &mut upto), None, "the kept tail");
        assert_eq!(drop_range(1_000, 256, &mut upto), Some((0, 744)));
        assert_eq!(upto, 744);
        assert_eq!(drop_range(1_000, 256, &mut upto), None, "nothing added");
        assert_eq!(drop_range(1_500, 256, &mut upto), Some((744, 500)));
        // Truncated below what was released, then grown again.
        assert_eq!(drop_range(600, 256, &mut upto), None);
        assert_eq!(upto, 600);
        assert_eq!(drop_range(2_000, 256, &mut upto), Some((600, 1_144)));
    }
}

/// `N42_SF_BULK_APPEND=1`, read once: an encoded chunk is appended to the data file in one
/// write instead of one `append_column` per row.
pub(crate) fn bulk_append() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let on = flag("N42_SF_BULK_APPEND");
        tracing::info!(target: "providers::static_file", bulk_append = on, "N42_SF_BULK_APPEND");
        on
    })
}

/// One chunk of encoded rows: the `Compact` encodings back to back, and each length.
#[derive(Debug, Default)]
pub(crate) struct EncodedRows {
    pub(crate) rows: Vec<u8>,
    pub(crate) lens: Vec<u32>,
}

impl EncodedRows {
    fn encode<T: Compact>(txs: &[T]) -> Self {
        let mut out =
            Self { rows: Vec::with_capacity(txs.len() * 200), lens: Vec::with_capacity(txs.len()) };
        for tx in txs {
            let before = out.rows.len();
            tx.to_compact(&mut out.rows);
            out.lens.push((out.rows.len() - before) as u32);
        }
        out
    }
}

/// Encodes `txs` into chunks of rows, in order, on the current rayon pool.
pub(crate) fn encode_parallel<T: Compact + Sync>(txs: &[T]) -> Vec<EncodedRows> {
    use rayon::prelude::*;
    if txs.len() < PARALLEL_MIN {
        return vec![EncodedRows::encode(txs)];
    }
    txs.par_chunks(ENCODE_CHUNK).map(EncodedRows::encode).collect()
}

/// Appends one block's transactions, numbered from `first_tx`, to the segment
/// writer: one `append_transaction` each, or with `parallel` the rows encoded
/// by [`encode_parallel`] and appended in order. The caller has already called
/// `increment_block`.
pub(crate) fn append_block_transactions<N>(
    w: &mut StaticFileProviderRWRefMut<'_, N>,
    txs: &[N::SignedTx],
    first_tx: TxNumber,
    parallel: bool,
) -> ProviderResult<()>
where
    N: NodePrimitives<SignedTx: Compact>,
{
    if !parallel {
        for (i, tx) in txs.iter().enumerate() {
            w.append_transaction(first_tx + i as u64, tx)?;
        }
        return Ok(());
    }
    let mut next = first_tx;
    for chunk in encode_parallel(txs) {
        w.append_transactions_encoded(next, &chunk.rows, &chunk.lens)?;
        next += chunk.lens.len() as u64;
    }
    Ok(())
}

/// Appends one block's receipts, numbered from `first_tx`: one `append_receipt` each, or with
/// `parallel` the rows encoded by [`encode_parallel`] and appended in order. The caller has
/// already called `increment_block`.
pub(crate) fn append_block_receipts<N>(
    w: &mut StaticFileProviderRWRefMut<'_, N>,
    receipts: &[N::Receipt],
    first_tx: TxNumber,
    parallel: bool,
) -> ProviderResult<()>
where
    N: NodePrimitives<Receipt: Compact>,
{
    if !parallel {
        for (i, receipt) in receipts.iter().enumerate() {
            w.append_receipt(first_tx + i as u64, receipt)?;
        }
        return Ok(());
    }
    let mut next = first_tx;
    for chunk in encode_parallel(receipts) {
        w.append_receipts_encoded(next, &chunk.rows, &chunk.lens)?;
        next += chunk.lens.len() as u64;
    }
    Ok(())
}

/// Appends one block's account changeset from its plain reverts: the entries sorted by address
/// (a stable sort, as `append_account_changeset` does) and appended one row each. With
/// `parallel` the entries are encoded in the reverts' own order on the current pool, only
/// `(address, position)` keys are sorted, and the encoded rows are gathered in that order and
/// appended through `append_account_changeset_entries_encoded`: the same rows in the same order.
/// Neither the ~100-byte entries nor a random walk over the reverts is needed (building the entry
/// vector was 9-10 ms of a 200k block, encoding in sorted order 27 ms serial; cloning each
/// `AccountInfo` made even the parallel encode 7-8 ms, converting by reference 1.4 ms). It calls
/// `increment_block`.
pub(crate) fn append_block_account_changeset<N: NodePrimitives>(
    w: &mut StaticFileProviderRWRefMut<'_, N>,
    reverts: &reth_trie::bundle_state::PlainStateReverts,
    block_number: u64,
    parallel: bool,
) -> ProviderResult<()> {
    use rayon::prelude::*;
    use reth_db_api::models::AccountBeforeTx;
    type Revert = (alloy_primitives::Address, Option<evm2::evm::AccountInfo>);
    // `Account::from(&AccountInfo)` is the value `info.clone().map(Into::into)` gives, without
    // cloning the whole `AccountInfo` (its bytecode `Arc`) a row.
    let entry = |(address, info): &Revert| AccountBeforeTx {
        address: *address,
        info: info.as_ref().map(reth_primitives_traits::Account::from),
    };

    let count: usize = reverts.accounts.iter().map(Vec::len).sum();
    if !parallel || count < PARALLEL_MIN || count > u32::MAX as usize {
        // Today's code, unchanged.
        let changeset: Vec<_> = reverts
            .accounts
            .iter()
            .flatten()
            .map(|(address, info)| AccountBeforeTx { address: *address, info: info.clone().map(Into::into) })
            .collect();
        return w.append_account_changeset(changeset, block_number);
    }
    // 1. Encode every entry in the reverts' own order (sequential reads of the reverts), keeping
    //    each row's place in the encoded chunks.
    let flat: Vec<&Revert> = reverts.accounts.iter().flatten().collect();
    let encoded: Vec<EncodedRows> = flat
        .par_chunks(ENCODE_CHUNK)
        .map(|chunk| {
            let mut out = EncodedRows {
                rows: Vec::with_capacity(chunk.len() * 40),
                lens: Vec::with_capacity(chunk.len()),
            };
            for revert in chunk {
                let before = out.rows.len();
                entry(revert).to_compact(&mut out.rows);
                out.lens.push((out.rows.len() - before) as u32);
            }
            out
        })
        .collect();
    let mut places: Vec<(u32, u32)> = Vec::with_capacity(count);
    for chunk in &encoded {
        let mut offset = 0u32;
        for len in &chunk.lens {
            places.push((offset, *len));
            offset += len;
        }
    }
    // 2. Sorting `(address, position)` pairs by value is the stable sort by address (equal
    //    addresses keep their order through the position).
    let mut keys: Vec<(alloy_primitives::Address, u32)> =
        flat.iter().enumerate().map(|(i, revert)| (revert.0, i as u32)).collect();
    keys.par_sort_unstable();
    // 3. Gather the rows in that order (small copies out of a few MB of encoded rows).
    let chunks: Vec<EncodedRows> = keys
        .par_chunks(ENCODE_CHUNK)
        .map(|chunk| {
            let mut out = EncodedRows {
                rows: Vec::with_capacity(chunk.len() * 32),
                lens: Vec::with_capacity(chunk.len()),
            };
            for (_, position) in chunk {
                let position = *position as usize;
                let (offset, len) = places[position];
                let rows = &encoded[position / ENCODE_CHUNK].rows;
                out.rows.extend_from_slice(&rows[offset as usize..(offset + len) as usize]);
                out.lens.push(len);
            }
            out
        })
        .collect();
    w.begin_account_changeset(block_number)?;
    for chunk in chunks {
        w.append_account_changeset_entries_encoded(&chunk.rows, &chunk.lens)?;
    }
    Ok(())
}

/// N42 (`N42_PERSIST_BULK_CHANGESETS=1`): appends one block's account changeset straight from its
/// bundle reverts, without the plain-reverts conversion (`Reverts::to_plain_state_reverts`, one
/// thread a block, an `AccountInfo` clone a row). The rows are the conversion's, in its order:
/// every transition's accounts in turn, `RevertTo(info)` as `Some(info)`, `DeleteIt` as `None`,
/// `DoNothing` skipped. A block of at least `PARALLEL_MIN` rows is encoded, sorted and gathered as
/// in [`append_block_account_changeset`]'s parallel path and appended with `bulk`; a smaller one
/// goes through `append_account_changeset`, as the serial path does. Either way the file gets the
/// bytes [`append_block_account_changeset`] writes from the converted reverts. It calls
/// `increment_block`.
pub(crate) fn append_block_account_changeset_from_reverts<N: NodePrimitives>(
    w: &mut StaticFileProviderRWRefMut<'_, N>,
    reverts: &reth_trie::bundle_state::Reverts,
    block_number: u64,
    bulk: bool,
) -> ProviderResult<()> {
    use alloy_primitives::Address;
    use evm2::evm::AccountInfo;
    use rayon::prelude::*;
    use reth_db_api::models::AccountBeforeTx;
    use reth_trie::bundle_state::AccountInfoRevert;

    let flat: Vec<(Address, Option<&AccountInfo>)> = reverts
        .iter()
        .flatten()
        .filter_map(|(address, revert)| match &revert.account {
            AccountInfoRevert::RevertTo(info) => Some((*address, Some(info))),
            AccountInfoRevert::DeleteIt => Some((*address, None)),
            AccountInfoRevert::DoNothing => None,
        })
        .collect();
    let entry = |(address, info): &(Address, Option<&AccountInfo>)| AccountBeforeTx {
        address: *address,
        info: info.map(reth_primitives_traits::Account::from),
    };
    let count = flat.len();
    if count < PARALLEL_MIN || count > u32::MAX as usize {
        let changeset: Vec<_> = flat.iter().map(entry).collect();
        return w.append_account_changeset(changeset, block_number);
    }
    // The three steps of `append_block_account_changeset`'s parallel path.
    let encoded: Vec<EncodedRows> = flat
        .par_chunks(ENCODE_CHUNK)
        .map(|chunk| {
            let mut out = EncodedRows {
                rows: Vec::with_capacity(chunk.len() * 40),
                lens: Vec::with_capacity(chunk.len()),
            };
            for revert in chunk {
                let before = out.rows.len();
                entry(revert).to_compact(&mut out.rows);
                out.lens.push((out.rows.len() - before) as u32);
            }
            out
        })
        .collect();
    let mut places: Vec<(u32, u32)> = Vec::with_capacity(count);
    for chunk in &encoded {
        let mut offset = 0u32;
        for len in &chunk.lens {
            places.push((offset, *len));
            offset += len;
        }
    }
    let mut keys: Vec<(Address, u32)> =
        flat.iter().enumerate().map(|(i, revert)| (revert.0, i as u32)).collect();
    keys.par_sort_unstable();
    let chunks: Vec<EncodedRows> = keys
        .par_chunks(ENCODE_CHUNK)
        .map(|chunk| {
            let mut out = EncodedRows {
                rows: Vec::with_capacity(chunk.len() * 32),
                lens: Vec::with_capacity(chunk.len()),
            };
            for (_, position) in chunk {
                let position = *position as usize;
                let (offset, len) = places[position];
                let rows = &encoded[position / ENCODE_CHUNK].rows;
                out.rows.extend_from_slice(&rows[offset as usize..(offset + len) as usize]);
                out.lens.push(len);
            }
            out
        })
        .collect();
    w.begin_account_changeset(block_number)?;
    for chunk in chunks {
        w.n42_append_account_changeset_rows(&chunk.rows, &chunk.lens, bulk)?;
    }
    Ok(())
}
