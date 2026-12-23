//! N42: persistence-cycle timers and switches (`docs/PERSISTENCE_COST_STUDY.md`).
//!
//! * Timers for the phases of one `save_blocks` batch that reth's own metrics leave untimed: the
//!   work before the parallel scope (and the plain-state reverts conversion inside it), the scope
//!   itself, the work after it, the QMDB read view's `on_state_persisted`, the three phases of the
//!   `RocksDB` account-history write and each static-file segment task. They share reth's
//!   `storage.providers.database` scope and a `save_blocks_` prefix, so they land beside the
//!   existing `save_blocks_*` histograms (`_sum` / `_count`) in a metrics dump.
//! * `N42_PERSIST_QMDB_IN_SCOPE=1` runs `on_state_persisted` beside the backend writes instead of
//!   after them (default off).
//! * `N42_ACCOUNT_HISTORY=on|off` (default `on`): with `off` a storage-v2 batch skips the
//!   `AccountsHistory` index write. Account changesets are written as before. The first skipped
//!   block is recorded durably as the account-history gap (see [`ACCOUNT_HISTORY_GAP_KEY`]);
//!   historical account reads at or above it answer from the changesets instead of the index.
//! * `N42_ACCOUNT_HISTORY_LAG=<blocks>` (default unset): the index is written beside the
//!   persistence loop, for that many blocks at a time (`rocksdb/n42_history_lag.rs`). The gap
//!   marker says where it is complete up to. `N42_ACCOUNT_HISTORY_LAG_THREADS` (default 8) sets
//!   the job's threads.

use metrics::Histogram;
use reth_metrics::Metrics;
use reth_static_file_types::StaticFileSegment;
use alloy_eips::BlockNumHash;
use alloy_primitives::BlockNumber;
use reth_storage_api::n42_state::N42StateReader;
use reth_storage_errors::provider::{ProviderError, ProviderResult};
use std::{
    cell::Cell,
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock,
    },
    time::Duration,
};

/// Timers of one persistence batch that reth's `DatabaseProviderMetrics` does not have.
#[derive(Metrics)]
#[metrics(scope = "storage.providers.database")]
pub(crate) struct N42PersistMetrics {
    /// Everything in `save_blocks` before the parallel scope (`tx_nums`, write contexts, the
    /// plain-state reverts conversion).
    pub(crate) save_blocks_pre_scope: Histogram,
    /// The plain-state reverts conversion (`to_plain_state_reverts` per block, global rayon pool).
    pub(crate) save_blocks_plain_reverts: Histogram,
    /// The parallel scope (static files, `RocksDB` and MDBX writes) from start to join.
    pub(crate) save_blocks_scope: Histogram,
    /// Everything in `save_blocks` after the scope joined (includes `on_state_persisted` unless
    /// `N42_PERSIST_QMDB_IN_SCOPE=1`).
    pub(crate) save_blocks_post_scope: Histogram,
    /// The QMDB read view's `on_state_persisted` for the batch, wherever it runs.
    pub(crate) save_blocks_qmdb_persisted: Histogram,
    /// `write_account_history`: building the per-address block lists from the reverts.
    pub(crate) save_blocks_account_history_map: Histogram,
    /// `write_account_history`: reading and extending each address's last shard.
    pub(crate) save_blocks_account_history_reads: Histogram,
    /// `write_account_history`: encoding the shards into the write batch.
    pub(crate) save_blocks_account_history_batch: Histogram,
    /// Static-file `Headers` segment task, including its `sync_all`.
    pub(crate) save_blocks_sf_headers: Histogram,
    /// Static-file `Transactions` segment task, including its `sync_all`.
    pub(crate) save_blocks_sf_transactions: Histogram,
    /// Static-file `TransactionSenders` segment task, including its `sync_all`.
    pub(crate) save_blocks_sf_senders: Histogram,
    /// Static-file `Receipts` segment task, including its `sync_all`.
    pub(crate) save_blocks_sf_receipts: Histogram,
    /// Static-file `AccountChangeSets` segment task, including its `sync_all`.
    pub(crate) save_blocks_sf_account_changesets: Histogram,
    /// Static-file `StorageChangeSets` segment task, including its `sync_all`.
    pub(crate) save_blocks_sf_storage_changesets: Histogram,
}

impl N42PersistMetrics {
    /// Records the elapsed time of one static-file segment task.
    pub(crate) fn record_segment(&self, segment: StaticFileSegment, elapsed: Duration) {
        let histogram = match segment {
            StaticFileSegment::Headers => &self.save_blocks_sf_headers,
            StaticFileSegment::Transactions => &self.save_blocks_sf_transactions,
            StaticFileSegment::TransactionSenders => &self.save_blocks_sf_senders,
            StaticFileSegment::Receipts => &self.save_blocks_sf_receipts,
            StaticFileSegment::AccountChangeSets => &self.save_blocks_sf_account_changesets,
            StaticFileSegment::StorageChangeSets => &self.save_blocks_sf_storage_changesets,
            #[allow(unreachable_patterns)]
            _ => return,
        };
        histogram.record(elapsed);
    }
}

/// The timeline label of a static-file segment task ([`timeline_mark`]).
pub(crate) const fn segment_label(segment: StaticFileSegment) -> &'static str {
    match segment {
        StaticFileSegment::Headers => "sf_headers",
        StaticFileSegment::Transactions => "sf_transactions",
        StaticFileSegment::TransactionSenders => "sf_senders",
        StaticFileSegment::Receipts => "sf_receipts",
        StaticFileSegment::AccountChangeSets => "sf_account_changesets",
        StaticFileSegment::StorageChangeSets => "sf_storage_changesets",
        #[allow(unreachable_patterns)]
        _ => "sf_other",
    }
}

/// The process's persistence timers.
pub(crate) fn metrics() -> &'static N42PersistMetrics {
    static METRICS: OnceLock<N42PersistMetrics> = OnceLock::new();
    METRICS.get_or_init(N42PersistMetrics::default)
}

thread_local! {
    /// Test-only override of `N42_PERSIST_QMDB_IN_SCOPE`, per thread (`save_blocks` reads it on
    /// the calling thread).
    static QMDB_IN_SCOPE_OVERRIDE: Cell<Option<bool>> = const { Cell::new(None) };
    /// Test-only override of `N42_ACCOUNT_HISTORY=off`, per thread.
    static ACCOUNT_HISTORY_OFF_OVERRIDE: Cell<Option<bool>> = const { Cell::new(None) };
    /// Test-only: see [`light_block_txs`].
    #[cfg(test)]
    static NO_LIGHT_BATCHES: Cell<bool> = const { Cell::new(false) };
    /// Test-only override of `N42_ACCOUNT_HISTORY_LAG` (`0`: unset), per thread.
    static ACCOUNT_HISTORY_LAG_OVERRIDE: Cell<Option<u64>> = const { Cell::new(None) };
    /// Test-only override of `N42_ACCOUNT_HISTORY_SCAN_MAX`, per thread.
    static ACCOUNT_HISTORY_SCAN_MAX_OVERRIDE: Cell<Option<u64>> = const { Cell::new(None) };
    /// Test-only override of `N42_PERSIST_REVERTS_IN_SCOPE`, per thread.
    static REVERTS_IN_SCOPE_OVERRIDE: Cell<Option<bool>> = const { Cell::new(None) };
    /// Test-only override of `N42_PERSIST_FREE_OFF_THREAD`, per thread.
    static FREE_OFF_THREAD_OVERRIDE: Cell<Option<bool>> = const { Cell::new(None) };
}

fn flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| matches!(v.trim(), "1" | "on" | "true"))
}

/// `N42_PERSIST_REVERTS_IN_SCOPE=1` (or `on`/`true`; default off), read once: a batch's plain
/// reverts are converted inside the backend scope, beside the segments that do not read them
/// (headers, transactions, senders, receipts, MDBX, QMDB), instead of before the scope; the
/// changeset segments and `RocksDB` start once the conversion is done. Same calls on the same
/// files, same commit; only the start order inside the batch changes.
pub(crate) fn reverts_in_scope() -> bool {
    if let Some(value) = REVERTS_IN_SCOPE_OVERRIDE.with(Cell::get) {
        return value;
    }
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let on = flag("N42_PERSIST_REVERTS_IN_SCOPE");
        tracing::info!(target: "providers::db", reverts_in_scope = on, "N42_PERSIST_REVERTS_IN_SCOPE");
        on
    })
}

/// Test helper: overrides `N42_PERSIST_REVERTS_IN_SCOPE` on this thread (`None` restores the env).
#[cfg(test)]
pub(crate) fn set_reverts_in_scope_override(value: Option<bool>) {
    REVERTS_IN_SCOPE_OVERRIDE.with(|cell| cell.set(value));
}

/// `N42_PERSIST_FREE_OFF_THREAD=1` (or `on`/`true`; default off), read once: the batch's plain
/// reverts (one `(address, account)` entry per changed account per block, ~150 bytes each,
/// ~25 MB a 200k-transfer block) are freed on a helper thread instead of on the persistence
/// thread before it commits.
pub(crate) fn free_off_thread() -> bool {
    if let Some(value) = FREE_OFF_THREAD_OVERRIDE.with(Cell::get) {
        return value;
    }
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let on = flag("N42_PERSIST_FREE_OFF_THREAD");
        tracing::info!(target: "providers::db", free_off_thread = on, "N42_PERSIST_FREE_OFF_THREAD");
        on
    })
}

/// Test helper: overrides `N42_PERSIST_FREE_OFF_THREAD` on this thread (`None` restores the env).
#[cfg(test)]
pub(crate) fn set_free_off_thread_override(value: Option<bool>) {
    FREE_OFF_THREAD_OVERRIDE.with(|cell| cell.set(value));
}

/// Drops `value` here, or under [`free_off_thread`] on the `n42-persist-free` thread (spawned on
/// first use; if it cannot be spawned or has gone, the value is dropped here). Memory only:
/// nothing a commit or a reader depends on.
pub(crate) fn release<T: Send + 'static>(value: T) {
    if !free_off_thread() {
        drop(value);
        return;
    }
    type Garbage = Box<dyn Send>;
    static FREER: OnceLock<Option<std::sync::mpsc::Sender<Garbage>>> = OnceLock::new();
    let freer = FREER.get_or_init(|| {
        let (sender, receiver) = std::sync::mpsc::channel::<Garbage>();
        std::thread::Builder::new()
            .name("n42-persist-free".to_string())
            .spawn(move || {
                while let Ok(garbage) = receiver.recv() {
                    drop(garbage);
                }
            })
            .ok()
            .map(|_| sender)
    });
    let garbage: Garbage = Box::new(value);
    let refused = match freer {
        Some(sender) => sender.send(garbage).err().map(|err| err.0),
        None => Some(garbage),
    };
    drop(refused);
}

/// Whether `on_state_persisted` runs beside the backend writes (`N42_PERSIST_QMDB_IN_SCOPE=1`).
/// Read once; any other value or no value keeps it after the scope (the default).
pub(crate) fn persist_qmdb_in_scope() -> bool {
    if let Some(value) = QMDB_IN_SCOPE_OVERRIDE.with(Cell::get) {
        return value;
    }
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_PERSIST_QMDB_IN_SCOPE").is_ok_and(|v| v.trim() == "1"))
}

/// Test helper: overrides `N42_PERSIST_QMDB_IN_SCOPE` on this thread (`None` restores the env).
#[cfg(test)]
pub(crate) fn set_qmdb_in_scope_override(value: Option<bool>) {
    QMDB_IN_SCOPE_OVERRIDE.with(|cell| cell.set(value));
}

/// Whether the `AccountsHistory` index write is skipped (`N42_ACCOUNT_HISTORY=off`). Read once;
/// `on`, any other value or no value writes it (reth's behaviour).
pub(crate) fn account_history_off() -> bool {
    if let Some(value) = ACCOUNT_HISTORY_OFF_OVERRIDE.with(Cell::get) {
        return value;
    }
    static OFF: OnceLock<bool> = OnceLock::new();
    *OFF.get_or_init(|| {
        let off = std::env::var("N42_ACCOUNT_HISTORY").is_ok_and(|v| v.trim() == "off");
        if off {
            tracing::info!(
                target: "providers::db",
                "N42_ACCOUNT_HISTORY=off: the AccountsHistory index is not written; account \
                 changesets are, and historical account reads above the gap scan them"
            );
        }
        off
    })
}

/// `N42_ACCOUNT_HISTORY_LAG=<blocks>`, read once: the `AccountsHistory` index is written by a job
/// beside the persistence loop once this many persisted blocks wait for it (at once when blocks
/// are small). Unset, `0` or not a number: the index is written with its batch, as upstream does;
/// a database left with a lag by this mode is first caught up.
pub(crate) fn account_history_lag() -> Option<u64> {
    if let Some(value) = ACCOUNT_HISTORY_LAG_OVERRIDE.with(Cell::get) {
        return (value > 0).then_some(value);
    }
    static LAG: OnceLock<Option<u64>> = OnceLock::new();
    *LAG.get_or_init(|| {
        let lag = std::env::var("N42_ACCOUNT_HISTORY_LAG")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .filter(|blocks| *blocks > 0);
        if let Some(blocks) = lag {
            tracing::info!(
                target: "providers::db",
                blocks,
                threads = account_history_lag_threads(),
                "N42_ACCOUNT_HISTORY_LAG: the AccountsHistory index is written beside the \
                 persistence loop; reads above its reach scan the changesets"
            );
        }
        lag
    })
}

/// Test helper: overrides `N42_ACCOUNT_HISTORY_LAG` on this thread (`None` restores the env).
#[cfg(test)]
pub(crate) fn set_account_history_lag_override(value: Option<u64>) {
    ACCOUNT_HISTORY_LAG_OVERRIDE.with(|cell| cell.set(value));
}

/// A batch with fewer transactions a block than this has the index follow at once: there is no
/// load to keep out of the way of.
const LIGHT_BLOCK_TXS: usize = 10_000;

/// [`LIGHT_BLOCK_TXS`], or `0` (no batch is light) in a test that asks for it.
pub(crate) fn light_block_txs() -> usize {
    #[cfg(test)]
    if NO_LIGHT_BATCHES.with(Cell::get) {
        return 0;
    }
    LIGHT_BLOCK_TXS
}

/// Test helper: treats every batch on this thread as one under load.
#[cfg(test)]
pub(crate) fn set_no_light_batches(value: bool) {
    NO_LIGHT_BATCHES.with(|cell| cell.set(value));
}

/// The index job's threads: `N42_ACCOUNT_HISTORY_LAG_THREADS`, default 8.
pub(crate) fn account_history_lag_threads() -> usize {
    std::env::var("N42_ACCOUNT_HISTORY_LAG_THREADS")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .filter(|threads| *threads > 0)
        .unwrap_or(8)
}

/// `StageCheckpoints` key present while the index may lag because of `N42_ACCOUNT_HISTORY_LAG`:
/// entries at or above the gap marker may then exist, so the restart healer removes those above
/// the checkpoint although the range lies in the gap.
pub(crate) const ACCOUNT_HISTORY_LAG_KEY: &str = "N42AccountHistoryLag";

/// Whether account-history shards are stored run-length encoded (`N42_HISTORY_RUNS=1`). Read once.
///
/// A shard is rewritten whole whenever its account changes and costs about two bytes a block as a
/// plain list; an account that changes in every block is one run of a few bytes. The encoding is
/// the roaring format's own, so any reader takes either form.
pub(crate) fn history_runs() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_HISTORY_RUNS").is_ok_and(|v| v.trim() == "1"))
}

/// Test helper: overrides `N42_ACCOUNT_HISTORY=off` on this thread (`None` restores the env).
#[cfg(test)]
pub(crate) fn set_account_history_off_override(value: Option<bool>) {
    ACCOUNT_HISTORY_OFF_OVERRIDE.with(|cell| cell.set(value));
}

/// `StageCheckpoints` key of the account-history gap marker: its block number is the first block
/// whose `AccountsHistory` entries are missing (written in `N42_ACCOUNT_HISTORY=off`). Entries at
/// or above it are not trusted by historical reads, the restart healer leaves the range alone, and
/// an unwind below it removes the marker. The `IndexAccountHistory` stage checkpoint advances as
/// before, so the launch-time pipeline consistency check is not triggered by the gap.
pub(crate) const ACCOUNT_HISTORY_GAP_KEY: &str = "N42AccountHistoryGap";

/// Default cap on the number of blocks a historical account read scans in the gap
/// (`N42_ACCOUNT_HISTORY_SCAN_MAX` overrides). A read that finds no change within that many blocks
/// of a longer range returns an error that names the mode instead of a slow or wrong answer.
const DEFAULT_ACCOUNT_HISTORY_SCAN_MAX: u64 = 100_000;

/// The gap-scan cap in force.
pub(crate) fn account_history_scan_max() -> u64 {
    if let Some(value) = ACCOUNT_HISTORY_SCAN_MAX_OVERRIDE.with(Cell::get) {
        return value;
    }
    static MAX: OnceLock<u64> = OnceLock::new();
    *MAX.get_or_init(|| {
        std::env::var("N42_ACCOUNT_HISTORY_SCAN_MAX")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(DEFAULT_ACCOUNT_HISTORY_SCAN_MAX)
    })
}

/// Test helper: overrides `N42_ACCOUNT_HISTORY_SCAN_MAX` on this thread (`None` restores it).
#[cfg(test)]
pub(crate) fn set_account_history_scan_max_override(value: Option<u64>) {
    ACCOUNT_HISTORY_SCAN_MAX_OVERRIDE.with(|cell| cell.set(value));
}

/// The error a historical account read returns when the gap it would scan exceeds the cap.
pub(crate) fn account_history_scan_too_long(
    gap_from: BlockNumber,
    from: BlockNumber,
    to: BlockNumber,
) -> ProviderError {
    ProviderError::other(std::io::Error::other(format!(
        "historical account read needs a changeset scan of blocks {from}..={to}: the \
         AccountsHistory index is missing from block {gap_from} (N42_ACCOUNT_HISTORY=off), and \
         the scan exceeds N42_ACCOUNT_HISTORY_SCAN_MAX={}",
        account_history_scan_max()
    )))
}

/// The reader's [`N42StateReader::on_state_persisted_checked`] for the batch, timed; its refusal
/// fails the batch before the commit.
fn timed_on_state_persisted(reader: &dyn N42StateReader, blocks: &[BlockNumHash]) -> ProviderResult<()> {
    let start = std::time::Instant::now();
    let checked = reader.on_state_persisted_checked(blocks);
    let end = std::time::Instant::now();
    metrics().save_blocks_qmdb_persisted.record(end - start);
    timeline_mark("qmdb", start, end);
    checked.map_err(ProviderError::other)
}

/// `N42_PERSIST_TIMELINE=1` (or `on`/`true`; default off), read once: every `save_blocks` batch
/// logs one INFO line (`n42 persist batch timeline`) with each part's start and end in ms from the
/// start of the batch's parallel scope -- the static-file segment tasks (each with its
/// `sync_all`), the plain-reverts conversion, MDBX, `RocksDB` and the QMDB hook -- so a leg shows
/// which part ends last in each batch and how long the scope runs past it. Logging only: nothing
/// written or its order changes.
pub(crate) fn timeline_on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let on = flag("N42_PERSIST_TIMELINE");
        tracing::info!(target: "providers::db", persist_timeline = on, "N42_PERSIST_TIMELINE");
        on
    })
}

/// The parts of one batch, relative to the start of its scope ([`timeline_begin`]).
#[derive(Debug)]
pub(crate) struct Timeline {
    epoch: std::time::Instant,
    marks: Vec<(&'static str, Duration, Duration)>,
}

impl Timeline {
    fn new(epoch: std::time::Instant) -> Self {
        Self { epoch, marks: Vec::with_capacity(16) }
    }

    fn mark(&mut self, label: &'static str, start: std::time::Instant, end: std::time::Instant) {
        self.marks.push((
            label,
            start.saturating_duration_since(self.epoch),
            end.saturating_duration_since(self.epoch),
        ));
    }

    /// The part that ended last and its end, if any part was marked.
    fn last(&self) -> Option<(&'static str, Duration)> {
        self.marks.iter().max_by_key(|(_, _, end)| *end).map(|(label, _, end)| (*label, *end))
    }

    /// `label:start-end` in ms for every part, in the order they ended.
    fn render(&self) -> String {
        let mut marks = self.marks.clone();
        marks.sort_by_key(|(_, _, end)| *end);
        let ms = |d: Duration| d.as_secs_f64() * 1000.0;
        marks
            .iter()
            .map(|(label, start, end)| format!("{label}:{:.1}-{:.1}", ms(*start), ms(*end)))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

static TIMELINE: std::sync::Mutex<Option<Timeline>> = std::sync::Mutex::new(None);

/// Starts a batch's timeline at the start of its scope (no-op unless [`timeline_on`]).
pub(crate) fn timeline_begin(epoch: std::time::Instant) {
    if timeline_on() {
        *TIMELINE.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Timeline::new(epoch));
    }
}

/// Records one part of the current batch (no-op unless a timeline was begun).
pub(crate) fn timeline_mark(label: &'static str, start: std::time::Instant, end: std::time::Instant) {
    if !timeline_on() {
        return;
    }
    if let Some(timeline) = TIMELINE.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_mut() {
        timeline.mark(label, start, end);
    }
}

/// Ends the current batch's timeline at the scope's join and logs it.
pub(crate) fn timeline_finish(blocks: u64, txs: u64, scope_end: std::time::Instant) {
    if !timeline_on() {
        return;
    }
    let Some(timeline) = TIMELINE.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() else {
        return;
    };
    let scope = scope_end.saturating_duration_since(timeline.epoch);
    let (last, last_end) = timeline.last().unwrap_or(("none", Duration::ZERO));
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    tracing::info!(
        target: "providers::db",
        blocks,
        txs,
        scope_ms = format_args!("{:.2}", ms(scope)),
        last,
        last_end_ms = format_args!("{:.2}", ms(last_end)),
        tail_ms = format_args!("{:.2}", ms(scope.saturating_sub(last_end))),
        parts = %timeline.render(),
        "n42 persist batch timeline"
    );
}

/// Runs `scope` (the backend writes of a batch) and the QMDB read view's `on_state_persisted` for
/// `blocks`, both before the batch's commit, which the caller does after this returns.
///
/// * `in_scope == false` (today's order): `scope` first; `on_state_persisted` only if it returned
///   `Ok`.
/// * `in_scope == true`: `on_state_persisted` on its own thread, started before `scope` and joined
///   after it. The view's advance needs only the block list and the QMDB forest, never the
///   database transaction, and its contract is "before the commit", which the join keeps. Its own
///   parallel work runs on the global rayon pool as before (a plain thread, not a storage-pool
///   worker). The difference: if `scope` fails, the view has already advanced, as it already does
///   today when a static-file or `RocksDB` task fails; a failed batch is fatal to persistence
///   either way. If the thread cannot be spawned, the sequential order is used.
///
/// Either way a refusal by the reader ([`N42StateReader::on_state_persisted_checked`], e.g. the
/// QMDB delta log could not be settled through the batch's last block) fails the batch, so the
/// caller never commits it.
pub(crate) fn run_with_qmdb_persisted<R>(
    reader: Option<&dyn N42StateReader>,
    blocks: &[BlockNumHash],
    in_scope: bool,
    scope: impl FnOnce() -> ProviderResult<R>,
) -> ProviderResult<R> {
    let Some(reader) = reader.filter(|_| !blocks.is_empty()) else { return scope() };
    if !in_scope {
        let result = scope()?;
        timed_on_state_persisted(reader, blocks)?;
        return Ok(result)
    }
    std::thread::scope(|threads| {
        let handle = std::thread::Builder::new()
            .name("persist-qmdb".to_string())
            .spawn_scoped(threads, move || timed_on_state_persisted(reader, blocks));
        match handle {
            Ok(handle) => {
                let result = scope();
                let joined = handle.join();
                let result = result?;
                joined.map_err(|_| {
                    ProviderError::other(std::io::Error::other(
                        "QMDB on_state_persisted thread panicked",
                    ))
                })??;
                Ok(result)
            }
            Err(_) => {
                let result = scope()?;
                timed_on_state_persisted(reader, blocks)?;
                Ok(result)
            }
        }
    })
}

/// N42: the block a registered QMDB reader is to step back to once this provider's transaction
/// commits (`on_state_unwound`), the lowest of the unwinds it ran; `u64::MAX` is none.
///
/// An unwind used to tell the reader as it started, before its writes, so an error later in the
/// unwind (or anything else that dropped the transaction uncommitted) rolled the database back
/// while the read view stayed stepped back: the next persistence batch then met a gap and
/// invalidated the view. The step back now waits for the commit, the opposite of
/// `on_state_persisted`, which runs before it: a view ahead of the database answers the
/// database's readers from its held journals and a rolled-back batch is persisted again
/// (`Position::Held`), while a view behind it can do neither. Until the commit the view still
/// stands at the old head, which answers the readers at the database's old version, and once
/// the database's version is the unwound block its readers are answered from the journals
/// (`n42_qmdb_reth::read_view` test `a_reader_at_the_unwound_block_is_answered_before_the_view_steps_back`).
#[derive(Debug)]
pub(crate) struct N42PendingUnwind(AtomicU64);

impl Default for N42PendingUnwind {
    fn default() -> Self {
        Self(AtomicU64::new(u64::MAX))
    }
}

impl N42PendingUnwind {
    /// The state above `block` is being unwound in this transaction.
    pub(crate) fn note(&self, block: BlockNumber) {
        if let Some(reader) = reth_storage_api::n42_state::registered() {
            self.0.fetch_min(block, Ordering::Relaxed);
            // What the step back will need is kept from now on, not from the commit: the
            // commit may wait for readers while the canonical head moves on.
            reader.on_state_unwinding(block);
        }
    }

    /// The pending step back, if any, left in place.
    pub(crate) fn pending(&self) -> Option<BlockNumber> {
        let block = self.0.load(Ordering::Relaxed);
        (block != u64::MAX).then_some(block)
    }

    /// Takes the pending step back, if any.
    pub(crate) fn take(&self) -> Option<BlockNumber> {
        let block = self.0.swap(u64::MAX, Ordering::Relaxed);
        (block != u64::MAX).then_some(block)
    }
}

/// N42: a persistence batch with state in the transaction of a QMDB unwind ([`N42PendingUnwind`]),
/// refused: its `on_state_persisted` would run before the unwind's deferred step back.
#[derive(Debug)]
pub(crate) struct UnwindThenPersist {
    /// The block the unwind stepped back to.
    pub(crate) unwound: BlockNumber,
    /// The first block of the refused batch.
    pub(crate) first: BlockNumber,
}

impl std::fmt::Display for UnwindThenPersist {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "refusing to persist state from block {} in the transaction that unwound the state above \
             block {}: the QMDB read view steps back only when the unwind commits; commit the \
             unwind first",
            self.first, self.unwound
        )
    }
}

impl std::error::Error for UnwindThenPersist {}

/// N42: tells the registered QMDB reader the state above `block` was unwound, once the database
/// transaction that unwound it has committed ([`N42PendingUnwind`]).
pub(crate) fn notify_state_unwound(block: Option<BlockNumber>) {
    if let (Some(block), Some(reader)) = (block, reth_storage_api::n42_state::registered()) {
        reader.on_state_unwound(block);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, BlockNumber, B256, U256};
    use reth_primitives_traits::Account;
    use std::sync::Mutex;

    #[test]
    fn a_timeline_names_the_part_that_ended_last_and_lists_parts_by_end() {
        let epoch = std::time::Instant::now();
        let at = |ms: u64| epoch + Duration::from_millis(ms);
        let mut timeline = Timeline::new(epoch);
        assert_eq!(timeline.last(), None);
        timeline.mark("transactions", at(1), at(30));
        timeline.mark("qmdb", at(0), at(28));
        timeline.mark("reverts", at(0), at(2));
        assert_eq!(timeline.last(), Some(("transactions", Duration::from_millis(30))));
        assert_eq!(timeline.render(), "reverts:0.0-2.0 qmdb:0.0-28.0 transactions:1.0-30.0");
        // A part that started before the epoch counts from it.
        let mut early = Timeline::new(at(5));
        early.mark("mdbx", epoch, at(6));
        assert_eq!(early.render(), "mdbx:0.0-1.0");
    }

    /// Records each `on_state_persisted` call with the thread it ran on.
    #[derive(Default)]
    struct Recorder {
        calls: Mutex<Vec<(Vec<BlockNumHash>, Option<String>)>>,
    }

    impl N42StateReader for Recorder {
        fn account(&self, _: &Address, _: BlockNumber) -> Option<Option<Account>> {
            None
        }
        fn storage(&self, _: &Address, _: &B256, _: BlockNumber) -> Option<Option<U256>> {
            None
        }
        fn on_state_persisted(&self, blocks: &[BlockNumHash]) {
            let name = std::thread::current().name().map(str::to_string);
            self.calls.lock().expect("recorder lock").push((blocks.to_vec(), name));
        }
        fn on_state_unwound(&self, _: BlockNumber) {}
    }

    fn blocks() -> Vec<BlockNumHash> {
        (1..=3u64).map(|n| BlockNumHash::new(n, B256::with_last_byte(n as u8))).collect()
    }

    #[test]
    fn in_scope_and_after_scope_make_the_same_call() {
        for in_scope in [false, true] {
            let recorder = Recorder::default();
            let result =
                run_with_qmdb_persisted(Some(&recorder), &blocks(), in_scope, || Ok(7u32));
            assert_eq!(result.ok(), Some(7));
            let calls = recorder.calls.lock().expect("recorder lock");
            assert_eq!(calls.len(), 1, "exactly one call, before return (in_scope={in_scope})");
            assert_eq!(calls[0].0, blocks());
            // In scope it ran on its own thread, beside the scope; otherwise on the caller's.
            assert_eq!(calls[0].1.as_deref() == Some("persist-qmdb"), in_scope);
        }
    }

    #[test]
    fn after_scope_skips_the_call_when_the_scope_fails() {
        let recorder = Recorder::default();
        let result: ProviderResult<()> = run_with_qmdb_persisted(Some(&recorder), &blocks(), false, || {
            Err(ProviderError::other(std::io::Error::other("scope failed")))
        });
        assert!(result.is_err());
        assert!(recorder.calls.lock().expect("recorder lock").is_empty());
    }

    #[test]
    fn in_scope_returns_the_scope_error_after_joining() {
        let recorder = Recorder::default();
        let result: ProviderResult<()> = run_with_qmdb_persisted(Some(&recorder), &blocks(), true, || {
            Err(ProviderError::other(std::io::Error::other("scope failed")))
        });
        assert!(result.is_err());
        // The view advanced (documented): the thread was joined before the error returned.
        assert_eq!(recorder.calls.lock().expect("recorder lock").len(), 1);
    }

    /// Refuses every batch, as the QMDB reader does when its log cannot be settled.
    struct Refuser;

    impl N42StateReader for Refuser {
        fn account(&self, _: &Address, _: BlockNumber) -> Option<Option<Account>> {
            None
        }
        fn storage(&self, _: &Address, _: &B256, _: BlockNumber) -> Option<Option<U256>> {
            None
        }
        fn on_state_persisted(&self, _: &[BlockNumHash]) {}
        fn on_state_persisted_checked(
            &self,
            _: &[BlockNumHash],
        ) -> Result<(), reth_storage_api::n42_state::PersistRefused> {
            Err(reth_storage_api::n42_state::PersistRefused::new("log behind"))
        }
        fn on_state_unwound(&self, _: BlockNumber) {}
    }

    #[test]
    fn a_refusal_fails_the_batch_in_both_orders() {
        for in_scope in [false, true] {
            let result = run_with_qmdb_persisted(Some(&Refuser), &blocks(), in_scope, || Ok(3u8));
            let err = result.expect_err("a refused batch is not committed");
            assert!(err.to_string().contains("log behind"), "{err} (in_scope={in_scope})");
        }
    }

    #[test]
    fn no_reader_or_no_blocks_runs_only_the_scope() {
        let recorder = Recorder::default();
        for in_scope in [false, true] {
            assert_eq!(run_with_qmdb_persisted(None, &blocks(), in_scope, || Ok(1u8)).ok(), Some(1));
            assert_eq!(run_with_qmdb_persisted(Some(&recorder), &[], in_scope, || Ok(2u8)).ok(), Some(2));
        }
        assert!(recorder.calls.lock().expect("recorder lock").is_empty());
    }
}

/// N42: a block's plain-state reverts, from its complete revert set: an own
/// block handed to the engine before its revert set was merged
/// (`N42_ANSWER_BEFORE_REVERTS`, `n42_deferred_reverts`) waits for it here.
pub(crate) trait N42PlainReverts {
    /// The plain reverts of the complete revert set.
    fn n42_plain_reverts(&self) -> ProviderResult<reth_trie::bundle_state::PlainStateReverts>;
}

impl<R> N42PlainReverts for reth_execution_types::BlockExecutionOutput<R> {
    fn n42_plain_reverts(&self) -> ProviderResult<reth_trie::bundle_state::PlainStateReverts> {
        match n42_deferred_reverts::resolve(self).map_err(ProviderError::other)? {
            Some((reverts, _)) => Ok(reverts.to_plain_state_reverts()),
            None => Ok(self.state.reverts.to_plain_state_reverts()),
        }
    }
}

/// N42: `output` with its complete revert set put in, when it was handed out
/// without it (`N42_ANSWER_BEFORE_REVERTS`), and with its shards' accounts put
/// in, when it was handed out with a thin bundle (`N42_MERGE_ELIDE`, which this
/// path, a reader of the whole map, then refuses from here on); `None` when it
/// is complete as it stands. A copy of the bundle: only for the paths that read
/// the reverts or the accounts through the outcome itself.
pub(crate) fn n42_completed_output<R: Clone>(
    output: &reth_execution_types::BlockExecutionOutput<R>,
) -> ProviderResult<Option<reth_execution_types::BlockExecutionOutput<R>>> {
    let late = n42_deferred_reverts::resolve(output).map_err(ProviderError::other)?;
    let whole = n42_sharded_output::materialized(
        output,
        &output.state,
        "persistence converts the whole bundle (storage v1, or changesets written to MDBX)",
    );
    if late.is_none() && whole.is_none() {
        return Ok(None);
    }
    let mut completed = output.clone();
    if let Some(whole) = whole {
        completed.state = whole;
    }
    if let Some((reverts, size)) = late {
        completed.state.reverts = (*reverts).clone();
        completed.state.reverts_size = size;
    }
    Ok(Some(completed))
}

#[cfg(test)]
mod late_reverts_tests {
    use super::{n42_completed_output, N42PlainReverts};
    use alloy_primitives::Address;
    use reth_execution_types::BlockExecutionOutput;
    use reth_trie::bundle_state::{AccountRevert, BundleState, Reverts};
    use std::sync::Arc;

    fn reverts(addresses: &[u8]) -> Reverts {
        let mut reverts = Reverts::default();
        reverts.push(
            addresses
                .iter()
                .map(|a| (Address::with_last_byte(*a), AccountRevert { wipe_storage: true, ..Default::default() }))
                .collect(),
        );
        reverts
    }

    #[test]
    fn persistence_reads_a_late_revert_set_and_a_complete_bundle_as_it_stands() {
        let complete = BundleState { reverts: reverts(&[1, 2, 3]), reverts_size: 3, ..Default::default() };
        let handed = Arc::new(BlockExecutionOutput::<u8> {
            state: BundleState { reverts: reverts(&[3]), reverts_size: 1, ..Default::default() },
            result: Default::default(),
        });
        let plain = BlockExecutionOutput::<u8> { state: complete.clone(), result: Default::default() };
        let debug = |reverts: reth_trie::bundle_state::PlainStateReverts| format!("{reverts:?}");
        assert_eq!(debug(plain.n42_plain_reverts().expect("plain")), debug(complete.reverts.to_plain_state_reverts()));
        assert!(n42_completed_output(&plain).expect("plain").is_none());

        let late = n42_deferred_reverts::register(&handed);
        let filler = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(30));
            late.fill(reverts(&[1, 2, 3]), 3);
        });
        assert_eq!(debug(handed.n42_plain_reverts().expect("late")), debug(complete.reverts.to_plain_state_reverts()));
        filler.join().expect("filler");
        let completed = n42_completed_output(&*handed).expect("late").expect("registered");
        assert_eq!(completed.state, complete);
        assert_eq!(handed.state.reverts_size, 1, "the handed output itself is not changed");
    }

    /// What a persistence batch spends on its plain reverts on this box: converting them (in
    /// parallel over the blocks, as `save_blocks` does before its scope) and freeing them (on the
    /// persistence thread, before the commit, unless `N42_PERSIST_FREE_OFF_THREAD=1`).
    /// `N42_REVERTS_BENCH_BLOCKS` (default 25) blocks of `N42_REVERTS_BENCH_ACCOUNTS` (default
    /// 147,000, a 200k-transfer block) account reverts each.
    #[test]
    #[ignore = "benchmark"]
    fn bench_plain_reverts_convert_and_free() {
        use alloy_primitives::U256;
        use evm2::{block::bundle_state::AccountInfoRevert, evm::AccountInfo};
        use rayon::prelude::*;
        use std::time::Instant;
        let env = |name: &str, default: usize| {
            std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
        };
        let blocks = env("N42_REVERTS_BENCH_BLOCKS", 25);
        let accounts = env("N42_REVERTS_BENCH_ACCOUNTS", 147_000);
        let outputs: Vec<BlockExecutionOutput<u8>> = (0..blocks)
            .map(|b| {
                let mut reverts = Reverts::default();
                reverts.push(
                    (0..accounts)
                        .map(|i| {
                            let mut address = [0u8; 20];
                            address[..8].copy_from_slice(&((b * accounts + i) as u64).to_be_bytes());
                            let info = AccountInfo {
                                nonce: i as u64,
                                balance: U256::from(i),
                                ..Default::default()
                            };
                            let revert = AccountRevert {
                                account: AccountInfoRevert::RevertTo(info),
                                ..Default::default()
                            };
                            (Address::from(address), revert)
                        })
                        .collect(),
                );
                BlockExecutionOutput {
                    state: BundleState { reverts, ..Default::default() },
                    result: Default::default(),
                }
            })
            .collect();
        for rep in 0..3 {
            let start = Instant::now();
            let one = outputs[0].n42_plain_reverts().expect("one");
            let serial_ms = start.elapsed().as_secs_f64() * 1e3;
            drop(one);
            let start = Instant::now();
            let plain: Vec<_> = outputs
                .par_iter()
                .map(|output| output.n42_plain_reverts())
                .collect::<Result<_, _>>()
                .expect("convert");
            let convert_ms = start.elapsed().as_secs_f64() * 1e3;
            let start = Instant::now();
            drop(plain);
            let free_ms = start.elapsed().as_secs_f64() * 1e3;
            eprintln!(
                "rep {rep}: {blocks} x {accounts} reverts | one block serial {serial_ms:.1} ms | \
                 convert (parallel) {convert_ms:.1} ms = {:.2} ms a block | free {free_ms:.1} ms \
                 = {:.2} ms a block",
                convert_ms / blocks as f64,
                free_ms / blocks as f64
            );
        }
    }
}
